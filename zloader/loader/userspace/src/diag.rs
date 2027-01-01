//! v0.5.8：`zloader --diag` —— 原生极速脱敏诊断包。
//!
//! 旧 `export_diag.sh` 已经避开了全 `/proc` 扫和 `pm`，但仍有 80+ 次
//! `getprop` / `grep` / `cut` / `tr` / `ls` / `tail` fork。开机后第一次
//! 排障往往就是设备最卡的时候，这些 fork 是纯浪费。
//!
//! 这里用单进程重写全部 17 个旧 section，并新增 `perf_telemetry`：
//! - 属性走 bionic `__system_property_get`，零 fork；
//! - `/proc/config.gz` 用 flate2 进程内流式解压；
//! - 大日志从文件尾部按块 seek，只保留最后 N 行，不整文件读入；
//! - stdout 协议（`DIAG_SUM|` ×6 + `DIAG_OK|`）与旧脚本逐字一致；
//! - 任何异常由 shell 薄壳自动回退旧路径，诊断能力不退化。

use std::ffi::CStr;
#[cfg(target_os = "android")]
use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use flate2::read::GzDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;

const DIAG_FLAG: &str = "--diag";
/// v0.6.5-139：诊断 ZIP 内单个日志/系统文件的硬上限（超长保留头+尾）。
const DIAG_LOG_CAP: usize = 512 * 1024;
/// inject.log 不超过 1MB 时完整纳入 ZIP；超过时保留头 300 行 + 尾 2000 行。
const INJECT_LOG_FULL_LIMIT: u64 = 1024 * 1024;
const INJECT_HEAD_LINES: usize = 300;
const INJECT_TAIL_LINES: usize = 2000;
#[cfg(test)]
const SECTIONS: &[&str] = &[
    "basic", "kernel_ebpf_env", "root_manager", "module_inventory", "zloader_files",
    "module_prop", "runtime_state", "module_status", "boot_guard", "quarantine",
    "umount", "conflict", "flags", "scope_lists", "processes", "standalone_manager",
    "perf_telemetry", "logs",
];

#[derive(Debug)]
pub struct DiagOptions {
    pub vardir: PathBuf,
    pub moddir: PathBuf,
    pub modroot: PathBuf,
    pub outdir: PathBuf,
    pub packages: PathBuf,
    pub proc_root: PathBuf,
    /// `none` 时完全不调用 dmesg（宿主单测/无 dmesg 环境）。
    pub dmesg_cmd: String,
    /// LSPosed 框架 verbose_/modules_ 日志目录；不存在则跳过 `framework/`。
    pub framework_log_dir: PathBuf,
    /// `/data/adb/zloader-vector.log`，测试可指向临时文件。
    pub vector_log: PathBuf,
    /// `none` 时完全不调用 logcat（宿主单测/无 logcat 环境）。
    pub logcat_cmd: String,
}

impl Default for DiagOptions {
    fn default() -> Self {
        Self {
            vardir: PathBuf::from("/data/adb/zloader-vector"),
            moddir: PathBuf::from("/data/adb/modules/zloader_core"),
            modroot: PathBuf::from("/data/adb/modules"),
            outdir: PathBuf::from("/sdcard/Download"),
            packages: PathBuf::from("/data/system/packages.list"),
            proc_root: PathBuf::from("/proc"),
            dmesg_cmd: "dmesg".to_string(),
            framework_log_dir: PathBuf::from("/data/adb/lspd/log"),
            vector_log: PathBuf::from("/data/adb/zloader-vector.log"),
            logcat_cmd: "logcat".to_string(),
        }
    }
}

/// 给 shell 与单测看的最终结果。
#[allow(dead_code)] // out/size/model/root_mgr 由单测断言，运行时只消费 summary/ok_line。
pub struct DiagOutcome {
    pub out: PathBuf,
    pub size: u64,
    pub model: String,
    pub root_mgr: String,
    pub summary: Vec<String>,
    pub ok_line: String,
}

pub fn maybe_run_diag() -> Option<i32> {
    if std::env::args().nth(1).as_deref() != Some(DIAG_FLAG) {
        return None;
    }
    let opts = match parse_args(std::env::args().skip(2)) {
        Ok(o) => o,
        Err(e) => {
            println!("DIAG_FAIL|{e}");
            return Some(2);
        }
    };
    match run_diag(&opts) {
        Ok(out) => {
            for line in &out.summary {
                println!("{line}");
            }
            println!("{}", out.ok_line);
            Some(0)
        }
        Err(e) => {
            println!("DIAG_FAIL|{e:#}");
            Some(1)
        }
    }
}

fn parse_args<I: Iterator<Item = String>>(mut it: I) -> Result<DiagOptions> {
    let mut o = DiagOptions::default();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--vardir" => o.vardir = PathBuf::from(it.next().ok_or_else(|| anyhow!("--vardir 缺值"))?),
            "--moddir" => o.moddir = PathBuf::from(it.next().ok_or_else(|| anyhow!("--moddir 缺值"))?),
            "--modroot" => o.modroot = PathBuf::from(it.next().ok_or_else(|| anyhow!("--modroot 缺值"))?),
            "--outdir" => o.outdir = PathBuf::from(it.next().ok_or_else(|| anyhow!("--outdir 缺值"))?),
            "--packages" => o.packages = PathBuf::from(it.next().ok_or_else(|| anyhow!("--packages 缺值"))?),
            "--proc-root" => o.proc_root = PathBuf::from(it.next().ok_or_else(|| anyhow!("--proc-root 缺值"))?),
            "--dmesg-cmd" => o.dmesg_cmd = it.next().ok_or_else(|| anyhow!("--dmesg-cmd 缺值"))?,
            "--framework-log-dir" => o.framework_log_dir = PathBuf::from(it.next().ok_or_else(|| anyhow!("--framework-log-dir 缺值"))?),
            "--vector-log" => o.vector_log = PathBuf::from(it.next().ok_or_else(|| anyhow!("--vector-log 缺值"))?),
            "--logcat-cmd" => o.logcat_cmd = it.next().ok_or_else(|| anyhow!("--logcat-cmd 缺值"))?,
            other => bail!("未知参数 {other}"),
        }
    }
    Ok(o)
}

pub fn run_diag(o: &DiagOptions) -> Result<DiagOutcome> {
    let started = Instant::now();
    let policy = Policy::load(&o.vardir);
    let market = prop_first(&[
        "ro.product.marketname",
        "ro.vendor.oplus.market.name",
        "ro.product.odm.marketname",
        "ro.product.model",
    ]);
    let model = sanitize_model_label(if market.is_empty() { "UnknownDevice" } else { &market });
    let market = if market.is_empty() { "(unknown)".to_string() } else { market };
    let stamp = stamp_filename();
    // v0.6.5-139：诊断输出升级为完整 ZIP 归档，沿用 ZLoader-Vega-diag-<机型>-<时间戳>.zip 命名。
    let filename = format!("ZLoader-Vega-diag-{model}-{stamp}.zip");

    // 输出目录：先试默认目录，真实写一次探测；失败回落 vardir。
    let outdir = pick_outdir(o)?;
    let out = outdir.join(&filename);

    let mut doc = String::with_capacity(64 * 1024);
    let env = Env::collect(o, &market, &model)?;

    section(&mut doc, "basic");
    env.write_basic(&mut doc);
    section(&mut doc, "kernel_ebpf_env");
    env.write_kernel_ebpf(&mut doc);
    section(&mut doc, "root_manager");
    env.write_root_manager(&mut doc);
    section(&mut doc, "module_inventory");
    write_module_inventory(&mut doc, &o.modroot);
    section(&mut doc, "zloader_files");
    write_zloader_files(&mut doc, o);
    section(&mut doc, "module_prop");
    show_file(&mut doc, &o.moddir.join("module.prop"));
    section(&mut doc, "runtime_state");
    show_file(&mut doc, &o.vardir.join("runtime_state"));
    section(&mut doc, "module_status");
    show_file(&mut doc, &o.vardir.join("module_status.state"));
    section(&mut doc, "boot_guard");
    write_boot_guard(&mut doc, o);
    section(&mut doc, "quarantine");
    write_quarantine(&mut doc, o);
    section(&mut doc, "umount");
    write_umount(&mut doc, o);
    section(&mut doc, "conflict");
    write_conflict(&mut doc, o);
    section(&mut doc, "flags");
    policy.write_flags(&mut doc, o);
    section(&mut doc, "scope_partitions");
    write_scope_partitions(&mut doc, o);
    section(&mut doc, "scope_lists");
    write_scope_lists(&mut doc, o);
    section(&mut doc, "processes");
    let procs = write_processes(&mut doc, o);
    section(&mut doc, "standalone_manager");
    write_standalone_manager(&mut doc, o);
    section(&mut doc, "perf_telemetry");
    write_perf_telemetry(&mut doc, o, started);
    section(&mut doc, "logs");
    write_logs(&mut doc, o);

    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    entries.push(("00_summary.txt".to_string(), doc.into_bytes()));
    entries.push((
        "logs/inject.log".to_string(),
        read_inject_for_diag(&o.vardir.join("inject.log")),
    ));
    for (arc, file) in [
        ("logs/companion.log", "companion.log"),
        ("logs/compat_check.log", "compat_check.log"),
        ("logs/zloader.out", "zloader.out"),
        ("logs/seed.log", "seed.log"),
        ("logs/recent_events.jsonl", "recent_events.jsonl"),
    ] {
        entries.push((
            arc.to_string(),
            read_log_capped(&o.vardir.join(file), DIAG_LOG_CAP),
        ));
    }
    entries.push((
        "logs/zloader-vector.log".to_string(),
        read_log_capped(&o.vector_log, DIAG_LOG_CAP),
    ));
    let dmesg_text = if o.dmesg_cmd != "none" {
        run_capture(&o.dmesg_cmd, &[], Duration::from_millis(1000))
            .unwrap_or_else(|| "(dmesg unavailable)\n".to_string())
    } else {
        "(dmesg unavailable)\n".to_string()
    };
    entries.push((
        "system/dmesg.txt".to_string(),
        cap_bytes(dmesg_text.as_bytes(), DIAG_LOG_CAP),
    ));
    let logcat_text = if o.logcat_cmd != "none" {
        match run_capture(
            &o.logcat_cmd,
            &["-d", "-b", "main,system,crash"],
            Duration::from_millis(1500),
        ) {
            Some(text) => filter_logcat(&text),
            None => "(logcat unavailable)\n".to_string(),
        }
    } else {
        "(logcat unavailable)\n".to_string()
    };
    entries.push((
        "system/logcat_filtered.txt".to_string(),
        cap_bytes(logcat_text.as_bytes(), DIAG_LOG_CAP),
    ));
    collect_framework_logs(&o.framework_log_dir, &mut entries);

    let zip_bytes = build_zip_archive(&entries)?;
    let mut file = fs::File::create(&out).with_context(|| format!("创建诊断包 {}", out.display()))?;
    file.write_all(&zip_bytes)?;
    file.flush()?;
    drop(file);
    let _ = fs::set_permissions(&out, fs::Permissions::from_mode(0o644));

    prune_diag(&outdir, policy.diag_keep);
    let size = zip_bytes.len() as u64;

    let rs = |k: &str| read_state(&o.vardir, k);
    let zl_ver = rs("version").filter(|v| !v.is_empty()).unwrap_or_else(|| {
        parse_prop(&o.moddir.join("module.prop"), "version").unwrap_or_else(|| "unknown".into())
    });
    let origin = rs("origin").filter(|v| !v.is_empty()).unwrap_or_else(|| "module".into());
    let life = rs("lifecycle").filter(|v| !v.is_empty()).unwrap_or_else(|| "unknown".into());
    let mode = rs("loader_mode").filter(|v| !v.is_empty()).unwrap_or_else(|| "unknown".into());
    let crash = rs("crash_count").filter(|v| !v.is_empty()).unwrap_or_else(|| "?".into());
    let circuit = rs("circuit_open").filter(|v| !v.is_empty()).unwrap_or_else(|| "?".into());
    let quar = rs("quarantined_count").filter(|v| !v.is_empty()).unwrap_or_else(|| "?".into());
    let nskip = rs("native_skip").filter(|v| !v.is_empty()).unwrap_or_else(|| "0".into());
    let alive = if procs.alive { "yes" } else { "no" };

    let summary = vec![
        format!("DIAG_SUM|机型: {model} (Android {}/API {})", env.and_rel, env.and_sdk),
        format!("DIAG_SUM|内核: {} · Page={} · BTF={} · SELinux={}", env.kern_rel, env.page_sz, env.btf, env.sel),
        format!("DIAG_SUM|Root: {}", env.root_mgr),
        "DIAG_SUM|契约: provider=ZLoader code · compat_abi=zygisk_v1_to_v5 · zn_api=v4".to_string(),
        format!("DIAG_SUM|ZLoader: {zl_ver} · origin={origin} · lifecycle={life} · mode={mode} · alive={alive}"),
        format!("DIAG_SUM|状态: crash={crash} · circuit={circuit} · quarantine={quar} · native_skip={nskip}"),
        format!("DIAG_SUM|分区: {}", partition_brief(&o.vardir)),
        format!("DIAG_SUM|文件: {filename}"),
    ];
    let ok_line = format!("DIAG_OK|{}|{}|{}", out.display(), size, model);

    Ok(DiagOutcome { out, size, model, root_mgr: env.root_mgr, summary, ok_line })
}

/// 一句话概括分区健康状况，供 DIAG_SUM 使用。
fn partition_brief(vardir: &Path) -> String {
    let missed = fs::read_to_string(vardir.join("missed_early_boot.state")).unwrap_or_default();
    let conflict = fs::read_to_string(vardir.join("scope_conflict.state")).unwrap_or_default();
    let n_conflict = conflict.lines().filter(|l| !l.trim().is_empty()).count();
    let n_repaired = conflict
        .lines()
        .filter(|l| l.trim_end().ends_with("repaired"))
        .count();
    let early = if missed.trim().is_empty() { "ok" } else { "missed_early_boot" };
    format!("early={early} · conflict={n_conflict} · repaired={n_repaired}")
}

/// v0.6.5-139：inject.log 专用读取策略——<=1MB 全量，否则头 300 行 + 尾 2000 行。
fn read_inject_for_diag(path: &Path) -> Vec<u8> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return format!("(missing) {}\n", path.display()).into_bytes(),
    };
    if meta.len() <= INJECT_LOG_FULL_LIMIT {
        return read_log_capped(path, INJECT_LOG_FULL_LIMIT as usize);
    }
    let head = head_lines(path, INJECT_HEAD_LINES).unwrap_or_default();
    let tail = tail_lines(path, INJECT_TAIL_LINES).unwrap_or_default();
    let mut out = String::new();
    out.push_str(&format!(
        "--- inject.log exceeds {} bytes: keep first {} lines + last {} lines (orig {} bytes) ---\n",
        INJECT_LOG_FULL_LIMIT, INJECT_HEAD_LINES, INJECT_TAIL_LINES, meta.len()
    ));
    for line in &head {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&format!(
        "--- [truncated: middle omitted, {} bytes total] ---\n",
        meta.len()
    ));
    for line in &tail {
        out.push_str(line);
        out.push('\n');
    }
    out.into_bytes()
}

fn head_lines(path: &Path, n: usize) -> Option<Vec<String>> {
    let f = fs::File::open(path).ok()?;
    let reader = BufReader::new(f);
    let mut out = Vec::with_capacity(n.min(1024));
    for line in reader.lines().take(n) {
        match line {
            Ok(s) => out.push(s),
            Err(_) => break,
        }
    }
    Some(out)
}

fn read_log_capped(path: &Path, cap: usize) -> Vec<u8> {
    let mut f = match fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return format!("(missing) {}\n", path.display()).into_bytes(),
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0) as usize;
    if len <= cap {
        let mut buf = Vec::with_capacity(len);
        if f.read_to_end(&mut buf).is_ok() {
            return buf;
        }
        return b"(read failed)\n".to_vec();
    }
    let marker = format!(
        "\n--- [truncated: {len} bytes -> head+tail capped at {cap} bytes] ---\n"
    );
    let avail = cap.saturating_sub(marker.len());
    let head_len = avail / 2;
    let tail_len = avail - head_len;
    let mut head = vec![0u8; head_len];
    let n_head = read_up_to(&mut f, &mut head);
    head.truncate(n_head);
    let mut tail = vec![0u8; tail_len];
    let n_tail = if f.seek(SeekFrom::End(-(tail_len as i64))).is_ok() {
        read_up_to(&mut f, &mut tail)
    } else {
        0
    };
    tail.truncate(n_tail);
    let mut out = Vec::with_capacity(head.len() + marker.len() + tail.len());
    out.extend_from_slice(&head);
    out.extend_from_slice(marker.as_bytes());
    out.extend_from_slice(&tail);
    out
}

fn read_up_to(f: &mut fs::File, buf: &mut [u8]) -> usize {
    let mut total = 0usize;
    while total < buf.len() {
        match f.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    total
}

fn cap_bytes(data: &[u8], cap: usize) -> Vec<u8> {
    if data.len() <= cap {
        return data.to_vec();
    }
    let marker = format!(
        "\n--- [truncated: {} bytes -> head+tail capped at {} bytes] ---\n",
        data.len(),
        cap
    );
    let avail = cap.saturating_sub(marker.len());
    let head_len = avail / 2;
    let tail_len = avail - head_len;
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(&data[..head_len]);
    out.extend_from_slice(marker.as_bytes());
    out.extend_from_slice(&data[data.len() - tail_len..]);
    out
}

fn filter_logcat(text: &str) -> String {
    const KEYS: &[&str] = &[
        "zygote",
        "system_server",
        "zloader",
        "lsposed",
        "androidruntime",
        "debug",
    ];
    let mut out = String::new();
    for line in text.lines() {
        let low = line.to_ascii_lowercase();
        if KEYS.iter().any(|k| low.contains(k)) {
            out.push_str(line);
            out.push('\n');
        }
    }
    if out.is_empty() {
        out.push_str("(no matching logcat lines)\n");
    }
    out
}

fn collect_framework_logs(dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
    if !dir.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut verbose: Vec<(SystemTime, PathBuf, String)> = Vec::new();
    let mut modules: Vec<(SystemTime, PathBuf, String)> = Vec::new();
    for ent in rd.flatten() {
        let path = ent.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()).map(|s| s.to_string()) else {
            continue;
        };
        if !name.ends_with(".log") {
            continue;
        }
        let mtime = ent
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .unwrap_or(UNIX_EPOCH);
        if name.starts_with("verbose_") {
            verbose.push((mtime, path, name));
        } else if name.starts_with("modules_") {
            modules.push((mtime, path, name));
        }
    }
    for mut list in [verbose, modules] {
        list.sort_by(|a, b| b.0.cmp(&a.0));
        if let Some((_, path, name)) = list.into_iter().next() {
            out.push((
                format!("framework/{name}"),
                read_log_capped(&path, DIAG_LOG_CAP),
            ));
        }
    }
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

fn dos_time_date() -> (u16, u16) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = (rem / 3_600) as u16;
    let min = ((rem % 3_600) / 60) as u16;
    let sec = ((rem % 60) / 2) as u16;
    let (year, month, day) = civil_from_days(days);
    let y = year.clamp(1980, 2107) as u16 - 1980;
    let date = (y << 9) | ((month as u16) << 5) | day as u16;
    let time = (hour << 11) | (min << 5) | sec;
    (time, date)
}

fn raw_deflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data)?;
    Ok(enc.finish()?)
}

/// v0.6.5-139：纯 Rust 标准 ZIP 归档（UTF-8 文件名、0644 权限、method 8/0 自适应）。
/// 不依赖外部 `zip` 二进制；注释/摘要/全部日志统一打入单个 ZIP。
fn build_zip_archive(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    let (dtime, ddate) = dos_time_date();
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        if name_bytes.len() > u16::MAX as usize {
            bail!("zip entry name too long: {}", name);
        }
        let crc = crc32(data);
        let compressed = raw_deflate(data).unwrap_or_default();
        let (method, body): (u16, &[u8]) = if compressed.len() < data.len() {
            (8, &compressed)
        } else {
            (0, data)
        };
        if out.len() > u32::MAX as usize {
            bail!("zip archive too large");
        }
        let offset = out.len() as u32;
        // Local file header.
        push_u32(&mut out, 0x0403_4b50);
        push_u16(&mut out, 20);
        push_u16(&mut out, 0x0800); // UTF-8 names
        push_u16(&mut out, method);
        push_u16(&mut out, dtime);
        push_u16(&mut out, ddate);
        push_u32(&mut out, crc);
        push_u32(&mut out, body.len() as u32);
        push_u32(&mut out, data.len() as u32);
        push_u16(&mut out, name_bytes.len() as u16);
        push_u16(&mut out, 0);
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(body);

        // Central directory header.
        push_u32(&mut central, 0x0201_4b50);
        push_u16(&mut central, 0x0314); // made by Unix, version 2.0
        push_u16(&mut central, 20);
        push_u16(&mut central, 0x0800);
        push_u16(&mut central, method);
        push_u16(&mut central, dtime);
        push_u16(&mut central, ddate);
        push_u32(&mut central, crc);
        push_u32(&mut central, body.len() as u32);
        push_u32(&mut central, data.len() as u32);
        push_u16(&mut central, name_bytes.len() as u16);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, 0o100644u32 << 16);
        push_u32(&mut central, offset);
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    let count = entries.len() as u16;
    push_u32(&mut out, 0x0605_4b50);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, count);
    push_u16(&mut out, count);
    push_u32(&mut out, cd_size);
    push_u32(&mut out, cd_offset);
    push_u16(&mut out, 0);
    Ok(out)
}

fn pick_outdir(o: &DiagOptions) -> Result<PathBuf> {
    for dir in [o.outdir.clone(), o.vardir.clone()] {
        if fs::create_dir_all(&dir).is_err() {
            continue;
        }
        let probe = dir.join(format!(".zl-diag-probe-{}", std::process::id()));
        if fs::File::create(&probe).is_ok() {
            let _ = fs::remove_file(&probe);
            return Ok(dir);
        }
    }
    bail!("cannot create output")
}

/// 一次采集到的系统级只读信息，避免重复读文件。
struct Env {
    market: String,
    model: String,
    and_rel: String,
    and_sdk: String,
    kern_rel: String,
    uname_a: String,
    page_sz: String,
    sel: String,
    btf: String,
    root_mgr: String,
    root: RootProbe,
    proc_root: PathBuf,
}

impl Env {
    fn collect(o: &DiagOptions, market: &str, model: &str) -> Result<Self> {
        let uts = uname();
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_sz = if page > 0 { page.to_string() } else { "?".to_string() };
        let sel = selinux_mode();
        let btf = match fs::metadata("/sys/kernel/btf/vmlinux") {
            Ok(m) => format!("yes({}B)", m.len()),
            Err(_) => "no".to_string(),
        };
        let root = RootProbe::collect(&o.packages);
        let root_mgr = detect_root_manager(&root);
        Ok(Self {
            market: market.to_string(),
            model: model.to_string(),
            and_rel: prop("ro.build.version.release"),
            and_sdk: prop("ro.build.version.sdk"),
            kern_rel: uts.2.clone(),
            uname_a: uts.3,
            page_sz,
            sel,
            btf,
            root_mgr,
            root,
            proc_root: o.proc_root.clone(),
        })
    }

    fn write_basic(&self, d: &mut String) {
        d.push_str("provider=ZLoader code\ncompat_abi=zygisk_v1_to_v5\nzn_api=v4\n");
        let mut b = String::new();
        b.push_str(&format!("date={}\n", stamp_human()));
        b.push_str(&format!("market_name={}\n", self.market));
        b.push_str(&format!("model_label={}\n", self.model));
        b.push_str(&format!("brand={}\n", prop("ro.product.brand")));
        b.push_str(&format!("manufacturer={}\n", prop("ro.product.manufacturer")));
        b.push_str(&format!("model={}\n", prop("ro.product.model")));
        b.push_str(&format!("device={}\n", prop("ro.product.device")));
        b.push_str(&format!("board_platform={}\n", prop("ro.board.platform")));
        b.push_str(&format!("android_release={}\n", self.and_rel));
        b.push_str(&format!("android_sdk={}\n", self.and_sdk));
        b.push_str(&format!("security_patch={}\n", prop("ro.build.version.security_patch")));
        b.push_str(&format!("build_display={}\n", prop("ro.build.display.id")));
        b.push_str(&format!("product_abi={}\n", prop("ro.product.cpu.abi")));
        b.push_str(&format!("abi_list={}\n", prop("ro.product.cpu.abilist")));
        b.push_str(&format!("uname_a={}\n", self.uname_a));
        b.push_str(&format!("kernel={}\n", self.kern_rel));
        b.push_str(&format!("page_size={}\n", self.page_sz));
        b.push_str(&format!("selinux={}\n", self.sel));
        d.push_str(&b);
    }

    fn write_kernel_ebpf(&self, d: &mut String) {
        d.push_str(&format!("btf_vmlinux={}\n", self.btf));
        d.push_str("--- mount (bpf|tracefs|debugfs) ---\n");
        if let Ok(text) = fs::read_to_string(self.proc_mounts()) {
            for line in text.lines().filter(|l| {
                l.contains("bpf") || l.contains("tracefs") || l.contains("debugfs")
            }) {
                d.push_str(line);
                d.push('\n');
            }
        }
        d.push_str(&format!("unprivileged_bpf_disabled={}\n", read_trim(&self.proc_sys("kernel/unprivileged_bpf_disabled"))));
        d.push_str(&format!("bpf_jit_enable={}\n", read_trim(&self.proc_sys("net/core/bpf_jit_enable"))));
        d.push_str("--- kallsyms setresgid ---\n");
        let mut hits = 0;
        let mut any = false;
        if let Ok(f) = fs::File::open(self.proc_root_path("kallsyms")) {
            any = true;
            for line in BufReader::new(f).lines().map_while(|l| l.ok()) {
                if line.contains("sys_setresgid") {
                    d.push_str(&line);
                    d.push('\n');
                    hits += 1;
                    if hits >= 2 {
                        break;
                    }
                }
            }
        }
        if !any {
            d.push_str("(kallsyms unreadable)\n");
        }
        d.push_str("--- kernel bpf config ---\n");
        match fs::File::open(self.proc_root_path("config.gz")) {
            Ok(f) => {
                let mut reader = BufReader::new(GzDecoder::new(f));
                let mut line = String::new();
                let mut got = 0usize;
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    let l = line.trim_end();
                    if ["BPF", "BPF_SYSCALL", "BPF_JIT", "BPF_EVENTS", "KPROBES", "KRETPROBES", "DEBUG_INFO_BTF", "KALLSYMS_ALL"]
                        .iter()
                        .any(|k| l.starts_with(&format!("CONFIG_{k}=")))
                    {
                        d.push_str(l);
                        d.push('\n');
                        got += 1;
                    }
                    line.clear();
                }
                if got == 0 {
                    d.push_str("(no matching CONFIG)\n");
                }
            }
            Err(_) => d.push_str("(config.gz unavailable)\n"),
        }
    }

    fn write_root_manager(&self, d: &mut String) {
        let p = &self.root;
        d.push_str(&format!("ksud={}\n", p.ksud.as_deref().unwrap_or("absent")));
        d.push_str(&format!("apd={}\n", p.apd.as_deref().unwrap_or("absent")));
        d.push_str(&format!("magisk={}\n", p.magisk.as_deref().unwrap_or("absent")));
        d.push_str(&format!("ksud_data_adb={}\n", p.ksud_data_adb.as_deref().unwrap_or("")));
        d.push_str(&format!("dir_ksu={}\n", yesno(p.has_ksu_dir)));
        d.push_str(&format!("dir_ap={}\n", yesno(p.has_ap_dir)));
        d.push_str(&format!("dir_magisk={}\n", yesno(p.has_magisk_dir)));
        d.push_str(&format!("metamodule={}\n", fs::canonicalize("/data/adb/metamodule").map(|p| p.display().to_string()).unwrap_or_default()));
        d.push_str(&format!("env_ksu={}\n", env_or("KSU", "none")));
        d.push_str(&format!("env_apatch={}\n", env_or("APATCH", "none")));
        d.push_str(&format!("env_magisk_ver={}\n", env_or("MAGISK_VER", "none")));
        d.push_str(&format!("detected_variant={}\n", self.root_mgr));
        d.push_str(&format!("zaldsu_builtin_marker={}\n", yesno(p.zaldsu_marker)));
    }

    fn proc_root_path(&self, rel: &str) -> PathBuf { self.proc_root.join(rel) }
    fn proc_mounts(&self) -> PathBuf { self.proc_root_path("mounts") }
    fn proc_sys(&self, rel: &str) -> PathBuf { self.proc_root.join("sys").join(rel) }
}

fn section(d: &mut String, name: &str) {
    d.push('\n');
    d.push_str(&format!("=== {name} ===\n"));
}

fn yesno(v: bool) -> &'static str { if v { "yes" } else { "no" } }

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

fn show_file(d: &mut String, path: &Path) {
    match fs::read(path) {
        Ok(bytes) if bytes.len() <= 256 * 1024 => {
            d.push_str(&String::from_utf8_lossy(&bytes));
            if !d.ends_with('\n') {
                d.push('\n');
            }
        }
        _ => d.push_str(&format!("(missing) {}\n", path.display())),
    }
}

fn count_entries(path: &Path) -> usize {
    let Ok(text) = fs::read_to_string(path) else { return 0 };
    text.lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).count()
}

fn show_list(d: &mut String, path: &Path) {
    match fs::read(path) {
        Ok(bytes) if bytes.len() <= 1024 * 1024 => {
            d.push_str(&format!("entries={}\n", count_entries(path)));
            d.push_str(&String::from_utf8_lossy(&bytes));
            if !d.ends_with('\n') {
                d.push('\n');
            }
        }
        _ => d.push_str(&format!("(missing) {}\n", path.display())),
    }
}

fn write_module_inventory(d: &mut String, modroot: &Path) {
    let Ok(rd) = fs::read_dir(modroot) else {
        d.push_str(&format!("(missing) {}\n", modroot.display()));
        return;
    };
    let mut dirs: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_dir()).collect();
    dirs.sort();
    for dir in dirs {
        let Some(id) = dir.file_name().and_then(|s| s.to_str()) else { continue };
        let name = parse_prop(&dir.join("module.prop"), "name").unwrap_or_else(|| "(unknown)".into());
        let ver = parse_prop(&dir.join("module.prop"), "version").unwrap_or_else(|| "(unknown)".into());
        let dis = if dir.join("disable").exists() { 1 } else { 0 };
        let zyg = if dir.join("zygisk").exists() { 1 } else { 0 };
        d.push_str(&format!("id={id}|name={name}|ver={ver}|disabled={dis}|zygisk={zyg}\n"));
    }
}

fn parse_prop(path: &Path, key: &str) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let prefix = format!("{key}=");
    text.lines()
        .find(|l| l.starts_with(&prefix))
        .map(|l| l[prefix.len()..].replace('|', "/").trim_end_matches('\r').to_string())
        .filter(|v| !v.is_empty())
}

fn write_zloader_files(d: &mut String, o: &DiagOptions) {
    for p in [
        o.moddir.join("bin/zloader"),
        o.moddir.join("bin/zl_scope_sync"),
        o.moddir.join("lib/liblsposed_loader.so"),
        o.moddir.join("lib/liblsposed_loader32.so"),
    ] {
        match fs::metadata(&p) {
            Ok(m) => d.push_str(&format!(
                "mode={:04o} size={} path={}\n",
                m.permissions().mode() & 0o777,
                m.len(),
                p.display()
            )),
            Err(_) => d.push_str(&format!("(missing) {}\n", p.display())),
        }
    }
    for (label, p) in [
        ("builtin_debug_ramdisk", PathBuf::from("/debug_ramdisk/zloader-builtin")),
        ("builtin_system_etc", PathBuf::from("/system/etc/zloader-builtin")),
        ("builtin_vendor_etc", PathBuf::from("/vendor/etc/zloader-builtin")),
    ] {
        d.push_str(&format!("{label}={}\n", yesno(p.is_dir())));
    }
    d.push_str(&format!("sepolicy_active_rules={}\n", count_entries(&o.moddir.join("sepolicy.rule"))));
}

fn write_boot_guard(d: &mut String, o: &DiagOptions) {
    for (key, file) in [("cnt", "boot_guard.cnt"), ("tripped", "boot_guard.tripped")] {
        match fs::read_to_string(o.vardir.join(file)) {
            Ok(v) => d.push_str(&format!("{key}={}\n", v.trim())),
            Err(_) => d.push_str(&format!("{key}=(missing)\n")),
        }
    }
    let wd = o.vardir.join("watchdog_fired");
    d.push_str(&format!("watchdog_fired={}\n", if wd.exists() { "exists" } else { "absent" }));
    if wd.exists() {
        let body = fs::read_to_string(&wd).unwrap_or_default().replace(['\r', '\n'], "");
        d.push_str(&format!("watchdog_fired_body={body}\n"));
    }
}

fn write_quarantine(d: &mut String, o: &DiagOptions) {
    let q = o.vardir.join("quarantine.state");
    d.push_str(&format!("quarantine_state={}\n", if q.exists() { "exists" } else { "absent" }));
    show_file(d, &q);
    show_list(d, &o.vardir.join("ss_last_modules.list"));
}

fn write_umount(d: &mut String, o: &DiagOptions) {
    d.push_str(&format!("umount_mode={}\n", read_trim(&o.vardir.join("umount.mode"))));
    show_list(d, &o.vardir.join("umount.list"));
    show_list(d, &o.vardir.join("umount_exclude.list"));
}

fn write_conflict(d: &mut String, o: &DiagOptions) {
    let p = o.vardir.join("conflict.state");
    match fs::read_to_string(&p) {
        Ok(text) => d.push_str(&text),
        Err(_) => d.push_str("none\n"),
    }
}

/// v0.6.0：分区命中 / 错位 / 早启动漏注汇总。
///
/// 三段都直接读 v0.5.9 之后新增的状态文件，缺文件就写 `none` —— 诊断包
/// 必须能在任何版本组合下都完整生成，不能因为少一个文件就整段缺失。
fn write_scope_partitions(d: &mut String, o: &DiagOptions) {
    // 1) module_status 里每个模块实际命中的进程（hits= 段）。
    let status = fs::read_to_string(o.vardir.join("module_status.state")).unwrap_or_default();
    let mut hits: Vec<String> = Vec::new();
    for line in status.lines() {
        let mut it = line.splitn(4, '|');
        let (Some(id), Some(state), Some(_detail), Some(fourth)) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        if let Some(rest) = fourth.strip_prefix("hits=") {
            if !rest.trim().is_empty() {
                hits.push(format!("{id}\t{state}\t{rest}"));
            }
        }
    }
    if hits.is_empty() {
        d.push_str("hits: none\n");
    } else {
        for h in &hits {
            d.push_str(&format!("hits: {h}\n"));
        }
    }

    // 2) 分区错位（含已自动纠偏）。
    let conflict = fs::read_to_string(o.vardir.join("scope_conflict.state")).unwrap_or_default();
    if conflict.trim().is_empty() {
        d.push_str("conflict: none\n");
    } else {
        for line in conflict.lines() {
            d.push_str(&format!("conflict: {line}\n"));
        }
    }

    // 3) 早启动漏注。
    let missed = fs::read_to_string(o.vardir.join("missed_early_boot.state")).unwrap_or_default();
    if missed.trim().is_empty() {
        d.push_str("missed_early_boot: none\n");
    } else {
        for line in missed.lines() {
            d.push_str(&format!("missed_early_boot: {line}\n"));
        }
    }
}

fn write_scope_lists(d: &mut String, o: &DiagOptions) {
    for f in ["allow.list", "deny.list", "enabled_modules.list", "scope_detail.state"] {
        show_list(d, &o.vardir.join(f));
    }
}

struct ProcSnapshot { alive: bool }

fn write_processes(d: &mut String, o: &DiagOptions) -> ProcSnapshot {
    let pid_file = fs::read_to_string(o.vardir.join("zloader.pid"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()));
    match &pid_file {
        Some(p) => d.push_str(&format!("zloader_pid_file={p}\n")),
        None => d.push_str("zloader_pid_file=(missing)\n"),
    }

    let me = std::process::id();
    let mut pids: Vec<u32> = Vec::new();
    if let Ok(rd) = fs::read_dir(&o.proc_root) {
        for ent in rd.filter_map(|e| e.ok()) {
            let Some(name) = ent.file_name().to_str().map(|s| s.to_string()) else { continue };
            let Ok(pid) = name.parse::<u32>() else { continue };
            if pid == me {
                continue;
            }
            match fs::read_link(ent.path().join("exe")) {
                Ok(exe) if exe.to_string_lossy().ends_with("/zloader") => pids.push(pid),
                _ => {}
            }
        }
    }
    pids.sort_unstable();
    let pids_text = if pids.is_empty() { "none".to_string() } else { pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" ") };
    d.push_str(&format!("zloader_pids={pids_text}\n"));

    let primary = pid_file
        .as_ref()
        .and_then(|p| p.parse::<u32>().ok())
        .filter(|p| pids.contains(p))
        .or_else(|| pids.first().copied());
    let alive = primary.map(|p| unsafe { libc::kill(p as i32, 0) } == 0).unwrap_or(false);
    d.push_str(&format!("zloader_alive={}\n", yesno(alive)));
    if let Some(pid) = primary.filter(|_| alive) {
        let dir = o.proc_root.join(pid.to_string());
        d.push_str(&format!("zloader_exe={}\n", fs::read_link(dir.join("exe")).map(|p| p.display().to_string()).unwrap_or_default()));
        d.push_str(&format!("--- /proc/{pid}/status (filtered) ---\n"));
        if let Ok(text) = fs::read_to_string(dir.join("status")) {
            for line in text.lines().filter(|l| {
                ["State:", "VmRSS:", "Threads:", "voluntary_ctxt_switches:", "nonvoluntary_ctxt_switches:"]
                    .iter()
                    .any(|k| l.starts_with(k))
            }) {
                d.push_str(line);
                d.push('\n');
            }
        }
        let fd_count = fs::read_dir(dir.join("fd")).map(|rd| rd.count()).unwrap_or(0);
        d.push_str(&format!("FD_COUNT={fd_count}\n"));
    }
    let sock = |p: &str| fs::metadata(p).map(|m| m.file_type().is_socket()).unwrap_or(false);
    let broker = sock(common::sock::COMPANION_BROKER_SOCK)
        || sock(common::sock::COMPANION_LEGACY_SOCK);
    d.push_str(&format!("companion_broker={}\n", yesno(broker)));
    d.push_str("companion_pid=merged-into-zloader\n");
    d.push_str("companion_alive=single-daemon\n");
    ProcSnapshot { alive }
}

fn write_standalone_manager(d: &mut String, o: &DiagOptions) {
    let state = match fs::read_to_string(&o.packages) {
        Ok(text) => {
            if text.lines().any(|l| l.starts_with("org.matrix.vector.manager ")) {
                "installed"
            } else {
                "absent"
            }
        }
        Err(_) => "unknown",
    };
    d.push_str(&format!("org.matrix.vector.manager={state}\n"));
    if state == "installed" {
        d.push_str("manager_hint=parasitic_entry_yields_to_standalone_apk\n");
        d.push_str("manager_hint_action=uninstall standalone APK and force-stop com.android.shell to use parasitic mode\n");
    } else {
        d.push_str("manager_hint=no_standalone_apk_parasitic_entry_preferred\n");
    }
}

fn write_perf_telemetry(d: &mut String, o: &DiagOptions, started: Instant) {
    let p50 = read_state(&o.vardir, "inject_p50_us").unwrap_or_default();
    let p95 = read_state(&o.vardir, "inject_p95_us").unwrap_or_default();
    d.push_str(&format!("inject_p50_us={}\n", if p50.is_empty() { "n/a" } else { &p50 }));
    d.push_str(&format!("inject_p95_us={}\n", if p95.is_empty() { "n/a" } else { &p95 }));
    d.push_str("--- recent inject perf (last 20) ---\n");
    let inject = o.vardir.join("inject.log");
    let lines = tail_lines(&inject, 300).unwrap_or_default();
    let hits: Vec<&String> = lines.iter().filter(|l| l.contains("private ELF load ok:")).collect();
    for line in &hits[hits.len().saturating_sub(20)..] {
        d.push_str(line);
        d.push('\n');
    }
    d.push_str("--- recent stage perf (last 5) ---\n");
    let vlog = o.vector_log.as_path();
    let lines = tail_lines(vlog, 400).unwrap_or_default();
    let hits: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("stage:") || l.contains("stage-mirror:") || l.contains("STAGE_OK|"))
        .collect();
    for line in &hits[hits.len().saturating_sub(5)..] {
        d.push_str(line);
        d.push('\n');
    }
    #[cfg(feature = "zld-debug")]
    {
        let p99 = read_state(&o.vardir, "inject_p99_us").unwrap_or_default();
        let last_err = read_state(&o.vardir, "last_error").unwrap_or_default();
        d.push_str("--- debug enhanced snapshot ---\n");
        d.push_str("debug_snapshot=1\n");
        d.push_str("debug_version=v0.6.5-139-00000-debug\n");
        d.push_str(&format!("inject_p99_us={}\n", if p99.is_empty() { "n/a" } else { &p99 }));
        d.push_str(&format!("last_error={}\n", if last_err.is_empty() { "none" } else { &last_err }));
        if let Ok(st) = std::fs::read_to_string(o.vardir.join("runtime_state")) {
            if let Some(line) = st.lines().find(|l| l.starts_with("inject_seg_us=")) {
                d.push_str(line);
                d.push('\n');
            }
        }
    }
    d.push_str(&format!("diag_elapsed_ms={}\n", started.elapsed().as_millis()));
}

fn write_logs(d: &mut String, o: &DiagOptions) {
    let inject = o.vardir.join("inject.log");
    tail_section(d, &inject, 300);
    d.push_str("--- inject.log critical hits (last 50) ---\n");
    let lines = tail_lines(&inject, 300).unwrap_or_default();
    let mut hits: Vec<&String> = lines.iter().filter(|l| is_critical(l)).collect();
    let start = hits.len().saturating_sub(50);
    for line in hits.drain(start..) {
        d.push_str(line);
        d.push('\n');
    }
    if !inject.exists() {
        d.push_str("(missing)\n");
    }
    tail_section(d, &o.vector_log, 200);
    tail_section(d, &o.vardir.join("zloader.out"), 200);
    tail_section(d, &o.vardir.join("seed.log"), 120);

    d.push_str("--- dmesg (filtered, last 60) ---\n");
    if o.dmesg_cmd != "none" {
        match run_capture(&o.dmesg_cmd, &[], Duration::from_millis(1000)) {
            Some(text) => {
                let mut hits: Vec<&str> = text.lines().filter(|l| is_dmesg_hit(l)).collect();
                let start = hits.len().saturating_sub(60);
                for line in hits.drain(start..) {
                    d.push_str(line);
                    d.push('\n');
                }
            }
            None => d.push_str("(dmesg unavailable)\n"),
        }
    }
}

fn tail_section(d: &mut String, path: &Path, n: usize) {
    d.push_str(&format!("--- {} (last {n} lines) ---\n", path.display()));
    match tail_lines(path, n) {
        Some(lines) => {
            for l in lines {
                d.push_str(&l);
                d.push('\n');
            }
        }
        None => d.push_str("(missing)\n"),
    }
}

fn is_critical(line: &str) -> bool {
    ["ERROR", "WARN", "FATAL", "panic", "quarantine", "watchdog", "boot-heal", "circuit", "verifier", "failed"]
        .iter()
        .any(|k| line.contains(k))
}

fn is_dmesg_hit(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    l.contains("zloader") || l.contains("ebpf") || l.contains("bpf") || l.contains("kprobe")
        || (l.contains("avc:") && l.contains("zloader"))
}

/// 从文件尾按块反向读取，最多保留最后 `n` 行；单文件上限 8 MB 的尾部窗口。
pub fn tail_lines(path: &Path, n: usize) -> Option<Vec<String>> {
    let mut f = fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len == 0 {
        return Some(Vec::new());
    }
    let window = 8 * 1024 * 1024u64;
    let start = len.saturating_sub(window);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = String::new();
    // 非 UTF-8 日志用 lossy 读，避免整段丢弃。
    let mut raw = Vec::new();
    f.read_to_end(&mut raw).ok()?;
    buf.push_str(&String::from_utf8_lossy(&raw));
    let mut lines: Vec<&str> = buf.lines().collect();
    if start > 0 && !lines.is_empty() {
        // 首行可能被截断，丢掉。
        lines.remove(0);
    }
    let take = lines.len().saturating_sub(n);
    Some(lines[take..].iter().map(|s| s.to_string()).collect())
}

/// 带超时的单次命令捕获；超时 kill 后仍读已产出的 stdout。
fn run_capture(cmd: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let start = Instant::now();
    let mut exited = false;
    while start.elapsed() < timeout {
        match child.try_wait() {
            Ok(Some(_)) => {
                exited = true;
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => break,
        }
    }
    if !exited {
        let _ = child.kill();
    }
    let mut out = String::new();
    if let Some(so) = child.stdout.take() {
        let _ = so.take(2 * 1024 * 1024).read_to_string(&mut out);
    }
    let _ = child.wait();
    Some(out)
}

// ---------------- Root 管理器识别 ----------------

#[derive(Debug, Default, Clone)]
pub struct RootProbe {
    pub ksud: Option<String>,
    pub apd: Option<String>,
    pub magisk: Option<String>,
    pub ksud_data_adb: Option<String>,
    pub has_ksu_dir: bool,
    pub has_ap_dir: bool,
    pub has_magisk_dir: bool,
    pub packages: String,
    pub zaldsu_marker: bool,
}

impl RootProbe {
    pub fn collect(packages: &Path) -> Self {
        let ksud = find_cli(&["ksud", "/data/adb/ksu/bin/ksud", "/data/adb/ksud"]).and_then(|p| run_cli_first_line(&p, "-V"));
        let ksud_data_adb = {
            let p = Path::new("/data/adb/ksu/bin/ksud");
            if p.is_file() { run_cli_first_line(p, "-V") } else { None }
        };
        let apd = find_cli(&["apd", "/data/adb/ap/bin/apd", "/data/adb/apd"]).and_then(|p| run_cli_first_line(&p, "-V"));
        let magisk = find_cli(&["magisk", "/sbin/magisk", "/debug_ramdisk/magisk"]).and_then(|p| run_cli_first_line(&p, "-v"));
        Self {
            ksud,
            apd,
            magisk,
            ksud_data_adb,
            has_ksu_dir: Path::new("/data/adb/ksu").is_dir(),
            has_ap_dir: Path::new("/data/adb/ap").is_dir(),
            has_magisk_dir: Path::new("/data/adb/magisk").is_dir(),
            packages: fs::read_to_string(packages).unwrap_or_default(),
            zaldsu_marker: Path::new("/debug_ramdisk/zloader_builtin").exists()
                || Path::new("/data/adb/ksu/.zloader_builtin").exists(),
        }
    }
}

fn find_cli(cands: &[&str]) -> Option<PathBuf> {
    for c in cands {
        let p = PathBuf::from(c);
        if p.components().count() == 1 {
            if let Ok(path) = std::env::var("PATH") {
                for dir in path.split(':') {
                    let full = Path::new(dir).join(c);
                    if is_exec(&full) {
                        return Some(full);
                    }
                }
            }
        } else if is_exec(&p) {
            return Some(p);
        }
    }
    None
}

fn is_exec(p: &Path) -> bool {
    fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

fn run_cli_first_line(path: &Path, arg: &str) -> Option<String> {
    let out = run_capture(&path.display().to_string(), &[arg], Duration::from_millis(300))?;
    let line = out.lines().next().unwrap_or("").trim().to_string();
    if line.is_empty() { None } else { Some(line) }
}

fn short_version(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    for p in ["KernelSU", "SukiSU", "ZALDSu", "FinaSU", "APatch", "Magisk"] {
        if let Some(rest) = s.strip_prefix(p) {
            s = rest.trim_start_matches([' ', 'v', '-']).to_string();
            break;
        }
    }
    s.chars().take(32).collect()
}

/// 纯函数：给定探测结果，输出固定的展示串。单测直接喂矩阵。
pub fn detect_root_manager(p: &RootProbe) -> String {
    let pkgs = p.packages.to_ascii_lowercase();
    let kv = p.ksud.as_deref().unwrap_or("").to_ascii_lowercase();
    let ver = p.ksud.as_deref().map(short_version).filter(|v| !v.is_empty());
    let name_ver = |name: &str, v: &Option<String>| match v {
        Some(v) => format!("{name} ({v})"),
        None => name.to_string(),
    };

    if p.zaldsu_marker || kv.contains("zaldsu") || pkgs.contains("zaldsu") {
        return name_ver("ZALDSu", &ver);
    }
    if kv.contains("finasu") || pkgs.contains("finasu") {
        return name_ver("FinaSU", &ver);
    }
    if kv.contains("sukisu") || kv.contains("nova") || pkgs.contains("sukisu") || pkgs.contains("me.sukisu") {
        return name_ver("SukiSU", &ver);
    }
    if kv.contains("next") || kv.contains("ksun") || pkgs.contains("ksunext") || pkgs.contains("rifsxd.ksunext") {
        return name_ver("KernelSU Next", &ver);
    }
    if p.ksud.is_some() || p.has_ksu_dir || pkgs.contains("me.weishu.kernelsu") {
        return match ver {
            Some(v) => format!("KernelSU ({v})"),
            None => "KernelSU(no-cli)".to_string(),
        };
    }
    if p.apd.is_some() || p.has_ap_dir {
        return match p.apd.as_deref().map(short_version) {
            Some(v) if !v.is_empty() => format!("APatch ({v})"),
            _ => "APatch(no-cli)".to_string(),
        };
    }
    if p.magisk.is_some() || p.has_magisk_dir {
        return match p.magisk.as_deref().map(short_version) {
            Some(v) if !v.is_empty() => format!("Magisk ({v})"),
            _ => "Magisk(no-cli)".to_string(),
        };
    }
    "none".to_string()
}

// ---------------- 日志策略 / 裁剪 ----------------

struct Policy {
    diag_keep: usize,
    max_kb: String,
    keep_backup: String,
    clean_on_boot: String,
    expand: bool,
}

impl Policy {
    fn load(vardir: &Path) -> Self {
        let mut p = Self {
            diag_keep: 5,
            max_kb: "256".into(),
            keep_backup: "0".into(),
            clean_on_boot: "0".into(),
            expand: vardir.join("expand_external_scope.flag").exists(),
        };
        let Ok(text) = fs::read_to_string(vardir.join("log_policy.conf")) else { return p };
        let get = |key: &str| -> Option<String> {
            text.lines()
                .find_map(|l| l.strip_prefix(&format!("{key}=")).map(|v| v.trim().trim_end_matches('\r').to_string()))
        };
        if let Some(v) = get("diag_keep") {
            if ["3", "5", "10"].contains(&v.as_str()) {
                p.diag_keep = v.parse().unwrap_or(5);
            }
        }
        if let Some(v) = get("max_kb") {
            if ["0", "128", "256", "512"].contains(&v.as_str()) {
                p.max_kb = v;
            }
        }
        if let Some(v) = get("keep_backup") {
            if ["0", "1"].contains(&v.as_str()) {
                p.keep_backup = v;
            }
        }
        if let Some(v) = get("clean_on_boot") {
            p.clean_on_boot = if v == "1" { "1".into() } else { "0".into() };
        }
        p
    }

    fn write_flags(&self, d: &mut String, o: &DiagOptions) {
        let flag = |p: PathBuf| if p.exists() { "exists" } else { "absent" };
        d.push_str(&format!("use_system_linker={}\n", flag(o.vardir.join("use_system_linker.flag"))));
        d.push_str(&format!("force_uprobe={}\n", flag(o.vardir.join("force_uprobe.flag"))));
        d.push_str(&format!("expand_external_scope={}\n", if self.expand { 1 } else { 0 }));
        d.push_str(&format!("log_max_kb={}\n", self.max_kb));
        d.push_str(&format!("log_keep_backup={}\n", self.keep_backup));
        d.push_str(&format!("log_clean_on_boot={}\n", self.clean_on_boot));
        d.push_str(&format!("diag_keep={}\n", self.diag_keep));
    }
}

/// 兼容新旧两套命名，按 mtime 倒序保留最新 `keep` 份。
pub fn prune_diag(outdir: &Path, keep: usize) {
    let Ok(rd) = fs::read_dir(outdir) else { return };
    let mut files: Vec<(SystemTime, PathBuf)> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let hit = (name.ends_with(".zip") || name.ends_with(".txt"))
                && (name.contains("诊断包-") || name.starts_with("ZLoader-Vega-diag-"));
            if !hit {
                return None;
            }
            let mtime = e.metadata().ok()?.modified().ok()?;
            Some((mtime, e.path()))
        })
        .collect();
    files.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in files.into_iter().skip(keep) {
        let _ = fs::remove_file(path);
    }
}

// ---------------- 小工具 ----------------

fn read_trim(path: &Path) -> String {
    fs::read_to_string(path).map(|s| s.trim().to_string()).unwrap_or_default()
}

fn read_state(vardir: &Path, key: &str) -> Option<String> {
    let text = fs::read_to_string(vardir.join("runtime_state")).ok()?;
    let prefix = format!("{key}=");
    text.lines()
        .find(|l| l.starts_with(&prefix))
        .map(|l| l[prefix.len()..].trim_end_matches('\r').to_string())
}

fn selinux_mode() -> String {
    match fs::read_to_string("/sys/fs/selinux/enforce") {
        Ok(v) => match v.trim() {
            "1" => "Enforcing".into(),
            "0" => "Permissive".into(),
            _ => "(unknown)".into(),
        },
        Err(_) => {
            if Path::new("/sys/fs/selinux").exists() {
                "(unknown)".into()
            } else {
                "Disabled".into()
            }
        }
    }
}

/// 返回 (sysname, nodename, release, "uname -a" 风格串)。
fn uname() -> (String, String, String, String) {
    unsafe {
        let mut u: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut u) != 0 {
            return (String::new(), String::new(), "(unknown)".into(), String::new());
        }
        let s = |p: *const libc::c_char| CStr::from_ptr(p).to_string_lossy().to_string();
        let sys = s(u.sysname.as_ptr());
        let node = s(u.nodename.as_ptr());
        let rel = s(u.release.as_ptr());
        let ver = s(u.version.as_ptr());
        let mach = s(u.machine.as_ptr());
        let all = format!("{sys} {node} {rel} {ver} {mach}");
        (sys, node, rel, all)
    }
}

#[cfg(target_os = "android")]
fn prop(name: &str) -> String {
    extern "C" {
        fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> libc::c_int;
    }
    let Ok(cname) = CString::new(name) else { return String::new() };
    let mut buf = [0 as libc::c_char; 256];
    let n = unsafe { __system_property_get(cname.as_ptr(), buf.as_mut_ptr()) };
    if n <= 0 {
        return String::new();
    }
    unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().trim().to_string()
}

#[cfg(not(target_os = "android"))]
fn prop(_name: &str) -> String { String::new() }

fn prop_first(keys: &[&str]) -> String {
    for k in keys {
        let v = prop(k);
        if !v.is_empty() {
            return v;
        }
    }
    String::new()
}

/// 与旧 shell 的 `tr ' /\\:*?"<>|' '-----------'` + 折叠 + 截断 48 一致。
pub fn sanitize_model_label(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        match ch {
            '\t' | '\r' | '\n' => {}
            ' ' | '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => {
                if !out.ends_with('-') {
                    out.push('-');
                }
            }
            c => out.push(c),
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    let cut: String = trimmed.chars().take(48).collect();
    if cut.is_empty() { "UnknownDevice".to_string() } else { cut }
}

fn now_epoch() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn local_tm(epoch: i64) -> libc::tm {
    unsafe {
        let t = epoch as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        tm
    }
}

/// `%Y%m%d-%H%M%S`，本地时区，与旧 `date` 一致。
pub fn stamp_filename() -> String {
    let tm = local_tm(now_epoch());
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

fn stamp_human() -> String {
    let tm = local_tm(now_epoch());
    let off = tm.tm_gmtoff;
    let sign = if off < 0 { '-' } else { '+' };
    let abs = off.abs();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {}{:02}{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        sign,
        abs / 3600,
        (abs % 3600) / 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    struct TempRoot(PathBuf);
    impl TempRoot {
        fn new(tag: &str) -> Self {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "zl-diag-{tag}-{}-{}",
                std::process::id(),
                SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path { &self.0 }
    }
    impl Drop for TempRoot {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    fn touch(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn opts(root: &TempRoot) -> DiagOptions {
        DiagOptions {
            vardir: root.path().join("var"),
            moddir: root.path().join("mod"),
            modroot: root.path().join("modules"),
            outdir: root.path().join("out"),
            packages: root.path().join("packages.list"),
            proc_root: root.path().join("proc"),
            dmesg_cmd: "none".into(),
            framework_log_dir: root.path().join("lspd-log"),
            vector_log: root.path().join("zloader-vector.log"),
            logcat_cmd: "none".into(),
        }
    }

    fn seed(o: &DiagOptions) {
        fs::create_dir_all(&o.vardir).unwrap();
        fs::create_dir_all(&o.modroot).unwrap();
        fs::create_dir_all(&o.proc_root).unwrap();
        touch(&o.moddir.join("module.prop"), b"name=ZLoader-Vega\nversion=v0.5.8\n");
        touch(&o.moddir.join("bin/zloader"), b"x");
        touch(&o.moddir.join("sepolicy.rule"), b"# empty\n");
        touch(&o.vardir.join("runtime_state"), b"version=v0.5.8\ninject_p50_us=8123\ninject_p95_us=20111\ncrash_count=0\n");
        touch(&o.vardir.join("allow.list"), b"uid:1000\n# c\n*mark\n");
        touch(&o.vardir.join("enabled_modules.list"), b"alpha\n");
        touch(&o.modroot.join("alpha/module.prop"), b"name=Alpha|Mod\nversion=1.2\n");
        touch(&o.modroot.join("alpha/zygisk/arm64-v8a.so"), b"x");
        touch(&o.modroot.join("alpha/disable"), b"");
        touch(&o.modroot.join("beta/module.prop"), b"name=Beta\nversion=2.0\n");
        touch(&o.packages, b"org.matrix.vector.manager 10123 0 /data/user/0/x default:targetSdkVersion=34 none 0 1\n");
        touch(&o.proc_root.join("mounts"), b"/dev/block/x /sys/fs/bpf bpf rw 0 0\n/dev/block/y /sys/kernel/debug debugfs rw 0 0\n");
        touch(&o.vardir.join("inject.log"), b"boot ok\nprivate ELF load ok: a maps=10 reloc=2 map=3 init=4 total=19\nERROR boom zloader\n");
        touch(&o.vardir.join("companion.log"), b"companion boot ok\n");
        touch(&o.vardir.join("compat_check.log"), b"compat check ok\n");
        touch(&o.vardir.join("zloader.out"), b"zloader out ok\n");
        touch(&o.vardir.join("seed.log"), b"seed ok\n");
        touch(&o.vardir.join("recent_events.jsonl"), b"{\"kind\":\"boot\"}\n");
        touch(&o.vector_log, b"vector log ok\n");
    }

    fn unzip_map(path: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
        let bytes = fs::read(path).unwrap();
        unzip_entries(&bytes)
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>()
    }

    fn unzip_entries(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let mut off = 0usize;
        while off + 30 <= bytes.len()
            && u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) == 0x0403_4b50
        {
            let flags = u16::from_le_bytes(bytes[off + 6..off + 8].try_into().unwrap());
            assert_eq!(flags & 0x0800, 0x0800, "UTF-8 flag");
            let method = u16::from_le_bytes(bytes[off + 8..off + 10].try_into().unwrap());
            let crc = u32::from_le_bytes(bytes[off + 14..off + 18].try_into().unwrap());
            let comp_size = u32::from_le_bytes(bytes[off + 18..off + 22].try_into().unwrap()) as usize;
            let uncomp_size = u32::from_le_bytes(bytes[off + 22..off + 26].try_into().unwrap()) as usize;
            let nlen = u16::from_le_bytes(bytes[off + 26..off + 28].try_into().unwrap()) as usize;
            let elen = u16::from_le_bytes(bytes[off + 28..off + 30].try_into().unwrap()) as usize;
            let name = String::from_utf8(bytes[off + 30..off + 30 + nlen].to_vec()).unwrap();
            let start = off + 30 + nlen + elen;
            let body = &bytes[start..start + comp_size];
            let data = match method {
                0 => body.to_vec(),
                8 => {
                    let mut d = flate2::read::DeflateDecoder::new(body);
                    let mut v = Vec::new();
                    d.read_to_end(&mut v).unwrap();
                    v
                }
                other => panic!("unexpected zip method {other}"),
            };
            assert_eq!(data.len(), uncomp_size);
            assert_eq!(crc32(&data), crc, "crc mismatch for {name}");
            out.push((name, data));
            off = start + comp_size;
        }
        assert_eq!(
            u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()),
            0x0201_4b50,
            "central directory signature"
        );
        let tail = &bytes[bytes.len() - 22..];
        assert_eq!(
            u32::from_le_bytes(tail[0..4].try_into().unwrap()),
            0x0605_4b50,
            "EOCD signature"
        );
        out
    }

    #[test]
    fn diag_full_package_has_all_sections_and_protocol() {
        let root = TempRoot::new("full");
        let o = opts(&root);
        seed(&o);
        let out = run_diag(&o).unwrap();
        let map = unzip_map(&out.out);
        let text = String::from_utf8(map.get("00_summary.txt").expect("00_summary.txt").clone()).unwrap();
        for s in SECTIONS {
            assert!(text.contains(&format!("=== {s} ===")), "缺少 section {s}");
        }
        for entry in [
            "00_summary.txt",
            "logs/companion.log",
            "logs/compat_check.log",
            "logs/inject.log",
            "logs/zloader-vector.log",
            "logs/zloader.out",
            "logs/seed.log",
            "logs/recent_events.jsonl",
            "system/dmesg.txt",
            "system/logcat_filtered.txt",
        ] {
            assert!(map.contains_key(entry), "ZIP 缺少条目 {entry}");
        }
        assert_eq!(String::from_utf8_lossy(map.get("logs/companion.log").unwrap()), "companion boot ok\n");
        assert_eq!(String::from_utf8_lossy(map.get("logs/compat_check.log").unwrap()), "compat check ok\n");
        assert!(text.contains("id=alpha|name=Alpha/Mod|ver=1.2|disabled=1|zygisk=1"), "module_inventory 行不符");
        assert!(text.contains("id=beta|name=Beta|ver=2.0|disabled=0|zygisk=0"));
        assert_eq!(out.summary.len(), 8, "摘要行数变了要同步这里：契约/状态/分区各一行");
        assert!(out.summary.iter().any(|l| l.contains("provider=ZLoader code")
            && l.contains("compat_abi=zygisk_v1_to_v5") && l.contains("zn_api=v4")));
        assert!(out.summary.iter().all(|l| l.starts_with("DIAG_SUM|")));
        assert!(out.ok_line.starts_with("DIAG_OK|"));
        assert!(out.ok_line.ends_with(&out.model));
        assert_eq!(out.size, fs::metadata(&out.out).unwrap().len());
        let mode = fs::metadata(&out.out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let name = out.out.file_name().unwrap().to_string_lossy().to_string();
        assert!(name.ends_with(".zip") && name.starts_with("ZLoader-Vega-diag-"), "name={name}");
        assert!(out.summary.last().unwrap().contains(&name));
        assert!(out.ok_line.contains(".zip|"));
    }

    #[test]
    fn diag_model_label_sanitizes_and_truncates() {
        assert_eq!(sanitize_model_label("RMX5060"), "RMX5060");
        assert_eq!(sanitize_model_label("My / Phone:*?\"<>|\\\t\n"), "My-Phone");
        assert_eq!(sanitize_model_label("---"), "UnknownDevice");
        let long = "A".repeat(80);
        assert_eq!(sanitize_model_label(&long).chars().count(), 48);
    }

    #[test]
    fn diag_prunes_to_keep_and_matches_both_names() {
        let root = TempRoot::new("prune");
        let dir = root.path().join("out");
        fs::create_dir_all(&dir).unwrap();
        let now = SystemTime::now();
        for i in 0..5 {
            let p = dir.join(format!("ZLoader-Vega-diag-RMX5060-2026010{i}-000000.zip"));
            fs::write(&p, b"x").unwrap();
            let t = now - Duration::from_secs((10 - i) as u64 * 60);
            let _ = filetime_set(&p, t);
        }
        let legacy = dir.join("RMX5060诊断包-20260109-000000.txt");
        fs::write(&legacy, b"x").unwrap();
        let _ = filetime_set(&legacy, now - Duration::from_secs(60));
        fs::write(dir.join("unrelated.txt"), b"x").unwrap();
        fs::write(dir.join("unrelated.zip"), b"x").unwrap();
        prune_diag(&dir, 3);
        let left: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        let diag = left.iter().filter(|n| n.contains("诊断包-") || n.starts_with("ZLoader-Vega-diag-")).count();
        assert_eq!(diag, 3, "应保留 3 份，实际 {left:?}");
        assert!(left.contains(&"unrelated.txt".to_string()));
        assert!(left.contains(&"unrelated.zip".to_string()));
        assert!(left.contains(&"RMX5060诊断包-20260109-000000.txt".to_string()));
    }

    fn filetime_set(path: &Path, t: SystemTime) -> std::io::Result<()> {
        let d = t.duration_since(UNIX_EPOCH).unwrap();
        let times = [
            libc::timespec { tv_sec: d.as_secs() as libc::time_t, tv_nsec: d.subsec_nanos() as i64 },
            libc::timespec { tv_sec: d.as_secs() as libc::time_t, tv_nsec: d.subsec_nanos() as i64 },
        ];
        let c = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) };
        if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }

    #[test]
    fn diag_root_manager_variant_matrix() {
        let base = RootProbe { ksud: Some("KernelSU 11575".into()), ..Default::default() };
        assert_eq!(detect_root_manager(&base), "KernelSU (11575)");
        assert_eq!(detect_root_manager(&RootProbe { has_ksu_dir: true, ..Default::default() }), "KernelSU(no-cli)");
        assert_eq!(
            detect_root_manager(&RootProbe { ksud: Some("KernelSU 11575".into()), zaldsu_marker: true, ..Default::default() }),
            "ZALDSu (11575)"
        );
        assert_eq!(
            detect_root_manager(&RootProbe { ksud: Some("FinaSU 12".into()), ..Default::default() }),
            "FinaSU (12)"
        );
        assert_eq!(
            detect_root_manager(&RootProbe { ksud: Some("SukiSU-Ultra 3.1".into()), ..Default::default() }),
            "SukiSU (Ultra 3.1)"
        );
        assert_eq!(
            detect_root_manager(&RootProbe { packages: "rifsxd.ksunext 1 0\n".into(), ..Default::default() }),
            "KernelSU Next"
        );
        assert_eq!(
            detect_root_manager(&RootProbe { apd: Some("APatch 0.10".into()), ..Default::default() }),
            "APatch (0.10)"
        );
        assert_eq!(
            detect_root_manager(&RootProbe { magisk: Some("27.0:MAGISK".into()), ..Default::default() }),
            "Magisk (27.0:MAGISK)"
        );
        assert_eq!(detect_root_manager(&RootProbe::default()), "none");
    }

    #[test]
    fn diag_tail_reads_last_lines_and_critical_hits() {
        let root = TempRoot::new("tail");
        let p = root.path().join("big.log");
        let mut text = String::new();
        for i in 0..500 {
            text.push_str(&format!("line-{i}\n"));
        }
        text.push_str("ERROR tail-hit\n");
        fs::write(&p, text).unwrap();
        let lines = tail_lines(&p, 3).unwrap();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "line-498");
        assert_eq!(lines[1], "line-499");
        assert_eq!(lines[2], "ERROR tail-hit");
    }

    #[test]
    fn diag_perf_telemetry_extracts_fields() {
        let root = TempRoot::new("perf");
        let o = opts(&root);
        seed(&o);
        let out = run_diag(&o).unwrap();
        let map = unzip_map(&out.out);
        let text = String::from_utf8(map.get("00_summary.txt").unwrap().clone()).unwrap();
        assert!(text.contains("inject_p50_us=8123"));
        assert!(text.contains("inject_p95_us=20111"));
        assert!(text.contains("private ELF load ok: a maps=10"));
        assert!(text.contains("diag_elapsed_ms="));
    }

    #[test]
    fn diag_inject_log_keeps_head_and_tail_when_large() {
        let root = TempRoot::new("inject");
        let o = opts(&root);
        seed(&o);
        let mut big = String::new();
        for i in 0..12_000 {
            if i == 0 {
                big.push_str("HEAD-MARKER-boot\n");
            } else if i == 11_999 {
                big.push_str("TAIL-MARKER-end\n");
            } else if i == 6_000 {
                big.push_str("MIDDLE-MARKER-drop\n");
            } else {
                big.push_str(&format!("line-{i:05}-{}\n", "x".repeat(100)));
            }
        }
        assert!(big.len() > 1024 * 1024);
        fs::write(o.vardir.join("inject.log"), big).unwrap();
        let out = run_diag(&o).unwrap();
        let map = unzip_map(&out.out);
        let inject = String::from_utf8_lossy(map.get("logs/inject.log").unwrap()).to_string();
        assert!(inject.contains("HEAD-MARKER-boot"), "头部保留");
        assert!(inject.contains("TAIL-MARKER-end"), "尾部保留");
        assert!(!inject.contains("MIDDLE-MARKER-drop"), "中段应被截断");
        assert!(inject.contains("truncated"));
    }

    #[test]
    fn diag_large_log_capped_and_framework_latest_only() {
        let root = TempRoot::new("caps");
        let o = opts(&root);
        seed(&o);
        let mut big = String::from("COMPANION-HEAD-MARKER\n");
        for i in 0..9_000 {
            big.push_str(&format!("pad-{i:05}-{}\n", "y".repeat(60)));
        }
        big.push_str("COMPANION-TAIL-MARKER\n");
        assert!(big.len() > DIAG_LOG_CAP);
        fs::write(o.vardir.join("companion.log"), &big).unwrap();

        fs::create_dir_all(&o.framework_log_dir).unwrap();
        let old_v = o.framework_log_dir.join("verbose_old.log");
        let new_v = o.framework_log_dir.join("verbose_new.log");
        let old_m = o.framework_log_dir.join("modules_old.log");
        let new_m = o.framework_log_dir.join("modules_new.log");
        fs::write(&old_v, b"OLD-VERBOSE").unwrap();
        fs::write(&new_v, b"NEW-VERBOSE").unwrap();
        fs::write(&old_m, b"OLD-MODULES").unwrap();
        fs::write(&new_m, b"NEW-MODULES").unwrap();
        let now = SystemTime::now();
        filetime_set(&old_v, now - Duration::from_secs(300)).unwrap();
        filetime_set(&new_v, now - Duration::from_secs(30)).unwrap();
        filetime_set(&old_m, now - Duration::from_secs(240)).unwrap();
        filetime_set(&new_m, now - Duration::from_secs(20)).unwrap();

        let out = run_diag(&o).unwrap();
        let map = unzip_map(&out.out);
        let comp = map.get("logs/companion.log").unwrap();
        assert!(comp.len() <= DIAG_LOG_CAP, "capped len {}", comp.len());
        let ctext = String::from_utf8_lossy(comp);
        assert!(ctext.contains("COMPANION-HEAD-MARKER"));
        assert!(ctext.contains("COMPANION-TAIL-MARKER"));
        assert!(!ctext.contains("pad-04500-"), "中段应被截断");
        assert_eq!(String::from_utf8_lossy(map.get("framework/verbose_new.log").unwrap()), "NEW-VERBOSE");
        assert_eq!(String::from_utf8_lossy(map.get("framework/modules_new.log").unwrap()), "NEW-MODULES");
        assert!(!map.contains_key("framework/verbose_old.log"));
        assert!(!map.contains_key("framework/modules_old.log"));
    }

    #[test]
    fn diag_logcat_filter_keeps_target_keywords_only() {
        let raw = "01-01 00:00:00.000 I/ActivityManager: zloader boot\n\
01-01 00:00:00.001 D/Other: unrelated line\n\
01-01 00:00:00.002 W/SystemServer: system_server ready\n\
01-01 00:00:00.003 E/AndroidRuntime: FATAL EXCEPTION\n\
01-01 00:00:00.004 D/DEBUG: debug marker\n";
        let filtered = filter_logcat(raw);
        assert!(filtered.contains("zloader boot"));
        assert!(filtered.contains("system_server ready"));
        assert!(filtered.contains("AndroidRuntime"));
        assert!(filtered.contains("debug marker"));
        assert!(!filtered.contains("unrelated line"));
    }
}
