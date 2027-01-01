//! `zloader --webui-json <action>`：WebUI 的纯 Rust 数据后端。
//!
//! 所有输出都是紧凑、严格转义的 JSON（不依赖 serde），单次调用直接读文件，
//! 不再让 WebView 里的 JS 去拼 shell 管道。写操作全部临时文件 + rename 原子落盘。
//!
//! 动作：
//!   status                                  运行态摘要（runtime_state + pid/rss + 三分区计数）
//!   modules                                 已启用/已配置模块 + 作用域清单 + 预设来源
//!   apps                                    已安装应用（单次读 /data/system/packages.list）
//!   set-scope <mod_id> <json>               {"entries":[...]} 原子写 scopes/<id>.list
//!   apply-preset <mod_id>                   用模块自带 META-INF/xposed/scope.list 覆盖
//!   repair-early-boot                       清早启动漏注/隔离残留标记

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FLAG: &str = "--webui-json";

// ---------------- 纯函数（Prop-D 属性测试直接复用） ----------------

/// JSON 字符串转义：引号、反斜杠、全部控制字符（含 0x00-0x1f），非 ASCII 原样 UTF-8。
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn jstr(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

/// module_id 白名单：1..=64 字节，仅 [A-Za-z0-9._-]，不得为 `.`/`..`，不得含路径分隔符。
pub fn valid_module_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 || id == "." || id == ".." {
        return false;
    }
    id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// 包名白名单：点分 Java 包名，段 [A-Za-z_][A-Za-z0-9_]*，总长 ≤ 128。
pub fn valid_pkg(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.len() > 128 {
        return false;
    }
    pkg.split('.').all(|seg| {
        let mut it = seg.bytes();
        match it.next() {
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => {}
            _ => return false,
        }
        it.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

/// 合法 uid 条目：`uid:<正整数>`，拒绝 0 与前导零。
pub fn valid_uid_entry(entry: &str) -> bool {
    match entry.strip_prefix("uid:") {
        Some(n) => !n.is_empty() && n.len() <= 7 && !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

pub fn is_media_provider(pkg: &str) -> bool {
    matches!(pkg, "com.android.providers.media.module" | "com.google.android.providers.media.module" | "com.android.providers.media")
}

/// 作用域条目归一化：`system_server`/`uid:1000` → `uid:1000`；其它保持原样。
/// 返回 None 表示非法条目（调用方丢弃并计数）。
pub fn normalize_entry(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    match t {
        "*" | "@none" => Some(t.to_string()),
        "system_server" | "uid:1000" => Some("uid:1000".to_string()),
        _ if valid_pkg(t) => Some(t.to_string()),
        _ if valid_uid_entry(t) => Some(t.to_string()),
        _ => None,
    }
}

/// 解析 `.list` 文本为去重后的有序条目（保持首次出现顺序）。
pub fn parse_scope_list(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(n) = normalize_entry(line) {
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

pub fn render_scope_list(entries: &[String]) -> String {
    let mut s = String::new();
    for e in entries {
        s.push_str(e);
        s.push('\n');
    }
    s
}

/// 条目所属分区徽标。
pub fn zone_of_entry(entry: &str) -> &'static str {
    match entry {
        "uid:1000" | "system_server" => "CoreSystem",
        "*" => "All",
        e if is_media_provider(e) => "MediaFuse",
        _ => "App",
    }
}

/// 模块主分区：任一 CoreSystem 条目 → CoreSystem；否则任一 MediaFuse → MediaFuse；否则 App。
pub fn module_zone(entries: &[String]) -> &'static str {
    if entries.iter().any(|e| zone_of_entry(e) == "CoreSystem") {
        "CoreSystem"
    } else if entries.iter().any(|e| zone_of_entry(e) == "MediaFuse") {
        "MediaFuse"
    } else {
        "App"
    }
}

/// 来源判定：与模块预设集合完全相同 → `scope.list`；空/通配 → `auto`；否则 `manual`。
pub fn scope_source(entries: &[String], preset: &[String]) -> &'static str {
    if entries.is_empty() {
        return "auto";
    }
    if entries.iter().any(|e| e == "*" || e == "@none") {
        return "auto";
    }
    let mut a: Vec<&String> = entries.iter().collect();
    let mut b: Vec<&String> = preset.iter().collect();
    a.sort();
    b.sort();
    if !b.is_empty() && a == b {
        "scope.list"
    } else {
        "manual"
    }
}

/// 解析 `/data/system/packages.list`：`pkg uid debug dataDir seinfo [gids...]`。
/// 返回 (pkg, uid, is_system)；uid < 10000 视为系统应用。
pub fn parse_packages_list(text: &str) -> Vec<(String, i64, bool)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(pkg), Some(uid_s)) = (it.next(), it.next()) else { continue };
        if !valid_pkg(pkg) {
            continue;
        }
        let Ok(uid) = uid_s.parse::<i64>() else { continue };
        out.push((pkg.to_string(), uid, uid < 10000));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

// ---------------- 运行时路径 ----------------
fn vardir() -> PathBuf {
    PathBuf::from(
        std::env::var("ZLOADER_VARDIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "/data/adb/zloader-vector".to_string()),
    )
}

fn module_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(env_root) = std::env::var("ZLOADER_MODULES_DIR") {
        let env_root = env_root.trim();
        if !env_root.is_empty() {
            roots.push(PathBuf::from(env_root));
        }
    }
    roots.push(PathBuf::from("/data/adb/modules"));
    roots.push(PathBuf::from("/data/adb/modules_update"));
    roots
}

fn module_dirs(id: &str) -> Vec<PathBuf> {
    module_roots().into_iter().map(|r| r.join(id)).collect()
}


fn prop_value(text: &str, key: &str) -> String {
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                return v.trim().to_string();
            }
        }
    }
    String::new()
}

fn module_preset(id: &str) -> Option<Vec<String>> {
    for dir in module_dirs(id) {
        for rel in ["META-INF/xposed/scope.list", "config/scopes/scope.list"] {
            if let Ok(t) = fs::read_to_string(dir.join(rel)) {
                return Some(parse_scope_list(&t));
            }
        }
    }
    None
}

fn module_name(id: &str) -> String {
    for dir in module_dirs(id) {
        if let Ok(prop) = fs::read_to_string(dir.join("module.prop")) {
            let name = prop_value(&prop, "name");
            if !name.is_empty() {
                return name;
            }
        }
    }
    id.to_string()
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("no parent dir")?;
    fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let tmp = dir.join(format!(".{}.tmp.{}", path.file_name().and_then(|s| s.to_str()).unwrap_or("f"), std::process::id()));
    {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(data).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))
}

fn read_kv_map(path: &Path) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    if let Ok(t) = fs::read_to_string(path) {
        for line in t.lines() {
            if let Some((k, v)) = line.split_once('=') {
                m.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    m
}

fn epoch() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn read_rss_kb(pid: i64) -> Option<i64> {
    let statm = fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
    let rss_pages: i64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(rss_pages * 4)
}

fn num_or(map: &BTreeMap<String, String>, key: &str, default: i64) -> i64 {
    map.get(key).and_then(|v| v.parse::<i64>().ok()).unwrap_or(default)
}

// ---------------- 各动作 ----------------
fn module_prop_text(vd: &Path) -> String {
    let mut cands: Vec<PathBuf> = Vec::new();
    if let Ok(m) = std::env::var("ZLOADER_MODDIR") {
        if !m.trim().is_empty() {
            cands.push(PathBuf::from(m).join("module.prop"));
        }
    }
    cands.push(PathBuf::from("/data/adb/modules/zloader_core/module.prop"));
    cands.push(PathBuf::from("/data/adb/modules_update/zloader_core/module.prop"));
    cands.push(PathBuf::from("/data/adb/modules/zloader/module.prop"));
    cands.push(vd.join("module.prop"));
    for p in cands {
        if let Ok(t) = fs::read_to_string(&p) {
            if !t.trim().is_empty() { return t; }
        }
    }
    String::new()
}

fn status_version(vd: &Path, st: &BTreeMap<String, String>) -> String {
    let pv = prop_value(&module_prop_text(vd), "version");
    if !pv.is_empty() { return pv; }
    let sv = st.get("version").cloned().unwrap_or_default();
    if !sv.is_empty() { sv } else { crate::ZL_VERSION.to_string() }
}

fn status_version_code(vd: &Path, st: &BTreeMap<String, String>) -> String {
    let pvc = prop_value(&module_prop_text(vd), "versionCode");
    if !pvc.is_empty() { return pvc; }
    st.get("version_code").cloned().filter(|v| !v.is_empty()).unwrap_or_else(|| "605".to_string())
}

fn packages_list_path(vd: &Path) -> PathBuf {
    if let Ok(v) = std::env::var("ZLOADER_PACKAGES_LIST") {
        if !v.trim().is_empty() { return PathBuf::from(v); }
    }
    let local = vd.join("packages.list");
    if local.is_file() { local } else { PathBuf::from("/data/system/packages.list") }
}

fn app_label_map(vd: &Path) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for name in ["app_labels.list", "app_labels.conf", "app_labels.txt"] {
        if let Ok(t) = fs::read_to_string(vd.join(name)) {
            for line in t.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') { continue; }
                if let Some((k, v)) = line.split_once('=') {
                    let k = k.trim();
                    let v = v.trim();
                    if !k.is_empty() && !v.is_empty() {
                        m.insert(k.to_string(), v.to_string());
                    }
                }
            }
        }
    }
    m
}

/// T6：后端不再返回硬编码中文名；系统应用统一返回包名 + 稳定 i18nKey，
/// 由 WebUI 四语言字典按当前语言渲染，en/ja/zh-TW 下 0 处简体中文残留。
pub fn app_display_i18n_key(pkg: &str) -> Option<&'static str> {
    match pkg {
        "system_server" => Some("app_system_server"),
        "com.android.systemui" => Some("app_systemui"),
        "com.android.settings" => Some("app_settings"),
        "com.android.providers.media.module" | "com.google.android.providers.media.module" | "com.android.providers.media" => Some("app_media_storage"),
        "com.android.shell" => Some("app_shell"),
        "com.android.phone" => Some("app_phone"),
        "com.android.bluetooth" => Some("app_bluetooth"),
        "com.android.nfc" => Some("app_nfc"),
        _ => None,
    }
}

pub fn known_app_label(pkg: &str) -> String {
    pkg.to_string()
}

/// 模块分类标签：TEE / HMA / FuseHide / Core / App（前后端共同使用同一枚举值）。
pub fn module_category(id: &str, name: &str) -> &'static str {
    common::zn_manifest::classify_zn_module(id, name).as_str()
}

fn debug_visible(vd: &Path) -> bool {
    ["debug.visible.flag", "debug_visible.flag", "debugVisible.flag"].iter()
        .any(|n| vd.join(n).exists())
}

fn normalize_umount_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "global" | "default" => "default",
        "custom" | "whitelist" => "whitelist",
        _ => "off",
    }
}

/// 对外三态名（off/default/whitelist）映射到 monitor 现有 umount.mode 存储值。
fn umount_mode_file_value(mode: &str) -> Option<&'static str> {
    match mode {
        "off" => Some("off"),
        "default" => Some("global"),
        "whitelist" => Some("custom"),
        _ => None,
    }
}

/// T1：卸载后端显式配置（auto / force_ns_cache / susfs_only）。
pub fn normalize_umount_backend(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" | "default" => Some("auto"),
        "force_ns_cache" | "ns_cache" | "userns" => Some("force_ns_cache"),
        "susfs_only" | "susfs" | "kernel" => Some("susfs_only"),
        _ => None,
    }
}

pub fn umount_backend_from_dir(vd: &Path) -> &'static str {
    if let Ok(t) = fs::read_to_string(vd.join("umount.backend")) {
        if let Some(v) = normalize_umount_backend(&t) {
            return v;
        }
    }
    if let Ok(t) = fs::read_to_string(vd.join("runtime_state")) {
        for line in t.lines() {
            if let Some(v) = line.trim().strip_prefix("umount_backend=") {
                if let Some(n) = normalize_umount_backend(v) {
                    return n;
                }
            }
        }
    }
    "auto"
}

fn global_umount_mode(vd: &Path, st: &BTreeMap<String, String>) -> &'static str {
    if let Ok(t) = fs::read_to_string(vd.join("umount.mode")) {
        if !t.trim().is_empty() {
            return normalize_umount_mode(&t);
        }
    }
    normalize_umount_mode(st.get("umount_mode").map(|s| s.as_str()).unwrap_or("off"))
}

fn engine_mode(vd: &Path) -> &'static str {
    if flag_on(vd, "force_uprobe") || flag_on(vd, "use_uprobe") {
        "uprobe"
    } else if flag_on(vd, "use_tracepoint") {
        "tracepoint"
    } else {
        "auto"
    }
}

fn json_str_array(items: &[String]) -> String {
    format!("[{}]", items.iter().map(|s| jstr(s)).collect::<Vec<_>>().join(","))
}

/// v0.6.2-r4 P0-3：统一从 `$ZLOADER_VARDIR`（即 vd）读取协议状态，
/// 优先 `ksu_protocol.state`，再回退 `runtime_state` 的 `ksu_protocol=`。
pub(crate) fn read_ksu_protocol_state(vd: &Path) -> String {
    if let Ok(text) = fs::read_to_string(vd.join("ksu_protocol.state")) {
        for line in text.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("protocol=") {
                let v = v.trim();
                if !v.is_empty() {
                    return v.to_string();
                }
            }
        }
    }
    if let Ok(text) = fs::read_to_string(vd.join("runtime_state")) {
        for line in text.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("ksu_protocol=") {
                let v = v.trim();
                if !v.is_empty() {
                    return v.to_string();
                }
            }
        }
    }
    "unknown".to_string()
}

fn read_u64_file(path: &Path) -> u64 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().split_whitespace().next().and_then(|v| v.parse::<u64>().ok()))
        .unwrap_or(0)
}

fn read_isolated_skip_count(vd: &Path, st: &BTreeMap<String, String>) -> u64 {
    // 优先读守护进程写入的持久化计数文件（跨进程立即可见），其次 runtime_state。
    let p = vd.join("isolated_skip_count.state");
    if p.is_file() {
        return read_u64_file(&p);
    }
    st.get("isolated_skip_count")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

fn read_env_probe_json(vd: &Path) -> String {
    let fallback = "{\"kernel\":\"unknown\",\"root_mode\":\"unknown\",\"compat_tier\":\"unknown\",\"support_32\":0}".to_string();
    let Some(text) = fs::read_to_string(vd.join("env_probe.json")).ok() else { return fallback };
    let t = text.trim();
    if t.is_empty() || t.len() > 4096 {
        return fallback;
    }
    match parse_json(t) {
        Ok(JVal::Obj(_)) => t.to_string(),
        _ => fallback,
    }
}


/// v0.6.5-134：把 module_status.state 中 `@event|module_lifecycle|...` 转写为
/// recent_events.jsonl 事件，字段含 module_id / pkg / pid / stage / reason。
fn sync_lifecycle_events_to_recent(vd: &std::path::Path) {
    let path = vd.join("module_status.state");
    let Ok(text) = fs::read_to_string(&path) else { return };
    let vd_s = vd.to_string_lossy();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("@event|module_lifecycle|") else { continue };
        let mut parts = rest.splitn(3, '|');
        let (Some(id), Some(reason), Some(detail)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let mut module_id = id.trim().to_string();
        let mut pkg = String::new();
        let mut pid = 0i32;
        let mut stage = String::new();
        for tok in detail.trim().split_whitespace() {
            if let Some(v) = tok.strip_prefix("module_id=") {
                if !v.is_empty() { module_id = v.to_string(); }
            } else if let Some(v) = tok.strip_prefix("pkg=") {
                pkg = v.to_string();
            } else if let Some(v) = tok.strip_prefix("pid=") {
                pid = v.parse().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("stage=") {
                stage = v.to_string();
            }
        }
        if module_id.is_empty() || stage.is_empty() || reason.trim().is_empty() {
            continue;
        }
        let uid = if pid > 0 { crate::monitor::proc_uid_for_event(pid) } else { 0 };
        crate::monitor::record_lifecycle_event_to(
            &vd_s,
            &module_id,
            &pkg,
            pid,
            uid,
            &stage,
            reason.trim(),
            detail.trim(),
        );
    }
}

fn action_status(vd: &Path) -> String {
    let started = std::time::Instant::now();
    let st = read_kv_map(&vd.join("runtime_state"));
    let get = |k: &str| st.get(k).cloned().unwrap_or_default();
    let pid = st.get("daemon_pid").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    let running = pid > 0;
    let rss_kb = if pid > 0 { read_rss_kb(pid).unwrap_or(0) } else { 0 };
    let p99 = num_or(&st, "inject_p99_us", 0);
    let qcnt = num_or(&st, "quarantined_count", 0);
    let raw_last_err = st
        .get("last_error")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            if qcnt <= 0 { return None; }
            fs::read_to_string(vd.join("quarantine.state"))
                .ok()
                .map(|s| s.trim().lines().next().unwrap_or("").trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    let last_err: String = raw_last_err.chars().take(400).collect();
    let last_err_json = jstr(&last_err);
    let webui_json_us = started.elapsed().as_micros();
    let allow = fs::read_to_string(vd.join("allow.list")).unwrap_or_default();
    let entries = common::scope::parse_scope_entries(&allow);
    let mut core = 0;
    let mut media = 0;
    let mut app = 0;
    for e in &entries {
        match zone_of_entry(e) {
            "CoreSystem" => core += 1,
            "MediaFuse" => media += 1,
            "App" => app += 1,
            _ => {}
        }
    }
    let missed = parse_missed_early_boot(vd);
    let missed_json = json_str_array(&missed);
    let ver = status_version(vd, &st);
    let vcode = status_version_code(vd, &st);
    let vcode_num: i64 = vcode.parse().unwrap_or(605);
    let dv = debug_visible(vd);
    let gu = global_umount_mode(vd, &st);
    let uback = umount_backend_from_dir(vd);
    let uback_json = jstr(uback);
    let eng = engine_mode(vd);
    let p50 = num_or(&st, "inject_p50_us", 0);
    let p95 = num_or(&st, "inject_p95_us", 0);
    let iavg = num_or(&st, "inject_avg_us", 0);
    let isamp = num_or(&st, "inject_samples", 0);
    let crash = num_or(&st, "crash_count", 0);
    let gu_json = jstr(gu);
    let umchk = num_or(&st, "umount_checked", 0);
    let umok = num_or(&st, "umount_ok", 0);
    let umavg = num_or(&st, "umount_avg_us", 0);
    let umworker_json = jstr(&get("umount_worker"));
    let umscope = num_or(&st, "umount_scope", 0);
    let umexcl = num_or(&st, "umount_exclude_scope", 0);
    let umscope_entries = read_umount_scope(vd);
    let umscope_entries_json = json_str_array(&umscope_entries);
    // v0.6.4-123 内部迭代：排除名单管理区直接透出条目，供 WebUI 在卸载配置卡内编辑。
    let umexcl_entries = read_umount_exclude(vd);
    let umexcl_entries_json = json_str_array(&umexcl_entries);
    let native_skip = num_or(&st, "native_skip", 0);
    let uid1000_skip = num_or(&st, "uid1000_skip", 0);
    let skip_total = native_skip + uid1000_skip;
    let loader_mode = get("loader_mode");
    let mode = get("mode");
    let origin = get("origin");
    let lifecycle = get("lifecycle");
    let ksu_protocol = read_ksu_protocol_state(vd);
    let daemon_dir_json = jstr(&vd.to_string_lossy());
    let proc_json = jstr("ZLoader code");
    let modules_json = modules_array(vd);
    let apps_json = apps_array(vd);
    let flags_json = format!(
        "{{\"use_uprobe\":{},\"use_system_linker\":{},\"no_self_unload\":{},\"anon\":{}}}",
        flag_on(vd, "use_uprobe"), flag_on(vd, "use_system_linker"), flag_on(vd, "no_self_unload"), flag_on(vd, "anon")
    );
    let zblacklist = read_zygote_blacklist_file(vd);
    let zblacklist_json = json_str_array(&zblacklist);
    // v0.6.4-123：诊断字段直接消费 module_status.state（模块状态 + 结构化降级事件）
    // 与 runtime_state 的非标 debugfs 命中计数；self-audit 与 WebUI 共享同一数据源。
    let sepolicy_text = crate::self_audit::sepolicy_rule_candidates()
        .iter()
        .filter_map(|p| fs::read_to_string(p).ok())
        .collect::<Vec<_>>()
        .join("\n");
    let sepolicy_active_rules = crate::self_audit::count_active_sepolicy_rules(&sepolicy_text);
    let module_status_text = fs::read_to_string(vd.join("module_status.state")).unwrap_or_default();
    let (modules_loaded, modules_skipped) = crate::self_audit::parse_module_load_summary(&module_status_text);
    let modules_skipped_json = {
        let rows: Vec<String> = modules_skipped
            .iter()
            .map(|(id, reason)| format!("{{\"id\":{},\"reason\":{}}}", jstr(id), jstr(reason)))
            .collect();
        format!("[{}]", rows.join(","))
    };
    let compat_events_json = {
        let events = crate::self_audit::parse_status_events(&module_status_text);
        let rows: Vec<String> = events
            .iter()
            .map(|ev| {
                format!(
                    "{{\"kind\":{},\"id\":{},\"reason\":{},\"detail\":{}}}",
                    jstr(&ev.kind), jstr(&ev.id), jstr(&ev.reason), jstr(&ev.detail)
                )
            })
            .collect();
        format!("[{}]", rows.join(","))
    };
    let nonstd_enabled = st
        .get("nonstd_debugfs_umount_enabled")
        .map(|v| v.trim() != "0" && !v.trim().eq_ignore_ascii_case("false"))
        .unwrap_or(true);
    let nonstd_enabled_json = if nonstd_enabled { "true" } else { "false" };
    let nonstd_hits = num_or(&st, "nonstd_debugfs_umount_hits", 0);
    // v0.6.4-123：统一统计口径 + 实时事件/环境探测透出。
    // 模块计数只以 modules_loaded / modules_skipped 为唯一数据源；debugfs 展示值
    // 由守护实时命中 + 手动清理命中持久化文件组成；事件环形缓冲跨进程读盘。
    let manual_debugfs_hits = read_u64_file(&vd.join("manual_debugfs_hits.state")) as i64;
    let debugfs_hits = nonstd_hits.saturating_add(manual_debugfs_hits);
    let isolated_skip_count = read_isolated_skip_count(vd, &st);
    // v0.6.5-134：WebUI 生成前把 module_status.state 中的模块生命周期事件同步进
    // recent_events.jsonl（与 linker 实时写入同一去重键，绝不重复刷屏）。
    sync_lifecycle_events_to_recent(vd);
    let recent_events_json = crate::monitor::recent_events_json(&vd.to_string_lossy());
    let env_probe_json = read_env_probe_json(vd);
    // v0.6.5-134：WebUI 实验功能页「显示 XP 框架」读取真实主框架 ID（无框架时为空）。
    let primary_framework_json = jstr(crate::monitor::active_primary_framework_id().as_deref().unwrap_or(""));
    let debug_runtime_json = if dv {
        format!(
            ",\"debug\":{{\"loaderInfo\":{},\"engineInfo\":{},\"rssKb\":{rss_kb},\"p50Us\":{p50},\"p95Us\":{p95},\"avgUs\":{iavg},\"samples\":{isamp},\"crashCount\":{crash},\"quarantinedCount\":{qcnt},\"skipCount\":{skip_total},\"missedEarlyBoot\":{missed_json},\"umountTelemetry\":{{\"mode\":{gu_json},\"checked\":{umchk},\"ok\":{umok},\"avgUs\":{umavg},\"worker\":{umworker_json},\"scopeCount\":{umscope},\"excludeCount\":{umexcl}}}}}",
            jstr(&loader_mode), jstr(eng)
        )
    } else {
        String::new()
    };
    format!(
        "{{\
\"ok\":true,\
\"meta\":{{\"moduleName\":\"z-loader\",\"project\":\"ZLoader-Vega\",\"version\":{ver_json},\"versionCode\":{vcode_num},\"ksuProtocol\":{ksu_protocol_json},\"author\":\"wangxin3531 / Mufanc\",\"qqGroup\":\"1136233660\"}},\
\"runtime\":{{\"running\":{running},\"daemonDir\":{daemon_dir_json},\"daemonPid\":{pid},\"daemonProcName\":{proc_json},\"processName\":{proc_json},\"lifecycle\":{lifecycle_json},\"ksuProtocol\":{ksu_protocol_json},\"circuitOpen\":{circuit},\"counts\":{{\"core\":{core},\"media\":{media},\"app\":{app},\"modules\":{modules_loaded}}},\"nonstdDebugfsUmountEnabled\":{nonstd_enabled_json},\"nonstdDebugfsUmountHits\":{nonstd_hits},\"debugfsHits\":{debugfs_hits},\"isolatedSkipCount\":{isolated_skip_count},\"envProbe\":{env_probe_json},\"primaryFramework\":{primary_framework_json},\"recentEvents\":{recent_events_json},\"modulesLoaded\":{modules_loaded},\"modulesSkipped\":{modules_skipped_json},\"sepolicyActiveRules\":{sepolicy_active_rules},\"compatEvents\":{compat_events_json}{debug_runtime_json}}},\
\"modules\":{modules_json},\
\"apps\":{apps_json},\
\"globalUmount\":{{\"mode\":{gu_json}}},\
\"debugVisible\":{dv_json},\
\"version\":{ver_json},\"versionCode\":{vcode_num},\"ksuProtocol\":{ksu_protocol_json},\"umountBackend\":{uback_json},\"umount_backend\":{uback_json},\"mode\":{mode_json},\"loader_mode\":{loader_json},\"origin\":{origin_json},\"pid\":{pid},\"rss_kb\":{rss_kb},\"btf\":{btf},\"page_size\":{ps},\"circuit_open\":{circuit},\"crash_count\":{crash},\"quarantined_count\":{qcnt},\"native_skip\":{native_skip},\"uid1000_skip\":{uid1000_skip},\"scope_count\":{scope_count},\"umount_mode\":{umode_json},\"umount_scope\":{umscope},\"umount_exclude_scope\":{umexcl},\"umountScopeEntries\":{umscope_entries_json},\"umountExcludeEntries\":{umexcl_entries_json},\"umount_checked\":{umchk},\"umount_ok\":{umok},\"umount_worker\":{umworker_json},\"umount_avg_us\":{umavg},\"inject_avg_us\":{iavg},\"inject_samples\":{isamp},\"inject_p50_us\":{p50},\"inject_p95_us\":{p95},\"inject_p99_us\":{p99},\"webui_json_us\":{webui_json_us},\"last_error\":{last_err_json},\"lifecycle\":{lifecycle_json},\"reload_count\":{reload},\"nested_zygote_skipped\":{nested},\"zygoteBlacklist\":{zblacklist_json},\"engineMode\":{eng_json},\"debugVisibleFlag\":{dv_json},\"flags\":{flags_json},\"zones\":{{\"core\":{core},\"media\":{media},\"app\":{app}}},\"nonstd_debugfs_umount_enabled\":{nonstd_enabled_json},\"nonstd_debugfs_umount_hits\":{nonstd_hits},\"debugfsHits\":{debugfs_hits},\"isolatedSkipCount\":{isolated_skip_count},\"envProbe\":{env_probe_json},\"primaryFramework\":{primary_framework_json},\"recentEvents\":{recent_events_json},\"modules_loaded\":{modules_loaded},\"modules_skipped\":{modules_skipped_json},\"compat_events\":{compat_events_json},\"updated_at\":{updated}}}",
        ver_json = jstr(&ver),
        vcode_num = vcode_num,
        daemon_dir_json = daemon_dir_json,
        proc_json = proc_json,
        ksu_protocol_json = jstr(&ksu_protocol),
        circuit = if num_or(&st, "circuit_open", 0) != 0 { "true" } else { "false" },
        debug_runtime_json = debug_runtime_json,
        debugfs_hits = debugfs_hits,
        isolated_skip_count = isolated_skip_count,
        env_probe_json = env_probe_json,
        primary_framework_json = primary_framework_json,
        recent_events_json = recent_events_json,
        loader_json = jstr(&loader_mode),
        mode_json = jstr(&mode),
        origin_json = jstr(&origin),
        lifecycle_json = jstr(&lifecycle),
        eng_json = jstr(eng),
        gu_json = jstr(gu),
        dv_json = if dv { "true" } else { "false" },
        p50 = p50,
        p95 = p95,
        iavg = iavg,
        isamp = isamp,
        crash = num_or(&st, "crash_count", 0),
        btf = num_or(&st, "btf", 0),
        ps = num_or(&st, "page_size", 0),
        scope_count = num_or(&st, "scope_count", 0),
        umode_json = jstr(&get("umount_mode")),
        umscope = num_or(&st, "umount_scope", 0),
        umexcl = num_or(&st, "umount_exclude_scope", 0),
        umexcl_entries_json = umexcl_entries_json,
        umchk = num_or(&st, "umount_checked", 0),
        umok = num_or(&st, "umount_ok", 0),
        umavg = num_or(&st, "umount_avg_us", 0),
        umworker_json = jstr(&get("umount_worker")),
        reload = num_or(&st, "reload_count", 0),
        nested = num_or(&st, "nested_zygote_skipped", 0),
        sepolicy_active_rules = sepolicy_active_rules,
        updated = get("updated_at"),
    )
}

fn module_state_in_roots(id: &str, roots: &[PathBuf]) -> crate::scope_guard::ModuleInstallState {
    roots
        .iter()
        .map(|r| crate::scope_guard::inspect_module_state_in(r, id))
        .find(|st| *st != crate::scope_guard::ModuleInstallState::Removed)
        .unwrap_or_else(|| crate::scope_guard::inspect_module_state(id))
}

fn enabled_ids_in_roots(vd: &Path, roots: &[PathBuf]) -> Vec<String> {
    let t = fs::read_to_string(vd.join("enabled_modules.list")).unwrap_or_default();
    let mut out = Vec::new();
    for raw in t.lines() {
        let id = raw.trim();
        if !id.is_empty()
            && !id.starts_with('#')
            && valid_module_id(id)
            && !out.iter().any(|x| x == id)
        {
            // v0.6.2-r4 P0-2 双保险：物理已卸载（Removed）的模块绝不重新出现在
            // enabled_ids / WebUI / 作用域活跃清单中，彻底杜绝幽灵卡片复活。
            let st = roots
                .iter()
                .map(|r| crate::scope_guard::inspect_module_state_in(r, id))
                .find(|st| *st != crate::scope_guard::ModuleInstallState::Removed)
                .unwrap_or_else(|| crate::scope_guard::inspect_module_state(id));
            if st == crate::scope_guard::ModuleInstallState::Removed {
                continue;
            }
            out.push(id.to_string());
        }
    }
    out
}

fn enabled_ids(vd: &Path) -> Vec<String> {
    enabled_ids_in_roots(vd, &module_roots())
}

fn parse_missed_early_boot(vd: &Path) -> Vec<String> {
    let raw = fs::read_to_string(vd.join("missed_early_boot.state")).unwrap_or_default();
    let Some(line) = raw.lines().find(|l| !l.trim().is_empty()) else { return Vec::new() };
    let mods = line.split('|').nth(1).unwrap_or("");
    mods.split(',').map(str::trim).filter(|m| !m.is_empty() && valid_module_id(m)).map(String::from).collect()
}

fn parse_module_status(vd: &Path) -> BTreeMap<String, (bool, String, Vec<String>)> {
    let mut out = BTreeMap::new();
    let text = fs::read_to_string(vd.join("module_status.state")).unwrap_or_default();
    for line in text.lines() {
        let mut it = line.splitn(4, '|');
        let (Some(id), Some(state), Some(detail)) = (it.next(), it.next(), it.next()) else { continue };
        if id.trim().is_empty() { continue; }
        let hits_field = it.next().unwrap_or("");
        let hits: Vec<String> = hits_field.strip_prefix("hits=").unwrap_or("")
            .split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
        if state == "ok" {
            out.insert(id.trim().to_string(), (true, String::new(), hits));
        } else if state == "fail" {
            out.insert(id.trim().to_string(), (false, detail.trim().to_string(), hits));
        }
    }
    out
}

fn reason_kind(reason: &str) -> &'static str {
    let low = reason.to_ascii_lowercase();
    if low.contains("dlopen") { "load" }
    else if low.contains("pre callback") || low.contains("pras") || low.contains("prss") { "preAppSpecialize" }
    else if low.contains("entry panic") || low.contains("entry timeout") { "entry" }
    else if low.contains("signal") || low.contains("sig=") || low.contains("crash") { "signal" }
    else if low.contains("timeout") { "timeout" }
    else if low.contains("panic") { "panic" }
    else { "other" }
}

fn extract_signal(reason: &str) -> String {
    for key in ["signal=", "sig="] {
        if let Some(pos) = reason.find(key) {
            let rest = &reason[pos + key.len()..];
            let sig: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
            if !sig.is_empty() { return sig; }
        }
    }
    String::new()
}

fn module_status_fields(status: &BTreeMap<String, (bool, String, Vec<String>)>, id: &str) -> String {
    let Some((ok, reason, hits)) = status.get(id) else {
        return format!("\"loadState\":\"unknown\",\"reason\":\"\",\"reasonKind\":\"\",\"signal\":\"\",\"hits\":[]");
    };
    if *ok {
        return format!("\"loadState\":\"loaded\",\"reason\":\"\",\"reasonKind\":\"\",\"signal\":\"\",\"hits\":{}", json_str_array(hits));
    }
    let kind = reason_kind(reason);
    let signal = extract_signal(reason);
    format!(
        "\"loadState\":\"failed\",\"reason\":{},\"reasonKind\":{},\"signal\":{},\"hits\":{}",
        jstr(reason), jstr(kind), jstr(&signal), json_str_array(hits)
    )
}

fn module_items_in_roots(vd: &Path, roots: &[PathBuf]) -> Vec<String> {
    let ids = enabled_ids_in_roots(vd, roots);
    let missed = parse_missed_early_boot(vd);
    let status = parse_module_status(vd);
    let mut items = Vec::new();
    let mut disabled: Vec<String> = Vec::new();
    for id in &ids {
        // v0.6.2-r4 P0-2：Disabled 保留配置但归入已停用区；Removed 不应出现在 ids。
        let st = module_state_in_roots(id, roots);
        if st == crate::scope_guard::ModuleInstallState::Removed {
            continue;
        }
        if st == crate::scope_guard::ModuleInstallState::Disabled {
            let scope_path = ["list", "scope"]
                .iter()
                .map(|ext| vd.join("scopes").join(format!("{id}.{ext}")))
                .find(|p| p.is_file());
            let entries = scope_path
                .and_then(|p| fs::read_to_string(p).ok())
                .map(|lit| parse_scope_list(&lit))
                .unwrap_or_default();
            let name = module_name(id);
            let zone = module_zone(&entries);
            let category = module_category(id, &name);
            let st_fields = "\"loadState\":\"disabled\",\"reason\":\"\",\"reasonKind\":\"\",\"signal\":\"\",\"hits\":[]";
            disabled.push(format!(
                "{{\"id\":{},\"name\":{},\"enabled\":false,\"disabled\":true,\"category\":{},\"activeCount\":{},\"scopeEntries\":[{}],\"hasPreset\":false,\"presetCount\":0,\"zone\":{},\"source\":\"manual\",\"count\":{},\"preset_count\":0,\"early_boot_missed\":false,\"entries\":[{}],\"preset\":[],{st_fields}}}",
                jstr(id), jstr(&name), jstr(category), entries.len(),
                entries.iter().map(|e| jstr(e)).collect::<Vec<_>>().join(","),
                jstr(zone), entries.len(),
                entries.iter().map(|e| jstr(e)).collect::<Vec<_>>().join(",")
            ));
            continue;
        }
        let lit = fs::read_to_string(vd.join("scopes").join(format!("{id}.list"))).unwrap_or_default();
        let entries = parse_scope_list(&lit);
        let preset = module_preset(id).unwrap_or_default();
        let source = scope_source(&entries, &preset);
        let zone = module_zone(&entries);
        let name = module_name(id);
        let category = module_category(id, &name);
        let early_missed = missed.iter().any(|m| m == id) || fs::metadata(vd.join("early_boot_missed").join(id)).is_ok();
        let has_preset = !preset.is_empty();
        let st_fields = module_status_fields(&status, id);
        items.push(format!(
            "{{\"id\":{},\"name\":{},\"enabled\":true,\"category\":{},\"activeCount\":{},\"scopeEntries\":[{}],\"hasPreset\":{has_preset},\"presetCount\":{},\"zone\":{},\"source\":{},\"count\":{},\"preset_count\":{},\"early_boot_missed\":{early_missed},\"entries\":[{}],\"preset\":[{}],{st_fields}}}",
            jstr(id), jstr(&name), jstr(category), entries.len(),
            entries.iter().map(|e| jstr(e)).collect::<Vec<_>>().join(","),
            preset.len(), jstr(zone), jstr(source), entries.len(), preset.len(),
            entries.iter().map(|e| jstr(e)).collect::<Vec<_>>().join(","),
            preset.iter().map(|e| jstr(e)).collect::<Vec<_>>().join(",")
        ));
    }
    // F1：已 disable 但保留 scope 配置的模块，附在末尾并标记 enabled=false，
    // WebUI 置底折叠展示；彻底卸载的孤儿清单已由 scope_guard 清理。
    let scopes_dir = vd.join("scopes");
    if let Ok(rd) = fs::read_dir(&scopes_dir) {
        for e in rd.flatten() {
            let path = e.path();
            let ext = path.extension().and_then(|x| x.to_str());
            if ext != Some("list") && ext != Some("scope") { continue; }
            let Some(id) = path.file_stem().and_then(|x| x.to_str()).map(String::from) else { continue };
            if ids.iter().any(|x| *x == id) { continue; }
            let state = module_state_in_roots(&id, roots);
            if state != crate::scope_guard::ModuleInstallState::Disabled { continue; }
            let lit = fs::read_to_string(&path).unwrap_or_default();
            let entries = parse_scope_list(&lit);
            let name = module_name(&id);
            let zone = module_zone(&entries);
            let category = module_category(&id, &name);
            let st_fields = format!("\"loadState\":\"disabled\",\"reason\":\"\",\"reasonKind\":\"\",\"signal\":\"\",\"hits\":[]");
            disabled.push(format!(
                "{{\"id\":{},\"name\":{},\"enabled\":false,\"disabled\":true,\"category\":{},\"activeCount\":{},\"scopeEntries\":[{}],\"hasPreset\":false,\"presetCount\":0,\"zone\":{},\"source\":\"manual\",\"count\":{},\"preset_count\":0,\"early_boot_missed\":false,\"entries\":[{}],\"preset\":[],{st_fields}}}",
                jstr(&id), jstr(&name), jstr(category), entries.len(),
                entries.iter().map(|e| jstr(e)).collect::<Vec<_>>().join(","),
                jstr(zone), entries.len(),
                entries.iter().map(|e| jstr(e)).collect::<Vec<_>>().join(",")
            ));
        }
        disabled.sort();
        items.extend(disabled);
    }
    items
}

fn module_items(vd: &Path) -> Vec<String> {
    module_items_in_roots(vd, &module_roots())
}

fn modules_array(vd: &Path) -> String {
    format!("[{}]", module_items(vd).join(","))
}

fn action_modules(vd: &Path) -> String {
    format!("{{\"ok\":true,\"modules\":{}}}", modules_array(vd))
}

#[cfg(test)]
fn action_modules_in_roots(vd: &Path, roots: &[PathBuf]) -> String {
    format!("{{\"ok\":true,\"modules\":[{}]}}", module_items_in_roots(vd, roots).join(","))
}

fn apps_array(vd: &Path) -> String {
    let text = fs::read_to_string(packages_list_path(vd)).unwrap_or_default();
    let rows = parse_packages_list(&text);
    let labels = app_label_map(vd);
    let items: Vec<String> = rows
        .iter()
        .map(|(p, uid, sys)| {
            let label = labels.get(p).cloned().unwrap_or_else(|| known_app_label(p));
            let i18n_key = app_display_i18n_key(p).unwrap_or("");
            format!(
                "{{\"pkg\":{},\"uid\":{uid},\"label\":{},\"i18nKey\":{},\"isSystem\":{sys},\"iconUri\":{},\"system\":{sys},\"zone\":{}}}",
                jstr(p), jstr(&label), jstr(i18n_key), jstr(&format!("ksu://icon/{p}")), jstr(zone_of_entry(p))
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn action_apps(vd: &Path) -> String {
    format!("{{\"ok\":true,\"apps\":{}}}", apps_array(vd))
}

/// 从 `{"entries":[...]}` 中抽取条目（极简 JSON 数组解析，仅接受字符串字面量）。
pub fn parse_set_scope_json(text: &str) -> Result<Vec<String>, String> {
    let t = text.trim();
    let body = t.strip_prefix('{').and_then(|s| s.strip_suffix('}')).ok_or("body must be a JSON object")?;
    let Some((k, v)) = body.split_once(':') else { return Err("missing key".into()) };
    if k.trim() != "\"entries\"" {
        return Err("expected {\"entries\":[...]}".into());
    }
    let v = v.trim();
    let arr = v.strip_prefix('[').and_then(|s| s.strip_suffix(']')).ok_or("entries must be an array")?;
    let mut out: Vec<String> = Vec::new();
    let bytes = arr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\n' | b'\r' | b',' => i += 1,
            b'"' => {
                i += 1;
                let mut s = String::new();
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                        let Some(&c) = bytes.get(i) else { return Err("dangling escape".into()) };
                        match c {
                            b'"' => s.push('"'),
                            b'\\' => s.push('\\'),
                            b'/' => s.push('/'),
                            b'b' => s.push('\u{08}'),
                            b'f' => s.push('\u{0c}'),
                            b'n' => s.push('\n'),
                            b'r' => s.push('\r'),
                            b't' => s.push('\t'),
                            b'u' => {
                                if i + 4 >= bytes.len() { return Err("short unicode escape".into()); }
                                let hex = &arr[i + 1..i + 5];
                                let cp = u32::from_str_radix(hex, 16).map_err(|_| "bad unicode escape")?;
                                let ch = char::from_u32(cp).ok_or("invalid unicode scalar")?;
                                s.push(ch);
                                i += 4;
                            }
                            _ => return Err(format!("unsupported escape \\{}", c as char)),
                        }
                        i += 1;
                    } else {
                        let ch = arr[i..].chars().next().unwrap();
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if i >= bytes.len() {
                    return Err("unterminated string".into());
                }
                i += 1;
                let Some(n) = normalize_entry(&s) else {
                    return Err(format!("invalid entry {s:?}"));
                };
                if !out.contains(&n) {
                    out.push(n);
                }
            }
            _ => return Err("unexpected token in entries".into()),
        }
    }
    Ok(out)
}

fn action_set_scope(vd: &Path, mod_id: &str, body: &str) -> Result<String, String> {
    if !valid_module_id(mod_id) {
        return Err("invalid module_id".into());
    }
    let entries = parse_set_scope_json(body)?;
    let path = vd.join("scopes").join(format!("{mod_id}.list"));
    atomic_write(&path, render_scope_list(&entries).as_bytes())?;
    let _ = fs::remove_file(vd.join("early_boot_missed").join(mod_id));
    Ok(format!(
        "{{\"ok\":true,\"id\":{},\"zone\":{},\"count\":{},\"entries\":[{}]}}",
        jstr(mod_id), jstr(module_zone(&entries)), entries.len(),
        entries.iter().map(|e| jstr(e)).collect::<Vec<_>>().join(",")
    ))
}

fn action_apply_preset(vd: &Path, mod_id: &str) -> Result<String, String> {
    if !valid_module_id(mod_id) {
        return Err("invalid module_id".into());
    }
    let preset = module_preset(mod_id).ok_or("module has no META-INF/xposed/scope.list")?;
    let path = vd.join("scopes").join(format!("{mod_id}.list"));
    atomic_write(&path, render_scope_list(&preset).as_bytes())?;
    Ok(format!(
        "{{\"ok\":true,\"id\":{},\"source\":\"scope.list\",\"zone\":{},\"count\":{},\"entries\":[{}]}}",
        jstr(mod_id), jstr(module_zone(&preset)), preset.len(),
        preset.iter().map(|e| jstr(e)).collect::<Vec<_>>().join(",")
    ))
}

fn action_import_scopes(vd: &Path, only: Option<&str>) -> Result<String, String> {
    if let Some(id) = only {
        return action_apply_preset(vd, id);
    }
    let mut imported = Vec::new();
    for id in enabled_ids(vd) {
        let Some(preset) = module_preset(&id) else { continue };
        if preset.is_empty() { continue; }
        let path = vd.join("scopes").join(format!("{id}.list"));
        atomic_write(&path, render_scope_list(&preset).as_bytes())?;
        imported.push(id);
    }
    Ok(format!(
        "{{\"ok\":true,\"imported\":{},\"ids\":{}}}",
        imported.len(), json_str_array(&imported)
    ))
}

/// 高级开关文件路径。`use_system_linker`→`<vardir>/use_system_linker.flag`；
/// `no_self_unload`→`<vardir>/no_self_unload.flag`（并同步 /dev/.zloader/lsposed 若存在）；
/// `anon`→`<vardir>/anon_thirdparty.flag`；引擎档位 flag 同目录。
pub fn flag_paths(vd: &Path, key: &str) -> Option<Vec<PathBuf>> {
    match key {
        "use_system_linker" => Some(vec![vd.join("use_system_linker.flag")]),
        "no_self_unload" => Some(vec![vd.join("no_self_unload.flag"), PathBuf::from("/dev/.zloader/lsposed/no_self_unload.flag")]),
        "anon" | "anon_mem" => Some(vec![
            vd.join("anon_mem.flag"),
            vd.join("anon_thirdparty.flag"),
            PathBuf::from("/dev/.zloader/lsposed/anon_mem.flag"),
            PathBuf::from("/dev/.zloader/lsposed/anon_thirdparty.flag"),
            PathBuf::from("/debug_ramdisk/zloader-lsposed/anon_mem.flag"),
            PathBuf::from("/debug_ramdisk/zloader-lsposed/anon_thirdparty.flag"),
        ]),
        "force_uprobe" => Some(vec![vd.join("force_uprobe.flag")]),
        "use_uprobe" => Some(vec![vd.join("use_uprobe.flag")]),
        "use_tracepoint" => Some(vec![vd.join("use_tracepoint.flag")]),
        _ => None,
    }
}

pub fn flag_on(vd: &Path, key: &str) -> bool {
    flag_paths(vd, key).map(|ps| ps.iter().any(|p| p.exists())).unwrap_or(false)
}

fn action_set_flag(vd: &Path, key: &str, on: bool) -> Result<String, String> {
    let paths = flag_paths(vd, key).ok_or("unknown flag key")?;
    for (i, p) in paths.iter().enumerate() {
        if on {
            if i == 0 || p.parent().map(|d| d.is_dir()).unwrap_or(false) {
                atomic_write(p, b"1\n")?;
            }
        } else {
            let _ = fs::remove_file(p);
        }
    }
    Ok(format!("{{\"ok\":true,\"key\":{},\"on\":{on}}}", jstr(key)))
}

fn action_set_engine(vd: &Path, mode: &str) -> Result<String, String> {
    let m = mode.trim().to_ascii_lowercase();
    match m.as_str() {
        "auto" | "fexit" | "kretprobe" => {
            for k in ["force_uprobe", "use_uprobe", "use_tracepoint"] {
                let _ = fs::remove_file(vd.join(format!("{k}.flag")));
            }
            Ok(format!("{{\"ok\":true,\"engine\":\"auto\"}}"))
        }
        "uprobe" => {
            atomic_write(&vd.join("force_uprobe.flag"), b"1\n")?;
            atomic_write(&vd.join("use_uprobe.flag"), b"1\n")?;
            let _ = fs::remove_file(vd.join("use_tracepoint.flag"));
            Ok("{\"ok\":true,\"engine\":\"uprobe\"}".into())
        }
        "tracepoint" => {
            atomic_write(&vd.join("use_tracepoint.flag"), b"1\n")?;
            let _ = fs::remove_file(vd.join("force_uprobe.flag"));
            let _ = fs::remove_file(vd.join("use_uprobe.flag"));
            Ok("{\"ok\":true,\"engine\":\"tracepoint\"}".into())
        }
        _ => Err(format!("unknown engine mode {mode:?} (expect auto|fexit|tracepoint|uprobe)")),
    }
}

/// 原子更新 runtime_state 中的单个 key（其余行原样保留，无该 key 则追加）。
fn update_runtime_state_kv(vd: &Path, key: &str, value: &str) {
    let path = vd.join("runtime_state");
    let old = fs::read_to_string(&path).unwrap_or_default();
    let mut lines: Vec<String> = old
        .lines()
        .filter(|l| !l.starts_with(&format!("{key}=")))
        .map(|l| l.to_string())
        .collect();
    lines.push(format!("{key}={value}"));
    let mut body = lines.join("\n");
    body.push('\n');
    let _ = atomic_write(&path, body.as_bytes());
}

fn action_set_global_umount(vd: &Path, mode: &str) -> Result<String, String> {
    let input = mode.trim().to_ascii_lowercase();
    if !matches!(input.as_str(), "off" | "default" | "whitelist") {
        return Err("global-umount expects off|default|whitelist".into());
    }
    let m = normalize_umount_mode(&input);
    let file_v = umount_mode_file_value(m).unwrap();
    atomic_write(&vd.join("umount.mode"), format!("{file_v}\n").as_bytes())?;
    // 同时写一份对外三态名，便于诊断读取（monitor 仍读 umount.mode 并监视热重载）。
    let _ = atomic_write(&vd.join("umount.mode.api"), format!("{m}\n").as_bytes());
    update_runtime_state_kv(vd, "umount_mode", file_v);
    update_runtime_state_kv(vd, "umount_mode_api", m);
    // v0.6.4-123 内部迭代：卸载配置保存后显式发送 SIGUSR1 热重载，不再仅依赖 inotify。
    let signaled = crate::reload::signal_soft_reload(vd).is_some();
    Ok(format!(
        "{{\"ok\":true,\"globalUmount\":{{\"mode\":{}}},\"sigusr1\":{signaled}}}",
        jstr(m)
    ))
}

fn action_set_umount_backend(vd: &Path, mode: &str) -> Result<String, String> {
    let normalized = normalize_umount_backend(mode)
        .ok_or("set-umount-backend expects auto|force_ns_cache|susfs_only")?;
    atomic_write(&vd.join("umount.backend"), format!("{normalized}\n").as_bytes())?;
    update_runtime_state_kv(vd, "umount_backend", normalized);
    // v0.6.4-123 内部迭代：后端策略保存后显式触发 SIGUSR1 热重载。
    let signaled = crate::reload::signal_soft_reload(vd).is_some();
    Ok(format!(
        "{{\"ok\":true,\"umountBackend\":{},\"umount_backend\":{},\"sigusr1\":{signaled}}}",
        jstr(normalized), jstr(normalized)
    ))
}

/// 读取全局卸载白名单（只读 umount_scope.list；绝不回退 umount_exclude.list，
/// 避免被 global 模式排除名单污染）。
fn read_umount_scope(vd: &Path) -> Vec<String> {
    let text = fs::read_to_string(vd.join("umount_scope.list")).unwrap_or_default();
    parse_scope_list(&text)
}

/// v0.6.4-123 内部迭代：只读排除名单（清洗后的有效条目），供卸载配置卡统一管理。
fn read_umount_exclude(vd: &Path) -> Vec<String> {
    let text = fs::read_to_string(vd.join("umount_exclude.list")).unwrap_or_default();
    crate::umount::parse_umount_list(&text)
}

fn action_umount_exclude(vd: &Path) -> String {
    let entries = read_umount_exclude(vd);
    format!(
        "{{\"ok\":true,\"entries\":{},\"count\":{}}}",
        json_str_array(&entries),
        entries.len()
    )
}

fn format_umount_scope(entries: &[String]) -> String {
    format!(
        "{{\"ok\":true,\"entries\":{},\"count\":{}}}",
        json_str_array(entries),
        entries.len()
    )
}

fn action_umount_scope(vd: &Path) -> String {
    format_umount_scope(&read_umount_scope(vd))
}

fn active_scope_records(vd: &Path) -> Vec<crate::scope_guard::ModuleScopeRecord> {
    let mut records = Vec::new();
    for id in enabled_ids(vd) {
        for ext in ["list", "scope"] {
            let path = vd.join("scopes").join(format!("{id}.{ext}"));
            if !path.exists() { continue; }
            if let Ok((packages, uids)) = crate::scope_guard::parse_scope_file(&path) {
                records.push(crate::scope_guard::ModuleScopeRecord {
                    module_id: id.clone(),
                    state: crate::scope_guard::ModuleInstallState::Enabled,
                    packages,
                    uids,
                });
                break;
            }
        }
    }
    records
}

fn action_set_umount_scope(vd: &Path, body: &str) -> Result<String, String> {
    let entries = parse_set_scope_json(body)?;
    // F2：写入前硬拦截核心系统进程与活跃 Zygisk 模块作用域冲突包名。
    let active = active_scope_records(vd);
    if let Some(reason) = crate::scope_guard::umount_block_reason(&entries, &active) {
        return Err(reason);
    }
    let rendered = render_scope_list(&entries);
    // v0.6.4-123：只写真源 umount_scope.list，严禁把作用域/全机应用批量
    // 镜像进 umount_exclude.list（global 模式排除名单保持独立、可一键净化）。
    atomic_write(&vd.join("umount_scope.list"), rendered.as_bytes())?;
    // v0.6.4-123 内部迭代：作用域保存后显式触发 SIGUSR1 热重载。
    let signaled = crate::reload::signal_soft_reload(vd).is_some();
    Ok(format!(
        "{{\"ok\":true,\"entries\":{},\"count\":{},\"sigusr1\":{signaled}}}",
        json_str_array(&entries),
        entries.len()
    ))
}

/// v0.6.4-123：一键清空 global 模式排除名单并触发 SIGUSR1 软重载。
fn action_clear_umount_exclude(vd: &Path) -> Result<String, String> {
    let before = fs::read_to_string(vd.join("umount_exclude.list"))
        .map(|t| crate::umount::parse_umount_list(&t).len())
        .unwrap_or(0);
    atomic_write(&vd.join("umount_exclude.list"), b"")?;
    update_runtime_state_kv(vd, "umount_exclude_scope", "0");
    let signaled = crate::reload::signal_soft_reload(vd).is_some();
    Ok(format!(
        "{{\"ok\":true,\"cleared\":{before},\"count\":0,\"sigusr1\":{signaled}}}"
    ))
}

/// v0.6.4-123 内部迭代：保存排除名单并显式触发 SIGUSR1 热重载。
/// 仅接受有效包名或普通 App uid:<N>；拒绝 `*`/`@none`/system_server/uid:1000 等危险条目。
fn action_set_umount_exclude(vd: &Path, body: &str) -> Result<String, String> {
    let entries = parse_set_scope_json(body)?;
    if entries.len() > 512 {
        return Err("umount-exclude: too many entries".into());
    }
    let mut clean: Vec<String> = Vec::new();
    for e in entries {
        if e == "*" || e == "@none" || e == "system_server" || e == "uid:1000" {
            return Err(format!("umount-exclude: forbidden entry {e}"));
        }
        if e.starts_with("uid:") {
            if crate::umount::parse_umount_list(&e) != vec![e.clone()] {
                return Err(format!("umount-exclude: ineligible uid entry {e}"));
            }
        } else if !valid_pkg(&e) {
            return Err(format!("umount-exclude: invalid package {e}"));
        }
        if !clean.contains(&e) {
            clean.push(e);
        }
    }
    let rendered = render_scope_list(&clean);
    let excl_path = vd.join("umount_exclude.list");
    atomic_write(&excl_path, rendered.as_bytes())?;
    let signaled = crate::reload::signal_soft_reload(vd).is_some();
    Ok(format!(
        "{{\"ok\":true,\"entries\":{},\"count\":{},\"sigusr1\":{signaled}}}",
        json_str_array(&clean),
        clean.len()
    ))
}

fn parse_on_off(s: Option<&str>) -> Option<bool> {
    match s {
        Some("on") | Some("1") | Some("true") => Some(true),
        Some("off") | Some("0") | Some("false") => Some(false),
        _ => None,
    }
}

fn action_set_debug_visible(vd: &Path, on: bool) -> Result<String, String> {
    let p = vd.join("debug.visible.flag");
    if on {
        atomic_write(&p, b"1\n")?;
    } else {
        let _ = fs::remove_file(&p);
    }
    Ok(format!("{{\"ok\":true,\"debugVisible\":{on}}}"))
}

fn action_repair_early_boot(vd: &Path) -> String {
    let mut repaired = 0usize;
    let missed_dir = vd.join("early_boot_missed");
    if let Ok(rd) = fs::read_dir(&missed_dir) {
        for e in rd.flatten() {
            let p = e.path();
            let removed = if p.is_dir() { fs::remove_dir_all(&p).is_ok() } else { fs::remove_file(&p).is_ok() };
            if removed {
                repaired += 1;
            }
        }
    }
    let missed_file = vd.join("missed_early_boot.state");
    if missed_file.is_file() && fs::remove_file(&missed_file).is_ok() {
        repaired += 1;
    }
    for q in [vd.join("quarantine.state"), PathBuf::from("/dev/.zloader/lsposed/quarantine.state")] {
        if q.is_file() && fs::remove_file(&q).is_ok() {
            repaired += 1;
        }
    }
    for c in [vd.join("circuit_open.state"), PathBuf::from("/dev/.zloader/lsposed/circuit_open.state")] {
        if c.is_file() && fs::remove_file(&c).is_ok() {
            repaired += 1;
        }
    }
    let ep = epoch();
    let _ = atomic_write(&vd.join("early_boot_repair.epoch"), format!("{ep}\n").as_bytes());
    format!("{{\"ok\":true,\"repaired\":{repaired},\"epoch\":{ep}}}")
}

/// vega101 W5：读取副 Zygote 黑名单（状态透出）。
fn read_zygote_blacklist_file(vd: &Path) -> Vec<String> {
    match fs::read_to_string(vd.join(common::zygote::ZYGOTE_BLACKLIST_FILE)) {
        Ok(t) => common::zygote::parse_zygote_blacklist(&t),
        Err(_) => common::zygote::default_zygote_blacklist(),
    }
}

/// vega101 W5：工具页按需开启/关闭某个副 Zygote 跳过策略。
fn action_set_zygote_blacklist(vd: &Path, name: &str, on: bool) -> Result<String, String> {
    let cleaned = common::zygote::parse_zygote_blacklist(name);
    let Some(valid_name) = cleaned.first().filter(|v| v.as_str() == name.trim().to_ascii_lowercase()) else {
        return Err("set-zygote-blacklist: invalid process name".into());
    };
    if valid_name.len() != name.trim().len() {
        return Err("set-zygote-blacklist: invalid process name".into());
    }
    let mut list = read_zygote_blacklist_file(vd);
    if on {
        if !list.contains(valid_name) {
            list.push(valid_name.clone());
        }
    } else {
        list.retain(|x| x != valid_name);
    }
    list.sort();
    let body = if list.is_empty() { String::new() } else { format!("{}\n", list.join("\n")) };
    atomic_write(&vd.join(common::zygote::ZYGOTE_BLACKLIST_FILE), body.as_bytes())?;
    Ok(format!(
        "{{\"ok\":true,\"zygoteBlacklist\":{}}}",
        json_str_array(&list)
    ))
}

fn action_clear_circuit(vd: &Path) -> String {
    let mut cleared = false;
    for p in [vd.join("circuit_open.state"), PathBuf::from("/dev/.zloader/lsposed/circuit_open.state")] {
        if p.is_file() && fs::remove_file(&p).is_ok() {
            cleared = true;
        }
    }
    format!("{{\"ok\":true,\"cleared\":{cleared}}}")
}

fn action_export_diag(vd: &Path) -> Result<String, String> {
    let opts = crate::diag::DiagOptions {
        vardir: vd.to_path_buf(),
        ..Default::default()
    };
    let out = crate::diag::run_diag(&opts).map_err(|e| format!("{e:#}"))?;
    Ok(format!(
        "{{\"ok\":true,\"path\":{},\"size\":{},\"summary\":{},\"okLine\":{}}}",
        jstr(&out.out.to_string_lossy()),
        out.size,
        json_str_array(&out.summary),
        jstr(&out.ok_line)
    ))
}

// ---------------- v0.6.4-123：轻量 JSON 解析 + 配置备份/恢复 + CLI 控制入口 ----------------

#[derive(Clone, Debug)]
enum JVal {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(BTreeMap<String, JVal>),
}

impl JVal {
    fn as_str(&self) -> Option<&str> {
        match self { JVal::Str(s) => Some(s), _ => None }
    }
    fn as_bool(&self) -> Option<bool> {
        match self { JVal::Bool(b) => Some(*b), _ => None }
    }
    fn as_arr(&self) -> Option<&[JVal]> {
        match self { JVal::Arr(a) => Some(a), _ => None }
    }
    fn as_obj(&self) -> Option<&BTreeMap<String, JVal>> {
        match self { JVal::Obj(o) => Some(o), _ => None }
    }
}

struct JsonParser {
    chars: Vec<char>,
    pos: usize,
}

impl JsonParser {
    fn new(s: &str) -> Self {
        Self { chars: s.chars().collect(), pos: 0 }
    }
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\n' | '\r' | '\t')) {
            self.pos += 1;
        }
    }
    fn expect_lit(&mut self, lit: &str, v: JVal) -> Result<JVal, String> {
        for ch in lit.chars() {
            if self.next() != Some(ch) {
                return Err(format!("invalid json literal, expected {lit}"));
            }
        }
        Ok(v)
    }
    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut v: u16 = 0;
        for _ in 0..4 {
            let c = self.next().ok_or("unterminated unicode escape")?;
            let d = c.to_digit(16).ok_or("invalid unicode escape")? as u16;
            v = (v << 4) | d;
        }
        Ok(v)
    }
    fn parse_string(&mut self) -> Result<String, String> {
        if self.next() != Some('"') {
            return Err("expected string".into());
        }
        let mut out = String::new();
        loop {
            let Some(c) = self.next() else { return Err("unterminated string".into()) };
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let Some(esc) = self.next() else { return Err("unterminated escape".into()) };
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hi = self.parse_hex4()?;
                            let code = if (0xD800..=0xDBFF).contains(&hi) {
                                if self.next() != Some('\\') || self.next() != Some('u') {
                                    return Err("invalid surrogate pair".into());
                                }
                                let lo = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return Err("invalid low surrogate".into());
                                }
                                0x10000 + (((hi as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00))
                            } else {
                                hi as u32
                            };
                            let ch = char::from_u32(code).ok_or("invalid unicode scalar")?;
                            out.push(ch);
                        }
                        _ => return Err("invalid escape".into()),
                    }
                }
                c if (c as u32) < 0x20 => return Err("control char in string".into()),
                c => out.push(c),
            }
        }
    }
    fn parse_number(&mut self) -> Result<JVal, String> {
        let mut s = String::new();
        if self.peek() == Some('-') {
            s.push('-');
            self.pos += 1;
        }
        let mut digits = 0;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                s.push(c);
                self.pos += 1;
                digits += 1;
            } else {
                break;
            }
        }
        if digits == 0 {
            return Err("invalid number".into());
        }
        s.parse::<i64>().map(JVal::Num).map_err(|_| "number out of range".into())
    }
    fn parse_value(&mut self) -> Result<JVal, String> {
        self.skip_ws();
        match self.peek() {
            Some('{') => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                self.skip_ws();
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Ok(JVal::Obj(map));
                }
                loop {
                    self.skip_ws();
                    let key = self.parse_string()?;
                    self.skip_ws();
                    if self.next() != Some(':') {
                        return Err("expected ':'".into());
                    }
                    let val = self.parse_value()?;
                    map.insert(key, val);
                    self.skip_ws();
                    match self.next() {
                        Some(',') => continue,
                        Some('}') => return Ok(JVal::Obj(map)),
                        _ => return Err("expected ',' or '}'".into()),
                    }
                }
            }
            Some('[') => {
                self.pos += 1;
                let mut arr = Vec::new();
                self.skip_ws();
                if self.peek() == Some(']') {
                    self.pos += 1;
                    return Ok(JVal::Arr(arr));
                }
                loop {
                    let val = self.parse_value()?;
                    arr.push(val);
                    self.skip_ws();
                    match self.next() {
                        Some(',') => continue,
                        Some(']') => return Ok(JVal::Arr(arr)),
                        _ => return Err("expected ',' or ']'".into()),
                    }
                }
            }
            Some('"') => self.parse_string().map(JVal::Str),
            Some('t') => self.expect_lit("true", JVal::Bool(true)),
            Some('f') => self.expect_lit("false", JVal::Bool(false)),
            Some('n') => self.expect_lit("null", JVal::Null),
            Some(c) if c == '-' || c.is_ascii_digit() => self.parse_number(),
            _ => Err("invalid json value".into()),
        }
    }
}

fn parse_json(text: &str) -> Result<JVal, String> {
    let mut p = JsonParser::new(text);
    let v = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.chars.len() {
        return Err("trailing characters after json".into());
    }
    Ok(v)
}

fn normalize_config_entries(v: &JVal) -> Result<Vec<String>, String> {
    let arr = v.as_arr().ok_or("expected string array")?;
    let mut out: Vec<String> = Vec::new();
    for item in arr {
        let s = item.as_str().ok_or("array entries must be strings")?;
        if let Some(n) = normalize_entry(s) {
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    Ok(out)
}

fn config_flag_bool(v: &JVal) -> Option<bool> {
    if let Some(b) = v.as_bool() {
        return Some(b);
    }
    if let Some(n) = match v { JVal::Num(n) => Some(*n), _ => None } {
        return Some(n != 0);
    }
    if let Some(s) = v.as_str() {
        return parse_on_off(Some(s.trim().to_ascii_lowercase().as_str()));
    }
    None
}

fn config_scope_file(vd: &Path, id: &str) -> Option<Vec<String>> {
    for ext in ["list", "scope"] {
        let p = vd.join("scopes").join(format!("{id}.{ext}"));
        if let Ok(t) = fs::read_to_string(&p) {
            return Some(parse_scope_list(&t));
        }
    }
    None
}

fn collect_config_json(vd: &Path) -> String {
    let allow = parse_scope_list(&fs::read_to_string(vd.join("allow.list")).unwrap_or_default());
    let mut ids = enabled_ids(vd);
    if let Ok(rd) = fs::read_dir(vd.join("scopes")) {
        for ent in rd.flatten() {
            let p = ent.path();
            if matches!(p.extension().and_then(|s| s.to_str()), Some("list" | "scope")) {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    if valid_module_id(stem) && !ids.iter().any(|x| x == stem) {
                        ids.push(stem.to_string());
                    }
                }
            }
        }
    }
    ids.sort();
    ids.dedup();
    let mut scope_rows: Vec<String> = Vec::new();
    for id in &ids {
        if let Some(entries) = config_scope_file(vd, id) {
            scope_rows.push(format!("{}:{}", jstr(id), json_str_array(&entries)));
        }
    }
    let umount = parse_scope_list(&fs::read_to_string(vd.join("umount_scope.list")).unwrap_or_default());
    let flag_keys = ["use_uprobe", "use_tracepoint", "force_uprobe", "use_system_linker", "no_self_unload", "anon"];
    let mut flag_rows: Vec<String> = flag_keys
        .iter()
        .map(|k| format!("{}:{}", jstr(k), if flag_on(vd, k) { "true" } else { "false" }))
        .collect();
    flag_rows.push(format!("{}:{}", jstr("debugVisible"), if debug_visible(vd) { "true" } else { "false" }));
    format!(
        "{{\"schema\":1,\"exportedAt\":{},\"allow\":{},\"moduleScopes\":{{{}}},\"umountScope\":{},\"flags\":{{{}}}}}",
        epoch(),
        json_str_array(&allow),
        scope_rows.join(","),
        json_str_array(&umount),
        flag_rows.join(","),
    )
}

fn export_config_to(vd: &Path, path: &str) -> Result<String, String> {
    let cfg = collect_config_json(vd);
    atomic_write(Path::new(path), cfg.as_bytes())?;
    Ok(format!(
        "{{\"ok\":true,\"path\":{},\"bytes\":{},\"schema\":1}}",
        jstr(path), cfg.len()
    ))
}

fn import_config_from(vd: &Path, path: &str) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read config {path}: {e}"))?;
    let val = parse_json(&text)?;
    let obj = val.as_obj().ok_or("config root must be a JSON object")?;
    match obj.get("schema") {
        Some(JVal::Num(1)) => {}
        _ => return Err("unsupported config schema (expected 1)".into()),
    }

    // 先完整校验，再原子落盘；任何字段非法都不改动线上配置。
    let allow_entries = match obj.get("allow") {
        Some(v) => Some(normalize_config_entries(v)?),
        None => None,
    };
    let mut scopes: Option<Vec<(String, Vec<String>)>> = None;
    if let Some(v) = obj.get("moduleScopes") {
        let m = v.as_obj().ok_or("moduleScopes must be an object")?;
        let mut rows = Vec::new();
        for (id, ev) in m {
            if !valid_module_id(id) {
                return Err(format!("invalid module id {id:?}"));
            }
            rows.push((id.clone(), normalize_config_entries(ev)?));
        }
        scopes = Some(rows);
    }
    let umount_entries = match obj.get("umountScope") {
        Some(v) => Some(normalize_config_entries(v)?),
        None => None,
    };
    let mut flags: Option<Vec<(String, bool)>> = None;
    if let Some(v) = obj.get("flags") {
        let m = v.as_obj().ok_or("flags must be an object")?;
        let mut rows = Vec::new();
        for (k, fv) in m {
            let Some(on) = config_flag_bool(fv) else { return Err(format!("invalid flag value for {k}")) };
            if k == "debugVisible" || flag_paths(vd, k).is_some() {
                rows.push((k.clone(), on));
            }
        }
        flags = Some(rows);
    }

    let mut n_allow = 0usize;
    let mut n_modules = 0usize;
    let mut n_umount = 0usize;
    let mut n_flags = 0usize;
    if let Some(entries) = allow_entries {
        atomic_write(&vd.join("allow.list"), render_scope_list(&entries).as_bytes())?;
        n_allow = entries.len();
    }
    if let Some(rows) = scopes {
        for (id, entries) in rows {
            atomic_write(&vd.join("scopes").join(format!("{id}.list")), render_scope_list(&entries).as_bytes())?;
            n_modules += 1;
        }
    }
    if let Some(entries) = umount_entries {
        let rendered = render_scope_list(&entries);
        // 只恢复白名单真源；不触碰 global 排除名单。
        atomic_write(&vd.join("umount_scope.list"), rendered.as_bytes())?;
        n_umount = entries.len();
    }
    if let Some(rows) = flags {
        for (k, on) in rows {
            if k == "debugVisible" {
                let p = vd.join("debug.visible.flag");
                if on { atomic_write(&p, b"1\n")?; } else { let _ = fs::remove_file(&p); }
                n_flags += 1;
                continue;
            }
            let Some(paths) = flag_paths(vd, &k) else { continue };
            for (i, p) in paths.iter().enumerate() {
                if on {
                    if i == 0 || p.parent().map(|d| d.is_dir()).unwrap_or(false) {
                        atomic_write(p, b"1\n")?;
                    }
                } else {
                    let _ = fs::remove_file(p);
                }
            }
            n_flags += 1;
        }
    }
    // 即使配置内容与当前一致，也重写一次 enabled_modules.list 以触发 inotify 热重载。
    let ids = enabled_ids(vd);
    let mut body = String::new();
    for id in ids {
        body.push_str(&id);
        body.push('\n');
    }
    atomic_write(&vd.join("enabled_modules.list"), body.as_bytes())?;
    Ok(format!(
        "{{\"ok\":true,\"imported\":{{\"allow\":{n_allow},\"modules\":{n_modules},\"umount\":{n_umount},\"flags\":{n_flags}}}}}"
    ))
}

fn action_dry_run(vd: &Path, uid: &str, pkg: &str) -> Result<String, String> {
    let uid: u32 = uid.trim().parse().map_err(|_| "dry-run: invalid uid".to_string())?;
    let pkg = pkg.trim();
    if pkg.is_empty() {
        return Err("dry-run: missing pkg".into());
    }
    if pkg.len() > 128 || pkg.bytes().any(|b| b.is_ascii_control() || b == b' ' || b == b'\'' || b == b'"') {
        return Err("dry-run: invalid pkg".into());
    }
    let scope = crate::filter::load_scope_table(vd);
    let res = crate::filter::dry_run_process(uid, pkg, &scope);
    Ok(res.to_json())
}

fn action_clean_debugfs_now(vd: &Path) -> String {
    let (isolated, namespaces) = crate::monitor::isolate_debugfs_on_event("manual_webui");
    if isolated > 0 {
        let p = vd.join("manual_debugfs_hits.state");
        let total = read_u64_file(&p).saturating_add(isolated as u64);
        let _ = atomic_write(&p, format!("{total}\n").as_bytes());
    }
    format!(
        "{{\"ok\":true,\"reason\":\"manual_webui\",\"isolated\":{isolated},\"namespaces\":{namespaces},\"hits\":{isolated}}}"
    )
}

fn action_module_toggle(vd: &Path, id: &str, on: bool) -> Result<String, String> {
    if !valid_module_id(id) {
        return Err("module-toggle: invalid module id".into());
    }
    let dir = module_dirs(id)
        .into_iter()
        .find(|d| d.is_dir())
        .ok_or_else(|| format!("module-toggle: module {id:?} not found"))?;
    let disabled_marker = dir.join("disabled");
    let disable_marker = dir.join("disable");
    if on {
        let _ = fs::remove_file(&disabled_marker);
        let _ = fs::remove_file(&disable_marker);
    } else {
        // 任务书约定 disabled 标记；同时写兼容标记 disable，确保真实模块扫描器一致识别。
        atomic_write(&disabled_marker, b"1\n")?;
        let _ = atomic_write(&disable_marker, b"1\n");
    }
    let mut ids = enabled_ids(vd);
    if on {
        if !ids.iter().any(|x| x == id) {
            ids.push(id.to_string());
        }
        ids.sort();
    } else {
        ids.retain(|x| x != id);
    }
    let mut body = String::new();
    for x in &ids {
        body.push_str(x);
        body.push('\n');
    }
    atomic_write(&vd.join("enabled_modules.list"), body.as_bytes())?;
    Ok(format!(
        "{{\"ok\":true,\"id\":{},\"enabled\":{},\"marker\":\"disabled\",\"reload\":\"inotify\"}}",
        jstr(id), on
    ))
}

fn action_clear_circuit_full(vd: &Path) -> String {
    let old = action_clear_circuit(vd);
    let mut cleared = old.contains("\"cleared\":true");
    let _ = fs::remove_file(vd.join("crash_count.state"));
    let rp = vd.join("runtime_state");
    if let Ok(text) = fs::read_to_string(&rp) {
        let mut out = String::new();
        for line in text.lines() {
            if line.starts_with("circuit_open=") {
                if line.trim() == "circuit_open=1" { cleared = true; }
                out.push_str("circuit_open=0\n");
            } else if line.starts_with("crash_count=") {
                out.push_str("crash_count=0\n");
            } else if line.starts_with("lifecycle=") {
                out.push_str("lifecycle=active\n");
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
        let _ = atomic_write(&rp, out.as_bytes());
    }
    crate::monitor::record_runtime_event_to(
        &vd.to_string_lossy(), "circuit", 0, 0, "", "manual_reset",
    );
    format!(
        "{{\"ok\":true,\"cleared\":{cleared},\"crashCount\":0,\"event\":\"manual_reset\"}}"
    )
}

/// 顶层轻量控制入口：`zloader --dry-run/--clean-debugfs-now/--module-toggle/
/// --clear-circuit/--clear-umount-exclude/--export-config/--import-config`。
/// 必须在 clap/Tokio 之前调用。
pub fn maybe_run_control() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let first = args.first().map(|s| s.as_str())?;
    let vd = vardir();
    let result = match first {
        "--dry-run" => {
            let uid = args.get(1).ok_or_else(|| "dry-run: missing uid".to_string());
            let pkg = args.get(2).ok_or_else(|| "dry-run: missing pkg".to_string());
            match (uid, pkg) {
                (Ok(u), Ok(p)) => action_dry_run(&vd, u, p),
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        "--clean-debugfs-now" => Ok(action_clean_debugfs_now(&vd)),
        "--module-toggle" => {
            let id = args.get(1).ok_or_else(|| "module-toggle: missing module id".to_string());
            let state = args.get(2).ok_or_else(|| "module-toggle: missing 0|1".to_string());
            match (id, state) {
                (Ok(id), Ok(st)) => match parse_on_off(Some(st.as_str())) {
                    Some(on) => action_module_toggle(&vd, id, on),
                    None => Err("module-toggle: expected 0|1".into()),
                },
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        "--clear-circuit" => Ok(action_clear_circuit_full(&vd)),
        "--clear-umount-exclude" => action_clear_umount_exclude(&vd),
        "--set-umount-exclude" => {
            let body = args.get(1).ok_or_else(|| "set-umount-exclude: missing json".to_string());
            match body {
                Ok(b) => action_set_umount_exclude(&vd, b),
                Err(e) => Err(e),
            }
        }
        "--export-config" => {
            let path = args.get(1).map(String::as_str).unwrap_or("/sdcard/Download/zloader-backup.json");
            export_config_to(&vd, path)
        }
        "--import-config" => {
            let path = args.get(1).map(String::as_str).unwrap_or("/sdcard/Download/zloader-backup.json");
            import_config_from(&vd, path)
        }
        _ => return None,
    };
    match result {
        Ok(json) => {
            println!("{}", json);
            Some(0)
        }
        Err(e) => {
            println!("{{\"ok\":false,\"error\":{}}}", jstr(&e));
            Some(2)
        }
    }
}

fn dispatch(args: &[String]) -> Result<String, String> {
    dispatch_in(&vardir(), args)
}

fn dispatch_in(vd: &Path, args: &[String]) -> Result<String, String> {
    let vd = vd.to_path_buf();
    match args.first().map(|s| s.as_str()) {
        Some("status") => Ok(action_status(&vd)),
        Some("modules") => Ok(action_modules(&vd)),
        Some("apps") => Ok(action_apps(&vd)),
        Some("set-scope") => {
            let id = args.get(1).ok_or("set-scope: missing module_id")?;
            let body = args.get(2).ok_or("set-scope: missing json")?;
            action_set_scope(&vd, id, body)
        }
        Some("apply-preset") => {
            let id = args.get(1).ok_or("apply-preset: missing module_id")?;
            action_apply_preset(&vd, id)
        }
        Some("import-scopes") => action_import_scopes(&vd, args.get(1).map(|s| s.as_str())),
        Some("set-flag") => {
            let key = args.get(1).ok_or("set-flag: missing key")?;
            let on = parse_on_off(args.get(2).map(|s| s.as_str()))
                .ok_or("set-flag: expected on|off")?;
            action_set_flag(&vd, key, on)
        }
        Some("set-engine") => {
            let mode = args.get(1).ok_or("set-engine: missing mode")?;
            action_set_engine(&vd, mode)
        }
        Some("set-global-umount") | Some("set-umount-mode") => {
            let mode = args.get(1).ok_or("set-global-umount: missing mode")?;
            action_set_global_umount(&vd, mode)
        }
        Some("umount-backend") => Ok(format!(
            "{{\"ok\":true,\"umountBackend\":{},\"umount_backend\":{}}}",
            jstr(umount_backend_from_dir(&vd)), jstr(umount_backend_from_dir(&vd))
        )),
        Some("set-umount-backend") => {
            let mode = args.get(1).ok_or("set-umount-backend: missing mode")?;
            action_set_umount_backend(&vd, mode)
        }
        Some("umount-scope") => Ok(action_umount_scope(&vd)),
        Some("umount-exclude") => Ok(action_umount_exclude(&vd)),
        Some("clear-umount-exclude") => action_clear_umount_exclude(&vd),
        Some("set-umount-exclude") => {
            let body = args.get(1).ok_or("set-umount-exclude: missing json")?;
            action_set_umount_exclude(&vd, body)
        }
        Some("set-umount-scope") => {
            let body = args.get(1).ok_or("set-umount-scope: missing json")?;
            action_set_umount_scope(&vd, body)
        }
        Some("set-debug-visible") => {
            let on = parse_on_off(args.get(1).map(|s| s.as_str()))
                .ok_or("set-debug-visible: expected on|off")?;
            action_set_debug_visible(&vd, on)
        }
        Some("set-zygote-blacklist") => {
            let name = args.get(1).ok_or("set-zygote-blacklist: missing process name")?;
            let on = parse_on_off(args.get(2).map(|s| s.as_str()))
                .ok_or("set-zygote-blacklist: expected on|off")?;
            action_set_zygote_blacklist(&vd, name, on)
        }
        Some("repair-early-boot") => Ok(action_repair_early_boot(&vd)),
        Some("export-diag") | Some("export_diag") => action_export_diag(&vd),
        Some("clear-circuit") | Some("repair-circuit") => Ok(action_clear_circuit_full(&vd)),
        Some("dry-run") | Some("dry_run") => {
            let uid = args.get(1).ok_or("dry-run: missing uid")?;
            let pkg = args.get(2).ok_or("dry-run: missing pkg")?;
            action_dry_run(&vd, uid, pkg)
        }
        Some("clean-debugfs") | Some("clean-debugfs-now") => Ok(action_clean_debugfs_now(&vd)),
        Some("module-toggle") => {
            let id = args.get(1).ok_or("module-toggle: missing module id")?;
            let on = parse_on_off(args.get(2).map(|s| s.as_str()))
                .ok_or("module-toggle: expected 0|1")?;
            action_module_toggle(&vd, id, on)
        }
        Some("export-config") => {
            let path = args.get(1).map(|s| s.as_str()).unwrap_or("/sdcard/Download/zloader-backup.json");
            export_config_to(&vd, path)
        }
        Some("import-config") => {
            let path = args.get(1).map(|s| s.as_str()).unwrap_or("/sdcard/Download/zloader-backup.json");
            import_config_from(&vd, path)
        }
        other => Err(format!("unknown action {other:?}")),
    }
}

/// 入口：`zloader --webui-json <action> [args...]`。不是本子命令返回 None。
pub fn maybe_run() -> Option<i32> {
    if std::env::args().nth(1).as_deref() != Some(FLAG) {
        return None;
    }
    let args: Vec<String> = std::env::args().skip(2).collect();
    match dispatch(&args) {
        Ok(json) => {
            println!("{}", inject_i18n_meta(&json, "ok", &[]));
            Some(0)
        }
        Err(e) => {
            let (key, iargs): (&str, Vec<String>) = if let Some(rest) = e.strip_prefix("umount.prohibited:") {
                ("umount.prohibited", rest.split(',').map(String::from).collect())
            } else if let Some(rest) = e.strip_prefix("umount.conflict:") {
                ("umount.conflict", rest.split(',').map(String::from).collect())
            } else if e.starts_with("set-") || e.starts_with("invalid") || e.starts_with("unknown") {
                ("error.invalid_request", vec![e.clone()])
            } else {
                ("error.operation_failed", vec![e.clone()])
            };
            let base = format!("{{\"ok\":false,\"error\":{}}}", jstr(&e));
            println!("{}", inject_i18n_meta(&base, key, &iargs));
            Some(2)
        }
    }
}

/// F5：为 WebUI JSON 响应统一附加 `i18nKey` / `i18nArgs` 字段。
fn inject_i18n_meta(json: &str, key: &str, args: &[String]) -> String {
    let t = json.trim();
    if !t.starts_with('{') || !t.ends_with('}') || t.contains("\"i18nKey\"") {
        return json.to_string();
    }
    let args_json = json_str_array(args);
    format!("{},\"i18nKey\":{},\"i18nArgs\":{}}}", &t[..t.len()-1], jstr(key), args_json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zl_wj_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn json_escape_covers_quotes_backslash_and_controls() {
        assert_eq!(json_escape("a\"b\\c\nd\te"), "a\\\"b\\\\c\\nd\\te");
        assert_eq!(json_escape("\u{1}\u{1f}"), "\\u0001\\u001f");
        assert_eq!(json_escape("中文/😀"), "中文/😀");
    }

    #[test]
    fn module_id_and_pkg_whitelist() {
        assert!(valid_module_id("zloader_core-1.2"));
        for bad in ["", ".", "..", "a/b", "a b", "a\\b", "a".repeat(65).as_str(), "../x"] {
            assert!(!valid_module_id(bad), "{bad:?}");
        }
        assert!(valid_pkg("com.android.providers.media.module"));
        assert!(valid_pkg("a_b.c1"));
        for bad in ["", "*", "1abc", "com..x", "com.x-1", "a b", "a/b", &"a".repeat(129)] {
            assert!(!valid_pkg(bad), "{bad:?}");
        }
    }

    #[test]
    fn scope_list_round_trip_is_stable() {
        let src = "# c\nsystem_server\nuid:1000\ncom.foo.bar\ncom.foo.bar\nuid:10123\nuid:0\nbad pkg\n*ignored\n";
        let parsed = parse_scope_list(src);
        assert_eq!(parsed, vec!["uid:1000", "com.foo.bar", "uid:10123"]);
        let rendered = render_scope_list(&parsed);
        assert_eq!(parse_scope_list(&rendered), parsed);
    }

    #[test]
    fn zone_classification() {
        assert_eq!(zone_of_entry("uid:1000"), "CoreSystem");
        assert_eq!(zone_of_entry("com.google.android.providers.media.module"), "MediaFuse");
        assert_eq!(zone_of_entry("com.android.providers.media"), "MediaFuse");
        assert_eq!(zone_of_entry("com.example.app"), "App");
        assert_eq!(module_zone(&["com.a".into(), "uid:1000".into()]), "CoreSystem");
        assert_eq!(module_zone(&["com.google.android.providers.media.module".into()]), "MediaFuse");
        assert_eq!(module_zone(&["com.android.providers.media".into()]), "MediaFuse");
        assert_eq!(module_zone(&["com.a".into()]), "App");
    }

    #[test]
    fn packages_list_parse_and_system_flag() {
        let t = "com.example.app 10123 0 /data/user/0/com.example.app default:targetSdkVersion=34 3003\ncom.android.systemui 10002 0 /data/user/0/com.android.systemui platform 1000\nbad line\n";
        let rows = parse_packages_list(t);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], ("com.android.systemui".into(), 10002, false));
        assert_eq!(rows[1], ("com.example.app".into(), 10123, false));
        let t2 = "com.foo 1000 0 /data/user/0/com.foo platform 1000\n";
        assert!(parse_packages_list(t2)[0].2);
    }

    #[test]
    fn set_scope_json_validation_and_strict_escape() {
        assert_eq!(
            parse_set_scope_json("{\"entries\":[\"com.a\",\"system_server\",\"com.a\"]}").unwrap(),
            vec!["com.a", "uid:1000"]
        );
        assert!(parse_set_scope_json("{\"entries\":[\"../etc/passwd\"]}").is_err());
        assert!(parse_set_scope_json("{\"entries\":[\"a\\\"b\"]}").is_err());
        assert!(parse_set_scope_json("{\"other\":[]}").is_err());
    }

    #[test]
    fn set_scope_action_writes_atomically_with_validated_ids() {
        let vd = tmpdir("set");
        let r = action_set_scope(&vd, "mod_a", "{\"entries\":[\"com.x.y\",\"uid:1000\"]}").unwrap();
        assert!(r.contains("\"count\":2"));
        let on_disk = fs::read_to_string(vd.join("scopes/mod_a.list")).unwrap();
        assert_eq!(on_disk, "com.x.y\nuid:1000\n");
        assert!(action_set_scope(&vd, "../evil", "{\"entries\":[]}").is_err());
        assert!(action_set_scope(&vd, "ok_id", "{\"entries\":[\"bad pkg\"]}").is_err());
        let _ = fs::remove_dir_all(&vd);
    }

    #[test]
    fn modules_action_reads_enabled_and_scope() {
        let vd = tmpdir("mods");
        fs::create_dir_all(vd.join("scopes")).unwrap();
        let mods = vd.join("modules");
        fs::create_dir_all(mods.join("mod.a")).unwrap();
        fs::create_dir_all(mods.join("mod.b")).unwrap();
        fs::create_dir_all(mods.join("mod.off")).unwrap();
        fs::write(mods.join("mod.off/disable"), b"").unwrap();
        fs::write(vd.join("enabled_modules.list"), "# c\nmod.a\nmod.b\nmod.off\nmod.ghost\n../bad\nmod.a\n").unwrap();
        fs::write(vd.join("scopes/mod.a.list"), "uid:1000\ncom.foo\n").unwrap();
        fs::write(vd.join("scopes/mod.off.list"), "com.bar\n").unwrap();
        fs::write(vd.join("scopes/mod.ghost.list"), "com.ghost\n").unwrap();
        let j = action_modules_in_roots(&vd, &[mods]);
        assert!(j.contains("\"id\":\"mod.a\""));
        assert!(j.contains("\"zone\":\"CoreSystem\""));
        assert!(j.contains("\"source\":\"manual\""));
        assert!(j.contains("\"id\":\"mod.b\""));
        assert_eq!(j.matches("\"id\":\"mod.a\"").count(), 1);
        assert!(!j.contains("../bad"));
        assert!(!j.contains("mod.ghost"), "Removed 幽灵模块不得出现在列表");
        assert!(j.contains("\"id\":\"mod.off\",") && j.contains("\"enabled\":false"));
        let _ = fs::remove_dir_all(&vd);
    }

    #[test]
    fn status_prefers_ksu_protocol_state_over_runtime_state() {
        let vd = tmpdir("ksustat");
        fs::create_dir_all(&vd).unwrap();
        fs::write(vd.join("runtime_state"), "version=v0.6.5-134-debug\nksu_protocol=unknown\n").unwrap();
        assert!(action_status(&vd).contains("\"ksuProtocol\":\"unknown\""));
        fs::write(vd.join("ksu_protocol.state"), "protocol=unavailable\n").unwrap();
        assert!(action_status(&vd).contains("\"ksuProtocol\":\"unavailable\""));
        fs::remove_file(vd.join("ksu_protocol.state")).unwrap();
        fs::write(vd.join("runtime_state"), "ksu_protocol=apatch\n").unwrap();
        assert!(action_status(&vd).contains("\"ksuProtocol\":\"apatch\""));
        let _ = fs::remove_dir_all(&vd);
    }

    #[test]
    fn set_flag_toggles_and_status_reports_flags() {
        let vd = tmpdir("flag");
        fs::write(vd.join("runtime_state"), "version=zld100-debug\nmode=zygisk\ndaemon_pid=0\n").unwrap();
        assert!(action_status(&vd).contains("\"flags\":{\"use_uprobe\":false,\"use_system_linker\":false,\"no_self_unload\":false,\"anon\":false}"));
        action_set_flag(&vd, "use_system_linker", true).unwrap();
        action_set_flag(&vd, "anon", true).unwrap();
        assert!(vd.join("use_system_linker.flag").is_file());
        assert!(vd.join("anon_thirdparty.flag").is_file());
        let j = action_status(&vd);
        assert!(j.contains("\"flags\":{\"use_uprobe\":false,\"use_system_linker\":true,\"no_self_unload\":false,\"anon\":true}"));
        action_set_flag(&vd, "use_system_linker", false).unwrap();
        assert!(!vd.join("use_system_linker.flag").exists());
        assert!(action_set_flag(&vd, "bogus", true).is_err());
        let _ = fs::remove_dir_all(&vd);
    }

    #[test]
    fn status_exposes_p99_raw_timing_and_last_error() {
        let vd = tmpdir("telemetry");
        fs::write(
            vd.join("runtime_state"),
            "version=vega101-0000000000-debug\nmode=zygisk\ndaemon_pid=0\ninject_p50_us=12\ninject_p95_us=34\ninject_p99_us=56\nlast_error=boom % \"x\"\n",
        ).unwrap();
        let j = action_status(&vd);
        assert!(j.contains("\"inject_p99_us\":56"), "{j}");
        assert!(j.contains("\"last_error\":\"boom % \\\"x\\\"\""), "{j}");
        let key = "\"webui_json_us\":";
        let pos = j.find(key).expect("webui_json_us field");
        let digits: String = j[pos + key.len()..].chars().take_while(|c| c.is_ascii_digit()).collect();
        assert!(!digits.is_empty(), "webui_json_us must be numeric: {j}");
        let _ = fs::remove_dir_all(&vd);
    }

    #[test]
    fn zygote_blacklist_action_and_status_roundtrip() {
        let vd = tmpdir("zblack");
        fs::write(vd.join("runtime_state"), "version=vega101-0000000000-debug\nmode=zygisk\ndaemon_pid=0\n").unwrap();
        let r = action_set_zygote_blacklist(&vd, "zygote_ocomp", true).unwrap();
        assert!(r.contains("zygote_ocomp"));
        assert!(action_set_zygote_blacklist(&vd, "usap64", true).is_ok());
        assert!(action_set_zygote_blacklist(&vd, "bad name", true).is_err());
        let on_disk = fs::read_to_string(vd.join("zygote_blacklist.list")).unwrap();
        assert_eq!(on_disk, "usap64\nzygote_ocomp\n");
        let j = action_status(&vd);
        assert!(j.contains("\"zygoteBlacklist\":[\"usap64\",\"zygote_ocomp\"]"), "{j}");
        action_set_zygote_blacklist(&vd, "usap64", false).unwrap();
        assert_eq!(fs::read_to_string(vd.join("zygote_blacklist.list")).unwrap(), "zygote_ocomp\n");
        let _ = fs::remove_dir_all(&vd);
    }

    #[test]
    fn repair_early_boot_clears_markers() {
        let vd = tmpdir("repair");
        fs::create_dir_all(vd.join("early_boot_missed")).unwrap();
        fs::write(vd.join("early_boot_missed/mod.a"), "1").unwrap();
        fs::write(vd.join("quarantine.state"), "x").unwrap();
        let j = action_repair_early_boot(&vd);
        assert!(j.contains("\"repaired\":2"));
        assert!(!vd.join("early_boot_missed/mod.a").exists());
        assert!(!vd.join("quarantine.state").exists() || fs::read_to_string(vd.join("quarantine.state")).unwrap().is_empty());
        let _ = fs::remove_dir_all(&vd);
    }
}

#[cfg(test)]
mod proptests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zl_wj_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    struct Sm64(u64);
    impl Sm64 {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// 校验一个完整 JSON 字符串字面量（含首尾引号）：无原始控制字符、转义合法、无未转义引号。
    fn json_string_ok(s: &str) -> bool {
        let b = s.as_bytes();
        if b.len() < 2 || b[0] != b'"' || b[b.len() - 1] != b'"' {
            return false;
        }
        let mut i = 1usize;
        let end = b.len() - 1;
        while i < end {
            let c = b[i];
            if c == b'"' || c < 0x20 {
                return false;
            }
            if c == b'\\' {
                i += 1;
                if i >= end {
                    return false;
                }
                match b[i] {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 1,
                    b'u' => {
                        if i + 4 >= end {
                            return false;
                        }
                        for k in 1..=4 {
                            if !b[i + k].is_ascii_hexdigit() {
                                return false;
                            }
                        }
                        i += 5;
                    }
                    _ => return false,
                }
            } else {
                i += 1;
            }
        }
        true
    }

    /// Prop-D（后端半）：随机恶意字符串经 jstr/json_escape 后仍是合法 JSON 字符串字面量，
    /// 且 set-scope 写入/重载幂等、非法输入零副作用。
    #[test]
    fn prop_d_webui_json_escape_and_set_scope_idempotent() {
        let atoms = ["\"", "\\", "\n", "\r", "\t", "\u{1}", "\u{1f}", "中", "😀", "a", "com.example", " ", "/", "u0041", "]"];
        let mut rng = Sm64(0xD00D_0000_0004);
        for step in 0..3000 {
            let n = match step % 4 {
                0 => 0,
                1 => 1 + rng.below(8),
                2 => 40 + rng.below(60),
                _ => 512,
            };
            let mut s = String::new();
            for _ in 0..n {
                s.push_str(atoms[rng.below(atoms.len())]);
            }
            let lit = jstr(&s);
            assert!(json_string_ok(&lit), "step {step}: not a valid JSON string: {lit:?}");
            assert!(!lit.contains('\n') && !lit.contains('\r') && !lit.contains('\t'));
            // 转义长度上界：每个控制/引号/反斜杠最多膨胀 6 倍 + 2 引号
            assert!(lit.len() <= s.len() * 6 + 2);
            // 空串
            assert_eq!(jstr(""), "\"\"");
        }
        assert_eq!(jstr("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");

        // set-scope 随机序列：写入 → 读回 → 归一化 → 幂等；非法注入零副作用
        let vd = std::env::temp_dir().join(format!("zl_wj_prop_{}", std::process::id()));
        let _ = fs::remove_dir_all(&vd);
        let ids = ["mod.a", "mod-b", "mod_c.1", "x"];
        let pkgs = ["com.example.app", "com.android.providers.media.module", "a.b.c_d", "com.google.android.providers.media.module", "com.x"];
        let mut last: Option<(String, Vec<String>)> = None;
        for step in 0..400 {
            let id = ids[rng.below(ids.len())];
            let cnt = rng.below(5);
            let mut raw: Vec<String> = Vec::new();
            for _ in 0..cnt {
                match rng.below(4) {
                    0 => raw.push(pkgs[rng.below(pkgs.len())].to_string()),
                    1 => raw.push(format!("uid:{}", 1000 + rng.below(20000))),
                    2 => raw.push("system_server".to_string()),
                    _ => raw.push(pkgs[rng.below(pkgs.len())].to_string()),
                }
            }
            let lit_entries: Vec<String> = raw.iter().map(|e| jstr(e)).collect();
            let body = format!("{{\"entries\":[{}]}}", lit_entries.join(","));
            let res = action_set_scope(&vd, id, &body);
            assert!(res.is_ok(), "step {step}: {body} -> {res:?}");
            let path = vd.join("scopes").join(format!("{id}.list"));
            let disk1 = fs::read_to_string(&path).unwrap();
            let reloaded = parse_scope_list(&disk1);
            // 幂等：同样内容再写一次字节完全一致
            action_set_scope(&vd, id, &body).unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), disk1, "step {step}: rewrite not idempotent");
            // render→parse 往返稳定
            assert_eq!(parse_scope_list(&render_scope_list(&reloaded)), reloaded);
            // 归一化：uid:1000 / system_server 均落为 uid:1000 且去重
            for e in &reloaded {
                assert!(e == "*" || e == "@none" || valid_pkg(e) || valid_uid_entry(e));
                assert_eq!(normalize_entry(e).as_deref(), Some(e.as_str()));
            }
            assert!(reloaded.iter().filter(|e| *e == "uid:1000").count() <= 1);
            assert!(!reloaded.iter().any(|e| e == "system_server"));
            last = Some((id.to_string(), reloaded));

            // 非法注入：带引号/反斜杠/路径/空串/超长包名 一律 Err 且磁盘内容不变
            if step % 5 == 0 {
                let bad_bodies = [
                    "{\"entries\":[\"com.ok\\\"\"]}",
                    "{\"entries\":[\"../etc/passwd\"]}",
                    "{\"entries\":[\"a b\"]}",
                    "{\"entries\":[\"\"],\"x\":1}",
                    "{\"entries\":[\"com.ok\"]} trailing",
                    "{\"entries\":\"com.ok\"}",
                    &format!("{{\"entries\":[\"{}\"]}}", "a".repeat(200)),
                    "{\"entries\":[\"com.ok\\\\\"]}",
                    "{\"entries\":[\"中文包.名\"]}",
                ];
                let bad = bad_bodies[rng.below(bad_bodies.len())];
                let before = fs::read_to_string(&path).unwrap();
                assert!(action_set_scope(&vd, id, bad).is_err(), "step {step}: malicious body accepted: {bad}");
                assert_eq!(fs::read_to_string(&path).unwrap(), before, "step {step}: failed write must not touch disk");
                let long_id = "a".repeat(65);
                let bad_ids = ["../evil", "a/b", "", "a b", ".", "..", long_id.as_str()];
                let bid = bad_ids[rng.below(bad_ids.len())];
                assert!(action_set_scope(&vd, bid, "{\"entries\":[]}").is_err(), "step {step}: bad id {bid:?}");
            }
        }
        if let Some((id, entries)) = last {
            fs::create_dir_all(&vd).unwrap();
            let mods = vd.join("modules");
            for m in ["mod.a", "mod-b", "mod_c.1", "x"] {
                fs::create_dir_all(mods.join(m)).unwrap();
            }
            fs::write(vd.join("enabled_modules.list"), "mod.a\nmod-b\nmod_c.1\nx\n").unwrap();
            let j = action_modules_in_roots(&vd, &[mods]);
            assert!(j.contains(&jstr(&id)));
            assert_eq!(j.matches(&format!("\"id\":{}", jstr(&id))).count(), 1);
            assert!(j.contains(&format!("\"count\":{}", entries.len())));
        }
        let _ = fs::remove_dir_all(&vd);
    }
    /// Prop-E（应用序列化）：随机应用名（引号/反斜杠/中文/Emoji/控制字符）经 apps_array
    /// 输出后必须是合法 JSON 字符串且字段完整，无截断、无丢失。
    #[test]
    fn prop_webui_json_apps_roundtrip() {
        let atoms = ["\"", "\\", "/", "\u{1}", "\u{1f}", "中", "文", "应用", "😀", "📦", "a", "Z", " ", "=", "\u{7f}"];
        let mut rng = Sm64(0xA990_0000_0005);
        let vd = std::env::temp_dir().join(format!("zl_wj_apps_prop_{}", std::process::id()));
        let _ = fs::remove_dir_all(&vd);
        fs::create_dir_all(&vd).unwrap();
        let mut pkgs: Vec<String> = Vec::new();
        let mut labels: Vec<String> = Vec::new();
        let mut lines: Vec<String> = Vec::new();
        for i in 0..600usize {
            let mut label = String::new();
            let n = 1 + rng.below(12);
            for _ in 0..n {
                label.push_str(atoms[rng.below(atoms.len())]);
            }
            if label.trim().is_empty() { label.push_str("应用\"😀"); }
            let pkg = format!("com.zl.prop{}.app_{}", i, rng.below(97));
            pkgs.push(pkg.clone());
            labels.push(label.clone());
            let uid = if i % 7 == 0 { 10000 + rng.below(9000) } else { 1000 + rng.below(90000) };
            lines.push(format!("{pkg} {uid} 0 0 0 0 0 0 0"));
        }
        fs::write(vd.join("packages.list"), lines.join("\n")).unwrap();
        let labels_text: String = pkgs.iter().zip(labels.iter()).map(|(p, l)| format!("{p}={l}\n")).collect();
        fs::write(vd.join("app_labels.list"), labels_text).unwrap();
        let out = action_apps(&vd);
        assert!(out.starts_with("{\"ok\":true,\"apps\":["), "prefix");
        assert!(out.ends_with("]}"), "suffix");
        let mut sorted: Vec<usize> = (0..pkgs.len()).collect();
        sorted.sort_by(|&a, &b| pkgs[a].cmp(&pkgs[b]));
        assert_eq!(out.matches("\"pkg\":").count(), pkgs.len());
        assert_eq!(out.matches("\"ksu://icon/").count(), pkgs.len());
        assert_eq!(out.matches("\"iconUri\":").count(), pkgs.len());
        for &i in &sorted {
            let lit_pkg = jstr(&pkgs[i]);
            let lit_label = jstr(labels[i].trim());
            assert!(json_string_ok(&lit_pkg), "pkg literal invalid at {i}");
            assert!(json_string_ok(&lit_label), "label literal invalid at {i}: {lit_label:?}");
            let needle = format!(
                "{{\"pkg\":{},\"uid\":",
                lit_pkg
            );
            let pos = out.find(&needle);
            assert!(pos.is_some(), "missing pkg/uid at {i}: {needle}");
            let tail = &out[pos.unwrap()..];
            let lbl = format!(",\"label\":{},", lit_label);
            assert!(tail.contains(&lbl), "label lost/changed at {i}: {lit_label:?} tail={tail}");
            let icon = jstr(&format!("ksu://icon/{}", pkgs[i]));
            assert!(tail.contains(&format!(",\"iconUri\":{},", icon)), "iconUri mismatch at {i}");
        }
        // 非法包名行不得产生半残 JSON 条目
        fs::write(vd.join("packages.list"), "bad pkg\ncom.ok.app 10123 0 0\n../evil 10001 0 0\n").unwrap();
        let out2 = action_apps(&vd);
        assert_eq!(out2.matches("\"pkg\":").count(), 1);
        assert!(out2.contains("\"pkg\":\"com.ok.app\""));
        let _ = fs::remove_dir_all(&vd);
    }

    /// v1.0 属性：作用域合并幂等/去重有序 + umount 三态往返。
    #[test]
    fn prop_scope_merge_idempotent_ordered_and_umount_roundtrip() {
        let atoms = ["com.example.app", "uid:1000", "system_server", "com.android.providers.media.module", "*", "@none", "uid:10123", "bad pkg", "", "com.x", "com.x"];
        let mut rng = Sm64(0x5C0E_0000_0008);
        let mut list_ok = 0usize;
        for step in 0..600 {
            fn rand_scope(rng: &mut Sm64, atoms: &[&str]) -> String {
                let mut t = String::new();
                for k in 0..(1 + rng.below(8)) {
                    if k > 0 { t.push_str(if rng.below(3) == 0 { "# comment\n" } else { "\n" }); }
                    t.push_str(atoms[rng.below(atoms.len())]);
                }
                t
            }
            let s1 = parse_scope_list(&rand_scope(&mut rng, &atoms));
            let x = parse_scope_list(&rand_scope(&mut rng, &atoms));
            let merged1 = parse_scope_list(&format!("{}{}{}", render_scope_list(&s1), render_scope_list(&x), render_scope_list(&x)));
            let merged2 = parse_scope_list(&format!("{}{}", render_scope_list(&s1), render_scope_list(&x)));
            assert_eq!(merged1, merged2, "step {step} seed=0x5C0E00000008: merge not idempotent");
            // 无重复且以首现顺序确定
            let mut seen = Vec::new();
            for e in &merged1 {
                assert!(!seen.contains(e), "step {step}: duplicate {e}");
                let before = s1.iter().chain(x.iter()).position(|z| z == e).unwrap();
                let pos = merged1.iter().position(|z| z == e).unwrap();
                assert!(pos <= before, "step {step}: order changed {e}");
                seen.push(e.clone());
            }
            assert_eq!(parse_scope_list(&render_scope_list(&merged1)), merged1);
            list_ok += merged1.len();
        }
        assert!(list_ok > 0);
        // 分类完备性（经 common 统一分类）
        let ids = ["", "keymint", "hma", "fusehide", "zloader", "random"];
        for step in 0..600 {
            let id = ids[rng.below(ids.len())];
            let name = ids[rng.below(ids.len())];
            let c = module_category(id, name);
            assert!(["tee", "hma", "fusehide", "core", "app"].contains(&c), "step {step}: {c}");
        }
        // umount 三态往返：normalize → file value → normalize 恒等，且 action_set_global_umount 落盘可读。
        let vd = std::env::temp_dir().join(format!("zl_wj_umount_prop_{}", std::process::id()));
        let _ = fs::remove_dir_all(&vd);
        fs::create_dir_all(&vd).unwrap();
        let modes = ["off", "default", "whitelist"];
        for step in 0..600 {
            let m = modes[rng.below(3)];
            let fv = umount_mode_file_value(m).unwrap();
            assert_eq!(normalize_umount_mode(fv), m, "step {step} seed=0x5C0E00000008");
            if step % 30 == 0 {
                let r = action_set_global_umount(&vd, m).unwrap();
                assert!(r.contains(&format!("\"mode\":\"{m}\"")), "step {step}: {r}");
                let st = read_kv_map(&vd.join("runtime_state"));
                assert_eq!(global_umount_mode(&vd, &st), m, "step {step}");
            }
            let junk = format!("{}{}", m, "x");
            assert!(action_set_global_umount(&vd, &junk).is_err());
        }
        let _ = fs::remove_dir_all(&vd);
    }


    #[test]
    fn use_uprobe_and_no_self_unload_flags_roundtrip() {
        let vd = tmpdir("flags4");
        fs::write(vd.join("runtime_state"), "version=vega101-0000000000-debug\nmode=zygisk\ndaemon_pid=0\n").unwrap();
        let j0 = action_status(&vd);
        assert!(j0.contains("\"flags\":{\"use_uprobe\":false,\"use_system_linker\":false,\"no_self_unload\":false,\"anon\":false}"), "{j0}");
        action_set_flag(&vd, "use_uprobe", true).unwrap();
        action_set_flag(&vd, "no_self_unload", true).unwrap();
        assert!(vd.join("use_uprobe.flag").is_file());
        assert!(vd.join("no_self_unload.flag").is_file());
        let j1 = action_status(&vd);
        assert!(j1.contains("\"flags\":{\"use_uprobe\":true,\"use_system_linker\":false,\"no_self_unload\":true,\"anon\":false}"), "{j1}");
        action_set_flag(&vd, "use_uprobe", false).unwrap();
        action_set_flag(&vd, "no_self_unload", false).unwrap();
        assert!(!vd.join("use_uprobe.flag").exists());
        assert!(!vd.join("no_self_unload.flag").exists());
        let _ = fs::remove_dir_all(&vd);
    }

    #[test]
    fn global_umount_and_umount_scope_roundtrip() {
        let vd = tmpdir("umscope");
        fs::write(vd.join("runtime_state"), "version=vega101-0000000000-debug\nmode=zygisk\ndaemon_pid=0\numount_mode=off\n").unwrap();
        fs::write(vd.join("umount_exclude.list"), "com.keepout\n").unwrap();
        let r = action_set_global_umount(&vd, "whitelist").unwrap();
        assert!(r.contains("\"mode\":\"whitelist\""), "{r}");
        assert_eq!(fs::read_to_string(vd.join("umount.mode")).unwrap(), "custom\n");
        let st = fs::read_to_string(vd.join("runtime_state")).unwrap();
        assert!(st.contains("umount_mode=custom\n"), "runtime_state not updated: {st}");
        assert!(st.contains("umount_mode_api=whitelist\n"), "{st}");
        let empty = action_umount_scope(&vd);
        assert!(empty.contains("\"entries\":[]"), "must not fall back to umount_exclude.list: {empty}");
        let w = action_set_umount_scope(&vd, "{\"entries\":[\"com.example.keep\",\"uid:10234\"]}").unwrap();
        assert!(w.contains("\"count\":2"), "{w}");
        assert!(w.contains("\"sigusr1\":false"), "scope save must explicitly report SIGUSR1 result: {w}");
        assert_eq!(
            fs::read_to_string(vd.join("umount_scope.list")).unwrap(),
            "com.example.keep\nuid:10234\n"
        );
        assert_eq!(
            fs::read_to_string(vd.join("umount_exclude.list")).unwrap(),
            "com.keepout\n",
            "scope save must not overwrite global exclude list"
        );
        let read = action_umount_scope(&vd);
        assert!(read.contains("\"com.example.keep\""), "{read}");
        assert!(read.contains("\"uid:10234\""), "{read}");
        assert!(action_status(&vd).contains("\"umountScopeEntries\":[\"com.example.keep\",\"uid:10234\"]"));
        assert!(action_set_umount_scope(&vd, "{\"entries\":[\"bad pkg\"]}").is_err());
        let _ = fs::remove_dir_all(&vd);
    }

    #[test]
    fn clear_umount_exclude_empties_list_and_zeroes_runtime_count() {
        let vd = tmpdir("clearexcl");
        fs::write(vd.join("umount_exclude.list"), "com.a\ncom.b\n").unwrap();
        fs::write(vd.join("runtime_state"), "umount_exclude_scope=2\n").unwrap();
        let out = action_clear_umount_exclude(&vd).unwrap();
        assert!(out.contains("\"ok\":true") && out.contains("\"cleared\":2") && out.contains("\"count\":0"), "{out}");
        assert_eq!(fs::read_to_string(vd.join("umount_exclude.list")).unwrap(), "");
        assert!(fs::read_to_string(vd.join("runtime_state")).unwrap().contains("umount_exclude_scope=0\n"));
        let again = action_clear_umount_exclude(&vd).unwrap();
        assert!(again.contains("\"cleared\":0") && again.contains("\"count\":0"), "{again}");
        let _ = fs::remove_dir_all(&vd);
    }

    #[test]
    fn set_umount_exclude_cleans_entries_persists_and_reports_sigusr1() {
        let vd = tmpdir("setexcl");
        fs::write(vd.join("umount_exclude.list"), "com.stale.residual\n").unwrap();
        let out = action_set_umount_exclude(
            &vd,
            "{\"entries\":[\"com.example.keep\",\"uid:10234\",\"com.example.keep\"]}",
        )
        .unwrap();
        assert!(out.contains("\"ok\":true") && out.contains("\"count\":2"), "{out}");
        assert!(out.contains("\"sigusr1\":false"), "no daemon in unit test: {out}");
        assert_eq!(
            fs::read_to_string(vd.join("umount_exclude.list")).unwrap(),
            "com.example.keep\nuid:10234\n"
        );
        let listed = action_umount_exclude(&vd);
        assert!(listed.contains("\"com.example.keep\"") && listed.contains("\"uid:10234\""), "{listed}");
        assert!(action_status(&vd).contains("\"umountExcludeEntries\":[\"com.example.keep\",\"uid:10234\"]"));
        assert!(action_set_umount_exclude(&vd, "{\"entries\":[\"*\"]}").is_err());
        assert!(action_set_umount_exclude(&vd, "{\"entries\":[\"uid:1000\"]}").is_err());
        assert!(action_set_umount_exclude(&vd, "{\"entries\":[\"bad pkg\"]}").is_err());
        // 空名单仍允许保存为空文件（清除所有排除项）。
        let empty = action_set_umount_exclude(&vd, "{\"entries\":[]}").unwrap();
        assert!(empty.contains("\"count\":0"), "{empty}");
        assert_eq!(fs::read_to_string(vd.join("umount_exclude.list")).unwrap(), "");
        let _ = fs::remove_dir_all(&vd);
    }

    #[test]
    fn repair_early_boot_clears_missed_quarantine_and_circuit() {
        let vd = tmpdir("repair");
        fs::create_dir_all(vd.join("early_boot_missed")).unwrap();
        fs::write(vd.join("early_boot_missed/mod_a"), "x").unwrap();
        fs::write(vd.join("early_boot_missed/mod_b"), "y").unwrap();
        fs::write(vd.join("missed_early_boot.state"), "missed|mod_a,mod_b\n").unwrap();
        fs::write(vd.join("quarantine.state"), "crash-burst").unwrap();
        fs::write(vd.join("circuit_open.state"), "open").unwrap();
        let r = action_repair_early_boot(&vd);
        assert!(r.contains("\"ok\":true"), "{r}");
        assert!(r.contains("\"repaired\":5"), "{r}");
        assert!(!vd.join("missed_early_boot.state").exists());
        assert!(!vd.join("quarantine.state").exists());
        assert!(!vd.join("circuit_open.state").exists());
        assert_eq!(fs::read_dir(vd.join("early_boot_missed")).unwrap().count(), 0);
        assert!(vd.join("early_boot_repair.epoch").is_file());
        let _ = fs::remove_dir_all(&vd);
    }

    #[test]
    fn t1_webui_umount_backend_roundtrip_and_validation() {
        let vd = std::env::temp_dir().join(format!("zl_webui_uback_{}", std::process::id()));
        let _ = fs::create_dir_all(&vd);
        assert_eq!(umount_backend_from_dir(&vd), "auto");
        let ok = action_set_umount_backend(&vd, "force_ns_cache").unwrap();
        assert!(ok.contains("\"umountBackend\":\"force_ns_cache\""), "{ok}");
        assert!(ok.contains("\"sigusr1\":"), "backend save must explicitly attempt SIGUSR1: {ok}");
        assert_eq!(fs::read_to_string(vd.join("umount.backend")).unwrap(), "force_ns_cache\n");
        assert_eq!(umount_backend_from_dir(&vd), "force_ns_cache");
        let ok2 = action_set_umount_backend(&vd, "SUSFS_ONLY").unwrap();
        assert!(ok2.contains("susfs_only"), "{ok2}");
        assert!(action_set_umount_backend(&vd, "bogus").is_err());
        assert!(normalize_umount_backend("auto").is_some());
        let _ = fs::remove_dir_all(&vd);
    }


    #[test]
    fn t6_system_app_labels_are_pkg_or_i18n_key_without_hardcoded_chinese() {
        assert_eq!(known_app_label("system_server"), "system_server");
        assert_eq!(known_app_label("com.android.systemui"), "com.android.systemui");
        assert_eq!(known_app_label("com.android.settings"), "com.android.settings");
        assert_eq!(app_display_i18n_key("com.android.settings"), Some("app_settings"));
        assert_eq!(app_display_i18n_key("com.android.bluetooth"), Some("app_bluetooth"));
        assert_eq!(app_display_i18n_key("com.example.app"), None);
        let src = include_str!("webui_json.rs");
        assert!(!src.contains("\"系统服务\""));
        assert!(!src.contains("\"系统界面\""));
        assert!(!src.contains("\"媒体存储\""));
    }

    #[test]
    fn json_parser_and_config_backup_roundtrip_and_atomic_validation() {
        let parsed = parse_json("{\"a\":[true,false,null,-7,\"x\\\"y\\u4e2d\"],\"o\":{\"b\":1}}").unwrap();
        let obj = parsed.as_obj().unwrap();
        assert_eq!(obj.get("o").and_then(|v| v.as_obj()).and_then(|o| o.get("b")).and_then(|v| match v { JVal::Num(n) => Some(*n), _ => None }), Some(1));
        assert!(parse_json("{\"a\":1} trailing").is_err());

        let vd = tmpdir("cfg122");
        fs::create_dir_all(vd.join("scopes")).unwrap();
        fs::write(vd.join("allow.list"), "com.demo.app\nuid:1000\n").unwrap();
        fs::write(vd.join("enabled_modules.list"), "mod_a\nmod_b\n").unwrap();
        fs::write(vd.join("scopes/mod_a.list"), "com.demo.app\n").unwrap();
        fs::write(vd.join("scopes/mod_b.list"), "uid:10123\n").unwrap();
        fs::write(vd.join("umount_scope.list"), "com.other\n").unwrap();
        fs::write(vd.join("use_uprobe.flag"), "1\n").unwrap();
        fs::write(vd.join("debug.visible.flag"), "1\n").unwrap();
        let backup = vd.join("backup.json");

        let exp = export_config_to(&vd, backup.to_str().unwrap()).unwrap();
        assert!(exp.contains("\"ok\":true") && exp.contains("\"schema\":1"), "{exp}");
        let exported = fs::read_to_string(&backup).unwrap();
        for needle in ["\"schema\":1", "\"allow\":[\"com.demo.app\",\"uid:1000\"]", "\"moduleScopes\":{", "\"mod_a\":[\"com.demo.app\"]", "\"umountScope\":[\"com.other\"]", "\"use_uprobe\":true", "\"debugVisible\":true"] {
            assert!(exported.contains(needle), "missing {needle} in {exported}");
        }

        fs::write(vd.join("allow.list"), "com.changed\n").unwrap();
        fs::write(vd.join("scopes/mod_a.list"), "com.changed\n").unwrap();
        fs::write(vd.join("umount_scope.list"), "com.changed\n").unwrap();
        fs::write(vd.join("umount_exclude.list"), "com.keepout\n").unwrap();
        let _ = fs::remove_file(vd.join("use_uprobe.flag"));
        let imp = import_config_from(&vd, backup.to_str().unwrap()).unwrap();
        assert!(imp.contains("\"allow\":2") && imp.contains("\"modules\":2") && imp.contains("\"umount\":1") && imp.contains("\"flags\":7"), "{imp}");
        let allow_after = fs::read_to_string(vd.join("allow.list")).unwrap();
        assert!(allow_after.contains("com.demo.app") && allow_after.contains("uid:1000"), "{allow_after}");
        assert!(fs::read_to_string(vd.join("scopes/mod_b.list")).unwrap().contains("uid:10123"));
        assert_eq!(fs::read_to_string(vd.join("umount_exclude.list")).unwrap(), "com.keepout\n");
        assert!(vd.join("use_uprobe.flag").is_file() && vd.join("debug.visible.flag").is_file());

        // 非法 schema 或后续字段非法时，前置校验失败且线上配置不被部分改写。
        fs::write(vd.join("allow.list"), "com.keep\n").unwrap();
        let bad = vd.join("bad_schema.json");
        fs::write(&bad, "{\"schema\":2,\"allow\":[\"com.hack\"]}").unwrap();
        assert!(import_config_from(&vd, bad.to_str().unwrap()).is_err());
        assert_eq!(fs::read_to_string(vd.join("allow.list")).unwrap(), "com.keep\n");
        let bad2 = vd.join("bad_scope.json");
        fs::write(&bad2, "{\"schema\":1,\"allow\":[\"com.hack\"],\"moduleScopes\":{\"../evil\":[]}}").unwrap();
        assert!(import_config_from(&vd, bad2.to_str().unwrap()).is_err());
        assert_eq!(fs::read_to_string(vd.join("allow.list")).unwrap(), "com.keep\n");
        let bad3 = vd.join("bad_flag.json");
        fs::write(&bad3, "{\"schema\":1,\"allow\":[\"com.hack\"],\"flags\":{\"use_uprobe\":\"maybe\"}}").unwrap();
        assert!(import_config_from(&vd, bad3.to_str().unwrap()).is_err());
        assert_eq!(fs::read_to_string(vd.join("allow.list")).unwrap(), "com.keep\n");
        let _ = fs::remove_dir_all(&vd);
    }

    #[test]
    fn dispatch_exposes_122_control_actions_and_clear_circuit_resets_runtime() {
        let vd = tmpdir("dispatch122");
        fs::create_dir_all(vd.join("scopes")).unwrap();
        fs::write(vd.join("allow.list"), "com.demo.app\n").unwrap();
        fs::write(vd.join("enabled_modules.list"), "mod_a\n").unwrap();
        fs::write(vd.join("scopes/mod_a.list"), "com.demo.app\n").unwrap();
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        let dr = dispatch_in(&vd, &a(&["dry-run", "99001", "com.demo.app"])).unwrap();
        assert!(dr.contains("\"isolated\":true") && dr.contains("\"will_umount\":true"), "{dr}");
        assert!(dispatch_in(&vd, &a(&["dry-run", "bad", "com.demo.app"])).is_err());
        assert!(dispatch_in(&vd, &a(&["module-toggle", "../evil", "1"])).is_err());

        let backup = vd.join("backup.json");
        let bpath = backup.to_str().unwrap();
        let exp = dispatch_in(&vd, &a(&["export-config", bpath])).unwrap();
        assert!(exp.contains("\"ok\":true") && exp.contains("\"schema\":1"), "{exp}");
        fs::write(vd.join("allow.list"), "com.changed\n").unwrap();
        let imp = dispatch_in(&vd, &a(&["import-config", bpath])).unwrap();
        assert!(imp.contains("\"imported\":{"), "{imp}");
        assert!(fs::read_to_string(vd.join("allow.list")).unwrap().contains("com.demo.app"));

        fs::write(vd.join("runtime_state"), "lifecycle=circuit_open\ncircuit_open=1\ncrash_count=4\n").unwrap();
        fs::write(vd.join("crash_count.state"), "4\n").unwrap();
        let cc = dispatch_in(&vd, &a(&["clear-circuit"])).unwrap();
        assert!(cc.contains("\"cleared\":true") && cc.contains("\"event\":\"manual_reset\""), "{cc}");
        let rs = fs::read_to_string(vd.join("runtime_state")).unwrap();
        assert!(rs.contains("circuit_open=0") && rs.contains("crash_count=0") && rs.contains("lifecycle=active"), "{rs}");
        assert!(!vd.join("crash_count.state").exists());
        let ev = fs::read_to_string(vd.join("recent_events.jsonl")).unwrap();
        assert!(ev.contains("\"kind\":\"circuit\"") && ev.contains("manual_reset"), "{ev}");
        let _ = fs::remove_dir_all(&vd);
    }

}
