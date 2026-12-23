//! 启动期 Pre-flight 体检（v1.0.5）。
//!
//! 在挂 eBPF / uprobe **之前**跑一次，把"这台机器到底能不能跑、跑的是哪套布局"
//! 写成一份中文报告：`/data/adb/zloader-vector/compat_check.log`。
//!
//! 为什么值得单独一个文件：
//!   * 换机型（高通/天玑、Android 12–17）出问题时，第一句话永远是"先看 compat_check.log"；
//!   * 老内核缺 `CONFIG_UPROBES` 这类硬门槛，用户只能靠猜 —— 这里直接把
//!     需要打开的 `CONFIG_*` 列出来，让他自己去编内核，而不是反复试模块。
//!
//! 每次启动**覆盖**写：旧报告会把新问题藏在几百行历史后面。

use std::ffi::CStr;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use nix::libc;

use common::platform::{detect_pac_from_bytes, PacMode};
use common::properties::getprop;
use common::zygote::{self, ArgCheck};

/// ARM64 BTI 能力位：Linux `HWCAP2_BTI` 是第 17 位（`1 << 17`）。
#[cfg(any(target_arch = "aarch64", test))]
pub const HWCAP2_BTI: u64 = 1 << 17;

/// 读取整型 Android 属性；缺失或非数字返回 None。
fn prop_u32(key: &str) -> Option<u32> {
    getprop(key).trim().parse::<u32>().ok()
}

/// 纯判定函数，单测可注入任意 HWCAP2 值。
#[cfg(any(target_arch = "aarch64", test))]
pub fn bti_from_hwcap2(hwcap2: u64) -> bool {
    hwcap2 & HWCAP2_BTI != 0
}

/// 读取当前进程的 `AT_HWCAP2` 并判断 BTI 是否可用。
pub fn arm64_bti_supported() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let hwcap2 = unsafe { libc::getauxval(libc::AT_HWCAP2) };
        bti_from_hwcap2(hwcap2)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

/// 内核 BTF 探测结果。`Ready` 携带 `/sys/kernel/btf/vmlinux` 的字节数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtfStatus {
    Ready(u64),
    Empty,
    Unavailable(&'static str),
}

impl BtfStatus {
    pub fn ready(&self) -> bool {
        matches!(self, Self::Ready(_))
    }

    pub fn label(&self) -> String {
        match self {
            Self::Ready(size) => format!("ready ({size} B)"),
            Self::Empty => "unavailable (empty BTF, fallback to offset/non-BTF mode)".to_string(),
            Self::Unavailable(reason) => {
                format!("unavailable ({reason}, fallback to offset/non-BTF mode)")
            }
        }
    }
}

/// 纯文件探测：存在且非空才算 Ready；空文件、非普通文件、权限受限都走无 BTF 回退。
pub fn btf_status_from(path: &Path) -> BtfStatus {
    match std::fs::metadata(path) {
        Ok(meta) if !meta.is_file() => BtfStatus::Unavailable("not a regular file"),
        Ok(meta) if meta.len() == 0 => BtfStatus::Empty,
        Ok(meta) => match std::fs::File::open(path) {
            Ok(_) => BtfStatus::Ready(meta.len()),
            Err(err) => match err.kind() {
                std::io::ErrorKind::PermissionDenied => BtfStatus::Unavailable("permission denied"),
                _ => BtfStatus::Unavailable("open failed"),
            },
        },
        Err(err) => match err.kind() {
            std::io::ErrorKind::NotFound => BtfStatus::Unavailable("missing"),
            std::io::ErrorKind::PermissionDenied => BtfStatus::Unavailable("permission denied"),
            _ => BtfStatus::Unavailable("metadata error"),
        },
    }
}

pub fn probe_kernel_btf() -> BtfStatus {
    btf_status_from(Path::new("/sys/kernel/btf/vmlinux"))
}

/// 辅助诊断：若 `/proc/config.gz` 可读，解压后检查 `CONFIG_DEBUG_INFO_BTF`。
/// `None` 表示配置不可读/解压失败；`Some(true/false)` 才是明确的内核配置结论。
/// 主判定仍以 `/sys/kernel/btf/vmlinux` 是否存在且非空为准，配置项只写日志。
pub fn config_btf_hint() -> Option<bool> {
    let raw = std::fs::read("/proc/config.gz").ok()?;
    config_btf_hint_from_gz(&raw)
}

fn config_btf_hint_from_gz(raw: &[u8]) -> Option<bool> {
    use flate2::read::GzDecoder;

    let mut text = String::new();
    GzDecoder::new(raw).read_to_string(&mut text).ok()?;
    Some(text.lines().any(|line| {
        let line = line.trim();
        line == "CONFIG_DEBUG_INFO_BTF=y" || line == "CONFIG_DEBUG_INFO_BTF=Y"
    }))
}

/// 体检报告中要提示用户自行编译内核时开启的选项。
///
/// 这些是 ZLoader 的**硬门槛**（缺任意一项，注入链路都起不来）：
///   * `CONFIG_BPF*` —— 加载 eBPF 程序；
///   * `CONFIG_UPROBES/UPROBE_EVENTS/BPF_EVENTS` —— 在 ART 函数上下断点；
///   * RingBuf / LRU_HASH 是 map 类型，靠内核版本而不是 CONFIG 开关，
///     所以单独一行说明"需要 Linux 5.8+ / GKI 5.10+"。
pub const KERNEL_CONFIG_HINTS: &str = "\
内核需要开启的编译选项（缺任意一项都无法注入，请自行重编内核）：
  CONFIG_BPF=y
  CONFIG_BPF_SYSCALL=y
  CONFIG_BPF_JIT=y
  CONFIG_UPROBES=y
  CONFIG_UPROBE_EVENTS=y
  CONFIG_BPF_EVENTS=y
另外需要内核支持以下 map 类型（Linux 5.8+ / GKI 5.10+ 默认具备）：
  BPF_MAP_TYPE_RINGBUF
  BPF_MAP_TYPE_LRU_HASH
";

/// 报告文件路径（跟随状态目录：阶段 1 是 zloader-probe，阶段 2 是 zloader-vector）。
pub fn log_path() -> String {
    format!("{}/compat_check.log", crate::monitor::state_dir())
}

fn write_new(text: &str) {
    let dir = crate::monitor::state_dir();
    let _ = std::fs::create_dir_all(dir);
    let path = log_path();
    match std::fs::File::create(&path) {
        Ok(mut f) => {
            let _ = f.write_all(text.as_bytes());
            let _ = f.sync_all();
        }
        Err(err) => {
            log::debug!("compat_check: 无法写入 {path}: {err}");
        }
    }
}

fn append(text: &str) {
    let path = log_path();
    match std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        Ok(mut f) => {
            let _ = f.write_all(text.as_bytes());
            let _ = f.sync_all();
        }
        Err(err) => {
            log::debug!("compat_check: 追加 {path} 失败: {err}");
        }
    }
}

/// `YYYY-MM-DD HH:MM:SS`（本地时区）。
fn timestamp() -> String {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return format!("epoch={now}");
        }
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }
}

fn kernel_release() -> String {
    unsafe {
        let mut u: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut u) == 0 {
            CStr::from_ptr(u.release.as_ptr()).to_string_lossy().into_owned()
        } else {
            "unknown".to_string()
        }
    }
}

fn page_size() -> i64 {
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) }
}

/// 扫描 `/proc`，找出存活的 zygote 进程。
///
/// 用 cmdline 而不是 comm：Android 12+ 的 zygote 主线程会被 ART 改名成 `main`，
/// `comm` 读出来根本没有 "zygote" 字样。
fn running_zygotes() -> (Vec<i32>, Vec<i32>) {
    let mut z64 = Vec::new();
    let mut z32 = Vec::new();

    let Ok(entries) = std::fs::read_dir("/proc") else {
        return (z64, z32);
    };
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let argv0 = cmdline.split(|b| *b == 0).next().unwrap_or(&[]);
        if argv0.ends_with(b"zygote64") || argv0.ends_with(b"zygote_ocomp") {
            z64.push(pid);
        } else if argv0.ends_with(b"zygote") || argv0.ends_with(b"zygote32") {
            z32.push(pid);
        }
    }
    z64.sort_unstable();
    z32.sort_unstable();
    (z64, z32)
}

/// 读目标 .so 里 `offset` 处的 16 字节，识别 PAC 形态。
///
/// 读的是**磁盘文件**而不是进程内存：uprobe 把入口第一条指令改成了 `BRK #5`，
/// 从内存读只能看到断点指令，永远判不出 PAC。
pub fn detect_pac_of(path: &str, offset: u64) -> PacMode {
    let Ok(mut f) = std::fs::File::open(path) else {
        return PacMode::None;
    };
    if f.seek(SeekFrom::Start(offset)).is_err() {
        return PacMode::None;
    }
    let mut buf = [0u8; 16];
    match f.read_exact(&mut buf) {
        Ok(()) => detect_pac_from_bytes(&buf),
        // 函数在文件末尾不足 16 字节：读到多少算多少
        Err(_) => {
            let n = f.seek(SeekFrom::Start(offset)).ok()
                .and_then(|_| f.read(&mut buf).ok())
                .unwrap_or(0);
            detect_pac_from_bytes(&buf[..n])
        }
    }
}

/// 写报告头部：硬件 + 系统 + 内核 + 页大小 + 32 位链路 + zygote。
///
/// 返回 `PacMode` 以外的信息都只进文件；调用方不需要解析。
pub fn begin() {
    let sdk = zygote::sdk_version();
    let api_level = prop_u32("ro.build.version.sdk").unwrap_or(0);
    let linker_note = if api_level >= 36 { "api36+_ready" } else { "standard" };
    let (z64, z32) = running_zygotes();
    let has32 = std::path::Path::new("/system/lib/libandroid_runtime.so").exists();

    let sdk_desc = if sdk == 0 {
        "0 (读取失败)".to_string()
    } else if (zygote::SDK_MIN..=zygote::SDK_MAX).contains(&sdk) {
        format!("{sdk}")
    } else {
        format!("{sdk} (超出 31–37 支持范围)")
    };

    let zygote_desc = |v: &[i32]| -> String {
        if v.is_empty() {
            "none".to_string()
        } else {
            v.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
        }
    };
    let btf = probe_kernel_btf();
    let btf_cfg = match config_btf_hint() {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "unknown (config.gz unreadable)",
    };

    #[cfg(feature = "zld-debug")]
    const PREFLIGHT_HEADER: &str = "=== z-loader v0.6.2-114 · Pre-flight 体检 ===";
    #[cfg(not(feature = "zld-debug"))]
    const PREFLIGHT_HEADER: &str = "=== z-loader v0.6.2-114 · Pre-flight 体检 ===";
    let text = format!(
        "{PREFLIGHT_HEADER}\n\
         time          : {}\n\
         device        : {} {}\n\
         soc           : {} / {} / {}\n\
         android sdk   : {}\n\
         linker_compat : {linker_note} (sdk={api_level})\n\
         kernel        : {}\n\
         page size     : {}\n\
         arm64 bti     : {}\n\
         kernel btf    : {}\n\
         kernel btf cfg: {}\n\
         zygote64 pid  : {}\n\
         zygote32 pid  : {}\n\
         lib32 runtime : {}\n",
        timestamp(),
        getprop("ro.product.brand"),
        getprop("ro.product.model"),
        getprop("ro.soc.model"),
        getprop("ro.board.platform"),
        getprop("ro.hardware"),
        sdk_desc,
        kernel_release(),
        page_size(),
        if arm64_bti_supported() { "supported" } else { "not supported" },
        btf.label(),
        btf_cfg,
        zygote_desc(&z64),
        zygote_desc(&z32),
        if has32 { "yes (/system/lib/libandroid_runtime.so)" } else { "no (纯 64 位，32 位链路跳过)" },
    );

    write_new(&text);
    log::info!("compat_check: {}", log_path());
}

/// 记录 `SpecializeCommon` 的签名校验结果。
///
/// `expect` 是该 SDK 期望的参数个数（未知 SDK 传 0）。
pub fn record_specialize(sym: &str, sdk: i32, actual: usize, expect: usize, check: ArgCheck) {
    let text = format!(
        "--- SpecializeCommon 签名校验 ---\n\
         symbol        : {sym}\n\
         sdk           : {sdk}\n\
         actual_argc   : {actual}\n\
         expect_argc   : {expect}\n\
         result        : {}\n",
        check.label()
    );
    append(&text);
}

/// 记录 32 位链路的校验结果（与 64 位分开，互不影响）。
pub fn record_specialize_32(sym: &str, sdk: i32, actual: usize, expect: usize, check: ArgCheck) {
    let text = format!(
        "--- SpecializeCommon(32-bit) 签名校验 ---\n\
         symbol        : {sym}\n\
         sdk           : {sdk}\n\
         actual_argc   : {actual}\n\
         expect_argc   : {expect}\n\
         result        : {}\n",
        check.label()
    );
    append(&text);
}

/// 记录 PAC 检测结果。
pub fn record_pac(mode: PacMode, path: &str, offset: u64) {
    let text = format!(
        "--- PAC 检测 ---\n\
         file          : {path}\n\
         func_offset   : {offset:#x}\n\
         pac mode      : {}\n\
         action        : {}\n",
        mode.label(),
        if mode.needs_signing() {
            "劫持 LR 前在目标进程内调用 ZLB_SIGN_LR_A/B 签名"
        } else {
            "无 PAC，直接写回裸地址"
        }
    );
    append(&text);
}

/// eBPF / uprobe 起不来时，把内核缺失项一并写进报告。
pub fn record_ebpf_failure(diag: &str) {
    append(&format!(
        "--- eBPF 加载失败 ---\n\
         {diag}\n\
         \n\
         {KERNEL_CONFIG_HINTS}\n"
    ));
}

/// 其它预检错误（符号解析失败、SDK 不支持……）。
pub fn record_error(msg: &str) {
    append(&format!("--- 预检错误 ---\n{msg}\n"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bti_hwcap2_bit17_is_detected() {
        assert!(!bti_from_hwcap2(0));
        assert!(!bti_from_hwcap2(1 << 16));
        assert!(bti_from_hwcap2(1 << 17));
        assert!(bti_from_hwcap2(u64::MAX));
    }

    #[test]
    fn btf_status_distinguishes_ready_empty_and_missing() {
        let root = std::env::temp_dir().join(format!(
            "zl_btf_probe_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let ready = root.join("ready");
        std::fs::write(&ready, b"BTF!").unwrap();
        assert_eq!(btf_status_from(&ready), BtfStatus::Ready(4));

        let empty = root.join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(btf_status_from(&empty), BtfStatus::Empty);

        let missing = root.join("missing");
        assert_eq!(
            btf_status_from(&missing),
            BtfStatus::Unavailable("missing")
        );

        let dir = root.join("dir");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            btf_status_from(&dir),
            BtfStatus::Unavailable("not a regular file")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn btf_label_contains_size_or_fallback_reason() {
        assert_eq!(BtfStatus::Ready(4096).label(), "ready (4096 B)");
        assert!(BtfStatus::Empty.label().contains("fallback to offset/non-BTF mode"));
        assert!(BtfStatus::Unavailable("missing")
            .label()
            .contains("fallback to offset/non-BTF mode"));
    }

    #[test]
    fn config_btf_hint_parses_gzipped_kernel_config() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(b"CONFIG_DEBUG_INFO=y\nCONFIG_DEBUG_INFO_BTF=y\n# CONFIG_DEBUG_INFO_BTF_MODULES is not set\n")
            .unwrap();
        let gz = enc.finish().unwrap();
        assert_eq!(config_btf_hint_from_gz(&gz), Some(true));

        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(b"# CONFIG_DEBUG_INFO_BTF is not set\n").unwrap();
        let gz = enc.finish().unwrap();
        assert_eq!(config_btf_hint_from_gz(&gz), Some(false));

        assert_eq!(config_btf_hint_from_gz(b"not gzip"), None);
    }
}
