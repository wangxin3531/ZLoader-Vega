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

/// v0.6.4-123：运行时内核 KMI 兼容分档（与 env_detect.sh 的 probe_runtime_env 同口径）。
/// 5.10+ 归 `gki-5.x`，6.x 归 `gki-6.x`，其余老内核降级为 `fallback`。
pub fn kernel_compat_tier(release: &str) -> &'static str {
    let mut nums = release
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<u32>().ok());
    let major = nums.next().unwrap_or(0);
    let minor = nums.next().unwrap_or(0);
    if major == 5 && minor >= 10 {
        "gki-5.x"
    } else if major >= 6 {
        "gki-6.x"
    } else {
        "fallback"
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

/// v0.6.4-123：不同厂商 ROM 的 linker64 / libart 路径探测结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutProbe {
    pub kind: &'static str,
    pub path: &'static str,
    pub degraded: bool,
}

pub const LINKER_CANDIDATES: &[(&str, &str, bool)] = &[
    ("apex", "/apex/com.android.runtime/bin/linker64", false),
    ("system", "/system/bin/linker64", true),
    ("system_bak", "/system/bin/linker64.bak", true),
    ("vendor", "/vendor/bin/linker64", true),
    ("system32", "/system/bin/linker", true),
];

pub const ART_CANDIDATES: &[(&str, &str, bool)] = &[
    ("apex64", "/apex/com.android.art/lib64/libart.so", false),
    ("apex32", "/apex/com.android.art/lib/libart.so", false),
    ("system64", "/system/lib64/libart.so", true),
    ("system32", "/system/lib/libart.so", true),
];

pub const TEE_SERVICE_HINTS: &[(&str, &str)] = &[
    ("/vendor/bin/hw/android.hardware.security.keymint-service", "KeyMint HAL"),
    ("/vendor/bin/hw/android.hardware.security.keymint-service.qti", "QTI KeyMint HAL"),
    ("/vendor/bin/hw/android.hardware.keymaster@4.1-service", "Keymaster HAL"),
    ("/system_ext/priv-app/SoterService", "Soter Service"),
    ("/vendor/app/SoterService", "Soter Service"),
];

/// v0.6.4-123：linker64 / solist 布局探测等级。
/// 优先用内部特征符号（solist+sonext）定位，其次回退到标准路径，最后安全降级。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkerLayoutTier {
    Feature,
    PathFallback,
    SafeDegrade,
}

impl LinkerLayoutTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Feature => "feature",
            Self::PathFallback => "path_fallback",
            Self::SafeDegrade => "safe_degrade",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkerLayoutProbe {
    pub tier: LinkerLayoutTier,
    pub path: Option<String>,
    pub solist: bool,
    pub sonext: bool,
    pub detail: String,
}

fn is_standard_linker_path(path: &str) -> bool {
    path == "/system/bin/linker64"
        || (path.starts_with("/apex/") && path.ends_with("/bin/linker64"))
}

/// 纯分类器（单测可注入）：特征符号齐备且映射为标准 linker64 → Feature；
/// 标准路径存在但特征缺失、或非标准映射回退标准候选 → PathFallback；
/// 仅非标准路径/完全缺失 → SafeDegrade。绝不把非标准路径当标准布局使用。
pub fn classify_linker_layout(
    solist: bool,
    sonext: bool,
    mapped_path: Option<&str>,
    standard_candidate: Option<&str>,
) -> LinkerLayoutProbe {
    let mapped_standard = mapped_path.filter(|p| is_standard_linker_path(p));
    if solist && sonext {
        if let Some(p) = mapped_standard {
            return LinkerLayoutProbe {
                tier: LinkerLayoutTier::Feature,
                path: Some(p.to_string()),
                solist,
                sonext,
                detail: format!("solist+sonext feature located standard linker64 {p}"),
            };
        }
    }
    if let Some(p) = mapped_standard {
        return LinkerLayoutProbe {
            tier: LinkerLayoutTier::PathFallback,
            path: Some(p.to_string()),
            solist,
            sonext,
            detail: format!(
                "solist={solist} sonext={sonext}; standard linker64 path fallback {p}"
            ),
        };
    }
    if let Some(p) = standard_candidate {
        let mapped = mapped_path.unwrap_or("none");
        return LinkerLayoutProbe {
            tier: LinkerLayoutTier::PathFallback,
            path: Some(p.to_string()),
            solist,
            sonext,
            detail: format!(
                "non-standard linker layout mapped={mapped}; fallback candidate {p} (solist={solist} sonext={sonext})"
            ),
        };
    }
    LinkerLayoutProbe {
        tier: LinkerLayoutTier::SafeDegrade,
        path: mapped_path.map(|p| p.to_string()),
        solist,
        sonext,
        detail: format!(
            "no standard linker64 path; mapped={} solist={solist} sonext={sonext}",
            mapped_path.unwrap_or("none")
        ),
    }
}

fn mapped_linker64_path() -> Option<String> {
    let text = std::fs::read_to_string("/proc/self/maps").ok()?;
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let path = parts[5..].join(" ");
        if path.contains("linker64") {
            return Some(path.replace(" (deleted)", ""));
        }
    }
    None
}

const LINKER_SOLIST_SYMBOL: &str = "__dl__ZL6solist";
const LINKER_SONEXT_SYMBOL: &str = "__dl__ZL6sonext";

fn dlsym_symbol_present(symbol: &str) -> bool {
    let Ok(c_name) = std::ffi::CString::new(symbol) else {
        return false;
    };
    unsafe { !libc::dlsym(libc::RTLD_DEFAULT, c_name.as_ptr()).is_null() }
}

/// v0.6.5-134：离线只读 ELF 特征探测。
/// 1) 先查 `.dynsym`/`.symtab`（`symbols::resolve` 会遍历 dynamic_symbols + symbols，
///    能读到 LOCAL 的 `__dl__ZL6solist` / `__dl__ZL6sonext`）；
/// 2) 对 stripped ROM（`.symtab` 缺失或未命中）再解压 `.gnu_debugdata` 探测。
/// 只读符号，绝不修改目标进程的 soinfo/solist 链表。
fn probe_linker_elf_features(path: &str) -> (bool, bool) {
    let solist = crate::symbols::resolve(path, LINKER_SOLIST_SYMBOL).is_ok();
    let sonext = crate::symbols::resolve(path, LINKER_SONEXT_SYMBOL).is_ok();
    if solist && sonext {
        return (true, true);
    }
    #[cfg(any(target_arch = "aarch64", test))]
    {
        let mut solist = solist;
        let mut sonext = sonext;
        if !solist {
            solist = crate::symbols::resolve_vaddr_and_size(path, LINKER_SOLIST_SYMBOL).is_ok();
        }
        if !sonext {
            sonext = crate::symbols::resolve_vaddr_and_size(path, LINKER_SONEXT_SYMBOL).is_ok();
        }
        (solist, sonext)
    }
    #[cfg(not(any(target_arch = "aarch64", test)))]
    {
        (solist, sonext)
    }
}

/// 可单测注入 ELF 探测器的布局判定：先采信 dlsym 结果；任一缺失时探测当前
/// linker64 路径（mapped 优先，其次标准候选），同一条路径同时确认 solist+sonext
/// 才升级为 Feature；否则仍按标准路径回退/安全降级。
fn resolve_linker_layout<F>(
    dlsym_solist: bool,
    dlsym_sonext: bool,
    mapped: Option<&str>,
    candidate: Option<&str>,
    elf_probe: F,
) -> LinkerLayoutProbe
where
    F: Fn(&str) -> (bool, bool),
{
    let mut solist = dlsym_solist;
    let mut sonext = dlsym_sonext;
    if !(solist && sonext) {
        let mut paths: Vec<&str> = Vec::new();
        if let Some(p) = mapped {
            paths.push(p);
        }
        if let Some(c) = candidate {
            if !paths.contains(&c) {
                paths.push(c);
            }
        }
        for p in paths {
            let (elf_solist, elf_sonext) = elf_probe(p);
            if elf_solist && elf_sonext {
                solist = true;
                sonext = true;
                break;
            }
        }
    }
    classify_linker_layout(solist, sonext, mapped, candidate)
}

fn probe_linker_layout() -> LinkerLayoutProbe {
    let dlsym_solist = dlsym_symbol_present(LINKER_SOLIST_SYMBOL);
    let dlsym_sonext = dlsym_symbol_present(LINKER_SONEXT_SYMBOL);
    let mapped = mapped_linker64_path();
    let candidate = LINKER_CANDIDATES
        .iter()
        .filter(|(kind, _, _)| matches!(*kind, "apex" | "system"))
        .find(|(_, p, _)| Path::new(p).exists())
        .map(|(_, p, _)| *p);
    resolve_linker_layout(
        dlsym_solist,
        dlsym_sonext,
        mapped.as_deref(),
        candidate,
        probe_linker_elf_features,
    )
}

/// 若当前 linker 布局不是特征定位（非标准/回退/缺失），返回可写入
/// `@event|compat_degrade|linker64|linker_layout_fallback|...` 的 detail。
pub(crate) fn linker_layout_degrade_detail() -> Option<String> {
    let p = probe_linker_layout();
    if p.tier == LinkerLayoutTier::Feature {
        None
    } else {
        Some(format!(
            "tier={} path={} {}",
            p.tier.as_str(),
            p.path.as_deref().unwrap_or("none"),
            p.detail
        ))
    }
}

/// 纯选择器：输入 `(kind, path, exists)`，返回首个存在的候选。
pub fn choose_layout(candidates: &[(&'static str, &'static str, bool)]) -> Option<LayoutProbe> {
    candidates.iter().find(|(_, _, exists)| *exists).map(|(kind, path, _)| LayoutProbe {
        kind,
        path,
        degraded: !matches!(*kind, "apex" | "apex64" | "apex32"),
    })
}

fn probe_layout(candidates: &[(&'static str, &'static str, bool)]) -> Option<LayoutProbe> {
    let available: Vec<(&'static str, &'static str, bool)> = candidates
        .iter()
        .map(|(kind, path, _)| (*kind, *path, Path::new(path).exists()))
        .collect();
    choose_layout(&available)
}

fn tee_service_boundary_ok() -> bool {
    let blocked = [
        "com.tencent.soter.soterserver",
        "android.hardware.security.keymint-service",
        "vendor.tee.server",
    ];
    let allowed = ["com.example.app", "uid:1000"];
    blocked.iter().all(|p| common::scope::is_tee_service_package(p))
        && allowed.iter().all(|p| !common::scope::is_tee_service_package(p))
}

fn detected_tee_service_hints() -> Vec<&'static str> {
    TEE_SERVICE_HINTS
        .iter()
        .filter(|(path, _)| Path::new(path).exists())
        .map(|(_, label)| *label)
        .collect()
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
    let krel = kernel_release();
    let compat_tier = kernel_compat_tier(&krel);
    let btf = probe_kernel_btf();
    let btf_cfg = match config_btf_hint() {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "unknown (config.gz unreadable)",
    };
    let linker_probe = probe_layout(LINKER_CANDIDATES);
    let art_probe = probe_layout(ART_CANDIDATES);
    let linker_line = match &linker_probe {
        Some(p) if !p.degraded => format!("{} ({})", p.kind, p.path),
        Some(p) => format!("{} ({}) [degraded: non-standard ROM linker layout]", p.kind, p.path),
        None => "missing (all known linker64 paths absent) [degraded]".to_string(),
    };
    let art_line = match &art_probe {
        Some(p) if !p.degraded => format!("{} ({})", p.kind, p.path),
        Some(p) => format!("{} ({}) [degraded: system fallback, verify ART symbol offsets]", p.kind, p.path),
        None => "missing (no libart.so under apex/system) [degraded]".to_string(),
    };
    let api_matrix = if (34..=36).contains(&api_level) {
        format!("API {api_level} within Android 14-16 verified matrix")
    } else {
        format!("API {api_level} outside Android 14-16 matrix (fallback signature checks active)")
    };
    let tee_hints = detected_tee_service_hints();
    let tee_line = format!(
        "auto-expand excludes soter/keymint/keystore/tee; keymint default=uid:1000; boundary={}; detected={}",
        if tee_service_boundary_ok() { "ok" } else { "broken" },
        if tee_hints.is_empty() { "none".to_string() } else { tee_hints.join(", ") }
    );
    let linker_layout = probe_linker_layout();
    let linker_layout_line = format!(
        "{} ({})",
        linker_layout.tier.as_str(),
        linker_layout.detail
    );

    #[cfg(feature = "zld-debug")]
    const PREFLIGHT_HEADER: &str = "=== z-loader v0.6.5-139 · Pre-flight 体检 ===";
    #[cfg(not(feature = "zld-debug"))]
    const PREFLIGHT_HEADER: &str = "=== z-loader v0.6.5-139 · Pre-flight 体检 ===";
    let text = format!(
        "{PREFLIGHT_HEADER}\n\
         time          : {}\n\
         device        : {} {}\n\
         soc           : {} / {} / {}\n\
         android sdk   : {}\n\
         linker_compat : {linker_note} (sdk={api_level})\n\
         linker64      : {linker_line}\n\
         art runtime   : {art_line}\n\
         api matrix    : {api_matrix}\n\
         tee boundary  : {tee_line}\n\
         linker layout : {linker_layout_line}\n\
         compat tier   : {compat_tier}\n\
         kernel        : {krel}\n\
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

    if compat_tier == "fallback" {
        crate::loader::append_module_status_event(
            "compat_degrade", "kernel", "compat_tier_fallback", &krel,
        );
        log::warn!("compat tier fallback for kernel {krel}; advanced kernel features skipped");
    }

    // v0.6.4-123：将探测到的兼容层降级统一结构化写入 module_status.state。
    match &linker_probe {
        Some(p) if !p.degraded => {}
        Some(p) => crate::loader::append_module_status_event(
            "compat_degrade", "linker64", "linker_fallback", &format!("{} {}", p.kind, p.path),
        ),
        None => crate::loader::append_module_status_event(
            "compat_degrade", "linker64", "linker_missing", "no known linker64 path",
        ),
    }
    match &art_probe {
        Some(p) if !p.degraded => {}
        Some(p) => crate::loader::append_module_status_event(
            "compat_degrade", "art", "art_symbol_fallback", &format!("{} {}", p.kind, p.path),
        ),
        None => crate::loader::append_module_status_event(
            "compat_degrade", "art", "art_symbol_fallback", "libart.so missing",
        ),
    }
    if !(34..=36).contains(&api_level) {
        crate::loader::append_module_status_event(
            "compat_degrade", "api", "api_matrix_fallback", &format!("sdk={api_level}"),
        );
    }
    if !btf.ready() {
        crate::loader::append_module_status_event(
            "compat_degrade", "btf", "btf_fallback", &btf.label(),
        );
    }
    if !tee_service_boundary_ok() {
        crate::loader::append_module_status_event(
            "compat_degrade", "scope", "tee_scope_boundary", "tee boundary self-check failed",
        );
    }
    if let Some(detail) = linker_layout_degrade_detail() {
        crate::loader::append_module_status_event(
            "compat_degrade", "linker64", "linker_layout_fallback", &detail,
        );
    }
    // v0.6.4-123：解析 /proc/1/mountinfo 的 shared:<N> 传播组，若非标
    // /dev/** debugfs 组号夹在系统后段挂载中间，写入 peer_group_mid 事件并落盘诊断。
    if let Ok(mi) = std::fs::read_to_string("/proc/1/mountinfo") {
        if let Some((id, max)) = crate::umount::report_debugfs_peer_gap(&mi) {
            append(&format!(
                "--- debugfs peer group 自检 ---\n\
                 result        : peer_group_mid\n\
                 id / max      : {id} / {max}\n\
                 advice        : 请延后对应模块自启时机（如 sleep 30）后重启\n"
            ));
        }
    }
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
    if !check.is_pass() {
        crate::loader::append_module_status_event(
            "compat_degrade", sym, "specialize_arg_mismatch", check.label(),
        );
    }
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
    if !check.is_pass() {
        crate::loader::append_module_status_event(
            "compat_degrade", sym, "specialize_arg_mismatch", check.label(),
        );
    }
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
    crate::loader::append_module_status_event(
        "compat_degrade", "ebpf", "ebpf_load_failed", diag.lines().next().unwrap_or(""),
    );
}

/// 其它预检错误（符号解析失败、SDK 不支持……）。
pub fn record_error(msg: &str) {
    append(&format!("--- 预检错误 ---\n{msg}\n"));
    crate::loader::append_module_status_event(
        "compat_degrade", "preflight", "preflight_error", msg.lines().next().unwrap_or(""),
    );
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

    #[test]
    fn layout_probe_prefers_apex_and_marks_vendor_fallback_degraded() {
        let apex = choose_layout(&[
            ("apex", "/apex/com.android.runtime/bin/linker64", true),
            ("vendor", "/vendor/bin/linker64", true),
        ])
        .unwrap();
        assert_eq!(apex.kind, "apex");
        assert!(!apex.degraded);
        let vendor = choose_layout(&[
            ("apex", "/apex/com.android.runtime/bin/linker64", false),
            ("vendor", "/vendor/bin/linker64", true),
        ])
        .unwrap();
        assert_eq!(vendor.kind, "vendor");
        assert!(vendor.degraded);
        assert!(choose_layout(&[("apex", "/missing", false)]).is_none());
    }

    #[test]
    fn tee_service_boundary_self_check_passes() {
        assert!(tee_service_boundary_ok());
    }

    #[test]
    fn linker_layout_degrade_prefers_feature_then_path_then_safe_degrade() {
        let f = classify_linker_layout(
            true,
            true,
            Some("/apex/com.android.runtime/bin/linker64"),
            Some("/system/bin/linker64"),
        );
        assert_eq!(f.tier, LinkerLayoutTier::Feature);
        assert_eq!(f.path.as_deref(), Some("/apex/com.android.runtime/bin/linker64"));

        let p = classify_linker_layout(
            false,
            false,
            Some("/apex/com.android.runtime/bin/linker64"),
            Some("/system/bin/linker64"),
        );
        assert_eq!(p.tier, LinkerLayoutTier::PathFallback);

        let v = classify_linker_layout(
            false,
            false,
            Some("/vendor/bin/linker64"),
            Some("/system/bin/linker64"),
        );
        assert_eq!(v.tier, LinkerLayoutTier::PathFallback);
        assert_eq!(v.path.as_deref(), Some("/system/bin/linker64"));

        let d = classify_linker_layout(false, false, Some("/vendor/bin/linker64"), None);
        assert_eq!(d.tier, LinkerLayoutTier::SafeDegrade);
        let m = classify_linker_layout(false, false, None, None);
        assert_eq!(m.tier, LinkerLayoutTier::SafeDegrade);
    }

    #[test]
    fn kernel_compat_tier_matches_gki_matrix_and_falls_back_safely() {
        assert_eq!(kernel_compat_tier("5.10.209-android12-9-g1234567"), "gki-5.x");
        assert_eq!(kernel_compat_tier("5.15.148-android14-11"), "gki-5.x");
        assert_eq!(kernel_compat_tier("6.1.75-android14-11-gabcdef"), "gki-6.x");
        assert_eq!(kernel_compat_tier("6.6.30-android15-8"), "gki-6.x");
        assert_eq!(kernel_compat_tier("5.4.210"), "fallback");
        assert_eq!(kernel_compat_tier("4.19.157"), "fallback");
        assert_eq!(kernel_compat_tier("unknown"), "fallback");
    }

    fn put16(b: &mut [u8], o: usize, v: u16) {
        b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn push_cstr(buf: &mut Vec<u8>, s: &str) -> u32 {
        let off = buf.len() as u32;
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
        off
    }

    /// 最小 ELF64（仅节表，无程序头）：`syms` 写入 `.symtab`（含 LOCAL 符号），
    /// 可选附带 `.gnu_debugdata` 节；专供 compat 离线探测单测使用。
    fn elf64_fixture(syms: &[(&str, u8, u64)], debugdata: Option<&[u8]>) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut name_offs = Vec::new();
        for (name, _, _) in syms {
            name_offs.push(push_cstr(&mut strtab, name));
        }
        let mut symtab = vec![0u8; 24];
        for (i, (_, info, value)) in syms.iter().enumerate() {
            let mut e = [0u8; 24];
            put32(&mut e, 0, name_offs[i]);
            e[4] = *info;
            e[5] = 0;
            put16(&mut e, 6, 1); // st_shndx = 1（已定义）
            put64(&mut e, 8, *value);
            put64(&mut e, 16, 8);
            symtab.extend_from_slice(&e);
        }
        let mut shstr = vec![0u8];
        let n_symtab = push_cstr(&mut shstr, ".symtab");
        let n_strtab = push_cstr(&mut shstr, ".strtab");
        let n_shstr = push_cstr(&mut shstr, ".shstrtab");
        let n_extra = debugdata.map(|_| push_cstr(&mut shstr, ".gnu_debugdata"));

        let shnum = if debugdata.is_some() { 5usize } else { 4usize };
        let mut out = vec![0u8; 64];
        let mut align_to = |out: &mut Vec<u8>, a: usize| {
            while out.len() % a != 0 {
                out.push(0);
            }
        };
        align_to(&mut out, 8);
        let off_symtab = out.len();
        out.extend_from_slice(&symtab);
        let off_strtab = out.len();
        out.extend_from_slice(&strtab);
        let off_shstr = out.len();
        out.extend_from_slice(&shstr);
        let mut off_extra = 0usize;
        if let Some(data) = debugdata {
            align_to(&mut out, 8);
            off_extra = out.len();
            out.extend_from_slice(data);
        }
        align_to(&mut out, 8);
        let shoff = out.len();
        let mut shdrs = vec![0u8; 64 * shnum];
        let mut fill_sh = |idx: usize, name: u32, ty: u32, off: usize, size: usize, link: u32, info: u32, align: u64, entsize: u64| {
            let base = idx * 64;
            put32(&mut shdrs, base, name);
            put32(&mut shdrs, base + 4, ty);
            put64(&mut shdrs, base + 8, 0);
            put64(&mut shdrs, base + 16, 0);
            put64(&mut shdrs, base + 24, off as u64);
            put64(&mut shdrs, base + 32, size as u64);
            put32(&mut shdrs, base + 40, link);
            put32(&mut shdrs, base + 44, info);
            put64(&mut shdrs, base + 48, align);
            put64(&mut shdrs, base + 56, entsize);
        };
        fill_sh(1, n_symtab, 2, off_symtab, symtab.len(), 2, 1 + syms.len() as u32, 8, 24);
        fill_sh(2, n_strtab, 3, off_strtab, strtab.len(), 0, 0, 1, 0);
        fill_sh(3, n_shstr, 3, off_shstr, shstr.len(), 0, 0, 1, 0);
        if let Some(data) = debugdata {
            fill_sh(4, n_extra.unwrap_or(0), 1, off_extra, data.len(), 0, 0, 1, 0);
        }
        out.extend_from_slice(&shdrs);

        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2; // ELF64
        out[5] = 1; // little-endian
        out[6] = 1; // version
        put16(&mut out, 16, 3); // ET_DYN
        put16(&mut out, 18, 183); // EM_AARCH64
        put32(&mut out, 20, 1);
        put64(&mut out, 40, shoff as u64);
        put16(&mut out, 52, 64); // e_ehsize
        put16(&mut out, 58, 64); // e_shentsize
        put16(&mut out, 60, shnum as u16);
        put16(&mut out, 62, 3); // e_shstrndx
        out
    }

    fn temp_fixture(tag: &str, bytes: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zl_compat_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("linker64");
        std::fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn linker_probe_accepts_local_symtab_symbols() {
        let p = temp_fixture(
            "symtab",
            &elf64_fixture(
                &[
                    ("__dl__ZL6solist", 0x01, 0x1200),
                    ("__dl__ZL6sonext", 0x01, 0x2200),
                ],
                None,
            ),
        );
        let ps = p.to_str().unwrap().to_string();
        assert_eq!(probe_linker_elf_features(&ps), (true, true));
        let std_path = Some("/apex/com.android.runtime/bin/linker64");
        let probe = resolve_linker_layout(false, false, std_path, std_path, |_| probe_linker_elf_features(&ps));
        assert_eq!(probe.tier, LinkerLayoutTier::Feature);
        assert!(probe.solist && probe.sonext);
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn linker_probe_accepts_gnu_debugdata_on_stripped_elf() {
        let inner = elf64_fixture(
            &[
                ("__dl__ZL6solist", 0x01, 0x1200),
                ("__dl__ZL6sonext", 0x01, 0x2200),
            ],
            None,
        );
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut std::io::Cursor::new(&inner), &mut xz).unwrap();
        let outer = elf64_fixture(&[], Some(&xz));
        let p = temp_fixture("debugdata", &outer);
        let ps = p.to_str().unwrap().to_string();
        // stripped 外层 ELF 无 .symtab 符号，必须走 .gnu_debugdata 解压命中。
        assert!(crate::symbols::resolve(&ps, LINKER_SOLIST_SYMBOL).is_err());
        assert_eq!(probe_linker_elf_features(&ps), (true, true));
        let std_path = Some("/apex/com.android.runtime/bin/linker64");
        let probe = resolve_linker_layout(false, false, std_path, std_path, |_| probe_linker_elf_features(&ps));
        assert_eq!(probe.tier, LinkerLayoutTier::Feature);
        assert!(probe.solist && probe.sonext);
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn linker_probe_missing_symbols_falls_back_to_path() {
        let p = temp_fixture(
            "missing",
            &elf64_fixture(&[("unrelated_symbol", 0x01, 0x1200)], None),
        );
        let ps = p.to_str().unwrap().to_string();
        assert_eq!(probe_linker_elf_features(&ps), (false, false));
        let std_path = Some("/apex/com.android.runtime/bin/linker64");
        let probe = resolve_linker_layout(false, false, std_path, std_path, |_| probe_linker_elf_features(&ps));
        assert_eq!(probe.tier, LinkerLayoutTier::PathFallback);
        assert!(!probe.solist && !probe.sonext);
        assert!(probe.detail.contains("path fallback"), "{}", probe.detail);
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn linker_layout_events_are_recognized_by_self_audit_parser() {
        let detail = "tier=safe_degrade path=/vendor/bin/linker64";
        let parsed = crate::self_audit::parse_status_events(&format!(
            "@event|compat_degrade|linker64|linker_layout_fallback|{detail}\n"
        ));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].reason, "linker_layout_fallback");
    }
}
