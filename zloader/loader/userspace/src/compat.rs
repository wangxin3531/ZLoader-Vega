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

use nix::libc;

use common::platform::{detect_pac_from_bytes, PacMode};
use common::properties::getprop;
use common::zygote::{self, ArgCheck};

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
        if argv0.ends_with(b"zygote64") {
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

    let text = format!(
        "=== ZLoader-Vega v0.1-beta10-r2 (0.1 内测版) Pre-flight 体检 ===\n\
         time          : {}\n\
         device        : {} {}\n\
         soc           : {} / {} / {}\n\
         android sdk   : {}\n\
         kernel        : {}\n\
         page size     : {}\n\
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
