//! `lsposed-loader` —— ZLoader-Vega 的**纯用户态 eBPF 宿主外壳**（ZLD-100）。
//!
//! 职责边界（v0.2 合同）：
//! * Zygisk 兼容层、自研 ELF Loader、JNI 函数表全部在 `zld-zygisk-core`（rlib）；
//! * 本 crate 只做三件事：**发现模块**、**连 companion**、**把外部世界包成
//!   [`RuntimeBackend`]**；
//! * 所有 `/dev/zloader-lsposed` 路径、0x01/0x02/0x03 命令协议只出现在这里，
//!   公共 crate 一行都不沾。
//!
//! 红线沿用 v0.6.0：默认走 `elf_loader`，禁强制卸载 API，禁 `mem::forget`，
//! `after_specialize` 必关控制通道与模板 fd。

use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use zld_zygisk_core::backend::{
    ModuleAbiKind, ModuleDescriptor, ModuleRuntimeStatus, ProcessContext, RuntimeBackend, TargetArch,
    MOD_FLAG_HAS_COMPANION, MOD_FLAG_PRIMARY,
};
use zld_zygisk_core::{install_backend, trace, trace_err};

#[cfg(all(test, not(target_os = "android")))]
mod host_shims;

// ---------------------------------------------------------------------------
// 路径与清单（Vega 私有；公共 crate 不感知）
// ---------------------------------------------------------------------------

#[cfg(target_pointer_width = "64")]
const PRIMARY_PAYLOAD: &str = "/dev/zloader-lsposed/liblsposed.so";
#[cfg(target_pointer_width = "64")]
const MODULE_DIR: &str = "/dev/zloader-lsposed/modules";

#[cfg(target_pointer_width = "32")]
const PRIMARY_PAYLOAD: &str = "/dev/zloader-lsposed/liblsposed32.so";
#[cfg(target_pointer_width = "32")]
const MODULE_DIR: &str = "/dev/zloader-lsposed/modules32";

const ENABLED_LISTS: [&str; 2] = [
    "/dev/zloader-lsposed/enabled_modules.list",
    "/debug_ramdisk/zloader-lsposed/enabled_modules.list",
];
const LSPOSED_UIDS_LISTS: [&str; 2] = [
    "/dev/zloader-lsposed/lsposed_uids.list",
    "/debug_ramdisk/zloader-lsposed/lsposed_uids.list",
];
const ZN_LISTS: [&str; 2] = [
    "/dev/zloader-lsposed/zn_modules.list",
    "/debug_ramdisk/zloader-lsposed/zn_modules.list",
];
const COMPANION_SOCKET: &str = "/dev/zloader-lsposed/companion.sock";
const NO_SELF_UNLOAD_FLAGS: [&str; 2] = [
    "/dev/zloader-lsposed/no_self_unload.flag",
    "/debug_ramdisk/zloader-lsposed/no_self_unload.flag",
];
const ANON_FLAGS: [&str; 4] = [
    "/dev/zloader-lsposed/anon_mem.flag",
    "/dev/zloader-lsposed/anon_thirdparty.flag",
    "/debug_ramdisk/zloader-lsposed/anon_mem.flag",
    "/debug_ramdisk/zloader-lsposed/anon_thirdparty.flag",
];

/// companion 命令协议（首字节）：
///   0x01 = 要模块目录 fd（SCM_RIGHTS 回传）
///   0x02 = 要第三方模块 companion 连接（附带 socketpair）
///   0x03 = 要主载荷 companion 连接（附带 socketpair）
///   0x04 = `setOption(FORCE_DENYLIST_UNMOUNT)` 请求，payload 为 `"<pid>:<uid>"`
const REQ_MODULE_DIR: u8 = 0x01;
const REQ_COMPANION: u8 = 0x02;
const REQ_PRIMARY_COMPANION: u8 = 0x03;
const REQ_FORCE_UNMOUNT: u8 = 0x04;
const REPL_OK: u8 = b'K';
/// v0.6.3：单次 companion 请求的收发超时（毫秒）；防止对端卡死把目标进程拖死。
const COMPANION_IO_TIMEOUT_MS: i64 = 1_500;
/// v0.6.3-119：companion 断连/超时后的指数退避重连窗口（2s 起，上限 30s）。
const COMPANION_RETRY_BASE_MS: i64 = 2_000;
const COMPANION_RETRY_MAX_MS: i64 = 30_000;
static COMPANION_DEGRADED_UNTIL_MS: AtomicI64 = AtomicI64::new(0);
static COMPANION_NEXT_BACKOFF_MS: AtomicI64 = AtomicI64::new(COMPANION_RETRY_BASE_MS);

const SYSTEM_UID: i32 = 1000;

// ---------------------------------------------------------------------------
// 后端实现
// ---------------------------------------------------------------------------

/// ZLoader-Vega 的 `RuntimeBackend`：eBPF 宿主 + tmpfs 模块发现 + companion 代理。
pub struct VegaEbpfBackend {
    sealed: AtomicBool,
}

static VEGA: VegaEbpfBackend = VegaEbpfBackend { sealed: AtomicBool::new(false) };

impl VegaEbpfBackend {
    /// 进程内只注册一次；重复调用被核心忽略。
    fn install() {
        let _ = install_backend(&VEGA);
    }
}

impl RuntimeBackend for VegaEbpfBackend {
    fn control_fd(&self) -> RawFd {
        if self.sealed.load(Ordering::Acquire) {
            return -1;
        }
        bridge::companion_fd_value()
    }

    fn fetch_modules_for_process(&self, ctx: &ProcessContext) -> Vec<ModuleDescriptor> {
        let mut out: Vec<ModuleDescriptor> = Vec::new();
        // vega101 W3：isolatedProcess 不加载任何模块（守护/companion 不可达时也安全跳过）。
        if ctx.uid >= 0 && (ctx.uid as u32 % 100_000) >= 90_000 {
            trace(&format!("backend: skip isolatedProcess uid={}", ctx.uid));
            return out;
        }
        if self.sealed.load(Ordering::Acquire) {
            return out;
        }
        // T4：派生进程直接 mmap 共享策略页查跳过名单，零 IPC；命中即不注入。
        if self.policy_should_skip(ctx) {
            trace(&format!(
                "backend: skip by shared policy name={} uid={}",
                ctx.process_name.as_deref().unwrap_or(""), ctx.uid
            ));
            return out;
        }
        if wants_lsposed(ctx.uid, ctx.is_system_server) {
            match primary_payload_path() {
                Some(path) => out.push(ModuleDescriptor {
                    module_id: "LSPosed".to_string(),
                    nice_name: "LSPosed".to_string(),
                    so_path: path,
                    flags: MOD_FLAG_PRIMARY | MOD_FLAG_HAS_COMPANION,
                    arch: TargetArch::current(),
                    abi: ModuleAbiKind::StandardV1ToV5,
                    elf_memfd: -1,
                    module_dir_fd: -1,
                }),
                None => trace_err(&format!("backend: 主载荷缺失 {PRIMARY_PAYLOAD}")),
            }
        } else {
            trace(&format!("backend: uid={} 跳过主载荷，继续扫描第三方模块", ctx.uid));
        }

        out.extend(discover_third_party());
        out
    }

    fn connect_companion(&self, module_id: &str) -> RawFd {
        if self.sealed.load(Ordering::Acquire) {
            trace("backend: connectCompanion after seal -> -1");
            return -1;
        }
        connect_companion_impl(module_id, is_primary_framework_id(module_id))
    }

    fn on_exempt_fd(&self, fd: RawFd) {
        trace(&format!("backend: exemptFd({fd}) 已登记（AfterSpecialize 不关闭）"));
    }

    fn request_force_unmount(&self, uid: u32, pid: i32) -> i32 {
        if self.sealed.load(Ordering::Acquire) {
            trace(&format!("backend: force unmount uid={uid} pid={pid} 封口后忽略"));
            return -(libc::ENOENT as i32);
        }
        // v0.2：0x04 请求经既有匿名控制通道交给 zl_companion（root 侧执行
        // `umount::umount_process_mounts`）。无控制通道时是一次 stat 级短路，
        // 保持 v0.6.0「零目标 <1ms」的注入热路径预算。
        let ctrl = bridge::companion_fd_value();
        if ctrl < 0 {
            trace(&format!(
                "backend: force unmount uid={uid} pid={pid} 无控制通道，仅记录"
            ));
            return -(libc::ENOENT as i32);
        }
        if companion_degraded() {
            return -(libc::EAGAIN as i32);
        }
        let payload = format!("{pid}:{uid}");
        if !send_request(ctrl, REQ_FORCE_UNMOUNT, &payload) {
            recover_companion_control();
            mark_companion_failure();
            emit_compat_event("force_unmount", "companion_timeout", "force_unmount send failed");
            trace(&format!("backend: force unmount 发送失败 uid={uid} pid={pid}"));
            return -(libc::EAGAIN as i32);
        }
        match read_ack_byte(ctrl) {
            Some(REPL_OK) => {
                mark_companion_success();
                trace(&format!("backend: force unmount 已受理 uid={uid} pid={pid}"));
                0
            }
            Some(other) => {
                trace(&format!(
                    "backend: force unmount 被拒 uid={uid} pid={pid} ack={other:?}"
                ));
                -(libc::EINVAL as i32)
            }
            None => {
                recover_companion_control();
                mark_companion_failure();
                emit_compat_event("force_unmount", "companion_timeout", "force_unmount ack timeout");
                trace(&format!(
                    "backend: force unmount 超时/断连 uid={uid} pid={pid}（控制通道已回收）"
                ));
                -(libc::ETIMEDOUT as i32)
            }
        }
    }

    fn report_module_status(&self, status: &ModuleRuntimeStatus) {
        trace(&format!(
            "backend: status id={} name={} state={:?}{}",
            status.module_id,
            status.nice_name,
            status.state,
            status
                .reason
                .as_deref()
                .map(|r| format!(" reason={r}"))
                .unwrap_or_default()
        ));
    }

    fn seal_and_close_control(&self) {
        if self.sealed.swap(true, Ordering::AcqRel) {
            return;
        }
        let fd = bridge::take_companion_fd();
        if fd >= 0 {
            unsafe { libc::close(fd) };
            trace(&format!("backend: seal -> control fd {fd} closed"));
        } else {
            trace("backend: seal（无控制通道）");
        }
    }

    fn module_dir(&self, module: &ModuleDescriptor) -> RawFd {
        if self.sealed.load(Ordering::Acquire) {
            return -1;
        }
        let dir_name = module_dir_name(&module.module_id);
        if !is_valid_module_id(&dir_name) {
            return -1;
        }

        // 顺位 1：companion root 代理（唯一能读到完整真身目录的路径）。
        if let Some(fd) = request_dir_via_companion(&dir_name) {
            trace(&format!(
                "backend: getModuleDir({}) via companion -> fd={fd}",
                module.module_id
            ));
            return fd;
        }
        // 顺位 2：tmpfs 镜像（已排除敏感配置，仅兜底）。
        let mirror = format!("{MODULE_DIR}/{dir_name}");
        let fd = open_dir(&mirror);
        if fd >= 0 {
            trace(&format!(
                "backend: getModuleDir({}) via mirror {mirror} -> fd={fd}",
                module.module_id
            ));
            return fd;
        }
        // 顺位 3：本地目录（同域进程如 root 才可能成功）。
        for candidate in local_dir_candidates(&dir_name) {
            let fd = open_dir(&candidate);
            if fd >= 0 {
                trace(&format!(
                    "backend: getModuleDir({}) via local {candidate} -> fd={fd}",
                    module.module_id
                ));
                return fd;
            }
        }
        -1
    }

    fn zn_module_list(&self) -> Option<String> {
        for path in ZN_LISTS {
            if let Ok(text) = std::fs::read_to_string(path) {
                return Some(text);
            }
        }
        None
    }

    fn use_system_linker(&self) -> bool {
        // v0.6.0 三处 flag 语义原样保留：VARDIR 优先，其次 tmpfs 与模块目录。
        // 环境变量 `ZLOADER_USE_SYSTEM_LINKER=1` 由核心先判定，这里只补文件开关。
        if std::env::var_os("ZLOADER_USE_SYSTEM_LINKER").is_some() {
            return true;
        }
        let mut candidates: Vec<String> = Vec::new();
        if let Some(vardir) = std::env::var_os("ZLOADER_VARDIR") {
            candidates.push(format!(
                "{}/use_system_linker.flag",
                vardir.to_string_lossy()
            ));
        }
        candidates.extend(
            [
                "/dev/zloader-lsposed/use_system_linker.flag",
                "/debug_ramdisk/zloader-lsposed/use_system_linker.flag",
                "/data/adb/modules/zloader_core/use_system_linker.flag",
                "/data/adb/zloader-vector/use_system_linker.flag",
                "/data/adb/zloader-probe/use_system_linker.flag",
            ]
            .iter()
            .map(|s| s.to_string()),
        );
        candidates.iter().any(|p| std::path::Path::new(p).exists())
    }

    fn anon_third_party(&self) -> bool {
        ANON_FLAGS.iter().any(|p| std::path::Path::new(p).exists())
    }

    fn module_payload_prefix(&self) -> &'static str {
        MODULE_DIR
    }

    fn no_self_unload(&self) -> bool {
        NO_SELF_UNLOAD_FLAGS
            .iter()
            .any(|p| std::path::Path::new(p).exists())
    }
}

// ---------------------------------------------------------------------------
// 模块发现
// ---------------------------------------------------------------------------

fn primary_payload_path() -> Option<String> {
    let alt = PRIMARY_PAYLOAD.replace("/dev/", "/debug_ramdisk/");
    if std::path::Path::new(PRIMARY_PAYLOAD).exists() {
        Some(PRIMARY_PAYLOAD.to_string())
    } else if std::path::Path::new(&alt).exists() {
        Some(alt)
    } else {
        None
    }
}

/// 读分流清单。`None` = 两条路径都读不到。
fn load_lsposed_uids() -> Option<std::collections::HashSet<i32>> {
    for path in LSPOSED_UIDS_LISTS {
        if let Ok(t) = std::fs::read_to_string(path) {
            let set: std::collections::HashSet<i32> = t
                .lines()
                .map(|l| l.split('#').next().unwrap_or("").trim())
                .filter(|l| !l.is_empty())
                .filter_map(|l| l.parse::<i32>().ok())
                .collect();
            trace(&format!("lsposed_uids: {path} 命中 {} 个 uid", set.len()));
            return Some(set);
        }
    }
    None
}

/// 当前目标是否该加载主载荷。
///
/// `uid == 1000` 是硬兜底：清单缺失、为空、被 SELinux 拒读，都不影响 system_server。
/// 其余 uid 只有精确命中才加载 —— 宁可漏，也不能多。
fn wants_lsposed(uid: i32, is_server: bool) -> bool {
    if is_server || uid == SYSTEM_UID {
        return true;
    }
    let cfg = unsafe { &*core::ptr::addr_of!(bridge::ZLB_BOOT_CFG) };
    if cfg.magic == bridge::ZLB_BOOT_CFG_MAGIC {
        if cfg.want_lsposed != 0 {
            return true;
        }
        return false;
    }
    load_lsposed_uids().map(|s| s.contains(&uid)).unwrap_or(false)
}

/// 读第三方模块白名单。`None` = 所有候选都不存在；`Some(空集)` = 存在但无条目。
fn load_enabled_list() -> Option<std::collections::HashSet<String>> {
    let cfg = unsafe { &*core::ptr::addr_of!(bridge::ZLB_BOOT_CFG) };
    if cfg.magic == bridge::ZLB_BOOT_CFG_MAGIC && cfg.enabled_mods_set == 1 {
        let slice = unsafe { &bridge::ZLB_BOOT_CFG.enabled_mods_buf[..] };
        let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        let text = String::from_utf8_lossy(&slice[..nul]);
        let set = parse_enabled(text.as_ref());
        trace(&format!("third-party: 内存注入生效（{} 项）", set.len()));
        return Some(set);
    }
    for path in ENABLED_LISTS {
        if let Ok(text) = std::fs::read_to_string(path) {
            trace(&format!("third-party: 白名单读取成功 {path}"));
            return Some(parse_enabled(&text));
        }
    }
    None
}

fn parse_enabled(text: &str) -> std::collections::HashSet<String> {
    text.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect()
}

/// 扫描 `modules/` 目录，只保留白名单内的 `.so`，按模块 ID 字典序。
fn discover_third_party() -> Vec<ModuleDescriptor> {
    let enabled = load_enabled_list();
    let enabled_count = enabled.as_ref().map(|s| s.len()).unwrap_or(0);
    match &enabled {
        None => trace("third-party: 白名单不存在，跳过全部第三方模块"),
        Some(s) if s.is_empty() => trace("third-party: 白名单为空（纯净单载荷模式）"),
        Some(_) => trace(&format!("third-party: 白名单 {enabled_count} 项")),
    }
    if enabled_count == 0 {
        return Vec::new();
    }
    let allow = enabled.as_ref().unwrap();
    let Ok(rd) = std::fs::read_dir(MODULE_DIR) else {
        return Vec::new();
    };
    let mut found: Vec<(String, String)> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let p = e.path();
            if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("so") {
                return None;
            }
            let id = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("module")
                .to_string();
            if !allow.contains(&id) {
                trace(&format!("mod[{id}]: 未在白名单，跳过"));
                return None;
            }
            Some((id, p.to_string_lossy().into_owned()))
        })
        .collect();
    found.sort_by(|a, b| a.0.cmp(&b.0));

    let present: std::collections::HashSet<&str> =
        found.iter().map(|(id, _)| id.as_str()).collect();
    for id in allow.iter() {
        if !present.contains(id.as_str()) {
            trace(&format!("mod[{id}]: no ABI-compatible .so, skip (debug)"));
        }
    }

    found
        .into_iter()
        .map(|(id, so_path)| ModuleDescriptor {
            nice_name: id.clone(),
            module_id: id,
            so_path,
            flags: MOD_FLAG_HAS_COMPANION,
            arch: TargetArch::current(),
            abi: ModuleAbiKind::ZygiskNextV3V4,
            elf_memfd: -1,
            module_dir_fd: -1,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// companion 协议（0x01 / 0x02 / 0x03 / 0x04）
// ---------------------------------------------------------------------------

/// v0.2 合同：`connect_companion(module_id)` 不再携带 descriptor，
/// 用模块 ID 判定是否主框架载荷（空串由 ZN 入口表示主框架）。
fn is_primary_framework_id(id: &str) -> bool {
    id.is_empty() || id == "LSPosed"
}

fn is_valid_module_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 63
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn active_primary_module_id() -> Option<String> {
    for path in [
        "/dev/zloader-lsposed/primary_framework.id",
        "/debug_ramdisk/zloader-lsposed/primary_framework.id",
    ] {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let id = raw.trim();
            if is_valid_module_id(id) {
                return Some(id.to_string());
            }
        }
    }
    None
}

fn module_dir_name(id: &str) -> String {
    if id.is_empty() || id == "LSPosed" || id == "Vector-ZD" {
        active_primary_module_id().unwrap_or_else(|| "vector_zd".to_string())
    } else {
        id.to_string()
    }
}

fn local_dir_candidates(dir_name: &str) -> Vec<String> {
    vec![
        format!("/data/adb/modules/{dir_name}"),
        "/data/adb/modules/vector_zd".to_string(),
        "/data/adb/modules/zygisk_vector".to_string(),
        "/data/adb/modules/zygisk_lsposed".to_string(),
        "/data/adb/modules/lsposed".to_string(),
        "/data/adb/modules/jingmatrix_lsposed".to_string(),
    ]
}

fn open_dir(path: &str) -> RawFd {
    let Ok(c) = std::ffi::CString::new(path) else {
        return -1;
    };
    unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) }
}

fn monotonic_ms() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc == 0 {
        (ts.tv_sec as i64)
            .saturating_mul(1000)
            .saturating_add((ts.tv_nsec as i64) / 1_000_000)
    } else {
        0
    }
}

fn companion_next_backoff_ms(current: i64) -> i64 {
    current.saturating_mul(2).clamp(COMPANION_RETRY_BASE_MS, COMPANION_RETRY_MAX_MS)
}

/// 兼容层降级事件写入目标进程 trace，由 root 侧 zl_loader 汇总到
/// `module_status.state` 的 `@event|` 行，供 --self-audit 与 WebUI 消费。
fn emit_compat_event(id: &str, reason: &str, detail: &str) {
    let clean = |raw: &str, max_chars: usize| -> String {
        raw.chars()
            .map(|c| match c {
                '|' | '\n' | '\r' | '\0' => ' ',
                c => c,
            })
            .collect::<String>()
            .trim()
            .chars()
            .take(max_chars)
            .collect()
    };
    trace(&format!(
        "compat_event|compat_degrade|{}|{}|{}",
        clean(id, 48),
        clean(reason, 32),
        clean(detail, 120)
    ));
}

fn mark_companion_failure() {
    let backoff = COMPANION_NEXT_BACKOFF_MS
        .load(Ordering::Relaxed)
        .clamp(COMPANION_RETRY_BASE_MS, COMPANION_RETRY_MAX_MS);
    let now = monotonic_ms();
    COMPANION_DEGRADED_UNTIL_MS.store(now.saturating_add(backoff), Ordering::Relaxed);
    COMPANION_NEXT_BACKOFF_MS.store(companion_next_backoff_ms(backoff), Ordering::Relaxed);
    trace(&format!(
        "companion: 进入降级窗口 backoff_ms={backoff}（短时高频请求直接快速失败）"
    ));
}

fn mark_companion_success() {
    COMPANION_DEGRADED_UNTIL_MS.store(0, Ordering::Relaxed);
    COMPANION_NEXT_BACKOFF_MS.store(COMPANION_RETRY_BASE_MS, Ordering::Relaxed);
}

fn companion_degraded() -> bool {
    monotonic_ms() < COMPANION_DEGRADED_UNTIL_MS.load(Ordering::Relaxed)
}

fn connect_unix(path: &str) -> Option<RawFd> {
    let c_path = std::ffi::CString::new(path).ok()?;
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return None;
    }
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = c_path.as_bytes_with_nul();
    if bytes.len() > addr.sun_path.len() {
        unsafe { libc::close(fd) };
        return None;
    }
    for (i, b) in bytes.iter().enumerate() {
        addr.sun_path[i] = *b as libc::c_char;
    }
    let len = (std::mem::size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
    let rc = unsafe { libc::connect(fd, &addr as *const _ as *const libc::sockaddr, len) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            unsafe { libc::close(fd) };
            return None;
        }
        // 非阻塞 connect + poll 限时，避免 broker 重启期间阻塞主线程。
        let mut pfd = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
        let poll_rc = unsafe { libc::poll(&mut pfd, 1, COMPANION_IO_TIMEOUT_MS as libc::c_int) };
        if poll_rc <= 0 {
            unsafe { libc::close(fd) };
            return None;
        }
        let mut so_err: libc::c_int = 0;
        let mut so_len: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let ok = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut so_err as *mut _ as *mut libc::c_void,
                &mut so_len,
            ) == 0
                && so_err == 0
        };
        if !ok {
            unsafe { libc::close(fd) };
            return None;
        }
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        unsafe { libc::close(fd) };
        return None;
    }
    Some(fd)
}

fn set_companion_timeout_ms(fd: RawFd, timeout_ms: i64) {
    if fd < 0 {
        return;
    }
    let tv = libc::timeval {
        tv_sec: (timeout_ms / 1000) as libc::time_t,
        tv_usec: ((timeout_ms % 1000) * 1000) as libc::suseconds_t,
    };
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
    }
}

fn arm_companion_timeout(fd: RawFd) {
    set_companion_timeout_ms(fd, COMPANION_IO_TIMEOUT_MS);
}

fn clear_companion_timeout(fd: RawFd) {
    set_companion_timeout_ms(fd, 0);
}

/// 异常断连回收：原子接管并关闭共享控制 fd，后续请求回退具名 socket。
fn recover_companion_control() {
    let fd = bridge::take_companion_fd();
    if fd >= 0 {
        unsafe { libc::close(fd) };
        trace(&format!("companion: 控制通道 fd={fd} 已关闭并回收"));
    }
}

fn write_all(fd: RawFd, mut buf: &[u8]) -> bool {
    arm_companion_timeout(fd);
    while !buf.is_empty() {
        let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if n <= 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        buf = &buf[n as usize..];
    }
    true
}

fn build_request(cmd: u8, id: &str) -> Vec<u8> {
    let bytes = id.as_bytes();
    let mut req = Vec::with_capacity(3 + bytes.len());
    req.push(cmd);
    req.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    req.extend_from_slice(bytes);
    req
}

fn send_request(fd: RawFd, cmd: u8, id: &str) -> bool {
    write_all(fd, &build_request(cmd, id))
}

fn send_request_with_fd(ctrl_fd: RawFd, cmd: u8, id: &str, pass_fd: RawFd) -> bool {
    arm_companion_timeout(ctrl_fd);
    let mut req = build_request(cmd, id);
    let mut iov = libc::iovec {
        iov_base: req.as_mut_ptr() as *mut libc::c_void,
        iov_len: req.len(),
    };
    let mut cmsg_buf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return false;
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        *(libc::CMSG_DATA(cmsg) as *mut libc::c_int) = pass_fd;
        msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as _;
        loop {
            let n = libc::sendmsg(ctrl_fd, &msg, libc::MSG_NOSIGNAL);
            if n == req.len() as isize {
                return true;
            }
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
    }
}

fn read_ack_byte(fd: RawFd) -> Option<u8> {
    arm_companion_timeout(fd);
    let mut b = [0u8; 1];
    loop {
        let n = unsafe { libc::read(fd, b.as_mut_ptr() as *mut libc::c_void, 1) };
        if n == 1 {
            return Some(b[0]);
        }
        if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return None;
    }
}

fn recv_with_fd(fd: RawFd) -> (Option<u8>, Option<RawFd>) {
    arm_companion_timeout(fd);
    let mut data = [0u8; 8];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut cmsg_buf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n <= 0 {
        return (None, None);
    }
    let mut got: Option<RawFd> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let header = libc::CMSG_LEN(0) as usize;
                let total = (*cmsg).cmsg_len as usize;
                if total >= header {
                    let count = (total - header) / std::mem::size_of::<libc::c_int>();
                    let data_ptr = libc::CMSG_DATA(cmsg) as *const libc::c_int;
                    for idx in 0..count {
                        let v = *data_ptr.add(idx);
                        if v < 0 {
                            continue;
                        }
                        if got.is_none() {
                            got = Some(v);
                        } else {
                            // 防御异常多 fd 应答：只保留首 fd，其余立即关闭避免泄漏。
                            libc::close(v);
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    (Some(data[0]), got)
}

/// `getModuleDir` 的 root 代理：优先匿名控制通道，其次 legacy 具名 socket。
fn request_dir_via_companion(id: &str) -> Option<RawFd> {
    if companion_degraded() {
        return None;
    }
    let mut control_broken = false;
    let ctrl = bridge::companion_fd_value();
    if ctrl >= 0 && !VEGA.sealed.load(Ordering::Acquire) {
        if send_request(ctrl, REQ_MODULE_DIR, id) {
            let (status, dirfd) = recv_with_fd(ctrl);
            if let (Some(REPL_OK), Some(dfd)) = (status, dirfd) {
                mark_companion_success();
                return Some(dfd);
            }
            if let Some(fd) = dirfd {
                unsafe { libc::close(fd) };
            }
            if status.is_none() || status == Some(REPL_OK) {
                recover_companion_control();
                control_broken = true;
            } else {
                return None;
            }
        } else {
            recover_companion_control();
            control_broken = true;
        }
    }
    // 控制通道不可用后回退具名 socket；失败则进入退避窗口，避免高频拉起
    // App 时反复 1500ms 阻塞或堆积 socket fd。
    let Some(fd) = connect_unix(COMPANION_SOCKET) else {
        if control_broken {
            emit_compat_event(id, "companion_timeout", "request_dir control broken; named socket unavailable");
        } else {
            emit_compat_event(id, "companion_timeout", "request_dir named socket unavailable");
        }
        mark_companion_failure();
        return None;
    };
    let sent = send_request(fd, REQ_MODULE_DIR, id);
    if !sent {
        unsafe { libc::close(fd) };
        mark_companion_failure();
        emit_compat_event(id, "companion_timeout", "request_dir named send failed");
        return None;
    }
    let (status, dirfd) = recv_with_fd(fd);
    unsafe { libc::close(fd) };
    match (status, dirfd) {
        (Some(REPL_OK), Some(dfd)) => {
            mark_companion_success();
            Some(dfd)
        }
        (_, Some(dfd)) => {
            unsafe { libc::close(dfd) };
            mark_companion_failure();
            emit_compat_event(id, "companion_timeout", "request_dir named protocol error");
            None
        }
        _ => {
            mark_companion_failure();
            emit_compat_event(id, "companion_timeout", "request_dir named recv timeout");
            None
        }
    }
}

fn connect_companion_impl(id: &str, primary: bool) -> RawFd {
    if !primary && !is_valid_module_id(id) {
        trace(&format!("API connectCompanion: 模块 ID 非法 {id:?}，拒绝"));
        return -1;
    }
    if companion_degraded() {
        return -1;
    }
    let mut control_broken = false;

    let ctrl = bridge::companion_fd_value();
    if ctrl >= 0 {
        let mut pair = [-1 as RawFd; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                pair.as_mut_ptr(),
            )
        };
        if rc == 0 {
            let cmd = if primary { REQ_PRIMARY_COMPANION } else { REQ_COMPANION };
            let req_id: &str = if primary { "" } else { id };
            let sent = send_request_with_fd(ctrl, cmd, req_id, pair[1]);
            unsafe { libc::close(pair[1]) };
            let recover = if sent {
                match read_ack_byte(ctrl) {
                    Some(REPL_OK) => {
                        mark_companion_success();
                        trace(&format!(
                            "API connectCompanion({id}) -> fd={} (匿名 socketpair)",
                            pair[0]
                        ));
                        return pair[0];
                    }
                    Some(_) => {
                        unsafe { libc::close(pair[0]) };
                        trace(&format!("API connectCompanion({id}): 服务端拒绝"));
                        return -1;
                    }
                    None => {
                        unsafe { libc::close(pair[0]) };
                        true
                    }
                }
            } else {
                unsafe { libc::close(pair[0]) };
                true
            };
            if recover {
                recover_companion_control();
                control_broken = true;
                emit_compat_event(id, "companion_timeout", "connect_companion control broken");
            }
        } else {
            control_broken = true;
        }
    }

    let fd = match connect_unix(COMPANION_SOCKET) {
        Some(fd) => fd,
        None => {
            mark_companion_failure();
            emit_compat_event(
                id,
                "companion_timeout",
                if control_broken { "connect_companion control broken; named unavailable" } else { "connect_companion named unavailable" },
            );
            trace(&format!(
                "API connectCompanion({id}): connect {COMPANION_SOCKET} 失败: {}",
                std::io::Error::last_os_error()
            ));
            return -1;
        }
    };
    if !primary && !send_request(fd, REQ_COMPANION, id) {
        mark_companion_failure();
        emit_compat_event(id, "companion_timeout", "connect_companion named handshake failed");
        trace(&format!("API connectCompanion({id}): 发送握手失败"));
        unsafe { libc::close(fd) };
        return -1;
    }
    // 握手超时只约束客户端握手阶段；返回给模块的长连接必须恢复阻塞语义。
    clear_companion_timeout(fd);
    mark_companion_success();
    trace(&format!(
        "API connectCompanion({id}) -> fd={fd}{}",
        if primary { "（主载荷，legacy 裸连接）" } else { "（第三方 legacy 0x02 握手）" }
    ));
    fd
}

// ---------------------------------------------------------------------------
// 导出入口
// ---------------------------------------------------------------------------

/// vega101 W2：绝不允许泄漏到目标 App 的 ZLoader 内部环境变量。
pub const INTERNAL_ENV_KEYS: &[&str] = &[
    "ZLOADER_VARDIR",
    "ZLOADER_MODDIR",
    "ZLOADER_LSPDIR",
    "TMP_PATH",
];

/// vega101 W2：清除内部环境变量（可在 postAppSpecialize 返回前重复调用，幂等）。
pub fn sanitize_process_env() {
    for k in INTERNAL_ENV_KEYS {
        if let Ok(c) = std::ffi::CString::new(*k) {
            unsafe { libc::unsetenv(c.as_ptr()) };
        }
    }
}

/// 让 `bridge::ZLB_ZYGOTE_INIT` 不被链接器 GC 掉（release 开 strip + 死代码消除）。
#[used]
static KEEP_ZYGOTE_INIT: extern "C" fn() = bridge::ZLB_ZYGOTE_INIT;

/// 桥接入口：先装后端，再把生命周期交给公共 crate。
#[no_mangle]
pub fn bridge_main() {
    VegaEbpfBackend::install();
    zld_zygisk_core::bridge_main();
    sanitize_process_env();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn companion_backoff_is_exponential_and_bounded() {
        assert_eq!(companion_next_backoff_ms(COMPANION_RETRY_BASE_MS), 4_000);
        assert_eq!(companion_next_backoff_ms(COMPANION_RETRY_MAX_MS), COMPANION_RETRY_MAX_MS);
        assert_eq!(companion_next_backoff_ms(1), COMPANION_RETRY_BASE_MS);
    }

    #[test]
    fn companion_timeout_protects_blocking_read() {
        let mut sv = [-1 as RawFd; 2];
        let rc = unsafe {
            libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr())
        };
        assert_eq!(rc, 0);
        set_companion_timeout_ms(sv[0], 50);
        let mut b = [0u8; 1];
        let n = unsafe { libc::read(sv[0], b.as_mut_ptr() as *mut libc::c_void, 1) };
        assert_eq!(n, -1);
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        assert!(err == libc::EAGAIN || err == libc::EWOULDBLOCK, "errno={err}");
        unsafe { libc::close(sv[0]); libc::close(sv[1]); }
    }

    #[test]
    fn internal_env_keys_cover_loader_and_tmp_paths() {
        for k in ["ZLOADER_VARDIR", "ZLOADER_MODDIR", "ZLOADER_LSPDIR", "TMP_PATH"] {
            assert!(INTERNAL_ENV_KEYS.contains(&k), "missing {k}");
        }
        unsafe { std::env::set_var("ZLOADER_VARDIR", "/tmp/leak") };
        assert!(std::env::var_os("ZLOADER_VARDIR").is_some());
        sanitize_process_env();
        assert!(std::env::var_os("ZLOADER_VARDIR").is_none());
        sanitize_process_env();
        assert!(std::env::var_os("ZLOADER_VARDIR").is_none());
    }
}