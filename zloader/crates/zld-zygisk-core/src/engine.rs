//! Zygisk 兼容引擎（纯用户态、后端无关）。
//!
//! 与旧 `lsposed-loader/src/lib.rs` 的差异只有一处：所有"外部世界"——
//! 模块发现、路径、companion 通道、umount 请求、状态上报、封口——都改走
//! [`RuntimeBackend`](crate::backend::RuntimeBackend)，本文件不再出现任何
//! `/dev/zloader-lsposed` 字面量，也不再持有全局 companion socket。

use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::sync::Mutex;

use anyhow::Result;
use bridge::ApiBridge;
use common::zygote::SpecializeArgs;
use jni_sys::jintArray;

use crate::abi::{self, trace_api};
use crate::api::ZygiskModule;
use crate::backend::{
    self, ModuleDescriptor, ModuleRuntimeState, ModuleRuntimeStatus, ProcessContext, ScopeZone,
};

/// 取载荷 fd：v0.2 合同下 `elf_memfd >= 0` 直接接管该 fd（所有权转移给核心，
/// 加载结束由 `OwnedFd` 立即 `close`）；否则回退按 `so_path` 打开。
///
/// 调用方每个 descriptor 只能调用一次，禁止 `mem::forget` 该 fd。
pub(crate) fn payload_fd(desc: &ModuleDescriptor) -> Result<OwnedFd> {
    if desc.elf_memfd >= 0 {
        // SAFETY: v0.2 合同规定 `elf_memfd >= 0` 时所有权随 descriptor 转移给核心，
        // 且核心只会消费一次；`OwnedFd` 在加载结束（成功或失败）立刻关闭。
        Ok(unsafe { OwnedFd::from_raw_fd(desc.elf_memfd) })
    } else {
        open_payload(&desc.so_path)
    }
}

/// 打开载荷。私有 ELF Loader 直接 `read_at` 读 fd 再匿名映射，fd 本身不会进 maps。
/// `O_CLOEXEC` 保证任何后续 fork/exec 都不会把载荷 fd 继承给子进程。
pub(crate) fn open_payload(path: &str) -> Result<OwnedFd> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(path)?;
    Ok(file.into())
}

struct LoadedModule {
    desc: ModuleDescriptor,
    module: Pin<Box<ZygiskModule>>,
}

/// `AfterSpecialize` 五步的固定顺序（W2.4：严禁颠倒）。
///
/// 单测直接锁这份常量：任何重排都必须先改这里，评审一眼可见。
#[allow(dead_code)]
pub(crate) const AFTER_SPECIALIZE_STEPS: [&str; 5] =
    ["post_callbacks", "dlclose", "report_status", "seal", "self_unload"];

/// 五步收尾的纯决策结果（与副作用分离，便于单测）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AfterSpecializePlan {
    /// ① 永远执行（即使模块表为空）。
    pub run_post: bool,
    /// ② 仅普通 App 允许 `dlclose`；`system_server` 严禁。
    pub dlclose_allowed: bool,
    /// ③ 永远逐模块上报最终状态。
    pub report_status: bool,
    /// ④ `system_server` 与普通 App 都必须封口 + 关模板。
    pub seal: bool,
    /// ⑤ 桥接库自卸载条件。
    pub self_unload: bool,
}

/// 纯决策：不读全局、不做 IO，单测可任意组合输入。
pub(crate) fn plan_after_specialize(
    is_server: bool,
    has_primary: bool,
    all_unloaded: bool,
    no_self_unload: bool,
) -> AfterSpecializePlan {
    AfterSpecializePlan {
        run_post: true,
        dlclose_allowed: !is_server,
        report_status: true,
        seal: true,
        self_unload: !is_server && !has_primary && all_unloaded && !no_self_unload,
    }
}

pub(crate) struct ZygiskContext {
    args: Vec<u64>,
    modules: Vec<LoadedModule>,
    primary_loaded: bool,
}

impl ZygiskContext {
    fn new() -> Self {
        Self { args: Vec::new(), modules: Vec::new(), primary_loaded: false }
    }

    fn load(&mut self, process: &ProcessContext) -> (usize, usize) {
        let descs = backend::backend().fetch_modules_for_process(process);
        let mut ok = 0usize;
        let mut failed = 0usize;

        // 主载荷恒在 index 0：Zygisk 语义里它必须第一个拿到 entry，先注册 serial 服务。
        let mut ordered: Vec<ModuleDescriptor> = Vec::with_capacity(descs.len());
        ordered.extend(descs.iter().filter(|d| d.is_primary()).cloned());
        ordered.extend(descs.iter().filter(|d| !d.is_primary()).cloned());

        for desc in ordered {
            let res: Result<Pin<Box<ZygiskModule>>> = (|| {
                let fd = payload_fd(&desc)?;
                ZygiskModule::new(desc.clone(), process.clone(), fd)
            })();
            match res {
                Ok(module) => {
                    if desc.is_primary() {
                        self.modules.insert(0, LoadedModule { desc: desc.clone(), module });
                        self.primary_loaded = true;
                        trace_api(&format!("mod[{}]: dlopen ok (primary, index=0)", desc.module_id));
                    } else {
                        trace_api(&format!("mod[{}]: dlopen ok (index={ok})", desc.module_id));
                        self.modules.push(LoadedModule { desc: desc.clone(), module });
                    }
                    ok += 1;
                }
                Err(err) => {
                    trace_api(&format!(
                        "mod[{}]: dlopen FAILED path={} err={err}",
                        desc.module_id, desc.so_path
                    ));
                    failed += 1;
                    backend::backend().report_module_status(&ModuleRuntimeStatus {
                        module_id: desc.module_id.clone(),
                        nice_name: desc.nice_name.clone(),
                        state: ModuleRuntimeState::LoadFailed,
                        reason: Some(format!("dlopen: {err}")),
                    });
                }
            }
        }
        (ok, failed)
    }
}

/// `ApiBridge` 实现：生命周期与旧版一致，只是加载来源换成后端。
///
/// 状态放在进程级 `static` 里，`ZygiskCompat` 自身是零大小可 Copy 的句柄 ——
/// `bridge::register()` 按值持有它，`before_specialize()` 又能共享同一份上下文。
#[derive(Clone, Copy)]
pub struct ZygiskCompat;

impl ZygiskCompat {
    pub const fn new() -> Self {
        Self
    }
}

impl Default for ZygiskCompat {
    fn default() -> Self {
        Self::new()
    }
}

static CTX: Mutex<Option<ZygiskContext>> = Mutex::new(None);

fn with_ctx<R>(f: impl FnOnce(&mut ZygiskContext) -> R) -> R {
    let mut guard = CTX.lock().unwrap_or_else(|e| e.into_inner());
    let ctx = guard.get_or_insert_with(ZygiskContext::new);
    f(ctx)
}

/// `com.android.providers.media.module` / `com.google.android.providers.media.module`
/// 以及它们的 `:remote` 子进程，统一归入 `ScopeZone::MediaFuse`。
pub fn is_media_fuse_process(name: &str) -> bool {
    const MEDIA: [&str; 2] = [
        "com.android.providers.media.module",
        "com.google.android.providers.media.module",
    ];
    let base = name.trim().split(':').next().unwrap_or("");
    MEDIA.contains(&base)
}

/// 三分区判定的唯一入口（v0.2 合同 `ScopeZone`，纯函数便于属性测试）。
///
/// * media.module（含子进程）恒为 `MediaFuse`，优先于 uid=1000 的共享身份；
/// * 仅 `system_server` 才判 `CoreSystem`；uid=1000 的普通共享进程绝不误判；
/// * 其余非负 uid 一律 `App`，uid 异常为 `Unknown`。
pub fn classify_zone(is_system_server: bool, uid: i32, process_name: Option<&str>) -> ScopeZone {
    if let Some(name) = process_name {
        if is_media_fuse_process(name) {
            return ScopeZone::MediaFuse;
        }
    }
    if is_system_server {
        return ScopeZone::CoreSystem;
    }
    if uid < 0 {
        return ScopeZone::Unknown;
    }
    ScopeZone::App
}

/// 从 `SpecializeArgs` 构造进程上下文。
fn process_context(args: &SpecializeArgs) -> ProcessContext {
    let is_server = args.is_system_server();
    let uid = if is_server {
        1000
    } else {
        let raw = if args.uid.is_null() { 0 } else { unsafe { *args.uid } };
        if raw > 0 {
            raw
        } else {
            unsafe { libc::getuid() as i32 }
        }
    };
    let process_name = abi::read_nice_name(args);
    let zone = classify_zone(is_server, uid, process_name.as_deref());
    ProcessContext {
        pid: unsafe { libc::getpid() },
        uid,
        is_system_server: is_server,
        process_name,
        zone,
        arch: crate::backend::TargetArch::current(),
    }
}

impl ApiBridge for ZygiskCompat {
    fn on_dlopen(&self) {
        trace_api("on_dlopen: begin (vega101 / v0.2 core)");
        // 原生非 Zygote 进程（eBPF sched_process_exec）的 ZN 模块入口。
        let _ = crate::zn_api::load_for_current_process();
    }

    fn on_specialize(&self, args: SpecializeArgs) {
        let is_server = args.is_system_server();
        let env = args.env();
        let process = process_context(&args);
        trace_api(&format!(
            "on_specialize: server={is_server} uid={} nice={}",
            process.uid,
            process.nice_name()
        ));
        // vega101 W3：隔离进程（isolatedProcess）即使守护不可达也直接跳过模块加载。
        if !is_server && common::zygote::is_isolated_app(process.uid.max(0) as u32) {
            trace_api(&format!(
                "on_specialize: skip isolatedProcess uid={} (daemon/companion bypass)",
                process.uid
            ));
            with_ctx(|lock| seal_and_cleanup(lock));
            return;
        }
        // ZN 原生模块：Zygote 应用进程与 system_server 在此按真实包名/进程名加载；
        // 内部按 (module_id, library) 幂等，若 on_dlopen 已加载则不会再重复。
        let _ = crate::zn_api::load_for_current_process_named(&process.nice_name());
        crate::zn_api::dispatch_hyos_app_specialize_for_process(&process);

        with_ctx(|lock| {
        // 兼容：on_dlopen 阶段没有加载到任何模块时补一次（后端会重新按 uid 过滤）。
        if lock.modules.is_empty() && !lock.primary_loaded {
            let (ok, failed) = lock.load(&process);
            trace_api(&format!("on_specialize: load {ok} module(s), {failed} failed"));
        }

        let n = lock.modules.len();
        for i in 0..n {
            let mid = lock.modules[i].desc.module_id.clone();
            let ctx_ptr = lock.modules[i].module.ctx_ptr();

            let entry_res = catch_unwind(AssertUnwindSafe(|| {
                abi::with_current_ctx(ctx_ptr, || lock.modules[i].module.entry(env));
            }));
            if entry_res.is_err() {
                trace_api(&format!("mod[{mid}]: entry PANIC (isolated)"));
                continue;
            }
            trace_api(&format!("mod[{mid}]: entry ok"));

            let cb_res = catch_unwind(AssertUnwindSafe(|| {
                abi::with_current_ctx(ctx_ptr, || {
                    if is_server {
                        match lock.modules[i].module.args_server(&args) {
                            Some(a) => lock.modules[i].module.prss(&a),
                            None => false,
                        }
                    } else {
                        match lock.modules[i].module.args_app(&args) {
                            Some(a) => lock.modules[i].module.pras(&a),
                            None => false,
                        }
                    }
                })
            }));
            match cb_res {
                Err(_) => trace_api(&format!("mod[{mid}]: pre callback PANIC (isolated)")),
                Ok(false) => trace_api(&format!("mod[{mid}]: 未 registerModule，跳过回调")),
                Ok(true) if is_server => trace_api(&format!("mod[{mid}]: prss ok")),
                Ok(true) => trace_api(&format!("mod[{mid}]: pras ok")),
            }
        }
        trace_api(&format!("on_specialize: dispatched {n} module(s)"));

        // W2.1：所有 pre 回调结束后（真正返回 Zygote fork 之前）合并豁免 fd。
        // Vega 的 eBPF 合成参数模式没有真实 `fds_to_ignore` 链路，这里只记录；
        // XLoader M4 的真实 hook 可在自己的 `before_specialize` 调用点传 env+槽位。
        let exempt = collect_exempted_fds(&lock);
        if !exempt.is_empty() {
            trace_api(&format!(
                "before_specialize: {} 个豁免 fd（无真实 fds_to_ignore，仅记录）",
                exempt.len()
            ));
        }

        lock.args.extend(args.as_slice());
        });
    }

    fn on_zygote(&self, env: jni_sys::JNIEnv) {
        trace_api("on_zygote: begin");
        if env.is_null() {
            trace_api("on_zygote: JNIEnv 为空，放弃（不会调 entry）");
            return;
        }
        // zygote 本体不加载任何 App 模块：后端按 uid 过滤后通常返回空集。
        // 保留该入口只为兼容旧生命周期，绝不在这里加载主载荷。
        let process = ProcessContext {
            pid: unsafe { libc::getpid() },
            uid: unsafe { libc::getuid() as i32 },
            is_system_server: false,
            process_name: None,
            zone: ScopeZone::Unknown,
            arch: crate::backend::TargetArch::current(),
        };
        with_ctx(|lock| {
        if lock.modules.is_empty() {
            let _ = lock.load(&process);
        }
        let n = lock.modules.len();
        for i in 0..n {
            let ctx_ptr = lock.modules[i].module.ctx_ptr();
            let res = catch_unwind(AssertUnwindSafe(|| {
                abi::with_current_ctx(ctx_ptr, || lock.modules[i].module.entry(env));
            }));
            match res {
                Ok(()) => trace_api(&format!("on_zygote: module[{i}] entry called")),
                Err(_) => trace_api(&format!("on_zygote: module[{i}] entry PANIC (isolated)")),
            }
        }
        });
    }

    /// 严格 5 步收尾（W2.4），顺序严禁调整。
    fn after_specialize(&self) -> bool {
        trace_api("after_specialize: begin (5-step)");
        let _fd_probe = abi::FdLeakProbe::new("after_specialize");
        with_ctx(|lock| {
        if lock.args.is_empty() {
            // 即使早退也执行第 ④ 步：封口 + 关模板，避免 fd 残留。
            seal_and_cleanup(lock);
            return false;
        }

        let args_ref = SpecializeArgs::from(lock.args.as_ptr() as *mut _);
        let is_server = args_ref.is_system_server();
        let n = lock.modules.len();

        // ① 所有 post*Specialize（单模块 catch_unwind 隔离）。
        for i in 0..n {
            let mid = lock.modules[i].desc.module_id.clone();
            let ctx_ptr = lock.modules[i].module.ctx_ptr();
            let res = catch_unwind(AssertUnwindSafe(|| {
                abi::with_current_ctx(ctx_ptr, || {
                    if is_server {
                        match lock.modules[i].module.args_server(&args_ref) {
                            Some(a) => lock.modules[i].module.poss(&a),
                            None => false,
                        }
                    } else {
                        match lock.modules[i].module.args_app(&args_ref) {
                            Some(a) => lock.modules[i].module.poas(&a),
                            None => false,
                        }
                    }
                })
            }));
            if res.is_err() {
                trace_api(&format!("after_specialize: mod[{mid}] post PANIC (isolated)"));
            }
        }
        trace_api(&format!("after_specialize: ① dispatched {n} post callback(s)"));

        // ② 瞬时模块卸载：system_server 严禁 dlclose；主载荷永不卸载。
        let has_primary_now = lock.primary_loaded
            || lock.modules.iter().any(|m| m.desc.is_primary());
        let all_unloaded_now = lock.modules.iter().all(|m| !m.module.is_loaded());
        let plan = plan_after_specialize(
            is_server,
            has_primary_now,
            all_unloaded_now,
            backend::backend().no_self_unload(),
        );
        if plan.dlclose_allowed {
            for i in 0..n {
                if lock.modules[i].desc.is_primary() {
                    continue;
                }
                let mid = lock.modules[i].desc.module_id.clone();
                let module = lock.modules[i].module.as_mut().get_mut();
                if module.dlclose_if_requested() {
                    trace_api(&format!("mod[{mid}]: dlclose ok (DLCLOSE_MODULE_LIBRARY)"));
                }
            }
        }

        // 可选：第三方模块映射匿名化（默认关闭，system_server 不做）。
        if !is_server && backend::backend().anon_third_party() {
            crate::anon::anonymize_third_party();
        }

        // ③ 逐模块上报最终状态。
        for m in lock.modules.iter() {
            let state = if m.module.is_loaded() {
                ModuleRuntimeState::LoadedResident
            } else {
                ModuleRuntimeState::LoadedAndSelfUnloaded
            };
            backend::backend().report_module_status(&ModuleRuntimeStatus {
                module_id: m.desc.module_id.clone(),
                nice_name: m.desc.nice_name.clone(),
                state,
                reason: None,
            });
        }

        // ④ 封口 + 关闭模板 fd（system_server 与普通 App 都必须执行）。
        seal_and_cleanup(lock);

        // ④.5 vega101 W2：postAppSpecialize 返回前净化内部环境变量并关闭泄漏的 memfd。
        sanitize_process_env_core();
        let exempt_now = collect_exempted_fds(lock);
        let closed = close_leaked_internal_fds(&exempt_now);
        if closed > 0 {
            trace_api(&format!("after_specialize: sanitized {closed} leaked internal fd(s)"));
        }

        // ⑤ 桥接库自卸载决策（纯计划已在 ② 前算好，这里只消费）。
        let can_unload = plan.self_unload;
        if can_unload {
            trace_api("after_specialize: ⑤ all modules unloaded -> request bridge self-unload");
        }
        can_unload
        })
    }
}

/// 第 ④ 步：封口控制通道 + 关闭所有模板 `cached_dir_fd`（幂等）。
fn seal_and_cleanup(lock: &mut ZygiskContext) {
    abi::seal_control();
    for m in lock.modules.iter() {
        m.module.close_cached_dir_fd();
    }
    trace_api("after_specialize: ④ sealed + templates closed");
}

/// vega101 W2：纯判定——std fd 与模块 exempt_fds 永不被清理。
pub fn is_internal_fd_cleanup_candidate(fd: i32, exempt: &[i32], link_target: &str) -> bool {
    fd > 2 && !exempt.contains(&fd) && link_target == "/memfd: (deleted)"
}

/// vega101 W2：清除内部环境变量（与宿主 lib.rs 的 sanitize_process_env 同口径）。
pub fn sanitize_process_env_core() {
    for k in ["ZLOADER_VARDIR", "ZLOADER_MODDIR", "ZLOADER_LSPDIR", "TMP_PATH"] {
        if let Ok(c) = std::ffi::CString::new(k) {
            unsafe { libc::unsetenv(c.as_ptr()) };
        }
    }
}

/// 关闭 /proc/self/fd 中未豁免的空名 memfd（映射已建立，关闭 fd 不影响已映射页）。
pub fn close_leaked_internal_fds(exempt: &[i32]) -> usize {
    let mut closed = 0;
    let Ok(rd) = std::fs::read_dir("/proc/self/fd") else { return 0 };
    for ent in rd.flatten() {
        let Some(fd) = ent.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        let link = std::fs::read_link(ent.path())
            .ok()
            .and_then(|p| p.to_str().map(str::to_string))
            .unwrap_or_default();
        if is_internal_fd_cleanup_candidate(fd, exempt, &link) {
            if unsafe { libc::close(fd) } == 0 {
                closed += 1;
            }
        }
    }
    closed
}

/// 收集所有模块登记的豁免 fd（去重、保序）。
pub(crate) fn collect_exempted_fds(lock: &ZygiskContext) -> Vec<i32> {
    let mut out: Vec<i32> = Vec::new();
    for m in lock.modules.iter() {
        for fd in m.module.exempted_fds() {
            if !out.contains(&fd) {
                out.push(fd);
            }
        }
    }
    out
}

/// 真实 pre-fork 链路的合并入口（XLoader M4 调用）。
///
/// Vega 的合成参数模式传 `(null, null)`：只记录不改写。返回 `true` 表示槽位已改写。
pub fn before_specialize(env: *mut jni_sys::JNIEnv, slot: *mut jintArray) -> bool {
    if env.is_null() || slot.is_null() {
        return false;
    }
    let extra = with_ctx(|lock| collect_exempted_fds(lock));
    if extra.is_empty() {
        return false;
    }
    let ok = unsafe { abi::merge_exempt_fds_with_env(env, slot, &extra) };
    trace_api(&format!(
        "before_specialize: merge {} exempt fd(s) -> {}",
        extra.len(),
        if ok { "written" } else { "record-only" }
    ));
    ok
}

/// 注册 `ApiBridge`。必须在 `bridge_main()` 内调用一次（重复调用幂等）。
pub fn run_bridge() {
    static REGISTERED: std::sync::Once = std::sync::Once::new();
    REGISTERED.call_once(|| bridge::register(ZygiskCompat));
}

/// 让 `bridge::ZLB_ZYGOTE_INIT` 不被链接器 GC 掉（release 开了 strip + 死代码消除）。
#[used]
static KEEP_ZYGOTE_INIT: extern "C" fn() = bridge::ZLB_ZYGOTE_INIT;
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_fuse_process_names_route_to_media_zone() {
        for name in [
            "com.android.providers.media.module",
            "com.google.android.providers.media.module",
            "com.android.providers.media.module:remote",
        ] {
            assert_eq!(super::classify_zone(false, 1000, Some(name)), crate::backend::ScopeZone::MediaFuse, "{name}");
            assert_eq!(super::classify_zone(true, 1000, Some(name)), crate::backend::ScopeZone::MediaFuse, "{name}");
        }
        assert!(!super::is_media_fuse_process("com.android.providers.media"));
        assert!(!super::is_media_fuse_process("com.example.media.module"));
    }

    #[test]
    fn uid_1000_non_server_is_never_core_system() {
        assert_eq!(super::classify_zone(true, 1000, Some("system_server")), crate::backend::ScopeZone::CoreSystem);
        assert_eq!(super::classify_zone(false, 1000, None), crate::backend::ScopeZone::App);
        assert_eq!(super::classify_zone(false, 1000, Some("com.android.phone")), crate::backend::ScopeZone::App);
        assert_eq!(super::classify_zone(false, 10123, Some("com.example")), crate::backend::ScopeZone::App);
        assert_eq!(super::classify_zone(false, -1, None), crate::backend::ScopeZone::Unknown);
    }

    #[test]
    fn after_specialize_state_machine_orders_five_steps() {
        assert_eq!(
            AFTER_SPECIALIZE_STEPS,
            ["post_callbacks", "dlclose", "report_status", "seal", "self_unload"]
        );
    }

    #[test]
    fn after_specialize_server_skips_dlclose_but_seals() {
        let p = plan_after_specialize(true, true, false, false);
        assert!(p.run_post, "① post 回调必须执行");
        assert!(!p.dlclose_allowed, "system_server 严禁 dlclose");
        assert!(p.report_status, "③ 状态上报必须执行");
        assert!(p.seal, "④ system_server 也必须封口");
        assert!(!p.self_unload, "system_server 永不自我卸载");
    }

    #[test]
    fn after_specialize_app_with_primary_never_self_unloads() {
        let p = plan_after_specialize(false, true, true, false);
        assert!(p.dlclose_allowed);
        assert!(p.seal);
        assert!(!p.self_unload, "主载荷在场时桥接库必须常驻");
    }

    #[test]
    fn elf_memfd_is_closed_after_load_path_completes() {
        let _fd = crate::FD_SENSITIVE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fd = unsafe { libc::memfd_create(c"zld-elf-memfd".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0, "memfd_create 失败: {}", std::io::Error::last_os_error());
        // 用当前测试进程自身（合法 ET_DYN）作为载荷：能过 ELF 解析，
        // 但必然找不到 `zygisk_module_entry`，从而覆盖“加载路径正常走完”的分支。
        let image = std::fs::read("/proc/self/exe").expect("读取自身镜像");
        let mut off = 0usize;
        while off < image.len() {
            let n = unsafe {
                libc::write(fd, image[off..].as_ptr().cast(), image.len() - off)
            };
            assert!(n > 0, "写 memfd 失败: {}", std::io::Error::last_os_error());
            off += n as usize;
        }

        let desc = ModuleDescriptor {
            module_id: "memfd-test".into(),
            nice_name: "memfd-test".into(),
            so_path: String::new(),
            flags: 0,
            arch: crate::backend::TargetArch::current(),
            abi: crate::backend::ModuleAbiKind::StandardV1ToV5,
            elf_memfd: fd,
            module_dir_fd: -1,
        };
        let proc = ProcessContext {
            pid: 1,
            uid: 10000,
            is_system_server: false,
            process_name: None,
            zone: crate::backend::ScopeZone::App,
            arch: crate::backend::TargetArch::current(),
        };

        let payload = payload_fd(&desc).expect("elf_memfd 直通不得再 open so_path");
        // 缺 `zygisk_module_entry`，加载必然返回 Err；无论成败 fd 都必须关闭。
        assert!(ZygiskModule::new(desc, proc, payload).is_err());

        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags != -1 {
            unsafe { libc::close(fd) };
        }
        assert_eq!(flags, -1, "加载路径结束后 elf_memfd 必须已关闭");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );
    }

    #[test]
    fn after_specialize_self_unload_requires_all_modules_gone() {
        let resident = plan_after_specialize(false, false, false, false);
        assert!(!resident.self_unload);

        let clean = plan_after_specialize(false, false, true, false);
        assert!(clean.self_unload);

        let vetoed = plan_after_specialize(false, false, true, true);
        assert!(!vetoed.self_unload, "no_self_unload.flag 必须一票否决");
    }
    #[test]
    fn internal_fd_cleanup_respects_stdfds_exempt_and_foreign_memfd() {
        assert!(super::is_internal_fd_cleanup_candidate(9, &[], "/memfd: (deleted)"));
        assert!(!super::is_internal_fd_cleanup_candidate(2, &[], "/memfd: (deleted)"));
        assert!(!super::is_internal_fd_cleanup_candidate(9, &[9], "/memfd: (deleted)"));
        assert!(!super::is_internal_fd_cleanup_candidate(9, &[], "/memfd:jit-cache (deleted)"));
        assert!(!super::is_internal_fd_cleanup_candidate(9, &[], "/system/lib64/libc.so"));
        let old = std::env::var_os("ZLOADER_MODDIR");
        unsafe { std::env::set_var("ZLOADER_MODDIR", "/tmp/leak") };
        super::sanitize_process_env_core();
        assert!(std::env::var_os("ZLOADER_MODDIR").is_none());
        if let Some(v) = old { unsafe { std::env::set_var("ZLOADER_MODDIR", v) }; }
    }

}
