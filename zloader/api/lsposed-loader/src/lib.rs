#![feature(try_blocks)]

use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::sync::Mutex;
use anyhow::Result;
use ::common::zygote::SpecializeArgs;

use bridge::ApiBridge;

use crate::api::ZygiskModule;
use crate::abi::trace_api;

mod api;
#[cfg(all(test, not(target_os = "android")))]
mod host_shims;
mod dlfcn;
mod logs;
mod abi;
mod plthook;
mod anon;
mod elf_loader;
mod zn_api;

/// v0.2：统一从这里拿载荷 fd。
///
/// 先试 memfd：成功时 `.so` 只存在于匿名 inode 里，`/proc/self/maps`
/// 不会出现 `/dev/zloader-lsposed/...` 或 `/data/adb/...`。
/// memfd 不可用（老内核 / SELinux 拒绝 / 空间不足）就老老实实打开原文件 ——
/// 加载失败比"路径可见"严重得多，功能优先。
fn open_payload(path: &str) -> Result<OwnedFd> {
    // v0.2.2：私有 ELF Loader 直接 read_at 读 fd 再匿名映射，fd 本身不会进 maps。
    // v0.2.8：显式 O_CLOEXEC，任何后续 fork/exec 都不会把载荷 fd 继承给子进程。
    // 不使用 memfd（memfd 只在系统 linker 调试兜底时才有意义）。
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(path)?;
    Ok(file.into())
}

/// 主载荷的两个基址（post-fs-data 可能把 tmpfs 建在 /dev 或 /debug_ramdisk）。
fn open_primary() -> Result<OwnedFd> {
    let alt = PRIMARY_PAYLOAD.replace("/dev/", "/debug_ramdisk/");
    if std::path::Path::new(PRIMARY_PAYLOAD).exists() {
        return open_payload(PRIMARY_PAYLOAD);
    }
    open_payload(&alt)
}

/// v1.4.0：通用 Zygisk API v4 多模块宿主。
/// 主载荷 liblsposed.so（Vector-ZD）恒在 index 0；第三方标准 Zygisk 模块按模块 ID 字典序追加。
/// 单个模块加载/回调失败被隔离，绝不拖垮其余模块或目标进程。
/// v1.0.3：按目标位宽分目录。32 位进程只能 dlopen 32 位 ELF，
/// 64/32 两套载荷、两套第三方模块互不混用；分流清单
/// （`lsposed_uids.list` / `enabled_modules.list`）两端共享，不重复维护。
#[cfg(target_pointer_width = "64")]
const PRIMARY_PAYLOAD: &str = "/dev/zloader-lsposed/liblsposed.so";
#[cfg(target_pointer_width = "64")]
const MODULE_DIR: &str = "/dev/zloader-lsposed/modules";

#[cfg(target_pointer_width = "32")]
const PRIMARY_PAYLOAD: &str = "/dev/zloader-lsposed/liblsposed32.so";
#[cfg(target_pointer_width = "32")]
const MODULE_DIR: &str = "/dev/zloader-lsposed/modules32";

/// v1.4.2：第三方模块灰度白名单，改从 App 可读的 tmpfs 路径读取。
///
/// v1.4.1 读的是 `/data/adb/zloader-vector/enabled_modules.list`，但本 .so 运行在
/// `untrusted_app` / `system_server` 上下文里，`/data/adb` 目录权限 + SELinux 隔离
/// 使其完全不可读，白名单恒被判为"不存在"而跳过全部第三方模块。
/// 现由 post-fs-data.sh 与 WebUI 同步到与 liblsposed.so、modules/<id>.so 同级的
/// tmpfs 目录（`u:object_r:system_file:s0`、0644）。
///
/// 只有模块 ID 出现在此文件中才会被加载；文件不存在或为空 ⇒ 完全不加载第三方模块，
/// 等价于"纯净单载荷稳定模式"。这样默认状态下第三方 .so 不会拖慢/拖崩目标进程，
/// 需要时在 WebUI 里逐个打开，出问题只影响那一个模块。
const ENABLED_LISTS: [&str; 2] = [
    "/dev/zloader-lsposed/enabled_modules.list",
    "/debug_ramdisk/zloader-lsposed/enabled_modules.list",
];

/// v1.0.2：按目标 uid 分流 LSPosed 载荷。
///
/// 这份清单由 `bin/zloader` 维护（`monitor.rs::write_lsposed_uids`），内容是
/// **纯十进制 uid**，每行一个，来源只有 Vector-ZD 的作用域。第三方 Zygisk 模块
/// 扩白出来的目标（fuckgetpriority / keymint / fusehide）不在其中 —— 它们只需要
/// 第三方模块本身，不该被塞一份 LSPosed 进去。
///
/// 判定放在 `on_specialize` 而不是 `on_dlopen`：dlopen 阶段进程刚 fork 出来，
/// `setresuid` 还没跑，`getuid()` 拿到的还是 zygote 的 uid（通常是 0），
/// 按它分流等于把所有进程都判成"不在作用域"。这里改用 SpecializeCommon 入参里的
/// `uid` 字段（内核随后要应用的最终 uid），时机与取值都准确。
const LSPOSED_UIDS_LISTS: [&str; 2] = [
    "/dev/zloader-lsposed/lsposed_uids.list",
    "/debug_ramdisk/zloader-lsposed/lsposed_uids.list",
];

const SYSTEM_UID: i32 = 1000;

/// v0.2.0：配置槽位统一收敛到 `bridge::ZLB_BOOT_CFG`（一次批量写入）。
/// 这里不再保留独立的裸静态量，避免"结构里一份、静态量里一份"的双真源。
/// 未写入（magic 不匹配）时按"未注入"处理，兼容回退读文件。
const _: () = ();

#[inline]
fn want_lsposed() -> i32 {
    let cfg = unsafe { &*core::ptr::addr_of!(bridge::ZLB_BOOT_CFG) };
    if cfg.magic != bridge::ZLB_BOOT_CFG_MAGIC {
        return -1;
    }
    if cfg.want_lsposed != 0 { 1 } else { 0 }
}

#[inline]
fn mods_buf_ready() -> bool {
    let cfg = unsafe { &*core::ptr::addr_of!(bridge::ZLB_BOOT_CFG) };
    cfg.magic == bridge::ZLB_BOOT_CFG_MAGIC && cfg.enabled_mods_set == 1
}

/// 读分流清单。None = 两条路径都读不到。
fn load_lsposed_uids() -> Option<std::collections::HashSet<i32>> {
    for path in LSPOSED_UIDS_LISTS {
        match std::fs::read_to_string(path) {
            Ok(t) => {
                let set: std::collections::HashSet<i32> = t
                    .lines()
                    .map(|l| l.split('#').next().unwrap_or("").trim())
                    .filter(|l| !l.is_empty())
                    .filter_map(|l| l.parse::<i32>().ok())
                    .collect();
                trace_api(&format!("lsposed_uids: {path} 命中 {} 个 uid", set.len()));
                return Some(set);
            }
            Err(e) => {
                trace_api(&format!("lsposed_uids: 读 {path} 失败: {e}"));
                continue;
            }
        }
    }
    None
}

/// 当前目标是否该加载 LSPosed。
///
/// `uid == 1000` 是硬兜底：清单缺失、为空、被 SELinux 拒读，都不影响 system_server。
/// 其余 uid 只有精确命中才加载 —— 宁可漏（App 里 LSPosed 不工作，用户立刻能发现），
/// 也不能多（多加载的后果是第三方目标被检测出框架，正是本次要修的问题）。
fn wants_lsposed(uid: i32, is_server: bool) -> bool {
    if is_server || uid == SYSTEM_UID {
        return true;
    }
    let injected = want_lsposed();
    if injected == 1 {
        trace_api(&format!("lsposed_uids: in-memory flag=1 (uid={uid})"));
        return true;
    }
    if injected == 0 {
        trace_api(&format!("lsposed_uids: in-memory flag=0 (uid={uid})"));
        return false;
    }
    match load_lsposed_uids() {
        Some(set) => set.contains(&uid),
        None => {
            trace_api(&format!(
                "lsposed_uids.list 缺失或不可读，uid={uid} 按未命中处理（仅 system_server 加载 LSPosed）"
            ));
            false
        }
    }
}

/// 读取灰度白名单。返回 None = 所有候选路径都不存在；Some(空集) = 存在但没有条目。
/// v0.1-beta10：优先读取 zloader 写入内存的 ZLB_ENABLED_MODS_BUF，零文件访问。
fn load_enabled_list() -> Option<std::collections::HashSet<String>> {
    if mods_buf_ready() {
        let slice = unsafe { &bridge::ZLB_BOOT_CFG.enabled_mods_buf[..] };
        let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        let text = String::from_utf8_lossy(&slice[..nul]);
        let set: std::collections::HashSet<String> = text
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.to_string())
            .collect();
        trace_api(&format!(
            "third-party modules: 内存配置注入生效（{} 项）",
            set.len()
        ));
        return Some(set);
    }
    let mut text: Option<String> = None;
    for path in ENABLED_LISTS {
        match std::fs::read_to_string(path) {
            Ok(t) => {
                trace_api(&format!("third-party modules: 白名单读取成功 {path}"));
                text = Some(t);
                break;
            }
            Err(_) => continue,
        }
    }
    let text = text?;
    Some(
        text.lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.to_string())
            .collect(),
    )
}

struct ZygiskContext {
    args: Vec<u64>,
    modules: Vec<Pin<Box<ZygiskModule>>>,
    /// 主载荷是否已经 dlopen。v1.0.2 起它不再在 on_dlopen 里加载，
    /// 而是推迟到 on_specialize 按 uid 判定后再决定。
    primary_loaded: bool,
}

impl ZygiskContext {
    fn new() -> Self {
        Self {
            args: Vec::new(),
            modules: Vec::new(),
            primary_loaded: false,
        }
    }

    /// 加载主载荷（Vector-ZD）。必须插在 index 0：Zygisk 语义里 Vector 要第一个
    /// 拿到 entry，先把 serial 服务注册好，后面的第三方模块才有 API 可用。
    /// 返回是否加载成功；失败不 panic，也不影响第三方模块。
    fn load_primary(&mut self) -> bool {
        if self.primary_loaded {
            return true;
        }
        // v1.0.3：post-fs-data 可能把 tmpfs 建在 /dev 或 /debug_ramdisk，
        // 32 位分支同理（liblsposed32.so）。两个基址都试一次，找不到才算失败。
        // v0.2：读到 memfd 再加载，maps 里不再出现真实路径。
        let res: Result<Pin<Box<ZygiskModule>>> = (|| {
            let fd = open_primary()?;
            ZygiskModule::new("LSPosed", fd)
        })();
        match res {
            Ok(module) => {
                self.modules.insert(0, module);
                self.primary_loaded = true;
                trace_api("mod[LSPosed]: dlopen ok (index=0, specialize 阶段按 uid 加载)");
                true
            }
            Err(err) => {
                trace_api(&format!("mod[LSPosed]: dlopen FAILED path={PRIMARY_PAYLOAD} err={err}"));
                false
            }
        }
    }

    /// 按序发现并加载 `modules/` 下**白名单内**的第三方 .so。
    /// 返回 (总数, 失败数)，全程只记日志不 panic。
    fn load_modules(&mut self) -> (usize, usize) {
        let mut paths: Vec<(String, String)> = Vec::new(); // (id, path)

        // 第三方标准 Zygisk 模块：post-fs-data.sh 部署到 modules/<module_id>.so。
        //    仅当 ID 出现在 enabled_modules.list 时才纳入；默认（无文件/空文件）全部跳过。
        let enabled = load_enabled_list();
        let enabled_count = enabled.as_ref().map(|s| s.len()).unwrap_or(0);
        match &enabled {
            None => trace_api("third-party modules: enabled_modules.list 不存在（/dev 与 /debug_ramdisk 均无），跳过全部第三方模块"),
            Some(s) if s.is_empty() =>
                trace_api("third-party modules: 白名单为空，跳过全部第三方模块（纯净单载荷模式）"),
            Some(_) => trace_api(&format!("third-party modules: 白名单 {enabled_count} 项")),
        }

        if enabled_count > 0 {
            if let Ok(rd) = std::fs::read_dir(MODULE_DIR) {
                let allow = enabled.as_ref().unwrap();
                let mut extras: Vec<(String, String)> = rd
                    .filter_map(|e| e.ok())
                    .filter_map(|e| {
                        let p = e.path();
                        if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("so") {
                            return None;
                        }
                        let id = p.file_stem().and_then(|s| s.to_str()).unwrap_or("module").to_string();
                        if !allow.contains(&id) {
                            trace_api(&format!("mod[{id}]: 未在白名单，跳过"));
                            return None;
                        }
                        Some((id, p.to_string_lossy().into_owned()))
                    })
                    .collect();
                extras.sort_by(|a, b| a.0.cmp(&b.0)); // 字典序，保证确定性
                paths.extend(extras);

                // v0.5.2：enabled 里有、本 ABI 目录里没有的模块只记 debug 后安静跳过。
                // 绝不能记为 dlopen FAILED —— 缺 .so 不是模块初始化失败，不能误熔断。
                let present: std::collections::HashSet<&str> =
                    paths.iter().map(|(id, _)| id.as_str()).collect();
                if let Some(enabled_ids) = enabled.as_ref() {
                    for id in enabled_ids.iter() {
                        if !present.contains(id.as_str()) {
                            trace_api(&format!("mod[{id}]: no ABI-compatible .so, skip (debug)"));
                        }
                    }
                }
            }
        }

        let mut ok = 0usize;
        let mut failed = 0usize;
        for (id, path) in paths {
            let res: Result<Pin<Box<ZygiskModule>>> = (|| {
                // v0.2：第三方模块同样走 memfd。标准 Zygisk 模块本来就由
                // zygiskd 用 memfd 投递，从 fd 加载是它们的常规路径，不存在兼容问题。
                let fd = open_payload(&path)?;
                ZygiskModule::new(&id, fd)
            })();
            match res {
                Ok(module) => {
                    trace_api(&format!("mod[{id}]: dlopen ok (index={ok})"));
                    self.modules.push(module);
                    ok += 1;
                }
                Err(err) => {
                    // 主载荷失败是致命的（Vector 不工作），但也不能 panic；只记日志。
                    trace_api(&format!("mod[{id}]: dlopen FAILED path={path} err={err}"));
                    failed += 1;
                }
            }
        }
        (ok, failed)
    }
}


struct ZygiskCompat {
    ctx: Mutex<ZygiskContext>
}

impl ZygiskCompat {
    fn new() -> Self {
        Self { ctx: Mutex::new(ZygiskContext::new()) }
    }
}

/// v0.5.0：after_specialize 所有返回路径统一关闭 companion_fd。
/// 早退（空参数/空模块）与 panic 展开也必须生效，避免历史 FD 泄漏复发。
struct CompanionFdCloseGuard;

impl Drop for CompanionFdCloseGuard {
    fn drop(&mut self) {
        abi::close_companion_fd();
    }
}

impl ApiBridge for ZygiskCompat {
    fn on_dlopen(&self) {
        // v0.1-beta10：将第三方模块加载统一推迟到 on_specialize，
        // 确保 zloader 已将 ZLB_WANT_LSPOSED / ZLB_ENABLED_MODS_BUF / ZLB_COMPANION_FD
        // 全部写入内存后再加载模块，彻底避免 ctor 阶段访问外部清单文件。
        trace_api("on_dlopen: begin (v0.2.0 zero-sepolicy deferred host)");

        // 【v1.3.2 P1 移除】曾在这里 conceal_self() 把自身映射匿名化。
        // conceal.rs 的 anonymize_range() 会在 .text 自身执行期间先以
        // PROT_READ|PROT_WRITE 覆盖代码页再 mprotect 恢复可执行权限，
        // 直接触发 SIGSEGV → system_server 反复重启卡开机。稳定性优先，移除该调用。

        // v0.3.2：原生非 Zygote 进程由 eBPF sched_process_exec 触发 remote_dlopen，
        // ctor 进入这里。zygote/system_server 会在 zn_api 内部直接跳过；只有
        // zn_modules.list 与当前 exe 精确匹配时才 dlopen ZN 模块。
        let _ = zn_api::load_for_current_process();
    }

    fn on_specialize(&self, args: SpecializeArgs) {
        let is_server = args.is_system_server();
        trace_api(&format!("on_specialize: server={is_server}"));
        let env = args.env();

        // v1.0.2：分流判定。uid 取 SpecializeCommon 的入参（内核马上要应用的最终 uid），
        // 不用 getuid()——此刻 setresuid 还没执行，读到的是 zygote 的 uid。
        let target_uid: i32 = if is_server {
            SYSTEM_UID
        } else {
            let raw = if args.uid.is_null() { 0 } else { unsafe { *args.uid } };
            if raw > 0 {
                raw
            } else {
                // 理论上不会走到；真走到说明 args 布局对不上，退回 getuid() 并留痕
                let g = unsafe { libc::getuid() } as i32;
                trace_api(&format!("on_specialize: args.uid={raw} 异常，回退 getuid()={g}"));
                g
            }
        };
        let want = wants_lsposed(target_uid, is_server);

        // 【已移除】曾经在这里对 system_server 安排"延迟重入模块入口"，
        // 目的是让 LSPosed 重新注册 serial 服务。
        // 实测：**会让 system_server 崩溃 → 反复重启**（entry 只能调一次）。
        // 详见工单"事故 3"。不要再加回来。

        let mut lock = self.ctx.lock().unwrap_or_else(|e| e.into_inner());

        // 兼容：on_dlopen 没加载到第三方模块的极端情况补一次。
        if lock.modules.is_empty() && !lock.primary_loaded {
            lock.load_modules();
        }

        if want {
            // 插到 index 0，保证 Vector 第一个拿到 entry
            lock.load_primary();
        } else {
            trace_api(&format!("skip LSPosed (non-scope target, uid={target_uid})"));
        }

        // v1.4.0：按序对每个已加载模块调用 entry + pre 回调。
        // entry 每个模块只调用一次（Zygisk 语义）；主载荷 index 0 保证 Vector 先注册。
        // 单个模块 panic / 失败被 catch_unwind 隔离，不影响其余模块和 target 进程。
        // 注意 entry 需要在持锁期间对每个模块恰好调一次——用一个 entry_done 标记。
        let n = lock.modules.len();
        for i in 0..n {
            // 先取 id 副本，避免与闭包里的可变借用冲突
            let mid = lock.modules[i].id().to_string();
            let entry_started = std::time::Instant::now();
            let entry_res = catch_unwind(AssertUnwindSafe(|| {
                lock.modules[i].entry(env);
            }));
            if entry_res.is_err() {
                trace_api(&format!("mod[{mid}]: entry PANIC (isolated)"));
                continue;
            }
            // v0.5.2：慢回调（>10s）视为初始化超时，交给 ModuleQuarantine 计数并跳过后续 pre。
            // 永久阻塞的硬超时由宿主派发层的 watchdog 兜底，绝不在目标线程里强杀模块。
            if entry_started.elapsed().as_millis() as u64 >= 10_000 {
                trace_api(&format!("mod[{mid}]: entry TIMEOUT (isolated, slow callback)"));
                continue;
            }
            trace_api(&format!("mod[{mid}]: entry ok"));
            let cb_started = std::time::Instant::now();
            let cb_res = catch_unwind(AssertUnwindSafe(|| {
                if args.is_system_server() {
                    match lock.modules[i].args_server(&args) {
                        Some(a) => lock.modules[i].prss(&a),
                        None => false,
                    }
                } else {
                    match lock.modules[i].args_app(&args) {
                        Some(a) => lock.modules[i].pras(&a),
                        None => false,
                    }
                }
            }));
            if cb_started.elapsed().as_millis() as u64 >= 10_000 {
                trace_api(&format!("mod[{mid}]: pre callback TIMEOUT (isolated, slow callback)"));
                continue;
            }
            match cb_res {
                Err(_) => trace_api(&format!("mod[{mid}]: pre callback PANIC (isolated)")),
                Ok(false) => trace_api(&format!("mod[{mid}]: 未 registerModule，跳过回调")),
                Ok(true) if args.is_system_server() => trace_api(&format!("mod[{mid}]: prss ok")),
                Ok(true) => trace_api(&format!("mod[{mid}]: pras ok")),
            }
        }
        trace_api(&format!("on_specialize: dispatched {n} module(s)"));
        lock.args.extend(args.as_slice());
        drop(lock);

        // 【v1.3.2 P1 移除】曾在这里 unlink_solist() 摘 /proc/self/maps 的 so 链接，
        // 同类自重映射操作，同样有让 system_server 崩溃的风险。稳定性优先，移除。
    }

    fn on_zygote(&self, env: jni_sys::JNIEnv) {
        trace_api("on_zygote: begin");
        if env.is_null() {
            trace_api("on_zygote: JNIEnv 为空，放弃（不会调 entry）");
            return;
        }
        let mut lock = self.ctx.lock().unwrap_or_else(|e| e.into_inner());
        if lock.modules.is_empty() {
            lock.load_modules();
        }
        let n = lock.modules.len();
        for i in 0..n {
            let res = catch_unwind(AssertUnwindSafe(|| {
                lock.modules[i].entry(env);
            }));
            match res {
                Ok(()) => trace_api(&format!("on_zygote: module[{i}] entry called")),
                Err(_) => trace_api(&format!("on_zygote: module[{i}] entry PANIC (isolated)")),
            }
        }
    }

    fn after_specialize(&self) -> bool {
        trace_api("after_specialize");
        // v0.2.8 debug/test：注入回调结束后统计 /proc/self/fd 净增；
        // 正常路径必须为 0，任何 non-CLOEXEC 泄漏都会在 trace 中留下证据。
        let _fd_probe = abi::FdLeakProbe::new("after_specialize");
        // v0.5.0：FD 关闭守卫晚于探针声明，Drop 时先关闭 companion_fd，再由探针核验净增。
        let _companion_guard = CompanionFdCloseGuard;
        let mut lock = self.ctx.lock().unwrap_or_else(|e| e.into_inner());

        if lock.args.is_empty() {
            return false;
        }
        let args_ref = SpecializeArgs::from(lock.args.as_ptr() as *mut _);
        if lock.modules.is_empty() {
            let can_unload = !args_ref.is_system_server()
                && !lock.primary_loaded
                && !std::path::Path::new("/dev/zloader-lsposed/no_self_unload.flag").exists();
            // post 回调结束后不再允许 connectCompanion，无论是否卸载都必须关 fd。
            abi::close_companion_fd();
            if can_unload {
                trace_api("after_specialize: no active modules -> request bridge self-unload");
            }
            return can_unload;
        }
        let args = &lock.args;
        let args = SpecializeArgs::from(args.as_ptr() as *mut _);
        let n = lock.modules.len();

        for i in 0..n {
            let res = catch_unwind(AssertUnwindSafe(|| {
                if args.is_system_server() {
                    match lock.modules[i].args_server(&args) {
                        Some(a) => lock.modules[i].poss(&a),
                        None => false,
                    }
                } else {
                    match lock.modules[i].args_app(&args) {
                        Some(a) => lock.modules[i].poas(&a),
                        None => false,
                    }
                }
            }));
            if res.is_err() {
                trace_api(&format!("after_specialize: module[{i}] post callback PANIC (isolated)"));
            }
        }
        trace_api(&format!("after_specialize: dispatched {n} module(s)"));

        // v1.0.4：DLCLOSE_MODULE_LIBRARY —— post 回调全部跑完后，卸载喊过要走的
        // 第三方模块，让它的 .so 从 /proc/self/maps 里消失（对齐 Zygisk Next 语义）。
        // 两条铁律：
        //   ① system_server 内绝不 dlclose：模块可能在系统服务里起过后台线程，
        //      卸载后线程还挂在库的代码段上，一调度就是 UAF → 系统软重启；
        //   ② 主载荷（LSPosed / Vector-ZD）不卸载：那就是我们自己。
        // 顺序要求：必须在下面的 anonymize_third_party() **之前**做，
        // 否则会对已经卸载的映射页做替换。
        if !args.is_system_server() {
            for i in 0..n {
                let mid = lock.modules[i].id().to_string();
                if mid == "LSPosed" || mid == "Vector-ZD" {
                    continue;
                }
                let module = lock.modules[i].as_mut().get_mut();
                if module.dlclose_if_requested() {
                    trace_api(&format!("mod[{mid}]: dlclose ok (DLCLOSE_MODULE_LIBRARY)"));
                }
            }
        }

        // v1.0.2 可选开关：把第三方模块 .so 的路径映射匿名化。
        // 只在 flag 存在、且不是 system_server 时执行；默认关闭，方便真机二分。
        // 放在 post 阶段是因为此时模块 entry 已跑完、钩子已装好，
        // 我们自身不在这些页里执行，替换映射不会踩到正在运行的代码。
        if !args.is_system_server() && anon::enabled() {
            anon::anonymize_third_party();
        }

        // v0.1-beta10：若非 system_server、未加载主载荷，且所有已加载第三方模块均已
        // 响应 DLCLOSE_MODULE_LIBRARY 卸载完毕，则回收桥接库自身（尾调用 dlclose），
        // 彻底消除目标进程中残留的 /memfd: (deleted) r-xp 映射。
        let all_unloaded = lock.modules.iter().all(|m| !m.is_loaded());
        let can_unload = !args.is_system_server()
            && !lock.primary_loaded
            && all_unloaded
            && !std::path::Path::new("/dev/zloader-lsposed/no_self_unload.flag").exists();
        // p10 收口：无论 can_unload 为 true 还是 false，post 阶段结束后一律关闭
        // companion_fd，杜绝 resident 进程永久持有 socketpair 对端。
        abi::close_companion_fd();
        if can_unload {
            trace_api("after_specialize: all modules unloaded -> request bridge self-unload");
        }
        can_unload
    }
}



// 让 bridge crate 里的 ZLB_ZYGOTE_INIT 不被链接器 GC 掉。
//
// release profile 开了 strip + 死代码消除，而 ZLB_ZYGOTE_INIT 在 cdylib 里没人引用，
// 会被整块删掉 —— 实测注入到 zygote 后 find_symbol_addr 找不到它。
// #[used] 把引用钉住，链接器就必须保留符号。
#[used]
static KEEP_ZYGOTE_INIT: extern "C" fn() = bridge::ZLB_ZYGOTE_INIT;

#[no_mangle]
pub fn bridge_main() {
    bridge::register(ZygiskCompat::new());
}

/// v0.2.0（任务 2.1）：`ZLB_BOOT_CFG` 的结构布局与序列化回归。
///
/// 这组测试锁死两件事：
///   1. `#[repr(C)]` 的实际偏移必须与 `bridge::CFG_OFF_*` 一组常量一致——
///      loader 是按这些常量手工拼字节的；
///   2. `to_le_bytes` / `from_le_bytes` 必须无损往返——写入端一次批量写，
///      读端直接按结构解释，任何一端偏移错了都只会在真机表现为"配置全空"。
#[cfg(test)]
mod boot_cfg_tests {

    #[test]
    fn boot_cfg_layout_matches_offsets() {
        use core::mem::{offset_of, size_of};
        assert_eq!(size_of::<bridge::ZlbBootCfg>(), bridge::CFG_SIZE);
        assert_eq!(bridge::CFG_SIZE, 72 + 4096);
        assert_eq!(bridge::CFG_OFF_SELF_BASE, 32);
        assert_eq!(bridge::CFG_OFF_SELF_LEN, 40);
        assert_eq!(bridge::CFG_OFF_MUNMAP_ADDR, 48);
        assert_eq!(offset_of!(bridge::ZlbBootCfg, magic), bridge::CFG_OFF_MAGIC);
        assert_eq!(offset_of!(bridge::ZlbBootCfg, version), bridge::CFG_OFF_VERSION);
        assert_eq!(offset_of!(bridge::ZlbBootCfg, return_addr), bridge::CFG_OFF_RETURN_ADDR);
        assert_eq!(offset_of!(bridge::ZlbBootCfg, self_handle), bridge::CFG_OFF_SELF_HANDLE);
        assert_eq!(offset_of!(bridge::ZlbBootCfg, dlclose_addr), bridge::CFG_OFF_DLCLOSE_ADDR);
        assert_eq!(offset_of!(bridge::ZlbBootCfg, self_base), bridge::CFG_OFF_SELF_BASE);
        assert_eq!(offset_of!(bridge::ZlbBootCfg, self_len), bridge::CFG_OFF_SELF_LEN);
        assert_eq!(offset_of!(bridge::ZlbBootCfg, munmap_addr), bridge::CFG_OFF_MUNMAP_ADDR);
        assert_eq!(offset_of!(bridge::ZlbBootCfg, companion_fd), bridge::CFG_OFF_COMPANION_FD);
        assert_eq!(offset_of!(bridge::ZlbBootCfg, want_lsposed), bridge::CFG_OFF_WANT_LSPOSED);
        assert_eq!(offset_of!(bridge::ZlbBootCfg, enabled_mods_set), bridge::CFG_OFF_MODS_SET);
        assert_eq!(offset_of!(bridge::ZlbBootCfg, enabled_mods_len), bridge::CFG_OFF_MODS_LEN);
        assert_eq!(offset_of!(bridge::ZlbBootCfg, enabled_mods_buf), bridge::CFG_OFF_MODS_BUF);
    }

    #[test]
    fn boot_cfg_roundtrip_is_lossless() {
        let mut cfg = bridge::ZlbBootCfg {
            magic: bridge::ZLB_BOOT_CFG_MAGIC,
            version: bridge::ZLB_BOOT_CFG_VERSION,
            return_addr: 0x0000_7f12_3456_789a,
            self_handle: 0x7f00_0000_1000,
            dlclose_addr: 0x7f00_0000_2000,
            self_base: 0x7f00_1000_0000,
            self_len: 0x0000_0000_000e_a000,
            munmap_addr: 0x7f00_0000_3000,
            companion_fd: std::sync::atomic::AtomicI32::new(42),
            want_lsposed: 1,
            enabled_mods_set: 1,
            enabled_mods_len: 3,
            enabled_mods_buf: [0u8; 4096],
        };
        cfg.enabled_mods_buf[..3].copy_from_slice(b"a\nb");

        let bytes = cfg.to_le_bytes();
        assert_eq!(bytes.len(), bridge::CFG_SIZE);
        assert_eq!(&bytes[0..4], &0x5A4C_4232u32.to_le_bytes());

        let back = bridge::ZlbBootCfg::from_le_bytes(&bytes).expect("roundtrip 必须成功");
        assert_eq!(back.magic, cfg.magic);
        assert_eq!(back.version, cfg.version);
        assert_eq!(back.return_addr, cfg.return_addr);
        assert_eq!(back.self_handle, cfg.self_handle);
        assert_eq!(back.dlclose_addr, cfg.dlclose_addr);
        assert_eq!(back.self_base, cfg.self_base);
        assert_eq!(back.self_len, cfg.self_len);
        assert_eq!(back.munmap_addr, cfg.munmap_addr);
        assert_eq!(
            back.companion_fd.load(std::sync::atomic::Ordering::Relaxed),
            cfg.companion_fd.load(std::sync::atomic::Ordering::Relaxed)
        );
        assert_eq!(back.want_lsposed, cfg.want_lsposed);
        assert_eq!(back.enabled_mods_set, cfg.enabled_mods_set);
        assert_eq!(back.enabled_mods_len, cfg.enabled_mods_len);
        assert_eq!(&back.enabled_mods_buf[..3], b"a\nb");
        assert_eq!(back.enabled_mods_buf[3], 0, "buf 尾部必须保持 NUL");
    }

    #[test]
    fn unload_plan_prefers_dlclose_then_private_munmap_then_resident() {
        let base = bridge::ZlbBootCfg {
            magic: bridge::ZLB_BOOT_CFG_MAGIC,
            version: bridge::ZLB_BOOT_CFG_VERSION,
            return_addr: 0x1000,
            self_handle: 0,
            dlclose_addr: 0,
            self_base: 0,
            self_len: 0,
            munmap_addr: 0,
            companion_fd: std::sync::atomic::AtomicI32::new(-1),
            want_lsposed: 0,
            enabled_mods_set: 0,
            enabled_mods_len: 0,
            enabled_mods_buf: [0u8; 4096],
        };

        // dlopen 模式：handle + dlclose 优先，即使 munmap 字段也有值。
        let mut dlopen = base.clone();
        dlopen.self_handle = 0x7f00_0000_1000;
        dlopen.dlclose_addr = 0x7f00_0000_2000;
        dlopen.self_base = 0x7f00_1000_0000;
        dlopen.self_len = 0x1000;
        dlopen.munmap_addr = 0x7f00_0000_3000;
        assert_eq!(
            bridge::plan_self_unload(&dlopen, true),
            bridge::UnloadPlan { fn_addr: 0x7f00_0000_2000, arg0: 0x7f00_0000_1000, arg1: 0 }
        );

        // elf_loader 模式：self_handle == 0，选 munmap(self_base, self_len)。
        let mut private = base.clone();
        private.self_base = 0x7f00_1000_0000;
        private.self_len = 0x0000_0000_000e_a000;
        private.munmap_addr = 0x7f00_0000_3000;
        assert_eq!(
            bridge::plan_self_unload(&private, true),
            bridge::UnloadPlan {
                fn_addr: 0x7f00_0000_3000,
                arg0: 0x7f00_1000_0000,
                arg1: 0x0000_0000_000e_a000,
            }
        );

        // 任一必要参数为 0 -> 安全常驻。
        let mut missing_len = private.clone();
        missing_len.self_len = 0;
        assert_eq!(bridge::plan_self_unload(&missing_len, true), bridge::UnloadPlan::default());
        let mut missing_munmap = private.clone();
        missing_munmap.munmap_addr = 0;
        assert_eq!(bridge::plan_self_unload(&missing_munmap, true), bridge::UnloadPlan::default());

        // should_unload == false 永远全 0。
        assert_eq!(bridge::plan_self_unload(&private, false), bridge::UnloadPlan::default());
    }

    #[test]
    fn boot_cfg_rejects_unwritten_or_future_layout() {
        let zero = [0u8; bridge::CFG_SIZE];
        assert!(bridge::ZlbBootCfg::from_le_bytes(&zero).is_none(), "全零 = 未写入");

        let mut future = zero;
        future[0..4].copy_from_slice(&bridge::ZLB_BOOT_CFG_MAGIC.to_le_bytes());
        future[4..8].copy_from_slice(&(bridge::ZLB_BOOT_CFG_VERSION + 1).to_le_bytes());
        assert!(bridge::ZlbBootCfg::from_le_bytes(&future).is_none(), "更高版本必须拒绝");
    }

}

#[cfg(test)]
mod fd_leak_tests {
    use super::*;

    static FD_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn install_fd(fd: i32) {
        unsafe {
            bridge::ZLB_BOOT_CFG
                .companion_fd
                .store(fd, std::sync::atomic::Ordering::Release);
        }
    }

    fn close_and_assert_no_leak(before: usize) {
        abi::close_companion_fd();
        assert_eq!(bridge::companion_fd_value(), -1, "companion_fd 必须归零");
        assert_eq!(abi::open_fd_count(), before, "companion_fd 关闭后 fd 净增必须为 0");
    }

    #[test]
    fn after_specialize_empty_args_closes_companion_fd() {
        let _g = FD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let before = abi::open_fd_count();
        let fd = unsafe { libc::dup(0) };
        assert!(fd >= 0, "dup 必须成功");
        install_fd(fd);
        let compat = ZygiskCompat::new();
        assert!(!compat.after_specialize(), "空参数必须早退 false");
        assert_eq!(bridge::companion_fd_value(), -1, "空参数早退也必须关闭 companion_fd");
        assert_eq!(abi::open_fd_count(), before, "空参数路径 fd 净增必须为 0");
    }

    #[test]
    fn after_specialize_empty_modules_closes_companion_fd() {
        let _g = FD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let before = abi::open_fd_count();
        let fd = unsafe { libc::dup(0) };
        assert!(fd >= 0, "dup 必须成功");
        install_fd(fd);
        let compat = ZygiskCompat::new();
        {
            let mut ctx = compat.ctx.lock().unwrap_or_else(|e| e.into_inner());
            // 非空参数 + 空模块：走 after_specialize 的空模块早退分支。
            ctx.args = vec![0u64; 64];
        }
        let _ = compat.after_specialize();
        assert_eq!(bridge::companion_fd_value(), -1, "空模块早退也必须关闭 companion_fd");
        assert_eq!(abi::open_fd_count(), before, "空模块路径 fd 净增必须为 0");
    }

    #[test]
    fn after_specialize_invalid_and_repeated_close_is_idempotent() {
        let _g = FD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let before = abi::open_fd_count();
        install_fd(i32::MAX);
        close_and_assert_no_leak(before);
        // 再次关闭必须安全幂等，且不误关其他 fd。
        close_and_assert_no_leak(before);

        let fd = unsafe { libc::dup(0) };
        assert!(fd >= 0, "dup 必须成功");
        install_fd(fd);
        abi::close_companion_fd();
        abi::close_companion_fd();
        assert_eq!(bridge::companion_fd_value(), -1);
        assert_eq!(abi::open_fd_count(), before, "重复关闭后 fd 净增必须为 0");
    }

    #[test]
    fn after_specialize_leaves_zero_leaked_fds() {
        let _g = FD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let before = abi::open_fd_count();
        {
            let fd = open_payload("/proc/self/exe").expect("open_payload 必须成功");
            let during = abi::open_fd_count();
            assert!(during >= before, "打开载荷期间 fd 数不应减少");
            drop(fd);
        }
        // close_companion_fd 必须幂等；即使 boot cfg 未初始化也不允许留下 fd。
        abi::close_companion_fd();
        abi::close_companion_fd();
        assert_eq!(
            abi::open_fd_count(), before,
            "open_payload / close_companion_fd 结束后 fd 净增必须为 0"
        );
    }
}
