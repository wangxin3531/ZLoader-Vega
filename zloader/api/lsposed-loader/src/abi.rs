use std::marker::PhantomPinned;
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;
use jni_sys::{jboolean, jint, jintArray, jlong, jobjectArray, jstring};
use common::zygote::SpecializeArgs;

#[macro_export]
macro_rules! compat {
    ($sdk_var: expr; $( $min: literal, $idx: literal );*) => {
        { $( if $sdk_var >= $min { $idx } else )* { 0 } }
    };
}

#[repr(C)]
#[derive(Copy, Clone)]
struct AppSpecializeArgsV1 {
    uid: *mut jint,
    gid: *mut jint,
    gids: *mut jintArray,
    runtime_flags: *mut jint,
    mount_external: *mut jint,
    se_info: *mut jstring,
    nice_name: *mut jstring,
    instruction_set: *mut jstring,
    app_data_dir: *mut jstring,
    is_child_zygote: *mut jboolean,
    is_top_app: *mut jboolean,
    pkg_data_info_list: *mut jobjectArray,
    whitelisted_data_info_list: *mut jobjectArray,
    mount_data_dirs: *mut jboolean,
    mount_storage_dirs: *mut jboolean,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct AppSpecializeArgsV3 {
    uid: *mut jint,
    gid: *mut jint,
    gids: *mut jintArray,
    runtime_flags: *mut jint,
    rlimits: *mut jobjectArray,
    mount_external: *mut jint,
    se_info: *mut jstring,
    nice_name: *mut jstring,
    instruction_set: *mut jstring,
    app_data_dir: *mut jstring,
    fds_to_ignore: *mut jintArray,
    is_child_zygote: *mut jboolean,
    is_top_app: *mut jboolean,
    pkg_data_info_list: *mut jobjectArray,
    whitelisted_data_info_list: *mut jobjectArray,
    mount_data_dirs: *mut jboolean,
    mount_storage_dirs: *mut jboolean
}

#[repr(C)]
pub union AppSpecializeArgs {
    v1: AppSpecializeArgsV1,
    v3: AppSpecializeArgsV3,
}

impl AppSpecializeArgs {
    /// v1.4.3：彻底移除 `unreachable!()`。
    ///
    /// 本 crate 用 `panic = "abort"` 编译，任何 panic 都会直接带走目标进程
    /// （system_server 里就是一次软重启）。未知版本号一律按最宽的 v3 布局兜底：
    /// API v4/v5 的 `AppSpecializeArgs` 与 v3 字段完全一致（v4 只改了 Api 函数表），
    /// 给足字段比给错布局安全。
    /// v0.3.5：`empty_fds_to_ignore` 的槽由 `ModuleContext` 每模块独立持有。
    /// 构造前先把槽内容清零，模块读到的始终是“空忽略列表”；槽地址在
    /// `ModuleContext` 的 Box 生命周期内稳定，不会悬垂。
    pub fn new_with_empty_fds_slot(
        args: &SpecializeArgs,
        api: libc::c_long,
        empty_fds_slot: *mut jintArray,
    ) -> Self {
        // v1.0.3：`fds_to_ignore` 不能再给裸 NULL。
        //
        // Zygisk v5 的模块（实测 `fuckgetpriority` / Kill UID Seccomp）会在
        // preAppSpecialize 里直接解引用 `*args->fds_to_ignore` 拿 jintArray 本身。
        // 我们过去填 `ptr::null_mut()`，它读到的是 NULL 指针的"值"没问题，
        // 但一旦它继续往这个 NULL jintArray 上调 GetArrayLength 就是 SIGSEGV ——
        // 表现正是"开模块后目标进程卡启动 / 崩在 native"。
        //
        // 正确做法：给一个**有效地址**，其内容是 NULL，语义等于"忽略列表为空"。
        // v0.3.5 起地址由 ModuleContext 持有，不再用跨模块共享的 static。
        let empty_fds_slot = if empty_fds_slot.is_null() {
            ptr::null_mut()
        } else {
            unsafe { *empty_fds_slot = ptr::null_mut() };
            empty_fds_slot
        };

        if api <= 2 {
            Self {
                v1: AppSpecializeArgsV1 {
                    uid: args.uid,
                    gid: args.gid,
                    gids: args.gids,
                    runtime_flags: args.runtime_flags,
                    mount_external: args.mount_external,
                    se_info: args.managed_se_info,
                    nice_name: args.managed_nice_name,
                    instruction_set: args.managed_instruction_set,
                    app_data_dir: args.managed_app_data_dir,
                    is_child_zygote: args.is_child_zygote,
                    is_top_app: args.is_top_app,
                    pkg_data_info_list: args.pkg_data_info_list,
                    whitelisted_data_info_list: args.allowlisted_data_info_list,
                    mount_data_dirs: args.mount_data_dirs,
                    mount_storage_dirs: args.mount_storage_dirs,
                }
            }
        } else {
            Self {
                v3: AppSpecializeArgsV3 {
                    uid: args.uid,
                    gid: args.gid,
                    gids: args.gids,
                    runtime_flags: args.runtime_flags,
                    rlimits: args.rlimits,
                    mount_external: args.mount_external,
                    se_info: args.managed_se_info,
                    nice_name: args.managed_nice_name,
                    instruction_set: args.managed_instruction_set,
                    app_data_dir: args.managed_app_data_dir,
                    fds_to_ignore: empty_fds_slot,
                    is_child_zygote: args.is_child_zygote,
                    is_top_app: args.is_top_app,
                    pkg_data_info_list: args.pkg_data_info_list,
                    whitelisted_data_info_list: args.allowlisted_data_info_list,
                    mount_data_dirs: args.mount_data_dirs,
                    mount_storage_dirs: args.mount_storage_dirs,
                }
            }
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct ServerSpecializeArgsV1 {
    uid: *mut jint,
    gid: *mut jint,
    gids: *mut jintArray,
    runtime_flags: *mut jint,
    permitted_capabilities: *mut jlong,
    effective_capabilities: *mut jlong,
}

#[repr(C)]
pub union ServerSpecializeArgs {
    v1: ServerSpecializeArgsV1,
}

impl ServerSpecializeArgs {
    /// v1.4.3：同 AppSpecializeArgs，未知版本按 v1 布局兜底，绝不 panic。
    pub fn new(args: &SpecializeArgs, _api: libc::c_long) -> Self {
        Self {
            v1: ServerSpecializeArgsV1 {
                uid: args.uid,
                gid: args.gid,
                gids: args.gids,
                runtime_flags: args.runtime_flags,
                permitted_capabilities: args.permitted_capabilities,
                effective_capabilities: args.effective_capabilities,
            }
        }
    }
}

type ModuleImpl = libc::c_void;

#[repr(C)]
pub struct ModuleAbi {
    pub version: libc::c_long,
    pub imp: *const ModuleImpl,
    pub pras: fn(*const ModuleImpl, *const AppSpecializeArgs),
    pub poas: fn(*const ModuleImpl, *const AppSpecializeArgs),
    pub prss: fn(*const ModuleImpl, *const ServerSpecializeArgs),
    pub poss: fn(*const ModuleImpl, *const ServerSpecializeArgs)
}

// ============================================================================
// v1.4.4：ApiTable.impl（+0x00）必须恒指向"宿主内部的模块上下文"
//
// 官方 zygisk.hpp：
//   struct ApiTable {
//       void *impl;                                      // +0x00
//       bool (*registerModule)(ApiTable *, ModuleAbi *);  // +0x08
//       ...
//   };
// 模块拿到 api 后，调用 api->getModuleDir() / setOption() / connectCompanion()
// 时，C++ 包装层传的是 **tbl->impl**，不是 tbl 本身。
//
// v1.4.3 及更早把 +0x00 直接当 `module_abi` 用，register 时覆盖成 ModuleAbi*。
// 第三方模块把 impl 当上下文回传，我们若按 ModuleAbi 解引用（读 version 字段等），
// 读到的其实是模块自己的 imp 指针 → 解引用非法地址 → system_server SIGSEGV。
//
// 现在 +0x00 恒指向 ModuleContext，register 只改 ctx.module_abi，永不覆写 impl。
// ============================================================================
pub struct ModuleContext {
    pub module_id: String,
    pub module_abi: *const ModuleAbi,
    pub api_version: libc::c_long,
    /// 模块调过 `setOption(DLCLOSE_MODULE_LIBRARY)`。
    /// v1.0.4 起真正生效：post 回调跑完后由 `ZygiskModule::dlclose_if_requested` 卸载。
    pub dlclose_requested: bool,
    /// v0.3.5：每模块独立的 `fds_to_ignore` 空槽，避免跨模块共享 static。
    /// 地址随 ApiAbi 的 Box 稳定；每次构造 AppSpecializeArgs 前清零。
    pub empty_fds_to_ignore: jintArray,
}

impl ModuleContext {
    fn new(module_id: &str) -> Self {
        Self {
            module_id: module_id.to_string(),
            module_abi: ptr::null(),
            api_version: 0,
            dlclose_requested: false,
            empty_fds_to_ignore: ptr::null_mut(),
        }
    }
}

/// 安全取上下文：空指针直接返回 None，绝不解引用。
unsafe fn ctx_of<'a>(ctx: *mut ModuleContext) -> Option<&'a ModuleContext> {
    if ctx.is_null() { None } else { Some(&*ctx) }
}

fn ctx_id(ctx: *mut ModuleContext) -> String {
    unsafe { ctx_of(ctx).map(|c| c.module_id.clone()).unwrap_or_default() }
}

impl ModuleAbi {
    fn is_valid(&self) -> bool {
        // v1.4.3：支持 API v1–v5（v5 的 Api 表与 v4 同布局，仅多了扩展）。
        // 超出范围一律返回 false 拒绝注册 —— 绝不 panic（本 crate 是 panic=abort）。
        if self.version < 1 || self.version > 5 {
            return false
        }

        if self.imp.is_null() {
            return false
        }

        self.pras as usize & self.poas as usize & self.prss as usize & self.poss as usize != 0
    }
}

// ============================================================================
// Zygisk Api 函数表（按官方 API v4 布局，ARM64 每指针 8 字节）
//
//   +0x00 impl
//   +0x08 registerModule
//   +0x10 api[0] hookJniNativeMethods(env, class_name, methods, num)
//   +0x18 api[1] pltHookRegister(dev_t, ino_t, symbol, new_fn, old_fn)   ← v4 整数参数
//   +0x20 api[2] exemptFd(fd) -> bool
//   +0x28 api[3] pltHookCommit() -> bool
//   +0x30 api[4] connectCompanion(api) -> int
//   +0x38 api[5] setOption(api, opt)
//   +0x40 api[6] getModuleDir(api) -> int
//   +0x48 api[7] getFlags(api) -> uint32
//   +0x50.. api[8..15] 各实现私有扩展，统一填非 NULL 安全桩
//
// v1.4.3 修正：v1.4.1 及更早版本把 api[1] 写成 v1–v3 的 (regex, symbol) 签名，
// 并让 api[2] 当 pltHookExclude。现代 v4 模块传进 api[1] 的首参是 dev_t 整数，
// 被当成字符串指针解引用 → system_server SIGSEGV → 反复软重启。
// 现在 api[1]/api[2] 严格按 v4，老模块（version<=3）在 register 时动态换回旧签名。
// ============================================================================


/// 早期 / 高权限上下文里 android_logger 可能初始化失败（system_server 实测一条日志都没有），
/// 所以直接调 liblog 的 __android_log_write —— 不依赖 logger 初始化。
pub(crate) fn trace_api(msg: &str) {
    trace_api_prio(4, msg);
}

/// 高优先级错误日志：`[elf-loader]` 失败必须能在 `logcat *:E` 直接看到。
pub(crate) fn trace_api_err(msg: &str) {
    trace_api_prio(6, msg);
}

fn trace_api_prio(prio: i32, msg: &str) {
    use std::io::Write;
    extern "C" {
        fn __android_log_write(prio: i32, tag: *const std::os::raw::c_char,
                               text: *const std::os::raw::c_char) -> i32;
    }
    bridge::trace_buf(&format!("[{}] {}", std::process::id(), msg));
    // P3-5：`CString::new(msg).unwrap()` 会在 msg 含内部 NUL 时 panic —— 而这段代码跑在
    // **目标进程**里（system_server / 普通 App），一次 panic 就是一次进程死亡。msg 里带
    // NUL 完全可能：模块名、包名、路径都来自外部（C 字符串）。这里把 NUL 转义成可见的
    // `\0` 再转 CString，构造仍失败时退化为空串 —— 日志少一行，好过整个进程挂掉。
    let tag = std::ffi::CString::new("ZLBAPI").unwrap_or_default();
    let text = std::ffi::CString::new(msg.replace('\0', "\\0")).unwrap_or_default();
    unsafe { __android_log_write(prio, tag.as_ptr(), text.as_ptr()); }

    // logcat 在开机早期不可靠（实测整段丢失），所以同时落盘。
    // 注意目标进程的 uid 不同：system_server(1000) 能写 /data/system，
    // 普通 App 谁也写不了这些路径 —— 所以这份文件天然只记录高权限进程。
    for path in ["/data/system/zloader_api.log", "/data/local/tmp/zloader_api.log",
                 "/data/adb/zloader-vector/api.log"] {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "[{}] {}", std::process::id(), msg);
            break;
        }
    }
}

const MAX_JNI_METHODS: usize = 4096;
const MAX_JNI_NAME: usize = 1024;

/// 在目标进程内安全地只读复制一段内存。
///
/// 不使用裸指针解引用：`process_vm_readv(self_pid, ...)` 遇到未映射地址只会
/// 返回 EFAULT，绝不会把 system_server 直接打崩。复制失败即拒绝，不做猜测。
unsafe fn read_self_mem_partial(ptr: usize, buf: &mut [u8]) -> usize {
    if ptr == 0 || buf.is_empty() {
        return 0;
    }
    let local = libc::iovec { iov_base: buf.as_mut_ptr() as *mut _, iov_len: buf.len() };
    let remote = libc::iovec { iov_base: ptr as *mut _, iov_len: buf.len() };
    let n = libc::process_vm_readv(libc::getpid(), &local, 1, &remote, 1, 0);
    if n > 0 {
        return n as usize;
    }

    // 某些宿主/沙箱（包括本轮 CI）没有 process_vm_readv 系统调用，返回 ENOSYS。
    // /proc/self/mem 的 pread 同样不会因坏指针直接 SIGSEGV：内核返回 EIO。
    // 两条路都失败才判定不可读，绝不退化为裸指针解引用。
    use std::os::unix::fs::FileExt;
    std::fs::File::open("/proc/self/mem")
        .ok()
        .and_then(|f| f.read_at(buf, ptr as u64).ok())
        .unwrap_or(0)
}

unsafe fn read_self_mem(ptr: usize, buf: &mut [u8]) -> bool {
    if ptr == 0 || buf.is_empty() {
        return false;
    }
    read_self_mem_partial(ptr, buf) == buf.len()
}

/// 读取带长度上限的 C 字符串；必须在本进程内遇到 NUL 才接受。
unsafe fn read_self_cstr(ptr: *const c_char, max: usize) -> Option<String> {
    if ptr.is_null() || max == 0 {
        return None;
    }
    let mut buf = vec![0u8; max];
    let n = read_self_mem_partial(ptr as usize, &mut buf);
    if n == 0 {
        return None;
    }
    // 允许页尾短读：只要已读到的合法字节里出现 NUL 就接受，不再要求
    // 一次读满 1024 字节。若短读后仍无 NUL，则视为已到可读映射末尾并拒绝。
    let end = buf[..n].iter().position(|b| *b == 0)?;
    if end == 0 {
        return None;
    }
    std::str::from_utf8(&buf[..end]).ok().map(|s| s.to_string())
}

#[repr(C)]
#[derive(Copy, Clone)]
struct RawNativeMethod {
    name: usize,
    signature: usize,
    fn_ptr: usize,
}

const _: () = assert!(std::mem::size_of::<RawNativeMethod>() == 3 * std::mem::size_of::<usize>());

/// 标准 JNI `JNINativeMethod` 的只读校验视图。
///
/// Zygisk 模块传入的是目标进程内的裸数组，`num` 也可能来自模块。这里先按
/// `num` 复制固定 3 指针结构，逐项校验名字/签名/函数指针，全部通过后才调
/// `JNIEnv->RegisterNatives`。任何一项失败都直接返回，原方法表保持不变。
extern "C" fn api_hook_jni(
    env: *mut c_void, class_name: *const c_char, methods: *mut c_void, num: c_int,
) {
    if env.is_null() {
        trace_api("API hookJniNativeMethods: env=null，拒绝");
        return;
    }
    if class_name.is_null() {
        trace_api("API hookJniNativeMethods: class_name=null，拒绝");
        return;
    }
    if methods.is_null() {
        trace_api("API hookJniNativeMethods: methods=null，拒绝");
        return;
    }
    if num <= 0 || num as usize > MAX_JNI_METHODS {
        trace_api(&format!("API hookJniNativeMethods: num={num} 非法，拒绝"));
        return;
    }

    let name = match unsafe { read_self_cstr(class_name, MAX_JNI_NAME) } {
        Some(v) => v,
        None => {
            trace_api("API hookJniNativeMethods: class_name 不可读/无 NUL/非 UTF-8，拒绝");
            return;
        }
    };
    if name.is_empty() || !name.contains('/') {
        trace_api(&format!("API hookJniNativeMethods: class_name={name:?} 非合法 JNI 类名，拒绝"));
        return;
    }

    let env_ptr = env as *mut jni_sys::JNIEnv;
    let table = unsafe { &**(env_ptr as *const *const jni_sys::JNINativeInterface__1_6) };
    if (table.FindClass as usize) == 0 || (table.RegisterNatives as usize) == 0 {
        trace_api("API hookJniNativeMethods: JNI 函数表 FindClass/RegisterNatives 为空，拒绝");
        return;
    }

    let bytes = match (num as usize).checked_mul(std::mem::size_of::<RawNativeMethod>()) {
        Some(n) => n,
        None => {
            trace_api("API hookJniNativeMethods: num 乘法溢出，拒绝");
            return;
        }
    };
    let mut raw = vec![0u8; bytes];
    if !unsafe { read_self_mem(methods as usize, &mut raw) } {
        trace_api(&format!("API hookJniNativeMethods: methods 数组不可读（{bytes} B），拒绝"));
        return;
    }
    for i in 0..num as usize {
        let off = i * std::mem::size_of::<RawNativeMethod>();
        let item = unsafe { &*(raw.as_ptr().add(off) as *const RawNativeMethod) };
        if item.fn_ptr == 0 {
            trace_api(&format!("API hookJniNativeMethods: methods[{i}].fnPtr=null，拒绝"));
            return;
        }
        if unsafe { read_self_cstr(item.name as *const c_char, MAX_JNI_NAME) }.is_none() {
            trace_api(&format!("API hookJniNativeMethods: methods[{i}].name 不可读/非法，拒绝"));
            return;
        }
        if unsafe { read_self_cstr(item.signature as *const c_char, MAX_JNI_NAME) }.is_none() {
            trace_api(&format!("API hookJniNativeMethods: methods[{i}].signature 不可读/非法，拒绝"));
            return;
        }
    }

    let class = unsafe { (table.FindClass)(env_ptr, class_name) };
    if class.is_null() {
        trace_api(&format!("API hookJniNativeMethods: FindClass({name}) 返回 null，拒绝"));
        if (table.ExceptionClear as usize) != 0 {
            unsafe { (table.ExceptionClear)(env_ptr); }
        }
        return;
    }
    let rc = unsafe {
        (table.RegisterNatives)(env_ptr, class, methods as *const jni_sys::JNINativeMethod, num)
    };
    if rc == 0 {
        trace_api(&format!("API hookJniNativeMethods: {name} 注册 {num} 个 native 方法成功"));
    } else {
        trace_api(&format!("API hookJniNativeMethods: {name} RegisterNatives 返回 {rc}，原表未改"));
        if (table.ExceptionClear as usize) != 0 {
            unsafe { (table.ExceptionClear)(env_ptr); }
        }
    }
    if (table.DeleteLocalRef as usize) != 0 {
        unsafe { (table.DeleteLocalRef)(env_ptr, class); }
    }
}

/// Zygisk API v4 标准签名：
/// `pltHookRegister(dev_t dev, ino_t inode, const char *symbol, void *new_fn, void **old_fn)`
///
/// ⚠ 关键：`dev` / `inode` 是**整数**，不是字符串指针。
/// v1–v3 的签名是 `(const char *regex, const char *symbol, ...)`，现代 v4 模块
/// 传进来的第一个参数是 `dev_t`（例如 `0xfe00`），按指针用 `CStr::from_ptr` 解引用
/// 会在 system_server 里瞬间 SIGSEGV，表现为反复软重启。
/// 本实现只把 `dev`/`inode` 当数值用于匹配 `/proc/self/maps`，永不作为指针解引用。
extern "C" fn api_plt_register(
    dev: libc::dev_t, inode: libc::ino_t, symbol: *const c_char,
    new_fn: *mut c_void, old: *mut *mut c_void,
) {
    let sym = unsafe { cstr(symbol) };
    let d = dev as u64;
    let i = inode as u64;
    let hit = crate::plthook::register_by_dev_ino(d, i, &sym, new_fn as usize, old as usize);
    trace_api(&format!(
        "API pltHookRegister[v4] dev={d:#x} ino={i} sym={sym:?} -> {}",
        if hit { "已登记" } else { "未匹配到库（不崩，仅跳过）" }
    ));
}

/// Zygisk API v1–v3 老签名：`pltHookRegister(const char *regex, const char *symbol, ...)`。
/// 仅在 `register_module` 收到 `module.version <= 3` 时挂到 `api[1]`。
extern "C" fn api_plt_register_legacy(
    regex: *const c_char, symbol: *const c_char, new_fn: *mut c_void, old: *mut *mut c_void,
) {
    let re = unsafe { cstr(regex) };
    let sym = unsafe { cstr(symbol) };
    trace_api(&format!("API pltHookRegister[v1-v3] regex={re:?} sym={sym:?}"));
    crate::plthook::register(&re, &sym, new_fn as usize, old as usize);
}

unsafe fn cstr(p: *const c_char) -> String {
    if p.is_null() { return String::new() }
    std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
}

/// Zygisk API v4 的 `api[2]`：`exemptFd(int fd) -> bool`。
/// 官方语义是"让某个 fd 免于被 zygote 关闭/重定向"，返回 true 表示放行。
/// 我们不干预 fd 表，直接返回 true（安全放行），并打一条 trace 便于排查。
extern "C" fn api_exempt_fd(fd: c_int) -> bool {
    trace_api(&format!("API exemptFd[v4] fd={fd} -> true（安全放行）"));
    true
}

/// Zygisk API v1–v3 的 `api[2]`：`pltHookExclude(const char *regex, const char *symbol)`。
/// 仅在老版本模块注册时挂载。
extern "C" fn api_plt_exclude_legacy(regex: *const c_char, symbol: *const c_char) {
    let re = unsafe { cstr(regex) };
    let sym = unsafe { cstr(symbol) };
    trace_api(&format!("API pltHookExclude[v1-v3] regex={re:?} sym={sym:?}"));
}

extern "C" fn api_plt_commit() -> bool {
    let ok = crate::plthook::commit();
    trace_api(&format!("API pltHookCommit -> {ok}"));
    ok
}

/// companion 守护（`bin/zl_companion`）监听的 unix socket。
/// 由 `post-fs-data.sh` 在我们自己的 tmpfs 目录里创建，权限 0666。
const COMPANION_SOCKET: &str = "/dev/zloader-lsposed/companion.sock";

/// v0.2.0：控制通道 fd 收进 `bridge::ZLB_BOOT_CFG.companion_fd`，与其余 boot 配置
/// 同一次批量写入。>= 0 走匿名多路复用通道，-1 回退旧具名路径（legacy_sock.flag）。
#[inline]
fn companion_fd() -> c_int {
    bridge::companion_fd_value()
}

#[inline]
fn take_companion_fd() -> c_int {
    bridge::take_companion_fd()
}

/// 统计当前进程打开的 fd 数（含 readdir 自身的目录 fd，前后统计口径一致）。
/// 只在 debug_assertions / 单测中使用，release 不产生 I/O。
pub fn open_fd_count() -> usize {
    #[cfg(debug_assertions)]
    {
        match std::fs::read_dir("/proc/self/fd") {
            Ok(rd) => rd.filter_map(|e| e.ok()).count(),
            Err(_) => 0,
        }
    }
    #[cfg(not(debug_assertions))]
    {
        0
    }
}

/// after_specialize 的 FD 净增探针：Drop 时比较 before/after。
/// 只诊断、不关任何 fd，避免误关目标进程自己的 fd 造成功能故障。
pub struct FdLeakProbe {
    before: usize,
    label: &'static str,
}

impl FdLeakProbe {
    pub fn new(label: &'static str) -> Self {
        Self { before: open_fd_count(), label }
    }
}

impl Drop for FdLeakProbe {
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        {
            let after = open_fd_count();
            if after > self.before {
                trace_api(&format!(
                    "fd-leak: {} net +{} (before={} after={})",
                    self.label, after - self.before, self.before, after
                ));
            }
        }
        #[cfg(not(debug_assertions))]
        let _ = (self.before, self.label);
    }
}

static COMPANION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 自卸载前主动关闭匿名控制通道，避免目标进程残留多余 fd。
pub fn close_companion_fd() {
    let _g = COMPANION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fd = take_companion_fd();
    if fd >= 0 {
        unsafe { libc::close(fd) };
    }
}

/// companion 命令协议（首字节区分）：
///   0x01 = 要一个模块目录 fd（SCM_RIGHTS 回传）
///   0x02 = 要一个第三方模块的 companion 连接（匿名通道附带 SCM_RIGHTS(pair_fd)）
///   0x03 = 要一个主载荷（LSPosed / Vector-ZD）的 companion 连接（匿名通道附带 SCM_RIGHTS(pair_fd)）
const REQ_MODULE_DIR: u8 = 0x01;
const REQ_COMPANION: u8 = 0x02;
const REQ_PRIMARY_COMPANION: u8 = 0x03;
/// 服务端回传目录 fd / 确认伴随连接时的成功标记字节。
const REPL_OK: u8 = b'K';

/// 模块 ID 白名单字符集：只允许 `[A-Za-z0-9_-]`，长度 1..=63。
/// 服务端会用它拼 `/data/adb/modules/<id>`，必须挡住 `/`、`.`、NUL 等路径穿越字符。
fn is_valid_module_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 63
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// 当前激活的主框架模块目录名。
///
/// `post-fs-data.sh` / `reload_zloader.sh` 会把实际命中的框架模块名写进
/// tmpfs 的 `primary_framework.id`。这里只接受语法合法的模块名，避免把
/// `.`、`/` 等路径穿越字符带进 `/data/adb/modules/<id>` 的拼装。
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

/// 是否走 companion 的主框架通道。
///
/// 空 ID 与旧版框架名始终视为 primary；五个受支持的框架目录名也直接视为
/// primary，避免 `primary_framework.id` 未落盘时误走 REQ_COMPANION；其余
/// 情况以当前激活的 `primary_framework.id` 为准。
fn is_primary_framework_id(id: &str, active_primary: Option<&str>) -> bool {
    id.is_empty()
        || matches!(
            id,
            "LSPosed"
                | "Vector-ZD"
                | "vector_zd"
                | "zygisk_vector"
                | "zygisk_lsposed"
                | "lsposed"
                | "jingmatrix_lsposed"
        )
        || active_primary == Some(id)
}

/// 连一个 AF_UNIX 流式 socket；失败返回 None（不 panic、不泄漏 fd）。
fn connect_unix(path: &str) -> Option<c_int> {
    let c_path = std::ffi::CString::new(path).ok()?;
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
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
        addr.sun_path[i] = *b as c_char;
    }
    let len = (std::mem::size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
    let rc = unsafe { libc::connect(fd, &addr as *const _ as *const libc::sockaddr, len) };
    if rc != 0 {
        unsafe { libc::close(fd) };
        return None;
    }
    Some(fd)
}

fn write_all(fd: c_int, mut buf: &[u8]) -> bool {
    while !buf.is_empty() {
        let n = unsafe { libc::write(fd, buf.as_ptr() as *const c_void, buf.len()) };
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


/// 拼装 `[cmd][u16 len][module_id]` 请求头。
fn build_request(cmd: u8, id: &str) -> Vec<u8> {
    let bytes = id.as_bytes();
    let mut req = Vec::with_capacity(3 + bytes.len());
    req.push(cmd);
    req.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    req.extend_from_slice(bytes);
    req
}

/// 发 `[cmd][u16 len][module_id]` 请求头。
fn send_request(fd: c_int, cmd: u8, id: &str) -> bool {
    let req = build_request(cmd, id);
    write_all(fd, &req)
}

/// 单次 sendmsg 同时发送请求头与一个 SCM_RIGHTS fd（匿名多路复用通道用）。
fn send_request_with_fd(ctrl_fd: c_int, cmd: u8, id: &str, pass_fd: c_int) -> bool {
    let mut req = build_request(cmd, id);
    let mut iov = libc::iovec {
        iov_base: req.as_mut_ptr() as *mut c_void,
        iov_len: req.len(),
    };
    let mut cmsg_buf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return false;
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<c_int>() as u32) as _;
        *(libc::CMSG_DATA(cmsg) as *mut c_int) = pass_fd;
        msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<c_int>() as u32) as _;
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

fn read_ack_byte(fd: c_int) -> Option<u8> {
    let mut b = [0u8; 1];
    loop {
        let n = unsafe { libc::read(fd, b.as_mut_ptr() as *mut c_void, 1) };
        if n == 1 {
            return Some(b[0]);
        }
        if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return None;
    }
}

/// 用 `recvmsg` 收一次带 SCM_RIGHTS 的回复。
/// 返回 (状态字节, 伴随 fd)。没有伴随 fd 时第二项为 None。
fn recv_with_fd(fd: c_int) -> (Option<u8>, Option<c_int>) {
    let mut data = [0u8; 8];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut c_void,
        iov_len: data.len(),
    };
    // CMSG_SPACE(sizeof(int)) 在 64 位下 24 字节，给 64 字节足够冗余
    let mut cmsg_buf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n <= 0 {
        return (None, None);
    }
    let status = Some(data[0]);

    let mut got: Option<c_int> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let p = libc::CMSG_DATA(cmsg) as *const c_int;
                let v = *p;
                if v >= 0 {
                    got = Some(v);
                }
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    (status, got)
}

/// v1.4.4：`getModuleDir` 的 root 代理。
///
/// 为什么必须代理：system_server（uid 1000）与 untrusted_app 都打不开
/// `/data/adb/modules/<id>`（DAC 0700 root + SELinux 隔离）。`zl_companion`
/// 以 root 打开目录后，把 dirfd 经 SCM_RIGHTS 传过来 —— fd 一旦落到目标进程，
/// 后续 `openat`/`fdopendir` 走的是 fd 而非路径，DAC 路径检查被绕过。
fn request_dir_via_companion(id: &str) -> Option<c_int> {
    // v0.1-beta10 优先走预建匿名 socketpair 控制通道（零 SELinux 策略）
    {
        let _g = COMPANION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ctrl = companion_fd();
        if ctrl >= 0 {
            if send_request(ctrl, REQ_MODULE_DIR, id) {
                let (status, dirfd) = recv_with_fd(ctrl);
                if let (Some(REPL_OK), Some(dfd)) = (status, dirfd) {
                    return Some(dfd);
                }
                if status.is_none() {
                    // 对端已断，原子接管后关闭，避免与其他线程重复 close
                    let owned = take_companion_fd();
                    if owned >= 0 {
                        unsafe { libc::close(owned) };
                    }
                } else {
                    return None;
                }
            } else {
                let owned = take_companion_fd();
                if owned >= 0 {
                    unsafe { libc::close(owned) };
                }
            }
        }
    }

    // 回退路径（仅当 legacy_sock.flag 启用时存在）
    let fd = connect_unix(COMPANION_SOCKET)?;
    if !send_request(fd, REQ_MODULE_DIR, id) {
        unsafe { libc::close(fd) };
        return None;
    }
    let (status, dirfd) = recv_with_fd(fd);
    unsafe { libc::close(fd) };

    match (status, dirfd) {
        (Some(REPL_OK), Some(dfd)) => Some(dfd),
        _ => None,
    }
}

/// `connectCompanion`：连上 companion 守护，把 fd 交回模块。
///
/// v0.1-beta10：当 `ZLB_BOOT_CFG.companion_fd >= 0` 时，在本地建一对匿名 socketpair，
/// 把对端经由控制通道以 SCM_RIGHTS 交给 `zl_companion`，全程不触碰具名路径；
/// 仅当控制通道未配置时回退旧版具名 socket（legacy_sock.flag）。
extern "C" fn api_connect_companion(ctx: *mut ModuleContext) -> c_int {
    connect_companion_impl(&ctx_id(ctx))
}

/// v0.3.2：Zygisk Next `connectCompanion(self_handle)` 的公共入口。
/// ZN 模块不持有 `ModuleContext`，但它的 `self_handle` 里有 module_id；
/// 连接语义与 Zygisk 完全相同，统一到这里，避免两套握手实现漂移。
pub fn connect_companion_for_id(id: &str) -> c_int {
    connect_companion_impl(id)
}

fn connect_companion_impl(id: &str) -> c_int {
    let active_primary = active_primary_module_id();
    let primary = is_primary_framework_id(id, active_primary.as_deref());

    if !primary && !is_valid_module_id(id) {
        trace_api(&format!("API connectCompanion: 模块 ID 非法 {id:?}，拒绝"));
        return -1;
    }

    // 优先走匿名控制通道：本地建 socketpair，把 pair[1] 经 SCM_RIGHTS 交由 zl_companion 接管
    {
        let _g = COMPANION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ctrl = companion_fd();
        if ctrl >= 0 {
            let mut pair = [-1 as c_int; 2];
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
                if sent {
                    match read_ack_byte(ctrl) {
                        Some(REPL_OK) => {
                            trace_api(&format!(
                                "API connectCompanion({}) -> fd={} (匿名 socketpair)",
                                if id.is_empty() { "?" } else { &id },
                                pair[0]
                            ));
                            return pair[0];
                        }
                        Some(_) => {
                            unsafe { libc::close(pair[0]) };
                            trace_api(&format!("API connectCompanion({id}): 服务端拒绝"));
                            return -1;
                        }
                        None => {
                            unsafe {
                                libc::close(pair[0]);
                            }
                            let owned = take_companion_fd();
                            if owned >= 0 {
                                unsafe { libc::close(owned) };
                            }
                        }
                    }
                } else {
                    unsafe {
                        libc::close(pair[0]);
                    }
                    let owned = take_companion_fd();
                    if owned >= 0 {
                        unsafe { libc::close(owned) };
                    }
                }
            }
        }
    }

    let fd = match connect_unix(COMPANION_SOCKET) {
        Some(fd) => fd,
        None => {
            trace_api(&format!(
                "API connectCompanion({id}): connect {COMPANION_SOCKET} 失败: {}",
                std::io::Error::last_os_error()
            ));
            return -1;
        }
    };

    if !primary {
        if !send_request(fd, REQ_COMPANION, id) {
            trace_api(&format!("API connectCompanion({id}): 发送握手失败"));
            unsafe { libc::close(fd) };
            return -1;
        }
    }

    trace_api(&format!(
        "API connectCompanion({}) -> fd={fd}{}",
        if id.is_empty() { "?" } else { &id },
        if primary { "（主载荷，legacy 裸连接）" } else { "（第三方 legacy 0x02 握手）" }
    ));
    fd
}

extern "C" fn api_set_option(ctx: *mut ModuleContext, opt: c_int) {
    let id = ctx_id(ctx);

    // Zygisk API v4：`enum Option { DLCLOSE_MODULE_LIBRARY = 1 }`。
    // v1.0.4 起真正落库：只记标志，真正 dlclose 放到 after_specialize 里做 ——
    // 模块是在自己的 postAppSpecialize 回调里喊这句话的，此刻它的栈还在库的代码上，
    // 立刻 dlclose 等于把自己脚下的地板拆了。
    if opt == 1 && !ctx.is_null() {
        unsafe {
            (*ctx).dlclose_requested = true;
        }
        trace_api(&format!("API setOption({id}) 1 = DLCLOSE_MODULE_LIBRARY (已登记)"));
        return;
    }

    trace_api(&format!("API setOption({id}) {opt}"));
}

/// api[8..16] 的通用兜底：无参无返回。
/// 按 Zygisk API v4 官方布局，exemptFd 是 `api[2]`，`api[8..]` 属于各实现的
/// 私有扩展，语义不统一，但我们**必须给非 NULL 桩**：模块误调用时只拿到无意义
/// 返回值，绝不跳到 0 地址。
extern "C" fn api_noop() {}

/// 模块 ID → `/data/adb/modules/<dir>` 里的目录名。
/// 主载荷的 API 名称仍是 `LSPosed` / `Vector-ZD`，目录名跟随当前激活框架。
fn module_dir_name(id: &str) -> String {
    if id.is_empty() || id == "LSPosed" || id == "Vector-ZD" {
        active_primary_module_id().unwrap_or_else(|| "vector_zd".to_string())
    } else {
        id.to_string()
    }
}

/// 打卡目录 fd：只读目录，失败返回 -1。
fn open_dir(path: &str) -> c_int {
    let Ok(c) = std::ffi::CString::new(path) else { return -1 };
    unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    }
}

/// `getModuleDir`：三条路，v0.1-beta7 热修按 companion → tmpfs 镜像 → 本地 open 排序。
///
/// beta6 在 post-fs-data.sh 5.7 节把 *.json / *.conf / *.toml / *.txt / *.db
/// 从 tmpfs 镜像排除后，镜像目录是残缺的 —— 若仍优先返回它的 fd，第三方模块
/// （HMA-OSS / FuseHide 等）读自身配置时永远拿不到文件。故改为：
///
/// 1. **companion 的 root 代理**（优先）：拿到的是 /data/adb/modules/<id> 真身目录的
///    dirfd，配置随目录一并可读。安全边界如实记录（不扩大表述）：闸门 1 放行
///    root / system_server / allow.list 命中的 uid；闸门 2 对 vector_zd 绑定
///    lsposed_uids.list，对第三方模块**只验 enabled_modules.list**。因此 companion-first
///    后第三方模块 *.json/*.conf/*.db 的可读面 = **所有作用域内 App**（比 beta5 的
///    "全机可读"窄、比 beta6 的"仅 root"宽）；按模块作用域绑定需另约定"模块→目标 uid"
///    来源，本次不做；
/// 2. **tmpfs 镜像**（`/dev/zloader-lsposed/modules/<id>/`，`system_file` 标签）：
///    仅当 companion 不可用或被拒绝时兜底，保留 beta6 排除敏感配置的安全镜像特性；
/// 3. **本地 open**：仅对同域进程（如 root 起的进程）有效，最终兜底。
///
/// 可观测性：三条路径的 trace_api 分别以 `via companion` / `via mirror(残缺)` /
/// `local open` 标注，真机据此确认回退是否发生。已知回退场景：sepolicy 未放行
/// companion.sock 的域（radio 1001 / shell）仍只能拿残缺镜像；companion 被 supervisor
/// 重启的窗口内可能瞬时回退，本报告如实记录（不在 API 层加固定 sleep，避免给
/// 长期无权限的域引入每次调用延迟）。
extern "C" fn api_get_module_dir(ctx: *mut ModuleContext) -> c_int {
    let id = ctx_id(ctx);
    let dir_name = module_dir_name(&id);

    // beta7: companion 优先 —— 只有它返回的 fd 指向完整真身目录，能读到配置。
    if is_valid_module_id(&dir_name) {
        if let Some(fd) = request_dir_via_companion(&dir_name) {
            trace_api(&format!("API getModuleDir({id}) via companion -> fd={fd}"));
            return fd;
        }
        trace_api(&format!(
            "API getModuleDir({id}): companion 不可用/被拒，回退 tmpfs 镜像"
        ));
    }

    // beta7: tmpfs 镜像降为第二顺位（beta6 起已排除敏感配置，仅作兜底）。
    let mirror = format!("/dev/zloader-lsposed/modules/{dir_name}");
    let fd = open_dir(&mirror);
    if fd >= 0 {
        trace_api(&format!("API getModuleDir({id}) via mirror(残缺) {mirror} -> fd={fd}"));
        return fd;
    }

    let mut candidates: Vec<String> = vec![format!("/data/adb/modules/{dir_name}")];
    // 兜底：模块目录名与 ID 不一致的老模块。
    candidates.push("/data/adb/modules/vector_zd".to_string());
    candidates.push("/data/adb/modules/zygisk_vector".to_string());
    candidates.push("/data/adb/modules/zygisk_lsposed".to_string());
    candidates.push("/data/adb/modules/lsposed".to_string());
    candidates.push("/data/adb/modules/jingmatrix_lsposed".to_string());

    for dir in candidates {
        let fd = open_dir(&dir);
        if fd >= 0 {
            trace_api(&format!("API getModuleDir({id}) local open {dir} -> fd={fd}"));
            return fd;
        }
    }
    trace_api(&format!("API getModuleDir({id}): 所有候选目录都打不开 -> -1"));
    -1
}

#[allow(dead_code)] // 保留官方 ABI 位定义，等待真实 Root/DenyList 状态源接入
const PROCESS_GRANTED_ROOT: u32 = 1 << 0;
#[allow(dead_code)]
const PROCESS_ON_DENYLIST: u32 = 1 << 1;

/// v0.3.9：恢复 Zygisk 官方 process flags 语义。
///
/// 官方 ABI 中 `getFlags` 只反映真实的 root 授权 / DenyList 状态；普通 App
/// 未接入这两个状态源时必须返回 0。`want_lsposed` 只是 LSPosed 作用域标志，
/// 不能冒充 PROCESS_GRANTED_ROOT 或 PROCESS_ON_DENYLIST，否则会让第三方
/// Zygisk 模块误判并主动退出。
///
/// 保留两个常量用于未来接入真实状态源；当前一律返回 0，且不新增 boot cfg 字段。
fn process_flags_from_boot_cfg(_want_lsposed: bool) -> u32 {
    0
}

extern "C" fn api_get_flags(ctx: *mut ModuleContext) -> u32 {
    let id = ctx_id(ctx);
    let cfg = unsafe { &*core::ptr::addr_of!(bridge::ZLB_BOOT_CFG) };
    let flags = if cfg.magic == bridge::ZLB_BOOT_CFG_MAGIC {
        process_flags_from_boot_cfg(cfg.want_lsposed != 0)
    } else {
        0
    };
    trace_api(&format!("API getFlags({id}) -> {flags:#x}"));
    flags
}

// ============================================================================
// ApiTable（严格对应官方 zygisk.hpp，ARM64）
//
//   +0x00 impl                     ← *mut ModuleContext，恒不为 NULL，永不覆写
//   +0x08 registerModule
//   +0x10 api[0] hookJniNativeMethods(env, class_name, methods, num)
//   +0x18 api[1] pltHookRegister(dev_t, ino_t, symbol, new_fn, old_fn)
//   +0x20 api[2] exemptFd(fd) -> bool
//   +0x28 api[3] pltHookCommit() -> bool
//   +0x30 api[4] connectCompanion(impl) -> int
//   +0x38 api[5] setOption(impl, opt)
//   +0x40 api[6] getModuleDir(impl) -> int
//   +0x48 api[7] getFlags(impl) -> uint32
//   +0x50.. api[8..15] 私有扩展，填非 NULL 桩
// ============================================================================

#[repr(C)]
pub struct ApiAbi {
    /// +0x00：模块上下文。register 只写 ctx.module_abi，绝不替换这个指针本身。
    pub impl_ptr: *mut ModuleContext,
    register_module: fn(*mut ApiAbi, *const ModuleAbi) -> bool,
    api: [usize; 16],
    _pin: PhantomPinned,
}

impl ApiAbi {
    pub fn new(module_id: &str) -> Self {
        let mut api = [0usize; 16];
        // 默认按 Zygisk API v4 官方布局填满 0..8，老模块在 register 时替换 api[1]/api[2]。
        api[0] = api_hook_jni as usize;
        api[1] = api_plt_register as usize;
        api[2] = api_exempt_fd as usize;
        api[3] = api_plt_commit as usize;
        api[4] = api_connect_companion as usize;
        api[5] = api_set_option as usize;
        api[6] = api_get_module_dir as usize;
        api[7] = api_get_flags as usize;
        // api[8..16]：私有扩展区，一律非 NULL 安全桩（零 NULL 是硬要求）。
        let noop = api_noop as usize;
        for slot in api.iter_mut().skip(8) {
            *slot = noop;
        }

        // 上下文按模块独立分配，生命周期覆盖整个进程（不做释放）。
        // 用 into_raw 泄漏是有意的：模块可能在自己的线程里长期持有
        // 这个指针来调 getModuleDir / connectCompanion，释放即 use-after-free。
        let ctx = Box::into_raw(Box::new(ModuleContext::new(module_id)));

        Self {
            impl_ptr: ctx,
            register_module: ApiAbi::register,
            api,
            _pin: PhantomPinned
        }
    }

    fn register(api_abi: *mut ApiAbi, module_abi: *const ModuleAbi) -> bool {
        let api = match unsafe { api_abi.as_mut() } {
            Some(abi) => abi,
            None => return false,
        };

        let module = match unsafe { module_abi.as_ref() } {
            Some(abi) => abi,
            None => return false,
        };

        if !module.is_valid() {
            trace_api(&format!(
                "register: 拒绝注册，version={} 不在支持范围（1..=5）",
                module.version
            ));
            return false
        }

        // 关键：只写上下文里的 module_abi，**绝不覆盖 +0x00 的 impl 指针**。
        let ctx = match unsafe { api.impl_ptr.as_mut() } {
            Some(ctx) => ctx,
            None => {
                trace_api("register: impl 为空（内部错误），拒绝注册");
                return false;
            }
        };
        ctx.module_abi = module;
        ctx.api_version = module.version;

        // 按模块申报的 API 版本选择函数签名。
        //   v1–v3：pltHookRegister(regex, symbol)，api[2] 是 pltHookExclude(regex, symbol)
        //   v4–v5：pltHookRegister(dev_t, ino_t, symbol, new, old)，api[2] 是 exemptFd(fd)->bool
        // 切换发生在 register 之前，模块此后才会拿到 api 指针，因此不存在竞态。
        if module.version <= 3 {
            api.api[1] = api_plt_register_legacy as usize;
            api.api[2] = api_plt_exclude_legacy as usize;
            trace_api(&format!("register: API v{} 老签名（regex/symbol）", module.version));
        } else {
            api.api[1] = api_plt_register as usize;
            api.api[2] = api_exempt_fd as usize;
            trace_api(&format!("register: API v{} 标准签名（dev/inode）", module.version));
        }

        trace_api(&format!(
            "register module[{}] version={} OK",
            ctx.module_id, module.version
        ));

        true
    }
}

// ============================================================================
// 编译期布局断言（改坏了直接编不过，而不是等到设备上 SIGSEGV）
//   +0x00 impl            +0x08 registerModule
//   +0x10 api[0] …        +0x88 api[15]
// ============================================================================
// v1.0.3：按目标位宽自适应。
// AArch64 下 `libc::c_long` / 指针都是 8 字节 → impl_ptr@0x00、api@0x10、共 144 字节；
// AArch32 下都是 4 字节 → impl_ptr@0x00、api@0x08、共 72 字节。布局规则完全一致，
// 只是槽宽变了，所以断言统一写成 `n * size_of::<usize>()`。
const _: () = assert!(std::mem::offset_of!(ApiAbi, impl_ptr) == 0x00);
const _: () = assert!(std::mem::offset_of!(ApiAbi, api) == 2 * std::mem::size_of::<usize>());
const _: () = assert!(std::mem::size_of::<ApiAbi>() == 18 * std::mem::size_of::<usize>());

#[cfg(test)]
mod hook_jni_tests {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::mem::MaybeUninit;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static FIND_CALLS: AtomicUsize = AtomicUsize::new(0);
    static REGISTER_CALLS: AtomicUsize = AtomicUsize::new(0);
    static CLEAR_CALLS: AtomicUsize = AtomicUsize::new(0);
    static DELETE_CALLS: AtomicUsize = AtomicUsize::new(0);
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    unsafe extern "system" fn fake_find(
        _env: *mut jni_sys::JNIEnv, name: *const c_char,
    ) -> jni_sys::jclass {
        assert!(!name.is_null());
        let s = CStr::from_ptr(name).to_string_lossy();
        assert_eq!(s, "java/lang/String");
        FIND_CALLS.fetch_add(1, Ordering::SeqCst);
        1 as jni_sys::jclass
    }

    unsafe extern "system" fn fake_find_null(
        _env: *mut jni_sys::JNIEnv, _name: *const c_char,
    ) -> jni_sys::jclass {
        FIND_CALLS.fetch_add(1, Ordering::SeqCst);
        std::ptr::null_mut()
    }

    unsafe extern "system" fn fake_clear(_env: *mut jni_sys::JNIEnv) {
        CLEAR_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "system" fn fake_delete(_env: *mut jni_sys::JNIEnv, _obj: jni_sys::jobject) {
        DELETE_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "system" fn fake_register(
        _env: *mut jni_sys::JNIEnv, _clazz: jni_sys::jclass,
        methods: *const jni_sys::JNINativeMethod, n: jint,
    ) -> jint {
        assert!(!methods.is_null());
        assert_eq!(n, 1);
        let name = CStr::from_ptr((*methods).name).to_string_lossy();
        let sig = CStr::from_ptr((*methods).signature).to_string_lossy();
        assert_eq!(name, "foo");
        assert_eq!(sig, "()V");
        REGISTER_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    fn fake_env() -> (jni_sys::JNIEnv, Box<MaybeUninit<jni_sys::JNINativeInterface__1_6>>) {
        let mut table = Box::new(MaybeUninit::<jni_sys::JNINativeInterface__1_6>::zeroed());
        unsafe {
            (*table.as_mut_ptr()).FindClass = fake_find;
            (*table.as_mut_ptr()).RegisterNatives = fake_register;
            (*table.as_mut_ptr()).ExceptionClear = fake_clear;
            (*table.as_mut_ptr()).DeleteLocalRef = fake_delete;
        }
        (table.as_ptr() as jni_sys::JNIEnv, table)
    }

    #[test]
    fn jni_native_method_layout_matches_standard() {
        assert_eq!(std::mem::size_of::<jni_sys::JNINativeMethod>(), 3 * std::mem::size_of::<usize>());
        assert_eq!(std::mem::offset_of!(jni_sys::JNINativeMethod, name), 0);
        assert_eq!(std::mem::offset_of!(jni_sys::JNINativeMethod, signature), std::mem::size_of::<usize>());
        assert_eq!(std::mem::offset_of!(jni_sys::JNINativeMethod, fnPtr), 2 * std::mem::size_of::<usize>());
    }

    #[test]
    fn hook_jni_rejects_null_and_bad_num() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        FIND_CALLS.store(0, Ordering::SeqCst);
        REGISTER_CALLS.store(0, Ordering::SeqCst);
        CLEAR_CALLS.store(0, Ordering::SeqCst);
        DELETE_CALLS.store(0, Ordering::SeqCst);
        let (env, _table) = fake_env();
        let class = CString::new("java/lang/String").unwrap();
        let mut env_ptr = env;

        api_hook_jni(std::ptr::null_mut(), class.as_ptr(), std::ptr::null_mut(), 1);
        api_hook_jni(&mut env_ptr as *mut _ as *mut c_void, std::ptr::null(), std::ptr::null_mut(), 1);
        api_hook_jni(&mut env_ptr as *mut _ as *mut c_void, class.as_ptr(), std::ptr::null_mut(), 1);
        api_hook_jni(&mut env_ptr as *mut _ as *mut c_void, class.as_ptr(), 1 as *mut c_void, 0);
        api_hook_jni(&mut env_ptr as *mut _ as *mut c_void, class.as_ptr(), 1 as *mut c_void, -1);
        api_hook_jni(&mut env_ptr as *mut _ as *mut c_void, class.as_ptr(), 1 as *mut c_void, (MAX_JNI_METHODS + 1) as c_int);
        assert_eq!(FIND_CALLS.load(Ordering::SeqCst), 0);
        assert_eq!(REGISTER_CALLS.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn hook_jni_registers_only_after_full_validation() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        FIND_CALLS.store(0, Ordering::SeqCst);
        REGISTER_CALLS.store(0, Ordering::SeqCst);
        CLEAR_CALLS.store(0, Ordering::SeqCst);
        DELETE_CALLS.store(0, Ordering::SeqCst);
        let (env, _table) = fake_env();
        let class = CString::new("java/lang/String").unwrap();
        let name = CString::new("foo").unwrap();
        let sig = CString::new("()V").unwrap();
        let mut methods = [jni_sys::JNINativeMethod {
            name: name.as_ptr() as *mut c_char,
            signature: sig.as_ptr() as *mut c_char,
            fnPtr: 1 as *mut c_void,
        }];
        let mut env_ptr = env;

        api_hook_jni(
            &mut env_ptr as *mut _ as *mut c_void,
            class.as_ptr(),
            methods.as_mut_ptr() as *mut c_void,
            1,
        );
        assert_eq!(FIND_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(REGISTER_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(CLEAR_CALLS.load(Ordering::SeqCst), 0);
        assert_eq!(DELETE_CALLS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn hook_jni_rejects_bad_method_table_without_touching_original() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        FIND_CALLS.store(0, Ordering::SeqCst);
        REGISTER_CALLS.store(0, Ordering::SeqCst);
        CLEAR_CALLS.store(0, Ordering::SeqCst);
        DELETE_CALLS.store(0, Ordering::SeqCst);
        let (env, _table) = fake_env();
        let class = CString::new("java/lang/String").unwrap();
        let name = CString::new("foo").unwrap();
        let sig = CString::new("()V").unwrap();
        let mut methods = [jni_sys::JNINativeMethod {
            name: name.as_ptr() as *mut c_char,
            signature: sig.as_ptr() as *mut c_char,
            fnPtr: std::ptr::null_mut(),
        }];
        let mut env_ptr = env;

        api_hook_jni(
            &mut env_ptr as *mut _ as *mut c_void,
            class.as_ptr(),
            methods.as_mut_ptr() as *mut c_void,
            1,
        );
        assert_eq!(FIND_CALLS.load(Ordering::SeqCst), 0);
        assert_eq!(REGISTER_CALLS.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn cstr_accepts_short_read_at_page_boundary() {
        let page = common::conceal::page_size();
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert!(!addr.is_null(), "mmap failed: {}", std::io::Error::last_os_error());
        unsafe {
            assert_eq!(libc::mprotect((addr as usize + page) as *mut c_void, page, libc::PROT_NONE), 0);
            let text = b"java/lang/String";
            let start = (addr as usize) + page - text.len() - 1;
            std::ptr::copy_nonoverlapping(text.as_ptr(), start as *mut u8, text.len());
            *(start as *mut u8).add(text.len()) = 0;
            let parsed = read_self_cstr(start as *const c_char, MAX_JNI_NAME);
            assert_eq!(parsed.as_deref(), Some("java/lang/String"));
            libc::munmap(addr, page * 2);
        }
    }

    #[test]
    fn hook_jni_find_class_null_clears_exception() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        FIND_CALLS.store(0, Ordering::SeqCst);
        REGISTER_CALLS.store(0, Ordering::SeqCst);
        CLEAR_CALLS.store(0, Ordering::SeqCst);
        DELETE_CALLS.store(0, Ordering::SeqCst);
        let mut table = Box::new(MaybeUninit::<jni_sys::JNINativeInterface__1_6>::zeroed());
        unsafe {
            (*table.as_mut_ptr()).FindClass = fake_find_null;
            (*table.as_mut_ptr()).RegisterNatives = fake_register;
            (*table.as_mut_ptr()).ExceptionClear = fake_clear;
            (*table.as_mut_ptr()).DeleteLocalRef = fake_delete;
        }
        let env = table.as_ptr() as jni_sys::JNIEnv;
        let class = CString::new("java/lang/String").unwrap();
        let name = CString::new("foo").unwrap();
        let sig = CString::new("()V").unwrap();
        let mut methods = [jni_sys::JNINativeMethod {
            name: name.as_ptr() as *mut c_char,
            signature: sig.as_ptr() as *mut c_char,
            fnPtr: 1 as *mut c_void,
        }];
        let mut env_ptr = env;
        api_hook_jni(
            &mut env_ptr as *mut _ as *mut c_void,
            class.as_ptr(),
            methods.as_mut_ptr() as *mut c_void,
            1,
        );
        assert_eq!(FIND_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(CLEAR_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(REGISTER_CALLS.load(Ordering::SeqCst), 0);
        assert_eq!(DELETE_CALLS.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn process_flags_match_zygisk_abi() {
        // v0.3.9：普通进程不再被 want_lsposed 冒充 root/denylist，恒为 0。
        assert_eq!(super::process_flags_from_boot_cfg(true), 0);
        assert_eq!(super::process_flags_from_boot_cfg(false), 0);
        assert_eq!(super::PROCESS_GRANTED_ROOT, 0x1);
        assert_eq!(super::PROCESS_ON_DENYLIST, 0x2);
    }

    #[test]
    fn primary_framework_ids_use_primary_companion_channel() {
        for id in [
            "",
            "LSPosed",
            "Vector-ZD",
            "vector_zd",
            "zygisk_vector",
            "zygisk_lsposed",
            "lsposed",
            "jingmatrix_lsposed",
        ] {
            assert!(is_primary_framework_id(id, None), "id {id:?} 应走 primary");
        }
        assert!(is_primary_framework_id("custom_lsp", Some("custom_lsp")));
        assert!(!is_primary_framework_id("custom_lsp", Some("zygisk_lsposed")));
        assert!(!is_primary_framework_id("hma_oss_zygisk", None));
        assert!(!is_primary_framework_id("zygisk_fusehide", Some("zygisk_lsposed")));
    }

}
