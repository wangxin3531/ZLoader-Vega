use std::cell::Cell;
use std::marker::PhantomPinned;
use std::os::fd::RawFd;
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use jni_sys::{jboolean, jint, jintArray, jlong, jobjectArray, jstring};
use common::zygote::SpecializeArgs;
use crate::backend::{ModuleDescriptor, ProcessContext};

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
    /// v0.2 合同：后端下发的描述符（`getModuleDir` / `connectCompanion` / 状态上报共用）。
    pub descriptor: ModuleDescriptor,
    /// 本进程上下文快照（uid / pid / 分区 / 规范名）。
    pub process: ProcessContext,
    /// `exemptFd()` 登记表，去重、同序；`AfterSpecialize` 只关模板 fd，不动这些。
    pub exempted_fds: Vec<RawFd>,
    /// `getModuleDir()` 的只读模板 fd（`-1` = 无模板，走 backend 兜底）。
    /// 由核心持有并负责在 `AfterSpecialize` 第 ④ 步关闭。
    pub cached_dir_fd: RawFd,
    /// 模块喊过 `setOption(FORCE_DENYLIST_UNMOUNT)`。
    pub force_unmount_requested: bool,
}

impl ModuleContext {
    fn new(descriptor: ModuleDescriptor, process: ProcessContext) -> Self {
        let cached_dir_fd = descriptor.module_dir_fd;
        Self {
            module_id: descriptor.module_id.clone(),
            module_abi: ptr::null(),
            api_version: 0,
            dlclose_requested: false,
            empty_fds_to_ignore: ptr::null_mut(),
            descriptor,
            process,
            exempted_fds: Vec::new(),
            cached_dir_fd,
            force_unmount_requested: false,
        }
    }
}

thread_local! {
    /// 当前正在执行回调的模块上下文。
    ///
    /// Zygisk v4 的 `exemptFd(int)` 没有 `ApiTable*` 入参，官方实现靠"每个模块一份
    /// 函数表"区分。我们用 thread-local 在回调窗口内绑定上下文：模块在
    /// pre/post 回调里调用 `exemptFd` 时一定能命中；窗口外调用按非法处理返回 false
    /// （比误记到别的模块头上安全）。
    static CURRENT_CTX: Cell<*mut ModuleContext> = const { Cell::new(ptr::null_mut()) };
}

/// 回调窗口上下文守卫：即使用户模块 panic 被 catch_unwind 隔离，Drop 也会恢复
/// 进入前的模块上下文，绝不把上一模块的指针泄漏给下一个模块或窗口外调用。
struct CtxGuard {
    prev: *mut ModuleContext,
}

impl Drop for CtxGuard {
    fn drop(&mut self) {
        CURRENT_CTX.with(|c| c.set(self.prev));
    }
}

/// 在回调窗口内绑定当前模块上下文（多模块串联互不覆盖，panic 安全）。
pub fn with_current_ctx<R>(ctx: *mut ModuleContext, f: impl FnOnce() -> R) -> R {
    let prev = CURRENT_CTX.with(|c| c.replace(ctx));
    let _guard = CtxGuard { prev };
    f()
}

/// v0.6.3：`FORCE_DENYLIST_UNMOUNT` 是进程级 option，多模块同时调用时只向
/// 后端发一次请求；每个进程 specialize 开始时复位。
static FORCE_UNMOUNT_SENT: AtomicBool = AtomicBool::new(false);

pub fn reset_process_option_state() {
    FORCE_UNMOUNT_SENT.store(false, Ordering::Release);
}

fn current_ctx() -> *mut ModuleContext {
    CURRENT_CTX.with(|c| c.get())
}

/// 当前回调窗口内的模块 ID（窗口外为空串）。供 plthook 归属与回滚复原使用。
pub(crate) fn current_module_id() -> String {
    let ctx = current_ctx();
    if ctx.is_null() {
        return String::new();
    }
    unsafe { (*ctx).module_id.clone() }
}

/// 清空模块级 exemptFd 登记表（specialize 收尾或模块回滚/卸载时调用），
/// 不关闭 fd 本体，只移除登记，避免跨进程/跨阶段误放行已复用 fd 号。
pub(crate) fn clear_ctx_exempted_fds(ctx: &mut ModuleContext) -> usize {
    let n = ctx.exempted_fds.len();
    ctx.exempted_fds.clear();
    n
}

/// 安全取上下文：空指针直接返回 None，绝不解引用。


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
        // v0.6.3：四个回调指针必须逐个非空；旧实现用按位与判定，多个合法地址
        // 可能按位与为 0 而误拒绝，也不能保证空指针被逐项挡住。
        self.pras as usize != 0
            && self.poas as usize != 0
            && self.prss as usize != 0
            && self.poss as usize != 0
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
///
/// v0.6.3-119：校验 env 二级指针、方法名/签名字符串、重复 Hook 登记与
/// 宿主 JNIEnv 异常状态；失败只记录结构化事件并清理异常，绝不破坏宿主环境。
const MAX_JNI_HOOK_RECORDS: usize = 256;

#[derive(Clone, PartialEq, Eq)]
struct JniHookRecord {
    class_name: String,
    method_name: String,
    signature: String,
}

static JNI_HOOK_RECORDS: std::sync::Mutex<Vec<JniHookRecord>> =
    std::sync::Mutex::new(Vec::new());

/// 合法的 JNI native 方法名：非空、长度受限，只含 JVM 标识符常见字符。
fn jni_method_name_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_JNI_NAME
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'<'))
}

/// 校验一个 JNI 类型描述符；`allow_void` 仅返回类型允许 `V`。
fn jni_type_descriptor_valid(s: &str, allow_void: bool) -> bool {
    let b = s.as_bytes();
    fn parse_type(b: &[u8], i: usize, allow_void: bool) -> Option<usize> {
        let c = *b.get(i)?;
        match c {
            b'V' if allow_void => Some(i + 1),
            b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' => Some(i + 1),
            b'[' => parse_type(b, i + 1, false),
            b'L' => {
                let mut j = i + 1;
                let mut seg_start = true;
                while let Some(&ch) = b.get(j) {
                    if ch == b';' {
                        return if j > i + 1 && !seg_start { Some(j + 1) } else { None };
                    }
                    if ch == b'/' {
                        if seg_start {
                            return None;
                        }
                        seg_start = true;
                    } else if ch.is_ascii_alphanumeric() || matches!(ch, b'_' | b'$') {
                        seg_start = false;
                    } else {
                        return None;
                    }
                    j += 1;
                }
                None
            }
            _ => None,
        }
    }
    parse_type(b, 0, allow_void) == Some(b.len())
}

/// 合法 JNI 方法签名：`(参数描述符...)返回描述符`，拒绝空白、非法符号与
/// 未闭合对象/数组类型，避免把垃圾指针内容交给 ART `RegisterNatives`。
fn jni_signature_valid(sig: &str) -> bool {
    let b = sig.as_bytes();
    if b.first() != Some(&b'(') || sig.len() > MAX_JNI_NAME {
        return false;
    }
    let mut i = 1usize;
    loop {
        match b.get(i) {
            Some(b')') => {
                i += 1;
                break;
            }
            Some(_) => match jni_param_len(b, i) {
                Some(n) if n > 0 => i += n,
                _ => return false,
            },
            None => return false,
        }
    }
    i < b.len() && jni_type_descriptor_valid(&sig[i..], true)
}

fn jni_param_len(b: &[u8], mut i: usize) -> Option<usize> {
    let start = i;
    while b.get(i) == Some(&b'[') {
        i += 1;
    }
    match *b.get(i)? {
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' => Some(i + 1 - start),
        b'L' => {
            let mut j = i + 1;
            while let Some(&ch) = b.get(j) {
                if ch == b';' {
                    return if j > i + 1 { Some(j + 1 - start) } else { None };
                }
                if !(ch.is_ascii_alphanumeric() || matches!(ch, b'/' | b'_' | b'$')) {
                    return None;
                }
                j += 1;
            }
            None
        }
        _ => None,
    }
}

fn jni_hook_event_line(reason: &str, detail: &str) -> String {
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| if c == '|' || c == '\n' || c == '\r' { '_' } else { c })
            .take(160)
            .collect()
    };
    format!(
        "compat_event|compat_degrade|jni_hook|{}|{}",
        clean(reason),
        clean(detail)
    )
}

fn report_jni_hook_error(reason: &str, detail: &str) {
    trace_api(&format!(
        "API hookJniNativeMethods: {reason} ({detail})，原方法表未改"
    ));
    trace_api(&jni_hook_event_line(reason, detail));
}

/// 记录一次成功注册；返回 `true` 表示同一 class/name/signature 已登记过。
fn remember_jni_hook(class_name: &str, method_name: &str, signature: &str) -> bool {
    let mut guard = JNI_HOOK_RECORDS.lock().unwrap_or_else(|e| e.into_inner());
    let dup = guard.iter().any(|r| {
        r.class_name == class_name
            && r.method_name == method_name
            && r.signature == signature
    });
    if !dup {
        if guard.len() >= MAX_JNI_HOOK_RECORDS {
            guard.remove(0);
        }
        guard.push(JniHookRecord {
            class_name: class_name.to_string(),
            method_name: method_name.to_string(),
            signature: signature.to_string(),
        });
    }
    dup
}

/// 读取 JNI 函数表某个指针槽位（不构造共享引用，null 槽位安全返回 0）。
unsafe fn jni_table_slot(table_ptr: usize, offset: usize) -> usize {
    std::ptr::read_unaligned(table_ptr.wrapping_add(offset) as *const usize)
}

extern "C" fn api_hook_jni(
    env: *mut c_void, class_name: *const c_char, methods: *mut c_void, num: c_int,
) {
    if env.is_null() {
        report_jni_hook_error("null_env", "env=null");
        return;
    }
    if class_name.is_null() {
        report_jni_hook_error("null_class", "class_name=null");
        return;
    }
    if methods.is_null() {
        report_jni_hook_error("null_methods", "methods=null");
        return;
    }
    if num <= 0 || num as usize > MAX_JNI_METHODS {
        report_jni_hook_error("invalid_num", &format!("num={num}"));
        return;
    }

    let name = match unsafe { read_self_cstr(class_name, MAX_JNI_NAME) } {
        Some(v) => v,
        None => {
            report_jni_hook_error("unreadable_class", "class_name不可读/无NUL/非UTF-8");
            return;
        }
    };
    if name.is_empty() || !name.contains('/') {
        report_jni_hook_error("invalid_class", &format!("class_name={name:?}"));
        return;
    }

    // 只通过安全只读拷贝取 JNIEnv 首字（函数表指针），避免模块传坏 env
    // 时在本进程直接解引用 SIGSEGV。2 级指针布局：*env = 函数表。
    let env_ptr = env as *mut jni_sys::JNIEnv;
    let mut table_word = [0u8; std::mem::size_of::<usize>()];
    if !unsafe { read_self_mem(env as usize, &mut table_word) } {
        report_jni_hook_error("unreadable_env", "env不可读");
        return;
    }
    // 已通过只读拷贝确认 env 可读，再直接取首字（函数表指针）避免把字节
    // 重组结果交给 LLVM 做未知 provenance 的退化优化。
    let table_ptr = unsafe { *(env as *const usize) };
    if usize::from_ne_bytes(table_word) != table_ptr {
        report_jni_hook_error("env_race", "env首字读取不一致");
        return;
    }
    if table_ptr == 0 {
        report_jni_hook_error("null_jni_table", "JNI函数表为空");
        return;
    }
    // 不创建 `&JNINativeInterface` 共享引用：JNI 表字段是原始函数指针，
    // 测试 mock 或异常表项可能为 null，构造引用会触发 Rust 有效性 UB并
    // 被 release 优化器利用。改为按 offset_of! 逐槽读取 usize（null 安全）。
    let find_addr = unsafe { jni_table_slot(table_ptr, std::mem::offset_of!(jni_sys::JNINativeInterface__1_6, FindClass)) };
    let register_addr = unsafe { jni_table_slot(table_ptr, std::mem::offset_of!(jni_sys::JNINativeInterface__1_6, RegisterNatives)) };
    if find_addr == 0 || register_addr == 0 {
        report_jni_hook_error("incomplete_jni_table", "FindClass/RegisterNatives为空");
        return;
    }
    type FindClassFn = unsafe extern "system" fn(*mut jni_sys::JNIEnv, *const c_char) -> jni_sys::jclass;
    type RegisterNativesFn = unsafe extern "system" fn(
        *mut jni_sys::JNIEnv, jni_sys::jclass, *const jni_sys::JNINativeMethod, jint,
    ) -> jint;
    type ExceptionCheckFn = unsafe extern "system" fn(*mut jni_sys::JNIEnv) -> jboolean;
    type ExceptionClearFn = unsafe extern "system" fn(*mut jni_sys::JNIEnv);
    type DeleteLocalRefFn = unsafe extern "system" fn(*mut jni_sys::JNIEnv, jni_sys::jobject);
    let find_class: FindClassFn = unsafe { std::mem::transmute(find_addr) };
    let register_natives: RegisterNativesFn = unsafe { std::mem::transmute(register_addr) };

    let bytes = match (num as usize).checked_mul(std::mem::size_of::<RawNativeMethod>()) {
        Some(n) => n,
        None => {
            report_jni_hook_error("overflow", "num乘法溢出");
            return;
        }
    };
    let mut raw = vec![0u8; bytes];
    if !unsafe { read_self_mem(methods as usize, &mut raw) } {
        report_jni_hook_error("unreadable_methods", &format!("methods数组不可读（{bytes} B）"));
        return;
    }
    for i in 0..num as usize {
        let off = i * std::mem::size_of::<RawNativeMethod>();
        let item = unsafe { &*(raw.as_ptr().add(off) as *const RawNativeMethod) };
        if item.fn_ptr == 0 {
            report_jni_hook_error("null_fn_ptr", &format!("methods[{i}].fnPtr=null"));
            return;
        }
        let mname = match unsafe { read_self_cstr(item.name as *const c_char, MAX_JNI_NAME) } {
            Some(v) => v,
            None => {
                report_jni_hook_error("unreadable_method_name", &format!("methods[{i}].name"));
                return;
            }
        };
        if !jni_method_name_valid(&mname) {
            report_jni_hook_error("invalid_method_name", &format!("methods[{i}].name={mname:?}"));
            return;
        }
        let sig = match unsafe { read_self_cstr(item.signature as *const c_char, MAX_JNI_NAME) } {
            Some(v) => v,
            None => {
                report_jni_hook_error("unreadable_signature", &format!("methods[{i}].signature"));
                return;
            }
        };
        if !jni_signature_valid(&sig) {
            report_jni_hook_error("invalid_signature", &format!("methods[{i}].signature={sig:?}"));
            return;
        }
        let dup = remember_jni_hook(&name, &mname, &sig);
        if dup {
            trace_api(&format!(
                "API hookJniNativeMethods: duplicate hook {name}->{mname}{sig}（幂等重注册）"
            ));
        }
    }

    // 进入前若宿主已有未决异常，先清理，保证 FindClass/RegisterNatives
    // 在干净的 JNIEnv 状态上执行；不让模块的失败污染宿主后续 JNI 调用。
    let check_addr = unsafe { jni_table_slot(table_ptr, std::mem::offset_of!(jni_sys::JNINativeInterface__1_6, ExceptionCheck)) };
    let clear_addr = unsafe { jni_table_slot(table_ptr, std::mem::offset_of!(jni_sys::JNINativeInterface__1_6, ExceptionClear)) };
    let delete_addr = unsafe { jni_table_slot(table_ptr, std::mem::offset_of!(jni_sys::JNINativeInterface__1_6, DeleteLocalRef)) };
    let clear: Option<ExceptionClearFn> = if clear_addr != 0 {
        Some(unsafe { std::mem::transmute(clear_addr) })
    } else {
        None
    };
    if check_addr != 0 {
        let check: ExceptionCheckFn = unsafe { std::mem::transmute(check_addr) };
        if unsafe { check(env_ptr) } {
            if let Some(clear_fn) = clear {
                unsafe { clear_fn(env_ptr); }
                trace_api("API hookJniNativeMethods: 清理进入前挂起的 JNI 异常");
            }
        }
    }

    let class = unsafe { find_class(env_ptr, class_name) };
    if class.is_null() {
        report_jni_hook_error("find_class_null", &format!("FindClass({name}) 返回 null"));
        if let Some(clear_fn) = clear {
            unsafe { clear_fn(env_ptr); }
        }
        return;
    }
    let rc = unsafe {
        register_natives(env_ptr, class, methods as *const jni_sys::JNINativeMethod, num)
    };
    if rc == 0 {
        trace_api(&format!("API hookJniNativeMethods: {name} 注册 {num} 个 native 方法成功"));
    } else {
        report_jni_hook_error("register_natives_failed", &format!("{name} rc={rc}"));
        if let Some(clear_fn) = clear {
            unsafe { clear_fn(env_ptr); }
        }
    }
    if delete_addr != 0 {
        let delete: DeleteLocalRefFn = unsafe { std::mem::transmute(delete_addr) };
        unsafe { delete(env_ptr, class); }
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
    let owner = current_module_id();
    let hit = crate::plthook::register_by_dev_ino_owned(
        d, i, &sym, new_fn as usize, old as usize, &owner,
    );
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
    let owner = current_module_id();
    crate::plthook::register_owned(&re, &sym, new_fn as usize, old as usize, &owner);
}

unsafe fn cstr(p: *const c_char) -> String {
    if p.is_null() { return String::new() }
    std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
}

/// Zygisk API v4 的 `api[2]`：`exemptFd(int fd) -> bool`。
///
/// v0.2 合同（W2.1）：
///   1. `fd < 0` 或 `fd == backend.control_fd()` 一律硬拒绝 —— 控制通道绝不进豁免表；
///   2. 去重登记到本模块 `exempted_fds`，并回调 `backend.on_exempt_fd(fd)`；
///   3. 真正的 JNI 改写发生在 [`crate::engine::before_specialize`]（所有 pre 回调结束后）。
///
/// 窗口外调用（拿不到当前模块上下文）返回 false，不静默污染全局状态。
extern "C" fn api_exempt_fd(fd: c_int) -> bool {
    try_exempt_fd(current_ctx(), fd, crate::backend::backend().control_fd())
}

/// 纯判定 + 登记（可单测，不依赖全局后端）。
fn try_exempt_fd(ctx: *mut ModuleContext, fd: c_int, ctrl_fd: c_int) -> bool {
    let Some(ctx_ref) = (unsafe { ctx.as_mut() }) else {
        trace_api(&format!("API exemptFd(fd={fd}) -> false（不在模块回调窗口内）"));
        return false;
    };
    if fd < 0 {
        trace_api(&format!("API exemptFd({}) -> false（负值）", ctx_ref.module_id));
        return false;
    }
    if ctrl_fd >= 0 && fd == ctrl_fd {
        trace_api(&format!(
            "API exemptFd({}) fd={fd} 命中控制通道，硬拒绝",
            ctx_ref.module_id
        ));
        return false;
    }
    if !ctx_ref.exempted_fds.contains(&fd) {
        ctx_ref.exempted_fds.push(fd);
        crate::backend::backend().on_exempt_fd(fd);
    }
    trace_api(&format!(
        "API exemptFd({}) fd={fd} 已登记（本模块 {} 个）",
        ctx_ref.module_id,
        ctx_ref.exempted_fds.len()
    ));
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

/// 封口哨兵：`AfterSpecialize` 第 ④ 步置 true，之后 `connectCompanion()` 必须
/// 确定性返回 `-1`（不依赖 fd 是否已被关闭，避免 fd 复用造成"假连接"）。
pub static SEALED: AtomicBool = AtomicBool::new(false);

pub fn is_sealed() -> bool {
    SEALED.load(Ordering::Acquire)
}

/// 封口并关闭控制通道（幂等）。只由 `engine::after_specialize` 第 ④ 步调用。
pub fn seal_control() {
    if SEALED.swap(true, Ordering::AcqRel) {
        return;
    }
    crate::backend::backend().seal_and_close_control();
    trace_api("control: sealed（后续 connectCompanion 一律 -1）");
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

/// `connectCompanion()` 的公共实现：只做参数校验 + 委托后端。
fn connect_companion_for_descriptor(desc: &ModuleDescriptor) -> c_int {
    if is_sealed() {
        trace_api(&format!(
            "API connectCompanion({}): 控制通道已封口 -> -1",
            desc.module_id
        ));
        return -1;
    }
    let fd = crate::backend::backend().connect_companion(desc.module_id.as_str());
    trace_api(&format!(
        "API connectCompanion({}) -> fd={fd}{}",
        desc.module_id,
        if fd < 0 { "（后端拒绝/不可用）" } else { "" }
    ));
    fd
}

extern "C" fn api_connect_companion(ctx: *mut ModuleContext) -> c_int {
    match unsafe { ctx.as_ref() } {
        Some(c) => connect_companion_for_descriptor(&c.descriptor),
        None => -1,
    }
}

/// v0.3.2：Zygisk Next `connectCompanion(self_handle)` 的公共入口。
/// ZN 模块不持有 `ModuleContext`，用模块 ID 合成一个最小描述符交给后端。
pub fn connect_companion_for_id(id: &str) -> c_int {
    let desc = ModuleDescriptor {
        module_id: id.to_string(),
        nice_name: id.to_string(),
        so_path: String::new(),
        flags: if id.is_empty() { crate::backend::MOD_FLAG_PRIMARY } else { 0 },
        arch: crate::backend::TargetArch::current(),
        abi: crate::backend::ModuleAbiKind::StandardV1ToV5,
        elf_memfd: -1,
        module_dir_fd: -1,
    };
    connect_companion_for_descriptor(&desc)
}

extern "C" fn api_set_option(ctx: *mut ModuleContext, opt: c_int) {
    let Some(c) = (unsafe { ctx.as_mut() }) else {
        trace_api(&format!("API setOption(null) {opt}（上下文为空，忽略）"));
        return;
    };
    let id = c.module_id.clone();

    // Zygisk API v4：`enum Option { DLCLOSE_MODULE_LIBRARY = 1, FORCE_DENYLIST_UNMOUNT = 0 }`。
    // DLCLOSE 只记标志，真正 dlclose 放到 after_specialize（模块还在自己的栈上）。
    if opt == 1 {
        c.dlclose_requested = true;
        trace_api(&format!("API setOption({id}) 1 = DLCLOSE_MODULE_LIBRARY (已登记)"));
        return;
    }

    // v0.2（W2.3）：opt == 0 真联动到后端的用户态 umount 路径。
    if opt == 0 {
        // T5：按模块独立作用域聚合，同一模块重复调用不重复踩后端；
        // 其它模块的 context 各有自己的 force_unmount_requested，互不覆盖。
        if c.force_unmount_requested {
            trace_api(&format!("API setOption({id}) 0 = FORCE_DENYLIST_UNMOUNT (本模块已登记，跳过重复请求)"));
            return;
        }
        c.force_unmount_requested = true;
        // v0.6.3：标准语义是进程级 option；多模块都调用时只触发一次后端请求，
        // 各模块自己的 force_unmount_requested 仍独立保留，互不覆盖。
        if FORCE_UNMOUNT_SENT.swap(true, Ordering::AcqRel) {
            trace_api(&format!(
                "API setOption({id}) 0 = FORCE_DENYLIST_UNMOUNT (进程级已转发，跳过重复请求)"
            ));
            return;
        }
        let rc = crate::backend::backend()
            .request_force_unmount(c.process.uid as u32, c.process.pid);
        trace_api(&format!(
            "API setOption({id}) 0 = FORCE_DENYLIST_UNMOUNT -> request(uid={}, pid={}) rc={rc}",
            c.process.uid, c.process.pid
        ));
        return;
    }

    trace_api(&format!("API setOption({id}) {opt}"));
}

/// api[8..16] 的通用兜底：无参无返回。
/// 按 Zygisk API v4 官方布局，exemptFd 是 `api[2]`，`api[8..]` 属于各实现的
/// 私有扩展，语义不统一，但我们**必须给非 NULL 桩**：模块误调用时只拿到无意义
/// 返回值，绝不跳到 0 地址。
extern "C" fn api_noop() {}

/// `getModuleDir`：v0.2（W2.2）模板 fd + `F_DUPFD_CLOEXEC` 所有权语义。
///
/// * `cached_dir_fd >= 0`：每次调用 `fcntl(F_DUPFD_CLOEXEC)` 复制一份交给模块，
///   模块可以随时 `close()` 自己那份，连续两次调用拿到两个独立 fd；
/// * 模板缺失（`-1`）：交给 `backend.module_dir()` 按 companion → tmpfs 镜像 →
///   本地目录三顺位兜底（返回的 fd 归模块所有，不进模板）。
extern "C" fn api_get_module_dir(ctx: *mut ModuleContext) -> c_int {
    let Some(c) = (unsafe { ctx.as_mut() }) else {
        return -1;
    };
    let id = c.module_id.clone();

    if c.cached_dir_fd >= 0 {
        let dup = unsafe { libc::fcntl(c.cached_dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup >= 0 {
            trace_api(&format!("API getModuleDir({id}) template -> dup fd={dup}"));
            return dup;
        }
        trace_api(&format!(
            "API getModuleDir({id}) template dup 失败: {}",
            std::io::Error::last_os_error()
        ));
    }

    // W2.2：后端兜底返回的 fd 立即收编为**内部只读模板**，交给模块的永远是
    // `F_DUPFD_CLOEXEC` 副本。这样"连续两次调用返回两个不同 fd"在两条路径上
    // 都成立，模块 close 自己那份也永远不会把模板带走。
    let fd = crate::backend::backend().module_dir(&c.descriptor);
    if fd < 0 {
        trace_api(&format!("API getModuleDir({id}): 全部候选都不可用 -> -1"));
        return -1;
    }
    match unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) } {
        dup if dup >= 0 => {
            c.cached_dir_fd = fd;
            trace_api(&format!(
                "API getModuleDir({id}) via backend -> template={fd} dup={dup}"
            ));
            dup
        }
        _ => {
            // dup 失败（EMFILE 等）：把原件直接交给模块，宁可少一层保护也不返回 -1。
            trace_api(&format!(
                "API getModuleDir({id}) via backend -> fd={fd}（dup 失败，直接交付）"
            ));
            fd
        }
    }
}

/// Zygisk `getFlags()`：唯一来源是后端的真实 root / DenyList 状态。
/// 普通 App 未接入状态源时后端返回 0，绝不用"是否在 LSPosed 作用域"冒充。
extern "C" fn api_get_flags(ctx: *mut ModuleContext) -> u32 {
    let Some(c) = (unsafe { ctx.as_ref() }) else {
        return 0;
    };
    let flags = crate::backend::backend().process_flags(&c.process);
    trace_api(&format!("API getFlags({}) -> {flags:#x}", c.module_id));
    flags
}

/// 安全解引用 JNI env 槽：外层槽指针为 null、或槽内 env 为 null 时均返回 None。
///
/// # Safety
/// `env_slot` 若非空，必须指向一个对齐且可读的 `*mut c_void` 槽。
pub unsafe fn deref_jni_env(env_slot: *mut *mut c_void) -> Option<*mut c_void> {
    if env_slot.is_null() {
        return None;
    }
    let env = *env_slot;
    if env.is_null() {
        None
    } else {
        Some(env)
    }
}

/// 从 `SpecializeArgs.managed_nice_name` 读真实包名/进程名。
///
/// 明确拒绝占位名（`zygote64` / `usap32` / `app_zygote` …）：v0.6.0 的
/// `app:zygote64` 误记就是拿 `/proc/<pid>/cmdline` 当身份导致的，这里在源头堵住。
pub fn read_nice_name(args: &SpecializeArgs) -> Option<String> {
    // R6 三级指针（ART C++ ABI 实锤）：
    //   args.env (= &vals[0])      —— 槽地址，3 级
    //   *args.env = args.env()     —— 真实 C++ `JNIEnv*`（指向 `art::JNIEnvExt`，2 级）
    //   (*env_ptr)                 —— `JNIEnvExt` 首字 = `JNINativeInterface*` 函数表
    // 旧代码少解一层 `*`：把 `JNIEnvExt*` 当函数表，随后读 `JNIEnvExt + 0x548`
    // 落到只读 DEX 页 → SEGV_ACCERR。JNI 调用一律原样传真实 `env_ptr`，绝不
    // 在栈上重包。
    let Some(env_ptr) = (unsafe { deref_jni_env(args.env as *mut *mut c_void) }) else {
        return None;
    };
    let env_ptr = env_ptr as *mut jni_sys::JNIEnv;
    if args.managed_nice_name.is_null() {
        return None;
    }
    let table = unsafe { *env_ptr } as *const jni_sys::JNINativeInterface__1_6;
    if table.is_null() {
        return None;
    }
    let t = unsafe { &*table };
    if (t.GetStringUTFChars as usize) == 0 || (t.ReleaseStringUTFChars as usize) == 0 {
        return None;
    }
    let cs = unsafe { (t.GetStringUTFChars)(env_ptr, *args.managed_nice_name, ptr::null_mut()) };
    if cs.is_null() {
        if (t.ExceptionClear as usize) != 0 {
            unsafe { (t.ExceptionClear)(env_ptr) };
        }
        return None;
    }
    let raw = unsafe { std::ffi::CStr::from_ptr(cs) }.to_string_lossy().into_owned();
    unsafe { (t.ReleaseStringUTFChars)(env_ptr, *args.managed_nice_name, cs) };
    let name = raw.trim();
    if name.is_empty() || is_placeholder_proc_name(name) {
        None
    } else {
        Some(name.to_string())
    }
}

/// 这些名字是进程容器的占位值，不是身份。
pub fn is_placeholder_proc_name(name: &str) -> bool {
    matches!(
        name,
        "zygote" | "zygote32" | "zygote64" | "usap32" | "usap64"
            | "app_zygote" | "app_zygote32" | "app_zygote64"
            | "webview_zygote" | "webview_zygote32" | "webview_zygote64"
    )
}

// ============================================================================
// W2.1：把 `exempted_fds` 合并写回真实 Zygote 的 `*fds_to_ignore`
// ============================================================================

/// 带真实 `JNIEnv*` 的合并实现（可单测）。
///
/// R6：`env` 是 **2 级指针** `*mut jni_sys::JNIEnv`——指向 ART 的 `JNIEnvExt`，
/// 其首字才是 `JNINativeInterface*` 函数表。旧代码在栈上造 `env_slot` 并把
/// `&mut env_slot` 当 `JNIEnv*` 传给 ART，真机上 ART 读 `env->self_` 会直接踩
/// 栈垃圾崩溃；现在一律解一层 `*env` 拿虚表，把**原始 `env`** 原样交给 JNI。
///
/// # Safety
/// `env` 必须指向有效 JNIEnv 二级指针，`slot` 必须指向有效 jintArray 槽位；
/// 二者均可为 null（函数会直接返回 false）。
pub unsafe fn merge_exempt_fds_with_env(
    env: *mut jni_sys::JNIEnv,
    slot: *mut jintArray,
    extra: &[RawFd],
) -> bool {
    if env.is_null() || slot.is_null() || extra.is_empty() {
        return false;
    }
    let table = (*env) as *const jni_sys::JNINativeInterface__1_6;
    if table.is_null() {
        return false;
    }
    let t = &*table;

    let old_arr = *slot;
    let mut merged: Vec<jint> = Vec::with_capacity(extra.len());
    let mut seen: Vec<jint> = Vec::new();

    if !old_arr.is_null() && (t.GetArrayLength as usize) != 0 && (t.GetIntArrayRegion as usize) != 0 {
        let len = (t.GetArrayLength)(env, old_arr);
        if len < 0 || len as usize > 4096 {
            if (t.ExceptionClear as usize) != 0 {
                (t.ExceptionClear)(env);
            }
            return false;
        }
        if len > 0 {
            let mut buf = vec![0 as jint; len as usize];
            (t.GetIntArrayRegion)(env, old_arr, 0, len, buf.as_mut_ptr());
            if !exception_pending(env) {
                for v in buf {
                    if v >= 0 && !seen.contains(&v) {
                        seen.push(v);
                        merged.push(v);
                    }
                }
            }
        }
        if exception_pending(env) {
            if (t.ExceptionClear as usize) != 0 {
                (t.ExceptionClear)(env);
            }
            return false;
        }
    }

    for fd in extra {
        let v = *fd as jint;
        if v >= 0 && !seen.contains(&v) {
            seen.push(v);
            merged.push(v);
        }
    }
    if merged.is_empty() {
        return false;
    }
    if (t.NewIntArray as usize) == 0 || (t.SetIntArrayRegion as usize) == 0 {
        return false;
    }
    let new_arr = (t.NewIntArray)(env, merged.len() as jint);
    if new_arr.is_null() || exception_pending(env) {
        if (t.ExceptionClear as usize) != 0 {
            (t.ExceptionClear)(env);
        }
        return false;
    }
    (t.SetIntArrayRegion)(env, new_arr, 0, merged.len() as jint, merged.as_ptr());
    if exception_pending(env) {
        if (t.ExceptionClear as usize) != 0 {
            (t.ExceptionClear)(env);
        }
        return false;
    }
    *slot = new_arr;
    true
}

/// `env` 是真实 2 级 `*mut JNIEnv`（指向 `JNIEnvExt`，首字为函数表）。
unsafe fn exception_pending(env: *mut jni_sys::JNIEnv) -> bool {
    if env.is_null() {
        return true;
    }
    let table = (*env) as *const jni_sys::JNINativeInterface__1_6;
    if table.is_null() {
        return true;
    }
    let f = (*table).ExceptionCheck;
    if (f as usize) == 0 {
        return false;
    }
    f(env)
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
    pub fn new(descriptor: ModuleDescriptor, process: ProcessContext) -> Self {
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
        let ctx = Box::into_raw(Box::new(ModuleContext::new(descriptor, process)));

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
    use std::sync::Mutex;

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

    

    


    // ---- W2.1：exemptFd 与真实 fds_to_ignore 合并 ----

    use crate::backend::{ModuleAbiKind, ModuleDescriptor, ProcessContext, ScopeZone, TargetArch};

    fn test_ctx(module_dir_fd: RawFd) -> Box<ModuleContext> {
        let desc = ModuleDescriptor {
            module_id: "m1".into(),
            nice_name: "com.example".into(),
            so_path: "/x.so".into(),
            flags: 0,
            arch: TargetArch::Arm64,
            abi: ModuleAbiKind::StandardV1ToV5,
            elf_memfd: -1,
            module_dir_fd,
        };
        let proc = ProcessContext {
            pid: 1234,
            uid: 10200,
            is_system_server: false,
            process_name: Some("com.example".into()),
            zone: ScopeZone::App,
            arch: TargetArch::Arm64,
        };
        Box::new(ModuleContext::new(desc, proc))
    }

    #[test]
    fn exempt_fd_rejects_negative_and_control_then_dedupes() {
        let mut ctx = test_ctx(-1);
        let p = &mut *ctx as *mut ModuleContext;
        assert!(!super::try_exempt_fd(p, -1, 8));
        assert!(!super::try_exempt_fd(p, 8, 8), "控制通道 fd 必须硬拒绝");
        assert!(ctx.exempted_fds.is_empty());

        assert!(super::try_exempt_fd(p, 9, 8));
        assert!(super::try_exempt_fd(p, 9, 8), "重复登记返回 true 但不重复入表");
        assert_eq!(ctx.exempted_fds, vec![9]);
    }

    static FAKE_OLD: Mutex<Vec<jint>> = Mutex::new(Vec::new());
    static FAKE_NEW: Mutex<Vec<jint>> = Mutex::new(Vec::new());
    static CLEAR_CALLS2: AtomicUsize = AtomicUsize::new(0);
    static LAST_LEN_ENV: AtomicUsize = AtomicUsize::new(0);
    static LAST_CHECK_ENV: AtomicUsize = AtomicUsize::new(0);

    /// 真实 ART `JNIEnvExt` 的布局：首字 `functions` = 函数表指针，紧随其后是
    /// `self_` 等 ART 私有字段（这里放哨兵值 0xDEAD_BEEF）。
    /// C++ 的 `JNIEnv*`（2 级）== `&mut fake.functions as *mut jni_sys::JNIEnv`。
    #[repr(C)]
    struct FakeJniEnvExt {
        functions: jni_sys::JNIEnv,
        sentinel_self: u64,
    }

    unsafe extern "system" fn f_len(env: *mut jni_sys::JNIEnv, _a: jni_sys::jarray) -> jint {
        // mock 拿到的一定是原始 JNIEnv*（指向 FakeJniEnvExt），不是栈临时地址。
        let ext = &*(env as *const FakeJniEnvExt);
        assert_eq!(ext.sentinel_self, 0xDEAD_BEEF, "GetArrayLength 收到的 env 不是真实 JNIEnvExt");
        LAST_LEN_ENV.store(env as usize, Ordering::SeqCst);
        FAKE_OLD.lock().unwrap_or_else(|e| e.into_inner()).len() as jint
    }
    unsafe extern "system" fn f_get(
        _env: *mut jni_sys::JNIEnv, _a: jni_sys::jarray, start: jint, len: jint, buf: *mut jint,
    ) {
        let g = FAKE_OLD.lock().unwrap_or_else(|e| e.into_inner());
        for i in 0..len as usize {
            *buf.add(i) = g[start as usize + i];
        }
    }
    unsafe extern "system" fn f_new(_env: *mut jni_sys::JNIEnv, len: jint) -> jintArray {
        FAKE_NEW.lock().unwrap_or_else(|e| e.into_inner()).clear();
        FAKE_NEW.lock().unwrap_or_else(|e| e.into_inner()).resize(len as usize, 0);
        2 as jintArray
    }
    unsafe extern "system" fn f_set(
        _env: *mut jni_sys::JNIEnv, _a: jintArray, start: jint, len: jint, buf: *const jint,
    ) {
        let mut n = FAKE_NEW.lock().unwrap_or_else(|e| e.into_inner());
        for i in 0..len as usize {
            n[start as usize + i] = *buf.add(i);
        }
    }
    unsafe extern "system" fn f_check(env: *mut jni_sys::JNIEnv) -> jboolean {
        let ext = &*(env as *const FakeJniEnvExt);
        assert_eq!(ext.sentinel_self, 0xDEAD_BEEF, "ExceptionCheck 收到的 env 不是真实 JNIEnvExt");
        LAST_CHECK_ENV.store(env as usize, Ordering::SeqCst);
        false
    }
    unsafe extern "system" fn f_clear2(_env: *mut jni_sys::JNIEnv) {
        CLEAR_CALLS2.fetch_add(1, Ordering::SeqCst);
    }

    fn fake_array_env() -> (FakeJniEnvExt, Box<MaybeUninit<jni_sys::JNINativeInterface__1_6>>) {
        let mut table = Box::new(MaybeUninit::<jni_sys::JNINativeInterface__1_6>::zeroed());
        unsafe {
            (*table.as_mut_ptr()).GetArrayLength = f_len;
            (*table.as_mut_ptr()).GetIntArrayRegion = f_get;
            (*table.as_mut_ptr()).NewIntArray = f_new;
            (*table.as_mut_ptr()).SetIntArrayRegion = f_set;
            (*table.as_mut_ptr()).ExceptionCheck = f_check;
            (*table.as_mut_ptr()).ExceptionClear = f_clear2;
        }
        let ext = FakeJniEnvExt {
            functions: table.as_ptr() as jni_sys::JNIEnv,
            sentinel_self: 0xDEAD_BEEF,
        };
        (ext, table)
    }

    #[test]
    fn merge_exempt_fds_rewrites_slot_with_dedup() {
        let (mut fake_env, _t) = fake_array_env();
        let env: *mut jni_sys::JNIEnv = &mut fake_env.functions as *mut jni_sys::JNIEnv;
        FAKE_OLD.lock().unwrap_or_else(|e| e.into_inner()).clear();
        FAKE_OLD.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(&[3, 5]);
        FAKE_NEW.lock().unwrap_or_else(|e| e.into_inner()).clear();
        LAST_LEN_ENV.store(0, Ordering::SeqCst);
        LAST_CHECK_ENV.store(0, Ordering::SeqCst);

        let mut slot: jintArray = 1 as jintArray;
        let ok = unsafe { super::merge_exempt_fds_with_env(env, &mut slot, &[5, 6]) };
        assert!(ok);
        assert_eq!(slot, 2 as jintArray);
        assert_eq!(*FAKE_NEW.lock().unwrap_or_else(|e| e.into_inner()), vec![3, 5, 6]);
        // mock 收到的 env 必须精确等于原始 JNIEnv*（&mut fake_env.functions），
        // 而不是旧实现在栈上造的 env_slot 临时地址。
        assert_eq!(LAST_LEN_ENV.load(Ordering::SeqCst), env as usize);
        assert_eq!(LAST_CHECK_ENV.load(Ordering::SeqCst), env as usize);
        assert_eq!(fake_env.sentinel_self, 0xDEAD_BEEF, "ART 私有字段不能被写坏");
    }

    #[test]
    fn merge_exempt_fds_is_safe_without_env_or_slot() {
        FAKE_NEW.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let (mut fake_env, _t) = fake_array_env();
        let env: *mut jni_sys::JNIEnv = &mut fake_env.functions as *mut jni_sys::JNIEnv;
        let mut slot: jintArray = 1 as jintArray;
        assert!(!unsafe { super::merge_exempt_fds_with_env(std::ptr::null_mut(), &mut slot, &[1]) });
        assert!(!unsafe { super::merge_exempt_fds_with_env(env, std::ptr::null_mut(), &[1]) });
        assert!(!unsafe { super::merge_exempt_fds_with_env(env, &mut slot, &[]) });
        assert_eq!(slot, 1 as jintArray, "失败路径不得改动原槽");
        assert!(FAKE_NEW.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
    }

    static GET_UTF_ENV: AtomicUsize = AtomicUsize::new(0);
    static GET_UTF_STR: AtomicUsize = AtomicUsize::new(0);
    static GET_UTF_CALLS: AtomicUsize = AtomicUsize::new(0);
    static RELEASE_UTF_ENV: AtomicUsize = AtomicUsize::new(0);
    static RELEASE_UTF_CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "system" fn fake_get_utf(
        env: *mut jni_sys::JNIEnv, s: jni_sys::jstring, _is_copy: *mut jni_sys::jboolean,
    ) -> *const c_char {
        let ext = &*(env as *const FakeJniEnvExt);
        assert_eq!(ext.sentinel_self, 0xDEAD_BEEF, "GetStringUTFChars 的 env 不是真实 JNIEnvExt");
        GET_UTF_ENV.store(env as usize, Ordering::SeqCst);
        GET_UTF_STR.store(s as usize, Ordering::SeqCst);
        GET_UTF_CALLS.fetch_add(1, Ordering::SeqCst);
        c"com.example.fake".as_ptr()
    }
    unsafe extern "system" fn fake_release_utf(
        env: *mut jni_sys::JNIEnv, _s: jni_sys::jstring, _chars: *const c_char,
    ) {
        let ext = &*(env as *const FakeJniEnvExt);
        assert_eq!(ext.sentinel_self, 0xDEAD_BEEF, "ReleaseStringUTFChars 的 env 不是真实 JNIEnvExt");
        RELEASE_UTF_ENV.store(env as usize, Ordering::SeqCst);
        RELEASE_UTF_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn deref_jni_env_rejects_outer_and_inner_null() {
        assert!(unsafe { super::deref_jni_env(std::ptr::null_mut()) }.is_none());
        let mut null_inner: *mut c_void = std::ptr::null_mut();
        assert!(unsafe { super::deref_jni_env(&mut null_inner as *mut _) }.is_none());
        let mut value = 0x1234usize as *mut c_void;
        let got = unsafe { super::deref_jni_env(&mut value as *mut *mut c_void) };
        assert_eq!(got, Some(0x1234usize as *mut c_void));
    }

    #[test]
    fn read_nice_name_dereferences_three_level_specialize_args_env() {
        // R6 三级指针布局（与真机 ART 一致）：
        //   vals[0]  = fake_env_ptr       → 真实 C++ JNIEnv*（指向 FakeJniEnvExt）
        //   vals[11] = &fake_jstring      → managed_nice_name（jstring 句柄的指针）
        //   SpecializeArgs.env = &vals[0] → 槽地址（3 级）
        // 旧实现把槽地址当 env、把 *env_slot（JNIEnvExt*）当函数表 → 真机 SEGV_ACCERR。
        let mut table = Box::new(MaybeUninit::<jni_sys::JNINativeInterface__1_6>::zeroed());
        unsafe {
            (*table.as_mut_ptr()).GetStringUTFChars = fake_get_utf;
            (*table.as_mut_ptr()).ReleaseStringUTFChars = fake_release_utf;
        }
        let mut fake_env = FakeJniEnvExt {
            functions: table.as_ptr() as jni_sys::JNIEnv,
            sentinel_self: 0xDEAD_BEEF,
        };
        let fake_env_ptr = &mut fake_env.functions as *mut jni_sys::JNIEnv;
        let fake_jstring: jni_sys::jstring = 0x1234_5678 as jni_sys::jstring;

        GET_UTF_CALLS.store(0, Ordering::SeqCst);
        RELEASE_UTF_CALLS.store(0, Ordering::SeqCst);
        GET_UTF_ENV.store(0, Ordering::SeqCst);
        RELEASE_UTF_ENV.store(0, Ordering::SeqCst);

        let mut vals = [0u64; 22];
        vals[0] = fake_env_ptr as usize as u64;
        vals[11] = (&fake_jstring as *const jni_sys::jstring) as usize as u64;
        let args = SpecializeArgs::from_with_sdk(vals.as_mut_ptr(), 35);

        // 先钉死三级关系本身：args.env 是槽地址，args.env() 才是 JNIEnv*。
        assert_eq!(args.env as usize, vals.as_ptr() as usize);
        assert_eq!(args.env() as usize, fake_env_ptr as usize);

        let name = super::read_nice_name(&args).expect("必须解析出包名");
        assert_eq!(name, "com.example.fake");
        assert_eq!(GET_UTF_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(
            GET_UTF_ENV.load(Ordering::SeqCst),
            fake_env_ptr as usize,
            "GetStringUTFChars 第一个参数必须是真实 JNIEnv*（fake_env_ptr），不是栈临时地址"
        );
        assert_eq!(
            GET_UTF_STR.load(Ordering::SeqCst),
            &fake_jstring as *const jni_sys::jstring as usize,
            "GetStringUTFChars 的 str 参数应是 vals[11] 里的 jstring 句柄"
        );
        assert_eq!(RELEASE_UTF_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(RELEASE_UTF_ENV.load(Ordering::SeqCst), fake_env_ptr as usize);
        assert_eq!(fake_env.sentinel_self, 0xDEAD_BEEF);
    }

    #[test]
    fn placeholder_names_are_not_identities() {
        for n in ["zygote", "zygote64", "usap32", "app_zygote", "webview_zygote"] {
            assert!(super::is_placeholder_proc_name(n), "{n} 必须被拒绝");
        }
        for n in ["com.example", "system_server", "com.android.providers.media.module"] {
            assert!(!super::is_placeholder_proc_name(n));
        }
    }


    // ---- W2.2 / W2.4：getModuleDir 所有权与封口后 connectCompanion ----

    fn temp_dir_fd(tag: &str) -> (std::path::PathBuf, RawFd) {
        let dir = std::env::temp_dir().join(format!(
            "zld100-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("marker.txt"), b"ok").expect("write marker");
        let c = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(fd >= 0, "open temp dir failed");
        (dir, fd)
    }

    #[test]
    fn get_module_dir_returns_two_independent_fds() {
        let (dir, template) = temp_dir_fd("dirdup");
        let mut ctx = test_ctx(template);
        let p = &mut *ctx as *mut ModuleContext;

        let a = super::api_get_module_dir(p);
        let b = super::api_get_module_dir(p);
        assert!(a >= 0 && b >= 0, "两次调用都必须成功: a={a} b={b}");
        assert_ne!(a, b, "每次都必须拿到 F_DUPFD_CLOEXEC 副本，绝不裸交模板 fd");
        assert_eq!(ctx.cached_dir_fd, template, "模板 fd 由核心持有");

        // 关掉第一个副本，第二个仍可正常读目录（不产生 EBADF）。
        unsafe { libc::close(a) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(b, &mut st) }, 0);
        assert!(st.st_mode & libc::S_IFMT == libc::S_IFDIR);

        unsafe {
            libc::close(b);
            libc::close(template);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connect_companion_after_seal_is_deterministically_minus_one() {
        let mut ctx = test_ctx(-1);
        let p = &mut *ctx as *mut ModuleContext;
        super::SEALED.store(false, std::sync::atomic::Ordering::Release);
        super::seal_control();
        assert!(super::is_sealed());
        assert_eq!(super::api_connect_companion(p), -1);
        assert_eq!(super::api_connect_companion(p), -1, "封口后重复调用仍必须是 -1");
        // 复位，避免影响同进程其它用例。
        super::SEALED.store(false, std::sync::atomic::Ordering::Release);
    }


    #[test]
    fn after_specialize_leaves_zero_leaked_fds() {
        // 收尾路径（封口）不得净增 fd：模板 fd 由调用方关闭，控制通道由后端接管。
        let before = super::open_fd_count();
        super::SEALED.store(false, std::sync::atomic::Ordering::Release);
        super::seal_control();
        let after = super::open_fd_count();
        assert!(
            after <= before,
            "seal 路径净增 fd: before={before} after={after}"
        );
        super::SEALED.store(false, std::sync::atomic::Ordering::Release);
    }


    #[test]
    fn t5_multi_module_exempt_fd_and_set_option_are_isolated() {
        let mk_desc = |id: &str| ModuleDescriptor {
            module_id: id.to_string(),
            nice_name: id.to_string(),
            so_path: String::new(),
            flags: 0,
            arch: crate::backend::TargetArch::current(),
            abi: crate::backend::ModuleAbiKind::StandardV1ToV5,
            elf_memfd: -1,
            module_dir_fd: -1,
        };
        let proc = ProcessContext {
            pid: unsafe { libc::getpid() },
            uid: 10123,
            is_system_server: false,
            process_name: Some("com.example.app".into()),
            zone: crate::backend::ScopeZone::App,
            arch: crate::backend::TargetArch::current(),
        };
        let mut a = ModuleContext::new(mk_desc("mod_a"), proc.clone());
        let mut b = ModuleContext::new(mk_desc("mod_b"), proc);
        assert!(try_exempt_fd(&mut a as *mut _, 7, 9));
        assert!(try_exempt_fd(&mut a as *mut _, 9, 9) == false, "control fd 永不豁免");
        assert!(try_exempt_fd(&mut a as *mut _, 7, 9), "同模块重复登记幂等");
        assert!(try_exempt_fd(&mut b as *mut _, 11, 9));
        assert_eq!(a.exempted_fds, vec![7]);
        assert_eq!(b.exempted_fds, vec![11]);
        assert_eq!(crate::engine::merge_exempted_fds_sets(&[a.exempted_fds.clone(), b.exempted_fds.clone()]), vec![7, 11]);
        api_set_option(&mut a as *mut _, 1);
        api_set_option(&mut b as *mut _, 0);
        assert!(a.dlclose_requested && !a.force_unmount_requested);
        assert!(b.force_unmount_requested && !b.dlclose_requested);
        // 重复 setOption(0) 不应清掉其它模块或重复发送；标志保持。
        api_set_option(&mut b as *mut _, 0);
        assert!(b.force_unmount_requested);
    }


    #[test]
    fn jni_name_and_signature_validators_reject_malformed_input() {
        assert!(jni_method_name_valid("foo"));
        assert!(jni_method_name_valid("native_$init$1"));
        assert!(!jni_method_name_valid(""));
        assert!(!jni_method_name_valid("bad name"));
        assert!(!jni_method_name_valid("a/b"));
        for sig in [
            "()V",
            "(I)V",
            "(ILjava/lang/String;[B)Ljava/lang/Object;",
            "(Z[Ljava/lang/String;)J",
            "(Landroid/os/Bundle;)V",
            "(Ljava/lang/String;)V",
            "()Ljava/lang/Void;",
        ] {
            assert!(jni_signature_valid(sig), "应接受合法签名 {sig}");
        }
        for sig in [
            "",
            "V",
            "(V)V",
            "()X",
            "(Ljava/lang/String)V",
            "(I)V extra",
            "(I",
            "(L;)V",
            "()",
            "()Ljava/lang/String",
            "()I\n",
        ] {
            assert!(!jni_signature_valid(sig), "应拒绝非法签名 {sig:?}");
        }
    }

    #[test]
    fn hook_jni_invalid_signature_is_rejected_without_touching_table() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        FIND_CALLS.store(0, Ordering::SeqCst);
        REGISTER_CALLS.store(0, Ordering::SeqCst);
        CLEAR_CALLS.store(0, Ordering::SeqCst);
        DELETE_CALLS.store(0, Ordering::SeqCst);
        let (env, _table) = fake_env();
        let class = CString::new("java/lang/String").unwrap();
        let name = CString::new("foo").unwrap();
        let sig = CString::new("(V)V").unwrap();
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
        assert_eq!(FIND_CALLS.load(Ordering::SeqCst), 0);
        assert_eq!(REGISTER_CALLS.load(Ordering::SeqCst), 0);
        assert_eq!(CLEAR_CALLS.load(Ordering::SeqCst), 0);
        assert_eq!(DELETE_CALLS.load(Ordering::SeqCst), 0);
    }

    unsafe extern "system" fn fake_register_fail(
        _env: *mut jni_sys::JNIEnv, _clazz: jni_sys::jclass,
        _methods: *const jni_sys::JNINativeMethod, _n: jint,
    ) -> jint {
        REGISTER_CALLS.fetch_add(1, Ordering::SeqCst);
        -1
    }

    #[test]
    fn hook_jni_register_failure_clears_exception_and_releases_local_ref() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        FIND_CALLS.store(0, Ordering::SeqCst);
        REGISTER_CALLS.store(0, Ordering::SeqCst);
        CLEAR_CALLS.store(0, Ordering::SeqCst);
        DELETE_CALLS.store(0, Ordering::SeqCst);
        let mut table = Box::new(MaybeUninit::<jni_sys::JNINativeInterface__1_6>::zeroed());
        unsafe {
            (*table.as_mut_ptr()).FindClass = fake_find;
            (*table.as_mut_ptr()).RegisterNatives = fake_register_fail;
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
        assert_eq!(REGISTER_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(CLEAR_CALLS.load(Ordering::SeqCst), 1, "失败后必须清理宿主 JNI 异常");
        assert_eq!(DELETE_CALLS.load(Ordering::SeqCst), 1, "本地引用必须释放");
    }

    #[test]
    fn hook_jni_bad_env_pointer_is_rejected_without_deref_crash() {
        let class = CString::new("java/lang/String").unwrap();
        api_hook_jni(
            1 as *mut c_void,
            class.as_ptr(),
            1 as *mut c_void,
            1,
        );
    }

    #[test]
    fn hook_jni_duplicate_is_tracked_for_idempotent_registration() {
        let class = format!("com/example/Dup{}", std::process::id());
        assert!(!remember_jni_hook(&class, "foo", "()V"));
        assert!(remember_jni_hook(&class, "foo", "()V"));
        assert!(!remember_jni_hook(&class, "bar", "()V"));
        assert!(jni_hook_event_line("invalid_signature", "bad|sig\n")
            .starts_with("compat_event|compat_degrade|jni_hook|invalid_signature|bad_sig_"));
    }

    #[test]
    fn exempt_fd_registry_is_cleared_after_specialize_window() {
        let mut ctx = test_ctx(-1);
        let p = &mut *ctx as *mut ModuleContext;
        assert!(try_exempt_fd(p, 21, 8));
        assert!(try_exempt_fd(p, 22, 8));
        assert_eq!(ctx.exempted_fds, vec![21, 22]);
        assert_eq!(clear_ctx_exempted_fds(&mut ctx), 2);
        assert!(ctx.exempted_fds.is_empty(), "specialize 收尾后必须清空登记表");
        assert!(!try_exempt_fd(std::ptr::null_mut(), 21, 8), "窗口外调用必须拒绝");
    }
}
