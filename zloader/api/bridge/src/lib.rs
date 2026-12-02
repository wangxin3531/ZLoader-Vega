#![feature(naked_functions)]

use std::arch::asm;
use std::env;

use ctor::ctor;
use log::{debug, error};
use common::logcfg::log_level;
use common::zygote::SpecializeArgs;

use common::lazy::{LateInit, Lazy};

extern {
    fn bridge_main();
}

#[no_mangle]
pub static mut ZLB_CALLBACK_PRE: usize = 0;

#[no_mangle]
pub static mut ZLB_TRAMPOLINE: usize = 0;

#[no_mangle]
pub static mut ZLB_RETURN_ADDRESS: usize = 0;

/// v0.1-beta10：由 zloader 写入的本桥接库 dlopen 句柄与 libdl.so!dlclose 地址。
/// 非 system_server 且所有模块均已卸载时，trampoline 通过尾调用 dlclose(handle)
/// 完成自身完整回收并直接返回到 ZLB_RETURN_ADDRESS（零额外可执行页、零 execmem）。
#[no_mangle]
pub static mut ZLB_SELF_HANDLE: usize = 0;

#[no_mangle]
pub static mut ZLB_DLCLOSE_ADDR: usize = 0;

static G_BRIDGE: LateInit<Box<dyn ApiBridge>> = LateInit::new();

static PID: Lazy<i32> = Lazy::new(|| unsafe { libc::getpid() });

pub trait ApiBridge: Send + Sync {
    fn on_dlopen(&self);
    fn on_specialize(&self, args: SpecializeArgs);
    /// 返回 true 表示本进程不再需要任何常驻模块，允许 trampoline 尾调用 dlclose 回收桥接库。
    fn after_specialize(&self) -> bool;
    /// zygote 里初始化一次（Magisk Zygisk 的语义：模块在 zygote 完成初始化，
    /// 之后每个 App 作为 fork 继承）。
    fn on_zygote(&self, _env: jni_sys::JNIEnv) {}
}

fn trace_zygote(msg: &str) {
    use std::io::Write;
    let line = format!("[{}] {msg}", unsafe { libc::getpid() });
    for path in ["/data/system/zloader_api.log", "/data/local/tmp/zloader_api.log"] {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{line}");
            break;
        }
    }
}


/// 取当前线程可用的 JNIEnv：先拿 JavaVM，再 AttachCurrentThread。
/// 新起的 native 线程必须先 Attach，否则拿到的 env 是无效的（JNIEnv 是线程相关的）。
unsafe fn attach_env() -> jni_sys::JNIEnv {
    type GetVMsFn = unsafe extern "system" fn(*mut *mut std::ffi::c_void, i32, *mut i32) -> i32;
    type AttachFn = unsafe extern "system" fn(*mut std::ffi::c_void, *mut *mut std::ffi::c_void,
                                              *mut std::ffi::c_void) -> i32;

    let sym = libc::dlsym(libc::RTLD_DEFAULT, b"JNI_GetCreatedJavaVMs\0".as_ptr() as *const _);
    if sym.is_null() { return std::ptr::null() }
    let get_vms: GetVMsFn = std::mem::transmute(sym);

    let mut vm: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut n: i32 = 0;
    if get_vms(&mut vm, 1, &mut n) != 0 || vm.is_null() {
        return std::ptr::null()
    }

    // JNIInvokeInterface: reserved0..3, DestroyJavaVM, AttachCurrentThread, ...
    // → AttachCurrentThread 是第 6 个指针（索引 5，偏移 40）
    let vtbl = vm as *const usize;
    let attach: AttachFn = std::mem::transmute(*vtbl.add(5));

    let mut penv: *mut std::ffi::c_void = std::ptr::null_mut();
    let _ = attach(vm, &mut penv, std::ptr::null_mut());
    penv as jni_sys::JNIEnv
}

fn trace_defer(msg: &str) {
    use std::io::Write;
    let line = format!("[{}] {msg}", unsafe { libc::getpid() });
    for path in ["/data/system/zloader_api.log", "/data/local/tmp/zloader_api.log"] {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{line}");
            break;
        }
    }
}

// 【已移除】schedule_deferred_entry：曾在 system_server 内延迟重入模块入口，
// 实测会让 system_server 崩溃并导致反复重启。**不要恢复**。
// 相关的 attach_env / trace_defer 保留下来仅供以后参考，不再被调用。

// ---------------------------------------------------------------------------
// v1.0.5：ARMv8.3-A 指针认证（PAC）辅助
//
// 高通骁龙 8 Gen 2/3/Elite 等平台编译 `SpecializeCommon` 时会在 prologue
// 插 `paciasp`，epilogue 用 `autiasp` 校验 x30。我们劫持返回地址时必须写入
// **已签名**的地址，否则认证失败 → 跳到垃圾地址 → 进程崩。
//
// 签名必须在**目标进程自己的上下文**里做：PAC 的 APIA/APIB 密钥由内核在
// exec 时按进程生成，loader（另一个进程）算不出来。所以注入器用 ptrace
// 远程调用下面这两个函数，由它们就地执行 `paciasp` / `pacibsp`。
//
// 两条指令都在 ARMv8.3 的 Hint 空间：天玑这类没有 PAC 的芯片上硬件按 NOP
// 处理，函数原样返回入参 —— 所以调用方不需要按平台分支。
// ---------------------------------------------------------------------------

/// 用 A 密钥对 `addr` 签名，`sp` 作修饰符（与 `SpecializeCommon` prologue 的
/// `paciasp` 必须用同一个 SP，否则 `autiasp` 校验不过）。
///
/// `#[no_mangle] pub extern "C"` 即可保证导出：Rust 不会裁剪 no_mangle 符号，
/// 链接器也会把它留在 `.dynsym` 里（v1.0.3 的 8 个导出符号走的是同一条路）。
/// 注意 `#[used]` 只对 `static` 有语义，加在函数上只会产生告警。
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn ZLB_SIGN_LR_A(addr: usize, sp: usize) -> usize {
    let signed: usize;
    // 三个必须遵守的细节：
    //   1. `sp` 不能直接当通用操作数写进 asm，先落到 x9 再 `mov sp, x9`；
    //   2. `paciasp` 会改写 x30，而 x30 此时是**远程调用的返回地址** ——
    //      不保存的话函数 `ret` 会跳到刚签好的地址上（那就崩了），所以用 x10 暂存；
    //   3. x9/x10/x30 全部显式声明为 clobber，编译器就不会把 `{out}` 分配到它们。
    unsafe {
        asm!(
            "mov x9, sp",
            "mov x10, x30",
            "mov x30, {addr}",
            "mov sp, {sp}",
            ".inst 0xd503233f",   // paciasp
            "mov {out}, x30",
            "mov sp, x9",
            "mov x30, x10",
            addr = in(reg) addr,
            sp = in(reg) sp,
            out = out(reg) signed,
            out("x9") _,
            out("x10") _,
            out("x30") _,
            options(nostack)
        );
    }
    signed
}

/// B 密钥版本（`pacibsp`）。语义与 `ZLB_SIGN_LR_A` 完全一致。
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn ZLB_SIGN_LR_B(addr: usize, sp: usize) -> usize {
    let signed: usize;
    unsafe {
        asm!(
            "mov x9, sp",
            "mov x10, x30",
            "mov x30, {addr}",
            "mov sp, {sp}",
            ".inst 0xd503237f",   // pacibsp
            "mov {out}, x30",
            "mov sp, x9",
            "mov x30, x10",
            addr = in(reg) addr,
            sp = in(reg) sp,
            out = out(reg) signed,
            out("x9") _,
            out("x10") _,
            out("x30") _,
            options(nostack)
        );
    }
    signed
}

/// 注入器在 zygote 进程里调用这个入口。
///
/// 关键点：zygote 有 JVM，但**没有 specialize 参数**，所以 JNIEnv 要用
/// `JNI_GetCreatedJavaVMs` + `GetEnv` 自己拿，不能像子进程那样从参数里取。
#[no_mangle]
pub extern "C" fn ZLB_ZYGOTE_INIT() {
    // 不能在链接期绑定 JNI_GetCreatedJavaVMs：它来自 libnativehelper，
    // 而 zygote 在注入那一刻可能还没加载它 → dlopen(RTLD_NOW) 会直接失败。
    // 改成运行时 dlsym，找不到就优雅放弃。
    type GetVMsFn = unsafe extern "system" fn(*mut *mut std::ffi::c_void, i32, *mut i32) -> i32;
    let sym = unsafe {
        libc::dlsym(libc::RTLD_DEFAULT, b"JNI_GetCreatedJavaVMs\0".as_ptr() as *const _)
    };
    if sym.is_null() {
        trace_zygote("ZLB_ZYGOTE_INIT: dlsym(JNI_GetCreatedJavaVMs) 为空，放弃");
        return;
    }
    let get_vms: GetVMsFn = unsafe { std::mem::transmute(sym) };

    let mut vm: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut n: i32 = 0;
    let rc = unsafe { get_vms(&mut vm, 1, &mut n) };

    let mut env: jni_sys::JNIEnv = std::ptr::null();
    if rc == 0 && n >= 1 && !vm.is_null() {
        // 直接按 JNI 规范的函数表布局取 GetEnv，不依赖 jni-sys 的结构体字段名。
        // JNIInvokeInterface: reserved0..3, DestroyJavaVM, AttachCurrentThread,
        //                     DetachCurrentThread, GetEnv, ...
        // → GetEnv 是第 8 个指针（索引 7，偏移 56 字节）
        type GetEnvFn = unsafe extern "system" fn(*mut std::ffi::c_void,
                                                  *mut *mut std::ffi::c_void,
                                                  i32) -> i32;
        let vtbl = vm as *const usize;
        let get_env: GetEnvFn = unsafe { std::mem::transmute(*vtbl.add(7)) };
        let mut penv: *mut std::ffi::c_void = std::ptr::null_mut();
        let _ = unsafe { get_env(vm as *mut _, &mut penv, 0x0001_0006 /* JNI_VERSION_1_6 */) };
        env = penv as jni_sys::JNIEnv;
    }

    {
        use std::io::Write;
        let msg = format!("[{}] ZLB_ZYGOTE_INIT vm_rc={} n={} env_null={}",
                          unsafe { libc::getpid() }, rc, n, env.is_null());
        for path in ["/data/system/zloader_api.log", "/data/local/tmp/zloader_api.log"] {
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(f, "{msg}");
                break;
            }
        }
        let _ = msg;
    }

    G_BRIDGE.on_zygote(env);
}


// ---------------------------------------------------------------------------
// 注入器可读的 trace 缓冲区
//
// 为什么不用文件/logcat：bridge 跑在 system_server 里，logcat 在开机早期会整段丢，
// 而 /data/system、/data/local/tmp、/data/adb 在 system_server 域下都写不进去
// （实测文件建得出来、内容永远是空、dmesg 连 AVC 都不报）。
//
// 这里改成：bridge 只把 trace 写进自己的静态数组，注入器（root）在 ptrace 里
// 直接把这些字节读出来写盘 —— 完全绕开 SELinux 的文件访问检查。
// ---------------------------------------------------------------------------

pub const ZLB_TRACE_CAP: usize = 8192;

#[no_mangle]
pub static mut ZLB_TRACE_BUF: [u8; ZLB_TRACE_CAP] = [0; ZLB_TRACE_CAP];

#[no_mangle]
pub static mut ZLB_TRACE_LEN: usize = 0;

/// 往 trace 缓冲区追加一行（满了就截断，不覆盖）
pub fn trace_buf(msg: &str) {
    unsafe {
        let len = ZLB_TRACE_LEN;
        if len >= ZLB_TRACE_CAP {
            return;
        }
        let bytes = msg.as_bytes();
        let room = ZLB_TRACE_CAP - len;
        let n = bytes.len().min(room.saturating_sub(1));
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ZLB_TRACE_BUF.as_mut_ptr().add(len), n);
        let mut end = len + n;
        if end < ZLB_TRACE_CAP {
            ZLB_TRACE_BUF[end] = b'\n';
            end += 1;
        }
        ZLB_TRACE_LEN = end;
    }
}

#[ctor]
fn init() {
    // 构造器第一行就打点：system_server 里如果这一行都没有，说明 .so 根本没被 dlopen 到
    // 构造函数执行；如果有且 noload=true，说明被 ZLB_NOLOAD 挡掉了。
    //
    // 用 lsposed-loader 里的 trace_api（直接调 liblog），但 bridge 是独立 crate，
    // 这里就地声明一次。
    {
        use std::ffi::CString;
        extern "C" {
            fn __android_log_write(prio: i32, tag: *const std::os::raw::c_char,
                                   text: *const std::os::raw::c_char) -> i32;
        }
        let msg = format!("[{}] ctor: noload={}", unsafe { libc::getpid() },
                          env::var("ZLB_NOLOAD").is_ok());
        if let (Ok(tag), Ok(text)) = (CString::new("ZLBAPI"), CString::new(msg.clone())) {
            unsafe { __android_log_write(4, tag.as_ptr(), text.as_ptr()); }
        }
        // logcat 在开机早期会丢，必须落盘
        {
            use std::io::Write;
            for path in ["/data/system/zloader_api.log", "/data/local/tmp/zloader_api.log",
                         "/data/adb/zloader-vector/api.log"] {
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true).append(true).open(path) {
                    let _ = writeln!(f, "{msg}");
                    break;
                }
            }
        }
    }

    if env::var("ZLB_NOLOAD").is_ok() {
        return;
    }
    
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log_level())
            .with_tag("ZLoader-Bridge")
    );

    unsafe {
        ZLB_CALLBACK_PRE = on_specialize as usize;
        ZLB_TRAMPOLINE = trampoline as usize;
    }

    debug!("[{}] api bridge initialized", *PID);

    unsafe {
        bridge_main();
    }

    G_BRIDGE.on_dlopen()
}

pub fn register(bridge: impl ApiBridge + 'static) {
    if G_BRIDGE.init(Box::new(bridge)).is_err() {
        error!("[{}] failed to initialize api bridge", *PID);
    }
}

// `args[n]` is not valid after return, copy and save them
extern "C" fn on_specialize(args: *mut u64, _args_len: usize) {
    let args = SpecializeArgs::from(args);

    debug!("[{}] on specialize", *PID);
    debug!("[{}] specialize args = {args:?}", *PID);

    G_BRIDGE.on_specialize(args);
}

/// 双指针结构体按 AAPCS64 (x0/x1)、AAPCS32 (r0/r1)、SysV x86_64 (rax/rdx) 返回，
/// 避免在汇编里做 PIC/GOT 符号寻址。
#[repr(C)]
struct UnloadPlan {
    handle: usize,
    dlclose: usize,
}

extern "C" fn after_specialize() -> UnloadPlan {
    debug!("[{}] after specialize", *PID);

    let should_unload = G_BRIDGE.after_specialize();
    if should_unload {
        let handle = unsafe { ZLB_SELF_HANDLE };
        let dlclose = unsafe { ZLB_DLCLOSE_ADDR };
        if handle != 0 && dlclose != 0 {
            return UnloadPlan { handle, dlclose };
        }
    }
    UnloadPlan { handle: 0, dlclose: 0 }
}

/// 把 `ZLB_RETURN_ADDRESS` 的值取出来的辅助入口。
///
/// trampoline 是 naked 函数，编译器不允许在函数体内使用寄存器操作数，
/// 因此无法直接读取该静态槽位；改为 `bl` 进这个普通函数由编译器完成寻址，
/// 避免在汇编里手写 GOT / PC 相对重定位。
#[no_mangle]
pub extern "C" fn zlb_probe_ra() -> usize {
    unsafe { ZLB_RETURN_ADDRESS }
}

#[cfg(target_arch = "x86_64")]
#[naked]
unsafe extern "C" fn trampoline() {
    asm!(
        "push rbp",             // 1. 保 callee-saved，同时对齐栈
        "mov rbp, rsp",
        "sub rsp, 16",          // 2. 调用前 sp 必须 16 字节对齐
        "call {probe}",         // 3. rax = ZLB_RETURN_ADDRESS
        "mov [rsp], rax",       // 4. 原返回地址落栈
        "call {hook}",          // 5. rax = handle, rdx = dlclose
        "mov rcx, [rsp]",       // 6. 取回原返回地址
        "add rsp, 16",
        "pop rbp",
        // v0.1-beta10-r3：入口是 ret 跳进来的，原返回槽已由 ret 弹出，
        // 这里再 add rsp,8 会多弹 8 字节把调用者栈顶带走（beta10-r2 的回归点）。
        "test rax, rax",
        "jz 2f",
        "test rdx, rdx",
        "jz 2f",
        "mov rdi, rax",         // 7. arg0 = handle
        "push rcx",             // 8. 压入真实返回地址：dlclose 的 ret 直接弹回 ZLB_RETURN_ADDRESS
        "jmp rdx",
        "2:",
        "jmp rcx",              // 9. 常驻路径：跳回真实返回地址
        probe = sym zlb_probe_ra,
        hook = sym after_specialize,
        options(noreturn)
    )
}

#[cfg(target_arch = "aarch64")]
#[naked]
unsafe extern "C" fn trampoline() {
    asm!(
        "stp x30, xzr, [sp, -0x10]!",  // 1. 占 16 字节并保持 16 字节栈对齐
        "bl {probe}",                  // 2. x0 = ZLB_RETURN_ADDRESS
        "str x0, [sp, #8]",            // 3. 返回地址落栈（bl 会覆盖 x0）
        "bl {hook}",                   // 4. x0 = handle, x1 = dlclose
        "ldr x30, [sp, #8]",           // 5. x30 = 真实返回地址（不能用 ldp 回填入口旧 LR）
        "add sp, sp, #0x10",           // 6. 抬栈，恢复等价 ret 状态
        "cbz x0, 2f",                  // 7. handle == 0 -> 常驻
        "cbz x1, 2f",                  // 8. dlclose == 0 -> 常驻
        "br x1",                       // 9. 尾调 dlclose(x0)，其 ret 弹回 x30
        "2:",
        "ret",                         // 10. 回到 x30（真实返回地址）
        probe = sym zlb_probe_ra,
        hook = sym after_specialize,
        options(noreturn)
    )
}

/// AArch32（armeabi-v7a）版本的 trampoline。
///
/// 与 aarch64 的差异：
///   * 返回地址取自 `ZLB_RETURN_ADDRESS`（经 `zlb_probe_ra` 读出），不依赖 LR——
///     hook 安装点未必用 `bl` 进入，LR 不可信；
///   * 跳回去用 `bx`（目标地址 bit0 带 Thumb 标志，`bx` 会自己切换指令集，
///     用 `mov pc, reg` 在 Thumb 下语义不同，不能替代）；
///   * `push {r4, lr}` 共 8 字节，保持 AAPCS 要求的 8 字节栈对齐。
#[cfg(target_arch = "arm")]
#[naked]
unsafe extern "C" fn trampoline() {
    asm!(
        "push {{r4, lr}}",      // 1. 保住 r4（callee-saved）并让栈 8 字节对齐
        "bl {probe}",           // 2. r0 = ZLB_RETURN_ADDRESS
        "mov r4, r0",           // 3. 返回地址暂存到 r4
        "bl {hook}",            // 4. r0 = handle, r1 = dlclose
        "mov r2, r4",           // 5. 取回原返回地址（r0/r1 要留给判定）
        "pop {{r4, lr}}",       // 6. 恢复现场（ lr 已被 bl 覆盖，不再使用）
        "cmp r0, #0",
        "beq 2f",
        "cmp r1, #0",
        "beq 2f",
        "mov lr, r2",           // 7. LR 设为原返回地址，尾调用 dlclose(r0)
        "bx r1",
        "2:",
        "bx r2",                // 8. 跳回去（自动处理 Thumb 位）
        probe = sym zlb_probe_ra,
        hook = sym after_specialize,
        options(noreturn)
    )
}
