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

static G_BRIDGE: LateInit<Box<dyn ApiBridge>> = LateInit::new();

static PID: Lazy<i32> = Lazy::new(|| unsafe { libc::getpid() });

pub trait ApiBridge: Send + Sync {
    fn on_dlopen(&self);
    fn on_specialize(&self, args: SpecializeArgs);
    fn after_specialize(&self);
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

extern "C" fn after_specialize() {
    debug!("[{}] after specialize", *PID);

    G_BRIDGE.after_specialize();
    
    // Todo: dlclose
}

#[cfg(target_arch = "x86_64")]
unsafe extern "C" fn trampoline() {
    asm!(
        "push {ra}",    // 1. backup return address
        "push 0",       // 2. keep stack aligned (*)
        "call {hook}",  // 3. call hook callback
        "pop rax",      // 4. (*) skip
        "pop rax",      // 5. restore return address
        "jmp rax",      // 6. jump out!
        hook = sym after_specialize,
        ra = in(reg) ZLB_RETURN_ADDRESS,
        options(nostack)
    )
}

#[cfg(target_arch = "aarch64")]
unsafe extern "C" fn trampoline() {
    asm!(
        "stp {ra}, xzr, [sp, -0x10]!",  // 1. backup return address
        "bl {hook}",                    // 2. call hook callback
        "ldp x30, xzr, [sp], 0x10",     // 3. restore return address
        "ret",                          // 4. jump out!
        hook = sym after_specialize,
        ra = in(reg) ZLB_RETURN_ADDRESS,
        options(nostack)
    )
}

/// AArch32（armeabi-v7a）版本的 trampoline。
///
/// 与 aarch64 的差异：
///   * 返回地址在 r14(lr)，必须先用 `push` 保住 —— `bl` 会立刻覆盖 lr；
///   * 跳回去用 `bx`（目标地址 bit0 带 Thumb 标志，`bx` 会自己切换指令集，
///     用 `mov pc, reg` 在 Thumb 下语义不同，不能替代）；
///   * 两次 push 共 8 字节，保持 AAPCS 要求的 8 字节栈对齐。
#[cfg(target_arch = "arm")]
unsafe extern "C" fn trampoline() {
    // 不能在 `push {{ra}}` 这种寄存器列表里插值（汇编器只认真实寄存器名），
    // 所以改成 "降栈 + str/ldr" 的显式存取，插值放在普通操作数位置上。
    asm!(
        "push {{r4, lr}}",      // 1. 保住 lr（r4 只为凑 8 字节对齐）
        "sub sp, sp, #4",       // 2.
        "str {ra}, [sp]",       // 3. 返回地址落栈（bl 之后寄存器不可信）
        "bl {hook}",            // 4. call hook callback
        "ldr {ra}, [sp]",       // 5. 取回
        "add sp, sp, #4",       // 6.
        "pop {{r4, lr}}",       // 7. 恢复现场
        "bx {ra}",              // 8. 跳回去（自动处理 Thumb 位）
        hook = sym after_specialize,
        ra = in(reg) ZLB_RETURN_ADDRESS,
        options(nostack)
    )
}
