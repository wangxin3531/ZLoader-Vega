#![feature(naked_functions)]

use std::arch::asm;
use std::cell::RefCell;
use std::env;
use std::sync::atomic::{AtomicI32, Ordering};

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
/// 或 libc.so!munmap(self_base, self_len) 完成自身完整回收并直接返回宿主返回地址
/// （零额外可执行页、零 execmem）。
#[no_mangle]
pub static mut ZLB_SELF_HANDLE: usize = 0;

#[no_mangle]
pub static mut ZLB_DLCLOSE_ADDR: usize = 0;

/// v0.2.0：boot 期配置的**唯一真源**。
///
/// 为什么收敛成一个结构：过去 loader 要按符号逐个 poke（自卸载句柄、dlclose、
/// 返回地址、主载荷开关、模块白名单、companion fd），一次注入 5~6 次
/// process_vm_writev，且每加一个字段就要多一次远程写。
/// 现在 zloader 只做一次 `find_symbol_addr("ZLB_BOOT_CFG")` + 一次批量写，
/// 库内消费者改读本结构字段，不再依赖各自的裸静态量。
///
/// 字段全部定长（u64/i32），32 位与 64 位进程共用同一份布局，
/// 避免 `usize` 在不同 ABI 下改变偏移。
#[repr(C)]
pub struct ZlbBootCfg {
    /// `ZLB_BOOT_CFG_MAGIC`，未写入时为 0
    pub magic: u32,
    /// `ZLB_BOOT_CFG_VERSION`，loader 版本演进时用于拒绝旧布局
    pub version: u32,
    /// SpecializeCommon 的返回地址（PAC 已剥离，纯虚拟地址）
    pub return_addr: u64,
    /// 本库 dlopen 句柄（自卸载用）
    pub self_handle: u64,
    /// libdl.so!dlclose 地址
    pub dlclose_addr: u64,
    /// elf_loader 为 `liblsposed_loader.so` 保留的连续虚拟映射起始地址。
    /// 系统 dlopen 路径或 system_server 恒为 0。
    pub self_base: u64,
    /// 上述私有映射的总字节数（页对齐）。
    pub self_len: u64,
    /// 目标进程 libc.so!munmap 地址；0 = 找不到，安全退回常驻。
    pub munmap_addr: u64,
    /// 匿名 socketpair 控制通道 fd，-1 = 未建立。
    /// v0.3.5：用 AtomicI32 收口跨 crate 的关闭竞争；关闭必须 swap(-1) 接管后再 close。
    pub companion_fd: AtomicI32,
    /// 1 = 需要加载主载荷（Vector-ZD / LSPosed）
    pub want_lsposed: i32,
    /// 1 = enabled_mods_buf 有效
    pub enabled_mods_set: i32,
    /// enabled_mods_buf 中有效字节数
    pub enabled_mods_len: u32,
    /// 已启用第三方模块清单（NUL 分隔文本）
    pub enabled_mods_buf: [u8; ZLB_BOOT_CFG_MODS_CAP],
}

pub const ZLB_BOOT_CFG_MAGIC: u32 = 0x5A4C_4232; // "ZLB2"
pub const ZLB_BOOT_CFG_VERSION: u32 = 2;
pub const ZLB_BOOT_CFG_MODS_CAP: usize = 4096;

/// 由 zloader 单批写入；`magic` 非 MAGIC 时所有消费者按"未配置"处理。
#[no_mangle]
pub static mut ZLB_BOOT_CFG: ZlbBootCfg = ZlbBootCfg {
    magic: 0,
    version: 0,
    return_addr: 0,
    self_handle: 0,
    dlclose_addr: 0,
    self_base: 0,
    self_len: 0,
    munmap_addr: 0,
    companion_fd: AtomicI32::new(-1),
    want_lsposed: 0,
    enabled_mods_set: 0,
    enabled_mods_len: 0,
    enabled_mods_buf: [0; ZLB_BOOT_CFG_MODS_CAP],
};

/// v0.3.5：跨 crate 关闭 companion fd 的唯一入口。
/// `swap(-1)` 原子接管所有权；只有拿到 >= 0 的调用者可以 close，从而消除
/// bridge / lsposed-loader 同时读 fd 再各自 close 的 ABA 竞态。
pub fn take_companion_fd() -> i32 {
    unsafe { ZLB_BOOT_CFG.companion_fd.swap(-1, Ordering::AcqRel) }
}

/// 只读探测，不接管所有权；用于需要判断“控制通道是否已建立”的路径。
pub fn companion_fd_value() -> i32 {
    unsafe { ZLB_BOOT_CFG.companion_fd.load(Ordering::Acquire) }
}

/// 与 `ZlbBootCfg` 布局严格对应的字段偏移。loader 侧手工组装字节时使用同一组
/// 数值（bin crate 不链接 bridge，无法直接复用常量，改为靠单测锁死）。
pub const CFG_OFF_MAGIC: usize = 0;
pub const CFG_OFF_VERSION: usize = 4;
pub const CFG_OFF_RETURN_ADDR: usize = 8;
pub const CFG_OFF_SELF_HANDLE: usize = 16;
pub const CFG_OFF_DLCLOSE_ADDR: usize = 24;
pub const CFG_OFF_SELF_BASE: usize = 32;
pub const CFG_OFF_SELF_LEN: usize = 40;
pub const CFG_OFF_MUNMAP_ADDR: usize = 48;
pub const CFG_OFF_COMPANION_FD: usize = 56;
pub const CFG_OFF_WANT_LSPOSED: usize = 60;
pub const CFG_OFF_MODS_SET: usize = 64;
pub const CFG_OFF_MODS_LEN: usize = 68;
pub const CFG_OFF_MODS_BUF: usize = 72;
pub const CFG_SIZE: usize = CFG_OFF_MODS_BUF + ZLB_BOOT_CFG_MODS_CAP;
/// v0.3.8：任务 4 明确不得改总长度；编译期双端同步钉死。
const _: () = assert!(CFG_SIZE == 72 + 4096);
const _: () = assert!(core::mem::size_of::<ZlbBootCfg>() == 72 + 4096);

impl Clone for ZlbBootCfg {
    fn clone(&self) -> Self {
        Self {
            magic: self.magic,
            version: self.version,
            return_addr: self.return_addr,
            self_handle: self.self_handle,
            dlclose_addr: self.dlclose_addr,
            self_base: self.self_base,
            self_len: self.self_len,
            munmap_addr: self.munmap_addr,
            companion_fd: AtomicI32::new(self.companion_fd.load(Ordering::Relaxed)),
            want_lsposed: self.want_lsposed,
            enabled_mods_set: self.enabled_mods_set,
            enabled_mods_len: self.enabled_mods_len,
            enabled_mods_buf: self.enabled_mods_buf,
        }
    }
}

impl ZlbBootCfg {
    /// 小端序列化。loader 用同一布局拼字节，一次 process_vm_writev 写进目标进程。
    pub fn to_le_bytes(&self) -> [u8; CFG_SIZE] {
        let mut b = [0u8; CFG_SIZE];
        b[CFG_OFF_MAGIC..CFG_OFF_MAGIC + 4].copy_from_slice(&self.magic.to_le_bytes());
        b[CFG_OFF_VERSION..CFG_OFF_VERSION + 4].copy_from_slice(&self.version.to_le_bytes());
        b[CFG_OFF_RETURN_ADDR..CFG_OFF_RETURN_ADDR + 8]
            .copy_from_slice(&self.return_addr.to_le_bytes());
        b[CFG_OFF_SELF_HANDLE..CFG_OFF_SELF_HANDLE + 8]
            .copy_from_slice(&self.self_handle.to_le_bytes());
        b[CFG_OFF_DLCLOSE_ADDR..CFG_OFF_DLCLOSE_ADDR + 8]
            .copy_from_slice(&self.dlclose_addr.to_le_bytes());
        b[CFG_OFF_SELF_BASE..CFG_OFF_SELF_BASE + 8]
            .copy_from_slice(&self.self_base.to_le_bytes());
        b[CFG_OFF_SELF_LEN..CFG_OFF_SELF_LEN + 8]
            .copy_from_slice(&self.self_len.to_le_bytes());
        b[CFG_OFF_MUNMAP_ADDR..CFG_OFF_MUNMAP_ADDR + 8]
            .copy_from_slice(&self.munmap_addr.to_le_bytes());
        b[CFG_OFF_COMPANION_FD..CFG_OFF_COMPANION_FD + 4]
            .copy_from_slice(&self.companion_fd.load(Ordering::Relaxed).to_le_bytes());
        b[CFG_OFF_WANT_LSPOSED..CFG_OFF_WANT_LSPOSED + 4]
            .copy_from_slice(&self.want_lsposed.to_le_bytes());
        b[CFG_OFF_MODS_SET..CFG_OFF_MODS_SET + 4]
            .copy_from_slice(&self.enabled_mods_set.to_le_bytes());
        b[CFG_OFF_MODS_LEN..CFG_OFF_MODS_LEN + 4]
            .copy_from_slice(&self.enabled_mods_len.to_le_bytes());
        b[CFG_OFF_MODS_BUF..].copy_from_slice(&self.enabled_mods_buf);
        b
    }

    /// 反序列化；magic/version 不合法时返回 None。
    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < CFG_SIZE {
            return None;
        }
        let rd_u32 = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().ok().unwrap());
        let rd_i32 = |o: usize| i32::from_le_bytes(b[o..o + 4].try_into().ok().unwrap());
        let rd_u64 = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().ok().unwrap());
        let magic = rd_u32(CFG_OFF_MAGIC);
        let version = rd_u32(CFG_OFF_VERSION);
        if magic != ZLB_BOOT_CFG_MAGIC || version > ZLB_BOOT_CFG_VERSION {
            return None;
        }
        let mut buf = [0u8; ZLB_BOOT_CFG_MODS_CAP];
        buf.copy_from_slice(&b[CFG_OFF_MODS_BUF..CFG_OFF_MODS_BUF + ZLB_BOOT_CFG_MODS_CAP]);
        Some(Self {
            magic,
            version,
            return_addr: rd_u64(CFG_OFF_RETURN_ADDR),
            self_handle: rd_u64(CFG_OFF_SELF_HANDLE),
            dlclose_addr: rd_u64(CFG_OFF_DLCLOSE_ADDR),
            self_base: rd_u64(CFG_OFF_SELF_BASE),
            self_len: rd_u64(CFG_OFF_SELF_LEN),
            munmap_addr: rd_u64(CFG_OFF_MUNMAP_ADDR),
            companion_fd: AtomicI32::new(rd_i32(CFG_OFF_COMPANION_FD)),
            want_lsposed: rd_i32(CFG_OFF_WANT_LSPOSED),
            enabled_mods_set: rd_i32(CFG_OFF_MODS_SET),
            enabled_mods_len: rd_u32(CFG_OFF_MODS_LEN),
            enabled_mods_buf: buf,
        })
    }
}

#[inline]
pub fn boot_cfg_ready() -> bool {
    unsafe { ZLB_BOOT_CFG.magic == ZLB_BOOT_CFG_MAGIC && ZLB_BOOT_CFG.version <= ZLB_BOOT_CFG_VERSION }
}

/// R15：SELinux 当前域是否仍为 zygote（与 ksud `xloader_launch` /
/// `xloader_bridge` 同口径：trim 末尾 NUL 与 ASCII 空白后看前缀）。
fn selinux_ctx_is_zygote(raw: &str) -> bool {
    raw.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace())
        .starts_with("u:r:zygote:")
}

/// R15：只有「系统/共享 UID + 当前仍在 zygote 域」才延迟到 setcontext hook。
///
/// - ZLoader-Vega eBPF tracepoint 轨：停在 setresuid 刚完成、进程仍在
///   `u:r:zygote:s0`，必须延迟到 selinux_android_setcontext 取真实包名；
/// - XLoader post-SetArgV0 Ready 轨：进程已脱离 zygote 域（shell/system_app/
///   radio 等），setcontext 早已执行完，若再 arm 死钩子会直接 return 0 让
///   `zlb_tp_after` 提前封口，导致 OP_FETCH_MODULES 永不触发；此时返回 false，
///   直接走同步 specialize/preAppSpecialize 路径；
/// - attr 读取失败（None）时保守返回 false，绝不挂死钩子。
fn should_defer_to_setcontext_hook(
    is_server: i32,
    uid: i32,
    attr_current: Option<&str>,
) -> bool {
    is_server == 0
        && (uid < 10000 || uid == 2000)
        && attr_current.map_or(false, selinux_ctx_is_zygote)
}

/// v0.2.0 tracepoint 档专用：合成一份 SpecializeArgs 并立即执行 pre。
///
/// 为什么需要合成：tracepoint 停在 setresuid 的 libc wrapper 返回点，
/// SpecializeCommon 的原始参数（x0..x7）已被 wrapper 覆盖，寄存器不可恢复；
/// 栈上也只能找到 art 内的历史残留，定位不到真实参数表。
///
/// 合成口径（与 zygote 路径对齐到模块实际会读的字段）：
///   env      = 当前线程 JNIEnv（拿不到则为空，模块按 null 保护）
///   uid/gid  = 真实 uid（tracepoint 返回后的 cred）
///   nice_name/datadir = 用 NewStringUTF 生成**真实 jstring**，模块可正常解引用
///   其余数组/布尔一律指向有效零值，避免模块解引用空指针
// FFI 入口由 loader 以有效 C 字符串/空指针调用，空指针在函数体内显式检查。
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn zlb_tp_specialize(
    uid: i32,
    gid: i32,
    pkg: *const std::ffi::c_char,
    datadir: *const std::ffi::c_char,
    is_server: i32,
    seinfo: *const std::ffi::c_char,
) -> i32 {
    unsafe {
        // Build 13：uid < 10000 的系统/共享 UID 进程（uid=1000 非 system_server、
        // 1001 com.android.phone、1027 NFC、2000 shell 等）不再用 packages.list
        // 首条匹配的包名硬猜 —— 同一个 uid 往往挂多个包，首条可能是
        // com.mediatek.ims 而不是 com.android.phone。统一延迟到
        // selinux_android_setcontext，用真实 pkgname 跑 preAppSpecialize。
        // 普通 App（u0_a*，uid >= 10000）仍走下面的同步 pre，零额外开销。
        //
        // R15：必须同时确认当前 SELinux 域仍是 u:r:zygote:。XLoader 的
        // post-SetArgV0 Ready 轨已脱离 zygote 域，setcontext 早跑完，此时再
        // arm 一次性 hook 只会挂死并提前封口 XIPC，导致 OP_FETCH_MODULES 不
        // 触发；已脱离/读不到 attr 时直接走下方同步 specialize 路径。
        let current_attr = std::fs::read_to_string("/proc/self/attr/current").ok();
        if should_defer_to_setcontext_hook(is_server, uid, current_attr.as_deref()) {
            if setcontext_hook::arm(uid, gid, datadir) {
                log::info!("[{}] tp: setcontext hook armed uid={uid} gid={gid}", *PID);
                return 0;
            }
            log::error!("[{}] tp: setcontext hook 安装失败，回退同步 pre", *PID);
        }

        let env = attach_env();
        if env.is_null() {
            // tracepoint 命中可能早于 JNI 就绪：没有 env 就 NewStringUTF 不了，
            // 也不能让模块拿 null env 去解引用。安全返回，由 loader 记日志并放弃本次注入。
            let name = if pkg.is_null() {
                "<null>".to_string()
            } else {
                std::ffi::CStr::from_ptr(pkg).to_string_lossy().into_owned()
            };
            log::error!("[{}] tp: JNIEnv 不可用，跳过注入 pkg={name}", *PID);
            return -1;
        }
        let nice = new_jstring(env, pkg);
        let data = new_jstring(env, datadir);
        // Build 11：uprobe 档一直带 se_info / instruction_set，tracepoint 档此前漏填，
        // 导致 hma_oss_zygisk / fuckgetpriority 在普通 App 上跳过核心分支。
        let se = if seinfo.is_null()
            || std::ffi::CStr::from_ptr(seinfo).to_bytes().is_empty()
        {
            std::ptr::null_mut()
        } else {
            new_jstring(env, seinfo)
        };
        #[cfg(target_pointer_width = "64")]
        let iset = new_jstring(env, b"arm64\0".as_ptr() as *const std::ffi::c_char);
        #[cfg(target_pointer_width = "32")]
        let iset = new_jstring(env, b"arm\0".as_ptr() as *const std::ffi::c_char);

        // 每个槽指向 8 字节零值；SpecializeArgs::from 只读这些指针指向的内容，
        // 因此"指向有效内存但值为 0"就是最安全的空参数。
        let mut vals: [u64; 22] = [0; 22];
        vals[0] = env as u64;
        vals[1] = uid as u64;
        vals[2] = gid as u64;
        let gids = new_int_array_from(env, &current_process_groups());
        vals[3] = gids as u64;
        vals[10] = se as u64;
        vals[11] = nice as u64;
        vals[12] = (is_server != 0) as u64;
        vals[14] = iset as u64;
        vals[15] = data as u64;

        // Build5 P0：直接传扁平值数组首地址。
        // 历史 bug：slots[i] 存的是 &vals[i]，SpecializeArgs 按"槽里就是值"读，
        // 于是 env 变成栈地址（解引用即 SIGSEGV）、is_system_server 读栈地址最低字节
        // 把普通 App 误判成 system_server，lock.args 还会缓存悬空栈指针。
        #[cfg(target_pointer_width = "64")]
        let args = SpecializeArgs::from(vals.as_mut_ptr());

        // 32 位：AArch32 每个字段一个 4 字节槽、jlong 占两槽，
        // 按 SLOT32_20 / SLOT32_22 铺平到 25 槽后再解析。
        #[cfg(target_pointer_width = "32")]
        let mut flat = [0u32; 25];
        #[cfg(target_pointer_width = "32")]
        {
            let sdk = common::zygote::sdk_version();
            let (tbl, f_nice, f_server, f_data, f_se, f_iset): (
                &[usize], usize, usize, usize, usize, usize,
            ) = if sdk >= 35 {
                (&common::zygote::SLOT32_22, 11, 12, 15, 10, 14)
            } else {
                (&common::zygote::SLOT32_20, 10, 11, 14, 9, 13)
            };
            flat[tbl[0]] = env as u32;
            flat[tbl[1]] = uid as u32;
            flat[tbl[2]] = gid as u32;
            flat[tbl[3]] = gids as u32;
            flat[tbl[f_se]] = se as u32;
            flat[tbl[f_nice]] = nice as u32;
            flat[tbl[f_server]] = (is_server != 0) as u32;
            flat[tbl[f_data]] = data as u32;
            flat[tbl[f_iset]] = iset as u32;
        }
        #[cfg(target_pointer_width = "32")]
        let args = SpecializeArgs::from(flat.as_mut_ptr() as *mut u64);

        stash_tp_local_refs(
            env,
            [
                nice as jni_sys::jobject,
                data as jni_sys::jobject,
                se as jni_sys::jobject,
                iset as jni_sys::jobject,
                gids as jni_sys::jobject,
            ],
        );
        G_BRIDGE.on_specialize(args);
    }
    0
}

/// R12：为 uid>0 的 Zygote 子进程（cmdline 仍为 zygote64/zygote/<pre-initialized>，
/// SetArgV0 尚未执行）挂一次性 `selinux_android_setcontext` GOT 钩子。
///
/// `call_after != 0` 时钩子在调用原 setcontext 后通过 `G_BRIDGE.after_specialize()`
/// 完成 post 并封口控制通道。`datadir` 允许为 null（延迟到真实 pkgname 解析）。
/// 返回 1 成功，0 失败。
// FFI 入口由 loader 传入可能为 null 的 datadir，空指针在 setcontext_hook 内检查。
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn zlb_tp_arm_setcontext(
    uid: i32,
    gid: i32,
    datadir: *const std::ffi::c_char,
    call_after: i32,
) -> i32 {
    unsafe {
        let call_after = call_after != 0;
        if setcontext_hook::arm_with_after(uid, gid, datadir, call_after) {
            log::info!(
                "[{}] tp: setcontext hook armed uid={uid} gid={gid} call_after={call_after}",
                *PID
            );
            1
        } else {
            log::error!(
                "[{}] tp: setcontext hook 安装失败 uid={uid} gid={gid} call_after={call_after}",
                *PID
            );
            0
        }
    }
}

/// v0.2.0 tracepoint 档：注入后立即执行 post。
///
/// 不做 dlclose：自卸载要求尾调（trampoline 的 `br`/`bx`/`jmp`），普通栈帧里调
/// dlclose/munmap 会在返回时落到已卸载的指令上。tracepoint 档因此常驻，内存代价
/// 是一个载荷映像。
#[no_mangle]
pub extern "C" fn zlb_tp_after() -> i32 {
    let unload = G_BRIDGE.after_specialize();
    // v0.3.5：post 回调全部结束后才释放 pre 阶段合成的 5 个 JNI 局部引用；
    // 提前释放会让模块 post 读到悬空 jstring/jintArray。
    release_tp_local_refs();
    if unload {
        // 1 = 允许卸载。本函数返回后，loader 会在 ptrace 外部用 dlclose(self_handle)
        // 完成卸载；此时 PC 已不在被卸载库内，不需要 trampoline 尾调。
        return 1;
    }
    // 0 = 需常驻：把匿名 companion fd 关掉，避免长期占着 socket 对端。
    unsafe {
        let fd = ZLB_BOOT_CFG.companion_fd.swap(-1, Ordering::AcqRel);
        if fd >= 0 {
            libc::close(fd);
            log::debug!("[{}] tp: resident, companion fd {fd} closed", *PID);
        }
    }
    0
}

unsafe fn new_jstring(env: *mut jni_sys::JNIEnv, s: *const std::ffi::c_char) -> jni_sys::jstring {
    if env.is_null() || s.is_null() {
        return std::ptr::null_mut();
    }
    // env 是 JNIEnv*（二级）：先解一层拿函数表，再把**真实 env** 传给方法。
    // 直接把 env 当函数表会让 v1_1 落在 JNIEnv 指针值上 → 调 0x0。
    let table = *env;
    if table.is_null() {
        return std::ptr::null_mut();
    }
    // jni-sys 0.4 把函数表按版本分层：NewStringUTF 属于 v1_1
    let out = ((*table).v1_1.NewStringUTF)(env, s);
    if clear_pending_exception(env) {
        std::ptr::null_mut()
    } else {
        out
    }
}

/// 空 `int[]`：给 `SpecializeArgs.gids` 这类数组字段一个非空、长度 0 的合法对象。
///
/// 第三方模块常直接对 `args->gids` 调 `GetArrayLength`，传 null 会让 ART 抛
/// `java_array == null in call to GetArrayLength` 并整进程 abort。
unsafe fn new_empty_int_array(env: *mut jni_sys::JNIEnv) -> jni_sys::jintArray {
    if env.is_null() {
        return std::ptr::null_mut();
    }
    let table = *env;
    if table.is_null() {
        return std::ptr::null_mut();
    }
    let out = ((*table).v1_1.NewIntArray)(env, 0);
    if clear_pending_exception(env) {
        std::ptr::null_mut()
    } else {
        out
    }
}

/// v0.3.8：从真实 GID 列表构造 `int[]`。空列表直接复用空数组路径。
unsafe fn new_int_array_from(
    env: *mut jni_sys::JNIEnv,
    values: &[i32],
) -> jni_sys::jintArray {
    if values.is_empty() {
        return new_empty_int_array(env);
    }
    if env.is_null() {
        return std::ptr::null_mut();
    }
    let table = *env;
    if table.is_null() {
        return std::ptr::null_mut();
    }
    let len = values.len() as jni_sys::jsize;
    let out = ((*table).v1_1.NewIntArray)(env, len);
    if out.is_null() {
        let _ = clear_pending_exception(env);
        return std::ptr::null_mut();
    }
    ((*table).v1_1.SetIntArrayRegion)(env, out, 0, len, values.as_ptr());
    if clear_pending_exception(env) {
        std::ptr::null_mut()
    } else {
        out
    }
}

/// 解析 `/proc/self/status` 的 `Groups:` 行。解析失败/为空返回空列表，
/// 调用方回退空 `jintArray`；不 panic，不读越界。
pub fn parse_groups_line(status: &str) -> Vec<i32> {
    let Some(rest) = status.lines().find_map(|line| line.strip_prefix("Groups:")) else {
        return Vec::new();
    };
    rest.split_whitespace()
        .filter_map(|s| s.parse::<i32>().ok())
        .filter(|g| *g >= 0)
        .collect()
}

fn current_process_groups() -> Vec<i32> {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    parse_groups_line(&status)
}

/// v0.3.5：JNI 调用后必须消费 pending exception。模块拿到的空句柄比带着
/// 未处理异常继续跑更安全；异常状态若不清，下一次 JNI 调用会直接失败。
unsafe fn clear_pending_exception(env: *mut jni_sys::JNIEnv) -> bool {
    if env.is_null() {
        return false;
    }
    let table = *env;
    if table.is_null() {
        return false;
    }
    if ((*table).v1_2.ExceptionCheck)(env) {
        ((*table).v1_1.ExceptionClear)(env);
        true
    } else {
        false
    }
}

thread_local! {
    /// v0.3.5：tracepoint pre 创建的 5 个 JNI 局部引用必须活到 post 回调结束，
    /// 由同一线程统一释放。线程本地避免多进程/多线程并发覆盖。
    static TP_LOCAL_REFS: RefCell<Option<(*mut jni_sys::JNIEnv, [jni_sys::jobject; 5])>> =
        const { RefCell::new(None) };
}

fn stash_tp_local_refs(env: *mut jni_sys::JNIEnv, refs: [jni_sys::jobject; 5]) {
    TP_LOCAL_REFS.with(|slot| {
        *slot.borrow_mut() = Some((env, refs));
    });
}

fn release_tp_local_refs() {
    let Some((env, refs)) = TP_LOCAL_REFS.with(|slot| slot.borrow_mut().take()) else {
        return;
    };
    if env.is_null() {
        return;
    }
    unsafe {
        let table = *env;
        if table.is_null() {
            return;
        }
        for obj in refs {
            if !obj.is_null() {
                ((*table).v1_1.DeleteLocalRef)(env, obj);
            }
        }
    }
}

static G_BRIDGE: LateInit<Box<dyn ApiBridge>> = LateInit::new();

static PID: Lazy<i32> = Lazy::new(|| unsafe { libc::getpid() });

pub trait ApiBridge: Send + Sync {
    fn on_dlopen(&self);
    fn on_specialize(&self, args: SpecializeArgs);
    /// 返回 true 表示本进程不再需要任何常驻模块，允许 trampoline 尾调用
    /// dlclose/munmap 回收桥接库。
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


/// 从 `JavaVM*` 取当前线程的 `JNIEnv*`。
///
/// 全程走 `jni_sys` 的强类型虚表字段，**禁止**任何 `*vtbl.add(N)` 手算下标：
/// JNIInvokeInterface 只有 **3 个 reserved**（`[3]` DestroyJavaVM、
/// `[4]` AttachCurrentThread、`[5]` DetachCurrentThread、`[6]` GetEnv）。
/// Build5 按"4 个 reserved"数到 `[5]`，在 zygote 子进程主线程上误调了
/// DetachCurrentThread → ART LOG(FATAL) → SIGABRT @ libc。
unsafe fn env_from_vm(vm: *mut std::ffi::c_void) -> *mut jni_sys::JNIEnv {
    let vm = vm as *mut jni_sys::JavaVM;
    if vm.is_null() {
        return std::ptr::null_mut();
    }
    let table = *vm;
    if table.is_null() {
        return std::ptr::null_mut();
    }

    let mut env_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    // zygote 子进程主线程本身已附着到 ART：GetEnv 零副作用且最快。
    // 只有真的 EDETACHED 才回退 AttachCurrentThread。
    // jni-sys 0.4 把字段分层：v1_1 含 reserved/Destroy/Attach/Detach，v1_2 起才有 GetEnv。
    let rc = ((*table).v1_2.GetEnv)(vm, &mut env_ptr, jni_sys::JNI_VERSION_1_6);
    if rc == jni_sys::JNI_EDETACHED {
        let _ = ((*table).v1_1.AttachCurrentThread)(vm, &mut env_ptr, std::ptr::null_mut());
    }
    if env_ptr.is_null() {
        return std::ptr::null_mut();
    }
    env_ptr as *mut jni_sys::JNIEnv
}

/// 取当前线程可用的 JNIEnv：先拿 JavaVM，再按强类型虚表取 env。
unsafe fn attach_env() -> *mut jni_sys::JNIEnv {
    type GetVMsFn = unsafe extern "system" fn(*mut *mut std::ffi::c_void, i32, *mut i32) -> i32;

    let sym = libc::dlsym(libc::RTLD_DEFAULT, b"JNI_GetCreatedJavaVMs\0".as_ptr() as *const _);
    if sym.is_null() {
        return std::ptr::null_mut();
    }
    let get_vms: GetVMsFn = std::mem::transmute(sym);

    let mut vm: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut n: i32 = 0;
    if get_vms(&mut vm, 1, &mut n) != 0 || vm.is_null() {
        return std::ptr::null_mut();
    }

    env_from_vm(vm)
}

// 【已移除】schedule_deferred_entry：曾在 system_server 内延迟重入模块入口，
// 实测会让 system_server 崩溃并导致反复重启。**不要恢复**。
// 相关的 attach_env 保留下来仅供以后参考，不再被调用。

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
        // 与 attach_env 同一套强类型路径：GetEnv 优先、EDETACHED 才 Attach。
        // 旧实现按"4 个 reserved"数到 index 7，同样会误调 DetachCurrentThread。
        env = unsafe { env_from_vm(vm) } as jni_sys::JNIEnv;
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
    // 宿主单测二进制没有 lsposed-loader 的 bridge_main / G_BRIDGE 注册；
    // 构造器直接跳过，避免测试进程在 main 之前 abort。
    #[cfg(test)]
    return;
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

/// v0.3.0：trampoline 的卸载计划。`after_specialize` 通过显式出参写回，
/// 避免 3 字段结构体返回值在不同 ABI 下的寄存器/隐藏指针差异。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnloadPlan {
    /// dlclose 或 munmap 地址；0 表示常驻
    pub fn_addr: usize,
    /// handle 或 self_base
    pub arg0: usize,
    /// dlclose 路径为 0，munmap 路径为 self_len
    pub arg1: usize,
}

/// 纯决策函数：供 `after_specialize` 与宿主单测共用。
///
/// 优先级：
///   1. 系统 dlopen 句柄可用 -> `dlclose(self_handle)`；
///   2. elf_loader 私有映射完整 -> `munmap(self_base, self_len)`；
///   3. 任一必要参数缺失 -> 全 0，安全常驻。
pub fn plan_self_unload(cfg: &ZlbBootCfg, should_unload: bool) -> UnloadPlan {
    if !should_unload {
        return UnloadPlan::default();
    }
    let handle = cfg.self_handle as usize;
    let dlclose = cfg.dlclose_addr as usize;
    if handle != 0 && dlclose != 0 {
        return UnloadPlan { fn_addr: dlclose, arg0: handle, arg1: 0 };
    }
    let base = cfg.self_base as usize;
    let len = cfg.self_len as usize;
    let munmap = cfg.munmap_addr as usize;
    if base != 0 && len != 0 && munmap != 0 {
        return UnloadPlan { fn_addr: munmap, arg0: base, arg1: len };
    }
    UnloadPlan::default()
}

const NO_SELF_UNLOAD_FLAG: &str = "/dev/zloader-lsposed/no_self_unload.flag";

extern "C" fn after_specialize(out: *mut UnloadPlan) {
    debug!("[{}] after specialize", *PID);

    let should_unload = G_BRIDGE.after_specialize();
    // v0.3.6：trampoline 的 after_specialize 结束路径与 zlb_tp_after 一样释放
    // pre 阶段合成的 5 个 JNI 局部引用；否则该进程会一直持有悬空 LocalRef。
    release_tp_local_refs();
    // p10 收口：trampoline 主路径也做兜底关闭。无论 should_unload 真/假，
    // post 回调结束后都不再允许 connectCompanion，fd 必须归零。
    unsafe {
        let fd = ZLB_BOOT_CFG.companion_fd.swap(-1, Ordering::AcqRel);
        if fd >= 0 {
            libc::close(fd);
            log::debug!("[{}] companion fd {} closed (trampoline)", *PID, fd);
        }
    }
    if out.is_null() {
        return;
    }
    unsafe { std::ptr::write(out, UnloadPlan::default()); }
    if !should_unload || std::path::Path::new(NO_SELF_UNLOAD_FLAG).exists() {
        return;
    }
    let plan = unsafe { plan_self_unload(&*std::ptr::addr_of!(ZLB_BOOT_CFG), true) };
    unsafe { std::ptr::write(out, plan); }
}

/// 把 `ZLB_RETURN_ADDRESS` 的值取出来的辅助入口。
///
/// trampoline 是 naked 函数，编译器不允许在函数体内使用寄存器操作数，
/// 因此无法直接读取该静态槽位；改为 `bl` 进这个普通函数由编译器完成寻址，
/// 避免在汇编里手写 GOT / PC 相对重定位。
#[no_mangle]
pub extern "C" fn zlb_probe_ra() -> usize {
    unsafe { ZLB_BOOT_CFG.return_addr as usize }
}

#[cfg(target_arch = "x86_64")]
#[naked]
unsafe extern "C" fn trampoline() {
    asm!(
        "push rbp",             // 1. 保 callee-saved，同时对齐栈
        "mov rbp, rsp",
        "sub rsp, 32",          // 2. [rsp+0..24] UnloadPlan，[rsp+24] 返回地址
        "call {probe}",         // 3. rax = ZLB_RETURN_ADDRESS
        "mov [rsp+24], rax",    // 4. 原返回地址落栈
        "mov rdi, rsp",         // 5. out = UnloadPlan*
        "call {hook}",          // 6. after_specialize(out)
        "mov rax, [rsp]",       // 7. rax = fn_addr
        "mov rdi, [rsp+8]",     // 8. rdi = arg0
        "mov rsi, [rsp+16]",    // 9. rsi = arg1
        "mov rcx, [rsp+24]",    // 10. rcx = 原返回地址
        "add rsp, 32",
        "pop rbp",
        "test rax, rax",
        "jz 2f",
        "push rcx",             // 11. 压入真实返回地址：尾调函数的 ret 直接返回宿主
        "jmp rax",
        "2:",
        "jmp rcx",              // 12. 常驻路径：跳回真实返回地址
        probe = sym zlb_probe_ra,
        hook = sym after_specialize,
        options(noreturn)
    )
}

#[cfg(target_arch = "aarch64")]
#[naked]
unsafe extern "C" fn trampoline() {
    asm!(
        "hint #34",                    // 0. bti c：允许 blr 间接调用落点
        "sub sp, sp, #0x30",           // 1. 48 字节：plan[0..24]，返回地址[24]
        "bl {probe}",                  // 2. x0 = ZLB_RETURN_ADDRESS
        "str x0, [sp, #24]",           // 3. 返回地址落栈
        "mov x0, sp",                  // 4. out = UnloadPlan*
        "bl {hook}",                   // 5. after_specialize(out)
        "ldr x16, [sp, #0]",           // 6. x16 = fn_addr
        "ldr x0, [sp, #8]",            // 7. x0 = arg0
        "ldr x1, [sp, #16]",           // 8. x1 = arg1
        "ldr x30, [sp, #24]",          // 9. x30 = 真实返回地址
        "add sp, sp, #0x30",           // 10. 抬栈，恢复等价 ret 状态
        "cbz x16, 2f",                 // 11. fn_addr == 0 -> 常驻
        "br x16",                      // 12. 尾调 dlclose/munmap；其 ret 弹回 x30
        "2:",
        "ret",                         // 13. 回到 x30（真实返回地址）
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
///   * `push {r4, lr}` + 16 字节 plan 区共 24 字节，保持 AAPCS 要求的 8 字节栈对齐。
#[cfg(target_arch = "arm")]
#[naked]
unsafe extern "C" fn trampoline() {
    asm!(
        "push {{r4, lr}}",       // 1. 保住 r4（callee-saved）并让栈 8 字节对齐
        "sub sp, sp, #16",       // 2. [sp+0..12] UnloadPlan
        "bl {probe}",            // 3. r0 = ZLB_RETURN_ADDRESS
        "mov r4, r0",            // 4. 返回地址暂存到 r4
        "mov r0, sp",            // 5. out = UnloadPlan*
        "bl {hook}",             // 6. after_specialize(out)
        "ldr r3, [sp, #0]",      // 7. r3 = fn_addr
        "ldr r0, [sp, #4]",      // 8. r0 = arg0
        "ldr r1, [sp, #8]",      // 9. r1 = arg1
        "add sp, sp, #16",       // 10. 抬栈
        "mov r2, r4",            // 11. r2 = 原返回地址
        "pop {{r4, lr}}",        // 12. 恢复现场
        "cmp r3, #0",
        "beq 2f",                // 13. fn_addr == 0 -> 常驻
        "mov lr, r2",            // 14. LR 设为原返回地址，尾调 dlclose/munmap
        "bx r3",
        "2:",
        "bx r2",                 // 15. 跳回去（自动处理 Thumb 位）
        probe = sym zlb_probe_ra,
        hook = sym after_specialize,
        options(noreturn)
    )
}

// ============================================================================
// Build 9：uid == 2000 寄生管理器的 selinux_android_setcontext 一次性 GOT 拦截
//
// Vector-ZD 管理器由 app_process 以 uid 2000 起进程，Zygote 在 setresuid 停点
// 只能按 uid 反查出 com.android.shell；真正包名（org.matrix.vector.manager）只
// 出现在 SpecializeCommon 调 selinux_android_setcontext(uid, false, seinfo, pkgname)
// 的参数里。直接放行会让 SELinux 按 shell 的 seinfo 去查 manager 的包名 → setcon
// 失败 → Zygote LOG(FATAL) → 黑屏。
//
// 这里只改 libandroid_runtime.so 的 .got.plt 数据槽（不碰可执行代码页），且只在
// uid == 2000 && !is_server 时安装一次；钩子进入即还原原槽，保证单次生效。
// ============================================================================

#[cfg(target_pointer_width = "64")]
mod setcontext_hook {
    use std::ffi::{c_char, c_void, CStr, CString};

    use common::zygote::SpecializeArgs;
    use super::{attach_env, current_process_groups, new_int_array_from, new_jstring, G_BRIDGE, PID};

    type OrigSetcontext = unsafe extern "C" fn(u32, u8, *const c_char, *const c_char) -> i32;

    #[repr(C)]
    struct Elf64Rela {
        r_offset: u64,
        r_info: u64,
        r_addend: i64,
    }

    #[repr(C)]
    struct Elf64Sym {
        st_name: u32,
        st_info: u8,
        st_other: u8,
        st_shndx: u16,
        st_value: u64,
        st_size: u64,
    }

    const DT_NULL: u64 = 0;
    const DT_PLTRELSZ: u64 = 2;
    const DT_STRTAB: u64 = 5;
    const DT_SYMTAB: u64 = 6;
    const DT_STRSZ: u64 = 10;
    const PF_R: u32 = 4;
    const DT_RELA: u64 = 7;
    const DT_RELASZ: u64 = 8;
    const DT_JMPREL: u64 = 23;
    const R_AARCH64_JUMP_SLOT: u32 = 1026;
    const R_AARCH64_GLOB_DAT: u32 = 1025;

    /// 按 strtab 上限读取符号名；不调用裸 C 字符串解引用，也不触发 libc `strlen`。
    fn bounded_strtab(strtab: usize, str_size: usize, off: usize) -> Option<&'static str> {
        if strtab == 0 || off >= str_size {
            return None;
        }
        let start = strtab.checked_add(off)?;
        let remain = str_size - off;
        let bytes = unsafe { std::slice::from_raw_parts(start as *const u8, remain) };
        let nul = bytes.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&bytes[..nul]).ok()
    }

    /// R18（P0-3）：延迟到 `ProcessState::startThreadPool()` 的一次性后置阶段
    /// 所钩的导出符号（RMX5060 `/system/bin/app_process64` 实测导出，返回 void、
    /// 单参数 `this`，零 AArch64 `x8`/sret 风险）。
    pub(crate) const POST_SPECIALIZE_SYMBOL: &str =
        "_ZN7android12ProcessState15startThreadPoolEv";

    /// R18：`dl_iterate_phdr` 回调与宿主单测共用的目标镜像判定纯函数。
    ///
    /// 主可执行镜像 `app_process64` 的 `dlpi_name` 可能为空串，因此按
    /// `app_process64` 查找时允许空串或包含 `app_process`；其它共享库
    /// （如 `libandroid_runtime.so`）必须非空且包含 `lib_substr`。
    pub(crate) fn matches_got_target(dlpi_name: &str, lib_substr: &str) -> bool {
        if lib_substr == "app_process64" {
            dlpi_name.is_empty() || dlpi_name.contains("app_process")
        } else {
            !dlpi_name.is_empty() && dlpi_name.contains(lib_substr)
        }
    }

    #[cfg(target_os = "android")]
    extern "C" {
        fn __android_log_write(
            prio: libc::c_int,
            tag: *const c_char,
            text: *const c_char,
        ) -> libc::c_int;
    }

    #[cfg(target_os = "android")]
    const ANDROID_LOG_INFO: libc::c_int = 4;

    /// R20（P0-2）：把日志正文中的 NUL 替换为空格并保证永不返回空串，
    /// 防止 `CString::new` 失败丢日志，也保证传给 liblog 的文本安全。
    pub(super) fn sanitize_log_text(msg: &str) -> String {
        let mut out = String::with_capacity(msg.len().max(1));
        for ch in msg.chars() {
            if ch == '\0' {
                out.push(' ');
            } else {
                out.push(ch);
            }
        }
        if out.is_empty() {
            out.push(' ');
        }
        out
    }

    /// R20（P0-3）：读取当前线程 SELinux 域（`/proc/self/attr/current`），
    /// 去掉尾部 NUL 与空白；失败返回 `"<err>"`。全程保存/恢复 errno。
    fn read_self_attr_current() -> String {
        unsafe {
            let saved = *errno_ptr();
            let ctx = match std::fs::read("/proc/self/attr/current") {
                Ok(bytes) => {
                    let s = String::from_utf8_lossy(&bytes);
                    s.trim_end_matches(|c: char| c == '\0' || c.is_whitespace())
                        .to_string()
                }
                Err(_) => "<err>".to_string(),
            };
            *errno_ptr() = saved;
            ctx
        }
    }

    /// R19（P0-2）/ R20（P0-2）：把早捕关键节点写入
    /// `/data/system/zloader_api.log`（回退 `/data/local/tmp/zloader_api.log`），
    /// 同时经 Android liblog 以 tag `KernelSU`（prio=4）输出到 logcat，供
    /// `u:r:zygote:s0` / `u:r:system_server_startup:s0` 等无法写文件的过渡域
    /// 仍可观测；写入前后保存/恢复 errno，绝不让失败或 libc 调用污染调用方 errno。
    unsafe fn trace_api(msg: &str) {
        let saved = *errno_ptr();
        let clean = sanitize_log_text(msg);
        super::trace_zygote(&clean);
        #[cfg(target_os = "android")]
        {
            let line = format!("[xloader-tp] [pid={}] {clean}", *PID);
            if let Ok(c_line) = CString::new(line) {
                let tag = b"KernelSU\0";
                let _ = __android_log_write(
                    ANDROID_LOG_INFO,
                    tag.as_ptr() as *const c_char,
                    c_line.as_ptr(),
                );
            }
        }
        *errno_ptr() = saved;
    }

    /// 已定位的 GOT 槽与原始函数地址。
    static mut GOT_SLOT: usize = 0;
    static mut ORIG_FN: usize = 0;
    static mut ARMED: bool = false;
    /// 传给 preAppSpecialize 的 gid 与 datadir（datadir 用泄漏的 CString，进程内只泄漏一次）。
    static mut CTX_GID: i32 = 0;
    static mut CTX_DATADIR: *const c_char = std::ptr::null();
    /// 目标进程的 uid（arm 时传入）。uid==2000 才需要把 pkgname 回落成 shell。
    static mut TARGET_UID: i32 = 0;
    /// R12：setcontext 返回后是否调用 `G_BRIDGE.after_specialize()` 收尾并封口控制通道。
    static mut CALL_AFTER: bool = false;
    /// R18（P0-3）：延迟到 `ProcessState::startThreadPool` 的一次性 GOT 槽/原函数。
    static mut POST_GOT_SLOT: usize = 0;
    static mut POST_ORIG_FN: usize = 0;
    static mut POST_ARMED: bool = false;
    /// R18（P0-4）：提升为 GlobalRef 的 5 个 JNI 对象（nice/se/data/gids/iset），
    /// 跨 `SpecializeCommon` 的 JNI 帧保活到 post 阶段执行完毕再逐个释放。
    const DEFERRED_GLOBAL_REF_COUNT: usize = 5;
    static mut DEFERRED_GLOBAL_REFS: [jni_sys::jobject; DEFERRED_GLOBAL_REF_COUNT] =
        [std::ptr::null_mut(); DEFERRED_GLOBAL_REF_COUNT];

    struct FindGot {
        lib_substr: &'static str,
        symbol: &'static str,
        slot: usize,
        orig: usize,
    }

    /// 在目标库里按符号名找第一条 JUMP_SLOT / GLOB_DAT 的 GOT 槽。
    unsafe extern "C" fn find_got_cb(
        info: *mut libc::dl_phdr_info,
        _size: usize,
        data: *mut c_void,
    ) -> i32 {
        if info.is_null() || data.is_null() {
            return 0;
        }
        let st = &mut *(data as *mut FindGot);
        if st.slot != 0 {
            return 1;
        }
        let info = &*info;

        let name = if info.dlpi_name.is_null() {
            String::new()
        } else {
            CStr::from_ptr(info.dlpi_name).to_string_lossy().into_owned()
        };
        let lib = st.lib_substr;
        let want = st.symbol;
        if !matches_got_target(&name, lib) {
            return 0;
        }

        let base = info.dlpi_addr as usize;
        let phdr = info.dlpi_phdr;
        let phnum = info.dlpi_phnum as usize;
        if phdr.is_null() || phnum == 0 {
            return 0;
        }

        let mut segs: Vec<(usize, usize)> = Vec::new();
        let mut dynamic = 0usize;
        let mut dynamic_sz = 0usize;
        for i in 0..phnum {
            let ph = &*phdr.add(i);
            if ph.p_type == libc::PT_LOAD && ph.p_flags & PF_R != 0 {
                let start = base.wrapping_add(ph.p_vaddr as usize);
                if let Some(end) = start.checked_add(ph.p_memsz as usize) {
                    if end > start {
                        segs.push((start, end));
                    }
                }
            }
            if ph.p_type == libc::PT_DYNAMIC {
                dynamic = base.wrapping_add(ph.p_vaddr as usize);
                dynamic_sz = ph.p_memsz as usize;
            }
        }
        let in_loaded_seg = |addr: usize, len: usize| -> bool {
            let Some(end) = addr.checked_add(len) else { return false };
            segs.iter().any(|&(s, e)| addr >= s && end <= e)
        };
        if dynamic == 0 || dynamic_sz < 16 || !in_loaded_seg(dynamic, 16) {
            return 0;
        }

        let (mut symtab, mut strtab, mut jmprel, mut pltrelsz, mut rela, mut relasz, mut strsz) =
            (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
        let dyn_entries = dynamic_sz / 16;
        for i in 0..dyn_entries {
            let Some(addr) = dynamic.checked_add(i * 16) else { break };
            if !in_loaded_seg(addr, 16) {
                break;
            }
            let tag = *(addr as *const u64);
            let val = *((addr + 8) as *const u64);
            if tag == DT_NULL {
                break;
            }
            match tag {
                DT_SYMTAB => symtab = val as usize,
                DT_STRTAB => strtab = val as usize,
                DT_STRSZ => strsz = val as usize,
                DT_JMPREL => jmprel = val as usize,
                DT_PLTRELSZ => pltrelsz = val as usize,
                DT_RELA => rela = val as usize,
                DT_RELASZ => relasz = val as usize,
                _ => {}
            }
        }

        let fix = |v: usize| -> usize {
            if v == 0 {
                0
            } else if v < base {
                base.wrapping_add(v)
            } else {
                v
            }
        };
        let symtab = fix(symtab);
        let strtab = fix(strtab);
        let jmprel = fix(jmprel);
        let rela = fix(rela);
        let sym_size = std::mem::size_of::<Elf64Sym>();
        if symtab == 0 || strtab == 0
            || !in_loaded_seg(symtab, sym_size)
            || !in_loaded_seg(strtab, 1)
        {
            return 0;
        }
        let str_remain = segs.iter()
            .find(|&&(s, e)| strtab >= s && strtab < e)
            .map(|&(_s, e)| e - strtab)
            .unwrap_or(0);
        let str_limit = if strsz != 0 { strsz.min(str_remain) } else { str_remain.min(4096) };
        if str_limit == 0 {
            return 0;
        }

        for (table, size) in [(jmprel, pltrelsz), (rela, relasz)] {
            if table == 0 || size == 0 || !in_loaded_seg(table, size) {
                continue;
            }
            let count = size / std::mem::size_of::<Elf64Rela>();
            for i in 0..count {
                let Some(addr) = table.checked_add(i * std::mem::size_of::<Elf64Rela>()) else { break };
                if !in_loaded_seg(addr, std::mem::size_of::<Elf64Rela>()) {
                    break;
                }
                let r = &*(addr as *const Elf64Rela);
                let rtype = (r.r_info & 0xffff_ffff) as u32;
                if rtype != R_AARCH64_JUMP_SLOT && rtype != R_AARCH64_GLOB_DAT {
                    continue;
                }
                let sym_idx = (r.r_info >> 32) as usize;
                if sym_idx == 0 {
                    continue;
                }
                let Some(sym_addr) = sym_idx.checked_mul(sym_size).and_then(|x| symtab.checked_add(x)) else {
                    continue;
                };
                if !in_loaded_seg(sym_addr, sym_size) {
                    continue;
                }
                let sym = &*(sym_addr as *const Elf64Sym);
                if sym.st_name == 0 {
                    continue;
                }
                let Some(nm) = bounded_strtab(strtab, str_limit, sym.st_name as usize) else {
                    continue;
                };
                if nm == want {
                    let Some(got_addr) = base.checked_add(r.r_offset as usize) else { continue };
                    if !in_loaded_seg(got_addr, 8) {
                        continue;
                    }
                    let got = got_addr as *mut usize;
                    st.orig = *got;
                    st.slot = got as usize;
                    return 1;
                }
            }
        }
        0
    }

    /// 按 VMA 原始权限临时放开写权限，写完立刻还原。
    unsafe fn write_ptr(slot: usize, value: usize) -> bool {
        let text = match std::fs::read_to_string("/proc/self/maps") {
            Ok(t) => t,
            Err(e) => {
                let err = e.raw_os_error().unwrap_or(0);
                trace_api(&format!(
                    "tp: write_ptr fail stage=read_maps errno={err} slot={slot:#x}"
                ));
                return false;
            }
        };
        let mut region: Option<(usize, usize, i32)> = None;
        for line in text.lines() {
            let mut it = line.split_whitespace();
            let (Some(range), Some(perms)) = (it.next(), it.next()) else {
                continue;
            };
            let Some((s, e)) = range.split_once('-') else {
                continue;
            };
            let (Ok(start), Ok(end)) = (
                usize::from_str_radix(s, 16),
                usize::from_str_radix(e, 16),
            ) else {
                continue;
            };
            if slot < start || slot >= end {
                continue;
            }
            let b = perms.as_bytes();
            let mut prot = 0;
            if b.first() == Some(&b'r') {
                prot |= libc::PROT_READ;
            }
            if b.get(1) == Some(&b'w') {
                prot |= libc::PROT_WRITE;
            }
            if b.get(2) == Some(&b'x') {
                prot |= libc::PROT_EXEC;
            }
            region = Some((start, end, prot));
            break;
        }
        let Some((start, end, orig)) = region else {
            let err = *errno_ptr();
            trace_api(&format!(
                "tp: write_ptr fail stage=region_not_found errno={err} slot={slot:#x}"
            ));
            return false;
        };
        if orig & libc::PROT_WRITE != 0 {
            *(slot as *mut usize) = value;
            return true;
        }
        let len = end - start;
        if libc::mprotect(start as *mut c_void, len, orig | libc::PROT_WRITE) != 0 {
            let err = *errno_ptr();
            trace_api(&format!(
                "tp: write_ptr fail stage=mprotect errno={err} slot={slot:#x} len={len:#x} prot={orig:#x}"
            ));
            return false;
        }
        *(slot as *mut usize) = value;
        let _ = libc::mprotect(start as *mut c_void, len, orig);
        true
    }

    /// R18（P0-4）：把 JNI LocalRef 提升为 GlobalRef 并立即释放原 LocalRef。
    ///
    /// `after_specialize()` 延迟到 `startThreadPool` 之后执行时，`SpecializeCommon`
    /// 的 JNI 帧早已弹出，LocalRef 会被 ART 回收；不提升就会触发
    /// `JNI DETECTED ERROR: use of deleted local reference` → SIGABRT。
    unsafe fn promote_to_global_ref(
        env: *mut jni_sys::JNIEnv,
        local: jni_sys::jobject,
    ) -> jni_sys::jobject {
        if env.is_null() || local.is_null() {
            return std::ptr::null_mut();
        }
        let table = *env;
        if table.is_null() {
            return local;
        }
        let global = ((*table).v1_1.NewGlobalRef)(env, local);
        if global.is_null() {
            // 提升失败：保留 local 不丢对象。
            return local;
        }
        let delete_local = (*table).v1_1.DeleteLocalRef;
        if (delete_local as usize) != 0 {
            delete_local(env, local);
        }
        global
    }

    /// R18（P0-4）：释放 `DEFERRED_GLOBAL_REFS` 中所有非空 GlobalRef 并清零。
    unsafe fn release_deferred_global_refs() {
        let env = attach_env();
        if env.is_null() {
            return;
        }
        let table = *env;
        if table.is_null() {
            return;
        }
        let delete_global = (*table).v1_1.DeleteGlobalRef;
        if (delete_global as usize) == 0 {
            return;
        }
        let refs = std::slice::from_raw_parts_mut(
            std::ptr::addr_of_mut!(DEFERRED_GLOBAL_REFS) as *mut jni_sys::jobject,
            DEFERRED_GLOBAL_REF_COUNT,
        );
        for slot in refs.iter_mut() {
            if !slot.is_null() {
                delete_global(env, *slot);
                *slot = std::ptr::null_mut();
            }
        }
    }

    type OrigStartThreadPool = unsafe extern "C" fn(this: *mut c_void);

    /// R18（P0-3）：在 `app_process64` 的 GOT 上挂一次性
    /// `ProcessState::startThreadPool()` 钩子，把 after_specialize 推迟到
    /// `Runtime::DidForkFromZygote` 之后（Zygote 态退出、Binder 就绪）。
    unsafe fn arm_post_specialize_hook() -> bool {
        if POST_ARMED {
            return true;
        }
        let mut st = FindGot {
            lib_substr: "app_process64",
            symbol: POST_SPECIALIZE_SYMBOL,
            slot: 0,
            orig: 0,
        };
        libc::dl_iterate_phdr(Some(find_got_cb), &mut st as *mut FindGot as *mut c_void);
        if st.slot == 0 {
            log::error!(
                "[{}] tp: 找不到 {} 的 GOT 槽",
                *PID,
                POST_SPECIALIZE_SYMBOL
            );
            trace_api(&format!(
                "tp: arm_post_specialize_hook fail reason=slot_not_found symbol={POST_SPECIALIZE_SYMBOL}"
            ));
            return false;
        }
        let mut orig = st.orig;
        if orig == 0 {
            let p = libc::dlsym(
                libc::RTLD_DEFAULT,
                c"_ZN7android12ProcessState15startThreadPoolEv".as_ptr(),
            );
            if p.is_null() {
                log::error!(
                    "[{}] tp: dlsym({}) 为空",
                    *PID,
                    POST_SPECIALIZE_SYMBOL
                );
                trace_api(&format!(
                    "tp: arm_post_specialize_hook fail reason=dlsym_null symbol={POST_SPECIALIZE_SYMBOL}"
                ));
                return false;
            }
            orig = p as usize;
        }
        POST_GOT_SLOT = st.slot;
        POST_ORIG_FN = orig;
        if !write_ptr(st.slot, hook_start_thread_pool as usize) {
            log::error!(
                "[{}] tp: 写 {} GOT 失败 slot={:#x}",
                *PID,
                POST_SPECIALIZE_SYMBOL,
                st.slot
            );
            trace_api(&format!(
                "tp: arm_post_specialize_hook fail reason=write_got_failed slot={:#x} symbol={POST_SPECIALIZE_SYMBOL}",
                st.slot
            ));
            POST_GOT_SLOT = 0;
            return false;
        }
        POST_ARMED = true;
        log::info!(
            "[{}] tp: startThreadPool GOT armed slot={:#x} orig={:#x}",
            *PID,
            st.slot,
            orig
        );
        trace_api(&format!(
            "tp: arm_post_specialize_hook ok slot={:#x} orig={:#x}",
            st.slot, orig
        ));
        true
    }

    /// R18（P0-3）/ R19（P0-2）：一次性生效——进入即还原 GOT 槽；先原样调用
    /// `ProcessState::startThreadPool()` 启动 Binder 线程池，再跑 after_specialize
    /// 与延迟 GlobalRef 释放，最后恢复 entry_errno。
    unsafe extern "C" fn hook_start_thread_pool(this: *mut c_void) {
        let entry_errno = *errno_ptr();
        let ctx = read_self_attr_current();
        trace_api(&format!(
            "tp: startThreadPool enter this={this:p} ctx={ctx:?}"
        ));
        let orig = POST_ORIG_FN;
        if orig == 0 {
            trace_api("tp: startThreadPool skip reason=orig_null");
            *errno_ptr() = entry_errno;
            return;
        }
        let f: OrigStartThreadPool = std::mem::transmute(orig);
        if !POST_ARMED {
            *errno_ptr() = entry_errno;
            f(this);
            return;
        }
        let slot = POST_GOT_SLOT;
        let _ = write_ptr(slot, orig);
        POST_ARMED = false;
        // R19（P0-2）：先把原 startThreadPool 跑完（Binder 线程池就绪），再执行
        // after_specialize 与 GlobalRef 释放。此刻 AppRuntime::onZygoteInit 仍在
        // ZygoteInit.handleSystemServerProcess 内，早于 SystemServer.main /
        // startBootstrapServices，仍满足 DidForkFromZygote 之后、主入口之前。
        *errno_ptr() = entry_errno;
        f(this);
        trace_api(&format!(
            "tp: startThreadPool f(this) returned errno={}",
            *errno_ptr()
        ));
        let _ = G_BRIDGE.after_specialize();
        trace_api("tp: startThreadPool after_specialize done");
        release_deferred_global_refs();
        trace_api("tp: startThreadPool release_deferred_global_refs done");
        *errno_ptr() = entry_errno;
    }

    /// R18（P0-3）：setcontext 返回后优先把 after_specialize 延迟到
    /// `startThreadPool`；挂不上钩子才回退为原地立即执行并释放 GlobalRef。
    /// 无论哪条路径都恢复进入时的 errno，保证 setcontext 语义原样透传。
    unsafe fn dispatch_or_defer_after_specialize() {
        let post_errno = *errno_ptr();
        if !arm_post_specialize_hook() {
            log::warn!(
                "[{}] tp: arm_post_specialize_hook 失败，回退为 setcontext 内立即执行 after_specialize",
                *PID
            );
            trace_api("tp: fallback immediate after_specialize enter");
            let _ = G_BRIDGE.after_specialize();
            trace_api("tp: fallback immediate after_specialize done");
            release_deferred_global_refs();
            trace_api("tp: fallback release_deferred_global_refs done");
        }
        *errno_ptr() = post_errno;
    }

    /// 按包名查 `/data/system/packages.list` 第 4 列 dataDir；`@null`/空回退默认目录。
    fn datadir_for_pkg(pkg: &str) -> Option<CString> {
        let text = std::fs::read_to_string("/data/system/packages.list").ok()?;
        for line in text.lines() {
            let mut it = line.split_whitespace();
            let Some(name) = it.next() else { continue };
            if name != pkg {
                continue;
            }
            let _uid = it.next();
            let _debuggable = it.next();
            let data = it.next().unwrap_or("");
            let dir = if data.starts_with('/') {
                data.to_string()
            } else {
                format!("/data/user/0/{pkg}")
            };
            return CString::new(dir).ok();
        }
        None
    }

    unsafe fn jstring_to_cstring(env: *mut jni_sys::JNIEnv, s: jni_sys::jstring) -> Option<CString> {
        if env.is_null() || s.is_null() {
            return None;
        }
        let table = *env;
        if table.is_null() {
            return None;
        }
        let mut is_copy: jni_sys::jboolean = false;
        let p = ((*table).v1_1.GetStringUTFChars)(env, s, &mut is_copy);
        if p.is_null() {
            return None;
        }
        let out = CStr::from_ptr(p).to_owned();
        ((*table).v1_1.ReleaseStringUTFChars)(env, s, p);
        Some(out)
    }

    /// Android libc 只导出 `__errno()`；宿主 Linux 用 `__errno_location()`。
    pub(super) unsafe fn errno_ptr() -> *mut i32 {
        #[cfg(target_os = "android")]
        {
            libc::__errno()
        }
        #[cfg(not(target_os = "android"))]
        {
            libc::__errno_location()
        }
    }

    /// 恢复调用方 errno 后调用原函数，返回值与 errno 都由原函数决定。
    pub(super) unsafe fn call_orig(
        f: OrigSetcontext,
        uid: u32,
        is_server: u8,
        seinfo: *const c_char,
        pkgname: *const c_char,
        entry_errno: i32,
    ) -> i32 {
        *errno_ptr() = entry_errno;
        f(uid, is_server, seinfo, pkgname)
    }

    /// R13：`SpecializeArgs.is_system_server` 槽（vals[12]）必须透传真实
    /// `is_server`，否则 system_server 的 `preServerSpecialize` 会被误走成
    /// `preAppSpecialize`，HMA-OSS 直接跳过系统服务初始化并自卸载。
    pub(super) fn is_server_slot_value(is_server: u8) -> u64 {
        (is_server != 0) as u64
    }

    /// R13：`is_server != 0` 且原始 `pkgname` 为 null 或空串时，`nice_name`
    /// 兜底为 `"system_server"`，供模块在 preServerSpecialize 读到正常名称。
    pub(super) fn should_use_default_server_nice(
        is_server: u8,
        pkgname_is_null: bool,
        real_pkg: Option<&str>,
    ) -> bool {
        is_server != 0 && (pkgname_is_null || real_pkg == Some(""))
    }

    /// R13：选择传给 `NewStringUTF` 的 nice_name 源串；仅改写给模块看的
    /// SpecializeArgs，绝不改动 `selinux_android_setcontext` 的入参。
    pub(super) unsafe fn select_nice_name(
        is_server: u8,
        pkgname: *const c_char,
        real_pkg: Option<&str>,
    ) -> *const c_char {
        if should_use_default_server_nice(is_server, pkgname.is_null(), real_pkg) {
            b"system_server\0".as_ptr() as *const c_char
        } else {
            pkgname
        }
    }

    /// R13：uid==2000 时把非 shell 包名回落成 `com.android.shell` 的旧规则
    /// 仅适用于普通 App 路径；`is_server != 0` 时绝不触发。
    pub(super) fn should_force_shell_pkg(
        is_server: u8,
        target_uid: i32,
        real_pkg: Option<&str>,
    ) -> bool {
        is_server == 0
            && target_uid == 2000
            && real_pkg.map_or(false, |p| !p.is_empty() && p != "com.android.shell")
    }

    /// R13：选择最终传给原 `selinux_android_setcontext` 的 pkgname。
    /// * 模块主动改写 vals[11] 且非空 → 用模块字符串（保持旧能力）；
    /// * `is_server != 0` 且模块未改写 → **原样透传原始 `pkgname`**，绝不篡改；
    /// * 普通 uid==2000 非 shell 包名 → 回落 `com.android.shell`；
    /// * 其余 → 原样透传。
    pub(super) unsafe fn select_final_pkg(
        is_server: u8,
        target_uid: i32,
        real_pkg: Option<&str>,
        pkgname: *const c_char,
        modified: Option<&CString>,
    ) -> *const c_char {
        match modified {
            Some(c) => c.as_ptr(),
            None if is_server != 0 => pkgname,
            None if should_force_shell_pkg(is_server, target_uid, real_pkg) => {
                b"com.android.shell\0".as_ptr() as *const c_char
            }
            None => pkgname,
        }
    }

    /// SpecializeCommon → selinux_android_setcontext 的替身。
    unsafe extern "C" fn hook_setcontext(
        uid: u32,
        is_server: u8,
        seinfo: *const c_char,
        pkgname: *const c_char,
    ) -> i32 {
        let orig = ORIG_FN;
        let slot = GOT_SLOT;
        // v0.3.8 P0：进入 hook 的第一件事保存 errno。后面的 write_ptr / JNI /
        // log 都可能改 errno，原函数必须看到调用方进入时的值，返回值也必须
        // 原样透传，绝不能因为 hook 自己失败就伪造 -1。
        let entry_errno = *errno_ptr();
        let entry_real = if pkgname.is_null() {
            None
        } else {
            CStr::from_ptr(pkgname).to_str().ok()
        };
        trace_api(&format!(
            "tp: setcontext enter uid={uid} is_server={is_server} real={entry_real:?}"
        ));
        debug_assert!(orig != 0, "setcontext arm 必须拒绝 orig==0");
        let f_early: OrigSetcontext = std::mem::transmute(orig);
        if !ARMED {
            // 已经还原过（不应再有第二次进入）：透传原函数。
            return call_orig(f_early, uid, is_server, seinfo, pkgname, entry_errno);
        }

        // 1) 立即还原原 GOT 项：单次生效，后续调用（含本进程内其他线程）直接走原函数。
        let _ = write_ptr(slot, orig);
        ARMED = false;

        let f: OrigSetcontext = std::mem::transmute(orig);
        let env = attach_env();
        if env.is_null() {
            log::error!("[{}] tp: uid2000 hook 里 JNIEnv 为空，透传原 setcontext", *PID);
            // R20（P0-1）：退化路径同样在 call_orig 之前（仍处 zygote 域）预挂
            // startThreadPool 钩子；之后仅当预挂失败时才走原地 fallback。
            let ctx_before = read_self_attr_current();
            let post_armed = if CALL_AFTER {
                arm_post_specialize_hook()
            } else {
                false
            };
            trace_api(&format!(
                "tp: setcontext pre_orig uid={uid} is_server={is_server} ctx_before={ctx_before:?} final_pkg={entry_real:?} post_armed={post_armed}"
            ));
            let ret = call_orig(f, uid, is_server, seinfo, pkgname, entry_errno);
            let orig_errno = *errno_ptr();
            let ctx_after = read_self_attr_current();
            trace_api(&format!(
                "tp: setcontext orig ret={ret} errno={orig_errno} ctx_after={ctx_after:?}"
            ));
            if CALL_AFTER && !post_armed {
                dispatch_or_defer_after_specialize();
            }
            return ret;
        }

        let real_pkg = if pkgname.is_null() {
            Some("")
        } else {
            CStr::from_ptr(pkgname).to_str().ok()
        };
        let target_uid = TARGET_UID;

        // Build 13：datadir 按真实 pkgname 从 packages.list 第 4 列解析，
        // 查不到才回退 loader 给的 CTX_DATADIR。共享 uid 的进程若沿用
        // 首条包名的 dataDir，模块拿到的 app_data_dir 会是错的。
        let data_c = real_pkg
            .filter(|p| !p.is_empty())
            .and_then(datadir_for_pkg)
            .or_else(|| {
                if CTX_DATADIR.is_null() {
                    None
                } else {
                    CString::new(CStr::from_ptr(CTX_DATADIR).to_bytes()).ok()
                }
            })
            // R12：多用户/ColorOS 应用分身兜底（uid/100_000 = userId，主用户 0、分身/工作资料 999…）。
            .or_else(|| {
                real_pkg
                    .filter(|p| !p.is_empty())
                    .and_then(|p| {
                        CString::new(format!("/data/user/{}/{p}", target_uid / 100_000)).ok()
                    })
            });

        // R13：system_server 在 SpecializeCommon 命中时 pkgname 可能为 null/空串，
        // 给模块看的 nice_name 必须兜底为 "system_server"。
        let nice_src = select_nice_name(is_server, pkgname, real_pkg);
        let mut nice = new_jstring(env, nice_src);
        let mut se = new_jstring(env, seinfo);
        let mut data = match &data_c {
            Some(c) => new_jstring(env, c.as_ptr()),
            None => std::ptr::null_mut(),
        };
        let mut gids = new_int_array_from(env, &current_process_groups());
        let mut iset = new_jstring(env, b"arm64\0".as_ptr() as *const c_char);

        // R18（P0-4）：CALL_AFTER 时 after_specialize 会被推迟到离开本 JNI 帧
        // 之后（startThreadPool），5 个 LocalRef 必须先提升为 GlobalRef 并记入
        // DEFERRED_GLOBAL_REFS 保活，待 post 结束后由 release_deferred_global_refs 释放。
        if CALL_AFTER {
            nice = promote_to_global_ref(env, nice);
            se = promote_to_global_ref(env, se);
            data = promote_to_global_ref(env, data);
            gids = promote_to_global_ref(env, gids);
            iset = promote_to_global_ref(env, iset);
            let refs = std::slice::from_raw_parts_mut(
                std::ptr::addr_of_mut!(DEFERRED_GLOBAL_REFS) as *mut jni_sys::jobject,
                DEFERRED_GLOBAL_REF_COUNT,
            );
            refs[0] = nice;
            refs[1] = se;
            refs[2] = data;
            refs[3] = gids;
            refs[4] = iset;
        }

        let mut vals: [u64; 22] = [0; 22];
        vals[0] = env as u64;
        vals[1] = uid as u64;
        vals[2] = CTX_GID as u64;
        vals[3] = gids as u64;
        vals[10] = se as u64;
        vals[11] = nice as u64;
        vals[12] = is_server_slot_value(is_server);
        vals[14] = iset as u64;
        vals[15] = data as u64;

        let args = SpecializeArgs::from(vals.as_mut_ptr());
        G_BRIDGE.on_specialize(args);
        trace_api("tp: setcontext on_specialize done");

        // 2) 模块若改写了 managed_nice_name（比如自己换包名），用改后的字符串；
        //    否则普通 uid==2000 且真实包名不是 com.android.shell 时换回 shell ——
        //    seinfo 是按 shell 查出来的，pkgname 必须与它一致，setcon 才不会 EINVAL。
        let modified = if vals[11] != nice as u64 && vals[11] != 0 {
            jstring_to_cstring(env, vals[11] as jni_sys::jstring)
        } else {
            None
        };
        // R13：is_server != 0 且模块未主动改写 vals[11] 时必须原样透传原始
        // pkgname（绝不篡改 selinux_android_setcontext 入参）；uid==2000 回落
        // shell 仅适用于非 server 的普通 App 路径。
        let final_pkg = select_final_pkg(
            is_server,
            target_uid,
            real_pkg,
            pkgname,
            modified.as_ref(),
        );

        log::info!(
            "[{}] tp: setcontext uid={target_uid} is_server={is_server} real={:?} final={:?}",
            *PID,
            real_pkg,
            if final_pkg.is_null() {
                None
            } else {
                CStr::from_ptr(final_pkg).to_str().ok()
            }
        );

        // R20（P0-1）：在 call_orig 之前、仍在 u:r:zygote:s0 域内预挂
        // startThreadPool GOT 钩子。此刻 write_ptr 读 maps/mprotect 可用；
        // selinux_android_setcontext 内部不会调用 startThreadPool，零竞态。
        // 预挂成功时 after_specialize 只由 hook_start_thread_pool 在正式域
        // u:r:system_server:s0 且 Binder 线程池就绪后执行；预挂失败才在
        // call_orig 返回后走现有 fallback。
        let ctx_before = read_self_attr_current();
        let post_armed = if CALL_AFTER {
            arm_post_specialize_hook()
        } else {
            false
        };
        trace_api(&format!(
            "tp: setcontext pre_orig uid={uid} is_server={is_server} ctx_before={ctx_before:?} final_pkg={:?} post_armed={post_armed}",
            if final_pkg.is_null() {
                None
            } else {
                CStr::from_ptr(final_pkg).to_str().ok()
            }
        ));
        // 恢复调用方进入 hook 时的 errno，再调用原函数。原函数的返回值与
        // 它自己设置的 errno 必须原样透传。
        let ret = call_orig(f, uid, is_server, seinfo, final_pkg, entry_errno);
        let orig_errno = *errno_ptr();
        let ctx_after = read_self_attr_current();
        trace_api(&format!(
            "tp: setcontext orig ret={ret} errno={orig_errno} ctx_after={ctx_after:?}"
        ));
        if CALL_AFTER && !post_armed {
            // R12/R18/R20：预挂成功时什么都不做（after_specialize 交给
            // hook_start_thread_pool）；仅预挂失败时重试挂载并回退原地执行。
            // 两条路径都在函数内保存/恢复 errno，保证 setcontext 返回值与
            // errno 语义原样透传。
            dispatch_or_defer_after_specialize();
        }
        ret
    }

    /// 安装一次性 GOT 拦截（兼容旧调用：datadir 必须非空、不自动 after）。
    pub unsafe fn arm(uid: i32, gid: i32, datadir: *const c_char) -> bool {
        if datadir.is_null() {
            return false;
        }
        arm_with_after(uid, gid, datadir, false)
    }

    /// 安装一次性 GOT 拦截。返回 false 表示找不到槽/写不进去，调用方应回退原路径。
    /// R12：`datadir` 允许为 null（延迟到 hook 内用真实 pkgname / 多用户兜底解析）；
    /// `call_after=true` 时在 hook 内原 setcontext 返回后调用 `after_specialize()`。
    pub unsafe fn arm_with_after(
        uid: i32,
        gid: i32,
        datadir: *const c_char,
        call_after: bool,
    ) -> bool {
        if ARMED {
            return true;
        }
        let data: Option<CString> = if datadir.is_null() {
            // 严禁对 null 调 CStr::from_ptr。
            None
        } else {
            match CString::new(CStr::from_ptr(datadir).to_bytes()) {
                Ok(data) => Some(data),
                Err(_) => return false,
            }
        };

        let mut st = FindGot {
            lib_substr: "libandroid_runtime.so",
            symbol: "selinux_android_setcontext",
            slot: 0,
            orig: 0,
        };
        libc::dl_iterate_phdr(Some(find_got_cb), &mut st as *mut FindGot as *mut c_void);
        if st.slot == 0 {
            log::error!("[{}] tp: uid2000 找不到 selinux_android_setcontext 的 GOT 槽", *PID);
            return false;
        }

        let mut orig = st.orig;
        if orig == 0 {
            // 懒绑定还没解析：直接用 dlsym 拿真实实现。
            let p = libc::dlsym(
                libc::RTLD_DEFAULT,
                b"selinux_android_setcontext\0".as_ptr() as *const _,
            );
            if p.is_null() {
                log::error!("[{}] tp: uid2000 dlsym(selinux_android_setcontext) 为空", *PID);
                return false;
            }
            orig = p as usize;
        }

        TARGET_UID = uid;
        CTX_GID = gid;
        CTX_DATADIR = match data {
            // 保存 datadir：CString 泄漏一次，进程生命周期内有效。
            Some(data) => data.into_raw(),
            None => std::ptr::null(),
        };
        CALL_AFTER = call_after;
        GOT_SLOT = st.slot;
        ORIG_FN = orig;
        if !write_ptr(st.slot, hook_setcontext as usize) {
            log::error!("[{}] tp: uid2000 写 GOT 失败 slot={:#x}", *PID, st.slot);
            GOT_SLOT = 0;
            return false;
        }
        ARMED = true;
        log::info!(
            "[{}] tp: uid2000 GOT armed slot={:#x} orig={:#x}",
            *PID,
            st.slot,
            orig
        );
        true
    }
}

#[cfg(target_pointer_width = "32")]
mod setcontext_hook {
    use std::ffi::c_char;
    /// AArch32 的 GOT 项是 4 字节、重定位表是 DT_REL，本轮不做 32 位拦截。
    pub unsafe fn arm(_uid: i32, _gid: i32, _datadir: *const c_char) -> bool {
        false
    }
    pub unsafe fn arm_with_after(
        _uid: i32,
        _gid: i32,
        _datadir: *const c_char,
        _call_after: bool,
    ) -> bool {
        false
    }
}

#[cfg(all(test, target_pointer_width = "64"))]
mod setcontext_hook_tests {
    use super::setcontext_hook::*;
    use std::ffi::c_char;

    unsafe extern "C" fn fake_orig(
        _uid: u32,
        _is_server: u8,
        _seinfo: *const c_char,
        _pkgname: *const c_char,
    ) -> i32 {
        // 模拟原函数自己设置 errno 并返回非 -1。
        *errno_ptr() = libc::ENOENT;
        7
    }

    #[test]
    fn orig_return_and_errno_are_passed_through() {
        unsafe {
            *errno_ptr() = 0;
            let rc = call_orig(fake_orig, 2000, 0, std::ptr::null(), std::ptr::null(), 0);
            assert_eq!(rc, 7, "hook 必须透传原函数返回值，不能伪造 -1");
            assert_eq!(*errno_ptr(), libc::ENOENT,
                       "原函数设置的 errno 必须原样保留");
        }
    }

    #[test]
    fn r13_server_flag_nice_fallback_and_original_pkg_passthrough() {
        use std::ffi::{CStr, CString};

        unsafe {
            // vals[12] 透传真实 is_server：1 -> 1，0 -> 0。
            let mut vals = [0u64; 22];
            vals[12] = is_server_slot_value(1);
            assert_eq!(vals[12], 1, "is_server=1 时 vals[12] 必须为 1");
            vals[12] = is_server_slot_value(0);
            assert_eq!(vals[12], 0, "is_server=0 时 vals[12] 必须为 0");
            assert_eq!(is_server_slot_value(2), 1, "任意非 0 is_server 都按 true 透传");

            // is_server=1 且 pkgname 为 null / 空串：nice 兜底 "system_server"。
            let from_null = select_nice_name(1, std::ptr::null(), Some(""));
            assert!(!from_null.is_null());
            assert_eq!(
                CStr::from_ptr(from_null).to_str().unwrap(),
                "system_server",
                "pkgname=null 时 nice 必须兜底 system_server"
            );
            let empty_pkg = CString::new("").unwrap();
            let from_empty = select_nice_name(1, empty_pkg.as_ptr(), Some(""));
            assert_eq!(
                CStr::from_ptr(from_empty).to_str().unwrap(),
                "system_server",
                "pkgname 为空串时 nice 必须兜底 system_server"
            );
            // 正常 system_server 名称 / 普通 App 路径保持原指针。
            let server_pkg = CString::new("system_server").unwrap();
            assert_eq!(
                select_nice_name(1, server_pkg.as_ptr(), Some("system_server")),
                server_pkg.as_ptr()
            );
            let app_pkg = CString::new("com.android.shell").unwrap();
            assert!(select_nice_name(0, std::ptr::null(), Some("")).is_null());
            assert_eq!(
                select_nice_name(0, app_pkg.as_ptr(), Some("com.android.shell")),
                app_pkg.as_ptr()
            );

            // is_server=1 且模块未改写 vals[11]：原函数仍收到原始 pkgname，
            // 即使 uid=2000 且包名不是 com.android.shell 也不得篡改。
            let original = CString::new("com.example.not_shell").unwrap();
            assert_eq!(
                select_final_pkg(
                    1,
                    2000,
                    Some("com.example.not_shell"),
                    original.as_ptr(),
                    None
                ),
                original.as_ptr(),
                "is_server=1 必须原样透传 pkgname"
            );
            assert!(select_final_pkg(1, 1000, Some(""), std::ptr::null(), None).is_null());

            // 普通 App 路径 uid==2000 非 shell 包名仍回落 com.android.shell。
            let shell = select_final_pkg(
                0,
                2000,
                Some("com.example.not_shell"),
                original.as_ptr(),
                None,
            );
            assert_eq!(CStr::from_ptr(shell).to_str().unwrap(), "com.android.shell");

            // 模块主动改写 vals[11] 时，server / app 两条路径都采用改写后的字符串。
            let renamed = CString::new("com.module.renamed").unwrap();
            assert_eq!(
                select_final_pkg(
                    1,
                    1000,
                    Some("system_server"),
                    server_pkg.as_ptr(),
                    Some(&renamed)
                ),
                renamed.as_ptr()
            );
            assert_eq!(
                select_final_pkg(
                    0,
                    2000,
                    Some("com.example.not_shell"),
                    original.as_ptr(),
                    Some(&renamed)
                ),
                renamed.as_ptr()
            );
        }
    }

    #[test]
    fn r18_matches_got_target_handles_empty_and_app_process_names() {
        // app_process64 主可执行镜像：允许 dlpi_name 为空串或包含 app_process。
        assert!(matches_got_target("", "app_process64"), "空 dlpi_name 视为主镜像");
        assert!(matches_got_target("/system/bin/app_process64", "app_process64"));
        assert!(matches_got_target("app_process64", "app_process64"));
        assert!(matches_got_target("/system/bin/app_process32", "app_process64"));
        assert!(!matches_got_target("/system/lib64/libandroid_runtime.so", "app_process64"));
        assert!(!matches_got_target("/system/lib64/libfoo.so", "app_process64"));

        // 普通共享库：必须非空且包含目标子串。
        assert!(matches_got_target(
            "/system/lib64/libandroid_runtime.so",
            "libandroid_runtime.so"
        ));
        assert!(!matches_got_target("", "libandroid_runtime.so"));
        assert!(!matches_got_target("/system/bin/app_process64", "libandroid_runtime.so"));
    }

    #[test]
    fn r18_post_specialize_symbol_is_pinned() {
        assert_eq!(
            POST_SPECIALIZE_SYMBOL,
            "_ZN7android12ProcessState15startThreadPoolEv"
        );
    }

    #[test]
    fn r20_sanitize_log_text_replaces_nul_and_never_empty() {
        let with_nul = sanitize_log_text("tp: a\0b\0c");
        assert_eq!(with_nul, "tp: a b c", "内部 NUL 必须替换为空格且不 panic");
        assert!(!with_nul.is_empty());
        let only_nul = sanitize_log_text("\0\0");
        assert_eq!(only_nul, "  ");
        assert!(!only_nul.is_empty());
        let empty = sanitize_log_text("");
        assert!(!empty.is_empty(), "空输入也不能返回空串");
    }
}

#[cfg(test)]
mod bridge_tests {
    use super::{parse_groups_line, selinux_ctx_is_zygote, should_defer_to_setcontext_hook};

    // bridge 的 init 会引用 lsposed-loader 提供的 bridge_main；单测二进制没有它。
    #[no_mangle]
    pub extern "C" fn bridge_main() {}

    #[test]
    fn groups_line_parses_real_gids() {
        assert_eq!(
            parse_groups_line("Name:\tapp\nGroups:\t3003 9997 20335 50335\n"),
            vec![3003, 9997, 20335, 50335]
        );
        // 空附加组 / 缺行 / 非法 token 都安全回退。
        assert!(parse_groups_line("Groups:\t\n").is_empty());
        assert!(parse_groups_line("Name:\tapp\n").is_empty());
        assert_eq!(parse_groups_line("Groups:\tabc 10 -5\n"), vec![10]);
    }

    #[test]
    fn r15_should_defer_to_setcontext_hook_matrix() {
        // 同口径 SELinux 域判定（含末尾 NUL / 换行 / 空白）。
        assert!(selinux_ctx_is_zygote("u:r:zygote:s0"));
        assert!(selinux_ctx_is_zygote("u:r:zygote:s0\0"));
        assert!(selinux_ctx_is_zygote("  u:r:zygote:s0 \n"));
        assert!(!selinux_ctx_is_zygote("u:r:shell:s0\0"));
        assert!(!selinux_ctx_is_zygote("u:r:system_app:s0"));
        assert!(!selinux_ctx_is_zygote(""));

        // eBPF tracepoint 轨：仍在 zygote 域的系统/共享 UID 才延迟。
        assert!(should_defer_to_setcontext_hook(0, 2000, Some("u:r:zygote:s0\0")));
        assert!(should_defer_to_setcontext_hook(0, 1000, Some("u:r:zygote:s0\0")));
        assert!(should_defer_to_setcontext_hook(0, 1001, Some("u:r:zygote:s0\0")));
        // XLoader post-SetArgV0 Ready 轨：已脱离 zygote 域，不挂死钩子。
        assert!(!should_defer_to_setcontext_hook(0, 2000, Some("u:r:shell:s0\0")));
        assert!(!should_defer_to_setcontext_hook(0, 1000, Some("u:r:system_app:s0")));
        assert!(!should_defer_to_setcontext_hook(0, 1001, Some("u:r:radio:s0")));
        // 读不到 attr 时保守走同步路径，绝不挂死钩子。
        assert!(!should_defer_to_setcontext_hook(0, 2000, None));
        // system_server 与普通 App（uid >= 10000）在任何域都不延迟。
        assert!(!should_defer_to_setcontext_hook(1, 1000, Some("u:r:zygote:s0")));
        assert!(!should_defer_to_setcontext_hook(0, 10353, Some("u:r:zygote:s0")));
    }
}
