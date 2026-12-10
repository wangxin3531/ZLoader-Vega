use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::sync::atomic::{AtomicI32, Ordering};
use std::ffi::{c_char, CString};
use std::io::IoSlice;
use std::{mem, ptr};
use std::mem::MaybeUninit;
use std::path::{Path, PathBuf};
use anyhow::{anyhow, bail, Context, Result};
use jni_sys::JNINativeInterface__1_6;
use libloading::Symbol;
use log::{debug, error};
use nix::errno::Errno;
use nix::libc;

#[cfg(target_arch = "aarch64")]
use nix::libc::iovec;

use nix::libc::user_regs_struct;
use nix::sys::ptrace;
use nix::sys::signal::{kill, Signal};
use nix::sys::uio::{process_vm_writev, RemoteIoVec};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::Pid;
use procfs::process::Process;
use common::zygote::SpecializeArgs;
use common::platform::PacMode;
#[cfg(target_arch = "aarch64")]
use common::stack::clear_btype;
#[cfg(target_arch = "aarch64")]
use common::stack::walk_spec_lr_bounded;
use common::memfd::{MEMFD_NAME_C, MEMFD_SONAME};
use crate::{arch_select, symbols};
use crate::loader::args::Arg;

pub type FilterFn<'a> = Symbol<'a, extern "C" fn(libc::uid_t, *const c_char, *const c_char) -> bool>;

pub struct BridgeConfig<'a> {
    pub library: String,
    /// 32 位载荷路径（`/dev/zloader-lsposed/liblsposed_loader32.so`）。
    /// 纯 64 位系统上留空，走 32 位分支时会直接放弃。
    pub library32: String,
    pub filter_fn: Option<FilterFn<'a>>,
    pub args_count: usize,
    /// 32 位 `SpecializeCommon` 的槽数（AAPCS32 下 jlong 占 2 槽，与 64 位不同）
    pub args_count_32: usize,
    pub return_addr: usize,
    /// 探针命中那一刻的 sp / pc，由 eBPF 通过事件送下来。
    /// 注入器 attach 上来时被调函数的 prologue 已经执行过，regs 里的 sp/pc 都是漂移过的，
    /// 用它们取栈参数会读错、用它算 pc-4 会 SIGILL。
    pub entry_sp: usize,
    pub entry_pc: usize,
    /// `SpecializeCommon` 入口的 PAC 形态（monitor 预检时读 16 字节指令流得出）。
    ///
    /// 高通骁龙 8 Gen 2/3/Elite 会用 `paciasp` 保护 x30，epilogue 的 `autiasp`
    /// 会校验；往 x30 / 栈槽里写裸地址 = 认证失败 = 崩溃。天玑多数没有 PAC，
    /// 这里恒为 `None`，行为与 v1.0.4 完全一致。
    pub pac: PacMode,
}

/// 目标进程的位数。
///
/// v1.0.3：注入器自身永远是 64 位（aarch64），但被注入的 App 可能是 32 位。
/// 两种进程的内核寄存器组布局完全不同（PTRACE_GETREGSET/NT_PRSTATUS 返回
/// 34×u64 还是 18×u32），所以每一条读写路径都必须先知道自己在跟谁打交道。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    A64,
    A32,
}

/// AArch32 compat 寄存器组（内核 `struct user_regs` 的 compat 形态）：
/// r0..r15 + cpsr + orig_r0，共 18 个 u32 = 72 字节。
///
/// 注意 r15 就是 pc、r14 是 lr、r13 是 sp —— 写回时内核 compat_ptrace_setregs
/// 会把 uregs[15] 直接塞进 pt_regs->pc，所以这里保持"r15 存 pc"的约定。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct UserRegs32 {
    uregs: [u32; 18],
}

pub const CPSR_T: u32 = 0x20;

#[derive(Debug, Clone)]
struct Registers {
    regs: user_regs_struct,
    arch: Arch,
}

impl Registers {
    fn new(regs: user_regs_struct) -> Self {
        Self { regs, arch: Arch::A64 }
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    fn from_a32(u: UserRegs32) -> Self {
        let mut regs: user_regs_struct = unsafe { mem::zeroed() };
        for i in 0..16 {
            regs.regs[i] = u.uregs[i] as u64;
        }
        regs.regs[16] = u.uregs[16] as u64; // cpsr 借住 regs[16]
        regs.regs[13] = u.uregs[13] as u64;
        regs.sp = u.uregs[13] as u64;
        regs.pc = u.uregs[15] as u64;
        Self { regs, arch: Arch::A32 }
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    fn to_a32(&self) -> UserRegs32 {
        let mut u = UserRegs32::default();
        for i in 0..16 {
            u.uregs[i] = self.regs.regs[i] as u32;
        }
        u.uregs[16] = self.regs.regs[16] as u32;
        // r15 必须是 pc；内核 compat 路径只认 uregs[15]
        u.uregs[15] = self.pc() as u32;
        u.uregs[13] = self.sp() as u32;
        u
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
    fn from_a32(_u: UserRegs32) -> Self {
        Self { regs: unsafe { mem::zeroed() }, arch: Arch::A32 }
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
    fn to_a32(&self) -> UserRegs32 { UserRegs32::default() }

    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    fn cpsr(&self) -> u32 {
        self.regs.regs[16] as u32
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
    fn cpsr(&self) -> u32 { 0 }

    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    fn set_cpsr(&mut self, v: u32) {
        self.regs.regs[16] = v as u64;
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
    fn set_cpsr(&mut self, _v: u32) {}

    #[cfg(target_arch = "x86_64")]
    fn arg(&self, n: usize) -> u64 {
        match n {
            0 => self.regs.rdi,
            1 => self.regs.rsi,
            2 => self.regs.rdx,
            3 => self.regs.rcx,
            4 => self.regs.r8,
            5 => self.regs.r9,
            _ => unreachable!(),
        }
    }

    #[cfg(target_arch = "aarch64")]
    fn arg(&self, n: usize) -> u64 {
        let limit = if self.arch == Arch::A32 { 4 } else { 8 };
        if n < limit {
            self.regs.regs[n]
        } else {
            unreachable!()
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn set_arg(&mut self, n: usize, value: u64) {
        match n {
            0 => self.regs.rdi = value,
            1 => self.regs.rsi = value,
            2 => self.regs.rdx = value,
            3 => self.regs.rcx = value,
            4 => self.regs.r8 = value,
            5 => self.regs.r9 = value,
            _ => unreachable!()
        }
    }

    #[cfg(target_arch = "aarch64")]
    fn set_arg(&mut self, n: usize, value: u64) {
        let limit = if self.arch == Arch::A32 { 4 } else { 8 };
        if n >= limit {
            unreachable!()
        }

        // 32 位槽只放得下低 32 位；这里显式截断，避免把高位垃圾写回去
        self.regs.regs[n] = if self.arch == Arch::A32 { value & 0xFFFF_FFFF } else { value };
    }

    #[cfg(target_arch = "x86_64")]
    fn return_value(&self) -> u64 {
        self.regs.rax
    }

    #[cfg(target_arch = "aarch64")]
    fn return_value(&self) -> u64 {
        if self.arch == Arch::A32 {
            self.regs.regs[0] & 0xFFFF_FFFF
        } else {
            self.regs.regs[0]
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn sp(&self) -> usize {
        self.regs.rsp as _
    }

    #[cfg(target_arch = "aarch64")]
    fn sp(&self) -> usize {
        if self.arch == Arch::A32 {
            self.regs.regs[13] as u32 as usize
        } else {
            self.regs.sp as _
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn set_sp(&mut self, sp: usize) {
        self.regs.rsp = sp as _
    }

    #[cfg(target_arch = "aarch64")]
    fn set_sp(&mut self, sp: usize) {
        if self.arch == Arch::A32 {
            self.regs.regs[13] = sp as u64;
            self.regs.sp = sp as u64;
        } else {
            self.regs.sp = sp as _
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn pc(&self) -> usize {
        self.regs.rip as _
    }

    #[cfg(target_arch = "aarch64")]
    fn pc(&self) -> usize {
        if self.arch == Arch::A32 {
            self.regs.regs[15] as u32 as usize
        } else {
            self.regs.pc as _
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn set_pc(&mut self, pc: usize) {
        self.regs.rip = pc as _
    }

    /// 设置 pc。32 位下必须同步 cpsr 的 T 位：
    /// AArch32 用地址 bit0 表示"目标是 Thumb"，真正的 pc 要清掉 bit0，
    /// 否则内核会按 ARM 状态从半字对齐地址取指 → 立刻 SIGILL。
    #[cfg(target_arch = "aarch64")]
    fn set_pc(&mut self, pc: usize) {
        if self.arch == Arch::A32 {
            let thumb = pc & 1 != 0;
            let mut cpsr = self.cpsr();
            if thumb { cpsr |= CPSR_T } else { cpsr &= !CPSR_T }
            self.set_cpsr(cpsr);
            self.regs.regs[15] = (pc & !1) as u64;
            self.regs.pc = (pc & !1) as u64;
        } else {
            self.regs.pc = pc as _
        }
    }

    #[cfg(target_arch = "aarch64")]
    fn lr(&self) -> usize {
        if self.arch == Arch::A32 {
            self.regs.regs[14] as u32 as usize
        } else {
            self.regs.regs[30] as usize
        }
    }

    #[cfg(target_arch = "aarch64")]
    fn set_lr(&mut self, lr: usize) {
        if self.arch == Arch::A32 {
            self.regs.regs[14] = lr as u64;
        } else {
            self.regs.regs[30] = lr as u64;
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn lr(&self) -> usize { 0 }

    #[cfg(target_arch = "x86_64")]
    fn set_lr(&mut self, _lr: usize) {}
}


/// 去掉 arm64 的 TBI 标签（top-byte-ignore）。
///
/// ARM64 上硬件访问数据时会忽略指针的高 8 位（bits 63:56），Android 的 ART/Scudo
/// 就利用这一点做指针打标。但内核侧的 ptrace(PTRACE_PEEKDATA) 和
/// process_vm_writev 是按原样地址访问的，**不忽略标签** → 直接 EIO。
///
/// 2026-11-09 RMX5060 实测：SpecializeCommon 的 x0(JNIEnv*) = 0xb400007f21b03340，
/// 真地址是 0x007f21b03340。把高字节抹掉就正常了。
/// 对未打标的合法用户态地址（48 位 VA）这一步是空操作，所以无条件套用。
#[inline]
fn untag(addr: usize) -> usize {
    addr & 0x00FF_FFFF_FFFF_FFFF
}

/// 在 `/proc/<pid>/maps` 里反查地址归属，返回 `(路径, 库内偏移, 映射起点)`。
///
/// 崩溃诊断专用：只有 pc 的数字是没用的，必须换成 `libfoo.so+0x1234` 才能定位。
/// 偏移要把映射自身的文件偏移算进去（r-xp 段的 offset 通常不是 0）。
fn maps_lookup(pid: i32, addr: usize) -> Option<(String, usize, usize)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;

    for line in text.lines() {
        let mut it = line.split_whitespace();
        let range = it.next()?;
        let _perm = it.next()?;
        let file_off = it.next().and_then(|v| usize::from_str_radix(v, 16).ok()).unwrap_or(0);
        let _dev = it.next();
        let _inode = it.next();
        let path = it.next().unwrap_or("<anon>");

        let (begin, end) = range.split_once('-')?;
        let begin = usize::from_str_radix(begin, 16).ok()?;
        let end = usize::from_str_radix(end, 16).ok()?;

        if addr >= begin && addr < end {
            return Some((path.to_string(), addr - begin + file_off, begin));
        }
    }

    None
}

/// 返回某个已加载模块在 maps 里覆盖的 `[start, end)`；用于崩溃栈的 loader 偏移标注。
fn module_bounds(pid: i32, name: &str) -> Option<(usize, usize)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    let mut lo: Option<usize> = None;
    let mut hi: Option<usize> = None;
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(range) = it.next() else { continue };
        let Some(_perm) = it.next() else { continue };
        let Some(_off) = it.next() else { continue };
        let Some(_dev) = it.next() else { continue };
        let Some(_ino) = it.next() else { continue };
        let Some(path) = it.next() else { continue };
        if !path.contains(name) {
            continue;
        }
        let Some((s, e)) = range.split_once('-') else { continue };
        let (Ok(s), Ok(e)) = (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16)) else { continue };
        lo = Some(lo.map_or(s, |v| v.min(s)));
        hi = Some(hi.map_or(e, |v| v.max(e)));
    }
    Some((lo?, hi?))
}

struct Tracee {
    pid: Pid,
    arch: Arch,
    /// v0.3.4：eBPF SIGSTOP 时刻（CLOCK_MONOTONIC 毫秒）。0 表示非 Zygote 路径。
    stop_ms: u32,
    /// v0.5.4：detach 成功后置位，Drop 不再二次 detach。
    detached: std::sync::atomic::AtomicBool,
    /// v0.5.4：attach 起点（微秒），用于 inject_avg_us；0 表示尚未 attach。
    attach_us: std::sync::atomic::AtomicU64,
    attached_ok: std::sync::atomic::AtomicBool,
}

fn monotonic_us() -> u64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    (ts.tv_sec as u64).saturating_mul(1_000_000)
        .saturating_add((ts.tv_nsec as u64) / 1_000)
}

fn monotonic_ms() -> u64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    (ts.tv_sec as u64).saturating_mul(1000)
        .saturating_add((ts.tv_nsec as u64) / 1_000_000)
}

impl Tracee {
    fn new(pid: i32) -> Self {
        Self::new_at(pid, 0)
    }

    fn new_at(pid: i32, stop_ms: u32) -> Self {
        Self {
            pid: Pid::from_raw(pid),
            arch: if is_32bit(pid) { Arch::A32 } else { Arch::A64 },
            stop_ms,
            detached: std::sync::atomic::AtomicBool::new(false),
            attach_us: std::sync::atomic::AtomicU64::new(0),
            attached_ok: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn attach(&self) -> Result<()> {
        self.attach_us.store(monotonic_us(), Ordering::Relaxed);
        ptrace::attach(self.pid)?;

        loop {
            waitpid(self.pid, Some(WaitPidFlag::__WALL))?;

            if ptrace::getsiginfo(self.pid) != Err(Errno::EINVAL) {
                break
            }

            ptrace::cont(self.pid, None)?;
        }

        kill(self.pid, Signal::SIGCONT)?;
        ptrace::cont(self.pid, None)?;
        waitpid(self.pid, Some(WaitPidFlag::__WALL))?;
        self.attached_ok.store(true, Ordering::Relaxed);

        Ok(())
    }

    /// v0.5.4：统一 detach 入口。成功只记一次注入窗口耗时；失败时按调用方
    /// 要求回读 TracerPid。正常成功路径不读 `/proc/<pid>/status`。
    ///
    /// # R1 安全约束
    ///
    /// 只允许 `signal=None`。`PTRACE_DETACH(..., Some(SIGSTOP))` 与随后的
    /// `SIGCONT` 存在内核信号丢失竞态，严禁在 `ResumeGuard` 兜底链路上使用。
    fn detach_once(&self, signal: Option<Signal>, verify_error: bool) -> Result<()> {
        if signal.is_some() {
            bail!("PTRACE_DETACH with a stop signal is forbidden: SIGCONT race");
        }
        if self.detached.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Err(err) = ptrace::detach(self.pid, signal) {
            if verify_error || common::logcfg::debug_enabled() {
                match tracer_pid_of(self.pid.as_raw()) {
                    Some(pid) => tlog(format!(
                        "[{}] detach 失败后 TracerPid={pid}: {err}",
                        self.pid
                    )),
                    None => tlog(format!("[{}] detach 失败（TracerPid 不可读）: {err}", self.pid)),
                }
            }
            return Err(err.into());
        }
        self.detached.store(true, Ordering::Release);
        if self.attached_ok.swap(false, Ordering::Relaxed) {
            let start = self.attach_us.swap(0, Ordering::Relaxed);
            if start != 0 {
                let now = monotonic_us();
                if now >= start {
                    crate::monitor::note_inject_avg_us(now - start);
                }
            }
        }
        // v0.3.4：detach 恢复即端到端注入结束；内核 SIGSTOP 时刻来自
        // ZYGOTE_CHILDREN 高 32 位，同源 CLOCK_MONOTONIC，误差只在用户态调度。
        if self.stop_ms != 0 {
            let now = monotonic_ms();
            if now >= self.stop_ms as u64 {
                crate::monitor::note_inject_latency(now - self.stop_ms as u64);
            }
        }
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn regs(&self) -> Result<Registers> {
        let mut regs: MaybeUninit<user_regs_struct> = MaybeUninit::uninit();

        Errno::result(unsafe {
            libc::ptrace(libc::PTRACE_GETREGS, self.pid.as_raw(), 0, regs.as_mut_ptr())
        })?;

        Ok(Registers::new(unsafe { regs.assume_init() }))
    }

    #[cfg(target_arch = "aarch64")]
    fn regs(&self) -> Result<Registers> {
        if self.arch == Arch::A32 {
            let mut u = UserRegs32::default();
            let iov = iovec {
                iov_base: &mut u as *mut _ as _,
                iov_len: mem::size_of::<UserRegs32>(),
            };

            Errno::result(unsafe {
                libc::ptrace(libc::PTRACE_GETREGSET, self.pid.as_raw(), 1 /* NT_PRSTATUS */, &iov as *const _)
            })?;

            // 内核回填的是 72 字节；不足说明这个 pid 其实不是 compat 任务
            if iov.iov_len as usize != mem::size_of::<UserRegs32>() {
                bail!("[{}] compat GETREGSET 返回 {} 字节（期望 72），架构判定可能错误",
                      self.pid, iov.iov_len);
            }

            return Ok(Registers::from_a32(u));
        }

        let mut regs: MaybeUninit<user_regs_struct> = MaybeUninit::uninit();
        let iov = iovec {
            iov_base: regs.as_mut_ptr() as _,
            iov_len: mem::size_of::<user_regs_struct>()
        };

        Errno::result(unsafe {
            libc::ptrace(libc::PTRACE_GETREGSET, self.pid.as_raw(), 1 /* NT_PRSTATUS */, &iov as *const _)
        })?;

        Ok(Registers::new(unsafe { regs.assume_init() }))
    }

    #[cfg(target_arch = "x86_64")]
    fn set_regs(&self, regs: &Registers) -> Result<()> {
        Errno::result(unsafe {
            libc::ptrace(libc::PTRACE_SETREGS, self.pid.as_raw(), 0, regs as *const _)
        })?;

        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    fn set_regs(&self, regs: &Registers) -> Result<()> {
        if self.arch == Arch::A32 || regs.arch == Arch::A32 {
            let mut u = regs.to_a32();
            let iov = iovec {
                iov_base: &mut u as *mut _ as _,
                iov_len: mem::size_of::<UserRegs32>(),
            };

            Errno::result(unsafe {
                libc::ptrace(libc::PTRACE_SETREGSET, self.pid.as_raw(), 1 /* NT_PRSTATUS */, &iov as *const _)
            })?;

            return Ok(());
        }

        // ARMv9 BTI：PTRACE_SETREGSET 写回远程 pc 之前清掉 PSTATE.BTYPE[11:10]。
        // 否则内核/调试器带来的 BTYPE 可能让目标在合法落点上触发 BTI 异常。
        let mut raw = regs.regs;
        raw.pstate = clear_btype(raw.pstate);
        let iov = iovec {
            iov_base: &mut raw as *mut _ as _,
            iov_len: mem::size_of::<user_regs_struct>()
        };

        Errno::result(unsafe {
            libc::ptrace(libc::PTRACE_SETREGSET, self.pid.as_raw(), 1 /* NT_PRSTATUS */, &iov as *const _)
        })?;

        Ok(())
    }

    fn peek(&self, addr: usize) -> Result<u64> {
        Ok(ptrace::read(self.pid, untag(addr) as _)? as u64)
    }

    fn poke(&self, addr: usize, value: u64) -> Result<()> {
        unsafe {
            ptrace::write(self.pid, untag(addr) as _, value as *mut _)?
        }

        Ok(())
    }

    /// 32 位进程的 4 字节读。
    ///
    /// 不能直接复用 `peek`：`ptrace::read` 永远搬 8 字节，
    /// 在 32 位栈上会把相邻那个参数一起读出来，写回时更容易踩坏邻居。
    fn peek32(&self, addr: usize) -> Result<u32> {
        let word = self.peek(addr & !0x7)?;
        let word = if addr & 0x4 != 0 { word >> 32 } else { word };
        Ok(word as u32)
    }

    /// 32 位进程的 4 字节写：读-改-写整个 8 字节对齐块，只替换目标那半。
    fn poke32(&self, addr: usize, value: u32) -> Result<()> {
        let base = addr & !0x7;
        let old = self.peek(base)?;
        let new = if addr & 0x4 != 0 {
            (old & 0x0000_0000_FFFF_FFFF) | ((value as u64) << 32)
        } else {
            (old & 0xFFFF_FFFF_0000_0000) | value as u64
        };
        self.poke(base, new)
    }

    // 第 9 个及以后的参数从 entry_sp 算，不要用 regs.sp()：那是漂移过的栈指针。
    #[cfg(target_arch = "x86_64")]
    fn arg(&self, entry_sp: usize, regs: &Registers, n: usize) -> Result<u64> {
        let arg = if n < 6 {
            regs.arg(n)
        } else {
            let n = n - 6;
            self.peek(entry_sp + 8 * n + 8 /* call */)?
        };

        Ok(arg)
    }

    /// AAPCS32 取参：前 4 个在 r0..r3，第 5 个起按 **4 字节**从 entry_sp 递增。
    /// jlong 占两个槽这件事在索引表里已经算进槽号了，这里只管槽。
    #[cfg(target_arch = "aarch64")]
    fn arg(&self, entry_sp: usize, regs: &Registers, n: usize) -> Result<u64> {
        if self.arch == Arch::A32 {
            if n < 4 {
                return Ok(regs.arg(n));
            }
            return Ok(self.peek32(entry_sp + 4 * (n - 4))? as u64);
        }

        let arg = if n < 8 {
            regs.arg(n)
        } else {
            let n = n - 8;
            self.peek(entry_sp + 8 * n)?
        };

        Ok(arg)
    }

    fn set_arg(&self, entry_sp: usize, regs: &mut Registers, n: usize, value: u64) -> Result<()> {
        if self.arch == Arch::A32 {
            if n < 4 {
                regs.set_arg(n, value);
            } else {
                self.poke32(entry_sp + 4 * (n - 4), value as u32)?;
            }
            return Ok(());
        }

        let args_on_regs = arch_select!(6, 8);

        if n < args_on_regs {
            regs.set_arg(n, value);
        } else {
            self.poke(entry_sp + 8 * (n - args_on_regs), value)?;
        }
        
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn set_return_addr(&self, regs: &mut Registers, addr: usize, alloc: bool) -> Result<()> {
        // x86_64 stores return address on the stack
        if alloc {
            regs.set_sp(regs.sp() - 8);
        }
        self.poke(regs.sp(), addr as _)
    }

    #[cfg(target_arch = "aarch64")]
    fn set_return_addr(&self, regs: &mut Registers, addr: usize, _alloc: bool) -> Result<()> {
        regs.set_lr(addr);
        Ok(())
    }

    fn alloc(&self, regs: &mut Registers, data: &[u8]) -> Result<usize> {
        let new_sp = (regs.sp() - data.len()) & !0x7;

        let local_iov = IoSlice::new(data);
        let remote_iov = RemoteIoVec { base: untag(new_sp), len: data.len() };
        process_vm_writev(self.pid, &[local_iov], &[remote_iov])?;

        regs.set_sp(new_sp);

        Ok(new_sp)
    }

    

    // single step for debug
    #[allow(dead_code)]
    fn debug_call(&self) -> Result<()> {
        let pid = self.pid;

        let maps = Process::new(pid.as_raw())?.maps()?;
        let maps: Vec<_> = maps.into_iter().collect();

        loop {
            ptrace::step(self.pid, None)?;
            let status = waitpid(self.pid, Some(WaitPidFlag::__WALL))?;

            if let WaitStatus::Stopped(_, Signal::SIGTRAP) = status {
                let regs = self.regs()?;
                let found = maps.iter().any(|map| {
                    let pc = regs.pc() as u64;
                    let (begin, end) = map.address;

                    if pc < begin || pc >= end {
                        return false
                    }

                    let map_base = maps.iter().find(|m| m.pathname == map.pathname);
                    match map_base {
                        Some(map) => {
                            debug!("[{}] pc=0x{:x}, sp=0x{:x} {:?}", pid, pc - begin, regs.sp(), map.pathname);
                            true
                        }
                        None => false
                    }
                });

                if !found {
                    debug!("[{}] pc=0x{:x}, sp=0x{:x}", pid, regs.pc(), regs.sp());
                }

                continue
            }

            debug!("[{}] exiting: {:?}", pid, status);
            break
        }

        Ok(())
    }



    /// 把目标同步到"可以安全改写寄存器"的停点。
    ///
    /// 背景：zygote 的主线程常年阻塞在 `epoll_wait` 里。此时只改 pc 是没用的 ——
    /// 内核在系统调用返回时会走自己的路径重写寄存器，我们设的 pc 被丢掉，
    /// 那个函数根本不会被调用（实测：`remote call never returned`）。
    ///
    /// 用 `PTRACE_SYSCALL` 跑一次，让进程落到 syscall 入口/出口的停点上，
    /// 在那种停点上改写寄存器才会真正生效。
    

    /// 一直跑到**真的回到 return_addr** 为止；途中被信号打断就原样转发再继续。
    ///
    /// 为什么需要它：zygote 是常驻 fork 服务，SIGCHLD 极其频繁。原来的调用方式是
    /// "cont 一次 → wait 一次 → 比对 pc"，被信号打断时会误判成 wrong return address
    /// （实测：+4 秒注入 zygote 必失败）。原来的全局等待接口对非 SIGTRAP/SIGSEGV 的
    /// 停点直接 bail，也不适合这种场景。
    ///
    /// v1.0.3 关键修复（`remote call never returned` 的根因）：
    /// 旧实现把 SIGSEGV 当成"自己的停点"吞掉（`pending = None`）后继续 cont。
    /// 但远程调用的代码段一旦真的崩了，pc 就停在崩溃指令上，cont 回去立刻再崩，
    /// 白白空转 512 次才 bail —— 这 512 次循环里目标进程被反复停住，
    /// 表现就是"卡启动 + 最后报 remote call never returned"。
    ///
    /// 现在的语义：**pc 没回到 return_addr 的致命信号 = 这次远程调用已经失败**，
    /// 立刻退出循环、把诊断写进 inject.log，交给上层恢复寄存器并 detach。
    fn wait_until_return(&self, return_addr: usize) -> Result<Registers> {
        let mut pending: Option<Signal> = None;

        for _ in 0..512 {
            ptrace::cont(self.pid, pending.take())
                .map_err(|e| anyhow!("[{}] cont failed: {e}", self.pid))?;

            let status = waitpid(self.pid, Some(WaitPidFlag::__WALL))
                .map_err(|e| anyhow!("[{}] waitpid failed: {e}", self.pid))?;

            let regs = self.regs()?;
            // AArch32 的返回地址可能带 Thumb 位（bit0），比较时统一抹掉
            if (regs.pc() & !1) == (return_addr & !1) {
                return Ok(regs)
            }

            if let WaitStatus::Stopped(_, sig) = status {
                // 致命信号：SIGSEGV/SIGBUS/SIGILL/SIGABRT/SIGSYS。
                // 只要 pc 没回到返回地址，就说明是我们这次远程调用把目标打崩了，
                // 继续 cont 只会原地空转（旧版就是这样卡满 512 次的）。
                if matches!(sig, Signal::SIGSEGV | Signal::SIGBUS | Signal::SIGILL
                                 | Signal::SIGABRT | Signal::SIGSYS) {
                    self.report_crash(sig, &regs, return_addr);
                    bail!(
                        "[{}] remote call crashed: sig={:?} pc={:#x} lr={:#x} sp={:#x} (expected return {:#x})",
                        self.pid, sig, regs.pc(), regs.lr(), regs.sp(), return_addr
                    )
                }

                // 其它（典型就是 SIGCHLD）原样递送回去，让进程继续它自己的事。
                // SIGTRAP/SIGSTOP 是我们自己的停点语义，不递送。
                pending = if matches!(sig, Signal::SIGTRAP | Signal::SIGSTOP) {
                    None
                } else {
                    Some(sig)
                };
            } else {
                pending = None;
            }

            debug!("[{}] interrupted (pc={:#x}), delivering {:?}", self.pid, regs.pc(), pending);
        }

        bail!("[{}] remote call never returned to {return_addr:#x}", self.pid)
    }

    /// 从崩溃现场的 x29 帧指针开始，最多向上读 6 层 `(next_fp, saved_lr)`。
    /// 只用于 AArch64；每一层都通过 ptrace 读目标内存，任何失败立即停止。
    #[cfg(target_arch = "aarch64")]
    fn crash_backtrace(&self, regs: &Registers) -> Option<String> {
        if self.arch != Arch::A64 {
            return None;
        }
        let pid = self.pid.as_raw();
        let loader = "liblsposed_loader.so";
        let bounds = module_bounds(pid, loader);
        let mut fp = untag(regs.regs.regs[29] as usize);
        let mut frames: Vec<usize> = Vec::new();
        for _ in 0..6 {
            if fp == 0 {
                break;
            }
            let next = match self.peek(fp) {
                Ok(v) => untag(v as usize),
                Err(_) => break,
            };
            let Some(lr_slot) = fp.checked_add(8) else { break };
            let saved = match self.peek(lr_slot) {
                Ok(v) => untag(v as usize),
                Err(_) => break,
            };
            if saved != 0 {
                frames.push(saved);
            }
            if next == 0 || next <= fp || next - fp > 0x100000 {
                break;
            }
            fp = next;
        }
        if frames.is_empty() {
            return Some("CRASH bt: <unavailable>".to_string());
        }
        let parts: Vec<String> = frames.iter().enumerate().map(|(i, &addr)| {
            let tag = match bounds {
                Some((base, end)) if addr >= base && addr < end => {
                    format!("{addr:#x}(loader+{:#x})", addr - base)
                }
                _ => format!("{addr:#x}"),
            };
            format!("#{i}={tag}")
        }).collect();
        Some(format!("CRASH bt: {}", parts.join(" ")))
    }

    #[cfg(not(target_arch = "aarch64"))]
    fn crash_backtrace(&self, _regs: &Registers) -> Option<String> { None }

    /// 远程调用崩溃时的现场取证。
    ///
    /// 只靠 `remote call never returned` 一句话是查不出问题的：必须知道
    /// 崩在哪个 .so 的哪个偏移上。这里把 pc/lr/sp 和 maps 反查结果写进 inject.log，
    /// 顺便把 bridge 的 ZLB_TRACE_BUF 落盘（bridge 自己写不出文件）。
    fn report_crash(&self, sig: Signal, regs: &Registers, return_addr: usize) {
        let pid = self.pid.as_raw();
        let pc = regs.pc();
        let lr = regs.lr();
        let sp = regs.sp();

        let location = match maps_lookup(pid, pc) {
            Some((path, offset, start)) => format!("{path}+{offset:#x} (map@{start:#x})"),
            None => "<unmapped>".to_string(),
        };

        tlog(format!(
            "[{pid}] CRASH sig={sig:?} pc={pc:#x} lr={lr:#x} sp={sp:#x} \
             expected_return={return_addr:#x} at={location}"
        ));
        if let Some(bt) = self.crash_backtrace(regs) {
            tlog(format!("[{pid}] {bt}"));
        }

        // 目标里已经加载了 bridge 才有 trace 可读；读不到就只留一行说明
        if let Ok(wrapper) = TraceeWrapper::new(self) {
            let lib = if self.arch == Arch::A32 {
                "liblsposed_loader32.so"
            } else {
                "liblsposed_loader.so"
            };
            let trace_buf_addr = wrapper.find_symbol_addr(lib, "ZLB_TRACE_BUF").ok();
            let trace_len_addr = wrapper.find_symbol_addr(lib, "ZLB_TRACE_LEN").ok();
            if trace_buf_addr.is_some() && trace_len_addr.is_some() {
                dump_bridge_trace(&wrapper, self, lib, trace_buf_addr, trace_len_addr, None);
            } else {
                tlog(format!("[{pid}] CRASH: {lib} 未加载，无 bridge trace"));
            }
        }
    }

    fn call(&self, regs: &Registers, func: usize, args: &[u64], return_addr: usize) -> Result<u64> {
        // ⚠ 这里原本插了 `sync_to_syscall_stop()`，用于把卡在 epoll_wait 里的目标
        // 拽到 syscall 停点再改 pc。**实测它会卡死开机**（PTRACE_SYSCALL 拽 zygote
        // 会把整个启动流程挂住，system_server 起不来）。
        // 已撤掉；`sync_to_syscall_stop()` 的实现保留在下方供后续改造参考
        // （比如只在"确实不在 syscall 里"时用，或改走枚举线程选一个空闲线程）。

        let retval: Result<u64> = try {
            let mut regs = regs.clone();

            // 32 位（AAPCS32）：4 个寄存器参数 + 4 字节栈槽；64 位：8 + 8。
            let a32 = self.arch == Arch::A32;
            let args_on_regs = if a32 { 4 } else { arch_select!(6, 8) };
            let slot = if a32 { 4 } else { 8 };
            let remain = args.len().saturating_sub(args_on_regs);

            regs.set_sp(regs.sp().saturating_sub(remain * slot));

            // AAPCS 要求 8 字节对齐（64 位下更严格，直接按 16 对齐也无害）
            regs.set_sp(if a32 { regs.sp() & !0x7 } else { regs.sp() & !0xF });

            // pass arguments
            // 注意：这里传的是**远程调用**的参数，栈参数按调用时的 sp 排，
            // 跟 SpecializeCommon 的 entry_sp 不是一回事，不能混用。
            for (i, arg) in args.iter().copied().enumerate() {
                if i < args_on_regs {
                    regs.set_arg(i, arg);
                } else {
                    let addr = regs.sp() + slot * (i - args_on_regs);
                    if a32 {
                        self.poke32(addr, arg as u32)?;
                    } else {
                        self.poke(addr, arg)?;
                    }
                }
            }

            regs.set_pc(func);  // jump to func（32 位下顺带维护 Thumb 位）

            self.set_return_addr(&mut regs, return_addr, true)?;

            // all ready, run!
            self.set_regs(&regs)?;

            // 循环等待"真的回到 return_addr"——被 SIGCHLD 之类的信号打断也要继续等；
            // 崩在别的指令上（v1.0.3）会立刻 Err 返回，不再空转。
            regs = self.wait_until_return(return_addr)?;

            regs.return_value()
        };

        // restore regs
        self.set_regs(regs)?;

        retval
    }
}

impl Drop for Tracee {
    fn drop(&mut self) {
        debug!("[{}] detaching...", self.pid);

        if let Err(err) = self.detach_once(None, false) {
            error!("[{}] failed to detach: {}", self.pid, err);
            return
        }

        // v0.5.4：正常成功路径不再回读 /proc/<pid>/status，TracerPid 只在
        // detach 失败或 debug 模式下取证，压缩瞬态痕迹窗口与一次文件读取。
        if common::logcfg::debug_enabled() {
            match tracer_pid_of(self.pid.as_raw()) {
                Some(0) => {}
                Some(other) => tlog(format!(
                    "[{}] 调试核验：detach 后 TracerPid={other}（有其它 tracer 叠加）",
                    self.pid
                )),
                None => {}
            }
        }
    }
}


mod args {
    use std::fmt::{Debug, Formatter};

    pub enum Arg {
        Numeric(u64),
        Slice(Vec<u8>)
    }

    impl Debug for Arg {
        fn fmt(&self, fmt: &mut Formatter<'_>) -> std::fmt::Result {
            match self {
                Arg::Numeric(value) => {
                    write!(fmt, "Numeric(0x{:x})", value)
                }
                Arg::Slice(value) => {
                    write!(fmt, "Slice([ data_len = {} ]))", value.len())
                }
            }
        }
    }

    pub trait UnsizedKind : Into<u64> {
        #[inline]
        fn into_arg(self) -> Arg {
            Arg::Numeric(self.into())
        }
    }

    impl<T : Into<u64>> UnsizedKind for T { }

    pub trait SizedKind : Into<i64> {
        #[inline]
        fn into_arg(self) -> Arg {
            Arg::Numeric(self.into() as u64)
        }
    }

    impl<T : Into<i64>> SizedKind for T { }

    pub trait SizeKind : Into<usize> {
        #[inline]
        fn into_arg(self) -> Arg {
            Arg::Numeric(self.into() as u64)
        }
    }

    impl<T : Into<usize>> SizeKind for T { }

    pub trait SliceKind<'a> : Into<&'a [u8]> {
        fn into_arg(self) -> Arg {
            Arg::Slice(self.into().to_vec())
        }
    }

    impl<'a, T : Into<&'a [u8]>> SliceKind<'a> for T { }
}

macro_rules! arg {
    ($arg: expr) => {
        {
            use args::*;
            match $arg {
                arg => (&arg).into_arg()
            }
        }
    };
}

macro_rules! args {
    ($( $arg : expr ),*) => {
        &[ $(arg!($arg)),* ]
    };
}


trait ToUnixString {
    fn unix(self) -> Vec<u8>;
}

impl<T : Into<Vec<u8>>> ToUnixString for T {
    fn unix(self) -> Vec<u8> {
        CString::new(self)
            .expect("the supplied str contains an internal 0 byte")
            .into_bytes_with_nul()
    }
}


/// v0.5.7：轻量 maps 快照。
///
/// 旧实现用 `procfs::MemoryMap`，每条记录都带 `PathBuf`；Android 上 3000+ 行
/// maps 里绝大多数是匿名段，光是给它们构造/丢弃 `PathBuf` 就是纯浪费。这里只
/// 保留地址区间与路径原文（`Option<String>`），解析 = 一次 `read_to_string` +
/// 单遍切分，不再走 procfs 的逐字段结构体装配。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FastMap {
    pub(crate) start: usize,
    pub(crate) end: usize,
    /// 路径列原文（`/data/.../libfoo.so`、`[stack]`、`memfd:xxx (deleted)` 等）；
    /// 匿名映射为 `None`。
    pub(crate) path: Option<String>,
}

/// 纯函数：解析 `/proc/<pid>/maps` 文本。
///
/// 行格式：`start-end perms offset dev inode [pathname]`，pathname 可含空格，
/// 因此其余四列跳过后要把剩下的部分整体拼回（不能只取第 6 列）。
pub(crate) fn parse_maps_text(text: &str) -> Vec<FastMap> {
    let mut out = Vec::with_capacity(256);
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(range) = it.next() else { continue };
        let Some((s, e)) = range.split_once('-') else { continue };
        let (Ok(start), Ok(end)) = (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16)) else {
            continue;
        };
        if start >= end { continue; }
        // perms / offset / dev / inode 四列固定存在，直接跳过。
        for _ in 0..4 {
            if it.next().is_none() { break; }
        }
        let rest: Vec<&str> = it.collect();
        let path = if rest.is_empty() { None } else { Some(rest.join(" ")) };
        out.push(FastMap { start, end, path });
    }
    out.sort_by_key(|m| m.start);
    out
}

/// 纯函数：从 dynsym 里挑出可导出的条目。
///
/// 三个条件缺一不可：已定义（`shndx != 0`）、名字非空、未被 VERSYM_HIDDEN 标记。
/// 预建之后，每次注入的符号装配就只剩一次 `HashSet` 插入。
fn collect_exported_syms(
    syms: &[RSym],
    hidden: &[bool],
) -> Vec<(String, usize)> {
    syms.iter()
        .enumerate()
        .filter(|(i, s)| {
            s.shndx != 0 && !s.name.is_empty() && !hidden.get(*i).copied().unwrap_or(false)
        })
        .map(|(_, s)| (s.name.clone(), s.value))
        .collect()
}

/// 纯函数：与旧 procfs 行为等价地按文件名登记模块基址。
///
/// 只认绝对路径（`[stack]`/`memfd:` 这类特殊项天然被排除），同名多段映射
/// 只保留地址最靠前的一段 —— 即映射首段基址。
pub(crate) fn build_modules(maps: &[FastMap]) -> HashMap<String, (PathBuf, usize)> {
    let mut modules = HashMap::new();
    for map in maps {
        let Some(raw) = map.path.as_deref() else { continue };
        if !raw.starts_with('/') { continue; }
        let Some(name) = raw.rsplit('/').next() else { continue };
        if name.is_empty() { continue; }
        modules
            .entry(name.to_string())
            .or_insert_with(|| (PathBuf::from(raw), map.start));
    }
    modules
}

struct TraceeWrapper<'a> {
    tracee: &'a Tracee,
    maps: Vec<FastMap>,
    modules: HashMap<String, (PathBuf, usize)>,
    /// v0.2：memfd 加载出来的 bridge 句柄（`android_dlopen_ext` 返回值）。
    ///
    /// 非 0 时，bridge 的符号一律走远程 `dlsym(handle, name)` —— memfd 的映射
    /// 在 maps 里没有 `liblsposed_loader.so` 这个名字，原来的"按文件名反查基址"
    /// 会直接失败。系统库（libc/libdl）仍然走 maps 解析，两者互不影响。
    dyn_handle: u64,
    /// 与 `dyn_handle` 配套的文件名，只有 `find_symbol_addr` 的 lib 参数
    /// 与它相等时才改走 dlsym，避免把 libc 的符号也塞进 bridge 句柄里找。
    dyn_name: String,
    /// v0.2.2：bridge 由自研私有装载器映射（不在 solist/maps 中）。
    dyn_private: bool,
    /// v0.3.0：私有装载器保留的连续虚拟映射 [base, base+len)，用于 munmap 自卸载。
    /// 系统 dlopen 路径恒为 0。
    dyn_private_base: u64,
    dyn_private_len: u64,
    private_syms: HashMap<String, usize>,
}

impl<'a> TraceeWrapper<'a> {
    fn new(tracee: &'a Tracee) -> Result<Self> {
        let mut instance = Self {
            tracee,
            maps: Vec::new(),
            modules: HashMap::new(),
            dyn_handle: 0,
            dyn_name: String::new(),
            dyn_private: false,
            dyn_private_base: 0,
            dyn_private_len: 0,
            private_syms: HashMap::new(),
        };

        instance.update_maps()?;

        Ok(instance)
    }
    
    fn pid(&self) -> Pid {
        self.tracee.pid
    }

    /// v0.5.7：只读一次 `/proc/<pid>/maps` 文本，单遍建轻量快照 + 模块表。
    /// 旧实现走 procfs 的强类型解析，每行都要装 `PathBuf` 再排序，实测占掉
    /// 单次注入里相当一段固定开销。
    fn update_maps(&mut self) -> Result<()> {
        let path = format!("/proc/{}/maps", self.pid().as_raw());
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("read {path}"))?;
        self.maps = parse_maps_text(&text);
        self.modules = build_modules(&self.maps);
        Ok(())
    }
    
    fn call(&self, func: usize, args: &[Arg], return_addr: Option<usize>) -> Result<u64> {
        self.call_ex(func, args, return_addr).map(|(ret, _)| ret)
    }

    /// 与 `call` 相同，但把第一个 `Arg::Slice` 在**目标进程里**的远程地址一并返回。
    ///
    /// 调用返回后那块内存仍然有效：`alloc` 把它放在当前 sp 之下，而目标处于 ptrace
    /// 停止态不会自己动栈；直到下一次远程调用才会被新栈帧覆盖 —— 所以要读回
    /// 必须紧接着做，中间不能插任何别的远程调用。
    fn call_ex(&self, func: usize, args: &[Arg], return_addr: Option<usize>) -> Result<(u64, Option<usize>)> {
        debug!("[{}] remote call: func=0x{:x} args={:?} return_addr={:?}", self.pid(), func, args, return_addr);

        let tracee = self.tracee;
        let backup = tracee.regs()?;

        let res: Result<(u64, Option<usize>)> = try {
            let mut regs = backup.clone();
            let mut real_args = Vec::new();
            let mut slice_addr = None;

            for arg in args {
                real_args.push(match arg {
                    Arg::Numeric(arg) => *arg,
                    Arg::Slice(data) => {
                        let addr = tracee.alloc(&mut regs, data.as_slice())? as usize;
                        slice_addr = Some(addr);
                        addr as u64
                    }
                });
            }

            let return_addr = return_addr.unwrap_or(self.find_module("libc.so")?.1);
            let ret = tracee.call(&regs, func, &real_args, return_addr)?;
            (ret, slice_addr)
        };

        tracee.set_regs(&backup)?;

        res
    }
    
    fn read_string(&self, addr: usize) -> Result<String> {
        let mut buffer: Vec<u8> = Vec::new();
        let mut ptr = addr;

        loop {
            let end = self.tracee.peek(ptr)?
                .to_le_bytes()
                .iter()
                .copied()
                .any(|ch| {
                    let skip = ch == 0;
                    if !skip {
                        buffer.push(ch);
                    }
                    skip
                });

            if end {
                break
            }

            ptr += 8;
        }

        Ok(String::from_utf8(buffer)?)
    }

    //noinspection RsUnresolvedPath
    fn read_jstring(&self, jnienv: usize, jstring: usize) -> Result<String> {
        let tracee = self.tracee;
        // 每一步都带上地址：读目标内存失败(EIO)时，这个指针值是唯一有用的线索
        let functions = tracee.peek(jnienv)
            .with_context(|| format!("peek JNIEnv@{jnienv:#x}"))? as usize;
        let alloc_off = mem::offset_of!(JNINativeInterface__1_6, GetStringUTFChars);
        let release_off = mem::offset_of!(JNINativeInterface__1_6, ReleaseStringUTFChars);
        let alloc = tracee.peek(functions + alloc_off)
            .with_context(|| format!("peek GetStringUTFChars@{}", functions + alloc_off))? as usize;
        let release = tracee.peek(functions + release_off)
            .with_context(|| format!("peek ReleaseStringUTFChars@{}", functions + release_off))? as usize;

        let ptr = self.call(alloc, args!(jnienv, jstring, 0u64), None)? as usize;
        let result = self.read_string(ptr);
        self.call(release, args!(jnienv, jstring, ptr), None)?;

        result
    }

    fn find_module(&self, name: &str) -> Result<&(PathBuf, usize)> {
        self.modules.get(name)
            .context(format!("[{}] failed to find module {name}", self.pid()))
    }

    fn find_symbol_addr(&self, lib: &str, func: &str) -> Result<usize> {
        // v0.2：memfd 加载的 bridge 在 maps 里没有文件名可查，改走远程 `dlsym`。
        // 句柄是 `android_dlopen_ext` 返回的 soinfo*，bionic 标准用法；
        // 对函数和全局变量都返回真实地址（静态变量拿到的是变量地址）。
        // 只有 lib 与 bridge 文件名相等才走这里，避免把 libc 的符号也塞进这个句柄。
        if self.dyn_private && lib == self.dyn_name {
            return self.private_syms.get(func).copied()
                .ok_or_else(|| anyhow!("private sym {func} not found"));
        }
        if self.dyn_handle != 0 && lib == self.dyn_name {
            let dlsym_addr = self.find_symbol_addr("libdl.so", "dlsym")?;
            let base = self.find_module("libc.so")?.1;

            let mut name = func.as_bytes().to_vec();
            name.push(0);

            let addr = self.call(dlsym_addr, args!(self.dyn_handle, name), Some(base))? as usize;
            if addr == 0 {
                bail!("dlsym({}::{func}) 返回 null", self.dyn_name);
            }
            return Ok(addr);
        }

        let (lib, base) = self.find_module(lib)?;
        let offset = symbols::resolve(lib, func)?;  // Todo: cache results?

        Ok(base + offset)
    }
}

// return true to inject, or false to skip
fn check_process(wrapper: &TraceeWrapper, args: &[u64], filter: Option<&FilterFn>) -> Result<bool> {
    // 把 22 个原始参数全打出来。期望形状（SDK 35 / 22 参）：
    // ptr, int, int, ptr, int, ptr, long, long, long, int,
    // ptr, ptr, bool, bool, ptr, ptr, bool, ptr, ptr, bool, bool, bool
    // 哪一项不像它该有的类型，就说明栈参数又取错位了。
    {
        let dump: Vec<String> = args.iter().map(|v| format!("{v:#x}")).collect();
        debug!("[{}] raw args({}): {}", wrapper.pid(), args.len(), dump.join(" "));
    }

    let args = SpecializeArgs::from(args.as_ptr() as *mut _);

    let jnienv = unsafe { *(args.env as *const usize) };
    let process_name = unsafe { *(args.managed_nice_name as *const usize) };
    let app_data_dir = unsafe { *(args.managed_app_data_dir as *const usize) };

    let uid = unsafe { *(args.uid as *const libc::uid_t) };
    debug!(
        "[{}] uid={uid} jnienv={jnienv:#x} nice={process_name:#x} datadir={app_data_dir:#x} argc={}",
        wrapper.pid(), args.as_slice().len()
    );

    // 读 jstring 失败不要冒泡成错误：那会让整个注入流程 abort，
    // 而不是"这个进程不匹配 -> 跳过"。阶段 1 只关心白名单里的包，
    // 其他几百个进程读不动是正常的（刚 exec、正在退出、32 位等）。
    let package_name: Option<String> = if app_data_dir != 0 {
        match wrapper.read_jstring(jnienv, app_data_dir) {
            Ok(dir) => dir.rfind('/').map(|i| dir[i + 1 ..].to_string()),
            Err(err) => {
                debug!("[{}] skip: 读 app_data_dir 失败 ({err})", wrapper.pid());
                return Ok(false)
            }
        }
    } else {
        None
    };
    debug!("[{}] package_name={package_name:?}", wrapper.pid());

    let process_name: Option<String> = if process_name != 0 {
        match wrapper.read_jstring(jnienv, process_name) {
            Ok(name) => Some(name),
            Err(err) => {
                debug!("[{}] skip: 读 nice_name 失败 ({err})", wrapper.pid());
                return Ok(false)
            }
        }
    } else {
        None
    };
    debug!("[{}] process_name={process_name:?}", wrapper.pid());

    if let Some(filter) = filter {
        // 包名来自目标进程的 JNI 字符串：理论上不会含 NUL，但一旦含了，
        // `CString::new().unwrap()` 会让 zloader 守护整个 panic 掉，
        // 连带所有正在注入的进程一起失败。判不了就当作"不该注入"。
        let pkg = match package_name.as_ref() {
            None => None,
            Some(pkg) => match CString::new(pkg.as_str()) {
                Ok(c) => Some(c),
                Err(_) => {
                    tlog(&format!(
                        "[{}] 包名含内部 NUL，跳过注入判定: {pkg:?}",
                        wrapper.pid()
                    ));
                    return Ok(false)
                }
            }
        };
        let pkg = match &pkg {
            None => ptr::null(),
            Some(pkg) => pkg.as_ptr()
        };

        // 进程名只是分流辅助信息（filter 里通常不看它），含 NUL 时传 null 即可，
        // 没必要因此拒绝整个进程。
        let name = match process_name {
            None => None,
            Some(name) => match CString::new(name.as_str()) {
                Ok(c) => Some(c),
                Err(_) => {
                    debug!("[{}] 进程名含内部 NUL，按 null 传给 filter", wrapper.pid());
                    None
                }
            }
        };
        let name = match &name {
            None => ptr::null(),
            Some(name) => name.as_ptr()
        };
        return if filter(uid, pkg, name) {
            Ok(true)
        } else {
            Ok(false) 
        }
    }

    Ok(true)
}

// dlopen api bridge, and return address of pre & post specialize hook
/// v0.2.2：在目标进程内用自研私有装载器加载桥接库；v0.2.4 起改为本地重定位 + 批量写。
///
/// 全程不调用 `android_dlopen_ext`，也不把模块登记进 bionic solist：
///   1. 远程 `mmap(NULL, total, PROT_NONE, PRIVATE|ANON)` 预留连续地址；
///   2. 逐 PT_LOAD `mprotect(RW)`，把文件内容拼进本地连续镜像（bss 天然为 0）；
///   3. 在本地镜像上算好全部 RELATIVE / GLOB_DAT / JUMP_SLOT / ABS / RELR；
///   4. 独立 PF_X 段用空名 memfd 文件背书为 RX（写入后立即关闭 fd），
///      其余段用 `process_vm_writev` 整段批量写入；
///   5. 逐页按 PF_R/PF_W/PF_X 收口权限，RELRO 单独只读；
///   6. 调用 `DT_INIT` / `DT_INIT_ARRAY`，并维护私有符号表供后续 find_symbol_addr。
///
/// 目标 maps 里代码段是 `/memfd:` 文件背书 r-xp，数据段是匿名 rw/r，solist 不新增节点。
fn local_read_u32(buf: &[u8], off: usize) -> Result<u32> {
    let b = buf.get(off..off + 4).ok_or_else(|| anyhow!("remote-elf: 重定位本地读越界"))?;
    Ok(u32::from_le_bytes(b.try_into().unwrap()))
}

fn local_read_u64(buf: &[u8], off: usize) -> Result<u64> {
    let b = buf.get(off..off + 8).ok_or_else(|| anyhow!("remote-elf: 重定位本地读越界"))?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

fn target_sys_ret(v: u64, is64: bool) -> i64 {
    if is64 {
        return v as i64;
    }
    // ARM32 的 mmap 成功返回值常在高地址（如 0xb7xxxxxx），不能一律按 i32 符号扩展，
    // 否则会把合法指针误判成负数。只有内核 errno 区间 0xffff_f001..=0xffff_ffff 才取负。
    let u = v as u32;
    if u >= 0xffff_f001 { (u as i32) as i64 } else { u as i64 }
}

fn remote_memfd_create(
    wrapper: &TraceeWrapper,
    libc_base: usize,
    memfd_addr: Option<usize>,
    syscall_addr: Option<usize>,
    is64: bool,
) -> Result<i32> {
    let flags = (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as u64;
    let call = |flags: u64| -> Result<i64> {
        let ret = if let Some(addr) = memfd_addr {
            wrapper.call(addr, args!(b"\0".as_slice(), flags), Some(libc_base))?
        } else if let Some(addr) = syscall_addr {
            // aarch64 SYS_memfd_create=279；ARM EABI=385（NDK asm/unistd-eabi.h）。
            // 不能直接用 libc 常量：注入器本身可能是 64 位，但目标是 32 位进程。
            let nr = if is64 { 279u64 } else { 385u64 };
            wrapper.call(addr, args!(nr, b"\0".as_slice(), flags), Some(libc_base))?
        } else {
            bail!("remote-elf: 目标 libc 无 memfd_create/syscall");
        };
        Ok(target_sys_ret(ret, is64))
    };
    let mut fd = call(flags)?;
    if fd == -libc::EINVAL as i64 {
        // 老内核不支持 MFD_ALLOW_SEALING：降级为仅 CLOEXEC，密封步骤随后也会降级。
        fd = call(libc::MFD_CLOEXEC as u64)?;
    }
    if fd < 0 { bail!("remote-elf: memfd_create 返回 {fd}"); }
    Ok(fd as i32)
}

/// 将逐页权限表合并为连续同权限区间。`pages` 必须按 vaddr 升序；
/// 文件背书页被跳过留下的空洞会自然拆成前后两段，绝不会跨空洞合并。
fn coalesce_page_prots(pages: &[(usize, u64)], ps: usize) -> Vec<(usize, usize, u64)> {
    let mut out: Vec<(usize, usize, u64)> = Vec::new();
    for &(v, want) in pages {
        if let Some((start, len, prot)) = out.last_mut() {
            if *prot == want && start.checked_add(*len) == Some(v) {
                *len += ps;
                continue;
            }
        }
        out.push((v, ps, want));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn remote_file_back_page(
    wrapper: &TraceeWrapper,
    libc_base: usize,
    start: usize,
    page_len: usize,
    bytes: &[u8],
    memfd_addr: Option<usize>,
    syscall_addr: Option<usize>,
    ftruncate_addr: usize,
    write_addr: usize,
    fcntl_addr: Option<usize>,
    close_addr: usize,
    mmap_addr: usize,
    is64: bool,
) -> Result<()> {
    if bytes.len() != page_len {
        bail!("remote-elf: PF_X 页长度不一致 bytes={} page_len={page_len}", bytes.len());
    }
    let fd = remote_memfd_create(wrapper, libc_base, memfd_addr, syscall_addr, is64)?;
    let result = (|| -> Result<()> {
        let ret = wrapper.call(ftruncate_addr, args!(fd, page_len as u64), Some(libc_base))?;
        let r = target_sys_ret(ret, is64);
        if r != 0 { bail!("remote-elf: memfd ftruncate 返回 {r}"); }
        // 目标页已预留并 mprotect(RW)。一次 process_vm_writev 把整段内容放进目标进程，
        // 再让目标侧 write(fd, start+written, remaining) 直接读该段写 memfd；
        // 不再借 16 KiB 目标栈中转，常规路径只有 1 次 write 系统调用。
        let n = process_vm_writev(
            wrapper.pid(),
            &[IoSlice::new(bytes)],
            &[RemoteIoVec { base: untag(start), len: page_len }],
        )?;
        if n != page_len {
            bail!("remote-elf: PF_X 段 process_vm_writev 返回 {n}，期望 {page_len}");
        }
        let mut written = 0usize;
        while written < page_len {
            let remaining = page_len - written;
            let ret = wrapper.call(
                write_addr,
                args!(fd, untag(start).wrapping_add(written) as u64, remaining as u64),
                Some(libc_base),
            )?;
            let n = target_sys_ret(ret, is64);
            if n <= 0 {
                bail!("remote-elf: memfd write 返回 {n}（written={written} remaining={remaining}）");
            }
            let n = n as usize;
            if n > remaining {
                bail!("remote-elf: memfd write 超长返回 {n}，remaining={remaining}");
            }
            written += n;
        }
        if let Some(fcntl) = fcntl_addr {
            let seals = (libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK) as u64;
            let ret = wrapper.call(fcntl, args!(fd, libc::F_ADD_SEALS as u64, seals), Some(libc_base))?;
            let r = target_sys_ret(ret, is64);
            if r != 0 {
                // 密封是尽力而为：GKI 上可能 EPERM/EBUSY/EINVAL，不阻断文件背书。
                tlog(format!("[{}] remote memfd F_ADD_SEALS 降级: rc={r}", wrapper.pid()));
            }
        }
        let ret = wrapper.call(
            mmap_addr,
            args!(
                start as u64,
                page_len as u64,
                (libc::PROT_READ | libc::PROT_EXEC) as u64,
                (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
                fd as u64,
                0u64
            ),
            Some(libc_base),
        )?;
        let got = target_sys_ret(ret, is64);
        if got < 0 || got as usize != start {
            bail!("remote-elf: memfd MAP_FIXED 返回 {got}，期望 {start:#x}");
        }
        Ok(())
    })();
    // 成功映射后 fd 也必须立即关闭；失败分支同样关闭，绝不留 /proc/<pid>/fd 残留。
    let _ = wrapper.call(close_addr, args!(fd), Some(libc_base));
    result
}

/// v0.5.0：1.34 MB 载荷的进程内零拷贝缓存。
/// 缓存键为路径；指纹用 `(mtime_ns, len)`，命中时只做 Arc 引用计数递增。
struct CachedPayload {
    mtime_ns: i128,
    len: u64,
    bytes: Arc<Vec<u8>>,
}

static PAYLOAD_BLOB_CACHE: OnceLock<RwLock<HashMap<String, CachedPayload>>> =
    OnceLock::new();

fn payload_stamp(path: &str) -> std::io::Result<(i128, u64)> {
    let md = std::fs::metadata(path)?;
    let mtime_ns = match md.modified()?.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    };
    Ok((mtime_ns, md.len()))
}

/// 读取载荷字节并缓存。文件缺失时清掉旧条目并返回原始 `io::Error`；
/// 指纹变化时重读并原子替换缓存。读取期间文件被替换则不写入新缓存，
/// 避免把半新半旧的内容绑定到旧指纹。
fn load_payload_bytes_cached(path: &str) -> Result<Arc<Vec<u8>>> {
    let cache = PAYLOAD_BLOB_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    let (mtime_ns, len) = match payload_stamp(path) {
        Ok(stamp) => stamp,
        Err(err) => {
            cache.write().unwrap_or_else(|e| e.into_inner()).remove(path);
            return Err(err.into());
        }
    };

    {
        let guard = cache.read().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(path) {
            if entry.mtime_ns == mtime_ns && entry.len == len {
                return Ok(Arc::clone(&entry.bytes));
            }
        }
    }

    let bytes = match std::fs::read(path) {
        Ok(bytes) => Arc::new(bytes),
        Err(err) => {
            cache.write().unwrap_or_else(|e| e.into_inner()).remove(path);
            return Err(err.into());
        }
    };

    // 读后再核对一次指纹；文件在 stat/read 之间被替换时不缓存本轮数据。
    if bytes.len() as u64 == len
        && payload_stamp(path)
            .map(|(now, now_len)| now == mtime_ns && now_len == len)
            .unwrap_or(false)
    {
        let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            path.to_string(),
            CachedPayload {
                mtime_ns,
                len,
                bytes: Arc::clone(&bytes),
            },
        );
    }
    Ok(bytes)
}

/// 同一份 ELF 的解析结果缓存。只有 `PAYLOAD_BLOB_CACHE` 返回同一个 Arc 时
/// 才复用 `RemoteImage`；载荷缓存因文件变化重建后，Arc 指针不同，解析结果自动重算。
struct CachedBridge {
    data: Arc<Vec<u8>>,
    image: Arc<RemoteImage>,
}

static BRIDGE_CACHE: OnceLock<Mutex<HashMap<String, CachedBridge>>> = OnceLock::new();

/// v0.5.7：导入符号解析计划缓存。
///
/// 键 = (桥接库路径, 位宽, 载荷缓冲首地址)。载荷文件变化会让
/// `load_payload_bytes_cached` 重建 `Arc<Vec<u8>>`，首地址随之改变，
/// 旧计划自然失效 —— 与 `BRIDGE_CACHE` 的 `Arc::ptr_eq` 同源，不需要额外版本号。
/// 值 = 符号名 → (解析它的库名, 该库内偏移)，下次注入直接 `基址 + 偏移`。
type ImportPlanKey = (String, bool, usize);
static IMPORT_PLAN: OnceLock<Mutex<HashMap<ImportPlanKey, HashMap<String, (String, usize)>>>> =
    OnceLock::new();

fn cached_bridge(path: &str) -> Result<(Arc<Vec<u8>>, Arc<RemoteImage>)> {
    let data = load_payload_bytes_cached(path)?;
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        bail!("remote-elf: not an ELF");
    }
    let cache = BRIDGE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(path) {
            if Arc::ptr_eq(&entry.data, &data) {
                return Ok((Arc::clone(&entry.data), Arc::clone(&entry.image)));
            }
        }
    }

    let image = Arc::new(RemoteImage::parse(&data)?);
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(
        path.to_string(),
        CachedBridge {
            data: Arc::clone(&data),
            image: Arc::clone(&image),
        },
    );
    Ok((data, image))
}

fn remote_elf_load(wrapper: &mut TraceeWrapper, bridge: &str) -> Result<()> {
    let started = std::time::Instant::now();
    let (data, img) = cached_bridge(bridge)?;
    let data = data.as_slice();
    let data_addr = data.as_ptr() as usize;
    let resolve_started = std::time::Instant::now();

    let libc_base = wrapper.find_module("libc.so")?.1;
    let mmap_addr = wrapper.find_symbol_addr("libc.so", "mmap")?;
    let mprotect_addr = wrapper.find_symbol_addr("libc.so", "mprotect")?;
    let munmap_addr = wrapper.find_symbol_addr("libc.so", "munmap")?;
    let dlsym_addr = wrapper.find_symbol_addr("libdl.so", "dlsym")?;
    let memfd_addr = wrapper.find_symbol_addr("libc.so", "memfd_create").ok();
    let syscall_addr = wrapper.find_symbol_addr("libc.so", "syscall").ok();
    // ARM32 EABI 的 off64_t 需要 r2:r3 偶对齐，不能把 ftruncate64 的双参数直传给一个
    // 4 字节参数的 `ftruncate` 调用点；32 位目标只使用 libc 导出的 ftruncate。
    let ftruncate_addr = if img.is64 {
        wrapper.find_symbol_addr("libc.so", "ftruncate")
            .or_else(|_| wrapper.find_symbol_addr("libc.so", "ftruncate64"))?
    } else {
        wrapper.find_symbol_addr("libc.so", "ftruncate")?
    };
    let write_addr = wrapper.find_symbol_addr("libc.so", "write")?;
    let close_addr = wrapper.find_symbol_addr("libc.so", "close")?;
    let fcntl_addr = wrapper.find_symbol_addr("libc.so", "fcntl")
        .or_else(|_| wrapper.find_symbol_addr("libc.so", "fcntl64")).ok();
    let import_us = resolve_started.elapsed().as_micros();

    // 计划缓存只在本进程内复用；首次注入时为空，解析成功后回填。
    let plan_key: ImportPlanKey = (bridge.to_string(), img.is64, data_addr);
    let mut import_plan: HashMap<String, (String, usize)> = {
        let cache = IMPORT_PLAN.get_or_init(|| Mutex::new(HashMap::new()));
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&plan_key).cloned().unwrap_or_default()
    };
    let mut plan_dirty = false;
    let mut reloc_us: u128 = 0;
    let mut map_us: u128 = 0;
    let mut init_us: u128 = 0;

    let ps = common::conceal::page_size();
    let min_v = img.segments.iter().map(|s| page_down(s.vaddr, ps)).min().unwrap();
    let mut max_v = 0usize;
    for s in &img.segments {
        let end = s.vaddr.checked_add(s.memsz.max(s.filesz))
            .ok_or_else(|| anyhow!("remote-elf: PT_LOAD 地址溢出"))?;
        max_v = max_v.max(page_up(end, ps));
    }
    if max_v <= min_v { bail!("remote-elf: 映射区间为空"); }
    let total = max_v - min_v;

    let base_ret = wrapper.call(
        mmap_addr,
        args!(0u64, total as u64, 0u64, (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64, (-1i64) as u64, 0u64),
        Some(libc_base),
    )?;
    let base_i = target_sys_ret(base_ret, img.is64);
    if base_i <= 0 {
        bail!("remote-elf: mmap reserve 返回 {base_i}");
    }
    let base = base_i as usize;
    let bias = base - min_v;
    let cleanup = |w: &TraceeWrapper| {
        let _ = w.call(munmap_addr, args!(base as u64, total as u64), Some(libc_base));
    };

    let result = (|| -> Result<()> {
        // 本地镜像：把所有 PT_LOAD 的文件内容按 vaddr 拼进同一块连续缓冲，bss 保持 0。
        // 后面的重定位只改这块本地缓冲，最后按段批量写目标，避免数千次单字 poke。
        let mut local = vec![0u8; total];
        for s in &img.segments {
            if s.filesz == 0 { continue; }
            let dst = s.vaddr.checked_sub(min_v)
                .ok_or_else(|| anyhow!("remote-elf: 段地址低于映射基址"))?;
            let src_end = s.offset.checked_add(s.filesz)
                .ok_or_else(|| anyhow!("remote-elf: 段文件偏移溢出"))?;
            let dst_end = dst.checked_add(s.filesz)
                .ok_or_else(|| anyhow!("remote-elf: 段映射偏移溢出"))?;
            if dst_end > local.len() || src_end > data.len() {
                bail!("remote-elf: 段内容越界");
            }
            local[dst..dst_end].copy_from_slice(&data[s.offset..src_end]);
        }

        // 预留区当前全是 PROT_NONE；目标线程处于 ptrace 停点，整段一次 RW 即可供
        // 批量写入与文件背书 MAP_FIXED 使用，避免 4 次逐段 mprotect。最终权限仍逐页收口。
        let ret = wrapper.call(
            mprotect_addr,
            args!(base as u64, total as u64, 3u64),
            Some(libc_base),
        )?;
        let r = target_sys_ret(ret, img.is64);
        if r != 0 { bail!("remote-elf: mprotect RW 返回 {r}"); }

        // 本地重定位：RELATIVE 的 addend 直接读本地镜像；GLOB_DAT/JUMP_SLOT 只解析一次。
        // 先用桥接库的 DT_NEEDED 系统库清单在 zloader 本地解析，命中则 0 次远程 dlsym；
        // 再补默认清单兜底，最后才回退目标进程的 dlsym(RTLD_DEFAULT, name)。
        let mut probe_libs = img.needed.clone();
        for lib in ["libc.so", "libdl.so", "liblog.so", "libm.so"] {
            if !probe_libs.iter().any(|l| l == lib) {
                probe_libs.push(lib.to_string());
            }
        }
        let mut resolved: HashMap<String, usize> = HashMap::new();
        let mut resolve = |name: &str| -> Result<usize> {
            if let Some(v) = resolved.get(name) { return Ok(*v); }
            // 计划命中：库基址仍在 maps 里就直接加偏移，完全跳过符号表解析。
            if let Some((lib, off)) = import_plan.get(name) {
                if let Ok((_, base)) = wrapper.find_module(lib) {
                    let a = base + off;
                    resolved.insert(name.to_string(), a);
                    return Ok(a);
                }
            }
            for lib in &probe_libs {
                if let Ok(a) = wrapper.find_symbol_addr(lib, name) {
                    resolved.insert(name.to_string(), a);
                    if let Ok((_, base)) = wrapper.find_module(lib) {
                        if a >= *base {
                            import_plan.insert(name.to_string(), (lib.clone(), a - *base));
                            plan_dirty = true;
                        }
                    }
                    return Ok(a);
                }
            }
            let mut n = name.as_bytes().to_vec();
            n.push(0);
            let addr = wrapper.call(dlsym_addr, args!(0u64, n), Some(libc_base))? as usize;
            if addr == 0 { bail!("remote-elf: 未解析符号 {name}"); }
            resolved.insert(name.to_string(), addr);
            Ok(addr)
        };
        let reloc_started = std::time::Instant::now();
        for r in &img.relocs {
            let local_off = r.offset.checked_sub(min_v)
                .ok_or_else(|| anyhow!("remote-elf: 重定位地址低于映射基址"))?;
            if local_off.checked_add(if img.is64 { 8 } else { 4 }).map_or(true, |e| e > total) {
                bail!("remote-elf: 重定位地址越界 {:#x}", r.offset);
            }
            // v0.5.7：PT_LOAD 归属与 PF_X 文本重定位已在解析期一次性校验，
            // 热路径这里只保留本地缓冲边界检查。
            let sym = img.syms.get(r.sym)
                .ok_or_else(|| anyhow!("remote-elf: 重定位符号索引越界 sym={}", r.sym))?;
            let value: usize = if img.is64 {
                match r.typ {
                    1027 /* RELATIVE */ => {
                        let add = if r.has_addend { r.addend } else { local_read_u64(&local, local_off)? as isize };
                        (bias as isize).wrapping_add(add) as usize
                    }
                    1025 /* GLOB_DAT */ | 1026 /* JUMP_SLOT */ => {
                        if sym.shndx != 0 { bias.wrapping_add(sym.value) } else {
                            if let Some(internal) = bootstrap_override(&sym.name)
                                .and_then(|n| img.syms.iter().find(|s| s.name == n && s.shndx != 0)) {
                                bias.wrapping_add(internal.value)
                            } else { resolve(&sym.name)? }
                        }
                    }
                    257 /* ABS64 */ => {
                        let a = if sym.shndx != 0 { bias.wrapping_add(sym.value) } else { resolve(&sym.name)? };
                        let add = if r.has_addend { r.addend } else { local_read_u64(&local, local_off)? as isize };
                        (a as isize).wrapping_add(add) as usize
                    }
                    other => bail!("remote-elf: 不支持的重定位类型 {other}"),
                }
            } else {
                match r.typ {
                    23 /* R_ARM_RELATIVE */ => {
                        let add = if r.has_addend { r.addend as u32 } else { local_read_u32(&local, local_off)? };
                        (bias as u32).wrapping_add(add) as usize
                    }
                    21 /* GLOB_DAT */ | 22 /* JUMP_SLOT */ => {
                        if sym.shndx != 0 { bias.wrapping_add(sym.value) } else {
                            if let Some(internal) = bootstrap_override(&sym.name)
                                .and_then(|n| img.syms.iter().find(|s| s.name == n && s.shndx != 0)) {
                                bias.wrapping_add(internal.value)
                            } else { resolve(&sym.name)? }
                        }
                    }
                    2 /* ABS32 */ => {
                        let a = if sym.shndx != 0 { bias.wrapping_add(sym.value) } else { resolve(&sym.name)? };
                        let add = if r.has_addend { r.addend as u32 } else { local_read_u32(&local, local_off)? };
                        a.wrapping_add(add as usize)
                    }
                    other => bail!("remote-elf: 不支持的重定位类型 {other}"),
                }
            };
            if img.is64 {
                local[local_off..local_off + 8].copy_from_slice(&(value as u64).to_le_bytes());
            } else {
                local[local_off..local_off + 4].copy_from_slice(&(value as u32).to_le_bytes());
            }
        }
        reloc_us = reloc_started.elapsed().as_micros();

        let map_started = std::time::Instant::now();
        // 独立 PF_X 段：目标侧空名 memfd + 只读密封 + MAP_FIXED RX，映射后立即关闭 fd。
        let mut file_backed_pages: Vec<usize> = Vec::new();
        for s in &img.segments {
            if !can_file_back_exec_segment(s, &img.segments, ps) { continue; }
            let page_start = page_down(s.vaddr, ps);
            let page_end = page_up(s.vaddr.checked_add(s.memsz.max(s.filesz))
                .ok_or_else(|| anyhow!("remote-elf: PF_X 段尾溢出"))?, ps).min(max_v);
            let page_len = page_end - page_start;
            let local_off = page_start.checked_sub(min_v)
                .ok_or_else(|| anyhow!("remote-elf: PF_X 页低于映射基址"))?;
            let bytes = local.get(local_off..local_off + page_len)
                .ok_or_else(|| anyhow!("remote-elf: PF_X 页本地越界"))?;
            remote_file_back_page(
                wrapper, libc_base, bias + page_start, page_len, bytes,
                memfd_addr, syscall_addr, ftruncate_addr, write_addr,
                fcntl_addr, close_addr, mmap_addr, img.is64,
            )?;
            for page in (page_start..page_end).step_by(ps) {
                file_backed_pages.push(page);
            }
        }

        // 非文件背书段按 **段区间** 批量写目标：不按页取整，避免把同页邻居段的内容覆盖成零。
        // 区间包含 memsz（bss 已由本地缓冲补零），因此 bss 里的 RELATIVE 重定位也会落盘。
        for s in &img.segments {
            let len = s.memsz.max(s.filesz);
            if len == 0 { continue; }
            let start = s.vaddr;
            let end = start.checked_add(len)
                .ok_or_else(|| anyhow!("remote-elf: 段尾溢出"))?;
            let page_start = page_down(start, ps);
            let page_end = page_up(end, ps);
            if file_backed_pages.iter().any(|p| *p >= page_start && *p < page_end) { continue; }
            let local_off = start.checked_sub(min_v)
                .ok_or_else(|| anyhow!("remote-elf: 段低于映射基址"))?;
            let local_end = local_off.checked_add(len)
                .ok_or_else(|| anyhow!("remote-elf: 段本地尾溢出"))?;
            let src = local.get(local_off..local_end)
                .ok_or_else(|| anyhow!("remote-elf: 段本地越界"))?;
            let n = process_vm_writev(
                wrapper.pid(),
                &[IoSlice::new(src)],
                &[RemoteIoVec { base: untag(bias + start), len }],
            )?;
            if n != len {
                bail!("remote-elf: process_vm_writev 返回 {n}，期望 {len}");
            }
        }

        // 逐页收口权限：任一页同时 W+X 直接拒绝，绝不把代码页降成可写。
        // 先算整张权限表，再合并连续同权限页，把 ~107 次远程 mprotect 压到 3–4 次。
        let mut page_prots: Vec<(usize, u64)> = Vec::with_capacity(total / ps);
        for i in 0..(total / ps) {
            let v = min_v + i * ps;
            let mut flags = 0u32;
            for s in &img.segments {
                let end = s.vaddr.saturating_add(s.memsz.max(s.filesz));
                if v < end && s.vaddr < v + ps { flags |= s.flags; }
            }
            let want = if flags & PF_X != 0 {
                if flags & PF_W != 0 { bail!("remote-elf: PT_LOAD 页同时 W+X，拒绝 W^X 冲突"); }
                5u64
            } else if flags & PF_W != 0 { 3 } else if flags & 4 != 0 { 1 } else { 0 };
            if file_backed_pages.iter().any(|p| *p == v) {
                if want != 5 { bail!("remote-elf: 文件背书 PF_X 页权限冲突"); }
                continue; // 已是 memfd r-xp，不能再 mprotect 成匿名 r-xp
            }
            page_prots.push((v, want));
        }
        for (start, len, want) in coalesce_page_prots(&page_prots, ps) {
            let ret = wrapper.call(
                mprotect_addr,
                args!((bias + start) as u64, len as u64, want),
                Some(libc_base),
            )?;
            let r = target_sys_ret(ret, img.is64);
            if r != 0 { bail!("remote-elf: mprotect 收口返回 {r} start={start:#x} len={len:#x}"); }
        }

        if let Some((v, m)) = img.relro {
            let rs = page_down(v, ps);
            let re = page_up(v.checked_add(m).ok_or_else(|| anyhow!("remote-elf: RELRO 尾溢出"))?, ps).min(max_v);
            if re > rs {
                if file_backed_pages.iter().any(|p| *p >= rs && *p < re) {
                    bail!("remote-elf: RELRO 与文件背书 PF_X 页重叠");
                }
                let ret = wrapper.call(mprotect_addr, args!((bias + rs) as u64, (re - rs) as u64, 1u64), Some(libc_base))?;
                let r = target_sys_ret(ret, img.is64);
                if r != 0 { bail!("remote-elf: RELRO mprotect 返回 {r}"); }
            }
        }

        map_us = map_started.elapsed().as_micros();
        let init_started = std::time::Instant::now();
        // 先登记 bridge 自己（带 size 的 v2 入口），再跑构造；init 里的 dl_iterate_phdr 才能看到自己。
        if let Some(sym) = img.syms.iter().find(|s| s.name == "zlb_register_bootstrap_module_v2" && s.shndx != 0) {
            let _ = wrapper.call(
                bias + sym.value,
                args!(base as u64, total as u64, img.phoff as u64, img.phnum as u64),
                Some(libc_base),
            );
        } else if let Some(sym) = img.syms.iter().find(|s| s.name == "zlb_register_bootstrap_module" && s.shndx != 0) {
            let _ = wrapper.call(
                bias + sym.value,
                args!(base as u64, img.phoff as u64, img.phnum as u64),
                Some(libc_base),
            );
        }

        if let Some(f) = img.init {
            let _ = wrapper.call(bias + f, &[], Some(libc_base));
        }
        for slot in &img.init_array {
            // 重定位已经在 local 缓冲完成，init_array 槽位直接读本地镜像，不再 peek 目标进程。
            let local_off = slot.checked_sub(min_v)
                .ok_or_else(|| anyhow!("remote-elf: init_array 槽位低于映射基址"))?;
            let f = if img.is64 {
                local_read_u64(&local, local_off)? as usize
            } else {
                local_read_u32(&local, local_off)? as usize
            };
            if f != 0 && f != usize::MAX {
                let _ = wrapper.call(f, &[], Some(libc_base));
            }
        }
        init_us = init_started.elapsed().as_micros();
        Ok(())
    })();

    if let Err(err) = result {
        cleanup(wrapper);
        return Err(err);
    }

    // v0.5.7：导出表在解析期已预建，这里只做一次基址加法。
    let mut syms = HashMap::with_capacity(img.exported_syms.len());
    for (name, value) in &img.exported_syms {
        syms.insert(name.clone(), bias + value);
    }
    wrapper.dyn_handle = 0;
    wrapper.dyn_private = true;
    wrapper.dyn_private_base = base as u64;
    wrapper.dyn_private_len = total as u64;
    wrapper.private_syms = syms;
    wrapper.dyn_name = PathBuf::from(bridge).file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();

    // v0.5.7：**不再** `update_maps()`。
    // bridge 走私有装载器映射，本来就不在 solist/maps 的路径解析视野里；
    // `wrapper.maps` 的消费者只有 `unmap_uprobes()`（只找 `[uprobes]` 区间）
    // 与 `#[allow(dead_code)]` 的调试入口，都不需要这份快照包含刚映射的 bridge。
    // 少这一次全量 maps 重扫 = 少一次 procfs 文本解析 + 一次模块表重建。
    if plan_dirty {
        let cache = IMPORT_PLAN.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(plan_key, import_plan);
    }
    let total_us = started.elapsed().as_micros();
    tlog(format!(
        "[{}] private ELF load ok: {bridge} base={base:#x} size={total:#x} elapsed={}ms private_bridge=true (dyn_handle=0, munmap self-unload armed) maps={import_us}us reloc={reloc_us}us map={map_us}us init={init_us}us total={total_us}us",
        wrapper.pid(),
        total_us / 1000
    ));
    Ok(())
}

/// bridge 自己的 cxa/phdr 导入必须指向 bridge 内的私有实现，
/// 不能写宿主 libc 的全局 exit-handler 表。
fn bootstrap_override(name: &str) -> Option<&'static str> {
    match name {
        "__cxa_atexit" => Some("zlb_private_cxa_atexit"),
        "__cxa_finalize" => Some("zlb_private_cxa_finalize"),
        "dl_iterate_phdr" => Some("zlb_private_dl_iterate_phdr"),
        "dladdr" => Some("zlb_private_dladdr"),
        _ => None,
    }
}

const PF_X: u32 = 1;
const PF_W: u32 = 2;

#[derive(Debug, Clone, Copy)]
struct RSeg { offset: usize, vaddr: usize, filesz: usize, memsz: usize, flags: u32 }

#[derive(Debug)]
struct RSym { name: String, value: usize, shndx: u16 }

#[derive(Debug)]
struct RRel {
    offset: usize,
    typ: u32,
    sym: usize,
    addend: isize,
    /// RELA 的 addend 在表项里；REL 的 addend 在目标内存里。
    has_addend: bool,
}

#[derive(Debug)]
struct RemoteImage {
    is64: bool,
    phoff: usize,
    phnum: usize,
    segments: Vec<RSeg>,
    syms: Vec<RSym>,
    relocs: Vec<RRel>,
    init: Option<usize>,
    init_array: Vec<usize>,
    relro: Option<(usize, usize)>,
    /// DT_NEEDED 的库名列表，保持动态表顺序；用于优先走本地符号解析。
    needed: Vec<String>,
    /// v0.5.7：预建的导出符号表（仅 `shndx != 0`、非空名、非 VERSYM_HIDDEN）。
    /// 每次注入只需 `bias + value`，不再遍历整张 dynsym 逐条判 `hidden`。
    exported_syms: Vec<(String, usize)>,
}

#[inline]
fn page_down(v: usize, ps: usize) -> usize { v & !(ps - 1) }

#[inline]
fn page_up(v: usize, ps: usize) -> usize { page_down(v.saturating_add(ps - 1), ps) }

fn vaddr_to_file_off(segments: &[RSeg], v: usize) -> Option<usize> {
    for s in segments {
        if v >= s.vaddr && v < s.vaddr.checked_add(s.memsz)? {
            let delta = v - s.vaddr;
            if delta < s.filesz {
                return s.offset.checked_add(delta);
            }
        }
    }
    None
}

/// 独立、非可写、无 bss 尾洞的 PF_X 段才能用文件-backed 映射；
/// 与其它 PT_LOAD 共享页的段不能做 MAP_FIXED，否则会清掉邻居数据。
fn can_file_back_exec_segment(seg: &RSeg, loads: &[RSeg], ps: usize) -> bool {
    if seg.flags & PF_X == 0 || seg.flags & PF_W != 0 {
        return false;
    }
    if seg.memsz == 0 || seg.memsz > seg.filesz {
        return false;
    }
    let start = page_down(seg.vaddr, ps);
    let end = match seg.vaddr.checked_add(seg.memsz.max(seg.filesz)) {
        Some(v) => page_up(v, ps),
        None => return false,
    };
    if start >= end { return false; }
    let self_ptr = seg as *const RSeg;
    for other in loads {
        if other as *const RSeg == self_ptr { continue; }
        if other.memsz == 0 && other.filesz == 0 { continue; }
        let other_start = page_down(other.vaddr, ps);
        let other_end = match other.vaddr.checked_add(other.memsz.max(other.filesz)) {
            Some(v) => page_up(v, ps),
            None => return false,
        };
        if start < other_end && other_start < end { return false; }
    }
    true
}

/// GNU hash 表符号上界：取所有 bucket 的最大索引，再沿 chain 走到 LSB=1 的链尾。
fn gnu_hash_symbol_count(b: &[u8], vaddr: usize, is64: bool, segments: &[RSeg]) -> Result<usize> {
    let o = vaddr_to_file_off(segments, vaddr).ok_or_else(|| anyhow!("remote-elf: GNU_HASH 越界"))?;
    let nbuckets = le32(b, o)? as usize;
    let symoffset = le32(b, o + 4)? as usize;
    let bloom_size = le32(b, o + 8)? as usize;
    if nbuckets == 0 || bloom_size == 0 || nbuckets > 1_000_000 || bloom_size > 1_000_000 {
        bail!("remote-elf: GNU_HASH 头非法");
    }
    let word = if is64 { 8 } else { 4 };
    let buckets_off = o.checked_add(16 + bloom_size.checked_mul(word).ok_or_else(|| anyhow!("remote-elf: GNU_HASH bloom 溢出"))?)
        .ok_or_else(|| anyhow!("remote-elf: GNU_HASH 越界"))?;
    let chains_off = buckets_off.checked_add(nbuckets.checked_mul(4).ok_or_else(|| anyhow!("remote-elf: GNU_HASH bucket 溢出"))?)
        .ok_or_else(|| anyhow!("remote-elf: GNU_HASH 越界"))?;

    let mut max_idx = 0usize;
    for i in 0..nbuckets {
        max_idx = max_idx.max(le32(b, buckets_off + i * 4)? as usize);
    }
    if max_idx < symoffset {
        return Ok(symoffset.max(1));
    }
    let mut idx = max_idx;
    let mut count = idx + 1;
    loop {
        let chain = le32(b, chains_off + (idx - symoffset) * 4)?;
        if chain & 1 != 0 { break; }
        idx = idx.checked_add(1).ok_or_else(|| anyhow!("remote-elf: GNU_HASH 链溢出"))?;
        if idx > 200_000 { bail!("remote-elf: GNU_HASH 符号数异常"); }
        count = idx + 1;
    }
    Ok(count.min(200_000))
}

/// DT_RELR / DT_ANDROID_RELR 解码：首个偶数项是基址，后续奇数项是按位的后续页位图。
fn parse_relr_entries(
    b: &[u8],
    vaddr: usize,
    size: usize,
    is64: bool,
    segments: &[RSeg],
    relocs: &mut Vec<RRel>,
) -> Result<()> {
    if vaddr == 0 || size == 0 { return Ok(()); }
    let ptr = if is64 { 8 } else { 4 };
    if size % ptr != 0 { bail!("remote-elf: RELR 表长度不是指针整数倍"); }
    let off = vaddr_to_file_off(segments, vaddr).ok_or_else(|| anyhow!("remote-elf: RELR 越界"))?;
    let typ = if is64 { 1027 } else { 23 };
    let mut where_ = 0usize;
    let bits = ptr * 8;
    for i in 0..size / ptr {
        let e = off + i * ptr;
        let word = if is64 { le64(b, e)? } else { le32(b, e)? as u64 };
        if word & 1 == 0 {
            where_ = word as usize;
            relocs.push(RRel { offset: where_, typ, sym: 0, addend: 0, has_addend: false });
            where_ = where_.checked_add(ptr).ok_or_else(|| anyhow!("remote-elf: RELR 地址溢出"))?;
        } else {
            let map = word >> 1;
            for bit in 0..(bits - 1) {
                if map & (1u64 << bit) != 0 {
                    let at = where_.checked_add(bit * ptr).ok_or_else(|| anyhow!("remote-elf: RELR 地址溢出"))?;
                    relocs.push(RRel { offset: at, typ, sym: 0, addend: 0, has_addend: false });
                }
            }
            where_ = where_.checked_add((bits - 1) * ptr).ok_or_else(|| anyhow!("remote-elf: RELR 地址溢出"))?;
        }
    }
    Ok(())
}

fn le16(b: &[u8], o: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(b.get(o..o + 2).ok_or_else(|| anyhow!("oob16 at {o} len={}", b.len()))?.try_into()?))
}
fn le32(b: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(b.get(o..o + 4).ok_or_else(|| anyhow!("oob32 at {o} len={}", b.len()))?.try_into()?))
}
fn le64(b: &[u8], o: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(b.get(o..o + 8).ok_or_else(|| anyhow!("oob64 at {o} len={}", b.len()))?.try_into()?))
}

impl RemoteImage {
    fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < 52 { bail!("remote-elf: 文件过短"); }
        let is64 = b[4] == 2;
        let machine = if is64 { le16(b, 18)? } else { le16(b, 18)? };
        if (is64 && machine != 183) || (!is64 && machine != 40) {
            bail!("remote-elf: 架构不匹配（class={} machine={machine}）", b[4]);
        }
        let (phoff, phentsize, phnum) = if is64 {
            (le64(b, 32)? as usize, le16(b, 54)? as usize, le16(b, 56)? as usize)
        } else {
            (le32(b, 28)? as usize, le16(b, 42)? as usize, le16(b, 44)? as usize)
        };
        let min_ph = if is64 { 56 } else { 32 };
        if phentsize < min_ph || phoff.checked_add(phentsize.saturating_mul(phnum)).map_or(true, |e| e > b.len()) {
            bail!("remote-elf: 程序头越界");
        }
        let mut segments = Vec::new();
        let mut dynamic = None;
        let mut relro = None;
        let ps = common::conceal::page_size();
        for i in 0..phnum {
            let o = phoff + i * phentsize;
            let typ = le32(b, o)?;
            // ELF32 的 p_flags 在 +24（+4 是 p_offset）；ELF64 才是 +4。
            let flags = if is64 { le32(b, o + 4)? } else { le32(b, o + 24)? };
            let (offset, vaddr, filesz, memsz) = if is64 {
                (le64(b, o + 8)? as usize, le64(b, o + 16)? as usize,
                 le64(b, o + 32)? as usize, le64(b, o + 40)? as usize)
            } else {
                // ELF32 Phdr：p_offset@+4、p_vaddr@+8、p_filesz@+16、p_memsz@+20。
                (le32(b, o + 4)? as usize, le32(b, o + 8)? as usize,
                 le32(b, o + 16)? as usize, le32(b, o + 20)? as usize)
            };
            if typ == 1 {
                if offset.checked_add(filesz).map_or(true, |e| e > b.len()) { bail!("remote-elf: PT_LOAD 越界"); }
                // 4K 对齐的库跑在 16K 页设备上会错页；在映射前拒绝，回退标准 linker。
                if ps == 0 || offset % ps != vaddr % ps {
                    bail!("remote-elf: PT_LOAD 未按页对齐 offset={offset:#x} vaddr={vaddr:#x} page={ps:#x}");
                }
                segments.push(RSeg { offset, vaddr, filesz, memsz, flags });
            } else if typ == 2 {
                dynamic = Some((offset, filesz));
            } else if typ == 0x6474e552 {
                relro = Some((vaddr, memsz));
            } else if typ == 7 && memsz > 0 {
                bail!("remote-elf: 桥接库不应有 PT_TLS");
            }
        }
        if segments.is_empty() { bail!("remote-elf: 无 PT_LOAD"); }
        let Some((dyn_off, dyn_sz)) = dynamic else { bail!("remote-elf: 无 PT_DYNAMIC"); };
        let v2o = |v: usize| -> Option<usize> {
            for s in &segments {
                if v >= s.vaddr && v < s.vaddr + s.memsz {
                    let d = v - s.vaddr;
                    if d < s.filesz { return Some(s.offset + d); }
                }
            }
            None
        };

        let mut symtab = 0usize; let mut strtab = 0usize; let mut syment = if is64 { 24 } else { 16 };
        let mut rela = 0usize; let mut relasz = 0usize;
        let mut rel = 0usize; let mut relsz = 0usize;
        let mut jmprel = 0usize; let mut pltrelsz = 0usize;
        let mut plt_is_rela = is64;
        let mut init = 0usize; let mut init_array = 0usize; let mut init_arraysz = 0usize;
        let mut needed_offsets: Vec<usize> = Vec::new();
        let mut hash = 0usize; let mut gnu_hash = 0usize;
        let mut versym = 0usize;
        let mut relr = 0usize; let mut relrsz = 0usize;
        let mut off = dyn_off;
        let dyn_ent = if is64 { 16 } else { 8 };
        while off + dyn_ent <= dyn_off + dyn_sz {
            let tag = if is64 { le64(b, off)? as i64 } else { le32(b, off)? as i32 as i64 };
            let val = if is64 { le64(b, off + 8)? as usize } else { le32(b, off + 4)? as usize };
            off += dyn_ent;
            match tag {
                0 => break,
                1 => needed_offsets.push(val),
                4 => hash = val,
                5 => strtab = val,
                6 => symtab = val,
                11 => syment = val,
                7 => rela = val,
                8 => relasz = val,
                17 => rel = val,
                18 => relsz = val,
                20 => plt_is_rela = val == 7,
                23 => jmprel = val,
                2 => pltrelsz = val,
                12 => init = val,
                25 => init_array = val,
                27 => init_arraysz = val,
                0x6fff_fef5 => gnu_hash = val,
                0x6fff_fff0 => versym = val,
                36 => relr = val,
                35 => relrsz = val,
                0x6fff_ff00 => relr = val,
                0x6fff_ff01 => relrsz = val,
                22 => bail!("remote-elf: DT_TEXTREL"),
                _ => {}
            }
        }
        if symtab == 0 || strtab == 0 { bail!("remote-elf: 无符号表"); }
        let str_off = v2o(strtab).ok_or_else(|| anyhow!("remote-elf: strtab 越界"))?;
        let sym_off = v2o(symtab).ok_or_else(|| anyhow!("remote-elf: symtab 越界"))?;

        // 符号数上界：GNU hash 链尾 / SysV nchain / 两者都缺失才按 dynstr-dynsym 差估。
        let sym_count = if gnu_hash != 0 {
            gnu_hash_symbol_count(b, gnu_hash, is64, &segments)?
        } else if hash != 0 {
            let o = v2o(hash).ok_or_else(|| anyhow!("remote-elf: HASH 越界"))?;
            let nchain = le32(b, o + 4)? as usize;
            if nchain > 200_000 { bail!("remote-elf: HASH 符号数异常"); }
            nchain
        } else {
            // 两者都缺时按文件偏移差估算；不能用 vaddr 差，跨 PT_LOAD 时会算错。
            (str_off.saturating_sub(sym_off) / syment.max(1)).min(200_000)
        };
        if sym_count == 0 { bail!("remote-elf: 符号数为 0"); }
        let sym_bytes = sym_count.checked_mul(syment).ok_or_else(|| anyhow!("remote-elf: 符号表大小溢出"))?;
        if sym_off.checked_add(sym_bytes).map_or(true, |e| e > b.len()) {
            bail!("remote-elf: 符号表越界 sym_off={sym_off:#x} count={sym_count} syment={syment}");
        }

        let name = |idx: usize| -> String {
            let Some(o) = str_off.checked_add(idx) else { return String::new(); };
            match b.get(o..) {
                Some(rest) => {
                    let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
                    String::from_utf8_lossy(&rest[..end]).into_owned()
                }
                None => String::new(),
            }
        };
        let needed = needed_offsets.into_iter().map(name).filter(|s| !s.is_empty()).collect();
        let mut syms = Vec::with_capacity(sym_count);
        for i in 0..sym_count {
            let o = sym_off + i * syment;
            let (name_off, value, shndx) = if is64 {
                (le32(b, o)? as usize, le64(b, o + 8)? as usize, le16(b, o + 6)?)
            } else {
                (le32(b, o)? as usize, le32(b, o + 4)? as usize, le16(b, o + 14)?)
            };
            syms.push(RSym { name: name(name_off), value, shndx });
        }

        // DT_VERSYM 与 dynsym 一一对应；高位 0x8000 为 VERSYM_HIDDEN，导出时必须跳过。
        let mut hidden = vec![false; sym_count];
        if versym != 0 {
            let vo = v2o(versym).ok_or_else(|| anyhow!("remote-elf: VERSYM 越界"))?;
            let vbytes = sym_count.checked_mul(2).ok_or_else(|| anyhow!("remote-elf: VERSYM 大小溢出"))?;
            if vo.checked_add(vbytes).map_or(true, |e| e > b.len()) {
                bail!("remote-elf: VERSYM 越界");
            }
            for i in 0..sym_count {
                hidden[i] = le16(b, vo + i * 2)? & 0x8000 != 0;
            }
        }

        let mut relocs = Vec::new();
        let mut parse_rela = |vaddr: usize, size: usize, rela: bool| -> Result<()> {
            if vaddr == 0 || size == 0 { return Ok(()); }
            let o = v2o(vaddr).ok_or_else(|| anyhow!("remote-elf: rela 越界"))?;
            let esz = if is64 { if rela { 24 } else { 16 } } else if rela { 12 } else { 8 };
            if size % esz != 0 { bail!("remote-elf: REL(A) 表长度不是表项整数倍"); }
            for i in 0..size / esz {
                let e = o + i * esz;
                let (r_off, typ, sym, add) = if is64 {
                    let r_off = le64(b, e)? as usize;
                    let info = le64(b, e + 8)?;
                    let add = if rela { le64(b, e + 16)? as i64 as isize } else { 0 };
                    (r_off, (info & 0xffff_ffff) as u32, (info >> 32) as usize, add)
                } else {
                    let r_off = le32(b, e)? as usize;
                    let info = le32(b, e + 4)?;
                    let add = if rela { le32(b, e + 8)? as i32 as isize } else { 0 };
                    (r_off, info & 0xff, (info >> 8) as usize, add)
                };
                if sym >= sym_count {
                    bail!("remote-elf: 重定位符号索引越界 sym={sym} count={sym_count}");
                }
                relocs.push(RRel { offset: r_off, typ, sym, addend: add, has_addend: rela });
            }
            Ok(())
        };
        parse_rela(rela, relasz, true)?;
        parse_rela(rel, relsz, false)?;
        parse_rela(jmprel, pltrelsz, plt_is_rela)?;
        parse_relr_entries(b, relr, relrsz, is64, &segments, &mut relocs)?;

        // v0.5.7：重定位目标合法性前移到解析期 —— 只随载荷变化算一次，
        // 而不是每次注入都对着整张重定位表重扫所有 PT_LOAD。
        for r in &relocs {
            let in_load = segments.iter().any(|s| {
                let end = s.vaddr.saturating_add(s.memsz.max(s.filesz));
                r.offset >= s.vaddr && r.offset < end
            });
            if !in_load {
                bail!("remote-elf: 重定位地址不在 PT_LOAD 内 {:#x}", r.offset);
            }
            // 独立 PF_X 页由文件背书后是 RX，不能承载文本重定位；解析期直接拒绝。
            if segments.iter().any(|s| {
                s.flags & PF_X != 0
                    && r.offset >= s.vaddr
                    && r.offset < s.vaddr.saturating_add(s.memsz.max(s.filesz))
            }) {
                bail!("remote-elf: 文本段重定位不受支持 {:#x}", r.offset);
            }
        }

        // v0.5.7：导出表只在这里建一次，注入热路径直接用。
        let exported_syms = collect_exported_syms(&syms, &hidden);

        let init_array_offsets: Vec<usize> = if init_array != 0 && init_arraysz >= if is64 { 8 } else { 4 } {
            if v2o(init_array).is_none() { bail!("remote-elf: init_array 越界"); }
            let esz = if is64 { 8 } else { 4 };
            (0..init_arraysz / esz).map(|i| init_array + i * esz).collect()
        } else { Vec::new() };
        Ok(RemoteImage {
            is64, phoff, phnum, segments, syms, relocs,
            init: if init != 0 { Some(init) } else { None },
            init_array: init_array_offsets,
            relro,
            needed,
            exported_syms,
        })
    }
}
/// 桥接库必须无动态 PT_TLS / DT_TEXTREL，否则一级路径在 ARM32/ARM64 上都不安全。
/// 返回 Ok 时只能说明"结构上允许自研加载"，不代表一定启用。




/// v0.2.6：第一层私有 ELF 装载晋升为默认路径。
///
/// 只有两个明确的“人在环”回退信号会关闭它：
///   1. `use_system_linker.flag` 存在（WebUI 一键换挡）；
///   2. 环境变量 `ZLOADER_USE_ELF_LOADER=0`（调试/应急）。
///
/// `ZLOADER_USE_ELF_LOADER=1` 仍保留为强制私有装载的显式信号，但默认值
/// 不再是 false —— 未配置任何开关的设备也走私有 ELF loader。
pub(crate) fn use_elf_loader_enabled() -> bool {
    if system_linker_enabled() {
        return false;
    }
    match std::env::var_os("ZLOADER_USE_ELF_LOADER") {
        Some(v) if v == "0" => false,
        _ => true,
    }
}

/// 应急开关探测：`use_system_linker.flag` 强制回退标准 linker。
///
/// v0.2.6 起本函数是 `use_elf_loader_enabled()` 的权威回退判定；仍然兼容
/// `ZLOADER_USE_SYSTEM_LINKER=1` 和 `ZLOADER_VARDIR`（宿主单测/临时档位）。
fn system_linker_enabled() -> bool {
    if std::env::var_os("ZLOADER_USE_SYSTEM_LINKER").is_some_and(|v| v == "1") {
        return true;
    }
    let mut candidates: Vec<String> = Vec::new();
    if let Some(v) = std::env::var_os("ZLOADER_VARDIR") {
        let v = std::path::Path::new(&v);
        if !v.as_os_str().is_empty() {
            candidates.push(v.join("use_system_linker.flag").to_string_lossy().into_owned());
        }
    }
    for p in [
        format!("{}/use_system_linker.flag", crate::monitor::state_dir()),
        "/dev/zloader-lsposed/use_system_linker.flag".to_string(),
        "/debug_ramdisk/zloader-lsposed/use_system_linker.flag".to_string(),
        "/data/adb/modules/zloader_core/use_system_linker.flag".to_string(),
        "/data/adb/zloader-probe/use_system_linker.flag".to_string(),
    ] {
        candidates.push(p);
    }
    candidates.iter().any(|p| std::path::Path::new(p).exists())
}

fn remote_dlopen(wrapper: &mut TraceeWrapper, bridge: &str) -> Result<()> {
    debug!("remote dlopen: {bridge}");

    // v0.2.6：默认私有 ELF loader；仅 use_system_linker.flag / 环境变量可回退。
    // 私有装载失败仍回退标准 linker，绝不能把一个实验性 loader 变成启动阻断器。
    if use_elf_loader_enabled() {
        tlog(format!(
            "[{}] default loader path: private ELF loader",
            wrapper.pid()
        ));
        match remote_elf_load(wrapper, bridge) {
            Ok(()) => return Ok(()),
            Err(err) => {
                tlog(format!(
                    "[{}] private ELF load failed (private ELF loader enabled), fallback to standard linker: {err:#}",
                    wrapper.pid()
                ));
            }
        }
    } else {
        tlog(format!(
            "[{}] use_system_linker.flag enabled, using standard linker",
            wrapper.pid()
        ));
    }

    // 默认路径：memfd + android_dlopen_ext（系统 linker 标准装载），失败再回退路径 dlopen。
    // 成功时 maps 里只有 `/memfd: (deleted)`（空名，v0.1-beta3 起），
    // 不再出现 `/dev/zloader-lsposed/...`；zygote fork 出的每个 App 都继承这份
    // 匿名映射，检测方拿不到任何可追溯的路径。失败就回退真实路径，功能优先。
    match remote_dlopen_memfd(wrapper, bridge) {
        Ok(handle) => {
            wrapper.dyn_handle = handle;
            wrapper.dyn_name = PathBuf::from(bridge)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            tlog(format!(
                "[{}] memfd dlopen ok: {bridge} (handle={handle:#x})",
                wrapper.pid()
            ));
            return Ok(());
        }
        Err(err) => {
            tlog(format!(
                "[{}] memfd 加载失败，回退路径 dlopen: {err:#}",
                wrapper.pid()
            ));
        }
    }

    // ---- 回退路径：原来的按路径 dlopen ----
    let libc_base = wrapper.find_module("libc.so")?.1;

    let dlopen_addr = wrapper.find_symbol_addr("libdl.so", "dlopen")?;
    let dlerror_addr = wrapper.find_symbol_addr("libdl.so", "dlerror")?;

    fn dlerror(wrapper: &TraceeWrapper, func: usize) -> Result<()> {
        let error = wrapper.call(func, &[], None)?;
        let error = wrapper.read_string(error as _)?;

        Err(anyhow!(error))
    }

    let handle = wrapper.call(dlopen_addr, args!(bridge.unix(), libc::RTLD_LAZY), Some(libc_base))?;

    if handle == 0 {
        dlerror(wrapper, dlerror_addr)?;
    }

    wrapper.dyn_handle = handle;
    wrapper.dyn_name = PathBuf::from(bridge)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();

    // update maps after dlopen
    wrapper.update_maps()?;

    Ok(())
}

/// v0.2：把 `.so` 以 memfd 形式注入目标进程，再用 `android_dlopen_ext` 从 fd 加载。
///
/// 全部动作都在目标进程内完成，注入器只负责读本地文件：
///   1. `syscall(SYS_memfd_create, "", 0)` —— 目标进程内建无名 inode；
///   2. `mmap(NULL, len, RW, PRIVATE|ANON)` —— 目标进程内的中转缓冲区；
///   3. `process_vm_writev` 一次性把整个 `.so` 写进缓冲区；
///   4. 循环 `write(fd, buf+off, ...)` 落进 memfd；
///   5. `android_dlopen_ext("/anon.so", RTLD_NOW, {USE_LIBRARY_FD, fd})`；
///   6. `munmap` + `close` —— fd 表里也不留无名 inode。
///
/// 名字为什么是空串：v0.1-beta2 用过 `"jit-cache"`，与 ART 自己创建的 JIT 代码
/// 缓存撞名，maps 里会出现两个不同 inode 的同名映射，既暴露异常又让自检失效。
/// 详见 `common::memfd`。
///
/// 为什么不用 `dlopen("/proc/self/fd/N")`：bionic 会先做 namespace 路径校验，
/// `/proc/self/fd` 不在 zygote 的 permitted paths 里，直接被拒；
/// `ANDROID_DLEXT_USE_LIBRARY_FD` 才是 linker 官方给 fd 留的旁路。
///
/// 任何一步失败都返回 Err 并清理已经拿到的资源，由调用方回退到路径 dlopen。
fn remote_dlopen_memfd(wrapper: &mut TraceeWrapper, path: &str) -> Result<u64> {
    let data = load_payload_bytes_cached(path)?;
    if data.is_empty() {
        bail!("{path} 为空");
    }

    let arch = wrapper.tracee.arch;
    let libc_base = wrapper.find_module("libc.so")?.1;

    let syscall_addr = wrapper.find_symbol_addr("libc.so", "syscall")?;
    let mmap_addr = wrapper.find_symbol_addr("libc.so", "mmap")?;
    let write_addr = wrapper.find_symbol_addr("libc.so", "write")?;
    let close_addr = wrapper.find_symbol_addr("libc.so", "close")?;
    let munmap_addr = wrapper.find_symbol_addr("libc.so", "munmap")?;
    let dlopen_ext = wrapper.find_symbol_addr("libdl.so", "android_dlopen_ext")?;

    // SYS_memfd_create：asm-generic 是 279（aarch64 直接用），
    // 32 位 ARM EABI 是 385。两个数都在 stable UAPI 里。
    let nr_memfd: u64 = match arch {
        Arch::A32 => 385,
        Arch::A64 => 279,
    };

    let fd = wrapper.call(
        syscall_addr,
        args!(nr_memfd, MEMFD_NAME_C.to_vec(), 0u64),
        Some(libc_base),
    )? as i64;
    if fd < 0 {
        bail!("memfd_create 返回 {fd}");
    }
    let fd = fd as u64;

    // v0.2.0：按运行时页大小对齐（4 KB / 16 KB 设备都正确）。
    // 旧实现写死 `(data.len() + 0xfff) & !0xfff`，16 KB 页设备上 mmap 长度不足一页，
    // 尾部超出 memfd 尺寸 → 目标进程 SIGBUS。
    let len = common::conceal::align_up(data.len(), common::conceal::page_size()) as u64;
    let buf = wrapper.call(
        mmap_addr,
        args!(0u64, len, 3u64, 0x22u64, (-1i64) as u64, 0u64),
        Some(libc_base),
    )? as i64;
    if buf <= 0 {
        let _ = wrapper.call(close_addr, args!(fd), Some(libc_base));
        bail!("mmap 返回 {buf}");
    }
    let buf = buf as u64;

    let cleanup = |w: &TraceeWrapper| {
        let _ = w.call(munmap_addr, args!(buf, len), Some(libc_base));
        let _ = w.call(close_addr, args!(fd), Some(libc_base));
    };

    // 3. 整块写进目标进程的匿名缓冲区（root 对已 ptrace 的目标可写）
    if let Err(err) = process_vm_writev(
        wrapper.pid(),
        &[IoSlice::new(data.as_slice())],
        &[RemoteIoVec { base: untag(buf as usize), len: data.len() }],
    ) {
        cleanup(wrapper);
        return Err(err.into());
    }

    // 4. 缓冲区 -> memfd（write 可能短写，必须循环）
    let mut off = 0usize;
    while off < data.len() {
        let n = match wrapper.call(
            write_addr,
            args!(fd, buf + off as u64, (data.len() - off) as u64),
            Some(libc_base),
        ) {
            Ok(n) => n as i64,
            Err(err) => {
                cleanup(wrapper);
                return Err(err);
            }
        };
        if n <= 0 {
            cleanup(wrapper);
            bail!("write 返回 {n}（off={off}）");
        }
        off += n as usize;
    }

    // 5. 从 fd 加载。filename 只是个占位 soname，内核 maps 显示的是 memfd 的 dentry。
    //    空 filename 会被 bionic 当成"主可执行文件"，所以这里必须给非空串。
    let info = ext_info_bytes(arch, fd as i32);
    let handle = match wrapper.call(
        dlopen_ext,
        args!(MEMFD_SONAME.to_vec(), 2u64, info),
        Some(libc_base),
    ) {
        Ok(h) => h,
        Err(err) => {
            cleanup(wrapper);
            return Err(err);
        }
    };

    cleanup(wrapper);

    if handle == 0 {
        bail!("android_dlopen_ext 返回 null");
    }

    wrapper.update_maps()?;
    Ok(handle)
}

/// `android_dlextinfo` 的按位宽序列化。
///
/// 结构（bionic `link.h`）：
/// ```c
/// struct android_dlextinfo {
///   uint64_t flags;
///   void*    reserved_addr;
///   size_t   reserved_size;
///   int      relro_fd;
///   int      library_fd;
///   off64_t  library_fd_offset;
///   void*    library_namespace;
/// };
/// ```
/// 64 位：8+8+8+4+4+8+8 = 48；
/// 32 位 ARM EABI：`long long` 8 字节对齐 → 8+4+4+4+4+8+4 = 36，
/// 结构体整体按 8 对齐补到 40。写错一个字节，linker 会把 fd 当成 namespace 指针。
fn ext_info_bytes(arch: Arch, fd: i32) -> Vec<u8> {
    let mut v = Vec::with_capacity(48);
    v.extend_from_slice(&0x10u64.to_le_bytes()); // ANDROID_DLEXT_USE_LIBRARY_FD
    match arch {
        Arch::A64 => {
            v.extend_from_slice(&0u64.to_le_bytes()); // reserved_addr
            v.extend_from_slice(&0u64.to_le_bytes()); // reserved_size
            v.extend_from_slice(&0i32.to_le_bytes()); // relro_fd
            v.extend_from_slice(&fd.to_le_bytes()); // library_fd (offset 28)
            v.extend_from_slice(&0i64.to_le_bytes()); // library_fd_offset
            v.extend_from_slice(&0u64.to_le_bytes()); // library_namespace
        }
        Arch::A32 => {
            v.extend_from_slice(&0u32.to_le_bytes()); // reserved_addr
            v.extend_from_slice(&0u32.to_le_bytes()); // reserved_size
            v.extend_from_slice(&0i32.to_le_bytes()); // relro_fd
            v.extend_from_slice(&fd.to_le_bytes()); // library_fd (offset 20)
            v.extend_from_slice(&0i64.to_le_bytes()); // library_fd_offset (offset 24)
            v.extend_from_slice(&0u32.to_le_bytes()); // library_namespace (offset 32)
            while v.len() < 40 {
                v.push(0);
            }
        }
    }
    v
}

fn unmap_uprobes(wrapper: &TraceeWrapper) -> Result<()> {
    // v0.5.7：maps 已改为轻量快照，`[uprobes]` 以路径原文形式存在。
    let uprobes_range = wrapper.maps.iter().find_map(|map| {
        let raw = map.path.as_deref()?;
        let name = raw.trim_start_matches('[').trim_end_matches(']');
        if name == "uprobes" { Some((map.start, map.end)) } else { None }
    });

    if let Some((begin, end)) = uprobes_range {
        let munmap_addr = wrapper.find_symbol_addr("libc.so", "munmap")?;
        let res = wrapper.call(munmap_addr, args!(begin, end - begin), None)?;
        
        if res == 0 {
            debug!("[{}] unmapped uprobes: {begin:x}-{end:x}", wrapper.pid());
        } else {
            error!("[{}] failed to unmap uprobes: {begin:x}-{end:x}", wrapper.pid());
        }
    }
    
    Ok(())
}


/// 注入过程写文件日志。
///
/// 为什么不用 log crate：loader 在 post-fs-data 阶段就被拉起来了，那时 logd 还没就绪，
/// android_logger 写出去的东西直接丢（这解释了为什么之前"注入成功"却一条日志都没有）。
/// 文件日志是唯一可靠的证据。
///
/// 目录只建一次：文件句柄由 `TlogWriter` 长期复用，目录仅在首次打开或日志轮转
/// 后重开时兜底创建，不再每次注入都 `create_dir_all`。
pub fn tlog(msg: impl AsRef<str>) {
    use std::sync::OnceLock;

    const TLOG_PATH: &str = "/data/adb/zloader-vector/inject.log";
    static WRITER: OnceLock<Mutex<TlogWriter>> = OnceLock::new();
    let writer = WRITER.get_or_init(|| Mutex::new(TlogWriter::new(TLOG_PATH)));
    // 锁中毒时仍写一次：日志不能因为一次 panic 永久失声。
    let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
    let _ = w.write_line(&format!("[{}] {}", std::process::id(), msg.as_ref()));
}

/// v0.4.9：`tlog` 的持久 O_APPEND 文件句柄。
///
/// 单次 App 注入会调用 `tlog()` 8~10 次。旧实现每次都 open/write/close，
/// 热路径上白白多出 8~10 组 `openat/close`。这里复用同一个句柄，并每 64 次
/// 或写入失败时用 `stat` 核对 dev/ino，兼容 `service.sh` 的日志轮转。
pub(crate) struct TlogWriter {
    path: PathBuf,
    file: Option<std::fs::File>,
    dev_ino: Option<(u64, u64)>,
    writes: u64,
}

impl TlogWriter {
    pub(crate) fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), file: None, dev_ino: None, writes: 0 }
    }

    fn open(&mut self) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let dev_ino = file.metadata().ok().map(|m| (m.dev(), m.ino()));
        self.file = Some(file);
        self.dev_ino = dev_ino;
        Ok(())
    }

    fn reopen(&mut self) -> std::io::Result<()> {
        self.file = None;
        self.dev_ino = None;
        self.open()
    }

    fn inode_matches(&self) -> bool {
        use std::os::unix::fs::MetadataExt;
        let Some(expected) = self.dev_ino else { return false };
        let Ok(md) = std::fs::metadata(&self.path) else { return false };
        (md.dev(), md.ino()) == expected
    }

    pub(crate) fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        use std::io::Write;

        if self.file.is_none() {
            self.open()?;
        }
        // 日志轮转由 service.sh 在外部完成；每 64 次做一次轻量 inode 核对。
        if self.writes % 64 == 0 && !self.inode_matches() {
            self.reopen()?;
        }
        let write_result = {
            let file = self.file.as_mut().expect("opened above");
            file.write_all(line.as_bytes()).and_then(|_| file.write_all(b"\n"))
        };
        match write_result {
            Ok(()) => {
                self.writes = self.writes.wrapping_add(1);
                Ok(())
            }
            Err(first) => {
                // 句柄可能已被外部轮转成孤儿 inode；重开后再试一次。
                self.reopen()?;
                let file = self.file.as_mut().expect("reopened above");
                file.write_all(line.as_bytes()).and_then(|_| file.write_all(b"\n"))?;
                self.writes = self.writes.wrapping_add(1);
                let _ = first;
                Ok(())
            }
        }
    }
}

/// v0.4.9：缓存失效用的轻量文件指纹（mtime 纳秒 + 长度）。
///
/// 只 stat、不读文件；App 冷启动热路径上用它判断 packages.list / scopes 是否变化。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub(crate) mtime_ns: u128,
    pub(crate) len: u64,
}

pub(crate) fn file_stamp(path: &Path) -> Option<FileStamp> {
    let md = std::fs::metadata(path).ok()?;
    let mtime_ns = md
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos();
    Some(FileStamp { mtime_ns, len: md.len() })
}

/// v0.4.5：主框架状态 ID 跟随 `primary_framework.id`；无文件时保留旧版
/// `vector_zd` 兜底，兼容尚未写入 id 的滚动升级窗口。
fn active_primary_framework_id() -> Option<String> {
    crate::monitor::active_primary_framework_id()
}

/// v0.2.6：把目标进程 `ZLB_TRACE_BUF` 里的模块加载结果汇总到 root 侧
/// `/data/adb/zloader-vector/module_status.state`。
///
/// 目标 App 侧仍然只写自己的匿名 trace 缓冲，零文件 I/O、零新增 SELinux
/// 访问；落盘动作全部发生在 root 的 zloader 进程里。
fn update_module_status(text: &str) {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    static STATUS_LOCK: Mutex<()> = Mutex::new(());
    let _guard = STATUS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let primary_framework = active_primary_framework_id().unwrap_or_else(|| "vector_zd".to_string());

    #[derive(Default)]
    struct Entry {
        ok: bool,
        count: u64,
        reason: String,
    }

    let path = format!("{}/module_status.state", crate::monitor::state_dir());
    let mut map: BTreeMap<String, Entry> = BTreeMap::new();
    if let Ok(old) = std::fs::read_to_string(&path) {
        for line in old.lines() {
            let mut it = line.splitn(3, '|');
            let (Some(id), Some(state), Some(detail)) = (it.next(), it.next(), it.next()) else {
                continue;
            };
            if id.is_empty() {
                continue;
            }
            let id = if id == "LSPosed" { primary_framework.as_str() } else { id };
            let entry = map.entry(id.to_string()).or_default();
            if state == "ok" {
                entry.ok = true;
                entry.count = detail.trim().parse().unwrap_or(0);
                entry.reason.clear();
            } else if state == "fail" {
                entry.ok = false;
                entry.reason = detail.trim().to_string();
            }
        }
    }

    for line in text.lines() {
        let Some(start) = line.find("mod[") else { continue };
        let rest = &line[start + 4..];
        let Some(end) = rest.find("]:") else { continue };
        let id = rest[..end].trim();
        if id.is_empty() {
            continue;
        }
        let id = if id == "LSPosed" { primary_framework.as_str() } else { id };
        let msg = rest[end + 2..].trim().trim_start_matches(':').trim();
        let entry = map.entry(id.to_string()).or_default();
        if msg.starts_with("dlopen ok") {
            entry.ok = true;
            entry.count = entry.count.saturating_add(1);
            entry.reason.clear();
        } else if msg.contains("dlopen FAILED") {
            let reason = msg.split("err=").nth(1).unwrap_or(msg).trim();
            let short: String = reason
                .chars()
                .map(|c| if c == '|' || c == '\n' || c == '\r' { '/' } else { c })
                .take(60)
                .collect();
            entry.ok = false;
            entry.reason = if short.is_empty() { "dlopen failed".to_string() } else { short };
        }
    }

    if map.is_empty() {
        return;
    }
    let mut body = String::new();
    for (id, entry) in &map {
        if entry.ok {
            body.push_str(&format!("{id}|ok|{}\n", entry.count.max(1)));
        } else {
            body.push_str(&format!("{id}|fail|{}\n", entry.reason));
        }
    }
    if let Some(dir) = std::path::Path::new(&path).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = format!("{path}.tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

///
/// 典型用法是「每个非目标进程都会走到」的分支（filtered out、maps 扫描明细、
/// 每次 fork 的跟踪输出）。默认静默，排查时 `touch /data/adb/zloader-vector/debug.flag`
/// 再重启注入器即可全部看到，不需要重新刷模块。
///
/// **必须是宏，不能是函数**：写成 `tlog_debug!(...)` 时，`format!` 在
/// 调用点就先求值了 —— 开关关着也照样分配一次 String。宏把格式化放进
/// `debug_enabled()` 判断之内，默认配置下热路径真正零堆分配。
///
/// 用法与 `format!` 完全一致：`tlog_debug!("[{}] filtered out", tracee.pid);`
macro_rules! tlog_debug {
    ($($arg:tt)*) => {
        if common::logcfg::debug_enabled() {
            tlog(format!($($arg)*));
        }
    };
}

/// 读 `/proc/<pid>/status` 里的 `TracerPid`。
///
/// 返回 `None` = 进程已退出或没有权限读（此时不告警，避免误报）。
/// `Some(0)` = 目标当前没有被任何进程 ptrace —— 这才是"未调试"的真实状态。
fn tracer_pid_of(pid: i32) -> Option<i32> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))
        .and_then(|value| value.trim().parse().ok())
}


/// 从目标进程读出 bridge 的 ZLB_TRACE_BUF，写进 inject.log。
///
/// bridge 在 system_server 里既写不了 logcat（早期丢）也写不了任何文件
/// （SELinux 全挡，连 AVC 都不报），所以让 root 侧用 ptrace 直接读内存。
fn dump_bridge_trace(
    wrapper: &TraceeWrapper,
    tracee: &Tracee,
    library: &str,
    trace_buf_addr: Option<usize>,
    trace_len_addr: Option<usize>,
    uid: Option<u32>,
) {
    let buf_addr = match trace_buf_addr {
        Some(addr) => addr,
        None => match wrapper.find_symbol_addr(library, "ZLB_TRACE_BUF") {
            Ok(addr) => addr,
            Err(_) => {
                tlog_debug!("[{}] trace: no symbol", tracee.pid);
                return;
            }
        },
    };
    let len_addr = match trace_len_addr {
        Some(addr) => addr,
        None => match wrapper.find_symbol_addr(library, "ZLB_TRACE_LEN") {
            Ok(addr) => addr,
            Err(_) => {
                tlog_debug!("[{}] trace: no len symbol", tracee.pid);
                return;
            }
        },
    };
    // 32 位下 ZLB_TRACE_LEN 是 4 字节；用 peek 会连相邻数据一起读进来，
    // 长度变成天文数字（虽然下面有 8192 上限，但会白读一大段无效内存）。
    //
    // v0.3.0：普通 App 可以在 after_specialize 后通过 munmap 把整段 bridge 回收。
    // 这时调用方 3 秒前保存的 ZLB_TRACE_BUF/LEN 地址已经不在进程地址空间，
    // process_vm_readv 返回 EFAULT/EIO。这里安静跳过，不能把正常自卸载误报成注入失败。
    let len = match if tracee.arch == Arch::A32 {
        tracee.peek32(len_addr).map(|v| v as usize)
    } else {
        tracee.peek(len_addr).map(|v| v as usize)
    } {
        Ok(v) => v.min(8192),
        Err(err) => {
            tlog_debug!("[{}] trace: skipped (bridge trace buffer unavailable: {err})", tracee.pid);
            return;
        }
    };
    tlog_debug!("[{}] trace: len={len}", tracee.pid);
    if len == 0 {
        return;
    }

    let mut out = Vec::with_capacity(len);
    let mut off = 0usize;
    while off < len {
        match tracee.peek(buf_addr + off) {
            Ok(word) => {
                let bytes = word.to_le_bytes();
                let take = (len - off).min(8);
                out.extend_from_slice(&bytes[..take]);
                off += 8;
            }
            Err(_) => break,
        }
    }
    if let Ok(text) = std::str::from_utf8(&out) {
        // v0.2.6：先在 root 侧汇总 module_status.state，再决定是否把明细写进
        // inject.log。状态透明不依赖 debug.flag，默认路径也能看到 ✓/✗。
        update_module_status(text);
        if let Some(uid) = uid {
            if text.contains("prss ok") {
                crate::quarantine::clear_pending_start(uid);
            }
            for notice in crate::quarantine::note_trace(tracee.pid.as_raw(), text, uid) {
                if notice.newly_quarantined {
                    tlog(format!(
                        "[quarantine] module={} uid={} reason={} failures={}/{}",
                        notice.module, notice.uid, notice.reason,
                        notice.failures, crate::quarantine::FAILURE_THRESHOLD
                    ));
                } else {
                    tlog_debug!(
                        "[quarantine] module={} uid={} reason={} failures={}/{} (not latched)",
                        notice.module, notice.uid, notice.reason,
                        notice.failures, crate::quarantine::FAILURE_THRESHOLD
                    );
                }
            }
        }
        if common::logcfg::debug_enabled() {
            for line in text.lines() {
                tlog(format!("[{}]   | {line}", tracee.pid));
            }
        }
    }
}


/// 目标进程是不是 system_server（loader 是 root，能读 cmdline）


/// v0.3.8 P0：3 秒延时二次 PTRACE_ATTACH 只允许 system_server 走。
///
/// 普通 App 在 tracepoint/uprobe 的首次注入窗口内已经同步读过一次
/// `ZLB_TRACE_BUF`，再在 3 秒后 attach 会与 App 自己的线程（尤其
/// `probe-group-*`）产生 ptrace 竞争，RMX5060 上实测触发 SIGABRT。
/// 第三方模块也不再有例外：它们的状态同样由首次同步读带回。
fn should_schedule_late_trace(is_server: bool) -> bool {
    is_server
}

/// 每个目标进程只安排一次 late-trace，避免重复注入/重试时叠加 attach。
fn schedule_late_trace_once(pid: i32, library: String, trace_buf_addr: Option<usize>, trace_len_addr: Option<usize>) {
    if trace_buf_addr.is_none() || trace_len_addr.is_none() {
        tlog(format!("[{pid}] late-trace skipped: ZLB_TRACE_BUF/LEN address unavailable"));
        return;
    }
    static SCHEDULED: OnceLock<Mutex<HashSet<i32>>> = OnceLock::new();
    let scheduled = SCHEDULED.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = scheduled.lock().unwrap_or_else(|e| e.into_inner());
    if !guard.insert(pid) {
        return;
    }
    drop(guard);

    tlog_debug!("[{pid}] scheduled late-trace in 3s (private-safe addresses)");
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(3));
        dump_trace_later(pid, &library, trace_buf_addr, trace_len_addr);
    });
}


/// poss 窗口的延时重读。
///
/// Vector 在 specialize 阶段一个 api hook 都不调（§2.28.18 实证），
/// 真正的服务代理安装发生在 after_specialize（poss）里 —— 那时 SpecializeCommon
/// 已经返回、我们的 trampoline 触发 module.poss(...)。
/// 注入器这时已经 detach 了，所以要延时重新 attach 一次，把缓冲区再读一遍。
fn dump_trace_later(pid: i32, library: &str, trace_buf_addr: Option<usize>, trace_len_addr: Option<usize>) {
    // v0.2：只有"当前确实没人 trace"才允许二次 attach。
    // 若已经有 tracer（风控轮询、调试器、别的框架），再叠一层会把 TracerPid
    // 从 A 改成我们，既干扰对方，也让"注入后无痕"彻底失效 —— 直接放弃。
    match tracer_pid_of(pid) {
        Some(0) => {}
        other => {
            tlog(format!("[{pid}] late-trace skipped: TracerPid={other:?}"));
            return;
        }
    }

    let tracee = Tracee::new(pid);
    if let Err(err) = tracee.attach() {
        tlog(format!("[{pid}] late-trace: attach failed: {err}"));
        return;
    }

    if let Ok(wrapper) = TraceeWrapper::new(&tracee) {
        tlog(format!("[{pid}] late-trace (poss window):"));
        dump_bridge_trace(&wrapper, &tracee, library, trace_buf_addr, trace_len_addr, None);
    }

    // 不在这里显式 detach：交给 Tracee::drop —— 它 detach 后会读回 TracerPid
    // 做自检。这里再 detach 一次，Drop 里的第二次会 ESRCH，白污染日志。
}


/// 有效地址掩码：只保留低 48 位。
///
/// ARMv8.3 PAC 把签名写进 bit 63..48（48 位 VA 时），TBI 又把标记写在 bit 63..56，
/// 两者都会让"同一个地址"在数值上不相等。比较栈槽时一律抹到低 48 位。
const LOW48: usize = 0x0000_FFFF_FFFF_FFFF;

/// 在**目标进程内**把 `trampoline` 按目标函数的 PAC 形态签名。
///
/// 返回 `None` = 不能安全劫持返回地址：调用方必须放弃改写 LR / x30。
/// 让 `SpecializeCommon` 正常返回原调用者，代价是这一次注入不触发
/// `after_specialize`，但**进程不会崩** —— 这正是任务书要求的"绝不写入
/// 会导致 autiasp 崩溃的裸地址"。
fn sign_lr(wrapper: &TraceeWrapper, library: &str, trampoline: usize,
           pac: PacMode, entry_sp: usize) -> Option<usize> {
    let sym = match pac {
        PacMode::None => return Some(trampoline),
        PacMode::KeyA => "ZLB_SIGN_LR_A",
        PacMode::KeyB => "ZLB_SIGN_LR_B",
    };

    let func = match wrapper.find_symbol_addr(library, sym) {
        Ok(f) => f,
        Err(err) => {
            tlog(format!(
                "[{}] PAC {}: 载荷里找不到 {sym}（{err}）",
                wrapper.pid(), pac.label()
            ));
            return None;
        }
    };

    match wrapper.call(func, &[Arg::Numeric(trampoline as u64),
                               Arg::Numeric(entry_sp as u64)], None) {
        Ok(v) => {
            let signed = v as usize;
            tlog(format!(
                "[{}] PAC {}: sign lr {trampoline:#x} (sp={entry_sp:#x}) -> {signed:#x}",
                wrapper.pid(), pac.label()
            ));
            Some(signed)
        }
        Err(err) => {
            tlog(format!("[{}] PAC {}: 远程签名调用失败（{err}）",
                         wrapper.pid(), pac.label()));
            None
        }
    }
}

/// 把 `target_lr` 写进 SpecializeCommon 栈上的 LR 槽。
///
/// 为什么必须这么做：函数 prologue 是 `stp x29, x30, [sp, #-imm]!`，
/// uprobe 命中时进程往往已经过了这条指令（SIGSTOP 投递有延迟），
/// 也就是**原始 LR 已经被存进栈**。epilogue 用 `ldp x29, x30, [sp], #imm; ret`
/// 从栈上恢复 —— 只改寄存器 x30 完全没用，函数会直接返回原调用者，
/// trampoline 被绕过（这就是 after_specialize/poss 从来没执行的原因，§2.28.19）。
///
/// 不能去读入口那条指令来解码 imm：全局 uprobe 会把入口第一条指令替换成
/// `BRK #5`（0xd42000a0），读回来的是断点指令而不是原始 prologue。
/// 所以改成：寄存器 x30 里始终是原始 LR，直接在 entry_sp 下方搜这个值。
///
/// v1.0.5：比较改成**低 48 位有效地址**，写回的是 `target_lr`（PAC 模式下已签名）。
fn patch_stack_lr(tracee: &Tracee, entry_sp: usize, current_sp: usize,
                  original_lr: usize, target_lr: usize, pac: PacMode) {
    if original_lr == 0 || (original_lr & LOW48) == (target_lr & LOW48) {
        return;
    }
    if current_sp >= entry_sp {
        // sp 没动过 → prologue 还没执行，改寄存器 x30 就够了
        tlog(format!("[{}] stack LR: prologue 未执行 (sp==entry_sp)", tracee.pid));
        return;
    }

    let want = original_lr & LOW48;
    const SPAN: usize = 512;
    let mut off = 8;
    while off <= SPAN {
        let addr = entry_sp.wrapping_sub(off);
        if let Ok(v) = tracee.peek(addr) {
            if (v as usize & LOW48) == want {
                let _ = tracee.poke(addr, target_lr as u64);
                tlog(format!(
                    "[{}] stack LR @sp-{} ({:#x}): {:#x} -> {:#x} (pac={})",
                    tracee.pid, off, addr, v, target_lr, pac.label()
                ));
                return;
            }
        }
        off += 8;
    }
    tlog(format!(
        "[{}] stack LR 未在 sp-{SPAN} 内找到 (lr={:#x}, pac={})",
        tracee.pid, original_lr, pac.label()
    ));
}

/// 32 位版的 `patch_stack_lr`：同样的道理，但栈槽是 4 字节。
///
/// AArch32 的函数 prologue 是 `push {..., lr}`，uprobe 命中时 LR 通常已经落栈，
/// 只改寄存器 r14 会被 epilogue 的 `pop {..., pc}` 覆盖掉。所以按 4 字节步长
/// 在 entry_sp 下方搜这个值。
fn patch_stack_lr_32(tracee: &Tracee, entry_sp: usize, current_sp: usize,
                     original_lr: usize, trampoline: usize) {
    if original_lr == 0 || original_lr == trampoline {
        return;
    }
    if current_sp >= entry_sp {
        tlog(format!("[{}] stack LR(32): prologue 未执行 (sp==entry_sp)", tracee.pid));
        return;
    }

    const SPAN: usize = 512;
    let mut off = 4;
    while off <= SPAN {
        let addr = entry_sp.wrapping_sub(off);
        if let Ok(v) = tracee.peek32(addr) {
            if v as usize == (original_lr & 0xFFFF_FFFF) {
                let _ = tracee.poke32(addr, trampoline as u32);
                tlog(format!(
                    "[{}] stack LR(32) @sp-{} ({:#x}): {:#x} -> {:#x}",
                    tracee.pid, off, addr, v, trampoline
                ));
                return;
            }
        }
        off += 4;
    }
    tlog(format!("[{}] stack LR(32) 未在 sp-{SPAN} 内找到 (lr={:#x})", tracee.pid, original_lr));
}


/// zygote 探针：attach → 读寄存器/maps → detach。
///
/// 只读，不写任何内存、不改任何寄存器、不 dlopen —— 纯粹验证
/// "对这个所有 App 的父进程做 ptrace 会不会出事"。




/// 单点实验：对目标做一次 `PTRACE_SYSCALL`，观察它落到什么停点，然后**立刻 detach**。
///
/// 全程：不写内存、不改寄存器、不调用任何函数。只回答一个问题——
/// "在这个时机对 zygote 用 PTRACE_SYSCALL 会不会把系统带崩"。



/// 对**已经在运行**的进程做一次"重入"：同步到 syscall 停点 → dlopen bridge → 调 ZLB_ZYGOTE_INIT。
///
/// 用在开机完成后的 system_server 上：让 LSPosed 的模块重新注册 `serial` 服务，
/// 抢在厂商 `android.hardware.ISerialManager` 之后（后者注册得更晚）。
pub fn reinject_pid(pid: i32, library: &str) -> Result<String> {
    let t0 = std::time::Instant::now();
    let lib_name = Path::new(library)
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or("liblsposed_loader.so")
        .to_string();

    // 只读 maps + 本 PID 的重入标记，不碰 /ns/* 或 /attr/current。重复对 system_server
    // 执行 ZLB_ZYGOTE_INIT 会二次初始化 LSPosed，轻则软重启、重则 bootloop。
    // 私有 ELF loader 的映射没有文件名，maps 里看不到 liblsposed_loader.so，
    // 因此额外记录已成功重入的 PID（及 starttime，防 PID 复用）。
    let marker = ss_reinject_marker_path();
    if process_has_library(pid, &lib_name) || ss_reinject_marker_matches(&marker, pid) {
        tlog(format!("[ss-reinject] [{pid}] already loaded/reinjected, skip"));
        return Ok(format!("pid={pid} already loaded, skipped"));
    }

    let tracee = Tracee::new(pid);
    tracee.attach()?;

    let result: Result<String> = (|| -> Result<String> {
        let mut wrapper = TraceeWrapper::new(&tracee)?;

        // PTRACE_SYSCALL 同步必须带超时：system_server 若因厂商调度长时间
        // 不落到 syscall 停点，不能无限等待，更不能把它留在 stopped 状态。
        ptrace::syscall(tracee.pid, None)?;
        wait_syscall_stop(pid, std::time::Duration::from_secs(2))?;
        tlog(format!("[ss-reinject] [{pid}] syscall sync ok"));

        remote_dlopen(&mut wrapper, library)?;
        tlog(format!("[ss-reinject] [{pid}] dlopen ok"));

        // v0.3.0 P0-3：late-inject 的 system_server 也必须先拿到按作用域过滤后的
        // boot_cfg 与 companion 通道；失败只降级记录，不阻断本次重入。
        write_boot_cfg(
            &wrapper,
            &lib_name,
            false,
            true,
            1000,
            1000,
            "system_server",
            0,
        )?;
        tlog(format!("[ss-reinject] [{pid}] boot cfg done (pkg=system_server uid=1000)"));

        let init_fn = wrapper.find_symbol_addr(&lib_name, "ZLB_ZYGOTE_INIT")?;
        wrapper.call(init_fn, args!(), None)?;
        tlog(format!("[ss-reinject] [{pid}] entry re-run ok"));
        if let Err(err) = record_ss_reinject(pid) {
            tlog(format!("[ss-reinject] [{pid}] WARN: record marker failed: {err:#}"));
        }

        let elapsed = t0.elapsed().as_millis();
        Ok(format!("pid={pid} reinjected in {elapsed}ms"))
    })();

    // 显式 detach 成功时用 forget 阻止 Tracee::drop 二次 detach；失败则让
    // Drop 再兜底一次。无论成功或失败，绝不把 system_server 留在 stopped。
    let detached = ptrace::detach(tracee.pid, None).is_ok();
    if detached {
        std::mem::forget(tracee);
    }
    result
}

/// 只读判断目标 maps 是否已映射指定库；`needle` 用文件 basename，避免完整路径
/// 在 memfd / 临时目录布局不同时匹配不到。
fn maps_has_library(maps: &str, needle: &str) -> bool {
    !needle.is_empty() && maps.lines().any(|line| line.contains(needle))
}

fn process_has_library(pid: i32, needle: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .map(|maps| maps_has_library(&maps, needle))
        .unwrap_or(false)
}

/// `/proc/<pid>/stat` 的 starttime（field 22，单位 clock ticks）。
/// 用来区分“同一个 PID 在重启后被复用”和“同一个活着的 system_server”。
fn proc_start_ticks(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // comm 字段可能包含空格/括号，按最后一个 ')' 切，之后从 field 3 (state) 开始数。
    let rest = stat.get(stat.rfind(')')? + 1..)?.split_whitespace();
    rest.enumerate()
        .find(|(i, _)| *i == 19) // field 22 = state(3) + 19
        .and_then(|(_, v)| v.parse().ok())
}

fn ss_reinject_marker_path() -> String {
    format!("{}/ss_reinjected.pid", crate::monitor::state_dir())
}

/// 标记格式：`<pid> <starttime>`；兼容旧式单 PID。
fn ss_reinject_marker_matches_text(text: &str, pid: i32, current_start: Option<u64>) -> bool {
    let mut parts = text.split_whitespace();
    let Some(stored_pid) = parts.next().and_then(|v| v.parse::<i32>().ok()) else {
        return false;
    };
    if stored_pid != pid {
        return false;
    }
    let stored_start = parts.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    match (stored_start, current_start) {
        (0, _) => true, // 旧格式/启动时间不可用：回到 PID 级保护
        (stored, Some(current)) => stored == current,
        (_, None) => true, // 读不到当前 starttime 时不能解除保护
    }
}

fn ss_reinject_marker_matches(path: &str, pid: i32) -> bool {
    std::fs::read_to_string(path)
        .map(|text| ss_reinject_marker_matches_text(&text, pid, proc_start_ticks(pid)))
        .unwrap_or(false)
}

fn record_ss_reinject(pid: i32) -> Result<()> {
    let path = ss_reinject_marker_path();
    let start = proc_start_ticks(pid).unwrap_or(0);
    if let Some(parent) = Path::new(&path).parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("创建 {} 失败", parent.display()))?;
    }
    std::fs::write(&path, format!("{pid} {start}\n"))
        .with_context(|| format!("写入 {path} 失败"))?;
    tlog(format!("[ss-reinject] [{pid}] marker recorded start={start}"));
    Ok(())
}

/// 等待 PTRACE_SYSCALL 的停点，最多 `timeout`；超时返回错误，由调用方 detach。
const SYSCALL_STOP_BACKOFF_US: [u64; 4] = [100, 500, 1_000, 2_000];

fn syscall_stop_backoff_us(step: usize) -> u64 {
    SYSCALL_STOP_BACKOFF_US[step.min(SYSCALL_STOP_BACKOFF_US.len() - 1)]
}

fn wait_syscall_stop(pid: i32, timeout: std::time::Duration) -> Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    let mut step = 0usize;
    loop {
        match waitpid(
            Pid::from_raw(pid),
            Some(WaitPidFlag::__WALL | WaitPidFlag::WNOHANG),
        )? {
            WaitStatus::StillAlive => {
                if std::time::Instant::now() >= deadline {
                    bail!("[{pid}] syscall sync timeout after {:?}", timeout);
                }
                std::thread::sleep(std::time::Duration::from_micros(syscall_stop_backoff_us(step)));
                step = (step + 1).min(SYSCALL_STOP_BACKOFF_US.len() - 1);
            }
            WaitStatus::Stopped(..) | WaitStatus::PtraceEvent(..) | WaitStatus::PtraceSyscall(..) => {
                return Ok(())
            }
            other => bail!("[{pid}] syscall sync unexpected wait status: {other:?}"),
        }
    }
}

/// 真正的 zygote 注入：attach → dlopen bridge → 调 ZLB_ZYGOTE_INIT → detach。
///
/// ZLB_ZYGOTE_INIT 内部用 JNI_GetCreatedJavaVMs 自己拿 env，再让模块 entry 跑一次。
/// 这让 LSPosed 的模块在 zygote 里完成初始化，之后所有 App 作为 fork 继承。
///
/// 风险：注入 zygote 影响所有后续 App，所以调用方用开关文件把关。


/// 临时 Root 的 broker socket 优先跟随 `ZLOADER_VARDIR`；主路径不存在时
/// 回退历史固定路径，兼容仍按常驻目录启动的旧 companion。
fn companion_broker_path_in(vardir: &str) -> String {
    let local = format!("{vardir}/companion_broker.sock");
    if Path::new(&local).exists() {
        local
    } else {
        "/data/adb/zloader-vector/companion_broker.sock".to_string()
    }
}

/// v0.1-beta10：为目标进程建立匿名 socketpair 控制通道，并通过 pidfd_getfd 取回对端转交 zl_companion。
/// 全程不触碰具名路径，彻底消除 zloader_companion_sock 的 16 条 SELinux 规则。
fn setup_companion_channel(wrapper: &TraceeWrapper, target_uid: u32, target_gid: u32) -> Result<i32> {
    const SYS_PIDFD_OPEN: libc::c_long = 434;
    const SYS_PIDFD_GETFD: libc::c_long = 438;

    let socketpair_addr = wrapper.find_symbol_addr("libc.so", "socketpair")?;
    let close_addr = wrapper.find_symbol_addr("libc.so", "close")?;
    let libc_base = wrapper.find_module("libc.so")?.1;

    let sv_init = vec![0u8; 8];
    let (rc, sv_remote) = wrapper.call_ex(
        socketpair_addr,
        args!(
            libc::AF_UNIX as u64,
            (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64,
            0u64,
            sv_init
        ),
        Some(libc_base),
    )?;
    if rc as i64 != 0 {
        bail!("remote socketpair failed: rc={rc:#x}");
    }
    let sv_addr = sv_remote.context("missing remote sv buffer")?;
    let packed = wrapper.tracee.peek(sv_addr)?;
    let sv0 = (packed & 0xFFFF_FFFF) as i32;
    let sv1 = ((packed >> 32) & 0xFFFF_FFFF) as i32;
    if sv0 < 0 || sv1 < 0 {
        bail!("invalid remote socketpair fds: sv0={sv0} sv1={sv1}");
    }

    let pid = wrapper.pid().as_raw();
    let pidfd = unsafe { libc::syscall(SYS_PIDFD_OPEN, pid as libc::c_int, 0 as libc::c_uint) } as i32;
    if pidfd < 0 {
        let _ = wrapper.call(close_addr, args!(sv0 as u64), Some(libc_base));
        let _ = wrapper.call(close_addr, args!(sv1 as u64), Some(libc_base));
        bail!("pidfd_open({pid}) failed: {}", std::io::Error::last_os_error());
    }
    let host_fd = unsafe {
        libc::syscall(SYS_PIDFD_GETFD, pidfd as libc::c_int, sv1 as libc::c_int, 0 as libc::c_uint)
    } as i32;
    unsafe { libc::close(pidfd) };
    // 无论成功与否，立刻关掉目标进程里的 sv[1]
    let _ = wrapper.call(close_addr, args!(sv1 as u64), Some(libc_base));
    if host_fd < 0 {
        let _ = wrapper.call(close_addr, args!(sv0 as u64), Some(libc_base));
        bail!("pidfd_getfd({pid}, {sv1}) failed: {}", std::io::Error::last_os_error());
    }

    // 通过 root-only broker socket 把 host_fd 转交给 zl_companion。
    // 临时 Root 下 broker 位于 $ZLOADER_VARDIR，不能写死 /data/adb；主路径
    // 不存在时保留旧路径兼容探测。
    let broker = companion_broker_path_in(crate::monitor::state_dir());
    let c_sock = CString::new(broker.as_str())?;
    let bfd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if bfd < 0 {
        unsafe { libc::close(host_fd) };
        let _ = wrapper.call(close_addr, args!(sv0 as u64), Some(libc_base));
        bail!("broker socket() failed");
    }
    let mut addr: libc::sockaddr_un = unsafe { mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = c_sock.as_bytes_with_nul();
    for (i, b) in bytes.iter().enumerate() {
        addr.sun_path[i] = *b as libc::c_char;
    }
    let addr_len = (mem::size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
    if unsafe { libc::connect(bfd, &addr as *const _ as *const libc::sockaddr, addr_len) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(bfd);
            libc::close(host_fd);
        }
        let _ = wrapper.call(close_addr, args!(sv0 as u64), Some(libc_base));
        bail!("connect {broker} failed: {err}");
    }

    let mut hdr = [0u8; 12];
    hdr[0..4].copy_from_slice(&pid.to_le_bytes());
    hdr[4..8].copy_from_slice(&target_uid.to_le_bytes());
    hdr[8..12].copy_from_slice(&target_gid.to_le_bytes());
    let mut iov = libc::iovec {
        iov_base: hdr.as_mut_ptr() as *mut libc::c_void,
        iov_len: hdr.len(),
    };
    let mut cmsg_buf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.len() as _;
    let sent = unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            -1
        } else {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<libc::c_int>() as u32) as _;
            *(libc::CMSG_DATA(cmsg) as *mut libc::c_int) = host_fd;
            msg.msg_controllen = libc::CMSG_SPACE(mem::size_of::<libc::c_int>() as u32) as _;
            libc::sendmsg(bfd, &msg, libc::MSG_NOSIGNAL)
        }
    };
    unsafe {
        libc::close(bfd);
        libc::close(host_fd);
    }
    if sent != hdr.len() as isize {
        let _ = wrapper.call(close_addr, args!(sv0 as u64), Some(libc_base));
        bail!("sendmsg to broker failed: sent={sent}");
    }
    Ok(sv0)
}

/// 独立作用域运行时目录：`/data/adb/zloader-vector/scopes/<module_id>.list`。
/// 跟随 `ZLOADER_VARDIR`，临时 Root / 独立目录下也能找到同一份作用域。
pub(crate) fn module_scopes_dir() -> PathBuf {
    PathBuf::from(format!("{}/scopes", crate::monitor::state_dir()))
}

fn enabled_modules_candidates() -> [PathBuf; 3] {
    [
        PathBuf::from(format!("{}/enabled_modules.list", crate::monitor::state_dir())),
        PathBuf::from("/dev/zloader-lsposed/enabled_modules.list"),
        PathBuf::from("/debug_ramdisk/zloader-lsposed/enabled_modules.list"),
    ]
}

/// 返回清单文本与真正读到的路径；缓存用路径做 stat 指纹，避免每次重读。
fn read_enabled_modules_with_path() -> (String, Option<PathBuf>) {
    for path in enabled_modules_candidates() {
        if let Ok(text) = std::fs::read_to_string(&path) {
            return (text, Some(path));
        }
    }
    (String::new(), None)
}

fn pick_enabled_modules_path() -> Option<PathBuf> {
    enabled_modules_candidates()
        .into_iter()
        .find(|path| path.is_file())
}

/// 单个模块作用域文件的解析结果。解析规则与旧 `filter_modules_for_process`
/// 完全一致，缓存只是把“读文件 + 逐行解析”搬到文件变化时做一次。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ScopeRule {
    Wildcard,
    None,
    SystemOnly,
    Match {
        packages: HashSet<String>,
        uids: HashSet<u32>,
    },
}

impl ScopeRule {
    fn matches(&self, pkg: &str, uid: u32, is_server: bool) -> bool {
        match self {
            Self::Wildcard => true,
            Self::None => false,
            Self::SystemOnly => is_server,
            Self::Match { packages, uids } => packages.contains(pkg) || uids.contains(&uid),
        }
    }
}

fn parse_scope_rule(text: &str) -> ScopeRule {
    let mut has_rule = false;
    let mut wildcard = false;
    let mut none = false;
    let mut system_only = false;
    let mut packages = HashSet::new();
    let mut uids = HashSet::new();

    for raw in text.lines() {
        let token = raw.trim();
        if token.is_empty() || token.starts_with('#') {
            continue;
        }
        has_rule = true;
        match token {
            "*" => wildcard = true,
            "@none" => none = true,
            "system_server" | "uid:1000" => system_only = true,
            _ => {
                if scope_pkg_is_valid(token) {
                    packages.insert(token.to_string());
                }
                if let Some(uid) = scope_uid_value(token) {
                    uids.insert(uid);
                }
            }
        }
    }

    if none {
        ScopeRule::None
    } else if wildcard || !has_rule {
        ScopeRule::Wildcard
    } else if packages.is_empty() && uids.is_empty() {
        if system_only { ScopeRule::SystemOnly } else { ScopeRule::None }
    } else {
        ScopeRule::Match { packages, uids }
    }
}

#[derive(Clone, Debug)]
struct CachedModuleLine {
    raw: String,
    rule: ScopeRule,
}

/// v0.4.9：已解析模块作用域缓存。
///
/// 指纹由 enabled_modules.list 的 stat、scopes 目录 mtime，以及每个已加载
/// `<module>.list` 的 stat 组成。热路径每次只 stat 少量文件，不读文件、不重复
/// 解析字符串；任一文件增删改、模块开关或作用域变更都会使缓存失效。
#[derive(Default, Debug)]
pub(crate) struct ModuleScopesCache {
    enabled_path: Option<PathBuf>,
    enabled_stamp: Option<FileStamp>,
    scopes_dir: PathBuf,
    scopes_dir_stamp: Option<FileStamp>,
    file_stamps: Vec<(PathBuf, Option<FileStamp>)>,
    lines: Vec<CachedModuleLine>,
}

/// v0.4.9：已解析模块作用域全局缓存。
static MODULE_SCOPES_CACHE: OnceLock<RwLock<ModuleScopesCache>> = OnceLock::new();

impl ModuleScopesCache {
    fn is_valid_for(&self, picked_enabled: Option<&Path>) -> bool {
        if picked_enabled != self.enabled_path.as_deref() {
            return false;
        }
        let enabled_ok = match (&self.enabled_path, &self.enabled_stamp) {
            (Some(path), Some(stamp)) => file_stamp(path).as_ref() == Some(stamp),
            (None, None) => true,
            _ => false,
        };
        if !enabled_ok {
            return false;
        }
        if file_stamp(&self.scopes_dir) != self.scopes_dir_stamp {
            return false;
        }
        self.file_stamps
            .iter()
            .all(|(path, stamp)| file_stamp(path) == *stamp)
    }

    fn is_valid_for_current_files(&self) -> bool {
        self.is_valid_for(pick_enabled_modules_path().as_deref())
    }

    fn filter(&self, pkg: &str, uid: u32, is_server: bool) -> String {
        let mut out = String::new();
        for line in &self.lines {
            if line.rule.matches(pkg, uid, is_server) {
                out.push_str(&line.raw);
                out.push('\n');
            }
        }
        out
    }
}

fn build_module_scopes_cache(
    enabled_text: &str,
    enabled_path: Option<PathBuf>,
    scopes_dir: &Path,
) -> ModuleScopesCache {
    let mut cache = ModuleScopesCache {
        enabled_path: enabled_path.clone(),
        enabled_stamp: enabled_path.as_deref().and_then(file_stamp),
        scopes_dir: scopes_dir.to_path_buf(),
        scopes_dir_stamp: file_stamp(scopes_dir),
        ..Default::default()
    };

    for line in enabled_text.lines() {
        let module_id = line.trim();
        let always_keep = module_id.is_empty()
            || module_id.starts_with('#')
            || !module_id_is_safe(module_id);
        if always_keep {
            cache.lines.push(CachedModuleLine {
                raw: line.to_string(),
                rule: ScopeRule::Wildcard,
            });
            continue;
        }

        let path = scopes_dir.join(format!("{module_id}.list"));
        let stamp = file_stamp(&path);
        let rule = std::fs::read_to_string(&path)
            .map(|text| parse_scope_rule(&text))
            .unwrap_or(ScopeRule::Wildcard);
        cache.file_stamps.push((path, stamp));
        cache.lines.push(CachedModuleLine { raw: line.to_string(), rule });
    }
    cache
}

/// 生产热路径：模块作用域缓存。首次或文件变化时重建，其余时间纯内存过滤。
pub(crate) fn filter_modules_for_process_cached(pkg: &str, uid: u32, is_server: bool) -> String {
    let valid = {
        let guard = MODULE_SCOPES_CACHE
            .get_or_init(|| RwLock::new(ModuleScopesCache::default()))
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.is_valid_for_current_files()
    };
    if valid {
        let output = {
            let guard = MODULE_SCOPES_CACHE
                .get()
                .expect("initialized above")
                .read()
                .unwrap_or_else(|e| e.into_inner());
            guard.filter(pkg, uid, is_server)
        };
        return crate::quarantine::filter_enabled_modules(&output, uid);
    }

    let (enabled_text, enabled_path) = read_enabled_modules_with_path();
    let built = build_module_scopes_cache(&enabled_text, enabled_path, &module_scopes_dir());
    let output = built.filter(pkg, uid, is_server);
    *MODULE_SCOPES_CACHE
        .get()
        .expect("initialized above")
        .write()
        .unwrap_or_else(|e| e.into_inner()) = built;
    crate::quarantine::filter_enabled_modules(&output, uid)
}

fn module_id_is_safe(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && !id.contains('/')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

fn scope_pkg_is_valid(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.len() > 255 {
        return false;
    }
    pkg.split('.').all(|seg| {
        !seg.is_empty()
            && seg.len() <= 128
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

fn scope_uid_value(token: &str) -> Option<u32> {
    token
        .strip_prefix("uid:")
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|uid| *uid > 0)
}

/// 按模块的 `scopes/<module_id>.list` 过滤已启用模块清单。
///
/// 语义（v0.3.0 任务书）：
///   * 作用域文件缺失，或含 `*` → 跟全局，保留该模块；
///   * 含 `@none` → 不注入任何进程，剔除；
///   * 仅 `system_server` / `uid:1000` → 只给 `is_server`；
///   * 具体包名 / `uid:XXXX` → 只给命中的 `pkg` / `uid`；
///   * 注释、空行、原清单顺序与换行原样保留；不合法模块 ID 不读作用域文件。
#[cfg(test)]
pub(crate) fn filter_modules_for_process(
    enabled_modules: &str,
    scopes_dir: &Path,
    pkg: &str,
    uid: u32,
    is_server: bool,
) -> String {
    let mut out = String::new();
    for line in enabled_modules.lines() {
        let module_id = line.trim();
        let keep = if module_id.is_empty() || module_id.starts_with('#') {
            true
        } else if !module_id_is_safe(module_id) {
            true
        } else {
            let path = scopes_dir.join(format!("{module_id}.list"));
            match std::fs::read_to_string(&path) {
                Err(_) => true,
                Ok(text) => parse_scope_rule(&text).matches(pkg, uid, is_server),
            }
        };
        if keep {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn non_comment_lines(text: &str) -> usize {
    text.lines()
        .filter(|line| {
            let t = line.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .count()
}

/// 把作用域过滤后的清单转成去重模块 ID 列表，供隔离/启动 ANR 记录使用。
fn module_ids_from_text(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let module = line.trim();
        if module.is_empty() || module.starts_with('#')
            || !module.bytes().any(|b| b.is_ascii_alphanumeric()) {
            continue;
        }
        if !out.iter().any(|old| old == module) {
            out.push(module.to_string());
        }
    }
    out
}

/// 把实际下发的模块清单压成日志摘要，避免 `mods_count` 只有数字时无法定位
/// 具体是哪个第三方模块进了目标进程。最多展示 4 个 ID，其余用 `+N` 省略。
fn module_ids_summary(text: &str) -> String {
    let ids: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    if ids.is_empty() {
        return "[]".to_string();
    }
    let shown = ids.iter().take(4).copied().collect::<Vec<_>>().join(",");
    if ids.len() > 4 {
        format!("[{shown},+{}]", ids.len() - 4)
    } else {
        format!("[{shown}]")
    }
}

/// uprobe 路径用 uid 反查包名，给作用域过滤使用；反查不到时用 `uid<数字>` 占位，
/// 这样 `uid:XXXX` 规则仍能命中，而具体包名规则自然不命中。
fn boot_cfg_pkg(uid: u32, is_server: bool) -> String {
    if is_server {
        return "system_server".to_string();
    }
    package_of_uid(uid)
        .map(|(pkg, _, _)| pkg)
        .unwrap_or_else(|| format!("uid{uid}"))
}



const BOOT_CFG_SIZE: usize = 72 + 4096;
const _: () = assert!(BOOT_CFG_SIZE == 72 + 4096);
const BOOT_CFG_MAGIC: u32 = 0x5A4C_4232;
const BOOT_CFG_VERSION: u32 = 2;
const BOOT_CFG_OFF_MAGIC: usize = 0;
const BOOT_CFG_OFF_VERSION: usize = 4;
const BOOT_CFG_OFF_RETURN_ADDR: usize = 8;
const BOOT_CFG_OFF_SELF_HANDLE: usize = 16;
const BOOT_CFG_OFF_DLCLOSE_ADDR: usize = 24;
const BOOT_CFG_OFF_SELF_BASE: usize = 32;
const BOOT_CFG_OFF_SELF_LEN: usize = 40;
const BOOT_CFG_OFF_MUNMAP_ADDR: usize = 48;
const BOOT_CFG_OFF_COMPANION_FD: usize = 56;
const BOOT_CFG_OFF_WANT_LSPOSED: usize = 60;
const BOOT_CFG_OFF_MODS_SET: usize = 64;
const BOOT_CFG_OFF_MODS_LEN: usize = 68;
const BOOT_CFG_OFF_MODS_BUF: usize = 72;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct SelfUnloadFields {
    self_handle: u64,
    dlclose_addr: u64,
    self_base: u64,
    self_len: u64,
    munmap_addr: u64,
}

/// 统一决定写入 ZlbBootCfg 的自卸载字段。
///
/// 铁律：`is_server == true` 时五项全部归零，哪怕当前是私有映射或有 dlopen 句柄。
fn self_unload_fields(
    is_server: bool,
    dyn_handle: u64,
    dlclose_addr: u64,
    dyn_private: bool,
    private_base: u64,
    private_len: u64,
    munmap_addr: u64,
) -> SelfUnloadFields {
    if is_server {
        return SelfUnloadFields::default();
    }
    if dyn_handle != 0 {
        return SelfUnloadFields {
            self_handle: dyn_handle,
            dlclose_addr,
            ..SelfUnloadFields::default()
        };
    }
    if dyn_private {
        return SelfUnloadFields {
            self_base: private_base,
            self_len: private_len,
            munmap_addr,
            ..SelfUnloadFields::default()
        };
    }
    SelfUnloadFields::default()
}

fn mem_write_once(pid: i32, addr: usize, data: &[u8]) -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(format!("/proc/{pid}/mem"))
        .with_context(|| format!("打开 /proc/{pid}/mem 失败"))?;
    f.seek(SeekFrom::Start(addr as u64))?;
    f.write_all(data)?;
    Ok(())
}

/// v0.2.0（任务 2.1）：boot 配置**单批写入**。
///
/// 过去每次注入要按符号逐字段 poke 5~6 次（句柄、dlclose、返回地址、want、
/// 模块白名单、companion fd），任何一次失败都只影响一个字段、且顺序有隐含依赖。
/// 现在载荷导出唯一的 `#[repr(C)] ZLB_BOOT_CFG`，这里按固定偏移拼一份完整字节，
/// 一次 `process_vm_writev` 落盘；syscall 被拒时回退一次 `/proc/<pid>/mem` 顺序写。
/// 找不到该符号（旧载荷）才退回 legacy 逐字段路径。
///
/// v0.3.0 起 `pkg` 参与模块作用域过滤：每个目标进程只拿到自己命中的模块清单，
/// 不再把整份 `enabled_modules.list` 盲目塞进所有注入进程。
fn write_boot_cfg(
    wrapper: &TraceeWrapper,
    library: &str,
    is_32: bool,
    is_server: bool,
    target_uid: u32,
    target_gid: u32,
    pkg: &str,
    return_addr: usize,
) -> Result<()> {
    let tracee = wrapper.tracee;
    // PAC 闭环：事件里的 x30 可能带签名位，trampoline 的 ret/br 不做认证，必须剥离。
    let clean_return = return_addr & LOW48;
    if clean_return != return_addr {
        tlog(format!(
            "[{}] PAC strip: return_addr {:#x} -> {:#x}",
            tracee.pid, return_addr, clean_return
        ));
    }

    let sym = match wrapper.find_symbol_addr(library, "ZLB_BOOT_CFG") {
        Ok(v) => v,
        Err(err) => {
            tlog(format!(
                "[{}] ZLB_BOOT_CFG 不可用（{err}），回退 legacy 逐字段写入",
                tracee.pid
            ));
            // legacy：老载荷只导出 ZLB_RETURN_ADDRESS / ZLB_WANT_LSPOSED 等裸符号
            if let Ok(ret_slot) = wrapper.find_symbol_addr(library, "ZLB_RETURN_ADDRESS") {
                let _ = if is_32 {
                    tracee.poke32(ret_slot, clean_return as u32)
                } else {
                    tracee.poke(ret_slot, clean_return as u64)
                };
            }
            inject_bridge_runtime_config(wrapper, library, is_server, target_uid, target_gid, is_32, pkg);
            return Ok(());
        }
    };

    // v0.3.0：新布局把 companion_fd 从 32 后移到 56，并新增 24 字节。若目标进程里
    // 还驻留着上一版本（ZlbBootCfg.version == 1）的 bridge，绝不能按 v2 偏移写：
    // 那会把旧 companion_fd 覆盖成 self_base 的低 32 位。检测到 v1 时走 legacy
    // 逐字段路径，保持旧库常驻，等下次重启换上新库。
    let cfg_addr = untag(sym);
    if tracee.peek32(cfg_addr + 4).map(|v| v == 1).unwrap_or(false) {
        tlog(format!(
            "[{}] target bridge is ZlbBootCfg v1; use legacy layout (no v2 self-unload fields)",
            tracee.pid
        ));
        if let Ok(ret_slot) = wrapper.find_symbol_addr(library, "ZLB_RETURN_ADDRESS") {
            let _ = if is_32 {
                tracee.poke32(ret_slot, clean_return as u32)
            } else {
                tracee.poke(ret_slot, clean_return as u64)
            };
        }
        inject_bridge_runtime_config(wrapper, library, is_server, target_uid, target_gid, is_32, pkg);
        return Ok(());
    }

    let dlclose_lookup = if !is_server && wrapper.dyn_handle != 0 {
        wrapper
            .find_symbol_addr("libdl.so", "dlclose")
            .map(|a| a as u64)
            .unwrap_or(0)
    } else {
        0
    };
    // 私有 elf_loader 路径没有 dlopen 句柄，只能通过 libc.so!munmap 回收整段映射。
    // 找不到 munmap 时写 0，bridge 的安全常驻分支会接住，绝不因缺符号崩溃。
    let munmap_lookup = if !is_server
        && wrapper.dyn_private
        && wrapper.dyn_handle == 0
        && wrapper.dyn_private_base != 0
        && wrapper.dyn_private_len != 0
    {
        wrapper
            .find_symbol_addr("libc.so", "munmap")
            .map(|a| a as u64)
            .unwrap_or(0)
    } else {
        0
    };
    let unload = self_unload_fields(
        is_server,
        wrapper.dyn_handle,
        dlclose_lookup,
        wrapper.dyn_private,
        wrapper.dyn_private_base,
        wrapper.dyn_private_len,
        munmap_lookup,
    );

    let want: i32 = if is_server || crate::monitor::is_lsposed_uid(target_uid as i32) { 1 } else { 0 };

    let filtered = filter_modules_for_process_cached(pkg, target_uid, is_server);
    let mods_count = non_comment_lines(&filtered);
    let mods_summary = module_ids_summary(&filtered);
    let mut mods = filtered.into_bytes();
    if mods.len() > 4095 {
        mods.truncate(4095); // 留 1 字节给结构体自带的 NUL 尾部
    }
    let mods_len = mods.len() as u32;

    let mut companion_fd: i32 = -1;
    if !std::path::Path::new("/dev/zloader-lsposed/legacy_sock.flag").exists() {
        match setup_companion_channel(wrapper, target_uid, target_gid) {
            Ok(fd) => {
                companion_fd = fd as i32;
                tlog_debug!("[{}] companion socketpair ready: fd={fd}", tracee.pid);
            }
            Err(err) => {
                tlog(format!("[{}] companion socketpair setup failed (fallback): {err:#}", tracee.pid));
            }
        }
    }

    let mut bytes = [0u8; BOOT_CFG_SIZE];
    bytes[BOOT_CFG_OFF_MAGIC..BOOT_CFG_OFF_MAGIC + 4].copy_from_slice(&BOOT_CFG_MAGIC.to_le_bytes());
    bytes[BOOT_CFG_OFF_VERSION..BOOT_CFG_OFF_VERSION + 4].copy_from_slice(&BOOT_CFG_VERSION.to_le_bytes());
    bytes[BOOT_CFG_OFF_RETURN_ADDR..BOOT_CFG_OFF_RETURN_ADDR + 8].copy_from_slice(&(clean_return as u64).to_le_bytes());
    bytes[BOOT_CFG_OFF_SELF_HANDLE..BOOT_CFG_OFF_SELF_HANDLE + 8]
        .copy_from_slice(&unload.self_handle.to_le_bytes());
    bytes[BOOT_CFG_OFF_DLCLOSE_ADDR..BOOT_CFG_OFF_DLCLOSE_ADDR + 8]
        .copy_from_slice(&unload.dlclose_addr.to_le_bytes());
    bytes[BOOT_CFG_OFF_SELF_BASE..BOOT_CFG_OFF_SELF_BASE + 8]
        .copy_from_slice(&unload.self_base.to_le_bytes());
    bytes[BOOT_CFG_OFF_SELF_LEN..BOOT_CFG_OFF_SELF_LEN + 8]
        .copy_from_slice(&unload.self_len.to_le_bytes());
    bytes[BOOT_CFG_OFF_MUNMAP_ADDR..BOOT_CFG_OFF_MUNMAP_ADDR + 8]
        .copy_from_slice(&unload.munmap_addr.to_le_bytes());
    bytes[BOOT_CFG_OFF_COMPANION_FD..BOOT_CFG_OFF_COMPANION_FD + 4].copy_from_slice(&companion_fd.to_le_bytes());
    bytes[BOOT_CFG_OFF_WANT_LSPOSED..BOOT_CFG_OFF_WANT_LSPOSED + 4].copy_from_slice(&want.to_le_bytes());
    bytes[BOOT_CFG_OFF_MODS_SET..BOOT_CFG_OFF_MODS_SET + 4].copy_from_slice(&1i32.to_le_bytes()); // enabled_mods_set
    bytes[BOOT_CFG_OFF_MODS_LEN..BOOT_CFG_OFF_MODS_LEN + 4].copy_from_slice(&mods_len.to_le_bytes());
    bytes[BOOT_CFG_OFF_MODS_BUF..BOOT_CFG_OFF_MODS_BUF + mods.len()].copy_from_slice(&mods);

    let base = untag(sym);
    let local = [IoSlice::new(&bytes)];
    let remote = [RemoteIoVec { base, len: BOOT_CFG_SIZE }];
    match process_vm_writev(tracee.pid, &local, &remote) {
        Ok(n) if n >= BOOT_CFG_SIZE => {
            tlog(format!(
                "[{}] boot cfg written: 1 batch, {BOOT_CFG_SIZE} B @ {base:#x} (want={want} fd={companion_fd} mods_bytes={mods_len} modules={mods_count} mods={mods_summary} pkg={pkg} self_handle={:#x} self_base={:#x} self_len={:#x} munmap={:#x})",
                tracee.pid,
                unload.self_handle,
                unload.self_base,
                unload.self_len,
                unload.munmap_addr
            ));
            Ok(())
        }
        other => {
            tlog(format!(
                "[{}] process_vm_writev 单批写失败（{other:?}），回退 /proc/<pid>/mem",
                tracee.pid
            ));
            mem_write_once(tracee.pid.as_raw(), base, &bytes)?;
            tlog(format!(
                "[{}] boot cfg written: /proc/mem fallback @ {base:#x} (want={want} fd={companion_fd} mods_bytes={mods_len} modules={mods_count} mods={mods_summary} pkg={pkg})",
                tracee.pid
            ));
            Ok(())
        }
    }
}

/// v0.5.2：隐身 maps 审计。只允许匿名 / 空名 memfd 承载体；任何
/// `/dev/zloader-lsposed/` 或 `/data/adb/zloader-vector/` 都是可被扫描的路径残留。
fn maps_path_leaks(maps: &str) -> Vec<&str> {
    maps.lines()
        .filter(|l| l.contains("/dev/zloader-lsposed/") || l.contains("/data/adb/zloader-vector/"))
        .take(3)
        .collect()
}

/// v0.1-beta10：把自卸载句柄、分流标志、已启用模块白名单与匿名 companion fd 一次写入桥接库内存。
fn inject_bridge_runtime_config(
    wrapper: &TraceeWrapper,
    library: &str,
    is_server: bool,
    target_uid: u32,
    target_gid: u32,
    is_32: bool,
    pkg: &str,
) {
    let tracee = wrapper.tracee;

    // 1) 自卸载所需句柄与 dlclose 地址。system_server 永不写自卸载字段。
    if !is_server && wrapper.dyn_handle != 0 {
        if let Ok(sym) = wrapper.find_symbol_addr(library, "ZLB_SELF_HANDLE") {
            let _ = if is_32 {
                tracee.poke32(sym, wrapper.dyn_handle as u32)
            } else {
                tracee.poke(sym, wrapper.dyn_handle)
            };
        }
        if let (Ok(sym), Ok(dlclose_addr)) = (
            wrapper.find_symbol_addr(library, "ZLB_DLCLOSE_ADDR"),
            wrapper.find_symbol_addr("libdl.so", "dlclose"),
        ) {
            let _ = if is_32 {
                tracee.poke32(sym, dlclose_addr as u32)
            } else {
                tracee.poke(sym, dlclose_addr as u64)
            };
        }
    }

    // 2) 是否加载主载荷（Vector-ZD / LSPosed）
    let want: i32 = if is_server || crate::monitor::is_lsposed_uid(target_uid as i32) {
        1
    } else {
        0
    };
    if let Ok(sym) = wrapper.find_symbol_addr(library, "ZLB_WANT_LSPOSED") {
        let _ = tracee.poke32(sym, want as u32);
    }

    // 3) 已启用第三方模块列表（从 root 专属目录读入，直接写入目标进程静态缓冲）
    if let (Ok(buf_sym), Ok(set_sym)) = (
        wrapper.find_symbol_addr(library, "ZLB_ENABLED_MODS_BUF"),
        wrapper.find_symbol_addr(library, "ZLB_ENABLED_MODS_SET"),
    ) {
        let filtered = filter_modules_for_process_cached(pkg, target_uid, is_server);
        let mods_count = non_comment_lines(&filtered);
        let mods_summary = module_ids_summary(&filtered);
        let mut bytes = filtered.into_bytes();
        if bytes.len() >= 4095 {
            bytes.truncate(4095);
        }
        tlog(format!(
            "[{}] legacy boot cfg modules={mods_count} mods={mods_summary} pkg={pkg}",
            tracee.pid
        ));
        bytes.push(0);
        let local_iov = IoSlice::new(&bytes);
        let remote_iov = RemoteIoVec { base: untag(buf_sym), len: bytes.len() };
        if process_vm_writev(tracee.pid, &[local_iov], &[remote_iov]).is_ok() {
            let _ = tracee.poke32(set_sym, 1);
        }
    }

    // 4) 匿名 socketpair companion 控制通道（除非显式开启 legacy_sock.flag）
    if !std::path::Path::new("/dev/zloader-lsposed/legacy_sock.flag").exists() {
        if let Ok(fd_sym) = wrapper.find_symbol_addr(library, "ZLB_COMPANION_FD") {
            match setup_companion_channel(wrapper, target_uid, target_gid) {
                Ok(fd) => {
                    let _ = tracee.poke32(fd_sym, fd as u32);
                    tlog_debug!("[{}] companion socketpair ready: fd={fd}", tracee.pid);
                }
                Err(err) => {
                    tlog(format!("[{}] companion socketpair setup failed (fallback): {err:#}", tracee.pid));
                }
            }
        }
    }
}

fn load_bridge(tracee: &Tracee, config: &BridgeConfig) -> Result<()> {
    let mut regs = tracee.regs()?;

    // **不要**把 pc/sp 复位到函数入口。
    //
    // uprobe 现在是全局挂的，函数入口那个地址上永远有一个断点。
    // 一旦把 pc 改回入口再恢复执行，就会立刻二次命中同一个断点，
    // 内核的 XOL 单步状态被打乱，进程在 SpecializeCommon+0 直接崩
    // （实测 tombstone：#00 SpecializeCommon+0，#01 我们的 trampoline）。
    //
    // 正确做法：让它从被停住的那条指令继续（内核保证停止点一定在指令边界上），
    // 我们只改 LR —— 这样 SpecializeCommon 返回时会落到 trampoline，
    // trampoline 再跳回真正的调用者返回地址。
    //
    // entry_pc / entry_sp 仍然有用：entry_sp 用来算第 9 个及以后的栈参数
    // （注入器自己的 sp 已经漂移了），entry_pc 只用于日志。
    debug!(
        "[{}] entry_pc={:#x} entry_sp={:#x}",
        tracee.pid, config.entry_pc, config.entry_sp
    );

    tracee.set_regs(&regs)?;

    // check process
    let mut wrapper = TraceeWrapper::new(tracee)?;
    
    unmap_uprobes(&wrapper)?;

    // retrieve args
    let mut args = Vec::new();

    for i in 0 .. config.args_count {
        args.push(tracee.arg(config.entry_sp, &regs, i)?);
    }
    
    // 判定 system_server：直接用 specialize 参数，不依赖 /proc/<pid>/cmdline
    // （loader 读别人的 cmdline 可能被 SELinux 挡，su shell 能读不代表 loader 能读）
    let specialize = SpecializeArgs::from(args.as_ptr() as *mut u64);
    let is_server = specialize.is_system_server();
    tlog_debug!("[{}] is_server={}", tracee.pid, is_server);

    // uprobe 路径同样拦截 child zygote：app_zygote 可能停在普通宿主 App UID，
    // 且 tracepoint 路径的 Groups 空指纹不适用于这里，直接读 SpecializeArgs 的
    // is_child_zygote 槽位；命中后只计数并干净返回，不改寄存器、不 dlopen。
    if specialize.is_child_zygote() {
        crate::monitor::note_nested_zygote_skip();
        tlog(format!(
            "[{}] skip child_zygote (uprobe): pid={} uid={} comm={:?}",
            tracee.pid,
            tracee.pid.as_raw(),
            args.get(1).copied().unwrap_or(0),
            String::from_utf8_lossy(&proc_comm(tracee.pid.as_raw()))
        ));
        return Ok(());
    }

    if !check_process(&wrapper, &args, config.filter_fn.as_ref())? {
        tlog_debug!("[{}] filtered out", tracee.pid);
        debug!("[{}] skipped.", tracee.pid);
        return Ok(())
    }
    
    tracee.set_regs(&regs)?;

    let args_data = unsafe {
        std::slice::from_raw_parts(args.as_ptr() as *const u8, args.len() * 8)
    };

    // do inject
    tlog(format!("[{}] injecting, entry_pc={:#x}", tracee.pid, config.entry_pc));
    debug!("[{}] injecting...", tracee.pid);

    remote_dlopen(&mut wrapper, &config.library)?;
    tlog_debug!("[{}] dlopen ok", tracee.pid);

    let library = PathBuf::from(&config.library);
    let library = library.file_name().unwrap().to_str().unwrap();

    let callback_before = wrapper.find_symbol_addr(library, "ZLB_CALLBACK_PRE")?;
    let callback_before = tracee.peek(callback_before)? as usize;

    tlog_debug!("[{}] symbols ok: cb={:#x}", tracee.pid, callback_before);
    let trampoline = wrapper.find_symbol_addr(library, "ZLB_TRAMPOLINE")?;
    let trampoline = tracee.peek(trampoline)? as usize;

    // v0.2.0：boot 配置（返回地址/句柄/want/模块清单/companion fd）一次写入
    let target_uid = args.get(1).copied().unwrap_or(0) as u32;
    let target_gid = args.get(2).copied().unwrap_or(0) as u32;
    let boot_pkg = boot_cfg_pkg(target_uid, is_server);
    write_boot_cfg(&wrapper, library, false, is_server, target_uid, target_gid, &boot_pkg, config.return_addr)?;

    // call pre specialize hook
    // 用 call_ex 拿到参数副本在目标进程里的远程地址：模块在 pre{App,Server}Specialize
    // 里对参数的赋值（Zygisk 语义：结构体成员是引用，赋值即改真实参数）全部落在
    // 那份副本上，回调返回后必须把它读回真实槽位，否则改动被下面的 "update args" 覆盖。
    let (_, args_remote) = wrapper.call_ex(callback_before, args!(args_data, args.len()), None)?;
    tlog_debug!("[{}] pre-specialize callback done", tracee.pid);

    // ---- 参数写回（Zygisk 语义）----
    // 实机事故：Vector 的寄生管理器（uid=2000 + 进程名=管理器包名）在 preAppSpecialize
    // 里把 nice_name 改回 com.android.shell、并换成带 INET 组的新 gids 数组
    // （Vector zygisk/src/main/cpp/module.cpp:277-278）。改动落进副本后被丢弃，
    // SpecializeCommon 仍拿管理器包名去 selinux_android_setcontext → JNI FatalError → 黑屏。
    // 这里只回写 Zygisk 结构体里暴露过的槽位，且仅当副本确实变了；普通进程副本不变，零影响。
    let mut merged = args.clone();
    if let Some(remote) = args_remote {
        let mut changed: Vec<String> = Vec::new();
        for &i in &exposed_arg_indices(args.len()) {
            let now = tracee.peek(remote + 8 * i)?;
            if now != args[i] {
                changed.push(format!("[{i}] {:#x} -> {:#x}", args[i], now));
                merged[i] = now;
            }
        }
        if !changed.is_empty() {
            tlog(format!(
                "[{}] args write-back: module modified {} slot(s): {}",
                tracee.pid, changed.len(), changed.join(", ")
            ));
        }
    }

    // 关键验证：bridge 的 on_dlopen 会去 dlopen Vector 的 liblsposed.so。
    // 如果目标进程的 maps 里有它，说明 on_dlopen 成功；没有就是那一步失败了。
    // 这条是从 loader 侧（root）看的，不依赖目标进程的日志能不能写出去。
    // v0.2.2：私有装载成功后 maps 里不应出现 `/memfd: (deleted)`；
    // 任何 `/dev/zloader-lsposed/` 或 `/data/adb/zloader-vector/` 的残留都是回归信号。
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", tracee.pid))
        .unwrap_or_default();
    let leaked = maps_path_leaks(&maps);
    // v0.2.2：不再用 memfd maps 计数判断装载结果，改看私有模块表状态与回调符号握手。
    let private_state = wrapper.dyn_private;
    let handshake = wrapper.private_syms.contains_key("ZLB_TRAMPOLINE")
        && wrapper.private_syms.contains_key("ZLB_CALLBACK_PRE");
    tlog_debug!(
        "[{}] maps: private_loader={private_state} handshake={handshake} leaked={leaked:?}",
        tracee.pid
    );

    // 读 bridge 的 trace 缓冲区（bridge 自己写不出去，由 root 侧读出来落盘）
    dump_bridge_trace(&wrapper, tracee, library, None, None, Some(target_uid));

    // skip return address (*)
    if cfg!(target_arch = "x86_64") {
        regs.set_sp(regs.sp() + 0x8);
    }

    // update args（用 merged：原始参数 + 模块在 pre 阶段改过的槽位）
    for (i, arg) in merged.iter().enumerate() {
        tracee.set_arg(config.entry_sp, &mut regs, i, *arg)?;
    }

    // (*) restore sp
    if cfg!(target_arch = "x86_64") {
        regs.set_sp(regs.sp() - 0x8);
    }

    // call SpecializeCommon
    debug!("[{}] resuming to SpecializeCommon...", tracee.pid);
    // 双保险：寄存器 x30 + 栈上那个已被 prologue 存进去的槽
    let original_lr = regs.lr();

    // v1.0.5：PAC 模式下必须写**在目标进程内签名过**的 trampoline。
    // APIA/APIB 是 per-process 密钥，loader 自己算不出来，只能远程调用
    // ZLB_SIGN_LR_A/B 让目标进程用它的密钥签。
    match sign_lr(&wrapper, library, trampoline, config.pac, config.entry_sp) {
        Some(target_lr) => {
            patch_stack_lr(tracee, config.entry_sp, regs.sp(), original_lr, target_lr, config.pac);
            tracee.set_return_addr(&mut regs, target_lr, false)?;
        }
        None => {
            // 签名不可用 → 一个字节都不写。SpecializeCommon 会正常返回原调用者，
            // 进程安全；代价只是这一次不触发 after_specialize。
            // 绝不退化成"写裸地址"：那在 autiasp 处必崩。
            tlog(format!(
                "[{}] PAC {} 签名不可用：放弃返回地址劫持（不写裸地址，进程安全）",
                tracee.pid, config.pac.label()
            ));
        }
    }

    tracee.set_regs(&regs)?;

    // v0.3.8：普通 App 的 trace 已在 pre 回调后同步读回；3 秒延时 attach
    // 只留给 system_server，避免与 App 线程的 ptrace 竞争。
    if should_schedule_late_trace(is_server) {
        let pid = tracee.pid.as_raw();
        let lib_name = PathBuf::from(&config.library)
            .file_name().unwrap().to_str().unwrap().to_string();
        let trace_buf_addr = wrapper.find_symbol_addr(&lib_name, "ZLB_TRACE_BUF").ok();
        let trace_len_addr = wrapper.find_symbol_addr(&lib_name, "ZLB_TRACE_LEN").ok();
        schedule_late_trace_once(pid, lib_name, trace_buf_addr, trace_len_addr);
    }

    Ok(())
}


/// 32 位 specialise 参数里的 `is_system_server` 槽号。
///
/// AAPCS32 下 jlong 占两个 4 字节槽，所以槽号与 64 位完全不同：
///   SDK 35：env0 uid1 gid2 gids3 flags4 rlimits5 cap6-7 eff8-9 bound10-11
///           mount12 se13 nice14 **server15** child16 iset17 datadir18 top19 ...
///   SDK 31：... mount10 se11 nice12 **server13** child14 iset15 datadir16 top17 ...
fn is_system_server_32(args: &[u32]) -> bool {
    let sdk: i32 = common::properties::getprop("ro.build.version.sdk")
        .trim().parse().unwrap_or(0);
    let idx = if sdk >= 35 { 15 } else { 13 };
    args.get(idx).copied().unwrap_or(0) != 0
}

/// 32 位 specialise 参数里的 `is_child_zygote` 槽号。
/// SDK 35：child16；SDK 31–34：child14。缺参数一律 false。
fn is_child_zygote_32(args: &[u32]) -> bool {
    let sdk: i32 = common::properties::getprop("ro.build.version.sdk")
        .trim().parse().unwrap_or(0);
    let idx = if sdk >= 35 { 16 } else { 14 };
    args.get(idx).copied().unwrap_or(0) != 0
}

/// 32 位注入主流程（与 64 位完全隔离，互不影响）。
///
/// 差异点：
///   1. 参数按 AAPCS32 从 4 字节槽读（`Tracee::arg` 已按 arch 分派）；
///   2. 载荷走 `liblsposed_loader32.so`，模块目录 `modules32`；
///   3. 返回地址写 r14(lr)，栈上那份 LR 也要补（`patch_stack_lr_32`）；
///   4. 不做包名过滤 —— eBPF 侧已按 uid 白名单筛过，32 位读 jstring 的收益
///      远小于风险（JNIEnv 布局在 compat 下不同）。
fn load_bridge_32(tracee: &Tracee, config: &BridgeConfig) -> Result<()> {
    if config.library32.is_empty() {
        tlog(format!("[{}] 32-bit: 未配置 32 位载荷，跳过", tracee.pid));
        return Ok(())
    }

    let backup = tracee.regs()?;
    let mut regs = backup.clone();
    let mut wrapper = TraceeWrapper::new(tracee)?;

    unmap_uprobes(&wrapper)?;

    let argc = config.args_count_32.max(1);
    let mut args32: Vec<u32> = Vec::with_capacity(argc);
    for i in 0..argc {
        args32.push(tracee.arg(config.entry_sp, &regs, i)? as u32);
    }

    let uid = args32.get(1).copied().unwrap_or(0);
    let is_server = is_system_server_32(&args32);
    tlog(format!(
        "[{}] 32-bit inject: uid={uid} argc={argc} server={is_server} entry_pc={:#x}",
        tracee.pid, config.entry_pc
    ));
    if is_child_zygote_32(&args32) {
        crate::monitor::note_nested_zygote_skip();
        tlog(format!(
            "[{}] skip child_zygote (uprobe32): pid={} uid={uid}",
            tracee.pid,
            tracee.pid.as_raw()
        ));
        return Ok(());
    }

    remote_dlopen(&mut wrapper, &config.library32)?;
    tlog_debug!("[{}] 32-bit dlopen ok: {}", tracee.pid, config.library32);

    let lib = PathBuf::from(&config.library32);
    let lib = lib.file_name().unwrap().to_str().unwrap();

    let callback = wrapper.find_symbol_addr(lib, "ZLB_CALLBACK_PRE")?;
    let callback = tracee.peek32(callback)? as usize;
    let trampoline = wrapper.find_symbol_addr(lib, "ZLB_TRAMPOLINE")?;
    let trampoline = tracee.peek32(trampoline)? as usize;
    // v0.2.0：32 位同样走单批写入（结构字段定长，ABI 差异不影响布局）
    let gid32 = args32.get(2).copied().unwrap_or(0);
    let boot_pkg = boot_cfg_pkg(uid as u32, is_server);
    write_boot_cfg(&wrapper, lib, true, is_server, uid as u32, gid32, &boot_pkg, config.return_addr)?;

    tlog(format!(
        "[{}] 32-bit symbols: cb={callback:#x} tramp={trampoline:#x} ret={:#x}",
        tracee.pid, config.return_addr
    ));

    // 参数副本：按 4 字节槽打包，放在目标栈上（alloc 只降 sp，不会覆盖原栈帧）
    let mut data = Vec::with_capacity(argc * 4);
    for a in &args32 {
        data.extend_from_slice(&a.to_le_bytes());
    }
    let remote = tracee.alloc(&mut regs, &data)?;

    let return_addr = wrapper.find_module("libc.so")?.1;
    tracee.call(&regs, callback, &[remote as u64, argc as u64], return_addr)?;
    tracee.set_regs(&backup)?;
    tlog_debug!("[{}] 32-bit pre-specialize callback done", tracee.pid);

    // 参数写回（Zygisk 语义：模块改的是引用指向的真实参数）
    let mut changed = 0usize;
    for i in 1..argc {
        let now = tracee.peek32(remote + 4 * i).unwrap_or(args32[i]);
        if now != args32[i] {
            tlog(format!("[{i}] {:#x} -> {:#x}", args32[i], now));
            args32[i] = now;
            changed += 1;
        }
    }
    if changed > 0 {
        tlog(format!("[{}] 32-bit args write-back: {changed} slot(s)", tracee.pid));
    }

    // 恢复现场 + 补 LR（寄存器与栈上两份）
    let live = tracee.regs()?;
    let original_lr = live.lr();
    patch_stack_lr_32(tracee, config.entry_sp, live.sp(), original_lr, trampoline);

    let mut out = live;
    for (i, a) in args32.iter().enumerate() {
        tracee.set_arg(config.entry_sp, &mut out, i, *a as u64)?;
    }
    out.set_lr(trampoline);
    tracee.set_regs(&out)?;

    let maps = std::fs::read_to_string(format!("/proc/{}/maps", tracee.pid)).unwrap_or_default();
    let leaked = maps_path_leaks(&maps);
    let private_state = wrapper.dyn_private;
    let handshake = wrapper.private_syms.contains_key("ZLB_TRAMPOLINE");
    tlog_debug!(
        "[{}] 32-bit maps: private_loader={private_state} handshake={handshake} leaked={leaked:?}",
        tracee.pid
    );

    Ok(())
}

/// Zygisk 语义里模块**可以改写**的 SpecializeCommon 参数槽位，即
/// `zygisk::AppSpecializeArgs` / `ServerSpecializeArgs` 结构体里暴露过的字段。
/// 不在此列的槽位即使副本里变了也不回写（没有任何结构体能碰到它们）：
///   * 22 参（SDK 35）：env(0)、bounding_capabilities(8)、is_system_server(12)、
///     mount_sysprop_overrides(21)；
///   * 20 参（SDK 31~34）：env(0)、is_system_server(11)。
fn exposed_arg_indices(argc: usize) -> Vec<usize> {
    match argc {
        22 => vec![1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 13, 14, 15, 16, 17, 18, 19, 20],
        20 => vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14, 15, 16, 17, 18, 19],
        _ => vec![],
    }
}

/// 32 位进程判断：看 /proc/<pid>/exe 指向 app_process32 还是 app_process64。
///
/// 为什么必须挡：eBPF 侧只有两个 syscall tracepoint 里做了 is_32_bit() 检查，
/// uprobe 那条路径(handle_specialize_common)没有。32 位进程进来后
/// PTRACE_GETREGSET 拿到的是 arm32 的寄存器布局，x0/x1 全是垃圾。
/// 32 位支持是工单阶段 3 的事。
fn is_32bit(pid: i32) -> bool {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().contains("app_process32"))
        .unwrap_or(false)
}

/// 保证"被 eBPF 停住的进程一定会被放行"。
///
/// eBPF 在 sys_enter 里对每个 zygote 子进程先发 SIGSTOP，把决定权交给用户态。
/// 但用户态有若干条**提前返回**的路径（32 位跳过、attach 失败、注入异常、任务 panic），
/// 这些路径上没有 ptrace detach，也就没人发 SIGCONT —— 进程就永久停在 SIGSTOP。
///
/// 后果是灾难性的：2026-11-09 实测，32 位 App 一多，开机直接卡在开机动画
/// （sys.boot_completed 一直为空，system_server 还活着）。
///
/// 用 Drop 兜底：无论 handle_proc 从哪条路退出，都会补一次 SIGCONT。
/// 对已经在跑的进程多发一次 SIGCONT 是无害的空操作。
///
/// # 安全约束（v0.5.4 R1）
///
/// 严禁在本 guard 的兜底链路上调用 `PTRACE_DETACH(..., Some(Signal::SIGSTOP))`。
/// 内核会把 `SIGSTOP` 暂存在 ptrace `exit_code` 中并唤醒目标；若目标尚未排上
/// CPU 执行 `do_signal_stop()`，紧随其后的 `SIGCONT` 会打空，随后目标永久停在
/// `TASK_STOPPED`，直到 AMS 启动超时被杀。需要卸载时应在 `TASK_TRACED` 暂停态
/// 直接完成，最后由 `Tracee::drop()` 的 `detach(None)` 统一放行。
struct ResumeGuard {
    pid: i32
}

impl ResumeGuard {
    fn new(pid: i32) -> Self {
        Self { pid }
    }
}

impl Drop for ResumeGuard {
    fn drop(&mut self) {
        let _ = kill(Pid::from_raw(self.pid), Signal::SIGCONT);
    }
}

/// v0.4.8：注入成功或空派发放行前的统一 umount 收口。
/// 失败只记日志，绝不影响已经完成的注入 / 放行。
fn maybe_umount_for_uid(pid: i32, uid: u32, is_server: bool, tag: &str) {
    if is_server || !crate::monitor::should_umount_uid(uid as i32) {
        return;
    }
    match crate::umount::umount_process_mounts(pid, uid) {
        Ok(report) => {
            let outcome = report.outcome;
            let checked = matches!(
                outcome,
                crate::umount::UmountOutcome::NothingToUmount
                    | crate::umount::UmountOutcome::Done { .. }
            );
            let ok = outcome.succeeded();
            if checked {
                crate::monitor::note_umount_checked(report.elapsed_us);
            }
            if ok > 0 {
                crate::monitor::note_umount_success(ok);
            }
            if checked || ok > 0 {
                crate::monitor::publish_runtime_state_for_umount();
            }
            tlog(format!("[{pid}] umount ({tag}): uid={uid} outcome={outcome:?} worker={} elapsed_us={}", report.worker.label(), report.elapsed_us));
        }
        Err(err) => {
            tlog(format!("[{pid}] umount ({tag}) failed: uid={uid} {err:#}"));
        }
    }
}

pub fn handle_proc(pid: i32, config: &BridgeConfig, stop_ms: u32) -> Result<()> {
    // 先挂兜底，再干任何事
    let _guard = ResumeGuard::new(pid);

    if is_32bit(pid) {
        // v1.0.3：32 位独立链路。与 64 位共用 attach / 白名单 / 兜底 SIGCONT，
        // 但寄存器、参数布局、载荷全部走 32 位那一套，互不干扰。
        if config.library32.is_empty() {
            debug!("[{pid}] 32 位进程，但未配置 32 位载荷，跳过");
            return Ok(());
        }
    } else if !config.library.is_empty() && use_elf_loader_enabled() {
        // v0.5.4：把私有载荷的读盘 + ELF 解析预热到 attach 之前；命中缓存后
        // 注入窗口只做远程寄存器/内存操作。失败保持静默，后面的正式路径仍可回退。
        let _ = cached_bridge(&config.library);
    }

    let tracee = Tracee::new_at(pid, stop_ms);
    tracee.attach()?;

    let backup = tracee.regs()?;

    // v0.3.8 P0：empty_dispatch 绝不能在 attach 前用 /proc/<pid>/status 的
    // real uid 判断。uprobe 命中 SpecializeCommon 入口时 setresuid 还没执行，
    // 那里永远是 0；真实 uid 在第一个参数槽（AArch64 x1 / ARM32 r1）。
    // 现在统一 attach 后读参：命中空派发就恢复寄存器、干净 detach，零 dlopen。
    let real_uid = tracee.arg(config.entry_sp, &backup, 1)? as u32;
    let is_server = real_uid == 1000;
    let pkg = boot_cfg_pkg(real_uid, is_server);
    if uprobe_should_skip_empty_dispatch(real_uid, is_server, &pkg) {
        let _ = tracee.set_regs(&backup);
        maybe_umount_for_uid(pid, real_uid, is_server, "uprobe_empty_dispatch");
        tlog(format!(
            "[{pid}] skip empty_dispatch: uid={real_uid} pkg={pkg} path=uprobe (post-attach x1/r1)"
        ));
        return Ok(());
    }

    let filtered_mods = filter_modules_for_process_cached(&pkg, real_uid, is_server);
    let mod_ids = module_ids_from_text(&filtered_mods);
    if is_server && real_uid == 1000 {
        crate::quarantine::record_system_server_modules(&mod_ids);
    } else {
        crate::quarantine::note_process_start(real_uid, &mod_ids);
    }

    if is_32bit(pid) {
        if let Err(err) = load_bridge_32(&tracee, config) {
            let _ = tracee.set_regs(&backup);
            error!("error occurred while tracing 32-bit process {}: {}", pid, err);
        }
        return Ok(());
    }

    // restore context if anything error
    if let Err(err) = load_bridge(&tracee, config) {
        tracee.set_regs(&backup)?;
        error!("error occurred while tracing process {}: {}", pid, err);
    }

    Ok(())
}

/// uprobe 档的真实 uid 空派发判定。`uid` 必须来自 SpecializeCommon 的第 2 个
/// 参数（x1 / r1），绝不是 attach 前 `/proc/<pid>/status` 的 real uid。
fn uprobe_should_skip_empty_dispatch(uid: u32, is_server: bool, pkg: &str) -> bool {
    let want_lsposed = crate::monitor::is_lsposed_uid(uid as i32);
    let filtered = filter_modules_for_process_cached(pkg, uid, is_server);
    uprobe_empty_dispatch_from(uid, is_server, want_lsposed, &filtered)
}

/// 纯判定：只要不是 system_server、不在 LSPosed uid，且按作用域过滤后没有
/// 任何非注释模块行，才是空派发。单独抽出来给宿主单测钉死 uid 来源。
fn uprobe_empty_dispatch_from(
    _uid: u32,
    is_server: bool,
    want_lsposed: bool,
    filtered: &str,
) -> bool {
    !(is_server || want_lsposed) && non_comment_lines(filtered) == 0
}

/// 读取 `/proc/<pid>/comm`，保留原始字节，避免 `app_zygote\0` 之类被 trim 误判。
fn proc_comm(pid: i32) -> Vec<u8> {
    std::fs::read(format!("/proc/{pid}/comm")).unwrap_or_default()
}

/// v0.4.9：从一次 `/proc/<pid>/status` 读取中同时取出 `Name:` 与 `PPid:`。
///
/// 旧 tracepoint 路径连续读 comm、stat、status 三次；`status` 本身已经包含
/// 这两个字段，合并后省掉两次 `/proc` open/read/close。`Name` 按原始字节保留，
/// 支持空格与特殊字符；任何字段缺失都返回空/None，不 panic。
pub(crate) fn parse_proc_status_meta(status: &str) -> (Vec<u8>, Option<i32>) {
    let mut comm = Vec::new();
    let mut ppid = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Name:") {
            comm = rest.trim_start_matches([' ', '\t']).as_bytes().to_vec();
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            ppid = rest.trim().parse::<i32>().ok();
        }
    }
    (comm, ppid)
}

/// 从 `/proc/<pid>/status` 识别 child zygote（app_zygote / webview_zygote）。
///
/// AOSP `SpecializeCommon` 在 `setresgid()` 之前调用 `SetGids()`：
/// child zygote 的 `managed_gids == nullptr`，会显式 `setgroups(0, NULL)`，
/// 因此停点处 `Groups:` 为空；普通 App 此时已写入 shared/cache/everybody
/// 等附加组。只对普通 App UID 生效，system_server（1000）、shell（2000）
/// 与 isolated_app（90000..98999）一律不判，避免误杀。
pub(crate) fn is_child_zygote_status(status: &str, uid: u32) -> bool {
    let app_id = uid % 100_000;
    if app_id < 10_000 || common::zygote::is_isolated_app(uid) {
        return false;
    }
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Groups:") {
            // `/proc/<pid>/status` 里空附加组写作 `Groups:\t`，trim 后为空。
            return rest.trim().is_empty();
        }
    }
    false
}

// 禁止在注入窗口读取目标进程 /proc/<pid>/ns/*：首次 lookup 会触发
// proc_ns_instantiate()/proc_pid_make_inode() 提前实例化并写入 i_ctime。

/// v0.2.0 tracepoint 档注入入口。
///
/// 与 uprobe 档的区别：
///   * 不读 SpecializeCommon 的参数表（tracepoint 停在 libc wrapper 返回点，
///     寄存器已被覆盖、栈上也定位不到真实参数）；
///   * 用 uid 反查包名，构造 pkg / datadir 字符串，交给载荷的 `zlb_tp_specialize`
///     合成 SpecializeArgs 并执行 pre；
///   * pre 返回后立即调 `zlb_tp_after` 执行 post（不再等 SpecializeCommon 返回），
///     且不 dlclose（tracepoint 档常驻，避免普通栈帧里自卸载崩溃）。
#[cfg(target_arch = "aarch64")]
pub fn handle_proc_tp(pid: i32, uid: u32, config: &BridgeConfig, stop_ms: u32) -> Result<()> {
    // v0.2.8：在 resolve_tp_target / attach 之前安全放行嵌套 Zygote 与隔离 App。
    // tracepoint 路径 eBPF 已经 SIGSTOP 目标，任何提前 return 都必须 SIGCONT，
    // 否则目标会永久停在 T 状态（ANR / 僵尸）。
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    // v0.4.9：Name/PPid 都从这一份 status 里取，不再额外读 comm 与 stat。
    let (comm, parent) = parse_proc_status_meta(&status);
    let parent_comm = parent.map(proc_comm).unwrap_or_default();
    let nested = common::zygote::is_nested_zygote_comm(&comm)
        || common::zygote::is_nested_zygote_comm(&parent_comm);
    // app_zygote 运行在宿主 App 的普通 UID 下（如 10335 / 10400），
    // 不能靠 is_isolated_app 识别；停点处 Groups 为空是 child zygote 的
    // SpecializeCommon 指纹。webview_zygote 的 AID 1053 直接兜底。
    let child_zygote = is_child_zygote_status(&status, uid) || (uid % 100_000 == 1053);
    if nested || child_zygote || common::zygote::is_isolated_app(uid) {
        if nested || child_zygote {
            crate::monitor::note_nested_zygote_skip();
        }
        if let Err(err) = kill(Pid::from_raw(pid), Signal::SIGCONT) {
            tlog(format!("[{pid}] skip nested/child_zygote/isolated: SIGCONT failed: {err}"));
        }
        if child_zygote {
            tlog(format!(
                "[{pid}] skip child_zygote: empty Groups comm={:?} parent={parent:?} parent_comm={:?} uid={uid}",
                String::from_utf8_lossy(&comm), String::from_utf8_lossy(&parent_comm)
            ));
        } else {
            tlog(format!(
                "[{pid}] skip nested/isolated: comm={:?} parent={parent:?} parent_comm={:?} uid={uid}",
                String::from_utf8_lossy(&comm), String::from_utf8_lossy(&parent_comm)
            ));
        }
        return Ok(());
    }

    let (pkg, datadir, seinfo, is_server) = resolve_tp_target(pid, uid);

    // v0.3.0：attach 之前先算清楚本进程值不值得注入。
    // want=0 表示不是 system_server / LSPosed uid；再把模块清单按本进程作用域过滤，
    // 若两边都为空，这单派发就是纯空转：立刻 SIGCONT 放行，不 ptrace、不 attach、
    // 不 dlopen，避免再给 libandroid_runtime.so 添匿名可执行页。
    let want = is_server || crate::monitor::is_lsposed_uid(uid as i32);
    let filtered_mods = filter_modules_for_process_cached(&pkg, uid, is_server);
    if !want && non_comment_lines(&filtered_mods) == 0 {
        maybe_umount_for_uid(pid, uid, is_server, "empty_dispatch");
        if let Err(err) = kill(Pid::from_raw(pid), Signal::SIGCONT) {
            tlog(format!("[{pid}] skip empty_dispatch: SIGCONT failed: {err}"));
        }
        tlog(format!("[{pid}] skip empty_dispatch: uid={uid} pkg={pkg}"));
        return Ok(());
    }

    let mod_ids = module_ids_from_text(&filtered_mods);
    if is_server && uid == 1000 {
        crate::quarantine::record_system_server_modules(&mod_ids);
    } else {
        crate::quarantine::note_process_start(uid, &mod_ids);
    }

    let pkg_c = CString::new(pkg.as_str()).map_err(|_| anyhow!("包名含 NUL"))?;
    let data_c = CString::new(datadir.as_str()).map_err(|_| anyhow!("数据目录含 NUL"))?;
    let seinfo_c = CString::new(seinfo.as_str()).map_err(|_| anyhow!("seinfo 含 NUL"))?;

    let tracee = Tracee::new_at(pid, stop_ms);
    tracee.attach()?;
    let backup = tracee.regs()?;

    let res = (|| -> Result<()> {
        // Build7：只读定位 SpecializeCommon 的运行区间，再沿 x29 链找它保存 LR 的栈槽。
        // 不挂 uprobe、不写 libandroid_runtime.so，进程里不会多出可执行页。
        let spec = spec_range(pid);
        let mut decided: Option<(usize, usize)> = None; // (lr_slot, orig_lr)
        if let Some((lo, hi)) = spec {
            let fp0 = backup.regs.regs[29] as usize;
            let sp = backup.sp();
            match rw_stack_range(pid, sp) {
                Some((stack_lo, stack_hi)) => {
                    match walk_spec_lr_bounded(
                        |a| tracee.peek(a).ok(),
                        sp,
                        fp0,
                        backup.lr(),
                        lo,
                        hi,
                        stack_lo,
                        stack_hi,
                    ) {
                        Some((slot, orig)) if is_exec_addr(pid, orig) => {
                            tlog(format!(
                                "[{pid}] tp: spec frame fp={:#x} lr_slot={:#x} orig_lr={:#x} range=[{lo:#x},{hi:#x}) stack=[{stack_lo:#x},{stack_hi:#x})",
                                slot.wrapping_sub(8),
                                slot,
                                orig
                            ));
                            decided = Some((slot, orig));
                        }
                        Some((_, orig)) => tlog(format!(
                            "[{pid}] tp: orig_lr={orig:#x} 不在可执行映射，退回同步 post"
                        )),
                        None => tlog(format!(
                            "[{pid}] tp: x29 链未命中 SpecializeCommon（区间 [{lo:#x},{hi:#x}) stack=[{stack_lo:#x},{stack_hi:#x})），退回同步 post"
                        )),
                    }
                }
                None => tlog(format!(
                    "[{pid}] tp: /proc/{pid}/maps 找不到包含 sp={sp:#x} 的可读写栈区间，跳过 x29 链，退回同步 post"
                )),
            }
        } else {
            tlog(format!("[{pid}] tp: 读不到 SpecializeCommon 符号/基址，退回同步 post"));
        }

        let mut wrapper = TraceeWrapper::new(&tracee)?;
        remote_dlopen(&mut wrapper, &config.library)?;
        let library = PathBuf::from(&config.library);
        let library = library.file_name().unwrap().to_str().unwrap().to_string();

        // v0.3.8 P0：普通 App 不再安排 3 秒后的二次 attach。首次注入窗口内
        // （pre 返回后、tracee 还 attach 着）同步读一次 ZLB_TRACE_BUF 就够了；
        // 读到的 module_status.state 与延时路径完全同源。
        let trace_buf_addr = wrapper.find_symbol_addr(&library, "ZLB_TRACE_BUF").ok();
        let trace_len_addr = wrapper.find_symbol_addr(&library, "ZLB_TRACE_LEN").ok();

        // 真实返回地址一次写进 ZLB_BOOT_CFG.return_addr：trampoline 执行完 after 后跳回它。
        write_boot_cfg(
            &wrapper,
            &library,
            false,
            is_server,
            uid,
            uid,
            &pkg,
            decided.map(|(_, o)| o).unwrap_or(0),
        )?;
        tlog(format!(
            "[{pid}] tp: boot cfg done (uid={uid} pkg={pkg} server={is_server} ret={:#x})",
            decided.map(|(_, o)| o).unwrap_or(0)
        ));

        let mut regs = tracee.regs()?;
        let pkg_addr = tracee.alloc(&mut regs, pkg_c.as_bytes_with_nul())?;
        let data_addr = tracee.alloc(&mut regs, data_c.as_bytes_with_nul())?;
        let seinfo_addr = tracee.alloc(&mut regs, seinfo_c.as_bytes_with_nul())?;
        tracee.set_regs(&regs)?;
        tlog(format!(
            "[{pid}] tp: identity pkg={pkg} seinfo={:?} server={is_server}",
            seinfo
        ));

        let spec_fn = wrapper.find_symbol_addr(&library, "zlb_tp_specialize")?;
        let rc = wrapper.call(
            spec_fn,
            args!(
                uid as u64,
                uid as u64,
                pkg_addr as u64,
                data_addr as u64,
                is_server as u64,
                seinfo_addr as u64
            ),
            None,
        )?;
        if rc as i32 != 0 {
            bail!("zlb_tp_specialize 返回 {rc:#x}（JNIEnv 不可用），放弃本次注入");
        }
        tlog_debug!("[{pid}] tp: pre done");

        // v0.3.8：首次同步读。必须在 detach 之前、pre 已写完状态之后。
        dump_bridge_trace(&wrapper, &tracee, &library, trace_buf_addr, trace_len_addr, Some(uid));
        tlog_debug!("[{pid}] tp: trace read once in first injection window");

        let pac = if config.pac != PacMode::None {
            config.pac
        } else {
            spec.map(|(lo, _)| detect_pac_at(&tracee, lo)).unwrap_or(PacMode::None)
        };

        let mut armed = false;
        if let Some((slot, _)) = decided {
            armed = arm_trampoline(&wrapper, &tracee, &library, slot, pac)?;
        }

        if !armed {
            // 兜底：FP 链没找到 LR 槽时退回同步 post（不再有"无回退"）。
            let after = wrapper.find_symbol_addr(&library, "zlb_tp_after")?;
            let unload = wrapper.call(after, args!(), None)?;
            if unload as i32 == 1
                && !is_server
                && !std::path::Path::new("/dev/zloader-lsposed/no_self_unload.flag").exists()
            {
                let handle = wrapper.dyn_handle as u64;
                if handle != 0 {
                    if let Ok(dlclose) = wrapper.find_symbol_addr("libdl.so", "dlclose") {
                        wrapper.call(dlclose, args!(handle), None)?;
                        tlog(format!("[{pid}] tp: self-unload done (fallback)"));
                    }
                } else if wrapper.dyn_private
                    && wrapper.dyn_private_base != 0
                    && wrapper.dyn_private_len != 0
                {
                    if let Ok(munmap) = wrapper.find_symbol_addr("libc.so", "munmap") {
                        let rc = wrapper.call(
                            munmap,
                            args!(wrapper.dyn_private_base, wrapper.dyn_private_len),
                            None,
                        )?;
                        tlog(format!(
                            "[{pid}] tp: self-unload done (private munmap fallback) rc={rc}"
                        ));
                    } else {
                        tlog(format!(
                            "[{pid}] tp: private munmap unavailable, resident (fallback)"
                        ));
                    }
                } else {
                    tlog(format!("[{pid}] tp: no self-unload target, resident (fallback)"));
                }
            } else {
                tlog(format!("[{pid}] tp: resident (after={unload}, fallback)"));
            }
        }

        // v0.3.8：只有 system_server 允许 3 秒后的 poss 窗口二次 attach。
        // 普通 App 的状态已在上面的首次同步读里落盘，绝不再 attach。
        if should_schedule_late_trace(is_server) {
            schedule_late_trace_once(pid, library.clone(), trace_buf_addr, trace_len_addr);
        }
        Ok(())
    })();

    let injected_ok = res.is_ok();
    let _ = tracee.set_regs(&backup);

    // v0.5.4 R1：严禁在这里先 detach(SIGSTOP) 再卸载。目标此时仍处于
    // TASK_TRACED 暂停态，直接完成 mount namespace 卸载，随后由 Tracee::drop()
    // 的 detach(None) 统一解除 ptrace 并放行；ResumeGuard 只在异常退出时兜底
    // SIGCONT，绝不与 PTRACE_DETACH(SIGSTOP) 形成信号竞态。
    if injected_ok {
        maybe_umount_for_uid(pid, uid, is_server, "post_inject");
    }
    res
}

// ---------------------------------------------------------------------------
// Build 7：只读定位 SpecializeCommon，post 交给栈上 LR → ZLB_TRAMPOLINE
// ---------------------------------------------------------------------------

/// `/proc/<pid>/maps` 里模块首段（offset=0）的起始地址 == 该 ELF 的加载基址。
#[cfg(not(target_arch = "aarch64"))]
pub fn handle_proc_tp(_pid: i32, _uid: u32, _config: &BridgeConfig, _stop_ms: u32) -> Result<()> {
    bail!("handle_proc_tp 仅支持 aarch64")
}

/// 检查 `/proc/<pid>/maps` 文本中是否存在可读映射的动态 `libc.so` / `libc.so.6`。
/// 静态链接二进制或刚 exec 尚未映射 libc 的进程返回 false，避免无效 ptrace attach。
fn maps_has_dynamic_libc(maps: &str) -> bool {
    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let _range = match parts.next() { Some(v) => v, None => continue };
        let perms = match parts.next() { Some(v) => v, None => continue };
        if !perms.starts_with('r') {
            continue;
        }
        let path = match parts.nth(3) { Some(v) => v, None => continue };
        if path.ends_with("/libc.so") || path.ends_with("/libc.so.6") {
            return true;
        }
    }
    false
}

fn native_proc_has_dynamic_libc(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .map(|txt| maps_has_dynamic_libc(&txt))
        .unwrap_or(false)
}

/// v0.3.2 原生进程注入：eBPF `sched_process_exec` 已经把目标 SIGSTOP，
/// 这里只做 attach + remote_dlopen 主 bridge。ZN 模块加载由 bridge 的
/// `on_dlopen` 自己读 `/dev/zloader-lsposed/zn_modules.list` 完成。
///
/// 失败路径必须 SIGCONT；成功路径由 `Tracee::drop` detach 后自动恢复。
/// 不触碰 CRASH_COUNT / boot_guard —— 原生目标退出不是 Zygote 崩溃。
#[cfg(target_arch = "aarch64")]
pub fn handle_native_exec(pid: i32, library: &str, library32: &str) -> Result<()> {
    // 任何分支（含预检跳过、attach 失败、panic）都由 Drop 放行。
    let _guard = ResumeGuard::new(pid);

    if !native_proc_has_dynamic_libc(pid) {
        crate::monitor::note_native_skip();
        tlog_debug!("[{pid}] native exec skipped: no dynamic libc.so mapped");
        return Ok(());
    }

    let tracee = Tracee::new(pid);
    if let Err(err) = tracee.attach() {
        return Err(err).with_context(|| format!("[{pid}] native attach failed"));
    }
    let result: Result<()> = (|| {
        let mut wrapper = TraceeWrapper::new(&tracee)?;
        let lib = if tracee.arch == Arch::A32 { library32 } else { library };
        if lib.is_empty() {
            bail!("[{pid}] native {} bridge path empty", if tracee.arch == Arch::A32 { "32-bit" } else { "64-bit" });
        }
        tlog(format!(
            "[{pid}] native exec: dlopen {} ({})",
            lib,
            if tracee.arch == Arch::A32 { "A32" } else { "A64" }
        ));
        remote_dlopen(&mut wrapper, lib)?;
        tlog(format!("[{pid}] native exec: dlopen ok"));
        Ok(())
    })();
    // Drop 负责 detach；失败时也绝不留 stopped。这里不能 mem::forget。
    result
}

#[cfg(not(target_arch = "aarch64"))]
pub fn handle_native_exec(_pid: i32, _library: &str, _library32: &str) -> Result<()> {
    bail!("handle_native_exec 仅支持 aarch64")
}

fn module_base(pid: i32, needle: &str) -> Option<usize> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    for line in maps.lines() {
        if !line.contains(needle) {
            continue;
        }
        let mut it = line.split_whitespace();
        let range = it.next()?;
        let _perm = it.next()?;
        let off = it.next()?;
        if off != "00000000" {
            continue;
        }
        let start = range.split('-').next()?;
        return usize::from_str_radix(start, 16).ok();
    }
    None
}

/// SpecializeCommon 的运行时区间 `[start, end)`。符号缺失时返回 `None`（走兜底）。
///
/// 符号解析只做一次并缓存：`.gnu_debugdata` 是 XZ 压缩的迷你符号表，每次
/// App 启动都读盘解压代价太大。首个调用者失败时缓存 `None`，后续直接兜底。
/// 读取 `/proc/<pid>/maps` 中包含当前 `sp` 的可读写栈区间。
///
/// 只接受 `rw` 映射（Guard Page 是 `--`/`---`，不会命中）；返回的 `hi` 是
/// 半开区间末端，帧指针校验必须保证 `fp + 16 <= hi`。
fn rw_stack_range(pid: i32, sp: usize) -> Option<(usize, usize)> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    for line in maps.lines() {
        let mut it = line.split_whitespace();
        let (Some(range), Some(perms)) = (it.next(), it.next()) else { continue };
        if !perms.starts_with("rw") {
            continue;
        }
        let Some((start, end)) = range.split_once('-') else { continue };
        let lo = usize::from_str_radix(start, 16).ok()?;
        let hi = usize::from_str_radix(end, 16).ok()?;
        if sp >= lo && sp < hi && lo < hi {
            return Some((lo, hi));
        }
    }
    None
}

fn spec_range(pid: i32) -> Option<(usize, usize)> {
    const LIB: &str = "/system/lib64/libandroid_runtime.so";
    // Itanium C++ ABI 名字修饰：_ZN12_GLOBAL__N_116SpecializeCommonE
    const MANGLED: &str = "_ZN12_GLOBAL__N_116SpecializeCommonE";
    const PLAIN: &str = "SpecializeCommon";

    static SPEC: OnceLock<Option<(usize, usize)>> = OnceLock::new();
    let resolved = *SPEC.get_or_init(|| {
        for prefix in [MANGLED, PLAIN] {
            match symbols::resolve_vaddr_and_size(LIB, prefix) {
                Ok((addr, size)) if addr != 0 => {
                    tlog(format!(
                        "[{pid}] tp: SpecializeCommon 符号命中 `{prefix}` vaddr={addr:#x} size={size:#x}"
                    ));
                    return Some((addr, size));
                }
                Ok((addr, size)) => tlog(format!(
                    "[{pid}] tp: `{prefix}` 解析到 addr={addr:#x} size={size:#x}，地址为 0 跳过"
                )),
                Err(err) => tlog_debug!("[{pid}] tp: `{prefix}` 未命中（{err}）"),
            }
        }
        tlog(format!("[{pid}] tp: 读不到 SpecializeCommon 符号（含 .gnu_debugdata），退回同步 post"));
        None
    });

    let (val, size) = resolved?;
    let base = module_base(pid, "libandroid_runtime.so")?;
    let lo = base.wrapping_add(val);
    // st_size==0 的库按 0x2000 兜底：SpecializeCommon 函数体较大，0x800 可能截断。
    let size = if size == 0 { 0x2000 } else { size };
    Some((lo, lo.wrapping_add(size)))
}

fn is_exec_addr(pid: i32, addr: usize) -> bool {
    let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) else {
        return false;
    };
    let a = addr & LOW48;
    for line in maps.lines() {
        let mut it = line.split_whitespace();
        let (Some(range), Some(perm)) = (it.next(), it.next()) else { continue };
        if !perm.contains('x') {
            continue;
        }
        let Some((s, e)) = range.split_once('-') else { continue };
        let (Ok(s), Ok(e)) = (
            usize::from_str_radix(s, 16),
            usize::from_str_radix(e, 16),
        ) else {
            continue;
        };
        if a >= s && a < e {
            return true;
        }
    }
    false
}

/// 读 SpecializeCommon 首指令判断 PAC 形态（`paciasp` / `pacibsp`）。
fn detect_pac_at(tracee: &Tracee, start: usize) -> PacMode {
    let Some(w) = tracee.peek(start).ok() else {
        return PacMode::None;
    };
    match (w & 0xFFFF_FFFF) as u32 {
        0xD503_233F => PacMode::KeyA,
        0xD503_237F => PacMode::KeyB,
        _ => PacMode::None,
    }
}

/// 把 ZLB_TRAMPOLINE 写进 SpecializeCommon 的 LR 槽（PAC 时先在目标进程里签名）。
fn arm_trampoline(
    wrapper: &TraceeWrapper,
    tracee: &Tracee,
    library: &str,
    lr_slot: usize,
    pac: PacMode,
) -> Result<bool> {
    let sym = match wrapper.find_symbol_addr(library, "ZLB_TRAMPOLINE") {
        Ok(v) => v,
        Err(err) => {
            tlog(format!("[{}] tp: 找不到 ZLB_TRAMPOLINE（{err}）", tracee.pid));
            return Ok(false);
        }
    };
    let tramp = tracee.peek(sym)? as usize;
    if tramp == 0 {
        tlog(format!("[{}] tp: ZLB_TRAMPOLINE 未初始化", tracee.pid));
        return Ok(false);
    }
    let fp_spec = lr_slot.wrapping_sub(8);
    let target = match sign_lr(wrapper, library, tramp, pac, fp_spec) {
        Some(t) => t,
        None => return Ok(false),
    };
    tracee.poke(lr_slot, target as u64)?;
    tlog(format!(
        "[{}] tp: trampoline armed fp={fp_spec:#x} lr_slot={lr_slot:#x} -> {target:#x} (pac={})",
        tracee.pid,
        pac.label()
    ));
    Ok(true)
}

/// v0.4.9：最近一次确认存活的 system_server PID。
/// 0 表示未缓存；命中缓存时只需读 `/proc/<pid>/comm` 一次，避免全 `/proc` 扫描。
static SYSTEM_SERVER_PID: AtomicI32 = AtomicI32::new(0);

/// tracepoint 档的目标身份解析。
///
/// uid==1000 必须按进程上下文区分：system_server 由 zygote 直接 fork，
/// comm/cmdline 是 `system_server`；系统 App（如 Settings）虽然也是 uid 1000，
/// 但不能被当成 system_server 覆写 nice_name，否则模块分流会全走 server 分支。
fn resolve_tp_target(pid: i32, uid: u32) -> (String, String, String, bool) {
    if uid == 1000 {
        let comm = proc_text(&format!("/proc/{pid}/comm"));
        let cmdline = proc_text(&format!("/proc/{pid}/cmdline")).replace('\0', " ");
        // system_server 在 setresuid(1000) 之后、RuntimeInit 之前还没 prctl 改名，
        // 只看自己 comm/cmdline 会漏判（真机实测被误判成 com.oplus.healthservice）。
        // 补一条：此刻若没有任何**其他**存活 system_server，则本进程就是它。
        if comm == "system_server"
            || cmdline.contains("system_server")
            || !other_system_server_alive(pid)
        {
            // 当前进程已确认是 system_server：同步缓存，供随后频繁启动的
            // uid=1000 伴随服务快速判定，避免重复扫描 /proc。
            SYSTEM_SERVER_PID.store(pid, Ordering::Relaxed);
            return ("system_server".to_string(), String::new(), String::new(), true);
        }
    }
    match package_of_uid(uid) {
        // packages.list 给了 dataDir / seInfo 就用真实值，模块（hma/fuckgetpriority）
        // 在 tracepoint 档才能像 uprobe 档一样走到核心分支。
        Some((pkg, datadir, seinfo)) => (pkg, datadir, seinfo, false),
        // 反查不到（isolated uid / 未安装完成）：不构造假路径，datadir/seinfo 留空。
        None => (format!("uid{uid}"), String::new(), String::new(), false),
    }
}

/// /proc 里是否已有**别的**存活进程叫 system_server（已改名的那种）。
/// 注入停点在 setresuid 刚返回时，当前进程还没改名，所以要排除自己。
fn other_system_server_alive(self_pid: i32) -> bool {
    // 快速路径：ColorOS/MIUI 的 uid=1000 伴随服务会频繁进这里。缓存里的
    // system_server 仍存活时，只读一次 comm 即可确认，不再遍历 /proc。
    let cached = SYSTEM_SERVER_PID.load(Ordering::Relaxed);
    if cached > 0 && cached != self_pid && proc_text(&format!("/proc/{cached}/comm")) == "system_server" {
        return true;
    }
    if cached > 0 && cached != self_pid {
        // 缓存已失效（system_server 重启/退出），清掉后再扫描。
        SYSTEM_SERVER_PID.store(0, Ordering::Relaxed);
    }

    let Ok(entries) = std::fs::read_dir("/proc") else {
        return true; // 读不到就按"已存在"处理，宁可走 packages.list，不误判 system_server
    };
    for e in entries.flatten() {
        let Ok(p) = e.file_name().to_string_lossy().parse::<i32>() else { continue };
        if p == self_pid {
            continue;
        }
        let comm = proc_text(&format!("/proc/{p}/comm"));
        if comm == "system_server" {
            SYSTEM_SERVER_PID.store(p, Ordering::Relaxed);
            return true;
        }
        let cmd = proc_text(&format!("/proc/{p}/cmdline")).replace('\0', " ");
        if cmd.contains("system_server") {
            SYSTEM_SERVER_PID.store(p, Ordering::Relaxed);
            return true;
        }
    }
    false
}

fn proc_text(path: &str) -> String {
    std::fs::read(path)
        .map(|b| {
            let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
            String::from_utf8_lossy(&b[..end]).trim().to_string()
        })
        .unwrap_or_default()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PackageMeta {
    pub(crate) pkg: String,
    pub(crate) datadir: String,
    pub(crate) seinfo: String,
}

#[derive(Default, Debug)]
pub(crate) struct PackagesCache {
    pub(crate) stamp: Option<FileStamp>,
    pub(crate) by_uid: HashMap<u32, PackageMeta>,
    /// 按 Android app_id（uid % 100_000）索引，供多用户/分身 UID 兜底。
    pub(crate) by_app: HashMap<u32, PackageMeta>,
}

/// v0.4.9：packages.list 的 `(mtime_ns, len)` 指纹 + 内存索引。
/// 每次 App 启动先 stat；不变时 O(1) 读锁查表，不再读 200KB+ 文件和线性扫描。
static PACKAGES_CACHE: OnceLock<RwLock<PackagesCache>> = OnceLock::new();

const PACKAGES_LIST_PATH: &str = "/data/system/packages.list";

fn package_meta_from_line(line: &str) -> Option<(u32, PackageMeta)> {
    let mut it = line.split_whitespace();
    let (Some(pkg), Some(uid_text)) = (it.next(), it.next()) else { return None };
    let uid = uid_text.parse::<u32>().ok()?;
    let _debuggable = it.next();
    let data = it.next().unwrap_or("");
    let se = it.next().unwrap_or("");
    let datadir = if data.starts_with('/') {
        data.to_string()
    } else {
        format!("/data/user/0/{pkg}")
    };
    let seinfo = if se.is_empty() || se.starts_with('@') {
        String::new()
    } else {
        se.to_string()
    };
    Some((uid, PackageMeta { pkg: pkg.to_string(), datadir, seinfo }))
}

pub(crate) fn parse_packages_list(text: &str) -> PackagesCache {
    let mut cache = PackagesCache::default();
    for line in text.lines() {
        let Some((uid, meta)) = package_meta_from_line(line) else { continue };
        cache.by_app.entry(uid % 100_000).or_insert_with(|| meta.clone());
        cache.by_uid.entry(uid).or_insert(meta);
    }
    cache
}

/// 纯查表：先精确 UID；`uid >= 100_000` 未命中时按 app_id 兜底，并按
/// `user_id = uid / 100_000` 构造该用户的数据目录。
pub(crate) fn lookup_package(cache: &PackagesCache, uid: u32) -> Option<PackageMeta> {
    if let Some(meta) = cache.by_uid.get(&uid) {
        return Some(meta.clone());
    }
    if uid >= 100_000 {
        let app_id = uid % 100_000;
        if let Some(meta) = cache.by_app.get(&app_id) {
            let user_id = uid / 100_000;
            let mut out = meta.clone();
            out.datadir = format!("/data/user/{user_id}/{}", meta.pkg);
            return Some(out);
        }
    }
    None
}

/// 读 /data/system/packages.list 反查 uid：返回 `(pkg, datadir, seinfo)`。
///
/// 列序：`pkg uid debuggable dataDir seInfo`（Android 11+）。缓存失效检测只
/// stat `(mtime_ns, len)`；文件删除时清空缓存并返回 None，绝不返回陈旧包名。
fn package_of_uid(uid: u32) -> Option<(String, String, String)> {
    let cache = PACKAGES_CACHE.get_or_init(|| RwLock::new(PackagesCache::default()));
    package_lookup_cached(Path::new(PACKAGES_LIST_PATH), cache, uid)
}

/// 带显式路径/缓存的查表实现：生产走全局缓存，宿主机测试用临时文件验证
/// “命中 → 文件变更 → 自动失效重读”的完整链路。
fn package_lookup_cached(
    path: &Path,
    cache: &RwLock<PackagesCache>,
    uid: u32,
) -> Option<(String, String, String)> {
    let Some(stamp) = file_stamp(path) else {
        *cache.write().unwrap_or_else(|e| e.into_inner()) = PackagesCache::default();
        return None;
    };

    {
        let guard = cache.read().unwrap_or_else(|e| e.into_inner());
        if guard.stamp == Some(stamp) {
            return lookup_package(&guard, uid)
                .map(|meta| (meta.pkg, meta.datadir, meta.seinfo));
        }
    }

    let text = std::fs::read_to_string(path).ok()?;
    let mut fresh = parse_packages_list(&text);
    fresh.stamp = Some(stamp);
    let result = lookup_package(&fresh, uid)
        .map(|meta| (meta.pkg, meta.datadir, meta.seinfo));
    *cache.write().unwrap_or_else(|e| e.into_inner()) = fresh;
    result
}

#[cfg(test)]
mod child_zygote_status_tests {
    use super::is_child_zygote_status;

    #[test]
    fn empty_groups_marks_child_zygote_only_for_normal_app_uid() {
        assert!(is_child_zygote_status("Name:\tfoo\nGroups:\t\n", 10_335));
        assert!(is_child_zygote_status("Name:\tfoo\nGroups:\n", 10_400));
        assert!(!is_child_zygote_status(
            "Name:\tfoo\nGroups:\t3003 9997 20335 50335\n",
            10_335
        ));
        assert!(!is_child_zygote_status("Groups:\t\n", 1_000));
        assert!(!is_child_zygote_status("Groups:\t\n", 2_000));
        assert!(!is_child_zygote_status("", 10_335));
        assert!(!is_child_zygote_status("Name:\tfoo\n", 10_335));
    }
}

#[cfg(test)]
mod remote_image_tests {
    use super::*;

    fn put16(b: &mut [u8], o: usize, v: u16) { b[o..o + 2].copy_from_slice(&v.to_le_bytes()); }
    fn put32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
    fn put64(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }

    fn elf32_with_phdr_flags() -> Vec<u8> {
        let mut b = vec![0u8; 0x240];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 1; // ELF32
        b[5] = 1; // little endian
        b[6] = 1; // version
        put16(&mut b, 16, 3); // ET_DYN
        put16(&mut b, 18, 40); // EM_ARM
        put32(&mut b, 20, 1);
        put32(&mut b, 28, 52); // e_phoff
        put16(&mut b, 40, 52); // e_ehsize
        put16(&mut b, 42, 32); // e_phentsize
        put16(&mut b, 44, 2); // e_phnum

        let p0 = 52;
        put32(&mut b, p0, 1); // PT_LOAD
        put32(&mut b, p0 + 4, 0); // p_offset
        put32(&mut b, p0 + 8, 0); // p_vaddr
        put32(&mut b, p0 + 12, 0x1000); // p_paddr
        put32(&mut b, p0 + 16, 0x240); // p_filesz
        put32(&mut b, p0 + 20, 0x240); // p_memsz
        put32(&mut b, p0 + 24, 4); // p_flags（错误实现会从 +4 读到 0）
        put32(&mut b, p0 + 28, 0x1000);

        let p1 = p0 + 32;
        put32(&mut b, p1, 2); // PT_DYNAMIC
        put32(&mut b, p1 + 4, 0x100);
        put32(&mut b, p1 + 8, 0x1100);
        put32(&mut b, p1 + 12, 0x1100);
        put32(&mut b, p1 + 16, 0x20);
        put32(&mut b, p1 + 20, 0x20);
        put32(&mut b, p1 + 24, 4);
        put32(&mut b, p1 + 28, 4);

        let d = 0x100;
        put32(&mut b, d, 5); put32(&mut b, d + 4, 0x220); // DT_STRTAB
        put32(&mut b, d + 8, 6); put32(&mut b, d + 12, 0x180); // DT_SYMTAB
        put32(&mut b, d + 16, 11); put32(&mut b, d + 20, 16); // DT_SYMENT
        put32(&mut b, d + 24, 0);

        // strtab 在 0x220；symtab 在 0x180，按 10 项 16 字节估上界，仍在文件内。
        b[0x220..0x228].copy_from_slice(b"\0foo\0bar");
        b
    }

    fn elf64_reloc_fixture(relr: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELF64
        b[5] = 1;
        b[6] = 1;
        put16(&mut b, 16, 3);
        put16(&mut b, 18, 183); // EM_AARCH64
        put32(&mut b, 20, 1);
        put64(&mut b, 32, 64); // e_phoff
        put16(&mut b, 52, 64);
        put16(&mut b, 54, 56);
        put16(&mut b, 56, 2);

        let p0 = 64;
        put32(&mut b, p0, 1);
        put32(&mut b, p0 + 4, 4);
        put64(&mut b, p0 + 8, 0);
        put64(&mut b, p0 + 16, 0x1000);
        put64(&mut b, p0 + 24, 0x1000);
        put64(&mut b, p0 + 32, 0x400);
        put64(&mut b, p0 + 40, 0x400);
        put64(&mut b, p0 + 48, 0x1000);

        let p1 = p0 + 56;
        put32(&mut b, p1, 2);
        put32(&mut b, p1 + 4, 4);
        put64(&mut b, p1 + 8, 0x180);
        put64(&mut b, p1 + 16, 0x1180);
        put64(&mut b, p1 + 24, 0x1180);
        put64(&mut b, p1 + 32, 0x60);
        put64(&mut b, p1 + 40, 0x60);
        put64(&mut b, p1 + 48, 8);

        let mut d = 0x180;
        put64(&mut b, d, 5); put64(&mut b, d + 8, 0x1260); d += 16;
        put64(&mut b, d, 6); put64(&mut b, d + 8, 0x1200); d += 16;
        put64(&mut b, d, 11); put64(&mut b, d + 8, 24); d += 16;
        if relr {
            put64(&mut b, d, 36); put64(&mut b, d + 8, 0x1300); d += 16;
            put64(&mut b, d, 35); put64(&mut b, d + 8, 16); d += 16;
        } else {
            put64(&mut b, d, 7); put64(&mut b, d + 8, 0x1280); d += 16;
            put64(&mut b, d, 8); put64(&mut b, d + 8, 24); d += 16;
        }
        put64(&mut b, d, 0);

        // 符号表 3 项（第 4 项由 0x1260-0x1200 的字节差补零），strtab 紧随其后。
        let s0 = 0x200;
        put32(&mut b, s0, 0); put16(&mut b, s0 + 6, 0); put64(&mut b, s0 + 8, 0);
        let s1 = s0 + 24;
        put32(&mut b, s1, 1); b[s1 + 4] = 0x12; put16(&mut b, s1 + 6, 1); put64(&mut b, s1 + 8, 0x200);
        let s2 = s1 + 24;
        put32(&mut b, s2, 5); b[s2 + 4] = 0x11; put16(&mut b, s2 + 6, 1); put64(&mut b, s2 + 8, 0x300);
        b[0x260..0x269].copy_from_slice(b"\0foo\0bar\0");

        if relr {
            // 0x1300 是基址；0b101 位图命中 0x1308 与 0x1318。
            put64(&mut b, 0x300, 0x1300);
            put64(&mut b, 0x308, 0x0b);
        } else {
            // r_sym=99 越界；解析必须拒绝而不是在后续索引时 panic。
            put64(&mut b, 0x280, 0x1300);
            put64(&mut b, 0x288, (0x63u64 << 32) | 1026);
            put64(&mut b, 0x290, 0);
        }
        b
    }

    #[test]
    fn remote_image_reads_arm32_p_flags_at_offset_24() {
        let img = RemoteImage::parse(&elf32_with_phdr_flags()).expect("parse ELF32");
        assert_eq!(img.segments.len(), 1);
        assert_eq!(img.segments[0].flags, 4, "p_flags 必须从 ELF32 +24 读取，而不是 +4 的 p_offset");
    }

    #[test]
    fn remote_image_rejects_out_of_bounds_reloc_sym_index() {
        let err = RemoteImage::parse(&elf64_reloc_fixture(false)).expect_err("越界 r_sym 必须拒绝");
        assert!(format!("{err:#}").contains("符号索引越界"), "{err:#}");
    }

    #[test]
    fn target_sys_ret_keeps_arm32_mmap_pointer_positive() {
        assert_eq!(target_sys_ret(0xb700_0000, false), 0xb700_0000);
        assert_eq!(target_sys_ret(0xffff_fffe, false), -2);
        assert_eq!(target_sys_ret(u64::MAX, true), -1);
    }

    fn elf64_needed_fixture() -> Vec<u8> {
        let mut b = vec![0u8; 0x300];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        put16(&mut b, 16, 3);
        put16(&mut b, 18, 183);
        put32(&mut b, 20, 1);
        put64(&mut b, 32, 64); // e_phoff
        put16(&mut b, 52, 64);
        put16(&mut b, 54, 56);
        put16(&mut b, 56, 2);

        let p0 = 64;
        put32(&mut b, p0, 1);
        put32(&mut b, p0 + 4, 4);
        put64(&mut b, p0 + 8, 0);
        put64(&mut b, p0 + 16, 0x1000);
        put64(&mut b, p0 + 24, 0x1000);
        put64(&mut b, p0 + 32, 0x300);
        put64(&mut b, p0 + 40, 0x300);
        put64(&mut b, p0 + 48, 0x1000);

        let p1 = p0 + 56;
        put32(&mut b, p1, 2); // PT_DYNAMIC
        put32(&mut b, p1 + 4, 4);
        put64(&mut b, p1 + 8, 0x180);
        put64(&mut b, p1 + 16, 0x1180);
        put64(&mut b, p1 + 24, 0x80);
        put64(&mut b, p1 + 32, 0x80);
        put64(&mut b, p1 + 40, 8);

        let mut d = 0x180;
        put64(&mut b, d, 5); put64(&mut b, d + 8, 0x1260); d += 16; // DT_STRTAB
        put64(&mut b, d, 6); put64(&mut b, d + 8, 0x1200); d += 16; // DT_SYMTAB
        put64(&mut b, d, 11); put64(&mut b, d + 8, 24); d += 16; // DT_SYMENT
        put64(&mut b, d, 1); put64(&mut b, d + 8, 1); d += 16; // DT_NEEDED "libc.so"
        put64(&mut b, d, 1); put64(&mut b, d + 8, 9); d += 16; // DT_NEEDED "liblog.so"
        put64(&mut b, d, 0);

        // dynsym 4 x 24 字节到 0x260；dynstr 紧随其后。
        b[0x260..0x261].copy_from_slice(b"\0");
        b[0x261..0x269].copy_from_slice(b"libc.so\0");
        b[0x269..0x273].copy_from_slice(b"liblog.so\0");
        b
    }

    #[test]
    fn coalesce_page_prots_merges_adjacent_ranges_and_splits_gaps() {
        // 0x1000/0x2000 同权限连续 -> 合并；0x3000 权限不同 -> 分段；
        // 0x4000 被文件背书页跳过 -> 0x3000/0x4000 不能跨空洞合并。
        let pages = [(0x1000, 5), (0x2000, 5), (0x3000, 3), (0x4000, 3), (0x5000, 5)];
        assert_eq!(
            coalesce_page_prots(&pages, 0x1000),
            vec![(0x1000, 0x2000, 5), (0x3000, 0x2000, 3), (0x5000, 0x1000, 5)]
        );
        let holes = [(0x1000, 5), (0x3000, 5)];
        assert_eq!(
            coalesce_page_prots(&holes, 0x1000),
            vec![(0x1000, 0x1000, 5), (0x3000, 0x1000, 5)]
        );
    }

    #[test]
    fn remote_image_records_dt_needed_libraries() {
        let img = RemoteImage::parse(&elf64_needed_fixture()).expect("parse DT_NEEDED");
        assert_eq!(
            img.needed.iter().map(String::as_str).collect::<Vec<_>>(),
            vec!["libc.so", "liblog.so"]
        );
    }

    #[test]
    fn remote_image_decodes_relr_entries() {
        let img = RemoteImage::parse(&elf64_reloc_fixture(true)).expect("parse RELR");
        let offsets: Vec<usize> = img.relocs.iter().map(|r| r.offset).collect();
        assert_eq!(offsets, vec![0x1300, 0x1308, 0x1318]);
        assert!(img.relocs.iter().all(|r| r.typ == 1027 && r.sym == 0));
    }

    #[test]
    fn use_elf_loader_defaults_true_and_respects_system_linker_flag() {
        use std::sync::Mutex;
        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let dir = std::env::temp_dir().join(format!(
            "zl-loader-switch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp vardir");
        let old_var = std::env::var_os("ZLOADER_VARDIR");
        let old_elf = std::env::var_os("ZLOADER_USE_ELF_LOADER");
        let old_sys = std::env::var_os("ZLOADER_USE_SYSTEM_LINKER");
        std::env::set_var("ZLOADER_VARDIR", &dir);
        std::env::remove_var("ZLOADER_USE_ELF_LOADER");
        std::env::remove_var("ZLOADER_USE_SYSTEM_LINKER");

        assert!(use_elf_loader_enabled(), "默认必须是私有 ELF loader");

        std::fs::write(dir.join("use_system_linker.flag"), b"1").expect("flag");
        assert!(!use_elf_loader_enabled(), "use_system_linker.flag 必须回退");

        std::fs::remove_file(dir.join("use_system_linker.flag")).expect("rm flag");
        std::env::set_var("ZLOADER_USE_ELF_LOADER", "0");
        assert!(!use_elf_loader_enabled(), "ZLOADER_USE_ELF_LOADER=0 必须回退");

        std::env::set_var("ZLOADER_USE_ELF_LOADER", "1");
        assert!(use_elf_loader_enabled(), "显式 =1 仍应强制私有装载");

        match old_var {
            Some(v) => std::env::set_var("ZLOADER_VARDIR", v),
            None => std::env::remove_var("ZLOADER_VARDIR"),
        }
        match old_elf {
            Some(v) => std::env::set_var("ZLOADER_USE_ELF_LOADER", v),
            None => std::env::remove_var("ZLOADER_USE_ELF_LOADER"),
        }
        match old_sys {
            Some(v) => std::env::set_var("ZLOADER_USE_SYSTEM_LINKER", v),
            None => std::env::remove_var("ZLOADER_USE_SYSTEM_LINKER"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod payload_cache_tests {
    use super::*;
    use std::io::Write;

    const PAYLOAD_SIZE: usize = 1_344_952;

    fn temp_payload(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "zl_payload_{tag}_{}_{}",
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn load_payload_cache_hit_returns_same_arc() {
        let path = temp_payload("hit");
        std::fs::write(&path, vec![0x5a; PAYLOAD_SIZE]).expect("write payload");
        let first = load_payload_bytes_cached(path.to_str().unwrap()).expect("first load");
        let second = load_payload_bytes_cached(path.to_str().unwrap()).expect("second load");
        assert_eq!(first.len(), PAYLOAD_SIZE);
        assert!(Arc::ptr_eq(&first, &second), "命中必须返回同一个 Arc，零重读零拷贝");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_payload_cache_invalidates_on_length_or_mtime_change() {
        let path = temp_payload("invalidate");
        std::fs::write(&path, vec![0x11; PAYLOAD_SIZE]).expect("write payload");
        let first = load_payload_bytes_cached(path.to_str().unwrap()).expect("first load");

        std::fs::write(&path, vec![0x22; PAYLOAD_SIZE + 64]).expect("grow payload");
        let grown = load_payload_bytes_cached(path.to_str().unwrap()).expect("grown load");
        assert!(!Arc::ptr_eq(&first, &grown), "长度变化必须换新 Arc");
        assert_eq!(grown.len(), PAYLOAD_SIZE + 64);

        // 同长度重写 + 显式推后 mtime：不能因长度相同而返回旧内容。
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("open rewrite");
        file.write_all(&vec![0x33; PAYLOAD_SIZE]).expect("rewrite same length");
        let bumped = std::time::SystemTime::now() + std::time::Duration::from_secs(2);
        file.set_modified(bumped).expect("bump mtime");
        drop(file);
        let rewritten = load_payload_bytes_cached(path.to_str().unwrap()).expect("rewrite load");
        assert!(!Arc::ptr_eq(&grown, &rewritten), "mtime 变化必须换新 Arc");
        assert!(rewritten.iter().all(|b| *b == 0x33));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_payload_cache_clears_on_delete_then_recovers() {
        let path = temp_payload("delete");
        std::fs::write(&path, vec![0x44; 32]).expect("write payload");
        let first = load_payload_bytes_cached(path.to_str().unwrap()).expect("first load");
        std::fs::remove_file(&path).expect("remove payload");
        assert!(
            load_payload_bytes_cached(path.to_str().unwrap()).is_err(),
            "文件删除后必须返回 Err，不能命中旧缓存"
        );
        std::fs::write(&path, vec![0x55; 48]).expect("recreate payload");
        let again = load_payload_bytes_cached(path.to_str().unwrap()).expect("reload");
        assert!(!Arc::ptr_eq(&first, &again));
        assert_eq!(again.len(), 48);
        assert!(again.iter().all(|b| *b == 0x55));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn v050_payload_and_packages_microbench() {
        let path = temp_payload("bench");
        std::fs::write(&path, vec![0x7e; PAYLOAD_SIZE]).expect("write bench payload");

        let iterations = 100u32;
        let naive_start = std::time::Instant::now();
        for _ in 0..iterations {
            let bytes = std::fs::read(&path).expect("bench read");
            std::hint::black_box(bytes.len());
        }
        let naive_ns = naive_start.elapsed().as_nanos();

        let _warm = load_payload_bytes_cached(path.to_str().unwrap()).expect("warm payload");
        let cached_start = std::time::Instant::now();
        for _ in 0..iterations {
            let bytes = load_payload_bytes_cached(path.to_str().unwrap()).expect("cached read");
            std::hint::black_box(bytes.len());
        }
        let cached_ns = cached_start.elapsed().as_nanos();

        // packages.list：2000 行、约 200 KB，模拟真机规模。
        let list_path = temp_payload("packages");
        let mut text = String::new();
        for i in 0..2000u32 {
            text.push_str(&format!(
                "com.example.app{i} {} 0 /data/user/0/com.example.app{i} default\n",
                10_000 + i
            ));
        }
        std::fs::write(&list_path, &text).expect("write packages.list");
        let cache = RwLock::new(PackagesCache::default());
        let list_path_buf = list_path.clone();
        let _ = package_lookup_cached(&list_path_buf, &cache, 10_345).expect("warm lookup");

        let lookups = 1000u32;
        let packages_naive_start = std::time::Instant::now();
        for _ in 0..lookups {
            // v0.4.8 的真实基线：每次 read_to_string + 线性扫描 UID，而不是重建全索引。
            let text = std::fs::read_to_string(&list_path_buf).expect("bench list read");
            let mut hit = 0usize;
            for line in text.lines() {
                let mut it = line.split_whitespace();
                let (Some(pkg), Some(uid_text)) = (it.next(), it.next()) else { continue };
                if uid_text.parse::<u32>().ok() == Some(10_345) {
                    hit = pkg.len();
                    break;
                }
            }
            std::hint::black_box(hit);
        }
        let packages_naive_ns = packages_naive_start.elapsed().as_nanos();

        let packages_cached_start = std::time::Instant::now();
        for _ in 0..lookups {
            let meta = package_lookup_cached(&list_path_buf, &cache, 10_345)
                .expect("cached lookup");
            std::hint::black_box(meta.0.len());
        }
        let packages_cached_ns = packages_cached_start.elapsed().as_nanos();

        let payload_ratio = naive_ns as f64 / cached_ns.max(1) as f64;
        let packages_ratio = packages_naive_ns as f64 / packages_cached_ns.max(1) as f64;
        eprintln!(
            "BENCH v0.5.0 payload fs::read={naive_ns}ns cached={cached_ns}ns \
             ratio={payload_ratio:.2}x iterations={iterations} bytes={PAYLOAD_SIZE}"
        );
        eprintln!(
            "BENCH v0.5.0 packages naive={packages_naive_ns}ns cached={packages_cached_ns}ns \
             ratio={packages_ratio:.2}x iterations={lookups} entries=2000 bytes={}",
            text.len()
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&list_path);
    }
}

#[cfg(test)]
mod module_scope_filter_tests {
    use super::*;

    fn temp_scopes(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zl_scope_filter_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).expect("temp scopes");
        dir
    }

    fn put(dir: &Path, id: &str, text: &str) {
        std::fs::write(dir.join(format!("{id}.list")), text).expect("scope file");
    }

    #[test]
    fn missing_and_wildcard_modules_follow_global() {
        let dir = temp_scopes("global");
        put(&dir, "mod_wild", "*\n");
        let enabled = "# head\nmod_missing\nmod_wild\nmod_none\n";
        put(&dir, "mod_none", "@none\n");
        let out = filter_modules_for_process(enabled, &dir, "com.example.other", 10300, false);
        assert!(out.contains("# head"));
        assert!(out.contains("mod_missing"));
        assert!(out.contains("mod_wild"));
        assert!(!out.contains("mod_none"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn system_only_scope_respects_server_flag() {
        let dir = temp_scopes("system");
        put(&dir, "mod_sys", "system_server\n");
        let enabled = "mod_sys\n";
        assert_eq!(
            filter_modules_for_process(enabled, &dir, "system_server", 1000, true),
            "mod_sys\n"
        );
        assert_eq!(
            filter_modules_for_process(enabled, &dir, "com.example.app", 10300, false),
            ""
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn package_and_uid_scopes_match_exact_process() {
        let dir = temp_scopes("match");
        put(&dir, "mod_pkg", "com.example.target\n");
        put(&dir, "mod_uid", "uid:10345\n");
        let enabled = "mod_pkg\nmod_uid\n";

        let hit = filter_modules_for_process(enabled, &dir, "com.example.target", 10345, false);
        assert!(hit.contains("mod_pkg"));
        assert!(hit.contains("mod_uid"));

        let miss = filter_modules_for_process(enabled, &dir, "com.example.other", 10346, false);
        assert_eq!(miss, "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scope_order_and_comments_are_preserved() {
        let dir = temp_scopes("order");
        put(&dir, "mod_a", "*\n");
        let enabled = "# modules\nmod_a\nmod_b\n";
        let out = filter_modules_for_process(enabled, &dir, "com.example.app", 10300, false);
        assert_eq!(out, "# modules\nmod_a\nmod_b\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsafe_module_id_never_reads_outside_scopes() {
        let dir = temp_scopes("unsafe");
        let out = filter_modules_for_process("../escape\n", &dir, "com.example.app", 10300, false);
        assert_eq!(out, "../escape\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}


#[cfg(test)]
mod late_inject_safety_tests {
    use super::*;

    #[test]
    fn boot_cfg_layout_and_version_match_bridge_contract() {
        assert_eq!(BOOT_CFG_SIZE, 72 + 4096);
        assert_eq!(BOOT_CFG_VERSION, 2);
        assert_eq!(BOOT_CFG_OFF_SELF_BASE, 32);
        assert_eq!(BOOT_CFG_OFF_SELF_LEN, 40);
        assert_eq!(BOOT_CFG_OFF_MUNMAP_ADDR, 48);
        assert_eq!(BOOT_CFG_OFF_MODS_BUF, 72);
    }

    #[test]
    fn system_server_never_gets_self_unload_fields() {
        // 即使是私有映射 + 有效 munmap，system_server 也必须五项全 0。
        let f = self_unload_fields(
            true,
            0x7f00_0000_1000,
            0x7f00_0000_2000,
            true,
            0x7f00_1000_0000,
            0x0000_0000_000e_a000,
            0x7f00_0000_3000,
        );
        assert_eq!(f, SelfUnloadFields::default());
    }

    #[test]
    fn self_unload_fields_select_dlclose_or_private_munmap() {
        let dlopen = self_unload_fields(
            false,
            0x1000,
            0x2000,
            false,
            0,
            0,
            0,
        );
        assert_eq!(dlopen, SelfUnloadFields {
            self_handle: 0x1000,
            dlclose_addr: 0x2000,
            ..SelfUnloadFields::default()
        });

        let private = self_unload_fields(
            false,
            0,
            0,
            true,
            0x7f00_1000_0000,
            0x0000_0000_000e_a000,
            0x7f00_0000_3000,
        );
        assert_eq!(private, SelfUnloadFields {
            self_base: 0x7f00_1000_0000,
            self_len: 0x0000_0000_000e_a000,
            munmap_addr: 0x7f00_0000_3000,
            ..SelfUnloadFields::default()
        });
    }

    #[test]
    fn reinject_marker_skips_same_pid_and_allows_new_pid_or_starttime() {
        assert!(ss_reinject_marker_matches_text("123 456\n", 123, Some(456)));
        assert!(!ss_reinject_marker_matches_text("123 456\n", 123, Some(789)));
        assert!(!ss_reinject_marker_matches_text("123 456\n", 124, Some(456)));
        // 旧格式只有 PID，仍保留 PID 级保护。
        assert!(ss_reinject_marker_matches_text("123\n", 123, Some(456)));
        assert!(!ss_reinject_marker_matches_text("123\n", 124, Some(456)));
    }

    #[test]
    fn maps_library_detection_matches_loader_basename() {
        let maps = "\
7f0000000000-7f0000001000 r-xp 00000000 00:00 0 /dev/zloader-lsposed/liblsposed_loader.so
7f0000001000-7f0000002000 rw-p 00000000 00:00 0 /dev/zloader-lsposed/liblsposed_loader.so
";
        assert!(maps_has_library(maps, "liblsposed_loader.so"));
        assert!(!maps_has_library(maps, "liblsposed.so"));
        assert!(!maps_has_library(maps, ""));
    }

    #[test]
    fn maps_path_leak_scanner_only_flags_disk_payload_paths() {
        let clean = "\
7f0000000000-7f0000001000 r-xp 00000000 00:00 0 /memfd:liblsposed_loader.so (deleted)
7f0000001000-7f0000002000 rw-p 00000000 00:00 0 [anon:zloader]
7f0000002000-7f0000003000 rw-p 00000000 00:00 0 /memfd: (deleted)
";
        assert!(maps_path_leaks(clean).is_empty());
        let leaky = "\
7f0000000000-7f0000001000 r-xp 00000000 00:00 0 /dev/zloader-lsposed/liblsposed_loader.so
7f0000001000-7f0000002000 rw-p 00000000 00:00 0 /data/adb/zloader-vector/payload.bin
";
        assert_eq!(maps_path_leaks(leaky).len(), 2);
    }

    #[test]
    fn companion_broker_prefers_vardir_and_falls_back() {
        let dir = std::env::temp_dir().join(format!(
            "zl_broker_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp broker dir");
        let local = format!("{}/companion_broker.sock", dir.display());
        std::fs::write(&local, b"").expect("fake broker socket");
        assert_eq!(companion_broker_path_in(dir.to_str().unwrap()), local);
        std::fs::remove_file(&local).expect("rm fake broker");
        assert_eq!(
            companion_broker_path_in(dir.to_str().unwrap()),
            "/data/adb/zloader-vector/companion_broker.sock"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn module_summary_is_bounded_and_skips_comments() {
        assert_eq!(module_ids_summary(""), "[]");
        assert_eq!(module_ids_summary("# head\n\n"), "[]");
        assert_eq!(module_ids_summary("a\nb\nc\nd\ne\n"), "[a,b,c,d,+1]");
        assert_eq!(module_ids_summary("a\n# note\nb\n"), "[a,b]");
    }

    #[test]
    fn late_trace_is_server_only() {
        // v0.3.8 P0：普通 App 绝不进入 3 秒延时二次 attach 路径。
        assert!(should_schedule_late_trace(true));
        assert!(!should_schedule_late_trace(false));
    }

    #[test]
    fn uprobe_real_uid_from_x1_is_not_empty_dispatch() {
        // v0.3.8 P0：proc uid=0（SpecializeCommon 入口还没 setresuid），
        // 但 x1=10400 且该 uid 在 LSPosed 清单里：必须进入注入，不能空派发。
        assert!(!uprobe_empty_dispatch_from(10400, false, true, ""));
        // 反向：x1=10400 不在 LSPosed、无模块，才是空派发。
        assert!(uprobe_empty_dispatch_from(10400, false, false, ""));
        // system_server 永不空派发。
        assert!(!uprobe_empty_dispatch_from(1000, true, false, ""));
    }

    #[test]
    fn syscall_stop_backoff_is_monotonic_and_capped() {
        assert_eq!(syscall_stop_backoff_us(0), 100);
        assert_eq!(syscall_stop_backoff_us(1), 500);
        assert_eq!(syscall_stop_backoff_us(2), 1_000);
        assert_eq!(syscall_stop_backoff_us(3), 2_000);
        assert_eq!(syscall_stop_backoff_us(99), 2_000);
    }
}

#[cfg(test)]
mod v049_hotpath_tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zlv049_{tag}_{}_{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write(path: &Path, text: &str) {
        std::fs::write(path, text).expect("write temp file");
    }

    // ---- 1. parse_proc_status_meta ----
    #[test]
    fn parse_proc_status_meta_reads_name_with_spaces_and_ppid() {
        let (comm, ppid) = parse_proc_status_meta(
            "Name:\tcom.example app (x)\nState:\tS\nPPid:\t4242\nGroups:\t\n",
        );
        assert_eq!(comm, b"com.example app (x)".to_vec());
        assert_eq!(ppid, Some(4242));
    }

    #[test]
    fn parse_proc_status_meta_handles_empty_and_malformed_input() {
        assert_eq!(parse_proc_status_meta(""), (Vec::new(), None));
        let (comm, ppid) = parse_proc_status_meta("Name:\nPPid:\tabc\nGroups:\t\n");
        assert!(comm.is_empty());
        assert_eq!(ppid, None);
        let (comm, ppid) = parse_proc_status_meta("PPid:\t-1\nName:\tapp_zygote\n");
        assert_eq!(comm, b"app_zygote".to_vec());
        assert_eq!(ppid, Some(-1));
    }

    // ---- 2. packages.list 缓存与多用户兜底 ----
    fn packages_fixture() -> PackagesCache {
        parse_packages_list(
            "com.example.app 10345 0 /data/user/0/com.example.app default\n\
             com.example.other 10346 1 /data/user/0/com.example.other @null\n\
             com.example.app 1010345 0 /data/user/10/com.example.app default\n",
        )
    }

    #[test]
    fn packages_cache_hits_and_multi_user_fallback_use_app_id_datadir() {
        let cache = packages_fixture();
        let exact = lookup_package(&cache, 10345).expect("exact uid");
        assert_eq!(exact.pkg, "com.example.app");
        assert_eq!(exact.datadir, "/data/user/0/com.example.app");

        // 1010345 在 fixture 里也有精确行；删除后走 app_id 兜底验证路径构造。
        let mut fallback_only = packages_fixture();
        fallback_only.by_uid.remove(&1_010_345);
        let fallback = lookup_package(&fallback_only, 1_010_345).expect("app_id fallback");
        assert_eq!(fallback.pkg, "com.example.app");
        assert_eq!(fallback.datadir, "/data/user/10/com.example.app");
        assert!(lookup_package(&cache, 999_999).is_none());
    }

    #[test]
    fn packages_cache_stamp_changes_when_file_mtime_or_len_changes() {
        let dir = temp_dir("packages_stamp");
        let path = dir.join("packages.list");
        write(&path, "com.example.app 10345 0 /data/user/0/com.example.app default\n");
        let cache = RwLock::new(PackagesCache::default());
        assert_eq!(
            package_lookup_cached(&path, &cache, 10345).expect("first lookup").0,
            "com.example.app"
        );
        let old = file_stamp(&path).expect("first stamp");

        // 再查一次走缓存命中；随后改写文件，stat 变化必须让下一次查表重读。
        assert_eq!(
            package_lookup_cached(&path, &cache, 10345).expect("cached lookup").0,
            "com.example.app"
        );
        write(&path, "com.example.app 10345 0 /data/user/0/com.example.app default\n\
                       com.example.new 10400 0 /data/user/0/com.example.new default\n");
        let new = file_stamp(&path).expect("second stamp");
        assert_ne!(old, new, "len/ mtime must change after packages.list rewrite");
        assert_eq!(
            package_lookup_cached(&path, &cache, 10400).expect("refresh lookup").0,
            "com.example.new"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- 3. 模块作用域缓存等价性与失效 ----
    fn scope_fixture() -> (PathBuf, String, PathBuf) {
        let dir = temp_dir("module_scopes");
        let scopes = dir.join("scopes");
        std::fs::create_dir_all(&scopes).unwrap();
        let enabled = "# head\nmod_wild\nmod_none\nmod_system\nmod_pkg\nmod_uid\nmod_missing\nbad/id\n\n";
        let enabled_path = dir.join("enabled_modules.list");
        write(&enabled_path, enabled);
        write(&scopes.join("mod_wild.list"), "*\n");
        write(&scopes.join("mod_none.list"), "@none\n");
        write(&scopes.join("mod_system.list"), "system_server\n");
        write(&scopes.join("mod_pkg.list"), "com.example.app\n");
        write(&scopes.join("mod_uid.list"), "uid:10345\n");
        (dir, enabled.to_string(), scopes)
    }

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }

    #[test]
    fn module_scopes_cache_matches_legacy_for_256_random_inputs() {
        let (dir, enabled, scopes) = scope_fixture();
        let enabled_path = dir.join("enabled_modules.list");
        let cache = build_module_scopes_cache(&enabled, Some(enabled_path), &scopes);
        let packages = ["com.example.app", "com.example.other", "com.third.party"];
        let uids = [1000u32, 2000, 10300, 10345, 10346, 99999];
        let mut rng = SplitMix64(0x5EED_0A49);
        for i in 0..256 {
            let pkg = packages[(rng.next() as usize) % packages.len()];
            let uid = uids[(rng.next() as usize) % uids.len()];
            let is_server = rng.next() & 1 == 1;
            let expected = filter_modules_for_process(&enabled, &scopes, pkg, uid, is_server);
            let actual = cache.filter(pkg, uid, is_server);
            assert_eq!(actual, expected, "case {i}: pkg={pkg} uid={uid} server={is_server}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn module_scopes_cache_invalidates_after_scope_file_change() {
        let (dir, enabled, scopes) = scope_fixture();
        let enabled_path = dir.join("enabled_modules.list");
        let cache = build_module_scopes_cache(&enabled, Some(enabled_path.clone()), &scopes);
        assert!(cache.is_valid_for(Some(enabled_path.as_path())));
        // mod_pkg 从具体包名改成 @none：必须失效，且重建后输出不再包含它。
        write(&scopes.join("mod_pkg.list"), "@none\n");
        assert!(!cache.is_valid_for(Some(enabled_path.as_path())));
        let refreshed = build_module_scopes_cache(
            &std::fs::read_to_string(&enabled_path).unwrap(),
            Some(enabled_path),
            &scopes,
        );
        assert!(!refreshed.filter("com.example.app", 10345, false).contains("mod_pkg"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- 4. tlog 持久 FD 与日志轮转 ----
    #[test]
    fn tlog_writer_reuses_fd_and_reopens_after_rename_rotation() {
        let dir = temp_dir("tlog");
        let path = dir.join("inject.log");
        let mut writer = TlogWriter::new(&path);
        writer.write_line("[1] first").unwrap();
        writer.write_line("[1] second").unwrap();
        let first_inode = std::fs::metadata(&path).unwrap().ino();
        for i in 2..64 {
            writer.write_line(&format!("[1] line-{i}")).unwrap();
        }
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), first_inode);

        // 模拟 service.sh 的 rename 轮转：旧文件保留，新路径由持久 writer 自动重开。
        std::fs::rename(&path, dir.join("inject.log.1")).unwrap();
        writer.write_line("[1] after-rotate").unwrap();
        let new_text = std::fs::read_to_string(&path).unwrap();
        let old_text = std::fs::read_to_string(dir.join("inject.log.1")).unwrap();
        assert!(new_text.contains("after-rotate"));
        assert!(!old_text.contains("after-rotate"));
        assert_eq!(old_text.lines().count(), 64);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod v056_native_maps_tests {
    use super::*;

    #[test]
    fn maps_has_dynamic_libc_filters_static_and_prot_none() {
        let dynamic = "7f0000000000-7f0000100000 r--p 00000000 00:00 0 /apex/com.android.runtime/lib64/bionic/libc.so\n";
        assert!(maps_has_dynamic_libc(dynamic));

        let libc6 = "7f0000000000-7f0000100000 r-xp 00000000 00:00 0 /system/lib64/libc.so.6\n";
        assert!(maps_has_dynamic_libc(libc6));

        let prot_none = "7f0000000000-7f0000100000 ---p 00000000 00:00 0 /apex/com.android.runtime/lib64/bionic/libc.so\n";
        assert!(!maps_has_dynamic_libc(prot_none));

        let static_bin = "7f0000000000-7f0000100000 r-xp 00000000 00:00 0 /system/bin/toybox\n7ff000000000-7ff000001000 rw-p 00000000 00:00 0 [stack]\n";
        assert!(!maps_has_dynamic_libc(static_bin));
        assert!(!maps_has_dynamic_libc(""));
    }
}

#[cfg(test)]
mod v054_r1_guard_tests {
    use super::*;

    /// v0.5.4 R1：ResumeGuard 兜底链路严禁 PTRACE_DETACH(SIGSTOP)。
    /// 该调用必须在触达内核前被拒绝，避免 SIGCONT 与暂存 SIGSTOP 的丢失竞态。
    #[test]
    fn detach_once_rejects_stop_signal_before_ptrace() {
        let tracee = Tracee::new(std::process::id() as i32);
        let err = tracee
            .detach_once(Some(Signal::SIGSTOP), false)
            .expect_err("stop signal must be rejected")
            .to_string();
        assert!(err.contains("SIGCONT race"), "unexpected error: {err}");
    }
}

#[cfg(test)]
mod v057_export_tests {
    use super::*;

    fn sym(name: &str, value: usize, shndx: u16) -> RSym {
        RSym { name: name.to_string(), value, shndx }
    }

    /// v0.5.7：导出表预建必须与旧内联过滤完全等价 —— 未定义、空名、VERSYM_HIDDEN
    /// 三条都得剔除，否则 `private_syms` 会多出指向 0 偏移的假符号。
    #[test]
    fn export_table_filters_undefined_empty_and_hidden() {
        let syms = vec![
            sym("real", 0x100, 1),
            sym("", 0x200, 1),
            sym("undef", 0, 0),
            sym("hidden", 0x300, 1),
            sym("also_real", 0x400, 2),
        ];
        let hidden = vec![false, false, false, true, false];
        let out = collect_exported_syms(&syms, &hidden);
        assert_eq!(
            out,
            vec![("real".to_string(), 0x100), ("also_real".to_string(), 0x400)]
        );
    }

    /// hidden 向量比符号表短时按"未隐藏"处理，不能 panic。
    #[test]
    fn export_table_tolerates_short_hidden_vector() {
        let syms = vec![sym("a", 1, 1), sym("b", 2, 1)];
        let out = collect_exported_syms(&syms, &[true]);
        assert_eq!(out, vec![("b".to_string(), 2)]);
    }
}
