use std::collections::HashMap;
use std::sync::OnceLock;
use std::ffi::{c_char, CString};
use std::io::IoSlice;
use std::{mem, process, ptr};
use std::mem::MaybeUninit;
use std::path::PathBuf;
use anyhow::{anyhow, bail, Context, Result};
use jni_sys::JNINativeInterface__1_6;
use libloading::Symbol;
use log::{debug, error, info};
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
use procfs::process::{MemoryMap, MMapPath, Process};
use common::zygote::SpecializeArgs;
use common::platform::PacMode;
use common::stack::walk_spec_lr;
use common::memfd::{MEMFD_MAPS_PREFIX, MEMFD_NAME_C, MEMFD_SONAME};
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

    fn cpsr(&self) -> u32 {
        self.regs.regs[16] as u32
    }

    fn set_cpsr(&mut self, v: u32) {
        self.regs.regs[16] = v as u64;
    }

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

struct Tracee {
    pid: Pid,
    arch: Arch,
}

impl Tracee {
    fn new(pid: i32) -> Self {
        Self { pid: Pid::from_raw(pid), arch: if is_32bit(pid) { Arch::A32 } else { Arch::A64 } }
    }

    fn attach(&self) -> Result<()> {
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
            let mut iov = iovec {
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
            let mut iov = iovec {
                iov_base: &mut u as *mut _ as _,
                iov_len: mem::size_of::<UserRegs32>(),
            };

            Errno::result(unsafe {
                libc::ptrace(libc::PTRACE_SETREGSET, self.pid.as_raw(), 1 /* NT_PRSTATUS */, &iov as *const _)
            })?;

            return Ok(());
        }

        let iov = iovec {
            iov_base: &regs.regs as *const _ as *mut _,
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

    fn wait(&self) -> Result<WaitStatus> {
        loop {
            match waitpid(self.pid, Some(WaitPidFlag::__WALL)) {
                Ok(status) => {
                    if let WaitStatus::Stopped(_, Signal::SIGSEGV) = status {
                        return Ok(status)
                    }
                    
                    if let WaitStatus::Stopped(_, Signal::SIGTRAP) = status {
                        return Ok(status)
                    }

                    #[cfg(debug_assertions)]
                    if let WaitStatus::Stopped(_, Signal::SIGSTOP) = status {
                        info!("[{}] detach for debug", self.pid);
                        let _ = ptrace::detach(self.pid, Signal::SIGSTOP);
                        process::exit(0);
                    }

                    let info = ptrace::getsiginfo(self.pid)?;
                    debug!("[{}] signal: {:?}", self.pid, info);

                    bail!("[{}] unexpectedly signal: {:?}", self.pid, status);
                },
                Err(err) => {
                    if err == Errno::EINTR {
                        continue
                    }

                    bail!("[{}] failed to wait: {}", self.pid, err)
                }
            }
        }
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
    fn sync_to_syscall_stop(&self) {
        let mut pending: Option<Signal> = None;

        for _ in 0..64 {
            if ptrace::syscall(self.pid, pending.take()).is_err() {
                return
            }
            let Ok(status) = waitpid(self.pid, Some(WaitPidFlag::__WALL)) else {
                return
            };

            match status {
                // 正常的 syscall / trap 停点：到位了
                WaitStatus::Stopped(_, sig)
                    if matches!(sig, Signal::SIGTRAP | Signal::SIGSTOP) =>
                {
                    return
                }
                // 被别的信号打断：递送回去继续
                WaitStatus::Stopped(_, sig) => pending = Some(sig),
                _ => return,
            }
        }
    }

    /// 一直跑到**真的回到 return_addr** 为止；途中被信号打断就原样转发再继续。
    ///
    /// 为什么需要它：zygote 是常驻 fork 服务，SIGCHLD 极其频繁。原来的调用方式是
    /// "cont 一次 → wait 一次 → 比对 pc"，被信号打断时会误判成 wrong return address
    /// （实测：+4 秒注入 zygote 必失败）。原来那个 `wait()` 对非 SIGTRAP/SIGSEGV 的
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

        // 目标里已经加载了 bridge 才有 trace 可读；读不到就只留一行说明
        if let Ok(wrapper) = TraceeWrapper::new(self) {
            let lib = if self.arch == Arch::A32 {
                "liblsposed_loader32.so"
            } else {
                "liblsposed_loader.so"
            };
            if wrapper.find_module(lib).is_ok() {
                dump_bridge_trace(&wrapper, self, lib);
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
        
        if let Err(err) = ptrace::detach(self.pid, None) {
           error!("[{}] failed to detach: {}", self.pid, err);
           return
        }

        // v0.2：`TracerPid` 是内核根据 ptrace 关系**实时生成**的字段，
        // 不是可写文件，也没有任何 eBPF 钩子能改（详见交付报告 §TracerPid）。
        // 唯一让它归零的动作就是 detach —— 这里读回状态做自证：
        // 仍然非 0 说明另有 tracer 叠在上面（风控/调试器/别的框架），留痕备查。
        match tracer_pid_of(self.pid.as_raw()) {
            Some(0) => {}
            Some(other) => tlog(format!(
                "[{}] 警告：detach 后 TracerPid 仍为 {other}（有其它 tracer 叠加，注入器无法清除）",
                self.pid
            )),
            None => {}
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


struct TraceeWrapper<'a> {
    tracee: &'a Tracee,
    maps: Vec<MemoryMap>,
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
}

impl<'a> TraceeWrapper<'a> {
    fn new(tracee: &'a Tracee) -> Result<Self> {
        let mut instance = Self {
            tracee,
            maps: Vec::new(),
            modules: HashMap::new(),
            dyn_handle: 0,
            dyn_name: String::new(),
        };

        instance.update_maps()?;

        Ok(instance)
    }
    
    fn pid(&self) -> Pid {
        self.tracee.pid
    }

    fn update_maps(&mut self) -> Result<()> {
        let proc = Process::new(self.pid().as_raw())?;
        
        self.maps = proc.maps()?.into_iter().collect();
        self.maps.sort_by_key(|map| map.address.0);

        self.modules.clear();
        self.maps.iter().for_each(|map| {
            if let MMapPath::Path(p) = &map.pathname {
                if let Some(filename) = p.file_name() {
                    let filename = filename.to_string_lossy().into();

                    if self.modules.contains_key(&filename) {
                        return
                    }

                    self.modules.insert(
                        filename,
                        (p.clone(), map.address.0 as usize)
                    );
                }
            }
        });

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
/// v0.1-beta9 一级优先：在目标进程内加载桥接库、不经过系统 linker。
///
/// 现状（必须如实记录）：本函数完成**宿主侧严格前置校验**（ELF 头、PT_LOAD 边界、
/// PT_TLS、DT_TEXTREL），校验失败一律返回 Err 由调用方回退 memfd 路径；
/// 远程段映射与重定位的完整实现在 beta9 交付中仍受限于"无法在本机构建环境
/// 做真机验证"，因此默认不启用（`ZLOADER_REMOTE_ELF=1` 才尝试，且当前会返回
/// `RemoteElfNotReady`）。这样做是为了**零回退**：宁可不启用，也不把一个未验证的
/// 远程加载器塞进 zygote/system_server 的关键路径。
fn remote_elf_load(wrapper: &mut TraceeWrapper, bridge: &str) -> Result<()> {
    let bytes = std::fs::read(bridge)?;
    validate_bridge_elf(&bytes)?;
    if std::env::var("ZLOADER_REMOTE_ELF").ok().as_deref() != Some("1") {
        bail!("remote-elf: disabled by policy (set ZLOADER_REMOTE_ELF=1 to opt in)");
    }
    let _ = wrapper;
    bail!("remote-elf: relocation engine not available in this build")
}

/// 桥接库必须无动态 PT_TLS / DT_TEXTREL，否则一级路径在 ARM32/ARM64 上都不安全。
/// 返回 Ok 时只能说明"结构上允许自研加载"，不代表一定启用。
fn validate_bridge_elf(b: &[u8]) -> Result<()> {
    if b.len() < 64 || &b[0..4] != b"\x7fELF" {
        bail!("remote-elf: not an ELF");
    }
    let is64 = b[4] == 2;
    if is64 != cfg!(target_pointer_width = "64") {
        bail!("remote-elf: class mismatch");
    }
    let (phoff, phentsize, phnum) = if is64 {
        (u64::from_le_bytes(b[32..40].try_into()?) as usize,
         u16::from_le_bytes(b[54..56].try_into()?) as usize,
         u16::from_le_bytes(b[56..58].try_into()?) as usize)
    } else {
        (u32::from_le_bytes(b[28..32].try_into()?) as usize,
         u16::from_le_bytes(b[42..44].try_into()?) as usize,
         u16::from_le_bytes(b[44..46].try_into()?) as usize)
    };
    let min_ent = if is64 { 56 } else { 32 };
    if phentsize < min_ent || phoff.saturating_add(phentsize * phnum) > b.len() {
        bail!("remote-elf: bad program headers");
    }
    for i in 0..phnum {
        let o = phoff + i * phentsize;
        let ty = u32::from_le_bytes(b[o..o + 4].try_into()?);
        let (off, filesz, memsz) = if is64 {
            (u64::from_le_bytes(b[o + 8..o + 16].try_into()?) as usize,
             u64::from_le_bytes(b[o + 32..o + 40].try_into()?) as usize,
             u64::from_le_bytes(b[o + 40..o + 48].try_into()?) as usize)
        } else {
            (u32::from_le_bytes(b[o + 4..o + 8].try_into()?) as usize,
             u32::from_le_bytes(b[o + 16..o + 20].try_into()?) as usize,
             u32::from_le_bytes(b[o + 20..o + 24].try_into()?) as usize)
        };
        if ty == 7 && memsz > 0 {
            bail!("remote-elf: PT_TLS present (p_memsz={memsz})");
        }
        if ty == 1 && off.checked_add(filesz).map_or(true, |e| e > b.len()) {
            bail!("remote-elf: PT_LOAD out of bounds");
        }
    }
    // DT_TEXTREL 在动态段里；简化处理：扫全部字符串表不可靠，直接看 dynamic 标签
    if let Some(dyn_off) = find_dynamic_offset(b, phoff, phentsize, phnum, is64) {
        let entsz = if is64 { 16 } else { 8 };
        let mut o = dyn_off;
        while o + entsz <= b.len() {
            let tag = if is64 {
                i64::from_le_bytes(b[o..o + 8].try_into()?)
            } else {
                i32::from_le_bytes(b[o..o + 4].try_into()?) as i64
            };
            if tag == 0 { break; }
            if tag == 22 { bail!("remote-elf: DT_TEXTREL present"); }
            o += entsz;
        }
    }
    Ok(())
}

fn find_dynamic_offset(b: &[u8], phoff: usize, phentsize: usize, phnum: usize, is64: bool) -> Option<usize> {
    for i in 0..phnum {
        let o = phoff + i * phentsize;
        let ty = u32::from_le_bytes(b[o..o + 4].try_into().ok()?);
        if ty != 2 { continue; }
        return Some(if is64 {
            u64::from_le_bytes(b[o + 8..o + 16].try_into().ok()?) as usize
        } else {
            u32::from_le_bytes(b[o + 4..o + 8].try_into().ok()?) as usize
        });
    }
    None
}

fn remote_dlopen(wrapper: &mut TraceeWrapper, bridge: &str) -> Result<()> {
    debug!("remote dlopen: {bridge}");

    // v0.1-beta9 一级优先：自研远程 ELF 加载（不注册到系统 linker）。
    // 任何不满足条件（含本构建未启用的重定位引擎）都在这里回退，不影响 beta8 行为。
    match remote_elf_load(wrapper, bridge) {
        Ok(()) => {
            tlog(format!("[{}] remote-elf load ok: {bridge}", wrapper.pid()));
            return Ok(());
        }
        Err(err) => {
            tlog(format!("[{}] remote-elf fallback: {err:#}", wrapper.pid()));
        }
    }

    // v0.2：优先 memfd。成功时 maps 里只有 `/memfd: (deleted)`（空名，v0.1-beta3 起），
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
    let data = std::fs::read(path)?;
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
        &[IoSlice::new(&data)],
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
    let uprobes_range = wrapper.maps.iter().find_map(|map| {
        if map.pathname == MMapPath::Other("uprobes".into()) {
            Some(map.address)
        } else {
            None
        }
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
/// 目录只建一次：以前每次 tlog 都跑一遍 `create_dir_all`，注入一个进程要打好几次
/// syscall；目录在模块安装和 post-fs-data 阶段都已建好，这一次 `Once` 纯属兜底。
pub fn tlog(msg: impl AsRef<str>) {
    use std::io::Write;
    use std::sync::Once;

    static DIR: Once = Once::new();
    DIR.call_once(|| {
        let _ = std::fs::create_dir_all("/data/adb/zloader-vector");
    });

    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true).append(true).open("/data/adb/zloader-vector/inject.log") {
        let _ = writeln!(f, "[{}] {}", std::process::id(), msg.as_ref());
    }
}

/// 常规/高频事件的日志：仅在 `debug.flag` 存在时落盘。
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
fn dump_bridge_trace(wrapper: &TraceeWrapper, tracee: &Tracee, library: &str) {
    let Ok(buf_addr) = wrapper.find_symbol_addr(library, "ZLB_TRACE_BUF") else {
        tlog_debug!("[{}] trace: no symbol", tracee.pid);
        return;
    };
    let Ok(len_addr) = wrapper.find_symbol_addr(library, "ZLB_TRACE_LEN") else {
        tlog_debug!("[{}] trace: no len symbol", tracee.pid);
        return;
    };
    // 32 位下 ZLB_TRACE_LEN 是 4 字节；用 peek 会连相邻数据一起读进来，
    // 长度变成天文数字（虽然下面有 8192 上限，但会白读一大段无效内存）。
    let len = if tracee.arch == Arch::A32 {
        tracee.peek32(len_addr).unwrap_or(0) as usize
    } else {
        tracee.peek(len_addr).unwrap_or(0) as usize
    };
    let len = len.min(8192);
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
        for line in text.lines() {
            tlog_debug!("[{}]   | {line}", tracee.pid);
        }
    }
}


/// 目标进程是不是 system_server（loader 是 root，能读 cmdline）
fn is_system_server(pid: i32) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| String::from_utf8_lossy(&b).contains("system_server"))
        .unwrap_or(false)
}

/// poss 窗口的延时重读。
///
/// Vector 在 specialize 阶段一个 api hook 都不调（§2.28.18 实证），
/// 真正的服务代理安装发生在 after_specialize（poss）里 —— 那时 SpecializeCommon
/// 已经返回、我们的 trampoline 触发 module.poss(...)。
/// 注入器这时已经 detach 了，所以要延时重新 attach 一次，把缓冲区再读一遍。
fn dump_trace_later(pid: i32, library: &str) {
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
        dump_bridge_trace(&wrapper, &tracee, library);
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
pub fn probe_zygote(pid: i32) -> Result<String> {
    let t0 = std::time::Instant::now();
    let tracee = Tracee::new(pid);
    tracee.attach()?;
    let attach_ms = t0.elapsed().as_millis();

    let regs = tracee.regs()?;
    let pc = regs.pc();
    let sp = regs.sp();

    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
    let n_maps = maps.lines().count();
    let has_runtime = maps.contains("libandroid_runtime.so");
    let has_zygote = maps.contains("app_process64") || maps.contains("app_process");

    // 读一下函数入口附近的内存（只读），确认 ptrace read 可用
    let peek_ok = tracee.peek((pc as usize) & !0x7).is_ok();

    ptrace::detach(tracee.pid, None)?;

    Ok(format!(
        "pid={pid} attach={attach_ms}ms pc={pc:#x} sp={sp:#x} maps={n_maps} \
runtime={has_runtime} zygote_exe={has_zygote} peek={peek_ok} detached=ok"
    ))
}



/// 单点实验：对目标做一次 `PTRACE_SYSCALL`，观察它落到什么停点，然后**立刻 detach**。
///
/// 全程：不写内存、不改寄存器、不调用任何函数。只回答一个问题——
/// "在这个时机对 zygote 用 PTRACE_SYSCALL 会不会把系统带崩"。
pub fn selftest_syscall_stop(pid: i32) -> Result<String> {
    let t0 = std::time::Instant::now();
    let tracee = Tracee::new(pid);
    tracee.attach()?;
    let attach_ms = t0.elapsed().as_millis();

    let before = tracee.regs()?;
    let pc_before = before.pc();

    // 只做一次 PTRACE_SYSCALL + wait
    ptrace::syscall(tracee.pid, None)?;
    let status = waitpid(tracee.pid, Some(WaitPidFlag::__WALL))
        .map_err(|e| anyhow!("waitpid failed: {e}"))?;

    let after = tracee.regs()?;
    let pc_after = after.pc();

    let sig = match status {
        WaitStatus::Stopped(_, s) => format!("{s:?}"),
        other => format!("{other:?}"),
    };

    ptrace::detach(tracee.pid, None)?;

    Ok(format!(
        "pid={pid} attach={attach_ms}ms stop_sig={sig} pc {pc_before:#x} -> {pc_after:#x} \
detached=ok elapsed={}ms",
        t0.elapsed().as_millis()
    ))
}


/// 对**已经在运行**的进程做一次"重入"：同步到 syscall 停点 → dlopen bridge → 调 ZLB_ZYGOTE_INIT。
///
/// 用在开机完成后的 system_server 上：让 LSPosed 的模块重新注册 `serial` 服务，
/// 抢在厂商 `android.hardware.ISerialManager` 之后（后者注册得更晚）。
pub fn reinject_pid(pid: i32, library: &str) -> Result<String> {
    let t0 = std::time::Instant::now();
    let tracee = Tracee::new(pid);
    tracee.attach()?;
    let mut wrapper = TraceeWrapper::new(&tracee)?;

    // 单次 syscall 同步（只在这次重入上做；放在公共 call() 里会大面积影响，已证实会卡开机）
    let sync = (|| -> Result<()> {
        ptrace::syscall(tracee.pid, None)?;
        let _ = waitpid(tracee.pid, Some(WaitPidFlag::__WALL))?;
        Ok(())
    })();
    match &sync {
        Ok(()) => tlog(format!("[ss-reinject] [{pid}] syscall sync ok")),
        Err(err) => tlog(format!("[ss-reinject] [{pid}] syscall sync failed: {err}")),
    }

    let res: Result<()> = try {
        remote_dlopen(&mut wrapper, library)?;
        tlog(format!("[ss-reinject] [{pid}] dlopen ok"));

        let lib_name = std::path::PathBuf::from(library)
            .file_name().unwrap().to_str().unwrap().to_string();
        let init_fn = wrapper.find_symbol_addr(&lib_name, "ZLB_ZYGOTE_INIT")?;
        wrapper.call(init_fn, args!(), None)?;
        tlog(format!("[ss-reinject] [{pid}] entry re-run ok"));
    };

    let elapsed = t0.elapsed().as_millis();
    let _ = ptrace::detach(tracee.pid, None);
    res?;
    Ok(format!("pid={pid} reinjected in {elapsed}ms"))
}

/// 真正的 zygote 注入：attach → dlopen bridge → 调 ZLB_ZYGOTE_INIT → detach。
///
/// ZLB_ZYGOTE_INIT 内部用 JNI_GetCreatedJavaVMs 自己拿 env，再让模块 entry 跑一次。
/// 这让 LSPosed 的模块在 zygote 里完成初始化，之后所有 App 作为 fork 继承。
///
/// 风险：注入 zygote 影响所有后续 App，所以调用方用开关文件把关。
pub fn inject_zygote(pid: i32, library: &str) -> Result<String> {
    let t0 = std::time::Instant::now();
    let tracee = Tracee::new(pid);
    tracee.attach()?;
    let mut wrapper = TraceeWrapper::new(&tracee)?;

    // ---- 关键一步：先把目标落到 syscall 停点 ----
    //
    // zygote 主线程常年阻塞在 epoll_wait。此时直接改 pc 会被内核在系统调用返回时
    // 覆盖掉，函数根本不会被执行（实测 `remote call never returned`）。
    //
    // 单点实验（§selftest）已经证明：对 zygote 做一次 PTRACE_SYSCALL 只要 2~6ms、
    // stop_sig=SIGTRAP、T 计数不会增加、开机不受影响。
    // 所以这里**只在这一条路径**上做一次同步（绝不要放回 Tracee::call 的公共路径，
    // 那会让每次注入都走一遍，上次就是这么卡开机的）。
    let sync_ok = (|| -> Result<()> {
        ptrace::syscall(tracee.pid, None)?;
        let _ = waitpid(tracee.pid, Some(WaitPidFlag::__WALL))?;
        Ok(())
    })();
    match &sync_ok {
        Ok(()) => tlog(format!("[zygote-inject] [{pid}] synced to syscall stop")),
        Err(err) => tlog(format!("[zygote-inject] [{pid}] syscall sync failed (继续尝试): {err}")),
    }

    let res: Result<()> = try {
        remote_dlopen(&mut wrapper, library)?;
        tlog(format!("[zygote-inject] [{pid}] dlopen ok"));

        let lib_name = std::path::PathBuf::from(library)
            .file_name().unwrap().to_str().unwrap().to_string();
        let init_fn = wrapper.find_symbol_addr(&lib_name, "ZLB_ZYGOTE_INIT")?;
        tlog(format!("[zygote-inject] [{pid}] ZLB_ZYGOTE_INIT @ {init_fn:#x}"));

        wrapper.call(init_fn, args!(), None)?;
        tlog(format!("[zygote-inject] [{pid}] ZLB_ZYGOTE_INIT returned"));

        // 把 zygote 里 bridge 的 trace 读出来：zygote 崩溃前模块到底干了什么，
        // **只能**从这里看（zygote 的 logcat 会随进程消失，文件也写不进去）。
        dump_bridge_trace(&wrapper, &tracee, &lib_name);
    };

    let elapsed = t0.elapsed().as_millis();
    let _ = ptrace::detach(tracee.pid, None);
    res?;
    Ok(format!("pid={pid} injected in {elapsed}ms"))
}

/// v0.1-beta10：为目标进程建立匿名 socketpair 控制通道，并通过 pidfd_getfd 取回对端转交 zl_companion。
/// 全程不触碰具名路径，彻底消除 zloader_companion_sock 的 16 条 SELinux 规则。
fn setup_companion_channel(wrapper: &TraceeWrapper, target_uid: u32, target_gid: u32) -> Result<i32> {
    const SYS_PIDFD_OPEN: libc::c_long = 434;
    const SYS_PIDFD_GETFD: libc::c_long = 438;
    const BROKER_SOCK: &str = "/data/adb/zloader-vector/companion_broker.sock";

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

    // 通过 root-only broker socket 把 host_fd 转交给 zl_companion
    let c_sock = CString::new(BROKER_SOCK)?;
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
        bail!("connect {BROKER_SOCK} failed: {err}");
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

/// v0.2.0（任务 2.1）：boot 配置**单批写入**。
///
/// 过去每次注入要按符号逐字段 poke 5~6 次（句柄、dlclose、返回地址、want、
/// 模块白名单、companion fd），任何一次失败都只影响一个字段、且顺序有隐含依赖。
/// 现在载荷导出唯一的 `#[repr(C)] ZLB_BOOT_CFG`，这里按固定偏移拼一份完整字节，
/// 一次 `process_vm_writev` 落盘；syscall 被拒时回退一次 `/proc/<pid>/mem` 顺序写。
/// 找不到该符号（旧载荷）才退回 legacy 逐字段路径。
const BOOT_CFG_SIZE: usize = 48 + 4096;
const BOOT_CFG_MAGIC: u32 = 0x5A4C_4232;
const BOOT_CFG_VERSION: u32 = 1;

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

fn write_boot_cfg(
    wrapper: &TraceeWrapper,
    library: &str,
    is_32: bool,
    is_server: bool,
    target_uid: u32,
    target_gid: u32,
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
            inject_bridge_runtime_config(wrapper, library, is_server, target_uid, target_gid, is_32);
            return Ok(());
        }
    };

    let self_handle = if wrapper.dyn_handle != 0 { wrapper.dyn_handle as u64 } else { 0 };
    let dlclose_addr = if self_handle != 0 {
        wrapper
            .find_symbol_addr("libdl.so", "dlclose")
            .map(|a| a as u64)
            .unwrap_or(0)
    } else {
        0
    };

    let want: i32 = if is_server || crate::monitor::is_lsposed_uid(target_uid as i32) { 1 } else { 0 };

    let content = std::fs::read_to_string("/data/adb/zloader-vector/enabled_modules.list")
        .or_else(|_| std::fs::read_to_string("/dev/zloader-lsposed/enabled_modules.list"))
        .unwrap_or_default();
    let mut mods = content.into_bytes();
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
    bytes[0..4].copy_from_slice(&BOOT_CFG_MAGIC.to_le_bytes());
    bytes[4..8].copy_from_slice(&BOOT_CFG_VERSION.to_le_bytes());
    bytes[8..16].copy_from_slice(&(clean_return as u64).to_le_bytes());
    bytes[16..24].copy_from_slice(&self_handle.to_le_bytes());
    bytes[24..32].copy_from_slice(&dlclose_addr.to_le_bytes());
    bytes[32..36].copy_from_slice(&companion_fd.to_le_bytes());
    bytes[36..40].copy_from_slice(&want.to_le_bytes());
    bytes[40..44].copy_from_slice(&1i32.to_le_bytes()); // enabled_mods_set
    bytes[44..48].copy_from_slice(&mods_len.to_le_bytes());
    bytes[48..48 + mods.len()].copy_from_slice(&mods);

    let base = untag(sym);
    let local = [IoSlice::new(&bytes)];
    let remote = [RemoteIoVec { base, len: BOOT_CFG_SIZE }];
    match process_vm_writev(tracee.pid, &local, &remote) {
        Ok(n) if n >= BOOT_CFG_SIZE => {
            tlog(format!(
                "[{}] boot cfg written: 1 batch, {BOOT_CFG_SIZE} B @ {base:#x} (want={want} fd={companion_fd} mods={mods_len})",
                tracee.pid
            ));
            Ok(())
        }
        other => {
            tlog(format!(
                "[{}] process_vm_writev 单批写失败（{other:?}），回退 /proc/<pid>/mem",
                tracee.pid
            ));
            mem_write_once(tracee.pid.as_raw(), base, &bytes)?;
            tlog(format!("[{}] boot cfg written: /proc/mem fallback @ {base:#x}", tracee.pid));
            Ok(())
        }
    }
}

/// v0.1-beta10：把自卸载句柄、分流标志、已启用模块白名单与匿名 companion fd 一次写入桥接库内存。
fn inject_bridge_runtime_config(
    wrapper: &TraceeWrapper,
    library: &str,
    is_server: bool,
    target_uid: u32,
    target_gid: u32,
    is_32: bool,
) {
    let tracee = wrapper.tracee;

    // 1) 自卸载所需句柄与 dlclose 地址
    if wrapper.dyn_handle != 0 {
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
        let content = std::fs::read_to_string("/data/adb/zloader-vector/enabled_modules.list")
            .or_else(|_| std::fs::read_to_string("/dev/zloader-lsposed/enabled_modules.list"))
            .unwrap_or_default();
        let mut bytes = content.into_bytes();
        if bytes.len() >= 4095 {
            bytes.truncate(4095);
        }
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
    let is_server = SpecializeArgs::from(args.as_ptr() as *mut u64).is_system_server();
    tlog_debug!("[{}] is_server={}", tracee.pid, is_server);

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
    write_boot_cfg(&wrapper, library, false, is_server, target_uid, target_gid, config.return_addr)?;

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
    // v0.1-beta3：空名 memfd，maps 里只剩 `/memfd: (deleted)`（冒号后紧跟一个空格）。
    // 匹配必须用带空格的 MEMFD_MAPS_PREFIX，不能用宽松的 `/memfd:` ——
    // 后者会把 ART 自己的 `/memfd:jit-cache` 也数进来。v0.1-beta2 真机验证时
    // 就是在这里把 3 条 32 MB 的 ART 段误判成了载荷（见 v0.1 内测报告 §3.1）。
    // 任何 `/dev/zloader-lsposed/` 或 `/data/adb/zloader-vector/` 的残留都是回归信号，
    // 直接把前三条打出来，方便真机一眼定位是哪一步退回了真实路径。
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", tracee.pid))
        .unwrap_or_default();
    let memfd_maps = maps.matches(MEMFD_MAPS_PREFIX).count();
    let leaked: Vec<&str> = maps
        .lines()
        .filter(|l| l.contains("/dev/zloader-lsposed/") || l.contains("/data/adb/zloader-vector/"))
        .take(3)
        .collect();
    tlog_debug!(
        "[{}] maps: memfd_anon={memfd_maps} leaked={leaked:?}",
        tracee.pid
    );

    // 读 bridge 的 trace 缓冲区（bridge 自己写不出去，由 root 侧读出来落盘）
    dump_bridge_trace(&wrapper, tracee, library);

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

    // system_server 额外做一次 poss 窗口的延时重读
    if is_server {
        let pid = tracee.pid.as_raw();
        let lib_name = PathBuf::from(&config.library)
            .file_name().unwrap().to_str().unwrap().to_string();
        tlog_debug!("[{pid}] scheduled late-trace in 3s");
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(3));
            dump_trace_later(pid, &lib_name);
        });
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
    write_boot_cfg(&wrapper, lib, true, is_server, uid as u32, gid32, config.return_addr)?;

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
    let memfd_maps = maps.matches(MEMFD_MAPS_PREFIX).count();
    let leaked: Vec<&str> = maps
        .lines()
        .filter(|l| l.contains("/dev/zloader-lsposed/") || l.contains("/data/adb/zloader-vector/"))
        .take(3)
        .collect();
    tlog_debug!(
        "[{}] 32-bit maps: memfd_anon={memfd_maps} leaked={leaked:?}",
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

pub fn handle_proc(pid: i32, config: &BridgeConfig) -> Result<()> {
    // 先挂兜底，再干任何事
    let _guard = ResumeGuard::new(pid);

    if is_32bit(pid) {
        // v1.0.3：32 位独立链路。与 64 位共用 attach / 白名单 / 兜底 SIGCONT，
        // 但寄存器、参数布局、载荷全部走 32 位那一套，互不干扰。
        if config.library32.is_empty() {
            debug!("[{pid}] 32 位进程，但未配置 32 位载荷，跳过");
            return Ok(());
        }

        let tracee = Tracee::new(pid);
        tracee.attach()?;

        let backup = tracee.regs()?;

        if let Err(err) = load_bridge_32(&tracee, config) {
            let _ = tracee.set_regs(&backup);
            error!("error occurred while tracing 32-bit process {}: {}", pid, err);
        }

        return Ok(());
    }

    let tracee = Tracee::new(pid);
    tracee.attach()?;

    let backup = tracee.regs()?;

    // restore context if anything error
    if let Err(err) = load_bridge(&tracee, config) {
        tracee.set_regs(&backup)?;
        error!("error occurred while tracing process {}: {}", pid, err);
    }

    Ok(())
}

/// v0.2.0（任务 1 只读探针）：对目标进程做一次**纯只读**采样。
///
/// 用于在真机上验证 tracepoint 档位的可行性：在 setresuid 返回瞬间，
/// PTRACE_SEIZE + INTERRUPT 停住线程，GETREGS 读 pc/sp/lr，再从 sp 起
/// 扫 2 KB 栈找落在 `libandroid_runtime.so` 可执行段内的返回地址候选。
///
/// 契约（与正式注入路径严格区分）：
///   * 不 POKE 任何寄存器或内存；
///   * 不 SIGSTOP、不改 pc、不劫持返回地址；
///   * 采样结束立即 DETACH，目标进程继续原样执行。
///
/// 说明：这里直接用 libc::ptrace 而不走 nix 的封装——当前锁定的 nix 0.28
/// 没有导出 `seize`/`interrupt`，而 PTRACE_GETREGSET 的 iovec 布局又要与
/// `Tracee::regs()` 完全一致，手写反而更可控。
pub fn probe_trace_snapshot(pid: i32) -> Result<String> {
    // android 的 libc crate 没导出这两个请求号（内核 UAPI 里是 0x4206/0x4207）
    const PTRACE_SEIZE: libc::c_int = 0x4206;
    const PTRACE_INTERRUPT: libc::c_int = 0x4207;

    fn ptrace_req(req: libc::c_int, pid: i32, addr: usize, data: usize) -> Result<()> {
        let rc = unsafe { libc::ptrace(req, pid, addr as *mut libc::c_void, data as *mut libc::c_void) };
        if rc == -1 {
            return Err(anyhow!("ptrace({req}) 失败: {}", Errno::last()));
        }
        Ok(())
    }

    // PTRACE_SEIZE 的 data 是 options 位掩码，0 = 只在显式 INTERRUPT 时停
    ptrace_req(PTRACE_SEIZE, pid, 0, 0)
        .with_context(|| format!("PTRACE_SEIZE {pid} 失败"))?;

    let out = (|| -> Result<String> {
        ptrace_req(PTRACE_INTERRUPT, pid, 0, 0)
            .with_context(|| "PTRACE_INTERRUPT 失败")?;
        match waitpid(Pid::from_raw(pid), None).with_context(|| "waitpid 失败")? {
            WaitStatus::Stopped(..) | WaitStatus::PtraceEvent(..) => {}
            other => bail!("等待停止时收到非预期状态: {other:?}"),
        }

        // GETREGSET(NT_PRSTATUS)：与 Tracee::regs() 同一套 iovec 布局
        let mut regs: user_regs_struct = unsafe { mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: &mut regs as *mut _ as *mut _,
            iov_len: mem::size_of::<user_regs_struct>(),
        };
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGSET,
                pid,
                1usize as *mut libc::c_void,
                &mut iov as *mut libc::iovec as *mut libc::c_void,
            )
        };
        if rc == -1 {
            bail!("PTRACE_GETREGSET 失败: {}", Errno::last());
        }

        #[cfg(target_arch = "aarch64")]
        let (pc, sp, lr) = (regs.pc as usize, regs.sp as usize, regs.regs[30] as usize);
        #[cfg(target_arch = "arm")]
        let (pc, sp, lr) = (
            regs.uregs[15] as usize,
            regs.uregs[13] as usize,
            regs.uregs[14] as usize,
        );

        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
        let mut art: Option<(usize, usize)> = None;
        for line in maps.lines() {
            if !line.contains("libandroid_runtime.so") {
                continue;
            }
            let mut it = line.split_whitespace();
            let (Some(range), Some(perms)) = (it.next(), it.next()) else { continue };
            if !perms.contains('x') {
                continue;
            }
            if let Some((s, e)) = range.split_once('-') {
                art = Some((
                    usize::from_str_radix(s, 16).unwrap_or(0),
                    usize::from_str_radix(e, 16).unwrap_or(0),
                ));
                break;
            }
        }

        let Some((base, end)) = art else {
            return Ok(format!(
                "pid={pid} pc={pc:#x} sp={sp:#x} lr={lr:#x} art=<not mapped>"
            ));
        };

        // 一次 readv 把栈顶 2 KB 拉回来，再逐字扫描；比 256 次单字读少 255 次系统调用。
        let len = 2048usize;
        let mut buf = vec![0u8; len];
        let local = libc::iovec { iov_base: buf.as_mut_ptr() as *mut _, iov_len: len };
        let remote = libc::iovec { iov_base: sp as *mut _, iov_len: len };
        let n = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
        let mut hits: Vec<usize> = Vec::new();
        if n > 0 {
            let words = n as usize / 8;
            for i in 0..words {
                let v = u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap()) as usize;
                if v >= base && v < end {
                    hits.push(v);
                }
            }
        }
        let hits_txt = hits
            .iter()
            .take(16)
            .map(|v| format!("{v:#x}"))
            .collect::<Vec<_>>()
            .join(" ");
        Ok(format!(
            "pid={pid} pc={pc:#x} sp={sp:#x} lr={lr:#x} art=[{base:#x},{end:#x}) hits={} [{hits_txt}]",
            hits.len()
        ))
    })();

    // 只读采样结束：恢复目标进程，未修改任何寄存器
    let _ = ptrace_req(libc::PTRACE_DETACH, pid, 0, 0);
    out
}

/// v0.2.0 tracepoint 档注入入口。
///
/// 与 uprobe 档的区别：
///   * 不读 SpecializeCommon 的参数表（tracepoint 停在 libc wrapper 返回点，
///     寄存器已被覆盖、栈上也定位不到真实参数）；
///   * 用 uid 反查包名，构造 pkg / datadir 字符串，交给载荷的 `zlb_tp_specialize`
///     合成 SpecializeArgs 并执行 pre；
///   * pre 返回后立即调 `zlb_tp_after` 执行 post（不再等 SpecializeCommon 返回），
///     且不 dlclose（tracepoint 档常驻，避免普通栈帧里自卸载崩溃）。
pub fn handle_proc_tp(pid: i32, uid: u32, config: &BridgeConfig) -> Result<()> {
    let (pkg, datadir, seinfo, is_server) = resolve_tp_target(pid, uid);
    let pkg_c = CString::new(pkg.as_str()).map_err(|_| anyhow!("包名含 NUL"))?;
    let data_c = CString::new(datadir.as_str()).map_err(|_| anyhow!("数据目录含 NUL"))?;
    let seinfo_c = CString::new(seinfo.as_str()).map_err(|_| anyhow!("seinfo 含 NUL"))?;

    let tracee = Tracee::new(pid);
    tracee.attach()?;
    let backup = tracee.regs()?;

    let res = (|| -> Result<()> {
        // Build7：只读定位 SpecializeCommon 的运行区间，再沿 x29 链找它保存 LR 的栈槽。
        // 不挂 uprobe、不写 libandroid_runtime.so，进程里不会多出可执行页。
        let spec = spec_range(pid);
        let mut decided: Option<(usize, usize)> = None; // (lr_slot, orig_lr)
        if let Some((lo, hi)) = spec {
            let fp0 = backup.regs.regs[29] as usize;
            match walk_spec_lr(|a| tracee.peek(a).ok(), backup.sp(), fp0, backup.lr(), lo, hi) {
                Some((slot, orig)) if is_exec_addr(pid, orig) => {
                    tlog(format!(
                        "[{pid}] tp: spec frame fp={:#x} lr_slot={:#x} orig_lr={:#x} range=[{lo:#x},{hi:#x})",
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
                    "[{pid}] tp: x29 链未命中 SpecializeCommon（区间 [{lo:#x},{hi:#x})），退回同步 post"
                )),
            }
        } else {
            tlog(format!("[{pid}] tp: 读不到 SpecializeCommon 符号/基址，退回同步 post"));
        }

        let mut wrapper = TraceeWrapper::new(&tracee)?;
        remote_dlopen(&mut wrapper, &config.library)?;
        let library = PathBuf::from(&config.library);
        let library = library.file_name().unwrap().to_str().unwrap().to_string();

        // 真实返回地址一次写进 ZLB_BOOT_CFG.return_addr：trampoline 执行完 after 后跳回它。
        write_boot_cfg(
            &wrapper,
            &library,
            false,
            is_server,
            uid,
            uid,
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
                && !std::path::Path::new("/dev/zloader-lsposed/no_self_unload.flag").exists()
            {
                let handle = wrapper.dyn_handle as u64;
                if handle != 0 {
                    if let Ok(dlclose) = wrapper.find_symbol_addr("libdl.so", "dlclose") {
                        wrapper.call(dlclose, args!(handle), None)?;
                        tlog(format!("[{pid}] tp: self-unload done (fallback)"));
                    }
                }
            } else {
                tlog(format!("[{pid}] tp: resident (after={unload}, fallback)"));
            }
        }
        Ok(())
    })();

    let _ = tracee.set_regs(&backup);
    res
}

// ---------------------------------------------------------------------------
// Build 7：只读定位 SpecializeCommon，post 交给栈上 LR → ZLB_TRAMPOLINE
// ---------------------------------------------------------------------------

/// `/proc/<pid>/maps` 里模块首段（offset=0）的起始地址 == 该 ELF 的加载基址。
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
            return true;
        }
        let cmd = proc_text(&format!("/proc/{p}/cmdline")).replace('\0', " ");
        if cmd.contains("system_server") {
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

/// 读 /data/system/packages.list 反查 uid：返回 `(pkg, datadir, seinfo)`。
///
/// 列序：`pkg uid debuggable dataDir seInfo`（Android 11+）。`dataDir` 为
/// `@null`/空时回退 `/data/user/0/{pkg}`；`seInfo` 缺失或 `@null` 时给空串。
fn package_of_uid(uid: u32) -> Option<(String, String, String)> {
    let text = std::fs::read_to_string("/data/system/packages.list").ok()?;
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(pkg), Some(u)) = (it.next(), it.next()) else { continue };
        if u.parse::<u32>().ok() != Some(uid) {
            continue;
        }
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
        return Some((pkg.to_string(), datadir, seinfo));
    }
    None
}
