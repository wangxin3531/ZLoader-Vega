
/// v0.5.9：内置 filter 直调；`--filter <so>` 仍走动态符号兼容路径。
pub enum FilterFn<'a> {
    Builtin(extern "C" fn(libc::uid_t, *const c_char, *const c_char) -> bool),
    Dynamic(Symbol<'a, extern "C" fn(libc::uid_t, *const c_char, *const c_char) -> bool>),
}

impl Clone for FilterFn<'_> {
    fn clone(&self) -> Self {
        match self {
            FilterFn::Builtin(f) => FilterFn::Builtin(*f),
            FilterFn::Dynamic(sym) => FilterFn::Dynamic(sym.clone()),
        }
    }
}

impl FilterFn<'_> {
    fn call(&self, uid: libc::uid_t, pkg: *const c_char, name: *const c_char) -> bool {
        match self {
            FilterFn::Builtin(f) => f(uid, pkg, name),
            FilterFn::Dynamic(sym) => sym(uid, pkg, name),
        }
    }
}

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
