const ET_DYN: u16 = 3;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_TLS: u32 = 7;
const PT_GNU_RELRO: u32 = 0x6474_e552;
// C++ 异常展开：DWARF .eh_frame_hdr（AArch64/ARM）与 ARM32 .ARM.exidx。
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
const PT_ARM_EXIDX: u32 = 0x7000_0001;

const PF_X: u32 = 1;
const PF_W: u32 = 2;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_STRSZ: i64 = 10;
const DT_SYMENT: i64 = 11;
const DT_INIT: i64 = 12;
const DT_FINI: i64 = 13;
const DT_REL: i64 = 17;
const DT_RELSZ: i64 = 18;
const DT_JMPREL: i64 = 23;
const DT_PLTRELSZ: i64 = 2;
const DT_INIT_ARRAY: i64 = 25;
const DT_FINI_ARRAY: i64 = 26;
const DT_INIT_ARRAYSZ: i64 = 27;
const DT_FINI_ARRAYSZ: i64 = 28;
const DT_GNU_HASH: i64 = 0x6fff_f5ef;
const DT_TEXTREL: i64 = 22;
// v0.2.2：现代压缩重定位
const DT_RELR: i64 = 36;
const DT_RELRSZ: i64 = 35;
const DT_RELRENT: i64 = 37;
// Android 私有 RELR 标签：NDK/LLD --pack-dyn-relocs=android+relr 会发这一组。
const DT_ANDROID_RELR: i64 = 0x6fff_e000;
const DT_ANDROID_RELRSZ: i64 = 0x6fff_e001;
const DT_ANDROID_RELRENT: i64 = 0x6fff_e003;
const DT_ANDROID_REL: i64 = 0x6000_000f;
const DT_ANDROID_RELSZ: i64 = 0x6000_0010;
const DT_ANDROID_RELA: i64 = 0x6000_0011;
const DT_ANDROID_RELASZ: i64 = 0x6000_0012;

// GNU/SysV 符号版本表。Android NDK / Rust / C++ 的动态库常用它们区分同名依赖。
const DT_VERSYM: i64 = 0x6fff_fff0;
const DT_VERDEF: i64 = 0x6fff_fffc;
const DT_VERDEFNUM: i64 = 0x6fff_fffd;
const DT_VERNEED: i64 = 0x6fff_fffe;
const DT_VERNEEDNUM: i64 = 0x6fff_ffff;

// GNU 符号版本号低 15 位；最高位 VERSYM_HIDDEN 表示非默认/隐藏版本。
const VERSYM_VERSION_MASK: u16 = 0x7fff;
const VERSYM_HIDDEN: u16 = 0x8000;
const VER_NDX_LOCAL: u16 = 0;
const VER_NDX_GLOBAL: u16 = 1;

// bionic 的 RTLD_NOLOAD；不同 libc 头文件未必导出，固定该 ABI 值。
const RTLD_NOLOAD: libc::c_int = 0x0004;

// 重定位类型（按架构分别定义；v0.6.0 之前这里按位宽分，x86_64 会错拿 aarch64 常量）
#[cfg(all(target_pointer_width = "64", target_arch = "aarch64"))]
mod reloc {
    pub const RELATIVE: u32 = 1027; // R_AARCH64_RELATIVE
    pub const GLOB_DAT: u32 = 1025; // R_AARCH64_GLOB_DAT
    pub const JUMP_SLOT: u32 = 1026; // R_AARCH64_JUMP_SLOT
    pub const ABS: u32 = 257; // R_AARCH64_ABS64
    pub const IRELATIVE: u32 = 1032; // R_AARCH64_IRELATIVE
    pub const TLS_DTPMOD: u32 = 1028;
    pub const TLS_DTPREL: u32 = 1029;
    pub const TLS_TPREL: u32 = 1030;
    pub const TLS_DESC: u32 = 1031;
    pub const MACHINE: u16 = 183; // EM_AARCH64
    pub const SYM_INDEX_SHIFT: u64 = 32;
    pub const TYPE_MASK: u64 = 0xffff_ffff;
}

/// x86_64 的 reloc 编号与 aarch64 完全不同（都是 System V ABI 的 x86 侧定义），
/// 之前按 `target_pointer_width == "64"` 分档会让 x86_64 误用 aarch64 的常量：
/// machine 校验会先把 x86_64 ELF 拒掉，即使绕过也会按错误编号重定位。
#[cfg(all(target_pointer_width = "64", target_arch = "x86_64"))]
mod reloc {
    pub const RELATIVE: u32 = 8; // R_X86_64_RELATIVE
    pub const GLOB_DAT: u32 = 6; // R_X86_64_GLOB_DAT
    pub const JUMP_SLOT: u32 = 7; // R_X86_64_JUMP_SLOT
    pub const ABS: u32 = 1; // R_X86_64_64
    pub const IRELATIVE: u32 = 37; // R_X86_64_IRELATIVE
    pub const TLS_DTPMOD: u32 = 16; // R_X86_64_DTPMOD64
    pub const TLS_DTPREL: u32 = 17; // R_X86_64_DTPOFF64
    pub const TLS_TPREL: u32 = 18; // R_X86_64_TPOFF64
    pub const TLS_DESC: u32 = 36; // R_X86_64_TLSDESC
    pub const MACHINE: u16 = 62; // EM_X86_64
    pub const SYM_INDEX_SHIFT: u64 = 32;
    pub const TYPE_MASK: u64 = 0xffff_ffff;
}

#[cfg(target_pointer_width = "32")]
mod reloc {
    pub const RELATIVE: u32 = 23; // R_ARM_RELATIVE
    pub const GLOB_DAT: u32 = 21; // R_ARM_GLOB_DAT
    pub const JUMP_SLOT: u32 = 22; // R_ARM_JUMP_SLOT
    pub const ABS: u32 = 2; // R_ARM_ABS32
    pub const IRELATIVE: u32 = 160; // R_ARM_IRELATIVE
    pub const TLS_DTPMOD: u32 = 17;
    pub const TLS_DTPREL: u32 = 18;
    pub const TLS_TPREL: u32 = 19;
    pub const TLS_DESC: u32 = 45;
    pub const MACHINE: u16 = 40;
    pub const SYM_INDEX_SHIFT: u32 = 8;
    pub const TYPE_MASK: u64 = 0xff;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfLoadError {
    InvalidHeader,
    UnsupportedClass,
    UnsupportedMachine(u16),
    NotSharedObject,
    OutOfBounds,
    TextReloc,
    UnsupportedReloc(u32),
    MissingSymbol(String),
    NoDynamic,
    MapFailed(i32),
    /// PT_LOAD 的 `p_offset ≢ p_vaddr (mod page_size)`：典型是 4K 对齐的库跑在 16K 页设备上，
    /// 按页映射会把文件内容错位放进去（执行即崩）。系统 linker 同样会拒绝，这里提前回退。
    MisalignedSegment,
    /// 重定位项 / 动态表指针 / 初始化数组落在映射区间之外。畸形模块触发，防止写坏别的映射。
    RelocOutOfBounds,
    /// PT_TLS 自相矛盾（p_filesz > p_memsz）或 TLS 偏移越界。
    TlsMalformed,
    /// 静态 TPREL / TLS 描述符在当前私有 TLS 域无合法偏移。
    TlsRelocUnsupported(String),
    /// TLS modid 原子分配达到地址空间上限，拒绝回绕复用。
    TlsResourceExhausted,
}

impl std::fmt::Display for ElfLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ElfLoadError {}

impl ElfLoadError {
    /// 稳定分类标签：给 dlfcn 回退日志结构化输出，不把 `Debug` 细节当协议。
    pub fn kind_tag(&self) -> &'static str {
        match self {
            Self::InvalidHeader => "InvalidHeader",
            Self::UnsupportedClass => "UnsupportedClass",
            Self::UnsupportedMachine(_) => "UnsupportedMachine",
            Self::NotSharedObject => "NotSharedObject",
            Self::OutOfBounds => "OutOfBounds",
            Self::TextReloc => "TextReloc",
            Self::UnsupportedReloc(_) => "UnsupportedReloc",
            Self::MissingSymbol(_) => "MissingSymbol",
            Self::NoDynamic => "NoDynamic",
            Self::MapFailed(_) => "MapFailed",
            Self::MisalignedSegment => "MisalignedSegment",
            Self::RelocOutOfBounds => "RelocOutOfBounds",
            Self::TlsMalformed => "TlsMalformed",
            Self::TlsRelocUnsupported(_) => "TlsRelocUnsupported",
            Self::TlsResourceExhausted => "TlsResourceExhausted",
        }
    }
}


/// dl_iterate_phdr 回调看到的原生 Program Header 布局。
/// 存堆副本时必须保持 ABI 字节布局，libgcc / llvm-libunwind 会直接按 Elf_Phdr 读。
#[cfg(target_pointer_width = "64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct ElfPhdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

#[cfg(target_pointer_width = "32")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct ElfPhdr {
    p_type: u32,
    p_offset: u32,
    p_vaddr: u32,
    p_paddr: u32,
    p_filesz: u32,
    p_memsz: u32,
    p_flags: u32,
    p_align: u32,
}

/// GNU ELF 版本定义链的原生布局（对应 <elf.h> 的 Elf_Verdef）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct ElfVerdef {
    vd_version: u16,
    vd_flags: u16,
    vd_ndx: u16,
    vd_cnt: u16,
    vd_hash: u32,
    vd_aux: u32,
    vd_next: u32,
}

/// GNU ELF 版本定义辅助项（对应 <elf.h> 的 Elf_Verdaux）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct ElfVerdaux {
    vda_name: u32,
    vda_next: u32,
}

// ---------------------------------------------------------------------------
// v0.2.2：私有模块表 / TLS / dl_iterate_phdr / __cxa_atexit 隔离
// ---------------------------------------------------------------------------

struct PrivateModule {
    base: usize,
    /// 映射总跨度，用于 `private_dladdr` 判断地址是否落在本模块。
    size: usize,
    bias: usize,
    phdr: usize,
    phnum: u16,
    /// 原始 e_phoff 可能落在不可读/会被 RELRO 收口的页；模块持有一份堆副本，
    /// 使 dlpi_phdr 在整个模块生命周期内始终指向合法可读的 Program Header。
    phdr_copy: Option<std::sync::Arc<Vec<ElfPhdr>>>,
    name: std::ffi::CString,
    /// 运行时地址升序的导出符号，供 dladdr 二分最近符号。
    exports: Vec<(usize, std::ffi::CString)>,
    /// 与 exports 一一对应的版本名；None 表示无版本段/默认全局。
    export_versions: Vec<Option<String>>,
    /// 与 exports 一一对应的 VERSYM_HIDDEN 标记，查表/最近符号必须跳过隐藏版本。
    export_hidden: Vec<bool>,
    tls_modid: usize,
    tls_memsz: usize,
    tls_align: usize,
    tls_init: Vec<u8>,
    /// 运行时 .eh_frame_hdr 地址与字节数（PT_GNU_EH_FRAME）。
    eh_frame_hdr: Option<(usize, usize)>,
    /// ARM32 .ARM.exidx 运行时地址与字节数（PT_ARM_EXIDX）。
    exidx: Option<(usize, usize)>,
}

static PRIVATE_MODULES: std::sync::Mutex<Vec<PrivateModule>> = std::sync::Mutex::new(Vec::new());

/// dl_iterate_phdr 的模块加载/卸载代际计数，供 libgcc/llvm-libunwind 失效 FDE 缓存。
static PRIVATE_DLPI_ADDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static PRIVATE_DLPI_SUBS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 仅诊断/单测可见；生产路径不读取，避免影响热路径。
static TLS_ALLOC_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static TLS_FREE_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct RegistryGuard { base: usize, active: bool }
impl Drop for RegistryGuard {
    fn drop(&mut self) {
        if self.active {
            unregister_private_module(self.base);
        }
    }
}

/// 私有模块注销唯一入口：删除注册项并递增 dlpi_subs（只对真正移除的项计数）。
fn unregister_private_module(base: usize) {
    let mut modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
    let before = modules.len();
    modules.retain(|m| m.base != base);
    if modules.len() != before {
        PRIVATE_DLPI_SUBS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }
}
static TLS_MODID_NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

/// 需要等 PF_X 段 mprotect(RX) + clear_cache 之后才能执行的 IFUNC 解析项。
/// target 是 GOT / IRELATIVE 槽地址；resolver 是模块内 resolver 地址；
/// addend 只对已定义 IFUNC 的 ABS 重定位生效，IRELATIVE 固定 0。
struct DeferredIfunc {
    target: usize,
    resolver: usize,
    addend: isize,
}

struct TlsNode {
    modid: usize,
    /// `mmap` 的原始返回值。`base` 只是按 `tls_align` 向上对齐后的使用地址；
    /// 析构必须 munmap(raw)，否则 align > page_size 时 munmap(base) 会失败或拆错页。
    raw: usize,
    base: usize,
    size: usize,
    next: *mut TlsNode,
}

static TLS_KEY: std::sync::OnceLock<Option<libc::pthread_key_t>> = std::sync::OnceLock::new();

/// 分配单调递增的 TLS modid；`usize::MAX` 后直接失败，绝不回绕复用旧槽。
fn alloc_tls_modid() -> Result<usize> {
    TLS_MODID_NEXT.fetch_update(
        std::sync::atomic::Ordering::Relaxed,
        std::sync::atomic::Ordering::Relaxed,
        |v| v.checked_add(1),
    ).map_err(|_| ElfLoadError::TlsResourceExhausted.into())
}

/// 当前线程 TLS 块的合法大小；模块已卸载时返回 None。
fn tls_memsz_for(modid: usize) -> Option<usize> {
    if modid == 0 { return None; }
    let modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
    modules.iter().find(|m| m.tls_modid == modid).map(|m| m.tls_memsz)
}

unsafe extern "C" fn tls_node_destructor(p: *mut c_void) {
    // 只使用 TlsNode 自持的 raw/size；绝不回查 PrivateModule。
    // 因此模块已 unload() 后，本线程退出仍不会触发 UAF。
    let mut node = p as *mut TlsNode;
    while !node.is_null() {
        let next = (*node).next;
        if (*node).raw != 0 && (*node).size != 0 {
            libc::munmap((*node).raw as *mut c_void, (*node).size);
        }
        libc::free(node as *mut c_void);
        TLS_FREE_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        node = next;
    }
}

/// 创建 TLS key；失败时返回 `None`，绝不把未初始化的 `0` 写进全局键。
fn tls_key() -> Option<libc::pthread_key_t> {
    *TLS_KEY.get_or_init(|| {
        let mut key: libc::pthread_key_t = 0;
        let rc = unsafe { libc::pthread_key_create(&mut key, Some(tls_node_destructor)) };
        if rc == 0 { Some(key) } else { None }
    })
}

/// 把任意 PT_TLS 对齐值归一成 2 的幂，至少 16 字节，最高 1 MiB。
/// 畸形 ELF 可能给 24、48 这类非 2 次幂值，直接用位掩码会对齐错误。
fn normalize_tls_align(align: usize) -> usize {
    let want = align.max(16);
    if want >= (1usize << 20) {
        return 1usize << 20;
    }
    let mut p = 16usize;
    while p < want {
        p <<= 1;
    }
    p
}

fn thread_pointer() -> usize {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let tp: usize;
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp);
        return tp;
    }
    #[cfg(target_arch = "arm")]
    unsafe {
        let tp: usize;
        core::arch::asm!("mrc p15, 0, {}, c13, c0, 3", out(reg) tp);
        return tp;
    }
    // x86_64：fs 段基址就是线程指针（glibc/bionic 都在 fs:0 存 TCB 自指针，
    // 两者数值相同）。不能用 %fs:0 之外的花样，也不能直接返回 0：TPOFF/TLSDESC
    // 的"私有 TLS 块 + 相对 TP 的偏移"模型全部依赖这个值。
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let tp: usize;
        core::arch::asm!("mov {}, fs:0", out(reg) tp, options(nostack, preserves_flags));
        return tp;
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "x86_64")))]
    {
        0
    }
}

/// 当前线程的模块 TLS 块（首次访问时按 PT_TLS 初始化镜像分配）。
fn tls_block_current(modid: usize) -> Option<usize> {
    if modid == 0 {
        return None;
    }
    let key = tls_key()?;
    unsafe {
        let mut node = libc::pthread_getspecific(key) as *mut TlsNode;
        while !node.is_null() {
            if (*node).modid == modid {
                return Some((*node).base);
            }
            node = (*node).next;
        }
        let (size, align, init) = {
            let modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
            let m = modules.iter().find(|m| m.tls_modid == modid)?;
            (m.tls_memsz, normalize_tls_align(m.tls_align), m.tls_init.clone())
        };
        let total = size.max(1).checked_add(align)?;
        let raw = libc::mmap(ptr::null_mut(), total, libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
        if raw == libc::MAP_FAILED {
            return None;
        }
        let base = ((raw as usize) + align - 1) & !(align - 1);
        if !init.is_empty() {
            ptr::copy_nonoverlapping(init.as_ptr(), base as *mut u8, init.len());
        }
        let new_node = libc::malloc(std::mem::size_of::<TlsNode>()) as *mut TlsNode;
        if new_node.is_null() {
            libc::munmap(raw, total);
            return None;
        }
        (*new_node).modid = modid;
        (*new_node).raw = raw as usize;
        (*new_node).base = base;
        (*new_node).size = total;
        (*new_node).next = libc::pthread_getspecific(key) as *mut TlsNode;
        if libc::pthread_setspecific(key, new_node as *const c_void) != 0 {
            libc::munmap(raw, total);
            libc::free(new_node as *mut c_void);
            return None;
        }
        TLS_ALLOC_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(base)
    }
}

#[repr(C)]
struct TlsIndex {
    ti_module: usize,
    ti_offset: usize,
}

extern "C" fn private_tls_get_addr(index: *const TlsIndex) -> *mut c_void {
    if index.is_null() {
        return ptr::null_mut();
    }
    let (modid, off) = unsafe { ((*index).ti_module, (*index).ti_offset) };
    let size = tls_memsz_for(modid);
    match (tls_block_current(modid), size) {
        (Some(base), Some(sz)) if off < sz => (base + off) as *mut c_void,
        _ => ptr::null_mut(),
    }
}

#[repr(C)]
pub(crate) struct TlsDesc {
    resolver: usize,
    arg: usize,
}

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    r#"
.text
.global zlb_tlsdesc_resolver_trampoline
.hidden zlb_tlsdesc_resolver_trampoline
.hidden zlb_tlsdesc_resolver_body
.type zlb_tlsdesc_resolver_trampoline, %function
zlb_tlsdesc_resolver_trampoline:
    hint    #34
    sub     sp, sp, #688
    stp     x1, x2, [sp, #0]
    stp     x3, x4, [sp, #16]
    stp     x5, x6, [sp, #32]
    stp     x7, x8, [sp, #48]
    stp     x9, x10, [sp, #64]
    stp     x11, x12, [sp, #80]
    stp     x13, x14, [sp, #96]
    stp     x15, x16, [sp, #112]
    stp     x17, x18, [sp, #128]
    stp     x29, x30, [sp, #144]
    mrs     x9, nzcv
    str     x9, [sp, #160]
    stp     q0, q1, [sp, #176]
    stp     q2, q3, [sp, #208]
    stp     q4, q5, [sp, #240]
    stp     q6, q7, [sp, #272]
    stp     q8, q9, [sp, #304]
    stp     q10, q11, [sp, #336]
    stp     q12, q13, [sp, #368]
    stp     q14, q15, [sp, #400]
    stp     q16, q17, [sp, #432]
    stp     q18, q19, [sp, #464]
    stp     q20, q21, [sp, #496]
    stp     q22, q23, [sp, #528]
    stp     q24, q25, [sp, #560]
    stp     q26, q27, [sp, #592]
    stp     q28, q29, [sp, #624]
    stp     q30, q31, [sp, #656]
    bl      zlb_tlsdesc_resolver_body
    ldr     x9, [sp, #160]
    msr     nzcv, x9
    ldp     x29, x30, [sp, #144]
    ldp     x17, x18, [sp, #128]
    ldp     x15, x16, [sp, #112]
    ldp     x13, x14, [sp, #96]
    ldp     x11, x12, [sp, #80]
    ldp     x9, x10, [sp, #64]
    ldp     x7, x8, [sp, #48]
    ldp     x5, x6, [sp, #32]
    ldp     x3, x4, [sp, #16]
    ldp     x1, x2, [sp, #0]
    ldp     q30, q31, [sp, #656]
    ldp     q28, q29, [sp, #624]
    ldp     q26, q27, [sp, #592]
    ldp     q24, q25, [sp, #560]
    ldp     q22, q23, [sp, #528]
    ldp     q20, q21, [sp, #496]
    ldp     q18, q19, [sp, #464]
    ldp     q16, q17, [sp, #432]
    ldp     q14, q15, [sp, #400]
    ldp     q12, q13, [sp, #368]
    ldp     q10, q11, [sp, #336]
    ldp     q8, q9, [sp, #304]
    ldp     q6, q7, [sp, #272]
    ldp     q4, q5, [sp, #240]
    ldp     q2, q3, [sp, #208]
    ldp     q0, q1, [sp, #176]
    add     sp, sp, #688
    ret
.size zlb_tlsdesc_resolver_trampoline, .-zlb_tlsdesc_resolver_trampoline
"#
);

#[cfg(target_arch = "aarch64")]
extern "C" {
    fn zlb_tlsdesc_resolver_trampoline(desc: *const TlsDesc) -> usize;
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    r#"
.text
.global zlb_tlsdesc_resolver_trampoline
.hidden zlb_tlsdesc_resolver_trampoline
.hidden zlb_tlsdesc_resolver_body
.type zlb_tlsdesc_resolver_trampoline, @function
zlb_tlsdesc_resolver_trampoline:
    push    rcx
    push    rdx
    push    rsi
    push    rdi
    push    r8
    push    r9
    push    r10
    push    r11
    sub     rsp, 8
    mov     rdi, rax
    call    zlb_tlsdesc_resolver_body
    add     rsp, 8
    pop     r11
    pop     r10
    pop     r9
    pop     r8
    pop     rdi
    pop     rsi
    pop     rdx
    pop     rcx
    ret
.size zlb_tlsdesc_resolver_trampoline, .-zlb_tlsdesc_resolver_trampoline
"#
);

#[cfg(target_arch = "x86_64")]
extern "C" {
    fn zlb_tlsdesc_resolver_trampoline(desc: *const TlsDesc) -> usize;
}

#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub extern "C" fn zlb_tlsdesc_resolver_body(desc: *const TlsDesc) -> usize {
    tlsdesc_resolve_packed(desc, true)
}

#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn zlb_tlsdesc_resolver_body(desc: *const TlsDesc) -> usize {
    tlsdesc_resolve_packed(desc, true)
}

#[cfg(target_arch = "arm")]
core::arch::global_asm!(
    r#"
.syntax unified
.arm
.text
.global zlb_tlsdesc_resolver_trampoline
.hidden zlb_tlsdesc_resolver_trampoline
.hidden zlb_tlsdesc_resolver_body
.type zlb_tlsdesc_resolver_trampoline, %function
zlb_tlsdesc_resolver_trampoline:
    sub     sp, sp, #4
    push    {{r1, r2, r3, r12, lr}}
    bl      zlb_tlsdesc_resolver_body
    pop     {{r1, r2, r3, r12, lr}}
    add     sp, sp, #4
    bx      lr
.size zlb_tlsdesc_resolver_trampoline, .-zlb_tlsdesc_resolver_trampoline
"#
);

#[cfg(target_arch = "arm")]
extern "C" {
    fn zlb_tlsdesc_resolver_trampoline(desc: *const TlsDesc) -> usize;
}

#[cfg(target_arch = "arm")]
#[no_mangle]
pub extern "C" fn zlb_tlsdesc_resolver_body(desc: *const TlsDesc) -> usize {
    tlsdesc_resolve_packed(desc, false)
}

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
#[inline]
fn tlsdesc_resolve_packed(desc: *const TlsDesc, _is64: bool) -> usize {
    if desc.is_null() { return 0; }
    let packed = unsafe { (*desc).arg };
    let modid = packed >> 32;
    let off = packed & 0xffff_ffff;
    match (tls_block_current(modid), tls_memsz_for(modid)) {
        (Some(base), Some(sz)) if off < sz => (base + off).wrapping_sub(thread_pointer()),
        _ => 0usize.wrapping_sub(thread_pointer()),
    }
}

#[cfg(target_arch = "arm")]
#[inline]
fn tlsdesc_resolve_packed(desc: *const TlsDesc, _is64: bool) -> usize {
    if desc.is_null() { return 0; }
    let packed = unsafe { (*desc).arg };
    let modid = packed >> 16;
    let off = packed & 0xffff;
    match (tls_block_current(modid), tls_memsz_for(modid)) {
        (Some(base), Some(sz)) if off < sz => (base + off).wrapping_sub(thread_pointer()),
        _ => 0usize.wrapping_sub(thread_pointer()),
    }
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "x86_64")))]
#[inline]
fn tlsdesc_resolver(_desc: *const TlsDesc) -> usize { 0 }

static CXA_QUEUE: std::sync::Mutex<Vec<(usize, usize, usize)>> = std::sync::Mutex::new(Vec::new());

extern "C" fn private_cxa_atexit(func: usize, arg: usize, dso: usize) -> libc::c_int {
    CXA_QUEUE.lock().unwrap_or_else(|e| e.into_inner()).push((func, arg, dso));
    0
}

extern "C" fn private_cxa_finalize(dso: usize) {
    finalize_queue(|item| dso == 0 || item.2 == dso);
}

fn finalize_module_range(base: usize, end: usize) {
    // crtbegin 的 __dso_handle 是模块内隐藏变量，__cxa_atexit 收到的是它的地址，
    // 不一定是模块基址；按 [base, base+total) 归属才可靠。
    finalize_queue(|item| item.2 >= base && item.2 < end);
}

fn finalize_queue(pred: impl Fn(&(usize, usize, usize)) -> bool) {
    let drained: Vec<(usize, usize, usize)> = {
        let mut q = CXA_QUEUE.lock().unwrap_or_else(|e| e.into_inner());
        let mut keep = Vec::new();
        let mut run = Vec::new();
        for item in q.drain(..) {
            if pred(&item) { run.push(item); } else { keep.push(item); }
        }
        *q = keep;
        run
    };
    for (f, arg, _) in drained.into_iter().rev() {
        if f != 0 {
            let call: extern "C" fn(*mut c_void) = unsafe { std::mem::transmute(f) };
            call(arg as *mut c_void);
        }
    }
}
