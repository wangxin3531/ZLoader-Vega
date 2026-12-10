//! v0.2.2：自研用户态 ELF 加载器（**不调用系统 linker 加载目标模块**）。
//!
//! 设计目标：
//!   * 模块与桥接库不走 `dlopen` / `android_dlopen_ext`，不进入 bionic 的 `soinfo`
//!     链表，`solist` 枚举里看不到它们；
//!   * 全部 `PT_LOAD` 先走一整块匿名 `PROT_NONE` 预留，独立非可写 PF_X 段再用
//!     空名密封 memfd 做一次文件背书 r-xp 映射，避免 2.87 MB 匿名可执行段；其余段
//!     `mprotect(RW)+fill_segment`，重定位后按 `PF_R/PF_W/PF_X` 收口；
//!   * 解析 `DT_VERSYM` / `DT_VERNEED` / `DT_VERNEEDNUM`，按版本要求定向查 soname；
//!   * 私有模块表记录 base/phdr/phnum/TLS modid，模块导入的 `dl_iterate_phdr` 先遍历
//!     私有表再委托系统 libc；`__cxa_atexit` / `__cxa_finalize` 走模块级私有队列，
//!     不写宿主 libc 全局 exit-handler 表；
//!   * 支持 `DT_RELR` / `DT_ANDROID_REL[A]` / `PT_TLS`（DTPMOD/DTPREL/TLSDESC）。
//!
//! 回退边界：
//!   * `DT_TEXTREL` → `TextReloc`，调用方回退系统 linker 调试档；
//!   * 未支持的重定位类型 / 强未定义符号 → 回退；
//!   * 任何映射或解析失败都 munmap 已映射区间。

#![allow(clippy::missing_safety_doc)]
#![allow(unsafe_op_in_unsafe_fn)]

use std::collections::HashMap;
use std::ffi::{c_void, CString};
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;

use anyhow::Result;

// ---------------------------------------------------------------------------
// 常量
// ---------------------------------------------------------------------------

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

// 重定位类型
#[cfg(target_pointer_width = "64")]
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
    pub const MACHINE: u16 = 183;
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
    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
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

#[cfg(target_arch = "aarch64")]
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

#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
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

#[repr(C)]
pub struct DlPhdrInfo {
    dlpi_addr: usize,
    dlpi_name: *const libc::c_char,
    dlpi_phdr: *const c_void,
    dlpi_phnum: u16,
    dlpi_adds: u64,
    dlpi_subs: u64,
    dlpi_tls_modid: usize,
    dlpi_tls_data: *mut c_void,
}

type PhdrCallback = extern "C" fn(*const DlPhdrInfo, usize, *mut c_void) -> libc::c_int;
type DlIterateFn = extern "C" fn(PhdrCallback, *mut c_void) -> libc::c_int;
type DladdrFn = unsafe extern "C" fn(*const c_void, *mut libc::Dl_info) -> libc::c_int;

/// 取**系统** dl_iterate_phdr。bridge 自己的 GOT 已被改到本函数，按符号调用会无限递归；
/// RTLD_NEXT 对不在 solist 的 bridge 也拿不到 caller soinfo，所以直接从 libc 的磁盘
/// ELF 解析符号偏移 + maps 基址，完全绕开 linker。
fn system_dl_iterate_phdr() -> Option<DlIterateFn> {
    static REAL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let addr = *REAL.get_or_init(|| {
        // 优先走 bionic 的 RTLD_DEFAULT：loader 本体不在 solist，不会命中自身。
        // 显式防递归：若 linker 把 bridge 的私有封装返回，直接拒绝。
        let p = unsafe {
            libc::dlsym(libc::RTLD_DEFAULT, b"dl_iterate_phdr\0".as_ptr() as *const libc::c_char) as usize
        };
        if p != 0 && p != private_dl_iterate_phdr as usize && p != zlb_private_dl_iterate_phdr as usize {
            return p;
        }
        // 兜底只扫 libc.so / libdl.so，绝不盲扫进程内全部 .so。
        let libs: Vec<LoadedLib> = loaded_libraries().into_iter()
            .filter(|l| l.soname == "libc.so" || l.soname == "libdl.so")
            .collect();
        unsafe { external_symbol(&libs, "dl_iterate_phdr", None, None).map(|(a, _)| a).unwrap_or(0) }
    });
    if addr == 0 { None } else { Some(unsafe { std::mem::transmute::<usize, DlIterateFn>(addr) }) }
}

/// 取**系统** dladdr。bridge 自己的 GOT 已被改到 private_dladdr / zlb_private_dladdr，
/// 直接调用 `libc::dladdr` 会尾递归回自身；RTLD_NEXT 对不在 solist 的 bridge 也可能
/// 拿不到 caller soinfo，所以再用 libdl.so / libc.so 的磁盘 ELF 兜底，完全绕开 linker。
///
/// 解析结果必须排除两个私有封装，避免把自身地址当宿主真实实现。全程只走
/// `libc::dlsym`（其 GOT 未被改写）和 external_symbol，不触碰 `libc::dladdr` 的 PLT。
fn system_dladdr() -> Option<DladdrFn> {
    static REAL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    // bionic 的 libc crate 不导出 RTLD_NEXT；Android 与 glibc 的伪句柄都是 (void*)-1。
    const RTLD_NEXT: *mut c_void = -1isize as *mut c_void;
    let addr = *REAL.get_or_init(|| {
        let is_private = |p: usize| {
            p == private_dladdr as usize || p == zlb_private_dladdr as usize
        };
        // RTLD_NEXT：正常情况下从 bridge 的下一个 solist 条目取到 bionic/glibc 的 dladdr。
        let p = unsafe {
            libc::dlsym(RTLD_NEXT, b"dladdr\0".as_ptr() as *const libc::c_char) as usize
        };
        if p != 0 && !is_private(p) {
            return p;
        }
        // 兜底只扫 libdl.so / libc.so，绝不盲扫进程内全部 .so。
        let libs: Vec<LoadedLib> = loaded_libraries().into_iter()
            .filter(|l| l.soname == "libdl.so" || l.soname == "libc.so")
            .collect();
        for soname in ["libdl.so", "libc.so"] {
            if let Some((a, _)) = unsafe { external_symbol(&libs, "dladdr", Some(soname), None) } {
                if !is_private(a) {
                    return a;
                }
            }
        }
        0
    });
    if addr == 0 { None } else { Some(unsafe { std::mem::transmute::<usize, DladdrFn>(addr) }) }
}

/// 快照必须持有 CString 的所有权：解锁后若 unload() 摘掉模块并释放 name，
/// 裸指针会在 callback 里变成 UAF。clone CString 保证 callback 全程存活。
type PrivateSnapshot = (
    usize, usize, u16, CString, usize,
    Option<std::sync::Arc<Vec<ElfPhdr>>>, Option<(usize, usize)>, Option<(usize, usize)>,
);

fn private_modules_snapshot() -> Vec<PrivateSnapshot> {
    let modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
    modules.iter().map(|m| (
        m.bias, m.phdr, m.phnum, m.name.clone(), m.tls_modid,
        m.phdr_copy.clone(), m.eh_frame_hdr, m.exidx,
    )).collect()
}

extern "C" fn private_dl_iterate_phdr(callback: PhdrCallback, data: *mut c_void) -> libc::c_int {
    let adds = PRIVATE_DLPI_ADDS.load(std::sync::atomic::Ordering::Acquire);
    let subs = PRIVATE_DLPI_SUBS.load(std::sync::atomic::Ordering::Acquire);
    let snapshot = private_modules_snapshot();
    for (bias, phdr, phnum, name, tls_modid, phdr_copy, _eh, _ex) in snapshot {
        let name_ptr = name.as_ptr();
        let tls_data = tls_block_current(tls_modid).unwrap_or(0) as *mut c_void;
        let phdr_ptr = phdr_copy.as_ref().map(|v| v.as_ptr() as usize).unwrap_or(phdr);
        let info = DlPhdrInfo {
            dlpi_addr: bias,
            dlpi_name: name_ptr,
            dlpi_phdr: phdr_ptr as *const c_void,
            dlpi_phnum: phnum,
            dlpi_adds: adds,
            dlpi_subs: subs,
            dlpi_tls_modid: tls_modid,
            dlpi_tls_data: tls_data,
        };
        let r = callback(&info, std::mem::size_of::<DlPhdrInfo>(), data);
        if r != 0 {
            return r;
        }
    }
    match system_dl_iterate_phdr() {
        Some(real) => real(callback, data),
        None => 0,
    }
}

/// 标准 `dladdr` 语义的私有模块实现：先匹配私有模块区间，再二分最近导出符号；
/// 未命中时透传宿主真实 `system_dladdr`，绝不再调用被 GOT 重定向到自身的
/// `libc::dladdr`（否则在 loader 私有装载下会无限自递归）。
extern "C" fn private_dladdr(addr: *const c_void, info: *mut libc::Dl_info) -> libc::c_int {
    if info.is_null() { return 0; }
    unsafe { std::ptr::write_bytes(info, 0, 1); }
    let a = addr as usize;
    {
        let modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = modules.iter().find(|m| a >= m.base && a < m.base.saturating_add(m.size)) {
            let _ = m.export_versions.len();
            unsafe {
                (*info).dli_fname = m.name.as_ptr();
                (*info).dli_fbase = m.base as *mut c_void;
            }
            let idx = m.exports.partition_point(|entry| entry.0 <= a);
            if idx > 0 {
                let mut j = idx - 1;
                while j > 0 && m.export_hidden.get(j).copied().unwrap_or(false) { j -= 1; }
                if !m.export_hidden.get(j).copied().unwrap_or(false) {
                    let (sym_addr, name) = &m.exports[j];
                    unsafe {
                        (*info).dli_sname = name.as_ptr();
                        (*info).dli_saddr = *sym_addr as *mut c_void;
                    }
                }
            }
            return 1;
        }
    }
    match system_dladdr() {
        Some(real) => unsafe { real(addr, info) },
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn zlb_private_dladdr(addr: *const c_void, info: *mut libc::Dl_info) -> libc::c_int {
    private_dladdr(addr, info)
}

// 供“远程私有装载的 bridge”在自身 GOT 里指向自己：导出薄封装，
// 避免 bridge 的 __cxa_atexit / dl_iterate_phdr 落进宿主 libc 全局表。
#[no_mangle]
pub extern "C" fn zlb_private_cxa_atexit(func: usize, arg: usize, dso: usize) -> libc::c_int {
    private_cxa_atexit(func, arg, dso)
}

#[no_mangle]
pub extern "C" fn zlb_private_cxa_finalize(dso: usize) {
    private_cxa_finalize(dso)
}

#[no_mangle]
pub extern "C" fn zlb_private_dl_iterate_phdr(callback: PhdrCallback, data: *mut c_void) -> libc::c_int {
    private_dl_iterate_phdr(callback, data)
}

#[cfg(target_arch = "arm")]
type ExidxLookupFn = unsafe extern "C" fn(usize, *mut libc::c_int) -> *const u32;

#[cfg(target_arch = "arm")]
unsafe fn system_unwind_find_exidx(pc: usize, count: *mut libc::c_int) -> *const u32 {
    let p = libc::dlsym(libc::RTLD_DEFAULT,
        b"_Unwind_Find_exidx\0".as_ptr() as *const libc::c_char);
    if p.is_null() { return ptr::null(); }
    let f: ExidxLookupFn = std::mem::transmute(p);
    f(pc, count)
}

/// ARM32 EHABI：私有模块的 .ARM.exidx 不在系统 link_map 里，libgcc 的
/// `_Unwind_Find_exidx` 找不到。先按模块 pc 区间命中私有 exidx，未命中透传系统真实实现。
#[cfg(target_arch = "arm")]
#[no_mangle]
pub extern "C" fn zlb_private_unwind_find_exidx(pc: usize, count: *mut libc::c_int) -> *const u32 {
    let modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
    for m in modules.iter() {
        if pc >= m.base && pc < m.base.saturating_add(m.size) {
            if let Some((addr, size)) = m.exidx {
                if !count.is_null() {
                    unsafe { *count = (size / 8).min(i32::MAX as usize) as libc::c_int; }
                }
                return addr as *const u32;
            }
        }
    }
    drop(modules);
    unsafe { system_unwind_find_exidx(pc, count) }
}

fn register_bootstrap_module(base: usize, size: usize, phoff: usize, phnum: usize) {
    let mut modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
    if modules.iter().any(|m| m.base == base) { return; }
    modules.push(PrivateModule {
        base, size, bias: base, phdr: base.saturating_add(phoff), phnum: phnum as u16,
        phdr_copy: None,
        name: std::ffi::CString::new("liblsposed_loader.so").unwrap_or_default(),
        exports: Vec::new(), export_versions: Vec::new(), export_hidden: Vec::new(),
        tls_modid: 0, tls_memsz: 0, tls_align: 1, tls_init: Vec::new(),
        eh_frame_hdr: None, exidx: None,
    });
    PRIVATE_DLPI_ADDS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

/// v0.2.4：带映射跨度的注册入口；地址落在 [base, base+size) 的 dladdr 可命中 bridge。
#[no_mangle]
pub extern "C" fn zlb_register_bootstrap_module_v2(base: usize, size: usize, phoff: usize, phnum: usize) {
    register_bootstrap_module(base, size, phoff, phnum)
}

/// 旧三参数入口保留：没有 size 时只能登记 phdr，dladdr 区间退化为 0。
#[no_mangle]
pub extern "C" fn zlb_register_bootstrap_module(base: usize, phoff: usize, phnum: usize) {
    register_bootstrap_module(base, 0, phoff, phnum)
}

fn private_symbol(name: &str) -> Option<usize> {
    match name {
        "__tls_get_addr" => Some(private_tls_get_addr as usize),
        "dl_iterate_phdr" => Some(private_dl_iterate_phdr as usize),
        "dladdr" => Some(private_dladdr as usize),
        "__cxa_atexit" => Some(private_cxa_atexit as usize),
        "__cxa_finalize" => Some(private_cxa_finalize as usize),
        #[cfg(target_arch = "arm")]
        "__gnu_Unwind_Find_exidx" => Some(zlb_private_unwind_find_exidx as usize),
        _ => None,
    }
}

fn page_size() -> usize {
    let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if n <= 0 || (n as usize) & (n as usize - 1) != 0 {
        4096 // 仅为 sysconf 异常时的兜底；所有实际映射口径仍以 sysconf 为准
    } else {
        n as usize
    }
}

#[inline]
fn align_down(v: usize, a: usize) -> usize {
    v & !(a - 1)
}
#[inline]
fn align_up(v: usize, a: usize) -> usize {
    align_down(v + a - 1, a)
}

// ---------------------------------------------------------------------------
// 纯解析结构（可单测，不碰内存映射）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
struct Segment {
    offset: usize,
    vaddr: usize,
    filesz: usize,
    memsz: usize,
    flags: u32,
    align: usize,
}

#[derive(Debug, Clone, Copy)]
struct Sym {
    name_off: u32,
    value: usize,
    bind: u8,
    /// st_info 的低 4 位（STT_*），用于识别 STT_GNU_IFUNC。
    sym_type: u8,
    shndx: u16,
}

#[derive(Debug, Default)]
struct Parsed {
    segments: Vec<Segment>,
    dynamic: Vec<(i64, usize)>,
    /// ELF 文件字节里的 dynstr 区间（相对文件起点），加载后要用 load_bias 换算
    strtab_vaddr: usize,
    strtab_size: usize,
    symtab_vaddr: usize,
    syment: usize,
    gnu_hash: Option<usize>,
    sysv_hash: Option<usize>,
    tls: Option<Segment>,
    relro: Option<Segment>,
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    relr: Option<usize>,
    relr_sz: usize,
    relr_ent: usize,
    android_relr: Option<usize>,
    android_relr_sz: usize,
    android_relr_ent: usize,
    android_rel: Option<usize>,
    android_rel_sz: usize,
    android_rel_is_rela: bool,
    versym_vaddr: Option<usize>,
    verdef_vaddr: Option<usize>,
    verdef_num: usize,
    verneed_vaddr: Option<usize>,
    verneed_num: usize,
    /// PT_GNU_EH_FRAME / PT_ARM_EXIDX 的 (vaddr, size)，加载后加 bias。
    eh_frame_hdr: Option<(usize, usize)>,
    exidx: Option<(usize, usize)>,
    /// v0.5.4：PT_DYNAMIC 的 vaddr/filesz，用于 ELF 头擦除的重叠校验。
    dynamic_vaddr: usize,
    dynamic_size: usize,
}

fn rd16(b: &[u8], o: usize) -> Result<u16> {
    let a = b.get(o..o + 2).ok_or(ElfLoadError::OutOfBounds)?;
    Ok(u16::from_le_bytes([a[0], a[1]]))
}
fn rd32(b: &[u8], o: usize) -> Result<u32> {
    let a = b.get(o..o + 4).ok_or(ElfLoadError::OutOfBounds)?;
    Ok(u32::from_le_bytes([a[0], a[1], a[2], a[3]]))
}
fn rd64(b: &[u8], o: usize) -> Result<u64> {
    let a = b.get(o..o + 8).ok_or(ElfLoadError::OutOfBounds)?;
    Ok(u64::from_le_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]]))
}

/// 校验 ELF 头并解析程序头、动态表。**纯函数**，只读字节切片。
fn parse_elf(bytes: &[u8]) -> Result<Parsed> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    let class = bytes[4];
    let want = if cfg!(target_pointer_width = "64") { 2 } else { 1 };
    if class != want {
        return Err(ElfLoadError::UnsupportedClass.into());
    }
    let e_type = rd16(bytes, 16)?;
    if e_type != ET_DYN {
        return Err(ElfLoadError::NotSharedObject.into());
    }
    let machine = rd16(bytes, 18)?;
    if machine != reloc::MACHINE {
        return Err(ElfLoadError::UnsupportedMachine(machine).into());
    }

    let (phoff, phentsize, phnum) = if cfg!(target_pointer_width = "64") {
        (rd64(bytes, 32)? as usize, rd16(bytes, 54)? as usize, rd16(bytes, 56)? as usize)
    } else {
        (rd32(bytes, 28)? as usize, rd16(bytes, 42)? as usize, rd16(bytes, 44)? as usize)
    };
    let min_ent = if cfg!(target_pointer_width = "64") { 56 } else { 32 };
    if phentsize < min_ent {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    if phoff.checked_add(phentsize.saturating_mul(phnum)).map_or(true, |e| e > bytes.len()) {
        return Err(ElfLoadError::OutOfBounds.into());
    }

    let mut out = Parsed::default();
    out.phoff = phoff;
    out.phentsize = phentsize;
    out.phnum = phnum;
    let mut dynamic_seg: Option<Segment> = None;
    for i in 0..phnum {
        let o = phoff + i * phentsize;
        let (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz, p_align) =
            if cfg!(target_pointer_width = "64") {
                (
                    rd32(bytes, o)?,
                    rd32(bytes, o + 4)?,
                    rd64(bytes, o + 8)? as usize,
                    rd64(bytes, o + 16)? as usize,
                    rd64(bytes, o + 32)? as usize,
                    rd64(bytes, o + 40)? as usize,
                    rd64(bytes, o + 48)? as usize,
                )
            } else {
                (
                    rd32(bytes, o)?,
                    rd32(bytes, o + 4)?,
                    rd32(bytes, o + 8)? as usize,
                    rd32(bytes, o + 12)? as usize,
                    rd32(bytes, o + 16)? as usize,
                    rd32(bytes, o + 20)? as usize,
                    rd32(bytes, o + 28)? as usize,
                )
            };
        if p_offset.checked_add(p_filesz).map_or(true, |e| e > bytes.len()) {
            return Err(ElfLoadError::OutOfBounds.into());
        }
        let seg = Segment {
            offset: p_offset,
            vaddr: p_vaddr,
            filesz: p_filesz,
            memsz: p_memsz,
            flags: p_flags,
            align: if p_align > 1 { p_align } else { 1 },
        };
        match p_type {
            PT_LOAD => out.segments.push(seg),
            PT_DYNAMIC => dynamic_seg = Some(seg),
            PT_TLS => {
                // 任何 PT_TLS 都必须满足 filesz <= memsz；filesz=0 && memsz>0
                // 是合法 .tbss（全零填充），不能因为 memsz>0 判断而漏掉畸形检查。
                if p_filesz > p_memsz {
                    return Err(ElfLoadError::TlsMalformed.into());
                }
                if p_memsz > 0 { out.tls = Some(seg); }
            }
            PT_GNU_RELRO => out.relro = Some(seg),
            PT_GNU_EH_FRAME => out.eh_frame_hdr = Some((p_vaddr, p_memsz.max(p_filesz))),
            PT_ARM_EXIDX => out.exidx = Some((p_vaddr, p_memsz.max(p_filesz))),
            _ => {}
        }
    }
    if out.segments.is_empty() {
        return Err(ElfLoadError::InvalidHeader.into());
    }

    let Some(d) = dynamic_seg else {
        return Err(ElfLoadError::NoDynamic.into());
    };
    out.dynamic_vaddr = d.vaddr;
    out.dynamic_size = d.filesz;
    let entsz = if cfg!(target_pointer_width = "64") { 16 } else { 8 };
    let mut off = d.offset;
    while off + entsz <= d.offset + d.filesz {
        let (tag, val) = if cfg!(target_pointer_width = "64") {
            (rd64(bytes, off)? as i64, rd64(bytes, off + 8)? as usize)
        } else {
            (rd32(bytes, off)? as i32 as i64, rd32(bytes, off + 4)? as usize)
        };
        off += entsz;
        if tag == DT_NULL {
            break;
        }
        match tag {
            DT_STRTAB => out.strtab_vaddr = val,
            DT_STRSZ => out.strtab_size = val,
            DT_SYMTAB => out.symtab_vaddr = val,
            DT_SYMENT => out.syment = val,
            DT_GNU_HASH => out.gnu_hash = Some(val),
            DT_HASH => out.sysv_hash = Some(val),
            DT_TEXTREL => return Err(ElfLoadError::TextReloc.into()),
            DT_RELR => out.relr = Some(val),
            DT_RELRSZ => out.relr_sz = val,
            DT_RELRENT => out.relr_ent = val,
            DT_ANDROID_RELR => out.android_relr = Some(val),
            DT_ANDROID_RELRSZ => out.android_relr_sz = val,
            DT_ANDROID_RELRENT => out.android_relr_ent = val,
            DT_ANDROID_REL => { out.android_rel = Some(val); out.android_rel_is_rela = false; }
            DT_ANDROID_RELA => { out.android_rel = Some(val); out.android_rel_is_rela = true; }
            DT_ANDROID_RELSZ | DT_ANDROID_RELASZ => out.android_rel_sz = val,
            DT_VERSYM => out.versym_vaddr = Some(val),
            DT_VERDEF => out.verdef_vaddr = Some(val),
            DT_VERDEFNUM => out.verdef_num = val,
            DT_VERNEED => out.verneed_vaddr = Some(val),
            DT_VERNEEDNUM => out.verneed_num = val,
            _ => {}
        }
        out.dynamic.push((tag, val));
    }
    if out.strtab_vaddr == 0 || out.symtab_vaddr == 0 {
        return Err(ElfLoadError::NoDynamic.into());
    }
    if out.syment == 0 {
        out.syment = if cfg!(target_pointer_width = "64") { 24 } else { 16 };
    }
    Ok(out)
}

/// 读 dynstr 里的名字（已加载地址），只允许读取 `strtab_size` 字节以内。
///
/// 调用者必须保证 `strtab .. strtab + strtab_size` 已映射；`load()` 已在前面用
/// `in_range` 校验。绝不调用裸 C 字符串解引用，也不触发 libc `strlen`。
fn bounded_cstr(strtab: usize, strtab_size: usize, off: usize) -> Option<&'static str> {
    if strtab == 0 || off >= strtab_size {
        return None;
    }
    let start = strtab.checked_add(off)?;
    let remain = strtab_size - off;
    let bytes = unsafe { std::slice::from_raw_parts(start as *const u8, remain) };
    let nul = bytes.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&bytes[..nul]).ok()
}

#[derive(Debug, Default)]
struct SymbolVersionTable {
    versym: Vec<u16>,
    /// DT_VERNEED：版本索引 -> (依赖 soname, 版本名)。
    versions: HashMap<u16, (String, String)>,
    /// DT_VERDEF：本模块导出符号的版本索引 -> 版本名。
    definitions: HashMap<u16, String>,
}

impl SymbolVersionTable {
    /// 某个 dynsym 索引要求的版本所属 soname。
    /// ELF 只规定索引 0 是 `STN_UNDEF`；索引 1 可能是合法外部导入符号。
    fn required_soname(&self, idx: usize) -> Option<&str> {
        if idx == 0 { return None; }
        let version = self.versym.get(idx)? & VERSYM_VERSION_MASK;
        if version == VER_NDX_LOCAL || version == VER_NDX_GLOBAL {
            return None;
        }
        self.versions.get(&version).map(|(soname, _)| soname.as_str())
    }

    /// 某个 dynsym 索引要求的精确版本名；没有 DT_VERNEED 时返回 None。
    fn required_version(&self, idx: usize) -> Option<&str> {
        if idx == 0 { return None; }
        let version = self.versym.get(idx)? & VERSYM_VERSION_MASK;
        if version == VER_NDX_LOCAL || version == VER_NDX_GLOBAL {
            return None;
        }
        self.versions.get(&version).map(|(_, version)| version.as_str())
    }

    /// 最高位 `VERSYM_HIDDEN` 表示非默认/隐藏版本，不应覆盖同名默认导出。
    fn is_hidden_export(&self, idx: usize) -> bool {
        self.versym.get(idx).map(|&v| (v & VERSYM_HIDDEN) != 0).unwrap_or(false)
    }

    /// 当前索引对应的默认/隐藏版本名；无版本段返回 None。
    fn definition_name(&self, idx: usize) -> Option<&str> {
        let version = self.versym.get(idx)? & VERSYM_VERSION_MASK;
        if version == VER_NDX_LOCAL || version == VER_NDX_GLOBAL { return None; }
        self.definitions.get(&version).map(|s| s.as_str())
    }
}

fn bounded_cstr_bytes(
    bytes: &[u8], strtab_off: usize, strtab_size: usize, off: usize,
) -> Option<&str> {
    let end = strtab_off.checked_add(strtab_size)?;
    let table = bytes.get(strtab_off..end)?;
    let tail = table.get(off..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&tail[..nul]).ok()
}

fn read_verdef_entry(entry: &[u8]) -> Result<ElfVerdef> {
    if entry.len() < std::mem::size_of::<ElfVerdef>() {
        return Err(ElfLoadError::OutOfBounds.into());
    }
    Ok(ElfVerdef {
        vd_version: rd16(entry, 0)?,
        vd_flags: rd16(entry, 2)?,
        vd_ndx: rd16(entry, 4)?,
        vd_cnt: rd16(entry, 6)?,
        vd_hash: rd32(entry, 8)?,
        vd_aux: rd32(entry, 12)?,
        vd_next: rd32(entry, 16)?,
    })
}

fn read_verdaux_entry(entry: &[u8]) -> Result<ElfVerdaux> {
    if entry.len() < std::mem::size_of::<ElfVerdaux>() {
        return Err(ElfLoadError::OutOfBounds.into());
    }
    Ok(ElfVerdaux {
        vda_name: rd32(entry, 0)?,
        vda_next: rd32(entry, 4)?,
    })
}

/// 解析 DT_VERDEF/DT_VERDEFNUM 链表。所有偏移都相对传入的 `buf`，
/// 每一级用 checked_add + 单调递增校验封死越界与环；条目数上限 256。
fn parse_verdef_table(
    buf: &[u8], verdef_off: usize, verdef_num: usize,
    strtab_off: usize, strtab_size: usize,
) -> Result<HashMap<u16, String>> {
    if verdef_num == 0 { return Ok(HashMap::new()); }
    if verdef_num > 256 { return Err(ElfLoadError::OutOfBounds.into()); }
    let mut defs = HashMap::new();
    let mut cur = verdef_off;
    for _ in 0..verdef_num {
        let entry = buf.get(cur..cur.checked_add(std::mem::size_of::<ElfVerdef>())
            .ok_or(ElfLoadError::OutOfBounds)?).ok_or(ElfLoadError::OutOfBounds)?;
        let d = read_verdef_entry(entry)?;
        if d.vd_version != 1 { return Err(ElfLoadError::OutOfBounds.into()); }
        let _ = d.vd_flags;
        let _ = d.vd_hash;
        let ndx = d.vd_ndx & VERSYM_VERSION_MASK;
        let cnt = d.vd_cnt as usize;
        let aux_off = d.vd_aux as usize;
        if cnt == 0 || cnt > 256 || aux_off == 0 {
            return Err(ElfLoadError::OutOfBounds.into());
        }
        let aux = cur.checked_add(aux_off).ok_or(ElfLoadError::OutOfBounds)?;
        if aux <= cur { return Err(ElfLoadError::OutOfBounds.into()); }
        let mut a = aux;
        for i in 0..cnt {
            let aux_entry = buf.get(a..a.checked_add(std::mem::size_of::<ElfVerdaux>())
                .ok_or(ElfLoadError::OutOfBounds)?).ok_or(ElfLoadError::OutOfBounds)?;
            let x = read_verdaux_entry(aux_entry)?;
            if i == 0 {
                if ndx == VER_NDX_LOCAL || ndx == VER_NDX_GLOBAL {
                    return Err(ElfLoadError::OutOfBounds.into());
                }
                let name = bounded_cstr_bytes(buf, strtab_off, strtab_size, x.vda_name as usize)
                    .ok_or(ElfLoadError::OutOfBounds)?;
                defs.insert(ndx, name.to_string());
            }
            if x.vda_next == 0 { break; }
            let next_a = a.checked_add(x.vda_next as usize).ok_or(ElfLoadError::OutOfBounds)?;
            if next_a <= a { return Err(ElfLoadError::OutOfBounds.into()); }
            a = next_a;
        }
        if d.vd_next == 0 { break; }
        let next_cur = cur.checked_add(d.vd_next as usize).ok_or(ElfLoadError::OutOfBounds)?;
        if next_cur <= cur || next_cur >= buf.len()
            || buf.get(next_cur..next_cur.checked_add(std::mem::size_of::<ElfVerdef>())
                .ok_or(ElfLoadError::OutOfBounds)?).is_none() {
            return Err(ElfLoadError::OutOfBounds.into());
        }
        cur = next_cur;
    }
    Ok(defs)
}

fn parse_verneed_entries(
    buf: &[u8], verneed_off: usize, verneed_num: usize,
    strtab_off: usize, strtab_size: usize,
) -> Result<HashMap<u16, (String, String)>> {
    if verneed_num == 0 { return Ok(HashMap::new()); }
    if verneed_num > 256 { return Err(ElfLoadError::OutOfBounds.into()); }
    let mut versions = HashMap::new();
    let mut cur = verneed_off;
    for _ in 0..verneed_num {
        let entry = buf.get(cur..cur.checked_add(16).ok_or(ElfLoadError::OutOfBounds)?)
            .ok_or(ElfLoadError::OutOfBounds)?;
        let _vn_version = rd16(entry, 0)?;
        let vn_cnt = rd16(entry, 2)? as usize;
        let vn_file = rd32(entry, 4)? as usize;
        let vn_aux = rd32(entry, 8)? as usize;
        let vn_next = rd32(entry, 12)? as usize;
        if vn_cnt > 256 { return Err(ElfLoadError::OutOfBounds.into()); }
        if vn_cnt > 0 {
            let soname = bounded_cstr_bytes(buf, strtab_off, strtab_size, vn_file)
                .ok_or(ElfLoadError::OutOfBounds)?;
            let mut aux = cur.checked_add(vn_aux).ok_or(ElfLoadError::OutOfBounds)?;
            if vn_aux == 0 || aux <= cur {
                return Err(ElfLoadError::OutOfBounds.into());
            }
            for _ in 0..vn_cnt {
                let a = buf.get(aux..aux.checked_add(16).ok_or(ElfLoadError::OutOfBounds)?)
                    .ok_or(ElfLoadError::OutOfBounds)?;
                let _hash = rd32(a, 0)?;
                let _flags = rd16(a, 4)?;
                let other = rd16(a, 6)?;
                let name_off = rd32(a, 8)? as usize;
                let next = rd32(a, 12)? as usize;
                let version_name = bounded_cstr_bytes(buf, strtab_off, strtab_size, name_off)
                    .ok_or(ElfLoadError::OutOfBounds)?;
                versions.insert(other & VERSYM_VERSION_MASK,
                    (soname.to_string(), version_name.to_string()));
                if next == 0 { break; }
                let next_aux = aux.checked_add(next).ok_or(ElfLoadError::OutOfBounds)?;
                if next_aux <= aux { return Err(ElfLoadError::OutOfBounds.into()); }
                aux = next_aux;
            }
        }
        if vn_next == 0 { break; }
        let next_need = cur.checked_add(vn_next).ok_or(ElfLoadError::OutOfBounds)?;
        if next_need <= cur || next_need >= buf.len()
            || buf.get(next_need..next_need.checked_add(16).ok_or(ElfLoadError::OutOfBounds)?).is_none() {
            return Err(ElfLoadError::OutOfBounds.into());
        }
        cur = next_need;
    }
    Ok(versions)
}

/// 解析 GNU 符号版本表：DT_VERSYM 的 u16 数组 + DT_VERNEED/DT_VERNEEDNUM 链表
/// + DT_VERDEF/DT_VERDEFNUM 导出链表。所有指针先按 `[lo, hi)` 做边界校验；
/// 链表必须严格向高位前进，长度封顶，畸形 ELF 不会死循环或越界读。
fn parse_symbol_versions(
    versym: usize,
    verdef: usize,
    verdef_num: usize,
    verneed: usize,
    verneed_num: usize,
    sym_count: usize,
    strtab: usize,
    strtab_size: usize,
    lo: usize,
    hi: usize,
) -> Result<SymbolVersionTable> {
    if sym_count > 1_000_000 || hi <= lo { return Err(ElfLoadError::OutOfBounds.into()); }
    if versym < lo || versym >= hi || versym % 2 != 0 {
        return Err(ElfLoadError::OutOfBounds.into());
    }
    let span = hi - lo;
    let buf = unsafe { std::slice::from_raw_parts(lo as *const u8, span) };
    let versym_off = versym - lo;
    let versym_bytes = sym_count.checked_mul(2).ok_or(ElfLoadError::OutOfBounds)?;
    let versym_end = versym_off.checked_add(versym_bytes).ok_or(ElfLoadError::OutOfBounds)?;
    if versym_end > span { return Err(ElfLoadError::OutOfBounds.into()); }
    let versym_slice = unsafe {
        std::slice::from_raw_parts(versym as *const u16, sym_count)
    };
    let versym_vec = versym_slice.to_vec();

    if verdef_num > 256 || verneed_num > 256 {
        return Err(ElfLoadError::OutOfBounds.into());
    }
    if verdef_num > 0 && (verdef < lo || verdef >= hi) {
        return Err(ElfLoadError::OutOfBounds.into());
    }
    if verneed_num > 0 && (verneed < lo || verneed >= hi) {
        return Err(ElfLoadError::OutOfBounds.into());
    }
    let strtab_off = strtab.checked_sub(lo).ok_or(ElfLoadError::OutOfBounds)?;
    if strtab.checked_add(strtab_size).map_or(true, |e| e > hi) {
        return Err(ElfLoadError::OutOfBounds.into());
    }
    let definitions = if verdef_num > 0 {
        parse_verdef_table(buf, verdef - lo, verdef_num, strtab_off, strtab_size)?
    } else { HashMap::new() };
    let versions = if verneed_num > 0 {
        parse_verneed_entries(buf, verneed - lo, verneed_num, strtab_off, strtab_size)?
    } else { HashMap::new() };
    Ok(SymbolVersionTable { versym: versym_vec, versions, definitions })
}

/// 读符号表第 idx 项（已加载地址）。
unsafe fn read_sym(symtab: usize, syment: usize, idx: usize) -> Sym {
    let p = symtab + idx * syment;
    #[cfg(target_pointer_width = "64")]
    {
        let name_off = rd32(std::slice::from_raw_parts(p as *const u8, 24), 0).unwrap_or(0);
        let info = *(p as *const u8).add(4);
        let shndx = rd16(std::slice::from_raw_parts(p as *const u8, 24), 6).unwrap_or(0);
        let value = rd64(std::slice::from_raw_parts(p as *const u8, 24), 8).unwrap_or(0) as usize;
        Sym { name_off, value, bind: info >> 4, sym_type: info & 0x0f, shndx }
    }
    #[cfg(target_pointer_width = "32")]
    {
        let base = std::slice::from_raw_parts(p as *const u8, 16);
        let name_off = rd32(base, 0).unwrap_or(0);
        let value = rd32(base, 4).unwrap_or(0) as usize;
        let info = base[12];
        let shndx = rd16(base, 14).unwrap_or(0);
        Sym { name_off, value, bind: info >> 4, sym_type: info & 0x0f, shndx }
    }
}

/// ELF `.gnu.hash` 的标准哈希（与 bionic/linker 一致）。
fn gnu_hash(name: &[u8]) -> u32 {
    let mut h = 5381u32;
    for &c in name {
        h = h.wrapping_mul(33).wrapping_add(c as u32);
    }
    h
}
/// SysV ELF hash。
fn sysv_hash(name: &[u8]) -> u32 {
    let mut h = 0u32;
    for &c in name {
        h = (h << 4).wrapping_add(c as u32);
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

/// 用 GNU hash 查符号索引；命中 hash 后必须复核符号名字符串（防止 31-bit hash 碰撞）。
#[allow(dead_code)]
unsafe fn gnu_lookup(
    base: usize, name: &str, symtab: usize, syment: usize,
    strtab: usize, strtab_size: usize, sym_count: usize,
) -> Option<usize> {
    let p = std::slice::from_raw_parts(base as *const u8, 16);
    let nbuckets = rd32(p, 0).ok()? as usize;
    let symoffset = rd32(p, 4).ok()? as usize;
    let bloom_size = rd32(p, 8).ok()? as usize;
    let _bloom_shift = rd32(p, 12).ok()? as usize;
    if nbuckets == 0 || bloom_size == 0 {
        return None;
    }
    let word_size = if cfg!(target_pointer_width = "64") { 8 } else { 4 };
    let bloom = std::slice::from_raw_parts((base + 16) as *const usize, bloom_size);
    let buckets = std::slice::from_raw_parts(
        (base + 16 + bloom_size * word_size) as *const u32,
        nbuckets,
    );
    let h = gnu_hash(name.as_bytes());
    let bit = 1usize << (h % (word_size * 8) as u32);
    let bloom_idx = ((h / (word_size * 8) as u32) as usize) % bloom_size;
    if bloom[bloom_idx] & bit == 0 {
        return None;
    }
    let mut idx = *buckets.get((h as usize) % nbuckets)? as usize;
    if idx < symoffset || idx >= sym_count {
        return None;
    }
    let chains = (base + 16 + bloom_size * word_size + nbuckets * 4) as *const u32;
    loop {
        let chain = *chains.add(idx - symoffset);
        if (chain | 1) == (h | 1) {
            if idx >= sym_count {
                return None;
            }
            let s = read_sym(symtab, syment, idx);
            if s.shndx != 0 && bounded_cstr(strtab, strtab_size, s.name_off as usize) == Some(name) {
                return Some(idx);
            }
        }
        if chain & 1 != 0 {
            return None;
        }
        idx = idx.checked_add(1)?;
        if idx >= sym_count {
            return None;
        }
    }
}

/// 用 SysV hash 查符号索引。需要 symtab/strtab 才能比对链上每个符号的名字
/// （beta9 原版只走链不比对，永远返回 None）。运行时只用 bytes 版本；地址版仅供单测。
#[allow(dead_code)]
unsafe fn sysv_lookup(
    base: usize, name: &str, symtab: usize, syment: usize,
    strtab: usize, strtab_size: usize, sym_count: usize,
) -> Option<usize> {
    let p = std::slice::from_raw_parts(base as *const u8, 8);
    let nbucket = rd32(p, 0).ok()? as usize;
    let nchain = rd32(p, 4).ok()? as usize;
    if nbucket == 0 { return None; }
    let buckets = (base + 8) as *const u32;
    let chains = (base + 8 + nbucket * 4) as *const u32;
    let mut idx = *buckets.add((sysv_hash(name.as_bytes()) as usize) % nbucket) as usize;
    let mut guard = 0;
    while idx != 0 && idx < nchain && idx < sym_count && guard < nchain {
        guard += 1;
        let s = read_sym(symtab, syment, idx);
        if s.shndx != 0 && bounded_cstr(strtab, strtab_size, s.name_off as usize) == Some(name) {
            return Some(idx);
        }
        idx = *chains.add(idx) as usize;
    }
    None
}

// ---------------------------------------------------------------------------
// 已加载库：映射表 + 从磁盘ELF取符号（零 dlopen 加载目标库）
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct LoadedLib {
    soname: String,
    base: usize,
    path: String,
    /// 磁盘 ELF 字节 + 解析结果。首次查符号时才读盘，之后在同一次 `load()` 内复用
    /// （beta9 原版每查一个符号就把全部系统库重读重解析一遍，system_server 里
    /// 几百个符号 × 上百个库，会把注入拖到秒级以上）。
    parsed: std::cell::RefCell<Option<(Vec<u8>, Parsed)>>,
}

/// 解析 `/proc/self/maps`，只收 `offset == 00000000` 的 ELF 头映射。
///
/// 注意：`rest` 已经剥掉首列 `addr_range`，所以列索引是：
/// `[0]=perms [1]=offset [2]=dev [3]=inode [4..]=pathname`。
fn parse_maps_libs(txt: &str) -> Vec<LoadedLib> {
    let mut out: Vec<LoadedLib> = Vec::new();
    for line in txt.lines() {
        // 7ffff0000000-7ffff0021000 r--p 00000000 08:02 1234 /apex/com.android.runtime/lib64/bionic/libc.so
        let Some((addr_range, rest)) = line.split_once(' ') else { continue };
        let Some((start_s, _)) = addr_range.split_once('-') else { continue };
        let Ok(start) = usize::from_str_radix(start_s, 16) else { continue };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() < 5 { continue; }
        if fields[1] != "00000000" { continue; } // 只认 ELF 头那一页（fields[1] 是 offset）
        // 只收可读映射：`---p` 是 PROT_NONE 保护页，读它会 SIGSEGV。
        if !fields[0].starts_with('r') { continue; }
        let path = fields[4..].join(" ");
        if path.is_empty() || path.starts_with('[') || path.contains(" (deleted)") { continue; }
        // 只收 .so：.apk/.oat/.vdex/.jar 不是 ELF，整文件 fs::read 会卡顿甚至 OOM。
        if !path.ends_with(".so") { continue; }
        let soname = path.rsplit('/').next().unwrap_or("").to_string();
        if !out.iter().any(|l| l.soname == soname) {
            out.push(LoadedLib {
                soname, base: start, path,
                parsed: std::cell::RefCell::new(None),
            });
        }
    }
    out
}

fn loaded_libraries() -> Vec<LoadedLib> {
    match fs::read_to_string("/proc/self/maps") {
        Ok(txt) => parse_maps_libs(&txt),
        Err(_) => Vec::new(),
    }
}

/// 没有 hash 表时 dynsym 的安全上界：标准布局里 dynsym 紧挨在 dynstr 前面，
/// 用两者地址差 / 条目大小估符号数。估不出就按 0 处理，**不**再用
/// `strtab_size / syment`（那是字符串表字节数，会把扫描推出符号表读到别的页）。
fn dynsym_count_bounded(p: &Parsed) -> usize {
    let n = p.strtab_vaddr.checked_sub(p.symtab_vaddr).unwrap_or(0) / p.syment.max(1);
    n.min(200_000)
}

/// 从系统库的磁盘 ELF 里按名字找符号（不 dlopen、不注册到 linker）。
/// `PT_LOAD` 的最小页对齐 vaddr。`/proc/self/maps` 给出的是最早一段的映射起点，
/// 而 `load_bias = 映射起点 - min_vaddr`；直接把 maps 起点当 bias 会让
/// `min_vaddr != 0` 的库全部符号地址偏移。
fn min_load_vaddr(parsed: &Parsed) -> usize {
    let ps = page_size();
    parsed.segments.iter()
        .filter(|s| s.memsz > 0)
        .map(|s| align_down(s.vaddr, ps))
        .min()
        .unwrap_or(0)
}

/// PT_GNU_RELRO 的收口区间。默认向上取整到页边界；但若 `relro_end` 与后续
/// PF_W 可写数据共享同一页，宁可把尾页留在可写状态，也不能把 `.data` 锁成只读。
/// 切到 `align_down` 后若区间退化，返回 `None`（不做 RELRO），安全优先。
fn relro_bounds(relro: Option<Segment>, loads: &[Segment], bias: usize, ps: usize) -> Option<(usize, usize)> {
    let s = relro?;
    let start = align_down(s.vaddr, ps);
    let raw_end = s.vaddr.saturating_add(s.memsz);
    let mut end = align_up(raw_end, ps);
    if raw_end % ps != 0 {
        let tail_end = end;
        let writable_in_tail = loads.iter().any(|w| {
            if w.flags & PF_W == 0 || w.memsz == 0 {
                return false;
            }
            let w_end = w.vaddr.saturating_add(w.memsz.max(w.filesz));
            w.vaddr < tail_end && w_end > raw_end
        });
        if writable_in_tail {
            end = align_down(raw_end, ps);
        }
    }
    if end <= start {
        return None;
    }
    Some((bias + start, bias + end))
}

/// v0.5.4：返回可安全擦除 ELF 头魔数的运行时地址。
///
/// 只接受 `vaddr == 0`、可容纳完整 ELF 头、且非 PF_X 的首个 PT_LOAD；
/// 头区间与动态链接元数据任一重叠时直接跳过，宁可留魔数也不破坏重定位/异常展开。
fn safe_private_elf_header_addr(parsed: &Parsed, loads: &[Segment], bias: usize, ptr_sz: usize) -> Option<usize> {
    let ehdr_size = if ptr_sz == 8 { 64 } else { 52 };
    let _ = loads.iter().find(|s| {
        s.vaddr == 0
            && s.filesz >= ehdr_size
            && s.memsz >= ehdr_size
            && s.flags & PF_X == 0
    })?;
    let overlaps = |vaddr: usize, size: usize| -> bool {
        size > 0 && vaddr < ehdr_size && vaddr.saturating_add(size) > 0
    };
    if (parsed.syment > 0 && overlaps(parsed.symtab_vaddr, parsed.syment))
        || (parsed.strtab_size > 0 && overlaps(parsed.strtab_vaddr, parsed.strtab_size))
        || (parsed.dynamic_size > 0 && overlaps(parsed.dynamic_vaddr, parsed.dynamic_size))
        || parsed.relr.map_or(false, |v| overlaps(v, parsed.relr_sz))
        || parsed.android_relr.map_or(false, |v| overlaps(v, parsed.android_relr_sz))
        || parsed.android_rel.map_or(false, |v| overlaps(v, parsed.android_rel_sz))
        || parsed.eh_frame_hdr.map_or(false, |(v, n)| overlaps(v, n))
        || parsed.exidx.map_or(false, |(v, n)| overlaps(v, n))
    {
        return None;
    }
    Some(bias)
}

/// 按平台 ABI 调一个 IFUNC resolver。AArch64 Android 30+ 必须传两个参数：
/// `getauxval(AT_HWCAP) | (1 << 62)` 与 `__ifunc_arg_t { size, hwcap, hwcap2 }`。
unsafe fn call_ifunc_resolver(resolver: usize) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        #[repr(C)]
        struct IfuncArg { size: usize, hwcap: usize, hwcap2: usize }
        let arg = IfuncArg {
            size: std::mem::size_of::<IfuncArg>(),
            hwcap: libc::getauxval(libc::AT_HWCAP) as usize,
            hwcap2: libc::getauxval(libc::AT_HWCAP2) as usize,
        };
        let f: extern "C" fn(u64, *const IfuncArg) -> usize = std::mem::transmute(resolver);
        let hwcap = (arg.hwcap as u64) | (1u64 << 62);
        let r = f(hwcap, &arg);
        if r != 0 { return Some(r); }
    }
    let _ = resolver;
    None
}

/// 在 PF_X 段 RX + clear_cache 完成后，按入队顺序执行 deferred IFUNC。
/// `valid` 由调用方提供，确认 target 落在本次映射区间且指针对齐。
fn apply_deferred_ifuncs<F, G>(deferred: &[DeferredIfunc], valid: G, mut resolve: F) -> Result<()>
where
    F: FnMut(usize) -> Option<usize>,
    G: Fn(usize) -> bool,
{
    for d in deferred {
        if !valid(d.target) {
            return Err(ElfLoadError::RelocOutOfBounds.into());
        }
        let resolved = resolve(d.resolver).ok_or_else(|| {
            ElfLoadError::MissingSymbol(format!("IFUNC resolver 0x{:x}", d.resolver))
        })?;
        let value = (resolved as isize).wrapping_add(d.addend) as usize;
        unsafe { *(d.target as *mut usize) = value; }
    }
    Ok(())
}

/// `STT_GNU_IFUNC` 不能把 resolver 地址直接填进 GOT：先试 dlsym（bionic 会返回
/// 目标实现地址），dlsym 拿不到再按平台 ABI 调 resolver。
unsafe fn ifunc_addr(name: &str, resolver: usize) -> Option<usize> {
    if let Ok(c_name) = CString::new(name) {
        let p = libc::dlsym(libc::RTLD_DEFAULT, c_name.as_ptr());
        if !p.is_null() {
            return Some(p as usize);
        }
    }
    call_ifunc_resolver(resolver)
}

/// 把 ELF 虚拟地址映射到磁盘文件偏移；只接受落在某个 PT_LOAD 的 `filesz` 内。
fn vaddr_to_file_offset(parsed: &Parsed, vaddr: usize, len: usize) -> Option<usize> {
    for s in &parsed.segments {
        let seg_end = s.vaddr.saturating_add(s.filesz);
        if vaddr >= s.vaddr && vaddr.checked_add(len)? <= seg_end {
            return s.offset.checked_add(vaddr - s.vaddr);
        }
    }
    None
}

/// 在已经读入内存的 ELF 字节切片里取 C 字符串；不调用裸 C 字符串解引用，不触发 strlen。
fn slice_cstr<'a>(
    bytes: &'a [u8], strtab_off: usize, strtab_sz: usize, name_off: usize,
) -> Option<&'a str> {
    let end = strtab_off.checked_add(strtab_sz)?;
    let table = bytes.get(strtab_off..end)?;
    let tail = table.get(name_off..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&tail[..nul]).ok()
}

fn read_sym_bytes(bytes: &[u8], symtab_off: usize, syment: usize, idx: usize) -> Option<Sym> {
    if syment == 0 { return None; }
    let base = symtab_off.checked_add(idx.checked_mul(syment)?)?;
    let b = bytes.get(base..base.checked_add(syment)?)?;
    #[cfg(target_pointer_width = "64")]
    {
        if b.len() < 24 { return None; }
        let name_off = rd32(b, 0).ok()?;
        let info = *b.get(4)?;
        let shndx = rd16(b, 6).ok()?;
        let value = rd64(b, 8).ok()? as usize;
        Some(Sym { name_off, value, bind: info >> 4, sym_type: info & 0x0f, shndx })
    }
    #[cfg(target_pointer_width = "32")]
    {
        if b.len() < 16 { return None; }
        let name_off = rd32(b, 0).ok()?;
        let value = rd32(b, 4).ok()? as usize;
        let info = *b.get(12)?;
        let shndx = rd16(b, 14).ok()?;
        Some(Sym { name_off, value, bind: info >> 4, sym_type: info & 0x0f, shndx })
    }
}

/// GNU hash 的纯字节版：所有表项都从 `bytes` 取，索引/链长受 bytes.len() 约束。
fn gnu_lookup_bytes(
    bytes: &[u8], gnu_off: usize, name: &str, symtab_off: usize, syment: usize,
    strtab_off: usize, strtab_sz: usize,
) -> Option<usize> {
    let hdr = bytes.get(gnu_off..gnu_off.checked_add(16)?)?;
    let nbuckets = rd32(hdr, 0).ok()? as usize;
    let symoffset = rd32(hdr, 4).ok()? as usize;
    let bloom_size = rd32(hdr, 8).ok()? as usize;
    if nbuckets == 0 || bloom_size == 0 { return None; }
    let word_size = if cfg!(target_pointer_width = "64") { 8 } else { 4 };
    let bloom_off = gnu_off.checked_add(16)?;
    let buckets_off = bloom_off.checked_add(bloom_size.checked_mul(word_size)?)?;
    let buckets = bytes.get(buckets_off..buckets_off.checked_add(nbuckets.checked_mul(4)?)?)?;
    let h = gnu_hash(name.as_bytes());
    let bit = 1usize << (h % (word_size * 8) as u32);
    let bloom_idx = ((h / (word_size * 8) as u32) as usize) % bloom_size;
    let bloom_word_off = bloom_off.checked_add(bloom_idx.checked_mul(word_size)?)?;
    let bloom_word = if word_size == 8 {
        rd64(bytes, bloom_word_off).ok()?
    } else {
        rd32(bytes, bloom_word_off).ok()? as u64
    } as usize;
    if bloom_word & bit == 0 { return None; }
    let bucket_idx = (h as usize) % nbuckets;
    let mut idx = rd32(buckets, bucket_idx.checked_mul(4)?).ok()? as usize;
    if idx < symoffset || idx == 0 { return None; }
    let chains_off = buckets_off.checked_add(nbuckets.checked_mul(4)?)?;
    let max_chain = (bytes.len() / 4).min(1_000_000);
    for _ in 0..max_chain {
        let chain_off = chains_off.checked_add((idx - symoffset).checked_mul(4)?)?;
        let chain = rd32(bytes, chain_off).ok()?;
        if (chain | 1) == (h | 1) {
            let s = read_sym_bytes(bytes, symtab_off, syment, idx)?;
            if s.shndx != 0 {
                if let Some(n) = slice_cstr(bytes, strtab_off, strtab_sz, s.name_off as usize) {
                    if n == name { return Some(idx); }
                }
            }
        }
        if chain & 1 != 0 { return None; }
        idx = idx.checked_add(1)?;
    }
    None
}

/// SysV hash 的纯字节版。
fn sysv_lookup_bytes(
    bytes: &[u8], sysv_off: usize, name: &str, symtab_off: usize, syment: usize,
    strtab_off: usize, strtab_sz: usize,
) -> Option<usize> {
    let hdr = bytes.get(sysv_off..sysv_off.checked_add(8)?)?;
    let nbucket = rd32(hdr, 0).ok()? as usize;
    let nchain = rd32(hdr, 4).ok()? as usize;
    if nbucket == 0 || nchain == 0 { return None; }
    let buckets_off = sysv_off.checked_add(8)?;
    let buckets = bytes.get(buckets_off..buckets_off.checked_add(nbucket.checked_mul(4)?)?)?;
    let chains_off = buckets_off.checked_add(nbucket.checked_mul(4)?)?;
    let max_chain = nchain.min(bytes.len() / 4).min(1_000_000);
    let mut idx = rd32(buckets, (sysv_hash(name.as_bytes()) as usize % nbucket).checked_mul(4)?).ok()? as usize;
    let mut guard = 0usize;
    while idx != 0 && idx < nchain && guard < max_chain {
        let chain_off = chains_off.checked_add(idx.checked_mul(4)?)?;
        let chain = rd32(bytes, chain_off).ok()? as usize;
        let s = read_sym_bytes(bytes, symtab_off, syment, idx)?;
        if s.shndx != 0 {
            if let Some(n) = slice_cstr(bytes, strtab_off, strtab_sz, s.name_off as usize) {
                if n == name { return Some(idx); }
            }
        }
        idx = chain;
        guard += 1;
    }
    None
}

/// 从磁盘字节切片解析符号；返回 `(st_value, st_type)`，不返回进程内绝对地址。
/// `want_ver` 为 Some 时只接受 DT_VERDEF 中同名版本；None 时跳过隐藏历史版本。
fn find_symbol_in_elf_bytes(
    bytes: &[u8], parsed: &Parsed, name: &str, want_ver: Option<&str>,
) -> Option<(usize, u8)> {
    if parsed.syment == 0 { return None; }
    let symtab_off = vaddr_to_file_offset(parsed, parsed.symtab_vaddr, parsed.syment)?;
    let strtab_off = vaddr_to_file_offset(parsed, parsed.strtab_vaddr, parsed.strtab_size)?;

    let defs = if want_ver.is_some() {
        let vd = vaddr_to_file_offset(parsed, parsed.verdef_vaddr?, 20)?;
        Some(SymbolVersionTable {
            versym: Vec::new(),
            versions: HashMap::new(),
            definitions: parse_verdef_table(bytes, vd, parsed.verdef_num,
                strtab_off, parsed.strtab_size).ok()?,
        })
    } else {
        None
    };
    let version_ok = |idx: usize| -> bool {
        let Some(versym_vaddr) = parsed.versym_vaddr else {
            return want_ver.is_none();
        };
        let Some(vs_off) = vaddr_to_file_offset(parsed, versym_vaddr,
            idx.checked_add(1).and_then(|n| n.checked_mul(2)).unwrap_or(usize::MAX)) else {
            return false;
        };
        let Some(off) = idx.checked_mul(2).and_then(|x| vs_off.checked_add(x)) else {
            return false;
        };
        let Some(raw) = rd16(bytes, off).ok() else { return false; };
        match want_ver {
            Some(want) => defs.as_ref()
                .and_then(|d| d.definitions.get(&(raw & VERSYM_VERSION_MASK)))
                .map(|got| got == want)
                .unwrap_or(false),
            None => (raw & VERSYM_HIDDEN) == 0,
        }
    };
    let candidate_ok = |idx: usize| -> Option<(usize, u8)> {
        let s = read_sym_bytes(bytes, symtab_off, parsed.syment, idx)?;
        if s.shndx == 0 || s.value == 0 || !version_ok(idx) { return None; }
        let n = slice_cstr(bytes, strtab_off, parsed.strtab_size, s.name_off as usize)?;
        if n == name { Some((s.value, s.sym_type)) } else { None }
    };

    let idx = parsed.gnu_hash
        .and_then(|h| {
            let off = vaddr_to_file_offset(parsed, h, 16)?;
            gnu_lookup_bytes(bytes, off, name, symtab_off, parsed.syment, strtab_off, parsed.strtab_size)
        })
        .or_else(|| parsed.sysv_hash.and_then(|h| {
            let off = vaddr_to_file_offset(parsed, h, 8)?;
            sysv_lookup_bytes(bytes, off, name, symtab_off, parsed.syment, strtab_off, parsed.strtab_size)
        }));
    if let Some(i) = idx {
        if let Some(hit) = candidate_ok(i) {
            return Some(hit);
        }
    }

    // hash 只给一个候选；同名默认/隐藏版本、或候选版本不匹配时必须线性兜底。
    // 无 hash 的老库也走这里；上界仍由实际文件长度约束。
    let max_file = bytes.len().saturating_sub(symtab_off) / parsed.syment;
    let count = dynsym_count_bounded(parsed).max(1).min(max_file).min(200_000);
    for i in 1..count {
        if let Some(hit) = candidate_ok(i) {
            return Some(hit);
        }
    }
    // 有 hash 时 dynsym_count_bounded 可能因 dynstr 在 dynsym 之前而估成 0。
    if parsed.gnu_hash.is_some() || parsed.sysv_hash.is_some() {
        let count = max_file.min(200_000);
        for i in 1..count {
            if let Some(hit) = candidate_ok(i) {
                return Some(hit);
            }
        }
    }
    None
}

unsafe fn scan_library_symbol(
    lib: &LoadedLib, name: &str, want_ver: Option<&str>,
) -> Option<(usize, bool)> {
    // 读不到 / 解析失败的库跳过即可；beta9 原版在这里用 `?`，一个库不可读
    // 就让整个符号查找失败，白白回退到系统 linker。
    if lib.parsed.borrow().is_none() {
        let got = fs::read(&lib.path).ok()
            .and_then(|b| parse_elf(&b).ok().map(|p| (b, p)));
        *lib.parsed.borrow_mut() = got;
    }
    let borrow = lib.parsed.borrow();
    let (bytes, parsed) = borrow.as_ref()?;
    let bias = lib.base.wrapping_sub(min_load_vaddr(parsed));
    let (value, sym_type) = find_symbol_in_elf_bytes(bytes, parsed, name, want_ver)?;
    let addr = bias.wrapping_add(value);
    if sym_type == 10 /* STT_GNU_IFUNC */ {
        ifunc_addr(name, addr).map(|a| (a, true))
    } else {
        Some((addr, true))
    }
}

unsafe fn external_symbol(
    libs: &[LoadedLib],
    name: &str,
    preferred_soname: Option<&str>,
    want_ver: Option<&str>,
) -> Option<(usize, bool)> {
    if let Some(preferred) = preferred_soname {
        for lib in libs.iter().filter(|l| l.soname == preferred) {
            if let Some(hit) = scan_library_symbol(lib, name, want_ver) {
                return Some(hit);
            }
        }
    }
    for lib in libs {
        if preferred_soname == Some(lib.soname.as_str()) {
            continue;
        }
        if let Some(hit) = scan_library_symbol(lib, name, want_ver) {
            return Some(hit);
        }
    }
    None
}

/// 仅接受无路径、非自身的 soname；`liblsposed*.so` 绝不能由系统 linker 再拉一次。
fn version_soname_is_safe(soname: &str) -> bool {
    !soname.is_empty()
        && !soname.contains('/')
        && !soname.starts_with("liblsposed")
}

/// 拆分 `sym@@VER` 或 `sym@VER`；无 `@` 时返回 `(name, None)`。
fn split_versioned_symbol(raw: &str) -> (&str, Option<&str>) {
    if let Some((base, ver)) = raw.split_once("@@") {
        (base, if ver.is_empty() { None } else { Some(ver) })
    } else if let Some((base, ver)) = raw.split_once('@') {
        (base, if ver.is_empty() { None } else { Some(ver) })
    } else {
        (raw, None)
    }
}

/// 按 DT_VERNEED 指定的 soname/版本做精确查找。
/// 优先动态探测宿主 `dlvsym`；没有则在已加载库的同名 ELF 上做版本精确扫描。
/// `dlopen` 始终带 RTLD_NOLOAD，绝不为依赖创建新映射；`liblsposed*` 也绝不交给系统 linker。
unsafe fn versioned_dlsym(
    soname: &str, name: &str, want_ver: Option<&str>, libs: &[LoadedLib],
) -> Option<usize> {
    if !version_soname_is_safe(soname) { return None; }
    let (base_name, inline_ver) = split_versioned_symbol(name);
    let effective_ver = want_ver.or(inline_ver);
    let c_soname = CString::new(soname).ok()?;
    let c_name = CString::new(base_name).ok()?;
    let h = libc::dlopen(c_soname.as_ptr(), RTLD_NOLOAD | libc::RTLD_LAZY);
    if !h.is_null() {
        if let Some(ver) = effective_ver {
            let dlvsym = libc::dlsym(libc::RTLD_DEFAULT, b"dlvsym\0".as_ptr() as *const libc::c_char);
            if !dlvsym.is_null() {
                let f: unsafe extern "C" fn(*mut c_void, *const libc::c_char, *const libc::c_char) -> *mut c_void =
                    std::mem::transmute(dlvsym);
                if let Ok(cv) = CString::new(ver) {
                    let p = f(h, c_name.as_ptr(), cv.as_ptr());
                    if !p.is_null() {
                        libc::dlclose(h);
                        return Some(p as usize);
                    }
                }
            }
        }
    }
    let mut saw_version_section = false;
    for lib in libs.iter().filter(|l| l.soname == soname) {
        if let Some((addr, _)) = scan_library_symbol(lib, base_name, effective_ver) {
            if !h.is_null() { libc::dlclose(h); }
            return Some(addr);
        }
        // scan_library_symbol 首次调用才会填充 lib.parsed；必须等它返回 None 后再读，
        // 否则首次未缓存的 LoadedLib 会被误判为“无版本段”，错误回退默认 dlsym。
        if effective_ver.is_some() {
            let parsed_has_version = {
                let borrow = lib.parsed.borrow();
                borrow.as_ref().map(|(_, p)| {
                    p.verdef_vaddr.is_some() || p.verneed_vaddr.is_some() || p.versym_vaddr.is_some()
                }).unwrap_or(false)
            };
            saw_version_section |= parsed_has_version;
        }
    }
    // 目标库明确有 VERDEF 但查不到精确版本时，不能退回无版本 dlsym 命中错误默认符号。
    if effective_ver.is_some() && saw_version_section {
        if !h.is_null() { libc::dlclose(h); }
        return None;
    }
    let p = if h.is_null() { ptr::null_mut() } else { libc::dlsym(h, c_name.as_ptr()) };
    if !h.is_null() { libc::dlclose(h); }
    if p.is_null() { None } else { Some(p as usize) }
}

// ---------------------------------------------------------------------------
// 加载句柄
// ---------------------------------------------------------------------------

pub struct CustomLibraryHandle {
    base: usize,
    total_size: usize,
    symbols: HashMap<String, usize>,
    /// 默认导出符号的版本名；None 表示无版本段/未版本化。
    symbol_versions: HashMap<String, Option<String>>,
    /// 隐藏历史版本标记；同名默认版本存在时以默认为准。
    symbol_hidden: HashMap<String, bool>,
    fini: Vec<usize>,
}

unsafe impl Send for CustomLibraryHandle {}
unsafe impl Sync for CustomLibraryHandle {}

impl CustomLibraryHandle {
    pub fn find_symbol(&self, name: &str) -> Option<*const c_void> {
        self.find_symbol_versioned(name, None)
    }

    /// 版本感知查找：None 取默认；Some 要求 `symbol_versions` 精确匹配且非隐藏。
    pub fn find_symbol_versioned(&self, name: &str, want_ver: Option<&str>) -> Option<*const c_void> {
        if self.symbol_hidden.get(name).copied().unwrap_or(false) { return None; }
        let addr = *self.symbols.get(name)?;
        match want_ver {
            None => Some(addr as *const c_void),
            Some(want) => self.symbol_versions.get(name)
                .and_then(|v| v.as_deref())
                .filter(|got| *got == want)
                .map(|_| addr as *const c_void),
        }
    }


    /// 逆序 fini + 解除映射。
    pub unsafe fn unload(self) {
        unregister_private_module(self.base);
        finalize_module_range(self.base, self.base + self.total_size);
        for &f in self.fini.iter().rev() {
            let call: extern "C" fn() = std::mem::transmute(f);
            call();
        }
        libc::munmap(self.base as *mut c_void, self.total_size);
    }
}

/// 参与映射的 PT_LOAD 集合 + 对齐校验（纯函数，便于单测）。
/// 保留**全部** `p_memsz > 0` 的 PT_LOAD，包括只读的第一个段。
fn select_loads(parsed: &Parsed, ps: usize) -> Result<Vec<Segment>> {
    let loads: Vec<Segment> = parsed.segments.iter().copied().filter(|s| s.memsz > 0).collect();
    if loads.is_empty() {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    for s in &loads {
        if s.align > 1 && (s.align & (s.align - 1)) != 0 {
            return Err(ElfLoadError::InvalidHeader.into());
        }
        // 按页把文件内容映射到 vaddr 的前提：offset ≡ vaddr (mod page)。4K 对齐的库
        // 跑在 16K 页设备上不满足，硬映射会把代码段错位 4K/8K/12K。
        if (s.offset ^ s.vaddr) & (ps - 1) != 0 {
            return Err(ElfLoadError::MisalignedSegment.into());
        }
    }
    Ok(loads)
}

/// SLEB128 解码（DT_ANDROID_REL[A] 的 APS2 流用它编码偏移/信息/加数）。
fn decode_sleb128(data: &[u8], pos: &mut usize) -> Result<isize> {
    // 用 i128 累积再收窄，避免恶意长编码把 `1isize << shift` 移出位宽触发 panic。
    let mut value: i128 = 0;
    let mut shift = 0u32;
    loop {
        let b = *data.get(*pos).ok_or(ElfLoadError::OutOfBounds)?;
        *pos += 1;
        if shift >= 128 { return Err(ElfLoadError::InvalidHeader.into()); }
        value |= ((b & 0x7f) as i128) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            if shift < 128 && b & 0x40 != 0 {
                value |= -1i128 << shift;
            }
            if value < isize::MIN as i128 || value > isize::MAX as i128 {
                return Err(ElfLoadError::InvalidHeader.into());
            }
            return Ok(value as isize);
        }
        if shift >= 128 { return Err(ElfLoadError::InvalidHeader.into()); }
    }
}

const APS2_GROUPED_BY_INFO: u64 = 1 << 0;
const APS2_GROUPED_BY_OFFSET_DELTA: u64 = 1 << 1;
const APS2_GROUPED_BY_ADDEND: u64 = 1 << 2;
const APS2_GROUP_HAS_ADDEND: u64 = 1 << 3;

/// 解析标准 `APS2`（`DT_ANDROID_REL[A]`）分组流，并逐条交给 `apply`。
///
/// 格式：`APS2` → num_relocs(SLEB) → initial_offset(SLEB)，随后每组：
/// group_size(SLEB) → group_flags(SLEB) → [共享 info] → [共享 offset_delta]
/// → [共享 addend]，组内再按未分组的字段逐条读取。
fn decode_android_relocs<F>(
    data: &[u8],
    is_rela: bool,
    ptr_sz: usize,
    mut apply: F,
) -> Result<()>
where
    F: FnMut(usize, usize, u32, Option<isize>) -> Result<()>,
{
    if data.len() < 4 || &data[0..4] != b"APS2" {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    let mut pos = 4usize;
    let num_relocs = decode_sleb128(data, &mut pos)?;
    if num_relocs < 0 || num_relocs as usize > 1_000_000 {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    let num_relocs = num_relocs as usize;
    let initial = decode_sleb128(data, &mut pos)?;
    if initial < 0 || initial as i128 > usize::MAX as i128 {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    let mut offset: i128 = initial as i128;
    let mut addend: i128 = 0;
    let mut done = 0usize;

    while done < num_relocs {
        if pos >= data.len() { return Err(ElfLoadError::InvalidHeader.into()); }
        let group_size = decode_sleb128(data, &mut pos)?;
        if group_size <= 0 || group_size as usize > num_relocs - done {
            return Err(ElfLoadError::InvalidHeader.into());
        }
        let group_size = group_size as usize;
        let flags = decode_sleb128(data, &mut pos)?;
        if flags < 0 || (flags as u64) & !0xf != 0 {
            return Err(ElfLoadError::InvalidHeader.into());
        }
        let flags = flags as u64;
        // AOSP：DT_ANDROID_REL 明确禁止 addend 相关 flag；DT_ANDROID_RELA 允许
        // 整组省略 HAS_ADDEND（GLOB_DAT/ABS64 等零加数组），此时本组 addend=0。
        if !is_rela && flags & (APS2_GROUPED_BY_ADDEND | APS2_GROUP_HAS_ADDEND) != 0 {
            return Err(ElfLoadError::InvalidHeader.into());
        }
        if flags & APS2_GROUPED_BY_ADDEND != 0 && flags & APS2_GROUP_HAS_ADDEND == 0 {
            return Err(ElfLoadError::InvalidHeader.into());
        }
        let has_addend = is_rela && flags & APS2_GROUP_HAS_ADDEND != 0;
        if is_rela && !has_addend {
            // 本组没有 HAS_ADDEND：按 AOSP 语义把差分状态归零，不读字段。
            addend = 0;
        }

        let shared_info = if flags & APS2_GROUPED_BY_INFO != 0 {
            decode_sleb128(data, &mut pos)?
        } else { 0 };
        let shared_delta = if flags & APS2_GROUPED_BY_OFFSET_DELTA != 0 {
            decode_sleb128(data, &mut pos)?
        } else { 0 };
        let shared_addend = if has_addend && flags & APS2_GROUPED_BY_ADDEND != 0 {
            let delta = decode_sleb128(data, &mut pos)?;
            addend = addend.checked_add(delta as i128)
                .ok_or(ElfLoadError::RelocOutOfBounds)?;
            if addend < isize::MIN as i128 || addend > isize::MAX as i128 {
                return Err(ElfLoadError::InvalidHeader.into());
            }
            Some(addend as isize)
        } else { None };

        for _ in 0..group_size {
            let delta = if flags & APS2_GROUPED_BY_OFFSET_DELTA != 0 {
                shared_delta
            } else {
                decode_sleb128(data, &mut pos)?
            };
            offset = offset.checked_add(delta as i128)
                .ok_or(ElfLoadError::RelocOutOfBounds)?;
            if offset < 0 || offset > usize::MAX as i128 {
                return Err(ElfLoadError::RelocOutOfBounds.into());
            }
            let info = if flags & APS2_GROUPED_BY_INFO != 0 {
                shared_info
            } else {
                decode_sleb128(data, &mut pos)?
            };
            // SLEB 解出的 info 可能为负；按目标字宽截断成无符号 r_info 位型。
            let info_bits = if ptr_sz == 8 { info as u64 } else { (info as u32) as u64 };
            let sym_idx = (info_bits >> reloc::SYM_INDEX_SHIFT) as usize;
            let typ = (info_bits & reloc::TYPE_MASK) as u32;
            let addend_val = if is_rela {
                if has_addend {
                    if flags & APS2_GROUPED_BY_ADDEND != 0 {
                        shared_addend
                    } else {
                        let delta = decode_sleb128(data, &mut pos)?;
                        addend = addend.checked_add(delta as i128)
                            .ok_or(ElfLoadError::RelocOutOfBounds)?;
                        if addend < isize::MIN as i128 || addend > isize::MAX as i128 {
                            return Err(ElfLoadError::InvalidHeader.into());
                        }
                        Some(addend as isize)
                    }
                } else { Some(0) }
            } else { None };
            apply(offset as usize, sym_idx, typ, addend_val)?;
            done += 1;
        }
    }
    if done != num_relocs {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    // 允许节尾 0 对齐填充，但拒绝夹带非零数据，防止解析长度与计数不一致。
    while pos < data.len() {
        if data[pos] != 0 { return Err(ElfLoadError::InvalidHeader.into()); }
        pos += 1;
    }
    Ok(())
}

/// v0.5.5：进入 RELR 解码前先校验元数据，避免 `sz` 非指针宽度倍数时静默截断，
/// 也避免非标准 `ent` 被当成默认宽度解释。空表直接跳过。
fn validate_relr_layout(table_sz: usize, ent: usize, ptr_sz: usize) -> Result<()> {
    if table_sz == 0 { return Ok(()); }
    if (ent != 0 && ent != ptr_sz) || table_sz % ptr_sz != 0 {
        return Err(ElfLoadError::RelocOutOfBounds.into());
    }
    Ok(())
}

/// 执行一张 RELR 表。RELR 与 Android RELR 共用此实现；所有 entry/cursor 偏移都做
/// checked 校验，任何越界都返回 RelocOutOfBounds，交给 Guard munmap。
fn apply_relr_table<F>(
    bias: usize, table_vaddr: usize, table_sz: usize, ent: usize,
    ptr_sz: usize, in_range: F,
) -> Result<()>
where
    F: Fn(usize, usize) -> bool,
{
    let ent = if ent == 0 { ptr_sz } else { ent };
    if ent != ptr_sz { return Err(ElfLoadError::InvalidHeader.into()); }
    let table = bias.checked_add(table_vaddr).ok_or(ElfLoadError::RelocOutOfBounds)?;
    if !in_range(table, table_sz) {
        return Err(ElfLoadError::RelocOutOfBounds.into());
    }
    let n = table_sz / ent;
    let mut cursor: usize = 0;
    for i in 0..n {
        let entry_addr = table.checked_add(i.checked_mul(ptr_sz).ok_or(ElfLoadError::RelocOutOfBounds)?)
            .ok_or(ElfLoadError::RelocOutOfBounds)?;
        let entry = unsafe { *(entry_addr as *const usize) };
        if entry & 1 == 0 {
            cursor = entry;
            let target = bias.checked_add(cursor).ok_or(ElfLoadError::RelocOutOfBounds)?;
            if !in_range(target, ptr_sz) {
                return Err(ElfLoadError::RelocOutOfBounds.into());
            }
            let p = target as *mut usize;
            unsafe { *p = (*p).wrapping_add(bias); }
            cursor = cursor.checked_add(ptr_sz).ok_or(ElfLoadError::RelocOutOfBounds)?;
        } else {
            let mut bits = entry >> 1;
            let mut j = 0usize;
            while bits != 0 {
                if bits & 1 != 0 {
                    let off = cursor.checked_add(
                        j.checked_mul(ptr_sz).ok_or(ElfLoadError::RelocOutOfBounds)?
                    ).ok_or(ElfLoadError::RelocOutOfBounds)?;
                    let target = bias.checked_add(off).ok_or(ElfLoadError::RelocOutOfBounds)?;
                    if !in_range(target, ptr_sz) {
                        return Err(ElfLoadError::RelocOutOfBounds.into());
                    }
                    let p = target as *mut usize;
                    unsafe { *p = (*p).wrapping_add(bias); }
                }
                bits >>= 1;
                j += 1;
            }
            cursor = cursor.checked_add(
                (ptr_sz * 8 - 1).checked_mul(ptr_sz).ok_or(ElfLoadError::RelocOutOfBounds)?
            ).ok_or(ElfLoadError::RelocOutOfBounds)?;
        }
    }
    Ok(())
}

/// 只有“纯可执行、非可写、无文件尾部空洞、且不与其他 PT_LOAD 共享页”的
/// 独立 PF_X 段才允许用文件背书映射；其余段继续走匿名整块预留。
fn can_file_back_exec_segment(seg: &Segment, loads: &[Segment], ps: usize) -> bool {
    if seg.flags & PF_X == 0 || seg.flags & PF_W != 0 {
        return false;
    }
    if seg.memsz == 0 || seg.memsz > seg.filesz {
        return false;
    }
    let start = align_down(seg.vaddr, ps);
    let end = match seg.vaddr.checked_add(seg.memsz.max(seg.filesz)) {
        Some(v) => align_up(v, ps),
        None => return false,
    };
    if start >= end {
        return false;
    }
    let self_ptr = seg as *const Segment;
    for other in loads {
        if other as *const Segment == self_ptr {
            continue;
        }
        if other.memsz == 0 && other.filesz == 0 {
            continue;
        }
        let other_start = align_down(other.vaddr, ps);
        let other_end = match other.vaddr.checked_add(other.memsz.max(other.filesz)) {
            Some(v) => align_up(v, ps),
            None => return false,
        };
        if start < other_end && other_start < end {
            return false;
        }
    }
    true
}

/// 创建空名密封 memfd，写入完整 ELF bytes，并截到整页。
/// `MFD_CLOEXEC` 保证 exec 子进程不会继承；密封失败只在老内核上降级。
fn create_sealed_exec_memfd(bytes: &[u8], ps: usize) -> Result<OwnedFd> {
    if bytes.is_empty() || ps == 0 {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    let raw = unsafe {
        libc::syscall(libc::SYS_memfd_create, ::common::memfd::MEMFD_NAME_C.as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
    } as libc::c_int;
    if raw < 0 {
        return Err(ElfLoadError::MapFailed(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)).into());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut written = 0usize;
    while written < bytes.len() {
        let n = unsafe {
            libc::write(fd.as_raw_fd(), bytes[written..].as_ptr() as *const c_void,
                bytes.len() - written)
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) { continue; }
            return Err(ElfLoadError::MapFailed(err.raw_os_error().unwrap_or(0)).into());
        }
        if n == 0 { return Err(ElfLoadError::MapFailed(libc::EIO).into()); }
        written += n as usize;
    }
    let page_len = align_up(bytes.len(), ps);
    if unsafe { libc::ftruncate(fd.as_raw_fd(), page_len as libc::off_t) } != 0 {
        return Err(ElfLoadError::MapFailed(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)).into());
    }
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
    let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) };
    if rc != 0 {
        // 老内核可能不支持 F_ADD_SEALS（EINVAL/ENOSYS）时降级；其他错误
        // （尤其 GKI 5.10–6.x 上的 EPERM/EBUSY）必须拒绝，不能把未密封的
        // memfd 当成合格的代码背书继续映射。
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINVAL) || err.raw_os_error() == Some(libc::ENOSYS) {
            eprintln!("[elf-loader] F_ADD_SEALS unsupported, fallback without seal: {err}");
        } else {
            return Err(ElfLoadError::MapFailed(err.raw_os_error().unwrap_or(0)).into());
        }
    }
    Ok(fd)
}

/// 把 ELF 文件加载进**当前进程**，完全绕开系统 linker。
pub fn load(bytes: &[u8]) -> Result<CustomLibraryHandle> {
    let parsed = parse_elf(bytes)?;
    let ps = page_size();

    // 计算 PT_LOAD 覆盖范围。**每个** PT_LOAD 都要参与：
    // beta9 原版在这里把「无 X/W 且 offset==0」的段过滤掉，结果第一个 R 段
    // （ELF 头 + .dynsym + .dynstr + .gnu.hash + .rela.* 所在）从未被映射，
    // 后面读第一条重定位就是访问 PROT_NONE 页，目标进程直接 SIGSEGV。
    let loads = select_loads(&parsed, ps)?;
    let min_v = loads.iter().map(|s| align_down(s.vaddr, ps)).min().ok_or(ElfLoadError::InvalidHeader)?;
    let mut max_v = 0usize;
    for s in &loads {
        let end = s.vaddr.checked_add(s.memsz.max(s.filesz)).ok_or(ElfLoadError::OutOfBounds)?;
        max_v = max_v.max(align_up(end, ps));
    }
    if max_v <= min_v {
        return Err(ElfLoadError::OutOfBounds.into());
    }
    let total = max_v - min_v;

    let base = unsafe {
        libc::mmap(ptr::null_mut(), total, libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
    };
    if base == libc::MAP_FAILED {
        return Err(ElfLoadError::MapFailed(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)).into());
    }
    let base = base as usize;
    let bias = base - min_v;

    // v0.2.2：先整块匿名 PROT_NONE 预留，防止段间空洞可执行；只有“独立、
    // 非可写、无尾部空洞”的 PF_X 段改用一次空名密封 memfd 的文件背书
    // r-xp 映射，其他段仍只 mprotect(RW) + fill_segment。共享页不做第二次
    // MAP_FIXED，避免整页清零；重定位完成后按 PF_R/PF_W/PF_X 收口。
    struct Guard { base: usize, total: usize, active: bool }
    impl Drop for Guard {
        fn drop(&mut self) {
            if self.active {
                unsafe { libc::munmap(self.base as *mut c_void, self.total); }
            }
        }
    }
    let mut guard = Guard { base, total, active: true };

    let exec_memfd = if loads.iter().any(|s| can_file_back_exec_segment(s, &loads, ps)) {
        Some(create_sealed_exec_memfd(bytes, ps)?)
    } else {
        None
    };
    // 记录哪些页已是文件背书 r-xp；权限收口第一步必须跳过它们，否则
    // mprotect(RX) 会把 r-xp 改成匿名 r-xp，前功尽弃。
    let mut file_backed_exec_starts: Vec<usize> = Vec::new();

    for s in &loads {
        let start = bias + align_down(s.vaddr, ps);
        let end = bias + align_up(s.vaddr + s.memsz.max(s.filesz), ps);
        let len = end - start;
        if can_file_back_exec_segment(s, &loads, ps) {
            let Some(fd) = exec_memfd.as_ref() else {
                return Err(ElfLoadError::InvalidHeader.into());
            };
            let off = align_down(s.offset, ps);
            if off > bytes.len() || off.checked_add(len).map_or(true, |e| e > align_up(bytes.len(), ps)) {
                return Err(ElfLoadError::OutOfBounds.into());
            }
            // 唯一允许的 MAP_FIXED：把已预留的独立 PF_X 页替换成密封 memfd 的
            // r-xp 文件映射。不要在这里做第二次映射到共享页。
            let p = unsafe {
                libc::mmap(start as *mut c_void, len, libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE | libc::MAP_FIXED, fd.as_raw_fd(), off as libc::off_t)
            };
            if p == libc::MAP_FAILED || p as usize != start {
                return Err(ElfLoadError::MapFailed(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)).into());
            }
            file_backed_exec_starts.push(start);
            continue;
        }
        // 其他段已由上面的 PROT_NONE 整块 mmap 预留，绝不能再 MAP_FIXED
        // 重新映射：相邻 PT_LOAD 共享页边界时，第二次 MAP_FIXED 会把前一段
        // 已填好的尾页整页清零。这里只放开写权限。
        let rc = unsafe { libc::mprotect(start as *mut c_void, len, libc::PROT_READ | libc::PROT_WRITE) };
        if rc != 0 {
            return Err(ElfLoadError::MapFailed(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)).into());
        }
        unsafe { fill_segment(bytes, s, start as *mut u8, start, bias); }
    }
    // memfd 只作为映射背书；映射建立后 fd 可以立即关闭，/proc/<pid>/fd 不留。
    drop(exec_memfd);

    // --- 动态表 ---
    let mut strtab = 0usize;
    let mut symtab = 0usize;
    let mut gnu_hash = None;
    let mut sysv_hash = None;
    let mut rela = None;
    let mut rela_sz = 0usize;
    let mut rel = None;
    let mut rel_sz = 0usize;
    let mut jmprel = None;
    let mut pltrelsz = 0usize;
    let mut init = None;
    let mut init_array = None;
    let mut init_arraysz = 0usize;
    let mut fini = None;
    let mut fini_array = None;
    let mut fini_arraysz = 0usize;
    for (tag, val) in &parsed.dynamic {
        match *tag {
            DT_STRTAB => strtab = bias + val,
            DT_SYMTAB => symtab = bias + val,
            DT_GNU_HASH => gnu_hash = Some(bias + val),
            DT_HASH => sysv_hash = Some(bias + val),
            DT_RELA => rela = Some(bias + val),
            DT_RELASZ => rela_sz = *val,
            DT_REL => rel = Some(bias + val),
            DT_RELSZ => rel_sz = *val,
            DT_JMPREL => jmprel = Some(bias + val),
            DT_PLTRELSZ => pltrelsz = *val,
            DT_INIT => init = Some(bias + val),
            DT_INIT_ARRAY => init_array = Some(bias + val),
            DT_INIT_ARRAYSZ => init_arraysz = *val,
            DT_FINI => fini = Some(bias + val),
            DT_FINI_ARRAY => fini_array = Some(bias + val),
            DT_FINI_ARRAYSZ => fini_arraysz = *val,
            _ => {}
        }
    }

    // --- 动态表指针的范围校验（全部必须在本次映射区间内，畸形模块直接拒绝） ---
    let ptr_sz = std::mem::size_of::<usize>();
    let lo = bias + min_v;
    let hi = bias + max_v;
    let in_range = |p: usize, len: usize| -> bool {
        p >= lo && p <= hi && len <= hi - p
    };
    // 构造器/析构器指针必须是本模块已映射区间内的地址；0 / usize::MAX 是 ELF
    // 惯用哨兵，除此之外一律拒绝，绝不把未重定位的原始偏移交给 transmute。
    let guard_entry = |f: usize, label: &str, idx: Option<usize>| -> Result<()> {
        if f == 0 || f == usize::MAX { return Ok(()); }
        if !in_range(f, 4) {
            match idx {
                Some(i) => eprintln!(
                    "[elf-loader] reject unrelocated {}[{}]=0x{:x}, mapped=[0x{:x},0x{:x})",
                    label, i, f, lo, hi
                ),
                None => eprintln!(
                    "[elf-loader] reject unrelocated {}=0x{:x}, mapped=[0x{:x},0x{:x})",
                    label, f, lo, hi
                ),
            }
            return Err(ElfLoadError::RelocOutOfBounds.into());
        }
        Ok(())
    };
    macro_rules! check_range {
        ($name:literal, $p:expr, $len:expr) => {
            if let Some(p) = $p {
                if !in_range(p, $len) {
                    return Err(ElfLoadError::RelocOutOfBounds.into());
                }
            }
        };
    }
    check_range!("strtab", Some(strtab), parsed.strtab_size);
    check_range!("symtab", Some(symtab), ptr_sz);
    if let Some(h) = gnu_hash { check_range!("gnu_hash", Some(h), 16); }
    if let Some(h) = sysv_hash { check_range!("sysv_hash", Some(h), 8); }
    check_range!("rela", rela, rela_sz);
    check_range!("rel", rel, rel_sz);
    check_range!("jmprel", jmprel, pltrelsz);
    check_range!("init", init, ptr_sz);
    check_range!("fini", fini, ptr_sz);
    check_range!("init_array", init_array, init_arraysz);
    check_range!("fini_array", fini_array, fini_arraysz);
    check_range!("relr", parsed.relr.map(|v| bias + v), parsed.relr_sz);
    check_range!("android_relr", parsed.android_relr.map(|v| bias + v), parsed.android_relr_sz);
    check_range!("android_rel", parsed.android_rel.map(|v| bias + v), parsed.android_rel_sz);
    if init_arraysz % ptr_sz != 0 || fini_arraysz % ptr_sz != 0 {
        return Err(ElfLoadError::RelocOutOfBounds.into());
    }

    // dynsym 的符号数上界：GNU hash 链尾 / SysV nchain / 否则按 dynstr-dynsym 地址差估。
    let sym_count: usize = if let Some(h) = gnu_hash {
        unsafe { gnu_symbol_count(h)? }
    } else if let Some(h) = sysv_hash {
        unsafe { rd32(std::slice::from_raw_parts(h as *const u8, 8), 4).unwrap_or(0) as usize }
    } else {
        dynsym_count_bounded(&parsed)
    };

    // GNU 符号版本表：VERSYM 是索引源，VERDEF（导出）或 VERNEED（导入）
    // 任一存在即可启用；解析失败视为 ELF 畸形，直接拒绝加载。
    let version_table = match parsed.versym_vaddr {
        Some(vs) if parsed.verdef_vaddr.is_some() || parsed.verneed_vaddr.is_some() => {
            let vs = bias.checked_add(vs).ok_or(ElfLoadError::OutOfBounds)?;
            let vd = match parsed.verdef_vaddr {
                Some(v) => bias.checked_add(v).ok_or(ElfLoadError::OutOfBounds)?,
                None => 0,
            };
            let vn = match parsed.verneed_vaddr {
                Some(v) => bias.checked_add(v).ok_or(ElfLoadError::OutOfBounds)?,
                None => 0,
            };
            Some(parse_symbol_versions(
                vs, vd, parsed.verdef_num, vn, parsed.verneed_num, sym_count,
                strtab, parsed.strtab_size, lo, hi,
            )?)
        }
        _ => None,
    };

    // 已加载系统库（只对依赖做查找，不 dlopen 目标模块）。
    // 但模块自身 DT_NEEDED 的系统依赖可能尚未进 solist；这里按纯文件名逐个
    // dlopen(RTLD_NOW|RTLD_GLOBAL) 拉入（目标模块本身仍由私有 loader 装载），
    // 成功后刷新一次 libs，保证 dlsym / external_symbol 都能看到这些依赖。
    let mut libs = loaded_libraries();
    let needed_offsets: Vec<usize> = parsed.dynamic.iter()
        .filter(|(tag, _)| *tag == DT_NEEDED)
        .map(|(_, off)| *off)
        .collect();
    let mut opened_dependency = false;
    for off in needed_offsets {
        let Some(name) = bounded_cstr(strtab, parsed.strtab_size, off) else {
            continue;
        };
        if name.is_empty() || name.contains('/') || !name.ends_with(".so") {
            continue;
        }
        // 绝不把目标模块自己（或 bridge）交给系统 linker。
        if name == "liblsposed.so" || name == "liblsposed_loader.so" {
            continue;
        }
        if libs.iter().any(|l| l.soname == name || l.path.ends_with(&format!("/{name}"))) {
            continue;
        }
        if let Ok(c_name) = CString::new(name) {
            let h = unsafe { libc::dlopen(c_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
            if !h.is_null() {
                opened_dependency = true;
            }
        }
    }
    if opened_dependency {
        libs = loaded_libraries();
    }

    unsafe fn sym_addr(
        idx: usize, symtab: usize, syment: usize,
        strtab: usize, strtab_size: usize,
        bias: usize, libs: &[LoadedLib], sym_count: usize,
        versions: Option<&SymbolVersionTable>,
    ) -> Result<usize> {
        // 重定位项里的符号索引必须在 dynsym 范围内，否则 read_sym 读到别的页。
        if idx >= sym_count {
            return Err(ElfLoadError::RelocOutOfBounds.into());
        }
        let s = read_sym(symtab, syment, idx);
        let name = bounded_cstr(strtab, strtab_size, s.name_off as usize).unwrap_or("");
        if s.shndx != 0 {
            // 模块内已定义的 IFUNC 必须由 apply_one 延迟到 PF_X 段 RX + I-cache
            // 刷新之后再解析；这里如果被直接调用说明调用方漏了 defer，按缺失符号失败，
            // 绝不能在 TEXT 仍为 rw-p 时跳进 resolver。
            if s.sym_type == 10 /* STT_GNU_IFUNC */ {
                return Err(ElfLoadError::MissingSymbol(name.to_string()).into());
            }
            return Ok(bias + s.value);
        }
        if name.is_empty() {
            return Ok(0);
        }
        if let Some(addr) = private_symbol(&name) {
            return Ok(addr);
        }
        // 有 DT_VERNEED 时先按版本要求定向找 soname：只在已加载的库里 dlsym，
        // 避免 RTLD_DEFAULT 命中同名但版本不匹配的符号。
        let required = versions.and_then(|v| v.required_soname(idx))
            .filter(|so| version_soname_is_safe(so));
        let required_ver = versions.and_then(|v| v.required_version(idx));
        if let Some(soname) = required {
            if let Some(addr) = unsafe { versioned_dlsym(soname, &name, required_ver, libs) } {
                return Ok(addr);
            }
            // 有精确版本要求但定向查找失败时，不能再用 RTLD_DEFAULT 撞默认版本。
            if required_ver.is_some() {
                if let Some((addr, _)) = external_symbol(libs, &name, Some(soname), required_ver) {
                    return Ok(addr);
                }
                return Err(ElfLoadError::MissingSymbol(name.to_string()).into());
            }
        }
        // 私有符号之后先问 dlsym(RTLD_DEFAULT)：bionic 内部会处理 IFUNC / 版本符号，
        // 比拿磁盘 ELF 的 st_value 更可靠；dlsym 返回 null 才退回磁盘扫描。
        if let Ok(c_name) = CString::new(name) {
            let p = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c_name.as_ptr()) };
            if !p.is_null() {
                return Ok(p as usize);
            }
        }
        if let Some((addr, _)) = external_symbol(libs, &name, required, required_ver) {
            return Ok(addr);
        }
        if s.bind == 2 /* STB_WEAK */ {
            return Ok(0);
        }
        Err(ElfLoadError::MissingSymbol(name.to_string()).into())
    }

    // --- 私有模块表登记（TLS 与 dl_iterate_phdr 都依赖它） ---
    let tls_modid = if parsed.tls.is_some() { alloc_tls_modid()? } else { 0 };
    let tls_info = parsed.tls.map(|seg| {
        let init = bytes[seg.offset..seg.offset + seg.filesz.min(seg.memsz)].to_vec();
        (seg.memsz, normalize_tls_align(seg.align), init)
    });
    let (tls_memsz, tls_align, tls_init) = tls_info.unwrap_or((0, 1, Vec::new()));
    // dladdr 的最近符号表：记录所有已定义的全局/弱符号（含隐藏版本），
    // 但查表 map 只放非隐藏默认导出；export_hidden 供最近符号选择时跳过。
    let mut exports: Vec<(usize, CString, Option<String>, bool)> = Vec::new();
    for i in 0..sym_count {
        unsafe {
            let s = read_sym(symtab, parsed.syment, i);
            if s.shndx == 0 || s.bind == 0 { continue; }
            let Some(name) = bounded_cstr(strtab, parsed.strtab_size, s.name_off as usize) else { continue; };
            if name.is_empty() { continue; }
            if let Ok(cname) = CString::new(name) {
                let version = version_table.as_ref()
                    .and_then(|vt| vt.definition_name(i)).map(|s| s.to_string());
                let hidden = version_table.as_ref().is_some_and(|vt| vt.is_hidden_export(i));
                exports.push((bias.wrapping_add(s.value), cname, version, hidden));
            }
        }
    }
    // 同地址优先保留非隐藏默认版本，避免 dladdr 命中的名字是隐藏历史版本。
    exports.sort_by_key(|entry| (entry.0, entry.3));
    exports.dedup_by_key(|entry| entry.0);
    let export_versions: Vec<Option<String>> = exports.iter().map(|e| e.2.clone()).collect();
    let export_hidden: Vec<bool> = exports.iter().map(|e| e.3).collect();
    let exports: Vec<(usize, CString)> = exports.into_iter().map(|(a, n, _, _)| (a, n)).collect();

    let phdr_copy = std::sync::Arc::new(copy_phdr_table(
        bytes, parsed.phoff, parsed.phentsize, parsed.phnum,
    )?);
    let phdr_ptr = phdr_copy.as_ptr() as usize;
    let eh_frame_hdr = match parsed.eh_frame_hdr {
        Some((v, s)) => {
            let a = bias.checked_add(v).ok_or(ElfLoadError::OutOfBounds)?;
            if s == 0 || !in_range(a, s) { return Err(ElfLoadError::OutOfBounds.into()); }
            Some((a, s))
        }
        None => None,
    };
    let exidx = match parsed.exidx {
        Some((v, s)) => {
            let a = bias.checked_add(v).ok_or(ElfLoadError::OutOfBounds)?;
            if s == 0 || !in_range(a, s) { return Err(ElfLoadError::OutOfBounds.into()); }
            Some((a, s))
        }
        None => None,
    };
    {
        let mut modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
        modules.push(PrivateModule {
            base, size: total, bias, phdr: phdr_ptr, phnum: parsed.phnum as u16,
            phdr_copy: Some(phdr_copy),
            name: std::ffi::CString::new("private.so").unwrap_or_default(),
            exports, export_versions, export_hidden,
            tls_modid, tls_memsz, tls_align, tls_init,
            eh_frame_hdr, exidx,
        });
        PRIVATE_DLPI_ADDS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }
    let mut reg_guard = RegistryGuard { base, active: true };

    let tls_sym_value = |idx: usize| -> Result<usize> {
        if idx >= sym_count { return Err(ElfLoadError::RelocOutOfBounds.into()); }
        Ok(unsafe { read_sym(symtab, parsed.syment, idx) }.value)
    };

    // --- 重定位 ---
    // 模块内 IRELATIVE / 已定义 IFUNC 的 resolver 可能落在 .text；重定位阶段
    // 这些段还是 rw-p（不可执行），必须先收集、等 PF_X 段 mprotect(RX) +
    // clear_cache 之后再统一调用。
    let mut deferred_ifuncs: Vec<DeferredIfunc> = Vec::new();
    let mut apply_one = |r_offset: usize, sym_idx: usize, typ: u32, addend: Option<isize>| -> Result<()> {
        // r_offset 来自文件：必须落在本次映射区间内且能放下一个指针，
        // 否则 `*(target) = value` 会写坏相邻库 / 栈 / 任意地址。
        let target = bias.checked_add(r_offset).ok_or(ElfLoadError::RelocOutOfBounds)?;
        if !in_range(target, ptr_sz) || target % ptr_sz != 0 {
            return Err(ElfLoadError::RelocOutOfBounds.into());
        }
        // TLS descriptor 需要写两个指针，单独处理。
        if typ == reloc::TLS_DESC {
            if !in_range(target, ptr_sz * 2) || target % ptr_sz != 0 {
                return Err(ElfLoadError::RelocOutOfBounds.into());
            }
            let off = (tls_sym_value(sym_idx)? as isize).wrapping_add(addend.unwrap_or(0)) as usize;
            let tls_size = tls_memsz_for(tls_modid).ok_or_else(|| {
                ElfLoadError::TlsRelocUnsupported(
                    format!("TLS_DESC modid {tls_modid} 无活动模块"))
            })?;
            if off >= tls_size {
                return Err(ElfLoadError::TlsRelocUnsupported(
                    format!("TLS_DESC offset 0x{off:x} 越界 (size 0x{tls_size:x})")).into());
            }
            #[cfg(target_pointer_width = "64")]
            let arg = (((tls_modid as u64) << 32) | (off as u64 & 0xffff_ffff)) as usize;
            #[cfg(target_pointer_width = "32")]
            let arg = ((tls_modid & 0xffff) << 16) | (off & 0xffff);
            unsafe {
                #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
                let resolver = zlb_tlsdesc_resolver_trampoline as usize;
                #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
                let resolver = tlsdesc_resolver as usize;
                *(target as *mut usize) = resolver;
                *((target + ptr_sz) as *mut usize) = arg;
            }
            return Ok(());
        }
        // 全部指针操作集中到这一个 unsafe 块里，便于审阅重定位的信任边界。
        unsafe {
            let value = match typ {
                reloc::RELATIVE => match addend {
                    Some(a) => (bias as isize + a) as usize,
                    None => *(target as *const usize) + bias,
                },
                reloc::GLOB_DAT | reloc::JUMP_SLOT => {
                    if sym_idx < sym_count {
                        let s = read_sym(symtab, parsed.syment, sym_idx);
                        if s.shndx != 0 && s.sym_type == 10 /* STT_GNU_IFUNC */ {
                            deferred_ifuncs.push(DeferredIfunc {
                                target, resolver: bias + s.value, addend: 0,
                            });
                            return Ok(());
                        }
                    }
                    sym_addr(sym_idx, symtab, parsed.syment, strtab, parsed.strtab_size, bias, &libs, sym_count, version_table.as_ref())?
                }
                reloc::ABS => {
                    if sym_idx < sym_count {
                        let s = read_sym(symtab, parsed.syment, sym_idx);
                        if s.shndx != 0 && s.sym_type == 10 /* STT_GNU_IFUNC */ {
                            let a = match addend {
                                Some(a) => a,
                                None => *(target as *const usize) as isize,
                            };
                            deferred_ifuncs.push(DeferredIfunc {
                                target, resolver: bias + s.value, addend: a,
                            });
                            return Ok(());
                        }
                    }
                    let base_sym = sym_addr(sym_idx, symtab, parsed.syment, strtab, parsed.strtab_size, bias, &libs, sym_count, version_table.as_ref())?;
                    match addend {
                        Some(a) => (base_sym as isize).wrapping_add(a) as usize,
                        None => base_sym.wrapping_add(*(target as *const usize)),
                    }
                }
                reloc::TLS_DTPMOD => tls_modid,
                reloc::TLS_DTPREL => {
                    let a = addend.unwrap_or(0);
                    (tls_sym_value(sym_idx)? as isize).wrapping_add(a) as usize
                }
                reloc::TLS_TPREL => {
                    let a = addend.unwrap_or(0);
                    let off = (tls_sym_value(sym_idx)? as isize).wrapping_add(a) as usize;
                    let size = tls_memsz_for(tls_modid).ok_or_else(|| {
                        ElfLoadError::TlsRelocUnsupported(
                            format!("TLS_TPREL modid {tls_modid} 无活动模块"))
                    })?;
                    if off >= size {
                        return Err(ElfLoadError::TlsRelocUnsupported(
                            format!("TLS_TPREL offset 0x{off:x} 越界 (size 0x{size:x})")).into());
                    }
                    let base = tls_block_current(tls_modid).ok_or_else(|| {
                        ElfLoadError::TlsRelocUnsupported(
                            format!("TLS_TPREL modid {tls_modid} 无法分配 TLS 块"))
                    })?;
                    base.wrapping_add(off).wrapping_sub(thread_pointer())
                }
                reloc::IRELATIVE => {
                    let resolver = match addend {
                        Some(a) => (bias as isize + a) as usize,
                        None => *(target as *const usize),
                    };
                    deferred_ifuncs.push(DeferredIfunc { target, resolver, addend: 0 });
                    return Ok(());
                }
                other => return Err(ElfLoadError::UnsupportedReloc(other).into()),
            };
            *(target as *mut usize) = value;
        }
        Ok(())
    };

    if let Some(r) = rela {
        let entsz = if cfg!(target_pointer_width = "64") { 24 } else { 12 };
        let n = rela_sz / entsz;
        for i in 0..n {
            let p = (r + i * entsz) as *const u8;
            #[cfg(target_pointer_width = "64")]
            let (off, info, add) = unsafe {(
                rd64(std::slice::from_raw_parts(p, 24), 0)? as usize,
                rd64(std::slice::from_raw_parts(p, 24), 8)?,
                rd64(std::slice::from_raw_parts(p, 24), 16)? as i64 as isize,
            )};
            #[cfg(target_pointer_width = "32")]
            let (off, info, add) = unsafe {(
                rd32(std::slice::from_raw_parts(p, 12), 0)? as usize,
                rd32(std::slice::from_raw_parts(p, 12), 4)? as u64,
                rd32(std::slice::from_raw_parts(p, 12), 8)? as i32 as isize,
            )};
            let sym_idx = (info >> reloc::SYM_INDEX_SHIFT) as usize;
            let typ = (info & reloc::TYPE_MASK) as u32;
            apply_one(off, sym_idx, typ, Some(add))?;
        }
    }
    if let Some(r) = rel {
        let entsz = if cfg!(target_pointer_width = "64") { 16 } else { 8 };
        let n = rel_sz / entsz;
        for i in 0..n {
            let p = (r + i * entsz) as *const u8;
            let (off, info) = unsafe {
                if cfg!(target_pointer_width = "64") {
                    (rd64(std::slice::from_raw_parts(p, 16), 0)? as usize,
                     rd64(std::slice::from_raw_parts(p, 16), 8)?)
                } else {
                    (rd32(std::slice::from_raw_parts(p, 8), 0)? as usize,
                     rd32(std::slice::from_raw_parts(p, 8), 4)? as u64)
                }
            };
            let typ = (info & reloc::TYPE_MASK) as u32;
            let sym_idx = ((info >> reloc::SYM_INDEX_SHIFT) & u64::from(u32::MAX)) as usize;
            apply_one(off, sym_idx, typ, None)?;
        }
    }
    if let Some(r) = jmprel {
        // ARM64 的 PLT 是 RELA（24B/项），ARM32 的 PLT 是 REL（8B/项）
        let entsz: usize = if cfg!(target_pointer_width = "64") { 24 } else { 8 };
        let n = pltrelsz / entsz;
        for i in 0..n {
            let p = (r + i * entsz) as *const u8;
            #[cfg(target_pointer_width = "64")]
            let (off, info, add) = unsafe {(
                rd64(std::slice::from_raw_parts(p, 24), 0)? as usize,
                rd64(std::slice::from_raw_parts(p, 24), 8)?,
                rd64(std::slice::from_raw_parts(p, 24), 16)? as i64 as isize,
            )};
            #[cfg(target_pointer_width = "32")]
            let (off, info, add) = unsafe {(
                rd32(std::slice::from_raw_parts(p, 8), 0)? as usize,
                rd32(std::slice::from_raw_parts(p, 8), 4)? as u64,
                0isize,
            )};
            let typ = (info & reloc::TYPE_MASK) as u32;
            let sym_idx = ((info >> reloc::SYM_INDEX_SHIFT) & u64::from(u32::MAX)) as usize;
            apply_one(off, sym_idx, typ, if cfg!(target_pointer_width = "64") { Some(add) } else { None })?;
        }
    }

    // --- DT_RELR / DT_ANDROID_RELR：packed relative ---
    // 部分 LLD 产物会同时发出两组标签指向同一张表；(vaddr, sz) 相同时只执行一次，
    // 否则同一张表会被加两次 bias。不同区间才分别执行。
    if let Some(r) = parsed.relr {
        if parsed.relr_sz != 0 {
            validate_relr_layout(parsed.relr_sz, parsed.relr_ent, ptr_sz)?;
            apply_relr_table(
                bias, r, parsed.relr_sz, parsed.relr_ent, ptr_sz,
                |p, l| in_range(p, l),
            )?;
        }
    }
    if let Some(r) = parsed.android_relr {
        let duplicate = parsed.relr.map_or(false, |old| {
            old == r && parsed.relr_sz == parsed.android_relr_sz
        });
        if !duplicate && parsed.android_relr_sz != 0 {
            validate_relr_layout(parsed.android_relr_sz, parsed.android_relr_ent, ptr_sz)?;
            apply_relr_table(
                bias, r, parsed.android_relr_sz, parsed.android_relr_ent, ptr_sz,
                |p, l| in_range(p, l),
            )?;
        }
    }

    // --- DT_ANDROID_REL / DT_ANDROID_RELA（标准 APS2 分组流） ---
    if let Some(r) = parsed.android_rel {
        let data = unsafe { std::slice::from_raw_parts((bias + r) as *const u8, parsed.android_rel_sz) };
        decode_android_relocs(data, parsed.android_rel_is_rela, ptr_sz, |off, sym, typ, addend| {
            apply_one(off, sym, typ, addend)
        })?;
    }

    // 重定位闭包到此结束，释放对 deferred_ifuncs 的可变借用。
    drop(apply_one);

    // --- 权限收口：先把 PF_X 段变 RX 并刷 I-cache，再执行 deferred IFUNC，
    //     最后才收 RELRO / 非执行段。绝不能在 .text 仍 rw-p 时调用 resolver。
    let relro_range: Option<(usize, usize)> = relro_bounds(parsed.relro, &loads, bias, ps);
    let mprotect = |start: usize, end: usize, want: libc::c_int| -> Result<()> {
        if end > start {
            let rc = unsafe { libc::mprotect(start as *mut c_void, end - start, want) };
            if rc != 0 {
                return Err(ElfLoadError::MapFailed(
                    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
                ).into());
            }
        }
        Ok(())
    };
    // 第一步：PF_X 段先 RX（此时 GOT / RELRO 仍未收口，保持可写）。
    let exec_ranges = exec_cache_ranges(&loads, bias, ps);
    for &(start, end) in &exec_ranges {
        // 文件背书的独立 PF_X 段已经是 r-xp，不能再 mprotect 成匿名 r-xp。
        if file_backed_exec_starts.contains(&start) { continue; }
        mprotect(start, end, libc::PROT_READ | libc::PROT_EXEC)?;
    }
    for &(start, end) in &exec_ranges {
        unsafe { clear_cache(start, end); }
    }
    // 第二步：统一执行 deferred IFUNC，把结果写回 GOT / IRELATIVE 槽。
    apply_deferred_ifuncs(
        &deferred_ifuncs,
        |t| in_range(t, ptr_sz) && t % ptr_sz == 0,
        |r| unsafe { call_ifunc_resolver(r) },
    )?;
    // v0.5.4：重定位与 IFUNC 全部完成后，才清零私有映射里的完整 ELF 头。
    // 该段此时仍是 fill 阶段的 RW，直接写即可；不把只读页改回可写。
    // 写前先确认头区间不覆盖 .dynsym/.dynstr/.dynamic/reloc/.eh_frame_hdr。
    if let Some(addr) = safe_private_elf_header_addr(&parsed, &loads, bias, ptr_sz) {
        let ehdr_size = if ptr_sz == 8 { 64 } else { 52 };
        unsafe { std::ptr::write_bytes(addr as *mut u8, 0, ehdr_size); }
    }
    // 第三步：RELRO 与非执行段收口。
    if let Some((start, end)) = relro_range {
        mprotect(start, end, libc::PROT_READ)?;
    }
    for s in &loads {
        // PF_X 段已在上面的第一步处理；这里不能再 mprotect，否则可能把 X 页改回 RW/R。
        if s.flags & PF_X != 0 {
            continue;
        }
        let want = if s.flags & PF_W != 0 {
            libc::PROT_READ | libc::PROT_WRITE
        } else {
            libc::PROT_READ
        };
        let start = bias + align_down(s.vaddr, ps);
        let end = bias + align_up(s.vaddr + s.memsz.max(s.filesz), ps);
        match relro_range {
            // 段被 RELRO 切成前后两截，中间保持只读
            Some((rs, re)) if re > start && rs < end => {
                mprotect(start, rs.min(end), want)?;
                mprotect(re.max(start), end, want)?;
            }
            _ => mprotect(start, end, want)?,
        }
    }

    // --- 导出符号表（单一线性扫描，GNU hash / SysV hash 只影响上界估算） ---
    let mut symbols = HashMap::new();
    let mut symbol_versions = HashMap::new();
    let mut symbol_hidden = HashMap::new();
    for i in 0..sym_count {
        unsafe {
            let s = read_sym(symtab, parsed.syment, i);
            if s.shndx == 0 {
                continue;
            }
            let Some(name) = bounded_cstr(strtab, parsed.strtab_size, s.name_off as usize) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let hidden = version_table.as_ref().is_some_and(|vt| vt.is_hidden_export(i));
            let version = version_table.as_ref()
                .and_then(|vt| vt.definition_name(i)).map(|s| s.to_string());
            // 隐藏版本不是默认导出：绝不覆盖同名默认实现，但保留标记供版本查找拒绝。
            symbol_hidden.insert(name.to_string(), hidden);
            if hidden {
                continue;
            }
            // 已定义 IFUNC 的导出值也要在 .text RX 之后解析，不能把
            // resolver 地址直接交给调用方（调用方会把它当实现函数执行）。
            let mut value = bias + s.value;
            if s.sym_type == 10 {
                match call_ifunc_resolver(value) {
                    Some(v) => value = v,
                    None => continue,
                }
            }
            symbols.insert(name.to_string(), value);
            symbol_versions.insert(name.to_string(), version);
        }
    }

    // --- 构造 ---
    unsafe {
        if let Some(f) = init {
            guard_entry(f, "DT_INIT", None)?;
            if f != 0 && f != usize::MAX {
                let call: extern "C" fn() = std::mem::transmute(f);
                call();
            }
        }
        if let Some(a) = init_array {
            let n = init_arraysz / std::mem::size_of::<usize>();
            for i in 0..n {
                let f = *((a + i * std::mem::size_of::<usize>()) as *const usize);
                // 哨兵空项（0 / usize::MAX）按 ELF 惯例跳过，不能当函数指针调
                guard_entry(f, "DT_INIT_ARRAY", Some(i))?;
                if f == 0 || f == usize::MAX {
                    continue;
                }
                let call: extern "C" fn() = std::mem::transmute(f);
                call();
            }
        }
    }

    let mut fini_list = Vec::new();
    if let Some(a) = fini_array {
        let n = fini_arraysz / std::mem::size_of::<usize>();
        for i in 0..n {
            let f = unsafe { *((a + i * std::mem::size_of::<usize>()) as *const usize) };
            guard_entry(f, "DT_FINI_ARRAY", Some(i))?;
            if f == 0 || f == usize::MAX {
                continue;
            }
            fini_list.push(f);
        }
    }
    if let Some(f) = fini {
        guard_entry(f, "DT_FINI", None)?;
        if f != 0 && f != usize::MAX {
            fini_list.push(f);
        }
    }

    guard.active = false;
    reg_guard.active = false;
    Ok(CustomLibraryHandle {
        base, total_size: total, symbols, symbol_versions, symbol_hidden, fini: fini_list,
    })
}

/// 按 ABI 读一个 Program Header 到堆上结构，供 dl_iterate_phdr 永久快照。
fn read_elf_phdr(bytes: &[u8], off: usize) -> Result<ElfPhdr> {
    #[cfg(target_pointer_width = "64")]
    {
        let b = bytes.get(off..off.checked_add(56).ok_or(ElfLoadError::OutOfBounds)?)
            .ok_or(ElfLoadError::OutOfBounds)?;
        Ok(ElfPhdr {
            p_type: rd32(b, 0)?,
            p_flags: rd32(b, 4)?,
            p_offset: rd64(b, 8)?,
            p_vaddr: rd64(b, 16)?,
            p_paddr: rd64(b, 24)?,
            p_filesz: rd64(b, 32)?,
            p_memsz: rd64(b, 40)?,
            p_align: rd64(b, 48)?,
        })
    }
    #[cfg(target_pointer_width = "32")]
    {
        let b = bytes.get(off..off.checked_add(32).ok_or(ElfLoadError::OutOfBounds)?)
            .ok_or(ElfLoadError::OutOfBounds)?;
        Ok(ElfPhdr {
            p_type: rd32(b, 0)?,
            p_offset: rd32(b, 4)?,
            p_vaddr: rd32(b, 8)?,
            p_paddr: rd32(b, 12)?,
            p_filesz: rd32(b, 16)?,
            p_memsz: rd32(b, 20)?,
            p_flags: rd32(b, 24)?,
            p_align: rd32(b, 28)?,
        })
    }
}

fn copy_phdr_table(bytes: &[u8], phoff: usize, phentsize: usize, phnum: usize) -> Result<Vec<ElfPhdr>> {
    if phnum == 0 || phnum > 65_535 {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    let mut out = Vec::with_capacity(phnum);
    for i in 0..phnum {
        let off = phoff.checked_add(i.checked_mul(phentsize).ok_or(ElfLoadError::OutOfBounds)?)
            .ok_or(ElfLoadError::OutOfBounds)?;
        out.push(read_elf_phdr(bytes, off)?);
    }
    Ok(out)
}

/// 把非可执行 PT_LOAD 的文件内容填进已映射的匿名页。
///
/// 目标地址必须是 `bias + s.vaddr`（精确到字节），**不是**页对齐的映射起点 `map_vaddr`：
/// Android LLD 链接的 .so 里，.dynamic/.got/.init_array 所在的 RW 段 p_vaddr 不是页的整倍数
/// （如 0x138110）。beta9-r1 及之前写到页首，整段数据前移 0x110 字节，动态表读到垃圾、
/// 构造器跳飞，目标进程当场 SIGSEGV（RMX5060 开机循环重启的根因）。
/// `map` 是 mmap 返回的指针，对应虚拟地址 `map_vaddr`；`(bias + s.vaddr) - map_vaddr` 即页内偏移。
unsafe fn fill_segment(bytes: &[u8], s: &Segment, map: *mut u8, map_vaddr: usize, bias: usize) {
    debug_assert!((bias + s.vaddr) >= map_vaddr);
    let dst = map.add((bias + s.vaddr) - map_vaddr);
    let n = s.filesz.min(bytes.len().saturating_sub(s.offset));
    ptr::copy_nonoverlapping(bytes.as_ptr().add(s.offset), dst, n);
    // [filesz..memsz] 是 .bss，匿名 mmap 本来就是 0；显式清零以防这一页被前一个段写过
    if n < s.memsz {
        ptr::write_bytes(dst.add(n), 0, s.memsz - n);
    }
}

/// 指令缓存同步。
///
/// aarch64 **没有** cacheflush 系统调用：arm64 上 221 号系统调用是 `execve(path, argv, envp)`，
/// 拿它当 cacheflush 会在受 seccomp 限制的 zygote 里直接 SIGSYS。
/// 也不能靠 extern 声明去链 `__clear_cache`：bionic 的导出表（libc.map.txt）里没有这个符号，
/// NDK 程序能链到是因为 clang 给每个 .so 静态塞了 libclang_rt.builtins；本 crate 由自定义
/// ELF loader 加载、不走系统 linker，未定义符号会直接 MissingSymbol 整库加载失败。
/// 所以按 compiler-rt `__clear_cache` 的算法在用户态自己做：
/// CTR_EL0 取 D/I cache 行大小 → `dc cvau` 清 D-cache 到 PoU → `ic ivau` 失效 I-cache。
/// r3：只取 PF_X 段、按页对齐后的指令缓存刷新区间。
/// 纯函数，便于主机侧单测构造 16 KB 对齐的段表验证空洞不被扫过。
fn exec_cache_ranges(loads: &[Segment], bias: usize, ps: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for s in loads {
        if s.flags & PF_X == 0 { continue; }
        let start = bias + align_down(s.vaddr, ps);
        let end = bias + align_up(s.vaddr + s.memsz.max(s.filesz), ps);
        if end > start { out.push((start, end)); }
    }
    // v0.4.8：随机/真实段表都可能出现重叠的 PF_X 段。先按起点排序并合并
    // 相邻/重叠区间，保证刷新区间严格递增、互不重叠，也不会重复刷同一页。
    out.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(out.len());
    for (start, end) in out {
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                if end > last.1 { last.1 = end; }
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

unsafe fn clear_cache(start: usize, end: usize) {
    // r3 P2：空区间守卫，避免 align 后 start==end 仍执行 isb/圈出无效范围
    if start >= end { return; }
    #[cfg(target_arch = "aarch64")]
    {
        // CTR_EL0 允许 EL0 读取；D-side 行大小字段 [19:16]，I-side [3:0]，单位为 2^N 字
        let ctr: u64;
        core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr);
        let dline = 4usize << ((ctr >> 16) & 0xf);
        let iline = 4usize << (ctr & 0xf);
        // r3 P2：取较小行距，D/I 行大小不一致时才不会漏刷较小的一侧。
        let line = dline.min(iline);
        let mut addr = start & !(line - 1);
        while addr < end {
            core::arch::asm!(
                "dc cvau, {0}",
                "dsb ish",
                "ic ivau, {0}",
                "dsb ish",
                in(reg) addr,
            );
            addr += line;
        }
        core::arch::asm!("isb");
    }
    #[cfg(target_arch = "arm")]
    {
        // __ARM_NR_cacheflush = 0x0f0002（32 位 ARM 私有系统调用，bionic cacheflush() 同款实现）
        libc::syscall(0x0f0002, start, end, 0);
    }
    // 其他架构（宿主跑单测）无需同步 icache
    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
    let _ = (start, end);
}

unsafe fn gnu_symbol_count(base: usize) -> Result<usize> {
    // 扫 buckets + chains 估算 dynsym 数量：nbuckets 后是 bloom，再是 buckets，
    // 最后一个 bucket 的 chain 走到终止位即最后一个符号。
    let p = std::slice::from_raw_parts(base as *const u8, 16);
    let nbuckets = rd32(p, 0)? as usize;
    let symoffset = rd32(p, 4)? as usize;
    let bloom_size = rd32(p, 8)? as usize;
    let word = if cfg!(target_pointer_width = "64") { 8 } else { 4 };
    let buckets = (base + 16 + bloom_size * word) as *const u32;
    // 空 bucket 时不能把 symoffset 当链起点：GNU hash 的 chain 下标是
    // `sym_index - symoffset`，若没有任何 bucket 指向 >= symoffset，那里根本没有
    // 属于 hash 的 chain，读 chains.add(0) 会越界到 bloom/bucket 后面。
    let mut last = 0usize;
    for i in 0..nbuckets {
        let b = *buckets.add(i) as usize;
        if b > last { last = b; }
    }
    if last < symoffset || last == 0 {
        return Ok(symoffset);
    }
    let chains = (base + 16 + bloom_size * word + nbuckets * 4) as *const u32;
    let mut i = last;
    let mut guard = 0;
    loop {
        let c = *chains.add(i - symoffset);
        i += 1;
        guard += 1;
        if c & 1 != 0 || guard > 200_000 { break; }
    }
    Ok(i)
}

// ---------------------------------------------------------------------------
// 单测：只测纯解析与哈希，不碰 mmap
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    /// TLS 计数是全局原子量；这几个测试串行执行，避免彼此看到对方的 alloc/free。
    static TLS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn rejects_non_elf() {
        assert!(parse_elf(b"not an elf at all, but long enough ................").is_err());
    }

    /// 工单：`/proc/self/maps` 的 `rest` 已剥掉首列，offset 在 fields[1]。
    #[test]
    fn parse_maps_libs_extracts_zero_offset_elf_headers() {
        let maps = "\
7ffff0000000-7ffff0021000 r--p 00000000 08:02 1234 /apex/com.android.runtime/lib64/bionic/libc.so
7ffff0021000-7ffff0030000 r-xp 00001000 08:02 1234 /apex/com.android.runtime/lib64/bionic/libc.so
7ffff0030000-7ffff0031000 r--p 00000000 08:02 1235 /apex/com.android.runtime/lib64/bionic/libdl.so
7ffff0031000-7ffff0040000 r-xp 00001000 08:02 1235 /apex/com.android.runtime/lib64/bionic/libdl.so
7ffff0040000-7ffff0050000 r--p 00000000 08:02 1236 /apex/com.android.runtime/lib64/libandroid_runtime.so
7ffff0050000-7ffff0051000 r-xp 00001000 08:02 1236 /apex/com.android.runtime/lib64/libandroid_runtime.so
7ffff0060000-7ffff0061000 r--p 00000000 00:00 0 [vdso]
7ffff0070000-7ffff0071000 r--p 00000000 08:02 1237 /data/app/foo/libgone.so (deleted)
7ffff0080000-7ffff0081000 r--p 00000000 08:02 1238 /data/app/foo/libbar.so
7ffff0081000-7ffff0090000 r-xp 00001000 08:02 1238 /data/app/foo/libbar.so
7ffff0090000-7ffff0091000 rw-p 00000000 00:00 0 [anon:dalvik]
7ffff00a0000-7ffff00a1000 rw-p 00000000 00:00 0
7ffff00b0000-7ffff00b1000 r--p 00000000 08:02 1239 /data/app/foo bar/libspace.so
7ffff00c0000-7ffff00c1000 ---p 00000000 08:02 1240 /data/app/foo/libprot.so
7ffff00d0000-7ffff00d1000 r--p 00000000 08:02 1241 /data/app/foo/base.apk
7ffff00e0000-7ffff00e1000 r--p 00000000 08:02 1242 /data/app/foo/base.oat
";
        let libs = parse_maps_libs(maps);
        let find = |n: &str| libs.iter().find(|l| l.soname == n).unwrap_or_else(|| panic!("missing {n}"));
        assert_eq!(libs.len(), 5);
        assert_eq!(find("libc.so").base, 0x7ffff0000000);
        assert_eq!(find("libc.so").path, "/apex/com.android.runtime/lib64/bionic/libc.so");
        assert_eq!(find("libdl.so").base, 0x7ffff0030000);
        assert_eq!(find("libandroid_runtime.so").base, 0x7ffff0040000);
        assert_eq!(find("libbar.so").base, 0x7ffff0080000);
        assert_eq!(find("libspace.so").path, "/data/app/foo bar/libspace.so");
        assert!(libs.iter().all(|l| l.soname != "libgone.so" && l.soname != "vdso"));
        // ---p 的 libprot.so、.apk、.oat 都不得进入磁盘 ELF 读取队列。
        assert!(libs.iter().all(|l| l.soname != "libprot.so"));
        assert!(libs.iter().all(|l| !l.path.ends_with(".apk") && !l.path.ends_with(".oat")));
    }

    /// 工单 P0-1：非页对齐 vaddr 的数据段必须拷到 bias+vaddr，而不是页首。
    /// 构造 p_offset=0x1110 / p_vaddr=0x2110 的 RW 段，模拟匿名页后断言字节落点。
    #[test]
    fn non_exec_segment_is_copied_at_exact_vaddr() {
        let ps = 4096usize;
        let (off, vaddr, filesz, memsz) = (0x1110usize, 0x2110usize, 0x100usize, 0x180usize);
        let s = Segment { offset: off, vaddr, filesz, memsz, flags: PF_W, align: 0x1000 };
        let mut file = vec![0u8; off + filesz];
        for (i, b) in file[off..].iter_mut().enumerate() {
            *b = (i % 251) as u8 + 1; // 全部非 0，便于区分"写了"和"没写"
        }
        let map_vaddr = align_down(vaddr, ps);
        let len = align_up(vaddr + memsz, ps) - map_vaddr;
        let mut page = vec![0u8; len];
        unsafe { fill_segment(&file, &s, page.as_mut_ptr(), map_vaddr, 0) };
        let at = vaddr - map_vaddr;
        assert_eq!(&page[at..at + filesz], &file[off..off + filesz], "文件内容必须落在 bias+vaddr");
        assert!(page[..at].iter().all(|&b| b == 0), "页首到 vaddr 之间必须保持 0（旧实现把数据写到了这里）");
        assert!(page[at + filesz..].iter().all(|&b| b == 0), ".bss 必须为 0");
        assert_ne!(page[0], file[off], "页首不得出现段首字节");
        // 非零 bias 下同样按 bias+vaddr 落点
        let bias = 0x7000_0000usize;
        let mut page2 = vec![0u8; len];
        unsafe { fill_segment(&file, &s, page2.as_mut_ptr(), bias + map_vaddr, bias) };
        assert_eq!(&page2[at..at + filesz], &file[off..off + filesz]);
    }

    /// r3 P0：模拟 Vector-ZD 的 16 KB 对齐 .so 在 4 KB 页设备上的段布局。
    /// LOAD1 (R E) vaddr 0..0x127270，LOAD2 (RW) vaddr 0x12b270..0x133000，
    /// 中间的 0x128000..0x12b000 是 PROT_NONE 空洞，刷新区间绝不能覆盖它。
    #[test]
    fn exec_cache_ranges_skips_prot_none_gap() {
        let ps = 4096usize;
        let bias = 0x7000_0000usize;
        let loads = vec![
            Segment { offset: 0, vaddr: 0, filesz: 0x127270, memsz: 0x127270, flags: PF_X, align: 0x4000 },
            Segment { offset: 0x12b270, vaddr: 0x12b270, filesz: 0x7d90, memsz: 0x7d90, flags: PF_W, align: 0x4000 },
        ];
        let ranges = exec_cache_ranges(&loads, bias, ps);
        assert_eq!(ranges.len(), 1, "只有 PF_X 段需要刷新 I-cache");
        let (start, end) = ranges[0];
        assert_eq!(start, bias);
        assert_eq!(end, bias + 0x128000, "页对齐上界必须是 0x128000");
        let gap_start = bias + 0x128000;
        let gap_end = bias + 0x12b000;
        assert!(end <= gap_start, "刷新区间不得触达 PROT_NONE 空洞起点");
        for (cs, ce) in ranges {
            assert!(ce <= gap_start || cs >= gap_end, "刷新区间 [{}..{}] 落在空洞内", cs - bias, ce - bias);
        }
    }

    /// r3 P2：静态断言无整块 clear_cache、行距取 min。
    #[test]
    fn clear_cache_uses_min_line_and_no_bulk_range() {
        let src = include_str!("elf_loader.rs");
        // 只扫生产代码：测试注释里引用了旧写法，整份扫会自命中。
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(!prod.contains("clear_cache(base, base + total)"), "禁止整块刷新踩踏 PROT_NONE 空洞");
        assert!(prod.contains("dline.min(iline)"), "D/I 行距不一致时必须取较小值");
        assert!(prod.contains("if start >= end { return; }"), "空区间守卫必须存在");
    }

    /// 工单 P0-2：arm64 没有 cacheflush 系统调用，221 号系统调用是 execve，静态禁止再出现。
    #[test]
    fn clear_cache_never_uses_syscall_221() {
        let src = include_str!("elf_loader.rs");
        // needle 动态拼接，避免测试源码自身命中
        let needle = format!("syscall({}", 221);
        assert!(!src.contains(&needle), "aarch64 上 221 号系统调用 = execve，禁止调用");
        // bionic 不导出 __clear_cache，不能靠 extern 链接；必须是用户态自实现
        assert!(src.contains("dc cvau") && src.contains("ic ivau"), "aarch64 必须用户态 dc cvau + ic ivau");
        let ext = format!("fn {}(", "__clear_cache");
        assert!(!src.contains(&ext), "bionic 无 __clear_cache 导出，extern 链接会 MissingSymbol");
    }

    /// 空 bucket：没有桶指向 symoffset 之后的符号时，不能把 symoffset 当链起点去读
    /// `chains.add(0)`；应直接返回 symoffset（只有本地符号，没有导出符号）。
    #[test]
    fn gnu_symbol_count_empty_buckets_returns_symoffset() {
        let mut buf = vec![0u8; 32];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());  // nbuckets
        buf[4..8].copy_from_slice(&7u32.to_le_bytes());  // symoffset
        buf[8..12].copy_from_slice(&0u32.to_le_bytes()); // bloom_size
        // bucket[0] 保持 0：没有符号落在 hash 链里
        let n = unsafe { gnu_symbol_count(buf.as_ptr() as usize) }.unwrap();
        assert_eq!(n, 7);
    }

    #[test]
    fn gnu_hash_matches_glibc_values() {
        // 标准 GNU hash：h = 5381；h = h*33 + c。期望值由该定义复算（beta9 原测试常量为臆造值，从未真正通过）
        assert_eq!(gnu_hash(b"printf"), 0x156b_2bb8);
        assert_eq!(gnu_hash(b"malloc"), 0x0d39_ad3d);
        assert_ne!(gnu_hash(b"printf"), gnu_hash(b"printf\0"));
    }

    #[test]
    fn sysv_hash_is_stable() {
        assert_eq!(sysv_hash(b"printf"), sysv_hash(b"printf"));
        assert_ne!(sysv_hash(b"printf"), sysv_hash(b"malloc"));
    }

    #[test]
    fn alignment_uses_runtime_page_size() {
        let ps = page_size();
        assert!(ps == 4096 || ps == 16384 || ps > 0);
        assert_eq!(align_down(0x1234, 4096), 0x1000);
        assert_eq!(align_up(0x1001, 4096), 0x2000);
    }

    #[test]
    fn tls_and_textrel_errors_are_distinct() {
        assert_ne!(format!("{:?}", ElfLoadError::UnsupportedClass),
                   format!("{:?}", ElfLoadError::TextReloc));
    }

    #[test]
    fn relocation_type_table_is_arch_specific() {
        assert_eq!(reloc::MACHINE, if cfg!(target_pointer_width = "64") { 183 } else { 40 });
        assert!(reloc::RELATIVE > 0 && reloc::IRELATIVE > reloc::RELATIVE);
    }

    /// 最小 ELF64：LOAD(R, off 0, va 0) + LOAD(RX) + PT_DYNAMIC。只填 parse_elf 会读的字段。
    #[cfg(target_pointer_width = "64")]
    fn minimal_elf64(rx_off: usize, rx_va: usize) -> Vec<u8> {
        let mut b = vec![0u8; 0x2100];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELFCLASS64
        b[5] = 1; // little endian
        b[6] = 1; // EV_CURRENT
        b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        b[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        b[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum
        let mut ph = |i: usize, t: u32, fl: u32, off: usize, va: usize, fsz: usize, msz: usize| {
            let o = 64 + i * 56;
            b[o..o + 4].copy_from_slice(&t.to_le_bytes());
            b[o + 4..o + 8].copy_from_slice(&fl.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&(off as u64).to_le_bytes());
            b[o + 16..o + 24].copy_from_slice(&(va as u64).to_le_bytes());
            b[o + 32..o + 40].copy_from_slice(&(fsz as u64).to_le_bytes());
            b[o + 40..o + 48].copy_from_slice(&(msz as u64).to_le_bytes());
            b[o + 48..o + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };
        ph(0, PT_LOAD, 4, 0, 0, 0x1000, 0x1000);            // R：ELF 头/dynsym/dynstr
        ph(1, PT_LOAD, 5, rx_off, rx_va, 0x100, 0x100);     // RX
        ph(2, PT_DYNAMIC, 6, 0x100, 0x100, 0x30, 0x30);     // 动态段落在第一个 R 段里
        // 动态表：DT_STRTAB / DT_SYMTAB / DT_NULL
        let dyn_entries: [(i64, u64); 3] = [(DT_STRTAB, 0x40), (DT_SYMTAB, 0x80), (DT_NULL, 0)];
        for (k, (tag, v)) in dyn_entries.iter().enumerate() {
            let o = 0x100 + k * 16;
            b[o..o + 8].copy_from_slice(&tag.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    /// 可被 load() 真正加载的最小 ELF64：R + RW 两个 PT_LOAD、PT_DYNAMIC、
    /// DT_GNU_HASH，以及导出符号 `foo`。不含 DT_INIT/INIT_ARRAY，宿主 x86 上
    /// 也能安全跑完整 load → find_symbol → unload 流程。
    #[cfg(target_pointer_width = "64")]
    fn minimal_elf64_with_gnu_hash() -> Vec<u8> {
        let mut b = vec![0u8; 0x1100];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELFCLASS64
        b[5] = 1; // little endian
        b[6] = 1; // EV_CURRENT
        b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        b[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        b[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[56..58].copy_from_slice(&4u16.to_le_bytes()); // e_phnum
        let mut ph = |i: usize, t: u32, fl: u32, off: usize, va: usize, fsz: usize, msz: usize| {
            let o = 64 + i * 56;
            b[o..o + 4].copy_from_slice(&t.to_le_bytes());
            b[o + 4..o + 8].copy_from_slice(&fl.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&(off as u64).to_le_bytes());
            b[o + 16..o + 24].copy_from_slice(&(va as u64).to_le_bytes());
            b[o + 32..o + 40].copy_from_slice(&(fsz as u64).to_le_bytes());
            b[o + 40..o + 48].copy_from_slice(&(msz as u64).to_le_bytes());
            b[o + 48..o + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };
        // R 与 RW 共享 0x0000-0x1000 这一页（R 只到 0x800）。旧 MAP_FIXED
        // 第二轮映射会把 R 段尾页整页清零，这组布局专门用来抓这个回归。
        ph(0, PT_LOAD, 4, 0, 0, 0x800, 0x800);            // R：头/dynstr/dynsym/gnu.hash
        ph(1, PT_LOAD, 6, 0x800, 0x800, 0x100, 0x100);    // RW：foo 符号所在段，共享同一页
        ph(2, PT_DYNAMIC, 6, 0x200, 0x200, 0x60, 0x60);   // 动态段落在 R 段里
        ph(3, PT_GNU_EH_FRAME, 4, 0x500, 0x500, 0x20, 0x20); // 头擦除后必须仍保留
        let entries: [(i64, u64); 6] = [
            (DT_STRTAB, 0x300), (DT_SYMTAB, 0x380), (DT_GNU_HASH, 0x400),
            (DT_STRSZ, 8), (DT_SYMENT, 24), (DT_NULL, 0),
        ];
        for (k, (tag, val)) in entries.iter().enumerate() {
            let o = 0x200 + k * 16;
            b[o..o + 8].copy_from_slice(&tag.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
        }
        // dynstr: "\0foo\0"
        b[0x300] = 0;
        b[0x301..0x304].copy_from_slice(b"foo");
        // dynsym[1]: st_name=1, st_info=GLOBAL|OBJECT, st_shndx=1, st_value=0x1000
        let sym = 0x380 + 24;
        b[sym..sym + 4].copy_from_slice(&1u32.to_le_bytes());
        b[sym + 4] = 0x10;
        b[sym + 6..sym + 8].copy_from_slice(&1u16.to_le_bytes());
        b[sym + 8..sym + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        b[sym + 16..sym + 24].copy_from_slice(&8u64.to_le_bytes());
        // .gnu.hash: nbuckets=1, symoffset=1, bloom_size=1, bloom_shift=0
        let gh = 0x400;
        b[gh..gh + 4].copy_from_slice(&1u32.to_le_bytes());
        b[gh + 4..gh + 8].copy_from_slice(&1u32.to_le_bytes());
        b[gh + 8..gh + 12].copy_from_slice(&1u32.to_le_bytes());
        b[gh + 12..gh + 16].copy_from_slice(&0u32.to_le_bytes());
        // bloom 8 bytes（0x410..0x418），bucket[0]=1（0x418），chain[0]=hash|1（0x41c）
        let bloom_bit = 1u64 << (gnu_hash(b"foo") % 64);
        b[gh + 16..gh + 24].copy_from_slice(&bloom_bit.to_le_bytes());
        b[gh + 24..gh + 28].copy_from_slice(&1u32.to_le_bytes());
        b[gh + 28..gh + 32].copy_from_slice(&(gnu_hash(b"foo") | 1).to_le_bytes());
        b
    }

    /// 最小 ET_DYN：R + RX + RW 三个 PT_LOAD、PT_DYNAMIC、DT_INIT_ARRAY、
    /// 可选标准/Android RELR。init_array[0] 指向 RX 段里的 `ret`，用于验证
    /// RELR 是否真的把相对偏移加上 load bias。
    #[cfg(target_pointer_width = "64")]
    fn minimal_elf64_relr(standard_relr: bool, android_relr: bool, init_value: usize) -> Vec<u8> {
        let mut b = vec![0u8; 0x3000];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[16..18].copy_from_slice(&3u16.to_le_bytes());
        b[18..20].copy_from_slice(&183u16.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[52..54].copy_from_slice(&64u16.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&4u16.to_le_bytes());
        let mut ph = |i: usize, t: u32, fl: u32, off: usize, va: usize, fsz: usize, msz: usize| {
            let o = 64 + i * 56;
            b[o..o + 4].copy_from_slice(&t.to_le_bytes());
            b[o + 4..o + 8].copy_from_slice(&fl.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&(off as u64).to_le_bytes());
            b[o + 16..o + 24].copy_from_slice(&(va as u64).to_le_bytes());
            b[o + 32..o + 40].copy_from_slice(&(fsz as u64).to_le_bytes());
            b[o + 40..o + 48].copy_from_slice(&(msz as u64).to_le_bytes());
            b[o + 48..o + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };
        ph(0, PT_LOAD, 4, 0, 0, 0x800, 0x800);
        ph(1, PT_LOAD, 5, 0x1000, 0x1000, 0x100, 0x100);
        ph(2, PT_LOAD, 6, 0x2000, 0x2000, 0x100, 0x100);
        ph(3, PT_DYNAMIC, 6, 0x200, 0x200, 0x100, 0x100);
        // RX 段里的可返回桩（host 按本机架构执行；ELF 本身仍标 AArch64）。
        #[cfg(target_arch = "x86_64")]
        b[0x1000..0x1001].copy_from_slice(&[0xC3]);
        #[cfg(target_arch = "aarch64")]
        b[0x1000..0x1004].copy_from_slice(&[0xC0, 0x03, 0x5F, 0xD6]);
        b[0x2000..0x2008].copy_from_slice(&(init_value as u64).to_le_bytes());
        b[0x500] = 0; // dynstr 空串
        // RELR 表：一条 even entry = init_array 的相对 vaddr。
        b[0x300..0x308].copy_from_slice(&0x2000u64.to_le_bytes());

        let mut entries: Vec<(i64, u64)> = vec![
            (DT_STRTAB, 0x500), (DT_SYMTAB, 0x400), (DT_STRSZ, 0x10),
            (DT_SYMENT, 24), (DT_INIT_ARRAY, 0x2000), (DT_INIT_ARRAYSZ, 8),
        ];
        if standard_relr {
            entries.extend([(DT_RELR, 0x300), (DT_RELRSZ, 8), (DT_RELRENT, 8)]);
        }
        if android_relr {
            entries.extend([(DT_ANDROID_RELR, 0x300), (DT_ANDROID_RELRSZ, 8), (DT_ANDROID_RELRENT, 8)]);
        }
        entries.push((DT_NULL, 0));
        assert!(entries.len() * 16 <= 0x100);
        for (k, (tag, val)) in entries.iter().enumerate() {
            let o = 0x200 + k * 16;
            b[o..o + 8].copy_from_slice(&tag.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
        }
        b
    }

    /// 端到端回归：真正走 `load()` 的映射 / 重定位收口 / GNU hash 导出符号 /
    /// `find_symbol()` / `unload()`。上一版 `parsed.gnu_hash` 未加 bias，会在
    /// 这里解引用零页，宿主单测直接 SIGSEGV，提前暴露软重启根因。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn load_minimal_elf_with_gnu_hash_end_to_end() {
        let bytes = minimal_elf64_with_gnu_hash();
        let handle = load(&bytes).expect("minimal ELF load");
        let p = handle.find_symbol("foo").expect("exported foo");
        assert!(!p.is_null(), "foo 的地址不能是 null");
        unsafe { handle.unload() };
    }

    /// v0.5.4：装载后首 4 字节魔数必须消失，但导出符号、phdr 快照与
    /// EH_FRAME 元数据仍完整；证明擦除只碰头，不碰动态链接数据。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn load_erases_elf_magic_but_keeps_dynamic_metadata() {
        let bytes = minimal_elf64_with_gnu_hash();
        let handle = load(&bytes).expect("minimal ELF load");
        let base = handle.base;
        let magic = unsafe { std::slice::from_raw_parts(base as *const u8, 4) };
        assert_ne!(magic, b"\x7fELF", "ELF 魔数必须已擦除");
        assert_eq!(magic, &[0u8; 4], "首 4 字节必须是零");
        let ehdr = unsafe { std::slice::from_raw_parts(base as *const u8, 64) };
        assert!(ehdr.iter().all(|b| *b == 0), "完整 ELF 头必须清零");
        assert!(handle.find_symbol("foo").is_some(), "符号表必须仍可解析");
        let snap = private_modules_snapshot();
        let row = snap.iter().find(|s| s.0 == base).expect("模块快照必须存在");
        assert!(row.5.is_some(), "phdr_copy 必须保留");
        assert!(row.6.is_some(), "eh_frame_hdr 必须保留");
        unsafe { handle.unload() };
    }

    #[test]
    fn elf_header_erase_refuses_exec_or_short_first_load_and_metadata_overlap() {
        let mut parsed = Parsed::default();
        let exec_first = [Segment { vaddr: 0, filesz: 64, memsz: 64, flags: PF_X, ..Default::default() }];
        assert_eq!(safe_private_elf_header_addr(&parsed, &exec_first, 0, 8), None);
        let short_first = [Segment { vaddr: 0, filesz: 63, memsz: 64, flags: 4, ..Default::default() }];
        assert_eq!(safe_private_elf_header_addr(&parsed, &short_first, 0, 8), None);
        let good = [Segment { vaddr: 0, filesz: 0x800, memsz: 0x800, flags: 4, ..Default::default() }];
        assert_eq!(safe_private_elf_header_addr(&parsed, &good, 0x1000, 8), Some(0x1000));
        parsed.dynamic_vaddr = 0;
        parsed.dynamic_size = 0x40;
        assert_eq!(safe_private_elf_header_addr(&parsed, &good, 0x1000, 8), None,
            "头区间与 PT_DYNAMIC 重叠时必须跳过");
    }

    /// 纯字节切片解析：这段 ELF 从未被 mmap，解析过程不允许碰任何进程内地址。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn find_symbol_in_elf_bytes_resolves_without_live_memory() {
        let bytes = minimal_elf64_with_gnu_hash();
        let parsed = parse_elf(&bytes).expect("parse minimal ELF");
        assert_eq!(vaddr_to_file_offset(&parsed, 0x300, 4), Some(0x300));
        assert_eq!(find_symbol_in_elf_bytes(&bytes, &parsed, "foo", None), Some((0x1000, 0)));
    }

    #[test]
    fn bounded_cstr_rejects_out_of_bounds_and_unterminated() {
        let mut terminated = b"abc\0XYZ".to_vec();
        let ptr = terminated.as_mut_ptr() as usize;
        assert_eq!(bounded_cstr(ptr, terminated.len(), 0), Some("abc"));
        assert_eq!(bounded_cstr(ptr, terminated.len(), terminated.len()), None);
        assert_eq!(bounded_cstr(0, terminated.len(), 0), None);

        let unterminated = b"abcd";
        assert_eq!(
            bounded_cstr(unterminated.as_ptr() as usize, unterminated.len(), 0),
            None
        );
        let invalid_utf8 = [0xffu8, 0];
        assert_eq!(
            bounded_cstr(invalid_utf8.as_ptr() as usize, invalid_utf8.len(), 0),
            None
        );
    }

    /// st_name 越界 / dynstr 无 NUL 都必须安全返回 None，不能进入裸 C 字符串解引用。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn find_symbol_in_elf_bytes_rejects_corrupt_name_offset() {
        let mut out_of_range = minimal_elf64_with_gnu_hash();
        let sym = 0x380 + 24;
        out_of_range[sym..sym + 4].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
        let parsed = parse_elf(&out_of_range).expect("parse out-of-range st_name");
        assert_eq!(find_symbol_in_elf_bytes(&out_of_range, &parsed, "foo", None), None);

        let mut no_nul = minimal_elf64_with_gnu_hash();
        no_nul[0x301..0x308].copy_from_slice(b"fooxxxx");
        let parsed = parse_elf(&no_nul).expect("parse unterminated dynstr");
        assert_eq!(find_symbol_in_elf_bytes(&no_nul, &parsed, "foo", None), None);
    }

    /// R 段只到 0x800、RW 段从 0x800 开始，两者共享同一页。旧 MAP_FIXED
    /// 第二轮映射会清零 R 段尾部（dynstr/dynsym/gnu.hash 全在其中）。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn load_shared_page_pt_loads_keep_first_segment() {
        let bytes = minimal_elf64_with_gnu_hash();
        let handle = load(&bytes).expect("shared-page minimal ELF load");
        assert!(handle.find_symbol("foo").is_some());
        unsafe { handle.unload() };
    }

    /// 只含 Android 私有 RELR、不含标准 DT_RELR 时，init_array 的相对偏移
    /// 必须被 RELR 加上 bias，并真正执行 RX 段的返回桩。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn load_applies_dt_android_relr_to_init_array() {
        let bytes = minimal_elf64_relr(false, true, 0x1000);
        let handle = load(&bytes).expect("Android RELR load");
        unsafe { handle.unload() };
    }

    /// 标准 DT_RELR 与 Android DT_ANDROID_RELR 指向同一张表时只允许执行一次；
    /// 双重重定位会把 init_array 指针推到映射区间外，被落点守卫拒绝。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn load_deduplicates_identical_dt_relr_and_dt_android_relr() {
        let bytes = minimal_elf64_relr(true, true, 0x1000);
        let handle = load(&bytes).expect("deduplicated RELR load");
        unsafe { handle.unload() };
    }

    /// 未重定位的 init_array 原始偏移 0xb9350 必须返回 RelocOutOfBounds，
    /// 绝不能传给 transmute 裸跳。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn load_rejects_unrelocated_init_array_entry() {
        let bytes = minimal_elf64_relr(false, false, 0xb9350);
        let err = match load(&bytes) {
            Ok(_) => panic!("unrelocated init_array must be rejected"),
            Err(e) => e,
        };
        assert_eq!(err.downcast_ref::<ElfLoadError>(), Some(&ElfLoadError::RelocOutOfBounds));
    }

    fn sleb(mut v: i128) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            let more = !((v == 0 && byte & 0x40 == 0) || (v == -1 && byte & 0x40 != 0));
            out.push(byte | if more { 0x80 } else { 0 });
            if !more { return out; }
        }
    }

    /// APS2 的 addend 是跨组持久差分状态；第一组逐条累加，第二组省略
    /// HAS_ADDEND 时必须归零并传 Some(0)，不能报 InvalidHeader。
    #[test]
    fn decode_android_relocs_aps2_delta_addend_and_zero_addend_group() {
        let mut data = b"APS2".to_vec();
        for v in [4i128, 0x100] { data.extend(sleb(v)); }
        // group 1: 3 条，HAS_ADDEND，不按 addend 分组，每条读 delta。
        data.extend(sleb(3));
        data.extend(sleb(APS2_GROUP_HAS_ADDEND as i128));
        for (delta, add) in [(0i128, 0x100i128), (0x10, 0x20), (0x10, -0x10)] {
            data.extend(sleb(delta));
            data.extend(sleb(0)); // r_info
            data.extend(sleb(add));
        }
        // group 2: 1 条，无 HAS_ADDEND，addend 必须归零且不读 addend 字段。
        data.extend(sleb(1));
        data.extend(sleb(0));
        data.extend(sleb(0x8));
        data.extend(sleb(0)); // r_info
        let mut got = Vec::new();
        decode_android_relocs(&data, true, 8, |off, sym, typ, add| {
            got.push((off, sym, typ, add));
            Ok(())
        }).expect("APS2 delta addend stream");
        assert_eq!(got, vec![
            (0x100, 0, 0, Some(0x100)),
            (0x110, 0, 0, Some(0x120)),
            (0x120, 0, 0, Some(0x110)),
            (0x128, 0, 0, Some(0)),
        ]);
    }

    /// RELRO 尾页与 PF_W 数据共享时，必须回退到 align_down，不能把 .data 锁成只读。
    #[test]
    fn relro_bounds_keeps_writable_data_page_writable() {
        let ps = 0x1000usize;
        let relro = Segment { vaddr: 0x1000, memsz: 0x800, ..Default::default() };
        let loads = [
            Segment { vaddr: 0x1000, memsz: 0x800, flags: PF_W, ..Default::default() },
            Segment { vaddr: 0x1800, memsz: 0x100, flags: PF_W, ..Default::default() },
        ];
        assert_eq!(relro_bounds(Some(relro), &loads, 0, ps), None);
    }

    #[test]
    fn relro_bounds_aligns_up_without_writable_tail() {
        let ps = 0x1000usize;
        let relro = Segment { vaddr: 0x1000, memsz: 0x800, ..Default::default() };
        let loads = [Segment { vaddr: 0x1000, memsz: 0x800, flags: PF_W, ..Default::default() }];
        assert_eq!(relro_bounds(Some(relro), &loads, 0, ps), Some((0x1000, 0x2000)));
    }

    /// deferred_ifuncs 必须在权限收口后按入队顺序执行，且 addend 正确叠加。
    #[test]
    fn deferred_ifuncs_apply_in_order() {
        let mut slots = [0usize; 3];
        let p0 = slots.as_mut_ptr() as usize;
        let p1 = unsafe { slots.as_mut_ptr().add(1) as usize };
        let p2 = unsafe { slots.as_mut_ptr().add(2) as usize };
        let deferred = [
            DeferredIfunc { target: p0, resolver: 1, addend: 0 },
            DeferredIfunc { target: p1, resolver: 2, addend: 5 },
            DeferredIfunc { target: p2, resolver: 3, addend: -3 },
        ];
        let mut order = Vec::new();
        apply_deferred_ifuncs(&deferred, |_| true, |r| {
            order.push(r);
            Some((r + 1) * 10)
        }).unwrap();
        assert_eq!(order, vec![1, 2, 3]);
        assert_eq!(slots, [20, 35, 37]);
    }

    /// 快照必须持有 CString 所有权：模块被摘掉后，快照里的名字仍可安全读取。
    #[test]
    fn private_module_snapshot_keeps_cstring_alive() {
        let base = 0xDEAD_BEEFusize;
        {
            let mut modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
            modules.retain(|m| m.base != base);
            modules.push(PrivateModule {
                base, size: 0x1000, bias: base, phdr: 0, phnum: 0,
                phdr_copy: None,
                name: CString::new("snapshot-test.so").unwrap(),
                exports: Vec::new(), export_versions: Vec::new(), export_hidden: Vec::new(),
                tls_modid: 0, tls_memsz: 0, tls_align: 1, tls_init: Vec::new(),
                eh_frame_hdr: None, exidx: None,
            });
        }
        let snapshot = private_modules_snapshot();
        {
            let mut modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
            modules.retain(|m| m.base != base);
        }
        let entry = snapshot.iter().find(|e| e.0 == base).expect("snapshot entry");
        assert_eq!(entry.3.as_bytes(), b"snapshot-test.so");
    }

    #[test]
    fn tls_node_keeps_original_mmap_address() {
        let node = TlsNode {
            modid: 1, raw: 0x1000, base: 0x1800, size: 0x2000,
            next: ptr::null_mut(),
        };
        assert_eq!(node.raw, 0x1000);
        assert_eq!(node.base, 0x1800);
    }

    #[cfg(target_pointer_width = "64")]
    fn retarget_dynamic64(b: &mut [u8], entries: &[(i64, u64)]) {
        let ph2 = 64 + 2 * 56;
        let off = 0x400usize;
        b[ph2 + 8..ph2 + 16].copy_from_slice(&(off as u64).to_le_bytes());
        b[ph2 + 16..ph2 + 24].copy_from_slice(&(off as u64).to_le_bytes());
        b[ph2 + 32..ph2 + 40].copy_from_slice(&((entries.len() * 16) as u64).to_le_bytes());
        for (k, (tag, val)) in entries.iter().enumerate() {
            let o = off + k * 16;
            b[o..o + 8].copy_from_slice(&tag.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
        }
    }

    /// 回归：第一个只读 LOAD（装着 dynsym/dynstr/rela）必须参与映射。
    /// beta9 原版把它过滤掉，目标进程一读重定位项就 SIGSEGV。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn first_readonly_load_segment_is_kept() {
        let parsed = parse_elf(&minimal_elf64(0x2000, 0x2000)).unwrap();
        let loads = select_loads(&parsed, 4096).unwrap();
        assert_eq!(loads.len(), 2, "R + RX 两个段都要映射");
        assert_eq!((loads[0].offset, loads[0].vaddr, loads[0].flags), (0, 0, 4));
        // 动态表（0x100）必须落在某个被保留的段里
        assert!(loads.iter().any(|s| s.vaddr <= 0x100 && 0x100 < s.vaddr + s.memsz));
    }

    /// 用真实产物回归（ZL_TEST_ELF64 / ZL_TEST_ELF32 指向 .so；未设置则跳过）：
    /// beta9 原 `load()` 会把 vaddr=0 的首个只读 LOAD 丢掉，这里断言它被保留，
    /// 且 .rela.dyn / .rela.plt 的地址都落在保留段里。
    #[test]
    fn real_artifact_keeps_first_load_and_covers_relocations() {
        // parse_elf 按目标位宽校验 ELF class，只能测与宿主同位宽的真实产物（32 位由 armv7 目标另行验证）
        let var = if cfg!(target_pointer_width = "64") { "ZL_TEST_ELF64" } else { "ZL_TEST_ELF32" };
        let ps = 4096usize;
        if let Ok(path) = std::env::var(var) {
            let bytes = std::fs::read(&path).unwrap();
            let parsed = parse_elf(&bytes).unwrap();
            let loads = select_loads(&parsed, ps).unwrap();
            let first = loads.iter().min_by_key(|s| s.vaddr).unwrap();
            assert_eq!((first.offset, first.vaddr), (0, 0), "{var}: 首个 LOAD 必须从文件偏移 0 / vaddr 0 开始");
            assert_eq!(first.flags & (PF_X | PF_W), 0, "{var}: 首个 LOAD 是只读段");
            // 真正的要求：动态表里的 symtab/strtab/rela 指针全部落在 vaddr=0 的首段内
            for (tag, val) in parsed.dynamic.iter().filter(|(t, _)| {
                matches!(*t, DT_SYMTAB | DT_STRTAB | DT_RELA | DT_JMPREL)
            }) {
                assert!(*val >= first.vaddr && *val < first.vaddr + first.memsz,
                        "{var}: tag {tag} -> 0x{val:x} 不在首段 [0, 0x{:x}) 内", first.memsz);
            }
            let span = |a: usize, n: usize| loads.iter().any(|s| a >= s.vaddr && a + n <= s.vaddr + s.memsz);
            for (tag, val) in parsed.dynamic.iter().filter(|(t, _)| {
                matches!(*t, DT_RELA | DT_REL | DT_JMPREL | DT_STRTAB | DT_SYMTAB | DT_INIT_ARRAY | DT_FINI_ARRAY)
            }) {
                assert!(span(*val, 1), "{var}: d_val 0x{val:x} (tag {tag}) 不在任何保留段内");
            }
            // 16K 页：Windows/旧链接器产物 offset≢vaddr，必须显式拒绝；NDK r27 产物 offset≡vaddr，应可加载
            let mis16 = loads.iter().any(|s| (s.offset ^ s.vaddr) & 0x3fff != 0);
            let r16 = select_loads(&parsed, 0x4000);
            if mis16 {
                assert_eq!(r16.unwrap_err().downcast::<ElfLoadError>().unwrap(),
                           ElfLoadError::MisalignedSegment, "{var}: 16K 页上应报 MisalignedSegment");
            } else {
                assert!(r16.is_ok(), "{var}: offset≡vaddr 的产物在 16K 页上应可加载");
            }
        }
    }

    /// 4K 对齐的库放到 16K 页上：offset ≢ vaddr，必须拒绝而不是错位映射。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn misaligned_segment_is_rejected_on_16k_pages() {
        let parsed = parse_elf(&minimal_elf64(0x1000, 0x2000)).unwrap();
        assert!(select_loads(&parsed, 0x4000).unwrap_err().downcast::<ElfLoadError>().unwrap()
                == ElfLoadError::MisalignedSegment);
        assert!(select_loads(&parsed, 0x1000).is_ok());
    }

    /// v0.5.3 R2：16 KB 对齐 ELF 在 ps=16384 下必须可映射，且 RELRO/I-cache
    /// 区间全部按 16 KB 页边界收口；段表用 0x4000 对齐的 R/RX/RW 三段。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn sixteen_k_aligned_elf_loads_and_bounds() {
        let ps = 0x4000usize;
        let loads = vec![
            Segment { offset: 0, vaddr: 0, filesz: 0x1000, memsz: 0x1000, flags: 4, align: 0x4000 },
            Segment { offset: 0x4000, vaddr: 0x4000, filesz: 0x2000, memsz: 0x2000, flags: PF_X, align: 0x4000 },
            Segment { offset: 0x8000, vaddr: 0x8000, filesz: 0x1000, memsz: 0x1000, flags: PF_W, align: 0x4000 },
        ];
        let parsed = Parsed { segments: loads.clone(), ..Default::default() };
        let selected = select_loads(&parsed, ps).expect("16 KB aligned ELF must load on 16 KB pages");
        assert_eq!(selected.len(), 3, "全部 memsz>0 的 PT_LOAD 都要保留");

        let bias = 0x7000_0000usize;
        let ranges = exec_cache_ranges(&selected, bias, ps);
        assert_eq!(ranges, vec![(bias + 0x4000, bias + 0x8000)],
                   "PF_X 段按 16 KB 向上取整，不能扫到邻段");

        let relro = Segment { vaddr: 0x4000, memsz: 0x1000, ..Default::default() };
        assert_eq!(relro_bounds(Some(relro), &selected, bias, ps),
                   Some((bias + 0x4000, bias + 0x8000)),
                   "RELRO 尾页必须按 16 KB 页收口");
    }

    /// v0.5.3 R2：4 KB 旧库在 16 KB 页上必须优雅降级为 MisalignedSegment，
    /// 不能进入映射阶段。这里用纯段表覆盖 offset/vaddr 模 0x4000 不一致。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn four_k_legacy_segments_degrade_to_misaligned_on_16k() {
        let parsed = Parsed {
            segments: vec![
                Segment { offset: 0, vaddr: 0, filesz: 0x1000, memsz: 0x1000, flags: 4, align: 0x1000 },
                Segment { offset: 0x1000, vaddr: 0x2000, filesz: 0x1000, memsz: 0x1000, flags: PF_X, align: 0x1000 },
            ],
            ..Default::default()
        };
        let err = select_loads(&parsed, 0x4000).expect_err("4 KB legacy must be rejected on 16 KB");
        assert_eq!(err.downcast::<ElfLoadError>().unwrap(), ElfLoadError::MisalignedSegment);
        assert!(select_loads(&parsed, 0x1000).is_ok(), "4 KB 设备上同一段表仍可加载");
    }

    /// DT_VERDEF 精确版本：默认导出可命中，VERSYM_HIDDEN 历史版本默认跳过，
    /// 但显式 want_ver 仍能按版本名精确命中。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn verdef_matches_exact_version_and_skips_hidden_by_default() {
        let mut bytes = minimal_elf64_with_gnu_hash();
        let mut parsed = parse_elf(&bytes).expect("minimal elf");
        parsed.strtab_size = 16;
        bytes[0x308..0x30e].copy_from_slice(b"VER_1\0");
        // versym: [0, 2, 0]；符号 1 默认版本号 2。
        bytes[0x500..0x506].copy_from_slice(&[0, 0, 2, 0, 0, 0]);
        // Elf_Verdef @0x600：version=1, cnt=1, ndx=2, aux=20, next=0
        let vd = 0x600usize;
        bytes[vd..vd + 2].copy_from_slice(&1u16.to_le_bytes());
        bytes[vd + 2..vd + 4].copy_from_slice(&0u16.to_le_bytes());
        bytes[vd + 4..vd + 6].copy_from_slice(&2u16.to_le_bytes());
        bytes[vd + 6..vd + 8].copy_from_slice(&1u16.to_le_bytes());
        bytes[vd + 8..vd + 12].copy_from_slice(&0u32.to_le_bytes());
        bytes[vd + 12..vd + 16].copy_from_slice(&20u32.to_le_bytes());
        bytes[vd + 16..vd + 20].copy_from_slice(&0u32.to_le_bytes());
        // Elf_Verdaux @0x614：name=8 ("VER_1"), next=0
        bytes[vd + 20..vd + 24].copy_from_slice(&8u32.to_le_bytes());
        bytes[vd + 24..vd + 28].copy_from_slice(&0u32.to_le_bytes());
        parsed.versym_vaddr = Some(0x500);
        parsed.verdef_vaddr = Some(vd);
        parsed.verdef_num = 1;
        let vd_off = vaddr_to_file_offset(&parsed, vd, 20).expect("vd off");
        let defs = parse_verdef_table(&bytes, vd_off, 1, 0x300, 16).expect("defs");
        assert_eq!(defs.get(&2).map(|s| s.as_str()), Some("VER_1"));

        assert_eq!(find_symbol_in_elf_bytes(&bytes, &parsed, "foo", None),
                   Some((0x1000, 0)), "默认版本应命中");
        assert_eq!(find_symbol_in_elf_bytes(&bytes, &parsed, "foo", Some("VER_1")),
                   Some((0x1000, 0)), "精确版本应命中");

        // 把符号 1 标成 VERSYM_HIDDEN：无 want_ver 时跳过，精确 want_ver 仍命中。
        bytes[0x502..0x504].copy_from_slice(&0x8002u16.to_le_bytes());
        assert_eq!(find_symbol_in_elf_bytes(&bytes, &parsed, "foo", None), None,
                   "隐藏历史版本不能覆盖默认导出");
        assert_eq!(find_symbol_in_elf_bytes(&bytes, &parsed, "foo", Some("VER_1")),
                   Some((0x1000, 0)), "显式版本仍应精确命中隐藏版本");
        assert_eq!(find_symbol_in_elf_bytes(&bytes, &parsed, "foo", Some("VER_2")), None);
    }

    /// 首次未缓存的 LoadedLib：scan 先读盘并填充 parsed，之后才判断版本段；
    /// 若目标版本不存在，必须返回 None，不能用默认 dlsym 命中未版本化符号。
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn versioned_dlsym_uncached_lib_with_version_section_does_not_fall_back_to_default() {
        let mut bytes = minimal_elf64_with_gnu_hash();
        // 把 PT_DYNAMIC 扩到 0x90，追加 DT_VERSYM/DT_VERDEF/DT_VERDEFNUM。
        let dyn_ph = 64 + 2 * 56;
        bytes[dyn_ph + 32..dyn_ph + 40].copy_from_slice(&0x90u64.to_le_bytes());
        bytes[dyn_ph + 40..dyn_ph + 48].copy_from_slice(&0x90u64.to_le_bytes());
        let entries: [(i64, u64); 4] = [(DT_VERSYM, 0x500), (DT_VERDEF, 0x600), (DT_VERDEFNUM, 1), (DT_NULL, 0)];
        for (k, (tag, val)) in entries.iter().enumerate() {
            let o = 0x200 + (5 + k) * 16;
            bytes[o..o + 8].copy_from_slice(&tag.to_le_bytes());
            bytes[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
        }
        // dynstr 扩容并写入版本名；符号 foo 的默认版本索引仍是 2。
        let strsz = 0x200 + 3 * 16;
        bytes[strsz + 8..strsz + 16].copy_from_slice(&0x20u64.to_le_bytes());
        bytes[0x308..0x30e].copy_from_slice(b"VER_1\0");
        bytes[0x500..0x506].copy_from_slice(&[0, 0, 2, 0, 0, 0]);
        let vd = 0x600usize;
        bytes[vd..vd + 2].copy_from_slice(&1u16.to_le_bytes());
        bytes[vd + 2..vd + 4].copy_from_slice(&0u16.to_le_bytes());
        bytes[vd + 4..vd + 6].copy_from_slice(&2u16.to_le_bytes());
        bytes[vd + 6..vd + 8].copy_from_slice(&1u16.to_le_bytes());
        bytes[vd + 8..vd + 12].copy_from_slice(&0u32.to_le_bytes());
        bytes[vd + 12..vd + 16].copy_from_slice(&20u32.to_le_bytes());
        bytes[vd + 16..vd + 20].copy_from_slice(&0u32.to_le_bytes());
        bytes[vd + 20..vd + 24].copy_from_slice(&8u32.to_le_bytes());
        bytes[vd + 24..vd + 28].copy_from_slice(&0u32.to_le_bytes());

        let path = std::env::temp_dir().join(format!(
            "zl_v027_versioned_uncached_{}.so", std::process::id()));
        std::fs::write(&path, &bytes).expect("write temp elf");
        let lib = LoadedLib {
            soname: "libc.so.6".to_string(),
            base: 0,
            path: path.to_string_lossy().into_owned(),
            parsed: std::cell::RefCell::new(None),
        };
        unsafe {
            // 证明“错误回退”真的会命中一个默认符号：libc 的 malloc 必须可见。
            let h = libc::dlopen(b"libc.so.6\0".as_ptr() as *const libc::c_char,
                                 RTLD_NOLOAD | libc::RTLD_LAZY);
            assert!(!h.is_null(), "宿主 libc.so.6 必须可 NOLOAD 打开");
            assert!(!libc::dlsym(h, b"malloc\0".as_ptr() as *const libc::c_char).is_null());
            libc::dlclose(h);
            assert_eq!(
                versioned_dlsym("libc.so.6", "malloc", Some("VER_MISSING"), std::slice::from_ref(&lib)),
                None,
                "目标库有版本段但版本不存在时不得回退默认符号");
        }
        assert!(lib.parsed.borrow().is_some(), "首次 scan 后必须已填充 parsed");
        let _ = std::fs::remove_file(path);
    }

    /// SysV hash 查找必须真的比对符号名（beta9 原版只走链不比对，永远 None）。
    #[test]
    fn sysv_lookup_matches_by_name() {
        // 构造 .hash: nbucket=1, nchain=3; bucket[0]=1; chain: [0]=0,[1]=2,[2]=0
        // dynsym[1]="foo" shndx=1, dynsym[2]="bar" shndx=1；dynstr 从 0 起
        let mut mem = vec![0u8; 0x400];
        mem[0..4].copy_from_slice(&1u32.to_le_bytes());
        mem[4..8].copy_from_slice(&3u32.to_le_bytes());
        mem[8..12].copy_from_slice(&1u32.to_le_bytes()); // bucket
        mem[12..16].copy_from_slice(&0u32.to_le_bytes()); // chain[0]
        mem[16..20].copy_from_slice(&2u32.to_le_bytes()); // chain[1] -> 2
        mem[20..24].copy_from_slice(&0u32.to_le_bytes()); // chain[2]
        let symtab = 0x100usize;
        let strtab = 0x200usize;
        let syment = 24usize;
        let mut put = |idx: usize, name: &str| {
            let o = symtab + idx * syment;
            mem[o..o + 4].copy_from_slice(&(name.len() as u32 * 0 + idx as u32 * 4).to_le_bytes()); // st_name
            mem[o + 4] = 0x12; // STB_GLOBAL|STT_FUNC
            mem[o + 6..o + 8].copy_from_slice(&1u16.to_le_bytes()); // shndx
        };
        put(1, "foo\0");
        put(2, "bar\0");
        mem[strtab + 4..strtab + 8].copy_from_slice(b"foo\0");
        mem[strtab + 8..strtab + 12].copy_from_slice(b"bar\0");
        let hash = 0usize;
        let base = mem.as_ptr() as usize;
        unsafe {
            assert_eq!(sysv_lookup(base + hash, "foo", base + symtab, syment, base + strtab, 16, 3), Some(1));
            assert_eq!(sysv_lookup(base + hash, "bar", base + symtab, syment, base + strtab, 16, 3), Some(2));
            assert_eq!(sysv_lookup(base + hash, "baz", base + symtab, syment, base + strtab, 16, 3), None);
        }
    }

    /// 没有 hash 表时的符号数上界来自 dynstr-dynsym 地址差，而不是 strtab_size。
    #[test]
    fn dynsym_bound_uses_strtab_gap() {
        let mut p = Parsed::default();
        p.symtab_vaddr = 0x100;
        p.strtab_vaddr = 0x310;
        p.syment = 24;
        p.strtab_size = 0x10000; // 原版会把这个当成"符号数×24"
        assert_eq!(dynsym_count_bounded(&p), (0x310 - 0x100) / 24);
        p.strtab_vaddr = 0x50; // 布局异常：估不出就按 0
        assert_eq!(dynsym_count_bounded(&p), 0);
    }

    #[test]
    fn sleb128_decoding_handles_negative_and_positive() {
        let mut pos = 0usize;
        assert_eq!(decode_sleb128(&[0x00], &mut pos).unwrap(), 0);
        let mut pos = 0usize;
        assert_eq!(decode_sleb128(&[0x7f], &mut pos).unwrap(), -1);
        let mut pos = 0usize;
        assert_eq!(decode_sleb128(&[0x80, 0x01], &mut pos).unwrap(), 128);
        let mut pos = 0usize;
        assert_eq!(decode_sleb128(&[0x80, 0x7f], &mut pos).unwrap(), -128);
    }

    fn encode_sleb128(v: isize) -> Vec<u8> {
        let mut v = v;
        let mut out = Vec::new();
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            let more = !((v == 0 && byte & 0x40 == 0) || (v == -1 && byte & 0x40 != 0));
            out.push(byte | if more { 0x80 } else { 0 });
            if !more { break; }
        }
        out
    }

    fn push_sleb(out: &mut Vec<u8>, v: isize) { out.extend_from_slice(&encode_sleb128(v)); }

    fn decode_aps2_for_test(data: &[u8], is_rela: bool, ptr_sz: usize) -> Vec<(usize, usize, u32, Option<isize>)> {
        let mut out = Vec::new();
        decode_android_relocs(data, is_rela, ptr_sz, |off, sym, typ, add| {
            out.push((off, sym, typ, add));
            Ok(())
        }).unwrap();
        out
    }

    #[test]
    fn aps2_all_grouped_flags_are_decoded() {
        let mut d = b"APS2".to_vec();
        push_sleb(&mut d, 3);
        push_sleb(&mut d, 0x100);
        push_sleb(&mut d, 3);
        push_sleb(&mut d, 0xf); // INFO | OFFSET_DELTA | ADDEND | HAS_ADDEND
        push_sleb(&mut d, ((5isize) << 32) | 1027);
        push_sleb(&mut d, 0x10);
        push_sleb(&mut d, 8);
        let got = decode_aps2_for_test(&d, true, 8);
        assert_eq!(got, vec![
            (0x110, 5, 1027, Some(8)),
            (0x120, 5, 1027, Some(8)),
            (0x130, 5, 1027, Some(8)),
        ]);
    }

    #[test]
    fn aps2_grouped_info_and_per_record_addend() {
        let mut d = b"APS2".to_vec();
        push_sleb(&mut d, 3);
        push_sleb(&mut d, 0x200);
        // 第一组：不分组，单条 RELA。
        push_sleb(&mut d, 1);
        push_sleb(&mut d, 0x8);
        push_sleb(&mut d, 0x20);
        push_sleb(&mut d, ((1isize) << 32) | 1027);
        push_sleb(&mut d, 4);
        // 第二组：共享 info，逐条 offset_delta / addend。
        push_sleb(&mut d, 2);
        push_sleb(&mut d, 0x9); // INFO | HAS_ADDEND
        push_sleb(&mut d, ((2isize) << 32) | 1027);
        push_sleb(&mut d, 0x10);
        push_sleb(&mut d, 6);
        push_sleb(&mut d, 0x10);
        push_sleb(&mut d, 7);
        let got = decode_aps2_for_test(&d, true, 8);
        assert_eq!(got, vec![
            (0x220, 1, 1027, Some(4)),
            (0x230, 2, 1027, Some(10)),
            (0x240, 2, 1027, Some(17)),
        ]);
    }

    #[test]
    fn aps2_grouped_delta_and_addend() {
        let mut d = b"APS2".to_vec();
        push_sleb(&mut d, 2);
        push_sleb(&mut d, 0x300);
        push_sleb(&mut d, 2);
        push_sleb(&mut d, 0xe); // OFFSET_DELTA | ADDEND | HAS_ADDEND
        push_sleb(&mut d, 0x10);
        push_sleb(&mut d, 9);
        push_sleb(&mut d, ((3isize) << 32) | 1027);
        push_sleb(&mut d, ((4isize) << 32) | 1027);
        let got = decode_aps2_for_test(&d, true, 8);
        assert_eq!(got, vec![
            (0x310, 3, 1027, Some(9)),
            (0x320, 4, 1027, Some(9)),
        ]);
    }

    #[test]
    fn aps2_real_lld_fixture_is_decoded() {
        // NDK 27 lld `--pack-dyn-relocs=android` 生成的 56 字节流：
        // 第一组 GROUPED_BY_INFO|HAS_ADDEND（共享 info=1027），第二组仅 HAS_ADDEND。
        let hex = "41505332070003098308f0cc00f0cc0008e85e08680408f80281888080d000c0540881888080e00000b02081828080300008818280803000";
        let d: Vec<u8> = (0..hex.len()).step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        let got = decode_aps2_for_test(&d, true, 8);
        assert_eq!(got, vec![
            (0x2670, 0, 1027, Some(9840)),
            (0x2678, 0, 1027, Some(5592)),
            (0x2680, 0, 1027, Some(5568)),
            (0x27f8, 5, 1025, Some(0)),
            (0x2800, 6, 1025, Some(0)),
            (0x3830, 3, 257, Some(0)),
            (0x3838, 3, 257, Some(0)),
        ]);
    }

    #[test]
    fn aps2_rejects_truncated_and_mismatched_counts() {
        // 缺 group_size：只有头、总数和初始 offset。
        let mut d = b"APS2".to_vec();
        push_sleb(&mut d, 1);
        push_sleb(&mut d, 0);
        assert!(decode_android_relocs(&d, true, 8, |_, _, _, _| Ok(())).is_err());
        // 组内声明 2 条，但总数只有 1 条。
        let mut d = b"APS2".to_vec();
        push_sleb(&mut d, 1);
        push_sleb(&mut d, 0);
        push_sleb(&mut d, 2);
        push_sleb(&mut d, 0x8);
        assert!(decode_android_relocs(&d, true, 8, |_, _, _, _| Ok(())).is_err());
        // 节尾夹带非零垃圾。
        let mut d = b"APS2".to_vec();
        push_sleb(&mut d, 1);
        push_sleb(&mut d, 0);
        push_sleb(&mut d, 1);
        push_sleb(&mut d, 0x8);
        push_sleb(&mut d, 0);
        push_sleb(&mut d, 0);
        push_sleb(&mut d, 0);
        d.push(0x7f);
        assert!(decode_android_relocs(&d, true, 8, |_, _, _, _| Ok(())).is_err());
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn parses_dt_relr_and_android_rela_tags() {
        let mut b = minimal_elf64(0x2000, 0x2000);
        retarget_dynamic64(&mut b, &[
            (DT_STRTAB, 0x40), (DT_SYMTAB, 0x80),
            (DT_RELR, 0x180), (DT_RELRSZ, 8),
            (DT_ANDROID_RELA, 0x188), (DT_ANDROID_RELASZ, 16), (DT_NULL, 0),
        ]);
        let p = parse_elf(&b).unwrap();
        assert_eq!(p.relr, Some(0x180));
        assert_eq!(p.relr_sz, 8);
        assert_eq!(p.android_rel, Some(0x188));
        assert_eq!(p.android_rel_sz, 16);
        assert!(p.android_rel_is_rela);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn pt_tls_is_recorded_not_rejected() {
        let mut b = minimal_elf64(0x2000, 0x2000);
        retarget_dynamic64(&mut b, &[(DT_STRTAB, 0x40), (DT_SYMTAB, 0x80), (DT_NULL, 0)]);
        b[56..58].copy_from_slice(&5u16.to_le_bytes());
        let o = 64 + 4 * 56;
        b[o..o + 4].copy_from_slice(&PT_TLS.to_le_bytes());
        b[o + 4..o + 8].copy_from_slice(&6u32.to_le_bytes());
        b[o + 8..o + 16].copy_from_slice(&0x900u64.to_le_bytes());
        b[o + 16..o + 24].copy_from_slice(&0x900u64.to_le_bytes());
        b[o + 32..o + 40].copy_from_slice(&0u64.to_le_bytes());
        b[o + 40..o + 48].copy_from_slice(&0x20u64.to_le_bytes());
        let p = parse_elf(&b).unwrap();
        let tls = p.tls.expect("PT_TLS 必须被记录而不是拒绝");
        assert_eq!((tls.vaddr, tls.memsz), (0x900, 0x20));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn pt_tls_rejects_filesz_over_memsz_and_accepts_tbss() {
        let mut b = minimal_elf64(0x2000, 0x2000);
        retarget_dynamic64(&mut b, &[(DT_STRTAB, 0x40), (DT_SYMTAB, 0x80), (DT_NULL, 0)]);
        b[56..58].copy_from_slice(&5u16.to_le_bytes());
        let o = 64 + 4 * 56;
        b[o..o + 4].copy_from_slice(&PT_TLS.to_le_bytes());
        b[o + 4..o + 8].copy_from_slice(&6u32.to_le_bytes());
        b[o + 8..o + 16].copy_from_slice(&0x900u64.to_le_bytes());
        b[o + 16..o + 24].copy_from_slice(&0x900u64.to_le_bytes());
        // filesz=0x40 > memsz=0x20：必须拒绝，不能让 copy 越界。
        b[o + 32..o + 40].copy_from_slice(&0x40u64.to_le_bytes());
        b[o + 40..o + 48].copy_from_slice(&0x20u64.to_le_bytes());
        assert_eq!(parse_elf(&b).unwrap_err().downcast::<ElfLoadError>().unwrap(),
                   ElfLoadError::TlsMalformed);

        // filesz=0 && memsz>0 是合法 .tbss；解析必须记录 memsz，初始化镜像为空。
        b[o + 32..o + 40].copy_from_slice(&0u64.to_le_bytes());
        let tls = parse_elf(&b).unwrap().tls.expect("tbss 必须被记录");
        assert_eq!((tls.filesz, tls.memsz), (0, 0x20));
    }

    static CXA_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    extern "C" fn cxa_test_cb(_arg: *mut libc::c_void) {
        CXA_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn private_cxa_atexit_is_module_scoped() {
        CXA_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);
        private_cxa_atexit(cxa_test_cb as usize, 0, 0x1111);
        private_cxa_atexit(cxa_test_cb as usize, 0, 0x2222);
        private_cxa_finalize(0x1111);
        assert_eq!(CXA_COUNT.load(std::sync::atomic::Ordering::SeqCst), 1,
                   "只应执行目标模块自己的析构项");
        private_cxa_finalize(0);
        assert_eq!(CXA_COUNT.load(std::sync::atomic::Ordering::SeqCst), 2);
        // 静态约束：私有实现不得调用宿主 libc 的 __cxa_atexit
        let src = include_str!("elf_loader.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let needle = format!("libc::{}", "__cxa_atexit");
        assert!(!prod.contains(&needle), "禁止写宿主 libc 全局 exit-handler 表");
    }

    static PHDR_SEEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    extern "C" fn phdr_test_cb(_info: *const DlPhdrInfo, _sz: usize, _data: *mut libc::c_void) -> libc::c_int {
        PHDR_SEEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        1 // 命中第一个私有模块就停，避免继续走系统 solist
    }

    struct PhdrProbe {
        base: usize,
        seen: std::sync::atomic::AtomicUsize,
        phdr_type: std::sync::atomic::AtomicU32,
        adds: std::sync::atomic::AtomicU64,
        subs: std::sync::atomic::AtomicU64,
    }

    extern "C" fn phdr_probe_cb(info: *const DlPhdrInfo, _sz: usize, data: *mut libc::c_void) -> libc::c_int {
        let p = unsafe { &*(data as *const PhdrProbe) };
        let i = unsafe { &*info };
        if i.dlpi_addr == p.base {
            p.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            p.adds.store(i.dlpi_adds, std::sync::atomic::Ordering::SeqCst);
            p.subs.store(i.dlpi_subs, std::sync::atomic::Ordering::SeqCst);
            if !i.dlpi_phdr.is_null() {
                let ph = unsafe { &*(i.dlpi_phdr as *const ElfPhdr) };
                p.phdr_type.store(ph.p_type, std::sync::atomic::Ordering::SeqCst);
            }
            return 1;
        }
        0
    }

    #[test]
    fn dl_iterate_phdr_exposes_valid_eh_frame_and_tracks_adds_subs() {
        let base = 0x7200_0000usize;
        let adds_before = PRIVATE_DLPI_ADDS.load(std::sync::atomic::Ordering::SeqCst);
        let subs_before = PRIVATE_DLPI_SUBS.load(std::sync::atomic::Ordering::SeqCst);
        let phdr = ElfPhdr { p_type: PT_LOAD, ..ElfPhdr::default() };
        PRIVATE_MODULES.lock().unwrap().push(PrivateModule {
            base, size: 0x3000, bias: base, phdr: 0xdead_beef, phnum: 1,
            phdr_copy: Some(std::sync::Arc::new(vec![phdr])),
            name: CString::new("eh-frame-test.so").unwrap(),
            exports: Vec::new(), export_versions: Vec::new(), export_hidden: Vec::new(),
            tls_modid: 0, tls_memsz: 0, tls_align: 1, tls_init: Vec::new(),
            eh_frame_hdr: Some((base + 0x100, 0x20)), exidx: None,
        });
        PRIVATE_DLPI_ADDS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let probe = PhdrProbe {
            base,
            seen: std::sync::atomic::AtomicUsize::new(0),
            phdr_type: std::sync::atomic::AtomicU32::new(0),
            adds: std::sync::atomic::AtomicU64::new(0),
            subs: std::sync::atomic::AtomicU64::new(0),
        };
        let r = private_dl_iterate_phdr(phdr_probe_cb, &probe as *const _ as *mut c_void);
        assert_eq!(r, 1);
        assert_eq!(probe.seen.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(probe.phdr_type.load(std::sync::atomic::Ordering::SeqCst), PT_LOAD,
                   "dlpi_phdr 必须指向可读的堆副本，而不是野指针");
        assert!(probe.adds.load(std::sync::atomic::Ordering::SeqCst) >= adds_before + 1);
        assert_eq!(probe.subs.load(std::sync::atomic::Ordering::SeqCst), subs_before);
        unregister_private_module(base);
        assert_eq!(PRIVATE_DLPI_SUBS.load(std::sync::atomic::Ordering::SeqCst), subs_before + 1);
    }

    #[test]
    fn private_dl_iterate_phdr_visits_private_modules() {
        PHDR_SEEN.store(0, std::sync::atomic::Ordering::SeqCst);
        let base = 0x7000_0000usize;
        PRIVATE_MODULES.lock().unwrap().push(PrivateModule {
            base, size: 0x3000, bias: base, phdr: base + 64, phnum: 3,
            phdr_copy: None,
            name: std::ffi::CString::new("unit-test.so").unwrap(),
            exports: Vec::new(), export_versions: Vec::new(), export_hidden: Vec::new(),
            tls_modid: 0, tls_memsz: 0, tls_align: 1, tls_init: Vec::new(),
            eh_frame_hdr: None, exidx: None,
        });
        let r = private_dl_iterate_phdr(phdr_test_cb, std::ptr::null_mut());
        PRIVATE_MODULES.lock().unwrap().retain(|m| m.base != base);
        assert_eq!(r, 1);
        assert_eq!(PHDR_SEEN.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn private_dladdr_resolves_registered_module_and_nearest_symbol() {
        let base = 0x7100_0000usize;
        {
            let mut modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
            modules.retain(|m| m.base != base);
            modules.push(PrivateModule {
                base, size: 0x3000, bias: base, phdr: 0, phnum: 0,
                phdr_copy: None,
                name: CString::new("dladdr-test.so").unwrap(),
                exports: vec![
                    (base + 0x100, CString::new("foo").unwrap()),
                    (base + 0x200, CString::new("bar").unwrap()),
                ],
                export_versions: Vec::new(), export_hidden: Vec::new(),
                tls_modid: 0, tls_memsz: 0, tls_align: 1, tls_init: Vec::new(),
                eh_frame_hdr: None, exidx: None,
            });
        }
        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        let hit = private_dladdr((base + 0x100) as *const c_void, &mut info);
        assert_eq!(hit, 1);
        assert_eq!(info.dli_fbase, base as *mut c_void);
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(info.dli_fname) }.to_str().unwrap(), "dladdr-test.so");
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(info.dli_sname) }.to_str().unwrap(), "foo");
        assert_eq!(info.dli_saddr, (base + 0x100) as *mut c_void);

        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        assert_eq!(private_dladdr((base + 0x180) as *const c_void, &mut info), 1);
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(info.dli_sname) }.to_str().unwrap(), "foo");

        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        assert_eq!(private_dladdr((base + 0x280) as *const c_void, &mut info), 1);
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(info.dli_sname) }.to_str().unwrap(), "bar");

        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        let _ = private_dladdr((base + 0x4000) as *const c_void, &mut info);
        // 私有表未命中，允许透传宿主 dladdr；但绝不能命中我们的模拟模块。
        assert_ne!(info.dli_fbase, base as *mut c_void);
        PRIVATE_MODULES.lock().unwrap().retain(|m| m.base != base);
    }

    #[test]
    fn private_dladdr_non_private_address_does_not_recurse() {
        // 真机根因回归：loader 把 bridge 的 GOT dladdr 重定向到 zlb_private_dladdr，
        // 若未命中私有模块时再调 libc::dladdr，就会尾递归回自身并烧满 CPU。
        // 取一个确定非私有的 libc 函数地址，调用必须正常返回（0 或 1），不得卡死。
        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        let r = private_dladdr(libc::getpid as *const c_void, &mut info);
        assert!(r == 0 || r == 1, "system dladdr returned unexpected {r}");
        if r == 1 {
            assert!(!info.dli_fname.is_null(), "dladdr hit must provide dli_fname");
        }
    }

    static MEMFD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn memfd_fd_count() -> usize {
        fs::read_dir("/proc/self/fd").map(|rd| rd.filter_map(|e| e.ok()).filter(|e| {
            fs::read_link(e.path()).map(|p| p.to_string_lossy().contains("memfd:"))
                .unwrap_or(false)
        }).count()).unwrap_or(0)
    }

    #[test]
    fn can_file_back_exec_segment_allows_isolated_rx_and_rejects_overlap_or_rwx() {
        let ps = 0x1000;
        let r = Segment { offset: 0, vaddr: 0, filesz: 0x1200, memsz: 0x1200, flags: 4, align: ps };
        let isolated_rx = Segment { offset: 0x2000, vaddr: 0x2000, filesz: 0x100, memsz: 0x100, flags: PF_X, align: ps };
        let rw = Segment { offset: 0x3000, vaddr: 0x3000, filesz: 0x100, memsz: 0x100, flags: 6, align: ps };
        let overlap_rx = Segment { offset: 0x1000, vaddr: 0x1000, filesz: 0x100, memsz: 0x100, flags: PF_X, align: ps };
        let hole_rx = Segment { offset: 0x6000, vaddr: 0x6000, filesz: 0x100, memsz: 0x200, flags: PF_X, align: ps };
        let rwx = Segment { offset: 0x7000, vaddr: 0x7000, filesz: 0x100, memsz: 0x100, flags: 7, align: ps };
        let loads = [r, isolated_rx, rw, overlap_rx, hole_rx, rwx];
        assert!(can_file_back_exec_segment(&loads[1], &loads, ps));
        // r 的 0x1200 尾页覆盖 0x1000-0x2000，overlap_rx 与它共享页。
        assert!(!can_file_back_exec_segment(&loads[3], &loads, ps));
        assert!(!can_file_back_exec_segment(&loads[4], &loads, ps));
        assert!(!can_file_back_exec_segment(&loads[5], &loads, ps));
        assert!(!can_file_back_exec_segment(&loads[2], &loads, ps));
    }

    #[test]
    fn create_sealed_exec_memfd_closes_immediately_on_drop() {
        let _guard = MEMFD_TEST_LOCK.lock().unwrap();
        let fd = create_sealed_exec_memfd(&[0x41; 0x40], 0x1000).expect("sealed memfd");
        let raw = fd.as_raw_fd();
        let seals = unsafe { libc::fcntl(raw, libc::F_GET_SEALS) };
        assert_eq!(seals, 0x0e, "必须同时封住 write/grow/shrink");
        drop(fd);
        let rc = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        assert_eq!(rc, -1, "OwnedFd drop 后 fd 必须已关闭");
    }

    #[test]
    fn load_minimal_elf_with_file_backed_pf_x_is_not_anonymous_exec() {
        let _guard = MEMFD_TEST_LOCK.lock().unwrap();
        let bytes = minimal_elf64(0x1000, 0x1000);
        let before = memfd_fd_count();
        let handle = load(&bytes).expect("file-backed minimal ELF load");
        assert_eq!(memfd_fd_count(), before, "load 后不得残留 memfd FD");
        let rx_addr = handle.base + 0x1000;
        let maps = fs::read_to_string("/proc/self/maps").expect("read maps");
        let line = maps.lines()
            .find(|l| {
                l.split_whitespace().next()
                    .and_then(|r| r.split('-').next())
                    .and_then(|s| usize::from_str_radix(s, 16).ok())
                    .map(|p| p == rx_addr)
                    .unwrap_or(false)
            })
            .expect("rx 页必须在 maps 里");
        assert!(line.split_whitespace().nth(1).unwrap_or("").contains("r-xp"),
                "PF_X 段必须是 r-xp: {line}");
        assert!(line.contains("memfd"), "PF_X 段必须由 memfd 文件背书，不能匿名: {line}");
        unsafe { handle.unload() };
    }

    #[test]
    fn parse_symbol_versions_maps_versym_to_soname_and_version() {
        let mut buf = vec![0u8; 0x300];
        let base = buf.as_ptr() as usize;
        let lo = base;
        let hi = base + buf.len();
        // versym[0..4] = [0, 1, 2, 0]；dynsym[2] 要求 foo.so 的 VER_1。
        buf[0x80..0x88].copy_from_slice(&[0, 0, 1, 0, 2, 0, 0, 0]);
        buf[0x100..0x10e].copy_from_slice(b"\0foo.so\0VER_1\0");
        let vn = 0x200usize;
        buf[vn..vn + 2].copy_from_slice(&1u16.to_le_bytes()); // vn_version
        buf[vn + 2..vn + 4].copy_from_slice(&1u16.to_le_bytes()); // vn_cnt
        buf[vn + 4..vn + 8].copy_from_slice(&1u32.to_le_bytes()); // vn_file -> "foo.so"
        buf[vn + 8..vn + 12].copy_from_slice(&16u32.to_le_bytes()); // vn_aux
        buf[vn + 12..vn + 16].copy_from_slice(&0u32.to_le_bytes()); // vn_next
        let aux = vn + 16;
        buf[aux..aux + 4].copy_from_slice(&0u32.to_le_bytes()); // hash
        buf[aux + 4..aux + 6].copy_from_slice(&0u16.to_le_bytes()); // flags
        buf[aux + 6..aux + 8].copy_from_slice(&2u16.to_le_bytes()); // vna_other
        buf[aux + 8..aux + 12].copy_from_slice(&8u32.to_le_bytes()); // vna_name -> VER_1
        buf[aux + 12..aux + 16].copy_from_slice(&0u32.to_le_bytes()); // vna_next
        let vt = parse_symbol_versions(base + 0x80, 0, 0, base + vn, 1, 4, base + 0x100, 16, lo, hi)
            .expect("version table");
        assert_eq!(vt.required_soname(2), Some("foo.so"));
        assert_eq!(vt.required_soname(1), None);
        assert_eq!(vt.versions.get(&2).map(|v| v.1.as_str()), Some("VER_1"));
    }

    #[test]
    fn required_soname_handles_index_1_and_skips_index_0() {
        let mut versions = HashMap::new();
        versions.insert(2u16, ("libfoo.so".to_string(), "VER_1".to_string()));
        let table = SymbolVersionTable { versym: vec![0, 2, 0], versions, definitions: HashMap::new() };
        assert_eq!(table.required_soname(0), None);
        assert_eq!(table.required_soname(1), Some("libfoo.so"));
        assert_eq!(table.required_soname(2), None);
    }

    #[test]
    fn parse_symbol_versions_allows_empty_vn_cnt_entry() {
        let mut buf = vec![0u8; 0x300];
        let base = buf.as_ptr() as usize;
        let lo = base;
        let hi = base + buf.len();
        buf[0x80..0x88].copy_from_slice(&[0, 0, 1, 0, 0, 0, 0, 0]);
        let vn = 0x200usize;
        buf[vn..vn + 2].copy_from_slice(&1u16.to_le_bytes()); // vn_version
        buf[vn + 2..vn + 4].copy_from_slice(&0u16.to_le_bytes()); // vn_cnt = 0
        buf[vn + 4..vn + 8].copy_from_slice(&0u32.to_le_bytes()); // vn_file 忽略
        buf[vn + 8..vn + 12].copy_from_slice(&0u32.to_le_bytes()); // vn_aux = 0
        buf[vn + 12..vn + 16].copy_from_slice(&0u32.to_le_bytes()); // vn_next = 0
        let table = parse_symbol_versions(base + 0x80, 0, 0, base + vn, 1, 4,
            base + 0x100, 16, lo, hi).expect("empty vn_cnt 必须允许");
        assert!(table.versions.is_empty());
    }

    #[test]
    fn versym_hidden_bit_marks_non_default_export() {
        let table = SymbolVersionTable { versym: vec![0, 0x8002, 2], versions: HashMap::new(), definitions: HashMap::new() };
        assert!(table.is_hidden_export(1));
        assert!(!table.is_hidden_export(2));
    }

    #[test]
    fn elf_load_error_kind_tag_matches_variants() {
        assert_eq!(ElfLoadError::TextReloc.kind_tag(), "TextReloc");
        assert_eq!(ElfLoadError::MissingSymbol("x".into()).kind_tag(), "MissingSymbol");
        assert_eq!(ElfLoadError::UnsupportedReloc(99).kind_tag(), "UnsupportedReloc");
        assert_eq!(ElfLoadError::MisalignedSegment.kind_tag(), "MisalignedSegment");
        for e in [ElfLoadError::InvalidHeader, ElfLoadError::OutOfBounds,
                  ElfLoadError::MapFailed(1), ElfLoadError::RelocOutOfBounds] {
            assert!(!e.kind_tag().is_empty());
        }
    }

    #[test]
    fn parse_symbol_versions_rejects_out_of_bounds_and_cycle() {
        let mut buf = vec![0u8; 0x300];
        let base = buf.as_ptr() as usize;
        let lo = base;
        let hi = base + buf.len();
        buf[0x80..0x88].copy_from_slice(&[0, 0, 1, 0, 2, 0, 0, 0]);
        buf[0x100..0x10e].copy_from_slice(b"\0foo.so\0VER_1\0");
        let vn = 0x200usize;
        buf[vn..vn + 2].copy_from_slice(&1u16.to_le_bytes());
        buf[vn + 2..vn + 4].copy_from_slice(&1u16.to_le_bytes());
        buf[vn + 4..vn + 8].copy_from_slice(&1u32.to_le_bytes());
        buf[vn + 8..vn + 12].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        buf[vn + 12..vn + 16].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse_symbol_versions(base + 0x80, 0, 0, base + vn, 1, 4, base + 0x100, 16, lo, hi).is_err());
        // vn_next 也会被 checked_add + in_range 拦住，不可形成环。
        buf[vn + 8..vn + 12].copy_from_slice(&16u32.to_le_bytes());
        buf[vn + 12..vn + 16].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        assert!(parse_symbol_versions(base + 0x80, 0, 0, base + vn, 1, 4, base + 0x100, 16, lo, hi).is_err());
    }

    #[test]
    fn normalize_tls_align_handles_zero_and_non_power_of_two() {
        assert_eq!(normalize_tls_align(0), 16);
        assert_eq!(normalize_tls_align(1), 16);
        assert_eq!(normalize_tls_align(24), 32);
        assert_eq!(normalize_tls_align(64), 64);
        assert_eq!(normalize_tls_align(1 << 21), 1 << 20);
    }

    #[test]
    fn tls_destructor_safe_after_module_unload() {
        let _serial = TLS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = 0x6200_0000usize;
        let modid = alloc_tls_modid().expect("modid");
        PRIVATE_MODULES.lock().unwrap().push(PrivateModule {
            base, size: 0x1000, bias: base, phdr: 0, phnum: 0,
            phdr_copy: None,
            name: CString::new("tls-unload-test.so").unwrap(),
            exports: Vec::new(), export_versions: Vec::new(), export_hidden: Vec::new(),
            tls_modid: modid, tls_memsz: 32, tls_align: 16, tls_init: vec![0x5a; 32],
            eh_frame_hdr: None, exidx: None,
        });
        let alloc_before = TLS_ALLOC_COUNT.load(std::sync::atomic::Ordering::SeqCst);
        let free_before = TLS_FREE_COUNT.load(std::sync::atomic::Ordering::SeqCst);
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let p = tls_block_current(modid).expect("TLS block");
            unsafe { assert_eq!(*(p as *const u8), 0x5a); }
            tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(30));
        });
        rx.recv().expect("thread allocated");
        // 模块先卸载，线程后退出；析构仍只依赖 TlsNode.raw/size。
        unregister_private_module(base);
        handle.join().expect("TLS destructor thread");
        assert!(TLS_ALLOC_COUNT.load(std::sync::atomic::Ordering::SeqCst) > alloc_before);
        assert!(TLS_FREE_COUNT.load(std::sync::atomic::Ordering::SeqCst) > free_before);
    }

    #[test]
    fn tls_multithread_alloc_and_reclaim_zero_leak() {
        let _serial = TLS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = 0x6300_0000usize;
        let modid = alloc_tls_modid().expect("modid");
        PRIVATE_MODULES.lock().unwrap().push(PrivateModule {
            base, size: 0x1000, bias: base, phdr: 0, phnum: 0,
            phdr_copy: None,
            name: CString::new("tls-multithread-test.so").unwrap(),
            exports: Vec::new(), export_versions: Vec::new(), export_hidden: Vec::new(),
            tls_modid: modid, tls_memsz: 64, tls_align: 16, tls_init: vec![0x11; 64],
            eh_frame_hdr: None, exidx: None,
        });
        let alloc_before = TLS_ALLOC_COUNT.load(std::sync::atomic::Ordering::SeqCst);
        let free_before = TLS_FREE_COUNT.load(std::sync::atomic::Ordering::SeqCst);
        let handles: Vec<_> = (0..4).map(|_| std::thread::spawn(move || {
            let p = tls_block_current(modid).expect("TLS block");
            unsafe {
                assert_eq!(*(p as *const u8), 0x11);
                *(p as *mut u8) = 0x22; // 线程私有，不应影响其他线程。
            }
            p
        })).collect();
        let bases: Vec<usize> = handles.into_iter().map(|h| h.join().expect("thread")).collect();
        // 每个线程独立 mmap，地址理论上可以相同（各自进程地址空间相同但线程共享）；
        // 这里只验证全部成功分配，回收计数归零。
        assert_eq!(bases.len(), 4);
        assert_eq!(TLS_ALLOC_COUNT.load(std::sync::atomic::Ordering::SeqCst) - alloc_before, 4);
        assert_eq!(TLS_FREE_COUNT.load(std::sync::atomic::Ordering::SeqCst) - free_before, 4,
                   "线程退出后必须全部 munmap/free，不能泄漏 TLS 块");
        unregister_private_module(base);
    }



    #[test]
    fn property_exec_cache_ranges_are_aligned_monotonic_and_cover_only_x_pages() {
        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            }
        }

        let mut rng = SplitMix64(0xE1F0_0008_0000_0003);
        for _ in 0..500 {
            let ps = if rng.next_u64() % 2 == 0 { 4096usize } else { 16384usize };
            let bias = ((rng.next_u64() % 0x1000) as usize) * ps;
            let count = (rng.next_u64() % 8 + 1) as usize;
            let mut loads = Vec::with_capacity(count);
            for _ in 0..count {
                let vaddr = (rng.next_u64() % 0x40_0000) as usize;
                let memsz = (rng.next_u64() % 0x10_000 + 1) as usize;
                let filesz = (rng.next_u64() as usize) % memsz.max(1);
                let flags = 4 | if rng.next_u64() % 2 == 0 { PF_X } else { 2 };
                loads.push(Segment { offset: 0, vaddr, filesz, memsz, flags, align: ps });
            }
            let ranges = exec_cache_ranges(&loads, bias, ps);
            for &(start, end) in &ranges {
                assert_eq!(start % ps, 0, "range start must be page aligned");
                assert_eq!(end % ps, 0, "range end must be page aligned");
                assert!(start < end, "empty range must be filtered");
            }
            for pair in ranges.windows(2) {
                assert!(pair[0].1 <= pair[1].0, "ranges overlap: {ranges:?}");
            }
            for &(start, end) in &ranges {
                let mut page = start;
                while page < end {
                    let page_end = page + ps;
                    let covered = loads.iter().any(|s| {
                        if s.flags & PF_X == 0 { return false; }
                        let s_start = bias + align_down(s.vaddr, ps);
                        let s_end = bias + align_up(s.vaddr + s.memsz.max(s.filesz), ps);
                        s_start < page_end && page < s_end
                    });
                    assert!(covered, "page [{page:#x},{page_end:#x}) not covered by PF_X segment");
                    page = page_end;
                }
            }
        }
    }

    #[test]
    fn split_versioned_symbol_parses_single_and_double_at() {
        assert_eq!(split_versioned_symbol("malloc@@LIBC"), ("malloc", Some("LIBC")));
        assert_eq!(split_versioned_symbol("open@LIBC_N"), ("open", Some("LIBC_N")));
        assert_eq!(split_versioned_symbol("printf"), ("printf", None));
        assert_eq!(split_versioned_symbol("sym@@"), ("sym", None));
        assert_eq!(split_versioned_symbol("sym@"), ("sym", None));
    }

    #[test]
    fn relr_rejects_unaligned_size_and_bad_ent() {
        let ptr = std::mem::size_of::<usize>();
        let bad_ent = if ptr == 8 { 4 } else { 8 };
        assert!(validate_relr_layout(0, 0, ptr).is_ok(), "empty table must be skipped");
        assert!(validate_relr_layout(ptr * 2, 0, ptr).is_ok(), "zero ent means ptr size");
        assert!(validate_relr_layout(ptr * 2, ptr, ptr).is_ok());
        assert!(validate_relr_layout(ptr * 2 + 1, ptr, ptr).is_err());
        assert!(validate_relr_layout(ptr * 2, bad_ent, ptr).is_err());
    }
}
