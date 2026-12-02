//! v0.1-beta9：自研用户态 ELF 加载器（**不调用系统 linker 加载目标模块**）。
//!
//! 设计目标：
//!   * 模块与桥接库不走 `dlopen` / `android_dlopen_ext`，因此不会进入 bionic 的
//!     `soinfo` 链表，`dl_iterate_phdr` / `solist` 枚举里看不到它们；
//!   * `maps` 里也不出现 `/dev/zloader-lsposed/...` 或 `/data/adb/...` ——
//!     可执行段用**空名、 sealing 过的 memfd** 做文件背书映射，
//!     数据段用匿名映射，映射完立刻 `close(mfd)`；
//!   * 兼容 SELinux：不给 `untrusted_app` 制造匿名 `PROT_WRITE|PROT_EXEC` 页，
//!     内核看到的是 `r-xp` 的文件映射，不触发 `execmem` 拒绝。
//!
//! 回退边界（beta9 明确要求，别擅自"优化"掉）：
//!   * 动态 `PT_TLS`（`p_memsz > 0`）→ `UnsupportedTls`，调用方无缝回退 memfd+dlopen；
//!     忽略 TLS 会让 TLS 变量解引用到错误地址，运行期随机崩。
//!   * `DT_TEXTREL` → `TextReloc`，同理回退。
//!   * 未支持的重定位类型 → `UnsupportedReloc(type)`，同理回退。
//!   * 强未定义符号找不到 → `MissingSymbol`，卸载已映射区间后回退。
//!
//! 常驻 Root 的 beta8 路径完全不动：只有显式开关关闭、或上面任一不可安全处理时
//! 才回退到旧路径，确保零回退基线。

#![allow(clippy::missing_safety_doc)]
#![allow(unsafe_op_in_unsafe_fn)]

use std::collections::HashMap;
use std::ffi::{c_void, CStr};
use std::fs;
use std::os::fd::AsRawFd;
use std::ptr;

use anyhow::Result;
use memfd::{FileSeal, MemfdOptions};

// ---------------------------------------------------------------------------
// 常量
// ---------------------------------------------------------------------------

const ET_DYN: u16 = 3;
const EM_AARCH64: u16 = 183;
const EM_ARM: u16 = 40;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_TLS: u32 = 7;
const PT_GNU_RELRO: u32 = 0x6474_e552;

const PF_X: u32 = 1;
const PF_W: u32 = 2;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
const DT_STRSZ: i64 = 10;
const DT_SYMENT: i64 = 11;
const DT_INIT: i64 = 12;
const DT_FINI: i64 = 13;
const DT_REL: i64 = 17;
const DT_RELSZ: i64 = 18;
const DT_RELENT: i64 = 19;
const DT_PLTREL: i64 = 20;
const DT_JMPREL: i64 = 23;
const DT_PLTRELSZ: i64 = 2;
const DT_INIT_ARRAY: i64 = 25;
const DT_FINI_ARRAY: i64 = 26;
const DT_INIT_ARRAYSZ: i64 = 27;
const DT_FINI_ARRAYSZ: i64 = 28;
const DT_GNU_HASH: i64 = 0x6fff_f5ef;
const DT_TEXTREL: i64 = 22;

// 重定位类型
#[cfg(target_pointer_width = "64")]
mod reloc {
    pub const RELATIVE: u32 = 1027; // R_AARCH64_RELATIVE
    pub const GLOB_DAT: u32 = 1025; // R_AARCH64_GLOB_DAT
    pub const JUMP_SLOT: u32 = 1026; // R_AARCH64_JUMP_SLOT
    pub const ABS: u32 = 257; // R_AARCH64_ABS64
    pub const IRELATIVE: u32 = 1032; // R_AARCH64_IRELATIVE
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
    UnsupportedTls,
    TextReloc,
    UnsupportedReloc(u32),
    MissingSymbol(String),
    NoDynamic,
    MapFailed(i32),
    MemfdFailed(String),
    InvalidHash,
    /// PT_LOAD 的 `p_offset ≢ p_vaddr (mod page_size)`：典型是 4K 对齐的库跑在 16K 页设备上，
    /// 按页映射会把文件内容错位放进去（执行即崩）。系统 linker 同样会拒绝，这里提前回退。
    MisalignedSegment,
    /// 重定位项 / 动态表指针 / 初始化数组落在映射区间之外。畸形模块触发，防止写坏别的映射。
    RelocOutOfBounds,
}

impl std::fmt::Display for ElfLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ElfLoadError {}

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
    size: usize,
    bind: u8,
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
    tls: bool,
    relro: Option<Segment>,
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

#[cfg(target_pointer_width = "64")]
fn rdptr(b: &[u8], o: usize) -> Result<usize> {
    Ok(rd64(b, o)? as usize)
}
#[cfg(target_pointer_width = "32")]
fn rdptr(b: &[u8], o: usize) -> Result<usize> {
    Ok(rd32(b, o)? as usize)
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
            PT_TLS if p_memsz > 0 => out.tls = true,
            PT_GNU_RELRO => out.relro = Some(seg),
            _ => {}
        }
    }
    if out.segments.is_empty() {
        return Err(ElfLoadError::InvalidHeader.into());
    }

    let Some(d) = dynamic_seg else {
        return Err(ElfLoadError::NoDynamic.into());
    };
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

/// 读 dynstr 里的名字（已加载地址）。
unsafe fn cstr_at(addr: usize) -> String {
    if addr == 0 {
        return String::new();
    }
    CStr::from_ptr(addr as *const libc::c_char)
        .to_string_lossy()
        .into_owned()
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
        let size = rd64(std::slice::from_raw_parts(p as *const u8, 24), 16).unwrap_or(0) as usize;
        Sym { name_off, value, size, bind: info >> 4, shndx }
    }
    #[cfg(target_pointer_width = "32")]
    {
        let base = std::slice::from_raw_parts(p as *const u8, 16);
        let name_off = rd32(base, 0).unwrap_or(0);
        let value = rd32(base, 4).unwrap_or(0) as usize;
        let size = rd32(base, 8).unwrap_or(0) as usize;
        let info = rd32(base, 12).unwrap_or(0) as u8;
        let shndx = (rd32(base, 12).unwrap_or(0) >> 8) as u16;
        Sym { name_off, value, size, bind: info >> 4, shndx }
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
unsafe fn gnu_lookup(
    base: usize, name: &str, symtab: usize, syment: usize, strtab: usize,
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
    if idx < symoffset {
        return None;
    }
    let chains = (base + 16 + bloom_size * word_size + nbuckets * 4) as *const u32;
    loop {
        let chain = *chains.add(idx - symoffset);
        if (chain | 1) == (h | 1) {
            let s = read_sym(symtab, syment, idx);
            if s.shndx != 0 && cstr_at(strtab + s.name_off as usize) == name {
                return Some(idx);
            }
        }
        if chain & 1 != 0 {
            return None;
        }
        idx += 1;
    }
}

/// 用 SysV hash 查符号索引。需要 symtab/strtab 才能比对链上每个符号的名字
/// （beta9 原版只走链不比对，永远返回 None）。
unsafe fn sysv_lookup(
    base: usize, name: &str, symtab: usize, syment: usize, strtab: usize,
) -> Option<usize> {
    let p = std::slice::from_raw_parts(base as *const u8, 8);
    let nbucket = rd32(p, 0).ok()? as usize;
    let nchain = rd32(p, 4).ok()? as usize;
    if nbucket == 0 { return None; }
    let buckets = (base + 8) as *const u32;
    let chains = (base + 8 + nbucket * 4) as *const u32;
    let mut idx = *buckets.add((sysv_hash(name.as_bytes()) as usize) % nbucket) as usize;
    let mut guard = 0;
    while idx != 0 && idx < nchain && guard < nchain {
        guard += 1;
        let s = read_sym(symtab, syment, idx);
        if s.shndx != 0 && cstr_at(strtab + s.name_off as usize) == name {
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

fn loaded_libraries() -> Vec<LoadedLib> {
    let Ok(txt) = fs::read_to_string("/proc/self/maps") else { return Vec::new() };
    let mut out: Vec<LoadedLib> = Vec::new();
    for line in txt.lines() {
        // 7ffff0000000-7ffff0021000 r--p 00000000 08:02 1234 /apex/com.android.runtime/lib64/bionic/libc.so
        let Some((addr_range, rest)) = line.split_once(' ') else { continue };
        let Some((start_s, _)) = addr_range.split_once('-') else { continue };
        let Ok(start) = usize::from_str_radix(start_s, 16) else { continue };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() < 5 { continue; }
        if fields[2] != "00000000" { continue; } // 只认 ELF 头那一页
        let path = fields[4];
        if path.is_empty() || path.starts_with("[") || path.contains(" (deleted)") { continue; }
        let soname = path.rsplit('/').next().unwrap_or("").to_string();
        if !out.iter().any(|l| l.soname == soname) {
            out.push(LoadedLib {
                soname, base: start, path: path.to_string(),
                parsed: std::cell::RefCell::new(None),
            });
        }
    }
    out
}

/// 没有 hash 表时 dynsym 的安全上界：标准布局里 dynsym 紧挨在 dynstr 前面，
/// 用两者地址差 / 条目大小估符号数。估不出就按 0 处理，**不**再用
/// `strtab_size / syment`（那是字符串表字节数，会把扫描推出符号表读到别的页）。
fn dynsym_count_bounded(p: &Parsed) -> usize {
    let n = p.strtab_vaddr.checked_sub(p.symtab_vaddr).unwrap_or(0) / p.syment.max(1);
    n.min(200_000)
}

/// 从系统库的磁盘 ELF 里按名字找符号（不 dlopen、不注册到 linker）。
unsafe fn external_symbol(libs: &[LoadedLib], name: &str) -> Option<(usize, bool)> {
    for lib in libs {
        // 读不到 / 解析失败的库跳过即可；beta9 原版在这里用 `?`，一个库不可读
        // 就让整个符号查找失败，白白回退到系统 linker。
        if lib.parsed.borrow().is_none() {
            let got = fs::read(&lib.path).ok()
                .and_then(|b| parse_elf(&b).ok().map(|p| (b, p)));
            *lib.parsed.borrow_mut() = got;
        }
        let borrow = lib.parsed.borrow();
        let Some((_, parsed)) = borrow.as_ref() else { continue };
        let bias = lib.base;
        let strtab = bias + parsed.strtab_vaddr;
        let symtab = bias + parsed.symtab_vaddr;
        let idx = parsed.gnu_hash
            .and_then(|h| gnu_lookup(bias + h, name, symtab, parsed.syment, strtab))
            .or_else(|| parsed.sysv_hash
                .and_then(|h| sysv_lookup(bias + h, name, symtab, parsed.syment, strtab)));
        if let Some(i) = idx {
            let s = read_sym(symtab, parsed.syment, i);
            if s.shndx != 0 && s.value != 0 {
                return Some((bias + s.value, true));
            }
        }
        // 没有 hash 表时退化为线性扫描（老库 / stripped hash 的兜底）
        if parsed.gnu_hash.is_none() && parsed.sysv_hash.is_none() {
            for i in 0..dynsym_count_bounded(parsed) {
                let s = read_sym(symtab, parsed.syment, i);
                if s.shndx == 0 { continue; }
                if cstr_at(strtab + s.name_off as usize) == name {
                    return Some((bias + s.value, true));
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 加载句柄
// ---------------------------------------------------------------------------

pub struct CustomLibraryHandle {
    base: usize,
    total_size: usize,
    bias: usize,
    symbols: HashMap<String, usize>,
    fini: Vec<usize>,
}

unsafe impl Send for CustomLibraryHandle {}
unsafe impl Sync for CustomLibraryHandle {}

impl CustomLibraryHandle {
    pub fn find_symbol(&self, name: &str) -> Option<*const c_void> {
        self.symbols.get(name).map(|&v| v as *const c_void)
    }

    /// 逆序 fini + 解除映射。
    pub unsafe fn unload(self) {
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

/// 把 ELF 文件加载进**当前进程**，完全绕开系统 linker。
pub fn load(bytes: &[u8]) -> Result<CustomLibraryHandle> {
    let parsed = parse_elf(bytes)?;
    if parsed.tls {
        return Err(ElfLoadError::UnsupportedTls.into());
    }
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

    // 空名密封 memfd：只给 PF_X 段做文件背书，映射完立刻关 fd。
    let mfd = MemfdOptions::default().allow_sealing(true)
        .create(::common::memfd::MEMFD_NAME)
        .map_err(|e| ElfLoadError::MemfdFailed(e.to_string()))?;
    {
        use std::io::Write;
        let mut f = mfd.as_file();
        f.write_all(bytes).map_err(|e| ElfLoadError::MemfdFailed(e.to_string()))?;
    }
    let _ = mfd.add_seal(FileSeal::SealWrite);
    let _ = mfd.add_seal(FileSeal::SealGrow);
    let _ = mfd.add_seal(FileSeal::SealShrink);
    let fd = mfd.as_raw_fd();

    struct Guard { base: usize, total: usize, active: bool }
    impl Drop for Guard {
        fn drop(&mut self) {
            if self.active {
                unsafe { libc::munmap(self.base as *mut c_void, self.total); }
            }
        }
    }
    let mut guard = Guard { base, total, active: true };

    for s in &loads {
        let start = bias + align_down(s.vaddr, ps);
        let end = bias + align_up(s.vaddr + s.memsz.max(s.filesz), ps);
        let len = end - start;
        if s.flags & PF_X != 0 {
            // 代码段：memfd 文件背书 rx，避免匿名 W+X
            let off = align_down(s.offset, ps);
            let p = unsafe {
                libc::mmap(start as *mut c_void, len, libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE | libc::MAP_FIXED, fd, off as libc::off_t)
            };
            if p == libc::MAP_FAILED || p as usize != start {
                return Err(ElfLoadError::MapFailed(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)).into());
            }
        } else {
            let p = unsafe {
                libc::mmap(start as *mut c_void, len, libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED, -1, 0)
            };
            if p == libc::MAP_FAILED || p as usize != start {
                return Err(ElfLoadError::MapFailed(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)).into());
            }
            unsafe { fill_segment(bytes, s, p as *mut u8, start, bias); }
        }
    }
    drop(mfd);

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
    let mut plt_is_rela = false;
    let mut init = None;
    let mut init_array = None;
    let mut init_arraysz = 0usize;
    let mut fini = None;
    let mut fini_array = None;
    let mut fini_arraysz = 0usize;
    for (tag, val) in &parsed.dynamic {
        match *tag {
            DT_PLTREL => plt_is_rela = *val == DT_RELA as usize,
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

    // 已加载系统库（只对依赖做查找，不 dlopen 目标模块）
    let libs = loaded_libraries();

    unsafe fn sym_addr(
        idx: usize, symtab: usize, syment: usize, strtab: usize,
        bias: usize, libs: &[LoadedLib], sym_count: usize,
    ) -> Result<usize> {
        // 重定位项里的符号索引必须在 dynsym 范围内，否则 read_sym 读到别的页。
        if idx >= sym_count {
            return Err(ElfLoadError::RelocOutOfBounds.into());
        }
        let s = read_sym(symtab, syment, idx);
        let name = cstr_at(strtab + s.name_off as usize);
        if s.shndx != 0 {
            return Ok(bias + s.value);
        }
        if name.is_empty() {
            return Ok(0);
        }
        if let Some((addr, _)) = external_symbol(libs, &name) {
            return Ok(addr);
        }
        if s.bind == 2 /* STB_WEAK */ {
            return Ok(0);
        }
        Err(ElfLoadError::MissingSymbol(name).into())
    }

    // --- 重定位 ---
    let apply_one = |r_offset: usize, sym_idx: usize, typ: u32, addend: Option<isize>| -> Result<()> {
        // r_offset 来自文件：必须落在本次映射区间内且能放下一个指针，
        // 否则 `*(target) = value` 会写坏相邻库 / 栈 / 任意地址。
        let target = bias.checked_add(r_offset).ok_or(ElfLoadError::RelocOutOfBounds)?;
        if !in_range(target, ptr_sz) || target % ptr_sz != 0 {
            return Err(ElfLoadError::RelocOutOfBounds.into());
        }
        // 全部指针操作集中到这一个 unsafe 块里，便于审阅重定位的信任边界。
        unsafe {
            let value = match typ {
                reloc::RELATIVE => match addend {
                    Some(a) => (bias as isize + a) as usize,
                    None => *(target as *const usize) + bias,
                },
                reloc::GLOB_DAT | reloc::JUMP_SLOT => {
                    sym_addr(sym_idx, symtab, parsed.syment, strtab, bias, &libs, sym_count)?
                }
                reloc::ABS => {
                    let base_sym = sym_addr(sym_idx, symtab, parsed.syment, strtab, bias, &libs, sym_count)?;
                    match addend {
                        Some(a) => (base_sym as isize).wrapping_add(a) as usize,
                        None => base_sym.wrapping_add(*(target as *const usize)),
                    }
                }
                reloc::IRELATIVE => {
                    let f: extern "C" fn() -> usize = std::mem::transmute(match addend {
                        Some(a) => (bias as isize + a) as usize,
                        None => *(target as *const usize),
                    });
                    f()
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

    // --- RELRO 与权限收口 ---
    // 先算出 RELRO 的页区间，后面按段恢复权限时**跳过**这段：
    // beta9 原版先把 RELRO 设成 R，随后又把包含它的 RW 段整段 mprotect 回 RW，
    // .got / .dynamic / init_array 重新可写，RELRO 等于没做。
    let relro_range: Option<(usize, usize)> = parsed.relro.map(|s| {
        (bias + align_down(s.vaddr, ps), bias + align_up(s.vaddr + s.memsz, ps))
    });
    if let Some((start, end)) = relro_range {
        unsafe { libc::mprotect(start as *mut c_void, end - start, libc::PROT_READ); }
    }
    let mprotect = |start: usize, end: usize, want: libc::c_int| unsafe {
        if end > start {
            libc::mprotect(start as *mut c_void, end - start, want);
        }
    };
    for s in &loads {
        if s.flags & PF_X != 0 { continue; }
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
                mprotect(start, rs.min(end), want);
                mprotect(re.max(start), end, want);
            }
            _ => mprotect(start, end, want),
        }
    }

    // --- 导出符号表（优先 GNU hash） ---
    let mut symbols = HashMap::new();
    if let Some(h) = parsed.gnu_hash {
        if let Ok(n) = unsafe { gnu_symbol_count(h) } {
            for i in 0..n {
                unsafe {
                    let s = read_sym(symtab, parsed.syment, i);
                    if s.shndx != 0 {
                        let name = cstr_at(strtab + s.name_off as usize);
                        if !name.is_empty() {
                            symbols.insert(name, bias + s.value);
                        }
                    }
                }
            }
        }
    }
    if symbols.is_empty() {
        // GNU hash 不可用：按前面校验过的 dynsym 上界线性扫
        // （beta9 原版用 strtab_size/syment 当符号数，会把扫描推出符号表）。
        for i in 0..sym_count {
            unsafe {
                let s = read_sym(symtab, parsed.syment, i);
                if s.shndx != 0 {
                    let name = cstr_at(strtab + s.name_off as usize);
                    if !name.is_empty() {
                        symbols.insert(name, bias + s.value);
                    }
                }
            }
        }
    }

    // --- 指令缓存同步 ---
    // r3 P0：16 KB 对齐的 .so 在 4 KB 页设备上，相邻 PT_LOAD 之间有 PROT_NONE
    // 预留空洞。整块 clear_cache(base, base+total) 的 dc cvau / ic ivau 会踩到
    // 无映射页触发 SIGSEGV。只刷新真正可执行的段，且按页对齐后的区间。
    for (cs, ce) in exec_cache_ranges(&loads, bias, ps) {
        unsafe { clear_cache(cs, ce); }
    }

    // --- 构造 ---
    unsafe {
        if let Some(f) = init {
            let call: extern "C" fn() = std::mem::transmute(f);
            call();
        }
        if let Some(a) = init_array {
            let n = init_arraysz / std::mem::size_of::<usize>();
            for i in 0..n {
                let f = *((a + i * std::mem::size_of::<usize>()) as *const usize);
                // 哨兵空项（0 / usize::MAX）按 ELF 惯例跳过，不能当函数指针调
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
            if f == 0 || f == usize::MAX {
                continue;
            }
            fini_list.push(f);
        }
    }
    if let Some(f) = fini {
        fini_list.push(f);
    }

    guard.active = false;
    Ok(CustomLibraryHandle { base, total_size: total, bias, symbols, fini: fini_list })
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
    out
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
    let mut last = symoffset;
    for i in 0..nbuckets {
        let b = *buckets.add(i) as usize;
        if b > last { last = b; }
    }
    if last == 0 { return Ok(0); }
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

/// 给调用方的便捷入口：从文件路径读 ELF。
pub fn load_file(path: &str) -> Result<CustomLibraryHandle> {
    let bytes = fs::read(path)?;
    load(&bytes)
}

// ---------------------------------------------------------------------------
// 单测：只测纯解析与哈希，不碰 mmap
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_elf() {
        assert!(parse_elf(b"not an elf at all, but long enough ................").is_err());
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
        assert_ne!(format!("{:?}", ElfLoadError::UnsupportedTls),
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
            assert_eq!(sysv_lookup(base + hash, "foo", base + symtab, syment, base + strtab), Some(1));
            assert_eq!(sysv_lookup(base + hash, "bar", base + symtab, syment, base + strtab), Some(2));
            assert_eq!(sysv_lookup(base + hash, "baz", base + symtab, syment, base + strtab), None);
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
}
