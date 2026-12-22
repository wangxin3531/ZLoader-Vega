//! ZN symbol resolver：ELF32/64、非零 min_vaddr、`.gnu_debugdata`（XZ/LZMA）。
//!
//! 安全约束：
//! * 不信任 ELF 内所有 offset/size，全部 checked bounds；
//! * `.gnu_debugdata` 解压输出硬上限 32 MiB，撞上限立即由 CappedWriter 拒绝；
//! * 恶意/损坏的 `.gnu_debugdata` 只丢调试符号，不影响主 ELF 符号解析。

use std::collections::HashSet;
use std::ffi::{c_void, CStr};
use std::io::{self, Cursor, Write};
use std::path::Path;

pub(crate) const MAX_DEBUGDATA_BYTES: usize = 32 * 1024 * 1024;
const MAX_SECTIONS: usize = 4096;
const MAX_PHDRS: usize = 4096;
const MAX_SYMBOLS: usize = 1_000_000;
const MAX_NAME_LEN: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ZnSymbol {
    pub name: String,
    pub addr: usize,
    pub size: usize,
}

pub(crate) struct ZnSymbolResolver {
    base: usize,
    symbols: Vec<ZnSymbol>,
    debugdata_hit: bool,
    debugdata_symbols: usize,
    debugdata_error: Option<String>,
}

impl ZnSymbolResolver {
    pub(crate) fn base(&self) -> usize { self.base }
    pub(crate) fn symbols(&self) -> &[ZnSymbol] { &self.symbols }
    pub(crate) fn debugdata_hit(&self) -> bool { self.debugdata_hit }
    pub(crate) fn debugdata_symbols(&self) -> usize { self.debugdata_symbols }
    pub(crate) fn debugdata_error(&self) -> Option<&str> { self.debugdata_error.as_deref() }

    pub(crate) fn lookup(&self, name: &str, prefix: bool, size: &mut usize) -> Option<usize> {
        let hit = self.symbols.iter().find(|s| s.name == name)
            .or_else(|| if prefix {
                self.symbols.iter().find(|s| s.name.starts_with(name))
            } else { None });
        let sym = hit?;
        *size = sym.size;
        Some(sym.addr)
    }
    #[cfg(test)]
    pub(crate) fn lookup_exact(&self, name: &str) -> Option<&ZnSymbol> {
        self.symbols.iter().find(|s| s.name == name)
    }
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}

#[derive(Clone, Copy)]
struct Ehdr {
    is64: bool,
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    shoff: usize,
    shentsize: usize,
    shnum: usize,
    shstrndx: usize,
}

fn parse_ehdr(data: &[u8]) -> Option<Ehdr> {
    if data.len() < 52 || &data[0..4] != b"\x7fELF" {
        return None;
    }
    let class = *data.get(4)?;
    let enc = *data.get(5)?;
    if enc != 1 || (class != 1 && class != 2) {
        return None;
    }
    let is64 = class == 2;
    if is64 && data.len() < 64 {
        return None;
    }
    let (phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if is64 {
        (
            u64_at(data, 32)? as usize,
            u64_at(data, 40)? as usize,
            u16_at(data, 54)? as usize,
            u16_at(data, 56)? as usize,
            u16_at(data, 58)? as usize,
            u16_at(data, 60)? as usize,
            u16_at(data, 62)? as usize,
        )
    } else {
        (
            u32_at(data, 28)? as usize,
            u32_at(data, 32)? as usize,
            u16_at(data, 42)? as usize,
            u16_at(data, 44)? as usize,
            u16_at(data, 46)? as usize,
            u16_at(data, 48)? as usize,
            u16_at(data, 50)? as usize,
        )
    };
    Some(Ehdr { is64, phoff, phentsize, phnum, shoff, shentsize, shnum, shstrndx })
}

/// 首个 PT_LOAD 的 p_vaddr（无 PT_LOAD 时 0）。
fn first_load_vaddr(data: &[u8], h: &Ehdr) -> usize {
    if h.phoff == 0 || h.phentsize == 0 || h.phnum == 0 || h.phnum > MAX_PHDRS {
        return 0;
    }
    let min_ent = if h.is64 { 56 } else { 32 };
    if h.phentsize < min_ent {
        return 0;
    }
    let Some(ph_bytes) = h.phnum.checked_mul(h.phentsize) else { return 0 };
    let Some(table_end) = h.phoff.checked_add(ph_bytes) else { return 0 };
    if table_end > data.len() {
        return 0;
    }
    for i in 0..h.phnum {
        let o = h.phoff + i * h.phentsize;
        let typ = match u32_at(data, o) { Some(v) => v, None => return 0 };
        if typ == 1 {
            let v = if h.is64 { u64_at(data, o + 16) } else { u32_at(data, o + 8).map(|x| x as u64) };
            return v.unwrap_or(0) as usize;
        }
    }
    0
}

#[derive(Clone, Copy)]
struct Shdr {
    typ: u32,
    offset: usize,
    size: usize,
    link: usize,
    entsize: usize,
}

fn section_at(data: &[u8], h: &Ehdr, idx: usize) -> Option<Shdr> {
    if h.shoff == 0 || h.shentsize == 0 || idx >= h.shnum || h.shnum > MAX_SECTIONS {
        return None;
    }
    let min_ent = if h.is64 { 64 } else { 40 };
    if h.shentsize < min_ent {
        return None;
    }
    let off = h.shoff.checked_add(idx.checked_mul(h.shentsize)?)?;
    if off.checked_add(h.shentsize)? > data.len() {
        return None;
    }
    if h.is64 {
        Some(Shdr {
            typ: u32_at(data, off + 4)?,
            offset: u64_at(data, off + 24)? as usize,
            size: u64_at(data, off + 32)? as usize,
            link: u32_at(data, off + 40)? as usize,
            entsize: u64_at(data, off + 56)? as usize,
        })
    } else {
        Some(Shdr {
            typ: u32_at(data, off + 4)?,
            offset: u32_at(data, off + 16)? as usize,
            size: u32_at(data, off + 20)? as usize,
            link: u32_at(data, off + 24)? as usize,
            entsize: u32_at(data, off + 36)? as usize,
        })
    }
}

fn section_data<'a>(data: &'a [u8], h: &Ehdr, idx: usize) -> Option<&'a [u8]> {
    let s = section_at(data, h, idx)?;
    let end = s.offset.checked_add(s.size)?;
    if end > data.len() {
        return None;
    }
    Some(&data[s.offset..end])
}

fn cstr_in(slice: &[u8], off: usize) -> Option<&str> {
    if off >= slice.len() {
        return None;
    }
    let tail = &slice[off..];
    let nul = tail.iter().position(|&b| b == 0)?;
    if nul == 0 || nul > MAX_NAME_LEN {
        return None;
    }
    std::str::from_utf8(&tail[..nul]).ok()
}

fn section_name<'a>(data: &'a [u8], h: &Ehdr, idx: usize, shstr: &'a [u8]) -> Option<&'a str> {
    let s = section_at(data, h, idx)?;
    let off = if h.is64 {
        u32_at(data, h.shoff + idx * h.shentsize)? as usize
    } else {
        u32_at(data, h.shoff + idx * h.shentsize)? as usize
    };
    let _ = s;
    cstr_in(shstr, off)
}

/// 解析 main ELF 的 DYNSYM 与 SYMTAB，返回按原始顺序的去重结果。
fn parse_symbol_sections(
    data: &[u8],
    h: &Ehdr,
    load_bias: usize,
    out: &mut Vec<ZnSymbol>,
    seen: &mut HashSet<(String, usize)>,
    types: [u32; 2],
) -> usize {
    let mut added = 0usize;
    for want_typ in types {
        for i in 0..h.shnum.min(MAX_SECTIONS) {
            let Some(sec) = section_at(data, h, i) else { continue };
            if sec.typ != want_typ {
                continue;
            }
            let Some(str_sec) = section_at(data, h, sec.link) else { continue };
            let Some(str_end) = str_sec.offset.checked_add(str_sec.size) else { continue };
            if str_end > data.len() || sec.size == 0 {
                continue;
            }
            let Some(sec_end) = sec.offset.checked_add(sec.size) else { continue };
            if sec_end > data.len() {
                continue;
            }
            let strtab = &data[str_sec.offset..str_end];
            let entsize = if sec.entsize == 0 {
                if h.is64 { 24 } else { 16 }
            } else {
                sec.entsize
            };
            let min_ent = if h.is64 { 24 } else { 16 };
            if entsize < min_ent {
                continue;
            }
            let table = &data[sec.offset..sec_end];
            let mut pos = 0usize;
            while pos + entsize <= table.len() && out.len() < MAX_SYMBOLS {
                let sym = &table[pos..pos + entsize];
                let (name_off, value, sym_size, shndx) = if h.is64 {
                    (
                        u32_at(sym, 0).unwrap_or(0) as usize,
                        u64_at(sym, 8).unwrap_or(0) as usize,
                        u64_at(sym, 16).unwrap_or(0) as usize,
                        u16_at(sym, 6).unwrap_or(0),
                    )
                } else {
                    (
                        u32_at(sym, 0).unwrap_or(0) as usize,
                        u32_at(sym, 4).unwrap_or(0) as usize,
                        u32_at(sym, 8).unwrap_or(0) as usize,
                        u16_at(sym, 14).unwrap_or(0),
                    )
                };
                pos += entsize;
                // 严格校验：undefined 或 value==0 一律不发布。
                if shndx == 0 || value == 0 || name_off == 0 {
                    continue;
                }
                let Some(name) = cstr_in(strtab, name_off) else { continue };
                let name = name.to_string();
                let addr = load_bias.wrapping_add(value);
                if seen.insert((name.clone(), addr)) {
                    out.push(ZnSymbol { name, addr, size: sym_size });
                    added += 1;
                }
            }
        }
    }
    added
}

/// 写输出上限 writer：任何一次写入超过 cap 立即返回错误，防止解压炸弹 OOM。
struct CappedWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl CappedWriter {
    fn new(limit: usize) -> Self {
        Self { buf: Vec::new(), limit }
    }
    fn into_inner(self) -> Vec<u8> { self.buf }
}

impl Write for CappedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let new_len = self.buf.len().checked_add(data.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "debugdata size overflow")
        })?;
        if new_len > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("debugdata exceeds decompression cap ({} bytes)", self.limit),
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

fn decompress_debugdata(raw: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    if raw.is_empty() {
        return Err("empty .gnu_debugdata".into());
    }
    let mut cur = Cursor::new(raw);
    let mut out = CappedWriter::new(limit);
    const XZ_MAGIC: &[u8] = &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
    if raw.starts_with(XZ_MAGIC) {
        lzma_rs::xz_decompress(&mut cur, &mut out).map_err(|e| format!("xz: {e:?}"))?;
    } else {
        // 兼容 legacy LZMA-alone（13 字节头：props + dict_size + unpacked_size）。
        if raw.len() < 13 {
            return Err("lzma: header too short".into());
        }
        let mut cur = std::io::BufReader::new(Cursor::new(raw));
        let opts = lzma_rs::decompress::Options {
            memlimit: Some(limit),
            ..Default::default()
        };
        lzma_rs::lzma_decompress_with_options(&mut cur, &mut out, &opts)
            .map_err(|e| format!("lzma: {e:?}"))?;
    }
    let out = out.into_inner();
    if out.len() > limit {
        return Err(format!("debugdata output {} > cap {limit}", out.len()));
    }
    Ok(out)
}

fn parse_elf_bytes_with_limit(
    data: &[u8],
    base: usize,
    max_decompressed: usize,
) -> Result<ZnSymbolResolver, String> {
    let h = parse_ehdr(data).ok_or_else(|| "bad ELF header".to_string())?;
    let min_vaddr = first_load_vaddr(data, &h);
    let load_bias = if base == 0 { 0 } else { base.wrapping_sub(min_vaddr) };
    let mut symbols = Vec::new();
    let mut seen: HashSet<(String, usize)> = HashSet::new();
    // 主表优先 DYNSYM，再 SYMTAB；稳定排序保留同名同值首次来源。
    parse_symbol_sections(data, &h, load_bias, &mut symbols, &mut seen, [11, 2]);

    let mut debugdata_hit = false;
    let mut debugdata_symbols = 0usize;
    let mut debugdata_error = None;
    if h.shnum > 0 && h.shoff != 0 {
        let shstr = if h.shstrndx < h.shnum {
            section_data(data, &h, h.shstrndx).unwrap_or(&[])
        } else {
            &[]
        };
        let mut debug_sec: Option<Shdr> = None;
        for i in 0..h.shnum.min(MAX_SECTIONS) {
            if section_name(data, &h, i, shstr) == Some(".gnu_debugdata") {
                debug_sec = section_at(data, &h, i);
                break;
            }
        }
        if let Some(sec) = debug_sec {
            debugdata_hit = true;
            let end = sec.offset.checked_add(sec.size);
            let raw = match end {
                Some(e) if e <= data.len() => &data[sec.offset..e],
                _ => {
                    debugdata_error = Some("section out of bounds".into());
                    &[][..]
                }
            };
            if debugdata_error.is_none() {
                match decompress_debugdata(raw, max_decompressed) {
                    Ok(inner) => match parse_ehdr(&inner) {
                        Some(ih) => {
                            // 内嵌 ELF 的 st_value 仍是原 ELF 虚拟地址；继续使用外层
                            // min_vaddr/base 固定的 load_bias，不重算内层 PT_LOAD。
                            debugdata_symbols = parse_symbol_sections(
                                &inner, &ih, load_bias, &mut symbols, &mut seen, [2, 11],
                            );
                        }
                        None => debugdata_error = Some("embedded ELF header invalid".into()),
                    },
                    Err(e) => debugdata_error = Some(e),
                }
            }
        }
    }

    symbols.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(ZnSymbolResolver {
        base,
        symbols,
        debugdata_hit,
        debugdata_symbols,
        debugdata_error,
    })
}

fn maps_base(path: &str, min_vaddr: usize) -> Option<usize> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    let want_base = Path::new(path).file_name().and_then(|s| s.to_str()).unwrap_or(path);
    for line in maps.lines() {
        let mut it = line.split_whitespace();
        let (Some(range), Some(_perm), Some(off), Some(_dev), Some(_ino), Some(name)) =
            (it.next(), it.next(), it.next(), it.next(), it.next(), it.next())
        else { continue };
        if off != "00000000" {
            continue;
        }
        let clean = name.trim_end_matches(" (deleted)");
        let base = clean.rsplit('/').next().unwrap_or(clean);
        if clean != path && base != path && base != want_base {
            continue;
        }
        let start = range.split('-').next()?;
        return usize::from_str_radix(start, 16).ok().map(|bias| bias.wrapping_add(min_vaddr));
    }
    None
}

/// 返回“映射起点”（对应首个 PT_LOAD 的 p_vaddr 所在运行时地址）。
pub(crate) fn find_library_base(path: &str, min_vaddr: usize) -> Option<usize> {
    struct Find<'a> {
        want: &'a str,
        min_vaddr: usize,
        found: bool,
        base: usize,
    }
    unsafe extern "C" fn cb(
        info: *mut libc::dl_phdr_info, _size: usize, data: *mut c_void,
    ) -> i32 {
        if info.is_null() || data.is_null() {
            return 0;
        }
        let info = &*info;
        let data = &mut *(data as *mut Find);
        if info.dlpi_name.is_null() {
            return 0;
        }
        let name = CStr::from_ptr(info.dlpi_name).to_string_lossy();
        let base = name.rsplit('/').next().unwrap_or(&name);
        if name == data.want || base == data.want {
            data.base = (info.dlpi_addr as usize).wrapping_add(data.min_vaddr);
            data.found = true;
            return 1;
        }
        0
    }
    let mut find = Find { want: path, min_vaddr, found: false, base: 0 };
    unsafe {
        libc::dl_iterate_phdr(Some(cb), &mut find as *mut _ as *mut c_void);
    }
    if find.found {
        return Some(find.base);
    }
    maps_base(path, min_vaddr)
}

fn normalize_caller_base(path: &str, base: usize, min_vaddr: usize) -> usize {
    if base == 0 || min_vaddr == 0 {
        return base;
    }
    if let Some(ms) = maps_base(path, min_vaddr) {
        // 调用方若按 dlpi_addr/load-bias 传参，则 normalize 到映射起点；
        // 已是 maps 起点的保持原值。离载文件（测试 fixture）无 maps，按任务
        // 约定视作映射起点。
        if base != ms && base.wrapping_add(min_vaddr) == ms {
            return ms;
        }
    }
    base
}

pub(crate) fn open_resolver(path: &str, base_addr: Option<usize>) -> Result<ZnSymbolResolver, String> {
    let data = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    let h = parse_ehdr(&data).ok_or_else(|| "bad ELF header".to_string())?;
    let min_vaddr = first_load_vaddr(&data, &h);
    let base = match base_addr {
        Some(b) => normalize_caller_base(path, b, min_vaddr),
        None => find_library_base(path, min_vaddr).unwrap_or(0),
    };
    parse_elf_bytes_with_limit(&data, base, MAX_DEBUGDATA_BYTES)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zl_zn_symbols_test_{}_{}", std::process::id(), name));
        let _ = std::fs::create_dir_all(&dir);
        dir.join("fixture.elf")
    }

    fn put_u16(v: &mut Vec<u8>, o: usize, x: u16) { v[o..o + 2].copy_from_slice(&x.to_le_bytes()); }
    fn put_u32(v: &mut Vec<u8>, o: usize, x: u32) { v[o..o + 4].copy_from_slice(&x.to_le_bytes()); }
    fn put_u64(v: &mut Vec<u8>, o: usize, x: u64) { v[o..o + 8].copy_from_slice(&x.to_le_bytes()); }

    /// 构造最小 ELF64：可选 phdr(PT_LOAD p_vaddr=min_vaddr) + `.symtab/.strtab/.gnu_debugdata/.shstrtab`。
    fn build_elf64(min_vaddr: u64, symbols: &[(&str, u64, u16)], debugdata: Option<&[u8]>) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut symtab = vec![0u8; 24]; // null symbol
        for (name, value, shndx) in symbols {
            let noff = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            let mut s = vec![0u8; 24];
            put_u32(&mut s, 0, noff);
            s[4] = 0x12; // STB_GLOBAL | STT_FUNC
            put_u16(&mut s, 6, *shndx);
            put_u64(&mut s, 8, *value);
            put_u64(&mut s, 16, 0x20);
            symtab.extend_from_slice(&s);
        }
        let debugdata = debugdata.unwrap_or(&[]);
        let has_debug = !debugdata.is_empty();
        let seg_data_off: u64 = 64 + 56; // ehdr + 1 phdr
        let sym_off = seg_data_off as usize;
        let str_off = sym_off + symtab.len();
        let dbg_off = str_off + strtab.len();
        let dbg_len = debugdata.len();
        let shstr_off = dbg_off + dbg_len;
        // 名字串：\0.symtab\0.strtab\0[.gnu_debugdata\0].shstrtab\0
        let shstr: &[u8] = if has_debug {
            b"\0.symtab\0.strtab\0.gnu_debugdata\0.shstrtab\0"
        } else {
            b"\0.symtab\0.strtab\0.shstrtab\0"
        };
        let shstr_name_off: u32 = if has_debug { 32 } else { 17 };
        let shstr_idx = if has_debug { 4 } else { 3 };
        let mut out = vec![0u8; 64];
        out.extend_from_slice(&[0u8; 56]); // phdr placeholder
        out.extend_from_slice(&symtab);
        out.extend_from_slice(&strtab);
        if has_debug {
            out.extend_from_slice(debugdata);
        }
        out.extend_from_slice(shstr);
        while out.len() % 8 != 0 { out.push(0); }
        let shoff = out.len();
        let shnum = if has_debug { 5usize } else { 4usize };
        out.extend_from_slice(&vec![0u8; shnum * 64]);
        // ELF header
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        put_u16(&mut out, 16, 3); // ET_DYN
        put_u16(&mut out, 18, 183); // AArch64
        put_u32(&mut out, 20, 1);
        put_u64(&mut out, 32, 64); // e_phoff = 紧随 ELF64 头
        put_u64(&mut out, 40, shoff as u64);
        put_u16(&mut out, 52, 64);
        put_u16(&mut out, 54, 56);
        put_u16(&mut out, 56, 1);
        put_u16(&mut out, 58, 64);
        put_u16(&mut out, 60, shnum as u16);
        put_u16(&mut out, 62, shstr_idx as u16);
        // PT_LOAD
        let ph = 64;
        put_u32(&mut out, ph, 1);
        put_u32(&mut out, ph + 4, 5);
        put_u64(&mut out, ph + 8, 0);
        put_u64(&mut out, ph + 16, min_vaddr);
        put_u64(&mut out, ph + 32, (sh_off_placeholder() as u64).max(1));
        put_u64(&mut out, ph + 40, (sh_off_placeholder() as u64).max(1));
        // sections
        let sec = |i: usize| shoff + i * 64;
        // 0 null
        // 1 .symtab
        let s1 = sec(1);
        put_u32(&mut out, s1, 1); // .symtab offset in shstr
        put_u32(&mut out, s1 + 4, 2);
        put_u64(&mut out, s1 + 24, sym_off as u64);
        put_u64(&mut out, s1 + 32, symtab.len() as u64);
        put_u32(&mut out, s1 + 40, 2);
        put_u64(&mut out, s1 + 56, 24);
        // 2 .strtab
        let s2 = sec(2);
        put_u32(&mut out, s2, 9);
        put_u32(&mut out, s2 + 4, 3);
        put_u64(&mut out, s2 + 24, str_off as u64);
        put_u64(&mut out, s2 + 32, strtab.len() as u64);
        if has_debug {
            // 3 .gnu_debugdata
            let s3 = sec(3);
            put_u32(&mut out, s3, 17);
            put_u32(&mut out, s3 + 4, 1);
            put_u64(&mut out, s3 + 24, dbg_off as u64);
            put_u64(&mut out, s3 + 32, dbg_len as u64);
        }
        // .shstrtab（有 debugdata 时索引 4，否则 3）
        let s4 = sec(shstr_idx);
        put_u32(&mut out, s4, shstr_name_off);
        put_u32(&mut out, s4 + 4, 3);
        put_u64(&mut out, s4 + 24, shstr_off as u64);
        put_u64(&mut out, s4 + 32, shstr.len() as u64);
        out
    }
    fn sh_off_placeholder() -> usize { 0 }

    /// 仅用于测试的 mini debug ELF（无 phdr）。
    fn build_debug_elf64(symbols: &[(&str, u64, u16)]) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut symtab = vec![0u8; 24];
        for (name, value, shndx) in symbols {
            let noff = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            let mut s = vec![0u8; 24];
            put_u32(&mut s, 0, noff);
            s[4] = 0x12;
            put_u16(&mut s, 6, *shndx);
            put_u64(&mut s, 8, *value);
            put_u64(&mut s, 16, 0x10);
            symtab.extend_from_slice(&s);
        }
        let mut out = vec![0u8; 64];
        out.extend_from_slice(&symtab);
        out.extend_from_slice(&strtab);
        out.extend_from_slice(b"\0.symtab\0.strtab\0.shstrtab\0");
        while out.len() % 8 != 0 { out.push(0); }
        let shoff = out.len();
        out.extend_from_slice(&vec![0u8; 4 * 64]);
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        put_u16(&mut out, 16, 3);
        put_u16(&mut out, 18, 183);
        put_u32(&mut out, 20, 1);
        put_u64(&mut out, 32, 64); // e_phoff = 紧随 ELF64 头
        put_u64(&mut out, 40, shoff as u64);
        put_u16(&mut out, 52, 64);
        put_u16(&mut out, 58, 64);
        put_u16(&mut out, 60, 4);
        put_u16(&mut out, 62, 3);
        let sec = |i: usize| shoff + i * 64;
        let s1 = sec(1);
        put_u32(&mut out, s1, 1);
        put_u32(&mut out, s1 + 4, 2);
        put_u64(&mut out, s1 + 24, 64);
        put_u64(&mut out, s1 + 32, symtab.len() as u64);
        put_u32(&mut out, s1 + 40, 2);
        put_u64(&mut out, s1 + 56, 24);
        let s2 = sec(2);
        put_u32(&mut out, s2, 9);
        put_u32(&mut out, s2 + 4, 3);
        put_u64(&mut out, s2 + 24, (64 + symtab.len()) as u64);
        put_u64(&mut out, s2 + 32, strtab.len() as u64);
        let s3 = sec(3);
        put_u32(&mut out, s3, 17);
        put_u32(&mut out, s3 + 4, 3);
        put_u64(&mut out, s3 + 24, (64 + symtab.len() + strtab.len()) as u64);
        put_u64(&mut out, s3 + 32, 24);
        out
    }

    pub(crate) fn api_test_fixture() -> Vec<u8> {
        let inner = build_debug_elf64(&[("debug_internal", 0x3456, 1)]);
        let comp = xz(&inner);
        build_elf64(0x1000, &[("main_exact", 0x2340, 1)], Some(&comp))
    }

    fn xz(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cur = Cursor::new(data);
        lzma_rs::xz_compress(&mut cur, &mut out).expect("xz fixture");
        out
    }

    #[test]
    fn gnu_debugdata_xz_fallback_nonzero_min_vaddr_and_dedup() {
        let debug_elf = build_debug_elf64(&[
            ("foo", 0x2340, 1),      // 与主表重复 (name+addr)
            ("debugbar", 0x3456, 1),
            ("undef_debug", 0x4000, 0), // SHN_UNDEF 必须过滤
            ("zero_debug", 0, 1),
        ]);
        let comp = xz(&debug_elf);
        let elf = build_elf64(
            0x1000,
            &[
                ("foo", 0x2340, 1),
                ("bar", 0x3000, 1),
                ("undef", 0x4000, 0),
                ("zero", 0, 1),
                ("foo_alias", 0x2340, 1),
            ],
            Some(&comp),
        );
        let base = 0x7000_0000_0000usize;
        let r = parse_elf_bytes_with_limit(&elf, base, MAX_DEBUGDATA_BYTES).expect("parse");
        assert!(r.debugdata_hit());
        assert_eq!(r.debugdata_symbols(), 1, "只新增 debugbar，重复 foo 不计数");
        assert_eq!(r.debugdata_error(), None);
        let bias = base - 0x1000;
        let foo = r.lookup_exact("foo").expect("foo");
        assert_eq!(foo.addr, bias + 0x2340);
        assert_eq!(r.symbols().iter().filter(|s| s.name == "foo").count(), 1);
        let dbg = r.lookup_exact("debugbar").expect("debugbar");
        assert_eq!(dbg.addr, bias + 0x3456);
        assert!(r.lookup_exact("undef").is_none());
        assert!(r.lookup_exact("zero").is_none());
        assert!(r.lookup_exact("undef_debug").is_none());
        assert!(r.lookup_exact("zero_debug").is_none());
        let mut sz = 0usize;
        assert_eq!(r.lookup("debu", true, &mut sz), Some(bias + 0x3456));
        assert_eq!(sz, 0x10);
    }

    #[test]
    fn corrupt_debugdata_does_not_break_main_symbols() {
        let elf = build_elf64(0x2000, &[("main_sym", 0x2234, 1)], Some(b"not-xz-garbage"));
        let base = 0x7100_0000_0000usize;
        let r = parse_elf_bytes_with_limit(&elf, base, MAX_DEBUGDATA_BYTES).expect("parse");
        assert!(r.debugdata_hit());
        assert_eq!(r.debugdata_symbols(), 0);
        assert!(r.debugdata_error().is_some());
        assert_eq!(r.lookup_exact("main_sym").unwrap().addr, base - 0x2000 + 0x2234);
    }

    #[test]
    fn debugdata_decompression_cap_rejects_bomb_without_growing_output() {
        // 与生产完全相同的 CappedWriter/解压路径；注入小上限验证超限立即拒绝，
        // 同时锁死生产上限常量 32 MiB。
        assert_eq!(MAX_DEBUGDATA_BYTES, 32 * 1024 * 1024);
        let debug_elf = build_debug_elf64(&[("x", 0x1234, 1)]);
        let mut padded = debug_elf;
        padded.resize(4096, 0x41); // 解压后 > 64 B
        let comp = xz(&padded);
        let err = decompress_debugdata(&comp, 64).expect_err("must hit cap");
        assert!(err.contains("cap") || err.contains("exceeds"), "err={err}");
        // 上限内仍可正常解压
        let ok = decompress_debugdata(&comp, 8192).expect("within cap");
        assert_eq!(ok.len(), 4096);
    }

    #[test]
    fn non_zero_min_vaddr_without_debugdata_uses_first_pt_load() {
        let elf = build_elf64(0x3000, &[("sym", 0x3123, 1)], None);
        let r = parse_elf_bytes_with_limit(&elf, 0x7200_0000_0000, MAX_DEBUGDATA_BYTES).unwrap();
        assert_eq!(r.lookup_exact("sym").unwrap().addr, 0x7200_0000_0000 + 0x123);
        assert!(!r.debugdata_hit());
    }

    #[test]
    fn file_backed_open_resolver_uses_outer_min_vaddr() {
        let path = temp_path("open");
        let elf = build_elf64(0x1000, &[("f", 0x1123, 1)], None);
        std::fs::write(&path, &elf).unwrap();
        let r = open_resolver(path.to_str().unwrap(), Some(0x7300_0000_0000)).unwrap();
        assert_eq!(r.lookup_exact("f").unwrap().addr, 0x7300_0000_0000 + 0x123);
        let _ = std::fs::remove_file(&path);
    }
}