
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
            PT_LOAD => {
                // v1.0：畸形 ELF 防护——PT_LOAD 的 memsz 不得小于 filesz，
                // 且 vaddr + memsz 不得溢出/越界，避免后续映射阶段 panic/OOM。
                if p_memsz < p_filesz || p_vaddr.checked_add(p_memsz).is_none() || p_memsz > (1usize << 30) {
                    return Err(ElfLoadError::OutOfBounds.into());
                }
                out.segments.push(seg);
            }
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
