//! 原生纯 Rust ELF 体检（替代历史 Python 打包器里的 struct/readelf 子进程逻辑）。
//!
//! 只做只读解析：程序头、节头、动态段、`.note.gnu.property` (BTI)、
//! `R_AARCH64_RELATIVE` / `.dynsym STT_FUNC` 着陆垫扫描、DT_NEEDED。

#[derive(Debug, Clone, Copy)]
pub struct Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub entsize: u64,
}

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn u64le(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

pub fn is_elf(b: &[u8]) -> bool {
    b.len() >= 64 && &b[0..4] == b"\x7fELF"
}

/// 64/32 位小端程序头；返回 (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz)。
pub fn phdrs(b: &[u8]) -> Result<Vec<Phdr>, String> {
    if b.len() < 52 || &b[0..4] != b"\x7fELF" {
        return Err("not elf".into());
    }
    let mut out = Vec::new();
    if b[4] == 2 {
        if b.len() < 64 {
            return Err("short elf64 header".into());
        }
        let phoff = u64le(b, 32) as usize;
        let es = u16le(b, 54) as usize;
        let n = u16le(b, 56) as usize;
        if es < 56 || phoff.checked_add(es.saturating_mul(n)).map_or(true, |e| e > b.len()) {
            return Err("invalid program header table".into());
        }
        for i in 0..n {
            let o = phoff + i * es;
            out.push(Phdr {
                p_type: u32le(b, o),
                p_flags: u32le(b, o + 4),
                p_offset: u64le(b, o + 8),
                p_vaddr: u64le(b, o + 16),
                p_filesz: u64le(b, o + 32),
                p_memsz: u64le(b, o + 40),
                p_align: u64le(b, o + 48),
            });
        }
    } else {
        let phoff = u32le(b, 28) as usize;
        let es = u16le(b, 42) as usize;
        let n = u16le(b, 44) as usize;
        if es < 32 || phoff.checked_add(es.saturating_mul(n)).map_or(true, |e| e > b.len()) {
            return Err("invalid program header table".into());
        }
        for i in 0..n {
            let o = phoff + i * es;
            out.push(Phdr {
                p_type: u32le(b, o),
                p_flags: u32le(b, o + 24),
                p_offset: u32le(b, o + 4) as u64,
                p_vaddr: u32le(b, o + 8) as u64,
                p_filesz: u32le(b, o + 16) as u64,
                p_memsz: u32le(b, o + 20) as u64,
                p_align: u32le(b, o + 28) as u64,
            });
        }
    }
    Ok(out)
}

/// AArch64 ELF64 的全部 PT_LOAD p_align；非 AArch64 ELF64 返回 None。
pub fn elf64_load_aligns(b: &[u8]) -> Result<Option<Vec<u64>>, String> {
    if b.len() < 64 || &b[0..4] != b"\x7fELF" || b[4] != 2 || b[5] != 1 {
        return Ok(None);
    }
    if u16le(b, 18) != 183 {
        return Ok(None);
    }
    let ph = phdrs(b)?;
    Ok(Some(ph.iter().filter(|p| p.p_type == 1).map(|p| p.p_align).collect()))
}

pub fn dyn_has_textrel(b: &[u8]) -> bool {
    let is64 = b.len() > 4 && b[4] == 2;
    let Ok(ph) = phdrs(b) else { return false };
    for p in ph.iter().filter(|p| p.p_type == 2) {
        let es: usize = if is64 { 16 } else { 8 };
        let mut o = p.p_offset as usize;
        let end = (p.p_offset + p.p_filesz) as usize;
        while o + es <= end && o + es <= b.len() {
            let tag = if is64 { u64le(b, o) } else { u32le(b, o) as u64 };
            if tag == 0 {
                return false;
            }
            if tag == 22 {
                return true;
            }
            o += es;
        }
    }
    false
}

/// DT_NEEDED 列表（经 .dynamic/.dynstr 解析）。
pub fn dt_needed(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(ph) = phdrs(b) else { return out };
    let (dyn_seg, str_seg) = {
        let mut d = None;
        let mut s = None;
        for p in &ph {
            if p.p_type == 2 {
                d = Some(*p);
            }
            if p.p_type == 1 {
                s = Some(*p);
            }
        }
        (d, s)
    };
    let Some(d) = dyn_seg else { return out };
    let is64 = b[4] == 2;
    let es: usize = if is64 { 16 } else { 8 };
    let mut strtab = 0usize;
    let mut strsz = 0usize;
    let mut needed = Vec::new();
    let mut o = d.p_offset as usize;
    let end = (d.p_offset + d.p_filesz) as usize;
    while o + es <= end && o + es <= b.len() {
        let (tag, val) = if is64 {
            (u64le(b, o), u64le(b, o + 8))
        } else {
            (u32le(b, o) as u64, u32le(b, o + 4) as u64)
        };
        if tag == 0 {
            break;
        }
        if tag == 1 {
            needed.push(val as usize);
        }
        if tag == 5 {
            strtab = val as usize;
        }
        if tag == 10 {
            strsz = val as usize;
        }
        o += es;
    }
    if strtab == 0 {
        return out;
    }
    let file_off = if let Some(s) = str_seg {
        if strtab >= s.p_vaddr as usize && strtab < (s.p_vaddr + s.p_filesz) as usize {
            (s.p_offset as usize) + (strtab - s.p_vaddr as usize)
        } else {
            strtab
        }
    } else {
        strtab
    };
    for n in needed {
        let mut o = file_off + n;
        let limit = (file_off + strsz.max(n + 1)).min(b.len());
        let mut s = String::new();
        while o < limit && b[o] != 0 {
            s.push(b[o] as char);
            o += 1;
        }
        out.push(s);
    }
    out
}

fn sections(b: &[u8]) -> Result<Vec<Section>, String> {
    if b.len() < 64 || &b[0..4] != b"\x7fELF" || b[4] != 2 || b[5] != 1 {
        return Err("only ELF64 little-endian is supported".into());
    }
    let shoff = u64le(b, 0x28) as usize;
    let shentsize = u16le(b, 0x3a) as usize;
    let shnum = u16le(b, 0x3c) as usize;
    let shstrndx = u16le(b, 0x3e) as usize;
    if shentsize < 64 || shnum == 0 || shoff.saturating_add(shentsize.saturating_mul(shnum)) > b.len() {
        return Err("invalid section header table".into());
    }
    let mut secs = Vec::new();
    for i in 0..shnum {
        let o = shoff + i * shentsize;
        secs.push(Section {
            name: String::new(),
            sh_type: u32le(b, o + 4),
            flags: u64le(b, o + 8),
            addr: u64le(b, o + 16),
            offset: u64le(b, o + 24),
            size: u64le(b, o + 32),
            link: u32le(b, o + 40),
            info: u32le(b, o + 44),
            entsize: u64le(b, o + 56),
        });
    }
    if shstrndx != 0 && shstrndx < secs.len() {
        let s = &secs[shstrndx];
        let names = &b[s.offset as usize..((s.offset + s.size) as usize).min(b.len())];
        for (i, sec) in secs.iter_mut().enumerate() {
            let o = shoff + i * shentsize;
            let noff = u32le(b, o) as usize;
            if noff < names.len() {
                let end = names[noff..].iter().position(|&c| c == 0).map_or(names.len(), |p| noff + p);
                sec.name = String::from_utf8_lossy(&names[noff..end]).into_owned();
            }
        }
    }
    Ok(secs)
}

/// 首条 32-bit 指令（按虚拟地址映射到节内文件偏移）。
fn landing_word(b: &[u8], secs: &[Section], vaddr: u64) -> Option<u32> {
    for sec in secs {
        if sec.flags & 0x4 == 0 || sec.sh_type == 8 {
            continue;
        }
        if vaddr >= sec.addr && vaddr < sec.addr + sec.size {
            let off = sec.offset + (vaddr - sec.addr);
            if off + 4 <= b.len() as u64 {
                return Some(u32le(b, off as usize));
            }
            return None;
        }
    }
    None
}

fn is_bti_landing_pad(w: Option<u32>) -> bool {
    // 任务书要求的三类真实落地垫：bti c / bti jc / paciasp。
    matches!(w, Some(0xd503245f) | Some(0xd50324df) | Some(0xd503233f))
}

pub fn landing_pad_mnemonic(w: u32) -> &'static str {
    match w {
        0xd503245f => "bti c",
        0xd50324df => "bti jc",
        0xd503233f => "paciasp",
        _ => "non-landing-pad",
    }
}

fn cstr_at(buf: &[u8], off: usize) -> &str {
    if off >= buf.len() {
        return "";
    }
    let end = buf[off..].iter().position(|&c| c == 0).map_or(buf.len(), |p| off + p);
    std::str::from_utf8(&buf[off..end]).unwrap_or("")
}

/// 在 `.dynsym` / `.symtab` 查找符号值（仅接受定义在节内的有效符号）。
pub fn find_symbol_value(blob: &[u8], secs: &[Section], name: &str) -> Option<u64> {
    for sym in secs.iter().filter(|s| s.name == ".dynsym" || s.name == ".symtab") {
        let Some(strsec) = secs.get(sym.link as usize) else { continue };
        if strsec.offset as usize >= blob.len() {
            continue;
        }
        let str_end = ((strsec.offset + strsec.size) as usize).min(blob.len());
        let strtab = &blob[strsec.offset as usize..str_end];
        let entsize = if sym.entsize == 0 { 24 } else { sym.entsize };
        if entsize < 24 {
            continue;
        }
        let mut i = 0u64;
        while i + 24 <= sym.size {
            let o = (sym.offset + i) as usize;
            if o + 24 > blob.len() {
                break;
            }
            i += entsize;
            let st_name = u32le(blob, o) as usize;
            let st_info = blob[o + 4];
            let st_shndx = u16le(blob, o + 6);
            let st_value = u64le(blob, o + 8);
            let stt = st_info & 0xf;
            if st_value == 0 || st_shndx == 0 || st_shndx == 0xfff1 {
                continue;
            }
            if stt != 2 && stt != 0 {
                continue;
            }
            if cstr_at(strtab, st_name) == name {
                return Some(st_value);
            }
        }
    }
    None
}

/// `.init_array[0]` 的落点：优先采用 R_AARCH64_RELATIVE 的 addend，其次原始指针。
pub fn init_array_first_target(blob: &[u8], secs: &[Section]) -> Result<Option<u64>, String> {
    let Some(sec) = secs.iter().find(|s| s.name == ".init_array") else { return Ok(None) };
    if sec.size < 8 {
        return Err(".init_array is empty".into());
    }
    let mut reloc_target: Option<u64> = None;
    for rs in secs.iter().filter(|s| s.sh_type == 4 && s.size >= 24) {
        let entsize = if rs.entsize == 0 { 24 } else { rs.entsize };
        if entsize < 24 {
            continue;
        }
        let mut i = 0u64;
        while i + 24 <= rs.size {
            let o = (rs.offset + i) as usize;
            if o + 24 > blob.len() {
                break;
            }
            let r_offset = u64le(blob, o);
            let r_info = u64le(blob, o + 8);
            let r_addend = u64le(blob, o + 16);
            i += entsize;
            if r_offset == sec.addr && (r_info & 0xffff_ffff) == 1027 {
                reloc_target = Some(r_addend);
                break;
            }
        }
        if reloc_target.is_some() {
            break;
        }
    }
    if let Some(v) = reloc_target {
        return Ok(Some(v));
    }
    let off = sec.offset as usize;
    if off + 8 > blob.len() {
        return Err("truncated .init_array".into());
    }
    let raw = u64le(blob, off);
    if raw == 0 {
        Ok(None)
    } else {
        Ok(Some(raw))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtiTarget {
    pub name: String,
    pub vaddr: u64,
    pub word: u32,
    pub mnemonic: &'static str,
    pub ok: bool,
}

/// 任务书硬门禁：`.init_array[0]` / `bridge_main` / `ZLB_ZYGOTE_INIT` 首指令必须是真实落地垫。
/// 仅校验 note 不算通过；这里直接读 ELF 首 32-bit 指令。
pub fn verify_required_bti_targets(blob: &[u8]) -> Result<Vec<BtiTarget>, String> {
    let secs = sections(blob)?;
    let init = init_array_first_target(blob, &secs)?
        .ok_or_else(|| "missing BTI target .init_array[0]".to_string())?;
    let bridge = find_symbol_value(blob, &secs, "bridge_main")
        .ok_or_else(|| "missing BTI target bridge_main".to_string())?;
    let zygote = find_symbol_value(blob, &secs, "ZLB_ZYGOTE_INIT")
        .ok_or_else(|| "missing BTI target ZLB_ZYGOTE_INIT".to_string())?;
    let mut out = Vec::new();
    for (name, va) in [
        (".init_array[0]", init),
        ("bridge_main", bridge),
        ("ZLB_ZYGOTE_INIT", zygote),
    ] {
        let word = landing_word(blob, &secs, va)
            .ok_or_else(|| format!("BTI target {name} @0x{va:x} not mapped to executable section"))?;
        let ok = is_bti_landing_pad(Some(word));
        out.push(BtiTarget {
            name: name.to_string(),
            vaddr: va,
            word,
            mnemonic: landing_pad_mnemonic(word),
            ok,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Default)]
pub struct BtiReport {
    pub rel_code: usize,
    pub rel_missing: Vec<u64>,
    pub func_exported: usize,
    pub func_missing: Vec<u64>,
}

impl BtiReport {
    pub fn missing_bti_c(&self) -> usize {
        self.rel_missing.len() + self.func_missing.len()
    }
}

/// 扫描全部 `R_AARCH64_RELATIVE` 代码指针与 `.dynsym` 导出 STT_FUNC 的着陆垫。
pub fn verify_all_bti_landing_pads(blob: &[u8]) -> Result<BtiReport, String> {
    let secs = sections(blob)?;
    let execs: Vec<&Section> = secs
        .iter()
        .filter(|s| s.flags & 0x4 != 0 && s.sh_type != 8 && s.size > 0)
        .collect();
    if execs.is_empty() {
        return Err("no executable sections".into());
    }
    let in_exec = |va: u64| execs.iter().any(|s| va >= s.addr && va < s.addr + s.size);
    let mut rep = BtiReport::default();
    for sec in &secs {
        if sec.sh_type != 4 || sec.size < 24 {
            continue;
        }
        let entsize = if sec.entsize == 0 { 24 } else { sec.entsize };
        if entsize < 24 {
            continue;
        }
        let mut i = 0u64;
        while i + 24 <= sec.size {
            let o = (sec.offset + i) as usize;
            if o + 24 > blob.len() {
                break;
            }
            let r_info = u64le(blob, o + 8);
            let r_addend = u64le(blob, o + 16) as i64 as u64;
            i += entsize;
            if (r_info & 0xffff_ffff) != 1027 {
                continue;
            }
            if !in_exec(r_addend) {
                continue;
            }
            rep.rel_code += 1;
            if !is_bti_landing_pad(landing_word(blob, &secs, r_addend)) {
                rep.rel_missing.push(r_addend);
            }
        }
    }
    if let Some(dyns) = secs.iter().find(|s| s.name == ".dynsym") {
        let entsize = if dyns.entsize == 0 { 24 } else { dyns.entsize };
        let mut i = 0u64;
        while i + 24 <= dyns.size {
            let o = (dyns.offset + i) as usize;
            if o + 24 > blob.len() {
                break;
            }
            let st_info = blob[o + 4];
            let st_shndx = u16le(blob, o + 6);
            let st_value = u64le(blob, o + 8);
            i += entsize;
            let bind = st_info >> 4;
            let stt = st_info & 0xf;
            if stt != 2 || (bind != 1 && bind != 2) || st_shndx == 0 || st_shndx == 0xfff1 || st_value == 0 {
                continue;
            }
            if !in_exec(st_value) {
                continue;
            }
            rep.func_exported += 1;
            if !is_bti_landing_pad(landing_word(blob, &secs, st_value)) {
                rep.func_missing.push(st_value);
            }
        }
    }
    Ok(rep)
}

/// 解析 `.note.gnu.property` 里的 GNU_PROPERTY_AARCH64_FEATURE_1_AND：返回 (BTI, PAC)。
pub fn aarch64_gnu_features(b: &[u8]) -> Result<(bool, bool), String> {
    let secs = sections(b)?;
    let note = secs
        .iter()
        .find(|s| s.name == ".note.gnu.property")
        .ok_or_else(|| "no .note.gnu.property".to_string())?;
    let data = &b[note.offset as usize..((note.offset + note.size) as usize).min(b.len())];
    let mut bti = false;
    let mut pac = false;
    let mut o = 0usize;
    while o + 12 <= data.len() {
        let namesz = u32le(data, o) as usize;
        let descsz = u32le(data, o + 4) as usize;
        let ntype = u32le(data, o + 8);
        let name_end = o + 12 + ((namesz + 3) & !3);
        if name_end > data.len() {
            break;
        }
        let desc_end = name_end + descsz;
        if desc_end > data.len() {
            break;
        }
        if ntype == 5 && descsz >= 16 && namesz == 4 && &data[o + 12..o + 16] == b"GNU\0" {
            let ptype = u32le(data, name_end);
            let pr_datasz = u32le(data, name_end + 4) as usize;
            if ptype == 0xc000_0000 && pr_datasz >= 4 && name_end + 8 + 4 <= data.len() {
                let flags = u32le(data, name_end + 8);
                if flags & 1 != 0 {
                    bti = true;
                }
                if flags & 2 != 0 {
                    pac = true;
                }
            }
        }
        o = desc_end;
    }
    Ok((bti, pac))
}

pub fn has_aarch64_bti_bytes(b: &[u8]) -> bool {
    matches!(aarch64_gnu_features(b), Ok((true, _)))
}

pub fn has_aarch64_bti(path: &str) -> bool {
    match std::fs::read(path) {
        Ok(b) => has_aarch64_bti_bytes(&b),
        Err(_) => false,
    }
}