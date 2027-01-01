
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
    /// P0-3：按需提取/解压一次的 `.gnu_debugdata` 内嵌 mini ELF。
    /// 外层 None=尚未尝试，Some(None)=尝试后不可用（静默降级并缓存失败）。
    minidebug_elf: std::cell::RefCell<Option<Option<Vec<u8>>>>,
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
                minidebug_elf: std::cell::RefCell::new(None),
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
/// `want_ver` 为 Some 时只接受 DT_VERDEF 中同名版本；None 时默认跳过隐藏历史版本。
#[allow(dead_code)]
fn find_symbol_in_elf_bytes(
    bytes: &[u8], parsed: &Parsed, name: &str, want_ver: Option<&str>,
) -> Option<(usize, u8)> {
    find_symbol_in_elf_bytes_mode(bytes, parsed, name, want_ver, false)
}

/// v0.6.5-130：`allow_hidden` 仅供 Bionic 旧符号兼容回退（如 `__sF` / 版本化 libc
/// 符号）；普通模块符号解析仍先走默认可见版本，绝不优先命中隐藏历史符号。
fn find_symbol_in_elf_bytes_mode(
    bytes: &[u8], parsed: &Parsed, name: &str, want_ver: Option<&str>, allow_hidden: bool,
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
            None => allow_hidden || (raw & VERSYM_HIDDEN) == 0,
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

/// P0-3：从已解压的 mini ELF（`.gnu_debugdata`）的 `.symtab` 线性查符号。
/// 仅接受无版本约束的查找（mini symtab 无版本段）；任何解析异常均静默返回 None。
fn find_symbol_in_mini_elf(mini: &[u8], name: &str, want_ver: Option<&str>) -> Option<(usize, u8)> {
    if want_ver.is_some() || mini.len() < 64 || &mini[0..4] != b"\x7fELF" || mini[5] != 1 {
        return None;
    }
    let is64 = mini[4] == 2;
    let is32 = mini[4] == 1;
    if !is64 && !is32 { return None; }
    let rd16_at = |o: usize| -> Option<usize> {
        Some(u16::from_le_bytes(mini.get(o..o + 2)?.try_into().ok()?) as usize)
    };
    let rd32_at = |o: usize| -> Option<usize> {
        Some(u32::from_le_bytes(mini.get(o..o + 4)?.try_into().ok()?) as usize)
    };
    let rd64_at = |o: usize| -> Option<usize> {
        Some(u64::from_le_bytes(mini.get(o..o + 8)?.try_into().ok()?) as usize)
    };
    let (shoff, shentsize, shnum) = if is64 {
        (rd64_at(0x28)?, rd16_at(0x3a)?, rd16_at(0x3c)?)
    } else {
        (rd32_at(0x20)?, rd16_at(0x2e)?, rd16_at(0x30)?)
    };
    if shentsize < if is64 { 64 } else { 40 } || shnum == 0 { return None; }
    let sh_end = shoff.checked_add(shnum.checked_mul(shentsize)?)?;
    if sh_end > mini.len() { return None; }
    let sh = |idx: usize| -> Option<&[u8]> {
        let o = shoff.checked_add(idx.checked_mul(shentsize)?)?;
        mini.get(o..o.checked_add(shentsize)?)
    };
    for idx in 0..shnum {
        let sec = sh(idx)?;
        let typ = u32::from_le_bytes(sec.get(4..8)?.try_into().ok()?) as usize;
        if typ != 2 { continue; } // SHT_SYMTAB
        let (off, size, link, entsize) = if is64 {
            (
                u64::from_le_bytes(sec.get(24..32)?.try_into().ok()?) as usize,
                u64::from_le_bytes(sec.get(32..40)?.try_into().ok()?) as usize,
                u32::from_le_bytes(sec.get(40..44)?.try_into().ok()?) as usize,
                u64::from_le_bytes(sec.get(56..64)?.try_into().ok()?) as usize,
            )
        } else {
            (
                u32::from_le_bytes(sec.get(16..20)?.try_into().ok()?) as usize,
                u32::from_le_bytes(sec.get(20..24)?.try_into().ok()?) as usize,
                u32::from_le_bytes(sec.get(24..28)?.try_into().ok()?) as usize,
                u32::from_le_bytes(sec.get(36..40)?.try_into().ok()?) as usize,
            )
        };
        let min_ent = if is64 { 24 } else { 16 };
        if entsize < min_ent || link >= shnum { continue; }
        let str_sec = sh(link)?;
        let (str_off, str_sz) = if is64 {
            (
                u64::from_le_bytes(str_sec.get(24..32)?.try_into().ok()?) as usize,
                u64::from_le_bytes(str_sec.get(32..40)?.try_into().ok()?) as usize,
            )
        } else {
            (
                u32::from_le_bytes(str_sec.get(16..20)?.try_into().ok()?) as usize,
                u32::from_le_bytes(str_sec.get(20..24)?.try_into().ok()?) as usize,
            )
        };
        let strtab = mini.get(str_off..str_off.checked_add(str_sz)?)?;
        let sym_end = off.checked_add(size)?.min(mini.len());
        let count = (sym_end.saturating_sub(off) / entsize).min(1_000_000);
        for i in 0..count {
            let so = off.checked_add(i.checked_mul(entsize)?)?;
            let sym = mini.get(so..so.checked_add(entsize)?)?;
            let name_off = u32::from_le_bytes(sym.get(0..4)?.try_into().ok()?) as usize;
            let (value, info, shndx) = if is64 {
                (
                    u64::from_le_bytes(sym.get(8..16)?.try_into().ok()?) as usize,
                    *sym.get(4)?,
                    u16::from_le_bytes(sym.get(6..8)?.try_into().ok()?) as usize,
                )
            } else {
                (
                    u32::from_le_bytes(sym.get(4..8)?.try_into().ok()?) as usize,
                    *sym.get(12)?,
                    u16::from_le_bytes(sym.get(14..16)?.try_into().ok()?) as usize,
                )
            };
            if shndx == 0 || value == 0 { continue; }
            let tail = strtab.get(name_off..)?;
            let nul = tail.iter().position(|&b| b == 0)?;
            if std::str::from_utf8(&tail[..nul]).ok() == Some(name) {
                return Some((value, info & 0x0f));
            }
        }
    }
    None
}

/// P0-3：常规 dynsym/symtab 查找失败后的 `.gnu_debugdata` 回退查找。
/// mini ELF 的提取/解压仅首次按需触发一次，结果（含失败）缓存在 LoadedLib。
fn find_symbol_in_gnu_debugdata(
    lib: &LoadedLib, bytes: &[u8], name: &str, want_ver: Option<&str>,
) -> Option<(usize, u8)> {
    if lib.minidebug_elf.borrow().is_none() {
        let got = extract_gnu_debugdata_section(bytes)
            .and_then(|raw| decompress_gnu_debugdata(&raw, 16 * 1024 * 1024).ok());
        *lib.minidebug_elf.borrow_mut() = Some(got);
    }
    let slot = lib.minidebug_elf.borrow();
    let mini = slot.as_ref().and_then(|v| v.as_ref())?;
    find_symbol_in_mini_elf(mini, name, want_ver)
}

/// v0.6.5-130：Bionic 常见底层/版本化符号兼容列表。
const BIONIC_LEGACY_SYMBOLS: &[&str] = &[
    "stat", "fstat", "lstat", "__sF", "__errno", "__cxa_atexit",
];

fn is_bionic_legacy_symbol(name: &str) -> bool {
    BIONIC_LEGACY_SYMBOLS.contains(&name)
}

/// 64 位 Bionic 上 `stat`/`fstat`/`lstat` 与 `stat64` 等价的兼容别名；
/// 32 位 ABI 结构布局不同，不启用别名，避免把旧模块引到错误结构体。
fn bionic_symbol_aliases(name: &str) -> &'static [&'static str] {
    #[cfg(target_pointer_width = "64")]
    {
        match name {
            "stat" => &["stat64"],
            "fstat" => &["fstat64"],
            "lstat" => &["lstat64"],
            "__errno" => &["__errno_location"],
            _ => &[],
        }
    }
    #[cfg(target_pointer_width = "32")]
    {
        let _ = name;
        &[]
    }
}

/// 从已解析的库内存扫描一个候选符号名。
fn scan_parsed_library_symbol(
    lib: &LoadedLib, bytes: &[u8], parsed: &Parsed,
    name: &str, want_ver: Option<&str>, allow_hidden: bool,
) -> Option<(usize, bool)> {
    let bias = lib.base.wrapping_sub(min_load_vaddr(parsed));
    let (value, sym_type) = match find_symbol_in_elf_bytes_mode(bytes, parsed, name, want_ver, allow_hidden) {
        Some(hit) => hit,
        None => find_symbol_in_gnu_debugdata(lib, bytes, name, want_ver)?,
    };
    let addr = bias.wrapping_add(value);
    if sym_type == 10 /* STT_GNU_IFUNC */ {
        // SAFETY: 仅在找到真实 IFUNC 定义时解析 resolver 地址（既有约定）。
        unsafe { ifunc_addr(name, addr).map(|a| (a, true)) }
    } else {
        Some((addr, true))
    }
}

unsafe fn scan_library_symbol_exact(
    lib: &LoadedLib, name: &str, want_ver: Option<&str>, allow_hidden: bool,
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
    scan_parsed_library_symbol(lib, bytes, parsed, name, want_ver, allow_hidden)
}

/// 扫描单个已加载库：先按精确版本名查找；Bionic 旧符号再尝试兼容别名与
/// 隐藏/无版本导出，覆盖 `stat`/`fstat`/`lstat`/`__sF`/`__errno`/`__cxa_atexit`。
unsafe fn scan_library_symbol(
    lib: &LoadedLib, name: &str, want_ver: Option<&str>,
) -> Option<(usize, bool)> {
    if let Some(hit) = scan_library_symbol_exact(lib, name, want_ver, false) {
        return Some(hit);
    }
    if !is_bionic_legacy_symbol(name) {
        return None;
    }
    // 先尝试同名无版本默认导出（仍跳过隐藏），再放宽到隐藏历史版本（仅白名单）。
    if want_ver.is_some() {
        if let Some(hit) = scan_library_symbol_exact(lib, name, None, false) {
            return Some(hit);
        }
        if let Some(hit) = scan_library_symbol_exact(lib, name, None, true) {
            return Some(hit);
        }
    }
    for alias in bionic_symbol_aliases(name) {
        if let Some(hit) = scan_library_symbol_exact(lib, alias, want_ver, false) {
            return Some(hit);
        }
        if let Some(hit) = scan_library_symbol_exact(lib, alias, None, true) {
            return Some(hit);
        }
    }
    None
}

/// 解析模块自身的 DT_NEEDED，给出按声明顺序去重的系统库 soname 列表。
/// 供 load.rs 预拉依赖以及符号解析按 `libc/libm/libdl/liblog` 顺序遍历。
fn needed_library_names(bytes: &[u8], parsed: &Parsed) -> Vec<String> {
    let Some(strtab_off) = vaddr_to_file_offset(
        parsed, parsed.strtab_vaddr, parsed.strtab_size.max(1),
    ) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for (tag, off) in &parsed.dynamic {
        if *tag != DT_NEEDED {
            continue;
        }
        let Some(name) = slice_cstr(bytes, strtab_off, parsed.strtab_size, *off) else {
            continue;
        };
        if name.is_empty()
            || name.contains('/')
            || !name.ends_with(".so")
            || name.starts_with("liblsposed")
        {
            continue;
        }
        if !out.iter().any(|x| x == name) {
            out.push(name.to_string());
        }
    }
    out
}

/// 按 `preferred_soname` → 模块 `DT_NEEDED` 顺序 → 其余已加载库的顺序查找。
unsafe fn external_symbol_with_deps(
    libs: &[LoadedLib],
    name: &str,
    deps: &[String],
    preferred_soname: Option<&str>,
    want_ver: Option<&str>,
) -> Option<(usize, bool)> {
    let mut order: Vec<&str> = Vec::new();
    if let Some(preferred) = preferred_soname {
        if !order.contains(&preferred) {
            order.push(preferred);
        }
    }
    for dep in deps {
        if !order.contains(&dep.as_str()) {
            order.push(dep.as_str());
        }
    }
    for lib in libs {
        if !order.contains(&lib.soname.as_str()) {
            order.push(lib.soname.as_str());
        }
    }
    for so in order {
        for lib in libs.iter().filter(|l| l.soname == so) {
            if let Some(hit) = scan_library_symbol(lib, name, want_ver) {
                return Some(hit);
            }
        }
    }
    None
}

unsafe fn external_symbol(
    libs: &[LoadedLib],
    name: &str,
    preferred_soname: Option<&str>,
    want_ver: Option<&str>,
) -> Option<(usize, bool)> {
    external_symbol_with_deps(libs, name, &[], preferred_soname, want_ver)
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
