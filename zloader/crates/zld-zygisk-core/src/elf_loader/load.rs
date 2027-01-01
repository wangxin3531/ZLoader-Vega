
/// STB_WEAK 未定义符号按 ELF 语义解析为 0，不得当作硬缺失触发回退。
fn weak_symbol_is_soft_zero(bind: u8) -> bool {
    bind == 2
}

/// 匿名可执行页能力探测（每进程一次，结果缓存）。
/// Android appdomain / system_server 的 SELinux 均允许 self:process execmem；
/// 只有极少数收紧策略的宿主会拒绝，此时回退旧的文件背书 memfd 路径。
fn anonymous_exec_allowed() -> bool {
    static ALLOWED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALLOWED.get_or_init(|| {
        let ps = page_size();
        let p = unsafe {
            libc::mmap(ptr::null_mut(), ps, libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
        };
        if p == libc::MAP_FAILED {
            return false;
        }
        let ok = unsafe { libc::mprotect(p, ps, libc::PROT_READ | libc::PROT_EXEC) } == 0;
        unsafe { libc::munmap(p, ps); }
        ok
    })
}

/// 把 ELF 文件加载进**当前进程**，完全绕开系统 linker。
/// 默认优先匿名 RX 映射，避免 `/proc/self/maps` 出现载荷 `/memfd: (deleted)`；
/// 若匿名 execmem 被宿主策略拒绝则回退空名密封 memfd 文件背书。
pub fn load(bytes: &[u8]) -> Result<CustomLibraryHandle> {
    load_with_strategy(bytes, anonymous_exec_allowed())
}

fn load_with_strategy(bytes: &[u8], allow_anon_exec: bool) -> Result<CustomLibraryHandle> {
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

    // v0.2.2：先整块匿名 PROT_NONE 预留，防止段间空洞可执行。
    // AppVis 6.8 检测面覆盖：允许匿名 execmem 时所有段统一 mprotect(RW) +
    // fill_segment，重定位后直接匿名 r-xp 收口，maps 不再出现 `/memfd:`；
    // 仅当匿名 execmem 被拒绝时，才对“独立、非可写、无尾部空洞”的 PF_X 段
    // 回退一次空名密封 memfd 的文件背书 r-xp 映射。共享页不做第二次 MAP_FIXED，
    // 避免整页清零；重定位完成后按 PF_R/PF_W/PF_X 收口。
    struct Guard { base: usize, total: usize, active: bool }
    impl Drop for Guard {
        fn drop(&mut self) {
            if self.active {
                unsafe { libc::munmap(self.base as *mut c_void, self.total); }
            }
        }
    }
    let mut guard = Guard { base, total, active: true };

    let use_file_exec = !allow_anon_exec
        && loads.iter().any(|s| can_file_back_exec_segment(s, &loads, ps));
    let exec_memfd = if use_file_exec {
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
        if use_file_exec && can_file_back_exec_segment(s, &loads, ps) {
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
    // v0.6.5-130：DT_NEEDED 统一解析并按声明顺序预拉依赖，同时传给符号解析器
    // 优先遍历 libc.so / libm.so / libdl.so / liblog.so，避免只能靠 /proc/self/maps
    // 偶然命中或错误回退系统 linker。
    let deps = needed_library_names(bytes, &parsed);
    let mut opened_dependency = false;
    for name in &deps {
        if libs.iter().any(|l| l.soname == *name || l.path.ends_with(&format!("/{name}"))) {
            continue;
        }
        if let Ok(c_name) = CString::new(name.as_str()) {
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
        bias: usize, libs: &[LoadedLib], deps: &[String], sym_count: usize,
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
                if let Some((addr, _)) =
                    external_symbol_with_deps(libs, &name, deps, Some(soname), required_ver)
                {
                    return Ok(addr);
                }
                // Bionic 旧符号（stat/__sF/__errno 等）允许按 DT_NEEDED 依赖顺序回退
                // 无版本导出；只对这个白名单放宽，不扩大到普通模块符号。
                if is_bionic_legacy_symbol(&name) {
                    if let Some((addr, _)) =
                        external_symbol_with_deps(libs, &name, deps, Some(soname), None)
                    {
                        return Ok(addr);
                    }
                }
                if weak_symbol_is_soft_zero(s.bind) {
                    return Ok(0);
                }
                eprintln!(
                    "[elf-loader] unresolved undefined symbol name={name} bind={} required_soname={soname} required_ver={required_ver:?}",
                    s.bind
                );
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
        // v0.6.5-130：按 preferred → DT_NEEDED → 其余已加载库扫描；Bionic 白名单
        // 在其内部完成别名与版本兼容。
        if let Some((addr, _)) =
            external_symbol_with_deps(libs, &name, deps, required, required_ver)
        {
            return Ok(addr);
        }
        if required_ver.is_some() && is_bionic_legacy_symbol(&name) {
            if let Some((addr, _)) = external_symbol_with_deps(libs, &name, deps, required, None) {
                return Ok(addr);
            }
        }
        if weak_symbol_is_soft_zero(s.bind) {
            return Ok(0);
        }
        eprintln!(
            "[elf-loader] unresolved undefined symbol name={name} bind={} type={} required={required:?} required_ver={required_ver:?} deps={:?}",
            s.bind, s.sym_type, deps
        );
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
                #[cfg(any(target_arch = "aarch64", target_arch = "arm", target_arch = "x86_64"))]
                let resolver = zlb_tlsdesc_resolver_trampoline as usize;
                #[cfg(not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "x86_64")))]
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
                    sym_addr(sym_idx, symtab, parsed.syment, strtab, parsed.strtab_size, bias, &libs, &deps, sym_count, version_table.as_ref())?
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
                    let base_sym = sym_addr(sym_idx, symtab, parsed.syment, strtab, parsed.strtab_size, bias, &libs, &deps, sym_count, version_table.as_ref())?;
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
    // 匿名 RX 段统一打上 ART JIT 风格的中性 VMA 名，避免 maps 出现裸匿名可执行段。
    // PR_SET_VMA 在旧内核/容器可能返回 EINVAL，失败保持匿名语义，不影响执行。
    if !use_file_exec {
        for &(start, end) in &exec_ranges {
            let _ = unsafe { crate::anon::name_anon_vma(start, end - start) };
        }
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
            //
            // R14：真机崩溃根因是畸形导出符号 value 为 0 / usize::MAX 或落在
            // 非规范 VA，直接 blr 到 ~55 位非法地址触发 SIGSEGV/SIGILL。这里在
            // call_ifunc_resolver 前复用 guard_entry 并额外要求解析目标落在
            // PF_X 可执行段（exec_ranges），异常符号直接跳过、不调用 resolver。
            let mut value = bias.wrapping_add(s.value);
            if s.sym_type == 10 {
                if value == 0
                    || value == usize::MAX
                    || guard_entry(value, "STT_GNU_IFUNC", None).is_err()
                    || !ifunc_target_within_exec_ranges(value, &exec_ranges)
                {
                    continue;
                }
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

/// R14：IFUNC 解析目标必须非空哨兵且落在模块 PF_X 可执行段内。
fn ifunc_target_within_exec_ranges(value: usize, exec_ranges: &[(usize, usize)]) -> bool {
    if value == 0 || value == usize::MAX {
        return false;
    }
    exec_ranges
        .iter()
        .any(|&(start, end)| value >= start && value < end)
}
