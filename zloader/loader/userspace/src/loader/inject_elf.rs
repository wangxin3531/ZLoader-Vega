
/// v0.6.4-127：native exec 在 bridge 构造函数运行前写入的最小 boot_cfg。
/// `mods_set=2` 表示 `mods_buf` 承载 ZN 运行时清单（library 已改写为 /proc/self/fd/<memfd>）。
struct PreInitBootCfg {
    companion_fd: i32,
    want_lsposed: i32,
    mods_set: i32,
    mods_buf: Vec<u8>,
}

fn write_preinit_boot_cfg(
    wrapper: &TraceeWrapper,
    bias: usize,
    img: &RemoteImage,
    cfg: &PreInitBootCfg,
) -> Result<()> {
    let sym = img
        .syms
        .iter()
        .find(|s| s.name == "ZLB_BOOT_CFG" && s.shndx != 0)
        .ok_or_else(|| anyhow!("remote-elf: 缺少 ZLB_BOOT_CFG 导出符号"))?;
    let n = cfg.mods_buf.len().min(common::conceal::page_size() as usize * 4 - 72).min(4095);
    let mut bytes = vec![0u8; 72 + n];
    bytes[0..4].copy_from_slice(&0x5A4C_4232u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&2u32.to_le_bytes());
    bytes[56..60].copy_from_slice(&cfg.companion_fd.to_le_bytes());
    bytes[60..64].copy_from_slice(&cfg.want_lsposed.to_le_bytes());
    bytes[64..68].copy_from_slice(&cfg.mods_set.to_le_bytes());
    bytes[68..72].copy_from_slice(&(n as u32).to_le_bytes());
    bytes[72..72 + n].copy_from_slice(&cfg.mods_buf[..n]);
    let addr = untag(bias.wrapping_add(sym.value));
    let written = process_vm_writev(
        wrapper.pid(),
        &[IoSlice::new(&bytes)],
        &[RemoteIoVec { base: addr, len: bytes.len() }],
    )?;
    if written != bytes.len() {
        bail!("remote-elf: pre-init boot_cfg 写入 {written}/{} 字节", bytes.len());
    }
    Ok(())
}

fn remote_elf_load(wrapper: &mut TraceeWrapper, bridge: &str, preinit: Option<&PreInitBootCfg>) -> Result<()> {
    let started = std::time::Instant::now();
    let (data, img) = cached_bridge(bridge)?;
    let data = data.as_slice();
    let data_addr = data.as_ptr() as usize;
    let resolve_started = std::time::Instant::now();

    let libc_base = wrapper.find_module("libc.so")?.1;
    let mmap_addr = wrapper.find_symbol_addr("libc.so", "mmap")?;
    let mprotect_addr = wrapper.find_symbol_addr("libc.so", "mprotect")?;
    let munmap_addr = wrapper.find_symbol_addr("libc.so", "munmap")?;
    let dlsym_addr = wrapper.find_symbol_addr("libdl.so", "dlsym")?;
    let memfd_addr = wrapper.find_symbol_addr("libc.so", "memfd_create").ok();
    let syscall_addr = wrapper.find_symbol_addr("libc.so", "syscall").ok();
    let prctl_addr = wrapper.find_symbol_addr("libc.so", "prctl").ok();
    // ARM32 EABI 的 off64_t 需要 r2:r3 偶对齐，不能把 ftruncate64 的双参数直传给一个
    // 4 字节参数的 `ftruncate` 调用点；32 位目标只使用 libc 导出的 ftruncate。
    let ftruncate_addr = if img.is64 {
        wrapper.find_symbol_addr("libc.so", "ftruncate")
            .or_else(|_| wrapper.find_symbol_addr("libc.so", "ftruncate64"))?
    } else {
        wrapper.find_symbol_addr("libc.so", "ftruncate")?
    };
    let write_addr = wrapper.find_symbol_addr("libc.so", "write")?;
    let close_addr = wrapper.find_symbol_addr("libc.so", "close")?;
    let fcntl_addr = wrapper.find_symbol_addr("libc.so", "fcntl")
        .or_else(|_| wrapper.find_symbol_addr("libc.so", "fcntl64")).ok();
    let import_us = resolve_started.elapsed().as_micros();

    // 计划缓存只在本进程内复用；首次注入时为空，解析成功后回填。
    let plan_key: ImportPlanKey = (bridge.to_string(), img.is64, data_addr);
    let mut import_plan: HashMap<String, (String, usize)> = {
        let cache = IMPORT_PLAN.get_or_init(|| Mutex::new(HashMap::new()));
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&plan_key).cloned().unwrap_or_default()
    };
    let mut plan_dirty = false;
    let mut reloc_us: u128 = 0;
    let mut map_us: u128 = 0;
    let mut init_us: u128 = 0;

    let ps = common::conceal::page_size();
    // AppVis 6.8 检测面覆盖：先探测目标进程是否允许匿名 execmem。
    // 允许时 bridge 全程匿名 r-xp 并打中性 VMA 名，maps 不产生任何 `/memfd:`；
    // 被极少数收紧 SELinux/OEM 策略拒绝时，才回退旧的密封 memfd 文件背书路径。
    let anon_exec = {
        let ret = wrapper.call(
            mmap_addr,
            args!(0u64, ps as u64, 3u64, (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64, (-1i64) as u64, 0u64),
            Some(libc_base),
        )?;
        let p = target_sys_ret(ret, img.is64);
        if p <= 0 {
            false
        } else {
            let ret = wrapper.call(mprotect_addr, args!(p as u64, ps as u64, 5u64), Some(libc_base))?;
            let ok = target_sys_ret(ret, img.is64) == 0;
            let _ = wrapper.call(munmap_addr, args!(p as u64, ps as u64), Some(libc_base));
            ok
        }
    };
    let min_v = img.segments.iter().map(|s| page_down(s.vaddr, ps)).min().unwrap();
    let mut max_v = 0usize;
    for s in &img.segments {
        let end = s.vaddr.checked_add(s.memsz.max(s.filesz))
            .ok_or_else(|| anyhow!("remote-elf: PT_LOAD 地址溢出"))?;
        max_v = max_v.max(page_up(end, ps));
    }
    if max_v <= min_v { bail!("remote-elf: 映射区间为空"); }
    let total = max_v - min_v;

    let base_ret = wrapper.call(
        mmap_addr,
        args!(0u64, total as u64, 0u64, (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64, (-1i64) as u64, 0u64),
        Some(libc_base),
    )?;
    let base_i = target_sys_ret(base_ret, img.is64);
    if base_i <= 0 {
        bail!("remote-elf: mmap reserve 返回 {base_i}");
    }
    let base = base_i as usize;
    let bias = base - min_v;
    let cleanup = |w: &TraceeWrapper| {
        let _ = w.call(munmap_addr, args!(base as u64, total as u64), Some(libc_base));
    };

    let result = (|| -> Result<()> {
        // 本地镜像：把所有 PT_LOAD 的文件内容按 vaddr 拼进同一块连续缓冲，bss 保持 0。
        // 后面的重定位只改这块本地缓冲，最后按段批量写目标，避免数千次单字 poke。
        let mut local = vec![0u8; total];
        for s in &img.segments {
            if s.filesz == 0 { continue; }
            let dst = s.vaddr.checked_sub(min_v)
                .ok_or_else(|| anyhow!("remote-elf: 段地址低于映射基址"))?;
            let src_end = s.offset.checked_add(s.filesz)
                .ok_or_else(|| anyhow!("remote-elf: 段文件偏移溢出"))?;
            let dst_end = dst.checked_add(s.filesz)
                .ok_or_else(|| anyhow!("remote-elf: 段映射偏移溢出"))?;
            if dst_end > local.len() || src_end > data.len() {
                bail!("remote-elf: 段内容越界");
            }
            local[dst..dst_end].copy_from_slice(&data[s.offset..src_end]);
        }

        // 预留区当前全是 PROT_NONE；目标线程处于 ptrace 停点，整段一次 RW 即可供
        // 批量写入与文件背书 MAP_FIXED 使用，避免 4 次逐段 mprotect。最终权限仍逐页收口。
        let ret = wrapper.call(
            mprotect_addr,
            args!(base as u64, total as u64, 3u64),
            Some(libc_base),
        )?;
        let r = target_sys_ret(ret, img.is64);
        if r != 0 { bail!("remote-elf: mprotect RW 返回 {r}"); }

        // 本地重定位：RELATIVE 的 addend 直接读本地镜像；GLOB_DAT/JUMP_SLOT 只解析一次。
        // 先用桥接库的 DT_NEEDED 系统库清单在 zloader 本地解析，命中则 0 次远程 dlsym；
        // 再补默认清单兜底，最后才回退目标进程的 dlsym(RTLD_DEFAULT, name)。
        let mut probe_libs = img.needed.clone();
        for lib in ["libc.so", "libdl.so", "liblog.so", "libm.so"] {
            if !probe_libs.iter().any(|l| l == lib) {
                probe_libs.push(lib.to_string());
            }
        }
        let mut resolved: HashMap<String, usize> = HashMap::new();
        let mut resolve = |name: &str| -> Result<usize> {
            if let Some(v) = resolved.get(name) { return Ok(*v); }
            // 计划命中：库基址仍在 maps 里就直接加偏移，完全跳过符号表解析。
            if let Some((lib, off)) = import_plan.get(name) {
                if let Ok((_, base)) = wrapper.find_module(lib) {
                    let a = base + off;
                    resolved.insert(name.to_string(), a);
                    return Ok(a);
                }
            }
            for lib in &probe_libs {
                if let Ok(a) = wrapper.find_symbol_addr(lib, name) {
                    resolved.insert(name.to_string(), a);
                    if let Ok((_, base)) = wrapper.find_module(lib) {
                        if a >= *base {
                            import_plan.insert(name.to_string(), (lib.clone(), a - *base));
                            plan_dirty = true;
                        }
                    }
                    return Ok(a);
                }
            }
            let mut n = name.as_bytes().to_vec();
            n.push(0);
            let addr = wrapper.call(dlsym_addr, args!(0u64, n), Some(libc_base))? as usize;
            if addr == 0 { bail!("remote-elf: 未解析符号 {name}"); }
            resolved.insert(name.to_string(), addr);
            Ok(addr)
        };
        let reloc_started = std::time::Instant::now();
        for r in &img.relocs {
            let local_off = r.offset.checked_sub(min_v)
                .ok_or_else(|| anyhow!("remote-elf: 重定位地址低于映射基址"))?;
            if local_off.checked_add(if img.is64 { 8 } else { 4 }).map_or(true, |e| e > total) {
                bail!("remote-elf: 重定位地址越界 {:#x}", r.offset);
            }
            // v0.5.7：PT_LOAD 归属与 PF_X 文本重定位已在解析期一次性校验，
            // 热路径这里只保留本地缓冲边界检查。
            let sym = img.syms.get(r.sym)
                .ok_or_else(|| anyhow!("remote-elf: 重定位符号索引越界 sym={}", r.sym))?;
            let value: usize = if img.is64 {
                match r.typ {
                    1027 /* RELATIVE */ => {
                        let add = if r.has_addend { r.addend } else { local_read_u64(&local, local_off)? as isize };
                        (bias as isize).wrapping_add(add) as usize
                    }
                    1025 /* GLOB_DAT */ | 1026 /* JUMP_SLOT */ => {
                        if sym.shndx != 0 { bias.wrapping_add(sym.value) } else {
                            if let Some(internal) = bootstrap_override(&sym.name)
                                .and_then(|n| img.syms.iter().find(|s| s.name == n && s.shndx != 0)) {
                                bias.wrapping_add(internal.value)
                            } else { resolve(&sym.name)? }
                        }
                    }
                    257 /* ABS64 */ => {
                        let a = if sym.shndx != 0 { bias.wrapping_add(sym.value) } else { resolve(&sym.name)? };
                        let add = if r.has_addend { r.addend } else { local_read_u64(&local, local_off)? as isize };
                        (a as isize).wrapping_add(add) as usize
                    }
                    other => bail!("remote-elf: 不支持的重定位类型 {other}"),
                }
            } else {
                match r.typ {
                    23 /* R_ARM_RELATIVE */ => {
                        let add = if r.has_addend { r.addend as u32 } else { local_read_u32(&local, local_off)? };
                        (bias as u32).wrapping_add(add) as usize
                    }
                    21 /* GLOB_DAT */ | 22 /* JUMP_SLOT */ => {
                        if sym.shndx != 0 { bias.wrapping_add(sym.value) } else {
                            if let Some(internal) = bootstrap_override(&sym.name)
                                .and_then(|n| img.syms.iter().find(|s| s.name == n && s.shndx != 0)) {
                                bias.wrapping_add(internal.value)
                            } else { resolve(&sym.name)? }
                        }
                    }
                    2 /* ABS32 */ => {
                        let a = if sym.shndx != 0 { bias.wrapping_add(sym.value) } else { resolve(&sym.name)? };
                        let add = if r.has_addend { r.addend as u32 } else { local_read_u32(&local, local_off)? };
                        a.wrapping_add(add as usize)
                    }
                    other => bail!("remote-elf: 不支持的重定位类型 {other}"),
                }
            };
            if img.is64 {
                local[local_off..local_off + 8].copy_from_slice(&(value as u64).to_le_bytes());
            } else {
                local[local_off..local_off + 4].copy_from_slice(&(value as u32).to_le_bytes());
            }
        }
        reloc_us = reloc_started.elapsed().as_micros();

        let map_started = std::time::Instant::now();
        // 仅匿名 execmem 被拒绝时，才把独立 PF_X 段替换为目标侧空名密封 memfd
        // 文件背书 r-xp；常规 Android appdomain / system_server 路径不创建 memfd。
        let mut file_backed_pages: Vec<usize> = Vec::new();
        if !anon_exec {
            for s in &img.segments {
                if !can_file_back_exec_segment(s, &img.segments, ps) { continue; }
                let page_start = page_down(s.vaddr, ps);
                let page_end = page_up(s.vaddr.checked_add(s.memsz.max(s.filesz))
                    .ok_or_else(|| anyhow!("remote-elf: PF_X 段尾溢出"))?, ps).min(max_v);
                let page_len = page_end - page_start;
                let local_off = page_start.checked_sub(min_v)
                    .ok_or_else(|| anyhow!("remote-elf: PF_X 页低于映射基址"))?;
                let bytes = local.get(local_off..local_off + page_len)
                    .ok_or_else(|| anyhow!("remote-elf: PF_X 页本地越界"))?;
                remote_file_back_page(
                    wrapper, libc_base, bias + page_start, page_len, bytes,
                    memfd_addr, syscall_addr, ftruncate_addr, write_addr,
                    fcntl_addr, close_addr, mmap_addr, img.is64,
                )?;
                for page in (page_start..page_end).step_by(ps) {
                    file_backed_pages.push(page);
                }
            }
        }

        // 非文件背书段按 **段区间** 批量写目标：不按页取整，避免把同页邻居段的内容覆盖成零。
        // 区间包含 memsz（bss 已由本地缓冲补零），因此 bss 里的 RELATIVE 重定位也会落盘。
        for s in &img.segments {
            let len = s.memsz.max(s.filesz);
            if len == 0 { continue; }
            let start = s.vaddr;
            let end = start.checked_add(len)
                .ok_or_else(|| anyhow!("remote-elf: 段尾溢出"))?;
            let page_start = page_down(start, ps);
            let page_end = page_up(end, ps);
            if file_backed_pages.iter().any(|p| *p >= page_start && *p < page_end) { continue; }
            let local_off = start.checked_sub(min_v)
                .ok_or_else(|| anyhow!("remote-elf: 段低于映射基址"))?;
            let local_end = local_off.checked_add(len)
                .ok_or_else(|| anyhow!("remote-elf: 段本地尾溢出"))?;
            let src = local.get(local_off..local_end)
                .ok_or_else(|| anyhow!("remote-elf: 段本地越界"))?;
            let n = process_vm_writev(
                wrapper.pid(),
                &[IoSlice::new(src)],
                &[RemoteIoVec { base: untag(bias + start), len }],
            )?;
            if n != len {
                bail!("remote-elf: process_vm_writev 返回 {n}，期望 {len}");
            }
        }

        // 逐页收口权限：任一页同时 W+X 直接拒绝，绝不把代码页降成可写。
        // 先算整张权限表，再合并连续同权限页，把 ~107 次远程 mprotect 压到 3–4 次。
        let mut page_prots: Vec<(usize, u64)> = Vec::with_capacity(total / ps);
        for i in 0..(total / ps) {
            let v = min_v + i * ps;
            let mut flags = 0u32;
            for s in &img.segments {
                let end = s.vaddr.saturating_add(s.memsz.max(s.filesz));
                if v < end && s.vaddr < v + ps { flags |= s.flags; }
            }
            let want = if flags & PF_X != 0 {
                if flags & PF_W != 0 { bail!("remote-elf: PT_LOAD 页同时 W+X，拒绝 W^X 冲突"); }
                5u64
            } else if flags & PF_W != 0 { 3 } else if flags & 4 != 0 { 1 } else { 0 };
            if file_backed_pages.iter().any(|p| *p == v) {
                if want != 5 { bail!("remote-elf: 文件背书 PF_X 页权限冲突"); }
                continue; // 已是 memfd r-xp，不能再 mprotect 成匿名 r-xp
            }
            page_prots.push((v, want));
        }
        let prot_ranges = coalesce_page_prots(&page_prots, ps);
        for &(start, len, want) in &prot_ranges {
            let ret = wrapper.call(
                mprotect_addr,
                args!((bias + start) as u64, len as u64, want),
                Some(libc_base),
            )?;
            let r = target_sys_ret(ret, img.is64);
            if r != 0 { bail!("remote-elf: mprotect 收口返回 {r} start={start:#x} len={len:#x}"); }
        }
        // 匿名 RX 区间在目标进程打上 ART JIT 风格中性 VMA 名（旧内核/容器
        // 不支持 PR_SET_VMA 时返回 EINVAL，保持匿名语义，不影响执行）。
        if anon_exec {
            if let Some(prctl) = prctl_addr {
                for &(start, len, want) in &prot_ranges {
                    if want == 5 {
                        let _ = wrapper.call(
                            prctl,
                            args!(
                                0x5356_4d41u64,
                                0u64,
                                (bias + start) as u64,
                                len as u64,
                                REMOTE_ANON_VMA_NAME
                            ),
                            Some(libc_base),
                        );
                    }
                }
            }
        }

        if let Some((v, m)) = img.relro {
            let rs = page_down(v, ps);
            let re = page_up(v.checked_add(m).ok_or_else(|| anyhow!("remote-elf: RELRO 尾溢出"))?, ps).min(max_v);
            if re > rs {
                if file_backed_pages.iter().any(|p| *p >= rs && *p < re) {
                    bail!("remote-elf: RELRO 与文件背书 PF_X 页重叠");
                }
                let ret = wrapper.call(mprotect_addr, args!((bias + rs) as u64, (re - rs) as u64, 1u64), Some(libc_base))?;
                let r = target_sys_ret(ret, img.is64);
                if r != 0 { bail!("remote-elf: RELRO mprotect 返回 {r}"); }
            }
        }

        if let Some(cfg) = preinit {
            write_preinit_boot_cfg(wrapper, bias, &img, cfg)?;
        }

        map_us = map_started.elapsed().as_micros();
        let init_started = std::time::Instant::now();
        // 先登记 bridge 自己（带 size 的 v2 入口），再跑构造；init 里的 dl_iterate_phdr 才能看到自己。
        if let Some(sym) = img.syms.iter().find(|s| s.name == "zlb_register_bootstrap_module_v2" && s.shndx != 0) {
            let _ = wrapper.call(
                bias + sym.value,
                args!(base as u64, total as u64, img.phoff as u64, img.phnum as u64),
                Some(libc_base),
            );
        } else if let Some(sym) = img.syms.iter().find(|s| s.name == "zlb_register_bootstrap_module" && s.shndx != 0) {
            let _ = wrapper.call(
                bias + sym.value,
                args!(base as u64, img.phoff as u64, img.phnum as u64),
                Some(libc_base),
            );
        }

        if let Some(f) = img.init {
            let _ = wrapper.call(bias + f, &[], Some(libc_base));
        }
        for slot in &img.init_array {
            // 重定位已经在 local 缓冲完成，init_array 槽位直接读本地镜像，不再 peek 目标进程。
            let local_off = slot.checked_sub(min_v)
                .ok_or_else(|| anyhow!("remote-elf: init_array 槽位低于映射基址"))?;
            let f = if img.is64 {
                local_read_u64(&local, local_off)? as usize
            } else {
                local_read_u32(&local, local_off)? as usize
            };
            if f != 0 && f != usize::MAX {
                let _ = wrapper.call(f, &[], Some(libc_base));
            }
        }
        init_us = init_started.elapsed().as_micros();
        Ok(())
    })();

    if let Err(err) = result {
        cleanup(wrapper);
        return Err(err);
    }

    // v0.5.7：导出表在解析期已预建，这里只做一次基址加法。
    let mut syms = HashMap::with_capacity(img.exported_syms.len());
    for (name, value) in &img.exported_syms {
        syms.insert(name.clone(), bias + value);
    }
    wrapper.dyn_handle = 0;
    wrapper.dyn_private = true;
    wrapper.dyn_private_base = base as u64;
    wrapper.dyn_private_len = total as u64;
    wrapper.private_syms = syms;
    wrapper.dyn_name = PathBuf::from(bridge).file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();

    // v0.5.7：**不再** `update_maps()`。
    // bridge 走私有装载器映射，本来就不在 solist/maps 的路径解析视野里；
    // `wrapper.maps` 的消费者只有 `unmap_uprobes()`（只找 `[uprobes]` 区间）
    // 与 `#[allow(dead_code)]` 的调试入口，都不需要这份快照包含刚映射的 bridge。
    // 少这一次全量 maps 重扫 = 少一次 procfs 文本解析 + 一次模块表重建。
    if plan_dirty {
        let cache = IMPORT_PLAN.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(plan_key, import_plan);
    }
    let total_us = started.elapsed().as_micros();
    tlog(format!(
        "[{}] private ELF load ok: {bridge} base={base:#x} size={total:#x} elapsed={}ms private_bridge=true (dyn_handle=0, munmap self-unload armed) maps={import_us}us reloc={reloc_us}us map={map_us}us init={init_us}us total={total_us}us",
        wrapper.pid(),
        total_us / 1000
    ));
    Ok(())
}

/// bridge 自己的 cxa/phdr 导入必须指向 bridge 内的私有实现，
/// 不能写宿主 libc 的全局 exit-handler 表。
fn bootstrap_override(name: &str) -> Option<&'static str> {
    match name {
        "__cxa_atexit" => Some("zlb_private_cxa_atexit"),
        "__cxa_finalize" => Some("zlb_private_cxa_finalize"),
        "dl_iterate_phdr" => Some("zlb_private_dl_iterate_phdr"),
        "dladdr" => Some("zlb_private_dladdr"),
        _ => None,
    }
}

const PF_X: u32 = 1;
const PF_W: u32 = 2;

/// 与 zld-zygisk-core::anon::ANON_VMA_NAME 保持同源文本：
/// ART JIT 风格中性 VMA 名，用于匿名 RX 区间，避免 maps 暴露裸可执行匿名段。
const REMOTE_ANON_VMA_NAME: &[u8] = b"dalvik-jit-code-cache\0";

#[derive(Debug, Clone, Copy)]
struct RSeg { offset: usize, vaddr: usize, filesz: usize, memsz: usize, flags: u32 }

#[derive(Debug)]
struct RSym { name: String, value: usize, shndx: u16 }

#[derive(Debug)]
struct RRel {
    offset: usize,
    typ: u32,
    sym: usize,
    addend: isize,
    /// RELA 的 addend 在表项里；REL 的 addend 在目标内存里。
    has_addend: bool,
}

#[derive(Debug)]
struct RemoteImage {
    is64: bool,
    phoff: usize,
    phnum: usize,
    segments: Vec<RSeg>,
    syms: Vec<RSym>,
    relocs: Vec<RRel>,
    init: Option<usize>,
    init_array: Vec<usize>,
    relro: Option<(usize, usize)>,
    /// DT_NEEDED 的库名列表，保持动态表顺序；用于优先走本地符号解析。
    needed: Vec<String>,
    /// v0.5.7：预建的导出符号表（仅 `shndx != 0`、非空名、非 VERSYM_HIDDEN）。
    /// 每次注入只需 `bias + value`，不再遍历整张 dynsym 逐条判 `hidden`。
    exported_syms: Vec<(String, usize)>,
}

#[inline]
fn page_down(v: usize, ps: usize) -> usize { v & !(ps - 1) }

#[inline]
fn page_up(v: usize, ps: usize) -> usize { page_down(v.saturating_add(ps - 1), ps) }

fn vaddr_to_file_off(segments: &[RSeg], v: usize) -> Option<usize> {
    for s in segments {
        if v >= s.vaddr && v < s.vaddr.checked_add(s.memsz)? {
            let delta = v - s.vaddr;
            if delta < s.filesz {
                return s.offset.checked_add(delta);
            }
        }
    }
    None
}

/// 独立、非可写、无 bss 尾洞的 PF_X 段才能用文件-backed 映射；
/// 与其它 PT_LOAD 共享页的段不能做 MAP_FIXED，否则会清掉邻居数据。
fn can_file_back_exec_segment(seg: &RSeg, loads: &[RSeg], ps: usize) -> bool {
    if seg.flags & PF_X == 0 || seg.flags & PF_W != 0 {
        return false;
    }
    if seg.memsz == 0 || seg.memsz > seg.filesz {
        return false;
    }
    let start = page_down(seg.vaddr, ps);
    let end = match seg.vaddr.checked_add(seg.memsz.max(seg.filesz)) {
        Some(v) => page_up(v, ps),
        None => return false,
    };
    if start >= end { return false; }
    let self_ptr = seg as *const RSeg;
    for other in loads {
        if other as *const RSeg == self_ptr { continue; }
        if other.memsz == 0 && other.filesz == 0 { continue; }
        let other_start = page_down(other.vaddr, ps);
        let other_end = match other.vaddr.checked_add(other.memsz.max(other.filesz)) {
            Some(v) => page_up(v, ps),
            None => return false,
        };
        if start < other_end && other_start < end { return false; }
    }
    true
}

/// GNU hash 表符号上界：取所有 bucket 的最大索引，再沿 chain 走到 LSB=1 的链尾。
fn gnu_hash_symbol_count(b: &[u8], vaddr: usize, is64: bool, segments: &[RSeg]) -> Result<usize> {
    let o = vaddr_to_file_off(segments, vaddr).ok_or_else(|| anyhow!("remote-elf: GNU_HASH 越界"))?;
    let nbuckets = le32(b, o)? as usize;
    let symoffset = le32(b, o + 4)? as usize;
    let bloom_size = le32(b, o + 8)? as usize;
    if nbuckets == 0 || bloom_size == 0 || nbuckets > 1_000_000 || bloom_size > 1_000_000 {
        bail!("remote-elf: GNU_HASH 头非法");
    }
    let word = if is64 { 8 } else { 4 };
    let buckets_off = o.checked_add(16 + bloom_size.checked_mul(word).ok_or_else(|| anyhow!("remote-elf: GNU_HASH bloom 溢出"))?)
        .ok_or_else(|| anyhow!("remote-elf: GNU_HASH 越界"))?;
    let chains_off = buckets_off.checked_add(nbuckets.checked_mul(4).ok_or_else(|| anyhow!("remote-elf: GNU_HASH bucket 溢出"))?)
        .ok_or_else(|| anyhow!("remote-elf: GNU_HASH 越界"))?;

    let mut max_idx = 0usize;
    for i in 0..nbuckets {
        max_idx = max_idx.max(le32(b, buckets_off + i * 4)? as usize);
    }
    if max_idx < symoffset {
        return Ok(symoffset.max(1));
    }
    let mut idx = max_idx;
    let mut count = idx + 1;
    loop {
        let chain = le32(b, chains_off + (idx - symoffset) * 4)?;
        if chain & 1 != 0 { break; }
        idx = idx.checked_add(1).ok_or_else(|| anyhow!("remote-elf: GNU_HASH 链溢出"))?;
        if idx > 200_000 { bail!("remote-elf: GNU_HASH 符号数异常"); }
        count = idx + 1;
    }
    Ok(count.min(200_000))
}

/// DT_RELR / DT_ANDROID_RELR 解码：首个偶数项是基址，后续奇数项是按位的后续页位图。
fn parse_relr_entries(
    b: &[u8],
    vaddr: usize,
    size: usize,
    is64: bool,
    segments: &[RSeg],
    relocs: &mut Vec<RRel>,
) -> Result<()> {
    if vaddr == 0 || size == 0 { return Ok(()); }
    let ptr = if is64 { 8 } else { 4 };
    if size % ptr != 0 { bail!("remote-elf: RELR 表长度不是指针整数倍"); }
    let off = vaddr_to_file_off(segments, vaddr).ok_or_else(|| anyhow!("remote-elf: RELR 越界"))?;
    let typ = if is64 { 1027 } else { 23 };
    let mut where_ = 0usize;
    let bits = ptr * 8;
    for i in 0..size / ptr {
        let e = off + i * ptr;
        let word = if is64 { le64(b, e)? } else { le32(b, e)? as u64 };
        if word & 1 == 0 {
            where_ = word as usize;
            relocs.push(RRel { offset: where_, typ, sym: 0, addend: 0, has_addend: false });
            where_ = where_.checked_add(ptr).ok_or_else(|| anyhow!("remote-elf: RELR 地址溢出"))?;
        } else {
            let map = word >> 1;
            for bit in 0..(bits - 1) {
                if map & (1u64 << bit) != 0 {
                    let at = where_.checked_add(bit * ptr).ok_or_else(|| anyhow!("remote-elf: RELR 地址溢出"))?;
                    relocs.push(RRel { offset: at, typ, sym: 0, addend: 0, has_addend: false });
                }
            }
            where_ = where_.checked_add((bits - 1) * ptr).ok_or_else(|| anyhow!("remote-elf: RELR 地址溢出"))?;
        }
    }
    Ok(())
}

fn le16(b: &[u8], o: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(b.get(o..o + 2).ok_or_else(|| anyhow!("oob16 at {o} len={}", b.len()))?.try_into()?))
}
fn le32(b: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(b.get(o..o + 4).ok_or_else(|| anyhow!("oob32 at {o} len={}", b.len()))?.try_into()?))
}
fn le64(b: &[u8], o: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(b.get(o..o + 8).ok_or_else(|| anyhow!("oob64 at {o} len={}", b.len()))?.try_into()?))
}

impl RemoteImage {
    fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < 52 { bail!("remote-elf: 文件过短"); }
        let is64 = b[4] == 2;
        let machine = if is64 { le16(b, 18)? } else { le16(b, 18)? };
        if (is64 && machine != 183) || (!is64 && machine != 40) {
            bail!("remote-elf: 架构不匹配（class={} machine={machine}）", b[4]);
        }
        let (phoff, phentsize, phnum) = if is64 {
            (le64(b, 32)? as usize, le16(b, 54)? as usize, le16(b, 56)? as usize)
        } else {
            (le32(b, 28)? as usize, le16(b, 42)? as usize, le16(b, 44)? as usize)
        };
        let min_ph = if is64 { 56 } else { 32 };
        if phentsize < min_ph || phoff.checked_add(phentsize.saturating_mul(phnum)).map_or(true, |e| e > b.len()) {
            bail!("remote-elf: 程序头越界");
        }
        let mut segments = Vec::new();
        let mut dynamic = None;
        let mut relro = None;
        let ps = common::conceal::page_size();
        for i in 0..phnum {
            let o = phoff + i * phentsize;
            let typ = le32(b, o)?;
            // ELF32 的 p_flags 在 +24（+4 是 p_offset）；ELF64 才是 +4。
            let flags = if is64 { le32(b, o + 4)? } else { le32(b, o + 24)? };
            let (offset, vaddr, filesz, memsz) = if is64 {
                (le64(b, o + 8)? as usize, le64(b, o + 16)? as usize,
                 le64(b, o + 32)? as usize, le64(b, o + 40)? as usize)
            } else {
                // ELF32 Phdr：p_offset@+4、p_vaddr@+8、p_filesz@+16、p_memsz@+20。
                (le32(b, o + 4)? as usize, le32(b, o + 8)? as usize,
                 le32(b, o + 16)? as usize, le32(b, o + 20)? as usize)
            };
            if typ == 1 {
                if offset.checked_add(filesz).map_or(true, |e| e > b.len()) { bail!("remote-elf: PT_LOAD 越界"); }
                // 4K 对齐的库跑在 16K 页设备上会错页；在映射前拒绝，回退标准 linker。
                if ps == 0 || offset % ps != vaddr % ps {
                    bail!("remote-elf: PT_LOAD 未按页对齐 offset={offset:#x} vaddr={vaddr:#x} page={ps:#x}");
                }
                segments.push(RSeg { offset, vaddr, filesz, memsz, flags });
            } else if typ == 2 {
                dynamic = Some((offset, filesz));
            } else if typ == 0x6474e552 {
                relro = Some((vaddr, memsz));
            } else if typ == 7 && memsz > 0 {
                bail!("remote-elf: 桥接库不应有 PT_TLS");
            }
        }
        if segments.is_empty() { bail!("remote-elf: 无 PT_LOAD"); }
        let Some((dyn_off, dyn_sz)) = dynamic else { bail!("remote-elf: 无 PT_DYNAMIC"); };
        let v2o = |v: usize| -> Option<usize> {
            for s in &segments {
                if v >= s.vaddr && v < s.vaddr + s.memsz {
                    let d = v - s.vaddr;
                    if d < s.filesz { return Some(s.offset + d); }
                }
            }
            None
        };

        let mut symtab = 0usize; let mut strtab = 0usize; let mut syment = if is64 { 24 } else { 16 };
        let mut rela = 0usize; let mut relasz = 0usize;
        let mut rel = 0usize; let mut relsz = 0usize;
        let mut jmprel = 0usize; let mut pltrelsz = 0usize;
        let mut plt_is_rela = is64;
        let mut init = 0usize; let mut init_array = 0usize; let mut init_arraysz = 0usize;
        let mut needed_offsets: Vec<usize> = Vec::new();
        let mut hash = 0usize; let mut gnu_hash = 0usize;
        let mut versym = 0usize;
        let mut relr = 0usize; let mut relrsz = 0usize;
        let mut off = dyn_off;
        let dyn_ent = if is64 { 16 } else { 8 };
        while off + dyn_ent <= dyn_off + dyn_sz {
            let tag = if is64 { le64(b, off)? as i64 } else { le32(b, off)? as i32 as i64 };
            let val = if is64 { le64(b, off + 8)? as usize } else { le32(b, off + 4)? as usize };
            off += dyn_ent;
            match tag {
                0 => break,
                1 => needed_offsets.push(val),
                4 => hash = val,
                5 => strtab = val,
                6 => symtab = val,
                11 => syment = val,
                7 => rela = val,
                8 => relasz = val,
                17 => rel = val,
                18 => relsz = val,
                20 => plt_is_rela = val == 7,
                23 => jmprel = val,
                2 => pltrelsz = val,
                12 => init = val,
                25 => init_array = val,
                27 => init_arraysz = val,
                0x6fff_fef5 => gnu_hash = val,
                0x6fff_fff0 => versym = val,
                36 => relr = val,
                35 => relrsz = val,
                0x6fff_ff00 => relr = val,
                0x6fff_ff01 => relrsz = val,
                22 => bail!("remote-elf: DT_TEXTREL"),
                _ => {}
            }
        }
        if symtab == 0 || strtab == 0 { bail!("remote-elf: 无符号表"); }
        let str_off = v2o(strtab).ok_or_else(|| anyhow!("remote-elf: strtab 越界"))?;
        let sym_off = v2o(symtab).ok_or_else(|| anyhow!("remote-elf: symtab 越界"))?;

        // 符号数上界：GNU hash 链尾 / SysV nchain / 两者都缺失才按 dynstr-dynsym 差估。
        let sym_count = if gnu_hash != 0 {
            gnu_hash_symbol_count(b, gnu_hash, is64, &segments)?
        } else if hash != 0 {
            let o = v2o(hash).ok_or_else(|| anyhow!("remote-elf: HASH 越界"))?;
            let nchain = le32(b, o + 4)? as usize;
            if nchain > 200_000 { bail!("remote-elf: HASH 符号数异常"); }
            nchain
        } else {
            // 两者都缺时按文件偏移差估算；不能用 vaddr 差，跨 PT_LOAD 时会算错。
            (str_off.saturating_sub(sym_off) / syment.max(1)).min(200_000)
        };
        if sym_count == 0 { bail!("remote-elf: 符号数为 0"); }
        let sym_bytes = sym_count.checked_mul(syment).ok_or_else(|| anyhow!("remote-elf: 符号表大小溢出"))?;
        if sym_off.checked_add(sym_bytes).map_or(true, |e| e > b.len()) {
            bail!("remote-elf: 符号表越界 sym_off={sym_off:#x} count={sym_count} syment={syment}");
        }

        let name = |idx: usize| -> String {
            let Some(o) = str_off.checked_add(idx) else { return String::new(); };
            match b.get(o..) {
                Some(rest) => {
                    let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
                    String::from_utf8_lossy(&rest[..end]).into_owned()
                }
                None => String::new(),
            }
        };
        let needed = needed_offsets.into_iter().map(name).filter(|s| !s.is_empty()).collect();
        let mut syms = Vec::with_capacity(sym_count);
        for i in 0..sym_count {
            let o = sym_off + i * syment;
            let (name_off, value, shndx) = if is64 {
                (le32(b, o)? as usize, le64(b, o + 8)? as usize, le16(b, o + 6)?)
            } else {
                (le32(b, o)? as usize, le32(b, o + 4)? as usize, le16(b, o + 14)?)
            };
            syms.push(RSym { name: name(name_off), value, shndx });
        }

        // DT_VERSYM 与 dynsym 一一对应；高位 0x8000 为 VERSYM_HIDDEN，导出时必须跳过。
        let mut hidden = vec![false; sym_count];
        if versym != 0 {
            let vo = v2o(versym).ok_or_else(|| anyhow!("remote-elf: VERSYM 越界"))?;
            let vbytes = sym_count.checked_mul(2).ok_or_else(|| anyhow!("remote-elf: VERSYM 大小溢出"))?;
            if vo.checked_add(vbytes).map_or(true, |e| e > b.len()) {
                bail!("remote-elf: VERSYM 越界");
            }
            for i in 0..sym_count {
                hidden[i] = le16(b, vo + i * 2)? & 0x8000 != 0;
            }
        }

        let mut relocs = Vec::new();
        let mut parse_rela = |vaddr: usize, size: usize, rela: bool| -> Result<()> {
            if vaddr == 0 || size == 0 { return Ok(()); }
            let o = v2o(vaddr).ok_or_else(|| anyhow!("remote-elf: rela 越界"))?;
            let esz = if is64 { if rela { 24 } else { 16 } } else if rela { 12 } else { 8 };
            if size % esz != 0 { bail!("remote-elf: REL(A) 表长度不是表项整数倍"); }
            for i in 0..size / esz {
                let e = o + i * esz;
                let (r_off, typ, sym, add) = if is64 {
                    let r_off = le64(b, e)? as usize;
                    let info = le64(b, e + 8)?;
                    let add = if rela { le64(b, e + 16)? as i64 as isize } else { 0 };
                    (r_off, (info & 0xffff_ffff) as u32, (info >> 32) as usize, add)
                } else {
                    let r_off = le32(b, e)? as usize;
                    let info = le32(b, e + 4)?;
                    let add = if rela { le32(b, e + 8)? as i32 as isize } else { 0 };
                    (r_off, info & 0xff, (info >> 8) as usize, add)
                };
                if sym >= sym_count {
                    bail!("remote-elf: 重定位符号索引越界 sym={sym} count={sym_count}");
                }
                relocs.push(RRel { offset: r_off, typ, sym, addend: add, has_addend: rela });
            }
            Ok(())
        };
        parse_rela(rela, relasz, true)?;
        parse_rela(rel, relsz, false)?;
        parse_rela(jmprel, pltrelsz, plt_is_rela)?;
        parse_relr_entries(b, relr, relrsz, is64, &segments, &mut relocs)?;

        // v0.5.7：重定位目标合法性前移到解析期 —— 只随载荷变化算一次，
        // 而不是每次注入都对着整张重定位表重扫所有 PT_LOAD。
        for r in &relocs {
            let in_load = segments.iter().any(|s| {
                let end = s.vaddr.saturating_add(s.memsz.max(s.filesz));
                r.offset >= s.vaddr && r.offset < end
            });
            if !in_load {
                bail!("remote-elf: 重定位地址不在 PT_LOAD 内 {:#x}", r.offset);
            }
            // 独立 PF_X 页由文件背书后是 RX，不能承载文本重定位；解析期直接拒绝。
            if segments.iter().any(|s| {
                s.flags & PF_X != 0
                    && r.offset >= s.vaddr
                    && r.offset < s.vaddr.saturating_add(s.memsz.max(s.filesz))
            }) {
                bail!("remote-elf: 文本段重定位不受支持 {:#x}", r.offset);
            }
        }

        // v0.5.7：导出表只在这里建一次，注入热路径直接用。
        let exported_syms = collect_exported_syms(&syms, &hidden);

        let init_array_offsets: Vec<usize> = if init_array != 0 && init_arraysz >= if is64 { 8 } else { 4 } {
            if v2o(init_array).is_none() { bail!("remote-elf: init_array 越界"); }
            let esz = if is64 { 8 } else { 4 };
            (0..init_arraysz / esz).map(|i| init_array + i * esz).collect()
        } else { Vec::new() };
        Ok(RemoteImage {
            is64, phoff, phnum, segments, syms, relocs,
            init: if init != 0 { Some(init) } else { None },
            init_array: init_array_offsets,
            relro,
            needed,
            exported_syms,
        })
    }
}

/// v0.6.0-R2 属性测试 4b/5：RELR / 段表畸形输入。
///
/// 600 组随机字节与随机段表，`parse_relr_entries` 必须只返回 Err 或安全跳过，
/// 绝不 panic、绝不整数溢出。TLS_DESC / 未对齐 target 走同一套 `le*` 边界读。
#[cfg(test)]
mod relr_prop_tests {
    use super::{parse_relr_entries, vaddr_to_file_off, RSeg, RRel};

    struct Rng(u64);
    impl Rng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            if n == 0 { 0 } else { (self.next_u64() % n as u64) as usize }
        }
    }

    fn random_segments(rng: &mut Rng) -> Vec<RSeg> {
        let n = rng.below(4);
        let mut segs = Vec::new();
        for _ in 0..n {
            let offset = rng.below(512);
            let vaddr = rng.below(0x4000);
            let filesz = rng.below(512);
            let memsz = filesz + rng.below(64);
            segs.push(RSeg {
                offset,
                vaddr,
                filesz,
                memsz,
                flags: (rng.next_u64() & 0x7) as u32,
            });
        }
        segs
    }

    #[test]
    fn prop_relr_never_panics_on_malformed_tables() {
        let mut rng = Rng(0x5EED_0A60_0005);
        for case in 0..600usize {
            let len = rng.below(600);
            let mut data = Vec::with_capacity(len);
            for _ in 0..len {
                data.push((rng.next_u64() & 0xff) as u8);
            }
            let segs = random_segments(&mut rng);
            let is64 = rng.next_u64() & 1 == 1;
            let vaddr = match rng.below(4) {
                0 => 0,
                1 => rng.below(0x4000),
                2 => usize::MAX - rng.below(16),
                _ => 0x1000 + rng.below(0x100),
            };
            let size = rng.below(0x200);

            let mut relocs: Vec<RRel> = Vec::new();
            let res = parse_relr_entries(&data, vaddr, size, is64, &segs, &mut relocs);
            if res.is_ok() {
                // Ok 路径只在段表覆盖内产生条目，数量受 size/ptr 约束。
                let ptr = if is64 { 8 } else { 4 };
                assert!(
                    relocs.len() <= size / ptr + size / ptr * (ptr * 8),
                    "case {case}: unreasonable reloc count {}",
                    relocs.len()
                );
                // 每条 r_offset 都必须是 checked_add 出来的，不能是 0 之外的溢出值。
                for r in &relocs {
                    assert!(r.offset != usize::MAX, "case {case}: overflow sentinel leaked");
                }
            }

            // 纯函数辅助：任意 vaddr 都不能 panic。
            let _ = vaddr_to_file_off(&segs, vaddr);
        }
    }
}
