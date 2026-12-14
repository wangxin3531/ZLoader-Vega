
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
