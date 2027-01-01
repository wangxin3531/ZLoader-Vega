    use super::*;

/// v0.5.9：elf_loader 已拆目录，源码自检改为拼接全部生产分片。
const ELF_LOADER_PROD_SRC: &str = concat!(
    include_str!("../types_tls.rs"),
    include_str!("../registry.rs"),
    include_str!("../parse.rs"),
    include_str!("../symlookup.rs"),
    include_str!("../handle.rs"),
    include_str!("../load.rs"),
    include_str!("../map.rs"),
    include_str!("../hash.rs"),
);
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
        let src = ELF_LOADER_PROD_SRC;
        // 只扫生产代码：测试注释里引用了旧写法，整份扫会自命中。
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(!prod.contains("clear_cache(base, base + total)"), "禁止整块刷新踩踏 PROT_NONE 空洞");
        assert!(prod.contains("dline.min(iline)"), "D/I 行距不一致时必须取较小值");
        assert!(prod.contains("if start >= end { return; }"), "空区间守卫必须存在");
    }

    /// 工单 P0-2：arm64 没有 cacheflush 系统调用，221 号系统调用是 execve，静态禁止再出现。
    #[test]
    fn clear_cache_never_uses_syscall_221() {
        let src = ELF_LOADER_PROD_SRC;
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
        assert_eq!(reloc::MACHINE, reloc::MACHINE); // 由 types_tls 按架构给定，见 part_c
        assert!(matches!(reloc::MACHINE, 183 | 62 | 40), "MACHINE 必须是 aarch64/x86_64/arm 之一");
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
        b[18..20].copy_from_slice(&reloc::MACHINE.to_le_bytes()); // 当前目标架构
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
        b[18..20].copy_from_slice(&reloc::MACHINE.to_le_bytes()); // 当前目标架构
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
        b[18..20].copy_from_slice(&reloc::MACHINE.to_le_bytes());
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
        let _fd = crate::FD_SENSITIVE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
        let _fd = crate::FD_SENSITIVE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
        let _fd = crate::FD_SENSITIVE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
        let _fd = crate::FD_SENSITIVE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = minimal_elf64_relr(false, true, 0x1000);
        let handle = load(&bytes).expect("Android RELR load");
        unsafe { handle.unload() };
    }

    /// 标准 DT_RELR 与 Android DT_ANDROID_RELR 指向同一张表时只允许执行一次；
    /// 双重重定位会把 init_array 指针推到映射区间外，被落点守卫拒绝。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn load_deduplicates_identical_dt_relr_and_dt_android_relr() {
        let _fd = crate::FD_SENSITIVE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = minimal_elf64_relr(true, true, 0x1000);
        let handle = load(&bytes).expect("deduplicated RELR load");
        unsafe { handle.unload() };
    }

    /// 未重定位的 init_array 原始偏移 0xb9350 必须返回 RelocOutOfBounds，
    /// 绝不能传给 transmute 裸跳。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn load_rejects_unrelocated_init_array_entry() {
        let _fd = crate::FD_SENSITIVE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
            minidebug_elf: std::cell::RefCell::new(None),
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

    #[cfg(target_pointer_width = "64")]
    fn minimal_mini_elf64_with_sym(name: &str, value: u64) -> Vec<u8> {
        let shoff = 64usize;
        let shentsize = 64usize;
        let symtab_off = shoff + shentsize * 4;
        let strtab_off = symtab_off + 48;
        let mut strtab = vec![0u8];
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        let shstr_off = strtab_off + strtab.len();
        let mut shs = vec![0u8];
        shs.extend_from_slice(b".symtab\0.strtab\0.shstrtab\0");
        let total = (shstr_off + shs.len() + 7) & !7usize;
        let mut b = vec![0u8; total];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; b[5] = 1; b[6] = 1;
        b[16..18].copy_from_slice(&3u16.to_le_bytes());
        b[18..20].copy_from_slice(&170u16.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes());
        b[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        b[0x3a..0x3c].copy_from_slice(&(shentsize as u16).to_le_bytes());
        b[0x3c..0x3e].copy_from_slice(&4u16.to_le_bytes());
        b[0x3e..0x40].copy_from_slice(&3u16.to_le_bytes());
        // section 1: .symtab
        let s1 = shoff + shentsize;
        b[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
        b[s1 + 4..s1 + 8].copy_from_slice(&2u32.to_le_bytes());
        b[s1 + 24..s1 + 32].copy_from_slice(&(symtab_off as u64).to_le_bytes());
        b[s1 + 32..s1 + 40].copy_from_slice(&48u64.to_le_bytes());
        b[s1 + 40..s1 + 44].copy_from_slice(&2u32.to_le_bytes());
        b[s1 + 44..s1 + 48].copy_from_slice(&1u32.to_le_bytes());
        b[s1 + 56..s1 + 64].copy_from_slice(&24u64.to_le_bytes());
        // symbol[1]: st_name=1, st_info=GLOBAL|FUNC=0x12, st_shndx=1, st_value=value
        let sym = symtab_off + 24;
        b[sym..sym + 4].copy_from_slice(&1u32.to_le_bytes());
        b[sym + 4] = 0x12;
        b[sym + 6..sym + 8].copy_from_slice(&1u16.to_le_bytes());
        b[sym + 8..sym + 16].copy_from_slice(&value.to_le_bytes());
        // section 2: .strtab
        let s2 = shoff + shentsize * 2;
        b[s2..s2 + 4].copy_from_slice(&9u32.to_le_bytes());
        b[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes());
        b[s2 + 24..s2 + 32].copy_from_slice(&(strtab_off as u64).to_le_bytes());
        b[s2 + 32..s2 + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());
        // section 3: .shstrtab
        let s3 = shoff + shentsize * 3;
        b[s3..s3 + 4].copy_from_slice(&17u32.to_le_bytes());
        b[s3 + 4..s3 + 8].copy_from_slice(&3u32.to_le_bytes());
        b[s3 + 24..s3 + 32].copy_from_slice(&(shstr_off as u64).to_le_bytes());
        b[s3 + 32..s3 + 40].copy_from_slice(&(shs.len() as u64).to_le_bytes());
        b[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);
        b[shstr_off..shstr_off + shs.len()].copy_from_slice(&shs);
        b
    }

    #[cfg(target_pointer_width = "64")]
    fn attach_xz_gnu_debugdata(mut elf: Vec<u8>, mini: &[u8]) -> Vec<u8> {
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut std::io::Cursor::new(mini), &mut xz).expect("xz compress");
        let payload_off = elf.len();
        elf.extend_from_slice(&xz);
        let mut shstr = vec![0u8];
        shstr.extend_from_slice(b".gnu_debugdata\0.shstrtab\0");
        let shstr_off = elf.len();
        elf.extend_from_slice(&shstr);
        let align_off = (elf.len() + 7) & !7usize;
        elf.resize(align_off, 0);
        let shoff = align_off;
        elf.extend_from_slice(&vec![0u8; 64 * 3]);
        elf[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        elf[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
        elf[0x3e..0x40].copy_from_slice(&2u16.to_le_bytes());
        let s1 = shoff + 64;
        elf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes());
        elf[s1 + 24..s1 + 32].copy_from_slice(&(payload_off as u64).to_le_bytes());
        elf[s1 + 32..s1 + 40].copy_from_slice(&(xz.len() as u64).to_le_bytes());
        let s2 = shoff + 128;
        elf[s2..s2 + 4].copy_from_slice(&17u32.to_le_bytes());
        elf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes());
        elf[s2 + 24..s2 + 32].copy_from_slice(&(shstr_off as u64).to_le_bytes());
        elf[s2 + 32..s2 + 40].copy_from_slice(&(shstr.len() as u64).to_le_bytes());
        elf
    }

    /// P0-3：裁剪 dynsym 中的目标符号后，scan_library_symbol 必须按需解压
    /// `.gnu_debugdata` 并在内嵌 mini ELF 的 .symtab 中命中符号；缺失符号静默 None。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn gnu_debugdata_fallback_resolves_trimmed_symtab_end_to_end() {
        let mut elf = minimal_elf64_with_gnu_hash();
        elf[0x301..0x304].copy_from_slice(b"bar"); // 动态导出表已无 foo
        let mini = minimal_mini_elf64_with_sym("ghost_symbol", 0x2a0);
        let bytes = attach_xz_gnu_debugdata(elf, &mini);
        let parsed = parse_elf(&bytes).expect("outer ELF parse");
        assert_eq!(find_symbol_in_elf_bytes(&bytes, &parsed, "ghost_symbol", None), None);
        let path = std::env::temp_dir().join(format!(
            "zl_v062r2_minidebug_{}.so", std::process::id()));
        std::fs::write(&path, &bytes).expect("write mini-debug ELF");
        let lib = LoadedLib {
            soname: "libmini.so".to_string(),
            base: 0,
            path: path.to_string_lossy().into_owned(),
            parsed: std::cell::RefCell::new(None),
            minidebug_elf: std::cell::RefCell::new(None),
        };
        unsafe {
            assert_eq!(scan_library_symbol(&lib, "ghost_symbol", None), Some((0x2a0, true)));
            assert_eq!(scan_library_symbol(&lib, "ghost_symbol", None), Some((0x2a0, true)),
                "第二次查找应复用已缓存 mini ELF");
            assert!(scan_library_symbol(&lib, "absent_symbol", None).is_none());
            assert!(scan_library_symbol(&lib, "ghost_symbol", Some("VER_1")).is_none(),
                "带版本约束不得误用无版本 mini symtab");
        }
        let _ = std::fs::remove_file(&path);
    }

/// v0.6.5-130：构造带任意 dynsym / DT_NEEDED 的最小 64 位 ELF，专供 Bionic
/// 符号兼容与依赖遍历回归测试。
#[cfg(target_pointer_width = "64")]
fn minimal_elf64_symbol_bundle(
    symbols: &[(&str, u8, u8)],
    needed: &[&str],
) -> (Vec<u8>, Parsed) {
    let mut b = vec![0u8; 0x4000];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[16..18].copy_from_slice(&3u16.to_le_bytes());
    b[18..20].copy_from_slice(&reloc::MACHINE.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&2u16.to_le_bytes());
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
    ph(0, PT_LOAD, 4, 0, 0, 0x4000, 0x4000);
    ph(1, PT_DYNAMIC, 6, 0x200, 0x200, 0x100, 0x100);

    let strtab = 0x1000usize;
    let symtab = 0x800usize;
    let mut str_off = 1usize;
    b[strtab] = 0;
    fn put_str(b: &mut [u8], str_off: &mut usize, s: &str) -> usize {
        let start = *str_off;
        b[0x1000 + start..0x1000 + start + s.len()].copy_from_slice(s.as_bytes());
        *str_off += s.len() + 1;
        start
    }
    let mut entries: Vec<(i64, u64)> = Vec::new();
    entries.push((DT_STRTAB, strtab as u64));
    entries.push((DT_SYMTAB, symtab as u64));
    entries.push((DT_SYMENT, 24));
    for n in needed {
        let off = put_str(&mut b, &mut str_off, n);
        entries.push((DT_NEEDED, off as u64));
    }
    entries.push((DT_STRSZ, 0x400));
    entries.push((DT_NULL, 0));
    assert!(entries.len() * 16 <= 0x100, "dynamic overflow");
    for (k, (tag, val)) in entries.iter().enumerate() {
        let o = 0x200 + k * 16;
        b[o..o + 8].copy_from_slice(&tag.to_le_bytes());
        b[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
    }
    for (i, (name, bind, typ)) in symbols.iter().enumerate() {
        let idx = i + 1;
        let noff = put_str(&mut b, &mut str_off, name);
        let s = symtab + idx * 24;
        b[s..s + 4].copy_from_slice(&(noff as u32).to_le_bytes());
        b[s + 4] = (bind << 4) | (typ & 0x0f);
        b[s + 6..s + 8].copy_from_slice(&1u16.to_le_bytes());
        b[s + 8..s + 16].copy_from_slice(&(0x2000u64 + idx as u64 * 0x10).to_le_bytes());
    }
    let parsed = parse_elf(&b).expect("bundle ELF parse");
    (b, parsed)
}

#[test]
fn dt_needed_names_are_parsed_in_order_and_safe() {
    let (bytes, parsed) = minimal_elf64_symbol_bundle(
        &[("stat", 1, 2)],
        &["libc.so", "libm.so", "libdl.so", "liblog.so", "../evil.so", "liblsposed_x.so"],
    );
    assert_eq!(
        needed_library_names(&bytes, &parsed),
        vec!["libc.so", "libm.so", "libdl.so", "liblog.so"]
    );
}

#[cfg(target_pointer_width = "64")]
#[test]
fn bionic_legacy_symbols_resolve_from_dynsym_and_weak_is_soft() {
    let symbols = [
        ("stat", 1, 2),
        ("fstat", 1, 2),
        ("lstat", 1, 2),
        ("__sF", 1, 1),
        ("__errno", 1, 2),
        ("__cxa_atexit", 1, 2),
    ];
    let (bytes, parsed) = minimal_elf64_symbol_bundle(&symbols, &["libc.so"]);
    for (i, (name, _, _)) in symbols.iter().enumerate() {
        assert_eq!(
            find_symbol_in_elf_bytes(&bytes, &parsed, name, None),
            Some((0x2000 + (i + 1) as usize * 0x10, if *name == "__sF" { 1 } else { 2 })),
            "bionic symbol {name} must resolve"
        );
    }
    for name in ["stat", "fstat", "lstat", "__sF", "__errno", "__cxa_atexit"] {
        assert!(is_bionic_legacy_symbol(name), "{name} must be in whitelist");
    }
    assert!(bionic_symbol_aliases("stat").contains(&"stat64"));
    assert!(weak_symbol_is_soft_zero(2));
    assert!(!weak_symbol_is_soft_zero(1));
    assert!(private_symbol("__cxa_atexit").is_some());
}

#[cfg(target_pointer_width = "64")]
#[test]
fn bionic_versioned_symbol_compat_falls_back_without_wrong_global() {
    let symbols = [("stat", 1, 2), ("foo", 1, 2)];
    let (mut bytes, mut parsed) = minimal_elf64_symbol_bundle(&symbols, &["libc.so"]);
    // 版本名 "LIBC" 写入 dynstr 偏移 0x300；versym 在 0x1800，verdef 在 0x1900。
    bytes[0x1000 + 0x300..0x1000 + 0x305].copy_from_slice(b"LIBC\0");
    bytes[0x1800..0x1806].copy_from_slice(&[0, 0, 2, 0, 0, 0]);
    let vd = 0x1900usize;
    bytes[vd..vd + 2].copy_from_slice(&1u16.to_le_bytes());
    bytes[vd + 2..vd + 4].copy_from_slice(&0u16.to_le_bytes());
    bytes[vd + 4..vd + 6].copy_from_slice(&2u16.to_le_bytes());
    bytes[vd + 6..vd + 8].copy_from_slice(&1u16.to_le_bytes());
    bytes[vd + 8..vd + 12].copy_from_slice(&0u32.to_le_bytes());
    bytes[vd + 12..vd + 16].copy_from_slice(&20u32.to_le_bytes());
    bytes[vd + 16..vd + 20].copy_from_slice(&0u32.to_le_bytes());
    bytes[vd + 20..vd + 24].copy_from_slice(&0x300u32.to_le_bytes());
    bytes[vd + 24..vd + 28].copy_from_slice(&0u32.to_le_bytes());
    parsed.versym_vaddr = Some(0x1800);
    parsed.verdef_vaddr = Some(vd);
    parsed.verdef_num = 1;
    // 标成隐藏旧版本：精确 "LIBC_PRIVATE" 失败后，仅白名单符号可兼容回退。
    bytes[0x1802..0x1804].copy_from_slice(&0x8002u16.to_le_bytes());
    assert_eq!(find_symbol_in_elf_bytes(&bytes, &parsed, "stat", Some("LIBC_PRIVATE")), None);

    let path = std::env::temp_dir().join(format!(
        "zl130_bionic_compat_{}.so", std::process::id()));
    std::fs::write(&path, &bytes).expect("write bionic fixture");
    let lib = LoadedLib {
        soname: "libc.so".to_string(),
        base: 0,
        path: path.to_string_lossy().into_owned(),
        parsed: std::cell::RefCell::new(None),
        minidebug_elf: std::cell::RefCell::new(None),
    };
    unsafe {
        assert_eq!(
            scan_library_symbol(&lib, "stat", Some("LIBC_PRIVATE")),
            Some((0x2010, true)),
            "Bionic whitelist symbol must fall back to compatible export"
        );
        assert!(scan_library_symbol(&lib, "foo", Some("LIBC_PRIVATE")).is_none(),
            "non-whitelisted symbol must not bypass exact version mismatch");
    }
    let _ = std::fs::remove_file(path);
}
