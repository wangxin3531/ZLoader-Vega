
    /// v1.0 Prop-F：随机截断/翻转程序头/越界 offset+filesz+memsz 的畸形 ELF
    /// 必须安全返回 Err，零 panic。每条随机输入附带固定 seed 便于复现。
    #[test]
    fn prop_f_malformed_elf_never_panics_and_returns_err() {
        struct Sm64(u64);
        impl Sm64 {
            fn next(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }
            fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
        }
        let base = minimal_elf64(0x2000, 0x2000);
        assert!(parse_elf(&base).is_ok(), "baseline minimal ELF must parse");
        let mut rng = Sm64(0xE1F0_0000_000A);
        let mut counts = [0usize; 6];
        for step in 0..600 {
            let mut b = base.clone();
            let kind = step % 6;
            counts[kind] += 1;
            match kind {
                0 => {
                    // 随机截断到任意更短长度
                    let cut = rng.below(base.len());
                    b.truncate(cut);
                }
                1 => {
                    // 翻转程序头表内任意字节（含 p_type/p_flags/p_offset/p_vaddr/p_filesz/p_memsz）
                    let o = 64 + rng.below(3 * 56);
                    b[o] ^= 1 << rng.below(8);
                    // 若恰好翻到不影响解析的 padding 字节，再破坏 e_phoff 确保仍是畸形输入
                    if parse_elf(&b).is_ok() {
                        b[32..40].copy_from_slice(&(base.len() as u64 + 8).to_le_bytes());
                    }
                }
                2 => {
                    // 越界 p_offset（加法溢出或超出文件长度）
                    let seg = rng.below(3);
                    let o = 64 + seg * 56;
                    let bad = if rng.below(2) == 0 { usize::MAX - 4 } else { base.len() + 0x1000 };
                    b[o + 8..o + 16].copy_from_slice(&(bad as u64).to_le_bytes());
                }
                3 => {
                    // 越界 p_filesz
                    let seg = rng.below(3);
                    let o = 64 + seg * 56;
                    let bad = base.len() + 1 + rng.below(0x10000);
                    b[o + 32..o + 40].copy_from_slice(&(bad as u64).to_le_bytes());
                    if parse_elf(&b).is_ok() {
                        // 动态段 p_offset=0x100 filesz=bad 会越界；若未命中则改第一个 PT_LOAD
                        let o0 = 64;
                        b[o0 + 32..o0 + 40].copy_from_slice(&(bad as u64).to_le_bytes());
                    }
                }
                4 => {
                    // 越界 p_memsz：小于 filesz 或 vaddr+memsz 溢出
                    let seg = 1usize;
                    let o = 64 + seg * 56;
                    if rng.below(2) == 0 {
                        b[o + 40..o + 48].copy_from_slice(&0u64.to_le_bytes());
                    } else {
                        b[o + 16..o + 24].copy_from_slice(&(u64::MAX - 0x10).to_le_bytes());
                        b[o + 40..o + 48].copy_from_slice(&0x100u64.to_le_bytes());
                    }
                }
                _ => {
                    // 篡改 e_phentsize / e_phnum / e_phoff 使程序头表越界
                    match rng.below(3) {
                        0 => b[54..56].copy_from_slice(&4u16.to_le_bytes()),
                        1 => b[56..58].copy_from_slice(&0xffffu16.to_le_bytes()),
                        _ => b[32..40].copy_from_slice(&(u64::MAX - 0x20).to_le_bytes()),
                    }
                }
            }
            let res = std::panic::catch_unwind(|| parse_elf(&b));
            let parsed = res.unwrap_or_else(|_| panic!("step {step} kind {kind} seed=0xE1F00000000A: panic on malformed ELF"));
            assert!(parsed.is_err(), "step {step} kind {kind} seed=0xE1F00000000A: malformed ELF accepted len={}", b.len());
        }
        assert!(counts.iter().all(|c| *c >= 80), "counts={counts:?}");
    }

    /// v1.0 Prop-G：dladdr 合法区间 dli_fbase <= addr 且命中模块；未映射/越界恒 0。
    #[test]
    fn prop_g_private_dladdr_bounds_and_unmapped() {
        struct Sm64(u64);
        impl Sm64 {
            fn next(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }
            fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
        }
        let base = 0x4000_0000usize;
        let size = 0x4000usize;
        {
            let mut modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
            modules.retain(|m| m.base != base);
            modules.push(PrivateModule {
                base, size, bias: base, phdr: base + 64, phnum: 3,
                phdr_copy: None,
                name: CString::new("prop-dladdr.so").unwrap(),
                exports: vec![
                    (base + 0x100, CString::new("foo").unwrap()),
                    (base + 0x2000, CString::new("bar").unwrap()),
                ],
                export_versions: Vec::new(), export_hidden: Vec::new(),
                tls_modid: 0, tls_memsz: 0, tls_align: 1, tls_init: Vec::new(),
                eh_frame_hdr: None, exidx: None,
            });
        }
        let mut rng = Sm64(0xD1A0_0000_000B);
        for step in 0..600 {
            // 区间内随机地址：必须命中该模块，dli_fbase <= addr。
            let off = rng.below(size);
            let addr = base + off;
            let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
            let hit = private_dladdr(addr as *const c_void, &mut info);
            assert_eq!(hit, 1, "step {step} seed=0xD1A00000000B addr=0x{addr:x}");
            assert_eq!(info.dli_fbase, base as *mut c_void, "step {step} base mismatch");
            assert!(info.dli_fbase as usize <= addr, "step {step}: dli_fbase > addr");
            assert_eq!(unsafe { std::ffi::CStr::from_ptr(info.dli_fname) }.to_str().unwrap(), "prop-dladdr.so");
            if off >= 0x2000 {
                assert_eq!(unsafe { std::ffi::CStr::from_ptr(info.dli_sname) }.to_str().unwrap(), "bar");
                assert!(info.dli_saddr as usize <= addr);
            } else if off >= 0x100 {
                assert_eq!(unsafe { std::ffi::CStr::from_ptr(info.dli_sname) }.to_str().unwrap(), "foo");
                assert_eq!(info.dli_saddr as usize, base + 0x100);
            } else {
                assert_eq!(info.dli_sname, std::ptr::null());
            }
            // 越界/未映射地址：不得命中该模拟模块；系统 dladdr 对未映射地址应返回 0。
            let miss = base + size + rng.below(0x10000);
            let mut info2: libc::Dl_info = unsafe { std::mem::zeroed() };
            let hit2 = private_dladdr(miss as *const c_void, &mut info2);
            assert_ne!(info2.dli_fbase, base as *mut c_void, "step {step}: out-of-range hit module");
            assert_eq!(hit2, 0, "step {step}: unmapped addr 0x{miss:x} should return 0");
        }
        PRIVATE_MODULES.lock().unwrap().retain(|m| m.base != base);
    }


#[cfg(target_pointer_width = "64")]
#[test]
fn unload_deregisters_eh_dladdr_and_atexit_records() {
    use crate::elf_loader::*;
    let _fd = crate::FD_SENSITIVE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = MEMFD_TEST_LOCK.lock().unwrap();
    let bytes = minimal_elf64_with_gnu_hash();
    let handle = load(&bytes).expect("load minimal ELF");
    let base = handle.base;
    let end = base + handle.total_size;
    // 登记 module 私有 atexit 回调（仅检查队列清理，不执行危险函数指针）。
    private_cxa_atexit(0, 0, base + 0x123);
    assert!(PRIVATE_MODULES.lock().unwrap().iter().any(|m| m.base == base));
    let info = unsafe { std::mem::zeroed::<libc::Dl_info>() };
    let mut info = info;
    assert_eq!(private_dladdr((base + 0x100) as *const c_void, &mut info), 1);
    assert_eq!(info.dli_fbase as usize, base);
    unsafe { handle.unload() };
    // 注销后 dladdr 不得再返回已卸载私有区间，atexit 队列亦无残留。
    assert!(!PRIVATE_MODULES.lock().unwrap().iter().any(|m| m.base == base));
    let mut info2 = unsafe { std::mem::zeroed::<libc::Dl_info>() };
    let _ = private_dladdr((base + 0x100) as *const c_void, &mut info2);
    assert_ne!(info2.dli_fbase as usize, base);
    let leaked = CXA_QUEUE.lock().unwrap().iter().any(|(_, _, d)| *d >= base && *d < end);
    assert!(!leaked, "unload 后不得残留模块私有 atexit 记录");
    // maps 中已无该区间映射。
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    assert!(!maps.lines().any(|l| {
        l.split('-').next().and_then(|s| usize::from_str_radix(s, 16).ok()) == Some(base)
    }));
}



#[test]
fn deregister_private_eh_frame_is_idempotent_and_updates_subs() {
    let base = 0x7A10_0000usize;
    PRIVATE_MODULES.lock().unwrap().push(PrivateModule {
        base, size: 0x2000, bias: base, phdr: base + 64, phnum: 1,
        phdr_copy: None,
        name: CString::new("dereg-test.so").unwrap(),
        exports: Vec::new(), export_versions: Vec::new(), export_hidden: Vec::new(),
        tls_modid: 0, tls_memsz: 0, tls_align: 1, tls_init: Vec::new(),
        eh_frame_hdr: Some((base + 0x100, 0x20)), exidx: None,
    });
    let subs = PRIVATE_DLPI_SUBS.load(std::sync::atomic::Ordering::Acquire);
    assert!(deregister_private_eh_frame(base));
    assert_eq!(PRIVATE_DLPI_SUBS.load(std::sync::atomic::Ordering::Acquire), subs + 1);
    assert!(!deregister_private_eh_frame(base));
    assert_eq!(PRIVATE_DLPI_SUBS.load(std::sync::atomic::Ordering::Acquire), subs + 1);
    assert!(!PRIVATE_MODULES.lock().unwrap().iter().any(|m| m.base == base));
}
