    #[test]
    fn aps2_all_grouped_flags_are_decoded() {
        let mut d = b"APS2".to_vec();
        push_sleb(&mut d, 3);
        push_sleb(&mut d, 0x100);
        push_sleb(&mut d, 3);
        push_sleb(&mut d, 0xf); // INFO | OFFSET_DELTA | ADDEND | HAS_ADDEND
        push_sleb(&mut d, ((5isize) << 32) | 1027);
        push_sleb(&mut d, 0x10);
        push_sleb(&mut d, 8);
        let got = decode_aps2_for_test(&d, true, 8);
        assert_eq!(got, vec![
            (0x110, 5, 1027, Some(8)),
            (0x120, 5, 1027, Some(8)),
            (0x130, 5, 1027, Some(8)),
        ]);
    }

    #[test]
    fn aps2_grouped_info_and_per_record_addend() {
        let mut d = b"APS2".to_vec();
        push_sleb(&mut d, 3);
        push_sleb(&mut d, 0x200);
        // 第一组：不分组，单条 RELA。
        push_sleb(&mut d, 1);
        push_sleb(&mut d, 0x8);
        push_sleb(&mut d, 0x20);
        push_sleb(&mut d, ((1isize) << 32) | 1027);
        push_sleb(&mut d, 4);
        // 第二组：共享 info，逐条 offset_delta / addend。
        push_sleb(&mut d, 2);
        push_sleb(&mut d, 0x9); // INFO | HAS_ADDEND
        push_sleb(&mut d, ((2isize) << 32) | 1027);
        push_sleb(&mut d, 0x10);
        push_sleb(&mut d, 6);
        push_sleb(&mut d, 0x10);
        push_sleb(&mut d, 7);
        let got = decode_aps2_for_test(&d, true, 8);
        assert_eq!(got, vec![
            (0x220, 1, 1027, Some(4)),
            (0x230, 2, 1027, Some(10)),
            (0x240, 2, 1027, Some(17)),
        ]);
    }

    #[test]
    fn aps2_grouped_delta_and_addend() {
        let mut d = b"APS2".to_vec();
        push_sleb(&mut d, 2);
        push_sleb(&mut d, 0x300);
        push_sleb(&mut d, 2);
        push_sleb(&mut d, 0xe); // OFFSET_DELTA | ADDEND | HAS_ADDEND
        push_sleb(&mut d, 0x10);
        push_sleb(&mut d, 9);
        push_sleb(&mut d, ((3isize) << 32) | 1027);
        push_sleb(&mut d, ((4isize) << 32) | 1027);
        let got = decode_aps2_for_test(&d, true, 8);
        assert_eq!(got, vec![
            (0x310, 3, 1027, Some(9)),
            (0x320, 4, 1027, Some(9)),
        ]);
    }

    #[test]
    fn aps2_real_lld_fixture_is_decoded() {
        // NDK 27 lld `--pack-dyn-relocs=android` 生成的 56 字节流：
        // 第一组 GROUPED_BY_INFO|HAS_ADDEND（共享 info=1027），第二组仅 HAS_ADDEND。
        let hex = "41505332070003098308f0cc00f0cc0008e85e08680408f80281888080d000c0540881888080e00000b02081828080300008818280803000";
        let d: Vec<u8> = (0..hex.len()).step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        let got = decode_aps2_for_test(&d, true, 8);
        assert_eq!(got, vec![
            (0x2670, 0, 1027, Some(9840)),
            (0x2678, 0, 1027, Some(5592)),
            (0x2680, 0, 1027, Some(5568)),
            (0x27f8, 5, 1025, Some(0)),
            (0x2800, 6, 1025, Some(0)),
            (0x3830, 3, 257, Some(0)),
            (0x3838, 3, 257, Some(0)),
        ]);
    }

    #[test]
    fn aps2_rejects_truncated_and_mismatched_counts() {
        // 缺 group_size：只有头、总数和初始 offset。
        let mut d = b"APS2".to_vec();
        push_sleb(&mut d, 1);
        push_sleb(&mut d, 0);
        assert!(decode_android_relocs(&d, true, 8, |_, _, _, _| Ok(())).is_err());
        // 组内声明 2 条，但总数只有 1 条。
        let mut d = b"APS2".to_vec();
        push_sleb(&mut d, 1);
        push_sleb(&mut d, 0);
        push_sleb(&mut d, 2);
        push_sleb(&mut d, 0x8);
        assert!(decode_android_relocs(&d, true, 8, |_, _, _, _| Ok(())).is_err());
        // 节尾夹带非零垃圾。
        let mut d = b"APS2".to_vec();
        push_sleb(&mut d, 1);
        push_sleb(&mut d, 0);
        push_sleb(&mut d, 1);
        push_sleb(&mut d, 0x8);
        push_sleb(&mut d, 0);
        push_sleb(&mut d, 0);
        push_sleb(&mut d, 0);
        d.push(0x7f);
        assert!(decode_android_relocs(&d, true, 8, |_, _, _, _| Ok(())).is_err());
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn parses_dt_relr_and_android_rela_tags() {
        let mut b = minimal_elf64(0x2000, 0x2000);
        retarget_dynamic64(&mut b, &[
            (DT_STRTAB, 0x40), (DT_SYMTAB, 0x80),
            (DT_RELR, 0x180), (DT_RELRSZ, 8),
            (DT_ANDROID_RELA, 0x188), (DT_ANDROID_RELASZ, 16), (DT_NULL, 0),
        ]);
        let p = parse_elf(&b).unwrap();
        assert_eq!(p.relr, Some(0x180));
        assert_eq!(p.relr_sz, 8);
        assert_eq!(p.android_rel, Some(0x188));
        assert_eq!(p.android_rel_sz, 16);
        assert!(p.android_rel_is_rela);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn pt_tls_is_recorded_not_rejected() {
        let mut b = minimal_elf64(0x2000, 0x2000);
        retarget_dynamic64(&mut b, &[(DT_STRTAB, 0x40), (DT_SYMTAB, 0x80), (DT_NULL, 0)]);
        b[56..58].copy_from_slice(&5u16.to_le_bytes());
        let o = 64 + 4 * 56;
        b[o..o + 4].copy_from_slice(&PT_TLS.to_le_bytes());
        b[o + 4..o + 8].copy_from_slice(&6u32.to_le_bytes());
        b[o + 8..o + 16].copy_from_slice(&0x900u64.to_le_bytes());
        b[o + 16..o + 24].copy_from_slice(&0x900u64.to_le_bytes());
        b[o + 32..o + 40].copy_from_slice(&0u64.to_le_bytes());
        b[o + 40..o + 48].copy_from_slice(&0x20u64.to_le_bytes());
        let p = parse_elf(&b).unwrap();
        let tls = p.tls.expect("PT_TLS 必须被记录而不是拒绝");
        assert_eq!((tls.vaddr, tls.memsz), (0x900, 0x20));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn pt_tls_rejects_filesz_over_memsz_and_accepts_tbss() {
        let mut b = minimal_elf64(0x2000, 0x2000);
        retarget_dynamic64(&mut b, &[(DT_STRTAB, 0x40), (DT_SYMTAB, 0x80), (DT_NULL, 0)]);
        b[56..58].copy_from_slice(&5u16.to_le_bytes());
        let o = 64 + 4 * 56;
        b[o..o + 4].copy_from_slice(&PT_TLS.to_le_bytes());
        b[o + 4..o + 8].copy_from_slice(&6u32.to_le_bytes());
        b[o + 8..o + 16].copy_from_slice(&0x900u64.to_le_bytes());
        b[o + 16..o + 24].copy_from_slice(&0x900u64.to_le_bytes());
        // filesz=0x40 > memsz=0x20：必须拒绝，不能让 copy 越界。
        b[o + 32..o + 40].copy_from_slice(&0x40u64.to_le_bytes());
        b[o + 40..o + 48].copy_from_slice(&0x20u64.to_le_bytes());
        assert_eq!(parse_elf(&b).unwrap_err().downcast::<ElfLoadError>().unwrap(),
                   ElfLoadError::TlsMalformed);

        // filesz=0 && memsz>0 是合法 .tbss；解析必须记录 memsz，初始化镜像为空。
        b[o + 32..o + 40].copy_from_slice(&0u64.to_le_bytes());
        let tls = parse_elf(&b).unwrap().tls.expect("tbss 必须被记录");
        assert_eq!((tls.filesz, tls.memsz), (0, 0x20));
    }

    static CXA_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    extern "C" fn cxa_test_cb(_arg: *mut libc::c_void) {
        CXA_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn private_cxa_atexit_is_module_scoped() {
        CXA_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);
        private_cxa_atexit(cxa_test_cb as usize, 0, 0x1111);
        private_cxa_atexit(cxa_test_cb as usize, 0, 0x2222);
        private_cxa_finalize(0x1111);
        assert_eq!(CXA_COUNT.load(std::sync::atomic::Ordering::SeqCst), 1,
                   "只应执行目标模块自己的析构项");
        private_cxa_finalize(0);
        assert_eq!(CXA_COUNT.load(std::sync::atomic::Ordering::SeqCst), 2);
        // 静态约束：私有实现不得调用宿主 libc 的 __cxa_atexit
        let src = ELF_LOADER_PROD_SRC;
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let needle = format!("libc::{}", "__cxa_atexit");
        assert!(!prod.contains(&needle), "禁止写宿主 libc 全局 exit-handler 表");
    }

    static PHDR_SEEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    extern "C" fn phdr_test_cb(_info: *const DlPhdrInfo, _sz: usize, _data: *mut libc::c_void) -> libc::c_int {
        PHDR_SEEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        1 // 命中第一个私有模块就停，避免继续走系统 solist
    }

    struct PhdrProbe {
        base: usize,
        seen: std::sync::atomic::AtomicUsize,
        phdr_type: std::sync::atomic::AtomicU32,
        adds: std::sync::atomic::AtomicU64,
        subs: std::sync::atomic::AtomicU64,
    }

    extern "C" fn phdr_probe_cb(info: *const DlPhdrInfo, _sz: usize, data: *mut libc::c_void) -> libc::c_int {
        let p = unsafe { &*(data as *const PhdrProbe) };
        let i = unsafe { &*info };
        if i.dlpi_addr == p.base {
            p.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            p.adds.store(i.dlpi_adds, std::sync::atomic::Ordering::SeqCst);
            p.subs.store(i.dlpi_subs, std::sync::atomic::Ordering::SeqCst);
            if !i.dlpi_phdr.is_null() {
                let ph = unsafe { &*(i.dlpi_phdr as *const ElfPhdr) };
                p.phdr_type.store(ph.p_type, std::sync::atomic::Ordering::SeqCst);
            }
            return 1;
        }
        0
    }

    #[test]
    fn dl_iterate_phdr_exposes_valid_eh_frame_and_tracks_adds_subs() {
        let base = 0x7200_0000usize;
        let adds_before = PRIVATE_DLPI_ADDS.load(std::sync::atomic::Ordering::SeqCst);
        let subs_before = PRIVATE_DLPI_SUBS.load(std::sync::atomic::Ordering::SeqCst);
        let phdr = ElfPhdr { p_type: PT_LOAD, ..ElfPhdr::default() };
        PRIVATE_MODULES.lock().unwrap().push(PrivateModule {
            base, size: 0x3000, bias: base, phdr: 0xdead_beef, phnum: 1,
            phdr_copy: Some(std::sync::Arc::new(vec![phdr])),
            name: CString::new("eh-frame-test.so").unwrap(),
            exports: Vec::new(), export_versions: Vec::new(), export_hidden: Vec::new(),
            tls_modid: 0, tls_memsz: 0, tls_align: 1, tls_init: Vec::new(),
            eh_frame_hdr: Some((base + 0x100, 0x20)), exidx: None,
        });
        PRIVATE_DLPI_ADDS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let probe = PhdrProbe {
            base,
            seen: std::sync::atomic::AtomicUsize::new(0),
            phdr_type: std::sync::atomic::AtomicU32::new(0),
            adds: std::sync::atomic::AtomicU64::new(0),
            subs: std::sync::atomic::AtomicU64::new(0),
        };
        let r = private_dl_iterate_phdr(phdr_probe_cb, &probe as *const _ as *mut c_void);
        assert_eq!(r, 1);
        assert_eq!(probe.seen.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(probe.phdr_type.load(std::sync::atomic::Ordering::SeqCst), PT_LOAD,
                   "dlpi_phdr 必须指向可读的堆副本，而不是野指针");
        assert!(probe.adds.load(std::sync::atomic::Ordering::SeqCst) >= adds_before + 1);
        assert_eq!(probe.subs.load(std::sync::atomic::Ordering::SeqCst), subs_before);
        unregister_private_module(base);
        assert_eq!(PRIVATE_DLPI_SUBS.load(std::sync::atomic::Ordering::SeqCst), subs_before + 1);
    }

    #[test]
    fn private_dl_iterate_phdr_visits_private_modules() {
        PHDR_SEEN.store(0, std::sync::atomic::Ordering::SeqCst);
        let base = 0x7000_0000usize;
        PRIVATE_MODULES.lock().unwrap().push(PrivateModule {
            base, size: 0x3000, bias: base, phdr: base + 64, phnum: 3,
            phdr_copy: None,
            name: std::ffi::CString::new("unit-test.so").unwrap(),
            exports: Vec::new(), export_versions: Vec::new(), export_hidden: Vec::new(),
            tls_modid: 0, tls_memsz: 0, tls_align: 1, tls_init: Vec::new(),
            eh_frame_hdr: None, exidx: None,
        });
        let r = private_dl_iterate_phdr(phdr_test_cb, std::ptr::null_mut());
        PRIVATE_MODULES.lock().unwrap().retain(|m| m.base != base);
        assert_eq!(r, 1);
        assert_eq!(PHDR_SEEN.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn private_dladdr_resolves_registered_module_and_nearest_symbol() {
        let base = 0x7100_0000usize;
        {
            let mut modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
            modules.retain(|m| m.base != base);
            modules.push(PrivateModule {
                base, size: 0x3000, bias: base, phdr: 0, phnum: 0,
                phdr_copy: None,
                name: CString::new("dladdr-test.so").unwrap(),
                exports: vec![
                    (base + 0x100, CString::new("foo").unwrap()),
                    (base + 0x200, CString::new("bar").unwrap()),
                ],
                export_versions: Vec::new(), export_hidden: Vec::new(),
                tls_modid: 0, tls_memsz: 0, tls_align: 1, tls_init: Vec::new(),
                eh_frame_hdr: None, exidx: None,
            });
        }
        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        let hit = private_dladdr((base + 0x100) as *const c_void, &mut info);
        assert_eq!(hit, 1);
        assert_eq!(info.dli_fbase, base as *mut c_void);
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(info.dli_fname) }.to_str().unwrap(), "dladdr-test.so");
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(info.dli_sname) }.to_str().unwrap(), "foo");
        assert_eq!(info.dli_saddr, (base + 0x100) as *mut c_void);

        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        assert_eq!(private_dladdr((base + 0x180) as *const c_void, &mut info), 1);
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(info.dli_sname) }.to_str().unwrap(), "foo");

        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        assert_eq!(private_dladdr((base + 0x280) as *const c_void, &mut info), 1);
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(info.dli_sname) }.to_str().unwrap(), "bar");

        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        let _ = private_dladdr((base + 0x4000) as *const c_void, &mut info);
        // 私有表未命中，允许透传宿主 dladdr；但绝不能命中我们的模拟模块。
        assert_ne!(info.dli_fbase, base as *mut c_void);
        PRIVATE_MODULES.lock().unwrap().retain(|m| m.base != base);
    }

    #[test]
    fn private_dladdr_non_private_address_does_not_recurse() {
        // 真机根因回归：loader 把 bridge 的 GOT dladdr 重定向到 zlb_private_dladdr，
        // 若未命中私有模块时再调 libc::dladdr，就会尾递归回自身并烧满 CPU。
        // 取一个确定非私有的 libc 函数地址，调用必须正常返回（0 或 1），不得卡死。
        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        let r = private_dladdr(libc::getpid as *const c_void, &mut info);
        assert!(r == 0 || r == 1, "system dladdr returned unexpected {r}");
        if r == 1 {
            assert!(!info.dli_fname.is_null(), "dladdr hit must provide dli_fname");
        }
    }

    static MEMFD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn memfd_fd_count() -> usize {
        fs::read_dir("/proc/self/fd").map(|rd| rd.filter_map(|e| e.ok()).filter(|e| {
            fs::read_link(e.path()).map(|p| p.to_string_lossy().contains("memfd:"))
                .unwrap_or(false)
        }).count()).unwrap_or(0)
    }

    #[test]
    fn can_file_back_exec_segment_allows_isolated_rx_and_rejects_overlap_or_rwx() {
        let ps = 0x1000;
        let r = Segment { offset: 0, vaddr: 0, filesz: 0x1200, memsz: 0x1200, flags: 4, align: ps };
        let isolated_rx = Segment { offset: 0x2000, vaddr: 0x2000, filesz: 0x100, memsz: 0x100, flags: PF_X, align: ps };
        let rw = Segment { offset: 0x3000, vaddr: 0x3000, filesz: 0x100, memsz: 0x100, flags: 6, align: ps };
        let overlap_rx = Segment { offset: 0x1000, vaddr: 0x1000, filesz: 0x100, memsz: 0x100, flags: PF_X, align: ps };
        let hole_rx = Segment { offset: 0x6000, vaddr: 0x6000, filesz: 0x100, memsz: 0x200, flags: PF_X, align: ps };
        let rwx = Segment { offset: 0x7000, vaddr: 0x7000, filesz: 0x100, memsz: 0x100, flags: 7, align: ps };
        let loads = [r, isolated_rx, rw, overlap_rx, hole_rx, rwx];
        assert!(can_file_back_exec_segment(&loads[1], &loads, ps));
        // r 的 0x1200 尾页覆盖 0x1000-0x2000，overlap_rx 与它共享页。
        assert!(!can_file_back_exec_segment(&loads[3], &loads, ps));
        assert!(!can_file_back_exec_segment(&loads[4], &loads, ps));
        assert!(!can_file_back_exec_segment(&loads[5], &loads, ps));
        assert!(!can_file_back_exec_segment(&loads[2], &loads, ps));
    }

    #[test]
    fn create_sealed_exec_memfd_closes_immediately_on_drop() {
        let _fd = crate::FD_SENSITIVE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = MEMFD_TEST_LOCK.lock().unwrap();
        let fd = create_sealed_exec_memfd(&[0x41; 0x40], 0x1000).expect("sealed memfd");
        let raw = fd.as_raw_fd();
        let seals = unsafe { libc::fcntl(raw, libc::F_GET_SEALS) };
        assert_eq!(seals, 0x0e, "必须同时封住 write/grow/shrink");
        drop(fd);
        let rc = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        assert_eq!(rc, -1, "OwnedFd drop 后 fd 必须已关闭");
    }

    fn maps_line_for(addr: usize) -> String {
        let maps = fs::read_to_string("/proc/self/maps").expect("read maps");
        maps.lines()
            .find(|l| {
                l.split_whitespace().next()
                    .and_then(|r| r.split('-').next())
                    .and_then(|s| usize::from_str_radix(s, 16).ok())
                    .map(|p| p == addr)
                    .unwrap_or(false)
            })
            .unwrap_or("")
            .to_string()
    }

    #[test]
    fn load_minimal_elf_uses_anonymous_rx_without_payload_memfd() {
        let _fd = crate::FD_SENSITIVE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = MEMFD_TEST_LOCK.lock().unwrap();
        let bytes = minimal_elf64(0x1000, 0x1000);
        let before = memfd_fd_count();
        let handle = load(&bytes).expect("anonymous-first minimal ELF load");
        assert_eq!(memfd_fd_count(), before, "load 后不得残留 memfd FD");
        let rx_addr = handle.base + 0x1000;
        let line = maps_line_for(rx_addr);
        assert!(!line.is_empty(), "rx 页必须在 maps 里");
        assert!(line.split_whitespace().nth(1).unwrap_or("").contains("r-xp"),
                "PF_X 段必须是 r-xp: {line}");
        assert!(!line.contains("memfd"), "正常路径不得出现载荷 memfd 映射: {line}");
        unsafe { handle.unload() };
    }

    #[test]
    fn forced_file_backed_fallback_still_maps_memfd_rx() {
        let _fd = crate::FD_SENSITIVE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = MEMFD_TEST_LOCK.lock().unwrap();
        let bytes = minimal_elf64(0x1000, 0x1000);
        let handle = load_with_strategy(&bytes, false).expect("forced memfd fallback load");
        let line = maps_line_for(handle.base + 0x1000);
        assert!(line.split_whitespace().nth(1).unwrap_or("").contains("r-xp"),
                "回退 PF_X 段必须是 r-xp: {line}");
        assert!(line.contains("memfd"), "execmem 被拒绝时回退路径必须仍是 memfd 文件背书: {line}");
        unsafe { handle.unload() };
    }

    struct SystemPhdrScan {
        bases: Vec<usize>,
        names: Vec<String>,
    }

    unsafe extern "C" fn system_phdr_cb(
        info: *mut libc::dl_phdr_info, _size: usize, data: *mut c_void,
    ) -> libc::c_int {
        let scan = &mut *(data as *mut SystemPhdrScan);
        scan.bases.push((*info).dlpi_addr as usize);
        if !(*info).dlpi_name.is_null() {
            scan.names.push(std::ffi::CStr::from_ptr((*info).dlpi_name)
                .to_string_lossy().into_owned());
        }
        0
    }

    #[test]
    fn private_module_not_visible_in_system_dl_iterate_or_auxv() {
        let _fd = crate::FD_SENSITIVE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = MEMFD_TEST_LOCK.lock().unwrap();
        let bytes = minimal_elf64(0x1000, 0x1000);
        let aux_before = [
            unsafe { libc::getauxval(libc::AT_SECURE) },
            unsafe { libc::getauxval(libc::AT_PAGESZ) },
            unsafe { libc::getauxval(libc::AT_HWCAP) },
            unsafe { libc::getauxval(libc::AT_HWCAP2) },
        ];
        let handle = load(&bytes).expect("load private ELF");
        let aux_after = [
            unsafe { libc::getauxval(libc::AT_SECURE) },
            unsafe { libc::getauxval(libc::AT_PAGESZ) },
            unsafe { libc::getauxval(libc::AT_HWCAP) },
            unsafe { libc::getauxval(libc::AT_HWCAP2) },
        ];
        assert_eq!(aux_before, aux_after, "私有 ELF 加载不得改动 auxv/getauxval 结果");
        let mut scan = SystemPhdrScan { bases: Vec::new(), names: Vec::new() };
        unsafe {
            libc::dl_iterate_phdr(Some(system_phdr_cb), &mut scan as *mut _ as *mut c_void);
        }
        assert!(!scan.bases.contains(&handle.base),
                "系统 dl_iterate_phdr 不得暴露私有装载模块 base={:#x}", handle.base);
        assert!(!scan.names.iter().any(|n| {
            n.contains("lsposed") || n.contains("zloader") || n.contains("private.so")
        }), "系统 dl_iterate_phdr 不得出现 ZLoader/LSPosed/私有模块名");
        let modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
        let m = modules.iter().find(|m| m.base == handle.base).expect("private module registered");
        let private_name = m.name.to_str().unwrap_or("");
        assert_eq!(private_name, "private.so", "私有表展示名必须中性，不得含 LSPosed 字样");
        drop(modules);
        unsafe { handle.unload() };
    }

    #[test]
    fn parse_symbol_versions_maps_versym_to_soname_and_version() {
        let mut buf = vec![0u8; 0x300];
        let base = buf.as_ptr() as usize;
        let lo = base;
        let hi = base + buf.len();
        // versym[0..4] = [0, 1, 2, 0]；dynsym[2] 要求 foo.so 的 VER_1。
        buf[0x80..0x88].copy_from_slice(&[0, 0, 1, 0, 2, 0, 0, 0]);
        buf[0x100..0x10e].copy_from_slice(b"\0foo.so\0VER_1\0");
        let vn = 0x200usize;
        buf[vn..vn + 2].copy_from_slice(&1u16.to_le_bytes()); // vn_version
        buf[vn + 2..vn + 4].copy_from_slice(&1u16.to_le_bytes()); // vn_cnt
        buf[vn + 4..vn + 8].copy_from_slice(&1u32.to_le_bytes()); // vn_file -> "foo.so"
        buf[vn + 8..vn + 12].copy_from_slice(&16u32.to_le_bytes()); // vn_aux
        buf[vn + 12..vn + 16].copy_from_slice(&0u32.to_le_bytes()); // vn_next
        let aux = vn + 16;
        buf[aux..aux + 4].copy_from_slice(&0u32.to_le_bytes()); // hash
        buf[aux + 4..aux + 6].copy_from_slice(&0u16.to_le_bytes()); // flags
        buf[aux + 6..aux + 8].copy_from_slice(&2u16.to_le_bytes()); // vna_other
        buf[aux + 8..aux + 12].copy_from_slice(&8u32.to_le_bytes()); // vna_name -> VER_1
        buf[aux + 12..aux + 16].copy_from_slice(&0u32.to_le_bytes()); // vna_next
        let vt = parse_symbol_versions(base + 0x80, 0, 0, base + vn, 1, 4, base + 0x100, 16, lo, hi)
            .expect("version table");
        assert_eq!(vt.required_soname(2), Some("foo.so"));
        assert_eq!(vt.required_soname(1), None);
        assert_eq!(vt.versions.get(&2).map(|v| v.1.as_str()), Some("VER_1"));
    }

    #[test]
    fn required_soname_handles_index_1_and_skips_index_0() {
        let mut versions = HashMap::new();
        versions.insert(2u16, ("libfoo.so".to_string(), "VER_1".to_string()));
        let table = SymbolVersionTable { versym: vec![0, 2, 0], versions, definitions: HashMap::new() };
        assert_eq!(table.required_soname(0), None);
        assert_eq!(table.required_soname(1), Some("libfoo.so"));
        assert_eq!(table.required_soname(2), None);
    }

    #[test]
    fn parse_symbol_versions_allows_empty_vn_cnt_entry() {
        let mut buf = vec![0u8; 0x300];
        let base = buf.as_ptr() as usize;
        let lo = base;
        let hi = base + buf.len();
        buf[0x80..0x88].copy_from_slice(&[0, 0, 1, 0, 0, 0, 0, 0]);
        let vn = 0x200usize;
        buf[vn..vn + 2].copy_from_slice(&1u16.to_le_bytes()); // vn_version
        buf[vn + 2..vn + 4].copy_from_slice(&0u16.to_le_bytes()); // vn_cnt = 0
        buf[vn + 4..vn + 8].copy_from_slice(&0u32.to_le_bytes()); // vn_file 忽略
        buf[vn + 8..vn + 12].copy_from_slice(&0u32.to_le_bytes()); // vn_aux = 0
        buf[vn + 12..vn + 16].copy_from_slice(&0u32.to_le_bytes()); // vn_next = 0
        let table = parse_symbol_versions(base + 0x80, 0, 0, base + vn, 1, 4,
            base + 0x100, 16, lo, hi).expect("empty vn_cnt 必须允许");
        assert!(table.versions.is_empty());
    }

    #[test]
    fn versym_hidden_bit_marks_non_default_export() {
        let table = SymbolVersionTable { versym: vec![0, 0x8002, 2], versions: HashMap::new(), definitions: HashMap::new() };
        assert!(table.is_hidden_export(1));
        assert!(!table.is_hidden_export(2));
    }

    #[test]
    fn elf_load_error_kind_tag_matches_variants() {
        assert_eq!(ElfLoadError::TextReloc.kind_tag(), "TextReloc");
        assert_eq!(ElfLoadError::MissingSymbol("x".into()).kind_tag(), "MissingSymbol");
        assert_eq!(ElfLoadError::UnsupportedReloc(99).kind_tag(), "UnsupportedReloc");
        assert_eq!(ElfLoadError::MisalignedSegment.kind_tag(), "MisalignedSegment");
        for e in [ElfLoadError::InvalidHeader, ElfLoadError::OutOfBounds,
                  ElfLoadError::MapFailed(1), ElfLoadError::RelocOutOfBounds] {
            assert!(!e.kind_tag().is_empty());
        }
    }

    #[test]
    fn parse_symbol_versions_rejects_out_of_bounds_and_cycle() {
        let mut buf = vec![0u8; 0x300];
        let base = buf.as_ptr() as usize;
        let lo = base;
        let hi = base + buf.len();
        buf[0x80..0x88].copy_from_slice(&[0, 0, 1, 0, 2, 0, 0, 0]);
        buf[0x100..0x10e].copy_from_slice(b"\0foo.so\0VER_1\0");
        let vn = 0x200usize;
        buf[vn..vn + 2].copy_from_slice(&1u16.to_le_bytes());
        buf[vn + 2..vn + 4].copy_from_slice(&1u16.to_le_bytes());
        buf[vn + 4..vn + 8].copy_from_slice(&1u32.to_le_bytes());
        buf[vn + 8..vn + 12].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        buf[vn + 12..vn + 16].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse_symbol_versions(base + 0x80, 0, 0, base + vn, 1, 4, base + 0x100, 16, lo, hi).is_err());
        // vn_next 也会被 checked_add + in_range 拦住，不可形成环。
        buf[vn + 8..vn + 12].copy_from_slice(&16u32.to_le_bytes());
        buf[vn + 12..vn + 16].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        assert!(parse_symbol_versions(base + 0x80, 0, 0, base + vn, 1, 4, base + 0x100, 16, lo, hi).is_err());
    }

    #[test]
    fn normalize_tls_align_handles_zero_and_non_power_of_two() {
        assert_eq!(normalize_tls_align(0), 16);
        assert_eq!(normalize_tls_align(1), 16);
        assert_eq!(normalize_tls_align(24), 32);
        assert_eq!(normalize_tls_align(64), 64);
        assert_eq!(normalize_tls_align(1 << 21), 1 << 20);
    }

    #[test]
    fn tls_destructor_safe_after_module_unload() {
        let _serial = TLS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = 0x6200_0000usize;
        let modid = alloc_tls_modid().expect("modid");
        PRIVATE_MODULES.lock().unwrap().push(PrivateModule {
            base, size: 0x1000, bias: base, phdr: 0, phnum: 0,
            phdr_copy: None,
            name: CString::new("tls-unload-test.so").unwrap(),
            exports: Vec::new(), export_versions: Vec::new(), export_hidden: Vec::new(),
            tls_modid: modid, tls_memsz: 32, tls_align: 16, tls_init: vec![0x5a; 32],
            eh_frame_hdr: None, exidx: None,
        });
        let alloc_before = TLS_ALLOC_COUNT.load(std::sync::atomic::Ordering::SeqCst);
        let free_before = TLS_FREE_COUNT.load(std::sync::atomic::Ordering::SeqCst);
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let p = tls_block_current(modid).expect("TLS block");
            unsafe { assert_eq!(*(p as *const u8), 0x5a); }
            tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(30));
        });
        rx.recv().expect("thread allocated");
        // 模块先卸载，线程后退出；析构仍只依赖 TlsNode.raw/size。
        unregister_private_module(base);
        handle.join().expect("TLS destructor thread");
        assert!(TLS_ALLOC_COUNT.load(std::sync::atomic::Ordering::SeqCst) > alloc_before);
        assert!(TLS_FREE_COUNT.load(std::sync::atomic::Ordering::SeqCst) > free_before);
    }

    #[test]
    fn tls_multithread_alloc_and_reclaim_zero_leak() {
        let _serial = TLS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = 0x6300_0000usize;
        let modid = alloc_tls_modid().expect("modid");
        PRIVATE_MODULES.lock().unwrap().push(PrivateModule {
            base, size: 0x1000, bias: base, phdr: 0, phnum: 0,
            phdr_copy: None,
            name: CString::new("tls-multithread-test.so").unwrap(),
            exports: Vec::new(), export_versions: Vec::new(), export_hidden: Vec::new(),
            tls_modid: modid, tls_memsz: 64, tls_align: 16, tls_init: vec![0x11; 64],
            eh_frame_hdr: None, exidx: None,
        });
        let alloc_before = TLS_ALLOC_COUNT.load(std::sync::atomic::Ordering::SeqCst);
        let free_before = TLS_FREE_COUNT.load(std::sync::atomic::Ordering::SeqCst);
        let handles: Vec<_> = (0..4).map(|_| std::thread::spawn(move || {
            let p = tls_block_current(modid).expect("TLS block");
            unsafe {
                assert_eq!(*(p as *const u8), 0x11);
                *(p as *mut u8) = 0x22; // 线程私有，不应影响其他线程。
            }
            p
        })).collect();
        let bases: Vec<usize> = handles.into_iter().map(|h| h.join().expect("thread")).collect();
        // 每个线程独立 mmap，地址理论上可以相同（各自进程地址空间相同但线程共享）；
        // 这里只验证全部成功分配，回收计数归零。
        assert_eq!(bases.len(), 4);
        assert_eq!(TLS_ALLOC_COUNT.load(std::sync::atomic::Ordering::SeqCst) - alloc_before, 4);
        assert_eq!(TLS_FREE_COUNT.load(std::sync::atomic::Ordering::SeqCst) - free_before, 4,
                   "线程退出后必须全部 munmap/free，不能泄漏 TLS 块");
        unregister_private_module(base);
    }



    #[test]
    fn property_exec_cache_ranges_are_aligned_monotonic_and_cover_only_x_pages() {
        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            }
        }

        let mut rng = SplitMix64(0xE1F0_0008_0000_0003);
        for _ in 0..500 {
            let ps = if rng.next_u64() % 2 == 0 { 4096usize } else { 16384usize };
            let bias = ((rng.next_u64() % 0x1000) as usize) * ps;
            let count = (rng.next_u64() % 8 + 1) as usize;
            let mut loads = Vec::with_capacity(count);
            for _ in 0..count {
                let vaddr = (rng.next_u64() % 0x40_0000) as usize;
                let memsz = (rng.next_u64() % 0x10_000 + 1) as usize;
                let filesz = (rng.next_u64() as usize) % memsz.max(1);
                let flags = 4 | if rng.next_u64() % 2 == 0 { PF_X } else { 2 };
                loads.push(Segment { offset: 0, vaddr, filesz, memsz, flags, align: ps });
            }
            let ranges = exec_cache_ranges(&loads, bias, ps);
            for &(start, end) in &ranges {
                assert_eq!(start % ps, 0, "range start must be page aligned");
                assert_eq!(end % ps, 0, "range end must be page aligned");
                assert!(start < end, "empty range must be filtered");
            }
            for pair in ranges.windows(2) {
                assert!(pair[0].1 <= pair[1].0, "ranges overlap: {ranges:?}");
            }
            for &(start, end) in &ranges {
                let mut page = start;
                while page < end {
                    let page_end = page + ps;
                    let covered = loads.iter().any(|s| {
                        if s.flags & PF_X == 0 { return false; }
                        let s_start = bias + align_down(s.vaddr, ps);
                        let s_end = bias + align_up(s.vaddr + s.memsz.max(s.filesz), ps);
                        s_start < page_end && page < s_end
                    });
                    assert!(covered, "page [{page:#x},{page_end:#x}) not covered by PF_X segment");
                    page = page_end;
                }
            }
        }
    }

    #[test]
    fn split_versioned_symbol_parses_single_and_double_at() {
        assert_eq!(split_versioned_symbol("malloc@@LIBC"), ("malloc", Some("LIBC")));
        assert_eq!(split_versioned_symbol("open@LIBC_N"), ("open", Some("LIBC_N")));
        assert_eq!(split_versioned_symbol("printf"), ("printf", None));
        assert_eq!(split_versioned_symbol("sym@@"), ("sym", None));
        assert_eq!(split_versioned_symbol("sym@"), ("sym", None));
    }

    #[test]
    fn relr_rejects_unaligned_size_and_bad_ent() {
        let ptr = std::mem::size_of::<usize>();
        let bad_ent = if ptr == 8 { 4 } else { 8 };
        assert!(validate_relr_layout(0, 0, ptr).is_ok(), "empty table must be skipped");
        assert!(validate_relr_layout(ptr * 2, 0, ptr).is_ok(), "zero ent means ptr size");
        assert!(validate_relr_layout(ptr * 2, ptr, ptr).is_ok());
        assert!(validate_relr_layout(ptr * 2 + 1, ptr, ptr).is_err());
        assert!(validate_relr_layout(ptr * 2, bad_ent, ptr).is_err());
    }
