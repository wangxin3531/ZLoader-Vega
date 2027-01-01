/// v0.6.0-R2：属性测试专用确定性 PRNG（SplitMix64，固定种子，离线零依赖）。
#[cfg(test)]
pub(crate) mod prop_support {
    pub(crate) struct Rng(u64);

    impl Rng {
        pub(crate) fn new(seed: u64) -> Self {
            Self(seed)
        }

        pub(crate) fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        pub(crate) fn below(&mut self, n: usize) -> usize {
            if n == 0 { 0 } else { (self.next_u64() % n as u64) as usize }
        }

        pub(crate) fn bool(&mut self) -> bool {
            self.next_u64() & 1 == 1
        }

        /// 从给定字符集随机拼一个字符串（长度 0..=max）。
        pub(crate) fn string(&mut self, alphabet: &[u8], max: usize) -> String {
            let len = self.below(max + 1);
            let mut out = Vec::with_capacity(len);
            for _ in 0..len {
                out.push(alphabet[self.below(alphabet.len())]);
            }
            String::from_utf8_lossy(&out).into_owned()
        }
    }
}


#[cfg(test)]
mod child_zygote_status_tests {
    use super::is_child_zygote_status;

    #[test]
    fn empty_groups_marks_child_zygote_only_for_normal_app_uid() {
        assert!(is_child_zygote_status("Name:\tfoo\nGroups:\t\n", 10_335));
        assert!(is_child_zygote_status("Name:\tfoo\nGroups:\n", 10_400));
        assert!(!is_child_zygote_status(
            "Name:\tfoo\nGroups:\t3003 9997 20335 50335\n",
            10_335
        ));
        assert!(!is_child_zygote_status("Groups:\t\n", 1_000));
        assert!(!is_child_zygote_status("Groups:\t\n", 2_000));
        assert!(!is_child_zygote_status("", 10_335));
        assert!(!is_child_zygote_status("Name:\tfoo\n", 10_335));
    }
}

#[cfg(test)]
mod remote_image_tests {
    use super::*;

    fn put16(b: &mut [u8], o: usize, v: u16) { b[o..o + 2].copy_from_slice(&v.to_le_bytes()); }
    fn put32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
    fn put64(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }

    fn elf32_with_phdr_flags() -> Vec<u8> {
        let mut b = vec![0u8; 0x240];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 1; // ELF32
        b[5] = 1; // little endian
        b[6] = 1; // version
        put16(&mut b, 16, 3); // ET_DYN
        put16(&mut b, 18, 40); // EM_ARM
        put32(&mut b, 20, 1);
        put32(&mut b, 28, 52); // e_phoff
        put16(&mut b, 40, 52); // e_ehsize
        put16(&mut b, 42, 32); // e_phentsize
        put16(&mut b, 44, 2); // e_phnum

        let p0 = 52;
        put32(&mut b, p0, 1); // PT_LOAD
        put32(&mut b, p0 + 4, 0); // p_offset
        put32(&mut b, p0 + 8, 0); // p_vaddr
        put32(&mut b, p0 + 12, 0x1000); // p_paddr
        put32(&mut b, p0 + 16, 0x240); // p_filesz
        put32(&mut b, p0 + 20, 0x240); // p_memsz
        put32(&mut b, p0 + 24, 4); // p_flags（错误实现会从 +4 读到 0）
        put32(&mut b, p0 + 28, 0x1000);

        let p1 = p0 + 32;
        put32(&mut b, p1, 2); // PT_DYNAMIC
        put32(&mut b, p1 + 4, 0x100);
        put32(&mut b, p1 + 8, 0x1100);
        put32(&mut b, p1 + 12, 0x1100);
        put32(&mut b, p1 + 16, 0x20);
        put32(&mut b, p1 + 20, 0x20);
        put32(&mut b, p1 + 24, 4);
        put32(&mut b, p1 + 28, 4);

        let d = 0x100;
        put32(&mut b, d, 5); put32(&mut b, d + 4, 0x220); // DT_STRTAB
        put32(&mut b, d + 8, 6); put32(&mut b, d + 12, 0x180); // DT_SYMTAB
        put32(&mut b, d + 16, 11); put32(&mut b, d + 20, 16); // DT_SYMENT
        put32(&mut b, d + 24, 0);

        // strtab 在 0x220；symtab 在 0x180，按 10 项 16 字节估上界，仍在文件内。
        b[0x220..0x228].copy_from_slice(b"\0foo\0bar");
        b
    }

    fn elf64_reloc_fixture(relr: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELF64
        b[5] = 1;
        b[6] = 1;
        put16(&mut b, 16, 3);
        put16(&mut b, 18, 183); // EM_AARCH64
        put32(&mut b, 20, 1);
        put64(&mut b, 32, 64); // e_phoff
        put16(&mut b, 52, 64);
        put16(&mut b, 54, 56);
        put16(&mut b, 56, 2);

        let p0 = 64;
        put32(&mut b, p0, 1);
        put32(&mut b, p0 + 4, 4);
        put64(&mut b, p0 + 8, 0);
        put64(&mut b, p0 + 16, 0x1000);
        put64(&mut b, p0 + 24, 0x1000);
        put64(&mut b, p0 + 32, 0x400);
        put64(&mut b, p0 + 40, 0x400);
        put64(&mut b, p0 + 48, 0x1000);

        let p1 = p0 + 56;
        put32(&mut b, p1, 2);
        put32(&mut b, p1 + 4, 4);
        put64(&mut b, p1 + 8, 0x180);
        put64(&mut b, p1 + 16, 0x1180);
        put64(&mut b, p1 + 24, 0x1180);
        put64(&mut b, p1 + 32, 0x60);
        put64(&mut b, p1 + 40, 0x60);
        put64(&mut b, p1 + 48, 8);

        let mut d = 0x180;
        put64(&mut b, d, 5); put64(&mut b, d + 8, 0x1260); d += 16;
        put64(&mut b, d, 6); put64(&mut b, d + 8, 0x1200); d += 16;
        put64(&mut b, d, 11); put64(&mut b, d + 8, 24); d += 16;
        if relr {
            put64(&mut b, d, 36); put64(&mut b, d + 8, 0x1300); d += 16;
            put64(&mut b, d, 35); put64(&mut b, d + 8, 16); d += 16;
        } else {
            put64(&mut b, d, 7); put64(&mut b, d + 8, 0x1280); d += 16;
            put64(&mut b, d, 8); put64(&mut b, d + 8, 24); d += 16;
        }
        put64(&mut b, d, 0);

        // 符号表 3 项（第 4 项由 0x1260-0x1200 的字节差补零），strtab 紧随其后。
        let s0 = 0x200;
        put32(&mut b, s0, 0); put16(&mut b, s0 + 6, 0); put64(&mut b, s0 + 8, 0);
        let s1 = s0 + 24;
        put32(&mut b, s1, 1); b[s1 + 4] = 0x12; put16(&mut b, s1 + 6, 1); put64(&mut b, s1 + 8, 0x200);
        let s2 = s1 + 24;
        put32(&mut b, s2, 5); b[s2 + 4] = 0x11; put16(&mut b, s2 + 6, 1); put64(&mut b, s2 + 8, 0x300);
        b[0x260..0x269].copy_from_slice(b"\0foo\0bar\0");

        if relr {
            // 0x1300 是基址；0b101 位图命中 0x1308 与 0x1318。
            put64(&mut b, 0x300, 0x1300);
            put64(&mut b, 0x308, 0x0b);
        } else {
            // r_sym=99 越界；解析必须拒绝而不是在后续索引时 panic。
            put64(&mut b, 0x280, 0x1300);
            put64(&mut b, 0x288, (0x63u64 << 32) | 1026);
            put64(&mut b, 0x290, 0);
        }
        b
    }

    #[test]
    fn remote_image_reads_arm32_p_flags_at_offset_24() {
        let img = RemoteImage::parse(&elf32_with_phdr_flags()).expect("parse ELF32");
        assert_eq!(img.segments.len(), 1);
        assert_eq!(img.segments[0].flags, 4, "p_flags 必须从 ELF32 +24 读取，而不是 +4 的 p_offset");
    }

    #[test]
    fn remote_image_rejects_out_of_bounds_reloc_sym_index() {
        let err = RemoteImage::parse(&elf64_reloc_fixture(false)).expect_err("越界 r_sym 必须拒绝");
        assert!(format!("{err:#}").contains("符号索引越界"), "{err:#}");
    }

    #[test]
    fn target_sys_ret_keeps_arm32_mmap_pointer_positive() {
        assert_eq!(target_sys_ret(0xb700_0000, false), 0xb700_0000);
        assert_eq!(target_sys_ret(0xffff_fffe, false), -2);
        assert_eq!(target_sys_ret(u64::MAX, true), -1);
    }

    fn elf64_needed_fixture() -> Vec<u8> {
        let mut b = vec![0u8; 0x300];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        put16(&mut b, 16, 3);
        put16(&mut b, 18, 183);
        put32(&mut b, 20, 1);
        put64(&mut b, 32, 64); // e_phoff
        put16(&mut b, 52, 64);
        put16(&mut b, 54, 56);
        put16(&mut b, 56, 2);

        let p0 = 64;
        put32(&mut b, p0, 1);
        put32(&mut b, p0 + 4, 4);
        put64(&mut b, p0 + 8, 0);
        put64(&mut b, p0 + 16, 0x1000);
        put64(&mut b, p0 + 24, 0x1000);
        put64(&mut b, p0 + 32, 0x300);
        put64(&mut b, p0 + 40, 0x300);
        put64(&mut b, p0 + 48, 0x1000);

        let p1 = p0 + 56;
        put32(&mut b, p1, 2); // PT_DYNAMIC
        put32(&mut b, p1 + 4, 4);
        put64(&mut b, p1 + 8, 0x180);
        put64(&mut b, p1 + 16, 0x1180);
        put64(&mut b, p1 + 24, 0x80);
        put64(&mut b, p1 + 32, 0x80);
        put64(&mut b, p1 + 40, 8);

        let mut d = 0x180;
        put64(&mut b, d, 5); put64(&mut b, d + 8, 0x1260); d += 16; // DT_STRTAB
        put64(&mut b, d, 6); put64(&mut b, d + 8, 0x1200); d += 16; // DT_SYMTAB
        put64(&mut b, d, 11); put64(&mut b, d + 8, 24); d += 16; // DT_SYMENT
        put64(&mut b, d, 1); put64(&mut b, d + 8, 1); d += 16; // DT_NEEDED "libc.so"
        put64(&mut b, d, 1); put64(&mut b, d + 8, 9); d += 16; // DT_NEEDED "liblog.so"
        put64(&mut b, d, 0);

        // dynsym 4 x 24 字节到 0x260；dynstr 紧随其后。
        b[0x260..0x261].copy_from_slice(b"\0");
        b[0x261..0x269].copy_from_slice(b"libc.so\0");
        b[0x269..0x273].copy_from_slice(b"liblog.so\0");
        b
    }

    #[test]
    fn coalesce_page_prots_merges_adjacent_ranges_and_splits_gaps() {
        // 0x1000/0x2000 同权限连续 -> 合并；0x3000 权限不同 -> 分段；
        // 0x4000 被文件背书页跳过 -> 0x3000/0x4000 不能跨空洞合并。
        let pages = [(0x1000, 5), (0x2000, 5), (0x3000, 3), (0x4000, 3), (0x5000, 5)];
        assert_eq!(
            coalesce_page_prots(&pages, 0x1000),
            vec![(0x1000, 0x2000, 5), (0x3000, 0x2000, 3), (0x5000, 0x1000, 5)]
        );
        let holes = [(0x1000, 5), (0x3000, 5)];
        assert_eq!(
            coalesce_page_prots(&holes, 0x1000),
            vec![(0x1000, 0x1000, 5), (0x3000, 0x1000, 5)]
        );
    }

    #[test]
    fn remote_image_records_dt_needed_libraries() {
        let img = RemoteImage::parse(&elf64_needed_fixture()).expect("parse DT_NEEDED");
        assert_eq!(
            img.needed.iter().map(String::as_str).collect::<Vec<_>>(),
            vec!["libc.so", "liblog.so"]
        );
    }

    #[test]
    fn remote_image_decodes_relr_entries() {
        let img = RemoteImage::parse(&elf64_reloc_fixture(true)).expect("parse RELR");
        let offsets: Vec<usize> = img.relocs.iter().map(|r| r.offset).collect();
        assert_eq!(offsets, vec![0x1300, 0x1308, 0x1318]);
        assert!(img.relocs.iter().all(|r| r.typ == 1027 && r.sym == 0));
    }

    #[test]
    fn use_elf_loader_defaults_true_and_respects_system_linker_flag() {
        use std::sync::Mutex;
        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let dir = std::env::temp_dir().join(format!(
            "zl-loader-switch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp vardir");
        let old_var = std::env::var_os("ZLOADER_VARDIR");
        let old_elf = std::env::var_os("ZLOADER_USE_ELF_LOADER");
        let old_sys = std::env::var_os("ZLOADER_USE_SYSTEM_LINKER");
        std::env::set_var("ZLOADER_VARDIR", &dir);
        std::env::remove_var("ZLOADER_USE_ELF_LOADER");
        std::env::remove_var("ZLOADER_USE_SYSTEM_LINKER");

        assert!(use_elf_loader_enabled(), "默认必须是私有 ELF loader");

        std::fs::write(dir.join("use_system_linker.flag"), b"1").expect("flag");
        assert!(!use_elf_loader_enabled(), "use_system_linker.flag 必须回退");

        std::fs::remove_file(dir.join("use_system_linker.flag")).expect("rm flag");
        std::env::set_var("ZLOADER_USE_ELF_LOADER", "0");
        assert!(!use_elf_loader_enabled(), "ZLOADER_USE_ELF_LOADER=0 必须回退");

        std::env::set_var("ZLOADER_USE_ELF_LOADER", "1");
        assert!(use_elf_loader_enabled(), "显式 =1 仍应强制私有装载");

        match old_var {
            Some(v) => std::env::set_var("ZLOADER_VARDIR", v),
            None => std::env::remove_var("ZLOADER_VARDIR"),
        }
        match old_elf {
            Some(v) => std::env::set_var("ZLOADER_USE_ELF_LOADER", v),
            None => std::env::remove_var("ZLOADER_USE_ELF_LOADER"),
        }
        match old_sys {
            Some(v) => std::env::set_var("ZLOADER_USE_SYSTEM_LINKER", v),
            None => std::env::remove_var("ZLOADER_USE_SYSTEM_LINKER"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod payload_cache_tests {
    use super::*;
    use std::io::Write;

    const PAYLOAD_SIZE: usize = 1_344_952;

    fn temp_payload(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "zl_payload_{tag}_{}_{}",
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn load_payload_cache_hit_returns_same_arc() {
        let path = temp_payload("hit");
        std::fs::write(&path, vec![0x5a; PAYLOAD_SIZE]).expect("write payload");
        let first = load_payload_bytes_cached(path.to_str().unwrap()).expect("first load");
        let second = load_payload_bytes_cached(path.to_str().unwrap()).expect("second load");
        assert_eq!(first.len(), PAYLOAD_SIZE);
        assert!(Arc::ptr_eq(&first, &second), "命中必须返回同一个 Arc，零重读零拷贝");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_payload_cache_invalidates_on_length_or_mtime_change() {
        let path = temp_payload("invalidate");
        std::fs::write(&path, vec![0x11; PAYLOAD_SIZE]).expect("write payload");
        let first = load_payload_bytes_cached(path.to_str().unwrap()).expect("first load");

        std::fs::write(&path, vec![0x22; PAYLOAD_SIZE + 64]).expect("grow payload");
        let grown = load_payload_bytes_cached(path.to_str().unwrap()).expect("grown load");
        assert!(!Arc::ptr_eq(&first, &grown), "长度变化必须换新 Arc");
        assert_eq!(grown.len(), PAYLOAD_SIZE + 64);

        // 同长度重写 + 显式推后 mtime：不能因长度相同而返回旧内容。
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("open rewrite");
        file.write_all(&vec![0x33; PAYLOAD_SIZE]).expect("rewrite same length");
        let bumped = std::time::SystemTime::now() + std::time::Duration::from_secs(2);
        file.set_modified(bumped).expect("bump mtime");
        drop(file);
        let rewritten = load_payload_bytes_cached(path.to_str().unwrap()).expect("rewrite load");
        assert!(!Arc::ptr_eq(&grown, &rewritten), "mtime 变化必须换新 Arc");
        assert!(rewritten.iter().all(|b| *b == 0x33));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_payload_cache_clears_on_delete_then_recovers() {
        let path = temp_payload("delete");
        std::fs::write(&path, vec![0x44; 32]).expect("write payload");
        let first = load_payload_bytes_cached(path.to_str().unwrap()).expect("first load");
        std::fs::remove_file(&path).expect("remove payload");
        assert!(
            load_payload_bytes_cached(path.to_str().unwrap()).is_err(),
            "文件删除后必须返回 Err，不能命中旧缓存"
        );
        std::fs::write(&path, vec![0x55; 48]).expect("recreate payload");
        let again = load_payload_bytes_cached(path.to_str().unwrap()).expect("reload");
        assert!(!Arc::ptr_eq(&first, &again));
        assert_eq!(again.len(), 48);
        assert!(again.iter().all(|b| *b == 0x55));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn v050_payload_and_packages_microbench() {
        let path = temp_payload("bench");
        std::fs::write(&path, vec![0x7e; PAYLOAD_SIZE]).expect("write bench payload");

        let iterations = 100u32;
        let naive_start = std::time::Instant::now();
        for _ in 0..iterations {
            let bytes = std::fs::read(&path).expect("bench read");
            std::hint::black_box(bytes.len());
        }
        let naive_ns = naive_start.elapsed().as_nanos();

        let _warm = load_payload_bytes_cached(path.to_str().unwrap()).expect("warm payload");
        let cached_start = std::time::Instant::now();
        for _ in 0..iterations {
            let bytes = load_payload_bytes_cached(path.to_str().unwrap()).expect("cached read");
            std::hint::black_box(bytes.len());
        }
        let cached_ns = cached_start.elapsed().as_nanos();

        // packages.list：2000 行、约 200 KB，模拟真机规模。
        let list_path = temp_payload("packages");
        let mut text = String::new();
        for i in 0..2000u32 {
            text.push_str(&format!(
                "com.example.app{i} {} 0 /data/user/0/com.example.app{i} default\n",
                10_000 + i
            ));
        }
        std::fs::write(&list_path, &text).expect("write packages.list");
        let cache = RwLock::new(PackagesCache::default());
        let list_path_buf = list_path.clone();
        let _ = package_lookup_cached(&list_path_buf, &cache, 10_345).expect("warm lookup");

        let lookups = 1000u32;
        let packages_naive_start = std::time::Instant::now();
        for _ in 0..lookups {
            // v0.4.8 的真实基线：每次 read_to_string + 线性扫描 UID，而不是重建全索引。
            let text = std::fs::read_to_string(&list_path_buf).expect("bench list read");
            let mut hit = 0usize;
            for line in text.lines() {
                let mut it = line.split_whitespace();
                let (Some(pkg), Some(uid_text)) = (it.next(), it.next()) else { continue };
                if uid_text.parse::<u32>().ok() == Some(10_345) {
                    hit = pkg.len();
                    break;
                }
            }
            std::hint::black_box(hit);
        }
        let packages_naive_ns = packages_naive_start.elapsed().as_nanos();

        let packages_cached_start = std::time::Instant::now();
        for _ in 0..lookups {
            let meta = package_lookup_cached(&list_path_buf, &cache, 10_345)
                .expect("cached lookup");
            std::hint::black_box(meta.0.len());
        }
        let packages_cached_ns = packages_cached_start.elapsed().as_nanos();

        let payload_ratio = naive_ns as f64 / cached_ns.max(1) as f64;
        let packages_ratio = packages_naive_ns as f64 / packages_cached_ns.max(1) as f64;
        eprintln!(
            "BENCH v0.5.0 payload fs::read={naive_ns}ns cached={cached_ns}ns \
             ratio={payload_ratio:.2}x iterations={iterations} bytes={PAYLOAD_SIZE}"
        );
        eprintln!(
            "BENCH v0.5.0 packages naive={packages_naive_ns}ns cached={packages_cached_ns}ns \
             ratio={packages_ratio:.2}x iterations={lookups} entries=2000 bytes={}",
            text.len()
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&list_path);
    }
}

#[cfg(test)]
mod module_scope_filter_tests {
    use super::*;

    fn temp_scopes(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zl_scope_filter_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).expect("temp scopes");
        dir
    }

    fn put(dir: &Path, id: &str, text: &str) {
        std::fs::write(dir.join(format!("{id}.list")), text).expect("scope file");
    }

    #[test]
    fn missing_and_wildcard_modules_follow_global() {
        let dir = temp_scopes("global");
        put(&dir, "mod_wild", "*\n");
        let enabled = "# head\nmod_missing\nmod_wild\nmod_none\n";
        put(&dir, "mod_none", "@none\n");
        let out = filter_modules_for_process(enabled, &dir, "com.example.other", 10300, false);
        assert!(out.contains("# head"));
        assert!(out.contains("mod_missing"));
        assert!(out.contains("mod_wild"));
        assert!(!out.contains("mod_none"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn system_only_scope_respects_server_flag() {
        let dir = temp_scopes("system");
        put(&dir, "mod_sys", "system_server\n");
        let enabled = "mod_sys\n";
        assert_eq!(
            filter_modules_for_process(enabled, &dir, "system_server", 1000, true),
            "mod_sys\n"
        );
        assert_eq!(
            filter_modules_for_process(enabled, &dir, "com.example.app", 10300, false),
            ""
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mixed_system_server_and_package_scope_keeps_server() {
        let rule = parse_scope_rule("system_server\ncom.android.providers.media.module\n");
        assert!(rule.matches("system_server", 1000, true));
        assert!(!rule.matches("com.android.settings", 1000, false));
        assert!(rule.matches("com.android.providers.media.module", 10056, false));
        assert!(!rule.matches("com.example.unrelated", 10200, false));

        // uid:1000 与具体包名混写时同样只放行 system_server，不放行同 uid 的其他进程。
        let rule_uid = parse_scope_rule("uid:1000\ncom.android.providers.media.module\n");
        assert!(rule_uid.matches("system_server", 1000, true));
        assert!(!rule_uid.matches("com.android.settings", 1000, false));
        assert!(rule_uid.matches("com.android.providers.media.module", 10056, false));
        assert!(!rule_uid.matches("com.example.unrelated", 10200, false));
    }

    #[test]
    fn mixed_scope_cache_matches_legacy_for_server_and_package() {
        let dir = temp_scopes("mixed_cache");
        put(&dir, "hma_web", "system_server\ncom.android.providers.media.module\n");
        let enabled = "hma_web\n";
        let enabled_path = dir.join("enabled_modules.list");
        std::fs::write(&enabled_path, enabled).expect("enabled list");
        let cache = build_module_scopes_cache(enabled, Some(enabled_path), &dir);
        assert_eq!(cache.filter("system_server", 1000, true), "hma_web\n");
        assert_eq!(cache.filter("com.android.settings", 1000, false), "");
        assert_eq!(cache.filter("com.android.providers.media.module", 10056, false), "hma_web\n");
        assert_eq!(cache.filter("com.example.unrelated", 10200, false), "");
        for (pkg, uid, is_server) in [
            ("system_server", 1000, true),
            ("com.android.settings", 1000, false),
            ("com.android.providers.media.module", 10056, false),
            ("com.example.unrelated", 10200, false),
        ] {
            assert_eq!(cache.filter(pkg, uid, is_server), filter_modules_for_process(enabled, &dir, pkg, uid, is_server));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn package_and_uid_scopes_match_exact_process() {
        let dir = temp_scopes("match");
        put(&dir, "mod_pkg", "com.example.target\n");
        put(&dir, "mod_uid", "uid:10345\n");
        let enabled = "mod_pkg\nmod_uid\n";

        let hit = filter_modules_for_process(enabled, &dir, "com.example.target", 10345, false);
        assert!(hit.contains("mod_pkg"));
        assert!(hit.contains("mod_uid"));

        let miss = filter_modules_for_process(enabled, &dir, "com.example.other", 10346, false);
        assert_eq!(miss, "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scope_order_and_comments_are_preserved() {
        let dir = temp_scopes("order");
        put(&dir, "mod_a", "*\n");
        let enabled = "# modules\nmod_a\nmod_b\n";
        let out = filter_modules_for_process(enabled, &dir, "com.example.app", 10300, false);
        assert_eq!(out, "# modules\nmod_a\nmod_b\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsafe_module_id_never_reads_outside_scopes() {
        let dir = temp_scopes("unsafe");
        let out = filter_modules_for_process("../escape\n", &dir, "com.example.app", 10300, false);
        assert_eq!(out, "../escape\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}


#[cfg(test)]
mod late_inject_safety_tests {
    use super::*;

    #[test]
    fn boot_cfg_layout_and_version_match_bridge_contract() {
        assert_eq!(BOOT_CFG_SIZE, 72 + 4096);
        assert_eq!(BOOT_CFG_VERSION, 2);
        assert_eq!(BOOT_CFG_OFF_SELF_BASE, 32);
        assert_eq!(BOOT_CFG_OFF_SELF_LEN, 40);
        assert_eq!(BOOT_CFG_OFF_MUNMAP_ADDR, 48);
        assert_eq!(BOOT_CFG_OFF_MODS_BUF, 72);
    }

    #[test]
    fn system_server_never_gets_self_unload_fields() {
        // 即使是私有映射 + 有效 munmap，system_server 也必须五项全 0。
        let f = self_unload_fields(
            true,
            0x7f00_0000_1000,
            0x7f00_0000_2000,
            true,
            0x7f00_1000_0000,
            0x0000_0000_000e_a000,
            0x7f00_0000_3000,
        );
        assert_eq!(f, SelfUnloadFields::default());
    }

    #[test]
    fn self_unload_fields_select_dlclose_or_private_munmap() {
        let dlopen = self_unload_fields(
            false,
            0x1000,
            0x2000,
            false,
            0,
            0,
            0,
        );
        assert_eq!(dlopen, SelfUnloadFields {
            self_handle: 0x1000,
            dlclose_addr: 0x2000,
            ..SelfUnloadFields::default()
        });

        let private = self_unload_fields(
            false,
            0,
            0,
            true,
            0x7f00_1000_0000,
            0x0000_0000_000e_a000,
            0x7f00_0000_3000,
        );
        assert_eq!(private, SelfUnloadFields {
            self_base: 0x7f00_1000_0000,
            self_len: 0x0000_0000_000e_a000,
            munmap_addr: 0x7f00_0000_3000,
            ..SelfUnloadFields::default()
        });
    }

    #[test]
    fn reinject_marker_skips_same_pid_and_allows_new_pid_or_starttime() {
        assert!(ss_reinject_marker_matches_text("123 456\n", 123, Some(456)));
        assert!(!ss_reinject_marker_matches_text("123 456\n", 123, Some(789)));
        assert!(!ss_reinject_marker_matches_text("123 456\n", 124, Some(456)));
        // 旧格式只有 PID，仍保留 PID 级保护。
        assert!(ss_reinject_marker_matches_text("123\n", 123, Some(456)));
        assert!(!ss_reinject_marker_matches_text("123\n", 124, Some(456)));
    }

    #[test]
    fn maps_library_detection_matches_loader_basename() {
        let maps = "\
7f0000000000-7f0000001000 r-xp 00000000 00:00 0 /dev/.zloader/lsposed/liblsposed_loader.so
7f0000001000-7f0000002000 rw-p 00000000 00:00 0 /dev/.zloader/lsposed/liblsposed_loader.so
";
        assert!(maps_has_library(maps, "liblsposed_loader.so"));
        assert!(!maps_has_library(maps, "liblsposed.so"));
        assert!(!maps_has_library(maps, ""));
    }

    #[test]
    fn maps_path_leak_scanner_flags_payload_paths_and_empty_memfd() {
        let clean = "\
7f0000000000-7f0000001000 r-xp 00000000 00:00 0 [anon:dalvik-jit-code-cache]
7f0000001000-7f0000002000 rw-p 00000000 00:00 0
7f0000002000-7f0000003000 rw-p 00000000 00:00 0 /memfd:jit-cache (deleted)
";
        assert!(maps_path_leaks(clean).is_empty());
        let leaky = "\
7f0000000000-7f0000001000 r-xp 00000000 00:00 0 /dev/.zloader/lsposed/liblsposed_loader.so
7f0000001000-7f0000002000 rw-p 00000000 00:00 0 /data/adb/zloader-vector/payload.bin
7f0000002000-7f0000003000 r-xp 00000000 00:00 0 /memfd: (deleted)
";
        assert_eq!(maps_path_leaks(leaky).len(), 3);
    }

    #[test]
    fn companion_broker_uses_neutral_path() {
        // v0.6.4-129 P1：无论 vardir 是什么，broker 都绑定中性短名 /dev/.d/b。
        let dir = std::env::temp_dir();
        assert_eq!(
            companion_broker_path_in(dir.to_str().unwrap()),
            "/dev/.d/b"
        );
        assert_eq!(companion_broker_path_in(""), "/dev/.d/b");
    }

    #[test]
    fn module_summary_is_bounded_and_skips_comments() {
        assert_eq!(module_ids_summary(""), "[]");
        assert_eq!(module_ids_summary("# head\n\n"), "[]");
        assert_eq!(module_ids_summary("a\nb\nc\nd\ne\n"), "[a,b,c,d,+1]");
        assert_eq!(module_ids_summary("a\n# note\nb\n"), "[a,b]");
    }

    #[test]
    fn late_trace_is_server_only() {
        // v0.3.8 P0：普通 App 绝不进入 3 秒延时二次 attach 路径。
        assert!(should_schedule_late_trace(true));
        assert!(!should_schedule_late_trace(false));
    }

    #[test]
    fn uprobe_real_uid_from_x1_is_not_empty_dispatch() {
        // v0.3.8 P0：proc uid=0（SpecializeCommon 入口还没 setresuid），
        // 但 x1=10400 且该 uid 在 LSPosed 清单里：必须进入注入，不能空派发。
        assert!(!uprobe_empty_dispatch_from(10400, false, true, ""));
        // 反向：x1=10400 不在 LSPosed、无模块，才是空派发。
        assert!(uprobe_empty_dispatch_from(10400, false, false, ""));
        // system_server 永不空派发。
        assert!(!uprobe_empty_dispatch_from(1000, true, false, ""));
    }

    #[test]
    fn syscall_stop_backoff_is_monotonic_and_capped() {
        assert_eq!(syscall_stop_backoff_us(0), 100);
        assert_eq!(syscall_stop_backoff_us(1), 500);
        assert_eq!(syscall_stop_backoff_us(2), 1_000);
        assert_eq!(syscall_stop_backoff_us(3), 2_000);
        assert_eq!(syscall_stop_backoff_us(99), 2_000);
    }
}

#[cfg(test)]
mod v049_hotpath_tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zlv049_{tag}_{}_{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write(path: &Path, text: &str) {
        std::fs::write(path, text).expect("write temp file");
    }

    // ---- 1. parse_proc_status_meta ----
    #[test]
    fn parse_proc_status_meta_reads_name_with_spaces_and_ppid() {
        let (comm, ppid) = parse_proc_status_meta(
            "Name:\tcom.example app (x)\nState:\tS\nPPid:\t4242\nGroups:\t\n",
        );
        assert_eq!(comm, b"com.example app (x)".to_vec());
        assert_eq!(ppid, Some(4242));
    }

    #[test]
    fn parse_proc_status_meta_handles_empty_and_malformed_input() {
        assert_eq!(parse_proc_status_meta(""), (Vec::new(), None));
        let (comm, ppid) = parse_proc_status_meta("Name:\nPPid:\tabc\nGroups:\t\n");
        assert!(comm.is_empty());
        assert_eq!(ppid, None);
        let (comm, ppid) = parse_proc_status_meta("PPid:\t-1\nName:\tapp_zygote\n");
        assert_eq!(comm, b"app_zygote".to_vec());
        assert_eq!(ppid, Some(-1));
    }

    // ---- 2. packages.list 缓存与多用户兜底 ----
    fn packages_fixture() -> PackagesCache {
        parse_packages_list(
            "com.example.app 10345 0 /data/user/0/com.example.app default\n\
             com.example.other 10346 1 /data/user/0/com.example.other @null\n\
             com.example.app 1010345 0 /data/user/10/com.example.app default\n",
        )
    }

    #[test]
    fn packages_cache_hits_and_multi_user_fallback_use_app_id_datadir() {
        let cache = packages_fixture();
        let exact = lookup_package(&cache, 10345).expect("exact uid");
        assert_eq!(exact.pkg, "com.example.app");
        assert_eq!(exact.datadir, "/data/user/0/com.example.app");

        // 1010345 在 fixture 里也有精确行；删除后走 app_id 兜底验证路径构造。
        let mut fallback_only = packages_fixture();
        fallback_only.by_uid.remove(&1_010_345);
        let fallback = lookup_package(&fallback_only, 1_010_345).expect("app_id fallback");
        assert_eq!(fallback.pkg, "com.example.app");
        assert_eq!(fallback.datadir, "/data/user/10/com.example.app");
        assert!(lookup_package(&cache, 999_999).is_none());
    }

    #[test]
    fn packages_cache_stamp_changes_when_file_mtime_or_len_changes() {
        let dir = temp_dir("packages_stamp");
        let path = dir.join("packages.list");
        write(&path, "com.example.app 10345 0 /data/user/0/com.example.app default\n");
        let cache = RwLock::new(PackagesCache::default());
        assert_eq!(
            package_lookup_cached(&path, &cache, 10345).expect("first lookup").0,
            "com.example.app"
        );
        let old = file_stamp(&path).expect("first stamp");

        // 再查一次走缓存命中；随后改写文件，stat 变化必须让下一次查表重读。
        assert_eq!(
            package_lookup_cached(&path, &cache, 10345).expect("cached lookup").0,
            "com.example.app"
        );
        write(&path, "com.example.app 10345 0 /data/user/0/com.example.app default\n\
                       com.example.new 10400 0 /data/user/0/com.example.new default\n");
        let new = file_stamp(&path).expect("second stamp");
        assert_ne!(old, new, "len/ mtime must change after packages.list rewrite");
        assert_eq!(
            package_lookup_cached(&path, &cache, 10400).expect("refresh lookup").0,
            "com.example.new"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- 3. 模块作用域缓存等价性与失效 ----
    fn scope_fixture() -> (PathBuf, String, PathBuf) {
        let dir = temp_dir("module_scopes");
        let scopes = dir.join("scopes");
        std::fs::create_dir_all(&scopes).unwrap();
        let enabled = "# head\nmod_wild\nmod_none\nmod_system\nmod_pkg\nmod_uid\nmod_missing\nbad/id\n\n";
        let enabled_path = dir.join("enabled_modules.list");
        write(&enabled_path, enabled);
        write(&scopes.join("mod_wild.list"), "*\n");
        write(&scopes.join("mod_none.list"), "@none\n");
        write(&scopes.join("mod_system.list"), "system_server\n");
        write(&scopes.join("mod_pkg.list"), "com.example.app\n");
        write(&scopes.join("mod_uid.list"), "uid:10345\n");
        (dir, enabled.to_string(), scopes)
    }

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }

    #[test]
    fn module_scopes_cache_matches_legacy_for_256_random_inputs() {
        let (dir, enabled, scopes) = scope_fixture();
        let enabled_path = dir.join("enabled_modules.list");
        let cache = build_module_scopes_cache(&enabled, Some(enabled_path), &scopes);
        let packages = ["com.example.app", "com.example.other", "com.third.party"];
        let uids = [1000u32, 2000, 10300, 10345, 10346, 99999];
        let mut rng = SplitMix64(0x5EED_0A49);
        for i in 0..256 {
            let pkg = packages[(rng.next() as usize) % packages.len()];
            let uid = uids[(rng.next() as usize) % uids.len()];
            let is_server = rng.next() & 1 == 1;
            let expected = filter_modules_for_process(&enabled, &scopes, pkg, uid, is_server);
            let actual = cache.filter(pkg, uid, is_server);
            assert_eq!(actual, expected, "case {i}: pkg={pkg} uid={uid} server={is_server}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn module_scopes_cache_invalidates_after_scope_file_change() {
        let (dir, enabled, scopes) = scope_fixture();
        let enabled_path = dir.join("enabled_modules.list");
        let cache = build_module_scopes_cache(&enabled, Some(enabled_path.clone()), &scopes);
        assert!(cache.is_valid_for(Some(enabled_path.as_path())));
        // mod_pkg 从具体包名改成 @none：必须失效，且重建后输出不再包含它。
        write(&scopes.join("mod_pkg.list"), "@none\n");
        assert!(!cache.is_valid_for(Some(enabled_path.as_path())));
        let refreshed = build_module_scopes_cache(
            &std::fs::read_to_string(&enabled_path).unwrap(),
            Some(enabled_path),
            &scopes,
        );
        assert!(!refreshed.filter("com.example.app", 10345, false).contains("mod_pkg"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- 4. tlog 持久 FD 与日志轮转 ----
    #[test]
    fn tlog_writer_reuses_fd_and_reopens_after_rename_rotation() {
        let dir = temp_dir("tlog");
        let path = dir.join("inject.log");
        let mut writer = TlogWriter::new(&path);
        writer.write_line("[1] first").unwrap();
        writer.write_line("[1] second").unwrap();
        let first_inode = std::fs::metadata(&path).unwrap().ino();
        for i in 2..64 {
            writer.write_line(&format!("[1] line-{i}")).unwrap();
        }
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), first_inode);

        // 模拟 service.sh 的 rename 轮转：旧文件保留，新路径由持久 writer 自动重开。
        std::fs::rename(&path, dir.join("inject.log.1")).unwrap();
        writer.write_line("[1] after-rotate").unwrap();
        let new_text = std::fs::read_to_string(&path).unwrap();
        let old_text = std::fs::read_to_string(dir.join("inject.log.1")).unwrap();
        assert!(new_text.contains("after-rotate"));
        assert!(!old_text.contains("after-rotate"));
        assert_eq!(old_text.lines().count(), 64);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod v056_native_maps_tests {
    use super::*;

    #[test]
    fn maps_has_dynamic_libc_filters_static_and_prot_none() {
        let dynamic = "7f0000000000-7f0000100000 r--p 00000000 00:00 0 /apex/com.android.runtime/lib64/bionic/libc.so\n";
        assert!(maps_has_dynamic_libc(dynamic));

        let libc6 = "7f0000000000-7f0000100000 r-xp 00000000 00:00 0 /system/lib64/libc.so.6\n";
        assert!(maps_has_dynamic_libc(libc6));

        let prot_none = "7f0000000000-7f0000100000 ---p 00000000 00:00 0 /apex/com.android.runtime/lib64/bionic/libc.so\n";
        assert!(!maps_has_dynamic_libc(prot_none));

        let static_bin = "7f0000000000-7f0000100000 r-xp 00000000 00:00 0 /system/bin/toybox\n7ff000000000-7ff000001000 rw-p 00000000 00:00 0 [stack]\n";
        assert!(!maps_has_dynamic_libc(static_bin));
        assert!(!maps_has_dynamic_libc(""));
    }
}

#[cfg(test)]
mod v054_r1_guard_tests {
    use super::*;

    /// v0.5.4 R1：ResumeGuard 兜底链路严禁 PTRACE_DETACH(SIGSTOP)。
    /// 该调用必须在触达内核前被拒绝，避免 SIGCONT 与暂存 SIGSTOP 的丢失竞态。
    #[test]
    fn detach_once_rejects_stop_signal_before_ptrace() {
        let tracee = Tracee::new(std::process::id() as i32);
        let err = tracee
            .detach_once(Some(Signal::SIGSTOP), false)
            .expect_err("stop signal must be rejected")
            .to_string();
        assert!(err.contains("SIGCONT race"), "unexpected error: {err}");
    }
}

#[cfg(test)]
mod v057_export_tests {
    use super::*;

    fn sym(name: &str, value: usize, shndx: u16) -> RSym {
        RSym { name: name.to_string(), value, shndx }
    }

    /// v0.5.7：导出表预建必须与旧内联过滤完全等价 —— 未定义、空名、VERSYM_HIDDEN
    /// 三条都得剔除，否则 `private_syms` 会多出指向 0 偏移的假符号。
    #[test]
    fn export_table_filters_undefined_empty_and_hidden() {
        let syms = vec![
            sym("real", 0x100, 1),
            sym("", 0x200, 1),
            sym("undef", 0, 0),
            sym("hidden", 0x300, 1),
            sym("also_real", 0x400, 2),
        ];
        let hidden = vec![false, false, false, true, false];
        let out = collect_exported_syms(&syms, &hidden);
        assert_eq!(
            out,
            vec![("real".to_string(), 0x100), ("also_real".to_string(), 0x400)]
        );
    }

    /// hidden 向量比符号表短时按"未隐藏"处理，不能 panic。
    #[test]
    fn export_table_tolerates_short_hidden_vector() {
        let syms = vec![sym("a", 1, 1), sym("b", 2, 1)];
        let out = collect_exported_syms(&syms, &[true]);
        assert_eq!(out, vec![("b".to_string(), 2)]);
    }
}

/// v0.6.5-139 P0：tp_specialize 超时分档（App 3s / system_server 12s）与
/// 按进程 VA 位宽（39/40/42/48 位）动态剥离 PAC 高位单测。
#[cfg(test)]
mod tp_timeout_and_pac_tests {
    use super::{
        infer_pac_va_mask_from_maps, is_exec_addr_in, pac_va_mask_for_max_end,
        parse_entry_sp_delta, resolve_entry_sp, strip_pac_high_bits_for_map_check,
        tp_specialize_timeout,
    };
    use common::platform::PacMode;

    #[test]
    fn tp_specialize_timeout_app_3s_and_system_server_12s() {
        let app = tp_specialize_timeout(false).expect("app timeout");
        let server = tp_specialize_timeout(true).expect("server timeout");
        assert_eq!(app.as_millis(), 3_000);
        assert_eq!(server.as_millis(), 12_000);
    }

    #[test]
    fn pac_signed_orig_lr_hits_exec_map_after_high_bits_stripped() {
        let maps = "7f1200000000-7f1200100000 r-xp 00000000 00:00 0 /system/lib64/libandroid_runtime.so\n";
        let (va_mask, va_bits) = infer_pac_va_mask_from_maps(maps);
        assert_eq!(va_bits, 48);
        // 典型 ARM64 PAC 返回地址：高 16 位带签名（bit63..48），低 48 位才是真实偏移。
        let raw = 0x4b1c_0000_0000_0000usize | 0x0000_7f12_0000_1234usize;
        let clean = strip_pac_high_bits_for_map_check(raw, va_mask);
        assert_ne!(clean, raw);
        assert_eq!(clean, 0x7f12_0000_1234);
        assert!(is_exec_addr_in(maps, clean), "stripped orig_lr must hit executable map");
    }

    #[test]
    fn pac_signed_39bit_orig_lr_strips_to_real_va_and_hits_exec_map() {
        // Redmi K60 Pro（SM8550 / 5.15.194）：39 位用户态 VA（上限 0x7f_ffff_ffff）
        // + 硬件 PAC（pac_enabled_keys=0xf）；136 的固定 LOW48 会残留 bit39..47 签名。
        let maps = "7eb0e90000-7eb0ea0000 r-xp 00000000 00:00 0 /system/lib64/libandroid_runtime.so\n";
        let (va_mask, va_bits) = infer_pac_va_mask_from_maps(maps);
        assert_eq!(va_bits, 39);
        assert_eq!(va_mask as u64, 0x0000_007f_ffff_ffff);
        // 实机样本：orig_lr=0xeb77eb0e9866c，真实地址=0x7eb0e9866c。
        let raw: usize = 0xeb77eb0e9866c;
        let clean = strip_pac_high_bits_for_map_check(raw, va_mask);
        assert_ne!(clean, raw);
        assert_eq!(clean, 0x7eb0e9866c);
        assert!(is_exec_addr_in(maps, clean), "39-bit stripped orig_lr must hit executable map");
        assert!(!is_exec_addr_in(maps, raw), "raw signed orig_lr must not hit executable map");
        // write_boot_cfg 写入异步 post 跳板返回地址时复用同一剥离函数。
        assert_eq!(strip_pac_high_bits_for_map_check(raw, va_mask), clean);
    }

    #[test]
    fn pac_va_mask_covers_39_40_42_48_bit_maps() {
        let cases: &[(u64, u8, u64)] = &[
            // 档位边界（含）按任务书：<= 0x80_0000_0000 -> 39 位
            (0x0000_0080_0000_0000, 39, 0x0000_007f_ffff_ffff),
            // <= 0x100_0000_0000 -> 40 位
            (0x0000_0100_0000_0000, 40, 0x0000_00ff_ffff_ffff),
            // <= 0x400_0000_0000 -> 42 位
            (0x0000_0400_0000_0000, 42, 0x0000_03ff_ffff_ffff),
            // 其余 -> 48 位
            (0x0000_0400_0000_0001, 48, 0x0000_ffff_ffff_ffff),
            (0x0000_7f12_0000_1234, 48, 0x0000_ffff_ffff_ffff),
        ];
        for &(end, bits, mask) in cases {
            let (got_mask, got_bits) = pac_va_mask_for_max_end(end);
            assert_eq!((got_bits, got_mask as u64), (bits, mask), "max_end={end:#x}");
            let maps = format!("0-{end:x} r-xp 00000000 00:00 0 [anon]\n");
            let (inferred_mask, inferred_bits) = infer_pac_va_mask_from_maps(&maps);
            assert_eq!((inferred_bits, inferred_mask as u64), (bits, mask), "maps end={end:#x}");
        }
        // maps 为空时保守回退 48 位，保持旧行为。
        assert_eq!(infer_pac_va_mask_from_maps(""), (0x0000_ffff_ffff_ffffusize, 48));
        // 真实 39 位映射上限 0x7f_ffff_ffff 命中 39 位掩码。
        let (m39, b39) = infer_pac_va_mask_from_maps("0-7fffffffff r-xp 00000000 00:00 0 [anon]\n");
        assert_eq!(b39, 39);
        assert_eq!(m39 as u64, 0x0000_007f_ffff_ffff);
    }

    #[test]
    fn entry_sp_delta_zero_when_prologue_keeps_fp_at_entry_sp() {
        // mov x29, sp（无提前降栈）→ entry_sp == fp_spec
        let words = [0xd503233f, 0x910003fd];
        assert_eq!(parse_entry_sp_delta(&words), Some(0));
        let fp_spec = 0x0000_007f_12ab_1000usize;
        let (entry_sp, delta) = resolve_entry_sp(fp_spec, &words, PacMode::KeyA).unwrap();
        assert_eq!(delta, 0);
        assert_eq!(entry_sp, fp_spec);
        // sub sp, sp, #0x40; add x29, sp, #0x40 → fp 回到 entry_sp（0 偏移组合）
        let words = [0xd503233f, 0xd10103ff, 0x910103fd];
        assert_eq!(parse_entry_sp_delta(&words), Some(0));
    }

    #[test]
    fn entry_sp_delta_k60_prologue_paciasp_stp_add_x29_0x60() {
        // K60 Pro Clang 序言形态：paciasp + stp x29,x30,[sp,#-0x80]! +
        // 保存寄存器 + add x29, sp, #0x20 → fp = entry_sp - 0x60。
        let words = [
            0xd503233f, // paciasp
            0xa9b87bfd, // stp x29, x30, [sp, #-0x80]!
            0x910083fd, // add x29, sp, #0x20
        ];
        assert_eq!(parse_entry_sp_delta(&words), Some(0x60));
        let fp_spec = 0x0000_007f_12ab_0f80usize;
        let (entry_sp, delta) = resolve_entry_sp(fp_spec, &words, PacMode::KeyA).unwrap();
        assert_eq!(delta, 0x60);
        assert_eq!(entry_sp, fp_spec + 0x60);
        // 直接 stp x29,x30,[sp,#-0x60]! + mov x29, sp 也是 0x60。
        let direct = [0xd503233f, 0xa9ba7bfd, 0x910003fd];
        assert_eq!(parse_entry_sp_delta(&direct), Some(0x60));
        // 支持 bti c 前置 + sub sp 大栈分配（LSL #12 = 0x1000）
        let bti_sub = [0xd503245f, 0xd503233f, 0xd14007ff, 0x910003fd];
        assert_eq!(parse_entry_sp_delta(&bti_sub), Some(0x1000));
    }

    #[test]
    fn entry_sp_delta_unrecognized_prologue_falls_back_safely() {
        let garbage = [0xd503233f, 0x00000000, 0xffffffff];
        assert_eq!(parse_entry_sp_delta(&garbage), None);
        let fp_spec = 0x0000_007f_12ab_1000usize;
        // PAC 开启但无法解析序言：拒绝签名，返回 None 让调用方安全回退同步 post。
        assert_eq!(resolve_entry_sp(fp_spec, &garbage, PacMode::KeyA), None);
        // 无 PAC：修饰因子不参与签名，保守回退 fp_spec（delta=0）。
        assert_eq!(resolve_entry_sp(fp_spec, &garbage, PacMode::None), Some((fp_spec, 0)));
        assert_eq!(parse_entry_sp_delta(&[]), None);
    }
}

/// v0.6.0-R2 属性测试 3/5：共享 UID 分流（Bug 2 回归）。
#[cfg(test)]
mod uid_dispatch_prop_tests {
    use super::{non_comment_lines, wants_payload};
    use crate::loader::prop_support::Rng;

    /// 复刻 handlers 里的空派发判定，只为在宿主侧验证"绝不空注"。
    fn injects(uid: u32, is_server: bool, lsposed: bool, scoped: bool, filtered: &str) -> bool {
        let want = wants_payload(uid, is_server, lsposed, scoped);
        want || non_comment_lines(filtered) > 0
    }

    #[test]
    fn oplus_healthservice_never_enters_ptrace_path() {
        // RMX5060 实测：uid=1000、非 server、包名不在任何包名作用域、模块过滤为空。
        assert!(!injects(1000, false, true, false, ""));
        assert!(!injects(1000, false, true, false, "# module_a\n"));
    }

    #[test]
    fn prop_uid_1000_requires_explicit_package_scope() {
        let mut rng = Rng::new(0x5EED_0A60_0003);
        for case in 0..1000usize {
            let uid = [0u32, 1000, 1001, 10123, 10_000, 20_000][rng.below(6)];
            let is_server = rng.bool();
            let lsposed = rng.bool();
            let scoped = rng.bool();
            let filtered = match rng.below(3) {
                0 => "",
                1 => "# only comment\n\n",
                _ => "module_a\n",
            };
            let empty_mods = non_comment_lines(filtered) == 0;
            let got = injects(uid, is_server, lsposed, scoped, filtered);

            if is_server {
                assert!(got, "case {case}: system_server must always inject");
            }
            if uid == 1000 && !is_server && !scoped && empty_mods {
                assert!(!got, "case {case}: shared uid=1000 funneled into empty injection");
            }
            if uid != 1000 && !is_server && !lsposed && empty_mods {
                assert!(!got, "case {case}: non-lsposed uid={uid} must skip");
            }
        }
    }
}

/// v0.6.0-R2 属性测试 4/5：`/proc/pid/maps` 与 ELF 畸形输入抗性。
#[cfg(test)]
mod malformed_input_prop_tests {
    use super::{build_modules, parse_maps_text};
    use crate::loader::prop_support::Rng;

    const CHARSET: &[u8] = b"0123456789abcdefABCDEF-/[]:()_. \t\r";

    fn hex(rng: &mut Rng, max_len: usize) -> String {
        let len = 1 + rng.below(max_len);
        let mut s = String::new();
        for _ in 0..len {
            s.push(b"0123456789abcdef"[rng.below(16)] as char);
        }
        s
    }

    fn random_line(rng: &mut Rng) -> String {
        match rng.below(6) {
            0 => format!(
                "{}-{} r-xp {} 00:00 {} {}",
                hex(rng, 12),
                hex(rng, 12),
                hex(rng, 8),
                rng.below(9999),
                rng.string(CHARSET, 24)
            ),
            1 => format!(
                "{}-{} rw-p 00000000 00:00 0 /data/app/{} (deleted)",
                hex(rng, 12),
                hex(rng, 12),
                rng.string(CHARSET, 12)
            ),
            2 => format!("{}-{}", hex(rng, 16), hex(rng, 16)),
            3 => rng.string(CHARSET, 40),
            4 => format!(
                "{}-{} rw-s 00000000 00:00 0 memfd:{}",
                hex(rng, 10),
                hex(rng, 10),
                rng.string(CHARSET, 8)
            ),
            _ => format!(
                "{}-{} r--p {} 00:00 0 /a b/c d/{}.so",
                hex(rng, 10),
                hex(rng, 10),
                hex(rng, 8),
                rng.string(CHARSET, 6)
            ),
        }
    }

    #[test]
    fn prop_parse_maps_text_never_panics_and_stays_sorted() {
        let mut rng = Rng::new(0x5EED_0A60_0004);
        for case in 0..800usize {
            let mut text = String::new();
            for _ in 0..rng.below(12) {
                text.push_str(&random_line(&mut rng));
                text.push('\n');
            }
            let maps = parse_maps_text(&text);
            let mut prev = 0usize;
            for m in &maps {
                assert!(m.start < m.end, "case {case}: bad range {:x}-{:x}", m.start, m.end);
                assert!(m.start >= prev, "case {case}: not sorted");
                prev = m.start;
                if let Some(p) = &m.path {
                    assert!(!p.is_empty(), "case {case}: empty path column must be None");
                }
            }

            let modules = build_modules(&maps);
            for (name, (path, base)) in &modules {
                assert!(!name.is_empty(), "case {case}: empty module name");
                assert!(path.is_absolute(), "case {case}: relative module path {path:?}");
                assert!(maps.iter().any(|m| m.start == *base), "case {case}: base not from maps");
            }
        }
    }

    /// 畸形 ELF 头：随机字节 + 随机长度，`cached_bridge` 必须返回 Err 而不是 panic。
    #[test]
    fn prop_random_elf_headers_are_rejected_without_panic() {
        let mut rng = Rng::new(0x5EED_0A60_0045);
        let dir = std::env::temp_dir().join(format!("zl_elf_fuzz_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        for case in 0..200usize {
            let mut bytes = Vec::new();
            if rng.bool() {
                bytes.extend_from_slice(b"\x7fELF");
            }
            let len = rng.below(120);
            for _ in 0..len {
                bytes.push((rng.next_u64() & 0xff) as u8);
            }
            let path = dir.join(format!("case_{case}.so"));
            std::fs::write(&path, &bytes).unwrap();
            let got = super::cached_bridge(path.to_str().unwrap());
            assert!(got.is_err(), "case {case}: malformed ELF must be rejected");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
