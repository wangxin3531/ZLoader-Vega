//! zld100-debug W4 Prop-C：打包清单（verify.sha256 / verify.meta.sha256）篡改检测属性测试。
//! 随机序列覆盖：单字节翻转、META-INF 篡改、删条目、增条目、CRLF 注入、伪造清单行、哈希字符篡改。

#[cfg(test)]
mod tests {
    use crate::pack::sha_manifest::{build_verify, build_verify_meta, is_variable_path, verify_package};
    use std::collections::BTreeMap;

    /// v0.6.4-123 R0-3：默认 512 轮，可由 PROPTEST_CASES 加压（只增不减，保证确定性下限）。
    fn prop_cases(default: usize) -> usize {
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .map(|n| n.max(default))
            .unwrap_or(default)
    }

    struct Sm64(u64);
    impl Sm64 {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    fn base_entries() -> BTreeMap<String, Vec<u8>> {
        let mut e = BTreeMap::new();
        // 19 + LICENSE + THIRD_PARTY_NOTICES.md + webroot/index.html = 22 个常驻只读静态载荷（customize.sh 归入刷入期 3 条）。
        for i in 0..19 {
            e.insert(format!("system/bin/tool{i}"), (0..(64 + i * 37)).map(|j| ((j * 13 + i * 7) & 0xff) as u8).collect());
        }
        e.insert("module.prop".into(), b"id=zloader_core\nversion=v0.6.5-139-00000-release\n".to_vec());
        e.insert("config/allow.list".into(), b"com.example.allow\n".to_vec());
        e.insert("customize.sh".into(), b"# v0.6.1 release\n".to_vec());
        e.insert("META-INF/com/google/android/update-binary".into(), b"#!/sbin/sh\n".to_vec());
        e.insert("META-INF/com/google/android/updater-script".into(), b"#MAGISK\n".to_vec());
        e.insert("LICENSE".into(), b"MITNC fixture\n".to_vec());
        e.insert("THIRD_PARTY_NOTICES.md".into(), b"third_party notices fixture\n".to_vec());
        e.insert("webroot/index.html".into(), b"<!doctype html><title>x</title>".to_vec());
        e
    }

    fn with_manifests(mut e: BTreeMap<String, Vec<u8>>) -> (BTreeMap<String, Vec<u8>>, String, String) {
        let v = build_verify(&e);
        let m = build_verify_meta(&e);
        e.insert("verify.sha256".into(), v.clone().into_bytes());
        e.insert("verify.meta.sha256".into(), m.clone().into_bytes());
        (e, v, m)
    }

    fn put16(b: &mut [u8], o: usize, v: u16) {
        b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn align8(n: usize) -> usize { (n + 7) & !7 }
    fn sh_name_off(tab: &[u8], name: &str) -> u32 {
        let needle = format!("\0{name}\0");
        tab.windows(needle.len()).position(|w| w == needle.as_bytes()).map(|p| p + 1).unwrap_or(0) as u32
    }

    /// 构造最小 ELF64 合法壳：含 .text/.init_array/.rela.dyn/.dynstr/.dynsym/.shstrtab，
    /// 用于对“note 写 BTI 但首指令是 NOP”的伪 BTI 落地垫做确定性反向测试。
    fn minimal_bti_elf() -> (Vec<u8>, usize, usize) {
        let text_off = 0x40usize;
        let text_size = 0x30usize;
        let init_off = align8(text_off + text_size);
        let rela_off = init_off + 8;
        let dynstr = b"\0bridge_main\0ZLB_ZYGOTE_INIT\0";
        let dynstr_off = rela_off + 24;
        let dynsym_off = align8(dynstr_off + dynstr.len());
        let dynsym_size = 3 * 24usize;
        let shstr_off = dynsym_off + dynsym_size;
        let shstr = b"\0.text\0.init_array\0.rela.dyn\0.dynstr\0.dynsym\0.shstrtab\0";
        let shoff = align8(shstr_off + shstr.len());
        let mut b = vec![0u8; shoff + 7 * 64];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        put16(&mut b, 16, 3); // ET_DYN
        put16(&mut b, 18, 183); // AArch64
        put32(&mut b, 20, 1);
        put64(&mut b, 40, shoff as u64);
        put16(&mut b, 52, 64);
        put16(&mut b, 58, 64);
        put16(&mut b, 60, 7);
        put16(&mut b, 62, 6);
        // .text @ vaddr 0x1000: init_array[0]=0x1000, bridge_main=0x1010, ZLB_ZYGOTE_INIT=0x1020
        for off in [0usize, 0x10, 0x20] {
            put32(&mut b, text_off + off, 0xd503245f);
        }
        // .init_array @ vaddr 0x2000 原始内容为 0，由 .rela.dyn R_AARCH64_RELATIVE addend 0x1000 重定位
        put64(&mut b, rela_off, 0x2000);
        put64(&mut b, rela_off + 8, 1027);
        put64(&mut b, rela_off + 16, 0x1000);
        b[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(dynstr);
        // .dynsym: null, bridge_main(1), ZLB_ZYGOTE_INIT(13)
        let sym1 = dynsym_off + 24;
        put32(&mut b, sym1, 1);
        b[sym1 + 4] = 0x12;
        put16(&mut b, sym1 + 6, 1);
        put64(&mut b, sym1 + 8, 0x1010);
        put64(&mut b, sym1 + 16, 0x10);
        let sym2 = dynsym_off + 48;
        put32(&mut b, sym2, 13);
        b[sym2 + 4] = 0x12;
        put16(&mut b, sym2 + 6, 1);
        put64(&mut b, sym2 + 8, 0x1020);
        put64(&mut b, sym2 + 16, 0x10);
        b[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
        // section headers
        let shs = [
            ("", 0u32, 0u64, 0u64, 0u64, 0u64, 0u32, 0u32, 0u64, 0u64),
            (".text", 1, 0x6, 0x1000, text_off as u64, text_size as u64, 0, 0, 4, 0),
            (".init_array", 14, 0x3, 0x2000, init_off as u64, 8, 0, 0, 8, 0),
            (".rela.dyn", 4, 0x2, 0x2010, rela_off as u64, 24, 0, 0, 8, 24),
            (".dynstr", 3, 0x2, 0x2028, dynstr_off as u64, dynstr.len() as u64, 0, 0, 1, 0),
            (".dynsym", 11, 0x2, 0x2040, dynsym_off as u64, dynsym_size as u64, 4, 1, 8, 24),
            (".shstrtab", 3, 0, 0, shstr_off as u64, shstr.len() as u64, 0, 0, 1, 0),
        ];
        for (i, (name, ty, flags, addr, off, size, link, info, align, entsize)) in shs.iter().enumerate() {
            let o = shoff + i * 64;
            put32(&mut b, o, if name.is_empty() { 0 } else { sh_name_off(shstr, name) });
            put32(&mut b, o + 4, *ty);
            put64(&mut b, o + 8, *flags);
            put64(&mut b, o + 16, *addr);
            put64(&mut b, o + 24, *off);
            put64(&mut b, o + 32, *size);
            put32(&mut b, o + 40, *link);
            put32(&mut b, o + 44, *info);
            put64(&mut b, o + 48, *align);
            put64(&mut b, o + 56, *entsize);
        }
        (b, text_off, init_off)
    }

    /// Prop-C 扩展：noted BTI 不足为凭，必须读三目标首指令；任一被篡改为 NOP 立即失败。
    #[test]
    fn prop_c_pseudo_bti_first_instruction_gate() {
        use crate::pack::elf_audit::verify_required_bti_targets;
        let (clean, text_off, _init_off) = minimal_bti_elf();
        let ts = verify_required_bti_targets(&clean).expect("valid minimal ELF");
        assert_eq!(ts.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), vec![".init_array[0]", "bridge_main", "ZLB_ZYGOTE_INIT"]);
        assert!(ts.iter().all(|t| t.ok && t.word == 0xd503245f), "{ts:?}");

        for (idx, off) in [0usize, 0x10, 0x20].iter().enumerate() {
            let mut fake = clean.clone();
            put32(&mut fake, text_off + off, 0xd503201f); // nop: 伪 BTI
            let r = verify_required_bti_targets(&fake).expect("targets still parse");
            assert!(!r[idx].ok, "pseudo-BTI at {} must be rejected: {r:?}", r[idx].name);
            assert!(r.iter().enumerate().filter(|(i, _)| *i != idx).all(|(_, t)| t.ok));
        }
        // bti jc / paciasp 两类合法落地垫同样通过
        for word in [0xd50324dfu32, 0xd503233f] {
            let mut alt = clean.clone();
            put32(&mut alt, text_off + 0x10, word);
            let r = verify_required_bti_targets(&alt).unwrap();
            assert!(r[1].ok && r[1].word == word);
        }
        // 破坏 .init_array 重定位（addend 指向 0x1004 非落地垫字节）必须拒绝
        let mut bad_reloc = clean.clone();
        // .rela.dyn 位于 init_off+8 -> addend 在 +16
        let (_, _, init_off) = minimal_bti_elf();
        put64(&mut bad_reloc, init_off + 8 + 16, 0x1001);
        let r = verify_required_bti_targets(&bad_reloc).unwrap();
        assert!(!r[0].ok, "misaligned init_array target must fail: {r:?}");
    }

    #[test]
    fn prop_c_packaging_manifest_tamper_detection() {
        let (clean, vtext, mtext) = with_manifests(base_entries());
        verify_package(&clean, &vtext, &mtext).expect("pristine package must verify");
        // 清单基本形态：纯 LF；首行 salt + 22 行纯 64 位小写 hex，无路径/空格/斜杠。
        assert!(!vtext.contains('\r') && !mtext.contains('\r'));
        let vlines: Vec<&str> = vtext.lines().collect();
        assert_eq!(vlines.len(), 23);
        assert_eq!(vlines[0].len(), 39);
        assert!(vlines[0].starts_with("# salt:"));
        assert!(vlines[0][7..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        for row in &vlines[1..] {
            assert_eq!(row.len(), 64);
            assert!(row.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        }
        assert!(!vtext.contains('/'));
        assert!(vlines[1..].iter().all(|r| !r.contains(' ')));
        assert!(!vtext.contains("module.prop") && !vtext.contains("allow.list"));
        assert!(mtext.contains("  META-INF/com/google/android/update-binary"));
        assert!(mtext.contains("  customize.sh"));
        assert_eq!(mtext.lines().count(), 3);
        assert!(!mtext.contains("module.prop"));

        let payload_keys: Vec<String> = clean
            .keys()
            .filter(|k| !k.starts_with("META-INF/") && !is_variable_path(k))
            .cloned()
            .collect();
        assert_eq!(payload_keys.len(), 22);
        let meta_keys: Vec<String> = clean.keys().filter(|k| (k.starts_with("META-INF/") && !k.starts_with("verify.")) || k.as_str() == "customize.sh").cloned().collect();
        assert_eq!(meta_keys.len(), 3);
        // 运行期可变字段修改不影响验签。
        let mut changed_var = clean.clone();
        changed_var.insert("module.prop".into(), b"id=zloader_core\nversion=whatever\n".to_vec());
        changed_var.insert("config/allow.list".into(), b"com.example.changed\n".to_vec());
        changed_var.insert(".module.prop.tmp".into(), b"tmp\n".to_vec());
        verify_package(&changed_var, &vtext, &mtext).expect("variable whitelist changes must not fail verify");
        let mut rng = Sm64(0xC0DE_0000_0003);
        let mut kinds = [0usize; 7];
        for step in 0..prop_cases(512) {
            let kind = rng.below(7);
            kinds[kind] += 1;
            let mut e = clean.clone();
            let mut v = vtext.clone();
            let m = mtext.clone();
            match kind {
                0 => {
                    let k = &payload_keys[rng.below(payload_keys.len())];
                    let buf = e.get_mut(k).unwrap();
                    let pos = rng.below(buf.len());
                    buf[pos] ^= 1 << rng.below(8);
                }
                1 => {
                    let k = &meta_keys[rng.below(meta_keys.len())];
                    let buf = e.get_mut(k).unwrap();
                    let pos = rng.below(buf.len());
                    buf[pos] ^= 0x01;
                }
                2 => {
                    let k = &payload_keys[rng.below(payload_keys.len())];
                    e.remove(k);
                }
                3 => {
                    e.insert(format!("system/etc/extra{}.conf", rng.below(50)), b"injected".to_vec());
                }
                4 => {
                    let p = v.find('\n').unwrap();
                    v.replace_range(p..p + 1, "\r\n");
                }
                5 => {
                    v.push_str(&"0".repeat(64));
                    v.push('\n');
                }
                _ => {
                    let bytes = unsafe { v.as_bytes_mut() };
                    let p = rng.below(64);
                    bytes[p] = if bytes[p] == b'a' { b'b' } else { b'a' };
                }
            }
            let r = verify_package(&e, &v, &m);
            assert!(r.is_err(), "step {step} kind {kind}: tamper must be rejected");
            if step % 50 == 0 {
                verify_package(&clean, &vtext, &mtext).unwrap();
            }
        }
        assert!(kinds.iter().all(|c| *c > 20), "kinds not covered: {kinds:?}");
        // 恢复：篡改后重新生成清单又能通过；仅改可变文件甚至无需重签。
        let mut e = clean.clone();
        e.get_mut("module.prop").unwrap().push(b'#');
        e.remove("verify.sha256");
        e.remove("verify.meta.sha256");
        let (e2, v2, m2) = with_manifests(e);
        verify_package(&e2, &v2, &m2).expect("re-signed package verifies");
        // 空清单 / 重复整段 / 坏 salt / 多余合并行 / 缺 META 全部拒绝。
        let (e3, _, _) = with_manifests(base_entries());
        assert!(verify_package(&e3, "", &mtext).is_err());
        assert!(verify_package(&e3, &format!("{vtext}{vtext}"), &mtext).is_err());
        assert!(verify_package(&e3, &vtext.replacen("# salt:", "salt:", 1), &mtext).is_err());
        assert!(verify_package(&e3, &vtext.replace('\n', ""), &mtext).is_err());
        assert!(verify_package(&e3, &vtext.replacen('#', "#", 1).replacen("salt:", "salt:z", 1), &mtext).is_err());
        assert!(verify_package(&e3, &vtext, "").is_err());
    }
    /// v1.0 Prop-H：确定性版本哈希（重复 100 次一致、正则匹配、version= 自引用无关）。
    #[test]
    fn prop_h_version_hash_deterministic_and_self_reference_free() {
        use crate::pack::sha_manifest::{version_hash, version_string};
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
        let mut rng = Sm64(0x7E51_0000_0009);
        let is_re = |s: &str| -> bool {
            let Some(rest) = s.strip_prefix("v0.6.5-139-") else { return false };
            let Some((hash, suffix)) = rest.split_once('-') else { return false };
            hash.len() == 5
                && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && suffix == "release"
        };
        for step in 0..prop_cases(512) {
            let mut e = base_entries();
            // 随机调整载荷（改模块数与内容），保持 payload 非空
            e.insert(format!("system/etc/rand_{}.conf", rng.below(40)), vec![rng.next() as u8; 1 + rng.below(96)]);
            let h1 = version_hash(&e);
            for i in 0..100 {
                assert_eq!(version_hash(&e), h1, "step {step} repeat {i} seed=0x7E5100000009");
            }
            assert_eq!(h1.len(), 5);
            assert!(h1.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            let vs = version_string(&e);
            assert!(is_re(&vs), "step {step}: bad release version {vs}");
            assert_eq!(vs, format!("v0.6.5-139-{h1}-release"));
            // 修改 module.prop version= 行以及追加换行位置不影响哈希
            let variants = [
                format!("id=zloader_core\nversion=vega101-{:010x}-debug\n", rng.next() & 0xffffffffff),
                "version=whatever-123\nid=zloader_core\n".to_string(),
                "id=zloader_core\nversion=\n".to_string(),
            ];
            for v in &variants {
                let mut e2 = e.clone();
                e2.insert("module.prop".into(), v.as_bytes().to_vec());
                assert_eq!(version_hash(&e2), h1, "step {step}: version= affected hash");
            }
            let mut ev = e.clone();
            ev.insert("config/allow.list".into(), vec![rng.next() as u8; 1 + rng.below(32)]);
            assert_eq!(version_hash(&ev), h1, "step {step}: allow.list affected hash");
        }
        // 固定样例：v0.6.5-139-<sha5>-release（动态 sha5 与载荷 hash 一致）
        let e = base_entries();
        assert_eq!(version_string(&e), format!("v0.6.5-139-{}-release", version_hash(&e)));
    }

}