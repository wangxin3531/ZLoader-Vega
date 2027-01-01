// @generated — 由一次性离线转译器从历史 `tools/pack_zl_v020.py` 的 592 项断言区段生成，
// 之后随 Rust 打包器一同维护（仓库内不再保留任何 Python 脚本）。
// 断言逻辑与顺序与历史门禁逐条一致；语义由 `super::dsl` 的运行时辅助函数承载。
#![allow(clippy::all, unused_parens, unused_variables, unused_mut, non_snake_case)]
use super::dsl::*;

pub fn run(c: &mut Ctx) -> Result<(), String> {
    let mut v_z = c.call("zipfile.ZipFile", &[c.g("OUT")], &[]);
    let mut v_names = c.m(&v_z.clone(), "namelist", &[], &[]);
    c.print(&[V::S(String::from("[*] assertions"))]);
    let __ok = (c.eq(&V::I(c.len(&v_names.clone()) as i64), &V::I(29)));
    c.check(&V::S(String::from("v0.6.1 成品包条目数 = 29（25 载荷 + 2 META-INF + verify.sha256 + verify.meta.sha256）")), __ok, &c.join(&[V::S(c.fmt(&V::I(c.len(&v_names.clone()) as i64), None))]));
    let v_verify_txt = c.new.get("verify.sha256").map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
    let v_meta_txt = c.new.get("verify.meta.sha256").map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
    let v_vlines: Vec<&str> = v_verify_txt.lines().collect();
    let v_verify_ok = !v_verify_txt.contains('\r') && v_vlines.len() == 23
        && v_vlines[0].starts_with("# salt:") && v_vlines[0].len() == 39
        && v_vlines[0][7..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && v_vlines[1..].iter().all(|l| l.len() == 64 && l.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        && crate::pack::sha_manifest::verify_package(&c.new, &v_verify_txt, &v_meta_txt).is_ok();
    c.check(&V::S(String::from("v0.6.1 verify.sha256 纯 LF、首行 salt + 22 行纯 64 位小写 hex 盲化乱序，整包反验通过")), v_verify_ok, &V::N);
    let v_meta_lines: Vec<&str> = v_meta_txt.lines().collect();
    let v_meta_ok = !v_meta_txt.contains('\r') && v_meta_lines.len() == 3
        && v_meta_lines.iter().all(|l| l.len() > 66 && &l[64..66] == "  " && (l[66..].starts_with("META-INF/") || &l[66..] == "customize.sh"))
        && v_meta_lines.iter().filter(|l| l.ends_with("  customize.sh")).count() == 1;
    c.check(&V::S(String::from("v0.6.1 verify.meta.sha256 纯 LF、3 条刷入期清单（2 META-INF + customize.sh）")), v_meta_ok, &V::N);
    let mut v__r = c.call("subprocess.run", &[V::L(vec![V::S(String::from("sh")), V::S(String::from("-n")), c.call("os.path.join", &[c.g("MOD"), V::S(String::from("META-INF/com/google/android/update-binary"))], &[])])], &[("capture_output", V::Bool(true)), ("text", V::Bool(true))]);
    let __ok = (c.eq(&c.attr(&v__r.clone(), "returncode"), &V::I(0)));
    c.check(&V::S(String::from("v0.5.2 update-binary sh -n")), __ok, &c.slice(&V::Bool((c.tb(&c.attr(&v__r.clone(), "stderr"))) || (false)), None, Some(V::I(120).as_i())));
    let mut v__web_r2 = c.m(&c.get(&c.g("new"), &V::S(String::from("webroot/index.html"))), "decode", &[], &[]);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.5.2：四预设深/浅双态变量、彩色首字兜底与真机图标管线").unwrap_or_else(|| (c.all_of(c.iter(&V::L(vec![V::S(String::from("html[data-theme=\"dark\"][data-preset=\"night\"]")), V::S(String::from("html[data-theme=\"light\"][data-preset=\"night\"]")), V::S(String::from("html[data-theme=\"dark\"][data-preset=\"glass\"]")), V::S(String::from("html[data-theme=\"light\"][data-preset=\"glass\"]")), V::S(String::from("html[data-theme=\"dark\"][data-preset=\"monet\"]")), V::S(String::from("html[data-theme=\"light\"][data-preset=\"monet\"]")), V::S(String::from("html[data-theme=\"dark\"][data-preset=\"compact\"]")), V::S(String::from("html[data-theme=\"light\"][data-preset=\"compact\"]")), V::S(String::from("--bg:#0a0f0d")), V::S(String::from("--card:#161c19")), V::S(String::from("--bg:#f3f6fa")), V::S(String::from("--text:#111827")), V::S(String::from("--text:#f3f5f8")), V::S(String::from("--text-2:#9ca6b8")), V::S(String::from("--glass-bar:rgba(19,22,27,0.92)")), V::S(String::from("--glass-sheet:rgba(24,28,35,0.96)")), V::S(String::from(".app-icon-fallback{display:flex")), V::S(String::from("naturalWidth === 0")), V::S(String::from("getPackagesIcon")), V::S(String::from("window.zlIconLoaded = zlIconLoaded")), V::S(String::from("appearance:none")), V::S(String::from("ICON_TONES"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__web_r2.clone())) })) && ((!c.contains(&V::S(String::from("scope-selected-chips")), &v__web_r2.clone()))) && ((!c.contains(&V::S(String::from("scopeSelectedChips")), &v__web_r2.clone()))) && ((!c.contains(&V::S(String::from("?fallback=1")), &v__web_r2.clone()))) && ((c.contains(&V::S(String::from("themeDark:\"深色 (暗夜翡翠)\"")), &v__web_r2.clone()))));
    c.check(&V::S(String::from("v0.5.2：四预设深/浅双态变量、彩色首字兜底与真机图标管线")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.5.2：WebUI 外观偏好双层持久化（localStorage + webui_prefs.conf）").unwrap_or_else(|| c.all_of(c.iter(&V::L(vec![V::S(String::from("webui_prefs.conf")), V::S(String::from("loadDiskPrefs")), V::S(String::from("saveDiskPrefs")), V::S(String::from("_prefsDirty"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__web_r2.clone())) }));
    c.check(&V::S(String::from("v0.5.2：WebUI 外观偏好双层持久化（localStorage + webui_prefs.conf）")), __ok, &V::N);
    let mut v__sh = c.list_of(c.iter(&V::L(vec![V::S(String::from("post-fs-data.sh")), V::S(String::from("start_standalone.sh")), V::S(String::from("bin/reload_zloader.sh")), V::S(String::from("bin/soft_reboot_prep.sh"))])), |c: &Ctx, __t: V| -> V { let v_x = __t.clone(); c.m(&c.get(&c.g("new"), &v_x.clone()), "decode", &[V::S(String::from("utf-8")), V::S(String::from("replace"))], &[]) });
    let __ok = ((c.contains(&V::S(String::from("bin/common_lib.sh")), &v_names.clone()))) && (c.all_of(c.iter(&v__sh.clone()), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&V::S(String::from(". \"$MODDIR/bin/common_lib.sh\"")), &v_x.clone())) })) && ((c.le(&c.call("sum", &[c.list_of(c.iter(&V::L(vec![V::S(String::from("post-fs-data.sh")), V::S(String::from("start_standalone.sh")), V::S(String::from("bin/reload_zloader.sh")), V::S(String::from("bin/soft_reboot_prep.sh")), V::S(String::from("bin/common_lib.sh"))])), |c: &Ctx, __t: V| -> V { let v_x = __t.clone(); V::I(c.len(&c.m(&c.get(&c.g("new"), &v_x.clone()), "splitlines", &[], &[])) as i64) })], &[]), &V::I(1650))));
    c.check(&V::S(String::from("v0.5.0 五脚本 + service 统一 source common_lib、五脚本总行数 ≤1650")), __ok, &c.call("str", &[c.call("sum", &[c.list_of(c.iter(&V::L(vec![V::S(String::from("post-fs-data.sh")), V::S(String::from("start_standalone.sh")), V::S(String::from("bin/reload_zloader.sh")), V::S(String::from("bin/soft_reboot_prep.sh")), V::S(String::from("bin/common_lib.sh"))])), |c: &Ctx, __t: V| -> V { let v_x = __t.clone(); V::I(c.len(&c.m(&c.get(&c.g("new"), &v_x.clone()), "splitlines", &[], &[])) as i64) })], &[])], &[]));
    let mut v_bad_mode = c.list_of_if(c.iter(&c.m(&v_z.clone(), "infolist", &[], &[])), |c: &Ctx, __t: V| -> bool { let v_i = __t.clone(); c.tb(&V::Bool((!c.eq(&c.bitand(&c.rshift(&c.attr(&v_i.clone(), "external_attr"), &V::I(16)), &V::I(511)), &if (c.contains(&c.attr(&v_i.clone(), "filename"), &c.g("EXEC"))) { V::I(493) } else { V::I(420) })))) }, |c: &Ctx, __t: V| -> V { let v_i = __t.clone(); c.attr(&v_i.clone(), "filename") });
    let __ok = !(c.tb(&v_bad_mode.clone()));
    c.check(&V::S(String::from("zip 内 unix 权限位正确（bin/* 0755，其余 0644）")), __ok, &c.m(&V::S(String::from(",")), "join", &[v_bad_mode.clone()], &[]));
    let mut v_cz = c.m(&c.get(&c.g("new"), &V::S(String::from("customize.sh"))), "decode", &[], &[]);
    let __ok = (!c.contains(&V::S(String::from("--compat-check")), &c.m(&V::S(String::from("\n")), "join", &[c.list_of_if(c.iter(&c.m(&v_cz.clone(), "splitlines", &[], &[])), |c: &Ctx, __t: V| -> bool { let v_l = __t.clone(); c.tb(&V::Bool(!(c.tb(&c.m(&c.m(&v_l.clone(), "lstrip", &[], &[]), "startswith", &[V::S(String::from("#"))], &[]))))) }, |c: &Ctx, __t: V| -> V { let v_l = __t.clone(); v_l.clone() })], &[])));
    c.check(&V::S(String::from("customize.sh 不调用 --compat-check（zloader 无此参数）")), __ok, &V::N);
    let mut v_main_rs = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_used = c.call("set", &[c.call("re.findall", &[V::S(String::from("\"(--[a-z][a-z0-9-]*)\"")), v_cz.clone()], &[])], &[]);
    let mut v_known = c.bitor(&c.call("set", &[c.call("re.findall", &[V::S(String::from("\"(--[a-z][a-z0-9-]*)\"")), v_main_rs.clone()], &[])], &[]), &V::L(vec![V::S(String::from("--late-inject-ss"))]));
    let __ok = (c.le(&v_used.clone(), &v_known.clone()));
    c.check(&V::S(String::from("customize.sh 引用的 --参数 都存在于 zloader main.rs")), __ok, &c.m(&V::S(String::from(",")), "join", &[c.call("sorted", &[c.sub(&v_used.clone(), &v_known.clone())], &[])], &[]));
    let mut v_sa = c.m(&c.get(&c.g("new"), &V::S(String::from("start_standalone.sh"))), "decode", &[], &[]);
    let mut v_common_txt = c.m(&c.m(&c.g("new"), "get", &[V::S(String::from("bin/common_lib.sh")), V::B(Vec::from(&b""[..]))], &[]), "decode", &[], &[]);
    let __ok = ((c.contains(&V::S(String::from("sepolicy live \"$_awt_line\"")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("while IFS= read -r _awt_line")), &v_common_txt.clone())));
    c.check(&V::S(String::from("ksud sepolicy live 逐行喂规则（read -r 循环 + sepolicy live \"$_awt_line\"）")), __ok, &V::N);
    let __ok = (!c.contains(&V::S(String::from("ksud) \"$2\" sepolicy live \"$3\"")), &v_common_txt.clone()));
    c.check(&V::S(String::from("ksud 不再直接接收文件路径")), __ok, &V::N);
    let mut v_el = c.call("read_src_tree", &[V::S(String::from("crates/zld-zygisk-core/src/elf_loader"))], &[]);
    let __ok = ((c.contains(&V::S(String::from("filter(|s| s.memsz > 0)")), &v_el.clone()))) && ((!c.contains(&V::S(String::from("s.flags & (PF_X | PF_W) != 0 || s.offset != 0")), &v_el.clone())));
    c.check(&V::S(String::from("elf_loader 保留全部 memsz>0 的 PT_LOAD（不再按 X/W/offset 过滤）")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("MisalignedSegment")), &v_el.clone()));
    c.check(&V::S(String::from("elf_loader 含 offset≡vaddr 页对齐校验")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("RelocOutOfBounds")), &v_el.clone()));
    c.check(&V::S(String::from("elf_loader 含 r_offset / 动态表范围校验")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("relro_range")), &v_el.clone()));
    c.check(&V::S(String::from("elf_loader RELRO 不再被末尾 mprotect 撤销")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("bounded_cstr(strtab, strtab_size, s.name_off as usize) == Some(name)")), &v_el.clone()));
    c.check(&V::S(String::from("elf_loader sysv_lookup 比对符号名（bounded_cstr）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn fill_segment(")), &v_el.clone()))) && ((c.contains(&V::S(String::from("let dst = map.add((bias + s.vaddr) - map_vaddr);")), &v_el.clone())));
    c.check(&V::S(String::from("elf_loader 非可执行段拷到 bias+vaddr（fill_segment）")), __ok, &V::N);
    let __ok = (!c.contains(&V::S(String::from("syscall(221")), &v_el.clone()));
    c.check(&V::S(String::from("elf_loader 不再调用 syscall(221)（arm64 上是 execve）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("dc cvau")), &v_el.clone()))) && ((c.contains(&V::S(String::from("ic ivau")), &v_el.clone()))) && ((!c.contains(&V::S(String::from("fn __clear_cache")), &v_el.clone())));
    c.check(&V::S(String::from("elf_loader aarch64 用户态 dc cvau + ic ivau（不依赖 bionic 不导出的 __clear_cache）")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("if f == 0 || f == usize::MAX")), &v_el.clone()));
    c.check(&V::S(String::from("elf_loader init/fini_array 跳过哨兵值")), __ok, &V::N);
    for __it1 in c.iter(&V::L(vec![V::S(String::from("lib/liblsposed_loader.so")), V::S(String::from("lib/liblsposed_loader32.so"))])) {
    let mut v_n = __it1.clone();
        let mut v_b = c.get(&c.g("new"), &v_n.clone());
        let mut v_is64 = V::Bool((c.eq(&c.get(&v_b.clone(), &V::I(4)), &V::I(2))));
        let mut v_ph = c.call("elf_phdrs", &[v_b.clone()], &[]);
        let __ok = ((c.eq(&c.get(&c.call("struct.unpack_from", &[V::S(String::from("<H")), v_b.clone(), V::I(16)], &[]), &V::I(0)), &V::I(3)))) && ((c.eq(&c.get(&v_b.clone(), &V::I(5)), &V::I(1))));
        c.check(&c.join(&[V::S(c.fmt(&v_n.clone(), None)), V::S(String::from(" 类型 = ELF")), V::S(c.fmt(&if c.tb(&v_is64.clone()) { V::S(String::from("64")) } else { V::S(String::from("32")) }, None)), V::S(String::from(" ET_DYN"))]), __ok, &V::N);
        let __ok = (c.eq(&c.get(&c.call("struct.unpack_from", &[V::S(String::from("<H")), v_b.clone(), V::I(18)], &[]), &V::I(0)), &if c.tb(&v_is64.clone()) { V::I(183) } else { V::I(40) }));
        c.check(&c.join(&[V::S(c.fmt(&v_n.clone(), None)), V::S(String::from(" 架构 = ")), V::S(c.fmt(&if c.tb(&v_is64.clone()) { V::S(String::from("AARCH64")) } else { V::S(String::from("ARM")) }, None))]), __ok, &V::N);
        let __ok = !(c.any_of(c.iter(&v_ph.clone()), |c: &Ctx, __t: V| -> bool { let __u2 = c.unpack(&__t); let v_t = __u2[0].clone(); let v__ = __u2[1].clone(); let v__ = __u2[2].clone(); let v__ = __u2[3].clone(); let v__ = __u2[4].clone(); let v_ms = __u2[5].clone(); ((c.eq(&v_t.clone(), &V::I(7)))) && ((c.gt(&v_ms.clone(), &V::I(0)))) }));
        c.check(&c.join(&[V::S(c.fmt(&v_n.clone(), None)), V::S(String::from(" 无动态 PT_TLS(memsz>0)"))]), __ok, &V::N);
        let __ok = !(c.tb(&c.call("elf_dyn_has_textrel", &[v_b.clone()], &[])));
        c.check(&c.join(&[V::S(c.fmt(&v_n.clone(), None)), V::S(String::from(" 无 DT_TEXTREL"))]), __ok, &V::N);
        let mut v_loads = c.list_of_if(c.iter(&v_ph.clone()), |c: &Ctx, __t: V| -> bool { let v_p = __t.clone(); c.tb(&V::Bool((c.eq(&c.get(&v_p.clone(), &V::I(0)), &V::I(1))))) }, |c: &Ctx, __t: V| -> V { let v_p = __t.clone(); v_p.clone() });
        let __ok = (c.tb(&c.call("bool", &[v_loads.clone()], &[]))) && ((c.eq(&c.get(&c.get(&v_loads.clone(), &V::I(0)), &V::I(2)), &V::I(0)))) && ((c.eq(&c.get(&c.get(&v_loads.clone(), &V::I(0)), &V::I(3)), &V::I(0)))) && ((c.eq(&c.get(&c.get(&v_loads.clone(), &V::I(0)), &V::I(1)), &V::I(4))));
        c.check(&c.join(&[V::S(c.fmt(&v_n.clone(), None)), V::S(String::from(" 第一个 LOAD 为只读且参与映射（由 elf_loader 单测保证）"))]), __ok, &V::N);
    }
    let mut v_b = c.get(&c.g("new"), &V::S(String::from("bin/zloader")));
    let __ok = ((c.eq(&c.get(&v_b.clone(), &V::I(4)), &V::I(2)))) && ((c.eq(&c.get(&c.call("struct.unpack_from", &[V::S(String::from("<H")), v_b.clone(), V::I(18)], &[]), &V::I(0)), &V::I(183))));
    c.check(&V::S(String::from("bin/zloader ELF64/AARCH64")), __ok, &V::N);
    let mut v_zl = c.get(&c.g("new"), &V::S(String::from("bin/zloader")));
    let __ok = (c.contains(&V::S(String::from("z-loader v0.6.5-139 · Pre-flight")), &v_zl.clone()));
    c.check(&V::S(String::from("Pre-flight 标头 v0.6.5-139")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("zloader companion start (v0.6.5-139")), &v_zl.clone()));
    c.check(&V::S(String::from("内置 companion 标头 v0.6.5-139")), __ok, &V::N);
    let __ok = (!c.contains(&V::S(String::from("bin/zl_companion")), &v_names.clone()));
    c.check(&V::S(String::from("成品包不再包含独立 bin/zl_companion")), __ok, &V::N);
    let __ok = (c.contains(&V::B(Vec::from(&b"late-inject-ss"[..])), &v_zl.clone()));
    c.check(&V::S(String::from("zloader 含 --late-inject-ss")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"custom ELF load ok (bypass system linker)"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so")))))) && ((c.contains(&V::B(Vec::from(&b"force system linker via anonymous memfd"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so")))))) && ((c.contains(&V::B(Vec::from(&b"strict private ELF load failed"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so")))))) && ((c.contains(&V::B(Vec::from(&b"unresolved undefined symbol"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so"))))));
    c.check(&V::S(String::from("liblsposed_loader 含默认私有/严格失败诊断日志")), __ok, &V::N);
    let __ok = (c.contains(&V::B(Vec::from(&b"MisalignedSegment"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so")))));
    c.check(&V::S(String::from("liblsposed_loader 含 MisalignedSegment 错误变体")), __ok, &V::N);
    let __ok = ((!c.contains(&V::B(Vec::from(&b"v0.1-beta10-r3"[..])), &v_zl.clone()))) && ((!c.contains(&V::B(Vec::from(&b"v0.1-beta10-r3"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so"))))));
    c.check(&V::S(String::from("v0.1-beta10-r3 版本串 0 残留")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"ZLB_BOOT_CFG"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so")))))) && ((c.contains(&V::B(Vec::from(&b"ZLB_BOOT_CFG"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader32.so"))))));
    c.check(&V::S(String::from("载荷导出 ZLB_BOOT_CFG（单批配置结构）")), __ok, &V::N);
    let __ok = (c.contains(&V::B(Vec::from(&b"boot cfg written"[..])), &v_zl.clone()));
    c.check(&V::S(String::from("loader 走单批写入（boot cfg written 文案存在）")), __ok, &V::N);
    let __ok = ((!c.contains(&V::B(Vec::from(&b"handle_sys_exit_setresuid_probe"[..])), &v_zl.clone()))) && ((!c.contains(&V::B(Vec::from(&b"probe_tp"[..])), &v_zl.clone()))) && ((!c.contains(&V::B(Vec::from(&b"tp_probe.log"[..])), &v_zl.clone()))) && ((!c.contains(&V::S(String::from("read_proc_uid")), &c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/monitor"))], &[]))));
    c.check(&V::S(String::from("v0.5.0 废弃 TraceProbe 链路已清理")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"handle_kretprobe_setresgid"[..])), &v_zl.clone()))) && ((c.contains(&V::B(Vec::from(&b"handle_fexit_setresgid"[..])), &v_zl.clone())));
    c.check(&V::S(String::from("eBPF 精准 setresgid 钩子仍在（kretprobe + fexit）")), __ok, &V::N);
    let __ok = c.all_of(c.iter(&V::L(vec![V::S(String::from("lib/liblsposed_loader.so")), V::S(String::from("lib/liblsposed_loader32.so"))])), |c: &Ctx, __t: V| -> bool { let v_n = __t.clone(); c.all_of(c.iter(&V::L(vec![V::B(Vec::from(&b"zlb_tp_specialize"[..])), V::B(Vec::from(&b"zlb_tp_after"[..]))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &c.get(&c.g("new"), &v_n.clone()))) }) });
    c.check(&V::S(String::from("载荷导出 zlb_tp_specialize / zlb_tp_after（tracepoint 注入入口）")), __ok, &V::N);
    let __ok = (c.contains(&V::B(Vec::from(&b"handle_sys_exit_setresuid\x00"[..])), &v_zl.clone()));
    c.check(&V::S(String::from("eBPF 内嵌正式 tracepoint 程序 handle_sys_exit_setresuid")), __ok, &V::N);
    let __ok = (c.contains(&V::B(Vec::from(&b"trigger_mode"[..])), &v_zl.clone()));
    c.check(&V::S(String::from("monitor 写实际档位 trigger_mode（WebUI 按它显示）")), __ok, &V::N);
    let __ok = (c.contains(&V::B(Vec::from(&b"use_uprobe.flag"[..])), &v_zl.clone()));
    c.check(&V::S(String::from("tracepoint 默认档 + use_uprobe.flag 回退开关")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"zloader_pid"[..])), &c.get(&c.g("new"), &V::S(String::from("bin/reload_zloader.sh")))))) && ((c.contains(&V::B(Vec::from(&b"RUNNING"[..])), &c.get(&c.g("new"), &V::S(String::from("bin/reload_zloader.sh")))))) && ((!c.contains(&V::B(Vec::from(&b"pgrep -af '[b]in/zloader' || echo \"NOT_RUNNING\""[..])), &c.get(&c.g("new"), &V::S(String::from("bin/reload_zloader.sh"))))));
    c.check(&V::S(String::from("reload_zloader.sh 优先 pidfile 判活（zloader_pid 函数 + RUNNING 输出）")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "WebUI 读 runtime_state 的 mode 显示档位").unwrap_or_else(|| ((c.contains(&V::B(Vec::from(&b"runtime_state"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"TM"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))));
    c.check(&V::S(String::from("WebUI 读 runtime_state 的 mode 显示档位")), __ok, &V::N);
    let __has_pair = c.contains(&V::B(Vec::from(&b"companion socketpair ready"[..])), &v_zl.clone());
    let __ok = (c.contains(&V::B(Vec::from(&b"boot cfg done"[..])), &v_zl.clone())) && (if c.variant == "debug" { __has_pair } else { !__has_pair });
    c.check(&V::S(String::from("tracepoint 档复用 companion 通道 + boot cfg 单批（同一套 broker 逻辑）")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"self-unload done"[..])), &v_zl.clone()))) && ((c.contains(&V::B(Vec::from(&b"no_self_unload.flag"[..])), &v_zl.clone())));
    c.check(&V::S(String::from("tracepoint 档外部 dlclose 自卸载 + 保留 no_self_unload.flag 开关")), __ok, &V::N);
    let __ok = (c.contains(&V::B(Vec::from(&b"system_server"[..])), &v_zl.clone()));
    c.check(&V::S(String::from("uid==1000 按 comm/cmdline 区分 system_server")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"JNIEnv"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so")))))) && ((c.contains(&V::B(Vec::from(&b"JNIEnv"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader32.so"))))));
    c.check(&V::S(String::from("载荷 tp_after 返回 i32（1 卸载/0 常驻）+ JNIEnv 空指针防护")), __ok, &V::N);
    let mut v_br_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("api/bridge/src/lib.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_lr_src = c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/loader"))], &[]);
    let __ok = ((c.contains(&V::S(String::from("fn env_from_vm")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("v1_2.GetEnv")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("v1_1.AttachCurrentThread")), &v_br_src.clone())));
    c.check(&V::S(String::from("attach_env 走 env_from_vm 强类型虚表（GetEnv 优先，EDETACHED 才 Attach）")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("let table = *env;")), &v_br_src.clone()));
    c.check(&V::S(String::from("new_jstring 用真实 JNIEnv* 调函数表（table = *env）")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("other_system_server_alive")), &v_lr_src.clone()));
    c.check(&V::S(String::from("uid==1000 扫描 /proc 补判 system_server")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"use_uprobe.flag"[..])), &v_zl.clone()))) && ((c.contains(&V::B(Vec::from(&b"/dev/.zloader/lsposed/use_uprobe.flag"[..])), &v_zl.clone()))) && ((c.contains(&V::B(Vec::from(&b"ZLOADER_VARDIR"[..])), &v_zl.clone())));
    c.check(&V::S(String::from("use_uprobe.flag 支持 ZLOADER_VARDIR 持久路径 + /dev 临时路径")), __ok, &V::N);
    let mut v_zy_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/zygote.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.contains(&V::S(String::from("SpecializeArgs::from(vals.as_mut_ptr());")), &v_br_src.clone()))) && ((!c.contains(&V::S(String::from("&mut vals[i] as *mut u64")), &v_br_src.clone())));
    c.check(&V::S(String::from("tp_specialize 传扁平值数组（无 slots 二级指针）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("pub fn from_with_sdk")), &v_zy_src.clone()))) && ((c.contains(&V::S(String::from("specialize_args_flat_layout_roundtrip")), &v_zy_src.clone())));
    c.check(&V::S(String::from("zygote 提供 from_with_sdk 与扁平布局回归单测")), __ok, &V::N);
    let mut v_br_code = c.m(&V::S(String::from("\n")), "join", &[c.list_of_if(c.iter(&c.m(&v_br_src.clone(), "splitlines", &[], &[])), |c: &Ctx, __t: V| -> bool { let v_l = __t.clone(); c.tb(&V::Bool(!(c.tb(&c.m(&c.m(&v_l.clone(), "lstrip", &[], &[]), "startswith", &[V::S(String::from("//"))], &[]))))) }, |c: &Ctx, __t: V| -> V { let v_l = __t.clone(); v_l.clone() })], &[]);
    let __ok = ((!c.contains(&V::S(String::from("vtbl.add(")), &v_br_code.clone()))) && ((c.contains(&V::S(String::from("v1_2.GetEnv")), &v_br_code.clone())));
    c.check(&V::S(String::from("bridge 禁用手算 vtbl.add 下标（注释外 0 命中）")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("jni_invoke_interface_offsets_lock_strong_typed")), &v_zy_src.clone()));
    c.check(&V::S(String::from("JNIInvokeInterface 偏移回归单测存在")), __ok, &V::N);
    let mut v_st_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/stack.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((!c.contains(&V::S(String::from("fn elf64_find_symbol")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("fn spec_range")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("symbols::resolve_vaddr_and_size")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("_ZN12_GLOBAL__N_116SpecializeCommonE")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("/system/lib64/libandroid_runtime.so")), &v_lr_src.clone()))) && ((!c.contains(&V::S(String::from("uprobe_register")), &v_lr_src.clone())));
    c.check(&V::S(String::from("Build8：符号解析走 symbols::resolve_vaddr_and_size（含 .gnu_debugdata）")), __ok, &V::N);
    let mut v_sy_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/symbols.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.contains(&V::S(String::from("pub fn resolve_vaddr_and_size")), &v_sy_src.clone()))) && ((c.contains(&V::S(String::from(".gnu_debugdata")), &v_sy_src.clone()))) && ((c.contains(&V::S(String::from("xz_decompress")), &v_sy_src.clone()))) && ((c.contains(&V::S(String::from("symbol.address() as usize")), &v_sy_src.clone()))) && ((c.contains(&V::S(String::from("symbol.size() as usize")), &v_sy_src.clone())));
    c.check(&V::S(String::from("Build8：symbols.rs 复用 .dynsym → .symtab → .gnu_debugdata 解压链并返回虚拟地址")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("static SPEC: OnceLock<Option<(usize, usize)>>")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("0x2000")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("get_or_init")), &v_lr_src.clone())));
    c.check(&V::S(String::from("Build8：spec_range 用 OnceLock 缓存 + size==0 按 0x2000 兜底")), __ok, &V::N);
    let __ok = (c.contains(&c.m(&V::S(String::from("SpecializeCommon 符号命中")), "encode", &[], &[]), &v_zl.clone()));
    c.check(&V::S(String::from("Build8：符号命中日志在二进制里")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn is_exec_addr")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("fn module_base")), &v_lr_src.clone())));
    c.check(&V::S(String::from("Build7：无 libandroid_runtime.so 写盘/CoW（代码区无 poke 到 spec 区间）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("pub fn walk_spec_lr")), &v_st_src.clone()))) && ((c.contains(&V::S(String::from("leaf_lr_inside_spec_uses_x29")), &v_st_src.clone()))) && ((c.contains(&V::S(String::from("nested_one_frame_walks_to_parent")), &v_st_src.clone()))) && ((c.contains(&V::S(String::from("rejects_unaligned_out_of_range_and_cycle")), &v_st_src.clone()))) && ((c.contains(&V::S(String::from("rejects_orig_lr_still_inside_spec")), &v_st_src.clone())));
    c.check(&V::S(String::from("Build7：FP 链定位抽到 common/stack.rs 且有 3 类场景单测")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("use common::stack::")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("walk_spec_lr_bounded")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("if !armed {")), &v_lr_src.clone())));
    c.check(&V::S(String::from("Build7：loader 复用 common 帧链逻辑（bounded walk，不再手写帧链）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn arm_trampoline")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("tracee.poke(lr_slot, target as u64)")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("ZLB_TRAMPOLINE")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("sign_lr(wrapper, library, tramp, pac, entry_sp)")), &v_lr_src.clone())));
    c.check(&V::S(String::from("Build7：post 走 SpecializeCommon 栈 LR → ZLB_TRAMPOLINE（仅兜底同步 post）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn detect_pac_at")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("common::platform::detect_pac(&words)")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("read_entry_words(tracee, start, 4)")), &v_lr_src.clone())));
    c.check(&V::S(String::from("Build7：PAC 形态首指令探测（paciasp/pacibsp）")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"tp: spec frame"[..])), &v_zl.clone()))) && ((c.contains(&V::B(Vec::from(&b"trampoline armed"[..])), &v_zl.clone()))) && ((c.contains(&c.m(&V::S(String::from("退回同步 post")), "encode", &[], &[]), &v_zl.clone()))) && ((c.contains(&c.m(&V::S(String::from("x29 链未命中")), "encode", &[], &[]), &v_zl.clone())));
    c.check(&V::S(String::from("Build7：spec 帧日志 + 兜底告警文案在二进制里")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("boot_guard.cnt")), &v_cz.clone()))) && ((c.contains(&V::S(String::from("boot_guard.tripped")), &v_cz.clone()))) && ((c.contains(&V::S(String::from("$VAR_DIR/trying")), &v_cz.clone())));
    c.check(&V::S(String::from("Build9：customize.sh 重置旧的 boot_guard / trying 保护状态")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("mod setcontext_hook")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("selinux_android_setcontext")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("hook_setcontext")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("fn should_defer_to_setcontext_hook")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("uid < 10000 || uid == 2000")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("selinux_ctx_is_zygote")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("fn write_ptr")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("fn find_got_cb")), &v_br_src.clone())));
    c.check(&V::S(String::from("Build9/13：系统 uid 走 selinux_android_setcontext 一次性 GOT 拦截（仅 64 位安装）")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("回退同步 pre")), &v_br_src.clone()));
    c.check(&V::S(String::from("Build9：拦截失败回退原同步 pre 路径")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let _ = write_ptr(slot, orig);")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("GetStringUTFChars")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("com.android.shell")), &v_br_src.clone())));
    c.check(&V::S(String::from("Build9：钩子还原 GOT + 改写/恢复 pkgname + 读回模块 jstring")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"setcontext hook armed"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so")))))) && ((c.contains(&V::B(Vec::from(&b"selinux_android_setcontext"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so")))))) && ((c.contains(&V::B(Vec::from(&b"tp: setcontext"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so"))))));
    c.check(&V::S(String::from("Build9/13：setcontext 钩子日志与符号名进入载荷二进制")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn new_empty_int_array(env: *mut jni_sys::JNIEnv) -> jni_sys::jintArray")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("NewIntArray)(env, 0)")), &v_br_src.clone())));
    c.check(&V::S(String::from("Build10：gids 槽填真实空 int[]（new_empty_int_array + NewIntArray(env, 0)）")), __ok, &V::N);
    let __ok = (((c.contains(&V::S(String::from("let gids = new_empty_int_array(env);")), &v_br_src.clone()))) || ((c.contains(&V::S(String::from("let gids = new_int_array_from(env, &current_process_groups());")), &v_br_src.clone())))) && ((c.contains(&V::S(String::from("vals[3] = gids as u64;")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("flat[tbl[3]] = gids as u32;")), &v_br_src.clone()))) && ((c.ge(&c.m(&v_br_src.clone(), "count", &[V::S(String::from("new_empty_int_array(env)"))], &[]), &V::I(1))));
    c.check(&V::S(String::from("Build10：常规 64/32 位与 uid2000 钩子三处都填 vals[3]/flat[tbl[3]]")), __ok, &V::N);
    let mut v_zy_tests = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/zygote.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.contains(&V::S(String::from("fn package_of_uid(uid: u32) -> Option<(String, String, String)>")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("data.starts_with('/')")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("se.starts_with('@')")), &v_lr_src.clone())));
    c.check(&V::S(String::from("Build11：packages.list 解析 pkg/dataDir/seInfo（@null 与空值回退）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("-> (String, String, String, bool)")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("seinfo_addr")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("seinfo_c.as_bytes_with_nul()")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("seinfo_addr as u64")), &v_lr_src.clone())));
    c.check(&V::S(String::from("Build11：resolve_tp_target 四元组 + seinfo 写进目标栈并作为第 6 个实参")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("seinfo: *const std::ffi::c_char,")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("vals[10] = se as u64;")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("vals[14] = iset as u64;")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("flat[tbl[f_se]] = se as u32;")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("flat[tbl[f_iset]] = iset as u32;")), &v_br_src.clone())));
    c.check(&V::S(String::from("Build11：桥接 zlb_tp_specialize 收 se_info，64/32 位都填 se_info 与 instruction_set")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"arm64"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so")))))) && ((c.contains(&V::B(Vec::from(&b"arm"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader32.so")))))) && ((c.contains(&V::S(String::from("new_jstring(env, b\"arm64\\0\"")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("new_jstring(env, b\"arm\\0\"")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("vals[14] = iset as u64;")), &v_br_src.clone())));
    c.check(&V::S(String::from("Build11：instruction_set 按位宽填 arm64 / arm，uid2000 钩子口径一致")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("se_info_and_instruction_set_offsets_are_stable")), &v_zy_tests.clone()));
    c.check(&V::S(String::from("Build11：se_info/instruction_set 槽位偏移单测存在")), __ok, &V::N);
    let mut v_web = c.m(&c.get(&c.g("new"), &V::S(String::from("webroot/index.html"))), "decode", &[], &[]);
    let mut v__tpl_web = c.open_read(&[c.call("os.path.join", &[c.g("WEB_SRC"), V::S(String::from("index.template.html"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.2.6 D：WebUI 三区底栏（概览/模块/设置）").unwrap_or_else(|| (c.all_of(c.iter(&V::L(vec![V::S(String::from("home")), V::S(String::from("modules")), V::S(String::from("settings"))])), |c: &Ctx, __t: V| -> bool { let v_i = __t.clone(); (c.contains(&c.join(&[V::S(String::from("id=\"view-")), V::S(c.fmt(&v_i.clone(), None)), V::S(String::from("\""))]), &v_web.clone())) })) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("home")), V::S(String::from("modules")), V::S(String::from("settings"))])), |c: &Ctx, __t: V| -> bool { let v_i = __t.clone(); (c.contains(&c.join(&[V::S(String::from("data-tab=\"")), V::S(c.fmt(&v_i.clone(), None)), V::S(String::from("\""))]), &v_web.clone())) })) && ((!c.contains(&V::S(String::from("data-tab=\"scope\"")), &v_web.clone()))) && ((c.contains(&V::S(String::from("tabbar")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.2.6 D：WebUI 三区底栏（概览/模块/设置）")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.2.6 D：WebUI 四语言词典齐备，纯 LF 无外链 CDN").unwrap_or_else(|| (c.all_of(c.iter(&V::L(vec![V::S(String::from("zh-CN")), V::S(String::from("zh-TW")), V::S(String::from("en")), V::S(String::from("ja"))])), |c: &Ctx, __t: V| -> bool { let v_k = __t.clone(); (c.contains(&c.join(&[V::S(String::from("\"")), V::S(c.fmt(&v_k.clone(), None)), V::S(String::from("\""))]), &v_web.clone())) })) && ((c.contains(&V::S(String::from("I18N")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("cdn")), &c.m(&v_web.clone(), "lower", &[], &[])))) && ((!c.contains(&V::S(String::from("\r")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.2.6 D：WebUI 四语言词典齐备，纯 LF 无外链 CDN")), __ok, &V::N);
    let mut v_ebpf_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/ebpf/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_formal = c.get(&c.m(&c.get(&c.m(&v_ebpf_src.clone(), "split", &[V::S(String::from("pub fn handle_sys_exit_setresuid(ctx: TracePointContext)")), V::I(1)], &[]), &V::I(1)), "split", &[V::S(String::from("/// v0.2.0（任务 1 只读探针）")), V::I(1)], &[]), &V::I(0));
    let __ok = ((c.contains(&V::S(String::from("setresgid: arm64 149")), &v_formal.clone()))) && ((c.contains(&V::S(String::from("210")), &v_formal.clone()))) && ((c.contains(&V::S(String::from("arch_select!(119, 149)")), &v_formal.clone()))) && ((!c.contains(&V::S(String::from("setresuid: arm64 147")), &v_formal.clone())));
    c.check(&V::S(String::from("Build12：正式档改停 setresgid（arm64 149 / arm32 210 / x86_64 119）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("(ug >> 32) as i32")), &v_formal.clone()))) && ((c.contains(&V::S(String::from("cur_uid != 0 || gid <= 0")), &v_formal.clone()))) && ((c.contains(&V::S(String::from("gid | UID_KEY_TAG")), &v_formal.clone()))) && ((c.contains(&V::S(String::from("RequireInjectTp(pid, gid)")), &v_formal.clone())));
    c.check(&V::S(String::from("Build12：高 32 位取 gid、低 32 位校验 uid==0，查表/上报都用 gid")), __ok, &V::N);
    let mut v_lsp_src = c.call("read_merged", &[V::S(String::from("lib.rs")), V::S(String::from("engine.rs"))], &[]);
    let mut v_stack_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/stack.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.ge(&c.m(&v_lsp_src.clone(), "count", &[V::S(String::from("seal_and_cleanup(lock);"))], &[]), &V::I(2)))) && ((c.lt(&c.m(&v_lsp_src.clone(), "index", &[V::S(String::from("seal_and_cleanup(lock);"))], &[]), &c.m(&v_lsp_src.clone(), "index", &[V::S(String::from("if can_unload"))], &[])))) && ((!c.contains(&V::S(String::from("if child_zygote")), &v_lsp_src.clone()))) && ((!c.contains(&V::S(String::from("is_child_zygote_selinux")), &v_lsp_src.clone()))) && ((!c.contains(&V::S(String::from("force_dlclose")), &v_lsp_src.clone())));
    c.check(&V::S(String::from("p14-fd：after_specialize 两条路径（早退/正常）都封口并关模板 fd")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("companion fd {} closed (trampoline)")), &v_br_src.clone()));
    c.check(&V::S(String::from("p10-fd：bridge trampoline 兜底关 fd")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("pub fn addr_in_range")), &v_stack_src.clone()))) && ((c.contains(&V::S(String::from("addr_in_range_handles_pac_tbi_and_edges")), &v_stack_src.clone())));
    c.check(&V::S(String::from("p10-fd：addr_in_range 覆盖 PAC/TBI 掩码与边界单测")), __ok, &V::N);
    let mut v_dlfcn_src = c.call("read_merged", &[V::S(String::from("dlfcn.rs")), V::S(String::from("lib.rs"))], &[]);
    let mut v_api_src = c.call("read_merged", &[V::S(String::from("api.rs"))], &[]);
    let __ok = ((!c.contains(&V::S(String::from("std::mem::forget(owned_memfd)")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("drop(owned_memfd);")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("memfd_is_closed_immediately_after_drop")), &v_dlfcn_src.clone())));
    c.check(&V::S(String::from("p12-fd：dlfcn 成功路径立即 drop memfd，0 处 std::mem::forget")), __ok, &V::N);
    let mut v_force_hits = V::L(vec![]);
    for __it3 in c.iter(&V::L(vec![c.g("HOST_SRC"), c.g("CORE_SRC")])) {
    let mut v_lsp_src_dir = __it3.clone();
        for __it4 in c.iter(&c.call("os.walk", &[v_lsp_src_dir.clone()], &[])) {
        let __u5 = c.unpack(&__it4);
            let mut v_dp = __u5[0].clone();
            let mut v__ = __u5[1].clone();
            let mut v_fs = __u5[2].clone();
            for __it6 in c.iter(&v_fs.clone()) {
            let mut v_name = __it6.clone();
                let mut v_path = c.call("os.path.join", &[v_dp.clone(), v_name.clone()], &[]);
                let mut v_text = c.open_read_best_effort(&v_path);
                if (c.contains(&V::S(String::from("force_dlclose")), &v_text.clone())) {
                    push(&mut v_force_hits, c.call("os.path.relpath", &[v_path.clone(), c.g("RUST")], &[]));
                }
            }
        }
    }
    let __ok = !(c.tb(&v_force_hits.clone()));
    c.check(&V::S(String::from("p14-fd：lsposed-loader/src 0 处 force_dlclose")), __ok, &V::N);
    let __ok = c.all_of(c.iter(&V::L(vec![V::S(String::from("bin/zloader")), V::S(String::from("lib/liblsposed_loader.so")), V::S(String::from("lib/liblsposed_loader32.so"))])), |c: &Ctx, __t: V| -> bool { let v_n = __t.clone(); (!c.contains(&V::B(Vec::from(&b"force_dlclose"[..])), &c.get(&c.g("new"), &v_n.clone()))) });
    c.check(&V::S(String::from("p14-fd：成品二进制 0 处 force_dlclose")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn should_defer_to_setcontext_hook")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("uid < 10000 || uid == 2000")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("selinux_ctx_is_zygote")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("if setcontext_hook::arm(uid, gid, datadir)")), &v_br_src.clone())));
    c.check(&V::S(String::from("Build13：uid<10000 系统/共享 UID 延迟到 setcontext 取真实包名（普通 App 仍同步 pre）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn datadir_for_pkg")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("and_then(datadir_for_pkg)")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("CTX_DATADIR")), &v_br_src.clone())));
    c.check(&V::S(String::from("Build13：datadir 按真实 pkgname 查 packages.list 第 4 列，查不到回退 CTX_DATADIR")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn should_force_shell_pkg")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("target_uid == 2000")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("com.android.shell")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("TARGET_UID = uid;")), &v_br_src.clone()))) && ((c.contains(&V::B(Vec::from(&b"tp: setcontext uid="[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so"))))));
    c.check(&V::S(String::from("Build13：仅 uid==2000 回落 com.android.shell，其余系统 uid 原样透传")), __ok, &V::N);
    let mut v_mon = c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/monitor"))], &[]);
    let mut v_sa = c.m(&c.get(&c.g("new"), &V::S(String::from("start_standalone.sh"))), "decode", &[], &[]);
    let mut v_zc = c.call("read_src_tree", &[V::S(String::from("companion/src"))], &[]);
    let mut v_build_py = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("xbuild/src/build.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_build_sh = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("scripts/build_linux.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.contains(&V::S(String::from("fn start_tracepoint_engine")), &v_mon.clone()))) && ((c.contains(&V::S(String::from("fallback_reason = Some(reason)")), &v_mon.clone()))) && ((c.contains(&V::S(String::from("回退 uprobe 加载失败")), &v_mon.clone()))) && ((c.contains(&V::S(String::from("回退 uprobe attach 失败")), &v_mon.clone()))) && ((c.contains(&V::B(Vec::from(&b"uprobe_fallback"[..])), &v_zl.clone()))) && ((c.contains(&c.m(&V::S(String::from("自动回退 uprobe")), "encode", &[], &[]), &v_zl.clone())));
    c.check(&V::S(String::from("Build14：tracepoint 启动失败自动回退 uprobe（load/attach 失败均捕获）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("tracepoint 档：跳过 uprobe load/attach")), &v_mon.clone()))) && ((c.contains(&V::S(String::from("fn load_uprobe")), &v_mon.clone()))) && ((c.contains(&V::S(String::from("match load_uprobe(&mut ebpf)")), &v_mon.clone()))) && ((c.contains(&V::S(String::from("if !uprobe_active")), &v_mon.clone())));
    c.check(&V::S(String::from("Build14：uprobe 延迟加载（仅强制/手动档或回退时 load）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("\"uprobe_fallback\"")), &v_mon.clone()))) && ((c.contains(&V::S(String::from("fallback_reason")), &v_mon.clone()))) && ((c.contains(&V::B(Vec::from(&b"/fallback_reason"[..])), &v_zl.clone())));
    c.check(&V::S(String::from("Build14：trigger_mode 写 uprobe / uprobe_fallback / tracepoint，并落盘 fallback_reason")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("perf-channel")), &v_build_py.clone()))) && ((c.contains(&V::S(String::from("zloader-ebpf-perf")), &v_build_py.clone()))) && ((c.contains(&V::S(String::from("perf-channel")), &v_build_sh.clone()))) && ((c.contains(&V::S(String::from("zloader-ebpf-perf")), &v_build_sh.clone()))) && ((c.contains(&V::B(Vec::from(&b"PerfEventArray"[..])), &v_zl.clone()))) && ((c.contains(&V::B(Vec::from(&b"event channel backend"[..])), &v_zl.clone())));
    c.check(&V::S(String::from("Build14：RingBuf→PerfEventArray 双字节码（xbuild/build_linux 均产两份）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("spawn_perf_consumers")), &v_mon.clone()))) && ((c.contains(&V::S(String::from("read_events")), &v_mon.clone()))) && ((c.contains(&V::S(String::from("AsyncPerfEventArray")), &v_mon.clone()))) && ((!c.contains(&V::S(String::from("RingBuf::try_from(channel).unwrap()")), &v_mon.clone())));
    c.check(&V::S(String::from("Build14：PerfEventArray 消费不再 unwrap（AsyncPerfEventArray + mpsc 汇总）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("ksud apd magiskpolicy supolicy")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("apd)")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("/data/adb/ap/bin/apd")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("\"$2\" policy apply")), &v_common_txt.clone())));
    c.check(&V::S(String::from("Build14：APatch apd 探测与热策略（ksud → apd → magiskpolicy → supolicy）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("export ZLOADER_VARDIR=\"$VARDIR\"")), &v_sa.clone()))) && ((c.contains(&V::S(String::from("fn vardir()")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("broker_sock_path()")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("allow_list_path()")), &v_zc.clone())));
    c.check(&V::S(String::from("Build14：ZLOADER_VARDIR 全链路（standalone 导出 + companion 读环境）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("MIRROR_DIR=\"$VARDIR/mirror\"")), &v_sa.clone()))) && ((c.contains(&V::S(String::from("tmpfs mirror unavailable")), &v_sa.clone())));
    c.check(&V::S(String::from("Build14：镜像目录不可写回退 $VARDIR/mirror")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("VECTOR_VARDIR=\"$VARDIR/vector_zd\"")), &v_sa.clone()))) && ((c.contains(&V::S(String::from("_ZD_VV_EXPLICIT")), &v_sa.clone())));
    c.check(&V::S(String::from("Build14：临时 Root 自适应 VECTOR_VARDIR")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("unset LD_LIBRARY_PATH LD_PRELOAD")), &v_sa.clone()));
    c.check(&V::S(String::from("Build14：清理 LD_LIBRARY_PATH / LD_PRELOAD + 重置 PATH")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("基于 eBPF 的 Zygote 进程注入框架")), &c.m(&c.get(&c.g("new"), &V::S(String::from("module.prop"))), "decode", &[], &[])))) && ((!c.contains(&V::S(String::from("Zygisk API v4/v5 injection runtime")), &c.m(&c.get(&c.g("new"), &V::S(String::from("module.prop"))), "decode", &[], &[])))) && ((!c.contains(&V::S(String::from("Zygisk API v4/v5 runtime")), &c.m(&c.get(&c.g("new"), &V::S(String::from("service.sh"))), "decode", &[], &[]))));
    c.check(&V::S(String::from("Build14：module.prop 定位为 eBPF Zygote 注入框架（0 Zygisk API v4/v5 文案）")), __ok, &V::N);
    let mut v_zs = c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/sync_scope.rs"))], &[]);
    let __ok = ((c.contains(&V::S(String::from("fn enabled_module_list_candidates")), &v_mon.clone()))) && ((c.contains(&V::S(String::from("format!(\"{}/enabled_modules.list\", state_dir())")), &v_mon.clone()))) && ((c.contains(&V::S(String::from("/debug_ramdisk/zloader-lsposed/enabled_modules.list")), &v_mon.clone())));
    c.check(&V::S(String::from("Build14尾项：enabled_module_ids 候选以 state_dir() 打头")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("pre_tp_errors")), &v_mon.clone()))) && ((c.contains(&V::S(String::from("前置 tracepoint 挂载不完整")), &v_mon.clone()))) && ((!c.contains(&V::S(String::from("attach_tracepoint(&mut ebpf, category, name)?")), &v_mon.clone())));
    c.check(&V::S(String::from("Build14尾项：前置 tracepoint 挂载失败不中断（pre_tp_errors 统一归因）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn vardir()")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("fn runtime_list()")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("format!(\"{}/allow.list\", vardir())")), &v_zs.clone()))) && ((c.contains(&V::B(Vec::from(&b"ZLOADER_VARDIR"[..])), &c.get(&c.g("new"), &V::S(String::from("bin/zloader"))))));
    c.check(&V::S(String::from("Build14尾项：zl_scope_sync 运行白名单跟随 ZLOADER_VARDIR")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("\"com.android.shell\" => \"uid:2000\".to_string()")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("com_android_shell_maps_to_uid2000")), &v_zs.clone())));
    c.check(&V::S(String::from("v0.3.0 终版：zl_scope_sync 映射 com.android.shell -> uid:2000")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn compose_synced(raw: &[String], deny: &[String])")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("vector_sync_only_contains_raw_scopes_and_deny_filters_them")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("read_deny_entries")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("common::scope::apply_deny_list")), &v_zs.clone()))) && ((!c.contains(&V::S(String::from("external_scope_targets")), &v_zs.clone()))) && ((!c.contains(&V::S(String::from("manual_set.contains(\"uid:2000\")")), &v_zs.clone())));
    c.check(&V::S(String::from("v0.3.0 decouple：zl_scope_sync 自动区块只收 raw 且 deny 仍生效")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("ENGINE_MODE:")), &v_sa.clone()))) && ((c.contains(&V::S(String::from("FALLBACK_REASON:")), &v_sa.clone()))) && ((c.contains(&V::S(String::from("\"$VARDIR/mirror/use_system_linker.flag\"")), &v_sa.clone()))) && ((c.contains(&V::S(String::from("/debug_ramdisk/zloader-lsposed/use_system_linker.flag")), &v_sa.clone())));
    c.check(&V::S(String::from("Build14尾项：cmd_status 输出 ENGINE_MODE / FALLBACK_REASON + mirror 标记探测")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("VARDIR=\"$_zd_caller_var\"")), &c.m(&c.get(&c.g("new"), &V::S(String::from("bin/env_detect.sh"))), "decode", &[], &[])));
    c.check(&V::S(String::from("Build14：env_detect 调用方 VARDIR 优先于外部 ZLOADER_VARDIR")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("trigger_mode")), &c.m(&c.get(&c.g("new"), &V::S(String::from("service.sh"))), "decode", &[], &[])))) && ((c.contains(&V::S(String::from("uprobe_fallback")), &c.m(&c.get(&c.g("new"), &V::S(String::from("service.sh"))), "decode", &[], &[]))));
    c.check(&V::S(String::from("Build14：service.sh 动态描述读取 trigger_mode（含 uprobe_fallback）")), __ok, &V::N);
    let mut v_elf_src = c.call("read_src_tree", &[V::S(String::from("crates/zld-zygisk-core/src/elf_loader"))], &[]);
    let mut v__elf_root = c.call("os.path.join", &[c.g("RUST"), V::S(String::from("crates/zld-zygisk-core/src/elf_loader"))], &[]);
    let mut v_elf_prod = c.m(&V::S(String::from("\n")), "join", &[c.flat_map(c.iter(&c.call("sorted", &[c.call("os.walk", &[v__elf_root.clone()], &[])], &[])), |c: &Ctx, __t: V| -> V { let __u7 = c.unpack(&__t); let v_dp = __u7[0].clone(); let v__ = __u7[1].clone(); let v_fs = __u7[2].clone(); c.list_of_if(c.iter(&c.call("sorted", &[v_fs.clone()], &[])), |c: &Ctx, __t: V| -> bool { let v_fn_ = __t.clone(); c.tb(&V::Bool((c.tb(&c.m(&v_fn_.clone(), "endswith", &[V::S(String::from(".rs"))], &[]))) && ((!c.contains(&V::S(String::from("/tests")), &v_dp.clone()))))) }, |c: &Ctx, __t: V| -> V { let v_fn_ = __t.clone(); c.open_read(&[c.call("os.path.join", &[v_dp.clone(), v_fn_.clone()], &[])], &[("encoding", V::S(String::from("utf-8")))]) }) })], &[]);
    let mut v_versioned_block = c.get(&c.m(&c.get(&c.m(&v_elf_prod.clone(), "split", &[V::S(String::from("unsafe fn versioned_dlsym(")), V::I(1)], &[]), &V::I(1)), "split", &[V::S(String::from("// 加载句柄")), V::I(1)], &[]), &V::I(0));
    let mut v_ldr_src = c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/loader"))], &[]);
    let mut v_lib_src = c.call("read_merged", &[V::S(String::from("lib.rs")), V::S(String::from("engine.rs"))], &[]);
    let mut v_dlfcn_src = c.call("read_merged", &[V::S(String::from("dlfcn.rs")), V::S(String::from("lib.rs"))], &[]);
    let mut v_abi_src = c.call("read_merged", &[V::S(String::from("abi.rs"))], &[]);
    let __ok = ((c.contains(&V::S(String::from("DT_RELR: i64 = 36")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("DT_ANDROID_RELA")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("fn decode_sleb128")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("APS2")), &v_elf_src.clone())));
    c.check(&V::S(String::from("v0.2.2：elf_loader 补 DT_RELR / DT_ANDROID_REL[A] / SLEB128")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("return Err(ElfLoadError::UnsupportedTls")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("out.tls = Some(seg)")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("TLS_DESC")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("tlsdesc_resolver")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("private_tls_get_addr")), &v_elf_src.clone())));
    c.check(&V::S(String::from("v0.2.2：PT_TLS 不再拒绝（静态/动态 TLS + TLSDESC + DTPMOD/DTPREL/TPREL）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("static PRIVATE_MODULES")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("fn private_dl_iterate_phdr")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("fn private_cxa_atexit")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("fn finalize_module_range")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("fn system_dl_iterate_phdr")), &v_elf_src.clone())));
    c.check(&V::S(String::from("v0.2.2：私有模块表 + dl_iterate_phdr / __cxa_atexit 隔离")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn can_file_back_exec_segment")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn create_sealed_exec_memfd")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("::common::memfd::MEMFD_NAME_C")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("drop(exec_memfd);")), &v_elf_prod.clone()))) && ((!c.contains(&V::S(String::from("forget(exec_memfd)")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("file_backed_exec_starts.contains(&start)")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("v0.2.2 阶段二：独立 PF_X 段用密封空名 memfd 文件背书，非匿名可执行")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn remote_elf_load")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("use_elf_loader_enabled")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("default loader path: private ELF loader")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("use_system_linker.flag enabled, using standard linker")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("ZLOADER_USE_ELF_LOADER")), &v_ldr_src.clone()))) && ((c.lt(&c.m(&v_ldr_src.clone(), "index", &[V::S(String::from("use_elf_loader_enabled()"))], &[]), &c.m(&v_ldr_src.clone(), "index", &[V::S(String::from("remote_dlopen_memfd(wrapper, bridge)"))], &[])))) && ((c.contains(&V::S(String::from("fallback to standard linker")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.2.6：私有 ELF 装载为默认，use_system_linker.flag 明确回退")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("libc::MAP_PRIVATE | libc::MAP_ANONYMOUS")), &v_ldr_src.clone()))) && (((c.contains(&V::S(String::from("1027")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("23 /* R_ARM_RELATIVE */")), &v_ldr_src.clone())))) && ((c.contains(&V::S(String::from("process_vm_writev")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("mprotect")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.2.2：远程装载全程 mmap 匿名 + 私有重定位 + 权限收口")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("MEMFD_MAPS_PREFIX")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("private_state")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("handshake")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("ZLB_TRAMPOLINE")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.2.2：maps 自检改为私有模块表 + 回调握手（0 MEMFD_MAPS_PREFIX 计数）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("zlb_private_cxa_atexit")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("zlb_private_dl_iterate_phdr")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("zlb_register_bootstrap_module")), &v_elf_src.clone()))) && ((c.contains(&V::B(Vec::from(&b"zlb_private_cxa_atexit"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so")))))) && ((c.contains(&V::B(Vec::from(&b"zlb_register_bootstrap_module"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so"))))));
    c.check(&V::S(String::from("v0.2.2：bridge 自身 cxa/phdr 导入指向自身私有实现（导出符号存在）")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("open_as_memfd")), &v_lib_src.clone()))) && ((!c.contains(&V::S(String::from("memfd_load::open_as_memfd")), &v_lib_src.clone())));
    c.check(&V::S(String::from("v0.2.2：open_payload 不再走 memfd")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("APS2_GROUPED_BY_INFO")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("APS2_GROUPED_BY_OFFSET_DELTA")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("APS2_GROUPED_BY_ADDEND")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("APS2_GROUP_HAS_ADDEND")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("num_relocs - done")), &v_elf_src.clone()))) && ((!c.contains(&V::S(String::from("let count = decode_sleb128")), &v_elf_src.clone())));
    c.check(&V::S(String::from("v0.2.2 审计尾项：APS2 标准分组头（总数/组大小/四个标志位）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("zlb_tlsdesc_resolver_trampoline")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("stp     q0, q1")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("stp     x1, x2")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("bl      zlb_tlsdesc_resolver_body")), &v_elf_src.clone())));
    c.check(&V::S(String::from("v0.2.2 审计尾项：TLSDESC 汇编垫片保存通用/向量寄存器并直接调用")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("crate::monitor::state_dir()")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("/debug_ramdisk/zloader-lsposed/use_system_linker.flag")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("/data/adb/modules/zloader_core/use_system_linker.flag")), &v_ldr_src.clone()))) && ((!c.contains(&V::S(String::from("/data/adb/modules/zloader/use_system_linker.flag")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.2.2 审计尾项：调试开关探测对齐 state_dir / zloader_core")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn parse_maps_libs")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("fields[1] != \"00000000\"")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("fields[4..].join(\" \")")), &v_elf_src.clone())));
    c.check(&V::S(String::from("v0.2.2 紧急修复：maps 纯函数解析，offset 取 fields[1]")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("RTLD_DEFAULT")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("dl_iterate_phdr\\0")), &v_elf_src.clone())));
    c.check(&V::S(String::from("v0.2.2 紧急修复：dl_iterate_phdr 增加 RTLD_DEFAULT 兜底")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("force system linker via anonymous memfd")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("strict private ELF load failed, system fallback refused")), &v_dlfcn_src.clone()) && c.contains(&V::S(String::from("fallback_to_system_linker_by_policy")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("select_dlopen_strategy")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("copy_to_memfd")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("SYS_memfd_create")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("drop(owned_memfd)")), &v_dlfcn_src.clone()))) && ((c.eq(&c.m(&v_dlfcn_src.clone(), "count", &[V::S(String::from("drop(owned_memfd);"))], &[]), &V::I(2)))) && ((!c.contains(&V::S(String::from("forget(owned_memfd)")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("trace_api_err")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("pub(crate) fn trace_api_err")), &v_abi_src.clone())));
    c.check(&V::S(String::from("v0.2.2 收口：dlfcn 默认私有 ELF 加载，失败安全回退匿名 memfd + drop(memfd)")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("for i in 0..sym_count")), &v_elf_prod.clone()))) && ((!c.contains(&V::S(String::from("if symbols.is_empty()")), &v_elf_prod.clone()))) && ((!c.contains(&V::S(String::from("if let Some(h) = parsed.gnu_hash")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("v0.2.2 软重启：导出符号复用已加 bias 的 sym_count，不再解引用相对 gnu_hash")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("!fields[0].starts_with('r')")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("!path.ends_with(\".so\")")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("v0.2.2 软重启：maps 只收可读且以 .so 结尾的映射")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("sym_type: info & 0x0f")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("s.sym_type == 10")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn min_load_vaddr")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn ifunc_addr")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::AT_HWCAP")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("v0.2.2 软重启：STT_GNU_IFUNC 走 dlsym / resolver，external 用 min_load_vaddr 算 bias")), __ok, &V::N);
    let mut v_sym_addr_block = c.get(&c.m(&c.get(&c.m(&v_elf_prod.clone(), "split", &[V::S(String::from("unsafe fn sym_addr(")), V::I(1)], &[]), &V::I(1)), "split", &[V::S(String::from("// --- 私有模块表登记")), V::I(1)], &[]), &V::I(0));
    let __ok = ((c.contains(&V::S(String::from("private_symbol(&name)")), &v_sym_addr_block.clone()))) && ((c.contains(&V::S(String::from("versioned_dlsym(soname, &name, required_ver, libs)")), &v_sym_addr_block.clone()))) && ((c.contains(&V::S(String::from("libc::dlsym(libc::RTLD_DEFAULT")), &v_sym_addr_block.clone()))) && ((c.lt(&c.m(&v_sym_addr_block.clone(), "index", &[V::S(String::from("private_symbol(&name)"))], &[]), &c.m(&v_sym_addr_block.clone(), "index", &[V::S(String::from("versioned_dlsym(soname, &name, required_ver, libs)"))], &[])))) && ((c.lt(&c.m(&v_sym_addr_block.clone(), "index", &[V::S(String::from("versioned_dlsym(soname, &name, required_ver, libs)"))], &[]), &c.m(&v_sym_addr_block.clone(), "index", &[V::S(String::from("libc::dlsym(libc::RTLD_DEFAULT"))], &[])))) && ((c.lt(&c.m(&v_sym_addr_block.clone(), "index", &[V::S(String::from("libc::dlsym(libc::RTLD_DEFAULT"))], &[]), &c.m(&v_sym_addr_block.clone(), "index", &[V::S(String::from("external_symbol_with_deps(libs, &name, deps, required, required_ver)"))], &[]))));
    c.check(&V::S(String::from("v0.2.2 软重启：sym_addr 私有符号后先版本 soname，再 dlsym(RTLD_DEFAULT)，最后磁盘 ELF 扫描")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("if rc != 0")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("mprotect(start, end, libc::PROT_READ)?")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("v0.2.2 软重启：mprotect 返回值检查，失败按加载失败清理")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let mut last = 0usize")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("if last < symoffset || last == 0")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("v0.2.2 软重启：gnu_symbol_count 空 bucket 不读 chains.add(0)")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn load_minimal_elf_with_gnu_hash_end_to_end")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("handle.find_symbol(\"foo\")")), &v_elf_src.clone())));
    c.check(&V::S(String::from("v0.2.2 软重启：补真实 load() → find_symbol() → unload() 端到端回归")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("libc::PROT_NONE")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::PROT_READ | libc::PROT_WRITE")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("load_shared_page_pt_loads_keep_first_segment")), &v_elf_src.clone()))) && ((c.eq(&c.m(&v_elf_prod.clone(), "count", &[V::S(String::from("libc::MAP_FIXED"))], &[]), &V::I(1))));
    c.check(&V::S(String::from("清雷1：整块 PROT_NONE 预留 + 共享页 mprotect(RW)；MAP_FIXED 仅文件背书 PF_X 一次")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("load_shared_page_pt_loads_keep_first_segment")), &v_elf_src.clone()));
    c.check(&V::S(String::from("清雷1：共享页 PT_LOAD 端到端单测存在")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("struct DeferredIfunc")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("deferred_ifuncs.push")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("s.shndx != 0 && s.sym_type == 10")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("清雷1：deferred_ifuncs 收集 IRELATIVE / 已定义 IFUNC")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("deferred_ifuncs.push")), &c.get(&c.m(&c.get(&c.m(&v_elf_prod.clone(), "split", &[V::S(String::from("reloc::IRELATIVE")), V::I(1)], &[]), &V::I(1)), "split", &[V::S(String::from("other =>")), V::I(1)], &[]), &V::I(0))))) && ((!c.contains(&V::S(String::from("call_ifunc_resolver")), &c.get(&c.m(&c.get(&c.m(&v_elf_prod.clone(), "split", &[V::S(String::from("reloc::IRELATIVE")), V::I(1)], &[]), &V::I(1)), "split", &[V::S(String::from("other =>")), V::I(1)], &[]), &V::I(0)))));
    c.check(&V::S(String::from("清雷1：IRELATIVE 分支只入队，不直接调用 resolver")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("for &(start, end) in &exec_ranges")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("apply_deferred_ifuncs(")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("unsafe { clear_cache(start, end); }")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("清雷1：PF_X 先 RX + clear_cache，再统一执行 deferred IFUNC")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("AT_HWCAP2")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("1u64 << 62")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("struct IfuncArg")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("清雷1：AArch64 IFUNC 双参数 ABI（hwcap | 1<<62 + IfuncArg）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("如果被直接调用说明调用方漏了 defer")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("return Err(ElfLoadError::MissingSymbol(name.to_string()).into());")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("清雷1：已定义 IFUNC 漏 defer 时 sym_addr 直接 MissingSymbol")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("deferred_ifuncs_apply_in_order")), &v_elf_src.clone()));
    c.check(&V::S(String::from("清雷1：deferred 顺序/addend 单测存在")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let deps = needed_library_names(bytes, &parsed)")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("DT_NEEDED")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::dlopen(c_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL)")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libs = loaded_libraries()")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("清雷2：DT_NEEDED 动态项收集 + 纯文件名 dlopen(RTLD_NOW|RTLD_GLOBAL) + 刷新 libs")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("name.contains('/')")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("!name.ends_with(\".so\")")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("name.starts_with(\"liblsposed\")")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("清雷2：跳过含 /、非 .so、自身 loader/bridge 的依赖")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn relro_bounds")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("align_down(raw_end, ps)")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("writable_in_tail")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("relro_bounds_keeps_writable_data_page_writable")), &v_elf_src.clone())));
    c.check(&V::S(String::from("清雷3：relro_bounds 尾页冲突回退 align_down")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn private_modules_snapshot")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("m.name.clone()")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("let name_ptr = name.as_ptr();")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("private_module_snapshot_keeps_cstring_alive")), &v_elf_src.clone())));
    c.check(&V::S(String::from("清雷4：private_dl_iterate_phdr 快照持有 CString 克隆")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("raw: usize")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("(*new_node).raw = raw as usize;")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::munmap((*node).raw as *mut c_void, (*node).size)")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("tls_node_keeps_original_mmap_address")), &v_elf_src.clone())));
    c.check(&V::S(String::from("清雷5：TlsNode 保存 raw mmap 地址，析构 munmap(raw)")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("已定义 IFUNC 的导出值也要在 .text RX 之后解析")), &v_elf_prod.clone()));
    c.check(&V::S(String::from("清雷6：已定义 IFUNC 导出值也在 RX 后解析")), __ok, &V::N);
    let mut v_ext_block = c.get(&c.m(&c.get(&c.m(&v_elf_prod.clone(), "split", &[V::S(String::from("unsafe fn external_symbol")), V::I(1)], &[]), &V::I(1)), "split", &[V::S(String::from("// ---------------------------------------------------------------------------\n// 加载句柄")), V::I(1)], &[]), &V::I(0));
    let mut v_sys_block = c.get(&c.m(&c.get(&c.m(&v_elf_prod.clone(), "split", &[V::S(String::from("fn system_dl_iterate_phdr")), V::I(1)], &[]), &V::I(1)), "split", &[V::S(String::from("/// 快照必须")), V::I(1)], &[]), &V::I(0));
    let mut v_slice_block = c.get(&c.m(&c.get(&c.m(&v_elf_prod.clone(), "split", &[V::S(String::from("fn slice_cstr")), V::I(1)], &[]), &V::I(1)), "split", &[V::S(String::from("fn read_sym_bytes")), V::I(1)], &[]), &V::I(0));
    let __ok = ((c.contains(&V::S(String::from("fn vaddr_to_file_offset")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn slice_cstr")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn read_sym_bytes")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn gnu_lookup_bytes")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn sysv_lookup_bytes")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn find_symbol_in_elf_bytes")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("external_symbol 新增纯 bytes 切片解析链路")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn scan_library_symbol")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("find_symbol_in_elf_bytes_mode(bytes, parsed, name, want_ver, allow_hidden)")), &v_elf_prod.clone()))) && ((!c.contains(&V::S(String::from("gnu_lookup(bias +")), &v_ext_block.clone()))) && ((!c.contains(&V::S(String::from("cstr_at(strtab +")), &v_ext_block.clone()))) && ((!c.contains(&V::S(String::from("gnu_lookup(")), &v_ext_block.clone()))) && ((!c.contains(&V::S(String::from("sysv_lookup(")), &v_ext_block.clone())));
    c.check(&V::S(String::from("external_symbol 不再对进程内存做 bias+parsed.* / cstr_at 解引用")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("unsafe")), &v_slice_block.clone()))) && ((!c.contains(&V::S(String::from("CStr::from_ptr")), &v_slice_block.clone()))) && ((c.contains(&V::S(String::from("std::str::from_utf8")), &v_slice_block.clone())));
    c.check(&V::S(String::from("slice_cstr 全程零 unsafe / 零 CStr::from_ptr")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("libc::dlsym(libc::RTLD_DEFAULT")), &v_sys_block.clone()))) && ((c.lt(&c.m(&v_sys_block.clone(), "index", &[V::S(String::from("libc::dlsym(libc::RTLD_DEFAULT"))], &[]), &c.m(&v_sys_block.clone(), "index", &[V::S(String::from("external_symbol(&libs"))], &[])))) && ((c.contains(&V::S(String::from("private_dl_iterate_phdr as usize")), &v_sys_block.clone()))) && ((c.contains(&V::S(String::from("zlb_private_dl_iterate_phdr as usize")), &v_sys_block.clone())));
    c.check(&V::S(String::from("system_dl_iterate_phdr 先 dlsym(RTLD_DEFAULT)，再 external_symbol 兜底")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("l.soname == \"libc.so\" || l.soname == \"libdl.so\"")), &v_sys_block.clone()));
    c.check(&V::S(String::from("system_dl_iterate_phdr 兜底只扫 libc.so / libdl.so")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("find_symbol_in_elf_bytes_resolves_without_live_memory")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("find_symbol_in_elf_bytes_rejects_corrupt_name_offset")), &v_elf_src.clone())));
    c.check(&V::S(String::from("external_symbol 两项纯切片安全单测存在")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("0x6fff_e000")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("DT_ANDROID_RELRSZ")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("DT_ANDROID_RELRENT")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("DT_ANDROID_RELR => out.android_relr")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("DT_ANDROID_RELRSZ => out.android_relr_sz")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("DT_ANDROID_RELRENT => out.android_relr_ent")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("DT_ANDROID_RELR 三常量已定义并在 parse_elf 中处理")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("check_range!(\"android_relr\"")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn apply_relr_table")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("checked_mul(ptr_sz)")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("android_relr 范围校验 + RELR helper checked_add")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let duplicate = parsed.relr.map_or")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("old == r && parsed.relr_sz == parsed.android_relr_sz")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("DT_RELR / DT_ANDROID_RELR 同址去重")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let mut addend: i128 = 0;")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("addend = addend.checked_add")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("let has_addend = is_rela && flags & APS2_GROUP_HAS_ADDEND != 0;")), &v_elf_prod.clone()))) && ((!c.contains(&V::S(String::from("DT_ANDROID_RELA 必须声明组内带 addend")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("APS2 addend 跨组持久差分 + RELA 允许省略 HAS_ADDEND")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let guard_entry = |f: usize")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("guard_entry(f, \"DT_INIT\"")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("guard_entry(f, \"DT_INIT_ARRAY\", Some(i))")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("guard_entry(f, \"DT_FINI_ARRAY\", Some(i))")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("guard_entry(f, \"DT_FINI\"")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("0xb9350")), &v_elf_src.clone())));
    c.check(&V::S(String::from("DT_INIT / DT_INIT_ARRAY / DT_FINI / DT_FINI_ARRAY 落点守卫")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("load_applies_dt_android_relr_to_init_array")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("load_deduplicates_identical_dt_relr_and_dt_android_relr")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("decode_android_relocs_aps2_delta_addend_and_zero_addend_group")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("load_rejects_unrelocated_init_array_entry")), &v_elf_src.clone())));
    c.check(&V::S(String::from("DT_ANDROID_RELR / APS2 / 未重定位 init 四项单测存在")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("cstr_at")), &v_elf_prod.clone()))) && ((!c.contains(&V::S(String::from("CStr::from_ptr")), &v_elf_prod.clone()))) && ((!c.contains(&V::S(String::from("libc::strlen")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("elf_loader：生产代码零 cstr_at / 零裸 C 字符串解引用")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn bounded_cstr")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("if strtab == 0 || off >= strtab_size")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("bytes.iter().position(|&b| b == 0)")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("bounded_cstr_rejects_out_of_bounds_and_unterminated")), &v_elf_src.clone())));
    c.check(&V::S(String::from("elf_loader：bounded_cstr 边界检查与无 NUL 测试")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("strtab_size: usize")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("sym_count: usize")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("if idx >= sym_count")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("bounded_cstr(strtab, strtab_size, s.name_off as usize)")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("elf_loader：gnu/sysv 查询带 strtab_size 与 sym_count")), __ok, &V::N);
    let mut v_pl_src = c.call("read_merged", &[V::S(String::from("plthook.rs"))], &[]);
    let __ok = (!c.contains(&V::S(String::from("CStr::from_ptr((strtab +")), &v_pl_src.clone()));
    c.check(&V::S(String::from("plthook：零 strtab 裸 C 字符串解引用")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("const PF_R: u32 = 4;")), &v_pl_src.clone()))) && ((c.contains(&V::S(String::from("const DT_STRSZ")), &v_pl_src.clone()))) && ((c.contains(&V::S(String::from("let in_loaded_seg = |addr: usize, len: usize|")), &v_pl_src.clone()))) && ((c.contains(&V::S(String::from("fn bounded_strtab")), &v_pl_src.clone()))) && ((c.contains(&V::S(String::from("if strsz != 0 { strsz.min(str_remain) } else { str_remain.min(4096) }")), &v_pl_src.clone())));
    c.check(&V::S(String::from("plthook：可读 PT_LOAD + DT_STRSZ + bounded_strtab")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("CStr::from_ptr((strtab +")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("const DT_STRSZ")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("const PF_R: u32 = 4;")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("let in_loaded_seg = |addr: usize, len: usize|")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("fn bounded_strtab")), &v_br_src.clone())));
    c.check(&V::S(String::from("bridge：零 strtab 裸 C 字符串解引用 + 可读段/STRSZ 校验")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("CRASH bt:")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("regs.regs.regs[29]")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("for _ in 0..6")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("next - fp > 0x100000")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("module_bounds(pid, loader)")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("zloader：CRASH 后打印 6 层 AArch64 FP 回溯")), __ok, &V::N);
    let __ok = c.all_of(c.iter(&v_names.clone()), |c: &Ctx, __t: V| -> bool { let v_n = __t.clone(); if c.tb(&c.m(&v_n.clone(), "endswith", &[V::S(String::from(".html"))], &[])) { return true; } ((!c.contains(&V::B(Vec::from(&b"DaDiovo"[..])), &c.get(&c.g("new"), &v_n.clone())))) && ((!c.contains(&V::B(Vec::from(&b"XtrLumen"[..])), &c.get(&c.g("new"), &v_n.clone())))) });
    c.check(&V::S(String::from("署名红线：0 DaDiovo / 0 XtrLumen")), __ok, &V::N);
    let mut v_mp = c.m(&c.get(&c.g("new"), &V::S(String::from("module.prop"))), "decode", &[], &[]);
    let __ok = ((c.contains(&c.join(&[V::S(String::from("version=")), V::S(c.fmt(&c.g("PKG_VER"), None))]), &v_mp.clone()))) && ((c.contains(&c.join(&[V::S(String::from("versionCode=")), V::S(c.fmt(&c.g("VCODE"), None))]), &v_mp.clone())));
    c.check(&V::S(String::from("module.prop version/versionCode")), __ok, &V::N);
    for __it8 in c.iter(&c.m(&c.g("TEXT"), "items", &[], &[])) {
    let __u9 = c.unpack(&__it8);
        let mut v_n = __u9[0].clone();
        let mut v_src = __u9[1].clone();
        if c.tb(&c.m(&v_n.clone(), "endswith", &[V::S(String::from(".sh"))], &[])) {
            let mut v_r = c.call("subprocess.run", &[V::L(vec![V::S(String::from("sh")), V::S(String::from("-n")), v_src.clone()])], &[("capture_output", V::Bool(true)), ("text", V::Bool(true))]);
            let __ok = (c.eq(&c.attr(&v_r.clone(), "returncode"), &V::I(0)));
            c.check(&c.join(&[V::S(String::from("v0.3.0：")), V::S(c.fmt(&v_n.clone(), None)), V::S(String::from(" sh -n"))]), __ok, &c.slice(&V::Bool((c.tb(&c.attr(&v_r.clone(), "stderr"))) || (false)), None, Some(V::I(120).as_i())));
        }
    }
    let mut v__js_parts = c.call("re.findall", &[V::S(String::from("<script>(.*?)</script>")), v_web.clone(), c.g("@re.S")], &[]);
    let mut v__js_ok = V::Bool(((c.eq(&V::I(c.len(&v__js_parts.clone()) as i64), &V::I(1)))) && ((c.ge(&V::I(c.len(&c.m(&c.get(&v__js_parts.clone(), &V::I(0)), "strip", &[], &[])) as i64), &V::I(1000)))));
    let __ok = c.tb(&v__js_ok.clone());
    c.check(&V::S(String::from("v0.3.0：WebUI 脚本非空且闭合")), __ok, &c.join(&[V::S(String::from("parts=")), V::S(c.fmt(&V::I(c.len(&v__js_parts.clone()) as i64), None)), V::S(String::from(" bytes=")), V::S(c.fmt(&if c.tb(&v__js_parts.clone()) { V::I(c.len(&c.m(&c.get(&v__js_parts.clone(), &V::I(0)), "strip", &[], &[])) as i64) } else { V::I(0) }, None))]));
    let (__nc_ok, __nc_err) = c.node_check_webui();
    if c.tb(&v__js_ok) {
        c.check(&V::S(String::from("v0.3.0：WebUI node --check")), __nc_ok, &V::S(__nc_err));
    } else {
        c.check(&V::S(String::from("v0.3.0：WebUI node --check")), false, &V::S(String::from("script part missing/empty; node --check skipped")));
    }
    for __it10 in c.iter(&v_names.clone()) {
    let mut v_n = __it10.clone();
        if !((c.tb(&c.m(&v_n.clone(), "endswith", &[V::S(String::from(".sh"))], &[]))) || (c.tb(&c.m(&v_n.clone(), "endswith", &[V::S(String::from(".rule"))], &[])))) {
            continue;
        }
        let mut v_d = c.get(&c.g("new"), &v_n.clone());
        let __ok = (!c.contains(&V::B(Vec::from(&b"\r"[..])), &v_d.clone()));
        c.check(&c.join(&[V::S(c.fmt(&v_n.clone(), None)), V::S(String::from(" 无 CR"))]), __ok, &V::N);
        if c.tb(&c.m(&v_n.clone(), "endswith", &[V::S(String::from(".sh"))], &[])) {
            let mut v_t = c.m(&v_d.clone(), "decode", &[], &[("errors", V::S(String::from("replace")))]);
            let mut v_hits = c.list_of_if(c.iter(&c.g("FORBIDDEN")), |c: &Ctx, __t: V| -> bool { let v_p = __t.clone(); c.tb(&c.call("re.search", &[v_p.clone(), v_t.clone()], &[("flags", c.g("@re.M"))])) }, |c: &Ctx, __t: V| -> V { let v_p = __t.clone(); v_p.clone() });
            let __ok = !(c.tb(&v_hits.clone()));
            c.check(&c.join(&[V::S(c.fmt(&v_n.clone(), None)), V::S(String::from(" 禁词 0 命中"))]), __ok, &c.m(&V::S(String::from(",")), "join", &[v_hits.clone()], &[]));
            let __ok = !(c.tb(&c.call("re.search", &[V::S(String::from("(^|[|;&(]\\s*)sleep\\s")), v_t.clone()], &[("flags", c.g("@re.M"))])));
            c.check(&c.join(&[V::S(c.fmt(&v_n.clone(), None)), V::S(String::from(" 裸 sleep 0 命中"))]), __ok, &V::N);
        }
    }
    let v_cz_no_exitname = c.m(&v_cz.clone(), "replace", &[V::S(String::from("zloader.exit")), V::S(String::from("zloader.removed"))], &[]);
    let __ok = !(c.tb(&c.call("re.search", &[V::S(String::from("(^|[^\\w])exit\\b")), v_cz_no_exitname], &[("flags", c.g("@re.M"))])));
    c.check(&V::S(String::from("customize.sh 无 shell exit 字面量（只用 abort，允许清理 zloader.exit 文件名）")), __ok, &V::N);
    let v_sepolicy_min_ok = {
        let raw = std::fs::read_to_string(
            std::path::Path::new(&c.src_root).join("module/zloader/sepolicy.rule"),
        ).unwrap_or_default();
        let active: Vec<&str> = raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        active == vec!["allow system_server system_server process execmem"]
            && raw.contains("# Required by LSPosed (system_server check) & Zygisk native modules (e.g. HMA-WEB).")
            && raw.contains("Least privilege")
    };
    let __ok = ((!c.contains(&V::B(Vec::from(&b"jit-cache"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so")))))) && ((!c.contains(&V::B(Vec::from(&b"jit-cache"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader32.so"))))));
    c.check(&V::S(String::from("jit-cache 字符串 0 命中")), __ok, &V::N);
    let __ok = !(c.any_of(c.iter(&v_names.clone()), |c: &Ctx, __t: V| -> bool { let v_n = __t.clone(); (c.contains(&V::B(Vec::from(&b"/data/local/tmp/daemon.apk"[..])), &c.get(&c.g("new"), &v_n.clone()))) }));
    c.check(&V::S(String::from("无 /data/local/tmp 后门路径")), __ok, &V::N);
    let mut v_mon_src = c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/monitor"))], &[]);
    let mut v_circuit_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/circuit.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.contains(&V::S(String::from("pub struct CircuitBreaker")), &v_circuit_src.clone()))) && ((c.contains(&V::S(String::from("observe_crash_at")), &v_circuit_src.clone()))) && ((c.contains(&V::S(String::from("pub fn reset(&mut self)")), &v_circuit_src.clone())));
    c.check(&V::S(String::from("common 实现 CircuitBreaker（窗口阈值 + 强制打开 + 显式复位）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("circuit_open.state")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("write_circuit_state")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("BOOTLOOP_DETECT_THRESHOLD: usize = 3")), &v_mon_src.clone())));
    c.check(&V::S(String::from("monitor 300s/3 次熔断并写 circuit_open.state")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("skip RequireInject")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("skip RequireInjectTp")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("Signal::SIGCONT")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("if circuit.is_open()")), &v_mon_src.clone())));
    c.check(&V::S(String::from("monitor 熔断期间跳过两类注入并 SIGCONT 放行")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("runtime_state")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("write_atomic")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("std::fs::rename(&tmp, path)")), &v_mon_src.clone())));
    c.check(&V::S(String::from("monitor runtime_state 原子发布（临时文件 + rename）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("状态文件已删除，熔断解除")), &v_mon_src.clone()))) && (((c.contains(&V::S(String::from("circuit.reset()")), &v_mon_src.clone()))) || ((c.contains(&V::S(String::from("circuit.try_close_after_cooldown")), &v_mon_src.clone()))) || ((c.contains(&V::S(String::from("CIRCUIT_OPEN.store(false")), &v_mon_src.clone()))));
    c.check(&V::S(String::from("monitor 删除 circuit_open.state 后自动恢复注入")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("circuit_breaker_trips_on_third_crash_in_window")), &v_circuit_src.clone()))) && ((c.contains(&V::S(String::from("circuit_breaker_window_expires_and_resets_count")), &v_circuit_src.clone())));
    c.check(&V::S(String::from("common 含宿主熔断单测（2 次不熔断/第 3 次熔断/窗口重置）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("use_elf_loader_enabled()")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("match remote_elf_load")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("default loader path: private ELF loader")), &v_lr_src.clone())));
    c.check(&V::S(String::from("loader 默认私有 ELF 装载，保留标准 linker 回退")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("use_system_linker.flag")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("ZLOADER_USE_ELF_LOADER")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("ZLOADER_USE_SYSTEM_LINKER")), &v_lr_src.clone())));
    c.check(&V::S(String::from("loader 支持 use_system_linker.flag 与 ZLOADER_USE_ELF_LOADER=0 回退")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fallback to standard linker")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("private ELF load failed")), &v_lr_src.clone())));
    c.check(&V::S(String::from("loader 私有装载失败安全回退标准路径（不中断启动）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("clear_btype")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("raw.pstate = clear_btype(raw.pstate)")), &v_lr_src.clone())));
    c.check(&V::S(String::from("loader 写回远程 pc 前清 PSTATE.BTYPE")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("rw_stack_range")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("walk_spec_lr_bounded")), &v_lr_src.clone()))) && ((c.contains(&V::S(String::from("可读写栈区间")), &v_lr_src.clone())));
    c.check(&V::S(String::from("loader 读取 maps 中 sp 所在 rw 栈区间并调用 bounded walk")), __ok, &V::N);
    let mut v_stack_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/stack.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.contains(&V::S(String::from("pub const fn clear_btype")), &v_stack_src.clone()))) && ((c.contains(&V::S(String::from("walk_spec_lr_bounded")), &v_stack_src.clone()))) && ((c.contains(&V::S(String::from("stack_lo")), &v_stack_src.clone()))) && ((c.contains(&V::S(String::from("stack_hi")), &v_stack_src.clone())));
    c.check(&V::S(String::from("stack 提供 clear_btype + 帧边界校验")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("bounded_normal_chain")), &v_stack_src.clone()))) && ((c.contains(&V::S(String::from("bounded_rejects_fp_outside_stack")), &v_stack_src.clone()))) && ((c.contains(&V::S(String::from("bounded_rejects_unaligned_without_peek")), &v_stack_src.clone()))) && ((c.contains(&V::S(String::from("bounded_rejects_cycle")), &v_stack_src.clone())));
    c.check(&V::S(String::from("stack 单测覆盖正常链/越界/非对齐/循环")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("clear_btype_only_clears_bits_10_11")), &v_stack_src.clone()));
    c.check(&V::S(String::from("stack 单测覆盖 clear_btype 位掩码")), __ok, &V::N);
    let mut v_abi_src = c.call("read_merged", &[V::S(String::from("abi.rs"))], &[]);
    let __ok = ((c.contains(&V::S(String::from("fn api_hook_jni")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("num <= 0")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("MAX_JNI_METHODS")), &v_abi_src.clone())));
    c.check(&V::S(String::from("abi hookJniNativeMethods 校验 env/class/methods/num")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("process_vm_readv")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("read_self_cstr")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("RawNativeMethod")), &v_abi_src.clone())));
    c.check(&V::S(String::from("abi 用安全只读复制校验 JNI 方法表/字符串")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("RegisterNatives")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("原方法表未改")), &v_abi_src.clone())));
    c.check(&V::S(String::from("abi 通过 RegisterNatives 回写，失败不破坏原表")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("hook_jni_rejects_null_and_bad_num")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("jni_native_method_layout_matches_standard")), &v_abi_src.clone())));
    c.check(&V::S(String::from("abi 含 JNI 空参数/非法 num/结构布局单测")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("action.sh")), &v_names.clone()))) && ((c.contains(&V::S(String::from("action.sh")), &c.g("EXEC"))));
    c.check(&V::S(String::from("包内含 action.sh 且为 0755")), __ok, &V::N);
    let mut v_action_info = c.call("next", &[c.list_of_if(c.iter(&c.m(&v_z.clone(), "infolist", &[], &[])), |c: &Ctx, __t: V| -> bool { let v_i = __t.clone(); c.tb(&V::Bool((c.eq(&c.attr(&v_i.clone(), "filename"), &V::S(String::from("action.sh")))))) }, |c: &Ctx, __t: V| -> V { let v_i = __t.clone(); v_i.clone() }), V::N], &[]);
    let __ok = ((c.contains(&V::S(String::from("set_perm \"$MODPATH/action.sh\" 0 0 0755")), &v_cz.clone()))) && ((!c.is_(&v_action_info.clone(), &V::N))) && ((c.eq(&c.bitand(&c.rshift(&c.attr(&v_action_info.clone(), "external_attr"), &V::I(16)), &V::I(511)), &V::I(493))));
    c.check(&V::S(String::from("p10：customize.sh 补 action.sh 0755，zip 条目外部属性 0755")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"/dev/.zloader/lsposed"[..])), &c.get(&c.g("new"), &V::S(String::from("action.sh")))))) && ((c.contains(&V::B(Vec::from(&b"/debug_ramdisk/zloader-lsposed"[..])), &c.get(&c.g("new"), &V::S(String::from("action.sh")))))) && ((c.contains(&V::B(Vec::from(&b"runtime_state"[..])), &c.get(&c.g("new"), &V::S(String::from("action.sh")))))) && ((c.contains(&V::B(Vec::from(&b"circuit_open.state"[..])), &c.get(&c.g("new"), &V::S(String::from("action.sh"))))));
    c.check(&V::S(String::from("action.sh 读同一 runtime_state 并支持 clear")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"runtime_state"[..])), &c.get(&c.g("new"), &V::S(String::from("service.sh")))))) && ((c.contains(&V::B(Vec::from(&b"loader_mode"[..])), &c.get(&c.g("new"), &V::S(String::from("service.sh")))))) && ((c.contains(&V::B(Vec::from(&b"Circuit Open"[..])), &c.get(&c.g("new"), &V::S(String::from("service.sh"))))));
    c.check(&V::S(String::from("service.sh 的 module.prop 描述读 runtime_state")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.2.6 D：WebUI 概览读取 runtime_state 的装载/熔断/作用域/崩溃字段").unwrap_or_else(|| ((c.contains(&V::B(Vec::from(&b"runtime_state"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"circuit_open"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"loader_mode"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"home-loader"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))));
    c.check(&V::S(String::from("v0.2.6 D：WebUI 概览读取 runtime_state 的装载/熔断/作用域/崩溃字段")), __ok, &V::N);
    let __ok = c.all_of(c.iter(&V::L(vec![V::S(String::from("version={runtime_ver}")), V::S(String::from("mode={mode}")), V::S(String::from("loader_mode=")), V::S(String::from("circuit_open=")), V::S(String::from("scope_count=")), V::S(String::from("crash_count="))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_mon_src.clone())) });
    c.check(&V::S(String::from("runtime_state 字段完整（version/mode/loader_mode/circuit_open/scope_count/crash_count）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("pub const CFG_OFF_MODS_BUF: usize = 72;")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("pub enabled_mods_buf: [u8; ZLB_BOOT_CFG_MODS_CAP]")), &v_br_src.clone())));
    c.check(&V::S(String::from("ZlbBootCfg 定长字段偏移已随 v0.3.0 自卸载字段后移到 72")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("ZLOADER_USE_SYSTEM_LINKER")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("/dev/.zloader/lsposed/use_system_linker.flag")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("/debug_ramdisk/zloader-lsposed/use_system_linker.flag")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("/data/adb/modules/zloader_core/use_system_linker.flag")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("/data/adb/zloader-vector/use_system_linker.flag")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("/data/adb/zloader-probe/use_system_linker.flag")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("ZLOADER_VARDIR")), &v_dlfcn_src.clone())));
    c.check(&V::S(String::from("p14：dlfcn 强制系统 linker 应急开关与 loader 路径对齐（VARDIR/vector/probe/三处 flag）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("default_uses_private_elf_loader")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("force_system_overrides_default")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("memfd_is_closed_immediately_after_drop")), &v_dlfcn_src.clone())));
    c.check(&V::S(String::from("p14：dlfcn 策略单测覆盖默认私有/强制系统，且保留 memfd 关闭单测")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("read_self_mem_partial")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("buf[..n]")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("clear_fn(env_ptr)")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("delete(env_ptr, class)")), &v_abi_src.clone())));
    c.check(&V::S(String::from("p10：abi 短读分块与 JNI 异常/局部引用清理")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("cstr_accepts_short_read_at_page_boundary")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("hook_jni_find_class_null_clears_exception")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("DELETE_CALLS")), &v_abi_src.clone())));
    c.check(&V::S(String::from("p10：abi 新增短读与 JNI 清理单测")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.2.6 D：WebUI 冲突/熔断横幅与装载路径单一状态源").unwrap_or_else(|| ((c.contains(&V::S(String::from("banner-conflict")), &v_web.clone()))) && ((c.contains(&V::S(String::from("banner-boot")), &v_web.clone()))) && ((c.contains(&V::S(String::from("conflict.state")), &v_web.clone()))) && ((c.contains(&V::S(String::from("boot_guard.tripped")), &v_web.clone()))) && ((c.contains(&V::S(String::from("id=\"home-loader\"")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.2.6 D：WebUI 冲突/熔断横幅与装载路径单一状态源")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.2.6 D：WebUI 触发模式优先 runtime_state mode，兼容 uprobe").unwrap_or_else(|| ((c.contains(&V::S(String::from("runtime_state")), &v_web.clone()))) && ((c.contains(&V::S(String::from("loader_mode")), &v_web.clone()))) && ((c.contains(&V::S(String::from("uprobe")), &v_web.clone()))) && ((c.contains(&V::S(String::from("trigger")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.2.6 D：WebUI 触发模式优先 runtime_state mode，兼容 uprobe")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("/data/adb/zloader/use_elf_loader.flag")), &v_dlfcn_src.clone()))) && ((!c.contains(&V::S(String::from("/data/adb/zloader/use_elf_loader.flag")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("p10：源码开关路径没有 /data/adb/zloader 旧笔误")), __ok, &V::N);
    let __ok = ((c.contains(&c.m(&c.join(&[V::S(String::from("version=")), V::S(c.fmt(&c.g("PKG_VER"), None))]), "encode", &[], &[]), &c.get(&c.g("new"), &V::S(String::from("module.prop")))))) && ((c.contains(&c.m(&c.join(&[V::S(String::from("versionCode=")), V::S(c.fmt(&c.g("VCODE"), None))]), "encode", &[], &[]), &c.get(&c.g("new"), &V::S(String::from("module.prop"))))));
    c.check(&V::S(String::from("版本推进至 v0.3.0 / 300")), __ok, &V::N);
    c.print(&[V::S(String::from("[*] artifacts"))]);
    for __it11 in c.iter(&c.g("BINS")) {
    let mut v_n = __it11.clone();
        c.print(&[c.join(&[V::S(String::from("    ")), V::S(c.fmt(&v_n.clone(), Some("f'28s'"))), V::S(String::from(" ")), V::S(c.fmt(&V::I(c.len(&c.get(&c.g("new"), &v_n.clone())) as i64), Some("f'>10d'"))), V::S(String::from(" B  ")), V::S(c.fmt(&c.slice(&c.call("sha256", &[c.get(&c.g("new"), &v_n.clone())], &[]), None, Some(V::I(16).as_i())), None))])]);
    }
    c.print(&[]);
    let __ok = ((c.contains(&V::S(String::from("fn can_file_back_exec_segment(seg: &Segment, loads: &[Segment], ps: usize) -> bool")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("seg.flags & PF_X == 0 || seg.flags & PF_W != 0")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("seg.memsz == 0 || seg.memsz > seg.filesz")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("start < other_end && other_start < end")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("阶段二 A：can_file_back_exec_segment 仅独立 RX 段可文件背书")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn create_sealed_exec_memfd(bytes: &[u8], ps: usize) -> Result<OwnedFd>")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::SYS_memfd_create")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::ftruncate(fd.as_raw_fd(), page_len as libc::off_t)")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("阶段二 A：密封空名 memfd 写完整 bytes + ftruncate 整页 + F_SEAL_*")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("libc::MAP_PRIVATE | libc::MAP_FIXED")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("p as usize != start")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("drop(exec_memfd);")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("file_backed_exec_starts.contains(&start)")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("unsafe { clear_cache(start, end); }")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("阶段二 A：load 仅对文件背书段 MAP_FIXED，并在重定位前 drop exec_memfd")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("can_file_back_exec_segment_allows_isolated_rx_and_rejects_overlap_or_rwx")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("create_sealed_exec_memfd_closes_immediately_on_drop")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("load_minimal_elf_uses_anonymous_rx_without_payload_memfd")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("forced_file_backed_fallback_still_maps_memfd_rx")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("private_module_not_visible_in_system_dl_iterate_or_auxv")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("load_shared_page_pt_loads_keep_first_segment")), &v_elf_src.clone())));
    c.check(&V::S(String::from("阶段二 A：匿名 RX / memfd 回退 / 私有模块隔离单测存在")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("DT_VERSYM: i64 = 0x6fff_fff0")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("DT_VERNEED: i64 = 0x6fff_fffe")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("DT_VERNEEDNUM: i64 = 0x6fff_ffff")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("versym_vaddr: Option<usize>")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("verneed_num: usize")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("DT_VERSYM => out.versym_vaddr")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("DT_VERNEED => out.verneed_vaddr")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("DT_VERNEEDNUM => out.verneed_num")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("阶段二 B：DT_VERSYM / DT_VERNEED / DT_VERNEEDNUM 三常量与 Parsed 字段")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn parse_symbol_versions(")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("checked_mul(2)")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("verneed_num > 256")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("vn_cnt > 256")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("next_aux <= aux")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("next_need <= cur")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("other & VERSYM_VERSION_MASK")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("verdef_num > 256")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn parse_verdef_table(")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("required_soname")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("阶段二 B：parse_symbol_versions 边界/防环/版本映射")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn versioned_dlsym(")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libs: &[LoadedLib]")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::dlopen(c_soname.as_ptr(), RTLD_NOLOAD | libc::RTLD_LAZY)")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::dlclose(h);")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("version_soname_is_safe")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("preferred_soname: Option<&str>")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("for lib in libs.iter().filter(|l| l.soname == soname)")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("external_symbol_with_deps(libs, &name, deps, required, required_ver)")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("阶段二 B：sym_addr 先定向 soname，再 RTLD_DEFAULT，再 external 匹配 libs")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("static TLS_KEY: std::sync::OnceLock<Option<libc::pthread_key_t>>")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn tls_key() -> Option<libc::pthread_key_t>")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("if rc == 0 { Some(key) } else { None }")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("阶段二 B：TLS_KEY 为 OnceLock<Option<key>>，创建失败不写 0")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn normalize_tls_align(align: usize) -> usize")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("let total = size.max(1).checked_add(align)?")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::pthread_setspecific(key, new_node as *const c_void) != 0")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::munmap(raw, total);")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libc::free(new_node as *mut c_void);")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("阶段二 B：PT_TLS 对齐归一 + total 溢出检查 + setspecific 失败回滚")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("parse_symbol_versions_maps_versym_to_soname_and_version")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("parse_symbol_versions_rejects_out_of_bounds_and_cycle")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("normalize_tls_align_handles_zero_and_non_power_of_two")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("verdef_matches_exact_version_and_skips_hidden_by_default")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("tls_multithread_alloc_and_reclaim_zero_leak")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("tls_destructor_safe_after_module_unload")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("dl_iterate_phdr_exposes_valid_eh_frame_and_tracks_adds_subs")), &v_elf_src.clone())));
    c.check(&V::S(String::from("阶段二 B：4 项版本表/TLS 单测存在")), __ok, &V::N);
    let mut v_zygisk_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("crates/zld-zygisk-core/src/abi.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.contains(&V::S(String::from("if idx == 0")), &v_elf_prod.clone()))) && ((!c.contains(&V::S(String::from("if idx <= 1")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("VERSYM_HIDDEN: u16 = 0x8000")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn is_hidden_export(&self, idx: usize) -> bool")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("v0.2.3：required_soname 只跳过 idx==0，保留 idx==1 合法导入")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn kind_tag(&self) -> &'static str")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("TextReloc")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("MissingSymbol")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("[kind={kind}]")), &v_dlfcn_src.clone()))) && ((c.contains(&V::S(String::from("downcast_ref::<elf_loader::ElfLoadError>()")), &v_dlfcn_src.clone())));
    c.check(&V::S(String::from("v0.2.3：ElfLoadError::kind_tag 与 dlfcn 结构化回退日志")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("pub struct ModuleAbi")), &v_zygisk_src.clone())) && (c.contains(&V::S(String::from("fn is_valid(&self) -> bool")), &v_zygisk_src.clone())) && (c.contains(&V::S(String::from("self.pras as usize != 0")), &v_zygisk_src.clone()) && c.contains(&V::S(String::from("self.poss as usize != 0")), &v_zygisk_src.clone()));
    c.check(&V::S(String::from("v1.0：zld-zygisk-core ModuleAbi 结构/校验与宿主单测存在")), __ok, &V::N);
    let mut v_scope_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/scope.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_monitor_src = c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/monitor"))], &[]);
    let __ok = ((c.contains(&V::S(String::from("AUTO_EXPAND_EXTERNAL_FLAG: &str")), &v_scope_src.clone()))) && ((c.contains(&V::S(String::from("/data/adb/zloader-vector/expand_external_scope.flag")), &v_scope_src.clone()))) && ((c.contains(&V::S(String::from("DENY_LIST_NAME: &str = \"deny.list\"")), &v_scope_src.clone()))) && ((c.contains(&V::S(String::from("pub fn parse_scope_entries(text: &str) -> Vec<String>")), &v_scope_src.clone()))) && ((c.contains(&V::S(String::from("pub fn external_app_scope(expand: bool, targets: &[String]) -> Vec<String>")), &v_scope_src.clone()))) && ((c.contains(&V::S(String::from("pub fn apply_deny_list(")), &v_scope_src.clone()))) && ((c.contains(&V::S(String::from("external_app_scope_defaults_to_empty_when_flag_absent")), &v_scope_src.clone()))) && ((c.contains(&V::S(String::from("external_app_scope_expands_and_dedups_when_enabled")), &v_scope_src.clone()))) && ((c.contains(&V::S(String::from("apply_deny_list_removes_denied_packages_and_uids")), &v_scope_src.clone()))) && ((c.contains(&V::S(String::from("parse_scope_entries_ignores_comments_and_blanks")), &v_scope_src.clone())));
    c.check(&V::S(String::from("v0.2.3 E：扩白策略常量 / 三个纯函数 / 4 项单测")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn extra_scope_entries(modules: &[String], expand_external: bool) -> Vec<ScopeExtra>")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("common::scope::apply_deny_list(")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("common::scope::AUTO_EXPAND_EXTERNAL_FLAG")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("expand_external || omk_expand")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("format!(\"{state}/{}\", common::scope::DENY_LIST_NAME)")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("scope_plan(&allow_text, expand_external)")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("scope_plan(&entries.join(\"\\n\"), expand_external)")), &v_monitor_src.clone()))) && ((!c.contains(&V::S(String::from("parse_scope_entries(&entries, &packages_text)")), &v_monitor_src.clone())));
    c.check(&V::S(String::from("v0.2.3 E：monitor 统一扩白入口 / deny.list 高优先级过滤")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("scope policy: expand_external=")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("deny_count=")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("extra({}): {}")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("e.origin.label()")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("ScopeOrigin::System")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("ScopeOrigin::External")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("denied:")), &v_monitor_src.clone())));
    c.check(&V::S(String::from("v0.2.3 E：seed.log 首行 scope policy 与三类来源标注")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("hotreload_digest(")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("fnv1a64_field(hash, b'D', deny_text.as_bytes())")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("fnv1a64_field(hash, b'U', umount_text.as_bytes())")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("fnv1a64_field(hash, b'M', umount_mode_text.as_bytes())")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("let mut last_sig: Option<u64>")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("expand_external, omk_expand, allow_all_flag")), &v_monitor_src.clone())));
    c.check(&V::S(String::from("v0.2.3 E（v0.5.3 迁移）：热重载摘要纳入 deny.list、umount.list 与 umount.mode")), __ok, &V::N);
    let mut v_ldr_remote = c.get(&c.m(&c.get(&c.m(&v_ldr_src.clone(), "split", &[V::S(String::from("fn remote_elf_load")), V::I(1)], &[]), &V::I(-V::I(1).as_i())), "split", &[V::S(String::from("/// bridge 自己的 cxa")), V::I(1)], &[]), &V::I(0));
    let __ok = ((c.contains(&V::S(String::from("let flags = if is64 { le32(b, o + 4)? } else { le32(b, o + 24)? };")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("offset % ps != vaddr % ps")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("remote_image_reads_arm32_p_flags_at_offset_24")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.2.4 A：ELF32 p_flags 从 +24、ELF64 从 +4，且 PT_LOAD 页对齐检查")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn gnu_hash_symbol_count")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("img.syms.get(r.sym)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn parse_relr_entries")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("0x6fff_ff00 => relr = val")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("remote_image_rejects_out_of_bounds_reloc_sym_index")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("remote_image_decodes_relr_entries")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.2.4 A：符号数优先 GNU/SysV hash，越界 r_sym 安全拒绝，RELR 解码与单测")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let mut local = vec![0u8; total];")), &v_ldr_remote.clone()))) && ((c.contains(&V::S(String::from("process_vm_writev")), &v_ldr_remote.clone()))) && ((!c.contains(&V::S(String::from("tracee.poke")), &v_ldr_remote.clone())));
    c.check(&V::S(String::from("v0.2.4 B：本地缓冲重定位 + process_vm_writev 批量写，无逐条 poke")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn remote_file_back_page")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn remote_memfd_create")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("wrapper.call(close_addr")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("mprotect RW 返回")), &v_ldr_remote.clone()))) && ((c.contains(&V::S(String::from("mprotect 收口返回")), &v_ldr_remote.clone()))) && ((c.contains(&V::S(String::from("RELRO mprotect 返回")), &v_ldr_remote.clone())));
    c.check(&V::S(String::from("v0.2.4 B：PF_X 独立段 memfd 文件背书 + 立即 close + 全部 mprotect 返回值检查")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("size: usize,")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("exports: Vec<(usize, std::ffi::CString)>")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn private_dladdr")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("zlb_private_dladdr")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn zlb_register_bootstrap_module_v2")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("\"dladdr\" => Some(private_dladdr as usize)")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("\"dladdr\" => Some(\"zlb_private_dladdr\")")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("private_dladdr_resolves_registered_module_and_nearest_symbol")), &v_elf_src.clone())));
    c.check(&V::S(String::from("v0.2.4 C：私有模块 size/exports、private_dladdr、v2 注册与 dladdr 覆盖")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("default loader path: private ELF loader")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("use_system_linker.flag enabled, using standard linker")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("private ELF load failed (private ELF loader enabled), fallback to standard linker")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.2.6 A：默认私有 ELF 装载，use_system_linker.flag 一键回退")), __ok, &V::N);
    let mut v_ldr_fb = c.get(&c.m(&c.get(&c.m(&v_ldr_src.clone(), "split", &[V::S(String::from("fn remote_file_back_page")), V::I(1)], &[]), &V::I(-V::I(1).as_i())), "split", &[V::S(String::from("fn remote_elf_load")), V::I(1)], &[]), &V::I(0));
    let __ok = ((c.contains(&V::S(String::from("fn coalesce_page_prots(pages: &[(usize, u64)], ps: usize) -> Vec<(usize, usize, u64)>")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("coalesce_page_prots(&page_prots, ps)")), &v_ldr_remote.clone()))) && ((c.contains(&V::S(String::from("coalesce_page_prots_merges_adjacent_ranges_and_splits_gaps")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.2.5 A：coalesce_page_prots 合并连续同权限页，文件背书空洞自动拆分")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("local_read_u64(&local, local_off)")), &v_ldr_remote.clone()))) && ((c.contains(&V::S(String::from("local_read_u32(&local, local_off)")), &v_ldr_remote.clone()))) && ((!c.contains(&V::S(String::from("tracee.peek(bias + *slot)")), &v_ldr_remote.clone())));
    c.check(&V::S(String::from("v0.2.5 A：init_array 槽位从重定位后的 local 缓冲读取")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("process_vm_writev")), &v_ldr_fb.clone()))) && ((c.contains(&V::S(String::from("PF_X 段 process_vm_writev")), &v_ldr_fb.clone()))) && ((c.contains(&V::S(String::from("while written < page_len")), &v_ldr_fb.clone()))) && ((c.contains(&V::S(String::from("untag(start).wrapping_add(written)")), &v_ldr_fb.clone()))) && ((!c.contains(&V::S(String::from("const CHUNK: usize = 16 * 1024;")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.2.5 B：PF_X 段整段 process_vm_writev + 目标侧 write 短写推进，无 16K 栈分块")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let ftruncate_addr = if img.is64")), &v_ldr_remote.clone()))) && ((c.contains(&V::S(String::from("wrapper.find_symbol_addr(\"libc.so\", \"ftruncate\")")), &v_ldr_remote.clone()))) && ((c.contains(&V::S(String::from("wrapper.find_symbol_addr(\"libc.so\", \"ftruncate64\")")), &v_ldr_remote.clone()))) && ((c.contains(&V::S(String::from("32 位目标只使用 libc 导出的 ftruncate")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.2.5 B：ARM32 只使用 libc ftruncate，A64 才允许 ftruncate64 回退")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let mut probe_libs = img.needed.clone();")), &v_ldr_remote.clone()))) && ((c.contains(&V::S(String::from("for lib in &probe_libs")), &v_ldr_remote.clone()))) && ((c.contains(&V::S(String::from("wrapper.find_symbol_addr(lib, name)")), &v_ldr_remote.clone()))) && ((c.contains(&V::S(String::from("let addr = wrapper.call(dlsym_addr")), &v_ldr_remote.clone())));
    c.check(&V::S(String::from("v0.2.5 C：DT_NEEDED 本地符号优先，远程 dlsym 只做兜底")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("struct CachedBridge")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("static BRIDGE_CACHE: OnceLock<Mutex<HashMap<String, CachedBridge>>>")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn cached_bridge(path: &str)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn payload_stamp(path: &str)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("Arc::ptr_eq(&entry.data, &data)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("remote_image_records_dt_needed_libraries")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.2.5 C：CachedBridge 与载荷缓存共用 (mtime,len) 指纹并在失效时重解析")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("elapsed={}ms private_bridge=true")), &v_ldr_src.clone()));
    c.check(&V::S(String::from("v0.2.5 C：装载成功日志包含 elapsed=...ms")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("sym.is_undefined()")), &v_sy_src.clone()))) && ((c.contains(&V::S(String::from("sym.address() == 0")), &v_sy_src.clone()))) && ((c.contains(&V::S(String::from("map.entry(sym_name.to_string()).or_insert(")), &v_sy_src.clone()))) && ((c.contains(&V::S(String::from("Some((_, 10)) => bail!")), &v_sy_src.clone()))) && ((c.contains(&V::S(String::from("resolve_skips_undefined_and_zero_addr_symbols")), &v_sy_src.clone())));
    c.check(&V::S(String::from("v0.2.5 C：符号缓存跳过 undefined/0 地址条目，IFUNC 回退远程 dlsym")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn system_dladdr")), &v_elf_prod.clone()))) && ((!c.contains(&V::S(String::from("libc::dladdr(")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("match system_dladdr()")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("v0.2.5 C：private_dladdr 未命中走 system_dladdr，生产代码无 libc::dladdr 调用")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let loader_mode = loader::use_elf_loader_enabled();")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("if loader_mode != last_loader_mode")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("publish_runtime_state();")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("last_loader_mode = loader_mode;")), &v_monitor_src.clone())));
    c.check(&V::S(String::from("v0.2.5 D：monitor hotreload 在 loader 开关变化时刷新 runtime_state")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("default loader path: private ELF loader")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("use_system_linker.flag enabled, using standard linker")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("ZLOADER_USE_ELF_LOADER")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("private ELF load failed (private ELF loader enabled), fallback to standard linker")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.2.6 A：默认私有 ELF 装载 + use_system_linker.flag 回退")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("use_elf_loader_defaults_true_and_respects_system_linker_flag")), &v_ldr_src.clone()));
    c.check(&V::S(String::from("v0.2.6 A：宿主单测覆盖默认私有与回退")), __ok, &V::N);
    let mut v_pfs = c.m(&c.get(&c.g("new"), &V::S(String::from("post-fs-data.sh"))), "decode", &[], &[]);
    let __ok = ((c.contains(&V::S(String::from("touch \"$MODDIR/disable\"")), &v_pfs.clone()))) && ((c.contains(&V::S(String::from("reason=boot_failed_once")), &v_pfs.clone()))) && ((c.contains(&V::S(String::from("echo 0 > \"$BG_CNT\"")), &v_pfs.clone()))) && ((c.contains(&V::S(String::from("boot_guard.tripped")), &v_pfs.clone()))) && ((c.contains(&V::S(String::from("triggered after 1 failed boot")), &v_pfs.clone())));
    c.check(&V::S(String::from("v0.2.6 B：单次开机失败自动 disable + tripped + 复位计数")), __ok, &V::N);
    let __ok = (c.all_of(c.iter(&V::L(vec![V::S(String::from("vector_zd")), V::S(String::from("zygisk_lsposed")), V::S(String::from("lsposed")), V::S(String::from("jingmatrix_lsposed"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_pfs.clone())) })) && ((c.contains(&V::S(String::from("conflict.state")), &v_pfs.clone()))) && ((c.contains(&V::S(String::from("type=xp_framework")), &v_pfs.clone()))) && ((c.contains(&V::S(String::from("modules=%s")), &v_pfs.clone()))) && ((c.contains(&V::S(String::from("Multiple Xposed frameworks active")), &v_pfs.clone())));
    c.check(&V::S(String::from("v0.2.6 B：多 Xposed 框架冲突拦截与 conflict.state")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("config/zygiskd.compat")), &v_names.clone())) && (c.eq(&V::I(c.len(&v_names.clone()) as i64), &V::I(29)));
    c.check(&V::S(String::from("v0.6.1：成品恢复 config/zygiskd.compat，含 LICENSE/THIRD_PARTY_NOTICES 总 29 条目")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("struct FileStamp")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("struct HotreloadWatch")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("md.len()")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("md.modified()")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("if !watch.changed()")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("PACKAGES_LIST.to_string()")), &v_monitor_src.clone())));
    c.check(&V::S(String::from("v0.2.6 C：monitor 元数据防抖（len,mtime）且不再每轮读 packages")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("scope_detail.state")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("pkg|uid|origin|modules")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("write_scope_detail(&plan, &packages")), &v_monitor_src.clone())));
    c.check(&V::S(String::from("v0.2.6 C：monitor 产出 scope_detail.state 且字段 pkg|uid|origin|modules")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("module_status.state")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("update_module_status")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("dlopen FAILED")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("|ok|")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("|fail|")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.2.6 C：loader 产出 module_status.state（ok/fail 两态）")), __ok, &V::N);
    let __ok = ((!c.contains(&V::B(Vec::from(&b"companion.log"[..])), &c.get(&c.g("new"), &V::S(String::from("service.sh")))))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("zloader.out")), V::S(String::from("inject.log")), V::S(String::from("seed.log"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&c.m(&v_x.clone(), "encode", &[], &[]), &c.get(&c.g("new"), &V::S(String::from("bin/zloader"))))) })) && ((c.contains(&V::B(Vec::from(&b"rotate_all_logs"[..])), &c.get(&c.g("new"), &V::S(String::from("service.sh"))))));
    c.check(&V::S(String::from("v0.5.9：日志轮转收口原生，service.sh 不再含 companion.log/截断逻辑")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"seed.log"[..])), &c.get(&c.g("new"), &V::S(String::from("post-fs-data.sh")))))) && ((c.contains(&V::B(Vec::from(&b"for _lf in \"$LOG\" \"$VARDIR/zloader.out\" \"$VARDIR/inject.log\" \"$VARDIR/seed.log\""[..])), &c.get(&c.g("new"), &V::S(String::from("post-fs-data.sh"))))));
    c.check(&V::S(String::from("v0.3.2 C：post-fs-data 日志策略已切到单守护（旧 companion 日志仅升级清理）")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.2.6 D：WebUI 三区底栏 + 四语言 + 换挡 + 安全清日志 + GitHub").unwrap_or_else(|| (c.all_of(c.iter(&V::L(vec![V::S(String::from("home")), V::S(String::from("modules")), V::S(String::from("settings"))])), |c: &Ctx, __t: V| -> bool { let v_i = __t.clone(); (c.contains(&c.join(&[V::S(String::from("data-tab=\"")), V::S(c.fmt(&v_i.clone(), None)), V::S(String::from("\""))]), &v_web.clone())) })) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("zh-CN")), V::S(String::from("zh-TW")), V::S(String::from("en")), V::S(String::from("ja"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_web.clone())) })) && ((c.contains(&V::S(String::from("use_system_linker.flag")), &v_web.clone()))) && ((c.contains(&V::S(String::from(": >")), &v_web.clone()))) && ((c.contains(&V::S(String::from("https://github.com/wangxin3531/ZLoader-Vega")), &v_web.clone()))) && ((c.contains(&V::S(String::from("https://github.com/wangxin3531/Vector-ZD")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.2.6 D：WebUI 三区底栏 + 四语言 + 换挡 + 安全清日志 + GitHub")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.2.6 D：WebUI 只当前 Tab 按需加载").unwrap_or_else(|| ((c.contains(&V::S(String::from("switchTab")), &v_web.clone()))) && ((c.contains(&V::S(String::from("loadHome()")), &v_web.clone()))) && ((c.contains(&V::S(String::from("loadModules()")), &v_web.clone()))) && ((c.contains(&V::S(String::from("loadSettings()")), &v_web.clone()))) && ((c.contains(&V::S(String::from("STATE.tab")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.2.6 D：WebUI 只当前 Tab 按需加载")), __ok, &V::N);
    let mut v_omk_hits = V::I(c.len(&c.call("re.findall", &[V::S(String::from("omk")), v_web.clone(), c.g("@re.I")], &[])) as i64);
    let __ok = (c.eq(&v_omk_hits.clone(), &V::I(0)));
    c.check(&V::S(String::from("v0.2.7 WebUI 去 OMK：全文不区分大小写 0 命中")), __ok, &c.join(&[V::S(c.fmt(&v_omk_hits.clone(), None))]));
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.2.7 WebUI 保留 MIUIX · Monet 品牌层").unwrap_or_else(|| (c.contains(&V::S(String::from("MIUIX · Monet")), &v_web.clone())));
    c.check(&V::S(String::from("v0.2.7 WebUI 保留 MIUIX · Monet 品牌层")), __ok, &V::N);
    let mut v_m3_hits = c.m(&v_web.clone(), "count", &[V::S(String::from("html[data-ui=\"m3\"]"))], &[]);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.2.7 WebUI M3 选择器 36 处").unwrap_or_else(|| (c.eq(&v_m3_hits.clone(), &V::I(36))));
    c.check(&V::S(String::from("v0.2.7 WebUI M3 选择器 36 处")), __ok, &c.join(&[V::S(c.fmt(&v_m3_hits.clone(), None))]));
    let mut v_backdrop_hits = c.m(&v_web.clone(), "count", &[V::S(String::from("backdrop-filter:none"))], &[]);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.2.7 WebUI M3 关闭毛玻璃（全屏页新增 4 处）").unwrap_or_else(|| (c.ge(&v_backdrop_hits.clone(), &V::I(4))));
    c.check(&V::S(String::from("v0.2.7 WebUI M3 关闭毛玻璃（全屏页新增 4 处）")), __ok, &c.join(&[V::S(c.fmt(&v_backdrop_hits.clone(), None))]));
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.2.7 WebUI M3 全宽底栏规则").unwrap_or_else(|| ((c.contains(&V::S(String::from("left:0;right:0;bottom:0;transform:none;width:100%;max-width:none;")), &v_web.clone()))) && ((c.contains(&V::S(String::from("html[data-ui=\"m3\"] .tabbar{")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.2.7 WebUI M3 全宽底栏规则")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("DT_VERDEF: i64 = 0x6fff_fffc")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("DT_VERDEFNUM: i64 = 0x6fff_fffd")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("struct ElfVerdef")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("struct ElfVerdaux")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn parse_verdef_table(")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("verdef_num > 256")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("v0.2.7 符号版本：DT_VERDEF/VERDEFNUM 常量与 ElfVerdef/ElfVerdaux 结构")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn find_symbol_in_elf_bytes(")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("want_ver: Option<&str>")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("unsafe fn scan_library_symbol(")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn versioned_dlsym(")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("libs: &[LoadedLib]")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("dlvsym")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("RTLD_NOLOAD")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("version_soname_is_safe")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("v0.2.7 符号版本：want_ver 贯通字节查找与磁盘库扫描")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("versioned_dlsym(soname, &name, required_ver, libs)")), &v_elf_prod.clone()))) && ((!c.contains(&V::S(String::from("let libs = loaded_libraries();")), &v_versioned_block.clone()))) && ((c.lt(&c.m(&v_versioned_block.clone(), "index", &[V::S(String::from("scan_library_symbol(lib, base_name, effective_ver)"))], &[]), &c.m(&v_versioned_block.clone(), "index", &[V::S(String::from("parsed_has_version"))], &[])))) && ((c.contains(&V::S(String::from("saw_version_section |= parsed_has_version")), &v_versioned_block.clone())));
    c.check(&V::S(String::from("v0.2.7-R2 / v0.5.5：versioned_dlsym 复用现成 libs，单双 @ 版本拆分后扫描")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("export_versions: Vec<Option<String>>")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("export_hidden: Vec<bool>")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("symbol_versions: HashMap<String, Option<String>>")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("symbol_hidden: HashMap<String, bool>")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("v0.2.7 私有导出记录默认/隐藏版本")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("TlsRelocUnsupported")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("TLS_TPREL offset")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("normalize_tls_align")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("alloc_tls_modid")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("TLS_ALLOC_COUNT")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("TLS_FREE_COUNT")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("v0.2.7 PT_TLS：TPREL 可诊断错误、tbss 与 modid 防回绕")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("PT_GNU_EH_FRAME: u32 = 0x6474_e550")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("PT_ARM_EXIDX: u32 = 0x7000_0001")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("phdr_copy: Option<std::sync::Arc<Vec<ElfPhdr>>>")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("fn copy_phdr_table(")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("PRIVATE_DLPI_ADDS")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("PRIVATE_DLPI_SUBS")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("zlb_private_unwind_find_exidx")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("__gnu_Unwind_Find_exidx")), &v_elf_src.clone())));
    c.check(&V::S(String::from("v0.2.7 异常展开：EH_FRAME/EXIDX、phdr 堆副本与 ARM32 查找")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.2.6 热修：WebUI 应用名与图标（getPackagesInfo JSON + appLabel + ksu://icon）").unwrap_or_else(|| ((c.contains(&V::S(String::from("ksu.getPackagesInfo(JSON.stringify(request)")), &v_web.clone()))) && ((c.contains(&V::S(String::from("p.appLabel || p.label || p.appName")), &v_web.clone()))) && ((c.contains(&V::S(String::from("class=\"app-icon\"")), &v_web.clone()))) && ((c.contains(&V::S(String::from("ksu://icon/")), &v_web.clone()))) && ((c.contains(&V::S(String::from("loading=\"lazy\"")), &v_web.clone()))) && ((c.contains(&V::S(String::from("onerror=")), &v_web.clone()))) && ((c.contains(&V::S(String::from("enabled_modules.list")), &v_web.clone()))) && ((c.contains(&V::S(String::from("data-module-toggle")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.2.6 热修：WebUI 应用名与图标（getPackagesInfo JSON + appLabel + ksu://icon）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn dump_trace_later(pid: i32, library: &str, trace_buf_addr: Option<usize>, trace_len_addr: Option<usize>)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn schedule_late_trace_once")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn should_schedule_late_trace(is_server: bool)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("should_schedule_late_trace(is_server)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("trace read once in first injection window")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("trace_buf_addr: Option<usize>")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("Some(addr) => addr")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("if id == \"LSPosed\" { primary_framework.as_str() } else { id }")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.8 任务1：late-trace 只保留 system_server，普通 App 首次同步读")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("enabled_modules.list")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("enabled_path.clone()")), &v_monitor_src.clone())));
    c.check(&V::S(String::from("v0.2.6 热修：monitor 监控 enabled_modules.list")), __ok, &V::N);
    let __ok = ((c.contains(&c.m(&c.join(&[V::S(String::from("version=")), V::S(c.fmt(&c.g("PKG_VER"), None))]), "encode", &[], &[]), &c.get(&c.g("new"), &V::S(String::from("module.prop")))))) && ((c.contains(&c.m(&c.join(&[V::S(String::from("versionCode=")), V::S(c.fmt(&c.g("VCODE"), None))]), "encode", &[], &[]), &c.get(&c.g("new"), &V::S(String::from("module.prop")))))) && ((c.contains(&V::S(String::from("crate::ZL_VERSION")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("v0.6.5-139")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/compat.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("v0.6.5-139")), &c.call("read_src_tree", &[V::S(String::from("companion/src"))], &[]))));
    c.check(&V::S(String::from("v1.0：module.prop 版本=确定性 ver / versionCode，运行时前缀 v0.6.5-139 且无 hash 自引用")), __ok, &V::N);
    let mut v_zyg_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/zygote.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_ebpf_common_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/common/src/lib.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_ebpf_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/ebpf/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_reload_sh = c.m(&c.get(&c.g("new"), &V::S(String::from("bin/reload_zloader.sh"))), "decode", &[], &[]);
    let mut v_service_sh = c.m(&c.get(&c.g("new"), &V::S(String::from("service.sh"))), "decode", &[], &[]);
    let __ok = ((c.contains(&V::S(String::from("pub fn is_nested_zygote_comm")), &v_zyg_src.clone()))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("app_zygote32")), V::S(String::from("app_zygote64")), V::S(String::from("webview_zygote32")), V::S(String::from("webview_zygote64"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_zyg_src.clone())) })) && ((c.contains(&V::S(String::from("pub fn is_isolated_app(uid: u32)")), &v_zyg_src.clone()))) && ((c.contains(&V::S(String::from("nested_zygote_comm_matches_app_and_webview_zygote_only")), &v_zyg_src.clone())));
    c.check(&V::S(String::from("v0.2.8 A：common 提供嵌套 Zygote 精确判定与隔离 UID 判定")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("pub fn is_nested_zygote_comm")), &v_ebpf_common_src.clone()))) && ((c.contains(&V::S(String::from("is_nested_zygote_comm")), &v_ebpf_src.clone()))) && ((c.contains(&V::S(String::from("is_nested_zygote_comm(&new_comm)")), &v_ebpf_src.clone()))) && ((c.contains(&V::S(String::from("is_nested_zygote_comm(&child_comm)")), &v_ebpf_src.clone()))) && ((c.contains(&V::S(String::from("ZYGOTE_NAME: &[u8] = b\"zygote64\"")), &v_ebpf_src.clone()))) && ((c.contains(&V::S(String::from("ZYGOTE_NAME_32: &[u8] = b\"zygote\\0\"")), &v_ebpf_src.clone())));
    c.check(&V::S(String::from("v0.2.8 A：eBPF 侧同一判定且主 zygote 仍精确放行")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("NESTED_ZYGOTE_SKIPPED")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("common::zygote::is_nested_zygote_comm(comm_bytes)")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("m.uid() == 0")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("comm == \"zygote64\" || comm == \"zygote\"")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("argv0 == b\"zygote64\" || argv0 == b\"zygote\"")), &v_mon_src.clone())));
    c.check(&V::S(String::from("v0.2.8 B：monitor seed 先跳过嵌套 Zygote，再 uid==0 + comm 精确 seed")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("common::zygote::is_nested_zygote_comm(&comm)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("common::zygote::is_nested_zygote_comm(&parent_comm)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("common::zygote::is_isolated_app(uid)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("Signal::SIGCONT")), &v_ldr_src.clone()))) && ((c.lt(&c.m(&v_ldr_src.clone(), "index", &[V::S(String::from("skip nested/isolated")), c.m(&v_ldr_src.clone(), "index", &[V::S(String::from("pub fn handle_proc_tp(pid: i32, uid: u32, config: &BridgeConfig, stop_ms: u32)"))], &[])], &[]), &c.m(&v_ldr_src.clone(), "index", &[V::S(String::from("let tracee = Tracee::new_at(pid, stop_ms);")), c.m(&v_ldr_src.clone(), "index", &[V::S(String::from("pub fn handle_proc_tp(pid: i32, uid: u32, config: &BridgeConfig, stop_ms: u32)"))], &[])], &[]))));
    c.check(&V::S(String::from("v0.2.8 B：loader tracepoint 在 attach 前安全放行并 SIGCONT")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("/ns/mnt")), &v_ldr_src.clone()))) && ((!c.contains(&V::S(String::from("/proc/{pid}/ns/")), &v_ldr_src.clone()))) && ((!c.contains(&V::S(String::from("observe_mount_namespace")), &v_ldr_src.clone()))) && ((!c.contains(&V::S(String::from("setns(")), &v_ldr_src.clone()))) && ((!c.contains(&V::S(String::from("unshare(")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.0 热修：loader 严禁读取目标进程 /proc/<pid>/ns/*（防 proc_ns_instantiate 预实例化）")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("/attr/current")), &v_zc.clone()))) && ((!c.contains(&V::S(String::from("peer_scontext")), &v_zc.clone())));
    c.check(&V::S(String::from("v0.3.0 热修：companion 严禁读取目标进程 /proc/<pid>/attr/current（防 attr inode 预实例化）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("custom_flags(libc::O_CLOEXEC)")), &v_lib_src.clone()))) && ((c.contains(&V::S(String::from("FdLeakProbe::new(\"after_specialize\")")), &v_lib_src.clone()))) && ((c.contains(&V::S(String::from("pub fn open_fd_count")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("pub struct FdLeakProbe")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("after_specialize_leaves_zero_leaked_fds")), &c.add(&v_lib_src.clone(), &c.call("read_merged", &[V::S(String::from("abi.rs"))], &[])))));
    c.check(&V::S(String::from("v0.2.8 C：载荷 fd 显式 O_CLOEXEC + FD 净增探针 + 单测")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("drop(exec_memfd)")), &v_elf_prod.clone()))) && ((c.contains(&V::S(String::from("memfd 只作为映射背书")), &v_elf_prod.clone())));
    c.check(&V::S(String::from("v0.2.8 C：私有 ELF 装载后立即 drop memfd，磁盘库 FD 不驻留")), __ok, &V::N);
    let __ok = (c.all_of(c.iter(&V::L(vec![V::S(String::from("lifecycle={lifecycle}")), V::S(String::from("nested_zygote_skipped={nested_zygote_skipped}")), V::S(String::from("reload_count={reload_count}"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_mon_src.clone())) })) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("LIFECYCLE_POST_FS")), V::S(String::from("LIFECYCLE_BOOT_WAIT")), V::S(String::from("LIFECYCLE_ACTIVE")), V::S(String::from("LIFECYCLE_LATE_LOAD")), V::S(String::from("LIFECYCLE_RELOADING")), V::S(String::from("LIFECYCLE_CIRCUIT_OPEN"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_mon_src.clone())) })) && ((c.contains(&V::S(String::from("runtime_state_formats_lifecycle_and_reload_counters")), &v_mon_src.clone())));
    c.check(&V::S(String::from("v0.2.8 D：runtime_state 新字段 lifecycle/nested_zygote_skipped/reload_count 且值受限")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("SignalKind::user_defined1()")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("SignalKind::terminate()")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("handle_soft_reload")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("handle_sigterm")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("refresh_scope_from_disk")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("tokio::select!")), &v_mon_src.clone())));
    c.check(&V::S(String::from("v0.2.8 E：SIGUSR1 同进程刷新，SIGTERM 落盘后优雅退出")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("--soft")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("kill -USR1")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("SOFT_RELOAD")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("SOFT_RELOAD_FAILED")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("kill -9")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("kill -TERM")), &v_reload_sh.clone())));
    c.check(&V::S(String::from("v0.2.8 F：reload 支持 --soft，仅 USR1 不杀进程")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("kill -TERM")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("kill -9")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("-lt 10")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("/system/bin/sleep 0.2")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("-lt 20")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("/system/bin/sleep 0.4")), &v_reload_sh.clone())));
    c.check(&V::S(String::from("v0.2.8 F：reload 先 TERM 等 ≤2s 再 KILL，健康等待 ≤8s")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("ensure_staging")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("late staging rebuilt")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("liblsposed_loader.so")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("liblsposed.so")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("enabled_modules.list")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("staging_ready")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("late_stage_last")), &v_service_sh.clone()))) && ((c.contains(&V::S(String::from("late_conflict_check")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("CONFLICT_ABORT")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("late_stage_ok")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("late_stage_ok")), &v_service_sh.clone()))) && ((c.contains(&V::S(String::from("boot_guard.cnt")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("ZLB_LATE_LOAD=1")), &v_service_sh.clone()))) && ((c.contains(&V::S(String::from("reload_zloader.sh")), &v_service_sh.clone())));
    c.check(&V::S(String::from("v0.2.8 G：late-load staging 幂等重建 loader/payload/list，不整体 rm -rf")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("sys.boot_completed")), &v_service_sh.clone()))) && ((c.contains(&V::S(String::from("late-load: staging missing")), &v_service_sh.clone()))) && ((c.contains(&V::S(String::from("ZLB_LATE_LOAD=1")), &v_service_sh.clone())));
    c.check(&V::S(String::from("v0.2.8 G：service 在 boot_completed 且 staging 缺失时自动拉起")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 H：WebUI 版本串、零中断热刷按钮与 lifecycle/reload/nested 透出").unwrap_or_else(|| ((c.ge(&c.m(&v_web.clone(), "count", &[c.g("VER")], &[]), &V::I(5)))) && ((c.contains(&V::S(String::from("btn-soft")), &v_web.clone()))) && ((c.contains(&V::S(String::from("softReload")), &v_web.clone()))) && ((c.contains(&V::S(String::from("--soft")), &v_web.clone()))) && ((c.contains(&V::S(String::from("lifecycle")), &v_web.clone()))) && ((c.contains(&V::S(String::from("reload_count")), &v_web.clone()))) && ((c.contains(&V::S(String::from("nested_zygote_skipped")), &v_web.clone()))) && ((c.contains(&V::S(String::from("reload=")), &v_web.clone()))) && ((c.contains(&V::S(String::from("nested=")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.3.0 H：WebUI 版本串、零中断热刷按钮与 lifecycle/reload/nested 透出")), __ok, &V::N);
    let __ok = ((c.contains(&c.join(&[V::S(String::from("version=")), V::S(c.fmt(&c.g("PKG_VER"), None))]), &v_mp.clone()))) && ((c.contains(&c.join(&[V::S(String::from("versionCode=")), V::S(c.fmt(&c.g("VCODE"), None))]), &v_mp.clone()))) && ((c.contains(&V::S(String::from("author=wangxin3531 / Mufanc")), &v_mp.clone()))) && ((c.contains(&V::S(String::from(if c.variant == "debug" { "updateJson=https://raw.githubusercontent.com/wangxin3531/ZLoader-Vega/main/update-debug.json" } else { "updateJson=https://raw.githubusercontent.com/wangxin3531/ZLoader-Vega/main/update.json" })), &v_mp.clone()))) && ((!c.contains(&V::S(String::from("LICENSE")), &v_mp.clone())));
    c.check(&V::S(String::from("v0.4.5 H：module.prop 版本/作者正确，updateJson 指向稳定更新清单")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("pub(crate) fn is_child_zygote_status(status: &str, uid: u32) -> bool")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("line.strip_prefix(\"Groups:\")")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("rest.trim().is_empty()")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("is_child_zygote_status(&status, uid)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("uid % 100_000 == 1053")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("skip child_zygote: empty Groups")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("empty_groups_marks_child_zygote_only_for_normal_app_uid")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.0 hotfix AppZygote：tracepoint 在 attach 前按 Groups 空指纹识别 child zygote")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("pub fn is_child_zygote(&self) -> bool")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/zygote.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("specialize.is_child_zygote()")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("is_child_zygote_32")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("note_nested_zygote_skip()")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.0 hotfix AppZygote：uprobe 路径读取 SpecializeArgs.is_child_zygote 并跳过")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("c.ends_with(b\"_zygote\")")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/zygote.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("c.ends_with(b\"_zygote\")")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/common/src/lib.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("detector_zygote")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/zygote.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("nested_zygote_comm_handles_newline_and_suffix")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/common/src/lib.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]))));
    c.check(&V::S(String::from("v0.3.0 hotfix AppZygote：comm 去 CR/LF + *_zygote 后缀规则（common 与 ebpf-common 同步）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("AID_WEBVIEW_ZYGOTE")), &v_ebpf_src.clone()))) && ((c.contains(&V::S(String::from("(gid as u32) % 100_000 == AID_WEBVIEW_ZYGOTE")), &v_ebpf_src.clone()))) && ((c.contains(&V::S(String::from("(uid as u32) % 100_000 == AID_WEBVIEW_ZYGOTE")), &v_ebpf_src.clone())));
    c.check(&V::S(String::from("v0.3.0 hotfix AppZygote：eBPF 放行 AID_WEBVIEW_ZYGOTE=1053（setresgid / specialize 两路）")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("/ns/mnt")), &v_ldr_src.clone()))) && ((!c.contains(&V::S(String::from("/proc/{pid}/attr/current")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("skip child_zygote")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("Signal::SIGCONT")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.0 hotfix AppZygote：0 新增 ns / attr 探测，提前 return 仍发 SIGCONT")), __ok, &V::N);
    let mut v_diag_sh = c.m(&c.get(&c.g("new"), &V::S(String::from("bin/export_diag.sh"))), "decode", &[], &[]);
    let __ok = ((c.contains(&V::S(String::from("bin/export_diag.sh")), &v_names.clone()))) && ((c.eq(&c.bitand(&c.rshift(&c.attr(&c.m(&v_z.clone(), "getinfo", &[V::S(String::from("bin/export_diag.sh"))], &[]), "external_attr"), &V::I(16)), &V::I(511)), &V::I(493))));
    c.check(&V::S(String::from("v0.3.0 A：export_diag.sh 纳入成品包且 0755")), __ok, &V::N);
    let mut v__diag_src = c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/diag.rs"))], &[]);
    let __ok = (c.all_of(c.iter(&V::L(vec![V::S(String::from("--diag --vardir")), V::S(String::from("DIAG_OK|")), V::S(String::from("DIAG_FAIL|")), V::S(String::from("uname -a")), V::S(String::from("/debug_ramdisk/zloader-builtin/zloader"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_diag_sh.clone())) })) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("/sdcard/Download")), V::S(String::from("诊断包-")), V::S(String::from("DIAG_SUM|")), V::S(String::from("kern_rel")), V::S(String::from("ro.build.version.release")), V::S(String::from("ro.build.version.sdk")), V::S(String::from("ro.product.model")), V::S(String::from("runtime_state")), V::S(String::from("module_status.state")), V::S(String::from("boot_guard.cnt")), V::S(String::from("conflict.state")), V::S(String::from("allow.list")), V::S(String::from("deny.list")), V::S(String::from("enabled_modules.list")), V::S(String::from("scope_detail.state")), V::S(String::from("inject.log")), V::S(String::from("seed.log")), V::S(String::from("standalone_manager"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__diag_src.clone())) })) && ((!c.contains(&V::S(String::from("ro.serialno")), &v_diag_sh.clone()))) && ((!c.contains(&V::S(String::from("IMEI")), &v_diag_sh.clone()))) && ((!c.contains(&V::S(String::from("MAC")), &v_diag_sh.clone()))) && ((!c.contains(&V::S(String::from("SSID")), &v_diag_sh.clone())));
    c.check(&V::S(String::from("v0.5.9 M2：诊断脚本为薄入口，采集字段全部在原生 --diag")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 终版：WebUI 三区底栏 + 只读作用域弹窗").unwrap_or_else(|| (c.all_of(c.iter(&V::L(vec![V::S(String::from("home")), V::S(String::from("modules")), V::S(String::from("settings"))])), |c: &Ctx, __t: V| -> bool { let v_i = __t.clone(); (c.contains(&c.join(&[V::S(String::from("data-tab=\"")), V::S(c.fmt(&v_i.clone(), None)), V::S(String::from("\""))]), &v_web.clone())) })) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("home")), V::S(String::from("modules")), V::S(String::from("settings"))])), |c: &Ctx, __t: V| -> bool { let v_i = __t.clone(); (c.contains(&c.join(&[V::S(String::from("id=\"view-")), V::S(c.fmt(&v_i.clone(), None)), V::S(String::from("\""))]), &v_web.clone())) })) && ((!c.contains(&V::S(String::from("data-tab=\"scope\"")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("id=\"view-scope\"")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("openAppPicker")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("renderPicker")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("saveScopeEntries")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("removeScopeEntry")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("SCOPE_BEGIN")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("SCOPE_END")), &v_web.clone()))) && ((c.contains(&V::S(String::from("scope_detail.state")), &v_web.clone()))) && ((c.contains(&V::S(String::from("scope-sheet-search")), &v_web.clone()))) && ((c.contains(&V::S(String::from("scopeReadonlyHint")), &v_web.clone()))) && ((c.contains(&V::S(String::from("metric-scope")), &v_web.clone()))) && ((c.contains(&V::S(String::from("ksu.getPackagesInfo")), &v_web.clone()))) && ((c.contains(&V::S(String::from("window.$packageManager")), &v_web.clone()))) && ((c.contains(&V::S(String::from("STATE.pkgMap")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.3.0 终版：WebUI 三区底栏 + 只读作用域弹窗")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 终版：概览一键同步 + 设置外部作用域开关").unwrap_or_else(|| ((c.contains(&V::S(String::from("btn-sync")), &v_web.clone()))) && ((c.contains(&V::S(String::from("syncAndReload")), &v_web.clone()))) && ((c.contains(&V::S(String::from("zl_scope_sync")), &v_web.clone()))) && ((c.contains(&V::S(String::from("reload_zloader.sh --soft")), &v_web.clone()))) && ((c.contains(&V::S(String::from("expand_external_scope.flag")), &v_web.clone()))) && ((c.contains(&V::S(String::from("sw-expand-external")), &v_web.clone()))) && ((c.contains(&V::S(String::from("setExpandExternal")), &v_web.clone()))) && ((c.contains(&V::S(String::from("EXPAND_OK")), &v_web.clone()))) && ((c.contains(&V::S(String::from("scopeSyncTitle")), &v_web.clone()))) && ((c.contains(&V::S(String::from("expandExternal")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.3.0 终版：概览一键同步 + 设置外部作用域开关")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("expand_external_scope")), &v__diag_src.clone()))) && ((!c.contains(&V::S(String::from("expand_external_scope=0|1")), &v__diag_src.clone())));
    c.check(&V::S(String::from("v0.5.9：原生诊断透出 expand_external_scope 布尔字段")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 C：WebUI 导出诊断包入口与 DIAG_OK 解析").unwrap_or_else(|| ((c.contains(&V::S(String::from("btn-export-diag")), &v_web.clone()))) && ((c.contains(&V::S(String::from("export_diag.sh")), &v_web.clone()))) && ((c.contains(&V::S(String::from("DIAG_OK|")), &v_web.clone()))) && ((c.contains(&V::S(String::from("diagExported")), &v_web.clone()))) && ((c.contains(&V::S(String::from("diagExportFail")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.3.0 C：WebUI 导出诊断包入口与 DIAG_OK 解析")), __ok, &V::N);
    let __ok = ((c.contains(&c.m(&c.join(&[V::S(String::from("version=")), V::S(c.fmt(&c.g("PKG_VER"), None))]), "encode", &[], &[]), &c.get(&c.g("new"), &V::S(String::from("module.prop")))))) && ((c.contains(&c.m(&c.join(&[V::S(String::from("versionCode=")), V::S(c.fmt(&c.g("VCODE"), None))]), "encode", &[], &[]), &c.get(&c.g("new"), &V::S(String::from("module.prop")))))) && ((c.contains(&V::S(String::from("crate::ZL_VERSION")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("v0.6.5-139")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/compat.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("v0.6.5-139")), &c.call("read_src_tree", &[V::S(String::from("companion/src"))], &[]))));
    c.check(&V::S(String::from("v1.0：版本统一为确定性 ver / versionCode，二进制不内嵌 hash")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 D：WebUI 版本串与四语言终版文案").unwrap_or_else(|| ((c.ge(&c.m(&v_web.clone(), "count", &[c.g("VER")], &[]), &V::I(5)))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("scopeReadonlyHint")), V::S(String::from("scopeSyncTitle")), V::S(String::from("expandExternal")), V::S(String::from("syncScope")), V::S(String::from("diagExport")), V::S(String::from("scopeUid"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_web.clone())) })) && ((c.ge(&c.m(&v_web.clone(), "count", &[V::S(String::from("zh-CN"))], &[]), &V::I(1)))) && ((c.ge(&c.m(&v_web.clone(), "count", &[V::S(String::from("zh-TW"))], &[]), &V::I(1)))) && ((c.ge(&c.m(&v_web.clone(), "count", &[V::S(String::from("\"en\""))], &[]), &V::I(1)))) && ((c.ge(&c.m(&v_web.clone(), "count", &[V::S(String::from("\"ja\""))], &[]), &V::I(1)))));
    c.check(&V::S(String::from("v0.3.0 D：WebUI 版本串与四语言终版文案")), __ok, &V::N);
    let mut v_allow_src = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("config/allow.list"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((!c.contains(&V::S(String::from("com.coloros.calculator")), &v_allow_src.clone()))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("uid:1000")), V::S(String::from("uid:2000")), V::S(String::from("org.matrix.vector.manager"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_allow_src.clone())) }));
    c.check(&V::S(String::from("v0.3.0：默认白名单净化（无测试包残留，仅保留系统 uid 与 manager）")), __ok, &V::N);
    let mut v_svc_src = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("service.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_pfd_src = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("post-fs-data.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_diag_src = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("bin/export_diag.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_uninst_src = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("uninstall.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__rot = c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/log_rotate.rs"))], &[]);
    let __ok = ((c.contains(&V::S(String::from("--rotate-logs")), &v_svc_src.clone()))) && ((!c.contains(&V::S(String::from("log_policy.conf")), &v_svc_src.clone()))) && ((c.contains(&V::S(String::from("TAIL_LINES: usize = 120")), &v__rot.clone()))) && ((c.contains(&V::S(String::from("max_kb")), &v__rot.clone()))) && ((c.contains(&V::S(String::from("keep_backup")), &v__rot.clone())));
    c.check(&V::S(String::from("v0.5.9：service.sh 调 --rotate-logs，策略与 120 行尾部在原生实现")), __ok, &V::N);
    let __ok = (c.eq(&c.m(&v_svc_src.clone(), "count", &[V::S(String::from("rotate_log() {"))], &[]), &V::I(0)));
    c.check(&V::S(String::from("v0.5.9：service.sh 已无 Shell rotate_log 定义（唯一实现在 zloader）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("clean_on_boot")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("log_policy.conf")), &v_pfd_src.clone())));
    c.check(&V::S(String::from("v0.3.0：post-fs-data.sh 含 clean_on_boot 开机清理分支")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("diag_keep")), &v__diag_src.clone()))) && ((c.contains(&V::S(String::from("log_max_kb")), &v__diag_src.clone()))) && ((c.contains(&V::S(String::from("log_keep_backup")), &v__diag_src.clone()))) && ((c.contains(&V::S(String::from("log_clean_on_boot")), &v__diag_src.clone()))) && ((c.contains(&V::S(String::from("expand_external_scope")), &v__diag_src.clone())));
    c.check(&V::S(String::from("v0.5.9：原生诊断按 diag_keep 裁剪并透出日志策略字段")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("kill -TERM")), &v_uninst_src.clone()))) && ((c.contains(&V::S(String::from("zloader.pid")), &v_uninst_src.clone()))) && ((c.contains(&V::S(String::from("companion.pid")), &v_uninst_src.clone())));
    c.check(&V::S(String::from("v0.3.0：uninstall.sh 先 SIGTERM 优雅退出守护再清残留")), __ok, &V::N);
    let mut v_ebpf_v030 = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/ebpf/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_zl_sync_src = c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/sync_scope.rs"))], &[]);
    let __ok = ((!c.contains(&V::S(String::from("bpf_probe_read_kernel(&(*task).thread_info).unwrap()")), &v_ebpf_v030.clone()))) && ((c.contains(&V::S(String::from("Err(_) => return false")), &v_ebpf_v030.clone())));
    c.check(&V::S(String::from("v0.3.0：eBPF is_32_bit 不再 .unwrap()（读线程信息失败安全回退 false）")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0：WebUI 日志策略控件 + 只读作用域弹窗 + 严格串联").unwrap_or_else(|| ((c.contains(&V::S(String::from("log_policy.conf")), &v_web.clone()))) && ((c.contains(&V::S(String::from("val-log-max")), &v_web.clone()))) && ((c.contains(&V::S(String::from("sw-clean-boot")), &v_web.clone()))) && ((c.contains(&V::S(String::from("logMaxTitle")), &v_web.clone()))) && ((c.contains(&V::S(String::from("cleanBoot")), &v_web.clone()))) && ((c.contains(&V::S(String::from("scope_detail.state")), &v_web.clone()))) && ((c.contains(&V::S(String::from("scope-sheet-search")), &v_web.clone()))) && ((c.contains(&V::S(String::from("SYNC_OK")), &v_web.clone()))) && ((c.contains(&V::S(String::from("POLICY_OK")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.3.0：WebUI 日志策略控件 + 只读作用域弹窗 + 严格串联")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("saveScopeEntries")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("data-scope-remove")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("data-picker-pkg")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("target + \".tmp\"")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("config/allow.list")), &v_web.clone())));
    c.check(&V::S(String::from("v0.3.0：WebUI 三区后不再保留 allow/deny 在线编辑器")), __ok, &V::N);
    let mut v__priv_files = V::L(vec![V::S(String::from("capture_boot_logcat.sh")), V::S(String::from("collect_stage2_logs.sh")), V::S(String::from("verify_device.ps1"))]);
    let mut v__priv_hit = V::L(vec![]);
    for __it12 in c.iter(&v__priv_files.clone()) {
    let mut v__fn = __it12.clone();
        let mut v__fp = c.call("os.path.join", &[c.g("RUST"), V::S(String::from("scripts")), v__fn.clone()], &[]);
        if c.tb(&c.call("os.path.exists", &[v__fp.clone()], &[])) {
            let mut v__t = c.open_read(&[v__fp.clone()], &[("encoding", V::S(String::from("utf-8"))), ("errors", V::S(String::from("ignore")))]);
            if ((c.contains(&V::S(String::from("/Users/VIP")), &v__t.clone()))) || ((c.contains(&V::S(String::from("/c/Users/VIP")), &v__t.clone()))) || ((c.contains(&V::S(String::from("C:\\Users\\VIP")), &v__t.clone()))) {
                push(&mut v__priv_hit, v__fn.clone());
            }
        }
    }
    let __ok = !(c.tb(&v__priv_hit.clone()));
    c.check(&V::S(String::from("v0.3.0：交付采集脚本不含本机用户硬编码路径")), __ok, &c.m(&V::S(String::from(",")), "join", &[v__priv_hit.clone()], &[]));
    let mut v_readme = c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("README.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((!c.contains(&V::S(String::from("v0.1-beta7")), &v_readme.clone()))) && ((!c.contains(&V::S(String::from("vector-zd/")), &v_readme.clone()))) && ((c.contains(&V::S(String::from("unmap_uprobes")), &v_readme.clone()))) && ((c.contains(&V::S(String::from("tracepoint")), &v_readme.clone())));
    c.check(&V::S(String::from("v0.3.0：README 移除过期 beta 索引与目录残留，含多 eBPF 共存说明")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("read_volatile(&event.new_comm[i])")), &v_ebpf_v030.clone()))) && ((c.contains(&V::S(String::from("read_volatile(&event._comm[i])")), &v_ebpf_v030.clone()))) && ((!c.contains(&V::S(String::from("is_nested_zygote_comm(&event.new_comm)")), &v_ebpf_v030.clone()))) && ((!c.contains(&V::S(String::from("is_nested_zygote_comm(&event._comm)")), &v_ebpf_v030.clone())));
    c.check(&V::S(String::from("v0.3.0 scope：eBPF task 事件先固定偏移栈拷贝再判 nested")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn note_nested_zygote_skip()")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("NESTED_ZYGOTE_SKIPPED.fetch_add(1, Ordering::Relaxed);")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("publish_runtime_state();")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("nested_zygote_skipped")), &v_monitor_src.clone())));
    c.check(&V::S(String::from("v0.3.0 scope：nested_zygote_skip 计数后立即发布 runtime_state")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("pub(crate) fn filter_modules_for_process(")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("filter_modules_for_process(")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("skip empty_dispatch: uid={uid} pkg={pkg}")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("filter_modules_for_process_cached(")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("read_enabled_modules_with_path()")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("&pkg")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.0 scope：loader 按进程过滤模块清单并在 tracepoint 空派发时 SIGCONT 返回")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("collect_module_scope_entries")), &v_zl_sync_src.clone()))) && ((c.contains(&V::S(String::from("module_scopes_dir()")), &v_zl_sync_src.clone()))) && ((c.contains(&V::S(String::from("module_scopes={}")), &v_zl_sync_src.clone()))) && ((c.contains(&V::S(String::from("Vec::new()")), &v_zl_sync_src.clone()))) && ((!c.contains(&V::S(String::from("std::process::exit(2)")), &v_zl_sync_src.clone())));
    c.check(&V::S(String::from("v0.3.0 scope：zl_scope_sync 扫描模块 scopes 且无 Vector DB 时仍继续")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("--stage --mirror-only")), &v_svc_src.clone()))) && ((!c.contains(&V::S(String::from("SCOPE_SRC=\"$MODDIR/config/scopes\"")), &v_svc_src.clone()))) && ((c.contains(&V::S(String::from("SCOPE_SRC=\"$VARDIR/scopes\"")), &v_sa.clone()))) && ((c.contains(&V::S(String::from("SCOPE_DST=\"$MIRROR_DIR/scopes\"")), &v_sa.clone()))) && ((!c.contains(&V::S(String::from("SCOPE_DST=\"$VARDIR/scopes\"")), &v_sa.clone())));
    c.check(&V::S(String::from("v0.5.9 scope：service 镜像收口 --stage --mirror-only，真源仍是 VARDIR/scopes")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 scope：WebUI 模块页四模式面板与双写热生效").unwrap_or_else(|| ((c.contains(&V::S(String::from("data-module-scope")), &v_web.clone()))) && ((c.contains(&V::S(String::from("scope-mode-grid")), &v_web.clone()))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("scopeGlobal")), V::S(String::from("scopeSystem")), V::S(String::from("scopeScoped")), V::S(String::from("scopeNone"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_web.clone())) })) && ((c.contains(&V::S(String::from("pm list packages -3")), &v_web.clone()))) && ((c.contains(&V::S(String::from("SCOPE_OK")), &v_web.clone()))) && ((c.contains(&V::S(String::from("config/scopes")), &v_web.clone()))) && ((c.contains(&V::S(String::from("zl_scope_sync")), &v_web.clone()))) && ((c.contains(&V::S(String::from("chmod 0755 \\\"${R%/*}\\\" \\\"${P%/*}\\\"")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.3.0 scope：WebUI 模块页四模式面板与双写热生效")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 webui-scope：moduleScopeCmd 管道符已正确引用").unwrap_or_else(|| ((!c.contains(&V::S(String::from("echo MS|FILE")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("echo MS|ABSENT")), &v_web.clone()))) && ((c.contains(&V::S(String::from("echo 'MS|FILE'")), &v_web.clone()))) && ((c.contains(&V::S(String::from("echo 'MS|ABSENT'")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.3.0 webui-scope：moduleScopeCmd 管道符已正确引用")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 webui-scope：模块列表 shell 端过滤非法模块 ID").unwrap_or_else(|| (c.contains(&V::S(String::from("case \\\"$id\\\" in *[!A-Za-z0-9._-]*|*..*) continue")), &v_web.clone())));
    c.check(&V::S(String::from("v0.3.0 webui-scope：模块列表 shell 端过滤非法模块 ID")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 webui-scope：moduleScopeCmd / scopeSaveCmd 双入口校验模块 ID").unwrap_or_else(|| ((c.contains(&V::S(String::from("if (!MOD_ID_RE.test(id)) return \"echo 'BADID'; exit 2\";")), &v_web.clone()))) && ((c.ge(&c.m(&v_web.clone(), "count", &[V::S(String::from("if (!MOD_ID_RE.test(id))"))], &[]), &V::I(3)))) && ((c.contains(&V::S(String::from("(?!.*\\.\\.)")), &v_web.clone()))) && ((c.contains(&V::S(String::from("if (!/^(global|system|scoped|none)$/.test(mode))")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.3.0 webui-scope：moduleScopeCmd / scopeSaveCmd 双入口校验模块 ID")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 webui-scope：仅系统服务提示包含密钥模块/闪退引导").unwrap_or_else(|| ((c.contains(&V::S(String::from("scopeSystemHint")), &v_web.clone()))) && ((c.contains(&V::S(String::from("密钥")), &v_web.clone()))) && ((c.contains(&V::S(String::from("闪退")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.3.0 webui-scope：仅系统服务提示包含密钥模块/闪退引导")), __ok, &V::N);
    let mut v_scope_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/scope.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.contains(&V::S(String::from("pub enum ModuleCategory")), &v_scope_src.clone()))) && ((c.contains(&V::S(String::from("pub fn classify_external_module")), &v_scope_src.clone()))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("KeymintSystem")), V::S(String::from("ApplistHide")), V::S(String::from("SeccompFilter")), V::S(String::from("Generic"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_scope_src.clone())) })) && ((c.contains(&V::S(String::from("FRAMEWORK_MODULE_IDS")), &v_scope_src.clone()))) && ((c.contains(&V::S(String::from("is_framework_module")), &v_scope_src.clone())));
    c.check(&V::S(String::from("v0.3.0 ksu-auto：common 纯函数分类器覆盖四类与框架排除")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn compose_synced(raw: &[String], deny: &[String])")), &v_zs.clone()))) && ((!c.contains(&V::S(String::from("for entry in module_scopes")), &v_zs.clone()))) && ((!c.contains(&V::S(String::from("for entry in external")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("compose_synced(&raw, &deny)")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("collect_module_scope_entries(&enabled, &runtime_scopes)")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("module_scopes={}")), &v_zs.clone())));
    c.check(&V::S(String::from("v0.3.0 decouple：allow.list 自动区块只收 Vector raw，第三方 scope 不再混写")), __ok, &V::N);
    let __ok = (c.all_of(c.iter(&V::L(vec![V::S(String::from("module_scope_extras")), V::S(String::from("ScopeOrigin::ModuleScope")), V::S(String::from("scope_plan_with_extras")), V::S(String::from("module_scope_watch_paths")), V::S(String::from("watch.replace_paths")), V::S(String::from("module_categories.state"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_monitor_src.clone())) })) && ((c.contains(&V::S(String::from("for id in modules")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("refresh_lsposed_uids(&plan.base_entries")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("parse_scope_keys(&plan.merged")), &v_monitor_src.clone())));
    c.check(&V::S(String::from("v0.3.0 decouple：monitor 直接消费 scopes 且只并入 merged")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("MediaProvider")), &v_scope_src.clone()))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("fusehide")), V::S(String::from("fuse_hide")), V::S(String::from("mediaprovider")), V::S(String::from("media_provider"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_scope_src.clone())) })) && ((c.contains(&V::S(String::from("MEDIA_PROVIDER_SCOPE_ENTRIES")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("com.android.providers.media.module")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("com.google.android.providers.media.module")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("com.android.providers.media")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("ModuleCategory::MediaProvider")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("fusehide_defaults_to_three_media_provider_packages")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("old_generic_auto_file_migrates_to_media_provider")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("manual_fusehide_file_is_never_overwritten")), &v_zs.clone())));
    c.check(&V::S(String::from("v0.3.0 media-provider：分类、默认两包与自动迁移/手工保护")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 webui-media：四语言标签与炭灰夜景主题不回退纯黑").unwrap_or_else(|| ((c.eq(&c.m(&v_web.clone(), "count", &[V::S(String::from("catMedia:"))], &[]), &V::I(4)))) && ((c.contains(&V::S(String::from("存储路径 / MediaProvider")), &v_web.clone()))) && ((c.contains(&V::S(String::from("Storage / MediaProvider")), &v_web.clone()))) && ((c.contains(&V::S(String::from("--bg:#1b1d22")), &v_web.clone()))) && ((c.contains(&V::S(String::from("--card-solid:#262930")), &v_web.clone()))) && ((c.contains(&V::S(String::from("--bg:#1d2026")), &v_web.clone()))) && ((c.contains(&V::S(String::from("--card-solid:#272b33")), &v_web.clone()))) && ((c.contains(&V::S(String::from("--bg:#0a0f0d")), &v_web.clone()))) && ((c.contains(&V::S(String::from("--card-solid:#1a221e")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.3.0 webui-media：四语言标签与炭灰夜景主题不回退纯黑")), __ok, &V::N);
    let __ok = (c.all_of(c.iter(&V::L(vec![V::S(String::from("bridge_external_module_scope")), V::S(String::from("scope_pkg_is_valid")), V::S(String::from("scope_uid_value")), V::S(String::from("module_id_is_safe")), V::S(String::from("read_external_file")), V::S(String::from("symlink_metadata")), V::S(String::from("trim_end_matches(['!', '?'])"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_zs.clone())) })) && ((!c.contains(&V::S(String::from("/data/adb/modules/<module_id>")), &v_zs.clone())));
    c.check(&V::S(String::from("v0.3.0 ksu-auto：zl_scope_sync 只读桥接与路径/符号链接防护")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("AUTO_HEADER_PREFIX")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("# auto-classified: {}")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("has_manual")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("origin: \"manual\"")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("module_categories.state")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("auto_classified={auto_classified}")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("bridged={bridged}")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("--no-auto-classify")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("KeymintSystem")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("SECCOMP_FILTER")), &v_zs.clone())));
    c.check(&V::S(String::from("v0.3.0 ksu-auto：手工锁定/自动头可更新/状态摘要/参数与计数")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 media-provider：不误标建议收窄、不误报 system_server 重启").unwrap_or_else(|| ((c.contains(&V::S(String::from("var suggest = (c.category === \"seccomp_filter\" || c.category === \"generic\") && c.source === \"default\";")), &v_web.clone()))) && ((c.contains(&V::S(String::from("return c.category === \"keymint_system\" || c.category === \"applist_hide\";")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("media_provider")), &c.get(&c.m(&c.get(&c.m(&v_web.clone(), "split", &[V::S(String::from("var suggest =")), V::I(1)], &[]), &V::I(1)), "split", &[V::S(String::from(";")), V::I(1)], &[]), &V::I(0))))));
    c.check(&V::S(String::from("v0.3.0 media-provider：不误标建议收窄、不误报 system_server 重启")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 ksu-ui：概览/模块初始化卡、确认热刷、恢复自动归类").unwrap_or_else(|| (c.all_of(c.iter(&V::L(vec![V::S(String::from("scope-init-home")), V::S(String::from("scope-init-modules")), V::S(String::from("data-scope-init-confirm")), V::S(String::from("data-scope-init-adjust")), V::S(String::from("scope-restore-auto")), V::S(String::from("scope_init.stamp")), V::S(String::from("module_categories.state")), V::S(String::from("scopeInitSuggest"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_web.clone())) })) && ((c.contains(&V::S(String::from("confirmScopeInit")), &v_web.clone()))) && ((c.contains(&V::S(String::from("restoreAutoScope")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.3.0 ksu-ui：概览/模块初始化卡、确认热刷、恢复自动归类")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 ksu-ui：四语言分类/初始化/建议重启词条齐备").unwrap_or_else(|| ((c.eq(&c.m(&v_web.clone(), "count", &[V::S(String::from("catKeymint:"))], &[]), &V::I(4)))) && ((c.eq(&c.m(&v_web.clone(), "count", &[V::S(String::from("catApplist:"))], &[]), &V::I(4)))) && ((c.eq(&c.m(&v_web.clone(), "count", &[V::S(String::from("scopeInitTitle:"))], &[]), &V::I(4)))) && ((c.eq(&c.m(&v_web.clone(), "count", &[V::S(String::from("scopeInitDoneRestart:"))], &[]), &V::I(4)))) && ((c.eq(&c.m(&v_web.clone(), "count", &[V::S(String::from("scopeRestoreAuto:"))], &[]), &V::I(4)))));
    c.check(&V::S(String::from("v0.3.0 ksu-ui：四语言分类/初始化/建议重启词条齐备")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 ksu-ui：单应用/独立范围显示与手工全局锁定").unwrap_or_else(|| ((c.contains(&V::S(String::from("then sm=system; else sm=scoped; fi;")), &v_web.clone()))) && ((c.contains(&V::S(String::from("printf '%s\\\\n' '*'")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("rm -f \\\"$R\\\" \\\"$P\\\" || exit 6;")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.3.0 ksu-ui：单应用/独立范围显示与手工全局锁定")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("ZLOADER_VARDIR=\"$VARDIR\" \"$MODDIR/bin/zl_scope_sync\"")), &v_sa.clone()))) && ((c.contains(&V::S(String::from("\"$MODDIR/bin/zl_scope_sync\" >> \"$LOG\"")), &v_svc_src.clone()))) && ((c.contains(&V::S(String::from("std::env::var(\"ZLOADER_MODDIR\")")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("module_root().join(\"modules\")")), &v_zs.clone())));
    c.check(&V::S(String::from("v0.3.0 ksu-auto：常驻/临时 Root 均默认自动分类且模块根可推导")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("tracee.arg(config.entry_sp, &backup, 1)")), &v_ldr_src.clone()))) && ((!c.contains(&V::S(String::from("read_pid_uid(pid)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("skip empty_dispatch")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("path=uprobe")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("post-attach x1/r1")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("filter_modules_for_process(")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.8 任务2：uprobe attach 后读 x1/r1 真实 uid 再判空派发")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn module_ids_summary")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("mods={mods_summary}")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("mods_bytes={mods_len}")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.0 observability：boot cfg 落盘日志同时记录模块 ID 摘要")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn process_has_library")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("already loaded, skip")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn wait_syscall_stop")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("write_boot_cfg(")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("ptrace::detach(tracee.pid, None)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("system_server")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.0 late-inject：reinject 先判 maps 已加载，再写 boot cfg 并带 timeout/detach")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn companion_broker_path_in")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("companion_broker_path_in(crate::monitor::state_dir())")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("common::sock::COMPANION_BROKER_SOCK")), &v_ldr_src.clone()))) && ((!c.contains(&V::S(String::from("/data/adb/zloader-vector/companion_broker.sock")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.6.5-139 P1：companion broker 客户端改绑中性短名 /dev/.d/b")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("for _vp in \"$_vpd/zygisk/arm64-v8a.so\" \"$_vpd/lib/arm64-v8a/libzygisk.so\"")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("for _vp in \"$_vpd/zygisk/armeabi-v7a.so\" \"$_vpd/lib/armeabi-v7a/libzygisk.so\"")), &v_common_txt.clone())));
    c.check(&V::S(String::from("v0.3.0 temp-root：载荷探测 zygisk/<abi>.so 优先于 lib/<abi>/libzygisk.so")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("MIRROR_DIR/modules32")), &v_sa.clone()))) && ((c.contains(&V::S(String::from("enabled_modules.list seeded")), &v_sa.clone()))) && ((c.contains(&V::S(String::from("SCOPE_SRC=\"$VARDIR/scopes\"")), &v_sa.clone()))) && ((c.contains(&V::S(String::from("SCOPE_DST=\"$MIRROR_DIR/scopes\"")), &v_sa.clone()))) && ((c.contains(&V::S(String::from("ZLOADER_VARDIR=\"$VARDIR\" \"$MODDIR/bin/zl_scope_sync\"")), &v_sa.clone())));
    c.check(&V::S(String::from("v0.3.0 temp-root：镜像第三方模块/scopes/enabled 并调用 zl_scope_sync")), __ok, &V::N);
    let mut v_start_body = c.slice(&v_sa.clone(), Some(c.m(&v_sa.clone(), "index", &[V::S(String::from("cmd_start() {"))], &[]).as_i()), Some(c.m(&v_sa.clone(), "index", &[V::S(String::from("cmd_stop() {"))], &[]).as_i()));
    let __ok = ((c.contains(&V::S(String::from("late_conflict_check ||")), &v_start_body.clone()))) && ((c.contains(&V::S(String::from("migrate_root_cgroup")), &v_start_body.clone()))) && ((c.contains(&V::S(String::from("prepare_standalone_mirror")), &v_start_body.clone()))) && ((c.contains(&V::S(String::from("run_standalone_scope_sync")), &v_start_body.clone()))) && ((!c.contains(&V::S(String::from("companion broker ready")), &v_start_body.clone()))) && ((c.contains(&V::S(String::from("standalone_companion.pid")), &v_start_body.clone()))) && ((c.contains(&V::S(String::from("detect_primary_framework")), &v_start_body.clone()))) && ((c.contains(&V::S(String::from("standalone_vectord.pid")), &v_start_body.clone()))) && ((c.contains(&V::S(String::from("zloader started")), &v_start_body.clone())));
    c.check(&V::S(String::from("v0.3.0 temp-root：冲突/根cgroup/镜像/companion/Vector/zloader 顺序")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("readlink \"/proc/$_ap/exe\"")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("[ \"$_ast\" = Z ]")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from(". \"$MODDIR/bin/common_lib.sh\"")), &v_svc_src.clone()))) && ((!c.contains(&V::S(String::from("alive_pid() {")), &v_svc_src.clone())));
    c.check(&V::S(String::from("v0.3.0 temp-root：alive_pid 支持 cmdline 清空后的 exe/comm 回退 / 僵尸过滤")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("if [ -z \"$_rules\" ] && [ \"$_need\" = 0 ]; then")), &v_sa.clone()))) && ((c.contains(&V::S(String::from("no non-empty rule to apply")), &v_sa.clone())));
    c.check(&V::S(String::from("v0.3.0 temp-root：零策略时 hot_apply_sepolicy 直接跳过")), __ok, &V::N);
    let __ok = (c.all_of(c.iter(&V::L(vec![V::S(String::from("dir.join(\"apps.list\")")), V::S(String::from("dir.join(\"targets.txt\")")), V::S(String::from("dir.join(\"config\")")), V::S(String::from("legacy.join(\"target.txt\")")), V::S(String::from("legacy.join(\"config\")"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_zs.clone())) })) && ((c.contains(&V::S(String::from("FILE_SUFFIXES")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("1024 * 1024")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("meta.len() > 1024 * 1024")), &v_zs.clone())));
    c.check(&V::S(String::from("v0.3.0 bridge：外部候选覆盖 apps.list / targets.txt / config 与 legacy target/config")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("strict_external_pkg")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("structured_external_entries")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("let is_key = j < bytes.len() && bytes[j] == ':'")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("trim_end_matches(['!', '?'])")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("KeymintSystem")), &v_zs.clone()))) && ((c.contains(&V::S(String::from("ApplistHide")), &v_zs.clone())));
    c.check(&V::S(String::from("v0.3.0 bridge：结构化配置只收 value，跳过 JSON key 与文件名后缀")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.0 webui：中文应用名显示、双字段搜索与 ksu 包信息兼容降级").unwrap_or_else(|| ((c.contains(&V::S(String::from("packageEntriesFromInfo")), &v_web.clone()))) && ((c.contains(&V::S(String::from("appLabelForPkg")), &v_web.clone()))) && ((c.contains(&V::S(String::from("loadModuleAppLabels")), &v_web.clone()))) && ((c.contains(&V::S(String::from("moduleAppSorted")), &v_web.clone()))) && ((c.contains(&V::S(String::from("listPackages(\"user\")")), &v_web.clone()))) && ((c.contains(&V::S(String::from("ksu.getPackagesInfo")), &v_web.clone()))) && ((c.contains(&V::S(String::from("i += 80")), &v_web.clone()))) && ((c.contains(&V::S(String::from("pm list packages -3")), &v_web.clone()))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("搜索应用名或包名…")), V::S(String::from("搜尋應用名稱或包名…")), V::S(String::from("Search app name or package…")), V::S(String::from("アプリ名またはパッケージ名を検索…"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_web.clone())) })) && ((c.eq(&c.m(&v_web.clone(), "count", &[V::S(String::from("scopeSearchApp:"))], &[]), &V::I(4)))));
    c.check(&V::S(String::from("v0.3.0 webui：中文应用名显示、双字段搜索与 ksu 包信息兼容降级")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("5.6a v0.3.0：开机零窗口期自动分类")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("ZLOADER_MODDIR=\"$MODDIR\" ZLOADER_VARDIR=\"$VARDIR\" \"$MODDIR/bin/zl_scope_sync\" >> \"$LOG\" 2>&1 || true")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("[ -x \"$MODDIR/bin/zl_scope_sync\" ]")), &v_pfd_src.clone()))) && ((c.lt(&c.m(&v_pfd_src.clone(), "index", &[V::S(String::from("5.6a v0.3.0"))], &[]), &c.m(&v_pfd_src.clone(), "index", &[V::S(String::from("5.6b v0.3.5"))], &[])))) && ((c.lt(&c.m(&v_pfd_src.clone(), "index", &[V::S(String::from("zl_scope_sync"))], &[]), &c.m(&v_pfd_src.clone(), "index", &[V::S(String::from("SCOPE_SRC=\"$VARDIR/scopes\""))], &[]))));
    c.check(&V::S(String::from("v0.3.0 post-fs-data：镜像前零窗口期自动分类，且失败不阻断开机")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("pub self_base: u64")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("pub self_len: u64")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("pub munmap_addr: u64")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("ZLB_BOOT_CFG_VERSION: u32 = 2")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("CFG_OFF_MODS_BUF: usize = 72")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("BOOT_CFG_SIZE: usize = 72 + 4096")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("BOOT_CFG_VERSION: u32 = 2")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.0 elf-unload：ZlbBootCfg 增加私有映射三字段并对齐版本")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("pub struct UnloadPlan")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("pub fn_addr: usize")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("pub arg0: usize")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("pub arg1: usize")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("pub fn plan_self_unload")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("if handle != 0 && dlclose != 0")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("if base != 0 && len != 0 && munmap != 0")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("NO_SELF_UNLOAD_FLAG")), &v_br_src.clone())));
    c.check(&V::S(String::from("v0.3.0 elf-unload：UnloadPlan 显式出参与 dlclose/munmap 优先级")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("sub sp, sp, #0x30")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("str x0, [sp, #24]")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("ldr x16, [sp, #0]")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("ldr x30, [sp, #24]")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("br x16")), &v_br_src.clone())));
    c.check(&V::S(String::from("v0.3.0 elf-unload：AArch64 trampoline 48B 栈 + x16 尾调 + x30 恢复")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("sub sp, sp, #16")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("ldr r3, [sp, #0]")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("mov lr, r2")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("bx r3")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("bx r2")), &v_br_src.clone())));
    c.check(&V::S(String::from("v0.3.0 elf-unload：ARM32 trampoline 16B plan 区 + Thumb bx 尾调")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("sub rsp, 32")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("mov rdi, [rsp+8]")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("mov rsi, [rsp+16]")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("push rcx")), &v_br_src.clone()))) && ((c.contains(&V::S(String::from("jmp rax")), &v_br_src.clone())));
    c.check(&V::S(String::from("v0.3.0 elf-unload：x86_64 trampoline 32B 栈 + jmp fn_addr")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("dyn_private_base: u64")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("dyn_private_len: u64")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("wrapper.dyn_private_base = base as u64")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("wrapper.dyn_private_len = total as u64")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("find_symbol_addr(\"libc.so\", \"munmap\")")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("private munmap fallback")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.0 elf-unload：loader 记录私有 base/len 并解析 libc munmap")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn self_unload_fields")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("if is_server {")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("SelfUnloadFields::default()")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("if !is_server && wrapper.dyn_handle != 0")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("let munmap_lookup = if !is_server")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.0 elf-unload：system_server 五项自卸载字段强制归零")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("target bridge is ZlbBootCfg v1")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("tracee.peek32(cfg_addr + 4)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("use legacy layout")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.0 elf-unload：旧 bridge v1 目标回退 legacy 布局，避免 v2 偏移覆盖")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("bridge trace buffer unavailable")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("ss_reinject_marker_matches")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("record_ss_reinject")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("ss_reinjected.pid")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("proc_start_ticks")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.3.0 elf-unload：自卸载后 late-trace EFAULT 安静跳过 + reinject 防重复")), __ok, &V::N);
    let mut v_pfd_src = c.m(&c.get(&c.g("new"), &V::S(String::from("post-fs-data.sh"))), "decode", &[], &[]);
    let mut v_svc_src = c.m(&c.get(&c.g("new"), &V::S(String::from("service.sh"))), "decode", &[], &[]);
    let mut v_seed_src = c.m(&c.get(&c.g("new"), &V::S(String::from("bin/seed_enabled_modules.sh"))), "decode", &[], &[]);
    let mut v_soft_src = c.m(&c.get(&c.g("new"), &V::S(String::from("bin/soft_reboot_prep.sh"))), "decode", &[], &[]);
    let mut v_all_scripts = c.m(&V::S(String::from("\n")), "join", &[V::L(vec![v_sa.clone(), v_common_txt.clone(), v_reload_sh.clone(), v_soft_src.clone(), v_pfd_src.clone()])], &[]);
    let mut v_diag2 = c.m(&c.get(&c.g("new"), &V::S(String::from("bin/export_diag.sh"))), "decode", &[], &[]);
    let mut v_allow2 = c.m(&c.get(&c.g("new"), &V::S(String::from("config/allow.list"))), "decode", &[], &[]);
    let mut v_custom2 = c.m(&c.get(&c.g("new"), &V::S(String::from("customize.sh"))), "decode", &[], &[]);
    let mut v_sa2 = c.m(&c.get(&c.g("new"), &V::S(String::from("start_standalone.sh"))), "decode", &[], &[]);
    let mut v_bti_build = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("scripts/build_linux.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_bridge_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("api/bridge/src/lib.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_loader_src_v038 = c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/loader"))], &[]);
    let mut v_monitor_src_v038 = c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/monitor"))], &[]);
    let mut v_abi_src_v038 = c.call("read_merged", &[V::S(String::from("abi.rs")), V::S(String::from("backend.rs"))], &[]);
    let mut v_ebpf_src_v038 = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/ebpf/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v_after_specialize_seg = c.get(&c.m(&c.get(&c.m(&v_bridge_src.clone(), "split", &[V::S(String::from("extern \"C\" fn after_specialize")), V::I(1)], &[]), &V::I(1)), "split", &[V::S(String::from("#[no_mangle]")), V::I(1)], &[]), &V::I(0));
    let __ok = ((c.contains(&V::S(String::from("should_schedule_late_trace(is_server)")), &v_loader_src_v038.clone()))) && ((!c.contains(&V::S(String::from("is_server || enabled_modules_configured")), &v_loader_src_v038.clone()))) && ((c.contains(&V::S(String::from("trace read once in first injection window")), &v_loader_src_v038.clone())));
    c.check(&V::S(String::from("v0.3.8 任务1：普通 App 不调度 3 秒延时 attach")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("tracee.arg(config.entry_sp, &backup, 1)")), &v_loader_src_v038.clone()))) && ((!c.contains(&V::S(String::from("read_pid_uid(pid)")), &v_loader_src_v038.clone()))) && ((c.contains(&V::S(String::from("post-attach x1/r1")), &v_loader_src_v038.clone())));
    c.check(&V::S(String::from("v0.3.8 任务2：uprobe 空派发改在 attach 后读 x1/r1")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("entry_errno")), &v_bridge_src.clone()))) && ((c.contains(&V::S(String::from("call_orig(")), &v_bridge_src.clone())));
    c.check(&V::S(String::from("v0.3.8 任务3：setcontext hook 保存/恢复 errno 并无损透传返回值")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("current_process_groups()")), &v_bridge_src.clone()))) && ((c.contains(&V::S(String::from("PROCESS_GRANTED_ROOT")), &v_abi_src_v038.clone()))) && ((c.contains(&V::S(String::from("PROCESS_ON_DENYLIST")), &v_abi_src_v038.clone())));
    c.check(&V::S(String::from("v0.3.8 任务4：tracepoint gids 真实回填 + getFlags 官方位")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("if pid > 0 {")), &v_ebpf_src_v038.clone()))) && ((c.contains(&V::S(String::from("ZYGOTE_CHILDREN.remove(&pid)")), &v_ebpf_src_v038.clone())));
    c.check(&V::S(String::from("v0.3.8 任务5：ZYGOTE_CHILDREN 仅清理正 pid")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("BATCH_UPDATE_THRESHOLD: usize = 100")), &v_monitor_src_v038.clone()))) && ((c.contains(&V::S(String::from("BPF_MAP_UPDATE_BATCH")), &v_monitor_src_v038.clone()))) && ((c.contains(&V::S(String::from("batch_map_update=")), &v_monitor_src_v038.clone())));
    c.check(&V::S(String::from("v0.3.8 任务6：BPF_MAP_UPDATE_BATCH 100 条门槛与回退")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("struct PersistentWorkerPool")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("Mutex<HashMap<String, PersistentWorker>>")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("MAX_PERSISTENT_WORKERS: usize = 32")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("MAX_INFLIGHT_PER_WORKER: usize = 16")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("SOCK_SEQPACKET | libc::SOCK_CLOEXEC")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("--companion-worker-daemon")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("libc::SCM_RIGHTS")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("RTLD_NOW | libc::RTLD_LOCAL")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("libc::WNOHANG")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("persistent worker")), &v_zc.clone())));
    c.check(&V::S(String::from("v0.3.9 任务1：常驻 Worker 池、匿名 SCM_RIGHTS 与崩溃重试")), __ok, &V::N);
    let mut v__serve_loaded_body = c.get(&c.m(&c.get(&c.m(&v_zc.clone(), "split", &[V::S(String::from("fn serve_loaded_client(")), V::I(1)], &[]), &V::I(1)), "split", &[V::S(String::from("fn serve_persistent_worker(")), V::I(1)], &[]), &V::I(0));
    let __ok = ((!c.contains(&V::S(String::from("tasks > 1")), &v__serve_loaded_body.clone()))) && ((!c.contains(&V::S(String::from("task_count()")), &v__serve_loaded_body.clone()))) && ((c.contains(&V::S(String::from("close_client(client_fd, inode);")), &v__serve_loaded_body.clone()))) && ((c.contains(&V::S(String::from("persistent_worker_closes_client_fd_after_sync_entry")), &v_zc.clone())));
    c.check(&V::S(String::from("v0.3.9 P0：serve_loaded_client 不再用 task_count 跳过 close_client")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("PLAN_DIR=/data/adb/zloader-vector")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from("_zl_cfg_has()")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from("HAS_TRACEPOINT")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from("HAS_UPROBE")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from("ROOT_TYPE=temp_root")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from("RECOMMENDED_ENGINE")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from("BOOT_STRATEGY")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from("boot_plan.conf")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from(if c.variant == "debug" { "updateJson=https://raw.githubusercontent.com/wangxin3531/ZLoader-Vega/main/update-debug.json" } else { "updateJson=https://raw.githubusercontent.com/wangxin3531/ZLoader-Vega/main/update.json" })), &c.m(&c.get(&c.g("new"), &V::S(String::from("module.prop"))), "decode", &[], &[])))) && ((c.contains(&V::S(String::from("abort \"! Installation blocked")), &v_custom2.clone()))) && ((!c.contains(&V::S(String::from("getevent")), &v_custom2.clone()))) && ((!c.contains(&V::S(String::from("compat_fallback.flag")), &v_custom2.clone()))) && ((!c.contains(&V::S(String::from("sleep 1")), &v_custom2.clone()))) && ((!c.contains(&V::S(String::from("exit 0")), &v_custom2.clone())));
    c.check(&V::S(String::from("v0.4.0 任务1：安装期硬门禁 / Root 识别 / boot_plan.conf")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("未发现已启用的 XP 框架载荷，以独立模式运行")), &v_pfd_src.clone()))) && ((!c.contains(&V::S(String::from("[❌ Failed] Runtime payload missing")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("if [ -n \"$PAYLOAD_SRC\" ]; then\n    cp -f \"$PAYLOAD_SRC\" \"$LSPDIR/liblsposed.so\"")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("printf '%s\\n' \"$PRIMARY_ID\" > \"$LSPDIR/primary_framework.id\"")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("staging_ready() { [ -f \"$LSPDIR/liblsposed_loader.so\" ]; }")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("sync_primary_identity() {")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("_spi_src=$(find_payload)")), &v_common_txt.clone()))) && ((!c.contains(&V::S(String::from("[ ! -f \"$_lsp/liblsposed.so\" ]")), &v_service_sh.clone()))) && ((c.contains(&V::S(String::from("[ -f \"$LSPDIR/liblsposed_loader.so\" ] || LSPDIR=/debug_ramdisk/zloader-lsposed")), &v_soft_src.clone()))) && ((c.contains(&V::S(String::from("boot_plan_engine()")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("apply_boot_plan_engine")), &v_reload_sh.clone())));
    c.check(&V::S(String::from("v0.4.5 任务1：无 XP 载荷独立运行，post-fs/reload/service/soft-reboot 不再强依赖 liblsposed.so")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.4.5 任务1/2：五框架探测、primary_framework.id 与核心框架作用域门禁").unwrap_or_else(|| (c.all_of(c.iter(&V::L(vec![V::S(String::from("/data/adb/modules/lsposed/zygisk/arm64-v8a.so")), V::S(String::from("/data/adb/modules/lsposed/extras/lsposed/liblspd.so")), V::S(String::from("/data/adb/modules/jingmatrix_lsposed/zygisk/arm64-v8a.so")), V::S(String::from("/data/adb/modules/jingmatrix_lsposed/extras/lsposed/liblspd.so")), V::S(String::from("/data/adb/modules/lsposed/zygisk/armeabi-v7a.so")), V::S(String::from("/data/adb/modules/jingmatrix_lsposed/zygisk/armeabi-v7a.so"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_pfd_src.clone())) })) && ((c.contains(&V::S(String::from("PRIMARY_ID=${mod_root##*/}")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("rm \"$LSPDIR/primary_framework.id\" \"$LSPDIR/liblsposed.so\" 2>/dev/null || :")), &v_pfd_src.clone()))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("/data/adb/modules/lsposed/zygisk/arm64-v8a.so")), V::S(String::from("/data/adb/modules/jingmatrix_lsposed/zygisk/arm64-v8a.so")), V::S(String::from("/data/adb/modules/lsposed/zygisk/armeabi-v7a.so")), V::S(String::from("/data/adb/modules/jingmatrix_lsposed/zygisk/armeabi-v7a.so"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &c.add(&c.add(&v_reload_sh.clone(), &v_common_txt.clone()), &v_pfd_src.clone()))) })) && ((c.contains(&V::S(String::from("sync_primary_identity")), &v_reload_sh.clone()))) && ((c.contains(&V::S(String::from("fn active_primary_module_id() -> Option<String>")), &c.add(&v_abi_src.clone(), &c.call("read_merged", &[V::S(String::from("lib.rs"))], &[]))))) && ((c.contains(&V::S(String::from("active_primary_module_id().unwrap_or_else(|| \"vector_zd\".to_string())")), &c.add(&v_abi_src.clone(), &c.call("read_merged", &[V::S(String::from("lib.rs"))], &[]))))) && ((c.contains(&V::S(String::from("const CORE_MODULES: [&str; 5]")), &v_zc.clone()))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("vector_zd")), V::S(String::from("zygisk_vector")), V::S(String::from("zygisk_lsposed")), V::S(String::from("lsposed")), V::S(String::from("jingmatrix_lsposed"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&c.join(&[V::S(String::from("\"")), V::S(c.fmt(&v_x.clone(), None)), V::S(String::from("\""))]), &v_zc.clone())) })) && ((c.contains(&V::S(String::from("fn all_core_framework_modules_require_lsposed_scope()")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("pub(crate) fn active_primary_framework_id() -> Option<String>")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("fn active_primary_framework_id() -> Option<String>")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("primary_framework.as_str()")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("let primary = active_primary_framework_id();")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from("pub const FRAMEWORK_MODULE_IDS: [&str; 8]")), &v_scope_src.clone()))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("lsposed")), V::S(String::from("jingmatrix_lsposed"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&c.join(&[V::S(String::from("\"")), V::S(c.fmt(&v_x.clone(), None)), V::S(String::from("\""))]), &v_scope_src.clone())) })) && ((c.contains(&V::S(String::from("var PRIMARY_XP_IDS = [\"vector_zd\", \"zygisk_vector\", \"zygisk_lsposed\", \"lsposed\", \"jingmatrix_lsposed\"];")), &v_web.clone()))) && ((c.contains(&V::S(String::from("PRIMARY_XP_IDS.indexOf(m.id) >= 0")), &v_web.clone()))) && ((c.contains(&V::S(String::from("esc(t(\"noMainFramework\"))")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.4.5 任务1/2：五框架探测、primary_framework.id 与核心框架作用域门禁")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("const UID_ARTD: u32 = 1082;")), &v_zc.clone()))) && ((c.eq(&c.m(&v_zc.clone(), "count", &[V::S(String::from("if uid == 0 || uid == 1000 || uid == UID_ARTD"))], &[]), &V::I(2)))) && ((c.contains(&V::S(String::from("fn artd_allowed_for_core_broker_but_not_other_system_uids")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("if uid == UID_RADIO || uid == UID_SHELL || uid < UID_FIRST_APP")), &v_zc.clone())));
    c.check(&V::S(String::from("v0.4.5-R1：AID_ARTD 仅放行 broker 与核心框架握手")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("ZLOADER_MODULES_DIR")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("fn modules_roots()")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("fn module_dir(")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("fn lsposed_uids_paths()")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("temp_root_modules_dir_resolves_and_rejects_escape")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("fn lsposed_snapshot(")), &v_zc.clone())));
    c.check(&V::S(String::from("v0.4.0 任务2：companion 临时 Root 路径解耦与 lsposed 清单跟随 VARDIR")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("export ZLOADER_MODULES_DIR=\"$MODULES_DIR\"")), &v_sa2.clone()))) && ((c.contains(&V::S(String::from("export ZLOADER_VARDIR=\"$VARDIR\"")), &v_sa2.clone()))) && ((c.contains(&V::S(String::from("cmd_restart()")), &v_sa2.clone()))) && ((c.contains(&V::S(String::from("cmd_doctor()")), &v_sa2.clone()))) && ((c.contains(&V::S(String::from("PERSISTENT_WORKERS:")), &v_sa2.clone()))) && ((c.contains(&V::S(String::from("SCOPE_COUNT:")), &v_sa2.clone()))) && ((c.contains(&V::S(String::from("CRASH_COUNT:")), &v_sa2.clone()))) && ((c.contains(&V::S(String::from("RECOMMENDED_ENGINE:")), &v_sa2.clone()))) && ((c.contains(&V::S(String::from("boot_plan_engine()")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("apply_boot_plan_engine")), &v_sa2.clone()))) && ((c.contains(&V::S(String::from("ZLOADER_FORCE_UPROBE")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("RECOMMENDED_ENGINE=")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("ZLOADER_FORCE_UPROBE")), &c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/monitor"))], &[])))) && ((c.contains(&V::S(String::from("restart) cmd_restart")), &v_sa2.clone()))) && ((c.contains(&V::S(String::from("doctor)  cmd_doctor")), &v_sa2.clone())));
    c.check(&V::S(String::from("v0.4.0 任务3：standalone 导出独立路径并补 restart/doctor/状态字段")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("backend().process_flags(&c.process)")), &v_abi_src_v038.clone()))) && ((c.contains(&V::S(String::from("fn process_flags(&self, ctx: &ProcessContext) -> u32")), &v_abi_src_v038.clone()) && c.contains(&V::S(String::from("policy_should_denylist")), &v_abi_src_v038.clone()))) && ((c.contains(&V::S(String::from("PROCESS_GRANTED_ROOT")), &v_abi_src_v038.clone()))) && ((c.contains(&V::S(String::from("PROCESS_ON_DENYLIST")), &v_abi_src_v038.clone())));
    c.check(&V::S(String::from("v0.3.9 任务2：api_get_flags 恢复官方语义，普通进程返回 0")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let gids = new_int_array_from(env, &current_process_groups());")), &v_bridge_src.clone()))) && ((c.contains(&V::S(String::from("vals[3] = gids as u64;")), &v_bridge_src.clone()))) && ((c.contains(&V::S(String::from("let mut attr = BpfMapBatchAttr")), &v_monitor_src_v038.clone()))) && ((c.contains(&V::S(String::from("&mut attr as *mut BpfMapBatchAttr")), &v_monitor_src_v038.clone())));
    c.check(&V::S(String::from("v0.3.9 任务3：setcontext gids 三路径对齐 + BpfMapBatchAttr 可变回写")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("bin/zl_companion")), &v_names.clone()))) && ((c.contains(&V::S(String::from("zloader companion start (v0.6.5-139")), &v_zl.clone()))) && ((!c.contains(&V::B(Vec::from(&b"zl_companion start ("[..])), &v_zl.clone())));
    c.check(&V::S(String::from("v0.3.2：成品包无独立 bin/zl_companion，zloader 内含 companion 标头")), __ok, &V::N);
    let __ok = ((c.contains(&c.m(&c.join(&[V::S(String::from("version=")), V::S(c.fmt(&c.g("PKG_VER"), None))]), "encode", &[], &[]), &c.get(&c.g("new"), &V::S(String::from("module.prop")))))) && ((c.contains(&c.m(&c.join(&[V::S(String::from("versionCode=")), V::S(c.fmt(&c.g("VCODE"), None))]), "encode", &[], &[]), &c.get(&c.g("new"), &V::S(String::from("module.prop"))))));
    c.check(&V::S(String::from("v0.3.8：module.prop 版本 v0.3.8 / 308")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("sys.boot_completed")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("_bc")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("if [ \"$_bc\" = \"1\" ]")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("echo 1 > \"$BG_CNT\"")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("rm \"$VARDIR/trying\" 2>/dev/null || :")), &v_pfd_src.clone())));
    c.check(&V::S(String::from("v0.3.2：post-fs-data 按 sys.boot_completed 区分冷启动/软重启")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("if [ -f \"$VAR_DIR/boot_guard.tripped\" ]")), &v_custom2.clone()))) && (((c.contains(&V::S(String::from("rm /data/adb/modules/zloader_core/disable")), &v_custom2.clone()))) || ((c.contains(&V::S(String::from("rm -f /data/adb/modules/zloader_core/disable")), &v_custom2.clone())))) && (((c.contains(&V::S(String::from("rm -f \"$VAR_DIR/integrity.tripped\"")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from("\"$VAR_DIR/boot_guard.cnt\"")), &v_custom2.clone()))));
    c.check(&V::S(String::from("v0.3.2：customize 仅在 tripped 存在时移除自动 disable")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("[ -f \"$WL\" ] && exit 0")), &v_seed_src.clone()))) && ((c.contains(&V::S(String::from("sort -u \"$TMP\"")), &v_seed_src.clone()))) && ((c.contains(&V::S(String::from("chmod 0644")), &v_seed_src.clone()))) && ((c.contains(&V::S(String::from("enabled_modules.list")), &v_seed_src.clone())));
    c.check(&V::S(String::from("v0.3.2：首次白名单播种脚本只认文件不存在，保留用户空文件")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("bin/seed_enabled_modules.sh")), &v_pfd_src.clone()))) && ((c.lt(&c.m(&v_pfd_src.clone(), "index", &[V::S(String::from("seed_enabled_modules.sh"))], &[]), &c.m(&v_pfd_src.clone(), "index", &[V::S(String::from("WL_SRC=\"$VARDIR/enabled_modules.list\""))], &[])))) && ((c.lt(&c.m(&v_pfd_src.clone(), "index", &[V::S(String::from("seed_enabled_modules.sh"))], &[]), &c.m(&v_pfd_src.clone(), "index", &[V::S(String::from("ZLOADER_MODDIR=\"$MODDIR\" ZLOADER_VARDIR=\"$VARDIR\" \"$MODDIR/bin/zl_scope_sync\""))], &[]))));
    c.check(&V::S(String::from("v0.3.2：post-fs-data 在 zl_scope_sync 与白名单同步前播种")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("bin/seed_enabled_modules.sh")), &c.m(&c.get(&c.g("new"), &V::S(String::from("bin/reload_zloader.sh"))), "decode", &[], &[])))) && ((!c.contains(&V::S(String::from("ensure_companion")), &c.m(&c.get(&c.g("new"), &V::S(String::from("bin/reload_zloader.sh"))), "decode", &[], &[]))));
    c.check(&V::S(String::from("v0.3.2：reload_zloader 首次播种且 staging 重建后执行")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("acquire_supervisor_lock")), &v_svc_src.clone()))) && ((c.contains(&V::S(String::from("if mkdir \"$LOCK\" 2>/dev/null; then")), &v_svc_src.clone()))) && ((c.contains(&V::S(String::from("supervisor_lock_alive")), &v_svc_src.clone()))) && ((c.contains(&V::S(String::from("stat -c %u \"/proc/$_sl\"")), &v_svc_src.clone()))) && ((c.contains(&V::S(String::from("grep -q 'service.sh'")), &v_svc_src.clone()))) && ((!c.contains(&V::S(String::from("mkdir -p \"$LOCK\"")), &v_svc_src.clone())));
    c.check(&V::S(String::from("v0.3.2：service.sh 原子 mkdir 锁 + 活主复核 + 单 supervisor")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("setsid \"$MODDIR/bin/zl_companion\"")), &v_svc_src.clone()))) && ((!c.contains(&V::S(String::from("$VARDIR/companion.pid")), &v_svc_src.clone()))) && ((!c.contains(&V::S(String::from("$VARDIR/companion.out")), &v_svc_src.clone())));
    c.check(&V::S(String::from("v0.3.2：service.sh 不再拉起/判活 companion")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("for p in $(root_pids '[z]l_companion')")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("setsid \"$MODDIR/bin/zloader\"")), &v_pfd_src.clone()))) && ((!c.contains(&V::S(String::from("setsid \"$MODDIR/bin/zl_companion\"")), &v_pfd_src.clone())));
    c.check(&V::S(String::from("v0.3.2：post-fs-data 清理旧 zl_companion 并直接拉起 zloader")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("ksud")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("apd")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("magiskpolicy")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("boot_guard.cnt")), &v_soft_src.clone()))) && ((c.contains(&V::S(String::from("trying")), &v_soft_src.clone()))) && ((c.contains(&V::S(String::from("post-fs-data.sh")), &v_soft_src.clone()))) && ((c.contains(&V::S(String::from("service.sh")), &v_soft_src.clone()))) && ((c.contains(&V::S(String::from("vectord")), &v_common_txt.clone()))) && ((c.contains(&V::S(String::from("ctl.restart zygote")), &v_soft_src.clone()))) && ((c.contains(&V::S(String::from("--reboot")), &v_soft_src.clone())));
    c.check(&V::S(String::from("v0.3.2：soft_reboot_prep 覆盖热策略/白名单/单守护/vectord/软重启")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("\"prep\"")), &c.m(&c.get(&c.g("new"), &V::S(String::from("action.sh"))), "decode", &[], &[])))) && ((c.contains(&V::S(String::from("\"reboot\"")), &c.m(&c.get(&c.g("new"), &V::S(String::from("action.sh"))), "decode", &[], &[])))) && ((c.contains(&V::S(String::from("soft_reboot_prep.sh")), &c.m(&c.get(&c.g("new"), &V::S(String::from("action.sh"))), "decode", &[], &[]))));
    c.check(&V::S(String::from("v0.3.2：action.sh 暴露 prep / reboot")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.2：WebUI 暴露软重启入口与独立管理器提示").unwrap_or_else(|| ((c.contains(&V::S(String::from("btn-soft-reboot-prep")), &v_web.clone()))) && ((c.contains(&V::S(String::from("softRebootPrep")), &v_web.clone()))) && ((c.contains(&V::S(String::from("banner-manager")), &v_web.clone()))) && ((c.contains(&V::S(String::from("org.matrix.vector.manager")), &v_web.clone()))) && ((c.contains(&V::S(String::from("managerText")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.3.2：WebUI 暴露软重启入口与独立管理器提示")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("companion_broker")), &v__diag_src.clone()))) && ((c.contains(&V::S(String::from("org.matrix.vector.manager")), &v__diag_src.clone()))) && ((c.contains(&V::S(String::from("companion_alive=single-daemon")), &v__diag_src.clone()))) && ((!c.contains(&V::S(String::from("zl_companion")), &c.m(&v__diag_src.clone(), "replace", &[V::S(String::from("[z]l_companion")), V::S(String::from(""))], &[]))));
    c.check(&V::S(String::from("v0.5.9：诊断包移除 companion 进程，增加 broker 与独立管理器状态")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("com.coloros.calculator")), &v_allow2.clone()))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("uid:1000")), V::S(String::from("uid:2000")), V::S(String::from("org.matrix.vector.manager"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_allow2.clone())) }));
    c.check(&V::S(String::from("v0.3.2：默认 allow.list 无 ColorOS 计算器残留")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("setsid \"$MODDIR/bin/zl_companion\"")), &v_sa2.clone()))) && ((!c.contains(&V::S(String::from("companion broker ready")), &v_sa2.clone()))) && ((!c.contains(&V::S(String::from("[ ! -s \"$_wl\" ]")), &v_sa2.clone()))) && ((c.contains(&V::S(String::from("[ ! -f \"$_wl\" ]")), &v_sa2.clone())));
    c.check(&V::S(String::from("v0.3.2：standalone 不再启动 companion 且播种只认文件不存在")), __ok, &V::N);
    let mut v__wait_bad = V::L(vec![]);
    for __it13 in c.iter(&c.call("os.walk", &[c.g("RUST")], &[])) {
    let __u14 = c.unpack(&__it13);
        let mut v__root = __u14[0].clone();
        let mut v__dirs = __u14[1].clone();
        let mut v__files = __u14[2].clone();
        if ((c.contains(&V::S(String::from("/target")), &v__root.clone()))) || (c.tb(&c.m(&v__root.clone(), "endswith", &[V::S(String::from("/target"))], &[]))) {
            continue;
        }
        for __it15 in c.iter(&v__files.clone()) {
        let mut v__fn = __it15.clone();
            if !(c.tb(&c.m(&v__fn.clone(), "endswith", &[V::S(String::from(".rs"))], &[]))) {
                continue;
            }
            let mut v__p = c.call("os.path.join", &[v__root.clone(), v__fn.clone()], &[]);
            let mut v__txt = c.open_read(&[v__p.clone()], &[("encoding", V::S(String::from("utf-8"))), ("errors", V::S(String::from("replace")))]);
            if c.contains(&V::S(String::from("/xbuild/")), &v__p.clone()) {
                continue;
            }
            for __it16 in c.iter(&V::L(vec![V::S(String::from("waitpid(-1")), V::S(String::from("waitpid(0"))])) {
            let mut v__tok = __it16.clone();
                if (c.contains(&v__tok.clone(), &v__txt.clone())) {
                    push(&mut v__wait_bad, V::L(vec![v__p.clone(), v__tok.clone()]));
                }
            }
            if c.tb(&c.call("re.search", &[V::S(String::from("(?<!\\.)\\bwait\\s*\\(")), v__txt.clone()], &[])) {
                push(&mut v__wait_bad, V::L(vec![v__p.clone(), V::S(String::from("wait("))]));
            }
        }
    }
    let __ok = ((c.contains(&V::S(String::from("MAX_COMPANION_WORKERS: usize = 256")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("fn spawn_companion_worker")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("fn wait_for_worker")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("waitpid(worker_pid")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("libc::PR_SET_PDEATHSIG")), &v_zc.clone()))) && ((!c.contains(&V::S(String::from("fn start_worker_reaper")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("forked_worker_crash_is_reaped_without_zombie")), &v_zc.clone())));
    c.check(&V::S(String::from("v0.3.2 hotfix：禁止通配 waitpid，worker 精准 PID 回收")), __ok, &V::N);
    let __ok = !(c.tb(&v__wait_bad.clone()));
    c.check(&V::S(String::from("v0.3.2 hotfix：全量 Rust 源码禁止 waitpid(-1)/waitpid(0)/wait()")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"--companion-worker"[..])), &c.get(&c.g("new"), &V::S(String::from("bin/zloader")))))) && ((!c.contains(&V::B(Vec::from(&b"zl-worker-reaper"[..])), &c.get(&c.g("new"), &V::S(String::from("bin/zloader")))))) && ((c.contains(&V::B(Vec::from(&b"io-wait"[..])), &c.get(&c.g("new"), &V::S(String::from("bin/zloader")))))) && ((!c.contains(&V::B(Vec::from(&b"zl-worker-wait-"[..])), &c.get(&c.g("new"), &V::S(String::from("bin/zloader"))))));
    c.check(&V::S(String::from("v0.3.2 hotfix：bin/zloader 含 --companion-worker 且 waiter 名为中性 io-wait")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn task_count()")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("pthread_exit(std::ptr::null_mut())")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("worker_with_detached_thread_stays_alive_until_thread_exits")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("MAX_COMPANION_WORKERS: usize = 256")), &v_zc.clone())));
    c.check(&V::S(String::from("v0.3.2：Companion 按 /proc/self/task 保活且 detached 线程测试存在")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("parse_zn_modules_txt_name_path_companion_and_expand_module_id")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/zn_manifest.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("fn scan_modules")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/zn_manifest.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("fn stage_entries")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/zn_manifest.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]))));
    c.check(&V::S(String::from("v0.3.2：ZN 清单解析/暂存与测试名存在")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("ZygiskNextAPI")), &c.call("read_merged", &[V::S(String::from("zn_api.rs"))], &[])))) && ((c.contains(&V::S(String::from("abi_layout_v4_offsets_and_symbol_resolver_lookup")), &c.call("read_merged", &[V::S(String::from("zn_api.rs"))], &[])))) && ((c.contains(&V::S(String::from("handle_sched_sched_process_exec")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/ebpf/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("NativeExec")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/common/src/lib.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("fn handle_native_exec")), &c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/loader"))], &[])))) && ((c.contains(&V::S(String::from("sched_process_exec")), &c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/monitor"))], &[]))));
    c.check(&V::S(String::from("v0.3.2：ZN Native API 10 槽与原生事件接入")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("ZNDIR=\"$LSPDIR/zn_modules\"")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("rm \"$LSPDIR/zn_modules.list\" 2>/dev/null || :")), &v_pfd_src.clone())));
    c.check(&V::S(String::from("v0.3.2：post-fs-data 创建 zn_modules 暂存目录并清旧 list")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("watchdog_fired")), &c.m(&c.get(&c.g("new"), &V::S(String::from("customize.sh"))), "decode", &[], &[])))) && ((c.contains(&V::S(String::from("watchdog_fired")), &c.m(&c.get(&c.g("new"), &V::S(String::from("service.sh"))), "decode", &[], &[])))) && ((c.contains(&V::S(String::from("watchdog_fired")), &v_pfd_src.clone())));
    c.check(&V::S(String::from("v0.3.2：watchdog_fired 在重刷与正常开机清理")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"zn_module"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so")))))) && ((c.contains(&V::B(Vec::from(&b"zn_modules.list"[..])), &c.get(&c.g("new"), &V::S(String::from("lib/liblsposed_loader.so")))))) && ((c.contains(&V::B(Vec::from(&b"handle_sched_sched_process_exec"[..])), &c.get(&c.g("new"), &V::S(String::from("bin/zloader")))))) && ((c.contains(&V::B(Vec::from(&b"zn_modules"[..])), &c.get(&c.g("new"), &V::S(String::from("bin/zloader"))))));
    c.check(&V::S(String::from("v0.3.2：成品 lib 含 ZN 模块入口，bin 含原生触发器")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"io-spawn"[..])), &c.get(&c.g("new"), &V::S(String::from("bin/zloader")))))) && ((c.contains(&V::S(String::from("fn ensure_worker_spawner")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("worker_survives_after_requesting_thread_exits")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("fn companion_module_path")), &v_zc.clone())));
    c.check(&V::S(String::from("v0.3.4：常驻 io-spawn 与请求线程退出存活测试存在")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let tasks = task_count();")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("tasks > 1")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("保留 client_fd 给后台线程")), &v_zc.clone())));
    c.check(&V::S(String::from("v0.3.4：serve_module_companion 按 task_count 决定关闭 client_fd")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("ZLOADER_MODULES_DIR")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("fn modules_roots()")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("fn worker_module_id")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("rel.ends_with(\".so\")")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("c == \"..\"")), &v_zc.clone())));
    c.check(&V::S(String::from("v0.4.0：worker_module_id 改走 modules_roots() 且拒绝越界")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("TELEM_KEY_BASE")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/common/src/lib.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("telem_key_space_disjoint_from_pids_and_bucket_mapping")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/common/src/lib.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::B(Vec::from(&b"telem=fork="[..])), &v_zl.clone()))) && ((c.contains(&V::B(Vec::from(&b"kb="[..])), &v_zl.clone()))) && ((c.contains(&V::B(Vec::from(&b"eb="[..])), &v_zl.clone()))) && ((c.contains(&V::S(String::from("note_inject_latency")), &c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/loader"))], &[]))));
    c.check(&V::S(String::from("v0.3.4：遥测负 key、分桶与端到端埋点存在")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("LruHashMap<i32, u64> = LruHashMap::with_max_entries(4096")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/ebpf/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::B(Vec::from(&b"telem=fork="[..])), &c.get(&c.g("new"), &V::S(String::from("bin/zloader"))))));
    c.check(&V::S(String::from("v0.3.4：eBPF 仍为 5 Map，ZYGOTE_CHILDREN 扩为 u64/4096")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.4：WebUI 遥测面板与版本 0.3.4").unwrap_or_else(|| ((c.contains(&V::B(Vec::from(&b"telem-stats"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"parseTelem"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"telemTitle"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&c.m(&c.g("VER"), "encode", &[], &[]), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"telem="[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))));
    c.check(&V::S(String::from("v0.3.4：WebUI 遥测面板与版本 0.3.4")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("Preserved existing scope")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from("Fresh install: no existing scope found")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from("_zl_preserve_one")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from("OLD_CONFIG=/data/adb/modules/zloader_core/config")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from("if [ -f \"$_dst\" ]; then")), &v_custom2.clone()))) && ((c.contains(&V::S(String::from("force_uprobe.flag")), &v_custom2.clone())));
    c.check(&V::S(String::from("v0.3.5：覆盖安装保留 VAR_DIR，旧 config 仅缺失时补齐")), __ok, &V::N);
    let __ok = (c.tb(&c.call("os.path.exists", &[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("tools/test_customize_preserve.sh"))], &[])], &[]))) && ((c.contains(&V::S(String::from("覆盖安装：已有配置零改写")), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("tools/test_customize_preserve.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("Fresh install")), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("tools/test_customize_preserve.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("旧目录迁移")), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("tools/test_customize_preserve.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("post-fs-data")), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("tools/test_customize_preserve.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]))));
    c.check(&V::S(String::from("v0.3.5：覆盖安装保留宿主机三路径模拟测试存在且可执行")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("SCOPE_SRC=\"$VARDIR/scopes\"")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("SCOPE_DST=\"$LSPDIR/scopes\"")), &v_pfd_src.clone()))) && ((!c.contains(&V::S(String::from("SCOPE_SRC=\"$MODDIR/config/scopes\"")), &v_pfd_src.clone()))) && ((c.contains(&V::S(String::from("cp -f \"$_sf\" \"$SCOPE_DST/$_base\"")), &v_pfd_src.clone())));
    c.check(&V::S(String::from("v0.3.5：post-fs-data scopes 只从 VAR_DIR 单向镜像，不再反向覆盖")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("hint #34")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("api/bridge/src/lib.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("branch-protection=bti")), &v_bti_build.clone()))) && ((c.contains(&V::S(String::from("mbranch-protection=bti")), &v_bti_build.clone()))) && ((c.contains(&V::S(String::from("-Z build-std=std,panic_abort")), &v_bti_build.clone()))) && ((!c.contains(&V::S(String::from("force-bti")), &v_bti_build.clone()))) && ((c.contains(&V::S(String::from("-Wl,-z,bti-report=error")), &v_bti_build.clone()))) && (c.all_of(c.iter(&c.call("os.listdir", &[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("scripts"))], &[])], &[])), |c: &Ctx, __t: V| -> bool { let v__s = __t.clone(); (!c.tb(&c.m(&v__s.clone(), "endswith", &[V::S(String::from(".sh"))], &[]))) || (!c.contains(&V::S(String::from("force-bti")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("scripts")), v__s.clone()], &[])], &[("encoding", V::S(String::from("utf-8")))]))) }));
    c.check(&V::S(String::from("v0.3.6：AArch64 全量 BTI 真编译，零 force-bti 伪造参数")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("-Wl,-z,bti-report=error")), &v_bti_build.clone()))) && (c.tb(&c.call("elf_has_aarch64_bti", &[c.add(&c.g("A64"), &V::S(String::from("/zloader")))], &[]))) && (c.tb(&c.call("elf_has_aarch64_bti", &[c.add(&c.g("A64"), &V::S(String::from("/liblsposed_loader.so")))], &[])));
    c.check(&V::S(String::from("v0.5.9：两份 ARM64 ELF 产物真实携带 GNU_PROPERTY BTI（转发壳非 ELF）")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.3.6：WebUI 强制 Uprobe 档位开关、状态采集/解析/写入与四语言文案").unwrap_or_else(|| ((c.contains(&V::B(Vec::from(&b"id=\"sw-uprobe\""[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"function setUprobe"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"uprobeMismatch"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"!!d.forceUprobe !== (d.mode === \"uprobe\")"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"FU=0; [ -f $V/force_uprobe.flag ]"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"forceUprobeReason"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"force_uprobe_fallback.reason"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"? \": > \\\"$V/force_uprobe.flag\\\" && rm -f \\\"$V/force_uprobe_fallback.reason\\\"\""[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"&& echo ok"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.eq(&c.m(&c.get(&c.g("new"), &V::S(String::from("webroot/index.html"))), "count", &[V::B(Vec::from(&b"forceUprobeHint:"[..]))], &[]), &V::I(4)))) && ((c.eq(&c.m(&c.get(&c.g("new"), &V::S(String::from("webroot/index.html"))), "count", &[V::B(Vec::from(&b"forceUprobeSwitched:"[..]))], &[]), &V::I(4)))));
    c.check(&V::S(String::from("v0.3.6：WebUI 强制 Uprobe 档位开关、状态采集/解析/写入与四语言文案")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("release_tp_local_refs")), &v_after_specialize_seg.clone()))) && ((c.lt(&c.m(&v_after_specialize_seg.clone(), "index", &[V::S(String::from("G_BRIDGE.after_specialize()"))], &[]), &c.m(&v_after_specialize_seg.clone(), "index", &[V::S(String::from("release_tp_local_refs()"))], &[])) && c.lt(&c.m(&v_after_specialize_seg.clone(), "index", &[V::S(String::from("release_tp_local_refs()"))], &[]), &c.m(&v_after_specialize_seg.clone(), "index", &[V::S(String::from("if out.is_null()"))], &[]))));
    c.check(&V::S(String::from("v0.3.6：trampoline after_specialize 路径释放 5 个 JNI LocalRef")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("HWCAP2_BTI")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/compat.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("probe_kernel_btf")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/compat.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("config_btf_hint")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/compat.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("CONFIG_DEBUG_INFO_BTF")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/compat.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("arm64 bti")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/compat.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("kernel btf")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/compat.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::B(Vec::from(&b"btf="[..])), &c.get(&c.g("new"), &V::S(String::from("bin/zloader"))))));
    c.check(&V::S(String::from("v0.3.5：compat 探测 HWCAP2_BTI 与内核 BTF")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("force_uprobe.flag")), &c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/monitor"))], &[])))) && ((c.contains(&V::S(String::from("load_blob_with_btf_fallback")), &c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/monitor"))], &[])))) && ((c.contains(&V::S(String::from("runtime_mode = mode")), &c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/monitor"))], &[])))) && ((c.contains(&V::B(Vec::from(&b"btf="[..])), &c.get(&c.g("new"), &V::S(String::from("bin/zloader"))))));
    c.check(&V::S(String::from("v0.3.5：force_uprobe 接入、无 BTF 重试、runtime btf 与 mode=uprobe")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("take_companion_fd")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("api/bridge/src/lib.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("empty_fds_to_ignore")), &c.call("read_merged", &[V::S(String::from("abi.rs"))], &[])))) && ((c.contains(&V::S(String::from("MAX_COMPANION_WORKERS: usize = 256")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("sigemptyset")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("fd_socket_inode(client_fd)")), &v_zc.clone()))) && ((c.contains(&V::S(String::from("ExceptionCheck")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("api/bridge/src/lib.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("release_tp_local_refs")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("api/bridge/src/lib.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]))));
    c.check(&V::S(String::from("v0.3.5：ABI 卫生五项源码落地")), __ok, &V::N);
    let __ok = { let src = std::fs::read_to_string(std::path::Path::new(&c.src_root).join("zloader/xbuild/src/pack/mod.rs")).unwrap_or_default(); match (src.find("checks::run(&mut c)?"), src.find("webui_checks::extra_checks(&mut c)"), src.rfind("if !c.fails.is_empty()")) { (Some(r), Some(w), Some(f)) => r < f && w < f, _ => false } };
    c.check(&V::S(String::from("v0.2.3：pack 失败门禁位于全部 check 之后")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("__wrap_main")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("hint #34")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("b __real_main")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]))));
    c.check(&V::S(String::from("v1.0：zloader 入口仍有 __wrap_main BTI 着陆垫（单 bin 架构）")), __ok, &V::N);
    let __ok = c.contains(&V::S(String::from("link-arg-bin=zloader=-Wl,--wrap=main")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/build.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])) && !c.contains(&V::S(String::from("--wrap=main")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("api/lsposed-loader/build.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]));
    c.check(&V::S(String::from("v1.0：仅 zloader bin 传 -Wl,--wrap=main，lsposed cdylib 不传")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("zlb_tlsdesc_resolver_trampoline:\n    hint    #34\n    sub     sp, sp, #688")), &c.call("read_src_tree", &[V::S(String::from("crates/zld-zygisk-core/src/elf_loader"))], &[])));
    c.check(&V::S(String::from("v0.3.8：TLSDESC trampoline 首条 hint #34")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("head -n 1")), &v_bti_build.clone()))) && ((c.contains(&V::S(String::from("[ -f \"$BUILTINS\" ]")), &v_bti_build.clone())));
    c.check(&V::S(String::from("v0.3.8：BUILTINS 单文件解析并硬校验存在")), __ok, &V::N);
    let mut v_BTI_A64_FILES = V::L(vec![V::L(vec![V::S(String::from("bin/zloader")), c.join(&[V::S(c.fmt(&c.g("ARCH64"), None)), V::S(String::from("/zloader"))]), V::Bool(true)]), V::L(vec![V::S(String::from("lib/liblsposed_loader.so")), c.join(&[V::S(c.fmt(&c.g("ARCH64"), None)), V::S(String::from("/liblsposed_loader.so"))]), V::Bool(true)])]);
    let mut v_bti_results = V::D(BTreeMap::new());
    let mut v_bti_error = V::N;
    if (!c.eq(&c.g("TARGET_ARCH"), &V::S(String::from("arm64")))) {
        let mut v_BTI_A64_FILES = V::L(vec![]);
    }
    let (__btir, __btie) = c.bti_landing_gate();
    let mut v_bti_results = __btir;
    let mut v_bti_error = __btie;
    for __it17 in c.iter(&v_BTI_A64_FILES.clone()) {
    let __u18 = c.unpack(&__it17);
        let mut v__label = __u18[0].clone();
        let mut v__path = __u18[1].clone();
        let mut v__in_pkg = __u18[2].clone();
        let mut v__r = c.m(&v_bti_results.clone(), "get", &[v__label.clone()], &[]);
        if c.tb(&v__r.clone()) {
            c.print(&[c.join(&[V::S(String::from("  BTI   ")), V::S(c.fmt(&v__label.clone(), None)), V::S(String::from(": REL_CODE=")), V::S(c.fmt(&c.get(&v__r.clone(), &V::S(String::from("rel_code"))), None)), V::S(String::from(" MISSING=")), V::S(c.fmt(&V::I(c.len(&c.get(&v__r.clone(), &V::S(String::from("rel_missing")))) as i64), None)), V::S(String::from("; DYN_FUNC=")), V::S(c.fmt(&c.get(&v__r.clone(), &V::S(String::from("func_exported"))), None)), V::S(String::from(" MISSING=")), V::S(c.fmt(&V::I(c.len(&c.get(&v__r.clone(), &V::S(String::from("func_missing")))) as i64), None))])]);
            if (c.tb(&c.get(&v__r.clone(), &V::S(String::from("rel_missing"))))) || (c.tb(&c.get(&v__r.clone(), &V::S(String::from("func_missing"))))) {
                c.print(&[c.join(&[V::S(String::from("        missing detail: ")), V::S(c.fmt(&c.slice(&c.get(&v__r.clone(), &V::S(String::from("rel_missing"))), None, Some(V::I(8).as_i())), None)), V::S(String::from(" ")), V::S(c.fmt(&c.slice(&c.get(&v__r.clone(), &V::S(String::from("func_missing"))), None, Some(V::I(8).as_i())), None))])]);
            }
        }
    }
    let mut v_bti_ok = V::Bool(((c.is_(&v_bti_error.clone(), &V::N))) && (c.all_of(c.iter(&c.m(&v_bti_results.clone(), "values", &[], &[])), |c: &Ctx, __t: V| -> bool { let v__r = __t.clone(); (c.gt(&c.get(&v__r.clone(), &V::S(String::from("rel_code"))), &V::I(0))) })) && (c.all_of(c.iter(&c.m(&v_bti_results.clone(), "values", &[], &[])), |c: &Ctx, __t: V| -> bool { let v__r = __t.clone(); (c.eq(&c.get(&v__r.clone(), &V::S(String::from("MISSING_BTI_C"))), &V::I(0))) })));
    if (c.eq(&c.g("TARGET_ARCH"), &V::S(String::from("arm64")))) {
        let __ok = c.tb(&v_bti_ok.clone());
        c.check(&V::S(String::from("v1.0：两份 ARM64 ELF 产物 R_AARCH64_RELATIVE 与 .dynsym STT_FUNC 零缺失着陆垫")), __ok, &V::Bool((c.tb(&v_bti_error.clone())) || (false)));
    } else {
        c.print(&[V::S(String::from("  BTI   skipped: x86_64 目标不适用 AArch64 着陆垫门禁"))]);
    }
    let __ok = ((!c.eq(&c.g("TARGET_ARCH"), &V::S(String::from("arm64"))))) || (((c.contains(&V::S(String::from("-Wl,-z,bti-report=error")), &v_bti_build.clone()))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("zloader")), V::S(String::from("liblsposed_loader.so"))])), |c: &Ctx, __t: V| -> bool { let v__p = __t.clone(); c.tb(&c.call("elf_has_aarch64_bti", &[c.add(&c.add(&c.g("A64"), &V::S(String::from("/"))), &v__p.clone())], &[])) })));
    c.check(&V::S(String::from("v1.0：bti-report=error 仍在 arm64 链接参数中，且两份 ELF 产物带 GNU_PROPERTY BTI")), __ok, &V::N);
    let mut v__cust_arch = c.m(&c.get(&c.g("new"), &V::S(String::from("customize.sh"))), "decode", &[V::S(String::from("utf-8")), V::S(String::from("replace"))], &[]);
    let __ok = ((c.contains(&V::S(String::from("echo arm64")), &v__cust_arch.clone()))) && ((c.contains(&V::S(String::from("echo x86_64")), &v__cust_arch.clone()))) && ((!c.contains(&V::S(String::from("echo aarch64")), &v__cust_arch.clone())));
    c.check(&V::S(String::from("v0.6.0：customize.sh 架构自检返回 arm64 / x86_64（与 ZL_ARCH 同词表）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("_zl_arch_mismatch()")), &v__cust_arch.clone()))) && ((c.contains(&V::S(String::from("if _zl_arch_mismatch ")), &v__cust_arch.clone())));
    c.check(&V::S(String::from("v0.6.0：customize.sh 用 _zl_arch_mismatch 纯函数做判定")), __ok, &V::N);
    let mut v__tc = c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("tools/test_customize_preserve.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.contains(&V::S(String::from("mk_payload")), &v__tc.clone()))) && ((c.contains(&V::S(String::from("架构自检 1/4")), &v__tc.clone()))) && ((c.contains(&V::S(String::from("架构自检 4/4")), &v__tc.clone())));
    c.check(&V::S(String::from("v0.6.0：回归含真实 ELF 头正反 4 组架构用例")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("bin/early_boot_check.sh")), &c.g("new")))) && ((c.contains(&V::S(String::from("early_boot_check.sh")), &c.m(&c.get(&c.g("new"), &V::S(String::from("service.sh"))), "decode", &[V::S(String::from("utf-8")), V::S(String::from("replace"))], &[]))));
    c.check(&V::S(String::from("v0.6.0：早启动漏注自检脚本随包且 service 只调一次")), __ok, &V::N);
    let mut v__cust_txt = c.m(&c.get(&c.g("new"), &V::S(String::from("customize.sh"))), "decode", &[V::S(String::from("utf-8")), V::S(String::from("replace"))], &[]);
    let v__cust_rmf_ok = c.m(&v__cust_txt.clone(), "replace", &[V::S(String::from("rm -f \"$VAR_DIR/integrity.tripped\"")), V::S(String::from("rm-cleanup \"$VAR_DIR/integrity.tripped\""))], &[]);
    let mut v__bad_cmds = c.list_of_if(c.iter(&V::L(vec![V::S(String::from("od -")), V::S(String::from("awk ")), V::S(String::from("sed -i")), V::S(String::from("rm -f")), V::S(String::from("su -c"))])), |c: &Ctx, __t: V| -> bool { let v_tok = __t.clone(); c.tb(&V::Bool((c.contains(&v_tok.clone(), &v__cust_rmf_ok.clone())))) }, |c: &Ctx, __t: V| -> V { let v_tok = __t.clone(); v_tok.clone() });
    let __ok = !(c.tb(&v__bad_cmds.clone()));
    c.check(&V::S(String::from("v0.6.0：customize.sh 零 od/awk/sed -i/rm -f/su -c（仅允许旧熔断清理块 rm -f）")), __ok, &c.call("str", &[v__bad_cmds.clone()], &[]));
    let mut v_align_results = V::D(BTreeMap::new());
    let mut v_align_error = V::N;
    let (__alr, __ale) = c.align_gate();
    let mut v_align_results = __alr;
    let mut v_align_error = __ale;
    for __it19 in c.iter(&c.call("sorted", &[c.m(&v_align_results.clone(), "items", &[], &[])], &[])) {
    let __u20 = c.unpack(&__it19);
        let mut v__label = __u20[0].clone();
        let __u21 = c.unpack(&__u20[1]);
            let mut v__min_align = __u21[0].clone();
            let mut v__count = __u21[1].clone();
        c.print(&[c.join(&[V::S(String::from("  16K   ")), V::S(c.fmt(&v__label.clone(), None)), V::S(String::from(": min_p_align=0x")), V::S(c.fmt(&v__min_align.clone(), Some("f'x'"))), V::S(String::from(" loads=")), V::S(c.fmt(&v__count.clone(), None))])]);
    }
    let mut v_align_ok = V::Bool(((c.is_(&v_align_error.clone(), &V::N))) && (c.tb(&c.call("bool", &[v_align_results.clone()], &[]))) && (c.all_of(c.iter(&c.m(&v_align_results.clone(), "values", &[], &[])), |c: &Ctx, __t: V| -> bool { let __u22 = c.unpack(&__t); let v__min_align = __u22[0].clone(); let v__ = __u22[1].clone(); (c.ge(&v__min_align.clone(), &V::I(16384))) })));
    let __ok = c.tb(&v_align_ok.clone());
    c.check(&V::S(String::from("v0.5.3 R2：AArch64 ELF 全部 PT_LOAD p_align >= 0x4000")), __ok, &V::Bool((c.tb(&v_align_error.clone())) || (false)));
    let __ok = (c.contains(&V::S(String::from("-Wl,-z,max-page-size=16384")), &v_bti_build.clone()));
    c.check(&V::S(String::from("v0.5.3 R2：build_linux.sh 显式传 -Wl,-z,max-page-size=16384")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("PACKAGES_CACHE: OnceLock<RwLock<PackagesCache>>")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn lookup_package(cache: &PackagesCache, uid: u32)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("uid >= 100_000")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("format!(\"/data/user/{user_id}/{}\", meta.pkg)")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.4.9：packages 缓存按 mtime/len 校验并按 app_id 兜底")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("pub(crate) fn parse_proc_status_meta(status: &str)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("SYSTEM_SERVER_PID: AtomicI32")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("MODULE_SCOPES_CACHE")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn is_valid_for_current_files")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("filter_modules_for_process_cached(pkg: &str")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.4.9：status 单读、system_server PID 缓存与模块作用域缓存")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("UMOUNT_UID_CACHE")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from(".read()")), &v_monitor_src.clone()))) && ((c.contains(&V::S(String::from(".contains(&uid)")), &v_monitor_src.clone()))) && ((!c.contains(&V::S(String::from("current_umount_uids().contains")), &v_monitor_src.clone())));
    c.check(&V::S(String::from("v0.4.9：is_umount_uid 读锁直接 contains，不再整表 clone")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("struct TlogWriter")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("file: Option<std::fs::File>")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("self.writes % 64 == 0")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn reopen(&mut self)")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.4.9：tlog 持久 FD 与日志轮转重开")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.4.9：WebUI 读取并展示 umount_scope/umount_ok").unwrap_or_else(|| ((c.contains(&V::B(Vec::from(&b"umount_scope="[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"umount_ok="[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::B(Vec::from(&b"home-umount"[..])), &c.get(&c.g("new"), &V::S(String::from("webroot/index.html")))))) && ((c.contains(&V::S(String::from("精准卸载：默认关闭")), &c.m(&c.get(&c.g("new"), &V::S(String::from("webroot/index.html"))), "decode", &[V::S(String::from("utf-8"))], &[])))) && ((c.contains(&V::S(String::from("精准卸载：白名单 ")), &c.m(&c.get(&c.g("new"), &V::S(String::from("webroot/index.html"))), "decode", &[V::S(String::from("utf-8"))], &[])))));
    c.check(&V::S(String::from("v0.4.9：WebUI 读取并展示 umount_scope/umount_ok")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from(". \"$MODDIR/bin/common_lib.sh\"")), &v_svc_src.clone()))) && ((!c.contains(&V::S(String::from("alive_pid() {")), &v_svc_src.clone()))) && ((!c.contains(&V::S(String::from("root_pid_from() {")), &v_svc_src.clone()))) && ((!c.contains(&V::S(String::from("set_desc() {")), &v_svc_src.clone())));
    c.check(&V::S(String::from("v0.4.9：service.sh 统一 source common_lib 且无重复判活函数")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fexit → kretprobe → tracepoint → uprobe")), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("README.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("umount.list")), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("README.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("common_lib.sh")), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("README.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("fexit → kretprobe → tracepoint")), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("README_EN.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("common_lib.sh")), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("README_EN.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))]))));
    c.check(&V::S(String::from("v0.4.9：双语 README 同步四级引擎/精准 umount/common_lib")), __ok, &V::N);
    let mut v_ebpf_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/ebpf/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.contains(&V::S(String::from("PAYLOAD_BLOB_CACHE")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("struct CachedPayload")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn load_payload_bytes_cached(path: &str)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("Arc::ptr_eq(&entry.data, &data)")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("load_payload_bytes_cached(path)?")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.5.0：1.34 MB 载荷预解析缓存接入两条注入路径")), __ok, &V::N);
    let __ok = (c.eq(&V::I(c.len(&c.call("re.findall", &[V::S(String::from("^#\\[map\\]")), v_ebpf_src.clone()], &[("flags", c.g("@re.M"))])) as i64), &V::I(4)));
    c.check(&V::S(String::from("v0.5.0：eBPF 显式 #[map] 严格 4（含 aya-log 共 5）")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("prot &= !libc::PROT_WRITE")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("common/src/conceal.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])));
    c.check(&V::S(String::from("v0.5.0：W^X 守卫在 perms_to_prot 中剥离写权限")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("seal_and_cleanup(lock);")), &v_lsp_src.clone()))) && ((c.ge(&c.m(&v_lsp_src.clone(), "count", &[V::S(String::from("seal_and_cleanup(lock);"))], &[]), &V::I(2)))) && ((c.contains(&V::S(String::from("seal_control()")), &v_lsp_src.clone())));
    c.check(&V::S(String::from("v0.5.0：after_specialize 早退路径统一封口（v0.2 起改为 seal_and_cleanup）")), __ok, &V::N);
    let __ok = (c.tb(&c.call("os.path.isfile", &[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("docs/INVARIANTS.md"))], &[])], &[]))) && ((c.eq(&c.m(&c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("docs/INVARIANTS.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))]), "count", &[V::S(String::from("## INV-"))], &[]), &V::I(12))));
    c.check(&V::S(String::from("v0.5.2：docs/INVARIANTS.md 纳入源码树且有 12 条不变量")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("umount.list")), &v_cz.clone()))) && ((c.contains(&V::S(String::from("enabled_modules.list")), &v_cz.clone()))) && ((c.contains(&V::S(String::from("deny.list")), &v_cz.clone()))) && v_sepolicy_min_ok;
    c.check(&V::S(String::from("v0.5.0：升级保留与最小 SELinux 白名单门禁")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("struct ResumeGuard")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("impl Drop for ResumeGuard")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("Signal::SIGCONT")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn resume_current()")), &v_ebpf_src.clone()))) && ((c.contains(&V::S(String::from("resume_current();")), &v_ebpf_src.clone())));
    c.check(&V::S(String::from("v0.5.0：SIGSTOP/SIGCONT 守卫与早退分支静态门禁")), __ok, &V::N);
    let mut v__um_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/umount.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__q_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/quarantine.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__api_lib_src = c.call("read_merged", &[V::S(String::from("lib.rs")), V::S(String::from("engine.rs"))], &[]);
    let mut v__abi_src = c.call("read_merged", &[V::S(String::from("abi.rs"))], &[]);
    let mut v__comp_src = c.call("read_src_tree", &[V::S(String::from("companion/src"))], &[]);
    let mut v__common_lib = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("bin/common_lib.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__inv = c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("docs/INVARIANTS.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__readme = c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("README.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = (c.all_of(c.iter(&V::L(vec![V::S(String::from("sukisu")), V::S(String::from("magic_mount")), V::S(String::from("meta-overlayfs")), V::S(String::from("hymofs")), V::S(String::from("hybrid"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__um_src.clone())) })) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("/data/adb/modules_update")), V::S(String::from("/data/adb/meta")), V::S(String::from("/data/adb/zloader")), V::S(String::from("/adb/modules_update")), V::S(String::from("/adb/meta"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__um_src.clone())) })) && ((c.contains(&V::S(String::from("property_v052_manager_aliases_paths_and_bind_variants_500")), &v__um_src.clone())));
    c.check(&V::S(String::from("v0.5.2 A1：管理器别名与路径变体全量存在")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("BLOCKED_PREFIXES")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("BARE_PARTITIONS")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("mount_namespace_is_private")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("is_umount_eligible_uid")), &v__um_src.clone())));
    c.check(&V::S(String::from("v0.5.2 A1：四道护栏未被放宽")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let _fd_probe = abi::FdLeakProbe::new")), &v__api_lib_src.clone()))) && ((c.contains(&V::S(String::from("seal_and_cleanup(lock);")), &v__api_lib_src.clone()))) && ((c.lt(&c.m(&v__api_lib_src.clone(), "index", &[V::S(String::from("let _fd_probe"))], &[]), &c.m(&v__api_lib_src.clone(), "index", &[V::S(String::from("seal_and_cleanup(lock);"))], &[]))));
    c.check(&V::S(String::from("v0.5.2 A2：FD 探针先声明、封口在收尾最后执行")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn maps_path_leaks")), &v_ldr_src.clone()))) && ((c.ge(&c.m(&v_ldr_src.clone(), "count", &[V::S(String::from("maps_path_leaks("))], &[]), &V::I(3)))) && ((c.contains(&V::S(String::from("maps_path_leak_scanner_flags_payload_paths_and_empty_memfd")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.5.2 A2：maps 泄漏扫描覆盖两处注入路径")), __ok, &V::N);
    let mut v__post_umount = c.m(&v_ldr_src.clone(), "find", &[V::S(String::from("maybe_umount_for_uid(pid, uid, is_server, \"post_inject\")"))], &[]);
    let mut v__set_regs = c.m(&v_ldr_src.clone(), "find", &[V::S(String::from("let _ = tracee.set_regs(&backup);"))], &[]);
    let __ok = ((c.ge(&v__post_umount.clone(), &V::I(0)))) && ((c.ge(&v__set_regs.clone(), &V::I(0)))) && ((c.gt(&v__post_umount.clone(), &v__set_regs.clone()))) && ((!c.contains(&V::S(String::from("match tracee.detach_once")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("PTRACE_DETACH with a stop signal is forbidden")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("if injected_ok {\n        maybe_umount_for_uid")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.5.4 R1：post_inject 在 TASK_TRACED 内直接卸载，严禁 detach(SIGSTOP)")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("sepolicy=skipped_not_needed")), &v__common_lib.clone()))) && ((c.contains(&V::S(String::from("find_execmem_module")), &v__common_lib.clone()))) && ((c.contains(&V::S(String::from("no enabled module needs system_server execmem")), &v__common_lib.clone())));
    c.check(&V::S(String::from("v0.5.2 A3：无必要时输出精确 skipped_not_needed")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("FAILURE_THRESHOLD: u32 = 3")), &v__q_src.clone()))) && ((c.contains(&V::S(String::from("is_core_framework_id")), &v__q_src.clone()))) && ((c.contains(&V::S(String::from("vector_zd")), &v__q_src.clone()))) && ((c.contains(&V::S(String::from("zygisk_lsposed")), &v__q_src.clone()))) && ((c.contains(&V::S(String::from("zn[")), &v__q_src.clone()))) && ((c.contains(&V::S(String::from("native_load_failed")), &v__q_src.clone()))) && ((c.contains(&V::S(String::from("quarantined_count")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("crate::quarantine::reset()")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("filter_enabled_modules")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.5.2 B1：ModuleQuarantine 阈值、核心分账、Native/Zygisk trace、运行时字段与 SIGUSR1 清空")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("no ABI-compatible .so")), &v__api_lib_src.clone()))) && ((c.contains(&V::S(String::from("PEEK_TIMEOUT_MS: i64 = 500")), &v__comp_src.clone()))) && ((c.contains(&V::S(String::from("REQ_TIMEOUT_MS: i64 = 1500")), &v__comp_src.clone()))) && ((c.contains(&V::S(String::from("dlclose_if_requested")), &v__api_lib_src.clone()))) && ((c.contains(&V::S(String::from("PROCESS_GRANTED_ROOT")), &c.call("read_merged", &[V::S(String::from("backend.rs"))], &[])))) && ((c.contains(&V::S(String::from("fn process_flags")), &c.call("read_merged", &[V::S(String::from("backend.rs"))], &[]))));
    c.check(&V::S(String::from("v0.5.2 B2：缺失 ABI 安静跳过、companion 有界超时、DLCLOSE 与 flags 语义")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("MAX_INFLIGHT_INJECT: usize = 4")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("begin_inflight")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("InFlightRegistry")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("Semaphore::new(MAX_INFLIGHT_INJECT)")), &v_mon_src.clone())));
    c.check(&V::S(String::from("v0.5.2 B3：有界并发 4 + 同 PID 去重 + 信号量零轮询")), __ok, &V::N);
    let mut v__um_body = c.call("re.search", &[V::S(String::from("pub fn umount_process_mounts\\(.*?\\n}\\n")), v__um_src.clone(), c.g("@re.S")], &[]);
    let __ok = ((!c.is_(&v__um_body.clone(), &V::N))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("/proc/{pid}/ns/mnt")), V::S(String::from("/proc/{pid}/mountinfo")), V::S(String::from("/proc/{pid}/status"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (!c.contains(&v_x.clone(), &c.m(&v__um_body.clone(), "group", &[V::I(0)], &[]))) }));
    c.check(&V::S(String::from("v0.5.2：umount 入口零接触 /proc/{target_pid}")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("SYS_PIDFD_OPEN")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("libc::setns(pidfd")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("c\"/proc/self/mountinfo\"")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("fork failed")), &v__um_src.clone())));
    c.check(&V::S(String::from("v0.5.2：pidfd_open + setns(pidfd) 无痕辅助子进程")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("extract_root_mount_id")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("target_mountinfo: &str")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("baselines: &[MountBaseline]")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("encode_umount_commands")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("UMOUNT_MAX_TARGETS: usize = 254")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("UMOUNT_MAX_COMMAND_BYTES")), &v__um_src.clone())));
    c.check(&V::S(String::from("v0.5.2：mount_id 独立命名空间护栏与 NUL 路径协议")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.5.2：umount_checked 实时计数与 WebUI 状态条").unwrap_or_else(|| ((c.contains(&V::S(String::from("UMOUNT_CHECKED_COUNT")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("note_umount_checked")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("umount_checked={umount_checked}")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("umount_checked=")), &v_web.clone()))) && ((c.contains(&V::S(String::from("umountStatSelected")), &v_web.clone()))) && ((c.contains(&V::S(String::from("umountStatChecked")), &v_web.clone()))) && ((c.contains(&V::S(String::from("umountStatMounted")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.5.2：umount_checked 实时计数与 WebUI 状态条")), __ok, &V::N);
    let __ok = ((c.eq(&V::I(c.len(&c.call("re.findall", &[V::S(String::from("^## INV-")), v__inv.clone()], &[("flags", c.g("@re.M"))])) as i64), &V::I(12)))) && ((c.contains(&V::S(String::from("ModuleQuarantine")), &v__inv.clone()))) && ((c.contains(&V::S(String::from("verify.meta.sha256")), &v__inv.clone())));
    c.check(&V::S(String::from("v0.5.2 不变量扩至 12 条且含 ModuleQuarantine / verify.meta.sha256")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("核心特性（8 条）")), &v__readme.clone()))) && ((c.ge(&c.m(&v__readme.clone(), "count", &[V::S(String::from("\n1. **"))], &[]), &V::I(1)))) && ((c.eq(&c.m(&v__readme.clone(), "count", &[V::S(String::from("\n7. **"))], &[]), &V::I(1)))) && ((c.eq(&c.m(&v__readme.clone(), "count", &[V::S(String::from("\n8. **"))], &[]), &V::I(1))));
    c.check(&V::S(String::from("v0.5.7 README 精简为 8 条核心特性")), __ok, &V::N);
    let mut v__readme_en = c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("README_EN.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__readme_banned = V::L(vec![V::S(String::from("开发回执")), V::S(String::from("工单")), V::S(String::from("返工")), V::S(String::from("红队")), V::S(String::from("鲸鲸")), V::S(String::from("阿鲸")), V::S(String::from("development receipt")), V::S(String::from("work order")), V::S(String::from("red-team")), V::S(String::from("DaDiovo")), V::S(String::from("XtrLumen")), V::S(String::from("ZLoader-Next")), V::S(String::from("无 Zygisk")), V::S(String::from("无Zygisk"))]);
    let __ok = (c.all_of(c.iter(&v__readme_banned.clone()), |c: &Ctx, __t: V| -> bool { let v_w = __t.clone(); (!c.contains(&v_w.clone(), &v__readme.clone())) })) && (c.all_of(c.iter(&v__readme_banned.clone()), |c: &Ctx, __t: V| -> bool { let v_w = __t.clone(); (!c.contains(&v_w.clone(), &v__readme_en.clone())) })) && ((c.contains(&V::S(String::from("Mufanc/z-loader")), &v__readme.clone()))) && ((c.contains(&V::S(String::from("Mufanc/z-loader")), &v__readme_en.clone())));
    c.check(&V::S(String::from("v0.5.7 README 双语无内部研发词，且保留上游出处")), __ok, &V::N);
    let mut v__thx_banned = V::L(vec![V::S(String::from("aya")), V::S(String::from("KernelSU")), V::S(String::from("SukiSU")), V::S(String::from("APatch")), V::S(String::from("Magisk"))]);
    let mut v__thx = if (c.contains(&V::S(String::from("## 致谢")), &v__readme.clone())) { c.get(&c.m(&v__readme.clone(), "split", &[V::S(String::from("## 致谢")), V::I(1)], &[]), &V::I(1)) } else { V::S(String::from("")) };
    let mut v__thx_en = if (c.contains(&V::S(String::from("## Acknowledgements")), &v__readme_en.clone())) { c.get(&c.m(&v__readme_en.clone(), "split", &[V::S(String::from("## Acknowledgements")), V::I(1)], &[]), &V::I(1)) } else { V::S(String::from("")) };
    let __ok = (c.tb(&c.call("bool", &[c.m(&v__thx.clone(), "strip", &[], &[])], &[]))) && (c.tb(&c.call("bool", &[c.m(&v__thx_en.clone(), "strip", &[], &[])], &[]))) && ((c.contains(&V::S(String::from("Mufanc/z-loader")), &v__thx.clone()))) && ((c.contains(&V::S(String::from("Mufanc/z-loader")), &v__thx_en.clone()))) && (c.all_of(c.iter(&v__thx_banned.clone()), |c: &Ctx, __t: V| -> bool { let v_w = __t.clone(); (!c.contains(&v_w.clone(), &v__thx.clone())) })) && (c.all_of(c.iter(&v__thx_banned.clone()), |c: &Ctx, __t: V| -> bool { let v_w = __t.clone(); (!c.contains(&v_w.clone(), &v__thx_en.clone())) }));
    c.check(&V::S(String::from("v0.5.7-R1 双语致谢段仅保留 Mufanc/z-loader，不含 aya/KernelSU/SukiSU/APatch/Magisk")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn parse_maps_text")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn build_modules")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("collect_exported_syms")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("exported_syms")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("IMPORT_PLAN")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("ImportPlanKey")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("maps={import_us}us reloc={reloc_us}us")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("init={init_us}us total={total_us}us")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("map={map_us}us")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("init={init_us}us")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("SYMBOL_TTL")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/symbols.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]))));
    c.check(&V::S(String::from("v0.5.7：注入热路径四项提速（去 maps 重扫 / 预建导出 / 导入计划缓存 / 微秒打点）")), __ok, &V::N);
    let __ok = (c.tb(&c.call("os.path.isfile", &[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/stage.rs"))], &[])], &[]))) && ((c.contains(&V::S(String::from("STAGE_OK|primary=")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/stage.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("--mirror-only")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/stage.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("--stage --vardir")), &c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("post-fs-data.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("--stage --mirror-only")), &c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("post-fs-data.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("STAGE_OK|")), &c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("post-fs-data.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("统一暂存")), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("docs/BUILTIN_CONTRACT.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))]))));
    c.check(&V::S(String::from("v0.5.7：zloader --stage 统一暂存与 post-fs-data 接入")), __ok, &V::N);
    let __ok = (c.all_of(c.iter(&V::L(vec![V::S(String::from("## 安装与使用")), V::S(String::from("## 从源码构建")), V::S(String::from("## 致谢"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__readme.clone())) })) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("## Installation and usage")), V::S(String::from("## Building from source")), V::S(String::from("## Acknowledgements"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("README_EN.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))]))) })) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("只做本地构建")), V::S(String::from("不执行 push")), V::S(String::from("不执行 tag")), V::S(String::from("模块包外不单独发布"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (!c.contains(&v_x.clone(), &v__readme.clone())) })) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("only performs local builds")), V::S(String::from("does not push")), V::S(String::from("standalone `SHA256SUMS`"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (!c.contains(&v_x.clone(), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("README_EN.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))]))) }));
    c.check(&V::S(String::from("v0.5.3 README 三节齐全且无内部研发边界话术")), __ok, &V::N);
    let mut v__prop = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("module.prop"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__upd = c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("update.json"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__legacy_ver = c.add(&V::S(String::from("v0.5.2-")), &V::S(String::from("r2")));
    let mut v__pack_src = V::S(String::new()); // zld100-debug：Python 打包器已删除，版本判据由 webui_checks::newui_ok 接管
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.6.0 正式版：版本号统一 600 / v0.6.0，旧版串 0 残留").unwrap_or_else(|| ((c.contains(&c.join(&[V::S(String::from("version=")), V::S(c.fmt(&c.g("PKG_VER"), None))]), &v__prop.clone()))) && ((c.contains(&c.join(&[V::S(String::from("versionCode=")), V::S(c.fmt(&c.g("VCODE"), None))]), &v__prop.clone()))) && ((c.contains(&c.join(&[V::S(String::from("VER = \"")), V::S(c.fmt(&c.g("VER"), None)), V::S(String::from("\""))]), &v__pack_src.clone()))) && ((c.contains(&c.join(&[V::S(String::from("PKG_VER = \"")), V::S(c.fmt(&c.g("PKG_VER"), None)), V::S(String::from("\""))]), &v__pack_src.clone()))) && ((c.contains(&c.join(&[V::S(String::from("\"version\": \"")), V::S(c.fmt(&c.g("PKG_VER"), None)), V::S(String::from("\""))]), &v__upd.clone()))) && ((c.contains(&c.join(&[V::S(String::from("\"versionCode\": ")), V::S(c.fmt(&c.g("VCODE"), None))]), &v__upd.clone()))) && ((c.contains(&c.join(&[V::S(String::from("/")), V::S(c.fmt(&c.g("PKG_VER"), None)), V::S(String::from("/ZLoader-Vega-")), V::S(c.fmt(&c.g("PKG_VER"), None)), V::S(String::from(".zip"))]), &v__upd.clone()))) && ((c.contains(&c.join(&[V::S(String::from("RUNTIME_VERSION: &str = \"")), V::S(c.fmt(&c.g("PKG_VER"), None)), V::S(String::from("\""))]), &v_mon_src.clone()))) && ((c.contains(&c.join(&[V::S(String::from("version:\"")), V::S(c.fmt(&c.g("PKG_VER"), None)), V::S(String::from("\""))]), &v_web.clone()))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("v0.5.8")), V::S(String::from("v0.5.7")), V::S(String::from("v0.5.6"))])), |c: &Ctx, __t: V| -> bool { let v_v = __t.clone(); ((!c.contains(&v_v.clone(), &v__prop.clone()))) && ((!c.contains(&v_v.clone(), &v__upd.clone()))) })));
    c.check(&V::S(String::from("v0.6.0 正式版：版本号统一 600 / v0.6.0，旧版串 0 残留")), __ok, &V::N);
    let mut v__wrap = c.get(&c.g("new"), &V::S(String::from("bin/zl_scope_sync")));
    let __ok = ((!c.eq(&c.slice(&v__wrap.clone(), None, Some(V::I(4).as_i())), &V::B(Vec::from(&b"\x7fELF"[..]))))) && ((!c.contains(&V::B(Vec::from(&b"\r"[..])), &v__wrap.clone()))) && ((c.le(&V::I(c.len(&c.m(&v__wrap.clone(), "splitlines", &[], &[])) as i64), &V::I(10)))) && ((c.contains(&V::B(Vec::from(&b"--sync-scope"[..])), &v__wrap.clone()))) && ((c.contains(&V::B(Vec::from(&b"zloader"[..])), &v__wrap.clone())));
    c.check(&V::S(String::from("M1：bin/zl_scope_sync 是纯 LF 转发脚本（非 ELF，<=10 行）")), __ok, &V::N);
    let __ok = ((c.contains(&V::B(Vec::from(&b"_dir=${0%/*}"[..])), &v__wrap.clone()))) && ((c.contains(&V::B(Vec::from(&b"_bin=\"$_dir/zloader\""[..])), &v__wrap.clone()))) && ((c.contains(&V::B(Vec::from(&b"exec \"$_bin\" --sync-scope \"$@\""[..])), &v__wrap.clone())));
    c.check(&V::S(String::from("M1-R1：转发壳按脚本同目录定位 zloader 并透传参数")), __ok, &V::N);
    let __ok = ((!c.contains(&V::B(Vec::from(&b"MODDIR=${MODDIR:-${0%/*}}"[..])), &v__wrap.clone()))) && ((!c.contains(&V::B(Vec::from(&b"$MODDIR/bin/zloader"[..])), &v__wrap.clone()))) && ((c.contains(&V::B(Vec::from(&b"/data/adb/modules/zloader_core/bin/zloader"[..])), &v__wrap.clone())));
    c.check(&V::S(String::from("M1-R1：转发壳禁止依赖外部 MODDIR 或拼出 bin/bin")), __ok, &V::N);
    if let Some(__b) = c.new.get("lib/liblsposed_loader.so") { if __b.len() > 650 * 1024 && __b.len() <= 768 * 1024 { println!("[WARN] liblsposed_loader.so {} B 超过 650 KiB 软警告线（上限 768 KiB）", __b.len()); } }
    for __it23 in c.iter(&V::L(vec![V::L(vec![V::S(String::from("lib/liblsposed_loader.so")), c.mul(&V::I(768), &V::I(1024))]), V::L(vec![V::S(String::from("lib/liblsposed_loader32.so")), c.mul(&V::I(500), &V::I(1024))])])) {
    let __u24 = c.unpack(&__it23);
        let mut v_n = __u24[0].clone();
        let mut v_cap = __u24[1].clone();
        let __ok = (c.le(&V::I(c.len(&c.get(&c.g("new"), &v_n.clone())) as i64), &v_cap.clone()));
        c.check(&c.join(&[V::S(String::from("M1：")), V::S(c.fmt(&v_n.clone(), None)), V::S(String::from(" 体积 <= ")), V::S(c.fmt(&c.floordiv(&v_cap.clone(), &V::I(1024)), None)), V::S(String::from(" KB"))]), __ok, &c.join(&[V::S(c.fmt(&V::I(c.len(&c.get(&c.g("new"), &v_n.clone())) as i64), None)), V::S(String::from(" B"))]));
        let __ok = (!c.contains(&V::B(Vec::from(&b"SQLite format 3"[..])), &c.get(&c.g("new"), &v_n.clone())));
        c.check(&c.join(&[V::S(String::from("M1：")), V::S(c.fmt(&v_n.clone(), None)), V::S(String::from(" 内 0 处 SQLite format 3"))]), __ok, &V::N);
    }
    let mut v__zls = c.get(&c.g("new"), &V::S(String::from("bin/zloader")));
    let __ok = ((c.contains(&V::B(Vec::from(&b"sync-scope"[..])), &v__zls.clone()))) && ((c.contains(&V::B(Vec::from(&b"modules_state"[..])), &v__zls.clone()))) && ((c.contains(&V::B(Vec::from(&b"ZLOADER_VARDIR"[..])), &v__zls.clone())));
    c.check(&V::S(String::from("M1：zloader 内含 --sync-scope / modules_state / ZLOADER_VARDIR")), __ok, &V::N);
    let __ok = (c.all_of(c.iter(&V::L(vec![V::S(String::from("rusqlite")), V::S(String::from("notify")), V::S(String::from("zl_scope_sync"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (!c.contains(&v_x.clone(), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("api/lsposed-loader/Cargo.toml"))], &[])], &[("encoding", V::S(String::from("utf-8")))]))) })) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("filter.rs")), V::S(String::from("bin/zl_scope_sync.rs"))])), |c: &Ctx, __t: V| -> bool { let v_p = __t.clone(); !(c.tb(&c.call("os.path.exists", &[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("api/lsposed-loader/src")), v_p.clone()], &[])], &[]))) }));
    c.check(&V::S(String::from("M1：api/lsposed-loader 不再带 rusqlite / notify / filter / sync bin")), __ok, &V::N);
    let mut v__main2 = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__we2 = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("companion/src/worker_entry.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__wk2 = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("companion/src/workers.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__cb2 = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("companion/src/broker.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__um2 = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/umount.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__filter2 = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/filter.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__common2 = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("bin/common_lib.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__reload2 = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("bin/reload_zloader.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__pfd2 = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("post-fs-data.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__sa2 = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("start_standalone.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__eng = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/monitor/engines.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__svc2 = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("service.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.contains(&V::S(String::from("new_current_thread()")), &v__main2.clone()))) && ((!c.contains(&V::S(String::from("new_multi_thread")), &v__main2.clone()))) && ((c.contains(&V::S(String::from("max_blocking_threads(4)")), &v__main2.clone()))) && ((c.contains(&V::S(String::from("thread_keep_alive(std::time::Duration::from_secs(5))")), &v__main2.clone()))) && ((c.contains(&V::S(String::from("thread_stack_size(512 * 1024)")), &v__main2.clone())));
    c.check(&V::S(String::from("R2-M1：Tokio 单线程 current_thread，4 blocking / 5s / 512KB")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("block_in_place")), &c.call("read_src_tree", &[V::S(String::from("loader/userspace/src"))], &[])))) && ((!c.contains(&V::S(String::from("block_in_place")), &c.call("read_src_tree", &[V::S(String::from("companion/src"))], &[]))));
    c.check(&V::S(String::from("R2-M1：全仓无 tokio::task::block_in_place")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("ensure_worker_spawner")), &v__we2.clone()))) && ((c.contains(&V::S(String::from("fn ensure_worker_spawner")), &v__wk2.clone()))) && ((c.contains(&V::S(String::from("ensure_worker_spawner()")), &v__wk2.clone())));
    c.check(&V::S(String::from("R2-M2：spawner 不再启动期预拉，首请求懒拉起")), __ok, &V::N);
    let __ok = (c.all_of(c.iter(&V::L(vec![V::B(Vec::from(&b"zl-worker-spawner"[..])), V::B(Vec::from(&b"zl-broker"[..])), V::B(Vec::from(&b"zl-legacy"[..])), V::B(Vec::from(&b"zl-umount"[..])), V::B(Vec::from(&b"zl-mod-"[..])), V::B(Vec::from(&b"zl-worker-wait-"[..])), V::B(Vec::from(&b"zl-persistent-reap-"[..])), V::B(Vec::from(&b"bpcomp-"[..])), V::B(Vec::from(&b"bcli-"[..]))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (!c.contains(&v_x.clone(), &v__zls.clone())) })) && (c.all_of(c.iter(&V::L(vec![V::B(Vec::from(&b"io-spawn"[..])), V::B(Vec::from(&b"io-broker"[..])), V::B(Vec::from(&b"io-legacy"[..])), V::B(Vec::from(&b"io-helper"[..])), V::B(Vec::from(&b"io-wait"[..])), V::B(Vec::from(&b"io-reap"[..])), V::B(Vec::from(&b"io-mod"[..])), V::B(Vec::from(&b"io-fd"[..])), V::B(Vec::from(&b"io-client"[..]))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__zls.clone())) })) && ((!c.contains(&V::B(Vec::from(&b"io-scope"[..])), &v__zls.clone())));
    c.check(&V::S(String::from("R2-M2：zl-* 线程名全部中性化")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("scope_monitor_loop")), &v__filter2.clone()))) && ((!c.contains(&V::S(String::from("std::thread::Builder")), &v__filter2.clone()))) && ((!c.contains(&V::B(Vec::from(&b"io-scope"[..])), &v__zls.clone())));
    c.check(&V::S(String::from("R2-M2：filter 不再常驻 io-scope 线程")), __ok, &V::N);
    let __ok = c.all_of(c.iter(&V::L(vec![V::S(String::from("io-spawn")), V::S(String::from("io-broker")), V::S(String::from("io-legacy")), V::S(String::from("io-helper")), V::S(String::from("io-mod")), V::S(String::from("io-wait")), V::S(String::from("io-reap")), V::S(String::from("io-fd")), V::S(String::from("io-client"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &c.add(&c.add(&c.add(&v__we2.clone(), &v__wk2.clone()), &v__cb2.clone()), &v__um2.clone()))) });
    c.check(&V::S(String::from("R2-M2：线程名源码与运行时一致")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn ensure_scope_dir")), &v__eng.clone()))) && ((c.contains(&V::S(String::from("0o711")), &v__eng.clone()))) && ((c.contains(&V::S(String::from("system_file")), &v__eng.clone()))) && ((c.contains(&V::S(String::from("libc::chown")), &v__eng.clone()))) && ((c.contains(&V::S(String::from("ensure_scope_dir(parent)")), &v__eng.clone())));
    c.check(&V::S(String::from("v0.6.4-129 P0：scope 目录加固为 /dev/.zloader(0711) + lsposed(0711) + system_file")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("umask 022")), &v__pfd2.clone()))) && ((c.contains(&V::S(String::from("umask 022")), &v__reload2.clone()))) && ((c.contains(&V::S(String::from("umask 022")), &v__sa2.clone()))) && ((c.contains(&V::S(String::from("zl_secure_lspdir \"$_d\"")), &v__pfd2.clone()))) && ((c.contains(&V::S(String::from("zl_secure_lspdir \"$d\"")), &v__pfd2.clone()))) && ((c.contains(&V::S(String::from("chmod 0755 \"$MOD32\"")), &v__pfd2.clone()))) && ((c.contains(&V::S(String::from("chmod 0755 \"$MODDIRS\"")), &v__pfd2.clone()))) && ((c.contains(&V::S(String::from("zl_secure_lspdir \"$_d\"")), &v__reload2.clone()))) && ((c.contains(&V::S(String::from("zl_secure_lspdir \"$MIRROR_DIR\"")), &v__sa2.clone())));
    c.check(&V::S(String::from("v0.6.4-129 P0：壳层早启动统一 umask 022 且 lsp 目录走 zl_secure_lspdir(0711, 1000:0)")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("zloader_all_pids()")), &v__common2.clone()))) && ((c.contains(&V::S(String::from("zloader_pid_ok()")), &v__common2.clone()))) && ((c.contains(&V::S(String::from("*/zloader")), &v__common2.clone()))) && ((c.contains(&V::S(String::from("root_pids 'zloader'")), &v__common2.clone())));
    c.check(&V::S(String::from("R2-M4：common_lib 提供 zloader_all_pids 统一识别")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("zloader_all_pids")), &v__pfd2.clone()))) && ((c.contains(&V::S(String::from("zloader_all_pids")), &v__reload2.clone()))) && ((c.contains(&V::S(String::from("zloader_all_pids")), &v__svc2.clone()))) && ((!c.contains(&V::S(String::from("root_pids '[b]in/zloader'")), &v__pfd2.clone()))) && ((!c.contains(&V::S(String::from("root_pids '[b]in/zloader'")), &v__reload2.clone()))) && ((!c.contains(&V::S(String::from("root_pid_from '[b]in/zloader'")), &v__svc2.clone())));
    c.check(&V::S(String::from("R2-M4：post-fs/reload/service 全部切到 zloader_all_pids")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("/dev/zloader-builtin/zloader")), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("tools/test_customize_preserve.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))])));
    c.check(&V::S(String::from("R2-M4：用例覆盖 /dev/zloader-builtin/zloader 识别")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "R3：模板 script/style 标签成对闭合").unwrap_or_else(|| ((c.eq(&c.m(&v__tpl_web.clone(), "count", &[V::S(String::from("<style>"))], &[]), &V::I(1)))) && ((c.eq(&c.m(&v__tpl_web.clone(), "count", &[V::S(String::from("</style>"))], &[]), &V::I(1)))) && ((c.eq(&c.m(&v__tpl_web.clone(), "count", &[V::S(String::from("<script>"))], &[]), &V::I(1)))) && ((c.eq(&c.m(&v__tpl_web.clone(), "count", &[V::S(String::from("</script>"))], &[]), &V::I(1)))) && ((c.contains(&V::S(String::from("{{ZL_SCRIPT}}\n</script>")), &v__tpl_web.clone()))));
    c.check(&V::S(String::from("R3：模板 script/style 标签成对闭合")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("alive_pid \"$VARDIR/zloader.pid\" \"zloader\"")), &v__svc2.clone()))) && ((c.contains(&V::S(String::from("alive_pid \"$VARDIR/standalone_zloader.pid\" \"zloader\"")), &v__svc2.clone()))) && ((!c.contains(&V::S(String::from("alive_pid \"$VARDIR/zloader.pid\" \"bin/zloader\"")), &v__svc2.clone())));
    c.check(&V::S(String::from("R3：service 判活兼容内置 /dev/zloader-builtin/zloader")), __ok, &V::N);
    let mut v__lnk = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/loader/linker.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__ph = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/pid_hide.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__state = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/monitor/state.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__contract = c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("docs/BUILTIN_CONTRACT.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__merge_start = c.m(&v__lnk.clone(), "find", &[V::S(String::from("fn merge_module_status("))], &[]);
    let mut v__merge_end = c.m(&v__lnk.clone(), "find", &[V::S(String::from("fn update_module_status(")), v__merge_start.clone()], &[]);
    let mut v__merge = if ((c.ge(&v__merge_start.clone(), &V::I(0)))) && ((c.gt(&v__merge_end.clone(), &v__merge_start.clone()))) { c.slice(&v__lnk.clone(), Some(v__merge_start.clone().as_i()), Some(v__merge_end.clone().as_i())) } else { V::S(String::from("")) };
    let mut v__text_loop = c.m(&v__merge.clone(), "find", &[V::S(String::from("for line in text.lines()"))], &[]);
    let mut v__ok_branch = c.m(&v__merge.clone(), "find", &[V::S(String::from("if msg.starts_with(\"dlopen ok\")"))], &[]);
    let __ok = ((c.contains(&V::S(String::from("fn merge_module_status(old: &str, text: &str, primary_framework: &str")), &v__lnk.clone()))) && ((!c.eq(&v__merge.clone(), &V::S(String::from(""))))) && ((c.ge(&v__text_loop.clone(), &V::I(0)))) && ((c.gt(&v__ok_branch.clone(), &v__text_loop.clone()))) && ((!c.contains(&V::S(String::from("map.entry(")), &c.slice(&v__merge.clone(), Some(v__text_loop.clone().as_i()), Some(v__ok_branch.clone().as_i()))))) && ((c.contains(&V::S(String::from("msg.contains(\"dlopen FAILED\")")), &v__merge.clone()))) && ((c.contains(&V::S(String::from("entry.reason = if short.is_empty() { \"dlopen failed\".to_string() }")), &v__merge.clone())));
    c.check(&V::S(String::from("R4-M1：merge_module_status 纯函数存在且解析循环先判分支再建 entry")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("if reason.is_empty() {")), &v__merge.clone()))) && ((c.contains(&V::S(String::from("return if old_was_nonempty { Some(String::new()) } else { None };")), &v__merge.clone())));
    c.check(&V::S(String::from("R4-M1：旧 fail| 空原因被过滤且全脏时请求原子清空")), __ok, &V::N);
    let __ok = c.all_of(c.iter(&V::L(vec![V::S(String::from("skip_trace_does_not_create_fail_entry")), V::S(String::from("dlopen_ok_preserved_across_later_skip")), V::S(String::from("dlopen_failed_records_non_empty_reason")), V::S(String::from("legacy_empty_fail_is_purged_on_merge")), V::S(String::from("lsposed_alias_maps_to_primary_framework"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__lnk.clone())) });
    c.check(&V::S(String::from("R4-M1：linker 五项单测齐全")), __ok, &V::N);
    let __ok = (c.tb(&c.call("os.path.exists", &[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/pid_hide.rs"))], &[])], &[]))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("on_daemon_start")), V::S(String::from("ZLOADER_HIDE_PID_NODE")), V::S(String::from("hide_pid.sh")), V::S(String::from("disable_pid_hide.flag")), V::S(String::from("wait_with_timeout")), V::S(String::from("PidHideStatus::HookErr"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__ph.clone())) })) && ((!c.contains(&V::S(String::from("ksu_susfs")), &v__ph.clone()))) && ((!c.contains(&V::S(String::from("susfs_help_has_hide_pid")), &v__ph.clone()))) && ((!c.contains(&V::S(String::from("SUSFS_CANDIDATES")), &v__ph.clone()))) && ((!c.contains(&V::S(String::from("PidHideStatus::Susfs")), &v__ph.clone())));
    c.check(&V::S(String::from("R5-M3：pid_hide 双通道与安全常量齐全，SUSFS 死分支零残留")), __ok, &V::N);
    let __ok = (c.all_of(c.iter(&V::L(vec![V::S(String::from("rejects_unsafe_node_paths")), V::S(String::from("rejects_world_or_group_writable_hook")), V::S(String::from("rejects_symlink_hook")), V::S(String::from("disable_flag_short_circuits")), V::S(String::from("node_metadata_validation")), V::S(String::from("returns_none_without_channels"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__ph.clone())) })) && ((!c.contains(&V::S(String::from("susfs_help_detection")), &v__ph.clone())));
    c.check(&V::S(String::from("R5-M3：pid_hide 六项有效单测齐全")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("daemon_pid={}")), &v__state.clone()))) && ((c.contains(&V::S(String::from("pid_hide={}")), &v__state.clone()))) && ((c.contains(&V::S(String::from("std::process::id()")), &v__state.clone()))) && ((c.contains(&V::S(String::from("crate::pid_hide::status_label()")), &v__state.clone())));
    c.check(&V::S(String::from("R5-M4：runtime_state 发布 daemon_pid 与 pid_hide")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("## 7. PID 隐藏双通道接入契约")), &v__contract.clone()))) && ((c.contains(&V::S(String::from("单目标精准过滤")), &v__contract.clone()))) && ((c.contains(&V::S(String::from("仅对非特权调用方生效")), &v__contract.clone()))) && ((c.contains(&V::S(String::from("退出自动解绑")), &v__contract.clone()))) && ((c.contains(&V::S(String::from("uid >= 10000")), &v__contract.clone()))) && ((c.contains(&V::S(String::from("release_task")), &v__contract.clone()))) && ((!c.contains(&V::S(String::from("ksu_susfs")), &v__contract.clone()))) && ((c.contains(&V::S(String::from("pid_hide=<node|hook|disabled|hook_err|none>")), &v__contract.clone())));
    c.check(&V::S(String::from("R5-M5：BUILTIN_CONTRACT 第 7 节双通道 PID 契约")), __ok, &V::N);
    let mut v__svc = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("service.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__exp = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("bin/export_diag.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__rot = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/log_rotate.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.le(&V::I(c.len(&c.m(&v__exp.clone(), "splitlines", &[], &[])) as i64), &V::I(60)))) && ((c.contains(&V::S(String::from("--diag --vardir")), &v__exp.clone()))) && ((c.contains(&V::S(String::from("DIAG_FAIL|native diag failed")), &v__exp.clone()))) && ((c.contains(&V::S(String::from("uname -a")), &v__exp.clone()))) && ((!c.contains(&V::S(String::from("DIAG_SUM|")), &v__exp.clone()))) && ((!c.contains(&V::S(String::from("section ")), &v__exp.clone())));
    c.check(&V::S(String::from("M2：export_diag.sh 薄入口（<=60 行，仅探测 + --diag + DIAG_FAIL 兜底）")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("sync_scope_mirror")), &v__svc.clone()))) && ((!c.contains(&V::S(String::from("load_log_policy")), &v__svc.clone()))) && ((!c.contains(&V::S(String::from("rotate_log(")), &v__svc.clone()))) && ((c.contains(&V::S(String::from("--stage --mirror-only")), &v__svc.clone()))) && ((c.contains(&V::S(String::from("--rotate-logs")), &v__svc.clone())));
    c.check(&V::S(String::from("M2：service.sh 去 Shell 镜像与日志轮转重复实现")), __ok, &V::N);
    let __ok = (c.all_of(c.iter(&V::L(vec![V::S(String::from("acquire_supervisor_lock")), V::S(String::from("supervisor_lock_alive")), V::S(String::from("kill -0")), V::S(String::from("service.sh")), V::S(String::from("boot_reloaded")), V::S(String::from("late_stage_last")), V::S(String::from("RUNTIME_MODE")), V::S(String::from("standalone.active"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__svc.clone())) })) && ((c.contains(&V::S(String::from("\"$SLEEP\" 30")), &v__svc.clone())));
    c.check(&V::S(String::from("M2：supervisor 原子锁 / 30s 退避 / 软重启状态保持不变")), __ok, &V::N);
    let __ok = c.all_of(c.iter(&V::L(vec![V::S(String::from("0 | 128 | 256 | 512")), V::S(String::from("keep_backup")), V::S(String::from("TAIL_LINES: usize = 120")), V::S(String::from("truncate(true)")), V::S(String::from("max_kb == 0"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__rot.clone())) });
    c.check(&V::S(String::from("M2：--rotate-logs 保留 max_kb=0|128|256|512 与 keep_backup=0|1、120 行尾部")), __ok, &V::N);
    let mut v__m3 = v_dict(&[(V::S(String::from("loader")), V::L(vec![V::S(String::from("loader/userspace/src/loader")), V::L(vec![V::S(String::from("mod.rs")), V::S(String::from("tracee.rs")), V::S(String::from("remote_call.rs")), V::S(String::from("inject_elf.rs")), V::S(String::from("tests.rs"))])])), (V::S(String::from("monitor")), V::L(vec![V::S(String::from("loader/userspace/src/monitor")), V::L(vec![V::S(String::from("mod.rs")), V::S(String::from("ebpf_setup.rs")), V::S(String::from("zygote_watch.rs")), V::S(String::from("scope_cache.rs")), V::S(String::from("broker.rs")), V::S(String::from("tests.rs"))])])), (V::S(String::from("elf_loader")), V::L(vec![V::S(String::from("crates/zld-zygisk-core/src/elf_loader")), V::L(vec![V::S(String::from("mod.rs")), V::S(String::from("parse.rs")), V::S(String::from("symlookup.rs")), V::S(String::from("load.rs")), V::S(String::from("tests.rs"))])])), (V::S(String::from("companion")), V::L(vec![V::S(String::from("companion/src")), V::L(vec![V::S(String::from("lib.rs")), V::S(String::from("protocol.rs")), V::S(String::from("broker.rs")), V::S(String::from("tests.rs"))])]))]);
    for __it25 in c.iter(&c.m(&v__m3.clone(), "items", &[], &[])) {
    let __u26 = c.unpack(&__it25);
        let mut v_tag = __u26[0].clone();
        let __u27 = c.unpack(&__u26[1]);
            let mut v_rel = __u27[0].clone();
            let mut v_need = __u27[1].clone();
        let mut v_root = c.call("os.path.join", &[c.g("RUST"), v_rel.clone()], &[]);
        let mut v_files = V::L(vec![]);
        for __it28 in c.iter(&c.call("os.walk", &[v_root.clone()], &[])) {
        let __u29 = c.unpack(&__it28);
            let mut v_dp = __u29[0].clone();
            let mut v__ = __u29[1].clone();
            let mut v_fs = __u29[2].clone();
            v_files = c.add(&v_files.clone(), &c.list_of_if(c.iter(&v_fs.clone()), |c: &Ctx, __t: V| -> bool { let v_f = __t.clone(); c.tb(&c.m(&v_f.clone(), "endswith", &[V::S(String::from(".rs"))], &[])) }, |c: &Ctx, __t: V| -> V { let v_f = __t.clone(); c.call("os.path.join", &[v_dp.clone(), v_f.clone()], &[]) }));
        }
        let mut v_maxln = c.call("max", &[c.list_of(c.iter(&v_files.clone()), |c: &Ctx, __t: V| -> V { let v_f = __t.clone(); c.call("sum", &[c.list_of(c.iter(&c.m(&c.open_read(&[v_f.clone()], &[("encoding", V::S(String::from("utf-8")))]), "splitlines", &[], &[])), |c: &Ctx, __t: V| -> V { let v__ = __t.clone(); V::I(1) })], &[]) })], &[("default", V::I(0))]);
        let __ok = (c.tb(&c.call("os.path.isdir", &[v_root.clone()], &[]))) && ((c.le(&v_maxln.clone(), &V::I(1500)))) && (c.all_of(c.iter(&v_need.clone()), |c: &Ctx, __t: V| -> bool { let v_n = __t.clone(); c.tb(&c.call("os.path.exists", &[c.call("os.path.join", &[v_root.clone(), v_n.clone()], &[])], &[])) })) && (!(c.tb(&c.call("os.path.exists", &[c.add(&v_root.clone(), &V::S(String::from(".rs")))], &[]))));
        c.check(&c.join(&[V::S(String::from("M3：")), V::S(c.fmt(&v_tag.clone(), None)), V::S(String::from(" 已拆目录、单文件 <=1500 行（max=")), V::S(c.fmt(&v_maxln.clone(), None)), V::S(String::from("）"))]), __ok, &V::N);
    }
    let __ok = crate::pack::webui_checks::newui_ok(c, "M4：webroot_src 模板 + 样式 + 脚本齐备且占位符已内联").unwrap_or_else(|| (c.all_of(c.iter(&V::L(vec![V::S(String::from("index.template.html")), V::S(String::from("style.css")), V::S(String::from("app.js"))])), |c: &Ctx, __t: V| -> bool { let v_n = __t.clone(); c.tb(&c.call("os.path.exists", &[c.call("os.path.join", &[c.g("WEB_SRC"), v_n.clone()], &[])], &[])) })) && ((c.contains(&V::S(String::from("{{ZL_STYLE}}")), &c.open_read(&[c.call("os.path.join", &[c.g("WEB_SRC"), V::S(String::from("index.template.html"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("{{ZL_SCRIPT}}")), &c.open_read(&[c.call("os.path.join", &[c.g("WEB_SRC"), V::S(String::from("index.template.html"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))));
    c.check(&V::S(String::from("M4：webroot_src 模板 + 样式 + 脚本齐备且占位符已内联")), __ok, &V::N);
    let mut v__web = c.m(&c.get(&c.g("new"), &V::S(String::from("webroot/index.html"))), "decode", &[], &[]);
    let __ok = crate::pack::webui_checks::newui_ok(c, "M4：成品只含单文件 index.html，且无占位符残留").unwrap_or_else(|| ((c.contains(&V::S(String::from("webroot/index.html")), &v_names.clone()))) && (!(c.any_of(c.iter(&v_names.clone()), |c: &Ctx, __t: V| -> bool { let v_n = __t.clone(); c.tb(&c.m(&v_n.clone(), "startswith", &[V::S(String::from("webroot_src/"))], &[])) }))) && ((!c.contains(&V::S(String::from("{{ZL_STYLE}}")), &v__web.clone()))) && ((!c.contains(&V::S(String::from("{{ZL_SCRIPT}}")), &v__web.clone()))) && ((c.eq(&c.m(&v__web.clone(), "count", &[V::S(String::from("<style>"))], &[]), &V::I(1)))) && ((c.eq(&c.m(&v__web.clone(), "count", &[V::S(String::from("</style>"))], &[]), &V::I(1)))) && ((c.eq(&c.m(&v__web.clone(), "count", &[V::S(String::from("<script>"))], &[]), &V::I(1)))) && ((c.eq(&c.m(&v__web.clone(), "count", &[V::S(String::from("</script>"))], &[]), &V::I(1)))));
    c.check(&V::S(String::from("M4：成品只含单文件 index.html，且无占位符残留")), __ok, &V::N);
    let mut v__diag_src = c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/diag.rs"))], &[]);
    let mut v__reload_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/reload.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__main_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__exp = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("bin/export_diag.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__rld = c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("bin/reload_zloader.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let mut v__contract = c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("docs/BUILTIN_CONTRACT.md"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.contains(&V::S(String::from("mod diag;")), &v__main_src.clone()))) && ((c.contains(&V::S(String::from("mod reload;")), &v__main_src.clone()))) && ((c.lt(&c.m(&v__main_src.clone(), "index", &[V::S(String::from("diag::maybe_run_diag()"))], &[]), &c.m(&v__main_src.clone(), "index", &[V::S(String::from("new_current_thread"))], &[])))) && ((c.lt(&c.m(&v__main_src.clone(), "index", &[V::S(String::from("reload::maybe_run_reload()"))], &[]), &c.m(&v__main_src.clone(), "index", &[V::S(String::from("new_current_thread"))], &[])))) && ((c.contains(&V::S(String::from("fn maybe_run_diag")), &v__diag_src.clone()))) && ((c.contains(&V::S(String::from("fn maybe_run_reload")), &v__reload_src.clone())));
    c.check(&V::S(String::from("v0.5.8：diag.rs / reload.rs 存在并在 main.rs 最前端分发")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("--diag --vardir")), &v__exp.clone()))) && ((c.contains(&V::S(String::from("DIAG_OK|")), &v__exp.clone()))) && ((c.contains(&V::S(String::from("DIAG_FAIL|native diag failed")), &v__exp.clone()))) && ((c.contains(&V::S(String::from("uname -a")), &v__exp.clone()))) && ((!c.contains(&V::S(String::from("DIAG_SUM|")), &v__exp.clone())));
    c.check(&V::S(String::from("v0.5.9：export_diag.sh 接入 --diag，失败仅 DIAG_FAIL 兜底")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("--reload --soft")), &v__rld.clone()))) && ((c.contains(&V::S(String::from("--stage --vardir")), &v__rld.clone()))) && ((c.contains(&V::S(String::from("NOT_RUNNING (soft fallback to cold start)")), &v__rld.clone())));
    c.check(&V::S(String::from("v0.5.8：reload_zloader.sh 接入 --reload --soft 与 --stage 回退")), __ok, &V::N);
    let __ok = c.all_of(c.iter(&V::L(vec![V::S(String::from("ZALDSu")), V::S(String::from("FinaSU")), V::S(String::from("SukiSU")), V::S(String::from("KernelSU Next")), V::S(String::from("perf_telemetry")), V::S(String::from("detect_root_manager"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__diag_src.clone())) });
    c.check(&V::S(String::from("v0.5.8：diag.rs 含多 Root 变体识别与 perf_telemetry")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("契约 v3")), &v__contract.clone()))) && ((c.contains(&V::S(String::from("--diag")), &v__contract.clone()))) && ((c.contains(&V::S(String::from("--reload --soft")), &v__contract.clone()))) && ((c.contains(&V::S(String::from("ZALDSu")), &v__contract.clone())));
    c.check(&V::S(String::from("v0.5.8：内置契约 v3 含 --diag / --reload--soft 接口")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("split_versioned_symbol")), &c.call("read_src_tree", &[V::S(String::from("crates/zld-zygisk-core/src/elf_loader"))], &[])))) && ((c.contains(&V::S(String::from("validate_relr_layout")), &c.call("read_src_tree", &[V::S(String::from("crates/zld-zygisk-core/src/elf_loader"))], &[])))) && ((c.contains(&V::S(String::from("INJECT_RING_CAP")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("inject_samples=")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("inject_p50_us=")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("inject_p95_us=")), &v_mon_src.clone())));
    c.check(&V::S(String::from("v0.5.5：ELF 版本符号拆分、RELR 预校验与 20 槽 p50/p95 遥测")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("note_process_start")), &c.call("read_src_tree", &[V::S(String::from("loader/userspace/src/loader"))], &[])))) && ((c.contains(&V::S(String::from("quarantine_suspect_ss_modules_on_boot")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("boot_heal_v2")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/quarantine.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("parse_persisted_state")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/quarantine.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("quarantine.state")), &v_mon_src.clone())));
    c.check(&V::S(String::from("v0.5.5：启动 ANR 三振隔离、boot-heal v2 与持久化 quarantine.state")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.5.5：API 36+ linker 兼容标识与 WebUI 环境体检字段").unwrap_or_else(|| ((c.contains(&V::S(String::from("linker_compat")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/compat.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("api36+_ready")), &c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/userspace/src/compat.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("btn-health-check")), &v_web.clone()))) && ((c.contains(&V::S(String::from("openHealthCheck")), &v_web.clone()))) && ((c.contains(&V::S(String::from("zRssKb")), &v_web.clone()))) && ((c.contains(&V::S(String::from("injectP50Us")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.5.5：API 36+ linker 兼容标识与 WebUI 环境体检字段")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("detect_runtime_origin_from")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("runtime_origin")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("origin={origin}")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("native_skip={native_skip}")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("_builtin_alive")), &c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("post-fs-data.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("zloader_all_pids")), &c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("post-fs-data.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("readlink")), &c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("bin/common_lib.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && ((c.contains(&V::S(String::from("\"$_cur_origin\" = \"builtin\"")), &c.open_read(&[c.call("os.path.join", &[c.g("MOD"), V::S(String::from("post-fs-data.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))) && (c.tb(&c.call("os.path.isfile", &[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("docs/BUILTIN_CONTRACT.md"))], &[])], &[])));
    c.check(&V::S(String::from("v0.5.6：内置来源识别、runtime_state 扩展与早启动接管")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("maps_has_dynamic_libc")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("native_proc_has_dynamic_libc")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("note_native_skip")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("NATIVE_SKIP_COUNT")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("native exec skipped: no dynamic libc.so mapped")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("let _guard = ResumeGuard::new(pid);")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("native_proc_has_dynamic_libc(pid)")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.5.6：Native Exec v2 动态 libc 预检与 ResumeGuard 统一兜底")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.5.6：WebUI 三策略预设、真实 external flag 与 OR/NS 字段").unwrap_or_else(|| ((c.contains(&V::S(String::from("policy-preset-grid")), &v_web.clone()))) && ((c.contains(&V::S(String::from("applyPolicyPreset")), &v_web.clone()))) && ((c.contains(&V::S(String::from("expand_external_scope.flag")), &v_web.clone()))) && ((c.contains(&V::S(String::from("data-policy=\"stealth\"")), &v_web.clone()))) && ((c.contains(&V::S(String::from("data-policy=\"balanced\"")), &v_web.clone()))) && ((c.contains(&V::S(String::from("data-policy=\"compat\"")), &v_web.clone()))) && ((c.contains(&V::S(String::from("d.origin = f[40]")), &v_web.clone()))) && ((c.contains(&V::S(String::from("d.nativeSkip = parseInt(f[41]")), &v_web.clone()))) && ((c.contains(&V::S(String::from("originLabel")), &v_web.clone()))) && ((c.contains(&V::S(String::from("nativeSkip")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.5.6：WebUI 三策略预设、真实 external flag 与 OR/NS 字段")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("诊断包-")), &v__diag_src.clone()))) && ((c.contains(&V::S(String::from("DIAG_SUM|")), &v__diag_src.clone()))) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("btf_vmlinux")), V::S(String::from("module_inventory")), V::S(String::from("sepolicy_active_rules")), V::S(String::from("watchdog_fired")), V::S(String::from("native_skip")), V::S(String::from("quarantine.state")), V::S(String::from("umount_exclude.list")), V::S(String::from("force_uprobe.flag")), V::S(String::from("inject.log critical hits"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v__diag_src.clone())) })) && (c.all_of(c.iter(&V::L(vec![V::S(String::from("awk")), V::S(String::from("rm -f")), V::S(String::from("zip")), V::S(String::from("pidof zloader")), V::S(String::from("sed -i"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (!c.contains(&v_x.clone(), &v_diag_sh.clone())) })) && ((c.contains(&V::S(String::from("DIAG_FAIL|native diag failed")), &v_diag_sh.clone())));
    c.check(&V::S(String::from("v0.5.6 R1/R2 → v0.5.9：诊断覆盖面迁入原生，shell 只保留兜底")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.5.6 R2：WebUI 超时加宽、关于作者群入口与故障自动诊断").unwrap_or_else(|| ((c.contains(&V::S(String::from("function sh(cmd, timeoutMs)")), &v_web.clone()))) && ((c.contains(&V::S(String::from("export_diag.sh\", 30000")), &v_web.clone()))) && ((c.contains(&V::S(String::from("id=\"btn-qq-group\"")), &v_web.clone()))) && ((c.contains(&V::S(String::from("aboutQQGroup")), &v_web.clone()))) && ((c.contains(&V::S(String::from("STATE._autoDiagDone")), &v_web.clone()))) && ((c.contains(&V::S(String::from("exportDiag({ autoFault: true })")), &v_web.clone()))) && ((c.contains(&V::S(String::from("diagAutoFaultTitle")), &v_web.clone()))) && ((c.contains(&V::S(String::from("diag-fault")), &v_web.clone()))) && ((c.contains(&V::S(String::from("diag-copy-qq")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.5.6 R2：WebUI 超时加宽、关于作者群入口与故障自动诊断")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.5.6 R1：WebUI 诊断反馈弹窗与群号指引（零联网）").unwrap_or_else(|| ((c.contains(&V::S(String::from("btn-health-export-diag")), &v_web.clone()))) && ((c.contains(&V::S(String::from("DIAG_SUM|")), &v_web.clone()))) && ((c.contains(&V::S(String::from("diag-copy-sum")), &v_web.clone()))) && ((c.contains(&V::S(String::from("diag-copy-qq")), &v_web.clone()))) && ((c.contains(&V::S(String::from("1136233660")), &v_web.clone()))) && ((c.contains(&V::S(String::from("DIAG_ISSUES_URL")), &v_web.clone()))) && ((c.contains(&V::S(String::from("function copyText")), &v_web.clone()))) && ((c.contains(&V::S(String::from("diag-wrap")), &v_web.clone()))) && ((c.contains(&V::S(String::from("padding-bottom:84px")), &v_web.clone()))) && ((c.contains(&V::S(String::from("diagFeedbackQQ")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("fetch(")), &v_web.clone()))) && ((!c.contains(&V::S(String::from("XMLHttpRequest")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.5.6 R1：WebUI 诊断反馈弹窗与群号指引（零联网）")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("umount::maybe_run_umount_worker()")), &v_main_rs.clone()))) && ((c.lt(&c.m(&v_main_rs.clone(), "index", &[V::S(String::from("umount::maybe_run_umount_worker()"))], &[]), &c.m(&v_main_rs.clone(), "index", &[V::S(String::from("tokio::runtime::Builder"))], &[])))) && ((c.contains(&V::S(String::from("std::process::exit(code)")), &v_main_rs.clone())));
    c.check(&V::S(String::from("v0.5.3：单二进制常驻极简卸载助手入口在 Tokio/logger 之前")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("new_current_thread()")), &v_main_rs.clone()))) && ((!c.contains(&V::S(String::from("new_multi_thread")), &v_main_rs.clone()))) && ((c.contains(&V::S(String::from("max_blocking_threads(4)")), &v_main_rs.clone()))) && ((c.contains(&V::S(String::from("thread_keep_alive(std::time::Duration::from_secs(5))")), &v_main_rs.clone()))) && ((c.contains(&V::S(String::from("thread_stack_size(512 * 1024)")), &v_main_rs.clone())));
    c.check(&V::S(String::from("v0.5.9-R2：Tokio current_thread / 4 blocking / 5s keepalive / 512KB stack")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("UMOUNT_WORKER_FLAG")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("SOCK_SEQPACKET")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("SCM_RIGHTS")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("sendmsg")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("recvmsg")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("SYS_PIDFD_OPEN")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("open_orig_mount_namespace")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("libc::setns")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("libc::MNT_DETACH")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("UMOUNT_WORKER_ORIG_NS_FAILED")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("UMOUNT_WORKER_REQUEST_BYTES: usize = 8 + 4 * 16")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("UMOUNT_WORKER_REPLY_BYTES: usize = 20")), &v__um_src.clone())));
    c.check(&V::S(String::from("v0.5.3：socketpair(SOCK_SEQPACKET)+SCM_RIGHTS+pidfd 常驻助手全链路")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("ensure_worker")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("worker_slot")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("Mutex")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("try_persistent_umount")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("UMOUNT_TIMEOUT")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("fallback_to_fork")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("shutdown_worker")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("umount_worker_mode")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("mode == UmountMode::Off")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("crate::umount::shutdown_worker()")), &v_mon_src.clone())));
    c.check(&V::S(String::from("v0.5.3：懒启动 / 单 worker 串行 / 500ms 超时 / 断连回退 fork / Off 关闭")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("hotreload_digest")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("fnv1a64_field")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("let mut last_sig: Option<u64>")), &v_mon_src.clone()))) && ((!c.contains(&V::S(String::from("Option<(String, String, String, String, String, String, bool, bool, bool)>")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("sig = hotreload_digest(")), &v_mon_src.clone())));
    c.check(&V::S(String::from("v0.5.3：热重载 last_sig 为 FNV-1a 64 摘要，不再常驻全文元组")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.5.3：umount_worker / umount_avg_us 轻量遥测随 runtime_state 透出").unwrap_or_else(|| ((c.contains(&V::S(String::from("UMOUNT_TOTAL_US")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("UMOUNT_TIMED_COUNT")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("umount_avg_us()")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("umount_worker={umount_worker}")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("umount_avg_us={umount_avg_us}")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("umount_worker=")), &v_web.clone()))) && ((c.contains(&V::S(String::from("umount_avg_us=")), &v_web.clone()))) && ((c.contains(&V::S(String::from("umountStatAvg")), &v_web.clone()))) && ((c.contains(&V::S(String::from("avg_us")), &v_web.clone()))));
    c.check(&V::S(String::from("v0.5.3：umount_worker / umount_avg_us 轻量遥测随 runtime_state 透出")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("worker_scm_rights_carries_a_real_fd_end_to_end")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("worker_timeout_and_disconnect_are_distinct_failures")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("worker_disconnect_fallback_reaps_and_switches_to_fork")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("UMOUNT_WORKER_ORIG_NS_FAILED")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("hotreload_digest_stable_and_field_sensitive")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("runtime_state_formats_lifecycle_and_reload_counters")), &v_mon_src.clone())));
    c.check(&V::S(String::from("v0.5.3：常驻助手测试覆盖 SCM_RIGHTS / 超时 / 断连回退 / 归位保护")), __ok, &V::N);
    let mut v__ebpf_src = c.open_read(&[c.call("os.path.join", &[c.g("RUST"), V::S(String::from("loader/ebpf/src/main.rs"))], &[])], &[("encoding", V::S(String::from("utf-8")))]);
    let __ok = ((c.contains(&V::S(String::from("let pid_tgid = helpers::bpf_get_current_pid_tgid();")), &v__ebpf_src.clone()))) && ((c.contains(&V::S(String::from("if tid != tgid || pid != tgid {")), &v__ebpf_src.clone()))) && ((c.contains(&V::S(String::from("let process_main_exit = tid == tgid && pid == tgid;")), &v__ebpf_src.clone()))) && ((c.contains(&V::S(String::from("if process_main_exit && ZYGOTE_PID.get(&pid)")), &v__ebpf_src.clone()))) && ((c.eq(&c.m(&v__ebpf_src.clone(), "count", &[V::S(String::from("let pid_tgid = helpers::bpf_get_current_pid_tgid();"))], &[]), &V::I(2))));
    c.check(&V::S(String::from("v0.5.3 R2 P0：eBPF 只允许线程组主进程写/删 ZYGOTE_PID")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn status_is_main_zygote")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("fn is_main_zygote_pid")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("tgid == Some(pid) && ppid == Some(1) && uid == Some(0)")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("if !is_main_zygote_pid(pid)")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("remove_zygote_pid_from_map(pid)")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("fn take_main_zygote_crash")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("if !take_main_zygote_crash(&mut main_zygote_pids, pid)")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("zygote crash ignored (not a verified main zygote)")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("note_nested_zygote_skip();")), &v_mon_src.clone())));
    c.check(&V::S(String::from("v0.5.3 R2 P0：用户态 MAIN_ZYGOTE 白名单三条件核验与未命中不计熔断")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("libc::MSG_NOSIGNAL")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("libc::SO_SNDTIMEO")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("fn fallback_to_fork(mut guard: MutexGuard")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("let mut old = guard.take();")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("drop(guard);")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("let mut old = {")), &v__um_src.clone()))) && ((!c.contains(&V::S(String::from("fcntl_set_cloexec")), &v__um_src.clone()))) && ((c.contains(&V::S(String::from("command.pre_exec(move ||")), &v__um_src.clone())));
    c.check(&V::S(String::from("v0.5.3 R2：umount send/recv 防持锁死锁与锁外回收")), __ok, &V::N);
    let __ok = (c.contains(&V::S(String::from("tokio::task::spawn_blocking(crate::umount::shutdown_worker)")), &v_mon_src.clone()));
    c.check(&V::S(String::from("v0.5.3 R2：热重载 Off 走 spawn_blocking，绝不同步阻塞 Tokio worker")), __ok, &V::N);
    let __ok = ((!c.contains(&V::S(String::from("should_umount_on_skip")), &v_ldr_src.clone()))) && ((!c.contains(&V::S(String::from("供属性测试与后续路径复用")), &v_ldr_src.clone())));
    c.check(&V::S(String::from("v0.5.3 R2：loader.rs 过时 dead_code 辅助函数已删除")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("let page = common::conceal::page_size();")), &v_abi_src.clone()))) && ((c.contains(&V::S(String::from("sixteen_k_aligned_elf_loads_and_bounds")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("four_k_legacy_segments_degrade_to_misaligned_on_16k")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("fn runtime_page_size()")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("page_size={}")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("RingBuf::with_byte_size(0x10000, 0)")), &v__ebpf_src.clone())));
    c.check(&V::S(String::from("v0.5.3 R2：16KB 专项测试与动态页边界断言齐全")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("umount_exclude.list")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("UmountMode::Global => !is_umount_excluded_uid(uid)")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("if umount_all { !umount_bit_set } else { umount_bit_set }")), &v_ebpf_src.clone()))) && ((c.contains(&V::S(String::from("VAL_UMOUNT_ALL")), &v_ebpf_src.clone()))) && ((c.eq(&V::I(c.len(&c.call("re.findall", &[V::S(String::from("^#\\[map\\]")), v_ebpf_src.clone()], &[("flags", c.g("@re.M"))])) as i64), &V::I(4))));
    c.check(&V::S(String::from("v0.5.4：Global 例外复用同一 BIT_UMOUNT 与同一 ZYGOTE_PID Map，零新增 Map")), __ok, &V::N);
    let __ok = c.all_of(c.iter(&V::L(vec![V::S(String::from("current_umount_excluded_uids()")), V::S(String::from("umount_exclude_path")), V::S(String::from("b'X'")), V::S(String::from("umount_exclude_scope_count()")), V::S(String::from("umount_exclude_scope={umount_exclude_scope}"))])), |c: &Ctx, __t: V| -> bool { let v_x = __t.clone(); (c.contains(&v_x.clone(), &v_mon_src.clone())) });
    c.check(&V::S(String::from("v0.5.4：Global 例外在播种/热重载/scope 服务/摘要四处同源")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("fn safe_private_elf_header_addr")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("dynamic_vaddr")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("std::ptr::write_bytes(addr as *mut u8, 0, ehdr_size)")), &v_elf_src.clone()))) && ((c.contains(&V::S(String::from("load_erases_elf_magic_but_keeps_dynamic_metadata")), &v_elf_src.clone())));
    c.check(&V::S(String::from("v0.5.4：私有 ELF 头擦除有动态段重叠校验且清空完整 ehdr")), __ok, &V::N);
    let __ok = ((c.contains(&V::S(String::from("detach_once_rejects_stop_signal_before_ptrace")), &v_ldr_src.clone()))) && ((!c.contains(&V::S(String::from("match tracee.detach_once")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("fn detach_once")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("note_inject_avg_us")), &v_ldr_src.clone()))) && ((c.contains(&V::S(String::from("inject_avg_us=")), &v_mon_src.clone()))) && ((c.contains(&V::S(String::from("inject_avg_us()")), &v_mon_src.clone())));
    c.check(&V::S(String::from("v0.5.4 R1：撤除 SIGSTOP 前置 detach、保留 inject_avg_us 与防复发单测")), __ok, &V::N);
    let __ok = crate::pack::webui_checks::newui_ok(c, "v0.5.4：WebUI 双清单读写与升级保留覆盖").unwrap_or_else(|| ((c.contains(&V::S(String::from("umount_exclude.list")), &v_web.clone()))) && ((c.contains(&V::S(String::from("UMX|")), &v_web.clone()))) && ((c.contains(&V::S(String::from("umountExcludeScope")), &v_web.clone()))) && ((c.contains(&V::S(String::from("umount_exclude_scope=")), &v_web.clone()))) && ((c.contains(&V::S(String::from("umount_exclude.list")), &v_cz.clone()))) && ((c.contains(&V::S(String::from("umount_exclude.list")), &c.open_read(&[c.call("os.path.join", &[c.g("SRC_ROOT"), V::S(String::from("tools/test_customize_preserve.sh"))], &[])], &[("encoding", V::S(String::from("utf-8")))])))));
    c.check(&V::S(String::from("v0.5.4：WebUI 双清单读写与升级保留覆盖")), __ok, &V::N);
    // --- v0.6.2-debug-r6 全检补丁：反空转接线门禁 + 动态 i18n 复核 ---
    let rust_root_for_prod = c.rust.clone();
    let read_prod = move |rel: &str| -> String {
        let txt = std::fs::read_to_string(format!("{}/{}", rust_root_for_prod, rel)).unwrap_or_default();
        txt.split("#[cfg(test)]").next().unwrap_or("").to_string()
    };
    let ksu_prod = read_prod("loader/userspace/src/ksu_bridge.rs");
    let main_prod = read_prod("loader/userspace/src/main.rs");
    let um_prod = read_prod("loader/userspace/src/umount.rs");
    let ns_prod = read_prod("loader/userspace/src/ns_cache.rs");
    let sym_prod = read_prod("crates/zld-zygisk-core/src/elf_loader/symlookup.rs");
    let ext_prod = read_prod("crates/zld-zygisk-core/src/elf_loader/elf_ext.rs");
    let scope_prod = read_prod("loader/userspace/src/scope_guard.rs");
    let scope_all = std::fs::read_to_string(format!("{}/loader/userspace/src/scope_guard.rs", c.rust)).unwrap_or_default();
    let state_prod = read_prod("loader/userspace/src/monitor/state.rs");
    let audit_prod = read_prod("loader/userspace/src/self_audit.rs");
    let web_json_prod = read_prod("loader/userspace/src/webui_json.rs");
    let webui_html = c.new.get("webroot/index.html")
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let webui_ok = |needle: &str| -> bool { webui_html.contains(needle) };
    let scope_cache_prod = read_prod("loader/userspace/src/monitor/scope_cache.rs");
    let engine_prod = read_prod("crates/zld-zygisk-core/src/engine.rs");
    let engine_all = std::fs::read_to_string(format!("{}/crates/zld-zygisk-core/src/engine.rs", c.rust)).unwrap_or_default();
    let stage_prod = read_prod("loader/userspace/src/stage.rs");
    let mod_allow = std::fs::read_to_string(format!("{}/config/allow.list", c.module)).unwrap_or_default();
    let customize_src = std::fs::read_to_string(format!("{}/customize.sh", c.module)).unwrap_or_default();
    let pfd_src = std::fs::read_to_string(format!("{}/post-fs-data.sh", c.module)).unwrap_or_default();

    let ksu_wired = !ksu_prod.contains("extern \"C\"")
        && !ksu_prod.contains("reboot(KSU_INSTALL_MAGIC1")
        && ksu_prod.contains("libc::syscall")
        && ksu_prod.contains("libc::SYS_reboot")
        && ksu_prod.contains("KSU_INSTALL_MAGIC1")
        && ksu_prod.contains("KSU_INSTALL_MAGIC2")
        && main_prod.contains("ksu_bridge::detect_ksu_protocol()")
        && main_prod.contains("protocol_label")
        && main_prod.contains("[ksu_bridge] detected protocol:")
        && state_prod.contains("record_ksu_protocol")
        && state_prod.contains("ksu_protocol=")
        && audit_prod.contains("ksu_protocol")
        && web_json_prod.contains("ksuProtocol");
    c.check(&V::S(String::from("P0-1 接线：四参 SYS_reboot 探测、启动日志/状态/self-audit/WebUI 均非空转")), ksu_wired, &V::N);

    let ns_wired = ns_prod.contains("pub fn cache_mount_namespace")
        && ns_prod.contains("pub fn send_fd_scm_rights")
        && ns_prod.contains("pub fn recv_fd_scm_rights")
        && um_prod.contains("crate::ns_cache::cache_mount_namespace()")
        && um_prod.contains("crate::ns_cache::send_fd_scm_rights(")
        && um_prod.contains("crate::ns_cache::recv_fd_scm_rights(")
        && um_prod.contains("libc::setns(fd, libc::CLONE_NEWNS)")
        && um_prod.contains("close_fd(fd)")
        && um_prod.contains("susfs_kernel_umount_available")
        && !main_prod.contains("unshare(");
    c.check(&V::S(String::from("P0-2 接线：umount helper 初始化缓存 namespace、SCM_RIGHTS 传 FD、非 SuSFS 回退 setns+close")), ns_wired, &V::N);

    let debugdata_wired = ext_prod.contains("pub fn extract_gnu_debugdata_section")
        && ext_prod.contains("pub fn decompress_gnu_debugdata")
        && sym_prod.contains("find_symbol_in_gnu_debugdata")
        && sym_prod.contains("extract_gnu_debugdata_section(bytes)")
        && sym_prod.contains("decompress_gnu_debugdata(&raw, 16 * 1024 * 1024)")
        && sym_prod.contains("find_symbol_in_elf_bytes_mode(bytes, parsed, name, want_ver, allow_hidden)")
        && sym_prod.contains("find_symbol_in_mini_elf(");
    c.check(&V::S(String::from("P0-3 接线：symlookup 常规失败后按需解压 .gnu_debugdata 并回查符号")), debugdata_wired, &V::N);

    let uid_wired = scope_prod.contains("format!(\"uid:{uid}\")")
        && scope_prod.contains("active_pkg_owners") && scope_all.contains("f2_sanitize_blocks_active_module_uid_conflicts");
    c.check(&V::S(String::from("P1-1 校验：scope_guard 将启用模块 m.uids 以 uid:<id> 参与冲突拦截")), uid_wired, &V::N);

    let i18n_wired = webui_ok("function refreshToastLang()")
        && webui_ok("toastState = { k: k, args: args || [] }")
        && webui_ok("refreshToastLang();")
        && webui_html.matches("ksu_proto_lbl:").count() == 4
        && webui_ok("rt.ksuProtocol")
        && webui_ok("reasonKindLabel(m.reasonKind)")
        && webui_ok("apiErrorText");
    c.check(&V::S(String::from("P1-3 复核：Toast key/args 切语言重译、KSU 协议/崩溃归因四语言键齐全")), i18n_wired, &V::N);

    // --- v0.6.2-debug-r6 全检复盘：P0-1 / P0-2 / P0-3 / P1-1 / P1-2 防回归门禁 ---
    let memfd_prod = read_prod("common/src/memfd.rs");
    let skip_def = memfd_prod
        .find("pub const DEFAULT_SKIP_ENTRIES")
        .and_then(|p0| {
            let tail = &memfd_prod[p0..];
            tail.find("];").map(|p1| tail[..p1 + 2].to_string())
        })
        .unwrap_or_default();
    let r4_skip_ok = skip_def.contains("com.android.webview:sandboxed_process")
        && skip_def.contains("com.google.android.webview:sandboxed_process")
        && skip_def.contains("com.android.chrome:sandboxed_process")
        && [
            "com.android.shell",
            "com.android.providers.media.module",
            "com.android.systemui",
            "com.android.settings",
            "com.android.phone",
            "com.android.bluetooth",
            "com.android.nfc",
            "com.android.se",
            "uid:1053",
        ]
        .iter()
        .all(|bad| !skip_def.contains(bad));
    c.check(&V::S(String::from("r4 P0-1：DEFAULT_SKIP_ENTRIES 仅保留 WebView/Chrome 沙箱子进程，严禁核心系统进程与 uid:1053")), r4_skip_ok, &V::N);

    let web_json_eir = web_json_prod
        .find("fn enabled_ids_in_roots")
        .map(|p0| web_json_prod[p0..].chars().take(1800).collect::<String>())
        .unwrap_or_default();
    let r4_cleanup_ok = scope_prod.contains("reconcile_enabled_modules_file")
        && scope_prod.contains("enabled_modules.list")
        && scope_prod.contains("ModuleInstallState::Removed")
        && scope_prod.contains("heal_skip_list_file")
        && scope_prod.contains("LEGACY_R3_MISSEED_SKIP_ENTRIES")
        && scope_prod.contains("refresh_global_policy")
        && web_json_eir.contains("inspect_module_state")
        && web_json_eir.contains("ModuleInstallState::Removed");
    c.check(&V::S(String::from("r4 P0-1/P0-2：scope_guard 启动自愈清理 enabled_modules.list 已卸载模块并刷新共享策略，webui_json enabled_ids_in_roots 以 inspect_module_state 双保险过滤 Removed")), r4_cleanup_ok, &V::N);

    let ensure_pos = main_prod.find("ensure_state_dir").unwrap_or(usize::MAX);
    let detect_pos = main_prod.find("detect_ksu_protocol").unwrap_or(0);
    let record_pos = main_prod.find("record_ksu_protocol").unwrap_or(0);
    let r4_ksu_ok = ensure_pos < detect_pos
        && detect_pos < record_pos
        && state_prod.contains("ensure_state_dir")
        && state_prod.contains("create_dir_all")
        && scope_cache_prod.contains("/data/adb/zloader-vector")
        && !scope_cache_prod.contains("zloader-probe")
        && web_json_prod.contains("ksu_protocol.state")
        && web_json_prod.contains("runtime_state")
        && audit_prod.contains("ksu_protocol.state")
        && ksu_prod.contains("SYS_reboot rc=")
        && ksu_prod.contains("driver_fd=")
        && ksu_prod.contains("ioctl(KSU_IOCTL_GET_INFO) rc=")
        && ksu_prod.contains("prctl(PR_KSU_GET_VERSION)")
        && ksu_prod.matches("errno=").count() >= 3;
    c.check(&V::S(String::from("r4 P0-3：main 在 state_dir 就绪后探测/记录 ksu_protocol，三端统一唯一路径，ksu_bridge 补齐 SYS_reboot/ioctl/prctl Debug errno 日志")), r4_ksu_ok, &V::N);

    let r4_lsposed_ok = scope_prod.contains("PROTECTED_UMOUNT_PACKAGES")
        && scope_prod.contains("org.lsposed.manager")
        && webui_ok("org.lsposed.manager")
        && mod_allow.contains("org.lsposed.manager")
        && stage_prod.contains("org.lsposed.manager")
        && engine_prod.contains("is_internal_fd_cleanup_candidate")
        && engine_prod.contains("is_temp_control_fd_candidate")
        && engine_all.contains("r4_lsposed_manager_exempt_fd_and_companion_socket_survive_cleanup")
        && engine_all.contains("/socket:[12345]");
    c.check(&V::S(String::from("r4 P0-1：LSPosed 独立管理器 org.lsposed.manager 进入 umount 保护与默认白名单，exemptFd 与 Companion socket fd 清场不误关")), r4_lsposed_ok, &V::N);

    let r4_migrate_ok = customize_src.contains("_zl_prune_legacy_skip")
        && customize_src.contains("com.android.webview:sandboxed_process")
        && customize_src.contains("com.google.android.webview:sandboxed_process")
        && customize_src.contains("com.android.chrome:sandboxed_process")
        && pfd_src.contains("com.android.webview:sandboxed_process")
        && pfd_src.contains("com.google.android.webview:sandboxed_process")
        && pfd_src.contains("com.android.chrome:sandboxed_process")
        && !pfd_src.contains("com.android.systemui")
        && !pfd_src.contains("com.android.shell")
        && !pfd_src.contains("uid:1053")
        && customize_src.contains("mv -f \"$_tmp\" \"$_sf\"");
    c.check(&V::S(String::from("r4 P0-1：customize.sh 升级迁移与 post-fs-data/fresh 默认名单收缩为三项，自动剔除 r3 存量误杀项且保留用户自定义")), r4_migrate_ok, &V::N);

    let r4_webui_ops_ok = webui_ok("data-act=\"soft-reload\"")
        && webui_ok("data-act=\"restart-daemon\"")
        && webui_ok("function ask(title,body,action=null,accept=tr('btn_confirm'))")
        && webui_ok("confirmFn=action;")
        && webui_ok("data-act=\"accept\"")
        && webui_ok("data-act=\"dismiss\"")
        && webui_ok("confirm-restart-daemon")
        && webui_ok("sh /data/adb/modules/zloader_core/bin/reload_zloader.sh")
        && !webui_ok("data-act=\"reboot-zygote\"")
        && !webui_ok("action.sh reboot")
        && !webui_ok("confirm_reboot_zygote_title")
        && webui_html.matches("restart_daemon_title:").count() == 8
        && webui_html.matches("confirm_restart_daemon_title:").count() == 4
        && webui_html.matches("confirm_restart_daemon_desc:").count() == 4
        && webui_html.matches("toast_restart_daemon:").count() == 4;
    c.check(&V::S(String::from("r4 P1-1（134 调整）：WebUI 工具栏保留软重载与重启守护，restart-daemon 走 ask() 二次确认弹窗；系统软重启入口已整体移除，四语言重启守护键齐全且命令路径正确")), r4_webui_ops_ok, &V::N);

    // --- v0.6.2-debug-r6 收口：P0-1 / P0-2 / P1-1 防回归门禁 ---
    let r5_ksu_src = std::fs::read_to_string(format!("{}/loader/userspace/src/ksu_bridge.rs", c.rust)).unwrap_or_default();
    let r5_soft_src = std::fs::read_to_string(format!("{}/bin/soft_reboot_prep.sh", c.module)).unwrap_or_default();
    let r5_common_src = std::fs::read_to_string(format!("{}/bin/common_lib.sh", c.module)).unwrap_or_default();
    let r5_ksu_ok = !r5_ksu_src.contains("rc >= 0 && driver_fd >= 0")
        && r5_ksu_src.contains("if driver_fd >= 0")
        && r5_ksu_src.contains("fn probe_ksu_ioctl")
        && r5_ksu_src.contains("libc::close(fd)")
        && r5_ksu_src.contains("rc as i64")
        && r5_ksu_src.contains("rc_negative_with_valid_driver_fd_enters_ioctl_and_closes_fd");
    c.check(&V::S(String::from("r5 P0-1：ksu_bridge 删除 rc >= 0 误拦，仅按 driver_fd >= 0 进入 ioctl 并在探测后无条件 close，含 rc=-1 合法 FD 单测")), r5_ksu_ok, &V::N);

    let r5_pre_validate_before_kill = match (
        r5_soft_src.find("[ ! -f \"$PRIMARY_DIR/service.sh\" ]"),
        r5_soft_src.find("kill -TERM \"$_dp\""),
        r5_soft_src.find("kill -TERM \"$_sp\""),
    ) {
        (Some(v), Some(d), Some(s)) => v < d && v < s,
        _ => false,
    };
    let r5_soft_ok = r5_pre_validate_before_kill
        && r5_soft_src.contains("find_primary_framework_fallback")
        && r5_soft_src.contains("refusing to kill lspd/vectord")
        && r5_soft_src.contains("while [ \"$_i\" -lt 25 ]")
        && r5_soft_src.contains("not alive after 5s")
        && r5_soft_src.contains("ctl.restart zygote")
        && r5_common_src.contains("find_primary_framework_fallback")
        && r5_common_src.contains("/data/adb/modules/zygisk_lsposed")
        && r5_common_src.contains("/data/adb/modules/vector_zd");
    c.check(&V::S(String::from("r5 P0-2：soft_reboot_prep 杀旧 supervisor/lspd 前校验 PRIMARY_DIR/service.sh，主探测为空有兜底扫描，失败拒杀，拉起后 5 秒存活校验")), r5_soft_ok, &V::N);

    let r5_webui_ok = webui_ok("name=\"theme-color\"")
        && webui_ok("id=\"zv-theme-color\"")
        && webui_ok("color-scheme:light")
        && webui_ok("color-scheme:dark")
        && webui_ok("meta.setAttribute('content'")
        && webui_ok("prefers-color-scheme: light")
        && webui_ok("env(safe-area-inset-bottom)")
        && webui_ok("calc(var(--tab-h) + 86px + env(safe-area-inset-bottom))")
        && !webui_ok("infoRow(SVG.cpu, tr('pid_lbl')")
        && !webui_ok("infoRow(SVG.cpu, tr('ksu_proto_lbl')")
        && webui_ok("var ksuDisplay = formatKsuProtocol(ksuRaw)")
        && webui_html.matches("ksu_unavailable:").count() == 4;
    c.check(&V::S(String::from("r5 P1-1：WebUI 浅色状态栏 theme-color/color-scheme 适配、顶部安全区背景过渡、概览底部去重 PID/内核协议并增加底部安全留白、unavailable 四语言文案")), r5_webui_ok, &V::N);

    // --- v0.6.2-debug-r6 收口：P0-1 / P0-2 / P0-3 / P1-1 防回归门禁 ---
    let r6_module_root = c.module.clone();
    let r6_rust_root = c.rust.clone();
    let mut r6_sh_paths: Vec<std::path::PathBuf> = Vec::new();
    r6_collect_sh(&std::path::Path::new(&r6_module_root), &mut r6_sh_paths);
    r6_sh_paths.sort();
    let r6_sh_bad: Vec<String> = r6_sh_paths
        .iter()
        .filter_map(|path| {
            let text = std::fs::read_to_string(path).ok()?;
            let bad = text.contains("%%|*") || text.contains("#*|") || text.contains("%|*");
            if bad { Some(path.to_string_lossy().to_string()) } else { None }
        })
        .collect();
    let r6_soft_src = std::fs::read_to_string(format!("{}/bin/soft_reboot_prep.sh", r6_module_root)).unwrap_or_default();
    let r6_common_src = std::fs::read_to_string(format!("{}/bin/common_lib.sh", r6_module_root)).unwrap_or_default();
    let r6_shell_ok = r6_sh_bad.is_empty()
        && r6_soft_src.contains("IFS='|' read -r PRIMARY_ID PRIMARY_DIR")
        && r6_common_src.contains("IFS='|' read -r PRIMARY_ID PRIMARY_DIR PRIMARY_PAYLOAD")
        && r6_common_src.contains("framework.dex")
        && r6_common_src.contains("lspd") && r6_common_src.contains("vectord")
        && r6_common_src.contains("/data/adb/modules/zygisk_lsposed")
        && r6_common_src.contains("/data/adb/modules/vector_zd")
        && r6_common_src.contains("/data/adb/modules/lsposed");
    c.check(&V::S(String::from("r6 P0-1：shell 静态扫描无未加引号管道参数展开，软重启/common_lib 改用 IFS 三端兼容 read，框架兜底仅扫已知目录或 lspd/vectord/framework.dex 特征")), r6_shell_ok, &V::S(r6_sh_bad.join(",")));

    let r6_ksu_src = std::fs::read_to_string(format!("{}/loader/userspace/src/ksu_bridge.rs", r6_rust_root)).unwrap_or_default();
    let r6_state_src = std::fs::read_to_string(format!("{}/loader/userspace/src/monitor/state.rs", r6_rust_root)).unwrap_or_default();
    let r6_main_src = std::fs::read_to_string(format!("{}/loader/userspace/src/main.rs", r6_rust_root)).unwrap_or_default();
    let r6_webjson_src = std::fs::read_to_string(format!("{}/loader/userspace/src/webui_json.rs", r6_rust_root)).unwrap_or_default();
    let r6_ksu_ok = !r6_ksu_src.contains("log::debug!")
        && r6_ksu_src.contains("[ksu_bridge] SYS_reboot rc={rc} driver_fd={driver_fd} errno={reboot_errno}")
        && r6_ksu_src.contains("[ksu_bridge] ioctl(KSU_IOCTL_GET_INFO) rc={ioctl_rc} errno={ioctl_errno}")
        && r6_ksu_src.contains("[ksu_bridge] prctl(PR_KSU_GET_VERSION) rc={pr_rc} errno={prctl_errno}")
        && r6_ksu_src.contains("reboot_rc={rc},fd={driver_fd},errno={reboot_errno}")
        && r6_main_src.contains("let (ksu_protocol, ksu_diag) = ksu_bridge::detect_ksu_protocol()")
        && r6_main_src.contains("record_ksu_protocol(&ksu_label, &ksu_diag)")
        && r6_state_src.contains("format!(\"protocol={label}\\ndiag={diag}\\n\")");
    c.check(&V::S(String::from("r6 P0-2：ksu_bridge 三处探测日志升级 info 并输出 diag 字段，main 传递 diag 落盘 ksu_protocol.state")), r6_ksu_ok, &V::N);

    let r6_stage_src = std::fs::read_to_string(format!("{}/loader/userspace/src/stage.rs", r6_rust_root)).unwrap_or_default();
    let r6_stage_init = r6_stage_src
        .find("fn init_allow_list")
        .map(|start| {
            let rest = &r6_stage_src[start..];
            let end = rest.find("\n}").unwrap_or(rest.len());
            &rest[..end]
        })
        .unwrap_or("");
    let r6_sync_src = std::fs::read_to_string(format!("{}/loader/userspace/src/sync_scope.rs", r6_rust_root)).unwrap_or_default();
    let r6_allow_src = std::fs::read_to_string(format!("{}/config/allow.list", r6_module_root)).unwrap_or_default();
    let r6_pfd_src = std::fs::read_to_string(format!("{}/post-fs-data.sh", r6_module_root)).unwrap_or_default();
    let r6_cust_src = std::fs::read_to_string(format!("{}/customize.sh", r6_module_root)).unwrap_or_default();
    let r6_allow_ok = !r6_allow_src.lines().any(|l| l.trim() == "uid:1001")
        && !r6_stage_init.contains("\"uid:1001\"")
        && !r6_sync_src.contains("\"com.android.phone\" => \"uid:1001\"")
        && r6_sync_src.contains("is_default_excluded_auto_entry")
        && r6_sync_src.contains("default_sync_excludes_phone_uid1001")
        && !r6_pfd_src.contains("echo 'uid:1001'")
        && r6_pfd_src.contains(".r6_allow_seen")
        && r6_cust_src.contains("_zl_prune_legacy_allow")
        && r6_cust_src.contains("grep -vx 'uid:1001'");
    c.check(&V::S(String::from("r6 P0-3：默认 allow.list 与 stage 初始化不再注入 uid:1001，sync_scope 默认跳过电话进程并含单测")), r6_allow_ok, &V::N);

    let r6_web_ok = webui_ok("Zygisk v1–v5 · ZN v4")
        && webui_ok("Zygisk v1–v5  ·  ZN v4")
        && !webui_ok("'<div class=\"api\">v' + esc(state.data.meta.versionCode)")
        && webui_ok(".nova-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}")
        && webui_ok("nova-grid{grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}")
        && webui_ok("ksuProtocol: (st.runtime && st.runtime.ksuProtocol)")
        && r6_webjson_src.contains("\\\"ksuProtocol\\\":{ksu_protocol_json}");
    c.check(&V::S(String::from("r6 P1-1（134 调整）：WebUI 概览全景卡显示兼容层 API 文案、运行指标 nova-grid 响应式四列布局，刷新链路透传 ksuProtocol 保证 unavailable 四语言渲染")), r6_web_ok, &V::N);

    // --- v0.6.4-123 收口修复：P0-1 / P0-2 / P0-3 / P0-4 防回归门禁 ---
    let r7_module_root = c.module.clone();
    let r7_rust_root = c.rust.clone();
    let r7_ksu_src = std::fs::read_to_string(format!("{}/loader/userspace/src/ksu_bridge.rs", r7_rust_root.clone())).unwrap_or_default();
    let r7_soft_src = std::fs::read_to_string(format!("{}/bin/soft_reboot_prep.sh", r7_module_root.clone())).unwrap_or_default();
    let r7_html = std::fs::read_to_string(format!("{}/webroot_src/index.html", r7_module_root.clone())).unwrap_or_default();
    let r7_pack_src = std::fs::read_to_string(format!("{}/xbuild/src/pack/mod.rs", r7_rust_root.clone())).unwrap_or_default();
    let mut r7_sh_paths = Vec::new();
    r6_collect_sh(std::path::Path::new(&r7_module_root), &mut r7_sh_paths);
    let r7_pm_bad: Vec<String> = r7_sh_paths
        .iter()
        .filter_map(|path| {
            let text = std::fs::read_to_string(path).ok()?;
            if text.contains("/proc/sys/kernel/pid_max") || text.contains("ns_last_pid") {
                Some(path.to_string_lossy().to_string())
            } else {
                None
            }
        })
        .collect();
    let r7_core_lines: usize = ["post-fs-data.sh", "start_standalone.sh", "bin/reload_zloader.sh", "bin/soft_reboot_prep.sh", "bin/common_lib.sh"]
        .iter()
        .map(|n| c.new.get(*n).map(|b| String::from_utf8_lossy(b).lines().count()).unwrap_or(0))
        .sum();
    let r7_soft_ok = r7_pm_bad.is_empty()
        && !r7_soft_src.contains("pid_max")
        && !r7_soft_src.contains("ns_last_pid")
        && r7_soft_src.contains(r#"LOCK_DIR="/data/adb/zloader-vector/.soft_reboot_prep.lock""#)
        && r7_soft_src.contains(r#"if ! mkdir "$LOCK_DIR" 2>/dev/null"#)
        && r7_soft_src.contains(r#"echo "$$" > "$LOCK_DIR/pid""#)
        && r7_soft_src.contains(r#"trap 'rm -rf "$LOCK_DIR"' EXIT INT TERM"#)
        && r7_soft_src.contains("IFS='|' read -r PRIMARY_ID PRIMARY_DIR PRIMARY_PAYLOAD")
        && r7_soft_src.contains("-f \"$PRIMARY_DIR/emulated-soft-reboot.sh\"")
        && r7_soft_src.contains("sh \"$PRIMARY_DIR/emulated-soft-reboot.sh\"")
        && r7_soft_src.contains("while [ \"$_i\" -lt 15 ]")
        && r7_soft_src.contains("kill -TERM \"$_dp\"")
        && r7_soft_src.contains("kill -9 \"$_dp\"")
        && r7_soft_src.contains(r#"setsid sh "$PRIMARY_DIR/service.sh""#)
        && r7_soft_src.contains(r#"nohup sh "$PRIMARY_DIR/service.sh""#)
        && r7_soft_src.contains("while [ \"$_i\" -lt 25 ]")
        && r7_soft_src.contains("not alive after 5s")
        && r7_soft_src.contains("if [ -x /data/adb/ksud ] && /data/adb/ksud soft-reboot --help >/dev/null 2>&1; then")
        && r7_soft_src.contains("log \"- detected native ksud soft-reboot; delegating to FinaSU engine\"")
        && r7_soft_src.contains("setsid /data/adb/ksud soft-reboot </dev/null >/dev/null 2>&1 &")
        && r7_soft_src.contains("nohup /data/adb/ksud soft-reboot </dev/null >/dev/null 2>&1 &")
        && r7_soft_src.contains("running reload_zloader.sh")
        && r7_soft_src.find("soft_reboot.ts written").unwrap_or(usize::MAX) < r7_soft_src.find("ksud soft-reboot --help").unwrap_or(0)
        && r7_soft_src.find("ksud soft-reboot --help").unwrap_or(usize::MAX) < r7_soft_src.find("kill -TERM \"$_dp\"").unwrap_or(0)
        && r7_soft_src.find("emulated-soft-reboot.sh").unwrap_or(usize::MAX) < r7_soft_src.find("running reload_zloader.sh").unwrap_or(0)
        && r7_soft_src.find("running reload_zloader.sh").unwrap_or(usize::MAX) < r7_soft_src.find("setprop ctl.restart zygote").unwrap_or(0)
        && r7_soft_src.contains("setsid sh -c 'sleep 0.3; setprop ctl.restart zygote'")
        && r7_soft_src.contains("nohup sh -c 'sleep 0.3; setprop ctl.restart zygote'")
        && r7_core_lines > 0 && r7_core_lines <= 1650;
    c.check(&V::S(String::from("v0.6.4-123 P0-1/P0-2：全部 shell 禁用 pid_max/ns_last_pid；soft_reboot_prep 入口 mkdir 互斥锁+陈旧锁清理+trap 释放，setsid/nohup 脱离会话拉起 service.sh，保留官方 emulated-soft-reboot.sh+5s 存活轮询与 ctl.restart zygote 脱离触发，五脚本 <=1650")), r7_soft_ok, &V::S(format!("lines={r7_core_lines} bad={}", r7_pm_bad.join(","))));

    let r7_ksu_ok = r7_ksu_src.contains("KSU_IOCTL_GET_INFO_16: c_ulong = 0x8010_4B02")
        && r7_ksu_src.contains("KSU_IOCTL_GET_INFO_12: c_ulong = 0x800C_4B02")
        && r7_ksu_src.contains("KSU_IOCTL_GET_INFO_8: c_ulong = 0x8008_4B02")
        && r7_ksu_src.contains("KSU_IOCTL_CANDIDATES: [c_ulong; 3] = [\n    KSU_IOCTL_GET_INFO_16,\n    KSU_IOCTL_GET_INFO_12,\n    KSU_IOCTL_GET_INFO_8,\n];")
        && r7_ksu_src.contains("let recorded_errno = if hit { 0 } else { errno };")
        && r7_ksu_src.contains("let ioctl_errno = if ioctl_rc == 0 {")
        && r7_ksu_src.contains("fn ioctl_retryable")
        && r7_ksu_src.contains("errno == libc::ENOTTY || errno == libc::EINVAL")
        && r7_ksu_src.contains("ioctl_cmd=0x{:08X}")
        && r7_ksu_src.contains("libc::close(fd)")
        && r7_ksu_src.contains("ioctl_16_enotty_falls_back_to_12_and_clears_errno")
        && r7_ksu_src.contains("ioctl_production_order_is_16_12_8_and_stops_on_first_hit")
        && r7_ksu_src.contains("assert_eq!(hit.errno, 0");
    c.check(&V::S(String::from("v0.6.2-111 P0-1：ksu_bridge 按 16B->12B->8B 探测 GET_INFO，命中时 ioctl_errno 归零并记录 ioctl_cmd，ENOTTY/EINVAL 回退且无条件 close(fd)，含对应单测")), r7_ksu_ok, &V::N);

    let r7_web_ok = r7_html.contains("CORE_UID_EQUIV = ['uid:1000', 'system_server', 'android']")
        && r7_html.contains("function entryEquivalent")
        && r7_html.contains("function entryMatchesApp")
        && r7_html.contains("function isAppSelected")
        && r7_html.contains("function selectedEntryForApp")
        && r7_html.contains("function getCustomDraftEntries")
        && r7_html.contains("function getFilteredCustomEntries")
        && r7_html.contains("function buildCustomRowsHtml")
        && r7_html.contains("function formatKsuProtocol")
        && r7_html.contains("if (s.indexOf('ioctl:') === 0) return 'IOCTL';")
        && r7_html.contains("if (s.indexOf('prctl:') === 0) return 'PRCTL';")
        && r7_html.contains("function formatKsuVersion")
        && r7_html.contains("return v ? 'v' + v : '';")
        && r7_html.contains("var ksuDisplay = formatKsuProtocol(ksuRaw)")
        && r7_html.contains("var ksuVersion = formatKsuVersion(ksuRaw)")
        && r7_html.contains("var ksuSub = (ksuVersion ? ksuVersion + ' · ' : '') + tr('pid_lbl') + ' ' + rt.daemonPid;")
        && r7_html.contains("stCard('status_ksu', ksuDisplay, ksuKnown ? 'ok' : 'warn', esc(ksuSub), 'ksu-card')")
        && r7_html.contains(".ksu-card strong{white-space:nowrap}")
        && r7_html.contains(".ksu-card small{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}")
        && r7_html.contains("esc(String(ub).toUpperCase())")
        && !r7_html.contains("reboot_zygote_title:")
        && !r7_html.contains("confirm_reboot_zygote_title:")
        && !r7_html.contains("reboot-zygote")
        && r7_html.matches("restart_daemon_title:").count() == 8
        && r7_html.matches("confirm_restart_daemon_title:").count() == 4
        && r7_html.matches("toast_restart_daemon:").count() == 4
        && r7_html.matches("confirm_restart_daemon_desc:").count() == 4
        && r7_html.contains("custom_entry_badge")
        && r7_html.matches("custom_entry_badge:").count() == 4
        && r7_html.contains("buildCustomRowsHtml(customEntries)")
        && r7_html.contains("(filtered.length + getFilteredCustomEntries().length)");
    c.check(&V::S(String::from("v0.6.5-139 R0/P0-2：WebUI 概览内核协议拆分主值 IOCTL/PRCTL + 副标题 v版本 · 守护 PID 单行 nova 卡片排版，AUTO 保持大写；系统软重启入口与四语言键彻底移除，仅保留重启守护二次确认；作用域保留 uid:1000 等价与虚拟条目")), r7_web_ok, &V::N);

    let r7_ver_parts: Vec<&str> = c.ver.split('-').collect();
    let r7_ver_regex_ok = r7_ver_parts.len() == 4
        && r7_ver_parts[0] == "v0.6.5"
        && r7_ver_parts[1] == "139"
        && r7_ver_parts[2].len() == 5
        && r7_ver_parts[2].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && (r7_ver_parts[3] == "debug" || r7_ver_parts[3] == "release");
    let r7_vcode_num = c.vcode.parse::<u32>().ok();
    let r7_src_prop = std::fs::read_to_string(format!("{}/module.prop", r7_module_root.clone())).unwrap_or_default();
    let r7_src_upd = std::fs::read_to_string(format!("{}/update.json", c.src_root)).unwrap_or_default();
    let r7_src_updd = std::fs::read_to_string(format!("{}/update-debug.json", c.src_root)).unwrap_or_default();
    let r7_want_suffix = if c.variant == "debug" { "debug" } else { "release" };
    let r7_prop_manifest = if r7_want_suffix == "debug" { "update-debug.json" } else { "update.json" };
    let r7_version_ok = r7_ver_regex_ok
        && r7_vcode_num == Some(605)
        && r7_vcode_num.map(|v| v <= 605).unwrap_or(false)
        && c.ver == "v0.6.5-139-".to_string() + r7_ver_parts.get(2).copied().unwrap_or("") + "-" + r7_want_suffix
        && r7_src_prop.contains(&format!("version={}", c.ver))
        && r7_src_prop.contains("versionCode=605")
        && r7_src_prop.contains(&format!("updateJson=https://raw.githubusercontent.com/wangxin3531/ZLoader-Vega/main/{r7_prop_manifest}"))
        && r7_src_upd.contains(&format!("\"version\": \"{}\"", c.ver))
        && r7_src_updd.contains(&format!("\"version\": \"{}\"", c.ver))
        && r7_src_updd.contains(&format!("ZLoader-Vega-{}.zip", c.ver))
        && r7_pack_src.contains("dynamic_version(variant, &payload_hash)")
        && r7_pack_src.contains("variant.to_ascii_lowercase()")
        && !r7_pack_src.contains("variant.to_ascii_uppercase()")
        && r7_pack_src.contains("inject_workspace_metadata(&src_root, &ver, &vcode)")
        && r7_html.contains(&format!("version: window.ZLOADER_MOCK_VERSION || 'v0.6.5-139-00000-{r7_want_suffix}'"))
        && std::fs::read_to_string(format!("{}/loader/userspace/src/main.rs", r7_rust_root)).unwrap_or_default().contains(&format!("ZL_VERSION: &str = \"v0.6.5-139-00000-{r7_want_suffix}\""));
    c.check(&V::S(format!("v0.6.5-139 R0-4：版本串严格匹配 v0.6.5-139-<5位小写hex>-(debug|release)，versionCode=605<=605，module.prop updateJson 随变体指向正式/调试清单，元数据/包名/WebUI mock 自动注入且后缀小写 (variant={r7_want_suffix})")), r7_version_ok, &V::S(format!("ver={} vcode={}", c.ver, c.vcode)));

    // --- v0.6.4-123 新功能防回归：P0-1 ksud 委派 / P0-2 硬超时 / P0-3 交互 / P1-1 潜伏故障 ---
    let r8_handlers = std::fs::read_to_string(format!("{}/loader/userspace/src/loader/handlers.rs", r7_rust_root.clone())).unwrap_or_default();
    let r8_tracee = std::fs::read_to_string(format!("{}/loader/userspace/src/loader/tracee.rs", r7_rust_root.clone())).unwrap_or_default();
    let r8_remote = std::fs::read_to_string(format!("{}/loader/userspace/src/loader/remote_call.rs", r7_rust_root.clone())).unwrap_or_default();
    let r8_handlers_ok = r8_handlers.contains("TP_SPECIALIZE_TIMEOUT_APP_MS: u64 = 3_000")
        && r8_handlers.contains("TP_SPECIALIZE_TIMEOUT_SERVER_MS: u64 = 12_000")
        && r8_handlers.contains("fn tp_specialize_timeout(is_server: bool)")
        && r8_handlers.contains("tp_specialize_timeout(is_server)")
        && r8_handlers.contains("wrapper.call_timeout(")
        && !r8_handlers.contains("wrapper.call(")
        && r8_handlers.contains("pkg={pkg} server={is_server}")
        && r8_handlers.contains("detach_once(None, false)")
        && r8_handlers.contains("Signal::SIGCONT")
        && r8_tracee.contains("fn wait_until_return_timeout")
        && r8_tracee.contains("WaitPidFlag::__WALL | WaitPidFlag::WNOHANG")
        && r8_tracee.contains("fn stop_for_timeout")
        && r8_tracee.contains("std::thread::sleep(std::time::Duration::from_millis(1))")
        && r8_remote.contains("fn call_timeout(")
        && r8_remote.contains("fn call_ex_timeout(")
        && r8_remote.contains("tracee.call_timeout(&regs, func, &real_args, return_addr, timeout)?");
    c.check(&V::S(String::from("v0.6.4-123 P0-2：handlers spec_fn 3s 硬超时并打印 pid/pkg/server 告警，失败路径恢复寄存器+detach+SIGCONT；tracee 支持 WNOHANG deadline 与超时停点，remote_call 提供 call_timeout/call_ex_timeout")), r8_handlers_ok, &V::N);

    let r8_broker = std::fs::read_to_string(format!("{}/companion/src/broker.rs", r7_rust_root.clone())).unwrap_or_default();
    let r8_proto = std::fs::read_to_string(format!("{}/companion/src/protocol.rs", r7_rust_root.clone())).unwrap_or_default();
    let r8_rot = std::fs::read_to_string(format!("{}/loader/userspace/src/log_rotate.rs", r7_rust_root.clone())).unwrap_or_default();
    let r8_broker_ok = r8_broker.contains("set_recv_timeout_ms(pair_fd, PRIMARY_COMPANION_TIMEOUT_MS)")
        && r8_broker.contains("set_send_timeout_ms(pair_fd, PRIMARY_COMPANION_TIMEOUT_MS)")
        && !r8_broker.contains("set_recv_timeout_ms(pair_fd, 0)")
        && r8_broker.contains("primary companion timeout after {elapsed_ms}ms fd={pair_fd}; closing pair")
        && r8_broker.contains("close_client(pair_fd, inode)")
        && r8_proto.contains("PRIMARY_COMPANION_TIMEOUT_MS: i64 = 12_000")
        && r8_proto.contains("fn log_debug(")
        && r8_proto.contains("log_debug(&format!(\"fd={fd} 已被载荷关闭或编号已被复用，跳过 close\"))")
        && !r8_proto.contains("log(&format!(\"fd={fd} 已被载荷关闭或编号已被复用，跳过 close\"))")
        && r8_rot.contains("\"companion.log\"");
    c.check(&V::S(String::from("v0.6.4-123 P0-2/P1-1 + v0.6.5-139 P0：pair_fd 收发均设有限超时（主伴随 12s）并超时告警+inode 校验关闭；close skip 日志降为 log_debug；companion.log 纳入轮转上限")), r8_broker_ok, &V::N);

    let r8_web_ok = r7_html.contains("function tryHaptic(ms)")
        && r7_html.contains("navigator && typeof navigator.vibrate === 'function'")
        && r7_html.contains("tryHaptic(10)")
        && r7_html.contains("transform:scale(0.97)")
        && r7_html.contains("transition:transform 0.12s ease,opacity 0.12s ease")
        && r7_html.contains("function setBusy(el, busy)")
        && r7_html.contains("'<span class=\"zv-spinner\"></span>' + esc(tr('busy_running'))")
        && r7_html.contains("el.disabled = true")
        && r7_html.contains("var activeActions = {}")
        && r7_html.contains("function runBusy(key, el, fn)")
        && r7_html.contains("id=\"toast-dot\" class=\"zv-toast-dot\"")
        && r7_html.contains("role=\"status\" aria-live=\"polite\"")
        && r7_html.contains("}, 2200);")
        && r7_html.contains("bottom:calc(var(--tab-h) + 28px + max(12px,env(safe-area-inset-bottom)))")
        && r7_html.contains(".zv-toast.warn .zv-toast-dot")
        && r7_html.contains(".zv-toast.bad .zv-toast-dot")
        && r7_html.contains("function toastResult(res, okKey)")
        && r7_html.contains("function toastApiError(res)")
        && !r7_html.contains("function detectRebootEngine()")
        && !r7_html.contains("soft-reboot --help")
        && !r7_html.contains("reboot_engine_label:")
        && !r7_html.contains("reboot-zygote")
        && r7_html.matches("busy_running:").count() == 4
        && r7_html.matches("toast_reason_timeout:").count() == 4
        && r7_html.contains("white-space:nowrap;overflow:hidden;text-overflow:ellipsis")
        && r7_html.contains(".zv-tabs-wrap{bottom:calc(10px + env(safe-area-inset-bottom));padding:0 14px}")
        && r7_html.contains(".zv-tab{height:54px;min-height:54px")
        && r7_html.contains("@media (max-width:380px)");
    c.check(&V::S(String::from("v0.6.5-139 P0-3：WebUI 按压缩放/0.12s 过渡与触觉反馈、异步按钮 disabled+spinner+执行中防连点、成功失败超时三态 Toast 2.2s、主副标题 ellipsis 与窄屏/底部安全区导航；动态软重启引擎探测已随系统软重启入口移除")), r8_web_ok, &V::N);

    let r8_scope = std::fs::read_to_string(format!("{}/bin/on_scope_change.sh", r7_module_root.clone())).unwrap_or_default();
    let r8_service = std::fs::read_to_string(format!("{}/service.sh", r7_module_root.clone())).unwrap_or_default();
    let r8_postfs = std::fs::read_to_string(format!("{}/post-fs-data.sh", r7_module_root.clone())).unwrap_or_default();
    let r8_p1_ok = r8_scope.contains("*-shm|*-journal)")
        && !r8_scope.contains("*modules_config.db-shm)")
        && !r8_scope.contains("*modules_config_lsposed.db-shm)")
        && r8_scope.contains("mkdir \"$WLOCK\" 2>/dev/null || exit 0")
        && r8_scope.contains("\"$SLEEP\" 1")
        && !r8_scope.contains("\"$SLEEP\" 2")
        && r8_service.contains("if [ ! -e \"$VARDIR/cold_zygote.pid\" ] && [ ! -e \"$VARDIR/cold_zygote.done\" ]")
        && r8_service.contains("pidof zygote64")
        && r8_service.contains("\"$_czp\" -lt 4000")
        && r8_service.find("cold_zygote.done").unwrap_or(usize::MAX) < r8_service.find("if [ ! -e \"$VARDIR/boot_reloaded\" ]").unwrap_or(0)
        && r8_postfs.contains("rm -f \"$VARDIR/cold_zygote.pid\" \"$VARDIR/cold_zygote.done\"");
    c.check(&V::S(String::from("v0.6.4-123 R0-2/P1-1：on_scope_change 保留 mkdir 互斥锁并改为 1s 防抖，显式忽略 -shm/-journal；post-fs-data 重置冷启动标记，service.sh 在 boot_reloaded 之外按 zygote64 PID<4000 每轮开机只写一次 cold_zygote.pid 快照")), r8_p1_ok, &V::N);

    let r9_log_ok = r7_soft_src.contains("log \"- detected native ksud soft-reboot; delegating to FinaSU engine\"")
        && !r7_soft_src.contains("log \"detected native ksud soft-reboot");
    c.check(&V::S(String::from("v0.6.4-123 R0-2：soft_reboot_prep 委派日志统一带 '-' 前缀，与既有 log '-' 格式一致")), r9_log_ok, &V::N);

    let r9_release_ok = r7_want_suffix != "release"
        || (r7_src_prop.contains("updateJson=https://raw.githubusercontent.com/wangxin3531/ZLoader-Vega/main/update.json")
            && r7_html.contains(&format!("version: window.ZLOADER_MOCK_VERSION || 'v0.6.5-139-00000-{r7_want_suffix}'"))
            && !r7_html.contains("v0.6.2")
            && !r7_soft_src.contains("v0.6.2"));
    c.check(&V::S(String::from("v0.6.5-139 R0-4：release 封版 module.prop 指向 update.json、WebUI mock 占位为 v0.6.5-139-00000-release，且模块脚本/HTML 无 113 旧版残留")), r9_release_ok, &V::S(format!("suffix={r7_want_suffix}")));

    let mitnc_ok = mitnc_gate_ok(c);
    c.check(
        &V::S(String::from("v0.6.4-123 协议门禁：根 LICENSE 仅含 MITNC (MIT + Not Claude)，自研 Cargo/README/WebUI/成品包无旧协议残留，third_party/aya 原样隔离")),
        mitnc_ok,
        &V::N,
    );

    let dbg119_u = std::fs::read_to_string(format!("{}/loader/userspace/src/umount.rs", r7_rust_root.clone())).unwrap_or_default();
    let dbg119_compat = std::fs::read_to_string(format!("{}/loader/userspace/src/compat.rs", r7_rust_root.clone())).unwrap_or_default();
    let dbg119_audit = std::fs::read_to_string(format!("{}/loader/userspace/src/self_audit.rs", r7_rust_root.clone())).unwrap_or_default();
    let dbg119_main = std::fs::read_to_string(format!("{}/loader/userspace/src/main.rs", r7_rust_root.clone())).unwrap_or_default();
    let dbg119_mon = std::fs::read_to_string(format!("{}/loader/userspace/src/monitor/fexit.rs", r7_rust_root)).unwrap_or_default();
    let dbg119_ok = dbg119_u.contains("pub fn select_shared_nonstd_debugfs_targets")
        && dbg119_u.contains("pub fn detect_nonstd_debugfs_peer_gap")
        && dbg119_u.contains("pub fn report_debugfs_peer_gap")
        && dbg119_u.contains("pub fn isolate_nonstd_debugfs_propagation")
        && dbg119_u.contains("libc::MS_PRIVATE")
        && dbg119_u.contains("libc::setns")
        && dbg119_u.contains("peer_group_mid")
        && dbg119_compat.contains("peer_group_mid")
        && dbg119_compat.contains("report_debugfs_peer_gap")
        && dbg119_audit.contains("report_debugfs_peer_gap")
        && dbg119_main.contains("umount::isolate_nonstd_debugfs_propagation")
        && dbg119_mon.contains("umount::isolate_nonstd_debugfs_propagation")
        && !dbg119_mon.contains("Duration::from_secs(15)")
        && dbg119_mon.contains("isolate_debugfs_on_event(\"zygote_started\")")
        && dbg119_mon.contains("isolate_debugfs_on_event(\"require_inject\")")
        && dbg119_mon.contains("isolate_debugfs_on_event(\"require_inject_tp\")")
        && dbg119_mon.contains("isolate_debugfs_on_event(\"native_exec\")")
        && dbg119_mon.contains("isolate_debugfs_on_event(\"soft_reload\")")
        && r7_html.contains("nonstdDebugfsUmountEnabled")
        && r7_html.contains("nonstdDebugfsUmountHits")
        && r7_html.contains("data-act=\"diag\"")
        && r7_html.contains("data-act=\"copy-diag\"")
        && r7_html.contains("zv-diag-pre")
        && !r7_html.contains("diag_peer_hint")
        && !r7_html.contains("compatEvents")
        && r7_html.matches("tl_disp:").count() == 4
        && r7_html.matches("clean_debugfs:").count() == 4;
    c.check(
        &V::S(String::from("v0.6.4-123 模块A：非标 /dev/* debugfs 的 shared:<N> 自动 MS_PRIVATE（init + zygote 命名空间，启动 + 事件驱动巡检），peer_group_mid 自检写入 compat/self-audit 事件，WebUI 四语言诊断提示")),
        dbg119_ok,
        &V::N,
    );

    // --- v0.6.4-123：四条演进线全量收口门禁 ---
    let ev1_fexit = std::fs::read_to_string(format!("{}/loader/userspace/src/monitor/fexit.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev1_hot = std::fs::read_to_string(format!("{}/loader/userspace/src/monitor/hotreload.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev1_main = std::fs::read_to_string(format!("{}/loader/userspace/src/main.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev1_ok = ev1_fexit.contains("fn isolate_debugfs_on_event")
        && ev1_fexit.contains("isolate_debugfs_on_event(\"zygote_started\")")
        && ev1_fexit.contains("isolate_debugfs_on_event(\"require_inject\")")
        && ev1_fexit.contains("isolate_debugfs_on_event(\"require_inject_tp\")")
        && ev1_fexit.contains("isolate_debugfs_on_event(\"native_exec\")")
        && ev1_fexit.contains("isolate_debugfs_on_event(\"soft_reload\")")
        && !ev1_fexit.contains("Duration::from_secs(15)")
        && ev1_hot.contains("fn hotreload_watch_dirs")
        && ev1_hot.contains("IN_MOVED_TO")
        && ev1_hot.contains("IN_CLOSE_WRITE")
        && ev1_hot.contains("IN_DELETE")
        && ev1_hot.contains("parent")
        && ev1_main.contains("umount::isolate_nonstd_debugfs_propagation");
    c.check(
        &V::S(String::from("v0.6.4-123 演进线1：单事件循环零周期空醒（移除 15s debugfs 轮询，改为 zygote/注入/NativeExec/热重载事件驱动）+ inotify 父目录 TOMBSTONE/原子 rename 监听 + 启动巡检")),
        ev1_ok,
        &V::N,
    );

    let ev2_filter = std::fs::read_to_string(format!("{}/loader/userspace/src/filter.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev2_memfd = std::fs::read_to_string(format!("{}/common/src/memfd.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev2_linker = std::fs::read_to_string(format!("{}/loader/userspace/src/loader/linker.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev2_ok = ev2_filter.contains("pub fn zloader_should_inject")
        && ev2_filter.contains("pub fn is_isolated_or_app_zygote")
        && ev2_filter.contains("FIRST_ISOLATED_UID")
        && ev2_filter.contains("FIRST_APP_ZYGOTE_ISOLATED_UID")
        && ev2_filter.contains("99_000")
        && ev2_filter.contains("90_000")
        && ev2_filter.contains("uid < 10_000")
        && ev2_filter.contains("zloader_should_inject(uid, pkg_text)")
        && ev2_filter.contains("isolated_and_app_zygote_uid_ranges_are_zero_contact")
        && ev2_memfd.contains("MEMFD_NAME: &str = \"\"")
        && ev2_memfd.contains("MEMFD_NAME_C: &[u8] = b\"\\0\"")
        && !ev2_memfd.contains("memfd:zloader")
        && ev2_linker.contains("close_addr")
        && ev2_linker.contains("munmap");
    c.check(
        &V::S(String::from("v0.6.4-123 演进线2：isolated/app_zygote UID 90000..99999 与 uid<10000 零接触过滤（mmap/memfd/ptrace 之前），memfd 空名并映射后 close，VMA 名称不含 zloader/zygisk/inject")),
        ev2_ok,
        &V::N,
    );

    let ev3_env = std::fs::read_to_string(format!("{}/bin/env_detect.sh", c.module)).unwrap_or_default();
    let ev3_compat = std::fs::read_to_string(format!("{}/loader/userspace/src/compat.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev3_audit = std::fs::read_to_string(format!("{}/loader/userspace/src/self_audit.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev3_webui = std::fs::read_to_string(format!("{}/loader/userspace/src/webui_json.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev3_ok = ev3_env.contains("probe_runtime_env")
        && ev3_env.contains("audit_sepolicy_clean")
        && ev3_env.contains("\"root_mode\"")
        && ev3_env.contains("\"compat_tier\"")
        && ev3_env.contains("\"support_32\"")
        && ev3_env.contains("lsmod")
        && ev3_env.contains("gki-5.x")
        && ev3_env.contains("gki-6.x")
        && ev3_env.contains("fallback")
        && ev3_env.contains("ro.product.cpu.abilist32")
        && ev3_compat.contains("pub fn kernel_compat_tier")
        && ev3_compat.contains("compat_tier_fallback")
        && ev3_compat.contains("compat tier   : {compat_tier}")
        && ev3_audit.contains("sepolicy_rules=0 (PASS)")
        && ev3_audit.contains("sepolicy_summary")
        && ev3_webui.contains("sepolicyActiveRules");
    c.check(
        &V::S(String::from("v0.6.4-123 演进线3：内核 KMI/Root 形态/32 位探测矩阵（probe_runtime_env）+ 老内核 fallback 安全降级 + self-audit sepolicy_rules=0 (PASS) + WebUI health sepolicyActiveRules 数据源")),
        ev3_ok,
        &V::N,
    );

    let ev4_ok = crate::pack::webui_checks::newui_ok(c, "v0.6.4-123 WebUI 四主题 Fluent/Glasmio/Material/MIUIX + 自定义下拉 + 健康自检卡").unwrap_or(false)
        && r7_html.contains(":root[data-ui=fluent]")
        && r7_html.contains(":root[data-ui=glasmio]")
        && r7_html.contains(":root[data-ui=material]")
        && r7_html.contains(":root[data-ui=miuix]")
        && r7_html.contains("--vh-page:")
        && r7_html.contains("--vh-radius:")
        && r7_html.contains("--menu-bg:rgba(255,255,255,.94)")
        && r7_html.contains("--menu-bg:rgba(14,34,31,.95)")
        && !r7_html.contains("backdrop-filter")
        && r7_html.contains("id=\"themeDropdown\"")
        && r7_html.contains("id=\"themeDropdownMenu\"")
        && r7_html.contains("data-act=\"ui-theme\"")
        && r7_html.contains("var UI_THEMES = [['fluent'")
        && r7_html.contains("data-value=\"' + t[0] + '\"")
        && r7_html.contains("savePref('zl.ui'")
        && r7_html.contains("id=\"healthCard\"")
        && r7_html.contains("id=\"healthSummary\"")
        && r7_html.contains("health-badge")
        && r7_html.contains("st_ui_style")
        && r7_html.matches("st_ui_style:").count() == 4
        && r7_html.matches("health_title:").count() == 4
        && !r7_html.contains("<select")
        && !r7_html.contains("onclick=")
        && !r7_html.contains("onchange=")
        && !r7_html.contains("data-preset");
    c.check(
        &V::S(String::from("v0.6.4-123 演进线4：WebUI 四主题（Fluent 默认浅色 / Glasmio / Material / MIUIX）CSS 变量切换 + 自定义下拉持久化 + 健康自检卡（运行/后端/模块/策略）+ 四语言词典齐备 + 无原生 select/内联事件")),
        ev4_ok,
        &V::N,
    );

    // --- v0.6.4-129：回退 126 严格符号解析/无回退 + 完整保留 P1 路径与 native ZN ---
    let ev127_lr = std::fs::read_to_string(format!("{}/loader/userspace/src/loader/linker.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev127_dlfcn = std::fs::read_to_string(format!("{}/crates/zld-zygisk-core/src/dlfcn.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev127_sym = std::fs::read_to_string(format!("{}/crates/zld-zygisk-core/src/elf_loader/symlookup.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev127_load = std::fs::read_to_string(format!("{}/crates/zld-zygisk-core/src/elf_loader/load.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev127_types = std::fs::read_to_string(format!("{}/crates/zld-zygisk-core/src/elf_loader/types_tls.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev127_engine = std::fs::read_to_string(format!("{}/crates/zld-zygisk-core/src/engine.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev127_hand = std::fs::read_to_string(format!("{}/loader/userspace/src/loader/handlers.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev127_scope = std::fs::read_to_string(format!("{}/loader/userspace/src/monitor/scope_cache.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev127_backend = std::fs::read_to_string(format!("{}/api/lsposed-loader/src/lib.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev127_stage = std::fs::read_to_string(format!("{}/loader/userspace/src/stage.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev127_eng = std::fs::read_to_string(format!("{}/loader/userspace/src/monitor/engines.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev127_common = std::fs::read_to_string(format!("{}/module/zloader/bin/common_lib.sh", c.src_root)).unwrap_or_default();
    let ev127_pfd = std::fs::read_to_string(format!("{}/module/zloader/post-fs-data.sh", c.src_root)).unwrap_or_default();
    let ev127_sa = std::fs::read_to_string(format!("{}/module/zloader/start_standalone.sh", c.src_root)).unwrap_or_default();
    let ev127_docs = std::fs::read_to_string(format!("{}/docs/BUILTIN_CONTRACT.md", c.src_root)).unwrap_or_default();
    let ev127_ok = ev127_lr.contains("remote_dlopen_with_preinit")
        && ev127_lr.contains("PreInitBootCfg")
        && ev127_lr.contains("remote_elf_load(wrapper, bridge, preinit.as_ref())")
        && ev127_lr.contains("fallback to standard linker")
        && !ev127_lr.contains("no system fallback")
        && ev127_dlfcn.contains("fallback_to_system_linker_by_policy")
        && ev127_dlfcn.contains("system_dlopen(fd, flags)")
        && ev127_dlfcn.contains("strict private ELF load failed, system fallback refused")
        && !ev127_dlfcn.contains("strict, no system fallback")
        && ev127_sym.contains("dlvsym")
        && ev127_sym.contains("RTLD_NOLOAD | libc::RTLD_LAZY")
        && ev127_sym.contains("libc::dlclose(h)")
        && ev127_load.contains("let deps = needed_library_names(bytes, &parsed);")
        && ev127_load.contains("libc::dlopen(c_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL)")
        && ev127_types.contains("const DT_NEEDED: i64 = 1;")
        && ev127_types.contains("const RTLD_NOLOAD: libc::c_int = 0x0004;")
        && ev127_engine.contains("let _ = lock.load(&process);")
        && ev127_hand.contains("remote_memfd_payload")
        && ev127_hand.contains("remote_dlopen_with_preinit")
        && ev127_hand.contains("mods_set: 2")
        && ev127_scope.contains("find_staged_zn_entries")
        && ev127_backend.contains("FLAG_CACHE_READY")
        && ev127_backend.contains("CACHED_PRIMARY_ID")
        && ev127_backend.contains("marker == 2")
        && ev127_stage.contains("/dev/.zloader/lsposed")
        && ev127_stage.contains("0o711")
        && ev127_stage.contains("system_file")
        && ev127_eng.contains("0o711")
        && ev127_eng.contains("system_file")
        && ev127_common.contains("zl_secure_lspdir")
        && ev127_common.contains("/dev/.zloader/lsposed")
        && ev127_common.contains("chmod 0711")
        && ev127_common.contains("chcon u:object_r:system_file:s0 /dev/.zloader")
        && ev127_common.contains("chown 1000:0")
        && ev127_pfd.contains("/.zloader/lsposed")
        && ev127_pfd.contains("rm -rf /dev/zloader-lsposed")
        && ev127_pfd.matches("/dev/zloader-lsposed").count() == 1
        && ev127_sa.contains("/dev/.zloader/lsposed")
        && ev127_sa.contains("zl_secure_lspdir")
        && !ev127_docs.contains("/dev/zloader-lsposed")
        && ev127_docs.contains("/dev/.zloader/lsposed");
    c.check(
        &V::S(String::from("v0.6.5-139：私有 ELF 严格装载默认 + Bionic/DT_NEEDED/弱符号兼容与仅 MissingSymbol 策略降级（保留 preinit 能力），固化 /dev/.zloader/lsposed 0711+system_file 受控路径、FLAG_CACHE_READY 与 native ZN memfd/pre-init 注入")),
        ev127_ok,
        &V::N,
    );

    // --- v0.6.4-129 P0/P1：0711 + 父目录 system_file 标签 + Unix 套接字去特征化 ---
    let ev129_sock = std::fs::read_to_string(format!("{}/common/src/sock.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev129_eng = std::fs::read_to_string(format!("{}/loader/userspace/src/monitor/engines.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev129_mbroker = std::fs::read_to_string(format!("{}/loader/userspace/src/monitor/broker.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev129_allow = std::fs::read_to_string(format!("{}/companion/src/allow.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev129_cbroker = std::fs::read_to_string(format!("{}/companion/src/broker.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev129_worker = std::fs::read_to_string(format!("{}/companion/src/worker_entry.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev129_api = std::fs::read_to_string(format!("{}/api/lsposed-loader/src/lib.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev129_diag = std::fs::read_to_string(format!("{}/loader/userspace/src/diag.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev129_trace = std::fs::read_to_string(format!("{}/loader/userspace/src/loader/trace_patch.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev129_stage = std::fs::read_to_string(format!("{}/loader/userspace/src/stage.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev129_common = std::fs::read_to_string(format!("{}/module/zloader/bin/common_lib.sh", c.src_root)).unwrap_or_default();
    let ev129_pfd = std::fs::read_to_string(format!("{}/module/zloader/post-fs-data.sh", c.src_root)).unwrap_or_default();
    let ev129_sa = std::fs::read_to_string(format!("{}/module/zloader/start_standalone.sh", c.src_root)).unwrap_or_default();
    let ev129_svc = std::fs::read_to_string(format!("{}/module/zloader/service.sh", c.src_root)).unwrap_or_default();
    let ev129_uninstall = std::fs::read_to_string(format!("{}/module/zloader/uninstall.sh", c.src_root)).unwrap_or_default();
    let ev129_tools = std::fs::read_to_string(format!("{}/tools/test_customize_preserve.sh", c.src_root)).unwrap_or_default();
    let ev129_ok = ev129_sock.contains("/dev/.d/s")
        && ev129_sock.contains("/dev/.d/b")
        && ev129_sock.contains("/dev/.d/c")
        && ev129_sock.contains("ensure_neutral_dir")
        && ev129_sock.contains("active_socket_paths_have_no_sensitive_keywords")
        && ev129_eng.contains("0o711")
        && ev129_eng.contains("system_file")
        && ev129_eng.contains("common::sock::SOCK_DIR")
        && ev129_eng.contains("LEGACY_SCOPE_LINK")
        && !ev129_eng.contains("/dev/.zloader/lsposed/scope.sock")
        && ev129_mbroker.contains("common::sock::SCOPE_SOCK")
        && !ev129_mbroker.contains("/dev/.zloader/lsposed/scope.sock")
        && ev129_allow.contains("COMPANION_LEGACY_SOCK")
        && ev129_allow.contains("COMPANION_BROKER_SOCK")
        && ev129_cbroker.contains("common::sock::SOCK_DIR")
        && ev129_cbroker.contains("set_system_file_context")
        && ev129_worker.contains("common::sock::SOCK_DIR")
        && ev129_worker.contains("LEGACY_COMPANION_LINK")
        && !ev129_worker.contains("/dev/.zloader/lsposed/companion.sock")
        && ev129_api.contains("const COMPANION_SOCKET: &str = \"/dev/.d/c\";")
        && !ev129_api.contains("/dev/.zloader/lsposed/companion.sock")
        && ev129_diag.contains("common::sock::COMPANION_BROKER_SOCK")
        && !ev129_diag.contains("companion_broker.sock")
        && ev129_trace.contains("common::sock::COMPANION_BROKER_SOCK")
        && !ev129_trace.contains("/data/adb/zloader-vector/companion_broker.sock")
        && ev129_stage.contains("0o711")
        && ev129_stage.contains("common::sock::SOCK_DIR")
        && ev129_stage.contains("LEGACY_SCOPE_LINK")
        && ev129_common.contains("chmod 0711 /dev/.zloader /dev/.d")
        && ev129_common.contains("chcon u:object_r:system_file:s0 /dev/.zloader /dev/.d")
        && ev129_common.contains("ln -sf /dev/.d/s")
        && ev129_pfd.contains("rm -rf /dev/zloader-lsposed")
        && ev129_pfd.contains("/dev/.d/s")
        && ev129_pfd.contains("chcon u:object_r:system_file:s0 /dev/.zloader")
        && ev129_sa.contains("zl_secure_lspdir")
        && ev129_sa.contains("/dev/.d/b")
        && ev129_sa.contains("/dev/.d/s")
        && ev129_svc.contains("[ -S /dev/.d/b ]")
        && !ev129_svc.contains("$VARDIR/companion_broker.sock")
        && ev129_uninstall.contains("/dev/.d")
        && ev129_tools.contains("chmod 0711")
        && ev129_tools.contains("chcon u:object_r:system_file:s0 /dev/.zloader");
    c.check(
        &V::S(String::from("v0.6.4-129 P0/P1：/dev/.zloader 与 lsposed 固化为 0711+system_file；scope/broker/legacy socket 统一去特征化至 /dev/.d/s|b|c，服务端/客户端/脚本/诊断/测试全同步并保留旧 socket 清理与兼容符号链接")),
        ev129_ok,
        &V::N,
    );


    // --- v0.6.5-139：多能力作用域并集 + packages 自声明 + Bionic ELF 严格化 + 生命周期事件 + 三媒体包 ---
    let ev130_scope_src = std::fs::read_to_string(format!("{}/loader/userspace/src/sync_scope.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev130_common_scope = std::fs::read_to_string(format!("{}/common/src/scope.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev130_sym = std::fs::read_to_string(format!("{}/crates/zld-zygisk-core/src/elf_loader/symlookup.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev130_load = std::fs::read_to_string(format!("{}/crates/zld-zygisk-core/src/elf_loader/load.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev130_dlfcn = std::fs::read_to_string(format!("{}/crates/zld-zygisk-core/src/dlfcn.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev130_engine = std::fs::read_to_string(format!("{}/crates/zld-zygisk-core/src/engine.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev130_state = std::fs::read_to_string(format!("{}/loader/userspace/src/monitor/state.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev130_json = std::fs::read_to_string(format!("{}/loader/userspace/src/webui_json.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev130_check = ev130_common_scope.contains("struct ModuleCapabilities")
        && ev130_common_scope.contains("fn classify_external_module")
        && ev130_common_scope.contains("PACKAGES_DECL_DIR")
        && ev130_common_scope.contains("read_packages_declaration")
        && ev130_common_scope.contains("valid_declared_package_name")
        && ev130_common_scope.contains("\"hma_web\"")
        && ev130_common_scope.contains("multi(") && ev130_common_scope.contains("manifest+")
        && ev130_scope_src.contains("read_packages_declaration")
        && ev130_scope_src.contains("SCOPE_MANIFEST_REJECT")
        && ev130_scope_src.contains("hma_web_multi_capability_merges_system_server_and_media_packages")
        && ev130_scope_src.contains("packages_manifest_union_and_wildcard_rejected")
        && ev130_scope_src.contains("fusehide_defaults_to_three_media_provider_packages")
        && ev130_scope_src.contains("manual_") && ev130_scope_src.contains("auto-classified:")
        && ev130_sym.contains("BIONIC_LEGACY_SYMBOLS")
        && ev130_sym.contains("needed_library_names")
        && ev130_sym.contains("external_symbol_with_deps")
        && ev130_sym.contains("\"__sF\"") && ev130_sym.contains("\"__errno\"")
        && ev130_load.contains("weak_symbol_is_soft_zero")
        && ev130_load.contains("unresolved undefined symbol")
        && ev130_dlfcn.contains("ElfLoadError::MissingSymbol")
        && ev130_dlfcn.contains("fallback_to_system_linker_by_policy")
        && ev130_engine.contains("compat_event|module_lifecycle|")
        && ev130_engine.contains("dlclose_requested")
        && ev130_engine.contains("init_failed")
        && ev130_engine.contains("com.android.providers.media")
        && ev130_state.contains("record_lifecycle_event_to")
        && ev130_state.contains("kind: \"lifecycle\".to_string()")
        && ev130_json.contains("sync_lifecycle_events_to_recent")
        && ev130_json.contains("module_id")
        && ev130_json.contains("strip_prefix(\"stage=\")")
        && ev130_json.contains("reason.trim()")
        && !r7_html.contains("evt_filter_lifecycle")
        && !r7_html.contains("recentEvents")
        && r7_html.contains("data-act=\"open-experimental\"")
        && r7_html.contains("function renderExperimental")
        && ev130_engine.contains("pub fn is_media_fuse_process")
        && ev130_json.contains("com.android.providers.media");
    c.check(&V::S(String::from("v0.6.5-130 P0/P1/P2：多能力分类并集 + packages/ 安全自声明（零通配/不覆写手工）、Bionic/DT_NEEDED/弱符号解析与严格私有 ELF 默认、模块生命周期结构化事件落盘 recent_events（WebUI 134 移除事件流展示，仅保留后端落盘）、MediaProvider 三包覆盖")), ev130_check, &V::N);

    // --- v0.6.5-139：module_status.state 开机清零 + compat 离线 ELF 探测 + recent_events debugfs 配额 + conceal 死代码收口 ---
    let ev131_compat = std::fs::read_to_string(format!("{}/loader/userspace/src/compat.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev131_state = std::fs::read_to_string(format!("{}/loader/userspace/src/monitor/state.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev131_conceal = std::fs::read_to_string(format!("{}/common/src/conceal.rs", r7_rust_root.clone())).unwrap_or_default();
    let ev131_pfd = std::fs::read_to_string(format!("{}/module/zloader/post-fs-data.sh", c.src_root)).unwrap_or_default();
    let ev131_pfd_ok = ev131_pfd.contains("module_status.state")
        && ev131_pfd.contains("companion.log");
    let ev131_compat_ok = ev131_compat.contains("probe_linker_elf_features")
        && ev131_compat.contains("crate::symbols::resolve(")
        && ev131_compat.contains("resolve_vaddr_and_size")
        && ev131_compat.contains("resolve_linker_layout")
        && ev131_compat.contains("linker_probe_accepts_local_symtab_symbols")
        && ev131_compat.contains("linker_probe_accepts_gnu_debugdata_on_stripped_elf")
        && ev131_compat.contains("linker_probe_missing_symbols_falls_back_to_path");
    let ev131_state_ok = ev131_state.contains("MAX_DEBUGFS_RECENT_EVENTS")
        && ev131_state.contains("trim_recent_lines")
        && ev131_state.contains("trim_recent_queue")
        && ev131_state.contains("debugfs_burst_keeps_lifecycle_and_inject_events");
    let ev131_conceal_ok = ev131_conceal.contains("#[deprecated(")
        && ev131_conceal.contains("since = \"0.6.5\"")
        && ev131_conceal.contains("perms_to_prot")
        && ev131_conceal.contains("anonymize_range")
        && ev131_conceal.contains("prot &= !libc::PROT_WRITE")
        && !ev131_conceal.contains("unlink_solist")
        && !ev131_conceal.contains("unlink_from_r_debug")
        && !ev131_conceal.contains("probe_solist_symbols");
    c.check(
        &V::S(String::from("v0.6.5-139 P0/P1/P2：post-fs-data 开机清零 module_status.state；compat 离线 ELF 探测复用 symbols::resolve（.symtab LOCAL）与 resolve_vaddr_and_size（.gnu_debugdata）并保留 path_fallback；recent_events 增加 debugfs 配额优先淘汰；conceal_self 标注 deprecated 且彻底移除 unlink_solist/unlink_from_r_debug/probe_solist_symbols 并保留 W^X perms_to_prot")),
        ev131_pfd_ok && ev131_compat_ok && ev131_state_ok && ev131_conceal_ok,
        &V::N,
    );

    // --- v0.6.5-139：任务 A-D 文档/CI/WebUI V2 与冻结边界门禁 ---
    let r132_rd = |rel: &str| std::fs::read_to_string(format!("{}/{rel}", c.src_root)).unwrap_or_default();
    let r132_inv = r132_rd("docs/INVARIANTS.md");
    let r132_checker = r132_rd("tools/check_invariants_refs.py");
    let r132_checker_test = r132_rd("tools/tests/test_check_invariants_refs.py");
    let r132_ci = r132_rd(".github/workflows/source-validation.yml");
    let r132_takeover = r132_rd("docs/UMOUNT-TAKEOVER.md");
    let r132_readme = r132_rd("README.md");
    let r132_readme_en = r132_rd("README_EN.md");
    let r132_assemble = r132_rd("module/zloader/webroot_v2/assemble.py");
    let r132_page = r132_rd("module/zloader/webroot_v2/src/page.html");
    let r132_base = r132_rd("module/zloader/webroot_v2/src/base.css");
    let r132_layout = r132_rd("module/zloader/webroot_v2/src/layout.css");
    let r132_finish = r132_rd("module/zloader/webroot_v2/src/finish.css");
    let r132_nova_css = r132_rd("module/zloader/webroot_v2/src/nova.css");
    let r132_icons = r132_rd("module/zloader/webroot_v2/src/icons.js");
    let r132_nova = r132_rd("module/zloader/webroot_v2/src/nova.js");
    let r132_state = r132_rd("module/zloader/webroot_v2/src/state.js");
    let r132_trans = r132_rd("module/zloader/webroot_v2/src/translations.js");
    let r132_bridge = r132_rd("module/zloader/webroot_v2/src/bridge.js");
    let r132_pages = r132_rd("module/zloader/webroot_v2/src/pages.js");
    let r132_editor = r132_rd("module/zloader/webroot_v2/src/editor.js");
    let r132_preview = r132_rd("module/zloader/webroot_v2/src/preview.js");
    let r132_mock_src = r132_rd("module/zloader/webroot_v2/webroot_src/mock.js");
    let r132_styles = format!("{r132_base}\n{r132_layout}\n{r132_finish}\n{r132_nova_css}");
    let r132_v2_src_ok = r132_assemble.contains("SCRIPT_ORDER") && r132_assemble.contains("bridge.js")
        && !r132_page.is_empty() && !r132_base.is_empty() && !r132_layout.is_empty()
        && !r132_finish.is_empty() && !r132_nova_css.is_empty() && !r132_icons.is_empty()
        && !r132_nova.is_empty() && !r132_state.is_empty() && !r132_trans.is_empty()
        && !r132_bridge.is_empty() && !r132_pages.is_empty() && !r132_editor.is_empty()
        && !r132_preview.is_empty() && !r132_mock_src.is_empty()
        && r132_bridge.contains("ZLOADER_VARDIR=") && r132_bridge.contains("refreshData")
        && !r132_pages.contains("umountTakeoverHint") && !r132_pages.contains("umountConflictHint")
        && !r132_pages.contains("zv-takeover-") && !r132_trans.contains("umount_takeover_")
        && !r132_trans.contains("KSU") && !r132_trans.contains("SukiSU") && !r132_trans.contains("FinaSU")
        && !r132_styles.contains("zv-takeover-")
        && !r132_nova.contains("eventStream")
        && r132_nova.contains("function vegaGrid")
        && !r132_pages.contains("function renderEventsTab")
        && !r132_pages.contains("function renderDiagnosticsCard")
        && r132_pages.contains("function renderExperimental")
        && r132_pages.contains("data-act=\"restart-daemon\"")
        && r132_pages.contains("data-act=\"open-experimental\"")
        && r132_pages.contains("umountExcludeList")
        && r132_trans.contains("umount_exclude_summary_fmt")
        && r132_assemble.contains("strip_js_comments") && r132_assemble.contains("strip_css_comments");
    let r132_inv_ok = r132_inv.contains("# ZLoader-Vega 核心不变量清单（v0.6.5-139）")
        && r132_inv.contains("versionCode=605")
        && r132_inv.contains("29 条目") && r132_inv.contains("22 个常驻只读载荷") && r132_inv.contains("共 3 条")
        && !r132_inv.contains("tools/pack_zl_v020.py")
        && r132_inv.contains("zloader/xbuild/src/pack/checks.rs")
        && !r132_inv.contains("zloader/api/lsposed-loader/src/elf_loader/tests/")
        && r132_inv.contains("待补证")
        && r132_checker.contains("REPO_PREFIXES") && r132_checker.contains("def check_refs")
        && r132_checker_test.contains("test_valid_references_pass")
        && r132_checker_test.contains("test_missing_path_reports_original_line_number")
        && r132_checker_test.contains("test_missing_symbol_reports_original_line_number");
    let r132_ci_ok = r132_ci.contains("pull_request:") && r132_ci.contains("workflow_dispatch:")
        && !r132_ci.contains("push:")
        && !r132_ci.contains("workflow_run")
        && !r132_ci.contains("gh release") && !r132_ci.contains("git tag")
        && !r132_ci.contains("upload-artifact")
        && r132_ci.contains("rust-toolchain.toml")
        && r132_ci.contains("loader/ebpf/rust-toolchain.toml")
        && r132_ci.contains("rustc --version") && r132_ci.contains("bpf-linker")
        && r132_ci.contains("check_invariants_refs.py")
        && r132_ci.contains("xbuild") && r132_ci.contains("--variant release");
    let r132_takeover_ok = r132_takeover.contains("umount.list") && r132_takeover.contains("umount_exclude.list")
        && r132_takeover.contains("Off") && r132_takeover.contains("custom") && r132_takeover.contains("global")
        && r132_takeover.contains("回退") && r132_takeover.contains("只读")
        && r132_takeover.contains("绝不自动写入")
        && r132_readme.contains("docs/UMOUNT-TAKEOVER.md")
        && r132_readme_en.contains("docs/UMOUNT-TAKEOVER.md");
    let r132_html_ok = r7_html.contains("v0.6.5-139-00000-release")
        && r7_html.contains("versionCode: 605")
        && !r7_html.contains("umountTakeoverHint") && !r7_html.contains("umountConflictHint")
        && !r7_html.contains("zv-takeover-") && !r7_html.contains("umount_takeover_")
        && !r7_html.contains("evt_filter_lifecycle") && !r7_html.contains("dlclose_requested")
        && !r7_html.contains("eventStreamEntryCard")
        && !r7_html.contains("id=\"eventStreamPage\"")
        && !r7_html.contains("data-act=\"reboot-zygote\"")
        && r7_html.contains("grid-template-columns:repeat(4,1fr)")
        && r7_html.contains("function renderExperimental")
        && r7_html.contains("data-act=\"open-experimental\"")
        && r7_html.contains("data-act=\"toggle-xp\"")
        && r7_html.contains("id=\"umountConfigCard\"")
        && r7_html.contains("data-act=\"restart-daemon\"")
        && !r7_html.contains("<select") && !r7_html.contains("onclick=") && !r7_html.contains("onchange=")
        && r7_html.lines().filter(|l| !l.trim().is_empty()).count() < 1800
        && r7_html == r132_rd("module/zloader/webroot/index.html")
        && crate::pack::sha_manifest::sha256_hex(&std::fs::read(format!("{}/LICENSE", c.src_root)).unwrap_or_default())
            == "2d27f9956068313b06d49760d289b641b949b2551f21493ae99e01848a781ca3"
        && crate::pack::sha_manifest::sha256_hex(&std::fs::read(format!("{}/zloader/loader/userspace/src/umount.rs", c.src_root)).unwrap_or_default())
            == "099bbeddd2e3a6770c64e4c9a7454f1148ba264b0ea61d841f0323922fa008c2"
        && crate::pack::sha_manifest::sha256_hex(&std::fs::read(format!("{}/zloader/loader/userspace/src/loader/scope_cache.rs", c.src_root)).unwrap_or_default())
            == "34b5d7d776b743a2c2aef09a1a754438391dfe944a987ce09bac77975c1e8df7";
    c.check(&V::S(String::from("v0.6.5-139 任务A：INVARIANTS 更新至 134/605，映射迁至 xbuild 门禁与 zld-zygisk-core，缺失测试标待补证；只读引用检查器与单测齐备")), r132_inv_ok, &V::N);
    c.check(&V::S(String::from("v0.6.5-139 任务B：CI 仅 pull_request/workflow_dispatch 只读校验并打印工具链版本，不发布不上传不打 Tag")), r132_ci_ok, &V::N);
    c.check(&V::S(String::from("v0.6.5-139 任务C：UMOUNT-TAKEOVER 记录备份/Off→custom→global/回退/只读边界，README 中英文均链接")), r132_takeover_ok, &V::N);
    c.check(&V::S(String::from("v0.6.5-139 任务D：WebUI V2 收敛 4 标签（概览/作用域/工具/设置）+ 实验功能二级页，无事件页/诊断卡/软重启入口，umountConfigCard 迁入作用域页；模块化 src+assemble 齐备，接管提示四语言与冻结文件 SHA 保持，成品单文件 <1800 行零 select/内联事件")), r132_v2_src_ok && r132_html_ok, &V::N);


    // --- v0.6.5-139：作用域瘦身/去常驻通知、顶栏四语言切换、失败横幅、Chrome 同步、文档合规与成品包补齐 ---
    let r135_rd = |rel: &str| std::fs::read_to_string(format!("{}/{rel}", c.src_root)).unwrap_or_default();
    let r135_pages = r135_rd("module/zloader/webroot_v2/src/pages.js");
    let r135_preview = r135_rd("module/zloader/webroot_v2/src/preview.js");
    let r135_state = r135_rd("module/zloader/webroot_v2/src/state.js");
    let r135_bridge = r135_rd("module/zloader/webroot_v2/src/bridge.js");
    let r135_trans = r135_rd("module/zloader/webroot_v2/src/translations.js");
    let r135_finish = r135_rd("module/zloader/webroot_v2/src/finish.css");
    let r135_nova = r135_rd("module/zloader/webroot_v2/src/nova.js");
    let r135_notices = r135_rd("THIRD_PARTY_NOTICES.md");
    let r135_funding = r135_rd(".github/FUNDING.yml");
    let r135_readme = r135_rd("README.md");
    let r135_readme_en = r135_rd("README_EN.md");
    let r135_prop = r135_rd("module/zloader/module.prop");
    let r135_inv = r135_rd("docs/INVARIANTS.md");
    let r135_build = r135_rd("docs/BUILD-VALIDATION-139.md");
    let r135_umount = r135_rd("docs/UMOUNT-TAKEOVER.md");
    let r135_scope_ok = !r135_pages.contains("umountTakeoverHint")
        && !r135_pages.contains("umountConflictHint")
        && !r135_pages.contains("zv-takeover-")
        && !r135_finish.contains("zv-takeover-")
        && !r135_trans.contains("umount_takeover_")
        && r135_pages.contains("return '<div class=\"nova-head\"><h2 id=\"mod-heading\">'+esc(tr('mod_title'))")
        && r135_pages.contains("'<div class=\"zv-mod-list\" aria-labelledby=\"mod-heading\">'+cards.join('')+'</div>'+umountCard;")
        && r135_pages.contains("tr('um_title')") && r135_pages.contains("tr('uback_title')")
        && r135_pages.contains("(um === 'whitelist' ? '<div class=\"zv-row-item zv-umount-whitelist\">")
        && r135_pages.contains("data-act=\"open-umount\"")
        && r135_pages.contains("fmt('umount_exclude_summary_fmt', [exclCnt])")
        && r135_pages.contains("data-act=\"toggle-umount-exclude\"")
        && r135_pages.contains("(exclOpen ? '<div class=\"zv-umount-exclude-panel\" id=\"umountExcludePanel\">")
        && r135_pages.contains("id=\"umountExcludeInput\"")
        && !r135_state.contains("rootManagerTakeoverName")
        && r135_trans.matches("umount_exclude_summary_fmt:").count() == 4
        && r135_trans.matches("umount_exclude_manage:").count() == 4;
    let r135_lang_ok = r135_pages.contains("data-act=\"toggle-lang-menu\"")
        && r135_pages.contains("SVG.language")
        && r135_pages.contains("id=\"langMenu\"")
        && r135_pages.contains("['zh-CN', 'lang_zh_cn'], ['zh-TW', 'lang_zh_tw'], ['en', 'lang_en'], ['ja', 'lang_ja']")
        && r135_preview.contains("function setLang(code){")
        && r135_preview.contains("case 'lang':return setLang(d.val);")
        && r135_preview.contains("case 'toggle-lang-menu':{")
        && r135_preview.contains("state.langMenuOpen=!state.langMenuOpen;")
        && r135_finish.contains(".zv-lang-menu{") && r135_finish.contains(".zv-topbar-actions{")
        && r135_state.contains("langMenuOpen: false");
    let r135_banner_ok = r135_pages.contains("function failedModulesBanner(failed) {")
        && r135_pages.contains("if (!failed.length) return '';")
        && r135_pages.contains("id=\"failedModulesBanner\"")
        && r135_pages.contains("data-act=\"banner-diag\"")
        && r135_pages.contains("failed.map(function (m) { return m.name || m.id; })")
        && r135_pages.contains("var h = failedModulesBanner(failed);")
        && !r135_pages.contains("vegaWarning(failed)")
        && !r135_nova.contains("function vegaWarning")
        && r135_preview.contains("case 'banner-diag':")
        && r135_preview.contains("openDiagModal(state.diagPreview)")
        && r135_preview.contains("function openDiagModal(text){")
        && r135_preview.contains("id=\"diagModalPre\"")
        && r135_preview.contains("data-act=\"copy-diag\"")
        && r135_preview.contains("--diag")
        && r135_trans.matches("failed_banner_title:").count() == 4
        && r135_trans.matches("btn_export_diag:").count() == 4
        && r135_trans.matches("diag_modal_title:").count() == 4;
    let r135_sync_ok = r135_bridge.contains("if (typeof syncChromeMeta === 'function') syncChromeMeta();")
        && r135_preview.contains("function syncChromeMeta(){")
        && r135_preview.contains("$$('.zv-footer').forEach")
        && r135_preview.contains("$$('.nova-rail-foot').forEach")
        && r135_preview.contains("el.hidden=modCount===0")
        && r135_preview.contains("  syncChromeMeta();\n}")
        && r135_preview.contains("(modCount===0?' hidden':'')")
        && r135_finish.contains(":root[data-ui][data-theme=light] :is(.zv-shell,.zv-editor,.vega-dialog) .zv-btn.pri{background:#1f4f9c;color:#ffffff;border-color:#1f4f9c}")
        && r135_finish.contains(".zv-btn.pri:disabled,:root[data-ui][data-theme=light] :is(.zv-shell,.zv-editor,.vega-dialog) .zv-btn.pri[disabled]{background:#dbe5f4;color:#334155;border-color:#c1d0e6;opacity:1}")
        && r135_finish.contains(".zv-lang-menu[hidden]{display:none}")
        && r135_finish.contains(".zv-tab .nova-number[hidden]{display:none!important}");
    let r135_docs_ok = r135_prop.contains("基于 eBPF 的 Zygote 进程注入框架，提供洁净室兼容层，稳定适配部分主流 Zygisk / ZN 原生模块")
        && r135_prop.contains("versionCode=605")
        && r135_readme.contains("基于 eBPF 的 Zygote 进程注入框架，提供洁净室兼容层，稳定适配部分主流 Zygisk / ZN 原生模块")
        && r135_readme.contains("Source-Available（源码公开，基于 MITNC 协议）")
        && r135_readme.contains("Mufanc/z-loader 原作者授权")
        && r135_readme.contains("自 v0.6.3 起核心全部独立重写")
        && r135_readme.contains("零第三方 GPL 传染代码")
        && r135_readme.contains("`third_party/aya` 为 MIT / Apache-2.0 宽松协议且物理隔离")
        && r135_readme.contains("协议变更不追溯 v0.6.3 之前的历史版本")
        && r135_readme.contains("仅用于真机测试与维护")
        && r135_readme.contains("THIRD_PARTY_NOTICES.md")
        && r135_readme.contains(".github/FUNDING.yml")
        && !r135_readme.contains("ZLoader 只提供只读提示")
        && r135_readme_en.contains("eBPF-based Zygote process injection framework")
        && r135_readme_en.contains("clean-room compatibility layer")
        && r135_readme_en.contains("Source-Available (source public, based on the MITNC license)")
        && r135_readme_en.contains("Mufanc/z-loader")
        && r135_readme_en.contains("v0.6.3")
        && r135_readme_en.contains("zero third-party GPL-derived code")
        && r135_readme_en.contains("third_party/aya")
        && r135_readme_en.contains(concat!("MIT / Apache", "-2.0"))
        && r135_readme_en.contains("does not retroactively apply")
        && r135_readme_en.contains("real-device testing and maintenance")
        && r135_readme_en.contains("THIRD_PARTY_NOTICES.md")
        && r135_readme_en.contains(".github/FUNDING.yml")
        && !r135_readme_en.contains("only shows read-only hints")
        && r135_notices.contains("third_party/aya")
        && r135_notices.contains("MIT License")
        && r135_notices.contains(concat!("Apache", "-2.0"))
        && r135_notices.contains("Copyright (c) 2021 Alessandro Decina")
        && r135_notices.contains("Copyright 2021 Alessandro Decina")
        && r135_notices.contains("LICENSE-MIT") && r135_notices.contains("LICENSE-APACHE")
        && r135_funding.contains("custom:") && r135_funding.contains("sponsor")
        && r135_funding.contains("real-device testing and maintenance")
        && r135_build.contains("v0.6.5-139") && r135_build.contains("PROPTEST_CASES=512")
        && r135_umount.contains("v0.6.5-139") && r135_umount.contains("只读边界")
        && !r135_umount.contains("WebUI 会在卸载配置卡")
        && r135_inv.contains("29 条目") && r135_inv.contains("22 个常驻只读载荷");
    let r135_pack_ok = c.new.contains_key("LICENSE")
        && c.new.contains_key("THIRD_PARTY_NOTICES.md")
        && c.new.get("LICENSE").map(|b| crate::pack::sha_manifest::sha256_hex(b)).unwrap_or_default()
            == "2d27f9956068313b06d49760d289b641b949b2551f21493ae99e01848a781ca3"
        && c.new.get("THIRD_PARTY_NOTICES.md").map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default() == r135_notices
        && c.new.get("module.prop").map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default()
            .contains("基于 eBPF 的 Zygote 进程注入框架，提供洁净室兼容层，稳定适配部分主流 Zygisk / ZN 原生模块")
        && r7_html.contains("id=\"failedModulesBanner\"")
        && r7_html.contains("data-act=\"toggle-lang-menu\"")
        && r7_html.contains("function setLang(code){")
        && r7_html.contains("function syncChromeMeta(){")
        && r7_html.contains("toggle-umount-exclude")
        && r7_html.contains("umount_exclude_summary_fmt")
        && r7_html.contains("background:#1f4f9c;color:#ffffff")
        && !r7_html.contains("umountTakeoverHint") && !r7_html.contains("zv-takeover-")
        && r7_html.lines().filter(|l| !l.trim().is_empty()).count() < 1800
        && !std::path::Path::new(&format!("{}/docs/BUILD-VALIDATION-134.md", c.src_root)).exists();
    c.check(&V::S(String::from("v0.6.5-139 任务A：作用域页模块置顶、#umountConfigCard 移模块下方默认两行分段开关、仅白名单显示编辑白名单、排除列表单行摘要+展开管理；接管提示 UI/CSS/四语言孤立键彻底清理且仅保留 docs/UMOUNT-TAKEOVER.md")), r135_scope_ok, &V::N);
    c.check(&V::S(String::from("v0.6.5-139 任务B：顶栏内联 SVG 四语言浮层 toggle-lang-menu/setLang 收起；概览仅 failed 模块渲染 #failedModulesBanner 并列出模块名、导出诊断弹窗摘要与一键复制")), r135_lang_ok && r135_banner_ok, &V::N);
    c.check(&V::S(String::from("v0.6.5-139 任务C：refreshData 与 syncTabChrome 用真实版本/模块数同步页脚、侧栏底部与作用域角标（0 隐藏）；浅色主题 .zv-btn.pri 正常/禁用态对比度显式修正")), r135_sync_ok, &V::N);
    c.check(&V::S(String::from("v0.6.5-139 任务D：THIRD_PARTY_NOTICES、FUNDING 模板、模块定位/适配矩阵/边界、Source-Available 四条历史协议说明与赞助说明、BUILD-VALIDATION-139 与 UMOUNT 说明同步")), r135_docs_ok, &V::N);
    c.check(&V::S(String::from("v0.6.5-139 任务E：成品包根目录打入 LICENSE/THIRD_PARTY_NOTICES（29 条目/verify.sha256 23 行/22 常驻载荷），WebUI 行数 <1800，135 门禁与版本同步")), r135_pack_ok, &V::N);

    // --- v0.6.5-139：编译端 P0 修复、实验页开关 CSS、action.sh 一键诊断与完整诊断 ZIP 门禁 ---
    let r136_root = std::path::Path::new(&c.src_root);
    let r136_proto = std::fs::read_to_string(r136_root.join("zloader/companion/src/protocol.rs")).unwrap_or_default();
    let r136_handlers = std::fs::read_to_string(r136_root.join("zloader/loader/userspace/src/loader/handlers.rs")).unwrap_or_default();
    let r136_loader_tests = std::fs::read_to_string(r136_root.join("zloader/loader/userspace/src/loader/tests.rs")).unwrap_or_default();
    let r136_fexit = std::fs::read_to_string(r136_root.join("zloader/loader/userspace/src/monitor/fexit.rs")).unwrap_or_default();
    let r136_monitor_tests = std::fs::read_to_string(r136_root.join("zloader/loader/userspace/src/monitor/tests.rs")).unwrap_or_default();
    let r136_finish_css = std::fs::read_to_string(r136_root.join("module/zloader/webroot_v2/src/finish.css")).unwrap_or_default();
    let r136_nova_css = std::fs::read_to_string(r136_root.join("module/zloader/webroot_v2/src/nova.css")).unwrap_or_default();
    let r136_action = std::fs::read_to_string(r136_root.join("module/zloader/action.sh")).unwrap_or_default();
    let r136_diag = std::fs::read_to_string(r136_root.join("zloader/loader/userspace/src/diag.rs")).unwrap_or_default();

    let r136_timeout_ok = r136_proto.contains("PRIMARY_COMPANION_TIMEOUT_MS: i64 = 12_000")
        && r136_handlers.contains("TP_SPECIALIZE_TIMEOUT_APP_MS: u64 = 3_000")
        && r136_handlers.contains("TP_SPECIALIZE_TIMEOUT_SERVER_MS: u64 = 12_000")
        && r136_handlers.contains("fn tp_specialize_timeout(is_server: bool)")
        && r136_handlers.contains("if is_server {")
        && r136_loader_tests.contains("tp_specialize_timeout(false)")
        && r136_loader_tests.contains("tp_specialize_timeout(true)")
        && r136_loader_tests.contains("tp_specialize_timeout_app_3s_and_system_server_12s")
        && r136_loader_tests.contains("assert_eq!(app.as_millis(), 3_000)")
        && r136_loader_tests.contains("assert_eq!(server.as_millis(), 12_000)");
    c.check(&V::S(String::from("v0.6.5-139 任务A：PRIMARY_COMPANION_TIMEOUT_MS=12_000；tp_specialize 超时按 is_server 分档（普通 App 3000ms / system_server 12000ms），单测覆盖两档选择")), r136_timeout_ok, &V::N);

    let r136_pac_ok = r136_handlers.contains("0x0000_007f_ffff_ffff")
        && r136_handlers.contains("0x0000_00ff_ffff_ffff")
        && r136_handlers.contains("0x0000_03ff_ffff_ffff")
        && r136_handlers.contains("0x0000_ffff_ffff_ffff")
        && r136_handlers.contains("fn pac_va_mask_for_max_end(max_end: u64)")
        && r136_handlers.contains("fn infer_pac_va_mask_from_maps(maps: &str)")
        && r136_handlers.contains("fn strip_pac_high_bits_for_map_check(addr: usize, va_mask: usize)")
        && r136_handlers.contains("let map_lr = strip_pac_high_bits_for_map_check(orig, va_mask);")
        && r136_handlers.contains("is_exec_addr_in(&maps, map_lr)")
        && r136_handlers.contains("decided = Some((slot, orig));")
        && r136_loader_tests.contains("pac_signed_orig_lr_hits_exec_map_after_high_bits_stripped")
        && r136_loader_tests.contains("0x4b1c_0000_0000_0000usize")
        && r136_loader_tests.contains("pac_signed_39bit_orig_lr_strips_to_real_va_and_hits_exec_map")
        && r136_loader_tests.contains("0xeb77eb0e9866c")
        && r136_loader_tests.contains("0x7eb0e9866c")
        && r136_loader_tests.contains("pac_va_mask_covers_39_40_42_48_bit_maps");
    c.check(&V::S(String::from("v0.6.5-139 任务A：按 /proc/<pid>/maps 最大用户态结束地址动态推断 39/40/42/48 位 VA 掩码，walk_spec_lr_bounded 以 map_lr 校验可执行映射并保留原始 orig_lr 写回；单测覆盖 39 位 VA + PAC 实机样本与 48 位既有用例")), r136_pac_ok, &V::N);

    let r136_circuit_ok = r136_fexit.contains("fn reset_open_circuit_if_needed(")
        && r136_fexit.contains("let state_removed = !circuit_state_path.exists();")
        && r136_fexit.contains("if cooled || state_removed {")
        && r136_fexit.contains("circuit.reset();")
        && r136_fexit.contains("reset_open_circuit_if_needed(")
        && r136_monitor_tests.contains("circuit_reset_closes_in_memory_breaker_and_does_not_repeat")
        && r136_monitor_tests.contains("assert!(!circuit.is_open(), \"circuit.reset() must close in-memory breaker\");");
    c.check(&V::S(String::from("v0.6.5-139 任务C：fexit 熔断解除分支（cooldown 到点或删除 circuit_open.state）补 circuit.reset() 并返回解除结果，避免内存熔断状态残留反复进入分支；单测验证复位与不重复触发")), r136_circuit_ok, &V::N);

    let r136_switch_ok = !r136_finish_css.contains(".zv-shell .zv-switch")
        && !r136_nova_css.contains(".zv-shell .zv-switch")
        && r136_finish_css.contains(":root[data-ui] :is(.zv-shell,.zv-editor) .zv-switch{width:50px;height:44px")
        && r136_finish_css.contains(":is(.zv-shell,.zv-editor) .zv-switch")
        && r136_nova_css.contains(":is(.zv-shell,.zv-editor) .zv-switch")
        && r136_finish_css.contains(":root[data-ui] :is(.zv-shell,.zv-editor) .zv-switch i")
        && r136_finish_css.contains(":root[data-ui] :is(.zv-shell,.zv-editor) .zv-switch::before")
        && r136_finish_css.contains(":root[data-ui] :is(.zv-shell,.zv-editor) .zv-switch::after")
        && r7_html.contains(":root[data-ui] :is(.zv-shell,.zv-editor) .zv-switch{width:50px;height:44px")
        && r7_html.contains(":is(.zv-shell,.zv-editor) .zv-switch")
        && r7_html.lines().filter(|l| !l.trim().is_empty()).count() < 1800;
    c.check(&V::S(String::from("v0.6.5-139 任务D：finish.css/nova.css 的 .zv-switch 轨道/滑块/隐藏 i 选择器统一覆盖 :is(.zv-shell,.zv-editor)，实验页开关恢复药丸形态；装配 HTML 同步且非空行 <1800")), r136_switch_ok, &V::N);

    let r136_action_ok = r136_action.contains("--diag")
        && r136_action.contains("--outdir")
        && r136_action.contains("/sdcard/Download")
        && r136_action.contains("ZLoader-Vega-diag-")
        && r136_action.contains("DIAG_OK|")
        && r136_action.contains("diag zip:")
        && r136_action.contains("MB")
        && r136_action.contains("$_zd_bin")
        && r136_action.contains("/dev/.zloader/lsposed")
        && r136_action.contains("circuit_open.state");
    c.check(&V::S(String::from("v0.6.5-139 任务E1：action.sh 无参保留守护检查/清熔断/状态摘要，末尾自动调用 zloader --diag 生成 ZLoader-Vega-diag-*.zip 到 /sdcard/Download（回退 vardir）并打印路径与可读体积")), r136_action_ok, &V::N);

    let r136_diag_ok = r136_diag.contains("00_summary.txt")
        && r136_diag.contains("logs/companion.log")
        && r136_diag.contains("logs/compat_check.log")
        && r136_diag.contains("logs/inject.log")
        && r136_diag.contains("logs/zloader-vector.log")
        && r136_diag.contains("logs/zloader.out")
        && r136_diag.contains("logs/seed.log")
        && r136_diag.contains("logs/recent_events.jsonl")
        && r136_diag.contains("INJECT_LOG_FULL_LIMIT: u64 = 1024 * 1024")
        && r136_diag.contains("INJECT_HEAD_LINES: usize = 300")
        && r136_diag.contains("INJECT_TAIL_LINES: usize = 2000")
        && r136_diag.contains("DIAG_LOG_CAP: usize = 512 * 1024")
        && r136_diag.contains("system/dmesg.txt")
        && r136_diag.contains("system/logcat_filtered.txt")
        && r136_diag.contains("main,system,crash")
        && r136_diag.contains("filter_logcat")
        && r136_diag.contains("/data/adb/lspd/log")
        && r136_diag.contains("framework_log_dir")
        && r136_diag.contains("verbose_")
        && r136_diag.contains("modules_")
        && r136_diag.contains("collect_framework_logs")
        && r136_diag.contains("build_zip_archive")
        && r136_diag.contains("DIAG_OK|")
        && r136_diag.contains("DIAG_SUM|")
        && r136_diag.contains("diag_inject_log_keeps_head_and_tail_when_large")
        && r136_diag.contains("diag_large_log_capped_and_framework_latest_only")
        && !r136_diag.contains("IMEI") && !r136_diag.contains("ANDROID_ID") && !r136_diag.contains("WIFI");
    c.check(&V::S(String::from("v0.6.5-139 任务E2：diag.rs 纯 Rust ZIP 归档含 00_summary.txt、companion/compat_check/inject（<=1MB 全量否则头 300 行+尾 2000 行）/zloader-vector/zloader.out/seed/recent_events（512KB 截断保头尾）、dmesg、过滤 logcat 与 lspd 最新 verbose_/modules_ 日志；保留 DIAG_SUM/DIAG_OK 且不采集唯一标识")), r136_diag_ok, &V::N);

    // --- v0.6.5-139：entry_sp 序言签名修复 + 安装期 SoC/PAC/VA 画像门禁 ---
    let r138_root = std::path::Path::new(&c.src_root);
    let r138_pac = std::fs::read_to_string(r138_root.join("zloader/loader/userspace/src/loader/pac.rs")).unwrap_or_default();
    let r138_handlers = std::fs::read_to_string(r138_root.join("zloader/loader/userspace/src/loader/handlers.rs")).unwrap_or_default();
    let r138_loader_tests = std::fs::read_to_string(r138_root.join("zloader/loader/userspace/src/loader/tests.rs")).unwrap_or_default();
    let r138_customize = std::fs::read_to_string(r138_root.join("module/zloader/customize.sh")).unwrap_or_default();
    let r138_customize_test = std::fs::read_to_string(r138_root.join("tools/test_customize_preserve.sh")).unwrap_or_default();
    let r138_entry_ok = r138_pac.contains("fn parse_entry_sp_delta(words: &[u32]) -> Option<usize>")
        && r138_pac.contains("fn resolve_entry_sp(fp_spec: usize, words: &[u32], pac: PacMode) -> Option<(usize, usize)>")
        && r138_pac.contains("fn read_entry_words(tracee: &Tracee, start: usize, max_insns: usize) -> Vec<u32>")
        && r138_pac.contains("let fp_spec = lr_slot.wrapping_sub(8);")
        && r138_pac.contains("let words = read_entry_words(tracee, entry_start, 16);")
        && r138_pac.contains("let (entry_sp, sp_delta) = match resolve_entry_sp(fp_spec, &words, pac)")
        && r138_pac.contains("sp_delta={sp_delta:#x} entry_sp={entry_sp:#x}")
        && r138_pac.contains("entry_start: usize")
        && r138_handlers.contains("let entry_start = spec.map(|(lo, _)| lo).unwrap_or(0);")
        && r138_handlers.contains("arm_trampoline(&wrapper, &tracee, &library, slot, pac, entry_start)?")
        && r138_loader_tests.contains("entry_sp_delta_zero_when_prologue_keeps_fp_at_entry_sp")
        && r138_loader_tests.contains("entry_sp_delta_k60_prologue_paciasp_stp_add_x29_0x60")
        && r138_loader_tests.contains("entry_sp_delta_unrecognized_prologue_falls_back_safely")
        && r138_loader_tests.contains("assert_eq!(parse_entry_sp_delta(&words), Some(0x60));");
    c.check(&V::S(String::from("v0.6.5-139 任务A：pac.rs 动态解析 SpecializeCommon 入口前 16 条 AArch64 序言推导 sp_delta/entry_sp（不硬编码 0x60），arm_trampoline 用 entry_sp 签名并记录 fp_spec/sp_delta/entry_sp；PAC 下解析失败安全回退，单测覆盖 0 偏移/K60 Pro 序言/无法识别回退")), r138_entry_ok, &V::N);

    let r138_soc_ok = r138_customize.contains("ro.soc.manufacturer")
        && r138_customize.contains("ro.soc.model")
        && r138_customize.contains("/proc/cpuinfo")
        && r138_customize.contains("/proc/self/maps")
        && r138_customize.contains("paca|pacg) CPU_PAC=1")
        && r138_customize.contains("bti) CPU_BTI=1")
        && r138_customize.contains("VA_BITS=39")
        && r138_customize.contains("VA_BITS=40")
        && r138_customize.contains("VA_BITS=42")
        && r138_customize.contains("SOC_PROFILE=qcom_pac_va39")
        && r138_customize.contains("SOC_PROFILE=qcom_pac_va48")
        && r138_customize.contains("SOC_PROFILE=mtk_dimensity")
        && r138_customize.contains("SOC_PROFILE=generic_arm64")
        && r138_customize.contains("entry_sp 序言签名")
        && r138_customize.contains("SOC_VENDOR=%s")
        && r138_customize.contains("SOC_PROFILE=%s")
        && r138_customize.contains("\"$SOC_VENDOR\" \"$SOC_MODEL\" \"$CPU_PAC\" \"$CPU_BTI\" \"$VA_BITS\" \"$SOC_PROFILE\"")
        && r138_customize_test.contains("run_full_case soc_k60 6.1.128 1 1 1")
        && r138_customize_test.contains("SOC_PROFILE=qcom_pac_va39")
        && r138_customize_test.contains("SoC profile: qcom_pac_va39")
        && r138_customize_test.contains("sha256sum \"$f138/var/use_system_linker.flag\"");
    c.check(&V::S(String::from("v0.6.5-139 任务B：customize.sh 只读探测 SoC 厂商/型号、CPU PAC/BTI、用户态 VA 位宽并归类 SOC_PROFILE，ui_print 适配提示，SOC_VENDOR/SOC_MODEL/CPU_PAC/CPU_BTI/VA_BITS/SOC_PROFILE 追加写入 boot_plan.conf 且不触碰用户手动 .flag；安装测试覆盖 K60 Pro 模拟场景")), r138_soc_ok, &V::N);

    // --- v0.6.5-139 任务A/B：USAP 黑名单清理 + 最小 SELinux 白名单 ---
    let r139_root_src = c.src_root.clone();
    let r139_root = std::path::Path::new(&r139_root_src);
    let r139_customize = std::fs::read_to_string(r139_root.join("module/zloader/customize.sh")).unwrap_or_default();
    let r139_postfs = std::fs::read_to_string(r139_root.join("module/zloader/post-fs-data.sh")).unwrap_or_default();
    let r139_zygote = std::fs::read_to_string(r139_root.join("zloader/common/src/zygote.rs")).unwrap_or_default();
    let r139_watch = std::fs::read_to_string(r139_root.join("zloader/loader/userspace/src/monitor/zygote_watch.rs")).unwrap_or_default();
    let r139_state = std::fs::read_to_string(r139_root.join("zloader/loader/userspace/src/monitor/state.rs")).unwrap_or_default();
    let r139_webui = std::fs::read_to_string(r139_root.join("zloader/loader/userspace/src/webui_json.rs")).unwrap_or_default();
    let r139_test = std::fs::read_to_string(r139_root.join("tools/test_customize_preserve.sh")).unwrap_or_default();
    let r139_seed = r139_customize
        .split("_zl_seed_default_text \"$VAR_DIR/zygote_blacklist.list\" <<'EOF'")
        .nth(1)
        .and_then(|s| s.split("\nEOF").next())
        .unwrap_or("");
    let r139_seed_active: Vec<&str> = r139_seed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let r139_a_ok = r139_seed_active == vec!["zygote_ocomp"]
        && r139_customize.contains("_zl_prune_legacy_usap_blacklist() {")
        && r139_customize.contains("\n_zl_prune_legacy_usap_blacklist\n")
        && r139_customize.contains("usap64|usap32")
        && r139_customize.contains("已自动放行 USAP 预派生池")
        && r139_postfs.contains("printf 'zygote_ocomp\\n' > \"$VARDIR/zygote_blacklist.list\"")
        && !r139_postfs.contains("usap64")
        && !r139_postfs.contains("usap32")
        && r139_zygote.contains("pub const DEFAULT_ZYGOTE_BLACKLIST: &[&str] = &[\"zygote_ocomp\"];")
        && r139_zygote.contains("pub fn default_zygote_blacklist() -> Vec<String>")
        && r139_zygote.contains("fn default_blacklist_excludes_usap_and_keeps_zygote_ocomp()")
        && r139_watch.contains("common::zygote::default_zygote_blacklist()")
        && r139_state.contains("common::zygote::default_zygote_blacklist()")
        && r139_webui.contains("common::zygote::default_zygote_blacklist()")
        && r139_test.contains("run_full_case usap_blacklist 6.1.128 1 1 1")
        && r139_test.contains("! grep -qx 'usap64'")
        && r139_test.contains("! grep -qx 'usap32'")
        && r139_test.contains("grep -qx 'usap64_extra'")
        && r139_test.contains("已自动放行 USAP 预派生池");
    c.check(
        &V::S(String::from("v0.6.5-139 任务A：默认 zygote 黑名单移除 usap64/usap32，customize.sh 覆盖升级精确清理旧条目并保留用户配置，Rust 默认回退仅含 zygote_ocomp")),
        r139_a_ok,
        &V::N,
    );

    let r139_sepolicy = std::fs::read_to_string(r139_root.join("module/zloader/sepolicy.rule")).unwrap_or_default();
    let r139_sepolicy_active: Vec<&str> = r139_sepolicy
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let mut r139_sh_files: Vec<std::path::PathBuf> = Vec::new();
    r6_collect_sh(&r139_root.join("module/zloader"), &mut r139_sh_files);
    let r139_write_re = regex::Regex::new(r"(^|[;&|(]\s*|\s)(rm|cp|mv|mkdir|touch|chmod|chown|ln|tee|install|truncate|dd|sed\s+-i)\b|>>?|\btee\b").unwrap();
    let mut r139_thirdparty_refs = 0usize;
    let mut r139_thirdparty_write_hits: Vec<String> = Vec::new();
    for p in &r139_sh_files {
        let Ok(txt) = std::fs::read_to_string(p) else { continue };
        for (i, line) in txt.lines().enumerate() {
            if line.trim_start().starts_with('#') {
                continue;
            }
            if !line.contains("/data/adb/modules/zygisk_lsposed") {
                continue;
            }
            r139_thirdparty_refs += 1;
            if r139_write_re.is_match(line) {
                r139_thirdparty_write_hits.push(format!(
                    "{}:{}",
                    p.file_name().and_then(|x| x.to_str()).unwrap_or("?"),
                    i + 1
                ));
            }
        }
    }
    let r139_b_ok = r139_sepolicy_active == vec!["allow system_server system_server process execmem"]
        && r139_sepolicy.contains("# Required by LSPosed (system_server check) & Zygisk native modules (e.g. HMA-WEB).")
        && r139_sepolicy.contains("Least privilege")
        && r139_thirdparty_refs > 0
        && r139_thirdparty_write_hits.is_empty();
    let r139_b_label = if r139_thirdparty_write_hits.is_empty() {
        String::from("v0.6.5-139 任务B：sepolicy.rule 仅含唯一最小白名单规则 allow system_server system_server process execmem（允许注释/空行）且 zloader_core 脚本零写入 /data/adb/modules/zygisk_lsposed/")
    } else {
        format!("v0.6.5-139 任务B：sepolicy.rule 仅含唯一最小白名单规则 allow system_server system_server process execmem（允许注释/空行）且 zloader_core 脚本零写入 /data/adb/modules/zygisk_lsposed/ [hits:{}]", r139_thirdparty_write_hits.join(","))
    };
    c.check(&V::S(r139_b_label), r139_b_ok, &V::N);

    // --- v0.6.5-139 AppVis 6.8 检测面覆盖（versionCode=605 与 v0.6.5-139 版本口径不变） ---
    let r139_av_root = c.src_root.clone();
    let r139_av = |rel: &str| std::fs::read_to_string(format!("{r139_av_root}/{rel}")).unwrap_or_default();
    let av_load = r139_av("zloader/crates/zld-zygisk-core/src/elf_loader/load.rs");
    let av_inject = r139_av("zloader/loader/userspace/src/loader/inject_elf.rs");
    let av_registry = r139_av("zloader/crates/zld-zygisk-core/src/elf_loader/registry.rs");
    let av_bootcfg = r139_av("zloader/loader/userspace/src/loader/boot_cfg.rs");
    let av_loader_tests = r139_av("zloader/loader/userspace/src/loader/tests.rs");
    let av_elf_tests = r139_av("zloader/crates/zld-zygisk-core/src/elf_loader/tests/part_b.rs");
    let av_bridge = r139_av("zloader/api/bridge/src/lib.rs");
    let av_abi = r139_av("zloader/crates/zld-zygisk-core/src/abi.rs");
    let av_load_ok = av_load.contains("fn anonymous_exec_allowed() -> bool")
        && av_load.contains("load_with_strategy(bytes, anonymous_exec_allowed())")
        && av_load.contains("fn load_with_strategy(bytes: &[u8], allow_anon_exec: bool)")
        && av_load.contains("let use_file_exec = !allow_anon_exec")
        && av_load.contains("crate::anon::name_anon_vma(start, end - start)")
        && av_load.contains("create_sealed_exec_memfd(bytes, ps)?");
    let av_inject_ok = av_inject.contains("let anon_exec = {")
        && av_inject.contains("if !anon_exec {")
        && av_inject.contains("remote_file_back_page(")
        && av_inject.contains("REMOTE_ANON_VMA_NAME")
        && av_inject.contains("0x5356_4d41u64")
        && av_inject.contains("let prctl_addr = wrapper.find_symbol_addr(\"libc.so\", \"prctl\").ok();");
    let av_registry_ok = av_registry.contains("CString::new(\"private.so\")")
        && !av_registry.contains("CString::new(\"liblsposed_loader.so\")");
    let av_maps_audit_ok = av_bootcfg.contains("fn maps_path_leaks")
        && av_bootcfg.contains("/memfd: (deleted)")
        && av_bootcfg.contains("liblsposed_loader.so")
        && av_loader_tests.contains("maps_path_leak_scanner_flags_payload_paths_and_empty_memfd");
    let av_elf_tests_ok = av_elf_tests.contains("load_minimal_elf_uses_anonymous_rx_without_payload_memfd")
        && av_elf_tests.contains("forced_file_backed_fallback_still_maps_memfd_rx")
        && av_elf_tests.contains("private_module_not_visible_in_system_dl_iterate_or_auxv");
    let av_log_ok = av_bridge.contains("AppVis 6.8 日志面收敛")
        && !av_bridge.contains("android_logger::init_once")
        && !av_bridge.contains("__android_log_write")
        && !av_bridge.contains("ZLBAPI")
        && !av_bridge.contains("KernelSU")
        && !av_bridge.contains("OpenOptions::new()")
        && !av_bridge.contains("/data/system/zloader_api.log")
        && av_abi.contains("bridge::trace_buf")
        && !av_abi.contains("__android_log_write")
        && !av_abi.contains("ZLBAPI")
        && !av_abi.contains("zloader_api.log")
        && !av_abi.contains("OpenOptions::new()");
    let mut av_rs: Vec<std::path::PathBuf> = Vec::new();
    for base in ["zloader/api/bridge/src", "zloader/api/lsposed-loader/src", "zloader/crates/zld-zygisk-core/src"] {
        mitnc_collect_text_files(&std::path::Path::new(&format!("{r139_av_root}/{base}")), &mut av_rs);
    }
    let mut av_side_channel_hits: Vec<String> = Vec::new();
    for p in &av_rs {
        if p.extension().and_then(|s| s.to_str()) != Some("rs") { continue; }
        let Ok(txt) = std::fs::read_to_string(p) else { continue };
        for needle in ["openlog(", "closelog(", "syslog(", "__system_property_set(", "__system_property_add(", "__system_property_update("] {
            if txt.contains(needle) {
                av_side_channel_hits.push(format!("{}:{needle}",
                    p.file_name().and_then(|x| x.to_str()).unwrap_or("?")));
            }
        }
    }
    let av_gate_ok = av_load_ok && av_inject_ok && av_registry_ok && av_maps_audit_ok
        && av_elf_tests_ok && av_log_ok && av_side_channel_hits.is_empty();
    let av_label = if av_gate_ok {
        String::from("v0.6.5-139 AppVis 6.8 检测面覆盖：私有 ELF 与 bridge 默认匿名 RX（无载荷 memfd，execmem 拒绝才回退 memfd）、中性 VMA/私有模块名、maps 审计覆盖空名 memfd、目标进程日志仅入内存 trace 不写 logcat/syslog/文件、属性/线程/时间面零新增残留")
    } else {
        format!("v0.6.5-139 AppVis 6.8 检测面覆盖 [load={av_load_ok} inject={av_inject_ok} reg={av_registry_ok} maps={av_maps_audit_ok} tests={av_elf_tests_ok} log={av_log_ok} side={:?}]", av_side_channel_hits)
    };
    c.check(&V::S(av_label), av_gate_ok, &V::N);

    Ok(())
}

fn mitnc_banned(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    if low.contains(concat!("gnu general ", "public license"))
        || low.contains(concat!("gpl", "-3.0"))
        || low.contains(concat!("gpl", "v3"))
        || low.contains(concat!("spdx", "-license-identifier"))
    {
        return true;
    }
    // Apache-2.0 仅允许出现在明确归属 third_party/aya 的第三方声明行（README 历史说明与
    // THIRD_PARTY_NOTICES.md），自研代码/文档其余位置一律拒绝。
    let apache = concat!("apache", "-2.0");
    low.lines().any(|line| line.contains(apache) && !line.contains("third_party/aya"))
}

fn mitnc_collect_text_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if p.is_dir() {
            if name == "target" || name == "third_party" || name == ".git" || name == "node_modules" {
                continue;
            }
            mitnc_collect_text_files(&p, out);
        } else if p.is_file() {
            let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("");
            if matches!(ext, "rs" | "toml" | "sh" | "md" | "html" | "js" | "json" | "prop" | "txt" | "yml" | "yaml" | "py" | "rule")
                || name == "LICENSE" || name.starts_with("LICENSE-") || name == "Cargo.lock"
            {
                out.push(p);
            }
        }
    }
}

fn mitnc_gate_ok(c: &Ctx) -> bool {
    let root = std::path::Path::new(&c.src_root);
    let root_license = std::fs::read_to_string(root.join("LICENSE")).unwrap_or_default();
    let license_ok = root_license.contains("MITNC")
        && root_license.contains("Not Claude")
        && root_license.contains("Anthropic")
        && root_license.contains("Permission is hereby granted, free of charge")
        && !mitnc_banned(&root_license);
    if !license_ok {
        return false;
    }
    // 根目录只能有单一 LICENSE 文件
    let mut lic_files: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(root) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n == "LICENSE" || n.starts_with("LICENSE-") || n.starts_with("LICENCE") {
                lic_files.push(n);
            }
        }
    }
    if lic_files.len() != 1 || lic_files[0] != "LICENSE" {
        return false;
    }
    // third_party/aya 原样隔离（独立第三方许可保留）
    let aya_toml = std::fs::read_to_string(root.join("third_party/aya/Cargo.toml")).unwrap_or_default();
    if !aya_toml.contains(concat!("license = \"MIT OR ", "Apache", "-2.0\""))
        || !root.join("third_party/aya/LICENSE-APACHE").is_file()
        || !root.join("third_party/aya/LICENSE-MIT").is_file()
    {
        return false;
    }
    // 自研 Cargo.toml 统一 license-file 指向根 LICENSE，且不得有 license = "..." 自定义 SPDX
    let root_license_canon = std::fs::canonicalize(root.join("LICENSE")).ok();
    let mut cargo_files: Vec<std::path::PathBuf> = Vec::new();
    mitnc_collect_text_files(&root.join("zloader"), &mut cargo_files);
    let mut seen_cargo = 0usize;
    for p in &cargo_files {
        if p.file_name().and_then(|x| x.to_str()) != Some("Cargo.toml") {
            continue;
        }
        seen_cargo += 1;
        let Ok(txt) = std::fs::read_to_string(p) else { return false };
        if txt.lines().any(|l| l.trim_start().starts_with("license =") || l.trim_start().starts_with("license.workspace =")) {
            return false;
        }
        let Some(rel) = txt.lines().find_map(|l| l.trim().strip_prefix("license-file =").map(|v| v.trim().trim_matches('"'))) else {
            return false;
        };
        let target = p.parent().unwrap_or(root).join(rel);
        if std::fs::canonicalize(&target).ok() != root_license_canon {
            return false;
        }
    }
    if seen_cargo < 8 {
        return false;
    }
    // README / 自研文本扫描
    let readme = std::fs::read_to_string(root.join("README.md")).unwrap_or_default();
    let readme_en = std::fs::read_to_string(root.join("README_EN.md")).unwrap_or_default();
    if !readme.contains("MITNC (MIT + Not Claude)") || !readme_en.contains("MITNC (MIT + Not Claude)") {
        return false;
    }
    let mut scan = vec![
        root.join("README.md"), root.join("README_EN.md"), root.join("CHANGELOG.md"),
        root.join("zloader/Cargo.toml"),
    ];
    for base in ["module", "zloader", "docs", "tools"] {
        mitnc_collect_text_files(&root.join(base), &mut scan);
    }
    let mut scanned = 0usize;
    for p in scan {
        let Ok(txt) = std::fs::read_to_string(&p) else { continue };
        scanned += 1;
        if mitnc_banned(&txt) {
            return false;
        }
    }
    if scanned == 0 {
        return false;
    }
    // 成品包内不得残留旧协议；WebUI 展示 MITNC 且四语言 license 键齐全
    for (name, bytes) in &c.new {
        if name == "verify.sha256" || name == "verify.meta.sha256" {
            continue;
        }
        let txt = String::from_utf8_lossy(bytes);
        if mitnc_banned(&txt) {
            return false;
        }
    }
    let Some(html_b) = c.new.get("webroot/index.html") else { return false };
    let html = String::from_utf8_lossy(html_b);
    if !html.contains("MITNC (MIT + Not Claude)")
        || html.matches("license:").count() < 4
        || html.contains(concat!("GPL", "-3.0"))
        || html.contains(concat!("Apache", "-2.0"))
    {
        return false;
    }
    let web_src = std::fs::read_to_string(root.join("module/zloader/webroot_src/index.html")).unwrap_or_default();
    let web_out = std::fs::read_to_string(root.join("module/zloader/webroot/index.html")).unwrap_or_default();
    if web_src != web_out || !web_src.contains("MITNC (MIT + Not Claude)") {
        return false;
    }
    true
}

fn r6_collect_sh(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_dir() {
            r6_collect_sh(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("sh") {
            out.push(path);
        }
    }
}
