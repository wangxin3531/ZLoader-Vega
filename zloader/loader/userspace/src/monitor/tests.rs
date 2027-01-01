

#[cfg(test)]
mod scope_plan_tests {
    use super::*;

    fn temp_scope_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zl_monitor_scope_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).expect("temp scope dir");
        dir
    }

    #[test]
    fn scope_dir_temp_path_is_forced_to_0750_even_under_umask_000() {
        let dir = temp_scope_dir("perm");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777))
            .expect("seed 0777");
        ensure_scope_dir(&dir).expect("ensure_scope_dir");
        let mode = std::fs::metadata(&dir)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o750, "non-canonical temp scope dir stays 0750 root:root");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn neutral_socket_constants_have_no_sensitive_keywords() {
        for p in [common::sock::SCOPE_SOCK, common::sock::COMPANION_BROKER_SOCK, common::sock::COMPANION_LEGACY_SOCK] {
            let low = p.to_ascii_lowercase();
            for bad in ["zloader", "lsposed", "scope.sock", "companion", "/data/adb"] {
                assert!(!low.contains(bad), "{p} leaks {bad}");
            }
        }
        assert_eq!(SCOPE_SOCK, "/dev/.d/s");
    }

    #[test]
    fn module_scope_extras_only_accept_valid_entries() {
        let dir = temp_scope_dir("parse");
        std::fs::write(
            dir.join("seccomp_mod.list"),
            "# comment

com.maple.detect
com.chunqiunativecheck
uid:10456
system_server
*\n@none\nuid:0\nbad-token!\n../escape
",
        )
        .expect("scope");
        std::fs::write(dir.join("vector_zd.list"), "com.framework.only\n").expect("framework");
        let modules = vec!["seccomp_mod".to_string(), "vector_zd".to_string(), "../escape".to_string()];
        let extras = module_scope_extras(&modules, &dir);
        let entries: Vec<&str> = extras.iter().map(|e| e.entry.as_str()).collect();
        assert!(entries.contains(&"com.maple.detect"));
        assert!(entries.contains(&"com.chunqiunativecheck"));
        assert!(entries.contains(&"uid:10456"));
        assert!(entries.contains(&"uid:1000"));
        assert!(!entries.contains(&"*"));
        assert!(!entries.contains(&"@none"));
        assert!(!entries.contains(&"uid:0"));
        assert!(!entries.contains(&"bad-token!"));
        assert!(!entries.contains(&"com.framework.only"));
        assert!(extras.iter().all(|e| e.origin == ScopeOrigin::ModuleScope));
        assert!(extras.iter().all(|e| e.modules == vec!["seccomp_mod".to_string()]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn module_scope_never_enters_base_entries_or_lsposed_uids() {
        let allow = "com.vector.app\nuid:10456\n";
        let extras = vec![ScopeExtra {
            entry: "com.module.app".to_string(),
            origin: ScopeOrigin::ModuleScope,
            modules: vec!["seccomp_mod".to_string()],
        }];
        let deny = vec!["com.module.denied".to_string()];
        let plan = scope_plan_with_extras(allow, &deny, extras, false);
        assert_eq!(plan.base_entries, vec!["com.vector.app".to_string(), "uid:10456".to_string()]);
        assert!(plan.merged.iter().any(|e| e == "com.module.app"));
        assert!(!plan.base_entries.iter().any(|e| e == "com.module.app"));
        assert!(plan.extras.iter().any(|e| e.entry == "com.module.app"));

        let packages = "com.vector.app 10456\ncom.module.app 10500\n";
        let uids = lsposed_uids_from(&plan.base_entries, packages);
        assert!(uids.contains(&1000));
        assert!(uids.contains(&10456));
        assert!(!uids.contains(&10500), "第三方 scope 目标不得进入 want_lsposed");
    }

    #[test]
    fn hotreload_watch_catches_scope_file_content_and_new_paths() {
        let dir = temp_scope_dir("watch");
        let first = dir.join("mod.list");
        std::fs::write(&first, "com.example.a\n").expect("first");
        let mut watch = HotreloadWatch::new(vec![dir.to_string_lossy().to_string(), first.to_string_lossy().to_string()]);
        assert!(watch.changed(), "first pass must read");
        assert!(!watch.changed(), "unchanged metadata must be debounced");

        // 长度变化必然改变 FileStamp，不依赖 mtime 精度。
        std::fs::write(&first, "com.example.a\ncom.example.b\n").expect("second");
        assert!(watch.changed(), "content change must trigger");

        let second = dir.join("new.list");
        std::fs::write(&second, "com.example.c\n").expect("new");
        let mut paths = vec![dir.to_string_lossy().to_string(), first.to_string_lossy().to_string()];
        watch.replace_paths(paths.clone());
        paths.push(second.to_string_lossy().to_string());
        watch.replace_paths(paths);
        assert!(watch.changed(), "new enabled module scope path must trigger");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn wait_inotify(fd: RawFd) -> bool {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 2000) };
        if rc <= 0 {
            return false;
        }
        assert_ne!(pfd.revents & libc::POLLIN, 0, "poll 未报告可读");
        drain_inotify(fd) > 0
    }

    #[test]
    fn inotify_directory_watches_create_write_and_atomic_rename() {
        let dir = temp_scope_dir("inotify");
        let fd = InotifyFd::new().expect("inotify_init1");
        assert!(
            add_inotify_watch(fd.as_raw_fd(), &dir.to_string_lossy()),
            "临时目录必须能挂上 inotify watch"
        );
        let target = dir.join("scope.list");

        // 新建（IN_CREATE / IN_CLOSE_WRITE）
        std::fs::write(&target, "com.example.a\n").expect("create");
        assert!(wait_inotify(fd.as_raw_fd()), "新建文件必须触发唤醒");

        // 原地修改（IN_CLOSE_WRITE）
        std::fs::write(&target, "com.example.a\ncom.example.b\n").expect("modify");
        assert!(wait_inotify(fd.as_raw_fd()), "修改文件必须触发唤醒");

        // 原子替换（IN_MOVED_TO）：WebUI 常见写法，不能只盯单文件 mtime。
        let tmp = dir.join("scope.list.tmp");
        std::fs::write(&tmp, "com.example.c\n").expect("tmp");
        std::fs::rename(&tmp, &target).expect("rename");
        assert!(wait_inotify(fd.as_raw_fd()), "原子改名必须触发唤醒");

        // RAII 回收：drop 后原 fd 必须已 close。并行测试可能复用 fd 号，
        // 因此按 /proc/self/fd 的真实指向判断是否仍是 inotify，避免误报。
        let raw = fd.as_raw_fd();
        drop(fd);
        let still_inotify = std::fs::read_link(format!("/proc/self/fd/{raw}"))
            .map(|p| p.to_string_lossy().contains("inotify"))
            .unwrap_or(false);
        assert!(!still_inotify, "inotify fd 泄漏");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn soft_reboot_marker_window_20s_and_invalid_file() {
        let dir = temp_scope_dir("soft_reboot_marker");
        std::fs::create_dir_all(&dir).expect("create dir");
        let marker = dir.join("soft_reboot.ts");
        let dir_s = dir.to_str().expect("utf8 path");

        assert!(!is_recent_soft_reboot(dir_s, 1000), "缺失文件不能误判主动软重启");
        std::fs::write(&marker, "1000\n").expect("write marker");
        assert!(is_recent_soft_reboot(dir_s, 1000), "同一秒必须命中");
        assert!(is_recent_soft_reboot(dir_s, 1020), "20 秒边界必须命中");
        assert!(!is_recent_soft_reboot(dir_s, 1021), "21 秒必须失效");
        assert!(!is_recent_soft_reboot(dir_s, 999), "时间倒退不能命中");

        std::fs::write(&marker, "not-a-number\n").expect("write invalid");
        assert!(!is_recent_soft_reboot(dir_s, 1000), "非法内容不能误判");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn circuit_reset_closes_in_memory_breaker_and_does_not_repeat() {
        let dir = temp_scope_dir("circuit_reset136");
        let state = dir.join("circuit_open.state");
        let t0 = Instant::now();
        let mut circuit = CircuitBreaker::new(Duration::from_secs(300), 3);

        // 触发熔断 + 状态文件存在；删除文件后应走手动解除分支并复位内存状态机。
        std::fs::write(&state, "3\n").expect("seed circuit state");
        for i in 0..3 {
            circuit.observe_crash_at(t0 + Duration::from_secs(i));
        }
        assert!(circuit.is_open());
        std::fs::remove_file(&state).expect("delete circuit state");
        assert_eq!(
            reset_open_circuit_if_needed(&mut circuit, &state, t0 + Duration::from_secs(10)),
            Some(false)
        );
        assert!(!circuit.is_open(), "circuit.reset() must close in-memory breaker");
        assert_eq!(
            reset_open_circuit_if_needed(&mut circuit, &state, t0 + Duration::from_secs(11)),
            None,
            "reset branch must not repeat after circuit is closed"
        );

        // 冷却到点自动解除：同样必须复位并清理状态文件，后续不再重复进入解除分支。
        let t1 = t0 + Duration::from_secs(20);
        std::fs::write(&state, "3\n").expect("seed circuit state");
        for i in 0..3 {
            circuit.observe_crash_at(t1 + Duration::from_secs(i));
        }
        assert!(circuit.is_open());
        assert_eq!(
            reset_open_circuit_if_needed(&mut circuit, &state, t1 + Duration::from_secs(305)),
            Some(true)
        );
        assert!(!circuit.is_open());
        assert!(!state.exists());
        assert_eq!(
            reset_open_circuit_if_needed(&mut circuit, &state, t1 + Duration::from_secs(306)),
            None
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zygote_crash_pair_debounce_still_trips_on_third_counted_batch() {
        let t0 = Instant::now();
        assert!(!is_same_zygote_crash_batch(None, t0));
        assert!(is_same_zygote_crash_batch(Some(t0), t0 + Duration::from_secs(2)));
        assert!(!is_same_zygote_crash_batch(Some(t0), t0 + Duration::from_secs(3)));

        let mut circuit = CircuitBreaker::new(Duration::from_secs(300), 3);
        let mut last_counted: Option<Instant> = None;
        let mut counted = 0usize;
        for offset in [0u64, 2, 4, 7] {
            let now = t0 + Duration::from_secs(offset);
            if is_same_zygote_crash_batch(last_counted, now) {
                continue;
            }
            last_counted = Some(now);
            counted += 1;
            assert_eq!(circuit.observe_crash_at(now), counted);
        }
        assert_eq!(counted, 3, "成对退出只应计 3 次");
        assert!(circuit.is_open(), "第 3 次计数仍必须触发熔断");
    }
}

#[cfg(test)]
mod runtime_state_tests {
    use super::*;

    #[test]
    fn hotreload_digest_stable_and_field_sensitive() {
        let base = hotreload_digest(
            "allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
            "deny\n", "uid:10001\n", "", "custom\n", false, false, false,
        );
        let same = hotreload_digest(
            "allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
            "deny\n", "uid:10001\n", "", "custom\n", false, false, false,
        );
        assert_eq!(base, same);
        for changed in [
            hotreload_digest("allow.b\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "", "custom\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.b 10002 0 /data/user/0/pkg.b\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "", "custom\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m2\n--\n--\n",
                "deny\n", "uid:10001\n", "", "custom\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny2\n", "uid:10001\n", "", "custom\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10002\n", "", "custom\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "uid:10002\n", "custom\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "", "global\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "", "custom\n", true, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "", "custom\n", false, true, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "", "custom\n", false, false, true),
        ] {
            assert_ne!(base, changed, "any field change must change the digest");
        }
        // 字段边界不会被拼接吞掉：A 的尾部内容不能等于 B 的开头。
        assert_ne!(
            hotreload_digest("ab", "", "", "", "", "", "", false, false, false),
            hotreload_digest("a", "b", "", "", "", "", "", false, false, false),
        );
    }

    #[test]
    fn main_zygote_status_requires_init_uid0_and_tgid_self() {
        let good = "Name:\tzygote64\nTgid:\t321\nPPid:\t1\nUid:\t0\t0\t0\t0\n";
        assert!(status_is_main_zygote(321, good));

        let app_zygote = "Name:\tzygote64\nTgid:\t321\nPPid:\t100\nUid:\t0\t0\t0\t0\n";
        assert!(!status_is_main_zygote(321, app_zygote), "PPid!=1 must be rejected");
        let non_root = "Name:\tzygote64\nTgid:\t321\nPPid:\t1\nUid:\t10123\t10123\t10123\t10123\n";
        assert!(!status_is_main_zygote(321, non_root), "non-root Uid must be rejected");
        let thread = "Name:\tzygote64\nTgid:\t322\nPPid:\t1\nUid:\t0\t0\t0\t0\n";
        assert!(!status_is_main_zygote(321, thread), "Tgid!=pid must be rejected");
        assert!(!status_is_main_zygote(321, "garbage"), "missing fields must be rejected");

        let mut set = HashSet::from([321]);
        assert!(take_main_zygote_crash(&mut set, 321), "白名单命中必须计一次");
        assert!(!take_main_zygote_crash(&mut set, 321), "同一 pid 重复退出不得再计");
        assert!(!take_main_zygote_crash(&mut set, 999), "非白名单 pid 绝不累计");
    }

    #[test]
    fn runtime_state_formats_lifecycle_and_reload_counters() {
        let body = runtime_state_body(
            "tracepoint", "elf_loader", false, 2, 7, LIFECYCLE_LATE_LOAD, 3, 4, 1, true,
            "custom", 2, 0, 11, 9, "persistent", 123, 0, 4, 30, 50, 60, 1, "builtin", 6,
        );
        let expected_version = format!("version={}", crate::ZL_VERSION);
        for line in [
            expected_version.as_str(), "mode=tracepoint", "loader_mode=elf_loader", "btf=1",
            "circuit_open=0", "scope_count=7", "zn_modules=1", "crash_count=2",
            "lifecycle=late_load", "nested_zygote_skipped=3", "reload_count=4",
            "umount_mode=custom", "umount_scope=2", "umount_exclude_scope=0",
            "umount_checked=11", "umount_ok=9",
            "umount_worker=persistent", "umount_avg_us=123", "inject_avg_us=0",
            "inject_samples=4", "inject_p50_us=30", "inject_p95_us=50",
            "quarantined_count=1", "origin=builtin", "native_skip=6",
        ] {
            assert!(body.lines().any(|l| l == line), "missing {line}: {body}");
        }
        let page_line = format!("page_size={}", runtime_page_size());
        assert!(body.lines().any(|l| l == page_line), "missing {page_line}: {body}");
        assert!(body.lines().any(|l| l.starts_with("updated_at=")));
        assert!(body.lines().any(|l| l == format!("daemon_pid={}", std::process::id())));
        assert!(body.lines().any(|l| l.starts_with("pid_hide=")));
        let daemon_at = body.find("daemon_pid=").expect("daemon_pid present");
        let hide_at = body.find("pid_hide=").expect("pid_hide present");
        let updated_at = body.find("updated_at=").expect("updated_at present");
        assert!(daemon_at < hide_at && hide_at < updated_at, "{body}");
        assert!(body.lines().any(|l| l.starts_with("telem=") && l.contains("kb=") && l.contains("eb=")));
        for mode in ["fexit", "kretprobe"] {
            let exact = runtime_state_body(
                mode, "default", false, 0, 0, LIFECYCLE_ACTIVE, 0, 0, 0, true,
                "off", 0, 0, 0, 0, "idle", 0, 0, 0, 0, 0, 0, 0, "module", 0,
            );
            assert!(exact.lines().any(|l| l == format!("mode={mode}")), "missing mode={mode}: {exact}");
        }
        let open = runtime_state_body(
            "uprobe_fallback", "default", true, 9, 0, LIFECYCLE_CIRCUIT_OPEN, 0, 1, 0, false,
            "global", 0, 3, 0, 0, "fork", 77, 42, 3, 40, 70, 80, 0, "module", 0,
        );
        assert!(open.contains("circuit_open=1"));
        assert!(open.contains("lifecycle=circuit_open"));
        assert!(open.contains("btf=0"));
        assert!(open.lines().any(|l| l == "umount_worker=fork"));
        assert!(open.lines().any(|l| l == "umount_avg_us=77"));
        assert!(open.lines().any(|l| l == "umount_exclude_scope=3"));
        assert!(open.lines().any(|l| l == "inject_avg_us=42"));
        assert!(open.lines().any(|l| l == "inject_samples=3"));
        assert!(open.lines().any(|l| l == "inject_p50_us=40"));
        assert!(open.lines().any(|l| l == "inject_p95_us=70"));
        let uprobe = runtime_state_body(
            "uprobe", "default", false, 0, 0, LIFECYCLE_ACTIVE, 0, 0, 0, true,
            "off", 0, 0, 0, 0, "idle", 0, 0, 0, 0, 0, 0, 0, "module", 0,
        );
        assert!(uprobe.lines().any(|l| l == "mode=uprobe"));
        assert!(uprobe.lines().any(|l| l == "btf=1"));
    }

    #[test]
    fn detect_runtime_origin_distinguishes_builtin_and_module() {
        assert_eq!(detect_runtime_origin_from(Some("builtin"), None), "builtin");
        assert_eq!(detect_runtime_origin_from(Some("BUILTIN"), None), "builtin");
        for path in [
            "/debug_ramdisk/zloader-builtin/zloader",
            "/system/etc/zloader-builtin/zloader",
            "/vendor/etc/zloader-builtin/zloader",
        ] {
            assert_eq!(detect_runtime_origin_from(None, Some(path)), "builtin", "{path}");
        }
        assert_eq!(
            detect_runtime_origin_from(None, Some("/data/adb/modules/zloader_core/bin/zloader")),
            "module"
        );
        assert_eq!(detect_runtime_origin_from(Some("module"), None), "module");
        assert_eq!(detect_runtime_origin_from(None, None), "module");
    }

    #[test]
    fn inject_percentiles_computes_p50_and_p95() {
        for slot in &INJECT_RING {
            slot.store(0, Ordering::Relaxed);
        }
        INJECT_RING_POS.store(0, Ordering::Relaxed);
        for v in 1..=20u64 {
            note_inject_avg_us(v * 10);
        }
        let (n, p50, p95, p99) = inject_percentiles3_us();
        assert_eq!(n, 20);
        assert_eq!(p50, 100, "sorted 10..200, index 9 must be 100");
        assert_eq!(p95, 190, "index 18 must be 190");
        assert_eq!(p99, 200, "index 19 (p99 nearest-rank) must be 200");
    }

    #[test]
    fn umount_mode_parsing_is_fail_closed_and_orthogonal_flags_cover_four_quadrants() {
        assert_eq!(parse_umount_mode(""), UmountMode::Off);
        assert_eq!(parse_umount_mode("off"), UmountMode::Off);
        assert_eq!(parse_umount_mode("\n OFF \n"), UmountMode::Off);
        assert_eq!(parse_umount_mode("Custom\n"), UmountMode::Custom);
        assert_eq!(parse_umount_mode("GLOBAL"), UmountMode::Global);
        assert_eq!(parse_umount_mode("garbage"), UmountMode::Off);

        assert_eq!(allow_all_value(false, false), 0);
        assert_eq!(allow_all_value(true, false), VAL_ALLOW_ALL);
        assert_eq!(allow_all_value(false, true), VAL_UMOUNT_ALL);
        assert_eq!(allow_all_value(true, true), VAL_ALLOW_ALL | VAL_UMOUNT_ALL);
    }

    #[test]
    fn should_umount_uid_is_tri_state_and_rejects_system_or_isolated() {
        let cache = UMOUNT_UID_CACHE.get_or_init(|| Arc::new(RwLock::new(HashSet::new())));
        *cache.write().unwrap_or_else(|e| e.into_inner()) = [10_123, 20_456].into_iter().collect();
        let exclude = UMOUNT_EXCLUDE_UID_CACHE
            .get_or_init(|| Arc::new(RwLock::new(HashSet::new())));
        *exclude.write().unwrap_or_else(|e| e.into_inner()) = [20_456].into_iter().collect();
        UMOUNT_MODE.store(UmountMode::Off as u8, Ordering::Relaxed);
        assert!(!should_umount_uid(10_123));
        UMOUNT_MODE.store(UmountMode::Custom as u8, Ordering::Relaxed);
        assert!(should_umount_uid(10_123));
        assert!(!should_umount_uid(30_789));
        assert!(!should_umount_uid(1_000));
        assert!(!should_umount_uid(99_001));
        UMOUNT_MODE.store(UmountMode::Global as u8, Ordering::Relaxed);
        assert!(should_umount_uid(30_789));
        assert!(!should_umount_uid(20_456), "Global 例外清单必须跳过卸载");
        assert!(!should_umount_uid(1_000));
        assert!(!should_umount_uid(99_001));
        UMOUNT_MODE.store(UmountMode::Off as u8, Ordering::Relaxed);
    }

    #[test]
    fn inotify_filter_ignores_runtime_outputs_and_keeps_config_files() {
        for name in [
            b"runtime_state".as_slice(), b"runtime_state.tmp.123", b"seed.log",
            b"hotreload.log", b"scope_detail.state", b"quarantine.state",
            b"circuit_open.state", b"reload_count", b"lsposed_uids.list",
            b"zn_modules.list", b"allow.list.tmp.999",
        ] {
            assert!(!inotify_name_relevant(name), "must ignore: {}", String::from_utf8_lossy(name));
        }
        for name in [
            b"allow.list".as_slice(), b"deny.list", b"umount.list", b"umount_exclude.list",
            b"umount.mode", b"packages.list", b"enabled_modules.list", b"scopes",
            b"com.example.list", b"use_uprobe.flag",
        ] {
            assert!(inotify_name_relevant(name), "must keep: {}", String::from_utf8_lossy(name));
        }
    }

    #[test]
    fn inflight_registry_dedups_same_pid_with_bounded_permits() {
        assert_eq!(MAX_INFLIGHT_INJECT, 4);
        let reg = Arc::new(InFlightRegistry::default());
        assert!(reg.try_begin(4242));
        assert!(!reg.try_begin(4242));
        reg.end(4242);
        assert!(reg.try_begin(4242));
        reg.end(4242);

        let barrier = Arc::new(std::sync::Barrier::new(16));
        let mut threads = Vec::new();
        for _ in 0..16 {
            let reg = Arc::clone(&reg);
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                reg.try_begin(9001)
            }));
        }
        let accepted = threads.into_iter().filter(|_| true).map(|t| t.join().unwrap()).filter(|v| *v).count();
        assert_eq!(accepted, 1, "same PID must be accepted exactly once");
        reg.end(9001);
    }

    #[test]
    fn inflight_accepts_distinct_pids_and_permits_bound_distinct_work() {
        let reg = Arc::new(InFlightRegistry::default());
        for pid in 7001..7005 {
            assert!(reg.try_begin(pid), "distinct PID {pid} must be accepted");
        }
        assert!(!reg.try_begin(7001), "already in-flight PID must be rejected");
        for pid in 7001..7005 {
            reg.end(pid);
        }
        for pid in 7001..7005 {
            assert!(reg.try_begin(pid), "PID {pid} must be reusable after end");
            reg.end(pid);
        }

        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_INJECT));
        let permits: Vec<_> = (0..MAX_INFLIGHT_INJECT)
            .map(|_| sem.clone().try_acquire_owned().expect("permit within bound"))
            .collect();
        assert!(sem.clone().try_acquire_owned().is_err(), "fifth work item must wait");
        drop(permits);
        assert!(sem.try_acquire_owned().is_ok(), "permit must return after release");
    }

    #[test]
    fn merge_scope_bits_is_orthogonal_and_reversible() {
        assert_eq!(merge_scope_bits(0, true, true), BIT_INJECT | BIT_UMOUNT);
        assert_eq!(merge_scope_bits(BIT_INJECT | BIT_UMOUNT, true, false), BIT_INJECT);
        assert_eq!(merge_scope_bits(BIT_INJECT | BIT_UMOUNT, false, true), BIT_UMOUNT);
        assert_eq!(merge_scope_bits(BIT_INJECT | BIT_UMOUNT, false, false), 0);
        assert_eq!(merge_scope_bits(BIT_LOAD_PRIMARY | BIT_INJECT, true, false), BIT_LOAD_PRIMARY | BIT_INJECT);
    }

    #[test]
    fn batch_update_starts_at_hundred_entries() {
        // v0.3.8 任务 6：100+ 条白名单 UID 走 BPF_MAP_UPDATE_BATCH，
        // 小批量仍走逐条 insert。
        assert_eq!(BATCH_UPDATE_THRESHOLD, 100);
        assert_eq!(BPF_MAP_UPDATE_BATCH, 26);
    }

    #[test]
    fn kallsyms_symbol_match_is_exact_token() {
        let table = "\
ffffffff T __sys_setresgid
ffffffff T __arm64_sys_setresgid
";
        assert!(kallsyms_has_symbol(table, "__sys_setresgid"));
        assert!(kallsyms_has_symbol(table, "__arm64_sys_setresgid"));
        assert!(!kallsyms_has_symbol(table, "__x64_sys_setresgid"));
        // 后缀/前缀相近的名字不能被子串匹配误判。
        assert!(!kallsyms_has_symbol(
            "ffffffff T __sys_setresgid_extra\n",
            "__sys_setresgid"
        ));
        assert!(!kallsyms_has_symbol(
            "ffffffff T __arm64_sys_setresgid\n",
            "__sys_setresgid"
        ));
    }

    #[test]
    fn select_setresgid_kprobe_targets_covers_priority_and_compat() {
        // 1) 公共实现存在时永远优先，哪怕同时暴露 arm64/x64 包装。
        let all = "\
ffffffff T __sys_setresgid
ffffffff T __arm64_sys_setresgid
ffffffff T __arm64_compat_sys_setresgid32
ffffffff T __x64_sys_setresgid
";
        assert_eq!(
            select_setresgid_kprobe_targets(all, true),
            vec!["__sys_setresgid"]
        );

        // 2) 无公共实现时退到 arm64，32 位存在且 compat 符号存在才追加。
        let arm = "\
ffffffff T __arm64_sys_setresgid
ffffffff T __arm64_compat_sys_setresgid32
";
        assert_eq!(
            select_setresgid_kprobe_targets(arm, true),
            vec!["__arm64_sys_setresgid", "__arm64_compat_sys_setresgid32"]
        );

        // 3) 纯 64 位系统不追加 compat；有 compat 符号也不误选。
        assert_eq!(
            select_setresgid_kprobe_targets(arm, false),
            vec!["__arm64_sys_setresgid"]
        );

        // 4) x86_64 兜底与完全缺失时返回空列表（由调用方降级 tracepoint）。
        assert_eq!(
            select_setresgid_kprobe_targets("ffffffff T __x64_sys_setresgid\n", true),
            vec!["__x64_sys_setresgid"]
        );
        assert!(select_setresgid_kprobe_targets("", true).is_empty());
        assert!(select_setresgid_kprobe_targets(
            "ffffffff T __arm64_sys_setresgid_other\n",
            true
        )
        .is_empty());
        // 子串必须不能误命中：`__arm64_sys_setresgid` 不应被当成 `__sys_setresgid`。
        assert_eq!(
            select_setresgid_kprobe_targets("ffffffff T __arm64_sys_setresgid\n", true),
            vec!["__arm64_sys_setresgid"]
        );
    }

    #[test]
    fn property_scope_plan_flat_deny_and_extra_removal() {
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

        let mut rng = SplitMix64(0x5C0F_0008_0000_0006);
        let pool = ["com.example.a", "com.example.b", "com.example.c",
                    "uid:1000", "uid:10123", "*"];
        for _ in 0..500 {
            let n = (rng.next_u64() % 8 + 1) as usize;
            let mut allow_text = String::from("# allow list\n\n");
            let mut allow_items: Vec<String> = Vec::new();
            for _ in 0..n {
                let item = pool[(rng.next_u64() as usize) % pool.len()];
                allow_text.push_str(&format!("  {item}  \n"));
                if !allow_items.contains(&item.to_string()) {
                    allow_items.push(item.to_string());
                }
            }
            let deny_count = (rng.next_u64() % 4) as usize;
            let mut deny_entries: Vec<String> = Vec::new();
            for _ in 0..deny_count {
                let item = pool[(rng.next_u64() as usize) % pool.len()];
                if !deny_entries.contains(&item.to_string()) {
                    deny_entries.push(item.to_string());
                }
            }
            let mut extras_all = Vec::new();
            for _ in 0..(rng.next_u64() % 5) {
                let item = pool[(rng.next_u64() as usize) % pool.len()];
                extras_all.push(ScopeExtra {
                    entry: item.to_string(),
                    origin: [ScopeOrigin::System, ScopeOrigin::External, ScopeOrigin::ModuleScope][
                        (rng.next_u64() as usize) % 3],
                    modules: vec![format!("mod{}", rng.next_u64() % 4)],
                });
            }
            let plan = scope_plan_with_extras(&allow_text, &deny_entries, extras_all, true);

            // base 只来自 allow.list，且绝不含任何 deny 项。
            for entry in &plan.base_entries {
                assert!(allow_items.contains(entry), "base entry invented: {entry}");
                assert!(!deny_entries.contains(entry), "deny leaked into base: {entry}");
            }
            // extras 只去掉 deny，不得凭空出现在 base_entries。
            for extra in &plan.extras {
                if !allow_items.contains(&extra.entry) {
                    assert!(!plan.base_entries.contains(&extra.entry),
                            "extra not in allow.list must not appear in base: {}", extra.entry);
                }
                assert!(!deny_entries.contains(&extra.entry),
                        "deny leaked into extras: {}", extra.entry);
            }
            // merged 是 base 与 kept extras 的并集，无重复、无 deny。
            for entry in &plan.merged {
                assert!(!deny_entries.contains(entry), "deny leaked into merged: {entry}");
                assert!(plan.base_entries.contains(entry)
                        || plan.extras.iter().any(|e| &e.entry == entry),
                        "merged entry invented: {entry}");
            }
            for entry in &plan.base_entries {
                assert!(plan.merged.contains(entry), "base entry missing from merged: {entry}");
            }
            let mut dedup = plan.merged.clone();
            dedup.sort();
            let before = dedup.len();
            dedup.dedup();
            assert_eq!(before, dedup.len(), "merged has duplicate entries");
            for entry in &plan.denied {
                assert!(deny_entries.contains(entry), "denied entry not in deny list: {entry}");
            }
        }
    }

}

#[cfg(test)]
mod v049_umount_uid_tests {
    use super::*;

    #[test]
    fn is_umount_uid_hit_miss_and_negative_uid_without_clone() {
        install_umount_uids(vec![10_345]);
        assert!(is_umount_uid(10_345));
        assert!(!is_umount_uid(10_346));
        assert!(!is_umount_uid(-1));
        assert!(!is_umount_uid(0));
        install_umount_uids(Vec::new());
        assert!(!is_umount_uid(10_345));
    }
}
