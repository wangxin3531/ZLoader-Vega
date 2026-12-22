
// ---------------------------------------------------------------------------
// 单测（主机侧：cargo test -p companion --lib）
// 只覆盖纯判定逻辑，不碰 socket / 磁盘 —— 真机行为在报告第七节另验。
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn companion_timeouts_are_finite_bounded_and_ordered() {
        // v0.5.2：peek 只用于判别首字节，必须明显短于完整请求；
        // 两者都必须远小于目标 App 的 SIGCONT 容忍窗口，超时只返回失败给模块。
        assert_eq!(PEEK_TIMEOUT_MS, 500);
        assert_eq!(REQ_TIMEOUT_MS, 1_500);
        assert!(PEEK_TIMEOUT_MS > 0 && PEEK_TIMEOUT_MS < REQ_TIMEOUT_MS);
        assert!(REQ_TIMEOUT_MS <= 2_000, "REQ timeout must stay bounded");
    }

    // ---- 模块 ID 语法：路径穿越与怪字符必须死 ----

    #[test]
    fn module_id_rejects_traversal() {
        for bad in ["..", "../x", "a/b", "a\\b", ".", "./x", "a b", "a\tb"] {
            assert!(!valid_module_id(bad), "应拒绝: {bad:?}");
        }
    }

    #[test]
    fn module_id_rejects_shell_metachars() {
        // 这些字符进不了 shell（服务端不拼 shell），但也没理由放进来
        for bad in ["a;b", "a$(id)", "a`id`", "a'b", "a\"b", "a|b", "a&b", "a>b"] {
            assert!(!valid_module_id(bad), "应拒绝: {bad:?}");
        }
    }

    #[test]
    fn module_id_rejects_empty_and_overlong() {
        assert!(!valid_module_id(""));
        assert!(!valid_module_id(&"a".repeat(MAX_ID_LEN + 1)));
        assert!(valid_module_id(&"a".repeat(MAX_ID_LEN)));
    }

    #[test]
    fn module_id_accepts_normal() {
        for ok in ["vector_zd", "hmah", "fusehide", "my-mod_v2", "A1"] {
            assert!(valid_module_id(ok), "应接受: {ok:?}");
        }
        // 服务端比 WebUI 更严：点号一律不接受（`..` 穿越的根就在这里掐掉）。
        // KSU 模块 id 的规范字符集本来就是 [A-Za-z0-9_-]。
        assert!(!valid_module_id("com.foo.bar"));
    }

    // ---- 模块白名单 ----

    #[test]
    fn self_module_never_allowed() {
        // 即便名单被人为写入 zloader_core，也必须拒绝 —— root 也一样
        let enabled = ids(&["zloader_core"]);
        assert!(!module_allowed_by(SELF_MODULE, 0, &enabled, &[], None));
        assert!(!module_allowed_by(SELF_MODULE, 1000, &enabled, &[], None));
        assert!(!module_allowed_by(SELF_MODULE, 10086, &enabled, &[], None));
    }

    #[test]
    fn core_module_allowed_without_list() {
        // root / system_server 不需要任何名单
        assert!(module_allowed_by("vector_zd", 0, &[], &[], None));
        assert!(module_allowed_by("vector_zd", 1000, &[], &[], None));
        // 普通 App 没进 LSPosed 作用域 → 不给
        assert!(!module_allowed_by("vector_zd", 10086, &[], &[], None));
    }

    // ---- P2-C：vector_zd 只对 LSPosed 作用域内的 App 开放 ----

    #[test]
    fn vector_zd_requires_lsposed_scope() {
        let lsp: Vec<u32> = vec![1000, 10123];
        assert!(module_allowed_by("vector_zd", 10123, &[], &lsp, None), "在作用域内应放行");
        assert!(
            !module_allowed_by("vector_zd", 10456, &[], &lsp, None),
            "不在作用域内的 App 不能拿 vector_zd 目录"
        );
        // 即便 allow.list 里有它（enabled 名单命中）也无济于事：核心模块走的是作用域表
        let enabled = ids(&["vector_zd"]);
        assert!(!module_allowed_by("vector_zd", 10456, &enabled, &lsp, None));
    }

    // ---- v0.4.5：五框架主模块都必须受同一条 LSPosed 作用域闸门约束 ----

    #[test]
    fn all_core_framework_modules_require_lsposed_scope() {
        let lsp: Vec<u32> = vec![1000, 10123];
        for id in [
            "vector_zd",
            "zygisk_vector",
            "zygisk_lsposed",
            "lsposed",
            "jingmatrix_lsposed",
        ] {
            assert!(module_allowed_by(id, 0, &[], &[], None), "{id} root 应放行");
            assert!(module_allowed_by(id, 1000, &[], &[], None), "{id} system_server 应放行");
            assert!(
                module_allowed_by(id, 10123, &[], &lsp, None),
                "{id} 在 LSPosed 作用域内应放行"
            );
            assert!(
                !module_allowed_by(id, 10456, &[], &lsp, None),
                "{id} 作用域外 App 不能拿核心目录"
            );
            // 即便 enabled 名单命中，也不能绕过作用域闸门。
            let enabled = ids(&[id]);
            assert!(
                !module_allowed_by(id, 10456, &enabled, &lsp, None),
                "{id} 不能靠 enabled 名单绕过作用域"
            );
        }
    }

    #[test]
    fn broker_primary_companion_allows_shell_but_not_module_requests() {
        assert!(broker_can_open_session(UID_SHELL));
        assert!(broker_can_open_session(UID_RADIO));
        assert!(broker_cmd_allowed(UID_SHELL, REQ_PRIMARY_COMPANION));
        assert!(broker_cmd_allowed(UID_RADIO, REQ_PRIMARY_COMPANION));

        assert!(!broker_cmd_allowed(UID_SHELL, REQ_COMPANION));
        assert!(!broker_cmd_allowed(UID_SHELL, REQ_MODULE_DIR));
        assert!(!broker_cmd_allowed(UID_RADIO, REQ_COMPANION));

        // 原 P2-A 语义不变：模块级能力仍拒绝系统公共身份。
        assert!(!broker_peer_allowed(UID_SHELL));
        assert!(!broker_peer_allowed(UID_RADIO));
        assert!(!broker_cmd_allowed(UID_SHELL, 0xff));
    }

    #[test]
    fn artd_allowed_for_core_broker_but_not_other_system_uids() {
        assert!(broker_peer_allowed(UID_ARTD));
        assert!(module_allowed_by(
            "zygisk_lsposed",
            UID_ARTD,
            &[],
            &[],
            None
        ));

        for uid in [UID_RADIO, UID_SHELL, 1083] {
            assert!(!broker_peer_allowed(uid), "uid {uid} 不应通过 broker 准入");
            assert!(
                !module_allowed_by("zygisk_lsposed", uid, &[], &[], None),
                "uid {uid} 不应通过核心框架模块闸门"
            );
        }

        // ARTD 只豁免核心框架的作用域查询，不豁免非核心模块的 enabled 校验。
        assert!(!module_allowed_by("third_party", UID_ARTD, &[], &[], None));
        let enabled = ids(&["third_party"]);
        assert!(module_allowed_by(
            "third_party",
            UID_ARTD,
            &enabled,
            &[],
            None
        ));
    }

    #[test]
    fn module_must_be_in_enabled_list() {
        let enabled = ids(&["hmah", "fusehide"]);
        assert!(module_allowed_by("hmah", 10086, &enabled, &[], None));
        assert!(!module_allowed_by("not_installed", 10086, &enabled, &[], None));
        assert!(!module_allowed_by("hmah2", 10086, &enabled, &[], None), "前缀不算命中");
    }

    // ---- v0.1-beta9 §3.4：可选的模块作用域绑定 ----

    #[test]
    fn module_scope_optional_binding() {
        let enabled = ids(&["hmah"]);
        // 有文件且命中 → 放行
        assert!(module_allowed_by("hmah", 10086, &enabled, &[], Some(&[10086, 10123])));
        // 有文件且未命中 → 拒绝
        assert!(!module_allowed_by("hmah", 10456, &enabled, &[], Some(&[10086, 10123])));
        // 有文件但为空 → 拒绝所有普通 App
        assert!(!module_allowed_by("hmah", 10086, &enabled, &[], Some(&[])));
        // 无文件 → 维持「已启用即放行」
        assert!(module_allowed_by("hmah", 10456, &enabled, &[], None));
        // root 不受作用域文件影响
        assert!(module_allowed_by("hmah", 0, &enabled, &[], Some(&[])));
        // 未启用的模块即便命中作用域文件也拒绝
        assert!(!module_allowed_by("not_installed", 10086, &enabled, &[], Some(&[10086])));
    }

    // ---- allow.list 解析 ----

    #[test]
    fn allow_rows_parse_mixed() {
        let text = "# 注释\n\nuid:1000\n2000\ncom.example.app\n*\nuid:abc\n";
        let (wildcard, uids, pkgs) = parse_allow_rows(text);
        assert!(wildcard);
        assert_eq!(uids, vec![1000, 2000]);
        assert_eq!(pkgs, vec!["com.example.app"]);
    }

    #[test]
    fn allow_rows_without_wildcard() {
        let (wildcard, uids, pkgs) = parse_allow_rows("uid:10086\n# x\n");
        assert!(!wildcard);
        assert_eq!(uids, vec![10086]);
        assert!(pkgs.is_empty());
    }

    // ---- 对端准入 ----

    #[test]
    fn root_and_system_always_allowed() {
        assert!(peer_allowed_by(0, false, &[]));
        assert!(peer_allowed_by(1000, false, &[]));
    }

    #[test]
    fn ordinary_uid_needs_membership() {
        let uids = vec![10086, 10123];
        assert!(peer_allowed_by(10086, false, &uids));
        assert!(!peer_allowed_by(10999, false, &uids));
    }

    #[test]
    fn wildcard_allows_every_uid() {
        assert!(peer_allowed_by(10999, true, &[]));
    }

    // ---- P2-A：radio / shell 无条件拒绝 ----

    #[test]
    fn radio_and_shell_denied_even_when_listed() {
        // 即便 allow.list 明确写了这两个 uid，也必须拒绝
        let uids = vec![1001, 2000, 10086];
        assert!(!peer_allowed_by(1001, false, &uids), "radio 不得通过");
        assert!(!peer_allowed_by(2000, false, &uids), "shell 不得通过");
        // 也不许被 `*` 放行
        assert!(!peer_allowed_by(1001, true, &[]));
        assert!(!peer_allowed_by(2000, true, &[]));
        // 1001..9999 这一档系统服务身份同样不给（0/1000 已在前面返回 true）
        assert!(!peer_allowed_by(1013, true, &[]), "media 等系统身份不开放");
        // 普通 App 仍按名单放行
        assert!(peer_allowed_by(10086, false, &uids));
        assert!(peer_allowed_by(10086, true, &[]));
    }

    #[test]
    fn ordinary_uid_denied_when_list_missing() {
        // 真机上 allow.list 不存在时快照为空集合 —— 普通 App 一律拒绝
        if std::path::Path::new(&allow_list_path()).exists() {
            return; // 宿主环境被污染，跳过
        }
        let a = allow_snapshot();
        assert!(!a.wildcard);
        assert!(!peer_allowed_by(10999, a.wildcard, &a.uids));
    }

    #[test]
    fn unknown_module_denied_when_lists_missing() {
        if enabled_lists()
            .iter()
            .any(|p| std::path::Path::new(p).exists())
        {
            return;
        }
        assert!(!module_allowed("some_random_module", 10086));
        assert!(module_allowed("vector_zd", 0));
    }

    // ---- v0.3.2：fork worker 并发上限 / 崩溃隔离 / 零僵尸 ----

    #[test]
    fn worker_survives_after_requesting_thread_exits() {
        // 旧病根：fork 发生在 serve_brokered_client 连接线程里，连接线程
        // 退出时 PR_SET_PDEATHSIG(SIGKILL) 会立刻杀掉 worker。现在 fork
        // 由常驻 io-spawn 执行，请求线程退出 200ms 后子进程必须
        // 仍然存活。
        let (tx, rx) = mpsc::channel::<Result<c_int, String>>();
        let requester = std::thread::Builder::new()
            .name("test-requesting-thread".into())
            .spawn(move || {
                let pid = spawn_test_child("/bin/sleep", &["0.6"]);
                let _ = tx.send(pid);
                // 请求线程立即退出；若 spawner 仍在旧线程里，子进程会被 SIGKILL。
            })
            .expect("spawn requesting thread");
        let pid = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("spawner 未回传 pid")
            .expect("spawner 拉起 /bin/sleep 失败");
        requester.join().expect("requesting thread panic");

        unsafe { libc::usleep(200_000) };
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        assert!(alive, "请求线程退出 200ms 后 worker 已被误杀");

        let mut status: libc::c_int = 0;
        let reaped = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(reaped, pid, "worker 未被回收");
    }

    #[test]
    fn worker_slots_enforce_limit_and_release() {
        let slots = WorkerSlots::new(2);
        assert_eq!(slots.active(), 0);
        assert!(slots.try_acquire());
        assert!(slots.try_acquire());
        assert_eq!(slots.active(), 2);
        assert!(!slots.try_acquire(), "超过上限必须拒绝");
        slots.release();
        assert_eq!(slots.active(), 1);
        assert!(slots.try_acquire(), "释放后应允许新 worker");
    }

    #[test]
    fn worker_entry_path_must_be_module_true_path() {
        assert_eq!(
            worker_module_id("/data/adb/modules/vector_zd/zygisk/arm64-v8a.so"),
            Some("vector_zd")
        );
        assert!(worker_module_id("/data/adb/modules/../zygisk/arm64-v8a.so").is_none());
        assert!(worker_module_id("/data/adb/modules/a/../evil.so").is_none());
        assert_eq!(
            worker_module_id("/data/adb/modules/demo/lib/arm64-v8a/libfoo.so"),
            Some("demo")
        );
        assert!(worker_module_id("/data/adb/modules/a/not-an-so").is_none());
        assert!(worker_module_id("/dev/zloader-lsposed/modules/a.so").is_none());
    }

    /// zld100-debug：本文件里所有 `fork()` 的子进程都会继承测试进程当时打开的全部 fd
    /// （含别的用例 socketpair 的 client 端），导致“对端 close 后 peer 读到 EOF”这类
    /// 断言在并行测试下随机失败。所有 fork 用例与本文件唯一的“跨进程 fd 继承敏感”用例
    /// 共享同一把互斥锁，串行化 fork 与 EOF 观察窗口。
    static FORK_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn fork_guard() -> std::sync::MutexGuard<'static, ()> {
        FORK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn precise_wait_does_not_reap_sibling() {
        let wanted = unsafe { libc::fork() };
        if wanted == 0 {
            unsafe { libc::_exit(7) };
        }
        assert!(wanted > 0);
        let sibling = unsafe { libc::fork() };
        if sibling == 0 {
            unsafe {
                libc::sleep(2);
                libc::_exit(0);
            }
        }
        assert!(sibling > 0, "fork sibling failed");

        let mut st: libc::c_int = 0;
        assert_eq!(unsafe { libc::waitpid(wanted, &mut st, 0) }, wanted);
        // 只等 wanted，不碰 sibling：sibling 仍活着，WNOHANG 必须返回 0。
        assert_eq!(unsafe { libc::waitpid(sibling, &mut st, libc::WNOHANG) }, 0);
        unsafe {
            libc::kill(sibling, libc::SIGKILL);
            libc::waitpid(sibling, &mut st, 0);
        }
    }

    extern "C" fn hold_detached_thread(_: *mut libc::c_void) -> *mut libc::c_void {
        // 300ms 足够父测试观察到“主线程已 pthread_exit 但进程仍活着”。
        unsafe { libc::usleep(300_000) };
        std::ptr::null_mut()
    }

    #[test]
    fn worker_with_detached_thread_stays_alive_until_thread_exits() {
        let _fork = fork_guard();
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let mut tid: libc::pthread_t = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::pthread_create(
                    &mut tid as *mut _,
                    std::ptr::null(),
                    hold_detached_thread,
                    std::ptr::null_mut(),
                )
            };
            if rc != 0 {
                unsafe { libc::_exit(90) };
            }
            unsafe { libc::pthread_detach(tid) };
            // 模拟 serve_module_companion 返回：主线程走 finish_worker_after_entry，
            // 若按旧逻辑 _exit(0)，进程会立刻消失；新逻辑必须等 detached 线程结束。
            finish_worker_after_entry();
        }
        assert!(pid > 0, "fork 失败: {}", std::io::Error::last_os_error());

        // 100ms 时 detached 线程还在 sleep，进程必须还活着。
        unsafe { libc::usleep(100_000) };
        let mut status: libc::c_int = 0;
        let alive = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        assert_eq!(alive, 0, "detached 线程未结束，worker 进程不能提前退出");

        // 阻塞等待：线程 300ms 结束后，pthread_exit 的主线程随最后一个线程退出。
        let reaped = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(reaped, pid, "worker 必须在后台线程结束后退出");
        assert!(libc::WIFEXITED(status), "worker 应为正常退出");
    }

    #[test]
    fn forked_worker_crash_is_reaped_without_zombie() {
        let _fork = fork_guard();
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            // 模拟第三方模块 .so 崩溃：只终止子进程，不执行任何清理逻辑
            unsafe {
                libc::raise(libc::SIGKILL);
                libc::_exit(99);
            }
        }
        assert!(pid > 0, "fork 失败: {}", std::io::Error::last_os_error());

        let mut status: libc::c_int = 0;
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(r, pid, "父进程必须收到 worker 退出");
        assert!(libc::WIFSIGNALED(status), "worker 应按信号退出");

        // 已经 wait 过的 pid 不能再被 WNOHANG 捞到；没有僵尸可回收。
        let mut status2: libc::c_int = 0;
        let r2 = unsafe { libc::waitpid(pid, &mut status2, libc::WNOHANG) };
        assert_eq!(r2, -1);
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ECHILD));
        // 父测试进程继续执行：崩溃隔离成立
        assert_eq!(1 + 1, 2);
    }

    // ---- v0.3.9：常驻 Worker 复用 / 崩溃替换 / 模块隔离 ----

    fn test_seqpair() -> (c_int, c_int) {
        let mut sv = [-1; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0, "socketpair: {}", std::io::Error::last_os_error());
        (sv[0], sv[1])
    }

    fn test_tmp_path(tag: &str) -> String {
        format!("/tmp/zl_v039_{tag}_{}", std::process::id())
    }

    /// fork 一个只接收 SCM_RIGHTS 的假 Worker：每收到一个 fd 就往文件追加一字节，
    /// 用于验证同一 PID 被复用、跨请求状态仍留在同一进程。
    fn spawn_fd_sink(path: &str) -> (c_int, c_int) {
        let c_path = CString::new(path).unwrap();
        let (parent, child) = test_seqpair();
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe { libc::close(parent) };
            let mut buf = [0u8; 32];
            loop {
                let (n, fd) = recv_msg_with_fd(child, &mut buf);
                if n <= 0 {
                    break;
                }
                if let Some(fd) = fd {
                    unsafe { libc::close(fd) };
                }
                let f = unsafe {
                    libc::open(
                        c_path.as_ptr(),
                        libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
                        0o644,
                    )
                };
                if f >= 0 {
                    unsafe {
                        libc::write(f, b"A".as_ptr() as *const c_void, 1);
                        libc::close(f);
                    }
                }
            }
            unsafe { libc::_exit(0) };
        }
        assert!(pid > 0, "fork: {}", std::io::Error::last_os_error());
        unsafe { libc::close(child) };
        (pid, parent)
    }

    fn install_fake_worker(id: &str, pid: c_int, ctrl_fd: c_int) {
        assert!(WORKER_SLOTS.try_acquire(), "测试 Worker 槽位获取失败");
        persistent_workers().lock().insert(
            id.to_string(),
            PersistentWorker { pid, ctrl_fd, path: "/tmp/test-fake.so".to_string() },
        );
    }

    fn cleanup_fake_worker(id: &str, pid: c_int) {
        remove_persistent_worker(id, pid);
        let mut status: c_int = 0;
        let _ = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    }

    #[test]
    fn persistent_worker_reuses_pid_and_keeps_state() {
        let _fork = fork_guard();
        let id = format!("v039_reuse_{}", std::process::id());
        let state = test_tmp_path("reuse");
        let _ = fs::remove_file(&state);
        let (pid, ctrl) = spawn_fd_sink(&state);
        install_fake_worker(&id, pid, ctrl);

        let (c1, peer1) = test_seqpair();
        let (c2, peer2) = test_seqpair();
        assert!(deliver_companion(c1, &id), "第一次请求必须投递到常驻 worker");
        assert!(deliver_companion(c2, &id), "第二次请求必须复用同一 worker");
        unsafe {
            libc::close(peer1);
            libc::close(peer2);
        }
        unsafe { libc::usleep(80_000) };

        let bytes = fs::read(&state).unwrap_or_default();
        assert_eq!(bytes.len(), 2, "同一 worker 必须处理两个请求，状态文件记录 2 次");
        assert_eq!(unsafe { libc::kill(pid, 0) }, 0, "复用期间 worker 不能退出");

        let pool_pid = persistent_workers().lock().get(&id).map(|w| w.pid);
        assert_eq!(pool_pid, Some(pid), "池内 PID 必须保持不变");
        cleanup_fake_worker(&id, pid);
        let _ = fs::remove_file(&state);
    }

    #[test]
    fn persistent_worker_crash_is_replaced_by_new_pid() {
        let _fork = fork_guard();
        let id = format!("v039_crash_{}", std::process::id());
        let first_state = test_tmp_path("crash_first");
        let second_state = test_tmp_path("crash_second");
        let _ = fs::remove_file(&first_state);
        let _ = fs::remove_file(&second_state);

        let (pid1, ctrl1) = spawn_fd_sink(&first_state);
        install_fake_worker(&id, pid1, ctrl1);
        let (c1, peer1) = test_seqpair();
        assert!(deliver_companion(c1, &id));
        unsafe { libc::close(peer1) };
        unsafe { libc::kill(pid1, libc::SIGKILL) };
        let mut status: c_int = 0;
        let _ = unsafe { libc::waitpid(pid1, &mut status, 0) };
        remove_persistent_worker(&id, pid1);
        assert!(persistent_workers().lock().get(&id).is_none());

        let (pid2, ctrl2) = spawn_fd_sink(&second_state);
        assert_ne!(pid1, pid2);
        install_fake_worker(&id, pid2, ctrl2);
        let (c2, peer2) = test_seqpair();
        assert!(deliver_companion(c2, &id), "崩溃后新 worker 必须能正常握手");
        unsafe { libc::close(peer2) };
        unsafe { libc::usleep(60_000) };
        assert_eq!(fs::read(&second_state).unwrap_or_default().len(), 1);
        cleanup_fake_worker(&id, pid2);
        let _ = fs::remove_file(&first_state);
        let _ = fs::remove_file(&second_state);
    }

    static MODULES_ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn temp_root_modules_dir_resolves_and_rejects_escape() {
        let _guard = MODULES_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let old_modules = std::env::var_os("ZLOADER_MODULES_DIR");
        let old_vardir = std::env::var_os("ZLOADER_VARDIR");
        let root = test_tmp_path("modules");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(format!("{root}/demo/zygisk")).unwrap();
        fs::write(format!("{root}/demo/zygisk/arm64-v8a.so"), b"test").unwrap();
        std::env::set_var("ZLOADER_MODULES_DIR", &root);
        std::env::set_var("ZLOADER_VARDIR", &root);

        let so = format!("{root}/demo/zygisk/arm64-v8a.so");
        assert_eq!(worker_module_id(&so), Some("demo"));
        assert_eq!(module_dir("demo").as_deref(), Some(format!("{root}/demo").as_str()));
        assert_eq!(companion_module_path("demo").unwrap(), so);
        assert_eq!(lsposed_uids_paths()[0], format!("{root}/lsposed_uids.list"));

        assert!(worker_module_id(&format!("{root}/../escape/zygisk/x.so")).is_none());
        assert!(worker_module_id(&format!("{root}/demo/../x.so")).is_none());
        assert!(module_dir("../escape").is_none());
        assert!(companion_module_path("../escape").is_err());

        match old_modules {
            Some(v) => std::env::set_var("ZLOADER_MODULES_DIR", v),
            None => std::env::remove_var("ZLOADER_MODULES_DIR"),
        }
        match old_vardir {
            Some(v) => std::env::set_var("ZLOADER_VARDIR", v),
            None => std::env::remove_var("ZLOADER_VARDIR"),
        }
        let _ = fs::remove_dir_all(&root);
    }

    unsafe extern "C" fn test_sync_entry_without_close(_fd: c_int) {}

    #[test]
    fn persistent_worker_closes_client_fd_after_sync_entry() {
        let _fork = fork_guard();
        let (client, peer) = test_seqpair();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            // 模拟常驻 Worker：主线程仍在 recvmsg 循环，当前处理线程是第 2 条。
            assert!(task_count() >= 2, "测试必须运行在多线程 Worker 上下文");
            serve_loaded_client(
                client,
                "v039_sync_close",
                None,
                Some(test_sync_entry_without_close as usize),
            );
        });
        started_rx.recv().unwrap();
        worker.join().unwrap();

        // entry 不主动关闭；serve_loaded_client 必须关闭 client_fd，让 peer 立即 EOF。
        let flags = unsafe { libc::fcntl(peer, libc::F_GETFL) };
        assert!(flags >= 0, "F_GETFL 失败: {}", std::io::Error::last_os_error());
        let rc = unsafe { libc::fcntl(peer, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        assert_eq!(rc, 0, "F_SETFL 失败: {}", std::io::Error::last_os_error());
        // zld100-debug：并行用例里别处的 fork 子进程会在 fork→execve 的极短窗口内
        // 继承这条 socket（两端都是 SOCK_CLOEXEC，execve 即释放）。因此把单次 read
        // 改为有界重试：真正的“未关闭”会一直 EAGAIN 直到超时，而继承副本在毫秒级消失。
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
        let mut byte = 0u8;
        let n = loop {
            let n = unsafe { libc::read(peer, &mut byte as *mut _ as *mut c_void, 1) };
            if n == 0 {
                break 0;
            }
            let err = std::io::Error::last_os_error();
            if n < 0
                && matches!(err.raw_os_error(), Some(libc::EAGAIN) | Some(libc::EWOULDBLOCK))
                && std::time::Instant::now() < deadline
            {
                unsafe { libc::usleep(2_000) };
                continue;
            }
            break n;
        };
        assert_eq!(
            n, 0,
            "client_fd 未关闭：peer read 应为 EOF(0)，实际 {n} errno={}",
            std::io::Error::last_os_error()
        );
        unsafe { libc::close(peer) };
    }

    #[test]
    fn module_a_worker_crash_does_not_affect_module_b() {
        let _fork = fork_guard();
        let a = format!("v039_iso_a_{}", std::process::id());
        let b = format!("v039_iso_b_{}", std::process::id());
        let sa = test_tmp_path("iso_a");
        let sb = test_tmp_path("iso_b");
        let _ = fs::remove_file(&sa);
        let _ = fs::remove_file(&sb);
        let (pid_a, ctrl_a) = spawn_fd_sink(&sa);
        let (pid_b, ctrl_b) = spawn_fd_sink(&sb);
        install_fake_worker(&a, pid_a, ctrl_a);
        install_fake_worker(&b, pid_b, ctrl_b);

        let (ca, peer_a) = test_seqpair();
        assert!(deliver_companion(ca, &a));
        unsafe { libc::close(peer_a) };
        unsafe { libc::kill(pid_a, libc::SIGKILL) };
        let mut status: c_int = 0;
        let _ = unsafe { libc::waitpid(pid_a, &mut status, 0) };
        remove_persistent_worker(&a, pid_a);

        // B 的 PID 与服务能力完全不受 A 崩溃影响。
        assert_eq!(persistent_workers().lock().get(&b).map(|w| w.pid), Some(pid_b));
        let (cb, peer_b) = test_seqpair();
        assert!(deliver_companion(cb, &b));
        unsafe { libc::close(peer_b) };
        unsafe { libc::usleep(60_000) };
        assert_eq!(fs::read(&sb).unwrap_or_default().len(), 1);
        assert_eq!(unsafe { libc::kill(pid_b, 0) }, 0);

        cleanup_fake_worker(&b, pid_b);
        let _ = fs::remove_file(&sa);
        let _ = fs::remove_file(&sb);
    }
}
