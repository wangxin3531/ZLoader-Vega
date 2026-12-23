
fn handle_sigterm() {
    set_lifecycle(LIFECYCLE_RELOADING);
    publish_runtime_state();
    crate::loader::tlog("[sigterm] graceful shutdown requested; state persisted".to_string());
    std::thread::sleep(Duration::from_millis(150));
}

/// v0.5.3：FNV-1a 64-bit 轻量摘要。热重载防抖只需要稳定指纹，不再把
/// allow/packages/deny/umount 全文常驻在 `last_sig` 里；内容字符串在本轮
/// 解析结束后立即释放。标签与长度前缀避免不同字段拼接碰撞。
fn fnv1a64_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    hash
}

fn fnv1a64_field(mut hash: u64, label: u8, bytes: &[u8]) -> u64 {
    hash = fnv1a64_update(hash, &[label]);
    hash = fnv1a64_update(hash, &(bytes.len() as u64).to_le_bytes());
    fnv1a64_update(hash, bytes)
}

fn hotreload_digest(
    allow_text: &str, packages_text: &str, enabled_text: &str,
    deny_text: &str, umount_text: &str, umount_exclude_text: &str,
    umount_mode_text: &str,
    expand_external: bool, omk_expand: bool, allow_all_flag: bool,
) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    hash = fnv1a64_field(hash, b'A', allow_text.as_bytes());
    hash = fnv1a64_field(hash, b'P', packages_text.as_bytes());
    hash = fnv1a64_field(hash, b'E', enabled_text.as_bytes());
    hash = fnv1a64_field(hash, b'D', deny_text.as_bytes());
    hash = fnv1a64_field(hash, b'U', umount_text.as_bytes());
    hash = fnv1a64_field(hash, b'X', umount_exclude_text.as_bytes());
    hash = fnv1a64_field(hash, b'M', umount_mode_text.as_bytes());
    let flags = (expand_external as u8) | ((omk_expand as u8) << 1) | ((allow_all_flag as u8) << 2);
    fnv1a64_update(hash, &[b'F', flags])
}

async fn spawn_allowlist_hotreload(map: std::sync::Arc<std::sync::Mutex<ScopeMap>>) {
    const DEBOUNCE: Duration = Duration::from_millis(300);
    const FALLBACK_INTERVAL: Duration = Duration::from_secs(30);

    let state = state_dir().to_string();
    crate::scope_guard::reconcile_and_heal(&state);
    let allow_path = format!("{state}/allow.list");
    let deny_path = format!("{state}/{}", common::scope::DENY_LIST_NAME);
    let sys_flag_path = format!("{state}/use_system_linker.flag");
    let expand_path = format!("{state}/expand_external_scope.flag");
    let allow_all_path = format!("{state}/allow_all.flag");
    let enabled_path = format!("{state}/enabled_modules.list");
    let umount_path = format!("{state}/umount.list");
    let umount_exclude_path = format!("{state}/umount_exclude.list");
    let umount_mode_path = format!("{state}/umount.mode");
    let log_path = format!("{state}/seed.log");

    let log = |line: String| {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&log_path) {
            let _ = writeln!(f, "[hotreload] {line}");
        }
    };

    // 只在这些文件元数据变化时才读盘：packages.list 在真机上 200KB+，
    // 每 1.5s 无条件重读会白烧 I/O 与堆分配。R5 改为事件驱动后，这里只
    // 在 inotify 唤醒/30s 兜底后做一次元数据比对。
    let mut watch_paths = vec![
        allow_path.clone(),
        deny_path.clone(),
        PACKAGES_LIST.to_string(),
        sys_flag_path.clone(),
        expand_path.clone(),
        allow_all_path.clone(),
        enabled_path.clone(),
        umount_path.clone(),
        umount_exclude_path.clone(),
        umount_mode_path.clone(),
    ];
    let initial_modules = enabled_module_ids();
    watch_paths.extend(module_scope_watch_paths(&initial_modules));
    let mut watch = HotreloadWatch::new(watch_paths.clone());

    // R5：inotify 监听父目录。IN_NONBLOCK + AsyncFd 让空闲期直接睡眠，
    // 不再每 1.5 秒空转；目录集合按每次事件重算并补挂新目录。
    let mut watched_dirs: BTreeSet<String> = BTreeSet::new();
    let inotify = match InotifyFd::new() {
        Ok(fd) => {
            for dir in hotreload_watch_dirs(&state, &initial_modules) {
                if add_inotify_watch(fd.as_raw_fd(), &dir) {
                    watched_dirs.insert(dir);
                }
            }
            if watched_dirs.is_empty() {
                log("backend: (poll-30s fallback); no watchable directory".to_string());
                None
            } else {
                match AsyncFd::new(fd) {
                    Ok(async_fd) => Some(async_fd),
                    Err(err) => {
                        log(format!("backend: (poll-30s fallback); AsyncFd init failed: {err}"));
                        None
                    }
                }
            }
        }
        Err(err) => {
            log(format!("backend: (poll-30s fallback); inotify_init1 failed: {err}"));
            None
        }
    };
    let backend = if inotify.is_some() {
        "inotify backend"
    } else {
        "poll-30s fallback"
    };
    log(format!("backend: ({backend})"));

    // v0.5.3：记录上一次应用的 FNV-1a 64 位摘要，不再常驻 allow/packages/
    // deny/umount 全文。WebUI 原子替换文件时 mtime 可能不变，摘要仍能防抖。
    let mut last_sig: Option<u64> = None;
    // WebUI 的「装载路径」也要跟开关文件联动，不能只在启动时 publish 一次。
    let mut last_loader_mode = loader::use_elf_loader_enabled();

    loop {
        if let Some(async_fd) = inotify.as_ref() {
            let mut guard = match async_fd.readable().await {
                Ok(g) => g,
                Err(err) => {
                    log(format!("inotify readable failed: {err}; retry in 30s"));
                    tokio::time::sleep(FALLBACK_INTERVAL).await;
                    continue;
                }
            };
            let n = drain_inotify(async_fd.as_raw_fd());
            guard.clear_ready();
            if n == 0 {
                continue; // 虚假可读，继续深度等待
            }
            // 300ms 防抖合并：WebUI 连续写多个文件时只做一次 scope 重建。
            tokio::time::sleep(DEBOUNCE).await;
            let _ = drain_inotify(async_fd.as_raw_fd());
        } else {
            // 降级兜底：30s 低频轮询，较原 1.5s 减少 95% 唤醒。
            tokio::time::sleep(FALLBACK_INTERVAL).await;
        }

        // enabled_modules.list 变化会带来新的 scopes/<id>.list；事件后重建
        // 文件监听集合，并把新出现的目录补挂到 inotify。
        let modules = enabled_module_ids();
        let mut paths = watch_paths.clone();
        paths.extend(module_scope_watch_paths(&modules));
        watch.replace_paths(paths);

        if let Some(async_fd) = inotify.as_ref() {
            // 目录被删/重建后旧 watch 已随 IN_IGNORED 消失，先剔除失效项再补挂。
            watched_dirs.retain(|d| std::path::Path::new(d).is_dir());
            for dir in hotreload_watch_dirs(&state, &modules) {
                if !watched_dirs.contains(&dir)
                    && add_inotify_watch(async_fd.as_raw_fd(), &dir)
                {
                    watched_dirs.insert(dir);
                }
            }
        }

        if !watch.changed() {
            continue; // 元数据没变，连 read_to_string 都不做
        }

        let loader_mode = loader::use_elf_loader_enabled();
        if loader_mode != last_loader_mode {
            publish_runtime_state();
            log(format!("loader_mode changed: {} -> {}", if last_loader_mode { "elf_loader" } else { "default" }, if loader_mode { "elf_loader" } else { "default" }));
            last_loader_mode = loader_mode;
        }

        let allow_text = std::fs::read_to_string(&allow_path).unwrap_or_default();
        let packages_text = std::fs::read_to_string(PACKAGES_LIST).unwrap_or_default();
        let deny_text = std::fs::read_to_string(&deny_path).unwrap_or_default();
        let umount_text = std::fs::read_to_string(&umount_path).unwrap_or_default();
        let umount_exclude_text = std::fs::read_to_string(&umount_exclude_path).unwrap_or_default();
        let umount_mode_text = std::fs::read_to_string(&umount_mode_path).unwrap_or_default();
        let expand_external = std::path::Path::new(&expand_path).exists()
            || common::scope::expand_flag_present(common::scope::AUTO_EXPAND_EXTERNAL_FLAG);
        let omk_expand = common::scope::expand_flag_present(common::scope::OMK_EXPAND_FLAG);
        let allow_all_flag = std::path::Path::new(&allow_all_path).exists();

        // 签名里放"算出来的扩白结果"而不只是模块名：OMK 的 injector.toml、
        // FuckGetPriority 的 config 与 scopes/*.list 都是用户随时会改的文件，
        // 只盯模块名的话改完这些配置要等重启才生效。
        let extra = extra_scope_entries(&modules, expand_external)
            .into_iter().map(|e| e.entry).collect::<Vec<_>>().join("\n");
        let categories_text = std::fs::read_to_string(
            format!("{state}/module_categories.state"),
        ).unwrap_or_default();
        let enabled_text = format!("{}\n--\n{}\n--\n{}", modules.join("\n"), extra, categories_text);
        let sig = hotreload_digest(
            &allow_text, &packages_text, &enabled_text, &deny_text,
            &umount_text, &umount_exclude_text, &umount_mode_text,
            expand_external, omk_expand, allow_all_flag,
        );

        if last_sig == Some(sig) {
            continue; // 内容没变，不写 map、不写日志；本轮全文字符串在此释放
        }

        // F1+F2：每次配置刷新先核对模块安装态并自愈脏全局卸载清单。
        crate::scope_guard::reconcile_and_heal(&state);
        let plan = scope_plan(&allow_text, expand_external);
        // 分流清单只跟原始 allow.list（已过 deny）走，扩白目标不加载 LSPosed。
        refresh_lsposed_uids(&plan.base_entries, &packages_text, "hotreload");
        write_scope_detail(&plan, &packages_text);
        let (wanted_keys, mut want_allow_all) = parse_scope_keys(&plan.merged, &packages_text);
        want_allow_all |= allow_all_flag;
        if umount_has_wildcard(&umount_text) {
            warn!("umount.list 含 *，通配符不安全，已忽略");
        }
        if umount_has_wildcard(&umount_exclude_text) {
            warn!("umount_exclude.list 含 *，通配符不安全，已忽略");
        }
        let umount_entries = crate::umount::parse_umount_list(&umount_text);
        let umount_uids = crate::umount::resolve_umount_uids(&umount_entries, &packages_text);
        let umount_scope = install_umount_uids(umount_uids);
        let exclude_entries = crate::umount::parse_umount_list(&umount_exclude_text);
        let exclude_uids = crate::umount::resolve_umount_uids(&exclude_entries, &packages_text);
        let exclude_scope = install_umount_excluded_uids(exclude_uids);
        let mode = parse_umount_mode(&umount_mode_text);
        UMOUNT_MODE.store(mode as u8, Ordering::Relaxed);
        if mode == UmountMode::Off {
            // v0.5.3 R2：热重载协程本身是 Tokio 任务，不能同步等待 80ms
            // 助手退出窗口；交给 blocking pool，避免占死仅剩 2 条 worker 线程。
            let _ = tokio::task::spawn_blocking(crate::umount::shutdown_worker);
        }
        let umount_keys: HashSet<i32> = match mode {
            UmountMode::Custom => current_umount_uids().iter().map(|uid| *uid | UID_KEY_TAG).collect(),
            UmountMode::Global => current_umount_excluded_uids().iter().map(|uid| *uid | UID_KEY_TAG).collect(),
            UmountMode::Off => HashSet::new(),
        };
        // 锁内只做同步 map 操作，不跨 await
        let (added, removed, total) = {
            let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
            apply_scope_map(&mut guard, &wanted_keys, want_allow_all, &umount_keys,
                            mode == UmountMode::Global)
        };

        last_sig = Some(sig);
        // 关键修复：apply_scope_map 后立刻刷新 runtime_state，概览页与卸载页
        // 共用同一份 umount_mode/scope/checked/ok，不再等 5 秒节流而滞后。
        publish_runtime_state();
        log(format!(
            "applied: added={added} removed={removed} total={total} allow_all={want_allow_all} umount_mode={} umount_scope={umount_scope} umount_exclude_scope={exclude_scope} uids={} denied={} expand_external={} ({backend})",
            umount_mode_label(mode), wanted_keys.len(), plan.denied.len(), plan.expand_external
        ));
        for d in &plan.denied {
            log(format!("denied: {d}"));
        }
        info!("[hotreload] applied added={added} removed={removed} total={total} allow_all={want_allow_all} umount_mode={} denied={}", umount_mode_label(mode), plan.denied.len());
    }
}

/// 读 `/proc/<pid>/status` 的 real uid（第一行 `Uid:` 的第一个字段）。
fn proc_uid(pid: i32) -> Option<u32> {
    let txt = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in txt.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// 找正在运行的 system_server：cmdline 第一个参数必须**精确等于** `system_server`，
/// 且 real uid 必须是 1000。两者缺一不可 —— 只按名字匹配会被同名 App 骗到，
/// 只按 uid 匹配会把一堆 system 进程都算进来。
fn find_running_system_server() -> Option<i32> {
    for entry in std::fs::read_dir("/proc").ok()? {
        let Ok(entry) = entry else { continue };
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else { continue };
        let argv0 = cmdline.split(|b| *b == 0).next().unwrap_or(&[]);
        if argv0 != b"system_server" {
            continue;
        }
        if proc_uid(pid) == Some(1000) {
            return Some(pid);
        }
    }
    None
}

/// 开机后热拉起场景：等 eBPF 监控循环稳定，再对 system_server 做一次重入。
///
/// 为什么要重试：`service.sh` 拉起 zloader 的时刻，system_server 可能还没把
/// 目标库映射进来（或者刚 fork 完还在 exec 中）。每 2 秒试一次、最多 15 次，
/// 命中即停；全部落空只记一条 warn，不影响主循环与常驻行为。
async fn late_inject_system_server(bridge: String) {
    for attempt in 1..=15 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let Some(pid) = find_running_system_server() else {
            if attempt == 15 {
                crate::loader::tlog("[late-inject-ss] system_server not found after 30s");
            }
            continue;
        };
        let b = bridge.clone();
        let res = task::spawn_blocking(move || crate::loader::reinject_pid(pid, &b)).await;
        match res {
            Ok(Ok(msg)) => {
                crate::loader::tlog(format!("[late-inject-ss] pid={pid} ok: {msg}"));
                info!("[late-inject-ss] pid={pid} ok");
                return;
            }
            Ok(Err(err)) => {
                crate::loader::tlog(format!("[late-inject-ss] pid={pid} failed: {err:#}"));
                warn!("[late-inject-ss] pid={pid} failed: {err:#}");
                return;
            }
            Err(join) => {
                crate::loader::tlog(format!("[late-inject-ss] join error: {join}"));
                return;
            }
        }
    }
}

/// v1.4.0：Vector-ZD ↔ ZLoader-Vega 专属直连通道。
/// 监听 /dev/zloader-lsposed/scope.sock，短连接行协议：
///   SYNC_SCOPE\n  然后每行 uid:<N> / 包名 / *  END\n
/// 收到后立即原子刷新 eBPF map + 原子写回 allow.list，回复 OK added=A removed=R total=T\n。
/// v0.5.9-R2：scope.sock 父目录必须无条件落到 0755 root:root。
/// 极早启动环境可能继承 umask 000；仅在 create_dir_all 后依赖 umask 会留下 0777。
/// chmod 失败视为致命，直接不建 socket，避免把过宽目录暴露给非 root 主体。
fn ensure_scope_dir(parent: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(parent)?;
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755))?;
    if let Ok(cp) = CString::new(parent.to_string_lossy().as_bytes()) {
        unsafe { libc::chown(cp.as_ptr(), 0, 0) };
    }
    Ok(())
}

async fn spawn_scope_server(map: std::sync::Arc<std::sync::Mutex<ScopeMap>>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let state = state_dir().to_string();
    let allow_path = format!("{state}/allow.list");
    let log_path = format!("{state}/seed.log");

    let log = |line: String| {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&log_path) {
            let _ = writeln!(f, "[scope.sock] {line}");
        }
    };

    if let Some(parent) = std::path::Path::new(SCOPE_SOCK).parent() {
        if let Err(e) = ensure_scope_dir(parent) {
            log(format!("scope dir 0755 setup failed: {e}; scope.sock server disabled"));
            return;
        }
    }

    // v0.1-beta10：zloader 与 vectord 均运行在 su 域，直接以原生 su 上下文建 socket，
    // 不写自定义 sockcreate，零 SELinux 策略污染；安全边界继续由 0660 root:root +
    // SO_PEERCRED (uid==0 || (uid==1000 && gid==0)) 双重守住。
    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        log("socket() failed, scope.sock server disabled".into());
        return;
    }

    let _ = std::fs::remove_file(SCOPE_SOCK);
    let cpath = match std::ffi::CString::new(SCOPE_SOCK) {
        Ok(p) => p,
        Err(_) => return,
    };
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = cpath.as_bytes_with_nul();
    if bytes.len() > addr.sun_path.len() {
        unsafe { libc::close(raw_fd) };
        log("scope.sock path too long".into());
        return;
    }
    for (i, b) in bytes.iter().enumerate() {
        addr.sun_path[i] = *b as libc::c_char;
    }
    let addr_len = (std::mem::size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
    if unsafe { libc::bind(raw_fd, &addr as *const _ as *const libc::sockaddr, addr_len) } != 0 {
        unsafe { libc::close(raw_fd) };
        log(format!("bind scope.sock failed: {}", std::io::Error::last_os_error()));
        return;
    }
    // v0.1-beta7 热修（修订版）：0660 root:root —— vectord 降权后的身份是
    // euid=1000 / egid=0 / ruid=0（VectorDaemon.kt 只有 seteuid，全程无 setgid/setegid）。
    // connect() 的 DAC 用 fsgid=0 做 MAY_WRITE 检查，所以属组必须是 root(0)，0660 的
    // 组写位才会放行它；绝不能 chown 0:1000 —— 那既匹配不到 vectord(gid 非 1000)，
    // 又会把 gid 恰为 1000 的 system_server 放进写作用域通道（见热修报告附录 B）。
    // 其余主体在 DAC 层全部 EACCES：system_server/共享 uid(1000:1000)、shell(2000)、
    // radio(1001)、普通 App(>=10000) 的 fsgid 均非 0。
    unsafe {
        libc::chmod(cpath.as_ptr(), 0o660);
        libc::chown(cpath.as_ptr(), 0, 0);
    }
    if unsafe { libc::listen(raw_fd, 16) } != 0 {
        unsafe { libc::close(raw_fd) };
        log("listen scope.sock failed".into());
        return;
    }

    // 移交给 tokio 管理（FromRawFd -> UnixListener::from_std）
    use std::os::unix::net::UnixListener as StdUnixListener;
    use std::os::fd::FromRawFd;
    let std_listener = unsafe { StdUnixListener::from_raw_fd(raw_fd) };
    let listener = match tokio::net::UnixListener::from_std(std_listener) {
        Ok(l) => l,
        Err(e) => {
            log(format!("tokio UnixListener::from_std failed: {e}"));
            return;
        }
    };

    log("scope.sock server listening (0660 root:root, zero-sepolicy)".into());

    loop {
        let (stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                log(format!("accept failed: {e}"));
                continue;
            }
        };
        // P1-C / beta7 热修（修订版）：accept 之后立刻按 SO_PEERCRED 核真实 (uid, gid)。
        // 放行 euid==0（root），或 euid==1000 且 egid==0（= root 拉起后仅 seteuid 的 vectord）。
        // 双字段缺一不可：裸放行 uid==1000 会把 gid=1000 的 system_server（所有第三方
        // 模块与 LSPlant hook 的宿主）也放进可重写 allow.list / eBPF map 的通道。
        //
        // 文件权限 0660 root:root 是 DAC 层的闸（挡普通 App/radio/shell/system_server），
        // 但它挡不住 ① root 域里被攻破的进程；② 某些 ROM 上 su 域内 setuid 后丢权限的进程。
        // 作用域被改写的后果是注入范围整体被接管，所以这里必须再做身份核验 —— 非授权
        // 主体直接 close，一个字节都不回（连"你被拒绝了"都不告诉对方）。
        match peer_cred(&stream) {
            Some(c) if c.uid == 0 || (c.uid == 1000 && c.gid == 0) => {}
            Some(c) => {
                log(format!("[scope.sock] 拒绝非授权客户端: uid={} gid={}", c.uid, c.gid));
                continue;
            }
            None => {
                log("[scope.sock] 取不到对端凭据，关闭连接".into());
                continue;
            }
        }
        let mut reader = BufReader::new(stream);
        let mut first = String::new();
        let mut entries: Vec<String> = Vec::new();

        let ok = loop {
            first.clear();
            let n = match reader.read_line(&mut first).await {
                Ok(n) => n,
                Err(_) => break false,
            };
            if n == 0 {
                break false;
            }
            let line = first.trim_end_matches(['\r', '\n']).to_string();
            if line == "SYNC_SCOPE" {
                continue;
            }
            if line == "END" {
                break true;
            }
            entries.push(line);
        };
        if !ok {
            continue;
        }

        let packages_text = std::fs::read_to_string(PACKAGES_LIST).unwrap_or_default();
        let expand_external = common::scope::expand_flag_present(
            common::scope::AUTO_EXPAND_EXTERNAL_FLAG,
        );
        let plan = scope_plan(&entries.join("\n"), expand_external);
        let (wanted_keys, want_allow_all) = parse_scope_keys(&plan.merged, &packages_text);
        refresh_umount_mode();
        refresh_umount_manifest();
        let mode = current_umount_mode();
        let umount_keys: HashSet<i32> = match mode {
            UmountMode::Custom => current_umount_uids().iter().map(|uid| *uid | UID_KEY_TAG).collect(),
            UmountMode::Global => current_umount_excluded_uids().iter().map(|uid| *uid | UID_KEY_TAG).collect(),
            UmountMode::Off => HashSet::new(),
        };
        let (added, removed, total) = {
            let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
            apply_scope_map(&mut guard, &wanted_keys, want_allow_all, &umount_keys,
                            mode == UmountMode::Global)
        };
        let _ = atomic_write_allow(&allow_path, &entries);
        // scope.sock 是 Vector-ZD 推作用域的主通道，分流清单只跟原始条目走。
        refresh_lsposed_uids(&plan.base_entries, &packages_text, "scope.sock");
        write_scope_detail(&plan, &packages_text);

        log(format!(
            "SYNC_SCOPE: added={added} removed={removed} total={total} entries={} allow_all={want_allow_all} umount_mode={} denied={} expand_external={}",
            entries.len(), umount_mode_label(mode), plan.denied.len(), plan.expand_external
        ));
        for d in &plan.denied {
            log(format!("denied: {d}"));
        }
        info!("[scope.sock] SYNC_SCOPE added={added} removed={removed} total={total} denied={}", plan.denied.len());

        let reply = format!("OK added={added} removed={removed} total={total}\n");
        let _ = reader.write_all(reply.as_bytes()).await;
        let _ = reader.flush().await;
    }
}


// ============================================================================
// v0.2.1：事件通道抽象（RingBuf / PerfEventArray 双轨）
// ============================================================================

enum EventSource {
    Ring(AsyncFd<RingBuf<MapData>>),
    Perf(tokio::sync::mpsc::UnboundedReceiver<EbpfEvent>),
}

impl EventSource {
    async fn next_event(&mut self) -> Result<EbpfEvent> {
        match self {
            EventSource::Ring(fd) => loop {
                let mut lock = fd.readable_mut().await.with_context(|| {
                    format!(
                        "ring buffer 读取失败（不可恢复）：pid={}",
                        process::id()
                    )
                })?;
                if let Some(entry) = lock.get_inner_mut().next() {
                    let buffer: [u8; size_of::<EbpfEvent>()] = (*entry)
                        .try_into()
                        .context("ring buffer 事件长度与 EbpfEvent 不符")?;
                    let event: EbpfEvent = unsafe { mem::transmute(buffer) };
                    return Ok(event);
                }
                lock.clear_ready();
            },
            EventSource::Perf(rx) => rx.recv().await.context("perf 事件通道已关闭"),
        }
    }
}

/// `/sys/devices/system/cpu/online` 形如 `0-7` 或 `0,2-3`。
fn online_cpu_ids() -> Vec<u32> {
    let mut out = Vec::new();
    if let Ok(txt) = std::fs::read_to_string("/sys/devices/system/cpu/online") {
        for part in txt.trim().split(',') {
            if let Some((a, b)) = part.split_once('-') {
                if let (Ok(a), Ok(b)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                    for c in a..=b {
                        out.push(c);
                    }
                }
            } else if let Ok(v) = part.trim().parse::<u32>() {
                out.push(v);
            }
        }
    }
    if out.is_empty() {
        out.push(0);
    }
    out
}

/// 每个在线 CPU 开一个 perf buffer、各起一个 tokio 任务，事件汇入 mpsc。
/// 事件体由 aya 去掉 perf header 后只剩 EbpfEvent 本体，不再有 4 字节长度前缀。
fn spawn_perf_consumers(
    mut map: AsyncPerfEventArray<MapData>,
) -> Result<tokio::sync::mpsc::UnboundedReceiver<EbpfEvent>> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    for cpu in online_cpu_ids() {
        let mut buf = match map.open(cpu, None) {
            Ok(b) => b,
            Err(err) => {
                warn!("perf buffer cpu {cpu} open 失败（跳过）: {err}");
                continue;
            }
        };
        let tx = tx.clone();
        task::spawn(async move {
            let mut buffers: Vec<BytesMut> = (0..8)
                .map(|_| BytesMut::with_capacity(size_of::<EbpfEvent>()))
                .collect();
            loop {
                match buf.read_events(&mut buffers).await {
                    Ok(events) => {
                        for b in buffers.iter().take(events.read) {
                            if b.len() < size_of::<EbpfEvent>() {
                                continue;
                            }
                            let event: EbpfEvent =
                                unsafe { std::ptr::read_unaligned(b.as_ptr() as *const EbpfEvent) };
                            if tx.send(event).is_err() {
                                return;
                            }
                        }
                    }
                    Err(err) => {
                        error!("perf 事件读取失败（不可恢复）: {err}");
                        return;
                    }
                }
            }
        });
    }
    drop(tx);
    Ok(rx)
}

// ============================================================================
// v0.2.1：按需 load/attach 的 uprobe 与 tracepoint 启动
// ============================================================================

fn load_uprobe(bpf: &mut Ebpf) -> Result<()> {
    let program: &mut UProbe = bpf
        .program_mut("handle_specialize_common")
        .context("uprobe 程序缺失")?
        .try_into()?;
    program.load().context("uprobe 程序 load 失败")
}

fn attach_uprobe64(
    bpf: &mut Ebpf,
    addr: u64,
    lib: &str,
) -> Result<aya::programs::uprobe::UProbeLinkId> {
    let program: &mut UProbe = bpf
        .program_mut("handle_specialize_common")
        .context("uprobe 程序缺失")?
        .try_into()?;
    program
        .attach(None, addr, lib, None)
        .context("uprobe attach 失败")
}

fn attach_uprobe32(
    bpf: &mut Ebpf,
    offset: u64,
    lib: &str,
) -> Result<aya::programs::uprobe::UProbeLinkId> {
    let program: &mut UProbe = bpf
        .program_mut("handle_specialize_common")
        .context("uprobe 程序缺失")?
        .try_into()?;
    program
        .attach(None, offset, lib, None)
        .context("uprobe32 attach 失败")
}

fn start_tracepoint_engine(bpf: &mut Ebpf) -> Result<TracePointLinkId> {
    let program: &mut TracePoint = bpf
        .program_mut("handle_sys_exit_setresuid")
        .context("tracepoint 程序缺失")?
        .try_into()?;
    program.load().context("tracepoint 程序 load 失败")?;
    program
        .attach("raw_syscalls", "sys_exit")
        .context("tracepoint attach 失败")
}

/// v0.4.6：kallsyms 里是否真的存在这个符号（按空白分词精确匹配，
/// 避免把注释或 `__arm64_sys_setresgid` 误判成 `__sys_setresgid`）。
fn kallsyms_has_symbol(kallsyms: &str, name: &str) -> bool {
    kallsyms
        .lines()
        .any(|line| line.split_whitespace().any(|field| field == name))
}

/// v0.4.6：kretprobe 目标选择。
///
/// `__sys_setresgid` 是架构无关的公共实现，优先挂它即可同时覆盖 64 位与
/// 32 位 compat 调用；没有时退到 arm64 包装符号，并在存在 32 位 zygote
/// 且 kallsyms 暴露 compat 包装时追加 `__arm64_compat_sys_setresgid32`。
/// x86_64 仅作为宿主/模拟器兜底；空列表表示该级不可用。
fn select_setresgid_kprobe_targets(
    kallsyms: &str,
    has_32bit: bool,
) -> Vec<&'static str> {
    if kallsyms_has_symbol(kallsyms, "__sys_setresgid") {
        return vec!["__sys_setresgid"];
    }
    if kallsyms_has_symbol(kallsyms, "__arm64_sys_setresgid") {
        let mut targets = vec!["__arm64_sys_setresgid"];
        if has_32bit
            && kallsyms_has_symbol(kallsyms, "__arm64_compat_sys_setresgid32")
        {
            targets.push("__arm64_compat_sys_setresgid32");
        }
        return targets;
    }
    if kallsyms_has_symbol(kallsyms, "__x64_sys_setresgid") {
        return vec!["__x64_sys_setresgid"];
    }
    Vec::new()
}

fn read_kernel_kallsyms() -> String {
    std::fs::read_to_string("/proc/kallsyms").unwrap_or_default()
}

/// v0.4.6：fexit 引擎。BTF Trampoline 需要内核 BTF；BTF 不可用时直接报错，
/// 由调用方降级到 kretprobe，而不是带着空 BTF 硬加载。
fn start_fexit_engine(bpf: &mut Ebpf, btf_ready: bool) -> Result<FExitLinkId> {
    if !btf_ready {
        bail!("内核 BTF 不可用，fexit/BTF Trampoline 不可加载");
    }
    let btf = Btf::from_sys_fs().context("读取 /sys/kernel/btf/vmlinux 失败")?;
    let program: &mut FExit = bpf
        .program_mut("handle_fexit_setresgid")
        .context("fexit 程序缺失")?
        .try_into()?;
    program
        .load("__sys_setresgid", &btf)
        .context("fexit load(__sys_setresgid) 失败")?;
    program.attach().context("fexit attach 失败")
}
