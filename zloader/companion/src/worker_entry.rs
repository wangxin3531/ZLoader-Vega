

/// 宿主测试专用：通过同一条 io-spawn 线程拉起任意命令，
/// 用于验证“请求线程退出后子进程仍存活”。仅 test 构建可见。
#[cfg(test)]
fn spawn_test_child(exe: &str, args: &[&str]) -> Result<c_int, String> {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    request_spawn("test", exe, owned, -1).map_err(|e| match e {
        SpawnError::NotSent(s) => format!("not sent: {s}"),
        SpawnError::Spawner(s) => format!("spawner: {s}"),
    })
}

/// 统计当前线程组任务数（`/proc/self/task` 目录项）。读取失败按 1 处理，
/// 保持旧行为 `_exit(0)`，绝不让一次诊断失败把 worker 永久挂住。
fn task_count() -> usize {
    std::fs::read_dir("/proc/self/task")
        .map(|rd| rd.filter_map(|e| e.ok()).count())
        .unwrap_or(1)
        .max(1)
}

/// 解析子进程入口参数。返回 None 表示不是内部 worker 调用。
fn worker_module_id(path: &str) -> Option<&str> {
    // v0.3.4：允许 <modules_root>/<id>/<任意相对路径>.so。
    // v0.4.5：模块根由 modules_roots() 决定，纯临时 Root 也能解析。
    // 仍严格拒绝 ..、空组件与非法 module_id。
    for root in modules_roots() {
        let prefix = format!("{root}/");
        let Some(rest) = path.strip_prefix(&prefix) else {
            continue;
        };
        let (id, rel) = rest.split_once('/')?;
        if !valid_module_id(id) || rel.is_empty() || !rel.ends_with(".so") {
            return None;
        }
        if rel.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
            return None;
        }
        return Some(id);
    }
    None
}

/// 内部子进程入口：`zloader --companion-worker <module_so_path> <client_fd_num>`。
/// 必须由 `main()` 在初始化 tokio / logger 之前调用。
pub fn maybe_run_companion_worker() -> Option<i32> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let flag = args.get(1)?;
    let persistent = match flag.as_os_str().to_str()? {
        "--companion-worker" => false,
        "--companion-worker-daemon" => true,
        _ => return None,
    };
    let flag_name = if persistent {
        "--companion-worker-daemon"
    } else {
        "--companion-worker"
    };
    if args.len() != 4 {
        eprintln!("zloader: invalid {flag_name} argc={}", args.len());
        return Some(127);
    }
    let Some(path) = args[2].to_str() else {
        eprintln!("zloader: {flag_name} path is not UTF-8");
        return Some(127);
    };
    let Ok(fd) = args[3].to_str().unwrap_or("").parse::<c_int>() else {
        eprintln!("zloader: {flag_name} fd is invalid");
        return Some(127);
    };
    if fd < 0 || fd > 65535 {
        eprintln!("zloader: {flag_name} fd out of range: {fd}");
        return Some(127);
    }
    let Some(id) = worker_module_id(path) else {
        eprintln!("zloader: {flag_name} path rejected: {path}");
        return Some(127);
    };

    // W3（ZLD-100）：分离式短命派发（ksud 一类外部拉起方）不希望父进程退出
    // 时被内核连坐，可用 `ZLD_NO_PDEATHSIG=1` 显式关掉。未设置时保持 v0.6.0
    // 的 `PR_SET_PDEATHSIG(SIGKILL)` 行为，零回归。
    let no_pdeathsig = std::env::var_os("ZLD_NO_PDEATHSIG")
        .map(|v| v == "1")
        .unwrap_or(false);
    unsafe {
        if !no_pdeathsig {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
            if libc::getppid() == 1 {
                libc::_exit(0);
            }
        }
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    if persistent {
        return Some(serve_persistent_worker(path, fd));
    }
    log(&format!(
        "=== zloader companion worker pid={} fd={fd} id={id} ===",
        std::process::id()
    ));
    serve_module_companion(fd, id, path);

    // v0.3.2beta4 P0：模块可能在 entry 内 pthread_create + pthread_detach
    // 起后台监听线程（Kill UID Seccomp 的 seccomp_unotify）。直接 _exit(0)
    // 会把后台线程一起带走，受保护 App 无法启动。
    //
    // /proc/self/task 是 Linux 线程组的权威视图：只数目录项，不依赖 libc/pthread
    // 内部状态。entry 返回时仍有 >1 个任务，说明模块留下了活线程；主线程必须
    // pthread_exit(NULL)，让进程在所有线程自然结束后再退出。没有后台线程的
    // 一次性 companion 仍然 _exit(0) 秒退，零残留。
    finish_worker_after_entry();
}

/// entry 返回后的进程收尾。抽成独立函数是为了宿主机测试能直接验证
/// “detached 线程仍活着 → 主线程 pthread_exit，进程不退出”这一语义。
fn finish_worker_after_entry() -> ! {
    let tasks = task_count();
    if tasks > 1 {
        log(&format!(
            "=== zloader companion worker pid={} keepalive: tasks={tasks} ===",
            std::process::id()
        ));
        #[cfg(target_os = "android")]
        unsafe { libc::pthread_exit(std::ptr::null_mut()) };
        // 宿主机 glibc 的 pthread_exit 会抛 __forced_unwind，穿过 Rust 测试
        // catch_unwind 时触发 "exception not rethrow"；测试环境改用等价轮询：
        // 主线程不退出，直到 /proc/self/task 只剩自己。Android 生产路径仍走
        // bionic pthread_exit，行为与工单一致。
        #[cfg(not(target_os = "android"))]
        loop {
            unsafe { libc::usleep(10_000) };
            if task_count() <= 1 {
                unsafe { libc::_exit(0) };
            }
        }
    }
    unsafe { libc::_exit(0) };
}

// ---------------------------------------------------------------------------
// v0.3.9：常驻 Worker 进程侧
//
// 进程启动只 dlopen/dlsym 一次，之后阻塞在 recvmsg(ctrl_fd) 上；父进程
// 用 SCM_RIGHTS 投递 client_fd。每个 client 一个轻量线程，进程本身不会
// 因为某个模块 entry 崩溃而拖垮主守护。
// ---------------------------------------------------------------------------

struct LoadedCompanion {
    /// 保持 dlopen 句柄存活到进程结束；字段只用于所有权表达。
    _handle: *mut c_void,
    zn_connected: Option<usize>,
    entry: Option<usize>,
}

fn load_companion(path: &str, id: &str) -> Result<LoadedCompanion, String> {
    let c_path = CString::new(path).map_err(|_| format!("[mod:{id}] 路径含 NUL"))?;
    // 任务书要求常驻 Worker 只执行一次 RTLD_NOW | RTLD_LOCAL。
    let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        return Err(format!("[mod:{id}] dlopen {path} 失败: {}", dlerror_string()));
    }

    let zn_name = CString::new("zn_companion_module").unwrap();
    let zn_sym = unsafe { libc::dlsym(handle, zn_name.as_ptr()) };
    let zn = if zn_sym.is_null() {
        None
    } else {
        parse_zn_companion(id, path, zn_sym)
    };

    let entry_name = CString::new("zygisk_companion_entry").unwrap();
    let entry_sym = unsafe { libc::dlsym(handle, entry_name.as_ptr()) };
    if zn.is_none() && entry_sym.is_null() {
        unsafe { libc::dlclose(handle) };
        return Err(format!(
            "[mod:{id}] {path} 无 zygisk_companion_entry/zn_companion_module"
        ));
    }

    if let Some(zn) = &zn {
        call_zn_loaded(zn);
    }
    let entry = if entry_sym.is_null() { None } else { Some(entry_sym as usize) };
    log(&format!(
        "[mod:{id}] persistent worker loaded once path={path} entry={entry:?} zn={}",
        zn.as_ref().map(|z| z.version).unwrap_or(0)
    ));
    Ok(LoadedCompanion {
        _handle: handle,
        zn_connected: zn.map(|z| z.connected),
        entry,
    })
}

/// 在常驻 Worker 内处理单个 client（一个线程一次，不重复 dlopen）。
fn serve_loaded_client(
    client_fd: c_int,
    id: &str,
    zn_connected: Option<usize>,
    entry: Option<usize>,
) {
    if let Some(addr) = zn_connected {
        let connected: unsafe extern "C" fn(c_int) = unsafe { std::mem::transmute(addr) };
        unsafe { connected(client_fd) };
        // ZN onModuleConnected 接管 fd；不能在这里 close。
        log(&format!("[mod:{id}] onModuleConnected 返回（常驻 zn，fd 归模块）"));
        return;
    }
    let Some(addr) = entry else {
        unsafe { libc::close(client_fd) };
        return;
    };

    // 超时是我们给 peek 设的，绝不能留给模块。
    set_recv_timeout_ms(client_fd, 0);
    let inode = fd_socket_inode(client_fd);
    let entry: unsafe extern "C" fn(c_int) = unsafe { std::mem::transmute(addr) };
    unsafe { entry(client_fd) };
    // v0.3.9 P0 返修：Zygisk ABI 规定 entry 返回后由宿主关闭 client_fd。
    // 本函数本身运行在常驻 Worker 的处理线程里，线程总数必然 >= 2，不能再
    // 据此判断“模块留下了后台线程”；模块若需异步使用该 fd，必须自行 dup
    // 后再返回。close_client 内置 socket inode 校验，模块已关闭或 fd 已被
    // 复用时不会误关。
    close_client(client_fd, inode);
    log(&format!("[mod:{id}] companion entry 返回，常驻 worker 已关闭连接"));
}

fn serve_persistent_worker(path: &str, ctrl_fd: c_int) -> i32 {
    let Some(id) = worker_module_id(path) else {
        log_err(&format!("persistent worker path rejected: {path}"));
        let _ = write_all(ctrl_fd, &[REPL_FAIL]);
        return 127;
    };
    let loaded = match load_companion(path, id) {
        Ok(v) => v,
        Err(e) => {
            log_err(&e);
            let _ = write_all(ctrl_fd, &[REPL_FAIL]);
            return 1;
        }
    };
    if !write_all(ctrl_fd, &[WORKER_READY]) {
        log_err(&format!("[mod:{id}] 常驻 worker 写 READY 失败"));
        return 1;
    }
    log(&format!(
        "=== zloader persistent companion worker pid={} id={id} fd={ctrl_fd} ===",
        std::process::id()
    ));

    let inflight = Arc::new(AtomicUsize::new(0));
    let mut buf = [0u8; 32];
    loop {
        let (n, client_fd) = recv_msg_with_fd(ctrl_fd, &mut buf);
        if n <= 0 {
            break;
        }
        let Some(client_fd) = client_fd else {
            continue;
        };
        let before = inflight.fetch_add(1, Ordering::AcqRel);
        if before >= MAX_INFLIGHT_PER_WORKER {
            inflight.fetch_sub(1, Ordering::AcqRel);
            log_err(&format!(
                "[mod:{id}] 常驻 worker 并发已达上限 {MAX_INFLIGHT_PER_WORKER}，拒绝本次连接"
            ));
            unsafe { libc::close(client_fd) };
            continue;
        }
        let worker_inflight = Arc::clone(&inflight);
        let id_owned = id.to_string();
        let zn_connected = loaded.zn_connected;
        let entry = loaded.entry;
        let spawned = std::thread::Builder::new()
            .name("io-mod".into())
            .spawn(move || {
                serve_loaded_client(client_fd, &id_owned, zn_connected, entry);
                worker_inflight.fetch_sub(1, Ordering::AcqRel);
            });
        if let Err(e) = spawned {
            inflight.fetch_sub(1, Ordering::AcqRel);
            log_err(&format!("[mod:{id}] 常驻 worker 起处理线程失败: {e}"));
            unsafe { libc::close(client_fd) };
        }
    }

    // 父进程关闭 ctrl_fd：等在途请求收尾后干净退出，避免半途砍掉模块线程。
    while inflight.load(Ordering::Acquire) > 0 {
        unsafe { libc::usleep(10_000) };
    }
    log(&format!("[mod:{id}] 常驻 worker ctrl EOF，退出 0"));
    0
}



// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

pub fn start() {
    #[cfg(feature = "zld-debug")]
    const START_MSG: &str = "=== zloader companion start (v0.6.5-139 内置 broker + 临时 Root 单守护) ===";
    #[cfg(not(feature = "zld-debug"))]
    const START_MSG: &str = "=== zloader companion start (v0.6.5-139 内置 broker + 临时 Root 单守护) ===";
    log(START_MSG);
    // 记下自己的域：万一 sockcreate 失败，排查 sepolicy 时需要知道 socket 实际落在哪个域
    if let Ok(ctx) = fs::read_to_string("/proc/self/context") {
        log(&format!("self context: {}", ctx.trim()));
    }

    // 载荷里若往已关闭的 socket 写，默认 SIGPIPE 会直接干掉整个守护进程
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    // v0.3.4：fork 只允许发生在这条常驻 spawner 线程。PR_SET_PDEATHSIG
    // 绑定父线程 task_struct；连接线程退出不能把 App 的 worker 一并带走。
    // v0.5.9-R2：spawner 改为首次真实 fork 时由 request_spawn_inner() 懒拉起，
    // 无 companion 模块时不额外常驻线程。

    // ---- 1. 尝试 dlopen 主载荷并解析 companion entry（解析不到也继续常驻）----
    let payload_entry: Option<usize> = match CString::new(PAYLOAD) {
        Ok(c_payload) => {
            let handle = unsafe { libc::dlopen(c_payload.as_ptr(), libc::RTLD_NOW) };
            if handle.is_null() {
                log_err(&format!("dlopen {PAYLOAD} 失败: {}（继续常驻，仅提供目录代理）", dlerror_string()));
                None
            } else {
                log(&format!("dlopen {PAYLOAD} ok"));
                let c_sym = CString::new("zygisk_companion_entry").unwrap();
                let sym = unsafe { libc::dlsym(handle, c_sym.as_ptr()) };
                if sym.is_null() {
                    // Vector 的 libzygisk.so 不导出 zygisk_companion_entry（走 binder 到 vectord）。
                    // v1.4.4 起不再落 companion.skip 退出：本进程还要给 getModuleDir 当 root 代理。
                    log(&format!(
                        "主载荷无 zygisk_companion_entry: {}（继续常驻）",
                        dlerror_string()
                    ));
                    None
                } else {
                    log(&format!("zygisk_companion_entry @ {:#x}", sym as usize));
                    Some(sym as usize)
                }
            }
        }
        Err(_) => {
            log_err("payload 路径含 NUL（继续常驻）");
            None
        }
    };

    // ---- 1.5 启动 root-only 匿名 socketpair broker（默认主通道，零 SELinux 策略）----
    let broker_entry = payload_entry;
    let _broker_thr = std::thread::Builder::new()
        .name("io-broker".into())
        .spawn(move || run_broker_loop(broker_entry));

    // 迁回根 cgroup：避免被 App 侧的 freezer 连带冻结（守护进程必须始终可 accept）
    {
        let _ = fs::write("/dev/cgroup/cgroup.procs", format!("{}\n", std::process::id()));
        let _ = fs::write("/sys/fs/cgroup/cgroup.procs", format!("{}\n", std::process::id()));
    }

    // 默认不再创建具名 companion socket，避免触碰自定义 SELinux 类型；
    // 仅当存在 legacy_sock.flag 时启动旧版具名 socket 兼容回退。
    if !std::path::Path::new(LEGACY_SOCK_FLAG).exists() {
        let _ = fs::remove_file(SOCK_PATH);
        let _ = fs::remove_file(common::sock::LEGACY_COMPANION_LINK);
        log("zero-sepolicy mode: neutral broker socket active, legacy companion socket disabled");
        return;
    }
    log("legacy_sock.flag detected: also enabling neutral legacy companion socket");
    let _ = std::thread::Builder::new()
        .name("io-legacy".into())
        .spawn(move || run_legacy_listener(payload_entry));
}

/// 旧版具名 socket 兼容循环（只有存在 legacy_sock.flag 时才跑）。
fn run_legacy_listener(payload_entry: Option<usize>) {
    // ---- 2. 建旧版具名 socket（仅回退模式；v0.6.4-129 改绑中性短名）----
    if let Err(e) = common::sock::ensure_neutral_dir(common::sock::SOCK_DIR) {
        log_err(&format!("! neutral socket dir setup failed: {e}"));
    }
    let _ = fs::remove_file(SOCK_PATH);

    let c_sock = match CString::new(SOCK_PATH) {
        Ok(p) => p,
        Err(_) => {
            log_err("! socket 路径含 NUL");
            return;
        }
    };
    let (addr, len) = match unsafe { sockaddr_un(&c_sock) } {
        Some(v) => v,
        None => {
            log_err("! socket 路径过长");
            return;
        }
    };

    // socket 对象的 SID 在 socket() 这一刻定下，必须先设创建上下文
    match set_sockcreate_context(Some(SOCKET_CONTEXT)) {
        Ok(()) => log(&format!("sockcreate context -> {SOCKET_CONTEXT}")),
        Err(e) => log_err(&format!(
            "! 写 {SOCKCREATE_PROC} 失败: {e}（connectto 仍按本进程域判定，App 侧大概率被拒）"
        )),
    }
    let listen_fd = unsafe {
        libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
    };
    let _ = set_sockcreate_context(None);

    if listen_fd < 0 {
        log_err(&format!(
            "! socket() failed: {}",
            std::io::Error::last_os_error()
        ));
        return;
    }

    let rc = unsafe { libc::bind(listen_fd, &addr as *const _ as *const libc::sockaddr, len) };
    if rc != 0 {
        log_err(&format!(
            "! bind {SOCK_PATH} failed: {}",
            std::io::Error::last_os_error()
        ));
        unsafe { libc::close(listen_fd) };
        return;
    }

    // App / system_server 都要能连，权限只能给 0666
    let rc = unsafe { libc::chmod(c_sock.as_ptr(), 0o666) };
    if rc != 0 {
        log_err(&format!(
            "! chmod 0666 {SOCK_PATH} failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    label_socket(SOCK_PATH);

    if unsafe { libc::listen(listen_fd, 16) } != 0 {
        log_err(&format!(
            "! listen failed: {}",
            std::io::Error::last_os_error()
        ));
        unsafe { libc::close(listen_fd) };
        return;
    }
    log(&format!("listening on {SOCK_PATH} (fd={listen_fd})"));

    // 迁回根 cgroup：避免被 App 侧的 freezer 连带冻结（守护进程必须始终可 accept）
    {
        let _ = fs::write("/dev/cgroup/cgroup.procs", format!("{}\n", std::process::id()));
        let _ = fs::write("/sys/fs/cgroup/cgroup.procs", format!("{}\n", std::process::id()));
    }

    // ---- 3. accept -> peek 首字节 -> 分发 ----
    loop {
        let client_fd = unsafe {
            libc::accept4(
                listen_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if client_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            log_err(&format!("! accept failed: {err}"));
            std::thread::sleep(std::time::Duration::from_millis(100));
            continue;
        }

        set_recv_timeout_ms(client_fd, PEEK_TIMEOUT_MS);
        set_send_timeout_ms(client_fd, PEEK_TIMEOUT_MS);

        // ---- P0 闸门 1：对端身份。必须在任何 peek / read / open 之前做 ----
        // 拿不到凭据或不在准入集合内：直接 close，不回任何字节（连 REPL_FAIL 都不给，
        // 免得未授权方据此判断 socket 是否为 ZLoader）。
        let cred = match peer_cred(client_fd) {
            Some(c) => c,
            None => {
                log_err(&format!("fd={client_fd}: 取不到对端凭据，关闭连接"));
                unsafe { libc::close(client_fd) };
                continue;
            }
        };
        if !peer_allowed(&cred) {
            log_err(&format!(
                "拒绝连接: uid={} pid={} 不在作用域白名单（allow.list）",
                cred.uid, cred.pid
            ));
            unsafe { libc::close(client_fd) };
            continue;
        }

        // 只窥探 1 字节，不消费：判别是管理命令还是主载荷的裸连接
        let mut first = [0u8; 1];
        let n = unsafe {
            libc::recv(
                client_fd,
                first.as_mut_ptr() as *mut c_void,
                1,
                libc::MSG_PEEK,
            )
        };

        if n == 1 && first[0] == REQ_MODULE_DIR {
            // 目录代理：同步处理（open 很快，不值得开线程）
            set_recv_timeout_ms(client_fd, REQ_TIMEOUT_MS);
            if !consume_cmd_byte(client_fd) {
                log_err(&format!("fd={client_fd}: 消费命令字节失败，关闭"));
                unsafe { libc::close(client_fd) };
                continue;
            }
            match read_request(client_fd) {
                Some(id) => {
                    // P0 闸门 2：只把「已启用的模块」目录交出去
                    if !module_allowed(&id, cred.uid) {
                        log_err(&format!(
                            "REQ_MODULE_DIR 拒绝: uid={} 请求的模块 {id} 未启用",
                            cred.uid
                        ));
                        let _ = write_all(client_fd, &[REPL_FAIL]);
                        unsafe { libc::close(client_fd) };
                        continue;
                    }
                    let Some(dir) = module_dir(&id) else {
                        log_err(&format!("REQ_MODULE_DIR 不存在: id={id}"));
                        let _ = write_all(client_fd, &[REPL_FAIL]);
                        unsafe { libc::close(client_fd) };
                        continue;
                    };
                    log(&format!(
                        "REQ_MODULE_DIR id={id} uid={}",
                        cred.uid
                    ));
                    send_dir_fd(client_fd, &dir);
                }
                None => {
                    let _ = write_all(client_fd, &[REPL_FAIL]);
                }
            }
            unsafe { libc::close(client_fd) };
            continue;
        }

        if n == 1 && first[0] == REQ_COMPANION {
            // 第三方 companion：读完 id 后交给独立线程（entry 可能长时间阻塞）
            set_recv_timeout_ms(client_fd, REQ_TIMEOUT_MS);
            if !consume_cmd_byte(client_fd) {
                log_err(&format!("fd={client_fd}: 消费命令字节失败，关闭"));
                unsafe { libc::close(client_fd) };
                continue;
            }
            let id = match read_request(client_fd) {
                Some(id) => id,
                None => {
                    let _ = write_all(client_fd, &[REPL_FAIL]);
                    unsafe { libc::close(client_fd) };
                    continue;
                }
            };
            log(&format!(
                "REQ_COMPANION id={id} uid={}",
                cred.uid
            ));
            // P0 闸门 2：0x02 会 dlopen 模块的 .so 并以 root 执行它的 entry，
            // 未启用模块必须挡在 spawn 之前，不能等进了线程再判断。
            if !module_allowed(&id, cred.uid) {
                log_err(&format!(
                    "REQ_COMPANION 拒绝: uid={} 请求的模块 {id} 未启用",
                    cred.uid
                ));
                let _ = write_all(client_fd, &[REPL_FAIL]);
                unsafe { libc::close(client_fd) };
                continue;
            }
            if !deliver_companion(client_fd, &id) {
                log_err(&format!("REQ_COMPANION deliver failed: id={id}"));
            }
            continue;
        }

        // 其余情况：主载荷的 companion 连接
        match payload_entry {
            Some(addr) => {
                let inode = fd_socket_inode(client_fd);
                set_recv_timeout_ms(client_fd, 0);
                log(&format!("accepted fd={client_fd} inode={inode:?} -> 主载荷 entry"));
                let spawned = std::thread::Builder::new()
                    .name("io-fd".into())
                    .spawn(move || {
                        let entry: unsafe extern "C" fn(c_int) =
                            unsafe { std::mem::transmute(addr) };
                        unsafe { entry(client_fd) };
                        close_client(client_fd, inode);
                        log(&format!("entry returned, done fd={client_fd}"));
                    });
                if let Err(e) = spawned {
                    log_err(&format!("! spawn thread failed: {e}"));
                    close_client(client_fd, inode);
                }
            }
            None => {
                log_err(&format!(
                    "fd={client_fd}: 主载荷不实现 companion，且首字节不是 0x01/0x02，关闭"
                ));
                unsafe { libc::close(client_fd) };
            }
        }
    }
}
