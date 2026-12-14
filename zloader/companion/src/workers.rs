
// ---------------------------------------------------------------------------
// v0.3.9：单模块常驻隔离 Worker
//
// 每个 module_id 一个独立进程，进程内只 dlopen 一次；父进程通过匿名
// SOCK_SEQPACKET socketpair 的 SCM_RIGHTS 投递每个 client_fd。通道没有
// 文件系统节点，不需要新增 SELinux 规则。
// ---------------------------------------------------------------------------

const MAX_PERSISTENT_WORKERS: usize = 32;
const MAX_INFLIGHT_PER_WORKER: usize = 16;
/// Worker 完成一次 dlopen/dlsym 后回给父进程的就绪字节。
const WORKER_READY: u8 = b'R';

struct PersistentWorker {
    pid: c_int,
    ctrl_fd: c_int,
    path: String,
}

/// 池本体只做短临界区；实际 sendmsg 使用 dup 出来的 ctrl_fd，
/// 避免收割线程 close 原 fd 后 fd 号被复用造成 ABA 投递。
struct PersistentWorkerPool {
    inner: Mutex<HashMap<String, PersistentWorker>>,
}

impl PersistentWorkerPool {
    fn new() -> Self {
        Self { inner: Mutex::new(HashMap::new()) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, PersistentWorker>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

static PERSISTENT_WORKERS: OnceLock<PersistentWorkerPool> = OnceLock::new();

fn persistent_workers() -> &'static PersistentWorkerPool {
    PERSISTENT_WORKERS.get_or_init(PersistentWorkerPool::new)
}

/// 子进程在 fork 与 execve 之间只能使用 async-signal-safe 调用；
/// argv/envp 必须在 fork 前全部构造好。
struct WorkerExec {
    exe: CString,
    _args: Vec<CString>,
    argv: Vec<*const c_char>,
    _env_owned: Vec<CString>,
    envp: Vec<*const c_char>,
}

/// 常驻 spawner 的请求。跨线程只传 owned 字符串与 fd，raw argv 指针在
/// spawner 线程内构造，避免把含裸指针的 WorkerExec 送过 channel。
struct SpawnRequest {
    id: String,
    exe: String,
    args: Vec<String>,
    client_fd: c_int,
    /// false 表示这是常驻 Worker 的控制链路：失败时只 close，不写 REPL_FAIL。
    fail_reply: bool,
    reply: Sender<Result<c_int, String>>,
}

enum SpawnError {
    /// 请求没有进入 spawner；fd 仍由调用方持有，必须由调用方关闭。
    NotSent(String),
    /// spawner 已接管 fd 并负责关闭。
    Spawner(String),
}

static SPAWNER: OnceLock<Option<Sender<SpawnRequest>>> = OnceLock::new();

fn ensure_worker_spawner() -> Option<&'static Sender<SpawnRequest>> {
    SPAWNER
        .get_or_init(|| {
            let (tx, rx) = mpsc::channel::<SpawnRequest>();
            match std::thread::Builder::new()
                .name("io-spawn".into())
                .spawn(move || spawner_loop(rx))
            {
                Ok(_) => Some(tx),
                Err(e) => {
                    log_err(&format!("! 启动 io-spawn 失败: {e}"));
                    None
                }
            }
        })
        .as_ref()
}

/// 只由这条常驻线程 fork。Linux 的 PR_SET_PDEATHSIG 绑定父线程 task_struct，
/// 不能绑定整个 tgid；把 fork 放在随 zloader 存活的线程里，App 关闭
/// companion fd 导致连接线程退出时，worker 不会被内核误杀。
fn spawner_loop(rx: Receiver<SpawnRequest>) {
    for req in rx {
        let result = spawn_one(&req);
        if let Err(e) = &result {
            log_err(&format!("[mod:{}] spawner worker 失败: {e}", req.id));
        }
        let _ = req.reply.send(result);
    }
    log_err("io-spawn 收到通道关闭，退出（理论不应发生）");
}

fn build_worker_exec(exe: &str, args: &[String]) -> Option<WorkerExec> {
    let exe_c = CString::new(exe).ok()?;
    let mut argv: Vec<*const c_char> = Vec::with_capacity(args.len() + 2);
    argv.push(exe_c.as_ptr());
    let mut owned: Vec<CString> = Vec::with_capacity(args.len());
    for a in args {
        let c = CString::new(a.as_str()).ok()?;
        argv.push(c.as_ptr());
        owned.push(c);
    }
    argv.push(std::ptr::null());

    // 继承 zloader 的环境，尤其 ZLOADER_VARDIR / PATH / ANDROID_*；
    // 空环境会让临时 Root 的 worker 日志落到错误目录。
    let mut env_owned: Vec<CString> = Vec::new();
    for (k, v) in std::env::vars_os() {
        let mut bytes = k.as_bytes().to_vec();
        bytes.push(b'=');
        bytes.extend(v.as_bytes());
        if let Ok(s) = CString::new(bytes) {
            env_owned.push(s);
        }
    }
    let mut envp: Vec<*const c_char> = env_owned.iter().map(|s| s.as_ptr()).collect();
    envp.push(std::ptr::null());

    Some(WorkerExec {
        exe: exe_c,
        _args: owned,
        argv,
        _env_owned: env_owned,
        envp,
    })
}

fn fail_client(fd: c_int) {
    if fd >= 0 {
        let _ = write_all(fd, &[REPL_FAIL]);
        unsafe { libc::close(fd) };
    }
}

/// 常驻 Worker 的控制端失败时不能写 REPL_FAIL（对端不是 App，而是 socketpair），
/// 只需关闭父进程这份 fd。
fn close_or_fail_client(fd: c_int, reply: bool) {
    if fd < 0 {
        return;
    }
    if reply {
        let _ = write_all(fd, &[REPL_FAIL]);
    }
    unsafe { libc::close(fd) };
}

/// 在常驻 spawner 线程里 fork。返回成功时父进程持有的 fd 已关闭；
/// 返回错误时本函数已关闭 fd（`build`/`fork` 失败路径）。
fn spawn_one(req: &SpawnRequest) -> Result<c_int, String> {
    let exec = match build_worker_exec(&req.exe, &req.args) {
        Some(v) => v,
        None => {
            close_or_fail_client(req.client_fd, req.fail_reply);
            return Err("worker argv/env 构造失败".to_string());
        }
    };

    let worker_pid = unsafe { libc::fork() };
    if worker_pid == 0 {
        // 子进程：只允许 async-signal-safe 调用；不分配、不打印、不 dlopen。
        unsafe {
            // v0.3.5：fork 继承父线程的 signal mask，临时 Root / 管理器进程可能
            // 屏蔽了 SIGCHLD/SIGUSR1 等信号；execve 仍会保留 mask，必须在
            // exec 前显式清空，避免 worker 内模块收不到信号。
            let mut empty_mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty_mask);
            libc::sigprocmask(libc::SIG_SETMASK, &empty_mask, std::ptr::null_mut());
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
            if libc::getppid() == 1 {
                libc::_exit(0);
            }
            libc::execve(exec.exe.as_ptr(), exec.argv.as_ptr(), exec.envp.as_ptr());
            libc::_exit(127);
        }
    }

    if worker_pid < 0 {
        let err = std::io::Error::last_os_error();
        close_or_fail_client(req.client_fd, req.fail_reply);
        return Err(format!("fork companion worker failed: {err}"));
    }

    if req.client_fd >= 0 {
        unsafe { libc::close(req.client_fd) };
    }
    Ok(worker_pid)
}

fn request_spawn(
    id: &str,
    exe: &str,
    args: Vec<String>,
    client_fd: c_int,
) -> Result<c_int, SpawnError> {
    request_spawn_inner(id, exe, args, client_fd, true)
}

/// `fail_reply=false` 用于常驻 Worker 的控制 socket：失败只关闭，不写协议字节。
fn request_spawn_inner(
    id: &str,
    exe: &str,
    args: Vec<String>,
    client_fd: c_int,
    fail_reply: bool,
) -> Result<c_int, SpawnError> {
    let Some(tx) = ensure_worker_spawner() else {
        return Err(SpawnError::NotSent("spawner 未启动".to_string()));
    };
    let (reply, rx) = mpsc::channel::<Result<c_int, String>>();
    let req = SpawnRequest {
        id: id.to_string(),
        exe: exe.to_string(),
        args,
        client_fd,
        fail_reply,
        reply,
    };
    if let Err(e) = tx.send(req) {
        return Err(SpawnError::NotSent(format!("spawner channel 发送失败: {e}")));
    }
    match rx.recv() {
        Ok(Ok(pid)) => Ok(pid),
        Ok(Err(e)) => Err(SpawnError::Spawner(e)),
        Err(e) => Err(SpawnError::Spawner(format!("spawner 回传通道断开: {e}"))),
    }
}

fn clear_cloexec(fd: c_int) -> bool {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return false;
    }
    unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) == 0 }
}

/// 只等待自己刚 fork 的 worker_pid，绝不触碰任何 ptrace 目标。
fn wait_for_worker(worker_pid: c_int) {
    let spawned = std::thread::Builder::new()
        .name("io-wait".into())
        .spawn(move || {
            let mut status: libc::c_int = 0;
            loop {
                let r = unsafe { libc::waitpid(worker_pid, &mut status, 0) };
                if r == worker_pid {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if r < 0 && err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            WORKER_SLOTS.release();
        });

    if let Err(e) = spawned {
        // 线程创建失败极少见；退化为本线程精准等待，仍不碰其它 pid。
        log_err(&format!("! spawn worker waiter failed: {e}; blocking precise wait"));
        let mut status: libc::c_int = 0;
        loop {
            let r = unsafe { libc::waitpid(worker_pid, &mut status, 0) };
            if r == worker_pid {
                break;
            }
            let err = std::io::Error::last_os_error();
            if r < 0 && err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        WORKER_SLOTS.release();
    }
}

/// v0.4.5：模块根目录。纯临时 Root 通过 `ZLOADER_MODULES_DIR` 指向独立
/// `modules/` 目录；常驻 Root 未设置时保持 `/data/adb/modules` 单一根，
/// 行为 100% 不变。配置必须是绝对路径、去尾部 `/`、不含 `..` 组件。
fn modules_roots() -> Vec<String> {
    let mut roots = Vec::new();
    if let Ok(raw) = std::env::var("ZLOADER_MODULES_DIR") {
        let root = raw.trim().trim_end_matches('/');
        if !root.is_empty()
            && root.starts_with('/')
            && !root.split('/').any(|c| c == "..")
            && root != "/data/adb/modules"
        {
            roots.push(root.to_string());
        }
    }
    roots.push("/data/adb/modules".to_string());
    roots
}

/// 取模块目录：优先配置根，找不到时回退常驻根。
fn module_dir(id: &str) -> Option<String> {
    if !valid_module_id(id) {
        return None;
    }
    for root in modules_roots() {
        let dir = format!("{root}/{id}");
        if Path::new(&dir).is_dir() {
            return Some(dir);
        }
    }
    None
}

/// 根据 module_id 解析真实 companion .so：
/// 1. 标准 Zygisk 路径存在时优先；
/// 2. 否则读该模块的 zn_modules.txt，取带 companion 标记、且 library
///    落在 /data/adb/modules/<id>/ 内的真实路径。
fn companion_module_path(id: &str) -> Result<String, String> {
    if !valid_module_id(id) {
        return Err(format!("非法 module_id: {id}"));
    }
    let mut last_err = format!("未找到 module {id} 的 companion .so");
    for root in modules_roots() {
        let module_dir = format!("{root}/{id}");
        let zygisk = format!("{module_dir}/zygisk/arm64-v8a.so");
        if Path::new(&zygisk).is_file() {
            return Ok(zygisk);
        }
        let manifest = format!("{module_dir}/zn_modules.txt");
        let Ok(text) = fs::read_to_string(&manifest) else {
            last_err = format!("读取 {manifest} 失败");
            continue;
        };
        let (entries, errors) =
            common::zn_manifest::parse_text(id, Path::new(&module_dir), &text);
        let Some(entry) = entries.into_iter().find(|e| e.companion) else {
            let detail = errors
                .first()
                .cloned()
                .unwrap_or_else(|| "无 companion 条目".to_string());
            last_err = format!("{manifest} 未找到 companion：{detail}");
            continue;
        };
        let path = entry.library.to_string_lossy().to_string();
        if !path.starts_with(&format!("{module_dir}/")) || path.contains("..") {
            return Err(format!("companion 路径越界: {path}"));
        }
        if Path::new(&path).is_file() {
            return Ok(path);
        }
        last_err = format!("companion .so 不存在: {path}");
    }
    Err(last_err)
}

/// fork 一个短命 worker，子进程 execve 回本二进制进入 `--companion-worker`。
/// 返回 false 时 fd 已关闭且已写入 REPL_FAIL。
fn spawn_companion_worker(client_fd: c_int, id: &str) -> bool {
    if !WORKER_SLOTS.try_acquire() {
        log_err(&format!(
            "[mod:{id}] companion worker 已达上限 {}，拒绝本次请求",
            MAX_COMPANION_WORKERS
        ));
        let _ = write_all(client_fd, &[REPL_FAIL]);
        unsafe { libc::close(client_fd) };
        return false;
    }

    let module_path = match companion_module_path(id) {
        Ok(p) => p,
        Err(e) => {
            WORKER_SLOTS.release();
            log_err(&format!("[mod:{id}] 解析 companion 路径失败: {e}"));
            let _ = write_all(client_fd, &[REPL_FAIL]);
            unsafe { libc::close(client_fd) };
            return false;
        }
    };
    if client_fd >= 0 && !clear_cloexec(client_fd) {
        WORKER_SLOTS.release();
        log_err(&format!("[mod:{id}] 清除 client_fd CLOEXEC 失败"));
        let _ = write_all(client_fd, &[REPL_FAIL]);
        unsafe { libc::close(client_fd) };
        return false;
    }

    let args = vec![
        "--companion-worker".to_string(),
        module_path.clone(),
        client_fd.to_string(),
    ];
    match request_spawn(id, "/proc/self/exe", args, client_fd) {
        Ok(worker_pid) => {
            log(&format!(
                "[mod:{id}] spawner fork+exec companion worker pid={worker_pid} path={module_path}"
            ));
            wait_for_worker(worker_pid);
            true
        }
        Err(SpawnError::NotSent(e)) => {
            WORKER_SLOTS.release();
            log_err(&format!("[mod:{id}] spawner 请求未送达: {e}"));
            let _ = write_all(client_fd, &[REPL_FAIL]);
            unsafe { libc::close(client_fd) };
            false
        }
        Err(SpawnError::Spawner(e)) => {
            WORKER_SLOTS.release();
            log_err(&format!("[mod:{id}] spawner 拉起 worker 失败: {e}"));
            false
        }
    }
}

/// 把 client_fd 通过 SCM_RIGHTS 投递到常驻 Worker 的匿名控制通道。
fn send_client_fd(ctrl_fd: c_int, client_fd: c_int) -> Result<(), i32> {
    let mut data = [1u8];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut c_void,
        iov_len: 1,
    };
    let mut cmsg_buf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    let sent = unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            -1
        } else {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<c_int>() as u32) as _;
            *(libc::CMSG_DATA(cmsg) as *mut c_int) = client_fd;
            msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<c_int>() as u32) as _;
            libc::sendmsg(ctrl_fd, &msg, libc::MSG_NOSIGNAL)
        }
    };
    if sent <= 0 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        Ok(())
    }
}

/// 等待 Worker 完成一次 dlopen/dlsym 后发来的 READY 字节。
fn wait_worker_ready(ctrl_fd: c_int) -> bool {
    set_recv_timeout_ms(ctrl_fd, 3_000);
    let mut b = [0u8; 1];
    let ok = read_exact(ctrl_fd, &mut b) && b[0] == WORKER_READY;
    set_recv_timeout_ms(ctrl_fd, 0);
    ok
}

fn kill_and_reap(pid: c_int) {
    if pid <= 0 {
        return;
    }
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let mut status: c_int = 0;
    loop {
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid {
            break;
        }
        let err = std::io::Error::last_os_error();
        if r < 0 && err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }
}

/// 在常驻 spawner 线程 fork 一个 `--companion-worker-daemon` 进程。
fn spawn_persistent_worker(id: &str, path: &str) -> Result<PersistentWorker, String> {
    if !WORKER_SLOTS.try_acquire() {
        return Err(format!(
            "[mod:{id}] 常驻 worker 已达上限 {MAX_COMPANION_WORKERS}"
        ));
    }

    let mut sv = [-1; 2];
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    };
    if rc != 0 {
        WORKER_SLOTS.release();
        return Err(format!(
            "[mod:{id}] socketpair failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // 只有子进程端 sv[1] 需要跨 execve 保留；sv[0] 保持 CLOEXEC。
    if !clear_cloexec(sv[1]) {
        unsafe {
            libc::close(sv[0]);
            libc::close(sv[1]);
        }
        WORKER_SLOTS.release();
        return Err(format!("[mod:{id}] 清除 ctrl_fd CLOEXEC 失败"));
    }

    let args = vec![
        "--companion-worker-daemon".to_string(),
        path.to_string(),
        sv[1].to_string(),
    ];
    match request_spawn_inner(id, "/proc/self/exe", args, sv[1], false) {
        Ok(pid) => {
            // spawner 已关闭父进程这份 sv[1]。
            if !wait_worker_ready(sv[0]) {
                unsafe { libc::close(sv[0]) };
                kill_and_reap(pid);
                WORKER_SLOTS.release();
                return Err(format!("[mod:{id}] 常驻 worker 未回 READY (pid={pid})"));
            }
            log(&format!(
                "[mod:{id}] persistent worker ready pid={pid} ctrl_fd={} path={path}",
                sv[0]
            ));
            Ok(PersistentWorker { pid, ctrl_fd: sv[0], path: path.to_string() })
        }
        Err(SpawnError::NotSent(e)) => {
            unsafe {
                libc::close(sv[0]);
                libc::close(sv[1]);
            }
            WORKER_SLOTS.release();
            Err(format!("[mod:{id}] spawner 未送达: {e}"))
        }
        Err(SpawnError::Spawner(e)) => {
            unsafe { libc::close(sv[0]) };
            WORKER_SLOTS.release();
            Err(format!("[mod:{id}] spawner 拉起常驻 worker 失败: {e}"))
        }
    }
}

/// 只在 pid 完全匹配时移除，防止 pid 复用后误删别的模块的 Worker。
fn remove_persistent_worker(id: &str, pid: c_int) {
    let pool = persistent_workers();
    let removed = {
        let mut guard = pool.lock();
        if guard.get(id).map(|w| w.pid) == Some(pid) {
            guard.remove(id)
        } else {
            None
        }
    };
    if let Some(w) = removed {
        unsafe { libc::close(w.ctrl_fd) };
        WORKER_SLOTS.release();
        log(&format!(
            "[mod:{id}] persistent worker pid={pid} 已退出并移出池 (path={})",
            w.path
        ));
    }
}

fn start_persistent_reaper(id: &str, pid: c_int) -> std::io::Result<()> {
    let id = id.to_string();
    std::thread::Builder::new()
        .name("io-reap".into())
        .spawn(move || {
            let mut status: c_int = 0;
            loop {
                let r = unsafe { libc::waitpid(pid, &mut status, 0) };
                if r == pid {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if r < 0 && err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            remove_persistent_worker(&id, pid);
        })
        .map(|_| ())
}

/// 取某模块的常驻 Worker 控制 fd（dup 一份供本次 sendmsg 使用）。
/// 池里没有或旧 fd 已失效时，在同一临界区内拉起新 Worker，避免并发重复 spawn。
fn persistent_worker_for(id: &str) -> Result<(c_int, c_int), String> {
    let pool = persistent_workers();
    let mut guard = pool.lock();

    if let Some(w) = guard.get(id) {
        let dup = unsafe { libc::dup(w.ctrl_fd) };
        if dup >= 0 {
            return Ok((w.pid, dup));
        }
        let stale = guard.remove(id).expect("pool entry disappeared");
        let pid = stale.pid;
        unsafe { libc::close(stale.ctrl_fd) };
        WORKER_SLOTS.release();
        log_err(&format!("[mod:{id}] persistent worker pid={pid} ctrl_fd 失效，准备重启"));
    }

    if guard.len() >= MAX_PERSISTENT_WORKERS {
        return Err(format!(
            "[mod:{id}] 常驻 worker 池已达上限 {MAX_PERSISTENT_WORKERS}"
        ));
    }

    let path = companion_module_path(id)?;
    let worker = spawn_persistent_worker(id, &path)?;
    let pid = worker.pid;
    let ctrl_dup = unsafe { libc::dup(worker.ctrl_fd) };
    if ctrl_dup < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(worker.ctrl_fd) };
        WORKER_SLOTS.release();
        kill_and_reap(pid);
        return Err(format!("[mod:{id}] dup ctrl_fd failed: {err}"));
    }
    guard.insert(id.to_string(), worker);
    drop(guard);

    if let Err(e) = start_persistent_reaper(id, pid) {
        log_err(&format!("[mod:{id}] 启动常驻 worker 收割线程失败: {e}"));
        remove_persistent_worker(id, pid);
        unsafe { libc::close(ctrl_dup) };
        return Err(format!("[mod:{id}] 常驻 worker 收割线程启动失败"));
    }

    Ok((pid, ctrl_dup))
}

/// 常驻 Worker 投递 + 单次崩溃重试。返回 false 时 client_fd 已被关闭。
fn deliver_companion(client_fd: c_int, id: &str) -> bool {
    // 保留旧短命 worker 作为显式回退；默认走常驻池。
    if std::env::var("ZLOADER_COMPANION_LEGACY").as_deref() == Ok("1") {
        return spawn_companion_worker(client_fd, id);
    }

    for attempt in 1..=2 {
        let (pid, ctrl_fd) = match persistent_worker_for(id) {
            Ok(v) => v,
            Err(e) => {
                log_err(&format!("[mod:{id}] 常驻 worker 不可用: {e}"));
                continue;
            }
        };
        let sent = send_client_fd(ctrl_fd, client_fd);
        unsafe { libc::close(ctrl_fd) };

        match sent {
            Ok(()) => {
                // sendmsg 只代表进了 socket 缓冲；若 Worker 恰在此时崩溃，
                // 用 WNOHANG 立即发现并重试一次，避免把 fd 投进死通道。
                let mut status: c_int = 0;
                let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if r == 0 {
                    // 投递成功，父进程这份 client_fd 可以关闭；Worker 持有 dup。
                    unsafe { libc::close(client_fd) };
                    log(&format!(
                        "[mod:{id}] companion fd={client_fd} -> persistent worker pid={pid} (attempt={attempt})"
                    ));
                    return true;
                }
                log_err(&format!(
                    "[mod:{id}] persistent worker pid={pid} 投递瞬间退出，重试 attempt={attempt}"
                ));
                remove_persistent_worker(id, pid);
            }
            Err(errno) => {
                log_err(&format!(
                    "[mod:{id}] sendmsg -> persistent worker pid={pid} 失败 errno={errno}，重试 attempt={attempt}"
                ));
                remove_persistent_worker(id, pid);
            }
        }
    }

    fail_client(client_fd);
    log_err(&format!("[mod:{id}] 常驻 worker 连续两次不可用，已回复 REPL_FAIL"));
    false
}
