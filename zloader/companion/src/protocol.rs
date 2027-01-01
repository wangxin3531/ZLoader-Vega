

// ---------------------------------------------------------------------------
// 日志
// ---------------------------------------------------------------------------

fn log_prio(prio: c_int, msg: &str) {
    // 主机侧单测不链接 liblog，走 stderr；设备构建才调 __android_log_write。
    #[cfg(not(test))]
    {
        extern "C" {
            fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
        }

        unsafe {
            if let (Ok(tag), Ok(text)) = (CString::new("ZLCOMP"), CString::new(msg)) {
                __android_log_write(prio, tag.as_ptr(), text.as_ptr());
            }
        }
    }
    #[cfg(test)]
    {
        let _ = prio;
        eprintln!("[ZLCOMP] {msg}");
    }

    // 开机早期 logcat 不可靠，同时落盘
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(log_file_path()) {
        let _ = writeln!(f, "[{}] {}", std::process::id(), msg);
    }
}

fn log(msg: &str) {
    log_prio(LOG_INFO, msg);
}

fn log_err(msg: &str) {
    log_prio(LOG_ERROR, msg);
}

/// v0.6.2-114 P1-1：高频可忽略事件只进 logcat debug，不污染 companion.log 主文件。
fn log_debug(msg: &str) {
    #[cfg(not(test))]
    {
        extern "C" {
            fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
        }
        unsafe {
            if let (Ok(tag), Ok(text)) = (CString::new("ZLCOMP"), CString::new(msg)) {
                __android_log_write(LOG_DEBUG, tag.as_ptr(), text.as_ptr());
            }
        }
    }
    #[cfg(test)]
    {
        let _ = msg;
    }
}

// ---------------------------------------------------------------------------
// dlopen / dlsym
// ---------------------------------------------------------------------------

fn dlerror_string() -> String {
    unsafe {
        let e = libc::dlerror();
        if e.is_null() {
            String::from("(no dlerror)")
        } else {
            CStr::from_ptr(e).to_string_lossy().into_owned()
        }
    }
}

// ---------------------------------------------------------------------------
// SELinux
// ---------------------------------------------------------------------------

/// 设置 socket 对象的创建上下文；传 None 则复位。
/// 与 libselinux 一致：写 context + NUL 设置，写单个 NUL 复位。
fn set_sockcreate_context(label: Option<&str>) -> std::io::Result<()> {
    // 进程级属性，多线程并发写会互相覆盖，必须串行
    let _guard = SOCKCREATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut f = fs::OpenOptions::new().write(true).open(SOCKCREATE_PROC)?;
    match label {
        Some(l) => {
            let mut v = l.as_bytes().to_vec();
            v.push(0);
            f.write_all(&v)
        }
        None => f.write_all(&[0u8]),
    }
}

fn set_xattr_label(path: &str, label: &str) -> bool {
    let c_path = match CString::new(path) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let c_name = match CString::new("security.selinux") {
        Ok(p) => p,
        Err(_) => return false,
    };
    let mut val: Vec<u8> = label.as_bytes().to_vec();
    val.push(0);

    unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            val.as_ptr() as *const c_void,
            val.len(),
            0,
        ) == 0
    }
}

fn label_socket(path: &str) {
    for label in SELINUX_LABELS {
        if set_xattr_label(path, label) {
            log(&format!("chcon {path} -> {label}"));
            return;
        }
    }
    log_err("! socket 路径所有 SELinux 标签都设置失败，App 侧 connect 很可能被拒绝");
}

// ---------------------------------------------------------------------------
// socket 辅助
// ---------------------------------------------------------------------------

unsafe fn sockaddr_un(path: &CString) -> Option<(libc::sockaddr_un, libc::socklen_t)> {
    let bytes = path.as_bytes_with_nul();
    let mut addr: libc::sockaddr_un = std::mem::zeroed();
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;

    if bytes.len() > addr.sun_path.len() {
        return None;
    }
    for (i, b) in bytes.iter().enumerate() {
        addr.sun_path[i] = *b as c_char;
    }

    let len = (std::mem::size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
    Some((addr, len))
}

/// 取对端凭据（`SO_PEERCRED`）。AF_UNIX 上这是内核在 connect 时写死的，
/// 对端无法伪造。拿不到就说明这条连接不合法（或内核太老），一律拒绝。
fn peer_cred(fd: c_int) -> Option<libc::ucred> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut c_void,
            &mut len,
        )
    };
    if rc != 0 {
        log_err(&format!(
            "SO_PEERCRED 失败: {}",
            std::io::Error::last_os_error()
        ));
        return None;
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        log_err(&format!("SO_PEERCRED 返回长度异常: {len}"));
        return None;
    }
    Some(cred)
}

/// fd 指向的 socket inode（`/proc/self/fd/N` -> "socket:[123]"）；fd 已失效返回 None。
fn fd_socket_inode(fd: c_int) -> Option<u64> {
    let path = CString::new(format!("/proc/self/fd/{fd}")).ok()?;
    let mut buf = [0 as c_char; 96];
    let n = unsafe { libc::readlink(path.as_ptr(), buf.as_mut_ptr(), buf.len()) };
    if n <= 0 || n as usize >= buf.len() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned();
    let open = s.find('[')?;
    let close = s.find(']')?;
    s[open + 1..close].parse().ok()
}

/// entry 返回后关闭 client fd（带 ABA 身份校验，见文件头的说明）。
fn close_client(fd: c_int, inode: Option<u64>) {
    match inode {
        Some(ino) => {
            if fd_socket_inode(fd) == Some(ino) {
                unsafe { libc::close(fd) };
            } else {
                log_debug(&format!("fd={fd} 已被载荷关闭或编号已被复用，跳过 close"));
            }
        }
        None => {
            unsafe { libc::close(fd) };
        }
    }
}

/// vega101 W3：1.5s 收发超时常量。
pub(crate) const SOCKET_GUARD_TIMEOUT_MS: i64 = 1_500;
/// v0.6.2-114 P0-2：主伴随通道 pair_fd 硬超时，避免 lspd 重启间隙把应用拖到 AMS 10s 超时。
/// v0.6.5-139 P0：HyperOS 3 冷开机时 system_server 首次拉起/握手 lspd 可达 ~4.3s，
/// 3s 会强制关闭 pair_fd 导致 LSPosed/HMA 未激活；放宽到 12s 兜底，普通 App 仍由
/// handler 侧 3s 的 tp_specialize 超时保护。
pub(crate) const PRIMARY_COMPANION_TIMEOUT_MS: i64 = 12_000;

/// vega101 W3：socket 号指向的 peercred UID 是否在基础 guard 白名单（root/系统）。
/// 作用域内的普通 App UID 由 allow.list 的 peer_allowed 另行放行。
pub fn socket_guard_uid_allowed(uid: u32) -> bool {
    uid == 0 || uid == 1000
}

pub(crate) fn set_send_timeout_ms(fd: c_int, ms: i64) {
    let tv = libc::timeval {
        tv_sec: (ms / 1000) as _,
        tv_usec: ((ms % 1000) * 1000) as _,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            &tv as *const _ as *const c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
}

fn set_recv_timeout_ms(fd: c_int, ms: i64) {
    // 32 位（armv7）下 time_t/suseconds_t 都是 32 位，必须显式收窄才能两端通编
    let tv = libc::timeval {
        tv_sec: (ms / 1000) as _,
        tv_usec: ((ms % 1000) * 1000) as _,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
}

fn read_exact(fd: c_int, buf: &mut [u8]) -> bool {
    let mut off = 0usize;
    while off < buf.len() {
        let n = unsafe { libc::read(fd, buf[off..].as_mut_ptr() as *mut c_void, buf.len() - off) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        off += n as usize;
    }
    true
}

fn write_all(fd: c_int, buf: &[u8]) -> bool {
    let mut off = 0usize;
    while off < buf.len() {
        let n = unsafe {
            libc::send(fd, buf[off..].as_ptr() as *const c_void, buf.len() - off, libc::MSG_NOSIGNAL)
        };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        off += n as usize;
    }
    true
}

/// 模块 ID 校验：只允许 `[A-Za-z0-9_-]`，1..=63 字节。
/// 服务端拿它拼 `/data/adb/modules/<id>`，必须挡住 `/`、`.`、NUL 造成的路径穿越。
fn valid_module_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// peek 到命令字节后**必须把它消费掉**。
///
/// MSG_PEEK 只是"看一眼"，字节仍留在接收队列里。若直接去读 `[u16 len]`，
/// 读到的是 `[cmd, len_lo]`——真机日志里的 `请求长度非法: 3330` 就是
/// `0x0d02`：`0x02`(REQ_COMPANION) + `0x0d`("oh_my_keymint".len())。
/// 所有第三方 companion 因此全部握手失败，主载荷反而正常（它不看命令字）。
fn consume_cmd_byte(fd: c_int) -> bool {
    let mut one = [0u8; 1];
    read_exact(fd, &mut one)
}

/// 读 `[u16 len][module_id]` 载荷（首字节已由 peek 判定并消费）。
fn read_request(fd: c_int) -> Option<String> {
    let mut hdr = [0u8; 2];
    if !read_exact(fd, &mut hdr) {
        return None;
    }
    let len = u16::from_le_bytes(hdr) as usize;
    if len == 0 || len > MAX_ID_LEN {
        // 带十六进制：若再看到 0x0d02 这类值，说明命令字节又被漏读了
        log_err(&format!("请求长度非法: {len} (0x{len:04x})"));
        return None;
    }
    let mut buf = vec![0u8; len];
    if !read_exact(fd, &mut buf) {
        return None;
    }
    let id = String::from_utf8(buf).ok()?;
    if !valid_module_id(&id) {
        log_err(&format!("请求里的 module_id 非法: {id:?}"));
        return None;
    }
    Some(id)
}

/// 把 root 打开的目录 fd 经 SCM_RIGHTS 传给对端，附带一字节状态标记。
fn send_dir_fd(sock: c_int, path: &str) {
    let c_path = match CString::new(path) {
        Ok(p) => p,
        Err(_) => {
            let _ = write_all(sock, &[REPL_FAIL]);
            return;
        }
    };
    let dirfd = unsafe {
        libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
    };
    if dirfd < 0 {
        log_err(&format!(
            "getModuleDir: open({path}) 失败: {}",
            std::io::Error::last_os_error()
        ));
        let _ = write_all(sock, &[REPL_FAIL]);
        return;
    }

    let mut data = [REPL_OK];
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
            *(libc::CMSG_DATA(cmsg) as *mut c_int) = dirfd;
            msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<c_int>() as u32) as _;
            libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL)
        }
    };
    unsafe { libc::close(dirfd) };

    if sent <= 0 {
        log_err(&format!(
            "getModuleDir: sendmsg({path}) 失败: {}",
            std::io::Error::last_os_error()
        ));
        let _ = write_all(sock, &[REPL_FAIL]);
    } else {
        log(&format!("getModuleDir: {path} -> SCM_RIGHTS 已发送"));
    }
}

struct ZnCompanion {
    version: i32,
    loaded: usize,
    connected: usize,
}

fn parse_zn_companion(id: &str, used: &str, sym: *mut c_void) -> Option<ZnCompanion> {
    #[cfg(target_pointer_width = "64")]
    const PTR: usize = 8;
    #[cfg(target_pointer_width = "32")]
    const PTR: usize = 4;

    let base = sym as *const u8;
    let version = unsafe { std::ptr::read_unaligned(base as *const i32) };
    if version != 3 && version != 4 {
        log_err(&format!(
            "[mod:{id}] zn_companion_module target_api_version={version} 不支持（仅 3/4），回退 Zygisk"
        ));
        return None;
    }
    let loaded = unsafe { std::ptr::read_unaligned(base.add(PTR) as *const usize) };
    let connected = unsafe { std::ptr::read_unaligned(base.add(PTR * 2) as *const usize) };
    if connected == 0 {
        log_err(&format!(
            "[mod:{id}] zn_companion_module v{version} 没有 onModuleConnected，回退 Zygisk companion"
        ));
        return None;
    }
    log(&format!(
        "[mod:{id}] zn_companion_module v{version} @ {connected:#x} ({used})"
    ));
    Some(ZnCompanion { version, loaded, connected })
}

fn call_zn_loaded(zn: &ZnCompanion) {
    if zn.loaded != 0 {
        let loaded: unsafe extern "C" fn() = unsafe { std::mem::transmute(zn.loaded) };
        unsafe { loaded() };
    }
}

fn serve_zn_companion(client_fd: c_int, id: &str, used: &str, sym: *mut c_void) -> bool {
    let Some(zn) = parse_zn_companion(id, used, sym) else {
        return false;
    };
    call_zn_loaded(&zn);
    let connected: unsafe extern "C" fn(c_int) = unsafe { std::mem::transmute(zn.connected) };
    // fd 所有权交给模块：后台监听线程会长期使用它，不能在这里 close。
    unsafe { connected(client_fd) };
    log(&format!("[mod:{id}] onModuleConnected 返回（zn v{}，fd 归模块）", zn.version));
    true
}

/// 0x02：懒加载第三方模块的 companion 实现并把这个连接交给它。
/// 失败只记日志、关连接，绝不影响守护进程与其它模块。
fn serve_module_companion(client_fd: c_int, id: &str, path: &str) {
    // v0.1-beta6 P2-E：只认模块真身。
    //
    // 旧实现优先 dlopen `/dev/.zloader/lsposed/modules/<id>.so` —— 那是 post-fs-data
    // 抄进 tmpfs 的镜像副本，权限 0644、标签 system_file，**任何 App 都读得到**，
    // 而这条路径上的文件正是"root 进程接下来要 dlopen 的代码"。虽然 App 写不了
    // system_file，但把"要执行的镜像"和"可读的展示副本"合成同一条路径，等于给
    // 供应链攻击留了一个"换掉镜像就换掉 root 代码"的落点。本进程是 root，
    // 直接读 /data/adb/modules 下的真身更短、更准，也顺手消掉了镜像被篡改的面。
    let mut handle = std::ptr::null_mut();
    let mut used = "";
    let Ok(c_path) = CString::new(path) else {
        log_err(&format!("[mod:{id}] 路径含 NUL，关闭 companion 连接"));
        let _ = write_all(client_fd, &[REPL_FAIL]);
        unsafe { libc::close(client_fd) };
        return;
    };
    let h = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW) };
    if !h.is_null() {
        handle = h;
        used = path;
    } else {
        log(&format!("[mod:{id}] dlopen {path} 失败: {}", dlerror_string()));
    }
    if handle.is_null() {
        log_err(&format!("[mod:{id}] 模块真身加载失败，关闭 companion 连接"));
        let _ = write_all(client_fd, &[REPL_FAIL]);
        unsafe { libc::close(client_fd) };
        return;
    }

    // v0.3.2：Zygisk Next 原生 companion 优先。ZN 模块导出的是
    // `struct ZygiskNextCompanionModule zn_companion_module`，不是 Zygisk 的
    // `zygisk_companion_entry(int)`。两者可以同时存在，但 ZN 清单行已经明确
    // 选了 companion 语义，这里先走 ZN，避免把结构体地址当函数指针调用。
    let zn_sym_name = CString::new("zn_companion_module").unwrap();
    let zn_sym = unsafe { libc::dlsym(handle, zn_sym_name.as_ptr()) };
    if !zn_sym.is_null() {
        if serve_zn_companion(client_fd, id, used, zn_sym) {
            return;
        }
        // 结构体版本非法/函数为空：按普通 Zygisk companion 再试一次。
    }

    let c_sym = CString::new("zygisk_companion_entry").unwrap();
    let sym = unsafe { libc::dlsym(handle, c_sym.as_ptr()) };
    if sym.is_null() {
        // 标准 Zygisk 模块可能不实现 companion，正常现象
        log(&format!("[mod:{id}] {used} 无 zygisk_companion_entry/zn_companion_module，关闭连接"));
        let _ = write_all(client_fd, &[REPL_FAIL]);
        unsafe { libc::close(client_fd) };
        return;
    }

    log(&format!("[mod:{id}] zygisk_companion_entry @ {:#x} ({used})", sym as usize));
    // 超时是我们给 peek 设的，绝不能留给模块：它自己的阻塞读会被 EAGAIN 打断
    set_recv_timeout_ms(client_fd, 0);
    // 在进入模块 entry 前锁定 socket inode：entry 内部可能 close 或 dup2 复用
    // 这个 fd，返回后只按 inode 身份关闭，避免 ABA 误关别人的 fd。
    let client_inode = fd_socket_inode(client_fd);
    let entry: unsafe extern "C" fn(c_int) = unsafe { std::mem::transmute(sym) };
    unsafe { entry(client_fd) };
    // v0.3.4 P0 加固：entry 返回时若模块已经 pthread_create + detach 了后台
    // 监听线程（Kill UID Seccomp 的 seccomp_unotify），fd 的所有权已经交给
    // 后台线程。这里绝不能 close；否则后台线程读到 EBADF，内核上的监听 fd
    // 也随之关闭，受保护进程收到 -ENOSYS。finish_worker_after_entry 会在
    // 仍有任务时 pthread_exit，让后台线程自然结束。
    let tasks = task_count();
    if tasks > 1 {
        log(&format!(
            "[mod:{id}] companion entry 返回，tasks={tasks}，保留 client_fd 给后台线程"
        ));
    } else {
        close_client(client_fd, client_inode);
        log(&format!("[mod:{id}] companion entry 返回，连接已关闭"));
    }
}

// ---------------------------------------------------------------------------
// 短命 fork + exec worker：第三方模块 .so 只在干净子进程里 dlopen
//
// 主进程只做 accept / 白名单判定 / fork / exec；第三方模块的 dlopen + entry
// 全在 execve 后的新进程执行。子进程异常（SIGSEGV/SIGABRT/exit）只回收一个
// worker，绝不拖垮 zloader 主进程。
//
// P0：绝不再有负一 pid / pid 0 / 通配 wait 的全局回收线程。
// 通配等待会抢收同进程其他线程的 ptrace SIGSTOP/SIGTRAP 事件，
// 导致 system_server 的精准 waitpid 收到 ECHILD。这里每个 worker 只按自己的
// worker_pid 精准等待，槽位也在该 worker 的等待线程里释放。
// ---------------------------------------------------------------------------

const MAX_COMPANION_WORKERS: usize = 256;

struct WorkerSlots {
    active: AtomicUsize,
    max: usize,
}

impl WorkerSlots {
    const fn new(max: usize) -> Self {
        Self { active: AtomicUsize::new(0), max }
    }

    fn try_acquire(&self) -> bool {
        let mut cur = self.active.load(Ordering::Acquire);
        loop {
            if cur >= self.max {
                return false;
            }
            match self.active.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(v) => cur = v,
            }
        }
    }

    fn release(&self) {
        let _ = self.active.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            if v == 0 { None } else { Some(v - 1) }
        });
    }

    #[allow(dead_code)] // 单测与诊断用；release 下只保留 try_acquire/release
    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

static WORKER_SLOTS: WorkerSlots = WorkerSlots::new(MAX_COMPANION_WORKERS);


#[cfg(test)]
mod socket_guard_tests {
    use super::*;

    #[test]
    fn socket_guard_uid_policy_allows_root_and_system_only() {
        assert!(socket_guard_uid_allowed(0));
        assert!(socket_guard_uid_allowed(1000));
        assert!(!socket_guard_uid_allowed(10001));
        assert!(!socket_guard_uid_allowed(2000));
    }

    #[test]
    fn set_send_timeout_is_applied_to_socketpair() {
        let mut pair = [-1 as c_int; 2];
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) };
        assert_eq!(rc, 0);
        set_send_timeout_ms(pair[0], SOCKET_GUARD_TIMEOUT_MS);
        set_recv_timeout_ms(pair[1], SOCKET_GUARD_TIMEOUT_MS);
        let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
        let rc2 = unsafe {
            libc::getsockopt(pair[0], libc::SOL_SOCKET, libc::SO_SNDTIMEO,
                &mut tv as *mut _ as *mut c_void, &mut len)
        };
        assert_eq!(rc2, 0);
        assert_eq!(tv.tv_sec, 1);
        assert_eq!(tv.tv_usec, 500_000);
        unsafe { libc::close(pair[0]); libc::close(pair[1]); }
    }
}
