
// ============================================================================
// v0.1-beta10：root-only 匿名 socketpair broker（零自定义 SELinux 策略）
// ============================================================================

/// 从 socket 接收消息体与最多一个伴随 SCM_RIGHTS fd。
fn recv_msg_with_fd(sock: c_int, buf: &mut [u8]) -> (isize, Option<c_int>) {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut c_void,
        iov_len: buf.len(),
    };
    let mut cmsg_buf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    let n = loop {
        let r = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break r;
    };
    if n <= 0 {
        return (n, None);
    }

    let mut got_fd: Option<c_int> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let header = libc::CMSG_LEN(0) as usize;
                let total = (*cmsg).cmsg_len as usize;
                if total >= header {
                    let count = (total - header) / std::mem::size_of::<c_int>();
                    let ptr = libc::CMSG_DATA(cmsg) as *const c_int;
                    for idx in 0..count {
                        let v = *ptr.add(idx);
                        if v < 0 {
                            continue;
                        }
                        if got_fd.is_none() {
                            got_fd = Some(v);
                        } else {
                            // 防御异常多 fd 应答：只保留首 fd，其余立即关闭。
                            libc::close(v);
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    (n, got_fd)
}

/// v0.6.3：空闲时用 poll 等待下一请求（保持持久控制通道），收到首字节后
/// 再设置 REQ_TIMEOUT_MS 收发超时，防止半包请求永久占住 broker 线程。
fn wait_request_readable(fd: c_int) -> bool {
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    loop {
        let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
        if rc < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        if rc == 0 {
            continue;
        }
        return pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0;
    }
}

fn recv_request_with_timeout(sock: c_int, buf: &mut [u8]) -> (isize, Option<c_int>) {
    if !wait_request_readable(sock) {
        return (-1, None);
    }
    set_recv_timeout_ms(sock, REQ_TIMEOUT_MS);
    set_send_timeout_ms(sock, REQ_TIMEOUT_MS);
    recv_msg_with_fd(sock, buf)
}

/// vega101 W3：accept 后立即校验 peercred 并设置 1.5s 收发超时，防异常连接挂死守护。
/// 仅允许 root（uid=0）或 system（uid=1000）；其他 UID 一律拒绝。
pub fn enforce_socket_guard(fd: std::os::unix::io::RawFd) -> std::io::Result<()> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if cred.uid != 0 && cred.uid != 1000 && !socket_guard_uid_allowed(cred.uid) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "non-root peer rejected",
        ));
    }
    set_recv_timeout_ms(fd, SOCKET_GUARD_TIMEOUT_MS);
    set_send_timeout_ms(fd, SOCKET_GUARD_TIMEOUT_MS);
    Ok(())
}

#[cfg(test)]
mod guard_tests {
    use super::*;

    #[test]
    fn enforce_socket_guard_rejects_non_root_host_peer() {
        let mut pair = [-1 as c_int; 2];
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) };
        assert_eq!(rc, 0);
        let res = enforce_socket_guard(pair[0]);
        let host_uid = unsafe { libc::getuid() };
        if host_uid != 0 && host_uid != 1000 {
            assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
        } else {
            assert!(res.is_ok());
        }
        unsafe { libc::close(pair[0]); libc::close(pair[1]); }
    }

    #[test]
    fn enforce_socket_guard_rejects_invalid_fd() {
        assert!(enforce_socket_guard(-1).is_err());
    }
}

/// 服务一个由 zloader 经 pidfd_getfd 转交的持久化多路复用匿名控制通道。
/// 目标进程退出或桥接库自卸载关闭对端时立即 EOF 退出，零线程/fd 泄漏。
fn serve_brokered_client(ctrl_fd: c_int, cred: libc::ucred, payload_entry: Option<usize>) {
    // v0.6.3：不再把接收超时清零（半包请求会永久阻塞）；send 保持有界，
    // recv 由 recv_request_with_timeout 在每次收到首字节后按请求加超时。
    set_send_timeout_ms(ctrl_fd, REQ_TIMEOUT_MS);
    // v0.2.0：broker 路径改用专用准入，不再查不含扩白条目的 allow.list。
    // R4：会话准入与命令准入分离，寄生管理器可建立会话后再走主框架命令闸门。
    if !broker_can_open_session(cred.uid) {
        log_err(&format!(
            "[broker] 拒绝连接: uid={} pid={} 系统公共身份拒绝",
            cred.uid, cred.pid
        ));
        unsafe { libc::close(ctrl_fd) };
        return;
    }

    let mut buf = [0u8; 256];
    loop {
        let (n, pass_fd) = recv_request_with_timeout(ctrl_fd, &mut buf);
        if n <= 0 {
            if let Some(fd) = pass_fd {
                unsafe { libc::close(fd) };
            }
            break;
        }
        let n = n as usize;
        let cmd = buf[0];
        if n < 3 {
            if let Some(fd) = pass_fd {
                unsafe { libc::close(fd) };
            }
            let _ = write_all(ctrl_fd, &[REPL_FAIL]);
            continue;
        }
        let id_len = u16::from_le_bytes([buf[1], buf[2]]) as usize;
        if 3 + id_len > n || id_len > 63 {
            if let Some(fd) = pass_fd {
                unsafe { libc::close(fd) };
            }
            let _ = write_all(ctrl_fd, &[REPL_FAIL]);
            continue;
        }
        let id = match std::str::from_utf8(&buf[3..3 + id_len]) {
            Ok(s) => s.to_string(),
            Err(_) => {
                if let Some(fd) = pass_fd {
                    unsafe { libc::close(fd) };
                }
                let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                continue;
            }
        };

        if !broker_cmd_allowed(cred.uid, cmd) {
            if let Some(fd) = pass_fd {
                unsafe { libc::close(fd) };
            }
            log_err(&format!(
                "[broker] 命令拒绝: uid={} cmd={cmd:#04x} pid={}",
                cred.uid, cred.pid
            ));
            let _ = write_all(ctrl_fd, &[REPL_FAIL]);
            continue;
        }

        match cmd {
            REQ_MODULE_DIR => {
                if let Some(fd) = pass_fd {
                    unsafe { libc::close(fd) };
                }
                if !valid_module_id(&id) || !module_allowed(&id, cred.uid) {
                    log_err(&format!(
                        "[broker] REQ_MODULE_DIR 拒绝: uid={} id={id}",
                        cred.uid
                    ));
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    continue;
                }
                let Some(dir) = module_dir(&id) else {
                    log_err(&format!("[broker] REQ_MODULE_DIR 不存在: id={id}"));
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    continue;
                };
                log(&format!("[broker] REQ_MODULE_DIR id={id} uid={}", cred.uid));
                send_dir_fd(ctrl_fd, &dir);
            }
            REQ_COMPANION => {
                let Some(pair_fd) = pass_fd else {
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    continue;
                };
                if !valid_module_id(&id) || !module_allowed(&id, cred.uid) {
                    log_err(&format!(
                        "[broker] REQ_COMPANION 拒绝: uid={} id={id}",
                        cred.uid
                    ));
                    unsafe { libc::close(pair_fd) };
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    continue;
                }
                log(&format!("[broker] REQ_COMPANION id={id} uid={}", cred.uid));
                if deliver_companion(pair_fd, &id) {
                    let _ = write_all(ctrl_fd, &[REPL_OK]);
                } else {
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                }
            }
            REQ_FORCE_UNMOUNT => {
                if let Some(fd) = pass_fd {
                    unsafe { libc::close(fd) };
                }
                // 只允许「进程给自己申请卸载」：root 可代办，其余必须 uid 自证。
                let parsed = id
                    .split_once(':')
                    .and_then(|(p, u)| Some((p.parse::<i32>().ok()?, u.parse::<u32>().ok()?)));
                let Some((pid, target_uid)) = parsed else {
                    log_err(&format!("[broker] REQ_FORCE_UNMOUNT 载荷非法: {id:?}"));
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    continue;
                };
                if pid <= 0 || (cred.uid != 0 && cred.uid != target_uid) {
                    log_err(&format!(
                        "[broker] REQ_FORCE_UNMOUNT 拒绝: cred_uid={} target_uid={target_uid} pid={pid}",
                        cred.uid
                    ));
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    continue;
                }
                let Some(handler) = FORCE_UNMOUNT_HANDLER.get() else {
                    log_err("[broker] REQ_FORCE_UNMOUNT 未注册执行器");
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    continue;
                };
                let ok = handler(pid, target_uid);
                log(&format!(
                    "[broker] REQ_FORCE_UNMOUNT pid={pid} uid={target_uid} ok={ok}"
                ));
                let _ = write_all(ctrl_fd, if ok { &[REPL_OK] } else { &[REPL_FAIL] });
            }
            REQ_PRIMARY_COMPANION => {
                let Some(pair_fd) = pass_fd else {
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    continue;
                };
                match payload_entry {
                    Some(addr) => {
                        let inode = fd_socket_inode(pair_fd);
                        // v0.6.2-114 P0-2：收发都设有限超时，禁止 pair_fd 无限阻塞；
                        // 超时后 entry 返回，close_client 做 inode 校验后安全关闭。
                        set_recv_timeout_ms(pair_fd, PRIMARY_COMPANION_TIMEOUT_MS);
                        set_send_timeout_ms(pair_fd, PRIMARY_COMPANION_TIMEOUT_MS);
                        let _ = write_all(ctrl_fd, &[REPL_OK]);
                        let spawned = std::thread::Builder::new()
                            .name("io-fd".into())
                            .spawn(move || {
                                let started = std::time::Instant::now();
                                let entry: unsafe extern "C" fn(c_int) =
                                    unsafe { std::mem::transmute(addr) };
                                unsafe { entry(pair_fd) };
                                let elapsed_ms = started.elapsed().as_millis();
                                if elapsed_ms >= PRIMARY_COMPANION_TIMEOUT_MS as u128 {
                                    log_err(&format!(
                                        "[broker] primary companion timeout after {elapsed_ms}ms fd={pair_fd}; closing pair"
                                    ));
                                }
                                close_client(pair_fd, inode);
                            });
                        if let Err(e) = spawned {
                            log_err(&format!("[broker] spawn primary thread failed: {e}"));
                            close_client(pair_fd, inode);
                        }
                    }
                    None => {
                        unsafe { libc::close(pair_fd) };
                        let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    }
                }
            }
            _ => {
                if let Some(fd) = pass_fd {
                    unsafe { libc::close(fd) };
                }
                let _ = write_all(ctrl_fd, &[REPL_FAIL]);
            }
        }
    }
    unsafe { libc::close(ctrl_fd) };
}

/// v0.6.3-119：限制 broker 同时存活客户端线程/句柄数，防止高频拉起 App 或
/// 异常连接堆积时耗尽 fd / 线程资源；超限直接关闭并快速返回给客户端重连退避。
const MAX_ACTIVE_BROKER_CLIENTS: usize = 128;
static ACTIVE_BROKER_CLIENTS: AtomicUsize = AtomicUsize::new(0);

struct BrokerClientSlot;
impl BrokerClientSlot {
    fn acquire() -> Option<Self> {
        let mut cur = ACTIVE_BROKER_CLIENTS.load(Ordering::Acquire);
        loop {
            if cur >= MAX_ACTIVE_BROKER_CLIENTS {
                return None;
            }
            match ACTIVE_BROKER_CLIENTS.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self),
                Err(v) => cur = v,
            }
        }
    }
}
impl Drop for BrokerClientSlot {
    fn drop(&mut self) {
        ACTIVE_BROKER_CLIENTS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn run_broker_loop(payload_entry: Option<usize>) {
    let broker_path = broker_sock_path();
    if let Some(dir) = std::path::Path::new(&broker_path).parent() {
        let _ = fs::create_dir_all(dir);
    }
    let _ = fs::remove_file(&broker_path);
    let Ok(c_sock) = CString::new(broker_path.as_str()) else { return };
    let Some((addr, len)) = (unsafe { sockaddr_un(&c_sock) }) else { return };

    // 不设置自定义 sockcreate：su <-> su 通信天然合法，零 SELinux 策略
    let listen_fd = unsafe {
        libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
    };
    if listen_fd < 0 {
        log_err(&format!("[broker] socket() failed: {}", std::io::Error::last_os_error()));
        return;
    }
    if unsafe { libc::bind(listen_fd, &addr as *const _ as *const libc::sockaddr, len) } != 0 {
        log_err(&format!("[broker] bind {broker_path} failed: {}", std::io::Error::last_os_error()));
        unsafe { libc::close(listen_fd) };
        return;
    }
    unsafe {
        libc::chmod(c_sock.as_ptr(), 0o600);
        libc::chown(c_sock.as_ptr(), 0, 0);
    }
    if unsafe { libc::listen(listen_fd, 32) } != 0 {
        log_err(&format!("[broker] listen failed: {}", std::io::Error::last_os_error()));
        unsafe { libc::close(listen_fd) };
        return;
    }
    log(&format!("[broker] listening on {broker_path} (0600 root:root, zero-sepolicy)"));

    loop {
        let cfd = unsafe {
            libc::accept4(listen_fd, std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC)
        };
        if cfd < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            continue;
        }
        // vega101 W3：accept 后先过 peercred + 1.5s 收发超时 guard，再严格校验 root。
        if let Err(e) = enforce_socket_guard(cfd) {
            log_err(&format!("[broker] socket guard 拒绝连接: {e}"));
            unsafe { libc::close(cfd) };
            continue;
        }
        // 严格只放行 root (uid == 0) 的 zloader 进程
        match peer_cred(cfd) {
            Some(c) if c.uid == 0 => {}
            other => {
                log_err(&format!("[broker] 拒绝非 root 连接: {:?}", other.map(|c| (c.pid, c.uid, c.gid))));
                unsafe { libc::close(cfd) };
                continue;
            }
        }
        let mut hdr = [0u8; 12];
        let (n, ctrl_fd) = recv_msg_with_fd(cfd, &mut hdr);
        unsafe { libc::close(cfd) };
        if n == 12 {
            if let Some(fd) = ctrl_fd {
                if ACTIVE_BROKER_CLIENTS.load(Ordering::Acquire) >= MAX_ACTIVE_BROKER_CLIENTS {
                    log_err(&format!(
                        "[broker] active client limit {MAX_ACTIVE_BROKER_CLIENTS} reached; reject fd={fd}"
                    ));
                    unsafe { libc::close(fd) };
                    continue;
                }
                let Some(slot) = BrokerClientSlot::acquire() else {
                    unsafe { libc::close(fd) };
                    continue;
                };
                let cred = libc::ucred {
                    pid: i32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]),
                    uid: u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]),
                    gid: u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]),
                };
                let spawned = std::thread::Builder::new()
                    .name("io-client".into())
                    .spawn(move || {
                        let _slot = slot;
                        serve_brokered_client(fd, cred, payload_entry);
                    });
                if let Err(e) = spawned {
                    log_err(&format!("[broker] spawn client thread failed: {e}"));
                    unsafe { libc::close(fd) };
                }
            }
        } else if let Some(fd) = ctrl_fd {
            unsafe { libc::close(fd) };
        }
    }
}
