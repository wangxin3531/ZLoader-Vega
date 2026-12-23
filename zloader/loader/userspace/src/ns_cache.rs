//! v0.6.2 F7：`SCM_RIGHTS` 传递缓存 Mount Namespace FD。
//!
//! 在 globalUmount 开启且 SuSFS 未接管的目标上，可用隔离 mount namespace
//! 缓存其 `/proc/self/ns/mnt` FD，并通过 Unix socket 的 `SCM_RIGHTS` 传给
//! 卸载 helper，与 SuSFS 的 in-kernel 路径完全解耦。

use std::io;
use std::mem;
use std::os::unix::io::RawFd;
use std::sync::Mutex;

static CACHED_NS_FD: Mutex<Option<RawFd>> = Mutex::new(None);

fn cmsg_space_fd() -> usize {
    unsafe { libc::CMSG_SPACE(mem::size_of::<RawFd>() as u32) as usize }
}

/// 通过 `SCM_RIGHTS` 发送一个 FD（带 1 字节占位 payload，`MSG_NOSIGNAL`）。
pub fn send_fd_scm_rights(sock_fd: RawFd, fd_to_send: RawFd) -> io::Result<()> {
    if sock_fd < 0 || fd_to_send < 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative fd"));
    }
    let mut dummy: u8 = 0x5A;
    let mut iov = libc::iovec {
        iov_base: &mut dummy as *mut u8 as *mut libc::c_void,
        iov_len: 1,
    };
    let cmsg_space = cmsg_space_fd();
    let mut cmsg_buf = vec![0u8; cmsg_space];
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::new(io::ErrorKind::Other, "CMSG_FIRSTHDR null"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<RawFd>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            &fd_to_send as *const RawFd as *const u8,
            libc::CMSG_DATA(cmsg),
            mem::size_of::<RawFd>(),
        );
        let n = libc::sendmsg(sock_fd, &msg, libc::MSG_NOSIGNAL);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// 接收 `SCM_RIGHTS` FD；自动设置 `MSG_CMSG_CLOEXEC`，校验 cmsg 类型与长度。
pub fn recv_fd_scm_rights(sock_fd: RawFd) -> io::Result<RawFd> {
    if sock_fd < 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative fd"));
    }
    let mut dummy: u8 = 0;
    let mut iov = libc::iovec {
        iov_base: &mut dummy as *mut u8 as *mut libc::c_void,
        iov_len: 1,
    };
    let cmsg_space = cmsg_space_fd();
    let mut cmsg_buf = vec![0u8; cmsg_space];
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space as _;
    unsafe {
        let n = libc::recvmsg(sock_fd, &mut msg, libc::MSG_CMSG_CLOEXEC);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed before SCM_RIGHTS"));
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "SCM_RIGHTS truncated"));
        }
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null()
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "missing SCM_RIGHTS"));
        }
        let want = libc::CMSG_LEN(mem::size_of::<RawFd>() as u32) as usize;
        if ((*cmsg).cmsg_len as usize) < want {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "short SCM_RIGHTS cmsg"));
        }
        let mut fd: RawFd = -1;
        std::ptr::copy_nonoverlapping(
            libc::CMSG_DATA(cmsg),
            &mut fd as *mut RawFd as *mut u8,
            mem::size_of::<RawFd>(),
        );
        if fd < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid received fd"));
        }
        Ok(fd)
    }
}

/// 创建/刷新隔离 mount namespace 并缓存其 `/proc/self/ns/mnt` FD。
/// 注意：该调用会改变当前线程 mount namespace 视图，只在专用卸载 helper 子进程调用。
pub fn cache_mount_namespace() -> io::Result<RawFd> {
    let mut slot = CACHED_NS_FD.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(fd) = *slot {
        if fd >= 0 {
            return Ok(fd);
        }
    }
    unsafe {
        if libc::unshare(libc::CLONE_NEWNS) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::mount(std::ptr::null(), b"/\0".as_ptr() as *const libc::c_char,
                       std::ptr::null(), (libc::MS_SLAVE | libc::MS_REC) as _, std::ptr::null()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let path = std::ffi::CString::new("/proc/self/ns/mnt").unwrap();
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    *slot = Some(fd);
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scm_rights_round_trip_preserves_open_fd() {
        let mut sv = [-1i32; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) }, 0);
        let path = std::ffi::CString::new("/dev/null").unwrap();
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        assert!(fd >= 0);
        send_fd_scm_rights(sv[0], fd).unwrap();
        let got = recv_fd_scm_rights(sv[1]).unwrap();
        assert!(got >= 0);
        let mut st: libc::stat = unsafe { mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(got, &mut st) }, 0);
        unsafe { libc::close(got); libc::close(fd); libc::close(sv[0]); libc::close(sv[1]); }
    }

    #[test]
    fn bad_socket_fd_is_invalid_input() {
        assert!(send_fd_scm_rights(-1, 0).is_err());
        assert!(recv_fd_scm_rights(-1).is_err());
    }
}
