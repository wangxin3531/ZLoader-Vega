use std::ffi::{c_void, CStr, CString};
use std::fs::File;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::Arc;

use anyhow::{bail, Result};

use crate::elf_loader::{self, CustomLibraryHandle};

#[repr(C)]
struct ExtInfo {
    flags: u64,
    reserved_addr: *const c_void,
    reserved_size: libc::size_t,
    relro_fd: libc::c_int,
    library_fd: libc::c_int,
    library_fd_offset: libc::off64_t,
    library_namespace: *const c_void,
}

extern "C" {
    fn android_dlopen_ext(filename: *const libc::c_char, flags: libc::c_int, ext_info: *const ExtInfo) -> *const c_void;
}

fn dlerror() -> Result<()> {
    let err = unsafe {
        CStr::from_ptr(libc::dlerror()).to_string_lossy()
    };
    bail!("dlopen failed: {err}");
}

/// 加载句柄有两种来源。
///
/// * `Custom` —— 自研用户态 ELF 加载器，**不进系统 linker 的 soinfo 链表**，
///   `dl_iterate_phdr` / `solist` 看不到；
/// * `System` —— `memfd + android_dlopen_ext` 的标准 linker 路径。
///
/// v0.2.2 最终收口：默认走 `Custom`（自研用户态 ELF 加载器）；遇到不支持的
/// ELF 特性或加载失败时安全回退 `System`（匿名 `memfd` + `android_dlopen_ext`，
/// 返回后立即 `drop(memfd)`）。`use_system_linker.flag` /
/// `ZLOADER_USE_SYSTEM_LINKER=1` 作为最高优先级应急开关，强制走 `System`。
#[derive(Clone)]
pub enum LibraryHandle {
    Custom(Arc<CustomLibraryHandle>),
    System(*const c_void),
}

unsafe impl Send for LibraryHandle {}
unsafe impl Sync for LibraryHandle {}

impl LibraryHandle {
    pub const fn null() -> Self {
        Self::System(ptr::null())
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::System(p) if p.is_null())
    }

    /// 统一卸载：Custom 走 fini + munmap，System 走 libc::dlclose。
    pub fn close(self) {
        match self {
            Self::Custom(h) => {
                if let Ok(h) = Arc::try_unwrap(h) {
                    unsafe { h.unload() };
                }
            }
            Self::System(p) if !p.is_null() => unsafe { libc::dlclose(p as *mut c_void); },
            _ => {}
        }
    }
}

fn force_system_linker() -> bool {
    if std::env::var_os("ZLOADER_USE_SYSTEM_LINKER").is_some_and(|v| v == "1") {
        return true;
    }
    if let Some(v) = std::env::var_os("ZLOADER_VARDIR") {
        if std::path::Path::new(&v).join("use_system_linker.flag").exists() {
            return true;
        }
    }
    [
        "/dev/zloader-lsposed/use_system_linker.flag",
        "/debug_ramdisk/zloader-lsposed/use_system_linker.flag",
        "/data/adb/modules/zloader_core/use_system_linker.flag",
        "/data/adb/zloader-vector/use_system_linker.flag",
        "/data/adb/zloader-probe/use_system_linker.flag",
    ].iter().any(|p| std::path::Path::new(p).exists())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DlopenStrategy {
    System,
    Private,
}

/// 纯判定辅助函数：默认走私有 ELF 加载器；仅当显式开启强制系统 linker 时走 System。
fn select_dlopen_strategy(force_system: bool) -> DlopenStrategy {
    if force_system {
        DlopenStrategy::System
    } else {
        DlopenStrategy::Private
    }
}

fn errno_interrupted() -> bool {
    std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
}

fn create_memfd() -> Result<OwnedFd> {
    // 空名 memfd：maps 显示 `/memfd: (deleted)`，不暴露磁盘路径。
    let fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            ::common::memfd::MEMFD_NAME_C.as_ptr() as *const libc::c_char,
            1u32, // MFD_CLOEXEC
        ) as libc::c_int
    };
    if fd < 0 {
        return Err(anyhow::anyhow!("memfd_create: {}", std::io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// 把来源 fd 完整拷贝到匿名 memfd。用 pread，保留调用方 fd 的偏移。
fn copy_to_memfd(src: BorrowedFd) -> Result<OwnedFd> {
    let dst = create_memfd()?;
    let mut off: libc::off_t = 0;
    let mut buf = [0u8; 1 << 16];
    loop {
        let n = unsafe {
            libc::pread(src.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), off)
        };
        if n < 0 {
            if errno_interrupted() { continue; }
            return Err(anyhow::anyhow!("pread: {}", std::io::Error::last_os_error()));
        }
        if n == 0 { break; }
        let n = n as usize;
        let mut done = 0usize;
        while done < n {
            let w = unsafe {
                libc::write(dst.as_raw_fd(), buf.as_ptr().add(done) as *const libc::c_void, n - done)
            };
            if w < 0 {
                if errno_interrupted() { continue; }
                return Err(anyhow::anyhow!("write memfd: {}", std::io::Error::last_os_error()));
            }
            if w == 0 { return Err(anyhow::anyhow!("write memfd: 短写")); }
            done += w as usize;
        }
        off = off.saturating_add(n as libc::off_t);
    }
    unsafe { libc::lseek(dst.as_raw_fd(), 0, libc::SEEK_SET); }
    Ok(dst)
}

fn system_dlopen(fd: BorrowedFd, flags: libc::c_int) -> Result<LibraryHandle> {
    // 调试档也不能把磁盘路径交给 linker：先把来源 fd 拷成匿名 memfd。
    let memfd = copy_to_memfd(fd)?;
    // filename 只作 soinfo 的 soname 标识，不参与路径查找；必须非空。
    let filename = ::common::memfd::MEMFD_SONAME.as_ptr() as *const libc::c_char;
    let info = ExtInfo {
        flags: 0x10, // ANDROID_DLEXT_USE_LIBRARY_FD
        reserved_addr: ptr::null(),
        reserved_size: 0,
        relro_fd: 0,
        library_fd: memfd.as_raw_fd(),
        library_fd_offset: 0,
        library_namespace: ptr::null(),
    };
    unsafe {
        let handle = android_dlopen_ext(filename, flags, &info);
        if handle.is_null() {
            let err = CStr::from_ptr(libc::dlerror()).to_string_lossy().into_owned();
            drop(memfd);
            return Err(anyhow::anyhow!("dlopen failed: {err}"));
        }
        // Bionic 的 ANDROID_DLEXT_USE_LIBRARY_FD 只在 android_dlopen_ext 调用期间
        // 用 library_fd 完成 ELF mmap，不接管 FD 所有权，也不会在 dlclose 时关闭它。
        // 返回后立即释放 OwnedFd，避免每个目标进程永久泄漏 /memfd: (deleted)。
        drop(memfd);
        Ok(LibraryHandle::System(handle))
    }
}

/// 用 dup 出来的 fd 读完整 ELF。用 pread（read_at）既不依赖也不改动调用方偏移。
fn read_fd_bytes(fd: BorrowedFd) -> Result<Vec<u8>> {
    let dup = unsafe { libc::dup(fd.as_raw_fd()) };
    if dup < 0 {
        return Err(anyhow::anyhow!("dup payload fd: {}", std::io::Error::last_os_error()));
    }
    let file = unsafe { File::from_raw_fd(dup) };
    let mut bytes = Vec::new();
    let mut off = 0u64;
    let mut buf = [0u8; 1 << 16];
    loop {
        use std::os::unix::fs::FileExt;
        match file.read_at(&mut buf, off) {
            Ok(0) => break,
            Ok(n) => {
                bytes.extend_from_slice(&buf[..n]);
                off += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(anyhow::anyhow!("payload fd 读取失败: {e}")),
        }
    }
    if bytes.is_empty() {
        return Err(anyhow::anyhow!("payload fd 为空"));
    }
    Ok(bytes)
}

/// 加载 ELF fd。默认走自研私有 ELF 加载器（`elf_loader::load`）；
/// 遇到不支持的 ELF 特性或失败时安全回退标准 linker（匿名 memfd + `android_dlopen_ext`），
/// 绝不中断应用启动。
pub fn dlopen_fd(fd: BorrowedFd, flags: libc::c_int) -> Result<LibraryHandle> {
    let force = force_system_linker();
    match select_dlopen_strategy(force) {
        DlopenStrategy::System => {
            crate::abi::trace_api("[dlfcn] force system linker via anonymous memfd");
            system_dlopen(fd, flags)
        }
        DlopenStrategy::Private => {
            match read_fd_bytes(fd).and_then(|bytes| elf_loader::load(&bytes)) {
                Ok(h) => {
                    crate::abi::trace_api("[elf-loader] custom ELF load ok (bypass system linker)");
                    Ok(LibraryHandle::Custom(Arc::new(h)))
                }
                Err(err) => {
                    let kind = err
                        .downcast_ref::<elf_loader::ElfLoadError>()
                        .map(|e| e.kind_tag())
                        .unwrap_or("Other");
                    crate::abi::trace_api_err(&format!(
                        "[elf-loader] private load failed, fallback to system linker [kind={kind}]: {err:#}"
                    ));
                    system_dlopen(fd, flags)
                }
            }
        }
    }
}

pub fn dlsym(handle: &LibraryHandle, symbol: &str) -> Result<*const c_void> {
    match handle {
        LibraryHandle::Custom(h) => h.find_symbol(symbol)
            .ok_or_else(|| anyhow::anyhow!("elf-loader: symbol {symbol} not found")),
        LibraryHandle::System(p) => {
            let symbol = CString::new(symbol)?;
            unsafe {
                let addr = libc::dlsym(*p as *mut c_void, symbol.as_ptr());
                if addr.is_null() {
                    dlerror()?;
                }
                Ok(addr)
            }
        }
    }
}

#[cfg(test)]
mod dlopen_strategy_tests {
    use super::*;

    #[test]
    fn default_uses_private_elf_loader() {
        assert_eq!(select_dlopen_strategy(false), DlopenStrategy::Private);
    }

    #[test]
    fn force_system_overrides_default() {
        assert_eq!(select_dlopen_strategy(true), DlopenStrategy::System);
    }
    #[test]
    fn memfd_is_closed_immediately_after_drop() {
        let fd = create_memfd().expect("memfd_create 必须成功");
        let raw = fd.as_raw_fd();
        drop(fd);
        let rc = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        assert_eq!(
            rc, -1,
            "drop(OwnedFd) 后 fd {raw} 必须已关闭，实际 fcntl={rc}"
        );
    }

}
