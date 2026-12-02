use std::ffi::{c_void, CStr, CString};
use std::fs::File;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd};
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

/// v0.1-beta9：加载句柄有两种来源。
///
/// * `Custom` —— 自研用户态 ELF 加载器，**不进系统 linker 的 soinfo 链表**，
///   `dl_iterate_phdr` / `solist` 看不到；
/// * `System` —— beta8 的 `memfd + android_dlopen_ext` 兜底路径。
///
/// 二分开关：`/dev/zloader-lsposed/use_system_linker.flag` 或环境变量
/// `ZLOADER_USE_SYSTEM_LINKER=1` 强制走 System；自研加载器遇到 PT_TLS /
/// DT_TEXTREL / 未支持重定位 / 强未定义符号缺失时自动回退 System。
#[derive(Clone)]
pub enum LibraryHandle {
    Custom(Arc<CustomLibraryHandle>),
    System(*const c_void),
}

unsafe impl Send for LibraryHandle {}
unsafe impl Sync for LibraryHandle {}

impl LibraryHandle {
    /// 仅 System 句柄有裸指针；Custom 句柄返回 null（统一用 `close()` 卸载）。
    pub fn as_ptr(self) -> *mut c_void {
        match self {
            Self::System(p) => p as *mut c_void,
            Self::Custom(_) => ptr::null_mut(),
        }
    }

    pub const fn null() -> Self {
        Self::System(ptr::null())
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::System(p) if p.is_null())
    }

    /// 是否由自研加载器加载（WebUI 状态栏用得上）。
    pub fn is_custom(&self) -> bool {
        matches!(self, Self::Custom(_))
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
    std::env::var_os("ZLOADER_USE_SYSTEM_LINKER").is_some_and(|v| v == "1")
        || std::path::Path::new("/dev/zloader-lsposed/use_system_linker.flag").exists()
}

fn system_dlopen(fd: BorrowedFd, flags: libc::c_int) -> Result<LibraryHandle> {
    // filename 只作 soinfo 的 soname 标识，不参与路径查找；必须非空。
    let filename = ::common::memfd::MEMFD_SONAME.as_ptr() as *const libc::c_char;
    let info = ExtInfo {
        flags: 0x10, // ANDROID_DLEXT_USE_LIBRARY_FD
        reserved_addr: ptr::null(),
        reserved_size: 0,
        relro_fd: 0,
        library_fd: fd.as_raw_fd(),
        library_fd_offset: 0,
        library_namespace: ptr::null(),
    };
    unsafe {
        let handle = android_dlopen_ext(filename, flags, &info);
        if handle.is_null() {
            dlerror()?;
        }
        Ok(LibraryHandle::System(handle))
    }
}

/// 加载 ELF fd。默认走自研加载器；不可安全处理时无缝回退 beta8 路径。
pub fn dlopen_fd(fd: BorrowedFd, flags: libc::c_int) -> Result<LibraryHandle> {
    if force_system_linker() {
        return system_dlopen(fd, flags);
    }
    // 用 dup 出来的 fd 读完整 ELF。注意：dup 共享文件偏移，`read_to_end` 会把偏移推到
    // EOF，而回退路径 `android_dlopen_ext(USE_LIBRARY_FD)` 用的还是调用方那个 fd。
    // 这里改用 pread（read_at），既不依赖也不改动任何一方的偏移。
    let dup = unsafe { libc::dup(fd.as_raw_fd()) };
    if dup >= 0 {
        let file = unsafe { File::from_raw_fd(dup) };
        let mut bytes = Vec::new();
        let mut ok = true;
        let mut off = 0u64;
        let mut buf = [0u8; 1 << 16];
        loop {
            use std::os::unix::fs::FileExt;
            match file.read_at(&mut buf, off) {
                Ok(0) => break,
                Ok(n) => { bytes.extend_from_slice(&buf[..n]); off += n as u64; }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => { ok = false; break; }
            }
        }
        if ok && !bytes.is_empty() {
            match elf_loader::load(&bytes) {
                Ok(h) => {
                    crate::abi::trace_api("[elf-loader] custom ELF load ok (bypass system linker)");
                    return Ok(LibraryHandle::Custom(Arc::new(h)));
                }
                Err(err) => {
                    // 回退是设计内的安全网：PT_TLS / DT_TEXTREL / 未支持重定位一律
                    // 降级到 beta8 的 memfd + android_dlopen_ext，绝不强行继续。
                    crate::abi::trace_api(&format!("[elf-loader] fallback to system linker: {err}"));
                }
            }
        }
    }
    system_dlopen(fd, flags)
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
