use std::ffi::{c_void, CStr, CString};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::ptr;

use anyhow::{bail, Result};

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
    
    bail!("dlopen failed: {err}");  // Todo: error handling
}

/// `android_dlopen_ext` 的句柄。
///
/// v1.0.4 起 derive Copy：句柄要同时交给 `dlsym`（按值传）和 `ZygiskModule`
/// 保存（供 DLCLOSE_MODULE_LIBRARY 用）。裸指针本来就是 Copy 语义。
#[derive(Clone, Copy)]
pub struct LibraryHandle(*const c_void);

// dlopen 句柄由 bionic 的 linker 自己管理，跨线程 dlsym/dlclose 是合法的；
// 这个裸指针只是句柄值的载体，不解引用任何内存，所以 Send/Sync 成立。
// 不加这两行，ZygiskModule 就不再是 Send，Mutex<Vec<ZygiskModule>> 直接编译失败。
unsafe impl Send for LibraryHandle {}
unsafe impl Sync for LibraryHandle {}

impl LibraryHandle {
    /// 原始句柄，仅用于 `dlclose`。
    pub fn as_ptr(self) -> *mut c_void {
        self.0 as *mut c_void
    }

    /// 已卸载后的空句柄。
    pub const fn null() -> Self {
        Self(ptr::null())
    }
}

pub fn dlopen_fd(fd: BorrowedFd, flags: libc::c_int) -> Result<LibraryHandle> {
    // filename 只作 soinfo 的 soname 标识，不参与路径查找，内核 maps 里看到的是
    // memfd 自己的 dentry。但**必须非空** —— bionic 把空 filename 当"主可执行文件"，
    // 会拒绝从 fd 加载。具体取什么值见 common::memfd。
    let filename = ::common::memfd::MEMFD_SONAME.as_ptr() as *const libc::c_char;
    let info = ExtInfo {
        flags: 0x10,  // ANDROID_DLEXT_USE_LIBRARY_FD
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

        Ok(LibraryHandle(handle))
    }
}

pub fn dlsym(handle: LibraryHandle, symbol: &str) -> Result<*const c_void> {
    let symbol = CString::new(symbol).unwrap();
    
    unsafe {
        let addr = libc::dlsym(handle.0 as _, symbol.as_ptr());
        
        if addr.is_null() {
            dlerror()?;
        }
        
        Ok(addr)
    }
}
