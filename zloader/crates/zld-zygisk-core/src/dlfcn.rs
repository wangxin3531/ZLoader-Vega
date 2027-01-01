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
    // v0.2：路径策略归还宿主后端，核心不再自带 /dev、/data 字面量。
    if std::env::var_os("ZLOADER_USE_SYSTEM_LINKER").is_some_and(|v| v == "1") {
        return true;
    }
    crate::backend::backend().use_system_linker()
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

/// 纯判定辅助：`/proc/self/fd/<n>` 的 readlink 目标是否指向 memfd。
fn is_memfd_link(target: &str) -> bool {
    target.starts_with("/memfd:")
}

/// 检测传入 fd 是否已经是 memfd（例如由 ksud 预贴 `system_lib_file` 标签后经 SCM_RIGHTS 送入）。
/// 若 readlink 失败则保守返回 false，走原有 copy_to_memfd 兜底。
fn is_existing_memfd(fd: BorrowedFd) -> bool {
    let link_path = format!("/proc/self/fd/{}", fd.as_raw_fd());
    match std::fs::read_link(&link_path) {
        Ok(target) => is_memfd_link(&target.to_string_lossy()),
        Err(_) => false,
    }
}

fn system_dlopen(fd: BorrowedFd, flags: libc::c_int) -> Result<LibraryHandle> {
    // R10（P0）：调用方递进来的若是 memfd（ksud 经 SCM_RIGHTS 送入、已贴原厂
    // `system_lib_file` 标签），必须直接复用，绝不能在目标进程内再 copy_to_memfd
    // 造一个未贴标的新 memfd（继承 tmpfs 上下文 → Bionic mmap 可执行段被 SELinux
    // 拒绝 Permission denied）。只有磁盘路径等普通 fd 才走匿名拷贝兜底。
    let owned_memfd = if is_existing_memfd(fd) {
        // 偏移归零只是防御：Bionic 按 library_fd_offset=0 映射，不依赖当前偏移。
        unsafe {
            libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET);
        }
        None
    } else {
        Some(copy_to_memfd(fd)?)
    };
    let library_fd = owned_memfd
        .as_ref()
        .map(|m| m.as_raw_fd())
        .unwrap_or_else(|| fd.as_raw_fd());
    // filename 只作 soinfo 的 soname 标识，不参与路径查找；必须非空。
    let filename = ::common::memfd::MEMFD_SONAME.as_ptr() as *const libc::c_char;
    let info = ExtInfo {
        flags: 0x10, // ANDROID_DLEXT_USE_LIBRARY_FD
        reserved_addr: ptr::null(),
        reserved_size: 0,
        relro_fd: 0,
        library_fd,
        library_fd_offset: 0,
        library_namespace: ptr::null(),
    };
    unsafe {
        let handle = android_dlopen_ext(filename, flags, &info);
        if handle.is_null() {
            let err = CStr::from_ptr(libc::dlerror()).to_string_lossy().into_owned();
            drop(owned_memfd);
            return Err(anyhow::anyhow!("dlopen failed: {err}"));
        }
        // Bionic 的 ANDROID_DLEXT_USE_LIBRARY_FD 只在 android_dlopen_ext 调用期间
        // 用 library_fd 完成 ELF mmap，不接管 FD 所有权，也不会在 dlclose 时关闭它。
        // 只有 copy_to_memfd 分支的 owned_memfd 在返回后立即释放；复用的调用方 fd 是
        // 借用的，严禁在这里关闭（调用方负责关闭其 OwnedFd）。
        drop(owned_memfd);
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
                    // v0.6.5-130：私有 ELF 严格装载为默认路径；只有明确触发
                    // 未定义符号时才按策略降级系统 linker，并输出完整符号名诊断，
                    // 其它结构/重定位错误直接失败，禁止静默回退。
                    match err.downcast_ref::<elf_loader::ElfLoadError>() {
                        Some(elf_loader::ElfLoadError::MissingSymbol(symbol)) => {
                            crate::abi::trace_api_err(&format!(
                                "[elf-loader] unresolved undefined symbol `{symbol}` [kind=MissingSymbol]; fallback_to_system_linker_by_policy: {err:#}"
                            ));
                            system_dlopen(fd, flags)
                        }
                        _ => {
                            crate::abi::trace_api_err(&format!(
                                "[elf-loader] strict private ELF load failed, system fallback refused [kind={kind}]: {err:#}"
                            ));
                            Err(err)
                        }
                    }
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
    fn is_memfd_link_recognizes_named_and_anonymous_memfd() {
        assert!(is_memfd_link("/memfd:xloader_mod (deleted)"));
        assert!(is_memfd_link("/memfd: (deleted)"));
        assert!(!is_memfd_link("/data/adb/modules/foo/arm64-v8a.so"));
        assert!(!is_memfd_link("/proc/self/fd/3"));
        assert!(!is_memfd_link(""));
    }

    #[test]
    fn is_existing_memfd_distinguishes_memfd_from_regular_file() {
        use std::io::Write;
        use std::os::fd::AsFd;

        let memfd = create_memfd().expect("memfd_create 必须成功");
        let raw = memfd.as_raw_fd();
        assert!(
            is_existing_memfd(memfd.as_fd()),
            "create_memfd 产出的 fd 必须判定为 memfd"
        );
        // 判定不得关闭借用的 fd。
        let rc = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        assert!(rc >= 0, "is_existing_memfd 不得关闭借用的 memfd fd（fcntl={rc}）");

        let path = std::env::temp_dir().join(format!(
            "zld-dlfcn-reg-{}.so",
            std::process::id()
        ));
        let mut f = std::fs::File::create(&path).expect("创建临时普通文件");
        f.write_all(b"\x7fELF").unwrap();
        f.flush().unwrap();
        let raw_reg = f.as_raw_fd();
        assert!(
            !is_existing_memfd(f.as_fd()),
            "普通磁盘文件 fd 不得判定为 memfd"
        );
        assert!(
            unsafe { libc::fcntl(raw_reg, libc::F_GETFD) } >= 0,
            "普通文件 fd 不得被关闭"
        );
        drop(f);
        let _ = std::fs::remove_file(&path);
        // memfd 仍保持打开且有效。
        assert!(unsafe { libc::fcntl(raw, libc::F_GETFD) } >= 0);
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
