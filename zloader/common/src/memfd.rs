//! memfd 命名：与 ART 的 `jit-cache` 彻底解耦。
//!
//! ## 为什么要改
//!
//! `memfd_create("jit-cache")` 会让目标进程的 `/proc/<pid>/maps` 出现
//! `/memfd:jit-cache (deleted)`。而 ART 自己在
//! `art/runtime/jit/jit_code_cache.cc` 里也用 `memfd_create("jit-cache")`
//! 建 JIT 代码缓存 —— 同一个进程里于是出现**两个不同 inode、同一个显示名**
//! 的映射。后果有三层：
//!
//! 1. **风控侧反常**：正常 Android 进程的 `/memfd:jit-cache` 只有 ART 那一份。
//!    多出一份同名但 inode/大小/权限都不同的映射，本身就是异常信号；
//! 2. **自己没法自证**：v0.1-beta2 真机验证时就踩了 —— 用
//!    `grep -c "jit-cache"` 数出 3 条，差点当成载荷加载成功，实际三条
//!    全是 ART 的 32 MB `r--s` 段；
//! 3. **理论上的连带风险**：ART 在低内存回收时会按映射特征筛选，撞名等于
//!    把自己的代码页混进别人的候选集。
//!
//! ## 改成什么
//!
//! 空名字。内核里 `d_name` 为空，maps 显示 `/memfd: (deleted)`（**冒号后紧跟
//! 一个空格**），与任何具名运行时区域都不冲突，同时依然不暴露任何路径。
//! 宿主机实测（Linux 6.8）：
//!
//! ```text
//! name=''          -> ... /memfd: (deleted)
//! name='jit-cache' -> ... /memfd:jit-cache (deleted)
//! ```
//!
//! ## 两个名字要分开
//!
//! `android_dlopen_ext` 的 `filename` 参数**不能**传空串：bionic 会把空
//! filename 当成"主可执行文件"处理（`solist` 里 soname 为空的特殊语义）。
//! 所以 maps 侧用空名，dlopen 侧单独给一个中性 soname，两者互不影响。
//!
//! maps 里显示的名字来自 `vm_file` 的 dentry，**不是** `filename` 参数 ——
//! 所以 `filename` 取什么都不影响 maps，只影响 `dl_iterate_phdr` 的 `dlpi_name`。

/// `memfd_create` 的名字。空串 = 内核里没有可读名字，maps 显示 `/memfd: (deleted)`。
pub const MEMFD_NAME: &str = "";

/// 传给 `syscall(SYS_memfd_create)` 的那一份，含结尾 NUL。
/// 空名只需要一个 `\0`。
pub const MEMFD_NAME_C: &[u8] = b"\0";

/// `android_dlopen_ext` 的 filename。仅作 soinfo 的 soname 标识，不参与查找。
/// 取一个中性的普通库名，避免在任何枚举 `dlpi_name` 的地方留下特征。
pub const MEMFD_SONAME: &[u8] = b"/anon.so\0";

/// maps 里按名字识别本模块映射用的前缀。
///
/// **结尾的空格不能省**：空名 memfd 的显示形态是 `/memfd: (deleted)`，
/// 而 ART 的是 `/memfd:jit-cache (deleted)`。带空格才能只命中前者。
pub const MEMFD_MAPS_PREFIX: &str = "/memfd: ";


/// 只读共享进程标志页魔数（"ZLFG"）。
pub const PROC_FLAGS_MAGIC: u32 = 0x5A4C_4647;
/// 共享标志页映射长度（一个页，兼容 4K/16K 设备）。
pub const PROC_FLAGS_PAGE: usize = 4096;
/// 结构体字节长度。
pub const PROC_FLAGS_SIZE: usize = 12;
/// 环境变量：目标/core 进程读取共享策略页的 fd 编号。
pub const POLICY_FD_ENV: &str = "ZLOADER_POLICY_FD";

/// 只读共享标志页结构（vega101 W1）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharedProcFlags {
    pub magic: u32,
    pub seq: u32,
    /// 0=off, 1=default, 2=whitelist
    pub umount_mode: u8,
    pub use_uprobe: u8,
    pub debug_enabled: u8,
    pub _pad: u8,
}

impl SharedProcFlags {
    pub fn new(umount_mode: u8, use_uprobe: bool, debug_enabled: bool) -> Self {
        Self {
            magic: PROC_FLAGS_MAGIC,
            seq: 2,
            umount_mode: umount_mode.min(2),
            use_uprobe: u8::from(use_uprobe),
            debug_enabled: u8::from(debug_enabled),
            _pad: 0,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.magic == PROC_FLAGS_MAGIC && self.seq % 2 == 0
    }

    /// 写入成功后的稳定序号（严格递增且保持偶数）。
    pub fn next_stable(&self) -> u32 {
        self.seq.wrapping_add(2) & !1
    }

    pub fn to_bytes(&self) -> [u8; PROC_FLAGS_SIZE] {
        let mut out = [0u8; PROC_FLAGS_SIZE];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..8].copy_from_slice(&self.seq.to_le_bytes());
        out[8] = self.umount_mode;
        out[9] = self.use_uprobe;
        out[10] = self.debug_enabled;
        out[11] = self._pad;
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < PROC_FLAGS_SIZE {
            return None;
        }
        let magic = u32::from_le_bytes(raw[0..4].try_into().ok()?);
        if magic != PROC_FLAGS_MAGIC {
            return None;
        }
        let seq = u32::from_le_bytes(raw[4..8].try_into().ok()?);
        if seq % 2 != 0 {
            return None;
        }
        Some(Self {
            magic,
            seq,
            umount_mode: raw[8],
            use_uprobe: raw[9],
            debug_enabled: raw[10],
            _pad: raw[11],
        })
    }
}

/// 将已写入内容的 memfd 封存为只读（F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE）。
pub fn seal_memfd(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    let rc = unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// 创建空名 memfd，写入标志页后封存。返回拥有所有权的 fd。
pub fn create_sealed_flags(flags: SharedProcFlags) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::{FromRawFd, OwnedFd};
    let name = std::ffi::CString::new(MEMFD_NAME).unwrap_or_default();
    let raw = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            name.as_ptr(),
            (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint,
        ) as i32
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(raw) };
    let page = flags.to_bytes();
    file.set_len(PROC_FLAGS_PAGE as u64)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&page)?;
    file.flush()?;
    if let Err(e) = seal_memfd(raw) {
        drop(file);
        return Err(e);
    }
    use std::os::fd::IntoRawFd;
    let raw = file.into_raw_fd();
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// 直接 mmap 只读映射读取共享标志页（映射后校验魔数，零 IPC）。
pub fn map_shared_flags(fd: std::os::fd::RawFd) -> std::io::Result<SharedProcFlags> {
    if fd < 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid policy fd"));
    }
    let len = PROC_FLAGS_PAGE;
    // 封存后的 memfd 需要 O_RDONLY 描述符才能建立 MAP_SHARED 只读映射。
    let path = std::ffi::CString::new(format!("/proc/self/fd/{fd}"))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad policy fd"))?;
    let ro_fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if ro_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_SHARED,
            ro_fd,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(ro_fd) };
        return Err(err);
    }
    unsafe { libc::close(ro_fd) };
    let raw = unsafe { std::slice::from_raw_parts(ptr as *const u8, PROC_FLAGS_SIZE) };
    let parsed = SharedProcFlags::from_bytes(raw);
    unsafe { libc::munmap(ptr, len) };
    parsed.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad shared flags page"))
}

/// 从环境变量取共享策略页 fd（缺失/非法返回 -1）。
pub fn policy_fd_from_env() -> std::os::fd::RawFd {
    std::env::var(POLICY_FD_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<i32>().ok())
        .filter(|fd| *fd >= 0)
        .unwrap_or(-1)
}

/// 安装策略页 fd 到环境变量，供同进程/子进程 core 直接 mmap。
pub fn set_policy_fd_env(fd: std::os::fd::RawFd) {
    if fd >= 0 {
        unsafe { std::env::set_var(POLICY_FD_ENV, fd.to_string()) };
    } else {
        unsafe { std::env::remove_var(POLICY_FD_ENV) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_is_empty_and_nul_terminated() {
        assert!(MEMFD_NAME.is_empty());
        assert_eq!(MEMFD_NAME_C, &[0u8]);
        assert_eq!(MEMFD_NAME_C.len(), MEMFD_NAME.len() + 1);
    }

    #[test]
    fn soname_is_not_empty() {
        // bionic 对空 filename 有"主可执行文件"的特殊语义，必须非空。
        assert!(!MEMFD_SONAME.is_empty());
        assert_eq!(*MEMFD_SONAME.last().unwrap(), 0);
        assert_eq!(MEMFD_SONAME.len(), b"/anon.so".len() + 1);
    }

    #[test]
    fn maps_prefix_only_matches_anonymous() {
        let ours = "7f00-7f01 r-xp 00000000 00:01 2048  /memfd: (deleted)";
        let art = "6880-6a80 r--s 00000000 00:01 2078  /memfd:jit-cache (deleted)";
        assert!(ours.contains(MEMFD_MAPS_PREFIX));
        assert!(!art.contains(MEMFD_MAPS_PREFIX));
    }

    #[test]
    fn no_jit_cache_leaks_into_constants() {
        for s in [MEMFD_NAME, core::str::from_utf8(MEMFD_SONAME).unwrap()] {
            assert!(!s.contains("jit-cache"), "常量里仍有 jit-cache: {s}");
        }
    }
    #[test]
    fn shared_proc_flags_roundtrip_and_sealed_memfd_readback() {
        let flags = SharedProcFlags::new(2, true, true);
        assert!(flags.is_valid());
        let raw = flags.to_bytes();
        assert_eq!(raw.len(), PROC_FLAGS_SIZE);
        assert_eq!(SharedProcFlags::from_bytes(&raw), Some(flags));
        let mut bad = raw;
        bad[0] ^= 0xff;
        assert!(SharedProcFlags::from_bytes(&bad).is_none());
        let mut odd = raw;
        odd[4..8].copy_from_slice(&3u32.to_le_bytes());
        assert!(SharedProcFlags::from_bytes(&odd).is_none());
        let fd = create_sealed_flags(flags).expect("memfd");
        let mapped = map_shared_flags(std::os::fd::AsRawFd::as_raw_fd(&fd)).expect("mmap");
        assert_eq!(mapped, flags);
        let seals = unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&fd), libc::F_GET_SEALS) };
        assert_eq!(seals & (libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE), libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE);
    }

    #[test]
    fn prop_shared_proc_flags_pack_unpack_idempotent() {
        let mut state = 0x51A7_0000_0001u64;
        for step in 0..500 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let seq = ((state >> 32) as u32 & !1).max(2);
            let f = SharedProcFlags {
                magic: PROC_FLAGS_MAGIC,
                seq,
                umount_mode: (state % 3) as u8,
                use_uprobe: ((state >> 4) & 1) as u8,
                debug_enabled: ((state >> 5) & 1) as u8,
                _pad: 0,
            };
            let bytes = f.to_bytes();
            let back = SharedProcFlags::from_bytes(&bytes).expect("roundtrip");
            assert_eq!(back, f, "step {step}");
            assert_eq!(back.to_bytes(), bytes);
        }
    }

}
