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

// ============================================================================
// v0.6.2-r3 T4：只读共享策略页 v2
//
// 在原有 12B SharedProcFlags 头部之后追加紧凑策略段，把活跃作用域、
// umount_scope.list 与跳过名单编译进同一张 4KiB sealed memfd。守护进程热更新时
// 构建完整新页后原子 swap fd；派生进程直接 mmap 查表，零 IPC、零文件读。
// ============================================================================

/// v2 扩展魔数（"ZLP2"）。
pub const POLICY_PAGE_MAGIC: u32 = 0x3250_4C5A;
pub const POLICY_HEADER_OFF: usize = 16;
const POLICY_HEADER_LEN: usize = 32;
/// 三个定长记录区（每区 1344 字节，尾部 32 字节保留）。
const POLICY_REGION_OFF: [usize; 3] = [32, 1376, 2720];
const POLICY_REGION_LEN: usize = 1344;

/// 卸载后端策略编码（与 loader::umount::UmountBackendPolicy 对齐）。
pub const UMOUNT_BACKEND_AUTO: u8 = 0;
pub const UMOUNT_BACKEND_FORCE_NS_CACHE: u8 = 1;
pub const UMOUNT_BACKEND_SUSFS_ONLY: u8 = 2;

/// v0.6.2-r4 P0-1：默认跳过名单只保留 WebView/Chrome 隔离沙箱子进程。
/// 严禁包含 system_server、systemui、shell、media provider 等核心/系统进程；
/// 用户仍可通过 `$VARDIR/skip.list` 自行增补，system_server 永不在此列。
pub const DEFAULT_SKIP_ENTRIES: &[&str] = &[
    "com.android.webview:sandboxed_process",
    "com.google.android.webview:sandboxed_process",
    "com.android.chrome:sandboxed_process",
];

pub fn default_skip_list_text() -> String {
    let mut out = String::from("# ZLoader-Vega 默认跳过注入名单（每行一个包名/进程名/uid:N；可按需自定义）\n");
    for e in DEFAULT_SKIP_ENTRIES {
        out.push_str(e);
        out.push('\n');
    }
    out
}

pub fn builtin_default_skip_entries() -> Vec<String> {
    DEFAULT_SKIP_ENTRIES.iter().map(|s| (*s).to_string()).collect()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedPolicy {
    pub flags: SharedProcFlags,
    pub umount_backend: u8,
    pub anon_mem: bool,
    pub active_scopes: Vec<String>,
    pub umount_scopes: Vec<String>,
    pub skip_entries: Vec<String>,
}

impl SharedPolicy {
    pub fn is_v2(&self) -> bool {
        self.flags.magic == PROC_FLAGS_MAGIC && self.flags.is_valid()
    }
}

fn encode_entries(entries: &[String], dst: &mut [u8]) -> (u16, usize) {
    let mut off = 0usize;
    let mut count = 0u16;
    for raw in entries {
        let e = raw.trim();
        if e.is_empty() || e.len() > 120 {
            continue;
        }
        let need = 1 + e.len();
        if off + need > dst.len() {
            break;
        }
        dst[off] = e.len() as u8;
        dst[off + 1..off + need].copy_from_slice(e.as_bytes());
        off += need;
        count = count.saturating_add(1);
    }
    (count, off)
}

fn decode_entries(raw: &[u8], count: u16) -> Vec<String> {
    let mut out = Vec::new();
    let mut off = 0usize;
    for _ in 0..count {
        if off >= raw.len() {
            break;
        }
        let len = raw[off] as usize;
        let start = off + 1;
        let end = start.saturating_add(len);
        if len == 0 || end > raw.len() {
            break;
        }
        if let Ok(s) = std::str::from_utf8(&raw[start..end]) {
            out.push(s.to_string());
        }
        off = end;
    }
    out
}

/// 把完整共享策略编码为 4KiB 页面（纯函数，便于单测与原子换页前校验）。
pub fn encode_shared_policy(policy: &SharedPolicy) -> Vec<u8> {
    let mut page = vec![0u8; PROC_FLAGS_PAGE];
    page[0..PROC_FLAGS_SIZE].copy_from_slice(&policy.flags.to_bytes());
    page[POLICY_HEADER_OFF..POLICY_HEADER_OFF + 4]
        .copy_from_slice(&POLICY_PAGE_MAGIC.to_le_bytes());
    page[POLICY_HEADER_OFF + 4] = policy.umount_backend.min(2);
    page[POLICY_HEADER_OFF + 5] = u8::from(policy.anon_mem);
    let mut counts = [0u16; 3];
    for (i, src) in [&policy.active_scopes, &policy.umount_scopes, &policy.skip_entries]
        .into_iter()
        .enumerate()
    {
        let (count, _) = encode_entries(
            src,
            &mut page[POLICY_REGION_OFF[i]..POLICY_REGION_OFF[i] + POLICY_REGION_LEN],
        );
        counts[i] = count;
    }
    for (i, count) in counts.iter().enumerate() {
        let off = POLICY_HEADER_OFF + 8 + i * 2;
        page[off..off + 2].copy_from_slice(&count.to_le_bytes());
    }
    page
}

/// 从页面字节解析 v2（兼容 v1：无 v2 魔数时只返回 flags，列表为空）。
pub fn decode_shared_policy(raw: &[u8]) -> Option<SharedPolicy> {
    let flags = SharedProcFlags::from_bytes(raw)?;
    if raw.len() < POLICY_HEADER_LEN {
        return Some(SharedPolicy { flags, ..Default::default() });
    }
    let magic = u32::from_le_bytes(raw[POLICY_HEADER_OFF..POLICY_HEADER_OFF + 4].try_into().ok()?);
    if magic != POLICY_PAGE_MAGIC {
        return Some(SharedPolicy { flags, ..Default::default() });
    }
    let umount_backend = raw[POLICY_HEADER_OFF + 4].min(2);
    let anon_mem = raw[POLICY_HEADER_OFF + 5] != 0;
    let mut lists = [Vec::new(), Vec::new(), Vec::new()];
    for i in 0..3 {
        let off = POLICY_HEADER_OFF + 8 + i * 2;
        let count = u16::from_le_bytes(raw[off..off + 2].try_into().ok()?);
        let start = POLICY_REGION_OFF[i];
        let end = start + POLICY_REGION_LEN;
        if end > raw.len() {
            return None;
        }
        lists[i] = decode_entries(&raw[start..end], count);
    }
    Some(SharedPolicy {
        flags,
        umount_backend,
        anon_mem,
        active_scopes: std::mem::take(&mut lists[0]),
        umount_scopes: std::mem::take(&mut lists[1]),
        skip_entries: std::mem::take(&mut lists[2]),
    })
}

/// 创建 v2 sealed 共享策略页（空名 memfd + 只读封存）。
pub fn create_sealed_policy(policy: &SharedPolicy) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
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
    let page = encode_shared_policy(policy);
    file.set_len(PROC_FLAGS_PAGE as u64)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&page)?;
    file.flush()?;
    seal_memfd(raw)?;
    let raw = file.into_raw_fd();
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// 直接 mmap sealed 策略页并解析（零 IPC）。
pub fn map_shared_policy(fd: std::os::fd::RawFd) -> std::io::Result<SharedPolicy> {
    if fd < 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid policy fd"));
    }
    let path = std::ffi::CString::new(format!("/proc/self/fd/{fd}"))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad policy fd"))?;
    let ro_fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if ro_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let ptr = unsafe {
        libc::mmap(std::ptr::null_mut(), PROC_FLAGS_PAGE, libc::PROT_READ, libc::MAP_SHARED, ro_fd, 0)
    };
    let err = if ptr == libc::MAP_FAILED { Some(std::io::Error::last_os_error()) } else { None };
    unsafe { libc::close(ro_fd) };
    if let Some(e) = err {
        return Err(e);
    }
    let raw = unsafe { std::slice::from_raw_parts(ptr as *const u8, PROC_FLAGS_PAGE) };
    let parsed = decode_shared_policy(raw);
    unsafe { libc::munmap(ptr, PROC_FLAGS_PAGE) };
    parsed.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad shared policy page"))
}

/// 派生侧零 IPC 活跃作用域查表。
pub fn policy_has_active_entry(policy: &SharedPolicy, entry: &str) -> bool {
    let entry = entry.trim();
    policy.active_scopes.iter().any(|e| e == entry)
        || policy.active_scopes.iter().any(|e| e == "*")
}

/// 跳过名单匹配：支持精确包名/进程名、`pkg:*` 子进程前缀与 `uid:N`。
pub fn skip_entry_matches(entry: &str, pkg: &str, process_name: &str, uid: i32) -> bool {
    let e = entry.trim();
    if e.is_empty() || e.starts_with('#') {
        return false;
    }
    if let Some(rest) = e.strip_prefix("uid:") {
        return rest.trim().parse::<i32>().ok() == Some(uid);
    }
    let p = pkg.trim();
    let n = process_name.trim();
    let base_n = n.split(':').next().unwrap_or(n);
    if e == p || e == n || e == base_n {
        return true;
    }
    // 包名条目覆盖其 `:remote` 等子进程，但不反向用子进程条目覆盖主进程。
    if !e.contains(':') && (p.starts_with(&format!("{e}:")) || n.starts_with(&format!("{e}:"))) {
        return true;
    }
    false
}

/// 派生进程是否应跳过注入；system_server 永不因默认名单被跳过（HMA 需要它）。
pub fn policy_should_skip(policy: &SharedPolicy, pkg: &str, process_name: &str, uid: i32, is_server: bool) -> bool {
    if is_server {
        return false;
    }
    policy.skip_entries.iter().any(|e| skip_entry_matches(e, pkg, process_name, uid))
}

/// v0.6.3：进程是否命中 umount/denylist 作用域（Zygisk `PROCESS_ON_DENYLIST`
/// 的真实状态源，与 umount.list / 全局卸载作用域同表，不另造状态）。
pub fn policy_should_denylist(policy: &SharedPolicy, pkg: &str, process_name: &str, uid: i32) -> bool {
    policy
        .umount_scopes
        .iter()
        .any(|e| skip_entry_matches(e, pkg, process_name, uid))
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


    #[test]
    fn t4_shared_policy_page_roundtrip_and_zero_ipc_lookup() {
        let mut p = SharedPolicy {
            flags: SharedProcFlags::new(2, true, true),
            umount_backend: UMOUNT_BACKEND_FORCE_NS_CACHE,
            anon_mem: true,
            active_scopes: vec!["com.example.app".into(), "uid:10123".into()],
            umount_scopes: vec!["com.example.app".into()],
            skip_entries: vec!["com.android.webview:sandboxed_process".into(), "uid:1053".into()],
        };
        p.flags.seq = 14;
        let bytes = encode_shared_policy(&p);
        assert_eq!(bytes.len(), PROC_FLAGS_PAGE);
        assert_eq!(decode_shared_policy(&bytes), Some(p.clone()));
        let fd = create_sealed_policy(&p).expect("sealed policy");
        use std::os::fd::AsRawFd;
        let rawfd = fd.as_raw_fd();
        let seals = unsafe { libc::fcntl(rawfd, libc::F_GET_SEALS) };
        assert_eq!(seals & (libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE),
            libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE);
        let mapped = map_shared_policy(rawfd).expect("mmap policy");
        assert_eq!(mapped, p);
        assert!(policy_has_active_entry(&mapped, "com.example.app"));
        assert!(policy_has_active_entry(&mapped, "uid:10123"));
        assert!(!policy_has_active_entry(&mapped, "com.other"));
        assert!(policy_should_skip(&mapped, "com.android.webview", "com.android.webview:sandboxed_process", 1000, false));
        assert!(!policy_should_skip(&mapped, "com.android.chrome", "com.android.chrome:sandboxed_process", 1000, false));
        assert!(!policy_should_skip(&mapped, "com.android.systemui", "com.android.systemui", 1000, false));
        assert!(policy_should_skip(&mapped, "x", "x", 1053, false));
        assert!(!policy_should_skip(&mapped, "android", "system_server", 1000, true));
        assert!(!policy_should_skip(&mapped, "com.example.app", "com.example.app", 10123, false));
        // 旧 v1 页面兼容：仅 flags 有效。
        let legacy = create_sealed_flags(SharedProcFlags::new(1, false, false)).unwrap();
        let lp = map_shared_policy(legacy.as_raw_fd()).unwrap();
        assert_eq!(lp.flags.umount_mode, 1);
        assert!(lp.active_scopes.is_empty());
    }


    #[test]
    fn r4_default_skip_list_only_contains_webview_chrome_sandboxed_processes() {
        assert_eq!(DEFAULT_SKIP_ENTRIES, &[
            "com.android.webview:sandboxed_process",
            "com.google.android.webview:sandboxed_process",
            "com.android.chrome:sandboxed_process",
        ]);
        let text = default_skip_list_text();
        for e in DEFAULT_SKIP_ENTRIES {
            assert!(text.contains(e));
            assert!(!e.eq_ignore_ascii_case("android"));
            assert!(!e.eq_ignore_ascii_case("system_server"));
        }
        for bad in [
            "com.android.shell",
            "com.android.providers.media.module",
            "com.android.systemui",
            "com.android.settings",
            "com.android.phone",
            "com.android.bluetooth",
            "com.android.nfc",
            "com.android.se",
            "uid:1053",
        ] {
            assert!(!DEFAULT_SKIP_ENTRIES.contains(&bad), "default skip must not contain {bad}");
            assert!(!text.contains(bad), "default skip text must not contain {bad}");
        }
        let mut p = SharedPolicy::default();
        p.flags = SharedProcFlags::new(2, true, true);
        p.skip_entries = builtin_default_skip_entries();
        assert!(policy_should_skip(&p, "com.android.chrome", "com.android.chrome:sandboxed_process", 10123, false));
        assert!(policy_should_skip(&p, "com.android.webview", "com.android.webview:sandboxed_process", 10123, false));
        assert!(!policy_should_skip(&p, "com.android.shell", "com.android.shell", 2000, false));
        assert!(!policy_should_skip(&p, "com.android.systemui", "com.android.systemui", 1000, false));
        assert!(!policy_should_skip(&p, "com.android.providers.media.module", "com.android.providers.media.module", 10123, false));
        assert!(!policy_should_skip(&p, "org.lsposed.manager", "org.lsposed.manager", 10123, false));
        assert!(!policy_should_skip(&p, "android", "system_server", 1000, true));
    }

}
