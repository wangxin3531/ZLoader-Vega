//! v0.4.7 安全版白名单精准 mount namespace 卸载。
//!
//! 所有判定逻辑保持纯函数，便于宿主机单测；真正进入目标 namespace 的
//! `setns + umount2` 只在 `fork()` 出来的短生命周期子进程中执行，父进程
//! 绝不直接切 namespace。

use std::collections::HashSet;
use std::ffi::c_char;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use ebpf_common::is_umount_eligible_uid;

const UMOUNT_TIMEOUT: Duration = Duration::from_millis(500);
const UMOUNT_POLL_INTERVAL: Duration = Duration::from_millis(5);
const UMOUNT_MAX_TARGETS: usize = 254;
const UMOUNT_MAX_COMMAND_BYTES: usize = 32 * 1024;
const UMOUNT_MAX_MOUNTINFO_BYTES: usize = 8 * 1024 * 1024;
const UMOUNT_READ_CHUNK: usize = 4096;
/// Linux 5.8+ 的 pidfd_open 系统调用号在 ARM64/ARM32 上均为 434。
const SYS_PIDFD_OPEN: libc::c_long = 434;

/// 系统关键前缀：精确命中或 `<prefix>/` 开头即永久否决。
const BLOCKED_PREFIXES: &[&str] = &[
    "/config",
    "/sys",
    "/proc",
    "/dev",
    "/acct",
    "/apex",
    "/linkerconfig",
    "/storage",
    "/mnt",
    "/data/data",
    "/data/user",
    "/data/user_de",
    "/data/misc",
    "/data/system",
    "/data/app",
    "/data/local",
];

/// 裸分区顶层本身：只精确匹配时禁止，允许其子路径的模块挂载。
const BARE_PARTITIONS: &[&str] = &[
    "/system",
    "/vendor",
    "/product",
    "/system_ext",
    "/odm",
    "/oem",
    "/mi_ext",
    "/my_product",
    "/my_heytap",
    "/my_stock",
    "/my_region",
    "/my_carrier",
    "/my_company",
    "/my_engineering",
    "/my_preload",
    "/my_bigball",
    "/my_manifest",
];

/// v0.5.2：只对管理器“名字”和 overlay 选项键做大小写归一；真实路径仍按
/// Android 的区分大小写语义处理，绝不把 `/DATA/ADB/...` 当成合法模块路径。
const MODULE_SOURCES: &[&str] = &[
    "ksu", "sukisu", "kernelsu", "ksud", "apatch", "apd", "magisk", "magic_mount",
    "magicmount", "meta-overlayfs", "hymofs", "hybrid", "zygisk", "zygisknext",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UmountOutcome {
    /// UID 不是普通应用，永久拒绝。
    SkippedIneligibleUid,
    /// 目标与 init/父进程共享 mount namespace，拒绝卸载。
    SkippedSharedNamespace,
    /// mountinfo 中没有命中任何安全挂载点。
    NothingToUmount,
    /// 已进入目标 namespace 并执行卸载；succeeded 为成功卸载数（上限 254）。
    Done { attempted: usize, succeeded: usize },
    /// 子进程 setns 失败。
    NamespaceEnterFailed,
    /// 子进程超时，已被 SIGKILL 回收。
    Timeout { attempted: usize },
}

impl UmountOutcome {
    pub fn succeeded(&self) -> usize {
        match self {
            Self::Done { succeeded, .. } => *succeeded,
            _ => 0,
        }
    }
}

/// 八进制转义解码：mountinfo 用 `\040`、`\011`、`\012`、`\134` 表示空格、Tab、
/// 换行和反斜杠；其它 `\NNN` 也按八进制还原。
pub fn decode_mountinfo_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &bytes[i + 1..i + 4];
            if oct.iter().all(|b| (b'0'..=b'7').contains(b)) {
                let value = ((oct[0] - b'0') << 6)
                    | ((oct[1] - b'0') << 3)
                    | (oct[2] - b'0');
                out.push(value);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_under(path: &str, base: &str) -> bool {
    path == base || path.strip_prefix(base).is_some_and(|rest| rest.starts_with('/'))
}

fn is_blocked_path(path: &str) -> bool {
    if path == "/" {
        return true;
    }
    if BLOCKED_PREFIXES.iter().any(|p| is_under(path, p)) {
        return true;
    }
    BARE_PARTITIONS.iter().any(|p| path == *p)
}

fn vendor_module_subpath(path: &str) -> bool {
    const BASES: &[&str] = &[
        "/system", "/vendor", "/product", "/system_ext", "/odm", "/oem", "/mi_ext",
    ];
    if BASES.iter().any(|base| {
        path.strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('/') && !rest.is_empty())
    }) {
        return true;
    }
    path.strip_prefix("/my_").is_some_and(|rest| rest.contains('/'))
}

fn source_is_module_manager(source: &str) -> bool {
    let value = source.trim().trim_matches('"');
    MODULE_SOURCES.iter().any(|name| value.eq_ignore_ascii_case(name))
}

/// overlay 的 `lowerdir/upperdir/workdir` 键按大小写不敏感比较；值里的路径
/// 保持原样，只按合法前缀做匹配。`workdir` 是 v0.5.2 新增的第三种模块层。
fn opts_contain_module_marker(opts: &str) -> bool {
    for token in opts.split(',') {
        let Some((key, value)) = token.split_once('=') else { continue };
        let key = key.trim().to_ascii_lowercase();
        if !matches!(key.as_str(), "lowerdir" | "upperdir" | "workdir") {
            continue;
        }
        if [
            "/data/adb/modules",
            "/data/adb/modules_update",
            "/data/adb/ksu",
            "/data/adb/ap",
            "/data/adb/meta",
            "/data/adb/zloader",
            "/debug_ramdisk",
            "/adb/modules",
            "/adb/modules_update",
            "/adb/ksu",
            "/adb/ap",
            "/adb/meta",
        ]
        .iter()
        .any(|marker| value.contains(marker))
        {
            return true;
        }
    }
    false
}

fn is_module_overlay(fstype: &str, source: &str, opts: &str) -> bool {
    if !fstype.eq_ignore_ascii_case("overlay") {
        return false;
    }
    source_is_module_manager(source) || opts_contain_module_marker(opts)
}

fn is_module_tmpfs(mount_point: &str, source: &str, fstype: &str) -> bool {
    if !fstype.eq_ignore_ascii_case("tmpfs") {
        return false;
    }
    if is_under(mount_point, "/data/adb") || is_under(mount_point, "/debug_ramdisk") {
        return true;
    }
    source_is_module_manager(source) && vendor_module_subpath(mount_point)
}

/// bind 的 root/source 可以来自多个管理器镜像；`/data/adb/*` 与 `/adb/*`
/// 两种历史布局都接受，路径大小写仍严格区分。
fn is_module_bind(root: &str, source: &str) -> bool {
    [root, source].iter().any(|value| {
        value.contains("/adb/modules")
            || value.contains("/adb/modules_update")
            || value.contains("/adb/ksu")
            || value.contains("/adb/ap")
            || value.contains("/adb/meta")
            || value.contains("/data/adb/modules")
            || value.contains("/data/adb/modules_update")
            || value.contains("/data/adb/ksu")
            || value.contains("/data/adb/ap")
            || value.contains("/data/adb/meta")
            || value.contains("/data/adb/zloader")
            || value.contains("/debug_ramdisk")
    })
}

/// 双层严格挂载点过滤器：先黑名单永久否决，再按模块白名单四规则放行。
pub fn select_safe_umount_targets(mountinfo: &str) -> Vec<String> {
    let mut selected = Vec::new();

    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let root = decode_mountinfo_escapes(fields[3]);
        let mount_point = decode_mountinfo_escapes(fields[4]);
        let mount_opts = decode_mountinfo_escapes(fields[5]);
        let Some(sep) = fields.iter().position(|f| *f == "-") else {
            continue;
        };
        if sep + 2 >= fields.len() {
            continue;
        }
        let fstype = fields[sep + 1];
        let source = decode_mountinfo_escapes(fields[sep + 2]);
        let super_opts = fields.get(sep + 3)
            .map(|s| decode_mountinfo_escapes(s))
            .unwrap_or_default();
        let opts = format!("{mount_opts},{super_opts}");

        // 黑名单优先级最高，命中即永久否决。mountinfo 的 root 对普通挂载通常是
        // `/`（源根），不能把它当成挂载点；只对非 `/` 的 bind 源做否决。
        if (root != "/" && is_blocked_path(&root)) || is_blocked_path(&mount_point) {
            continue;
        }

        let allow = is_module_overlay(fstype, &source, &opts)
            || is_module_tmpfs(&mount_point, &source, fstype)
            || is_module_bind(&root, &source)
            || is_under(&mount_point, "/data/adb");
        if allow {
            selected.push(mount_point);
        }
    }

    // 去重后按组件深度降序、同深度按字节长度降序、最后字典序。
    selected.sort_by(|a, b| {
        let depth = |s: &str| s.bytes().filter(|b| *b == b'/').count();
        depth(b).cmp(&depth(a))
            .then_with(|| b.len().cmp(&a.len()))
            .then_with(|| a.cmp(b))
    });
    selected.dedup();
    selected
}

/// 清洗 umount.list：去注释/空行/重复，拒绝 `*` 通配符。
pub fn parse_umount_list(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in text.lines() {
        let entry = raw.split('#').next().unwrap_or("").trim();
        if entry.is_empty() || entry == "*" {
            continue;
        }
        if let Some(num) = entry.strip_prefix("uid:") {
            let Ok(uid) = num.trim().parse::<u32>() else { continue };
            if !is_umount_eligible_uid(uid) {
                continue;
            }
        }
        if seen.insert(entry.to_string()) {
            out.push(entry.to_string());
        }
    }
    out
}

/// 把 umount.list 条目解析成 UID：支持 `uid:<N>` 与 packages.list 包名。
/// 不符合普通 App UID 硬校验的条目全部丢弃。
pub fn resolve_umount_uids(entries: &[String], packages_text: &str) -> Vec<i32> {
    let mut package_uid = std::collections::HashMap::new();
    for line in packages_text.lines() {
        let mut it = line.split_whitespace();
        let (Some(name), Some(uid)) =
            (it.next(), it.next().and_then(|v| v.parse::<i32>().ok()))
        else {
            continue;
        };
        package_uid.insert(name, uid);
    }

    let mut out: Vec<i32> = Vec::new();
    for entry in entries {
        let uid = if let Some(num) = entry.strip_prefix("uid:") {
            num.trim().parse::<i32>().ok()
        } else {
            package_uid.get(entry.as_str()).copied()
        };
        let Some(uid) = uid else { continue };
        if uid >= 0 && is_umount_eligible_uid(uid as u32) && !out.contains(&uid) {
            out.push(uid);
        }
    }
    out.sort_unstable();
    out
}

/// 从 mountinfo 中取指定挂载点的 mount_id。用于比较目标与 init/zygote 是否
/// 仍共享同一套根挂载；缺失即视为无法证明独立，调用方必须按共享处理。
fn mount_id_for_path(mountinfo: &str, path: &str) -> Option<u64> {
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let mount_point = decode_mountinfo_escapes(fields[4]);
        if mount_point == path {
            return fields[0].parse::<u64>().ok();
        }
    }
    None
}

pub fn extract_root_mount_id(mountinfo: &str) -> Option<u64> {
    mount_id_for_path(mountinfo, "/")
}

/// 轻量基准：只保留两个整数，避免每次冷启重读/常驻整段 mountinfo 字符串。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MountBaseline {
    root: u64,
    data: Option<u64>,
}

pub(crate) fn extract_mount_baseline(mountinfo: &str) -> Option<MountBaseline> {
    Some(MountBaseline {
        root: extract_root_mount_id(mountinfo)?,
        data: mount_id_for_path(mountinfo, "/data"),
    })
}

/// v0.5.2 独立命名空间校验。目标 `/` 必须可解析，且不得与任一基准 `/`
/// 相同；目标有 `/data` 时，基准也必须有且 mount_id 不同。任一条件无法满足
/// 都返回 false（宁可放弃卸载，也不跨命名空间误卸）。
pub(crate) fn mount_namespace_is_private(
    target_mountinfo: &str,
    baselines: &[MountBaseline],
) -> bool {
    let Some(target) = extract_mount_baseline(target_mountinfo) else {
        return false;
    };
    if baselines.is_empty() {
        return false;
    }
    for baseline in baselines {
        if target.root == baseline.root {
            return false;
        }
        if let Some(target_data) = target.data {
            let Some(base_data) = baseline.data else {
                return false;
            };
            if target_data == base_data {
                return false;
            }
        }
    }
    true
}

/// 把路径编码成子进程可消费的 `\0` 分隔协议。最多 254 条、最多 32 KiB；
/// 遇到空路径、内嵌 NUL、非绝对路径或超出总预算的条目直接跳过，绝不写半个
/// 路径。返回编码字节与真实尝试条数。
fn encode_umount_commands(targets: &[String]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(UMOUNT_MAX_COMMAND_BYTES.min(targets.len() * 32));
    let mut count = 0usize;
    for target in targets.iter().take(UMOUNT_MAX_TARGETS) {
        let bytes = target.as_bytes();
        if bytes.is_empty() || bytes[0] != b'/' || bytes.contains(&0) {
            continue;
        }
        if out.len().saturating_add(bytes.len()).saturating_add(1) > UMOUNT_MAX_COMMAND_BYTES {
            continue;
        }
        out.extend_from_slice(bytes);
        out.push(0);
        count += 1;
    }
    (out, count)
}

fn close_fd(fd: i32) {
    if fd >= 0 {
        unsafe { libc::close(fd) };
    }
}

fn create_pipe() -> Result<(i32, i32)> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        bail!("pipe2 failed: {}", std::io::Error::last_os_error());
    }
    Ok((fds[0], fds[1]))
}

fn write_all_fd(fd: i32, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "pipe write zero"));
        }
        data = &data[n as usize..];
    }
    Ok(())
}

fn remaining_millis(deadline: Instant) -> i32 {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return 0;
    }
    let ms = left.as_millis().min(i32::MAX as u128) as i32;
    ms.max(1)
}

/// 在总体 deadline 内读完子进程回传的 mountinfo；超时返回 `None`。
fn read_mountinfo_pipe(fd: i32, deadline: Instant) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    let mut buf = [0u8; UMOUNT_READ_CHUNK];
    loop {
        let timeout = remaining_millis(deadline);
        if timeout == 0 {
            return Ok(None);
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            bail!("poll mountinfo pipe failed: {err}");
        }
        if rc == 0 {
            return Ok(None);
        }
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted
                || err.kind() == std::io::ErrorKind::WouldBlock
            {
                continue;
            }
            bail!("read mountinfo pipe failed: {err}");
        }
        if n == 0 {
            return Ok(Some(out));
        }
        out.extend_from_slice(&buf[..n as usize]);
        if out.len() > UMOUNT_MAX_MOUNTINFO_BYTES {
            bail!("mountinfo exceeds safety limit");
        }
    }
}

fn kill_and_reap(child: i32, status: &mut i32) -> Option<i32> {
    unsafe {
        libc::kill(child, libc::SIGKILL);
        libc::waitpid(child, status, 0);
    }
    None
}

fn reap_child_fallback(child: i32, deadline: Instant, mut status: i32) -> Option<i32> {
    loop {
        let waited = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
        if waited == child {
            return Some(status);
        }
        if waited < 0 {
            return None;
        }
        if remaining_millis(deadline) == 0 {
            return kill_and_reap(child, &mut status);
        }
        std::thread::sleep(UMOUNT_POLL_INTERVAL);
    }
}

/// 等待子进程；超时则 SIGKILL 并回收，返回 None。
/// 快路径先 `waitpid(WNOHANG)`；未退时用 `pidfd_open(child)+poll` 阻塞等内核
/// 退出事件，0 人工休眠、0 轮询唤醒。仅 pidfd_open 失败才降级到 5ms 轮询。
fn reap_child(child: i32, deadline: Instant) -> Option<i32> {
    let mut status = 0i32;
    let waited = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
    if waited == child {
        return Some(status);
    }
    if waited < 0 {
        return None;
    }
    let child_pidfd = unsafe {
        libc::syscall(SYS_PIDFD_OPEN, child as libc::c_int, 0 as libc::c_uint)
    } as i32;
    if child_pidfd < 0 {
        return reap_child_fallback(child, deadline, status);
    }
    loop {
        let timeout = remaining_millis(deadline);
        if timeout == 0 {
            close_fd(child_pidfd);
            return kill_and_reap(child, &mut status);
        }
        let mut pfd = libc::pollfd {
            fd: child_pidfd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout) };
        if rc > 0 {
            let waited = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
            if waited == child {
                close_fd(child_pidfd);
                return Some(status);
            }
            if waited < 0 {
                close_fd(child_pidfd);
                return None;
            }
            continue;
        }
        if rc == 0 {
            close_fd(child_pidfd);
            return kill_and_reap(child, &mut status);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        close_fd(child_pidfd);
        return reap_child_fallback(child, deadline, status);
    }
}

/// init 与主 zygote 的轻量基准缓存。首次初始化后只保留两个整数/项；
/// 后续每次卸载零 `/proc/1/mountinfo` 读取、零额外堆分配，也不再常驻整段
/// zygote mountinfo 字符串。扫描 `/proc` 时仍显式跳过当前 target_pid。
static MOUNT_BASELINES: OnceLock<Vec<MountBaseline>> = OnceLock::new();

fn cached_mount_baselines(exclude_pid: i32) -> &'static [MountBaseline] {
    MOUNT_BASELINES.get_or_init(|| {
        let mut out = Vec::new();
        if let Ok(init) = std::fs::read_to_string("/proc/1/mountinfo") {
            if let Some(b) = extract_mount_baseline(&init) {
                out.push(b);
            }
        }
        if let Some(zygote) = scan_zygote_mountinfo(exclude_pid) {
            if let Some(b) = extract_mount_baseline(&zygote) {
                if !out.contains(&b) {
                    out.push(b);
                }
            }
        }
        out
    })
}

fn scan_zygote_mountinfo(exclude_pid: i32) -> Option<String> {
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Ok(pid) = name.parse::<i32>() else { continue };
        if pid <= 0 || pid == exclude_pid {
            continue;
        }
        let Ok(comm) = std::fs::read_to_string(format!("/proc/{pid}/comm")) else {
            continue;
        };
        let comm = comm.trim();
        if comm != "zygote" && comm != "zygote64" && comm != "main" {
            continue;
        }
        let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let argv0 = cmdline.split(|b| *b == 0).next().unwrap_or(&[]);
        if comm == "main" && argv0 != b"zygote" && argv0 != b"zygote64" {
            continue;
        }
        if let Ok(mountinfo) = std::fs::read_to_string(format!("/proc/{pid}/mountinfo")) {
            return Some(mountinfo);
        }
    }
    None
}

/// 真实执行入口：父进程只用 pidfd_open 拿目标句柄，辅助子进程用
/// `setns(pidfd, CLONE_NEWNS)` 切 namespace 并读自己的 `/proc/self/mountinfo`。
/// 父进程全程不打开任何 `/proc/{target_pid}/...`，避免提前实例化 procfs inode。
pub fn umount_process_mounts(pid: i32, uid: u32) -> Result<UmountOutcome> {
    if !is_umount_eligible_uid(uid) {
        return Ok(UmountOutcome::SkippedIneligibleUid);
    }
    if pid <= 0 {
        bail!("invalid pid: {pid}");
    }

    let baselines = cached_mount_baselines(pid);
    if baselines.is_empty() {
        return Ok(UmountOutcome::SkippedSharedNamespace);
    }

    let pidfd = unsafe {
        libc::syscall(SYS_PIDFD_OPEN, pid as libc::c_int, 0 as libc::c_uint)
    } as i32;
    if pidfd < 0 {
        bail!("pidfd_open({pid}) failed: {}", std::io::Error::last_os_error());
    }

    let (mi_read, mi_write) = match create_pipe() {
        Ok(v) => v,
        Err(err) => {
            close_fd(pidfd);
            return Err(err);
        }
    };
    let (cmd_read, cmd_write) = match create_pipe() {
        Ok(v) => v,
        Err(err) => {
            close_fd(mi_read);
            close_fd(mi_write);
            close_fd(pidfd);
            return Err(err);
        }
    };

    let deadline = Instant::now() + UMOUNT_TIMEOUT;
    let child = unsafe { libc::fork() };
    if child < 0 {
        close_fd(mi_read);
        close_fd(mi_write);
        close_fd(cmd_read);
        close_fd(cmd_write);
        close_fd(pidfd);
        bail!("fork failed: {}", std::io::Error::last_os_error());
    }

    if child == 0 {
        // H：严格 async-signal-safe。不能分配、加锁、格式化或写日志。
        close_fd(mi_read);
        close_fd(cmd_write);
        let entered = unsafe { libc::setns(pidfd, libc::CLONE_NEWNS) } == 0;
        close_fd(pidfd);
        if !entered {
            close_fd(mi_write);
            unsafe { libc::_exit(0) };
        }

        let mi_fd = unsafe { libc::open(c"/proc/self/mountinfo".as_ptr(), libc::O_RDONLY) };
        if mi_fd < 0 {
            close_fd(mi_write);
            unsafe { libc::_exit(0) };
        }
        let mut mi_buf = [0u8; UMOUNT_READ_CHUNK];
        loop {
            let n = unsafe {
                libc::read(mi_fd, mi_buf.as_mut_ptr() as *mut libc::c_void, mi_buf.len())
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                close_fd(mi_fd);
                close_fd(mi_write);
                unsafe { libc::_exit(0) };
            }
            if n == 0 {
                break;
            }
            let mut off = 0usize;
            while off < n as usize {
                let w = unsafe {
                    libc::write(
                        mi_write,
                        mi_buf[off..].as_ptr() as *const libc::c_void,
                        n as usize - off,
                    )
                };
                if w <= 0 {
                    close_fd(mi_fd);
                    close_fd(mi_write);
                    unsafe { libc::_exit(0) };
                }
                off += w as usize;
            }
        }
        close_fd(mi_fd);
        close_fd(mi_write);

        let mut cmd_buf = [0u8; UMOUNT_MAX_COMMAND_BYTES];
        let mut total = 0usize;
        loop {
            if total == cmd_buf.len() {
                // 父进程协议上限就是本缓冲；恰好填满时最后一条路径已完整，
                // 直接进入 umount 循环，不能再读越界。
                break;
            }
            let n = unsafe {
                libc::read(
                    cmd_read,
                    cmd_buf[total..].as_mut_ptr() as *mut libc::c_void,
                    cmd_buf.len() - total,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                close_fd(cmd_read);
                unsafe { libc::_exit(1) };
            }
            if n == 0 {
                break;
            }
            total += n as usize;
        }
        close_fd(cmd_read);
        if total == 0 {
            unsafe { libc::_exit(1) };
        }

        let mut succeeded = 0usize;
        let mut start = 0usize;
        for i in 0..total {
            if cmd_buf[i] != 0 {
                continue;
            }
            if i > start && cmd_buf[start] == b'/' {
                let ptr = unsafe { cmd_buf.as_ptr().add(start) as *const c_char };
                if unsafe { libc::umount2(ptr, libc::MNT_DETACH) } == 0 {
                    succeeded += 1;
                }
            }
            start = i + 1;
        }
        // 0=setns 失败；1=0 成功或跳过；2..=255=成功数+1（上限 254）。
        let code = if succeeded == 0 { 1 } else { (succeeded.min(254) + 1) as i32 };
        unsafe { libc::_exit(code) };
    }

    close_fd(mi_write);
    close_fd(cmd_read);
    close_fd(pidfd);

    let mountinfo = match read_mountinfo_pipe(mi_read, deadline) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            close_fd(mi_read);
            close_fd(cmd_write);
            let _ = reap_child(child, deadline);
            return Ok(UmountOutcome::Timeout { attempted: 0 });
        }
        Err(err) => {
            close_fd(mi_read);
            close_fd(cmd_write);
            let _ = reap_child(child, deadline);
            return Err(err);
        }
    };
    close_fd(mi_read);

    if mountinfo.is_empty() {
        close_fd(cmd_write);
        let _ = reap_child(child, deadline);
        return Ok(UmountOutcome::NamespaceEnterFailed);
    }
    let mountinfo = String::from_utf8_lossy(&mountinfo).into_owned();

    if !mount_namespace_is_private(&mountinfo, baselines) {
        close_fd(cmd_write);
        let _ = reap_child(child, deadline);
        return Ok(UmountOutcome::SkippedSharedNamespace);
    }

    let targets = select_safe_umount_targets(&mountinfo);
    if targets.is_empty() {
        close_fd(cmd_write);
        let _ = reap_child(child, deadline);
        return Ok(UmountOutcome::NothingToUmount);
    }

    let (commands, attempted) = encode_umount_commands(&targets);
    if attempted == 0 {
        close_fd(cmd_write);
        let _ = reap_child(child, deadline);
        return Ok(UmountOutcome::NothingToUmount);
    }

    let write_result = write_all_fd(cmd_write, &commands);
    close_fd(cmd_write);
    if let Err(err) = write_result {
        let _ = reap_child(child, deadline);
        crate::loader::tlog(format!(
            "[{pid}] umount child command pipe closed: {err}"
        ));
        return Ok(UmountOutcome::NamespaceEnterFailed);
    }

    let Some(status) = reap_child(child, deadline) else {
        return Ok(UmountOutcome::Timeout { attempted });
    };
    if !libc::WIFEXITED(status) {
        return Ok(UmountOutcome::Done { attempted, succeeded: 0 });
    }
    let code = libc::WEXITSTATUS(status);
    match code {
        0 => Ok(UmountOutcome::NamespaceEnterFailed),
        1 => Ok(UmountOutcome::Done { attempted, succeeded: 0 }),
        n => Ok(UmountOutcome::Done {
            attempted,
            succeeded: (n as usize - 1).min(attempted),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(root: &str, mount_point: &str, opts: &str, fstype: &str, source: &str, super_opts: &str) -> String {
        format!(
            "101 1 0:44 {root} {mount_point} rw,relatime - {fstype} {source} {super_opts}\n"
        )
    }

    #[test]
    fn historical_rmx5060_mounts_are_all_rejected() {
        let mut sample = String::new();
        for mp in [
            "/config", "/sys/fs/cgroup", "/dev/memcg", "/dev/cpuset", "/dev/stune",
            "/dev/zloader-lsposed", "/apex/com.android.art", "/system", "/vendor",
        ] {
            sample.push_str(&line("/", mp, "rw", "ext4", "/dev/block/loop7", "rw"));
        }
        assert!(select_safe_umount_targets(&sample).is_empty());
    }

    #[test]
    fn ksu_overlay_and_lowerdir_overlay_are_selected() {
        let sample = [
            line("/", "/system/priv-app", "rw", "overlay", "KSU", "rw,lowerdir=/data/adb/modules/foo/system/priv-app"),
            line("/", "/vendor/etc", "rw", "overlay", "KSU", "rw"),
            line("/", "/product/overlay", "rw", "overlay", "overlay", "rw,lowerdir=/data/adb/modules/foo/product/overlay"),
        ].join("");
        let targets = select_safe_umount_targets(&sample);
        assert_eq!(targets, vec!["/product/overlay", "/system/priv-app", "/vendor/etc"]);
    }

    #[test]
    fn module_bind_and_data_user_are_distinguished() {
        let sample = [
            line("/adb/modules/foo/system/etc/hosts", "/system/etc/hosts", "rw", "none", "none", "rw"),
            line("/data/user/0/com.example", "/data/data/com.example", "rw", "none", "none", "rw"),
            line("/data/user/0/com.example", "/system/etc/hosts", "rw", "none", "none", "rw"),
        ].join("");
        assert_eq!(select_safe_umount_targets(&sample), vec!["/system/etc/hosts"]);
    }

    #[test]
    fn tmpfs_module_mounts_are_selected_and_system_tmpfs_rejected() {
        let sample = [
            line("/", "/data/adb/modules", "rw", "tmpfs", "tmpfs", "rw"),
            line("/", "/debug_ramdisk", "rw", "tmpfs", "tmpfs", "rw"),
            line("/", "/dev", "rw", "tmpfs", "tmpfs", "rw"),
            line("/", "/mnt", "rw", "tmpfs", "tmpfs", "rw"),
            line("/", "/apex", "rw", "tmpfs", "tmpfs", "rw"),
        ].join("");
        let targets = select_safe_umount_targets(&sample);
        assert_eq!(targets, vec!["/data/adb/modules", "/debug_ramdisk"]);
    }

    #[test]
    fn bare_partition_is_protected_even_for_overlay() {
        let sample = [
            line("/", "/system", "rw", "overlay", "KSU", "rw"),
            line("/", "/vendor", "rw", "overlay", "KSU", "rw"),
        ].join("");
        assert!(select_safe_umount_targets(&sample).is_empty());
    }

    #[test]
    fn octal_escape_decodes_and_deep_paths_sort_first() {
        let sample = [
            line("/", "/system/etc/a\\040b", "rw", "overlay", "KSU", "rw"),
            line("/", "/system/etc/a", "rw", "overlay", "KSU", "rw"),
            line("/", "/system/etc/a/b", "rw", "overlay", "KSU", "rw"),
            line("/", "/system/etc/a\\134b", "rw", "overlay", "KSU", "rw"),
        ].join("");
        let targets = select_safe_umount_targets(&sample);
        assert_eq!(targets, vec![
            "/system/etc/a/b",
            "/system/etc/a b",
            "/system/etc/a\\b",
            "/system/etc/a",
        ]);
    }

    #[test]
    fn multi_manager_alias_and_opt_case_are_equivalent() {
        let sample = [
            line("/", "/system/etc/ksu", "rw", "overlay", "KeRnElSu", "rw,lowerdir=/data/adb/modules/a"),
            line("/", "/system/etc/apd", "rw", "overlay", "APD", "rw,WORKDIR=/data/adb/modules/b/work"),
            line("/", "/system/etc/magisk", "rw", "OVERLAY", "MaGiSk", "rw,UPPERDIR=/data/adb/modules/c/upper"),
            line("/", "/system/etc/plain-overlay", "rw", "overlay", "overlay", "rw,lowerdir=/system/etc"),
        ].join("");
        let targets = select_safe_umount_targets(&sample);
        assert_eq!(targets, vec!["/system/etc/magisk", "/system/etc/apd", "/system/etc/ksu"],
                   "manager aliases/workdir/uppercase keys must match, plain overlay must not");
        assert!(!targets.iter().any(|p| p.contains("plain-overlay")));
    }

    #[test]
    fn bind_variants_cover_adb_and_data_adb_roots() {
        let sample = [
            line("/adb/modules/foo/system/etc/a", "/system/etc/a", "rw", "none", "none", "rw"),
            line("/data/adb/modules/foo/system/etc/b", "/system/etc/b", "rw", "none", "none", "rw"),
            line("/adb/ksu/foo/system/etc/c", "/system/etc/c", "rw", "none", "none", "rw"),
            line("/debug_ramdisk/foo/system/etc/d", "/system/etc/d", "rw", "none", "none", "rw"),
        ].join("");
        let targets = select_safe_umount_targets(&sample);
        assert_eq!(targets, vec!["/system/etc/a", "/system/etc/b", "/system/etc/c", "/system/etc/d"]);
    }

    #[test]
    fn umount_list_rejects_wildcard_and_system_uids() {
        let text = "# comment\n*\nuid:0\nuid:1000\nuid:2000\nuid:99001\nuid:10234\ncom.example\nmissing.pkg\n";
        let entries = parse_umount_list(text);
        assert!(!entries.iter().any(|e| e == "*"));
        assert!(!entries.iter().any(|e| e == "uid:0" || e == "uid:1000" || e == "uid:2000" || e == "uid:99001"));
        assert!(entries.iter().any(|e| e == "uid:10234"));
        let packages = "com.example 10234 0 /data/user/0/com.example\ncom.system 1000 0 /data/user/0/com.system\n";
        let uids = resolve_umount_uids(&entries, packages);
        assert_eq!(uids, vec![10234]);
    }

    #[test]
    fn blacklist_prefix_and_bare_partition_boundaries() {
        let sample = [
            line("/", "/data/data/com.example", "rw", "overlay", "KSU", "rw"),
            line("/", "/system/etc", "rw", "overlay", "KSU", "rw"),
            line("/", "/my_product", "rw", "overlay", "KSU", "rw"),
            line("/", "/my_product/etc", "rw", "overlay", "KSU", "rw"),
        ].join("");
        assert_eq!(select_safe_umount_targets(&sample), vec!["/my_product/etc", "/system/etc"]);
    }

    #[test]
    fn upperdir_and_debug_ramdisk_overlay_are_selected() {
        let sample = [
            line("/", "/system/etc/upper", "rw", "overlay", "overlay", "rw,upperdir=/data/adb/modules/foo/upper"),
            line("/", "/vendor/etc/debug", "rw", "overlay", "overlay", "rw,lowerdir=/debug_ramdisk/foo"),
        ].join("");
        assert_eq!(select_safe_umount_targets(&sample), vec!["/system/etc/upper", "/vendor/etc/debug"]);
    }

    #[test]
    fn duplicate_targets_are_deduplicated() {
        let sample = [
            line("/", "/system/etc/dup", "rw", "overlay", "KSU", "rw"),
            line("/", "/system/etc/dup", "rw", "overlay", "KSU", "rw"),
        ].join("");
        assert_eq!(select_safe_umount_targets(&sample), vec!["/system/etc/dup"]);
    }

    #[test]
    fn resolver_deduplicates_and_rejects_system_package() {
        let entries = vec![
            "com.example".to_string(), "com.example".to_string(),
            "com.system".to_string(), "uid:10234".to_string(),
        ];
        let packages = "com.example 10234 0 /data/user/0/com.example\ncom.system 1000 0 /data/user/0/com.system\n";
        assert_eq!(resolve_umount_uids(&entries, packages), vec![10234]);
    }

    #[test]
    fn tmpfs_ksu_source_under_system_subpath_is_selected() {
        let sample = line("/", "/system/etc/tmp", "rw", "tmpfs", "KSU", "rw");
        assert_eq!(select_safe_umount_targets(&sample), vec!["/system/etc/tmp"]);
    }

    #[test]
    fn namespace_guard_uses_root_and_data_mount_ids() {
        let private = "300 1 0:44 / / rw - ext4 /dev/root rw\n301 1 0:45 / /data rw - f2fs /dev/block/data rw\n";
        let shared = "100 1 0:44 / / rw - ext4 /dev/root rw\n101 1 0:45 / /data rw - f2fs /dev/block/data rw\n";
        let other = "200 1 0:55 / / rw - ext4 /dev/root rw\n201 1 0:56 / /data rw - f2fs /dev/block/data rw\n";
        let no_root = "101 1 0:45 / /data rw - f2fs /dev/block/data rw\n";
        let root_only = "200 1 0:55 / / rw - ext4 /dev/root rw\n";
        let private_b = extract_mount_baseline(private).unwrap();
        let shared_b = extract_mount_baseline(shared).unwrap();
        let other_b = extract_mount_baseline(other).unwrap();
        assert!(extract_mount_baseline(no_root).is_none());
        assert!(extract_mount_baseline(root_only).is_some());
        assert!(mount_namespace_is_private(private, &[shared_b, other_b]));
        assert!(!mount_namespace_is_private(private, &[other_b, private_b]));
        assert!(!mount_namespace_is_private(no_root, &[other_b]));
        assert!(!mount_namespace_is_private(root_only, &[other_b]));
        assert!(!mount_namespace_is_private(private, &[]));
        assert!(!mount_namespace_is_private("", &[other_b]));
        assert!(!mount_namespace_is_private(private, &[]));
    }

    #[test]
    fn reap_child_reaps_short_lived_child_and_enforces_timeout() {
        let child = unsafe { libc::fork() };
        if child < 0 {
            eprintln!("skip: fork unavailable: {}", std::io::Error::last_os_error());
            return;
        }
        if child == 0 {
            unsafe { libc::_exit(0) };
        }
        let status = reap_child(child, Instant::now() + Duration::from_secs(2))
            .expect("child must be reaped");
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);

        let child = unsafe { libc::fork() };
        if child < 0 {
            eprintln!("skip: fork unavailable: {}", std::io::Error::last_os_error());
            return;
        }
        if child == 0 {
            loop { unsafe { libc::pause() }; }
        }
        assert!(reap_child(child, Instant::now() + Duration::from_millis(30)).is_none());
        let mut status = 0;
        let waited = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
        assert!(waited == -1 || waited == 0, "timeout path must not leave a waitable child");
    }

    #[test]
    fn extract_root_mount_id_handles_missing_and_nested_paths() {
        let sample = "101 1 0:44 / / rw - ext4 /dev/root rw\n102 1 0:45 / /data rw - f2fs /dev/block/data rw\n";
        assert_eq!(extract_root_mount_id(sample), Some(101));
        assert_eq!(extract_root_mount_id("102 1 0:45 / /data rw - f2fs /dev/block/data rw\n"), None);
        assert_eq!(extract_root_mount_id(""), None);
    }

    #[test]
    fn command_protocol_is_nul_separated_and_bounded() {
        let targets = vec!["/system/etc/a".to_string(), "/vendor/etc/b".to_string()];
        let (out, n) = encode_umount_commands(&targets);
        assert_eq!(n, 2);
        assert_eq!(out, b"/system/etc/a\0/vendor/etc/b\0");
        let oversized = vec![format!("/{}", "x".repeat(UMOUNT_MAX_COMMAND_BYTES))];
        let (out, n) = encode_umount_commands(&oversized);
        assert_eq!(n, 0);
        assert!(out.is_empty());
        let many: Vec<String> = (0..300).map(|i| format!("/system/etc/{i}")).collect();
        let (out, n) = encode_umount_commands(&many);
        assert_eq!(n, UMOUNT_MAX_TARGETS);
        assert!(out.len() <= UMOUNT_MAX_COMMAND_BYTES);
        assert_eq!(out.iter().filter(|b| **b == 0).count(), n);
        let long_record = format!("/{}", "x".repeat(128));
        let near_cap: Vec<String> = (0..300).map(|_| long_record.clone()).collect();
        let (out, n) = encode_umount_commands(&near_cap);
        assert!(n < UMOUNT_MAX_TARGETS, "oversized records must be dropped before count cap");
        assert!(out.len() <= UMOUNT_MAX_COMMAND_BYTES);
        assert_eq!(out.iter().filter(|b| **b == 0).count(), n);
    }
}


#[cfg(test)]
mod property_tests {
    use super::*;

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }

    fn line(root: &str, mount_point: &str, opts: &str, fstype: &str, source: &str, super_opts: &str) -> String {
        format!("101 1 0:44 {root} {mount_point} rw,relatime - {fstype} {source} {super_opts}\n")
    }

    #[test]
    fn property_v052_manager_aliases_paths_and_bind_variants_500() {
        let mut rng = SplitMix64(0xB10C_0008_0000_0009);
        let markers = [
            "/data/adb/modules",
            "/data/adb/modules_update",
            "/data/adb/ksu",
            "/data/adb/ap",
            "/data/adb/meta",
            "/data/adb/zloader",
            "/debug_ramdisk",
        ];
        let keys = ["lowerdir", "LOWERDIR", "UpperDir", "WORKDIR"];
        // 500 组 overlay：源管理器别名、路径标记、选项键大小写全部轮转。
        for case in 0..500usize {
            let alias = MODULE_SOURCES[case % MODULE_SOURCES.len()];
            let marker = markers[(case / 2) % markers.len()];
            let key = keys[(case / 7) % keys.len()];
            let mount = format!("/system/etc/v052_overlay_{case}");
            let sample = line(
                "/", &mount, "rw", "overlay", &alias.to_ascii_uppercase(),
                &format!("rw,{key}={marker}/m{case}"),
            );
            assert_eq!(select_safe_umount_targets(&sample), vec![mount], "overlay miss case {case}");
        }
        // 500 组 bind：/adb 与 /data/adb 两种根、modules_update/meta 与 debug_ramdisk。
        let roots = [
            "/adb/modules_update/m/system/etc/a",
            "/adb/modules/m/system/etc/b",
            "/adb/ksu/m/system/etc/c",
            "/adb/ap/m/system/etc/d",
            "/adb/meta/m/system/etc/e",
            "/data/adb/modules_update/m/system/etc/f",
            "/data/adb/modules/m/system/etc/g",
            "/data/adb/ksu/m/system/etc/h",
            "/data/adb/ap/m/system/etc/i",
            "/data/adb/meta/m/system/etc/j",
            "/data/adb/zloader/m/system/etc/k",
            "/debug_ramdisk/m/system/etc/l",
        ];
        for case in 0..500usize {
            let root = roots[(case + rng.next_u64() as usize) % roots.len()];
            let mount = format!("/system/etc/v052_bind_{case}");
            let sample = line(root, &mount, "rw", "none", "none", "rw");
            assert_eq!(select_safe_umount_targets(&sample), vec![mount], "bind miss case {case}");
        }
    }

    #[test]
    fn property_blacklist_zero_false_positive_and_empty_dispatch_never_misses() {
        let mut rng = SplitMix64(0xB10C_0008_0000_0002);

        // 500 组攻击性 mountinfo：黑名单深层子路径 + 裸分区，全部带 overlay/KSU。
        for case in 0..500 {
            let mut sample = String::new();
            for k in 0..6 {
                let (mount_point, root) = if (rng.next_u64() as usize) % 2 == 0 {
                    let prefix = BLOCKED_PREFIXES[(rng.next_u64() as usize) % BLOCKED_PREFIXES.len()];
                    let mut path = String::from(prefix);
                    for depth in 0..(rng.next_u64() % 4 + 1) {
                        path.push_str(&format!("/d{depth}_{case}_{k}"));
                    }
                    (path, "/".to_string())
                } else {
                    let bare = BARE_PARTITIONS[(rng.next_u64() as usize) % BARE_PARTITIONS.len()];
                    (bare.to_string(), "/".to_string())
                };
                sample.push_str(&line(
                    &root,
                    &mount_point,
                    "rw",
                    "overlay",
                    "KSU",
                    "rw,lowerdir=/data/adb/modules/x",
                ));
            }
            assert!(select_safe_umount_targets(&sample).is_empty(),
                    "blacklisted mount leaked: {sample}");
        }

        // 500 组合法模块挂载：去重、深度单调非增、绝不含黑名单路径。
        for case in 0..500 {
            let mut sample = String::new();
            let base = ["/system", "/vendor", "/product", "/system_ext", "/odm",
                        "/oem", "/mi_ext", "/my_product", "/my_heytap"][
                (rng.next_u64() as usize) % 9];
            for k in 0..(rng.next_u64() % 24 + 1) {
                let mut path = String::from(base);
                let depth = (rng.next_u64() as usize) % 4 + 1;
                for d in 0..depth {
                    path.push_str(&format!("/m{d}_{case}_{k}"));
                }
                sample.push_str(&line(
                    "/",
                    &path,
                    "rw",
                    "overlay",
                    "KSU",
                    "rw,lowerdir=/data/adb/modules/x",
                ));
                if k % 7 == 0 {
                    sample.push_str(&line(
                        "/",
                        &path,
                        "rw",
                        "overlay",
                        "KSU",
                        "rw,lowerdir=/data/adb/modules/x",
                    ));
                }
            }
            let targets = select_safe_umount_targets(&sample);
            assert!(targets.iter().all(|p| !is_blocked_path(p)), "blocked output: {targets:?}");
            for pair in targets.windows(2) {
                let depth = |s: &str| s.bytes().filter(|b| *b == b'/').count();
                assert!(depth(&pair[0]) >= depth(&pair[1]), "depth not monotonic: {targets:?}");
            }
            let mut unique = targets.clone();
            unique.sort();
            unique.dedup();
            assert_eq!(unique.len(), targets.len(), "duplicate output: {targets:?}");
        }

        // empty_dispatch 的纯判定：普通 App 命中才 true；system_server/系统 UID 恒 false。
        for _ in 0..500 {
            let mut set = HashSet::new();
            for _ in 0..8 {
                let uid = 10_000 + (rng.next_u64() % 80_000) as u32;
                set.insert(uid as i32);
            }
            let uid = 10_000 + (rng.next_u64() % 80_000) as u32;
            let server = rng.next_u64() % 2 == 0;
            assert_eq!(
                crate::loader::should_umount_on_skip(uid, server, &set),
                !server && set.contains(&(uid as i32)),
                "skip decision mismatch uid={uid} server={server}"
            );
            let system_uid = [0u32, 1000, 2000, 9000, 99_001][
                (rng.next_u64() as usize) % 5];
            assert!(!crate::loader::should_umount_on_skip(system_uid, false, &set),
                    "system uid must never umount: {system_uid}");
        }
    }

    #[test]
    fn property_umount_list_never_allows_star_or_system_uids() {
        let mut rng = SplitMix64(0xB10C_0008_0000_0007);
        // umount.list 解析：只允许普通 App UID / 包名解析结果；`*` 不得放行任何 UID。
        for case in 0..500u64 {
            let mut packages = String::new();
            for p in 0..4 {
                let uid = if rng.next_u64() % 3 == 0 {
                    [1000i32, 2000, 9000, 99001][(rng.next_u64() as usize) % 4]
                } else {
                    10_000 + (rng.next_u64() % 80_000) as i32
                };
                packages.push_str(&format!("pkg{case}_{p} {uid}\n"));
            }
            let mut text = String::new();
            for _ in 0..12 {
                let kind = rng.next_u64() % 8;
                match kind {
                    0 => text.push_str("*\n"),
                    1 => text.push_str("uid:1000\n"),
                    2 => text.push_str("uid:9000\n"),
                    3 => text.push_str(&format!("uid:{}\n", 10_000 + rng.next_u64() % 80_000)),
                    4 => text.push_str(&format!("uid:{}\n", 90_000 + rng.next_u64() % 10_000)),
                    5 => text.push_str(&format!("pkg{case}_{}\n", rng.next_u64() % 6)),
                    6 => text.push_str("# comment\n"),
                    _ => text.push_str("  \n"),
                }
            }
            let parsed = parse_umount_list(&text);
            for entry in &parsed {
                assert_ne!(entry, "*", "star must never be emitted");
                if let Some(num) = entry.strip_prefix("uid:") {
                    let uid = num.trim().parse::<u32>().expect("validated uid");
                    assert!(is_umount_eligible_uid(uid), "system uid leaked: {uid}");
                }
            }
            let resolved = resolve_umount_uids(&parsed, &packages);
            assert!(resolved.iter().all(|uid| is_umount_eligible_uid(*uid as u32)),
                    "resolved system uid: {resolved:?}");
            let mut sorted = resolved.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, resolved, "resolved uids must be sorted");
            let mut dedup = resolved.clone();
            dedup.dedup();
            assert_eq!(dedup, resolved, "resolved uids must be unique");

            let with_star = format!("{text}\n*\n");
            assert_eq!(parse_umount_list(&text), parse_umount_list(&with_star),
                       "star must not add entries");
            assert_eq!(resolved, resolve_umount_uids(&parse_umount_list(&with_star), &packages),
                       "star must not add uids");
        }
    }
}
