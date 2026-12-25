//! v0.4.7 安全版白名单精准 mount namespace 卸载。
//!
//! 所有判定逻辑保持纯函数，便于宿主机单测；真正进入目标 namespace 的
//! `setns + umount2` 只在 `fork()` 出来的短生命周期子进程中执行，父进程
//! 绝不直接切 namespace。

use std::collections::HashSet;
use std::ffi::{c_char, CString};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use ebpf_common::is_umount_eligible_uid;

const UMOUNT_TIMEOUT: Duration = Duration::from_millis(500);
/// v0.5.3：常驻无痕卸载助手。参数与响应都走固定小端二进制，避免
/// SOCK_SEQPACKET 上出现长度不定的 serde 协议。
const UMOUNT_WORKER_FLAG: &str = "--umount-worker";
const UMOUNT_WORKER_MAGIC: u32 = 0x5A4D_5531; // "ZMU1"
const UMOUNT_WORKER_REQUEST_BYTES: usize = 8 + 4 * 16;
const UMOUNT_WORKER_REPLY_BYTES: usize = 20;
const UMOUNT_WORKER_MAX_BASELINES: usize = 4;
const UMOUNT_WORKER_SHUTDOWN_GRACE: Duration = Duration::from_millis(80);
const UMOUNT_WORKER_ORIG_NS_FAILED: i32 = 2;
/// Android libc 未导出 `PR_SET_NAME`，Linux 通用值为 15。
const PR_SET_NAME: libc::c_int = 15;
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

/// v0.5.3：本次卸载实际使用的执行路径。`Idle` 只出现在 Off 模式或
/// 尚未发生卸载请求时；对重载/卸载页遥测只读，不触发任何启动。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UmountWorkerMode {
    Idle,
    Persistent,
    Fork,
}

impl UmountWorkerMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Persistent => "persistent",
            Self::Fork => "fork",
        }
    }
}

/// 一次卸载的完整回报：结果 + 本次耗时 + 实际执行路径。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UmountReport {
    pub outcome: UmountOutcome,
    pub elapsed_us: u64,
    pub worker: UmountWorkerMode,
    /// v0.6.3：本次隔离命名空间中动态卸载的非标 `/dev/**` debugfs 挂载点成功数。
    pub nonstd_debugfs_hits: usize,
}

impl UmountReport {
    fn new(
        outcome: UmountOutcome,
        elapsed_us: u64,
        worker: UmountWorkerMode,
        nonstd_debugfs_hits: usize,
    ) -> Self {
        Self { outcome, elapsed_us, worker, nonstd_debugfs_hits }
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

/// 大小写不敏感的子串匹配，零分配（`source` 只做 ASCII 名称比较）。
fn contains_ascii_ci(hay: &str, needle: &str) -> bool {
    let h = hay.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    h.windows(n.len())
        .any(|w| w.iter().zip(n).all(|(a, b)| a.eq_ignore_ascii_case(b)))
}

/// v0.6.0-R2（Bug 3）：白名单四条规则的**必要条件**预筛。
///
/// 任何能被 `is_module_overlay` / `is_module_tmpfs` / `is_module_bind` /
/// `is_under(mount_point, "/data/adb")` 命中的行，必然要么出现 `/data/adb`、
/// `/debug_ramdisk`、`/adb/{modules,ksu,ap,meta}` 之一，要么是 overlay/tmpfs
/// 且 source 写着某个管理器名字。不满足的行不可能产出目标，直接跳过，
/// 省掉每行的 `Vec<&str>` + 多次 `decode_mountinfo_escapes` 堆分配。
fn line_may_hit(line: &str) -> bool {
    const PATH_MARKERS: [&str; 7] = [
        "/data/adb",
        "/debug_ramdisk",
        "/adb/modules",
        "/adb/ksu",
        "/adb/ap",
        "/adb/meta",
        "/adb/",
    ];
    if PATH_MARKERS.iter().any(|m| line.contains(m)) {
        return true;
    }
    // fstype 比较在 `is_module_overlay` / `is_module_tmpfs` 里是
    // `eq_ignore_ascii_case`，预筛也必须大小写不敏感（OVERLAY / TMPFS 真的存在）。
    (contains_ascii_ci(line, "overlay") || contains_ascii_ci(line, "tmpfs"))
        && MODULE_SOURCES.iter().any(|m| contains_ascii_ci(line, m))
}

/// 双层严格挂载点过滤器：先黑名单永久否决，再按模块白名单四规则放行。
pub fn select_safe_umount_targets(mountinfo: &str) -> Vec<String> {
    let mut selected = Vec::new();

    for line in mountinfo.lines() {
        if !line_may_hit(line) {
            continue;
        }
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

/// v0.6.3：动态筛选非标 `/dev/**` debugfs 挂载点（Scene 等 Root 应用会在全局
/// 命名空间的 `/dev/<random>/<random>` 下挂载 debugfs，泄漏给普通 App 与隔离进程）。
///
/// 只接受同时满足 `fstype == "debugfs"` 且 `mount_point` 以 `/dev/` 开头的条目，
/// 因此天然避开标准 `/sys/kernel/debug`，也不会触碰 `/dev` 本身或 `/dev/block` 等。
/// 返回顺序为 mountinfo 逆序（后挂载的子挂载点先卸载，避免嵌套挂载冲突）。
/// 本函数只做纯解析，真正 `umount2(MNT_DETACH)` 必须在已经进入目标进程私有
/// mount namespace 的 helper 子进程里执行，严禁在全局命名空间调用。
pub fn select_nonstd_debugfs_targets(mountinfo: &str) -> Vec<String> {
    let mut targets: Vec<String> = Vec::new();
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let fs_type = right.split_whitespace().next().unwrap_or("");
        if fs_type != "debugfs" {
            continue;
        }
        let Some(mp_raw) = left.split_whitespace().nth(4) else {
            continue;
        };
        let mount_point = decode_mountinfo_escapes(mp_raw);
        if !mount_point.starts_with("/dev/") || mount_point == "/dev/" || mount_point.contains('\0') {
            continue;
        }
        targets.push(mount_point);
    }
    let mut seen = HashSet::new();
    targets.retain(|mp| seen.insert(mp.clone()));
    targets.reverse();
    targets
}

/// v0.6.3-119：解析 mountinfo 行的 shared:<N> 传播组编号（可选字段区）。
fn mountinfo_shared_id(left: &str) -> Option<u64> {
    left.split_whitespace()
        .skip(6)
        .find_map(|field| field.strip_prefix("shared:"))
        .and_then(|value| value.parse::<u64>().ok())
}

/// v0.6.3-119：筛选携带 `shared:<N>` 传播组的非标 `/dev/**` debugfs 挂载点。
///
/// 自动 MS_PRIVATE 隔离只处理仍挂在某共享传播组里的目标；已私有化（无
/// `shared:` 标记）的挂载点天然跳过，保证幂等且不反复调用 mount。
pub fn select_shared_nonstd_debugfs_targets(mountinfo: &str) -> Vec<String> {
    let mut targets: Vec<String> = Vec::new();
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let fs_type = right.split_whitespace().next().unwrap_or("");
        if fs_type != "debugfs" || mountinfo_shared_id(left).is_none() {
            continue;
        }
        let Some(mp_raw) = left.split_whitespace().nth(4) else {
            continue;
        };
        let mount_point = decode_mountinfo_escapes(mp_raw);
        if !mount_point.starts_with("/dev/") || mount_point == "/dev/" || mount_point.contains('\0') {
            continue;
        }
        if !targets.contains(&mount_point) {
            targets.push(mount_point);
        }
    }
    targets.reverse();
    targets
}

/// v0.6.3-119：检测被夹在系统后段挂载中间的 debugfs 传播组空洞。
///
/// 解析 `/proc/1/mountinfo` 所有 `shared:<N>` 的最大编号；若存在携带
/// `shared:<N>` 的非标 `/dev/**` debugfs 且 `N < max`，返回 `(N, max)`。
/// 已私有化（无 shared 标记）或组号位于末尾（`N == max`）时返回 `None`。
pub fn detect_nonstd_debugfs_peer_gap(mountinfo: &str) -> Option<(u64, u64)> {
    let mut max_shared = 0u64;
    let mut debugfs_shared: Vec<u64> = Vec::new();
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let Some(shared) = mountinfo_shared_id(left) else {
            continue;
        };
        if shared > max_shared {
            max_shared = shared;
        }
        let fs_type = right.split_whitespace().next().unwrap_or("");
        if fs_type != "debugfs" {
            continue;
        }
        let Some(mp_raw) = left.split_whitespace().nth(4) else {
            continue;
        };
        let mount_point = decode_mountinfo_escapes(mp_raw);
        if mount_point.starts_with("/dev/") && mount_point != "/dev/" && !mount_point.contains('\0') {
            debugfs_shared.push(shared);
        }
    }
    if max_shared == 0 {
        return None;
    }
    debugfs_shared
        .into_iter()
        .find(|id| *id < max_shared)
        .map(|id| (id, max_shared))
}

/// v0.6.3-119：把检测到的 peer group 空洞写入 module_status.state。
/// 返回 `(id, max)` 便于 compat 诊断与 self-audit 共用。
pub fn report_debugfs_peer_gap(mountinfo: &str) -> Option<(u64, u64)> {
    let gap = detect_nonstd_debugfs_peer_gap(mountinfo)?;
    crate::loader::append_module_status_event(
        "compat_degrade",
        "debugfs",
        "peer_group_mid",
        &format!("id={},max={}", gap.0, gap.1),
    );
    Some(gap)
}

/// 在目标 mount namespace 中对共享 debugfs 挂载点执行纯 libc `mount(MS_PRIVATE)`。
/// 仅改变传播属性，不卸载挂载点；子进程只做异步信号安全系统调用，父进程回收。
fn mount_private_in_namespace(ns_path: &str, targets: &[String]) -> usize {
    let Ok(c_ns) = CString::new(ns_path) else { return 0 };
    let c_targets: Vec<CString> = targets
        .iter()
        .filter_map(|t| CString::new(t.as_str()).ok())
        .collect();
    if c_targets.is_empty() {
        return 0;
    }
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return 0;
    }
    if pid == 0 {
        let fd = unsafe { libc::open(c_ns.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            unsafe { libc::_exit(0) };
        }
        let entered = unsafe { libc::setns(fd, libc::CLONE_NEWNS) } == 0;
        unsafe { libc::close(fd) };
        if !entered {
            unsafe { libc::_exit(0) };
        }
        let mut successes = 0usize;
        for t in &c_targets {
            if unsafe {
                libc::mount(
                    std::ptr::null::<c_char>(),
                    t.as_ptr(),
                    std::ptr::null::<c_char>(),
                    libc::MS_PRIVATE,
                    std::ptr::null::<libc::c_void>(),
                )
            } == 0
            {
                successes += 1;
            }
        }
        let code = if successes == 0 { 1 } else { (successes.min(254) + 1) as i32 };
        unsafe { libc::_exit(code) };
    }
    let mut status = 0i32;
    loop {
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return 0;
        }
        break;
    }
    if libc::WIFEXITED(status) {
        let code = libc::WEXITSTATUS(status);
        if code >= 2 { (code - 1) as usize } else { 0 }
    } else {
        0
    }
}

fn is_zygote_process(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let Ok(comm) = std::fs::read_to_string(format!("/proc/{pid}/comm")) else {
        return false;
    };
    let comm = comm.trim();
    if comm != "zygote" && comm != "zygote64" && comm != "zygote_ocomp" && comm != "main" {
        return false;
    }
    if comm != "main" {
        return true;
    }
    let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let argv0 = cmdline.split(|b| *b == 0).next().unwrap_or(&[]);
    argv0 == b"zygote" || argv0 == b"zygote64" || argv0 == b"zygote_ocomp"
}

/// v0.6.3-119：守护热路径自动隔离非标 debugfs 传播组。
///
/// 1. init (PID 1) mount namespace：对 `/dev/**` 非标 debugfs 且仍带
///    `shared:<N>` 的挂载点执行 `mount(NULL, target, NULL, MS_PRIVATE, NULL)`；
/// 2. zygote/zygote64 等 zygote 进程 mount namespace：同样按该 namespace 的
///    mountinfo 筛选 shared debugfs 并执行 MS_PRIVATE，去重 ns 避免重复。
///
/// 不卸载任何挂载点；目标挂载点已无 shared 标记时选择器为空，天然幂等。
/// 返回 `(isolated_targets, namespaces_touched)`。
pub fn isolate_nonstd_debugfs_propagation() -> (usize, usize) {
    let mut isolated = 0usize;
    let mut touched = 0usize;

    if let Ok(mi) = std::fs::read_to_string("/proc/1/mountinfo") {
        let targets = select_shared_nonstd_debugfs_targets(&mi);
        if !targets.is_empty() {
            let n = mount_private_in_namespace("/proc/1/ns/mnt", &targets);
            isolated += n;
            if n > 0 {
                touched += 1;
                crate::loader::tlog(format!(
                    "[debugfs-private] init ns isolated {n}/{} shared debugfs mount(s)",
                    targets.len()
                ));
            }
        }
    }

    let mut seen_ns: HashSet<String> = HashSet::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Ok(pid) = name.parse::<i32>() else { continue };
            if !is_zygote_process(pid) {
                continue;
            }
            let ns_path = format!("/proc/{pid}/ns/mnt");
            let ns_key = std::fs::read_link(&ns_path)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| ns_path.clone());
            if !seen_ns.insert(ns_key) {
                continue;
            }
            let Ok(mi) = std::fs::read_to_string(format!("/proc/{pid}/mountinfo")) else {
                continue;
            };
            let targets = select_shared_nonstd_debugfs_targets(&mi);
            if targets.is_empty() {
                continue;
            }
            let n = mount_private_in_namespace(&ns_path, &targets);
            isolated += n;
            if n > 0 {
                touched += 1;
                crate::loader::tlog(format!(
                    "[debugfs-private] zygote pid={pid} ns isolated {n}/{} shared debugfs mount(s)",
                    targets.len()
                ));
            }
        }
    }

    // 隔离失败或 mountinfo 仍显示中间空洞时，写入结构化诊断事件。
    if let Ok(mi) = std::fs::read_to_string("/proc/1/mountinfo") {
        let _ = report_debugfs_peer_gap(&mi);
    }
    (isolated, touched)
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
        if comm != "zygote" && comm != "zygote64" && comm != "zygote_ocomp" && comm != "main" {
            continue;
        }
        let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let argv0 = cmdline.split(|b| *b == 0).next().unwrap_or(&[]);
        if comm == "main" && argv0 != b"zygote" && argv0 != b"zygote64" && argv0 != b"zygote_ocomp" {
            continue;
        }
        if let Ok(mountinfo) = std::fs::read_to_string(format!("/proc/{pid}/mountinfo")) {
            return Some(mountinfo);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// v0.5.3：零 fork 常驻卸载助手
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct UmountWorker {
    sock: i32,
    child: Child,
    /// P0-2：助手子进程初始化时缓存的隔离 mount namespace FD（由 SCM_RIGHTS 回传）。
    cached_ns_fd: i32,
}

static UMOUNT_WORKER_SLOT: OnceLock<Mutex<Option<UmountWorker>>> = OnceLock::new();
static UMOUNT_WORKER_MODE: AtomicU8 = AtomicU8::new(0);

fn worker_slot() -> &'static Mutex<Option<UmountWorker>> {
    UMOUNT_WORKER_SLOT.get_or_init(|| Mutex::new(None))
}

fn set_worker_mode(mode: UmountWorkerMode) {
    let value = match mode {
        UmountWorkerMode::Idle => 0,
        UmountWorkerMode::Persistent => 1,
        UmountWorkerMode::Fork => 2,
    };
    UMOUNT_WORKER_MODE.store(value, Ordering::Relaxed);
}

/// 只读当前执行路径，不启动/不唤醒任何进程。
pub fn umount_worker_mode() -> UmountWorkerMode {
    match UMOUNT_WORKER_MODE.load(Ordering::Relaxed) {
        1 => UmountWorkerMode::Persistent,
        2 => UmountWorkerMode::Fork,
        _ => UmountWorkerMode::Idle,
    }
}

fn worker_send_timeout(fd: i32) -> Result<()> {
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: UMOUNT_TIMEOUT.as_micros() as libc::suseconds_t,
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::c_uint,
        )
    };
    if rc != 0 {
        bail!("setsockopt(SO_SNDTIMEO, fd={fd}) failed: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

fn create_worker_socketpair() -> Result<(i32, i32)> {
    let mut fds = [-1i32; 2];
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        bail!("socketpair(SOCK_SEQPACKET) failed: {}", std::io::Error::last_os_error());
    }
    // 父端（fds[0]）发送请求绝不能无限期阻塞；500ms 后 sendmsg 返回 EAGAIN，
    // 调用方在释放 UMOUNT_WORKER_SLOT 锁后再回收助手。
    if let Err(err) = worker_send_timeout(fds[0]) {
        close_fd(fds[0]);
        close_fd(fds[1]);
        return Err(err);
    }
    Ok((fds[0], fds[1]))
}

fn terminate_worker(worker: &mut UmountWorker) {
    close_fd(worker.sock);
    worker.sock = -1;
    if worker.cached_ns_fd >= 0 {
        close_fd(worker.cached_ns_fd);
        worker.cached_ns_fd = -1;
    }
    // 先关父端 socket，让单线程助手在 recvmsg 上看到 EOF 自行退出；
    // 给 80ms 优雅窗口，超时才 SIGKILL，任何路径都必须 waitpid 收尸。
    let deadline = Instant::now() + UMOUNT_WORKER_SHUTDOWN_GRACE;
    loop {
        match worker.child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(2));
            }
            _ => break,
        }
    }
    let _ = worker.child.kill();
    let _ = worker.child.wait();
}

/// 助手传输层失败的统一收口：先在锁内 take 并立即释放 UMOUNT_WORKER_SLOT，
/// 再在锁外 SIGKILL+waitpid 回收损坏助手，避免 80ms 优雅窗口拖死其他卸载线程。
fn fallback_to_fork(mut guard: MutexGuard<'_, Option<UmountWorker>>) {
    let mut old = guard.take();
    drop(guard);
    if let Some(worker) = old.as_mut() {
        terminate_worker(worker);
    }
    set_worker_mode(UmountWorkerMode::Fork);
}

fn spawn_worker() -> Result<UmountWorker> {
    let (parent_sock, child_sock) = create_worker_socketpair()?;

    let mut command = Command::new("/proc/self/exe");
    command
        .arg(UMOUNT_WORKER_FLAG)
        .arg(child_sock.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // socketpair 两端默认 SOCK_CLOEXEC。父进程提前清 child_sock 的
    // FD_CLOEXEC 会给并发 fork 的无关子进程留下继承窗口；只在 exec 目标
    // 子进程的 pre_exec 钩子里清除，父进程自身永远保持 CLOEXEC。
    unsafe {
        command.pre_exec(move || {
            let flags = libc::fcntl(child_sock, libc::F_GETFD);
            if flags < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(child_sock, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            close_fd(parent_sock);
            close_fd(child_sock);
            bail!("spawn persistent umount worker failed: {err}");
        }
    };
    // 子进程已经继承 child_sock；父端这份必须立刻关掉。
    close_fd(child_sock);
    // P0-2：助手 init 已完成 cache_mount_namespace；仅非 SuSFS 路径通过
    // SCM_RIGHTS 回传缓存 FD，SuSFS 接管时只收 1B 就绪 ack，不发生 FD 传输。
    // 父进程自身绝不 unshare，只持有该 FD 供非 SuSFS 回退请求转发回助手。
    let handshake: Result<i32> = if susfs_kernel_umount_available() {
        let mut ack = [0u8; 1];
        let n = unsafe { libc::recv(parent_sock, ack.as_mut_ptr() as *mut libc::c_void, 1, 0) };
        if n == 1 { Ok(-1) } else { bail!("umount worker susfs-ready ack failed: n={n}") }
    } else {
        crate::ns_cache::recv_fd_scm_rights(parent_sock).map_err(anyhow::Error::from)
    };
    let cached_ns_fd = match handshake {
        Ok(fd) => fd,
        Err(err) => {
            close_fd(parent_sock);
            let mut child = child;
            let _ = child.kill();
            let _ = child.wait();
            bail!("umount worker namespace handshake failed: {err}");
        }
    };
    set_worker_mode(UmountWorkerMode::Persistent);
    Ok(UmountWorker { sock: parent_sock, child, cached_ns_fd })
}

fn ensure_worker(slot: &mut Option<UmountWorker>) -> bool {
    if slot.is_some() {
        return true;
    }
    match spawn_worker() {
        Ok(worker) => {
            *slot = Some(worker);
            true
        }
        Err(_) => false,
    }
}

/// 关闭常驻助手；只在 Off 模式或进程退出时调用。幂等，绝不残留子进程。
pub fn shutdown_worker() {
    set_worker_mode(UmountWorkerMode::Idle);
    let slot = worker_slot();
    // 先在锁内 take，立即释放 UMOUNT_WORKER_SLOT；80ms 优雅退出窗口在锁外等待。
    let mut old = {
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        guard.take()
    };
    if let Some(worker) = old.as_mut() {
        terminate_worker(worker);
    }
}

fn open_orig_mount_namespace() -> i32 {
    unsafe {
        libc::open(
            b"/proc/self/ns/mnt\0".as_ptr() as *const c_char,
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    }
}

fn put_u32_le(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64_le(buf: &mut [u8], offset: usize, value: u64) {
    buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn get_u32_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3],
    ])
}

fn get_u64_le(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3],
        buf[offset + 4], buf[offset + 5], buf[offset + 6], buf[offset + 7],
    ])
}

/// 请求头只含魔法、基准数量和至多 4 组 `(root_mount_id, data_mount_id)`。
/// 不含路径、不含 uid、不含完整 mountinfo，单条固定 72B。
fn encode_worker_request(baselines: &[MountBaseline]) -> Result<[u8; UMOUNT_WORKER_REQUEST_BYTES]> {
    if baselines.len() > UMOUNT_WORKER_MAX_BASELINES {
        bail!("umount worker baseline count {} exceeds {}", baselines.len(), UMOUNT_WORKER_MAX_BASELINES);
    }
    let mut buf = [0u8; UMOUNT_WORKER_REQUEST_BYTES];
    put_u32_le(&mut buf, 0, UMOUNT_WORKER_MAGIC);
    put_u32_le(&mut buf, 4, baselines.len() as u32);
    for (index, baseline) in baselines.iter().enumerate() {
        let offset = 8 + index * 16;
        put_u64_le(&mut buf, offset, baseline.root);
        put_u64_le(&mut buf, offset + 8, baseline.data.unwrap_or(u64::MAX));
    }
    Ok(buf)
}

fn decode_worker_request(buf: &[u8]) -> Result<Vec<MountBaseline>> {
    if buf.len() != UMOUNT_WORKER_REQUEST_BYTES {
        bail!("worker request length {} != {}", buf.len(), UMOUNT_WORKER_REQUEST_BYTES);
    }
    if get_u32_le(buf, 0) != UMOUNT_WORKER_MAGIC {
        bail!("worker request magic mismatch");
    }
    let count = get_u32_le(buf, 4) as usize;
    if count > UMOUNT_WORKER_MAX_BASELINES {
        bail!("worker request baseline count {count} exceeds limit");
    }
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let offset = 8 + index * 16;
        let root = get_u64_le(buf, offset);
        let data = get_u64_le(buf, offset + 8);
        out.push(MountBaseline {
            root,
            data: if data == u64::MAX { None } else { Some(data) },
        });
    }
    Ok(out)
}

fn cmsg_space_for_one_fd() -> usize {
    unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize }
}

/// 父端发送：固定 72B 请求头 + 一个 SCM_RIGHTS pidfd。返回时调用方负责
/// 关闭自己持有的 pidfd；成功投递后接收方复制 fd 的生命周期独立。
fn send_worker_request(sock: i32, pidfd: i32, baselines: &[MountBaseline]) -> Result<()> {
    let request = encode_worker_request(baselines)?;
    let mut iov = libc::iovec {
        iov_base: request.as_ptr() as *mut libc::c_void,
        iov_len: request.len(),
    };
    let control_len = cmsg_space_for_one_fd();
    let mut control = vec![0u8; control_len];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.len();
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            bail!("CMSG_FIRSTHDR returned null");
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        *(libc::CMSG_DATA(cmsg) as *mut libc::c_int) = pidfd;
        msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as _;
        let rc = libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL);
        if rc < 0 {
            bail!("sendmsg worker request failed: {}", std::io::Error::last_os_error());
        }
        if rc as usize != request.len() {
            bail!("sendmsg worker request short write: {rc}");
        }
    }
    Ok(())
}

/// 助手接收：一次 SOCK_SEQPACKET 消息，必须恰好 72B 且恰好带一个 fd。
fn recv_worker_request(sock: i32) -> Result<Option<(Vec<MountBaseline>, i32)>> {
    let mut request = [0u8; UMOUNT_WORKER_REQUEST_BYTES];
    let control_len = cmsg_space_for_one_fd();
    let mut control = vec![0u8; control_len];
    let mut iov = libc::iovec {
        iov_base: request.as_mut_ptr() as *mut libc::c_void,
        iov_len: request.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.len();
    let rc = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            return recv_worker_request(sock);
        }
        bail!("recvmsg worker request failed: {err}");
    }
    if rc == 0 {
        return Ok(None); // 父端关闭 socket：助手零残留退出。
    }
    if rc as usize != UMOUNT_WORKER_REQUEST_BYTES {
        bail!("worker request size {rc} != {UMOUNT_WORKER_REQUEST_BYTES}");
    }
    let pidfd;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null()
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
            || (*cmsg).cmsg_len < libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _
        {
            bail!("worker request missing SCM_RIGHTS fd");
        }
        pidfd = *(libc::CMSG_DATA(cmsg) as *const libc::c_int);
    }
    let baselines = match decode_worker_request(&request) {
        Ok(v) => v,
        Err(err) => {
            close_fd(pidfd);
            return Err(err);
        }
    };
    Ok(Some((baselines, pidfd)))
}

fn encode_worker_reply(
    outcome: u32, attempted: usize, succeeded: usize, elapsed_us: u64, debugfs_hits: usize,
) -> [u8; UMOUNT_WORKER_REPLY_BYTES] {
    let mut buf = [0u8; UMOUNT_WORKER_REPLY_BYTES];
    put_u32_le(&mut buf, 0, outcome);
    put_u32_le(&mut buf, 4, attempted.min(u32::MAX as usize) as u32);
    put_u32_le(&mut buf, 8, succeeded.min(u32::MAX as usize) as u32);
    put_u32_le(&mut buf, 12, elapsed_us.min(u32::MAX as u64) as u32);
    put_u32_le(&mut buf, 16, debugfs_hits.min(u32::MAX as usize) as u32);
    buf
}

fn decode_worker_reply(buf: &[u8]) -> Option<(u32, usize, usize, u64, usize)> {
    if buf.len() != UMOUNT_WORKER_REPLY_BYTES {
        return None;
    }
    Some((
        get_u32_le(buf, 0),
        get_u32_le(buf, 4) as usize,
        get_u32_le(buf, 8) as usize,
        get_u32_le(buf, 12) as u64,
        get_u32_le(buf, 16) as usize,
    ))
}

fn send_worker_reply(
    sock: i32, outcome: u32, attempted: usize, succeeded: usize, elapsed_us: u64, debugfs_hits: usize,
) -> Result<()> {
    let reply = encode_worker_reply(outcome, attempted, succeeded, elapsed_us, debugfs_hits);
    let rc = unsafe {
        libc::send(sock, reply.as_ptr() as *const libc::c_void, reply.len(), libc::MSG_NOSIGNAL)
    };
    if rc < 0 {
        bail!("send worker reply failed: {}", std::io::Error::last_os_error());
    }
    if rc as usize != reply.len() {
        bail!("send worker reply short write: {rc}");
    }
    Ok(())
}

/// 已在目标 namespace 内：读自己的 mountinfo，过共享 namespace 护栏，
/// 再逐条 `umount2(MNT_DETACH)`。返回 `(outcome_code, attempted, succeeded, debugfs_hits)`。
/// 0=共享拒绝，1=无目标，2=读取/setns 失败，3=已执行。
fn umount_in_current_namespace(baselines: &[MountBaseline]) -> (u32, usize, usize, usize) {
    let mountinfo = match std::fs::read_to_string("/proc/self/mountinfo") {
        Ok(text) => text,
        Err(_) => return (2, 0, 0, 0),
    };
    // v0.6.0-R2：先选目标，0 目标直接返回，不再为"空转"多跑一遍全表
    // namespace 基线比对。护栏只在真要动手卸载时才需要。
    let targets = select_safe_umount_targets(&mountinfo);
    // v0.6.3：动态非标 debugfs（仅 /dev/**，fstype=debugfs）独立筛选，
    // 不复用 BLOCKED_PREFIXES 的 /dev 白名单，避免把 Scene 泄漏点误拒。
    let debugfs_targets = select_nonstd_debugfs_targets(&mountinfo);
    if targets.is_empty() && debugfs_targets.is_empty() {
        return (1, 0, 0, 0);
    }
    if !mount_namespace_is_private(&mountinfo, baselines) {
        return (0, 0, 0, 0);
    }
    let (commands, attempted_safe) = encode_umount_commands(&targets);
    let mut succeeded_safe = 0usize;
    let mut start = 0usize;
    for index in 0..commands.len() {
        if commands[index] != 0 {
            continue;
        }
        if index > start && commands[start] == b'/' {
            let path = unsafe { commands.as_ptr().add(start) } as *const c_char;
            if unsafe { libc::umount2(path, libc::MNT_DETACH) } == 0 {
                succeeded_safe += 1;
            }
        }
        start = index + 1;
    }
    // 逆序逐个 MNT_DETACH；只影响当前目标私有 mount namespace。
    let mut debugfs_hits = 0usize;
    for mp in &debugfs_targets {
        if let Ok(c_mp) = std::ffi::CString::new(mp.as_str()) {
            if unsafe { libc::umount2(c_mp.as_ptr(), libc::MNT_DETACH) } == 0 {
                debugfs_hits += 1;
            }
        }
    }
    let attempted = attempted_safe.saturating_add(debugfs_targets.len());
    if attempted == 0 && debugfs_hits == 0 {
        return (1, 0, 0, 0);
    }
    let succeeded_total = succeeded_safe.saturating_add(debugfs_hits);
    let count = attempted
        .saturating_add(succeeded_total.saturating_sub(attempted))
        .min(UMOUNT_MAX_TARGETS)
        .max(succeeded_total.min(UMOUNT_MAX_TARGETS));
    (3, count, succeeded_total.min(count), debugfs_hits.min(count))
}

/// v0.6.2-r3 T1：全局卸载执行后端策略。
///
/// * `Auto`：内核存在 SuSFS 且未被强制用户态接管标志否决时走 `susfs`，否则回退
///   `ns_cache_fallback`；
/// * `ForceNsCache`：显式强制用户态 ns_cache 回退（内核即使编了 SuSFS 也不用）；
/// * `SusfsOnly`：显式强制内核 SuSFS 路径（由真机运维确认策略已开启）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UmountBackendPolicy {
    Auto,
    ForceNsCache,
    SusfsOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UmountBackend {
    Susfs,
    NsCacheFallback,
}

impl UmountBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Susfs => "susfs",
            Self::NsCacheFallback => "ns_cache_fallback",
        }
    }
}

impl UmountBackendPolicy {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "default" => Some(Self::Auto),
            "force_ns_cache" | "ns_cache" | "userns" => Some(Self::ForceNsCache),
            "susfs_only" | "susfs" | "kernel" => Some(Self::SusfsOnly),
            _ => None,
        }
    }

}

/// 纯策略协同判定：把“内核探测结果 + 用户配置 + 兼容环境变量”收口到唯一后端。
///
/// 关键修复：`Auto` 下仅探测到内核 SuSFS **不够**，只要显式强制用户态接管开关
/// 打开（`force_user_state=true`）或策略是 `ForceNsCache`，就必须走用户态回退，
/// 避免“内核编了 SuSFS 但未开启卸载策略”导致挂载点泄露。
pub fn resolve_umount_backend(
    policy: UmountBackendPolicy,
    kernel_susfs_present: bool,
    force_user_state: bool,
) -> UmountBackend {
    match policy {
        UmountBackendPolicy::ForceNsCache => UmountBackend::NsCacheFallback,
        UmountBackendPolicy::SusfsOnly => UmountBackend::Susfs,
        UmountBackendPolicy::Auto => {
            if kernel_susfs_present && !force_user_state {
                UmountBackend::Susfs
            } else {
                UmountBackend::NsCacheFallback
            }
        }
    }
}

fn read_umount_backend_policy() -> UmountBackendPolicy {
    if let Ok(v) = std::env::var("ZLOADER_UMOUNT_BACKEND") {
        if let Some(p) = UmountBackendPolicy::parse(&v) {
            return p;
        }
    }
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Some(vd) = std::env::var_os("ZLOADER_VARDIR") {
        candidates.push(std::path::PathBuf::from(vd).join("umount.backend"));
    }
    for p in [
        "/data/adb/zloader-vector/umount.backend",
        "/data/adb/zloader/umount.backend",
        "/data/adb/modules/zloader_core/umount.backend",
    ] {
        candidates.push(std::path::PathBuf::from(p));
    }
    for p in candidates {
        if let Ok(text) = std::fs::read_to_string(&p) {
            if let Some(policy) = UmountBackendPolicy::parse(&text) {
                return policy;
            }
        }
    }
    // 兼容 r2 的旧环境变量：1/true/yes 视为 susfs_only，0/false/no 视为 force_ns_cache。
    if let Ok(v) = std::env::var("ZLOADER_SUSFS_KERNEL_UMOUNT") {
        let t = v.trim().to_ascii_lowercase();
        if matches!(t.as_str(), "1" | "true" | "yes") {
            return UmountBackendPolicy::SusfsOnly;
        }
        if matches!(t.as_str(), "0" | "false" | "no") {
            return UmountBackendPolicy::ForceNsCache;
        }
    }
    UmountBackendPolicy::Auto
}

/// 内核侧是否“声称”具备 SuSFS 能力（只做存在性探测，不替代策略判定）。
fn susfs_kernel_present() -> bool {
    if let Ok(ver) = std::fs::read_to_string("/proc/version") {
        if ver.to_ascii_lowercase().contains("susfs") {
            return true;
        }
    }
    ["/sys/kernel/susfs", "/sys/module/susfs", "/proc/susfs"]
        .iter()
        .any(|p| std::path::Path::new(p).exists())
}

/// 检测是否配置了强制用户态接管策略（协同判定的一部分）。
fn force_user_umount_backend() -> bool {
    matches!(read_umount_backend_policy(), UmountBackendPolicy::ForceNsCache)
}

/// 当前生效卸载后端（策略协同判定后的唯一结果）。
pub fn current_umount_backend() -> UmountBackend {
    let policy = read_umount_backend_policy();
    resolve_umount_backend(policy, susfs_kernel_present(), force_user_umount_backend())
}

/// 给 `--self-audit` 等只读诊断用的稳定标签：`susfs` / `ns_cache_fallback`。
pub fn current_umount_backend_label() -> &'static str {
    current_umount_backend().as_str()
}

/// P0-2 + T1：检测内核 SuSFS 卸载接管能力。必须经过策略协同判定：
/// 内核存在 SuSFS 仅作为 `auto` 的前提，不再直接短路用户态回退。
pub fn susfs_kernel_umount_available() -> bool {
    current_umount_backend() == UmountBackend::Susfs
}

fn serve_umount_worker(ctrl_fd: i32, orig_mnt_ns: i32) -> i32 {
    loop {
        // 仅非 SuSFS 回退时父进程才先发一条 SCM_RIGHTS（缓存的隔离 ns FD），
        // 随后才是 72B 请求（含 pidfd）；SuSFS 接管时直接收请求，保持内核优先。
        let use_user_ns_fallback = !susfs_kernel_umount_available();
        let ns_fd = if use_user_ns_fallback {
            match crate::ns_cache::recv_fd_scm_rights(ctrl_fd) {
                Ok(fd) => Some(fd),
                Err(_) => return 2,
            }
        } else {
            None
        };
        let (baselines, pidfd) = match recv_worker_request(ctrl_fd) {
            Ok(Some(value)) => value,
            Ok(None) => { if let Some(fd) = ns_fd { close_fd(fd); } return 0; }
            Err(_) => { if let Some(fd) = ns_fd { close_fd(fd); } return 2; }
        };
        let started = Instant::now();
        if let Some(fd) = ns_fd {
            // 非 SuSFS 回退：setns 到助手 init 缓存的隔离 namespace 后再进目标 ns；
            // 用后立即 close(ns_fd)，绝不泄漏到下一轮。
            if unsafe { libc::setns(fd, libc::CLONE_NEWNS) } != 0 {
                close_fd(fd);
                close_fd(pidfd);
                let _ = send_worker_reply(ctrl_fd, 2, 0, 0, started.elapsed().as_micros() as u64, 0);
                continue;
            }
            close_fd(fd);
        }
        let entered = unsafe { libc::setns(pidfd, libc::CLONE_NEWNS) } == 0;
        close_fd(pidfd);
        let (outcome, attempted, succeeded, debugfs_hits) = if entered {
            umount_in_current_namespace(&baselines)
        } else {
            (2, 0, 0, 0)
        };
        // 无条件归位；失败绝不能在目标 namespace 里继续存活。
        if unsafe { libc::setns(orig_mnt_ns, libc::CLONE_NEWNS) } != 0 {
            unsafe { libc::_exit(UMOUNT_WORKER_ORIG_NS_FAILED) };
        }
        let elapsed_us = started.elapsed().as_micros() as u64;
        if send_worker_reply(ctrl_fd, outcome, attempted, succeeded, elapsed_us, debugfs_hits).is_err() {
            return 2;
        }
    }
}

/// 单二进制入口：必须早于 Tokio / logger 初始化。返回 Some(code) 时
/// `main()` 直接退出；返回 None 表示这是普通 zloader 守护进程。
pub fn maybe_run_umount_worker() -> Option<i32> {
    if std::env::args().nth(1).as_deref() != Some(UMOUNT_WORKER_FLAG) {
        return None;
    }
    let ctrl_fd = match std::env::args().nth(2).and_then(|v| v.parse::<i32>().ok()) {
        Some(fd) if fd >= 0 => fd,
        _ => return Some(2),
    };
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::prctl(PR_SET_NAME, b"io-helper\0".as_ptr() as *const c_char, 0, 0, 0);
    }
    let orig_mnt_ns = open_orig_mount_namespace();
    if orig_mnt_ns < 0 {
        close_fd(ctrl_fd);
        return Some(UMOUNT_WORKER_ORIG_NS_FAILED);
    }
    // P0-2：只有本专用卸载 helper 子进程初始化时才 unshare + 缓存隔离 namespace；
    // 主守护进程线程绝不调用 unshare(CLONE_NEWNS)。
    let cached_ns_fd = match crate::ns_cache::cache_mount_namespace() {
        Ok(fd) => fd,
        Err(_) => {
            close_fd(orig_mnt_ns);
            close_fd(ctrl_fd);
            return Some(UMOUNT_WORKER_ORIG_NS_FAILED);
        }
    };
    let ready_sent = if susfs_kernel_umount_available() {
        // SuSFS 内核接管优先：只回 1B ack，不传输/消费缓存 namespace FD。
        let ack = [1u8];
        let n = unsafe { libc::send(ctrl_fd, ack.as_ptr() as *const libc::c_void, 1, libc::MSG_NOSIGNAL) };
        n == 1
    } else {
        crate::ns_cache::send_fd_scm_rights(ctrl_fd, cached_ns_fd).is_ok()
    };
    if !ready_sent {
        close_fd(orig_mnt_ns);
        close_fd(ctrl_fd);
        return Some(UMOUNT_WORKER_ORIG_NS_FAILED);
    }
    let code = serve_umount_worker(ctrl_fd, orig_mnt_ns);
    close_fd(orig_mnt_ns);
    close_fd(ctrl_fd);
    Some(code)
}

fn open_process_pidfd(pid: i32) -> Result<i32> {
    let pidfd = unsafe {
        libc::syscall(SYS_PIDFD_OPEN, pid as libc::c_int, 0 as libc::c_uint)
    } as i32;
    if pidfd < 0 {
        bail!("pidfd_open({pid}) failed: {}", std::io::Error::last_os_error());
    }
    Ok(pidfd)
}

fn recv_worker_reply(sock: i32, timeout: Duration) -> Result<Option<(u32, usize, usize, u64, usize)>> {
    let deadline = Instant::now() + timeout;
    loop {
        let timeout_ms = remaining_millis(deadline);
        if timeout_ms == 0 {
            return Ok(None);
        }
        let mut pfd = libc::pollfd { fd: sock, events: libc::POLLIN, revents: 0 };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            bail!("poll worker reply failed: {err}");
        }
        if rc == 0 {
            return Ok(None);
        }
        let mut buf = [0u8; UMOUNT_WORKER_REPLY_BYTES];
        let n = unsafe { libc::recv(sock, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            bail!("recv worker reply failed: {err}");
        }
        if n == 0 {
            bail!("persistent umount worker disconnected");
        }
        if n as usize != UMOUNT_WORKER_REPLY_BYTES {
            bail!("worker reply size {n} != {UMOUNT_WORKER_REPLY_BYTES}");
        }
        return match decode_worker_reply(&buf) {
            Some(value) => Ok(Some(value)),
            None => bail!("worker reply decode failed"),
        };
    }
}

/// 尝试常驻助手。返回 None 表示传输层失败，调用方必须回退到 fork；
/// 返回 Some 表示拿到了助手的有效语义结果（共享/无目标/进入失败/已卸载）。
fn try_persistent_umount(pid: i32, baselines: &[MountBaseline]) -> Option<(UmountOutcome, u64, usize)> {
    let pidfd = open_process_pidfd(pid).ok()?;
    let slot = worker_slot();
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if !ensure_worker(&mut guard) {
        close_fd(pidfd);
        set_worker_mode(UmountWorkerMode::Fork);
        return None;
    }
    let worker = guard.as_mut()?;
    let started = Instant::now();
    // P0-2：仅当目标未被 SuSFS 接管且需要用户态 namespace 隔离时，才经
    // SCM_RIGHTS 把缓存 ns FD 转发给助手执行 setns；SuSFS 内核路径不传 FD。
    // 发送失败按传输故障回退 fork。
    if !susfs_kernel_umount_available()
        && (worker.cached_ns_fd < 0
            || crate::ns_cache::send_fd_scm_rights(worker.sock, worker.cached_ns_fd).is_err())
    {
        close_fd(pidfd);
        fallback_to_fork(guard);
        return None;
    }
    let sent = send_worker_request(worker.sock, pidfd, baselines);
    close_fd(pidfd);
    if sent.is_err() {
        fallback_to_fork(guard);
        return None;
    }
    let reply = match recv_worker_reply(worker.sock, UMOUNT_TIMEOUT) {
        Ok(Some(value)) => value,
        Ok(None) | Err(_) => {
            fallback_to_fork(guard);
            return None;
        }
    };
    let (outcome_code, attempted, succeeded, elapsed_us, debugfs_hits) = reply;
    let outcome = match outcome_code {
        0 => UmountOutcome::SkippedSharedNamespace,
        1 => UmountOutcome::NothingToUmount,
        2 => UmountOutcome::NamespaceEnterFailed,
        3 => UmountOutcome::Done {
            attempted: attempted.min(UMOUNT_MAX_TARGETS),
            succeeded: succeeded.min(UMOUNT_MAX_TARGETS),
        },
        _ => {
            fallback_to_fork(guard);
            return None;
        }
    };
    let elapsed = if elapsed_us > 0 {
        elapsed_us
    } else {
        started.elapsed().as_micros() as u64
    };
    let debugfs_hits = debugfs_hits.min(succeeded).min(UMOUNT_MAX_TARGETS);
    Some((outcome, elapsed, debugfs_hits))
}

/// 真实执行入口：父进程只用 pidfd_open 拿目标句柄，辅助子进程用
/// `setns(pidfd, CLONE_NEWNS)` 切 namespace 并读自己的 `/proc/self/mountinfo`。
/// 父进程全程不打开任何 `/proc/{target_pid}/...`，避免提前实例化 procfs inode。
pub fn umount_process_mounts(pid: i32, uid: u32) -> Result<UmountReport> {
    if !is_umount_eligible_uid(uid) {
        return Ok(UmountReport::new(
            UmountOutcome::SkippedIneligibleUid, 0, umount_worker_mode(), 0,
        ));
    }
    if pid <= 0 {
        bail!("invalid pid: {pid}");
    }

    let baselines = cached_mount_baselines(pid);
    if baselines.is_empty() {
        return Ok(UmountReport::new(
            UmountOutcome::SkippedSharedNamespace, 0, umount_worker_mode(), 0,
        ));
    }

    if let Some((outcome, elapsed_us, debugfs_hits)) = try_persistent_umount(pid, baselines) {
        return Ok(UmountReport::new(
            outcome, elapsed_us, UmountWorkerMode::Persistent, debugfs_hits,
        ));
    }

    set_worker_mode(UmountWorkerMode::Fork);
    let started = Instant::now();
    let (outcome, debugfs_hits) = fork_umount_process_mounts(pid, baselines)?;
    Ok(UmountReport::new(
        outcome, started.elapsed().as_micros() as u64, UmountWorkerMode::Fork, debugfs_hits,
    ))
}

/// v0.6.3：只做非标 debugfs 隔离卸载的专用入口（app_zygote / isolated_app）。
///
/// 不走普通 App 的 UID 白名单与 `should_umount_uid`，但同样只进入目标进程已
/// 通过 Android Zygote `unshare(CLONE_NEWNS)` + `MS_SLAVE|MS_REC` 私有化的
/// mount namespace；共享 namespace 护栏拒绝时绝不触碰全局挂载。
pub fn umount_nonstd_debugfs_for_process(pid: i32, _uid: u32) -> Result<UmountReport> {
    if pid <= 0 {
        bail!("invalid pid: {pid}");
    }
    let baselines = cached_mount_baselines(pid);
    if baselines.is_empty() {
        return Ok(UmountReport::new(
            UmountOutcome::SkippedSharedNamespace, 0, umount_worker_mode(), 0,
        ));
    }
    let started = Instant::now();
    // v0.6.3-119：冷启动快速通道——`/proc/<pid>/mountinfo` 本身就是目标 mount
    // namespace 的视图；没有 /dev/** debugfs 目标时直接返回，避免高频派生进程
    // 每次都 fork + setns + 读管道，减少冷启动耗时与瞬时子进程数量。
    if let Ok(target_mi) = std::fs::read_to_string(format!("/proc/{pid}/mountinfo")) {
        if select_nonstd_debugfs_targets(&target_mi).is_empty() {
            return Ok(UmountReport::new(
                UmountOutcome::NothingToUmount,
                started.elapsed().as_micros() as u64,
                UmountWorkerMode::Fork,
                0,
            ));
        }
    }
    let (outcome, debugfs_hits) = fork_umount_process_mounts_mode(pid, baselines, true)?;
    Ok(UmountReport::new(
        outcome, started.elapsed().as_micros() as u64, UmountWorkerMode::Fork, debugfs_hits,
    ))
}

/// 解码 fork 卸载子进程退出状态 + 2 字节 `(succeeded, debugfs_hits)` 结果管道。
/// 抽成纯函数便于宿主单测：旧退出码语义保持不变，缺结果字节时 debugfs_hits 保守为 0。
fn decode_fork_exit_status(
    status: i32,
    read_n: isize,
    result: [u8; 2],
    attempted: usize,
) -> (UmountOutcome, usize) {
    if !libc::WIFEXITED(status) {
        return (UmountOutcome::Done { attempted, succeeded: 0 }, 0);
    }
    let code = libc::WEXITSTATUS(status);
    match code {
        0 => (UmountOutcome::NamespaceEnterFailed, 0),
        1 => (UmountOutcome::Done { attempted, succeeded: 0 }, 0),
        exit_code => {
            let succeeded = (exit_code as usize - 1).min(attempted);
            let debugfs_hits = if read_n == 2 {
                (result[1] as usize).min(succeeded)
            } else {
                0
            };
            (UmountOutcome::Done { attempted, succeeded }, debugfs_hits)
        }
    }
}

fn fork_umount_process_mounts(pid: i32, baselines: &[MountBaseline]) -> Result<(UmountOutcome, usize)> {
    fork_umount_process_mounts_mode(pid, baselines, false)
}

/// v0.6.3：统一 fork 隔离卸载入口。
///
/// * `debugfs_only=false`：普通 App 完整路径（安全模块目标 + 非标 debugfs）；
/// * `debugfs_only=true`：app_zygote / isolated_app 仅清理 `/dev/**` debugfs。
///
/// 子进程进入目标进程私有 mount namespace 后执行 `umount2(MNT_DETACH)`；
/// 父进程用 2 字节结果管道读取 `(succeeded, debugfs_hits)`，同时保留旧退出码
/// 语义（0=setns 失败，1=0 成功/跳过，2..=255=成功数+1）。
fn fork_umount_process_mounts_mode(
    pid: i32,
    baselines: &[MountBaseline],
    debugfs_only: bool,
) -> Result<(UmountOutcome, usize)> {
    let pidfd = open_process_pidfd(pid)?;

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
    let (res_read, res_write) = match create_pipe() {
        Ok(v) => v,
        Err(err) => {
            close_fd(mi_read);
            close_fd(mi_write);
            close_fd(cmd_read);
            close_fd(cmd_write);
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
        close_fd(res_read);
        close_fd(res_write);
        close_fd(pidfd);
        bail!("fork failed: {}", std::io::Error::last_os_error());
    }

    if child == 0 {
        // H：严格 async-signal-safe。不能分配、加锁、格式化或写日志。
        close_fd(mi_read);
        close_fd(cmd_write);
        close_fd(res_read);
        let entered = unsafe { libc::setns(pidfd, libc::CLONE_NEWNS) } == 0;
        close_fd(pidfd);
        if !entered {
            close_fd(mi_write);
            close_fd(res_write);
            unsafe { libc::_exit(0) };
        }

        let mi_fd = unsafe { libc::open(c"/proc/self/mountinfo".as_ptr(), libc::O_RDONLY) };
        if mi_fd < 0 {
            close_fd(mi_write);
            close_fd(res_write);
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
                close_fd(res_write);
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
                    close_fd(res_write);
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
                close_fd(res_write);
                unsafe { libc::_exit(1) };
            }
            if n == 0 {
                break;
            }
            total += n as usize;
        }
        close_fd(cmd_read);
        if total == 0 {
            close_fd(res_write);
            unsafe { libc::_exit(1) };
        }

        let mut succeeded = 0usize;
        let mut debugfs_hits = 0usize;
        let mut start = 0usize;
        for i in 0..total {
            if cmd_buf[i] != 0 {
                continue;
            }
            if i > start && cmd_buf[start] == b'/' {
                let ptr = unsafe { cmd_buf.as_ptr().add(start) as *const c_char };
                if unsafe { libc::umount2(ptr, libc::MNT_DETACH) } == 0 {
                    succeeded += 1;
                    let path = &cmd_buf[start..i];
                    // 安全白名单永久拒绝 /dev，因此 /dev/ 前缀只可能是本次
                    // 动态加入的非标 debugfs 挂载点。
                    if path.len() >= 5 && &path[..5] == b"/dev/" {
                        debugfs_hits += 1;
                    }
                }
            }
            start = i + 1;
        }
        let mut result = [0u8; 2];
        result[0] = succeeded.min(254) as u8;
        result[1] = debugfs_hits.min(254) as u8;
        unsafe {
            libc::write(res_write, result.as_ptr() as *const libc::c_void, result.len());
        }
        close_fd(res_write);
        // 0=setns 失败；1=0 成功或跳过；2..=255=成功数+1（上限 254）。
        let code = if succeeded == 0 { 1 } else { (succeeded.min(254) + 1) as i32 };
        unsafe { libc::_exit(code) };
    }

    close_fd(mi_write);
    close_fd(cmd_read);
    close_fd(pidfd);
    close_fd(res_write);

    let mountinfo = match read_mountinfo_pipe(mi_read, deadline) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            close_fd(mi_read);
            close_fd(cmd_write);
            close_fd(res_read);
            let _ = reap_child(child, deadline);
            return Ok((UmountOutcome::Timeout { attempted: 0 }, 0));
        }
        Err(err) => {
            close_fd(mi_read);
            close_fd(cmd_write);
            close_fd(res_read);
            let _ = reap_child(child, deadline);
            return Err(err);
        }
    };
    close_fd(mi_read);

    if mountinfo.is_empty() {
        close_fd(cmd_write);
        close_fd(res_read);
        let _ = reap_child(child, deadline);
        return Ok((UmountOutcome::NamespaceEnterFailed, 0));
    }
    let mountinfo = String::from_utf8_lossy(&mountinfo).into_owned();

    if !mount_namespace_is_private(&mountinfo, baselines) {
        close_fd(cmd_write);
        close_fd(res_read);
        let _ = reap_child(child, deadline);
        return Ok((UmountOutcome::SkippedSharedNamespace, 0));
    }

    let targets = if debugfs_only {
        select_nonstd_debugfs_targets(&mountinfo)
    } else {
        let mut all = select_safe_umount_targets(&mountinfo);
        all.extend(select_nonstd_debugfs_targets(&mountinfo));
        all
    };
    if targets.is_empty() {
        close_fd(cmd_write);
        close_fd(res_read);
        let _ = reap_child(child, deadline);
        return Ok((UmountOutcome::NothingToUmount, 0));
    }

    let (commands, attempted) = encode_umount_commands(&targets);
    if attempted == 0 {
        close_fd(cmd_write);
        close_fd(res_read);
        let _ = reap_child(child, deadline);
        return Ok((UmountOutcome::NothingToUmount, 0));
    }

    let write_result = write_all_fd(cmd_write, &commands);
    close_fd(cmd_write);
    if let Err(err) = write_result {
        close_fd(res_read);
        let _ = reap_child(child, deadline);
        crate::loader::tlog(format!(
            "[{pid}] umount child command pipe closed: {err}"
        ));
        return Ok((UmountOutcome::NamespaceEnterFailed, 0));
    }

    let Some(status) = reap_child(child, deadline) else {
        close_fd(res_read);
        return Ok((UmountOutcome::Timeout { attempted }, 0));
    };
    let mut result = [0u8; 2];
    let read_n = unsafe {
        libc::read(res_read, result.as_mut_ptr() as *mut libc::c_void, result.len())
    };
    close_fd(res_read);
    Ok(decode_fork_exit_status(status, read_n, result, attempted))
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
            assert!(unique.len() == targets.len(), "duplicate output: {targets:?}");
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

    #[test]
    fn worker_request_header_roundtrip_is_exactly_72_bytes() {
        let baselines = [
            MountBaseline { root: 0x1122_3344_5566_7788, data: Some(0x99aa_bbcc_ddee_ff00) },
            MountBaseline { root: 0x0102_0304_0506_0708, data: None },
        ];
        let encoded = encode_worker_request(&baselines).expect("encode");
        assert_eq!(encoded.len(), UMOUNT_WORKER_REQUEST_BYTES);
        let decoded = decode_worker_request(&encoded).expect("decode");
        assert_eq!(decoded, baselines);
        assert_eq!(get_u32_le(&encoded, 4), 2);
        assert_eq!(get_u64_le(&encoded, 8 + 16 + 8), u64::MAX);

        let too_many = [
            MountBaseline { root: 1, data: None }, MountBaseline { root: 2, data: None },
            MountBaseline { root: 3, data: None }, MountBaseline { root: 4, data: None },
            MountBaseline { root: 5, data: None },
        ];
        assert!(encode_worker_request(&too_many).is_err());
        let mut corrupt = encoded;
        corrupt[0] ^= 0xff;
        assert!(decode_worker_request(&corrupt).is_err());
    }

    #[test]
    fn worker_reply_is_fixed_16_bytes_and_clamps_counts() {
        let reply = encode_worker_reply(3, 254, 254, 1234, 7);
        assert_eq!(reply.len(), UMOUNT_WORKER_REPLY_BYTES);
        assert_eq!(decode_worker_reply(&reply), Some((3, 254, 254, 1234, 7)));
        assert_eq!(decode_worker_reply(&reply[..8]), None);
    }

    #[test]
    fn worker_scm_rights_carries_a_real_fd_end_to_end() {
        use std::os::unix::io::IntoRawFd;
        let (parent_sock, child_sock) = create_worker_socketpair().expect("socketpair");
        let baselines = vec![MountBaseline { root: 44, data: Some(45) }];
        let expected = baselines.clone();
        let passed_fd = std::fs::File::open("/dev/null").expect("/dev/null").into_raw_fd();
        let worker = std::thread::spawn(move || {
            let (request, received_fd) = recv_worker_request(child_sock)
                .expect("recv request")
                .expect("not EOF");
            assert_eq!(request, expected);
            assert!(received_fd >= 0);
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::fstat(received_fd, &mut stat) }, 0,
                       "SCM_RIGHTS must deliver a live fd");
            close_fd(received_fd);
            send_worker_reply(child_sock, 3, 1, 1, 77, 1).expect("reply");
            close_fd(child_sock);
        });
        send_worker_request(parent_sock, passed_fd, &baselines).expect("send request");
        close_fd(passed_fd);
        let reply = recv_worker_reply(parent_sock, Duration::from_millis(200))
            .expect("recv reply").expect("reply present");
        assert_eq!(reply, (3, 1, 1, 77, 1));
        worker.join().expect("worker thread");
        close_fd(parent_sock);
    }

    #[test]
    fn worker_timeout_and_disconnect_are_distinct_failures() {
        let (parent_sock, child_sock) = create_worker_socketpair().expect("socketpair");
        let started = Instant::now();
        let timeout = recv_worker_reply(parent_sock, Duration::from_millis(30))
            .expect("poll timeout must be Ok(None)");
        assert!(timeout.is_none());
        assert!(started.elapsed() >= Duration::from_millis(25));
        assert!(started.elapsed() < Duration::from_millis(300));

        close_fd(child_sock);
        let err = recv_worker_reply(parent_sock, Duration::from_millis(50))
            .expect_err("EOF must be an error, never a silent success");
        assert!(format!("{err:#}").contains("disconnected"));
        close_fd(parent_sock);
    }

    #[test]
    fn worker_bad_or_truncated_message_never_returns_a_fake_reply() {
        let (parent_sock, child_sock) = create_worker_socketpair().expect("socketpair");
        let payload = [0u8; 7];
        let rc = unsafe {
            libc::send(child_sock, payload.as_ptr() as *const libc::c_void, payload.len(), 0)
        };
        assert_eq!(rc as usize, payload.len());
        let err = recv_worker_reply(parent_sock, Duration::from_millis(30))
            .expect_err("7-byte reply must be rejected");
        assert!(format!("{err:#}").contains("size"));
        close_fd(parent_sock);
        close_fd(child_sock);
    }

    #[test]
    fn worker_disconnect_fallback_reaps_and_switches_to_fork() {
        let (parent_sock, child_sock) = create_worker_socketpair().expect("socketpair");
        close_fd(child_sock); // 模拟助手异常退出：父端 socket 已断连。
        let child = Command::new("sleep").arg("2").spawn().expect("spawn fake worker");
        let slot = Mutex::new(Some(UmountWorker { sock: parent_sock, child, cached_ns_fd: -1 }));
        {
            let guard = slot.lock().expect("slot");
            fallback_to_fork(guard);
        }
        assert!(slot.lock().expect("slot").is_none(), "损坏助手必须被 take 并回收");
        assert_eq!(umount_worker_mode(), UmountWorkerMode::Fork);
        shutdown_worker();
        shutdown_worker();
        assert_eq!(umount_worker_mode(), UmountWorkerMode::Idle);
    }
}

/// v0.6.0-R2（Bug 3）：预筛优化必须**零语义变化**。
///
/// 这里保留一份优化前的逐行实现作为参照（`select_safe_umount_targets_ref`），
/// 用随机 mountinfo 语料做等价性属性测试。
#[cfg(test)]
mod prefilter_equivalence_tests {
    use super::*;

    /// 优化前实现：不做任何行级预筛。
    fn select_safe_umount_targets_ref(mountinfo: &str) -> Vec<String> {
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
            let super_opts = fields
                .get(sep + 3)
                .map(|s| decode_mountinfo_escapes(s))
                .unwrap_or_default();
            let opts = format!("{mount_opts},{super_opts}");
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
        selected.sort_by(|a, b| {
            let depth = |s: &str| s.bytes().filter(|b| *b == b'/').count();
            depth(b)
                .cmp(&depth(a))
                .then_with(|| b.len().cmp(&a.len()))
                .then_with(|| a.cmp(b))
        });
        selected.dedup();
        selected
    }

    struct Rng(u64);
    impl Rng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            if n == 0 { 0 } else { (self.next_u64() % n as u64) as usize }
        }
    }

    fn line(
        root: &str, mount_point: &str, opts: &str, fstype: &str, source: &str, super_opts: &str,
    ) -> String {
        format!("101 1 0:44 {root} {mount_point} rw,relatime - {fstype} {source} {super_opts}\n")
    }

    #[test]
    fn prop_prefilter_is_equivalent_to_full_scan() {
        let roots = ["/", "/system", "/data", "/data/adb", "/data/adb/modules", "/vendor"];
        let points = [
            "/system", "/system/etc", "/vendor/lib64", "/data/adb", "/data/adb/modules",
            "/data/adb/modules/foo/system/bin", "/debug_ramdisk", "/debug_ramdisk/foo",
            "/mnt/pass_through/0/emulated", "/dev/memcg", "/storage/emulated",
            "/my_product/app", "/data/app/~~abc", "/system_ext/lib",
        ];
        let fstypes = ["overlay", "tmpfs", "ext4", "f2fs", "erofs", "OVERLAY", "TMPFS"];
        let sources = [
            "/dev/block/dm-4", "KSU", "ksu", "APatch", "Magisk", "magic_mount", "overlay",
            "/data/adb/modules", "/data/adb/modules/foo", "none", "zygisknext",
        ];
        let opt_sets = [
            "rw", "rw,lowerdir=/data/adb/modules/foo", "rw,upperdir=/data/adb/zloader/upper",
            "rw,workdir=/debug_ramdisk/work", "rw,LOWERDIR=/data/adb/meta/overlay",
            "rw,lowerdir=/system/etc", "rw,seclabel", "",
        ];

        let mut rng = Rng(0x5EED_0A60_0006);
        for case in 0..600usize {
            let mut sample = String::new();
            for _ in 0..rng.below(18) {
                sample.push_str(&line(
                    roots[rng.below(roots.len())],
                    points[rng.below(points.len())],
                    "rw",
                    fstypes[rng.below(fstypes.len())],
                    sources[rng.below(sources.len())],
                    opt_sets[rng.below(opt_sets.len())],
                ));
            }
            // 掺入畸形行：列数不足 / 缺 "-" / 空行 / 超长路径。
            sample.push_str("101 1 0:44 /system rw\n");
            sample.push_str("garbage line without separator\n");
            sample.push('\n');
            if case % 7 == 0 {
                let long = format!("/system/{}", "a".repeat(200));
                sample.push_str(&line("/", &long, "rw", "overlay", "KSU", "rw,lowerdir=/data/adb/modules/x"));
            }

            let fast = select_safe_umount_targets(&sample);
            let slow = select_safe_umount_targets_ref(&sample);
            assert_eq!(fast, slow, "case {case}: prefilter changed selection\n{sample}");
        }
    }

    /// 真实设备 0 命中场景：整份 mountinfo 都不含模块标记，预筛应直接清空。
    #[test]
    fn plain_device_mountinfo_yields_nothing() {
        let mut sample = String::new();
        for mp in [
            "/", "/system", "/vendor", "/product", "/data", "/cache", "/dev", "/proc", "/sys",
            "/mnt/user/0/emulated", "/storage/emulated", "/apex/com.android.art",
        ] {
            sample.push_str(&line("/", mp, "rw", "ext4", "/dev/block/dm-1", "rw"));
        }
        assert!(select_safe_umount_targets(&sample).is_empty());
        for line in sample.lines() {
            if line.split_whitespace().count() >= 10 {
                assert!(!line_may_hit(line), "普通系统挂载不该通过预筛: {line}");
            }
        }
    }

    #[test]
    fn t1_umount_backend_policy_matrix_never_misclassifies_susfs() {
        use super::{resolve_umount_backend, UmountBackend, UmountBackendPolicy};
        // auto：内核有 SuSFS 且无强制用户态标志 -> susfs
        assert_eq!(resolve_umount_backend(UmountBackendPolicy::Auto, true, false), UmountBackend::Susfs);
        // auto：内核无 SuSFS -> 用户态回退
        assert_eq!(resolve_umount_backend(UmountBackendPolicy::Auto, false, false), UmountBackend::NsCacheFallback);
        // auto：内核有 SuSFS 但强制用户态接管 -> 用户态回退（修复 r2 误判）
        assert_eq!(resolve_umount_backend(UmountBackendPolicy::Auto, true, true), UmountBackend::NsCacheFallback);
        // 显式开关优先
        assert_eq!(resolve_umount_backend(UmountBackendPolicy::ForceNsCache, true, false), UmountBackend::NsCacheFallback);
        assert_eq!(resolve_umount_backend(UmountBackendPolicy::SusfsOnly, false, false), UmountBackend::Susfs);
        assert_eq!(UmountBackend::Susfs.as_str(), "susfs");
        assert_eq!(UmountBackend::NsCacheFallback.as_str(), "ns_cache_fallback");
        assert_eq!(UmountBackendPolicy::parse("AUTO"), Some(UmountBackendPolicy::Auto));
        assert_eq!(UmountBackendPolicy::parse("force_ns_cache"), Some(UmountBackendPolicy::ForceNsCache));
        assert_eq!(UmountBackendPolicy::parse("susfs_only"), Some(UmountBackendPolicy::SusfsOnly));
        assert_eq!(UmountBackendPolicy::parse("bogus"), None);
    }


    #[test]
    fn nonstd_debugfs_targets_filter_reverse_and_skip_standard_debugfs() {
        let mi = "10 1 0:1 / /dev rw - tmpfs tmpfs rw\n\
20 10 0:2 / /dev/abc rw - tmpfs tmpfs rw\n\
21 20 0:3 / /dev/abc/child rw - debugfs debugfs rw\n\
22 20 0:4 / /dev/abc/parent rw - debugfs debugfs rw\n\
23 10 0:5 / /dev/null rw - tmpfs tmpfs rw\n\
24 1 0:6 / /sys/kernel/debug rw - debugfs debugfs rw\n\
25 21 0:7 / /dev/abc/child/nested rw - debugfs debugfs rw\n";
        let got = select_nonstd_debugfs_targets(mi);
        assert_eq!(
            got,
            vec![
                "/dev/abc/child/nested".to_string(),
                "/dev/abc/parent".to_string(),
                "/dev/abc/child".to_string(),
            ]
        );
        assert!(select_safe_umount_targets(mi).iter().all(|p| !p.starts_with("/dev/")));
    }

    #[test]
    fn shared_debugfs_targets_filter_only_shared_dev_debugfs() {
        let mi = "10 1 0:1 / /dev rw shared:100 - tmpfs tmpfs rw\n\
21 20 0:3 / /dev/abc/child rw shared:150 - debugfs debugfs rw\n\
22 20 0:4 / /dev/abc/private rw - debugfs debugfs rw\n\
23 1 0:5 / /sys/kernel/debug rw shared:160 - debugfs debugfs rw\n\
24 10 0:6 / /dev/abc/tmp rw shared:170 - tmpfs tmpfs rw\n\
25 1 0:7 / /data rw shared:200 - ext4 /dev/block/dm-1 rw\n";
        assert_eq!(
            select_shared_nonstd_debugfs_targets(mi),
            vec!["/dev/abc/child".to_string()]
        );
        assert_eq!(detect_nonstd_debugfs_peer_gap(mi), Some((150, 200)));
    }

    #[test]
    fn peer_group_gap_ignores_private_and_tail_debugfs() {
        let tail = "21 20 0:3 / /dev/abc/child rw shared:300 - debugfs debugfs rw\n\
25 1 0:7 / /data rw shared:200 - ext4 /dev/block/dm-1 rw\n";
        assert_eq!(detect_nonstd_debugfs_peer_gap(tail), None);
        assert!(select_shared_nonstd_debugfs_targets(tail).is_empty() == false);
        let private = "21 20 0:3 / /dev/abc/child rw - debugfs debugfs rw\n\
25 1 0:7 / /data rw shared:200 - ext4 /dev/block/dm-1 rw\n";
        assert_eq!(detect_nonstd_debugfs_peer_gap(private), None);
        assert!(select_shared_nonstd_debugfs_targets(private).is_empty());
        let no_debugfs = "25 1 0:7 / /data rw shared:200 - ext4 /dev/block/dm-1 rw\n";
        assert_eq!(detect_nonstd_debugfs_peer_gap(no_debugfs), None);
        assert!(select_shared_nonstd_debugfs_targets(no_debugfs).is_empty());
    }

    #[test]
    fn fork_result_decode_matches_legacy_and_debugfs_semantics() {
        let exit = |code: i32| (code & 0xff) << 8;
        assert_eq!(
            decode_fork_exit_status(exit(0), 2, [0, 0], 3),
            (UmountOutcome::NamespaceEnterFailed, 0)
        );
        assert_eq!(
            decode_fork_exit_status(exit(1), 2, [0, 0], 3),
            (UmountOutcome::Done { attempted: 3, succeeded: 0 }, 0)
        );
        assert_eq!(
            decode_fork_exit_status(exit(3), 2, [2, 1], 5),
            (UmountOutcome::Done { attempted: 5, succeeded: 2 }, 1)
        );
        assert_eq!(
            decode_fork_exit_status(exit(3), 0, [2, 1], 5),
            (UmountOutcome::Done { attempted: 5, succeeded: 2 }, 0)
        );
        assert_eq!(
            decode_fork_exit_status(libc::SIGKILL, 2, [2, 1], 5),
            (UmountOutcome::Done { attempted: 5, succeeded: 0 }, 0)
        );
    }

    #[test]
    fn nonstd_debugfs_rejects_invalid_pid_before_any_pipe_or_fork() {
        assert!(umount_nonstd_debugfs_for_process(0, 0).is_err());
        assert!(umount_nonstd_debugfs_for_process(-1, 0).is_err());
    }
}
