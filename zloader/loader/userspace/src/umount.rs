//! v0.4.7 安全版白名单精准 mount namespace 卸载。
//!
//! 所有判定逻辑保持纯函数，便于宿主机单测；真正进入目标 namespace 的
//! `setns + umount2` 只在 `fork()` 出来的短生命周期子进程中执行，父进程
//! 绝不直接切 namespace。

use std::collections::HashSet;
use std::ffi::{c_char, CString};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use ebpf_common::is_umount_eligible_uid;

const UMOUNT_TIMEOUT: Duration = Duration::from_millis(500);
const UMOUNT_POLL_INTERVAL: Duration = Duration::from_millis(5);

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

const MODULE_SOURCES: &[&str] = &["KSU", "APatch", "magisk"];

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

fn opts_contain_module_marker(opts: &str) -> bool {
    (opts.contains("lowerdir=") || opts.contains("upperdir="))
        && (opts.contains("/data/adb/modules")
            || opts.contains("/data/adb/ksu")
            || opts.contains("/data/adb/ap")
            || opts.contains("/debug_ramdisk"))
}

fn is_module_overlay(fstype: &str, source: &str, opts: &str) -> bool {
    if fstype != "overlay" {
        return false;
    }
    MODULE_SOURCES.contains(&source) || opts_contain_module_marker(opts)
}

fn is_module_tmpfs(mount_point: &str, source: &str, fstype: &str) -> bool {
    if fstype != "tmpfs" {
        return false;
    }
    if is_under(mount_point, "/data/adb") || is_under(mount_point, "/debug_ramdisk") {
        return true;
    }
    MODULE_SOURCES.contains(&source) && vendor_module_subpath(mount_point)
}

fn is_module_bind(root: &str, source: &str) -> bool {
    [root, source].iter().any(|value| {
        value.contains("/adb/modules/")
            || value.contains("/adb/ksu/")
            || value.contains("/adb/ap/")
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

/// 命名空间护栏：目标必须同时满足
/// 1. target/init ns 均可读；2. target != init；3. 父进程不是同一 namespace。
pub fn mount_namespace_is_private(
    target_ns: Option<&str>,
    init_ns: Option<&str>,
    ppid_ns: Option<&str>,
) -> bool {
    let (Some(target), Some(init)) = (target_ns, init_ns) else {
        return false;
    };
    if target == init {
        return false;
    }
    ppid_ns.is_some_and(|ppid| ppid != target)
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

fn read_link_string(path: &str) -> Option<String> {
    std::fs::read_link(path)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

fn read_ppid(pid: i32) -> Option<i32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            return rest.trim().parse::<i32>().ok();
        }
    }
    None
}

/// 真实执行入口：所有内存/文件句柄在 fork 前准备好，子进程只调用
/// async-signal-safe 的 setns/umount2/_exit。
pub fn umount_process_mounts(pid: i32, uid: u32) -> Result<UmountOutcome> {
    if !is_umount_eligible_uid(uid) {
        return Ok(UmountOutcome::SkippedIneligibleUid);
    }
    if pid <= 0 {
        bail!("invalid pid: {pid}");
    }

    let target_ns = read_link_string(&format!("/proc/{pid}/ns/mnt"));
    let init_ns = read_link_string("/proc/1/ns/mnt");
    let ppid_ns = read_ppid(pid)
        .and_then(|ppid| read_link_string(&format!("/proc/{ppid}/ns/mnt")));
    if !mount_namespace_is_private(
        target_ns.as_deref(),
        init_ns.as_deref(),
        ppid_ns.as_deref(),
    ) {
        return Ok(UmountOutcome::SkippedSharedNamespace);
    }

    let mountinfo = std::fs::read_to_string(format!("/proc/{pid}/mountinfo"))
        .with_context(|| format!("read /proc/{pid}/mountinfo failed"))?;
    let targets = select_safe_umount_targets(&mountinfo);
    if targets.is_empty() {
        return Ok(UmountOutcome::NothingToUmount);
    }

    let ns_path = CString::new(format!("/proc/{pid}/ns/mnt"))
        .context("ns path contains NUL")?;
    let ns_fd = unsafe {
        libc::open(
            ns_path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if ns_fd < 0 {
        bail!("open /proc/{pid}/ns/mnt failed: {}", std::io::Error::last_os_error());
    }

    let c_targets: Vec<CString> = targets
        .iter()
        .filter_map(|p| CString::new(p.as_str()).ok())
        .collect();
    if c_targets.is_empty() {
        unsafe { libc::close(ns_fd) };
        return Ok(UmountOutcome::NothingToUmount);
    }
    let ptrs: Vec<*const c_char> = c_targets.iter().map(|c| c.as_ptr()).collect();
    let attempted = ptrs.len();

    let child = unsafe { libc::fork() };
    if child < 0 {
        unsafe { libc::close(ns_fd) };
        bail!("fork failed: {}", std::io::Error::last_os_error());
    }

    if child == 0 {
        // 子进程：不分配、不日志、不加锁，只做 async-signal-safe 调用。
        let setns_ok = unsafe { libc::setns(ns_fd, libc::CLONE_NEWNS) } == 0;
        if !setns_ok {
            unsafe { libc::_exit(0) };
        }
        let mut succeeded = 0usize;
        for ptr in &ptrs {
            if unsafe { libc::umount2(*ptr, libc::MNT_DETACH) } == 0 {
                succeeded += 1;
            }
        }
        // 0=setns 失败；1=setns 成功但 0 个卸载成功；2..=255=成功数+1（上限 254）。
        let code = if succeeded == 0 { 1 } else { (succeeded.min(254) + 1) as i32 };
        unsafe { libc::_exit(code) };
    }

    unsafe { libc::close(ns_fd) };

    let mut status = 0i32;
    let started = Instant::now();
    let mut timed_out = false;
    loop {
        let waited = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
        if waited == child {
            break;
        }
        if waited < 0 {
            bail!("waitpid failed: {}", std::io::Error::last_os_error());
        }
        if started.elapsed() >= UMOUNT_TIMEOUT {
            timed_out = true;
            unsafe {
                libc::kill(child, libc::SIGKILL);
                libc::waitpid(child, &mut status, 0);
            }
            break;
        }
        std::thread::sleep(UMOUNT_POLL_INTERVAL);
    }

    if timed_out {
        return Ok(UmountOutcome::Timeout { attempted });
    }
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
    fn namespace_guard_requires_private_target() {
        assert!(mount_namespace_is_private(
            Some("mnt:[100]"), Some("mnt:[1]"), Some("mnt:[1]")
        ));
        assert!(!mount_namespace_is_private(
            Some("mnt:[1]"), Some("mnt:[1]"), Some("mnt:[1]")
        ));
        assert!(!mount_namespace_is_private(
            Some("mnt:[100]"), Some("mnt:[1]"), Some("mnt:[100]")
        ));
        assert!(!mount_namespace_is_private(None, Some("mnt:[1]"), None));
        assert!(!mount_namespace_is_private(
            Some("mnt:[100]"), Some("mnt:[1]"), None
        ), "ppid 读不到时也必须按共享处理");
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
