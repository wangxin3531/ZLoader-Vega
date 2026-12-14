// v0.5.9-R5：两通道 PID 隐藏接入。
//
// 本模块只做“登记/写节点/调外部钩子”，不内置任何 LKM/KPM，也不触碰
// `/proc/<pid>/exe`。通道一为 `ZLOADER_HIDE_PID_NODE` 内核节点直写，通道二为
// `<vardir>/hide_pid.sh <pid> <origin>` 外部通用钩子；ZLoader 本体不硬编码探测
// 任何特定第三方 CLI。内核侧是否隐藏 PID 由 ZALDSu 或外部 Root 管理器实现。

use std::fs::{self, Metadata};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PidHideStatus {
    None = 0,
    Node = 1,
    Hook = 2,
    Disabled = 3,
    HookErr = 4,
}

impl PidHideStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Hook => "hook",
            Self::Disabled => "disabled",
            Self::HookErr => "hook_err",
            Self::None => "none",
        }
    }
}

static PID_HIDE_STATUS: AtomicU8 = AtomicU8::new(PidHideStatus::None as u8);

/// 供 `monitor/state.rs` 发布 `pid_hide=` 字段。
pub(crate) fn status_label() -> &'static str {
    match PID_HIDE_STATUS.load(Ordering::Relaxed) {
        1 => PidHideStatus::Node.as_str(),
        2 => PidHideStatus::Hook.as_str(),
        3 => PidHideStatus::Disabled.as_str(),
        4 => PidHideStatus::HookErr.as_str(),
        _ => PidHideStatus::None.as_str(),
    }
}

fn store_status(status: PidHideStatus) {
    PID_HIDE_STATUS.store(status as u8, Ordering::Relaxed);
}

/// 守护启动时调用一次：先自写权威 PID 文件，再做有界、fail-safe 的隐藏登记。
pub(crate) fn on_daemon_start() {
    let vardir = PathBuf::from(crate::monitor::state_dir());
    let pid = std::process::id();

    if let Err(e) = write_authoritative_pid(&vardir, pid) {
        log::warn!("pid_hide: write {}/zloader.pid failed: {e}", vardir.display());
    }

    let status = register_pid_hide(&vardir, pid, crate::monitor::runtime_origin());
    store_status(status);
    match status {
        PidHideStatus::HookErr => log::warn!("pid_hide: explicit hook/node configured but failed; status=hook_err"),
        PidHideStatus::Disabled => log::info!("pid_hide: disabled by disable_pid_hide.flag"),
        PidHideStatus::None => log::debug!("pid_hide: no kernel hide channel detected"),
        other => log::info!("pid_hide: status={}", other.as_str()),
    }
}

/// 原子写入 `<vardir>/zloader.pid`，权限 0600。
fn write_authoritative_pid(vardir: &Path, pid: u32) -> std::io::Result<()> {
    fs::create_dir_all(vardir)?;
    let dst = vardir.join("zloader.pid");
    let tmp = vardir.join(format!(".zloader.pid.{pid}.tmp"));
    let _ = fs::remove_file(&tmp);

    let result = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(format!("{pid}\n").as_bytes())?;
        f.flush()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &dst)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn disable_flag_present(vardir: &Path) -> bool {
    vardir.join("disable_pid_hide.flag").exists()
}

/// 通道一：节点路径必须位于 /proc、/sys 或 /dev，且不允许 `..`。
fn node_path_allowed(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let prefix_ok = s.starts_with("/proc/") || s.starts_with("/sys/") || s.starts_with("/dev/");
    prefix_ok
        && !path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
}

/// 通道一节点：root 属主且无全局写位（不要求普通文件，允许 char device）。
fn node_metadata_allowed(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o002 == 0
}

/// 外部钩子：普通文件、非 symlink、root 属主、无 group/other 写位、属主可执行。
fn hook_metadata_allowed(is_file: bool, is_symlink: bool, uid: u32, mode: u32) -> bool {
    is_file && !is_symlink && uid == 0 && mode & 0o022 == 0 && mode & 0o100 != 0
}

fn hook_metadata_ok(md: &Metadata) -> bool {
    hook_metadata_allowed(
        md.file_type().is_file(),
        md.file_type().is_symlink(),
        md.uid(),
        md.mode(),
    )
}

fn register_pid_hide(vardir: &Path, pid: u32, origin: &str) -> PidHideStatus {
    if disable_flag_present(vardir) {
        return PidHideStatus::Disabled;
    }

    let mut explicit_failure = false;

    // 通道一：ZALDSu / 自定义内核节点直写。
    if let Some(raw) = std::env::var_os("ZLOADER_HIDE_PID_NODE") {
        let node = raw.to_string_lossy();
        let node = node.trim();
        if !node.is_empty() {
            let path = Path::new(node);
            if !node_path_allowed(path) {
                log::warn!("pid_hide: reject unsafe ZLOADER_HIDE_PID_NODE={node}");
                explicit_failure = true;
            } else {
                match fs::symlink_metadata(path) {
                    Ok(md)
                        if !md.file_type().is_symlink()
                            && node_metadata_allowed(md.uid(), md.mode()) =>
                    {
                        let data = format!("{pid}\n");
                        match fs::OpenOptions::new()
                            .write(true)
                            .open(path)
                            .and_then(|mut f| f.write_all(data.as_bytes()))
                        {
                            Ok(()) => return PidHideStatus::Node,
                            Err(e) => {
                                log::warn!("pid_hide: write node {} failed: {e}", path.display());
                                explicit_failure = true;
                            }
                        }
                    }
                    Ok(_) => {
                        log::warn!("pid_hide: node {} failed symlink/owner/mode checks", path.display());
                        explicit_failure = true;
                    }
                    Err(e) => {
                        log::warn!("pid_hide: stat node {} failed: {e}", path.display());
                        explicit_failure = true;
                    }
                }
            }
        }
    }

    // 通道二：ZALDSu 内置方案、外部伴生 KPM/LKM 或其他通用工具提供的 hide_pid.sh。
    let hook = vardir.join("hide_pid.sh");
    match fs::symlink_metadata(&hook) {
        Ok(md) => {
            if !hook_metadata_ok(&md) {
                log::warn!("pid_hide: {} failed symlink/owner/mode checks", hook.display());
                return PidHideStatus::HookErr;
            }
            let shell = if Path::new("/system/bin/sh").exists() {
                "/system/bin/sh"
            } else {
                "/bin/sh"
            };
            let mut cmd = Command::new(shell);
            cmd.arg(&hook)
                .arg(pid.to_string())
                .arg(origin)
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let ok = match cmd.spawn() {
                Ok(mut child) => matches!(
                    wait_with_timeout(&mut child, Duration::from_secs(2)),
                    Some(status) if status.success()
                ),
                Err(_) => false,
            };
            if ok {
                return PidHideStatus::Hook;
            }
            log::warn!("pid_hide: {} failed or timed out", hook.display());
            return PidHideStatus::HookErr;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {}
    }

    if explicit_failure {
        PidHideStatus::HookErr
    } else {
        PidHideStatus::None
    }
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!(
            "zl-pidhide-{}-{tag}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&p).expect("create temp dir");
        p
    }

    #[test]
    fn rejects_unsafe_node_paths() {
        assert!(!node_path_allowed(Path::new("/data/local/tmp/x")));
        assert!(!node_path_allowed(Path::new("/proc/../x")));
        assert!(!node_path_allowed(Path::new("/dev/../proc/x")));
        assert!(node_path_allowed(Path::new("/proc/zaldsu_hide")));
        assert!(node_path_allowed(Path::new("/sys/kernel/zaldsu/hide_pid")));
        assert!(node_path_allowed(Path::new("/dev/zaldsu_ctl")));
    }

    #[test]
    fn rejects_world_or_group_writable_hook() {
        assert!(!hook_metadata_allowed(true, false, 0, 0o777));
        assert!(!hook_metadata_allowed(true, false, 0, 0o775));
        assert!(!hook_metadata_allowed(true, false, 2000, 0o700));
        assert!(hook_metadata_allowed(true, false, 0, 0o700));
        assert!(hook_metadata_allowed(true, false, 0, 0o755));
        assert!(!hook_metadata_allowed(false, false, 0, 0o755));
    }

    #[test]
    fn rejects_symlink_hook() {
        let dir = temp_dir("symlink");
        let target = dir.join("target.sh");
        fs::write(&target, b"#!/system/bin/sh\n").expect("write target");
        let link = dir.join("hide_pid.sh");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let md = fs::symlink_metadata(&link).expect("lstat symlink");
        assert!(!hook_metadata_ok(&md));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn disable_flag_short_circuits() {
        let dir = temp_dir("disable");
        fs::write(dir.join("disable_pid_hide.flag"), b"").expect("write flag");
        assert_eq!(
            register_pid_hide(&dir, 1234, "module"),
            PidHideStatus::Disabled
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn node_metadata_validation() {
        assert!(node_metadata_allowed(0, 0o600));
        assert!(node_metadata_allowed(0, 0o660));
        assert!(node_metadata_allowed(0, 0o640));
        assert!(!node_metadata_allowed(2000, 0o600));
        assert!(!node_metadata_allowed(0, 0o666));
        assert!(!node_metadata_allowed(0, 0o602));
    }

    #[test]
    fn returns_none_without_channels() {
        let dir = temp_dir("nochannels");
        let saved = std::env::var_os("ZLOADER_HIDE_PID_NODE");
        std::env::remove_var("ZLOADER_HIDE_PID_NODE");
        let status = register_pid_hide(&dir, 1234, "module");
        if let Some(v) = saved {
            std::env::set_var("ZLOADER_HIDE_PID_NODE", v);
        }
        assert_eq!(status, PidHideStatus::None);
        let _ = fs::remove_dir_all(dir);
    }
}
