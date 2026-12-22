//! v0.6.1 完整性守护：启动入口、开机完成后延迟复核、reload 前与后台周期巡检。
//!
//! 保护范围严格为模块目录内 20 个常驻只读静态载荷；跳过运行期可变白名单：
//! `customize.sh`、`verify.sha256`、`verify.meta.sha256`、`module.prop`、
//! `.module.prop.tmp`、`config/allow.list`、`config/scopes/*`、`disable`、`remove`、
//! `update`、`skip_mount`。`customize.sh` 由刷入期 `verify.meta.sha256` 保护，
//! Root 管理器通常会在安装后自动删除它。
//! 绝不扫描 `$VARDIR` 下的作用域/日志；错误码与标记不包含任何敏感路径。

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

pub const EXPECTED_PROTECTED: usize = 20;
pub const FUSE_EXIT_CODE: i32 = 88;
pub const FUSE_REASON: &str = "integrity_fuse_tripped";
pub const BOOT_WAIT_MAX_SECS: u64 = 180;
pub const BOOT_DELAY_SECS: u64 = 20;
pub const PERIODIC_INTERVAL_SECS: u64 = 20 * 60;

pub const E_MANIFEST_MISSING: &str = "manifest_missing";
pub const E_MANIFEST_INVALID: &str = "manifest_invalid";
pub const E_HASH_MISMATCH: &str = "protected_hash_mismatch";
pub const E_COUNT_MISMATCH: &str = "protected_count_mismatch";
pub const E_IO: &str = "integrity_io_error";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityError {
    pub code: &'static str,
}

impl IntegrityError {
    fn new(code: &'static str) -> Self {
        Self { code }
    }
    pub fn code(&self) -> &'static str {
        self.code
    }
}

impl std::fmt::Display for IntegrityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}

pub fn effective_moddir() -> PathBuf {
    std::env::var("ZLOADER_MODDIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/data/adb/modules/zloader_core"))
}

pub fn effective_vardir() -> PathBuf {
    std::env::var("ZLOADER_VARDIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/data/adb/zloader-vector"))
}

/// 运行期可变/安装器白名单，与打包器、customize.sh 三端同源。
pub fn is_variable_path(rel: &str) -> bool {
    if rel.starts_with("config/scopes/") {
        return true;
    }
    matches!(
        rel,
        "customize.sh"
            | "verify.sha256"
            | "verify.meta.sha256"
            | "module.prop"
            | ".module.prop.tmp"
            | "config/allow.list"
            | "disable"
            | "remove"
            | "update"
            | "skip_mount"
    )
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    format!("{:x}", h.finalize())
}

fn blind_hash(salt: &str, rel: &str, data: &[u8]) -> String {
    let raw = sha256_hex(data);
    sha256_hex(format!("{salt}:{rel}:{raw}\n").as_bytes())
}

fn parse_blinded_manifest(text: &str) -> Result<(String, HashSet<String>), IntegrityError> {
    if text.contains('\r') {
        return Err(IntegrityError::new(E_MANIFEST_INVALID));
    }
    let body = text.strip_suffix('\n').ok_or_else(|| IntegrityError::new(E_MANIFEST_INVALID))?;
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.len() != EXPECTED_PROTECTED + 1 {
        return Err(IntegrityError::new(E_MANIFEST_INVALID));
    }
    let salt = lines[0]
        .strip_prefix("# salt:")
        .ok_or_else(|| IntegrityError::new(E_MANIFEST_INVALID))?;
    if salt.len() != 32 || !salt.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err(IntegrityError::new(E_MANIFEST_INVALID));
    }
    let mut rows = HashSet::with_capacity(EXPECTED_PROTECTED);
    for ln in lines.iter().skip(1) {
        if ln.len() != 64 || !ln.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return Err(IntegrityError::new(E_MANIFEST_INVALID));
        }
        if ln.contains('/') || ln.contains(' ') || !rows.insert((*ln).to_string()) {
            return Err(IntegrityError::new(E_MANIFEST_INVALID));
        }
    }
    Ok((salt.to_string(), rows))
}

fn collect_regular_files(root: &Path, rel_prefix: &str, out: &mut Vec<(String, PathBuf)>) -> Result<(), IntegrityError> {
    let rd = fs::read_dir(root).map_err(|_| IntegrityError::new(E_IO))?;
    for ent in rd {
        let ent = ent.map_err(|_| IntegrityError::new(E_IO))?;
        let path = ent.path();
        let meta = fs::symlink_metadata(&path).map_err(|_| IntegrityError::new(E_IO))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        let rel = if rel_prefix.is_empty() { name } else { format!("{rel_prefix}/{name}") };
        if ft.is_dir() {
            collect_regular_files(&path, &rel, out)?;
        } else if ft.is_file() {
            out.push((rel, path));
        }
    }
    Ok(())
}

/// 核对 `$MODDIR` 全部普通文件：受保护静态载荷必须与盲化清单逐条匹配且恰好 20 项；
/// 任何篡改、删除、新增未授权文件、缺失/坏 salt 都返回错误码（不含路径）。
pub fn verify_module_dir(moddir: &Path, _vardir: &Path) -> Result<usize, IntegrityError> {
    let manifest = fs::read_to_string(moddir.join("verify.sha256"))
        .map_err(|_| IntegrityError::new(E_MANIFEST_MISSING))?;
    let (salt, rows) = parse_blinded_manifest(&manifest)?;

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    collect_regular_files(moddir, "", &mut files)?;
    let mut matched: HashSet<String> = HashSet::new();
    let mut checked = 0usize;
    for (rel, path) in files {
        if is_variable_path(&rel) {
            continue;
        }
        let data = fs::read(&path).map_err(|_| IntegrityError::new(E_IO))?;
        let blind = blind_hash(&salt, &rel, &data);
        if !rows.contains(&blind) {
            return Err(IntegrityError::new(E_HASH_MISMATCH));
        }
        if !matched.insert(blind) {
            return Err(IntegrityError::new(E_HASH_MISMATCH));
        }
        checked += 1;
    }
    if checked != EXPECTED_PROTECTED || matched.len() != rows.len() {
        return Err(IntegrityError::new(E_COUNT_MISMATCH));
    }
    Ok(checked)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn atomic_create_disable(moddir: &Path) {
    let path = moddir.join("disable");
    match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(_) => {
            // 极端情况下（旧文件/权限竞态）退化为普通创建，仍保证目标文件存在。
            let _ = OpenOptions::new().create(true).write(true).open(&path);
        }
    }
}

/// 熔断落盘：`$VARDIR/integrity.tripped`、`$VARDIR/boot_guard.tripped` 与
/// `$MODDIR/disable`（原子 create_new），仅记录时间戳/阶段/错误码，不泄露路径。
pub fn trip_fuse(moddir: &Path, vardir: &Path, stage: &str, code: &str) {
    let _ = fs::create_dir_all(vardir);
    let body = format!("timestamp={}\nstage={}\nerror_code={}\n", now_secs(), stage, code);
    let _ = fs::write(vardir.join("integrity.tripped"), &body);
    let _ = fs::write(vardir.join("boot_guard.tripped"), &body);
    atomic_create_disable(moddir);
}

/// 触发熔断：落盘标记 + 写 `zloader.out`/`zloader.exit` 后以退出码 88 退出。
pub fn fuse_and_exit(stage: &str, code: &str) -> ! {
    let moddir = effective_moddir();
    let vardir = effective_vardir();
    trip_fuse(&moddir, &vardir, stage, code);
    crate::log_exit(FUSE_EXIT_CODE, FUSE_REASON);
    std::process::exit(FUSE_EXIT_CODE);
}

/// 同步核对并在失败时熔断退出（守护内 reload 前等热路径使用）。
pub fn check_or_fuse(stage: &str) {
    let moddir = effective_moddir();
    let vardir = effective_vardir();
    if let Err(e) = verify_module_dir(&moddir, &vardir) {
        fuse_and_exit(stage, e.code());
    }
}

/// reload 前核对：失败则熔断落盘并记录退出原因，返回 Err(88) 交由子命令退出。
pub fn pre_reload_check(moddir: &Path, vardir: &Path) -> Result<(), i32> {
    match verify_module_dir(moddir, vardir) {
        Ok(_) => Ok(()),
        Err(e) => {
            trip_fuse(moddir, vardir, "pre_reload", e.code());
            crate::log_exit(FUSE_EXIT_CODE, FUSE_REASON);
            Err(FUSE_EXIT_CODE)
        }
    }
}

fn boot_completed() -> bool {
    if std::env::var("ZLOADER_BOOT_COMPLETED").ok().as_deref() == Some("1") {
        return true;
    }
    common::properties::getprop("sys.boot_completed").trim() == "1"
}

/// 后台守护线程：等待开机完成（最长 180s 兜底），延迟 20s 复核一次，
/// 此后每 20 分钟巡检一次。任何一次失败立即熔断并退出进程。
pub fn spawn_guard(moddir: PathBuf, vardir: PathBuf) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("zl-integrity".to_string())
        .stack_size(128 * 1024)
        .spawn(move || {
            let mut waited = 0u64;
            while !boot_completed() && waited < BOOT_WAIT_MAX_SECS {
                std::thread::sleep(Duration::from_secs(1));
                waited += 1;
            }
            std::thread::sleep(Duration::from_secs(BOOT_DELAY_SECS));
            if let Err(e) = verify_module_dir(&moddir, &vardir) {
                trip_fuse(&moddir, &vardir, "boot_complete", e.code());
                crate::log_exit(FUSE_EXIT_CODE, FUSE_REASON);
                std::process::exit(FUSE_EXIT_CODE);
            }
            loop {
                std::thread::sleep(Duration::from_secs(PERIODIC_INTERVAL_SECS));
                if let Err(e) = verify_module_dir(&moddir, &vardir) {
                    trip_fuse(&moddir, &vardir, "periodic", e.code());
                    crate::log_exit(FUSE_EXIT_CODE, FUSE_REASON);
                    std::process::exit(FUSE_EXIT_CODE);
                }
            }
        })
        .expect("spawn integrity guard thread")
}

#[cfg(test)]
pub(crate) fn fixture_valid_module(moddir: &Path, vardir: &Path) {
    let _ = fs::remove_dir_all(moddir);
    fs::create_dir_all(moddir.join("config")).unwrap();
    fs::create_dir_all(moddir.join("bin")).unwrap();
    fs::create_dir_all(vardir).unwrap();
    fs::write(moddir.join("module.prop"), b"id=zloader_core\nversion=old\n").unwrap();
    fs::write(moddir.join("config/allow.list"), b"com.example.allow\n").unwrap();
    let mut items: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..EXPECTED_PROTECTED {
        let rel = if i == 0 {
            "bin/zloader".to_string()
        } else if i == 1 {
            "lib/liblsposed_loader.so".to_string()
        } else if i == 2 {
            "config/zygiskd.compat".to_string()
        } else {
            format!("payload/file-{i:02}.dat")
        };
        let data = format!("fixture-payload-{i:02}\n").into_bytes();
        if let Some(parent) = moddir.join(&rel).parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(moddir.join(&rel), &data).unwrap();
        items.push((rel, data));
    }
    let salt = "00112233445566778899aabbccddeeff";
    let mut out = format!("# salt:{salt}\n");
    for (rel, data) in items.iter().rev() {
        out.push_str(&blind_hash(salt, rel, data));
        out.push('\n');
    }
    fs::write(moddir.join("verify.sha256"), out).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn tmp(tag: &str) -> (PathBuf, PathBuf) {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "zl_integrity_{}_{}_{}_{}",
            tag,
            std::process::id(),
            n,
            now_secs()
        ));
        let _ = fs::remove_dir_all(&base);
        (base.join("mod"), base.join("var"))
    }

    #[test]
    fn valid_20_and_variable_whitelist_not_fused() {
        assert_eq!(EXPECTED_PROTECTED, 20);
        let (moddir, vardir) = tmp("valid");
        fixture_valid_module(&moddir, &vardir);
        // 缺省无 customize.sh（模拟 KSU/SukiSU/Magisk 安装后删除）仍通过校验。
        assert!(!moddir.join("customize.sh").exists());
        assert_eq!(verify_module_dir(&moddir, &vardir), Ok(EXPECTED_PROTECTED));
        // 改 module.prop / allow.list、创建 .module.prop.tmp 与运行期标记都不误熔断。
        fs::write(moddir.join("module.prop"), b"id=zloader_core\nversion=edited\n").unwrap();
        fs::write(moddir.join("config/allow.list"), b"com.example.changed\n").unwrap();
        fs::write(moddir.join(".module.prop.tmp"), b"tmp\n").unwrap();
        fs::write(moddir.join("update"), b"").unwrap();
        fs::write(moddir.join("skip_mount"), b"").unwrap();
        fs::create_dir_all(moddir.join("config/scopes")).unwrap();
        fs::write(moddir.join("config/scopes/hma_oss_zygisk.list"), b"com.example.app\n").unwrap();
        fs::write(moddir.join("config/scopes/oh_my_keymint.list"), b"com.example.km\n").unwrap();
        // 某些管理器保留或用户手动补回 customize.sh 时同样不误熔断。
        fs::write(moddir.join("customize.sh"), b"#!/sbin/sh\n# kept by manager\n").unwrap();
        assert_eq!(verify_module_dir(&moddir, &vardir), Ok(EXPECTED_PROTECTED));
        // $VARDIR 变化完全不影响核对（绝不扫描 vardir）。
        fs::write(vardir.join("zloader.out"), b"log\n").unwrap();
        fs::write(vardir.join("allow.list"), b"scope\n").unwrap();
        assert_eq!(verify_module_dir(&moddir, &vardir), Ok(EXPECTED_PROTECTED));
        let _ = fs::remove_dir_all(moddir.parent().unwrap());
    }

    #[test]
    fn tampered_protected_file_trips_fuse_and_writes_markers() {
        let (moddir, vardir) = tmp("tamper");
        fixture_valid_module(&moddir, &vardir);
        fs::write(moddir.join("config/zygiskd.compat"), b"tampered\n").unwrap();
        let err = verify_module_dir(&moddir, &vardir).unwrap_err();
        assert_eq!(err.code(), E_HASH_MISMATCH);
        trip_fuse(&moddir, &vardir, "startup", err.code());
        assert!(moddir.join("disable").is_file());
        let tripped = fs::read_to_string(vardir.join("integrity.tripped")).unwrap();
        let boot = fs::read_to_string(vardir.join("boot_guard.tripped")).unwrap();
        assert!(tripped.contains("timestamp="));
        assert!(tripped.contains("stage=startup"));
        assert!(tripped.contains("error_code=protected_hash_mismatch"));
        assert_eq!(tripped, boot);
        assert!(!tripped.contains("zygiskd.compat"));
        assert!(!tripped.contains('/'));
        let _ = fs::remove_dir_all(moddir.parent().unwrap());
    }

    #[test]
    fn deleted_or_added_protected_file_detected() {
        let (moddir, vardir) = tmp("addel");
        fixture_valid_module(&moddir, &vardir);
        fs::write(moddir.join("extra-unauthorized.bin"), b"x").unwrap();
        assert_eq!(verify_module_dir(&moddir, &vardir).unwrap_err().code(), E_HASH_MISMATCH);
        fs::remove_file(moddir.join("extra-unauthorized.bin")).unwrap();
        fs::remove_file(moddir.join("payload/file-03.dat")).unwrap();
        assert_eq!(verify_module_dir(&moddir, &vardir).unwrap_err().code(), E_COUNT_MISMATCH);
        let _ = fs::remove_dir_all(moddir.parent().unwrap());
    }

    #[test]
    fn missing_or_bad_salt_manifest_detected() {
        let (moddir, vardir) = tmp("manifest");
        fixture_valid_module(&moddir, &vardir);
        let original = fs::read_to_string(moddir.join("verify.sha256")).unwrap();
        fs::remove_file(moddir.join("verify.sha256")).unwrap();
        assert_eq!(verify_module_dir(&moddir, &vardir).unwrap_err().code(), E_MANIFEST_MISSING);
        fs::write(moddir.join("verify.sha256"), original.replacen("# salt:00", "# salt:gg", 1)).unwrap();
        assert_eq!(verify_module_dir(&moddir, &vardir).unwrap_err().code(), E_MANIFEST_INVALID);
        fs::write(moddir.join("verify.sha256"), original.replacen("00112233", "0011223", 1)).unwrap();
        assert_eq!(verify_module_dir(&moddir, &vardir).unwrap_err().code(), E_MANIFEST_INVALID);
        let _ = fs::remove_dir_all(moddir.parent().unwrap());
    }

    #[test]
    fn fuse_exit_code_and_interval_bounds() {
        assert_eq!(FUSE_EXIT_CODE, 88);
        assert!((15..=30).contains(&BOOT_DELAY_SECS));
        let minutes = PERIODIC_INTERVAL_SECS / 60;
        assert!((15..=30).contains(&minutes));
        assert_eq!(BOOT_WAIT_MAX_SECS, 180);
    }
}
