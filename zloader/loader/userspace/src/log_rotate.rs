//! v0.5.9：`zloader --rotate-logs` —— `service.sh` 日志轮转的原生收口。
//!
//! 语义与旧 shell 的 `load_log_policy` + `rotate_log` 完全一致：
//! - `max_kb` 仅接受 `0|128|256|512`，缺失/非法回落 `256`；`0` 表示关闭自动截断；
//! - `keep_backup=1` 先留一份 `.1` 再原地清空；`0` 则原地保留最新 120 行并清 `.1`；
//! - 只有 `size > max` 才轮转（等于阈值不处理），保持原 inode。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const FLAG: &str = "--rotate-logs";
const DEFAULT_VARDIR: &str = "/data/adb/zloader-vector";
/// v0.6.3-119：debug/release 共用同一组保守上限（默认 256 KB，保留最近 120 行），
/// 覆盖 inject.log / companion.log，保持真机日志极低占用。
const DEFAULT_MAX_KB: u64 = 256;
const TAIL_LINES: usize = 120;
const ROTATED_LOGS: &[&str] = &["companion.log", "zloader.out", "inject.log", "seed.log"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogPolicy {
    pub max_kb: u64,
    pub keep_backup: bool,
}

impl Default for LogPolicy {
    fn default() -> Self {
        Self { max_kb: DEFAULT_MAX_KB, keep_backup: false }
    }
}

impl LogPolicy {
    fn parse(text: &str) -> Self {
        let mut p = Self::default();
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim();
            match k.trim() {
                "max_kb" => {
                    if let Ok(n) = v.parse::<u64>() {
                        if matches!(n, 0 | 128 | 256 | 512) {
                            p.max_kb = n;
                        }
                    }
                }
                "keep_backup" => match v {
                    "0" => p.keep_backup = false,
                    "1" => p.keep_backup = true,
                    _ => {}
                },
                _ => {}
            }
        }
        p
    }
}

fn load_policy(vardir: &Path) -> LogPolicy {
    fs::read_to_string(vardir.join("log_policy.conf"))
        .map(|t| LogPolicy::parse(&t))
        .unwrap_or_default()
}

/// 日志主文件与 VARDIR 同级：`/data/adb/zloader-vector` → `/data/adb/zloader-vector.log`。
fn primary_log(vardir: &Path) -> PathBuf {
    let name = vardir.file_name().and_then(|s| s.to_str()).unwrap_or("zloader-vector");
    vardir.with_file_name(format!("{name}.log"))
}

fn tail_lines(path: &Path, keep: usize) -> std::io::Result<Vec<u8>> {
    let data = fs::read(path)?;
    let mut chunks: Vec<&[u8]> = data.split_inclusive(|b| *b == b'\n').collect();
    if chunks.len() > keep {
        chunks.drain(..chunks.len() - keep);
    }
    Ok(chunks.concat())
}

/// 返回是否真的轮转了该文件。
fn rotate_one(path: &Path, policy: LogPolicy) -> std::io::Result<bool> {
    if policy.max_kb == 0 {
        return Ok(false);
    }
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if !meta.is_file() || meta.len() <= policy.max_kb * 1024 {
        return Ok(false);
    }
    if policy.keep_backup {
        let mut backup = path.as_os_str().to_owned();
        backup.push(".1");
        fs::copy(path, Path::new(&backup))?;
        OpenOptions::new().write(true).truncate(true).open(path)?;
    } else {
        let tail = tail_lines(path, TAIL_LINES)?;
        let mut f = OpenOptions::new().write(true).truncate(true).open(path)?;
        f.write_all(&tail)?;
        f.flush()?;
        let mut bak = path.as_os_str().to_owned();
        bak.push(".1");
        let _ = fs::remove_file(Path::new(&bak));
        let mut trim = path.as_os_str().to_owned();
        trim.push(".trim");
        let _ = fs::remove_file(Path::new(&trim));
    }
    Ok(true)
}

pub fn rotate_logs(vardir: &Path) -> std::io::Result<usize> {
    let policy = load_policy(vardir);
    let mut targets = vec![primary_log(vardir)];
    // v0.6.2-114 P1-1：companion.log 高频日志同样纳入轮转与 max_kb 上限。
    for name in ROTATED_LOGS {
        targets.push(vardir.join(name));
    }
    let mut n = 0;
    for p in targets {
        if rotate_one(&p, policy)? {
            n += 1;
        }
    }
    Ok(n)
}

/// `main()` 最前面的分发口。命中 `--rotate-logs` 时返回退出码。
pub fn maybe_run_rotate_logs() -> Option<i32> {
    if std::env::args().nth(1).as_deref() != Some(FLAG) {
        return None;
    }
    let mut vardir = PathBuf::from(DEFAULT_VARDIR);
    let mut it = std::env::args().skip(2);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--vardir" => {
                if let Some(v) = it.next() {
                    vardir = PathBuf::from(v);
                }
            }
            _ => {}
        }
    }
    match rotate_logs(&vardir) {
        Ok(n) => {
            println!("ROTATE_OK|files={n}|vardir={}", vardir.display());
            Some(0)
        }
        Err(e) => {
            eprintln!("ROTATE_FAIL|{e:#}");
            Some(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "zl-rotate-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn policy_defaults_and_rejects_illegal_values() {
        assert_eq!(LogPolicy::parse("max_kb=999\nkeep_backup=7\n"), LogPolicy::default());
        assert_eq!(LogPolicy::parse("max_kb=0\n"), LogPolicy { max_kb: 0, keep_backup: false });
        assert_eq!(LogPolicy::parse("max_kb=512\nkeep_backup=1\n"), LogPolicy { max_kb: 512, keep_backup: true });
    }

    #[test]
    fn max_zero_disables_rotation() {
        let d = tmpdir("zero");
        fs::write(d.join("log_policy.conf"), "max_kb=0\n").unwrap();
        let log = d.join("zloader.out");
        fs::write(&log, vec![b'x'; 4096]).unwrap();
        assert_eq!(rotate_logs(&d).unwrap(), 0);
        assert_eq!(fs::metadata(&log).unwrap().len(), 4096);
    }

    #[test]
    fn keeps_last_120_lines_in_place_and_drops_backup() {
        let d = tmpdir("tail");
        fs::write(d.join("log_policy.conf"), "max_kb=128\nkeep_backup=0\n").unwrap();
        let log = d.join("zloader.out");
        let mut body = String::new();
        let pad = "x".repeat(500);
        for i in 0..300 {
            body.push_str(&format!("line-{i:03}{pad}\n"));
        }
        fs::write(&log, &body).unwrap();
        fs::write(d.join("zloader.out.1"), b"old").unwrap();
        assert_eq!(rotate_logs(&d).unwrap(), 1);
        let out = fs::read_to_string(&log).unwrap();
        assert_eq!(out.lines().count(), 120);
        assert!(out.starts_with("line-180"));
        assert!(out.lines().last().unwrap().starts_with("line-299"));
        assert!(!d.join("zloader.out.1").exists());
        assert!(!d.join("zloader.out.trim").exists());
    }

    #[test]
    fn keep_backup_copies_then_truncates() {
        let d = tmpdir("bak");
        fs::write(d.join("log_policy.conf"), "max_kb=128\nkeep_backup=1\n").unwrap();
        let log = d.join("inject.log");
        let body = "a\n".repeat(100_000);
        fs::write(&log, &body).unwrap();
        assert_eq!(rotate_logs(&d).unwrap(), 1);
        assert_eq!(fs::metadata(&log).unwrap().len(), 0);
        assert_eq!(fs::metadata(d.join("inject.log.1")).unwrap().len() as usize, body.len());
    }

    #[test]
    fn companion_log_is_included_in_rotation_targets() {
        let d = tmpdir("companion");
        fs::write(d.join("log_policy.conf"), "max_kb=128\nkeep_backup=0\n").unwrap();
        let log = d.join("companion.log");
        let mut body = String::new();
        for i in 0..300 {
            body.push_str(&format!("companion-{i:03} {}\n", "x".repeat(500)));
        }
        fs::write(&log, &body).unwrap();
        assert_eq!(rotate_logs(&d).unwrap(), 1);
        let out = fs::read_to_string(&log).unwrap();
        assert_eq!(out.lines().count(), 120);
        assert!(out.starts_with("companion-180"));
    }

    #[test]
    fn inject_and_companion_logs_rotate_under_default_limits() {
        assert_eq!(DEFAULT_MAX_KB, 256);
        assert!(ROTATED_LOGS.contains(&"inject.log"));
        assert!(ROTATED_LOGS.contains(&"companion.log"));
        let d = tmpdir("inject-companion");
        let pad = "x".repeat(1000);
        for name in ["inject.log", "companion.log"] {
            let mut body = String::new();
            for i in 0..300 {
                body.push_str(&format!("{name}-line-{i:03}{pad}\n"));
            }
            fs::write(d.join(name), body).unwrap();
        }
        assert_eq!(rotate_logs(&d).unwrap(), 2);
        for name in ["inject.log", "companion.log"] {
            let size = fs::metadata(d.join(name)).unwrap().len();
            assert!(size <= DEFAULT_MAX_KB * 1024, "{name} rotated size={size}");
            let lines = fs::read_to_string(d.join(name)).unwrap().lines().count();
            assert!(lines <= TAIL_LINES, "{name} kept {lines} lines");
        }
    }
}
