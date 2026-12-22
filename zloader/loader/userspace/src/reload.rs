//! v0.5.8：`zloader --reload --soft` —— WebUI 热重载的原生实现。
//!
//! 旧 `reload_zloader.sh --soft` 每次都要起一个 `sh`、source 整个
//! `common_lib.sh`、迁 cgroup、建锁目录、`pidof`/`readlink`，最后才
//! `kill -USR1`。WebUI 有 6 处高频入口走它，光进程启动就够肉眼可见。
//!
//! 这里只做 soft 分支：定位守护 PID → 发 `SIGUSR1`，全程零 shell、零锁。
//! 硬重启 / 冷启动仍由 shell 负责，脚本在二进制缺失或异常时原样回退。

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

const RELOAD_FLAG: &str = "--reload";
/// 常驻守护绝不会带的短命子命令标记。
const TRANSIENT_FLAGS: &[&str] = &["--stage", "--diag", "--reload", "--umount-worker"];

#[derive(Debug)]
pub struct ReloadOptions {
    pub vardir: PathBuf,
    pub moddir: PathBuf,
    pub proc_root: PathBuf,
}

impl Default for ReloadOptions {
    fn default() -> Self {
        Self {
            vardir: PathBuf::from("/data/adb/zloader-vector"),
            moddir: PathBuf::from("/data/adb/modules/zloader_core"),
            proc_root: PathBuf::from("/proc"),
        }
    }
}

/// 一个候选守护进程的只读快照，拆出来是为了能单测匹配逻辑。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub pid: u32,
    pub exe: String,
    pub cmdline: String,
    pub uid: u32,
}

pub fn maybe_run_reload() -> Option<i32> {
    if std::env::args().nth(1).as_deref() != Some(RELOAD_FLAG) {
        return None;
    }
    let opts = match parse_args(std::env::args().skip(2)) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("RELOAD_FAIL|{e}");
            return Some(2);
        }
    };
    Some(run_reload(&opts))
}

fn parse_args<I: Iterator<Item = String>>(mut it: I) -> Result<ReloadOptions> {
    let mut o = ReloadOptions::default();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--soft" => {}
            "--vardir" => o.vardir = PathBuf::from(it.next().ok_or_else(|| anyhow::anyhow!("--vardir 缺值"))?),
            "--moddir" => o.moddir = PathBuf::from(it.next().ok_or_else(|| anyhow::anyhow!("--moddir 缺值"))?),
            "--proc-root" => o.proc_root = PathBuf::from(it.next().ok_or_else(|| anyhow::anyhow!("--proc-root 缺值"))?),
            other => bail!("未知参数 {other}"),
        }
    }
    Ok(o)
}

/// 进程退出码与 stdout 契约：`DISABLED` / `SOFT_RELOAD <pid>` / `SOFT_RELOAD_FAILED <pid>` / `NOT_RUNNING`。
pub fn run_reload(o: &ReloadOptions) -> i32 {
    if o.moddir.join("disable").exists() {
        println!("DISABLED");
        return 0;
    }
    if let Err(code) = crate::integrity::pre_reload_check(&o.moddir, &o.vardir) {
        println!("SOFT_RELOAD_FAILED_INTEGRITY {code}");
        return code;
    }
    let me = std::process::id();
    let pid = from_pid_file(o, me).or_else(|| {
        let cands = scan_candidates(&o.proc_root);
        choose_pid(&cands, me)
    });
    let Some(pid) = pid else {
        println!("NOT_RUNNING");
        return 1;
    };
    if unsafe { libc::kill(pid as i32, libc::SIGUSR1) } == 0 {
        println!("SOFT_RELOAD {pid}");
        0
    } else {
        println!("SOFT_RELOAD_FAILED {pid}");
        1
    }
}

fn from_pid_file(o: &ReloadOptions, me: u32) -> Option<u32> {
    let text = fs::read_to_string(o.vardir.join("zloader.pid")).ok()?;
    let pid: u32 = text.trim().parse().ok()?;
    if pid <= 1 || pid == me {
        return None;
    }
    let dir = o.proc_root.join(pid.to_string());
    if !dir.is_dir() {
        return None;
    }
    if unsafe { libc::kill(pid as i32, 0) } != 0 {
        return None;
    }
    let exe = fs::read_link(dir.join("exe")).ok()?;
    let exe = exe.to_string_lossy();
    exe.ends_with("/zloader").then_some(pid)
}

fn scan_candidates(proc_root: &Path) -> Vec<Candidate> {
    let Ok(rd) = fs::read_dir(proc_root) else { return Vec::new() };
    let mut out = Vec::new();
    for ent in rd.filter_map(|e| e.ok()) {
        let name = ent.file_name();
        let Some(name) = name.to_str() else { continue };
        let Ok(pid) = name.parse::<u32>() else { continue };
        let dir = ent.path();
        let Ok(exe) = fs::read_link(dir.join("exe")) else { continue };
        let exe = exe.to_string_lossy().to_string();
        let cmdline = fs::read(dir.join("cmdline"))
            .map(|b| String::from_utf8_lossy(&b).replace('\0', " "))
            .unwrap_or_default();
        let uid = fs::metadata(&dir).map(|m| m.uid()).unwrap_or(u32::MAX);
        out.push(Candidate { pid, exe, cmdline, uid });
    }
    out.sort_by_key(|c| c.pid);
    out
}

/// 排除自身与短命子命令；只认 `uid==0` 且 exe 以 `/zloader` 结尾的常驻进程。
pub fn choose_pid(cands: &[Candidate], me: u32) -> Option<u32> {
    cands
        .iter()
        .find(|c| {
            c.pid != me
                && c.uid == 0
                && c.exe.ends_with("/zloader")
                && !TRANSIENT_FLAGS.iter().any(|f| c.cmdline.contains(f))
        })
        .map(|c| c.pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempRoot(PathBuf);
    impl TempRoot {
        fn new(tag: &str) -> Self {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "zl-reload-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path { &self.0 }
    }
    impl Drop for TempRoot {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn reload_reports_disabled_before_anything_else() {
        let root = TempRoot::new("disabled");
        let o = ReloadOptions {
            vardir: root.path().join("var"),
            moddir: root.path().join("mod"),
            proc_root: root.path().join("proc"),
        };
        fs::create_dir_all(&o.moddir).unwrap();
        fs::write(o.moddir.join("disable"), b"").unwrap();
        assert_eq!(run_reload(&o), 0);
    }

    #[test]
    fn reload_returns_not_running_without_daemon() {
        let root = TempRoot::new("none");
        let o = ReloadOptions {
            vardir: root.path().join("var"),
            moddir: root.path().join("mod"),
            proc_root: root.path().join("proc"),
        };
        crate::integrity::fixture_valid_module(&o.moddir, &o.vardir);
        fs::create_dir_all(&o.proc_root).unwrap();
        fs::write(o.vardir.join("zloader.pid"), b"1\n").unwrap();
        assert_eq!(run_reload(&o), 1);
    }

    #[test]
    fn reload_candidate_filter_excludes_self_and_short_lived() {
        let me = 4242;
        let cands = vec![
            Candidate { pid: me, exe: "/data/adb/modules/zloader_core/bin/zloader".into(), cmdline: "zloader /dev/...".into(), uid: 0 },
            Candidate { pid: 100, exe: "/data/adb/modules/zloader_core/bin/zloader".into(), cmdline: "zloader --stage --vardir /x".into(), uid: 0 },
            Candidate { pid: 101, exe: "/data/adb/modules/zloader_core/bin/zloader".into(), cmdline: "zloader --umount-worker".into(), uid: 0 },
            Candidate { pid: 102, exe: "/system/bin/other".into(), cmdline: "other".into(), uid: 0 },
            Candidate { pid: 103, exe: "/data/adb/modules/zloader_core/bin/zloader".into(), cmdline: "zloader /dev/zloader-lsposed/liblsposed_loader.so".into(), uid: 2000 },
            Candidate { pid: 104, exe: "/data/adb/modules/zloader_core/bin/zloader".into(), cmdline: "zloader /dev/zloader-lsposed/liblsposed_loader.so".into(), uid: 0 },
        ];
        assert_eq!(choose_pid(&cands, me), Some(104));
    }
}
