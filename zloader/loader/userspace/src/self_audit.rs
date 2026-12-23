//! v0.6.2 F8：`zloader --self-audit` 自审计 JSON。
//!
//! 输出字段固定：version / init_tracer_pid / android_in_umount_scope /
//! sepolicy_active_rules / pass。兼容任务书默认路径、当前仓库真实路径与
//! `ZLOADER_VARDIR` / `ZLOADER_MODDIR` 运行期覆盖路径。

use std::fs;
use std::path::{Path, PathBuf};

pub const AUDIT_VERSION: &str = "v0.6.2-114";

fn read_tracer_pid(status_text: &str) -> i32 {
    status_text
        .lines()
        .find(|l| l.starts_with("TracerPid:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(-1)
}

fn has_android_in_umount(text: &str) -> bool {
    text.lines().any(|l| {
        let t = l.trim();
        t == "android" || t == "uid:1000"
    })
}

fn count_active_sepolicy_rules(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .count()
}

fn default_vardir() -> String {
    std::env::var("ZLOADER_VARDIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "/data/adb/zloader-vector".to_string())
}

pub fn umount_scope_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let vd = default_vardir();
    out.push(Path::new(&vd).join("umount_scope.list"));
    let spec = PathBuf::from("/data/adb/zloader/umount_scope.list");
    if !out.contains(&spec) {
        out.push(spec);
    }
    out
}

pub fn sepolicy_rule_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(md) = std::env::var("ZLOADER_MODDIR") {
        let md = md.trim();
        if !md.is_empty() {
            out.push(Path::new(md).join("sepolicy.rule"));
        }
    }
    for p in [
        "/data/adb/modules/z-loader/sepolicy.rule",
        "/data/adb/modules/zloader_core/sepolicy.rule",
    ] {
        let pb = PathBuf::from(p);
        if !out.contains(&pb) {
            out.push(pb);
        }
    }
    out
}

fn read_ksu_protocol_in(dir: &Path) -> String {
    if let Ok(text) = fs::read_to_string(dir.join("ksu_protocol.state")) {
        for line in text.lines() {
            if let Some(v) = line.trim().strip_prefix("protocol=") {
                if !v.trim().is_empty() {
                    return v.trim().to_string();
                }
            }
        }
    }
    if let Ok(text) = fs::read_to_string(dir.join("runtime_state")) {
        for line in text.lines() {
            if let Some(v) = line.trim().strip_prefix("ksu_protocol=") {
                if !v.trim().is_empty() {
                    return v.trim().to_string();
                }
            }
        }
    }
    "unknown".to_string()
}

/// v0.6.2-r4 P0-3：与守护写入、WebUI 读取统一为 `$ZLOADER_VARDIR` 唯一路径，
/// 依次读取 `ksu_protocol.state` 与 `runtime_state`。
fn read_ksu_protocol() -> String {
    read_ksu_protocol_in(Path::new(&default_vardir()))
}

fn json_escape_simple(v: &str) -> String {
    v.chars().map(|c| match c {
        '"' => "\\\"".to_string(),
        '\\' => "\\\\".to_string(),
        c if (c as u32) < 0x20 => " ".to_string(),
        c => c.to_string(),
    }).collect()
}

fn collect_existing(paths: &[PathBuf]) -> String {
    let mut parts = Vec::new();
    for p in paths {
        if let Ok(text) = fs::read_to_string(p) {
            parts.push(text);
        }
    }
    parts.join("\n")
}

/// 可注入路径的纯测试入口。
#[cfg(test)]
pub fn run_self_audit_with(
    version: &str,
    init_status_text: &str,
    umount_text: &str,
    sepolicy_text: &str,
) -> String {
    run_self_audit_with_protocol(version, init_status_text, umount_text, sepolicy_text, "unknown")
}

#[cfg(test)]
pub fn run_self_audit_with_protocol(
    version: &str,
    init_status_text: &str,
    umount_text: &str,
    sepolicy_text: &str,
    ksu_protocol: &str,
) -> String {
    run_self_audit_with_protocol_and_backend(
        version, init_status_text, umount_text, sepolicy_text, ksu_protocol, "unknown",
    )
}

pub fn run_self_audit_with_protocol_and_backend(
    version: &str,
    init_status_text: &str,
    umount_text: &str,
    sepolicy_text: &str,
    ksu_protocol: &str,
    umount_backend: &str,
) -> String {
    let init_tracer_pid = read_tracer_pid(init_status_text);
    let android_in_umount = has_android_in_umount(umount_text);
    let sepolicy_active_rules = count_active_sepolicy_rules(sepolicy_text);
    let pass = init_tracer_pid == 0 && !android_in_umount && sepolicy_active_rules == 0;
    format!(
        "{{\"version\":\"{}\",\"init_tracer_pid\":{},\"android_in_umount_scope\":{},\"sepolicy_active_rules\":{},\"pass\":{},\"ksu_protocol\":\"{}\",\"umount_backend\":\"{}\"}}",
        json_escape_simple(version), init_tracer_pid, android_in_umount, sepolicy_active_rules, pass,
        json_escape_simple(ksu_protocol), json_escape_simple(umount_backend)
    )
}

/// 运行 `zloader --self-audit` 输出 JSON 审计报告。
pub fn run_self_audit() -> String {
    let init_status = fs::read_to_string("/proc/1/status").unwrap_or_default();
    let umount_text = collect_existing(&umount_scope_candidates());
    let sepolicy_text = collect_existing(&sepolicy_rule_candidates());
    let ksu_protocol = read_ksu_protocol();
    let umount_backend = crate::umount::current_umount_backend_label();
    run_self_audit_with_protocol_and_backend(
        AUDIT_VERSION, &init_status, &umount_text, &sepolicy_text, &ksu_protocol, umount_backend,
    )
}

/// 入口：必须排在 clap / Tokio / logger 之前。
pub fn maybe_run() -> Option<i32> {
    if std::env::args().nth(1).as_deref() != Some("--self-audit") {
        return None;
    }
    println!("{}", run_self_audit());
    Some(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_pass_and_fail_matrix() {
        let ok = run_self_audit_with("v0.6.2-114", "Name:\tinit\nTracerPid:\t0\n", "com.x\n", "# c\n\n");
        assert!(ok.contains("\"init_tracer_pid\":0"), "{ok}");
        assert!(ok.contains("\"android_in_umount_scope\":false"), "{ok}");
        assert!(ok.contains("\"sepolicy_active_rules\":0"), "{ok}");
        assert!(ok.contains("\"pass\":true"), "{ok}");
        assert!(ok.contains("\"version\":\"v0.6.2-114\""), "{ok}");
        assert!(ok.contains("\"umount_backend\":\"unknown\""), "{ok}");

        let traced = run_self_audit_with("v0.6.2-114", "TracerPid:\t4242\n", "", "");
        assert!(traced.contains("\"init_tracer_pid\":4242") && traced.contains("\"pass\":false"), "{traced}");
        let dirty = run_self_audit_with("v0.6.2-114", "TracerPid:\t0\n", "android\n", "");
        assert!(dirty.contains("\"android_in_umount_scope\":true") && dirty.contains("\"pass\":false"), "{dirty}");
        let rule = run_self_audit_with("v0.6.2-114", "TracerPid:\t0\n", "", "#comment\nallow a b:file read;\n");
        assert!(rule.contains("\"sepolicy_active_rules\":1") && rule.contains("\"pass\":false"), "{rule}");
    }

    #[test]
    fn tracer_pid_missing_is_minus_one_and_uid1000_counts_as_android() {
        let j = run_self_audit_with("v0.6.2-114", "", "uid:1000\n", "");
        assert!(j.contains("\"init_tracer_pid\":-1"), "{j}");
        assert!(j.contains("\"android_in_umount_scope\":true"), "{j}");
    }

    #[test]
    fn self_audit_reports_both_umount_backend_labels() {
        let a = run_self_audit_with_protocol_and_backend(
            "v0.6.2-114", "TracerPid:\t0\n", "", "", "ok", "susfs",
        );
        assert!(a.contains("\"umount_backend\":\"susfs\""), "{a}");
        let b = run_self_audit_with_protocol_and_backend(
            "v0.6.2-114", "TracerPid:\t0\n", "", "", "ok", "ns_cache_fallback",
        );
        assert!(b.contains("\"umount_backend\":\"ns_cache_fallback\""), "{b}");
    }

}
