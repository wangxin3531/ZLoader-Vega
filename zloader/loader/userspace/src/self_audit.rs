//! v0.6.3：`zloader --self-audit` 自审计 JSON。
//!
//! 输出字段：version / init_tracer_pid / android_in_umount_scope /
//! sepolicy_active_rules / pass / ksu_protocol / umount_backend /
//! nonstd_debugfs_umount_enabled / modules_loaded / modules_skipped。
//! `version` 按 `v0.6.4-<build>-<sha5>-<debug|release>` 主线格式输出（运行期
//! 优先读取已注入版本号的 module.prop，缺失时回退编译期占位版本）。

use std::fs;
use std::path::{Path, PathBuf};

pub const AUDIT_VERSION: &str = crate::ZL_VERSION;

/// v0.6.5-139 任务B：zloader_core 允许写入的唯一最小 SELinux 白名单规则。
pub(crate) const MINIMAL_EXECMEM_RULE: &str = "allow system_server system_server process execmem";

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

pub(crate) fn count_active_sepolicy_rules(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .count()
}

/// v0.6.5-139：仅允许 0 条（旧包/未落盘）或全部活跃规则均为最小 execmem 白名单。
pub(crate) fn sepolicy_minimal_whitelist_ok(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .all(|l| l == MINIMAL_EXECMEM_RULE)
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

pub(crate) fn sepolicy_rule_candidates() -> Vec<PathBuf> {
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

/// v0.6.3：module_status.state 路径（与 WebUI 读取同一状态文件）。
fn module_status_path() -> PathBuf {
    Path::new(&default_vardir()).join("module_status.state")
}

fn normalize_skip_reason(reason: &str) -> String {
    let t = reason.trim();
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("symbol_missing")
        || lower.contains("zygisk_module_entry")
        || (lower.contains("symbol") && lower.contains("missing"))
    {
        return "symbol_missing".to_string();
    }
    if lower.starts_with("dlopen_err")
        || lower.contains("dlopen")
        || lower.contains("no abi-compatible")
        || lower.contains("elf loader")
    {
        return "dlopen_err".to_string();
    }
    if lower.contains("panic") {
        return "entry_panic".to_string();
    }
    if lower.contains("companion_timeout")
        || (lower.contains("companion") && (lower.contains("timeout") || lower.contains("disconnect")))
    {
        return "companion_timeout".to_string();
    }
    if t.is_empty() {
        return "unknown".to_string();
    }
    // 其它失败原因保留可读前缀，限长避免 JSON 过长。
    t.chars().take(64).collect()
}

/// v0.6.4-123：`module_status.state` 里的结构化事件。
/// 行格式：`@event|<kind>|<id>|<reason>|<detail>`，与模块条目共用同一状态文件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusEvent {
    pub kind: String,
    pub id: String,
    pub reason: String,
    pub detail: String,
}

/// 解析状态文件中的 `@event|` 行（保序去重）。
pub fn parse_status_events(text: &str) -> Vec<StatusEvent> {
    let mut out: Vec<StatusEvent> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("@event|") else { continue };
        let mut parts = rest.splitn(4, '|');
        let (Some(kind), Some(id), Some(reason)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let detail = parts.next().unwrap_or("");
        if kind.trim().is_empty() || reason.trim().is_empty() {
            continue;
        }
        let ev = StatusEvent {
            kind: kind.trim().chars().take(24).collect(),
            id: id.trim().chars().take(48).collect(),
            reason: reason.trim().chars().take(32).collect(),
            detail: detail.trim().chars().take(120).collect(),
        };
        if !out.iter().any(|x| x == &ev) {
            out.push(ev);
        }
    }
    out
}

/// 解析 `module_status.state`（`id|ok|count[|hits=...]` / `id|fail|reason` / `@event|...`）。
/// 返回 (成功加载模块数, 失败/跳过模块列表[(id, 规范原因)] 按 id 排序去重)。
/// v0.6.4-123：`@event|...|comp...|companion_timeout|...` 若对应模块未加载成功，
/// 也会归并进跳过列表，供 self-audit 与 WebUI 使用统一的四种规范原因。
pub fn parse_module_load_summary(text: &str) -> (usize, Vec<(String, String)>) {
    let mut loaded_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut skipped: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("@event|") {
            continue;
        }
        let mut parts = line.splitn(3, '|');
        let Some(id) = parts.next().map(str::trim).filter(|v| !v.is_empty()) else {
            continue;
        };
        let Some(state) = parts.next().map(str::trim) else {
            continue;
        };
        let detail = parts.next().unwrap_or("").trim();
        match state {
            "ok" => {
                loaded_ids.insert(id.to_string());
            }
            "fail" => {
                skipped
                    .entry(id.to_string())
                    .or_insert_with(|| normalize_skip_reason(detail));
            }
            _ => {}
        }
    }
    for ev in parse_status_events(text) {
        if normalize_skip_reason(&ev.reason) == "companion_timeout"
            && !ev.id.is_empty()
            && !loaded_ids.contains(&ev.id)
        {
            skipped.entry(ev.id).or_insert_with(|| "companion_timeout".to_string());
        }
    }
    (loaded_ids.len(), skipped.into_iter().collect())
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
    run_self_audit_with_modules(
        version, init_status_text, umount_text, sepolicy_text, ksu_protocol, umount_backend, "",
    )
}

/// v0.6.3：可注入 module_status.state 文本的纯测试入口。
pub fn run_self_audit_with_modules(
    version: &str,
    init_status_text: &str,
    umount_text: &str,
    sepolicy_text: &str,
    ksu_protocol: &str,
    umount_backend: &str,
    module_status_text: &str,
) -> String {
    let init_tracer_pid = read_tracer_pid(init_status_text);
    let android_in_umount = has_android_in_umount(umount_text);
    let sepolicy_active_rules = count_active_sepolicy_rules(sepolicy_text);
    let sepolicy_whitelist_ok = sepolicy_minimal_whitelist_ok(sepolicy_text);
    let sepolicy_summary = if sepolicy_active_rules == 0 {
        "sepolicy_rules=0 (PASS)".to_string()
    } else if sepolicy_whitelist_ok {
        format!("sepolicy_rules={sepolicy_active_rules} (PASS: minimal whitelist)")
    } else {
        format!("sepolicy_rules={sepolicy_active_rules} (FAIL: only minimal execmem rule permitted)")
    };
    let pass = init_tracer_pid == 0 && !android_in_umount && sepolicy_whitelist_ok;
    let (modules_loaded, skipped) = parse_module_load_summary(module_status_text);
    let status_events = parse_status_events(module_status_text);
    let events_json: Vec<String> = status_events
        .iter()
        .map(|ev| {
            format!(
                "{{\"kind\":\"{}\",\"id\":\"{}\",\"reason\":\"{}\",\"detail\":\"{}\"}}",
                json_escape_simple(&ev.kind),
                json_escape_simple(&ev.id),
                json_escape_simple(&ev.reason),
                json_escape_simple(&ev.detail)
            )
        })
        .collect();
    let skipped_json: Vec<String> = skipped
        .iter()
        .map(|(id, reason)| {
            format!(
                "{{\"id\":\"{}\",\"reason\":\"{}\"}}",
                json_escape_simple(id),
                json_escape_simple(reason)
            )
        })
        .collect();
    format!(
        "{{\"version\":\"{}\",\"init_tracer_pid\":{},\"android_in_umount_scope\":{},\"sepolicy_active_rules\":{},\"sepolicy_summary\":\"{}\",\"pass\":{},\"ksu_protocol\":\"{}\",\"umount_backend\":\"{}\",\"nonstd_debugfs_umount_enabled\":true,\"modules_loaded\":{},\"modules_skipped\":[{}],\"compat_events\":[{}]}}",
        json_escape_simple(version), init_tracer_pid, android_in_umount, sepolicy_active_rules, json_escape_simple(&sepolicy_summary), pass,
        json_escape_simple(ksu_protocol), json_escape_simple(umount_backend),
        modules_loaded, skipped_json.join(","), events_json.join(",")
    )
}

/// 运行 `zloader --self-audit` 输出 JSON 审计报告。
pub fn run_self_audit() -> String {
    let init_status = fs::read_to_string("/proc/1/status").unwrap_or_default();
    let umount_text = collect_existing(&umount_scope_candidates());
    let sepolicy_text = collect_existing(&sepolicy_rule_candidates());
    let ksu_protocol = read_ksu_protocol();
    let umount_backend = crate::umount::current_umount_backend_label();
    // v0.6.4-123：self-audit 现场解析 /proc/1/mountinfo，若仍有 shared debugfs
    // 传播组空洞则补写 peer_group_mid 事件，再统一从状态文件消费。
    if let Ok(mi) = fs::read_to_string("/proc/1/mountinfo") {
        let _ = crate::umount::report_debugfs_peer_gap(&mi);
    }
    let module_status_text = fs::read_to_string(module_status_path()).unwrap_or_default();
    // module.prop 由打包器注入 `v0.6.4-<build>-<sha5>-<debug|release>`；读取不到时
    // 回退编译期 ZL_VERSION 同格式占位串，保证 JSON version 永远符合主线格式。
    let mut version = crate::monitor::runtime_version_label();
    if version.trim().is_empty() {
        version = AUDIT_VERSION.to_string();
    }
    if module_status_text.trim().is_empty() {
        return run_self_audit_with_protocol_and_backend(
            &version, &init_status, &umount_text, &sepolicy_text, &ksu_protocol, umount_backend,
        );
    }
    run_self_audit_with_modules(
        &version, &init_status, &umount_text, &sepolicy_text, &ksu_protocol, umount_backend,
        &module_status_text,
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
        let ok = run_self_audit_with("v0.6.5-139-debug", "Name:\tinit\nTracerPid:\t0\n", "com.x\n", "# c\n\n");
        assert!(ok.contains("\"init_tracer_pid\":0"), "{ok}");
        assert!(ok.contains("\"android_in_umount_scope\":false"), "{ok}");
        assert!(ok.contains("\"sepolicy_active_rules\":0"), "{ok}");
        assert!(ok.contains("\"sepolicy_summary\":\"sepolicy_rules=0 (PASS)\""), "{ok}");
        assert!(ok.contains("\"pass\":true"), "{ok}");
        assert!(ok.contains("\"version\":\"v0.6.5-139-debug\""), "{ok}");
        assert!(ok.contains("\"umount_backend\":\"unknown\""), "{ok}");

        let traced = run_self_audit_with("v0.6.5-139-debug", "TracerPid:\t4242\n", "", "");
        assert!(traced.contains("\"init_tracer_pid\":4242") && traced.contains("\"pass\":false"), "{traced}");
        let dirty = run_self_audit_with("v0.6.5-139-debug", "TracerPid:\t0\n", "android\n", "");
        assert!(dirty.contains("\"android_in_umount_scope\":true") && dirty.contains("\"pass\":false"), "{dirty}");
        let rule = run_self_audit_with("v0.6.5-139-debug", "TracerPid:\t0\n", "", "#comment\nallow a b:file read;\n");
        assert!(rule.contains("\"sepolicy_active_rules\":1") && rule.contains("\"sepolicy_summary\":\"sepolicy_rules=1 (FAIL: only minimal execmem rule permitted)\""), "{rule}");
        assert!(rule.contains("\"pass\":false"), "{rule}");
    }

    #[test]
    fn minimal_execmem_whitelist_passes_and_extra_rule_fails() {
        let allowed = run_self_audit_with(
            "v0.6.5-139-debug", "TracerPid:\t0\n", "",
            "# Required by LSPosed\nallow system_server system_server process execmem\n",
        );
        assert!(allowed.contains("\"sepolicy_active_rules\":1"), "{allowed}");
        assert!(allowed.contains("\"sepolicy_summary\":\"sepolicy_rules=1 (PASS: minimal whitelist)\""), "{allowed}");
        assert!(allowed.contains("\"pass\":true"), "{allowed}");
        let extra = run_self_audit_with(
            "v0.6.5-139-debug", "TracerPid:\t0\n", "",
            "allow system_server system_server process execmem\nallow a b:file read;\n",
        );
        assert!(extra.contains("\"sepolicy_active_rules\":2"), "{extra}");
        assert!(extra.contains("(FAIL: only minimal execmem rule permitted)"), "{extra}");
        assert!(extra.contains("\"pass\":false"), "{extra}");
    }

    #[test]
    fn tracer_pid_missing_is_minus_one_and_uid1000_counts_as_android() {
        let j = run_self_audit_with("v0.6.5-139-debug", "", "uid:1000\n", "");
        assert!(j.contains("\"init_tracer_pid\":-1"), "{j}");
        assert!(j.contains("\"android_in_umount_scope\":true"), "{j}");
    }

    #[test]
    fn self_audit_reports_both_umount_backend_labels() {
        let a = run_self_audit_with_protocol_and_backend(
            "v0.6.5-139-debug", "TracerPid:\t0\n", "", "", "ok", "susfs",
        );
        assert!(a.contains("\"umount_backend\":\"susfs\""), "{a}");
        let b = run_self_audit_with_protocol_and_backend(
            "v0.6.5-139-debug", "TracerPid:\t0\n", "", "", "ok", "ns_cache_fallback",
        );
        assert!(b.contains("\"umount_backend\":\"ns_cache_fallback\""), "{b}");
    }

    #[test]
    fn self_audit_reports_debugfs_and_module_load_summary() {
        let status = "alpha|ok|1\nbeta|fail|symbol_missing: zygisk_module_entry\ngamma|fail|dlopen_err: dlopen failed: no ABI-compatible .so\ndelta|ok|2|hits=3\n";
        let j = run_self_audit_with_modules(
            "v0.6.5-139-debug", "TracerPid:\t0\n", "", "", "ok", "ns_cache_fallback", status,
        );
        assert!(j.contains("\"version\":\"v0.6.5-139-debug\""), "{j}");
        assert!(j.contains("\"nonstd_debugfs_umount_enabled\":true"), "{j}");
        assert!(j.contains("\"modules_loaded\":2"), "{j}");
        assert!(j.contains("{\"id\":\"beta\",\"reason\":\"symbol_missing\"}"), "{j}");
        assert!(j.contains("{\"id\":\"gamma\",\"reason\":\"dlopen_err\"}"), "{j}");
    }

    #[test]
    fn self_audit_consumes_structured_events_and_companion_timeout() {
        let status = "alpha|ok|1\n@event|compat_degrade|beta|companion_timeout|connect_companion\n@event|compat_degrade|linker64|linker_fallback|vendor /vendor/bin/linker64\n";
        let (loaded, skipped) = parse_module_load_summary(status);
        assert_eq!(loaded, 1);
        assert!(skipped.iter().any(|(id, reason)| id == "beta" && reason == "companion_timeout"));
        let j = run_self_audit_with_modules(
            "v0.6.5-139-debug", "TracerPid:\t0\n", "", "", "ok", "susfs", status,
        );
        assert!(j.contains("\"compat_events\":["), "{j}");
        assert!(j.contains("\"reason\":\"companion_timeout\""), "{j}");
        assert!(j.contains("\"reason\":\"linker_fallback\""), "{j}");
        assert!(parse_status_events(status).len() == 2);
    }

    #[test]
    fn self_audit_consumes_peer_group_mid_event() {
        let status = "@event|compat_degrade|debugfs|peer_group_mid|id=150,max=200\n";
        let j = run_self_audit_with_modules(
            "v0.6.5-139-release", "TracerPid:\t0\n", "", "", "ok", "susfs", status,
        );
        assert!(j.contains("\"id\":\"debugfs\""), "{j}");
        assert!(j.contains("\"reason\":\"peer_group_mid\""), "{j}");
        assert!(j.contains("\"detail\":\"id=150,max=200\""), "{j}");
    }

    #[test]
    fn audit_version_is_v063_mainline() {
        assert!(AUDIT_VERSION.starts_with("v0.6.5-139-"), "{}", AUDIT_VERSION);
        assert!(AUDIT_VERSION.ends_with("-debug") || AUDIT_VERSION.ends_with("-release"));
    }

}
