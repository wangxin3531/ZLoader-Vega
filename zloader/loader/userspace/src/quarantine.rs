//! v0.5.2：第三方 Zygisk 模块的轻量内存隔离。
//!
//! 只在 zloader 守护进程内保存，不落盘；SIGUSR1 由 monitor 清零。隔离对象是
//! `(module_id, uid)`：同一个模块在某个 App/UID 连续失败 3 次后，只停止对
//! 该 UID 注入，不影响同模块的其他 UID。`LSPosed` / `Vector-ZD` 等核心框架
//! 永远不进入隔离名单，只单独记账。

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::{Mutex, OnceLock};

pub(crate) const FAILURE_THRESHOLD: u32 = 3;
const MAX_KEYS: usize = 2048;
const MAX_TRACE_EVENTS: usize = 4096;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Key {
    module: String,
    uid: u32,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct QuarantineEntry {
    pub failures: u32,
    pub quarantined: bool,
    pub reason: String,
    pub first_failed_at: u64,
    pub last_failed_at: u64,
}

#[derive(Default)]
struct State {
    entries: HashMap<Key, QuarantineEntry>,
    /// 模块级连续失败计数；只做二级记账，不直接跨 UID 熔断。
    module_streak: HashMap<String, u32>,
    /// 核心框架单独记账，永不产生隔离项。
    core_streak: HashMap<String, u32>,
    trace_events: HashSet<(i32, u64)>,
    process_failures: HashSet<(i32, String)>,
}

#[derive(Default)]
pub(crate) struct ModuleQuarantine {
    state: Mutex<State>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QuarantineNotice {
    pub module: String,
    pub uid: u32,
    pub failures: u32,
    pub newly_quarantined: bool,
    pub reason: String,
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn module_id_is_safe(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.contains('/')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// 核心框架严格分账：这些 ID 只累计 `core_streak`，不进入隔离表。
pub(crate) fn is_core_framework_id(id: &str) -> bool {
    matches!(
        id.to_ascii_lowercase().as_str(),
        "lsposed"
            | "vector_zd"
            | "vector-zd"
            | "zloader"
            | "zloader_core"
            | "zygisk_vector"
            | "zygisk_lsposed"
            | "jingmatrix_lsposed"
    )
}

fn line_hash(line: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    line.hash(&mut h);
    h.finish()
}

/// trace 行格式：`[...] mod[module.id]: <status>` 或 `[...] zn[module.id]: <status>`；
/// 只认模块行，忽略其他噪声。Native 失败也进入同一 `(module, uid)` 记账。
fn trace_module_status(line: &str) -> Option<(&str, &str)> {
    let (start, end) = if let Some(pos) = line.find("mod[") {
        let start = pos + 4;
        (start, line[start..].find("]:")? + start)
    } else if let Some(pos) = line.find("zn[") {
        let start = pos + 3;
        (start, line[start..].find("]:")? + start)
    } else {
        return None;
    };
    let module = line[start..end].trim().trim_matches('\'');
    let status = line[end + 2..].trim();
    if !module_id_is_safe(module) {
        return None;
    }
    Some((module, status))
}

fn trace_status_is_failure(status: &str) -> Option<&'static str> {
    if status.contains("load failed") {
        Some("native_load_failed")
    } else if status.contains("dlopen FAILED") {
        Some("dlopen")
    } else if status.contains("entry TIMEOUT") {
        Some("entry_timeout")
    } else if status.contains("pre callback TIMEOUT") {
        Some("pre_timeout")
    } else if status.contains("entry PANIC") {
        Some("entry_panic")
    } else if status.contains("PANIC") {
        Some("callback_panic")
    } else {
        None
    }
}

fn trace_status_is_success(status: &str) -> bool {
    status.starts_with("dlopen ok")
        || status.starts_with("entry ok")
        || status.starts_with("pras ok")
        || status.starts_with("prss ok")
}

impl ModuleQuarantine {
    pub(crate) fn is_quarantined(&self, module: &str, uid: u32) -> bool {
        if !module_id_is_safe(module) || is_core_framework_id(module) {
            return false;
        }
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entries
            .get(&Key { module: module.to_string(), uid })
            .is_some_and(|e| e.quarantined)
    }

    /// 记录一次失败；返回 None 表示核心模块、非法 ID、uid=0 或已达内存上限。
    pub(crate) fn note_failure(
        &self,
        module: &str,
        uid: u32,
        reason: &str,
    ) -> Option<QuarantineNotice> {
        if uid == 0 || !module_id_is_safe(module) {
            return None;
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if is_core_framework_id(module) {
            *guard.core_streak.entry(module.to_string()).or_insert(0) += 1;
            return None;
        }
        let key = Key { module: module.to_string(), uid };
        if !guard.entries.contains_key(&key) && guard.entries.len() >= MAX_KEYS {
            return None;
        }
        let module_streak = guard.module_streak.entry(module.to_string()).or_insert(0);
        *module_streak = module_streak.saturating_add(1);

        let entry = guard.entries.entry(key).or_default();
        if entry.failures == 0 {
            entry.first_failed_at = now_epoch();
        }
        entry.failures = entry.failures.saturating_add(1);
        entry.last_failed_at = now_epoch();
        entry.reason = reason.to_string();
        let newly_quarantined = !entry.quarantined && entry.failures >= FAILURE_THRESHOLD;
        if newly_quarantined {
            entry.quarantined = true;
        }
        Some(QuarantineNotice {
            module: module.to_string(),
            uid,
            failures: entry.failures,
            newly_quarantined,
            reason: reason.to_string(),
        })
    }

    /// 成功一次立即清掉该 `(module, uid)` 的连续失败计数；已熔断的锁存项
    /// 不因旧进程的一次成功而自动放开，只能由 SIGUSR1 清零。
    pub(crate) fn note_success(&self, module: &str, uid: u32) {
        if uid == 0 || !module_id_is_safe(module) || is_core_framework_id(module) {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.module_streak.remove(module);
        if let Some(entry) = guard.entries.get_mut(&Key { module: module.to_string(), uid }) {
            if !entry.quarantined {
                entry.failures = 0;
                entry.reason.clear();
                entry.first_failed_at = 0;
                entry.last_failed_at = 0;
            }
        }
    }

    /// 同一条 trace 可能被多次读取；按 `(pid, 行哈希)` 去重，避免一次崩溃
    /// 在二次 attach 时被重复计成两次失败。
    fn first_trace_event(&self, state: &mut State, pid: i32, line_hash: u64) -> bool {
        if state.trace_events.len() >= MAX_TRACE_EVENTS {
            state.trace_events.clear();
        }
        state.trace_events.insert((pid, line_hash))
    }

    /// 解析桥接 trace；同一进程内同一模块只允许计一次失败。
    pub(crate) fn note_trace(&self, pid: i32, text: &str, uid: u32) -> Vec<QuarantineNotice> {
        let mut out = Vec::new();
        for line in text.lines() {
            let Some((module, status)) = trace_module_status(line) else { continue };
            let hash = line_hash(line);
            {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if !self.first_trace_event(&mut guard, pid, hash) {
                    continue;
                }
            }
            if is_core_framework_id(module) {
                continue;
            }
            if let Some(reason) = trace_status_is_failure(status) {
                let first_for_process = {
                    let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    guard
                        .process_failures
                        .insert((pid, module.to_string()))
                };
                if first_for_process {
                    if let Some(n) = self.note_failure(module, uid, reason) {
                        out.push(n);
                    }
                }
            } else if trace_status_is_success(status) {
                self.note_success(module, uid);
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .process_failures
                    .remove(&(pid, module.to_string()));
            }
        }
        out
    }

    pub(crate) fn count(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.values().filter(|e| e.quarantined).count()
    }

    pub(crate) fn reason(&self, module: &str, uid: u32) -> Option<String> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entries
            .get(&Key { module: module.to_string(), uid })
            .map(|e| e.reason.clone())
    }

    #[allow(dead_code)]
    pub(crate) fn module_streak(&self, module: &str) -> u32 {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.module_streak.get(module).copied().unwrap_or(0)
    }

    pub(crate) fn core_streak(&self, module: &str) -> u32 {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.core_streak.get(module).copied().unwrap_or(0)
    }

    /// 清空全部隔离项、连续计数和 trace 去重表；返回清掉的隔离项数量。
    pub(crate) fn reset(&self) -> usize {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let count = guard.entries.values().filter(|e| e.quarantined).count();
        guard.entries.clear();
        guard.module_streak.clear();
        guard.core_streak.clear();
        guard.trace_events.clear();
        guard.process_failures.clear();
        count
    }

    pub(crate) fn is_quarantined_in_list(&self, text: &str, uid: u32) -> String {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = String::new();
        for line in text.lines() {
            let module = line.trim();
            let drop = module_id_is_safe(module)
                && !is_core_framework_id(module)
                && guard
                    .entries
                    .get(&Key { module: module.to_string(), uid })
                    .is_some_and(|e| e.quarantined);
            if !drop {
                out.push_str(line);
                out.push('\n');
            }
        }
        if !text.ends_with('\n') && out.ends_with('\n') {
            out.pop();
        }
        out
    }
}

static GLOBAL_QUARANTINE: OnceLock<Mutex<ModuleQuarantine>> = OnceLock::new();

fn global() -> &'static Mutex<ModuleQuarantine> {
    GLOBAL_QUARANTINE.get_or_init(|| Mutex::new(ModuleQuarantine::default()))
}

pub(crate) fn note_trace(pid: i32, text: &str, uid: u32) -> Vec<QuarantineNotice> {
    global()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .note_trace(pid, text, uid)
}

pub(crate) fn filter_enabled_modules(text: &str, uid: u32) -> String {
    global()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_quarantined_in_list(text, uid)
}

pub(crate) fn count() -> usize {
    global()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .count()
}

pub(crate) fn reset() -> usize {
    global()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .reset()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_consecutive_failures_quarantine_one_uid_only() {
        let q = ModuleQuarantine::default();
        for _ in 0..2 {
            assert!(q.note_failure("demo", 10123, "dlopen").is_some());
            assert!(!q.is_quarantined("demo", 10123));
        }
        let n = q.note_failure("demo", 10123, "entry_panic").expect("third failure");
        assert!(n.newly_quarantined);
        assert!(q.is_quarantined("demo", 10123));
        assert!(!q.is_quarantined("demo", 10200), "other uid must stay active");
        assert_eq!(q.count(), 1);
    }

    #[test]
    fn success_resets_streak_but_does_not_unlatch() {
        let q = ModuleQuarantine::default();
        q.note_failure("demo", 10123, "dlopen");
        q.note_failure("demo", 10123, "dlopen");
        q.note_success("demo", 10123);
        assert_eq!(q.module_streak("demo"), 0);
        q.note_failure("demo", 10123, "dlopen");
        q.note_failure("demo", 10123, "dlopen");
        assert!(!q.is_quarantined("demo", 10123), "success must reset consecutive count");
        q.note_failure("demo", 10123, "dlopen");
        assert!(q.is_quarantined("demo", 10123));
    }

    #[test]
    fn core_frameworks_are_accounted_separately_and_never_quarantined() {
        let q = ModuleQuarantine::default();
        for _ in 0..20 {
            assert!(q.note_failure("LSPosed", 1000, "entry_panic").is_none());
            assert!(q.note_failure("Vector-ZD", 10123, "dlopen").is_none());
        }
        assert_eq!(q.core_streak("LSPosed"), 20);
        assert_eq!(q.core_streak("Vector-ZD"), 20);
        assert!(!q.is_quarantined("LSPosed", 1000));
        assert!(!q.is_quarantined("Vector-ZD", 10123));
        assert_eq!(q.count(), 0);
    }

    #[test]
    fn trace_parser_deduplicates_repeated_and_per_process_lines() {
        let q = ModuleQuarantine::default();
        let text = "[1] mod[demo]: entry PANIC\n[1] mod[demo]: pre callback PANIC\n";
        assert_eq!(q.note_trace(1, text, 10123).len(), 1, "same pid must count once");
        assert!(q.note_trace(1, text, 10123).is_empty(), "same trace reread must be ignored");
        let _ = q.note_trace(2, "[2] mod[demo]: entry PANIC\n", 10123);
        let _ = q.note_trace(3, "[3] mod[demo]: entry PANIC\n", 10123);
        assert!(q.is_quarantined("demo", 10123));
    }

    #[test]
    fn native_load_failure_trace_is_counted_without_core_collateral() {
        let q = ModuleQuarantine::default();
        for pid in 10..=12 {
            let line = format!("[{pid}] zn[native_demo]: load failed: bad elf\n");
            let _ = q.note_trace(pid, &line, 10123);
        }
        assert!(q.is_quarantined("native_demo", 10123), "native load failure must quarantine");
        assert_eq!(q.reason("native_demo", 10123).as_deref(), Some("native_load_failed"));
        let _ = q.note_trace(13, "[13] zn[vector_zd]: load failed: core\n", 1000);
        assert_eq!(q.count(), 1, "core framework must not add a quarantine entry");
        assert!(!q.is_quarantined("vector_zd", 1000));
    }

    #[test]
    fn slow_callback_timeout_trace_counts_as_failure() {
        let q = ModuleQuarantine::default();
        for pid in 1..=3 {
            let line = format!("[{pid}] mod[slowmod]: entry TIMEOUT (isolated, slow callback)\n");
            let _ = q.note_trace(pid, &line, 10123);
        }
        assert!(q.is_quarantined("slowmod", 10123), "third timeout must quarantine");
        assert_eq!(
            q.reason("slowmod", 10123).as_deref(),
            Some("entry_timeout"),
            "timeout reason must be recorded"
        );
    }

    #[test]
    fn filter_preserves_comments_order_and_other_modules() {
        let q = ModuleQuarantine::default();
        for _ in 0..3 {
            q.note_failure("demo", 10123, "dlopen");
        }
        let input = "# keep\nother\n# c\ndemo\nlast\n";
        assert_eq!(q.is_quarantined_in_list(input, 10123), "# keep\nother\n# c\nlast\n");
        assert_eq!(q.is_quarantined_in_list(input, 10200), input);
        assert!(!q.is_quarantined_in_list("demo", 10123).contains("demo"));
    }

    #[test]
    fn reset_clears_latches_and_counters() {
        let q = ModuleQuarantine::default();
        for _ in 0..3 {
            q.note_failure("demo", 10123, "dlopen");
        }
        q.note_failure("LSPosed", 1000, "entry_panic");
        assert_eq!(q.reset(), 1);
        assert_eq!(q.count(), 0);
        assert_eq!(q.module_streak("demo"), 0);
        assert_eq!(q.core_streak("LSPosed"), 0);
        assert!(!q.is_quarantined("demo", 10123));
    }

    #[test]
    fn concurrent_updates_are_deterministic() {
        use std::sync::{Arc, Barrier};
        let q = Arc::new(ModuleQuarantine::default());
        let barrier = Arc::new(Barrier::new(16));
        let mut threads = Vec::new();
        for i in 0..16u32 {
            let q = Arc::clone(&q);
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..3 {
                    q.note_failure("concurrent", 20000 + i, "entry_panic");
                }
                q.is_quarantined("concurrent", 20000 + i)
            }));
        }
        let results: Vec<bool> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|v| **v).count(), 16);
        assert_eq!(q.count(), 16);
        assert_eq!(q.module_streak("concurrent"), 48);
    }

    #[test]
    fn invalid_and_zero_uid_are_ignored() {
        let q = ModuleQuarantine::default();
        assert!(q.note_failure("../bad", 10123, "dlopen").is_none());
        assert!(q.note_failure("demo", 0, "dlopen").is_none());
        assert_eq!(q.count(), 0);
    }
}
