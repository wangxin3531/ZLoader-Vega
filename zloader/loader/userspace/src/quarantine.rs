//! v0.5.2：第三方 Zygisk 模块的轻量内存隔离。
//!
//! 只在 zloader 守护进程内保存，不落盘；SIGUSR1 由 monitor 清零。隔离对象是
//! `(module_id, uid)`：同一个模块在某个 App/UID 连续失败 3 次后，只停止对
//! 该 UID 注入，不影响同模块的其他 UID。`LSPosed` / `Vector-ZD` 等核心框架
//! 永远不进入隔离名单，只单独记账。

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

pub(crate) const FAILURE_THRESHOLD: u32 = 3;
const MAX_KEYS: usize = 2048;
const MAX_TRACE_EVENTS: usize = 4096;
const MAX_PENDING_STARTS: usize = 128;
const PENDING_START_WINDOW_SECS: u64 = 30;

/// v0.5.5：同一 UID 的最近一次冷启疑点（epoch 秒 + 当时实际注入的模块 ID）。
type AnrTracker = HashMap<u32, (u64, Vec<String>)>;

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
    /// v0.5.5：启动 ANR 双感知；只保留最近 128 个 UID，避免无限增长。
    pending_starts: AnrTracker,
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

/// v0.5.5：隔离状态持久化文件与 system_server 上次模块清单。
fn quarantine_state_path() -> String {
    format!("{}/quarantine.state", crate::monitor::state_dir())
}


/// 只做原子替换：先写同目录临时文件，再 rename；失败不 panic，下一次变更再试。
fn write_atomic(path: &str, body: &str) {
    if let Some(parent) = Path::new(path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = format!("{path}.tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

fn boot_guard_triggered_at(base: &Path) -> bool {
    // post-fs-data.sh 在每次冷启动都会把 boot_guard.cnt 写成 1，作为“本次
    // 启动尚未完成”的临时标记；若直接按 cnt>=1 判定，正常开机也会误隔离
    // system_server 的第三方模块。这里只认真正失败留下的 tripped/watchdog。
    base.join("watchdog_fired").exists() || base.join("boot_guard.tripped").exists()
}

/// 仅在已持有 state 锁时更新失败计数；不做持久化，由调用方统一落盘。
fn note_failure_locked(
    state: &mut State, module: &str, uid: u32, reason: &str,
) -> Option<QuarantineNotice> {
    if uid == 0 || !module_id_is_safe(module) || is_core_framework_id(module) {
        return None;
    }
    let key = Key { module: module.to_string(), uid };
    if !state.entries.contains_key(&key) && state.entries.len() >= MAX_KEYS {
        return None;
    }
    let module_streak = state.module_streak.entry(module.to_string()).or_insert(0);
    *module_streak = module_streak.saturating_add(1);

    let entry = state.entries.entry(key).or_default();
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
    #[cfg(test)]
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
        let notice = note_failure_locked(&mut guard, module, uid, reason);
        if notice.is_some() {
            self.persist_locked(&guard);
        }
        notice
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

    #[cfg(test)]
    pub(crate) fn reason(&self, module: &str, uid: u32) -> Option<String> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entries
            .get(&Key { module: module.to_string(), uid })
            .map(|e| e.reason.clone())
    }

    #[cfg(test)]
    pub(crate) fn module_streak(&self, module: &str) -> u32 {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.module_streak.get(module).copied().unwrap_or(0)
    }

    #[cfg(test)]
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
        guard.pending_starts.clear();
        self.persist_locked(&guard);
        count
    }

    /// v0.5.5：只落盘已隔离项；空列表写空文件，原子覆盖，绝不删文件。
    fn persist_locked(&self, state: &State) {
        write_atomic(&quarantine_state_path(), &serialize_state(state));
    }

    /// v0.5.5：同一 UID 30 秒内再次冷启且上次未收到 `prss ok`，把上次注入的
    /// 非核心第三方模块记一次 `startup_anr`。首次启动只登记疑点，不误伤。
    fn note_process_start_at(
        &self, uid: u32, modules: &[String], now: u64,
    ) -> Vec<QuarantineNotice> {
        if uid < 10_000 {
            return Vec::new();
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        if let Some((prev_ts, prev_modules)) = guard.pending_starts.get(&uid).cloned() {
            if now.saturating_sub(prev_ts) <= PENDING_START_WINDOW_SECS {
                for module in prev_modules {
                    if !module_id_is_safe(&module) || is_core_framework_id(&module) {
                        continue;
                    }
                    if let Some(notice) = note_failure_locked(&mut guard, &module, uid, "startup_anr") {
                        out.push(notice);
                    }
                }
            }
        }
        let modules: Vec<String> = modules
            .iter()
            .filter(|m| module_id_is_safe(m) && !is_core_framework_id(m))
            .cloned()
            .collect();
        if guard.pending_starts.len() >= MAX_PENDING_STARTS && !guard.pending_starts.contains_key(&uid) {
            if let Some(oldest) = guard.pending_starts
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(uid, _)| *uid)
            {
                guard.pending_starts.remove(&oldest);
            }
        }
        guard.pending_starts.insert(uid, (now, modules));
        if !out.is_empty() {
            self.persist_locked(&guard);
        }
        out
    }

    pub(crate) fn note_process_start(&self, uid: u32, modules: &[String]) -> Vec<QuarantineNotice> {
        self.note_process_start_at(uid, modules, now_epoch())
    }

    pub(crate) fn clear_pending_start(&self, uid: u32) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_starts.remove(&uid);
    }

    /// v0.5.5：开机自愈 v2。只隔离上次 system_server 实际加载的非核心模块。
    fn quarantine_suspect_ss_modules_on_boot_at(
        &self, base: &Path, boot_guard: bool,
    ) -> Vec<String> {
        if !boot_guard {
            return Vec::new();
        }
        let text = std::fs::read_to_string(base.join("ss_last_modules.list")).unwrap_or_default();
        let suspects: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|m| !m.is_empty() && module_id_is_safe(m) && !is_core_framework_id(m))
            .map(str::to_string)
            .collect();
        if suspects.is_empty() {
            return Vec::new();
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for module in &suspects {
            let entry = guard.entries.entry(Key { module: module.clone(), uid: 1000 }).or_default();
            entry.quarantined = true;
            entry.failures = entry.failures.max(FAILURE_THRESHOLD);
            entry.reason = "boot_heal_v2".to_string();
            entry.first_failed_at = if entry.first_failed_at == 0 { now_epoch() } else { entry.first_failed_at };
            entry.last_failed_at = now_epoch();
        }
        self.persist_locked(&guard);
        suspects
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

/// v0.6.0-R2（Bug 6）：内存态与磁盘文件共用的序列化口径。
///
/// 只有 `quarantined` 条目落盘；`|` 归一成 `_` 保住字段分隔。
fn serialize_state(state: &State) -> String {
    // 排序后再写：HashMap 迭代顺序不稳定，不排序会让"磁盘 vs 内存"的
    // 一致性比对每次都判定为不同，白写一次文件。
    let mut lines: Vec<String> = state
        .entries
        .iter()
        .filter(|(_, entry)| entry.quarantined)
        .map(|(key, entry)| {
            let reason = entry.reason.replace('|', "_");
            format!(
                "module={}|uid={}|reason={}|failures={}|ts={}",
                key.module, key.uid, reason, entry.failures, entry.last_failed_at
            )
        })
        .collect();
    lines.sort();
    let mut body = String::new();
    for line in lines {
        body.push_str(&line);
        body.push('\n');
    }
    body
}

/// 加载持久化隔离状态，并把**磁盘**归一到与内存完全一致的口径。
///
/// 旧版本可能写过解析器会丢弃的条目（uid 非法、核心模块、缺字段），
/// 那些行既不会进 `count()`，也不会被后续 persist 覆盖，于是出现
/// `quarantine.state` 有 1 条、`runtime_state quarantined_count=0` 的口径分裂。
fn load_persisted_state() -> State {
    let path = quarantine_state_path();
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let state = parse_persisted_state(&text);
    let body = serialize_state(&state);
    if !text.is_empty() && body != text {
        // 只回写、不删文件：空态写空文件同样满足"不残留假记录"。
        write_atomic(&path, &body);
    }
    state
}

static GLOBAL_QUARANTINE: OnceLock<Mutex<ModuleQuarantine>> = OnceLock::new();

/// 解析持久化隔离状态；只恢复 quarantined 条目，非法/核心模块一律丢弃。
fn parse_persisted_state(text: &str) -> State {
    let mut state = State::default();
    for line in text.lines() {
        let mut module = None;
        let mut uid = None;
        let mut reason = None;
        let mut failures = 0u32;
        let mut ts = 0u64;
        for field in line.split('|') {
            let Some((key, value)) = field.split_once('=') else { continue };
            match key {
                "module" => module = Some(value.to_string()),
                "uid" => uid = value.parse::<u32>().ok(),
                "reason" => reason = Some(value.to_string()),
                "failures" => failures = value.parse::<u32>().unwrap_or(0),
                "ts" => ts = value.parse::<u64>().unwrap_or(0),
                _ => {}
            }
        }
        let (Some(module), Some(uid)) = (module, uid) else { continue };
        if !module_id_is_safe(&module) || is_core_framework_id(&module) || (uid < 10_000 && uid != 1000) {
            continue;
        }
        if state.entries.len() >= MAX_KEYS {
            break;
        }
        state.entries.insert(
            Key { module, uid },
            QuarantineEntry {
                failures: failures.max(FAILURE_THRESHOLD),
                quarantined: true,
                reason: reason.unwrap_or_else(|| "persisted".to_string()),
                first_failed_at: ts,
                last_failed_at: ts,
            },
        );
    }
    state
}

fn global() -> &'static Mutex<ModuleQuarantine> {
    GLOBAL_QUARANTINE.get_or_init(|| {
        #[cfg(not(test))]
        let state = load_persisted_state();
        #[cfg(test)]
        let state = State::default();
        Mutex::new(ModuleQuarantine { state: Mutex::new(state) })
    })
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

pub(crate) fn note_process_start(uid: u32, modules: &[String]) -> Vec<QuarantineNotice> {
    global()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .note_process_start(uid, modules)
}

pub(crate) fn clear_pending_start(uid: u32) {
    global()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear_pending_start(uid)
}

fn record_system_server_modules_at(base: &Path, modules: &[String]) {
    let body = modules
        .iter()
        .filter(|m| module_id_is_safe(m) && !is_core_framework_id(m))
        .map(|m| format!("{m}\n"))
        .collect::<String>();
    write_atomic(&format!("{}/ss_last_modules.list", base.display()), &body);
}

pub(crate) fn record_system_server_modules(modules: &[String]) {
    record_system_server_modules_at(Path::new(crate::monitor::state_dir()), modules);
}

pub(crate) fn quarantine_suspect_ss_modules_on_boot() -> Vec<String> {
    let base = Path::new(crate::monitor::state_dir());
    global()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .quarantine_suspect_ss_modules_on_boot_at(base, boot_guard_triggered_at(base))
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

    #[test]
    fn startup_anr_quarantines_after_repeated_unconfirmed_starts() {
        let q = ModuleQuarantine::default();
        let modules = vec!["demo".to_string(), "LSPosed".to_string(), "zloader".to_string()];
        for ts in 100..=103 {
            let _ = q.note_process_start_at(10123, &modules, ts);
        }
        assert!(q.is_quarantined("demo", 10123), "third repeated startup must latch");
        assert!(!q.is_quarantined("LSPosed", 10123), "core framework must never latch");
        assert!(!q.is_quarantined("zloader", 10123), "loader itself must never latch");
        assert_eq!(q.count(), 1);
    }

    #[test]
    fn clear_pending_start_prevents_false_anr() {
        let q = ModuleQuarantine::default();
        let modules = vec!["demo".to_string()];
        for ts in 100..=105 {
            let _ = q.note_process_start_at(10123, &modules, ts);
            q.clear_pending_start(10123);
        }
        assert!(!q.is_quarantined("demo", 10123), "confirmed starts must not accumulate ANR");
        assert_eq!(q.count(), 0);
    }

    /// v0.6.0-R2（Bug 6）：磁盘里的过期条目必须被归一到内存口径，
    /// 否则会出现 `quarantine.state` 有 1 条、`quarantined_count=0` 的分裂。
    #[test]
    fn persisted_state_normalizes_stale_entries() {
        // uid=0 的行解析器会丢弃（不是 1000 也不是应用 uid），磁盘必须跟着清空。
        let stale = "module=hma_oss_zygisk|uid=0|reason=legacy|failures=3|ts=1\n";
        let state = parse_persisted_state(stale);
        assert_eq!(state.entries.len(), 0);
        assert_eq!(serialize_state(&state), "");

        // 合法条目：解析 → 序列化保持同口径（顺序稳定）。
        let good = "module=mod_a|uid=10123|reason=dlopen_failed|failures=3|ts=7\n";
        let state = parse_persisted_state(good);
        assert_eq!(state.entries.len(), 1);
        assert_eq!(serialize_state(&state), good);

        // 混合：只留合法行。
        let mixed = format!("{stale}{good}");
        assert_eq!(serialize_state(&parse_persisted_state(&mixed)), good);
    }

    #[test]
    fn persisted_quarantine_state_is_parsed_without_core_or_bad_entries() {
        let state = parse_persisted_state(
            "module=demo|uid=10123|reason=startup_anr|failures=3|ts=100\n\
             module=LSPosed|uid=1000|reason=entry_panic|failures=9|ts=101\n\
             module=../../bad|uid=10124|reason=x|failures=3|ts=102\n"
        );
        assert_eq!(state.entries.len(), 1);
        let key = Key { module: "demo".to_string(), uid: 10123 };
        let entry = state.entries.get(&key).expect("valid entry restored");
        assert!(entry.quarantined);
        assert_eq!(entry.reason, "startup_anr");
        assert_eq!(entry.last_failed_at, 100);
    }

    #[test]
    fn boot_heal_v2_ignores_plain_boot_counter() {
        let base = std::env::temp_dir().join(format!(
            "zl_v055_cntonly_{}_{}", std::process::id(), now_epoch()
        ));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("boot_guard.cnt"), "1\n").unwrap();
        assert!(!boot_guard_triggered_at(&base), "普通冷启动计数绝不触发自愈");
        std::fs::write(base.join("boot_guard.tripped"), "reason=boot_failed_once\n").unwrap();
        assert!(boot_guard_triggered_at(&base), "tripped 才是失败证据");
        std::fs::write(base.join("watchdog_fired"), "1\n").unwrap();
        assert!(boot_guard_triggered_at(&base), "watchdog 也是失败证据");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn boot_heal_v2_quarantines_only_non_core_ss_modules() {
        let q = ModuleQuarantine::default();
        let dir = std::env::temp_dir().join(format!(
            "zl_v055_boot_heal_{}_{}", std::process::id(), now_epoch()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("ss_last_modules.list"),
            "LSPosed\nvector_zd\ndemo\nother\n",
        ).unwrap();
        let healed = q.quarantine_suspect_ss_modules_on_boot_at(&dir, true);
        assert_eq!(healed, vec!["demo".to_string(), "other".to_string()]);
        assert!(q.is_quarantined("demo", 1000));
        assert!(q.is_quarantined("other", 1000));
        assert!(!q.is_quarantined("LSPosed", 1000));
        assert!(!q.is_quarantined("vector_zd", 1000));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
