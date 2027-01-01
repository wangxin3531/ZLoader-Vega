const BOOTLOOP_DETECT_DURATION: Duration = Duration::from_mins(5);
const BOOTLOOP_DETECT_THRESHOLD: usize = 3;
// R6：主动软重启后 zygote 会成对退出（旧 zygote + zygote64），20 秒内不累计熔断；
// 非主动软重启的同批成对退出另用 3 秒防抖，避免一次重启被算成两次崩溃。
const SOFT_REBOOT_GRACE_SECS: u64 = 20;
const ZYGOTE_CRASH_PAIR_DEBOUNCE: Duration = Duration::from_secs(3);
const RUNTIME_VERSION: &str = crate::ZL_VERSION;

/// v0.5.3 R2：启动时读一次 sysconf(_SC_PAGESIZE)，之后只读缓存。
static RUNTIME_PAGE_SIZE: OnceLock<u32> = OnceLock::new();

fn runtime_page_size() -> u32 {
    *RUNTIME_PAGE_SIZE.get_or_init(|| {
        let v = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if v == 16384 { 16384 } else { 4096 }
    })
}

/// 识别当前守护进程来自普通模块目录还是 init_boot 只读内置目录。
pub(crate) fn detect_runtime_origin_from(env_val: Option<&str>, exe_path: Option<&str>) -> &'static str {
    if let Some(v) = env_val {
        if v.eq_ignore_ascii_case("builtin") {
            return "builtin";
        }
    }
    if let Some(p) = exe_path {
        if p.starts_with("/debug_ramdisk/zloader-builtin/")
            || p.starts_with("/system/etc/zloader-builtin/")
            || p.starts_with("/vendor/etc/zloader-builtin/")
        {
            return "builtin";
        }
    }
    "module"
}

/// 只在首次发布状态时解析一次来源，之后保持只读缓存。
pub(crate) fn runtime_origin() -> &'static str {
    static ORIGIN: OnceLock<&'static str> = OnceLock::new();
    ORIGIN.get_or_init(|| {
        let env_val = std::env::var("ZLOADER_ORIGIN").ok();
        let exe = std::env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(str::to_string));
        detect_runtime_origin_from(env_val.as_deref(), exe.as_deref())
    })
}

/// v0.5.2：冷启动注入的有界并发上限。tokio 任务不是常驻线程；信号量只在
/// 有事件时占用，空闲时没有任何轮询或额外唤醒。
const MAX_INFLIGHT_INJECT: usize = 4;
/// v0.5.2：卸载与 ptrace 注入彻底解耦，全局卸载高峰不挤占注入配额。
const MAX_INFLIGHT_UMOUNT: usize = 6;

#[derive(Default)]
struct InFlightRegistry {
    pids: std::sync::Mutex<HashSet<i32>>,
}

impl InFlightRegistry {
    fn try_begin(&self, pid: i32) -> bool {
        self.pids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pid)
    }

    fn end(&self, pid: i32) {
        self.pids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&pid);
    }
}

struct InFlightGuard {
    pid: i32,
}

impl InFlightGuard {
    fn new(pid: i32) -> Self {
        Self { pid }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        inflight_registry().end(self.pid);
    }
}

static INFLIGHT_INJECT: OnceLock<InFlightRegistry> = OnceLock::new();
static INJECT_PERMITS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
static UMOUNT_PERMITS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();

fn inflight_registry() -> &'static InFlightRegistry {
    INFLIGHT_INJECT.get_or_init(InFlightRegistry::default)
}

fn begin_inflight(pid: i32) -> bool {
    inflight_registry().try_begin(pid)
}

fn inject_permits() -> Arc<tokio::sync::Semaphore> {
    INJECT_PERMITS
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_INJECT)))
        .clone()
}

fn umount_permits() -> Arc<tokio::sync::Semaphore> {
    UMOUNT_PERMITS
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_UMOUNT)))
        .clone()
}

// v0.2.2 三端统一状态源（runtime_state，key=value）。
static RUNTIME_MODE: OnceLock<String> = OnceLock::new();
static KSU_PROTOCOL: OnceLock<String> = OnceLock::new();

/// v0.6.2-r4 P0-3：在探测 / 记录协议前确保唯一状态目录已就绪。
pub(crate) fn ensure_state_dir() -> &'static str {
    let dir = state_dir();
    if let Err(e) = std::fs::create_dir_all(dir) {
        log::warn!("[state] create_dir_all({dir}) failed: {e}");
    }
    dir
}

// v0.6.4-123：实时事件环形缓冲（容量 50，仅真实事件追加，零轮询）。
// 守护进程内使用内存 VecDeque；同时原子落盘为 recent_events.jsonl，供独立的
// --webui-json / CLI 进程读取（跨进程无法共享 Rust 静态变量）。
pub(crate) const MAX_RECENT_EVENTS: usize = 50;

/// v0.6.5-134：debugfs 高频事件配额。总容量仍为 50，debugfs 最多占 20 条；
/// lifecycle / circuit / inject 等关键事件不被瞬时 debugfs 风暴挤出 recent_events。
pub(crate) const MAX_DEBUGFS_RECENT_EVENTS: usize = 20;

#[derive(Clone, Debug)]
pub(crate) struct RuntimeEvent {
    pub ts: u64,
    pub kind: String,
    pub pid: i32,
    pub uid: u32,
    pub pkg: String,
    pub detail: String,
    /// v0.6.5-130：模块生命周期事件结构化字段（普通事件为空，不写入 JSON）。
    pub module_id: String,
    pub stage: String,
    pub reason: String,
}

static ISOLATED_SKIP_COUNT: AtomicUsize = AtomicUsize::new(0);
static RECENT_EVENTS: OnceLock<std::sync::Mutex<VecDeque<RuntimeEvent>>> = OnceLock::new();

fn recent_events_ring() -> &'static std::sync::Mutex<VecDeque<RuntimeEvent>> {
    RECENT_EVENTS.get_or_init(|| std::sync::Mutex::new(VecDeque::with_capacity(MAX_RECENT_EVENTS)))
}

fn runtime_json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn runtime_event_to_json(e: &RuntimeEvent) -> String {
    let mut out = format!(
        "{{\"ts\":{},\"kind\":\"{}\",\"pid\":{},\"uid\":{},\"pkg\":\"{}\",\"detail\":\"{}\"",
        e.ts,
        runtime_json_escape(&e.kind),
        e.pid,
        e.uid,
        runtime_json_escape(&e.pkg),
        runtime_json_escape(&e.detail),
    );
    if !e.module_id.is_empty() || !e.stage.is_empty() || !e.reason.is_empty() {
        out.push_str(&format!(
            ",\"module_id\":\"{}\",\"stage\":\"{}\",\"reason\":\"{}\"",
            runtime_json_escape(&e.module_id),
            runtime_json_escape(&e.stage),
            runtime_json_escape(&e.reason),
        ));
    }
    out.push('}');
    out
}

fn event_json_kind(line: &str) -> Option<&str> {
    let marker = "\"kind\":\"";
    let start = line.find(marker)? + marker.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn is_debugfs_json_line(line: &str) -> bool {
    event_json_kind(line) == Some("debugfs")
}

/// 先压 debugfs 配额，再在总容量超限时优先淘汰最旧的 debugfs，最后才淘汰最旧事件。
fn trim_recent_lines(lines: &mut Vec<String>) {
    while lines.iter().filter(|l| is_debugfs_json_line(l)).count() > MAX_DEBUGFS_RECENT_EVENTS {
        let Some(pos) = lines.iter().position(|l| is_debugfs_json_line(l)) else { break };
        lines.remove(pos);
    }
    while lines.len() > MAX_RECENT_EVENTS {
        if let Some(pos) = lines.iter().position(|l| is_debugfs_json_line(l)) {
            lines.remove(pos);
        } else {
            lines.remove(0);
        }
    }
}

fn trim_recent_queue(q: &mut std::collections::VecDeque<RuntimeEvent>) {
    while q.iter().filter(|e| e.kind == "debugfs").count() > MAX_DEBUGFS_RECENT_EVENTS {
        let Some(pos) = q.iter().position(|e| e.kind == "debugfs") else { break };
        q.remove(pos);
    }
    while q.len() > MAX_RECENT_EVENTS {
        if let Some(pos) = q.iter().position(|e| e.kind == "debugfs") {
            q.remove(pos);
        } else {
            q.pop_front();
        }
    }
}

fn write_event_file_unique(path: &str, body: &str) {
    use std::io::Write;
    if let Some(parent) = std::path::Path::new(path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = format!("{path}.tmp.{}", std::process::id());
    let mut f = match std::fs::File::create(&tmp) {
        Ok(f) => f,
        Err(_) => return,
    };
    if f.write_all(body.as_bytes()).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return;
    }
    let _ = f.sync_all();
    drop(f);
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn persist_recent_events(events: &[RuntimeEvent]) {
    let mut body = String::new();
    for ev in events {
        body.push_str(&runtime_event_to_json(ev));
        body.push('\n');
    }
    write_event_file_unique(&format!("{}/recent_events.jsonl", state_dir()), &body);
}

/// 追加一条真实运行时事件；kind 仅接受 inject|isolated|debugfs|circuit。
pub(crate) fn push_runtime_event(kind: &str, pid: i32, uid: u32, pkg: &str, detail: &str) {
    let kind = match kind {
        "inject" | "isolated" | "debugfs" | "circuit" => kind,
        _ => return,
    };
    if kind == "isolated" {
        let n = ISOLATED_SKIP_COUNT.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        write_event_file_unique(
            &format!("{}/isolated_skip_count.state", state_dir()),
            &format!("{n}\n"),
        );
    }
    let ev = RuntimeEvent {
        ts: unix_epoch(),
        kind: kind.to_string(),
        pid,
        uid,
        pkg: pkg.to_string(),
        detail: detail.to_string(),
        module_id: String::new(),
        stage: String::new(),
        reason: String::new(),
    };
    let snapshot = {
        let ring = recent_events_ring();
        let mut q = ring.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(ev);
        trim_recent_queue(&mut q);
        q.iter().cloned().collect::<Vec<_>>()
    };
    persist_recent_events(&snapshot);
}

pub(crate) fn isolated_skip_count() -> usize {
    ISOLATED_SKIP_COUNT.load(Ordering::Relaxed)
}

/// 独立 CLI 进程写入事件文件：读取旧行，保留最近 50 条，再以临时文件 + rename 落盘。
pub(crate) fn record_runtime_event_to(
    vd: &str, kind: &str, pid: i32, uid: u32, pkg: &str, detail: &str,
) {
    let kind = match kind {
        "inject" | "isolated" | "debugfs" | "circuit" => kind,
        _ => return,
    };
    let ev = RuntimeEvent {
        ts: unix_epoch(),
        kind: kind.to_string(),
        pid,
        uid,
        pkg: pkg.to_string(),
        detail: detail.to_string(),
        module_id: String::new(),
        stage: String::new(),
        reason: String::new(),
    };
    let path = format!("{vd}/recent_events.jsonl");
    let mut lines: Vec<String> = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('{') && l.ends_with('}'))
        .map(String::from)
        .collect();
    lines.push(runtime_event_to_json(&ev));
    trim_recent_lines(&mut lines);
    let body = format!("{}\n", lines.join("\n"));
    write_event_file_unique(&path, &body);
}

/// v0.6.5-130：写入一条模块生命周期事件（kind=lifecycle），并与已有文件去重。
/// 字段 module_id / pkg / pid / stage / reason 同时写入 JSON，实时事件流可高亮展示。
pub(crate) fn record_lifecycle_event_to(
    vd: &str,
    module_id: &str,
    pkg: &str,
    pid: i32,
    uid: u32,
    stage: &str,
    reason: &str,
    detail: &str,
) {
    let mid = module_id.trim();
    let stage = stage.trim();
    let reason = reason.trim();
    if mid.is_empty() || stage.is_empty() || reason.is_empty() {
        return;
    }
    if !matches!(reason, "dlclose_requested" | "init_failed") {
        return;
    }
    let path = format!("{vd}/recent_events.jsonl");
    let mut lines: Vec<String> = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('{') && l.ends_with('}'))
        .map(String::from)
        .collect();
    let esc = runtime_json_escape;
    let sig = format!(
        "\"kind\":\"lifecycle\",\"pid\":{pid},\"uid\":{uid},\"pkg\":\"{}\",\"detail\":\"{}\",\"module_id\":\"{}\",\"stage\":\"{}\",\"reason\":\"{}\"",
        esc(pkg), esc(detail), esc(mid), esc(stage), esc(reason)
    );
    if lines.iter().any(|l| l.contains(&sig)) {
        return;
    }
    let ev = RuntimeEvent {
        ts: unix_epoch(),
        kind: "lifecycle".to_string(),
        pid,
        uid,
        pkg: pkg.to_string(),
        detail: detail.to_string(),
        module_id: mid.to_string(),
        stage: stage.to_string(),
        reason: reason.to_string(),
    };
    lines.push(runtime_event_to_json(&ev));
    trim_recent_lines(&mut lines);
    let body = format!("{}\n", lines.join("\n"));
    write_event_file_unique(&path, &body);
}

/// 读取最近事件数组（--webui-json 跨进程读取）。
pub(crate) fn recent_events_json(vd: &str) -> String {
    let path = format!("{vd}/recent_events.jsonl");
    let mut lines: Vec<String> = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('{') && l.ends_with('}'))
        .map(String::from)
        .collect();
    trim_recent_lines(&mut lines);
    format!("[{}]", lines.join(","))
}

/// 探测到隔离进程被零接触跳过时调用：计数并追加 isolated 事件。
pub(crate) fn note_isolated_skip_event(pid: i32, uid: u32, pkg: &str, detail: &str) {
    push_runtime_event("isolated", pid, uid, pkg, detail);
}

/// 轻量读取 `/proc/<pid>/status` 的 real uid，仅用于事件展示（读取失败返回 0）。
pub(crate) fn proc_uid_for_event(pid: i32) -> u32 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                l.strip_prefix("Uid:")
                    .and_then(|s| s.split_whitespace().next())
                    .and_then(|v| v.parse::<u32>().ok())
            })
        })
        .unwrap_or(0)
}

/// P0-1：记录启动期 KSU 协议探测结果与诊断行，落独立状态文件并进入 runtime_state。
pub(crate) fn record_ksu_protocol(label: &str, diag: &str) {
    let label = label.trim();
    let label = if label.is_empty() { "unavailable" } else { label };
    let diag = diag.trim().replace('\n', " ");
    let diag = if diag.is_empty() { "unknown".to_string() } else { diag };
    let _ = std::fs::create_dir_all(state_dir());
    let _ = KSU_PROTOCOL.set(label.to_string());
    write_atomic(
        &format!("{}/ksu_protocol.state", state_dir()),
        &format!("protocol={label}\ndiag={diag}\n"),
    );
}

fn ksu_protocol_label() -> &'static str {
    KSU_PROTOCOL.get().map(String::as_str).unwrap_or("unknown")
}
/// v0.3.5：本次启动探测到的内核 BTF 状态（1=ready，0=无 BTF/空文件/不可读）。
static BTF_READY: AtomicBool = AtomicBool::new(false);
static CIRCUIT_OPEN: AtomicBool = AtomicBool::new(false);
static CRASH_COUNT: AtomicUsize = AtomicUsize::new(0);
static SCOPE_COUNT: AtomicUsize = AtomicUsize::new(0);
static SCOPE_COUNT_READY: AtomicBool = AtomicBool::new(false);
/// v0.4.7：umount.list 生效 UID 集合；默认空集，行为与 v0.4.6 完全一致。
static UMOUNT_UID_CACHE: OnceLock<Arc<RwLock<HashSet<i32>>>> = OnceLock::new();
static UMOUNT_EXCLUDE_UID_CACHE: OnceLock<Arc<RwLock<HashSet<i32>>>> = OnceLock::new();
static UMOUNT_SCOPE_COUNT: AtomicUsize = AtomicUsize::new(0);
static UMOUNT_EXCLUDE_SCOPE_COUNT: AtomicUsize = AtomicUsize::new(0);
static UMOUNT_OK_COUNT: AtomicUsize = AtomicUsize::new(0);
static UMOUNT_CHECKED_COUNT: AtomicUsize = AtomicUsize::new(0);
/// v0.6.3：动态非标 `/dev/**` debugfs 隔离卸载累计命中次数。
static NONSTD_DEBUGFS_UMOUNT_HITS: AtomicUsize = AtomicUsize::new(0);
/// v0.5.3：零锁零堆分配的卸载耗时累计。平均值由 total/count 现算，
/// 不新增独立浮点/格式化缓冲区，也不新增任何磁盘统计文件。
static UMOUNT_TOTAL_US: AtomicU64 = AtomicU64::new(0);
static UMOUNT_TIMED_COUNT: AtomicU64 = AtomicU64::new(0);
/// v0.5.4：ptrace attach→detach 的注入窗口耗时，零锁零堆分配。
static INJECT_TOTAL_US: AtomicU64 = AtomicU64::new(0);
static INJECT_TIMED_COUNT: AtomicU64 = AtomicU64::new(0);
/// v0.5.5：最近 20 次注入窗口样本；0 表示空槽，真实样本至少存 1。
const INJECT_RING_CAP: usize = 20;
static INJECT_RING: [AtomicU64; INJECT_RING_CAP] = [
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
];
static INJECT_RING_POS: AtomicUsize = AtomicUsize::new(0);
/// v0.5.6：零 ptrace 预检跳过的 Native Exec 进程数。
static NATIVE_SKIP_COUNT: AtomicU64 = AtomicU64::new(0);

#[cfg(any(target_arch = "aarch64", test))]
pub(crate) fn note_native_skip() {
    NATIVE_SKIP_COUNT.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn native_skip_count() -> u64 {
    NATIVE_SKIP_COUNT.load(Ordering::Relaxed)
}

/// v0.5.2：三态卸载模式。持久化在 `{state_dir}/umount.mode`，缺失/非法一律 fail-closed 到 Off。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UmountMode {
    Off = 0,
    Custom = 1,
    Global = 2,
}

static UMOUNT_MODE: AtomicU8 = AtomicU8::new(UmountMode::Off as u8);
/// vega101 W1：只读共享策略页 fd（-1 表示尚未初始化）。配置变更时替换新 fd 并关旧 fd。
static GLOBAL_POLICY_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
static GLOBAL_POLICY_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static UMOUNT_STATE_LAST_MS: AtomicU64 = AtomicU64::new(0);
static MONO_START: OnceLock<Instant> = OnceLock::new();

fn monotonic_millis() -> u64 {
    MONO_START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

fn parse_umount_mode(text: &str) -> UmountMode {
    match text.trim().to_ascii_lowercase().as_str() {
        "custom" | "whitelist" => UmountMode::Custom,
        "global" | "default" => UmountMode::Global,
        _ => UmountMode::Off,
    }
}

fn umount_mode_path() -> String {
    format!("{}/umount.mode", state_dir())
}

pub(crate) fn current_umount_mode() -> UmountMode {
    match UMOUNT_MODE.load(Ordering::Relaxed) {
        1 => UmountMode::Custom,
        2 => UmountMode::Global,
        _ => UmountMode::Off,
    }
}

fn umount_mode_label(mode: UmountMode) -> &'static str {
    match mode {
        UmountMode::Off => "off",
        UmountMode::Custom => "custom",
        UmountMode::Global => "global",
    }
}

/// 共享策略页当前 umount 编码：0=off, 1=default, 2=whitelist。
fn policy_umount_code(mode: UmountMode) -> u8 {
    match mode {
        UmountMode::Off => 0,
        UmountMode::Global => 1,
        UmountMode::Custom => 2,
    }
}

/// T4：当前完整共享策略快照（含作用域/卸载/跳过名单）；无 fd 时回退空策略。
pub(crate) fn current_shared_policy() -> common::memfd::SharedPolicy {
    let fd = GLOBAL_POLICY_FD.load(Ordering::Acquire);
    if fd >= 0 {
        if let Ok(p) = common::memfd::map_shared_policy(fd) {
            return p;
        }
    }
    common::memfd::SharedPolicy {
        flags: common::memfd::SharedProcFlags::new(
            policy_umount_code(current_umount_mode()), false, cfg!(feature = "zld-debug"),
        ),
        ..Default::default()
    }
}

fn read_list_entries(path: &std::path::Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else { return Vec::new() };
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        out.push(line.to_string());
    }
    out
}

/// T4：把活跃作用域（allow.list + 各模块 scopes/*.list）、umount_scope.list 与
/// 跳过名单编译进只读共享策略页。目录扫描固定排序，保证同输入生成同页。
pub(crate) fn collect_shared_policy(vardir: &str) -> common::memfd::SharedPolicy {
    let root = std::path::Path::new(vardir);
    let mut active: Vec<String> = read_list_entries(&root.join("allow.list"));
    for p in [
        "/data/adb/zloader/allow.list",
        "/dev/.zloader/lsposed/lsposed_uids.list",
    ] {
        if !root.join("allow.list").exists() && std::path::Path::new(p).exists() {
            active.extend(read_list_entries(std::path::Path::new(p)));
            break;
        }
    }
    let scopes_dir = root.join("scopes");
    if let Ok(rd) = std::fs::read_dir(&scopes_dir) {
        let mut files: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        files.sort();
        for f in files {
            if f.extension().and_then(|s| s.to_str()) == Some("list") {
                active.extend(read_list_entries(&f));
            }
        }
    }
    // 过滤 deny.list 中的条目与重复项（保持确定性顺序）。
    let denied: HashSet<String> = read_list_entries(&root.join(common::scope::DENY_LIST_NAME))
        .into_iter().collect();
    let mut active_dedup: Vec<String> = Vec::new();
    for e in active {
        if denied.contains(&e) { continue; }
        if !active_dedup.contains(&e) { active_dedup.push(e); }
    }

    let mut umount = read_list_entries(&root.join("umount_scope.list"));
    if umount.is_empty() {
        umount = read_list_entries(std::path::Path::new("/data/adb/zloader/umount_scope.list"));
    }
    if umount.is_empty() {
        // 兼容旧镜像名：umount_exclude.list 在主清单缺失时提供同等语义。
        umount = read_list_entries(&root.join("umount_exclude.list"));
    }
    umount.sort();
    umount.dedup();

    let mut skip = read_list_entries(&root.join("skip.list"));
    if skip.is_empty() {
        skip = common::memfd::builtin_default_skip_entries();
    }
    // 副 Zygote 黑名单也并入共享跳过名单，派生侧一次查表即可。
    // v0.6.5-139：文件缺失时回退内置默认列表（仅 zygote_ocomp，不含 USAP）。
    let zygote_list_path = root.join(common::zygote::ZYGOTE_BLACKLIST_FILE);
    let zygote_entries = if zygote_list_path.exists() {
        read_list_entries(&zygote_list_path)
    } else {
        common::zygote::default_zygote_blacklist()
    };
    for e in zygote_entries {
        if !skip.contains(&e) { skip.push(e); }
    }
    skip.sort();
    skip.dedup();

    let use_uprobe = root.join("force_uprobe.flag").exists() || root.join("use_uprobe.flag").exists();
    let debug_enabled = cfg!(feature = "zld-debug") || root.join("debug.visible.flag").exists();
    let prev = GLOBAL_POLICY_SEQ.load(Ordering::Relaxed);
    let seq = prev.wrapping_add(2) & !1;
    let backend = crate::webui_json::umount_backend_from_dir(root);
    let backend_code = match backend {
        "force_ns_cache" => common::memfd::UMOUNT_BACKEND_FORCE_NS_CACHE,
        "susfs_only" => common::memfd::UMOUNT_BACKEND_SUSFS_ONLY,
        _ => common::memfd::UMOUNT_BACKEND_AUTO,
    };
    let anon_mem = root.join("anon_mem.flag").exists() || root.join("anon_thirdparty.flag").exists();
    common::memfd::SharedPolicy {
        flags: common::memfd::SharedProcFlags {
            magic: common::memfd::PROC_FLAGS_MAGIC,
            seq: seq.max(2),
            umount_mode: policy_umount_code(current_umount_mode()),
            use_uprobe: u8::from(use_uprobe),
            debug_enabled: u8::from(debug_enabled),
            _pad: 0,
        },
        umount_backend: backend_code,
        anon_mem,
        active_scopes: active_dedup,
        umount_scopes: umount,
        skip_entries: skip,
    }
}

/// vega101 W1：创建新的空名 memfd 并封存，原子替换旧 fd（仅在启动/配置变更调用）。
pub(crate) fn refresh_global_policy() {
    let policy = collect_shared_policy(state_dir());
    match common::memfd::create_sealed_policy(&policy) {
        Ok(owned) => {
            use std::os::fd::IntoRawFd;
            let new_fd = owned.into_raw_fd();
            let old = GLOBAL_POLICY_FD.swap(new_fd, Ordering::AcqRel);
            if old >= 0 && old != new_fd {
                unsafe { libc::close(old) };
            }
            GLOBAL_POLICY_SEQ.store(policy.flags.seq, Ordering::Relaxed);
            common::memfd::set_policy_fd_env(new_fd);
        }
        Err(err) => {
            warn!("global policy memfd create failed: {err}");
        }
    }
}

/// T4：派生注入决策面直接查当前 sealed 页，命中 skip.list 则不注入。
pub(crate) fn should_skip_process_by_policy(pkg: &str, process_name: &str, uid: i32, is_server: bool) -> bool {
    let p = current_shared_policy();
    common::memfd::policy_should_skip(&p, pkg, process_name, uid, is_server)
}

/// 启动时初始化共享策略页；无文件、零 IPC，后续变更仅原子换 fd。
pub(crate) fn init_global_policy() {
    refresh_global_policy();
}

/// 每次热重载/启动读取一次；只做 trim + lowercase，非法值绝不猜。
fn refresh_umount_mode() -> UmountMode {
    let text = std::fs::read_to_string(umount_mode_path()).unwrap_or_default();
    let mode = parse_umount_mode(&text);
    UMOUNT_MODE.store(mode as u8, Ordering::Relaxed);
    // v0.5.3：切回 Off 立即关父端 socket，助手 EOF 退出，零残留进程。
    if mode == UmountMode::Off {
        crate::umount::shutdown_worker();
    }
    refresh_global_policy();
    mode
}

/// v0.6.3：特殊派生进程（app_zygote / isolated_app）与非豁免普通 App 的
/// 非标 debugfs 清理判定：普通 UID 沿用 `should_umount_uid`（尊重 Off/Custom/
/// Global 与 umount_exclude.list），isolated/app_zygote 只在 Global 模式清理。
pub(crate) fn should_cleanup_nonstd_debugfs_uid(uid: i32) -> bool {
    if common::zygote::is_isolated_app(uid as u32) {
        return current_umount_mode() == UmountMode::Global;
    }
    should_umount_uid(uid)
}

/// 双路径统一判定：eBPF RequireUmount 与注入后卸载都必须走这里，
/// 避免「全局卸载 + 已注入 App」在 loader 侧漏执行或漏计数。
pub(crate) fn should_umount_uid(uid: i32) -> bool {
    if uid < 0 || !is_umount_eligible_uid(uid as u32) {
        return false;
    }
    match current_umount_mode() {
        UmountMode::Off => false,
        UmountMode::Custom => is_umount_uid(uid),
        UmountMode::Global => !is_umount_excluded_uid(uid),
    }
}
/// v0.2.8：lifecycle 状态机。只允许任务书定义的 6 个取值。
static LIFECYCLE: OnceLock<std::sync::Mutex<String>> = OnceLock::new();
static RELOAD_COUNT: AtomicUsize = AtomicUsize::new(0);
static NESTED_ZYGOTE_SKIPPED: AtomicUsize = AtomicUsize::new(0);
/// 当前生效的 ZN 原生目标条目数（条目级，不是模块目录数）。
static ZN_COUNT: AtomicUsize = AtomicUsize::new(0);
static ZN_STAGED: OnceLock<std::sync::Mutex<Vec<RuntimeZnEntry>>> = OnceLock::new();

/// 用户态 tracepoint 兜底路径命中的嵌套 Zygote 也计入 runtime_state，
/// 与 seed 阶段共用同一计数器，便于真机验收观察跳过是否发生。
pub(crate) fn note_nested_zygote_skip() {
    NESTED_ZYGOTE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    // v0.3.0：计数器变化必须立即反映到 runtime_state；否则 WebUI 只能等下一次
    // 周期性发布，真机验收看不到「刚刚跳过了哪个嵌套 Zygote」。
    publish_runtime_state();
}

const LIFECYCLE_POST_FS: &str = "post_fs_data";
const LIFECYCLE_BOOT_WAIT: &str = "boot_wait";
const LIFECYCLE_ACTIVE: &str = "active";
const LIFECYCLE_LATE_LOAD: &str = "late_load";
const LIFECYCLE_RELOADING: &str = "reloading";
const LIFECYCLE_CIRCUIT_OPEN: &str = "circuit_open";

fn lifecycle_slot() -> &'static std::sync::Mutex<String> {
    LIFECYCLE.get_or_init(|| std::sync::Mutex::new(LIFECYCLE_BOOT_WAIT.to_string()))
}

fn lifecycle_value() -> String {
    lifecycle_slot().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// 设置 lifecycle；非法值不落盘，保持上一状态，避免 WebUI 出现未定义字段。
fn set_lifecycle(value: &str) {
    if !matches!(value,
        LIFECYCLE_POST_FS | LIFECYCLE_BOOT_WAIT | LIFECYCLE_ACTIVE
        | LIFECYCLE_LATE_LOAD | LIFECYCLE_RELOADING | LIFECYCLE_CIRCUIT_OPEN) {
        return;
    }
    *lifecycle_slot().lock().unwrap_or_else(|e| e.into_inner()) = value.to_string();
}

/// 启动时按脚本传入的阶段选择 lifecycle；late-load 必须显式标记，
/// 普通开机默认 boot_wait，seed 完成后切 active。
fn init_lifecycle() {
    let explicit = std::env::var("ZLB_LIFECYCLE").unwrap_or_default();
    let value = if matches!(explicit.as_str(),
        LIFECYCLE_POST_FS | LIFECYCLE_BOOT_WAIT | LIFECYCLE_ACTIVE
        | LIFECYCLE_LATE_LOAD | LIFECYCLE_RELOADING | LIFECYCLE_CIRCUIT_OPEN) {
        explicit
    } else if std::env::var("ZLB_LATE_LOAD").ok().as_deref() == Some("1")
        || std::path::Path::new("/dev/.zloader/lsposed/late_load.flag").exists()
        || std::path::Path::new("/debug_ramdisk/zloader-lsposed/late_load.flag").exists() {
        LIFECYCLE_LATE_LOAD.to_string()
    } else if std::path::Path::new("/dev/.zloader/lsposed/boot_stage_ok").exists()
        || std::path::Path::new("/debug_ramdisk/zloader-lsposed/boot_stage_ok").exists() {
        LIFECYCLE_BOOT_WAIT.to_string()
    } else {
        LIFECYCLE_POST_FS.to_string()
    };
    set_lifecycle(&value);
}

fn unix_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_atomic(path: &str, body: &str) {
    if let Some(dir) = std::path::Path::new(path).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = format!("{path}.tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

fn current_scope_count() -> usize {
    if SCOPE_COUNT_READY.load(Ordering::Relaxed) {
        return SCOPE_COUNT.load(Ordering::Relaxed);
    }
    if let Some(lock) = LSPOSED_UID_CACHE.get() {
        if let Ok(guard) = lock.read() {
            return guard.len();
        }
    }
    std::fs::read_to_string(format!("{}/allow.list", state_dir()))
        .map(|text| text.lines().filter(|l| {
            let s = l.split('#').next().unwrap_or("").trim();
            !s.is_empty()
        }).count())
        .unwrap_or(0)
}

fn telem_u64(key: i32) -> u64 {
    TELEM_MAP
        .get()
        .and_then(|m| {
            let g = m.lock().unwrap_or_else(|e| e.into_inner());
            g.get(&key, 0).ok()
        })
        .unwrap_or(0)
}

fn telem_line() -> String {
    let counters = [
        TELEM_ZYGOTE_FORK, TELEM_TP_HIT, TELEM_TP_SKIP_UID,
        TELEM_TP_SKIP_NESTED, TELEM_UPROBE_HIT, TELEM_NATIVE_EXEC_HIT,
        TELEM_EMIT_FAIL,
    ];
    let c: Vec<u64> = counters.iter().map(|k| telem_u64(*k)).collect();
    let kb: Vec<u64> = (0..4).map(|i| telem_u64(TELEM_KERNEL_BUCKET_BASE + i)).collect();
    let eb: Vec<u64> = (0..5)
        .map(|i| E2E_BUCKETS[i].load(Ordering::Relaxed))
        .collect();
    let hit = c[1].saturating_add(c[4]).saturating_add(c[5]);
    let skip = c[2].saturating_add(c[3]);
    format!(
        "telem=fork={},tp={},skip_uid={},skip_nested={},uprobe={},native={},emit_fail={},hit={hit},skip={skip},kb={},{},{},{},eb={},{},{},{},{}\n",
        c[0], c[1], c[2], c[3], c[4], c[5], c[6],
        kb[0], kb[1], kb[2], kb[3],
        eb[0], eb[1], eb[2], eb[3], eb[4],
    )
}

/// 用户态从 ZYGOTE_CHILDREN 正 pid 条目读取内核 SIGSTOP 时刻（毫秒）。
pub(crate) fn injection_start_ms(pid: i32) -> u32 {
    TELEM_MAP
        .get()
        .and_then(|m| {
            let g = m.lock().unwrap_or_else(|e| e.into_inner());
            g.get(&pid, 0).ok()
        })
        .map(child_stop_ms)
        .unwrap_or(0)
}

/// 在 Tracee::drop（detach 恢复）时汇总真实端到端耗时。
pub(crate) fn note_inject_latency(delta_ms: u64) {
    let idx = e2e_latency_bucket(delta_ms);
    E2E_BUCKETS[idx].fetch_add(1, Ordering::Relaxed);
}

/// 原子更新 runtime_state：临时文件写入 + rename，不做破坏性清理。
pub(crate) fn runtime_version_label() -> String {
    let mut cands = Vec::new();
    if let Ok(m) = std::env::var("ZLOADER_MODDIR") {
        if !m.trim().is_empty() {
            cands.push(std::path::PathBuf::from(m).join("module.prop"));
        }
    }
    cands.push(std::path::PathBuf::from("/data/adb/modules/zloader_core/module.prop"));
    cands.push(std::path::PathBuf::from("/data/adb/modules_update/zloader_core/module.prop"));
    cands.push(std::path::PathBuf::from("/data/adb/modules/zloader/module.prop"));
    for p in cands {
        if let Ok(t) = std::fs::read_to_string(p) {
            for line in t.lines() {
                if let Some(v) = line.trim().strip_prefix("version=") {
                    let v = v.trim();
                    if !v.is_empty() { return v.to_string(); }
                }
            }
        }
    }
    RUNTIME_VERSION.to_string()
}

fn runtime_state_body(
    mode: &str, loader_mode: &str, circuit: bool, crash_count: usize,
    scope_count: usize, lifecycle: &str, nested_zygote_skipped: usize,
    reload_count: usize, zn_modules: usize, btf: bool,
    umount_mode: &str, umount_scope: usize, umount_exclude_scope: usize,
    umount_checked: usize, umount_ok: usize,
    umount_worker: &str, umount_avg_us: u64, inject_avg_us: u64,
    inject_samples: usize, inject_p50_us: u64, inject_p95_us: u64,
    inject_p99_us: u64, quarantined: usize,
    origin: &str, native_skip: u64,
) -> String {
    let runtime_ver = runtime_version_label();
    let ksu_protocol = ksu_protocol_label();
    let nonstd_debugfs_umount_hits = NONSTD_DEBUGFS_UMOUNT_HITS.load(Ordering::Relaxed);
    let isolated_skip_count = isolated_skip_count();
    // Debug 版保留微秒级六段分段计时；普通版不输出逐段遥测行，避免冗余。
    #[cfg(feature = "zld-debug")]
    let seg_line = format!("{}\n", crate::monitor::inject_seg_line());
    #[cfg(not(feature = "zld-debug"))]
    let seg_line = String::new();
    format!(
        "version={runtime_ver}\nmode={mode}\nksu_protocol={ksu_protocol}\nloader_mode={loader_mode}\nbtf={}\npage_size={}\ncircuit_open={}\nscope_count={scope_count}\nzn_modules={zn_modules}\n{}crash_count={crash_count}\nlifecycle={lifecycle}\nnested_zygote_skipped={nested_zygote_skipped}\nreload_count={reload_count}\numount_mode={umount_mode}\numount_scope={umount_scope}\numount_exclude_scope={umount_exclude_scope}\numount_checked={umount_checked}\numount_ok={umount_ok}\nnonstd_debugfs_umount_hits={nonstd_debugfs_umount_hits}\nisolated_skip_count={isolated_skip_count}\numount_worker={umount_worker}\numount_avg_us={umount_avg_us}\ninject_avg_us={inject_avg_us}\ninject_samples={inject_samples}\ninject_p50_us={inject_p50_us}\ninject_p95_us={inject_p95_us}\ninject_p99_us={inject_p99_us}\nquarantined_count={quarantined}\n{}uid1000_skip={}\norigin={origin}\nnative_skip={native_skip}\ndaemon_pid={}\npid_hide={}\nupdated_at={}\n",
        if btf { 1 } else { 0 }, runtime_page_size(), if circuit { 1 } else { 0 }, telem_line(),
        seg_line, crate::monitor::uid1000_skip_count(),
        std::process::id(), crate::pid_hide::status_label(), unix_epoch()
    )
}

/// 原子更新 runtime_state：临时文件写入 + rename，不做破坏性清理。
pub(crate) fn publish_runtime_state() {
    let mode = RUNTIME_MODE.get().map(String::as_str).unwrap_or("unknown");
    let loader_mode = if loader::use_elf_loader_enabled() { "elf_loader" } else { "default" };
    let circuit = CIRCUIT_OPEN.load(Ordering::Relaxed);
    let crash_count = CRASH_COUNT.load(Ordering::Relaxed);
    let (inject_samples, inject_p50_us, inject_p95_us, inject_p99_us) = inject_percentiles3_us();
    let body = runtime_state_body(
        mode, loader_mode, circuit, crash_count, current_scope_count(),
        &lifecycle_value(), NESTED_ZYGOTE_SKIPPED.load(Ordering::Relaxed),
        RELOAD_COUNT.load(Ordering::Relaxed), ZN_COUNT.load(Ordering::Relaxed),
        BTF_READY.load(Ordering::Relaxed),
        umount_mode_label(current_umount_mode()), umount_scope_count(),
        umount_exclude_scope_count(),
        UMOUNT_CHECKED_COUNT.load(Ordering::Relaxed),
        UMOUNT_OK_COUNT.load(Ordering::Relaxed),
        crate::umount::umount_worker_mode().label(),
        umount_avg_us(),
        inject_avg_us(),
        inject_samples,
        inject_p50_us,
        inject_p95_us,
        inject_p99_us,
        crate::quarantine::count(),
        runtime_origin(),
        native_skip_count(),
    );
    write_atomic(&format!("{}/runtime_state", state_dir()), &body);
}

/// v0.5.2：卸载检查/成功的状态发布。Custom 立即刷新；Global 用单调时钟
/// 2 秒节流合并落盘，避免后台多 App 拉起时写临时文件 + rename 的风暴。
pub(crate) fn publish_runtime_state_for_umount() {
    if current_umount_mode() == UmountMode::Custom {
        publish_runtime_state();
        return;
    }
    let now = monotonic_millis();
    let last = UMOUNT_STATE_LAST_MS.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < 2_000 {
        return;
    }
    if UMOUNT_STATE_LAST_MS
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        publish_runtime_state();
    }
}

fn write_circuit_state(crash_count: usize) {
    let body = format!(
        "timestamp={}\ncrash_count={crash_count}\nwindow_secs={}\n",
        unix_epoch(),
        BOOTLOOP_DETECT_DURATION.as_secs()
    );
    write_atomic(&format!("{}/circuit_open.state", state_dir()), &body);
    CIRCUIT_OPEN.store(true, Ordering::Relaxed);
    CRASH_COUNT.store(crash_count, Ordering::Relaxed);
    publish_runtime_state();
}

fn bump_rlimit() {
    if let Err(err) = setrlimit(Resource::RLIMIT_MEMLOCK, RLIM_INFINITY, RLIM_INFINITY) {
        error!("failed to remove limit on locked memory: {}", err);
    }
}

#[cfg(test)]
mod event_ring_tests {
    use super::*;

    #[test]
    fn persisted_event_ring_caps_at_50_and_keeps_newest() {
        let dir = std::env::temp_dir().join(format!("zl_event_ring_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vd = dir.to_str().unwrap().to_string();
        record_runtime_event_to(&vd, "bogus", 1, 10000, "bad.pkg", "ignored");
        assert!(!dir.join("recent_events.jsonl").exists());
        for i in 0..60 {
            let kind = if i % 3 == 0 { "isolated" } else { "inject" };
            record_runtime_event_to(&vd, kind, i, 10000 + i as u32, "com.demo.app", "unit");
        }
        let json = recent_events_json(&vd);
        assert!(json.starts_with('[') && json.ends_with(']'), "{json}");
        assert_eq!(json.matches("\"kind\":").count(), MAX_RECENT_EVENTS, "ring size");
        assert!(json.contains("\"pid\":59"), "newest kept");
        assert!(!json.contains("\"pid\":9,"), "oldest dropped");
        assert!(json.contains("\"kind\":\"isolated\""));
        record_lifecycle_event_to(&vd, "hma_web", "com.demo.app", 4242, 10288, "postAppSpecialize", "dlclose_requested", "module_id=hma_web pkg=com.demo.app pid=4242 stage=postAppSpecialize");
        record_lifecycle_event_to(&vd, "hma_web", "com.demo.app", 4242, 10288, "postAppSpecialize", "dlclose_requested", "module_id=hma_web pkg=com.demo.app pid=4242 stage=postAppSpecialize");
        record_lifecycle_event_to(&vd, "fusehide", "com.demo.app", 4242, 10288, "onLoad", "init_failed", "module_id=fusehide pkg=com.demo.app pid=4242 stage=onLoad");
        let json2 = recent_events_json(&vd);
        assert_eq!(json2.matches("\"kind\":\"lifecycle\"").count(), 2, "dedup lifecycle: {json2}");
        assert!(json2.contains("\"module_id\":\"hma_web\"") && json2.contains("\"reason\":\"dlclose_requested\""));
        assert!(json2.contains("\"stage\":\"onLoad\"") && json2.contains("\"reason\":\"init_failed\""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn debugfs_burst_keeps_lifecycle_and_inject_events() {
        let dir = std::env::temp_dir().join(format!("zl_event_quota_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vd = dir.to_str().unwrap().to_string();
        record_lifecycle_event_to(
            &vd, "hma_web", "com.demo.app", 4242, 10288,
            "postAppSpecialize", "dlclose_requested",
            "module_id=hma_web pkg=com.demo.app pid=4242 stage=postAppSpecialize",
        );
        record_runtime_event_to(&vd, "inject", 111, 10001, "com.demo.app", "kept-inject");
        for i in 0..60 {
            record_runtime_event_to(&vd, "debugfs", i, 0, "", &format!("burst-{i}"));
        }
        let json = recent_events_json(&vd);
        assert!(json.contains("\"kind\":\"lifecycle\""), "{json}");
        assert!(json.contains("\"module_id\":\"hma_web\""), "{json}");
        assert!(json.contains("\"kind\":\"inject\"") && json.contains("\"pid\":111"), "{json}");
        let dbg = json.matches("\"kind\":\"debugfs\"").count();
        assert_eq!(dbg, MAX_DEBUGFS_RECENT_EVENTS, "debugfs quota enforced: {json}");
        assert!(json.contains("burst-59"), "newest debugfs kept");
        assert!(!json.contains("burst-39"), "older debugfs evicted");
        assert_eq!(json.matches("\"kind\":").count(), MAX_DEBUGFS_RECENT_EVENTS + 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
