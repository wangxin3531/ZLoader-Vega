use std::{env, mem, process};

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::{c_char, CString};
use std::mem::size_of;

use std::sync::{Arc, OnceLock, RwLock};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::os::unix::fs::MetadataExt;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use aya::{Btf, Ebpf, EbpfLoader, include_bytes_aligned};

use aya::maps::{AsyncPerfEventArray, RingBuf, IterableMap};
use aya::maps::MapData;
use bytes::BytesMut;
use aya::programs::{FExit, KProbe, TracePoint, UProbe};
use aya::programs::fexit::FExitLinkId;
use aya::programs::kprobe::KProbeLinkId;
use aya::programs::trace_point::TracePointLinkId;
use aya_log::EbpfLogger;
use libloading::{Library, Symbol};
use log::{debug, error, info, warn};

use nix::libc;
use nix::libc::RLIM_INFINITY;
use nix::sys::resource::{Resource, setrlimit};
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;

use tokio::io::unix::AsyncFd;
use tokio::task;

use ebpf_common::{EbpfEvent, UID_KEY_TAG, ALLOW_ALL_KEY,
                  VAL_ZYGOTE, BIT_INJECT, BIT_LOAD_PRIMARY, BIT_UMOUNT, VAL_ALLOW_ALL,
                  VAL_UMOUNT_ALL, is_umount_eligible_uid,
                  BIT_NATIVE_ARMED, BIT_NATIVE_INJECT, NATIVE_ARMED_KEY,
                  fnv1a_comm, native_hash_key,
                  TELEM_ZYGOTE_FORK, TELEM_TP_HIT, TELEM_TP_SKIP_UID,
                  TELEM_TP_SKIP_NESTED, TELEM_UPROBE_HIT, TELEM_NATIVE_EXEC_HIT,
                  TELEM_EMIT_FAIL, TELEM_KERNEL_BUCKET_BASE,
                  child_stop_ms, e2e_latency_bucket};
use common::zn_manifest::{self, RuntimeZnEntry, ZnSelector};

use common::circuit::CircuitBreaker;
use crate::{loader, symbols};
use crate::loader::BridgeConfig;
use crate::symbols::ArgCounter;

const BOOTLOOP_DETECT_DURATION: Duration = Duration::from_mins(5);
const BOOTLOOP_DETECT_THRESHOLD: usize = 3;
// R6：主动软重启后 zygote 会成对退出（旧 zygote + zygote64），20 秒内不累计熔断；
// 非主动软重启的同批成对退出另用 3 秒防抖，避免一次重启被算成两次崩溃。
const SOFT_REBOOT_GRACE_SECS: u64 = 20;
const ZYGOTE_CRASH_PAIR_DEBOUNCE: Duration = Duration::from_secs(3);
const RUNTIME_VERSION: &str = "v0.5.6";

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
static UMOUNT_STATE_LAST_MS: AtomicU64 = AtomicU64::new(0);
static MONO_START: OnceLock<Instant> = OnceLock::new();

fn monotonic_millis() -> u64 {
    MONO_START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

fn parse_umount_mode(text: &str) -> UmountMode {
    match text.trim().to_ascii_lowercase().as_str() {
        "custom" => UmountMode::Custom,
        "global" => UmountMode::Global,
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

/// 每次热重载/启动读取一次；只做 trim + lowercase，非法值绝不猜。
fn refresh_umount_mode() -> UmountMode {
    let text = std::fs::read_to_string(umount_mode_path()).unwrap_or_default();
    let mode = parse_umount_mode(&text);
    UMOUNT_MODE.store(mode as u8, Ordering::Relaxed);
    // v0.5.3：切回 Off 立即关父端 socket，助手 EOF 退出，零残留进程。
    if mode == UmountMode::Off {
        crate::umount::shutdown_worker();
    }
    mode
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
        || std::path::Path::new("/dev/zloader-lsposed/late_load.flag").exists()
        || std::path::Path::new("/debug_ramdisk/zloader-lsposed/late_load.flag").exists() {
        LIFECYCLE_LATE_LOAD.to_string()
    } else if std::path::Path::new("/dev/zloader-lsposed/boot_stage_ok").exists()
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
fn runtime_state_body(
    mode: &str, loader_mode: &str, circuit: bool, crash_count: usize,
    scope_count: usize, lifecycle: &str, nested_zygote_skipped: usize,
    reload_count: usize, zn_modules: usize, btf: bool,
    umount_mode: &str, umount_scope: usize, umount_exclude_scope: usize,
    umount_checked: usize, umount_ok: usize,
    umount_worker: &str, umount_avg_us: u64, inject_avg_us: u64,
    inject_samples: usize, inject_p50_us: u64, inject_p95_us: u64, quarantined: usize,
    origin: &str, native_skip: u64,
) -> String {
    format!(
        "version={RUNTIME_VERSION}\nmode={mode}\nloader_mode={loader_mode}\nbtf={}\npage_size={}\ncircuit_open={}\nscope_count={scope_count}\nzn_modules={zn_modules}\n{}crash_count={crash_count}\nlifecycle={lifecycle}\nnested_zygote_skipped={nested_zygote_skipped}\nreload_count={reload_count}\numount_mode={umount_mode}\numount_scope={umount_scope}\numount_exclude_scope={umount_exclude_scope}\numount_checked={umount_checked}\numount_ok={umount_ok}\numount_worker={umount_worker}\numount_avg_us={umount_avg_us}\ninject_avg_us={inject_avg_us}\ninject_samples={inject_samples}\ninject_p50_us={inject_p50_us}\ninject_p95_us={inject_p95_us}\nquarantined_count={quarantined}\norigin={origin}\nnative_skip={native_skip}\nupdated_at={}\n",
        if btf { 1 } else { 0 }, runtime_page_size(), if circuit { 1 } else { 0 }, telem_line(), unix_epoch()
    )
}

/// 原子更新 runtime_state：临时文件写入 + rename，不做破坏性清理。
pub(crate) fn publish_runtime_state() {
    let mode = RUNTIME_MODE.get().map(String::as_str).unwrap_or("unknown");
    let loader_mode = if loader::use_elf_loader_enabled() { "elf_loader" } else { "default" };
    let circuit = CIRCUIT_OPEN.load(Ordering::Relaxed);
    let crash_count = CRASH_COUNT.load(Ordering::Relaxed);
    let (inject_samples, inject_p50_us, inject_p95_us) = inject_percentiles_us();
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EventBackend {
    RingBuf,
    PerfEventArray,
}

/// v0.3.5：BTF 自适应。aya 默认自动吃 `/sys/kernel/btf/vmlinux`；内核没有
/// BTF 或 CO-RE 重定位失败时，显式 `btf(None)` 再试一次，走偏移/无 BTF 路径。
fn load_blob_with_btf_fallback(data: &[u8], btf_ready: bool) -> Result<Ebpf> {
    match Ebpf::load(data) {
        Ok(b) => Ok(b),
        Err(err) => {
            let raw = format!("{err:#}");
            let low = raw.to_lowercase();
            let btf_related = low.contains("btf")
                || low.contains("co-re")
                || low.contains("core relocation")
                || low.contains("relocation");
            if btf_ready && !btf_related {
                return Err(err.into());
            }
            warn!("eBPF 加载失败，尝试无 BTF 模式：{raw}");
            crate::loader::tlog(format!("ebpf: BTF 加载失败，切无 BTF 重试（{raw}）"));
            let mut loader = EbpfLoader::new();
            loader.btf(None);
            loader
                .load(data)
                .context("无 BTF 模式重试仍失败")
        }
    }
}

/// v0.2.1：先载默认 RingBuf 字节码；内核不支持 RingBuf（EINVAL / ENOSYS /
/// EOPNOTSUPP 等）时自动改载 perf-channel 字节码，避免 5.10 裁剪内核上直接退出。
fn load_ebpf(btf_ready: bool) -> Result<(Ebpf, EventBackend)> {
    let ring_data = include_bytes_aligned!(
        concat!(
            env!("PROJECT_ROOT"),
            "/target/",
            env!("EBPF_TARGET"),
            "/",
            env!("PROFILE"),
            "/zloader-ebpf-ringbuf"
        )
    );

    match load_blob_with_btf_fallback(ring_data, btf_ready) {
        Ok(b) => Ok((b, EventBackend::RingBuf)),
        Err(err) => {
            let raw = format!("{err:#}");
            let low = raw.to_lowercase();
            let unsupported = low.contains("einval")
                || low.contains("invalid argument")
                || low.contains("enosys")
                || low.contains("eopnotsupp")
                || low.contains("not supported")
                || low.contains("unsupported");
            if !unsupported {
                return Err(err.into());
            }

            warn!("RingBuf 字节码加载失败（{raw}），尝试 PerfEventArray 备选字节码");
            crate::loader::tlog(format!(
                "ebpf: RingBuf 不受支持，切换 PerfEventArray 字节码（{raw}）"
            ));

            let perf_data = include_bytes_aligned!(
                concat!(
                    env!("PROJECT_ROOT"),
                    "/target/",
                    env!("EBPF_TARGET"),
                    "/",
                    env!("PROFILE"),
                    "/zloader-ebpf-perf"
                )
            );
            let b = load_blob_with_btf_fallback(perf_data, btf_ready)
                .context("PerfEventArray 备选字节码也加载失败")?;
            Ok((b, EventBackend::PerfEventArray))
        }
    }
}

/// eBPF 加载失败的**中文可读诊断**。
///
/// 老内核 / 厂商魔改内核上，aya 的原始报错是英文而且埋在多层 anyhow 链里，
/// 用户在 zloader.out 里根本看不出"是内核不支持 RingBuf 还是 SELinux 拦了"。
/// 这里按关键词归类，给出"原因 + 建议"，再原样附上原始错误供开发者排查。
fn diagnose_ebpf_failure(e: &anyhow::Error) -> String {
    let raw = format!("{e:#}");
    let low = raw.to_lowercase();

    let hint = if low.contains("ringbuf") || low.contains("ring buffer") || low.contains("ring_buf") {
        "内核不支持 BPF Ring Buffer（需 Linux 5.8+，Android 12+ 内核通常具备）。\
         旧内核请改用 perf_event_array 事件通道的兼容构建。"
    } else if low.contains("lruhash") || low.contains("lru_hash") || low.contains("lru") {
        "内核不支持 BPF_MAP_TYPE_LRU_HASH。旧内核请改用 BPF_MAP_TYPE_HASH（需自行处理容量上限）。"
    } else if low.contains("uprobe") || low.contains("u_probe") || low.contains("uprobes") {
        "内核不支持 uprobe（CONFIG_UPROBES / CONFIG_KPROBE_EVENTS 未开启），无法在 ART 函数上下断点。"
    } else if low.contains("operation not permitted")
        || low.contains("eperm")
        || low.contains("permission denied")
        || low.contains("eacces")
    {
        "无权限加载 eBPF：内核未允许 root 加载 BPF，或 SELinux 拒绝了 bpf 系统调用。\
         请确认内核 bpf 未设 unprivileged_bpf_disabled=2，且 sepolicy 允许本域 bpf { map_create prog_load }。"
    } else if low.contains("not supported")
        || low.contains("unsupported")
        || low.contains("einval")
        || low.contains("invalid argument")
        || low.contains("unknown")
    {
        "内核版本过低或缺少所需 BPF 特性（tracepoint / uprobe / map 类型），无法加载本模块的 eBPF 程序。"
    } else {
        "eBPF 程序加载失败，具体原因见下方原始错误。"
    };

    format!(
        "【ZLoader 启动失败】eBPF 无法加载：{hint}\n\
         原始错误：{raw}\n\n\
         {}",
        crate::compat::KERNEL_CONFIG_HINTS
    )
}

/// 把致命诊断同时写到 stderr（= zloader.out 的重定向目标）和状态目录，
/// 保证换机器/手工起进程时也能看到"为什么没起来"。
fn report_fatal(msg: &str) {
    use std::io::Write;
    eprintln!("{msg}");
    let _ = std::io::stderr().flush();
    let dir = state_dir();
    for path in [
        format!("{dir}/zloader.out"),
        format!("{dir}/zloader.exit"),
        "/data/adb/zloader-vector/zloader.out".to_string(),
        "/data/adb/zloader-vector/zloader.exit".to_string(),
    ] {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{msg}");
            let _ = f.flush();
            break;
        }
    }
}


fn attach_tracepoint(bpf: &mut Ebpf, category: &str, name: &str) -> Result<TracePointLinkId> {
    let program_name = &format!("handle_{category}_{name}");
    let program: &mut TracePoint = bpf.program_mut(program_name).unwrap().try_into()?;

    program.load().context(format!("failed to load program {program_name}"))?;

    program.attach(category, name)
        .context(format!("failed to attach tracepoint: {category}/{name}"))
}





/// 把"启动时已经在跑"的 zygote 直接写进 eBPF 的 ZYGOTE_PID 集合。
///
/// 为什么需要：
///   * 注入器如果在 zygote 改名之后才起来（手动重启、模块热更新、重启后时序错开），
///     task_rename 钩子就永远等不到事件，ZYGOTE_PID 一直是空的，
///     后面所有 fork 都会被挡掉，表现为"注入器活着但一条日志都没有"。
///   * 调试时也不用每次重启手机。
///
/// 判断用 cmdline 而不是 comm：Android 12+ 的 zygote 主线程名字会被 ART 改成 "main"，
/// /proc/<pid>/comm 读出来是 main（2026-11-09 RMX5060 实测），cmdline 才是 zygote64。
/// 状态目录：阶段 1 模块用 zloader-probe，阶段 2 用 zloader-vector。
/// 之前把 allow.list / seed.log 路径写死成 zloader-probe，
/// 导致阶段 2 的白名单根本没被读到（uid 集合空 → 一个进程都不注入）。
pub(crate) fn state_dir() -> &'static str {
    // v0.2.1：优先 ZLOADER_VARDIR（临时 Root / 独立目录），未设置时再按老路径探测。
    static DIR: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        if let Ok(v) = env::var("ZLOADER_VARDIR") {
            let t = v.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
        const CANDIDATES: [&str; 2] = ["/data/adb/zloader-vector", "/data/adb/zloader-probe"];
        for d in CANDIDATES {
            if std::path::Path::new(d).exists() {
                return d.to_string();
            }
        }
        CANDIDATES[1].to_string()
    })
    .as_str()
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// R6：主动软重启窗口。`soft_reboot_prep.sh --reboot` 在 `ctl.restart zygote`
/// 前写入 unix 秒；20 秒内zygote 成对退出属于预期，不累计熔断。
pub(crate) fn is_recent_soft_reboot(state_dir: &str, now_secs: u64) -> bool {
    let path = format!("{}/soft_reboot.ts", state_dir.trim_end_matches('/'));
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return false;
    };
    let Ok(ts) = raw.trim().parse::<u64>() else {
        return false;
    };
    now_secs >= ts && now_secs - ts <= SOFT_REBOOT_GRACE_SECS
}

/// 非主动软重启下，距上一次真正计数的崩溃不足 3 秒视为同一批成对退出。
fn is_same_zygote_crash_batch(last: Option<Instant>, now: Instant) -> bool {
    last.and_then(|t| now.checked_duration_since(t))
        .map(|d| d < ZYGOTE_CRASH_PAIR_DEBOUNCE)
        .unwrap_or(false)
}
/// 无 XP 框架时返回 None，调用方不得再硬塞 `vector_zd`。
pub(crate) fn active_primary_framework_id() -> Option<String> {
    for path in [
        "/dev/zloader-lsposed/primary_framework.id",
        "/debug_ramdisk/zloader-lsposed/primary_framework.id",
    ] {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let id = raw.trim();
            if !id.is_empty() {
                return Some(id.to_string());
            }
        }
    }
    None
}

// ============================================================================
// v1.4.4：随第三方 Zygisk 模块启用的目标进程自动扩白名单
//
// 背景：FuseHide 这类模块必须在 MediaProvider（com.android.providers.media.module）
// 里跑，HMA-OSS 必须在 system_server（uid 1000）里跑，但它们不一定会把作用域
// 自己同步到 allow.list —— 用户开了模块却完全没注入，表现为"模块已启用、无效果"。
//
// 这里从 enabled_modules.list 反推必需的目标，作为**内存里的附加条目**参与
// eBPF 白名单计算；不写回 allow.list（那是 Vector-ZD 推下来的作用域，
// 不应被我们污染）。
// ============================================================================

/// v0.2.1 审计尾项：候选路径动态拼接，优先当前 state_dir()（跟随 ZLOADER_VARDIR），
/// 再回退历史 /data/adb 与两个 tmpfs 镜像位置。
fn enabled_module_list_candidates() -> Vec<String> {
    let mut out = vec![format!("{}/enabled_modules.list", state_dir())];
    for p in [
        "/data/adb/zloader-vector/enabled_modules.list",
        "/dev/zloader-lsposed/enabled_modules.list",
        "/debug_ramdisk/zloader-lsposed/enabled_modules.list",
    ] {
        if !out.iter().any(|x| x == p) {
            out.push(p.to_string());
        }
    }
    out
}

/// 读已启用的 Zygisk 模块 ID（去重、忽略注释与空行）。
fn enabled_module_ids() -> Vec<String> {
    let mut text: Option<String> = None;
    for p in enabled_module_list_candidates() {
        if let Ok(t) = std::fs::read_to_string(&p) {
            text = Some(t);
            break;
        }
    }
    let Some(text) = text else { return Vec::new() };
    let mut out: Vec<String> = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if !out.iter().any(|x| x == l) {
            out.push(l.to_string());
        }
    }
    out
}

/// 包名合法性：至少一个点，只允许 [A-Za-z0-9._]，不含 `/`。
fn plausible_package(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 127
        && name.contains('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
}

/// 从 `injector.toml` 里尽最大努力抠出目标包名。
///
/// **v0.1-beta 起只在 `omk_expand_scoop.flag` 存在时才会被调用**：默认路径完全不读
/// 这个文件，普通 App 的包名没有机会进白名单。
///
/// 不引入 toml 依赖：只认 `package = "x"` / `packages = ["a", "b"]` / `scoop = ["a@0"]` 这类行，
/// 抠不到就跳过（Oh My Keymint 也支持运行时选择，不阻塞其余逻辑）。
///
/// `scoop` 是 Oh My Keymint 实际写出的键名（`scoop = ["com.android.settings@0"]`），
/// 早期只看 `package*` 的版本会把它整条漏掉，于是钥匙串目标永远进不了白名单。
/// 值里的 `@user_id` 是工作资料后缀，不是包名的一部分，先摘掉再校验。
fn packages_from_injector_toml(path: &str) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else { return Vec::new() };
    let mut out: Vec<String> = Vec::new();
    // 跨行数组状态：`scoop = [` 之后的行都属于数组，直到遇到 `]`。
    // OMK 实际写出的就是多行形式，只按行解析会整段漏掉。
    let mut collecting = false;

    for raw in text.lines() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }

        if collecting {
            add_quoted_targets(line, &mut out);
            if line.contains(']') {
                collecting = false;
            }
            continue;
        }

        let Some((key, val)) = line.split_once('=') else { continue };
        let k = key.trim().to_ascii_lowercase();
        if !k.contains("package") && k != "scoop" {
            continue;
        }
        let val = val.trim();
        add_quoted_targets(val, &mut out);
        // 本行开了 [ 却没闭合 -> 后续行继续收
        if val.starts_with('[') && !val.contains(']') {
            collecting = true;
        }
    }
    out
}

/// 去掉引号外的 `#` 注释。包名里不会出现 `#`，但 `"#"` 这种值不该被截断。
fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_str = !in_str,
            '#' if !in_str => return &line[..i],
            _ => {}
        }
    }
    line
}

/// 把一段文本里所有双引号包起来的值当候选包名塞进 `out`（去 `@user_id`、去重）。
fn add_quoted_targets(text: &str, out: &mut Vec<String>) {
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else { break };
        let raw = &after[..end];
        // `com.foo@0` → `com.foo`；保留原始大小写，只按 `@` 切一次
        let name = raw.split('@').next().unwrap_or("").trim();
        if plausible_package(name) && !out.iter().any(|x| x == name) {
            out.push(name.to_string());
        }
        rest = &after[end + 1..];
    }
}

/// FuckGetPriority：目标包名由它自己的 config 指定，格式是「一行一个包名」。
/// 只有配置里明确 `Enabled=1`（或 `enabled=true`）才生效——模块停用时
/// 不该继续把它的目标拉进白名单，那等于替一个没运行的模块开洞。
fn packages_from_fuckgetpriority() -> Vec<String> {
    const CANDIDATES: [&str; 3] = [
        "/data/adb/fuckgetpriority/config",
        "/data/adb/modules/fuckgetpriority/config",
        "/data/adb/modules/fuckgetpriority_zygisk/config",
    ];
    let Some(text) = CANDIDATES.iter().find_map(|p| std::fs::read_to_string(p).ok()) else {
        return Vec::new();
    };

    let mut enabled = false;
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            if k.trim().eq_ignore_ascii_case("enabled") {
                let v = v.trim().trim_matches('"').to_ascii_lowercase();
                enabled = v == "1" || v == "true" || v == "yes" || v == "on";
            }
            continue;
        }
        if plausible_package(l) && !out.iter().any(|x| x == l) {
            out.push(l.to_string());
        }
    }
    if enabled { out } else { Vec::new() }
}

/// 按已启用模块返回需要额外放行的目标（包名或 `uid:N`）。
///
/// v0.1-beta：keymint 的默认结果恒为 `["uid:1000"]`，不再随 injector.toml 的
/// `scoop` 浮动；热更新签名与首次 seed 共用本函数，两处口径天然一致。
///
/// v0.1-beta6 P3-1：模块判定从子串模糊匹配改成**精确 ID 集合**匹配。
/// 旧实现是 `modules.iter().any(|m| m.to_ascii_lowercase().contains(k))`，
/// 于是 `hmah_backup`、`oh_my_keymint_test`、`fake_fusehide` 这类完全无关的模块名
/// 也会命中，把 uid:1000 或第三方目标拉进作用域 —— 一个只为测试留下的模块名就能
/// 悄悄扩大注入面。现在只认下面这几张别名表里的**完整 ID**，新增别名只能往表里加全名。
const FUSEHIDE_IDS: [&str; 2] = ["fusehide", "zygisk_fusehide"];
const KEYMINT_IDS: [&str; 3] = ["oh_my_keymint", "oh-my-keymint", "keymint"];
const HMA_IDS: [&str; 4] = ["hmah", "hmah_oss", "hma_oss", "hma_oss_zygisk"];
const FUCKGETPRIORITY_IDS: [&str; 3] = ["fuckgetpriority", "fuckgetpriority_zygisk", "fuck_get_priority"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeOrigin {
    System,
    External,
    ModuleScope,
}

impl ScopeOrigin {
    fn label(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::External => "external",
            Self::ModuleScope => "module",
        }
    }
}

#[derive(Clone)]
struct ScopeExtra {
    entry: String,
    origin: ScopeOrigin,
    modules: Vec<String>,
}

fn push_extra(out: &mut Vec<ScopeExtra>, entry: String, origin: ScopeOrigin, module_ids: &[String]) {
    let entry = entry.trim();
    if entry.is_empty() {
        return;
    }
    if let Some(existing) = out.iter_mut().find(|e| e.entry == entry) {
        // 同一个目标被多个模块扩白时保留全部来源；系统必需上下文优先。
        if origin == ScopeOrigin::System {
            existing.origin = ScopeOrigin::System;
        }
        for id in module_ids {
            if !existing.modules.iter().any(|x| x == id) {
                existing.modules.push(id.clone());
            }
        }
        return;
    }
    out.push(ScopeExtra {
        entry: entry.to_string(),
        origin,
        modules: module_ids.to_vec(),
    });
}

/// 在已启用模块列表里按完整的 ID 别名表匹配，返回真实目录名。
fn matching_module_ids(modules: &[String], table: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for id in modules {
        let lower = id.trim().to_ascii_lowercase();
        if table.iter().any(|k| *k == lower) && !out.iter().any(|x| x == id) {
            out.push(id.clone());
        }
    }
    out
}

/// 模块 ID 只用于拼 `scopes/<id>.list`，必须挡住路径分隔符与 `..`。
fn safe_module_scope_id(id: &str) -> bool {
    let id = id.trim();
    !id.is_empty()
        && id.len() <= 128
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// 合法 `uid:N`（只接受正整数，拒绝 uid:0 / 非数字）。
fn valid_scope_uid_entry(entry: &str) -> bool {
    entry
        .strip_prefix("uid:")
        .and_then(|rest| rest.trim().parse::<u32>().ok())
        .map(|uid| uid > 0)
        .unwrap_or(false)
}

/// 直接读取已启用模块的独立作用域文件，生成 eBPF 扩白项。
///
/// 这些项只允许进入 `ScopePlan::merged`，绝不能回填 `base_entries` ——
/// `base_entries` 是 Vector-ZD 的 LSPosed 分流依据，第三方模块目标一旦混进去
/// 就会让未勾选的 App 被强制加载 `liblsposed.so`。
fn module_scope_extras(modules: &[String], scopes_dir: &std::path::Path) -> Vec<ScopeExtra> {
    let mut out: Vec<ScopeExtra> = Vec::new();
    for id in modules {
        let id = id.trim();
        if !safe_module_scope_id(id) || common::scope::is_framework_module(id) {
            continue;
        }
        let path = scopes_dir.join(format!("{id}.list"));
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        for raw in text.lines() {
            let entry = raw.split('#').next().unwrap_or("").trim();
            if entry.is_empty() || entry == "*" || entry == "@none" {
                continue;
            }
            let mapped = if entry == "system_server" || entry == "uid:1000" {
                "uid:1000".to_string()
            } else if valid_scope_uid_entry(entry) {
                entry.to_string()
            } else if plausible_package(entry) && !entry.contains("..") {
                entry.to_string()
            } else {
                continue;
            };
            push_extra(&mut out, mapped, ScopeOrigin::ModuleScope, &[id.to_string()]);
        }
    }
    out
}

/// 按已启用模块返回需要额外放行的目标，并标注来源与关联模块。
///
/// 系统必需上下文（MediaProvider / uid:1000）默认保留；外部普通 App
/// 只在 `expand_external` 或兼容的 `omk_expand_scoop.flag` 显式开启时展开。
fn extra_scope_entries(modules: &[String], expand_external: bool) -> Vec<ScopeExtra> {
    let mut out: Vec<ScopeExtra> = Vec::new();

    // 第三方模块独立作用域：只做 eBPF 白名单扩白，不参与 LSPosed 分流。
    // 必须放在系统别名之前，以便同名目标（如 FuseHide 的 MediaProvider）被
    // push_extra 升级为 system 来源，但条目本身始终留在 extras。
    let scopes_dir = std::path::PathBuf::from(format!("{}/scopes", state_dir()));
    out.extend(module_scope_extras(modules, &scopes_dir));

    // Zygisk - FuseHide：挂 MediaProvider 的 FUSE worker（系统必需上下文）
    let fusehide = matching_module_ids(modules, &FUSEHIDE_IDS);
    if !fusehide.is_empty() {
        for p in [
            "com.android.providers.media.module",
            "com.google.android.providers.media.module",
        ] {
            push_extra(&mut out, p.to_string(), ScopeOrigin::System, &fusehide);
        }
    }

    // Oh My Keymint：默认只放行系统侧上下文；injector.toml 目标必须由
    // expand_external 或历史 omk_expand_scoop.flag 显式打开。
    let keymint = matching_module_ids(modules, &KEYMINT_IDS);
    if !keymint.is_empty() {
        let omk_expand = common::scope::expand_flag_present(common::scope::OMK_EXPAND_FLAG);
        let expand = expand_external || omk_expand;
        let targets = if expand {
            packages_from_injector_toml(common::scope::OMK_INJECTOR_TOML)
        } else {
            Vec::new()
        };
        for e in common::scope::keymint_scope(expand, &targets) {
            let origin = if e == common::scope::SYSTEM_SERVER_ENTRY {
                ScopeOrigin::System
            } else {
                ScopeOrigin::External
            };
            push_extra(&mut out, e, origin, &keymint);
        }
    }

    // HMA-OSS：必须在 system_server（uid 1000）里完成 dex 加载
    let hma = matching_module_ids(modules, &HMA_IDS);
    if !hma.is_empty() {
        push_extra(&mut out, "uid:1000".to_string(), ScopeOrigin::System, &hma);
    }

    // FuckGetPriority：外部配置里的普通 App 名单，统一受 expand_external 总闸控制。
    let fgp = matching_module_ids(modules, &FUCKGETPRIORITY_IDS);
    if !fgp.is_empty() {
        for p in common::scope::external_app_scope(
            expand_external,
            &packages_from_fuckgetpriority(),
        ) {
            push_extra(&mut out, p, ScopeOrigin::External, &fgp);
        }
    }

    out
}

/// 一次 seed / 热更新 / scope.sock 的完整作用域计划。
struct ScopePlan {
    /// 原始 allow.list 条目（已去注释/空行/重复），用于 LSPosed 分流。
    base_entries: Vec<String>,
    /// allow.list + 已启用的系统/外部扩白条目，已按 deny.list 过滤。
    merged: Vec<String>,
    /// 实际保留的扩白条目（含来源标签）。
    extras: Vec<ScopeExtra>,
    /// 被 deny.list 命中的条目。
    denied: Vec<String>,
    expand_external: bool,
}

fn read_deny_entries() -> Vec<String> {
    let path = format!("{}/{}", state_dir(), common::scope::DENY_LIST_NAME);
    std::fs::read_to_string(path)
        .map(|text| common::scope::parse_scope_entries(&text))
        .unwrap_or_default()
}

fn scope_plan(allow_text: &str, expand_external: bool) -> ScopePlan {
    let deny_entries = read_deny_entries();
    let modules = enabled_module_ids();
    let extras_all = extra_scope_entries(&modules, expand_external);
    scope_plan_with_extras(allow_text, &deny_entries, extras_all, expand_external)
}

/// 纯函数核心：`base_entries` 只从 allow.list 来；`extras` 只并入 `merged`。
fn scope_plan_with_extras(
    allow_text: &str,
    deny_entries: &[String],
    extras_all: Vec<ScopeExtra>,
    expand_external: bool,
) -> ScopePlan {
    let base_entries = common::scope::parse_scope_entries(allow_text);
    let (base_kept, base_denied) = common::scope::apply_deny_list(&base_entries, deny_entries);
    let extra_text: Vec<String> = extras_all.iter().map(|e| e.entry.clone()).collect();
    let (extra_kept, extra_denied) = common::scope::apply_deny_list(&extra_text, &deny_entries);
    let extras: Vec<ScopeExtra> = extras_all
        .into_iter()
        .filter(|e| extra_kept.iter().any(|x| x == &e.entry))
        .collect();

    let mut merged = base_kept.clone();
    for e in &extras {
        if !merged.iter().any(|x| x == &e.entry) {
            merged.push(e.entry.clone());
        }
    }

    let mut denied = base_denied;
    for d in extra_denied {
        if !denied.iter().any(|x| x == &d) {
            denied.push(d);
        }
    }

    ScopePlan { base_entries: base_kept, merged, extras, denied, expand_external }
}

/// v0.2.6：把当前生效的作用域写成 WebUI 可直接读取的明细。
/// 格式固定为 `pkg|uid|origin|modules`；每一行都只来自 root 侧的 policy 计算，
/// 不在目标 App 里读 packages.list，也不把 allow.list 原文暴露给 WebView。
fn write_scope_detail(plan: &ScopePlan, packages_text: &str) {
    let primary = active_primary_framework_id();
    let mut packages: HashMap<&str, i32> = HashMap::new();
    for line in packages_text.lines() {
        let mut it = line.split_whitespace();
        let (Some(name), Some(uid)) = (it.next(), it.next().and_then(|v| v.parse::<i32>().ok()))
        else {
            continue;
        };
        packages.entry(name).or_insert(uid);
    }

    let mut body = String::new();
    for entry in &plan.merged {
        if entry == "*" {
            match primary.as_deref() {
                Some(id) => body.push_str(&format!("*|*|lsposed|{id}\n")),
                None => body.push_str("*|*|lsposed|-\n"),
            }
            continue;
        }
        let mut origin = "lsposed";
        let mut modules: Vec<String> = primary.iter().cloned().collect();
        if let Some(extra) = plan.extras.iter().find(|e| &e.entry == entry) {
            origin = extra.origin.label();
            for id in &extra.modules {
                if !modules.iter().any(|x| x == id) {
                    modules.push(id.clone());
                }
            }
        }
        let (pkg, uid) = if let Some(num) = entry.strip_prefix("uid:") {
            (format!("uid:{num}"), num.to_string())
        } else {
            let uid = packages.get(entry.as_str())
                .map(|u| u.to_string())
                .unwrap_or_else(|| "-".to_string());
            (entry.clone(), uid)
        };
        let mods = if modules.is_empty() { "-".to_string() } else { modules.join(",") };
        body.push_str(&format!("{pkg}|{uid}|{origin}|{mods}\n"));
    }
    write_atomic(&format!("{}/scope_detail.state", state_dir()), &body);
}

fn zn_staging_dir() -> std::path::PathBuf {
    for base in ["/dev/zloader-lsposed", "/debug_ramdisk/zloader-lsposed"] {
        if std::path::Path::new(base).is_dir() {
            return std::path::Path::new(base).join("zn_modules");
        }
    }
    std::path::PathBuf::from("/dev/zloader-lsposed/zn_modules")
}

fn zn_list_path() -> String {
    for base in ["/dev/zloader-lsposed", "/debug_ramdisk/zloader-lsposed"] {
        if std::path::Path::new(base).is_dir() {
            return format!("{base}/zn_modules.list");
        }
    }
    "/dev/zloader-lsposed/zn_modules.list".to_string()
}

fn staged_zn_entries() -> Vec<RuntimeZnEntry> {
    ZN_STAGED
        .get()
        .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()).clone())
        .unwrap_or_default()
}

/// v0.4.9：NativeExec 热路径只需找到命中的单条；按引用遍历，未命中时
/// 不再克隆整个 ZN 清单。
fn find_staged_zn_entry(exe: &str) -> Option<RuntimeZnEntry> {
    let lock = ZN_STAGED.get()?;
    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    guard.iter().find(|e| e.selector.matches_exe(exe)).cloned()
}

fn with_staged_zn_entries<R>(f: impl FnOnce(&[RuntimeZnEntry]) -> R) -> R {
    let lock = ZN_STAGED.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    f(&guard)
}

fn native_key_of(selector: &ZnSelector) -> Option<i32> {
    let name = match selector {
        ZnSelector::Name(v) => v.as_str(),
        ZnSelector::Path(v) => std::path::Path::new(v).file_name()?.to_str()?,
    };
    Some(native_hash_key(fnv1a_comm(name.as_bytes())))
}

/// 只通过 SCOPE_MAP 的共享句柄写负 key；take_map 之后这是唯一入口。
fn apply_native_keys(old: &[RuntimeZnEntry], new: &[RuntimeZnEntry]) {
    let Some(shared) = SCOPE_MAP.get() else { return };
    let mut map = shared.lock().unwrap_or_else(|e| e.into_inner());
    for e in old {
        if let Some(key) = native_key_of(&e.selector) {
            let _ = map.remove(&key);
        }
    }
    if new.is_empty() {
        let _ = map.remove(&NATIVE_ARMED_KEY);
        return;
    }
    if let Err(err) = map.insert(NATIVE_ARMED_KEY, BIT_NATIVE_ARMED, 0) {
        warn!("ZN: insert NATIVE_ARMED_KEY failed: {err}");
    }
    for e in new {
        if let Some(key) = native_key_of(&e.selector) {
            if let Err(err) = map.insert(key, BIT_NATIVE_ARMED | BIT_NATIVE_INJECT, 0) {
                warn!("ZN[{}]: insert native key {key} failed: {err}", e.module_id);
            }
        }
    }
}

/// 扫描 /data/adb/modules/*/zn_modules.txt，把清单复制到目标可读的
/// `/dev/zloader-lsposed/zn_modules/`，并写 tab 分隔的 `zn_modules.list`。
/// 不直接让目标读 /data：目标进程的 SELinux 域通常没有权限。
pub(crate) fn refresh_zn_manifest() -> usize {
    let old = staged_zn_entries();
    let scan = zn_manifest::scan_modules(std::path::Path::new("/data/adb/modules"));
    for err in &scan.errors {
        crate::loader::tlog(format!("[zn] scan: {err}"));
    }
    let dir = zn_staging_dir();
    let staged = match zn_manifest::stage_entries(&scan.entries, &dir) {
        Ok(v) => v,
        Err(err) => {
            warn!("ZN: stage_entries failed: {err:#}");
            Vec::new()
        }
    };
    let list = zn_list_path();
    let text = zn_manifest::runtime_text_runtime(&staged);
    write_atomic(&list, &text);
    let n = staged.len();
    ZN_COUNT.store(n, Ordering::Relaxed);
    *ZN_STAGED.get_or_init(|| std::sync::Mutex::new(Vec::new()))
        .lock().unwrap_or_else(|e| e.into_inner()) = staged.clone();
    apply_native_keys(&old, &staged);
    crate::loader::tlog(format!(
        "[zn] scan: modules={} entries={n} errors={} list={list}",
        scan.modules, scan.errors.len()
    ));
    publish_runtime_state();
    n
}

fn umount_list_path() -> String {
    format!("{}/umount.list", state_dir())
}

fn umount_exclude_list_path() -> String {
    format!("{}/umount_exclude.list", state_dir())
}

fn current_umount_uids() -> HashSet<i32> {
    UMOUNT_UID_CACHE
        .get()
        .map(|c| c.read().unwrap_or_else(|e| e.into_inner()).clone())
        .unwrap_or_default()
}

fn current_umount_excluded_uids() -> HashSet<i32> {
    UMOUNT_EXCLUDE_UID_CACHE
        .get()
        .map(|c| c.read().unwrap_or_else(|e| e.into_inner()).clone())
        .unwrap_or_default()
}

pub(crate) fn is_umount_uid(uid: i32) -> bool {
    if uid < 0 {
        return false;
    }
    // v0.4.9：直接在读锁护卫下判 contains，避免每次热路径深拷贝整个 HashSet。
    UMOUNT_UID_CACHE
        .get()
        .map(|cache| {
            cache
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&uid)
        })
        .unwrap_or(false)
}

pub(crate) fn is_umount_excluded_uid(uid: i32) -> bool {
    if uid < 0 {
        return false;
    }
    UMOUNT_EXCLUDE_UID_CACHE
        .get()
        .map(|cache| {
            cache
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&uid)
        })
        .unwrap_or(false)
}

pub(crate) fn umount_scope_count() -> usize {
    UMOUNT_SCOPE_COUNT.load(Ordering::Relaxed)
}

pub(crate) fn umount_exclude_scope_count() -> usize {
    UMOUNT_EXCLUDE_SCOPE_COUNT.load(Ordering::Relaxed)
}

pub(crate) fn note_umount_checked(elapsed_us: u64) {
    UMOUNT_CHECKED_COUNT.fetch_add(1, Ordering::Relaxed);
    UMOUNT_TOTAL_US.fetch_add(elapsed_us, Ordering::Relaxed);
    UMOUNT_TIMED_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// 累计微秒 / 检查次数；零检查返回 0，不做浮点除法。
pub(crate) fn umount_avg_us() -> u64 {
    let count = UMOUNT_TIMED_COUNT.load(Ordering::Relaxed);
    if count == 0 {
        return 0;
    }
    UMOUNT_TOTAL_US.load(Ordering::Relaxed) / count
}

pub(crate) fn note_umount_success(count: usize) {
    if count > 0 {
        UMOUNT_OK_COUNT.fetch_add(count, Ordering::Relaxed);
    }
}

/// v0.5.4：一次 attach→detach 的注入窗口耗时，单位微秒。
pub(crate) fn note_inject_avg_us(elapsed_us: u64) {
    INJECT_TOTAL_US.fetch_add(elapsed_us, Ordering::Relaxed);
    INJECT_TIMED_COUNT.fetch_add(1, Ordering::Relaxed);
    let idx = INJECT_RING_POS.fetch_add(1, Ordering::Relaxed) % INJECT_RING_CAP;
    INJECT_RING[idx].store(elapsed_us.max(1), Ordering::Relaxed);
}

/// v0.5.5：从 20 槽环形缓冲取样本数、p50、p95；零锁读取，槽位可能被并发覆盖。
pub(crate) fn inject_percentiles_us() -> (usize, u64, u64) {
    let mut buf = [0u64; INJECT_RING_CAP];
    let mut n = 0usize;
    for slot in &INJECT_RING {
        let v = slot.load(Ordering::Relaxed);
        if v > 0 {
            buf[n] = v;
            n += 1;
        }
    }
    if n == 0 {
        return (0, 0, 0);
    }
    buf[..n].sort_unstable();
    let p50 = buf[(n - 1) * 50 / 100];
    let p95 = buf[(n - 1) * 95 / 100];
    (n, p50, p95)
}

pub(crate) fn inject_avg_us() -> u64 {
    let count = INJECT_TIMED_COUNT.load(Ordering::Relaxed);
    if count == 0 {
        return 0;
    }
    INJECT_TOTAL_US.load(Ordering::Relaxed) / count
}

fn install_umount_uids(uids: Vec<i32>) -> usize {
    let n = uids.len();
    let set: HashSet<i32> = uids.into_iter().collect();
    *UMOUNT_UID_CACHE
        .get_or_init(|| Arc::new(RwLock::new(HashSet::new())))
        .write()
        .unwrap_or_else(|e| e.into_inner()) = set;
    UMOUNT_SCOPE_COUNT.store(n, Ordering::Relaxed);
    n
}

fn install_umount_excluded_uids(uids: Vec<i32>) -> usize {
    let n = uids.len();
    let set: HashSet<i32> = uids.into_iter().collect();
    *UMOUNT_EXCLUDE_UID_CACHE
        .get_or_init(|| Arc::new(RwLock::new(HashSet::new())))
        .write()
        .unwrap_or_else(|e| e.into_inner()) = set;
    UMOUNT_EXCLUDE_SCOPE_COUNT.store(n, Ordering::Relaxed);
    n
}

fn umount_has_wildcard(text: &str) -> bool {
    text.lines()
        .any(|line| line.split('#').next().unwrap_or("").trim() == "*")
}

/// 启动/热更新共用：读取 umount.list / umount_exclude.list + packages.list，
/// 分别解析成 UID 集合并刷新缓存。
pub(crate) fn refresh_umount_manifest() -> usize {
    let path = umount_list_path();
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let exclude_path = umount_exclude_list_path();
    let exclude_text = std::fs::read_to_string(&exclude_path).unwrap_or_default();
    let packages = std::fs::read_to_string(PACKAGES_LIST).unwrap_or_default();
    if umount_has_wildcard(&text) {
        warn!("umount.list 含 *，通配符不安全，已忽略");
    }
    if umount_has_wildcard(&exclude_text) {
        warn!("umount_exclude.list 含 *，通配符不安全，已忽略");
    }
    let entries = crate::umount::parse_umount_list(&text);
    let uids = crate::umount::resolve_umount_uids(&entries, &packages);
    let n = install_umount_uids(uids);
    let exclude_entries = crate::umount::parse_umount_list(&exclude_text);
    let exclude_uids = crate::umount::resolve_umount_uids(&exclude_entries, &packages);
    let exclude_n = install_umount_excluded_uids(exclude_uids);
    if n > 0 {
        info!("umount.list: scope={n} (默认关；仅显式 opt-in 的普通 App 生效)");
    } else {
        debug!("umount.list: scope=0，umount 全关");
    }
    if exclude_n > 0 {
        info!("umount_exclude.list: excluded={exclude_n} (仅 Global 模式生效)");
    } else {
        debug!("umount_exclude.list: excluded=0");
    }
    n
}

/// 从 `/proc/<pid>/status` 严格核验线程组主进程身份。
///
/// 只接受 `PPid == 1 && Uid == 0 && Tgid == pid`：这同时排除 AppZygote、
/// WebViewZygote、被 app 进程拉起的 zygote 仿冒者，以及普通子线程。
fn status_is_main_zygote(pid: i32, status: &str) -> bool {
    let mut ppid = None;
    let mut uid = None;
    let mut tgid = None;
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("PPid:") {
            ppid = v.split_whitespace().next().and_then(|s| s.parse::<i32>().ok());
        } else if let Some(v) = line.strip_prefix("Tgid:") {
            tgid = v.split_whitespace().next().and_then(|s| s.parse::<i32>().ok());
        } else if let Some(v) = line.strip_prefix("Uid:") {
            uid = v.split_whitespace().next().and_then(|s| s.parse::<u32>().ok());
        }
    }
    tgid == Some(pid) && ppid == Some(1) && uid == Some(0)
}

fn is_main_zygote_pid(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map(|s| status_is_main_zygote(pid, &s))
        .unwrap_or(false)
}

/// 只有白名单命中一次才允许计入熔断；同一 pid 的重复退出事件必须为 false。
fn take_main_zygote_crash(main_zygote_pids: &mut HashSet<i32>, pid: i32) -> bool {
    main_zygote_pids.remove(&pid)
}

/// 非主 zygote 的 ZYGOTE_PID 条目必须立刻摘除，避免后续 task_newtask 继续
/// 把它当 fork 源；SCOPE_MAP 在事件循环开始时已经接管 map 句柄。
fn remove_zygote_pid_from_map(pid: i32) {
    let Some(shared) = SCOPE_MAP.get() else { return };
    let mut map = shared.lock().unwrap_or_else(|e| e.into_inner());
    let _ = map.remove(&pid);
}

fn seed_existing_zygotes(bpf: &mut Ebpf) -> Result<HashSet<i32>> {
    // 用 map_mut 而不是 take_map：take 会把 map 从集合里摘掉，
    // 而后面 uprobe.load() 还要解析这个 map 的引用。
    // eBPF 侧 ZYGOTE_PID 是 BPF_MAP_TYPE_LRU_HASH（type=9）。
    // userspace 这里仍用 `aya::maps::HashMap`：aya 的 impl_try_from_map! 明确写了
    // `HashMap from HashMap|LruHashMap`，同一个封装同时接受两种 map 类型 ——
    // 换成不存在的 userspace 类型反而编译不过。insert/remove 语义与普通 HASH 一致。
    let map = bpf.map_mut("ZYGOTE_PID").context("ZYGOTE_PID map missing")?;
    let mut zygotes: aya::maps::HashMap<_, i32, u8> = aya::maps::HashMap::try_from(&mut *map)?;

    let mut seeded = 0;
    let mut main_zygote_pids = HashSet::new();

    for entry in std::fs::read_dir("/proc")? {
        let Ok(entry) = entry else { continue };
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };

        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim_end_matches('\n').to_string())
            .unwrap_or_default();
        let comm_bytes = comm.as_bytes();

        // v0.2.8：嵌套 Zygote 只跳过、只计数，绝不写 ZYGOTE_PID。
        // 先于任何 argv0 判断，避免 app_zygote 被前缀 `zygote` 吞掉。
        if common::zygote::is_nested_zygote_comm(comm_bytes) {
            NESTED_ZYGOTE_SKIPPED.fetch_add(1, Ordering::Relaxed);
            debug!("skip nested zygote pid={pid} comm={comm:?}");
            continue;
        }

        // 严格核验：stat 属主 uid==0；comm 精确匹配主 zygote64/zygote。
        // 部分 ART 版本把 comm 改成 `main`，此时才用 cmdline argv0 精确回退，
        // 且仍要求 uid==0，绝不接受 `zygote_something` 前缀。
        let uid_ok = std::fs::metadata(format!("/proc/{pid}"))
            .map(|m| m.uid() == 0)
            .unwrap_or(false);
        if !uid_ok {
            continue;
        }
        let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else { continue };
        let argv0 = cmdline.split(|b| *b == 0).next().unwrap_or(&[]);
        let comm_is_main = comm == "zygote64" || comm == "zygote"
            || (comm == "main" && (argv0 == b"zygote64" || argv0 == b"zygote"));
        if comm_is_main && is_main_zygote_pid(pid) {
            // v1.3.2 P2：只做 map seeding，不再在此 spawn catch-up 注入实验线程。
            // 真正的注入由 ZygoteStarted 事件 + uprobe 全局钩子负责，避免开机期重复 ptrace。
            zygotes.insert(pid, VAL_ZYGOTE, 0)?;
            main_zygote_pids.insert(pid);
            seeded += 1;
        } else if argv0.starts_with(b"zygote") {
            // 历史 prefix 判定只作为诊断，不再写 map；避免 `zygote64_foo` 误入。
            debug!("ignore zygote-like comm pid={pid} comm={comm:?} argv0={argv0:?}");
        }
    }

    if seeded > 0 {
        info!("seeded {seeded} running zygote(s) into ZYGOTE_PID");
    }
    let nested = NESTED_ZYGOTE_SKIPPED.load(Ordering::Relaxed);
    if nested > 0 {
        info!("skipped {nested} nested zygote(s) during seed");
    }

    // v1.3.2 P2：移除了三个废弃实验线程——
    //   * reinject_ss（开机后对 system_server 单发重入，实测会让 serial 注册更乱）
    //   * zygote-snap（180s /proc 轮询快照，开机期 I/O 噪声）
    //   * zygote-inject post-boot（开机后 20s 再次注入全部 zygote）
    // 注入统一由 ZygoteStarted 事件 + 全局 uprobe 负责，减少开机期后台线程与 I/O 开销。

    // 结果同时落盘：手机拔线之后没有 logcat，只能靠文件看注入器到底认了谁。
    let expand_external = common::scope::expand_flag_present(
        common::scope::AUTO_EXPAND_EXTERNAL_FLAG,
    );
    let mut report = String::new();

    // 白名单 uid 也写进同一个 map（value=2），同一个 map 只能 take_map 一次，
    // 所以必须并在这里做，不能单独开一个函数。
    // ZLOADER_ALLOW 环境变量优先（逗号或空格分隔，支持 uid:N 和 *）。
    // 用途：调试时可以临时指定目标，不用改 allow.list —— 那个目录在 su 上下文里
    // 常常写不进去（SELinux），而 loader 由开机脚本拉起来时是另一套上下文。
    let env_allow = std::env::var("ZLOADER_ALLOW").ok();
    let allow_list = format!("{}/allow.list", state_dir());
    let allow_list = allow_list.as_str();
    const PACKAGES: &str = "/data/system/packages.list";

    let allow_text = match &env_allow {
        Some(v) => Ok(v.replace(',', "\n")),
        None => std::fs::read_to_string(allow_list),
    };
    let mut seed_allow_all = false;

    match allow_text {
        Ok(text) => {
            let packages = std::fs::read_to_string(PACKAGES).unwrap_or_default();
            let plan = scope_plan(&text, expand_external);

            report.push_str(&format!(
                "scope policy: expand_external={}, deny_count={}\n",
                plan.expand_external, plan.denied.len()
            ));
            report.push_str(&format!("seeded zygotes = {seeded}\n"));
            for e in &plan.extras {
                report.push_str(&format!("extra({}): {}\n", e.origin.label(), e.entry));
            }
            for d in &plan.denied {
                report.push_str(&format!("denied: {d}\n"));
            }

            // v1.0.2：LSPosed 分流只看原始 allow.list（已过 deny.list），
            // 不包含第三方模块的扩白目标；扩白只影响 eBPF 白名单。
            refresh_lsposed_uids(&plan.base_entries, &packages, "seed");
            write_scope_detail(&plan, &packages);

            let mut wanted = plan.merged;
            let mut hits = 0;
            let mut seed_uid_keys: Vec<i32> = Vec::new();

            // allow.list 支持 uid:<N> 直接按 uid 放行（system_server 不是包，只能这样写）。
            // Vector 这类框架必须注入 system_server 才能初始化 ——
            // 它的日志是 "No Vector module reached system_server; leaving it running"。
            for entry in wanted.clone() {
                if let Some(num) = entry.strip_prefix("uid:") {
                    if let Ok(u) = num.trim().parse::<i32>() {
                        // v1.3.2 P0：uid key 抬到 u|UID_KEY_TAG，与 zygote pid 键空间隔离。
                        seed_uid_keys.push(u | UID_KEY_TAG);
                        info!("allow uid(by number): {u}");
                        report.push_str(&format!("allow uid: {u}\n"));
                        hits += 1;
                    }
                }
            }
            wanted.retain(|w| !w.starts_with("uid:"));

            // allow.list 里写一个 * 表示"放行所有 App uid"（key=ALLOW_ALL_KEY, value=3）。
            // 阶段 2 注入框架时用；默认不开，避免又退回"停所有进程"。
            if wanted.iter().any(|w| w == "*") {
                seed_allow_all = true;
                info!("allow.list 含 *：放行所有 App uid");
                report.push_str("allow all app uids\n");
                wanted.retain(|w| w != "*");
            }
            for line in packages.lines() {
                let mut it = line.split_whitespace();
                let (Some(name), Some(uid)) = (it.next(), it.next().and_then(|v| v.parse::<i32>().ok())) else {
                    continue;
                };
                if let Some(pos) = wanted.iter().position(|w| w == name) {
                    // v1.3.2 P0：uid key 抬到 uid|UID_KEY_TAG，与 eBPF 侧判断严格对应。
                    seed_uid_keys.push(uid | UID_KEY_TAG);
                    info!("allow uid: {name} -> {uid}");
                    report.push_str(&format!("allow uid: {name} -> {uid}\n"));
                    wanted.swap_remove(pos);
                    hits += 1;
                }
            }

            // v0.3.8 任务 6：启动 seed 的 100+ UID 也优先批量写；
            // 内核不支持批量时无感回退逐条 insert。
            if seed_uid_keys.len() >= BATCH_UPDATE_THRESHOLD {
                match batch_update_scope(&zygotes, &seed_uid_keys, BIT_INJECT) {
                    Ok(()) => log_batch_probe("ok"),
                    Err(errno) => {
                        log_batch_probe(&format!("fallback(errno={errno})"));
                        for key in &seed_uid_keys {
                            zygotes.insert(key, BIT_INJECT, 0)?;
                        }
                    }
                }
            } else {
                for key in &seed_uid_keys {
                    zygotes.insert(key, BIT_INJECT, 0)?;
                }
            }

            for missing in &wanted {
                info!("allow.list 里的 {missing} 没装，跳过");
                report.push_str(&format!("missing: {missing}\n"));
            }
            if hits == 0 {
                info!("没有任何白名单包解析到 uid，不会注入");
            }
            report.push_str(&format!("hits = {hits}\n"));
        }
        Err(err) => {
            info!("读不到 {allow_list}: {err}，不会注入任何进程");
            report.push_str(&format!(
                "scope policy: expand_external={expand_external}, deny_count=0\nseeded zygotes = {seeded}\n"
            ));
            report.push_str(&format!("read allow.list failed: {err}\n"));
        }
    }

    // v0.5.2：ALLOW_ALL_KEY 的两个正交位先合并再写；Off/Global 模式不写
    // 任何 per-UID BIT_UMOUNT，切回 Custom 时再按保留的 umount.list 恢复。
    let umount_mode = current_umount_mode();
    let allow_val = (if seed_allow_all { VAL_ALLOW_ALL } else { 0 })
        | (if umount_mode == UmountMode::Global { VAL_UMOUNT_ALL } else { 0 });
    if allow_val != 0 {
        zygotes.insert(ALLOW_ALL_KEY, allow_val, 0)?;
    } else {
        let _ = zygotes.remove(&ALLOW_ALL_KEY);
    }
    let umount_uids: HashSet<i32> = match umount_mode {
        UmountMode::Custom => current_umount_uids(),
        UmountMode::Global => current_umount_excluded_uids(),
        UmountMode::Off => HashSet::new(),
    };
    let mut umount_seeded = 0usize;
    for uid in &umount_uids {
        let key = *uid | UID_KEY_TAG;
        let cur = zygotes.get(&key, 0).unwrap_or(0);
        if cur & BIT_UMOUNT == 0 {
            zygotes.insert(key, cur | BIT_UMOUNT, 0)?;
            umount_seeded += 1;
        }
    }
    if !umount_uids.is_empty() {
        info!("umount mode {} seeded {umount_seeded}/{} uid(s)", umount_mode_label(umount_mode), umount_uids.len());
        report.push_str(&format!("umount scope = {} (seeded {umount_seeded})\n", umount_uids.len()));
    } else if umount_mode == UmountMode::Global {
        report.push_str("umount mode = global (ALLOW_ALL_KEY 0x80)\n");
    }

    let _ = std::fs::write(format!("{}/seed.log", state_dir()), &report);

    Ok(main_zygote_pids)
}

/// v1.3.2 P0-B：allow.list 白名单热更新（零重启生效）。
///
/// 开机时 seed_existing_zygotes() 已把白名单 uid 写进 ZYGOTE_PID；但 WebUI 改作用域后
/// 従来只能靠 service.sh 强杀重启 zloader 才生效。这里起一个轻量异步任务，定期检测
/// allow.list（及 packages.list）内容变化，增量 diff eBPF map 里的白名单 key：
///   - 新增的 uid → insert(uid|UID_KEY_TAG, 2)
///   - 取消的 uid → remove(uid|UID_KEY_TAG)
///   - `*` → insert(ALLOW_ALL_KEY, 3) / 取消 → remove(ALLOW_ALL_KEY)
/// 铁律：**只动 value==2/3 的白名单 key，绝不 remove value==1 的 zygote pid**，
/// 否则 zygote 跟踪丢失会让整条注入链静默失效。全程不重启进程，日志追加到 seed.log。
///
/// `map` 由 main 在 uprobe.load()/attach() 之后 take_map 得到（此时 map fd 已固化进
/// eBPF 指令，take 只移走 Rust 侧句柄，不影响已加载程序），MapData 内含 OwnedFd 可 Send。
type ScopeMap = aya::maps::HashMap<aya::maps::MapData, i32, u8>;

/// v0.2.0：热更新与事件侧共享同一份已解析白名单。
/// 事件侧不要再自己读 allow.list 文本——那里可能写的是包名，解析口径必须与
/// `seed`/hotreload 完全一致，否则包名条目会被漏判。
static SCOPE_MAP: std::sync::OnceLock<std::sync::Arc<std::sync::Mutex<ScopeMap>>> =
    std::sync::OnceLock::new();

/// v0.3.4：ZYGOTE_CHILDREN 用户态只读句柄。低 32 位状态、高 32 位 SIGSTOP
/// 时刻；负 key 为内核侧聚合遥测。只在 runtime_state 发布时读，不占热路径磁盘。
type TelemMap = aya::maps::HashMap<MapData, i32, u64>;
static TELEM_MAP: std::sync::OnceLock<std::sync::Arc<std::sync::Mutex<TelemMap>>> =
    std::sync::OnceLock::new();
/// 端到端注入耗时分桶由用户态在 Tracee::drop 时汇总。
static E2E_BUCKETS: [AtomicU64; 5] = [
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0),
];

const PACKAGES_LIST: &str = "/data/system/packages.list";
const SCOPE_SOCK: &str = "/dev/zloader-lsposed/scope.sock";
/// v0.1-beta10：内存态 LSPosed 分流 UID 集合（供 loader.rs 在注入期直接 poke 写入
/// ZLB_WANT_LSPOSED，目标进程不再读取任何清单文件，彻底消除 system_file 规则）。
static LSPOSED_UID_CACHE: std::sync::OnceLock<std::sync::RwLock<HashSet<i32>>> =
    std::sync::OnceLock::new();

pub fn is_lsposed_uid(uid: i32) -> bool {
    if uid == SYSTEM_UID {
        return true;
    }
    LSPOSED_UID_CACHE
        .get()
        .and_then(|lk| lk.read().ok())
        .map(|set| set.contains(&uid))
        .unwrap_or(false)
}

/// 取对端真实凭据（AF_UNIX + SO_PEERCRED，内核在 connect 时写死，对端伪造不了）。
///
/// 自己定义 `struct ucred` 而不是用 `libc::ucred`：Android 的 libc 在不同 NDK 版本里
/// 对它的 cfg 门控不一致，三字段 32 位布局才是内核 ABI 的硬约束。
///
/// v0.1-beta7 热修（修订版）：返回**完整** PeerUcred（pid/uid/gid），不再只取 uid。
/// scope.sock 的准入要按 (uid, gid) 双字段判定 —— 单看 uid 会把 gid=1000 的
/// system_server 与 uid=1000/gid=0 的 vectord 混为一谈（详见热修报告附录 B）。
#[repr(C)]
struct PeerUcred {
    pid: i32,
    uid: u32,
    gid: u32,
}

fn peer_cred(stream: &tokio::net::UnixStream) -> Option<PeerUcred> {
    use std::os::fd::AsRawFd;
    let mut cred = PeerUcred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<PeerUcred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<PeerUcred>() {
        return None;
    }
    Some(cred)
}

/// v1.0.2：需要加载 LSPosed 载荷（Vector-ZD）的 uid 清单。
///
/// allow.list 里混着两类目标：
///   * Vector-ZD 作用域内的 App —— 要 LSPosed；
///   * 仅被第三方 Zygisk 模块（fusehide / keymint / fuckgetpriority…）拉进来的进程 ——
///     **只**要第三方模块，不能把 liblsposed.so 也塞进去。
/// 以前两者共用一份 allow.list，loader 无从区分，只能一律加载 LSPosed，
/// 于是春秋这类检测在纯第三方目标里直接看到
/// `Zygisk detected: loader=/dev/zloader-lsposed/liblsposed.so`。
/// 现在把"要 LSPosed 的 uid"单独摊成一份纯数字清单，loader 按 uid 精确匹配。
const LSPOSED_UIDS: &str = "/dev/zloader-lsposed/lsposed_uids.list";
const LSPOSED_UIDS_TMP: &str = "/dev/zloader-lsposed/.lsposed_uids.list.tmp";
const LSPOSED_UIDS_CONTEXT: &str = "u:object_r:system_file:s0";
/// system_server：无论清单内容如何都必须加载，否则系统服务直接哑火。
const SYSTEM_UID: i32 = 1000;

/// 给文件设 SELinux 标签。用 setxattr 而不是 fork 一个 chcon：
/// 热更新每秒都在跑，fork 的代价和"二进制可能不存在"的风险都不划算。
fn set_selinux_context(path: &str, ctx: &str) -> bool {
    let (Ok(c_path), Ok(c_name)) = (
        CString::new(path),
        CString::new("security.selinux"),
    ) else {
        return false;
    };
    let mut val: Vec<u8> = ctx.as_bytes().to_vec();
    val.push(0);
    unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            val.as_ptr() as *const libc::c_void,
            val.len(),
            0,
        ) == 0
    }
}

/// 从**未经扩白**的 allow.list 条目里算出"该加载 LSPosed"的 uid 集合。
///
/// 入参用 `ScopePlan::base_entries`：只含 Vector-ZD 推下来的 allow.list 条目，
/// 且已过 deny.list；第三方模块的扩白目标不在里面，扩白只影响 eBPF 白名单。
///
/// `*`（放行全部）时无法枚举"任意未来 uid"，退化为 packages.list 里现有的全部
/// uid —— 保持"全放行即全加载"的语义，同时守住纯数字格式。
fn lsposed_uids_from(entries: &[String], packages_text: &str) -> Vec<i32> {
    let mut out: std::collections::BTreeSet<i32> = std::collections::BTreeSet::new();
    out.insert(SYSTEM_UID);

    let mut items: Vec<String> = entries
        .iter()
        .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    for e in &items {
        if let Some(num) = e.strip_prefix("uid:") {
            if let Ok(u) = num.trim().parse::<i32>() {
                out.insert(u);
            }
        }
    }
    let allow_all = items.iter().any(|w| w == "*");
    items.retain(|w| !w.starts_with("uid:") && w != "*");

    for line in packages_text.lines() {
        let mut it = line.split_whitespace();
        let (Some(name), Some(uid)) = (it.next(), it.next().and_then(|v| v.parse::<i32>().ok()))
        else {
            continue;
        };
        if allow_all || items.iter().any(|w| w == name) {
            out.insert(uid);
        }
    }
    out.into_iter().collect()
}

/// 原子发布 lsposed_uids.list。
///
/// 顺序是有讲究的：临时文件写内容 → fsync → 0644 → 打 SELinux 标签 → rename。
/// 目标进程随时可能 `open` 这个文件，直接截断覆写会让它读到半截清单，
/// 那一瞬间的 fork 就会漏掉 LSPosed。rename 是原子替换，读方要么看到旧的，
/// 要么看到新的，不存在中间态。
fn write_lsposed_uids(uids: &[i32]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    if let Some(dir) = std::path::Path::new(LSPOSED_UIDS).parent() {
        let _ = std::fs::create_dir_all(dir);
    }

    let mut content = String::with_capacity(uids.len() * 6);
    for u in uids {
        content.push_str(&u.to_string());
        content.push('\n');
    }
    {
        let mut f = std::fs::File::create(LSPOSED_UIDS_TMP)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    // 受注入的 App 进程（untrusted_app）要能读，只能是 0644
    let _ = std::fs::set_permissions(LSPOSED_UIDS_TMP, std::fs::Permissions::from_mode(0o644));
    if !set_selinux_context(LSPOSED_UIDS_TMP, LSPOSED_UIDS_CONTEXT) {
        // 标签没打上不算致命：system_file 是兜底标签，多数情况下父目录的
        // 默认上下文已经是对的。真被拒读时 loader 侧会打 errno 日志。
        warn!("lsposed_uids.list: setxattr({LSPOSED_UIDS_CONTEXT}) 失败");
    }
    std::fs::rename(LSPOSED_UIDS_TMP, LSPOSED_UIDS)
}

/// 由原始条目刷新清单，失败只记日志（分流失效会退回"所有目标都加载 LSPosed"，
/// 宁可多加载也不能让 LSPosed 整体不工作）。
fn refresh_lsposed_uids(entries: &[String], packages_text: &str, tag: &str) {
    let uids = lsposed_uids_from(entries, packages_text);
    // 1) 更新内存缓存（zloader 注入期直接 poke 写入目标进程，零文件访问）
    {
        let lock = LSPOSED_UID_CACHE.get_or_init(|| std::sync::RwLock::new(HashSet::new()));
        if let Ok(mut guard) = lock.write() {
            guard.clear();
            guard.extend(uids.iter().copied());
        }
    }
    // 2) 同步一份 root-only 清单到 state_dir 供 zl_companion 校验
    {
        let root_copy = format!("{}/lsposed_uids.list", state_dir());
        let mut body = String::new();
        for u in &uids {
            body.push_str(&format!("{u}\n"));
        }
        let _ = std::fs::write(&root_copy, body);
    }
    publish_runtime_state();
    match write_lsposed_uids(&uids) {
        Ok(()) => info!("[{tag}] lsposed_uids.list <- {} uid(s): {:?}", uids.len(), uids),
        Err(e) => {
            // 分流清单写不进去 = 除 system_server 外的进程都不再加载 LSPosed，
            // 这是"看起来模块坏了"级别的故障，必须同时落到 seed.log（WebUI 能看）
            warn!("[{tag}] 写 {LSPOSED_UIDS} 失败: {e}");
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(format!("{}/seed.log", state_dir()))
            {
                let _ = writeln!(f, "[{tag}] write {LSPOSED_UIDS} failed: {e}");
            }
        }
    }
}

/// 把一批已过 deny.list 的 allow/扩白条目（uid:N / 包名 / *）解析成 eBPF key。
/// 包名通过 packages.list 映射到 uid；映射不到的包名忽略（不阻塞其余条目）。
fn parse_scope_keys(
    entries: &[String],
    packages_text: &str,
) -> (HashSet<i32>, bool) {
    let mut wanted_keys: HashSet<i32> = HashSet::new();
    let mut want_allow_all = false;

    let mut items: Vec<String> = common::scope::parse_scope_entries(&entries.join("\n"));

    for entry in &items {
        if let Some(num) = entry.strip_prefix("uid:") {
            if let Ok(u) = num.trim().parse::<i32>() {
                wanted_keys.insert(u | UID_KEY_TAG);
            }
        }
    }
    items.retain(|w| !w.starts_with("uid:"));

    if items.iter().any(|w| w == "*") {
        want_allow_all = true;
        items.retain(|w| w != "*");
    }

    for line in packages_text.lines() {
        let mut it = line.split_whitespace();
        let (Some(name), Some(uid)) =
            (it.next(), it.next().and_then(|v| v.parse::<i32>().ok()))
        else {
            continue;
        };
        if items.iter().any(|w| w == name) {
            wanted_keys.insert(uid | UID_KEY_TAG);
        }
    }

    (wanted_keys, want_allow_all)
}

/// v0.3.8：只有达到 100 条量级才值得走 BPF_MAP_UPDATE_BATCH；小批量逐条
/// insert 更省一次 syscall，也避免老内核在 count=1 上返回 EINVAL。
const BATCH_UPDATE_THRESHOLD: usize = 100;
const BPF_MAP_UPDATE_BATCH: u32 = 26;

#[repr(C)]
struct BpfMapBatchAttr {
    in_batch: u64,
    out_batch: u64,
    keys: u64,
    values: u64,
    count: u32,
    map_fd: u32,
    elem_flags: u64,
    flags: u64,
}

static BATCH_PROBE_LOGGED: AtomicBool = AtomicBool::new(false);

fn log_batch_probe(result: &str) {
    if !BATCH_PROBE_LOGGED.swap(true, Ordering::Relaxed) {
        crate::loader::tlog(format!("batch_map_update={result}"));
    }
}

/// 一次 BPF_MAP_UPDATE_BATCH 写入同一 value 的多个 key。返回内核 errno。
fn batch_update_scope<M: IterableMap<i32, u8>>(
    map: &M,
    keys: &[i32],
    value: u8,
) -> std::result::Result<(), i32> {
    if keys.is_empty() {
        return Ok(());
    }
    let values = vec![value; keys.len()];
    let mut attr = BpfMapBatchAttr {
        in_batch: 0,
        out_batch: 0,
        keys: keys.as_ptr() as u64,
        values: values.as_ptr() as u64,
        count: keys.len() as u32,
        map_fd: map.map().fd().as_fd().as_raw_fd() as u32,
        elem_flags: 0,
        flags: 0,
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_UPDATE_BATCH as libc::c_long,
            &mut attr as *mut BpfMapBatchAttr,
            size_of::<BpfMapBatchAttr>() as libc::c_long,
        )
    };
    if rc < 0 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        Ok(())
    }
}

/// v0.4.7：BIT_INJECT / BIT_UMOUNT 正交合并；保留 VAL_ALLOW_ALL 与历史 BIT_LOAD_PRIMARY。
/// 返回 0 表示该 UID key 已无任何作用，应删除。
fn allow_all_value(want_allow_all: bool, umount_all: bool) -> u8 {
    (if want_allow_all { VAL_ALLOW_ALL } else { 0 })
        | (if umount_all { VAL_UMOUNT_ALL } else { 0 })
}

fn merge_scope_bits(cur: u8, want_inject: bool, want_umount: bool) -> u8 {
    let mut next = cur & (VAL_ALLOW_ALL | BIT_LOAD_PRIMARY);
    if want_inject {
        next |= BIT_INJECT;
    }
    if want_umount {
        next |= BIT_UMOUNT;
    }
    next
}

/// 对 ZYGOTE_PID eBPF map 做原子增量增删。
/// 铁律：value==1（zygote pid）一律跳过；UID key 的 BIT_INJECT / BIT_UMOUNT 差分更新。
/// 返回 (added, removed, total_inject_keys)。
fn apply_scope_map(
    map: &mut ScopeMap,
    wanted_keys: &HashSet<i32>,
    want_allow_all: bool,
    umount_keys: &HashSet<i32>,
    umount_all: bool,
) -> (usize, usize, usize) {
    // ALLOW_ALL_KEY 承载两个正交位：放行全部 App（VAL_ALLOW_ALL）与全局卸载
    // （VAL_UMOUNT_ALL）。必须先合并再写，任何一边单独开关都不能互相覆盖。
    let desired_allow = allow_all_value(want_allow_all, umount_all);
    let cur_allow = map.get(&ALLOW_ALL_KEY, 0).unwrap_or(0);
    if desired_allow == 0 {
        if cur_allow != 0 && map.remove(&ALLOW_ALL_KEY).is_ok() {
            // 仅统计影响注入的 ALLOW_ALL，避免把 umount 位变化混入 added/removed。
        }
    } else if cur_allow != desired_allow {
        let _ = map.insert(ALLOW_ALL_KEY, &desired_allow, 0);
    }

    let existing: Vec<i32> = map.keys().filter_map(|k| k.ok()).collect();
    let mut added = 0usize;
    let mut removed = 0usize;

    for key in existing {
        if key == ALLOW_ALL_KEY {
            continue;
        }
        let value = map.get(&key, 0).unwrap_or(0);
        // 只处理 UID key；zygote pid、原生负 key 与遥测负 key 绝不触碰。
        if key & UID_KEY_TAG == 0 || key < 0 {
            continue;
        }
        let want_inject = wanted_keys.contains(&key);
        let want_umount = umount_keys.contains(&key);
        let desired = merge_scope_bits(value, want_inject, want_umount);
        if desired == 0 {
            if map.remove(&key).is_ok() {
                removed += 1;
            }
            continue;
        }
        if desired != value {
            if map.insert(key, &desired, 0).is_ok() {
                if value & BIT_INJECT == 0 && desired & BIT_INJECT != 0 {
                    added += 1;
                }
                if value & BIT_INJECT != 0 && desired & BIT_INJECT == 0 {
                    removed += 1;
                }
            }
        }
    }

    // 新增 key 分两批：只含 BIT_INJECT 的走 batch；带 BIT_UMOUNT 的逐条写，
    // 避免 batch 的统一 value 覆盖掉另一条正交位。
    let mut plain_add_keys: Vec<i32> = Vec::new();
    for key in wanted_keys.iter().chain(umount_keys.iter()) {
        if *key & UID_KEY_TAG == 0 || *key < 0 {
            continue;
        }
        let cur = map.get(key, 0).ok().unwrap_or(0);
        let want_inject = wanted_keys.contains(key);
        let want_umount = umount_keys.contains(key);
        let desired = merge_scope_bits(cur, want_inject, want_umount);
        if cur != 0 || desired == 0 {
            continue;
        }
        if desired & BIT_UMOUNT != 0 {
            if map.insert(*key, &desired, 0).is_ok() && desired & BIT_INJECT != 0 {
                added += 1;
            }
        } else {
            plain_add_keys.push(*key);
        }
    }

    if plain_add_keys.len() >= BATCH_UPDATE_THRESHOLD {
        match batch_update_scope(map, &plain_add_keys, BIT_INJECT) {
            Ok(()) => {
                added += plain_add_keys.len();
                log_batch_probe("ok");
            }
            Err(errno) => {
                log_batch_probe(&format!("fallback(errno={errno})"));
                for key in &plain_add_keys {
                    if map.insert(*key, &BIT_INJECT, 0).is_ok() {
                        added += 1;
                    }
                }
            }
        }
    } else {
        for key in &plain_add_keys {
            if map.insert(*key, &BIT_INJECT, 0).is_ok() {
                added += 1;
            }
        }
    }

    if want_allow_all && map.get(&ALLOW_ALL_KEY, 0).ok().unwrap_or(0) & VAL_ALLOW_ALL == 0 {
        let _ = map.insert(&ALLOW_ALL_KEY, &VAL_ALLOW_ALL, 0);
    }

    let total = map.keys().filter_map(|k| k.ok())
        .filter(|k| {
            let v = map.get(k, 0).ok().unwrap_or(0);
            v & BIT_INJECT != 0 || v & VAL_ALLOW_ALL != 0
        })
        .count();
    SCOPE_COUNT.store(total, Ordering::Relaxed);
    SCOPE_COUNT_READY.store(true, Ordering::Relaxed);
    publish_runtime_state();
    (added, removed, total)
}

/// 原子写回 allow.list：写临时文件 + fsync + rename，避免读到半截内容。
fn atomic_write_allow(allow_path: &str, entries: &[String]) -> std::io::Result<()> {
    use std::io::Write;
    let mut content = String::from("# Vector-ZD scope (pushed by vectord via scope.sock)\n");
    for e in entries {
        content.push_str(e.trim());
        content.push('\n');
    }
    let tmp = format!("{allow_path}.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, allow_path)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    mtime: Option<std::time::SystemTime>,
}

fn file_stamp(path: &str) -> Option<FileStamp> {
    let md = std::fs::metadata(path).ok()?;
    Some(FileStamp { len: md.len(), mtime: md.modified().ok() })
}

/// v0.2.6：轻量元数据防抖；R5 起由 inotify/30s 兜底事件触发，不再 1.5s 轮询。
/// 首次触发必须读盘；之后只有 `(len, mtime)` 变化才允许 `read_to_string`。
struct HotreloadWatch {
    paths: Vec<String>,
    last: Vec<Option<FileStamp>>,
    initialized: bool,
}

impl HotreloadWatch {
    fn new(paths: Vec<String>) -> Self {
        let last = vec![None; paths.len()];
        Self { paths, last, initialized: false }
    }

    /// 已启用模块变化时重建监听集合；路径集合不变则只做常规比对。
    fn replace_paths(&mut self, paths: Vec<String>) {
        if self.paths != paths {
            self.paths = paths;
            self.last = vec![None; self.paths.len()];
            self.initialized = false;
        }
    }

    fn changed(&mut self) -> bool {
        let mut changed = !self.initialized;
        self.initialized = true;
        for (i, path) in self.paths.iter().enumerate() {
            let cur = file_stamp(path);
            if cur != self.last[i] {
                self.last[i] = cur;
                changed = true;
            }
        }
        changed
    }
}

/// `scopes/` 目录、分类状态与每个已启用模块的独立作用域文件。
/// 目录 mtime 覆盖文件创建/删除，单文件 mtime 覆盖 WebUI 原地改写。
fn module_scope_watch_paths(modules: &[String]) -> Vec<String> {
    module_scope_watch_paths_for(state_dir(), modules)
}

fn module_scope_watch_paths_for(state: &str, modules: &[String]) -> Vec<String> {
    let scopes_dir = format!("{state}/scopes");
    let mut out = vec![
        scopes_dir.clone(),
        format!("{state}/module_categories.state"),
    ];
    for id in modules {
        let id = id.trim();
        if safe_module_scope_id(id) && !common::scope::is_framework_module(id) {
            out.push(format!("{scopes_dir}/{id}.list"));
        }
    }
    out
}

/// inotify 需要监听的是父目录，而不是单个文件：WebUI/包管理器常用
/// `rename` 原子替换，只有父目录的 IN_MOVED_TO/IN_CREATE 才能 100% 捕获。
fn hotreload_watch_dirs(state: &str, modules: &[String]) -> Vec<String> {
    let mut dirs = BTreeSet::new();
    if std::path::Path::new(state).is_dir() {
        dirs.insert(state.to_string());
    }
    let scopes = format!("{state}/scopes");
    if std::path::Path::new(&scopes).is_dir() {
        dirs.insert(scopes.clone());
    }
    if let Some(parent) = std::path::Path::new(PACKAGES_LIST).parent() {
        let p = parent.to_string_lossy().to_string();
        if parent.is_dir() {
            dirs.insert(p);
        }
    }
    for path in module_scope_watch_paths_for(state, modules) {
        if let Some(parent) = std::path::Path::new(&path).parent() {
            let p = parent.to_string_lossy().to_string();
            if parent.is_dir() {
                dirs.insert(p);
            }
        }
    }
    dirs.into_iter().collect()
}

/// inotify 事件掩码：文件写完、原子移动落地、新建、删除、属性变化。
const INOTIFY_MASK: libc::c_uint = libc::IN_CLOSE_WRITE
    | libc::IN_MOVED_TO
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_ATTRIB;

/// RAII inotify fd：`OwnedFd` 在 drop 时自动 close，避免热重载任务退出时泄漏。
struct InotifyFd {
    inner: OwnedFd,
}

impl InotifyFd {
    fn new() -> std::io::Result<Self> {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            inner: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }
}

impl AsRawFd for InotifyFd {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.as_raw_fd()
    }
}

fn add_inotify_watch(fd: RawFd, dir: &str) -> bool {
    let Ok(c_dir) = CString::new(dir) else {
        return false;
    };
    let wd = unsafe { libc::inotify_add_watch(fd, c_dir.as_ptr(), INOTIFY_MASK) };
    wd >= 0
}

/// 运行态输出文件不参与热重载。inotify 监听整个 state 目录时，
/// `runtime_state`（含 .tmp + rename）、`*.log`、`scope_detail` 等写盘会
/// 反过来唤醒自己，形成自唤醒风暴；这里按事件文件名直接丢弃。
fn inotify_name_relevant(name: &[u8]) -> bool {
    if name.is_empty() {
        return true;
    }
    let name = match name.iter().position(|b| *b == 0) {
        Some(pos) => &name[..pos],
        None => name,
    };
    let text = String::from_utf8_lossy(name);
    if text.contains(".tmp") {
        return false;
    }
    const IGNORED_PREFIXES: &[&str] = &[
        "runtime_state", "scope_detail", "quarantine.state",
        "circuit_open.state", "reload_count", "lsposed_uids.list",
        "zn_modules.list", "seed.log", "hotreload.log",
    ];
    if IGNORED_PREFIXES.iter().any(|p| text.starts_with(p)) {
        return false;
    }
    !text.ends_with(".log")
}

/// 非阻塞排空 inotify 缓冲区。返回本批"真实配置"事件数；
/// 纯运行态输出事件被过滤，调用方据此直接 `continue`，不触发防抖与重算。
fn drain_inotify(fd: RawFd) -> usize {
    let mut relevant = 0usize;
    let mut buf = [0u8; 4096];
    let header = std::mem::size_of::<libc::inotify_event>();
    loop {
        let n = unsafe {
            libc::read(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n <= 0 {
            break;
        }
        let mut off = 0usize;
        while off + header <= n as usize {
            let ev = unsafe { &*(buf.as_ptr().add(off) as *const libc::inotify_event) };
            let name_len = ev.len as usize;
            let name_start = off + header;
            let name_end = name_start.saturating_add(name_len);
            if name_len > 0 && name_end <= n as usize {
                let name = unsafe {
                    std::slice::from_raw_parts(buf.as_ptr().add(name_start), name_len)
                };
                if inotify_name_relevant(name) {
                    relevant += 1;
                }
            } else if name_len == 0 {
                relevant += 1;
            }
            off = name_end;
            off = (off + 3) & !3;
        }
    }
    relevant
}


/// v0.2.8：SIGUSR1 零中断热重载。复用 hotreload 的同一套解析/写盘/写 map 函数，
/// 不杀 zloader、不重启 companion、不重新 attach eBPF，仅刷新作用域与状态文件。
fn refresh_scope_from_disk(reason: &str) -> Result<(usize, usize, usize)> {
    let map = SCOPE_MAP.get().context("SCOPE_MAP not initialized")?;
    let state = state_dir().to_string();
    let allow_path = format!("{state}/allow.list");
    let deny_path = format!("{state}/{}", common::scope::DENY_LIST_NAME);
    let expand_path = format!("{state}/expand_external_scope.flag");
    let allow_all_path = format!("{state}/allow_all.flag");

    let allow_text = std::fs::read_to_string(&allow_path).unwrap_or_default();
    let packages_text = std::fs::read_to_string(PACKAGES_LIST).unwrap_or_default();
    let deny_text = std::fs::read_to_string(&deny_path).unwrap_or_default();
    let _ = deny_text; // deny 由 scope_plan 内部读同一路径，保持规则单一来源
    let expand_external = std::path::Path::new(&expand_path).exists()
        || common::scope::expand_flag_present(common::scope::AUTO_EXPAND_EXTERNAL_FLAG);
    let allow_all_flag = std::path::Path::new(&allow_all_path).exists();

    let plan = scope_plan(&allow_text, expand_external);
    refresh_lsposed_uids(&plan.base_entries, &packages_text, reason);
    write_scope_detail(&plan, &packages_text);
    let (wanted_keys, mut want_allow_all) = parse_scope_keys(&plan.merged, &packages_text);
    want_allow_all |= allow_all_flag;
    refresh_umount_mode();
    refresh_umount_manifest();
    let umount_mode = current_umount_mode();
    let umount_keys: HashSet<i32> = match umount_mode {
        UmountMode::Custom => current_umount_uids().iter().map(|uid| *uid | UID_KEY_TAG).collect(),
        UmountMode::Global => current_umount_excluded_uids().iter().map(|uid| *uid | UID_KEY_TAG).collect(),
        UmountMode::Off => HashSet::new(),
    };
    let (added, removed, total) = {
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        apply_scope_map(&mut guard, &wanted_keys, want_allow_all, &umount_keys,
                        umount_mode == UmountMode::Global)
    };

    let log_path = format!("{state}/seed.log");
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = writeln!(f, "[{reason}] applied: added={added} removed={removed} total={total} allow_all={want_allow_all} uids={} denied={} expand_external={}",
            wanted_keys.len(), plan.denied.len(), plan.expand_external);
    }
    info!("[{reason}] applied added={added} removed={removed} total={total} allow_all={want_allow_all} denied={}", plan.denied.len());
    Ok((added, removed, total))
}

fn bump_reload_count() -> usize {
    let n = RELOAD_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    let path = format!("{}/reload_count", state_dir());
    let _ = std::fs::write(path, format!("{n}\n"));
    n
}

fn init_reload_count() {
    if let Ok(text) = std::fs::read_to_string(format!("{}/reload_count", state_dir())) {
        if let Ok(n) = text.trim().parse::<usize>() {
            RELOAD_COUNT.store(n, Ordering::Relaxed);
        }
    }
}

fn handle_soft_reload() {
    let n = bump_reload_count();
    let cleared = crate::quarantine::reset();
    if cleared > 0 {
        crate::loader::tlog(format!("[sigusr1] quarantine cleared: {cleared} entry(s)"));
    }
    refresh_zn_manifest();
    set_lifecycle(LIFECYCLE_RELOADING);
    publish_runtime_state();
    crate::loader::tlog(format!("[sigusr1] soft reload #{n}: refresh scope without restart"));
    match refresh_scope_from_disk("sigusr1") {
        Ok((added, removed, total)) => {
            set_lifecycle(if CIRCUIT_OPEN.load(Ordering::Relaxed) {
                LIFECYCLE_CIRCUIT_OPEN
            } else {
                LIFECYCLE_ACTIVE
            });
            publish_runtime_state();
            crate::loader::tlog(format!(
                "[sigusr1] reload #{n} done: added={added} removed={removed} total={total}"
            ));
        }
        Err(err) => {
            set_lifecycle(if CIRCUIT_OPEN.load(Ordering::Relaxed) {
                LIFECYCLE_CIRCUIT_OPEN
            } else {
                LIFECYCLE_ACTIVE
            });
            publish_runtime_state();
            crate::loader::tlog(format!("[sigusr1] reload #{n} failed: {err:#}"));
        }
    }
}

fn handle_sigterm() {
    set_lifecycle(LIFECYCLE_RELOADING);
    publish_runtime_state();
    crate::loader::tlog("[sigterm] graceful shutdown requested; state persisted".to_string());
    std::thread::sleep(Duration::from_millis(150));
}

/// v0.5.3：FNV-1a 64-bit 轻量摘要。热重载防抖只需要稳定指纹，不再把
/// allow/packages/deny/umount 全文常驻在 `last_sig` 里；内容字符串在本轮
/// 解析结束后立即释放。标签与长度前缀避免不同字段拼接碰撞。
fn fnv1a64_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    hash
}

fn fnv1a64_field(mut hash: u64, label: u8, bytes: &[u8]) -> u64 {
    hash = fnv1a64_update(hash, &[label]);
    hash = fnv1a64_update(hash, &(bytes.len() as u64).to_le_bytes());
    fnv1a64_update(hash, bytes)
}

fn hotreload_digest(
    allow_text: &str, packages_text: &str, enabled_text: &str,
    deny_text: &str, umount_text: &str, umount_exclude_text: &str,
    umount_mode_text: &str,
    expand_external: bool, omk_expand: bool, allow_all_flag: bool,
) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    hash = fnv1a64_field(hash, b'A', allow_text.as_bytes());
    hash = fnv1a64_field(hash, b'P', packages_text.as_bytes());
    hash = fnv1a64_field(hash, b'E', enabled_text.as_bytes());
    hash = fnv1a64_field(hash, b'D', deny_text.as_bytes());
    hash = fnv1a64_field(hash, b'U', umount_text.as_bytes());
    hash = fnv1a64_field(hash, b'X', umount_exclude_text.as_bytes());
    hash = fnv1a64_field(hash, b'M', umount_mode_text.as_bytes());
    let flags = (expand_external as u8) | ((omk_expand as u8) << 1) | ((allow_all_flag as u8) << 2);
    fnv1a64_update(hash, &[b'F', flags])
}

async fn spawn_allowlist_hotreload(map: std::sync::Arc<std::sync::Mutex<ScopeMap>>) {
    const DEBOUNCE: Duration = Duration::from_millis(300);
    const FALLBACK_INTERVAL: Duration = Duration::from_secs(30);

    let state = state_dir().to_string();
    let allow_path = format!("{state}/allow.list");
    let deny_path = format!("{state}/{}", common::scope::DENY_LIST_NAME);
    let sys_flag_path = format!("{state}/use_system_linker.flag");
    let expand_path = format!("{state}/expand_external_scope.flag");
    let allow_all_path = format!("{state}/allow_all.flag");
    let enabled_path = format!("{state}/enabled_modules.list");
    let umount_path = format!("{state}/umount.list");
    let umount_exclude_path = format!("{state}/umount_exclude.list");
    let umount_mode_path = format!("{state}/umount.mode");
    let log_path = format!("{state}/seed.log");

    let log = |line: String| {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&log_path) {
            let _ = writeln!(f, "[hotreload] {line}");
        }
    };

    // 只在这些文件元数据变化时才读盘：packages.list 在真机上 200KB+，
    // 每 1.5s 无条件重读会白烧 I/O 与堆分配。R5 改为事件驱动后，这里只
    // 在 inotify 唤醒/30s 兜底后做一次元数据比对。
    let mut watch_paths = vec![
        allow_path.clone(),
        deny_path.clone(),
        PACKAGES_LIST.to_string(),
        sys_flag_path.clone(),
        expand_path.clone(),
        allow_all_path.clone(),
        enabled_path.clone(),
        umount_path.clone(),
        umount_exclude_path.clone(),
        umount_mode_path.clone(),
    ];
    let initial_modules = enabled_module_ids();
    watch_paths.extend(module_scope_watch_paths(&initial_modules));
    let mut watch = HotreloadWatch::new(watch_paths.clone());

    // R5：inotify 监听父目录。IN_NONBLOCK + AsyncFd 让空闲期直接睡眠，
    // 不再每 1.5 秒空转；目录集合按每次事件重算并补挂新目录。
    let mut watched_dirs: BTreeSet<String> = BTreeSet::new();
    let inotify = match InotifyFd::new() {
        Ok(fd) => {
            for dir in hotreload_watch_dirs(&state, &initial_modules) {
                if add_inotify_watch(fd.as_raw_fd(), &dir) {
                    watched_dirs.insert(dir);
                }
            }
            if watched_dirs.is_empty() {
                log("backend: (poll-30s fallback); no watchable directory".to_string());
                None
            } else {
                match AsyncFd::new(fd) {
                    Ok(async_fd) => Some(async_fd),
                    Err(err) => {
                        log(format!("backend: (poll-30s fallback); AsyncFd init failed: {err}"));
                        None
                    }
                }
            }
        }
        Err(err) => {
            log(format!("backend: (poll-30s fallback); inotify_init1 failed: {err}"));
            None
        }
    };
    let backend = if inotify.is_some() {
        "inotify backend"
    } else {
        "poll-30s fallback"
    };
    log(format!("backend: ({backend})"));

    // v0.5.3：记录上一次应用的 FNV-1a 64 位摘要，不再常驻 allow/packages/
    // deny/umount 全文。WebUI 原子替换文件时 mtime 可能不变，摘要仍能防抖。
    let mut last_sig: Option<u64> = None;
    // WebUI 的「装载路径」也要跟开关文件联动，不能只在启动时 publish 一次。
    let mut last_loader_mode = loader::use_elf_loader_enabled();

    loop {
        if let Some(async_fd) = inotify.as_ref() {
            let mut guard = match async_fd.readable().await {
                Ok(g) => g,
                Err(err) => {
                    log(format!("inotify readable failed: {err}; retry in 30s"));
                    tokio::time::sleep(FALLBACK_INTERVAL).await;
                    continue;
                }
            };
            let n = drain_inotify(async_fd.as_raw_fd());
            guard.clear_ready();
            if n == 0 {
                continue; // 虚假可读，继续深度等待
            }
            // 300ms 防抖合并：WebUI 连续写多个文件时只做一次 scope 重建。
            tokio::time::sleep(DEBOUNCE).await;
            let _ = drain_inotify(async_fd.as_raw_fd());
        } else {
            // 降级兜底：30s 低频轮询，较原 1.5s 减少 95% 唤醒。
            tokio::time::sleep(FALLBACK_INTERVAL).await;
        }

        // enabled_modules.list 变化会带来新的 scopes/<id>.list；事件后重建
        // 文件监听集合，并把新出现的目录补挂到 inotify。
        let modules = enabled_module_ids();
        let mut paths = watch_paths.clone();
        paths.extend(module_scope_watch_paths(&modules));
        watch.replace_paths(paths);

        if let Some(async_fd) = inotify.as_ref() {
            // 目录被删/重建后旧 watch 已随 IN_IGNORED 消失，先剔除失效项再补挂。
            watched_dirs.retain(|d| std::path::Path::new(d).is_dir());
            for dir in hotreload_watch_dirs(&state, &modules) {
                if !watched_dirs.contains(&dir)
                    && add_inotify_watch(async_fd.as_raw_fd(), &dir)
                {
                    watched_dirs.insert(dir);
                }
            }
        }

        if !watch.changed() {
            continue; // 元数据没变，连 read_to_string 都不做
        }

        let loader_mode = loader::use_elf_loader_enabled();
        if loader_mode != last_loader_mode {
            publish_runtime_state();
            log(format!("loader_mode changed: {} -> {}", if last_loader_mode { "elf_loader" } else { "default" }, if loader_mode { "elf_loader" } else { "default" }));
            last_loader_mode = loader_mode;
        }

        let allow_text = std::fs::read_to_string(&allow_path).unwrap_or_default();
        let packages_text = std::fs::read_to_string(PACKAGES_LIST).unwrap_or_default();
        let deny_text = std::fs::read_to_string(&deny_path).unwrap_or_default();
        let umount_text = std::fs::read_to_string(&umount_path).unwrap_or_default();
        let umount_exclude_text = std::fs::read_to_string(&umount_exclude_path).unwrap_or_default();
        let umount_mode_text = std::fs::read_to_string(&umount_mode_path).unwrap_or_default();
        let expand_external = std::path::Path::new(&expand_path).exists()
            || common::scope::expand_flag_present(common::scope::AUTO_EXPAND_EXTERNAL_FLAG);
        let omk_expand = common::scope::expand_flag_present(common::scope::OMK_EXPAND_FLAG);
        let allow_all_flag = std::path::Path::new(&allow_all_path).exists();

        // 签名里放"算出来的扩白结果"而不只是模块名：OMK 的 injector.toml、
        // FuckGetPriority 的 config 与 scopes/*.list 都是用户随时会改的文件，
        // 只盯模块名的话改完这些配置要等重启才生效。
        let extra = extra_scope_entries(&modules, expand_external)
            .into_iter().map(|e| e.entry).collect::<Vec<_>>().join("\n");
        let categories_text = std::fs::read_to_string(
            format!("{state}/module_categories.state"),
        ).unwrap_or_default();
        let enabled_text = format!("{}\n--\n{}\n--\n{}", modules.join("\n"), extra, categories_text);
        let sig = hotreload_digest(
            &allow_text, &packages_text, &enabled_text, &deny_text,
            &umount_text, &umount_exclude_text, &umount_mode_text,
            expand_external, omk_expand, allow_all_flag,
        );

        if last_sig == Some(sig) {
            continue; // 内容没变，不写 map、不写日志；本轮全文字符串在此释放
        }

        let plan = scope_plan(&allow_text, expand_external);
        // 分流清单只跟原始 allow.list（已过 deny）走，扩白目标不加载 LSPosed。
        refresh_lsposed_uids(&plan.base_entries, &packages_text, "hotreload");
        write_scope_detail(&plan, &packages_text);
        let (wanted_keys, mut want_allow_all) = parse_scope_keys(&plan.merged, &packages_text);
        want_allow_all |= allow_all_flag;
        if umount_has_wildcard(&umount_text) {
            warn!("umount.list 含 *，通配符不安全，已忽略");
        }
        if umount_has_wildcard(&umount_exclude_text) {
            warn!("umount_exclude.list 含 *，通配符不安全，已忽略");
        }
        let umount_entries = crate::umount::parse_umount_list(&umount_text);
        let umount_uids = crate::umount::resolve_umount_uids(&umount_entries, &packages_text);
        let umount_scope = install_umount_uids(umount_uids);
        let exclude_entries = crate::umount::parse_umount_list(&umount_exclude_text);
        let exclude_uids = crate::umount::resolve_umount_uids(&exclude_entries, &packages_text);
        let exclude_scope = install_umount_excluded_uids(exclude_uids);
        let mode = parse_umount_mode(&umount_mode_text);
        UMOUNT_MODE.store(mode as u8, Ordering::Relaxed);
        if mode == UmountMode::Off {
            // v0.5.3 R2：热重载协程本身是 Tokio 任务，不能同步等待 80ms
            // 助手退出窗口；交给 blocking pool，避免占死仅剩 2 条 worker 线程。
            let _ = tokio::task::spawn_blocking(crate::umount::shutdown_worker);
        }
        let umount_keys: HashSet<i32> = match mode {
            UmountMode::Custom => current_umount_uids().iter().map(|uid| *uid | UID_KEY_TAG).collect(),
            UmountMode::Global => current_umount_excluded_uids().iter().map(|uid| *uid | UID_KEY_TAG).collect(),
            UmountMode::Off => HashSet::new(),
        };
        // 锁内只做同步 map 操作，不跨 await
        let (added, removed, total) = {
            let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
            apply_scope_map(&mut guard, &wanted_keys, want_allow_all, &umount_keys,
                            mode == UmountMode::Global)
        };

        last_sig = Some(sig);
        // 关键修复：apply_scope_map 后立刻刷新 runtime_state，概览页与卸载页
        // 共用同一份 umount_mode/scope/checked/ok，不再等 5 秒节流而滞后。
        publish_runtime_state();
        log(format!(
            "applied: added={added} removed={removed} total={total} allow_all={want_allow_all} umount_mode={} umount_scope={umount_scope} umount_exclude_scope={exclude_scope} uids={} denied={} expand_external={} ({backend})",
            umount_mode_label(mode), wanted_keys.len(), plan.denied.len(), plan.expand_external
        ));
        for d in &plan.denied {
            log(format!("denied: {d}"));
        }
        info!("[hotreload] applied added={added} removed={removed} total={total} allow_all={want_allow_all} umount_mode={} denied={}", umount_mode_label(mode), plan.denied.len());
    }
}

/// 读 `/proc/<pid>/status` 的 real uid（第一行 `Uid:` 的第一个字段）。
fn proc_uid(pid: i32) -> Option<u32> {
    let txt = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in txt.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// 找正在运行的 system_server：cmdline 第一个参数必须**精确等于** `system_server`，
/// 且 real uid 必须是 1000。两者缺一不可 —— 只按名字匹配会被同名 App 骗到，
/// 只按 uid 匹配会把一堆 system 进程都算进来。
fn find_running_system_server() -> Option<i32> {
    for entry in std::fs::read_dir("/proc").ok()? {
        let Ok(entry) = entry else { continue };
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else { continue };
        let argv0 = cmdline.split(|b| *b == 0).next().unwrap_or(&[]);
        if argv0 != b"system_server" {
            continue;
        }
        if proc_uid(pid) == Some(1000) {
            return Some(pid);
        }
    }
    None
}

/// 开机后热拉起场景：等 eBPF 监控循环稳定，再对 system_server 做一次重入。
///
/// 为什么要重试：`service.sh` 拉起 zloader 的时刻，system_server 可能还没把
/// 目标库映射进来（或者刚 fork 完还在 exec 中）。每 2 秒试一次、最多 15 次，
/// 命中即停；全部落空只记一条 warn，不影响主循环与常驻行为。
async fn late_inject_system_server(bridge: String) {
    for attempt in 1..=15 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let Some(pid) = find_running_system_server() else {
            if attempt == 15 {
                crate::loader::tlog("[late-inject-ss] system_server not found after 30s");
            }
            continue;
        };
        let b = bridge.clone();
        let res = task::spawn_blocking(move || crate::loader::reinject_pid(pid, &b)).await;
        match res {
            Ok(Ok(msg)) => {
                crate::loader::tlog(format!("[late-inject-ss] pid={pid} ok: {msg}"));
                info!("[late-inject-ss] pid={pid} ok");
                return;
            }
            Ok(Err(err)) => {
                crate::loader::tlog(format!("[late-inject-ss] pid={pid} failed: {err:#}"));
                warn!("[late-inject-ss] pid={pid} failed: {err:#}");
                return;
            }
            Err(join) => {
                crate::loader::tlog(format!("[late-inject-ss] join error: {join}"));
                return;
            }
        }
    }
}

/// v1.4.0：Vector-ZD ↔ ZLoader-Vega 专属直连通道。
/// 监听 /dev/zloader-lsposed/scope.sock，短连接行协议：
///   SYNC_SCOPE\n  然后每行 uid:<N> / 包名 / *  END\n
/// 收到后立即原子刷新 eBPF map + 原子写回 allow.list，回复 OK added=A removed=R total=T\n。
async fn spawn_scope_server(map: std::sync::Arc<std::sync::Mutex<ScopeMap>>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let state = state_dir().to_string();
    let allow_path = format!("{state}/allow.list");
    let log_path = format!("{state}/seed.log");

    let log = |line: String| {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&log_path) {
            let _ = writeln!(f, "[scope.sock] {line}");
        }
    };

    if let Some(parent) = std::path::Path::new(SCOPE_SOCK).parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    // v0.1-beta10：zloader 与 vectord 均运行在 su 域，直接以原生 su 上下文建 socket，
    // 不写自定义 sockcreate，零 SELinux 策略污染；安全边界继续由 0660 root:root +
    // SO_PEERCRED (uid==0 || (uid==1000 && gid==0)) 双重守住。
    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        log("socket() failed, scope.sock server disabled".into());
        return;
    }

    let _ = std::fs::remove_file(SCOPE_SOCK);
    let cpath = match std::ffi::CString::new(SCOPE_SOCK) {
        Ok(p) => p,
        Err(_) => return,
    };
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = cpath.as_bytes_with_nul();
    if bytes.len() > addr.sun_path.len() {
        unsafe { libc::close(raw_fd) };
        log("scope.sock path too long".into());
        return;
    }
    for (i, b) in bytes.iter().enumerate() {
        addr.sun_path[i] = *b as libc::c_char;
    }
    let addr_len = (std::mem::size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
    if unsafe { libc::bind(raw_fd, &addr as *const _ as *const libc::sockaddr, addr_len) } != 0 {
        unsafe { libc::close(raw_fd) };
        log(format!("bind scope.sock failed: {}", std::io::Error::last_os_error()));
        return;
    }
    // v0.1-beta7 热修（修订版）：0660 root:root —— vectord 降权后的身份是
    // euid=1000 / egid=0 / ruid=0（VectorDaemon.kt 只有 seteuid，全程无 setgid/setegid）。
    // connect() 的 DAC 用 fsgid=0 做 MAY_WRITE 检查，所以属组必须是 root(0)，0660 的
    // 组写位才会放行它；绝不能 chown 0:1000 —— 那既匹配不到 vectord(gid 非 1000)，
    // 又会把 gid 恰为 1000 的 system_server 放进写作用域通道（见热修报告附录 B）。
    // 其余主体在 DAC 层全部 EACCES：system_server/共享 uid(1000:1000)、shell(2000)、
    // radio(1001)、普通 App(>=10000) 的 fsgid 均非 0。
    unsafe {
        libc::chmod(cpath.as_ptr(), 0o660);
        libc::chown(cpath.as_ptr(), 0, 0);
    }
    if unsafe { libc::listen(raw_fd, 16) } != 0 {
        unsafe { libc::close(raw_fd) };
        log("listen scope.sock failed".into());
        return;
    }

    // 移交给 tokio 管理（FromRawFd -> UnixListener::from_std）
    use std::os::unix::net::UnixListener as StdUnixListener;
    use std::os::fd::FromRawFd;
    let std_listener = unsafe { StdUnixListener::from_raw_fd(raw_fd) };
    let listener = match tokio::net::UnixListener::from_std(std_listener) {
        Ok(l) => l,
        Err(e) => {
            log(format!("tokio UnixListener::from_std failed: {e}"));
            return;
        }
    };

    log("scope.sock server listening (0660 root:root, zero-sepolicy)".into());

    loop {
        let (stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                log(format!("accept failed: {e}"));
                continue;
            }
        };
        // P1-C / beta7 热修（修订版）：accept 之后立刻按 SO_PEERCRED 核真实 (uid, gid)。
        // 放行 euid==0（root），或 euid==1000 且 egid==0（= root 拉起后仅 seteuid 的 vectord）。
        // 双字段缺一不可：裸放行 uid==1000 会把 gid=1000 的 system_server（所有第三方
        // 模块与 LSPlant hook 的宿主）也放进可重写 allow.list / eBPF map 的通道。
        //
        // 文件权限 0660 root:root 是 DAC 层的闸（挡普通 App/radio/shell/system_server），
        // 但它挡不住 ① root 域里被攻破的进程；② 某些 ROM 上 su 域内 setuid 后丢权限的进程。
        // 作用域被改写的后果是注入范围整体被接管，所以这里必须再做身份核验 —— 非授权
        // 主体直接 close，一个字节都不回（连"你被拒绝了"都不告诉对方）。
        match peer_cred(&stream) {
            Some(c) if c.uid == 0 || (c.uid == 1000 && c.gid == 0) => {}
            Some(c) => {
                log(format!("[scope.sock] 拒绝非授权客户端: uid={} gid={}", c.uid, c.gid));
                continue;
            }
            None => {
                log("[scope.sock] 取不到对端凭据，关闭连接".into());
                continue;
            }
        }
        let mut reader = BufReader::new(stream);
        let mut first = String::new();
        let mut entries: Vec<String> = Vec::new();

        let ok = loop {
            first.clear();
            let n = match reader.read_line(&mut first).await {
                Ok(n) => n,
                Err(_) => break false,
            };
            if n == 0 {
                break false;
            }
            let line = first.trim_end_matches(['\r', '\n']).to_string();
            if line == "SYNC_SCOPE" {
                continue;
            }
            if line == "END" {
                break true;
            }
            entries.push(line);
        };
        if !ok {
            continue;
        }

        let packages_text = std::fs::read_to_string(PACKAGES_LIST).unwrap_or_default();
        let expand_external = common::scope::expand_flag_present(
            common::scope::AUTO_EXPAND_EXTERNAL_FLAG,
        );
        let plan = scope_plan(&entries.join("\n"), expand_external);
        let (wanted_keys, want_allow_all) = parse_scope_keys(&plan.merged, &packages_text);
        refresh_umount_mode();
        refresh_umount_manifest();
        let mode = current_umount_mode();
        let umount_keys: HashSet<i32> = match mode {
            UmountMode::Custom => current_umount_uids().iter().map(|uid| *uid | UID_KEY_TAG).collect(),
            UmountMode::Global => current_umount_excluded_uids().iter().map(|uid| *uid | UID_KEY_TAG).collect(),
            UmountMode::Off => HashSet::new(),
        };
        let (added, removed, total) = {
            let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
            apply_scope_map(&mut guard, &wanted_keys, want_allow_all, &umount_keys,
                            mode == UmountMode::Global)
        };
        let _ = atomic_write_allow(&allow_path, &entries);
        // scope.sock 是 Vector-ZD 推作用域的主通道，分流清单只跟原始条目走。
        refresh_lsposed_uids(&plan.base_entries, &packages_text, "scope.sock");
        write_scope_detail(&plan, &packages_text);

        log(format!(
            "SYNC_SCOPE: added={added} removed={removed} total={total} entries={} allow_all={want_allow_all} umount_mode={} denied={} expand_external={}",
            entries.len(), umount_mode_label(mode), plan.denied.len(), plan.expand_external
        ));
        for d in &plan.denied {
            log(format!("denied: {d}"));
        }
        info!("[scope.sock] SYNC_SCOPE added={added} removed={removed} total={total} denied={}", plan.denied.len());

        let reply = format!("OK added={added} removed={removed} total={total}\n");
        let _ = reader.write_all(reply.as_bytes()).await;
        let _ = reader.flush().await;
    }
}


// ============================================================================
// v0.2.1：事件通道抽象（RingBuf / PerfEventArray 双轨）
// ============================================================================

enum EventSource {
    Ring(AsyncFd<RingBuf<MapData>>),
    Perf(tokio::sync::mpsc::UnboundedReceiver<EbpfEvent>),
}

impl EventSource {
    async fn next_event(&mut self) -> Result<EbpfEvent> {
        match self {
            EventSource::Ring(fd) => loop {
                let mut lock = fd.readable_mut().await.with_context(|| {
                    format!(
                        "ring buffer 读取失败（不可恢复）：pid={}",
                        process::id()
                    )
                })?;
                if let Some(entry) = lock.get_inner_mut().next() {
                    let buffer: [u8; size_of::<EbpfEvent>()] = (*entry)
                        .try_into()
                        .context("ring buffer 事件长度与 EbpfEvent 不符")?;
                    let event: EbpfEvent = unsafe { mem::transmute(buffer) };
                    return Ok(event);
                }
                lock.clear_ready();
            },
            EventSource::Perf(rx) => rx.recv().await.context("perf 事件通道已关闭"),
        }
    }
}

/// `/sys/devices/system/cpu/online` 形如 `0-7` 或 `0,2-3`。
fn online_cpu_ids() -> Vec<u32> {
    let mut out = Vec::new();
    if let Ok(txt) = std::fs::read_to_string("/sys/devices/system/cpu/online") {
        for part in txt.trim().split(',') {
            if let Some((a, b)) = part.split_once('-') {
                if let (Ok(a), Ok(b)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                    for c in a..=b {
                        out.push(c);
                    }
                }
            } else if let Ok(v) = part.trim().parse::<u32>() {
                out.push(v);
            }
        }
    }
    if out.is_empty() {
        out.push(0);
    }
    out
}

/// 每个在线 CPU 开一个 perf buffer、各起一个 tokio 任务，事件汇入 mpsc。
/// 事件体由 aya 去掉 perf header 后只剩 EbpfEvent 本体，不再有 4 字节长度前缀。
fn spawn_perf_consumers(
    mut map: AsyncPerfEventArray<MapData>,
) -> Result<tokio::sync::mpsc::UnboundedReceiver<EbpfEvent>> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    for cpu in online_cpu_ids() {
        let mut buf = match map.open(cpu, None) {
            Ok(b) => b,
            Err(err) => {
                warn!("perf buffer cpu {cpu} open 失败（跳过）: {err}");
                continue;
            }
        };
        let tx = tx.clone();
        task::spawn(async move {
            let mut buffers: Vec<BytesMut> = (0..8)
                .map(|_| BytesMut::with_capacity(size_of::<EbpfEvent>()))
                .collect();
            loop {
                match buf.read_events(&mut buffers).await {
                    Ok(events) => {
                        for b in buffers.iter().take(events.read) {
                            if b.len() < size_of::<EbpfEvent>() {
                                continue;
                            }
                            let event: EbpfEvent =
                                unsafe { std::ptr::read_unaligned(b.as_ptr() as *const EbpfEvent) };
                            if tx.send(event).is_err() {
                                return;
                            }
                        }
                    }
                    Err(err) => {
                        error!("perf 事件读取失败（不可恢复）: {err}");
                        return;
                    }
                }
            }
        });
    }
    drop(tx);
    Ok(rx)
}

// ============================================================================
// v0.2.1：按需 load/attach 的 uprobe 与 tracepoint 启动
// ============================================================================

fn load_uprobe(bpf: &mut Ebpf) -> Result<()> {
    let program: &mut UProbe = bpf
        .program_mut("handle_specialize_common")
        .context("uprobe 程序缺失")?
        .try_into()?;
    program.load().context("uprobe 程序 load 失败")
}

fn attach_uprobe64(
    bpf: &mut Ebpf,
    addr: u64,
    lib: &str,
) -> Result<aya::programs::uprobe::UProbeLinkId> {
    let program: &mut UProbe = bpf
        .program_mut("handle_specialize_common")
        .context("uprobe 程序缺失")?
        .try_into()?;
    program
        .attach(None, addr, lib, None)
        .context("uprobe attach 失败")
}

fn attach_uprobe32(
    bpf: &mut Ebpf,
    offset: u64,
    lib: &str,
) -> Result<aya::programs::uprobe::UProbeLinkId> {
    let program: &mut UProbe = bpf
        .program_mut("handle_specialize_common")
        .context("uprobe 程序缺失")?
        .try_into()?;
    program
        .attach(None, offset, lib, None)
        .context("uprobe32 attach 失败")
}

fn start_tracepoint_engine(bpf: &mut Ebpf) -> Result<TracePointLinkId> {
    let program: &mut TracePoint = bpf
        .program_mut("handle_sys_exit_setresuid")
        .context("tracepoint 程序缺失")?
        .try_into()?;
    program.load().context("tracepoint 程序 load 失败")?;
    program
        .attach("raw_syscalls", "sys_exit")
        .context("tracepoint attach 失败")
}

/// v0.4.6：kallsyms 里是否真的存在这个符号（按空白分词精确匹配，
/// 避免把注释或 `__arm64_sys_setresgid` 误判成 `__sys_setresgid`）。
fn kallsyms_has_symbol(kallsyms: &str, name: &str) -> bool {
    kallsyms
        .lines()
        .any(|line| line.split_whitespace().any(|field| field == name))
}

/// v0.4.6：kretprobe 目标选择。
///
/// `__sys_setresgid` 是架构无关的公共实现，优先挂它即可同时覆盖 64 位与
/// 32 位 compat 调用；没有时退到 arm64 包装符号，并在存在 32 位 zygote
/// 且 kallsyms 暴露 compat 包装时追加 `__arm64_compat_sys_setresgid32`。
/// x86_64 仅作为宿主/模拟器兜底；空列表表示该级不可用。
fn select_setresgid_kprobe_targets(
    kallsyms: &str,
    has_32bit: bool,
) -> Vec<&'static str> {
    if kallsyms_has_symbol(kallsyms, "__sys_setresgid") {
        return vec!["__sys_setresgid"];
    }
    if kallsyms_has_symbol(kallsyms, "__arm64_sys_setresgid") {
        let mut targets = vec!["__arm64_sys_setresgid"];
        if has_32bit
            && kallsyms_has_symbol(kallsyms, "__arm64_compat_sys_setresgid32")
        {
            targets.push("__arm64_compat_sys_setresgid32");
        }
        return targets;
    }
    if kallsyms_has_symbol(kallsyms, "__x64_sys_setresgid") {
        return vec!["__x64_sys_setresgid"];
    }
    Vec::new()
}

fn read_kernel_kallsyms() -> String {
    std::fs::read_to_string("/proc/kallsyms").unwrap_or_default()
}

/// v0.4.6：fexit 引擎。BTF Trampoline 需要内核 BTF；BTF 不可用时直接报错，
/// 由调用方降级到 kretprobe，而不是带着空 BTF 硬加载。
fn start_fexit_engine(bpf: &mut Ebpf, btf_ready: bool) -> Result<FExitLinkId> {
    if !btf_ready {
        bail!("内核 BTF 不可用，fexit/BTF Trampoline 不可加载");
    }
    let btf = Btf::from_sys_fs().context("读取 /sys/kernel/btf/vmlinux 失败")?;
    let program: &mut FExit = bpf
        .program_mut("handle_fexit_setresgid")
        .context("fexit 程序缺失")?
        .try_into()?;
    program
        .load("__sys_setresgid", &btf)
        .context("fexit load(__sys_setresgid) 失败")?;
    program.attach().context("fexit attach 失败")
}

/// v0.4.6：kretprobe 引擎。主目标 attach 成功即视为该级可用；32 位 compat
/// 目标失败只记日志，不影响 64 位主链路。主目标失败则整级失败。
fn start_kretprobe_engine(
    bpf: &mut Ebpf,
    targets: &[&str],
) -> Result<Vec<KProbeLinkId>> {
    if targets.is_empty() {
        bail!("kallsyms 中没有可用的 setresgid kprobe 目标");
    }
    let program: &mut KProbe = bpf
        .program_mut("handle_kretprobe_setresgid")
        .context("kretprobe 程序缺失")?
        .try_into()?;
    program.load().context("kretprobe 程序 load 失败")?;

    let mut links = Vec::new();
    for (idx, sym) in targets.iter().enumerate() {
        match program.attach(*sym, 0) {
            Ok(id) => {
                info!("kretprobe attached: {sym} ({id:?})");
                crate::loader::tlog(format!("kretprobe attached: {sym} ({id:?})"));
                links.push(id);
            }
            Err(err) if idx == 0 => {
                bail!("kretprobe 主目标 {sym} attach 失败：{err}");
            }
            Err(err) => {
                warn!("kretprobe 次要目标 {sym} attach 失败（忽略）：{err}");
                crate::loader::tlog(format!(
                    "kretprobe 次要目标 {sym} attach 失败（忽略）：{err}"
                ));
            }
        }
    }
    Ok(links)
}

pub async fn main(bridge: &str, filter: Option<&str>, late_inject_ss: bool) -> Result<()> {
    bump_rlimit();
    // v0.5.3 R2：页大小只读一次，后续 runtime_state 直接取缓存。
    let _ = runtime_page_size();
    init_lifecycle();
    init_reload_count();
    // ZN 清单必须在 eBPF 前置挂载前扫描，决定是否挂 sched_process_exec。
    refresh_zn_manifest();
    refresh_umount_mode();
    refresh_umount_manifest();

    // v0.5.5：开机自愈 v2。上一轮若触发 boot guard/watchdog，则只隔离
    // system_server 上次实际加载的非核心第三方模块，不碰核心框架。
    let healed_ss = crate::quarantine::quarantine_suspect_ss_modules_on_boot();
    crate::loader::tlog(format!(
        "[boot-heal-v2] quarantined ss suspects: {}",
        if healed_ss.is_empty() { "none".to_string() } else { healed_ss.join(",") }
    ));

    // v1.0.5：Pre-flight 体检先落盘，再碰 eBPF。
    // 后面任何一步失败（内核缺 CONFIG、符号对不上、SDK 不支持），
    // 用户都能在 compat_check.log 里看到完整上下文，而不是只有一句英文报错。
    crate::compat::begin();

    // v0.3.5：BTF 探测一次，既写入 compat_check.log，也作为 eBPF 无 BTF 重试依据。
    let btf_status = crate::compat::probe_kernel_btf();
    BTF_READY.store(btf_status.ready(), Ordering::Relaxed);
    crate::loader::tlog(format!("btf: {}", btf_status.label()));

    let (mut ebpf, backend) = match load_ebpf(btf_status.ready()) {
        Ok(b) => b,
        Err(e) => {
            // 分类诊断 → 中文写盘 → 优雅退出（交给 service.sh 30s 退避 + trying 熔断）
            let diag = diagnose_ebpf_failure(&e);
            report_fatal(&diag);
            crate::compat::record_ebpf_failure(&diag);
            return Err(e);
        }
    };

    if EbpfLogger::init(&mut ebpf).is_err() {
        debug!("ebpf logs are not available on release build");
    }

    let channel = ebpf.take_map("EVENT_CHANNEL").expect("failed to take event channel");
    let mut events = match backend {
        EventBackend::RingBuf => EventSource::Ring(
            AsyncFd::new(RingBuf::try_from(channel).context("EVENT_CHANNEL 不是 RingBuf")?)?,
        ),
        EventBackend::PerfEventArray => {
            let map = AsyncPerfEventArray::try_from(channel)
                .context("EVENT_CHANNEL 不是 PerfEventArray")?;
            EventSource::Perf(spawn_perf_consumers(map)?)
        }
    };
    crate::loader::tlog(format!("event channel backend = {backend:?}"));

    // v0.2.1 审计尾项：前置 tracepoint 挂载不再用 `?` 直接退出。
    // 任一挂载失败都记录到 pre_tp_errors，稍后与 start_tracepoint_engine 统一归因：
    // 只要前置链路不完整，就强制走 uprobe 回退并落盘 trigger_mode / fallback_reason。
    // R5：raw_syscalls/sys_exit 的 setresuid 采集已由 start_tracepoint_engine 独立挂载，
    // 这里不再重复挂第二份，避免同一 tracepoint 被两个程序重复消费。
    let mut pre_tp_errors: Vec<String> = Vec::new();
    for (category, name) in [
        ("task", "task_rename"),
        ("task", "task_newtask"),
        ("sched", "sched_process_exit"),
    ] {
        match attach_tracepoint(&mut ebpf, category, name) {
            Ok(id) => {
                crate::loader::tlog(format!("tp: {category}/{name} attached ({id:?})"));
            }
            Err(err) => {
                let reason = format!("{category}/{name}: {err:#}");
                warn!("前置 tracepoint 挂载失败（继续，稍后归因）：{reason}");
                crate::loader::tlog(format!("tp: {category}/{name} attach 失败（继续）：{reason}"));
                pre_tp_errors.push(reason);
            }
        }
    }

    // v0.3.2：没有 zn_modules.txt 时绝不挂 sched_process_exec，零事件开销。
    if ZN_COUNT.load(Ordering::Relaxed) > 0 {
        match attach_tracepoint(&mut ebpf, "sched", "sched_process_exec") {
            Ok(id) => crate::loader::tlog(format!(
                "tp: sched/sched_process_exec attached ({id:?}) for {} ZN target(s)",
                ZN_COUNT.load(Ordering::Relaxed)
            )),
            Err(err) => {
                warn!("ZN native trigger attach failed: {err:#}");
                crate::loader::tlog(format!("[zn] sched_process_exec attach failed: {err:#}"));
            }
        }
    } else {
        crate::loader::tlog("[zn] no manifest: sched_process_exec not attached".to_string());
    }

    crate::loader::tlog(format!("=== loader start pid={} ===", std::process::id()));

    let uprobe_lib = "/system/lib64/libandroid_runtime.so";

    // 只用基名匹配，不要带参数表。
    // 上游这里写死了完整 mangled name，那是 SDK 31-34 的 20 参数版：
    //   ...P13_jobjectArray l l i P8_jstring...S5_ b b
    // Android 15(SDK 35) 多出 bounding_capabilities 和 mount_sysprop_overrides：
    //   ...P13_jobjectArray l l l i P8_jstring...S5_ b b b   (22 个参数)
    // 带参数表去 starts_with 必然 False -> resolve_for_uprobe 返回 Err -> 启动即退出。
    // 用基名后由 ArgCounter 从符号名数出真实参数个数，
    // SpecializeArgs 的 arg!(35, N) 表本来就按 22 个字段排的，两边正好对上。
    let specialize_prefix = "_ZN12_GLOBAL__N_116SpecializeCommonE";
    let (func_name, func_addr) = match symbols::resolve_for_uprobe(uprobe_lib, specialize_prefix) {
        Ok(v) => v,
        Err(err) => {
            let msg = format!("64 位 libandroid_runtime.so 里找不到 SpecializeCommon：{err:#}");
            crate::compat::record_error(&msg);
            return Err(err.context(msg));
        }
    };

    // v1.0.5：按 SDK 校验参数表。
    //   SDK 31–34 → 必须 20 参
    //   SDK 35–36 → 必须 22 参
    //   SDK 37    → 22 参，或 >22 参且前 22 个核心参数类型一致（Android 17 尾部追加）
    // 校验不过就**在加载 uprobe 之前**退出：带着错位的参数表注入只会把 zygote 弄崩。
    let sdk = common::zygote::sdk_version();
    let actual_argc = match ArgCounter::count(&func_name) {
        Ok(n) => n,
        Err(err) => {
            let msg = format!("无法从符号名数出参数个数：{err:#}（sym={func_name}）");
            crate::compat::record_error(&msg);
            return Err(err.context(msg));
        }
    };
    let type_sig = common::signature::signature_of(&func_name).unwrap_or_default();
    let core_ok = common::zygote::core_signature_matches(&type_sig, sdk);
    let expect_argc = common::zygote::argc_for(sdk).unwrap_or(0);
    let arg_check = common::zygote::check_argc(sdk, actual_argc, core_ok);
    crate::compat::record_specialize(&func_name, sdk, actual_argc, expect_argc, arg_check);
    info!(
        "SpecializeCommon: sdk={sdk} argc={actual_argc} expect={expect_argc} -> {}",
        arg_check.label()
    );

    if !arg_check.is_pass() {
        let msg = format!(
            "SpecializeCommon 参数表校验失败：sdk={sdk} actual_argc={actual_argc} \
             expect={expect_argc} result={}（sym={func_name}）",
            arg_check.label()
        );
        crate::compat::record_error(&msg);
        report_fatal(&msg);
        bail!("{msg}");
    }

    // 只解释已知前缀：Android 17 尾部多出来的参数原样透传给 ART。
    let args_count = common::zygote::inject_slots(sdk, actual_argc, false)
        .unwrap_or(actual_argc.min(22));
    info!("SpecializeCommon has {actual_argc} arguments, injecting first {args_count}");

    // PAC 检测：读**磁盘文件**入口的 16 字节。
    // uprobe 挂上之后进程内存里的入口第一条指令是 BRK #5，读内存永远判成 None。
    let pac = crate::compat::detect_pac_of(uprobe_lib, func_addr);
    crate::compat::record_pac(pac, uprobe_lib, func_addr);
    crate::loader::tlog(format!(
        "PAC: {} ({uprobe_lib}+{func_addr:#x})",
        pac.label()
    ));

    // 必须在 uprobe.load() 之前把白名单 uid 写进 ZYGOTE_PID，
    // 但**不能 take_map**：uprobe 程序现在也引用 ZYGOTE_PID，
    // take_map 会把它从 Ebpf 的 map 集合里移走，之后 uprobe.load() 解析不到，
    // 往指令里塞无效 fd → "fd 13 is not pointing to valid bpf_map / processed 0 insns"。
    // 所以这里用 map_mut 借用，map 留在集合里。返回值是已核验的主 zygote 集合。
    let mut main_zygote_pids = seed_existing_zygotes(&mut ebpf)?;

    // 全局挂一次（pid=None），不按进程逐个 attach。
    // 这样不需要"先停住所有 fork、再挂 uprobe、再放行"那一套，
    // 也就没有"停了没放"的泄漏面。非白名单进程只是多跑一次极短的 BPF 程序。
    crate::loader::tlog(format!("uprobe: {func_name} @ {func_addr:#x} in {uprobe_lib}"));

    // v0.3.5：`force_uprobe.flag` 强制 uprobe 档；uprobe 无法 load/attach 时
    // 必须回退 tracepoint 而不是熔断。`use_uprobe.flag` 仍是普通手动档。
    let force_uprobe = std::path::Path::new(&format!("{}/force_uprobe.flag", state_dir())).exists()
        || std::path::Path::new("/dev/zloader-lsposed/force_uprobe.flag").exists()
        || std::env::var("ZLOADER_FORCE_UPROBE").ok().as_deref() == Some("1");
    let use_uprobe = force_uprobe
        || std::path::Path::new(&format!("{}/use_uprobe.flag", state_dir())).exists()
        || std::path::Path::new("/dev/zloader-lsposed/use_uprobe.flag").exists();
    // v0.4.6：显式跳过 fexit/kretprobe 两级，直接从 tracepoint 档开始尝试。
    let use_tracepoint =
        std::path::Path::new(&format!("{}/use_tracepoint.flag", state_dir())).exists()
        || std::path::Path::new("/dev/zloader-lsposed/use_tracepoint.flag").exists()
        || std::path::Path::new("/debug_ramdisk/zloader-lsposed/use_tracepoint.flag").exists();
    if force_uprobe {
        crate::loader::tlog("force_uprobe.flag 存在：强制 uprobe 档，失败自动回退 tracepoint".to_string());
    }
    if use_tracepoint {
        crate::loader::tlog("use_tracepoint.flag 存在：跳过 fexit/kretprobe，直接使用 tracepoint".to_string());
    }

    // ---- v1.0.3：32 位（armeabi-v7a）链路 ----
    //
    // 纯 64 位系统上 /system/lib/libandroid_runtime.so 不存在（或没有 32 位 zygote），
    // 这里必须**静默跳过**：不打 error、不 return Err，64 位主链路完全不受影响。
    // v0.2.1：本段只做符号解析与参数校验，attach 延迟到 64 位链路真正走 uprobe 时。
    let uprobe_lib_32 = "/system/lib/libandroid_runtime.so";
    let bridge_32_path = if bridge.ends_with("liblsposed_loader.so") {
        bridge.replace("liblsposed_loader.so", "liblsposed_loader32.so")
    } else {
        "/dev/zloader-lsposed/liblsposed_loader32.so".to_string()
    };
    let mut bridge_32 = String::new();
    let mut args_count_32 = 0usize;
    let mut uprobe32_plan: Option<(u64, usize)> = None;

    if std::path::Path::new(uprobe_lib_32).exists() {
        match symbols::resolve_for_uprobe(uprobe_lib_32, specialize_prefix) {
            Ok((func_name_32, func_addr_32)) => {
                let params = ArgCounter::count(&func_name_32).unwrap_or(0);

                // v1.0.5：32 位同样过一遍参数表校验。
                // AAPCS32 下 jlong 占两个 4 字节槽，但**参数个数**与 64 位一致（20 / 22），
                // 所以判定规则完全复用 check_argc。
                // 32 位是可选链路：校验不过就整段跳过，64 位主链路不受影响。
                let sig32 = common::signature::signature_of(&func_name_32).unwrap_or_default();
                let core32 = common::zygote::core_signature_matches(&sig32, sdk);
                let expect32 = common::zygote::argc_for(sdk).unwrap_or(0);
                let check32 = common::zygote::check_argc(sdk, params, core32);
                crate::compat::record_specialize_32(&func_name_32, sdk, params, expect32, check32);

                if !check32.is_pass() {
                    crate::loader::tlog(format!(
                        "uprobe32: 参数表校验失败（sdk={sdk} params={params} result={}），32 位链路跳过",
                        check32.label()
                    ));
                } else {
                    // AAPCS32：每个 jlong 占两个 4 字节槽；Android 17 的尾部参数同样只透传。
                    args_count_32 = common::zygote::inject_slots(sdk, params, true).unwrap_or(0);

                    // v1.0.4：ARM32 的 SpecializeCommon 是 Thumb-2 函数，ELF 符号给的
                    // 偏移带着 bit0 的 Thumb 标记（实机是奇数 0x162c21）。uprobe 走
                    // perf_event_open，内核要求挂点偶对齐，传奇数直接 EINVAL ——
                    // 这就是 "uprobe32 attach failed: perf_event_open failed" 的根因。
                    let uprobe_offset_32 = func_addr_32 & !1u64;
                    crate::loader::tlog(format!(
                        "uprobe32: {func_name_32} @ {func_addr_32:#x} (attach {uprobe_offset_32:#x}) \
                         in {uprobe_lib_32} (params={params} slots={args_count_32})"
                    ));
                    uprobe32_plan = Some((uprobe_offset_32, args_count_32));
                }
            }
            Err(err) => {
                crate::loader::tlog(format!("uprobe32 符号解析失败（忽略）: {err}"));
            }
        }
    } else {
        crate::loader::tlog("uprobe32: 无 /system/lib/libandroid_runtime.so，32 位链路跳过");
    }

    let mut uprobe_loaded = false;
    let mut uprobe_active = false;
    let mut force_fallback_reason: Option<String> = None;
    let mut global_link: Option<aya::programs::uprobe::UProbeLinkId> = None;
    let mut link_32: Option<aya::programs::uprobe::UProbeLinkId> = None;
    // v0.4.6：fexit / kretprobe 链接必须与 uprobe/tracepoint 链接同生命周期持有，
    // SIGTERM 时主动释放，避免守护进程退出后内核探针仍挂着。
    let mut _fexit_link: Option<FExitLinkId> = None;
    let mut _kprobe_links: Vec<KProbeLinkId> = Vec::new();
    let mut early_mode: Option<&'static str> = None;

    if use_uprobe {
        match load_uprobe(&mut ebpf) {
            Ok(()) => {
                uprobe_loaded = true;
                match attach_uprobe64(&mut ebpf, func_addr, uprobe_lib) {
                    Ok(link) => {
                        uprobe_active = true;
                        info!("global uprobe attached: {link:?}");
                        crate::loader::tlog(format!("uprobe attached: {link:?}"));
                        global_link = Some(link);

                        if let Some((offset, slots)) = uprobe32_plan {
                            match attach_uprobe32(&mut ebpf, offset, uprobe_lib_32) {
                                Ok(link) => {
                                    info!("32-bit uprobe attached: {link:?}");
                                    crate::loader::tlog("uprobe32 attached");
                                    bridge_32 = bridge_32_path.clone();
                                    args_count_32 = slots;
                                    link_32 = Some(link);
                                }
                                Err(err) => {
                                    // 挂不上就放弃 32 位，不影响 64 位
                                    crate::loader::tlog(format!("uprobe32 attach failed (忽略): {err}"));
                                }
                            }
                        }
                    }
                    Err(err) if force_uprobe => {
                        let reason = format!("force_uprobe attach 64 位失败：{err:#}");
                        error!("{reason}；自动回退 tracepoint");
                        crate::loader::tlog(&reason);
                        force_fallback_reason = Some(reason);
                    }
                    Err(err) => return Err(err),
                }
            }
            Err(err) if force_uprobe => {
                let reason = format!("force_uprobe load 失败：{err:#}");
                error!("{reason}；自动回退 tracepoint");
                crate::loader::tlog(&reason);
                force_fallback_reason = Some(reason);
            }
            Err(err) => return Err(err),
        }
    } else {
        crate::loader::tlog("tracepoint 档：跳过 uprobe load/attach（杜绝 4 KB 可执行脏页）".to_string());
    }

    // ---- v0.4.6：精准 setresgid 四级调度 ----
    // 非手动 uprobe、非强制 tracepoint，且前置 tracepoint 链路完整时：
    // fexit -> kretprobe -> tracepoint -> uprobe。前两级任一成功就不再挂全局
    // raw_syscalls/sys_exit，消除全系统 sys_exit 入口开销。
    if !uprobe_active && !use_uprobe && !use_tracepoint && pre_tp_errors.is_empty() {
        match start_fexit_engine(&mut ebpf, btf_status.ready()) {
            Ok(id) => {
                info!("fexit inject engine attached: {id:?}");
                crate::loader::tlog(format!(
                    "fexit 注入引擎已挂载（精准 __sys_setresgid，{id:?}）"
                ));
                _fexit_link = Some(id);
                early_mode = Some("fexit");
            }
            Err(err) => {
                let reason = format!("{err:#}");
                warn!("fexit 启动失败，降级 kretprobe：{reason}");
                crate::loader::tlog(format!("fexit 启动失败，降级 kretprobe：{reason}"));

                let kallsyms = read_kernel_kallsyms();
                let has_32bit = std::path::Path::new("/system/lib/libandroid_runtime.so").exists();
                let targets = select_setresgid_kprobe_targets(&kallsyms, has_32bit);
                if targets.is_empty() {
                    crate::loader::tlog(
                        "kretprobe: kallsyms 未找到 __sys_setresgid/__arm64_sys_setresgid/__x64_sys_setresgid，继续降级 tracepoint"
                            .to_string(),
                    );
                } else {
                    crate::loader::tlog(format!(
                        "kretprobe 目标选择：{}（has_32bit={has_32bit}）",
                        targets.join(", ")
                    ));
                    match start_kretprobe_engine(&mut ebpf, &targets) {
                        Ok(links) => {
                            info!("kretprobe inject engine attached: {} link(s)", links.len());
                            crate::loader::tlog(format!(
                                "kretprobe 注入引擎已挂载（{} link(s)）",
                                links.len()
                            ));
                            _kprobe_links = links;
                            early_mode = Some("kretprobe");
                        }
                        Err(err) => {
                            let reason = format!("{err:#}");
                            warn!("kretprobe 启动失败，降级 tracepoint：{reason}");
                            crate::loader::tlog(format!(
                                "kretprobe 启动失败，降级 tracepoint：{reason}"
                            ));
                        }
                    }
                }
            }
        }
    } else if !uprobe_active {
        if use_uprobe {
            crate::loader::tlog(
                "uprobe 手动档：跳过 fexit/kretprobe，直接进入 tracepoint 回退"
                    .to_string(),
            );
        } else if use_tracepoint {
            crate::loader::tlog(
                "use_tracepoint.flag：跳过 fexit/kretprobe，直接进入 tracepoint"
                    .to_string(),
            );
        } else if !pre_tp_errors.is_empty() {
            crate::loader::tlog(format!(
                "前置 tracepoint 不完整，跳过 fexit/kretprobe：{}",
                pre_tp_errors.join("; ")
            ));
        }
    }

    // ---- v0.2.0 tracepoint 正式注入引擎 / v0.2.1 自动回退 ----
    let mut fallback_reason: Option<String> = None;
    let mut _tp_link: Option<TracePointLinkId> = None;
    if !uprobe_active && early_mode.is_none() {
        let tp_result = if use_tracepoint || pre_tp_errors.is_empty() {
            start_tracepoint_engine(&mut ebpf)
        } else {
            Err(anyhow::anyhow!(
                "前置 tracepoint 挂载不完整：{}",
                pre_tp_errors.join("; ")
            ))
        };
        match tp_result {
            Ok(id) => {
                info!("tracepoint inject engine attached: {id:?}");
                crate::loader::tlog("tracepoint 注入引擎已挂载（默认档）".to_string());
                _tp_link = Some(id);
                if let Some(reason) = &force_fallback_reason {
                    crate::loader::tlog(format!("force_uprobe 已回退 tracepoint：{reason}"));
                }
            }
            Err(err) => {
                let reason = format!("{err:#}");
                if force_uprobe {
                    // force_uprobe 已经失败，tracepoint 也起不来：两档都不可用，
                    // 如实返回错误交给 service.sh 退避；绝不假装成功。
                    error!("force_uprobe 与 tracepoint 均不可用：{reason}");
                    return Err(anyhow::anyhow!(
                        "force_uprobe 失败且 tracepoint 回退失败：{reason}"
                    ));
                }
                error!("tracepoint 启动失败，自动回退 uprobe：{reason}");
                crate::loader::tlog(format!("tracepoint 启动失败，自动回退 uprobe：{reason}"));
                fallback_reason = Some(reason);

                if !uprobe_loaded {
                    load_uprobe(&mut ebpf).context("回退 uprobe 加载失败")?;
                }
                let link = attach_uprobe64(&mut ebpf, func_addr, uprobe_lib)
                    .context("回退 uprobe attach 失败")?;
                uprobe_active = true;
                info!("fallback uprobe attached: {link:?}");
                crate::loader::tlog(format!("fallback uprobe attached: {link:?}"));
                global_link = Some(link);

                if let Some((offset, slots)) = uprobe32_plan {
                    match attach_uprobe32(&mut ebpf, offset, uprobe_lib_32) {
                        Ok(link) => {
                            info!("32-bit fallback uprobe attached: {link:?}");
                            crate::loader::tlog("uprobe32 attached (fallback)");
                            bridge_32 = bridge_32_path.clone();
                            args_count_32 = slots;
                            link_32 = Some(link);
                        }
                        Err(err) => {
                            crate::loader::tlog(format!("uprobe32 attach failed (fallback, 忽略): {err}"));
                        }
                    }
                }
            }
        }
    }

    let mode = if let Some(mode) = early_mode {
        mode
    } else if uprobe_active {
        "uprobe"
    } else {
        "tracepoint"
    };
    // 旧版曾把 tracepoint 回退 uprobe 记为 uprobe_fallback；v0.4.6 统一写 uprobe。
    // 保留别名提示，兼容仍按旧值判断的外部脚本。
    let legacy_uprobe_mode = "uprobe_fallback";
    if fallback_reason.is_some() {
        crate::loader::tlog(format!(
            "旧状态兼容：{legacy_uprobe_mode} 已统一记为 uprobe"
        ));
    }
    let mode_path = format!("{}/trigger_mode", state_dir());
    let _ = std::fs::write(&mode_path, format!("{mode}\n"));
    let reason_path = format!("{}/fallback_reason", state_dir());
    match &fallback_reason {
        Some(reason) => {
            let _ = std::fs::write(&reason_path, format!("{reason}\n"));
            crate::loader::tlog(format!("fallback reason ({reason_path}): {reason}"));
        }
        None => {
            let _ = std::fs::remove_file(&reason_path);
        }
    }
    crate::loader::tlog(format!("trigger mode = {mode} ({mode_path})"));
    let force_reason_path = format!("{}/force_uprobe_fallback.reason", state_dir());
    match &force_fallback_reason {
        Some(reason) => {
            let _ = std::fs::write(&force_reason_path, format!("{reason}\n"));
            crate::loader::tlog(format!("force_uprobe fallback ({force_reason_path}): {reason}"));
        }
        None => {
            let _ = std::fs::remove_file(&force_reason_path);
        }
    }
    // v0.3.5：实际 uprobe 成功时必须如实写 mode=uprobe（旧版误写成 uprobe_fallback）。
    let runtime_mode = mode;
    let _ = RUNTIME_MODE.set(runtime_mode.to_string());
    if lifecycle_value() == LIFECYCLE_LATE_LOAD {
        // late-load 状态保留到首轮发布后再切 active，便于 WebUI/诊断确认热拉起路径。
        task::spawn(async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if lifecycle_value() == LIFECYCLE_LATE_LOAD {
                set_lifecycle(LIFECYCLE_ACTIVE);
                publish_runtime_state();
            }
        });
    } else {
        set_lifecycle(LIFECYCLE_ACTIVE);
    }
    publish_runtime_state();
    let _ = (&global_link, &link_32, &_tp_link, &_fexit_link, &_kprobe_links);

    // v1.4.0：uprobe 已 load + attach，eBPF 指令里的 ZYGOTE_PID fd 引用已固化；
    // 此时 take_map 只移走 Rust 侧的 map 句柄，不影响已加载程序。
    // 该句柄由两个后端共享：① allow.list 轮询热更新（冷启动/手工编辑兜底）
    // ② scope.sock 直连服务端（Vector-ZD 推送，毫秒级生效）。
    // 用 Arc<Mutex> 共享，锁内只做同步 map 操作、不跨 await。
    match ebpf.take_map("ZYGOTE_PID") {
        Some(raw_map) => {
            match aya::maps::HashMap::<aya::maps::MapData, i32, u8>::try_from(raw_map) {
                Ok(scope_map) => {
                    let shared = std::sync::Arc::new(std::sync::Mutex::new(scope_map));
                    let _ = SCOPE_MAP.set(shared.clone());
                    // ZN 负 key 必须在 SCOPE_MAP 建立后写入；take_map 之前写不了。
                    with_staged_zn_entries(|entries| apply_native_keys(&[], entries));
                    // ① 轮询后端（冷启动 + WebUI 手工编辑兼容回退）
                    task::spawn(spawn_allowlist_hotreload(shared.clone()));
                    // ② scope.sock 直连服务端（Vector-ZD 推送，毫秒级生效）
                    task::spawn(spawn_scope_server(shared));
                    crate::loader::tlog("scope.sock + allow.list hotreload started");
                }
                Err(err) => {
                    warn!("failed to wrap ZYGOTE_PID map: {err}");
                }
            }
        }
        None => {
            warn!("ZYGOTE_PID map missing after uprobe load, scope backends disabled");
        }
    }

    // v0.3.4：所有引用 ZYGOTE_CHILDREN 的程序已 load/attach，此时 take_map
    // 只移走用户态句柄，不影响已加载 eBPF；之后 runtime_state 直接读内核聚合值。
    match ebpf.take_map("ZYGOTE_CHILDREN") {
        Some(raw_map) => {
            match aya::maps::HashMap::<aya::maps::MapData, i32, u64>::try_from(raw_map) {
                Ok(map) => {
                    let shared = std::sync::Arc::new(std::sync::Mutex::new(map));
                    let _ = TELEM_MAP.set(shared);
                    publish_runtime_state();
                    crate::loader::tlog("telemetry map ZYGOTE_CHILDREN readback enabled");
                }
                Err(err) => warn!("failed to wrap ZYGOTE_CHILDREN map: {err}"),
            }
        }
        None => warn!("ZYGOTE_CHILDREN map missing after uprobe load, telemetry disabled"),
    }

    // v0.1-beta9：临时 Root / 热拉起模式下，eBPF 已就绪，对运行中的 system_server
    // 做一次桥接库重入（不软重启）。常驻 Root 不传该开关，走原有 zygote uprobe 路径。
    if late_inject_ss {
        crate::loader::tlog("[late-inject-ss] enabled: will re-enter running system_server");
        task::spawn(late_inject_system_server(bridge.to_string()));
    }

    let mut circuit = CircuitBreaker::new(
        BOOTLOOP_DETECT_DURATION,
        BOOTLOOP_DETECT_THRESHOLD
    );
    let circuit_state_path = format!("{}/circuit_open.state", state_dir());
    if std::path::Path::new(&circuit_state_path).exists() {
        // “重启恢复”：进程重新拉起时清掉上一次的熔断标记，默认回到可注入状态。
        // 文件只用于同一守护进程生命周期内的 WebUI/Action 展示与手动清理。
        let _ = std::fs::remove_file(&circuit_state_path);
        crate::loader::tlog(format!(
            "[circuit] 重启清空上次熔断状态：{circuit_state_path}"
        ));
    }
    
    let check_process = if let Some(filter) = filter {
        unsafe {
            let library = Box::new(Library::new(filter)?);
            let library = Box::leak(library);  // Fixme: don't leak memory
            let func: Symbol<extern "C" fn(libc::uid_t, *const c_char, *const c_char) -> bool> = library.get(b"check_process")?;
            Some(func)
        }
    } else {
        None
    };

    let started = Instant::now();
    // v0.3.4：遥测分桶只在状态发布时汇总，最多每 5s 落一次盘；注入热路径
    // 只做原子加，不写 runtime_state。
    let mut last_telem_publish = Instant::now();
    // R6：同批 zygote 成对退出防抖，只记录上次真正计入熔断的崩溃。
    let mut last_zygote_crash: Option<Instant> = None;
    let mut sigusr1 = tokio::signal::unix::signal(
        tokio::signal::unix::SignalKind::user_defined1()
    ).context("SIGUSR1 handler")?;
    let mut sigterm = tokio::signal::unix::signal(
        tokio::signal::unix::SignalKind::terminate()
    ).context("SIGTERM handler")?;

    loop {
        // v0.4.8：冷却窗口到点自动复位；WebUI / Action 删除 circuit_open.state
        // 仍可立即手动解除。两条路径都在下一轮恢复注入。
        if circuit.is_open() {
            let cooled = circuit.try_close_after_cooldown(Instant::now());
            let state_removed = !std::path::Path::new(&circuit_state_path).exists();
            if cooled || state_removed {
                if cooled {
                    let _ = std::fs::remove_file(&circuit_state_path);
                }
                CIRCUIT_OPEN.store(false, Ordering::Relaxed);
                CRASH_COUNT.store(0, Ordering::Relaxed);
                set_lifecycle(LIFECYCLE_ACTIVE);
                publish_runtime_state();
                if cooled {
                    crate::loader::tlog(
                        "[circuit] 冷却窗口已到点，自动复位，恢复注入".to_string()
                    );
                } else {
                    crate::loader::tlog("[circuit] 状态文件已删除，熔断解除，恢复注入".to_string());
                }
            }
        }

        // v0.2.1：RingBuf / PerfEventArray 统一由 EventSource 读取。
        // 这里仍是唯一"真正不可恢复"的面：事件 fd 已不可用（程序被卸载、fd 被关、
        // 或内核返回硬错误）；瞬时 EINTR / EWOULDBLOCK 由 AsyncFd 内部消化。
        // R4：正常注入态直接阻塞等待内核事件，不再每 2 秒空醒；
        // 仅熔断态保留 2s 超时，以便删除 circuit_open.state 后自动恢复。
        let event = tokio::select! {
            _ = sigterm.recv() => {
                handle_sigterm();
                // 主动释放内核探针 link（uprobe64/uprobe32/tracepoint/fexit/kretprobe），
                // 再走正常栈展开；不留 eBPF 监听真空。
                global_link.take();
                link_32.take();
                _tp_link.take();
                _fexit_link.take();
                _kprobe_links.clear();
                return Ok(());
            }
            _ = sigusr1.recv() => {
                handle_soft_reload();
                continue;
            }
            res = async {
                if circuit.is_open() {
                    tokio::time::timeout(Duration::from_secs(2), events.next_event()).await
                } else {
                    Ok(events.next_event().await)
                }
            } => {
                match res {
                    Ok(Ok(e)) => e,
                    Ok(Err(err)) => {
                        return Err(err).with_context(|| {
                            format!("事件通道读取失败：pid={} uptime={:?}", process::id(), started.elapsed())
                        });
                    }
                    Err(_) => {
                        // 仅在熔断态发生 2s 超时；周期发布遥测后继续检查状态。
                        if last_telem_publish.elapsed() >= Duration::from_secs(5) {
                            publish_runtime_state();
                            last_telem_publish = Instant::now();
                        }
                        continue;
                    }
                }
            }
        };

        let res: Result<()> = try {
            match event {
                EbpfEvent::ZygoteStarted(pid) => {
                    // v0.5.3 R2：eBPF 已校验 tid==tgid==event.pid；用户态再用
                    // PPid/Uid/Tgid 三条件复核，挡住 AppZygote/WebViewZygote 与仿冒者。
                    if !is_main_zygote_pid(pid) {
                        remove_zygote_pid_from_map(pid);
                        main_zygote_pids.remove(&pid);
                        note_nested_zygote_skip();
                        debug!("zygote start rejected (not main zygote): {pid}");
                        crate::loader::tlog(format!(
                            "[zygote-event] rejected non-main zygote pid={pid}; removed from ZYGOTE_PID"
                        ));
                    } else {
                        main_zygote_pids.insert(pid);
                        // v1.3.2 P2：移除了历史上的 zygote 探针/自检/注入实验线程
                        // （zygote_selftest / zygote_inject / probe_zygote）。
                        // 真正的注入统一由全局 uprobe 的 RequireInject 事件驱动，
                        // 这里只记录事件，避免对每个 zygote 反复 ptrace 造成开机期副作用。
                        info!("zygote (re)started: {pid}");
                        crate::loader::tlog(format!(
                            "[zygote-event] started pid={pid} (verified main zygote)"
                        ));
                    }
                }
                EbpfEvent::ZygoteForked(pid) => {
                    debug!("zygote forked: {pid}");
                }
                EbpfEvent::ZygoteCrashed(pid) => {
                    // v0.5.3 R2：只有真正被核验过的主 zygote 退出才计入熔断。
                    // 子线程/AppZygote/仿冒者的退出事件在这里被硬丢弃，绝不累计 crash_count。
                    if !take_main_zygote_crash(&mut main_zygote_pids, pid) {
                        debug!("zygote crash ignored (not a verified main zygote): {pid}");
                        continue;
                    }
                    let now = Instant::now();
                    if is_recent_soft_reboot(state_dir(), unix_now_secs()) {
                        // R6：主动软重启后 20 秒窗口内旧/新 zygote 成对退出，不累计熔断。
                        crate::loader::tlog(format!(
                            "[zygote-event] CRASHED pid={pid} ignored: recent soft reboot (<= {}s)",
                            SOFT_REBOOT_GRACE_SECS
                        ));
                    } else if is_same_zygote_crash_batch(last_zygote_crash, now) {
                        // 非主动软重启：zygote/zygote64 同批成对退出只算一次。
                        crate::loader::tlog(format!(
                            "[zygote-event] CRASHED pid={pid} ignored: same zygote crash batch (< {}s)",
                            ZYGOTE_CRASH_PAIR_DEBOUNCE.as_secs()
                        ));
                    } else {
                        last_zygote_crash = Some(now);
                        let was_open = circuit.is_open();
                        let crashes = circuit.observe_crash();

                        // 【不要在这里退出】zygote 崩溃由 init 负责重启，而 uprobe 是
                        // 全局挂在库文件上的（attach(None, ...)），新一代 zygote 起来照样命中。
                        // 但窗口内达到阈值后必须熔断：停止一切注入，避免继续把 zygote 弄崩。
                        crate::loader::tlog(format!(
                            "[zygote-event] CRASHED pid={pid} count={crashes}/{} window={}s（守护继续监听）",
                            circuit.threshold(),
                            circuit.window_secs()
                        ));

                        if circuit.is_open() {
                            if !was_open {
                                error!(
                                    "zygote 在 {}s 内退出 {crashes} 次（阈值 {}）：熔断开启，停止注入并 SIGCONT 放行暂停进程",
                                    circuit.window_secs(),
                                    circuit.threshold()
                                );
                            } else {
                                warn!("zygote crashed: {pid}（{crashes}/{} 次，熔断已开启）",
                                      circuit.threshold());
                            }
                            write_circuit_state(crashes);
                            set_lifecycle(LIFECYCLE_CIRCUIT_OPEN);
                            publish_runtime_state();
                        } else {
                            warn!("zygote crashed: {pid}（{crashes}/{} 次）", circuit.threshold());
                        }
                    }
                }
                EbpfEvent::RequireUprobeAttach(pid) => {
                    // uprobe 已经全局挂好，这里什么都不用做。
                    debug!("[{pid}] fork seen (global uprobe already attached)");
                }
                EbpfEvent::RequireInject(pid, return_addr, entry_sp, entry_pc) => {
                    debug!("[{pid}] inject required");
                    // resume_later!(pid);

                    // 全局 uprobe 不需要逐进程 detach

                    let config = BridgeConfig {
                        library: bridge.into(),
                        library32: bridge_32.clone(),
                        filter_fn: check_process.clone(),
                        args_count,
                        args_count_32,
                        return_addr,
                        entry_sp,
                        entry_pc,
                        pac,
                    };

                    let start_ms = injection_start_ms(pid);
                    if circuit.is_open() {
                        // 熔断期间 eBPF 可能已经 SIGSTOP 了目标；必须立即放行，
                        // 否则会留下永久暂停的子进程（ANR / 僵尸）。
                        if let Err(err) = kill(Pid::from_raw(pid), Signal::SIGCONT) {
                            warn!("[{pid}] circuit open: SIGCONT failed: {err}");
                        }
                        crate::loader::tlog(format!(
                            "[{pid}] circuit open: skip RequireInject and SIGCONT"
                        ));
                    } else if !begin_inflight(pid) {
                        crate::loader::tlog(format!("[{pid}] duplicate inject event, skip"));
                    } else {
                        let permits = inject_permits();
                        task::spawn(async move {
                            let _permit = permits.acquire_owned().await;
                            let _dedup = InFlightGuard::new(pid);
                            if let Err(err) = loader::handle_proc(pid, &config, start_ms) {
                                error!("failed to inject {pid}: {err}");
                            }
                        });
                    }
                }
                EbpfEvent::RequireInjectTp(pid, uid) => {
                    // v0.2.0 tracepoint 档：eBPF 已 SIGSTOP，这里立即注入（不再等返回）
                    debug!("[{pid}] tracepoint inject required (uid={uid})");
                    let config = BridgeConfig {
                        library: bridge.into(),
                        library32: String::new(),
                        filter_fn: None,
                        args_count: 22,
                        args_count_32: 0,
                        return_addr: 0,
                        entry_sp: 0,
                        entry_pc: 0,
                        pac,
                    };
                    let start_ms = injection_start_ms(pid);
                    if circuit.is_open() {
                        if let Err(err) = kill(Pid::from_raw(pid), Signal::SIGCONT) {
                            warn!("[{pid}] circuit open: SIGCONT failed: {err}");
                        }
                        crate::loader::tlog(format!(
                            "[{pid}] circuit open: skip RequireInjectTp and SIGCONT (uid={uid})"
                        ));
                    } else if !begin_inflight(pid) {
                        crate::loader::tlog(format!("[{pid}] duplicate tracepoint inject event, skip"));
                    } else {
                        let permits = inject_permits();
                        task::spawn(async move {
                            let _permit = permits.acquire_owned().await;
                            let _dedup = InFlightGuard::new(pid);
                            if let Err(err) = loader::handle_proc_tp(pid, uid as u32, &config, start_ms) {
                                error!("tracepoint inject {pid} failed: {err:#}");
                            }
                        });
                    }
                }
                EbpfEvent::NativeExec(pid) => {
                    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let matched = find_staged_zn_entry(&exe);
                    if matched.is_none() {
                        // eBPF 按 comm hash 触发，路径/同名 basename 可能更宽；
                        // 用户态必须二次精确校验，不匹配立即放行。
                        let _ = kill(Pid::from_raw(pid), Signal::SIGCONT);
                        crate::loader::tlog(format!(
                            "[{pid}] native exec: no manifest match exe={exe:?}, SIGCONT"
                        ));
                    } else if circuit.is_open() {
                        let entry = matched.as_ref().expect("checked");
                        let _ = kill(Pid::from_raw(pid), Signal::SIGCONT);
                        crate::loader::tlog(format!(
                            "[{pid}] native exec: circuit open, skip + SIGCONT ({})",
                            entry.module_id
                        ));
                    } else if !begin_inflight(pid) {
                        crate::loader::tlog(format!("[{pid}] duplicate native inject event, skip"));
                    } else {
                        let entry = matched.as_ref().expect("checked");
                        let bridge = bridge.to_string();
                        let bridge32 = bridge_32.clone();
                        let mid = entry.module_id.clone();
                        let permits = inject_permits();
                        task::spawn(async move {
                            let _permit = permits.acquire_owned().await;
                            let _dedup = InFlightGuard::new(pid);
                            if let Err(err) = loader::handle_native_exec(pid, &bridge, &bridge32) {
                                error!("native inject {pid} ({mid}) failed: {err:#}");
                                let _ = kill(Pid::from_raw(pid), Signal::SIGCONT);
                            }
                        });
                    }
                }
                EbpfEvent::RequireUmount(pid, uid) => {
                    // v0.4.7：eBPF 已把目标 SIGSTOP；任何分支都必须最终 SIGCONT。
                    if circuit.is_open() {
                        crate::loader::tlog(format!(
                            "[{pid}] umount skipped: circuit open, SIGCONT (uid={uid})"
                        ));
                        if let Err(err) = kill(Pid::from_raw(pid), Signal::SIGCONT) {
                            warn!("[{pid}] umount circuit-open SIGCONT failed: {err}");
                        }
                    } else if !should_umount_uid(uid) {
                        crate::loader::tlog(format!(
                            "[{pid}] umount skipped: mode/uid disallows (uid={uid}), SIGCONT"
                        ));
                        if let Err(err) = kill(Pid::from_raw(pid), Signal::SIGCONT) {
                            warn!("[{pid}] umount skip SIGCONT failed: {err}");
                        }
                    } else {
                        // v0.4.8：卸载可能耗时数百毫秒，绝不能在主 eBPF 事件循环里 await。
                        // 与 RequireInjectTp / NativeExec 一致，先 spawn 异步任务，任务内再
                        // spawn_blocking 执行 fork+setns+umount；结束前无条件 SIGCONT。
                        let permits = umount_permits();
                        task::spawn(async move {
                            let _permit = permits.acquire_owned().await;
                            let result = task::spawn_blocking(move || {
                                crate::umount::umount_process_mounts(pid, uid as u32)
                            }).await;
                            match result {
                                Ok(Ok(report)) => {
                                    let outcome = report.outcome;
                                    let checked = matches!(
                                        outcome,
                                        crate::umount::UmountOutcome::NothingToUmount
                                            | crate::umount::UmountOutcome::Done { .. }
                                    );
                                    let ok = outcome.succeeded();
                                    if checked {
                                        note_umount_checked(report.elapsed_us);
                                    }
                                    if ok > 0 {
                                        note_umount_success(ok);
                                    }
                                    if checked || ok > 0 {
                                        // Custom 立即刷；Global 2s 合并，避免后台写风暴。
                                        publish_runtime_state_for_umount();
                                    }
                                    crate::loader::tlog(format!(
                                        "[{pid}] umount uid={uid} outcome={outcome:?} worker={} elapsed_us={}",
                                        report.worker.label(), report.elapsed_us
                                    ));
                                    if matches!(outcome, crate::umount::UmountOutcome::Done { .. }) {
                                        info!("[{pid}] umount done: {outcome:?}");
                                    } else {
                                        debug!("[{pid}] umount: {outcome:?}");
                                    }
                                }
                                Ok(Err(err)) => {
                                    warn!("[{pid}] umount failed: {err:#}");
                                    crate::loader::tlog(format!("[{pid}] umount failed: {err:#}"));
                                }
                                Err(join) => {
                                    warn!("[{pid}] umount join error: {join}");
                                    crate::loader::tlog(format!("[{pid}] umount join error: {join}"));
                                }
                            }
                            if let Err(err) = kill(Pid::from_raw(pid), Signal::SIGCONT) {
                                warn!("[{pid}] umount post SIGCONT failed: {err}");
                            }
                        });
                    }
                }
            }

            debug!("finish handling: {:?}", event);
        };

        if let Err(err) = res {
            error!("error while handling event: {err}");
        }

        // R5：正常事件路径也要按 5 秒节流发布遥测。R4 只在熔断超时分支发布，
        // 导致有事件但空闲时 WebUI 计数长期不刷新；这里不改变空醒次数，
        // 只有真正收到 eBPF 事件并处理完才检查一次 elapsed。
        if last_telem_publish.elapsed() >= Duration::from_secs(5) {
            publish_runtime_state();
            last_telem_publish = Instant::now();
        }

    }
}


#[cfg(test)]
mod scope_plan_tests {
    use super::*;

    fn temp_scope_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zl_monitor_scope_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).expect("temp scope dir");
        dir
    }

    #[test]
    fn module_scope_extras_only_accept_valid_entries() {
        let dir = temp_scope_dir("parse");
        std::fs::write(
            dir.join("seccomp_mod.list"),
            "# comment

com.maple.detect
com.chunqiunativecheck
uid:10456
system_server
*\n@none\nuid:0\nbad-token!\n../escape
",
        )
        .expect("scope");
        std::fs::write(dir.join("vector_zd.list"), "com.framework.only\n").expect("framework");
        let modules = vec!["seccomp_mod".to_string(), "vector_zd".to_string(), "../escape".to_string()];
        let extras = module_scope_extras(&modules, &dir);
        let entries: Vec<&str> = extras.iter().map(|e| e.entry.as_str()).collect();
        assert!(entries.contains(&"com.maple.detect"));
        assert!(entries.contains(&"com.chunqiunativecheck"));
        assert!(entries.contains(&"uid:10456"));
        assert!(entries.contains(&"uid:1000"));
        assert!(!entries.contains(&"*"));
        assert!(!entries.contains(&"@none"));
        assert!(!entries.contains(&"uid:0"));
        assert!(!entries.contains(&"bad-token!"));
        assert!(!entries.contains(&"com.framework.only"));
        assert!(extras.iter().all(|e| e.origin == ScopeOrigin::ModuleScope));
        assert!(extras.iter().all(|e| e.modules == vec!["seccomp_mod".to_string()]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn module_scope_never_enters_base_entries_or_lsposed_uids() {
        let allow = "com.vector.app\nuid:10456\n";
        let extras = vec![ScopeExtra {
            entry: "com.module.app".to_string(),
            origin: ScopeOrigin::ModuleScope,
            modules: vec!["seccomp_mod".to_string()],
        }];
        let deny = vec!["com.module.denied".to_string()];
        let plan = scope_plan_with_extras(allow, &deny, extras, false);
        assert_eq!(plan.base_entries, vec!["com.vector.app".to_string(), "uid:10456".to_string()]);
        assert!(plan.merged.iter().any(|e| e == "com.module.app"));
        assert!(!plan.base_entries.iter().any(|e| e == "com.module.app"));
        assert!(plan.extras.iter().any(|e| e.entry == "com.module.app"));

        let packages = "com.vector.app 10456\ncom.module.app 10500\n";
        let uids = lsposed_uids_from(&plan.base_entries, packages);
        assert!(uids.contains(&1000));
        assert!(uids.contains(&10456));
        assert!(!uids.contains(&10500), "第三方 scope 目标不得进入 want_lsposed");
    }

    #[test]
    fn hotreload_watch_catches_scope_file_content_and_new_paths() {
        let dir = temp_scope_dir("watch");
        let first = dir.join("mod.list");
        std::fs::write(&first, "com.example.a\n").expect("first");
        let mut watch = HotreloadWatch::new(vec![dir.to_string_lossy().to_string(), first.to_string_lossy().to_string()]);
        assert!(watch.changed(), "first pass must read");
        assert!(!watch.changed(), "unchanged metadata must be debounced");

        // 长度变化必然改变 FileStamp，不依赖 mtime 精度。
        std::fs::write(&first, "com.example.a\ncom.example.b\n").expect("second");
        assert!(watch.changed(), "content change must trigger");

        let second = dir.join("new.list");
        std::fs::write(&second, "com.example.c\n").expect("new");
        let mut paths = vec![dir.to_string_lossy().to_string(), first.to_string_lossy().to_string()];
        watch.replace_paths(paths.clone());
        paths.push(second.to_string_lossy().to_string());
        watch.replace_paths(paths);
        assert!(watch.changed(), "new enabled module scope path must trigger");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn wait_inotify(fd: RawFd) -> bool {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 2000) };
        if rc <= 0 {
            return false;
        }
        assert_ne!(pfd.revents & libc::POLLIN, 0, "poll 未报告可读");
        drain_inotify(fd) > 0
    }

    #[test]
    fn inotify_directory_watches_create_write_and_atomic_rename() {
        let dir = temp_scope_dir("inotify");
        let fd = InotifyFd::new().expect("inotify_init1");
        assert!(
            add_inotify_watch(fd.as_raw_fd(), &dir.to_string_lossy()),
            "临时目录必须能挂上 inotify watch"
        );
        let target = dir.join("scope.list");

        // 新建（IN_CREATE / IN_CLOSE_WRITE）
        std::fs::write(&target, "com.example.a\n").expect("create");
        assert!(wait_inotify(fd.as_raw_fd()), "新建文件必须触发唤醒");

        // 原地修改（IN_CLOSE_WRITE）
        std::fs::write(&target, "com.example.a\ncom.example.b\n").expect("modify");
        assert!(wait_inotify(fd.as_raw_fd()), "修改文件必须触发唤醒");

        // 原子替换（IN_MOVED_TO）：WebUI 常见写法，不能只盯单文件 mtime。
        let tmp = dir.join("scope.list.tmp");
        std::fs::write(&tmp, "com.example.c\n").expect("tmp");
        std::fs::rename(&tmp, &target).expect("rename");
        assert!(wait_inotify(fd.as_raw_fd()), "原子改名必须触发唤醒");

        // RAII 回收：drop 后原 fd 必须已 close。并行测试可能复用 fd 号，
        // 因此按 /proc/self/fd 的真实指向判断是否仍是 inotify，避免误报。
        let raw = fd.as_raw_fd();
        drop(fd);
        let still_inotify = std::fs::read_link(format!("/proc/self/fd/{raw}"))
            .map(|p| p.to_string_lossy().contains("inotify"))
            .unwrap_or(false);
        assert!(!still_inotify, "inotify fd 泄漏");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn soft_reboot_marker_window_20s_and_invalid_file() {
        let dir = temp_scope_dir("soft_reboot_marker");
        std::fs::create_dir_all(&dir).expect("create dir");
        let marker = dir.join("soft_reboot.ts");
        let dir_s = dir.to_str().expect("utf8 path");

        assert!(!is_recent_soft_reboot(dir_s, 1000), "缺失文件不能误判主动软重启");
        std::fs::write(&marker, "1000\n").expect("write marker");
        assert!(is_recent_soft_reboot(dir_s, 1000), "同一秒必须命中");
        assert!(is_recent_soft_reboot(dir_s, 1020), "20 秒边界必须命中");
        assert!(!is_recent_soft_reboot(dir_s, 1021), "21 秒必须失效");
        assert!(!is_recent_soft_reboot(dir_s, 999), "时间倒退不能命中");

        std::fs::write(&marker, "not-a-number\n").expect("write invalid");
        assert!(!is_recent_soft_reboot(dir_s, 1000), "非法内容不能误判");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zygote_crash_pair_debounce_still_trips_on_third_counted_batch() {
        let t0 = Instant::now();
        assert!(!is_same_zygote_crash_batch(None, t0));
        assert!(is_same_zygote_crash_batch(Some(t0), t0 + Duration::from_secs(2)));
        assert!(!is_same_zygote_crash_batch(Some(t0), t0 + Duration::from_secs(3)));

        let mut circuit = CircuitBreaker::new(Duration::from_secs(300), 3);
        let mut last_counted: Option<Instant> = None;
        let mut counted = 0usize;
        for offset in [0u64, 2, 4, 7] {
            let now = t0 + Duration::from_secs(offset);
            if is_same_zygote_crash_batch(last_counted, now) {
                continue;
            }
            last_counted = Some(now);
            counted += 1;
            assert_eq!(circuit.observe_crash_at(now), counted);
        }
        assert_eq!(counted, 3, "成对退出只应计 3 次");
        assert!(circuit.is_open(), "第 3 次计数仍必须触发熔断");
    }
}

#[cfg(test)]
mod runtime_state_tests {
    use super::*;

    #[test]
    fn hotreload_digest_stable_and_field_sensitive() {
        let base = hotreload_digest(
            "allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
            "deny\n", "uid:10001\n", "", "custom\n", false, false, false,
        );
        let same = hotreload_digest(
            "allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
            "deny\n", "uid:10001\n", "", "custom\n", false, false, false,
        );
        assert_eq!(base, same);
        for changed in [
            hotreload_digest("allow.b\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "", "custom\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.b 10002 0 /data/user/0/pkg.b\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "", "custom\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m2\n--\n--\n",
                "deny\n", "uid:10001\n", "", "custom\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny2\n", "uid:10001\n", "", "custom\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10002\n", "", "custom\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "uid:10002\n", "custom\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "", "global\n", false, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "", "custom\n", true, false, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "", "custom\n", false, true, false),
            hotreload_digest("allow.a\n", "pkg.a 10001 0 /data/user/0/pkg.a\n", "m1\n--\n--\n",
                "deny\n", "uid:10001\n", "", "custom\n", false, false, true),
        ] {
            assert_ne!(base, changed, "any field change must change the digest");
        }
        // 字段边界不会被拼接吞掉：A 的尾部内容不能等于 B 的开头。
        assert_ne!(
            hotreload_digest("ab", "", "", "", "", "", "", false, false, false),
            hotreload_digest("a", "b", "", "", "", "", "", false, false, false),
        );
    }

    #[test]
    fn main_zygote_status_requires_init_uid0_and_tgid_self() {
        let good = "Name:\tzygote64\nTgid:\t321\nPPid:\t1\nUid:\t0\t0\t0\t0\n";
        assert!(status_is_main_zygote(321, good));

        let app_zygote = "Name:\tzygote64\nTgid:\t321\nPPid:\t100\nUid:\t0\t0\t0\t0\n";
        assert!(!status_is_main_zygote(321, app_zygote), "PPid!=1 must be rejected");
        let non_root = "Name:\tzygote64\nTgid:\t321\nPPid:\t1\nUid:\t10123\t10123\t10123\t10123\n";
        assert!(!status_is_main_zygote(321, non_root), "non-root Uid must be rejected");
        let thread = "Name:\tzygote64\nTgid:\t322\nPPid:\t1\nUid:\t0\t0\t0\t0\n";
        assert!(!status_is_main_zygote(321, thread), "Tgid!=pid must be rejected");
        assert!(!status_is_main_zygote(321, "garbage"), "missing fields must be rejected");

        let mut set = HashSet::from([321]);
        assert!(take_main_zygote_crash(&mut set, 321), "白名单命中必须计一次");
        assert!(!take_main_zygote_crash(&mut set, 321), "同一 pid 重复退出不得再计");
        assert!(!take_main_zygote_crash(&mut set, 999), "非白名单 pid 绝不累计");
    }

    #[test]
    fn runtime_state_formats_lifecycle_and_reload_counters() {
        let body = runtime_state_body(
            "tracepoint", "elf_loader", false, 2, 7, LIFECYCLE_LATE_LOAD, 3, 4, 1, true,
            "custom", 2, 0, 11, 9, "persistent", 123, 0, 4, 30, 50, 1, "builtin", 6,
        );
        for line in [
            "version=v0.5.6", "mode=tracepoint", "loader_mode=elf_loader", "btf=1",
            "circuit_open=0", "scope_count=7", "zn_modules=1", "crash_count=2",
            "lifecycle=late_load", "nested_zygote_skipped=3", "reload_count=4",
            "umount_mode=custom", "umount_scope=2", "umount_exclude_scope=0",
            "umount_checked=11", "umount_ok=9",
            "umount_worker=persistent", "umount_avg_us=123", "inject_avg_us=0",
            "inject_samples=4", "inject_p50_us=30", "inject_p95_us=50",
            "quarantined_count=1", "origin=builtin", "native_skip=6",
        ] {
            assert!(body.lines().any(|l| l == line), "missing {line}: {body}");
        }
        let page_line = format!("page_size={}", runtime_page_size());
        assert!(body.lines().any(|l| l == page_line), "missing {page_line}: {body}");
        assert!(body.lines().any(|l| l.starts_with("updated_at=")));
        assert!(body.lines().any(|l| l.starts_with("telem=") && l.contains("kb=") && l.contains("eb=")));
        for mode in ["fexit", "kretprobe"] {
            let exact = runtime_state_body(
                mode, "default", false, 0, 0, LIFECYCLE_ACTIVE, 0, 0, 0, true,
                "off", 0, 0, 0, 0, "idle", 0, 0, 0, 0, 0, 0, "module", 0,
            );
            assert!(exact.lines().any(|l| l == format!("mode={mode}")), "missing mode={mode}: {exact}");
        }
        let open = runtime_state_body(
            "uprobe_fallback", "default", true, 9, 0, LIFECYCLE_CIRCUIT_OPEN, 0, 1, 0, false,
            "global", 0, 3, 0, 0, "fork", 77, 42, 3, 40, 70, 0, "module", 0,
        );
        assert!(open.contains("circuit_open=1"));
        assert!(open.contains("lifecycle=circuit_open"));
        assert!(open.contains("btf=0"));
        assert!(open.lines().any(|l| l == "umount_worker=fork"));
        assert!(open.lines().any(|l| l == "umount_avg_us=77"));
        assert!(open.lines().any(|l| l == "umount_exclude_scope=3"));
        assert!(open.lines().any(|l| l == "inject_avg_us=42"));
        assert!(open.lines().any(|l| l == "inject_samples=3"));
        assert!(open.lines().any(|l| l == "inject_p50_us=40"));
        assert!(open.lines().any(|l| l == "inject_p95_us=70"));
        let uprobe = runtime_state_body(
            "uprobe", "default", false, 0, 0, LIFECYCLE_ACTIVE, 0, 0, 0, true,
            "off", 0, 0, 0, 0, "idle", 0, 0, 0, 0, 0, 0, "module", 0,
        );
        assert!(uprobe.lines().any(|l| l == "mode=uprobe"));
        assert!(uprobe.lines().any(|l| l == "btf=1"));
    }

    #[test]
    fn detect_runtime_origin_distinguishes_builtin_and_module() {
        assert_eq!(detect_runtime_origin_from(Some("builtin"), None), "builtin");
        assert_eq!(detect_runtime_origin_from(Some("BUILTIN"), None), "builtin");
        for path in [
            "/debug_ramdisk/zloader-builtin/zloader",
            "/system/etc/zloader-builtin/zloader",
            "/vendor/etc/zloader-builtin/zloader",
        ] {
            assert_eq!(detect_runtime_origin_from(None, Some(path)), "builtin", "{path}");
        }
        assert_eq!(
            detect_runtime_origin_from(None, Some("/data/adb/modules/zloader_core/bin/zloader")),
            "module"
        );
        assert_eq!(detect_runtime_origin_from(Some("module"), None), "module");
        assert_eq!(detect_runtime_origin_from(None, None), "module");
    }

    #[test]
    fn inject_percentiles_computes_p50_and_p95() {
        for slot in &INJECT_RING {
            slot.store(0, Ordering::Relaxed);
        }
        INJECT_RING_POS.store(0, Ordering::Relaxed);
        for v in 1..=20u64 {
            note_inject_avg_us(v * 10);
        }
        let (n, p50, p95) = inject_percentiles_us();
        assert_eq!(n, 20);
        assert_eq!(p50, 100, "sorted 10..200, index 9 must be 100");
        assert_eq!(p95, 190, "index 18 must be 190");
    }

    #[test]
    fn umount_mode_parsing_is_fail_closed_and_orthogonal_flags_cover_four_quadrants() {
        assert_eq!(parse_umount_mode(""), UmountMode::Off);
        assert_eq!(parse_umount_mode("off"), UmountMode::Off);
        assert_eq!(parse_umount_mode("\n OFF \n"), UmountMode::Off);
        assert_eq!(parse_umount_mode("Custom\n"), UmountMode::Custom);
        assert_eq!(parse_umount_mode("GLOBAL"), UmountMode::Global);
        assert_eq!(parse_umount_mode("garbage"), UmountMode::Off);

        assert_eq!(allow_all_value(false, false), 0);
        assert_eq!(allow_all_value(true, false), VAL_ALLOW_ALL);
        assert_eq!(allow_all_value(false, true), VAL_UMOUNT_ALL);
        assert_eq!(allow_all_value(true, true), VAL_ALLOW_ALL | VAL_UMOUNT_ALL);
    }

    #[test]
    fn should_umount_uid_is_tri_state_and_rejects_system_or_isolated() {
        let cache = UMOUNT_UID_CACHE.get_or_init(|| Arc::new(RwLock::new(HashSet::new())));
        *cache.write().unwrap_or_else(|e| e.into_inner()) = [10_123, 20_456].into_iter().collect();
        let exclude = UMOUNT_EXCLUDE_UID_CACHE
            .get_or_init(|| Arc::new(RwLock::new(HashSet::new())));
        *exclude.write().unwrap_or_else(|e| e.into_inner()) = [20_456].into_iter().collect();
        UMOUNT_MODE.store(UmountMode::Off as u8, Ordering::Relaxed);
        assert!(!should_umount_uid(10_123));
        UMOUNT_MODE.store(UmountMode::Custom as u8, Ordering::Relaxed);
        assert!(should_umount_uid(10_123));
        assert!(!should_umount_uid(30_789));
        assert!(!should_umount_uid(1_000));
        assert!(!should_umount_uid(99_001));
        UMOUNT_MODE.store(UmountMode::Global as u8, Ordering::Relaxed);
        assert!(should_umount_uid(30_789));
        assert!(!should_umount_uid(20_456), "Global 例外清单必须跳过卸载");
        assert!(!should_umount_uid(1_000));
        assert!(!should_umount_uid(99_001));
        UMOUNT_MODE.store(UmountMode::Off as u8, Ordering::Relaxed);
    }

    #[test]
    fn inotify_filter_ignores_runtime_outputs_and_keeps_config_files() {
        for name in [
            b"runtime_state".as_slice(), b"runtime_state.tmp.123", b"seed.log",
            b"hotreload.log", b"scope_detail.state", b"quarantine.state",
            b"circuit_open.state", b"reload_count", b"lsposed_uids.list",
            b"zn_modules.list", b"allow.list.tmp.999",
        ] {
            assert!(!inotify_name_relevant(name), "must ignore: {}", String::from_utf8_lossy(name));
        }
        for name in [
            b"allow.list".as_slice(), b"deny.list", b"umount.list", b"umount_exclude.list",
            b"umount.mode", b"packages.list", b"enabled_modules.list", b"scopes",
            b"com.example.list", b"use_uprobe.flag",
        ] {
            assert!(inotify_name_relevant(name), "must keep: {}", String::from_utf8_lossy(name));
        }
    }

    #[test]
    fn inflight_registry_dedups_same_pid_with_bounded_permits() {
        assert_eq!(MAX_INFLIGHT_INJECT, 4);
        let reg = Arc::new(InFlightRegistry::default());
        assert!(reg.try_begin(4242));
        assert!(!reg.try_begin(4242));
        reg.end(4242);
        assert!(reg.try_begin(4242));
        reg.end(4242);

        let barrier = Arc::new(std::sync::Barrier::new(16));
        let mut threads = Vec::new();
        for _ in 0..16 {
            let reg = Arc::clone(&reg);
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                reg.try_begin(9001)
            }));
        }
        let accepted = threads.into_iter().filter(|_| true).map(|t| t.join().unwrap()).filter(|v| *v).count();
        assert_eq!(accepted, 1, "same PID must be accepted exactly once");
        reg.end(9001);
    }

    #[test]
    fn inflight_accepts_distinct_pids_and_permits_bound_distinct_work() {
        let reg = Arc::new(InFlightRegistry::default());
        for pid in 7001..7005 {
            assert!(reg.try_begin(pid), "distinct PID {pid} must be accepted");
        }
        assert!(!reg.try_begin(7001), "already in-flight PID must be rejected");
        for pid in 7001..7005 {
            reg.end(pid);
        }
        for pid in 7001..7005 {
            assert!(reg.try_begin(pid), "PID {pid} must be reusable after end");
            reg.end(pid);
        }

        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_INJECT));
        let permits: Vec<_> = (0..MAX_INFLIGHT_INJECT)
            .map(|_| sem.clone().try_acquire_owned().expect("permit within bound"))
            .collect();
        assert!(sem.clone().try_acquire_owned().is_err(), "fifth work item must wait");
        drop(permits);
        assert!(sem.try_acquire_owned().is_ok(), "permit must return after release");
    }

    #[test]
    fn merge_scope_bits_is_orthogonal_and_reversible() {
        assert_eq!(merge_scope_bits(0, true, true), BIT_INJECT | BIT_UMOUNT);
        assert_eq!(merge_scope_bits(BIT_INJECT | BIT_UMOUNT, true, false), BIT_INJECT);
        assert_eq!(merge_scope_bits(BIT_INJECT | BIT_UMOUNT, false, true), BIT_UMOUNT);
        assert_eq!(merge_scope_bits(BIT_INJECT | BIT_UMOUNT, false, false), 0);
        assert_eq!(merge_scope_bits(BIT_LOAD_PRIMARY | BIT_INJECT, true, false), BIT_LOAD_PRIMARY | BIT_INJECT);
    }

    #[test]
    fn batch_update_starts_at_hundred_entries() {
        // v0.3.8 任务 6：100+ 条白名单 UID 走 BPF_MAP_UPDATE_BATCH，
        // 小批量仍走逐条 insert。
        assert_eq!(BATCH_UPDATE_THRESHOLD, 100);
        assert_eq!(BPF_MAP_UPDATE_BATCH, 26);
    }

    #[test]
    fn kallsyms_symbol_match_is_exact_token() {
        let table = "\
ffffffff T __sys_setresgid
ffffffff T __arm64_sys_setresgid
";
        assert!(kallsyms_has_symbol(table, "__sys_setresgid"));
        assert!(kallsyms_has_symbol(table, "__arm64_sys_setresgid"));
        assert!(!kallsyms_has_symbol(table, "__x64_sys_setresgid"));
        // 后缀/前缀相近的名字不能被子串匹配误判。
        assert!(!kallsyms_has_symbol(
            "ffffffff T __sys_setresgid_extra\n",
            "__sys_setresgid"
        ));
        assert!(!kallsyms_has_symbol(
            "ffffffff T __arm64_sys_setresgid\n",
            "__sys_setresgid"
        ));
    }

    #[test]
    fn select_setresgid_kprobe_targets_covers_priority_and_compat() {
        // 1) 公共实现存在时永远优先，哪怕同时暴露 arm64/x64 包装。
        let all = "\
ffffffff T __sys_setresgid
ffffffff T __arm64_sys_setresgid
ffffffff T __arm64_compat_sys_setresgid32
ffffffff T __x64_sys_setresgid
";
        assert_eq!(
            select_setresgid_kprobe_targets(all, true),
            vec!["__sys_setresgid"]
        );

        // 2) 无公共实现时退到 arm64，32 位存在且 compat 符号存在才追加。
        let arm = "\
ffffffff T __arm64_sys_setresgid
ffffffff T __arm64_compat_sys_setresgid32
";
        assert_eq!(
            select_setresgid_kprobe_targets(arm, true),
            vec!["__arm64_sys_setresgid", "__arm64_compat_sys_setresgid32"]
        );

        // 3) 纯 64 位系统不追加 compat；有 compat 符号也不误选。
        assert_eq!(
            select_setresgid_kprobe_targets(arm, false),
            vec!["__arm64_sys_setresgid"]
        );

        // 4) x86_64 兜底与完全缺失时返回空列表（由调用方降级 tracepoint）。
        assert_eq!(
            select_setresgid_kprobe_targets("ffffffff T __x64_sys_setresgid\n", true),
            vec!["__x64_sys_setresgid"]
        );
        assert!(select_setresgid_kprobe_targets("", true).is_empty());
        assert!(select_setresgid_kprobe_targets(
            "ffffffff T __arm64_sys_setresgid_other\n",
            true
        )
        .is_empty());
        // 子串必须不能误命中：`__arm64_sys_setresgid` 不应被当成 `__sys_setresgid`。
        assert_eq!(
            select_setresgid_kprobe_targets("ffffffff T __arm64_sys_setresgid\n", true),
            vec!["__arm64_sys_setresgid"]
        );
    }

    #[test]
    fn property_scope_plan_flat_deny_and_extra_removal() {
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

        let mut rng = SplitMix64(0x5C0F_0008_0000_0006);
        let pool = ["com.example.a", "com.example.b", "com.example.c",
                    "uid:1000", "uid:10123", "*"];
        for _ in 0..500 {
            let n = (rng.next_u64() % 8 + 1) as usize;
            let mut allow_text = String::from("# allow list\n\n");
            let mut allow_items: Vec<String> = Vec::new();
            for _ in 0..n {
                let item = pool[(rng.next_u64() as usize) % pool.len()];
                allow_text.push_str(&format!("  {item}  \n"));
                if !allow_items.contains(&item.to_string()) {
                    allow_items.push(item.to_string());
                }
            }
            let deny_count = (rng.next_u64() % 4) as usize;
            let mut deny_entries: Vec<String> = Vec::new();
            for _ in 0..deny_count {
                let item = pool[(rng.next_u64() as usize) % pool.len()];
                if !deny_entries.contains(&item.to_string()) {
                    deny_entries.push(item.to_string());
                }
            }
            let mut extras_all = Vec::new();
            for _ in 0..(rng.next_u64() % 5) {
                let item = pool[(rng.next_u64() as usize) % pool.len()];
                extras_all.push(ScopeExtra {
                    entry: item.to_string(),
                    origin: [ScopeOrigin::System, ScopeOrigin::External, ScopeOrigin::ModuleScope][
                        (rng.next_u64() as usize) % 3],
                    modules: vec![format!("mod{}", rng.next_u64() % 4)],
                });
            }
            let plan = scope_plan_with_extras(&allow_text, &deny_entries, extras_all, true);

            // base 只来自 allow.list，且绝不含任何 deny 项。
            for entry in &plan.base_entries {
                assert!(allow_items.contains(entry), "base entry invented: {entry}");
                assert!(!deny_entries.contains(entry), "deny leaked into base: {entry}");
            }
            // extras 只去掉 deny，不得凭空出现在 base_entries。
            for extra in &plan.extras {
                if !allow_items.contains(&extra.entry) {
                    assert!(!plan.base_entries.contains(&extra.entry),
                            "extra not in allow.list must not appear in base: {}", extra.entry);
                }
                assert!(!deny_entries.contains(&extra.entry),
                        "deny leaked into extras: {}", extra.entry);
            }
            // merged 是 base 与 kept extras 的并集，无重复、无 deny。
            for entry in &plan.merged {
                assert!(!deny_entries.contains(entry), "deny leaked into merged: {entry}");
                assert!(plan.base_entries.contains(entry)
                        || plan.extras.iter().any(|e| &e.entry == entry),
                        "merged entry invented: {entry}");
            }
            for entry in &plan.base_entries {
                assert!(plan.merged.contains(entry), "base entry missing from merged: {entry}");
            }
            let mut dedup = plan.merged.clone();
            dedup.sort();
            let before = dedup.len();
            dedup.dedup();
            assert_eq!(before, dedup.len(), "merged has duplicate entries");
            for entry in &plan.denied {
                assert!(deny_entries.contains(entry), "denied entry not in deny list: {entry}");
            }
        }
    }

}

#[cfg(test)]
mod v049_umount_uid_tests {
    use super::*;

    #[test]
    fn is_umount_uid_hit_miss_and_negative_uid_without_clone() {
        install_umount_uids(vec![10_345]);
        assert!(is_umount_uid(10_345));
        assert!(!is_umount_uid(10_346));
        assert!(!is_umount_uid(-1));
        assert!(!is_umount_uid(0));
        install_umount_uids(Vec::new());
        assert!(!is_umount_uid(10_345));
    }
}
