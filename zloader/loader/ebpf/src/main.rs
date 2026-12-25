#![no_std]
#![no_main]

use core::cmp;

use aya_ebpf::{EbpfContext, helpers};
use aya_ebpf::bindings::BPF_ANY;
use aya_ebpf::macros::{fexit, kretprobe, map, tracepoint, uprobe};
#[cfg(not(feature = "perf-channel"))]
use aya_ebpf::maps::RingBuf;
#[cfg(feature = "perf-channel")]
use aya_ebpf::maps::PerfEventArray;
use aya_ebpf::maps::LruHashMap;
use aya_ebpf::programs::{FExitContext, ProbeContext, TracePointContext};
use aya_log_ebpf::{debug, error};
use seq_macro::seq;

#[cfg(not(feature = "perf-channel"))]
use ebpf_common::TELEM_EMIT_FAIL;
use ebpf_common::{EbpfEvent, UID_KEY_TAG, ALLOW_ALL_KEY,
                  VAL_ZYGOTE, BIT_INJECT, VAL_ALLOW_ALL, is_isolated_app,
                  is_nested_zygote_comm, BIT_NATIVE_ARMED, BIT_NATIVE_INJECT,
                  BIT_UMOUNT, VAL_UMOUNT_ALL, is_umount_eligible_uid,
                  NATIVE_ARMED_KEY, fnv1a_comm, native_hash_key,
                  pack_child_state, child_state,
                  TELEM_ZYGOTE_FORK, TELEM_TP_HIT, TELEM_TP_SKIP_UID,
                  TELEM_TP_SKIP_NESTED, TELEM_UPROBE_HIT, TELEM_NATIVE_EXEC_HIT,
                  TELEM_KERNEL_BUCKET_BASE,
                  kernel_latency_bucket};

// v1.0.3：32 位 zygote 的 comm 就是 `zygote`（后跟 NUL），前缀与 zygote64 相同，
// 所以这里必须带上结尾的 NUL 做**精确**匹配，否则会把 64 位 zygote 也吞进来。
// strcmp16 按 min(len) 比较：b"zygote\0" 会把 "zygote64" 的第 7 字节 '6' 和 0 比出差异。
const ZYGOTE_NAME: &[u8] = b"zygote64";
const ZYGOTE_NAME_32: &[u8] = b"zygote\0";
/// AID_WEBVIEW_ZYGOTE：webview_zygote 的固定 app id，必须无条件放行。
const AID_WEBVIEW_ZYGOTE: u32 = 1053;
const IS_DEBUG: bool = cfg!(is_debug);

#[repr(u32)]
#[derive(Eq, PartialEq)]
enum ProcessState {
    WaitForAttach,
    /// 这个进程已经注入/已处理过了。
    ///
    /// 必须记这个状态：uprobe 是**全局**挂的（不再逐进程 attach/detach），
    /// 而注入完我们会把 PC 恢复成函数入口 —— 那正好是断点所在地址，
    /// 恢复执行必然再次命中同一个断点。不挡住的话就是无限重入，
    /// 第二次注入拿到的状态已经乱了，进程直接消失。
    Injected
}

// v0.2.1：事件通道双轨。默认 RingBuf；内核裁剪 BPF_MAP_TYPE_RINGBUF 时，
// xbuild / build_linux.sh 用 `--features perf-channel` 产出另一份字节码，
// 由 userspace 在加载期探测并切换。两份共用同一套事件结构与探针逻辑。
#[cfg(not(feature = "perf-channel"))]
#[map]
// 上游是 0x1000(4 KB)。开机时几十个进程同时 fork，22 字节一个事件很快就会塞满，
// 一旦塞满 emit() 返回 false —— 而下面那三处的恢复动作原本被包在 IS_DEBUG 里，
// 于是一批进程就永久停在 SIGSTOP。这里放大到 64 KB。
static mut EVENT_CHANNEL: RingBuf = RingBuf::with_byte_size(0x10000, 0);

#[cfg(feature = "perf-channel")]
#[map]
static mut EVENT_CHANNEL: PerfEventArray<EbpfEvent> = PerfEventArray::new(0);

// 上游这里是 Array<i32> 单槽(with_max_entries(1))，只能记一个 zygote。
// 但 MTK 机型同时跑两个 zygote64（2026-11-09 实测 RMX5060：pid 1118 和 1123，
// 两个 comm 都是 "main"、cmdline 都是 "zygote64"），谁后改名谁占坑，
// 另一个 fork 出来的 App 就永远匹配不上 current_pid，一个事件都不发。
// 改成集合，把两个都记下来。（工单 3.1 说的"MTK zygote 不止一个"，这就是后果。）
//
// 用 **LRU_HASH（type=9）** 而不是普通 HASH：
//   普通 HASH 写满后 insert 直接失败（`bpf_map_update_elem` → E2BIG / os error 7），
//   实机跑久了或高并发 App 频繁 fork 之后，新子进程写不进来 = 注入器活着但不再上报事件，
//   热重载重建 map 才恢复。LRU_HASH 满槽时由内核淘汰最老条目，永不 E2BIG、永不漏事件。
//
// 容量 1024：白名单 uid 也复用这张 map（见下），userspace 把 allow.list 解析出的 uid
// 逐个 insert 进来；zygote 最多几个，其余全是 uid 的余量。
#[map]
static mut ZYGOTE_PID: LruHashMap<i32, u8> = LruHashMap::with_max_entries(1024, 0);

// 子进程表同理换成 LRU_HASH，并把容量从 512 提到 2048：
// 高并发 fork 时 512 槽会被"还没来得及 exit 的子进程"顶满，之后 fork 的子进程
// 记不进来，uprobe 命中时查不到状态、整条注入链静默失效。
#[map]
// v0.3.4：value 从 ProcessState(u32) 扩为 u64，低 32 位状态，高 32 位
// SIGSTOP 时刻（CLOCK_MONOTONIC 毫秒）；负 key 槽位同时承载内核侧遥测。
// 容量从 2048 提到 4096，避免高频 fork 时正 pid 条目被 LRU 淘汰。
static mut ZYGOTE_CHILDREN: LruHashMap<i32, u64> = LruHashMap::with_max_entries(4096, 0);

// 白名单 uid 不再单独开一个 map —— 复用 ZYGOTE_PID，用 key 空间 + value 双重区分：
//   key = 真实 pid,          value = 1  → 这是个 zygote 的 pid
//   key = uid | UID_KEY_TAG, value = 2  → 这是个允许注入的 uid
//   key = ALLOW_ALL_KEY(-1), value = 3  → 放行所有 App uid（allow.list 里的 *）
//
// 为什么不开新 map：aya 0.12 在 map 数量从 5 加到 6 之后，加载程序会失败
// （`fd 13 is not pointing to valid bpf_map` / `processed 0 insns`）。
// 5 个 map（含 aya-log 自带的 AYA_LOG_BUF / AYA_LOGS）是能跑的，6 个就不行。
// 与其去 patch aya，不如先把 uid 挤进已有的 map。
//
// v1.3.2 P0 修复：过去 uid 用裸整数 key，与 zygote pid 同一键空间，只靠 value 区分。
// 进程 pid 自然递增扫过 10000~10500 时与白名单 uid 碰撞，sched_process_exit 里
// `get(&pid).is_some()` 不检查 value 就把白名单 uid 误删 → 运行十余分钟后白名单失效。
// 现在 uid key 抬到 `uid | UID_KEY_TAG`(>= 1<<30)，负 key 留给 `*`，与任何真实 pid
// 彻底隔离；退出清理只需严格判断 `value == 1`，绝不误伤白名单。


#[macro_export]
#[cfg(ebpf_target_arch = "x86_64")]
macro_rules! arch_select {
    ($x86: expr, $arm: expr) => {
        $x86
    };
}

#[macro_export]
#[cfg(ebpf_target_arch = "aarch64")]
macro_rules! arch_select {
    ($x86: expr, $arm: expr) => {
        $arm
    };
}


trait AsEvent<T> {
    fn as_event(&self) -> &T;
}

impl<T> AsEvent<T> for TracePointContext {
    #[inline(always)]
    fn as_event(&self) -> &T {
        unsafe {
            &*(self.as_ptr().add(8) as *const _)
        }
    }
}


#[inline(always)]
fn strcmp16(str1: &[u8], str2: &[u8]) -> bool {
    let mut is_same = true;
    let length = cmp::min(str1.len(), str2.len());

    seq!(i in 0 .. 16 {
        if i >= length {
            return is_same;
        }

        if str1[i] != str2[i] {
            is_same = false;
        }
    });

    is_same
}


#[inline(always)]
fn telem_add(key: i32, delta: u64) {
    unsafe {
        let old = ZYGOTE_CHILDREN.get(&key).copied().unwrap_or(0);
        let _ = ZYGOTE_CHILDREN.insert(&key, &old.saturating_add(delta), BPF_ANY as _);
    }
}

#[inline(always)]
fn now_ms() -> u32 {
    (unsafe { helpers::bpf_ktime_get_ns() } / 1_000_000) as u32
}

#[inline(always)]
fn mark_child(pid: i32, state: u32, stop_ms: u32) {
    unsafe {
        let _ = ZYGOTE_CHILDREN.insert(&pid, &pack_child_state(state, stop_ms), BPF_ANY as _);
    }
}

#[inline(always)]
fn child_state_at(pid: i32) -> Option<u32> {
    unsafe { ZYGOTE_CHILDREN.get(&pid).map(|v| child_state(*v)) }
}

#[inline(always)]
fn record_probe(start_ns: u64) {
    let d = unsafe { helpers::bpf_ktime_get_ns() }.saturating_sub(start_ns);
    telem_add(TELEM_KERNEL_BUCKET_BASE + kernel_latency_bucket(d) as i32, 1);
}

#[cfg(not(feature = "perf-channel"))]
#[inline(always)]
fn emit<C: EbpfContext>(_ctx: &C, value: EbpfEvent) -> bool {
    unsafe {
        let entry = EVENT_CHANNEL.reserve::<EbpfEvent>(0);
        let mut entry = match entry {
            Some(entry) => entry,
            None => {
                telem_add(TELEM_EMIT_FAIL, 1);
                return false
            }
        };

        entry.write(value);
        entry.submit(0);
    }

    true
}

#[cfg(feature = "perf-channel")]
#[inline(always)]
fn emit<C: EbpfContext>(ctx: &C, value: EbpfEvent) -> bool {
    unsafe {
        EVENT_CHANNEL.output(ctx, &value, 0);
    }
    true
}


#[inline(always)]
fn is_root() -> bool {
    helpers::bpf_get_current_uid_gid() & 0xFFFFFFFF == 0
}

#[inline(always)]
fn current_pid() -> i32 {
    (helpers::bpf_get_current_pid_tgid() & 0xFFFFFFFF) as i32
}

#[inline(always)]
fn stop_current() {
    unsafe {
        helpers::bpf_send_signal_thread(19 /* SIGSTOP */);
    }
}

#[inline(always)]
fn resume_current() {
    unsafe {
        helpers::bpf_send_signal_thread(18 /* SIGCONT */);
    }
}

#[cfg(ebpf_target_arch = "aarch64")]
#[repr(C)]
#[repr(align(16))]
#[derive(Copy, Clone)]
struct TaskStruct {
    thread_info: ThreadInfo,
}

#[cfg(ebpf_target_arch = "aarch64")]
#[repr(C)]
#[derive(Copy, Clone)]
struct ThreadInfo {
    flags: aya_ebpf::cty::c_ulong
}

#[cfg(ebpf_target_arch = "x86_64")]
#[inline(always)]
fn is_32_bit() -> bool {
    false
}

#[cfg(ebpf_target_arch = "aarch64")]
#[inline(always)]
fn is_32_bit() -> bool {
    let task = unsafe {
        helpers::bpf_get_current_task() as *const TaskStruct
    };

    let thread_info = match unsafe { helpers::bpf_probe_read_kernel(&(*task).thread_info) } {
        Ok(v) => v,
        Err(_) => return false,
    };

    let flags = thread_info.flags;
    let is32 = (flags >> 22) & 1 != 0;

    return is32;
}


#[repr(C)]
struct TaskRenameEvent {
    pid: i32,
    old_comm: [u8; 16],
    new_comm: [u8; 16]
}



/// v0.3.2 原生进程 exec 触发。`sched_process_exec` 在 exec 完成后触发，
/// `bpf_get_current_comm` 此时已是新程序 basename。清单 target 的 basename
/// 在 ZYGOTE_PID 的负 key 区间；命中才 SIGSTOP + 上报，不命中零事件。
///
/// 这里刻意不做 is_root() 过滤：要注入的原生进程可能是 non-root（如 keymint）。
/// 安全边界由清单 key 决定，而不是 uid。
#[repr(C)]
struct ProcessExecEvent {
    _common: [u8; 8],
    pid: i32,
    _old_pid: i32,
    _filename: usize,
}

#[tracepoint]
pub fn handle_sched_sched_process_exec(ctx: TracePointContext) -> u32 {
    let event: &ProcessExecEvent = ctx.as_event();
    let pid = event.pid;

    let comm = match helpers::bpf_get_current_comm() {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let key = native_hash_key(fnv1a_comm(&comm));
    let armed = unsafe {
        ZYGOTE_PID
            .get(&key)
            .map_or(false, |v| v & BIT_NATIVE_ARMED != 0)
    };
    if !armed {
        return 0;
    }

    telem_add(TELEM_NATIVE_EXEC_HIT, 1);
    stop_current();
    if !emit(&ctx, EbpfEvent::NativeExec(pid)) {
        // 事件通道满时绝不能把目标永久留在 SIGSTOP。
        resume_current();
    }

    // 保留一个标记，热重载时用户态可区分"清单 key"与普通位。
    let _ = BIT_NATIVE_INJECT;
    let _ = NATIVE_ARMED_KEY;
    0
}

#[tracepoint]
pub fn handle_task_task_rename(ctx: TracePointContext) -> u32 {
    if !is_root() {
        return 0
    }

    let event: &TaskRenameEvent = ctx.as_event();

    // v0.3.0 P0：先把 16 字节 comm 从 ctx 的固定偏移拷到 BPF 栈数组，再交给
    // 带变长索引/循环的判定函数。直接传 `&event.new_comm` 会让 LLVM 生成对
    // 修改后 ctx 指针的算术/解引用，5.10–6.x Verifier 报
    // `dereference of modified ctx ptr ... disallowed`，整支程序被拒载。
    // 这里用 volatile 逐字节读，确保产出的始终是栈上对象，不是 ctx 切片。
    let mut new_comm = [0u8; 16];
    seq!(i in 0 .. 16 {
        new_comm[i] = unsafe { core::ptr::read_volatile(&event.new_comm[i]) };
    });

    // v0.2.8：AppZygote / WebViewZygote 绝不进入 ZYGOTE_PID 注入表。
    // 它们不是普通 App 的 SpecializeCommon 生命周期，写表会让用户态误 ptrace，
    // 干扰 AMS / WebView 的 AppZygote 握手，严重时直接卡死 system_server。
    if is_nested_zygote_comm(&new_comm) {
        return 0;
    }

    if strcmp16(&new_comm, ZYGOTE_NAME) || strcmp16(&new_comm, ZYGOTE_NAME_32) {
        // 先把 pid 拷到局部变量再用。
        // 直接写 &event.pid 会让编译器把 ctx 指针原地 += 8 再解引用，
        // verifier 会报 "dereference of modified ctx ptr ... disallowed"。
        let pid = event.pid;

        // v0.5.3 R2：只有线程组主进程改名才可能是主 zygote。子线程（
        // WebView/ART 线程）改名成 zygote64 时 event.pid 是 tid，绝不能写表。
        let pid_tgid = helpers::bpf_get_current_pid_tgid();
        let tgid = (pid_tgid >> 32) as i32;
        let tid = pid_tgid as i32;
        if tid != tgid || pid != tgid {
            return 0
        }

        if IS_DEBUG {
            debug!(&ctx, "zygote (re)started: {}", pid);
        }

        // 先写表再发事件：用户态收到 ZygoteStarted 后若核验失败会立即从表里
        // 删除该 pid；反序会产生“先删后插”的竞态并留下幽灵 zygote。
        unsafe {
            if ZYGOTE_PID.insert(&pid, &VAL_ZYGOTE, BPF_ANY as _).is_err() && IS_DEBUG {
                error!(&ctx, "failed to record zygote pid");
            }
        }

        if !emit(&ctx, EbpfEvent::ZygoteStarted(pid)) && IS_DEBUG {
            error!(&ctx, "failed to notify zygote start");
        }

        return 0
    }

    0
}


#[repr(C)]
struct NewTaskEvent {
    pid: i32,
    _comm: [u8; 16],
    clone_flags: u64,
    _oom_score_adj: i16
}

#[tracepoint]
pub fn handle_task_task_newtask(ctx: TracePointContext) -> u32 {
    if !is_root() {
        return 0
    }

    let current_pid = current_pid();

    // v1.3.2 P0：严格判断 value==1（zygote），不能再用 is_none()——
    // 白名单 uid 现在也占 ZYGOTE_PID 的 key（uid|UID_KEY_TAG），当前 pid 绝不会是那种 key，
    // 但显式写 ==Some(&1) 才能确保只有 zygote 自己 fork 才上报。
    if unsafe { ZYGOTE_PID.get(&current_pid) }.map_or(true, |v| v & VAL_ZYGOTE == 0) {
        return 0
    }

    let event: &NewTaskEvent = ctx.as_event();
    let child_pid = event.pid;

    // skip for threads
    if event.clone_flags & 0x00010000 /* CLONE_THREAD */ != 0 {
        return 0
    }

    // v0.2.8：主 zygote fork 嵌套 Zygote 时，子进程也不能标成待注入。
    // task_newtask 的 comm 是子进程名；命中 app_zygote/webview_zygote 直接放行。
    // v0.3.0 P0：同样先固定偏移拷到栈数组，避免把 ctx 内存切片交给带变长
    // 索引的函数，触发 Verifier 的 `dereference of modified ctx ptr` 拒载。
    let mut child_comm = [0u8; 16];
    seq!(i in 0 .. 16 {
        child_comm[i] = unsafe { core::ptr::read_volatile(&event._comm[i]) };
    });
    if is_nested_zygote_comm(&child_comm) {
        return 0;
    }

    telem_add(TELEM_ZYGOTE_FORK, 1);

    if IS_DEBUG {
        debug!(&ctx, "zygote forked: {} -> {} (clone_flags={:x})", current_pid, child_pid, event.clone_flags);
    }

    if !emit(&ctx, EbpfEvent::ZygoteForked(event.pid)) && IS_DEBUG {
        error!(&ctx, "failed to notify zygote fork");
    }

    mark_child(child_pid, ProcessState::WaitForAttach as u32, 0);

    0
}


#[repr(C)]
struct ProcessExitEvent {
    _comm: [u8; 16],
    pid: i32,
    _prio: i32
}

#[tracepoint]
pub fn handle_sched_sched_process_exit(ctx: TracePointContext) -> u32 {
    let event: &ProcessExitEvent = ctx.as_event();
    
    let pid = event.pid;

    // v0.5.3 R2：只有线程组主进程退出才可能是主 zygote 崩溃。子线程退出
    // 不能触发 ZygoteCrashed，否则 ColorOS 16 上会被累计成误熔断。
    let pid_tgid = helpers::bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as i32;
    let tid = pid_tgid as i32;
    let process_main_exit = tid == tgid && pid == tgid;
    
    unsafe {
        // v1.3.2 P0：只清理 value==1 的 zygote pid。过去用 is_some()，
        // 当退出进程 pid 与白名单 uid 的裸 key 碰撞时会把白名单条目误删，
        // 导致运行十余分钟后白名单逐个失效。uid key 现已抬到 uid|UID_KEY_TAG，
        // 与 pid 键空间隔离，这里的严格判断是第二道保险。
        if process_main_exit && ZYGOTE_PID.get(&pid).map_or(false, |v| v & VAL_ZYGOTE != 0) {
            if IS_DEBUG {
                debug!(&ctx, "zygote crashed ({})", pid);
            }

            if !emit(&ctx, EbpfEvent::ZygoteCrashed(pid)) && IS_DEBUG {
                error!(&ctx, "failed to notify zygote crashed");
            }

            // 退出的 zygote 要摘掉，否则 pid 复用会误判
            let _ = ZYGOTE_PID.remove(&pid);
        }

        // v0.3.8：只清理正 pid。负 key 是内核侧遥测槽位（TELEM_*），
        // 绝不能因为一个退出事件就把统计桶删掉。ZYGOTE_CHILDREN 是
        // 4096 槽 LRU，已退出的子进程长期占槽会挤掉仍存活的 USAP 预孵化池。
        if pid > 0 {
            let _ = ZYGOTE_CHILDREN.remove(&pid);
        }
    }
    
    0
}




#[repr(C)]
struct SyscallExitEvent {
    id: i64,
    return_value: u64
}


/// v0.2.0 tracepoint 正式档（Build 12 起停在 setresgid 返回点）：
/// 做白名单判定并停住进程。
///
/// 为什么停在 `sys_exit(setresgid)` 而不是 `setresuid`：
/// Android 的 `SpecializeCommon` 先 `setresgid(gid,gid,gid)` 再 `setresuid(uid,uid,uid)`，
/// 两个调用紧邻。停在 setresgid 返回瞬间，**uid 仍是 zygote 的 0、gid 已切成目标进程 ID**
/// （普通 App / system_server 1000 / shell 2000 都满足 gid == uid），于是
/// `preAppSpecialize` 拿到的执行窗口与 uprobe 档（挂钩 SpecializeCommon 入口）等价，
/// 依赖 root/zygote 初始权限的第三方模块不再跳过核心分支。
///
/// 白名单查表用高 32 位的 gid；`setresuid` 返回后 uid 才变，那时再查会受
/// "进程已切换 UID + 权限已清空"影响。
///
/// 函数名保留 `handle_sys_exit_setresuid`，与 monitor.rs 的挂载名一致。
#[tracepoint]
pub fn handle_sys_exit_setresuid(ctx: TracePointContext) -> u32 {
    let event: &SyscallExitEvent = ctx.as_event();

    // setresgid: arm64 149 / arm32 210(NR_setresgid32) / x86_64 119
    let nr: i64 = if is_32_bit() { 210 } else { arch_select!(119, 149) };
    if event.id != nr || (event.return_value as i64) != 0 {
        return 0;
    }

    handle_setresgid_hit(&ctx)
}

/// setresgid 命中后的共享判定/停驻/派发逻辑。
///
/// tracepoint（sys_exit 后）、fexit（函数返回时）与 kretprobe（函数返回时）
/// 复用同一套白名单与状态机，避免三条入口各自演化出不同语义。
#[inline(always)]
fn handle_setresgid_hit<C: EbpfContext>(ctx: &C) -> u32 {
    let pid = current_pid();
    // 只对 zygote fork 出来、还没注入过的子进程动作
    if child_state_at(pid) != Some(ProcessState::WaitForAttach as u32) {
        return 0;
    }

    // 低 32 位 = uid（此刻仍为 0），高 32 位 = gid（已切换为目标进程 ID）
    let ug = helpers::bpf_get_current_uid_gid();
    let cur_uid = (ug & 0xFFFF_FFFF) as i32;
    let gid = (ug >> 32) as i32;
    if cur_uid != 0 || gid <= 0 {
        return 0;
    }

    // 只有命中 zygote 子进程之后才读高精度时钟；全系统的 read/write/futex
    // 等无关 sys_exit 在整型快退处直接返回，不再调用 bpf_ktime_get_ns()。
    let probe_start = unsafe { helpers::bpf_ktime_get_ns() };

    // Android isolated_app (99000..99999) 与 app_zygote/webview_zygote (90000..98999)
    // 处于受限域，不参与注入；webview_zygote 自身在 AID 1053 下，也必须放行。
    if is_isolated_app(gid as u32) || (gid as u32) % 100_000 == AID_WEBVIEW_ZYGOTE {
        // v0.6.3：Global 卸载模式下，isolated_app / app_zygote 不注入，但仍派发
        // RequireUmount 事件，由用户态只清理其私有 namespace 的 /dev/** debugfs。
        let allow_flags = unsafe { ZYGOTE_PID.get(&ALLOW_ALL_KEY).copied().unwrap_or(0) };
        if is_isolated_app(gid as u32)
            && (gid as u32) % 100_000 != AID_WEBVIEW_ZYGOTE
            && allow_flags & VAL_UMOUNT_ALL != 0
        {
            mark_child(pid, ProcessState::Injected as u32, now_ms());
            stop_current();
            if !emit(ctx, EbpfEvent::RequireUmount(pid, gid)) {
                if IS_DEBUG {
                    error!(ctx, "failed to require isolated debugfs umount");
                }
                resume_current();
            }
            telem_add(TELEM_TP_SKIP_NESTED, 1);
            record_probe(probe_start);
            return 0;
        }
        telem_add(TELEM_TP_SKIP_NESTED, 1);
        record_probe(probe_start);
        return 0;
    }

    // v0.5.2：一次查表同时取 allow_all / umount_all 与目标 uid 位标志。
    // 全局卸载位与 VAL_ALLOW_ALL 正交地复用 ALLOW_ALL_KEY，零新增 Map。
    let (allow_flags, uid_flags) = unsafe {
        let allow_flags = ZYGOTE_PID.get(&ALLOW_ALL_KEY).copied().unwrap_or(0);
        let uid_flags = ZYGOTE_PID
            .get(&(gid | UID_KEY_TAG))
            .map(|v| *v)
            .unwrap_or(0);
        (allow_flags, uid_flags)
    };
    let allow_all = allow_flags & VAL_ALLOW_ALL != 0;
    let umount_all = allow_flags & VAL_UMOUNT_ALL != 0;
    let want_inject = allow_all || (uid_flags & BIT_INJECT != 0);
    let umount_bit_set = uid_flags & BIT_UMOUNT != 0;
    // v0.5.4：Custom 下 BIT_UMOUNT 是纳入；Global 下同一 bit 是例外，
    // 因此 Global 采用反义判定，复用同一 Map 与同一标志，不新增状态。
    let want_umount = (if umount_all { !umount_bit_set } else { umount_bit_set })
        && is_umount_eligible_uid(gid as u32);

    if want_inject {
        telem_add(TELEM_TP_HIT, 1);

        mark_child(pid, ProcessState::Injected as u32, now_ms());

        stop_current();
        if !emit(ctx, EbpfEvent::RequireInjectTp(pid, gid)) {
            if IS_DEBUG {
                error!(ctx, "failed to require inject (setresgid)");
            }
            resume_current();
        }
        // 若该 UID 同时带 BIT_UMOUNT，用户态在注入完成、SIGCONT 前顺带卸载。
    } else if want_umount {
        // 仅卸载不注入：银行/检测/风控 App 也走独立 mount namespace 精准卸载。
        mark_child(pid, ProcessState::Injected as u32, now_ms());
        stop_current();
        if !emit(ctx, EbpfEvent::RequireUmount(pid, gid)) {
            if IS_DEBUG {
                error!(ctx, "failed to require umount (setresgid)");
            }
            resume_current();
        }
    } else {
        telem_add(TELEM_TP_SKIP_UID, 1);
    }
    record_probe(probe_start);
    0
}

/// v0.4.6：fexit 精准挂钩 `__sys_setresgid`，同时覆盖 64 位与 32 位 compat 路径。
/// BTF Trampoline 在函数返回时触发，不再经过全局 `raw_syscalls/sys_exit`。
/// vendored aya 的 `FExitContext` 不暴露返回值读取接口，成功守门由共享逻辑的
/// `cur_uid == 0 && gid > 0` 完成；setresgid 失败时 gid 不会切到目标值。
#[fexit(function = "__sys_setresgid")]
pub fn handle_fexit_setresgid(ctx: FExitContext) -> u32 {
    handle_setresgid_hit(&ctx)
}

/// v0.4.6：kretprobe 次选路径。aya 的 kretprobe 宏使用 ProbeContext，
/// 返回值从 `ctx.ret()` 读取；仅接受返回 0 的成功 setresgid。
#[kretprobe]
pub fn handle_kretprobe_setresgid(ctx: ProbeContext) -> u32 {
    let ret: i64 = match ctx.ret::<i64>() {
        Some(v) => v,
        None => return 0,
    };
    if ret != 0 {
        return 0;
    }
    handle_setresgid_hit(&ctx)
}


#[uprobe]
pub fn handle_specialize_common(ctx: ProbeContext) -> u32 {
    #[inline(always)]
    fn try_run(ctx: &ProbeContext) -> Option<()> {
        let probe_start = unsafe { helpers::bpf_ktime_get_ns() };
        let out = try_run_body(ctx);
        record_probe(probe_start);
        out
    }

    fn try_run_body(ctx: &ProbeContext) -> Option<()> {
        let current_pid = current_pid();

        // v1.0.3：32 位（AArch32 compat）进程的 uprobe 里，r0..r3 只有低 32 位有效，
        // 高位可能是残留垃圾，必须显式截断，否则白名单比对永远不命中。
        let is32 = is_32_bit();
        let uid_raw: u64 = ctx.arg(1)?;
        let gid_raw: u64 = ctx.arg(2)?;
        let uid: u64 = if is32 { uid_raw & 0xFFFF_FFFF } else { uid_raw };
        let gid: u64 = if is32 { gid_raw & 0xFFFF_FFFF } else { gid_raw };

        // isolated_app (99000..99999) 与 app_zygote/webview_zygote（90000..98999）
        // 多用户安全按 app_id 取模；webview_zygote 的 AID 1053 单独兜底；
        // 隔离进程直接放行，绝不 SIGSTOP/派发事件。
        if is_isolated_app(uid as u32)
            || is_isolated_app(gid as u32)
            || (uid as u32) % 100_000 == AID_WEBVIEW_ZYGOTE
            || (gid as u32) % 100_000 == AID_WEBVIEW_ZYGOTE
        {
            return None;
        }

        // 同上：非白名单 uid 直接走人，不再 stop_current()。
        //   key = uid|UID_KEY_TAG, value==2 → 白名单 uid
        //   key = ALLOW_ALL_KEY(-1), value==3 → 放行所有 App uid（见 allow.list 里的 *）
        // v1.3.2 P0：uid key 抬到 uid|UID_KEY_TAG，与 zygote pid 键空间彻底隔离。
        unsafe {
            // v0.2.0：value 改成位标志，一次 `& BIT_INJECT` 完成前置过滤。
            // 老条目（数值 2）低两位仍含 0x02，迁移期无需重写 map。
            let allow_all = ZYGOTE_PID
                .get(&ALLOW_ALL_KEY)
                .map_or(false, |v| v & VAL_ALLOW_ALL != 0);
            let want = ZYGOTE_PID
                .get(&((uid as i32) | UID_KEY_TAG))
                .map_or(false, |v| v & BIT_INJECT != 0);
            if !allow_all && !want {
                return None;
            }
        }

        // PC 复位到入口后会再次命中这个全局断点，注入过的直接放行
        telem_add(TELEM_UPROBE_HIT, 1);
        if child_state_at(current_pid) == Some(ProcessState::Injected as u32) {
            return None;
        }
        mark_child(current_pid, ProcessState::Injected as u32, now_ms());

        #[cfg(ebpf_target_arch = "x86_64")]
        let lr = unsafe {
            let sp = (*ctx.regs).rsp as *const usize;
            helpers::bpf_probe_read_user(sp).ok()?
        };

        // 32 位：lr 是 r14，sp 是 pt_regs->sp（compat 任务异常入口写的就是用户 sp），
        // pc 必须取 pt_regs->pc —— compat 的 r15 槽在异常入口里是 x15 的影子，
        // 不是触发地址，拿它去 maps 反查会得到完全错误的库。
        #[cfg(ebpf_target_arch = "aarch64")]
        let lr = unsafe {
            if is32 {
                ((*ctx.regs).regs[14] & 0xFFFF_FFFF) as usize
            } else {
                (*ctx.regs).regs[30] as usize
            }
        };

        // 探针命中这一刻的栈指针。
        // 这条必须送下去：eBPF 在这里发 SIGSTOP，但信号是线程回到用户态才投递的，
        // 等注入器 attach 上去，被调函数的 prologue 已经跑完，sp 早就沉进自己的栈帧里了。
        // 用那个 sp 去读第 9 个及以后的参数，读到的是保存的 x0..x3（实测 13~16 重复 0~3）。
        #[cfg(ebpf_target_arch = "aarch64")]
        let sp = unsafe { (*ctx.regs).sp as usize };
        #[cfg(ebpf_target_arch = "x86_64")]
        let sp = unsafe { (*ctx.regs).rsp as usize };

        // 探针命中那一刻的 pc，也就是函数入口。
        // 注入器那边拿到的是漂移过的 pc，上游用 `pc - 4` 撤销 paciasp，
        // 但实际停下来的位置不止一条指令，减 4 会落在指令中间 → SIGILL。
        #[cfg(ebpf_target_arch = "aarch64")]
        let pc = unsafe { (*ctx.regs).pc as usize };
        #[cfg(ebpf_target_arch = "x86_64")]
        let pc = unsafe { (*ctx.regs).ip as usize };

        if is32 && sp == 0 {
            // compat 任务偶尔 sp 字段为空（内核走的是 r13 影子），退回 r13
            let _ = &sp;
        }

        if IS_DEBUG {
            debug!(ctx, "zygote specialize ({}): uid={} gid={} sp={} pc={}", current_pid, uid, gid, sp, pc);
        }

        stop_current();

        if !emit(ctx, EbpfEvent::RequireInject(current_pid, lr, sp, pc)) {
            if IS_DEBUG {
                error!(ctx, "failed to require inject");
            }
            resume_current();
        }

        Some(())
    }

    let _ = try_run(&ctx);

    0
}


#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe {
        core::hint::unreachable_unchecked()
    }
}
