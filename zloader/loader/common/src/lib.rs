#![no_std]

/// ZYGOTE_PID 这张 map 的键空间隔离常量（v1.3.2 P0 修复）。
///
/// 根因：历史上 zygote 的 PID 与白名单 App 的 UID 共用同一个整数 key，
/// 只用 value(1=zygote / 2=uid) 区分。当系统运行十余分钟、PID 自然递增扫过
/// 10000~10500 区间时，退出进程的 pid 会与白名单 UID 发生整数碰撞；
/// sched_process_exit 里 `get(&pid).is_some()` 不检查 value，把白名单 UID 条目误删，
/// 表现为"运行 15 分钟后白名单失效 / 掉线"。
///
/// 修法：把白名单 UID 的 key 抬到 `uid | UID_KEY_TAG`（1<<30 以上，与任何真实 pid 隔离），
/// 放行全部的 `*` 用独立负 key `ALLOW_ALL_KEY`；zygote PID 仍用原整数 key。
/// 三个键空间互不重叠，退出清理只要严格判断 `value == 1` 就绝不会误伤白名单。
pub const UID_KEY_TAG: i32 = 1 << 30;
pub const ALLOW_ALL_KEY: i32 = -1;

// ---------------------------------------------------------------------------
// v0.2.0：ZYGOTE_PID 的 value 从"枚举值"改成"位标志"（任务 2.2）
//
// 旧实现用 1=zygote / 2=白名单 uid / 3=放行全部，靠 value 相等判断。
// 位标志的好处是同一 uid 条目可以同时表达多件事（要注入 + 要加载主载荷），
// eBPF 侧一次 `and` 就能前置过滤，不必再为每种组合占一个数值。
//
// 注意：VAL_ZYGOTE(0x01) 与 BIT_INJECT(0x02) 保留旧数值的低两位，
// 老 map 条目即使残留也能被 `&` 正确识别，迁移期不会误杀。
pub const VAL_ZYGOTE: u8 = 0x01;
pub const BIT_INJECT: u8 = 0x02;
pub const BIT_LOAD_PRIMARY: u8 = 0x04;
pub const VAL_ALLOW_ALL: u8 = 0x08;
/// v0.3.2 原生进程注入：复用 ZYGOTE_PID 的负 key 区间，不新增第 6 个 BPF Map。
/// `NATIVE_ARMED_KEY` 的 value 置此位表示"清单已装载，原生 exec 可以触发"。
pub const BIT_NATIVE_ARMED: u8 = 0x10;
/// 目标进程的负区间 key 置此位；当前与 ARMED 同时写，供用户态热重载识别。
pub const BIT_NATIVE_INJECT: u8 = 0x20;
/// v0.4.7：目标 UID 命中 umount.list，需在独立 mount namespace 中安全卸载模块挂载。
pub const BIT_UMOUNT: u8 = 0x40;
/// v0.5.2：全局无痕卸载开关（存放在 ALLOW_ALL_KEY 的 value 中，复用第 7 位，零新增 Map）。
pub const VAL_UMOUNT_ALL: u8 = 0x80;
/// 保留 key，不与任何 FNV 目标 key 重合。
pub const NATIVE_ARMED_KEY: i32 = i32::MIN;
/// FNV 目标 key 的起点；它到 -2 的区间与遥测槽严格隔离。
pub const NATIVE_HASH_KEY_BASE: i32 = i32::MIN + 0x1000;
/// v0.3.4 遥测负 key：放在 NATIVE_HASH_KEY_BASE 之前，避开：
///   * 真实 pid > 0；
///   * ALLOW_ALL_KEY(-1)；
///   * NATIVE_ARMED_KEY(i32::MIN)；
///   * native_hash_key() 的 [i32::MIN+0x1000, -2] 目标区间。
/// 共 16 槽，热路径频繁更新，LRU 不会淘汰。
pub const TELEM_KEY_BASE: i32 = i32::MIN + 0x100;
pub const TELEM_ZYGOTE_FORK: i32 = TELEM_KEY_BASE;
pub const TELEM_TP_HIT: i32 = TELEM_KEY_BASE + 1;
pub const TELEM_TP_SKIP_UID: i32 = TELEM_KEY_BASE + 2;
pub const TELEM_TP_SKIP_NESTED: i32 = TELEM_KEY_BASE + 3;
pub const TELEM_UPROBE_HIT: i32 = TELEM_KEY_BASE + 4;
pub const TELEM_NATIVE_EXEC_HIT: i32 = TELEM_KEY_BASE + 5;
pub const TELEM_EMIT_FAIL: i32 = TELEM_KEY_BASE + 6;
pub const TELEM_KERNEL_BUCKET_BASE: i32 = TELEM_KEY_BASE + 7;
pub const TELEM_E2E_BUCKET_BASE: i32 = TELEM_KEY_BASE + 11;
pub const TELEM_KEY_END: i32 = TELEM_KEY_BASE + 15;

/// ZYGOTE_CHILDREN 正 pid 值：低 32 位 ProcessState，高 32 位 SIGSTOP 时刻
/// （CLOCK_MONOTONIC 毫秒）。零额外内存。
pub const CHILD_STATE_MASK: u64 = 0xFFFF_FFFF;
pub const fn pack_child_state(state: u32, stop_ms: u32) -> u64 {
    ((stop_ms as u64) << 32) | (state as u64 & CHILD_STATE_MASK)
}
pub const fn child_state(v: u64) -> u32 {
    (v & CHILD_STATE_MASK) as u32
}
pub const fn child_stop_ms(v: u64) -> u32 {
    (v >> 32) as u32
}

/// 内核探针 4 桶：<=1us / 1~5us / 5~20us / >20us。
pub fn kernel_latency_bucket(delta_ns: u64) -> usize {
    if delta_ns <= 1_000 { 0 }
    else if delta_ns <= 5_000 { 1 }
    else if delta_ns <= 20_000 { 2 }
    else { 3 }
}

/// 端到端 5 桶：<=1ms / 1~5ms / 5~20ms / 20~100ms / >100ms。
pub fn e2e_latency_bucket(delta_ms: u64) -> usize {
    if delta_ms <= 1 { 0 }
    else if delta_ms <= 5 { 1 }
    else if delta_ms <= 20 { 2 }
    else if delta_ms <= 100 { 3 }
    else { 4 }
}
const NATIVE_HASH_KEY_MASK: u32 = 0x7fff_effe;

/// FNV-1a 32 位，eBPF 与用户态必须完全同实现。只取 comm 前 16 字节（NUL 前）。
#[inline(always)]
pub const fn fnv1a_comm(comm: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    let mut i = 0usize;
    while i < comm.len() && comm[i] != 0 {
        hash ^= comm[i] as u32;
        hash = hash.wrapping_mul(0x0100_0193);
        i += 1;
    }
    hash
}

/// 把 32 位 comm hash 映射到负 key 区间 [-2147479552, -2]，
/// 避开 `NATIVE_ARMED_KEY(i32::MIN)`、`ALLOW_ALL_KEY(-1)` 与所有真实 pid。
#[inline(always)]
pub const fn native_hash_key(hash: u32) -> i32 {
    NATIVE_HASH_KEY_BASE.wrapping_add((hash & NATIVE_HASH_KEY_MASK) as i32)
}

/// Android 多用户 UID 的 app_id：按 100000 进制取模，屏蔽多用户前缀。
/// 隔离进程：isolated_app 99000..99999，app_zygote/webview_zygote 90000..98999。
#[inline(always)]
pub const fn app_id(uid: u32) -> u32 {
    uid % 100_000
}

/// eBPF 侧嵌套 Zygote 判定。与 `zloader/common/src/zygote.rs` 保持同一规则：
/// 按 NUL 截断并剥离尾部 CR/LF，精确识别 app_zygote / webview_zygote 及其 32/64 位变体，
/// 并追加 `*_zygote` 后缀规则（覆盖被 15 字节 comm 截断的 child zygote）；
/// 主 `zygote` / `zygote64` / `system_server` / 裸 `_zygote` 必须放行。
#[inline(always)]
pub fn is_nested_zygote_comm(comm: &[u8]) -> bool {
    let mut end = 0usize;
    while end < comm.len() && comm[end] != 0 {
        end += 1;
    }
    let mut c = &comm[..end];
    while let [rest @ .., last] = c {
        if *last == b'\n' || *last == b'\r' {
            c = rest;
        } else {
            break;
        }
    }
    c == b"app_zygote" || c == b"app_zygote32" || c == b"app_zygote64"
        || c == b"app_zygote_32" || c == b"app_zygote_64"
        || c == b"webview_zygote" || c == b"webview_zygote32" || c == b"webview_zygote64"
        || c == b"webview_zygote_32" || c == b"webview_zygote_64"
        || (c.len() > b"_zygote".len() && c.ends_with(b"_zygote"))
}

#[inline(always)]
pub const fn is_isolated_app(uid: u32) -> bool {
    app_id(uid) >= 90_000
}

/// 仅允许普通应用 UID（app_id >= 10000 且非 isolated/app_zygote）。
/// 永久拒绝 root(0)、system_server(1000)、shell(2000) 及一切系统核心 UID。
#[inline(always)]
pub const fn is_umount_eligible_uid(uid: u32) -> bool {
    let aid = app_id(uid);
    aid >= 10_000 && aid < 90_000
}

#[cfg(test)]
mod isolated_app_tests {
    use super::*;

    #[test]
    fn isolated_app_boundaries() {
        assert!(!is_isolated_app(10_360));
        assert!(!is_isolated_app(89_999));
        assert!(is_isolated_app(90_000));
        assert!(is_isolated_app(99_001));
        assert!(is_isolated_app(99_999));
        assert!(!is_isolated_app(100_000));
        assert!(is_isolated_app(1_090_000));
        assert!(is_isolated_app(1_099_001));
    }

    #[test]
    fn umount_eligible_uid_rejects_system_and_isolated_ranges() {
        for uid in [0u32, 1000, 2000, 9000, 99001, 1_099_001] {
            assert!(!is_umount_eligible_uid(uid), "must reject uid={uid}");
        }
        for uid in [10_000u32, 10_234, 20_000, 89_999, 110_000, 1_012_345] {
            assert!(is_umount_eligible_uid(uid), "must accept uid={uid}");
        }
    }

    #[test]
    fn nested_zygote_comm_handles_newline_and_suffix() {        for comm in [
            b"app_zygote".as_slice(),
            b"app_zygote\n",
            b"webview_zygote64\0",
            b"detector_zygote",
            b"detector_zygote\n",
            b"ivecheck_zygote",
        ] {
            assert!(is_nested_zygote_comm(comm), "必须识别 child zygote: {comm:?}");
        }
        for comm in [
            b"zygote".as_slice(),
            b"zygote64",
            b"zygote32",
            b"main",
            b"system_server",
            b"_zygote",
            b"app_zygote_extra",
        ] {
            assert!(!is_nested_zygote_comm(comm), "不能误判: {comm:?}");
        }
    }
}


#[derive(Debug)]
#[repr(C)]
pub enum EbpfEvent {
    ZygoteStarted(i32),
    ZygoteForked(i32),
    ZygoteCrashed(i32),
    RequireUprobeAttach(i32),
    /// (pid, 返回地址, 探针时刻的 sp, 探针时刻的 pc)
    ///
    /// 为什么要带两个寄存器值：eBPF 在 uprobe 处理里给当前线程发 SIGSTOP，
    /// 但信号是线程回到用户态之后才投递的。等注入器 attach 上去，
    /// 被调函数的 prologue 已经执行了一部分：sp 沉进自己的栈帧，
    /// pc 也早就不是函数入口了。
    ///
    /// 后果有两层：
    ///   1. 按 sp+8n 取第 9 个及以后的参数，读到的是保存的 x0..x3（实测 13~16 重复 0~3）；
    ///   2. 上游那句 `regs.set_pc(pc - 4)`（撤销 paciasp）只补偿了一条指令，
    ///      实际停了不止一条，pc-4 落在指令中间 → 目标进程 SIGILL 直接死。
    ///
    /// 所以把入口的 sp/pc 一起送下来，注入完把这两个寄存器恢复成入口值，
    /// 让 SpecializeCommon 从头再执行一遍（prologue 重跑一遍无害）。
    RequireInject(i32, usize, usize, usize),
    /// v0.4.7：仅命中 umount.list（未命中注入白名单）的普通 App，已 SIGSTOP，
    /// 等待用户态在独立子进程中执行安全卸载后立即 SIGCONT 放行。(pid, uid)
    RequireUmount(i32, i32),
    /// v0.2.0 tracepoint 正式档：命中白名单后已 SIGSTOP，等待用户态注入。
    /// (pid, uid)
    RequireInjectTp(i32, i32),
    /// v0.3.2：原生进程 exec 命中 zn_modules.txt 的 comm hash，已 SIGSTOP。
    /// 用户态必须 attach + remote_dlopen；不匹配/失败必须 SIGCONT。
    NativeExec(i32),
}

#[cfg(test)]
mod telem_tests {
    use super::*;

    #[test]
    fn telem_key_space_disjoint_from_pids_and_bucket_mapping() {
        // 遥测键必须全部落在负区间，且避开 -1 / i32::MIN / native hash 区间。
        for key in TELEM_KEY_BASE..=TELEM_KEY_END {
            assert!(key < 0, "telem key 不能是真实 pid: {key}");
            assert_ne!(key, ALLOW_ALL_KEY, "不能撞 ALLOW_ALL_KEY");
            assert_ne!(key, NATIVE_ARMED_KEY, "不能撞 NATIVE_ARMED_KEY");
            assert!(
                key < NATIVE_HASH_KEY_BASE,
                "遥测键必须位于 native hash 区间之前: {key}"
            );
        }
        // native_hash_key 的输出可能覆盖大量负 key，但绝不进入遥测槽。
        for hash in [0u32, 1, 0x1234_5678, u32::MAX] {
            let k = native_hash_key(hash);
            assert!(
                !(TELEM_KEY_BASE..=TELEM_KEY_END).contains(&k),
                "native key {k} 撞遥测槽"
            );
        }
        assert_eq!(pack_child_state(3, 0x1234), 0x1234_0000_0003);
        assert_eq!(child_state(0x1234_0000_0003), 3);
        assert_eq!(child_stop_ms(0x1234_0000_0003), 0x1234);

        // 内核 4 桶边界：<=1us / 1~5us / 5~20us / >20us
        for (ns, want) in [
            (0, 0), (1_000, 0), (1_001, 1), (5_000, 1),
            (5_001, 2), (20_000, 2), (20_001, 3), (1_000_000, 3),
        ] {
            assert_eq!(kernel_latency_bucket(ns), want, "kernel ns={ns}");
        }
        // 端到端 5 桶：<=1ms / 1~5ms / 5~20ms / 20~100ms / >100ms
        for (ms, want) in [
            (0, 0), (1, 0), (2, 1), (5, 1), (6, 2),
            (20, 2), (21, 3), (100, 3), (101, 4),
        ] {
            assert_eq!(e2e_latency_bucket(ms), want, "e2e ms={ms}");
        }
    }
}


#[cfg(test)]
mod property_tests {
    use super::*;

    /// v0.4.8：确定性 SplitMix64，固定 seed，零外部依赖，100% 可复现。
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

    #[test]
    fn property_six_key_spaces_are_disjoint_and_bits_are_orthogonal() {
        let mut rng = SplitMix64(0x5A17_0008_0000_0001);
        for _ in 0..1_000 {
            let users = (rng.next_u64() % 21) as u32;
            let app = (rng.next_u64() % 100_000) as u32;
            let uid = users * 100_000 + app;
            let pid = (rng.next_u64() % 4_194_304 + 1) as i32;

            let mut comm = [0u8; 16];
            let comm_len = (rng.next_u64() % 16 + 1) as usize;
            for b in comm.iter_mut().take(comm_len) {
                *b = (rng.next_u64() % 95 + 32) as u8;
            }
            let hash_key = native_hash_key(fnv1a_comm(&comm[..comm_len]));
            let tagged = (uid as i32) | UID_KEY_TAG;

            // 六类键空间：uid-tag / 正 pid / allow_all / native_armed / telem / native-hash。
            let fixed = [tagged, pid, ALLOW_ALL_KEY, NATIVE_ARMED_KEY, hash_key];
            for i in 0..fixed.len() {
                for j in (i + 1)..fixed.len() {
                    assert_ne!(fixed[i], fixed[j], "fixed key collision {i}/{j}: {:?}", fixed);
                }
            }
            assert!(tagged > 0, "uid-tag must stay positive: {tagged}");
            assert!(pid > 0 && pid < UID_KEY_TAG, "pid must stay below uid-tag: {pid}");
            assert!(hash_key >= NATIVE_HASH_KEY_BASE && hash_key <= -2,
                    "native hash outside [-2147479552,-2]: {hash_key}");
            for key in TELEM_KEY_BASE..=TELEM_KEY_END {
                assert!(key < NATIVE_HASH_KEY_BASE, "telem overlaps native hash: {key}");
                for fixed_key in fixed {
                    assert_ne!(key, fixed_key, "telem key {key} collides with {fixed_key}");
                }
            }

            // 位标志正交性：32 种组合的置位/清位/恢复都严格可逆。
            let bits = [BIT_INJECT, BIT_UMOUNT, BIT_LOAD_PRIMARY, VAL_ALLOW_ALL, VAL_UMOUNT_ALL];
            for mask in 0u8..32 {
                let mut value = 0u8;
                for (i, bit) in bits.iter().enumerate() {
                    if mask & (1 << i) != 0 {
                        value |= *bit;
                    }
                }
                for (i, bit) in bits.iter().enumerate() {
                    assert_eq!(value & *bit, if mask & (1 << i) != 0 { *bit } else { 0 });
                    let restored = if mask & (1 << i) != 0 {
                        (value & !*bit) | *bit
                    } else {
                        (value | *bit) & !*bit
                    };
                    assert_eq!(restored, value, "bit restore failed {mask}/{i}");
                }
            }
        }
    }

    #[test]
    fn all_eight_flag_bits_are_disjoint_and_umount_all_is_bit7() {
        let bits = [
            VAL_ZYGOTE, BIT_INJECT, BIT_LOAD_PRIMARY, VAL_ALLOW_ALL,
            BIT_NATIVE_ARMED, BIT_NATIVE_INJECT, BIT_UMOUNT, VAL_UMOUNT_ALL,
        ];
        assert_eq!(VAL_UMOUNT_ALL, 0x80);
        for i in 0..bits.len() {
            assert_eq!(bits[i].count_ones(), 1, "flag {i} must be one bit");
            for j in (i + 1)..bits.len() {
                assert_eq!(bits[i] & bits[j], 0, "flag {i}/{j} overlap");
            }
        }
        let union = bits.iter().fold(0u8, |a, b| a | *b);
        assert_eq!(union, 0xFF);
    }
}
