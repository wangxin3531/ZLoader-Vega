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
    RequireUmount(i32),
    /// v0.2.0 只读探针：某个进程的 setresuid 成功返回。
    /// 用户态据此做一次**只读**寄存器/栈采样，绝不修改目标进程。
    TraceProbe(i32),
    /// v0.2.0 tracepoint 正式档：命中白名单后已 SIGSTOP，等待用户态注入。
    /// (pid, uid)
    RequireInjectTp(i32, i32),
}
