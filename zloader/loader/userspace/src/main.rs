#![feature(try_blocks)]
#![feature(duration_constructors)]

use anyhow::Result;
use clap::Parser;
use common::logcfg::log_level;
use common::utils::dump_tombstone_on_panic;

mod macros;
mod compat;
mod monitor;
mod umount;
mod symbols;
mod loader;
mod quarantine;
mod stage;
mod diag;
mod reload;
mod filter;
mod sync_scope;
mod scope_guard;
mod ksu_bridge;
mod ns_cache;
mod log_rotate;
mod pid_hide;
mod webui_json;
mod integrity;
mod self_audit;

/// v0.6.1 正式版语义版本串（最终包名由打包器附加 5 位静态载荷摘要与 release 后缀）。
#[cfg(feature = "zld-debug")]
pub const ZL_VERSION: &str = "v0.6.5-139-00000-debug";
#[cfg(not(feature = "zld-debug"))]
pub const ZL_VERSION: &str = "v0.6.5-139-00000-release";

#[cfg(feature = "zld-debug")]
pub const ZL_DEBUG_BUILD: bool = true;
#[cfg(not(feature = "zld-debug"))]
pub const ZL_DEBUG_BUILD: bool = false;

#[derive(Parser, Debug)]
struct Args {
    #[clap(index = 1)]
    bridge: String,
    
    #[clap(short, long)]
    filter: Option<String>,

    /// v0.1-beta9：临时 Root / 热拉起模式。eBPF 就绪后对**已在运行**的
    /// system_server 做一次桥接库重入，不软重启即完成晚加载。
    /// 常驻 Root 不开这个开关，行为与 beta8 完全一致。
    #[clap(long, default_value_t = false)]
    late_inject_ss: bool
}

fn init_logger() {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log_level())
            .with_tag("ZLoader-Core")
    );
}

/// zloader 是以 `setsid ... >>zloader.out 2>&1 &` 起的后台进程。
/// 早先它会在开机几分钟后**无声消失**（zloader.out 只有 0 字节），
/// 现场完全没有可查的证据。这里把退出码和原因同时写到 stderr（= zloader.out）
/// 和独立文件 zloader.exit，并带上时间戳，方便脚本与人工对照。
pub(crate) fn log_exit(code: i32, reason: &str) {
    use std::io::Write;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!("[epoch={now} pid={}] zloader exiting code={code} reason={reason}",
                       std::process::id());

    eprintln!("{line}");
    let _ = std::io::stderr().flush();

    // stderr 通常已经被脚本重定向到 zloader.out，但换机器/手工起进程时会丢；
    // 这里显式再写一份，保证"退出原因"一定能在 zloader.out 里看到。
    // zloader.exit 保留给 service.sh 的守护循环做 tail 用。
    //
    // v0.1-beta9：纯临时 Root 没有 /data/adb 写权限，日志目录必须可覆盖
    // （start_standalone.sh 会传 ZLOADER_VARDIR）。默认值保持 beta8 口径不变。
    let vardir = std::env::var("ZLOADER_VARDIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "/data/adb/zloader-vector".to_string());
    for path in [
        format!("{vardir}/zloader.out"),
        format!("{vardir}/zloader.exit"),
        "/data/adb/zloader-vector/zloader.out".to_string(),
        "/data/adb/zloader-vector/zloader.exit".to_string(),
    ] {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(f, "{line}");
            let _ = f.flush();
        }
    }
}

// v0.3.7：可执行文件入口的 BTI 着陆垫。`__libc_init` 通过 `blr` 间接调用
// `main`，而 rustc 自动合成的 C ABI `main` shim 不带 `bti c`；包裹后由
// `__wrap_main` 先清 `PSTATE.BTYPE`，再用直接 `b` 跳到真实 `main`。
#[cfg(all(target_arch = "aarch64", target_os = "android"))]
core::arch::global_asm!(
    ".text",
    ".global __wrap_main",
    ".type __wrap_main, %function",
    "__wrap_main:",
    "    hint #34",
    "    b __real_main",
    ".size __wrap_main, .-__wrap_main",
);

fn main() -> Result<()> {
    // v0.5.7：`zloader --stage` 是 post-fs-data 的同步暂存入口，必须排在
    // umount / companion / Tokio / logger 之前 —— 它跑完就退出，不需要常驻。
    // zld100-debug：WebUI 数据子命令（--webui-json）同样必须在 clap / Tokio 之前。
    if let Some(code) = self_audit::maybe_run() {
        std::process::exit(code);
    }
    // v0.6.4-123：--dry-run / --clean-debugfs-now / --module-toggle /
    // --clear-circuit / --export-config / --import-config 轻量 CLI 控制入口。
    if let Some(code) = webui_json::maybe_run_control() {
        std::process::exit(code);
    }
    if let Some(code) = webui_json::maybe_run() {
        std::process::exit(code);
    }

    if let Some(code) = stage::maybe_run_stage() {
        std::process::exit(code);
    }

    // v0.5.8：诊断包 / 软热重载同样是同步子命令，必须早于 Tokio / logger。
    if let Some(code) = diag::maybe_run_diag() {
        std::process::exit(code);
    }
    if let Some(code) = reload::maybe_run_reload() {
        std::process::exit(code);
    }
    if let Some(code) = sync_scope::maybe_run_sync_scope() {
        std::process::exit(code);
    }
    if let Some(code) = sync_scope::maybe_run_reset_scope() {
        std::process::exit(code);
    }
    if let Some(code) = log_rotate::maybe_run_rotate_logs() {
        std::process::exit(code);
    }

    // v0.5.3：常驻极简卸载助手入口必须排在最前，早于 companion / Tokio /
    // logger。助手是纯单线程同步循环，不初始化任何运行时。
    if let Some(code) = umount::maybe_run_umount_worker() {
        std::process::exit(code);
    }

    // v0.3.1 热修：内部 short-lived companion worker 入口必须在 tokio / logger
    // 初始化之前处理。worker 由 fork+execve 重新进入本二进制，保持单 bin。
    if let Some(code) = companion::maybe_run_companion_worker() {
        std::process::exit(code);
    }

    // v0.5.9-R2：常驻只保留一条 Tokio current_thread 运行时。主线程本身承担
    // RingBuf / scope.sock / 信号循环；并发注入与 umount 仅在瞬间借用 blocking
    // 线程，空闲 5 秒回收，稳态不再挂 tokio-runtime-w。
    let rt = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(4)
        .thread_keep_alive(std::time::Duration::from_secs(5))
        .thread_stack_size(512 * 1024)
        .enable_all()
        .build()?;
    rt.block_on(async_main())
}

async fn async_main() -> Result<()> {
    init_logger();
    dump_tombstone_on_panic();

    // v0.6.2-r4 P0-3：先确保 state_dir() 就绪，再探测并记录 KSU 协议，
    // 保证守护写入与 --self-audit / webui_json 读取落到同一路径。
    let state_dir = crate::monitor::ensure_state_dir();
    log::debug!("[ksu_bridge] state_dir ready: {state_dir}");
    let (ksu_protocol, ksu_diag) = ksu_bridge::detect_ksu_protocol();
    let ksu_label = ksu_bridge::protocol_label(ksu_protocol);
    log::info!("[ksu_bridge] detected protocol: {ksu_label} diag={ksu_diag}");
    crate::monitor::record_ksu_protocol(&ksu_label, &ksu_diag);

    // panic 时不只有 tombstone，还要在 zloader.exit 里留一行
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        log_exit(101, &format!("panic: {info}"));
        prev_hook(info);
    }));

    let args = match Args::try_parse() {
        Ok(a) => a,
        Err(e) => {
            log_exit(2, &format!("bad args: {e}"));
            std::process::exit(2);
        }
    };

    // v0.6.1：启动入口完整性门禁（只核对 $MODDIR 20 个常驻静态载荷；失败即熔断退 88）。
    let moddir = integrity::effective_moddir();
    let vardir = integrity::effective_vardir();
    if let Err(e) = integrity::verify_module_dir(&moddir, &vardir) {
        integrity::fuse_and_exit("startup", e.code());
    }
    let _integrity_guard = integrity::spawn_guard(moddir, vardir);

    // v0.5.9-R4：先自写权威 zloader.pid（消除 setsid 二次 fork 的短暂失配），
    // 再做一次有界 PID 隐藏登记；失败只告警，绝不阻断守护启动。
    pid_hide::on_daemon_start();

    // v0.6.4-123：启动即巡检 init / zygote mount namespace，剥离非标
    // `/dev/**` debugfs 的 shared 传播组（仅 MS_PRIVATE，不卸载 init 侧挂载）。
    let (debugfs_isolated, debugfs_namespaces) = umount::isolate_nonstd_debugfs_propagation();
    if debugfs_isolated > 0 || debugfs_namespaces > 0 {
        log::info!(
            "[debugfs-private] startup isolated={debugfs_isolated} namespaces={debugfs_namespaces}"
        );
    }

    // v0.2（ZLD-100）：把 root 侧卸挂能力注入 broker，供兼容层的
    // `setOption(FORCE_DENYLIST_UNMOUNT)` 走 0x04 命令真实联动。
    companion::set_force_unmount_handler(|pid, uid| {
        match crate::umount::umount_process_mounts(pid, uid) {
            Ok(report) => {
                log::info!(
                    "[broker] force unmount pid={pid} uid={uid} outcome={:?} elapsed_us={}",
                    report.outcome, report.elapsed_us
                );
                true
            }
            Err(err) => {
                log::warn!("[broker] force unmount pid={pid} uid={uid} failed: {err:#}");
                false
            }
        }
    });

    // v0.3.1：原 zl_companion 的 broker / module dir / fork worker 已并入本进程。
    // 必须在 monitor 之前起，确保脚本等待的 /dev/.d/b 中性 broker socket 尽快出现。
    companion::start();

    // v0.5.9-R2：作用域 DB 监听不再占用独立 io-scope 线程；同步装载一次后，
    // 由 current_thread 上的 inotify fd 任务负责后续刷新。
    filter::init_scope();
    tokio::spawn(async move {
        if let Err(e) = filter::scope_monitor_loop().await {
            log::warn!("scope monitor stopped: {e}");
        }
    });

    let result = monitor::main(&args.bridge, args.filter.as_deref(), args.late_inject_ss).await;

    match &result {
        Ok(()) => log_exit(0, "monitor::main returned Ok (loader should never return)"),
        Err(e) => log_exit(1, &format!("{e:#}")),
    }

    std::process::exit(if result.is_ok() { 0 } else { 1 });
}
