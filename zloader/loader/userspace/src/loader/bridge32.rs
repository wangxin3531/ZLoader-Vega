

/// 32 位 specialise 参数里的 `is_system_server` 槽号。
///
/// AAPCS32 下 jlong 占两个 4 字节槽，所以槽号与 64 位完全不同：
///   SDK 35：env0 uid1 gid2 gids3 flags4 rlimits5 cap6-7 eff8-9 bound10-11
///           mount12 se13 nice14 **server15** child16 iset17 datadir18 top19 ...
///   SDK 31：... mount10 se11 nice12 **server13** child14 iset15 datadir16 top17 ...
fn is_system_server_32(args: &[u32]) -> bool {
    let sdk: i32 = common::properties::getprop("ro.build.version.sdk")
        .trim().parse().unwrap_or(0);
    let idx = if sdk >= 35 { 15 } else { 13 };
    args.get(idx).copied().unwrap_or(0) != 0
}

/// 32 位 specialise 参数里的 `is_child_zygote` 槽号。
/// SDK 35：child16；SDK 31–34：child14。缺参数一律 false。
fn is_child_zygote_32(args: &[u32]) -> bool {
    let sdk: i32 = common::properties::getprop("ro.build.version.sdk")
        .trim().parse().unwrap_or(0);
    let idx = if sdk >= 35 { 16 } else { 14 };
    args.get(idx).copied().unwrap_or(0) != 0
}

/// 32 位注入主流程（与 64 位完全隔离，互不影响）。
///
/// 差异点：
///   1. 参数按 AAPCS32 从 4 字节槽读（`Tracee::arg` 已按 arch 分派）；
///   2. 载荷走 `liblsposed_loader32.so`，模块目录 `modules32`；
///   3. 返回地址写 r14(lr)，栈上那份 LR 也要补（`patch_stack_lr_32`）；
///   4. 不做包名过滤 —— eBPF 侧已按 uid 白名单筛过，32 位读 jstring 的收益
///      远小于风险（JNIEnv 布局在 compat 下不同）。
fn load_bridge_32(tracee: &Tracee, config: &BridgeConfig) -> Result<()> {
    if config.library32.is_empty() {
        tlog(format!("[{}] 32-bit: 未配置 32 位载荷，跳过", tracee.pid));
        return Ok(())
    }

    let backup = tracee.regs()?;
    let mut regs = backup.clone();
    let mut wrapper = TraceeWrapper::new(tracee)?;

    unmap_uprobes(&wrapper)?;

    let argc = config.args_count_32.max(1);
    let mut args32: Vec<u32> = Vec::with_capacity(argc);
    for i in 0..argc {
        args32.push(tracee.arg(config.entry_sp, &regs, i)? as u32);
    }

    let uid = args32.get(1).copied().unwrap_or(0);
    let is_server = is_system_server_32(&args32);
    tlog(format!(
        "[{}] 32-bit inject: uid={uid} argc={argc} server={is_server} entry_pc={:#x}",
        tracee.pid, config.entry_pc
    ));
    if is_child_zygote_32(&args32) {
        crate::monitor::note_nested_zygote_skip();
        tlog(format!(
            "[{}] skip child_zygote (uprobe32): pid={} uid={uid}",
            tracee.pid,
            tracee.pid.as_raw()
        ));
        return Ok(());
    }

    remote_dlopen(&mut wrapper, &config.library32)?;
    tlog_debug!("[{}] 32-bit dlopen ok: {}", tracee.pid, config.library32);

    let lib = PathBuf::from(&config.library32);
    let lib = lib.file_name().unwrap().to_str().unwrap();

    let callback = wrapper.find_symbol_addr(lib, "ZLB_CALLBACK_PRE")?;
    let callback = tracee.peek32(callback)? as usize;
    let trampoline = wrapper.find_symbol_addr(lib, "ZLB_TRAMPOLINE")?;
    let trampoline = tracee.peek32(trampoline)? as usize;
    // v0.2.0：32 位同样走单批写入（结构字段定长，ABI 差异不影响布局）
    let gid32 = args32.get(2).copied().unwrap_or(0);
    let boot_pkg = boot_cfg_pkg(uid as u32, is_server);
    // 32 位目标返回地址仅 32 位、无 ARM64 PAC；保留完整位宽，不做 48 位截断。
    write_boot_cfg(&wrapper, lib, true, is_server, uid as u32, gid32, &boot_pkg, config.return_addr, usize::MAX)?;

    tlog(format!(
        "[{}] 32-bit symbols: cb={callback:#x} tramp={trampoline:#x} ret={:#x}",
        tracee.pid, config.return_addr
    ));

    // 参数副本：按 4 字节槽打包，放在目标栈上（alloc 只降 sp，不会覆盖原栈帧）
    let mut data = Vec::with_capacity(argc * 4);
    for a in &args32 {
        data.extend_from_slice(&a.to_le_bytes());
    }
    let remote = tracee.alloc(&mut regs, &data)?;

    let return_addr = wrapper.find_module("libc.so")?.1;
    tracee.call(&regs, callback, &[remote as u64, argc as u64], return_addr)?;
    tracee.set_regs(&backup)?;
    tlog_debug!("[{}] 32-bit pre-specialize callback done", tracee.pid);

    // 参数写回（Zygisk 语义：模块改的是引用指向的真实参数）
    let mut changed = 0usize;
    for i in 1..argc {
        let now = tracee.peek32(remote + 4 * i).unwrap_or(args32[i]);
        if now != args32[i] {
            tlog(format!("[{i}] {:#x} -> {:#x}", args32[i], now));
            args32[i] = now;
            changed += 1;
        }
    }
    if changed > 0 {
        tlog(format!("[{}] 32-bit args write-back: {changed} slot(s)", tracee.pid));
    }

    // 恢复现场 + 补 LR（寄存器与栈上两份）
    let live = tracee.regs()?;
    let original_lr = live.lr();
    patch_stack_lr_32(tracee, config.entry_sp, live.sp(), original_lr, trampoline);

    let mut out = live;
    for (i, a) in args32.iter().enumerate() {
        tracee.set_arg(config.entry_sp, &mut out, i, *a as u64)?;
    }
    out.set_lr(trampoline);
    tracee.set_regs(&out)?;

    let maps = std::fs::read_to_string(format!("/proc/{}/maps", tracee.pid)).unwrap_or_default();
    let leaked = maps_path_leaks(&maps);
    let private_state = wrapper.dyn_private;
    let handshake = wrapper.private_syms.contains_key("ZLB_TRAMPOLINE");
    let _ = (&leaked, &private_state, &handshake);
    tlog_debug!(
        "[{}] 32-bit maps: private_loader={private_state} handshake={handshake} leaked={leaked:?}",
        tracee.pid
    );

    Ok(())
}

/// Zygisk 语义里模块**可以改写**的 SpecializeCommon 参数槽位，即
/// `zygisk::AppSpecializeArgs` / `ServerSpecializeArgs` 结构体里暴露过的字段。
/// 不在此列的槽位即使副本里变了也不回写（没有任何结构体能碰到它们）：
///   * 22 参（SDK 35）：env(0)、bounding_capabilities(8)、is_system_server(12)、
///     mount_sysprop_overrides(21)；
///   * 20 参（SDK 31~34）：env(0)、is_system_server(11)。
fn exposed_arg_indices(argc: usize) -> Vec<usize> {
    match argc {
        22 => vec![1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 13, 14, 15, 16, 17, 18, 19, 20],
        20 => vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14, 15, 16, 17, 18, 19],
        _ => vec![],
    }
}

/// 32 位进程判断：看 /proc/<pid>/exe 指向 app_process32 还是 app_process64。
///
/// 为什么必须挡：eBPF 侧只有两个 syscall tracepoint 里做了 is_32_bit() 检查，
/// uprobe 那条路径(handle_specialize_common)没有。32 位进程进来后
/// PTRACE_GETREGSET 拿到的是 arm32 的寄存器布局，x0/x1 全是垃圾。
/// 32 位支持是工单阶段 3 的事。
fn is_32bit(pid: i32) -> bool {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().contains("app_process32"))
        .unwrap_or(false)
}

/// 保证"被 eBPF 停住的进程一定会被放行"。
///
/// eBPF 在 sys_enter 里对每个 zygote 子进程先发 SIGSTOP，把决定权交给用户态。
/// 但用户态有若干条**提前返回**的路径（32 位跳过、attach 失败、注入异常、任务 panic），
/// 这些路径上没有 ptrace detach，也就没人发 SIGCONT —— 进程就永久停在 SIGSTOP。
///
/// 后果是灾难性的：2026-11-09 实测，32 位 App 一多，开机直接卡在开机动画
/// （sys.boot_completed 一直为空，system_server 还活着）。
///
/// 用 Drop 兜底：无论 handle_proc 从哪条路退出，都会补一次 SIGCONT。
/// 对已经在跑的进程多发一次 SIGCONT 是无害的空操作。
///
/// # 安全约束（v0.5.4 R1）
///
/// 严禁在本 guard 的兜底链路上调用 `PTRACE_DETACH(..., Some(Signal::SIGSTOP))`。
/// 内核会把 `SIGSTOP` 暂存在 ptrace `exit_code` 中并唤醒目标；若目标尚未排上
/// CPU 执行 `do_signal_stop()`，紧随其后的 `SIGCONT` 会打空，随后目标永久停在
/// `TASK_STOPPED`，直到 AMS 启动超时被杀。需要卸载时应在 `TASK_TRACED` 暂停态
/// 直接完成，最后由 `Tracee::drop()` 的 `detach(None)` 统一放行。
struct ResumeGuard {
    pid: i32
}

impl ResumeGuard {
    fn new(pid: i32) -> Self {
        Self { pid }
    }
}

impl Drop for ResumeGuard {
    fn drop(&mut self) {
        let _ = kill(Pid::from_raw(self.pid), Signal::SIGCONT);
    }
}

/// v0.4.8：注入成功或空派发放行前的统一 umount 收口。
/// 失败只记日志，绝不影响已经完成的注入 / 放行。
fn maybe_umount_for_uid(pid: i32, uid: u32, is_server: bool, tag: &str) {
    if is_server || !crate::monitor::should_umount_uid(uid as i32) {
        return;
    }
    match crate::umount::umount_process_mounts(pid, uid) {
        Ok(report) => {
            let outcome = report.outcome;
            let checked = matches!(
                outcome,
                crate::umount::UmountOutcome::NothingToUmount
                    | crate::umount::UmountOutcome::Done { .. }
            );
            let ok = outcome.succeeded();
            if checked {
                crate::monitor::note_umount_checked(report.elapsed_us);
            }
            if ok > 0 {
                crate::monitor::note_umount_success(ok);
            }
            let debugfs_hits = report.nonstd_debugfs_hits;
            if debugfs_hits > 0 {
                crate::monitor::note_nonstd_debugfs_umount_hits(debugfs_hits);
                crate::monitor::push_runtime_event(
                    "debugfs",
                    pid,
                    uid,
                    "",
                    &format!("hits={debugfs_hits} path=bridge32:{tag}"),
                );
            }
            if checked || ok > 0 || debugfs_hits > 0 {
                crate::monitor::publish_runtime_state_for_umount();
            }
            tlog(format!("[{pid}] umount ({tag}): uid={uid} outcome={outcome:?} worker={} elapsed_us={} nonstd_debugfs_hits={}", report.worker.label(), report.elapsed_us, debugfs_hits));
        }
        Err(err) => {
            tlog(format!("[{pid}] umount ({tag}) failed: uid={uid} {err:#}"));
        }
    }
}

pub fn handle_proc(pid: i32, config: &BridgeConfig, stop_ms: u32) -> Result<()> {
    // 先挂兜底，再干任何事
    let _guard = ResumeGuard::new(pid);

    if is_32bit(pid) {
        // v1.0.3：32 位独立链路。与 64 位共用 attach / 白名单 / 兜底 SIGCONT，
        // 但寄存器、参数布局、载荷全部走 32 位那一套，互不干扰。
        if config.library32.is_empty() {
            debug!("[{pid}] 32 位进程，但未配置 32 位载荷，跳过");
            return Ok(());
        }
    } else if !config.library.is_empty() && use_elf_loader_enabled() {
        // v0.5.4：把私有载荷的读盘 + ELF 解析预热到 attach 之前；命中缓存后
        // 注入窗口只做远程寄存器/内存操作。失败保持静默，后面的正式路径仍可回退。
        let _ = cached_bridge(&config.library);
    }

    let tracee = Tracee::new_at(pid, stop_ms);
    tracee.attach()?;

    let backup = tracee.regs()?;

    // v0.3.8 P0：empty_dispatch 绝不能在 attach 前用 /proc/<pid>/status 的
    // real uid 判断。uprobe 命中 SpecializeCommon 入口时 setresuid 还没执行，
    // 那里永远是 0；真实 uid 在第一个参数槽（AArch64 x1 / ARM32 r1）。
    // 现在统一 attach 后读参：命中空派发就恢复寄存器、干净 detach，零 dlopen。
    let real_uid = tracee.arg(config.entry_sp, &backup, 1)? as u32;
    let is_server = real_uid == 1000;
    let pkg = boot_cfg_pkg(real_uid, is_server);
    if crate::monitor::should_skip_process_by_policy(&pkg, &pkg, real_uid as i32, is_server) {
        let _ = tracee.set_regs(&backup);
        maybe_umount_for_uid(pid, real_uid, is_server, "policy_skip");
        tlog(format!(
            "[{pid}] skip policy_skip: uid={real_uid} pkg={pkg} path=uproxy"
        ));
        return Ok(());
    }
    if uprobe_should_skip_empty_dispatch(real_uid, is_server, &pkg) {
        let _ = tracee.set_regs(&backup);
        maybe_umount_for_uid(pid, real_uid, is_server, "uprobe_empty_dispatch");
        tlog(format!(
            "[{pid}] skip empty_dispatch: uid={real_uid} pkg={pkg} path=uprobe (post-attach x1/r1)"
        ));
        return Ok(());
    }

    let filtered_mods = filter_modules_for_process_cached(&pkg, real_uid, is_server);
    let mod_ids = module_ids_from_text(&filtered_mods);
    if is_server && real_uid == 1000 {
        crate::quarantine::record_system_server_modules(&mod_ids);
    } else {
        crate::quarantine::note_process_start(real_uid, &mod_ids);
    }

    if is_32bit(pid) {
        if let Err(err) = load_bridge_32(&tracee, config) {
            let _ = tracee.set_regs(&backup);
            error!("error occurred while tracing 32-bit process {}: {}", pid, err);
        }
        return Ok(());
    }

    // restore context if anything error
    if let Err(err) = load_bridge(&tracee, config, &pkg, is_server) {
        tracee.set_regs(&backup)?;
        error!("error occurred while tracing process {}: {}", pid, err);
    }

    Ok(())
}

/// uprobe 档的真实 uid 空派发判定。`uid` 必须来自 SpecializeCommon 的第 2 个
/// 参数（x1 / r1），绝不是 attach 前 `/proc/<pid>/status` 的 real uid。
fn uprobe_should_skip_empty_dispatch(uid: u32, is_server: bool, pkg: &str) -> bool {
    let want_lsposed = crate::monitor::is_lsposed_uid(uid as i32);
    let filtered = filter_modules_for_process_cached(pkg, uid, is_server);
    uprobe_empty_dispatch_from(uid, is_server, want_lsposed, &filtered)
}

/// 纯判定：只要不是 system_server、不在 LSPosed uid，且按作用域过滤后没有
/// 任何非注释模块行，才是空派发。单独抽出来给宿主单测钉死 uid 来源。
fn uprobe_empty_dispatch_from(
    _uid: u32,
    is_server: bool,
    want_lsposed: bool,
    filtered: &str,
) -> bool {
    !(is_server || want_lsposed) && non_comment_lines(filtered) == 0
}

/// 读取 `/proc/<pid>/comm`，保留原始字节，避免 `app_zygote\0` 之类被 trim 误判。
fn proc_comm(pid: i32) -> Vec<u8> {
    std::fs::read(format!("/proc/{pid}/comm")).unwrap_or_default()
}

/// v0.4.9：从一次 `/proc/<pid>/status` 读取中同时取出 `Name:` 与 `PPid:`。
///
/// 旧 tracepoint 路径连续读 comm、stat、status 三次；`status` 本身已经包含
/// 这两个字段，合并后省掉两次 `/proc` open/read/close。`Name` 按原始字节保留，
/// 支持空格与特殊字符；任何字段缺失都返回空/None，不 panic。
#[cfg(any(target_arch = "aarch64", test))]
pub(crate) fn parse_proc_status_meta(status: &str) -> (Vec<u8>, Option<i32>) {
    let mut comm = Vec::new();
    let mut ppid = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Name:") {
            comm = rest.trim_start_matches([' ', '\t']).as_bytes().to_vec();
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            ppid = rest.trim().parse::<i32>().ok();
        }
    }
    (comm, ppid)
}

/// 从 `/proc/<pid>/status` 识别 child zygote（app_zygote / webview_zygote）。
///
/// AOSP `SpecializeCommon` 在 `setresgid()` 之前调用 `SetGids()`：
/// child zygote 的 `managed_gids == nullptr`，会显式 `setgroups(0, NULL)`，
/// 因此停点处 `Groups:` 为空；普通 App 此时已写入 shared/cache/everybody
/// 等附加组。只对普通 App UID 生效，system_server（1000）、shell（2000）
/// 与 isolated_app（90000..98999）一律不判，避免误杀。
#[cfg(any(target_arch = "aarch64", test))]
pub(crate) fn is_child_zygote_status(status: &str, uid: u32) -> bool {
    let app_id = uid % 100_000;
    if app_id < 10_000 || common::zygote::is_isolated_app(uid) {
        return false;
    }
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Groups:") {
            // `/proc/<pid>/status` 里空附加组写作 `Groups:\t`，trim 后为空。
            return rest.trim().is_empty();
        }
    }
    false
}
