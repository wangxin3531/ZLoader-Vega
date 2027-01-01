
// 禁止在注入窗口读取目标进程 /proc/<pid>/ns/*：首次 lookup 会触发
// proc_ns_instantiate()/proc_pid_make_inode() 提前实例化并写入 i_ctime。

/// v0.6.0-R2（Bug 2）纯判定：这个进程是否真的需要载荷。
///
/// * `system_server` 永远要；
/// * 普通 App 按 LSPosed uid 作用域；
/// * **共享 `uid=1000` 的非 server 进程**必须被包名显式点名，否则一律不要 ——
///   否则 `com.oplus.healthservice` 这类服务每次启动都会走完整 ptrace +
///   私有 ELF 加载，下发的却是空载荷（RMX5060 实测一半以上注入都是这种）。
#[cfg(any(target_arch = "aarch64", test))]
fn wants_payload(uid: u32, is_server: bool, lsposed_uid: bool, pkg_explicitly_scoped: bool) -> bool {
    if is_server {
        return true;
    }
    if uid == 1000 {
        return lsposed_uid && pkg_explicitly_scoped;
    }
    lsposed_uid
}

/// v0.6.5-139 P0：按进程类型区分 `tp_specialize` 远程调用超时。
///
/// 普通 App 维持 3s，保证日常应用启动不卡顿；system_server 冷开机高负载下
/// lspd 首次握手可达 ~4.3s，单独放宽到 12s，避免 LSPosed/HMA 的 system_server
/// 阶段被 3s 硬超时中断。
#[cfg(any(target_arch = "aarch64", test))]
const TP_SPECIALIZE_TIMEOUT_APP_MS: u64 = 3_000;
#[cfg(any(target_arch = "aarch64", test))]
const TP_SPECIALIZE_TIMEOUT_SERVER_MS: u64 = 12_000;

#[cfg(any(target_arch = "aarch64", test))]
fn tp_specialize_timeout(is_server: bool) -> Option<std::time::Duration> {
    Some(std::time::Duration::from_millis(if is_server {
        TP_SPECIALIZE_TIMEOUT_SERVER_MS
    } else {
        TP_SPECIALIZE_TIMEOUT_APP_MS
    }))
}

/// v0.6.5-139 P0：按进程用户态 VA 位宽推导的 PAC 高位剥离掩码。
///
/// ARM64 硬件 PAC 把签名写入返回地址高位；不同机型用户态 VA 位宽不同：
/// 39 位（如 Redmi K60 Pro / SM8550）、40 位、42 位与 48 位。固定 LOW48
/// 在 39 位 VA 上会残留 bit39..47 签名，导致可执行映射校验误判。这里按
/// `/proc/<pid>/maps` 最大用户态结束地址动态选择掩码：
///   <= 0x0000_0080_0000_0000 -> 39 位 0x0000_007f_ffff_ffff
///   <= 0x0000_0100_0000_0000 -> 40 位 0x0000_00ff_ffff_ffff
///   <= 0x0000_0400_0000_0000 -> 42 位 0x0000_03ff_ffff_ffff
///   其余                      -> 48 位 0x0000_ffff_ffff_ffff
const VA_MASK_39_BIT: u64 = 0x0000_007f_ffff_ffff;
const VA_MASK_40_BIT: u64 = 0x0000_00ff_ffff_ffff;
const VA_MASK_42_BIT: u64 = 0x0000_03ff_ffff_ffff;
const VA_MASK_48_BIT: u64 = 0x0000_ffff_ffff_ffff;

/// VA 位宽分档边界（含）：按任务书定义分档，超界落入更宽掩码。
fn pac_va_mask_for_max_end(max_end: u64) -> (usize, u8) {
    if max_end <= 0x0000_0080_0000_0000 {
        (VA_MASK_39_BIT as usize, 39)
    } else if max_end <= 0x0000_0100_0000_0000 {
        (VA_MASK_40_BIT as usize, 40)
    } else if max_end <= 0x0000_0400_0000_0000 {
        (VA_MASK_42_BIT as usize, 42)
    } else {
        (VA_MASK_48_BIT as usize, 48)
    }
}

/// 从 `/proc/<pid>/maps` 快照推断该进程实际 VA 位宽掩码。
/// maps 为空/不可解析时退回 48 位，保持旧行为。
fn infer_pac_va_mask_from_maps(maps: &str) -> (usize, u8) {
    let mut max_end: u64 = 0;
    for line in maps.lines() {
        let Some(range) = line.split_whitespace().next() else { continue };
        let Some((_, end_hex)) = range.split_once('-') else { continue };
        if let Ok(end) = u64::from_str_radix(end_hex, 16) {
            if end > max_end {
                max_end = end;
            }
        }
    }
    if max_end == 0 {
        return (VA_MASK_48_BIT as usize, 48);
    }
    pac_va_mask_for_max_end(max_end)
}

/// v0.6.5-139 P0：按进程实际 VA 掩码剥离 ARM64 PAC 签名高位。
///
/// 用于 `orig_lr` 可执行映射区间校验，以及异步 post 跳板返回地址写入
/// `ZLB_BOOT_CFG.return_addr`（trampoline 的 ret/br 不做认证）。写回/恢复
/// 仍使用未剥离的原始 `orig_lr`（PAC 场景由既有签名链路处理），不能把剥离后的
/// 裸地址写入需要认证的栈槽/LR。
fn strip_pac_high_bits_for_map_check(addr: usize, va_mask: usize) -> usize {
    addr & va_mask
}

/// v0.2.0 tracepoint 档注入入口。
///
/// 与 uprobe 档的区别：
///   * 不读 SpecializeCommon 的参数表（tracepoint 停在 libc wrapper 返回点，
///     寄存器已被覆盖、栈上也定位不到真实参数）；
///   * 用 uid 反查包名，构造 pkg / datadir 字符串，交给载荷的 `zlb_tp_specialize`
///     合成 SpecializeArgs 并执行 pre；
///   * pre 返回后立即调 `zlb_tp_after` 执行 post（不再等 SpecializeCommon 返回），
///     且不 dlclose（tracepoint 档常驻，避免普通栈帧里自卸载崩溃）。
#[cfg(target_arch = "aarch64")]
pub fn handle_proc_tp(pid: i32, uid: u32, config: &BridgeConfig, stop_ms: u32) -> Result<()> {
    // v0.2.8：在 resolve_tp_target / attach 之前安全放行嵌套 Zygote 与隔离 App。
    // tracepoint 路径 eBPF 已经 SIGSTOP 目标，任何提前 return 都必须 SIGCONT，
    // 否则目标会永久停在 T 状态（ANR / 僵尸）。
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    // v0.4.9：Name/PPid 都从这一份 status 里取，不再额外读 comm 与 stat。
    let (comm, parent) = parse_proc_status_meta(&status);
    let parent_comm = parent.map(proc_comm).unwrap_or_default();
    let blacklisted = crate::monitor::is_zygote_blacklisted_name(&comm)
        || crate::monitor::is_zygote_blacklisted_name(&parent_comm);
    let nested = blacklisted
        || common::zygote::is_nested_zygote_comm(&comm)
        || common::zygote::is_nested_zygote_comm(&parent_comm);
    // app_zygote 运行在宿主 App 的普通 UID 下（如 10335 / 10400），
    // 不能靠 is_isolated_app 识别；停点处 Groups 为空是 child zygote 的
    // SpecializeCommon 指纹。webview_zygote 的 AID 1053 直接兜底。
    let child_zygote = is_child_zygote_status(&status, uid) || (uid % 100_000 == 1053);
    if nested || child_zygote || common::zygote::is_isolated_app(uid) {
        if nested || child_zygote {
            crate::monitor::note_nested_zygote_skip();
        }
        // v0.6.3：app_zygote / isolated_app 不注入但仍需清理 Scene 等泄漏到其
        // 私有 mount namespace 的非标 /dev/** debugfs 挂载点（只做 debugfs，
        // 不触碰普通模块卸载；共享 namespace 护栏拒绝时自动跳过）。
        if crate::monitor::should_cleanup_nonstd_debugfs_uid(uid as i32) {
        match crate::umount::umount_nonstd_debugfs_for_process(pid, uid) {
            Ok(report) => {
                let hits = report.nonstd_debugfs_hits;
                if hits > 0 {
                    crate::monitor::note_nonstd_debugfs_umount_hits(hits);
                    crate::monitor::push_runtime_event(
                        "debugfs", pid, uid, "", &format!("hits={hits} path=nested_isolated"),
                    );
                    crate::monitor::publish_runtime_state_for_umount();
                }
                tlog(format!(
                    "[{pid}] nonstd debugfs cleanup (nested/child_zygote/isolated): uid={uid} outcome={:?} hits={hits} nonstd_debugfs_hits={hits}",
                    report.outcome
                ));
            }
            Err(err) => {
                tlog(format!(
                    "[{pid}] nonstd debugfs cleanup (nested/child_zygote/isolated) failed: uid={uid} {err:#}"
                ));
            }
        }
        }
        if let Err(err) = kill(Pid::from_raw(pid), Signal::SIGCONT) {
            tlog(format!("[{pid}] skip nested/child_zygote/isolated: SIGCONT failed: {err}"));
        }
        let iso_detail = if child_zygote {
            "child_zygote"
        } else if nested {
            "nested_zygote"
        } else {
            "isolated_uid"
        };
        crate::monitor::push_runtime_event("isolated", pid, uid, "", iso_detail);
        if child_zygote {
            tlog(format!(
                "[{pid}] skip child_zygote: empty Groups comm={:?} parent={parent:?} parent_comm={:?} uid={uid}",
                String::from_utf8_lossy(&comm), String::from_utf8_lossy(&parent_comm)
            ));
        } else {
            tlog(format!(
                "[{pid}] skip nested/isolated: comm={:?} parent={parent:?} parent_comm={:?} uid={uid}",
                String::from_utf8_lossy(&comm), String::from_utf8_lossy(&parent_comm)
            ));
        }
        return Ok(());
    }

    let (pkg, datadir, seinfo, is_server) = resolve_tp_target(pid, uid);

    // T3/T4：默认/自定义跳过名单（共享策略页零 IPC 查表）命中时不注入。
    if crate::monitor::should_skip_process_by_policy(&pkg, &pkg, uid as i32, is_server) {
        maybe_umount_for_uid(pid, uid, is_server, "policy_skip");
        let _ = kill(Pid::from_raw(pid), Signal::SIGCONT);
        tlog(format!("[{pid}] skip policy_skip: uid={uid} pkg={pkg}"));
        return Ok(());
    }

    // v0.3.0：attach 之前先算清楚本进程值不值得注入。
    // want=0 表示不是 system_server / LSPosed uid；再把模块清单按本进程作用域过滤，
    // 若两边都为空，这单派发就是纯空转：立刻 SIGCONT 放行，不 ptrace、不 attach、
    // 不 dlopen，避免再给 libandroid_runtime.so 添匿名可执行页。
    // v0.6.0-R2（Bug 2）：`uid=1000` 被几十个系统服务共享（com.oplus.healthservice …），
    // 旧的 `is_lsposed_uid(1000)==true` 把所有这类进程都拉进重路径，实际下发的却是
    // `want=1, modules=0` 的空载荷。现在共享 uid 必须靠**包名**显式点名才算想要。
    let lsposed_uid = crate::monitor::is_lsposed_uid(uid as i32);
    let pkg_scoped = crate::loader::pkg_explicitly_scoped(&pkg);
    let want = wants_payload(uid, is_server, lsposed_uid, pkg_scoped);
    let filtered_mods = filter_modules_for_process_cached(&pkg, uid, is_server);
    if !want && non_comment_lines(&filtered_mods) == 0 {
        if uid == 1000 && !is_server {
            crate::monitor::note_uid1000_skip();
        }
        maybe_umount_for_uid(pid, uid, is_server, "empty_dispatch");
        if let Err(err) = kill(Pid::from_raw(pid), Signal::SIGCONT) {
            tlog(format!("[{pid}] skip empty_dispatch: SIGCONT failed: {err}"));
        }
        tlog(format!("[{pid}] skip empty_dispatch: uid={uid} pkg={pkg}"));
        return Ok(());
    }

    let mod_ids = module_ids_from_text(&filtered_mods);
    if is_server && uid == 1000 {
        crate::quarantine::record_system_server_modules(&mod_ids);
    } else {
        crate::quarantine::note_process_start(uid, &mod_ids);
    }
    crate::monitor::push_runtime_event("inject", pid, uid, &pkg, "require_inject_tp");

    let pkg_c = CString::new(pkg.as_str()).map_err(|_| anyhow!("包名含 NUL"))?;
    let data_c = CString::new(datadir.as_str()).map_err(|_| anyhow!("数据目录含 NUL"))?;
    let seinfo_c = CString::new(seinfo.as_str()).map_err(|_| anyhow!("seinfo 含 NUL"))?;

    let tracee = Tracee::new_at(pid, stop_ms);
    let t_stop = Instant::now();
    tracee.attach()?;
    crate::monitor::note_inject_seg(crate::monitor::SEG_STOP, t_stop.elapsed().as_micros() as u64);
    let backup = tracee.regs()?;

    let res = (|| -> Result<()> {
        // Build7：只读定位 SpecializeCommon 的运行区间，再沿 x29 链找它保存 LR 的栈槽。
        // 不挂 uprobe、不写 libandroid_runtime.so，进程里不会多出可执行页。
        // v0.6.0-R2：一次读 `/proc/<pid>/maps`，三个判定共用同一份快照。
        // 旧实现 spec_range / rw_stack_range / is_exec_addr 各读一次，
        // 单次注入多出 2 次 open+read+解析（maps 通常 30–80 KB）。
        let t_spec = Instant::now();
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
        let (va_mask, va_bits) = infer_pac_va_mask_from_maps(&maps);
        let spec = spec_range_in(&maps, pid);
        let mut decided: Option<(usize, usize)> = None; // (lr_slot, orig_lr)
        if let Some((lo, hi)) = spec {
            let fp0 = backup.regs.regs[29] as usize;
            let sp = backup.sp();
            match rw_stack_range_in(&maps, sp) {
                Some((stack_lo, stack_hi)) => {
                    match walk_spec_lr_bounded(
                        |a| tracee.peek(a).ok(),
                        sp,
                        fp0,
                        backup.lr(),
                        lo,
                        hi,
                        stack_lo,
                        stack_hi,
                    ) {
                        Some((slot, orig)) => {
                            let map_lr = strip_pac_high_bits_for_map_check(orig, va_mask);
                            if is_exec_addr_in(&maps, map_lr) {
                                tlog(format!(
                                    "[{pid}] tp: spec frame fp={:#x} lr_slot={:#x} orig_lr={:#x} map_lr={:#x} va_bits={va_bits} range=[{lo:#x},{hi:#x}) stack=[{stack_lo:#x},{stack_hi:#x})",
                                    slot.wrapping_sub(8),
                                    slot,
                                    orig,
                                    map_lr
                                ));
                                // 保留原始 orig_lr 供最终写回/恢复语义，仅区间校验使用剥离值。
                                decided = Some((slot, orig));
                            } else {
                                tlog(format!(
                                    "[{pid}] tp: orig_lr={orig:#x} map_lr={map_lr:#x} va_bits={va_bits} 不在可执行映射，退回同步 post"
                                ));
                            }
                        }
                        None => tlog(format!(
                            "[{pid}] tp: x29 链未命中 SpecializeCommon（区间 [{lo:#x},{hi:#x}) stack=[{stack_lo:#x},{stack_hi:#x})），退回同步 post"
                        )),
                    }
                }
                None => tlog(format!(
                    "[{pid}] tp: /proc/{pid}/maps 找不到包含 sp={sp:#x} 的可读写栈区间，跳过 x29 链，退回同步 post"
                )),
            }
        } else {
            tlog(format!("[{pid}] tp: 读不到 SpecializeCommon 符号/基址，退回同步 post"));
        }
        crate::monitor::note_inject_seg(crate::monitor::SEG_SPEC, t_spec.elapsed().as_micros() as u64);

        let mut wrapper = TraceeWrapper::new(&tracee)?;
        let t_elf = Instant::now();
        remote_dlopen(&mut wrapper, &config.library)?;
        crate::monitor::note_inject_seg(crate::monitor::SEG_ELF, t_elf.elapsed().as_micros() as u64);
        let library = PathBuf::from(&config.library);
        let library = library.file_name().unwrap().to_str().unwrap().to_string();

        // v0.3.8 P0：普通 App 不再安排 3 秒后的二次 attach。首次注入窗口内
        // （pre 返回后、tracee 还 attach 着）同步读一次 ZLB_TRACE_BUF 就够了；
        // 读到的 module_status.state 与延时路径完全同源。
        let trace_buf_addr = wrapper.find_symbol_addr(&library, "ZLB_TRACE_BUF").ok();
        let trace_len_addr = wrapper.find_symbol_addr(&library, "ZLB_TRACE_LEN").ok();

        // 真实返回地址一次写进 ZLB_BOOT_CFG.return_addr：trampoline 执行完 after 后跳回它。
        let t_boot = Instant::now();
        write_boot_cfg(
            &wrapper,
            &library,
            false,
            is_server,
            uid,
            uid,
            &pkg,
            decided.map(|(_, o)| o).unwrap_or(0),
            va_mask,
        )?;
        crate::monitor::note_inject_seg(crate::monitor::SEG_BOOT, t_boot.elapsed().as_micros() as u64);
        tlog(format!(
            "[{pid}] tp: boot cfg done (uid={uid} pkg={pkg} server={is_server} ret={:#x})",
            decided.map(|(_, o)| o).unwrap_or(0)
        ));

        let mut regs = tracee.regs()?;
        let pkg_addr = tracee.alloc(&mut regs, pkg_c.as_bytes_with_nul())?;
        let data_addr = tracee.alloc(&mut regs, data_c.as_bytes_with_nul())?;
        let seinfo_addr = tracee.alloc(&mut regs, seinfo_c.as_bytes_with_nul())?;
        tracee.set_regs(&regs)?;
        tlog(format!(
            "[{pid}] tp: identity pkg={pkg} seinfo={:?} server={is_server}",
            seinfo
        ));

        let spec_fn = wrapper.find_symbol_addr(&library, "zlb_tp_specialize")?;
        // v0.6.2-114 P0-2 / v0.6.5-139 P0：普通 App 维持 3s 硬超时，system_server 冷开机
        // 单独放宽至 12s；超时/失败路径仍恢复寄存器+detach+SIGCONT。
        let tp_timeout = tp_specialize_timeout(is_server);
        let rc = match wrapper.call_timeout(
            spec_fn,
            args!(
                uid as u64,
                uid as u64,
                pkg_addr as u64,
                data_addr as u64,
                is_server as u64,
                seinfo_addr as u64
            ),
            None,
            tp_timeout,
        ) {
            Ok(rc) => rc,
            Err(err) => {
                let timed_out = err.to_string().contains("timeout");
                tlog(format!(
                    "[{pid}] WARN tp specialize {}: pkg={pkg} server={is_server} timeout_ms={} err={err}; restoring regs and detaching target",
                    if timed_out { "timeout" } else { "failed" },
                    tp_timeout.map(|d| d.as_millis()).unwrap_or(0)
                ));
                return Err(err).with_context(|| format!(
                    "[{pid}] zlb_tp_specialize {} pkg={pkg} server={is_server} timeout_ms={} (regs restored, detaching)",
                    if timed_out { "timeout" } else { "failed" },
                    tp_timeout.map(|d| d.as_millis()).unwrap_or(0)
                ));
            }
        };
        if rc as i32 != 0 {
            bail!("zlb_tp_specialize 返回 {rc:#x}（JNIEnv 不可用），放弃本次注入");
        }
        tlog_debug!("[{pid}] tp: pre done");

        // v0.3.8：首次同步读。必须在 detach 之前、pre 已写完状态之后。
        let t_trace = Instant::now();
        dump_bridge_trace(
            &wrapper,
            &tracee,
            &library,
            trace_buf_addr,
            trace_len_addr,
            Some(uid),
            Some((pkg.as_str(), is_server)),
        );
        crate::monitor::note_inject_seg(crate::monitor::SEG_TRACE, t_trace.elapsed().as_micros() as u64);
        tlog_debug!("[{pid}] tp: trace read once in first injection window");

        let pac = if config.pac != PacMode::None {
            config.pac
        } else {
            spec.map(|(lo, _)| detect_pac_at(&tracee, lo)).unwrap_or(PacMode::None)
        };

        let mut armed = false;
        if let Some((slot, _)) = decided {
            let entry_start = spec.map(|(lo, _)| lo).unwrap_or(0);
            armed = arm_trampoline(&wrapper, &tracee, &library, slot, pac, entry_start)?;
        }

        if !armed {
            // 兜底：FP 链没找到 LR 槽时退回同步 post（不再有"无回退"）。
            let after = wrapper.find_symbol_addr(&library, "zlb_tp_after")?;
            let unload = wrapper.call_timeout(after, args!(), None, tp_timeout)?;
            if unload as i32 == 1
                && !is_server
                && !std::path::Path::new("/dev/.zloader/lsposed/no_self_unload.flag").exists()
            {
                let handle = wrapper.dyn_handle as u64;
                if handle != 0 {
                    if let Ok(dlclose) = wrapper.find_symbol_addr("libdl.so", "dlclose") {
                        wrapper.call_timeout(dlclose, args!(handle), None, tp_timeout)?;
                        tlog(format!("[{pid}] tp: self-unload done (fallback)"));
                    }
                } else if wrapper.dyn_private
                    && wrapper.dyn_private_base != 0
                    && wrapper.dyn_private_len != 0
                {
                    if let Ok(munmap) = wrapper.find_symbol_addr("libc.so", "munmap") {
                        let rc = wrapper.call_timeout(
                            munmap,
                            args!(wrapper.dyn_private_base, wrapper.dyn_private_len),
                            None,
                            tp_timeout,
                        )?;
                        tlog(format!(
                            "[{pid}] tp: self-unload done (private munmap fallback) rc={rc}"
                        ));
                    } else {
                        tlog(format!(
                            "[{pid}] tp: private munmap unavailable, resident (fallback)"
                        ));
                    }
                } else {
                    tlog(format!("[{pid}] tp: no self-unload target, resident (fallback)"));
                }
            } else {
                tlog(format!("[{pid}] tp: resident (after={unload}, fallback)"));
            }
        }

        // v0.3.8：只有 system_server 允许 3 秒后的 poss 窗口二次 attach。
        // 普通 App 的状态已在上面的首次同步读里落盘，绝不再 attach。
        if should_schedule_late_trace(is_server) {
            schedule_late_trace_once(pid, library.clone(), trace_buf_addr, trace_len_addr);
        }
        Ok(())
    })();

    let injected_ok = res.is_ok();
    let _ = tracee.set_regs(&backup);
    if !injected_ok {
        // v0.6.2-114 P0-2：失败/超时路径显式恢复寄存器后立即 detach 并补 SIGCONT，
        // 避免目标停留在 T (stopped)；成功路径仍由下方 umount 后 Tracee::drop detach。
        if let Err(err) = tracee.detach_once(None, false) {
            tlog(format!("[{pid}] WARN detach after injection failure failed: {err}"));
        }
        let _ = kill(Pid::from_raw(pid), Signal::SIGCONT);
    }

    // v0.5.4 R1：严禁在这里先 detach(SIGSTOP) 再卸载。目标此时仍处于
    // TASK_TRACED 暂停态，直接完成 mount namespace 卸载，随后由 Tracee::drop()
    // 的 detach(None) 统一解除 ptrace 并放行；ResumeGuard 只在异常退出时兜底
    // SIGCONT，绝不与 PTRACE_DETACH(SIGSTOP) 形成信号竞态。
    // 计时器故意放在分支外一行：既保留 `if injected_ok {` 与卸载调用的
    // 相邻字面量（打包门禁靠它做回归绊线），也让含入分支的开销算进 umount 段。
    let t_umount = Instant::now();
    if injected_ok {
        maybe_umount_for_uid(pid, uid, is_server, "post_inject");
        crate::monitor::note_inject_seg(
            crate::monitor::SEG_UMOUNT,
            t_umount.elapsed().as_micros() as u64,
        );
    }
    res
}

// ---------------------------------------------------------------------------
// Build 7：只读定位 SpecializeCommon，post 交给栈上 LR → ZLB_TRAMPOLINE
// ---------------------------------------------------------------------------

/// `/proc/<pid>/maps` 里模块首段（offset=0）的起始地址 == 该 ELF 的加载基址。
#[cfg(not(target_arch = "aarch64"))]
pub fn handle_proc_tp(_pid: i32, _uid: u32, _config: &BridgeConfig, _stop_ms: u32) -> Result<()> {
    bail!("handle_proc_tp 仅支持 aarch64")
}

/// 检查 `/proc/<pid>/maps` 文本中是否存在可读映射的动态 `libc.so` / `libc.so.6`。
/// 静态链接二进制或刚 exec 尚未映射 libc 的进程返回 false，避免无效 ptrace attach。
#[cfg(any(target_arch = "aarch64", test))]
fn maps_has_dynamic_libc(maps: &str) -> bool {
    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let _range = match parts.next() { Some(v) => v, None => continue };
        let perms = match parts.next() { Some(v) => v, None => continue };
        if !perms.starts_with('r') {
            continue;
        }
        let path = match parts.nth(3) { Some(v) => v, None => continue };
        if path.ends_with("/libc.so") || path.ends_with("/libc.so.6") {
            return true;
        }
    }
    false
}

#[cfg(any(target_arch = "aarch64", test))]
fn native_proc_has_dynamic_libc(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .map(|txt| maps_has_dynamic_libc(&txt))
        .unwrap_or(false)
}

/// v0.3.2 原生进程注入：eBPF `sched_process_exec` 已经把目标 SIGSTOP，
/// 这里只做 attach + remote_dlopen 主 bridge。ZN 模块加载由 bridge 的
/// `on_dlopen` 自己读 `/dev/.zloader/lsposed/zn_modules.list` 完成。
///
/// 失败路径必须 SIGCONT；成功路径由 `Tracee::drop` detach 后自动恢复。
/// 不触碰 CRASH_COUNT / boot_guard —— 原生目标退出不是 Zygote 崩溃。
#[cfg(target_arch = "aarch64")]
pub fn handle_native_exec(
    pid: i32,
    library: &str,
    library32: &str,
    entries: &[common::zn_manifest::RuntimeZnEntry],
) -> Result<()> {
    // 任何分支（含预检跳过、attach 失败、panic）都由 Drop 放行。
    let _guard = ResumeGuard::new(pid);

    if !native_proc_has_dynamic_libc(pid) {
        crate::monitor::note_native_skip();
        tlog_debug!("[{pid}] native exec skipped: no dynamic libc.so mapped");
        return Ok(());
    }

    let tracee = Tracee::new(pid);
    if let Err(err) = tracee.attach() {
        return Err(err).with_context(|| format!("[{pid}] native attach failed"));
    }
    let result: Result<()> = (|| {
        let mut wrapper = TraceeWrapper::new(&tracee)?;
        let lib = if tracee.arch == Arch::A32 { library32 } else { library };
        if lib.is_empty() {
            bail!("[{pid}] native {} bridge path empty", if tracee.arch == Arch::A32 { "32-bit" } else { "64-bit" });
        }
        tlog(format!(
            "[{pid}] native exec: dlopen {} ({})",
            lib,
            if tracee.arch == Arch::A32 { "A32" } else { "A64" }
        ));
        // v0.6.4-127 P1：载荷目录已收紧为受控隐藏路径（普通 App 无权限）。
        // 对非 root/非 system 的 native 目标（如 keystore2），不能假设目标能按路径
        // 读取 /dev/.zloader/lsposed/zn_modules/*；先在目标进程内创建每条 ZN 模块的
        // memfd 并把 library 改写为 /proc/self/fd/<fd>，通过 pre-init boot_cfg 注入。
        let mut fds: Vec<i32> = Vec::new();
        let run: Result<()> = (|| {
            let mut remote_entries: Vec<common::zn_manifest::RuntimeZnEntry> = Vec::with_capacity(entries.len());
            for entry in entries {
                let bytes = std::fs::read(&entry.library)
                    .with_context(|| format!("[{pid}] native exec 读取 ZN 载荷失败: {}", entry.library))?;
                let fd = remote_memfd_payload(&wrapper, &bytes)
                    .with_context(|| format!("[{pid}] native exec 创建 ZN memfd 失败: {}", entry.module_id))?;
                fds.push(fd);
                let mut e2 = entry.clone();
                e2.library = format!("/proc/self/fd/{fd}");
                remote_entries.push(e2);
            }
            let text = common::zn_manifest::runtime_text_runtime(&remote_entries);
            if text.len() > 4095 {
                bail!("[{pid}] native ZN manifest 长度 {} 超过 4095 字节上限", text.len());
            }
            let preinit = PreInitBootCfg {
                companion_fd: -1,
                want_lsposed: 0,
                mods_set: 2,
                mods_buf: text.into_bytes(),
            };
            remote_dlopen_with_preinit(&mut wrapper, lib, Some(preinit))?;
            Ok(())
        })();
        if !fds.is_empty() {
            if let Ok(libc_base) = wrapper.find_module("libc.so").map(|m| m.1) {
                if let Ok(close_addr) = wrapper.find_symbol_addr("libc.so", "close") {
                    for fd in fds {
                        let _ = wrapper.call_timeout(close_addr, args!(fd as u64), Some(libc_base), Some(std::time::Duration::from_millis(500)));
                    }
                }
            }
        }
        run?;
        tlog(format!("[{pid}] native exec: dlopen ok"));
        Ok(())
    })();
    // Drop 负责 detach；失败时也绝不留 stopped。这里不能 mem::forget。
    result
}
#[cfg(not(target_arch = "aarch64"))]
pub fn handle_native_exec(
    _pid: i32,
    _library: &str,
    _library32: &str,
    _entries: &[common::zn_manifest::RuntimeZnEntry],
) -> Result<()> {
    bail!("handle_native_exec 仅支持 aarch64")
}

/// vega101 W2：进入目标 App 前的 FD 清理计划（纯函数）。
/// stdin/stdout/stderr 与模块显式列入 `exempt_fds` 的 FD 必须保留；
/// 其余内部临时 FD（例如未及时 close 的 memfd）一律列入关闭列表。
/// 生产路径中 companion 控制通道由 after_specialize 封口关闭，memfd 在映射后立即 close。
#[cfg(test)]
pub fn planned_internal_fds_to_close(open_internal: &[i32], exempt_fds: &[i32]) -> Vec<i32> {
    open_internal
        .iter()
        .copied()
        .filter(|fd| *fd > 2 && !exempt_fds.contains(fd))
        .collect()
}

#[cfg(test)]
mod fd_cleanup_tests {
    use super::planned_internal_fds_to_close;

    #[test]
    fn internal_fd_cleanup_skips_std_and_exempt() {
        assert_eq!(planned_internal_fds_to_close(&[0, 1, 2, 7, 9], &[9]), vec![7]);
        assert_eq!(planned_internal_fds_to_close(&[], &[]), Vec::<i32>::new());
        assert_eq!(planned_internal_fds_to_close(&[3, 4], &[3, 4]), Vec::<i32>::new());
    }
}
