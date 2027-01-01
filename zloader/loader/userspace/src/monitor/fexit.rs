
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

/// v0.6.4-121：事件驱动 debugfs 传播组巡检（替代 15s 周期 sleep）。
/// 仅在 zygote 启动、App 注入、NativeExec 与热重载事件到达时执行；
/// 空闲待机零唤醒，`isolate_nonstd_debugfs_propagation` 内部无 shared 目标时
/// 不 fork、不写日志。
pub(crate) fn isolate_debugfs_on_event(reason: &str) -> (usize, usize) {
    let (isolated, namespaces) = crate::umount::isolate_nonstd_debugfs_propagation();
    if isolated > 0 || namespaces > 0 {
        crate::loader::tlog(format!(
            "[debugfs-private] event={reason} isolated={isolated} namespaces={namespaces}"
        ));
        crate::monitor::push_runtime_event(
            "debugfs",
            0,
            0,
            "",
            &format!("isolated={isolated} namespaces={namespaces} reason={reason}"),
        );
    }
    (isolated, namespaces)
}


/// v0.6.5-139 P0：熔断解除统一复位本地 `CircuitBreaker` 状态机与磁盘标记。
///
/// 冷却窗口到点由 `try_close_after_cooldown` 复位；手动删除 `circuit_open.state`
/// 时 `cooled == false`，必须显式 `circuit.reset()`，否则内存 `circuit.is_open()`
/// 恒为 true，后续事件循环会持续走熔断分支并无限刷屏解除日志。
/// 返回 `Some(cooled)` 表示本次执行了解除；`None` 表示未触发。
fn reset_open_circuit_if_needed(
    circuit: &mut CircuitBreaker,
    circuit_state_path: &std::path::Path,
    now: Instant,
) -> Option<bool> {
    if !circuit.is_open() {
        return None;
    }
    let cooled = circuit.try_close_after_cooldown(now);
    let state_removed = !circuit_state_path.exists();
    if cooled || state_removed {
        if cooled {
            let _ = std::fs::remove_file(circuit_state_path);
        }
        circuit.reset();
        Some(cooled)
    } else {
        None
    }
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
    init_global_policy();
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
        || std::path::Path::new("/dev/.zloader/lsposed/force_uprobe.flag").exists()
        || std::env::var("ZLOADER_FORCE_UPROBE").ok().as_deref() == Some("1");
    let use_uprobe = force_uprobe
        || std::path::Path::new(&format!("{}/use_uprobe.flag", state_dir())).exists()
        || std::path::Path::new("/dev/.zloader/lsposed/use_uprobe.flag").exists();
    // v0.4.6：显式跳过 fexit/kretprobe 两级，直接从 tracepoint 档开始尝试。
    let use_tracepoint =
        std::path::Path::new(&format!("{}/use_tracepoint.flag", state_dir())).exists()
        || std::path::Path::new("/dev/.zloader/lsposed/use_tracepoint.flag").exists()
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
        "/dev/.zloader/lsposed/liblsposed_loader32.so".to_string()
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
    
    // v0.5.9：默认直接调用内置 filter，不再为每个守护进程 dlopen 一份
    // 自带 SQLite 的 .so；显式 `--filter <so>` 的兼容路径保留。
    let check_process = if let Some(filter) = filter {
        unsafe {
            let library = Box::new(Library::new(filter)?);
            let library = Box::leak(library);  // Fixme: don't leak memory
            let func: Symbol<extern "C" fn(libc::uid_t, *const c_char, *const c_char) -> bool> = library.get(b"check_process")?;
            Some(crate::loader::FilterFn::Dynamic(func))
        }
    } else {
        Some(crate::loader::FilterFn::Builtin(crate::filter::check_process))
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
        if let Some(cooled) = reset_open_circuit_if_needed(
            &mut circuit,
            std::path::Path::new(&circuit_state_path),
            Instant::now(),
        ) {
            CIRCUIT_OPEN.store(false, Ordering::Relaxed);
            CRASH_COUNT.store(0, Ordering::Relaxed);
            set_lifecycle(LIFECYCLE_ACTIVE);
            publish_runtime_state();
            if cooled {
                crate::loader::tlog(
                    "[circuit] 冷却窗口已到点，自动复位，恢复注入".to_string()
                );
                crate::monitor::push_runtime_event("circuit", 0, 0, "", "cooldown_reset");
            } else {
                crate::loader::tlog("[circuit] 状态文件已删除，熔断解除，恢复注入".to_string());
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
                isolate_debugfs_on_event("soft_reload");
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
                    // vega101 W5：动态启动的副 Zygote 也受 blacklist 约束。
                    let comm = std::fs::read(format!("/proc/{pid}/comm")).unwrap_or_default();
                    let blacklisted = is_zygote_blacklisted_name(&comm);
                    // v0.5.3 R2：eBPF 已校验 tid==tgid==event.pid；用户态再用
                    // PPid/Uid/Tgid 三条件复核，挡住 AppZygote/WebViewZygote 与仿冒者。
                    if !is_main_zygote_pid(pid) || blacklisted {
                        remove_zygote_pid_from_map(pid);
                        main_zygote_pids.remove(&pid);
                        note_nested_zygote_skip();
                        debug!("zygote start rejected (not main zygote): {pid}");
                        crate::loader::tlog(format!(
                            "[zygote-event] rejected non-main zygote pid={pid}; removed from ZYGOTE_PID"
                        ));
                    } else {
                        main_zygote_pids.insert(pid);
                        isolate_debugfs_on_event("zygote_started");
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
                                crate::monitor::push_runtime_event(
                                    "circuit", pid, 0, "zygote", &format!("open crashes={crashes}"),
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
                        isolate_debugfs_on_event("require_inject");
                        let permits = inject_permits();
                        let ev_uid = crate::monitor::proc_uid_for_event(pid);
                        crate::monitor::push_runtime_event("inject", pid, ev_uid, "", "require_inject");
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
                        isolate_debugfs_on_event("require_inject_tp");
                        crate::monitor::push_runtime_event(
                            "inject", pid, uid as u32, "", "require_inject_tp",
                        );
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
                    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();
                    let cmdline0 = std::fs::read(format!("/proc/{pid}/cmdline"))
                        .ok()
                        .and_then(|raw| {
                            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                            let s = String::from_utf8_lossy(&raw[..end]).trim().to_string();
                            (!s.is_empty()).then_some(s)
                        })
                        .unwrap_or_default();
                    let matched_entries = find_staged_zn_entries(&exe, &comm, &cmdline0, None);
                    if matched_entries.is_empty() {
                        // eBPF 按 comm hash 触发，路径/同名 basename 可能更宽；
                        // 用户态必须二次精确校验，不匹配立即放行。
                        let _ = kill(Pid::from_raw(pid), Signal::SIGCONT);
                        crate::loader::tlog(format!(
                            "[{pid}] native exec: no manifest match exe={exe:?}, SIGCONT"
                        ));
                    } else if circuit.is_open() {
                        let _ = kill(Pid::from_raw(pid), Signal::SIGCONT);
                        crate::loader::tlog(format!(
                            "[{pid}] native exec: circuit open, skip + SIGCONT ({})",
                            matched_entries.first().map(|e| e.module_id.as_str()).unwrap_or("?")
                        ));
                    } else if !begin_inflight(pid) {
                        crate::loader::tlog(format!("[{pid}] duplicate native inject event, skip"));
                    } else {
                        isolate_debugfs_on_event("native_exec");
                        let ev_uid = crate::monitor::proc_uid_for_event(pid);
                        let mid = matched_entries.first().map(|e| e.module_id.clone()).unwrap_or_default();
                        crate::monitor::push_runtime_event(
                            "inject", pid, ev_uid, &comm, &format!("native_exec module={mid}"),
                        );
                        let bridge = bridge.to_string();
                        let bridge32 = bridge_32.clone();
                        let entries = matched_entries;
                        let permits = inject_permits();
                        task::spawn(async move {
                            let _permit = permits.acquire_owned().await;
                            let _dedup = InFlightGuard::new(pid);
                            if let Err(err) = loader::handle_native_exec(pid, &bridge, &bridge32, &entries) {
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
                    } else if !should_umount_uid(uid)
                        && !common::zygote::is_isolated_app(uid as u32)
                    {
                        crate::loader::tlog(format!(
                            "[{pid}] umount skipped: mode/uid disallows (uid={uid}), SIGCONT"
                        ));
                        if let Err(err) = kill(Pid::from_raw(pid), Signal::SIGCONT) {
                            warn!("[{pid}] umount skip SIGCONT failed: {err}");
                        }
                    } else {
                        // v0.6.4-123：RequireUmount 路径同样联动 debugfs/tracefs 传播组
                        // 私有化，覆盖 Scene 在开机后动态挂载的 shared /dev/* 场景，
                        // 无目标时函数内部微秒级返回，不 fork、不写日志。
                        isolate_debugfs_on_event("require_umount");
                        // v0.6.3：isolated_app (99000..99999) / app_zygote 走仅
                        // 非标 debugfs 的专用清理，不参与普通 App 模块卸载。
                        let debugfs_only = !should_umount_uid(uid)
                            && common::zygote::is_isolated_app(uid as u32);
                        // v0.4.8：卸载可能耗时数百毫秒，绝不能在主 eBPF 事件循环里 await。
                        // 与 RequireInjectTp / NativeExec 一致，先 spawn 异步任务，任务内再
                        // spawn_blocking 执行 fork+setns+umount；结束前无条件 SIGCONT。
                        let permits = umount_permits();
                        task::spawn(async move {
                            let _permit = permits.acquire_owned().await;
                            let result = task::spawn_blocking(move || {
                                if debugfs_only {
                                    crate::umount::umount_nonstd_debugfs_for_process(pid, uid as u32)
                                } else {
                                    crate::umount::umount_process_mounts(pid, uid as u32)
                                }
                            }).await;
                            match result {
                                Ok(Ok(report)) => {
                                    let outcome = report.outcome;
                                    let checked = !debugfs_only && matches!(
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
                                    let debugfs_hits = report.nonstd_debugfs_hits;
                                    if debugfs_hits > 0 {
                                        note_nonstd_debugfs_umount_hits(debugfs_hits);
                                        crate::monitor::push_runtime_event(
                                            "debugfs",
                                            pid,
                                            uid as u32,
                                            "",
                                            &format!(
                                                "hits={debugfs_hits} path=require_umount outcome={outcome:?}"
                                            ),
                                        );
                                    }
                                    if checked || ok > 0 || debugfs_hits > 0 {
                                        // Custom 立即刷；Global 2s 合并，避免后台写风暴。
                                        publish_runtime_state_for_umount();
                                    }
                                    crate::loader::tlog(format!(
                                        "[{pid}] umount uid={uid} outcome={outcome:?} worker={} elapsed_us={} nonstd_debugfs_hits={}",
                                        report.worker.label(), report.elapsed_us, debugfs_hits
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
