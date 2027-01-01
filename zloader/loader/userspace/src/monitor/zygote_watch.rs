
/// vega101 W5：从 `$VARDIR/zygote_blacklist.list` 读取副 Zygote 黑名单。
pub(crate) fn zygote_blacklist_path() -> String {
    format!("{}/{}", state_dir(), common::zygote::ZYGOTE_BLACKLIST_FILE)
}

pub(crate) fn load_zygote_blacklist() -> Vec<String> {
    match std::fs::read_to_string(zygote_blacklist_path()) {
        Ok(t) => common::zygote::parse_zygote_blacklist(&t),
        Err(_) => common::zygote::default_zygote_blacklist(),
    }
}

pub(crate) fn is_zygote_blacklisted_name(name: &[u8]) -> bool {
    let bl = load_zygote_blacklist();
    !bl.is_empty() && common::zygote::is_zygote_blacklisted(name, &bl)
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
    let blacklist = load_zygote_blacklist();

    for entry in std::fs::read_dir("/proc")? {
        let Ok(entry) = entry else { continue };
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };

        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim_end_matches('\n').to_string())
            .unwrap_or_default();
        let comm_bytes = comm.as_bytes();

        // vega101 W5：用户黑名单命中（如 zygote_ocomp/usap64）直接跳过并计数。
        if !blacklist.is_empty() && common::zygote::is_zygote_blacklisted(comm_bytes, &blacklist) {
            NESTED_ZYGOTE_SKIPPED.fetch_add(1, Ordering::Relaxed);
            debug!("skip blacklisted zygote pid={pid} comm={comm:?}");
            continue;
        }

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
        if !blacklist.is_empty() && common::zygote::is_zygote_blacklisted(argv0, &blacklist) {
            NESTED_ZYGOTE_SKIPPED.fetch_add(1, Ordering::Relaxed);
            debug!("skip blacklisted zygote argv0 pid={pid} argv0={argv0:?}");
            continue;
        }
        let comm_is_main = comm == "zygote64" || comm == "zygote" || comm == "zygote_ocomp"
            || (comm == "main" && (argv0 == b"zygote64" || argv0 == b"zygote" || argv0 == b"zygote_ocomp"));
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
