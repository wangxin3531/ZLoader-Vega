
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct SelfUnloadFields {
    self_handle: u64,
    dlclose_addr: u64,
    self_base: u64,
    self_len: u64,
    munmap_addr: u64,
}

/// 统一决定写入 ZlbBootCfg 的自卸载字段。
///
/// 铁律：`is_server == true` 时五项全部归零，哪怕当前是私有映射或有 dlopen 句柄。
fn self_unload_fields(
    is_server: bool,
    dyn_handle: u64,
    dlclose_addr: u64,
    dyn_private: bool,
    private_base: u64,
    private_len: u64,
    munmap_addr: u64,
) -> SelfUnloadFields {
    if is_server {
        return SelfUnloadFields::default();
    }
    if dyn_handle != 0 {
        return SelfUnloadFields {
            self_handle: dyn_handle,
            dlclose_addr,
            ..SelfUnloadFields::default()
        };
    }
    if dyn_private {
        return SelfUnloadFields {
            self_base: private_base,
            self_len: private_len,
            munmap_addr,
            ..SelfUnloadFields::default()
        };
    }
    SelfUnloadFields::default()
}

fn mem_write_once(pid: i32, addr: usize, data: &[u8]) -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(format!("/proc/{pid}/mem"))
        .with_context(|| format!("打开 /proc/{pid}/mem 失败"))?;
    f.seek(SeekFrom::Start(addr as u64))?;
    f.write_all(data)?;
    Ok(())
}

/// v0.2.0（任务 2.1）：boot 配置**单批写入**。
///
/// 过去每次注入要按符号逐字段 poke 5~6 次（句柄、dlclose、返回地址、want、
/// 模块白名单、companion fd），任何一次失败都只影响一个字段、且顺序有隐含依赖。
/// 现在载荷导出唯一的 `#[repr(C)] ZLB_BOOT_CFG`，这里按固定偏移拼一份完整字节，
/// 一次 `process_vm_writev` 落盘；syscall 被拒时回退一次 `/proc/<pid>/mem` 顺序写。
/// 找不到该符号（旧载荷）才退回 legacy 逐字段路径。
///
/// v0.3.0 起 `pkg` 参与模块作用域过滤：每个目标进程只拿到自己命中的模块清单，
/// 不再把整份 `enabled_modules.list` 盲目塞进所有注入进程。
fn write_boot_cfg(
    wrapper: &TraceeWrapper,
    library: &str,
    is_32: bool,
    is_server: bool,
    target_uid: u32,
    target_gid: u32,
    pkg: &str,
    return_addr: usize,
    va_mask: usize,
) -> Result<()> {
    let tracee = wrapper.tracee;
    // v0.6.5-139：按进程实际 VA 位宽剥离 PAC 签名高位（39/40/42/48 位），
    // trampoline 的 ret/br 不做认证，39 位 VA 机型上固定 LOW48 会残留 bit39..47。
    let clean_return = strip_pac_high_bits_for_map_check(return_addr, va_mask);
    if clean_return != return_addr {
        tlog(format!(
            "[{}] PAC strip: return_addr {:#x} -> {:#x}",
            tracee.pid, return_addr, clean_return
        ));
    }

    let sym = match wrapper.find_symbol_addr(library, "ZLB_BOOT_CFG") {
        Ok(v) => v,
        Err(err) => {
            tlog(format!(
                "[{}] ZLB_BOOT_CFG 不可用（{err}），回退 legacy 逐字段写入",
                tracee.pid
            ));
            // legacy：老载荷只导出 ZLB_RETURN_ADDRESS / ZLB_WANT_LSPOSED 等裸符号
            if let Ok(ret_slot) = wrapper.find_symbol_addr(library, "ZLB_RETURN_ADDRESS") {
                let _ = if is_32 {
                    tracee.poke32(ret_slot, clean_return as u32)
                } else {
                    tracee.poke(ret_slot, clean_return as u64)
                };
            }
            inject_bridge_runtime_config(wrapper, library, is_server, target_uid, target_gid, is_32, pkg);
            return Ok(());
        }
    };

    // v0.3.0：新布局把 companion_fd 从 32 后移到 56，并新增 24 字节。若目标进程里
    // 还驻留着上一版本（ZlbBootCfg.version == 1）的 bridge，绝不能按 v2 偏移写：
    // 那会把旧 companion_fd 覆盖成 self_base 的低 32 位。检测到 v1 时走 legacy
    // 逐字段路径，保持旧库常驻，等下次重启换上新库。
    let cfg_addr = untag(sym);
    if tracee.peek32(cfg_addr + 4).map(|v| v == 1).unwrap_or(false) {
        tlog(format!(
            "[{}] target bridge is ZlbBootCfg v1; use legacy layout (no v2 self-unload fields)",
            tracee.pid
        ));
        if let Ok(ret_slot) = wrapper.find_symbol_addr(library, "ZLB_RETURN_ADDRESS") {
            let _ = if is_32 {
                tracee.poke32(ret_slot, clean_return as u32)
            } else {
                tracee.poke(ret_slot, clean_return as u64)
            };
        }
        inject_bridge_runtime_config(wrapper, library, is_server, target_uid, target_gid, is_32, pkg);
        return Ok(());
    }

    let dlclose_lookup = if !is_server && wrapper.dyn_handle != 0 {
        wrapper
            .find_symbol_addr("libdl.so", "dlclose")
            .map(|a| a as u64)
            .unwrap_or(0)
    } else {
        0
    };
    // 私有 elf_loader 路径没有 dlopen 句柄，只能通过 libc.so!munmap 回收整段映射。
    // 找不到 munmap 时写 0，bridge 的安全常驻分支会接住，绝不因缺符号崩溃。
    let munmap_lookup = if !is_server
        && wrapper.dyn_private
        && wrapper.dyn_handle == 0
        && wrapper.dyn_private_base != 0
        && wrapper.dyn_private_len != 0
    {
        wrapper
            .find_symbol_addr("libc.so", "munmap")
            .map(|a| a as u64)
            .unwrap_or(0)
    } else {
        0
    };
    let unload = self_unload_fields(
        is_server,
        wrapper.dyn_handle,
        dlclose_lookup,
        wrapper.dyn_private,
        wrapper.dyn_private_base,
        wrapper.dyn_private_len,
        munmap_lookup,
    );

    let want: i32 = if is_server || crate::monitor::is_lsposed_uid(target_uid as i32) { 1 } else { 0 };

    let filtered = filter_modules_for_process_cached(pkg, target_uid, is_server);
    let mods_count = non_comment_lines(&filtered);
    let mods_summary = module_ids_summary(&filtered);
    let mut mods = filtered.into_bytes();
    if mods.len() > 4095 {
        mods.truncate(4095); // 留 1 字节给结构体自带的 NUL 尾部
    }
    let mods_len = mods.len() as u32;

    let mut companion_fd: i32 = -1;
    if !std::path::Path::new("/dev/.zloader/lsposed/legacy_sock.flag").exists() {
        match setup_companion_channel(wrapper, target_uid, target_gid) {
            Ok(fd) => {
                companion_fd = fd as i32;
                tlog_debug!("[{}] companion socketpair ready: fd={fd}", tracee.pid);
            }
            Err(err) => {
                tlog(format!("[{}] companion socketpair setup failed (fallback): {err:#}", tracee.pid));
            }
        }
    }

    let mut bytes = [0u8; BOOT_CFG_SIZE];
    bytes[BOOT_CFG_OFF_MAGIC..BOOT_CFG_OFF_MAGIC + 4].copy_from_slice(&BOOT_CFG_MAGIC.to_le_bytes());
    bytes[BOOT_CFG_OFF_VERSION..BOOT_CFG_OFF_VERSION + 4].copy_from_slice(&BOOT_CFG_VERSION.to_le_bytes());
    bytes[BOOT_CFG_OFF_RETURN_ADDR..BOOT_CFG_OFF_RETURN_ADDR + 8].copy_from_slice(&(clean_return as u64).to_le_bytes());
    bytes[BOOT_CFG_OFF_SELF_HANDLE..BOOT_CFG_OFF_SELF_HANDLE + 8]
        .copy_from_slice(&unload.self_handle.to_le_bytes());
    bytes[BOOT_CFG_OFF_DLCLOSE_ADDR..BOOT_CFG_OFF_DLCLOSE_ADDR + 8]
        .copy_from_slice(&unload.dlclose_addr.to_le_bytes());
    bytes[BOOT_CFG_OFF_SELF_BASE..BOOT_CFG_OFF_SELF_BASE + 8]
        .copy_from_slice(&unload.self_base.to_le_bytes());
    bytes[BOOT_CFG_OFF_SELF_LEN..BOOT_CFG_OFF_SELF_LEN + 8]
        .copy_from_slice(&unload.self_len.to_le_bytes());
    bytes[BOOT_CFG_OFF_MUNMAP_ADDR..BOOT_CFG_OFF_MUNMAP_ADDR + 8]
        .copy_from_slice(&unload.munmap_addr.to_le_bytes());
    bytes[BOOT_CFG_OFF_COMPANION_FD..BOOT_CFG_OFF_COMPANION_FD + 4].copy_from_slice(&companion_fd.to_le_bytes());
    bytes[BOOT_CFG_OFF_WANT_LSPOSED..BOOT_CFG_OFF_WANT_LSPOSED + 4].copy_from_slice(&want.to_le_bytes());
    bytes[BOOT_CFG_OFF_MODS_SET..BOOT_CFG_OFF_MODS_SET + 4].copy_from_slice(&1i32.to_le_bytes()); // enabled_mods_set
    bytes[BOOT_CFG_OFF_MODS_LEN..BOOT_CFG_OFF_MODS_LEN + 4].copy_from_slice(&mods_len.to_le_bytes());
    bytes[BOOT_CFG_OFF_MODS_BUF..BOOT_CFG_OFF_MODS_BUF + mods.len()].copy_from_slice(&mods);

    let base = untag(sym);
    let local = [IoSlice::new(&bytes)];
    let remote = [RemoteIoVec { base, len: BOOT_CFG_SIZE }];
    match process_vm_writev(tracee.pid, &local, &remote) {
        Ok(n) if n >= BOOT_CFG_SIZE => {
            tlog(format!(
                "[{}] boot cfg written: 1 batch, {BOOT_CFG_SIZE} B @ {base:#x} (want={want} fd={companion_fd} mods_bytes={mods_len} modules={mods_count} mods={mods_summary} pkg={pkg} self_handle={:#x} self_base={:#x} self_len={:#x} munmap={:#x})",
                tracee.pid,
                unload.self_handle,
                unload.self_base,
                unload.self_len,
                unload.munmap_addr
            ));
            Ok(())
        }
        other => {
            tlog(format!(
                "[{}] process_vm_writev 单批写失败（{other:?}），回退 /proc/<pid>/mem",
                tracee.pid
            ));
            mem_write_once(tracee.pid.as_raw(), base, &bytes)?;
            tlog(format!(
                "[{}] boot cfg written: /proc/mem fallback @ {base:#x} (want={want} fd={companion_fd} mods_bytes={mods_len} modules={mods_count} mods={mods_summary} pkg={pkg})",
                tracee.pid
            ));
            Ok(())
        }
    }
}

/// AppVis 6.8 检测面覆盖：maps 审计不得出现 ZLoader/LSPosed/载荷路径或空名载荷 memfd。
/// ART 自身的 `/memfd:jit-cache (deleted)` 属于正常 JIT 映射，不在命中范围。
fn maps_path_leaks(maps: &str) -> Vec<&str> {
    maps.lines()
        .filter(|l| {
            l.contains("/dev/.zloader/lsposed/")
                || l.contains("/data/adb/zloader-vector/")
                || l.contains("/memfd: (deleted)")
                || l.contains("liblsposed_loader.so")
                || l.contains("/liblsposed.so")
                || l.contains("/anon.so")
                || l.contains("zloader")
        })
        .take(5)
        .collect()
}

/// v0.1-beta10：把自卸载句柄、分流标志、已启用模块白名单与匿名 companion fd 一次写入桥接库内存。
fn inject_bridge_runtime_config(
    wrapper: &TraceeWrapper,
    library: &str,
    is_server: bool,
    target_uid: u32,
    target_gid: u32,
    is_32: bool,
    pkg: &str,
) {
    let tracee = wrapper.tracee;

    // 1) 自卸载所需句柄与 dlclose 地址。system_server 永不写自卸载字段。
    if !is_server && wrapper.dyn_handle != 0 {
        if let Ok(sym) = wrapper.find_symbol_addr(library, "ZLB_SELF_HANDLE") {
            let _ = if is_32 {
                tracee.poke32(sym, wrapper.dyn_handle as u32)
            } else {
                tracee.poke(sym, wrapper.dyn_handle)
            };
        }
        if let (Ok(sym), Ok(dlclose_addr)) = (
            wrapper.find_symbol_addr(library, "ZLB_DLCLOSE_ADDR"),
            wrapper.find_symbol_addr("libdl.so", "dlclose"),
        ) {
            let _ = if is_32 {
                tracee.poke32(sym, dlclose_addr as u32)
            } else {
                tracee.poke(sym, dlclose_addr as u64)
            };
        }
    }

    // 2) 是否加载主载荷（Vector-ZD / LSPosed）
    let want: i32 = if is_server || crate::monitor::is_lsposed_uid(target_uid as i32) {
        1
    } else {
        0
    };
    if let Ok(sym) = wrapper.find_symbol_addr(library, "ZLB_WANT_LSPOSED") {
        let _ = tracee.poke32(sym, want as u32);
    }

    // 3) 已启用第三方模块列表（从 root 专属目录读入，直接写入目标进程静态缓冲）
    if let (Ok(buf_sym), Ok(set_sym)) = (
        wrapper.find_symbol_addr(library, "ZLB_ENABLED_MODS_BUF"),
        wrapper.find_symbol_addr(library, "ZLB_ENABLED_MODS_SET"),
    ) {
        let filtered = filter_modules_for_process_cached(pkg, target_uid, is_server);
        let mods_count = non_comment_lines(&filtered);
        let mods_summary = module_ids_summary(&filtered);
        let mut bytes = filtered.into_bytes();
        if bytes.len() >= 4095 {
            bytes.truncate(4095);
        }
        tlog(format!(
            "[{}] legacy boot cfg modules={mods_count} mods={mods_summary} pkg={pkg}",
            tracee.pid
        ));
        bytes.push(0);
        let local_iov = IoSlice::new(&bytes);
        let remote_iov = RemoteIoVec { base: untag(buf_sym), len: bytes.len() };
        if process_vm_writev(tracee.pid, &[local_iov], &[remote_iov]).is_ok() {
            let _ = tracee.poke32(set_sym, 1);
        }
    }

    // 4) 匿名 socketpair companion 控制通道（除非显式开启 legacy_sock.flag）
    if !std::path::Path::new("/dev/.zloader/lsposed/legacy_sock.flag").exists() {
        if let Ok(fd_sym) = wrapper.find_symbol_addr(library, "ZLB_COMPANION_FD") {
            match setup_companion_channel(wrapper, target_uid, target_gid) {
                Ok(fd) => {
                    let _ = tracee.poke32(fd_sym, fd as u32);
                    tlog_debug!("[{}] companion socketpair ready: fd={fd}", tracee.pid);
                }
                Err(err) => {
                    tlog(format!("[{}] companion socketpair setup failed (fallback): {err:#}", tracee.pid));
                }
            }
        }
    }
}

fn load_bridge(
    tracee: &Tracee,
    config: &BridgeConfig,
    pkg: &str,
    // 目前只用于 trace 标签的语义对齐；保留参数是为了让 32/64 位两条
    // 调用点与 `dump_bridge_trace` 的身份口径保持同源。
    _is_server: bool,
) -> Result<()> {
    let mut regs = tracee.regs()?;

    // **不要**把 pc/sp 复位到函数入口。
    //
    // uprobe 现在是全局挂的，函数入口那个地址上永远有一个断点。
    // 一旦把 pc 改回入口再恢复执行，就会立刻二次命中同一个断点，
    // 内核的 XOL 单步状态被打乱，进程在 SpecializeCommon+0 直接崩
    // （实测 tombstone：#00 SpecializeCommon+0，#01 我们的 trampoline）。
    //
    // 正确做法：让它从被停住的那条指令继续（内核保证停止点一定在指令边界上），
    // 我们只改 LR —— 这样 SpecializeCommon 返回时会落到 trampoline，
    // trampoline 再跳回真正的调用者返回地址。
    //
    // entry_pc / entry_sp 仍然有用：entry_sp 用来算第 9 个及以后的栈参数
    // （注入器自己的 sp 已经漂移了），entry_pc 只用于日志。
    debug!(
        "[{}] entry_pc={:#x} entry_sp={:#x}",
        tracee.pid, config.entry_pc, config.entry_sp
    );

    tracee.set_regs(&regs)?;

    // check process
    let mut wrapper = TraceeWrapper::new(tracee)?;
    
    unmap_uprobes(&wrapper)?;

    // retrieve args
    let mut args = Vec::new();

    for i in 0 .. config.args_count {
        args.push(tracee.arg(config.entry_sp, &regs, i)?);
    }
    
    // 判定 system_server：直接用 specialize 参数，不依赖 /proc/<pid>/cmdline
    // （loader 读别人的 cmdline 可能被 SELinux 挡，su shell 能读不代表 loader 能读）
    let specialize = SpecializeArgs::from(args.as_ptr() as *mut u64);
    let is_server = specialize.is_system_server();
    tlog_debug!("[{}] is_server={}", tracee.pid, is_server);

    // uprobe 路径同样拦截 child zygote：app_zygote 可能停在普通宿主 App UID，
    // 且 tracepoint 路径的 Groups 空指纹不适用于这里，直接读 SpecializeArgs 的
    // is_child_zygote 槽位；命中后只计数并干净返回，不改寄存器、不 dlopen。
    if specialize.is_child_zygote() {
        crate::monitor::note_nested_zygote_skip();
        let zygote_uid = args.get(1).copied().unwrap_or(0) as u32;
        // v0.6.3：app_zygote 跳过注入，但清理其私有 mount namespace 中的
        // 非标 /dev/** debugfs 挂载点（仅在当前卸载模式允许时）。
        if crate::monitor::should_cleanup_nonstd_debugfs_uid(zygote_uid as i32) {
        match crate::umount::umount_nonstd_debugfs_for_process(tracee.pid.as_raw(), zygote_uid) {
            Ok(report) => {
                let hits = report.nonstd_debugfs_hits;
                if hits > 0 {
                    crate::monitor::note_nonstd_debugfs_umount_hits(hits);
                    crate::monitor::push_runtime_event(
                        "debugfs",
                        tracee.pid.as_raw(),
                        zygote_uid,
                        "",
                        &format!("hits={hits} path=child_zygote"),
                    );
                    crate::monitor::publish_runtime_state_for_umount();
                }
                tlog_debug!(
                    "[{}] child_zygote nonstd debugfs cleanup uid={} outcome={:?} hits={} nonstd_debugfs_hits={}",
                    tracee.pid, zygote_uid, report.outcome, hits, hits
                );
            }
            Err(err) => {
                tlog(format!(
                    "[{}] child_zygote nonstd debugfs cleanup failed uid={}: {err:#}",
                    tracee.pid, zygote_uid
                ));
            }
        }
        }
        tlog(format!(
            "[{}] skip child_zygote (uprobe): pid={} uid={} comm={:?}",
            tracee.pid,
            tracee.pid.as_raw(),
            args.get(1).copied().unwrap_or(0),
            String::from_utf8_lossy(&proc_comm(tracee.pid.as_raw()))
        ));
        return Ok(());
    }

    if !check_process(&wrapper, &args, config.filter_fn.as_ref())? {
        tlog_debug!("[{}] filtered out", tracee.pid);
        debug!("[{}] skipped.", tracee.pid);
        return Ok(())
    }
    
    tracee.set_regs(&regs)?;

    let args_data = unsafe {
        std::slice::from_raw_parts(args.as_ptr() as *const u8, args.len() * 8)
    };

    // do inject
    tlog(format!("[{}] injecting, entry_pc={:#x}", tracee.pid, config.entry_pc));
    debug!("[{}] injecting...", tracee.pid);

    remote_dlopen(&mut wrapper, &config.library)?;
    tlog_debug!("[{}] dlopen ok", tracee.pid);

    let library = PathBuf::from(&config.library);
    let library = library.file_name().unwrap().to_str().unwrap();

    let callback_before = wrapper.find_symbol_addr(library, "ZLB_CALLBACK_PRE")?;
    let callback_before = tracee.peek(callback_before)? as usize;

    tlog_debug!("[{}] symbols ok: cb={:#x}", tracee.pid, callback_before);
    let trampoline = wrapper.find_symbol_addr(library, "ZLB_TRAMPOLINE")?;
    let trampoline = tracee.peek(trampoline)? as usize;

    // v0.2.0：boot 配置（返回地址/句柄/want/模块清单/companion fd）一次写入
    let target_uid = args.get(1).copied().unwrap_or(0) as u32;
    let target_gid = args.get(2).copied().unwrap_or(0) as u32;
    let boot_pkg = boot_cfg_pkg(target_uid, is_server);
    let boot_maps = std::fs::read_to_string(format!("/proc/{}/maps", tracee.pid)).unwrap_or_default();
    let (boot_va_mask, _) = infer_pac_va_mask_from_maps(&boot_maps);
    write_boot_cfg(&wrapper, library, false, is_server, target_uid, target_gid, &boot_pkg, config.return_addr, boot_va_mask)?;

    // call pre specialize hook
    // 用 call_ex 拿到参数副本在目标进程里的远程地址：模块在 pre{App,Server}Specialize
    // 里对参数的赋值（Zygisk 语义：结构体成员是引用，赋值即改真实参数）全部落在
    // 那份副本上，回调返回后必须把它读回真实槽位，否则改动被下面的 "update args" 覆盖。
    let (_, args_remote) = wrapper.call_ex(callback_before, args!(args_data, args.len()), None)?;
    tlog_debug!("[{}] pre-specialize callback done", tracee.pid);

    // ---- 参数写回（Zygisk 语义）----
    // 实机事故：Vector 的寄生管理器（uid=2000 + 进程名=管理器包名）在 preAppSpecialize
    // 里把 nice_name 改回 com.android.shell、并换成带 INET 组的新 gids 数组
    // （Vector zygisk/src/main/cpp/module.cpp:277-278）。改动落进副本后被丢弃，
    // SpecializeCommon 仍拿管理器包名去 selinux_android_setcontext → JNI FatalError → 黑屏。
    // 这里只回写 Zygisk 结构体里暴露过的槽位，且仅当副本确实变了；普通进程副本不变，零影响。
    let mut merged = args.clone();
    if let Some(remote) = args_remote {
        let mut changed: Vec<String> = Vec::new();
        for &i in &exposed_arg_indices(args.len()) {
            let now = tracee.peek(remote + 8 * i)?;
            if now != args[i] {
                changed.push(format!("[{i}] {:#x} -> {:#x}", args[i], now));
                merged[i] = now;
            }
        }
        if !changed.is_empty() {
            tlog(format!(
                "[{}] args write-back: module modified {} slot(s): {}",
                tracee.pid, changed.len(), changed.join(", ")
            ));
        }
    }

    // 关键验证：bridge 的 on_dlopen 会去 dlopen Vector 的 liblsposed.so。
    // 如果目标进程的 maps 里有它，说明 on_dlopen 成功；没有就是那一步失败了。
    // 这条是从 loader 侧（root）看的，不依赖目标进程的日志能不能写出去。
    // v0.2.2：私有装载成功后 maps 里不应出现 `/memfd: (deleted)`；
    // 任何 `/dev/.zloader/lsposed/` 或 `/data/adb/zloader-vector/` 的残留都是回归信号。
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", tracee.pid))
        .unwrap_or_default();
    let leaked = maps_path_leaks(&maps);
    // v0.2.2：不再用 memfd maps 计数判断装载结果，改看私有模块表状态与回调符号握手。
    let private_state = wrapper.dyn_private;
    let handshake = wrapper.private_syms.contains_key("ZLB_TRAMPOLINE")
        && wrapper.private_syms.contains_key("ZLB_CALLBACK_PRE");
    let _ = (&leaked, &private_state, &handshake);
    tlog_debug!(
        "[{}] maps: private_loader={private_state} handshake={handshake} leaked={leaked:?}",
        tracee.pid
    );

    // 读 bridge 的 trace 缓冲区（bridge 自己写不出去，由 root 侧读出来落盘）
    dump_bridge_trace(
        &wrapper,
        tracee,
        library,
        None,
        None,
        Some(target_uid),
        Some((pkg, is_server)),
    );

    // skip return address (*)
    if cfg!(target_arch = "x86_64") {
        regs.set_sp(regs.sp() + 0x8);
    }

    // update args（用 merged：原始参数 + 模块在 pre 阶段改过的槽位）
    for (i, arg) in merged.iter().enumerate() {
        tracee.set_arg(config.entry_sp, &mut regs, i, *arg)?;
    }

    // (*) restore sp
    if cfg!(target_arch = "x86_64") {
        regs.set_sp(regs.sp() - 0x8);
    }

    // call SpecializeCommon
    debug!("[{}] resuming to SpecializeCommon...", tracee.pid);
    // 双保险：寄存器 x30 + 栈上那个已被 prologue 存进去的槽
    let original_lr = regs.lr();

    // v1.0.5：PAC 模式下必须写**在目标进程内签名过**的 trampoline。
    // APIA/APIB 是 per-process 密钥，loader 自己算不出来，只能远程调用
    // ZLB_SIGN_LR_A/B 让目标进程用它的密钥签。
    match sign_lr(&wrapper, library, trampoline, config.pac, config.entry_sp) {
        Some(target_lr) => {
            patch_stack_lr(tracee, config.entry_sp, regs.sp(), original_lr, target_lr, config.pac);
            tracee.set_return_addr(&mut regs, target_lr, false)?;
        }
        None => {
            // 签名不可用 → 一个字节都不写。SpecializeCommon 会正常返回原调用者，
            // 进程安全；代价只是这一次不触发 after_specialize。
            // 绝不退化成"写裸地址"：那在 autiasp 处必崩。
            tlog(format!(
                "[{}] PAC {} 签名不可用：放弃返回地址劫持（不写裸地址，进程安全）",
                tracee.pid, config.pac.label()
            ));
        }
    }

    tracee.set_regs(&regs)?;

    // v0.3.8：普通 App 的 trace 已在 pre 回调后同步读回；3 秒延时 attach
    // 只留给 system_server，避免与 App 线程的 ptrace 竞争。
    if should_schedule_late_trace(is_server) {
        let pid = tracee.pid.as_raw();
        let lib_name = PathBuf::from(&config.library)
            .file_name().unwrap().to_str().unwrap().to_string();
        let trace_buf_addr = wrapper.find_symbol_addr(&lib_name, "ZLB_TRACE_BUF").ok();
        let trace_len_addr = wrapper.find_symbol_addr(&lib_name, "ZLB_TRACE_LEN").ok();
        schedule_late_trace_once(pid, lib_name, trace_buf_addr, trace_len_addr);
    }

    Ok(())
}
