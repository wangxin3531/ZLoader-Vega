

/// 有效地址掩码：只保留低 48 位。
///
/// ARMv8.3 PAC 把签名写进 bit 63..48（48 位 VA 时），TBI 又把标记写在 bit 63..56，
/// 两者都会让"同一个地址"在数值上不相等。比较栈槽时一律抹到低 48 位。
const LOW48: usize = 0x0000_FFFF_FFFF_FFFF;

/// 在**目标进程内**把 `trampoline` 按目标函数的 PAC 形态签名。
///
/// 返回 `None` = 不能安全劫持返回地址：调用方必须放弃改写 LR / x30。
/// 让 `SpecializeCommon` 正常返回原调用者，代价是这一次注入不触发
/// `after_specialize`，但**进程不会崩** —— 这正是任务书要求的"绝不写入
/// 会导致 autiasp 崩溃的裸地址"。
fn sign_lr(wrapper: &TraceeWrapper, library: &str, trampoline: usize,
           pac: PacMode, entry_sp: usize) -> Option<usize> {
    let sym = match pac {
        PacMode::None => return Some(trampoline),
        PacMode::KeyA => "ZLB_SIGN_LR_A",
        PacMode::KeyB => "ZLB_SIGN_LR_B",
    };

    let func = match wrapper.find_symbol_addr(library, sym) {
        Ok(f) => f,
        Err(err) => {
            tlog(format!(
                "[{}] PAC {}: 载荷里找不到 {sym}（{err}）",
                wrapper.pid(), pac.label()
            ));
            return None;
        }
    };

    match wrapper.call(func, &[Arg::Numeric(trampoline as u64),
                               Arg::Numeric(entry_sp as u64)], None) {
        Ok(v) => {
            let signed = v as usize;
            tlog(format!(
                "[{}] PAC {}: sign lr {trampoline:#x} (sp={entry_sp:#x}) -> {signed:#x}",
                wrapper.pid(), pac.label()
            ));
            Some(signed)
        }
        Err(err) => {
            tlog(format!("[{}] PAC {}: 远程签名调用失败（{err}）",
                         wrapper.pid(), pac.label()));
            None
        }
    }
}

/// 把 `target_lr` 写进 SpecializeCommon 栈上的 LR 槽。
///
/// 为什么必须这么做：函数 prologue 是 `stp x29, x30, [sp, #-imm]!`，
/// uprobe 命中时进程往往已经过了这条指令（SIGSTOP 投递有延迟），
/// 也就是**原始 LR 已经被存进栈**。epilogue 用 `ldp x29, x30, [sp], #imm; ret`
/// 从栈上恢复 —— 只改寄存器 x30 完全没用，函数会直接返回原调用者，
/// trampoline 被绕过（这就是 after_specialize/poss 从来没执行的原因，§2.28.19）。
///
/// 不能去读入口那条指令来解码 imm：全局 uprobe 会把入口第一条指令替换成
/// `BRK #5`（0xd42000a0），读回来的是断点指令而不是原始 prologue。
/// 所以改成：寄存器 x30 里始终是原始 LR，直接在 entry_sp 下方搜这个值。
///
/// v1.0.5：比较改成**低 48 位有效地址**，写回的是 `target_lr`（PAC 模式下已签名）。
fn patch_stack_lr(tracee: &Tracee, entry_sp: usize, current_sp: usize,
                  original_lr: usize, target_lr: usize, pac: PacMode) {
    if original_lr == 0 || (original_lr & LOW48) == (target_lr & LOW48) {
        return;
    }
    if current_sp >= entry_sp {
        // sp 没动过 → prologue 还没执行，改寄存器 x30 就够了
        tlog(format!("[{}] stack LR: prologue 未执行 (sp==entry_sp)", tracee.pid));
        return;
    }

    let want = original_lr & LOW48;
    const SPAN: usize = 512;
    let mut off = 8;
    while off <= SPAN {
        let addr = entry_sp.wrapping_sub(off);
        if let Ok(v) = tracee.peek(addr) {
            if (v as usize & LOW48) == want {
                let _ = tracee.poke(addr, target_lr as u64);
                tlog(format!(
                    "[{}] stack LR @sp-{} ({:#x}): {:#x} -> {:#x} (pac={})",
                    tracee.pid, off, addr, v, target_lr, pac.label()
                ));
                return;
            }
        }
        off += 8;
    }
    tlog(format!(
        "[{}] stack LR 未在 sp-{SPAN} 内找到 (lr={:#x}, pac={})",
        tracee.pid, original_lr, pac.label()
    ));
}

/// 32 位版的 `patch_stack_lr`：同样的道理，但栈槽是 4 字节。
///
/// AArch32 的函数 prologue 是 `push {..., lr}`，uprobe 命中时 LR 通常已经落栈，
/// 只改寄存器 r14 会被 epilogue 的 `pop {..., pc}` 覆盖掉。所以按 4 字节步长
/// 在 entry_sp 下方搜这个值。
fn patch_stack_lr_32(tracee: &Tracee, entry_sp: usize, current_sp: usize,
                     original_lr: usize, trampoline: usize) {
    if original_lr == 0 || original_lr == trampoline {
        return;
    }
    if current_sp >= entry_sp {
        tlog(format!("[{}] stack LR(32): prologue 未执行 (sp==entry_sp)", tracee.pid));
        return;
    }

    const SPAN: usize = 512;
    let mut off = 4;
    while off <= SPAN {
        let addr = entry_sp.wrapping_sub(off);
        if let Ok(v) = tracee.peek32(addr) {
            if v as usize == (original_lr & 0xFFFF_FFFF) {
                let _ = tracee.poke32(addr, trampoline as u32);
                tlog(format!(
                    "[{}] stack LR(32) @sp-{} ({:#x}): {:#x} -> {:#x}",
                    tracee.pid, off, addr, v, trampoline
                ));
                return;
            }
        }
        off += 4;
    }
    tlog(format!("[{}] stack LR(32) 未在 sp-{SPAN} 内找到 (lr={:#x})", tracee.pid, original_lr));
}


/// zygote 探针：attach → 读寄存器/maps → detach。
///
/// 只读，不写任何内存、不改任何寄存器、不 dlopen —— 纯粹验证
/// "对这个所有 App 的父进程做 ptrace 会不会出事"。




/// 单点实验：对目标做一次 `PTRACE_SYSCALL`，观察它落到什么停点，然后**立刻 detach**。
///
/// 全程：不写内存、不改寄存器、不调用任何函数。只回答一个问题——
/// "在这个时机对 zygote 用 PTRACE_SYSCALL 会不会把系统带崩"。



/// 对**已经在运行**的进程做一次"重入"：同步到 syscall 停点 → dlopen bridge → 调 ZLB_ZYGOTE_INIT。
///
/// 用在开机完成后的 system_server 上：让 LSPosed 的模块重新注册 `serial` 服务，
/// 抢在厂商 `android.hardware.ISerialManager` 之后（后者注册得更晚）。
pub fn reinject_pid(pid: i32, library: &str) -> Result<String> {
    let t0 = std::time::Instant::now();
    let lib_name = Path::new(library)
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or("liblsposed_loader.so")
        .to_string();

    // 只读 maps + 本 PID 的重入标记，不碰 /ns/* 或 /attr/current。重复对 system_server
    // 执行 ZLB_ZYGOTE_INIT 会二次初始化 LSPosed，轻则软重启、重则 bootloop。
    // 私有 ELF loader 的映射没有文件名，maps 里看不到 liblsposed_loader.so，
    // 因此额外记录已成功重入的 PID（及 starttime，防 PID 复用）。
    let marker = ss_reinject_marker_path();
    if process_has_library(pid, &lib_name) || ss_reinject_marker_matches(&marker, pid) {
        tlog(format!("[ss-reinject] [{pid}] already loaded/reinjected, skip"));
        return Ok(format!("pid={pid} already loaded, skipped"));
    }

    let tracee = Tracee::new(pid);
    tracee.attach()?;

    let result: Result<String> = (|| -> Result<String> {
        let mut wrapper = TraceeWrapper::new(&tracee)?;

        // PTRACE_SYSCALL 同步必须带超时：system_server 若因厂商调度长时间
        // 不落到 syscall 停点，不能无限等待，更不能把它留在 stopped 状态。
        ptrace::syscall(tracee.pid, None)?;
        wait_syscall_stop(pid, std::time::Duration::from_secs(2))?;
        tlog(format!("[ss-reinject] [{pid}] syscall sync ok"));

        remote_dlopen(&mut wrapper, library)?;
        tlog(format!("[ss-reinject] [{pid}] dlopen ok"));

        // v0.3.0 P0-3：late-inject 的 system_server 也必须先拿到按作用域过滤后的
        // boot_cfg 与 companion 通道；失败只降级记录，不阻断本次重入。
        write_boot_cfg(
            &wrapper,
            &lib_name,
            false,
            true,
            1000,
            1000,
            "system_server",
            0,
        )?;
        tlog(format!("[ss-reinject] [{pid}] boot cfg done (pkg=system_server uid=1000)"));

        let init_fn = wrapper.find_symbol_addr(&lib_name, "ZLB_ZYGOTE_INIT")?;
        wrapper.call(init_fn, args!(), None)?;
        tlog(format!("[ss-reinject] [{pid}] entry re-run ok"));
        if let Err(err) = record_ss_reinject(pid) {
            tlog(format!("[ss-reinject] [{pid}] WARN: record marker failed: {err:#}"));
        }

        let elapsed = t0.elapsed().as_millis();
        Ok(format!("pid={pid} reinjected in {elapsed}ms"))
    })();

    // 显式 detach 成功时用 forget 阻止 Tracee::drop 二次 detach；失败则让
    // Drop 再兜底一次。无论成功或失败，绝不把 system_server 留在 stopped。
    let detached = ptrace::detach(tracee.pid, None).is_ok();
    if detached {
        std::mem::forget(tracee);
    }
    result
}

/// 只读判断目标 maps 是否已映射指定库；`needle` 用文件 basename，避免完整路径
/// 在 memfd / 临时目录布局不同时匹配不到。
fn maps_has_library(maps: &str, needle: &str) -> bool {
    !needle.is_empty() && maps.lines().any(|line| line.contains(needle))
}

fn process_has_library(pid: i32, needle: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .map(|maps| maps_has_library(&maps, needle))
        .unwrap_or(false)
}

/// `/proc/<pid>/stat` 的 starttime（field 22，单位 clock ticks）。
/// 用来区分“同一个 PID 在重启后被复用”和“同一个活着的 system_server”。
fn proc_start_ticks(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // comm 字段可能包含空格/括号，按最后一个 ')' 切，之后从 field 3 (state) 开始数。
    let rest = stat.get(stat.rfind(')')? + 1..)?.split_whitespace();
    rest.enumerate()
        .find(|(i, _)| *i == 19) // field 22 = state(3) + 19
        .and_then(|(_, v)| v.parse().ok())
}

fn ss_reinject_marker_path() -> String {
    format!("{}/ss_reinjected.pid", crate::monitor::state_dir())
}

/// 标记格式：`<pid> <starttime>`；兼容旧式单 PID。
fn ss_reinject_marker_matches_text(text: &str, pid: i32, current_start: Option<u64>) -> bool {
    let mut parts = text.split_whitespace();
    let Some(stored_pid) = parts.next().and_then(|v| v.parse::<i32>().ok()) else {
        return false;
    };
    if stored_pid != pid {
        return false;
    }
    let stored_start = parts.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    match (stored_start, current_start) {
        (0, _) => true, // 旧格式/启动时间不可用：回到 PID 级保护
        (stored, Some(current)) => stored == current,
        (_, None) => true, // 读不到当前 starttime 时不能解除保护
    }
}

fn ss_reinject_marker_matches(path: &str, pid: i32) -> bool {
    std::fs::read_to_string(path)
        .map(|text| ss_reinject_marker_matches_text(&text, pid, proc_start_ticks(pid)))
        .unwrap_or(false)
}

fn record_ss_reinject(pid: i32) -> Result<()> {
    let path = ss_reinject_marker_path();
    let start = proc_start_ticks(pid).unwrap_or(0);
    if let Some(parent) = Path::new(&path).parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("创建 {} 失败", parent.display()))?;
    }
    std::fs::write(&path, format!("{pid} {start}\n"))
        .with_context(|| format!("写入 {path} 失败"))?;
    tlog(format!("[ss-reinject] [{pid}] marker recorded start={start}"));
    Ok(())
}

/// 等待 PTRACE_SYSCALL 的停点，最多 `timeout`；超时返回错误，由调用方 detach。
const SYSCALL_STOP_BACKOFF_US: [u64; 4] = [100, 500, 1_000, 2_000];

fn syscall_stop_backoff_us(step: usize) -> u64 {
    SYSCALL_STOP_BACKOFF_US[step.min(SYSCALL_STOP_BACKOFF_US.len() - 1)]
}

fn wait_syscall_stop(pid: i32, timeout: std::time::Duration) -> Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    let mut step = 0usize;
    loop {
        match waitpid(
            Pid::from_raw(pid),
            Some(WaitPidFlag::__WALL | WaitPidFlag::WNOHANG),
        )? {
            WaitStatus::StillAlive => {
                if std::time::Instant::now() >= deadline {
                    bail!("[{pid}] syscall sync timeout after {:?}", timeout);
                }
                std::thread::sleep(std::time::Duration::from_micros(syscall_stop_backoff_us(step)));
                step = (step + 1).min(SYSCALL_STOP_BACKOFF_US.len() - 1);
            }
            WaitStatus::Stopped(..) | WaitStatus::PtraceEvent(..) | WaitStatus::PtraceSyscall(..) => {
                return Ok(())
            }
            other => bail!("[{pid}] syscall sync unexpected wait status: {other:?}"),
        }
    }
}

/// 真正的 zygote 注入：attach → dlopen bridge → 调 ZLB_ZYGOTE_INIT → detach。
///
/// ZLB_ZYGOTE_INIT 内部用 JNI_GetCreatedJavaVMs 自己拿 env，再让模块 entry 跑一次。
/// 这让 LSPosed 的模块在 zygote 里完成初始化，之后所有 App 作为 fork 继承。
///
/// 风险：注入 zygote 影响所有后续 App，所以调用方用开关文件把关。


/// 临时 Root 的 broker socket 优先跟随 `ZLOADER_VARDIR`；主路径不存在时
/// 回退历史固定路径，兼容仍按常驻目录启动的旧 companion。
fn companion_broker_path_in(vardir: &str) -> String {
    let local = format!("{vardir}/companion_broker.sock");
    if Path::new(&local).exists() {
        local
    } else {
        "/data/adb/zloader-vector/companion_broker.sock".to_string()
    }
}

/// v0.1-beta10：为目标进程建立匿名 socketpair 控制通道，并通过 pidfd_getfd 取回对端转交 zl_companion。
/// 全程不触碰具名路径，彻底消除 zloader_companion_sock 的 16 条 SELinux 规则。
fn setup_companion_channel(wrapper: &TraceeWrapper, target_uid: u32, target_gid: u32) -> Result<i32> {
    const SYS_PIDFD_OPEN: libc::c_long = 434;
    const SYS_PIDFD_GETFD: libc::c_long = 438;

    let socketpair_addr = wrapper.find_symbol_addr("libc.so", "socketpair")?;
    let close_addr = wrapper.find_symbol_addr("libc.so", "close")?;
    let libc_base = wrapper.find_module("libc.so")?.1;

    let sv_init = vec![0u8; 8];
    let (rc, sv_remote) = wrapper.call_ex(
        socketpair_addr,
        args!(
            libc::AF_UNIX as u64,
            (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64,
            0u64,
            sv_init
        ),
        Some(libc_base),
    )?;
    if rc as i64 != 0 {
        bail!("remote socketpair failed: rc={rc:#x}");
    }
    let sv_addr = sv_remote.context("missing remote sv buffer")?;
    let packed = wrapper.tracee.peek(sv_addr)?;
    let sv0 = (packed & 0xFFFF_FFFF) as i32;
    let sv1 = ((packed >> 32) & 0xFFFF_FFFF) as i32;
    if sv0 < 0 || sv1 < 0 {
        bail!("invalid remote socketpair fds: sv0={sv0} sv1={sv1}");
    }

    let pid = wrapper.pid().as_raw();
    let pidfd = unsafe { libc::syscall(SYS_PIDFD_OPEN, pid as libc::c_int, 0 as libc::c_uint) } as i32;
    if pidfd < 0 {
        let _ = wrapper.call(close_addr, args!(sv0 as u64), Some(libc_base));
        let _ = wrapper.call(close_addr, args!(sv1 as u64), Some(libc_base));
        bail!("pidfd_open({pid}) failed: {}", std::io::Error::last_os_error());
    }
    let host_fd = unsafe {
        libc::syscall(SYS_PIDFD_GETFD, pidfd as libc::c_int, sv1 as libc::c_int, 0 as libc::c_uint)
    } as i32;
    unsafe { libc::close(pidfd) };
    // 无论成功与否，立刻关掉目标进程里的 sv[1]
    let _ = wrapper.call(close_addr, args!(sv1 as u64), Some(libc_base));
    if host_fd < 0 {
        let _ = wrapper.call(close_addr, args!(sv0 as u64), Some(libc_base));
        bail!("pidfd_getfd({pid}, {sv1}) failed: {}", std::io::Error::last_os_error());
    }

    // 通过 root-only broker socket 把 host_fd 转交给 zl_companion。
    // 临时 Root 下 broker 位于 $ZLOADER_VARDIR，不能写死 /data/adb；主路径
    // 不存在时保留旧路径兼容探测。
    let broker = companion_broker_path_in(crate::monitor::state_dir());
    let c_sock = CString::new(broker.as_str())?;
    let bfd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if bfd < 0 {
        unsafe { libc::close(host_fd) };
        let _ = wrapper.call(close_addr, args!(sv0 as u64), Some(libc_base));
        bail!("broker socket() failed");
    }
    let mut addr: libc::sockaddr_un = unsafe { mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = c_sock.as_bytes_with_nul();
    for (i, b) in bytes.iter().enumerate() {
        addr.sun_path[i] = *b as libc::c_char;
    }
    let addr_len = (mem::size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
    if unsafe { libc::connect(bfd, &addr as *const _ as *const libc::sockaddr, addr_len) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(bfd);
            libc::close(host_fd);
        }
        let _ = wrapper.call(close_addr, args!(sv0 as u64), Some(libc_base));
        bail!("connect {broker} failed: {err}");
    }

    let mut hdr = [0u8; 12];
    hdr[0..4].copy_from_slice(&pid.to_le_bytes());
    hdr[4..8].copy_from_slice(&target_uid.to_le_bytes());
    hdr[8..12].copy_from_slice(&target_gid.to_le_bytes());
    let mut iov = libc::iovec {
        iov_base: hdr.as_mut_ptr() as *mut libc::c_void,
        iov_len: hdr.len(),
    };
    let mut cmsg_buf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.len() as _;
    let sent = unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            -1
        } else {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<libc::c_int>() as u32) as _;
            *(libc::CMSG_DATA(cmsg) as *mut libc::c_int) = host_fd;
            msg.msg_controllen = libc::CMSG_SPACE(mem::size_of::<libc::c_int>() as u32) as _;
            libc::sendmsg(bfd, &msg, libc::MSG_NOSIGNAL)
        }
    };
    unsafe {
        libc::close(bfd);
        libc::close(host_fd);
    }
    if sent != hdr.len() as isize {
        let _ = wrapper.call(close_addr, args!(sv0 as u64), Some(libc_base));
        bail!("sendmsg to broker failed: sent={sent}");
    }
    Ok(sv0)
}
