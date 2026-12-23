
struct Tracee {
    pid: Pid,
    arch: Arch,
    /// v0.3.4：eBPF SIGSTOP 时刻（CLOCK_MONOTONIC 毫秒）。0 表示非 Zygote 路径。
    stop_ms: u32,
    /// v0.5.4：detach 成功后置位，Drop 不再二次 detach。
    detached: std::sync::atomic::AtomicBool,
    /// v0.5.4：attach 起点（微秒），用于 inject_avg_us；0 表示尚未 attach。
    attach_us: std::sync::atomic::AtomicU64,
    attached_ok: std::sync::atomic::AtomicBool,
}

fn monotonic_us() -> u64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    (ts.tv_sec as u64).saturating_mul(1_000_000)
        .saturating_add((ts.tv_nsec as u64) / 1_000)
}

fn monotonic_ms() -> u64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    (ts.tv_sec as u64).saturating_mul(1000)
        .saturating_add((ts.tv_nsec as u64) / 1_000_000)
}

impl Tracee {
    fn new(pid: i32) -> Self {
        Self::new_at(pid, 0)
    }

    fn new_at(pid: i32, stop_ms: u32) -> Self {
        Self {
            pid: Pid::from_raw(pid),
            arch: if is_32bit(pid) { Arch::A32 } else { Arch::A64 },
            stop_ms,
            detached: std::sync::atomic::AtomicBool::new(false),
            attach_us: std::sync::atomic::AtomicU64::new(0),
            attached_ok: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn attach(&self) -> Result<()> {
        self.attach_us.store(monotonic_us(), Ordering::Relaxed);
        ptrace::attach(self.pid)?;

        loop {
            waitpid(self.pid, Some(WaitPidFlag::__WALL))?;

            if ptrace::getsiginfo(self.pid) != Err(Errno::EINVAL) {
                break
            }

            ptrace::cont(self.pid, None)?;
        }

        kill(self.pid, Signal::SIGCONT)?;
        ptrace::cont(self.pid, None)?;
        waitpid(self.pid, Some(WaitPidFlag::__WALL))?;
        self.attached_ok.store(true, Ordering::Relaxed);

        Ok(())
    }

    /// v0.5.4：统一 detach 入口。成功只记一次注入窗口耗时；失败时按调用方
    /// 要求回读 TracerPid。正常成功路径不读 `/proc/<pid>/status`。
    ///
    /// # R1 安全约束
    ///
    /// 只允许 `signal=None`。`PTRACE_DETACH(..., Some(SIGSTOP))` 与随后的
    /// `SIGCONT` 存在内核信号丢失竞态，严禁在 `ResumeGuard` 兜底链路上使用。
    fn detach_once(&self, signal: Option<Signal>, verify_error: bool) -> Result<()> {
        if signal.is_some() {
            bail!("PTRACE_DETACH with a stop signal is forbidden: SIGCONT race");
        }
        if self.detached.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Err(err) = ptrace::detach(self.pid, signal) {
            if verify_error || common::logcfg::debug_enabled() {
                match tracer_pid_of(self.pid.as_raw()) {
                    Some(pid) => tlog(format!(
                        "[{}] detach 失败后 TracerPid={pid}: {err}",
                        self.pid
                    )),
                    None => tlog(format!("[{}] detach 失败（TracerPid 不可读）: {err}", self.pid)),
                }
            }
            return Err(err.into());
        }
        self.detached.store(true, Ordering::Release);
        if self.attached_ok.swap(false, Ordering::Relaxed) {
            let start = self.attach_us.swap(0, Ordering::Relaxed);
            if start != 0 {
                let now = monotonic_us();
                if now >= start {
                    crate::monitor::note_inject_avg_us(now - start);
                }
            }
        }
        // v0.3.4：detach 恢复即端到端注入结束；内核 SIGSTOP 时刻来自
        // ZYGOTE_CHILDREN 高 32 位，同源 CLOCK_MONOTONIC，误差只在用户态调度。
        if self.stop_ms != 0 {
            let now = monotonic_ms();
            if now >= self.stop_ms as u64 {
                crate::monitor::note_inject_latency(now - self.stop_ms as u64);
            }
        }
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn regs(&self) -> Result<Registers> {
        let mut regs: MaybeUninit<user_regs_struct> = MaybeUninit::uninit();

        Errno::result(unsafe {
            libc::ptrace(libc::PTRACE_GETREGS, self.pid.as_raw(), 0, regs.as_mut_ptr())
        })?;

        Ok(Registers::new(unsafe { regs.assume_init() }))
    }

    #[cfg(target_arch = "aarch64")]
    fn regs(&self) -> Result<Registers> {
        if self.arch == Arch::A32 {
            let mut u = UserRegs32::default();
            let iov = iovec {
                iov_base: &mut u as *mut _ as _,
                iov_len: mem::size_of::<UserRegs32>(),
            };

            Errno::result(unsafe {
                libc::ptrace(libc::PTRACE_GETREGSET, self.pid.as_raw(), 1 /* NT_PRSTATUS */, &iov as *const _)
            })?;

            // 内核回填的是 72 字节；不足说明这个 pid 其实不是 compat 任务
            if iov.iov_len as usize != mem::size_of::<UserRegs32>() {
                bail!("[{}] compat GETREGSET 返回 {} 字节（期望 72），架构判定可能错误",
                      self.pid, iov.iov_len);
            }

            return Ok(Registers::from_a32(u));
        }

        let mut regs: MaybeUninit<user_regs_struct> = MaybeUninit::uninit();
        let iov = iovec {
            iov_base: regs.as_mut_ptr() as _,
            iov_len: mem::size_of::<user_regs_struct>()
        };

        Errno::result(unsafe {
            libc::ptrace(libc::PTRACE_GETREGSET, self.pid.as_raw(), 1 /* NT_PRSTATUS */, &iov as *const _)
        })?;

        Ok(Registers::new(unsafe { regs.assume_init() }))
    }

    #[cfg(target_arch = "x86_64")]
    fn set_regs(&self, regs: &Registers) -> Result<()> {
        Errno::result(unsafe {
            libc::ptrace(libc::PTRACE_SETREGS, self.pid.as_raw(), 0, regs as *const _)
        })?;

        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    fn set_regs(&self, regs: &Registers) -> Result<()> {
        if self.arch == Arch::A32 || regs.arch == Arch::A32 {
            let mut u = regs.to_a32();
            let iov = iovec {
                iov_base: &mut u as *mut _ as _,
                iov_len: mem::size_of::<UserRegs32>(),
            };

            Errno::result(unsafe {
                libc::ptrace(libc::PTRACE_SETREGSET, self.pid.as_raw(), 1 /* NT_PRSTATUS */, &iov as *const _)
            })?;

            return Ok(());
        }

        // ARMv9 BTI：PTRACE_SETREGSET 写回远程 pc 之前清掉 PSTATE.BTYPE[11:10]。
        // 否则内核/调试器带来的 BTYPE 可能让目标在合法落点上触发 BTI 异常。
        let mut raw = regs.regs;
        raw.pstate = clear_btype(raw.pstate);
        let iov = iovec {
            iov_base: &mut raw as *mut _ as _,
            iov_len: mem::size_of::<user_regs_struct>()
        };

        Errno::result(unsafe {
            libc::ptrace(libc::PTRACE_SETREGSET, self.pid.as_raw(), 1 /* NT_PRSTATUS */, &iov as *const _)
        })?;

        Ok(())
    }

    fn peek(&self, addr: usize) -> Result<u64> {
        Ok(ptrace::read(self.pid, untag(addr) as _)? as u64)
    }

    fn poke(&self, addr: usize, value: u64) -> Result<()> {
        unsafe {
            ptrace::write(self.pid, untag(addr) as _, value as *mut _)?
        }

        Ok(())
    }

    /// 32 位进程的 4 字节读。
    ///
    /// 不能直接复用 `peek`：`ptrace::read` 永远搬 8 字节，
    /// 在 32 位栈上会把相邻那个参数一起读出来，写回时更容易踩坏邻居。
    fn peek32(&self, addr: usize) -> Result<u32> {
        let word = self.peek(addr & !0x7)?;
        let word = if addr & 0x4 != 0 { word >> 32 } else { word };
        Ok(word as u32)
    }

    /// 32 位进程的 4 字节写：读-改-写整个 8 字节对齐块，只替换目标那半。
    fn poke32(&self, addr: usize, value: u32) -> Result<()> {
        let base = addr & !0x7;
        let old = self.peek(base)?;
        let new = if addr & 0x4 != 0 {
            (old & 0x0000_0000_FFFF_FFFF) | ((value as u64) << 32)
        } else {
            (old & 0xFFFF_FFFF_0000_0000) | value as u64
        };
        self.poke(base, new)
    }

    // 第 9 个及以后的参数从 entry_sp 算，不要用 regs.sp()：那是漂移过的栈指针。
    #[cfg(target_arch = "x86_64")]
    fn arg(&self, entry_sp: usize, regs: &Registers, n: usize) -> Result<u64> {
        let arg = if n < 6 {
            regs.arg(n)
        } else {
            let n = n - 6;
            self.peek(entry_sp + 8 * n + 8 /* call */)?
        };

        Ok(arg)
    }

    /// AAPCS32 取参：前 4 个在 r0..r3，第 5 个起按 **4 字节**从 entry_sp 递增。
    /// jlong 占两个槽这件事在索引表里已经算进槽号了，这里只管槽。
    #[cfg(target_arch = "aarch64")]
    fn arg(&self, entry_sp: usize, regs: &Registers, n: usize) -> Result<u64> {
        if self.arch == Arch::A32 {
            if n < 4 {
                return Ok(regs.arg(n));
            }
            return Ok(self.peek32(entry_sp + 4 * (n - 4))? as u64);
        }

        let arg = if n < 8 {
            regs.arg(n)
        } else {
            let n = n - 8;
            self.peek(entry_sp + 8 * n)?
        };

        Ok(arg)
    }

    fn set_arg(&self, entry_sp: usize, regs: &mut Registers, n: usize, value: u64) -> Result<()> {
        if self.arch == Arch::A32 {
            if n < 4 {
                regs.set_arg(n, value);
            } else {
                self.poke32(entry_sp + 4 * (n - 4), value as u32)?;
            }
            return Ok(());
        }

        let args_on_regs = arch_select!(6, 8);

        if n < args_on_regs {
            regs.set_arg(n, value);
        } else {
            self.poke(entry_sp + 8 * (n - args_on_regs), value)?;
        }
        
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn set_return_addr(&self, regs: &mut Registers, addr: usize, alloc: bool) -> Result<()> {
        // x86_64 stores return address on the stack
        if alloc {
            regs.set_sp(regs.sp() - 8);
        }
        self.poke(regs.sp(), addr as _)
    }

    #[cfg(target_arch = "aarch64")]
    fn set_return_addr(&self, regs: &mut Registers, addr: usize, _alloc: bool) -> Result<()> {
        regs.set_lr(addr);
        Ok(())
    }

    fn alloc(&self, regs: &mut Registers, data: &[u8]) -> Result<usize> {
        let new_sp = (regs.sp() - data.len()) & !0x7;

        let local_iov = IoSlice::new(data);
        let remote_iov = RemoteIoVec { base: untag(new_sp), len: data.len() };
        process_vm_writev(self.pid, &[local_iov], &[remote_iov])?;

        regs.set_sp(new_sp);

        Ok(new_sp)
    }

    

    // single step for debug
    #[allow(dead_code)]
    fn debug_call(&self) -> Result<()> {
        let pid = self.pid;

        let maps = Process::new(pid.as_raw())?.maps()?;
        let maps: Vec<_> = maps.into_iter().collect();

        loop {
            ptrace::step(self.pid, None)?;
            let status = waitpid(self.pid, Some(WaitPidFlag::__WALL))?;

            if let WaitStatus::Stopped(_, Signal::SIGTRAP) = status {
                let regs = self.regs()?;
                let found = maps.iter().any(|map| {
                    let pc = regs.pc() as u64;
                    let (begin, end) = map.address;

                    if pc < begin || pc >= end {
                        return false
                    }

                    let map_base = maps.iter().find(|m| m.pathname == map.pathname);
                    match map_base {
                        Some(map) => {
                            debug!("[{}] pc=0x{:x}, sp=0x{:x} {:?}", pid, pc - begin, regs.sp(), map.pathname);
                            true
                        }
                        None => false
                    }
                });

                if !found {
                    debug!("[{}] pc=0x{:x}, sp=0x{:x}", pid, regs.pc(), regs.sp());
                }

                continue
            }

            debug!("[{}] exiting: {:?}", pid, status);
            break
        }

        Ok(())
    }



    /// 把目标同步到"可以安全改写寄存器"的停点。
    ///
    /// 背景：zygote 的主线程常年阻塞在 `epoll_wait` 里。此时只改 pc 是没用的 ——
    /// 内核在系统调用返回时会走自己的路径重写寄存器，我们设的 pc 被丢掉，
    /// 那个函数根本不会被调用（实测：`remote call never returned`）。
    ///
    /// 用 `PTRACE_SYSCALL` 跑一次，让进程落到 syscall 入口/出口的停点上，
    /// 在那种停点上改写寄存器才会真正生效。
    

    /// 一直跑到**真的回到 return_addr** 为止；途中被信号打断就原样转发再继续。
    ///
    /// 为什么需要它：zygote 是常驻 fork 服务，SIGCHLD 极其频繁。原来的调用方式是
    /// "cont 一次 → wait 一次 → 比对 pc"，被信号打断时会误判成 wrong return address
    /// （实测：+4 秒注入 zygote 必失败）。原来的全局等待接口对非 SIGTRAP/SIGSEGV 的
    /// 停点直接 bail，也不适合这种场景。
    ///
    /// v1.0.3 关键修复（`remote call never returned` 的根因）：
    /// 旧实现把 SIGSEGV 当成"自己的停点"吞掉（`pending = None`）后继续 cont。
    /// 但远程调用的代码段一旦真的崩了，pc 就停在崩溃指令上，cont 回去立刻再崩，
    /// 白白空转 512 次才 bail —— 这 512 次循环里目标进程被反复停住，
    /// 表现就是"卡启动 + 最后报 remote call never returned"。
    ///
    /// 现在的语义：**pc 没回到 return_addr 的致命信号 = 这次远程调用已经失败**，
    /// 立刻退出循环、把诊断写进 inject.log，交给上层恢复寄存器并 detach。
    /// v0.6.2-114 P0-2：带墙钟硬超时的远程调用等待。
    /// 不传超时保持旧语义（最多 512 次信号停点轮转）；传入超时后使用
    /// WNOHANG + deadline 轮询，deadline 到期立即返回 timeout error，
    /// 由上层恢复寄存器并 detach，目标不会滞留在 T (stopped)。
    fn stop_for_timeout(&self) {
        // v0.6.2-114 P0-2：超时时目标可能仍在运行，先送 SIGSTOP 并做短轮询
        // 让其落到 ptrace-stop，上层才能安全 PTRACE_SETREGS + PTRACE_DETACH；
        // 上层 detach 后会补发 SIGCONT，确保不残留 T (stopped)。
        let _ = kill(self.pid, Signal::SIGSTOP);
        let deadline = Instant::now() + std::time::Duration::from_millis(250);
        loop {
            match waitpid(self.pid, Some(WaitPidFlag::__WALL | WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) if Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(Errno::EINTR) => continue,
                _ => break,
            }
        }
    }

    fn wait_until_return_timeout(
        &self,
        return_addr: usize,
        timeout: Option<std::time::Duration>,
    ) -> Result<Registers> {
        let mut pending: Option<Signal> = None;
        let deadline = timeout.map(|d| Instant::now() + d);
        let mut spins = 0usize;

        loop {
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    self.stop_for_timeout();
                    bail!(
                        "[{}] remote call timeout after {:?} waiting for return {return_addr:#x}",
                        self.pid, timeout
                    );
                }
            } else if spins >= 512 {
                break;
            }
            spins += 1;

            ptrace::cont(self.pid, pending.take())
                .map_err(|e| anyhow!("[{}] cont failed: {e}", self.pid))?;

            let status = if let Some(dl) = deadline {
                loop {
                    match waitpid(self.pid, Some(WaitPidFlag::__WALL | WaitPidFlag::WNOHANG)) {
                        Ok(WaitStatus::StillAlive) => {
                            if Instant::now() >= dl {
                                self.stop_for_timeout();
                                bail!(
                                    "[{}] remote call timeout after {:?} waiting for return {return_addr:#x}",
                                    self.pid, timeout
                                );
                            }
                            std::thread::sleep(std::time::Duration::from_millis(1));
                        }
                        Ok(status) => break status,
                        Err(Errno::EINTR) => continue,
                        Err(e) => bail!("[{}] waitpid failed: {e}", self.pid),
                    }
                }
            } else {
                waitpid(self.pid, Some(WaitPidFlag::__WALL))
                    .map_err(|e| anyhow!("[{}] waitpid failed: {e}", self.pid))?
            };

            let regs = self.regs()?;
            // AArch32 的返回地址可能带 Thumb 位（bit0），比较时统一抹掉
            if (regs.pc() & !1) == (return_addr & !1) {
                return Ok(regs)
            }

            if let WaitStatus::Stopped(_, sig) = status {
                // 致命信号：SIGSEGV/SIGBUS/SIGILL/SIGABRT/SIGSYS。
                // 只要 pc 没回到返回地址，就说明是我们这次远程调用把目标打崩了，
                // 继续 cont 只会原地空转（旧版就是这样卡满 512 次的）。
                if matches!(sig, Signal::SIGSEGV | Signal::SIGBUS | Signal::SIGILL
                                 | Signal::SIGABRT | Signal::SIGSYS) {
                    self.report_crash(sig, &regs, return_addr);
                    bail!(
                        "[{}] remote call crashed: sig={:?} pc={:#x} lr={:#x} sp={:#x} (expected return {:#x})",
                        self.pid, sig, regs.pc(), regs.lr(), regs.sp(), return_addr
                    )
                }

                // 其它（典型就是 SIGCHLD）原样递送回去，让进程继续它自己的事。
                // SIGTRAP/SIGSTOP 是我们自己的停点语义，不递送。
                pending = if matches!(sig, Signal::SIGTRAP | Signal::SIGSTOP) {
                    None
                } else {
                    Some(sig)
                };
            } else {
                pending = None;
            }

            debug!("[{}] interrupted (pc={:#x}), delivering {:?}", self.pid, regs.pc(), pending);
        }

        bail!("[{}] remote call never returned to {return_addr:#x}", self.pid)
    }

    /// 从崩溃现场的 x29 帧指针开始，最多向上读 6 层 `(next_fp, saved_lr)`。
    /// 只用于 AArch64；每一层都通过 ptrace 读目标内存，任何失败立即停止。
    #[cfg(target_arch = "aarch64")]
    fn crash_backtrace(&self, regs: &Registers) -> Option<String> {
        if self.arch != Arch::A64 {
            return None;
        }
        let pid = self.pid.as_raw();
        let loader = "liblsposed_loader.so";
        let bounds = module_bounds(pid, loader);
        let mut fp = untag(regs.regs.regs[29] as usize);
        let mut frames: Vec<usize> = Vec::new();
        for _ in 0..6 {
            if fp == 0 {
                break;
            }
            let next = match self.peek(fp) {
                Ok(v) => untag(v as usize),
                Err(_) => break,
            };
            let Some(lr_slot) = fp.checked_add(8) else { break };
            let saved = match self.peek(lr_slot) {
                Ok(v) => untag(v as usize),
                Err(_) => break,
            };
            if saved != 0 {
                frames.push(saved);
            }
            if next == 0 || next <= fp || next - fp > 0x100000 {
                break;
            }
            fp = next;
        }
        if frames.is_empty() {
            return Some("CRASH bt: <unavailable>".to_string());
        }
        let parts: Vec<String> = frames.iter().enumerate().map(|(i, &addr)| {
            let tag = match bounds {
                Some((base, end)) if addr >= base && addr < end => {
                    format!("{addr:#x}(loader+{:#x})", addr - base)
                }
                _ => format!("{addr:#x}"),
            };
            format!("#{i}={tag}")
        }).collect();
        Some(format!("CRASH bt: {}", parts.join(" ")))
    }

    #[cfg(not(target_arch = "aarch64"))]
    fn crash_backtrace(&self, _regs: &Registers) -> Option<String> { None }

    /// 远程调用崩溃时的现场取证。
    ///
    /// 只靠 `remote call never returned` 一句话是查不出问题的：必须知道
    /// 崩在哪个 .so 的哪个偏移上。这里把 pc/lr/sp 和 maps 反查结果写进 inject.log，
    /// 顺便把 bridge 的 ZLB_TRACE_BUF 落盘（bridge 自己写不出文件）。
    fn report_crash(&self, sig: Signal, regs: &Registers, return_addr: usize) {
        let pid = self.pid.as_raw();
        let pc = regs.pc();
        let lr = regs.lr();
        let sp = regs.sp();

        let location = match maps_lookup(pid, pc) {
            Some((path, offset, start)) => format!("{path}+{offset:#x} (map@{start:#x})"),
            None => "<unmapped>".to_string(),
        };

        tlog(format!(
            "[{pid}] CRASH sig={sig:?} pc={pc:#x} lr={lr:#x} sp={sp:#x} \
             expected_return={return_addr:#x} at={location}"
        ));
        if let Some(bt) = self.crash_backtrace(regs) {
            tlog(format!("[{pid}] {bt}"));
        }

        // 目标里已经加载了 bridge 才有 trace 可读；读不到就只留一行说明
        if let Ok(wrapper) = TraceeWrapper::new(self) {
            let lib = if self.arch == Arch::A32 {
                "liblsposed_loader32.so"
            } else {
                "liblsposed_loader.so"
            };
            let trace_buf_addr = wrapper.find_symbol_addr(lib, "ZLB_TRACE_BUF").ok();
            let trace_len_addr = wrapper.find_symbol_addr(lib, "ZLB_TRACE_LEN").ok();
            if trace_buf_addr.is_some() && trace_len_addr.is_some() {
                dump_bridge_trace(&wrapper, self, lib, trace_buf_addr, trace_len_addr, None, None);
            } else {
                tlog(format!("[{pid}] CRASH: {lib} 未加载，无 bridge trace"));
            }
        }
    }

    fn call(&self, regs: &Registers, func: usize, args: &[u64], return_addr: usize) -> Result<u64> {
        self.call_timeout(regs, func, args, return_addr, None)
    }

    fn call_timeout(
        &self,
        regs: &Registers,
        func: usize,
        args: &[u64],
        return_addr: usize,
        timeout: Option<std::time::Duration>,
    ) -> Result<u64> {
        // ⚠ 这里原本插了 `sync_to_syscall_stop()`，用于把卡在 epoll_wait 里的目标
        // 拽到 syscall 停点再改 pc。**实测它会卡死开机**（PTRACE_SYSCALL 拽 zygote
        // 会把整个启动流程挂住，system_server 起不来）。
        // 已撤掉；`sync_to_syscall_stop()` 的实现保留在下方供后续改造参考
        // （比如只在"确实不在 syscall 里"时用，或改走枚举线程选一个空闲线程）。

        let retval: Result<u64> = try {
            let mut regs = regs.clone();

            // 32 位（AAPCS32）：4 个寄存器参数 + 4 字节栈槽；64 位：8 + 8。
            let a32 = self.arch == Arch::A32;
            let args_on_regs = if a32 { 4 } else { arch_select!(6, 8) };
            let slot = if a32 { 4 } else { 8 };
            let remain = args.len().saturating_sub(args_on_regs);

            regs.set_sp(regs.sp().saturating_sub(remain * slot));

            // AAPCS 要求 8 字节对齐（64 位下更严格，直接按 16 对齐也无害）
            regs.set_sp(if a32 { regs.sp() & !0x7 } else { regs.sp() & !0xF });

            // pass arguments
            // 注意：这里传的是**远程调用**的参数，栈参数按调用时的 sp 排，
            // 跟 SpecializeCommon 的 entry_sp 不是一回事，不能混用。
            for (i, arg) in args.iter().copied().enumerate() {
                if i < args_on_regs {
                    regs.set_arg(i, arg);
                } else {
                    let addr = regs.sp() + slot * (i - args_on_regs);
                    if a32 {
                        self.poke32(addr, arg as u32)?;
                    } else {
                        self.poke(addr, arg)?;
                    }
                }
            }

            regs.set_pc(func);  // jump to func（32 位下顺带维护 Thumb 位）

            self.set_return_addr(&mut regs, return_addr, true)?;

            // all ready, run!
            self.set_regs(&regs)?;

            // 循环等待"真的回到 return_addr"——被 SIGCHLD 之类的信号打断也要继续等；
            // 崩在别的指令上（v1.0.3）会立刻 Err 返回，不再空转。
            regs = self.wait_until_return_timeout(return_addr, timeout)?;

            regs.return_value()
        };

        // restore regs
        self.set_regs(regs)?;

        retval
    }
}

impl Drop for Tracee {
    fn drop(&mut self) {
        debug!("[{}] detaching...", self.pid);

        if let Err(err) = self.detach_once(None, false) {
            error!("[{}] failed to detach: {}", self.pid, err);
            return
        }

        // v0.5.4：正常成功路径不再回读 /proc/<pid>/status，TracerPid 只在
        // detach 失败或 debug 模式下取证，压缩瞬态痕迹窗口与一次文件读取。
        if common::logcfg::debug_enabled() {
            match tracer_pid_of(self.pid.as_raw()) {
                Some(0) => {}
                Some(other) => tlog(format!(
                    "[{}] 调试核验：detach 后 TracerPid={other}（有其它 tracer 叠加）",
                    self.pid
                )),
                None => {}
            }
        }
    }
}
