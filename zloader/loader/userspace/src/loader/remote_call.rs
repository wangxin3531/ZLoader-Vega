
struct TraceeWrapper<'a> {
    tracee: &'a Tracee,
    maps: Vec<FastMap>,
    modules: HashMap<String, (PathBuf, usize)>,
    /// v0.2：memfd 加载出来的 bridge 句柄（`android_dlopen_ext` 返回值）。
    ///
    /// 非 0 时，bridge 的符号一律走远程 `dlsym(handle, name)` —— memfd 的映射
    /// 在 maps 里没有 `liblsposed_loader.so` 这个名字，原来的"按文件名反查基址"
    /// 会直接失败。系统库（libc/libdl）仍然走 maps 解析，两者互不影响。
    dyn_handle: u64,
    /// 与 `dyn_handle` 配套的文件名，只有 `find_symbol_addr` 的 lib 参数
    /// 与它相等时才改走 dlsym，避免把 libc 的符号也塞进 bridge 句柄里找。
    dyn_name: String,
    /// v0.2.2：bridge 由自研私有装载器映射（不在 solist/maps 中）。
    dyn_private: bool,
    /// v0.3.0：私有装载器保留的连续虚拟映射 [base, base+len)，用于 munmap 自卸载。
    /// 系统 dlopen 路径恒为 0。
    dyn_private_base: u64,
    dyn_private_len: u64,
    private_syms: HashMap<String, usize>,
}

impl<'a> TraceeWrapper<'a> {
    fn new(tracee: &'a Tracee) -> Result<Self> {
        let mut instance = Self {
            tracee,
            maps: Vec::new(),
            modules: HashMap::new(),
            dyn_handle: 0,
            dyn_name: String::new(),
            dyn_private: false,
            dyn_private_base: 0,
            dyn_private_len: 0,
            private_syms: HashMap::new(),
        };

        instance.update_maps()?;

        Ok(instance)
    }
    
    fn pid(&self) -> Pid {
        self.tracee.pid
    }

    /// v0.5.7：只读一次 `/proc/<pid>/maps` 文本，单遍建轻量快照 + 模块表。
    /// 旧实现走 procfs 的强类型解析，每行都要装 `PathBuf` 再排序，实测占掉
    /// 单次注入里相当一段固定开销。
    fn update_maps(&mut self) -> Result<()> {
        let path = format!("/proc/{}/maps", self.pid().as_raw());
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("read {path}"))?;
        self.maps = parse_maps_text(&text);
        self.modules = build_modules(&self.maps);
        Ok(())
    }
    
    fn call(&self, func: usize, args: &[Arg], return_addr: Option<usize>) -> Result<u64> {
        self.call_ex(func, args, return_addr).map(|(ret, _)| ret)
    }

    /// v0.6.2-114 P0-2：给远程调用加墙钟硬超时，超时后由上层恢复寄存器并 detach。
    #[cfg(target_arch = "aarch64")]
    fn call_timeout(
        &self,
        func: usize,
        args: &[Arg],
        return_addr: Option<usize>,
        timeout: Option<std::time::Duration>,
    ) -> Result<u64> {
        self.call_ex_timeout(func, args, return_addr, timeout).map(|(ret, _)| ret)
    }

    /// 与 `call` 相同，但把第一个 `Arg::Slice` 在**目标进程里**的远程地址一并返回。
    ///
    /// 调用返回后那块内存仍然有效：`alloc` 把它放在当前 sp 之下，而目标处于 ptrace
    /// 停止态不会自己动栈；直到下一次远程调用才会被新栈帧覆盖 —— 所以要读回
    /// 必须紧接着做，中间不能插任何别的远程调用。
    fn call_ex(&self, func: usize, args: &[Arg], return_addr: Option<usize>) -> Result<(u64, Option<usize>)> {
        self.call_ex_timeout(func, args, return_addr, None)
    }

    fn call_ex_timeout(
        &self,
        func: usize,
        args: &[Arg],
        return_addr: Option<usize>,
        timeout: Option<std::time::Duration>,
    ) -> Result<(u64, Option<usize>)> {
        debug!("[{}] remote call: func=0x{:x} args={:?} return_addr={:?} timeout={:?}", self.pid(), func, args, return_addr, timeout);

        let tracee = self.tracee;
        let backup = tracee.regs()?;

        let res: Result<(u64, Option<usize>)> = try {
            let mut regs = backup.clone();
            let mut real_args = Vec::new();
            let mut slice_addr = None;

            for arg in args {
                real_args.push(match arg {
                    Arg::Numeric(arg) => *arg,
                    Arg::Slice(data) => {
                        let addr = tracee.alloc(&mut regs, data.as_slice())? as usize;
                        slice_addr = Some(addr);
                        addr as u64
                    }
                });
            }

            let return_addr = return_addr.unwrap_or(self.find_module("libc.so")?.1);
            let ret = tracee.call_timeout(&regs, func, &real_args, return_addr, timeout)?;
            (ret, slice_addr)
        };

        tracee.set_regs(&backup)?;

        res
    }
    
    fn read_string(&self, addr: usize) -> Result<String> {
        let mut buffer: Vec<u8> = Vec::new();
        let mut ptr = addr;

        loop {
            let end = self.tracee.peek(ptr)?
                .to_le_bytes()
                .iter()
                .copied()
                .any(|ch| {
                    let skip = ch == 0;
                    if !skip {
                        buffer.push(ch);
                    }
                    skip
                });

            if end {
                break
            }

            ptr += 8;
        }

        Ok(String::from_utf8(buffer)?)
    }

    //noinspection RsUnresolvedPath
    fn read_jstring(&self, jnienv: usize, jstring: usize) -> Result<String> {
        let tracee = self.tracee;
        // 每一步都带上地址：读目标内存失败(EIO)时，这个指针值是唯一有用的线索
        let functions = tracee.peek(jnienv)
            .with_context(|| format!("peek JNIEnv@{jnienv:#x}"))? as usize;
        let alloc_off = mem::offset_of!(JNINativeInterface__1_6, GetStringUTFChars);
        let release_off = mem::offset_of!(JNINativeInterface__1_6, ReleaseStringUTFChars);
        let alloc = tracee.peek(functions + alloc_off)
            .with_context(|| format!("peek GetStringUTFChars@{}", functions + alloc_off))? as usize;
        let release = tracee.peek(functions + release_off)
            .with_context(|| format!("peek ReleaseStringUTFChars@{}", functions + release_off))? as usize;

        let ptr = self.call(alloc, args!(jnienv, jstring, 0u64), None)? as usize;
        let result = self.read_string(ptr);
        self.call(release, args!(jnienv, jstring, ptr), None)?;

        result
    }

    fn find_module(&self, name: &str) -> Result<&(PathBuf, usize)> {
        self.modules.get(name)
            .context(format!("[{}] failed to find module {name}", self.pid()))
    }

    fn find_symbol_addr(&self, lib: &str, func: &str) -> Result<usize> {
        // v0.2：memfd 加载的 bridge 在 maps 里没有文件名可查，改走远程 `dlsym`。
        // 句柄是 `android_dlopen_ext` 返回的 soinfo*，bionic 标准用法；
        // 对函数和全局变量都返回真实地址（静态变量拿到的是变量地址）。
        // 只有 lib 与 bridge 文件名相等才走这里，避免把 libc 的符号也塞进这个句柄。
        if self.dyn_private && lib == self.dyn_name {
            return self.private_syms.get(func).copied()
                .ok_or_else(|| anyhow!("private sym {func} not found"));
        }
        if self.dyn_handle != 0 && lib == self.dyn_name {
            let dlsym_addr = self.find_symbol_addr("libdl.so", "dlsym")?;
            let base = self.find_module("libc.so")?.1;

            let mut name = func.as_bytes().to_vec();
            name.push(0);

            let addr = self.call(dlsym_addr, args!(self.dyn_handle, name), Some(base))? as usize;
            if addr == 0 {
                bail!("dlsym({}::{func}) 返回 null", self.dyn_name);
            }
            return Ok(addr);
        }

        let (lib, base) = self.find_module(lib)?;
        let offset = symbols::resolve(lib, func)?;  // Todo: cache results?

        Ok(base + offset)
    }
}

// return true to inject, or false to skip
fn check_process(wrapper: &TraceeWrapper, args: &[u64], filter: Option<&FilterFn>) -> Result<bool> {
    // 把 22 个原始参数全打出来。期望形状（SDK 35 / 22 参）：
    // ptr, int, int, ptr, int, ptr, long, long, long, int,
    // ptr, ptr, bool, bool, ptr, ptr, bool, ptr, ptr, bool, bool, bool
    // 哪一项不像它该有的类型，就说明栈参数又取错位了。
    {
        let dump: Vec<String> = args.iter().map(|v| format!("{v:#x}")).collect();
        debug!("[{}] raw args({}): {}", wrapper.pid(), args.len(), dump.join(" "));
    }

    let args = SpecializeArgs::from(args.as_ptr() as *mut _);

    let jnienv = unsafe { *(args.env as *const usize) };
    let process_name = unsafe { *(args.managed_nice_name as *const usize) };
    let app_data_dir = unsafe { *(args.managed_app_data_dir as *const usize) };

    let uid = unsafe { *(args.uid as *const libc::uid_t) };
    debug!(
        "[{}] uid={uid} jnienv={jnienv:#x} nice={process_name:#x} datadir={app_data_dir:#x} argc={}",
        wrapper.pid(), args.as_slice().len()
    );

    // 读 jstring 失败不要冒泡成错误：那会让整个注入流程 abort，
    // 而不是"这个进程不匹配 -> 跳过"。阶段 1 只关心白名单里的包，
    // 其他几百个进程读不动是正常的（刚 exec、正在退出、32 位等）。
    let package_name: Option<String> = if app_data_dir != 0 {
        match wrapper.read_jstring(jnienv, app_data_dir) {
            Ok(dir) => dir.rfind('/').map(|i| dir[i + 1 ..].to_string()),
            Err(err) => {
                debug!("[{}] skip: 读 app_data_dir 失败 ({err})", wrapper.pid());
                return Ok(false)
            }
        }
    } else {
        None
    };
    debug!("[{}] package_name={package_name:?}", wrapper.pid());

    let process_name: Option<String> = if process_name != 0 {
        match wrapper.read_jstring(jnienv, process_name) {
            Ok(name) => Some(name),
            Err(err) => {
                debug!("[{}] skip: 读 nice_name 失败 ({err})", wrapper.pid());
                return Ok(false)
            }
        }
    } else {
        None
    };
    debug!("[{}] process_name={process_name:?}", wrapper.pid());

    if let Some(filter) = filter {
        // 包名来自目标进程的 JNI 字符串：理论上不会含 NUL，但一旦含了，
        // `CString::new().unwrap()` 会让 zloader 守护整个 panic 掉，
        // 连带所有正在注入的进程一起失败。判不了就当作"不该注入"。
        let pkg = match package_name.as_ref() {
            None => None,
            Some(pkg) => match CString::new(pkg.as_str()) {
                Ok(c) => Some(c),
                Err(_) => {
                    tlog(&format!(
                        "[{}] 包名含内部 NUL，跳过注入判定: {pkg:?}",
                        wrapper.pid()
                    ));
                    return Ok(false)
                }
            }
        };
        let pkg = match &pkg {
            None => ptr::null(),
            Some(pkg) => pkg.as_ptr()
        };

        // 进程名只是分流辅助信息（filter 里通常不看它），含 NUL 时传 null 即可，
        // 没必要因此拒绝整个进程。
        let name = match process_name {
            None => None,
            Some(name) => match CString::new(name.as_str()) {
                Ok(c) => Some(c),
                Err(_) => {
                    debug!("[{}] 进程名含内部 NUL，按 null 传给 filter", wrapper.pid());
                    None
                }
            }
        };
        let name = match &name {
            None => ptr::null(),
            Some(name) => name.as_ptr()
        };
        return if filter.call(uid, pkg, name) {
            Ok(true)
        } else {
            Ok(false) 
        }
    }

    Ok(true)
}

// dlopen api bridge, and return address of pre & post specialize hook
/// v0.2.2：在目标进程内用自研私有装载器加载桥接库；v0.2.4 起改为本地重定位 + 批量写。
///
/// 全程不调用 `android_dlopen_ext`，也不把模块登记进 bionic solist：
///   1. 远程 `mmap(NULL, total, PROT_NONE, PRIVATE|ANON)` 预留连续地址；
///   2. 逐 PT_LOAD `mprotect(RW)`，把文件内容拼进本地连续镜像（bss 天然为 0）；
///   3. 在本地镜像上算好全部 RELATIVE / GLOB_DAT / JUMP_SLOT / ABS / RELR；
///   4. 独立 PF_X 段用空名 memfd 文件背书为 RX（写入后立即关闭 fd），
///      其余段用 `process_vm_writev` 整段批量写入；
///   5. 逐页按 PF_R/PF_W/PF_X 收口权限，RELRO 单独只读；
///   6. 调用 `DT_INIT` / `DT_INIT_ARRAY`，并维护私有符号表供后续 find_symbol_addr。
///
/// 目标 maps 里代码段是 `/memfd:` 文件背书 r-xp，数据段是匿名 rw/r，solist 不新增节点。
fn local_read_u32(buf: &[u8], off: usize) -> Result<u32> {
    let b = buf.get(off..off + 4).ok_or_else(|| anyhow!("remote-elf: 重定位本地读越界"))?;
    Ok(u32::from_le_bytes(b.try_into().unwrap()))
}

fn local_read_u64(buf: &[u8], off: usize) -> Result<u64> {
    let b = buf.get(off..off + 8).ok_or_else(|| anyhow!("remote-elf: 重定位本地读越界"))?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

fn target_sys_ret(v: u64, is64: bool) -> i64 {
    if is64 {
        return v as i64;
    }
    // ARM32 的 mmap 成功返回值常在高地址（如 0xb7xxxxxx），不能一律按 i32 符号扩展，
    // 否则会把合法指针误判成负数。只有内核 errno 区间 0xffff_f001..=0xffff_ffff 才取负。
    let u = v as u32;
    if u >= 0xffff_f001 { (u as i32) as i64 } else { u as i64 }
}

fn remote_memfd_create(
    wrapper: &TraceeWrapper,
    libc_base: usize,
    memfd_addr: Option<usize>,
    syscall_addr: Option<usize>,
    is64: bool,
) -> Result<i32> {
    let flags = (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as u64;
    let call = |flags: u64| -> Result<i64> {
        let ret = if let Some(addr) = memfd_addr {
            wrapper.call(addr, args!(b"\0".as_slice(), flags), Some(libc_base))?
        } else if let Some(addr) = syscall_addr {
            // aarch64 SYS_memfd_create=279；ARM EABI=385（NDK asm/unistd-eabi.h）。
            // 不能直接用 libc 常量：注入器本身可能是 64 位，但目标是 32 位进程。
            let nr = if is64 { 279u64 } else { 385u64 };
            wrapper.call(addr, args!(nr, b"\0".as_slice(), flags), Some(libc_base))?
        } else {
            bail!("remote-elf: 目标 libc 无 memfd_create/syscall");
        };
        Ok(target_sys_ret(ret, is64))
    };
    let mut fd = call(flags)?;
    if fd == -libc::EINVAL as i64 {
        // 老内核不支持 MFD_ALLOW_SEALING：降级为仅 CLOEXEC，密封步骤随后也会降级。
        fd = call(libc::MFD_CLOEXEC as u64)?;
    }
    if fd < 0 { bail!("remote-elf: memfd_create 返回 {fd}"); }
    Ok(fd as i32)
}

/// 将逐页权限表合并为连续同权限区间。`pages` 必须按 vaddr 升序；
/// 文件背书页被跳过留下的空洞会自然拆成前后两段，绝不会跨空洞合并。
fn coalesce_page_prots(pages: &[(usize, u64)], ps: usize) -> Vec<(usize, usize, u64)> {
    let mut out: Vec<(usize, usize, u64)> = Vec::new();
    for &(v, want) in pages {
        if let Some((start, len, prot)) = out.last_mut() {
            if *prot == want && start.checked_add(*len) == Some(v) {
                *len += ps;
                continue;
            }
        }
        out.push((v, ps, want));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn remote_file_back_page(
    wrapper: &TraceeWrapper,
    libc_base: usize,
    start: usize,
    page_len: usize,
    bytes: &[u8],
    memfd_addr: Option<usize>,
    syscall_addr: Option<usize>,
    ftruncate_addr: usize,
    write_addr: usize,
    fcntl_addr: Option<usize>,
    close_addr: usize,
    mmap_addr: usize,
    is64: bool,
) -> Result<()> {
    if bytes.len() != page_len {
        bail!("remote-elf: PF_X 页长度不一致 bytes={} page_len={page_len}", bytes.len());
    }
    let fd = remote_memfd_create(wrapper, libc_base, memfd_addr, syscall_addr, is64)?;
    let result = (|| -> Result<()> {
        let ret = wrapper.call(ftruncate_addr, args!(fd, page_len as u64), Some(libc_base))?;
        let r = target_sys_ret(ret, is64);
        if r != 0 { bail!("remote-elf: memfd ftruncate 返回 {r}"); }
        // 目标页已预留并 mprotect(RW)。一次 process_vm_writev 把整段内容放进目标进程，
        // 再让目标侧 write(fd, start+written, remaining) 直接读该段写 memfd；
        // 不再借 16 KiB 目标栈中转，常规路径只有 1 次 write 系统调用。
        let n = process_vm_writev(
            wrapper.pid(),
            &[IoSlice::new(bytes)],
            &[RemoteIoVec { base: untag(start), len: page_len }],
        )?;
        if n != page_len {
            bail!("remote-elf: PF_X 段 process_vm_writev 返回 {n}，期望 {page_len}");
        }
        let mut written = 0usize;
        while written < page_len {
            let remaining = page_len - written;
            let ret = wrapper.call(
                write_addr,
                args!(fd, untag(start).wrapping_add(written) as u64, remaining as u64),
                Some(libc_base),
            )?;
            let n = target_sys_ret(ret, is64);
            if n <= 0 {
                bail!("remote-elf: memfd write 返回 {n}（written={written} remaining={remaining}）");
            }
            let n = n as usize;
            if n > remaining {
                bail!("remote-elf: memfd write 超长返回 {n}，remaining={remaining}");
            }
            written += n;
        }
        if let Some(fcntl) = fcntl_addr {
            let seals = (libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK) as u64;
            let ret = wrapper.call(fcntl, args!(fd, libc::F_ADD_SEALS as u64, seals), Some(libc_base))?;
            let r = target_sys_ret(ret, is64);
            if r != 0 {
                // 密封是尽力而为：GKI 上可能 EPERM/EBUSY/EINVAL，不阻断文件背书。
                tlog(format!("[{}] remote memfd F_ADD_SEALS 降级: rc={r}", wrapper.pid()));
            }
        }
        let ret = wrapper.call(
            mmap_addr,
            args!(
                start as u64,
                page_len as u64,
                (libc::PROT_READ | libc::PROT_EXEC) as u64,
                (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
                fd as u64,
                0u64
            ),
            Some(libc_base),
        )?;
        let got = target_sys_ret(ret, is64);
        if got < 0 || got as usize != start {
            bail!("remote-elf: memfd MAP_FIXED 返回 {got}，期望 {start:#x}");
        }
        Ok(())
    })();
    // 成功映射后 fd 也必须立即关闭；失败分支同样关闭，绝不留 /proc/<pid>/fd 残留。
    let _ = wrapper.call(close_addr, args!(fd), Some(libc_base));
    result
}

/// v0.5.0：1.34 MB 载荷的进程内零拷贝缓存。
/// 缓存键为路径；指纹用 `(mtime_ns, len)`，命中时只做 Arc 引用计数递增。
struct CachedPayload {
    mtime_ns: i128,
    len: u64,
    bytes: Arc<Vec<u8>>,
}

static PAYLOAD_BLOB_CACHE: OnceLock<RwLock<HashMap<String, CachedPayload>>> =
    OnceLock::new();

fn payload_stamp(path: &str) -> std::io::Result<(i128, u64)> {
    let md = std::fs::metadata(path)?;
    let mtime_ns = match md.modified()?.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    };
    Ok((mtime_ns, md.len()))
}

/// 读取载荷字节并缓存。文件缺失时清掉旧条目并返回原始 `io::Error`；
/// 指纹变化时重读并原子替换缓存。读取期间文件被替换则不写入新缓存，
/// 避免把半新半旧的内容绑定到旧指纹。
fn load_payload_bytes_cached(path: &str) -> Result<Arc<Vec<u8>>> {
    let cache = PAYLOAD_BLOB_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    let (mtime_ns, len) = match payload_stamp(path) {
        Ok(stamp) => stamp,
        Err(err) => {
            cache.write().unwrap_or_else(|e| e.into_inner()).remove(path);
            return Err(err.into());
        }
    };

    {
        let guard = cache.read().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(path) {
            if entry.mtime_ns == mtime_ns && entry.len == len {
                return Ok(Arc::clone(&entry.bytes));
            }
        }
    }

    let bytes = match std::fs::read(path) {
        Ok(bytes) => Arc::new(bytes),
        Err(err) => {
            cache.write().unwrap_or_else(|e| e.into_inner()).remove(path);
            return Err(err.into());
        }
    };

    // 读后再核对一次指纹；文件在 stat/read 之间被替换时不缓存本轮数据。
    if bytes.len() as u64 == len
        && payload_stamp(path)
            .map(|(now, now_len)| now == mtime_ns && now_len == len)
            .unwrap_or(false)
    {
        let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            path.to_string(),
            CachedPayload {
                mtime_ns,
                len,
                bytes: Arc::clone(&bytes),
            },
        );
    }
    Ok(bytes)
}

/// 同一份 ELF 的解析结果缓存。只有 `PAYLOAD_BLOB_CACHE` 返回同一个 Arc 时
/// 才复用 `RemoteImage`；载荷缓存因文件变化重建后，Arc 指针不同，解析结果自动重算。
struct CachedBridge {
    data: Arc<Vec<u8>>,
    image: Arc<RemoteImage>,
}

static BRIDGE_CACHE: OnceLock<Mutex<HashMap<String, CachedBridge>>> = OnceLock::new();

/// v0.5.7：导入符号解析计划缓存。
///
/// 键 = (桥接库路径, 位宽, 载荷缓冲首地址)。载荷文件变化会让
/// `load_payload_bytes_cached` 重建 `Arc<Vec<u8>>`，首地址随之改变，
/// 旧计划自然失效 —— 与 `BRIDGE_CACHE` 的 `Arc::ptr_eq` 同源，不需要额外版本号。
/// 值 = 符号名 → (解析它的库名, 该库内偏移)，下次注入直接 `基址 + 偏移`。
type ImportPlanKey = (String, bool, usize);
static IMPORT_PLAN: OnceLock<Mutex<HashMap<ImportPlanKey, HashMap<String, (String, usize)>>>> =
    OnceLock::new();

fn cached_bridge(path: &str) -> Result<(Arc<Vec<u8>>, Arc<RemoteImage>)> {
    let data = load_payload_bytes_cached(path)?;
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        bail!("remote-elf: not an ELF");
    }
    let cache = BRIDGE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(path) {
            if Arc::ptr_eq(&entry.data, &data) {
                return Ok((Arc::clone(&entry.data), Arc::clone(&entry.image)));
            }
        }
    }

    let image = Arc::new(RemoteImage::parse(&data)?);
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(
        path.to_string(),
        CachedBridge {
            data: Arc::clone(&data),
            image: Arc::clone(&image),
        },
    );
    Ok((data, image))
}
