/// 桥接库必须无动态 PT_TLS / DT_TEXTREL，否则一级路径在 ARM32/ARM64 上都不安全。
/// 返回 Ok 时只能说明"结构上允许自研加载"，不代表一定启用。




/// v0.2.6：第一层私有 ELF 装载晋升为默认路径。
///
/// 只有两个明确的“人在环”回退信号会关闭它：
///   1. `use_system_linker.flag` 存在（WebUI 一键换挡）；
///   2. 环境变量 `ZLOADER_USE_ELF_LOADER=0`（调试/应急）。
///
/// `ZLOADER_USE_ELF_LOADER=1` 仍保留为强制私有装载的显式信号，但默认值
/// 不再是 false —— 未配置任何开关的设备也走私有 ELF loader。
pub(crate) fn use_elf_loader_enabled() -> bool {
    if system_linker_enabled() {
        return false;
    }
    match std::env::var_os("ZLOADER_USE_ELF_LOADER") {
        Some(v) if v == "0" => false,
        _ => true,
    }
}

/// 应急开关探测：`use_system_linker.flag` 强制回退标准 linker。
///
/// v0.2.6 起本函数是 `use_elf_loader_enabled()` 的权威回退判定；仍然兼容
/// `ZLOADER_USE_SYSTEM_LINKER=1` 和 `ZLOADER_VARDIR`（宿主单测/临时档位）。
fn system_linker_enabled() -> bool {
    if std::env::var_os("ZLOADER_USE_SYSTEM_LINKER").is_some_and(|v| v == "1") {
        return true;
    }
    let mut candidates: Vec<String> = Vec::new();
    if let Some(v) = std::env::var_os("ZLOADER_VARDIR") {
        let v = std::path::Path::new(&v);
        if !v.as_os_str().is_empty() {
            candidates.push(v.join("use_system_linker.flag").to_string_lossy().into_owned());
        }
    }
    for p in [
        format!("{}/use_system_linker.flag", crate::monitor::state_dir()),
        "/dev/.zloader/lsposed/use_system_linker.flag".to_string(),
        "/debug_ramdisk/zloader-lsposed/use_system_linker.flag".to_string(),
        "/data/adb/modules/zloader_core/use_system_linker.flag".to_string(),
        "/data/adb/zloader-probe/use_system_linker.flag".to_string(),
    ] {
        candidates.push(p);
    }
    candidates.iter().any(|p| std::path::Path::new(p).exists())
}

fn remote_dlopen(wrapper: &mut TraceeWrapper, bridge: &str) -> Result<()> {
    remote_dlopen_with_preinit(wrapper, bridge, None)
}

fn remote_dlopen_with_preinit(
    wrapper: &mut TraceeWrapper,
    bridge: &str,
    preinit: Option<PreInitBootCfg>,
) -> Result<()> {
    debug!("remote dlopen: {bridge}");

    // v0.6.4-121：linker 布局采用「特征定位 → 标准路径回退 → 安全降级」；
    // compat::begin 已在启动期把非特征布局写入 linker_layout_fallback 事件，
    // 这里只记录策略以便注入日志追溯，不阻断标准/回退加载链。
    if let Some(detail) = crate::compat::linker_layout_degrade_detail() {
        debug!("[{}] linker layout degraded: {detail}", wrapper.pid());
    }

    // v0.6.4-127：按 125 稳定链路恢复私有 ELF 装载失败的安全回退保护，
    // 普通加载路径继续走 memfd + 系统 dlopen，避免实验性 loader 阻断注入。
    // P1 的 native ZN pre-init 仍要求私有 ELF 装载成功，失败时显式报错不静默丢清单。
    if use_elf_loader_enabled() {
        tlog(format!(
            "[{}] default loader path: private ELF loader",
            wrapper.pid()
        ));
        match remote_elf_load(wrapper, bridge, preinit.as_ref()) {
            Ok(()) => return Ok(()),
            Err(err) => {
                if preinit.is_some() {
                    tlog(format!(
                        "[{}] private ELF load failed (native ZN pre-init requires private ELF loader): {err:#}",
                        wrapper.pid()
                    ));
                    return Err(err).with_context(|| format!("native ZN private ELF load failed for {bridge}"));
                }
                tlog(format!(
                    "[{}] private ELF load failed (private ELF loader enabled), fallback to standard linker: {err:#}",
                    wrapper.pid()
                ));
            }
        }
    } else {
        tlog(format!(
            "[{}] use_system_linker.flag enabled, using standard linker",
            wrapper.pid()
        ));
    }
    if preinit.is_some() {
        bail!("native ZN pre-init 需要私有 ELF loader，显式 system linker 模式不支持");
    }

    // 默认路径：memfd + android_dlopen_ext（系统 linker 标准装载），失败再回退路径 dlopen。
    // 成功时 maps 里只有 `/memfd: (deleted)`（空名，v0.1-beta3 起），
    // 不再出现 `/dev/.zloader/lsposed/...`；zygote fork 出的每个 App 都继承这份
    // 匿名映射，检测方拿不到任何可追溯的路径。失败就回退真实路径，功能优先。
    match remote_dlopen_memfd(wrapper, bridge) {
        Ok(handle) => {
            wrapper.dyn_handle = handle;
            wrapper.dyn_name = PathBuf::from(bridge)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            tlog(format!(
                "[{}] memfd dlopen ok: {bridge} (handle={handle:#x})",
                wrapper.pid()
            ));
            return Ok(());
        }
        Err(err) => {
            tlog(format!(
                "[{}] memfd 加载失败，回退路径 dlopen: {err:#}",
                wrapper.pid()
            ));
        }
    }

    // ---- 回退路径：原来的按路径 dlopen ----
    let libc_base = wrapper.find_module("libc.so")?.1;

    let dlopen_addr = wrapper.find_symbol_addr("libdl.so", "dlopen")?;
    let dlerror_addr = wrapper.find_symbol_addr("libdl.so", "dlerror")?;

    fn dlerror(wrapper: &TraceeWrapper, func: usize) -> Result<()> {
        let error = wrapper.call(func, &[], None)?;
        let error = wrapper.read_string(error as _)?;

        Err(anyhow!(error))
    }

    let handle = wrapper.call(dlopen_addr, args!(bridge.unix(), libc::RTLD_LAZY), Some(libc_base))?;

    if handle == 0 {
        dlerror(wrapper, dlerror_addr)?;
    }

    wrapper.dyn_handle = handle;
    wrapper.dyn_name = PathBuf::from(bridge)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();

    // update maps after dlopen
    wrapper.update_maps()?;

    Ok(())
}

/// v0.2：把 `.so` 以 memfd 形式注入目标进程，再用 `android_dlopen_ext` 从 fd 加载。
///
/// 全部动作都在目标进程内完成，注入器只负责读本地文件：
///   1. `syscall(SYS_memfd_create, "", 0)` —— 目标进程内建无名 inode；
///   2. `mmap(NULL, len, RW, PRIVATE|ANON)` —— 目标进程内的中转缓冲区；
///   3. `process_vm_writev` 一次性把整个 `.so` 写进缓冲区；
///   4. 循环 `write(fd, buf+off, ...)` 落进 memfd；
///   5. `android_dlopen_ext("/anon.so", RTLD_NOW, {USE_LIBRARY_FD, fd})`；
///   6. `munmap` + `close` —— fd 表里也不留无名 inode。
///
/// 名字为什么是空串：v0.1-beta2 用过 `"jit-cache"`，与 ART 自己创建的 JIT 代码
/// 缓存撞名，maps 里会出现两个不同 inode 的同名映射，既暴露异常又让自检失效。
/// 详见 `common::memfd`。
///
/// 为什么不用 `dlopen("/proc/self/fd/N")`：bionic 会先做 namespace 路径校验，
/// `/proc/self/fd` 不在 zygote 的 permitted paths 里，直接被拒；
/// `ANDROID_DLEXT_USE_LIBRARY_FD` 才是 linker 官方给 fd 留的旁路。
///
/// 任何一步失败都返回 Err 并清理已经拿到的资源，由调用方回退到路径 dlopen。
fn remote_dlopen_memfd(wrapper: &mut TraceeWrapper, path: &str) -> Result<u64> {
    let data = load_payload_bytes_cached(path)?;
    if data.is_empty() {
        bail!("{path} 为空");
    }

    let arch = wrapper.tracee.arch;
    let libc_base = wrapper.find_module("libc.so")?.1;

    let syscall_addr = wrapper.find_symbol_addr("libc.so", "syscall")?;
    let mmap_addr = wrapper.find_symbol_addr("libc.so", "mmap")?;
    let write_addr = wrapper.find_symbol_addr("libc.so", "write")?;
    let close_addr = wrapper.find_symbol_addr("libc.so", "close")?;
    let munmap_addr = wrapper.find_symbol_addr("libc.so", "munmap")?;
    let dlopen_ext = wrapper.find_symbol_addr("libdl.so", "android_dlopen_ext")?;

    // SYS_memfd_create：asm-generic 是 279（aarch64 直接用），
    // 32 位 ARM EABI 是 385。两个数都在 stable UAPI 里。
    let nr_memfd: u64 = match arch {
        Arch::A32 => 385,
        Arch::A64 => 279,
    };

    let fd = wrapper.call(
        syscall_addr,
        args!(nr_memfd, MEMFD_NAME_C.to_vec(), 0u64),
        Some(libc_base),
    )? as i64;
    if fd < 0 {
        bail!("memfd_create 返回 {fd}");
    }
    let fd = fd as u64;

    // v0.2.0：按运行时页大小对齐（4 KB / 16 KB 设备都正确）。
    // 旧实现写死 `(data.len() + 0xfff) & !0xfff`，16 KB 页设备上 mmap 长度不足一页，
    // 尾部超出 memfd 尺寸 → 目标进程 SIGBUS。
    let len = common::conceal::align_up(data.len(), common::conceal::page_size()) as u64;
    let buf = wrapper.call(
        mmap_addr,
        args!(0u64, len, 3u64, 0x22u64, (-1i64) as u64, 0u64),
        Some(libc_base),
    )? as i64;
    if buf <= 0 {
        let _ = wrapper.call(close_addr, args!(fd), Some(libc_base));
        bail!("mmap 返回 {buf}");
    }
    let buf = buf as u64;

    let cleanup = |w: &TraceeWrapper| {
        let _ = w.call(munmap_addr, args!(buf, len), Some(libc_base));
        let _ = w.call(close_addr, args!(fd), Some(libc_base));
    };

    // 3. 整块写进目标进程的匿名缓冲区（root 对已 ptrace 的目标可写）
    if let Err(err) = process_vm_writev(
        wrapper.pid(),
        &[IoSlice::new(data.as_slice())],
        &[RemoteIoVec { base: untag(buf as usize), len: data.len() }],
    ) {
        cleanup(wrapper);
        return Err(err.into());
    }

    // 4. 缓冲区 -> memfd（write 可能短写，必须循环）
    let mut off = 0usize;
    while off < data.len() {
        let n = match wrapper.call(
            write_addr,
            args!(fd, buf + off as u64, (data.len() - off) as u64),
            Some(libc_base),
        ) {
            Ok(n) => n as i64,
            Err(err) => {
                cleanup(wrapper);
                return Err(err);
            }
        };
        if n <= 0 {
            cleanup(wrapper);
            bail!("write 返回 {n}（off={off}）");
        }
        off += n as usize;
    }

    // 5. 从 fd 加载。filename 只是个占位 soname，内核 maps 显示的是 memfd 的 dentry。
    //    空 filename 会被 bionic 当成"主可执行文件"，所以这里必须给非空串。
    let info = ext_info_bytes(arch, fd as i32);
    let handle = match wrapper.call(
        dlopen_ext,
        args!(MEMFD_SONAME.to_vec(), 2u64, info),
        Some(libc_base),
    ) {
        Ok(h) => h,
        Err(err) => {
            cleanup(wrapper);
            return Err(err);
        }
    };

    cleanup(wrapper);

    if handle == 0 {
        bail!("android_dlopen_ext 返回 null");
    }

    wrapper.update_maps()?;
    Ok(handle)
}

/// `android_dlextinfo` 的按位宽序列化。
///
/// 结构（bionic `link.h`）：
/// ```c
/// struct android_dlextinfo {
///   uint64_t flags;
///   void*    reserved_addr;
///   size_t   reserved_size;
///   int      relro_fd;
///   int      library_fd;
///   off64_t  library_fd_offset;
///   void*    library_namespace;
/// };
/// ```
/// 64 位：8+8+8+4+4+8+8 = 48；
/// 32 位 ARM EABI：`long long` 8 字节对齐 → 8+4+4+4+4+8+4 = 36，
/// 结构体整体按 8 对齐补到 40。写错一个字节，linker 会把 fd 当成 namespace 指针。
fn ext_info_bytes(arch: Arch, fd: i32) -> Vec<u8> {
    let mut v = Vec::with_capacity(48);
    v.extend_from_slice(&0x10u64.to_le_bytes()); // ANDROID_DLEXT_USE_LIBRARY_FD
    match arch {
        Arch::A64 => {
            v.extend_from_slice(&0u64.to_le_bytes()); // reserved_addr
            v.extend_from_slice(&0u64.to_le_bytes()); // reserved_size
            v.extend_from_slice(&0i32.to_le_bytes()); // relro_fd
            v.extend_from_slice(&fd.to_le_bytes()); // library_fd (offset 28)
            v.extend_from_slice(&0i64.to_le_bytes()); // library_fd_offset
            v.extend_from_slice(&0u64.to_le_bytes()); // library_namespace
        }
        Arch::A32 => {
            v.extend_from_slice(&0u32.to_le_bytes()); // reserved_addr
            v.extend_from_slice(&0u32.to_le_bytes()); // reserved_size
            v.extend_from_slice(&0i32.to_le_bytes()); // relro_fd
            v.extend_from_slice(&fd.to_le_bytes()); // library_fd (offset 20)
            v.extend_from_slice(&0i64.to_le_bytes()); // library_fd_offset (offset 24)
            v.extend_from_slice(&0u32.to_le_bytes()); // library_namespace (offset 32)
            while v.len() < 40 {
                v.push(0);
            }
        }
    }
    v
}

fn unmap_uprobes(wrapper: &TraceeWrapper) -> Result<()> {
    // v0.5.7：maps 已改为轻量快照，`[uprobes]` 以路径原文形式存在。
    let uprobes_range = wrapper.maps.iter().find_map(|map| {
        let raw = map.path.as_deref()?;
        let name = raw.trim_start_matches('[').trim_end_matches(']');
        if name == "uprobes" { Some((map.start, map.end)) } else { None }
    });

    if let Some((begin, end)) = uprobes_range {
        let munmap_addr = wrapper.find_symbol_addr("libc.so", "munmap")?;
        let res = wrapper.call(munmap_addr, args!(begin, end - begin), None)?;
        
        if res == 0 {
            debug!("[{}] unmapped uprobes: {begin:x}-{end:x}", wrapper.pid());
        } else {
            error!("[{}] failed to unmap uprobes: {begin:x}-{end:x}", wrapper.pid());
        }
    }
    
    Ok(())
}


/// 注入过程写文件日志。
///
/// 为什么不用 log crate：loader 在 post-fs-data 阶段就被拉起来了，那时 logd 还没就绪，
/// android_logger 写出去的东西直接丢（这解释了为什么之前"注入成功"却一条日志都没有）。
/// 文件日志是唯一可靠的证据。
///
/// 目录只建一次：文件句柄由 `TlogWriter` 长期复用，目录仅在首次打开或日志轮转
/// 后重开时兜底创建，不再每次注入都 `create_dir_all`。
pub fn tlog(msg: impl AsRef<str>) {
    use std::sync::OnceLock;

    const TLOG_PATH: &str = "/data/adb/zloader-vector/inject.log";
    static WRITER: OnceLock<Mutex<TlogWriter>> = OnceLock::new();
    let writer = WRITER.get_or_init(|| Mutex::new(TlogWriter::new(TLOG_PATH)));
    // 锁中毒时仍写一次：日志不能因为一次 panic 永久失声。
    let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
    let _ = w.write_line(&format!("[{}] {}", std::process::id(), msg.as_ref()));
}

/// v0.4.9：`tlog` 的持久 O_APPEND 文件句柄。
///
/// 单次 App 注入会调用 `tlog()` 8~10 次。旧实现每次都 open/write/close，
/// 热路径上白白多出 8~10 组 `openat/close`。这里复用同一个句柄，并每 64 次
/// 或写入失败时用 `stat` 核对 dev/ino，兼容 `service.sh` 的日志轮转。
pub(crate) struct TlogWriter {
    path: PathBuf,
    file: Option<std::fs::File>,
    dev_ino: Option<(u64, u64)>,
    writes: u64,
}

impl TlogWriter {
    pub(crate) fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), file: None, dev_ino: None, writes: 0 }
    }

    fn open(&mut self) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let dev_ino = file.metadata().ok().map(|m| (m.dev(), m.ino()));
        self.file = Some(file);
        self.dev_ino = dev_ino;
        Ok(())
    }

    fn reopen(&mut self) -> std::io::Result<()> {
        self.file = None;
        self.dev_ino = None;
        self.open()
    }

    fn inode_matches(&self) -> bool {
        use std::os::unix::fs::MetadataExt;
        let Some(expected) = self.dev_ino else { return false };
        let Ok(md) = std::fs::metadata(&self.path) else { return false };
        (md.dev(), md.ino()) == expected
    }

    pub(crate) fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        use std::io::Write;

        if self.file.is_none() {
            self.open()?;
        }
        // 日志轮转由 service.sh 在外部完成；每 64 次做一次轻量 inode 核对。
        if self.writes % 64 == 0 && !self.inode_matches() {
            self.reopen()?;
        }
        let write_result = {
            let file = self.file.as_mut().expect("opened above");
            file.write_all(line.as_bytes()).and_then(|_| file.write_all(b"\n"))
        };
        match write_result {
            Ok(()) => {
                self.writes = self.writes.wrapping_add(1);
                Ok(())
            }
            Err(first) => {
                // 句柄可能已被外部轮转成孤儿 inode；重开后再试一次。
                self.reopen()?;
                let file = self.file.as_mut().expect("reopened above");
                file.write_all(line.as_bytes()).and_then(|_| file.write_all(b"\n"))?;
                self.writes = self.writes.wrapping_add(1);
                let _ = first;
                Ok(())
            }
        }
    }
}

/// v0.4.9：缓存失效用的轻量文件指纹（mtime 纳秒 + 长度）。
///
/// 只 stat、不读文件；App 冷启动热路径上用它判断 packages.list / scopes 是否变化。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub(crate) mtime_ns: u128,
    pub(crate) len: u64,
}

pub(crate) fn file_stamp(path: &Path) -> Option<FileStamp> {
    let md = std::fs::metadata(path).ok()?;
    let mtime_ns = md
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos();
    Some(FileStamp { mtime_ns, len: md.len() })
}

/// v0.4.5：主框架状态 ID 跟随 `primary_framework.id`；无文件时保留旧版
/// `vector_zd` 兜底，兼容尚未写入 id 的滚动升级窗口。
fn active_primary_framework_id() -> Option<String> {
    crate::monitor::active_primary_framework_id()
}

/// `hits=` 第 4 段的解析：老文件没有这一段时返回空。
fn parse_hits_field(field: &str) -> Vec<String> {
    let Some(rest) = field.strip_prefix("hits=") else {
        return Vec::new();
    };
    rest.split(',')
        .map(|s| sanitize_hit(s, 48))
        .filter(|s| !s.is_empty() && !is_placeholder_hit(s))
        .take(MAX_HITS)
        .collect()
}

/// 命中进程标识上限，防止状态文件被长进程名撑爆。
const MAX_HITS: usize = 6;

/// 命中标签一律清洗成单行、无分隔符、无 NUL 的短串。
///
/// 状态文件是 `|` 分隔的纯文本：标签里混进 `|`、`,`、换行或 NUL 会把整行
/// 结构撑坏，历史脏数据也可能带着这些字节，所以入口和读回两条路都过这里。
fn sanitize_hit(raw: &str, max: usize) -> String {
    raw.trim()
        .chars()
        .map(|c| match c {
            '|' | ',' | '\n' | '\r' | '\0' => '/',
            c if c.is_control() => '/',
            c => c,
        })
        .take(max)
        .collect()
}

/// 失败原因同走一套清洗：单行、无分隔符、无控制字符、长度封顶。
fn sanitize_reason(raw: &str) -> String {
    sanitize_hit(raw, 60)
}

fn note_hit(hits: &mut Vec<String>, hit: &str) {
    let clean = sanitize_hit(hit, 48);
    if clean.is_empty() || is_placeholder_hit(&clean) || hits.iter().any(|h| *h == clean) {
        return;
    }
    if hits.len() >= MAX_HITS {
        return;
    }
    hits.push(clean);
}

/// zygote / usap 占位名：注入窗口里这些进程还没执行 `setArgV0`，
/// `/proc/<pid>/cmdline` 读到的仍是父进程名字。绝不能写进 `hits=`。
const PLACEHOLDER_PROC_NAMES: [&str; 6] =
    ["zygote", "zygote64", "usap32", "usap64", "app_zygote", "webview_zygote"];

fn is_placeholder_proc_name(name: &str) -> bool {
    PLACEHOLDER_PROC_NAMES.iter().any(|p| name == *p)
}

/// `hits=` 里历史遗留的占位命中（如 `app:zygote64`）。
fn is_placeholder_hit(hit: &str) -> bool {
    hit.rsplit(':').next().is_some_and(|name| is_placeholder_proc_name(name.trim()))
}

fn partition_of_pkg(pkg: &str) -> &'static str {
    if pkg.contains("providers.media") {
        "media_fuse"
    } else {
        "app"
    }
}

/// 归到一个分区标签：`core_system:system_server`、
/// `media_fuse:com.android.providers.media.module`、`app:<包名>`。
///
/// v0.6.0-R2（Bug 1）：**优先用调用方解析好的真实身份**。`SpecializeCommon`
/// 停点处子进程还没 `exec` 完、也没执行 `setArgV0`，`/proc/<pid>/cmdline`
/// 仍是 `zygote64`；旧实现据此把 MediaProvider 的注入记成 `app:zygote64`，
/// 直接导致 early_boot_check 误报漏注。只有调用方拿不到包名时才回退读
/// `/proc`，并且显式过滤 zygote/usap 占位名。
fn process_hit_tag(pid: i32, pkg: Option<&str>, is_server: bool) -> Option<String> {
    if is_server {
        return Some("core_system:system_server".to_string());
    }
    if let Some(pkg) = pkg.map(str::trim).filter(|p| !p.is_empty()) {
        if !is_placeholder_proc_name(pkg) {
            return Some(format!("{}:{pkg}", partition_of_pkg(pkg)));
        }
    }
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let first = raw.split(|b| *b == 0).next()?;
    let name = std::str::from_utf8(first).ok()?.trim();
    if name.is_empty() || is_placeholder_proc_name(name) {
        return None;
    }
    Some(format!("{}:{name}", partition_of_pkg(name)))
}

/// v0.2.6：把目标进程 `ZLB_TRACE_BUF` 里的模块加载结果汇总到 root 侧
/// `/data/adb/zloader-vector/module_status.state`。
///
/// 目标 App 侧仍然只写自己的匿名 trace 缓冲，零文件 I/O、零新增 SELinux
/// 访问；落盘动作全部发生在 root 的 zloader 进程里。
/// 从 trace 行中提取 `signal=...` / `sig=...` 归一为信号名。
fn extract_trace_signal(line: &str) -> Option<String> {
    for key in ["signal=", "sig="] {
        if let Some(pos) = line.find(key) {
            let rest = &line[pos + key.len()..];
            let sig: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
            if !sig.is_empty() { return Some(sig); }
        }
    }
    None
}

/// v0.6.4-121：module_status.state 中结构化事件行的上限。
const MAX_STATUS_EVENTS: usize = 32;

/// module_status.state 的统一写锁（模块条目录入与兼容层降级事件追加共用）。
static MODULE_STATUS_LOCK: Mutex<()> = Mutex::new(());

/// 清理事件字段：禁止破坏 `|` 分隔符与换行注入，并限制长度。
fn sanitize_event_field(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| match c {
            '|' | '\n' | '\r' | '\0' => ' ',
            c => c,
        })
        .collect();
    cleaned.trim().chars().take(max_chars).collect()
}

/// 统一事件行：`@event|<kind>|<id>|<reason>|<detail>`。
fn normalize_status_event(kind: &str, id: &str, reason: &str, detail: &str) -> String {
    format!(
        "@event|{}|{}|{}|{}",
        sanitize_event_field(kind, 24),
        sanitize_event_field(id, 48),
        sanitize_event_field(reason, 32),
        sanitize_event_field(detail, 120)
    )
}

/// v0.6.5-130：解析模块生命周期事件并写入 recent_events.jsonl。
/// 输入 `compat_event|module_lifecycle|<id>|<reason>|module_id=.. pkg=.. pid=.. stage=..`。
fn parse_trace_lifecycle_fields(line: &str) -> Option<(String, String, String, i32, String, String)> {
    let trimmed = line.trim();
    let pos = trimmed.find("compat_event|module_lifecycle|")?;
    let rest = &trimmed[pos + "compat_event|module_lifecycle|".len()..];
    let mut parts = rest.splitn(3, '|');
    let module_id = parts.next()?.trim().to_string();
    let reason = parts.next()?.trim().to_string();
    let detail = parts.next().unwrap_or("").trim().to_string();
    if module_id.is_empty() || reason.is_empty() {
        return None;
    }
    let mut pkg = String::new();
    let mut pid = 0i32;
    let mut stage = String::new();
    for token in detail.split_whitespace() {
        if let Some(v) = token.strip_prefix("pkg=") {
            pkg = v.to_string();
        } else if let Some(v) = token.strip_prefix("pid=") {
            pid = v.parse().unwrap_or(0);
        } else if let Some(v) = token.strip_prefix("stage=") {
            stage = v.to_string();
        }
    }
    if stage.is_empty() {
        stage = "unknown".to_string();
    }
    Some((module_id, reason, pkg, pid, stage, detail))
}

/// 解析目标进程 trace 中的结构化事件：`compat_event|<kind>|<id>|<reason>|<detail>`。
fn parse_trace_compat_event(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let pos = trimmed.find("compat_event|")?;
    let rest = &trimmed[pos + "compat_event|".len()..];
    let mut parts = rest.splitn(4, '|');
    let kind = parts.next()?.trim();
    let id = parts.next()?.trim();
    let reason = parts.next()?.trim();
    let detail = parts.next().unwrap_or("").trim();
    if kind.is_empty() || reason.is_empty() {
        return None;
    }
    Some(normalize_status_event(kind, id, reason, detail))
}

/// 从既有 state 中捞出合法的 `@event|` 行，保序去重并保留最新 MAX_STATUS_EVENTS 条。
fn collect_status_event_lines(old: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in old.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("@event|") else { continue };
        let mut parts = rest.splitn(4, '|');
        let (Some(kind), Some(id), Some(reason)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let detail = parts.next().unwrap_or("");
        if kind.trim().is_empty() || reason.trim().is_empty() {
            continue;
        }
        let normalized = normalize_status_event(kind, id, reason, detail);
        if !out.iter().any(|x| x == &normalized) {
            out.push(normalized);
        }
    }
    if out.len() > MAX_STATUS_EVENTS {
        out.drain(0..out.len() - MAX_STATUS_EVENTS);
    }
    out
}

fn push_status_event(events: &mut Vec<String>, event: String) {
    if !events.iter().any(|x| x == &event) {
        events.push(event);
    }
    if events.len() > MAX_STATUS_EVENTS {
        events.drain(0..events.len() - MAX_STATUS_EVENTS);
    }
}

/// v0.6.4-121：供 compat / linker / boot 等兼容层记录结构化降级事件。
/// 与模块状态共用原子替换与锁，事件追加不会吞掉已有模块状态。
pub(crate) fn append_module_status_event(kind: &str, id: &str, reason: &str, detail: &str) {
    let event = normalize_status_event(kind, id, reason, detail);
    if event.ends_with("||") {
        return;
    }
    let _guard = MODULE_STATUS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = format!("{}/module_status.state", crate::monitor::state_dir());
    let old = std::fs::read_to_string(&path).unwrap_or_default();
    let mut events = collect_status_event_lines(&old);
    push_status_event(&mut events, event);
    let mut lines: Vec<String> = old
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with("@event|")
        })
        .map(|l| l.to_string())
        .collect();
    lines.extend(events);
    if lines.is_empty() {
        return;
    }
    let mut body = lines.join("\n");
    body.push('\n');
    if let Some(dir) = std::path::Path::new(&path).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = format!("{path}.tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

fn merge_module_status(old: &str, text: &str, primary_framework: &str, hit: Option<&str>) -> Option<String> {
    use std::collections::BTreeMap;

    let primary_framework = primary_framework.to_string();

    #[derive(Default)]
    struct Entry {
        ok: bool,
        count: u64,
        reason: String,
        /// v0.6.0：实际命中的目标进程，形如 `core_system:system_server`。
        hits: Vec<String>,
    }

    let mut map: BTreeMap<String, Entry> = BTreeMap::new();
    let old_was_nonempty = !old.trim().is_empty();
    let mut events = collect_status_event_lines(old);

    // 只接受完整的 ok/fail 记录。旧版 `fail|` 的空原因记录属于脏数据，
    // 必须在合并阶段丢弃，否则升级后 WebUI 会继续显示 Unknown。
    for line in old.lines() {
        if line.trim_start().starts_with("@event|") {
            continue;
        }
        let mut it = line.splitn(4, '|');
        let (Some(id), Some(state), Some(detail)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        let hits_field = it.next().unwrap_or("");
        if id.is_empty() {
            continue;
        }
        // 第 4 段是 v0.6.0 才有的 `hits=...`；老文件没有这一段，按空处理，
        // 保证滚动升级时旧状态不丢。
        let hits = parse_hits_field(hits_field);
        let id = if id == "LSPosed" { primary_framework.as_str() } else { id };
        match state {
            "ok" => {
                map.insert(
                    id.to_string(),
                    Entry {
                        ok: true,
                        count: detail.trim().parse().unwrap_or(0),
                        reason: String::new(),
                        hits,
                    },
                );
            }
            "fail" => {
                let reason = sanitize_reason(detail);
                if reason.is_empty() {
                    continue;
                }
                map.insert(
                    id.to_string(),
                    Entry {
                        ok: false,
                        count: 0,
                        reason,
                        hits,
                    },
                );
            }
            _ => continue,
        }
    }

    for line in text.lines() {
        if let Some(event) = parse_trace_compat_event(line) {
            push_status_event(&mut events, event);
        }
        let Some(start) = line.find("mod[") else { continue };
        let rest = &line[start + 4..];
        let Some(end) = rest.find("]:") else { continue };
        let id = rest[..end].trim();
        if id.is_empty() {
            continue;
        }
        let id = if id == "LSPosed" { primary_framework.as_str() } else { id };
        let msg = rest[end + 2..].trim().trim_start_matches(':').trim();

        if msg.starts_with("dlopen ok") {
            // 注意：entry 只能在这个分支内创建。白名单跳过、ABI 跳过、
            // dlclose、entry ok 等跟踪行都不是加载失败，绝不能污染状态表。
            let entry = map.entry(id.to_string()).or_insert_with(Entry::default);
            entry.ok = true;
            entry.count = entry.count.saturating_add(1);
            entry.reason.clear();
            if let Some(hit) = hit {
                note_hit(&mut entry.hits, hit);
            }
        } else if msg.contains("dlopen FAILED") {
            let reason = msg.split_once("err=").map(|(_, r)| r).unwrap_or(msg).trim();
            let short: String = sanitize_reason(reason);
            let entry = map.entry(id.to_string()).or_insert_with(Entry::default);
            entry.ok = false;
            entry.count = 0;
            entry.reason = if short.is_empty() { "dlopen failed".to_string() } else { short };
        } else if msg.contains("entry PANIC") || msg.contains("pre callback PANIC")
            || msg.contains("post PANIC") || msg.contains("pras FAILED") || msg.contains("prss FAILED")
            || msg.contains("TIMEOUT") || msg.contains("SIGNAL")
        {
            // F8：记录模块 entry / preAppSpecialize 失败原因与信号，供 WebUI 归因展示。
            let mut short = sanitize_reason(msg);
            if short.is_empty() { short = "module callback failed".to_string(); }
            if let Some(sig) = extract_trace_signal(line) {
                let with_sig = format!("signal={sig} {short}");
                short = with_sig.chars().take(60).collect();
            }
            let entry = map.entry(id.to_string()).or_insert_with(Entry::default);
            entry.ok = false;
            entry.count = 0;
            entry.reason = short;
        }
        // 其他所有 mod[...]: 跟踪行一律不创建、不修改条目。
    }

    // v0.6.5-130：把 trace 里的模块生命周期事件同步写入 recent_events.jsonl。
    for line in text.lines() {
        if let Some((module_id, reason, ev_pkg, ev_pid, stage, detail)) =
            parse_trace_lifecycle_fields(line)
        {
            let uid = if ev_pid > 0 { crate::monitor::proc_uid_for_event(ev_pid) } else { 0 };
            crate::monitor::record_lifecycle_event_to(
                crate::monitor::state_dir(),
                &module_id,
                &ev_pkg,
                ev_pid,
                uid,
                &stage,
                &reason,
                &detail,
            );
        }
    }

    if map.is_empty() && events.is_empty() {
        // 旧文件里可能只有历史 `fail|` 脏行。返回空串表示需要原子清空；
        // 旧文件本来就不存在/为空时返回 None，完全不做磁盘 I/O。
        return if old_was_nonempty { Some(String::new()) } else { None };
    }

    let mut body = String::new();
    for (id, entry) in &map {
        let hits = if entry.hits.is_empty() {
            String::new()
        } else {
            format!("|hits={}", entry.hits.join(","))
        };
        if entry.ok {
            body.push_str(&format!("{id}|ok|{}{hits}\n", entry.count.max(1)));
        } else {
            body.push_str(&format!("{id}|fail|{}{hits}\n", entry.reason));
        }
    }
    for event in &events {
        body.push_str(event);
        body.push('\n');
    }
    Some(body)
}

fn update_module_status(text: &str, pid: i32, pkg: Option<&str>, is_server: bool) {
    let _guard = MODULE_STATUS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let primary_framework = active_primary_framework_id().unwrap_or_else(|| "vector_zd".to_string());

    let path = format!("{}/module_status.state", crate::monitor::state_dir());
    let old = std::fs::read_to_string(&path).unwrap_or_default();
    let hit = process_hit_tag(pid, pkg, is_server);
    let Some(body) = merge_module_status(&old, text, &primary_framework, hit.as_deref()) else {
        return;
    };

    if let Some(dir) = std::path::Path::new(&path).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = format!("{path}.tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

///
/// 典型用法是「每个非目标进程都会走到」的分支（filtered out、maps 扫描明细、
/// 每次 fork 的跟踪输出）。默认静默，排查时 `touch /data/adb/zloader-vector/debug.flag`
/// 再重启注入器即可全部看到，不需要重新刷模块。
///
/// **必须是宏，不能是函数**：写成 `tlog_debug!(...)` 时，`format!` 在
/// 调用点就先求值了 —— 开关关着也照样分配一次 String。宏把格式化放进
/// `debug_enabled()` 判断之内，默认配置下热路径真正零堆分配。
///
/// 用法与 `format!` 完全一致：`tlog_debug!("[{}] filtered out", tracee.pid);`
#[cfg(feature = "zld-debug")]
macro_rules! tlog_debug {
    ($($arg:tt)*) => {
        if common::logcfg::debug_enabled() {
            tlog(format!($($arg)*));
        }
    };
}

/// 普通版在编译期移除高噪逐次注入 debug 日志；Debug 版保留 debug.flag trace 开关。
#[cfg(not(feature = "zld-debug"))]
macro_rules! tlog_debug {
    ($($arg:tt)*) => {{ () }};
}

/// 读 `/proc/<pid>/status` 里的 `TracerPid`。
///
/// 返回 `None` = 进程已退出或没有权限读（此时不告警，避免误报）。
/// `Some(0)` = 目标当前没有被任何进程 ptrace —— 这才是"未调试"的真实状态。
fn tracer_pid_of(pid: i32) -> Option<i32> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))
        .and_then(|value| value.trim().parse().ok())
}


/// 从目标进程读出 bridge 的 ZLB_TRACE_BUF，写进 inject.log。
///
/// bridge 在 system_server 里既写不了 logcat（早期丢）也写不了任何文件
/// （SELinux 全挡，连 AVC 都不报），所以让 root 侧用 ptrace 直接读内存。
fn dump_bridge_trace(
    wrapper: &TraceeWrapper,
    tracee: &Tracee,
    library: &str,
    trace_buf_addr: Option<usize>,
    trace_len_addr: Option<usize>,
    uid: Option<u32>,
    ident: Option<(&str, bool)>,
) {
    let buf_addr = match trace_buf_addr {
        Some(addr) => addr,
        None => match wrapper.find_symbol_addr(library, "ZLB_TRACE_BUF") {
            Ok(addr) => addr,
            Err(_) => {
                tlog_debug!("[{}] trace: no symbol", tracee.pid);
                return;
            }
        },
    };
    let len_addr = match trace_len_addr {
        Some(addr) => addr,
        None => match wrapper.find_symbol_addr(library, "ZLB_TRACE_LEN") {
            Ok(addr) => addr,
            Err(_) => {
                tlog_debug!("[{}] trace: no len symbol", tracee.pid);
                return;
            }
        },
    };
    // 32 位下 ZLB_TRACE_LEN 是 4 字节；用 peek 会连相邻数据一起读进来，
    // 长度变成天文数字（虽然下面有 8192 上限，但会白读一大段无效内存）。
    //
    // v0.3.0：普通 App 可以在 after_specialize 后通过 munmap 把整段 bridge 回收。
    // 这时调用方 3 秒前保存的 ZLB_TRACE_BUF/LEN 地址已经不在进程地址空间，
    // process_vm_readv 返回 EFAULT/EIO。这里安静跳过，不能把正常自卸载误报成注入失败。
    let len = match if tracee.arch == Arch::A32 {
        tracee.peek32(len_addr).map(|v| v as usize)
    } else {
        tracee.peek(len_addr).map(|v| v as usize)
    } {
        Ok(v) => v.min(8192),
        Err(err) => {
            let _ = &err;
            tlog_debug!("[{}] trace: skipped (bridge trace buffer unavailable: {err})", tracee.pid);
            return;
        }
    };
    tlog_debug!("[{}] trace: len={len}", tracee.pid);
    if len == 0 {
        return;
    }

    let mut out = Vec::with_capacity(len);
    let mut off = 0usize;
    while off < len {
        match tracee.peek(buf_addr + off) {
            Ok(word) => {
                let bytes = word.to_le_bytes();
                let take = (len - off).min(8);
                out.extend_from_slice(&bytes[..take]);
                off += 8;
            }
            Err(_) => break,
        }
    }
    if let Ok(text) = std::str::from_utf8(&out) {
        // v0.2.6：先在 root 侧汇总 module_status.state，再决定是否把明细写进
        // inject.log。状态透明不依赖 debug.flag，默认路径也能看到 ✓/✗。
        let (pkg, is_server) = ident.unwrap_or(("", false));
        update_module_status(text, tracee.pid.as_raw(), Some(pkg).filter(|p| !p.is_empty()), is_server);
        if let Some(uid) = uid {
            if text.contains("prss ok") {
                crate::quarantine::clear_pending_start(uid);
            }
            for notice in crate::quarantine::note_trace(tracee.pid.as_raw(), text, uid) {
                if notice.newly_quarantined {
                    tlog(format!(
                        "[quarantine] module={} uid={} reason={} failures={}/{}",
                        notice.module, notice.uid, notice.reason,
                        notice.failures, crate::quarantine::FAILURE_THRESHOLD
                    ));
                } else {
                    tlog_debug!(
                        "[quarantine] module={} uid={} reason={} failures={}/{} (not latched)",
                        notice.module, notice.uid, notice.reason,
                        notice.failures, crate::quarantine::FAILURE_THRESHOLD
                    );
                }
            }
        }
        if common::logcfg::debug_enabled() {
            for line in text.lines() {
                tlog(format!("[{}]   | {line}", tracee.pid));
            }
        }
    }
}


/// 目标进程是不是 system_server（loader 是 root，能读 cmdline）


/// v0.3.8 P0：3 秒延时二次 PTRACE_ATTACH 只允许 system_server 走。
///
/// 普通 App 在 tracepoint/uprobe 的首次注入窗口内已经同步读过一次
/// `ZLB_TRACE_BUF`，再在 3 秒后 attach 会与 App 自己的线程（尤其
/// `probe-group-*`）产生 ptrace 竞争，RMX5060 上实测触发 SIGABRT。
/// 第三方模块也不再有例外：它们的状态同样由首次同步读带回。
fn should_schedule_late_trace(is_server: bool) -> bool {
    is_server
}

/// 每个目标进程只安排一次 late-trace，避免重复注入/重试时叠加 attach。
fn schedule_late_trace_once(pid: i32, library: String, trace_buf_addr: Option<usize>, trace_len_addr: Option<usize>) {
    if trace_buf_addr.is_none() || trace_len_addr.is_none() {
        tlog(format!("[{pid}] late-trace skipped: ZLB_TRACE_BUF/LEN address unavailable"));
        return;
    }
    static SCHEDULED: OnceLock<Mutex<HashSet<i32>>> = OnceLock::new();
    let scheduled = SCHEDULED.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = scheduled.lock().unwrap_or_else(|e| e.into_inner());
    if !guard.insert(pid) {
        return;
    }
    drop(guard);

    tlog_debug!("[{pid}] scheduled late-trace in 3s (private-safe addresses)");
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(3));
        dump_trace_later(pid, &library, trace_buf_addr, trace_len_addr);
    });
}


/// poss 窗口的延时重读。
///
/// Vector 在 specialize 阶段一个 api hook 都不调（§2.28.18 实证），
/// 真正的服务代理安装发生在 after_specialize（poss）里 —— 那时 SpecializeCommon
/// 已经返回、我们的 trampoline 触发 module.poss(...)。
/// 注入器这时已经 detach 了，所以要延时重新 attach 一次，把缓冲区再读一遍。
fn dump_trace_later(pid: i32, library: &str, trace_buf_addr: Option<usize>, trace_len_addr: Option<usize>) {
    // v0.2：只有"当前确实没人 trace"才允许二次 attach。
    // 若已经有 tracer（风控轮询、调试器、别的框架），再叠一层会把 TracerPid
    // 从 A 改成我们，既干扰对方，也让"注入后无痕"彻底失效 —— 直接放弃。
    match tracer_pid_of(pid) {
        Some(0) => {}
        other => {
            tlog(format!("[{pid}] late-trace skipped: TracerPid={other:?}"));
            return;
        }
    }

    let tracee = Tracee::new(pid);
    if let Err(err) = tracee.attach() {
        tlog(format!("[{pid}] late-trace: attach failed: {err}"));
        return;
    }

    if let Ok(wrapper) = TraceeWrapper::new(&tracee) {
        tlog(format!("[{pid}] late-trace (poss window):"));
        dump_bridge_trace(&wrapper, &tracee, library, trace_buf_addr, trace_len_addr, None, None);
    }

    // 不在这里显式 detach：交给 Tracee::drop —— 它 detach 后会读回 TracerPid
    // 做自检。这里再 detach 一次，Drop 里的第二次会 ESRCH，白污染日志。
}


#[cfg(test)]
mod module_status_tests {
    use super::merge_module_status;

    #[test]
    fn skip_trace_does_not_create_fail_entry() {
        let out = merge_module_status(
            "",
            "mod[oh_my_keymint]: 未在白名单，跳过\n\
             mod[oh_my_keymint]: no ABI-compatible .so, skip (debug)\n",
            "vector_zd",
            None,
        );
        assert_eq!(out, None, "skip-only trace must not create any entry");
    }

    #[test]
    fn dlopen_ok_preserved_across_later_skip() {
        let out = merge_module_status(
            "",
            "mod[oh_my_keymint]: dlopen ok\n\
             mod[oh_my_keymint]: 未在白名单，跳过\n",
            "vector_zd",
            None,
        );
        assert_eq!(out.as_deref(), Some("oh_my_keymint|ok|1\n"));
    }

    #[test]
    fn dlopen_failed_records_non_empty_reason() {
        let out = merge_module_status(
            "",
            "mod[a]: dlopen FAILED err=foo|bar\n\
             mod[b]: dlopen FAILED\n",
            "vector_zd",
            None,
        )
        .expect("failed modules must produce a body");
        assert!(out.contains("a|fail|foo/bar\n"), "{out}");
        assert!(out.contains("b|fail|dlopen FAILED\n"), "{out}");
    }

    #[test]
    fn hits_record_target_process_per_module() {
        let out = merge_module_status(
            "",
            "mod[zygisk_fusehide]: dlopen ok (index=1)\n",
            "vector_zd",
            Some("media_fuse:com.android.providers.media.module"),
        )
        .unwrap();
        assert_eq!(
            out, "zygisk_fusehide|ok|1|hits=media_fuse:com.android.providers.media.module\n"
        );
    }

    #[test]
    fn hits_accumulate_dedupe_and_survive_legacy_lines() {
        // 老文件没有 hits 段，升级后先保留老命中，再叠加本轮新命中。
        let old = "mod_a|ok|2|hits=core_system:system_server\n";
        let out = merge_module_status(old, "mod[mod_a]: dlopen ok\n", "vector_zd",
                                     Some("core_system:system_server")).unwrap();
        assert_eq!(out, "mod_a|ok|3|hits=core_system:system_server\n");

        let out = merge_module_status(old, "mod[mod_a]: dlopen ok\n", "vector_zd",
                                     Some("app:com.example")).unwrap();
        assert_eq!(
            out, "mod_a|ok|3|hits=core_system:system_server,app:com.example\n"
        );
    }

    #[test]
    fn hits_reject_pipe_and_cap_length() {
        let out = merge_module_status("", "mod[m]: dlopen ok\n", "vector_zd",
                                     Some("app:a|b,c")).unwrap();
        // 竖线和逗号都被换成斜杠，避免破坏 `|` 分隔的结构
        assert!(out.contains("hits=app:a/b/c"), "{out}");
        let long = "x".repeat(80);
        let out = merge_module_status("", "mod[m]: dlopen ok\n", "vector_zd",
                                     Some(long.as_str())).unwrap();
        let hits = out.split("hits=").nth(1).unwrap().trim();
        assert!(hits.chars().count() <= 48, "{hits}");
    }

    #[test]
    fn legacy_empty_fail_is_purged_on_merge() {
        let old = "oh_my_keymint|fail|\nhma_oss_zygisk|ok|8\n";
        let out = merge_module_status(
            old,
            "mod[oh_my_keymint]: no ABI-compatible .so, skip (debug)\n",
            "vector_zd",
            None,
        );
        assert_eq!(out.as_deref(), Some("hma_oss_zygisk|ok|8\n"));

        let only_dirty = "oh_my_keymint|fail|\n";
        assert_eq!(
            merge_module_status(only_dirty, "mod[oh_my_keymint]: 未在白名单，跳过\n", "vector_zd", None),
            Some(String::new()),
            "all-dirty old file must request an atomic clear"
        );
    }

    /// v0.6.0-R2（Bug 1 回归）：历史遗留的 `app:zygote64` 必须在合并时清掉，
    /// 真实包名的命中优先于 `/proc` 占位名。
    #[test]
    fn placeholder_hits_are_purged_and_real_identity_wins() {
        let old = "zygisk_fusehide|ok|3|hits=app:zygote64,media_fuse:com.android.providers.media.module\n";
        let out = merge_module_status(old, "mod[zygisk_fusehide]: dlopen ok\n", "vector_zd", None).unwrap();
        assert_eq!(
            out,
            "zygisk_fusehide|ok|4|hits=media_fuse:com.android.providers.media.module\n"
        );
        // 即便调用方传了占位命中，也不能落盘。
        let out = merge_module_status("", "mod[m]: dlopen ok\n", "vector_zd", Some("app:zygote64")).unwrap();
        assert_eq!(out, "m|ok|1\n");
    }

    #[test]
    fn process_hit_tag_uses_real_identity() {
        // MediaProvider 在 SpecializeCommon 停点处 cmdline 仍是 zygote64，
        // 只有调用方给的真实 pkg 能把它归到 media_fuse。
        assert_eq!(
            super::process_hit_tag(-1, Some("com.android.providers.media.module"), false).as_deref(),
            Some("media_fuse:com.android.providers.media.module")
        );
        assert_eq!(
            super::process_hit_tag(-1, Some("com.example.app"), false).as_deref(),
            Some("app:com.example.app")
        );
        assert_eq!(
            super::process_hit_tag(-1, Some("android"), true).as_deref(),
            Some("core_system:system_server")
        );
        // 占位名不能当身份用；pid 不存在时只能拿不到标签。
        assert_eq!(super::process_hit_tag(-1, Some("zygote64"), false), None);
        assert_eq!(super::process_hit_tag(-1, None, false), None);
    }

    /// v0.6.0-R2 属性测试 1/5：状态合并与命中标签。
    /// 800 组随机样本，固定种子，零外部依赖。
    #[test]
    fn prop_merge_module_status_invariants() {
        use super::{is_placeholder_hit, merge_module_status, MAX_HITS};
        use crate::loader::prop_support::Rng;

        const IDS: [&str; 5] = ["mod_a", "LSPosed", "zygisk_fusehide", "oh_my_keymint", ""];
        const PARTS: [&str; 4] = ["app", "media_fuse", "core_system", "weird"];
        const NAMES: [&str; 6] = [
            "zygote64", "zygote", "usap32", "com.android.providers.media.module",
            "com.example.app", "system_server",
        ];
        let alphabet = b"abZ09_-.:|, \n\0/()";

        let mut rng = Rng::new(0x5EED_0A60_0001);
        for case in 0..800usize {
            let mut old = String::new();
            for _ in 0..rng.below(4) {
                let id = IDS[rng.below(IDS.len())];
                match rng.below(3) {
                    0 => old.push_str(&format!("{id}|ok|{}\n", rng.below(7))),
                    1 => {
                        let reason = rng.string(alphabet, 10).replace('\n', "");
                        old.push_str(&format!("{id}|fail|{reason}\n"));
                    }
                    _ => {
                        let hits = rng.string(alphabet, 24).replace('\n', "");
                        old.push_str(&format!("{id}|ok|1|hits={hits}\n"));
                    }
                }
            }

            let mut text = String::new();
            for _ in 0..rng.below(4) {
                let id = IDS[rng.below(IDS.len())];
                match rng.below(4) {
                    0 => text.push_str(&format!("mod[{id}]: dlopen ok\n")),
                    1 => {
                        let err = rng.string(alphabet, 12).replace('\n', "");
                        text.push_str(&format!("mod[{id}]: dlopen FAILED err={err}\n"));
                    }
                    2 => text.push_str(&format!("mod[{id}]: 未在白名单，跳过\n")),
                    _ => text.push_str(&format!("noise {}\n", rng.string(alphabet, 6).replace('\n', ""))),
                }
            }

            let hit = if rng.bool() {
                Some(format!(
                    "{}:{}",
                    PARTS[rng.below(PARTS.len())],
                    NAMES[rng.below(NAMES.len())]
                ))
            } else {
                None
            };

            let out = merge_module_status(&old, &text, "vector_zd", hit.as_deref());
            let Some(body) = out else { continue };

            assert!(!body.contains('\0'), "case {case}: NUL leaked: {body:?}");
            assert!(!body.contains(":zygote"), "case {case}: placeholder hit: {body:?}");
            assert!(!body.contains(":usap"), "case {case}: placeholder hit: {body:?}");

            let mut seen_ids = std::collections::HashSet::new();
            for line in body.lines() {
                let mut it = line.splitn(4, '|');
                let id = it.next().unwrap_or("");
                let state = it.next().unwrap_or("");
                let detail = it.next().unwrap_or("");
                let extra = it.next().unwrap_or("");
                assert!(!id.is_empty(), "case {case}: empty id in {line:?}");
                assert!(seen_ids.insert(id.to_string()), "case {case}: dup id {id}");
                assert!(state == "ok" || state == "fail", "case {case}: bad state {line:?}");
                if state == "fail" {
                    assert!(!detail.trim().is_empty(), "case {case}: empty fail reason {line:?}");
                }
                if let Some(hits) = extra.strip_prefix("hits=") {
                    let items: Vec<&str> = hits.split(',').filter(|s| !s.is_empty()).collect();
                    assert!(items.len() <= MAX_HITS, "case {case}: too many hits {line:?}");
                    let unique: std::collections::HashSet<&str> = items.iter().copied().collect();
                    assert_eq!(unique.len(), items.len(), "case {case}: dup hits {line:?}");
                    for h in items {
                        assert!(!h.contains('|'), "case {case}: pipe in hit {h:?}");
                        assert!(!is_placeholder_hit(h), "case {case}: placeholder {h:?}");
                        assert!(h.chars().count() <= 48, "case {case}: hit too long {h:?}");
                    }
                } else {
                    assert!(extra.is_empty(), "case {case}: junk 4th field {line:?}");
                }
            }

            // 解析 → 序列化 → 再解析必须幂等。空 body 表示"请求原子清空"，
            // 再合并时旧文件已是空串，返回 None（不产生多余磁盘 I/O）同样算幂等。
            let again = merge_module_status(&body, "", "vector_zd", None);
            if body.is_empty() {
                assert_eq!(again, None, "case {case}: empty body must not resurrect rows");
            } else {
                assert_eq!(again.as_deref(), Some(body.as_str()), "case {case}: not idempotent");
            }
        }
    }

    #[test]
    fn lsposed_alias_maps_to_primary_framework() {
        let out = merge_module_status("", "mod[LSPosed]: dlopen ok\n", "vector_zd", None);
        assert_eq!(out.as_deref(), Some("vector_zd|ok|1\n"));
    }
}
