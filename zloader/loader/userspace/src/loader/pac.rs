
fn module_base(pid: i32, needle: &str) -> Option<usize> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    module_base_in(&maps, needle)
}

/// v0.6.0-R2：纯函数版本，供同一次注入复用同一份 maps 文本。
fn module_base_in(maps: &str, needle: &str) -> Option<usize> {
    for line in maps.lines() {
        if !line.contains(needle) {
            continue;
        }
        let mut it = line.split_whitespace();
        let range = it.next()?;
        let _perm = it.next()?;
        let off = it.next()?;
        if off != "00000000" {
            continue;
        }
        let start = range.split('-').next()?;
        return usize::from_str_radix(start, 16).ok();
    }
    None
}

/// SpecializeCommon 的运行时区间 `[start, end)`。符号缺失时返回 `None`（走兜底）。
///
/// 符号解析只做一次并缓存：`.gnu_debugdata` 是 XZ 压缩的迷你符号表，每次
/// App 启动都读盘解压代价太大。首个调用者失败时缓存 `None`，后续直接兜底。
/// 读取 `/proc/<pid>/maps` 中包含当前 `sp` 的可读写栈区间。
///
/// 只接受 `rw` 映射（Guard Page 是 `--`/`---`，不会命中）；返回的 `hi` 是
/// 半开区间末端，帧指针校验必须保证 `fp + 16 <= hi`。
#[allow(dead_code)]
fn rw_stack_range(pid: i32, sp: usize) -> Option<(usize, usize)> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    rw_stack_range_in(&maps, sp)
}

fn rw_stack_range_in(maps: &str, sp: usize) -> Option<(usize, usize)> {
    for line in maps.lines() {
        let mut it = line.split_whitespace();
        let (Some(range), Some(perms)) = (it.next(), it.next()) else { continue };
        if !perms.starts_with("rw") {
            continue;
        }
        let Some((start, end)) = range.split_once('-') else { continue };
        let lo = usize::from_str_radix(start, 16).ok()?;
        let hi = usize::from_str_radix(end, 16).ok()?;
        if sp >= lo && sp < hi && lo < hi {
            return Some((lo, hi));
        }
    }
    None
}

fn spec_range(pid: i32) -> Option<(usize, usize)> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    spec_range_in(&maps, pid)
}

fn spec_range_in(maps: &str, pid: i32) -> Option<(usize, usize)> {
    const LIB: &str = "/system/lib64/libandroid_runtime.so";
    // Itanium C++ ABI 名字修饰：_ZN12_GLOBAL__N_116SpecializeCommonE
    const MANGLED: &str = "_ZN12_GLOBAL__N_116SpecializeCommonE";
    const PLAIN: &str = "SpecializeCommon";

    static SPEC: OnceLock<Option<(usize, usize)>> = OnceLock::new();
    let resolved = *SPEC.get_or_init(|| {
        for prefix in [MANGLED, PLAIN] {
            match symbols::resolve_vaddr_and_size(LIB, prefix) {
                Ok((addr, size)) if addr != 0 => {
                    tlog(format!(
                        "[{pid}] tp: SpecializeCommon 符号命中 `{prefix}` vaddr={addr:#x} size={size:#x}"
                    ));
                    return Some((addr, size));
                }
                Ok((addr, size)) => tlog(format!(
                    "[{pid}] tp: `{prefix}` 解析到 addr={addr:#x} size={size:#x}，地址为 0 跳过"
                )),
                Err(err) => tlog_debug!("[{pid}] tp: `{prefix}` 未命中（{err}）"),
            }
        }
        tlog(format!("[{pid}] tp: 读不到 SpecializeCommon 符号（含 .gnu_debugdata），退回同步 post"));
        None
    });

    let (val, size) = resolved?;
    let _ = pid;
    let base = module_base_in(maps, "libandroid_runtime.so")?;
    let lo = base.wrapping_add(val);
    // st_size==0 的库按 0x2000 兜底：SpecializeCommon 函数体较大，0x800 可能截断。
    let size = if size == 0 { 0x2000 } else { size };
    Some((lo, lo.wrapping_add(size)))
}

#[allow(dead_code)]
fn is_exec_addr(pid: i32, addr: usize) -> bool {
    let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) else {
        return false;
    };
    is_exec_addr_in(&maps, addr)
}

fn is_exec_addr_in(maps: &str, addr: usize) -> bool {
    let a = addr & LOW48;
    for line in maps.lines() {
        let mut it = line.split_whitespace();
        let (Some(range), Some(perm)) = (it.next(), it.next()) else { continue };
        if !perm.contains('x') {
            continue;
        }
        let Some((s, e)) = range.split_once('-') else { continue };
        let (Ok(s), Ok(e)) = (
            usize::from_str_radix(s, 16),
            usize::from_str_radix(e, 16),
        ) else {
            continue;
        };
        if a >= s && a < e {
            return true;
        }
    }
    false
}

/// 读 SpecializeCommon 首指令判断 PAC 形态（`paciasp` / `pacibsp`）。
fn detect_pac_at(tracee: &Tracee, start: usize) -> PacMode {
    let Some(w) = tracee.peek(start).ok() else {
        return PacMode::None;
    };
    match (w & 0xFFFF_FFFF) as u32 {
        0xD503_233F => PacMode::KeyA,
        0xD503_237F => PacMode::KeyB,
        _ => PacMode::None,
    }
}

/// 把 ZLB_TRAMPOLINE 写进 SpecializeCommon 的 LR 槽（PAC 时先在目标进程里签名）。
fn arm_trampoline(
    wrapper: &TraceeWrapper,
    tracee: &Tracee,
    library: &str,
    lr_slot: usize,
    pac: PacMode,
) -> Result<bool> {
    let sym = match wrapper.find_symbol_addr(library, "ZLB_TRAMPOLINE") {
        Ok(v) => v,
        Err(err) => {
            tlog(format!("[{}] tp: 找不到 ZLB_TRAMPOLINE（{err}）", tracee.pid));
            return Ok(false);
        }
    };
    let tramp = tracee.peek(sym)? as usize;
    if tramp == 0 {
        tlog(format!("[{}] tp: ZLB_TRAMPOLINE 未初始化", tracee.pid));
        return Ok(false);
    }
    let fp_spec = lr_slot.wrapping_sub(8);
    let target = match sign_lr(wrapper, library, tramp, pac, fp_spec) {
        Some(t) => t,
        None => return Ok(false),
    };
    tracee.poke(lr_slot, target as u64)?;
    tlog(format!(
        "[{}] tp: trampoline armed fp={fp_spec:#x} lr_slot={lr_slot:#x} -> {target:#x} (pac={})",
        tracee.pid,
        pac.label()
    ));
    Ok(true)
}

/// v0.4.9：最近一次确认存活的 system_server PID。
/// 0 表示未缓存；命中缓存时只需读 `/proc/<pid>/comm` 一次，避免全 `/proc` 扫描。
static SYSTEM_SERVER_PID: AtomicI32 = AtomicI32::new(0);

/// tracepoint 档的目标身份解析。
///
/// uid==1000 必须按进程上下文区分：system_server 由 zygote 直接 fork，
/// comm/cmdline 是 `system_server`；系统 App（如 Settings）虽然也是 uid 1000，
/// 但不能被当成 system_server 覆写 nice_name，否则模块分流会全走 server 分支。
fn resolve_tp_target(pid: i32, uid: u32) -> (String, String, String, bool) {
    if uid == 1000 {
        let comm = proc_text(&format!("/proc/{pid}/comm"));
        let cmdline = proc_text(&format!("/proc/{pid}/cmdline")).replace('\0', " ");
        // system_server 在 setresuid(1000) 之后、RuntimeInit 之前还没 prctl 改名，
        // 只看自己 comm/cmdline 会漏判（真机实测被误判成 com.oplus.healthservice）。
        // 补一条：此刻若没有任何**其他**存活 system_server，则本进程就是它。
        if comm == "system_server"
            || cmdline.contains("system_server")
            || !other_system_server_alive(pid)
        {
            // 当前进程已确认是 system_server：同步缓存，供随后频繁启动的
            // uid=1000 伴随服务快速判定，避免重复扫描 /proc。
            SYSTEM_SERVER_PID.store(pid, Ordering::Relaxed);
            return ("system_server".to_string(), String::new(), String::new(), true);
        }
    }
    match package_of_uid(uid) {
        // packages.list 给了 dataDir / seInfo 就用真实值，模块（hma/fuckgetpriority）
        // 在 tracepoint 档才能像 uprobe 档一样走到核心分支。
        Some((pkg, datadir, seinfo)) => (pkg, datadir, seinfo, false),
        // 反查不到（isolated uid / 未安装完成）：不构造假路径，datadir/seinfo 留空。
        None => (format!("uid{uid}"), String::new(), String::new(), false),
    }
}

/// /proc 里是否已有**别的**存活进程叫 system_server（已改名的那种）。
/// 注入停点在 setresuid 刚返回时，当前进程还没改名，所以要排除自己。
fn other_system_server_alive(self_pid: i32) -> bool {
    // 快速路径：ColorOS/MIUI 的 uid=1000 伴随服务会频繁进这里。缓存里的
    // system_server 仍存活时，只读一次 comm 即可确认，不再遍历 /proc。
    let cached = SYSTEM_SERVER_PID.load(Ordering::Relaxed);
    if cached > 0 && cached != self_pid && proc_text(&format!("/proc/{cached}/comm")) == "system_server" {
        return true;
    }
    if cached > 0 && cached != self_pid {
        // 缓存已失效（system_server 重启/退出），清掉后再扫描。
        SYSTEM_SERVER_PID.store(0, Ordering::Relaxed);
    }

    let Ok(entries) = std::fs::read_dir("/proc") else {
        return true; // 读不到就按"已存在"处理，宁可走 packages.list，不误判 system_server
    };
    for e in entries.flatten() {
        let Ok(p) = e.file_name().to_string_lossy().parse::<i32>() else { continue };
        if p == self_pid {
            continue;
        }
        let comm = proc_text(&format!("/proc/{p}/comm"));
        if comm == "system_server" {
            SYSTEM_SERVER_PID.store(p, Ordering::Relaxed);
            return true;
        }
        let cmd = proc_text(&format!("/proc/{p}/cmdline")).replace('\0', " ");
        if cmd.contains("system_server") {
            SYSTEM_SERVER_PID.store(p, Ordering::Relaxed);
            return true;
        }
    }
    false
}

fn proc_text(path: &str) -> String {
    std::fs::read(path)
        .map(|b| {
            let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
            String::from_utf8_lossy(&b[..end]).trim().to_string()
        })
        .unwrap_or_default()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PackageMeta {
    pub(crate) pkg: String,
    pub(crate) datadir: String,
    pub(crate) seinfo: String,
}

#[derive(Default, Debug)]
pub(crate) struct PackagesCache {
    pub(crate) stamp: Option<FileStamp>,
    pub(crate) by_uid: HashMap<u32, PackageMeta>,
    /// 按 Android app_id（uid % 100_000）索引，供多用户/分身 UID 兜底。
    pub(crate) by_app: HashMap<u32, PackageMeta>,
}

/// v0.4.9：packages.list 的 `(mtime_ns, len)` 指纹 + 内存索引。
/// 每次 App 启动先 stat；不变时 O(1) 读锁查表，不再读 200KB+ 文件和线性扫描。
static PACKAGES_CACHE: OnceLock<RwLock<PackagesCache>> = OnceLock::new();

const PACKAGES_LIST_PATH: &str = "/data/system/packages.list";

fn package_meta_from_line(line: &str) -> Option<(u32, PackageMeta)> {
    let mut it = line.split_whitespace();
    let (Some(pkg), Some(uid_text)) = (it.next(), it.next()) else { return None };
    let uid = uid_text.parse::<u32>().ok()?;
    let _debuggable = it.next();
    let data = it.next().unwrap_or("");
    let se = it.next().unwrap_or("");
    let datadir = if data.starts_with('/') {
        data.to_string()
    } else {
        format!("/data/user/0/{pkg}")
    };
    let seinfo = if se.is_empty() || se.starts_with('@') {
        String::new()
    } else {
        se.to_string()
    };
    Some((uid, PackageMeta { pkg: pkg.to_string(), datadir, seinfo }))
}

pub(crate) fn parse_packages_list(text: &str) -> PackagesCache {
    let mut cache = PackagesCache::default();
    for line in text.lines() {
        let Some((uid, meta)) = package_meta_from_line(line) else { continue };
        cache.by_app.entry(uid % 100_000).or_insert_with(|| meta.clone());
        cache.by_uid.entry(uid).or_insert(meta);
    }
    cache
}

/// 纯查表：先精确 UID；`uid >= 100_000` 未命中时按 app_id 兜底，并按
/// `user_id = uid / 100_000` 构造该用户的数据目录。
pub(crate) fn lookup_package(cache: &PackagesCache, uid: u32) -> Option<PackageMeta> {
    if let Some(meta) = cache.by_uid.get(&uid) {
        return Some(meta.clone());
    }
    if uid >= 100_000 {
        let app_id = uid % 100_000;
        if let Some(meta) = cache.by_app.get(&app_id) {
            let user_id = uid / 100_000;
            let mut out = meta.clone();
            out.datadir = format!("/data/user/{user_id}/{}", meta.pkg);
            return Some(out);
        }
    }
    None
}

/// 读 /data/system/packages.list 反查 uid：返回 `(pkg, datadir, seinfo)`。
///
/// 列序：`pkg uid debuggable dataDir seInfo`（Android 11+）。缓存失效检测只
/// stat `(mtime_ns, len)`；文件删除时清空缓存并返回 None，绝不返回陈旧包名。
fn package_of_uid(uid: u32) -> Option<(String, String, String)> {
    let cache = PACKAGES_CACHE.get_or_init(|| RwLock::new(PackagesCache::default()));
    package_lookup_cached(Path::new(PACKAGES_LIST_PATH), cache, uid)
}

/// 带显式路径/缓存的查表实现：生产走全局缓存，宿主机测试用临时文件验证
/// “命中 → 文件变更 → 自动失效重读”的完整链路。
fn package_lookup_cached(
    path: &Path,
    cache: &RwLock<PackagesCache>,
    uid: u32,
) -> Option<(String, String, String)> {
    let Some(stamp) = file_stamp(path) else {
        *cache.write().unwrap_or_else(|e| e.into_inner()) = PackagesCache::default();
        return None;
    };

    {
        let guard = cache.read().unwrap_or_else(|e| e.into_inner());
        if guard.stamp == Some(stamp) {
            return lookup_package(&guard, uid)
                .map(|meta| (meta.pkg, meta.datadir, meta.seinfo));
        }
    }

    let text = std::fs::read_to_string(path).ok()?;
    let mut fresh = parse_packages_list(&text);
    fresh.stamp = Some(stamp);
    let result = lookup_package(&fresh, uid)
        .map(|meta| (meta.pkg, meta.datadir, meta.seinfo));
    *cache.write().unwrap_or_else(|e| e.into_inner()) = fresh;
    result
}
