
/// 原子写回 allow.list：写临时文件 + fsync + rename，避免读到半截内容。
fn atomic_write_allow(allow_path: &str, entries: &[String]) -> std::io::Result<()> {
    use std::io::Write;
    let mut content = String::from("# Vector-ZD scope (pushed by vectord via scope.sock)\n");
    for e in entries {
        content.push_str(e.trim());
        content.push('\n');
    }
    let tmp = format!("{allow_path}.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, allow_path)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    mtime: Option<std::time::SystemTime>,
}

fn file_stamp(path: &str) -> Option<FileStamp> {
    let md = std::fs::metadata(path).ok()?;
    Some(FileStamp { len: md.len(), mtime: md.modified().ok() })
}

/// v0.2.6：轻量元数据防抖；R5 起由 inotify/30s 兜底事件触发，不再 1.5s 轮询。
/// 首次触发必须读盘；之后只有 `(len, mtime)` 变化才允许 `read_to_string`。
struct HotreloadWatch {
    paths: Vec<String>,
    last: Vec<Option<FileStamp>>,
    initialized: bool,
}

impl HotreloadWatch {
    fn new(paths: Vec<String>) -> Self {
        let last = vec![None; paths.len()];
        Self { paths, last, initialized: false }
    }

    /// 已启用模块变化时重建监听集合；路径集合不变则只做常规比对。
    fn replace_paths(&mut self, paths: Vec<String>) {
        if self.paths != paths {
            self.paths = paths;
            self.last = vec![None; self.paths.len()];
            self.initialized = false;
        }
    }

    fn changed(&mut self) -> bool {
        let mut changed = !self.initialized;
        self.initialized = true;
        for (i, path) in self.paths.iter().enumerate() {
            let cur = file_stamp(path);
            if cur != self.last[i] {
                self.last[i] = cur;
                changed = true;
            }
        }
        changed
    }
}

/// `scopes/` 目录、分类状态与每个已启用模块的独立作用域文件。
/// 目录 mtime 覆盖文件创建/删除，单文件 mtime 覆盖 WebUI 原地改写。
fn module_scope_watch_paths(modules: &[String]) -> Vec<String> {
    module_scope_watch_paths_for(state_dir(), modules)
}

fn module_scope_watch_paths_for(state: &str, modules: &[String]) -> Vec<String> {
    let scopes_dir = format!("{state}/scopes");
    let mut out = vec![
        scopes_dir.clone(),
        format!("{state}/module_categories.state"),
    ];
    for id in modules {
        let id = id.trim();
        if safe_module_scope_id(id) && !common::scope::is_framework_module(id) {
            out.push(format!("{scopes_dir}/{id}.list"));
        }
    }
    out
}

/// inotify 需要监听的是父目录，而不是单个文件：WebUI/包管理器常用
/// `rename` 原子替换，只有父目录的 IN_MOVED_TO/IN_CREATE 才能 100% 捕获。
fn hotreload_watch_dirs(state: &str, modules: &[String]) -> Vec<String> {
    let mut dirs = BTreeSet::new();
    if std::path::Path::new(state).is_dir() {
        dirs.insert(state.to_string());
    }
    let scopes = format!("{state}/scopes");
    if std::path::Path::new(&scopes).is_dir() {
        dirs.insert(scopes.clone());
    }
    if let Some(parent) = std::path::Path::new(PACKAGES_LIST).parent() {
        let p = parent.to_string_lossy().to_string();
        if parent.is_dir() {
            dirs.insert(p);
        }
    }
    for path in module_scope_watch_paths_for(state, modules) {
        if let Some(parent) = std::path::Path::new(&path).parent() {
            let p = parent.to_string_lossy().to_string();
            if parent.is_dir() {
                dirs.insert(p);
            }
        }
    }
    dirs.into_iter().collect()
}

/// inotify 事件掩码：文件写完、原子移动落地、新建、删除、属性变化。
const INOTIFY_MASK: libc::c_uint = libc::IN_CLOSE_WRITE
    | libc::IN_MOVED_TO
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_ATTRIB;

/// RAII inotify fd：`OwnedFd` 在 drop 时自动 close，避免热重载任务退出时泄漏。
struct InotifyFd {
    inner: OwnedFd,
}

impl InotifyFd {
    fn new() -> std::io::Result<Self> {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            inner: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }
}

impl AsRawFd for InotifyFd {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.as_raw_fd()
    }
}

fn add_inotify_watch(fd: RawFd, dir: &str) -> bool {
    let Ok(c_dir) = CString::new(dir) else {
        return false;
    };
    let wd = unsafe { libc::inotify_add_watch(fd, c_dir.as_ptr(), INOTIFY_MASK) };
    wd >= 0
}

/// 运行态输出文件不参与热重载。inotify 监听整个 state 目录时，
/// `runtime_state`（含 .tmp + rename）、`*.log`、`scope_detail` 等写盘会
/// 反过来唤醒自己，形成自唤醒风暴；这里按事件文件名直接丢弃。
fn inotify_name_relevant(name: &[u8]) -> bool {
    if name.is_empty() {
        return true;
    }
    let name = match name.iter().position(|b| *b == 0) {
        Some(pos) => &name[..pos],
        None => name,
    };
    let text = String::from_utf8_lossy(name);
    if text.contains(".tmp") {
        return false;
    }
    const IGNORED_PREFIXES: &[&str] = &[
        "runtime_state", "scope_detail", "quarantine.state",
        "circuit_open.state", "reload_count", "lsposed_uids.list",
        "zn_modules.list", "seed.log", "hotreload.log",
    ];
    if IGNORED_PREFIXES.iter().any(|p| text.starts_with(p)) {
        return false;
    }
    !text.ends_with(".log")
}

/// 非阻塞排空 inotify 缓冲区。返回本批"真实配置"事件数；
/// 纯运行态输出事件被过滤，调用方据此直接 `continue`，不触发防抖与重算。
fn drain_inotify(fd: RawFd) -> usize {
    let mut relevant = 0usize;
    let mut buf = [0u8; 4096];
    let header = std::mem::size_of::<libc::inotify_event>();
    loop {
        let n = unsafe {
            libc::read(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n <= 0 {
            break;
        }
        let mut off = 0usize;
        while off + header <= n as usize {
            let ev = unsafe { &*(buf.as_ptr().add(off) as *const libc::inotify_event) };
            let name_len = ev.len as usize;
            let name_start = off + header;
            let name_end = name_start.saturating_add(name_len);
            if name_len > 0 && name_end <= n as usize {
                let name = unsafe {
                    std::slice::from_raw_parts(buf.as_ptr().add(name_start), name_len)
                };
                if inotify_name_relevant(name) {
                    relevant += 1;
                }
            } else if name_len == 0 {
                relevant += 1;
            }
            off = name_end;
            off = (off + 3) & !3;
        }
    }
    relevant
}


/// v0.2.8：SIGUSR1 零中断热重载。复用 hotreload 的同一套解析/写盘/写 map 函数，
/// 不杀 zloader、不重启 companion、不重新 attach eBPF，仅刷新作用域与状态文件。
fn refresh_scope_from_disk(reason: &str) -> Result<(usize, usize, usize)> {
    let map = SCOPE_MAP.get().context("SCOPE_MAP not initialized")?;
    let state = state_dir().to_string();
    let allow_path = format!("{state}/allow.list");
    let deny_path = format!("{state}/{}", common::scope::DENY_LIST_NAME);
    let expand_path = format!("{state}/expand_external_scope.flag");
    let allow_all_path = format!("{state}/allow_all.flag");

    let allow_text = std::fs::read_to_string(&allow_path).unwrap_or_default();
    let packages_text = std::fs::read_to_string(PACKAGES_LIST).unwrap_or_default();
    let deny_text = std::fs::read_to_string(&deny_path).unwrap_or_default();
    let _ = deny_text; // deny 由 scope_plan 内部读同一路径，保持规则单一来源
    let expand_external = std::path::Path::new(&expand_path).exists()
        || common::scope::expand_flag_present(common::scope::AUTO_EXPAND_EXTERNAL_FLAG);
    let allow_all_flag = std::path::Path::new(&allow_all_path).exists();

    let plan = scope_plan(&allow_text, expand_external);
    refresh_lsposed_uids(&plan.base_entries, &packages_text, reason);
    write_scope_detail(&plan, &packages_text);
    let (wanted_keys, mut want_allow_all) = parse_scope_keys(&plan.merged, &packages_text);
    want_allow_all |= allow_all_flag;
    refresh_umount_mode();
    refresh_umount_manifest();
    let umount_mode = current_umount_mode();
    let umount_keys: HashSet<i32> = match umount_mode {
        UmountMode::Custom => current_umount_uids().iter().map(|uid| *uid | UID_KEY_TAG).collect(),
        UmountMode::Global => current_umount_excluded_uids().iter().map(|uid| *uid | UID_KEY_TAG).collect(),
        UmountMode::Off => HashSet::new(),
    };
    let (added, removed, total) = {
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        apply_scope_map(&mut guard, &wanted_keys, want_allow_all, &umount_keys,
                        umount_mode == UmountMode::Global)
    };
    // T4：作用域热更新完成后原子构建新策略页并切换句柄；派生侧只读新页零 IPC。
    refresh_global_policy();

    let log_path = format!("{state}/seed.log");
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = writeln!(f, "[{reason}] applied: added={added} removed={removed} total={total} allow_all={want_allow_all} uids={} denied={} expand_external={}",
            wanted_keys.len(), plan.denied.len(), plan.expand_external);
    }
    info!("[{reason}] applied added={added} removed={removed} total={total} allow_all={want_allow_all} denied={}", plan.denied.len());
    Ok((added, removed, total))
}

fn bump_reload_count() -> usize {
    let n = RELOAD_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    let path = format!("{}/reload_count", state_dir());
    let _ = std::fs::write(path, format!("{n}\n"));
    n
}

fn init_reload_count() {
    if let Ok(text) = std::fs::read_to_string(format!("{}/reload_count", state_dir())) {
        if let Ok(n) = text.trim().parse::<usize>() {
            RELOAD_COUNT.store(n, Ordering::Relaxed);
        }
    }
}

fn handle_soft_reload() {
    crate::integrity::check_or_fuse("pre_reload");
    let n = bump_reload_count();
    let cleared = crate::quarantine::reset();
    if cleared > 0 {
        crate::loader::tlog(format!("[sigusr1] quarantine cleared: {cleared} entry(s)"));
    }
    refresh_zn_manifest();
    set_lifecycle(LIFECYCLE_RELOADING);
    publish_runtime_state();
    crate::loader::tlog(format!("[sigusr1] soft reload #{n}: refresh scope without restart"));
    match refresh_scope_from_disk("sigusr1") {
        Ok((added, removed, total)) => {
            set_lifecycle(if CIRCUIT_OPEN.load(Ordering::Relaxed) {
                LIFECYCLE_CIRCUIT_OPEN
            } else {
                LIFECYCLE_ACTIVE
            });
            publish_runtime_state();
            crate::loader::tlog(format!(
                "[sigusr1] reload #{n} done: added={added} removed={removed} total={total}"
            ));
        }
        Err(err) => {
            set_lifecycle(if CIRCUIT_OPEN.load(Ordering::Relaxed) {
                LIFECYCLE_CIRCUIT_OPEN
            } else {
                LIFECYCLE_ACTIVE
            });
            publish_runtime_state();
            crate::loader::tlog(format!("[sigusr1] reload #{n} failed: {err:#}"));
        }
    }
}
