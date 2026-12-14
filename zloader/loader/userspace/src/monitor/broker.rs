
/// v1.3.2 P0-B：allow.list 白名单热更新（零重启生效）。
///
/// 开机时 seed_existing_zygotes() 已把白名单 uid 写进 ZYGOTE_PID；但 WebUI 改作用域后
/// 従来只能靠 service.sh 强杀重启 zloader 才生效。这里起一个轻量异步任务，定期检测
/// allow.list（及 packages.list）内容变化，增量 diff eBPF map 里的白名单 key：
///   - 新增的 uid → insert(uid|UID_KEY_TAG, 2)
///   - 取消的 uid → remove(uid|UID_KEY_TAG)
///   - `*` → insert(ALLOW_ALL_KEY, 3) / 取消 → remove(ALLOW_ALL_KEY)
/// 铁律：**只动 value==2/3 的白名单 key，绝不 remove value==1 的 zygote pid**，
/// 否则 zygote 跟踪丢失会让整条注入链静默失效。全程不重启进程，日志追加到 seed.log。
///
/// `map` 由 main 在 uprobe.load()/attach() 之后 take_map 得到（此时 map fd 已固化进
/// eBPF 指令，take 只移走 Rust 侧句柄，不影响已加载程序），MapData 内含 OwnedFd 可 Send。
type ScopeMap = aya::maps::HashMap<aya::maps::MapData, i32, u8>;

/// v0.2.0：热更新与事件侧共享同一份已解析白名单。
/// 事件侧不要再自己读 allow.list 文本——那里可能写的是包名，解析口径必须与
/// `seed`/hotreload 完全一致，否则包名条目会被漏判。
static SCOPE_MAP: std::sync::OnceLock<std::sync::Arc<std::sync::Mutex<ScopeMap>>> =
    std::sync::OnceLock::new();

/// v0.3.4：ZYGOTE_CHILDREN 用户态只读句柄。低 32 位状态、高 32 位 SIGSTOP
/// 时刻；负 key 为内核侧聚合遥测。只在 runtime_state 发布时读，不占热路径磁盘。
type TelemMap = aya::maps::HashMap<MapData, i32, u64>;
static TELEM_MAP: std::sync::OnceLock<std::sync::Arc<std::sync::Mutex<TelemMap>>> =
    std::sync::OnceLock::new();
/// 端到端注入耗时分桶由用户态在 Tracee::drop 时汇总。
static E2E_BUCKETS: [AtomicU64; 5] = [
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0),
];

const PACKAGES_LIST: &str = "/data/system/packages.list";
const SCOPE_SOCK: &str = "/dev/zloader-lsposed/scope.sock";
/// v0.1-beta10：内存态 LSPosed 分流 UID 集合（供 loader.rs 在注入期直接 poke 写入
/// ZLB_WANT_LSPOSED，目标进程不再读取任何清单文件，彻底消除 system_file 规则）。
static LSPOSED_UID_CACHE: std::sync::OnceLock<std::sync::RwLock<HashSet<i32>>> =
    std::sync::OnceLock::new();

pub fn is_lsposed_uid(uid: i32) -> bool {
    if uid == SYSTEM_UID {
        return true;
    }
    LSPOSED_UID_CACHE
        .get()
        .and_then(|lk| lk.read().ok())
        .map(|set| set.contains(&uid))
        .unwrap_or(false)
}

/// 取对端真实凭据（AF_UNIX + SO_PEERCRED，内核在 connect 时写死，对端伪造不了）。
///
/// 自己定义 `struct ucred` 而不是用 `libc::ucred`：Android 的 libc 在不同 NDK 版本里
/// 对它的 cfg 门控不一致，三字段 32 位布局才是内核 ABI 的硬约束。
///
/// v0.1-beta7 热修（修订版）：返回**完整** PeerUcred（pid/uid/gid），不再只取 uid。
/// scope.sock 的准入要按 (uid, gid) 双字段判定 —— 单看 uid 会把 gid=1000 的
/// system_server 与 uid=1000/gid=0 的 vectord 混为一谈（详见热修报告附录 B）。
#[repr(C)]
struct PeerUcred {
    pid: i32,
    uid: u32,
    gid: u32,
}

fn peer_cred(stream: &tokio::net::UnixStream) -> Option<PeerUcred> {
    use std::os::fd::AsRawFd;
    let mut cred = PeerUcred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<PeerUcred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<PeerUcred>() {
        return None;
    }
    Some(cred)
}

/// v1.0.2：需要加载 LSPosed 载荷（Vector-ZD）的 uid 清单。
///
/// allow.list 里混着两类目标：
///   * Vector-ZD 作用域内的 App —— 要 LSPosed；
///   * 仅被第三方 Zygisk 模块（fusehide / keymint / fuckgetpriority…）拉进来的进程 ——
///     **只**要第三方模块，不能把 liblsposed.so 也塞进去。
/// 以前两者共用一份 allow.list，loader 无从区分，只能一律加载 LSPosed，
/// 于是春秋这类检测在纯第三方目标里直接看到
/// `Zygisk detected: loader=/dev/zloader-lsposed/liblsposed.so`。
/// 现在把"要 LSPosed 的 uid"单独摊成一份纯数字清单，loader 按 uid 精确匹配。
const LSPOSED_UIDS: &str = "/dev/zloader-lsposed/lsposed_uids.list";
const LSPOSED_UIDS_TMP: &str = "/dev/zloader-lsposed/.lsposed_uids.list.tmp";
const LSPOSED_UIDS_CONTEXT: &str = "u:object_r:system_file:s0";
/// system_server：无论清单内容如何都必须加载，否则系统服务直接哑火。
const SYSTEM_UID: i32 = 1000;

/// 给文件设 SELinux 标签。用 setxattr 而不是 fork 一个 chcon：
/// 热更新每秒都在跑，fork 的代价和"二进制可能不存在"的风险都不划算。
fn set_selinux_context(path: &str, ctx: &str) -> bool {
    let (Ok(c_path), Ok(c_name)) = (
        CString::new(path),
        CString::new("security.selinux"),
    ) else {
        return false;
    };
    let mut val: Vec<u8> = ctx.as_bytes().to_vec();
    val.push(0);
    unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            val.as_ptr() as *const libc::c_void,
            val.len(),
            0,
        ) == 0
    }
}

/// 从**未经扩白**的 allow.list 条目里算出"该加载 LSPosed"的 uid 集合。
///
/// 入参用 `ScopePlan::base_entries`：只含 Vector-ZD 推下来的 allow.list 条目，
/// 且已过 deny.list；第三方模块的扩白目标不在里面，扩白只影响 eBPF 白名单。
///
/// `*`（放行全部）时无法枚举"任意未来 uid"，退化为 packages.list 里现有的全部
/// uid —— 保持"全放行即全加载"的语义，同时守住纯数字格式。
fn lsposed_uids_from(entries: &[String], packages_text: &str) -> Vec<i32> {
    let mut out: std::collections::BTreeSet<i32> = std::collections::BTreeSet::new();
    out.insert(SYSTEM_UID);

    let mut items: Vec<String> = entries
        .iter()
        .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    for e in &items {
        if let Some(num) = e.strip_prefix("uid:") {
            if let Ok(u) = num.trim().parse::<i32>() {
                out.insert(u);
            }
        }
    }
    let allow_all = items.iter().any(|w| w == "*");
    items.retain(|w| !w.starts_with("uid:") && w != "*");

    for line in packages_text.lines() {
        let mut it = line.split_whitespace();
        let (Some(name), Some(uid)) = (it.next(), it.next().and_then(|v| v.parse::<i32>().ok()))
        else {
            continue;
        };
        if allow_all || items.iter().any(|w| w == name) {
            out.insert(uid);
        }
    }
    out.into_iter().collect()
}

/// 原子发布 lsposed_uids.list。
///
/// 顺序是有讲究的：临时文件写内容 → fsync → 0644 → 打 SELinux 标签 → rename。
/// 目标进程随时可能 `open` 这个文件，直接截断覆写会让它读到半截清单，
/// 那一瞬间的 fork 就会漏掉 LSPosed。rename 是原子替换，读方要么看到旧的，
/// 要么看到新的，不存在中间态。
fn write_lsposed_uids(uids: &[i32]) -> std::io::Result<()> {
    use std::io::Write;

    if let Some(dir) = std::path::Path::new(LSPOSED_UIDS).parent() {
        let _ = std::fs::create_dir_all(dir);
    }

    let mut content = String::with_capacity(uids.len() * 6);
    for u in uids {
        content.push_str(&u.to_string());
        content.push('\n');
    }
    {
        let mut f = std::fs::File::create(LSPOSED_UIDS_TMP)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    // 受注入的 App 进程（untrusted_app）要能读，只能是 0644
    let _ = std::fs::set_permissions(LSPOSED_UIDS_TMP, std::fs::Permissions::from_mode(0o644));
    if !set_selinux_context(LSPOSED_UIDS_TMP, LSPOSED_UIDS_CONTEXT) {
        // 标签没打上不算致命：system_file 是兜底标签，多数情况下父目录的
        // 默认上下文已经是对的。真被拒读时 loader 侧会打 errno 日志。
        warn!("lsposed_uids.list: setxattr({LSPOSED_UIDS_CONTEXT}) 失败");
    }
    std::fs::rename(LSPOSED_UIDS_TMP, LSPOSED_UIDS)
}

/// 由原始条目刷新清单，失败只记日志（分流失效会退回"所有目标都加载 LSPosed"，
/// 宁可多加载也不能让 LSPosed 整体不工作）。
fn refresh_lsposed_uids(entries: &[String], packages_text: &str, tag: &str) {
    let uids = lsposed_uids_from(entries, packages_text);
    // 1) 更新内存缓存（zloader 注入期直接 poke 写入目标进程，零文件访问）
    {
        let lock = LSPOSED_UID_CACHE.get_or_init(|| std::sync::RwLock::new(HashSet::new()));
        if let Ok(mut guard) = lock.write() {
            guard.clear();
            guard.extend(uids.iter().copied());
        }
    }
    // 2) 同步一份 root-only 清单到 state_dir 供 zl_companion 校验
    {
        let root_copy = format!("{}/lsposed_uids.list", state_dir());
        let mut body = String::new();
        for u in &uids {
            body.push_str(&format!("{u}\n"));
        }
        let _ = std::fs::write(&root_copy, body);
    }
    publish_runtime_state();
    match write_lsposed_uids(&uids) {
        Ok(()) => info!("[{tag}] lsposed_uids.list <- {} uid(s): {:?}", uids.len(), uids),
        Err(e) => {
            // 分流清单写不进去 = 除 system_server 外的进程都不再加载 LSPosed，
            // 这是"看起来模块坏了"级别的故障，必须同时落到 seed.log（WebUI 能看）
            warn!("[{tag}] 写 {LSPOSED_UIDS} 失败: {e}");
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(format!("{}/seed.log", state_dir()))
            {
                let _ = writeln!(f, "[{tag}] write {LSPOSED_UIDS} failed: {e}");
            }
        }
    }
}

/// 把一批已过 deny.list 的 allow/扩白条目（uid:N / 包名 / *）解析成 eBPF key。
/// 包名通过 packages.list 映射到 uid；映射不到的包名忽略（不阻塞其余条目）。
fn parse_scope_keys(
    entries: &[String],
    packages_text: &str,
) -> (HashSet<i32>, bool) {
    let mut wanted_keys: HashSet<i32> = HashSet::new();
    let mut want_allow_all = false;

    let mut items: Vec<String> = common::scope::parse_scope_entries(&entries.join("\n"));

    for entry in &items {
        if let Some(num) = entry.strip_prefix("uid:") {
            if let Ok(u) = num.trim().parse::<i32>() {
                wanted_keys.insert(u | UID_KEY_TAG);
            }
        }
    }
    items.retain(|w| !w.starts_with("uid:"));

    if items.iter().any(|w| w == "*") {
        want_allow_all = true;
        items.retain(|w| w != "*");
    }

    for line in packages_text.lines() {
        let mut it = line.split_whitespace();
        let (Some(name), Some(uid)) =
            (it.next(), it.next().and_then(|v| v.parse::<i32>().ok()))
        else {
            continue;
        };
        if items.iter().any(|w| w == name) {
            wanted_keys.insert(uid | UID_KEY_TAG);
        }
    }

    (wanted_keys, want_allow_all)
}

/// v0.3.8：只有达到 100 条量级才值得走 BPF_MAP_UPDATE_BATCH；小批量逐条
/// insert 更省一次 syscall，也避免老内核在 count=1 上返回 EINVAL。
const BATCH_UPDATE_THRESHOLD: usize = 100;
const BPF_MAP_UPDATE_BATCH: u32 = 26;

#[repr(C)]
struct BpfMapBatchAttr {
    in_batch: u64,
    out_batch: u64,
    keys: u64,
    values: u64,
    count: u32,
    map_fd: u32,
    elem_flags: u64,
    flags: u64,
}

static BATCH_PROBE_LOGGED: AtomicBool = AtomicBool::new(false);

fn log_batch_probe(result: &str) {
    if !BATCH_PROBE_LOGGED.swap(true, Ordering::Relaxed) {
        crate::loader::tlog(format!("batch_map_update={result}"));
    }
}

/// 一次 BPF_MAP_UPDATE_BATCH 写入同一 value 的多个 key。返回内核 errno。
fn batch_update_scope<M: IterableMap<i32, u8>>(
    map: &M,
    keys: &[i32],
    value: u8,
) -> std::result::Result<(), i32> {
    if keys.is_empty() {
        return Ok(());
    }
    let values = vec![value; keys.len()];
    let mut attr = BpfMapBatchAttr {
        in_batch: 0,
        out_batch: 0,
        keys: keys.as_ptr() as u64,
        values: values.as_ptr() as u64,
        count: keys.len() as u32,
        map_fd: map.map().fd().as_fd().as_raw_fd() as u32,
        elem_flags: 0,
        flags: 0,
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_UPDATE_BATCH as libc::c_long,
            &mut attr as *mut BpfMapBatchAttr,
            size_of::<BpfMapBatchAttr>() as libc::c_long,
        )
    };
    if rc < 0 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        Ok(())
    }
}

/// v0.4.7：BIT_INJECT / BIT_UMOUNT 正交合并；保留 VAL_ALLOW_ALL 与历史 BIT_LOAD_PRIMARY。
/// 返回 0 表示该 UID key 已无任何作用，应删除。
fn allow_all_value(want_allow_all: bool, umount_all: bool) -> u8 {
    (if want_allow_all { VAL_ALLOW_ALL } else { 0 })
        | (if umount_all { VAL_UMOUNT_ALL } else { 0 })
}

fn merge_scope_bits(cur: u8, want_inject: bool, want_umount: bool) -> u8 {
    let mut next = cur & (VAL_ALLOW_ALL | BIT_LOAD_PRIMARY);
    if want_inject {
        next |= BIT_INJECT;
    }
    if want_umount {
        next |= BIT_UMOUNT;
    }
    next
}

/// 对 ZYGOTE_PID eBPF map 做原子增量增删。
/// 铁律：value==1（zygote pid）一律跳过；UID key 的 BIT_INJECT / BIT_UMOUNT 差分更新。
/// 返回 (added, removed, total_inject_keys)。
fn apply_scope_map(
    map: &mut ScopeMap,
    wanted_keys: &HashSet<i32>,
    want_allow_all: bool,
    umount_keys: &HashSet<i32>,
    umount_all: bool,
) -> (usize, usize, usize) {
    // ALLOW_ALL_KEY 承载两个正交位：放行全部 App（VAL_ALLOW_ALL）与全局卸载
    // （VAL_UMOUNT_ALL）。必须先合并再写，任何一边单独开关都不能互相覆盖。
    let desired_allow = allow_all_value(want_allow_all, umount_all);
    let cur_allow = map.get(&ALLOW_ALL_KEY, 0).unwrap_or(0);
    if desired_allow == 0 {
        if cur_allow != 0 && map.remove(&ALLOW_ALL_KEY).is_ok() {
            // 仅统计影响注入的 ALLOW_ALL，避免把 umount 位变化混入 added/removed。
        }
    } else if cur_allow != desired_allow {
        let _ = map.insert(ALLOW_ALL_KEY, &desired_allow, 0);
    }

    let existing: Vec<i32> = map.keys().filter_map(|k| k.ok()).collect();
    let mut added = 0usize;
    let mut removed = 0usize;

    for key in existing {
        if key == ALLOW_ALL_KEY {
            continue;
        }
        let value = map.get(&key, 0).unwrap_or(0);
        // 只处理 UID key；zygote pid、原生负 key 与遥测负 key 绝不触碰。
        if key & UID_KEY_TAG == 0 || key < 0 {
            continue;
        }
        let want_inject = wanted_keys.contains(&key);
        let want_umount = umount_keys.contains(&key);
        let desired = merge_scope_bits(value, want_inject, want_umount);
        if desired == 0 {
            if map.remove(&key).is_ok() {
                removed += 1;
            }
            continue;
        }
        if desired != value {
            if map.insert(key, &desired, 0).is_ok() {
                if value & BIT_INJECT == 0 && desired & BIT_INJECT != 0 {
                    added += 1;
                }
                if value & BIT_INJECT != 0 && desired & BIT_INJECT == 0 {
                    removed += 1;
                }
            }
        }
    }

    // 新增 key 分两批：只含 BIT_INJECT 的走 batch；带 BIT_UMOUNT 的逐条写，
    // 避免 batch 的统一 value 覆盖掉另一条正交位。
    let mut plain_add_keys: Vec<i32> = Vec::new();
    for key in wanted_keys.iter().chain(umount_keys.iter()) {
        if *key & UID_KEY_TAG == 0 || *key < 0 {
            continue;
        }
        let cur = map.get(key, 0).ok().unwrap_or(0);
        let want_inject = wanted_keys.contains(key);
        let want_umount = umount_keys.contains(key);
        let desired = merge_scope_bits(cur, want_inject, want_umount);
        if cur != 0 || desired == 0 {
            continue;
        }
        if desired & BIT_UMOUNT != 0 {
            if map.insert(*key, &desired, 0).is_ok() && desired & BIT_INJECT != 0 {
                added += 1;
            }
        } else {
            plain_add_keys.push(*key);
        }
    }

    if plain_add_keys.len() >= BATCH_UPDATE_THRESHOLD {
        match batch_update_scope(map, &plain_add_keys, BIT_INJECT) {
            Ok(()) => {
                added += plain_add_keys.len();
                log_batch_probe("ok");
            }
            Err(errno) => {
                log_batch_probe(&format!("fallback(errno={errno})"));
                for key in &plain_add_keys {
                    if map.insert(*key, &BIT_INJECT, 0).is_ok() {
                        added += 1;
                    }
                }
            }
        }
    } else {
        for key in &plain_add_keys {
            if map.insert(*key, &BIT_INJECT, 0).is_ok() {
                added += 1;
            }
        }
    }

    if want_allow_all && map.get(&ALLOW_ALL_KEY, 0).ok().unwrap_or(0) & VAL_ALLOW_ALL == 0 {
        let _ = map.insert(&ALLOW_ALL_KEY, &VAL_ALLOW_ALL, 0);
    }

    let total = map.keys().filter_map(|k| k.ok())
        .filter(|k| {
            let v = map.get(k, 0).ok().unwrap_or(0);
            v & BIT_INJECT != 0 || v & VAL_ALLOW_ALL != 0
        })
        .count();
    SCOPE_COUNT.store(total, Ordering::Relaxed);
    SCOPE_COUNT_READY.store(true, Ordering::Relaxed);
    publish_runtime_state();
    (added, removed, total)
}
