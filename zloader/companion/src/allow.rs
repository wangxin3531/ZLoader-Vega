static SOCKCREATE_LOCK: Mutex<()> = Mutex::new(());

const SOCK_PATH: &str = "/dev/zloader-lsposed/companion.sock";
/// v0.1-beta10：root 专属内部接管通道（su <-> su，0600 root:root，零自定义 SELinux 类型）。
/// zloader 通过 pidfd_getfd 取回目标进程的匿名 socketpair 对端并经此通道转交给 zl_companion。
/// v0.2.1：运行目录优先取 ZLOADER_VARDIR（临时 Root / 独立目录），
/// 未设置时回退 beta10 的 /data/adb/zloader-vector。
fn vardir() -> String {
    std::env::var("ZLOADER_VARDIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "/data/adb/zloader-vector".to_string())
}

fn broker_sock_path() -> String {
    format!("{}/companion_broker.sock", vardir())
}
const LEGACY_SOCK_FLAG: &str = "/dev/zloader-lsposed/legacy_sock.flag";
const PAYLOAD: &str = "/dev/zloader-lsposed/liblsposed.so";
fn log_file_path() -> String {
    format!("{}/companion.log", vardir())
}
const SOCKCREATE_PROC: &str = "/proc/self/attr/sockcreate";

/// v1.4.4 双命令协议（与 loader 侧 abi.rs 严格对应）。
const REQ_MODULE_DIR: u8 = 0x01;
const REQ_COMPANION: u8 = 0x02;
const REQ_PRIMARY_COMPANION: u8 = 0x03;
/// v0.2（ZLD-100）：`setOption(FORCE_DENYLIST_UNMOUNT)` 请求，payload 为 `"<pid>:<uid>"`。
const REQ_FORCE_UNMOUNT: u8 = 0x04;
const REPL_OK: u8 = b'K';
const REPL_FAIL: u8 = 0xFF;
const MAX_ID_LEN: usize = 63;

const LOG_INFO: c_int = 4;
const LOG_DEBUG: c_int = 5;
const LOG_ERROR: c_int = 6;

/// socket 对象的创建上下文（写在 /proc/self/attr/sockcreate）。
const SOCKET_CONTEXT: &str = "u:object_r:zloader_companion_sock:s0";

/// socket 路径 inode 的标签，按优先级尝试；第一条成功即止。
const SELINUX_LABELS: [&str; 2] = [
    "u:object_r:zloader_companion_sock:s0",
    "u:object_r:system_file:s0",
];

/// peek 判别超时（毫秒）：客户端连上后应在毫秒级发出 0x01/0x02，
/// 等太久会拖慢主载荷的裸连接转发；超时即按主载荷连接处理。
const PEEK_TIMEOUT_MS: i64 = 500;
/// 读完整请求的超时（毫秒）。
const REQ_TIMEOUT_MS: i64 = 1500;

// ---------------------------------------------------------------------------
// P0：对端准入与模块白名单（v0.1-beta5 起，v0.1-beta6 补 1001/2000 与核心模块作用域）
//
// 漏洞面：socket 权限 0666，任何普通 App 都能 connect。修复前服务端拿到连接
// 就直接按请求办事——0x01 把任意 /data/adb/modules/<id> 的 root dirfd 交出去，
// 0x02 直接 dlopen 任意模块的 .so 并调它的 companion entry。等于把 root 目录
// 读写能力开放给全机。
//
// 两道闸门（缺一不可）：
//   1. 对端身份：SO_PEERCRED 拿 uid/pid。root(0) 与 system(1000) 直接放行；
//      其余必须命中 allow.list 解析出的 UID 集合（支持 uid:N / 包名 / `*`）。
//   2. 请求对象：模块 ID 除语法校验外，还必须落在 enabled_modules.list 里，
//      或属于框架核心模块。本模块自己（zloader_core）永远拒绝——它的目录里
//      有脚本和 pidfile，不该被 App 看到。
// ---------------------------------------------------------------------------

/// 注入作用域白名单（`uid:N` / 包名 / `*` / `#` 注释）。
fn allow_list_path() -> String {
    format!("{}/allow.list", vardir())
}

fn enabled_lists() -> Vec<String> {
    vec![
        format!("{}/enabled_modules.list", vardir()),
        "/dev/zloader-lsposed/enabled_modules.list".to_string(),
        "/debug_ramdisk/zloader-lsposed/enabled_modules.list".to_string(),
    ]
}
/// 包名 → uid 的映射源（Android 的包数据库，纯文本）。
const PACKAGES_LIST: &str = "/data/system/packages.list";
/// 已启用模块名单的候选路径（tmpfs 镜像优先，/debug_ramdisk 兜底）。

/// 框架核心模块：名单还没落盘时也要放行，否则框架自己的
/// getModuleDir / companion 会在开机早期被误杀。
/// v0.4.5：覆盖 Vector-ZD、Vector 2.2 与 LSPosed 2.2 的主模块目录名。
const CORE_MODULES: [&str; 5] = [
    "vector_zd",
    "zygisk_vector",
    "zygisk_lsposed",
    "lsposed",
    "jingmatrix_lsposed",
];
/// 本模块自己：其目录含模块脚本与运行期文件，永远不交给外部请求方。
const SELF_MODULE: &str = "zloader_core";

/// 文件时间戳三元组（秒、纳秒、长度）。用长度兜底 mtime 精度不足的文件系统。
type Stamp = (u64, u64, u64);

fn file_stamp(path: &str) -> Stamp {
    match fs::metadata(path) {
        Ok(m) => {
            let d = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
            match d {
                Some(d) => (d.as_secs(), d.subsec_nanos() as u64, m.len()),
                None => (0, 0, m.len()),
            }
        }
        Err(_) => (0, 0, 0),
    }
}

#[derive(Clone)]
struct AllowSet {
    stamp: Stamp,
    wildcard: bool,
    uids: Vec<u32>,
}

static ALLOW_CACHE: Mutex<Option<AllowSet>> = Mutex::new(None);

#[derive(Clone)]
struct EnabledSet {
    stamp: Stamp,
    ids: Vec<String>,
}

static ENABLED_CACHE: Mutex<Option<EnabledSet>> = Mutex::new(None);

/// 解析 allow.list 内容。包名在这里不查库，交给调用方按需补齐。
fn parse_allow_rows(text: &str) -> (bool, Vec<u32>, Vec<&str>) {
    let mut wildcard = false;
    let mut uids: Vec<u32> = Vec::new();
    let mut pkgs: Vec<&str> = Vec::new();
    for line in text.lines() {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if s == "*" {
            wildcard = true;
            continue;
        }
        if let Some(rest) = s.strip_prefix("uid:") {
            if let Ok(v) = rest.trim().parse::<u32>() {
                uids.push(v);
            }
            continue;
        }
        if let Ok(v) = s.parse::<u32>() {
            uids.push(v);
            continue;
        }
        pkgs.push(s);
    }
    (wildcard, uids, pkgs)
}

/// 把包名解析成 uid。只读一遍 packages.list，命中即止。
fn resolve_pkg_uids(pkgs: &[&str], out: &mut Vec<u32>) {
    if pkgs.is_empty() {
        return;
    }
    let Ok(txt) = fs::read_to_string(PACKAGES_LIST) else {
        log_err(&format!("! 读 {PACKAGES_LIST} 失败，包名条目一律视为未命中"));
        return;
    };
    for line in txt.lines() {
        let mut it = line.split_whitespace();
        let Some(name) = it.next() else { continue };
        if !pkgs.iter().any(|p| *p == name) {
            continue;
        }
        if let Some(uid) = it.next().and_then(|v| v.parse::<u32>().ok()) {
            out.push(uid);
        }
    }
}

/// 取当前生效的 allow 集合；mtime/长度没变就复用缓存，不重读磁盘。
fn allow_snapshot() -> AllowSet {
    let stamp = file_stamp(&allow_list_path());
    let mut guard = ALLOW_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = guard.as_ref() {
        if c.stamp == stamp && stamp != (0, 0, 0) {
            return c.clone();
        }
    }
    let text = fs::read_to_string(allow_list_path()).unwrap_or_default();
    let (wildcard, mut uids, pkgs) = parse_allow_rows(&text);
    resolve_pkg_uids(&pkgs, &mut uids);
    uids.sort_unstable();
    uids.dedup();
    let set = AllowSet { stamp, wildcard, uids };
    *guard = Some(set.clone());
    set
}

/// 已启用模块名单；同样按 mtime 缓存。两个候选路径取第一个存在的。
fn enabled_snapshot() -> EnabledSet {
    let mut picked: Option<(String, Stamp)> = None;
    for p in enabled_lists() {
        let st = file_stamp(&p);
        if st != (0, 0, 0) {
            picked = Some((p, st));
            break;
        }
    }
    let Some((path, stamp)) = picked else {
        return EnabledSet { stamp: (0, 0, 0), ids: Vec::new() };
    };
    let mut guard = ENABLED_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = guard.as_ref() {
        if c.stamp == stamp {
            return c.clone();
        }
    }
    let mut ids = Vec::new();
    if let Ok(txt) = fs::read_to_string(path) {
        for line in txt.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            ids.push(s.to_string());
        }
    }
    let set = EnabledSet { stamp, ids };
    *guard = Some(set.clone());
    set
}

/// 对端是否准入。root 与 system 直接过，其余查作用域白名单。
fn peer_allowed(cred: &libc::ucred) -> bool {
    if cred.uid == 0 || cred.uid == 1000 {
        return true;
    }
    let a = allow_snapshot();
    peer_allowed_by(cred.uid, a.wildcard, &a.uids)
}

// ---------------------------------------------------------------------------
// v0.1-beta6 P2-A：radio(1001) / shell(2000) 永远不给 companion 权限
//
// 这两个 uid 是系统里的"公共身份"，不是某个具体 App：
//   * 1001 radio —— 电话/短信/RIL 相关进程共用；
//   * 2000 shell —— `adb shell`、`run-as`、各种调试通道的落点。
// 而 allow.list 里恰好历史上默认就塞着 `uid:1001` 和 `uid:2000`（post-fs-data 的
// 兼容追加），再加上 WebUI 可以写 `*`——两条路都能让它们"合法"通过闸门 1。
// 通过之后 0x01 能把任意已启用模块的 root dirfd 交出去、0x02 能以 root dlopen，
// 等于把整机的 root 目录读能力挂到 adb shell 上。所以这里是**无条件拒绝**：
// 不查名单、不看 wildcard、不看 allow.list 写了什么。
//
// 另外顺手拒绝 < 10000 的系统域 uid（1001..9999 那一档）：它们是系统服务身份，
// 没有任何一个需要 getModuleDir。0/1000 已在上面提前返回。
// ---------------------------------------------------------------------------
const UID_RADIO: u32 = 1001;
const UID_SHELL: u32 = 2000;
/// AOSP `AID_ARTD`（Android 14+ ART Service 守护进程，LSPosed 2.2+ 经 zn_modules.txt 注入并连 companion）。
const UID_ARTD: u32 = 1082;
const UID_FIRST_APP: u32 = 10000;

/// 准入判定的纯函数部分（可单测，不碰磁盘）。
fn peer_allowed_by(uid: u32, wildcard: bool, uids: &[u32]) -> bool {
    if uid == 0 || uid == 1000 {
        return true;
    }
    // P2-A：名单再怎么配也不放行系统公共身份
    if uid == UID_RADIO || uid == UID_SHELL || uid < UID_FIRST_APP {
        return false;
    }
    if wildcard {
        return true;
    }
    uids.binary_search(&uid).is_ok()
}

// ---------------------------------------------------------------------------
// v0.2.0：broker 通道专用准入
//
// 由 zloader 经 pidfd_getfd 转交来的 ctrl_fd，其调用链在 root 侧已经过完整准入：
// run_broker_loop() 用 SO_PEERCRED 确认接入方 uid==0（只有 zloader 自己），
// 目标 App 由 zloader 的 eBPF 作用域计划（allow.list base + 第三方模块
// scopes/*.list 扩白）判过。这里如果再按 allow.list 复核一遍，就会误杀
// 「只由第三方独立作用域放行、未在 allow.list 显式列出」的 App ——
// beta10-r2 的 P0 回归与 v0.3.0 的作用域解耦都要求 broker 保持只读 uid 红线。
//
// 所以 broker 路径只守 P2-A 红线：radio(1001)/shell(2000) 以及所有 <10000 的
// 系统公共身份一律拒绝；0/1000 与 uid>=10000 放行，交给闸门 2（module_allowed）
// 继续校验模块级权限。
// ---------------------------------------------------------------------------
fn broker_peer_allowed(uid: u32) -> bool {
    if uid == 0 || uid == 1000 || uid == UID_ARTD {
        return true;
    }
    if uid == UID_RADIO || uid == UID_SHELL || uid < UID_FIRST_APP {
        return false;
    }
    true
}

/// 是否允许建立 broker 控制会话。
///
/// `broker_peer_allowed` 守的是模块级/第三方能力；寄生管理器（如
/// `com.android.shell`，uid=2000）需要先建立控制会话才能请求主框架
/// companion。zloader 只在注入期把 ctrl_fd 交给目标进程，因此这里对
/// `< UID_FIRST_APP` 的系统/寄生身份放行会话，但具体命令仍由
/// `broker_cmd_allowed` 二次闸门限制。
fn broker_can_open_session(uid: u32) -> bool {
    broker_peer_allowed(uid) || uid < UID_FIRST_APP
}

/// broker 控制命令级闸门。
///
/// 主框架 companion 仅需控制会话；模块目录与第三方 companion 仍必须
/// 通过原 `broker_peer_allowed` 红线，防止 uid=1001/2000 等系统身份借
/// 寄生宿主读取模块目录或连接任意第三方 companion。
fn broker_cmd_allowed(uid: u32, cmd: u8) -> bool {
    match cmd {
        REQ_PRIMARY_COMPANION => broker_can_open_session(uid),
        REQ_MODULE_DIR | REQ_COMPANION | REQ_FORCE_UNMOUNT => broker_peer_allowed(uid),
        _ => false,
    }
}

/// 请求的模块是否允许。语法合法之外，还必须在启用名单内或是核心模块。
///
/// 带上请求方 uid：核心框架（五个主模块）对普通 App 还要求它落在 LSPosed 作用域内。
fn module_allowed(id: &str, uid: u32) -> bool {
    // v0.1-beta9 §3.4：只在普通 App 请求时读可选作用域文件；root/system_server 走
    // 核心/第三方分支的既有逻辑，不受该文件影响。
    let scope = if uid >= UID_FIRST_APP {
        module_scope_snapshot(id)
    } else {
        None
    };
    module_allowed_by(
        id,
        uid,
        &enabled_snapshot().ids,
        &lsposed_snapshot(),
        scope.as_deref(),
    )
}

/// 白名单判定的纯函数部分（可单测）。
///
/// v0.1-beta6 P2-C：以前只要 id 命中 CORE_MODULES 就直接放行，与请求方无关 ——
/// 结果**任何**注入白名单里的 App 都能拿到核心框架目录的 FD。框架目录里
/// 有 daemon.apk / manager.apk / framework 的 dex，属于框架自己的载荷面。现在普通 App
/// 必须同时在 lsposed_uids.list 里（即 ZLoader 真的会在这个 uid 里加载 LSPosed）才放行；
/// root 与 system_server 保持放行（它们本来就是载荷宿主）。
fn module_allowed_by(
    id: &str,
    uid: u32,
    enabled: &[String],
    lsposed_uids: &[u32],
    module_scope: Option<&[u32]>,
) -> bool {
    if id == SELF_MODULE {
        return false;
    }
    if CORE_MODULES.iter().any(|m| *m == id) {
        if uid == 0 || uid == 1000 || uid == UID_ARTD {
            return true;
        }
        return lsposed_uids.binary_search(&uid).is_ok();
    }
    if !enabled.iter().any(|m| m == id) {
        return false;
    }
    // v0.1-beta9 §3.4：可选的按模块作用域绑定（beta9 由 Vector 发布 <id>.list）。
    // 文件存在（Some）时，普通 App 必须命中名单；root/system_server 不受影响
    // （uid < 10000 不进入这段）。文件不存在（None）维持「已启用即放行」的现状。
    if uid >= UID_FIRST_APP {
        if let Some(scope) = module_scope {
            return scope.binary_search(&uid).is_ok();
        }
    }
    true
}

/// 当前 LSPosed 作用域 uid 清单（与 monitor.rs 发布的那份完全同源）。
/// 文件很小（几十行），按 mtime+长度缓存，读失败就当空表 —— 空表的语义是
/// "除 root/system_server 外都不给核心框架目录"，即更严格的一侧，可以安全兜底。
fn lsposed_uids_paths() -> Vec<String> {
    let mut paths = vec![format!("{}/lsposed_uids.list", vardir())];
    for p in [
        "/dev/zloader-lsposed/lsposed_uids.list",
        "/debug_ramdisk/zloader-lsposed/lsposed_uids.list",
    ] {
        if !paths.iter().any(|x| x == p) {
            paths.push(p.to_string());
        }
    }
    paths
}

static LSPOSED_CACHE: Mutex<Option<(Stamp, Vec<u32>)>> = Mutex::new(None);

fn lsposed_snapshot() -> Vec<u32> {
    let mut picked: Option<(String, Stamp)> = None;
    for p in lsposed_uids_paths() {
        let st = file_stamp(&p);
        if st != (0, 0, 0) {
            picked = Some((p, st));
            break;
        }
    }
    let Some((path, stamp)) = picked else {
        return Vec::new();
    };
    let mut guard = LSPOSED_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((st, v)) = guard.as_ref() {
        if *st == stamp {
            return v.clone();
        }
    }
    let mut uids: Vec<u32> = fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse::<u32>().ok())
        .collect();
    uids.sort_unstable();
    uids.dedup();
    *guard = Some((stamp, uids.clone()));
    uids
}

// ---------------------------------------------------------------------------
// v0.1-beta9 §3.4：可选的「模块 → 目标 uid」作用域绑定（仅 ZLoader 侧读取）
//
// 文件：/dev/zloader-lsposed/module_scopes/<id>.list，每行一个 uid，0644、
// system_file 标签。**发布方是 beta9 的 Vector**，本版只做消费侧：
//   * 文件存在   → 普通 App 的请求必须命中名单（空文件 = 拒绝所有普通 App）；
//   * 文件不存在 → 维持「已启用即放行」的现状，绝不扩大拒绝面。
// root(0) / system_server(1000) 不读该文件，行为不变。
// ---------------------------------------------------------------------------
const MODULE_SCOPES_DIRS: [&str; 2] = [
    "/dev/zloader-lsposed/module_scopes",
    "/debug_ramdisk/zloader-lsposed/module_scopes",
];

/// id → (Stamp, uids)。模块数量有限，超过 256 个条目时整体清空，防被任意 id 撑爆。
static MODULE_SCOPE_CACHE: Mutex<Option<HashMap<String, (Stamp, Vec<u32>)>>> = Mutex::new(None);

/// 读取某个模块的可选作用域名单。`None` = 文件不存在（调用方维持现状）。
fn module_scope_snapshot(id: &str) -> Option<Vec<u32>> {
    // 防御路径穿越：id 只允许模块目录的常见字符（与请求路径上的长度校验共同约束）。
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return None;
    }

    let mut found: Option<(String, Stamp)> = None;
    for d in MODULE_SCOPES_DIRS {
        let p = format!("{d}/{id}.list");
        let st = file_stamp(&p);
        if st != (0, 0, 0) {
            found = Some((p, st));
            break;
        }
    }
    let (path, stamp) = found?;

    let mut guard = MODULE_SCOPE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    if let Some((st, v)) = map.get(id) {
        if *st == stamp {
            return Some(v.clone());
        }
    }
    let mut uids: Vec<u32> = fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse::<u32>().ok())
        .collect();
    uids.sort_unstable();
    uids.dedup();
    if map.len() > 256 {
        map.clear();
    }
    map.insert(id.to_string(), (stamp, uids.clone()));
    Some(uids)
}
