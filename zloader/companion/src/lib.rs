//! companion —— zloader 内置的 `connectCompanion` / `getModuleDir` 服务端（原 zl_companion 合并）
//!
//! 进程模型：
//!   * 常驻 root 进程，监听 `/dev/zloader-lsposed/companion.sock`；
//!   * 启动时尝试 `dlopen("/dev/zloader-lsposed/liblsposed.so")` 并解析
//!     `zygisk_companion_entry(int)`；**解析不到也照样常驻**（v1.4.4 起），
//!     因为本进程还负责 getModuleDir 的 root 代理；
//!   * accept 后先 peek 首字节决定走哪条路：
//!       0x01 → 目录代理：open("/data/adb/modules/<id>") 后 SCM_RIGHTS 回传 dirfd；
//!       0x02 → 第三方 companion：懒加载 <id> 的 arm64-v8a.so，把同一个 fd 交给
//!              它的 zygisk_companion_entry；
//!       其它 → 主载荷 entry（若存在），否则安全关闭。
//!
//! SELinux（设计要点，别退回"只 chcon 路径"的做法）：
//!   App / system_server 能否 connect，由两道检查决定：
//!     1. `connectto` —— 检查的是**服务端 socket 对象的 SID**。它在 socket()
//!        诞生时就定下，等于创建进程的域（本机是 ksu/su），**之后 chcon 路径不会
//!        改变它**。所以必须在 socket() 之前写 `/proc/self/attr/sockcreate`
//!        （等价 libselinux 的 setsockcreatecon），把 socket 对象本身标成
//!        zloader_companion_sock；
//!     2. `sock_file write` —— 这道检查才看路径 inode 的标签，所以路径也要标成
//!        zloader_companion_sock（对应规则在 sepolicy.rule）。
//!   两道检查的类型都收敛到 zloader_companion_sock，规则只需放行这一个类型；
//!   system_file 只作 setxattr 失败时的兜底标签。
//!   v0.1-beta6 P1-C：scope.sock 已拆成独立的 zloader_scope_sock（只给 su），
//!   两个 socket 的信任级别不同，**不要**再合并回一个类型。
//!
//! 线程模型下的两个坑（已处理）：
//!   * ABA 双重关闭：载荷（v2.2.2 被混淆，无法静态判断）若在 entry 内部自己
//!     close(fd)，这个 fd 号可能已被别的线程 accept / 本进程 open 复用，再 close
//!     会误杀别人的连接 —— 用 socket inode 做身份校验后再关；
//!   * 载荷若在 entry 里 fork+exec，accept 出来的 fd 不能被继承 —— accept4 带 SOCK_CLOEXEC。
//!   * 残余风险：载荷若在 entry 里直接 exit()/_exit()，会带走整个守护进程
//!     （线程不像进程可隔离）。依赖 service.sh 的守护循环在 15s 内拉起。

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::Write;
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicUsize, Ordering};

// 多线程写 /proc/self/attr/sockcreate 需串行化（进程全局属性）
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
const REPL_OK: u8 = b'K';
const REPL_FAIL: u8 = 0xFF;
const MAX_ID_LEN: usize = 63;

const LOG_INFO: c_int = 4;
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
        REQ_MODULE_DIR | REQ_COMPANION => broker_peer_allowed(uid),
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


// ---------------------------------------------------------------------------
// 日志
// ---------------------------------------------------------------------------

fn log_prio(prio: c_int, msg: &str) {
    // 主机侧单测不链接 liblog，走 stderr；设备构建才调 __android_log_write。
    #[cfg(not(test))]
    {
        extern "C" {
            fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
        }

        unsafe {
            if let (Ok(tag), Ok(text)) = (CString::new("ZLCOMP"), CString::new(msg)) {
                __android_log_write(prio, tag.as_ptr(), text.as_ptr());
            }
        }
    }
    #[cfg(test)]
    {
        let _ = prio;
        eprintln!("[ZLCOMP] {msg}");
    }

    // 开机早期 logcat 不可靠，同时落盘
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(log_file_path()) {
        let _ = writeln!(f, "[{}] {}", std::process::id(), msg);
    }
}

fn log(msg: &str) {
    log_prio(LOG_INFO, msg);
}

fn log_err(msg: &str) {
    log_prio(LOG_ERROR, msg);
}

// ---------------------------------------------------------------------------
// dlopen / dlsym
// ---------------------------------------------------------------------------

fn dlerror_string() -> String {
    unsafe {
        let e = libc::dlerror();
        if e.is_null() {
            String::from("(no dlerror)")
        } else {
            CStr::from_ptr(e).to_string_lossy().into_owned()
        }
    }
}

// ---------------------------------------------------------------------------
// SELinux
// ---------------------------------------------------------------------------

/// 设置 socket 对象的创建上下文；传 None 则复位。
/// 与 libselinux 一致：写 context + NUL 设置，写单个 NUL 复位。
fn set_sockcreate_context(label: Option<&str>) -> std::io::Result<()> {
    // 进程级属性，多线程并发写会互相覆盖，必须串行
    let _guard = SOCKCREATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut f = fs::OpenOptions::new().write(true).open(SOCKCREATE_PROC)?;
    match label {
        Some(l) => {
            let mut v = l.as_bytes().to_vec();
            v.push(0);
            f.write_all(&v)
        }
        None => f.write_all(&[0u8]),
    }
}

fn set_xattr_label(path: &str, label: &str) -> bool {
    let c_path = match CString::new(path) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let c_name = match CString::new("security.selinux") {
        Ok(p) => p,
        Err(_) => return false,
    };
    let mut val: Vec<u8> = label.as_bytes().to_vec();
    val.push(0);

    unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            val.as_ptr() as *const c_void,
            val.len(),
            0,
        ) == 0
    }
}

fn label_socket(path: &str) {
    for label in SELINUX_LABELS {
        if set_xattr_label(path, label) {
            log(&format!("chcon {path} -> {label}"));
            return;
        }
    }
    log_err("! socket 路径所有 SELinux 标签都设置失败，App 侧 connect 很可能被拒绝");
}

// ---------------------------------------------------------------------------
// socket 辅助
// ---------------------------------------------------------------------------

unsafe fn sockaddr_un(path: &CString) -> Option<(libc::sockaddr_un, libc::socklen_t)> {
    let bytes = path.as_bytes_with_nul();
    let mut addr: libc::sockaddr_un = std::mem::zeroed();
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;

    if bytes.len() > addr.sun_path.len() {
        return None;
    }
    for (i, b) in bytes.iter().enumerate() {
        addr.sun_path[i] = *b as c_char;
    }

    let len = (std::mem::size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
    Some((addr, len))
}

/// 取对端凭据（`SO_PEERCRED`）。AF_UNIX 上这是内核在 connect 时写死的，
/// 对端无法伪造。拿不到就说明这条连接不合法（或内核太老），一律拒绝。
fn peer_cred(fd: c_int) -> Option<libc::ucred> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut c_void,
            &mut len,
        )
    };
    if rc != 0 {
        log_err(&format!(
            "SO_PEERCRED 失败: {}",
            std::io::Error::last_os_error()
        ));
        return None;
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        log_err(&format!("SO_PEERCRED 返回长度异常: {len}"));
        return None;
    }
    Some(cred)
}

/// fd 指向的 socket inode（`/proc/self/fd/N` -> "socket:[123]"）；fd 已失效返回 None。
fn fd_socket_inode(fd: c_int) -> Option<u64> {
    let path = CString::new(format!("/proc/self/fd/{fd}")).ok()?;
    let mut buf = [0 as c_char; 96];
    let n = unsafe { libc::readlink(path.as_ptr(), buf.as_mut_ptr(), buf.len()) };
    if n <= 0 || n as usize >= buf.len() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned();
    let open = s.find('[')?;
    let close = s.find(']')?;
    s[open + 1..close].parse().ok()
}

/// entry 返回后关闭 client fd（带 ABA 身份校验，见文件头的说明）。
fn close_client(fd: c_int, inode: Option<u64>) {
    match inode {
        Some(ino) => {
            if fd_socket_inode(fd) == Some(ino) {
                unsafe { libc::close(fd) };
            } else {
                log(&format!("fd={fd} 已被载荷关闭或编号已被复用，跳过 close"));
            }
        }
        None => {
            unsafe { libc::close(fd) };
        }
    }
}

fn set_recv_timeout_ms(fd: c_int, ms: i64) {
    // 32 位（armv7）下 time_t/suseconds_t 都是 32 位，必须显式收窄才能两端通编
    let tv = libc::timeval {
        tv_sec: (ms / 1000) as _,
        tv_usec: ((ms % 1000) * 1000) as _,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
}

fn read_exact(fd: c_int, buf: &mut [u8]) -> bool {
    let mut off = 0usize;
    while off < buf.len() {
        let n = unsafe { libc::read(fd, buf[off..].as_mut_ptr() as *mut c_void, buf.len() - off) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        off += n as usize;
    }
    true
}

fn write_all(fd: c_int, buf: &[u8]) -> bool {
    let mut off = 0usize;
    while off < buf.len() {
        let n = unsafe {
            libc::send(fd, buf[off..].as_ptr() as *const c_void, buf.len() - off, libc::MSG_NOSIGNAL)
        };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        off += n as usize;
    }
    true
}

/// 模块 ID 校验：只允许 `[A-Za-z0-9_-]`，1..=63 字节。
/// 服务端拿它拼 `/data/adb/modules/<id>`，必须挡住 `/`、`.`、NUL 造成的路径穿越。
fn valid_module_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// peek 到命令字节后**必须把它消费掉**。
///
/// MSG_PEEK 只是"看一眼"，字节仍留在接收队列里。若直接去读 `[u16 len]`，
/// 读到的是 `[cmd, len_lo]`——真机日志里的 `请求长度非法: 3330` 就是
/// `0x0d02`：`0x02`(REQ_COMPANION) + `0x0d`("oh_my_keymint".len())。
/// 所有第三方 companion 因此全部握手失败，主载荷反而正常（它不看命令字）。
fn consume_cmd_byte(fd: c_int) -> bool {
    let mut one = [0u8; 1];
    read_exact(fd, &mut one)
}

/// 读 `[u16 len][module_id]` 载荷（首字节已由 peek 判定并消费）。
fn read_request(fd: c_int) -> Option<String> {
    let mut hdr = [0u8; 2];
    if !read_exact(fd, &mut hdr) {
        return None;
    }
    let len = u16::from_le_bytes(hdr) as usize;
    if len == 0 || len > MAX_ID_LEN {
        // 带十六进制：若再看到 0x0d02 这类值，说明命令字节又被漏读了
        log_err(&format!("请求长度非法: {len} (0x{len:04x})"));
        return None;
    }
    let mut buf = vec![0u8; len];
    if !read_exact(fd, &mut buf) {
        return None;
    }
    let id = String::from_utf8(buf).ok()?;
    if !valid_module_id(&id) {
        log_err(&format!("请求里的 module_id 非法: {id:?}"));
        return None;
    }
    Some(id)
}

/// 把 root 打开的目录 fd 经 SCM_RIGHTS 传给对端，附带一字节状态标记。
fn send_dir_fd(sock: c_int, path: &str) {
    let c_path = match CString::new(path) {
        Ok(p) => p,
        Err(_) => {
            let _ = write_all(sock, &[REPL_FAIL]);
            return;
        }
    };
    let dirfd = unsafe {
        libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
    };
    if dirfd < 0 {
        log_err(&format!(
            "getModuleDir: open({path}) 失败: {}",
            std::io::Error::last_os_error()
        ));
        let _ = write_all(sock, &[REPL_FAIL]);
        return;
    }

    let mut data = [REPL_OK];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut c_void,
        iov_len: 1,
    };
    let mut cmsg_buf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    let sent = unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            -1
        } else {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<c_int>() as u32) as _;
            *(libc::CMSG_DATA(cmsg) as *mut c_int) = dirfd;
            msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<c_int>() as u32) as _;
            libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL)
        }
    };
    unsafe { libc::close(dirfd) };

    if sent <= 0 {
        log_err(&format!(
            "getModuleDir: sendmsg({path}) 失败: {}",
            std::io::Error::last_os_error()
        ));
        let _ = write_all(sock, &[REPL_FAIL]);
    } else {
        log(&format!("getModuleDir: {path} -> SCM_RIGHTS 已发送"));
    }
}

struct ZnCompanion {
    version: i32,
    loaded: usize,
    connected: usize,
}

fn parse_zn_companion(id: &str, used: &str, sym: *mut c_void) -> Option<ZnCompanion> {
    #[cfg(target_pointer_width = "64")]
    const PTR: usize = 8;
    #[cfg(target_pointer_width = "32")]
    const PTR: usize = 4;

    let base = sym as *const u8;
    let version = unsafe { std::ptr::read_unaligned(base as *const i32) };
    if version != 3 && version != 4 {
        log_err(&format!(
            "[mod:{id}] zn_companion_module target_api_version={version} 不支持（仅 3/4），回退 Zygisk"
        ));
        return None;
    }
    let loaded = unsafe { std::ptr::read_unaligned(base.add(PTR) as *const usize) };
    let connected = unsafe { std::ptr::read_unaligned(base.add(PTR * 2) as *const usize) };
    if connected == 0 {
        log_err(&format!(
            "[mod:{id}] zn_companion_module v{version} 没有 onModuleConnected，回退 Zygisk companion"
        ));
        return None;
    }
    log(&format!(
        "[mod:{id}] zn_companion_module v{version} @ {connected:#x} ({used})"
    ));
    Some(ZnCompanion { version, loaded, connected })
}

fn call_zn_loaded(zn: &ZnCompanion) {
    if zn.loaded != 0 {
        let loaded: unsafe extern "C" fn() = unsafe { std::mem::transmute(zn.loaded) };
        unsafe { loaded() };
    }
}

fn serve_zn_companion(client_fd: c_int, id: &str, used: &str, sym: *mut c_void) -> bool {
    let Some(zn) = parse_zn_companion(id, used, sym) else {
        return false;
    };
    call_zn_loaded(&zn);
    let connected: unsafe extern "C" fn(c_int) = unsafe { std::mem::transmute(zn.connected) };
    // fd 所有权交给模块：后台监听线程会长期使用它，不能在这里 close。
    unsafe { connected(client_fd) };
    log(&format!("[mod:{id}] onModuleConnected 返回（zn v{}，fd 归模块）", zn.version));
    true
}

/// 0x02：懒加载第三方模块的 companion 实现并把这个连接交给它。
/// 失败只记日志、关连接，绝不影响守护进程与其它模块。
fn serve_module_companion(client_fd: c_int, id: &str, path: &str) {
    // v0.1-beta6 P2-E：只认模块真身。
    //
    // 旧实现优先 dlopen `/dev/zloader-lsposed/modules/<id>.so` —— 那是 post-fs-data
    // 抄进 tmpfs 的镜像副本，权限 0644、标签 system_file，**任何 App 都读得到**，
    // 而这条路径上的文件正是"root 进程接下来要 dlopen 的代码"。虽然 App 写不了
    // system_file，但把"要执行的镜像"和"可读的展示副本"合成同一条路径，等于给
    // 供应链攻击留了一个"换掉镜像就换掉 root 代码"的落点。本进程是 root，
    // 直接读 /data/adb/modules 下的真身更短、更准，也顺手消掉了镜像被篡改的面。
    let mut handle = std::ptr::null_mut();
    let mut used = "";
    let Ok(c_path) = CString::new(path) else {
        log_err(&format!("[mod:{id}] 路径含 NUL，关闭 companion 连接"));
        let _ = write_all(client_fd, &[REPL_FAIL]);
        unsafe { libc::close(client_fd) };
        return;
    };
    let h = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW) };
    if !h.is_null() {
        handle = h;
        used = path;
    } else {
        log(&format!("[mod:{id}] dlopen {path} 失败: {}", dlerror_string()));
    }
    if handle.is_null() {
        log_err(&format!("[mod:{id}] 模块真身加载失败，关闭 companion 连接"));
        let _ = write_all(client_fd, &[REPL_FAIL]);
        unsafe { libc::close(client_fd) };
        return;
    }

    // v0.3.2：Zygisk Next 原生 companion 优先。ZN 模块导出的是
    // `struct ZygiskNextCompanionModule zn_companion_module`，不是 Zygisk 的
    // `zygisk_companion_entry(int)`。两者可以同时存在，但 ZN 清单行已经明确
    // 选了 companion 语义，这里先走 ZN，避免把结构体地址当函数指针调用。
    let zn_sym_name = CString::new("zn_companion_module").unwrap();
    let zn_sym = unsafe { libc::dlsym(handle, zn_sym_name.as_ptr()) };
    if !zn_sym.is_null() {
        if serve_zn_companion(client_fd, id, used, zn_sym) {
            return;
        }
        // 结构体版本非法/函数为空：按普通 Zygisk companion 再试一次。
    }

    let c_sym = CString::new("zygisk_companion_entry").unwrap();
    let sym = unsafe { libc::dlsym(handle, c_sym.as_ptr()) };
    if sym.is_null() {
        // 标准 Zygisk 模块可能不实现 companion，正常现象
        log(&format!("[mod:{id}] {used} 无 zygisk_companion_entry/zn_companion_module，关闭连接"));
        let _ = write_all(client_fd, &[REPL_FAIL]);
        unsafe { libc::close(client_fd) };
        return;
    }

    log(&format!("[mod:{id}] zygisk_companion_entry @ {:#x} ({used})", sym as usize));
    // 超时是我们给 peek 设的，绝不能留给模块：它自己的阻塞读会被 EAGAIN 打断
    set_recv_timeout_ms(client_fd, 0);
    // 在进入模块 entry 前锁定 socket inode：entry 内部可能 close 或 dup2 复用
    // 这个 fd，返回后只按 inode 身份关闭，避免 ABA 误关别人的 fd。
    let client_inode = fd_socket_inode(client_fd);
    let entry: unsafe extern "C" fn(c_int) = unsafe { std::mem::transmute(sym) };
    unsafe { entry(client_fd) };
    // v0.3.4 P0 加固：entry 返回时若模块已经 pthread_create + detach 了后台
    // 监听线程（Kill UID Seccomp 的 seccomp_unotify），fd 的所有权已经交给
    // 后台线程。这里绝不能 close；否则后台线程读到 EBADF，内核上的监听 fd
    // 也随之关闭，受保护进程收到 -ENOSYS。finish_worker_after_entry 会在
    // 仍有任务时 pthread_exit，让后台线程自然结束。
    let tasks = task_count();
    if tasks > 1 {
        log(&format!(
            "[mod:{id}] companion entry 返回，tasks={tasks}，保留 client_fd 给后台线程"
        ));
    } else {
        close_client(client_fd, client_inode);
        log(&format!("[mod:{id}] companion entry 返回，连接已关闭"));
    }
}

// ---------------------------------------------------------------------------
// 短命 fork + exec worker：第三方模块 .so 只在干净子进程里 dlopen
//
// 主进程只做 accept / 白名单判定 / fork / exec；第三方模块的 dlopen + entry
// 全在 execve 后的新进程执行。子进程异常（SIGSEGV/SIGABRT/exit）只回收一个
// worker，绝不拖垮 zloader 主进程。
//
// P0：绝不再有负一 pid / pid 0 / 通配 wait 的全局回收线程。
// 通配等待会抢收同进程其他线程的 ptrace SIGSTOP/SIGTRAP 事件，
// 导致 system_server 的精准 waitpid 收到 ECHILD。这里每个 worker 只按自己的
// worker_pid 精准等待，槽位也在该 worker 的等待线程里释放。
// ---------------------------------------------------------------------------

const MAX_COMPANION_WORKERS: usize = 256;

struct WorkerSlots {
    active: AtomicUsize,
    max: usize,
}

impl WorkerSlots {
    const fn new(max: usize) -> Self {
        Self { active: AtomicUsize::new(0), max }
    }

    fn try_acquire(&self) -> bool {
        let mut cur = self.active.load(Ordering::Acquire);
        loop {
            if cur >= self.max {
                return false;
            }
            match self.active.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(v) => cur = v,
            }
        }
    }

    fn release(&self) {
        let _ = self.active.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            if v == 0 { None } else { Some(v - 1) }
        });
    }

    #[allow(dead_code)] // 单测与诊断用；release 下只保留 try_acquire/release
    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

static WORKER_SLOTS: WorkerSlots = WorkerSlots::new(MAX_COMPANION_WORKERS);

// ---------------------------------------------------------------------------
// v0.3.9：单模块常驻隔离 Worker
//
// 每个 module_id 一个独立进程，进程内只 dlopen 一次；父进程通过匿名
// SOCK_SEQPACKET socketpair 的 SCM_RIGHTS 投递每个 client_fd。通道没有
// 文件系统节点，不需要新增 SELinux 规则。
// ---------------------------------------------------------------------------

const MAX_PERSISTENT_WORKERS: usize = 32;
const MAX_INFLIGHT_PER_WORKER: usize = 16;
/// Worker 完成一次 dlopen/dlsym 后回给父进程的就绪字节。
const WORKER_READY: u8 = b'R';

struct PersistentWorker {
    pid: c_int,
    ctrl_fd: c_int,
    path: String,
}

/// 池本体只做短临界区；实际 sendmsg 使用 dup 出来的 ctrl_fd，
/// 避免收割线程 close 原 fd 后 fd 号被复用造成 ABA 投递。
struct PersistentWorkerPool {
    inner: Mutex<HashMap<String, PersistentWorker>>,
}

impl PersistentWorkerPool {
    fn new() -> Self {
        Self { inner: Mutex::new(HashMap::new()) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, PersistentWorker>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

static PERSISTENT_WORKERS: OnceLock<PersistentWorkerPool> = OnceLock::new();

fn persistent_workers() -> &'static PersistentWorkerPool {
    PERSISTENT_WORKERS.get_or_init(PersistentWorkerPool::new)
}

/// 子进程在 fork 与 execve 之间只能使用 async-signal-safe 调用；
/// argv/envp 必须在 fork 前全部构造好。
struct WorkerExec {
    exe: CString,
    _args: Vec<CString>,
    argv: Vec<*const c_char>,
    _env_owned: Vec<CString>,
    envp: Vec<*const c_char>,
}

/// 常驻 spawner 的请求。跨线程只传 owned 字符串与 fd，raw argv 指针在
/// spawner 线程内构造，避免把含裸指针的 WorkerExec 送过 channel。
struct SpawnRequest {
    id: String,
    exe: String,
    args: Vec<String>,
    client_fd: c_int,
    /// false 表示这是常驻 Worker 的控制链路：失败时只 close，不写 REPL_FAIL。
    fail_reply: bool,
    reply: Sender<Result<c_int, String>>,
}

enum SpawnError {
    /// 请求没有进入 spawner；fd 仍由调用方持有，必须由调用方关闭。
    NotSent(String),
    /// spawner 已接管 fd 并负责关闭。
    Spawner(String),
}

static SPAWNER: OnceLock<Option<Sender<SpawnRequest>>> = OnceLock::new();

fn ensure_worker_spawner() -> Option<&'static Sender<SpawnRequest>> {
    SPAWNER
        .get_or_init(|| {
            let (tx, rx) = mpsc::channel::<SpawnRequest>();
            match std::thread::Builder::new()
                .name("zl-worker-spawner".into())
                .spawn(move || spawner_loop(rx))
            {
                Ok(_) => Some(tx),
                Err(e) => {
                    log_err(&format!("! 启动 zl-worker-spawner 失败: {e}"));
                    None
                }
            }
        })
        .as_ref()
}

/// 只由这条常驻线程 fork。Linux 的 PR_SET_PDEATHSIG 绑定父线程 task_struct，
/// 不能绑定整个 tgid；把 fork 放在随 zloader 存活的线程里，App 关闭
/// companion fd 导致连接线程退出时，worker 不会被内核误杀。
fn spawner_loop(rx: Receiver<SpawnRequest>) {
    for req in rx {
        let result = spawn_one(&req);
        if let Err(e) = &result {
            log_err(&format!("[mod:{}] spawner worker 失败: {e}", req.id));
        }
        let _ = req.reply.send(result);
    }
    log_err("zl-worker-spawner 收到通道关闭，退出（理论不应发生）");
}

fn build_worker_exec(exe: &str, args: &[String]) -> Option<WorkerExec> {
    let exe_c = CString::new(exe).ok()?;
    let mut argv: Vec<*const c_char> = Vec::with_capacity(args.len() + 2);
    argv.push(exe_c.as_ptr());
    let mut owned: Vec<CString> = Vec::with_capacity(args.len());
    for a in args {
        let c = CString::new(a.as_str()).ok()?;
        argv.push(c.as_ptr());
        owned.push(c);
    }
    argv.push(std::ptr::null());

    // 继承 zloader 的环境，尤其 ZLOADER_VARDIR / PATH / ANDROID_*；
    // 空环境会让临时 Root 的 worker 日志落到错误目录。
    let mut env_owned: Vec<CString> = Vec::new();
    for (k, v) in std::env::vars_os() {
        let mut bytes = k.as_bytes().to_vec();
        bytes.push(b'=');
        bytes.extend(v.as_bytes());
        if let Ok(s) = CString::new(bytes) {
            env_owned.push(s);
        }
    }
    let mut envp: Vec<*const c_char> = env_owned.iter().map(|s| s.as_ptr()).collect();
    envp.push(std::ptr::null());

    Some(WorkerExec {
        exe: exe_c,
        _args: owned,
        argv,
        _env_owned: env_owned,
        envp,
    })
}

fn fail_client(fd: c_int) {
    if fd >= 0 {
        let _ = write_all(fd, &[REPL_FAIL]);
        unsafe { libc::close(fd) };
    }
}

/// 常驻 Worker 的控制端失败时不能写 REPL_FAIL（对端不是 App，而是 socketpair），
/// 只需关闭父进程这份 fd。
fn close_or_fail_client(fd: c_int, reply: bool) {
    if fd < 0 {
        return;
    }
    if reply {
        let _ = write_all(fd, &[REPL_FAIL]);
    }
    unsafe { libc::close(fd) };
}

/// 在常驻 spawner 线程里 fork。返回成功时父进程持有的 fd 已关闭；
/// 返回错误时本函数已关闭 fd（`build`/`fork` 失败路径）。
fn spawn_one(req: &SpawnRequest) -> Result<c_int, String> {
    let exec = match build_worker_exec(&req.exe, &req.args) {
        Some(v) => v,
        None => {
            close_or_fail_client(req.client_fd, req.fail_reply);
            return Err("worker argv/env 构造失败".to_string());
        }
    };

    let worker_pid = unsafe { libc::fork() };
    if worker_pid == 0 {
        // 子进程：只允许 async-signal-safe 调用；不分配、不打印、不 dlopen。
        unsafe {
            // v0.3.5：fork 继承父线程的 signal mask，临时 Root / 管理器进程可能
            // 屏蔽了 SIGCHLD/SIGUSR1 等信号；execve 仍会保留 mask，必须在
            // exec 前显式清空，避免 worker 内模块收不到信号。
            let mut empty_mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty_mask);
            libc::sigprocmask(libc::SIG_SETMASK, &empty_mask, std::ptr::null_mut());
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
            if libc::getppid() == 1 {
                libc::_exit(0);
            }
            libc::execve(exec.exe.as_ptr(), exec.argv.as_ptr(), exec.envp.as_ptr());
            libc::_exit(127);
        }
    }

    if worker_pid < 0 {
        let err = std::io::Error::last_os_error();
        close_or_fail_client(req.client_fd, req.fail_reply);
        return Err(format!("fork companion worker failed: {err}"));
    }

    if req.client_fd >= 0 {
        unsafe { libc::close(req.client_fd) };
    }
    Ok(worker_pid)
}

fn request_spawn(
    id: &str,
    exe: &str,
    args: Vec<String>,
    client_fd: c_int,
) -> Result<c_int, SpawnError> {
    request_spawn_inner(id, exe, args, client_fd, true)
}

/// `fail_reply=false` 用于常驻 Worker 的控制 socket：失败只关闭，不写协议字节。
fn request_spawn_inner(
    id: &str,
    exe: &str,
    args: Vec<String>,
    client_fd: c_int,
    fail_reply: bool,
) -> Result<c_int, SpawnError> {
    let Some(tx) = ensure_worker_spawner() else {
        return Err(SpawnError::NotSent("spawner 未启动".to_string()));
    };
    let (reply, rx) = mpsc::channel::<Result<c_int, String>>();
    let req = SpawnRequest {
        id: id.to_string(),
        exe: exe.to_string(),
        args,
        client_fd,
        fail_reply,
        reply,
    };
    if let Err(e) = tx.send(req) {
        return Err(SpawnError::NotSent(format!("spawner channel 发送失败: {e}")));
    }
    match rx.recv() {
        Ok(Ok(pid)) => Ok(pid),
        Ok(Err(e)) => Err(SpawnError::Spawner(e)),
        Err(e) => Err(SpawnError::Spawner(format!("spawner 回传通道断开: {e}"))),
    }
}

fn clear_cloexec(fd: c_int) -> bool {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return false;
    }
    unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) == 0 }
}

/// 只等待自己刚 fork 的 worker_pid，绝不触碰任何 ptrace 目标。
fn wait_for_worker(worker_pid: c_int) {
    let spawned = std::thread::Builder::new()
        .name(format!("zl-worker-wait-{worker_pid}"))
        .spawn(move || {
            let mut status: libc::c_int = 0;
            loop {
                let r = unsafe { libc::waitpid(worker_pid, &mut status, 0) };
                if r == worker_pid {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if r < 0 && err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            WORKER_SLOTS.release();
        });

    if let Err(e) = spawned {
        // 线程创建失败极少见；退化为本线程精准等待，仍不碰其它 pid。
        log_err(&format!("! spawn worker waiter failed: {e}; blocking precise wait"));
        let mut status: libc::c_int = 0;
        loop {
            let r = unsafe { libc::waitpid(worker_pid, &mut status, 0) };
            if r == worker_pid {
                break;
            }
            let err = std::io::Error::last_os_error();
            if r < 0 && err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        WORKER_SLOTS.release();
    }
}

/// v0.4.5：模块根目录。纯临时 Root 通过 `ZLOADER_MODULES_DIR` 指向独立
/// `modules/` 目录；常驻 Root 未设置时保持 `/data/adb/modules` 单一根，
/// 行为 100% 不变。配置必须是绝对路径、去尾部 `/`、不含 `..` 组件。
fn modules_roots() -> Vec<String> {
    let mut roots = Vec::new();
    if let Ok(raw) = std::env::var("ZLOADER_MODULES_DIR") {
        let root = raw.trim().trim_end_matches('/');
        if !root.is_empty()
            && root.starts_with('/')
            && !root.split('/').any(|c| c == "..")
            && root != "/data/adb/modules"
        {
            roots.push(root.to_string());
        }
    }
    roots.push("/data/adb/modules".to_string());
    roots
}

/// 取模块目录：优先配置根，找不到时回退常驻根。
fn module_dir(id: &str) -> Option<String> {
    if !valid_module_id(id) {
        return None;
    }
    for root in modules_roots() {
        let dir = format!("{root}/{id}");
        if Path::new(&dir).is_dir() {
            return Some(dir);
        }
    }
    None
}

/// 根据 module_id 解析真实 companion .so：
/// 1. 标准 Zygisk 路径存在时优先；
/// 2. 否则读该模块的 zn_modules.txt，取带 companion 标记、且 library
///    落在 /data/adb/modules/<id>/ 内的真实路径。
fn companion_module_path(id: &str) -> Result<String, String> {
    if !valid_module_id(id) {
        return Err(format!("非法 module_id: {id}"));
    }
    let mut last_err = format!("未找到 module {id} 的 companion .so");
    for root in modules_roots() {
        let module_dir = format!("{root}/{id}");
        let zygisk = format!("{module_dir}/zygisk/arm64-v8a.so");
        if Path::new(&zygisk).is_file() {
            return Ok(zygisk);
        }
        let manifest = format!("{module_dir}/zn_modules.txt");
        let Ok(text) = fs::read_to_string(&manifest) else {
            last_err = format!("读取 {manifest} 失败");
            continue;
        };
        let (entries, errors) =
            common::zn_manifest::parse_text(id, Path::new(&module_dir), &text);
        let Some(entry) = entries.into_iter().find(|e| e.companion) else {
            let detail = errors
                .first()
                .cloned()
                .unwrap_or_else(|| "无 companion 条目".to_string());
            last_err = format!("{manifest} 未找到 companion：{detail}");
            continue;
        };
        let path = entry.library.to_string_lossy().to_string();
        if !path.starts_with(&format!("{module_dir}/")) || path.contains("..") {
            return Err(format!("companion 路径越界: {path}"));
        }
        if Path::new(&path).is_file() {
            return Ok(path);
        }
        last_err = format!("companion .so 不存在: {path}");
    }
    Err(last_err)
}

/// fork 一个短命 worker，子进程 execve 回本二进制进入 `--companion-worker`。
/// 返回 false 时 fd 已关闭且已写入 REPL_FAIL。
fn spawn_companion_worker(client_fd: c_int, id: &str) -> bool {
    if !WORKER_SLOTS.try_acquire() {
        log_err(&format!(
            "[mod:{id}] companion worker 已达上限 {}，拒绝本次请求",
            MAX_COMPANION_WORKERS
        ));
        let _ = write_all(client_fd, &[REPL_FAIL]);
        unsafe { libc::close(client_fd) };
        return false;
    }

    let module_path = match companion_module_path(id) {
        Ok(p) => p,
        Err(e) => {
            WORKER_SLOTS.release();
            log_err(&format!("[mod:{id}] 解析 companion 路径失败: {e}"));
            let _ = write_all(client_fd, &[REPL_FAIL]);
            unsafe { libc::close(client_fd) };
            return false;
        }
    };
    if client_fd >= 0 && !clear_cloexec(client_fd) {
        WORKER_SLOTS.release();
        log_err(&format!("[mod:{id}] 清除 client_fd CLOEXEC 失败"));
        let _ = write_all(client_fd, &[REPL_FAIL]);
        unsafe { libc::close(client_fd) };
        return false;
    }

    let args = vec![
        "--companion-worker".to_string(),
        module_path.clone(),
        client_fd.to_string(),
    ];
    match request_spawn(id, "/proc/self/exe", args, client_fd) {
        Ok(worker_pid) => {
            log(&format!(
                "[mod:{id}] spawner fork+exec companion worker pid={worker_pid} path={module_path}"
            ));
            wait_for_worker(worker_pid);
            true
        }
        Err(SpawnError::NotSent(e)) => {
            WORKER_SLOTS.release();
            log_err(&format!("[mod:{id}] spawner 请求未送达: {e}"));
            let _ = write_all(client_fd, &[REPL_FAIL]);
            unsafe { libc::close(client_fd) };
            false
        }
        Err(SpawnError::Spawner(e)) => {
            WORKER_SLOTS.release();
            log_err(&format!("[mod:{id}] spawner 拉起 worker 失败: {e}"));
            false
        }
    }
}

/// 把 client_fd 通过 SCM_RIGHTS 投递到常驻 Worker 的匿名控制通道。
fn send_client_fd(ctrl_fd: c_int, client_fd: c_int) -> Result<(), i32> {
    let mut data = [1u8];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut c_void,
        iov_len: 1,
    };
    let mut cmsg_buf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    let sent = unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            -1
        } else {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<c_int>() as u32) as _;
            *(libc::CMSG_DATA(cmsg) as *mut c_int) = client_fd;
            msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<c_int>() as u32) as _;
            libc::sendmsg(ctrl_fd, &msg, libc::MSG_NOSIGNAL)
        }
    };
    if sent <= 0 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        Ok(())
    }
}

/// 等待 Worker 完成一次 dlopen/dlsym 后发来的 READY 字节。
fn wait_worker_ready(ctrl_fd: c_int) -> bool {
    set_recv_timeout_ms(ctrl_fd, 3_000);
    let mut b = [0u8; 1];
    let ok = read_exact(ctrl_fd, &mut b) && b[0] == WORKER_READY;
    set_recv_timeout_ms(ctrl_fd, 0);
    ok
}

fn kill_and_reap(pid: c_int) {
    if pid <= 0 {
        return;
    }
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let mut status: c_int = 0;
    loop {
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid {
            break;
        }
        let err = std::io::Error::last_os_error();
        if r < 0 && err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }
}

/// 在常驻 spawner 线程 fork 一个 `--companion-worker-daemon` 进程。
fn spawn_persistent_worker(id: &str, path: &str) -> Result<PersistentWorker, String> {
    if !WORKER_SLOTS.try_acquire() {
        return Err(format!(
            "[mod:{id}] 常驻 worker 已达上限 {MAX_COMPANION_WORKERS}"
        ));
    }

    let mut sv = [-1; 2];
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    };
    if rc != 0 {
        WORKER_SLOTS.release();
        return Err(format!(
            "[mod:{id}] socketpair failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // 只有子进程端 sv[1] 需要跨 execve 保留；sv[0] 保持 CLOEXEC。
    if !clear_cloexec(sv[1]) {
        unsafe {
            libc::close(sv[0]);
            libc::close(sv[1]);
        }
        WORKER_SLOTS.release();
        return Err(format!("[mod:{id}] 清除 ctrl_fd CLOEXEC 失败"));
    }

    let args = vec![
        "--companion-worker-daemon".to_string(),
        path.to_string(),
        sv[1].to_string(),
    ];
    match request_spawn_inner(id, "/proc/self/exe", args, sv[1], false) {
        Ok(pid) => {
            // spawner 已关闭父进程这份 sv[1]。
            if !wait_worker_ready(sv[0]) {
                unsafe { libc::close(sv[0]) };
                kill_and_reap(pid);
                WORKER_SLOTS.release();
                return Err(format!("[mod:{id}] 常驻 worker 未回 READY (pid={pid})"));
            }
            log(&format!(
                "[mod:{id}] persistent worker ready pid={pid} ctrl_fd={} path={path}",
                sv[0]
            ));
            Ok(PersistentWorker { pid, ctrl_fd: sv[0], path: path.to_string() })
        }
        Err(SpawnError::NotSent(e)) => {
            unsafe {
                libc::close(sv[0]);
                libc::close(sv[1]);
            }
            WORKER_SLOTS.release();
            Err(format!("[mod:{id}] spawner 未送达: {e}"))
        }
        Err(SpawnError::Spawner(e)) => {
            unsafe { libc::close(sv[0]) };
            WORKER_SLOTS.release();
            Err(format!("[mod:{id}] spawner 拉起常驻 worker 失败: {e}"))
        }
    }
}

/// 只在 pid 完全匹配时移除，防止 pid 复用后误删别的模块的 Worker。
fn remove_persistent_worker(id: &str, pid: c_int) {
    let pool = persistent_workers();
    let removed = {
        let mut guard = pool.lock();
        if guard.get(id).map(|w| w.pid) == Some(pid) {
            guard.remove(id)
        } else {
            None
        }
    };
    if let Some(w) = removed {
        unsafe { libc::close(w.ctrl_fd) };
        WORKER_SLOTS.release();
        log(&format!(
            "[mod:{id}] persistent worker pid={pid} 已退出并移出池 (path={})",
            w.path
        ));
    }
}

fn start_persistent_reaper(id: &str, pid: c_int) -> std::io::Result<()> {
    let id = id.to_string();
    std::thread::Builder::new()
        .name(format!("zl-persistent-reap-{pid}"))
        .spawn(move || {
            let mut status: c_int = 0;
            loop {
                let r = unsafe { libc::waitpid(pid, &mut status, 0) };
                if r == pid {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if r < 0 && err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            remove_persistent_worker(&id, pid);
        })
        .map(|_| ())
}

/// 取某模块的常驻 Worker 控制 fd（dup 一份供本次 sendmsg 使用）。
/// 池里没有或旧 fd 已失效时，在同一临界区内拉起新 Worker，避免并发重复 spawn。
fn persistent_worker_for(id: &str) -> Result<(c_int, c_int), String> {
    let pool = persistent_workers();
    let mut guard = pool.lock();

    if let Some(w) = guard.get(id) {
        let dup = unsafe { libc::dup(w.ctrl_fd) };
        if dup >= 0 {
            return Ok((w.pid, dup));
        }
        let stale = guard.remove(id).expect("pool entry disappeared");
        let pid = stale.pid;
        unsafe { libc::close(stale.ctrl_fd) };
        WORKER_SLOTS.release();
        log_err(&format!("[mod:{id}] persistent worker pid={pid} ctrl_fd 失效，准备重启"));
    }

    if guard.len() >= MAX_PERSISTENT_WORKERS {
        return Err(format!(
            "[mod:{id}] 常驻 worker 池已达上限 {MAX_PERSISTENT_WORKERS}"
        ));
    }

    let path = companion_module_path(id)?;
    let worker = spawn_persistent_worker(id, &path)?;
    let pid = worker.pid;
    let ctrl_dup = unsafe { libc::dup(worker.ctrl_fd) };
    if ctrl_dup < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(worker.ctrl_fd) };
        WORKER_SLOTS.release();
        kill_and_reap(pid);
        return Err(format!("[mod:{id}] dup ctrl_fd failed: {err}"));
    }
    guard.insert(id.to_string(), worker);
    drop(guard);

    if let Err(e) = start_persistent_reaper(id, pid) {
        log_err(&format!("[mod:{id}] 启动常驻 worker 收割线程失败: {e}"));
        remove_persistent_worker(id, pid);
        unsafe { libc::close(ctrl_dup) };
        return Err(format!("[mod:{id}] 常驻 worker 收割线程启动失败"));
    }

    Ok((pid, ctrl_dup))
}

/// 常驻 Worker 投递 + 单次崩溃重试。返回 false 时 client_fd 已被关闭。
fn deliver_companion(client_fd: c_int, id: &str) -> bool {
    // 保留旧短命 worker 作为显式回退；默认走常驻池。
    if std::env::var("ZLOADER_COMPANION_LEGACY").as_deref() == Ok("1") {
        return spawn_companion_worker(client_fd, id);
    }

    for attempt in 1..=2 {
        let (pid, ctrl_fd) = match persistent_worker_for(id) {
            Ok(v) => v,
            Err(e) => {
                log_err(&format!("[mod:{id}] 常驻 worker 不可用: {e}"));
                continue;
            }
        };
        let sent = send_client_fd(ctrl_fd, client_fd);
        unsafe { libc::close(ctrl_fd) };

        match sent {
            Ok(()) => {
                // sendmsg 只代表进了 socket 缓冲；若 Worker 恰在此时崩溃，
                // 用 WNOHANG 立即发现并重试一次，避免把 fd 投进死通道。
                let mut status: c_int = 0;
                let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if r == 0 {
                    // 投递成功，父进程这份 client_fd 可以关闭；Worker 持有 dup。
                    unsafe { libc::close(client_fd) };
                    log(&format!(
                        "[mod:{id}] companion fd={client_fd} -> persistent worker pid={pid} (attempt={attempt})"
                    ));
                    return true;
                }
                log_err(&format!(
                    "[mod:{id}] persistent worker pid={pid} 投递瞬间退出，重试 attempt={attempt}"
                ));
                remove_persistent_worker(id, pid);
            }
            Err(errno) => {
                log_err(&format!(
                    "[mod:{id}] sendmsg -> persistent worker pid={pid} 失败 errno={errno}，重试 attempt={attempt}"
                ));
                remove_persistent_worker(id, pid);
            }
        }
    }

    fail_client(client_fd);
    log_err(&format!("[mod:{id}] 常驻 worker 连续两次不可用，已回复 REPL_FAIL"));
    false
}


/// 宿主测试专用：通过同一条 zl-worker-spawner 线程拉起任意命令，
/// 用于验证“请求线程退出后子进程仍存活”。仅 test 构建可见。
#[cfg(test)]
fn spawn_test_child(exe: &str, args: &[&str]) -> Result<c_int, String> {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    request_spawn("test", exe, owned, -1).map_err(|e| match e {
        SpawnError::NotSent(s) => format!("not sent: {s}"),
        SpawnError::Spawner(s) => format!("spawner: {s}"),
    })
}

/// 统计当前线程组任务数（`/proc/self/task` 目录项）。读取失败按 1 处理，
/// 保持旧行为 `_exit(0)`，绝不让一次诊断失败把 worker 永久挂住。
fn task_count() -> usize {
    std::fs::read_dir("/proc/self/task")
        .map(|rd| rd.filter_map(|e| e.ok()).count())
        .unwrap_or(1)
        .max(1)
}

/// 解析子进程入口参数。返回 None 表示不是内部 worker 调用。
fn worker_module_id(path: &str) -> Option<&str> {
    // v0.3.4：允许 <modules_root>/<id>/<任意相对路径>.so。
    // v0.4.5：模块根由 modules_roots() 决定，纯临时 Root 也能解析。
    // 仍严格拒绝 ..、空组件与非法 module_id。
    for root in modules_roots() {
        let prefix = format!("{root}/");
        let Some(rest) = path.strip_prefix(&prefix) else {
            continue;
        };
        let (id, rel) = rest.split_once('/')?;
        if !valid_module_id(id) || rel.is_empty() || !rel.ends_with(".so") {
            return None;
        }
        if rel.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
            return None;
        }
        return Some(id);
    }
    None
}

/// 内部子进程入口：`zloader --companion-worker <module_so_path> <client_fd_num>`。
/// 必须由 `main()` 在初始化 tokio / logger 之前调用。
pub fn maybe_run_companion_worker() -> Option<i32> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let flag = args.get(1)?;
    let persistent = match flag.as_os_str().to_str()? {
        "--companion-worker" => false,
        "--companion-worker-daemon" => true,
        _ => return None,
    };
    let flag_name = if persistent {
        "--companion-worker-daemon"
    } else {
        "--companion-worker"
    };
    if args.len() != 4 {
        eprintln!("zloader: invalid {flag_name} argc={}", args.len());
        return Some(127);
    }
    let Some(path) = args[2].to_str() else {
        eprintln!("zloader: {flag_name} path is not UTF-8");
        return Some(127);
    };
    let Ok(fd) = args[3].to_str().unwrap_or("").parse::<c_int>() else {
        eprintln!("zloader: {flag_name} fd is invalid");
        return Some(127);
    };
    if fd < 0 || fd > 65535 {
        eprintln!("zloader: {flag_name} fd out of range: {fd}");
        return Some(127);
    }
    let Some(id) = worker_module_id(path) else {
        eprintln!("zloader: {flag_name} path rejected: {path}");
        return Some(127);
    };

    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
        if libc::getppid() == 1 {
            libc::_exit(0);
        }
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    if persistent {
        return Some(serve_persistent_worker(path, fd));
    }
    log(&format!(
        "=== zloader companion worker pid={} fd={fd} id={id} ===",
        std::process::id()
    ));
    serve_module_companion(fd, id, path);

    // v0.3.2beta4 P0：模块可能在 entry 内 pthread_create + pthread_detach
    // 起后台监听线程（Kill UID Seccomp 的 seccomp_unotify）。直接 _exit(0)
    // 会把后台线程一起带走，受保护 App 无法启动。
    //
    // /proc/self/task 是 Linux 线程组的权威视图：只数目录项，不依赖 libc/pthread
    // 内部状态。entry 返回时仍有 >1 个任务，说明模块留下了活线程；主线程必须
    // pthread_exit(NULL)，让进程在所有线程自然结束后再退出。没有后台线程的
    // 一次性 companion 仍然 _exit(0) 秒退，零残留。
    finish_worker_after_entry();
}

/// entry 返回后的进程收尾。抽成独立函数是为了宿主机测试能直接验证
/// “detached 线程仍活着 → 主线程 pthread_exit，进程不退出”这一语义。
fn finish_worker_after_entry() -> ! {
    let tasks = task_count();
    if tasks > 1 {
        log(&format!(
            "=== zloader companion worker pid={} keepalive: tasks={tasks} ===",
            std::process::id()
        ));
        #[cfg(target_os = "android")]
        unsafe { libc::pthread_exit(std::ptr::null_mut()) };
        // 宿主机 glibc 的 pthread_exit 会抛 __forced_unwind，穿过 Rust 测试
        // catch_unwind 时触发 "exception not rethrow"；测试环境改用等价轮询：
        // 主线程不退出，直到 /proc/self/task 只剩自己。Android 生产路径仍走
        // bionic pthread_exit，行为与工单一致。
        #[cfg(not(target_os = "android"))]
        loop {
            unsafe { libc::usleep(10_000) };
            if task_count() <= 1 {
                unsafe { libc::_exit(0) };
            }
        }
    }
    unsafe { libc::_exit(0) };
}

// ---------------------------------------------------------------------------
// v0.3.9：常驻 Worker 进程侧
//
// 进程启动只 dlopen/dlsym 一次，之后阻塞在 recvmsg(ctrl_fd) 上；父进程
// 用 SCM_RIGHTS 投递 client_fd。每个 client 一个轻量线程，进程本身不会
// 因为某个模块 entry 崩溃而拖垮主守护。
// ---------------------------------------------------------------------------

struct LoadedCompanion {
    /// 保持 dlopen 句柄存活到进程结束；字段只用于所有权表达。
    _handle: *mut c_void,
    zn_connected: Option<usize>,
    entry: Option<usize>,
}

fn load_companion(path: &str, id: &str) -> Result<LoadedCompanion, String> {
    let c_path = CString::new(path).map_err(|_| format!("[mod:{id}] 路径含 NUL"))?;
    // 任务书要求常驻 Worker 只执行一次 RTLD_NOW | RTLD_LOCAL。
    let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        return Err(format!("[mod:{id}] dlopen {path} 失败: {}", dlerror_string()));
    }

    let zn_name = CString::new("zn_companion_module").unwrap();
    let zn_sym = unsafe { libc::dlsym(handle, zn_name.as_ptr()) };
    let zn = if zn_sym.is_null() {
        None
    } else {
        parse_zn_companion(id, path, zn_sym)
    };

    let entry_name = CString::new("zygisk_companion_entry").unwrap();
    let entry_sym = unsafe { libc::dlsym(handle, entry_name.as_ptr()) };
    if zn.is_none() && entry_sym.is_null() {
        unsafe { libc::dlclose(handle) };
        return Err(format!(
            "[mod:{id}] {path} 无 zygisk_companion_entry/zn_companion_module"
        ));
    }

    if let Some(zn) = &zn {
        call_zn_loaded(zn);
    }
    let entry = if entry_sym.is_null() { None } else { Some(entry_sym as usize) };
    log(&format!(
        "[mod:{id}] persistent worker loaded once path={path} entry={entry:?} zn={}",
        zn.as_ref().map(|z| z.version).unwrap_or(0)
    ));
    Ok(LoadedCompanion {
        _handle: handle,
        zn_connected: zn.map(|z| z.connected),
        entry,
    })
}

/// 在常驻 Worker 内处理单个 client（一个线程一次，不重复 dlopen）。
fn serve_loaded_client(
    client_fd: c_int,
    id: &str,
    zn_connected: Option<usize>,
    entry: Option<usize>,
) {
    if let Some(addr) = zn_connected {
        let connected: unsafe extern "C" fn(c_int) = unsafe { std::mem::transmute(addr) };
        unsafe { connected(client_fd) };
        // ZN onModuleConnected 接管 fd；不能在这里 close。
        log(&format!("[mod:{id}] onModuleConnected 返回（常驻 zn，fd 归模块）"));
        return;
    }
    let Some(addr) = entry else {
        unsafe { libc::close(client_fd) };
        return;
    };

    // 超时是我们给 peek 设的，绝不能留给模块。
    set_recv_timeout_ms(client_fd, 0);
    let inode = fd_socket_inode(client_fd);
    let entry: unsafe extern "C" fn(c_int) = unsafe { std::mem::transmute(addr) };
    unsafe { entry(client_fd) };
    // v0.3.9 P0 返修：Zygisk ABI 规定 entry 返回后由宿主关闭 client_fd。
    // 本函数本身运行在常驻 Worker 的处理线程里，线程总数必然 >= 2，不能再
    // 据此判断“模块留下了后台线程”；模块若需异步使用该 fd，必须自行 dup
    // 后再返回。close_client 内置 socket inode 校验，模块已关闭或 fd 已被
    // 复用时不会误关。
    close_client(client_fd, inode);
    log(&format!("[mod:{id}] companion entry 返回，常驻 worker 已关闭连接"));
}

fn serve_persistent_worker(path: &str, ctrl_fd: c_int) -> i32 {
    let Some(id) = worker_module_id(path) else {
        log_err(&format!("persistent worker path rejected: {path}"));
        let _ = write_all(ctrl_fd, &[REPL_FAIL]);
        return 127;
    };
    let loaded = match load_companion(path, id) {
        Ok(v) => v,
        Err(e) => {
            log_err(&e);
            let _ = write_all(ctrl_fd, &[REPL_FAIL]);
            return 1;
        }
    };
    if !write_all(ctrl_fd, &[WORKER_READY]) {
        log_err(&format!("[mod:{id}] 常驻 worker 写 READY 失败"));
        return 1;
    }
    log(&format!(
        "=== zloader persistent companion worker pid={} id={id} fd={ctrl_fd} ===",
        std::process::id()
    ));

    let inflight = Arc::new(AtomicUsize::new(0));
    let mut buf = [0u8; 32];
    loop {
        let (n, client_fd) = recv_msg_with_fd(ctrl_fd, &mut buf);
        if n <= 0 {
            break;
        }
        let Some(client_fd) = client_fd else {
            continue;
        };
        let before = inflight.fetch_add(1, Ordering::AcqRel);
        if before >= MAX_INFLIGHT_PER_WORKER {
            inflight.fetch_sub(1, Ordering::AcqRel);
            log_err(&format!(
                "[mod:{id}] 常驻 worker 并发已达上限 {MAX_INFLIGHT_PER_WORKER}，拒绝本次连接"
            ));
            unsafe { libc::close(client_fd) };
            continue;
        }
        let worker_inflight = Arc::clone(&inflight);
        let id_owned = id.to_string();
        let zn_connected = loaded.zn_connected;
        let entry = loaded.entry;
        let spawned = std::thread::Builder::new()
            .name(format!("zl-mod-{id}-{client_fd}"))
            .spawn(move || {
                serve_loaded_client(client_fd, &id_owned, zn_connected, entry);
                worker_inflight.fetch_sub(1, Ordering::AcqRel);
            });
        if let Err(e) = spawned {
            inflight.fetch_sub(1, Ordering::AcqRel);
            log_err(&format!("[mod:{id}] 常驻 worker 起处理线程失败: {e}"));
            unsafe { libc::close(client_fd) };
        }
    }

    // 父进程关闭 ctrl_fd：等在途请求收尾后干净退出，避免半途砍掉模块线程。
    while inflight.load(Ordering::Acquire) > 0 {
        unsafe { libc::usleep(10_000) };
    }
    log(&format!("[mod:{id}] 常驻 worker ctrl EOF，退出 0"));
    0
}



// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

pub fn start() {
    log("=== zloader companion start (v0.5.6 内置 broker + 临时 Root 单守护) ===");
    // 记下自己的域：万一 sockcreate 失败，排查 sepolicy 时需要知道 socket 实际落在哪个域
    if let Ok(ctx) = fs::read_to_string("/proc/self/context") {
        log(&format!("self context: {}", ctx.trim()));
    }

    // 载荷里若往已关闭的 socket 写，默认 SIGPIPE 会直接干掉整个守护进程
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    // v0.3.4：fork 只允许发生在这条常驻 spawner 线程。PR_SET_PDEATHSIG
    // 绑定父线程 task_struct；连接线程退出不能把 App 的 worker 一并带走。
    match ensure_worker_spawner() {
        Some(_) => log("zl-worker-spawner started"),
        None => log_err("! zl-worker-spawner 启动失败，companion worker 将不可用"),
    }

    // ---- 1. 尝试 dlopen 主载荷并解析 companion entry（解析不到也继续常驻）----
    let payload_entry: Option<usize> = match CString::new(PAYLOAD) {
        Ok(c_payload) => {
            let handle = unsafe { libc::dlopen(c_payload.as_ptr(), libc::RTLD_NOW) };
            if handle.is_null() {
                log_err(&format!("dlopen {PAYLOAD} 失败: {}（继续常驻，仅提供目录代理）", dlerror_string()));
                None
            } else {
                log(&format!("dlopen {PAYLOAD} ok"));
                let c_sym = CString::new("zygisk_companion_entry").unwrap();
                let sym = unsafe { libc::dlsym(handle, c_sym.as_ptr()) };
                if sym.is_null() {
                    // Vector 的 libzygisk.so 不导出 zygisk_companion_entry（走 binder 到 vectord）。
                    // v1.4.4 起不再落 companion.skip 退出：本进程还要给 getModuleDir 当 root 代理。
                    log(&format!(
                        "主载荷无 zygisk_companion_entry: {}（继续常驻）",
                        dlerror_string()
                    ));
                    None
                } else {
                    log(&format!("zygisk_companion_entry @ {:#x}", sym as usize));
                    Some(sym as usize)
                }
            }
        }
        Err(_) => {
            log_err("payload 路径含 NUL（继续常驻）");
            None
        }
    };

    // ---- 1.5 启动 root-only 匿名 socketpair broker（默认主通道，零 SELinux 策略）----
    let broker_entry = payload_entry;
    let _broker_thr = std::thread::Builder::new()
        .name("zl-broker".into())
        .spawn(move || run_broker_loop(broker_entry));

    // 迁回根 cgroup：避免被 App 侧的 freezer 连带冻结（守护进程必须始终可 accept）
    {
        let _ = fs::write("/dev/cgroup/cgroup.procs", format!("{}\n", std::process::id()));
        let _ = fs::write("/sys/fs/cgroup/cgroup.procs", format!("{}\n", std::process::id()));
    }

    // 默认不再创建 /dev/zloader-lsposed/companion.sock，避免触碰自定义 SELinux 类型；
    // 仅当存在 legacy_sock.flag 时启动旧版具名 socket 兼容回退。
    if !std::path::Path::new(LEGACY_SOCK_FLAG).exists() {
        let _ = fs::remove_file(SOCK_PATH);
        log("zero-sepolicy mode: companion_broker.sock active, legacy companion.sock disabled");
        return;
    }
    log("legacy_sock.flag detected: also enabling legacy /dev/zloader-lsposed/companion.sock");
    let _ = std::thread::Builder::new()
        .name("zl-legacy".into())
        .spawn(move || run_legacy_listener(payload_entry));
}

/// 旧版具名 socket 兼容循环（只有存在 legacy_sock.flag 时才跑）。
fn run_legacy_listener(payload_entry: Option<usize>) {
    // ---- 2. 建旧版具名 socket（仅回退模式）----
    if let Some(dir) = std::path::Path::new(SOCK_PATH).parent() {
        let _ = fs::create_dir_all(dir);
    }
    let _ = fs::remove_file(SOCK_PATH);

    let c_sock = match CString::new(SOCK_PATH) {
        Ok(p) => p,
        Err(_) => {
            log_err("! socket 路径含 NUL");
            return;
        }
    };
    let (addr, len) = match unsafe { sockaddr_un(&c_sock) } {
        Some(v) => v,
        None => {
            log_err("! socket 路径过长");
            return;
        }
    };

    // socket 对象的 SID 在 socket() 这一刻定下，必须先设创建上下文
    match set_sockcreate_context(Some(SOCKET_CONTEXT)) {
        Ok(()) => log(&format!("sockcreate context -> {SOCKET_CONTEXT}")),
        Err(e) => log_err(&format!(
            "! 写 {SOCKCREATE_PROC} 失败: {e}（connectto 仍按本进程域判定，App 侧大概率被拒）"
        )),
    }
    let listen_fd = unsafe {
        libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
    };
    let _ = set_sockcreate_context(None);

    if listen_fd < 0 {
        log_err(&format!(
            "! socket() failed: {}",
            std::io::Error::last_os_error()
        ));
        return;
    }

    let rc = unsafe { libc::bind(listen_fd, &addr as *const _ as *const libc::sockaddr, len) };
    if rc != 0 {
        log_err(&format!(
            "! bind {SOCK_PATH} failed: {}",
            std::io::Error::last_os_error()
        ));
        unsafe { libc::close(listen_fd) };
        return;
    }

    // App / system_server 都要能连，权限只能给 0666
    let rc = unsafe { libc::chmod(c_sock.as_ptr(), 0o666) };
    if rc != 0 {
        log_err(&format!(
            "! chmod 0666 {SOCK_PATH} failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    label_socket(SOCK_PATH);

    if unsafe { libc::listen(listen_fd, 16) } != 0 {
        log_err(&format!(
            "! listen failed: {}",
            std::io::Error::last_os_error()
        ));
        unsafe { libc::close(listen_fd) };
        return;
    }
    log(&format!("listening on {SOCK_PATH} (fd={listen_fd})"));

    // 迁回根 cgroup：避免被 App 侧的 freezer 连带冻结（守护进程必须始终可 accept）
    {
        let _ = fs::write("/dev/cgroup/cgroup.procs", format!("{}\n", std::process::id()));
        let _ = fs::write("/sys/fs/cgroup/cgroup.procs", format!("{}\n", std::process::id()));
    }

    // ---- 3. accept -> peek 首字节 -> 分发 ----
    loop {
        let client_fd = unsafe {
            libc::accept4(
                listen_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if client_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            log_err(&format!("! accept failed: {err}"));
            std::thread::sleep(std::time::Duration::from_millis(100));
            continue;
        }

        set_recv_timeout_ms(client_fd, PEEK_TIMEOUT_MS);

        // ---- P0 闸门 1：对端身份。必须在任何 peek / read / open 之前做 ----
        // 拿不到凭据或不在准入集合内：直接 close，不回任何字节（连 REPL_FAIL 都不给，
        // 免得未授权方据此判断 socket 是否为 ZLoader）。
        let cred = match peer_cred(client_fd) {
            Some(c) => c,
            None => {
                log_err(&format!("fd={client_fd}: 取不到对端凭据，关闭连接"));
                unsafe { libc::close(client_fd) };
                continue;
            }
        };
        if !peer_allowed(&cred) {
            log_err(&format!(
                "拒绝连接: uid={} pid={} 不在作用域白名单（allow.list）",
                cred.uid, cred.pid
            ));
            unsafe { libc::close(client_fd) };
            continue;
        }

        // 只窥探 1 字节，不消费：判别是管理命令还是主载荷的裸连接
        let mut first = [0u8; 1];
        let n = unsafe {
            libc::recv(
                client_fd,
                first.as_mut_ptr() as *mut c_void,
                1,
                libc::MSG_PEEK,
            )
        };

        if n == 1 && first[0] == REQ_MODULE_DIR {
            // 目录代理：同步处理（open 很快，不值得开线程）
            set_recv_timeout_ms(client_fd, REQ_TIMEOUT_MS);
            if !consume_cmd_byte(client_fd) {
                log_err(&format!("fd={client_fd}: 消费命令字节失败，关闭"));
                unsafe { libc::close(client_fd) };
                continue;
            }
            match read_request(client_fd) {
                Some(id) => {
                    // P0 闸门 2：只把「已启用的模块」目录交出去
                    if !module_allowed(&id, cred.uid) {
                        log_err(&format!(
                            "REQ_MODULE_DIR 拒绝: uid={} 请求的模块 {id} 未启用",
                            cred.uid
                        ));
                        let _ = write_all(client_fd, &[REPL_FAIL]);
                        unsafe { libc::close(client_fd) };
                        continue;
                    }
                    let Some(dir) = module_dir(&id) else {
                        log_err(&format!("REQ_MODULE_DIR 不存在: id={id}"));
                        let _ = write_all(client_fd, &[REPL_FAIL]);
                        unsafe { libc::close(client_fd) };
                        continue;
                    };
                    log(&format!(
                        "REQ_MODULE_DIR id={id} uid={}",
                        cred.uid
                    ));
                    send_dir_fd(client_fd, &dir);
                }
                None => {
                    let _ = write_all(client_fd, &[REPL_FAIL]);
                }
            }
            unsafe { libc::close(client_fd) };
            continue;
        }

        if n == 1 && first[0] == REQ_COMPANION {
            // 第三方 companion：读完 id 后交给独立线程（entry 可能长时间阻塞）
            set_recv_timeout_ms(client_fd, REQ_TIMEOUT_MS);
            if !consume_cmd_byte(client_fd) {
                log_err(&format!("fd={client_fd}: 消费命令字节失败，关闭"));
                unsafe { libc::close(client_fd) };
                continue;
            }
            let id = match read_request(client_fd) {
                Some(id) => id,
                None => {
                    let _ = write_all(client_fd, &[REPL_FAIL]);
                    unsafe { libc::close(client_fd) };
                    continue;
                }
            };
            log(&format!(
                "REQ_COMPANION id={id} uid={}",
                cred.uid
            ));
            // P0 闸门 2：0x02 会 dlopen 模块的 .so 并以 root 执行它的 entry，
            // 未启用模块必须挡在 spawn 之前，不能等进了线程再判断。
            if !module_allowed(&id, cred.uid) {
                log_err(&format!(
                    "REQ_COMPANION 拒绝: uid={} 请求的模块 {id} 未启用",
                    cred.uid
                ));
                let _ = write_all(client_fd, &[REPL_FAIL]);
                unsafe { libc::close(client_fd) };
                continue;
            }
            if !deliver_companion(client_fd, &id) {
                log_err(&format!("REQ_COMPANION deliver failed: id={id}"));
            }
            continue;
        }

        // 其余情况：主载荷的 companion 连接
        match payload_entry {
            Some(addr) => {
                let inode = fd_socket_inode(client_fd);
                set_recv_timeout_ms(client_fd, 0);
                log(&format!("accepted fd={client_fd} inode={inode:?} -> 主载荷 entry"));
                let spawned = std::thread::Builder::new()
                    .name(format!("companion-{client_fd}"))
                    .spawn(move || {
                        let entry: unsafe extern "C" fn(c_int) =
                            unsafe { std::mem::transmute(addr) };
                        unsafe { entry(client_fd) };
                        close_client(client_fd, inode);
                        log(&format!("entry returned, done fd={client_fd}"));
                    });
                if let Err(e) = spawned {
                    log_err(&format!("! spawn thread failed: {e}"));
                    close_client(client_fd, inode);
                }
            }
            None => {
                log_err(&format!(
                    "fd={client_fd}: 主载荷不实现 companion，且首字节不是 0x01/0x02，关闭"
                ));
                unsafe { libc::close(client_fd) };
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 单测（主机侧：cargo test -p companion --lib）
// 只覆盖纯判定逻辑，不碰 socket / 磁盘 —— 真机行为在报告第七节另验。
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn companion_timeouts_are_finite_bounded_and_ordered() {
        // v0.5.2：peek 只用于判别首字节，必须明显短于完整请求；
        // 两者都必须远小于目标 App 的 SIGCONT 容忍窗口，超时只返回失败给模块。
        assert_eq!(PEEK_TIMEOUT_MS, 500);
        assert_eq!(REQ_TIMEOUT_MS, 1_500);
        assert!(PEEK_TIMEOUT_MS > 0 && PEEK_TIMEOUT_MS < REQ_TIMEOUT_MS);
        assert!(REQ_TIMEOUT_MS <= 2_000, "REQ timeout must stay bounded");
    }

    // ---- 模块 ID 语法：路径穿越与怪字符必须死 ----

    #[test]
    fn module_id_rejects_traversal() {
        for bad in ["..", "../x", "a/b", "a\\b", ".", "./x", "a b", "a\tb"] {
            assert!(!valid_module_id(bad), "应拒绝: {bad:?}");
        }
    }

    #[test]
    fn module_id_rejects_shell_metachars() {
        // 这些字符进不了 shell（服务端不拼 shell），但也没理由放进来
        for bad in ["a;b", "a$(id)", "a`id`", "a'b", "a\"b", "a|b", "a&b", "a>b"] {
            assert!(!valid_module_id(bad), "应拒绝: {bad:?}");
        }
    }

    #[test]
    fn module_id_rejects_empty_and_overlong() {
        assert!(!valid_module_id(""));
        assert!(!valid_module_id(&"a".repeat(MAX_ID_LEN + 1)));
        assert!(valid_module_id(&"a".repeat(MAX_ID_LEN)));
    }

    #[test]
    fn module_id_accepts_normal() {
        for ok in ["vector_zd", "hmah", "fusehide", "my-mod_v2", "A1"] {
            assert!(valid_module_id(ok), "应接受: {ok:?}");
        }
        // 服务端比 WebUI 更严：点号一律不接受（`..` 穿越的根就在这里掐掉）。
        // KSU 模块 id 的规范字符集本来就是 [A-Za-z0-9_-]。
        assert!(!valid_module_id("com.foo.bar"));
    }

    // ---- 模块白名单 ----

    #[test]
    fn self_module_never_allowed() {
        // 即便名单被人为写入 zloader_core，也必须拒绝 —— root 也一样
        let enabled = ids(&["zloader_core"]);
        assert!(!module_allowed_by(SELF_MODULE, 0, &enabled, &[], None));
        assert!(!module_allowed_by(SELF_MODULE, 1000, &enabled, &[], None));
        assert!(!module_allowed_by(SELF_MODULE, 10086, &enabled, &[], None));
    }

    #[test]
    fn core_module_allowed_without_list() {
        // root / system_server 不需要任何名单
        assert!(module_allowed_by("vector_zd", 0, &[], &[], None));
        assert!(module_allowed_by("vector_zd", 1000, &[], &[], None));
        // 普通 App 没进 LSPosed 作用域 → 不给
        assert!(!module_allowed_by("vector_zd", 10086, &[], &[], None));
    }

    // ---- P2-C：vector_zd 只对 LSPosed 作用域内的 App 开放 ----

    #[test]
    fn vector_zd_requires_lsposed_scope() {
        let lsp: Vec<u32> = vec![1000, 10123];
        assert!(module_allowed_by("vector_zd", 10123, &[], &lsp, None), "在作用域内应放行");
        assert!(
            !module_allowed_by("vector_zd", 10456, &[], &lsp, None),
            "不在作用域内的 App 不能拿 vector_zd 目录"
        );
        // 即便 allow.list 里有它（enabled 名单命中）也无济于事：核心模块走的是作用域表
        let enabled = ids(&["vector_zd"]);
        assert!(!module_allowed_by("vector_zd", 10456, &enabled, &lsp, None));
    }

    // ---- v0.4.5：五框架主模块都必须受同一条 LSPosed 作用域闸门约束 ----

    #[test]
    fn all_core_framework_modules_require_lsposed_scope() {
        let lsp: Vec<u32> = vec![1000, 10123];
        for id in [
            "vector_zd",
            "zygisk_vector",
            "zygisk_lsposed",
            "lsposed",
            "jingmatrix_lsposed",
        ] {
            assert!(module_allowed_by(id, 0, &[], &[], None), "{id} root 应放行");
            assert!(module_allowed_by(id, 1000, &[], &[], None), "{id} system_server 应放行");
            assert!(
                module_allowed_by(id, 10123, &[], &lsp, None),
                "{id} 在 LSPosed 作用域内应放行"
            );
            assert!(
                !module_allowed_by(id, 10456, &[], &lsp, None),
                "{id} 作用域外 App 不能拿核心目录"
            );
            // 即便 enabled 名单命中，也不能绕过作用域闸门。
            let enabled = ids(&[id]);
            assert!(
                !module_allowed_by(id, 10456, &enabled, &lsp, None),
                "{id} 不能靠 enabled 名单绕过作用域"
            );
        }
    }

    #[test]
    fn broker_primary_companion_allows_shell_but_not_module_requests() {
        assert!(broker_can_open_session(UID_SHELL));
        assert!(broker_can_open_session(UID_RADIO));
        assert!(broker_cmd_allowed(UID_SHELL, REQ_PRIMARY_COMPANION));
        assert!(broker_cmd_allowed(UID_RADIO, REQ_PRIMARY_COMPANION));

        assert!(!broker_cmd_allowed(UID_SHELL, REQ_COMPANION));
        assert!(!broker_cmd_allowed(UID_SHELL, REQ_MODULE_DIR));
        assert!(!broker_cmd_allowed(UID_RADIO, REQ_COMPANION));

        // 原 P2-A 语义不变：模块级能力仍拒绝系统公共身份。
        assert!(!broker_peer_allowed(UID_SHELL));
        assert!(!broker_peer_allowed(UID_RADIO));
        assert!(!broker_cmd_allowed(UID_SHELL, 0xff));
    }

    #[test]
    fn artd_allowed_for_core_broker_but_not_other_system_uids() {
        assert!(broker_peer_allowed(UID_ARTD));
        assert!(module_allowed_by(
            "zygisk_lsposed",
            UID_ARTD,
            &[],
            &[],
            None
        ));

        for uid in [UID_RADIO, UID_SHELL, 1083] {
            assert!(!broker_peer_allowed(uid), "uid {uid} 不应通过 broker 准入");
            assert!(
                !module_allowed_by("zygisk_lsposed", uid, &[], &[], None),
                "uid {uid} 不应通过核心框架模块闸门"
            );
        }

        // ARTD 只豁免核心框架的作用域查询，不豁免非核心模块的 enabled 校验。
        assert!(!module_allowed_by("third_party", UID_ARTD, &[], &[], None));
        let enabled = ids(&["third_party"]);
        assert!(module_allowed_by(
            "third_party",
            UID_ARTD,
            &enabled,
            &[],
            None
        ));
    }

    #[test]
    fn module_must_be_in_enabled_list() {
        let enabled = ids(&["hmah", "fusehide"]);
        assert!(module_allowed_by("hmah", 10086, &enabled, &[], None));
        assert!(!module_allowed_by("not_installed", 10086, &enabled, &[], None));
        assert!(!module_allowed_by("hmah2", 10086, &enabled, &[], None), "前缀不算命中");
    }

    // ---- v0.1-beta9 §3.4：可选的模块作用域绑定 ----

    #[test]
    fn module_scope_optional_binding() {
        let enabled = ids(&["hmah"]);
        // 有文件且命中 → 放行
        assert!(module_allowed_by("hmah", 10086, &enabled, &[], Some(&[10086, 10123])));
        // 有文件且未命中 → 拒绝
        assert!(!module_allowed_by("hmah", 10456, &enabled, &[], Some(&[10086, 10123])));
        // 有文件但为空 → 拒绝所有普通 App
        assert!(!module_allowed_by("hmah", 10086, &enabled, &[], Some(&[])));
        // 无文件 → 维持「已启用即放行」
        assert!(module_allowed_by("hmah", 10456, &enabled, &[], None));
        // root 不受作用域文件影响
        assert!(module_allowed_by("hmah", 0, &enabled, &[], Some(&[])));
        // 未启用的模块即便命中作用域文件也拒绝
        assert!(!module_allowed_by("not_installed", 10086, &enabled, &[], Some(&[10086])));
    }

    // ---- allow.list 解析 ----

    #[test]
    fn allow_rows_parse_mixed() {
        let text = "# 注释\n\nuid:1000\n2000\ncom.example.app\n*\nuid:abc\n";
        let (wildcard, uids, pkgs) = parse_allow_rows(text);
        assert!(wildcard);
        assert_eq!(uids, vec![1000, 2000]);
        assert_eq!(pkgs, vec!["com.example.app"]);
    }

    #[test]
    fn allow_rows_without_wildcard() {
        let (wildcard, uids, pkgs) = parse_allow_rows("uid:10086\n# x\n");
        assert!(!wildcard);
        assert_eq!(uids, vec![10086]);
        assert!(pkgs.is_empty());
    }

    // ---- 对端准入 ----

    #[test]
    fn root_and_system_always_allowed() {
        assert!(peer_allowed_by(0, false, &[]));
        assert!(peer_allowed_by(1000, false, &[]));
    }

    #[test]
    fn ordinary_uid_needs_membership() {
        let uids = vec![10086, 10123];
        assert!(peer_allowed_by(10086, false, &uids));
        assert!(!peer_allowed_by(10999, false, &uids));
    }

    #[test]
    fn wildcard_allows_every_uid() {
        assert!(peer_allowed_by(10999, true, &[]));
    }

    // ---- P2-A：radio / shell 无条件拒绝 ----

    #[test]
    fn radio_and_shell_denied_even_when_listed() {
        // 即便 allow.list 明确写了这两个 uid，也必须拒绝
        let uids = vec![1001, 2000, 10086];
        assert!(!peer_allowed_by(1001, false, &uids), "radio 不得通过");
        assert!(!peer_allowed_by(2000, false, &uids), "shell 不得通过");
        // 也不许被 `*` 放行
        assert!(!peer_allowed_by(1001, true, &[]));
        assert!(!peer_allowed_by(2000, true, &[]));
        // 1001..9999 这一档系统服务身份同样不给（0/1000 已在前面返回 true）
        assert!(!peer_allowed_by(1013, true, &[]), "media 等系统身份不开放");
        // 普通 App 仍按名单放行
        assert!(peer_allowed_by(10086, false, &uids));
        assert!(peer_allowed_by(10086, true, &[]));
    }

    #[test]
    fn ordinary_uid_denied_when_list_missing() {
        // 真机上 allow.list 不存在时快照为空集合 —— 普通 App 一律拒绝
        if std::path::Path::new(&allow_list_path()).exists() {
            return; // 宿主环境被污染，跳过
        }
        let a = allow_snapshot();
        assert!(!a.wildcard);
        assert!(!peer_allowed_by(10999, a.wildcard, &a.uids));
    }

    #[test]
    fn unknown_module_denied_when_lists_missing() {
        if enabled_lists()
            .iter()
            .any(|p| std::path::Path::new(p).exists())
        {
            return;
        }
        assert!(!module_allowed("some_random_module", 10086));
        assert!(module_allowed("vector_zd", 0));
    }

    // ---- v0.3.2：fork worker 并发上限 / 崩溃隔离 / 零僵尸 ----

    #[test]
    fn worker_survives_after_requesting_thread_exits() {
        // 旧病根：fork 发生在 serve_brokered_client 连接线程里，连接线程
        // 退出时 PR_SET_PDEATHSIG(SIGKILL) 会立刻杀掉 worker。现在 fork
        // 由常驻 zl-worker-spawner 执行，请求线程退出 200ms 后子进程必须
        // 仍然存活。
        let (tx, rx) = mpsc::channel::<Result<c_int, String>>();
        let requester = std::thread::Builder::new()
            .name("test-requesting-thread".into())
            .spawn(move || {
                let pid = spawn_test_child("/bin/sleep", &["0.6"]);
                let _ = tx.send(pid);
                // 请求线程立即退出；若 spawner 仍在旧线程里，子进程会被 SIGKILL。
            })
            .expect("spawn requesting thread");
        let pid = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("spawner 未回传 pid")
            .expect("spawner 拉起 /bin/sleep 失败");
        requester.join().expect("requesting thread panic");

        unsafe { libc::usleep(200_000) };
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        assert!(alive, "请求线程退出 200ms 后 worker 已被误杀");

        let mut status: libc::c_int = 0;
        let reaped = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(reaped, pid, "worker 未被回收");
    }

    #[test]
    fn worker_slots_enforce_limit_and_release() {
        let slots = WorkerSlots::new(2);
        assert_eq!(slots.active(), 0);
        assert!(slots.try_acquire());
        assert!(slots.try_acquire());
        assert_eq!(slots.active(), 2);
        assert!(!slots.try_acquire(), "超过上限必须拒绝");
        slots.release();
        assert_eq!(slots.active(), 1);
        assert!(slots.try_acquire(), "释放后应允许新 worker");
    }

    #[test]
    fn worker_entry_path_must_be_module_true_path() {
        assert_eq!(
            worker_module_id("/data/adb/modules/vector_zd/zygisk/arm64-v8a.so"),
            Some("vector_zd")
        );
        assert!(worker_module_id("/data/adb/modules/../zygisk/arm64-v8a.so").is_none());
        assert!(worker_module_id("/data/adb/modules/a/../evil.so").is_none());
        assert_eq!(
            worker_module_id("/data/adb/modules/demo/lib/arm64-v8a/libfoo.so"),
            Some("demo")
        );
        assert!(worker_module_id("/data/adb/modules/a/not-an-so").is_none());
        assert!(worker_module_id("/dev/zloader-lsposed/modules/a.so").is_none());
    }

    #[test]
    fn precise_wait_does_not_reap_sibling() {
        let wanted = unsafe { libc::fork() };
        if wanted == 0 {
            unsafe { libc::_exit(7) };
        }
        assert!(wanted > 0);
        let sibling = unsafe { libc::fork() };
        if sibling == 0 {
            unsafe {
                libc::sleep(2);
                libc::_exit(0);
            }
        }
        assert!(sibling > 0, "fork sibling failed");

        let mut st: libc::c_int = 0;
        assert_eq!(unsafe { libc::waitpid(wanted, &mut st, 0) }, wanted);
        // 只等 wanted，不碰 sibling：sibling 仍活着，WNOHANG 必须返回 0。
        assert_eq!(unsafe { libc::waitpid(sibling, &mut st, libc::WNOHANG) }, 0);
        unsafe {
            libc::kill(sibling, libc::SIGKILL);
            libc::waitpid(sibling, &mut st, 0);
        }
    }

    extern "C" fn hold_detached_thread(_: *mut libc::c_void) -> *mut libc::c_void {
        // 300ms 足够父测试观察到“主线程已 pthread_exit 但进程仍活着”。
        unsafe { libc::usleep(300_000) };
        std::ptr::null_mut()
    }

    #[test]
    fn worker_with_detached_thread_stays_alive_until_thread_exits() {
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let mut tid: libc::pthread_t = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::pthread_create(
                    &mut tid as *mut _,
                    std::ptr::null(),
                    hold_detached_thread,
                    std::ptr::null_mut(),
                )
            };
            if rc != 0 {
                unsafe { libc::_exit(90) };
            }
            unsafe { libc::pthread_detach(tid) };
            // 模拟 serve_module_companion 返回：主线程走 finish_worker_after_entry，
            // 若按旧逻辑 _exit(0)，进程会立刻消失；新逻辑必须等 detached 线程结束。
            finish_worker_after_entry();
        }
        assert!(pid > 0, "fork 失败: {}", std::io::Error::last_os_error());

        // 100ms 时 detached 线程还在 sleep，进程必须还活着。
        unsafe { libc::usleep(100_000) };
        let mut status: libc::c_int = 0;
        let alive = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        assert_eq!(alive, 0, "detached 线程未结束，worker 进程不能提前退出");

        // 阻塞等待：线程 300ms 结束后，pthread_exit 的主线程随最后一个线程退出。
        let reaped = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(reaped, pid, "worker 必须在后台线程结束后退出");
        assert!(libc::WIFEXITED(status), "worker 应为正常退出");
    }

    #[test]
    fn forked_worker_crash_is_reaped_without_zombie() {
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            // 模拟第三方模块 .so 崩溃：只终止子进程，不执行任何清理逻辑
            unsafe {
                libc::raise(libc::SIGKILL);
                libc::_exit(99);
            }
        }
        assert!(pid > 0, "fork 失败: {}", std::io::Error::last_os_error());

        let mut status: libc::c_int = 0;
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(r, pid, "父进程必须收到 worker 退出");
        assert!(libc::WIFSIGNALED(status), "worker 应按信号退出");

        // 已经 wait 过的 pid 不能再被 WNOHANG 捞到；没有僵尸可回收。
        let mut status2: libc::c_int = 0;
        let r2 = unsafe { libc::waitpid(pid, &mut status2, libc::WNOHANG) };
        assert_eq!(r2, -1);
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ECHILD));
        // 父测试进程继续执行：崩溃隔离成立
        assert_eq!(1 + 1, 2);
    }

    // ---- v0.3.9：常驻 Worker 复用 / 崩溃替换 / 模块隔离 ----

    fn test_seqpair() -> (c_int, c_int) {
        let mut sv = [-1; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0, "socketpair: {}", std::io::Error::last_os_error());
        (sv[0], sv[1])
    }

    fn test_tmp_path(tag: &str) -> String {
        format!("/tmp/zl_v039_{tag}_{}", std::process::id())
    }

    /// fork 一个只接收 SCM_RIGHTS 的假 Worker：每收到一个 fd 就往文件追加一字节，
    /// 用于验证同一 PID 被复用、跨请求状态仍留在同一进程。
    fn spawn_fd_sink(path: &str) -> (c_int, c_int) {
        let c_path = CString::new(path).unwrap();
        let (parent, child) = test_seqpair();
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe { libc::close(parent) };
            let mut buf = [0u8; 32];
            loop {
                let (n, fd) = recv_msg_with_fd(child, &mut buf);
                if n <= 0 {
                    break;
                }
                if let Some(fd) = fd {
                    unsafe { libc::close(fd) };
                }
                let f = unsafe {
                    libc::open(
                        c_path.as_ptr(),
                        libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
                        0o644,
                    )
                };
                if f >= 0 {
                    unsafe {
                        libc::write(f, b"A".as_ptr() as *const c_void, 1);
                        libc::close(f);
                    }
                }
            }
            unsafe { libc::_exit(0) };
        }
        assert!(pid > 0, "fork: {}", std::io::Error::last_os_error());
        unsafe { libc::close(child) };
        (pid, parent)
    }

    fn install_fake_worker(id: &str, pid: c_int, ctrl_fd: c_int) {
        assert!(WORKER_SLOTS.try_acquire(), "测试 Worker 槽位获取失败");
        persistent_workers().lock().insert(
            id.to_string(),
            PersistentWorker { pid, ctrl_fd, path: "/tmp/test-fake.so".to_string() },
        );
    }

    fn cleanup_fake_worker(id: &str, pid: c_int) {
        remove_persistent_worker(id, pid);
        let mut status: c_int = 0;
        let _ = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    }

    #[test]
    fn persistent_worker_reuses_pid_and_keeps_state() {
        let id = format!("v039_reuse_{}", std::process::id());
        let state = test_tmp_path("reuse");
        let _ = fs::remove_file(&state);
        let (pid, ctrl) = spawn_fd_sink(&state);
        install_fake_worker(&id, pid, ctrl);

        let (c1, peer1) = test_seqpair();
        let (c2, peer2) = test_seqpair();
        assert!(deliver_companion(c1, &id), "第一次请求必须投递到常驻 worker");
        assert!(deliver_companion(c2, &id), "第二次请求必须复用同一 worker");
        unsafe {
            libc::close(peer1);
            libc::close(peer2);
        }
        unsafe { libc::usleep(80_000) };

        let bytes = fs::read(&state).unwrap_or_default();
        assert_eq!(bytes.len(), 2, "同一 worker 必须处理两个请求，状态文件记录 2 次");
        assert_eq!(unsafe { libc::kill(pid, 0) }, 0, "复用期间 worker 不能退出");

        let pool_pid = persistent_workers().lock().get(&id).map(|w| w.pid);
        assert_eq!(pool_pid, Some(pid), "池内 PID 必须保持不变");
        cleanup_fake_worker(&id, pid);
        let _ = fs::remove_file(&state);
    }

    #[test]
    fn persistent_worker_crash_is_replaced_by_new_pid() {
        let id = format!("v039_crash_{}", std::process::id());
        let first_state = test_tmp_path("crash_first");
        let second_state = test_tmp_path("crash_second");
        let _ = fs::remove_file(&first_state);
        let _ = fs::remove_file(&second_state);

        let (pid1, ctrl1) = spawn_fd_sink(&first_state);
        install_fake_worker(&id, pid1, ctrl1);
        let (c1, peer1) = test_seqpair();
        assert!(deliver_companion(c1, &id));
        unsafe { libc::close(peer1) };
        unsafe { libc::kill(pid1, libc::SIGKILL) };
        let mut status: c_int = 0;
        let _ = unsafe { libc::waitpid(pid1, &mut status, 0) };
        remove_persistent_worker(&id, pid1);
        assert!(persistent_workers().lock().get(&id).is_none());

        let (pid2, ctrl2) = spawn_fd_sink(&second_state);
        assert_ne!(pid1, pid2);
        install_fake_worker(&id, pid2, ctrl2);
        let (c2, peer2) = test_seqpair();
        assert!(deliver_companion(c2, &id), "崩溃后新 worker 必须能正常握手");
        unsafe { libc::close(peer2) };
        unsafe { libc::usleep(60_000) };
        assert_eq!(fs::read(&second_state).unwrap_or_default().len(), 1);
        cleanup_fake_worker(&id, pid2);
        let _ = fs::remove_file(&first_state);
        let _ = fs::remove_file(&second_state);
    }

    static MODULES_ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn temp_root_modules_dir_resolves_and_rejects_escape() {
        let _guard = MODULES_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let old_modules = std::env::var_os("ZLOADER_MODULES_DIR");
        let old_vardir = std::env::var_os("ZLOADER_VARDIR");
        let root = test_tmp_path("modules");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(format!("{root}/demo/zygisk")).unwrap();
        fs::write(format!("{root}/demo/zygisk/arm64-v8a.so"), b"test").unwrap();
        std::env::set_var("ZLOADER_MODULES_DIR", &root);
        std::env::set_var("ZLOADER_VARDIR", &root);

        let so = format!("{root}/demo/zygisk/arm64-v8a.so");
        assert_eq!(worker_module_id(&so), Some("demo"));
        assert_eq!(module_dir("demo").as_deref(), Some(format!("{root}/demo").as_str()));
        assert_eq!(companion_module_path("demo").unwrap(), so);
        assert_eq!(lsposed_uids_paths()[0], format!("{root}/lsposed_uids.list"));

        assert!(worker_module_id(&format!("{root}/../escape/zygisk/x.so")).is_none());
        assert!(worker_module_id(&format!("{root}/demo/../x.so")).is_none());
        assert!(module_dir("../escape").is_none());
        assert!(companion_module_path("../escape").is_err());

        match old_modules {
            Some(v) => std::env::set_var("ZLOADER_MODULES_DIR", v),
            None => std::env::remove_var("ZLOADER_MODULES_DIR"),
        }
        match old_vardir {
            Some(v) => std::env::set_var("ZLOADER_VARDIR", v),
            None => std::env::remove_var("ZLOADER_VARDIR"),
        }
        let _ = fs::remove_dir_all(&root);
    }

    unsafe extern "C" fn test_sync_entry_without_close(_fd: c_int) {}

    #[test]
    fn persistent_worker_closes_client_fd_after_sync_entry() {
        let (client, peer) = test_seqpair();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            // 模拟常驻 Worker：主线程仍在 recvmsg 循环，当前处理线程是第 2 条。
            assert!(task_count() >= 2, "测试必须运行在多线程 Worker 上下文");
            serve_loaded_client(
                client,
                "v039_sync_close",
                None,
                Some(test_sync_entry_without_close as usize),
            );
        });
        started_rx.recv().unwrap();
        worker.join().unwrap();

        // entry 不主动关闭；serve_loaded_client 必须关闭 client_fd，让 peer 立即 EOF。
        let flags = unsafe { libc::fcntl(peer, libc::F_GETFL) };
        assert!(flags >= 0, "F_GETFL 失败: {}", std::io::Error::last_os_error());
        let rc = unsafe { libc::fcntl(peer, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        assert_eq!(rc, 0, "F_SETFL 失败: {}", std::io::Error::last_os_error());
        let mut byte = 0u8;
        let n = unsafe { libc::read(peer, &mut byte as *mut _ as *mut c_void, 1) };
        assert_eq!(
            n, 0,
            "client_fd 未关闭：peer read 应为 EOF(0)，实际 {n} errno={}",
            std::io::Error::last_os_error()
        );
        unsafe { libc::close(peer) };
    }

    #[test]
    fn module_a_worker_crash_does_not_affect_module_b() {
        let a = format!("v039_iso_a_{}", std::process::id());
        let b = format!("v039_iso_b_{}", std::process::id());
        let sa = test_tmp_path("iso_a");
        let sb = test_tmp_path("iso_b");
        let _ = fs::remove_file(&sa);
        let _ = fs::remove_file(&sb);
        let (pid_a, ctrl_a) = spawn_fd_sink(&sa);
        let (pid_b, ctrl_b) = spawn_fd_sink(&sb);
        install_fake_worker(&a, pid_a, ctrl_a);
        install_fake_worker(&b, pid_b, ctrl_b);

        let (ca, peer_a) = test_seqpair();
        assert!(deliver_companion(ca, &a));
        unsafe { libc::close(peer_a) };
        unsafe { libc::kill(pid_a, libc::SIGKILL) };
        let mut status: c_int = 0;
        let _ = unsafe { libc::waitpid(pid_a, &mut status, 0) };
        remove_persistent_worker(&a, pid_a);

        // B 的 PID 与服务能力完全不受 A 崩溃影响。
        assert_eq!(persistent_workers().lock().get(&b).map(|w| w.pid), Some(pid_b));
        let (cb, peer_b) = test_seqpair();
        assert!(deliver_companion(cb, &b));
        unsafe { libc::close(peer_b) };
        unsafe { libc::usleep(60_000) };
        assert_eq!(fs::read(&sb).unwrap_or_default().len(), 1);
        assert_eq!(unsafe { libc::kill(pid_b, 0) }, 0);

        cleanup_fake_worker(&b, pid_b);
        let _ = fs::remove_file(&sa);
        let _ = fs::remove_file(&sb);
    }
}

// ============================================================================
// v0.1-beta10：root-only 匿名 socketpair broker（零自定义 SELinux 策略）
// ============================================================================

/// 从 socket 接收消息体与最多一个伴随 SCM_RIGHTS fd。
fn recv_msg_with_fd(sock: c_int, buf: &mut [u8]) -> (isize, Option<c_int>) {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut c_void,
        iov_len: buf.len(),
    };
    let mut cmsg_buf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    let n = loop {
        let r = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break r;
    };
    if n <= 0 {
        return (n, None);
    }

    let mut got_fd: Option<c_int> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let v = *(libc::CMSG_DATA(cmsg) as *const c_int);
                if v >= 0 {
                    got_fd = Some(v);
                }
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    (n, got_fd)
}

/// 服务一个由 zloader 经 pidfd_getfd 转交的持久化多路复用匿名控制通道。
/// 目标进程退出或桥接库自卸载关闭对端时立即 EOF 退出，零线程/fd 泄漏。
fn serve_brokered_client(ctrl_fd: c_int, cred: libc::ucred, payload_entry: Option<usize>) {
    set_recv_timeout_ms(ctrl_fd, 0);
    // v0.2.0：broker 路径改用专用准入，不再查不含扩白条目的 allow.list。
    // R4：会话准入与命令准入分离，寄生管理器可建立会话后再走主框架命令闸门。
    if !broker_can_open_session(cred.uid) {
        log_err(&format!(
            "[broker] 拒绝连接: uid={} pid={} 系统公共身份拒绝",
            cred.uid, cred.pid
        ));
        unsafe { libc::close(ctrl_fd) };
        return;
    }

    let mut buf = [0u8; 256];
    loop {
        let (n, pass_fd) = recv_msg_with_fd(ctrl_fd, &mut buf);
        if n <= 0 {
            if let Some(fd) = pass_fd {
                unsafe { libc::close(fd) };
            }
            break;
        }
        let n = n as usize;
        let cmd = buf[0];
        if n < 3 {
            if let Some(fd) = pass_fd {
                unsafe { libc::close(fd) };
            }
            let _ = write_all(ctrl_fd, &[REPL_FAIL]);
            continue;
        }
        let id_len = u16::from_le_bytes([buf[1], buf[2]]) as usize;
        if 3 + id_len > n || id_len > 63 {
            if let Some(fd) = pass_fd {
                unsafe { libc::close(fd) };
            }
            let _ = write_all(ctrl_fd, &[REPL_FAIL]);
            continue;
        }
        let id = match std::str::from_utf8(&buf[3..3 + id_len]) {
            Ok(s) => s.to_string(),
            Err(_) => {
                if let Some(fd) = pass_fd {
                    unsafe { libc::close(fd) };
                }
                let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                continue;
            }
        };

        if !broker_cmd_allowed(cred.uid, cmd) {
            if let Some(fd) = pass_fd {
                unsafe { libc::close(fd) };
            }
            log_err(&format!(
                "[broker] 命令拒绝: uid={} cmd={cmd:#04x} pid={}",
                cred.uid, cred.pid
            ));
            let _ = write_all(ctrl_fd, &[REPL_FAIL]);
            continue;
        }

        match cmd {
            REQ_MODULE_DIR => {
                if let Some(fd) = pass_fd {
                    unsafe { libc::close(fd) };
                }
                if !valid_module_id(&id) || !module_allowed(&id, cred.uid) {
                    log_err(&format!(
                        "[broker] REQ_MODULE_DIR 拒绝: uid={} id={id}",
                        cred.uid
                    ));
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    continue;
                }
                let Some(dir) = module_dir(&id) else {
                    log_err(&format!("[broker] REQ_MODULE_DIR 不存在: id={id}"));
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    continue;
                };
                log(&format!("[broker] REQ_MODULE_DIR id={id} uid={}", cred.uid));
                send_dir_fd(ctrl_fd, &dir);
            }
            REQ_COMPANION => {
                let Some(pair_fd) = pass_fd else {
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    continue;
                };
                if !valid_module_id(&id) || !module_allowed(&id, cred.uid) {
                    log_err(&format!(
                        "[broker] REQ_COMPANION 拒绝: uid={} id={id}",
                        cred.uid
                    ));
                    unsafe { libc::close(pair_fd) };
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    continue;
                }
                log(&format!("[broker] REQ_COMPANION id={id} uid={}", cred.uid));
                if deliver_companion(pair_fd, &id) {
                    let _ = write_all(ctrl_fd, &[REPL_OK]);
                } else {
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                }
            }
            REQ_PRIMARY_COMPANION => {
                let Some(pair_fd) = pass_fd else {
                    let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    continue;
                };
                match payload_entry {
                    Some(addr) => {
                        let inode = fd_socket_inode(pair_fd);
                        set_recv_timeout_ms(pair_fd, 0);
                        let _ = write_all(ctrl_fd, &[REPL_OK]);
                        let spawned = std::thread::Builder::new()
                            .name(format!("bpcomp-{pair_fd}"))
                            .spawn(move || {
                                let entry: unsafe extern "C" fn(c_int) =
                                    unsafe { std::mem::transmute(addr) };
                                unsafe { entry(pair_fd) };
                                close_client(pair_fd, inode);
                            });
                        if let Err(e) = spawned {
                            log_err(&format!("[broker] spawn primary thread failed: {e}"));
                            close_client(pair_fd, inode);
                        }
                    }
                    None => {
                        unsafe { libc::close(pair_fd) };
                        let _ = write_all(ctrl_fd, &[REPL_FAIL]);
                    }
                }
            }
            _ => {
                if let Some(fd) = pass_fd {
                    unsafe { libc::close(fd) };
                }
                let _ = write_all(ctrl_fd, &[REPL_FAIL]);
            }
        }
    }
    unsafe { libc::close(ctrl_fd) };
}

fn run_broker_loop(payload_entry: Option<usize>) {
    let broker_path = broker_sock_path();
    if let Some(dir) = std::path::Path::new(&broker_path).parent() {
        let _ = fs::create_dir_all(dir);
    }
    let _ = fs::remove_file(&broker_path);
    let Ok(c_sock) = CString::new(broker_path.as_str()) else { return };
    let Some((addr, len)) = (unsafe { sockaddr_un(&c_sock) }) else { return };

    // 不设置自定义 sockcreate：su <-> su 通信天然合法，零 SELinux 策略
    let listen_fd = unsafe {
        libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
    };
    if listen_fd < 0 {
        log_err(&format!("[broker] socket() failed: {}", std::io::Error::last_os_error()));
        return;
    }
    if unsafe { libc::bind(listen_fd, &addr as *const _ as *const libc::sockaddr, len) } != 0 {
        log_err(&format!("[broker] bind {broker_path} failed: {}", std::io::Error::last_os_error()));
        unsafe { libc::close(listen_fd) };
        return;
    }
    unsafe {
        libc::chmod(c_sock.as_ptr(), 0o600);
        libc::chown(c_sock.as_ptr(), 0, 0);
    }
    if unsafe { libc::listen(listen_fd, 32) } != 0 {
        log_err(&format!("[broker] listen failed: {}", std::io::Error::last_os_error()));
        unsafe { libc::close(listen_fd) };
        return;
    }
    log(&format!("[broker] listening on {broker_path} (0600 root:root, zero-sepolicy)"));

    loop {
        let cfd = unsafe {
            libc::accept4(listen_fd, std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC)
        };
        if cfd < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            continue;
        }
        set_recv_timeout_ms(cfd, REQ_TIMEOUT_MS);
        // 严格只放行 root (uid == 0) 的 zloader 进程
        match peer_cred(cfd) {
            Some(c) if c.uid == 0 => {}
            other => {
                log_err(&format!("[broker] 拒绝非 root 连接: {:?}", other.map(|c| (c.pid, c.uid, c.gid))));
                unsafe { libc::close(cfd) };
                continue;
            }
        }
        let mut hdr = [0u8; 12];
        let (n, ctrl_fd) = recv_msg_with_fd(cfd, &mut hdr);
        unsafe { libc::close(cfd) };
        if n == 12 {
            if let Some(fd) = ctrl_fd {
                let cred = libc::ucred {
                    pid: i32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]),
                    uid: u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]),
                    gid: u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]),
                };
                let spawned = std::thread::Builder::new()
                    .name(format!("bcli-{}", cred.pid))
                    .spawn(move || serve_brokered_client(fd, cred, payload_entry));
                if let Err(e) = spawned {
                    log_err(&format!("[broker] spawn client thread failed: {e}"));
                    unsafe { libc::close(fd) };
                }
            }
        } else if let Some(fd) = ctrl_fd {
            unsafe { libc::close(fd) };
        }
    }
}
