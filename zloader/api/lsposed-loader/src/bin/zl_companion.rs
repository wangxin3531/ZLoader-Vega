//! zl_companion —— `connectCompanion` / `getModuleDir` 的服务端（ZLoader 版的 zygiskd companion）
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
use std::sync::Mutex;

// 多线程写 /proc/self/attr/sockcreate 需串行化（进程全局属性）
static SOCKCREATE_LOCK: Mutex<()> = Mutex::new(());

const SOCK_PATH: &str = "/dev/zloader-lsposed/companion.sock";
/// v0.1-beta10：root 专属内部接管通道（su <-> su，0600 root:root，零自定义 SELinux 类型）。
/// zloader 通过 pidfd_getfd 取回目标进程的匿名 socketpair 对端并经此通道转交给 zl_companion。
const BROKER_SOCK_PATH: &str = "/data/adb/zloader-vector/companion_broker.sock";
const LEGACY_SOCK_FLAG: &str = "/dev/zloader-lsposed/legacy_sock.flag";
const PAYLOAD: &str = "/dev/zloader-lsposed/liblsposed.so";
const LOG_FILE: &str = "/data/adb/zloader-vector/companion.log";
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
const ALLOW_LIST: &str = "/data/adb/zloader-vector/allow.list";
/// 包名 → uid 的映射源（Android 的包数据库，纯文本）。
const PACKAGES_LIST: &str = "/data/system/packages.list";
/// 已启用模块名单的候选路径（tmpfs 镜像优先，/debug_ramdisk 兜底）。
const ENABLED_LISTS: [&str; 3] = [
    "/data/adb/zloader-vector/enabled_modules.list",
    "/dev/zloader-lsposed/enabled_modules.list",
    "/debug_ramdisk/zloader-lsposed/enabled_modules.list",
];
/// 框架核心模块：名单还没落盘时也要放行，否则 Vector-ZD 自己的
/// getModuleDir / companion 会在开机早期被误杀。
const CORE_MODULES: [&str; 1] = ["vector_zd"];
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
    let stamp = file_stamp(ALLOW_LIST);
    let mut guard = ALLOW_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = guard.as_ref() {
        if c.stamp == stamp && stamp != (0, 0, 0) {
            return c.clone();
        }
    }
    let text = fs::read_to_string(ALLOW_LIST).unwrap_or_default();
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
    let mut picked: Option<(&str, Stamp)> = None;
    for p in ENABLED_LISTS {
        let st = file_stamp(p);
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
// v0.1-beta10-r3：broker 通道专用准入
//
// 由 zloader 经 pidfd_getfd 转交来的 ctrl_fd，其调用链在 root 侧已经过完整准入：
// run_broker_loop() 用 SO_PEERCRED 确认接入方 uid==0（只有 zloader 自己），
// 目标 App 由 zloader 的 allow.list + augment_with_module_targets()（第三方模块
// 扩白）判过。这里如果再按 allow.list 复核一遍，就会误杀「只由模块 config 扩白、
// 未在 allow.list 显式列出」的 App —— beta10-r2 的 P0 回归正是这条。
//
// 所以 broker 路径只守 P2-A 红线：radio(1001)/shell(2000) 以及所有 <10000 的
// 系统公共身份一律拒绝；0/1000 与 uid>=10000 放行，交给闸门 2（module_allowed）
// 继续校验模块级权限。
// ---------------------------------------------------------------------------
fn broker_peer_allowed(uid: u32) -> bool {
    if uid == 0 || uid == 1000 {
        return true;
    }
    if uid == UID_RADIO || uid == UID_SHELL || uid < UID_FIRST_APP {
        return false;
    }
    true
}

/// 请求的模块是否允许。语法合法之外，还必须在启用名单内或是核心模块。
///
/// 带上请求方 uid：核心模块（vector_zd）对普通 App 还要求它落在 LSPosed 作用域内。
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
/// 结果**任何**注入白名单里的 App 都能拿到 vector_zd 的目录 FD。vector_zd 的目录里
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
        if uid == 0 || uid == 1000 {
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
/// "除 root/system_server 外都不给 vector_zd"，即更严格的一侧，可以安全兜底。
const LSPOSED_UIDS_LISTS: [&str; 3] = [
    "/data/adb/zloader-vector/lsposed_uids.list",
    "/dev/zloader-lsposed/lsposed_uids.list",
    "/debug_ramdisk/zloader-lsposed/lsposed_uids.list",
];

static LSPOSED_CACHE: Mutex<Option<(Stamp, Vec<u32>)>> = Mutex::new(None);

fn lsposed_snapshot() -> Vec<u32> {
    let mut picked: Option<(&str, Stamp)> = None;
    for p in LSPOSED_UIDS_LISTS {
        let st = file_stamp(p);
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
    let mut uids: Vec<u32> = fs::read_to_string(path)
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
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(LOG_FILE) {
        let _ = writeln!(f, "[{}] {}", std::process::id(), msg);
    }
}

fn log(msg: &str) {
    log_prio(LOG_INFO, msg);
}

fn log_err(msg: &str) {
    log_prio(LOG_ERROR, msg);
}

/// beta8 §3.3：读对端进程的 SELinux 域（`/proc/<pid>/attr/current`），**仅供日志观测**。
///
/// 用途：真机可直接看出调用发生在 pre*Specialize（`u:r:zygote:s0`，uid 0）还是
/// post-specialize（`u:r:untrusted_app:s0`），为以后收紧 App 域规则攒数据。
/// 读失败（进程已退出 / SELinux 拒绝 / 非 Android 环境）一律返回 `?`，不参与任何判定。
fn peer_scontext(pid: i32) -> String {
    if pid <= 0 {
        return "?".to_string();
    }
    match fs::read_to_string(format!("/proc/{pid}/attr/current")) {
        Ok(s) => {
            let t = s.trim();
            if t.is_empty() {
                "?".to_string()
            } else {
                t.to_string()
            }
        }
        Err(_) => "?".to_string(),
    }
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

/// 0x02：懒加载第三方模块的 companion 实现并把这个连接交给它。
/// 失败只记日志、关连接，绝不影响守护进程与其它模块。
fn serve_module_companion(client_fd: c_int, id: &str) {
    // v0.1-beta6 P2-E：只认模块真身。
    //
    // 旧实现优先 dlopen `/dev/zloader-lsposed/modules/<id>.so` —— 那是 post-fs-data
    // 抄进 tmpfs 的镜像副本，权限 0644、标签 system_file，**任何 App 都读得到**，
    // 而这条路径上的文件正是"root 进程接下来要 dlopen 的代码"。虽然 App 写不了
    // system_file，但把"要执行的镜像"和"可读的展示副本"合成同一条路径，等于给
    // 供应链攻击留了一个"换掉镜像就换掉 root 代码"的落点。本进程是 root，
    // 直接读 /data/adb/modules 下的真身更短、更准，也顺手消掉了镜像被篡改的面。
    let path = format!("/data/adb/modules/{id}/zygisk/arm64-v8a.so");
    let mut handle = std::ptr::null_mut();
    let mut used = "";
    let Ok(c_path) = CString::new(path.as_str()) else {
        log_err(&format!("[mod:{id}] 路径含 NUL，关闭 companion 连接"));
        let _ = write_all(client_fd, &[REPL_FAIL]);
        unsafe { libc::close(client_fd) };
        return;
    };
    let h = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW) };
    if !h.is_null() {
        handle = h;
        used = &path;
    } else {
        log(&format!("[mod:{id}] dlopen {path} 失败: {}", dlerror_string()));
    }
    if handle.is_null() {
        log_err(&format!("[mod:{id}] 模块真身加载失败，关闭 companion 连接"));
        let _ = write_all(client_fd, &[REPL_FAIL]);
        unsafe { libc::close(client_fd) };
        return;
    }

    let c_sym = CString::new("zygisk_companion_entry").unwrap();
    let sym = unsafe { libc::dlsym(handle, c_sym.as_ptr()) };
    if sym.is_null() {
        // 标准 Zygisk 模块可能不实现 companion，正常现象
        log(&format!("[mod:{id}] {used} 无 zygisk_companion_entry，关闭连接"));
        let _ = write_all(client_fd, &[REPL_FAIL]);
        unsafe { libc::close(client_fd) };
        return;
    }

    log(&format!("[mod:{id}] zygisk_companion_entry @ {:#x} ({used})", sym as usize));
    // 超时是我们给 peek 设的，绝不能留给模块：它自己的阻塞读会被 EAGAIN 打断
    set_recv_timeout_ms(client_fd, 0);
    let entry: unsafe extern "C" fn(c_int) = unsafe { std::mem::transmute(sym) };
    unsafe { entry(client_fd) };
    close_client(client_fd, None);
    log(&format!("[mod:{id}] companion entry 返回，连接已关闭"));
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

fn main() {
    log("=== zl_companion start (v0.1-beta10-r3 匿名 socketpair broker + 零 SELinux 策略) ===");
    // 记下自己的域：万一 sockcreate 失败，排查 sepolicy 时需要知道 socket 实际落在哪个域
    if let Ok(ctx) = fs::read_to_string("/proc/self/context") {
        log(&format!("self context: {}", ctx.trim()));
    }

    // 载荷里若往已关闭的 socket 写，默认 SIGPIPE 会直接干掉整个守护进程
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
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
        if let Ok(h) = _broker_thr {
            let _ = h.join();
        }
        return;
    }
    log("legacy_sock.flag detected: also enabling legacy /dev/zloader-lsposed/companion.sock");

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
                    let dir = format!("/data/adb/modules/{id}");
                    log(&format!(
                        "REQ_MODULE_DIR id={id} uid={} scontext={}",
                        cred.uid,
                        peer_scontext(cred.pid)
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
                "REQ_COMPANION id={id} uid={} scontext={}",
                cred.uid,
                peer_scontext(cred.pid)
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
            let spawned = std::thread::Builder::new()
                .name(format!("comp-{id}"))
                .spawn(move || serve_module_companion(client_fd, &id));
            if let Err(e) = spawned {
                log_err(&format!("! spawn companion thread failed: {e}"));
                unsafe { libc::close(client_fd) };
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
// 单测（主机侧：cargo test -p lsposed-loader --bin zl_companion）
// 只覆盖纯判定逻辑，不碰 socket / 磁盘 —— 真机行为在报告第七节另验。
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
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
        if std::path::Path::new(ALLOW_LIST).exists() {
            return; // 宿主环境被污染，跳过
        }
        let a = allow_snapshot();
        assert!(!a.wildcard);
        assert!(!peer_allowed_by(10999, a.wildcard, &a.uids));
    }

    #[test]
    fn unknown_module_denied_when_lists_missing() {
        if ENABLED_LISTS
            .iter()
            .any(|p| std::path::Path::new(p).exists())
        {
            return;
        }
        assert!(!module_allowed("some_random_module", 10086));
        assert!(module_allowed("vector_zd", 0));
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
    // v0.1-beta10-r3：broker 路径改用专用准入，不再查不含扩白条目的 allow.list
    if !broker_peer_allowed(cred.uid) {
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
                let dir = format!("/data/adb/modules/{id}");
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
                let _ = write_all(ctrl_fd, &[REPL_OK]);
                let spawned = std::thread::Builder::new()
                    .name(format!("bcomp-{id}"))
                    .spawn(move || serve_module_companion(pair_fd, &id));
                if let Err(e) = spawned {
                    log_err(&format!("[broker] spawn comp thread failed: {e}"));
                    unsafe { libc::close(pair_fd) };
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
    if let Some(dir) = std::path::Path::new(BROKER_SOCK_PATH).parent() {
        let _ = fs::create_dir_all(dir);
    }
    let _ = fs::remove_file(BROKER_SOCK_PATH);
    let Ok(c_sock) = CString::new(BROKER_SOCK_PATH) else { return };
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
        log_err(&format!("[broker] bind {BROKER_SOCK_PATH} failed: {}", std::io::Error::last_os_error()));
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
    log(&format!("[broker] listening on {BROKER_SOCK_PATH} (0600 root:root, zero-sepolicy)"));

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
