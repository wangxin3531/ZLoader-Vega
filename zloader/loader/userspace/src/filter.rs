use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use libc::c_char;
use log::debug;
#[cfg(debug_assertions)]
use log::warn;
use rusqlite::{Connection, OpenFlags};
use tokio::io::unix::AsyncFd;

use common::logcfg::log_level;
use common::lazy::Lazy;

const SYSTEM_UID: libc::uid_t = 1000;
const PARASITIC_PACKAGE: &str = "com.android.shell";

/// 管理器包名。换载荷之后必须两个都认：
///   * `org.matrix.vector.manager` —— JingMatrix/Vector 2.2（当前载荷）；
///   * `org.lsposed.manager`        —— LSPosed 7954（上一版）。
///
/// 这个常量决定 `check_process()` 的返回值，而它在 `loader/userspace/src/loader.rs:1209`
/// 直接决定「注不注入」：写错 = 管理器进程被 `filtered out` = 界面永远显示"未激活"。
const MANAGER_PACKAGES: [&str; 2] = ["org.matrix.vector.manager", "org.lsposed.manager"];

const PER_USER_RANGE: libc::uid_t = 100000;

const DATABASE: &str = "/data/adb/lspd/config/modules_config.db";

const SQL_LEGACY: &str = "
SELECT DISTINCT s.app_pkg_name, s.user_id
FROM scope s
INNER JOIN modules m ON s.mid = m.mid
WHERE m.enabled = 1
";

const SQL_V22: &str = "
SELECT DISTINCT s.app_pkg_name, s.user_id
FROM scope s
INNER JOIN modules_state m
  ON s.module_pkg_name = m.module_pkg_name AND s.user_id = m.user_id
WHERE m.enabled = 1
";

fn has_modules_state_table(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='modules_state' LIMIT 1",
        [],
        |_| Ok(()),
    )
    .is_ok()
}

#[derive(Debug, Eq, PartialEq, Hash)]
struct ScopeInfo {
    pkg: String,
    user: libc::uid_t
}

struct ScopeMonitor {
    database: String,
    conn: Option<Connection>
}

impl ScopeMonitor {
    fn new(database: &str) -> Self {
        Self {
            database: database.into(),
            conn: None
        }
    }

    fn read_scope(&mut self) -> Result<Vec<ScopeInfo>> {
        let res = try {
            if self.conn.is_none() {
                let conn = Connection::open_with_flags(
                    &self.database,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
                )?;
                let _ = conn.prepare("SELECT name FROM sqlite_master WHERE type='table'")?;
                self.conn.replace(conn);
            }

            let conn = self.conn.as_ref().unwrap();

            let sql = if has_modules_state_table(conn) {
                SQL_V22
            } else {
                SQL_LEGACY
            };
            let mut cursor = conn.prepare(sql)?;
            let scope = cursor.query_map([], |row| {
                Ok(ScopeInfo { pkg: row.get(0)?, user: row.get(1)? })
            })?;

            scope.flatten().collect()
        };

        #[cfg(debug_assertions)]
        if let Err(err) = &res {
            warn!("failed to load database: {err}");
        }

        res
    }
}

static INIT_LOGGER: Lazy<()> = Lazy::new(|| {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log_level())
            .with_tag("ZLoader-LSPosed")
    );
}) ;

static G_SCOPE: Lazy<Mutex<HashSet<ScopeInfo>>> = Lazy::new(|| {
    let mut set = HashSet::new();
    if let Ok(scope) = ScopeMonitor::new(DATABASE).read_scope() {
        set.extend(scope);
    }
    Mutex::new(set)
});

/// 在首次 check_process 之前同步装载一次作用域，避免首批 fork 看不到 DB 里的包。
pub fn init_scope() {
    let _ = &*G_SCOPE;
}

fn refresh_scope() {
    match ScopeMonitor::new(DATABASE).read_scope() {
        Ok(scope) => {
            let mut lock = G_SCOPE.lock().unwrap_or_else(|e| e.into_inner());
            lock.clear();
            lock.extend(scope);
            debug!("scope refreshed: {} entries", lock.len());
        }
        Err(err) => debug!("scope refresh skipped: {err}"),
    }
}

/// v0.5.9-R2：把 LSPosed DB 监听从独立线程搬到 current_thread 运行时。
/// 主线程用 AsyncFd 等 inotify fd，事件到达后防抖 800ms 再同步读一次 SQLite；
/// 不再常驻 `io-scope`，也不再让 zloader 稳态多一条线程。
pub async fn scope_monitor_loop() -> Result<()> {
    let dir = Path::new(DATABASE)
        .parent()
        .context("DATABASE has no parent")?;
    let cdir = CString::new(dir.to_string_lossy().as_bytes())?;
    let raw_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if raw_fd < 0 {
        bail!("inotify_init1: {}", std::io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let wd = unsafe {
        libc::inotify_add_watch(
            fd.as_raw_fd(),
            cdir.as_ptr(),
            libc::IN_MODIFY | libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_CREATE | libc::IN_DELETE,
        )
    };
    if wd < 0 {
        bail!("inotify_add_watch {}: {}", dir.display(), std::io::Error::last_os_error());
    }
    let async_fd = AsyncFd::new(fd)?;
    let mut buf = [0u8; 4096];
    loop {
        let mut guard = async_fd.readable().await?;
        let n = unsafe {
            libc::read(
                guard.get_ref().as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        guard.clear_ready();
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                continue;
            }
            bail!("inotify read: {err}");
        }
        if n == 0 {
            continue;
        }
        tokio::time::sleep(Duration::from_millis(800)).await;
        refresh_scope();
    }
}

#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn check_process(uid: libc::uid_t, pkg: *const c_char, _name: *const c_char) -> bool {
    let _ = &*INIT_LOGGER;
    let _ = &*G_SCOPE;

    if uid == SYSTEM_UID {
        return true
    }

    if !pkg.is_null() {
        let user = uid / PER_USER_RANGE;
        // 非 UTF-8 包名（理论上只有畸形包）绝不能 panic —— 目标 App 正在
        // 这个进程里 fork，一次 panic 就是它启动即崩。判不了就不注入。
        let Ok(pkg) = (unsafe { CStr::from_ptr(pkg) }).to_str() else {
            return false
        };
        
        if pkg == PARASITIC_PACKAGE || MANAGER_PACKAGES.contains(&pkg) {
            return true
        }
        
        let lock = G_SCOPE.lock().unwrap_or_else(|e| e.into_inner());
        if lock.contains(&ScopeInfo { pkg: pkg.into(), user }) {
            return true
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use super::*;
    use std::fs;

    fn temp_db(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zloader_filter_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir.join("modules_config.db")
    }

    fn sorted(mut scope: Vec<ScopeInfo>) -> Vec<(String, libc::uid_t)> {
        scope.sort_by(|a, b| (a.pkg.as_str(), a.user).cmp(&(b.pkg.as_str(), b.user)));
        scope.into_iter().map(|s| (s.pkg, s.user)).collect()
    }

    #[test]
    fn read_scope_supports_lsposed_v22_schema() {
        let db = temp_db("v22");
        {
            let conn = Connection::open(&db).expect("open v22 db");
            conn.execute_batch(
                "CREATE TABLE modules (
                     module_pkg_name text PRIMARY KEY NOT NULL,
                     apk_path text
                 );
                 CREATE TABLE modules_state (
                     module_pkg_name text NOT NULL,
                     user_id integer NOT NULL,
                     enabled BOOLEAN DEFAULT 0,
                     scope_request_blocked BOOLEAN DEFAULT 0,
                     PRIMARY KEY (module_pkg_name, user_id)
                 );
                 CREATE TABLE scope (
                     module_pkg_name text NOT NULL,
                     app_pkg_name text NOT NULL,
                     user_id integer NOT NULL,
                     PRIMARY KEY (module_pkg_name, app_pkg_name, user_id)
                 );
                 INSERT INTO modules VALUES ('com.example.enabled', '/data/app/enabled/base.apk');
                 INSERT INTO modules VALUES ('com.example.only0', '/data/app/only0/base.apk');
                 INSERT INTO modules VALUES ('com.example.disabled', '/data/app/disabled/base.apk');
                 INSERT INTO modules_state VALUES ('com.example.enabled', 0, 1, 0);
                 INSERT INTO modules_state VALUES ('com.example.enabled', 10, 1, 0);
                 INSERT INTO modules_state VALUES ('com.example.only0', 0, 1, 0);
                 INSERT INTO modules_state VALUES ('com.example.disabled', 0, 0, 0);
                 INSERT INTO scope VALUES ('com.example.enabled', 'com.example.app', 0);
                 INSERT INTO scope VALUES ('com.example.enabled', 'com.example.user10', 10);
                 INSERT INTO scope VALUES ('com.example.only0', 'com.example.mismatch', 10);
                 INSERT INTO scope VALUES ('com.example.disabled', 'com.example.disabledapp', 0);",
            )
            .expect("create v22 schema");
        }
        let mut monitor = ScopeMonitor::new(db.to_str().expect("db path"));
        let got = sorted(monitor.read_scope().expect("read v22 scope"));
        assert_eq!(
            got,
            vec![
                ("com.example.app".to_string(), 0),
                ("com.example.user10".to_string(), 10),
            ]
        );
        let _ = fs::remove_dir_all(db.parent().unwrap());
    }

    #[test]
    fn read_scope_supports_legacy_schema() {
        let db = temp_db("legacy");
        {
            let conn = Connection::open(&db).expect("open legacy db");
            conn.execute_batch(
                "CREATE TABLE modules (
                     mid INTEGER PRIMARY KEY,
                     module_pkg_name TEXT NOT NULL,
                     apk_path TEXT,
                     enabled INTEGER NOT NULL
                 );
                 CREATE TABLE scope (
                     mid INTEGER NOT NULL,
                     app_pkg_name TEXT NOT NULL,
                     user_id INTEGER NOT NULL
                 );
                 INSERT INTO modules VALUES (1, 'com.example.legacy.enabled', '/data/app/legacy/base.apk', 1);
                 INSERT INTO modules VALUES (2, 'com.example.legacy.disabled', '/data/app/legacy2/base.apk', 0);
                 INSERT INTO scope VALUES (1, 'com.example.legacy.app', 0);
                 INSERT INTO scope VALUES (1, 'com.example.legacy.other', 10);
                 INSERT INTO scope VALUES (2, 'com.example.legacy.disabledapp', 0);",
            )
            .expect("create legacy schema");
        }
        let mut monitor = ScopeMonitor::new(db.to_str().expect("db path"));
        let got = sorted(monitor.read_scope().expect("read legacy scope"));
        assert_eq!(
            got,
            vec![
                ("com.example.legacy.app".to_string(), 0),
                ("com.example.legacy.other".to_string(), 10),
            ]
        );
        let _ = fs::remove_dir_all(db.parent().unwrap());
    }
}
