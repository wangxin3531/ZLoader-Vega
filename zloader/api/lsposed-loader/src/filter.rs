use std::collections::HashSet;
use std::ffi::CStr;
use std::path::PathBuf;
use std::sync::{mpsc, Mutex};
use std::thread;
use std::thread::{Builder};
use std::time::Duration;

use anyhow::{bail, Result};
use libc::c_char;
use log::{debug, error, info, warn};
use notify::{Config, Event, EventKind, INotifyWatcher, RecursiveMode, Watcher};
use notify::event::ModifyKind;
use rusqlite::{Connection, OpenFlags};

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

    fn setup(&mut self, callback: impl Fn(Vec<ScopeInfo>)) -> Result<()> {
        if let Ok(scope) = self.read_scope() {
            callback(scope)
        }

        let (tx, rx) = mpsc::channel();

        let database = PathBuf::from(&self.database);
        let database_wal = PathBuf::from(format!("{}-wal", &self.database));
        let dir: PathBuf = database.parent().unwrap().into();

        let tx_clone = tx.clone();
        let mut watcher =  INotifyWatcher::new(
            move |ev: notify::Result<Event>| {
                debug!("inotify event: {ev:?}");
                
                match ev {
                    Ok(Event { kind: EventKind::Modify(ModifyKind::Data(_)), paths, .. }) => {
                        if paths.contains(&database) || paths.contains(&database_wal) {
                            tx_clone.send(false).unwrap()
                        }
                    }
                    Err(err) => warn!("inotify error: {err}"),
                    _ => ()
                }
            },
            Config::default()
        )?;

        watcher.watch(dir.as_ref(), RecursiveMode::NonRecursive)?;

        let mut debounce = false;
        while let Ok(delayed) = rx.recv() {
            if delayed {
                debounce = false;
                if let Ok(scope) = self.read_scope() {
                    callback(scope)
                }
            } else if !debounce {
                thread::sleep(Duration::from_secs(1));
                debounce = true;
                tx.send(true).unwrap();
            }
        }

        bail!("closed channel");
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
    let _ = Builder::new()
        .name("scope monitor".into())
        .spawn(|| {
            info!("scope monitor thread spawned: {}", unsafe { libc::gettid() });

            let mut monitor = ScopeMonitor::new(DATABASE);
            let res = monitor.setup(|scope| {
                info!("scope updated: {scope:?}");
                let mut lock = G_SCOPE.lock().unwrap_or_else(|e| e.into_inner());
                scope.into_iter().for_each(|info| { lock.insert(info); });
            });

            if let Err(err) = res {
                error!("database monitor exited unexpectedly: {err}");
            }
        });

    Mutex::new(HashSet::new())
});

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
