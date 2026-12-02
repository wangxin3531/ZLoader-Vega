//! zl_scope_sync —— 把 Vector 2.2 的「已启用模块 + 作用域」同步进 ZLoader 的 allow.list
//!
//! 为什么要一个原生工具：WebUI 原来的兜底是「有 sqlite3 就查库，没有就拿
//! `grep -aoE` 从 DB 二进制里猜包名再和 `pm list packages` 求交集」—— 既不区分
//! 模块是否启用，也不管黑名单，DB 里出现过的任何包名都会被放进来。
//! 这里直接复用工程里已有的 rusqlite（bundled），按真实表结构查询：
//!
//!   modules(mid, module_pkg_name, apk_path, enabled, …)
//!   scope(mid, app_pkg_name, user_id, …)
//!
//! 同步规则：
//!   * 已启用模块自身（模块需要自 Hook 才能判断激活状态）；
//!   * 已启用模块的作用域目标（DISTINCT app_pkg_name）；
//!   * 映射：android / system → uid:1000；com.android.phone → uid:1001；
//!   * **不做任何包名过滤**：GMS / GSF / vending 也照常写入。是否注入由 Vector
//!     的作用域决定，用户既然在管理器里勾了，就应该同步进白名单（v1.3.1 之后
//!     移除了原来的硬黑名单，避免"勾了却不同步"的行为不一致）；
//!   * 手工维护的条目全部保留；上次自动同步的区块整体替换，所以模块停用后
//!     它的作用域会自动从白名单消失。
//!
//! 写入：运行时白名单 /data/adb/zloader-vector/allow.list（zloader 真正读的那份），
//! 并尽量镜像到模块目录的 config/allow.list（WebUI 展示用）。不做热重载 ——
//! 热重载由 WebUI 的 reload_zloader.sh 负责，避免命令行用法把注入器打断。

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};

const DB_DIR: &str = "/data/adb/lspd/config";
const DB_NAMES: [&str; 2] = ["modules_config.db", "modules_config_lsposed.db"];
const RUNTIME_LIST: &str = "/data/adb/zloader-vector/allow.list";
const MODULE_LIST: &str = "/data/adb/modules/zloader_core/config/allow.list";
const BEGIN_MARK: &str =
    "# ---- zl_scope_sync: 以下为自动同步的 Vector 作用域（重新同步时整体替换，勿手改）----";
const END_MARK: &str = "# ---- zl_scope_sync: 自动同步结束 ----";

const SQL_MODULES: &str = "SELECT module_pkg_name FROM modules WHERE enabled = 1";
const SQL_SCOPE: &str = "SELECT DISTINCT s.app_pkg_name FROM scope s \
                         INNER JOIN modules m ON s.mid = m.mid WHERE m.enabled = 1";

fn map_entry(pkg: &str) -> String {
    match pkg {
        "android" | "system" => "uid:1000".to_string(),
        "com.android.phone" => "uid:1001".to_string(),
        p => p.to_string(),
    }
}

/// 包名字符合法性校验（v0.1-beta6 P3-2）。
///
/// `app_pkg_name` 来自 SQLite 的 scope 表，而那张库摆在 `/data/adb/lspd/config`，
/// 是 root 可写、第三方工具（备份/迁移/魔改脚本）都会碰的地方 —— 属于**不可信输入**。
/// 旧实现 `pkg.trim()` 之后原样 append 进 allow.list，于是库里只要有一行是 `*`
/// 就等于「放行全部进程」，写成 `uid:0` 就等于把 root 自己拉进注入范围；带换行的值
/// 还能一次注入多行。这里只放行 Android 包名合法字符集：
///   `[A-Za-z0-9_.]`，点分段且每段非空，总长 ≤ 255。
fn valid_pkg(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.len() > 255 {
        return false;
    }
    pkg.split('.').all(|seg| {
        !seg.is_empty()
            && seg.len() <= 128
            && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

fn find_db() -> Option<String> {
    DB_NAMES
        .iter()
        .map(|n| format!("{DB_DIR}/{n}"))
        .find(|p| Path::new(p).is_file())
}

fn read_scope(db: &str) -> Result<Vec<String>> {
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("打开数据库失败 {db}"))?;
    let mut out = Vec::new();
    for sql in [SQL_MODULES, SQL_SCOPE] {
        let mut stmt = conn.prepare(sql)?;
        for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
            let pkg = row?;
            let pkg = pkg.trim();
            // P3-2：字符集不合法（`*` / `uid:` / 带空白的注入串）一律丢弃，绝不写进白名单
            if !pkg.is_empty() && valid_pkg(pkg) {
                out.push(pkg.to_string());
            }
        }
    }
    Ok(out)
}

/// 把现有文件拆成「手工区」与「上次自动同步区块」。
/// 手工区保留原样（含注释/空行），不剔除任何条目。
fn split_existing(text: &str) -> (Vec<String>, Vec<String>) {
    let mut manual = Vec::new();
    let mut old_block = Vec::new();
    let mut in_block = false;

    for line in text.lines() {
        let t = line.trim();
        if t == BEGIN_MARK {
            in_block = true;
            continue;
        }
        if t == END_MARK {
            in_block = false;
            continue;
        }
        if in_block {
            if !t.is_empty() && !t.starts_with('#') {
                old_block.push(t.to_string());
            }
            continue;
        }
        manual.push(line.to_string());
    }
    (manual, old_block)
}

fn write_atomic(path: &str, content: &str) -> Result<()> {
    if let Some(dir) = Path::new(path).parent() {
        fs::create_dir_all(dir).ok();
    }
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, content).with_context(|| format!("写临时文件失败 {tmp}"))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
    fs::rename(&tmp, path).with_context(|| format!("替换失败 {path}"))?;
    Ok(())
}

fn main() -> Result<()> {
    let dry_run = std::env::args().any(|a| a == "--dry-run" || a == "-n");

    let db = match find_db() {
        Some(db) => db,
        None => {
            println!("NO_DB");
            println!("未找到 Vector 作用域数据库（{} 下没有 {:?}）", DB_DIR, DB_NAMES);
            std::process::exit(2);
        }
    };

    let raw = read_scope(&db)?;
    let mut seen = HashSet::new();
    let mut synced: Vec<String> = Vec::new();
    for pkg in &raw {
        let entry = map_entry(pkg);
        if seen.insert(entry.clone()) {
            synced.push(entry);
        }
    }

    let existing = match fs::read_to_string(RUNTIME_LIST) {
        Ok(t) => t,
        Err(_) => fs::read_to_string(MODULE_LIST).unwrap_or_default(),
    };
    let (mut manual, old_block) = split_existing(&existing);
    // 字段保留但恒为 0：WebUI 的 syncAndReload 用
    // /ZL_SYNC added=(\d+) removed=(\d+) blocked=(\d+) total=(\d+)/ 解析，
    // 去掉这个字段会让前端退化到兜底提示。
    let blocked = 0usize;

    let manual_set: HashSet<String> = manual
        .iter()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let old_set: HashSet<String> = old_block.iter().cloned().collect();
    let synced_set: HashSet<String> = synced.iter().cloned().collect();

    let added = synced.iter().filter(|e| !manual_set.contains(*e) && !old_set.contains(*e)).count();
    let removed = old_block.iter().filter(|e| !synced_set.contains(*e)).count();
    let total = manual_set.len() + synced.iter().filter(|e| !manual_set.contains(*e)).count();

    // 手工区尾部去空行，再接自动区块
    while manual.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        manual.pop();
    }
    let mut out = manual.clone();
    if !synced.is_empty() {
        if !out.is_empty() {
            out.push(String::new());
        }
        out.push(BEGIN_MARK.to_string());
        out.extend(synced.iter().cloned());
        out.push(END_MARK.to_string());
    }
    let content = out.join("\n") + "\n";

    println!("db={db}");
    println!("enabled_modules_and_scope={}", raw.len());
    println!("synced={}", synced.len());
    println!("blocked={}", blocked);
    println!("added={added}");
    println!("removed={removed}");
    println!("total={total}");
    println!("ZL_SYNC added={added} removed={removed} blocked={blocked} total={total} db={db}");

    if dry_run {
        println!("--dry-run：未写入文件");
        return Ok(());
    }

    write_atomic(RUNTIME_LIST, &content)?;
    println!("written={RUNTIME_LIST}");
    if Path::new(MODULE_LIST).parent().map(|d| d.is_dir()).unwrap_or(false) {
        match fs::write(MODULE_LIST, &content) {
            Ok(()) => println!("mirrored={MODULE_LIST}"),
            Err(e) => println!("mirror_failed={MODULE_LIST}: {e}"),
        }
    }

    if raw.is_empty() {
        println!("note=作用域为空（没有已启用的模块或勾选的应用），已只保留手工条目");
    }
    Ok(())
}
