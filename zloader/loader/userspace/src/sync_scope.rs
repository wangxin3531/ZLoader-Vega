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
//!   * 映射：android / system → uid:1000；com.android.shell → uid:2000；
//!   * v0.6.2-r6：默认跳过 `com.android.phone` / `uid:1001`（仅保留用户在手工区
//!     显式勾选的条目），避免电话进程随全量注入拖慢冷启动信号激活；
//!   * 其余包名不做过滤：GMS / GSF / vending 也照常写入。是否注入由 Vector
//!     的作用域决定，用户既然在管理器里勾了，就应该同步进白名单；
//!   * 手工维护的条目全部保留；上次自动同步的区块整体替换，所以模块停用后
//!     它的作用域会自动从白名单消失。
//!
//! 写入：运行时白名单 /data/adb/zloader-vector/allow.list（zloader 真正读的那份），
//! 并尽量镜像到模块目录的 config/allow.list（WebUI 展示用）。不做热重载 ——
//! 热重载由 WebUI 的 reload_zloader.sh 负责，避免命令行用法把注入器打断。

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};

const DB_DIR: &str = "/data/adb/lspd/config";
const DB_NAMES: [&str; 2] = ["modules_config.db", "modules_config_lsposed.db"];
/// v0.2.1 审计尾项：运行期白名单跟随 ZLOADER_VARDIR（独立目录/临时 Root），
/// 未设置时回退 beta10 的 /data/adb/zloader-vector。
fn vardir() -> String {
    std::env::var("ZLOADER_VARDIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "/data/adb/zloader-vector".to_string())
}

fn runtime_list() -> String {
    format!("{}/allow.list", vardir())
}
const BEGIN_MARK: &str =
    "# ---- zl_scope_sync: 以下为自动同步的 Vector 作用域（重新同步时整体替换，勿手改）----";
const END_MARK: &str = "# ---- zl_scope_sync: 自动同步结束 ----";

const SQL_MODULES_LEGACY: &str = "SELECT module_pkg_name FROM modules WHERE enabled = 1";
const SQL_SCOPE_LEGACY: &str = "SELECT DISTINCT s.app_pkg_name FROM scope s \
                                INNER JOIN modules m ON s.mid = m.mid WHERE m.enabled = 1";
const SQL_MODULES_V22: &str =
    "SELECT DISTINCT module_pkg_name FROM modules_state WHERE enabled = 1";
const SQL_SCOPE_V22: &str = "SELECT DISTINCT s.app_pkg_name FROM scope s \
                             INNER JOIN modules_state m \
                             ON s.module_pkg_name = m.module_pkg_name AND s.user_id = m.user_id \
                             WHERE m.enabled = 1";

fn has_modules_state_table(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='modules_state' LIMIT 1",
        [],
        |_| Ok(()),
    )
    .is_ok()
}

fn map_entry(pkg: &str) -> String {
    match pkg {
        "android" | "system" => "uid:1000".to_string(),
        // 寄生 Shell（uid:2000）是 ZLoader 启动链的宿主；Vector 作用域里
        // com.android.shell 必须映射成 uid:2000，不能当普通包名写进白名单。
        "com.android.shell" => "uid:2000".to_string(),
        p => p.to_string(),
    }
}

/// 默认自动同步跳过的电话进程条目；用户手工写入 allow.list 的条目不受影响。
fn is_default_excluded_auto_entry(entry: &str) -> bool {
    entry == "uid:1001" || entry == "com.android.phone"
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

fn module_id_is_safe(id: &str) -> bool {
    valid_module_id(id)
}

fn scope_pkg_is_valid(pkg: &str) -> bool {
    valid_pkg(pkg)
}

fn scope_uid_value(entry: &str) -> bool {
    valid_uid_entry(entry)
}

fn valid_module_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && !id.contains('/')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

fn valid_uid_entry(entry: &str) -> bool {
    entry
        .strip_prefix("uid:")
        .and_then(|v| v.parse::<u32>().ok())
        .map(|uid| uid > 0)
        .unwrap_or(false)
}

const DEFAULT_MODULE_ROOT: &str = "/data/adb/modules/zloader_core";
const SYSTEM_SCOPE_ENTRY: &str = "system_server";
const MEDIA_PROVIDER_SCOPE_ENTRIES: [&str; 3] = [
    "com.android.providers.media.module",
    "com.google.android.providers.media.module",
    "com.android.providers.media",
];
const AUTO_HEADER_PREFIX: &str = "# auto-classified:";

/// 模块根目录：常驻 Root 下是 `.../zloader_core`，临时 Root 下是当次解包目录。
/// 优先环境变量，其次从 `bin/` 的父目录推导；宿主/开发态找不到 module.prop 时
/// 回退到常驻路径，避免旧行为完全失效。
fn module_root() -> PathBuf {
    if let Some(v) = std::env::var("ZLOADER_MODDIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return PathBuf::from(v);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(bin) = exe.parent() {
            if let Some(root) = bin.parent() {
                if root.join("module.prop").is_file() {
                    return root.to_path_buf();
                }
            }
        }
    }
    PathBuf::from(DEFAULT_MODULE_ROOT)
}

fn module_config_dir() -> PathBuf {
    module_root().join("config")
}

fn module_config_list() -> PathBuf {
    module_config_dir().join("allow.list")
}

fn persistent_scopes_dir() -> PathBuf {
    module_config_dir().join("scopes")
}

fn module_categories_state_path() -> PathBuf {
    PathBuf::from(format!("{}/module_categories.state", vardir()))
}

fn module_search_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![PathBuf::from("/data/adb/modules"), module_root().join("modules")];
    let mut out: Vec<PathBuf> = Vec::new();
    for d in dirs.drain(..) {
        if !out.iter().any(|x| x == &d) {
            out.push(d);
        }
    }
    out
}

#[derive(Debug, Clone)]
struct ModuleMeta {
    id: String,
    name: String,
    description: String,
    dir: Option<PathBuf>,
}

fn prop_value(text: &str, key: &str) -> String {
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                return v.trim().to_string();
            }
        }
    }
    String::new()
}

fn read_module_meta(id: &str) -> ModuleMeta {
    for root in module_search_dirs() {
        let dir = root.join(id);
        let meta = match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => meta,
            _ => continue,
        };
        let _ = meta;
        let prop = fs::read_to_string(dir.join("module.prop")).unwrap_or_default();
        let name = prop_value(&prop, "name");
        let description = prop_value(&prop, "description");
        return ModuleMeta {
            id: id.to_string(),
            name: if name.is_empty() { id.to_string() } else { name },
            description,
            dir: Some(dir),
        };
    }
    ModuleMeta {
        id: id.to_string(),
        name: id.to_string(),
        description: String::new(),
        dir: None,
    }
}

/// 过滤 enabled_modules.list 中非法/框架模块 ID，保留原顺序与去重语义。
fn enabled_module_ids(enabled: &str, roots: &[PathBuf]) -> Vec<String> {
    let _ = roots;
    let mut ids: Vec<String> = Vec::new();
    for raw in enabled.lines() {
        let id = raw.trim();
        if id.is_empty()
            || id.starts_with('#')
            || !module_id_is_safe(id)
            || common::scope::is_framework_module(id)
        {
            continue;
        }
        if !ids.iter().any(|x| x == id) {
            ids.push(id.to_string());
        }
    }
    ids.sort();
    ids
}

fn enabled_module_metas(enabled: &str) -> Vec<ModuleMeta> {
    enabled_module_ids(enabled, &module_search_dirs())
        .into_iter()
        .map(|id| read_module_meta(&id))
        .collect()
}

fn auto_header(text: &str) -> Option<&str> {
    let first = text.lines().next()?.trim();
    first
        .strip_prefix(AUTO_HEADER_PREFIX)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
}

fn read_file_if_regular(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    if text.len() > 1024 * 1024 {
        return None;
    }
    Some(text)
}

/// 读取外部模块清单。路径本身必须是常规文件，且 canonical 路径必须仍在
/// 该模块目录内；父目录符号链接、跨模块指向都拒绝，避免 root 写文件被滥用。
fn read_external_file(path: &Path, root: &Path) -> Option<String> {
    let root_meta = fs::symlink_metadata(root).ok()?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return None;
    }
    let root_canon = fs::canonicalize(root).ok()?;
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return None;
    }
    // 先按元数据拒绝超大文件，避免 read_to_string 先把整份内容读进内存。
    if meta.len() > 1024 * 1024 {
        return None;
    }
    let canon = fs::canonicalize(path).ok()?;
    if !canon.starts_with(&root_canon) {
        return None;
    }
    let text = fs::read_to_string(&canon).ok()?;
    if text.len() > 1024 * 1024 {
        return None;
    }
    Some(text)
}

fn external_candidates(meta: &ModuleMeta) -> Vec<(PathBuf, PathBuf)> {
    let mut out: Vec<(PathBuf, PathBuf)> = Vec::new();
    if let Some(dir) = meta.dir.as_deref() {
        out.push((dir.join("scope.list"), dir.to_path_buf()));
        out.push((dir.join("config").join("scope.list"), dir.to_path_buf()));
        out.push((dir.join("packages.list"), dir.to_path_buf()));
        out.push((dir.join("apps.list"), dir.to_path_buf()));
        out.push((dir.join("targets.txt"), dir.to_path_buf()));
        out.push((dir.join("config"), dir.to_path_buf()));
    }
    let legacy = PathBuf::from(format!("/data/adb/{}", meta.id));
    if legacy.is_dir() {
        out.push((legacy.join("scope.list"), legacy.clone()));
        out.push((legacy.join("packages.list"), legacy.clone()));
        out.push((legacy.join("apps.list"), legacy.clone()));
        out.push((legacy.join("target.txt"), legacy.clone()));
        out.push((legacy.join("config"), legacy.clone()));
    }
    out
}

/// 非纯包名行（`key=val`、JSON、逗号/空格列表）只接受严格 Android 包名，
/// 并显式排除常见文件名后缀，避免把 `.so` / `.json` / `.list` 等配置值
/// 当成注入目标。
fn strict_external_pkg(value: &str) -> bool {
    if value.is_empty() || value.len() > 255 {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    const FILE_SUFFIXES: [&str; 8] = [".so", ".list", ".txt", ".json", ".apk", ".sh", ".db", ".conf"];
    if FILE_SUFFIXES.iter().any(|s| lower.ends_with(s)) {
        return false;
    }
    let mut parts = value.split('.');
    let first = match parts.next() {
        Some(v) if !v.is_empty() && v.as_bytes()[0].is_ascii_alphabetic() => v,
        _ => return false,
    };
    if !first.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return false;
    }
    let mut segments = 1usize;
    for seg in parts {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        segments += 1;
    }
    segments >= 2
}

fn add_external_entry(entries: &mut Vec<String>, raw: &str, strict: bool) {
    let token = raw
        .trim()
        .trim_end_matches(['!', '?'])
        .trim()
        .trim_matches(['"', '\'', ',', ';', '[', ']', '{', '}']);
    if token.is_empty() || token == "*" || token == "@none" {
        return;
    }
    if token == "system_server" || token == "uid:1000" {
        entries.push(SYSTEM_SCOPE_ENTRY.to_string());
    } else if scope_uid_value(token) {
        if !is_default_excluded_auto_entry(token) {
            entries.push(token.to_string());
        }
    } else if (strict && strict_external_pkg(token)) || (!strict && scope_pkg_is_valid(token)) {
        let entry = map_entry(token);
        if !is_default_excluded_auto_entry(&entry) {
            entries.push(entry);
        }
    }
}

/// 从轻量结构化配置中提取候选值：`key=com.a.b,com.a.c`、空格/逗号列表、
/// JSON 数组/对象字符串值。只做字符串切分，不执行任何外部文件内容。
fn structured_external_entries(line: &str) -> Vec<String> {
    let mut out = Vec::new();

    // JSON / 带引号配置：只收字符串值；后面紧跟 `:` 的是对象键，跳过，
    // 避免把 package-like 的 JSON key 误当成目标应用。
    if line.contains('"') || line.contains('\'') {
        let bytes: Vec<char> = line.chars().collect();
        let mut i = 0usize;
        while i < bytes.len() {
            let q = bytes[i];
            if q != '"' && q != '\'' {
                i += 1;
                continue;
            }
            let quote = q;
            let start = i + 1;
            i = start;
            while i < bytes.len() {
                if bytes[i] == '\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    break;
                }
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let raw: String = bytes[start..i].iter().collect();
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_whitespace() {
                j += 1;
            }
            let is_key = j < bytes.len() && bytes[j] == ':';
            if !is_key {
                add_external_entry(&mut out, &raw, true);
            }
            i += 1;
        }
        return out;
    }

    // key=value：只解析等号右侧；兼容逗号/空格分隔。
    if let Some(eq) = line.find('=') {
        for token in line[eq + 1..].split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            add_external_entry(&mut out, token, true);
        }
        return out;
    }

    // 纯结构化列表（逗号/空格/括号）：去掉包围符号后逐项校验。
    let normalized: String = line
        .chars()
        .map(|ch| match ch {
            ',' | ';' | '[' | ']' | '{' | '}' => ' ',
            _ => ch,
        })
        .collect();
    for token in normalized.split_whitespace() {
        add_external_entry(&mut out, token, true);
    }
    out
}

fn is_structured_external_line(line: &str) -> bool {
    line.contains('=')
        || line.contains(',')
        || line.contains('{')
        || line.contains('[')
        || line.contains('"')
        || line.contains('\'')
        || line.contains(':')
        || line.split_whitespace().count() > 1
}

fn parse_external_entries(text: &str, is_target: bool) -> Vec<String> {
    let mut entries: Vec<String> = Vec::new();
    for raw in text.lines() {
        let mut token = raw.trim();
        if token.is_empty() || token.starts_with('#') {
            continue;
        }
        if is_target {
            token = token.trim_end_matches(['!', '?']).trim();
        }
        if token.is_empty() || token == "*" || token == "@none" {
            continue;
        }
        // 后缀清洗后，纯包名与结构化配置都走同一套严格过滤。
        let token = token.trim_end_matches(['!', '?']).trim();
        if token == "system_server" || token == "uid:1000" {
            entries.push(SYSTEM_SCOPE_ENTRY.to_string());
        } else if scope_uid_value(token) {
            if !is_default_excluded_auto_entry(token) {
                entries.push(token.to_string());
            }
        } else if is_structured_external_line(token) {
            for value in structured_external_entries(token) {
                entries.push(value);
            }
        } else if scope_pkg_is_valid(token) {
            let entry = map_entry(token);
            if !is_default_excluded_auto_entry(&entry) {
                entries.push(entry);
            }
        }
    }
    entries.sort();
    entries.dedup();
    entries
}

fn external_scope_entries(meta: &ModuleMeta) -> Option<(Vec<String>, String)> {
    for (path, root) in external_candidates(meta) {
        let Some(text) = read_external_file(&path, &root) else { continue };
        let is_target = path.file_name().and_then(|n| n.to_str()) == Some("target.txt");
        let entries = parse_external_entries(&text, is_target);
        if !entries.is_empty() {
            return Some((entries, path.to_string_lossy().to_string()));
        }
    }
    None
}

/// 任务书约定的外部模块只读桥接入口。Keymint/Applist 不探测外部清单，
/// 防止 target.txt 里的普通 App 被误当作注入目标。
fn bridge_external_module_scope(
    module_id: &str,
    mod_dir: Option<&Path>,
    category: common::scope::ModuleCategory,
) -> Option<(Vec<String>, String)> {
    if !module_id_is_safe(module_id)
        || matches!(
            category,
            common::scope::ModuleCategory::KeymintSystem
                | common::scope::ModuleCategory::ApplistHide
        )
    {
        return None;
    }
    let meta = ModuleMeta {
        id: module_id.to_string(),
        name: module_id.to_string(),
        description: String::new(),
        dir: mod_dir.map(|p| p.to_path_buf()),
    };
    external_scope_entries(&meta)
}

fn auto_scope_content(
    caps: common::scope::ModuleCapabilities,
    manifest_used: bool,
    source: &str,
    entries: &[String],
) -> String {
    format!(
        "# auto-classified: {}\n# source: {}\n{}\n",
        caps.auto_header_tag(manifest_used),
        source,
        entries.join("\n")
    )
}

/// `oh_my_keymint` 等模块的 injector.toml 声明了
/// `block_android_package = true` 时，只能按 `system_app_contexts` 的键
/// 选择目标，绝不能默认写 `system_server`。
fn keymint_injector_scope(meta: &ModuleMeta) -> Option<Vec<String>> {
    let dir = meta.dir.as_deref()?;
    let text = fs::read_to_string(dir.join("injector.toml")).ok()?;
    if !injector_blocks_android_package(&text) {
        return None;
    }
    Some(injector_system_app_contexts(&text))
}

fn injector_blocks_android_package(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.split('#').next().unwrap_or("");
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        compact == "block_android_package=true"
    })
}

fn injector_system_app_contexts(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(key_pos) = text.find("system_app_contexts") else {
        return out;
    };
    let after_key = &text[key_pos + "system_app_contexts".len()..];
    let Some(eq_pos) = after_key.find('=') else {
        return out;
    };
    let after_eq = &after_key[eq_pos + 1..];
    let Some(open_pos) = after_eq.find('{') else {
        return out;
    };
    let mut depth = 0usize;
    let mut close_pos = None;
    for (off, ch) in after_eq[open_pos..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close_pos = Some(open_pos + off);
                    break;
                }
            }
            _ => {}
        }
    }
    let body = &after_eq[open_pos + 1..close_pos.unwrap_or(after_eq.len())];
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'"' && bytes[i] != b'\'' {
            i += 1;
            continue;
        }
        let quote = bytes[i];
        let start = i + 1;
        let Some(end_rel) = bytes[start..].iter().position(|b| *b == quote) else {
            break;
        };
        let end = start + end_rel;
        let candidate = &body[start..end];
        let mut next = end + 1;
        while next < bytes.len() && bytes[next].is_ascii_whitespace() {
            next += 1;
        }
        if next < bytes.len() && bytes[next] == b'=' && scope_pkg_is_valid(candidate) {
            out.push(candidate.to_string());
        }
        i = end + 1;
    }
    out.sort();
    out.dedup();
    out
}

fn ensure_dir_0755(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("创建目录失败 {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("设置目录权限失败 {}", path.display()))?;
    Ok(())
}

fn mirror_scope(path: &Path, content: &str) -> Result<()> {
    write_atomic(&path.to_string_lossy(), content)?;
    // 运行时作用域目录可能被 SELinux 限定为 system_file；失败不影响持久化文件。
    let _ = std::process::Command::new("chcon")
        .args(["u:object_r:system_file:s0", &path.to_string_lossy()])
        .status();
    Ok(())
}

#[derive(Debug, Clone)]
struct ModuleScopeState {
    id: String,
    category: common::scope::ModuleCategory,
    origin: &'static str,
    source: String,
    /// v0.6.0：本轮发现的分区错位（应有, 实际）与是否已自动纠偏。
    conflict: Option<(common::scope::ScopePartition, common::scope::ScopePartition, bool)>,
}

/// 错位汇总落盘路径；`diag.rs` 与 WebUI 都读这一份。
fn scope_conflict_state_path() -> String {
    format!("{}/scope_conflict.state", vardir())
}

fn write_scope_conflict_state(states: &[ModuleScopeState]) -> Result<()> {
    let mut lines: Vec<String> = states
        .iter()
        .filter_map(|s| {
            let (expected, actual, repaired) = s.conflict?;
            Some(format!(
                "{}|{}|{}|{}|{}",
                s.id.replace('|', "/"),
                s.category.as_str(),
                expected.as_str(),
                actual.as_str(),
                if repaired { "repaired" } else { "manual" }
            ))
        })
        .collect();
    lines.sort();
    let content = if lines.is_empty() { String::new() } else { lines.join("\n") + "\n" };
    write_atomic(&scope_conflict_state_path(), &content)
}

/// 对一个已启用模块做分类并生成/保留作用域文件。
/// 手工文件（首行不是自动头）永远只读，不写、不镜像。
fn classify_and_bridge(
    meta: &ModuleMeta,
    config_scopes: &Path,
    runtime_scopes: &Path,
    dry_run: bool,
) -> Result<ModuleScopeState> {
    let caps = common::scope::classify_external_module(&meta.id, &meta.name, &meta.description)
        .unwrap_or(common::scope::ModuleCapabilities::GENERIC);
    let category = caps.primary_category();
    // v0.6.5-130 P0：安全自声明 packages/ 目录（只读文件名，不递归/不跟符号链接）。
    let decl_scan = meta
        .dir
        .as_deref()
        .map(|dir| common::scope::read_packages_declaration(&dir.join(common::scope::PACKAGES_DECL_DIR)))
        .unwrap_or_default();
    for (bad, reason) in &decl_scan.rejected {
        eprintln!(
            "SCOPE_MANIFEST_REJECT|{}|name={:?}|reason={}",
            meta.id, bad, reason
        );
    }
    let manifest_used = !decl_scan.entries.is_empty();
    let cfg_file = config_scopes.join(format!("{}.list", meta.id));
    let rt_file = runtime_scopes.join(format!("{}.list", meta.id));

    let cfg_text = read_file_if_regular(&cfg_file);
    let rt_text = read_file_if_regular(&rt_file);
    let cfg_auto = cfg_text.as_deref().and_then(auto_header).is_some();
    let rt_auto = rt_text.as_deref().and_then(auto_header).is_some();
    let has_manual = (cfg_text.is_some() && !cfg_auto) || (rt_text.is_some() && !rt_auto);
    if has_manual {
        // v0.6.0：手工文件仍优先，但必须先过三分区错位检测 —— 旧版本自动分类
        // 残留的"FuseHide 只写了 system_server"会被当成用户手调而永久生效，
        // 结果 FuseHide 注进 system_server 报 ok，真正的 media.module 一次没注。
        let manual_text = cfg_text.as_deref().or(rt_text.as_deref()).unwrap_or("");
        let manual_entries: Vec<String> = manual_text
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        if let Some((expected, actual)) =
            common::scope::capabilities_scope_partition_conflict(caps, &manual_entries)
        {
            eprintln!(
                "SCOPE_CONFLICT|{}|expected={}|actual={}",
                meta.id,
                expected.as_str(),
                actual.as_str()
            );
            // 只自动纠正"存储模块 + 列表全是 core_system 条目"这一种旧版残留；
            // 含任何自定义包名的手工微调一律原样保留，交给"一键重置"入口。
            if common::scope::capabilities_needs_auto_repair(caps, &manual_entries) && !dry_run {
                let _ = fs::remove_file(&cfg_file);
                let _ = fs::remove_file(&rt_file);
                eprintln!("SCOPE_REPAIRED|{}|reason=stale_core_only_list", meta.id);
                // 纠偏后继续走自动分类，但把"刚刚纠偏过"记在结果里，
                // 否则 diag 与 WebUI 只能看到一次 stderr，看不到已修复的事实。
                let mut repaired = classify_and_bridge(meta, config_scopes, runtime_scopes, dry_run)?;
                repaired.conflict = Some((expected, actual, true));
                return Ok(repaired);
            }
            // 只有"该在 media_fuse 却写成了 core_system"这一类才是必须上报的错位；
            // 手工指向普通应用（actual=app）保留用户意图，仅在日志里留痕。
            if actual == common::scope::ScopePartition::CoreSystem {
                return Ok(ModuleScopeState {
                    id: meta.id.clone(),
                    category,
                    origin: "manual-conflict",
                    source: "manual".to_string(),
                    conflict: Some((expected, actual, false)),
                });
            }
        }
        return Ok(ModuleScopeState {
            id: meta.id.clone(),
            category,
            origin: "manual",
            source: "manual".to_string(),
            conflict: None,
        });
    }

    // v0.6.0：模块自带 META-INF/xposed/scope.list 时优先采用（标记 module_meta），
    // 少维护一份按模块 ID 硬编码的分类表；通配符滥用/空清单一律忽略回落自动分类。
    // 密钥类模块例外：它的目标由 injector.toml 的 system_app_contexts 决定，不能覆盖。
    let meta_entries = meta
        .dir
        .as_deref()
        .and_then(|dir| read_file_if_regular(&dir.join(common::scope::META_SCOPE_PATH)))
        .and_then(|text| common::scope::parse_meta_scope(&text));

    let mut base_entries: Vec<String> = Vec::new();
    let mut source = String::from("default");
    match meta_entries {
        Some(entries) if !caps.contains(common::scope::ModuleCapabilities::KEYMINT_SYSTEM) => {
            base_entries = entries;
            source = "module_meta".to_string();
        }
        _ => {
            if caps.contains(common::scope::ModuleCapabilities::KEYMINT_SYSTEM) {
                match keymint_injector_scope(meta) {
                    Some(entries) => {
                        base_entries = entries;
                        source = "bridged:injector.toml".to_string();
                    }
                    None => base_entries.push(SYSTEM_SCOPE_ENTRY.to_string()),
                }
            } else {
                if caps.contains(common::scope::ModuleCapabilities::APPLIST_HIDE) {
                    base_entries.push(SYSTEM_SCOPE_ENTRY.to_string());
                }
                if caps.contains(common::scope::ModuleCapabilities::MEDIA_PROVIDER) {
                    for entry in MEDIA_PROVIDER_SCOPE_ENTRIES {
                        base_entries.push(entry.to_string());
                    }
                }
                let needs_bridge =
                    caps.contains(common::scope::ModuleCapabilities::SECCOMP_FILTER)
                        || (!caps.contains(common::scope::ModuleCapabilities::APPLIST_HIDE)
                            && !caps.contains(common::scope::ModuleCapabilities::MEDIA_PROVIDER));
                if needs_bridge {
                    match bridge_external_module_scope(&meta.id, meta.dir.as_deref(), category) {
                        Some((entries, path)) => {
                            base_entries.extend(entries);
                            source = format!("bridged:{path}");
                        }
                        None if base_entries.is_empty() => base_entries.push("*".to_string()),
                        None => {}
                    }
                }
            }
        }
    }

    // 合法自声明包名与分类结果取并集；仅当存在合法自声明条目时丢弃通配符，
    // 避免 `*` 吞掉精确自声明。
    let entries = if manifest_used {
        common::scope::merge_scope_entries(&base_entries, &decl_scan.entries)
    } else {
        let mut deduped: Vec<String> = Vec::new();
        for e in base_entries.drain(..) {
            if !deduped.iter().any(|x| x == &e) {
                deduped.push(e);
            }
        }
        deduped
    };
    let content = auto_scope_content(caps, manifest_used, &source, &entries);

    if !dry_run {
        ensure_dir_0755(config_scopes)?;
        ensure_dir_0755(runtime_scopes)?;
        write_atomic(&cfg_file.to_string_lossy(), &content)?;
        mirror_scope(&rt_file, &content)?;
    }

    Ok(ModuleScopeState {
        id: meta.id.clone(),
        category,
        origin: "auto",
        source,
        conflict: None,
    })
}

fn auto_classify_modules(
    metas: &[ModuleMeta],
    config_scopes: &Path,
    runtime_scopes: &Path,
    dry_run: bool,
) -> Result<Vec<ModuleScopeState>> {
    let mut out = Vec::new();
    for meta in metas {
        out.push(classify_and_bridge(meta, config_scopes, runtime_scopes, dry_run)?);
    }
    Ok(out)
}

fn state_line(state: &ModuleScopeState) -> String {
    let clean = |v: &str| v.replace('|', "/").replace('\n', " ");
    format!(
        "{}|{}|{}|{}",
        clean(&state.id),
        state.category.as_str(),
        state.origin,
        clean(&state.source)
    )
}

fn write_module_categories_state(states: &[ModuleScopeState]) -> Result<()> {
    let dir = PathBuf::from(vardir());
    ensure_dir_0755(&dir)?;
    let mut lines: Vec<String> = states.iter().map(state_line).collect();
    lines.sort();
    let content = if lines.is_empty() {
        String::new()
    } else {
        lines.join("\n") + "\n"
    };
    write_atomic(
        &module_categories_state_path().to_string_lossy(),
        &content,
    )
}

/// vega101：把自动发现的常规 Zygisk/ZN 模块合并进 enabled_modules.list 文本。
/// 返回（合并后文本，新增 ID 列表）；保留原顺序、注释，新增追加并排序。
fn merge_discovered_enabled_ids(enabled: &str, discovered: &[String]) -> (String, Vec<String>) {
    let mut present: HashSet<String> = HashSet::new();
    for raw in enabled.lines() {
        let id = raw.trim();
        if !id.is_empty() && !id.starts_with('#') {
            present.insert(id.to_string());
        }
    }
    let mut added: Vec<String> = Vec::new();
    for id in discovered {
        if module_id_is_safe(id) && !common::scope::is_framework_module(id) && present.insert(id.clone()) {
            added.push(id.clone());
        }
    }
    added.sort();
    if added.is_empty() {
        return (enabled.to_string(), Vec::new());
    }
    let mut out = enabled.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    for id in &added {
        out.push_str(id);
        out.push('\n');
    }
    (out, added)
}

/// 读取已启用模块清单；运行时文件缺失时回退到 tmpfs 镜像。
fn enabled_modules_text() -> String {
    let runtime = format!("{}/enabled_modules.list", vardir());
    fs::read_to_string(&runtime)
        .or_else(|_| fs::read_to_string("/dev/.zloader/lsposed/enabled_modules.list"))
        .unwrap_or_default()
}

fn module_scopes_dir() -> PathBuf {
    PathBuf::from(format!("{}/scopes", vardir()))
}

/// 扫描已启用模块的独立作用域文件，收集要并入 allow.list 的目标。
///
/// 语义与 loader 侧 `filter_modules_for_process` 对齐：
///   * 缺失 / 含 `*`（Global）/ 空文件：该模块没有独立限制，不额外贡献目标；
///   * 含 `@none`（None）：该模块不注入任何进程，跳过；
///   * `system_server` / `uid:1000` 映射成 `uid:1000`；
///   * 合法包名按 `map_entry` 映射（`com.android.shell` → `uid:2000`）；
///   * `uid:XXXX` 只接受正整数，`uid:0` 等非法值直接丢弃。
fn collect_module_scope_entries(enabled_modules: &str, scopes_dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for raw_id in enabled_modules.lines() {
        let id = raw_id.trim();
        if id.is_empty() || id.starts_with('#') || !valid_module_id(id) {
            continue;
        }
        let path = scopes_dir.join(format!("{id}.list"));
        let Ok(text) = fs::read_to_string(&path) else { continue };

        let mut has_rule = false;
        let mut wildcard = false;
        let mut none = false;
        let mut entries: Vec<String> = Vec::new();
        for raw in text.lines() {
            let token = raw.trim();
            if token.is_empty() || token.starts_with('#') {
                continue;
            }
            has_rule = true;
            match token {
                "*" => wildcard = true,
                "@none" => none = true,
                "system_server" | "uid:1000" => entries.push("uid:1000".to_string()),
                _ if valid_pkg(token) => {
                    let entry = map_entry(token);
                    if !is_default_excluded_auto_entry(&entry) {
                        entries.push(entry);
                    }
                }
                _ if valid_uid_entry(token) => {
                    if !is_default_excluded_auto_entry(token) {
                        entries.push(token.to_string());
                    }
                }
                _ => {}
            }
        }

        // 含 @none 优先按“不注入”处理；含 * 或空文件按“跟全局”处理，
        // 两种情况都不把该模块的具体目标带进白名单。
        if none || wildcard || !has_rule {
            continue;
        }
        for entry in entries {
            if seen.insert(entry.clone()) {
                out.push(entry);
            }
        }
    }
    out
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
    let sqls: [&str; 2] = if has_modules_state_table(&conn) {
        [SQL_MODULES_V22, SQL_SCOPE_V22]
    } else {
        [SQL_MODULES_LEGACY, SQL_SCOPE_LEGACY]
    };
    let mut out = Vec::new();
    for sql in sqls {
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

/// 读取高优先级 `deny.list`；与运行时 monitor 使用同一个解析口径。
fn read_deny_entries() -> Vec<String> {
    let path = format!("{}/deny.list", vardir());
    fs::read_to_string(path)
        .map(|text| common::scope::parse_scope_entries(&text))
        .unwrap_or_default()
}

/// 把 Vector 映射结果合并成新的自动同步区块。
///
/// 自动同步区**只承载 Vector-ZD 数据库作用域（raw）**；第三方模块的
/// `scopes/*.list` 与外部配置桥接目标只进入 monitor 的 eBPF 扩白集合，
/// 绝不再写进 `allow.list`。手工区去重在 `main()` 拼装阶段完成；最后
/// 统一用 `deny.list` 精确剔除，`blocked` 仅统计被 deny 命中的同步候选。
fn compose_synced(raw: &[String], deny: &[String]) -> (Vec<String>, usize) {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();

    for pkg in raw {
        let entry = map_entry(pkg);
        if is_default_excluded_auto_entry(&entry) || is_default_excluded_auto_entry(pkg) {
            continue;
        }
        if seen.insert(entry.clone()) {
            out.push(entry);
        }
    }

    let (kept, denied) = common::scope::apply_deny_list(&out, deny);
    (kept, denied.len())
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

/// v0.6.0：`zloader --reset-scope <id>` —— 把一个模块的错位手工清单
/// 清掉并立刻重跑一次自动分类。
///
/// 这是 WebUI「重置为自动分类」按钮的唯一后端入口。只接受单个模块 ID
/// （字符集做白名单校验，不接受路径分隔符与通配符），避免被当成任意删文件
/// 的接口；删除范围严格限定在该模块两份 `.list` 上。
pub fn maybe_run_reset_scope() -> Option<i32> {
    if std::env::args().nth(1).as_deref() != Some("--reset-scope") {
        return None;
    }
    let Some(id) = std::env::args().nth(2) else {
        eprintln!("RESET_SCOPE_FAIL|missing module id");
        return Some(2);
    };
    if !valid_module_id(&id) || id == "." || id == ".." {
        eprintln!("RESET_SCOPE_FAIL|invalid module id: {id}");
        return Some(2);
    }
    let cfg = persistent_scopes_dir();
    let rt = module_scopes_dir();
    let mut removed = 0u32;
    for dir in [&cfg, &rt] {
        let f = dir.join(format!("{id}.list"));
        if f.is_file() && fs::remove_file(&f).is_ok() {
            removed += 1;
        }
    }
    // 冲突记录里这一行也跟着过期；文件不存在时无副作用。
    let _ = fs::remove_file(scope_conflict_state_path());

    match run(&[] as &[String]) {
        Ok(()) => {
            println!("RESET_SCOPE_OK|{id}|removed={removed}");
            Some(0)
        }
        Err(e) => {
            eprintln!("RESET_SCOPE_FAIL|{e:#}");
            Some(1)
        }
    }
}

/// `main()` 最前面的分发口：`zloader --sync-scope [原有参数...]`。
pub fn maybe_run_sync_scope() -> Option<i32> {
    if std::env::args().nth(1).as_deref() != Some("--sync-scope") {
        return None;
    }
    let args: Vec<String> = std::env::args().skip(2).collect();
    match run(&args) {
        Ok(()) => Some(0),
        Err(e) => {
            eprintln!("SYNC_FAIL|{e:#}");
            Some(1)
        }
    }
}

fn run(args: &[String]) -> Result<()> {
    let dry_run = args.iter().any(|a| a == "--dry-run" || a == "-n");
    let mut auto_classify = true;
    for a in args {
        if a == "--auto-classify" {
            auto_classify = true;
        } else if a == "--no-auto-classify" {
            auto_classify = false;
        }
    }

    let db = find_db();
    // v0.3.0：没有 Vector 数据库时不再直接退出。独立作用域是 ZLoader 自己的
    // `scopes/*.list`，即使设备没装 Vector（或 DB 还没生成），也必须能同步进
    // allow.list 并热生效；此时 Vector 作用域按空集处理。
    let raw = match db.as_deref() {
        Some(db) => read_scope(db)?,
        None => {
            println!("NO_DB");
            Vec::new()
        }
    };

    let mut enabled = enabled_modules_text();
    // vega101：新刷入的常规 Zygisk/ZN 模块自动纳入 ZLoader code 管理并归类。
    let discovered = common::zn_manifest::discover_zn_module_ids(&module_search_dirs());
    let (merged_enabled, added_ids) = merge_discovered_enabled_ids(&enabled, &discovered);
    if !added_ids.is_empty() {
        enabled = merged_enabled;
        if !dry_run {
            let path = format!("{}/enabled_modules.list", vardir());
            write_atomic(&path, &enabled)?;
            println!("AUTO_DISCOVERED|{}", added_ids.join(","));
        }
    }
    let config_scopes = persistent_scopes_dir();
    let runtime_scopes = module_scopes_dir();
    let mut auto_states: Vec<ModuleScopeState> = Vec::new();
    if auto_classify {
        let metas = enabled_module_metas(&enabled);
        auto_states = auto_classify_modules(&metas, &config_scopes, &runtime_scopes, dry_run)?;
        if !dry_run {
            write_scope_conflict_state(&auto_states)?;
        }
        if !dry_run {
            write_module_categories_state(&auto_states)?;
        }
    }

    let module_scopes = collect_module_scope_entries(&enabled, &runtime_scopes);

    let runtime = runtime_list();
    let module_list = module_config_list();
    let existing = match fs::read_to_string(&runtime) {
        Ok(t) => t,
        Err(_) => fs::read_to_string(&module_list).unwrap_or_default(),
    };
    let (mut manual, old_block) = split_existing(&existing);

    let deny = read_deny_entries();
    let (synced, blocked) = compose_synced(&raw, &deny);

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

    // 手工区尾部去空行；剔除已进入自动同步区块的重复条目，避免往返写入翻倍。
    // 注释与空行原样保留，只过滤条目行。
    while manual.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        manual.pop();
    }
    let mut out: Vec<String> = manual
        .into_iter()
        .filter(|line| {
            let t = line.trim();
            t.is_empty() || t.starts_with('#') || !synced_set.contains(t)
        })
        .collect();
    if !synced.is_empty() {
        if !out.is_empty() {
            out.push(String::new());
        }
        out.push(BEGIN_MARK.to_string());
        out.extend(synced.iter().cloned());
        out.push(END_MARK.to_string());
    }
    let content = out.join("\n") + "\n";

    let auto_classified = auto_states.iter().filter(|s| s.origin == "auto").count();
    let bridged = auto_states.iter().filter(|s| s.source.starts_with("bridged:")).count();
    println!("db={}", db.as_deref().unwrap_or("-"));
    println!("enabled_modules_and_scope={}", raw.len());
    println!("module_scopes={}", module_scopes.len());
    println!("auto_classified={auto_classified}");
    println!("bridged={bridged}");
    println!("synced={}", synced.len());
    println!("blocked={}", blocked);
    println!("added={added}");
    println!("removed={removed}");
    println!("total={total}");
    println!("ZL_SYNC added={added} removed={removed} blocked={blocked} total={total} db={} auto_classified={auto_classified} bridged={bridged}", db.as_deref().unwrap_or("-"));

    if dry_run {
        println!("--dry-run：未写入文件");
        return Ok(());
    }

    write_atomic(&runtime, &content)?;
    println!("written={runtime}");
    if module_list.parent().map(|d| d.is_dir()).unwrap_or(false) {
        match fs::write(&module_list, &content) {
            Ok(()) => println!("mirrored={}", module_list.display()),
            Err(e) => println!("mirror_failed={}: {e}", module_list.display()),
        }
    }

    if raw.is_empty() {
        println!("note=Vector 作用域为空（没有已启用的模块或勾选的应用），自动同步区保持为空，仅保留手工条目");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 手工区与自动同步区块往返写入：落在同步区的手工重复条目必须被剔除，
    /// 不能在文件里出现两次；纯手工条目与注释/空行保留。
    #[test]
    fn manual_and_synced_roundtrip_no_duplicate() {
        let text = concat!(
            "# manual header\n",
            "uid:1000\n",
            "org.matrix.vector.manager\n",
            "# ---- zl_scope_sync: 以下为自动同步的 Vector 作用域（重新同步时整体替换，勿手改）----\n",
            "uid:1001\n",
            "org.matrix.vector.manager\n",
            "# ---- zl_scope_sync: 自动同步结束 ----\n",
        );
        let (manual, old_block) = split_existing(text);
        let synced: Vec<String> = vec!["uid:1001".to_string(), "org.matrix.vector.manager".to_string()];
        let synced_set: HashSet<String> = synced.iter().cloned().collect();

        let mut out: Vec<String> = manual
            .into_iter()
            .filter(|line| {
                let t = line.trim();
                t.is_empty() || t.starts_with('#') || !synced_set.contains(t)
            })
            .collect();
        while out.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
            out.pop();
        }
        if !synced.is_empty() {
            if !out.is_empty() {
                out.push(String::new());
            }
            out.push(BEGIN_MARK.to_string());
            out.extend(synced.iter().cloned());
            out.push(END_MARK.to_string());
        }
        let content = out.join("\n") + "\n";

        // 重复条目在整份文件里只出现一次（仅自动区块保留）
        assert_eq!(content.matches("org.matrix.vector.manager").count(), 1);
        // 纯手工条目保留
        assert!(content.lines().any(|l| l.trim() == "uid:1000"));
        // 注释头保留
        assert!(content.lines().any(|l| l.starts_with("# manual header")));
        // 旧自动区块被正确解析
        assert_eq!(
            old_block,
            vec!["uid:1001".to_string(), "org.matrix.vector.manager".to_string()]
        );
    }

    /// 无同步区块时，手工区原样保留，不做任何剔除。
    #[test]
    fn manual_only_kept_verbatim() {
        let text = "uid:1000\nuid:2000\n";
        let (manual, old_block) = split_existing(text);
        assert!(old_block.is_empty());
        let synced_set: HashSet<String> = HashSet::new();
        let out: Vec<String> = manual
            .into_iter()
            .filter(|line| {
                let t = line.trim();
                t.is_empty() || t.starts_with('#') || !synced_set.contains(t)
            })
            .collect();
        assert_eq!(out, vec!["uid:1000", "uid:2000"]);
    }

    #[test]
    fn com_android_shell_maps_to_uid2000() {
        assert_eq!(map_entry("com.android.shell"), "uid:2000");
    }

    #[test]
    fn default_sync_excludes_phone_uid1001() {
        assert_eq!(map_entry("com.android.phone"), "com.android.phone");
        let raw = vec![
            "com.android.phone".to_string(),
            "android".to_string(),
            "com.example.app".to_string(),
        ];
        let (synced, blocked) = compose_synced(&raw, &[]);
        assert_eq!(synced, vec!["uid:1000".to_string(), "com.example.app".to_string()]);
        assert!(!synced.iter().any(|e| e == "uid:1001" || e == "com.android.phone"));
        assert_eq!(blocked, 0);
    }

    #[test]
    fn vector_sync_only_contains_raw_scopes_and_deny_filters_them() {
        let raw = vec!["com.android.shell".to_string(), "com.example.app".to_string()];
        let deny = vec!["com.example.app".to_string()];
        let (synced, blocked) = compose_synced(&raw, &deny);
        assert_eq!(synced, vec!["uid:2000".to_string()]);
        assert_eq!(blocked, 1);

        // 自动同步区没有 Vector 作用域时保持为空，不再无条件塞 uid:2000。
        let (empty, _) = compose_synced(&[], &[]);
        assert!(empty.is_empty());
    }

    fn temp_scopes(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zl_scope_sync_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("temp scopes");
        dir
    }

    #[test]
    fn read_scope_supports_lsposed_v22_schema() {
        let dir = temp_scopes("db_v22");
        let db = dir.join("modules_config.db");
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
        let mut got = read_scope(db.to_str().expect("db path")).expect("read v22 scope");
        got.sort();
        assert_eq!(
            got,
            vec![
                "com.example.app".to_string(),
                "com.example.enabled".to_string(),
                "com.example.only0".to_string(),
                "com.example.user10".to_string(),
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_scope_supports_legacy_schema() {
        let dir = temp_scopes("db_legacy");
        let db = dir.join("modules_config.db");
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
                 INSERT INTO scope VALUES (1, 'com.example.legacy.other', 0);
                 INSERT INTO scope VALUES (2, 'com.example.legacy.disabledapp', 0);",
            )
            .expect("create legacy schema");
        }
        let mut got = read_scope(db.to_str().expect("db path")).expect("read legacy scope");
        got.sort();
        assert_eq!(
            got,
            vec![
                "com.example.legacy.app".to_string(),
                "com.example.legacy.enabled".to_string(),
                "com.example.legacy.other".to_string(),
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn module_scope_entries_respect_global_none_and_targets() {
        let dir = temp_scopes("targets");
        fs::write(dir.join("mod_global.list"), "*\n").expect("global");
        fs::write(dir.join("mod_none.list"), "@none\n").expect("none");
        fs::write(
            dir.join("mod_app.list"),
            "com.example.app\ncom.android.shell\nuid:10456\nsystem_server\n",
        )
        .expect("app");
        fs::write(dir.join("mod_bad_uid.list"), "uid:0\nuid:not-a-number\n").expect("bad");

        let enabled = "mod_global\nmod_none\nmod_app\nmod_bad_uid\n";
        let entries = collect_module_scope_entries(enabled, &dir);
        assert!(entries.contains(&"com.example.app".to_string()));
        assert!(entries.contains(&"uid:2000".to_string()));
        assert!(entries.contains(&"uid:10456".to_string()));
        assert!(entries.contains(&"uid:1000".to_string()));
        assert!(!entries.contains(&"*".to_string()));
        assert!(!entries.contains(&"@none".to_string()));
        assert!(!entries.iter().any(|e| e == "uid:0"));
        assert!(!entries.iter().any(|e| e == "uid:not-a-number"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn module_scope_entries_never_reach_allow_auto_block() {
        let dir = temp_scopes("decoupled");
        fs::write(
            dir.join("seccomp_mod.list"),
            "com.maple.detect\ncom.chunqiunativecheck\nuid:10456\n",
        )
        .expect("module scope");
        let module_scopes = collect_module_scope_entries("seccomp_mod\n", &dir);
        assert_eq!(module_scopes.len(), 3);

        // Vector 自动同步区只接受 raw；第三方 scope 目标既不在这里，也不在
        // compose_synced 的签名里（编译期已消除混写入口）。
        let (synced, blocked) = compose_synced(&["com.example.vector".to_string()], &[]);
        assert_eq!(synced, vec!["com.example.vector".to_string()]);
        assert_eq!(blocked, 0);
        for entry in &module_scopes {
            assert!(!synced.iter().any(|e| e == entry));
        }

        let dir = temp_scopes("unsafe");
        fs::write(dir.join("safe.list"), "com.example.safe\n").expect("safe");
        let entries = collect_module_scope_entries("../escape\nsafe\n", &dir);
        assert_eq!(entries, vec!["com.example.safe".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }
    fn write_module(tag: &str, id: &str, scope: Option<&str>, target: Option<&str>) -> (PathBuf, ModuleMeta) {
        let root = temp_scopes(tag);
        let dir = root.join("modules").join(id);
        fs::create_dir_all(&dir).expect("module dir");
        fs::write(dir.join("module.prop"), format!("name=Test {id}\ndescription=test\n")).expect("prop");
        if let Some(text) = scope {
            fs::write(dir.join("scope.list"), text).expect("scope");
        }
        if let Some(text) = target {
            fs::write(dir.join("target.txt"), text).expect("target");
        }
        let meta = ModuleMeta {
            id: id.to_string(),
            name: format!("Test {id}"),
            description: "test".to_string(),
            dir: Some(dir),
        };
        (root, meta)
    }

    #[test]
    fn bridge_generic_module_prefers_scope_and_sorts_dedups() {
        let (root, meta) = write_module(
            "bridge_generic",
            "generic_mod",
            Some("com.example.b\n# c\ncom.example.a\ncom.example.b\ninvalid-token\n"),
            None,
        );
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("bridge");
        assert_eq!(state.category, common::scope::ModuleCategory::Generic);
        assert_eq!(state.origin, "auto");
        assert!(state.source.starts_with("bridged:"));
        let content = fs::read_to_string(cfg.join("generic_mod.list")).expect("cfg");
        assert!(content.starts_with("# auto-classified: generic\n# source: bridged:"));
        assert!(content.contains("com.example.a\ncom.example.b\n"));
        assert!(!content.contains("invalid-token"));
        assert_eq!(fs::read_to_string(rt.join("generic_mod.list")).expect("rt"), content);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn keymint_module_ignores_external_app_targets() {
        let (root, meta) = write_module(
            "keymint_scope",
            "oh_my_keymint",
            Some("com.example.app\n"),
            Some("com.example.other!\n"),
        );
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("keymint");
        assert_eq!(state.category, common::scope::ModuleCategory::KeymintSystem);
        let content = fs::read_to_string(cfg.join("oh_my_keymint.list")).expect("cfg");
        assert!(content.contains("system_server"));
        assert!(!content.contains("com.example.app"));
        assert!(!content.contains("com.example.other"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn keymint_injector_block_android_package_uses_contexts_only() {
        let (root, meta) = write_module("keymint_injector", "oh_my_keymint", None, None);
        fs::write(
            meta.dir.as_ref().unwrap().join("injector.toml"),
            r#"block_android_package = true
system_app_contexts = { "com.oplus.engineermode" = "u:r:engineermode_app:s0" }
"#,
        )
        .expect("injector.toml");
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("keymint injector");
        assert_eq!(state.category, common::scope::ModuleCategory::KeymintSystem);
        assert_eq!(state.source, "bridged:injector.toml");
        let content = fs::read_to_string(cfg.join("oh_my_keymint.list")).expect("cfg");
        assert!(content.contains("com.oplus.engineermode"));
        assert!(!content.contains("system_server"));
        assert!(!content.contains("uid:1000"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn keymint_injector_empty_contexts_does_not_fallback_to_system_server() {
        let (root, meta) = write_module("keymint_empty", "oh_my_keymint", None, None);
        fs::write(
            meta.dir.as_ref().unwrap().join("injector.toml"),
            "block_android_package = true\nsystem_app_contexts = {}\n",
        )
        .expect("injector.toml");
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("keymint empty");
        assert_eq!(state.category, common::scope::ModuleCategory::KeymintSystem);
        assert_eq!(state.source, "bridged:injector.toml");
        let content = fs::read_to_string(cfg.join("oh_my_keymint.list")).expect("cfg");
        assert!(!content.contains("system_server"));
        assert!(!content.contains("uid:1000"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn keymint_injector_without_block_flag_keeps_system_server() {
        let (root, meta) = write_module("keymint_no_block", "oh_my_keymint", None, None);
        fs::write(
            meta.dir.as_ref().unwrap().join("injector.toml"),
            "block_android_package = false\nsystem_app_contexts = { \"com.oplus.engineermode\" = \"u:r:engineermode_app:s0\" }\n",
        )
        .expect("injector.toml");
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("keymint no block");
        assert_eq!(state.source, "default");
        let content = fs::read_to_string(cfg.join("oh_my_keymint.list")).expect("cfg");
        assert!(content.contains("system_server"));
        assert!(!content.contains("com.oplus.engineermode"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn applist_module_also_stays_on_system_server() {
        let (root, meta) = write_module("applist_scope", "hma_oss_zygisk", Some("com.example.app\n"), None);
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("applist");
        assert_eq!(state.category, common::scope::ModuleCategory::ApplistHide);
        let content = fs::read_to_string(cfg.join("hma_oss_zygisk.list")).expect("cfg");
        assert!(content.contains("system_server"));
        assert!(!content.contains("com.example.app"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fusehide_defaults_to_three_media_provider_packages() {
        let (root, meta) = write_module("fusehide_default", "zygisk_fusehide", Some("com.example.old\n"), None);
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("fusehide");
        assert_eq!(state.category, common::scope::ModuleCategory::MediaProvider);
        assert_eq!(state.origin, "auto");
        assert_eq!(state.source, "default");
        let content = fs::read_to_string(cfg.join("zygisk_fusehide.list")).expect("cfg");
        assert_eq!(
            content,
            "# auto-classified: media_provider\n# source: default\ncom.android.providers.media.module\ncom.google.android.providers.media.module\ncom.android.providers.media\n"
        );
        assert!(!content.contains("com.example.old"));
        assert!(!content.contains("\n*\n"));
        assert_eq!(fs::read_to_string(rt.join("zygisk_fusehide.list")).expect("rt"), content);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn old_generic_auto_file_migrates_to_media_provider() {
        let (root, meta) = write_module("fusehide_migrate", "zygisk_fusehide", None, None);
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        fs::create_dir_all(&cfg).expect("cfg dir");
        fs::create_dir_all(&rt).expect("rt dir");
        let old = "# auto-classified: generic\n# source: default\n*\n";
        fs::write(cfg.join("zygisk_fusehide.list"), old).expect("old cfg");
        fs::write(rt.join("zygisk_fusehide.list"), old).expect("old rt");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("migrate");
        assert_eq!(state.category, common::scope::ModuleCategory::MediaProvider);
        assert_eq!(state.origin, "auto");
        let content = fs::read_to_string(cfg.join("zygisk_fusehide.list")).expect("cfg");
        assert!(content.starts_with("# auto-classified: media_provider\n"));
        assert!(content.contains("com.android.providers.media.module"));
        assert!(content.contains("com.google.android.providers.media.module"));
        assert!(!content.contains("\n*\n"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hma_web_multi_capability_merges_system_server_and_media_packages() {
        let (root, meta) = write_module("hma_web_multi", "hma_web", None, None);
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("hma_web");
        assert_eq!(state.category, common::scope::ModuleCategory::ApplistHide);
        assert_eq!(state.origin, "auto");
        let content = fs::read_to_string(cfg.join("hma_web.list")).expect("cfg");
        assert!(content.starts_with("# auto-classified: multi(applist_hide+media_provider)\n"));
        for expect in [
            "system_server",
            "com.android.providers.media.module",
            "com.google.android.providers.media.module",
            "com.android.providers.media",
        ] {
            assert!(content.lines().any(|l| l == expect), "missing {expect} in {content}");
        }
        assert!(!content.lines().any(|l| l == "*"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn packages_manifest_union_and_wildcard_rejected() {
        let (root, meta) = write_module("packages_manifest", "media_helper", None, None);
        let pkg_dir = meta.dir.as_ref().unwrap().join("packages");
        fs::create_dir_all(&pkg_dir).expect("packages dir");
        for name in ["com.example.declared", "android", "*"] {
            fs::write(pkg_dir.join(name), b"").expect("decl marker");
        }
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("manifest");
        assert_eq!(state.category, common::scope::ModuleCategory::Generic);
        let content = fs::read_to_string(cfg.join("media_helper.list")).expect("cfg");
        assert!(content.starts_with("# auto-classified: manifest+generic\n"), "{content}");
        assert!(content.lines().any(|l| l == "com.example.declared"));
        assert!(content.lines().any(|l| l == "system_server"));
        assert!(!content.lines().any(|l| l == "*"));
        assert!(!content.contains("com.example.*"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn manifest_merges_with_multi_capability_and_manual_whitelist_wins() {
        let (root, meta) = write_module("manifest_multi", "hma_web", None, None);
        let pkg_dir = meta.dir.as_ref().unwrap().join("packages");
        fs::create_dir_all(&pkg_dir).expect("packages dir");
        fs::write(pkg_dir.join("com.example.extra"), b"").expect("decl");
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("multi manifest");
        assert_eq!(state.category, common::scope::ModuleCategory::ApplistHide);
        let content = fs::read_to_string(cfg.join("hma_web.list")).expect("cfg");
        assert!(content.starts_with("# auto-classified: manifest+multi(applist_hide+media_provider)\n"));
        assert!(content.lines().any(|l| l == "com.example.extra"));
        assert!(content.lines().any(|l| l == "system_server"));
        assert!(content.lines().any(|l| l == "com.android.providers.media"));

        // 手工白名单（没有 auto-classified 头）在已有 packages 声明时仍绝不被覆写。
        let manual = "# 用户手工白名单\ncom.example.manual.only\n";
        fs::write(cfg.join("hma_web.list"), manual).expect("manual");
        let _ = fs::remove_file(rt.join("hma_web.list"));
        let state2 = classify_and_bridge(&meta, &cfg, &rt, false).expect("manual wins");
        assert_eq!(state2.origin, "manual");
        assert_eq!(fs::read_to_string(cfg.join("hma_web.list")).expect("cfg"), manual);
        assert!(!rt.join("hma_web.list").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn manual_fusehide_file_is_never_overwritten() {
        let (root, meta) = write_module("fusehide_manual", "zygisk_fusehide", None, None);
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        fs::create_dir_all(&cfg).expect("cfg dir");
        let manual = "# 我的手工 MediaProvider 列表\ncom.example.manual.media\n";
        fs::write(cfg.join("zygisk_fusehide.list"), manual).expect("manual");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("manual");
        assert_eq!(state.origin, "manual");
        assert_eq!(state.source, "manual");
        assert_eq!(fs::read_to_string(cfg.join("zygisk_fusehide.list")).expect("cfg"), manual);
        assert!(!rt.join("zygisk_fusehide.list").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn manual_scope_file_is_never_overwritten_or_mirrored() {
        let (root, meta) = write_module("manual_scope", "generic_mod", None, None);
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        fs::create_dir_all(&cfg).expect("cfg dir");
        fs::write(cfg.join("generic_mod.list"), "# 手工配置\ncom.example.manual\n").expect("manual");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("manual");
        assert_eq!(state.origin, "manual");
        assert_eq!(state.source, "manual");
        assert_eq!(fs::read_to_string(cfg.join("generic_mod.list")).expect("cfg"), "# 手工配置\ncom.example.manual\n");
        assert!(!rt.join("generic_mod.list").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn auto_scope_file_is_refreshed_when_category_source_changes() {
        let (root, meta) = write_module("auto_scope", "generic_mod", None, None);
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        fs::create_dir_all(&cfg).expect("cfg dir");
        fs::write(cfg.join("generic_mod.list"), "# auto-classified: generic\n# source: bridged:/old\ncom.example.old\n").expect("old");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("auto");
        assert_eq!(state.origin, "auto");
        let content = fs::read_to_string(cfg.join("generic_mod.list")).expect("cfg");
        assert!(content.contains("# source: default"));
        assert!(!content.contains("com.example.old"));
        assert!(content.contains("*"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn external_symlink_is_rejected() {
        let root = temp_scopes("symlink");
        let dir = root.join("modules").join("generic_mod");
        fs::create_dir_all(&dir).expect("module dir");
        let outside = root.join("outside.list");
        fs::write(&outside, "com.example.outside\n").expect("outside");
        std::os::unix::fs::symlink(&outside, dir.join("scope.list")).expect("symlink");
        let meta = ModuleMeta { id: "generic_mod".into(), name: "Generic".into(), description: String::new(), dir: Some(dir) };
        assert!(external_scope_entries(&meta).is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bare_config_supports_json_and_key_value_and_filters_filenames() {
        let (root, meta) = write_module("bare_config", "generic_mod", None, None);
        let dir = meta.dir.as_ref().expect("module dir");
        fs::write(
            dir.join("config"),
            "com.example.plain\n\
             apps=com.example.a,com.example.b\n\
             key: com.example.c\n\
             {\"com.fake.key\":\"com.example.d\",\"files\":[\"libx.so\",\"config.json\",\"module.list\",\"com.example.e\"]}\n",
        )
        .expect("config");
        let entries = external_scope_entries(&meta).expect("config bridge");
        assert_eq!(
            entries.0,
            vec![
                "com.example.a".to_string(),
                "com.example.b".to_string(),
                "com.example.c".to_string(),
                "com.example.d".to_string(),
                "com.example.e".to_string(),
                "com.example.plain".to_string()
            ]
        );
        assert!(entries.1.ends_with("config"));
        let candidates = external_candidates(&meta);
        assert!(candidates.iter().any(|(p, _)| p == &dir.join("apps.list")));
        assert!(candidates.iter().any(|(p, _)| p == &dir.join("targets.txt")));
        assert!(candidates.iter().any(|(p, _)| p == &dir.join("config")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn keymint_still_ignores_bare_config_and_app_files() {
        let (root, meta) = write_module("keymint_config", "oh_my_keymint", None, None);
        let dir = meta.dir.as_ref().expect("module dir");
        fs::write(dir.join("config"), "apps=com.example.app\n").expect("config");
        fs::write(dir.join("apps.list"), "com.example.other\n").expect("apps");
        let cfg = root.join("config_scopes");
        let rt = root.join("runtime_scopes");
        let state = classify_and_bridge(&meta, &cfg, &rt, false).expect("keymint");
        assert_eq!(state.category, common::scope::ModuleCategory::KeymintSystem);
        let content = fs::read_to_string(cfg.join("oh_my_keymint.list")).expect("cfg");
        assert!(content.contains("system_server"));
        assert!(!content.contains("com.example.app"));
        assert!(!content.contains("com.example.other"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn structured_parser_rejects_file_like_values_but_keeps_uids() {
        assert!(!strict_external_pkg("libx.so"));
        assert!(!strict_external_pkg("config.json"));
        assert!(!strict_external_pkg("module.list"));
        assert!(strict_external_pkg("com.example.app"));
        assert!(strict_external_pkg("com.example.app_2"));
        let entries = parse_external_entries(
            "key=libx.so,com.example.a\njson={\"x\":[\"config.json\",\"com.example.b\"]}\nuid:10456\n",
            false,
        );
        assert_eq!(
            entries,
            vec!["com.example.a".to_string(), "com.example.b".to_string(), "uid:10456".to_string()]
        );
    }

    #[test]
    fn target_suffix_is_stripped_and_uid_1000_maps_to_system_server() {
        assert_eq!(map_entry("system"), "uid:1000");
        let text = "com.example.a!\ncom.example.b?\nuid:1000\n* \n";
        let entries = parse_external_entries(text, true);
        assert_eq!(entries, vec!["com.example.a", "com.example.b", "system_server"]);
    }


    #[test]
    fn property_block_android_package_never_leaks_android_or_system_server() {
        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            }
        }

        let mut rng = SplitMix64(0x5C0B_0008_0000_0005);
        let pool = ["android", "system_server", "com.oplus.engineermode",
                    "com.example.app", "com.android.phone"];
        for _ in 0..300 {
            let block = rng.next_u64() % 2 == 0;
            let n = (rng.next_u64() % 5 + 1) as usize;
            let mut keys: Vec<&str> = Vec::new();
            for _ in 0..n {
                let key = pool[(rng.next_u64() as usize) % pool.len()];
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
            let explicit_android = keys.contains(&"android");
            let explicit_server = keys.contains(&"system_server");
            let mut pairs = String::new();
            for (i, key) in keys.iter().enumerate() {
                if i != 0 { pairs.push_str(", "); }
                pairs.push_str(&format!("\"{}\" = \"u:r:{}_app:s0\"", key, i));
            }
            let pad = if rng.next_u64() % 2 == 0 { " " } else { "\t" };
            let text = format!(
                "# random injector\nblock_android_package{pad}={pad}{}{pad}# inline\n\
                 system_app_contexts{pad}={pad}{{{pairs}}}{pad}\n",
                if block { "true" } else { "false" }
            );
            let contexts = injector_system_app_contexts(&text);
            assert_eq!(injector_blocks_android_package(&text), block);
            if block {
                assert_eq!(contexts.contains(&"android".to_string()), explicit_android,
                           "android leaked without explicit declaration: {text}");
                assert_eq!(contexts.contains(&"system_server".to_string()), explicit_server,
                           "system_server leaked without explicit declaration: {text}");
            }
        }
    }

}


#[cfg(test)]
mod auto_discovery_tests {
    use super::*;

    #[test]
    fn merges_discovered_modules_once_preserving_existing_lines() {
        let (t, added) = merge_discovered_enabled_ids(
            "# header\nmod_a\n",
            &["hma_oss_zygisk".into(), "mod_a".into(), "oh_my_keymint".into(), "zloader_core".into()],
        );
        assert_eq!(added, vec!["hma_oss_zygisk", "oh_my_keymint"]);
        assert!(t.starts_with("# header\nmod_a\n"));
        assert!(t.contains("hma_oss_zygisk\n"));
        assert!(t.contains("oh_my_keymint\n"));
        assert!(!t.contains("zloader_core"));
        let (t2, added2) = merge_discovered_enabled_ids(&t, &["hma_oss_zygisk".into()]);
        assert!(added2.is_empty());
        assert_eq!(t2, t);
    }
}

