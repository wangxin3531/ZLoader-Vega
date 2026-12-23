//! v0.6.2 F1+F2：作用域防呆、孤儿清理与全局卸载自愈。
//!
//! - 启动与配置刷新双时机调用 [`reconcile_module_scopes`]：模块目录被彻底卸载
//!   （不存在或含 `remove`）时删除 `scopes/<id>.{list,scope}` 孤儿文件；仅 `disable`
//!   时保留配置并标记 [`ModuleInstallState::Disabled`]，由调用方折叠置底。
//! - [`sanitize_umount_scope`] 硬保护 `android` / `systemui` / `phone` / `settings`
//!   与 `uid:0`、`uid:1000`，并剔除被已启用 Zygisk 模块显式绑定的目标包名；
//!   [`heal_umount_scope_file`] 在启动/刷新时原子清洗存量脏条目。

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const MODULES_DIR: &str = "/data/adb/modules";

/// 绝对禁止进入全局卸载 (`umount_scope.list`) 的核心系统进程。
pub const PROTECTED_UMOUNT_PACKAGES: &[&str] = &[
    "android",
    "com.android.systemui",
    "com.android.phone",
    "com.android.settings",
    // r4 P0-1：LSPosed 独立管理器与寄生管理器绝不进入全局卸载作用域，
    // 避免 umount 链路误伤其 exemptFd / Companion 通信挂载。
    "org.lsposed.manager",
    "org.matrix.vector.manager",
];

/// v0.6.2-r3 误写入默认 skip.list 的系统进程；升级/启动时只清理这些精确条目，
/// 用户自定义的其他条目原样保留。
pub const LEGACY_R3_MISSEED_SKIP_ENTRIES: &[&str] = &[
    "com.android.systemui",
    "com.android.phone",
    "com.android.settings",
    "com.android.bluetooth",
    "com.android.nfc",
    "com.android.se",
    "com.android.shell",
    "com.android.providers.media.module",
    "uid:1053",
];

/// 绝对禁止进入全局卸载的 UID。
pub const PROTECTED_UMOUNT_UIDS: &[u32] = &[0, 1000];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleInstallState {
    Enabled,
    Disabled,
    Removed,
}

#[derive(Debug, Clone)]
pub struct ModuleScopeRecord {
    pub module_id: String,
    pub state: ModuleInstallState,
    pub packages: BTreeSet<String>,
    pub uids: BTreeSet<u32>,
}

/// 检查模块在给定模块根目录下的真实物理状态（允许单测注入临时根）。
pub fn inspect_module_state_in(modules_root: &Path, module_id: &str) -> ModuleInstallState {
    let mod_dir = modules_root.join(module_id);
    match fs::symlink_metadata(&mod_dir) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {
            if mod_dir.join("remove").exists() {
                ModuleInstallState::Removed
            } else if mod_dir.join("disable").exists() {
                ModuleInstallState::Disabled
            } else {
                ModuleInstallState::Enabled
            }
        }
        _ => ModuleInstallState::Removed,
    }
}

pub fn modules_root_path() -> PathBuf {
    PathBuf::from(
        std::env::var("ZLOADER_MODULES_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| MODULES_DIR.to_string()),
    )
}

pub fn inspect_module_state(module_id: &str) -> ModuleInstallState {
    inspect_module_state_in(&modules_root_path(), module_id)
}

pub fn parse_scope_file(path: &Path) -> io::Result<(BTreeSet<String>, BTreeSet<u32>)> {
    let mut pkgs = BTreeSet::new();
    let mut uids = BTreeSet::new();
    let content = fs::read_to_string(path).unwrap_or_default();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(uid_str) = line.strip_prefix("uid:") {
            if let Ok(uid) = uid_str.trim().parse::<u32>() {
                uids.insert(uid);
            }
        } else if !line.contains('/') && !line.contains("..") {
            pkgs.insert(line.to_string());
        }
    }
    Ok((pkgs, uids))
}

fn sorted_records(records: &mut [ModuleScopeRecord]) {
    records.sort_by(|a, b| {
        let rank = |s: ModuleInstallState| match s {
            ModuleInstallState::Enabled => 0,
            ModuleInstallState::Disabled => 1,
            ModuleInstallState::Removed => 2,
        };
        rank(a.state).cmp(&rank(b.state)).then(a.module_id.cmp(&b.module_id))
    });
}

/// F1：扫描并清理已卸载模块的孤儿 scope 文件；保留 Disabled 配置并置底排序。
/// 同时兼容当前 `scopes/<id>.list` 与规格文件名 `scopes/<id>.scope`。
pub fn reconcile_module_scopes_in(
    scope_dir: &Path,
    modules_root: &Path,
) -> io::Result<Vec<ModuleScopeRecord>> {
    let mut records = Vec::new();
    let rd = match fs::read_dir(scope_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(records),
        Err(e) => return Err(e),
    };
    for entry in rd {
        let entry = entry?;
        let path = entry.path();
        let ext = path.extension().and_then(|s| s.to_str());
        if ext != Some("list") && ext != Some("scope") {
            continue;
        }
        let Some(module_id) = path.file_stem().and_then(|s| s.to_str()).map(str::to_string) else {
            continue;
        };
        let state = inspect_module_state_in(modules_root, &module_id);
        if state == ModuleInstallState::Removed {
            let _ = fs::remove_file(&path);
            log::info!("[scope_guard] cleaned orphan scope for removed module: {module_id}");
            continue;
        }
        let (packages, uids) = parse_scope_file(&path)?;
        records.push(ModuleScopeRecord { module_id, state, packages, uids });
    }
    sorted_records(&mut records);
    Ok(records)
}

pub fn reconcile_module_scopes(scope_dir: &Path) -> io::Result<Vec<ModuleScopeRecord>> {
    reconcile_module_scopes_in(scope_dir, &modules_root_path())
}

#[derive(Debug, Clone, Default)]
pub struct SanitizeReport {
    pub removed_protected: Vec<String>,
    pub removed_conflicts: HashMap<String, Vec<String>>,
}

impl SanitizeReport {
    pub fn changed(&self) -> bool {
        !self.removed_protected.is_empty() || !self.removed_conflicts.is_empty()
    }
}

fn protected_entry(item: &str) -> bool {
    if PROTECTED_UMOUNT_PACKAGES.contains(&item) || item == "system_server" {
        return true;
    }
    if let Some(uid) = item.strip_prefix("uid:").and_then(|v| v.trim().parse::<u32>().ok()) {
        return PROTECTED_UMOUNT_UIDS.contains(&uid);
    }
    false
}

/// F2：清洗 `umount_scope.list`（启动自愈 + WebUI 保存前强制拦截）。
pub fn sanitize_umount_scope(
    raw_packages: &[String],
    active_modules: &[ModuleScopeRecord],
) -> (BTreeSet<String>, SanitizeReport) {
    let mut active_pkg_owners: HashMap<String, Vec<String>> = HashMap::new();
    for m in active_modules.iter().filter(|m| m.state == ModuleInstallState::Enabled) {
        for pkg in &m.packages {
            active_pkg_owners.entry(pkg.clone()).or_default().push(m.module_id.clone());
        }
        for uid in &m.uids {
            active_pkg_owners.entry(format!("uid:{uid}")).or_default().push(m.module_id.clone());
        }
    }
    let mut clean = BTreeSet::new();
    let mut removed_protected = Vec::new();
    let mut removed_conflicts: HashMap<String, Vec<String>> = HashMap::new();
    for item in raw_packages {
        let pkg = item.trim();
        if pkg.is_empty() || pkg.starts_with('#') {
            continue;
        }
        if protected_entry(pkg) {
            if !removed_protected.iter().any(|x| x == pkg) {
                removed_protected.push(pkg.to_string());
            }
            continue;
        }
        if let Some(owners) = active_pkg_owners.get(pkg) {
            removed_conflicts.insert(pkg.to_string(), owners.clone());
            continue;
        }
        clean.insert(pkg.to_string());
    }
    let report = SanitizeReport {
        removed_protected,
        removed_conflicts,
    };
    (clean, report)
}

/// 将清洗结果原子写回指定文件；无变化时不写盘。
pub fn heal_umount_scope_file(path: &Path, active_modules: &[ModuleScopeRecord]) -> io::Result<SanitizeReport> {
    let content = match fs::read_to_string(path) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(SanitizeReport::default()),
        Err(e) => return Err(e),
    };
    let raw: Vec<String> = content.lines().map(str::to_string).collect();
    let (clean, report) = sanitize_umount_scope(&raw, active_modules);
    if report.changed() {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("list.tmp");
        let mut out = clean.into_iter().collect::<Vec<_>>().join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        fs::write(&tmp, out)?;
        fs::rename(&tmp, path)?;
        log::warn!(
            "[scope_guard] auto-healed umount_scope.list: removed_protected={:?}, removed_conflicts={:?}",
            report.removed_protected, report.removed_conflicts
        );
    }
    Ok(report)
}

fn atomic_write_text(path: &Path, body: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, body)?;
    fs::rename(&tmp, path)
}

/// v0.6.2-r4 P0-1：剔除 `skip.list` 里 r3 误写入的系统进程，保留注释与用户自定义条目。
/// 仅在内容实际变化时原子重写；返回被移除的条目。
pub fn heal_skip_list_file(path: &Path) -> io::Result<Vec<String>> {
    let content = match fs::read_to_string(path) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = String::with_capacity(content.len());
    let mut removed = Vec::new();
    let mut changed = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && LEGACY_R3_MISSEED_SKIP_ENTRIES.contains(&trimmed)
        {
            if !removed.iter().any(|x| x == trimmed) {
                removed.push(trimmed.to_string());
            }
            changed = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if changed {
        atomic_write_text(path, &out)?;
        log::warn!(
            "[scope_guard] auto-healed skip.list: removed legacy r3 entries={:?}",
            removed
        );
    }
    Ok(removed)
}

/// v0.6.2-r4 P0-2：按物理安装态清理 `enabled_modules.list` 中已卸载（Removed）模块；
/// 注释、顺序、Enabled 与 Disabled 条目原样保留（Disabled 的 scope 配置由 F1 保留并归入停用区）。
pub fn reconcile_enabled_modules_file_in(
    path: &Path,
    modules_root: &Path,
) -> io::Result<Vec<String>> {
    let content = match fs::read_to_string(path) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = String::with_capacity(content.len());
    let mut removed = Vec::new();
    let mut changed = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && inspect_module_state_in(modules_root, trimmed) == ModuleInstallState::Removed
        {
            if !removed.iter().any(|x| x == trimmed) {
                removed.push(trimmed.to_string());
            }
            changed = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if changed {
        atomic_write_text(path, &out)?;
        log::warn!(
            "[scope_guard] auto-healed enabled_modules.list: removed uninstalled modules={:?}",
            removed
        );
    }
    Ok(removed)
}

pub fn reconcile_enabled_modules_file(path: &Path) -> io::Result<Vec<String>> {
    reconcile_enabled_modules_file_in(path, &modules_root_path())
}

/// 启动/刷新时执行 F1 + F2 + r4 存量名单自愈；失败只告警，不阻断守护启动。
pub fn reconcile_and_heal(state_dir: &str) -> SanitizeReport {
    let root = Path::new(state_dir);
    let scopes_dir = root.join("scopes");
    let records = reconcile_module_scopes(&scopes_dir).unwrap_or_default();
    let skip_removed = heal_skip_list_file(&root.join("skip.list")).unwrap_or_default();
    let modules_removed = reconcile_enabled_modules_file(&root.join("enabled_modules.list"))
        .unwrap_or_default();
    let report = heal_umount_scope_file(&root.join("umount_scope.list"), &records)
        .unwrap_or_default();
    if !skip_removed.is_empty() || !modules_removed.is_empty() || report.changed() {
        // r4 P0-1/P0-2：配置已自愈，立即重建 sealed 共享策略页并原子换 fd，
        // 避免派生进程仍命中旧 skip.list / 旧作用域页。
        crate::monitor::refresh_global_policy();
    }
    report
}

/// 供 WebUI 写入前校验的纯函数；返回 Some(i18n_key) 表示必须拦截。
pub fn umount_block_reason(entries: &[String], active_modules: &[ModuleScopeRecord]) -> Option<String> {
    let (_, report) = sanitize_umount_scope(entries, active_modules);
    if !report.removed_protected.is_empty() {
        Some(format!("umount.prohibited:{}", report.removed_protected.join(",")))
    } else if !report.removed_conflicts.is_empty() {
        let mut pairs: Vec<String> = report.removed_conflicts.iter()
            .map(|(pkg, mods)| format!("{pkg}<-{}", mods.join("+")))
            .collect();
        pairs.sort();
        Some(format!("umount.conflict:{}", pairs.join(",")))
    } else {
        None
    }
}

#[cfg(test)]
pub fn protected_pkg_set() -> std::collections::HashSet<&'static str> {
    PROTECTED_UMOUNT_PACKAGES.iter().copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zl_scope_guard_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn f1_removes_removed_and_keeps_disabled_sorted_last() {
        let root = tmp("f1");
        let mods = root.join("modules");
        let scopes = root.join("scopes");
        fs::create_dir_all(mods.join("enabled_mod")).unwrap();
        fs::create_dir_all(mods.join("disabled_mod")).unwrap();
        fs::write(mods.join("disabled_mod/disable"), b"").unwrap();
        fs::create_dir_all(&scopes).unwrap();
        fs::write(scopes.join("enabled_mod.list"), "com.a\nuid:10100\n").unwrap();
        fs::write(scopes.join("disabled_mod.list"), "com.b\n").unwrap();
        fs::write(scopes.join("gone_mod.list"), "com.c\n").unwrap();
        fs::write(scopes.join("remove_mod.scope"), "com.d\n").unwrap();
        fs::create_dir_all(mods.join("remove_mod")).unwrap();
        fs::write(mods.join("remove_mod/remove"), b"").unwrap();

        let rec = reconcile_module_scopes_in(&scopes, &mods).unwrap();
        assert_eq!(rec.len(), 2);
        assert_eq!(rec[0].module_id, "enabled_mod");
        assert_eq!(rec[0].state, ModuleInstallState::Enabled);
        assert!(rec[0].packages.contains("com.a"));
        assert!(rec[0].uids.contains(&10100));
        assert_eq!(rec[1].module_id, "disabled_mod");
        assert_eq!(rec[1].state, ModuleInstallState::Disabled);
        assert!(!scopes.join("gone_mod.list").exists());
        assert!(!scopes.join("remove_mod.scope").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn f2_sanitize_blocks_protected_uid0_and_active_conflicts() {
        let active = vec![ModuleScopeRecord {
            module_id: "zmod".into(), state: ModuleInstallState::Enabled,
            packages: ["com.bound"].into_iter().map(String::from).collect(),
            uids: BTreeSet::new(),
        }, ModuleScopeRecord {
            module_id: "off_mod".into(), state: ModuleInstallState::Disabled,
            packages: ["com.disabled_bound"].into_iter().map(String::from).collect(),
            uids: BTreeSet::new(),
        }];
        let raw: Vec<String> = ["android", "com.android.systemui", "uid:1000", "uid:0", "com.bound", "com.disabled_bound", "com.ok"]
            .into_iter().map(String::from).collect();
        let (clean, report) = sanitize_umount_scope(&raw, &active);
        assert_eq!(clean.into_iter().collect::<Vec<_>>(), vec!["com.disabled_bound".to_string(), "com.ok".to_string()]);
        assert_eq!(report.removed_protected.len(), 4);
        assert_eq!(report.removed_conflicts.get("com.bound").unwrap(), &vec!["zmod".to_string()]);
        assert!(report.removed_conflicts.get("com.disabled_bound").is_none());
        assert!(umount_block_reason(&["android".into()], &active).unwrap().starts_with("umount.prohibited:"));
        assert!(umount_block_reason(&["com.bound".into()], &active).unwrap().starts_with("umount.conflict:"));
        assert!(umount_block_reason(&["com.ok".into()], &active).is_none());
    }

    #[test]
    fn f2_sanitize_blocks_active_module_uid_conflicts_except_protected_and_disabled() {
        let active = vec![ModuleScopeRecord {
            module_id: "uid_mod".into(), state: ModuleInstallState::Enabled,
            packages: BTreeSet::new(),
            uids: [10123u32, 10456].into_iter().collect(),
        }, ModuleScopeRecord {
            module_id: "off_mod".into(), state: ModuleInstallState::Disabled,
            packages: BTreeSet::new(),
            uids: [10789].into_iter().collect(),
        }];
        let raw: Vec<String> = ["uid:10123", "uid:10456", "uid:10789", "uid:1000", "uid:0", "uid:10999"]
            .into_iter().map(String::from).collect();
        let (clean, report) = sanitize_umount_scope(&raw, &active);
        assert_eq!(clean.into_iter().collect::<Vec<_>>(), vec!["uid:10789".to_string(), "uid:10999".to_string()]);
        assert_eq!(report.removed_conflicts.get("uid:10123").unwrap(), &vec!["uid_mod".to_string()]);
        assert_eq!(report.removed_conflicts.get("uid:10456").unwrap(), &vec!["uid_mod".to_string()]);
        assert!(report.removed_conflicts.get("uid:10789").is_none());
        assert_eq!(report.removed_protected.len(), 2);
        assert!(umount_block_reason(&["uid:10123".into()], &active).unwrap().contains("uid:10123<-uid_mod"));
    }

    #[test]
    fn r4_heal_skip_list_removes_only_legacy_r3_entries_and_keeps_custom() {
        let d = tmp("r4skip");
        let p = d.join("skip.list");
        fs::write(&p, "# custom header\ncom.user.custom\ncom.android.shell\ncom.android.systemui\nuid:1053\ncom.android.chrome:sandboxed_process\n\n# tail\n").unwrap();
        let removed = heal_skip_list_file(&p).unwrap();
        assert_eq!(removed, vec![
            "com.android.shell".to_string(),
            "com.android.systemui".to_string(),
            "uid:1053".to_string(),
        ]);
        let healed = fs::read_to_string(&p).unwrap();
        assert!(healed.contains("# custom header"));
        assert!(healed.contains("com.user.custom"));
        assert!(healed.contains("com.android.chrome:sandboxed_process"));
        assert!(healed.contains("# tail"));
        assert!(!healed.contains("com.android.shell"));
        assert!(!healed.contains("com.android.systemui"));
        assert!(!healed.contains("uid:1053"));
        assert!(heal_skip_list_file(&p).unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn r4_reconcile_enabled_modules_removes_only_removed_modules() {
        let root = tmp("r4enabled");
        let mods = root.join("modules");
        fs::create_dir_all(mods.join("live_mod")).unwrap();
        fs::create_dir_all(mods.join("off_mod")).unwrap();
        fs::write(mods.join("off_mod/disable"), b"").unwrap();
        fs::create_dir_all(mods.join("gone_mod")).unwrap();
        fs::write(mods.join("gone_mod/remove"), b"").unwrap();
        let list = root.join("enabled_modules.list");
        fs::write(&list, "# keep comment\nlive_mod\noff_mod\ngone_mod\ngone_mod\nmissing_mod\n").unwrap();
        let removed = reconcile_enabled_modules_file_in(&list, &mods).unwrap();
        assert_eq!(removed, vec!["gone_mod".to_string(), "missing_mod".to_string()]);
        let out = fs::read_to_string(&list).unwrap();
        assert!(out.contains("# keep comment"));
        assert!(out.contains("live_mod"));
        assert!(out.contains("off_mod"), "Disabled 条目保留，由 UI 归入停用区");
        assert!(!out.contains("gone_mod"));
        assert!(!out.contains("missing_mod"));
        assert!(reconcile_enabled_modules_file_in(&list, &mods).unwrap().is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r4_lsposed_managers_are_protected_from_umount_scope() {
        let active: Vec<ModuleScopeRecord> = Vec::new();
        let raw: Vec<String> = ["org.lsposed.manager", "org.matrix.vector.manager", "com.example.app"]
            .into_iter().map(String::from).collect();
        let (clean, report) = sanitize_umount_scope(&raw, &active);
        assert_eq!(clean.into_iter().collect::<Vec<_>>(), vec!["com.example.app".to_string()]);
        assert_eq!(report.removed_protected, vec![
            "org.lsposed.manager".to_string(),
            "org.matrix.vector.manager".to_string(),
        ]);
        assert!(protected_pkg_set().contains("org.lsposed.manager"));
    }

    #[test]
    fn f2_heal_rewrites_atomically_only_when_needed() {
        let d = tmp("heal");
        let p = d.join("umount_scope.list");
        fs::write(&p, "com.bound\nandroid\ncom.ok\n").unwrap();
        let active = vec![ModuleScopeRecord {
            module_id: "zmod".into(), state: ModuleInstallState::Enabled,
            packages: ["com.bound".into()].into_iter().collect(), uids: BTreeSet::new(),
        }];
        let rep = heal_umount_scope_file(&p, &active).unwrap();
        assert!(rep.changed());
        assert_eq!(fs::read_to_string(&p).unwrap(), "com.ok\n");
        let rep2 = heal_umount_scope_file(&p, &active).unwrap();
        assert!(!rep2.changed());
        let _ = fs::remove_dir_all(&d);
    }
}
