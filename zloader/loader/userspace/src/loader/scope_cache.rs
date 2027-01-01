
/// 独立作用域运行时目录：`/data/adb/zloader-vector/scopes/<module_id>.list`。
/// 跟随 `ZLOADER_VARDIR`，临时 Root / 独立目录下也能找到同一份作用域。
pub(crate) fn module_scopes_dir() -> PathBuf {
    PathBuf::from(format!("{}/scopes", crate::monitor::state_dir()))
}

fn enabled_modules_candidates() -> [PathBuf; 3] {
    [
        PathBuf::from(format!("{}/enabled_modules.list", crate::monitor::state_dir())),
        PathBuf::from("/dev/.zloader/lsposed/enabled_modules.list"),
        PathBuf::from("/debug_ramdisk/zloader-lsposed/enabled_modules.list"),
    ]
}

/// 返回清单文本与真正读到的路径；缓存用路径做 stat 指纹，避免每次重读。
fn read_enabled_modules_with_path() -> (String, Option<PathBuf>) {
    for path in enabled_modules_candidates() {
        if let Ok(text) = std::fs::read_to_string(&path) {
            return (text, Some(path));
        }
    }
    (String::new(), None)
}

fn pick_enabled_modules_path() -> Option<PathBuf> {
    enabled_modules_candidates()
        .into_iter()
        .find(|path| path.is_file())
}

/// 单个模块作用域文件的解析结果。解析规则与旧 `filter_modules_for_process`
/// 完全一致，缓存只是把“读文件 + 逐行解析”搬到文件变化时做一次。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ScopeRule {
    Wildcard,
    None,
    SystemOnly,
    Match {
        include_server: bool,
        packages: HashSet<String>,
        uids: HashSet<u32>,
    },
}

impl ScopeRule {
    fn matches(&self, pkg: &str, uid: u32, is_server: bool) -> bool {
        match self {
            Self::Wildcard => true,
            Self::None => false,
            Self::SystemOnly => is_server,
            Self::Match { include_server, packages, uids } => {
                (*include_server && is_server) || packages.contains(pkg) || uids.contains(&uid)
            }
        }
    }
}

fn parse_scope_rule(text: &str) -> ScopeRule {
    let mut has_rule = false;
    let mut wildcard = false;
    let mut none = false;
    let mut system_only = false;
    let mut packages = HashSet::new();
    let mut uids = HashSet::new();

    for raw in text.lines() {
        let token = raw.trim();
        if token.is_empty() || token.starts_with('#') {
            continue;
        }
        has_rule = true;
        match token {
            "*" => wildcard = true,
            "@none" => none = true,
            "system_server" | "uid:1000" => system_only = true,
            _ => {
                if scope_pkg_is_valid(token) {
                    packages.insert(token.to_string());
                }
                if let Some(uid) = scope_uid_value(token) {
                    uids.insert(uid);
                }
            }
        }
    }

    if none {
        ScopeRule::None
    } else if wildcard || !has_rule {
        ScopeRule::Wildcard
    } else if packages.is_empty() && uids.is_empty() {
        if system_only { ScopeRule::SystemOnly } else { ScopeRule::None }
    } else {
        ScopeRule::Match {
            include_server: system_only,
            packages,
            uids,
        }
    }
}

#[derive(Clone, Debug)]
struct CachedModuleLine {
    raw: String,
    rule: ScopeRule,
}

/// v0.4.9：已解析模块作用域缓存。
///
/// 指纹由 enabled_modules.list 的 stat、scopes 目录 mtime，以及每个已加载
/// `<module>.list` 的 stat 组成。热路径每次只 stat 少量文件，不读文件、不重复
/// 解析字符串；任一文件增删改、模块开关或作用域变更都会使缓存失效。
#[derive(Default, Debug)]
pub(crate) struct ModuleScopesCache {
    enabled_path: Option<PathBuf>,
    enabled_stamp: Option<FileStamp>,
    scopes_dir: PathBuf,
    scopes_dir_stamp: Option<FileStamp>,
    file_stamps: Vec<(PathBuf, Option<FileStamp>)>,
    lines: Vec<CachedModuleLine>,
}

/// v0.4.9：已解析模块作用域全局缓存。
static MODULE_SCOPES_CACHE: OnceLock<RwLock<ModuleScopesCache>> = OnceLock::new();

impl ModuleScopesCache {
    fn is_valid_for(&self, picked_enabled: Option<&Path>) -> bool {
        if picked_enabled != self.enabled_path.as_deref() {
            return false;
        }
        let enabled_ok = match (&self.enabled_path, &self.enabled_stamp) {
            (Some(path), Some(stamp)) => file_stamp(path).as_ref() == Some(stamp),
            (None, None) => true,
            _ => false,
        };
        if !enabled_ok {
            return false;
        }
        if file_stamp(&self.scopes_dir) != self.scopes_dir_stamp {
            return false;
        }
        self.file_stamps
            .iter()
            .all(|(path, stamp)| file_stamp(path) == *stamp)
    }

    fn is_valid_for_current_files(&self) -> bool {
        self.is_valid_for(pick_enabled_modules_path().as_deref())
    }

    fn filter(&self, pkg: &str, uid: u32, is_server: bool) -> String {
        let mut out = String::new();
        for line in &self.lines {
            if line.rule.matches(pkg, uid, is_server) {
                out.push_str(&line.raw);
                out.push('\n');
            }
        }
        out
    }

    /// v0.6.0-R2：该包名是否被**任意**模块的包名作用域显式点名。
    ///
    /// 只认 `ScopeRule::Match.packages`；`uid:1000` / `*` / `system_server`
    /// 这类宽泛条目一律不算 —— 共享 uid=1000 的系统服务不能靠宽泛 uid 条目
    /// 把自己拉进注入重路径。
    #[cfg(any(target_arch = "aarch64", test))]
    fn explicit_pkg(&self, pkg: &str) -> bool {
        if pkg.is_empty() {
            return false;
        }
        self.lines.iter().any(|line| match &line.rule {
            ScopeRule::Match { packages, .. } => packages.contains(pkg),
            _ => false,
        })
    }
}

/// v0.6.0-R2：缓存读写收口。命中缓存直接闭包取值；失效时重建一次再取值。
fn cached<R>(f: impl FnOnce(&ModuleScopesCache) -> R) -> R {
    let valid = {
        let guard = MODULE_SCOPES_CACHE
            .get_or_init(|| RwLock::new(ModuleScopesCache::default()))
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.is_valid_for_current_files()
    };
    if valid {
        let guard = MODULE_SCOPES_CACHE
            .get()
            .expect("initialized above")
            .read()
            .unwrap_or_else(|e| e.into_inner());
        return f(&guard);
    }

    let (enabled_text, enabled_path) = read_enabled_modules_with_path();
    let built = build_module_scopes_cache(&enabled_text, enabled_path, &module_scopes_dir());
    let out = f(&built);
    *MODULE_SCOPES_CACHE
        .get()
        .expect("initialized above")
        .write()
        .unwrap_or_else(|e| e.into_inner()) = built;
    out
}

fn build_module_scopes_cache(
    enabled_text: &str,
    enabled_path: Option<PathBuf>,
    scopes_dir: &Path,
) -> ModuleScopesCache {
    let mut cache = ModuleScopesCache {
        enabled_path: enabled_path.clone(),
        enabled_stamp: enabled_path.as_deref().and_then(file_stamp),
        scopes_dir: scopes_dir.to_path_buf(),
        scopes_dir_stamp: file_stamp(scopes_dir),
        ..Default::default()
    };

    for line in enabled_text.lines() {
        let module_id = line.trim();
        let always_keep = module_id.is_empty()
            || module_id.starts_with('#')
            || !module_id_is_safe(module_id);
        if always_keep {
            cache.lines.push(CachedModuleLine {
                raw: line.to_string(),
                rule: ScopeRule::Wildcard,
            });
            continue;
        }

        let path = scopes_dir.join(format!("{module_id}.list"));
        let stamp = file_stamp(&path);
        let rule = std::fs::read_to_string(&path)
            .map(|text| parse_scope_rule(&text))
            .unwrap_or(ScopeRule::Wildcard);
        cache.file_stamps.push((path, stamp));
        cache.lines.push(CachedModuleLine { raw: line.to_string(), rule });
    }
    cache
}

/// 生产热路径：模块作用域缓存。首次或文件变化时重建，其余时间纯内存过滤。
pub(crate) fn filter_modules_for_process_cached(pkg: &str, uid: u32, is_server: bool) -> String {
    let output = cached(|cache| cache.filter(pkg, uid, is_server));
    crate::quarantine::filter_enabled_modules(&output, uid)
}

/// v0.6.0-R2（Bug 2）：包名是否被显式点名（不看 uid 通配）。
#[cfg(any(target_arch = "aarch64", test))]
pub(crate) fn pkg_explicitly_scoped(pkg: &str) -> bool {
    cached(|cache| cache.explicit_pkg(pkg))
}

fn module_id_is_safe(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && !id.contains('/')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

fn scope_pkg_is_valid(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.len() > 255 {
        return false;
    }
    pkg.split('.').all(|seg| {
        !seg.is_empty()
            && seg.len() <= 128
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

fn scope_uid_value(token: &str) -> Option<u32> {
    token
        .strip_prefix("uid:")
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|uid| *uid > 0)
}

/// 按模块的 `scopes/<module_id>.list` 过滤已启用模块清单。
///
/// 语义（v0.3.0 任务书）：
///   * 作用域文件缺失，或含 `*` → 跟全局，保留该模块；
///   * 含 `@none` → 不注入任何进程，剔除；
///   * 仅 `system_server` / `uid:1000` → 只给 `is_server`；
///   * 具体包名 / `uid:XXXX` → 只给命中的 `pkg` / `uid`；
///   * `system_server` / `uid:1000` 与具体包名 / UID 混写 → `is_server` 与
///     命中包名/UID 的并集（不得把 `system_server`/`1000` 塞进包名/UID 集合）；
///   * 注释、空行、原清单顺序与换行原样保留；不合法模块 ID 不读作用域文件。
#[cfg(test)]
pub(crate) fn filter_modules_for_process(
    enabled_modules: &str,
    scopes_dir: &Path,
    pkg: &str,
    uid: u32,
    is_server: bool,
) -> String {
    let mut out = String::new();
    for line in enabled_modules.lines() {
        let module_id = line.trim();
        let keep = if module_id.is_empty() || module_id.starts_with('#') {
            true
        } else if !module_id_is_safe(module_id) {
            true
        } else {
            let path = scopes_dir.join(format!("{module_id}.list"));
            match std::fs::read_to_string(&path) {
                Err(_) => true,
                Ok(text) => parse_scope_rule(&text).matches(pkg, uid, is_server),
            }
        };
        if keep {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn non_comment_lines(text: &str) -> usize {
    text.lines()
        .filter(|line| {
            let t = line.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .count()
}

/// 把作用域过滤后的清单转成去重模块 ID 列表，供隔离/启动 ANR 记录使用。
fn module_ids_from_text(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let module = line.trim();
        if module.is_empty() || module.starts_with('#')
            || !module.bytes().any(|b| b.is_ascii_alphanumeric()) {
            continue;
        }
        if !out.iter().any(|old| old == module) {
            out.push(module.to_string());
        }
    }
    out
}

/// 把实际下发的模块清单压成日志摘要，避免 `mods_count` 只有数字时无法定位
/// 具体是哪个第三方模块进了目标进程。最多展示 4 个 ID，其余用 `+N` 省略。
fn module_ids_summary(text: &str) -> String {
    let ids: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    if ids.is_empty() {
        return "[]".to_string();
    }
    let shown = ids.iter().take(4).copied().collect::<Vec<_>>().join(",");
    if ids.len() > 4 {
        format!("[{shown},+{}]", ids.len() - 4)
    } else {
        format!("[{shown}]")
    }
}

/// uprobe 路径用 uid 反查包名，给作用域过滤使用；反查不到时用 `uid<数字>` 占位，
/// 这样 `uid:XXXX` 规则仍能命中，而具体包名规则自然不命中。
fn boot_cfg_pkg(uid: u32, is_server: bool) -> String {
    if is_server {
        return "system_server".to_string();
    }
    package_of_uid(uid)
        .map(|(pkg, _, _)| pkg)
        .unwrap_or_else(|| format!("uid{uid}"))
}



const BOOT_CFG_SIZE: usize = 72 + 4096;
const _: () = assert!(BOOT_CFG_SIZE == 72 + 4096);
const BOOT_CFG_MAGIC: u32 = 0x5A4C_4232;
const BOOT_CFG_VERSION: u32 = 2;
const BOOT_CFG_OFF_MAGIC: usize = 0;
const BOOT_CFG_OFF_VERSION: usize = 4;
const BOOT_CFG_OFF_RETURN_ADDR: usize = 8;
const BOOT_CFG_OFF_SELF_HANDLE: usize = 16;
const BOOT_CFG_OFF_DLCLOSE_ADDR: usize = 24;
const BOOT_CFG_OFF_SELF_BASE: usize = 32;
const BOOT_CFG_OFF_SELF_LEN: usize = 40;
const BOOT_CFG_OFF_MUNMAP_ADDR: usize = 48;
const BOOT_CFG_OFF_COMPANION_FD: usize = 56;
const BOOT_CFG_OFF_WANT_LSPOSED: usize = 60;
const BOOT_CFG_OFF_MODS_SET: usize = 64;
const BOOT_CFG_OFF_MODS_LEN: usize = 68;
const BOOT_CFG_OFF_MODS_BUF: usize = 72;
