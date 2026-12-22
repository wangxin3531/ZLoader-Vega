//! Zygisk Next Native `zn_modules.txt` 清单解析（v0.3.2）
//!
//! 这里只解析公开清单语法，不执行任何模块代码：
//!   name=<basename> <library> [companion]
//!   path=<absolute-exec-path> <library> [companion]
//!
//! 清单由 root 侧的 zloader 读取；目标进程只读 zloader 生成的
//! `/dev/zloader-lsposed/zn_modules.list`（tab 分隔的暂存表），
//! 不直接访问 `/data/adb/modules`，避免目标 SELinux 域读不到。

use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZnSelector {
    /// 可执行文件 basename，精确匹配。
    Name(String),
    /// 完整可执行路径，精确匹配（去掉 ` (deleted)` 后缀后比较）。
    Path(String),
}

impl ZnSelector {
    /// 仅按可执行路径/文件名匹配（monitor NativeExec 二次校验与历史调用）。
    pub fn matches_exe(&self, exe: &str) -> bool {
        let exe = exe.trim_end_matches(" (deleted)");
        match self {
            Self::Name(name) => Path::new(exe)
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|base| base == name),
            Self::Path(path) => exe == path,
        }
    }

    /// 完整目标匹配：exe basename、进程 comm、/proc/self/cmdline[0]（Zygote
    /// app 进程的真实包名/进程名），以及 SpecializeArgs 传入的进程名。
    /// `name=com.example` 同时覆盖 `com.example:remote` 子进程；冒号不参与
    /// 前缀匹配，避免 `com.ex` 误命中 `com.example`。
    pub fn matches_process(
        &self,
        exe: &str,
        comm: &str,
        cmdline0: &str,
        extra_name: Option<&str>,
    ) -> bool {
        let exe = exe.trim_end_matches(" (deleted)");
        match self {
            Self::Name(name) => {
                if name.is_empty() {
                    return false;
                }
                let exe_base = Path::new(exe)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                let cmdline0 = cmdline0.trim();
                let extra = extra_name.unwrap_or("").trim();
                [exe_base, comm.trim(), cmdline0, extra].iter().any(|cand| {
                    !cand.is_empty()
                        && (*cand == name
                            || cand
                                .strip_prefix(name.as_str())
                                .is_some_and(|rest| rest.starts_with(':')))
                })
            }
            Self::Path(path) => exe == path,
        }
    }

    pub fn as_selector(&self) -> (&'static str, &str) {
        match self {
            Self::Name(v) => ("name", v),
            Self::Path(v) => ("path", v),
        }
    }
}


/// v1.0 ZN 模块子分类标签（与 WebUI/`--webui-json` 的 category 字段一一对应）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZnCategory {
    Tee,
    Hma,
    FuseHide,
    Core,
    App,
}

impl ZnCategory {
    /// JSON/排序用稳定小写标识。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tee => "tee",
            Self::Hma => "hma",
            Self::FuseHide => "fusehide",
            Self::Core => "core",
            Self::App => "app",
        }
    }

    /// WebUI 展示标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::Tee => "TEE",
            Self::Hma => "HMA",
            Self::FuseHide => "FuseHide",
            Self::Core => "Core",
            Self::App => "App",
        }
    }

    /// 从标签/小写标识解析，未知值返回 None。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tee" => Some(Self::Tee),
            "hma" => Some(Self::Hma),
            "fusehide" | "fuse_hide" | "fuse-hide" => Some(Self::FuseHide),
            "core" => Some(Self::Core),
            "app" => Some(Self::App),
            _ => None,
        }
    }

    pub const ALL: [ZnCategory; 5] = [Self::Tee, Self::Hma, Self::FuseHide, Self::Core, Self::App];
}

/// 纯分类：任意模块 id/name 恒落在 TEE/HMA/FuseHide/Core/App 五类之一。
pub fn classify_zn_module(module_id: &str, name: &str) -> ZnCategory {
    let s = format!("{module_id} {name}").to_ascii_lowercase();
    let has = |keys: &[&str]| keys.iter().any(|k| s.contains(k));
    if has(&["keymint", "tricky", "keybox", "keystore", "attest", "tee", "playintegrity"]) {
        ZnCategory::Tee
    } else if has(&["hma", "applist", "hide_my_applist", "app_list"]) {
        ZnCategory::Hma
    } else if has(&["fusehide", "fuse_hide", "fuse-hide", "mediaprovider", "media_provider", "media module", "storage_mount", "storage hide"]) {
        ZnCategory::FuseHide
    } else if has(&["zloader", "lsposed", "vector_zd", "vector-zd", "zygisk", "zygisksu", "rezygisk"]) {
        ZnCategory::Core
    } else {
        ZnCategory::App
    }
}

/// 单个 ZN 模块的多作用域声明聚合：同一 module_id 的多条 `zn_modules.txt`
/// 条目合并为去重有序的作用域列表，并附带分类标签。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZnModuleDecl {
    pub module_id: String,
    pub category: ZnCategory,
    pub scopes: Vec<String>,
    pub entries: Vec<ZnEntry>,
}

pub fn module_declarations(entries: &[ZnEntry]) -> Vec<ZnModuleDecl> {
    let mut out: Vec<ZnModuleDecl> = Vec::new();
    for e in entries {
        let (kind, sel) = e.selector.as_selector();
        let scope = format!("{kind}={sel}");
        if let Some(d) = out.iter_mut().find(|d| d.module_id == e.module_id) {
            if !d.scopes.iter().any(|s| s == &scope) {
                d.scopes.push(scope);
            }
            d.entries.push(e.clone());
        } else {
            out.push(ZnModuleDecl {
                module_id: e.module_id.clone(),
                category: classify_zn_module(&e.module_id, &e.module_id),
                scopes: vec![scope],
                entries: vec![e.clone()],
            });
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZnEntry {
    pub module_id: String,
    pub selector: ZnSelector,
    pub library: PathBuf,
    pub companion: bool,
    /// ELF class：1=ELF32，2=ELF64。加载时再按目标进程位宽核验。
    pub elf_class: u8,
}

impl fmt::Display for ZnEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, sel) = self.selector.as_selector();
        write!(f, "{kind}={sel} {} {}", self.library.display(), if self.companion { "companion" } else { "" })
    }
}

#[derive(Clone, Debug, Default)]
pub struct ZnScan {
    pub entries: Vec<ZnEntry>,
    pub modules: usize,
    pub errors: Vec<String>,
}

#[inline]
fn valid_module_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 63
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn safe_basename(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s.contains('/')
        && !s.contains('\0')
        && s != "."
        && s != ".."
}

fn absolute_without_traversal(p: &str) -> bool {
    if p.is_empty() || p.contains('\0') || !p.starts_with('/') {
        return false;
    }
    let path = Path::new(p);
    path.is_absolute()
        && path.components().all(|c| {
            !matches!(c, Component::ParentDir | Component::Prefix(_))
        })
}

/// 展开 `$moduleId` / `${moduleId}`。仅展开这两个变量，不执行 shell。
fn expand_library(module_id: &str, module_dir: &Path, raw: &str) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    // `$moduleId` 位于路径开头时表示“本模块目录”，这是 ZN 清单最常用的写法；
    // 出现在中间/末尾时才按字面 module_id 展开。两种都支持，避免产生
    // `/data/adb/modules/demo/demo/lib.so` 这种双前缀。
    let mut s = if let Some(rest) = raw.strip_prefix("${moduleId}") {
        module_dir.join(rest.trim_start_matches('/')).to_string_lossy().into_owned()
    } else if let Some(rest) = raw.strip_prefix("$moduleId") {
        module_dir.join(rest.trim_start_matches('/')).to_string_lossy().into_owned()
    } else {
        raw.replace("${moduleId}", module_id).replace("$moduleId", module_id)
    };
    if s.contains('$') {
        // 未知变量一律拒绝，避免把字面量当成绝对路径。
        return None;
    }
    if s.contains("..") {
        return None;
    }
    if !s.starts_with('/') {
        s = module_dir.join(s).to_string_lossy().into_owned();
    }
    let p = PathBuf::from(s);
    if !p.is_absolute()
        || p.components().any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
    {
        return None;
    }
    Some(p)
}

/// 解析一段清单文本。`module_dir` 用于相对库路径；不读文件系统（便于单测）。
pub fn parse_text(module_id: &str, module_dir: &Path, text: &str) -> (Vec<ZnEntry>, Vec<String>) {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    if !valid_module_id(module_id) {
        errors.push(format!("非法 module_id: {module_id:?}"));
        return (out, errors);
    }

    for (lineno, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 || parts.len() > 3 {
            errors.push(format!("{}:{}: 字段数必须为 2 或 3", module_id, lineno + 1));
            continue;
        }
        let selector = if let Some(v) = parts[0].strip_prefix("name=") {
            if !safe_basename(v) {
                errors.push(format!("{}:{}: name 非法: {v:?}", module_id, lineno + 1));
                continue;
            }
            ZnSelector::Name(v.to_string())
        } else if let Some(v) = parts[0].strip_prefix("path=") {
            if !absolute_without_traversal(v) {
                errors.push(format!("{}:{}: path 必须是绝对路径且无 ..: {v:?}", module_id, lineno + 1));
                continue;
            }
            ZnSelector::Path(v.to_string())
        } else {
            errors.push(format!("{}:{}: 只支持 name=/path=", module_id, lineno + 1));
            continue;
        };

        let (library_raw, companion) = match parts.len() {
            2 => (parts[1], false),
            3 => match (parts[1] == "companion", parts[2] == "companion") {
                (true, false) => (parts[2], true),
                (false, true) => (parts[1], true),
                _ => {
                    errors.push(format!(
                        "{}:{}: 三字段必须包含且仅包含一个 companion，实际 {:?}",
                        module_id,
                        lineno + 1,
                        parts
                    ));
                    continue;
                }
            },
            _ => unreachable!(),
        };
        let Some(library) = expand_library(module_id, module_dir, library_raw) else {
            errors.push(format!("{}:{}: library 非法: {:?}", module_id, lineno + 1, library_raw));
            continue;
        };
        out.push(ZnEntry {
            module_id: module_id.to_string(),
            selector,
            library,
            companion,
            elf_class: 0,
        });
    }
    (out, errors)
}

fn validate_elf(path: &Path) -> Result<u8, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{}: metadata: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: 不是普通文件", path.display()));
    }
    let data = fs::read(path).map_err(|e| format!("{}: read: {e}", path.display()))?;
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return Err(format!("{}: 不是 ELF", path.display()));
    }
    let class = data[4];
    let data_enc = data[5];
    let machine = u16::from_le_bytes([data[18], data[19]]);
    if class != 1 && class != 2 {
        return Err(format!("{}: ELF class={class} 非法", path.display()));
    }
    if data_enc != 1 {
        return Err(format!("{}: 非小端 ELF（data={data_enc}）", path.display()));
    }
    if !matches!(machine, 40 | 183) {
        return Err(format!("{}: 非 ARM/ARM64 ELF（machine={machine}）", path.display()));
    }
    Ok(class)
}

fn scan_module_dir(module_id: &str, dir: &Path, scan: &mut ZnScan) {
    let manifest = dir.join("zn_modules.txt");
    let Ok(text) = fs::read_to_string(&manifest) else {
        return;
    };
    if let Ok(meta) = fs::symlink_metadata(dir.join("disable")) {
        if meta.is_file() {
            scan.errors.push(format!("{module_id}: disable 标记存在，跳过"));
            return;
        }
    }
    if let Ok(meta) = fs::symlink_metadata(dir.join("remove")) {
        if meta.is_file() {
            scan.errors.push(format!("{module_id}: remove 标记存在，跳过"));
            return;
        }
    }
    let (mut entries, errs) = parse_text(module_id, dir, &text);
    scan.errors.extend(errs);
    entries.retain_mut(|e| match validate_elf(&e.library) {
        Ok(class) => {
            e.elf_class = class;
            true
        }
        Err(err) => {
            scan.errors.push(format!("{module_id}: {err}"));
            false
        }
    });
    if !entries.is_empty() {
        scan.modules += 1;
    }
    scan.entries.extend(entries);
}

/// vega101：自动发现新刷入的常规 Zygisk/ZN 模块 ID。
/// 条件（任一）：存在可解析的 `zn_modules.txt`（非空条目），或存在非空
/// `zygisk/` 目录（兼容未提供 zn 清单的传统 Zygisk 模块）。
/// 跳过符号链接、disable/remove 标记与非法 module_id；结果排序去重。
pub fn discover_zn_module_ids(roots: &[PathBuf]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for root in roots {
        let Ok(rd) = fs::read_dir(root) else { continue };
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else { continue };
            if !ft.is_dir() || ft.is_symlink() { continue; }
            let id = ent.file_name().to_string_lossy().into_owned();
            if !valid_module_id(&id) { continue; }
            let dir = ent.path();
            if dir.join("disable").is_file() || dir.join("remove").is_file() { continue; }
            let manifest_ok = fs::read_to_string(dir.join("zn_modules.txt"))
                .map(|text| !parse_text(&id, &dir, &text).0.is_empty())
                .unwrap_or(false);
            let zygisk_ok = fs::read_dir(dir.join("zygisk"))
                .map(|mut rd| rd.any(|e| e.ok().and_then(|e| e.file_type().ok()).is_some_and(|ft| ft.is_file())))
                .unwrap_or(false);
            if (manifest_ok || zygisk_ok) && !out.contains(&id) {
                out.push(id);
            }
        }
    }
    out.sort();
    out
}

/// 扫描 `/data/adb/modules/<id>/zn_modules.txt`，跳过 disable/remove 模块。
pub fn scan_modules(root: &Path) -> ZnScan {
    let mut scan = ZnScan::default();
    let Ok(rd) = fs::read_dir(root) else {
        return scan;
    };
    for ent in rd.filter_map(|e| e.ok()) {
        let dir = ent.path();
        if !dir.is_dir() {
            continue;
        }
        let Some(id) = dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !valid_module_id(id) {
            continue;
        }
        scan_module_dir(id, &dir, &mut scan);
    }
    scan.entries.sort_by(|a, b| {
        a.module_id.cmp(&b.module_id).then_with(|| format!("{a}").cmp(&format!("{b}")))
    });
    scan
}

/// 目标进程读取的暂存表一行。tab 分隔，避免路径里出现空格时歧义。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeZnEntry {
    pub selector: ZnSelector,
    pub library: String,
    pub module_id: String,
    pub companion: bool,
}

pub fn runtime_line(e: &ZnEntry) -> String {
    let (kind, sel) = e.selector.as_selector();
    format!(
        "{kind}\t{sel}\t{}\t{}\t{}",
        e.library.display(),
        e.module_id,
        if e.companion { "1" } else { "0" }
    )
}

pub fn parse_runtime_line(line: &str) -> Option<RuntimeZnEntry> {
    let mut it = line.split('\t');
    let kind = it.next()?;
    let selector = it.next()?.to_string();
    let library = it.next()?.to_string();
    let module_id = it.next()?.to_string();
    let companion = it.next()? == "1";
    if it.next().is_some() || !valid_module_id(&module_id) || library.is_empty() {
        return None;
    }
    let selector = match kind {
        "name" if safe_basename(&selector) => ZnSelector::Name(selector),
        "path" if absolute_without_traversal(&selector) => ZnSelector::Path(selector),
        _ => return None,
    };
    if !absolute_without_traversal(&library) {
        return None;
    }
    Some(RuntimeZnEntry { selector, library, module_id, companion })
}

pub fn runtime_text(entries: &[ZnEntry]) -> String {
    entries.iter().map(runtime_line).collect::<Vec<_>>().join("\n") + if entries.is_empty() { "" } else { "\n" }
}

/// 与 `runtime_line` 相同格式，但直接用已经暂存的 `RuntimeZnEntry`，
/// 避免 monitor 为了写 list 再把 staged 路径还原成 ZnEntry。
pub fn runtime_text_runtime(entries: &[RuntimeZnEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        let (kind, sel) = match &e.selector {
            ZnSelector::Name(v) => ("name", v.as_str()),
            ZnSelector::Path(v) => ("path", v.as_str()),
        };
        out.push_str(&format!(
            "{kind}\t{sel}\t{}\t{}\t{}\n",
            e.library, e.module_id,
            if e.companion { "1" } else { "0" }
        ));
    }
    out
}

/// 暂存到目标可读目录，返回已写入的条目。调用方负责把 runtime_text 落到
/// `/dev/zloader-lsposed/zn_modules.list`。
pub fn stage_entries(entries: &[ZnEntry], staging_dir: &Path) -> io::Result<Vec<RuntimeZnEntry>> {
    // 只清理由本函数生成的暂存目录，不触碰 /data/adb 或用户文件。
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(staging_dir);
    }
    fs::create_dir_all(staging_dir)?;
    let mut out = Vec::new();
    let mut staged = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let bytes = fs::read(&e.library)?;
        let ext = e.library.extension().and_then(|s| s.to_str()).unwrap_or("so");
        let name = format!("{}_{}.{}", i, e.module_id, ext);
        let path = staging_dir.join(name);
        fs::write(&path, &bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        }
        let staged_entry = ZnEntry {
            module_id: e.module_id.clone(),
            selector: e.selector.clone(),
            library: path.clone(),
            companion: e.companion,
            elf_class: e.elf_class,
        };
        out.push(RuntimeZnEntry {
            selector: e.selector.clone(),
            library: path.to_string_lossy().into_owned(),
            module_id: e.module_id.clone(),
            companion: e.companion,
        });
        staged.push(staged_entry);
    }
    fs::write(staging_dir.join("runtime.entries"), runtime_text(&staged))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_zn_modules_txt_name_path_companion_and_expand_module_id() {
        let dir = Path::new("/data/adb/modules/demo");
        let text = r#"
# comment
name=tool ${moduleId}/lib/libdemo.so companion
path=/system/bin/daemon $moduleId/sub/libdemo32.so
name=bad/name lib.so
path=relative/bin lib.so
name=tool ../escape.so
name=tool lib.so other
"#;
        let (entries, errors) = parse_text("demo", dir, text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].selector, ZnSelector::Name("tool".into()));
        assert_eq!(entries[0].library, PathBuf::from("/data/adb/modules/demo/lib/libdemo.so"));
        assert!(entries[0].companion);
        assert_eq!(entries[1].selector, ZnSelector::Path("/system/bin/daemon".into()));
        assert_eq!(entries[1].library, PathBuf::from("/data/adb/modules/demo/sub/libdemo32.so"));
        assert!(!entries[1].companion);
        assert!(errors.iter().any(|e| e.contains("name 非法")));
        assert!(errors.iter().any(|e| e.contains("绝对路径")));
        assert!(errors.iter().any(|e| e.contains("library 非法")));
        assert!(errors.iter().any(|e| e.contains("三字段必须包含且仅包含一个 companion")));
    }

    #[test]
    fn parse_zn_modules_v22_companion_second_field() {
        let dir = Path::new("/data/adb/modules/zygisk_lsposed");
        let text = r#"path=/system_ext/bin/hyos_spawner companion zygisk/arm64-v8a.so
name=artd companion zygisk/arm64-v8a.so
name=installd companion zygisk/arm64-v8a.so
name=artd foo bar
name=artd companion companion
name=artd zygisk/arm64-v8a.so companion
name=artd zygisk/arm64-v8a.so
"#;
        let (entries, errors) = parse_text("zygisk_lsposed", dir, text);
        let expected = format!("{}/zygisk/arm64-v8a.so", dir.display());
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0].selector, ZnSelector::Path("/system_ext/bin/hyos_spawner".into()));
        assert_eq!(entries[1].selector, ZnSelector::Name("artd".into()));
        assert_eq!(entries[2].selector, ZnSelector::Name("installd".into()));
        for entry in &entries[..4] {
            assert_eq!(entry.library, PathBuf::from(&expected));
            assert!(entry.companion);
        }
        assert!(entries[3].library.ends_with("zygisk/arm64-v8a.so"));
        assert!(entries[3].companion);
        assert!(!entries[4].companion);
        assert_eq!(errors.len(), 2);
        assert!(errors.iter().all(|e| e.contains("三字段必须包含且仅包含一个 companion")));
    }

    #[test]
    fn selector_matches_zygote_app_system_server_daemons_and_hyos() {
        // Zygote 应用进程：exe=app_process64，comm/argv0=包名（含 :remote 子进程）
        let app = ZnSelector::Name("com.example.znapp".into());
        assert!(app.matches_process(
            "/system/bin/app_process64", "com.example.zn", "com.example.znapp", None));
        assert!(app.matches_process(
            "/system/bin/app_process64", "com.example.znapp:r", "com.example.znapp:remote", None));
        assert!(app.matches_process(
            "/system/bin/app_process64", "zygote64", "app_process64", Some("com.example.znapp")));
        assert!(!ZnSelector::Name("com.ex".into()).matches_process(
            "/system/bin/app_process64", "com.example", "com.example", None));
        // system_server：comm/name 均可匹配
        let ss = ZnSelector::Name("system_server".into());
        assert!(ss.matches_process("/system/bin/app_process64", "system_server", "", Some("system_server")));
        assert!(ss.matches_process("/system/bin/app_process64", "system_server", "", None));
        // 原生守护进程 name= 与绝对值 path=
        assert!(ZnSelector::Name("artd".into()).matches_process("/system/bin/artd", "artd", "artd", None));
        assert!(ZnSelector::Path("/system_ext/bin/hyos_spawner".into())
            .matches_process("/system_ext/bin/hyos_spawner", "hyos_spawner", "", None));
        assert!(ZnSelector::Name("hyos_spawner".into())
            .matches_process("/system_ext/bin/other", "hyos_spawner", "", None));
        assert!(!ZnSelector::Path("/system_ext/bin/hyos_spawner".into())
            .matches_process("/system/bin/hyos_spawner", "hyos_spawner", "", None));
    }

    #[test]
    fn runtime_line_roundtrip_and_filter() {
        let e = ZnEntry {
            module_id: "demo".into(),
            selector: ZnSelector::Name("tool".into()),
            library: PathBuf::from("/dev/zloader-lsposed/zn_modules/0_demo.so"),
            companion: true,
            elf_class: 2,
        };
        let line = runtime_line(&e);
        let back = parse_runtime_line(&line).expect("roundtrip");
        assert_eq!(back.selector, e.selector);
        assert_eq!(back.module_id, "demo");
        assert!(back.companion);
        assert!(parse_runtime_line("name\tbad/name\t/tmp/a.so\tdemo\t0").is_none());
        assert!(parse_runtime_line("path\trelative\t/tmp/a.so\tdemo\t0").is_none());
        assert!(parse_runtime_line("name\ttool\trelative.so\tdemo\t0").is_none());
    }
    /// v1.0 属性：分类完备性 + 多作用域聚合。
    #[test]
    fn prop_zn_category_exhaustive_and_multi_scope_decl() {
        struct Sm64(u64);
        impl Sm64 {
            fn next(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }
            fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
        }
        let atoms = ["", "a", "keymint", "tee", "HMA", "hide_my_applist", "fusehide", "MediaProvider", "zloader", "lsposed", "zygisk", "app", "中文", "-", "_", "😀"];
        let mut rng = Sm64(0x2E91_0000_0007);
        let allowed = ["tee", "hma", "fusehide", "core", "app"];
        for step in 0..700 {
            let mut id = String::new();
            let mut name = String::new();
            for _ in 0..(1 + rng.below(4)) { id.push_str(atoms[rng.below(atoms.len())]); }
            for _ in 0..(0 + rng.below(4)) { name.push_str(atoms[rng.below(atoms.len())]); }
            let c = classify_zn_module(&id, &name);
            assert!(allowed.contains(&c.as_str()), "step {step} seed=0x2E9100000007 id={id:?} name={name:?}");
            assert_eq!(ZnCategory::parse(c.as_str()), Some(c));
            assert_eq!(ZnCategory::parse(c.label()), Some(c));
        }
        // 同一模块声明多条不同作用域 → 合并为有序去重 scopes，保留条目。
        let dir = Path::new("/data/adb/modules/demo");
        let (entries, errs) = parse_text("demo", dir, "name=app1 lib/a.so\nname=app2 lib/a.so companion\npath=/system/bin/app3 lib/a.so\nname=app1 lib/a.so\n");
        assert!(errs.is_empty(), "{errs:?}");
        let decls = module_declarations(&entries);
        assert_eq!(decls.len(), 1);
        assert_eq!(decls[0].module_id, "demo");
        assert_eq!(decls[0].scopes, vec!["name=app1", "name=app2", "path=/system/bin/app3"]);
        assert_eq!(decls[0].category, ZnCategory::App);
        assert_eq!(classify_zn_module("oh_my_keymint", "KeyMint").label(), "TEE");
        assert_eq!(classify_zn_module("hidemyapplist", "HMA").label(), "HMA");
        assert_eq!(classify_zn_module("fusehide", "FuseHide").label(), "FuseHide");
        assert_eq!(classify_zn_module("zygisk_lsposed", "Core").label(), "Core");
        assert_eq!(ZnCategory::ALL.len(), 5);
    }

}


#[cfg(test)]
mod discovery_and_classification_tests {
    use super::*;

    fn td(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("zl_zn_disc_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn discovers_new_zygisk_modules_and_skips_disabled_symlink() {
        let root = td("root");
        for (id, manifest) in [
            ("hma_oss_zygisk", "name=com.example name=$moduleId/zygisk/arm64-v8a.so\n"),
            ("oh_my_keymint", "name=system_server $moduleId/arm64-v8a.so\n"),
            ("zaldsu_fusehide", "path=/system/bin/mediaprovider $moduleId/arm64-v8a.so\n"),
        ] {
            let d = root.join(id);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("zn_modules.txt"), manifest).unwrap();
        }
        let z = root.join("legacy_zygisk");
        fs::create_dir_all(z.join("zygisk")).unwrap();
        fs::write(z.join("zygisk/armeabi-v7a.so"), b"x").unwrap();
        let dis = root.join("disabled_mod");
        fs::create_dir_all(&dis).unwrap();
        fs::write(dis.join("zn_modules.txt"), "name=x $moduleId/a.so\n").unwrap();
        fs::write(dis.join("disable"), b"").unwrap();
        let empty = root.join("plain_mod");
        fs::create_dir_all(&empty).unwrap();
        let found = discover_zn_module_ids(&[root.clone()]);
        assert_eq!(found, vec!["hma_oss_zygisk", "legacy_zygisk", "oh_my_keymint", "zaldsu_fusehide"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn new_modules_map_to_expected_zn_categories() {
        assert_eq!(classify_zn_module("oh_my_keymint", "MyKeymint"), ZnCategory::Tee);
        assert_eq!(classify_zn_module("hma_oss_zygisk", "HMA-OSS"), ZnCategory::Hma);
        assert_eq!(classify_zn_module("zaldsu_fusehide", "ZALDSu FuseHide"), ZnCategory::FuseHide);
        assert_eq!(classify_zn_module("plain_app_mod", "Plain"), ZnCategory::App);
    }
}
