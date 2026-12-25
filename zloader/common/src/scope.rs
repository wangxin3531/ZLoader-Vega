//! 模块扩白策略（v0.1-beta）。
//!
//! 这里只放**纯策略**，不碰 eBPF、不碰 aya，方便宿主机单测。
//!
//! ## 为什么单独拎出来
//!
//! `Oh My Keymint` 的 `/data/misc/keystore/omk/injector.toml` 里有个
//! `scoop = [...]` 列表。它原本是给 OMK 服务端过滤调用方用的
//! （`With [filter].enabled = true, caller UID and resolved packages select OMK`），
//! 不是「要把 liblsposed_loader.so 注入进去的进程」。
//!
//! v1.0.5 及更早的 `extra_scope_entries()` 把 scoop 里的包名整段并进 eBPF
//! 白名单，结果汽水音乐（`com.luna.music`）、浏览器、社交类普通 App 的进程里
//! 都挂上了 `/dev/zloader-lsposed/liblsposed_loader.so`，触发「当前版本不安全，
//! 请在正规应用市场下载」风控。
//!
//! ## 现在的边界
//!
//! * 默认只放行 `uid:1000`（`system_server` / keystore 系统侧）—— OMK 真正依赖
//!   的宿主上下文；
//! * 仅当显式开关文件 `omk_expand_scoop.flag` 存在时，才把 injector.toml 里的
//!   目标展开。开关是「人在环」信号，默认不存在，普通用户不会被误伤；
//! * `seed.log` / 热更新签名走同一份结果，不会出现「日志里没扩、map 里扩了」。

use std::path::Path;

/// 显式开启 scoop 全量扩白的开关文件。默认不存在 = 关闭。
pub const OMK_EXPAND_FLAG: &str = "/data/adb/zloader-vector/omk_expand_scoop.flag";

/// Oh My Keymint 的 injector.toml。仅作提示，实际路径由调用方传入。
pub const OMK_INJECTOR_TOML: &str = "/data/misc/keystore/omk/injector.toml";

/// `system_server` / keystore 系统侧的统一表示（与 allow.list 的 `uid:N` 语法一致）。
pub const SYSTEM_SERVER_ENTRY: &str = "uid:1000";

/// 第三方 KSU/Zygisk 模块分类。分类结果只用于作用域兜底，不改变模块自身文件。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleCategory {
    /// 密钥 / TEE / 完整度类：默认只归属 system_server。
    KeymintSystem,
    /// 隐藏应用列表类：默认只归属 system_server。
    ApplistHide,
    /// Seccomp / UID 过滤 / Native 隔离类：优先桥接自身清单，否则跟随全局。
    SeccompFilter,
    /// 存储路径 / MediaProvider 类：默认只放行两个 MediaProvider 包。
    MediaProvider,
    /// 通用/未知第三方模块：优先桥接自身清单，否则跟随全局。
    Generic,
}

impl ModuleCategory {
    /// 写入文件头与 WebUI 状态的稳定标识；不要随界面语言变化。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeymintSystem => "keymint_system",
            Self::ApplistHide => "applist_hide",
            Self::SeccompFilter => "seccomp_filter",
            Self::MediaProvider => "media_provider",
            Self::Generic => "generic",
        }
    }
}

/// XP / 主载荷模块不由自动分类接管；这些 ID 永远跳过。
pub const FRAMEWORK_MODULE_IDS: [&str; 8] = [
    "vector_zd",
    "zloader_core",
    "zygisk_vector",
    "zygisk_lsposed",
    "lsposed",
    "jingmatrix_lsposed",
    "rezygisk",
    "zygisksu",
];

pub fn is_framework_module(module_id: &str) -> bool {
    let id = module_id.trim().to_ascii_lowercase();
    FRAMEWORK_MODULE_IDS
        .iter()
        .any(|candidate| id == *candidate)
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

/// 按任务书规则做纯分类，不访问文件系统。
///
/// `None` 表示这是 XP / 主载荷模块，自动分类必须跳过。
/// 命中多个类别时按“密钥 > 隐藏列表 > Seccomp > MediaProvider”优先，保证密钥模块不会
/// 因为名字里同时带 applist 等词而被错误放宽，也避免 FuseHide 落成 Generic 全量扩白。
pub fn classify_external_module(
    module_id: &str,
    name: &str,
    description: &str,
) -> Option<ModuleCategory> {
    if is_framework_module(module_id) {
        return None;
    }
    let haystack = format!("{} {} {}", module_id, name, description).to_ascii_lowercase();

    let keymint = [
        "keymint",
        "keystore",
        "tricky",
        "keybox",
        "playintegrity",
        "integrity",
        "attest",
        "bootloaderspoof",
        "tee_",
    ];
    if contains_any(&haystack, &keymint) {
        return Some(ModuleCategory::KeymintSystem);
    }

    let applist = ["hma", "hidemyapplist", "hide_my_applist", "applist", "hideapp"];
    if contains_any(&haystack, &applist) {
        return Some(ModuleCategory::ApplistHide);
    }

    let seccomp = [
        "seccomp",
        "kill_uid",
        "uid_filter",
        "syscall_filter",
        "bpf_hide",
        "native_hide",
    ];
    if contains_any(&haystack, &seccomp) {
        return Some(ModuleCategory::SeccompFilter);
    }

    // Zygisk FuseHide 只负责 MediaProvider 的存储路径挂载；必须排在 Generic
    // 之前，否则会落成 `*` 全量扩白，把普通 App 也拉进注入范围。
    let media_provider = ["fusehide", "fuse_hide", "mediaprovider", "media_provider"];
    if contains_any(&haystack, &media_provider) {
        return Some(ModuleCategory::MediaProvider);
    }

    Some(ModuleCategory::Generic)
}

/// 统一外部普通 App 扩白开关。默认不存在 = 关闭。
///
/// 与 `OMK_EXPAND_FLAG` 的区别：后者只兼容 Oh My Keymint 的旧 scoop 展开；
/// 本开关是所有外部配置普通 App 名单的总闸，默认关闭，必须由用户显式创建。
pub const AUTO_EXPAND_EXTERNAL_FLAG: &str =
    "/data/adb/zloader-vector/expand_external_scope.flag";

/// 高优先级排除清单文件名；实际路径由 `state_dir()` 拼出。
/// 支持包名与 `uid:N`，精确匹配，命中后不再进入 eBPF 白名单。
pub const DENY_LIST_NAME: &str = "deny.list";

/// 解析作用域文本：逐行 trim，忽略空行与 `#` 注释行，保序去重。
pub fn parse_scope_entries(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if !out.iter().any(|x| x == line) {
            out.push(line.to_string());
        }
    }
    out
}

/// 外部普通 App 扩白：默认返回空；显式开启时去空、保序去重。
pub fn external_app_scope(expand: bool, targets: &[String]) -> Vec<String> {
    if !expand {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for t in targets {
        let t = t.trim();
        if t.is_empty() {
            continue;
        }
        if is_tee_service_package(t) {
            continue;
        }
        if !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    }
    out
}

/// 按 `deny.list` 精确剔除条目（包名或 `uid:N`），返回 `(kept, denied)`。
/// 两边都保持原顺序；`denied` 只记录实际命中的条目，不重复。
pub fn apply_deny_list(items: &[String], deny_entries: &[String]) -> (Vec<String>, Vec<String>) {
    let denied_set: Vec<&str> = deny_entries.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    let mut kept: Vec<String> = Vec::new();
    let mut denied: Vec<String> = Vec::new();
    for item in items {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if denied_set.iter().any(|d| *d == item) {
            if !denied.iter().any(|x| x == item) {
                denied.push(item.to_string());
            }
            continue;
        }
        if !kept.iter().any(|x| x == item) {
            kept.push(item.to_string());
        }
    }
    (kept, denied)
}

/// 开关文件是否存在。
///
/// 单独抽成函数是为了让单测能塞临时路径，不必真的写到 `/data/adb`。
pub fn expand_flag_present(path: &str) -> bool {
    Path::new(path).exists()
}

/// v0.6.3-119：Soter / TEE / Keymint 服务包边界。
///
/// 这些服务本身属于 TEE 信任链的代理/宿主，无论用户是否打开普通 App 扩白开关，
/// 都不得由“自动扩白”把模块注入进去；显式 allow.list / umount_scope 仍可单独管理，
/// 但 keymint scoop 与 external_app_scope 必须在此处守住默认边界。
pub fn is_tee_service_package(entry: &str) -> bool {
    let raw = entry.trim();
    let bare = raw.split(':').next().unwrap_or(raw).trim();
    if bare.is_empty() {
        return false;
    }
    // uid: 形式是系统侧共享 uid，不按服务包处理，交给调用方显式开关。
    if bare.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let lower = bare.to_ascii_lowercase();
    contains_any(
        &lower,
        &[
            "soter",
            "keymint",
            "keymaster",
            "keystore",
            "attestation",
            "trustzone",
            "trustonic",
            "kinibi",
            "teeservice",
            "tee_service",
            "tee-server",
            ".tee",
            "weaver",
            "gatekeeper",
        ],
    )
}

/// 计算 Oh My Keymint 需要并入 eBPF 白名单的条目。
///
/// * `expand == false`：只返回 `["uid:1000"]`，`toml_targets` 一律忽略 ——
///   这正是「默认不扩白普通 App」的落点；
/// * `expand == true`：`uid:1000` 打头，其后按原顺序追加去重后的 toml 目标。
///
/// 空串一律丢弃：injector.toml 里 `scoop = [""]` 这种脏数据不该变成
/// 「匹配所有包名」的空条目。
pub fn keymint_scope(expand: bool, toml_targets: &[String]) -> Vec<String> {
    let mut out = vec![SYSTEM_SERVER_ENTRY.to_string()];
    if !expand {
        return out;
    }
    for t in toml_targets {
        let t = t.trim();
        if t.is_empty() {
            continue;
        }
        // v0.6.3-119：即使显式展开 scoop，也不自动把 Soter/TEE 服务包拉进
        // 注入范围，避免破坏 TEE 信任链；系统侧仍由 uid:1000 覆盖。
        if is_tee_service_package(t) {
            continue;
        }
        if !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// v0.6.0：三分区模型（核心系统 / 存储-FUSE / 普通应用）
// ---------------------------------------------------------------------------

/// 注入分区。一个模块只允许落在自己所属的分区集合里，绝不交叉串注：
/// 存储层模块被注进 `system_server`、或系统模块被注进 MediaProvider，
/// 都属于错位，必须被识别出来而不是当成"已正常运行"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopePartition {
    /// `system_server` / `uid:1000`
    CoreSystem,
    /// `com.android.providers.media.module` / `com.google.android.providers.media.module`
    MediaFuse,
    /// 普通应用（按包名或 allow.list）
    App,
}

impl ScopePartition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CoreSystem => "core_system",
            Self::MediaFuse => "media_fuse",
            Self::App => "app",
        }
    }
}

impl ModuleCategory {
    /// 类别到分区的固定映射：分类一旦确定，目标分区就不该再漂移。
    pub fn partition(self) -> ScopePartition {
        match self {
            Self::KeymintSystem | Self::ApplistHide | Self::SeccompFilter => ScopePartition::CoreSystem,
            Self::MediaProvider => ScopePartition::MediaFuse,
            Self::Generic => ScopePartition::App,
        }
    }
}

/// MediaProvider 的两个包名（AOSP 与 Google 版）。
pub const MEDIA_FUSE_TARGETS: [&str; 2] = [
    "com.android.providers.media.module",
    "com.google.android.providers.media.module",
];

/// 把一条作用域条目归到分区。无法识别的条目返回 None（不影响判定）。
pub fn entry_partition(entry: &str) -> Option<ScopePartition> {
    let e = entry.trim();
    if e.is_empty() || e.starts_with('#') {
        return None;
    }
    if e == "system_server" || e == "uid:1000" {
        return Some(ScopePartition::CoreSystem);
    }
    if MEDIA_FUSE_TARGETS.contains(&e) {
        return Some(ScopePartition::MediaFuse);
    }
    if e == "*" || e.starts_with("uid:") || e.contains('.') {
        return Some(ScopePartition::App);
    }
    None
}

/// 分区错位检测：返回 `(应有分区, 实际分区)`。
///
/// 触发条件收得很窄，避免把合理的手工微调误判成错位：
/// * 应有分区一个条目都没有，却存在别的分区条目（典型：FuseHide 只剩 system_server）；
/// * 应有分区是 MediaFuse，但列表里混进了 CoreSystem（存储模块被注进 system_server）。
pub fn scope_partition_conflict(
    category: ModuleCategory,
    entries: &[String],
) -> Option<(ScopePartition, ScopePartition)> {
    let expected = category.partition();
    if expected == ScopePartition::App {
        return None;
    }
    let mut has_expected = false;
    let mut other: Option<ScopePartition> = None;
    for e in entries {
        match entry_partition(e) {
            Some(p) if p == expected => has_expected = true,
            Some(p) => {
                if other.is_none() { other = Some(p); }
            }
            None => {}
        }
    }
    if !has_expected {
        if let Some(p) = other {
            return Some((expected, p));
        }
    }
    if expected == ScopePartition::MediaFuse
        && entries.iter().any(|e| entry_partition(e) == Some(ScopePartition::CoreSystem))
    {
        return Some((expected, ScopePartition::CoreSystem));
    }
    None
}

/// 是否属于"可以安全自动纠正"的错位：只针对存储模块、且列表里全是
/// core_system 条目（system_server / uid:1000）。这类列表几乎只能是旧版本
/// 自动分类残留，不含任何用户自定义的包名，自动重置不会伤到手工微调。
pub fn needs_auto_repair(category: ModuleCategory, entries: &[String]) -> bool {
    if category != ModuleCategory::MediaProvider {
        return false;
    }
    if entries.is_empty() {
        return false;
    }
    let all_core = entries
        .iter()
        .filter(|e| !e.trim().is_empty() && !e.trim().starts_with('#'))
        .all(|e| entry_partition(e) == Some(ScopePartition::CoreSystem));
    all_core && scope_partition_conflict(category, entries).is_some()
}

/// 第三方模块自带的 Xposed scope 清单相对路径（模块目录内）。
pub const META_SCOPE_PATH: &str = "META-INF/xposed/scope.list";

/// 解析模块自带 scope.list。返回 None 表示"不要信这份清单"：
/// 空文件、只剩注释、或出现任何通配符（`*` / 前缀通配）都直接回落自动分类，
/// 避免第三方清单把整机进程一次性拉进注入范围。
pub fn parse_meta_scope(text: &str) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.contains('*') {
            return None;
        }
        if !out.iter().any(|e| e == line) {
            out.push(line.to_string());
        }
        if out.len() > 256 {
            return None;
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_scoop() -> Vec<String> {
        vec![
            "com.luna.music".to_string(),
            "com.tencent.mm".to_string(),
            "com.UCMobile".to_string(),
        ]
    }

    /// 3.2 静态验收的硬指标：默认配置下不得出现任何普通 App。
    #[test]
    fn default_only_allows_system_server() {
        let got = keymint_scope(false, &sample_scoop());
        assert_eq!(got, vec![SYSTEM_SERVER_ENTRY.to_string()]);
        assert!(!got.iter().any(|e| e == "com.luna.music"));
        assert!(!got.iter().any(|e| e == "com.tencent.mm"));
        assert!(!got.iter().any(|e| e == "com.UCMobile"));
    }

    /// 即使调用方手滑先读了 toml，只要 expand=false 也不能漏出去。
    #[test]
    fn expand_false_ignores_targets_even_if_passed() {
        let got = keymint_scope(false, &["com.luna.music".to_string()]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0], "uid:1000");
    }

    #[test]
    fn expand_true_keeps_system_server_first() {
        let got = keymint_scope(true, &sample_scoop());
        assert_eq!(got[0], SYSTEM_SERVER_ENTRY);
        assert_eq!(got.len(), 4);
        assert!(got.contains(&"com.luna.music".to_string()));
    }

    #[test]
    fn dedup_and_trim() {
        let targets = vec![
            "  com.luna.music  ".to_string(),
            "com.luna.music".to_string(),
            String::new(),
            "   ".to_string(),
            "uid:1000".to_string(),
        ];
        let got = keymint_scope(true, &targets);
        assert_eq!(got, vec!["uid:1000".to_string(), "com.luna.music".to_string()]);
    }

    #[test]
    fn missing_flag_file_means_closed() {
        assert!(!expand_flag_present("/nonexistent/omk_expand_scoop.flag"));
    }

    #[test]
    fn flag_is_read_only_from_expected_path() {
        // 路径写死，防止哪天被改成 /data/adb/modules/... 导致刷模块后被覆盖。
        assert_eq!(OMK_EXPAND_FLAG, "/data/adb/zloader-vector/omk_expand_scoop.flag");
        assert_eq!(OMK_INJECTOR_TOML, "/data/misc/keystore/omk/injector.toml");
    }
    #[test]
    fn external_app_scope_defaults_to_empty_when_flag_absent() {
        let targets = vec!["com.example.app".to_string(), "uid:1000".to_string()];
        assert!(external_app_scope(false, &targets).is_empty());
    }

    #[test]
    fn external_app_scope_expands_and_dedups_when_enabled() {
        let targets = vec![
            " com.example.app ".to_string(),
            "com.example.app".to_string(),
            String::new(),
            "uid:1000".to_string(),
        ];
        assert_eq!(external_app_scope(true, &targets),
                   vec!["com.example.app".to_string(), "uid:1000".to_string()]);
    }

    #[test]
    fn apply_deny_list_removes_denied_packages_and_uids() {
        let items = vec!["uid:1000".to_string(), "com.example.app".to_string(),
                         "com.example.keep".to_string()];
        let deny = vec!["com.example.app".to_string(), "uid:1000".to_string()];
        let (kept, denied) = apply_deny_list(&items, &deny);
        assert_eq!(kept, vec!["com.example.keep".to_string()]);
        assert_eq!(denied, vec!["uid:1000".to_string(), "com.example.app".to_string()]);
    }

    #[test]
    fn parse_scope_entries_ignores_comments_and_blanks() {
        let text = "# comment\n\n  com.example.app  \nuid:1000 # inline\ncom.example.app\n";
        assert_eq!(parse_scope_entries(text),
                   vec!["com.example.app".to_string(), "uid:1000".to_string()]);
    }

    #[test]
    fn external_classifier_prefers_keymint_over_other_keywords() {
        assert_eq!(
            classify_external_module("tricky_store", "Tricky Store + AppList", ""),
            Some(ModuleCategory::KeymintSystem)
        );
        assert_eq!(
            classify_external_module("oh_my_keymint", "CustomMyKeymint", ""),
            Some(ModuleCategory::KeymintSystem)
        );
        assert_eq!(
            classify_external_module("play_integrity_fix", "PlayIntegrityFix", ""),
            Some(ModuleCategory::KeymintSystem)
        );
        assert_eq!(
            classify_external_module("keybox_helper", "Keybox", "keystore attestation"),
            Some(ModuleCategory::KeymintSystem)
        );
        assert_eq!(
            classify_external_module("vendor_tee_patch", "TEE Patch", ""),
            Some(ModuleCategory::KeymintSystem)
        );
    }

    #[test]
    fn external_classifier_recognizes_applist_and_seccomp() {
        assert_eq!(
            classify_external_module("hma_oss_zygisk", "HMA-OSS Zygisk", ""),
            Some(ModuleCategory::ApplistHide)
        );
        assert_eq!(
            classify_external_module("hide_my_applist", "", ""),
            Some(ModuleCategory::ApplistHide)
        );
        assert_eq!(
            classify_external_module("seccomp_policy", "Seccomp Filter", ""),
            Some(ModuleCategory::SeccompFilter)
        );
        assert_eq!(
            classify_external_module("native_guard", "native_hide Guard", ""),
            Some(ModuleCategory::SeccompFilter)
        );
        assert_eq!(
            classify_external_module("random_module", "Random KSU Module", ""),
            Some(ModuleCategory::Generic)
        );
    }

    #[test]
    fn external_classifier_recognizes_media_provider_before_generic() {
        assert_eq!(
            classify_external_module("zygisk_fusehide", "Zygisk - FuseHide", ""),
            Some(ModuleCategory::MediaProvider)
        );
        assert_eq!(
            classify_external_module("storage_mount", "MediaProvider 路径隐藏", ""),
            Some(ModuleCategory::MediaProvider)
        );
        assert_eq!(
            classify_external_module("fuse_hide_alt", "fuse_hide", ""),
            Some(ModuleCategory::MediaProvider)
        );
        assert_eq!(ModuleCategory::MediaProvider.as_str(), "media_provider");
    }

    #[test]
    fn external_classifier_keymint_wins_over_media_provider() {
        assert_eq!(
            classify_external_module("keymint_fusehide", "Keymint + FuseHide MediaProvider", ""),
            Some(ModuleCategory::KeymintSystem)
        );
    }

    #[test]
    fn external_classifier_never_takes_framework_modules() {
        for id in ["vector_zd", "zloader_core", "zygisk_vector", "zygisk_lsposed", "lsposed", "jingmatrix_lsposed", "rezygisk", "zygisksu"] {
            assert_eq!(classify_external_module(id, "Keymint", "attest"), None, "{id}");
        }
        assert!(is_framework_module("ZLoader_Core"));
    }

    #[test]
    fn partition_model_isolates_media_fuse_from_core_system() {
        let fuse_only_system = vec!["system_server".to_string()];
        assert_eq!(
            scope_partition_conflict(ModuleCategory::MediaProvider, &fuse_only_system),
            Some((ScopePartition::MediaFuse, ScopePartition::CoreSystem))
        );
        assert!(needs_auto_repair(ModuleCategory::MediaProvider, &fuse_only_system));

        let correct = vec![
            "com.android.providers.media.module".to_string(),
            "com.google.android.providers.media.module".to_string(),
        ];
        assert_eq!(scope_partition_conflict(ModuleCategory::MediaProvider, &correct), None);
        assert!(!needs_auto_repair(ModuleCategory::MediaProvider, &correct));
    }

    #[test]
    fn partition_model_flags_cross_injection_but_keeps_manual_tuning() {
        let mixed = vec![
            "system_server".to_string(),
            "com.android.providers.media.module".to_string(),
        ];
        assert_eq!(
            scope_partition_conflict(ModuleCategory::MediaProvider, &mixed),
            Some((ScopePartition::MediaFuse, ScopePartition::CoreSystem))
        );
        // 含自定义条目：报错但不自动重置
        assert!(!needs_auto_repair(ModuleCategory::MediaProvider, &mixed));

        let core = vec!["system_server".to_string()];
        assert_eq!(scope_partition_conflict(ModuleCategory::KeymintSystem, &core), None);
        assert_eq!(scope_partition_conflict(ModuleCategory::Generic, &core), None);
        assert!(!needs_auto_repair(ModuleCategory::MediaProvider, &[]));
    }

    #[test]
    fn entry_partition_maps_known_targets() {
        assert_eq!(entry_partition("system_server"), Some(ScopePartition::CoreSystem));
        assert_eq!(entry_partition("uid:1000"), Some(ScopePartition::CoreSystem));
        assert_eq!(
            entry_partition("com.google.android.providers.media.module"),
            Some(ScopePartition::MediaFuse)
        );
        assert_eq!(entry_partition("com.example.app"), Some(ScopePartition::App));
        assert_eq!(entry_partition("# comment"), None);
        assert_eq!(entry_partition("   "), None);
    }

    #[test]
    fn meta_scope_parses_plain_list_and_dedupes() {
        let txt = "# from module\ncom.android.providers.media.module\n\n  system_server  \ncom.android.providers.media.module\n";
        let got = parse_meta_scope(txt).unwrap();
        assert_eq!(got, vec![
            "com.android.providers.media.module".to_string(),
            "system_server".to_string(),
        ]);
    }

    #[test]
    fn meta_scope_rejects_wildcards_and_empty() {
        assert_eq!(parse_meta_scope("*"), None);
        assert_eq!(parse_meta_scope("com.example.*"), None);
        assert_eq!(parse_meta_scope("# only comments\n\n"), None);
        let big: String = (0..300).map(|i| format!("com.example.p{i}\n")).collect();
        assert!(parse_meta_scope(&big).is_none());
    }

}
/// v0.6.0-R2 属性测试 2/5：三分区路由与元数据作用域。
///
/// 600 组随机 scope.list，固定种子 SplitMix64，零外部依赖、零联网。
#[cfg(test)]
mod prop_scope_tests {
    use super::*;

    struct Rng(u64);

    impl Rng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            if n == 0 { 0 } else { (self.next_u64() % n as u64) as usize }
        }
    }

    const POOL: [&str; 9] = [
        "system_server",
        "uid:1000",
        "com.android.providers.media.module",
        "com.google.android.providers.media.module",
        "com.example.app",
        "com.third.party",
        "uid:10123",
        "*",
        "com.example.*",
    ];

    fn random_entry(rng: &mut Rng) -> String {
        POOL[rng.below(POOL.len())].to_string()
    }

    #[test]
    fn prop_parse_meta_scope_rejects_wildcards_and_overflow() {
        for seed in 0..600u64 {
            let mut rng = Rng::new(0x5EED_0A60_0002 ^ seed);
            let lines = rng.below(330);
            let mut text = String::new();
            let mut logical: Vec<String> = Vec::new();
            for _ in 0..lines {
                match rng.below(5) {
                    0 => text.push_str("# 注释行，不应参与判定\n"),
                    1 => text.push('\n'),
                    _ => {
                        let e = random_entry(&mut rng);
                        text.push_str(&e);
                        text.push('\n');
                        if !logical.iter().any(|x| *x == e) {
                            logical.push(e);
                        }
                    }
                }
            }

            let parsed = parse_meta_scope(&text);
            let has_wildcard = logical.iter().any(|e| e.contains('*'));
            if has_wildcard {
                assert!(parsed.is_none(), "seed {seed}: 通配符必须整体拒绝");
            } else if logical.len() > 256 {
                assert!(parsed.is_none(), "seed {seed}: 超 256 条必须整体拒绝");
            } else if logical.is_empty() {
                assert!(parsed.is_none(), "seed {seed}: 空清单必须返回 None");
            } else {
                let got = parsed.expect("非通配、非空清单必须可解析");
                assert_eq!(got.len(), logical.len(), "seed {seed}: 去重口径变了");
                let mut seen = std::collections::HashSet::new();
                for e in &got {
                    assert!(!e.is_empty(), "seed {seed}: 空条目");
                    assert!(!e.contains('*'), "seed {seed}: 通配符漏出 {e}");
                    assert!(seen.insert(e.clone()), "seed {seed}: 重复条目 {e}");
                }
            }
        }
    }

    #[test]
    fn prop_partition_repair_rules_hold() {
        for seed in 0..800u64 {
            let mut rng = Rng::new(0x5EED_0A60_0022 ^ seed);
            let n = rng.below(8);
            let mut entries: Vec<String> = Vec::new();
            for _ in 0..n {
                entries.push(random_entry(&mut rng));
            }
            let non_empty: Vec<&String> =
                entries.iter().filter(|e| !e.trim().is_empty() && !e.trim().starts_with('#')).collect();

            let has_app = non_empty
                .iter()
                .any(|e| entry_partition(e) == Some(ScopePartition::App));
            let all_core = !non_empty.is_empty()
                && non_empty
                    .iter()
                    .all(|e| entry_partition(e) == Some(ScopePartition::CoreSystem));

            // 1) 含任意 App 分区条目的手工清单，绝不自动纠偏。
            if has_app {
                assert!(
                    !needs_auto_repair(ModuleCategory::MediaProvider, &entries),
                    "seed {seed}: App 条目被误判成可自动纠偏 {entries:?}"
                );
            }

            // 2) 全 CoreSystem 的 MediaProvider 清单必须判错位且可自动纠偏。
            if all_core {
                assert!(
                    scope_partition_conflict(ModuleCategory::MediaProvider, &entries).is_some(),
                    "seed {seed}: 全 core 列表未识别为错位 {entries:?}"
                );
                assert!(
                    needs_auto_repair(ModuleCategory::MediaProvider, &entries),
                    "seed {seed}: 全 core 列表未标记可纠偏 {entries:?}"
                );
            }

            // 3) 非 MediaProvider 类别永不自动纠偏。
            for category in [
                ModuleCategory::KeymintSystem,
                ModuleCategory::ApplistHide,
                ModuleCategory::SeccompFilter,
                ModuleCategory::Generic,
            ] {
                assert!(
                    !needs_auto_repair(category, &entries),
                    "seed {seed}: {category:?} 不应自动纠偏"
                );
            }

            // 4) 无条目时既不报错位也不纠偏。
            assert_eq!(scope_partition_conflict(ModuleCategory::MediaProvider, &[]), None);
            assert!(!needs_auto_repair(ModuleCategory::MediaProvider, &[]));
        }
    }

    #[test]
    fn tee_service_packages_are_never_auto_expanded() {
        assert!(is_tee_service_package("com.tencent.soter.soterserver"));
        assert!(is_tee_service_package("android.hardware.security.keymint-service"));
        assert!(is_tee_service_package("vendor.tee.server"));
        assert!(!is_tee_service_package("com.example.app"));
        assert!(!is_tee_service_package("uid:1000"));
        let scope = keymint_scope(true, &[
            "com.tencent.soter.soterserver".to_string(),
            "com.example.app".to_string(),
        ]);
        assert_eq!(scope, vec!["uid:1000".to_string(), "com.example.app".to_string()]);
        let ext = external_app_scope(true, &[
            "android.hardware.security.keymint-service".to_string(),
            "com.example.keep".to_string(),
        ]);
        assert_eq!(ext, vec!["com.example.keep".to_string()]);
    }
}
