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
        if !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    }
    out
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

}
