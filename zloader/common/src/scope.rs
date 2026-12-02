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
}
