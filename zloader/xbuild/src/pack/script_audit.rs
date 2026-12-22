//! Shell 脚本静态门禁辅助（语法检查 + 禁止字面量扫描）。
//! 详细逐条断言在 `checks.rs` 中，这里提供 `xbuild audit` 可复用的独立入口。

use std::process::Command;

/// `sh -n <path>`：返回 Err(stderr 摘要) 表示语法不通过。
pub fn sh_syntax(path: &str) -> Result<(), String> {
    let out = Command::new("sh").arg("-n").arg(path).output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).chars().take(160).collect())
    }
}

/// 按禁止正则表扫描文本，返回命中列表（行号从 1 起）。
pub fn forbidden_hits(text: &str, patterns: &[&str]) -> Vec<String> {
    let mut hits = Vec::new();
    let compiled: Vec<regex::Regex> = patterns.iter().filter_map(|p| regex::Regex::new(p).ok()).collect();
    for (i, line) in text.lines().enumerate() {
        for re in &compiled {
            if re.is_match(line) {
                hits.push(format!("{}: {}", i + 1, line.trim()));
                break;
            }
        }
    }
    hits
}