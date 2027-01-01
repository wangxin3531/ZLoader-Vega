//! 防篡改双清单（v0.6.1 热修复）：
//! - `verify.sha256`：22 个常驻只读静态载荷（加密盲化+随机盐+乱序+去路径）；
//! - `verify.meta.sha256`：3 个刷入期安装器条目（2 个 META-INF 引导文件 + customize.sh）。
//!
//! 盲化公式：`sha256(f"{SALT}:{rel_path}:{raw_sha256}\n")`。清单本身不包含任何
//! 路径、文件名或空格，只含首行 salt 与 22 行纯 64 位小写 hex。

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use sha2::{Digest, Sha256};

/// 运行期常驻受保护只读静态载荷数量（定制脚本 customize.sh 归入刷入期 meta 清单）。
pub const PROTECTED_COUNT: usize = 22;
/// 刷入期安装器保护条目数量（2 条 META-INF + customize.sh）。
pub const META_PROTECTED_COUNT: usize = 3;

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    format!("{:x}", h.finalize())
}

pub fn is_meta(name: &str) -> bool {
    name.starts_with("META-INF/")
}

pub fn is_verify(name: &str) -> bool {
    name == "verify.sha256" || name == "verify.meta.sha256"
}

/// 刷入期安装器保护对象：META-INF 引导文件与一次性 customize.sh。
pub fn is_install_meta(name: &str) -> bool {
    (is_meta(name) && !is_verify(name)) || name == "customize.sh"
}

/// 运行期可变/安装器白名单：打包、刷入与 Rust 运行时三端同源跳过。
pub fn is_variable_path(name: &str) -> bool {
    is_verify(name)
        || matches!(
            name,
            "customize.sh"
                | "module.prop"
                | ".module.prop.tmp"
                | "config/allow.list"
                | "disable"
                | "remove"
                | "update"
                | "skip_mount"
        )
}

fn protected_items(entries: &BTreeMap<String, Vec<u8>>) -> Vec<(&String, &Vec<u8>)> {
    entries
        .iter()
        .filter(|(n, _)| !is_meta(n) && !is_variable_path(n))
        .collect()
}

/// 22 个常驻静态载荷按路径排序后，按字节流拼接计算 SHA-256 前 5 位。
pub fn version_hash(entries: &BTreeMap<String, Vec<u8>>) -> String {
    let mut h = Sha256::new();
    for (name, data) in protected_items(entries) {
        let _ = name;
        h.update(data);
    }
    format!("{:x}", h.finalize()).chars().take(5).collect()
}

/// 单测用版本串：v0.6.5-139 恢复 `v0.6.5-139-<sha5>-release`（sha5 为载荷前 5 位）。
#[cfg(test)]
pub fn version_string(entries: &BTreeMap<String, Vec<u8>>) -> String {
    format!("v0.6.5-139-{}-release", version_hash(entries))
}

fn random_u16() -> u16 {
    let mut bytes = [0u8; 2];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut bytes).is_ok() {
            return u16::from_le_bytes(bytes);
        }
    }
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let x = t ^ ((std::process::id() as u64) << 32) ^ 0x9e3779b97f4a7c15;
    let mut h = Sha256::new();
    h.update(x.to_le_bytes());
    let out = h.finalize();
    u16::from_le_bytes([out[0], out[1]])
}

fn random_salt_hex() -> String {
    let mut bytes = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut bytes).is_ok() {
            let mut s = String::with_capacity(32);
            for b in bytes {
                s.push_str(&format!("{b:02x}"));
            }
            return s;
        }
    }
    // 极端环境兜底：由高分辨率时钟与随机数拼出 16 字节，仍保证 32 位小写 hex。
    let mut h = Sha256::new();
    for i in 0..4u16 {
        h.update(random_u16().to_le_bytes());
        h.update(format!("{}:{}:{}", std::process::id(), i, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)).as_bytes());
    }
    let out = h.finalize();
    out[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// 盲化单条：`sha256("{salt}:{rel_path}:{raw_sha256}\n")`。
pub fn blind_hash(salt: &str, rel_path: &str, data: &[u8]) -> String {
    let raw = sha256_hex(data);
    sha256_hex(format!("{salt}:{rel_path}:{raw}\n").as_bytes())
}

/// 载荷盲化清单：仅覆盖静态只读载荷（跳过运行期可变白名单与 META-INF/），
/// 使用 CSPRNG 盐、CSPRNG Fisher-Yates 乱序，输出去路径纯 hex。
pub fn build_verify(entries: &BTreeMap<String, Vec<u8>>) -> String {
    let salt = random_salt_hex();
    // 保证 salt 严格 32 位小写 hex。
    let salt = if salt.len() == 32 && salt.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        salt
    } else {
        "0123456789abcdef0123456789abcdef".to_string()
    };
    let items = protected_items(entries);
    let mut rows: Vec<String> = items
        .iter()
        .map(|(name, data)| blind_hash(&salt, name, data))
        .collect();
    if rows.len() > 1 {
        for i in (1..rows.len()).rev() {
            let j = (random_u16() as usize) % (i + 1);
            rows.swap(i, j);
        }
    }
    let mut out = format!("# salt:{salt}\n");
    for row in rows {
        out.push_str(&row);
        out.push('\n');
    }
    out
}

fn manifest_lines(entries: &BTreeMap<String, Vec<u8>>, pick: &dyn Fn(&str) -> bool) -> String {
    let items: Vec<(&String, &Vec<u8>)> = entries.iter().filter(|(n, _)| pick(n)).collect();
    if items.is_empty() {
        return String::new();
    }
    let mut s = String::new();
    for (n, d) in items {
        s.push_str(&format!("{}  {}\n", sha256_hex(d), n));
    }
    s
}

/// 刷入期清单：覆盖 2 个 META-INF 引导文件与 customize.sh（共 3 条）。
pub fn build_verify_meta(entries: &BTreeMap<String, Vec<u8>>) -> String {
    manifest_lines(entries, &is_install_meta)
}

fn parse_manifest(text: &str) -> Result<Vec<(String, String)>, String> {
    if text.contains('\r') {
        return Err("manifest contains CR".into());
    }
    let mut rows = Vec::new();
    for (i, ln) in text.split('\n').enumerate() {
        if ln.is_empty() {
            continue;
        }
        let Some((hash, name)) = ln.split_once("  ") else {
            return Err(format!("line {}: missing two-space separator", i + 1));
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("line {}: bad sha256", i + 1));
        }
        rows.push((hash.to_string(), name.to_string()));
    }
    Ok(rows)
}

/// 解析盲化 `verify.sha256`：首行 `# salt:<32hex>`，随后恰好 22 行纯 64 位小写 hex。
pub fn parse_blinded_verify(text: &str) -> Result<(String, Vec<String>), String> {
    if text.contains('\r') {
        return Err("verify.sha256 contains CR".into());
    }
    let body = text.strip_suffix('\n').ok_or("verify.sha256 must end with LF")?;
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.len() != PROTECTED_COUNT + 1 {
        return Err(format!("verify.sha256 expects {} lines, got {}", PROTECTED_COUNT + 1, lines.len()));
    }
    let salt = lines[0]
        .strip_prefix("# salt:")
        .ok_or("verify.sha256 line 1 must be # salt:<32hex>")?;
    if salt.len() != 32 || !salt.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err("verify.sha256 bad salt".into());
    }
    let mut rows = Vec::with_capacity(PROTECTED_COUNT);
    let mut seen = BTreeSet::new();
    for (i, ln) in lines.iter().skip(1).enumerate() {
        if ln.len() != 64 || !ln.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return Err(format!("verify.sha256 row {} is not 64 lowercase hex", i + 1));
        }
        if ln.contains('/') || ln.contains(' ') {
            return Err(format!("verify.sha256 row {} leaks path/whitespace", i + 1));
        }
        if !seen.insert((*ln).to_string()) {
            return Err(format!("verify.sha256 duplicate row {}", i + 1));
        }
        rows.push((*ln).to_string());
    }
    Ok((salt.to_string(), rows))
}

/// 反向校验：盲化清单必须恰好覆盖 22 个常驻静态只读载荷且逐条盲化匹配；
/// 刷入期清单必须覆盖 3 条安装器条目并逐条明文匹配。任何篡改、CRLF、遗漏/新增受保护条目都会失败。
pub fn verify_package(
    entries: &BTreeMap<String, Vec<u8>>,
    verify_text: &str,
    meta_text: &str,
) -> Result<(), String> {
    let (salt, rows) = parse_blinded_verify(verify_text)?;
    let protected = protected_items(entries);
    if protected.len() != PROTECTED_COUNT {
        return Err(format!("protected payload count {} != {}", protected.len(), PROTECTED_COUNT));
    }
    let row_set: BTreeSet<String> = rows.iter().cloned().collect();
    let mut matched = BTreeSet::new();
    for (name, data) in &protected {
        let blinded = blind_hash(&salt, name, data);
        if !row_set.contains(&blinded) {
            return Err(format!("verify.sha256 mismatch or missing protected entry: {name}"));
        }
        matched.insert(blinded);
    }
    if matched.len() != rows.len() {
        return Err("verify.sha256 contains extra/unmatched rows".into());
    }

    let metas: BTreeSet<String> = entries.keys().filter(|n| is_install_meta(n)).cloned().collect();
    if metas.len() != META_PROTECTED_COUNT {
        return Err(format!("installer payload count {} != {}", metas.len(), META_PROTECTED_COUNT));
    }
    let mrows = parse_manifest(meta_text)?;
    let mut mseen = BTreeSet::new();
    for (hash, name) in &mrows {
        if !is_install_meta(name) {
            return Err(format!("verify.meta.sha256 has non-installer entry {name}"));
        }
        if !mseen.insert(name.clone()) {
            return Err(format!("verify.meta.sha256 duplicate entry {name}"));
        }
        let Some(data) = entries.get(name) else {
            return Err(format!("verify.meta.sha256 lists missing entry {name}"));
        };
        if &sha256_hex(data) != hash {
            return Err(format!("meta sha256 mismatch for {name}"));
        }
    }
    let mmissing: Vec<&String> = metas.iter().filter(|n| !mseen.contains(*n)).collect();
    if !mmissing.is_empty() {
        return Err(format!("verify.meta.sha256 missing {}", mmissing[0]));
    }
    Ok(())
}
