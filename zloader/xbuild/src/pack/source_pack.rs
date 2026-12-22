//! 源码包：与双版本成品包共用同一份干净源码根，不包含构建产物、缓存、Git 元数据与密钥。

use std::collections::BTreeMap;
use std::path::Path;

use super::zip_builder::write_zip_with_level;

const EXCLUDE_PARTS: &[&str] = &[".git", "target", "__pycache__", ".android-keys", ".idea"];
/// 由 `xbuild pack` 构建生成、不属于源码的派生产物。
const EXCLUDE_RELS: &[&str] = &[
    "module/zloader/webroot/index.html",
];

fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, String)>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if p.is_dir() {
            if EXCLUDE_PARTS.contains(&name.as_str()) {
                continue;
            }
            walk(&p, base, out);
        } else if p.is_file() {
            if name.ends_with(".pyc") || name.ends_with(".zip") {
                continue;
            }
            let rel = p.strip_prefix(base).unwrap_or(&p).to_string_lossy().replace('\\', "/");
            if EXCLUDE_RELS.contains(&rel.as_str()) {
                continue;
            }
            out.push((rel, p.to_string_lossy().into_owned()));
        }
    }
}

/// 按打包版本写出 `ZLoader-Vega-source-<ver>.zip` 到 `out_dir`；返回 (文件数, 字节数, sha256)。
pub fn write_source_zip(src_root: &str, out_dir: &str, ver: &str) -> Result<(usize, u64, String), String> {
    let root = Path::new(src_root);
    let mut files: Vec<(String, String)> = Vec::new();
    for base in ["module", "zloader", "third_party", "tools"] {
        let p = root.join(base);
        if p.is_dir() {
            walk(&p, root, &mut files);
        }
    }
    for rel in [
        "update.json", "update-debug.json", "CHANGELOG.md", "README.md", "README_EN.md", "LICENSE",
        "docs/INVARIANTS.md", "docs/BUILTIN_CONTRACT.md",
    ] {
        files.push((rel.to_string(), root.join(rel).to_string_lossy().into_owned()));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (rel, path) in &files {
        let data = std::fs::read(path).map_err(|e| format!("source pack read {path}: {e}"))?;
        entries.insert(format!("ZLoader-Vega/{rel}"), data);
    }
    let out_path = Path::new(out_dir).join(format!("ZLoader-Vega-source-{ver}.zip"));
    let out_s = out_path.to_string_lossy().into_owned();
    write_zip_with_level(&out_s, &entries, &|n| {
        n.ends_with(".sh") || n.ends_with("META-INF/com/google/android/update-binary")
    }, 1)?;
    let bytes = std::fs::read(&out_path).map_err(|e| format!("source pack stat: {e}"))?;
    let sha = super::sha_manifest::sha256_hex(&bytes);
    Ok((entries.len(), bytes.len() as u64, sha))
}