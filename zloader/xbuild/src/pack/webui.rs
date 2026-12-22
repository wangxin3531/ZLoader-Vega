//! 独立 WebUI 打包：直接拷贝/校验预构建的单文件 `webroot_src/index.html`。
//! 不再调用 wasm-pack / zld-webui-wasm，不向 HTML 注入版本号（版本统一由运行时 status JSON 提供）。

use std::path::Path;

pub fn build_webroot(module_dir: &str, _ver: &str, _legacy_ok: bool) -> Result<usize, String> {
    let src_dir = Path::new(module_dir).join("webroot_src");
    let src = src_dir.join("index.html");
    let html = std::fs::read_to_string(&src)
        .map_err(|e| format!("read webroot_src/index.html: {e}"))?;
    if html.trim().is_empty() {
        return Err("webroot_src/index.html is empty".into());
    }
    if html.contains("http://") || html.contains("https://") {
        return Err("webroot_src/index.html contains forbidden http:// or https:// literal".into());
    }
    if html.contains("<script src=") || html.contains("<link rel=\"stylesheet\" href=") || html.contains("<link rel='stylesheet' href=") {
        return Err("webroot_src/index.html must be single-file with no external script/style".into());
    }
    if html.contains("fetch(") || html.contains("XMLHttpRequest") {
        return Err("webroot_src/index.html must not use fetch/XHR".into());
    }
    if html.to_ascii_lowercase().contains("cdn") {
        return Err("webroot_src/index.html must not reference external CDN".into());
    }
    if html.contains("KernelSU") || html.contains("KSU") {
        return Err("webroot_src/index.html must not contain KernelSU/KSU wording".into());
    }
    if html.to_ascii_lowercase().contains("wasm") || html.contains("{{ZL_WASM_B64}}") {
        return Err("webroot_src/index.html still references legacy WASM webui".into());
    }
    let out_path = Path::new(module_dir).join("webroot").join("index.html");
    if let Some(p) = out_path.parent() {
        std::fs::create_dir_all(p).map_err(|e| format!("mkdir webroot: {e}"))?;
    }
    std::fs::write(&out_path, html.as_bytes()).map_err(|e| format!("write index.html: {e}"))?;
    Ok(html.len())
}
