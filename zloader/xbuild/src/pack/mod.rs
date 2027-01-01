//! `xbuild pack` / `xbuild audit`：纯 Rust Release 打包器与全量红队门禁。
//!
//! `--variant debug` 产出 `ZLoader-Vega-v0.6.5-139-<sha5>-debug.zip`
//! （versionCode=605，Cargo 启用 `loader/zld-debug` feature；v0.6.5-139 恢复动态版本串，
//! `<sha5>` 取载荷 SHA-256 前 5 位）。

pub mod checks;
pub mod dsl;
pub mod elf_audit;
pub mod sha_manifest;
pub mod source_pack;
pub mod webui;
pub mod webui_checks;

#[cfg(test)]
mod proptests;
pub mod zip_builder;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use dsl::Ctx;
use zip_builder::ZipContents;

const TEXT: &[&str] = &[
    "bin/on_scope_change.sh", "bin/reload_zloader.sh", "bin/common_lib.sh",
    "bin/env_detect.sh", "bin/export_diag.sh", "bin/seed_enabled_modules.sh",
    "bin/soft_reboot_prep.sh", "bin/early_boot_check.sh", "start_standalone.sh",
    "customize.sh", "post-fs-data.sh", "service.sh", "action.sh", "sepolicy.rule",
    "uninstall.sh", "module.prop", "webroot/index.html",
    "config/allow.list", "config/zygiskd.compat", "META-INF/com/google/android/update-binary",
    "META-INF/com/google/android/updater-script",
];

const EXEC: &[&str] = &[
    "bin/zloader", "bin/zl_scope_sync", "bin/on_scope_change.sh", "bin/reload_zloader.sh",
    "bin/env_detect.sh", "bin/export_diag.sh", "bin/seed_enabled_modules.sh",
    "bin/soft_reboot_prep.sh", "bin/early_boot_check.sh", "bin/common_lib.sh",
    "start_standalone.sh", "customize.sh", "post-fs-data.sh", "service.sh", "action.sh",
    "uninstall.sh", "META-INF/com/google/android/update-binary",
];

fn usage() -> &'static str {
    "usage:\n  xbuild pack [--src-root DIR] [--base-zip FILE] [--out FILE] [--variant normal|debug|both]\n              [--version VER] [--version-code CODE] [--target-arch arm64|x86_64]\n              [--skip-build] [--no-source] [--legacy-webui] [--quiet]\n  xbuild audit <zip> [--src-root DIR] [--variant normal|debug] [--version VER] [--version-code CODE] [--target-arch arm64|x86_64]"
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = args[i].strip_prefix(&format!("{name}=")) {
            return Some(rest.to_string());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

/// (variant_key, placeholder_version, default_version_code)
fn variant_spec(v: &str) -> Result<(&'static str, &'static str, &'static str), String> {
    match v {
        "debug" => Ok(("debug", "v0.6.5-139-00000-debug", "605")),
        "release" => Ok(("release", "v0.6.5-139-00000-release", "605")),
        _ => Err(format!("unsupported --variant {v} (v0.6.2 supports debug|release)")),
    }
}

/// v0.6.5-139：恢复动态版本串 `v0.6.5-139-<sha5>-<variant>`；
/// sha5 取打包载荷 `version_hash()` 前 5 位小写 hex，后缀保持小写。
fn dynamic_version(variant: &str, sha5: &str) -> String {
    format!("v0.6.5-139-{sha5}-{}", variant.to_ascii_lowercase())
}

/// 同步更新仓库根 update.json / update-debug.json 与 module.prop，保证源码包与审计自洽。
fn inject_workspace_metadata(src_root: &str, ver: &str, vcode: &str) -> Result<(), String> {
    let root = Path::new(src_root);
    let prop_path = root.join("module/zloader/module.prop");
    let prop = std::fs::read(&prop_path).map_err(|e| format!("read module.prop: {e}"))?;
    std::fs::write(&prop_path, rewrite_module_prop(&prop, ver, vcode))
        .map_err(|e| format!("write module.prop: {e}"))?;
    let manifest = format!(
        "{{\n  \"version\": \"{ver}\",\n  \"versionCode\": {vcode},\n  \"zipUrl\": \"https://github.com/wangxin3531/ZLoader-Vega/releases/download/{ver}/ZLoader-Vega-{ver}.zip\",\n  \"changelog\": \"https://raw.githubusercontent.com/wangxin3531/ZLoader-Vega/main/CHANGELOG.md\"\n}}\n"
    );
    for name in ["update.json", "update-debug.json"] {
        std::fs::write(root.join(name), manifest.as_bytes())
            .map_err(|e| format!("write {name}: {e}"))?;
    }
    Ok(())
}

fn infer_variant(ver: &str) -> &'static str {
    if ver.contains("debug") || ver.contains("DEBUG") { "debug" } else { "release" }
}

fn detect_src_root(args: &[String]) -> Result<String, String> {
    if let Some(v) = flag_val(args, "--src-root") {
        return Ok(v.trim_end_matches('/').to_string());
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    for cand in [cwd.clone(), cwd.parent().map(|p| p.to_path_buf()).unwrap_or_default()] {
        if cand.join("module/zloader").is_dir() && cand.join("zloader/Cargo.toml").is_file() {
            return Ok(cand.to_string_lossy().into_owned());
        }
        if cand.join("module/zloader").is_dir() && cand.join("Cargo.toml").is_file() && cand.file_name().map(|n| n == "zloader").unwrap_or(false) {
            if let Some(p) = cand.parent() {
                return Ok(p.to_string_lossy().into_owned());
            }
        }
    }
    let p = PathBuf::from(".");
    let abs = p.canonicalize().map_err(|e| e.to_string())?;
    for cand in [abs.clone(), abs.parent().unwrap_or(&abs).to_path_buf()] {
        if cand.join("module/zloader").is_dir() {
            return Ok(cand.to_string_lossy().into_owned());
        }
    }
    Err("cannot locate source root (use --src-root)".into())
}

fn default_base_zip(src_root: &str) -> Option<String> {
    if let Ok(v) = std::env::var("ZL_BASE_ZIP") {
        if Path::new(&v).is_file() {
            return Some(v);
        }
    }
    let root = Path::new(src_root);
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.clone());
        if let Some(p) = cwd.parent() {
            dirs.push(p.to_path_buf());
        }
    }
    dirs.push(root.to_path_buf());
    if let Some(p) = root.parent() {
        dirs.push(p.to_path_buf());
        if let Some(pp) = p.parent() {
            dirs.push(pp.to_path_buf());
        }
    }
    for dir in &dirs {
        for name in ["ZLoader-Vega-ZLD-100.zip", "ZLoader-Vega-v0.5.9.zip"] {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand.canonicalize().unwrap_or(cand).to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn module_prop_field(module_dir: &Path, key: &str) -> Option<String> {
    let txt = std::fs::read_to_string(module_dir.join("module.prop")).ok()?;
    for line in txt.lines() {
        if let Some(v) = line.strip_prefix(&format!("{key}=")) {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn rewrite_module_prop(data: &[u8], ver: &str, vcode: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(data).into_owned();
    let re_v = regex::Regex::new(r"(?m)^version=.*$").unwrap();
    let re_c = regex::Regex::new(r"(?m)^versionCode=.*$").unwrap();
    let re_u = regex::Regex::new(r"(?m)^updateJson=.*$").unwrap();
    let text = re_v.replace_all(&text, format!("version={ver}").as_str()).into_owned();
    let text = re_c.replace_all(&text, format!("versionCode={vcode}").as_str()).into_owned();
    let manifest = if infer_variant(ver) == "debug" { "update-debug.json" } else { "update.json" };
    let update_json = format!("https://raw.githubusercontent.com/wangxin3531/ZLoader-Vega/main/{manifest}");
    re_u.replace_all(&text, format!("updateJson={update_json}").as_str()).into_owned().into_bytes()
}

fn is_exec(name: &str) -> bool {
    EXEC.contains(&name)
}

// ---------------- 构建 ----------------
fn stash_dir(src_root: &str, variant: &str) -> PathBuf {
    Path::new(src_root).join("zloader/target/variants").join(variant)
}

fn build_arm64(src_root: &str, debug: bool) -> Result<(), String> {
    println!("[*] build arm64 userspace (release, variant={})", if debug { "debug/zld-debug" } else { "normal" });
    let zl = Path::new(src_root).join("zloader");
    let st = Command::new("bash")
        .arg("scripts/build_linux.sh")
        .args(["userspace", "release"])
        .current_dir(&zl)
        .env("ZL_ZLDEBUG", if debug { "1" } else { "0" })
        .status()
        .map_err(|e| format!("spawn build_linux.sh: {e}"))?;
    if !st.success() {
        return Err(format!("build_linux.sh failed: {:?}", st.code()));
    }
    Ok(())
}

fn build_arm32(src_root: &str) -> Result<(), String> {
    println!("[*] build arm32 lsposed-loader (release)");
    let zl = Path::new(src_root).join("zloader");
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/user".into());
    let pre = format!("{home}/toolchains/android-sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/linux-x86_64/bin");
    let cargo = format!("{home}/toolchains/cargo/bin/cargo");
    let cargo = if Path::new(&cargo).is_file() { cargo } else { "cargo".to_string() };
    let path_env = format!("{home}/toolchains/cargo/bin:{pre}:{}", std::env::var("PATH").unwrap_or_default());
    let rustflags = "-C link-arg=--target=armv7a-linux-androideabi26 -C link-arg=-Wl,--rosegment -C link-arg=-Wl,-z,max-page-size=16384";
    let st = Command::new(&cargo)
        .args([
            "build", "--release", "--offline", "-Z", "build-std=std,panic_abort",
            "--target", "armv7-linux-androideabi", "-p", "lsposed-loader",
        ])
        .current_dir(&zl)
        .env("PATH", &path_env)
        .env("RUSTUP_TOOLCHAIN", "nightly-2024-09-01")
        .env("RUSTUP_HOME", format!("{home}/toolchains/rustup"))
        .env("CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER", format!("{pre}/armv7a-linux-androideabi26-clang"))
        .env("CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_AR", format!("{pre}/llvm-ar"))
        .env("CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS", rustflags)
        .env("CC_armv7_linux_android", format!("{pre}/armv7a-linux-androideabi26-clang"))
        .env("AR_armv7_linux_android", format!("{pre}/llvm-ar"))
        .env("PROJECT_ROOT", &zl)
        .env("EBPF_TARGET", "bpfel-unknown-none")
        .env("PROFILE", "release")
        .status()
        .map_err(|e| format!("spawn arm32 cargo: {e}"))?;
    if !st.success() {
        return Err(format!("arm32 build failed: {:?}", st.code()));
    }
    Ok(())
}

fn stash_arm64_artifacts(src_root: &str, variant: &str) -> Result<(), String> {
    let rel = Path::new(src_root).join("zloader/target/aarch64-linux-android/release");
    let dst = stash_dir(src_root, variant);
    std::fs::create_dir_all(&dst).map_err(|e| e.to_string())?;
    for f in ["zloader", "liblsposed_loader.so"] {
        let src = rel.join(f);
        if src.is_file() {
            std::fs::copy(&src, dst.join(f)).map_err(|e| format!("stash {f}: {e}"))?;
        }
    }
    for req in ["zloader", "liblsposed_loader.so"] {
        if !dst.join(req).is_file() {
            return Err(format!("missing built artifact {req} after arm64 build"));
        }
    }
    Ok(())
}

fn a64_artifact_dir(src_root: &str, variant: &str) -> PathBuf {
    let st = stash_dir(src_root, variant);
    if st.join("zloader").is_file() {
        st
    } else {
        Path::new(src_root).join("zloader/target/aarch64-linux-android/release")
    }
}

// ---------------- 组装 ----------------
const STALE_BASE_KEYS: &[&str] = &[
    "bin/zl_companion",
    "bin/zygiskd",
    "lib/libzygisk_compat.so",
    "lib/libzygisk_compat32.so",
];


/// 组装未写入最终版本号与 verify.* 的载荷；调用方据此计算确定性版本哈希。
fn assemble_payload(
    src_root: &str,
    base: &ZipContents,
    vcode: &str,
    a64_dir: &Path,
    placeholder_ver: &str,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let root = Path::new(src_root);
    let module = root.join("module/zloader");
    let mut new: BTreeMap<String, Vec<u8>> = base.entries.clone();
    for k in STALE_BASE_KEYS {
        new.remove(*k);
    }

    let bins: [(&str, PathBuf); 4] = [
        ("bin/zloader", a64_dir.join("zloader")),
        ("bin/zl_scope_sync", module.join("bin/zl_scope_sync")),
        ("lib/liblsposed_loader.so", a64_dir.join("liblsposed_loader.so")),
        ("lib/liblsposed_loader32.so", root.join("zloader/target/armv7-linux-androideabi/release/liblsposed_loader.so")),
    ];
    for (name, p) in &bins {
        let data = std::fs::read(p).map_err(|e| format!("read bin {name} <- {}: {e}", p.display()))?;
        new.insert(name.to_string(), data);
    }
    for name in TEXT {
        let p = module.join(name);
        let mut data = std::fs::read(&p).map_err(|e| format!("read text {name} <- {}: {e}", p.display()))?;
        if *name == "module.prop" {
            data = rewrite_module_prop(&data, placeholder_ver, vcode);
        }
        new.insert(name.to_string(), data);
    }
    for name in ["LICENSE", "THIRD_PARTY_NOTICES.md"] {
        let p = root.join(name);
        let data = std::fs::read(&p).map_err(|e| format!("read root notice {name} <- {}: {e}", p.display()))?;
        new.insert(name.to_string(), data);
    }
    Ok(new)
}

fn finalize_entries(
    payload: &mut BTreeMap<String, Vec<u8>>,
    ver: &str,
    vcode: &str,
) -> (BTreeMap<String, Vec<u8>>, BTreeMap<String, u32>) {
    // 最终 module.prop 重新写入 ver/vcode（不影响确定性哈希：version= 行被规范化剔除）。
    if let Some(orig) = payload.get("module.prop").cloned() {
        payload.insert("module.prop".to_string(), rewrite_module_prop(&orig, ver, vcode));
    }
    let verify = sha_manifest::build_verify(payload);
    payload.insert("verify.sha256".to_string(), verify.into_bytes());
    let meta = sha_manifest::build_verify_meta(payload);
    payload.insert("verify.meta.sha256".to_string(), meta.into_bytes());

    let mut attrs = BTreeMap::new();
    for n in payload.keys() {
        let mode = if is_exec(n) { 0o755u32 } else { 0o644u32 };
        attrs.insert(n.clone(), (0o100000u32 | mode) << 16);
    }
    (payload.clone(), attrs)
}

#[allow(clippy::too_many_arguments)]
fn run_checks(
    src_root: &str,
    entries: BTreeMap<String, Vec<u8>>,
    attrs: BTreeMap<String, u32>,
    out_zip: &str,
    ver: &str,
    vcode: &str,
    variant: &str,
    target_arch: &str,
    a64_dir: &Path,
    arm32_dir: &Path,
    quiet: bool,
) -> Result<usize, String> {
    let mut c = Ctx::new(src_root, entries, attrs, out_zip, ver, vcode);
    c.variant = variant.to_string();
    c.target_arch = target_arch.to_string();
    c.a64 = a64_dir.to_string_lossy().into_owned();
    c.arch64 = c.a64.clone();
    c.arm32 = arm32_dir.to_string_lossy().into_owned();
    c.quiet = quiet;
    let _prof = std::env::var_os("ZL_PROF").is_some();
    let t_one = std::time::Instant::now();
    checks::run(&mut c)?;
    if _prof { eprintln!("[prof] checks::run done in {:?}", t_one.elapsed()); }
    let t_two = std::time::Instant::now();
    webui_checks::extra_checks(&mut c);
    if _prof { eprintln!("[prof] extra_checks done in {:?}", t_two.elapsed()); }
    let total = c.total;
    if !c.fails.is_empty() {
        println!("!! {} FAILED:", c.fails.len());
        for f in &c.fails {
            println!("   - {f}");
        }
        return Err(format!("{} assertions failed", c.fails.len()));
    }
    println!("[*] all assertions passed ({total})");
    Ok(total)
}

fn cmd_pack(args: &[String]) -> Result<i32, String> {
    let src_root = detect_src_root(args)?;
    let module_dir = Path::new(&src_root).join("module/zloader");
    let target_arch = flag_val(args, "--target-arch").unwrap_or_else(|| "arm64".to_string());
    let skip_build = has_flag(args, "--skip-build");
    let quiet = has_flag(args, "--quiet");
    let legacy_webui = has_flag(args, "--legacy-webui");

    let variant_req = flag_val(args, "--variant").unwrap_or_else(|| {
        let src_v = module_prop_field(&module_dir, "version").unwrap_or_default();
        infer_variant(&src_v).to_string()
    });
    if variant_req == "both" {
        return Err("--variant both is not supported; build debug and release separately".into());
    }
    let (key, _, _) = variant_spec(&variant_req)?;
    let variants: Vec<&'static str> = vec![key];
    let single_variant = variants.len() == 1;

    let base_path = match flag_val(args, "--base-zip") {
        Some(v) => v,
        None => default_base_zip(&src_root).ok_or_else(|| "cannot locate base zip (use --base-zip)".to_string())?,
    };
    let base = zip_builder::read_zip(&base_path)?;
    let base_dir = Path::new(&base_path).parent().unwrap_or(Path::new(".")).to_path_buf();

    println!("[*] src_root   = {src_root}");
    println!("[*] base_zip   = {base_path}");
    if target_arch != "arm64" && !skip_build {
        return Err(format!("unsupported --target-arch {target_arch} for auto build; use --skip-build"));
    }

    if !skip_build {
        build_arm32(&src_root)?;
    }

    let mut last_out_dir = String::from(".");
    let mut last_ver = String::new();
    for variant in &variants {
        let (_k, placeholder_ver, def_code) = variant_spec(variant)?;
        let version_override = if single_variant { flag_val(args, "--version") } else { None };
        let vcode = if single_variant {
            flag_val(args, "--version-code").unwrap_or_else(|| def_code.to_string())
        } else {
            def_code.to_string()
        };

        if !skip_build {
            build_arm64(&src_root, *variant == "debug")?;
            stash_arm64_artifacts(&src_root, variant)?;
        }
        let a64_dir = a64_artifact_dir(&src_root, variant);
        if !a64_dir.join("zloader").is_file() {
            return Err(format!("missing arm64 artifact for variant {variant}: {}", a64_dir.display()));
        }
        let web_len = webui::build_webroot(&module_dir.to_string_lossy(), "", legacy_webui)?;
        println!("[*] webroot/index.html = {web_len} B (variant={variant})");

        let mut payload = assemble_payload(&src_root, &base, &vcode, &a64_dir, placeholder_ver)?;
        let payload_hash = sha_manifest::version_hash(&payload);
        let ver = version_override.unwrap_or_else(|| dynamic_version(variant, &payload_hash));
        let (entries, attrs) = finalize_entries(&mut payload, &ver, &vcode);
        inject_workspace_metadata(&src_root, &ver, &vcode)?;
        let out_zip = if single_variant && flag_val(args, "--out").is_some() {
            flag_val(args, "--out").unwrap()
        } else {
            base_dir.join(format!("ZLoader-Vega-{ver}.zip")).to_string_lossy().into_owned()
        };
        let out_dir = Path::new(&out_zip).parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
        let out_dir_s = if out_dir.as_os_str().is_empty() { ".".to_string() } else { out_dir.to_string_lossy().into_owned() };
        last_out_dir = out_dir_s.clone();
        last_ver = ver.clone();
        println!("[*] pack variant={variant} version={ver} versionCode={vcode} arch={target_arch} -> {out_zip}");
        println!("[*] version hash source = sorted 22 resident static protected payload bytes sha256[..5]={payload_hash}");

        zip_builder::write_zip(&out_zip, &entries, &|n| is_exec(n))?;
        let written = std::fs::read(&out_zip).map_err(|e| e.to_string())?;
        println!("[*] wrote {out_zip}  {} B  sha256={}", written.len(), sha_manifest::sha256_hex(&written));

        let arm32_dir = Path::new(&src_root).join("zloader/target/armv7-linux-androideabi/release");
        run_checks(
            &src_root, entries, attrs, &out_zip, &ver, &vcode, variant, &target_arch,
            &a64_dir, &arm32_dir, quiet,
        )?;
    }

    if !has_flag(args, "--no-source") {
        let (files, bytes, sha) = source_pack::write_source_zip(&src_root, &last_out_dir, &last_ver)?;
        println!("[*] wrote {last_out_dir}/ZLoader-Vega-source-{last_ver}.zip  {bytes} B  files={files}  sha256={sha}");
    }
    Ok(0)
}

fn cmd_audit(args: &[String]) -> Result<i32, String> {
    let mut zip: Option<String> = None;
    let mut i = 1usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--src-root" || a == "--variant" || a == "--version" || a == "--version-code" || a == "--target-arch" {
            i += 2;
            continue;
        }
        if a.starts_with("--") {
            i += 1;
            continue;
        }
        zip = Some(a.clone());
        break;
    }
    let zip = zip.ok_or_else(|| "audit: missing <zip>".to_string())?;
    let src_root = detect_src_root(args)?;
    let module_dir = Path::new(&src_root).join("module/zloader");
    let target_arch = flag_val(args, "--target-arch").unwrap_or_else(|| "arm64".to_string());
    let zc = zip_builder::read_zip(&zip)?;
    let vt = String::from_utf8_lossy(zc.entries.get("verify.sha256").ok_or("missing verify.sha256")?).into_owned();
    let mt = String::from_utf8_lossy(zc.entries.get("verify.meta.sha256").ok_or("missing verify.meta.sha256")?).into_owned();
    if let Err(e) = sha_manifest::verify_package(&zc.entries, &vt, &mt) {
        println!("!! manifest verify failed: {e}");
        return Ok(1);
    }
    println!("[*] manifest verify ok ({} entries)", zc.entries.len());

    let pkg_prop = zc.entries.get("module.prop")
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let pkg_field = |key: &str| -> Option<String> {
        pkg_prop.lines().find_map(|l| l.strip_prefix(&format!("{key}=")).map(|v| v.trim().to_string()))
    };
    let ver = flag_val(args, "--version")
        .or_else(|| pkg_field("version"))
        .or_else(|| module_prop_field(&module_dir, "version"))
        .unwrap_or_default();
    let vcode = flag_val(args, "--version-code")
        .or_else(|| pkg_field("versionCode"))
        .or_else(|| module_prop_field(&module_dir, "versionCode"))
        .unwrap_or_default();
    let variant = flag_val(args, "--variant").unwrap_or_else(|| infer_variant(&ver).to_string());
    variant_spec(&variant)?;

    let a64_dir = a64_artifact_dir(&src_root, &variant);
    let arm32_dir = Path::new(&src_root).join("zloader/target/armv7-linux-androideabi/release");
    let total = run_checks(
        &src_root, zc.entries, zc.attrs, &zip, &ver, &vcode, &variant, &target_arch,
        &a64_dir, &arm32_dir, has_flag(args, "--quiet"),
    )?;
    let _ = total;
    Ok(0)
}

pub fn run_cli(args: &[String]) -> i32 {
    let r = match args.first().map(|s| s.as_str()) {
        Some("pack") => cmd_pack(args),
        Some("audit") => cmd_audit(args),
        _ => Err(usage().to_string()),
    };
    match r {
        Ok(code) => code,
        Err(e) => {
            eprintln!("!! {e}");
            1
        }
    }
}