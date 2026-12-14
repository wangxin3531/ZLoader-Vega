use std::env;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{bail, Context, Result};
use glob::glob;
use log::debug;

use crate::BuildConfigs;
use crate::ext::Also;

fn find_ar(android_ndk: &str) -> Result<String> {
    Ok(
        glob(&format!("{android_ndk}/toolchains/llvm/prebuilt/*/bin/llvm-ar"))?
            .last()
            .context("couldn't find llvm-ar")??
            .to_str().unwrap()
            .into()
    )
}

fn find_linker(android_ndk: &str, target: &str) -> Result<String> {
    Ok(
        glob(&format!("{android_ndk}/toolchains/llvm/prebuilt/*/bin/{target}*-clang"))?
            .last()
            .context(format!("couldn't find {target}-clang"))??
            .to_str().unwrap()
            .into()
    )
}

fn build_userspace(build_configs: &BuildConfigs) -> Result<()> {
    let android_ndk = env::var("ANDROID_NDK").context("failed to read environment variable: ANDROID_NDK")?;
    let android_ndk = android_ndk.trim_end_matches('/');

    let target_triple = build_configs.target.to_uppercase().replace('-', "_");

    let ar = &find_ar(android_ndk)?;
    let linker = &find_linker(android_ndk, &build_configs.target)?;

    // v0.6.0：PATHEXT 只在 Windows 宿主存在，Linux 构建机读到空串时不能拼出
    // 尾随冒号（那会把空路径塞进 PATH，命令解析行为随 shell 不同而漂移）。
    let path_env = match option_env!("PATHEXT").filter(|v| !v.is_empty()) {
        Some(extra) => format!("{}:{}", env::var("PATH")?, extra),
        None => env::var("PATH")?,
    };

    let code = Command::new(env!("CARGO"))
        .current_dir(env!("PROJECT_ROOT"))
        .arg("build")
        .args(["--target", &build_configs.target])
        .also(|cmd| if build_configs.release { cmd.arg("--release"); })
        .env(format!("CARGO_TARGET_{}_AR", target_triple), ar)
        .env(format!("CARGO_TARGET_{}_LINKER", target_triple), linker)
        .env("PROFILE", build_configs.profile())
        .env("PATH", path_env)
        .status()?
        .code().unwrap();

    if code != 0 {
        bail!("build loader: cargo command failed with code {code}");
    }

    Ok(())
}

fn build_ebpf(build_configs: &BuildConfigs) -> Result<()> {
    let arch = build_configs.target.split('-').next().context("failed to find target arch")?;
    let project_dir = PathBuf::from(env!("PROJECT_ROOT")).join("loader/ebpf");

    let mut rustflags = format!("--cfg ebpf_target_arch=\"{arch}\" ");

    if build_configs.release {
        rustflags.push_str("--cfg is_debug");
    }

    // v0.2.1：同一套源码产出两份字节码 —— 默认 RingBuf 与 perf-channel 备选。
    // 产物统一落到 target/<EBPF_TARGET>/<PROFILE>/zloader-ebpf-{ringbuf,perf}，
    // userspace 直接 include_bytes，加载期按内核能力选择。
    let out_dir = PathBuf::from(env!("PROJECT_ROOT"))
        .join("target")
        .join(env!("EBPF_TARGET"))
        .join(build_configs.profile());

    for (feature, name) in [("", "zloader-ebpf-ringbuf"), ("perf-channel", "zloader-ebpf-perf")] {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(&project_dir)
            .env_remove("RUSTUP_TOOLCHAIN")
            .env("CARGO_CFG_BPF_TARGET_ARCH", arch)
            .arg("build")
            .args(["--target", env!("EBPF_TARGET")])
            .arg("-Z")
            .arg("build-std=core")
            .also(|cmd| if build_configs.release { cmd.arg("--release"); })
            .also(|cmd| if !feature.is_empty() { cmd.args(["--features", feature]); })
            .also(|cmd| debug!("exec: cargo {:?}", cmd.get_args()))
            .env("RUSTFLAGS", rustflags.clone());

        let code = cmd.status()?.code().unwrap();
        if code != 0 {
            bail!("build zygote_monitor ({name}): cargo command failed with code {code}");
        }

        let built = out_dir.join("zloader-ebpf");
        if !built.exists() {
            bail!("eBPF output missing: {}", built.display());
        }
        std::fs::copy(&built, out_dir.join(name))
            .with_context(|| format!("copy eBPF variant {name}"))?;
    }

    Ok(())
}

fn build_modules(build_configs: &BuildConfigs) -> Result<()> {
    let makefiles: Vec<_> = glob(&format!("{}/**/Makefile.toml", env!("PROJECT_ROOT")))?
        .flatten()
        .collect();

    for makefile in makefiles {
        Command::new(env!("CARGO"))
            .current_dir(makefile.parent().unwrap())
            .arg("make")
            .env("PROFILE", build_configs.profile())
            .env("TARGET", &build_configs.target)
            .status()?;
    }
    
    Ok(())
}

pub fn build_project(build_configs: &BuildConfigs) -> Result<()> {
    build_ebpf(build_configs)?;
    build_userspace(build_configs)?;
    build_modules(build_configs)?;
    Ok(())
}
