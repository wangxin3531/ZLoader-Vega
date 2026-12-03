# ZLoader-Vega

**English** | [中文](README.zh-CN.md)

**Process-level Zygisk API v4/v5 injection runtime for Android 12–17**  

(`arm64-v8a` / `armeabi-v7a`, Linux Kernel 5.10–6.x)

## Features

- **Pure tracepoint engine** — process creation is observed through eBPF `tracepoint` with a stack trampoline, so no code-page breakpoint is ever written into the target. (`use_uprobe.flag` reverts to the legacy `uprobe` engine when needed.)
- **Accurate process identity** — resolves `nice_name` and `app_data_dir` for system processes and `sharedUserId` apps (`uid < 10000`).
- **Zygisk API v4/v5 compatible** — standard Zygisk modules load unmodified; the compatibility layer follows the upstream `ApiTable` layout.
- **Non-intrusive runtime status** — the module reports live state through a dynamic `module.prop` indicator (`[✅ Active | tracepoint]` / `[✅ Active | uprobe]`), with no persistent polling.
- **WebUI status dashboard** — a single-file, trilingual panel served by KernelSU / SukiSU for inspecting state, allow-list and logs.

## Companion framework

This base is designed to pair with **[Vector-ZD](https://github.com/wangxin3531/Vector-ZD)** — the Xposed framework maintained for it. When running Xposed modules on top of ZLoader-Vega, use that framework.

## Supported environments

- Android 12–17 (`arm64-v8a` / `armeabi-v7a`), Linux Kernel 5.10–6.x

## Install

1. Flash the module zip in KernelSU / SukiSU / Magisk.
2. Reboot.
3. Open the module's WebUI to manage the allow-list.

Release zips are attached to [Releases](../../releases).

## Build

Rust workspace under `zloader/`; toolchain `nightly` with `aarch64-linux-android` and `armv7-linux-androideabi` targets, plus `bpf-linker`.

```bash
cd zloader && bash scripts/build_native.sh release   # 64-bit + eBPF
cd zloader && bash scripts/build_armv7.sh            # 32-bit payload
```

## Credits & License

- Author: **wangxin3531**
- Thanks to **Mufanc** for the original ZLoader project this work descends from.
- Released for study and technical research; see [LICENSE](LICENSE) if present in this repository.