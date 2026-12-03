# ZLoader-Vega

An eBPF-based Zygote process injection framework for Android 12–17 (`arm64-v8a` / `armeabi-v7a`, Linux kernel 5.10–6.x).

English | [简体中文](./README.zh-CN.md)

## Overview

ZLoader-Vega monitors Zygote child specialization from kernel space using eBPF and injects target payloads into app processes without relying on traditional `ptrace`-only polling or invasive Zygote binary patching.

- **Pure Tracepoint Engine (`v0.2.0`)**: Observes process creation via kernel eBPF `tracepoint` and hands off execution cleanly without writing breakpoints into target code segments.
- **Uprobe Fallback**: If needed for specific kernels, create `/data/adb/zloader-vector/use_uprobe.flag` to fall back to `uprobe` mode (`v0.1.0` baseline).
- **Direct Framework Loading & Zygisk Compatibility**: Natively loads [Vector-ZD](https://github.com/wangxin3531/Vector-ZD) and provides a `zygisk-compat` layer for Zygisk API modules.
- **Stealth & Hardening**: Minimal SELinux footprint, strict `SO_PEERCRED` scope gating with `sharedUid` package resolution, optional third-party `.so` anonymization (`anon_thirdparty.flag`), and boot-loop protection.
- **Built-in WebUI**: Includes a trilingual WebUI for runtime status inspection, engine mode toggling, and scope management.

## Requirements

- **OS**: Android 12 – 17 (`arm64-v8a` / `armeabi-v7a`)
- **Kernel**: Linux 5.10 – 6.x with eBPF / BTF support
- **Root**: KernelSU / SukiSU / APatch / Magisk *(disable built-in Zygisk to avoid conflicts)*

## Quick Start

1. Download the latest `ZLoader-Vega-vX.Y.Z.zip` from [Releases](https://github.com/wangxin3531/ZLoader-Vega/releases).
2. Flash the module in your root manager and reboot.
3. *(Optional)* Flash [Vector-ZD](https://github.com/wangxin3531/Vector-ZD/releases) if you need Xposed / ART hooking support.
4. Open the module WebUI to verify the active engine (`tracepoint` / `uprobe`) and runtime status.

## Configuration Flags

Runtime flags live under `/data/adb/zloader-vector/` (effective after reboot or daemon reload):

| Flag | Effect |
| --- | --- |
| `use_uprobe.flag` | Switch engine from `tracepoint` back to `uprobe` mode |
| `anon_thirdparty.flag` | Enable memory anonymization for third-party `.so` mappings |

## Acknowledgements

- [Mufanc](https://github.com/Mufanc) — original eBPF Zygote injection exploration
