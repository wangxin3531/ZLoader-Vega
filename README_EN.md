<div align="center">

![ZLoader-Vega Banner](assets/banner.png)

<img src="assets/logo.png" width="88" alt="ZLoader-Vega Logo" />

# ZLoader-Vega

**Zero-Kernel-Modification Android Process Injection & Zygisk Compatibility Framework Powered by eBPF**

[![Release](https://img.shields.io/github/v/release/wangxin3531/ZLoader-Vega?style=flat-square&color=2563eb)](https://github.com/wangxin3531/ZLoader-Vega/releases/latest)
[![License](https://img.shields.io/badge/License-MITNC-0f172a?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Android-12--17%20%7C%20GKI%205.10+-1e293b?style=flat-square)](#requirements--verified-devices)
[![Arch](https://img.shields.io/badge/Arch-ARM64%20%2B%20ARM32-334155?style=flat-square)](#requirements--verified-devices)

[简体中文](README.md) | English

</div>

---

> **Release Status**: `v0.6.5-139-b4038-release` is the final stable release of the `0.6.5` series. The next-generation streamlined `ZLoader v1.0` architecture is currently under active rewrite.

## Key Features

- **Zero-Kernel-Modification eBPF Trigger**: Captures app specialization via eBPF without patching kernel source, replacing system libraries, or hijacking `init`.
- **ARM64 PAC & 39-bit VA Ready**: Automatically profiles SoC, PAC/BTI capabilities, and user VA width at install time; resolves entry prologues dynamically with `entry_sp` signing for hardware-PAC devices (e.g. Qualcomm GKI 5.15) and enables USAP pools by default.
- **Clean-Room Zygisk / ZN Compatibility**: Supports standard Zygisk v4 and ZN native modules (e.g. LSPosed, HMA-WEB) across ARM64 and ARM32 apps with a dedicated resident companion broker.
- **In-Process Stealth Hardening**: Prefers anonymous RX mappings with neutral VMA naming (falling back to sealed memfd only when restricted), neutralizes private module naming, and eliminates target-side logcat and file logging.
- **Tri-State Umount & Minimal SELinux Policy**: Supports Off / Scoped / Global mount unmounting with a single minimal SELinux whitelist rule, never modifying third-party module directories.

## Requirements & Verified Devices

- **OS & Kernel**: Android 12–17, GKI 5.10+ (`CONFIG_BPF` & `CONFIG_BPF_SYSCALL` enabled)
- **Root Manager**: KernelSU / KernelSU Next / SukiSU Ultra / FinaSU / APatch / Magisk (disable other Zygisk injectors before flashing)

| Platform | Representative Devices | OS / Kernel | Status |
|---|---|---|---|
| MediaTek Dimensity | RMX5060 / Redmi K Pad | Android 15–16 / GKI 6.1–6.6 | Verified |
| Qualcomm Snapdragon (HW PAC) | Redmi K60 Pro (8 Gen 2) | Android 16 / GKI 5.15 (39-bit VA) | Verified |

## Quick Start

1. Download `ZLoader-Vega-v0.6.5-139-b4038-release.zip` from [Releases](https://github.com/wangxin3531/ZLoader-Vega/releases/latest).
2. Flash the zip in your root manager (disable any other Zygisk implementation first) and perform a **full cold reboot**.
3. Configure scope (`allow` / `deny`) and Umount mode via **WebUI**; tap the module **Action** button to export a diagnostic bundle if needed.

## Community & Feedback

- GitHub [Issues](https://github.com/wangxin3531/ZLoader-Vega/issues)
- QQ group: `1136233660`

## Acknowledgements

Special thanks to the following open-source projects and communities:

- **[Mufanc / z-loader](https://github.com/Mufanc/z-loader)**: Original project authorization and foundational architecture ideas.
- **[KernelSU](https://github.com/tiann/KernelSU)**, **KernelSU Next**, **SukiSU Ultra**, **FinaSU**, and **[APatch](https://github.com/bmax121/APatch)**: Modern kernel-level root ecosystems, module standards, and WebUI support.
- **[Magisk](https://github.com/topjohnwu/Magisk) & Zygisk**: Pioneering the Android module system and standard Zygisk ABI specification.
- **Zygisk Next (ZN)**: Public ZN Native Module ABI specification reference.
- **[LSPosed](https://github.com/LSPosed/LSPosed) / Vector**: Xposed framework ecosystem and real-world compatibility benchmarks.
- **[Aya](https://github.com/aya-rs/aya)**: Rust eBPF library and toolchain foundation.

## License & Third-Party Notices

- Released under **MITNC (MIT Non-Commercial)** — free for study, modification, and non-commercial distribution; commercial use is prohibited. See [LICENSE](LICENSE).
- `third_party/aya` remains under its upstream MIT / Apache-2.0 licenses. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
