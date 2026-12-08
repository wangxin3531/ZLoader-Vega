# ZLoader-Vega

[简体中文](README.md) | **English**

> Author: `wangxin3531 / Mufanc`
> License: [GPL-3.0](LICENSE) (upstream authorization confirmed in [Mufanc/z-loader#7](https://github.com/Mufanc/z-loader/issues/7))

**ZLoader-Vega** is an **eBPF-based injection framework for Android Zygote and native processes** — a lightweight user-space + kernel-triggered route. It tracks Zygote-derived processes from the kernel via eBPF and loads payloads at the target process's specialize stage, with zero kernel patching, zero LKM dependency, zero custom `sepolicy.rule`, and zero 4 KB anonymous executable dirty pages on the default `tracepoint` engine.

This project is **not a Zygisk implementation**. It provides a bridge layer for third-party Zygisk modules plus a clean-room **Zygisk Next Native Module API (ZN API v3/v4)** compatibility layer, loading native modules listed in `zn_modules.txt`. The `zygisk*` naming in this repository refers only to that bridging layer.

See [CHANGELOG.md](CHANGELOG.md) for the full version history.

## Supported devices & environment matrix

### Verified on device

| Device / platform | SoC / architecture | OS & kernel | Root | Status |
| :--- | :--- | :--- | :--- | :--- |
| **realme RMX5060** | MT6989 (Dimensity 9300+ / ARMv9.2-A hardware BTI) | Android 15 (API 35) / GKI `6.1.128-android14-11` / 4 KB pages | Resident SukiSU Nova | **All checks PASS** (`tracepoint` default active, 104 scope entries preserved, ~25.3 MB physical memory, 3 isolated resident workers with zero FD leak) |
| **Redmi K Pad (`25079RPDCC`)** | MT6991 / MT8799 (ARM64) | Android 16 (API 36) / GKI `6.6.77-android15-8-4k` / 4 KB pages | Temporary root soft reboot | **PASS** (64/32-bit `compat_check` and framework activation; independent directory decoupling and `doctor` command supported) |
| **Dimensity 9500 devices** | Dimensity 9500 (ARM64) | GKI `6.12.58` | Resident root | **PASS** (same hot path) |

> Most GKI 5.10–6.x devices on the same platforms should adapt, depending on whether the kernel exposes a complete eBPF stack (RingBuf / `bpf_send_signal_thread`) and `tracepoint/raw_syscalls` or `uprobe_events`.

### General requirements

- **Android**: 12–17 (API ≥ 31, verified on Android 12–16).
- **Architecture**: ARM64 (`arm64-v8a`, native ARMv9 BTI compliant) / ARM32 (`armeabi-v7a`).
- **Kernel**: Linux ≥ 5.8 (GKI 5.10–6.x recommended) with `/sys/fs/bpf`, `CONFIG_BPF` / `CONFIG_BPF_SYSCALL`, and at least one of `tracepoint` (`sched_process_fork` + `raw_syscalls`) or `uprobe_events`; CO-RE / BTF adaptive with non-BTF fallback.
- **Root**: KernelSU / SukiSU Nova / APatch / Magisk, or pure temporary root (independent directory mode).
- **Boundaries**: no LSPosed/Xposed API (pairs with [Vector-ZD](https://github.com/wangxin3531/Vector-ZD)); the ZN layer covers Zygisk Next Native Module API only and does not guarantee every private behavior of third-party modules.

## Key features

- **Private ELF loader**: private load path by default, with `use_system_linker.flag` to fall back to the system linker; supports RELR / ANDROID_REL / PT_TLS and phdr snapshot.
- **Zero-downtime hot reload & boot-loop fuse**: scope and config changes apply in-process via `SIGUSR1`; an incomplete cold start writes `disable` once to stop repeated reboots, and a soft reboot does not trigger it.
- **Dual-theme, four-language WebUI**: MIUIX · Monet (default) and Material 3, in Simplified Chinese, Traditional Chinese, English and Japanese; includes visual scope management, log rotation and one-tap redacted diagnostics export.
- **ZN native module compatibility**: injects through `sched_process_exec` per `/data/adb/modules/<id>/zn_modules.txt`, exposing a 10-slot ZN API v4 table with v3 backward compatibility.

## Repository layout

```text
ZLoader-Vega/
├── README.md                  # Chinese homepage
├── README_EN.md               # English homepage (this file)
├── CHANGELOG.md               # Version history
├── LICENSE                    # GNU GPL-3.0
├── update.json                # Manager online-update manifest
├── module/zloader/            # KSU / SukiSU / APatch / Magisk module template
│   ├── customize.sh           # Install-time hard gate, boot_plan, scope preservation
│   ├── post-fs-data.sh        # Deploy payloads, sync allowlist, watchdog
│   ├── service.sh             # Resident supervisor: liveness, log rotation, hot reload
│   ├── start_standalone.sh    # Standalone / temporary-root start, restart, doctor
│   ├── uninstall.sh           # Graceful teardown
│   ├── bin/                   # reload_zloader / seed / scope_sync / env_detect
│   └── webroot/index.html     # Four-language WebUI
├── zloader/                   # Injection base (Rust workspace)
│   ├── loader/ebpf/           # eBPF tracepoint / uprobe / aggregated telemetry
│   ├── loader/userspace/      # zloader main program, monitor and preflight
│   ├── api/lsposed-loader/    # Payload injection, private ELF loader, ZN API, zl_scope_sync
│   ├── companion/             # In-daemon broker and resident isolated worker pool
│   ├── api/zygisk-compat/     # Third-party Zygisk API v4 bridge
│   └── common/ api/bridge/ xbuild/ scripts/
├── third_party/aya/           # Vendored aya eBPF framework (with local patches)
└── tools/                     # Packaging, static gates and host-side regression tests
```

## Building from source

- **Toolchain**: Rust `nightly-2024-09-01`, targets `aarch64-linux-android` and `armv7-linux-androideabi`, `bpf-linker`, Android NDK.
- Under `zloader/`, run `scripts/build_linux.sh ebpf|userspace|all release` and `scripts/build_armv7_linux.sh` (`ZL_NDK` / `ZL_CARGO_BIN` override paths).
- Run `tools/pack_zl_v020.py` and `tools/test_customize_preserve.sh` for the full static gate, script syntax and host-side regression checks.

## Coexistence with other eBPF modules

- The default `tracepoint` engine does not attach uprobes and never calls `unmap_uprobes`, so it
  does not contend for the same symbols with other tracepoint / kprobe eBPF modules and can run
  alongside them.
- Only when falling back to `uprobe_fallback` are uprobes attached; in that mode, avoid running
  other uprobe-based modules at the same time to reduce probe stacking on the same symbols.

## Security posture (verifiable)

- `sepolicy.rule` keeps 0 active rules; scope channels are granted minimally via `SO_PEERCRED` / `pidfd_getfd`.
- Allowlist entries pass strict character validation — `*`, `uid:0`, whitespace and newline injection are rejected; companion paths reject `..` and out-of-bounds access.
- Neither the repository nor the source archive contains build artifacts (`target/`, `__pycache__/`), APK/SO/DEX binaries, keystores or plaintext credentials.

## Credits

- Original injection base author: [Mufanc/z-loader](https://github.com/Mufanc/z-loader) (GPL-3.0 authorization confirmed in [Issue #7](https://github.com/Mufanc/z-loader/issues/7))
- Upstream eBPF framework: [aya](https://github.com/aya-rs/aya) (Apache-2.0 / MIT)