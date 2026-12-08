# ZLoader-Vega

[简体中文](README.md) | English

ZLoader-Vega is an **eBPF-based Zygote process injection and compatibility
framework**. It tracks Zygote descendants through `sched_process_exec` /
`task_newtask` and loads payloads during the target process's specialize stage.
It is **not a Zygisk implementation**, but it provides a clean-room
**Zygisk Next Native Module API (ZN API v3/v4)** compatibility layer and can
load native modules listed in `zn_modules.txt`. The `zygisk*` names in this
repository refer to the bridge that hosts third-party Zygisk modules; they do
not mean that ZLoader-Vega itself is Zygisk.

ZLoader-Vega can be installed and run **without Vector-ZD / LSPosed**. In this
standalone mode it loads only third-party Zygisk modules and ZN native modules;
the XP framework payload is no longer a hard installation prerequisite. When an
XP framework is present, it is detected in priority order `vector_zd →
zygisk_vector → zygisk_lsposed → lsposed → jingmatrix_lsposed`, and the module
name is written to `primary_framework.id`. Vector-ZD, Vector 2.2, and LSPosed
2.2 are supported.

Release artifacts and version history:
[GitHub Releases](https://github.com/wangxin3531/ZLoader-Vega/releases) ·
[CHANGELOG.md](CHANGELOG.md).

## Core features

- **Four-level adaptive eBPF trigger**: `fexit → kretprobe → tracepoint → uprobe` with zero kernel modifications, zero LKM, and zero permanent Zygote hooks. Production GKI ARM64 lands automatically on a single `kretprobe/__sys_setresgid` hook with minimal idle overhead.
- **Standalone & multi-framework support**: Runs standalone without an XP framework to host third-party Zygisk and ZN native modules (clean-room ZN API v3/v4 layer), or auto-detects Vector-ZD, Vector 2.2, and LSPosed 2.2 when installed.
- **Private ELF loader & hot-path caching**: Private ELF loading by default (RELR / PT_TLS / strict W^X) paired with in-memory payload, `packages.list`, and scope caches to cut app cold-start latency.
- **Opt-in whitelist namespace umount**: Disabled by default; enabled per app via `umount.list` (rejects `*`) with four safety guardrails (UID eligibility, three-way namespace check, mountinfo whitelist, and async detach).
- **Dual-style WebUI & zero-downtime reload**: Built-in MIUIX · Monet and Material 3 WebUI in four languages; `inotify` / `SIGUSR1` hot reload for scope and config changes; upgrades preserve existing user configuration.
- **Broad root support & safety gates**: Works on KernelSU / SukiSU / APatch / Magisk and pure temporary root, with install-time kernel gating, one-shot boot-loop guard, and built-in `verify.sha256` flash-time integrity verification.
- **Hardware & policy compliance**: Full AArch64 ARMv9 BTI protection, zero effective static `sepolicy.rule` entries, and a strict five-map eBPF budget.

## Supported devices and environment matrix

| Device / platform | SoC and system | Status |
|---|---|---|
| realme RMX5060 | MT6989 / Android 15 / GKI 6.1.128 | Tested |
| Redmi K Pad | MT6991 / Android 16 / GKI 6.6 | Tested |
| Dimensity 9500 platform | ARM64 / GKI 6.x | Compatibility validation |
| Generic device | Android 12–17 / GKI 5.10–6.x | Supported when requirements below are met |

General requirements:

- **Android**: Android 12–17 in theory; Android 12–16 has been tested.
- **Architecture**: ARM64 (arm64-v8a) / ARM32 (armeabi-v7a).
- **Kernel**: GKI 5.10–6.x with BTF and eBPF permissions. The installer enforces
  Linux ≥ 5.8 and requires `sched_process_fork` +
  `raw_syscalls/sys_enter` + `raw_syscalls/sys_exit`, or `uprobe_events`.
- **Root**: KernelSU / SukiSU / APatch / Magisk, or pure temporary root with an
  independent directory.
- **XP framework**: optional. Supports Vector-ZD, Vector 2.2, and LSPosed 2.2
  (including `zygisk_vector` / `zygisk_lsposed` / `lsposed` /
  `jingmatrix_lsposed` module directories). Without one, ZLoader-Vega runs in
  standalone mode and loads only third-party Zygisk and ZN native modules. It
  does not provide the LSPosed/Xposed API.

## Repository layout

```text
ZLoader-Vega/
├── module/zloader/            # KSU/Magisk module (without binaries in source form)
│   ├── post-fs-data.sh        # boot payload deployment, allowlist sync, watchdog
│   ├── service.sh             # resident supervisor: liveness, log rotation, hot scope reload
│   ├── uninstall.sh           # graceful uninstall (SIGTERM, then cleanup)
│   ├── bin/                   # seed / soft_reboot_prep / scope_sync / diagnostics
│   ├── config/allow.list      # default injection allowlist
│   └── webroot/index.html     # four-language WebUI
├── zloader/                   # injection core (Rust workspace)
│   ├── loader/ebpf/           # eBPF sched_process_exec / task_newtask / aggregate telemetry
│   ├── loader/userspace/      # zloader main + monitor (scope.sock server)
│   ├── api/lsposed-loader/    # payload injection + zl_scope_sync; zn_api.rs is the ZN entry
│   ├── common/src/zn_manifest.rs  # zn_modules.txt parsing, ELF validation, staging
│   ├── companion/             # in-daemon broker / isolated persistent worker pool
│   ├── api/zygisk-compat/     # Zygisk API v4 compatibility bridge
│   ├── api/bridge/ common/ xbuild/
│   └── scripts/               # build and device-side helper scripts
├── third_party/aya/           # vendored aya eBPF framework (with local patches)
├── tools/                     # packaging, static gates, host-side admission tests
├── CHANGELOG.md
├── LICENSE
└── update.json                # release update manifest
```

## Installation and usage

1. Flash the module package in a root manager and enable it. After reboot,
   `post-fs-data.sh` stages `liblsposed_loader.so`. If Vector-ZD / LSPosed is
   installed and enabled, it also stages `liblsposed.so`; otherwise it continues
   in standalone mode.
2. **Scope management**: open the Scopes page, tap “+ Select app”, choose a
   target app or system uid, and save; `--soft` applies the change without a
   reboot. The app list prefers manager-provided labels and searches both label
   and package name. Manual entries and the Vector auto-sync section are stored
   separately and do not overwrite each other.
3. **Log rotation**: under Settings → Runtime logs, choose a per-file size cap
   and whether to clear old logs at boot. The policy is stored at
   `/data/adb/zloader-vector/log_policy.conf` (`0644`, LF only), defaulting to
   `max_kb=256`, `keep_backup=0`, `clean_on_boot=0`, `diag_keep=5`.
4. **Diagnostics export**: export a redacted archive from the Runtime logs page
   (no serial number, IMEI, MAC, or other personal identifiers); `diag_keep`
   retains the latest 3 / 5 / 10 archives.
5. **Standalone troubleshooting**: run `start_standalone.sh doctor` to inspect
   `BOOT_PLAN`, `BROKER_SOCKET`, `RUNTIME_STATE`, and
   `RECOMMENDED_ENGINE`; `start_standalone.sh restart` stops and restarts the
   standalone stack.

## Multi-eBPF coexistence

- The default `tracepoint` mode does **not** attach uprobes and does not call
  `unmap_uprobes`; it is naturally isolated from multi-uprobe conflicts and can
  coexist with other tracepoint / kprobe eBPF modules.
- Uprobes are loaded only when falling back or forcing the `uprobe_fallback`
  mode. In that mode, avoid mixing with other uprobe eBPF modules to reduce
  probe stacking on the same symbols.

## Building from source

- **Toolchain**: Rust `nightly-2024-09-01`, targets `aarch64-linux-android`
  and `armv7-linux-androideabi`, `bpf-linker`, and Android NDK.
- From `zloader/`, use `scripts/build_linux.sh ebpf|userspace|all release` and
  `scripts/build_armv7_linux.sh` on a Linux build host. Override NDK / Cargo
  paths with `ZL_NDK` and `ZL_CARGO_BIN`.
- Packaging and static gates are handled by `tools/pack_zl_v020.py`: shell
  `sh -n`, WebUI `node --check`, version consistency, allowlist sanitization,
  forbidden words, and red-line assertions. Any failure aborts the build.

## Security scope (verifiable)

- The module keeps no custom effective rules in `sepolicy.rule`; scope channels
  are minimized through peer credentials.
- Allowlist entries are validated against the package-name charset; `*`,
  `uid:0`, whitespace injection, and newline injection are rejected.
- Companion paths accept only real `.so` files under
  `/data/adb/modules/<id>/`, rejecting `..`, empty components, and escapes.
- Source packages exclude build outputs (`target/`, `build/`), APK/SO/DEX
  binaries, keystores, and plaintext credentials.

## Acknowledgements

- Original injection core author: [Mufanc/z-loader](https://github.com/Mufanc/z-loader)
- Upstream eBPF framework: [aya](https://github.com/aya-rs/aya) (Apache-2.0 / MIT)
