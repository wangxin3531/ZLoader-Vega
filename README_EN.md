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

- **Standalone mode without an XP framework**: `post-fs-data.sh`,
  `reload_zloader.sh`, `service.sh`, and `soft_reboot_prep.sh` require only
  `liblsposed_loader.so`. When `liblsposed.so` is absent they log the standalone
  mode and continue, instead of aborting or looping the late-load self-heal.
- **Five-framework primary payload detection**: priority order `vector_zd →
  zygisk_vector → zygisk_lsposed → lsposed → jingmatrix_lsposed`; the active
  module name is published through `primary_framework.id` to scripts, Rust
  status output, and WebUI. Vector-ZD, Vector 2.2, and LSPosed 2.2 are supported.
- **Install-time kernel gate**: `customize.sh` checks Android API ≥ 31, arm64,
  Linux ≥ 5.8 (RingBuf / `bpf_send_signal_thread`), `/sys/fs/bpf`,
  `CONFIG_BPF` / `CONFIG_BPF_SYSCALL`, and at least one usable trigger path:
  `sched_process_fork` + `raw_syscalls/sys_enter` + `raw_syscalls/sys_exit`, or
  `uprobe_events`. It also verifies that
  `/system/lib64/libandroid_runtime.so` is readable.
- **Precomputed boot plan**: installation detects KernelSU / SukiSU / APatch /
  Magisk / pure temporary root and writes `$VAR_DIR/boot_plan.conf`
  (`ROOT_TYPE`, kernel version, BPF/BTF, tracepoint/uprobe capability,
  `RECOMMENDED_ENGINE`, `BOOT_STRATEGY`, conflict modules).
  `post-fs-data.sh`, `start_standalone.sh`, and `reload_zloader.sh` consume this
  plan; manual `force_uprobe.flag` / `use_uprobe.flag` always take precedence.
- **Temporary-root decoupling**: the companion no longer hardcodes
  `/data/adb/modules`; it resolves modules and `lsposed_uids.list` through
  `ZLOADER_MODULES_DIR` first and falls back to the default root.
  `start_standalone.sh` exports `ZLOADER_VARDIR` and `ZLOADER_MODULES_DIR`
  explicitly.
- **Standalone operations**: `restart` and `doctor`; `status` reports
  `RECOMMENDED_ENGINE`, `PERSISTENT_WORKERS`, `SCOPE_COUNT`, and `CRASH_COUNT`.
- **Private ELF loader**: private loading by default, with
  `use_system_linker.flag` to fall back to the system linker; supports RELR /
  ANDROID_REL / PT_TLS and phdr snapshots.
- **Zero-interruption reload**: scope and configuration changes are applied
  in-process through `SIGUSR1`; large allowlists use `BPF_MAP_UPDATE_BATCH`,
  with automatic per-entry fallback when the kernel does not support batching.
- **One-shot boot-loop guard**: an incomplete cold boot increments the guard;
  one failure writes `disable`. Manual recovery after a soft reboot or boot
  only clears the counter and does not trigger a false fuse.
- **Scope-preserving upgrade**: existing `scopes`, `allow.list`, and runtime
  state under `VAR_DIR` are preserved; only missing files are filled in.
- **Dual-style WebUI**: MIUIX · Monet (default) and Material 3, with Simplified
  Chinese, Traditional Chinese, English, and Japanese. The overview shows
  `runtime_state`, engine mode, BTF, `crash_count`, and
  `batch_map_update` status.
- **Third-party module config bridge**: read-only discovery of `config`,
  `apps.list`, `targets.txt`, and similar generic lists for Seccomp / Generic
  KSU modules; key-type and HMA modules remain pinned to `system_server`.
- **ZN native module compatibility**: scans
  `/data/adb/modules/<id>/zn_modules.txt`, selects target processes through
  `name=` / `path=`, and injects through `sched_process_exec`. The target side
  exposes a ZN API v4 ten-slot table (PLT / inline hook, symbol resolution,
  companion connection, runtime queries) while remaining compatible with the
  first eight v3 slots.
- **ARMv9 BTI compliance**: AArch64 Rust standard library, C dependencies, and
  local crates use `branch-protection=bti`; link-time `bti-report=error`
  verification is enabled, without `-Wl,-z,force-bti`.
- **Zero effective `sepolicy.rule` entries**: the packaged policy file contains
  comments only; scope channels are minimized through `SO_PEERCRED` /
  `pidfd_getfd`.
- **Five eBPF maps**: stays within aya 0.12's five-map limit; `ZlbBootCfg` /
  `BOOT_CFG_SIZE` is fixed at `72 + 4096 = 4168` bytes.

## v0.4.x → v0.5.0 Evolution

- **Four-level adaptive precise trigger engine**: `fexit → kretprobe → tracepoint
  → uprobe`. On production Android GKI ARM64, kCFI makes the loader land on the
  single `kretprobe/__sys_setresgid` hook automatically, with no global
  `raw_syscalls/sys_exit` re-attach and zero global sys_exit overhead.
- **Safe whitelist-based precise namespace umount**: `$VARDIR/umount.list` is an
  explicit opt-in, disabled by default, rejects `*`, and passes four guardrails:
  UID eligibility, three-way namespace comparison, mountinfo double-layer
  whitelist, and path-depth ordering. Without the list, behavior is identical
  to previous releases.
- **Temporary-root and soft-reboot hardening**: post-install automatic
  background deployment; parameterless `action.sh` one-shot start; soft-reboot
  preparation coordinated with the boot guard to avoid false circuit trips.
- **Hot reload and script consolidation**: `inotify` event-driven reload with
  zero polling; `bin/common_lib.sh` centralizes boot planning, process liveness,
  framework detection, sepolicy, UID publication, and mirroring so the core
  shell scripts stay small.
- **Testing and performance closure**: 302 Rust unit tests and deterministic
  property tests. v0.4.9 adds hot-path caches for `packages.list`, module scopes,
  the `system_server` PID, and log FDs, so every app cold start does only a
  lightweight stat instead of reading a 200KB+ manifest or parsing scopes again.
- **v0.5.0 final closure**: the 1.34 MB `liblsposed_loader.so` is served from the
  in-process `PAYLOAD_BLOB_CACHE`, so a hot-path hit only bumps an `Arc` refcount;
  the experimental `TraceProbe` dead path is removed while keeping five BPF maps;
  `conceal.rs` enforces strict W^X; every `after_specialize` early exit closes
  `companion_fd`; and `docs/INVARIANTS.md` formalizes 10 invariants with test
  mappings.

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
