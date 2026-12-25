# ZLoader-Vega

[![License: MITNC (MIT + Not Claude)](https://img.shields.io/badge/License-MITNC%20%28MIT%20%2B%20Not%20Claude%29-blue.svg)](LICENSE)

[简体中文](README.md) | English

ZLoader-Vega is an **eBPF-based Zygote process injection and compatibility
framework**. It tracks Zygote descendants through `sched_process_exec` /
`task_newtask` and loads payloads during the target process's specialize stage.
It is **not a Zygisk implementation**, but provides a clean-room
**Zygisk Next Native Module API (ZN API v3/v4)** layer for native modules listed
in `zn_modules.txt` and standard third-party Zygisk modules.

It can run standalone without Vector-ZD / LSPosed. When an XP framework is
installed, the primary module is detected in priority order
`vector_zd → zygisk_vector → zygisk_lsposed → lsposed → jingmatrix_lsposed`
and recorded in `primary_framework.id`.

## Seven core features

1. **Zero kernel modification**: no LKM, no persistent Zygote hook, no `/proc`
   hiding. `sched_process_exec` / `task_newtask` only discover the target and
   apply a one-shot `SIGSTOP`; userspace always ends with `SIGCONT`.
2. **Four-level adaptive trigger**: `fexit → kretprobe → tracepoint → uprobe`.
   Production GKI ARM64 lands on the single `kretprobe/__sys_setresgid` hook
   instead of re-attaching global `raw_syscalls/sys_exit`; BTI is 5/5 with
   `MISSING=0`.
3. **Zygisk Next compatibility**: third-party Zygisk modules and ZN native
   modules share one host. The ZN API v4 ten-slot table stays compatible with
   the first eight v3 slots and supports PLT / inline hooks, symbol resolution,
   companion connections, and runtime queries.
4. **Standalone operation without XP**: when `liblsposed.so` is absent, only
   third-party Zygisk and ZN modules load and standalone mode is logged. The
   five-framework detection result flows through scripts, Rust status, and WebUI.
5. **Tri-state silent umount and dynamic SELinux**: `off / custom / global`,
   default `off`; custom uses explicit `umount.list`, global covers ordinary
   apps with UID 10000–89999 and supports an `umount_exclude.list`; `*` is forbidden. All modes pass UID
   eligibility, mount-baseline comparison, and path-depth ordering guardrails.
   `execmem` is patched only when an enabled module actually targets
   `system_server`; otherwise the log records `sepolicy=skipped_not_needed`.
   `sepolicy.rule` always has zero active static rules. Shared boot logic lives
   in `bin/common_lib.sh`, and event-driven `unmap_uprobes` avoids re-attaching
   global sys_exit.
6. **Per-module quarantine, startup ANR, and boot heal (v0.5.5)**: the in-memory
   `ModuleQuarantine` trips after three consecutive failures per
   `(module_id, uid)`, with core frameworks accounted separately and never
   quarantined. Repeated starts of the same UID within 30 seconds without
   `prss ok` accumulate startup ANR and trip after three strikes. After
   `watchdog_fired` / `boot_guard.tripped`, only non-core modules previously
   loaded by system_server are quarantined; `quarantine.state` is persisted
   atomically and `SIGUSR1` clears it. Missing 32/64 ABI payloads are skipped quietly with a debug line;
   companion I/O uses bounded 500 ms peek / 1500 ms request timeouts; cold-start
   injection uses `MAX_INFLIGHT_INJECT=4` and strict per-PID deduplication.
7. **Low overhead and full self-verification**: always five eBPF maps (four
   explicit + aya-log); the last 20 cold-start injection latencies expose
   p50/p95, `BOOT_CFG_SIZE == 4168`, no background polling thread,
   and zero extra wakeups during a 10-second idle window. The 27-entry module
   package uses a split manifest: `verify.sha256` locks 20 resident read-only
   payloads with salted, shuffled blinding; `verify.meta.sha256` covers two
   `META-INF` bootstrap files plus the one-shot `customize.sh` (3 entries),
   verified byte-for-byte at install time and rechecked at runtime.
8. **Native diagnostics and millisecond soft reload (v0.5.8)**: `zloader --diag` collects all 18 sections in one process with zero `getprop`/`grep` forks and keeps the original `DIAG_SUM|`/`DIAG_OK|` protocol; `zloader --reload --soft` locates the daemon PID and sends `SIGUSR1` without spawning a shell; both fall back to the legacy shell paths when the binary is missing or fails. Root detection now distinguishes ZALDSu / FinaSU / SukiSU / KernelSU Next / KernelSU / APatch / Magisk, and `stage.rs` adds 32/64 mixed, idempotency, and symlink-escape guards.
   directory prefix marks the instance as `builtin`, with `origin` / `native_skip` exposed in
   `runtime_state`; `zloader --stage` performs the whole boot staging pass in one process (payloads,
   32-bit set, third-party modules, whitelist, ZN manifest, directory and scope mirrors, uid list), while
   the shell only parses a single `STAGE_OK` line and can fall back to the legacy path. The private loader
   hot path drops the redundant maps rescan, prebuilds the export table and caches the import plan.

## Supported environment

- **Android**: Android 12–17; Android 12–16 has been tested.
- **Architecture**: ARM64 (arm64-v8a) / ARM32 (armeabi-v7a).
- **Kernel**: GKI 5.10–6.x with BTF and eBPF permissions. The installer enforces
  Linux ≥ 5.8 and requires `sched_process_fork` + `raw_syscalls/sys_enter` +
  `raw_syscalls/sys_exit`, or `uprobe_events`.
- **Root**: KernelSU / SukiSU / APatch / Magisk, or pure temporary root.
- **XP framework**: optional; Vector-ZD, Vector 2.2, and LSPosed 2.2.

| Device / platform | SoC and system | Status |
|---|---|---|
| realme RMX5060 | MT6989 / Android 15 / GKI 6.1.128 | Tested |
| Redmi K Pad | MT6991 / Android 16 / GKI 6.6 | Tested |
| Dimensity 9500 platform | ARM64 / GKI 6.x | Compatibility validation |
| Generic device | Android 12–17 / GKI 5.10–6.x | Supported when requirements are met |

## Layout

```text
ZLoader-Vega/
├── module/zloader/            # KSU/Magisk module
│   ├── post-fs-data.sh        # payload deploy, allowlist sync, watchdog
│   ├── service.sh             # supervisor, log rotation, scope hot reload
│   ├── bin/                   # seed / soft_reboot_prep / scope_sync / diag
│   ├── webroot/index.html     # four-language full-screen WebUI
│   └── sepolicy.rule          # comments only, zero active rules
├── zloader/
│   ├── loader/ebpf/           # discovery, SIGSTOP/SIGCONT, telemetry
│   ├── loader/userspace/      # zloader + monitor + umount + quarantine
│   ├── api/lsposed-loader/    # payload injection, ZN API, FD/W^X guards
│   ├── companion/             # single-daemon broker and companion timeouts
│   └── common/                # shared constants, conceal, circuit
├── third_party/aya/           # vendored aya with local patches
├── tools/                     # pack script, static gates, host regressions
├── docs/INVARIANTS.md         # 12 formal invariants
├── docs/BUILTIN_CONTRACT.md   # init_boot / ZALDSu contract
├── CHANGELOG.md
├── LICENSE
└── update.json
```

Release artifacts and history:
[GitHub Releases](https://github.com/wangxin3531/ZLoader-Vega/releases) ·
[CHANGELOG.md](CHANGELOG.md).

## Installation and usage

1. Flash `ZLoader-Vega-v0.5.9.zip` in KernelSU / SukiSU / APatch / Magisk.
   After reboot, `post-fs-data.sh` deploys the payload and starts the daemon.
2. Open the module WebUI and select apps by package name or UID in "Scope".
   With no selection the default is `off`; no process mount namespace is touched.
3. To use silent umount, choose "Custom" or "Global" on the umount page.
   Custom handles only ordinary apps listed in `umount.list`; Global covers
   UID 10000–89999, with selected exceptions written to `umount_exclude.list`,
   and always excludes system and isolated processes. Switching
   back to `off` stops the persistent helper immediately with no leftover process.

## Building from source

```bash
cd zloader
ZL_CARGO_BIN=/path/to/cargo bash scripts/build_linux.sh all release
ZL_CARGO_BIN=/path/to/cargo bash scripts/build_armv7_linux.sh
cd ..
cargo run --manifest-path zloader/Cargo.toml -p xbuild --offline -- pack --src-root . --base-zip /path/to/ZLoader-Vega-ZLD-100.zip --version ZLD-100-B-debug-recB --version-code 1002
```

The build requires the Android NDK, Rust nightly, and `bpf-linker`. SHA-256
values for the module and source packages are listed in the Release notes.

## License

Original ZLoader-Vega code is licensed under the **MITNC (MIT + Not Claude)**
license only. See the root [`LICENSE`](LICENSE) for the full terms. The
`third_party/aya` directory is kept isolated as an independent third-party
dependency under its own license and is not covered by the main project
license.

## Acknowledgements

Thanks to [Mufanc/z-loader](https://github.com/Mufanc/z-loader) for the original project and foundational design.
