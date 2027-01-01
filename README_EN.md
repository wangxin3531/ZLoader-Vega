# ZLoader-Vega

[![License: MITNC (MIT + Not Claude)](https://img.shields.io/badge/License-MITNC%20%28MIT%20%2B%20Not%20Claude%29-blue.svg)](LICENSE)

[简体中文](README.md) | English

ZLoader-Vega is an **eBPF-based Zygote process injection framework with a
clean-room compatibility layer**, stably supporting a selected set of mainstream
Zygisk / ZN native modules. It tracks Zygote descendants through
`sched_process_exec` / `task_newtask` and loads payloads during the target
process's specialize stage. It is **not a Zygisk implementation**: the
compatibility layer independently implements the public Zygisk Next Native Module
API (ZN API v3/v4) ABI to load native modules listed in `zn_modules.txt` and
selected third-party Zygisk modules.

It can run standalone without Vector-ZD / LSPosed. When an XP framework is
installed, the primary module is detected in priority order
`vector_zd → zygisk_vector → zygisk_lsposed → lsposed → jingmatrix_lsposed`
and recorded in `primary_framework.id`.

## Eight core features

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
   `sepolicy.rule` ships only the single minimal static whitelist rule
   `allow system_server system_server process execmem`; `execmem` is still
   patched on demand when an enabled module actually targets `system_server`
   (otherwise the log records `sepolicy=skipped_not_needed`), and it never
   writes to `/data/adb/modules/zygisk_lsposed/`. Shared boot logic lives in
   `bin/common_lib.sh`, and event-driven `unmap_uprobes` avoids re-attaching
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
   and zero extra wakeups during a 10-second idle window. The 29-entry module
   package uses a split manifest: `verify.sha256` locks 22 resident read-only
   payloads (including root `LICENSE` and `THIRD_PARTY_NOTICES.md`) with salted,
   shuffled blinding; `verify.meta.sha256` covers two `META-INF` bootstrap files
   plus the one-shot `customize.sh` (3 entries), verified byte-for-byte at
   install time and rechecked at runtime.
8. **Native diagnostics and millisecond soft reload (v0.5.8)**: `zloader --diag` collects all 18 sections in one process with zero `getprop`/`grep` forks and keeps the original `DIAG_SUM|`/`DIAG_OK|` protocol; `zloader --reload --soft` locates the daemon PID and sends `SIGUSR1` without spawning a shell; both fall back to the legacy shell paths when the binary is missing or fails. Root detection now distinguishes ZALDSu / FinaSU / SukiSU / KernelSU Next / KernelSU / APatch / Magisk, and `stage.rs` adds 32/64 mixed, idempotency, and symlink-escape guards.

## Supported environment and tested compatibility matrix

- **Android**: Android 12–17; Android 12–16 has been tested.
- **Architecture**: ARM64 (arm64-v8a) / ARM32 (armeabi-v7a).
- **Kernel**: GKI 5.10–6.x with BTF and eBPF permissions. The installer enforces
  Linux ≥ 5.8 and requires `sched_process_fork` + `raw_syscalls/sys_enter` +
  `raw_syscalls/sys_exit`, or `uprobe_events`.
- **Root**: KernelSU / SukiSU / APatch / Magisk, or pure temporary root.
- **XP framework**: optional; Vector-ZD, Vector 2.2, and LSPosed 2.2.

| Category | Tested / supported target | Status | Boundaries |
|---|---|---|---|
| ZN API v3/v4 native modules | Modules using the public ZN API table, PLT/inline hooks, symbol resolution and companion queries | Selected mainstream modules tested; v4 ten-slot table is compatible with the first eight v3 slots | Modules relying on private symbols, unpublished kernel interfaces or vendor-specific linker internals are not guaranteed |
| Third-party Zygisk modules | Modules built against the public Zygisk API and `onLoad`/specialize lifecycle | Selected mainstream modules adapted, isolated by `module_id`; failing modules enter quarantine | No exhaustive 100% compatibility promise; modules depending on undocumented Zygisk Next extensions or private ABIs may fail |
| XP frameworks | Vector-ZD / Vector 2.2 / LSPosed 2.2 | Primary framework auto-detected and recorded in `primary_framework.id`; standalone mode works without XP | ZLoader does not bundle or distribute XP frameworks |
| Devices / platforms | realme RMX5060 (MT6989 / Android 15 / GKI 6.1.128), Redmi K Pad (MT6991 / Android 16 / GKI 6.6) | Tested | Non-GKI kernels, missing BTF/eBPF permissions or non-standard linker layouts are not guaranteed; validate on a test device first |
| Generic devices | Android 12–17 / GKI 5.10–6.x | Supported when requirements are met | Compatibility is not promised before real-device validation |

## Layout

```text
ZLoader-Vega/
├── module/zloader/            # KSU/Magisk module
│   ├── post-fs-data.sh        # payload deploy, allowlist sync, watchdog
│   ├── service.sh             # supervisor, log rotation, scope hot reload
│   ├── bin/                   # seed / soft_reboot_prep / scope_sync / diag
│   ├── webroot/index.html     # four-language full-screen WebUI
│   └── sepolicy.rule          # one minimal execmem whitelist rule + comments
├── zloader/
│   ├── loader/ebpf/           # discovery, SIGSTOP/SIGCONT, telemetry
│   ├── loader/userspace/      # zloader + monitor + umount + quarantine
│   ├── api/lsposed-loader/    # payload injection, ZN API, FD/W^X guards
│   ├── companion/             # single-daemon broker and companion timeouts
│   └── common/                # shared constants, conceal, circuit
├── module/zloader/webroot_v2/ # modular WebUI V2 sources and assemble.py
├── third_party/aya/           # vendored aya with local patches (separate license)
├── tools/                     # static gates, invariant reference checks, host regressions
├── docs/INVARIANTS.md         # 12 formal invariants
├── docs/UMOUNT-TAKEOVER.md    # umount takeover / rollback guide (Chinese)
├── docs/BUILD-VALIDATION-139.md # local / validation-only CI guide
├── .github/FUNDING.yml        # sponsorship template (admin approval before launch)
├── CHANGELOG.md
├── LICENSE
├── THIRD_PARTY_NOTICES.md
└── update.json
```

Release artifacts and history:
[GitHub Releases](https://github.com/wangxin3531/ZLoader-Vega/releases) ·
[CHANGELOG.md](CHANGELOG.md).

## Installation and usage

1. Flash `ZLoader-Vega-v0.6.5-139-<sha5>-release.zip` in KernelSU / SukiSU / APatch / Magisk.
   After reboot, `post-fs-data.sh` deploys the payload and starts the daemon.
2. Open the module WebUI and select apps by package name or UID in "Scope".
   With no selection the default is `off`; no process mount namespace is touched.
3. To use silent umount, choose "Custom" or "Global" in the umount card on the
   Scope page. Custom handles only ordinary apps listed in `umount.list`; Global
   covers UID 10000–89999, and the exclusion list is edited from "Manage" and
   written to `umount_exclude.list`; system and isolated processes are always
   excluded. Switching back to `off` stops the persistent helper immediately
   with no leftover process.
4. Disabling the Root manager's built-in umount and mount-hiding switches is
   recommended so ZLoader can take over cleanly. See
   [docs/UMOUNT-TAKEOVER.md](docs/UMOUNT-TAKEOVER.md) for backup, step-by-step
   verification and rollback. Takeover guidance lives only in that document:
   the WebUI no longer shows persistent takeover hints and never modifies Root
   manager settings.

## Building from source

```bash
cd zloader
ZL_CARGO_BIN=/path/to/cargo bash scripts/build_linux.sh all release
ZL_CARGO_BIN=/path/to/cargo bash scripts/build_armv7_linux.sh
cd ..
cargo run --manifest-path zloader/Cargo.toml -p xbuild --offline -- pack --src-root . --variant release
```

The build requires the Android NDK, Rust nightly, and `bpf-linker`. SHA-256
values for the module package, source package and Build Receipt are provided
with internal iteration archives.

## License

Original ZLoader-Vega code is licensed under **MITNC (MIT + Not Claude)**, a
**Source-Available (source public, based on the MITNC license)** model. See the
root [`LICENSE`](LICENSE) for the full terms. The `third_party/aya` directory is
kept physically isolated as an independent third-party dependency under its own
license; original copyright and license notices are collected in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and are not covered by the
main project license.

### History and license notes

1. ZLoader-Vega is authorized by the original author of Mufanc/z-loader. Since
   v0.6.3 the core has been fully independently rewritten, so the copyright
   holder may set new license terms (MITNC) for new versions.
2. All self-developed code contains zero third-party GPL-derived code; the
   compatibility layer is clean-room aligned with public ABIs.
3. `third_party/aya` is isolated under the permissive MIT / Apache-2.0 license;
   original copyright and license notices are in `third_party/aya/LICENSE-MIT`,
   `third_party/aya/LICENSE-APACHE` and root `THIRD_PARTY_NOTICES.md`.
4. The license change does not retroactively apply to historical versions
   before v0.6.3; those versions remain governed by the license shipped with
   their release.

## Sponsorship

The source is public and free of charge, with no paywall. Sponsorship is fully
voluntary and is used only for real-device testing and maintenance (test
devices, system-upgrade regression and future compatibility work), without
affecting features or update plans. See `.github/FUNDING.yml` for the template;
the maintainer confirms the actual link before launch.

## Acknowledgements

Thanks to [Mufanc/z-loader](https://github.com/Mufanc/z-loader) for the original project and foundational design.
