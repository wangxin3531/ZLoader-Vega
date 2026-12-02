# ZLoader-Vega

[中文](README.md) | **English**

**A lightweight Android eBPF + ptrace process-level on-demand injection base** — no Zygote entry, no touching non-allowlisted apps by default, zero system partition mounts, 0 active SELinux policies.

> An open-source "side-path" exploration built on the shoulders of prior work. It makes **no claim to replace** Riru, LSPosed, Zygisk or Zygisk Next. Current `v0.1-beta10-r2` (versionCode 24), early multi-device beta.

## Acknowledgements

Sincere thanks to the original authors and upstream projects:

- **ZLoader authors**: [Mufanc](https://github.com/Mufanc) / **XtrLumen** — origin of the base's design ideas and core implementation
- **Vector / LSPosed**: [JingMatrix / Vector](https://github.com/JingMatrix/Vector) and the **LSPosed** team — `Vector-ZD` is built from the Vector sources

## Companion framework

**`Vector-ZD`** is built from [Vector](https://github.com/JingMatrix/Vector) sources. Since `beta10` its source lives in a separate fork: 👉 [wangxin3531/Vector-ZD](https://github.com/wangxin3531/Vector-ZD)

- **On the `ZLoader-Vega` side**: the Xposed layer natively integrates with `Vector-ZD` only, while remaining compatible with standard **Zygisk API v4** modules.
- **On the `Vector-ZD` side**: it also runs standalone under standard Zygisk environments (Zygisk Next / ReZygisk / Magisk Zygisk).
- ⚠️ Do not enable `ZLoader-Vega` together with another Zygisk implementation on the same device — duplicate loading causes conflicts.

## Key features

- **On-demand allowlist injection**: acts only when an allowlisted process is created; other apps stay untouched.
- **0 `sepolicy.rule` entries**: all SELinux policies are zeroed out; dispatch config is passed in memory at injection time.
- **Anonymous socketpair broker**: the `companion` channel goes through a root-only broker via `socketpair` + `pidfd_getfd`, so no `companion.sock` file is created.
- **Self-unloading bridge**: three-architecture `#[naked]` tail-call `dlclose` leaves no `/memfd: (deleted)` residue in non-resident apps.
- **Resident and temporary-root modes**: works both as a resident daemon and with late injection under temporary root (`--late-inject`).

## Compatibility & install

| Platform / environment | Status |
| :--- | :--- |
| Dimensity 9300+ / Android 15 (GKI 6.1) | Verified on device |
| Android 16 (GKI 6.6, temporary KSU) | Verified on device |
| Other GKI 5.10 – 6.6 / Android 12 – 17 | Beta feedback welcome |

Most GKI 6.1 devices on the same platform should adapt, depending on whether the kernel enables `CONFIG_UPROBES` / eBPF.

**Three-step install**:

1. Disable other low-level injection modules and make sure you have a recovery path (KSU / SukiSU safe mode).
2. Flash `ZLoader-Vega`, reboot.
3. Flash the companion [Vector-ZD](https://github.com/wangxin3531/Vector-ZD/releases), reboot.

> On MediaTek devices using `Kill UID Seccomp`, use `seccomp` mode only.

## Building

| Directory | Contents |
| :--- | :--- |
| `zloader/` | Injection base (Rust workspace): eBPF monitor + userspace loader + Zygisk compat layer |
| `module/zloader/` | KernelSU module scripts and trilingual WebUI |
| `third_party/aya/` | Vendored aya sources (for offline builds) |
| `tools/` | Release packaging and verification scripts |

Entry points: `cd zloader && bash scripts/build_native.sh release` (64-bit + eBPF), `bash scripts/build_armv7.sh` (32-bit payload). Full toolchain and pitfalls: see [CHANGELOG.md](CHANGELOG.md).

## Feedback

Please open an **Issue** with: device model / ROM / Android version / `uname -r` / root solution, plus the tail of `/data/adb/zloader-vector.log`.

## License

The base follows the licenses of its upstreams; `Vector-ZD` follows [JingMatrix/Vector](https://github.com/JingMatrix/Vector)'s Apache-2.0. For study and technical research only.