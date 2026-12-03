# ZLoader-Vega

**Process-level Zygisk API v4/v5 injection runtime for Android 12–17**  
(`arm64-v8a` / `armeabi-v7a`, Linux Kernel 5.10–6.x)

## Features

- **eBPF-driven activation** — the kernel side watches process creation through eBPF and only brings up the loader when a whitelisted package appears.
- **Zygisk API v4/v5 compatible** — standard Zygisk modules load unmodified; the compatibility layer follows the upstream `ApiTable` layout.
- **Non-intrusive runtime status** — the module reports live state via a dynamic `module.prop` indicator (`✅` / `❌`), with no persistent background polling.
- **WebUI status dashboard** — a single-file, trilingual panel served by KernelSU / SukiSU for inspecting state, allow-list and logs.
- **Brick-safe by design** — multi-stage guards, ownership-verified daemon liveness checks, and a 256 KB in-place log rotation.

## Install

1. Flash the module zip in KernelSU / SukiSU / Magisk.
2. Reboot.
3. Open the module's WebUI to manage the allow-list.

Build outputs and release zips are attached to [Releases](../../releases).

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