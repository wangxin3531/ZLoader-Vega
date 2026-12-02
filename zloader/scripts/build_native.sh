#!/usr/bin/env bash
# build_native.sh — 在 MSYS bash 里复刻 build_on_pc_win.ps1 的构建流程
#   bash scripts/build_native.sh [release|debug]
# 产物：src/zloader/target/aarch64-linux-android/<profile>/{zloader,liblsposed_loader.so,zl_companion}
set -o pipefail

PROFILE_ARG="${1:-release}"
# v0.1-beta6 本机路径（全部 D 盘）。$HOME/.cargo 与 Desktop/zloader_work 旧 junction 已失效。
ROOT=/d/workbuddy-all/toolchain
SRC=/d/workbuddy-all/projects/ZLoader-Vega-Source-v0.1-beta9-r3/zloader
NDK="$ROOT/zloader-tc/sdk/ndk/27.2.12479018"
BIN="$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin"
CARGO_HOME_LOCAL="$ROOT/cargo-home-v1.82"
CARGO="$ROOT/.rustup/toolchains/nightly-2024-09-01-x86_64-pc-windows-gnu/bin/cargo.exe"
TOOLCHAIN="nightly-2024-09-01-x86_64-pc-windows-gnu"

BPF_LINKER=""
for c in "$ROOT/zloader-tc/bin/bpf-linker.exe" "$CARGO_HOME_LOCAL/bin/bpf-linker.exe"; do
    [ -f "$c" ] && BPF_LINKER="$c" && break
done
echo "[*] bpf-linker : ${BPF_LINKER:-<not found>}"

export RUSTUP_TOOLCHAIN="$TOOLCHAIN"
export CARGO_HOME="$CARGO_HOME_LOCAL"
export RUSTUP_HOME="$ROOT/.rustup"
export ANDROID_NDK="D:\\workbuddy-all\\toolchain\\zloader-tc\\sdk\\ndk\\27.2.12479018"
export PROFILE="$PROFILE_ARG"
# rustc 必须可被 build.rs 从 PATH 找到（rustversion / libsqlite3-sys 等都会调
# `rustc --version`）。$CARGO_HOME/bin 里只有 cargo 的 shim，没有 rustc，
# 缺了这行 eBPF 阶段就会报 "failed to run rustc --version: program not found"。
export PATH="$ROOT/.rustup/toolchains/$TOOLCHAIN/bin:$CARGO_HOME_LOCAL/bin:$BIN:$(dirname "$BPF_LINKER"):$PATH"

# 注意：cc-rs / rustc 都只认 Windows 本地路径，给 MSYS 的 /c/... 会报
# "Failed to find tool. Is `clang.exe` installed?" —— 必须用反斜杠全路径。
WBIN='D:\workbuddy-all\toolchain\zloader-tc\sdk\ndk\27.2.12479018\toolchains\llvm\prebuilt\windows-x86_64\bin'
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$WBIN\\clang.exe"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS='-C link-arg=--target=aarch64-linux-android26'
export CC_aarch64_linux_android="$WBIN\\clang.exe"
export CFLAGS_aarch64_linux_android='--target=aarch64-linux-android26'
export AR_aarch64_linux_android="$WBIN\\llvm-ar.exe"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$WBIN\\llvm-ar.exe"

# libsqlite3-sys 的 build.rs 无条件 -D 了一堆扩展（FTS3/FTS5/RTREE/STAT2/STAT4/
# DBSTAT_VTAB/MEMORY_MANAGEMENT），我们只跑基础 SELECT，用不上。
# build.rs 会在这些 -D 之后追加 LIBSQLITE3_FLAGS，所以 -U 能覆盖掉：
#   zl_scope_sync        1,415,648 -> 1,130,920 B（-284,728）
#   liblsposed_loader.so 1,550,288 -> 1,265,592 B（-284,696）
# 想还原成完整 SQLite：删掉下面这行（或 export LIBSQLITE3_FLAGS=""）重编即可。
# 注意 SQLITE_ENABLE_JSON1 在 3.45 已默认内置，关它只是表意，无实际体积收益。
export LIBSQLITE3_FLAGS="-USQLITE_ENABLE_FTS3 -USQLITE_ENABLE_FTS3_PARENTHESIS -USQLITE_ENABLE_FTS5 -USQLITE_ENABLE_RTREE -USQLITE_ENABLE_STAT2 -USQLITE_ENABLE_STAT4 -USQLITE_ENABLE_DBSTAT_VTAB -USQLITE_ENABLE_MEMORY_MANAGEMENT"

EXTRA=()
[ "$PROFILE_ARG" = "release" ] && EXTRA+=(--release)

echo "[*] === 1/3 eBPF ==="
export CARGO_CFG_BPF_TARGET_ARCH=aarch64
export RUSTFLAGS='--cfg ebpf_target_arch="aarch64"'
[ "$PROFILE_ARG" = "release" ] && export RUSTFLAGS="$RUSTFLAGS --cfg is_debug"
( cd "$SRC/loader/ebpf" && "$CARGO" build --target bpfel-unknown-none -Z build-std=core "${EXTRA[@]}" ) || { echo "!! eBPF 编译失败"; exit 1; }

EBPF_OUT="$SRC/target/bpfel-unknown-none/$PROFILE_ARG/zloader-ebpf"
[ -f "$EBPF_OUT" ] || { echo "!! eBPF 产物缺失: $EBPF_OUT"; exit 1; }
echo "[*] eBPF ok: $(stat -c %s "$EBPF_OUT") B"

echo "[*] === 2/3 userspace ==="
# 必须 unset 而不是置空：bash 里 RUSTFLAGS="" 仍然"存在"，
# cargo 会优先用它，从而丢掉 CARGO_TARGET_*_RUSTFLAGS 里的 --target，
# clang 退回宿主 triple，链接期报 `lld: error: unknown argument: -z`。
unset RUSTFLAGS
PKGS=(-p loader -p lsposed-loader)
[ -f "$SRC/api/zloader-probe/Cargo.toml" ] && PKGS+=(-p zloader-probe)
( cd "$SRC" && "$CARGO" build "${EXTRA[@]}" --target aarch64-linux-android "${PKGS[@]}" ) || { echo "!! userspace 编译失败"; exit 1; }

echo "[*] === 3/3 产物 ==="
OUT="$SRC/target/aarch64-linux-android/$PROFILE_ARG"
for f in zloader liblsposed_loader.so zl_companion; do
    if [ -f "$OUT/$f" ]; then
        printf '    %-24s %10d B  %s\n' "$f" "$(stat -c %s "$OUT/$f")" "$(sha256sum "$OUT/$f" | cut -c1-16)"
    else
        echo "    !! 缺失 $f"
    fi
done
