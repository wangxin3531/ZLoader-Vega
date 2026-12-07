#!/usr/bin/env bash
# build_armv7_linux.sh — 32 位载荷（liblsposed_loader32.so）Linux 本机编译
# 从 build_armv7.sh (Windows/MSYS) 移植：改本机 NDK/toolchain 路径 + Linux clang
set -o pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
NDK="${ZL_NDK:-/home/user/toolchains/android-sdk/ndk/29.0.14206865}"
CARGO_BIN="${ZL_CARGO_BIN:-/home/user/toolchains/cargo/bin}"
WBIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
TC="${ZL_RUSTUP_TC:-$HOME/.rustup/toolchains/nightly-2024-09-01-x86_64-unknown-linux-gnu}"

export RUSTUP_TOOLCHAIN=nightly-2024-09-01-x86_64-unknown-linux-gnu
export PATH="$TC/bin:$CARGO_BIN:$WBIN:$PATH"

export CC_armv7_linux_androideabi="$WBIN/armv7a-linux-androideabi26-clang"
export CFLAGS_armv7_linux_androideabi='--target=armv7a-linux-androideabi26'
export AR_armv7_linux_androideabi="$WBIN/llvm-ar"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$WBIN/armv7a-linux-androideabi26-clang"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS='-C link-arg=--target=armv7a-linux-androideabi26 -C link-arg=-Wl,--rosegment'

export LIBSQLITE3_FLAGS="-USQLITE_ENABLE_FTS3 -USQLITE_ENABLE_FTS3_PARENTHESIS -USQLITE_ENABLE_FTS5 -USQLITE_ENABLE_RTREE -USQLITE_ENABLE_STAT2 -USQLITE_ENABLE_STAT4 -USQLITE_ENABLE_DBSTAT_VTAB -USQLITE_ENABLE_MEMORY_MANAGEMENT"
unset RUSTFLAGS

cd "$SRC" || exit 1
echo "[armv7] 编译 32 位载荷..."
cargo build --offline --release -p lsposed-loader \
    --target armv7-linux-androideabi -Z build-std=std,panic_abort 2>&1 || exit 1

OUT="$SRC/target/armv7-linux-androideabi/release/liblsposed_loader.so"
[ -f "$OUT" ] || { echo "!! 产物缺失: $OUT"; exit 1; }
printf '    %-28s %10d B  %s\n' "liblsposed_loader32.so" "$(stat -c %s "$OUT")" "$(sha256sum "$OUT" | cut -c1-16)"
