#!/usr/bin/env bash
# build_armv7.sh — 32 位载荷（liblsposed_loader32.so）单独编译
#
# 为什么单独一个脚本：aarch64 与 armv7 的 CC/CFLAGS/linker 完全不同，
# build_native.sh 里那套 CARGO_TARGET_* 只覆盖 64 位。32 位的产物是
# lib/liblsposed_loader32.so（模块包里的 32 位 bridge），不进 zloader 主二进制。
#
# 本机（Windows + MSYS bash）特化点：
#   * NDK 里没有 armv7 std —— rustup 离线装不上 target，只能 -Z build-std 现场编；
#   * cargo 只在 rustup toolchain 目录下（$CARGO_HOME/bin 是空壳）。
set -o pipefail

ROOT=/d/workbuddy-all/toolchain
SRC="$(cd "$(dirname "$0")/.." && pwd)"
TC="$ROOT/.rustup/toolchains/nightly-2024-09-01-x86_64-pc-windows-gnu"
WBIN='D:\workbuddy-all\toolchain\zloader-tc\sdk\ndk\27.2.12479018\toolchains\llvm\prebuilt\windows-x86_64\bin'

export RUSTUP_TOOLCHAIN=nightly-2024-09-01-x86_64-pc-windows-gnu
export CARGO_HOME="$ROOT/cargo-home-v1.82"
export RUSTUP_HOME="$ROOT/.rustup"
export PATH="$TC/bin:$PATH"

export CC_armv7_linux_androideabi="$WBIN\\clang.exe"
export CFLAGS_armv7_linux_androideabi='--target=armv7a-linux-androideabi26'
export AR_armv7_linux_androideabi="$WBIN\\llvm-ar.exe"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$WBIN\\clang.exe"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS='-C link-arg=--target=armv7a-linux-androideabi26'

# 与 64 位同口径：关掉 libsqlite3-sys 里用不上的扩展
export LIBSQLITE3_FLAGS="-USQLITE_ENABLE_FTS3 -USQLITE_ENABLE_FTS3_PARENTHESIS -USQLITE_ENABLE_FTS5 -USQLITE_ENABLE_RTREE -USQLITE_ENABLE_STAT2 -USQLITE_ENABLE_STAT4 -USQLITE_ENABLE_DBSTAT_VTAB -USQLITE_ENABLE_MEMORY_MANAGEMENT"

# 必须 unset：RUSTFLAGS="" 仍然"存在"，会盖掉 CARGO_TARGET_*_RUSTFLAGS 里的 --target
unset RUSTFLAGS

cd "$SRC" || exit 1
"$TC/bin/cargo.exe" build --release -p lsposed-loader \
    --target armv7-linux-androideabi -Z build-std=std,panic_abort || exit 1

OUT="$SRC/target/armv7-linux-androideabi/release/liblsposed_loader.so"
[ -f "$OUT" ] || { echo "!! 产物缺失: $OUT"; exit 1; }
printf '    %-28s %10d B  %s\n' "liblsposed_loader32.so" "$(stat -c %s "$OUT")" "$(sha256sum "$OUT" | cut -c1-16)"
