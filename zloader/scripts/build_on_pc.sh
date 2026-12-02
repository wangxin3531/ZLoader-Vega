#!/bin/bash
# PC（x86_64 Linux）上编 ZLoader
set -e
rustup toolchain install nightly-2024-09-01 --profile minimal
rustup target add aarch64-linux-android --toolchain nightly-2024-09-01
cargo install bpf-linker

cd "$(dirname "$0")/../src/zloader"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$HOME/Android/Sdk/ndk/26.1.10909125}"
cargo +nightly-2024-09-01 xbuild --release --device phys || \
  cargo +nightly-2024-09-01 xbuild --release --device phys
echo
echo "产物：target/aarch64-linux-android/release/zloader"
