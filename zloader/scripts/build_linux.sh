#!/usr/bin/env bash
# build_linux.sh — 把 build_native.sh 的 Windows 宿主流程移植到本机 Linux 离线编译
#   bash scripts/build_linux.sh [ebpf|userspace|all] [release|debug]
# 产物：src/zloader/target/aarch64-linux-android/<profile>/{zloader,liblsposed_loader.so,zl_scope_sync}
set -o pipefail

STEP="${1:-all}"
PROFILE_ARG="${2:-release}"
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"
NDK="${ZL_NDK:-$HOME/toolchains/android-sdk/ndk/29.0.14206865}"
CARGO_BIN="${ZL_CARGO_BIN:-$HOME/toolchains/cargo/bin}"
PREBUILT="$(echo "$NDK"/toolchains/llvm/prebuilt/*/bin)"
CLANG="$PREBUILT/aarch64-linux-android26-clang"
AR="$PREBUILT/llvm-ar"
TOOLCHAIN="nightly-2024-09-01-x86_64-unknown-linux-gnu"
BPF_LINKER="$CARGO_BIN/bpf-linker"

echo "[*] SRC      = $SRC"
echo "[*] NDK      = $NDK"
echo "[*] CLANG    = $CLANG"
echo "[*] TOOLCHAIN= $TOOLCHAIN"
echo "[*] bpf-link = $([ -x "$BPF_LINKER" ] && echo present || echo MISSING)"

export RUSTUP_TOOLCHAIN="$TOOLCHAIN"
export PATH="$CARGO_BIN:$PREBUILT:$(dirname "$BPF_LINKER"):$PATH"
export PROFILE="$PROFILE_ARG"
export PROJECT_ROOT="$SRC"
export EBPF_TARGET="bpfel-unknown-none"
export CARGO_NET_GIT_FETCH_WITH_CLI=true

EXTRA=""
[ "$PROFILE_ARG" = "release" ] && EXTRA="--release"

build_ebpf() {
    echo "[*] === eBPF ($PROFILE_ARG: ringbuf + perf) ==="
    export CARGO_CFG_BPF_TARGET_ARCH=aarch64
    export RUSTFLAGS='--cfg ebpf_target_arch="aarch64"'
    [ "$PROFILE_ARG" = "release" ] && export RUSTFLAGS="$RUSTFLAGS --cfg is_debug"
    EBPF_DIR="$SRC/target/bpfel-unknown-none/$PROFILE_ARG"
    mkdir -p "$EBPF_DIR" || return 1

    # v0.2.1：默认 RingBuf 与 perf-channel 备选各产一份，供加载期探测切换。
    _build_variant() {
        _feat="$1"; _name="$2"
        if [ -n "$_feat" ]; then
            _extra="--features $_feat"
        else
            _extra=""
        fi
        ( cd "$SRC/loader/ebpf" && cargo build --target bpfel-unknown-none -Z build-std=core $EXTRA $_extra ) || { echo "!! eBPF compile failed ($_name)"; return 1; }
        [ -f "$EBPF_DIR/zloader-ebpf" ] || { echo "!! eBPF output missing: $EBPF_DIR/zloader-ebpf"; return 1; }
        cp -f "$EBPF_DIR/zloader-ebpf" "$EBPF_DIR/$_name" || return 1
        printf '    %-28s %10d B  %s\n' "$_name" "$(stat -c %s "$EBPF_DIR/$_name")" "$(sha256sum "$EBPF_DIR/$_name" | cut -c1-16)"
    }
    _build_variant "" zloader-ebpf-ringbuf || return 1
    _build_variant perf-channel zloader-ebpf-perf || return 1
    echo "[*] eBPF ok (both variants)"
}

build_userspace() {
    echo "[*] === userspace ($PROFILE_ARG) ==="
    unset RUSTFLAGS
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CLANG"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$AR"
    # v0.3.6：build-std 的 compiler_builtins 未编 C intrinsic 时，链接 NDK 自带
    # compiler-rt builtins（其对象同样带 BTI）补齐 __floatunditf/__floatditf。
    # v0.3.7：显式取单个存在文件，避免多版本 clang 的 glob 展开成多个路径。
    BUILTINS="$(ls "$PREBUILT"/../lib/clang/*/lib/linux/libclang_rt.builtins-aarch64-android.a 2>/dev/null | head -n 1)"
    [ -f "$BUILTINS" ] || { echo "!! compiler-rt builtins not found"; return 1; }
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-Z branch-protection=bti -C link-arg=--target=aarch64-linux-android26 -C link-arg=-Wl,--rosegment -C link-arg=-Wl,--gc-sections -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=$BUILTINS -C link-arg=-Wl,-z,bti-report=error"
    export CC_aarch64_linux_android="$CLANG"
    export CFLAGS_aarch64_linux_android='--target=aarch64-linux-android26 -mbranch-protection=bti'
    export AR_aarch64_linux_android="$AR"
    export LIBSQLITE3_FLAGS="-USQLITE_ENABLE_FTS3 -USQLITE_ENABLE_FTS3_PARENTHESIS -USQLITE_ENABLE_FTS5 -USQLITE_ENABLE_RTREE -USQLITE_ENABLE_STAT2 -USQLITE_ENABLE_STAT4 -USQLITE_ENABLE_DBSTAT_VTAB -USQLITE_ENABLE_MEMORY_MANAGEMENT"
    PKGS="-p loader -p lsposed-loader"
    FEAT_ARGS=()
    if [ "${ZL_ZLDEBUG:-0}" = "1" ]; then
        FEAT_ARGS=(--features loader/zld-debug)
        echo "[*] Cargo feature: loader/zld-debug"
    fi
    ( cd "$SRC" && cargo build $EXTRA -Z build-std=std,panic_abort --target aarch64-linux-android $PKGS "${FEAT_ARGS[@]}" ) || { echo "!! userspace compile failed"; return 1; }
    echo "[*] === artifacts ==="
    OUT="$SRC/target/aarch64-linux-android/$PROFILE_ARG"
    OBJCOPY="$PREBUILT/llvm-objcopy"
    for f in zloader liblsposed_loader.so; do
        if [ -f "$OUT/$f" ]; then
            # `.comment` 为编译器非加载注释段；剥除后仍保留全部动态段/BTI/16K 对齐，
            # 可回收约 387 B，避免 ZN 兼容层引入 lzma-rs 后刚好越过 550 KB 红线。
            if [ -x "$OBJCOPY" ]; then
                "$OBJCOPY" --remove-section=.comment "$OUT/$f" || return 1
            fi
            printf '    %-26s %10d B  %s\n' "$f" "$(stat -c %s "$OUT/$f")" "$(sha256sum "$OUT/$f" | cut -c1-16)"
        else
            echo "    (skip/missing) $f"
        fi
    done
}

case "$STEP" in
    ebpf)      build_ebpf ;;
    userspace) build_userspace ;;
    all)       build_ebpf && build_userspace ;;
    *) echo "usage: $0 [ebpf|userspace|all] [release|debug]"; exit 2 ;;
esac
