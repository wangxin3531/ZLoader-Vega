#!/usr/bin/env bash
# run_host_tests.sh — 在 Linux 宿主上跑 lsposed-loader 的单元测试（不需要 Android 设备）。
#
# crate 链接了 Android 的 liblog / libdl 符号（__android_log_write、android_dlopen_ext），
# 宿主上没有，所以先编一个桩 .so 再 link 进去。
# 可选：ZL_TEST_ELF64 指向一个真实的 64 位 liblsposed_loader.so，会多跑一条真实产物回归。
# 用法：bash tools/run_host_tests.sh [zloader 源码根] [liblsposed_loader.so]
set -euo pipefail
SRC="${1:-$(cd "$(dirname "$0")/.." && pwd)/zloader}"
ELF="${2:-${ZL_TEST_ELF64:-}}"
STUB="$(mktemp -d)"
trap 'rm -rf "$STUB"' EXIT
cat > "$STUB/stub.c" <<'EOF'
#include <stdarg.h>
#include <dlfcn.h>
int __android_log_write(int p,const char*t,const char*m){(void)p;(void)t;(void)m;return 0;}
int __android_log_print(int p,const char*t,const char*f,...){(void)p;(void)t;(void)f;return 0;}
int __android_log_vprint(int p,const char*t,const char*f,va_list a){(void)p;(void)t;(void)f;(void)a;return 0;}
void* android_dlopen_ext(const char* fn,int fl,const void* ext){(void)ext;return dlopen(fn,fl);}
EOF
gcc -shared -fPIC -o "$STUB/liblogstub.so" "$STUB/stub.c" -ldl
cd "$SRC"
export RUSTFLAGS="-C link-arg=$STUB/liblogstub.so"
[ -n "$ELF" ] && export ZL_TEST_ELF64="$ELF"
cargo test --offline -p lsposed-loader --lib -- --test-threads=1
# Build5：扁平布局回归（from_with_sdk 契约）
cargo test --offline -p common --lib -- --test-threads=1
