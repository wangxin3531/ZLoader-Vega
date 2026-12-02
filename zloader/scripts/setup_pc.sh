#!/usr/bin/env bash
# ============================================================
#  ZLoader 工具链一键安装（Linux / macOS）
#  用法： bash setup_pc.sh        安装
#         bash setup_pc.sh --verify
# ============================================================
set -euo pipefail

green(){ printf '\033[32m[+] %s\033[0m\n' "$1"; }
cyan(){ printf '\033[36m[*] %s\033[0m\n' "$1"; }
yellow(){ printf '\033[33m[!] %s\033[0m\n' "$1"; }

VERIFY=0
[ "${1:-}" = "--verify" ] && VERIFY=1

# ---------- 1. 基础依赖 ----------
cyan "安装基础依赖"
if command -v apt-get >/dev/null; then
  sudo apt-get update -y
  sudo apt-get install -y git curl unzip zip openjdk-17-jdk clang lld llvm libc++-dev make pkg-config
elif command -v dnf >/dev/null; then
  sudo dnf install -y git curl unzip zip java-17-openjdk-devel clang lld llvm make
elif command -v brew >/dev/null; then
  brew install git curl openjdk@17 llvm
fi

# ---------- 2. Rust ----------
if ! command -v rustc >/dev/null; then
  cyan "安装 Rust"
  export RUSTUP_DIST_SERVER="https://rsproxy.cn"
  export RUSTUP_UPDATE_ROOT="https://rsproxy.cn/rustup"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
fi
# shellcheck disable=SC1091
source "$HOME/.cargo/env" 2>/dev/null || true

# rustup 官方源国内常超时 → rsproxy 镜像
export RUSTUP_DIST_SERVER="https://rsproxy.cn"
export RUSTUP_UPDATE_ROOT="https://rsproxy.cn/rustup"

cyan "添加 nightly / rust-src / android 目标"
# 锁定 nightly-2024-09-01：新版 nightly 改了 try 块的 From 语义，源码编译不过
rustup toolchain install nightly-2024-09-01 --profile minimal
rustup component add rust-src --toolchain nightly-2024-09-01
rustup target add aarch64-linux-android
rustup target add aarch64-linux-android --toolchain nightly-2024-09-01

# ---------- 3. cargo 镜像 ----------
mkdir -p "$HOME/.cargo"
if [ ! -f "$HOME/.cargo/config.toml" ]; then
  cat > "$HOME/.cargo/config.toml" <<'CFG'
[source.crates-io]
replace-with = "rsproxy-sparse"

[source.rsproxy-sparse]
registry = "sparse+https://rsproxy.cn/index/"

[net]
git-fetch-with-cli = true
CFG
  green "cargo 镜像已写入 rsproxy.cn"
fi

# ---------- 4. bpf-linker ----------
cyan "安装 bpf-linker（编译期较久）"
cargo install bpf-linker --locked || yellow "bpf-linker 安装失败，稍后手动排查"

# ---------- 5. Android SDK ----------
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
if [ ! -d "$SDK/cmdline-tools/latest" ]; then
  cyan "下载 Android commandline-tools"
  mkdir -p "$SDK/cmdline-tools"
  TMP=$(mktemp -d)
  if [[ "$(uname -s)" == "Darwin" ]]; then
    URL="https://dl.google.com/android/repository/commandlinetools-mac-11076708_latest.zip"
  else
    URL="https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip"
  fi
  curl -L "$URL" -o "$TMP/tools.zip"
  unzip -q "$TMP/tools.zip" -d "$TMP"
  mv "$TMP/cmdline-tools" "$SDK/cmdline-tools/latest"
  rm -rf "$TMP"
fi

export ANDROID_HOME="$SDK"
export ANDROID_SDK_ROOT="$SDK"
SM="$SDK/cmdline-tools/latest/bin/sdkmanager"
if [ -x "$SM" ]; then
  cyan "安装 platform-tools / platform 34 / build-tools 34 / NDK"
  yes | "$SM" --sdk_root="$SDK" "platform-tools" "platforms;android-34" "build-tools;34.0.0" "ndk;26.1.10909125" >/dev/null
  yes | "$SM" --sdk_root="$SDK" --licenses >/dev/null || true
fi

# ---------- 6. 环境变量 ----------
SHELL_RC="$HOME/.bashrc"
[ -n "${ZSH_VERSION:-}" ] && SHELL_RC="$HOME/.zshrc"
if ! grep -q "ANDROID_HOME" "$SHELL_RC" 2>/dev/null; then
  {
    echo ""
    echo "# ==== ZLoader toolchain ===="
    echo "export ANDROID_HOME=$SDK"
    echo "export ANDROID_SDK_ROOT=$SDK"
    echo "export PATH=\$HOME/.cargo/bin:\$PATH"
  } >> "$SHELL_RC"
  green "已写入 $SHELL_RC"
fi

# ---------- 7. 验证 ----------
if [ "$VERIFY" = "1" ]; then
  echo "===== 环境检查 ====="
  rustc -V; cargo -V
  rustup target list --installed
  bpf-linker --version || yellow "bpf-linker 缺失"
  java -version 2>&1 | head -1
  echo "ANDROID_HOME=$ANDROID_HOME"
  [ -d "$SDK/ndk/26.1.10909125" ] && green "NDK 26.1.10909125 就绪" || yellow "NDK 未就绪"
  [ -x "$SDK/build-tools/34.0.0/aapt2" ] && green "build-tools 34 就绪" || yellow "build-tools 未就绪"
fi

green "完成。重开终端让环境变量生效。"

cyan "网络说明"
cat <<'NET'
  · winget/apt/brew、JDK、Android SDK → 官方 CDN，国内一般可达
  · rustup、crates.io                → 已改用 rsproxy.cn 镜像
  · GitHub（z-loader / KernelPatch）  → 国内常慢，建议代理；无代理可用：
      git clone https://ghproxy.net/https://github.com/Mufanc/z-loader.git
NET

