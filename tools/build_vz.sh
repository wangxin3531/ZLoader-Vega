#!/usr/bin/env bash
# build_vz.sh — Vector-ZD 模块包一键构建 + 硬性验收
#
# 为什么需要它
# ------------
# v0.1-beta8 首次交付时，`gradle :zygisk:zipRelease` 从 `vector-zd/zygisk/module/`
# 取脚本，而硬化版只存在于 `module/vector-zd/`。构建"成功"、包也"正常"，
# 但包内 daemon/cli/customize.sh 是上游原版，三条既有修复被静默回退。
#
# 本脚本把「同步 → 构建 → 验收」钉成一条命令，任何一步不过都直接非零退出：
#   1. 两个模块目录逐字节比对，漂移就停（除非显式 --accept-module-dir）
#   2. 检查签名四件套环境变量，缺料就停（不退化 debug key）
#   3. gradle :zygisk:zipRelease
#   4. tools/verify_vz_pack.py 验收最终 zip（20 项，含后门/旧路径/BusyBox/签名）
#
# 用法：
#   ANDROID_STORE_FILE=... ANDROID_STORE_PASSWORD=... ANDROID_KEY_ALIAS=... \
#   ANDROID_KEY_PASSWORD=... tools/build_vz.sh [--out /workspace/Vector-ZD-v0.1-beta8.zip]
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJ="$SRC_DIR/vector-zd"
OUT=""
ACCEPT_DIR=0

while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT="$2"; shift 2 ;;
        --accept-module-dir) ACCEPT_DIR=1; shift ;;
        *) echo "未知参数: $1" >&2; exit 2 ;;
    esac
done

say() { printf '\033[1m[%s]\033[0m %s\n' "$1" "$2"; }

# ---------- 1. 双目录一致性 ----------
say 1/4 "校验 module/vector-zd 与 vector-zd/zygisk/module"
drift=0
for f in daemon cli customize.sh module.prop action.sh service.sh post-fs-data.sh sepolicy.rule system.prop uninstall.sh; do
    a="$SRC_DIR/module/vector-zd/$f"
    b="$PROJ/zygisk/module/$f"
    [ -f "$a" ] && [ -f "$b" ] || continue
    if ! cmp -s "$a" "$b"; then
        echo "  漂移: $f"
        drift=$((drift + 1))
    fi
done
if [ "$drift" -gt 0 ]; then
    if [ "$ACCEPT_DIR" -eq 1 ]; then
        echo "  --accept-module-dir 已指定，按 module/vector-zd 覆盖打包模板"
        for f in daemon cli customize.sh module.prop action.sh service.sh post-fs-data.sh sepolicy.rule system.prop uninstall.sh; do
            a="$SRC_DIR/module/vector-zd/$f"
            [ -f "$a" ] && cp "$a" "$PROJ/zygisk/module/$f"
        done
    else
        echo "!! 打包模板与成品目录不一致，构建会产出被回退的脚本。"
        echo "   先人工确认哪份是对的，再执行："
        echo "     tools/build_vz.sh --accept-module-dir   # 以 module/vector-zd 为准覆盖"
        exit 1
    fi
fi
echo "  一致（10 个文件）"

# ---------- 2. 签名材料 ----------
say 2/4 "检查签名环境变量"
missing=0
for v in ANDROID_STORE_FILE ANDROID_STORE_PASSWORD ANDROID_KEY_ALIAS ANDROID_KEY_PASSWORD; do
    if [ -z "${!v:-}" ]; then echo "  缺少 $v"; missing=1; fi
done
[ "$missing" -eq 0 ] || { echo "!! 缺料即停，绝不退化 debug key"; exit 1; }
[ -r "$ANDROID_STORE_FILE" ] || { echo "!! 密钥库不可读: $ANDROID_STORE_FILE"; exit 1; }
echo "  齐备"

# JDK 必须 >= 21（AGP 9 的隐藏 API stubs 用 release 21 编译）。
# 这台构建机的 sdkman current 是 Zulu 20，直接沿用会让 :hiddenapi:stubs:compileJava
# 报 "invalid source release: 21"，所以这里显式纠正，而不是相信继承来的 JAVA_HOME。
pick_jdk() {
    local c
    for c in "${JAVA_HOME:-}" /usr/lib/jvm/java-21-openjdk-amd64 /usr/lib/jvm/java-1.21.0-openjdk-amd64; do
        [ -n "$c" ] && [ -x "$c/bin/javac" ] || continue
        local major
        major=$("$c/bin/javac" -version 2>&1 | sed -n 's/^javac \([0-9]*\).*/\1/p')
        [ -n "$major" ] && [ "$major" -ge 21 ] && { echo "$c"; return 0; }
    done
    return 1
}
JHOME="$(pick_jdk)" || { echo "!! 找不到 JDK 21+"; exit 1; }
export JAVA_HOME="$JHOME"
export ANDROID_HOME="${ANDROID_HOME:-/opt/android-sdk}"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export PATH="$JAVA_HOME/bin:$PATH"
echo "  JDK: $("$JAVA_HOME/bin/javac" -version 2>&1)"

# ---------- 3. 构建 ----------
say 3/4 "gradle :zygisk:zipRelease"
GRADLE="${GRADLE_BIN:-/opt/gradle-9.6.1/bin/gradle}"
[ -x "$GRADLE" ] || GRADLE="$(command -v gradle || true)"
[ -n "$GRADLE" ] || { echo "!! 找不到 gradle"; exit 1; }
( cd "$PROJ" && "$GRADLE" --console=plain :zygisk:zipRelease )

ZIP=$(ls -t "$PROJ"/zygisk/release/Vector-v*-Release.zip 2>/dev/null | head -1)
[ -n "$ZIP" ] || { echo "!! 未找到产物"; exit 1; }
echo "  产物: $ZIP ($(stat -c%s "$ZIP") B)"

# ---------- 4. 验收 ----------
say 4/4 "verify_vz_pack.py 硬性验收"
python3 "$SRC_DIR/tools/verify_vz_pack.py" "$ZIP" --src "$SRC_DIR"

if [ -n "$OUT" ]; then
    cp "$ZIP" "$OUT"
    echo "已复制到 $OUT"
    sha256sum "$OUT"
fi
