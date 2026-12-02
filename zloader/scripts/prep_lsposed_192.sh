#!/usr/bin/env bash
# 取 LSPosed 1.9.2(7181) 的注入件，放进 zloader 探针模块
# 用法： bash prep_lsposed_192.sh <模块目录>   （默认 ./module）
set -euo pipefail
MOD="${1:-./module}"
VER="${LSP_VER:-1.9.2}"
CODE="${LSP_CODE:-7024}"   # 官方发布只有 7024；7181 是内测版，需自备 zip
URL="${LSP_ZIP:-https://github.com/LSPosed/LSPosed/releases/download/v${VER}/LSPosed-v${VER}-${CODE}-zygisk-release.zip}"
TMP="$(mktemp -d)"

echo "[*] 下载 LSPosed v${VER}-${CODE}"
curl -L --fail -o "$TMP/lsp.zip" "$URL"

echo "[*] 解包"
python3 - "$TMP/lsp.zip" "$TMP/x" <<'PY'
import sys, zipfile, os
z=zipfile.ZipFile(sys.argv[1]); z.extractall(sys.argv[2])
PY

echo "[*] 找注入件"
LIB=$(find "$TMP/x" -name "libpreload64.so" | head -1)
DEX=$(find "$TMP/x" -name "framework.dex" | head -1)
DAEMON=$(find "$TMP/x" -maxdepth 1 -name "daemon.apk" | head -1)
[ -n "$LIB" ] || { echo "没找到 libpreload64.so"; exit 1; }
[ -n "$DEX" ] || { echo "没找到 framework.dex"; exit 1; }

mkdir -p "$MOD/extras/lsposed"
cp -f "$LIB" "$MOD/extras/lsposed/liblsposed.so"
cp -f "$DEX" "$MOD/extras/lsposed/framework.dex"
[ -n "$DAEMON" ] && cp -f "$DAEMON" "$MOD/extras/lsposed/daemon.apk" || true

echo "[+] 已放入 $MOD/extras/lsposed/"
ls -lh "$MOD/extras/lsposed/"
echo
echo "下一步：把下面这段并进模块的 post-fs-data.sh ——"
cat <<'SNIP'
# --- zloader: 把 LSPosed 注入件放进 tmpfs（目标进程读得到） ---
LSPDIR=/debug_ramdisk/zloader-lsposed
mkdir -p "$LSPDIR"
cp -f "$MODDIR/extras/lsposed/liblsposed.so" "$LSPDIR/liblsposed.so" 2>/dev/null
chmod 0644 "$LSPDIR/liblsposed.so" 2>/dev/null
echo "$(date '+%m-%d %H:%M:%S') lsposed payload -> $LSPDIR" >> /data/adb/zloader-probe/post-fs-data.log
SNIP
rm -rf "$TMP"
