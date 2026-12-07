#!/bin/bash
# 抓"开机 0~60 秒"的 logcat —— 必须在重启*之前*启动
# 用法: bash capture_boot_logcat.sh [输出目录]
#   启动后自己 reboot 手机（或另开窗口 adb reboot），脚本会自动等重连、
#   重连瞬间先 dump 整个缓冲区（含 adb 起来之前的开机日志），再持续流式记录。
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
OUTDIR="${1:-$HERE/../deliverables/bootlog_$(date +%Y%m%d_%H%M%S)}"
export MSYS_NO_PATHCONV=1

if [ -n "${ZL_ADB:-}" ] && [ -x "$ZL_ADB" ]; then ADB="$ZL_ADB"
elif command -v adb >/dev/null 2>&1; then ADB=adb
elif [ -x "$HOME/zloader-tc/platform-tools/adb.exe" ]; then ADB="$HOME/zloader-tc/platform-tools/adb.exe"
else echo "找不到 adb（可设置 ZL_ADB 环境变量指定）" >&2; exit 1; fi

mkdir -p "$OUTDIR"
LOG="$OUTDIR/boot.logcat"
PRE="$OUTDIR/boot_buffer_dump.txt"

echo "== 输出: $OUTDIR"
echo "== 现在请重启手机（adb reboot 或长按电源）"
echo "== 等待设备重新上线……"

# 先等它消失（避免匹配到重启前的旧连接）
for _ in $(seq 1 20); do
  [ -z "$("$ADB" get-serialno 2>/dev/null | tr -d '\r' | grep -v '^$')" ] && break
  sleep 1
done

"$ADB" wait-for-device 2>/dev/null
echo "== 设备上线 $(date +%H:%M:%S)，先 dump 全缓冲区"
"$ADB" logcat -b all -d -v threadtime > "$PRE" 2>/dev/null
wc -l "$PRE"

echo "== 开始流式记录（Ctrl-C 结束）"
timeout 180 "$ADB" logcat -b all -v threadtime >> "$LOG" 2>/dev/null

echo "== 结束，补一次收尾 dump"
"$ADB" logcat -b all -d -v threadtime > "$OUTDIR/boot_after.txt" 2>/dev/null

KEY='LSPosed|lspd|BridgeService|execTransact|LSPlant|DexFile|ZLBAPI|ZLoader|zloader|no response from bridge|Fail to get binder|ZLB_|after_specialize|uprobe attached|stack LR|loader start'
cat "$PRE" "$LOG" "$OUTDIR/boot_after.txt" 2>/dev/null | grep -Ei "$KEY" > "$OUTDIR/boot_filtered.txt"
echo "== 过滤命中 $(wc -l < "$OUTDIR/boot_filtered.txt") 行 -> $OUTDIR/boot_filtered.txt"
