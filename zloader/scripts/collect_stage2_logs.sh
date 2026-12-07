#!/bin/bash
# ZLoader 阶段 2 诊断采集 —— PC 侧一键脚本
# 用法: bash collect_stage2_logs.sh [输出目录]
#   1) 把设备侧采集脚本推到手机，用 root 跑一遍
#   2) 把打包好的 tgz 拉回 PC
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
OUTDIR="${1:-$HERE/../deliverables/diag_$(date +%Y%m%d_%H%M%S)}"
export MSYS_NO_PATHCONV=1

# --- 找 adb ---
if [ -n "${ZL_ADB:-}" ] && [ -x "$ZL_ADB" ]; then
  ADB="$ZL_ADB"
elif command -v adb >/dev/null 2>&1; then
  ADB=adb
elif [ -x "$HOME/zloader-tc/platform-tools/adb.exe" ]; then
  ADB="$HOME/zloader-tc/platform-tools/adb.exe"
else
  echo "找不到 adb（可设置 ZL_ADB 环境变量指定，或把 platform-tools 加进 PATH）" >&2; exit 1
fi

echo "== adb: $ADB"
"$ADB" start-server >/dev/null 2>&1
"$ADB" wait-for-device

SERIAL="$("$ADB" get-serialno 2>/dev/null | tr -d '\r')"
echo "== 设备: $SERIAL"
echo "== boot_completed=$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')  uptime=$("$ADB" shell cat /proc/uptime 2>/dev/null | tr -d '\r')"

# --- 先试 adb root（userdebug 才有用，失败无害） ---
"$ADB" root >/dev/null 2>&1; sleep 2
"$ADB" wait-for-device

if ! "$ADB" shell su -c id 2>/dev/null | tr -d '\r' | grep -q 'uid=0'; then
  echo "!! 没有 root（su 不可用）。落盘日志和 /data/adb 都读不到。" >&2
  echo "!! 仍会尝试只读采集 logcat / ps / service list。" >&2
fi

mkdir -p "$OUTDIR"

# MSYS 下 adb.exe 只吃 Windows 路径：本地路径转过去，设备路径保持原样
if command -v cygpath >/dev/null 2>&1; then
  LOCAL_SCRIPT="$(cygpath -w "$HERE/zl_collect_ondevice.sh")"
  OUTDIR_W="$(cygpath -w "$OUTDIR")"
else
  LOCAL_SCRIPT="$HERE/zl_collect_ondevice.sh"
  OUTDIR_W="$OUTDIR"
fi

# --- 推设备侧脚本 ---
"$ADB" push "$LOCAL_SCRIPT" /data/local/tmp/zl_collect.sh >/dev/null 2>&1 \
  && echo "== 已推送设备侧脚本" || { echo "推送失败" >&2; exit 1; }

# --- 覆盖它一次（失败也无妨，实测多数情况能覆盖） ---
"$ADB" shell su -c "sh /data/local/tmp/zl_collect.sh" 2>&1 | tr -d '\r' | sed 's/^/  [dev] /'

# --- 拉回 ---
"$ADB" pull /data/local/tmp/zloader_diag.tgz "$OUTDIR_W/zloader_diag.tgz" 2>&1 | tr -d '\r'

if [ -f "$OUTDIR/zloader_diag.tgz" ]; then
  tar xzf "$OUTDIR/zloader_diag.tgz" -C "$OUTDIR" 2>/dev/null
  echo
  echo "== 采集完成: $OUTDIR"
  echo "-- 关键文件 --"
  ls -la "$OUTDIR/zloader_diag/" 2>/dev/null
  echo
  echo "-- 过滤后的 logcat 命中数 --"
  wc -l "$OUTDIR/zloader_diag/03_logcat_filtered.txt" 2>/dev/null
  echo
  echo "-- serial 当前持有者 --"
  cat "$OUTDIR/zloader_diag/09_serial_owner.txt" 2>/dev/null
else
  echo "!! 拉取失败，检查 /data/local/tmp/zloader_diag.tgz 是否生成" >&2
  exit 1
fi
