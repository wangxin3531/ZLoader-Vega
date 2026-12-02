#!/system/bin/sh
MODDIR=${0%/*}
cd "$MODDIR" || exit 0

LOG=/data/adb/zloader-vector.log
VARDIR=/data/adb/zloader-vector
mkdir -p "$VARDIR"
SLEEP=/system/bin/sleep

# --- 单实例锁：service.sh 被重复触发时只留一个 supervisor ---
LOCK="$VARDIR/supervisor.lock"
if [ -f "$LOCK/pid" ]; then
    OLD=$(cat "$LOCK/pid" 2>/dev/null)
    if [ -n "$OLD" ] && kill -0 "$OLD" 2>/dev/null; then
        echo "===== $(date '+%m-%d %H:%M:%S') service: 已有 supervisor pid=$OLD，本实例退出 =====" >> "$LOG"
        exit 0
    fi
fi
mkdir -p "$LOCK" 2>/dev/null
echo $$ > "$LOCK/pid"
echo "===== $(date '+%m-%d %H:%M:%S') service (v0.6.1-lsp1110) pid=$$ =====" >> "$LOG"

# --- 1. boot 完成即清 trying ---
(
    i=0
    while [ "$i" -lt 60 ]; do
        if [ "$(getprop sys.boot_completed)" = "1" ]; then
            rm -f "$VARDIR/trying"
            echo "$(date '+%m-%d %H:%M:%S') boot completed, trying cleared" >> "$LOG"
            exit 0
        fi
        "$SLEEP" 5
        i=$((i + 1))
    done
    echo "! boot_completed 5 分钟未到位，保留 trying" >> "$LOG"
) </dev/null >/dev/null 2>&1 &

# --- 2. lspd 守护（30 秒退避，防止异常时空转 fork）---
(
    while true; do
        if ! pgrep -f '[l]spd' >/dev/null 2>&1; then
            NOW=$(date +%s)
            LAST=$(cat "$VARDIR/lspd_last" 2>/dev/null || echo 0)
            if [ $((NOW - LAST)) -ge 30 ]; then
                echo "$NOW" > "$VARDIR/lspd_last"
                echo "===== $(date '+%m-%d %H:%M:%S') lspd start =====" >> "$LOG"
                setsid sh "$MODDIR/daemon" --system-server-max-retry=3 </dev/null >>"$LOG" 2>&1 &
            fi
        fi
        "$SLEEP" 10
    done
) </dev/null >/dev/null 2>&1 &

# --- 3. ZLoader 守护 ---
(
    while true; do
        if ! pgrep -f '[b]in/zloader' >/dev/null 2>&1; then
            LSPDIR=/dev/zloader-lsposed
            [ -f "$LSPDIR/liblsposed_loader.so" ] || LSPDIR=/debug_ramdisk/zloader-lsposed
            if [ -f "$LSPDIR/liblsposed_loader.so" ]; then
                export ZLB_NOLOAD=1
                setsid "$MODDIR/bin/zloader" "$LSPDIR/liblsposed_loader.so" </dev/null >>"$VARDIR/zloader.out" 2>&1 &
                echo "===== $(date '+%m-%d %H:%M:%S') zloader start pid=$! =====" >> "$LOG"
            fi
        fi
        "$SLEEP" 15
    done
) </dev/null >/dev/null 2>&1 &
