#!/system/bin/sh
# 阶段 2 手动起注入器（调试用，不依赖开机自启）
VARDIR=/data/adb/zloader-vector
# 模块 id 现在是 zygisk_vector（Vector 硬编码要求），兼容旧名
for d in /data/adb/modules/zygisk_vector /data/adb/modules/zloader_vector; do
    [ -d "$d" ] && MODDIR="$d" && break
done
LSPDIR=/dev/zloader-lsposed
LOG="$VARDIR/manual.log"

pkill -9 -f bin/zloader 2>/dev/null
sleep 1

mkdir -p "$LSPDIR" 2>/dev/null
# 优先用 /data/local/tmp 里手动推上去的新版（方便迭代，不依赖刷模块）
if [ -f /data/local/tmp/liblsposed_loader.so ]; then
    cp -f /data/local/tmp/liblsposed_loader.so "$LSPDIR/liblsposed_loader.so"
else
    cp -f "$MODDIR/extras/vector/liblsposed_loader.so" "$LSPDIR/"
fi
cp -f "$MODDIR/extras/vector/libzygisk.so" "$LSPDIR/liblsposed.so" 2>/dev/null
chmod 0755 "$LSPDIR"; chmod 0644 "$LSPDIR"/*.so
chcon -R u:object_r:system_file:s0 "$LSPDIR" 2>/dev/null

export ZLB_NOLOAD=1

echo "=== $(date) manual start ===" > "$LOG"
nohup "$MODDIR/bin/zloader" "$LSPDIR/liblsposed_loader.so" >>"$LOG" 2>&1 &
ZPID=$!
echo "pid=$ZPID" >> "$LOG"

sleep 3
if kill -0 "$ZPID" 2>/dev/null; then
    echo "ALIVE $ZPID" >> "$LOG"
else
    echo "DIED within 3s" >> "$LOG"
fi

cat "$LOG"
echo "--- seed.log ---"
cat "$VARDIR/seed.log" 2>/dev/null
