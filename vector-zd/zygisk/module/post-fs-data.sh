#!/system/bin/sh
# Vector-ZD post-fs-data.sh — 清除 dex2oat 全局特征 + 跨重启清锁
MODDIR=${0%/*}
cd "$MODDIR" || exit 0

VARDIR=/data/adb/vector_zd

# lockfix：supervisor.lock 是目录（内含 pid），vectord_last 是重启节流时间戳。
# 两者都不该跨重启存活——否则重启后读到的是"上一个世代的 PID"，
# 新守护进程会被误判成重复实例而直接退出。
rm -rf "$VARDIR/supervisor.lock" "$VARDIR/vectord_last" 2>/dev/null

# 全局 dex2oat flags 必须保持为空；禁用内联仅由框架对作用域内 App 生效。
# 若系统或其他模块残留该属性，在此删除。
if command -v resetprop >/dev/null 2>&1; then
    FLAGS=$(resetprop dalvik.vm.dex2oat-flags 2>/dev/null)
    if [ -n "$FLAGS" ]; then
        resetprop --delete dalvik.vm.dex2oat-flags 2>/dev/null
    fi
fi
exit 0
