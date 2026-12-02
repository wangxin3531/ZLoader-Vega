#!/system/bin/sh
# WebUI / 开机一键热重载 ZLoader-Vega（带互斥锁防双实例 + 迁回根 cgroup 免疫墓碑冻结）
VARDIR=/data/adb/zloader-vector
MODDIR=/data/adb/modules/zloader_core
LSPDIR=/dev/zloader-lsposed
[ -f "$LSPDIR/liblsposed_loader.so" ] || LSPDIR=/debug_ramdisk/zloader-lsposed

if [ -e "$MODDIR/disable" ]; then
    echo "DISABLED"
    exit 0
fi

# 关键：从 WebUI (SukiSU App cgroup) 启动时，先将自身迁回根 cgroup，
# 防止切回桌面后被 ColorOS Hans / Android 15 cgroup v2 Freezer 整组冻结。
# 每个节点先判存在再写：部分内核没有 /dev/stune 或 /dev/cpuset，无条件重定向
# 会让 sh 反复打印 "can't create ...: No such file or directory" 刷屏日志。
[ -f /sys/fs/cgroup/cgroup.procs ] && echo $$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null
[ -f /dev/cpuset/cgroup.procs ] && echo $$ > /dev/cpuset/cgroup.procs 2>/dev/null
[ -f /dev/stune/cgroup.procs ] && echo $$ > /dev/stune/cgroup.procs 2>/dev/null
[ -f /sys/fs/cgroup/freezer/cgroup.procs ] && echo $$ > /sys/fs/cgroup/freezer/cgroup.procs 2>/dev/null

# v0.1-beta6 P2-D：pgrep 只认属主为 root 的进程。App 一条 `exec -a ...` 就能伪造
# argv[0]，让 pgrep 命中；本脚本用它挑"要杀/要回写"的 pid，认错就是误杀或假活。
root_pids() {
    for _rp in $(pgrep -f "$1" 2>/dev/null); do
        [ "$(stat -c %u "/proc/$_rp" 2>/dev/null)" = "0" ] && echo "$_rp"
    done
}

mkdir -p "$VARDIR" 2>/dev/null
RLOCK="$VARDIR/reload.lock"
if ! mkdir "$RLOCK" 2>/dev/null; then
    RPID=$(cat "$RLOCK/pid" 2>/dev/null)
    if [ -n "$RPID" ] && kill -0 "$RPID" 2>/dev/null; then
        echo "RELOAD_BUSY"
        exit 0
    fi
    rm -rf "$RLOCK" 2>/dev/null
    mkdir "$RLOCK" 2>/dev/null || exit 0
fi
echo $$ > "$RLOCK/pid"
trap 'rm -rf "$RLOCK"' EXIT INT TERM

if [ -f "$VARDIR/allow.list" ]; then
    cp -f "$VARDIR/allow.list" "$MODDIR/config/allow.list" 2>/dev/null
fi

# 刷新退避时间戳而非删除，避免 supervisor 在重启间隙抢先拉起第二个实例
date +%s > "$VARDIR/zloader_last"
for zp in $(root_pids '[b]in/zloader'); do
    kill -9 "$zp" 2>/dev/null
done
/system/bin/sleep 1

if [ -f "$LSPDIR/liblsposed_loader.so" ] && [ -z "$(root_pids '[b]in/zloader')" ]; then
    export ZLB_NOLOAD=1
    setsid "$MODDIR/bin/zloader" "$LSPDIR/liblsposed_loader.so" </dev/null >>"$VARDIR/zloader.out" 2>&1 &
    ZPID=$!
    echo "$ZPID" > "$VARDIR/zloader.pid"
    [ -f /sys/fs/cgroup/cgroup.procs ] && echo "$ZPID" > /sys/fs/cgroup/cgroup.procs 2>/dev/null
    date +%s > "$VARDIR/zloader_last"
    /system/bin/sleep 1
    # setsid 在部分 toybox/busybox 上会二次 fork，$! 只是中间进程。核一次 cmdline，
    # 对不上就把真实 pid 捞回来重写 —— 否则 supervisor 下一轮按 pidfile 判定"已死"，
    # 又拉起一个，双实例就是这么来的（v0.1-beta5 红队 P1）。
    if ! tr '\000' ' ' < "/proc/$ZPID/cmdline" 2>/dev/null | grep -q 'bin/zloader'; then
        for _zp in $(root_pids '[b]in/zloader'); do
            echo "$_zp" > "$VARDIR/zloader.pid"
            [ -f /sys/fs/cgroup/cgroup.procs ] && echo "$_zp" > /sys/fs/cgroup/cgroup.procs 2>/dev/null
            break
        done
    fi
    /system/bin/sleep 1
fi
pgrep -af '[b]in/zloader' || echo "NOT_RUNNING"
