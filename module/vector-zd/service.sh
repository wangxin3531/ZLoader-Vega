#!/system/bin/sh
# Vector-ZD service.sh — KernelSU / Android 15 (mksh) 兼容守护脚本
MODDIR=${0%/*}
cd "$MODDIR" || exit 0

SLEEP=/system/bin/sleep
VARDIR=/data/adb/vector_zd
LOCK="$VARDIR/supervisor.lock"
mkdir -p "$VARDIR" 2>/dev/null

# ColorOS 15 防墓碑冻结：将自身迁回根 cgroup。
# 只在 cgroup 文件真的存在时写——某些内核/容器里这些路径不存在，
# 无条件重定向在某些 shell 下会留下空文件或直接报错。
pin_cgroup() {
    [ -f /sys/fs/cgroup/cgroup.procs ] && echo "$1" > /sys/fs/cgroup/cgroup.procs 2>/dev/null
    [ -f /sys/fs/cpuset/cgroup.procs ] && echo "$1" > /sys/fs/cpuset/cgroup.procs 2>/dev/null
    [ -f /sys/fs/cgroup/freezer/cgroup.procs ] && echo "$1" > /sys/fs/cgroup/freezer/cgroup.procs 2>/dev/null
    return 0
}

pin_cgroup $$

[ -e "$MODDIR/disable" ] && exit 0

start_daemon() {
    pin_cgroup $$
    exec "$MODDIR/daemon" --system-server-max-retry=3 "$@"
}

if [ "$1" = "--supervise" ]; then
    mkdir -p "$LOCK" 2>/dev/null
    echo $$ > "$LOCK/pid"
    while true; do
        [ -e "$MODDIR/disable" ] && exit 0
        if ! pgrep -f '^vectord' >/dev/null 2>&1; then
            NOW=$(date +%s)
            LAST=$(cat "$VARDIR/vectord_last" 2>/dev/null || echo 0)
            if [ $((NOW - LAST)) -ge 30 ]; then
                echo "$NOW" > "$VARDIR/vectord_last"
                start_daemon </dev/null >/dev/null 2>&1 &
            fi
        fi
        "$SLEEP" 10
    done
    exit 0
fi

# 非 --supervise 入口：检查已有守护进程，防止重复拉起。
# lockfix：PID 会跨重启复用，光看 kill -0 会把"上辈子那个 PID 现在恰好被
# 别的进程占用"当成"守护进程还活着"，于是永远不再启动。这里额外核对
# cmdline 里确实是本模块的 service.sh。
if [ -f "$LOCK/pid" ]; then
    OLD=$(cat "$LOCK/pid" 2>/dev/null)
    if [ -n "$OLD" ] && kill -0 "$OLD" 2>/dev/null; then
        if tr '\0' ' ' < "/proc/$OLD/cmdline" 2>/dev/null | grep -Fq "vector_zd/service.sh"; then
            exit 0
        fi
    fi
fi

setsid sh "$MODDIR/service.sh" --supervise </dev/null >/dev/null 2>&1 &
"$SLEEP" 1
exit 0
