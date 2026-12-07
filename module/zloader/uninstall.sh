#!/system/bin/sh
# 卸载收尾：先优雅退出注入器与 companion，再停 inotifyd，最后清理残留目录与日志。
VARDIR=/data/adb/zloader-vector

terminate_pid() {
    _pf="$1"
    [ -f "$_pf" ] || return 0
    _pid=""
    read -r _pid < "$_pf" 2>/dev/null
    case "$_pid" in
        ''|*[!0-9]*) return 0 ;;
    esac
    kill -TERM "$_pid" 2>/dev/null
    # 给优雅退出留一个短窗口；超时仍存活再强杀兜底
    i=0
    while [ "$i" -lt 5 ]; do
        kill -0 "$_pid" 2>/dev/null || return 0
        /system/bin/sleep 0.2 2>/dev/null
        i=$((i + 1))
    done
    kill -9 "$_pid" 2>/dev/null
}

# 1) 读 pidfile，先 SIGTERM 通知注入器与 companion 优雅退出
terminate_pid "$VARDIR/zloader.pid"
terminate_pid "$VARDIR/companion.pid"

# 2) 兜底：按命令行捞残留进程，先 TERM 后 KILL
for p in $(pgrep -f '[b]in/zloader' 2>/dev/null); do kill -TERM "$p" 2>/dev/null; done
for p in $(pgrep -f '[z]l_companion' 2>/dev/null); do kill -TERM "$p" 2>/dev/null; done
/system/bin/sleep 1 2>/dev/null
for p in $(pgrep -f '[b]in/zloader' 2>/dev/null); do kill -9 "$p" 2>/dev/null; done
for p in $(pgrep -f '[z]l_companion' 2>/dev/null); do kill -9 "$p" 2>/dev/null; done

# 3) 停掉持有 /data/adb/lspd/config watch 的 inotifyd
for p in $(pgrep -f '[i]notifyd.*on_scope_change.sh' 2>/dev/null); do kill -9 "$p" 2>/dev/null; done

# 4) 清理运行目录、日志与 tmpfs 载荷镜像
rm -rf "$VARDIR" /data/adb/zloader-vector.log /dev/zloader-lsposed /debug_ramdisk/zloader-lsposed
