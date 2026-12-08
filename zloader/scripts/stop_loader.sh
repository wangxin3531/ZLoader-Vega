#!/system/bin/sh
# 紧急停止：杀掉注入器，并把所有被它停在 SIGSTOP 的进程放出来。
#
# 为什么需要单独一个脚本：
#   注入器的契约是"eBPF 先停进程，用户态再决定注入与否"。只要用户态那一步
#   没走完（被杀、阻塞、事件丢），进程就会永久停在 T 状态，表现是：
#     - 桌面黑掉 / 某个 App 卡死 / 开机卡在动画
#   进程本身没死，发个 SIGCONT 就能救回来，不用重启。
#
# 用法：
#   adb push stop_loader.sh /data/local/tmp/
#   adb shell su -c "sh /data/local/tmp/stop_loader.sh"

echo "=== $(date) stop_loader ==="

echo "- 杀注入器"
pkill -9 -f 'bin/zloader' 2>/dev/null

sleep 1

echo "- 放行所有 SIGSTOP 的进程"
for pid in $(ps -A -o PID,STAT | while read -r _pid _stat; do
    case "$_stat" in
        T*|t*) echo "$_pid" ;;
    esac
done); do
    if kill -CONT "$pid" 2>/dev/null; then
        echo "  CONT $pid"
    fi
done

sleep 1

LEFT=$(ps -A -o STAT | grep -c '^[Tt]')
echo "- 仍处于 T 状态的进程数: $LEFT"

if [ "$LEFT" -gt 0 ]; then
    echo "  还有残留，可能需要重启；或手动 kill -CONT 对应 pid"
fi
