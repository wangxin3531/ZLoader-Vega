#!/system/bin/sh
# ZLoader-Vega 模块 Action：读取 runtime_state，点击时清理熔断并恢复注入。
# 用法：action.sh         打印当前状态；若 circuit_open.state 存在则一并清理
#       action.sh clear   只清理熔断状态
#       action.sh prep    软重启一键准备（热 sepolicy + 白名单/单守护刷新）
#       action.sh reboot  准备后直接 setprop ctl.restart zygote
MODDIR=${0%/*}
VARDIR=${ZLOADER_VARDIR:-/data/adb/zloader-vector}
export ZLOADER_VARDIR="$VARDIR"

echo "provider=ZLoader code"
echo "compat_abi=zygisk_v1_to_v5"
echo "zn_api=v4"

action_zloader_pid() {
    _ap=$(cat "$VARDIR/zloader.pid" 2>/dev/null)
    case "$_ap" in
        ''|*[!0-9]*) ;;
        *)
            if [ -d "/proc/$_ap" ] && [ "$(stat -c %u "/proc/$_ap" 2>/dev/null)" = "0" ] && kill -0 "$_ap" 2>/dev/null; then
                echo "$_ap"
                return 0
            fi
            ;;
    esac
    for _ap in $(pgrep -f '[b]in/zloader' 2>/dev/null); do
        [ "$(stat -c %u "/proc/$_ap" 2>/dev/null)" = "0" ] || continue
        if kill -0 "$_ap" 2>/dev/null; then
            echo "$_ap"
            return 0
        fi
    done
    return 1
}

# v0.3.1：管理器 Action 入口直接暴露软重启准备；先于状态读取执行。
if [ "${1:-}" = "prep" ] || [ "${1:-}" = "reboot" ]; then
    if [ -x "$MODDIR/bin/soft_reboot_prep.sh" ]; then
        _arg=""
        [ "$1" = "reboot" ] && _arg="--reboot"
        exec sh "$MODDIR/bin/soft_reboot_prep.sh" $_arg
    fi
    echo "! bin/soft_reboot_prep.sh missing"
    exit 1
fi

# v0.4.5 修订版：无参点击就是一键拉起。已有 root 守护时不重复拉起；
# 模块被 disable 时保持零副作用，只打印现有状态。
if [ -z "${1:-}" ]; then
    if [ -e "$MODDIR/disable" ]; then
        echo "ZLoader-Vega module is disabled; auto-start skipped"
    elif ! action_zloader_pid >/dev/null; then
        echo "ZLoader-Vega not running; preparing hot stage..."
        _auto_rc=0
        ZLOADER_VARDIR="$VARDIR" sh "$MODDIR/bin/soft_reboot_prep.sh" >/dev/null 2>&1 || _auto_rc=$?
        if [ "$_auto_rc" = "0" ]; then
            echo "已自动拉起，现在可直接点击管理器软重启生效"
            echo "Auto-start complete: tap Soft Reboot in the manager to take effect."
        else
            echo "自动拉起失败，请查看 $VARDIR.log"
            echo "Auto-start failed; check /data/adb/zloader-vector.log."
        fi
    fi
fi

STATE=""
STATE_DIR=""

for _d in /dev/zloader-lsposed /debug_ramdisk/zloader-lsposed "${ZLOADER_VARDIR:-/data/adb/zloader-vector}"; do
    if [ -f "$_d/runtime_state" ]; then
        STATE="$_d/runtime_state"
        STATE_DIR="$_d"
        break
    fi
done

if [ -z "$STATE_DIR" ]; then
    STATE_DIR="${ZLOADER_VARDIR:-/data/adb/zloader-vector}"
    STATE="$STATE_DIR/runtime_state"
fi

if [ "$1" = "clear" ] && [ ! -f "$STATE_DIR/circuit_open.state" ]; then
    echo "circuit_open.state not present; injection already active"
    exit 0
fi

echo "ZLoader-Vega runtime state"
if [ -f "$STATE" ]; then
    cat "$STATE"
else
    echo "mode=unknown"
    echo "loader_mode=default"
    echo "circuit_open=0"
    echo "scope_count=0"
    echo "crash_count=0"
fi

if [ -f "$STATE_DIR/circuit_open.state" ]; then
    echo "---"
    echo "circuit open detected; clearing $STATE_DIR/circuit_open.state"
    rm "$STATE_DIR/circuit_open.state" 2>/dev/null || :
    echo "done; daemon will resume injection on next loop"
fi
