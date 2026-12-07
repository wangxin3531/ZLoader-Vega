#!/system/bin/sh
# ZLoader-Vega 模块 Action：读取 runtime_state，点击时清理熔断并恢复注入。
# 用法：action.sh         打印当前状态；若 circuit_open.state 存在则一并清理
#       action.sh clear   只清理熔断状态
MODDIR=${0%/*}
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
    rm -f "$STATE_DIR/circuit_open.state"
    echo "done; daemon will resume injection on next loop"
fi
