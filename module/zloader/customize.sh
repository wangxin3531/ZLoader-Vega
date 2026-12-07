# beta9 安装期兼容性体检
# 硬性前置：Android 12+（API >= 31）且 arm64；其余项目可降级到兼容模式。

if [ "${API:-0}" -lt 31 ]; then
    ui_print "! Unsupported SDK: ${API:-unknown}"
    abort "! Minimal supported SDK is 31 (Android 12)"
fi
ui_print "- Device SDK: $API"

case "${ARCH:-}" in
    arm64|aarch64) ui_print "- Device platform: arm64" ;;
    *)
        ui_print "! Unsupported platform: ${ARCH:-unknown}"
        abort "! This module requires an arm64 device"
        ;;
esac

# 内核主版本：参数展开取 '-' 之前的部分，不依赖文本处理工具。
KVER=$(uname -r 2>/dev/null)
KVER=${KVER%%-*}
ui_print "- Kernel version: ${KVER:-unknown}"

MISSING=""

# 1) eBPF 挂载点
if [ -d /sys/fs/bpf ]; then
    ui_print "- eBPF: ready"
else
    MISSING="$MISSING eBPF"
    ui_print "! eBPF: /sys/fs/bpf unavailable"
fi

# 2) CONFIG_UPROBES：配置文件缺失时按可用处理。
_UPROBE=1
_CFG=
if [ -f /proc/config.gz ]; then
    _CFG=/proc/config.gz
elif [ -f "/boot/config-$(uname -r)" ]; then
    _CFG="/boot/config-$(uname -r)"
fi
if [ -n "$_CFG" ]; then
    if [ "$_CFG" = /proc/config.gz ]; then
        if ! gzip -cd "$_CFG" 2>/dev/null | grep -q '^CONFIG_UPROBES=y'; then
            _UPROBE=0
        fi
    else
        if ! grep -q '^CONFIG_UPROBES=y' "$_CFG" 2>/dev/null; then
            _UPROBE=0
        fi
    fi
fi
if [ "$_UPROBE" = "1" ]; then
    ui_print "- uprobe: ready"
else
    MISSING="$MISSING uprobe"
    ui_print "! uprobe: CONFIG_UPROBES not enabled"
fi

# 3) libandroid_runtime.so 目标文件可读性。
# beta9 原版在这里调用 `zloader --compat-check`，但 zloader 根本没有这个参数：
# clap 对未知参数以非 0 退出，一旦 zip 里的二进制带可执行位，每次安装都会被判成
# "运行时符号不可读"而进入音量键门控，15 秒无操作直接 abort 安装。
# 真正的符号校验（SpecializeCommon 签名）由 zloader 启动后写 compat_check.log，
# 安装期只做文件可读性检查。
_SYMBOL=1
if [ ! -r /system/lib64/libandroid_runtime.so ] && [ ! -r /system/lib/libandroid_runtime.so ]; then
    _SYMBOL=0
fi
if [ "$_SYMBOL" = "1" ]; then
    ui_print "- runtime symbol: ready"
else
    MISSING="$MISSING runtime-symbol"
    ui_print "! runtime symbol: libandroid_runtime.so target unreadable"
fi

# 后台轮询音量键：仅记录一次选择，主流程用 /system/bin/sleep 1 计数 15 秒。
# 轮询器用 setsid 单独成组：超时后按进程组 kill，把卡在 getevent 里的子进程一并带走
# （beta9 原版只 kill 子壳，getevent 会留在安装器里一直占着 /dev/input）。
_wait_fallback_choice() {
    _key_file="$TMPDIR/.zloader_key_choice"
    FALLBACK_CHOICE=""
    rm -f "$_key_file" 2>/dev/null
    setsid /system/bin/sh -c '
        while [ ! -f "$1" ]; do
            getevent -lqc 1 2>/dev/null | while IFS= read -r _ev; do
                case "$_ev" in
                    *KEY_VOLUMEUP*)   echo up > "$1" ;;
                    *KEY_VOLUMEDOWN*) echo down > "$1" ;;
                esac
            done
            /system/bin/sleep 0.2
        done' sh "$_key_file" </dev/null >/dev/null 2>&1 &
    _poll_pid=$!
    _i=0
    while [ "$_i" -lt 15 ] && [ ! -f "$_key_file" ]; do
        /system/bin/sleep 1
        _i=$((_i + 1))
    done
    kill -TERM -- "-$_poll_pid" 2>/dev/null || kill "$_poll_pid" 2>/dev/null
    if [ -f "$_key_file" ]; then
        read -r FALLBACK_CHOICE < "$_key_file"
        rm -f "$_key_file" 2>/dev/null
    fi
}

if [ -z "$MISSING" ]; then
    ui_print "- Environment check: PASS (eBPF + uprobe)"
else
    ui_print "! Degradable environment issue(s):$MISSING"
    if [ "${ZLOADER_ACCEPT_FALLBACK:-0}" = "1" ]; then
        mkdir -p "$MODPATH/config"
        : > "$MODPATH/config/compat_fallback.flag"
        ui_print "- Fallback accepted via ZLOADER_ACCEPT_FALLBACK"
    else
        ui_print "[Vol+] 继续刷入（兼容模式）"
        ui_print "[Vol-] 或 15 秒无操作安全中止"
        _wait_fallback_choice
        if [ "$FALLBACK_CHOICE" = "up" ]; then
            mkdir -p "$MODPATH/config"
            : > "$MODPATH/config/compat_fallback.flag"
            ui_print "- Fallback accepted, continuing"
        else
            rm -f "$MODPATH/config/compat_fallback.flag" 2>/dev/null
            abort "! Aborted: volume-down or 15s timeout"
        fi
    fi
fi

# Build9：刷入新包时重置上一次版本遗留的开机保护状态。
# 旧测试包若把 boot_guard 计数推到熔断或留下 trying 标记，post-fs-data 会直接
# 跳过拉起 zloader 或自动 disable 模块，导致新版本"刷了也不生效"。
# 这三个文件只影响本模块自身，删掉即回到干净状态。
VAR_DIR=/data/adb/zloader-vector
rm -f "$VAR_DIR/boot_guard.cnt" "$VAR_DIR/boot_guard.tripped" "$VAR_DIR/trying" 2>/dev/null
ui_print "- boot guard state reset"

# p10 收口：管理器解压后的 action.sh 可能丢失可执行位（RMX5060/SukiSU Nova 实测），
# 这里显式补 0755；与打包脚本写入 zip 的外部权限属性形成双保险。
if [ -f "$MODPATH/action.sh" ]; then
    set_perm "$MODPATH/action.sh" 0 0 0755
fi
if [ -f "$MODPATH/bin/export_diag.sh" ]; then
    set_perm "$MODPATH/bin/export_diag.sh" 0 0 0755
fi
