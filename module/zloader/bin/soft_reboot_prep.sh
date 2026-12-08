#!/system/bin/sh
# v0.3.1 临时 Root 软重启一键准备。
#
# 作用：
#   1) 热加载 zloader_core / vector_zd 等已启用模块的 sepolicy.rule；
#   2) 归零 boot_guard.cnt、清理遗留 trying；
#   3) 调 post-fs-data.sh 刷新白名单/镜像并拉起单守护 zloader；
#   4) 调 service.sh 重建 supervisor；
#   5) vector_zd 若启用且存在旧 vectord，安全重拉；
#   6) 校验 zloader / vectord；--reboot 时执行 setprop ctl.restart zygote。
#
# 用法：soft_reboot_prep.sh          只做准备并提示用户点管理器“软重启”
#       soft_reboot_prep.sh --reboot 准备后直接软重启 zygote
#
# 纯 mksh / Android toybox 兼容：只用 test/cat/grep/cut/tr/sed 之外的
# 基础命令仅用 Android toybox / mksh 内建，避免额外依赖。

SCRIPT_DIR=${0%/*}
[ "$SCRIPT_DIR" = "$0" ] && SCRIPT_DIR=.
MODDIR=$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd)
[ -n "$MODDIR" ] || MODDIR=/data/adb/modules/zloader_core
cd "$MODDIR" || exit 0

VARDIR=${ZLOADER_VARDIR:-/data/adb/zloader-vector}
MODULES_DIR=${ZLOADER_MODULES_DIR:-/data/adb/modules}
LSPDIR=/dev/zloader-lsposed
[ -f "$LSPDIR/liblsposed_loader.so" ] || LSPDIR=/debug_ramdisk/zloader-lsposed
LOG="$VARDIR/soft_reboot_prep.log"
SLEEP=/system/bin/sleep
REBOOT=0
[ "$1" = "--reboot" ] && REBOOT=1

mkdir -p "$VARDIR" 2>/dev/null
log() {
    echo "$*"
    echo "$(date '+%m-%d %H:%M:%S') $*" >> "$LOG" 2>/dev/null
    return 0
}

if [ "$(id -u)" != "0" ]; then
    echo "! soft_reboot_prep.sh must be run as root (uid 0)"
    exit 1
fi

# ---- 进程工具 ---------------------------------------------------------------
root_pids() {
    for _rp in $(pgrep -f "$1" 2>/dev/null); do
        [ "$(stat -c %u "/proc/$_rp" 2>/dev/null)" = "0" ] && echo "$_rp"
    done
}

# vectord 在 Android 上常以 system (uid 1000) 运行，兼容 uid 0 与 1000，仍拒绝普通 App。
vector_pids() {
    for _rp in $(pgrep -f "$1" 2>/dev/null); do
        _u=$(stat -c %u "/proc/$_rp" 2>/dev/null)
        if [ "$_u" = "0" ] || [ "$_u" = "1000" ]; then
            echo "$_rp"
        fi
    done
}

alive_pid() {
    [ -f "$1" ] || return 1
    _ap=""
    read -r _ap < "$1" 2>/dev/null
    [ -n "$_ap" ] || return 1
    [ "$_ap" -gt 1 ] 2>/dev/null || return 1
    kill -0 "$_ap" 2>/dev/null || return 1
    [ "$(stat -c %u "/proc/$_ap" 2>/dev/null)" = "0" ] || return 1
    _ast=$(cat "/proc/$_ap/stat" 2>/dev/null)
    _ast=${_ast##*) }
    _ast=${_ast%% *}
    [ "$_ast" = "Z" ] && return 1
    [ -z "$2" ] && return 0
    if tr '\000' ' ' < "/proc/$_ap/cmdline" 2>/dev/null | grep -q "$2"; then
        return 0
    fi
    _aexe=$(readlink "/proc/$_ap/exe" 2>/dev/null)
    case "$_aexe" in *"$2"*) return 0 ;; esac
    _acomm=$(cat "/proc/$_ap/comm" 2>/dev/null)
    case "$_acomm" in *"$2"*) return 0 ;; esac
    return 1
}

find_tool_path() {
    case "$1" in
        ksud)
            for _p in /data/adb/ksu/bin/ksud /data/adb/ksud /sbin/ksud /system/bin/ksud; do
                [ -x "$_p" ] && { echo "$_p"; return 0; }
            done
            ;;
        apd)
            for _p in /data/adb/apd /data/adb/ap/bin/apd /data/adb/ap/bin/apd.bin /system/bin/apd; do
                [ -x "$_p" ] && { echo "$_p"; return 0; }
            done
            ;;
        magiskpolicy)
            for _p in /data/adb/magisk/magiskpolicy /sbin/magiskpolicy /system/bin/magiskpolicy; do
                [ -x "$_p" ] && { echo "$_p"; return 0; }
            done
            ;;
        supolicy)
            for _p in /data/adb/supolicy /sbin/supolicy /system/bin/supolicy; do
                [ -x "$_p" ] && { echo "$_p"; return 0; }
            done
            ;;
    esac
    _cp=$(command -v "$1" 2>/dev/null)
    [ -n "$_cp" ] && [ -x "$_cp" ] && { echo "$_cp"; return 0; }
    return 1
}

has_policy() {
    [ -f "$1" ] || return 1
    grep -q -E '^(allow|type|typeattribute|permit|deny|auditallow|dontaudit|typechange|typebounds)' "$1" 2>/dev/null
}

apply_with_tool() {
    case "$1" in
        ksud)
            _rc=0
            while IFS= read -r _line || [ -n "$_line" ]; do
                case "$_line" in ''|'#'*) continue ;; esac
                # R6：KSU/SukiSU 现行实时子命令是 sepolicy patch；老版才用 live。
                "$2" sepolicy patch "$_line" >/dev/null 2>&1 \
                    || "$2" sepolicy live "$_line" >/dev/null 2>&1 \
                    || _rc=1
            done < "$3"
            return $_rc
            ;;
        apd)
            "$2" policy apply -f "$3" >/dev/null 2>&1 && return 0
            "$2" policy apply "$3" >/dev/null 2>&1 && return 0
            "$2" sepolicy live "$3" >/dev/null 2>&1
            ;;
        *) "$2" --live "$3" >/dev/null 2>&1 ;;
    esac
}

apply_rules_file() {
    _arf="$1"
    has_policy "$_arf" || return 0
    _done=0
    for _kind in ksud apd magiskpolicy supolicy; do
        _tool=$(find_tool_path "$_kind") || continue
        [ -n "$_tool" ] || continue
        if apply_with_tool "$_kind" "$_tool" "$_arf"; then
            log "- live sepolicy: $_arf via $_kind"
            _done=1
            break
        fi
    done
    [ "$_done" = "1" ] || log "! live sepolicy failed: $_arf (no usable tool)"
    return 0
}

find_vector_dir() {
    for _vd in /data/adb/modules/vector_zd /data/adb/modules/zygisk_vector "$MODDIR/../vector_zd"; do
        [ -f "$_vd/service.sh" ] && { echo "$_vd"; return 0; }
    done
    return 1
}

# R6：五框架统一探测，按固定优先级返回 框架ID|目录|64位载荷。
# 临时 Root 下模块可能落在 ZLOADER_MODULES_DIR 或 /data/adb/modules。
find_primary_framework() {
    for _pf_id in vector_zd zygisk_vector zygisk_lsposed lsposed jingmatrix_lsposed; do
        for _pf_root in "$MODULES_DIR" /data/adb/modules "$MODDIR/.."; do
            [ -n "$_pf_root" ] || continue
            [ -d "$_pf_root" ] || continue
            _pf_dir="$_pf_root/$_pf_id"
            [ -d "$_pf_dir" ] || continue
            [ -e "$_pf_dir/disable" ] && continue
            [ -e "$_pf_dir/remove" ] && continue
            for _pf_so in "$_pf_dir/zygisk/arm64-v8a.so" "$_pf_dir/lib/arm64-v8a/libzygisk.so" "$_pf_dir/extras/lsposed/liblspd.so"; do
                if [ -f "$_pf_so" ]; then
                    printf '%s|%s|%s\n' "$_pf_id" "$_pf_dir" "$_pf_so"
                    return 0
                fi
            done
        done
    done
    return 1
}

primary_daemon() {
    case "$1" in
        vector_zd|zygisk_vector) echo vectord ;;
        *) echo lspd ;;
    esac
}

# ---- 0. 先停旧 supervisor，避免 post-fs-data 重启 zloader 时被旧循环竞争拉起 ----
for _sp in $(root_pids '[s]ervice.sh --supervise'); do
    kill -TERM "$_sp" 2>/dev/null
    log "- stopping old supervisor pid=$_sp"
done
_i=0
while [ "$_i" -lt 10 ]; do
    _alive=0
    for _sp in $(root_pids '[s]ervice.sh --supervise'); do _alive=1; break; done
    [ "$_alive" = "0" ] && break
    "$SLEEP" 0.2
    _i=$((_i + 1))
done
for _sp in $(root_pids '[s]ervice.sh --supervise'); do kill -9 "$_sp" 2>/dev/null; done
rm -rf "$VARDIR/supervisor.lock" 2>/dev/null

# ---- 1. 热加载所有已启用模块的 sepolicy.rule（含 zloader_core / vector_zd / 第三方） ----
for _mod in "$MODDIR" /data/adb/modules/*; do
    [ -d "$_mod" ] || continue
    [ -e "$_mod/disable" ] && continue
    [ -e "$_mod/remove" ] && continue
    [ -f "$_mod/sepolicy.rule" ] && apply_rules_file "$_mod/sepolicy.rule"
done

# ---- 2. boot_guard 归零，清 trying ----
echo 0 > "$VARDIR/boot_guard.cnt" 2>/dev/null
rm -f "$VARDIR/trying" 2>/dev/null
log "- boot_guard.cnt reset, trying cleared"

# ---- 3. 刷新白名单/镜像并拉起单守护 zloader ----
log "- running post-fs-data.sh"
ZLB_SOFT_PREP=1 sh "$MODDIR/post-fs-data.sh" >> "$LOG" 2>&1
log "- post-fs-data.sh returned"

# ---- 4. 重建 supervisor ----
# R6：旧 standalone.active 会让 service.sh 误判并跳过 supervisor，先清掉。
rm -f "$VARDIR/standalone.active" 2>/dev/null
log "- running service.sh"
sh "$MODDIR/service.sh" >> "$LOG" 2>&1
log "- service.sh returned"

# ---- 5. 五框架守护：旧 vectord/lspd 存在时安全重拉，未启动时直接拉起 ----
PF=$(find_primary_framework) || PF=""
PRIMARY_ID=""
PRIMARY_DIR=""
if [ -n "$PF" ]; then
    PRIMARY_ID=${PF%%|*}
    PF_REST=${PF#*|}
    PRIMARY_DIR=${PF_REST%%|*}
    _daemon=$(primary_daemon "$PRIMARY_ID")
    _dp=$(vector_pids "^$_daemon" | head -n 1)
    if [ -n "$_dp" ]; then
        log "- old $_daemon alive pid=$_dp; restarting"
        kill -TERM "$_dp" 2>/dev/null
        _i=0
        while [ "$_i" -lt 10 ] && kill -0 "$_dp" 2>/dev/null; do
            "$SLEEP" 0.2
            _i=$((_i + 1))
        done
        kill -9 "$_dp" 2>/dev/null
    else
        log "- $_daemon not running; starting via $PRIMARY_ID/service.sh"
    fi
    if [ -f "$PRIMARY_DIR/service.sh" ]; then
        (cd "$PRIMARY_DIR" && sh "$PRIMARY_DIR/service.sh") </dev/null >> "$VARDIR/framework_service.out" 2>&1 &
        _i=0
        _new=""
        while [ "$_i" -lt 20 ]; do
            _new=$(vector_pids "^$_daemon" | head -n 1)
            [ -n "$_new" ] && break
            "$SLEEP" 0.2
            _i=$((_i + 1))
        done
        if [ -n "$_new" ]; then
            log "- $_daemon ready pid=$_new ($PRIMARY_ID)"
        else
            log "! $_daemon start timed out (see framework_service.out)"
        fi
    else
        log "! $PRIMARY_ID/service.sh missing; daemon not started"
    fi
else
    log "- no XP framework; standalone mode, framework daemon check skipped"
fi

# ---- 6. 存活校验 ----
_ok=1
if alive_pid "$VARDIR/zloader.pid" "bin/zloader"; then
    log "- zloader alive pid=$(cat "$VARDIR/zloader.pid" 2>/dev/null)"
else
    _z=$(root_pids '[b]in/zloader' | head -n 1)
    if [ -n "$_z" ]; then
        echo "$_z" > "$VARDIR/zloader.pid"
        log "- zloader alive pid=$_z (pidfile repaired)"
    else
        log "! zloader NOT alive"
        _ok=0
    fi
fi
if [ -n "$PRIMARY_DIR" ]; then
    _daemon=$(primary_daemon "$PRIMARY_ID")
    if [ -n "$(vector_pids "^$_daemon" | head -n 1)" ]; then
        log "- $PRIMARY_ID daemon ($_daemon) alive"
    else
        log "! $PRIMARY_ID daemon ($_daemon) NOT alive"
        _ok=0
    fi
fi

if [ "$_ok" != "1" ]; then
    log "! soft reboot prep incomplete; keep current zygote (no restart)"
    exit 1
fi

if [ "$REBOOT" = "1" ]; then
    # R6：主动软重启窗口标记，供 monitor 识别成对 zygote 退出，避免误熔断。
    date +%s > "$VARDIR/soft_reboot.ts" 2>/dev/null
    chmod 0644 "$VARDIR/soft_reboot.ts" 2>/dev/null
    log "- soft_reboot.ts written: $(cat "$VARDIR/soft_reboot.ts" 2>/dev/null)"
    log "- executing setprop ctl.restart zygote"
    setprop ctl.restart zygote 2>/dev/null || log "! ctl.restart zygote failed"
else
    log "- prep done; click the manager's Soft Reboot button to restart zygote"
fi
exit 0
