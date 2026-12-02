#!/system/bin/sh
# beta9 独立启动入口：start | stop | status
# 与常驻 Root 路径分离，PID 文件统一使用 standalone_ 前缀。

MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=.
cd "$MODDIR" || exit 0

SLEEP=/system/bin/sleep

if [ "$(id -u)" != "0" ]; then
    echo "! start_standalone.sh must be run as root (uid 0)"
    exit 1
fi

# 统一档位探测（MODDIR 已在上面设置）
if [ -f "$MODDIR/bin/env_detect.sh" ]; then
    . "$MODDIR/bin/env_detect.sh"
fi
RUNTIME_MODE=${RUNTIME_MODE:-persistent}
ZLOADER_MODE_TRIGGER=${ZLOADER_MODE_TRIGGER:-unknown}
VARDIR=${VARDIR:-$MODDIR/var}
VECTOR_VARDIR=${VECTOR_VARDIR:-/data/adb/vector_zd}
LOG="$VARDIR/standalone.log"
mkdir -p "$VARDIR" 2>/dev/null

log() {
    echo "$*"
    echo "$(date '+%m-%d %H:%M:%S') $*" >> "$LOG" 2>/dev/null
    return 0
}

# 三段式判活：pid 文件 -> uid 0 -> cmdline 严格匹配。
alive_pid() {
    [ -f "$1" ] || return 1
    _ap=""
    read -r _ap < "$1" 2>/dev/null
    [ -n "$_ap" ] || return 1
    [ "$_ap" -gt 1 ] 2>/dev/null || return 1
    kill -0 "$_ap" 2>/dev/null || return 1
    [ "$(stat -c %u "/proc/$_ap" 2>/dev/null)" = "0" ] || return 1
    [ -z "$2" ] && return 0
    tr '\000' ' ' < "/proc/$_ap/cmdline" 2>/dev/null | grep -q "$2"
}

# pgrep 结果逐 pid 复核属主，不把管道接到 pgrep 上。
root_pid_from() {
    for _rp in $(pgrep -f "$1" 2>/dev/null); do
        [ "$(stat -c %u "/proc/$_rp" 2>/dev/null)" = "0" ] || continue
        echo "$_rp"
        return 0
    done
    return 1
}

find_vector_dir() {
    for _d in "$MODULES_DIR/vector_zd" /data/adb/modules/vector_zd "$MODULES_COMPAT_DIR/vector_zd" "$MODDIR/../vector_zd"; do
        [ -n "$_d" ] || continue
        if [ -f "$_d/service.sh" ]; then
            echo "$_d"
            return 0
        fi
    done
    return 1
}

# 只有真正含策略行的文件才算需要热加载（beta9 的 ZLoader sepolicy.rule 仍保留
# companion/scope socket 与 lsposed_uids.list 的最小必要集，不是空策略）。
has_policy() {
    [ -f "$1" ] || return 1
    grep -q -E '^(allow|type|typeattribute|permit|deny|auditallow|dontaudit|typechange|typebounds)' "$1" 2>/dev/null
}

find_tool_path() {
    _kind=$1
    case "$_kind" in
        ksud)
            for _p in /data/adb/ksu/bin/ksud /data/adb/ksud /sbin/ksud /system/bin/ksud; do
                if [ -x "$_p" ]; then echo "$_p"; return 0; fi
            done
            ;;
        magiskpolicy)
            for _p in /data/adb/magisk/magiskpolicy /sbin/magiskpolicy /system/bin/magiskpolicy; do
                if [ -x "$_p" ]; then echo "$_p"; return 0; fi
            done
            ;;
        supolicy)
            for _p in /data/adb/supolicy /sbin/supolicy /system/bin/supolicy; do
                if [ -x "$_p" ]; then echo "$_p"; return 0; fi
            done
            ;;
    esac
    _p=$(command -v "$_kind" 2>/dev/null)
    if [ -n "$_p" ] && [ -x "$_p" ]; then
        echo "$_p"
        return 0
    fi
    return 1
}

# 探测顺序：ksud sepolicy live -> magiskpolicy --live -> supolicy --live
# 注意 `ksud sepolicy live` 只接受**单条**规则字符串，不接受文件路径
# （beta9 原版把整个 sepolicy.rule 的路径当规则传进去，在 KSU 设备上必然失败）。
# 所以 ksud 走逐行喂规则；magiskpolicy / supolicy 的 --live 才接受文件。
apply_with_tool() {
    case "$1" in
        ksud)
            _awt_rc=0
            while IFS= read -r _awt_line || [ -n "$_awt_line" ]; do
                case "$_awt_line" in
                    ''|'#'*) continue ;;
                esac
                "$2" sepolicy live "$_awt_line" >/dev/null 2>&1 || _awt_rc=1
            done < "$3"
            return $_awt_rc
            ;;
        *) "$2" --live "$3" >/dev/null 2>&1 ;;
    esac
}

hot_apply_sepolicy() {
    [ "$RUNTIME_MODE" != persistent ] || return 0
    [ -f "$VARDIR/standalone_sepolicy.applied" ] && return 0

    _enf=0
    if [ -f /sys/fs/selinux/enforce ] && [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = "1" ]; then
        _enf=1
    fi
    if [ "$(getenforce 2>/dev/null)" = "Enforcing" ]; then
        _enf=1
    fi
    [ "$_enf" = "1" ] || return 0

    VEC_DIR=$(find_vector_dir)
    _rules=""
    if has_policy "$MODDIR/sepolicy.rule"; then
        _rules="$_rules $MODDIR/sepolicy.rule"
    fi
    if [ -n "$VEC_DIR" ] && has_policy "$VEC_DIR/sepolicy.rule"; then
        _rules="$_rules $VEC_DIR/sepolicy.rule"
    fi
    if [ -z "$_rules" ]; then
        log "- Live sepolicy: no non-empty rule to apply (zero-policy build)"
        return 0
    fi

    _done=0
    for _kind in ksud magiskpolicy supolicy; do
        _path=$(find_tool_path "$_kind") || continue
        [ -n "$_path" ] || continue
        _ok=1
        for _rule in $_rules; do
            apply_with_tool "$_kind" "$_path" "$_rule" || _ok=0
        done
        if [ "$_ok" = "1" ]; then
            : > "$VARDIR/standalone_sepolicy.applied"
            log "- Live sepolicy applied via $_kind"
            _done=1
            break
        fi
    done
    if [ "$_done" = "0" ]; then
        log "WARN: live sepolicy tool unavailable under Enforcing"
    fi
    return 0
}

prepare_standalone_mirror() {
    _lsp=/dev/zloader-lsposed
    mkdir -p "$_lsp/modules" "$_lsp/modules32" 2>/dev/null || _lsp=/debug_ramdisk/zloader-lsposed
    mkdir -p "$_lsp/modules" "$_lsp/modules32" 2>/dev/null
    if [ -f "$MODDIR/lib/liblsposed_loader.so" ] && [ ! -f "$_lsp/liblsposed_loader.so" ]; then
        cp "$MODDIR/lib/liblsposed_loader.so" "$_lsp/liblsposed_loader.so" 2>/dev/null
        chmod 0644 "$_lsp/liblsposed_loader.so" 2>/dev/null
        chcon u:object_r:system_file:s0 "$_lsp/liblsposed_loader.so" 2>/dev/null
    fi
    if [ -f "$MODDIR/lib/liblsposed_loader32.so" ] && [ ! -f "$_lsp/liblsposed_loader32.so" ]; then
        cp "$MODDIR/lib/liblsposed_loader32.so" "$_lsp/liblsposed_loader32.so" 2>/dev/null
        chmod 0644 "$_lsp/liblsposed_loader32.so" 2>/dev/null
        chcon u:object_r:system_file:s0 "$_lsp/liblsposed_loader32.so" 2>/dev/null
    fi
    _vdir=$(find_vector_dir)
    if [ -n "$_vdir" ] && [ -f "$_vdir/lib/arm64-v8a/libzygisk.so" ] && [ ! -f "$_lsp/liblsposed.so" ]; then
        cp "$_vdir/lib/arm64-v8a/libzygisk.so" "$_lsp/liblsposed.so" 2>/dev/null
        chmod 0644 "$_lsp/liblsposed.so" 2>/dev/null
        chcon u:object_r:system_file:s0 "$_lsp/liblsposed.so" 2>/dev/null
    fi
    if [ -n "$_vdir" ] && [ -f "$_vdir/lib/armeabi-v7a/libzygisk.so" ] && [ ! -f "$_lsp/liblsposed32.so" ]; then
        cp "$_vdir/lib/armeabi-v7a/libzygisk.so" "$_lsp/liblsposed32.so" 2>/dev/null
        chmod 0644 "$_lsp/liblsposed32.so" 2>/dev/null
        chcon u:object_r:system_file:s0 "$_lsp/liblsposed32.so" 2>/dev/null
    fi
    return 0
}

cmd_start() {
    mkdir -p "$VARDIR" 2>/dev/null
    : > "$VARDIR/standalone.active"
    prepare_standalone_mirror
    hot_apply_sepolicy

    # 1) companion 先行，最多 5 秒（25 * 0.2s）等 broker 或 legacy socket 出现
    if alive_pid "$VARDIR/standalone_companion.pid" "zl_companion"; then
        log "- zl_companion already running"
    elif [ -x "$MODDIR/bin/zl_companion" ]; then
        setsid "$MODDIR/bin/zl_companion" </dev/null >>"$VARDIR/companion.out" 2>&1 &
        _cp=$!
        echo "$_cp" > "$VARDIR/standalone_companion.pid"
        log "- zl_companion started pid=$_cp"
    else
        log "! zl_companion binary missing: $MODDIR/bin/zl_companion"
    fi

    _lsp=/dev/zloader-lsposed
    [ -d "$_lsp" ] || _lsp=/debug_ramdisk/zloader-lsposed
    _i=0
    while [ ! -S /data/adb/zloader-vector/companion_broker.sock ] && [ ! -S /dev/zloader-lsposed/companion.sock ] && [ ! -S "$_lsp/companion.sock" ] && [ "$_i" -lt 25 ]; do
        "$SLEEP" 0.2
        _i=$((_i + 1))
    done
    if [ -S /data/adb/zloader-vector/companion_broker.sock ] || [ -S /dev/zloader-lsposed/companion.sock ] || [ -S "$_lsp/companion.sock" ]; then
        log "- companion broker ready"
    else
        log "! companion broker not ready after 5s"
    fi

    # 2) zloader：临时档位传 --late-inject-ss
    if alive_pid "$VARDIR/standalone_zloader.pid" "bin/zloader"; then
        log "- zloader already running"
    elif [ -x "$MODDIR/bin/zloader" ]; then
        set --
        [ -f "$_lsp/liblsposed_loader.so" ] && set -- "$@" "$_lsp/liblsposed_loader.so"
        if [ "$RUNTIME_MODE" != persistent ]; then
            set -- "$@" --late-inject-ss
        fi
        export ZLB_NOLOAD=1
        setsid "$MODDIR/bin/zloader" "$@" </dev/null >>"$VARDIR/zloader.out" 2>&1 &
        _zp=$!
        echo "$_zp" > "$VARDIR/standalone_zloader.pid"
        log "- zloader started pid=$_zp (mode=$RUNTIME_MODE)"
        if ! alive_pid "$VARDIR/standalone_zloader.pid" "bin/zloader"; then
            _zp2=$(root_pid_from '[b]in/zloader')
            [ -n "$_zp2" ] && echo "$_zp2" > "$VARDIR/standalone_zloader.pid"
        fi
    else
        log "! zloader binary missing: $MODDIR/bin/zloader"
    fi

    # 3) Vector-ZD 晚加载
    VEC_DIR=$(find_vector_dir)
    if [ -n "$VEC_DIR" ]; then
        export VECTOR_VARDIR
        mkdir -p "$VECTOR_VARDIR" 2>/dev/null
        : > "$VECTOR_VARDIR/late_inject"
        (cd "$VEC_DIR" && sh "$VEC_DIR/service.sh") </dev/null >>"$VARDIR/vector_service.out" 2>&1 &
        _sp=$!
        echo "$_sp" > "$VARDIR/standalone_vectorsup.pid"
        _i=0
        _vp=$(root_pid_from '^vectord')
        while [ -z "$_vp" ] && [ "$_i" -lt 10 ]; do
            "$SLEEP" 0.2
            _i=$((_i + 1))
            _vp=$(root_pid_from '^vectord')
        done
        [ -n "$_vp" ] && echo "$_vp" > "$VARDIR/standalone_vectord.pid"
        log "- vector_zd service.sh invoked with late-inject marker"
    else
        log "- vector_zd not found; late-inject skipped"
    fi

    log "- standalone start done (mode=$RUNTIME_MODE, trigger=$ZLOADER_MODE_TRIGGER)"
}

cmd_stop() {
    for _e in vectord vectorsup zloader companion; do
        _pf="$VARDIR/standalone_$_e.pid"
        [ -f "$_pf" ] || continue
        case "$_e" in
            zloader)   _pat='bin/zloader' ;;
            companion) _pat='zl_companion' ;;
            vectord)   _pat='vectord' ;;
            vectorsup) _pat='vector_zd/service.sh' ;;
        esac
        if alive_pid "$_pf" "$_pat"; then
            read -r _p < "$_pf"
            kill "$_p" 2>/dev/null
            log "- stopped $_e pid=$_p"
        else
            log "- $_e not alive (stale pidfile dropped)"
        fi
        rm -f "$_pf"
    done
    rm -f "$VARDIR/standalone.active" "$VARDIR/standalone.lock"
    rm -f "$VARDIR"/standalone_*.lock 2>/dev/null
    if [ -n "${VECTOR_VARDIR:-}" ] && [ -f "$VECTOR_VARDIR/late_inject" ]; then
        rm -f "$VECTOR_VARDIR/late_inject"
    fi
    log "- standalone stop done"
}

cmd_status() {
    echo "RUNTIME_MODE: $RUNTIME_MODE"
    echo "TRIGGER: $ZLOADER_MODE_TRIGGER"
    if [ -f /dev/zloader-lsposed/use_system_linker.flag ] || [ "$ZLOADER_USE_SYSTEM_LINKER" = "1" ]; then
        echo "LOADER_MODE: system-linker"
    else
        echo "LOADER_MODE: custom-elf"
    fi
    echo "VARDIR: $VARDIR"
    echo "MODULES_DIR: $MODULES_DIR"

    if alive_pid "$VARDIR/standalone_zloader.pid" "bin/zloader"; then
        echo "zloader: ALIVE"
    else
        echo "zloader: DEAD"
    fi
    if alive_pid "$VARDIR/standalone_companion.pid" "zl_companion"; then
        echo "zl_companion: ALIVE"
    else
        echo "zl_companion: DEAD"
    fi
    if alive_pid "$VARDIR/standalone_vectord.pid" "vectord"; then
        echo "vectord: ALIVE"
    else
        echo "vectord: DEAD"
    fi

    _cnt=0
    for _f in "$VARDIR/enabled_modules.list" /dev/zloader-lsposed/enabled_modules.list /debug_ramdisk/zloader-lsposed/enabled_modules.list; do
        if [ -f "$_f" ]; then
            _cnt=$(wc -l < "$_f" 2>/dev/null || echo 0)
            break
        fi
    done
    echo "LOADED_MODULES: $_cnt"
}

case "$1" in
    start)  cmd_start ;;
    stop)   cmd_stop ;;
    status) cmd_status ;;
    *)
        echo "usage: $0 {start|stop|status}"
        exit 2
        ;;
esac
exit 0
