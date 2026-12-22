#!/system/bin/sh
umask 022
# v0.5.0 WebUI/开机热重载（互斥锁 + 根 cgroup）
VARDIR=${ZLOADER_VARDIR:-/data/adb/zloader-vector}
MODULES_DIR=${ZLOADER_MODULES_DIR:-/data/adb/modules}
_md=${0%/*}; [ "$_md" = "$0" ] && _md=.
MODDIR=$(cd "$_md/.." 2>/dev/null && pwd); [ -n "$MODDIR" ] || MODDIR=/data/adb/modules/zloader_core
. "$MODDIR/bin/common_lib.sh"
LSPDIR=/dev/zloader-lsposed
[ -f "$LSPDIR/liblsposed_loader.so" ] || LSPDIR=/debug_ramdisk/zloader-lsposed
SOFT=0; [ "$1" = --soft ] && SOFT=1
LATE_MODE=0; [ "${ZLB_LATE_LOAD:-0}" = 1 ] && LATE_MODE=1
[ -e "$MODDIR/disable" ] && { echo DISABLED; exit 0; }
# v0.5.8：soft 分支优先走原生 --reload（零 shell / 零锁，毫秒级）。
# 只有明确 NOT_RUNNING 才继续走下面的冷启动；其余异常原样回退旧逻辑。
_NATIVE_SOFT=0
if [ "$SOFT" = 1 ] && [ -x "$MODDIR/bin/zloader" ]; then
    _nr_out=$("$MODDIR/bin/zloader" --reload --soft --vardir "$VARDIR" --moddir "$MODDIR" 2>/dev/null)
    _nr_rc=$?
    case "$_nr_out" in
        DISABLED) printf '%s\n' "$_nr_out"; exit 0 ;;
        "SOFT_RELOAD "*)
            if [ "$_nr_rc" = 0 ]; then printf '%s\n' "$_nr_out"; exit 0; fi ;;
        "SOFT_RELOAD_FAILED "*)
            printf '%s\n' "$_nr_out"; exit 1 ;;
        NOT_RUNNING) _NATIVE_SOFT=1 ;;
    esac
fi
migrate_root_cgroup
staging_ready() { [ -f "$LSPDIR/liblsposed_loader.so" ]; }
ensure_staging() {
    [ "$(getprop sys.boot_completed)" = 1 ] || return 1
    late_conflict_check || return 1
    # v0.5.8：原生 --stage 一次完成 loader/框架/第三方/ZN/作用域/uid，失败再逐条回退。
    if [ -x "$MODDIR/bin/zloader" ] && "$MODDIR/bin/zloader" --stage --vardir "$VARDIR" --lspdir "$LSPDIR" --modroot "$MODULES_DIR" >/dev/null 2>&1; then
        ensure_dynamic_execmem || return 1
        echo "late staging rebuilt: $LSPDIR"; return 0
    fi
    if [ ! -f "$LSPDIR/liblsposed_loader.so" ]; then
        for _base in /dev /debug_ramdisk; do
            _d="$_base/zloader-lsposed"; mkdir -p "$_d" 2>/dev/null || continue
            chmod 0755 "$_d" 2>/dev/null
            cp -f "$MODDIR/lib/liblsposed_loader.so" "$_d/" 2>/dev/null && { LSPDIR="$_d"; break; }
        done
    fi
    [ -f "$LSPDIR/liblsposed_loader.so" ] || return 1
    sync_primary_identity || return 1
    if [ -f /system/lib/libandroid_runtime.so ]; then
        [ -f "$MODDIR/lib/liblsposed_loader32.so" ] && [ ! -f "$LSPDIR/liblsposed_loader32.so" ] && cp -f "$MODDIR/lib/liblsposed_loader32.so" "$LSPDIR/" 2>/dev/null
        if [ ! -f "$LSPDIR/liblsposed32.so" ]; then
            for _c32 in /data/adb/modules/vector_zd/zygisk/armeabi-v7a.so /data/adb/modules/zygisk_vector/zygisk/armeabi-v7a.so /data/adb/modules/zygisk_lsposed/zygisk/armeabi-v7a.so /data/adb/modules/lsposed/zygisk/armeabi-v7a.so /data/adb/modules/jingmatrix_lsposed/zygisk/armeabi-v7a.so; do
                _r32=${_c32%/zygisk/*}
                [ -f "$_c32" ] && [ ! -e "$_r32/disable" ] && [ ! -e "$_r32/remove" ] && { cp -f "$_c32" "$LSPDIR/liblsposed32.so" 2>/dev/null; break; }
            done
        fi
    fi
    ensure_thirdparty_modules || return 1
    ensure_zn_modules || return 1
    publish_lsposed_uids || return 1
    ensure_dynamic_execmem || return 1
    if [ -f "$VARDIR/enabled_modules.list" ]; then cp -f "$VARDIR/enabled_modules.list" "$LSPDIR/enabled_modules.list" 2>/dev/null; chmod 0644 "$LSPDIR/enabled_modules.list" 2>/dev/null; else rm "$LSPDIR/enabled_modules.list" 2>/dev/null || :; fi
    chmod 0755 "$LSPDIR" 2>/dev/null
    for _f in liblsposed_loader.so liblsposed.so primary_framework.id liblsposed_loader32.so liblsposed32.so; do [ -f "$LSPDIR/$_f" ] && chmod 0644 "$LSPDIR/$_f" 2>/dev/null; done
    chcon -R u:object_r:system_file:s0 "$LSPDIR" 2>/dev/null
    echo "late staging rebuilt: $LSPDIR"; return 0
}
mkdir -p "$VARDIR" 2>/dev/null
RLOCK="$VARDIR/reload.lock"
if ! mkdir "$RLOCK" 2>/dev/null; then
    RPID=$(cat "$RLOCK/pid" 2>/dev/null)
    [ -n "$RPID" ] && kill -0 "$RPID" 2>/dev/null && { echo RELOAD_BUSY; exit 0; }
    rm -rf "$RLOCK" 2>/dev/null; mkdir "$RLOCK" 2>/dev/null || exit 0
fi
echo $$ > "$RLOCK/pid"; trap 'rm -rf "$RLOCK"' EXIT INT TERM
if [ "$SOFT" = 1 ] && [ "$_NATIVE_SOFT" = 1 ]; then
    echo "NOT_RUNNING (soft fallback to cold start)"; SOFT=0
fi
if [ "$SOFT" = 1 ]; then
    _zp=$(zloader_pid)
    if [ -z "$_zp" ]; then for _sp in $(zloader_all_pids); do _zp=$_sp; break; done; fi
    if [ -z "$_zp" ]; then echo "NOT_RUNNING (soft fallback to cold start)"; SOFT=0
    else kill -USR1 "$_zp" 2>/dev/null && echo "SOFT_RELOAD $_zp" || echo "SOFT_RELOAD_FAILED $_zp"; exit 0; fi
fi
[ "$(getprop sys.boot_completed)" = 1 ] && [ ! -f "$VARDIR/boot_stage_ok" ] && [ ! -f "$VARDIR/late_stage_ok" ] && LATE_MODE=1
[ "$(getprop sys.boot_completed)" = 1 ] && { late_conflict_check || exit 0; }
[ -f "$VARDIR/allow.list" ] && cp -f "$VARDIR/allow.list" "$MODDIR/config/allow.list" 2>/dev/null
date +%s > "$VARDIR/zloader_last"
_zp=$(zloader_pid)
if [ -n "$_zp" ]; then
    kill -TERM "$_zp" 2>/dev/null; _wait=0
    while [ "$_wait" -lt 10 ] && kill -0 "$_zp" 2>/dev/null; do /system/bin/sleep 0.2; _wait=$((_wait+1)); done
    kill -9 "$_zp" 2>/dev/null; rm "$VARDIR/zloader.pid" 2>/dev/null || :
fi
for zp in $(zloader_all_pids); do kill -TERM "$zp" 2>/dev/null; done
_wait=0; while [ "$_wait" -lt 10 ]; do _alive=0; for zp in $(zloader_all_pids); do _alive=1; break; done; [ "$_alive" = 0 ] && break; /system/bin/sleep 0.2; _wait=$((_wait+1)); done
for zp in $(zloader_all_pids); do kill -9 "$zp" 2>/dev/null; done
/system/bin/sleep 1
if [ "$LATE_MODE" = 1 ] || ! staging_ready; then
    if [ "$(getprop sys.boot_completed)" = 1 ]; then LATE_MODE=1; ensure_staging || { echo STAGING_REBUILD_FAILED; exit 0; }
    else echo "NOT_READY (boot_completed=0)"; exit 0; fi
fi
[ "$LATE_MODE" = 1 ] && { late_conflict_check || { echo CONFLICT_ABORT; exit 0; }; }
[ "$LATE_MODE" = 1 ] && { echo 0 > "$VARDIR/boot_guard.cnt" 2>/dev/null; rm "$VARDIR/trying" 2>/dev/null || :; }
[ -x "$MODDIR/bin/seed_enabled_modules.sh" ] && ZLOADER_VARDIR="$VARDIR" ZLOADER_LSPDIR="$LSPDIR" "$MODDIR/bin/seed_enabled_modules.sh" >> "$VARDIR/seed.log" 2>&1 || true
apply_boot_plan_engine
if [ -f "$LSPDIR/liblsposed_loader.so" ] && ! zloader_pid; then
    export ZLB_NOLOAD=1
    if [ "$LATE_MODE" = 1 ]; then export ZLB_LATE_LOAD=1 ZLB_LIFECYCLE=late_load; fi
    ZLOADER_MODDIR="$MODDIR" ZLOADER_VARDIR="$VARDIR" setsid "$MODDIR/bin/zloader" "$LSPDIR/liblsposed_loader.so" </dev/null >>"$VARDIR/zloader.out" 2>&1 &
    ZPID=$!; echo "$ZPID" > "$VARDIR/zloader.pid"
    [ -f /sys/fs/cgroup/cgroup.procs ] && echo "$ZPID" > /sys/fs/cgroup/cgroup.procs 2>/dev/null
    date +%s > "$VARDIR/zloader_last"; /system/bin/sleep 1
    if [ ! -d "/proc/$ZPID" ] || [ "$(stat -c %u "/proc/$ZPID" 2>/dev/null)" != 0 ]; then for _zp in $(zloader_all_pids); do echo "$_zp" > "$VARDIR/zloader.pid"; [ -f /sys/fs/cgroup/cgroup.procs ] && echo "$_zp" > /sys/fs/cgroup/cgroup.procs 2>/dev/null; break; done; fi
    _hwait=0; while [ "$_hwait" -lt 20 ]; do _final=$(zloader_pid); [ -n "$_final" ] && break; /system/bin/sleep 0.4; _hwait=$((_hwait+1)); done
fi
_final=$(zloader_pid)
if [ -n "$_final" ]; then [ "$LATE_MODE" = 1 ] && : > "$VARDIR/late_stage_ok" 2>/dev/null; echo "RUNNING $_final"; else echo NOT_RUNNING; fi
