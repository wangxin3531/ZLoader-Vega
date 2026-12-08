#!/system/bin/sh
# v0.5.0 临时 Root 软重启准备（纯 mksh/toybox）
SCRIPT_DIR=${0%/*}; [ "$SCRIPT_DIR" = "$0" ] && SCRIPT_DIR=.
MODDIR=$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd); [ -n "$MODDIR" ] || MODDIR=/data/adb/modules/zloader_core
cd "$MODDIR" || exit 0
. "$MODDIR/bin/common_lib.sh"
VARDIR=${ZLOADER_VARDIR:-/data/adb/zloader-vector}
MODULES_DIR=${ZLOADER_MODULES_DIR:-/data/adb/modules}
LSPDIR=/dev/zloader-lsposed
[ -f "$LSPDIR/liblsposed_loader.so" ] || LSPDIR=/debug_ramdisk/zloader-lsposed
LOG="$VARDIR/soft_reboot_prep.log"; SLEEP=/system/bin/sleep
REBOOT=0; [ "$1" = --reboot ] && REBOOT=1
mkdir -p "$VARDIR" 2>/dev/null
[ "$(id -u)" != 0 ] && { echo "! soft_reboot_prep.sh must be run as root (uid 0)"; exit 1; }

for _sp in $(root_pids '[s]ervice.sh --supervise'); do kill -TERM "$_sp" 2>/dev/null; log "- stopping old supervisor pid=$_sp"; done
_i=0
while [ "$_i" -lt 10 ]; do
    _alive=0; for _sp in $(root_pids '[s]ervice.sh --supervise'); do _alive=1; break; done
    [ "$_alive" = 0 ] && break; "$SLEEP" 0.2; _i=$((_i+1))
done
for _sp in $(root_pids '[s]ervice.sh --supervise'); do kill -9 "$_sp" 2>/dev/null; done
rm -rf "$VARDIR/supervisor.lock" 2>/dev/null

for _mod in "$MODDIR" /data/adb/modules/*; do
    [ -d "$_mod" ] || continue; [ -e "$_mod/disable" ] && continue; [ -e "$_mod/remove" ] && continue
    [ -f "$_mod/sepolicy.rule" ] && apply_rules_file "$_mod/sepolicy.rule"
done
echo 0 > "$VARDIR/boot_guard.cnt" 2>/dev/null
rm -f "$VARDIR/trying" 2>/dev/null
log "- boot_guard.cnt reset, trying cleared"
log "- running post-fs-data.sh"
ZLB_SOFT_PREP=1 sh "$MODDIR/post-fs-data.sh" >> "$LOG" 2>&1
log "- post-fs-data.sh returned"
rm -f "$VARDIR/standalone.active" 2>/dev/null
log "- running service.sh"
sh "$MODDIR/service.sh" >> "$LOG" 2>&1
log "- service.sh returned"

PF=$(find_primary_framework) || PF=""; PRIMARY_ID=""; PRIMARY_DIR=""
if [ -n "$PF" ]; then
    PRIMARY_ID=${PF%%|*}; PF_REST=${PF#*|}; PRIMARY_DIR=${PF_REST%%|*}
    _daemon=$(primary_daemon "$PRIMARY_ID"); _dp=$(vector_pids "^$_daemon" | head -n 1)
    if [ -n "$_dp" ]; then
        log "- old $_daemon alive pid=$_dp; restarting"; kill -TERM "$_dp" 2>/dev/null
        _i=0; while [ "$_i" -lt 10 ] && kill -0 "$_dp" 2>/dev/null; do "$SLEEP" 0.2; _i=$((_i+1)); done
        kill -9 "$_dp" 2>/dev/null
    else log "- $_daemon not running; starting via $PRIMARY_ID/service.sh"; fi
    if [ -f "$PRIMARY_DIR/service.sh" ]; then
        (cd "$PRIMARY_DIR" && sh "$PRIMARY_DIR/service.sh") </dev/null >> "$VARDIR/framework_service.out" 2>&1 &
        _i=0; _new=""
        while [ "$_i" -lt 20 ]; do _new=$(vector_pids "^$_daemon" | head -n 1); [ -n "$_new" ] && break; "$SLEEP" 0.2; _i=$((_i+1)); done
        [ -n "$_new" ] && log "- $_daemon ready pid=$_new ($PRIMARY_ID)" || log "! $_daemon start timed out (see framework_service.out)"
    else log "! $PRIMARY_ID/service.sh missing; daemon not started"; fi
else log "- no XP framework; standalone mode, framework daemon check skipped"; fi

_ok=1
if alive_pid "$VARDIR/zloader.pid" "bin/zloader"; then log "- zloader alive pid=$(cat "$VARDIR/zloader.pid" 2>/dev/null)"
else
    _z=$(root_pids '[b]in/zloader' | head -n 1)
    if [ -n "$_z" ]; then echo "$_z" > "$VARDIR/zloader.pid"; log "- zloader alive pid=$_z (pidfile repaired)"; else log "! zloader NOT alive"; _ok=0; fi
fi
if [ -n "$PRIMARY_DIR" ]; then
    _daemon=$(primary_daemon "$PRIMARY_ID")
    [ -n "$(vector_pids "^$_daemon" | head -n 1)" ] && log "- $PRIMARY_ID daemon ($_daemon) alive" || { log "! $PRIMARY_ID daemon ($_daemon) NOT alive"; _ok=0; }
fi
if [ "$_ok" != 1 ]; then log "! soft reboot prep incomplete; keep current zygote (no restart)"; exit 1; fi
if [ "$REBOOT" = 1 ]; then
    date +%s > "$VARDIR/soft_reboot.ts" 2>/dev/null
    chmod 0644 "$VARDIR/soft_reboot.ts" 2>/dev/null
    log "- soft_reboot.ts written: $(cat "$VARDIR/soft_reboot.ts" 2>/dev/null)"
    log "- executing setprop ctl.restart zygote"
    setprop ctl.restart zygote 2>/dev/null || log "! ctl.restart zygote failed"
else log "- prep done; click the manager's Soft Reboot button to restart zygote"; fi
exit 0
