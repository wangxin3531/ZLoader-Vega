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

# v0.6.3-119 R0-2：入口 mkdir 原子互斥锁，防止 WebUI/action 并发重入；陈旧锁自动清理。
LOCK_DIR="/data/adb/zloader-vector/.soft_reboot_prep.lock"
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    if [ -f "$LOCK_DIR/pid" ]; then
        _old_pid=$(cat "$LOCK_DIR/pid" 2>/dev/null)
        if [ -n "$_old_pid" ] && kill -0 "$_old_pid" 2>/dev/null; then
            log "another soft_reboot_prep (pid=$_old_pid) is running; exiting"
            exit 0
        fi
    fi
    rm -rf "$LOCK_DIR"
    mkdir "$LOCK_DIR" 2>/dev/null || exit 0
fi
echo "$$" > "$LOCK_DIR/pid"
trap 'rm -rf "$LOCK_DIR"' EXIT INT TERM

# v0.6.3-119 R0-2：--reboot 入口先写时间戳并优先探测 FinaSU 原生 ksud soft-reboot；
# 原生引擎自带并发锁与生命周期重放，可用时直接委派并退出，不走 ptrace/兜底流程。
if [ "$REBOOT" = 1 ]; then
    date +%s > "$VARDIR/soft_reboot.ts" 2>/dev/null
    chmod 0644 "$VARDIR/soft_reboot.ts" 2>/dev/null
    log "- soft_reboot.ts written: $(cat "$VARDIR/soft_reboot.ts" 2>/dev/null)"
    if [ -x /data/adb/ksud ] && /data/adb/ksud soft-reboot --help >/dev/null 2>&1; then
        log "- detected native ksud soft-reboot; delegating to FinaSU engine"
        if command -v setsid >/dev/null 2>&1; then
            setsid /data/adb/ksud soft-reboot </dev/null >/dev/null 2>&1 &
        else
            nohup /data/adb/ksud soft-reboot </dev/null >/dev/null 2>&1 &
        fi
        exit 0
    fi
fi

# v0.6.3-119 P0-2：杀任何旧 supervisor/框架守护前，先解析并校验 PRIMARY_DIR/service.sh。
FRAMEWORK_MODE=standalone
PF=$(find_primary_framework) || PF=""
if [ -z "$PF" ]; then PF=$(find_primary_framework_fallback) || PF=""; fi
PRIMARY_ID=""; PRIMARY_DIR=""
if [ -n "$PF" ]; then
    _zl_old_ifs=$IFS
    IFS='|' read -r PRIMARY_ID PRIMARY_DIR PRIMARY_PAYLOAD <<EOF
$PF
EOF
    IFS=$_zl_old_ifs
fi
if [ -z "$PRIMARY_DIR" ] || [ ! -f "$PRIMARY_DIR/service.sh" ]; then
    _fw_alive=$(vector_pids '^(lspd|vectord)' | head -n 1)
    if [ -n "$PRIMARY_ID" ] || [ -n "$_fw_alive" ]; then
        log "! primary framework unresolved (PRIMARY_ID='${PRIMARY_ID:-}' PRIMARY_DIR='${PRIMARY_DIR:-}'); refusing to kill lspd/vectord; soft reboot aborted"
        exit 1
    fi
    log "- no XP framework; standalone mode, framework daemon check skipped"
else
    FRAMEWORK_MODE=primary
    log "- primary framework resolved: $PRIMARY_ID dir=$PRIMARY_DIR"
fi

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
rm "$VARDIR/trying" 2>/dev/null || :
log "- boot_guard.cnt reset, trying cleared"
log "- running post-fs-data.sh"
ZLB_SOFT_PREP=1 sh "$MODDIR/post-fs-data.sh" >> "$LOG" 2>&1
log "- post-fs-data.sh returned"

_ok=1
if [ "$FRAMEWORK_MODE" = primary ]; then
    _daemon=$(primary_daemon "$PRIMARY_ID")
    if [ -f "$PRIMARY_DIR/emulated-soft-reboot.sh" ]; then
        log "- running LSPosed emulated-soft-reboot.sh"
        sh "$PRIMARY_DIR/emulated-soft-reboot.sh" </dev/null >> "$VARDIR/framework_service.out" 2>&1
        _i=0
        while [ "$_i" -lt 15 ]; do
            _old=$(vector_pids "^$_daemon" | head -n 1)
            [ -z "$_old" ] && break
            "$SLEEP" 0.1; _i=$((_i+1))
        done
    fi
    _dp=$(vector_pids "^$_daemon" | head -n 1)
    if [ -n "$_dp" ]; then
        log "- old $_daemon alive pid=$_dp; restarting"; kill -TERM "$_dp" 2>/dev/null
        _i=0; while [ "$_i" -lt 10 ] && kill -0 "$_dp" 2>/dev/null; do "$SLEEP" 0.2; _i=$((_i+1)); done
        kill -9 "$_dp" 2>/dev/null
    else log "- $_daemon not running; starting via $PRIMARY_ID/service.sh"; fi
    log "- starting $PRIMARY_ID via detached $PRIMARY_DIR/service.sh"
    if command -v setsid >/dev/null 2>&1; then
        setsid sh "$PRIMARY_DIR/service.sh" </dev/null >> "$VARDIR/framework_service.out" 2>&1 &
    else
        nohup sh "$PRIMARY_DIR/service.sh" </dev/null >> "$VARDIR/framework_service.out" 2>&1 &
    fi
    _i=0; _new=""
    while [ "$_i" -lt 25 ]; do
        _cand=$(vector_pids "^$_daemon" | head -n 1)
        if [ -n "$_cand" ] && kill -0 "$_cand" 2>/dev/null; then
            _st=$(cat "/proc/$_cand/stat" 2>/dev/null); _st=${_st##*) }; _st=${_st%% *}
            [ "$_st" != Z ] && { _new=$_cand; break; }
        fi
        "$SLEEP" 0.2; _i=$((_i+1))
    done
    if [ -n "$_new" ]; then log "- $_daemon ready pid=$_new ($PRIMARY_ID)"
    else log "! $_daemon not alive after 5s (see framework_service.out); abort soft reboot"; _ok=0; fi
fi
# v0.6.3-119 R0-2：兜底顺序修正——先 restart 主框架 service.sh 并等待新 lspd 就绪，
# 再重载 zloader（service.sh 拉起新 supervisor，reload_zloader 确保持久实例就绪），
# 最后才脱离会话触发 ctl.restart zygote。
rm "$VARDIR/standalone.active" 2>/dev/null || :
log "- primary framework ready; restarting zloader supervisor and reloading zloader"
log "- running service.sh"
sh "$MODDIR/service.sh" >> "$LOG" 2>&1
log "- service.sh returned"
log "- running reload_zloader.sh"
ZLOADER_VARDIR="$VARDIR" ZLOADER_MODULES_DIR="$MODULES_DIR" sh "$MODDIR/bin/reload_zloader.sh" >> "$LOG" 2>&1
log "- reload_zloader.sh returned"
if alive_pid "$VARDIR/zloader.pid" "bin/zloader"; then log "- zloader alive pid=$(cat "$VARDIR/zloader.pid" 2>/dev/null)"
else
    _z=$(zloader_all_pids | head -n 1)
    if [ -n "$_z" ]; then echo "$_z" > "$VARDIR/zloader.pid"; log "- zloader alive pid=$_z (pidfile repaired)"; else log "! zloader NOT alive"; _ok=0; fi
fi
if [ "$FRAMEWORK_MODE" = primary ]; then
    _alive=$(vector_pids "^$_daemon" | head -n 1)
    [ -n "$_alive" ] && log "- $PRIMARY_ID daemon ($_daemon) alive" || { log "! $PRIMARY_ID daemon ($_daemon) NOT alive"; _ok=0; }
fi
if [ "$_ok" != 1 ]; then log "! soft reboot prep incomplete; keep current zygote (no restart)"; exit 1; fi
if [ "$REBOOT" = 1 ]; then
    log "- detaching session and executing setprop ctl.restart zygote"
    if command -v setsid >/dev/null 2>&1; then
        setsid sh -c 'sleep 0.3; setprop ctl.restart zygote' </dev/null >/dev/null 2>&1 &
    else
        nohup sh -c 'sleep 0.3; setprop ctl.restart zygote' </dev/null >/dev/null 2>&1 &
    fi
else log "- prep done; click the manager's Soft Reboot button to restart zygote"; fi
exit 0
