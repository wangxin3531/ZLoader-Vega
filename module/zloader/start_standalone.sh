#!/system/bin/sh
# v0.5.0 start | stop | restart | status | doctor (single daemon)
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=.
cd "$MODDIR" || exit 0
. "$MODDIR/bin/common_lib.sh"
SLEEP=/system/bin/sleep
[ "$(id -u)" != "0" ] && { echo "! start_standalone.sh must be run as root (uid 0)"; exit 1; }
[ -f "$MODDIR/bin/env_detect.sh" ] && . "$MODDIR/bin/env_detect.sh"
RUNTIME_MODE=${RUNTIME_MODE:-persistent}
ZLOADER_MODE_TRIGGER=${ZLOADER_MODE_TRIGGER:-unknown}
# v0.4.5 实测返修：persistent 档沿用常驻目录，temp_root 回退模块内 var。
if [ "$RUNTIME_MODE" = persistent ]; then VARDIR=${VARDIR:-/data/adb/zloader-vector}; else VARDIR=${VARDIR:-$MODDIR/var}; fi
_ZD_VV_EXPLICIT=${VECTOR_VARDIR:+1}
VECTOR_VARDIR=${VECTOR_VARDIR:-/data/adb/vector_zd}
if [ -z "$_ZD_VV_EXPLICIT" ] && [ "$RUNTIME_MODE" = temp_root ]; then
    case "$VARDIR" in /data/adb/*) ;; *) VECTOR_VARDIR="$VARDIR/vector_zd" ;; esac
    [ -w /data/adb ] 2>/dev/null || VECTOR_VARDIR="$VARDIR/vector_zd"
fi
LOG="$VARDIR/standalone.log"
mkdir -p "$VARDIR" 2>/dev/null
log() { zl_log "$@"; }

hot_apply_sepolicy() {
    [ "$RUNTIME_MODE" = persistent ] && return 0
    [ -f "$VARDIR/standalone_sepolicy.applied" ] && return 0
    _enf=0
    [ -f /sys/fs/selinux/enforce ] && [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = 1 ] && _enf=1
    [ "$(getenforce 2>/dev/null)" = Enforcing ] && _enf=1
    [ "$_enf" = 1 ] || return 0
    detect_primary_framework >/dev/null 2>&1 || true
    _rules=""
    has_policy "$MODDIR/sepolicy.rule" && _rules="$_rules $MODDIR/sepolicy.rule"
    [ -n "$PRIMARY_DIR" ] && has_policy "$PRIMARY_DIR/sepolicy.rule" && _rules="$_rules $PRIMARY_DIR/sepolicy.rule"
    _need=0
    case "$PRIMARY_ID" in
        vector_zd|zygisk_vector) ;;
        *) for _he_root in "$MODULES_DIR" /data/adb/modules; do
               [ -d "$_he_root" ] || continue
               for _he_dir in "$_he_root"/*; do
                   [ -d "$_he_dir" ] && [ ! -e "$_he_dir/disable" ] && [ ! -e "$_he_dir/remove" ] && [ -d "$_he_dir/zygisk" ] || continue
                   _is_hma_module "${_he_dir##*/}" "$_he_dir" || continue
                   [ -f "$_he_dir/sepolicy.rule" ] && grep -q execmem "$_he_dir/sepolicy.rule" 2>/dev/null && continue
                   _need=1; log "- Live sepolicy: execmem needed for ${_he_dir##*/}"; break
               done
               [ "$_need" = 1 ] && break
           done ;;
    esac
    if [ -z "$_rules" ] && [ "$_need" = 0 ]; then log "- Live sepolicy: no non-empty rule to apply (zero-policy build)"; return 0; fi
    _static_ok=1; _done=0
    if [ -n "$_rules" ]; then
        for _kind in ksud apd magiskpolicy supolicy; do
            _path=$(find_tool_path "$_kind") || continue
            _ok=1
            for _rule in $_rules; do apply_with_tool "$_kind" "$_path" "$_rule" || _ok=0; done
            [ "$_ok" = 1 ] && { log "- Live sepolicy applied via $_kind"; _done=1; break; }
        done
        [ "$_done" = 1 ] || { log "WARN: live sepolicy tool unavailable under Enforcing"; _static_ok=0; }
    fi
    _dyn_ok=1
    if [ "$_need" = 1 ]; then
        if apply_single_rule 'allow system_server system_server process execmem'; then log "- Live sepolicy: dynamic execmem patch applied"; else log "WARN: dynamic execmem patch failed under Enforcing"; _dyn_ok=0; fi
    fi
    [ "$_static_ok" = 1 ] && [ "$_dyn_ok" = 1 ] && { : > "$VARDIR/standalone_sepolicy.applied"; log "- Live sepolicy marked applied"; }
    return 0
}

prepare_standalone_mirror() {
    MIRROR_DIR=/dev/zloader-lsposed
    mkdir -p "$MIRROR_DIR/modules" "$MIRROR_DIR/modules32" 2>/dev/null || MIRROR_DIR=/debug_ramdisk/zloader-lsposed
    mkdir -p "$MIRROR_DIR/modules" "$MIRROR_DIR/modules32" 2>/dev/null || { MIRROR_DIR="$VARDIR/mirror"; mkdir -p "$MIRROR_DIR/modules" "$MIRROR_DIR/modules32" || return 0; log "WARN: tmpfs mirror unavailable, fallback $MIRROR_DIR"; }
    LSPDIR=$MIRROR_DIR
    for _ld in liblsposed_loader.so liblsposed_loader32.so; do
        [ -f "$MODDIR/lib/$_ld" ] && { cp -f "$MODDIR/lib/$_ld" "$MIRROR_DIR/$_ld" 2>/dev/null; chmod 0644 "$MIRROR_DIR/$_ld" 2>/dev/null; chcon u:object_r:system_file:s0 "$MIRROR_DIR/$_ld" 2>/dev/null; }
    done
    if detect_primary_framework && sync_primary_framework "$MIRROR_DIR"; then
        log "- liblsposed.so deployed from $PRIMARY_PAYLOAD (id=$PRIMARY_ID)"
    else
        clear_primary_framework "$MIRROR_DIR"; log "- standalone mode: no XP framework payload; cleared old payload"
    fi
    ensure_zn_modules >/dev/null 2>&1
    if generate_standalone_lsposed_uids "$MIRROR_DIR"; then log "- lsposed_uids.list generated"; else log "! lsposed_uids.list generation failed"; fi
    _ids="$VARDIR/.standalone_module_ids"; : > "$_ids" 2>/dev/null; _n64=0; _n32=0
    for _root in "$MODULES_DIR" "$MODULES_COMPAT_DIR"; do
        [ -d "$_root" ] || continue
        for _mod in "$_root"/*; do
            [ -d "$_mod" ] || continue; _mid=${_mod##*/}
            case "$_mid" in *[!A-Za-z0-9._-]*|*..*) continue ;; zloader_core|vector_zd|zygisk_vector|zygisk_lsposed|lsposed|jingmatrix_lsposed|zygisksu|rezygisk|zloader_probe) continue ;; esac
            [ -e "$_mod/disable" ] && continue; [ -e "$_mod/remove" ] && continue
            grep -qxF "$_mid" "$_ids" 2>/dev/null && continue
            if [ -f "$_mod/zygisk/arm64-v8a.so" ]; then cp -f "$_mod/zygisk/arm64-v8a.so" "$MIRROR_DIR/modules/$_mid.so" 2>/dev/null && { chmod 0644 "$MIRROR_DIR/modules/$_mid.so" 2>/dev/null; _n64=$((_n64+1)); echo "$_mid" >> "$_ids"; }; fi
            if [ -f /system/lib/libandroid_runtime.so ] && [ -f "$_mod/zygisk/armeabi-v7a.so" ]; then
                cp -f "$_mod/zygisk/armeabi-v7a.so" "$MIRROR_DIR/modules32/$_mid.so" 2>/dev/null && { chmod 0644 "$MIRROR_DIR/modules32/$_mid.so" 2>/dev/null; _n32=$((_n32+1)); grep -qxF "$_mid" "$_ids" 2>/dev/null || echo "$_mid" >> "$_ids"; }
            fi
        done
    done
    log "- zygisk modules deployed: 64=$_n64 32=$_n32"
    _wl="$VARDIR/enabled_modules.list"
    if [ ! -f "$_wl" ]; then cp -f "$_ids" "$_wl" 2>/dev/null || : > "$_wl"; chmod 0644 "$_wl" 2>/dev/null; log "- enabled_modules.list seeded"; fi
    if [ -f "$_wl" ]; then cp -f "$_wl" "$MIRROR_DIR/enabled_modules.list" 2>/dev/null; chmod 0644 "$MIRROR_DIR/enabled_modules.list" 2>/dev/null; chcon u:object_r:system_file:s0 "$MIRROR_DIR/enabled_modules.list" 2>/dev/null; else rm -f "$MIRROR_DIR/enabled_modules.list" 2>/dev/null; fi
    SCOPE_SRC="$VARDIR/scopes"; SCOPE_DST="$MIRROR_DIR/scopes"
    rm -rf "$SCOPE_DST"; mkdir -p "$SCOPE_SRC" "$SCOPE_DST" 2>/dev/null
    for _sf in "$SCOPE_SRC"/*.list; do
        [ -f "$_sf" ] || continue; _base=${_sf##*/}; case "$_base" in */*|*..*) continue ;; esac
        cp -f "$_sf" "$SCOPE_DST/$_base" 2>/dev/null && chmod 0644 "$SCOPE_DST/$_base" 2>/dev/null || log "! scope 镜像失败: $_base"
    done
    chcon -R u:object_r:system_file:s0 "$SCOPE_DST" 2>/dev/null
    chmod 0755 "$MIRROR_DIR" "$MIRROR_DIR/modules" "$MIRROR_DIR/modules32" 2>/dev/null
    chcon -R u:object_r:system_file:s0 "$MIRROR_DIR" 2>/dev/null
    LSPDIR=$MIRROR_DIR
}

run_standalone_scope_sync() {
    [ -x "$MODDIR/bin/zl_scope_sync" ] || { log "! zl_scope_sync missing"; return 1; }
    _so=$(ZLOADER_VARDIR="$VARDIR" "$MODDIR/bin/zl_scope_sync" 2>&1); _rc=$?
    [ -f "$VARDIR/allow.list" ] || : > "$VARDIR/allow.list"; chmod 0644 "$VARDIR/allow.list" 2>/dev/null
    [ "$_rc" = 0 ] && log "- zl_scope_sync ok: $(printf '%s' "$_so" | tail -n 1)" || log "! zl_scope_sync failed rc=$_rc: $(printf '%s' "$_so" | tail -n 1)"
    return 0
}

cmd_start() {
    mkdir -p "$VARDIR" 2>/dev/null; : > "$VARDIR/standalone.active"
    unset LD_LIBRARY_PATH LD_PRELOAD
    PATH=/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/sbin; export PATH
    export ZLOADER_VARDIR="$VARDIR"
    export ZLOADER_MODULES_DIR="$MODULES_DIR"
    apply_boot_plan_engine
    late_conflict_check || { log "! standalone start aborted by conflict"; return 1; }
    migrate_root_cgroup
    prepare_standalone_mirror
    hot_apply_sepolicy
    run_standalone_scope_sync
    [ -n "${MIRROR_DIR:-}" ] && generate_standalone_lsposed_uids "$MIRROR_DIR" 2>/dev/null && log "- lsposed_uids.list refreshed after scope sync"
    for _op in $(root_pid_from '[z]l_companion'); do kill -9 "$_op" 2>/dev/null; done
    rm -f "$VARDIR/standalone_companion.pid" "$VARDIR/companion.pid" "$VARDIR/companion.out" "$VARDIR/companion.log" "$VARDIR/companion_broker.sock" 2>/dev/null
    rm -f /dev/zloader-lsposed/companion.sock /debug_ramdisk/zloader-lsposed/companion.sock 2>/dev/null
    if detect_primary_framework; then
        _daemon=$(primary_daemon "$PRIMARY_ID"); export VECTOR_VARDIR
        case "$PRIMARY_ID" in vector_zd|zygisk_vector) mkdir -p "$VECTOR_VARDIR" 2>/dev/null; : > "$VECTOR_VARDIR/late_inject" ;; esac
        (cd "$PRIMARY_DIR" && sh "$PRIMARY_DIR/service.sh") </dev/null >>"$VARDIR/framework_service.out" 2>&1 &
        _sp=$!; echo "$_sp" > "$VARDIR/standalone_vectorsup.pid"
        _i=0; _dp=""
        while [ "$_i" -lt 20 ]; do _dp=$(framework_pid_from "^$_daemon"); [ -n "$_dp" ] && break; "$SLEEP" 0.2; _i=$((_i+1)); done
        if [ -n "$_dp" ]; then
            case "$PRIMARY_ID" in vector_zd|zygisk_vector) echo "$_dp" > "$VARDIR/standalone_vectord.pid" ;; *) echo "$_dp" > "$VARDIR/standalone_${_daemon}.pid" ;; esac
            log "- $_daemon alive pid=$_dp (primary=$PRIMARY_ID)"
        else log "! $_daemon not alive after 4s (primary=$PRIMARY_ID)"; fi
    else log "- no XP framework; standalone mode: framework daemon skipped"; fi
    if alive_pid "$VARDIR/standalone_zloader.pid" "bin/zloader"; then
        log "- zloader already running"
    elif [ -x "$MODDIR/bin/zloader" ]; then
        set --
        [ -f "$MIRROR_DIR/liblsposed_loader.so" ] && set -- "$@" "$MIRROR_DIR/liblsposed_loader.so"
        [ "$RUNTIME_MODE" != persistent ] && set -- "$@" --late-inject-ss
        export ZLOADER_VARDIR="$VARDIR" ZLOADER_MODULES_DIR="$MODULES_DIR" ZLB_NOLOAD=1
        setsid "$MODDIR/bin/zloader" "$@" </dev/null >>"$VARDIR/zloader.out" 2>&1 &
        _zp=$!; echo "$_zp" > "$VARDIR/standalone_zloader.pid"; log "- zloader started pid=$_zp (mode=$RUNTIME_MODE)"
        if ! alive_pid "$VARDIR/standalone_zloader.pid" "bin/zloader"; then _zp2=$(root_pid_from '[b]in/zloader'); [ -n "$_zp2" ] && echo "$_zp2" > "$VARDIR/standalone_zloader.pid"; fi
    else log "! zloader binary missing: $MODDIR/bin/zloader"; fi
    log "- standalone start done (mode=$RUNTIME_MODE, trigger=$ZLOADER_MODE_TRIGGER)"
}

cmd_stop() {
    for _e in vectord lspd vectorsup zloader; do
        _pf="$VARDIR/standalone_$_e.pid"; [ -f "$_pf" ] || continue
        case "$_e" in zloader) _pat='bin/zloader' ;; vectord) _pat='vectord' ;; lspd) _pat='lspd' ;; vectorsup) _pat='vector_zd/service.sh' ;; esac
        if alive_pid "$_pf" "$_pat"; then read -r _p < "$_pf"; kill "$_p" 2>/dev/null; log "- stopped $_e pid=$_p"; else log "- $_e not alive (stale pidfile dropped)"; fi
        rm -f "$_pf"
    done
    rm -f "$VARDIR/standalone.active" "$VARDIR/standalone.lock" "$VARDIR"/standalone_*.lock 2>/dev/null
    [ -n "${VECTOR_VARDIR:-}" ] && [ -f "$VECTOR_VARDIR/late_inject" ] && rm -f "$VECTOR_VARDIR/late_inject"
    log "- standalone stop done"
}

persistent_worker_count() { _pwc=$(pgrep -f 'companion-worker-daemon' 2>/dev/null | wc -l); case "$_pwc" in ''|*[!0-9]*) _pwc=0 ;; esac; echo "$_pwc"; }
scope_count() {
    _sc=0; _has=0
    if [ -f "$VARDIR/runtime_state" ]; then _scv=$(grep -m1 '^scope_count=' "$VARDIR/runtime_state" 2>/dev/null | cut -d= -f2- | tr -d ' \r'); case "$_scv" in ''|*[!0-9]*) ;; *) _sc=$_scv; _has=1 ;; esac; fi
    if [ "$_has" = 0 ] && [ -d "$VARDIR/scopes" ]; then for _sf in "$VARDIR/scopes"/*.list; do [ -f "$_sf" ] || continue; _n=$(wc -l < "$_sf" 2>/dev/null); case "$_n" in ''|*[!0-9]*) _n=0 ;; esac; _sc=$((_sc+_n)); done; fi
    echo "$_sc"
}
crash_count() { _cc=0; if [ -f "$VARDIR/runtime_state" ]; then _ccv=$(grep -m1 '^crash_count=' "$VARDIR/runtime_state" 2>/dev/null | cut -d= -f2- | tr -d ' \r'); case "$_ccv" in ''|*[!0-9]*) ;; *) _cc=$_ccv ;; esac; fi; echo "$_cc"; }

cmd_status() {
    _engine=unknown; [ -f "$VARDIR/trigger_mode" ] && _engine=$(cat "$VARDIR/trigger_mode" 2>/dev/null); [ -n "$_engine" ] || _engine=tracepoint
    echo "RUNTIME_MODE: $RUNTIME_MODE"; echo "TRIGGER: $ZLOADER_MODE_TRIGGER"; echo "ENGINE_MODE: $_engine"
    [ -f "$VARDIR/fallback_reason" ] && echo "FALLBACK_REASON: $(cat "$VARDIR/fallback_reason" 2>/dev/null)"
    echo "RECOMMENDED_ENGINE: $(boot_plan_engine)"; echo "PERSISTENT_WORKERS: $(persistent_worker_count)"; echo "SCOPE_COUNT: $(scope_count)"; echo "CRASH_COUNT: $(crash_count)"
    if [ -f /dev/zloader-lsposed/use_system_linker.flag ] || [ -f "$VARDIR/mirror/use_system_linker.flag" ] || [ -f /debug_ramdisk/zloader-lsposed/use_system_linker.flag ] || [ "${ZLOADER_USE_SYSTEM_LINKER:-}" = 1 ]; then echo "LOADER_MODE: system-linker"; else echo "LOADER_MODE: custom-elf"; fi
    echo "VARDIR: $VARDIR"; echo "MODULES_DIR: $MODULES_DIR"
    alive_pid "$VARDIR/standalone_zloader.pid" "bin/zloader" && echo "zloader: ALIVE" || echo "zloader: DEAD"
    alive_pid "$VARDIR/standalone_vectord.pid" "vectord" && echo "vectord: ALIVE" || echo "vectord: DEAD"
    _cnt=0; for _f in "$VARDIR/enabled_modules.list" /dev/zloader-lsposed/enabled_modules.list /debug_ramdisk/zloader-lsposed/enabled_modules.list; do [ -f "$_f" ] && { _cnt=$(wc -l < "$_f" 2>/dev/null || echo 0); break; }; done; echo "LOADED_MODULES: $_cnt"
}
cmd_restart() { cmd_stop; "$SLEEP" 1; cmd_start; }

cmd_doctor() {
    echo "===== ZLoader-Vega doctor ====="
    _uid=$(id -u 2>/dev/null); echo "UID: ${_uid:-unknown} (root=0)"
    _kv=$(uname -r 2>/dev/null); _kmaj=${_kv%%.*}; _kmin=0
    case "$_kv" in *.*) _kr=${_kv#*.}; _kmin=${_kr%%.*} ;; esac
    case "$_kmaj" in ''|*[!0-9]*) _kmaj=0 ;; esac; case "$_kmin" in ''|*[!0-9]*) _kmin=0 ;; esac
    if [ "$_kmaj" -lt 5 ] || { [ "$_kmaj" -eq 5 ] && [ "$_kmin" -lt 8 ]; }; then echo "KERNEL: ${_kv:-unknown} (baseline=FAIL, need Linux 5.8+)"; else echo "KERNEL: ${_kv:-unknown} (baseline=PASS)"; fi
    echo "SELINUX: $(getenforce 2>/dev/null || echo unknown)"
    [ -e /sys/kernel/btf/vmlinux ] && echo "BTF: present" || echo "BTF: absent"
    [ -d /sys/fs/bpf ] && echo "BPF_FS: present" || echo "BPF_FS: absent"
    _tf=; for _d in /sys/kernel/tracing /sys/kernel/debug/tracing; do [ -d "$_d/events" ] && { _tf=$_d; break; }; done
    [ -n "$_tf" ] && echo "TRACEFS: $_tf" || echo "TRACEFS: absent"
    echo "RUNTIME_MODE: $RUNTIME_MODE"; echo "VARDIR: $VARDIR"
    [ -w "$VARDIR" ] && echo "VARDIR_WRITABLE: yes" || echo "VARDIR_WRITABLE: no"
    _mc=0; for _m in "$MODULES_DIR"/*; do [ -d "$_m" ] && _mc=$((_mc+1)); done
    echo "MODULES_DIR: $MODULES_DIR (modules=$_mc)"
    [ -f "$VARDIR/boot_plan.conf" ] && echo "BOOT_PLAN: present (recommended=$(boot_plan_engine))" || echo "BOOT_PLAN: absent (default tracepoint)"
    _zp=$(root_pid_from '[b]in/zloader'); [ -n "$_zp" ] && echo "ZLOADER: ALIVE pid=$_zp" || echo "ZLOADER: DEAD"
    echo "PERSISTENT_WORKERS: $(persistent_worker_count)"
    [ -S "$VARDIR/companion_broker.sock" ] && echo "BROKER_SOCKET: present" || echo "BROKER_SOCKET: absent"
    if [ -f "$VARDIR/runtime_state" ]; then echo "RUNTIME_STATE:"; grep -E '^(version|mode|loader_mode|btf|scope_count|crash_count|batch_map_update)=' "$VARDIR/runtime_state" 2>/dev/null; else echo "RUNTIME_STATE: absent"; fi
}

case "$1" in
    start) cmd_start ;; stop) cmd_stop ;; restart) cmd_restart ;; status) cmd_status ;; doctor)  cmd_doctor ;;
    *) echo "usage: $0 {start|stop|restart|status|doctor}"; exit 2 ;;
esac
exit 0
