#!/system/bin/sh
# v0.5.0 common helpers (mksh/toybox; no local/arrays).
[ -n "${ZL_COMMON_LOADED:-}" ] && return 0
ZL_COMMON_LOADED=1
MODULES_DIR=${MODULES_DIR:-/data/adb/modules}
MODULES_COMPAT_DIR=${MODULES_COMPAT_DIR:-}

zl_log() { echo "$*"; [ -n "${LOG:-}" ] && echo "$(date '+%m-%d %H:%M:%S') $*" >> "$LOG" 2>/dev/null; return 0; }
log() { zl_log "$@"; }

boot_plan_engine() {
    _bpe=tracepoint
    if [ -f "$VARDIR/boot_plan.conf" ]; then
        _bpv=$(grep -m1 '^RECOMMENDED_ENGINE=' "$VARDIR/boot_plan.conf" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
        case "$_bpv" in uprobe|tracepoint) _bpe=$_bpv ;; esac
    fi
    echo "$_bpe"
}
apply_boot_plan_engine() {
    _bpe=$(boot_plan_engine)
    unset ZLOADER_FORCE_UPROBE
    if [ ! -f "$VARDIR/force_uprobe.flag" ] && [ ! -f "$VARDIR/use_uprobe.flag" ] && [ "$_bpe" = uprobe ]; then
        export ZLOADER_FORCE_UPROBE=1
    fi
}

root_pids() {
    for _rp in $(pgrep -f "$1" 2>/dev/null); do
        [ "$(stat -c %u "/proc/$_rp" 2>/dev/null)" = 0 ] && echo "$_rp"
    done
}
root_pid_from() {
    for _rp in $(pgrep -f "$1" 2>/dev/null); do
        [ "$(stat -c %u "/proc/$_rp" 2>/dev/null)" = 0 ] || continue
        echo "$_rp"; return 0
    done
    return 1
}
# v0.6.0-R2：统一 zloader 进程识别，覆盖模块 bin/zloader 与内置
# /dev/zloader-builtin/zloader。仅认 uid=0 且 exe 以 */zloader 结尾的进程。
zloader_pid_ok() {
    [ "${1:-}" = 0 ] || return 1
    case "${2:-}" in */zloader) return 0 ;; esac
    return 1
}
zloader_all_pids() {
    for _zap in $(root_pids 'zloader'); do
        if zloader_pid_ok "$(stat -c %u "/proc/$_zap" 2>/dev/null)" "$(readlink "/proc/$_zap/exe" 2>/dev/null)"; then
            echo "$_zap"
        fi
    done
    return 0
}
alive_pid() {
    [ -f "$1" ] || return 1
    _ap=""; read -r _ap < "$1" 2>/dev/null
    [ -n "$_ap" ] || return 1
    [ "$_ap" -gt 1 ] 2>/dev/null || return 1
    kill -0 "$_ap" 2>/dev/null || return 1
    [ "$(stat -c %u "/proc/$_ap" 2>/dev/null)" = 0 ] || return 1
    _ast=$(cat "/proc/$_ap/stat" 2>/dev/null); _ast=${_ast##*) }; _ast=${_ast%% *}
    [ "$_ast" = Z ] && return 1
    [ -z "${2:-}" ] && return 0
    tr '\000' ' ' < "/proc/$_ap/cmdline" 2>/dev/null | grep -q "$2" && return 0
    _aexe=$(readlink "/proc/$_ap/exe" 2>/dev/null); case "$_aexe" in *"$2"*) return 0 ;; esac
    _acomm=$(cat "/proc/$_ap/comm" 2>/dev/null); case "$_acomm" in *"$2"*) return 0 ;; esac
    return 1
}
zloader_pid() {
    _zlp=$(cat "$VARDIR/zloader.pid" 2>/dev/null)
    case "$_zlp" in ''|*[!0-9]*) return 1 ;; esac
    [ -d "/proc/$_zlp" ] || return 1
    [ "$(stat -c %u "/proc/$_zlp" 2>/dev/null)" = 0 ] || return 1
    echo "$_zlp"
}
framework_pid_from() {
    for _fp in $(pgrep -f "$1" 2>/dev/null); do
        _fu=$(stat -c %u "/proc/$_fp" 2>/dev/null)
        case "$_fu" in 0|1000) echo "$_fp"; return 0 ;; esac
    done
    return 1
}
vector_pids() {
    for _vp in $(pgrep -f "$1" 2>/dev/null); do
        _vu=$(stat -c %u "/proc/$_vp" 2>/dev/null)
        case "$_vu" in 0|1000) echo "$_vp" ;; esac
    done
}

find_vector_dir() {
    for _vd in "${MODULES_DIR:-/data/adb/modules}/vector_zd" "${MODULES_COMPAT_DIR:-}/vector_zd" /data/adb/modules/vector_zd "${MODDIR:-}/../vector_zd"; do
        [ -n "$_vd" ] || continue
        [ -f "$_vd/service.sh" ] && { echo "$_vd"; return 0; }
    done
    return 1
}
find_primary_framework() {
    for _pf_id in vector_zd zygisk_vector zygisk_lsposed lsposed jingmatrix_lsposed; do
        for _pf_root in "${MODULES_DIR:-/data/adb/modules}" "${MODULES_COMPAT_DIR:-}" /data/adb/modules "${MODDIR:-}/.."; do
            [ -n "$_pf_root" ] || continue; [ -d "$_pf_root" ] || continue
            _pf_dir="$_pf_root/$_pf_id"
            [ -d "$_pf_dir" ] && [ ! -e "$_pf_dir/disable" ] && [ ! -e "$_pf_dir/remove" ] || continue
            for _pf_so in "$_pf_dir/zygisk/arm64-v8a.so" "$_pf_dir/lib/arm64-v8a/libzygisk.so" "$_pf_dir/extras/lsposed/liblspd.so"; do
                [ -f "$_pf_so" ] && { printf '%s|%s|%s\n' "$_pf_id" "$_pf_dir" "$_pf_so"; return 0; }
            done
        done
    done
    return 1
}
# v0.6.2-r5 P0-2：主探测为空时的框架目录兜底；r6 收紧为仅已知 Xposed/LSPosed 目录
# 或含 lspd/vectord/framework.dex 特征文件的已启用模块，避免普通 Zygisk 模块被误判为主框架。
find_primary_framework_fallback() {
    for _fb_dir in \
        "${MODULES_DIR:-/data/adb/modules}/zygisk_lsposed" /data/adb/modules/zygisk_lsposed \
        "${MODULES_DIR:-/data/adb/modules}/vector_zd" /data/adb/modules/vector_zd \
        "${MODULES_DIR:-/data/adb/modules}/lsposed" /data/adb/modules/lsposed \
        "${MODULES_DIR:-/data/adb/modules}/jingmatrix_lsposed" /data/adb/modules/jingmatrix_lsposed \
        "${MODULES_DIR:-/data/adb/modules}/zygisk_vector" /data/adb/modules/zygisk_vector; do
        [ -n "$_fb_dir" ] || continue
        [ -d "$_fb_dir" ] && [ ! -e "$_fb_dir/disable" ] && [ ! -e "$_fb_dir/remove" ] || continue
        [ -f "$_fb_dir/service.sh" ] || continue
        for _fb_so in "$_fb_dir/zygisk/arm64-v8a.so" "$_fb_dir/lib/arm64-v8a/libzygisk.so" "$_fb_dir/extras/lsposed/liblspd.so"; do
            [ -f "$_fb_so" ] && { printf '%s|%s|%s\n' "${_fb_dir##*/}" "$_fb_dir" "$_fb_so"; return 0; }
        done
    done
    for _fb_root in "${MODULES_DIR:-/data/adb/modules}" /data/adb/modules; do
        [ -d "$_fb_root" ] || continue
        for _fb_dir in "$_fb_root"/*; do
            [ -d "$_fb_dir" ] && [ ! -e "$_fb_dir/disable" ] && [ ! -e "$_fb_dir/remove" ] || continue
            [ -f "$_fb_dir/service.sh" ] || continue
            if [ -f "$_fb_dir/lspd" ] || [ -f "$_fb_dir/vectord" ] || [ -f "$_fb_dir/framework.dex" ]; then
                printf '%s|%s|%s\n' "${_fb_dir##*/}" "$_fb_dir" "$_fb_dir/service.sh"; return 0
            fi
        done
    done
    return 1
}
find_framework_32_payload() {
    for _f32 in "$1/zygisk/armeabi-v7a.so" "$1/lib/armeabi-v7a/libzygisk.so" "$1/extras/lsposed/liblspd32.so"; do
        [ -f "$_f32" ] && { echo "$_f32"; return 0; }
    done
    return 1
}
find_payload() {
    for _fp_id in vector_zd zygisk_vector zygisk_lsposed lsposed jingmatrix_lsposed; do
        for _fp_root in "${MODULES_DIR:-/data/adb/modules}" "${MODULES_COMPAT_DIR:-}" /data/adb/modules "${MODDIR:-}/.."; do
            [ -n "$_fp_root" ] || continue; [ -d "$_fp_root" ] || continue
            _fp_dir="$_fp_root/$_fp_id"
            [ -d "$_fp_dir" ] && [ ! -e "$_fp_dir/disable" ] && [ ! -e "$_fp_dir/remove" ] || continue
            for _fp_so in "$_fp_dir/zygisk/arm64-v8a.so" "$_fp_dir/extras/lsposed/liblspd.so" "$_fp_dir/lib/arm64-v8a/libzygisk.so"; do
                [ -f "$_fp_so" ] && { echo "$_fp_so"; return 0; }
            done
        done
    done
    return 1
}
vector_payload_64() {
    _vpd=$(find_vector_dir) || return 1
    for _vp in "$_vpd/zygisk/arm64-v8a.so" "$_vpd/lib/arm64-v8a/libzygisk.so"; do
        [ -f "$_vp" ] && { echo "$_vp"; return 0; }
    done
    return 1
}
vector_payload_32() {
    _vpd=$(find_vector_dir) || return 1
    for _vp in "$_vpd/zygisk/armeabi-v7a.so" "$_vpd/lib/armeabi-v7a/libzygisk.so"; do
        [ -f "$_vp" ] && { echo "$_vp"; return 0; }
    done
    return 1
}
detect_primary_framework() {
    _dpf=$(find_primary_framework) || _dpf=""
    PRIMARY_ID=""; PRIMARY_DIR=""; PRIMARY_PAYLOAD=""; PRIMARY_PAYLOAD32=""
    [ -n "$_dpf" ] || return 1
    _zl_old_ifs=$IFS
    IFS='|' read -r PRIMARY_ID PRIMARY_DIR PRIMARY_PAYLOAD <<EOF
$_dpf
EOF
    IFS=$_zl_old_ifs
    PRIMARY_PAYLOAD32=$(find_framework_32_payload "$PRIMARY_DIR") || true
    case "$PRIMARY_ID" in
        vector_zd|zygisk_vector)
            _vp64=$(vector_payload_64) || true; [ -n "$_vp64" ] && PRIMARY_PAYLOAD=$_vp64
            _vp32=$(vector_payload_32) || true; [ -n "$_vp32" ] && PRIMARY_PAYLOAD32=$_vp32
            ;;
    esac
    return 0
}
sync_primary_framework() {
    [ -n "$PRIMARY_PAYLOAD" ] || return 1
    cp -f "$PRIMARY_PAYLOAD" "$1/liblsposed.so" 2>/dev/null || return 1
    chmod 0644 "$1/liblsposed.so" 2>/dev/null
    chcon u:object_r:system_file:s0 "$1/liblsposed.so" 2>/dev/null
    printf '%s\n' "$PRIMARY_ID" > "$1/primary_framework.id" 2>/dev/null || return 1
    chmod 0644 "$1/primary_framework.id" 2>/dev/null
    chcon u:object_r:system_file:s0 "$1/primary_framework.id" 2>/dev/null
    if [ -n "$PRIMARY_PAYLOAD32" ] && [ -f /system/lib/libandroid_runtime.so ]; then
        cp -f "$PRIMARY_PAYLOAD32" "$1/liblsposed32.so" 2>/dev/null
        chmod 0644 "$1/liblsposed32.so" 2>/dev/null
        chcon u:object_r:system_file:s0 "$1/liblsposed32.so" 2>/dev/null
    else
        rm "$1/liblsposed32.so" 2>/dev/null || :
    fi
    return 0
}
clear_primary_framework() { rm "$1/liblsposed.so" "$1/primary_framework.id" "$1/liblsposed32.so" 2>/dev/null || :; }
primary_daemon() { case "$1" in vector_zd|zygisk_vector) echo vectord ;; *) echo lspd ;; esac; }
sync_primary_identity() {
    _spi_src=$(find_payload) || _spi_src=""
    if [ -n "$_spi_src" ]; then
        _spi_root=${_spi_src%/zygisk/*}; _spi_root=${_spi_root%/extras/*}; _spi_id=${_spi_root##*/}
        cp -f "$_spi_src" "$LSPDIR/liblsposed.so" 2>/dev/null || return 1
        printf '%s\n' "$_spi_id" > "$LSPDIR/primary_framework.id" 2>/dev/null
        chmod 0644 "$LSPDIR/liblsposed.so" "$LSPDIR/primary_framework.id" 2>/dev/null
    else
        rm "$LSPDIR/primary_framework.id" "$LSPDIR/liblsposed.so" 2>/dev/null || :
        echo "late staging: no XP framework payload, standalone mode"
    fi
    chcon u:object_r:system_file:s0 "$LSPDIR/liblsposed.so" 2>/dev/null
    chcon u:object_r:system_file:s0 "$LSPDIR/primary_framework.id" 2>/dev/null
    return 0
}

set_desc() {
    _sd_cur=$(grep -m1 '^description=' "$MODDIR/module.prop" 2>/dev/null | cut -d= -f2-)
    [ "$_sd_cur" = "$1" ] && return 0
    grep -v '^description=' "$MODDIR/module.prop" > "$MODDIR/.module.prop.tmp" 2>/dev/null || return 0
    printf 'description=%s\n' "$1" >> "$MODDIR/.module.prop.tmp"
    chmod 0644 "$MODDIR/.module.prop.tmp" 2>/dev/null
    mv -f "$MODDIR/.module.prop.tmp" "$MODDIR/module.prop" 2>/dev/null
}
migrate_root_cgroup() {
    for _cg in /sys/fs/cgroup/cgroup.procs /dev/cpuset/cgroup.procs /dev/stune/cgroup.procs /sys/fs/cgroup/freezer/cgroup.procs; do
        [ -f "$_cg" ] && echo $$ > "$_cg" 2>/dev/null
    done
}
has_policy() {
    [ -f "$1" ] || return 1
    grep -q -E '^(allow|type|typeattribute|permit|deny|auditallow|dontaudit|typechange|typebounds)' "$1" 2>/dev/null
}
find_tool_path() {
    case "$1" in
        ksud) for _tp in /data/adb/ksu/bin/ksud /data/adb/ksud /sbin/ksud /system/bin/ksud; do [ -x "$_tp" ] && { echo "$_tp"; return 0; }; done ;;
        apd) for _tp in /data/adb/apd /data/adb/ap/bin/apd /data/adb/ap/bin/apd.bin /system/bin/apd; do [ -x "$_tp" ] && { echo "$_tp"; return 0; }; done ;;
        magiskpolicy) for _tp in /data/adb/magisk/magiskpolicy /sbin/magiskpolicy /system/bin/magiskpolicy; do [ -x "$_tp" ] && { echo "$_tp"; return 0; }; done ;;
        supolicy) for _tp in /data/adb/supolicy /sbin/supolicy /system/bin/supolicy; do [ -x "$_tp" ] && { echo "$_tp"; return 0; }; done ;;
    esac
    _tp=$(command -v "$1" 2>/dev/null); [ -n "$_tp" ] && [ -x "$_tp" ] && { echo "$_tp"; return 0; }
    return 1
}
apply_with_tool() {
    case "$1" in
        ksud)
            _awt_rc=0
            while IFS= read -r _awt_line || [ -n "$_awt_line" ]; do
                case "$_awt_line" in ''|'#'*) continue ;; esac
                "$2" sepolicy patch "$_awt_line" >/dev/null 2>&1 || "$2" sepolicy live "$_awt_line" >/dev/null 2>&1 || _awt_rc=1
            done < "$3"
            return $_awt_rc ;;
        apd)
            "$2" policy apply -f "$3" >/dev/null 2>&1 && return 0
            "$2" policy apply "$3" >/dev/null 2>&1 && return 0
            "$2" sepolicy live "$3" >/dev/null 2>&1 ;;
        *) "$2" --live "$3" >/dev/null 2>&1 ;;
    esac
}
apply_single_rule() {
    for _asr_kind in ksud apd magiskpolicy supolicy; do
        _asr_path=$(find_tool_path "$_asr_kind") || continue
        case "$_asr_kind" in
            ksud) "$_asr_path" sepolicy patch "$1" >/dev/null 2>&1 && return 0; "$_asr_path" sepolicy live "$1" >/dev/null 2>&1 && return 0 ;;
            apd) "$_asr_path" sepolicy patch "$1" >/dev/null 2>&1 && return 0; "$_asr_path" policy patch "$1" >/dev/null 2>&1 && return 0; "$_asr_path" policy apply "$1" >/dev/null 2>&1 && return 0; "$_asr_path" sepolicy live "$1" >/dev/null 2>&1 && return 0 ;;
            *) "$_asr_path" --live "$1" >/dev/null 2>&1 && return 0 ;;
        esac
    done
    return 1
}
apply_rules_file() {
    has_policy "$1" || return 0
    for _arf_kind in ksud apd magiskpolicy supolicy; do
        _arf_tool=$(find_tool_path "$_arf_kind") || continue
        if apply_with_tool "$_arf_kind" "$_arf_tool" "$1"; then
            zl_log "- live sepolicy: $1 via $_arf_kind"; return 0
        fi
    done
    zl_log "! live sepolicy failed: $1 (no usable tool)"; return 0
}
# v0.5.2：动态 execmem 只看“已启用 + 实际会注入 system_server”的模块。
# 作用域文件缺失表示通配（包含 system_server）；显式 @none 不触发。
_module_scope_allows_server() {
    _mss_scope="${VARDIR:-/data/adb/zloader-vector}/scopes/$1.list"
    [ -f "$_mss_scope" ] || return 0
    tr -d ' \r' < "$_mss_scope" 2>/dev/null | grep -qxF '@none' && return 1
    tr -d ' \r' < "$_mss_scope" 2>/dev/null | grep -qxF '*' && return 0
    tr -d ' \r' < "$_mss_scope" 2>/dev/null | grep -Eq '^(system_server|uid:1000)$'
}
_module_enabled_for_injection() {
    _mei_wl="${VARDIR:-/data/adb/zloader-vector}/enabled_modules.list"
    [ -f "$_mei_wl" ] && grep -qxF "$1" "$_mei_wl" 2>/dev/null
}
find_execmem_module() {
    _fe_wl="${VARDIR:-/data/adb/zloader-vector}/enabled_modules.list"
    [ -f "$_fe_wl" ] || return 1
    _fe_roots=""
    for _fe_root in "${ZLOADER_MODULES_DIR:-/data/adb/modules}" "${MODULES_DIR:-}" /data/adb/modules; do
        [ -n "$_fe_root" ] && [ -d "$_fe_root" ] || continue
        case " $_fe_roots " in *" $_fe_root "*) continue ;; esac
        _fe_roots="$_fe_roots $_fe_root"
        for _fe_dir in "$_fe_root"/*; do
            [ -d "$_fe_dir" ] && [ ! -e "$_fe_dir/disable" ] && [ ! -e "$_fe_dir/remove" ] && [ -d "$_fe_dir/zygisk" ] || continue
            _fe_base=${_fe_dir##*/}
            _module_enabled_for_injection "$_fe_base" || continue
            _module_scope_allows_server "$_fe_base" || continue
            [ -f "$_fe_dir/sepolicy.rule" ] && grep -q 'execmem' "$_fe_dir/sepolicy.rule" 2>/dev/null && continue
            echo "$_fe_base"; return 0
        done
    done
    return 1
}
apply_sepolicy_compat() {
    case "${PRIMARY_ID:-}" in vector_zd|zygisk_vector) echo "sepolicy compat: skipped (primary=$PRIMARY_ID)"; echo "sepolicy=skipped_not_needed"; return 0 ;; esac
    _sp_base=$(find_execmem_module) || _sp_base=""
    [ -n "$_sp_base" ] || { echo "sepolicy compat: no enabled module needs system_server execmem"; echo "sepolicy=skipped_not_needed"; return 0; }
    echo "sepolicy compat: need execmem for $_sp_base"
    _sp_rule='allow system_server system_server process execmem'
    if [ -n "${ZLOADER_SEPOLICY_TOOL:-}" ]; then
        "$ZLOADER_SEPOLICY_TOOL" sepolicy patch "$_sp_rule" && echo "sepolicy compat: patched via ZLOADER_SEPOLICY_TOOL" || echo "! sepolicy compat: ZLOADER_SEPOLICY_TOOL failed"
        return 0
    fi
    if apply_single_rule "$_sp_rule"; then echo "sepolicy compat: patched"; else echo "! sepolicy compat: no ksud/apd/magiskpolicy"; fi
}

late_conflict_check() {
    _lc_seen=""; _lc_xp=0; _lc_ids=""
    for _lc_root in /data/adb/modules "$MODULES_DIR" "$MODULES_COMPAT_DIR"; do
        [ -n "$_lc_root" ] || continue; [ -d "$_lc_root" ] || continue
        for _lc_m in zygisksu rezygisk neo_zygisk nyazygisk zloader_probe; do
            _lc_d="$_lc_root/$_lc_m"
            if [ -d "$_lc_d" ] && [ ! -e "$_lc_d/disable" ]; then
                printf 'type=conflict\nmodules=%s\ntimestamp=%s\n' "$_lc_m" "$(date +%s)" > "$VARDIR/conflict.state" 2>/dev/null
                echo "CONFLICT_ABORT $_lc_m"; return 1
            fi
        done
        for _lc_x in vector_zd zygisk_vector zygisk_lsposed lsposed jingmatrix_lsposed; do
            _lc_d="$_lc_root/$_lc_x"
            [ -d "$_lc_d" ] && [ ! -e "$_lc_d/disable" ] && [ ! -e "$_lc_d/remove" ] || continue
            case " $_lc_seen " in *" $_lc_d "*) continue ;; esac
            _lc_seen="$_lc_seen $_lc_d "; _lc_xp=$((_lc_xp + 1))
            if [ -z "$_lc_ids" ]; then _lc_ids="$_lc_x"; else _lc_ids="$_lc_ids,$_lc_x"; fi
        done
    done
    if [ "$_lc_xp" -ge 2 ]; then
        printf 'type=xp_framework\nmodules=%s\ntimestamp=%s\n' "$_lc_ids" "$(date +%s)" > "$VARDIR/conflict.state" 2>/dev/null
        echo "CONFLICT_ABORT xp_framework:$_lc_ids"; return 1
    fi
    rm "$VARDIR/conflict.state" 2>/dev/null || :
    return 0
}

_zl_pkg_uid() {
    grep -m1 "^$1 " /data/system/packages.list 2>/dev/null | tr -s ' ' | cut -d' ' -f2 | tr -d '\r'
}
_zl_publish_uids() {
    _pu_lsp=$1; _pu_tmp="$_pu_lsp/.lsposed_uids.list.tmp"
    : > "$_pu_tmp" 2>/dev/null || return 1
    echo 1000 > "$_pu_tmp"
    if [ -f "$VARDIR/allow.list" ]; then
        if grep -qx '\*' "$VARDIR/allow.list" 2>/dev/null; then
            if [ -f /data/system/packages.list ]; then
                while read -r _pu_name _pu_uid _pu_rest; do [ -n "$_pu_uid" ] && echo "$_pu_uid" >> "$_pu_tmp"; done < /data/system/packages.list
            fi
        else
            while read -r _pu_line; do
                case "$_pu_line" in
                    ''|'#'*) continue ;;
                    uid:*) _pu_n=${_pu_line#uid:}; [ -n "$_pu_n" ] && echo "$_pu_n" >> "$_pu_tmp" ;;
                    *) _pu_u=$(_zl_pkg_uid "$_pu_line"); [ -n "$_pu_u" ] && echo "$_pu_u" >> "$_pu_tmp" ;;
                esac
            done < "$VARDIR/allow.list"
        fi
    fi
    sort -n -u "$_pu_tmp" > "$_pu_tmp.sorted" 2>/dev/null && mv -f "$_pu_tmp.sorted" "$_pu_tmp"
    chmod 0644 "$_pu_tmp" 2>/dev/null
    chcon u:object_r:system_file:s0 "$_pu_tmp" 2>/dev/null
    mv -f "$_pu_tmp" "$_pu_lsp/lsposed_uids.list" 2>/dev/null || return 1
    chmod 0644 "$_pu_lsp/lsposed_uids.list" 2>/dev/null
    chcon u:object_r:system_file:s0 "$_pu_lsp/lsposed_uids.list" 2>/dev/null
    if [ -d /debug_ramdisk/zloader-lsposed ] && [ /debug_ramdisk/zloader-lsposed != "$_pu_lsp" ]; then
        cp -f "$_pu_lsp/lsposed_uids.list" /debug_ramdisk/zloader-lsposed/lsposed_uids.list 2>/dev/null
        chmod 0644 /debug_ramdisk/zloader-lsposed/lsposed_uids.list 2>/dev/null
        chcon u:object_r:system_file:s0 /debug_ramdisk/zloader-lsposed/lsposed_uids.list 2>/dev/null
    fi
    return 0
}
publish_lsposed_uids() { _zl_publish_uids "$LSPDIR"; }
generate_standalone_lsposed_uids() { _zl_publish_uids "$1"; }

ensure_zn_modules() {
    mkdir -p "$LSPDIR/zn_modules" 2>/dev/null || return 1
    chmod 0755 "$LSPDIR/zn_modules" 2>/dev/null
    chcon u:object_r:system_file:s0 "$LSPDIR/zn_modules" 2>/dev/null
    return 0
}
ensure_thirdparty_modules() {
    _et_dir="$LSPDIR/modules"; mkdir -p "$_et_dir" "$VARDIR" 2>/dev/null || return 1
    _et_seen="$VARDIR/.late_module_ids"; : > "$_et_seen" 2>/dev/null
    _et32=0; [ -f /system/lib/libandroid_runtime.so ] && _et32=1
    for _et_root in "$MODULES_DIR" /data/adb/modules; do
        [ -d "$_et_root" ] || continue
        for _et_mod in "$_et_root"/*; do
            [ -d "$_et_mod" ] || continue
            _et_id=${_et_mod##*/}
            case "$_et_id" in zloader_core|vector_zd|zygisk_vector|zygisk_lsposed|lsposed|jingmatrix_lsposed|zygisksu|rezygisk|neo_zygisk|nyazygisk|zloader_probe) continue ;; esac
            [ -e "$_et_mod/disable" ] && continue; [ -e "$_et_mod/remove" ] && continue
            grep -qxF "$_et_id" "$_et_seen" 2>/dev/null && continue
            _et_src="$_et_mod/zygisk/arm64-v8a.so"
            [ -f "$_et_src" ] || continue
            cp -f "$_et_src" "$_et_dir/$_et_id.so" 2>/dev/null || continue
            chmod 0644 "$_et_dir/$_et_id.so" 2>/dev/null; echo "$_et_id" >> "$_et_seen"
            if [ "$_et32" = 1 ] && [ -f "$_et_mod/zygisk/armeabi-v7a.so" ]; then
                mkdir -p "$LSPDIR/modules32" 2>/dev/null
                cp -f "$_et_mod/zygisk/armeabi-v7a.so" "$LSPDIR/modules32/$_et_id.so" 2>/dev/null
                chmod 0644 "$LSPDIR/modules32/$_et_id.so" 2>/dev/null
            fi
        done
    done
    chmod 0755 "$_et_dir" 2>/dev/null; [ -d "$LSPDIR/modules32" ] && chmod 0755 "$LSPDIR/modules32" 2>/dev/null
    return 0
}
ensure_dynamic_execmem() {
    _de_primary=$(cat "$LSPDIR/primary_framework.id" 2>/dev/null)
    case "$_de_primary" in vector_zd|zygisk_vector) echo "late staging: sepolicy=skipped_not_needed"; return 0 ;; esac
    _de_base=$(find_execmem_module) || { echo "late staging: sepolicy=skipped_not_needed"; return 0; }
    echo "late staging: execmem needed for $_de_base"
    _de_rule='allow system_server system_server process execmem'
    if [ -n "${ZLOADER_SEPOLICY_TOOL:-}" ]; then "$ZLOADER_SEPOLICY_TOOL" sepolicy patch "$_de_rule" >/dev/null 2>&1 && return 0; fi
    apply_single_rule "$_de_rule" >/dev/null 2>&1 && return 0
    echo "late staging: execmem tool unavailable"; return 0
}
