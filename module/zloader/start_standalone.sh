#!/system/bin/sh
# beta9 独立启动入口：start | stop | status
# v0.3.1 起单守护：不再启动 zl_companion；PID 文件统一使用 standalone_ 前缀。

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
# v0.4.5 实测返修：persistent 档必须沿用常驻目录；只有临时档才回退模块内 var。
if [ "$RUNTIME_MODE" = "persistent" ]; then
    VARDIR=${VARDIR:-/data/adb/zloader-vector}
else
    VARDIR=${VARDIR:-$MODDIR/var}
fi
# v0.2.1：显式传入的 VECTOR_VARDIR 优先；临时 Root 且 /data/adb 不可写、
# 或走纯独立目录时，自动收敛到 $VARDIR/vector_zd，避免写 /data/adb 失败。
_ZD_VV_EXPLICIT=${VECTOR_VARDIR:+1}
VECTOR_VARDIR=${VECTOR_VARDIR:-/data/adb/vector_zd}
if [ -z "$_ZD_VV_EXPLICIT" ] && [ "$RUNTIME_MODE" = "temp_root" ]; then
    case "$VARDIR" in
        /data/adb/*) ;;
        *) VECTOR_VARDIR="$VARDIR/vector_zd" ;;
    esac
    if [ ! -w /data/adb ] 2>/dev/null; then
        VECTOR_VARDIR="$VARDIR/vector_zd"
    fi
fi
LOG="$VARDIR/standalone.log"
mkdir -p "$VARDIR" 2>/dev/null

log() {
    echo "$*"
    echo "$(date '+%m-%d %H:%M:%S') $*" >> "$LOG" 2>/dev/null
    return 0
}

# v0.4.5：安装期预制方案。用户手动 force_uprobe.flag / use_uprobe.flag
# 优先级高于 boot_plan.conf；缺失方案默认 tracepoint。
boot_plan_engine() {
    _bpe=tracepoint
    if [ -f "$VARDIR/boot_plan.conf" ]; then
        _bpv=$(grep -m1 '^RECOMMENDED_ENGINE=' "$VARDIR/boot_plan.conf" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
        case "$_bpv" in
            uprobe) _bpe=uprobe ;;
            tracepoint) _bpe=tracepoint ;;
        esac
    fi
    echo "$_bpe"
}

apply_boot_plan_engine() {
    _bpe=$(boot_plan_engine)
    unset ZLOADER_FORCE_UPROBE
    if [ ! -f "$VARDIR/force_uprobe.flag" ] && [ ! -f "$VARDIR/use_uprobe.flag" ] && [ "$_bpe" = "uprobe" ]; then
        export ZLOADER_FORCE_UPROBE=1
    fi
}

# 判活：pid 文件 -> uid 0 -> 进程状态非僵尸 -> cmdline / exe / comm 三段核验。
# zloader 可能在运行中清空 cmdline；仅靠 cmdline 会把存活误判成 DEAD，
# 因此 cmdline 为空时回退 /proc/<pid>/exe，再回退 comm。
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
    case "$_aexe" in
        *"$2"*) return 0 ;;
    esac
    _acomm=$(cat "/proc/$_ap/comm" 2>/dev/null)
    case "$_acomm" in
        *"$2"*) return 0 ;;
    esac
    return 1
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

# R6：五框架主载荷探测。优先级 vector_zd → zygisk_vector → zygisk_lsposed →
# lsposed → jingmatrix_lsposed；同时扫临时模块目录与 /data/adb/modules。
find_primary_framework() {
    for _pf_id in vector_zd zygisk_vector zygisk_lsposed lsposed jingmatrix_lsposed; do
        for _pf_root in "$MODULES_DIR" "$MODULES_COMPAT_DIR" /data/adb/modules; do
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

find_framework_32_payload() {
    for _f32 in "$1/zygisk/armeabi-v7a.so" "$1/lib/armeabi-v7a/libzygisk.so" "$1/extras/lsposed/liblspd32.so"; do
        if [ -f "$_f32" ]; then
            echo "$_f32"
            return 0
        fi
    done
    return 1
}

# 保留 v0.3.0 的 Vector 载荷兼容路径：zygisk/<abi>.so 优先，lib/<abi>/libzygisk.so 回退。
vector_payload_64() {
    VEC_DIR=$(find_vector_dir)
    for _cand in "$VEC_DIR/zygisk/arm64-v8a.so" "$VEC_DIR/lib/arm64-v8a/libzygisk.so"; do
        if [ -f "$_cand" ]; then
            echo "$_cand"
            return 0
        fi
    done
    return 1
}

vector_payload_32() {
    VEC_DIR=$(find_vector_dir)
    for _cand in "$VEC_DIR/zygisk/armeabi-v7a.so" "$VEC_DIR/lib/armeabi-v7a/libzygisk.so"; do
        if [ -f "$_cand" ]; then
            echo "$_cand"
            return 0
        fi
    done
    return 1
}

# 把 find_primary_framework 的返回值拆到全局变量，便于 cmd_start / hot_apply 共用。
detect_primary_framework() {
    _dpf=$(find_primary_framework) || _dpf=""
    PRIMARY_ID=""
    PRIMARY_DIR=""
    PRIMARY_PAYLOAD=""
    PRIMARY_PAYLOAD32=""
    [ -n "$_dpf" ] || return 1
    PRIMARY_ID=${_dpf%%|*}
    _dpf_rest=${_dpf#*|}
    PRIMARY_DIR=${_dpf_rest%%|*}
    PRIMARY_PAYLOAD=${_dpf_rest#*|}
    PRIMARY_PAYLOAD32=$(find_framework_32_payload "$PRIMARY_DIR")
    # Vector 系仍保留 zygisk/<abi>.so 优先、lib/<abi>/libzygisk.so 回退的旧探测口径。
    case "$PRIMARY_ID" in
        vector_zd|zygisk_vector)
            _vp64=$(vector_payload_64) || _vp64=""
            [ -n "$_vp64" ] && PRIMARY_PAYLOAD=$_vp64
            _vp32=$(vector_payload_32) || _vp32=""
            [ -n "$_vp32" ] && PRIMARY_PAYLOAD32=$_vp32
            ;;
    esac
    return 0
}

# 只写当前真实主框架的载荷与 id；无载荷时由 clear_primary_framework 清旧值。
sync_primary_framework() {
    _spf_lsp=$1
    [ -n "$PRIMARY_PAYLOAD" ] || return 1
    cp -f "$PRIMARY_PAYLOAD" "$_spf_lsp/liblsposed.so" 2>/dev/null || return 1
    chmod 0644 "$_spf_lsp/liblsposed.so" 2>/dev/null
    chcon u:object_r:system_file:s0 "$_spf_lsp/liblsposed.so" 2>/dev/null
    printf '%s\n' "$PRIMARY_ID" > "$_spf_lsp/primary_framework.id" 2>/dev/null || return 1
    chmod 0644 "$_spf_lsp/primary_framework.id" 2>/dev/null
    chcon u:object_r:system_file:s0 "$_spf_lsp/primary_framework.id" 2>/dev/null
    if [ -n "$PRIMARY_PAYLOAD32" ] && [ -f /system/lib/libandroid_runtime.so ]; then
        cp -f "$PRIMARY_PAYLOAD32" "$_spf_lsp/liblsposed32.so" 2>/dev/null
        chmod 0644 "$_spf_lsp/liblsposed32.so" 2>/dev/null
        chcon u:object_r:system_file:s0 "$_spf_lsp/liblsposed32.so" 2>/dev/null
    else
        rm -f "$_spf_lsp/liblsposed32.so" 2>/dev/null
    fi
    return 0
}

clear_primary_framework() {
    rm -f "$1/liblsposed.so" "$1/primary_framework.id" "$1/liblsposed32.so" 2>/dev/null
    return 0
}

primary_daemon() {
    case "$1" in
        vector_zd|zygisk_vector) echo vectord ;;
        *) echo lspd ;;
    esac
}

# 只按 0/1000 取框架守护 pid，拒绝普通 App。
framework_pid_from() {
    for _fp in $(pgrep -f "$1" 2>/dev/null); do
        _fu=$(stat -c %u "/proc/$_fp" 2>/dev/null)
        if [ "$_fu" = "0" ] || [ "$_fu" = "1000" ]; then
            echo "$_fp"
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
        apd)
            # v0.2.1：APatch 热策略工具
            for _p in /data/adb/apd /data/adb/ap/bin/apd /data/adb/ap/bin/apd.bin /system/bin/apd; do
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
                # R6：KSU/SukiSU 用 sepolicy patch；老版才回退 sepolicy live。
                "$2" sepolicy patch "$_awt_line" >/dev/null 2>&1 \
                    || "$2" sepolicy live "$_awt_line" >/dev/null 2>&1 \
                    || _awt_rc=1
            done < "$3"
            return $_awt_rc
            ;;
        apd)
            # APatch 不同版本 apd 子命令略有差异，按可用语法依次尝试。
            if "$2" policy apply -f "$3" >/dev/null 2>&1; then return 0; fi
            if "$2" policy apply "$3" >/dev/null 2>&1; then return 0; fi
            "$2" sepolicy live "$3" >/dev/null 2>&1
            ;;
        *) "$2" --live "$3" >/dev/null 2>&1 ;;
    esac
}

apply_single_rule() {
    _asr_rule=$1
    for _asr_kind in ksud apd magiskpolicy supolicy; do
        _asr_path=$(find_tool_path "$_asr_kind") || continue
        [ -n "$_asr_path" ] || continue
        case "$_asr_kind" in
            ksud)
                "$_asr_path" sepolicy patch "$_asr_rule" >/dev/null 2>&1 && return 0
                "$_asr_path" sepolicy live "$_asr_rule" >/dev/null 2>&1 && return 0
                ;;
            apd)
                "$_asr_path" sepolicy patch "$_asr_rule" >/dev/null 2>&1 && return 0
                "$_asr_path" policy patch "$_asr_rule" >/dev/null 2>&1 && return 0
                "$_asr_path" policy apply "$_asr_rule" >/dev/null 2>&1 && return 0
                "$_asr_path" sepolicy live "$_asr_rule" >/dev/null 2>&1 && return 0
                ;;
            *)
                "$_asr_path" --live "$_asr_rule" >/dev/null 2>&1 && return 0
                ;;
        esac
    done
    return 1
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

    # R6：主框架五选一，不再只找 vector_zd。
    detect_primary_framework >/dev/null 2>&1 || true
    _rules=""
    if has_policy "$MODDIR/sepolicy.rule"; then
        _rules="$_rules $MODDIR/sepolicy.rule"
    fi
    if [ -n "$PRIMARY_DIR" ] && has_policy "$PRIMARY_DIR/sepolicy.rule"; then
        _rules="$_rules $PRIMARY_DIR/sepolicy.rule"
    fi

    # R6：与 post-fs-data.sh apply_sepolicy_compat 对齐的按需 execmem。
    # 非 Vector 主框架 + 已启用 HMA-OSS/ZygoteLoader（自带规则无 execmem）时补一条。
    _need_execmem=0
    case "$PRIMARY_ID" in
        vector_zd|zygisk_vector) : ;;
        *)
            for _he_root in "$MODULES_DIR" "$MODULES_COMPAT_DIR" /data/adb/modules; do
                [ -n "$_he_root" ] || continue
                [ -d "$_he_root" ] || continue
                for _he_dir in "$_he_root"/*; do
                    [ -d "$_he_dir" ] || continue
                    [ -e "$_he_dir/disable" ] && continue
                    [ -e "$_he_dir/remove" ] && continue
                    [ -d "$_he_dir/zygisk" ] || continue
                    _he_base=$(basename "$_he_dir")
                    _he_lc=$(printf '%s' "$_he_base" | tr 'A-Z' 'a-z')
                    _he_match=0
                    case "$_he_lc" in *hma*) _he_match=1 ;; esac
                    if [ "$_he_match" = "0" ] && [ -f "$_he_dir/module.prop" ] \
                        && grep -Eqi 'ZygoteLoader|hma_oss|hide_my_applist' "$_he_dir/module.prop" 2>/dev/null; then
                        _he_match=1
                    fi
                    [ "$_he_match" = "1" ] || continue
                    if [ -f "$_he_dir/sepolicy.rule" ] && grep -q 'execmem' "$_he_dir/sepolicy.rule" 2>/dev/null; then
                        continue
                    fi
                    _need_execmem=1
                    log "- Live sepolicy: execmem needed for $_he_base"
                    break
                done
                [ "$_need_execmem" = "1" ] && break
            done
            ;;
    esac

    if [ -z "$_rules" ]; then
        if [ "$_need_execmem" != "1" ]; then
            log "- Live sepolicy: no non-empty rule to apply (zero-policy build)"
            return 0
        fi
    fi

    _static_ok=1
    if [ -n "$_rules" ]; then
        _done=0
        for _kind in ksud apd magiskpolicy supolicy; do
            _path=$(find_tool_path "$_kind") || continue
            [ -n "$_path" ] || continue
            _ok=1
            for _rule in $_rules; do
                apply_with_tool "$_kind" "$_path" "$_rule" || _ok=0
            done
            if [ "$_ok" = "1" ]; then
                log "- Live sepolicy applied via $_kind"
                _done=1
                break
            fi
        done
        if [ "$_done" = "0" ]; then
            log "WARN: live sepolicy tool unavailable under Enforcing"
            _static_ok=0
        fi
    fi

    _dynamic_ok=1
    if [ "$_need_execmem" = "1" ]; then
        if apply_single_rule 'allow system_server system_server process execmem'; then
            log "- Live sepolicy: dynamic execmem patch applied"
        else
            log "WARN: dynamic execmem patch failed under Enforcing"
            _dynamic_ok=0
        fi
    fi

    if [ "$_static_ok" = "1" ] && [ "$_dynamic_ok" = "1" ]; then
        : > "$VARDIR/standalone_sepolicy.applied"
        log "- Live sepolicy marked applied"
    fi
    return 0
}

# R6：独立模式镜像也要有 lsposed_uids.list，口径与 post-fs-data.sh 一致：
# 1000 首行；allow.list 含 * 时取 packages.list 全部 uid；否则收 uid: 行并按包名查 uid。
generate_standalone_lsposed_uids() {
    _gl_lsp=$1
    _gl_pkg=/data/system/packages.list
    _gl_tmp="$_gl_lsp/.lsposed_uids.list.tmp"
    echo 1000 > "$_gl_tmp" 2>/dev/null || return 1
    if [ -f "$VARDIR/allow.list" ]; then
        if grep -qx '\*' "$VARDIR/allow.list" 2>/dev/null; then
            if [ -f "$_gl_pkg" ]; then
                while read -r _gl_name _gl_uid _gl_rest; do
                    [ -n "$_gl_name" ] || continue
                    [ -n "$_gl_uid" ] || continue
                    echo "$_gl_uid" >> "$_gl_tmp"
                done < "$_gl_pkg"
            fi
        else
            while read -r _gl_line; do
                case "$_gl_line" in
                    uid:*) echo "${_gl_line#uid:}" >> "$_gl_tmp" ;;
                esac
            done < "$VARDIR/allow.list"
            while read -r _gl_line; do
                case "$_gl_line" in
                    ''|'#'*|uid:*|'*') continue ;;
                esac
                _gl_u=$(grep -m1 "^$_gl_line " "$_gl_pkg" 2>/dev/null | tr -s ' ' | cut -d' ' -f2 | tr -d '\r')
                [ -n "$_gl_u" ] && echo "$_gl_u" >> "$_gl_tmp"
            done < "$VARDIR/allow.list"
        fi
    fi
    sort -n -u "$_gl_tmp" > "$_gl_lsp/lsposed_uids.list" 2>/dev/null || return 1
    rm -f "$_gl_tmp" 2>/dev/null
    chmod 0644 "$_gl_lsp/lsposed_uids.list" 2>/dev/null
    chcon u:object_r:system_file:s0 "$_gl_lsp/lsposed_uids.list" 2>/dev/null
    return 0
}

# 与 reload_zloader.sh 的 late_conflict_check 对齐：临时 Root 也绝不双注入。
# 同时扫描 /data/adb/modules 与临时模块目录，避免只查一处漏掉第二套框架。
late_conflict_check() {
    _lc_seen=""
    _lc_xp=0
    _lc_ids=""
    for _lc_root in /data/adb/modules "$MODULES_DIR" "$MODULES_COMPAT_DIR"; do
        [ -n "$_lc_root" ] || continue
        [ -d "$_lc_root" ] || continue
        for _lc_m in zygisksu rezygisk neo_zygisk nyazygisk zloader_probe; do
            _lc_d="$_lc_root/$_lc_m"
            if [ -d "$_lc_d" ] && [ ! -e "$_lc_d/disable" ]; then
                printf 'type=conflict\nmodules=%s\ntimestamp=%s\n' "$_lc_m" "$(date +%s)" > "$VARDIR/conflict.state" 2>/dev/null
                log "! CONFLICT_ABORT $_lc_m"
                return 1
            fi
        done
        for _lc_x in vector_zd zygisk_vector zygisk_lsposed lsposed jingmatrix_lsposed; do
            _lc_d="$_lc_root/$_lc_x"
            [ -d "$_lc_d" ] || continue
            [ -e "$_lc_d/disable" ] && continue
            [ -e "$_lc_d/remove" ] && continue
            case " $_lc_seen " in
                *" $_lc_d "*) continue ;;
            esac
            _lc_seen="$_lc_seen $_lc_d "
            _lc_xp=$((_lc_xp + 1))
            if [ -z "$_lc_ids" ]; then _lc_ids="$_lc_x"; else _lc_ids="$_lc_ids,$_lc_x"; fi
        done
    done
    if [ "${_lc_xp:-0}" -ge 2 ]; then
        printf 'type=xp_framework\nmodules=%s\ntimestamp=%s\n' "$_lc_ids" "$(date +%s)" > "$VARDIR/conflict.state" 2>/dev/null
        log "! CONFLICT_ABORT xp_framework:$_lc_ids"
        return 1
    fi
    rm -f "$VARDIR/conflict.state" 2>/dev/null
    return 0
}

# 从 WebUI / Termux / MT 终端拉起时，先把自身迁回根 cgroup，避免被
# Android 15/16 cgroup v2 Freezer 整组冻结。节点逐个判存在再写。
migrate_root_cgroup() {
    for _cg in /sys/fs/cgroup/cgroup.procs /dev/cpuset/cgroup.procs /dev/stune/cgroup.procs /sys/fs/cgroup/freezer/cgroup.procs; do
        [ -f "$_cg" ] && echo $$ > "$_cg" 2>/dev/null
    done
}

prepare_standalone_mirror() {
    MIRROR_DIR=/dev/zloader-lsposed
    mkdir -p "$MIRROR_DIR/modules" "$MIRROR_DIR/modules32" 2>/dev/null || MIRROR_DIR=/debug_ramdisk/zloader-lsposed
    if ! mkdir -p "$MIRROR_DIR/modules" "$MIRROR_DIR/modules32" 2>/dev/null; then
        MIRROR_DIR="$VARDIR/mirror"
        mkdir -p "$MIRROR_DIR/modules" "$MIRROR_DIR/modules32" 2>/dev/null || return 0
        log "WARN: tmpfs mirror unavailable, fallback $MIRROR_DIR"
    fi
    _lsp=$MIRROR_DIR

    # 1) loader / 32 位 loader：每次都覆盖，避免旧版残留。
    if [ -f "$MODDIR/lib/liblsposed_loader.so" ]; then
        cp -f "$MODDIR/lib/liblsposed_loader.so" "$_lsp/liblsposed_loader.so" 2>/dev/null
        chmod 0644 "$_lsp/liblsposed_loader.so" 2>/dev/null
        chcon u:object_r:system_file:s0 "$_lsp/liblsposed_loader.so" 2>/dev/null
    fi
    if [ -f "$MODDIR/lib/liblsposed_loader32.so" ]; then
        cp -f "$MODDIR/lib/liblsposed_loader32.so" "$_lsp/liblsposed_loader32.so" 2>/dev/null
        chmod 0644 "$_lsp/liblsposed_loader32.so" 2>/dev/null
        chcon u:object_r:system_file:s0 "$_lsp/liblsposed_loader32.so" 2>/dev/null
    fi

    # 2) 五框架主载荷：按优先级探测，部署真实主载荷并写 primary_framework.id。
    #    无 XP 框架时清掉旧 liblsposed.so / primary_framework.id，以独立模式运行。
    if detect_primary_framework; then
        if sync_primary_framework "$_lsp"; then
            log "- liblsposed.so deployed from $PRIMARY_PAYLOAD (id=$PRIMARY_ID)"
        else
            log "! $_lsp/liblsposed.so deploy failed (id=$PRIMARY_ID)"
        fi
        if [ -f "$_lsp/liblsposed32.so" ]; then
            log "- liblsposed32.so deployed from $PRIMARY_PAYLOAD32 (id=$PRIMARY_ID)"
        else
            log "- 32-bit payload not found for $PRIMARY_ID (64-bit only module or no 32-bit runtime)"
        fi
    else
        clear_primary_framework "$_lsp"
        log "- standalone mode: no XP framework payload; cleared old liblsposed.so / primary_framework.id"
    fi

    # 2.5) ZN 清单目录：独立模式也要初始化，避免模块扫描与 WebUI 读到空路径。
    mkdir -p "$_lsp/zn_modules" 2>/dev/null
    chmod 0755 "$_lsp/zn_modules" 2>/dev/null
    chcon u:object_r:system_file:s0 "$_lsp/zn_modules" 2>/dev/null
    log "- zn_modules initialized: $_lsp/zn_modules"

    # 2.6) lsposed_uids.list：口径与 post-fs-data.sh 一致，先播种一次。
    if generate_standalone_lsposed_uids "$_lsp"; then
        log "- lsposed_uids.list generated: $_lsp/lsposed_uids.list"
    else
        log "! lsposed_uids.list generation failed: $_lsp/lsposed_uids.list"
    fi

    # 3) 第三方 Zygisk 模块镜像 + enabled_modules.list。
    #    只收 arm64-v8a.so；有 32 位 runtime 时同步 armeabi-v7a.so。
    _ids="$VARDIR/.standalone_module_ids"
    : > "$_ids" 2>/dev/null
    _n64=0
    _n32=0
    for _root in "$MODULES_DIR" "$MODULES_COMPAT_DIR"; do
        [ -n "$_root" ] || continue
        [ -d "$_root" ] || continue
        for _mod in "$_root"/*; do
            [ -d "$_mod" ] || continue
            _mid=${_mod##*/}
            case "$_mid" in
                *[!A-Za-z0-9._-]*|*..*) continue ;;
            esac
            case "$_mid" in
                vector_zd|zloader_core|zygisk_vector|zygisk_lsposed|lsposed|jingmatrix_lsposed|rezygisk|zygisksu|zloader_probe) continue ;;
            esac
            [ -e "$_mod/disable" ] && continue
            [ -e "$_mod/remove" ] && continue
            if grep -qxF "$_mid" "$_ids" 2>/dev/null; then continue; fi
            _so64="$_mod/zygisk/arm64-v8a.so"
            if [ -f "$_so64" ]; then
                if cp -f "$_so64" "$_lsp/modules/$_mid.so" 2>/dev/null; then
                    chmod 0644 "$_lsp/modules/$_mid.so" 2>/dev/null
                    _n64=$((_n64 + 1))
                    echo "$_mid" >> "$_ids"
                fi
            fi
            if [ -f /system/lib/libandroid_runtime.so ]; then
                _so32="$_mod/zygisk/armeabi-v7a.so"
                if [ -f "$_so32" ]; then
                    if cp -f "$_so32" "$_lsp/modules32/$_mid.so" 2>/dev/null; then
                        chmod 0644 "$_lsp/modules32/$_mid.so" 2>/dev/null
                        _n32=$((_n32 + 1))
                        grep -qxF "$_mid" "$_ids" 2>/dev/null || echo "$_mid" >> "$_ids"
                    fi
                fi
            fi
        done
    done
    log "- zygisk modules deployed: 64=$_n64 32=$_n32"

    _wl="$VARDIR/enabled_modules.list"
    # v0.3.1：只在文件完全不存在时播种；用户主动清空成 0 字节的空文件必须保留。
    if [ ! -f "$_wl" ]; then
        cp -f "$_ids" "$_wl" 2>/dev/null || : > "$_wl"
        chmod 0644 "$_wl" 2>/dev/null
        log "- enabled_modules.list seeded from standalone scan"
    fi
    if [ -f "$_wl" ]; then
        cp -f "$_wl" "$_lsp/enabled_modules.list" 2>/dev/null
        chmod 0644 "$_lsp/enabled_modules.list" 2>/dev/null
        chcon u:object_r:system_file:s0 "$_lsp/enabled_modules.list" 2>/dev/null
    else
        rm -f "$_lsp/enabled_modules.list" 2>/dev/null
    fi

    # 4) 独立作用域镜像：持久化真源是 VARDIR/scopes，只向 tmpfs 单向复制。
    #    模块目录 config/scopes 不再作为真源，绝不清空 VARDIR/scopes。
    SCOPE_SRC="$VARDIR/scopes"
    SCOPE_DST="$MIRROR_DIR/scopes"
    mkdir -p "$SCOPE_SRC" "$SCOPE_DST" 2>/dev/null
    if [ -d "$SCOPE_SRC" ]; then
        rm -rf "$SCOPE_DST" 2>/dev/null
        mkdir -p "$SCOPE_DST" 2>/dev/null
        chmod 0755 "$SCOPE_DST" 2>/dev/null
        for _sf in "$SCOPE_SRC"/*.list; do
            [ -f "$_sf" ] || continue
            _base=${_sf##*/}
            case "$_base" in */*|*..*) continue ;; esac
            if cp -f "$_sf" "$SCOPE_DST/$_base" 2>/dev/null; then
                chmod 0644 "$SCOPE_DST/$_base" 2>/dev/null
            else
                log "! scope 镜像失败: $_base"
            fi
        done
        chcon -R u:object_r:system_file:s0 "$SCOPE_DST" 2>/dev/null
        log "- scope mirror synced: $SCOPE_DST (source=$SCOPE_SRC)"
    fi

    # 5) 目录权限与 SELinux 标签：system_server / 普通应用要能遍历并加载。
    chmod 0755 "$MIRROR_DIR" 2>/dev/null
    chmod 0755 "$MIRROR_DIR/modules" "$MIRROR_DIR/modules32" 2>/dev/null
    chcon -R u:object_r:system_file:s0 "$MIRROR_DIR" 2>/dev/null
    return 0
}

# 启动 zloader 前运行一次 zl_scope_sync，保证运行时 allow.list 就绪。
run_standalone_scope_sync() {
    if [ ! -x "$MODDIR/bin/zl_scope_sync" ]; then
        log "! zl_scope_sync missing: $MODDIR/bin/zl_scope_sync"
        return 1
    fi
    _sync_out=$(ZLOADER_VARDIR="$VARDIR" "$MODDIR/bin/zl_scope_sync" 2>&1)
    _sync_rc=$?
    [ -f "$VARDIR/allow.list" ] || : > "$VARDIR/allow.list"
    chmod 0644 "$VARDIR/allow.list" 2>/dev/null
    if [ "$_sync_rc" = "0" ]; then
        log "- zl_scope_sync ok: $(printf '%s' "$_sync_out" | tail -n 1)"
    else
        log "! zl_scope_sync failed rc=$_sync_rc: $(printf '%s' "$_sync_out" | tail -n 1)"
    fi
    return 0
}

cmd_start() {
    mkdir -p "$VARDIR" 2>/dev/null
    : > "$VARDIR/standalone.active"

    # v0.2.1：清理 Termux / MT 终端继承的危险环境变量，重置安全 PATH，
    # 避免外部 LD_LIBRARY_PATH / LD_PRELOAD 把守护进程带崩。
    unset LD_LIBRARY_PATH LD_PRELOAD
    PATH=/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/sbin
    export PATH
    # v0.2.1：ZLOADER_VARDIR 必须透传给 zloader / zl_companion，
    # 否则独立目录模式下二者仍会退回 /data/adb。
    export ZLOADER_VARDIR="$VARDIR"
    # v0.4.5：临时 Root / 独立目录的模块根必须同步透传，companion 的
    # modules_roots() 才能收敛到 $MODULES_DIR。
    export ZLOADER_MODULES_DIR="$MODULES_DIR"
    apply_boot_plan_engine

    # 1) 冲突检测：发现第二套 Zygisk / XP 框架直接中止，绝不双注入。
    if ! late_conflict_check; then
        log "! standalone start aborted by conflict"
        return 1
    fi

    # 2) 迁回根 cgroup，避免被 Android 15/16 Freezer 整组冻结。
    migrate_root_cgroup

    # 3) 部署镜像目录、scopes/*.list 与 zl_scope_sync。
    prepare_standalone_mirror
    hot_apply_sepolicy
    run_standalone_scope_sync
    if [ -n "${MIRROR_DIR:-}" ]; then
        generate_standalone_lsposed_uids "$MIRROR_DIR" 2>/dev/null \
            && log "- lsposed_uids.list refreshed after scope sync: $MIRROR_DIR/lsposed_uids.list"
    fi

    # 4) v0.3.1 单守护：不再单独拉起 zl_companion，也不跨进程轮询 broker。
    #    broker / module dir / fork worker 由 zloader 自身启动；这里只清理升级遗留。
    for _op in $(root_pid_from '[z]l_companion'); do
        kill -9 "$_op" 2>/dev/null
    done
    rm -f "$VARDIR/standalone_companion.pid" "$VARDIR/companion.pid" 2>/dev/null
    rm -f "$VARDIR/companion.out" "$VARDIR/companion.log" 2>/dev/null
    rm -f "$VARDIR/companion_broker.sock" 2>/dev/null
    rm -f /dev/zloader-lsposed/companion.sock /debug_ramdisk/zloader-lsposed/companion.sock 2>/dev/null

    # 5) 五框架统一拉起：探测到任一主框架就拉其 service.sh，等 vectord 或 lspd 存活。
    VEC_DIR=$(find_vector_dir)
    if detect_primary_framework; then
        _daemon=$(primary_daemon "$PRIMARY_ID")
        export VECTOR_VARDIR
        case "$PRIMARY_ID" in
            vector_zd|zygisk_vector)
                mkdir -p "$VECTOR_VARDIR" 2>/dev/null
                : > "$VECTOR_VARDIR/late_inject"
                ;;
        esac
        (cd "$PRIMARY_DIR" && sh "$PRIMARY_DIR/service.sh") </dev/null >>"$VARDIR/framework_service.out" 2>&1 &
        _sp=$!
        echo "$_sp" > "$VARDIR/standalone_vectorsup.pid"
        _i=0
        _dp=""
        while [ "$_i" -lt 20 ]; do
            _dp=$(framework_pid_from "^$_daemon")
            [ -n "$_dp" ] && break
            "$SLEEP" 0.2
            _i=$((_i + 1))
        done
        if [ -n "$_dp" ]; then
            case "$PRIMARY_ID" in
                vector_zd|zygisk_vector)
                    echo "$_dp" > "$VARDIR/standalone_vectord.pid"
                    ;;
                *)
                    echo "$_dp" > "$VARDIR/standalone_${_daemon}.pid"
                    ;;
            esac
            log "- $_daemon alive pid=$_dp (primary=$PRIMARY_ID)"
        else
            log "! $_daemon not alive after 4s (primary=$PRIMARY_ID)"
        fi
    else
        log "- no XP framework; standalone mode: framework daemon skipped"
    fi

    # 6) 最后启动 zloader：此时主框架守护 / broker 均已就绪。
    if alive_pid "$VARDIR/standalone_zloader.pid" "bin/zloader"; then
        log "- zloader already running"
    elif [ -x "$MODDIR/bin/zloader" ]; then
        set --
        [ -f "$_lsp/liblsposed_loader.so" ] && set -- "$@" "$_lsp/liblsposed_loader.so"
        if [ "$RUNTIME_MODE" != persistent ]; then
            set -- "$@" --late-inject-ss
        fi
        export ZLOADER_VARDIR="$VARDIR"
        export ZLOADER_MODULES_DIR="$MODULES_DIR"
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

    log "- standalone start done (mode=$RUNTIME_MODE, trigger=$ZLOADER_MODE_TRIGGER)"
}

cmd_stop() {
    for _e in vectord lspd vectorsup zloader; do
        _pf="$VARDIR/standalone_$_e.pid"
        [ -f "$_pf" ] || continue
        case "$_e" in
            zloader)   _pat='bin/zloader' ;;
            vectord)   _pat='vectord' ;;
            lspd)      _pat='lspd' ;;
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

persistent_worker_count() {
    _pwc=$(pgrep -f 'companion-worker-daemon' 2>/dev/null | wc -l)
    case "$_pwc" in ''|*[!0-9]*) _pwc=0 ;; esac
    echo "$_pwc"
}

scope_count() {
    _sc=0
    _has_sc=0
    if [ -f "$VARDIR/runtime_state" ]; then
        _scv=$(grep -m1 '^scope_count=' "$VARDIR/runtime_state" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
        case "$_scv" in
            ''|*[!0-9]*) ;;
            *) _sc=$_scv; _has_sc=1 ;;
        esac
    fi
    if [ "$_has_sc" = "0" ] && [ -d "$VARDIR/scopes" ]; then
        for _sf in "$VARDIR/scopes"/*.list; do
            [ -f "$_sf" ] || continue
            _n=$(wc -l < "$_sf" 2>/dev/null)
            case "$_n" in ''|*[!0-9]*) _n=0 ;; esac
            _sc=$((_sc + _n))
        done
    fi
    echo "$_sc"
}

crash_count() {
    _cc=0
    if [ -f "$VARDIR/runtime_state" ]; then
        _ccv=$(grep -m1 '^crash_count=' "$VARDIR/runtime_state" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
        case "$_ccv" in ''|*[!0-9]*) ;; *) _cc=$_ccv ;; esac
    fi
    echo "$_cc"
}

cmd_status() {
    echo "RUNTIME_MODE: $RUNTIME_MODE"
    echo "TRIGGER: $ZLOADER_MODE_TRIGGER"

    # v0.2.1 审计尾项：显示 zloader 实际落盘的引擎档位与回退原因
    _engine=unknown
    [ -f "$VARDIR/trigger_mode" ] && _engine=$(cat "$VARDIR/trigger_mode" 2>/dev/null)
    [ -n "$_engine" ] || _engine=tracepoint
    echo "ENGINE_MODE: $_engine"
    if [ -f "$VARDIR/fallback_reason" ]; then
        echo "FALLBACK_REASON: $(cat "$VARDIR/fallback_reason" 2>/dev/null)"
    fi
    echo "RECOMMENDED_ENGINE: $(boot_plan_engine)"
    echo "PERSISTENT_WORKERS: $(persistent_worker_count)"
    echo "SCOPE_COUNT: $(scope_count)"
    echo "CRASH_COUNT: $(crash_count)"

    if [ -f /dev/zloader-lsposed/use_system_linker.flag ] \
        || [ -f "$VARDIR/mirror/use_system_linker.flag" ] \
        || [ -f /debug_ramdisk/zloader-lsposed/use_system_linker.flag ] \
        || [ "$ZLOADER_USE_SYSTEM_LINKER" = "1" ]; then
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

cmd_restart() {
    cmd_stop
    "$SLEEP" 1
    cmd_start
}

cmd_doctor() {
    echo "===== ZLoader-Vega doctor ====="
    _uid=$(id -u 2>/dev/null)
    echo "UID: ${_uid:-unknown} (root=0)"
    _kv=$(uname -r 2>/dev/null)
    _kmaj=${_kv%%.*}
    _kmin=0
    case "$_kv" in
        *.*) _kr=${_kv#*.}; _kmin=${_kr%%.*} ;;
    esac
    case "$_kmaj" in ''|*[!0-9]*) _kmaj=0 ;; esac
    case "$_kmin" in ''|*[!0-9]*) _kmin=0 ;; esac
    if [ "$_kmaj" -lt 5 ] || { [ "$_kmaj" -eq 5 ] && [ "$_kmin" -lt 8 ]; }; then
        echo "KERNEL: ${_kv:-unknown} (baseline=FAIL, need Linux 5.8+)"
    else
        echo "KERNEL: ${_kv:-unknown} (baseline=PASS)"
    fi
    echo "SELINUX: $(getenforce 2>/dev/null || echo unknown)"
    if [ -e /sys/kernel/btf/vmlinux ]; then echo "BTF: present"; else echo "BTF: absent"; fi
    if [ -d /sys/fs/bpf ]; then echo "BPF_FS: present"; else echo "BPF_FS: absent"; fi
    _tf=
    for _d in /sys/kernel/tracing /sys/kernel/debug/tracing; do
        [ -d "$_d/events" ] && { _tf=$_d; break; }
    done
    if [ -n "$_tf" ]; then echo "TRACEFS: $_tf"; else echo "TRACEFS: absent"; fi
    echo "RUNTIME_MODE: $RUNTIME_MODE"
    echo "VARDIR: $VARDIR"
    if [ -w "$VARDIR" ]; then echo "VARDIR_WRITABLE: yes"; else echo "VARDIR_WRITABLE: no"; fi
    _mc=0
    for _m in "$MODULES_DIR"/*; do
        [ -d "$_m" ] && _mc=$((_mc + 1))
    done
    echo "MODULES_DIR: $MODULES_DIR (modules=$_mc)"
    if [ -f "$VARDIR/boot_plan.conf" ]; then
        echo "BOOT_PLAN: present (recommended=$(boot_plan_engine))"
    else
        echo "BOOT_PLAN: absent (default tracepoint)"
    fi
    _zp=$(root_pid_from '[b]in/zloader')
    if [ -n "$_zp" ]; then echo "ZLOADER: ALIVE pid=$_zp"; else echo "ZLOADER: DEAD"; fi
    echo "PERSISTENT_WORKERS: $(persistent_worker_count)"
    if [ -S "$VARDIR/companion_broker.sock" ]; then
        echo "BROKER_SOCKET: present"
    else
        echo "BROKER_SOCKET: absent"
    fi
    if [ -f "$VARDIR/runtime_state" ]; then
        echo "RUNTIME_STATE:"
        grep -E '^(version|mode|loader_mode|btf|scope_count|crash_count|batch_map_update)=' "$VARDIR/runtime_state" 2>/dev/null
    else
        echo "RUNTIME_STATE: absent"
    fi
}

case "$1" in
    start)   cmd_start ;;
    stop)    cmd_stop ;;
    restart) cmd_restart ;;
    status)  cmd_status ;;
    doctor)  cmd_doctor ;;
    *)
        echo "usage: $0 {start|stop|restart|status|doctor}"
        exit 2
        ;;
esac
exit 0
