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
                "$2" sepolicy live "$_awt_line" >/dev/null 2>&1 || _awt_rc=1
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
    for _kind in ksud apd magiskpolicy supolicy; do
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

    # 2) Vector-ZD 主载荷：zygisk/<abi>.so 优先，lib/<abi>/libzygisk.so 回退。
    VEC_DIR=$(find_vector_dir)
    _p64=""
    if [ -n "$VEC_DIR" ]; then
        for _cand in "$VEC_DIR/zygisk/arm64-v8a.so" "$VEC_DIR/lib/arm64-v8a/libzygisk.so" "$VEC_DIR/extras/lsposed/liblspd.so"; do
            if [ -f "$_cand" ]; then _p64="$_cand"; break; fi
        done
    fi
    if [ -n "$_p64" ]; then
        cp -f "$_p64" "$_lsp/liblsposed.so" 2>/dev/null
        chmod 0644 "$_lsp/liblsposed.so" 2>/dev/null
        chcon u:object_r:system_file:s0 "$_lsp/liblsposed.so" 2>/dev/null
        log "- liblsposed.so deployed from $_p64"
    else
        log "! Vector-ZD 64 位载荷未找到（zygisk/arm64-v8a.so 与 lib/arm64-v8a/libzygisk.so 均缺失）"
    fi

    if [ -f /system/lib/libandroid_runtime.so ]; then
        _p32=""
        if [ -n "$VEC_DIR" ]; then
            for _cand in "$VEC_DIR/zygisk/armeabi-v7a.so" "$VEC_DIR/lib/armeabi-v7a/libzygisk.so"; do
                if [ -f "$_cand" ]; then _p32="$_cand"; break; fi
            done
        fi
        if [ -n "$_p32" ]; then
            cp -f "$_p32" "$_lsp/liblsposed32.so" 2>/dev/null
            chmod 0644 "$_lsp/liblsposed32.so" 2>/dev/null
            chcon u:object_r:system_file:s0 "$_lsp/liblsposed32.so" 2>/dev/null
            log "- liblsposed32.so deployed from $_p32"
        else
            log "- 32-bit payload not found (64-bit only module)"
        fi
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
                vector_zd|zloader_core|zygisk_vector|zygisk_lsposed|rezygisk|zygisksu|zloader_probe) continue ;;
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
    if [ ! -s "$_wl" ]; then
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

    # 4) 独立作用域镜像：先清运行时目录，避免旧模块 scope 残留。
    SCOPE_SRC="$MODDIR/config/scopes"
    SCOPE_DST="$VARDIR/scopes"
    mkdir -p "$SCOPE_SRC" "$SCOPE_DST" 2>/dev/null
    if [ -d "$SCOPE_SRC" ]; then
        rm -rf "$SCOPE_DST" 2>/dev/null
        mkdir -p "$SCOPE_DST" 2>/dev/null
        chmod 0755 "$SCOPE_SRC" "$SCOPE_DST" 2>/dev/null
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
        log "- scope mirror synced: $SCOPE_DST"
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

    # 4) companion 先行，最多 5 秒（25 * 0.2s）等 broker 或 legacy socket 出现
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

    _lsp=${MIRROR_DIR:-/dev/zloader-lsposed}
    _i=0
    while [ ! -S "$VARDIR/companion_broker.sock" ] && [ ! -S /data/adb/zloader-vector/companion_broker.sock ] && [ ! -S /dev/zloader-lsposed/companion.sock ] && [ ! -S "$_lsp/companion.sock" ] && [ "$_i" -lt 25 ]; do
        "$SLEEP" 0.2
        _i=$((_i + 1))
    done
    if [ -S "$VARDIR/companion_broker.sock" ] || [ -S /data/adb/zloader-vector/companion_broker.sock ] || [ -S /dev/zloader-lsposed/companion.sock ] || [ -S "$_lsp/companion.sock" ]; then
        log "- companion broker ready"
    else
        log "! companion broker not ready after 5s"
    fi

    # 5) 先拉起 Vector-ZD，等 vectord / lspd（uid 0）存活，最多 4 秒。
    VEC_DIR=$(find_vector_dir)
    if [ -n "$VEC_DIR" ]; then
        export VECTOR_VARDIR
        mkdir -p "$VECTOR_VARDIR" 2>/dev/null
        : > "$VECTOR_VARDIR/late_inject"
        (cd "$VEC_DIR" && sh "$VEC_DIR/service.sh") </dev/null >>"$VARDIR/vector_service.out" 2>&1 &
        _sp=$!
        echo "$_sp" > "$VARDIR/standalone_vectorsup.pid"
        _i=0
        _vp=""
        _lp=""
        while [ "$_i" -lt 20 ]; do
            _vp=$(root_pid_from '^vectord')
            _lp=$(root_pid_from '^lspd')
            if [ -n "$_vp" ] || [ -n "$_lp" ]; then break; fi
            "$SLEEP" 0.2
            _i=$((_i + 1))
        done
        [ -n "$_vp" ] && echo "$_vp" > "$VARDIR/standalone_vectord.pid"
        if [ -n "$_vp" ]; then
            log "- vectord alive pid=$_vp"
        elif [ -n "$_lp" ]; then
            log "- lspd alive pid=$_lp (vectord not found)"
        else
            log "! vectord/lspd not alive after 4s"
        fi
    else
        log "- vector_zd not found; late-inject skipped"
    fi

    # 6) 最后启动 zloader：此时 Vector-ZD / broker 均已就绪。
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

    # v0.2.1 审计尾项：显示 zloader 实际落盘的引擎档位与回退原因
    _engine=unknown
    [ -f "$VARDIR/trigger_mode" ] && _engine=$(cat "$VARDIR/trigger_mode" 2>/dev/null)
    [ -n "$_engine" ] || _engine=tracepoint
    echo "ENGINE_MODE: $_engine"
    if [ -f "$VARDIR/fallback_reason" ]; then
        echo "FALLBACK_REASON: $(cat "$VARDIR/fallback_reason" 2>/dev/null)"
    fi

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
