#!/system/bin/sh
# WebUI / 开机一键热重载 ZLoader-Vega（带互斥锁防双实例 + 迁回根 cgroup 免疫墓碑冻结）
VARDIR=${ZLOADER_VARDIR:-/data/adb/zloader-vector}
MODULES_DIR=${ZLOADER_MODULES_DIR:-/data/adb/modules}
_md=${0%/*}
[ "$_md" = "$0" ] && _md=.
MODDIR=$(cd "$_md/.." 2>/dev/null && pwd)
[ -n "$MODDIR" ] || MODDIR=/data/adb/modules/zloader_core
LSPDIR=/dev/zloader-lsposed
[ -f "$LSPDIR/liblsposed_loader.so" ] || LSPDIR=/debug_ramdisk/zloader-lsposed

SOFT=0
[ "$1" = "--soft" ] && SOFT=1
LATE_MODE=0
[ "${ZLB_LATE_LOAD:-0}" = "1" ] && LATE_MODE=1

if [ -e "$MODDIR/disable" ]; then
    echo "DISABLED"
    exit 0
fi

# 关键：从 WebUI (SukiSU App cgroup) 启动时，先将自身迁回根 cgroup，
# 防止切回桌面后被 ColorOS Hans / Android 15 cgroup v2 Freezer 整组冻结。
# 每个节点先判存在再写：部分内核没有 /dev/stune 或 /dev/cpuset，无条件重定向
# 会让 sh 反复打印 "can't create ...: No such file or directory" 刷屏日志。
[ -f /sys/fs/cgroup/cgroup.procs ] && echo $$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null
[ -f /dev/cpuset/cgroup.procs ] && echo $$ > /dev/cpuset/cgroup.procs 2>/dev/null
[ -f /dev/stune/cgroup.procs ] && echo $$ > /dev/stune/cgroup.procs 2>/dev/null
[ -f /sys/fs/cgroup/freezer/cgroup.procs ] && echo $$ > /sys/fs/cgroup/freezer/cgroup.procs 2>/dev/null

# v0.1-beta6 P2-D：pgrep 只认属主为 root 的进程。App 一条 `exec -a ...` 就能伪造
# argv[0]，让 pgrep 命中；本脚本用它挑"要杀/要回写"的 pid，认错就是误杀或假活。
root_pids() {
    for _rp in $(pgrep -f "$1" 2>/dev/null); do
        [ "$(stat -c %u "/proc/$_rp" 2>/dev/null)" = "0" ] && echo "$_rp"
    done
}

# v0.2.0 修复：zloader 启动后会清空 /proc/<pid>/cmdline，`pgrep -f bin/zloader`
# 既匹配不到旧实例（杀不掉），也会把存活误报成 NOT_RUNNING（WebUI 反复拉起双实例）。
# 存活与杀进程一律优先 pidfile：要求 /proc/<pid> 存在且属主 root。
zloader_pid() {
    _p=$(cat "$VARDIR/zloader.pid" 2>/dev/null)
    case "$_p" in ''|*[!0-9]*) return 1 ;; esac
    [ -d "/proc/$_p" ] || return 1
    [ "$(stat -c %u "/proc/$_p" 2>/dev/null)" = "0" ] || return 1
    echo "$_p"
}

# ---- v0.2.8 late-load staging 幂等重建 -------------------------------------
# 只补缺失文件，绝不 rm -rf 整个 staging，避免把已有 modules/ 与缓存清空。
staging_ready() {
    [ -f "$LSPDIR/liblsposed_loader.so" ]
}

find_payload() {
    for _cand in \
        /data/adb/modules/vector_zd/zygisk/arm64-v8a.so \
        /data/adb/modules/zygisk_vector/zygisk/arm64-v8a.so \
        /data/adb/modules/zygisk_vector/extras/lsposed/liblspd.so \
        /data/adb/modules/zygisk_lsposed/zygisk/arm64-v8a.so \
        /data/adb/modules/zygisk_lsposed/extras/lsposed/liblspd.so \
        /data/adb/modules/lsposed/zygisk/arm64-v8a.so \
        /data/adb/modules/lsposed/extras/lsposed/liblspd.so \
        /data/adb/modules/jingmatrix_lsposed/zygisk/arm64-v8a.so \
        /data/adb/modules/jingmatrix_lsposed/extras/lsposed/liblspd.so; do
        _root=${_cand%/zygisk/*}
        _root=${_root%/extras/*}
        if [ -f "$_cand" ] && [ ! -e "$_root/disable" ] && [ ! -e "$_root/remove" ]; then
            echo "$_cand"
            return 0
        fi
    done
    if [ "$MODULES_DIR" != "/data/adb/modules" ]; then
        for _cand in \
            "$MODULES_DIR/vector_zd/zygisk/arm64-v8a.so" \
            "$MODULES_DIR/zygisk_vector/zygisk/arm64-v8a.so" \
            "$MODULES_DIR/zygisk_vector/extras/lsposed/liblspd.so" \
            "$MODULES_DIR/zygisk_lsposed/zygisk/arm64-v8a.so" \
            "$MODULES_DIR/zygisk_lsposed/extras/lsposed/liblspd.so" \
            "$MODULES_DIR/lsposed/zygisk/arm64-v8a.so" \
            "$MODULES_DIR/lsposed/extras/lsposed/liblspd.so" \
            "$MODULES_DIR/jingmatrix_lsposed/zygisk/arm64-v8a.so" \
            "$MODULES_DIR/jingmatrix_lsposed/extras/lsposed/liblspd.so"; do
            _root=${_cand%/zygisk/*}
            _root=${_root%/extras/*}
            if [ -f "$_cand" ] && [ ! -e "$_root/disable" ] && [ ! -e "$_root/remove" ]; then
                echo "$_cand"
                return 0
            fi
        done
    fi
    return 1
}

# late-load 必须复用 post-fs-data 的多框架冲突规则；冲突时只写 conflict.state 并中止，
# 绝不拉起第二套注入器或覆盖用户已有 disable 状态。
late_conflict_check() {
    for _cm in zygisksu rezygisk neo_zygisk nyazygisk zloader_probe; do
        if [ -d "/data/adb/modules/$_cm" ] && [ ! -e "/data/adb/modules/$_cm/disable" ]; then
            printf 'type=conflict\nmodules=%s\ntimestamp=%s\n' "$_cm" "$(date +%s)" > "$VARDIR/conflict.state" 2>/dev/null
            echo "CONFLICT_ABORT $_cm"
            return 1
        fi
    done
    _xp=0
    _xm=""
    for _xm2 in vector_zd zygisk_vector zygisk_lsposed lsposed jingmatrix_lsposed; do
        _xd="/data/adb/modules/$_xm2"
        if [ -d "$_xd" ] && [ ! -e "$_xd/disable" ] && [ ! -e "$_xd/remove" ]; then
            _xp=$((_xp + 1))
            if [ -z "$_xm" ]; then _xm=$_xm2; else _xm="$_xm,$_xm2"; fi
        fi
    done
    if [ "$_xp" -ge 2 ]; then
        printf 'type=xp_framework\nmodules=%s\ntimestamp=%s\n' "$_xm" "$(date +%s)" > "$VARDIR/conflict.state" 2>/dev/null
        echo "CONFLICT_ABORT xp_framework:$_xm"
        return 1
    fi
    rm -f "$VARDIR/conflict.state" 2>/dev/null
    return 0
}

# 主框架标识只跟随当前实际载荷；无载荷时同时清掉旧 id 与旧 liblsposed.so，
# 防止关闭 XP 框架后仍沿用上一次的 primary_framework.id。
sync_primary_identity() {
    _spi_src=$(find_payload)
    if [ -n "$_spi_src" ]; then
        _spi_root=${_spi_src%/zygisk/*}
        _spi_root=${_spi_root%/extras/*}
        _spi_id=${_spi_root##*/}
        cp -f "$_spi_src" "$LSPDIR/liblsposed.so" 2>/dev/null || return 1
        printf '%s\n' "$_spi_id" > "$LSPDIR/primary_framework.id" 2>/dev/null
        chmod 0644 "$LSPDIR/liblsposed.so" "$LSPDIR/primary_framework.id" 2>/dev/null
    else
        rm -f "$LSPDIR/primary_framework.id" "$LSPDIR/liblsposed.so" 2>/dev/null
        echo "late staging: no XP framework payload, standalone mode"
    fi
    chcon u:object_r:system_file:s0 "$LSPDIR/liblsposed.so" 2>/dev/null
    chcon u:object_r:system_file:s0 "$LSPDIR/primary_framework.id" 2>/dev/null
    return 0
}

# v0.4.5-r2：第三方 Zygisk 模块镜像。核心五框架与冲突注入器不在此列；
# 只镜像未禁用模块的 arm64-v8a.so，32 位 runtime 存在时同步 modules32。
ensure_thirdparty_modules() {
    _et_dir="$LSPDIR/modules"
    mkdir -p "$_et_dir" "$VARDIR" 2>/dev/null || return 1
    _et_seen="$VARDIR/.late_module_ids"
    : > "$_et_seen" 2>/dev/null
    _et32=0
    [ -f /system/lib/libandroid_runtime.so ] && _et32=1
    for _et_root in "$MODULES_DIR" /data/adb/modules; do
        [ -d "$_et_root" ] || continue
        for _et_mod in "$_et_root"/*; do
            [ -d "$_et_mod" ] || continue
            _et_id=${_et_mod##*/}
            case "$_et_id" in
                zloader_core|vector_zd|zygisk_vector|zygisk_lsposed|lsposed|jingmatrix_lsposed|zygisksu|rezygisk|neo_zygisk|nyazygisk|zloader_probe)
                    continue
                    ;;
            esac
            [ -e "$_et_mod/disable" ] && continue
            [ -e "$_et_mod/remove" ] && continue
            grep -qxF "$_et_id" "$_et_seen" 2>/dev/null && continue
            _et_src="$_et_mod/zygisk/arm64-v8a.so"
            if [ -f "$_et_src" ]; then
                cp -f "$_et_src" "$_et_dir/$_et_id.so" 2>/dev/null || continue
                chmod 0644 "$_et_dir/$_et_id.so" 2>/dev/null
                echo "$_et_id" >> "$_et_seen"
                if [ "$_et32" = 1 ] && [ -f "$_et_mod/zygisk/armeabi-v7a.so" ]; then
                    mkdir -p "$LSPDIR/modules32" 2>/dev/null
                    cp -f "$_et_mod/zygisk/armeabi-v7a.so" "$LSPDIR/modules32/$_et_id.so" 2>/dev/null
                    chmod 0644 "$LSPDIR/modules32/$_et_id.so" 2>/dev/null
                fi
            fi
        done
    done
    chmod 0755 "$_et_dir" 2>/dev/null
    [ -d "$LSPDIR/modules32" ] && chmod 0755 "$LSPDIR/modules32" 2>/dev/null
    return 0
}

ensure_zn_modules() {
    mkdir -p "$LSPDIR/zn_modules" 2>/dev/null || return 1
    chmod 0755 "$LSPDIR/zn_modules" 2>/dev/null
    chcon u:object_r:system_file:s0 "$LSPDIR/zn_modules" 2>/dev/null
    return 0
}

# 与 post-fs-data.sh 同口径：首行 1000，allow.list 支持 * / uid:N / 包名。
publish_lsposed_uids() {
    _pu_pkg=/data/system/packages.list
    _pu_allow="$VARDIR/allow.list"
    _pu_tmp="$LSPDIR/.lsposed_uids.list.tmp"
    : > "$_pu_tmp" 2>/dev/null || return 1
    echo 1000 > "$_pu_tmp"
    if [ -f "$_pu_allow" ]; then
        if grep -qx '\*' "$_pu_allow" 2>/dev/null; then
            if [ -f "$_pu_pkg" ]; then
                while read -r _pu_name _pu_uid _pu_rest; do
                    [ -n "$_pu_uid" ] && echo "$_pu_uid" >> "$_pu_tmp"
                done < "$_pu_pkg"
            fi
        else
            while read -r _pu_line; do
                case "$_pu_line" in
                    ''|'#'*) continue ;;
                    uid:*)
                        _pu_n=${_pu_line#uid:}
                        [ -n "$_pu_n" ] && echo "$_pu_n" >> "$_pu_tmp"
                        ;;
                    *)
                        [ -f "$_pu_pkg" ] || continue
                        _pu_u=$(grep -m1 "^$_pu_line " "$_pu_pkg" 2>/dev/null | cut -d ' ' -f2)
                        [ -n "$_pu_u" ] && echo "$_pu_u" >> "$_pu_tmp"
                        ;;
                esac
            done < "$_pu_allow"
        fi
    fi
    sort -n -u "$_pu_tmp" > "$_pu_tmp.sorted" 2>/dev/null && mv -f "$_pu_tmp.sorted" "$_pu_tmp"
    chmod 0644 "$_pu_tmp" 2>/dev/null
    chcon u:object_r:system_file:s0 "$_pu_tmp" 2>/dev/null
    mv -f "$_pu_tmp" "$LSPDIR/lsposed_uids.list" 2>/dev/null || return 1
    chmod 0644 "$LSPDIR/lsposed_uids.list" 2>/dev/null
    chcon u:object_r:system_file:s0 "$LSPDIR/lsposed_uids.list" 2>/dev/null
    if [ -d /debug_ramdisk/zloader-lsposed ] && [ /debug_ramdisk/zloader-lsposed != "$LSPDIR" ]; then
        cp -f "$LSPDIR/lsposed_uids.list" /debug_ramdisk/zloader-lsposed/lsposed_uids.list 2>/dev/null
        chmod 0644 /debug_ramdisk/zloader-lsposed/lsposed_uids.list 2>/dev/null
        chcon u:object_r:system_file:s0 /debug_ramdisk/zloader-lsposed/lsposed_uids.list 2>/dev/null
    fi
    return 0
}

# 非 Vector 主框架且存在 HMA-OSS / ZygoteLoader 时，动态补 system_server execmem；
# ksud patch 优先，其次 apd / magiskpolicy live；静态 sepolicy.rule 保持 0 条。
ensure_dynamic_execmem() {
    _de_primary=$(cat "$LSPDIR/primary_framework.id" 2>/dev/null)
    case "$_de_primary" in
        vector_zd|zygisk_vector) return 0 ;;
    esac
    _de_hma=""
    for _de_root in "$MODULES_DIR" /data/adb/modules; do
        [ -d "$_de_root" ] || continue
        for _de_dir in "$_de_root"/*; do
            [ -d "$_de_dir" ] || continue
            [ -e "$_de_dir/disable" ] && continue
            [ -e "$_de_dir/remove" ] && continue
            [ -d "$_de_dir/zygisk" ] || continue
            _de_base=${_de_dir##*/}
            _de_lc=$(printf '%s' "$_de_base" | tr 'A-Z' 'a-z')
            _de_match=0
            case "$_de_lc" in
                *hma*) _de_match=1 ;;
            esac
            if [ "$_de_match" = "0" ] && [ -f "$_de_dir/module.prop" ] \
                && grep -Eqi 'ZygoteLoader|hma_oss|hide_my_applist' "$_de_dir/module.prop" 2>/dev/null; then
                _de_match=1
            fi
            [ "$_de_match" = "1" ] || continue
            if [ -f "$_de_dir/sepolicy.rule" ] && grep -q 'execmem' "$_de_dir/sepolicy.rule" 2>/dev/null; then
                continue
            fi
            _de_hma=$_de_dir
            break 2
        done
    done
    [ -n "$_de_hma" ] || return 0
    _de_rule='allow system_server system_server process execmem'
    if [ -n "${ZLOADER_SEPOLICY_TOOL:-}" ]; then
        "$ZLOADER_SEPOLICY_TOOL" sepolicy patch "$_de_rule" >/dev/null 2>&1 && return 0
    fi
    for _de_tool in /data/adb/ksu/bin/ksud ksud /data/adb/ap/bin/apd apd magiskpolicy; do
        if [ -x "$_de_tool" ] || command -v "$_de_tool" >/dev/null 2>&1; then
            case "$_de_tool" in
                *ksud|ksud|*apd|apd)
                    "$_de_tool" sepolicy patch "$_de_rule" >/dev/null 2>&1 && return 0
                    ;;
                *)
                    "$_de_tool" --live "$_de_rule" >/dev/null 2>&1 && return 0
                    ;;
            esac
        fi
    done
    echo "late staging: execmem tool unavailable"
    return 0
}

ensure_staging() {
    [ "$(getprop sys.boot_completed)" = "1" ] || return 1
    late_conflict_check || return 1

    if [ ! -f "$LSPDIR/liblsposed_loader.so" ]; then
        for _base in /dev /debug_ramdisk; do
            _d="$_base/zloader-lsposed"
            mkdir -p "$_d" 2>/dev/null || continue
            if cp -f "$MODDIR/lib/liblsposed_loader.so" "$_d/" 2>/dev/null; then
                LSPDIR="$_d"
                break
            fi
        done
    fi
    [ -f "$LSPDIR/liblsposed_loader.so" ] || return 1

    sync_primary_identity || return 1

    if [ -f /system/lib/libandroid_runtime.so ]; then
        if [ -f "$MODDIR/lib/liblsposed_loader32.so" ] && [ ! -f "$LSPDIR/liblsposed_loader32.so" ]; then
            cp -f "$MODDIR/lib/liblsposed_loader32.so" "$LSPDIR/" 2>/dev/null
        fi
        if [ ! -f "$LSPDIR/liblsposed32.so" ]; then
            for _c32 in /data/adb/modules/vector_zd/zygisk/armeabi-v7a.so \
                /data/adb/modules/zygisk_vector/zygisk/armeabi-v7a.so \
                /data/adb/modules/zygisk_lsposed/zygisk/armeabi-v7a.so \
                /data/adb/modules/lsposed/zygisk/armeabi-v7a.so \
                /data/adb/modules/jingmatrix_lsposed/zygisk/armeabi-v7a.so; do
                _r32=${_c32%/zygisk/*}
                if [ -f "$_c32" ] && [ ! -e "$_r32/disable" ] && [ ! -e "$_r32/remove" ]; then
                    cp -f "$_c32" "$LSPDIR/liblsposed32.so" 2>/dev/null
                    break
                fi
            done
        fi
    fi

    ensure_thirdparty_modules || return 1
    ensure_zn_modules || return 1
    publish_lsposed_uids || return 1
    ensure_dynamic_execmem || return 1

    if [ -f "$VARDIR/enabled_modules.list" ]; then
        cp -f "$VARDIR/enabled_modules.list" "$LSPDIR/enabled_modules.list" 2>/dev/null
        chmod 0644 "$LSPDIR/enabled_modules.list" 2>/dev/null
    else
        rm -f "$LSPDIR/enabled_modules.list" 2>/dev/null
    fi
    chmod 0755 "$LSPDIR" 2>/dev/null
    chmod 0644 "$LSPDIR/liblsposed_loader.so" 2>/dev/null
    [ -f "$LSPDIR/liblsposed.so" ] && chmod 0644 "$LSPDIR/liblsposed.so" 2>/dev/null
    [ -f "$LSPDIR/primary_framework.id" ] && chmod 0644 "$LSPDIR/primary_framework.id" 2>/dev/null
    [ -f "$LSPDIR/liblsposed_loader32.so" ] && chmod 0644 "$LSPDIR/liblsposed_loader32.so" 2>/dev/null
    [ -f "$LSPDIR/liblsposed32.so" ] && chmod 0644 "$LSPDIR/liblsposed32.so" 2>/dev/null
    chcon -R u:object_r:system_file:s0 "$LSPDIR" 2>/dev/null
    echo "late staging rebuilt: $LSPDIR"
    return 0
}

mkdir -p "$VARDIR" 2>/dev/null
RLOCK="$VARDIR/reload.lock"
if ! mkdir "$RLOCK" 2>/dev/null; then
    RPID=$(cat "$RLOCK/pid" 2>/dev/null)
    if [ -n "$RPID" ] && kill -0 "$RPID" 2>/dev/null; then
        echo "RELOAD_BUSY"
        exit 0
    fi
    rm -rf "$RLOCK" 2>/dev/null
    mkdir "$RLOCK" 2>/dev/null || exit 0
fi
echo $$ > "$RLOCK/pid"
trap 'rm -rf "$RLOCK"' EXIT INT TERM

# v0.2.8：--soft 只发 SIGUSR1，绝不杀进程；monitor 在同一进程内刷新作用域。
if [ "$SOFT" = "1" ]; then
    _zp=$(zloader_pid)
    if [ -z "$_zp" ]; then
        for _sp in $(root_pids '[b]in/zloader'); do
            _zp=$_sp
            break
        done
    fi
    if [ -z "$_zp" ]; then
        echo "NOT_RUNNING (soft fallback to cold start)"
        SOFT=0
    else
        if kill -USR1 "$_zp" 2>/dev/null; then
            echo "SOFT_RELOAD $_zp"
        else
            echo "SOFT_RELOAD_FAILED $_zp"
        fi
        exit 0
    fi
fi

# 本次开机 post-fs-data 标记缺失（例如 late-load 直接执行本脚本）时，
# 即使 staging 已存在也按 late_load 状态机走，写入独立 late_stage_ok。
if [ "$(getprop sys.boot_completed)" = "1" ] \
    && [ ! -f "$VARDIR/boot_stage_ok" ] && [ ! -f "$VARDIR/late_stage_ok" ]; then
    LATE_MODE=1
fi

# 开机完成后的任何重启/热刷都先做冲突检查，冲突时绝不先杀现有实例。
if [ "$(getprop sys.boot_completed)" = "1" ]; then
    late_conflict_check || exit 0
fi

if [ -f "$VARDIR/allow.list" ]; then
    cp -f "$VARDIR/allow.list" "$MODDIR/config/allow.list" 2>/dev/null
fi

# 刷新退避时间戳而非删除，避免 supervisor 在重启间隙抢先拉起第二个实例
date +%s > "$VARDIR/zloader_last"
# v0.2.8：先 SIGTERM 优雅退出，最多等 2s；只有仍存活才 SIGKILL。
# 这样 monitor 能落 lifecycle=reloading、关闭 map fd，不再无条件硬杀。
_zp=$(zloader_pid)
if [ -n "$_zp" ]; then
    kill -TERM "$_zp" 2>/dev/null
    _wait=0
    while [ "$_wait" -lt 10 ] && kill -0 "$_zp" 2>/dev/null; do
        /system/bin/sleep 0.2
        _wait=$((_wait + 1))
    done
    kill -9 "$_zp" 2>/dev/null
    rm -f "$VARDIR/zloader.pid"
fi
for zp in $(root_pids '[b]in/zloader'); do
    kill -TERM "$zp" 2>/dev/null
done
_wait=0
while [ "$_wait" -lt 10 ]; do
    _alive=0
    for zp in $(root_pids '[b]in/zloader'); do
        _alive=1
        break
    done
    [ "$_alive" = 0 ] && break
    /system/bin/sleep 0.2
    _wait=$((_wait + 1))
done
for zp in $(root_pids '[b]in/zloader'); do
    kill -9 "$zp" 2>/dev/null
done
/system/bin/sleep 1

# 开机完成但 staging 被清理，或本次就是 late-load：自动幂等补齐，不依赖 post-fs-data 已跑过。
if [ "$LATE_MODE" = "1" ] || ! staging_ready; then
    if [ "$(getprop sys.boot_completed)" = "1" ]; then
        LATE_MODE=1
        ensure_staging || { echo "STAGING_REBUILD_FAILED"; exit 0; }
    else
        echo "NOT_READY (boot_completed=0)"
        exit 0
    fi
fi

# 冲突检查必须先于任何守护拉起；命中即中止，不产生第二套注入器。
if [ "$LATE_MODE" = "1" ]; then
    late_conflict_check || { echo "CONFLICT_ABORT"; exit 0; }
fi

# late-load 已完成开机，绝不能把本次启动计成失败；只归零计数，不碰 tripped/disable。
if [ "$LATE_MODE" = "1" ]; then
    echo 0 > "$VARDIR/boot_guard.cnt" 2>/dev/null
    rm -f "$VARDIR/trying" 2>/dev/null
fi

# v0.4.5：与 post-fs-data.sh 同构读取安装期 boot_plan.conf。
# 用户手动 force_uprobe.flag / use_uprobe.flag 始终优先；缺失方案默认 tracepoint。
boot_plan_engine() {
    _bpe=tracepoint
    if [ -f "$VARDIR/boot_plan.conf" ]; then
        _bpe=$(grep -m1 '^RECOMMENDED_ENGINE=' "$VARDIR/boot_plan.conf" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
    fi
    case "$_bpe" in
        uprobe) echo uprobe ;;
        *) echo tracepoint ;;
    esac
}

apply_boot_plan_engine() {
    _bpe=$(boot_plan_engine)
    unset ZLOADER_FORCE_UPROBE
    if [ ! -f "$VARDIR/force_uprobe.flag" ] && [ ! -f "$VARDIR/use_uprobe.flag" ] && [ "$_bpe" = "uprobe" ]; then
        export ZLOADER_FORCE_UPROBE=1
    fi
}

# v0.3.1：首次安装/升级后 enabled_modules.list 缺失时，在 staging 重建完成后
# 自动播种；已存在（含用户清空后的空文件）严格保留。
if [ -x "$MODDIR/bin/seed_enabled_modules.sh" ]; then
    ZLOADER_VARDIR="$VARDIR" ZLOADER_LSPDIR="$LSPDIR" "$MODDIR/bin/seed_enabled_modules.sh" >> "$VARDIR/seed.log" 2>&1 || true
fi

apply_boot_plan_engine

if [ -f "$LSPDIR/liblsposed_loader.so" ] && ! zloader_pid; then
    export ZLB_NOLOAD=1
    if [ "$LATE_MODE" = "1" ]; then
        export ZLB_LATE_LOAD=1
        export ZLB_LIFECYCLE=late_load
    fi
    setsid "$MODDIR/bin/zloader" "$LSPDIR/liblsposed_loader.so" </dev/null >>"$VARDIR/zloader.out" 2>&1 &
    ZPID=$!
    echo "$ZPID" > "$VARDIR/zloader.pid"
    [ -f /sys/fs/cgroup/cgroup.procs ] && echo "$ZPID" > /sys/fs/cgroup/cgroup.procs 2>/dev/null
    date +%s > "$VARDIR/zloader_last"
    /system/bin/sleep 1
    # setsid 在部分 toybox/busybox 上会二次 fork，$! 只是中间进程。核一次 cmdline，
    # 对不上就把真实 pid 捞回来重写 —— 否则 supervisor 下一轮按 pidfile 判定"已死"，
    # 又拉起一个，双实例就是这么来的（v0.1-beta5 红队 P1）。
    # v0.2.0：cmdline 被清空后不能用它校验；改为 /proc 存在 + 属主 root。
    if [ ! -d "/proc/$ZPID" ] || [ "$(stat -c %u "/proc/$ZPID" 2>/dev/null)" != "0" ]; then
        for _zp in $(root_pids '[b]in/zloader'); do
            echo "$_zp" > "$VARDIR/zloader.pid"
            [ -f /sys/fs/cgroup/cgroup.procs ] && echo "$_zp" > /sys/fs/cgroup/cgroup.procs 2>/dev/null
            break
        done
    fi
    # v0.2.8：健康等待 ≤8s，不靠固定两次 sleep 猜启动结果。
    _hwait=0
    while [ "$_hwait" -lt 20 ]; do
        _final=$(zloader_pid)
        [ -n "$_final" ] && break
        /system/bin/sleep 0.4
        _hwait=$((_hwait + 1))
    done
fi
_final=$(zloader_pid)
if [ -n "$_final" ]; then
    # late-load 成功标记独立于 post-fs 的 boot_stage_ok，避免改变 env_detect 档位语义。
    if [ "$LATE_MODE" = "1" ]; then
        : > "$VARDIR/late_stage_ok" 2>/dev/null
    fi
    echo "RUNNING $_final"
else
    echo "NOT_RUNNING"
fi
