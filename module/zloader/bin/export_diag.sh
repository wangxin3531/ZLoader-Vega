#!/system/bin/sh
# ZLoader-Vega v0.5.8 一键脱敏诊断包（全面离线采集）
# 守护进程未启动 / 崩溃 / 熔断时同样可导出：全部信息来自只读系统节点与状态文件。
# 只采集排障必需的工程信息；不读取设备唯一标识、网络身份或账号凭证。
# 不联网、不上传：结果仅落盘本机 Download 或模块状态目录，由用户手动发送。
VARDIR=/data/adb/zloader-vector
MODDIR=/data/adb/modules/zloader_core
OUTDIR=/sdcard/Download
[ -d "$OUTDIR" ] || OUTDIR="$VARDIR"
mkdir -p "$OUTDIR" 2>/dev/null

# ---- v0.5.8：原生 --diag 优先，失败/二进制缺失时无缝回退下面的 shell 全量采集 ----
_zl_bin=""
for _zc in "$MODDIR/bin/zloader" /debug_ramdisk/zloader-builtin/zloader /dev/zloader-builtin/zloader; do
    [ -x "$_zc" ] && { _zl_bin="$_zc"; break; }
done
if [ -n "$_zl_bin" ]; then
    _zl_out=$("$_zl_bin" --diag --vardir "$VARDIR" --moddir "$MODDIR" --modroot /data/adb/modules 2>/dev/null)
    _zl_rc=$?
    if [ "$_zl_rc" = 0 ]; then
        case "$_zl_out" in
            *"DIAG_OK|"*) printf '%s\n' "$_zl_out"; exit 0 ;;
        esac
    fi
fi

# 读取日志策略（缺失/非法安全回落默认）：diag_keep 控制诊断包保留份数，
# 其余三项随 flags 区块透出，便于排障时核对当前轮转口径。
POLICY="$VARDIR/log_policy.conf"
DIAG_KEEP=5
LOG_MAX_KB=256
LOG_KEEP_BACKUP=0
LOG_CLEAN_ON_BOOT=0
EXPAND_EXTERNAL=0
if [ -e "$VARDIR/expand_external_scope.flag" ]; then
    EXPAND_EXTERNAL=1
fi
if [ -f "$POLICY" ]; then
    _dk=$(grep -m1 '^diag_keep=' "$POLICY" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
    case "$_dk" in 3|5|10) DIAG_KEEP=$_dk ;; *) DIAG_KEEP=5 ;; esac
    _mk=$(grep -m1 '^max_kb=' "$POLICY" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
    case "$_mk" in 0|128|256|512) LOG_MAX_KB=$_mk ;; *) LOG_MAX_KB=256 ;; esac
    _kb=$(grep -m1 '^keep_backup=' "$POLICY" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
    case "$_kb" in 0|1) LOG_KEEP_BACKUP=$_kb ;; *) LOG_KEEP_BACKUP=0 ;; esac
    _cb=$(grep -m1 '^clean_on_boot=' "$POLICY" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
    case "$_cb" in 1) LOG_CLEAN_ON_BOOT=1 ;; *) LOG_CLEAN_ON_BOOT=0 ;; esac
fi

# ---------- 机型识别与安全文件名 ----------
prop_first() {
    for _pk in "$@"; do
        _pv=$(getprop "$_pk" 2>/dev/null | tr -d '\r\n')
        if [ -n "$_pv" ]; then
            printf '%s' "$_pv"
            return 0
        fi
    done
    return 1
}

get_device_label() {
    _m=$(prop_first ro.product.marketname ro.vendor.oplus.market.name ro.product.odm.marketname ro.product.model)
    [ -z "$_m" ] && _m=UnknownDevice
    _clean=$(printf '%s' "$_m" | tr ' /\\:*?"<>|' '-----------' | tr -d '\t\r\n' \
        | sed 's/--*/-/g; s/^-*//; s/-*$//' | cut -c1-48)
    [ -z "$_clean" ] && _clean=UnknownDevice
    printf '%s' "$_clean"
}

MARKET_NAME=$(prop_first ro.product.marketname ro.vendor.oplus.market.name ro.product.odm.marketname ro.product.model)
[ -z "$MARKET_NAME" ] && MARKET_NAME="(unknown)"
MODEL_LABEL=$(get_device_label)
STAMP=$(date '+%Y%m%d-%H%M%S')
FILENAME="${MODEL_LABEL}诊断包-${STAMP}.txt"
OUT="$OUTDIR/$FILENAME"
if ! : > "$OUT" 2>/dev/null; then
    OUTDIR="$VARDIR"
    mkdir -p "$OUTDIR" 2>/dev/null
    OUT="$OUTDIR/$FILENAME"
fi
if ! : > "$OUT" 2>/dev/null; then
    echo "DIAG_FAIL|cannot create output"
    exit 1
fi

section() {
    echo "" >> "$OUT"
    echo "=== $1 ===" >> "$OUT"
}

w() {
    echo "$1" >> "$OUT"
}

show_file() {
    _sf="$1"
    if [ -f "$_sf" ]; then
        cat "$_sf" >> "$OUT" 2>/dev/null
    else
        echo "(missing) $_sf" >> "$OUT"
    fi
}

show_flag() {
    if [ -e "$1" ]; then echo "exists"; else echo "absent"; fi
}

count_entries() {
    _cf="$1"
    _cc=0
    if [ -f "$_cf" ]; then
        while IFS= read -r _cl; do
            case "$_cl" in
                ''|'#'*) continue ;;
            esac
            _cc=$((_cc + 1))
        done < "$_cf"
    fi
    echo "$_cc"
}

show_list() {
    _lf="$1"
    if [ -f "$_lf" ]; then
        echo "entries=$(count_entries "$_lf")" >> "$OUT"
        cat "$_lf" >> "$OUT" 2>/dev/null
    else
        echo "(missing) $_lf" >> "$OUT"
    fi
}

show_tail_n() {
    echo "--- $1 (last $2 lines) ---" >> "$OUT"
    if [ -f "$1" ]; then
        tail -n "$2" "$1" >> "$OUT" 2>/dev/null
    else
        echo "(missing)" >> "$OUT"
    fi
}

rs_get() {
    _rk="$1"
    _rv=""
    if [ -f "$VARDIR/runtime_state" ]; then
        _rv=$(grep -m1 "^$_rk=" "$VARDIR/runtime_state" 2>/dev/null | cut -d= -f2- | tr -d '\r')
    fi
    printf '%s' "$_rv"
}

# ---------- 基础信息 ----------
AND_REL=$(getprop ro.build.version.release 2>/dev/null | tr -d '\r\n')
AND_SDK=$(getprop ro.build.version.sdk 2>/dev/null | tr -d '\r\n')
KERN_REL=$(uname -r 2>/dev/null)
[ -z "$KERN_REL" ] && KERN_REL="(unknown)"
PAGE_SZ=$(getconf PAGESIZE 2>/dev/null | tr -d ' \r\n')
case "$PAGE_SZ" in ''|*[!0-9]*) PAGE_SZ="?" ;; esac
SEL_MODE=$(getenforce 2>/dev/null | tr -d '\r\n')
[ -z "$SEL_MODE" ] && SEL_MODE="(unknown)"
if [ -e /sys/kernel/btf/vmlinux ]; then
    _btf_sz=$(stat -c%s /sys/kernel/btf/vmlinux 2>/dev/null)
    case "$_btf_sz" in ''|*[!0-9]*) BTF_STAT="yes(size?)" ;; *) BTF_STAT="yes(${_btf_sz}B)" ;; esac
else
    BTF_STAT="no"
fi

section "basic"
{
    echo "date=$(date '+%Y-%m-%d %H:%M:%S %z')"
    echo "market_name=$MARKET_NAME"
    echo "model_label=$MODEL_LABEL"
    echo "brand=$(getprop ro.product.brand 2>/dev/null | tr -d '\r\n')"
    echo "manufacturer=$(getprop ro.product.manufacturer 2>/dev/null | tr -d '\r\n')"
    echo "model=$(getprop ro.product.model 2>/dev/null | tr -d '\r\n')"
    echo "device=$(getprop ro.product.device 2>/dev/null | tr -d '\r\n')"
    echo "board_platform=$(getprop ro.board.platform 2>/dev/null | tr -d '\r\n')"
    echo "android_release=$AND_REL"
    echo "android_sdk=$AND_SDK"
    echo "security_patch=$(getprop ro.build.version.security_patch 2>/dev/null | tr -d '\r\n')"
    echo "build_display=$(getprop ro.build.display.id 2>/dev/null | tr -d '\r\n')"
    echo "product_abi=$(getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r\n')"
    echo "abi_list=$(getprop ro.product.cpu.abilist 2>/dev/null | tr -d '\r\n')"
    echo "uname_a=$(uname -a 2>/dev/null)"
    echo "kernel=$(uname -r 2>/dev/null)"
    echo "page_size=$PAGE_SZ"
    echo "selinux=$SEL_MODE"
} >> "$OUT" 2>&1

# ---------- 内核 eBPF 环境 ----------
section "kernel_ebpf_env"
{
    echo "btf_vmlinux=$BTF_STAT"
    echo "--- mount (bpf|tracefs|debugfs) ---"
    mount 2>/dev/null | grep -E 'bpf|tracefs|debugfs'
    echo "unprivileged_bpf_disabled=$(cat /proc/sys/kernel/unprivileged_bpf_disabled 2>/dev/null)"
    echo "bpf_jit_enable=$(cat /proc/sys/net/core/bpf_jit_enable 2>/dev/null)"
    echo "--- kallsyms setresgid ---"
    if [ -r /proc/kallsyms ]; then
        grep -m2 -F 'sys_setresgid' /proc/kallsyms 2>/dev/null
    else
        echo "(kallsyms unreadable)"
    fi
    echo "--- kernel bpf config ---"
    if [ -r /proc/config.gz ]; then
        zcat /proc/config.gz 2>/dev/null | grep -E '^CONFIG_(BPF|BPF_SYSCALL|BPF_JIT|BPF_EVENTS|KPROBES|KRETPROBES|DEBUG_INFO_BTF|KALLSYMS_ALL)='
    else
        echo "(config.gz unavailable)"
    fi
} >> "$OUT" 2>&1

# ---------- Root 管理器 ----------
section "root_manager"
{
    echo "ksud=$(command -v ksud >/dev/null 2>&1 && ksud -V 2>/dev/null | head -n1 | tr -d '\r' || echo absent)"
    echo "apd=$(command -v apd >/dev/null 2>&1 && apd -V 2>/dev/null | head -n1 | tr -d '\r' || echo absent)"
    echo "magisk=$(command -v magisk >/dev/null 2>&1 && magisk -v 2>/dev/null | head -n1 | tr -d '\r' || echo absent)"
    echo "ksud_data_adb=$(/data/adb/ksu/bin/ksud -V 2>/dev/null | head -n1 | tr -d '\r')"
    echo "dir_ksu=$([ -d /data/adb/ksu ] && echo yes || echo no)"
    echo "dir_ap=$([ -d /data/adb/ap ] && echo yes || echo no)"
    echo "dir_magisk=$([ -d /data/adb/magisk ] && echo yes || echo no)"
    echo "metamodule=$(readlink -f /data/adb/metamodule 2>/dev/null)"
    echo "env_ksu=${KSU:-none}"
    echo "env_apatch=${APATCH:-none}"
    echo "env_magisk_ver=${MAGISK_VER:-none}"
} >> "$OUT" 2>&1

# v0.5.8：与 diag.rs 同一套优先级（ZALDSu / FinaSU / SukiSU / KernelSU Next /
# KernelSU / APatch / Magisk），先看 CLI 版本串与变体标记，再看目录与包名。
_root_cli() {
    _rc=$(command -v "$1" 2>/dev/null)
    [ -n "$_rc" ] && [ -x "$_rc" ] && { printf '%s' "$_rc"; return 0; }
    case "$1" in
        ksud) for _rc in /data/adb/ksu/bin/ksud /data/adb/ksud; do [ -x "$_rc" ] && { printf '%s' "$_rc"; return 0; }; done ;;
        apd) for _rc in /data/adb/ap/bin/apd /data/adb/apd; do [ -x "$_rc" ] && { printf '%s' "$_rc"; return 0; }; done ;;
        magisk) for _rc in /sbin/magisk /debug_ramdisk/magisk; do [ -x "$_rc" ] && { printf '%s' "$_rc"; return 0; }; done ;;
    esac
    return 1
}
_cli_ver() {
    _cp=$(_root_cli "$1") || return 1
    "$_cp" "$2" 2>/dev/null | head -n1 | tr -d '\r'
}
_root_ver() {
    _rv=$1
    case "$_rv" in KernelSU*) _rv=${_rv#KernelSU} ;; SukiSU*) _rv=${_rv#SukiSU} ;; ZALDSu*) _rv=${_rv#ZALDSu} ;; FinaSU*) _rv=${_rv#FinaSU} ;; APatch*) _rv=${_rv#APatch} ;; Magisk*) _rv=${_rv#Magisk} ;; esac
    _rv=${_rv# }
    _rv=${_rv#v}
    _rv=${_rv#-}
    printf '%s' "$_rv" | cut -c1-32
}
_root_fmt() {
    if [ -n "$2" ]; then echo "$1 ($2)"; else echo "$1"; fi
}
detect_root_manager() {
    _kv=$(_cli_ver ksud -V)
    _av=$(_cli_ver apd -V)
    _mv=$(_cli_ver magisk -v)
    _pkgs=$(cat /data/system/packages.list 2>/dev/null | tr 'A-Z' 'a-z')
    _lkv=$(printf '%s' "$_kv" | tr 'A-Z' 'a-z')
    _marker=0
    { [ -e /debug_ramdisk/zloader_builtin ] || [ -e /data/adb/ksu/.zloader_builtin ]; } && _marker=1
    _ver=""
    [ -n "$_kv" ] && _ver=$(_root_ver "$_kv")
    case "$_lkv" in *zaldsu*) _marker=1 ;; esac
    case "$_pkgs" in *zaldsu*) _marker=1 ;; esac
    if [ "$_marker" = 1 ]; then _root_fmt ZALDSu "$_ver"; return 0; fi
    case "$_lkv$_pkgs" in *finasu*) _root_fmt FinaSU "$_ver"; return 0 ;; esac
    case "$_lkv" in *sukisu*|*nova*) _root_fmt SukiSU "$_ver"; return 0 ;; esac
    case "$_pkgs" in *sukisu*) _root_fmt SukiSU "$_ver"; return 0 ;; esac
    case "$_lkv" in *next*|*ksun*) _root_fmt "KernelSU Next" "$_ver"; return 0 ;; esac
    case "$_pkgs" in *ksunext*) _root_fmt "KernelSU Next" "$_ver"; return 0 ;; esac
    if [ -n "$_kv" ] || [ -d /data/adb/ksu ]; then
        if [ -n "$_ver" ]; then _root_fmt KernelSU "$_ver"; else echo "KernelSU(no-cli)"; fi
        return 0
    fi
    case "$_pkgs" in *me.weishu.kernelsu*) if [ -n "$_ver" ]; then _root_fmt KernelSU "$_ver"; else echo "KernelSU(no-cli)"; fi; return 0 ;; esac
    if [ -n "$_kv" ] || [ -n "$_av" ] || [ -d /data/adb/ap ]; then
        if [ -n "$_av" ]; then _root_fmt APatch "$(_root_ver "$_av")"; else echo "APatch(no-cli)"; fi
        return 0
    fi
    if [ -n "$_mv" ] || [ -d /data/adb/magisk ]; then
        if [ -n "$_mv" ]; then _root_fmt Magisk "$(_root_ver "$_mv")"; else echo "Magisk(no-cli)"; fi
        return 0
    fi
    echo none
}
ROOT_MGR=$(detect_root_manager)

# ---------- 已装模块清单（仅元信息） ----------
section "module_inventory"
if [ -d /data/adb/modules ]; then
    for _md in /data/adb/modules/*; do
        [ -d "$_md" ] || continue
        _mid=${_md##*/}
        _mn=$(grep -m1 '^name=' "$_md/module.prop" 2>/dev/null | cut -d= -f2- | tr '|' '/' | tr -d '\r')
        _mv=$(grep -m1 '^version=' "$_md/module.prop" 2>/dev/null | cut -d= -f2- | tr '|' '/' | tr -d '\r')
        [ -z "$_mn" ] && _mn="(unknown)"
        [ -z "$_mv" ] && _mv="(unknown)"
        _mdis=0
        [ -e "$_md/disable" ] && _mdis=1
        _mzyg=0
        { [ -d "$_md/zygisk" ] || [ -e "$_md/zygisk" ]; } && _mzyg=1
        w "id=$_mid|name=$_mn|ver=$_mv|disabled=$_mdis|zygisk=$_mzyg"
    done
else
    w "(missing) /data/adb/modules"
fi

# ---------- 核心文件与内置契约 ----------
section "zloader_files"
{
    for _zf in "$MODDIR/bin/zloader" "$MODDIR/bin/zl_scope_sync" \
               "$MODDIR/lib/liblsposed_loader.so" "$MODDIR/lib/liblsposed_loader32.so"; do
        if [ -e "$_zf" ]; then
            ls -l "$_zf" 2>/dev/null
        else
            echo "(missing) $_zf"
        fi
    done
    echo "builtin_debug_ramdisk=$([ -d /debug_ramdisk/zloader-builtin ] && echo yes || echo no)"
    echo "builtin_system_etc=$([ -d /system/etc/zloader-builtin ] && echo yes || echo no)"
    echo "builtin_vendor_etc=$([ -d /vendor/etc/zloader-builtin ] && echo yes || echo no)"
    echo "sepolicy_active_rules=$(count_entries "$MODDIR/sepolicy.rule")"
} >> "$OUT" 2>&1

section "module_prop"
show_file "$MODDIR/module.prop"

section "runtime_state"
show_file "$VARDIR/runtime_state"

section "module_status"
show_file "$VARDIR/module_status.state"

section "boot_guard"
if [ -f "$VARDIR/boot_guard.cnt" ]; then
    echo "cnt=$(cat "$VARDIR/boot_guard.cnt" 2>/dev/null)" >> "$OUT"
else
    echo "cnt=(missing)" >> "$OUT"
fi
if [ -f "$VARDIR/boot_guard.tripped" ]; then
    echo "tripped=$(cat "$VARDIR/boot_guard.tripped" 2>/dev/null)" >> "$OUT"
else
    echo "tripped=(missing)" >> "$OUT"
fi
echo "watchdog_fired=$(show_flag "$VARDIR/watchdog_fired")" >> "$OUT"
[ -e "$VARDIR/watchdog_fired" ] && echo "watchdog_fired_body=$(cat "$VARDIR/watchdog_fired" 2>/dev/null | tr -d '\r\n')" >> "$OUT"

section "quarantine"
echo "quarantine_state=$(show_flag "$VARDIR/quarantine.state")" >> "$OUT"
show_file "$VARDIR/quarantine.state"
show_list "$VARDIR/ss_last_modules.list"

section "umount"
echo "umount_mode=$(cat "$VARDIR/umount.mode" 2>/dev/null | tr -d '\r\n')" >> "$OUT"
show_list "$VARDIR/umount.list"
show_list "$VARDIR/umount_exclude.list"

section "conflict"
if [ -f "$VARDIR/conflict.state" ]; then
    cat "$VARDIR/conflict.state" >> "$OUT" 2>/dev/null
else
    echo "none" >> "$OUT"
fi

section "flags"
echo "use_system_linker=$(show_flag "$VARDIR/use_system_linker.flag")" >> "$OUT"
echo "force_uprobe=$(show_flag "$VARDIR/force_uprobe.flag")" >> "$OUT"
echo "expand_external_scope=$EXPAND_EXTERNAL" >> "$OUT"
echo "zygiskd_compat=$(show_flag "$MODDIR/config/zygiskd.compat")" >> "$OUT"
echo "log_max_kb=$LOG_MAX_KB" >> "$OUT"
echo "log_keep_backup=$LOG_KEEP_BACKUP" >> "$OUT"
echo "log_clean_on_boot=$LOG_CLEAN_ON_BOOT" >> "$OUT"
echo "diag_keep=$DIAG_KEEP" >> "$OUT"

section "scope_lists"
show_list "$VARDIR/allow.list"
show_list "$VARDIR/deny.list"
show_list "$VARDIR/enabled_modules.list"
show_list "$VARDIR/scope_detail.state"

# ---------- 进程快照 ----------
section "processes"
_pid_file=""
if [ -f "$VARDIR/zloader.pid" ]; then
    _pid_file=$(cat "$VARDIR/zloader.pid" 2>/dev/null | tr -d ' \r\n')
fi
case "$_pid_file" in
    ''|*[!0-9]*) echo "zloader_pid_file=(missing)" >> "$OUT" ;;
    *) echo "zloader_pid_file=$_pid_file" >> "$OUT" ;;
esac

# 进程识别：pidof 只取 1–2 个候选再逐个 readlink 校验，避免对全机进程串行 fork
_pids=""
for _p in $(pidof zloader 2>/dev/null); do
    case "$_p" in
        ''|*[!0-9]*) continue ;;
    esac
    _exe=$(readlink "/proc/$_p/exe" 2>/dev/null)
    case "$_exe" in
        */zloader) _pids="$_pids $_p" ;;
    esac
done
# pidof 缺失或进程被改名时，用 ps 名称列兜底，仍逐个 readlink 校验
if [ -z "$_pids" ] && command -v ps >/dev/null 2>&1; then
    for _p in $(ps -A -o PID,NAME 2>/dev/null | grep -E '(^| )zloader$' | tr -s ' ' | cut -d' ' -f1); do
        case "$_p" in
            ''|*[!0-9]*) continue ;;
        esac
        _exe=$(readlink "/proc/$_p/exe" 2>/dev/null)
        case "$_exe" in
            */zloader) _pids="$_pids $_p" ;;
        esac
    done
fi
_pids=${_pids# }
echo "zloader_pids=${_pids:-none}" >> "$OUT"
_primary=""
if [ -n "$_pid_file" ]; then
    case " $_pids " in
        *" $_pid_file "*) _primary="$_pid_file" ;;
    esac
fi
if [ -z "$_primary" ] && [ -n "$_pids" ]; then
    set -- $_pids
    _primary="$1"
fi
ZL_ALIVE=no
if [ -n "$_primary" ] && kill -0 "$_primary" 2>/dev/null; then
    ZL_ALIVE=yes
fi
echo "zloader_alive=$ZL_ALIVE" >> "$OUT"
if [ "$ZL_ALIVE" = yes ]; then
    echo "zloader_exe=$(readlink "/proc/$_primary/exe" 2>/dev/null)" >> "$OUT"
    echo "--- /proc/$_primary/status (filtered) ---" >> "$OUT"
    grep -E '^(State|VmRSS|Threads|voluntary_ctxt_switches|nonvoluntary_ctxt_switches):' \
        "/proc/$_primary/status" 2>/dev/null >> "$OUT"
    echo "FD_COUNT=$(ls "/proc/$_primary/fd" 2>/dev/null | wc -l | tr -d ' ')" >> "$OUT"
fi
_broker=no
[ -S "$VARDIR/companion_broker.sock" ] && _broker=yes
[ -S "/dev/zloader-lsposed/companion.sock" ] && _broker=yes
[ -S "/debug_ramdisk/zloader-lsposed/companion.sock" ] && _broker=yes
echo "companion_broker=$_broker" >> "$OUT"
echo "companion_pid=merged-into-zloader" >> "$OUT"
echo "companion_alive=single-daemon" >> "$OUT"

section "standalone_manager"
# v0.3.1：只读检测。独立版 org.matrix.vector.manager 已安装时，寄生入口
# 默认让位于独立 APK；若要寄生模式，需卸载独立 APK 并强停 com.android.shell。
_has_vmgr=0
if [ -r /data/system/packages.list ]; then
    grep -q '^org\.matrix\.vector\.manager ' /data/system/packages.list 2>/dev/null && _has_vmgr=1
elif command -v pm >/dev/null 2>&1; then
    pm list packages org.matrix.vector.manager 2>/dev/null | grep -q '^package:org.matrix.vector.manager$' && _has_vmgr=1
fi
if [ "$_has_vmgr" = "1" ]; then
    echo "org.matrix.vector.manager=installed" >> "$OUT"
    echo "manager_hint=parasitic_entry_yields_to_standalone_apk" >> "$OUT"
    echo "manager_hint_action=uninstall standalone APK and force-stop com.android.shell to use parasitic mode" >> "$OUT"
else
    echo "org.matrix.vector.manager=absent" >> "$OUT"
    echo "manager_hint=no_standalone_apk_parasitic_entry_preferred" >> "$OUT"
fi

# ---------- 日志 ----------
section "logs"
show_tail_n "$VARDIR/inject.log" 300
echo "--- inject.log critical hits (last 50) ---" >> "$OUT"
if [ -f "$VARDIR/inject.log" ]; then
    tail -n 300 "$VARDIR/inject.log" 2>/dev/null \
        | grep -E 'ERROR|WARN|FATAL|panic|quarantine|watchdog|boot-heal|circuit|verifier|failed' \
        | tail -n 50 >> "$OUT" 2>/dev/null
else
    echo "(missing)" >> "$OUT"
fi
show_tail_n "/data/adb/zloader-vector.log" 200
show_tail_n "$VARDIR/zloader.out" 200
show_tail_n "$VARDIR/seed.log" 120
echo "--- dmesg (filtered, last 60) ---" >> "$OUT"
dmesg 2>/dev/null | grep -iE 'zloader|ebpf|bpf|kprobe|avc:.*zloader' | tail -n 60 >> "$OUT" 2>/dev/null

chmod 0644 "$OUT" 2>/dev/null

# 过期诊断包裁剪：按修改时间倒序保留最新 diag_keep 份，兼容新旧两套命名。
_kept=0
ls -1t "$OUTDIR"/*诊断包-*.txt "$OUTDIR"/ZLoader-Vega-diag-*.txt 2>/dev/null | while IFS= read -r _df; do
    [ -f "$_df" ] || continue
    _kept=$((_kept + 1))
    [ "$_kept" -gt "$DIAG_KEEP" ] && unlink "$_df" 2>/dev/null
done

_size=$(wc -c < "$OUT" 2>/dev/null | tr -d ' ')
case "$_size" in
    ''|*[!0-9]*) _size=0 ;;
esac

# ---------- 标准输出协议 ----------
ZL_VER=$(rs_get version)
[ -z "$ZL_VER" ] && ZL_VER=$(grep -m1 '^version=' "$MODDIR/module.prop" 2>/dev/null | cut -d= -f2- | tr -d '\r')
[ -z "$ZL_VER" ] && ZL_VER="unknown"
ZL_ORIGIN=$(rs_get origin)
[ -z "$ZL_ORIGIN" ] && ZL_ORIGIN="module"
ZL_LIFE=$(rs_get lifecycle)
[ -z "$ZL_LIFE" ] && ZL_LIFE="unknown"
ZL_MODE=$(rs_get loader_mode)
[ -z "$ZL_MODE" ] && ZL_MODE="unknown"
ZL_CRASH=$(rs_get crash_count)
[ -z "$ZL_CRASH" ] && ZL_CRASH="?"
ZL_CIRCUIT=$(rs_get circuit_open)
[ -z "$ZL_CIRCUIT" ] && ZL_CIRCUIT="?"
ZL_QUAR=$(rs_get quarantined_count)
[ -z "$ZL_QUAR" ] && ZL_QUAR="?"
ZL_NSKIP=$(rs_get native_skip)
[ -z "$ZL_NSKIP" ] && ZL_NSKIP="0"

echo "DIAG_SUM|机型: ${MODEL_LABEL} (Android ${AND_REL}/API ${AND_SDK})"
echo "DIAG_SUM|内核: ${KERN_REL} · Page=${PAGE_SZ} · BTF=${BTF_STAT} · SELinux=${SEL_MODE}"
echo "DIAG_SUM|Root: ${ROOT_MGR}"
echo "DIAG_SUM|ZLoader: ${ZL_VER} · origin=${ZL_ORIGIN} · lifecycle=${ZL_LIFE} · mode=${ZL_MODE} · alive=${ZL_ALIVE}"
echo "DIAG_SUM|状态: crash=${ZL_CRASH} · circuit=${ZL_CIRCUIT} · quarantine=${ZL_QUAR} · native_skip=${ZL_NSKIP}"
echo "DIAG_SUM|文件: ${FILENAME}"
echo "DIAG_OK|$OUT|$_size|$MODEL_LABEL"
exit 0
