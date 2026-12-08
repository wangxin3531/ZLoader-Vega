#!/system/bin/sh
# ZLoader-Vega v0.3.1 一键脱敏诊断包
# 只采集排障必需的工程信息；不读取设备唯一标识、网络身份或账号凭证。
VARDIR=/data/adb/zloader-vector
MODDIR=/data/adb/modules/zloader_core
OUTDIR=/sdcard/Download
[ -d "$OUTDIR" ] || OUTDIR="$VARDIR"
mkdir -p "$OUTDIR" 2>/dev/null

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

STAMP=$(date '+%Y%m%d-%H%M%S')
OUT="$OUTDIR/ZLoader-Vega-diag-$STAMP.txt"
if ! : > "$OUT" 2>/dev/null; then
    OUTDIR="$VARDIR"
    mkdir -p "$OUTDIR" 2>/dev/null
    OUT="$OUTDIR/ZLoader-Vega-diag-$STAMP.txt"
fi
if ! : > "$OUT" 2>/dev/null; then
    echo "DIAG_FAIL|cannot create output"
    exit 1
fi

section() {
    echo "" >> "$OUT"
    echo "=== $1 ===" >> "$OUT"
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

show_tail() {
    _tf="$1"
    echo "--- $_tf (last 120 lines) ---" >> "$OUT"
    if [ -f "$_tf" ]; then
        tail -n 120 "$_tf" >> "$OUT" 2>/dev/null
    else
        echo "(missing)" >> "$OUT"
    fi
}

section "basic"
{
    echo "date=$(date '+%Y-%m-%d %H:%M:%S %z')"
    echo "kernel=$(uname -r 2>/dev/null)"
    echo "android_release=$(getprop ro.build.version.release 2>/dev/null)"
    echo "android_sdk=$(getprop ro.build.version.sdk 2>/dev/null)"
    echo "product_model=$(getprop ro.product.model 2>/dev/null)"
    echo "product_abi=$(getprop ro.product.cpu.abi 2>/dev/null)"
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

section "conflict"
if [ -f "$VARDIR/conflict.state" ]; then
    cat "$VARDIR/conflict.state" >> "$OUT" 2>/dev/null
else
    echo "none" >> "$OUT"
fi

section "flags"
echo "use_system_linker=$(show_flag "$VARDIR/use_system_linker.flag")" >> "$OUT"
echo "zygiskd_compat=$(show_flag "$MODDIR/config/zygiskd.compat")" >> "$OUT"
echo "log_max_kb=$LOG_MAX_KB" >> "$OUT"
echo "log_keep_backup=$LOG_KEEP_BACKUP" >> "$OUT"
echo "log_clean_on_boot=$LOG_CLEAN_ON_BOOT" >> "$OUT"
echo "diag_keep=$DIAG_KEEP" >> "$OUT"
echo "expand_external_scope=$EXPAND_EXTERNAL" >> "$OUT"

section "scope_lists"
show_list "$VARDIR/allow.list"
show_list "$VARDIR/deny.list"
show_list "$VARDIR/enabled_modules.list"
show_list "$VARDIR/scope_detail.state"

section "processes"
_pid=""
if [ -f "$VARDIR/zloader.pid" ]; then
    _pid=$(cat "$VARDIR/zloader.pid" 2>/dev/null)
fi
case "$_pid" in
    ''|*[!0-9]*)
        echo "zloader_pid=(missing)" >> "$OUT"
        echo "zloader_alive=no" >> "$OUT"
        ;;
    *)
        echo "zloader_pid=$_pid" >> "$OUT"
        if kill -0 "$_pid" 2>/dev/null; then
            echo "zloader_alive=yes" >> "$OUT"
        else
            echo "zloader_alive=no" >> "$OUT"
        fi
        ;;
esac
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
if command -v pm >/dev/null 2>&1 && pm list packages org.matrix.vector.manager 2>/dev/null | grep -q '^package:org.matrix.vector.manager$'; then
    echo "org.matrix.vector.manager=installed" >> "$OUT"
    echo "manager_hint=parasitic_entry_yields_to_standalone_apk" >> "$OUT"
    echo "manager_hint_action=uninstall standalone APK and force-stop com.android.shell to use parasitic mode" >> "$OUT"
else
    echo "org.matrix.vector.manager=absent" >> "$OUT"
    echo "manager_hint=no_standalone_apk_parasitic_entry_preferred" >> "$OUT"
fi

section "logs"
show_tail "$VARDIR/inject.log"
show_tail "$VARDIR/seed.log"
show_tail "/data/adb/zloader-vector.log"
show_tail "$VARDIR/zloader.out"

chmod 0644 "$OUT" 2>/dev/null

# 过期诊断包裁剪：按文件名时间戳倒序，仅保留最新 diag_keep 份，更早的自动移除。
_kept=0
ls -1 "$OUTDIR"/ZLoader-Vega-diag-*.txt 2>/dev/null | sort -r | while IFS= read -r _df; do
    _kept=$((_kept + 1))
    [ "$_kept" -gt "$DIAG_KEEP" ] && rm -f "$_df" 2>/dev/null
done

_size=$(wc -c < "$OUT" 2>/dev/null | tr -d ' ')
case "$_size" in
    ''|*[!0-9]*) _size=0 ;;
esac
echo "DIAG_OK|$OUT|$_size"
exit 0
