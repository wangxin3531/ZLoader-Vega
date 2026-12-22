#!/system/bin/sh
# ZLoader-Vega ZLD-100 一键脱敏诊断包（薄入口：原生 --diag 优先）
# 只采集排障必需的工程信息；不读设备唯一标识、不联网、不上传。
VARDIR=${ZLOADER_VARDIR:-/data/adb/zloader-vector}
if [ -z "$MODDIR" ]; then
    MODDIR=${0%/*}
    MODDIR=${MODDIR%/*}
fi
[ -d "$MODDIR" ] || MODDIR=/data/adb/modules/zloader_core

# 依次探测模块内、debug_ramdisk、/dev 的内置二进制。
_zl_bin=""
for _zc in "$MODDIR/bin/zloader" /debug_ramdisk/zloader-builtin/zloader /dev/zloader-builtin/zloader; do
    [ -x "$_zc" ] && { _zl_bin="$_zc"; break; }
done
if [ -z "$_zl_bin" ]; then
    echo "DIAG_FAIL|zloader binary not found"
    uname -a
    exit 1
fi

_zl_out=$("$_zl_bin" --diag --vardir "$VARDIR" --moddir "$MODDIR" --modroot /data/adb/modules 2>&1)
_zl_rc=$?
case "$_zl_out" in
    *"DIAG_OK|"*) printf '%s\n' "$_zl_out"; exit 0 ;;
esac
echo "DIAG_FAIL|native diag failed rc=$_zl_rc"
uname -a
exit 1
