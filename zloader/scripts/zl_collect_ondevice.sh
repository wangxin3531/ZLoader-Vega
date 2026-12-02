#!/system/bin/sh
# ZLoader 阶段 2 诊断采集 —— 在手机上以 root 运行
# 用法: su -c "sh /data/local/tmp/zl_collect.sh [输出目录]"
# 产物: <输出目录>.tgz
set -u

OUT="${1:-/data/local/tmp/zloader_diag}"
TAR="${OUT}.tgz"
rm -rf "$OUT" "$TAR"
mkdir -p "$OUT"

# 用户要求的过滤词 + 我们自己的 trace 记号
KEY='LSPosed|lspd|BridgeService|execTransact|LSPlant|DexFile|ZLBAPI|ZLoader|zloader|no response from bridge|Fail to get binder|ZLB_|after_specialize|uprobe attached|stack LR|loader start'

echo "[1/13] 环境快照"
{
  echo "== date =="; date
  echo "== uptime =="; cat /proc/uptime
  echo "== uname =="; uname -a
  echo "== id =="; id
  echo "== selinux =="; getenforce 2>/dev/null; cat /proc/self/attr/current 2>/dev/null
  echo "== props =="
  getprop ro.build.version.release; getprop ro.build.version.sdk
  getprop ro.product.model; getprop ro.product.device
  getprop ro.boot.slot_suffix; getprop sys.boot_completed
  getprop ro.boot.verifiedbootstate; getprop ro.boot.flash.locked
  getprop init.svc.zygote; getprop init.svc.adbd
  echo "== adb_enabled =="; settings get global adb_enabled 2>/dev/null
} > "$OUT/01_props.txt" 2>&1

echo "[2/13] logcat 全缓冲区"
logcat -b all -d -v threadtime > "$OUT/02_logcat_all.txt" 2>&1

echo "[3/13] logcat 过滤"
grep -Ei "$KEY" "$OUT/02_logcat_all.txt" > "$OUT/03_logcat_filtered.txt" 2>&1
wc -l "$OUT/02_logcat_all.txt" "$OUT/03_logcat_filtered.txt" > "$OUT/03_counts.txt" 2>&1

echo "[4/13] crash buffer"
logcat -b crash -d -v threadtime > "$OUT/04_logcat_crash.txt" 2>&1

echo "[5/13] dmesg"
dmesg > "$OUT/05_dmesg.txt" 2>&1

echo "[6/13] ZLoader 落盘日志"
mkdir -p "$OUT/06_zloader"
for f in /data/adb/zloader-vector.log /data/adb/zloader-stage2.log \
         /data/system/zloader_api.log /data/local/tmp/zloader_api.log; do
  [ -f "$f" ] && { cp -f "$f" "$OUT/06_zloader/" 2>/dev/null; echo "found $f" >> "$OUT/06_zloader/_found.txt"; }
done
if [ -d /data/adb/zloader-vector ]; then
  mkdir -p "$OUT/06_zloader/zloader-vector"
  cp -rf /data/adb/zloader-vector/. "$OUT/06_zloader/zloader-vector/" 2>/dev/null
fi
if [ -d /data/adb/zloader-probe ]; then
  mkdir -p "$OUT/06_zloader/zloader-probe"
  cp -rf /data/adb/zloader-probe/. "$OUT/06_zloader/zloader-probe/" 2>/dev/null
fi

echo "[7/13] lspd 守护日志"
mkdir -p "$OUT/07_lspd"
ls -laR /data/adb/lspd 2>/dev/null > "$OUT/07_lspd/_ls.txt"
[ -d /data/adb/lspd/log ] && cp -rf /data/adb/lspd/log/. "$OUT/07_lspd/" 2>/dev/null
[ -f /data/adb/lspd/config/modules_config.db ] && cp -f /data/adb/lspd/config/modules_config.db "$OUT/07_lspd/" 2>/dev/null

echo "[8/13] 进程表"
{ ps -A -o PID,PPID,USER,NAME,ARGS 2>/dev/null || ps -A; } > "$OUT/08_ps.txt" 2>&1
grep -Ei 'zygote|lspd|zloader|system_server' "$OUT/08_ps.txt" > "$OUT/08_ps_filtered.txt" 2>&1

echo "[9/13] binder 服务名（serial 竞争的关键证据）"
{ service list 2>/dev/null | grep -Ei 'serial|lspd|lsps|LSPosed'; } > "$OUT/09_services.txt" 2>&1
{ service list 2>/dev/null | grep -iE 'serial' | head -1; } > "$OUT/09_serial_owner.txt" 2>&1

echo "[10/13] 关键进程的 zloader 映射"
mkdir -p "$OUT/10_maps"
for p in $(pidof system_server 2>/dev/null) $(pidof com.android.systemui 2>/dev/null); do
  [ -n "$p" ] && grep -Ei 'zloader|lsposed|lspd' "/proc/$p/maps" > "$OUT/10_maps/maps_$p.txt" 2>/dev/null
done
ls -la "$OUT/10_maps" > "$OUT/10_maps/_ls.txt" 2>&1

echo "[11/13] 模块清单与开关"
{
  echo "== /data/adb/modules =="; ls -la /data/adb/modules 2>/dev/null
  for m in /data/adb/modules/*; do
    [ -d "$m" ] || continue
    echo "--- $m"
    ls -la "$m" 2>/dev/null
    [ -e "$m/disable" ] && echo "  [disabled]"
    [ -e "$m/remove" ] && echo "  [remove-pending]"
  done
  echo "== service.d =="; ls -la /data/adb/service.d 2>/dev/null
  echo "== post-fs-data.d =="; ls -la /data/adb/post-fs-data.d 2>/dev/null
} > "$OUT/11_modules.txt" 2>&1

echo "[12/13] zloader 模块自身配置"
{
  for d in /data/adb/modules/zygisk_vector /data/adb/modules/zloader_lsposed; do
    echo "--- $d"
    ls -laR "$d" 2>/dev/null | head -60
    [ -f "$d/config/allow.list" ] && { echo "[allow.list]"; cat "$d/config/allow.list"; }
  done
} > "$OUT/12_zloader_module.txt" 2>&1

echo "[13/13] 打包"
cd /data/local/tmp || exit 1
tar czf "$TAR" "$(basename "$OUT")" 2>/dev/null
ls -la "$TAR"
echo "DONE: $TAR"
