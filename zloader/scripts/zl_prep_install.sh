#!/system/bin/sh
echo "--- 1. 禁用冲突注入器 ---"
for m in zygisksu zygisk_lsposed; do
  if [ -d "/data/adb/modules/$m" ]; then
    touch "/data/adb/modules/$m/disable"
    echo "disabled: $m"
  fi
done
echo "--- 2. 清熔断标记 ---"
rm -f /data/adb/zloader-vector/trying
rm -f /data/adb/modules/zygisk_vector/disable
echo "cleared"
echo "--- 3. 安装 ---"
/data/adb/ksud module install /data/local/tmp/ZLoader-LSPosed1110-KSU-test.zip
echo "ksud_rc=$?"
echo "--- 4. 落位检查 ---"
ls -la /data/adb/modules/zygisk_vector 2>/dev/null || echo "modules: NONE"
ls -la /data/adb/modules_update/zygisk_vector 2>/dev/null || echo "modules_update: NONE"
