#!/system/bin/sh
for pat in 'modules/zygisk_vector/service.sh' 'modules/zygisk_vector/bin/zloader' 'nice-name=lspd'; do
  for p in $(pgrep -f "$pat" 2>/dev/null); do
    [ "$p" = "$$" ] && continue
    kill -9 "$p" 2>/dev/null
  done
done
touch /data/adb/modules/zygisk_vector/disable
echo "disable 标记: $(ls -la /data/adb/modules/zygisk_vector/disable 2>&1)"
echo "残留检查:"
pgrep -af 'zygisk_vector|lspd' 2>/dev/null | grep -v zl_stop_all | head -5
echo "---done---"
