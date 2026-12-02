#!/system/bin/sh
cd /data/adb/modules/zygisk_vector || exit 1
echo "--- zloader 现状 ---"
pgrep -af 'bin/zloader' | head -3
echo "--- 手动跑 daemon（前台，20s 超时）---"
timeout 20 /system/bin/sh ./daemon --system-server-max-retry=3 > /data/local/tmp/lspd_try.log 2>&1
echo "rc=$?"
head -60 /data/local/tmp/lspd_try.log
echo "--- 跑完后的 lspd ---"
pgrep -af 'lspd' | head -3
