#!/system/bin/sh
MOD=/data/adb/modules/zygisk_vector
cd "$MOD" || exit 1
echo "--- 解出 native lib ---"
mkdir -p "$MOD/lib/arm64-v8a"
unzip -o "$MOD/daemon.apk" 'lib/arm64-v8a/*' -d "$MOD" 2>&1 | tail -5
ls -la "$MOD/lib/arm64-v8a"
echo "--- 带 LD_LIBRARY_PATH 跑 12 秒 ---"
export LD_LIBRARY_PATH="$MOD/lib/arm64-v8a"
timeout 12 /system/bin/app_process -Djava.class.path="$MOD/daemon.apk" /system/bin --nice-name=lspd org.lsposed.lspd.Main > /data/local/tmp/lspd2.log 2>&1
echo "rc=$?"
echo "--- lspd2.log ---"
tail -25 /data/local/tmp/lspd2.log
