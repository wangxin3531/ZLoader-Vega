#!/system/bin/sh
MOD=/data/adb/modules/zygisk_vector
cp -f /data/local/tmp/daemon_aligned.apk "$MOD/daemon.apk"
chmod 0644 "$MOD/daemon.apk"
cd "$MOD" || exit 1
echo "--- 起 lspd（后台，等 8 秒看活没活）---"
setsid /system/bin/app_process -Djava.class.path="$MOD/daemon.apk" /system/bin --nice-name=lspd org.lsposed.lspd.Main </dev/null >/data/local/tmp/lspd3.log 2>&1 &
sleep 8
echo "lspd 进程:"; pgrep -af 'lspd' | head -3
echo "--- serial 持有者 ---"
service list 2>/dev/null | grep -i serial
echo "--- logcat 关键行 ---"
logcat -d -b all -v brief 2>/dev/null | grep -iE 'LSPosedService|libdaemon|LSPosed' | tail -12
