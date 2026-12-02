#!/system/bin/sh
# 先停掉 inotify 监听：它长期持有 /data/adb/lspd/config 的 watch，
# 不清掉的话卸载后仍会残留一个 inotifyd 进程
for p in $(pgrep -f '[i]notifyd.*on_scope_change.sh' 2>/dev/null); do kill -9 "$p" 2>/dev/null; done
rm -rf /data/adb/zloader-vector /data/adb/zloader-vector.log /dev/zloader-lsposed /debug_ramdisk/zloader-lsposed
