#!/system/bin/sh
# on_scope_change.sh —— inotifyd 回调：Vector 作用域数据库变化 → 同步 allow.list → 必要时热重载
#
# inotifyd 的调用约定有两种：
#   Toybox/BusyBox inotifyd：PROG EVENT DIR FILE  → $1=EVENT $2=DIR $3=FILE
#   watch 单个文件时：       PROG EVENT FILE      → $1=EVENT $2=FILE
# 所以必须同时兼容：优先取 $3（目录监听的被改文件），没有则退回 $2。
# 早期只判断 $2，在目录监听模式下 $2 是目录路径，永远匹配不到 *.db，实时同步整体失效。
TARGET="${3:-$2}"
#
# 设计要点：
#   * 只放行 Vector 的作用域库（含 -wal），其它文件变动直接退出；
#     -shm / -journal 等 sqlite 临时文件高频抖动一律忽略，避免空转 fork；
#   * mkdir 目录锁防重入 + 1 秒防抖：一次 sqlite 事务会连续吐出多个事件，
#     没有锁/防抖就会并发跑多份 zl_scope_sync 互相踩;
#   * 用 sha256sum 比对 allow.list 的真实内容，**只有名单变了才热重载** ——
#     只靠 inotify 事件判断会把"写库但 scope 没变"也当成变更。

MODDIR=${0%/*}
MODDIR=${MODDIR%/bin}
VARDIR=/data/adb/zloader-vector
LOG=/data/adb/zloader-vector.log
SLEEP=/system/bin/sleep
WLOCK="$VARDIR/scope_watch.lock"
LIST="$VARDIR/allow.list"

# 从 WebUI / App 侧触发时，cgroup 可能是 App 的，先迁回根，避免被 freezer 冻住。
# 每个文件都先判存在再写：部分内核没有 /dev/stune 或 /dev/cpuset，
# 无条件重定向会让 sh 反复打印 "can't create /dev/stune/cgroup.procs: ..." 刷屏日志。
[ -f /sys/fs/cgroup/cgroup.procs ] && echo $$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null
[ -f /dev/cpuset/cgroup.procs ] && echo $$ > /dev/cpuset/cgroup.procs 2>/dev/null
[ -f /dev/stune/cgroup.procs ] && echo $$ > /dev/stune/cgroup.procs 2>/dev/null
[ -f /sys/fs/cgroup/freezer/cgroup.procs ] && echo $$ > /sys/fs/cgroup/freezer/cgroup.procs 2>/dev/null

[ -e "$MODDIR/disable" ] && exit 0

# 只放行作用域数据库（含 WAL）；TARGET 是 inotifyd 给的文件绝对路径。
# v0.6.2-114 P1-1：显式忽略 -shm / -journal 临时文件，防止高频抖动堆积子进程。
case "$TARGET" in
    *-shm|*-journal)                 exit 0 ;;
    *modules_config.db)              ;;
    *modules_config.db-wal)          ;;
    *modules_config_lsposed.db)      ;;
    *modules_config_lsposed.db-wal)  ;;
    *) exit 0 ;;
esac

# 防重入：拿不到锁就说明另一份正在跑，直接放弃（它会把这次变更一起带上）
mkdir "$WLOCK" 2>/dev/null || exit 0
trap 'rmdir "$WLOCK" 2>/dev/null' EXIT INT TERM

# v0.6.2-114 P1-1：1 秒防抖，合并 sqlite 提交期间的连续事件
"$SLEEP" 1

BEFORE=""
[ -f "$LIST" ] && BEFORE=$(sha256sum "$LIST" 2>/dev/null | cut -d' ' -f1)

OUT=$("$MODDIR/bin/zl_scope_sync" 2>&1)

AFTER=""
[ -f "$LIST" ] && AFTER=$(sha256sum "$LIST" 2>/dev/null | cut -d' ' -f1)

LINE=$(echo "$OUT" | grep '^ZL_SYNC' | head -1)

# 日志只在"结果需要人看"的时候写一条：
#   * allow.list 真的变了 —— 记录同步结果；
#   * allow.list 不存在 —— 异常，要留证据；
#   * 其它（内容没变）—— 不写。
# 以前每次事件都写 "scope-watch [...]" + "allow.list 未变，不处理"，
# 一次 sqlite 事务能吐出好几个事件，日志一天能涨几万行，正是要消灭的噪声。
if [ -z "$AFTER" ]; then
    echo "$(date '+%m-%d %H:%M:%S') scope-watch [$1]: allow.list 不存在，跳过重载" >> "$LOG"
elif [ "$BEFORE" != "$AFTER" ]; then
    # v1.3.2 P0-B：allow.list 变化后 zloader 内置 watcher 会自行增量更新 eBPF map，
    # 这里不再强杀重启，避免注入器重拉期间的漏注空档。
    echo "$(date '+%m-%d %H:%M:%S') scope-watch [$1] $(basename "$TARGET"): allow.list 已更新，${LINE:-交给内置热更新}" >> "$LOG"
fi

exit 0
