#!/system/bin/sh
MODDIR=${0%/*}
cd "$MODDIR" || exit 0

LOG=/data/adb/zloader-vector.log
VARDIR=/data/adb/zloader-vector
SLEEP=/system/bin/sleep
LOCK="$VARDIR/supervisor.lock"
mkdir -p "$VARDIR"

# beta9: 统一环境探测。常驻 Root 的 VARDIR / LOCK 已在上面按原默认值设好，
# 常驻路径的守护逻辑保持不变；仅临时档位让位给 start_standalone.sh 的 PID 文件。
if [ -f "$MODDIR/bin/env_detect.sh" ]; then
    . "$MODDIR/bin/env_detect.sh"
fi
RUNTIME_MODE=${RUNTIME_MODE:-persistent}

# 单个日志文件的上限（256 KB）。超过就滚动一份 .1 再原地截断。
LOG_MAX=262144

# ---- 日志轮转 ----------------------------------------------------------------
# 用 `cp` + `: >` 而不是 `mv`：mv 会换 inode，Rust 侧若还持有旧 fd，
# 后续写入会全部落进已被改名的那份（.1），主日志看起来"停止增长"，
# 备份却无限膨胀——恰好是这次要消灭的现象。
set_desc() {
    _cur=$(grep -m1 '^description=' "$MODDIR/module.prop" 2>/dev/null | cut -d= -f2-)
    [ "$_cur" = "$1" ] && return 0
    grep -v '^description=' "$MODDIR/module.prop" > "$MODDIR/.module.prop.tmp" 2>/dev/null || return 0
    printf 'description=%s\n' "$1" >> "$MODDIR/.module.prop.tmp"
    chmod 0644 "$MODDIR/.module.prop.tmp" 2>/dev/null
    mv -f "$MODDIR/.module.prop.tmp" "$MODDIR/module.prop" 2>/dev/null
}

rotate_log() {
    [ -f "$1" ] || return 0
    _sz=$(stat -c %s "$1" 2>/dev/null || echo 0)
    [ "$_sz" -gt "$LOG_MAX" ] || return 0
    cp -f "$1" "$1.1" 2>/dev/null
    : > "$1" 2>/dev/null
}

# ---- 存活判断 ----------------------------------------------------------------
# 三段式：kill -0 确认 pid 存在（内建，零 fork）→ /proc/<pid> 属主必须是 root →
# /proc/<pid>/cmdline 核对身份。
# 只看 kill -0 会被 PID 复用骗过去 —— 上一个实例退出后 pid 被系统分给别的进程，
# pidfile 里的旧号仍"活着"，supervisor 于是永远不再拉起真正的守护。
# v0.1-beta5 红队 P1：这正是"守护挂了却显示运行中"的根因。
# v0.1-beta6 红队 P2-D：cmdline 本身也是可伪造的。App（uid >= 10000）fork 一个子进程、
# 把 argv[0] 改成 "zl_companion" / "bin/zloader"，kill -0 与 cmdline 两道全过 ——
# supervisor 于是认为守护还活着，永远不再拉起真的那个（一次开机即失注入，纯 DoS）。
# /proc/<pid> 目录的属主就是进程真实 uid，由内核填，App 改不了；而本模块的守护
# 一律由 root 拉起，uid 必然是 0。这一条把伪造面直接封死。
# 正常路径每轮 3 个 fork（stat + tr + grep），仍然没有 pgrep 全表扫描。
alive_pid() {
    [ -f "$1" ] || return 1
    _ap=""
    read -r _ap < "$1" 2>/dev/null
    [ -n "$_ap" ] || return 1
    [ "$_ap" -gt 1 ] 2>/dev/null || return 1
    kill -0 "$_ap" 2>/dev/null || return 1
    [ "$(stat -c %u "/proc/$_ap" 2>/dev/null)" = "0" ] || return 1
    [ -z "$2" ] && return 0
    tr '\000' ' ' < "/proc/$_ap/cmdline" 2>/dev/null | grep -q "$2"
}

# pgrep 兜底捞 PID 时同样只认 root（P2-D）。pgrep 自己只看命令行，一条
# `exec -a zl_companion sleep 9999` 就能骗到它；这里逐 pid 复核属主。
root_pid_from() {
    for _rp in $(pgrep -f "$1" 2>/dev/null); do
        if [ "$(stat -c %u "/proc/$_rp" 2>/dev/null)" = "0" ]; then
            echo "$_rp"
            return 0
        fi
    done
    return 1
}

if [ "$1" = "--supervise" ]; then
    [ -f /sys/fs/cgroup/cgroup.procs ] && echo $$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null
    [ -f /dev/cpuset/cgroup.procs ] && echo $$ > /dev/cpuset/cgroup.procs 2>/dev/null
    [ -f /dev/stune/cgroup.procs ] && echo $$ > /dev/stune/cgroup.procs 2>/dev/null
    [ -f /sys/fs/cgroup/freezer/cgroup.procs ] && echo $$ > /sys/fs/cgroup/freezer/cgroup.procs 2>/dev/null
    mkdir -p "$LOCK" 2>/dev/null
    echo $$ > "$LOCK/pid"
    echo "===== $(date '+%m-%d %H:%M:%S') zloader_core supervisor pid=$$ 启动 =====" >> "$LOG"

    # 单一低频主循环：companion / zloader / inotifyd 的存活检查全部收在这里，
    # 30s 一轮。以前是三个独立 while true（10s / 15s / 30s），每分钟十几次
    # pgrep + fork，既唤醒了 CPU 又给日志刷了噪声。
    while true; do
        [ -e "$MODDIR/disable" ] && exit 0

        # 每轮先看日志体积，任何阶段都受控
        rotate_log "$LOG"
        rotate_log "$VARDIR/zloader.out"
        rotate_log "$VARDIR/inject.log"
        rotate_log "$VARDIR/companion.out"

        # 开机未完成：5s 一探，只做这一件事，不碰任何守护
        if [ "$(getprop sys.boot_completed)" != "1" ]; then
            "$SLEEP" 5
            continue
        fi

        # 1) 开机完成后一次性热重载（post-fs-data 阶段第三方 App 的 UID 还没解析出来，
        #    那时同步等于白做；boot_reloaded 保证每次开机只做一次）
        if [ ! -e "$VARDIR/boot_reloaded" ]; then
            rm -f "$VARDIR/trying"
            touch "$VARDIR/boot_reloaded"
            # v0.2.0 boot_guard：开机确认完成，清零连续失败计数并撤销告警标记
            echo 0 > "$VARDIR/boot_guard.cnt"
            rm -f "$VARDIR/boot_guard.tripped"
            echo "$(date '+%m-%d %H:%M:%S') boot completed; auto-syncing scope (hot-reload, no restart)" >> "$LOG"
            "$SLEEP" 3
            # 只需 zl_scope_sync 重写 allow.list，zloader 内置热更新会自行检测变更
            [ -x "$MODDIR/bin/zl_scope_sync" ] && "$MODDIR/bin/zl_scope_sync" >> "$LOG" 2>&1
        fi

        # 2) companion：常驻提供 getModuleDir 的 root 代理与第三方模块通道。
        #    连续 3 次拉起失败只延长退避，绝不写 skip 永久停摆。
        # beta9: 临时档位若 standalone 已持有 companion，则本循环不再重复拉起。
        if [ "$RUNTIME_MODE" = persistent ] || ! alive_pid "$VARDIR/standalone_companion.pid" "zl_companion"; then
        if ! alive_pid "$VARDIR/companion.pid" "zl_companion"; then
            _cp=$(root_pid_from '[z]l_companion')
            if [ -n "$_cp" ]; then
                # 本模块的老实例：补写 pidfile，下一轮起走零 fork 路径
                echo "$_cp" > "$VARDIR/companion.pid"
            else
                _now=$(date +%s)
                _last=$(cat "$VARDIR/companion_last" 2>/dev/null || echo 0)
                if [ $((_now - _last)) -ge 30 ]; then
                    echo "$_now" > "$VARDIR/companion_last"
                    _lsp=/dev/zloader-lsposed
                    [ -d "$_lsp" ] || _lsp=/debug_ramdisk/zloader-lsposed
                    if [ -d "$_lsp" ]; then
                        setsid "$MODDIR/bin/zl_companion" </dev/null >>"$VARDIR/companion.out" 2>&1 &
                        echo $! > "$VARDIR/companion.pid"
                        "$SLEEP" 1
                        # setsid 在部分 toybox/busybox 上会二次 fork，$! 只是中间进程。
                        # 核一次身份，对不上就用 pgrep 捞一次真实 pid —— 只在启动路径，
                        # 不进主循环，主循环仍然看不到 pgrep。
                        if ! alive_pid "$VARDIR/companion.pid" "zl_companion"; then
                            _cp=$(root_pid_from '[z]l_companion')
                            [ -n "$_cp" ] && echo "$_cp" > "$VARDIR/companion.pid"
                        fi
                        "$SLEEP" 2
                        if ! alive_pid "$VARDIR/companion.pid" "zl_companion"; then
                            _f=$(cat "$VARDIR/companion_fails" 2>/dev/null || echo 0)
                            _f=$((_f + 1))
                            echo "$_f" > "$VARDIR/companion_fails"
                            if [ "$_f" -ge 3 ]; then
                                echo "! zl_companion 连续 3 次拉起失败，退避 60s 后继续重试" >> "$LOG"
                                echo 0 > "$VARDIR/companion_fails"
                                "$SLEEP" 60
                            fi
                        else
                            echo 0 > "$VARDIR/companion_fails"
                        fi
                    fi
                fi
            fi
        fi
        fi

        # 3) zloader：先让路给 WebUI 的显式热重载，避免双实例
        # beta9: 临时档位若 standalone 已持有 zloader，则本循环不再拉起第二实例。
        if [ "$RUNTIME_MODE" = persistent ] || ! alive_pid "$VARDIR/standalone_zloader.pid" "bin/zloader"; then
        if [ ! -d "$VARDIR/reload.lock" ]; then
            if alive_pid "$VARDIR/zloader.pid" "bin/zloader"; then
                # 顺手把跑在 App cgroup 里的实例迁回根组，防被 freezer 整组冻住。
                # 只处理 pidfile 里那个已核过身份的 pid —— 旧实现每轮 pgrep 全表扫描，
                # 30 秒一次纯属白烧 CPU（红队 P1：常规路径必须零 pgrep）。
                _zp=$(cat "$VARDIR/zloader.pid" 2>/dev/null)
                if [ -n "$_zp" ] && grep -q '/uid_' "/proc/$_zp/cgroup" 2>/dev/null; then
                    [ -f /sys/fs/cgroup/cgroup.procs ] && echo "$_zp" > /sys/fs/cgroup/cgroup.procs 2>/dev/null
                fi
            elif [ -n "$(root_pid_from '[b]in/zloader')" ]; then
                # 老实例（pidfile 缺失或身份对不上）：补写一次，下一轮起走快路径
                _zp=$(root_pid_from '[b]in/zloader')
                [ -n "$_zp" ] && echo "$_zp" > "$VARDIR/zloader.pid"
            else
                _now=$(date +%s)
                _last=$(cat "$VARDIR/zloader_last" 2>/dev/null || echo 0)
                if [ $((_now - _last)) -ge 30 ]; then
                    echo "$_now" > "$VARDIR/zloader_last"
                    _lsp=/dev/zloader-lsposed
                    [ -f "$_lsp/liblsposed_loader.so" ] || _lsp=/debug_ramdisk/zloader-lsposed
                    if [ -f "$_lsp/liblsposed_loader.so" ]; then
                        export ZLB_NOLOAD=1
                        setsid "$MODDIR/bin/zloader" "$_lsp/liblsposed_loader.so" </dev/null >>"$VARDIR/zloader.out" 2>&1 &
                        _new=$!
                        echo "$_new" > "$VARDIR/zloader.pid"
                        echo "===== $(date '+%m-%d %H:%M:%S') zloader supervised start pid=$_new =====" >> "$LOG"
                        "$SLEEP" 1
                        # 同 companion：setsid 可能二次 fork，核身份后兜底捞一次
                        if ! alive_pid "$VARDIR/zloader.pid" "bin/zloader"; then
                            _zp=$(root_pid_from '[b]in/zloader')
                            [ -n "$_zp" ] && echo "$_zp" > "$VARDIR/zloader.pid"
                        fi
                        "$SLEEP" 4
                    fi
                fi
            fi
        fi
        fi

        # 4) inotifyd：等 boot 完成且 Vector 配置目录就绪再起，否则它会立刻退出且不重试
        if [ -d /data/adb/lspd/config ]; then
            if ! alive_pid "$VARDIR/inotifyd.pid" "on_scope_change.sh"; then
                _ip=$(root_pid_from '[i]notifyd.*on_scope_change.sh')
                if [ -n "$_ip" ]; then
                    echo "$_ip" > "$VARDIR/inotifyd.pid"
                else
                    # 掩码 cwy：c(IN_MODIFY) 补 WAL 长连接的写入事件，只靠 w/y 会漏
                    setsid inotifyd "$MODDIR/bin/on_scope_change.sh" /data/adb/lspd/config:cwy </dev/null >>"$LOG" 2>&1 &
                    echo $! > "$VARDIR/inotifyd.pid"
                    "$SLEEP" 1
                    if ! alive_pid "$VARDIR/inotifyd.pid" "on_scope_change.sh"; then
                        _ip=$(root_pid_from '[i]notifyd.*on_scope_change.sh')
                        [ -n "$_ip" ] && echo "$_ip" > "$VARDIR/inotifyd.pid"
                    fi
                    echo "$(date '+%m-%d %H:%M:%S') scope-watch: inotifyd started" >> "$LOG"
                fi
            fi
        fi


        # Dynamic module.prop status (Zygisk-Next style)
        _lsp_d=/dev/zloader-lsposed
        [ -d "$_lsp_d" ] || _lsp_d=/debug_ramdisk/zloader-lsposed
        _mc=0
        for _mf in "$_lsp_d"/modules/*.so; do
            [ -f "$_mf" ] && _mc=$((_mc + 1))
        done
        _mode=tracepoint
        [ -f "$VARDIR/use_uprobe.flag" ] && _mode=uprobe
        if alive_pid "$VARDIR/zloader.pid" "bin/zloader" && alive_pid "$VARDIR/companion.pid" "zl_companion"; then
            set_desc "[✅ Active | $_mode] Zygisk API v4/v5 runtime loaded ($_mc modules). Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
        else
            set_desc "[❌ Stopped] Daemon not running (retrying); runtime inactive. Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
        fi

        "$SLEEP" 30
    done
fi

[ -e "$MODDIR/disable" ] && exit 0

# beta9: 临时档位下若 start_standalone.sh 已接管，避免再起一套 supervisor。
if [ "$RUNTIME_MODE" != persistent ] && [ -f "$VARDIR/standalone.active" ]; then
    exit 0
fi

if [ -f "$LOCK/pid" ]; then
    OLD=$(cat "$LOCK/pid" 2>/dev/null)
    # 同样防 PID 复用：pid 活着、属主是 root 且 cmdline 不是 service.sh，说明是别人的进程
    # （P2-D：属主核验同样必要 —— App 伪造 argv[0]=service.sh 就能让 supervisor 永不启动）
    if [ -n "$OLD" ] && kill -0 "$OLD" 2>/dev/null \
        && [ "$(stat -c %u "/proc/$OLD" 2>/dev/null)" = "0" ] \
        && tr '\000' ' ' < "/proc/$OLD/cmdline" 2>/dev/null | grep -q 'service.sh'; then
        exit 0
    fi
fi

mkdir -p "$LOCK" 2>/dev/null
setsid sh "$MODDIR/service.sh" --supervise </dev/null >>"$LOG" 2>&1 &
"$SLEEP" 1
exit 0
