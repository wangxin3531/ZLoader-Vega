#!/system/bin/sh
umask 022
MODDIR=${0%/*}
cd "$MODDIR" || exit 0

LOG=/data/adb/zloader-vector.log
VARDIR=${ZLOADER_VARDIR:-/data/adb/zloader-vector}
export ZLOADER_MODDIR="$MODDIR" ZLOADER_VARDIR="$VARDIR"
SLEEP=/system/bin/sleep
LOCK="$VARDIR/supervisor.lock"
mkdir -p "$VARDIR"

# beta9: 统一环境探测。常驻 Root 的 VARDIR / LOCK 已在上面按原默认值设好，
# 常驻路径的守护逻辑保持不变；仅临时档位让位给 start_standalone.sh 的 PID 文件。
if [ -f "$MODDIR/bin/env_detect.sh" ]; then
    . "$MODDIR/bin/env_detect.sh"
fi
RUNTIME_MODE=${RUNTIME_MODE:-persistent}

# v0.5.0：与 post-fs-data/start_standalone/reload/soft_reboot 共用公共 helper。
# 重复的 set_desc / alive_pid / root_pid_from 已删除，减少维护面。
. "$MODDIR/bin/common_lib.sh"

# v0.6.0：作用域镜像收口到 `zloader --stage --mirror-only`（v0.5.7 实机 1.76 ms）。
# 二进制不可用时直接跳过：持久化真源仍是 VARDIR/scopes，不再保留 Shell 复制实现。
if [ -x "$MODDIR/bin/zloader" ]; then
    _svc_lsp=/dev/zloader-lsposed
    [ -d "$_svc_lsp" ] || _svc_lsp=/debug_ramdisk/zloader-lsposed
    "$MODDIR/bin/zloader" --stage --mirror-only --vardir "$VARDIR" --lspdir "$_svc_lsp" >>"$LOG" 2>&1
fi

# v0.6.0：日志策略解析与轮转收口到 `zloader --rotate-logs`，语义不变：
# max_kb=0|128|256|512（0=关闭），keep_backup=0|1（0=原地保 120 行尾部并清 .1）。
rotate_all_logs() {
    [ -x "$MODDIR/bin/zloader" ] || return 0
    "$MODDIR/bin/zloader" --rotate-logs --vardir "$VARDIR" >/dev/null 2>&1
}

# pgrep 兜底捞 PID 时同样只认 root（P2-D）。pgrep 自己只看命令行，一条
# `exec -a zl_companion sleep 9999` 就能骗到它；这里逐 pid 复核属主。


# v0.3.1：supervisor 原子互斥锁。mkdir 本身是原子操作，抢占失败者必须
# 复核锁内 pid 是否真的是存活的 root supervisor（uid 0 + cmdline），
# 只有确认陈旧死锁才清理重试；绝不无条件 rm -rf 后重建。
supervisor_lock_alive() {
    [ -f "$LOCK/pid" ] || return 1
    _sl=""
    read -r _sl < "$LOCK/pid" 2>/dev/null
    [ -n "$_sl" ] || return 1
    [ "$_sl" -gt 1 ] 2>/dev/null || return 1
    kill -0 "$_sl" 2>/dev/null || return 1
    [ "$(stat -c %u "/proc/$_sl" 2>/dev/null)" = "0" ] || return 1
    tr '\000' ' ' < "/proc/$_sl/cmdline" 2>/dev/null | grep -q 'service.sh' || return 1
    return 0
}

acquire_supervisor_lock() {
    _al=0
    while [ "$_al" -lt 3 ]; do
        if mkdir "$LOCK" 2>/dev/null; then
            echo $$ > "$LOCK/pid"
            return 0
        fi
        if supervisor_lock_alive; then
            return 1
        fi
        # 锁目录存在但 pid 已死 / 非 root / cmdline 不符 → 陈旧锁，清掉重试。
        rm -rf "$LOCK" 2>/dev/null
        _al=$((_al + 1))
    done
    return 1
}

# 模块列表简介：只读 runtime_state 与守护 pidfile，不触发任何拉起动作。
# 启动路径在 zloader 就绪后立即调用一次，主循环每 30s 再刷新，避免模块管理器
# 首个轮询周期内一直显示静态/过期描述。
update_desc() {
    _lsp_d=/dev/zloader-lsposed
    [ -d "$_lsp_d" ] || _lsp_d=/debug_ramdisk/zloader-lsposed
    _mc=0
    for _mf in "$_lsp_d"/modules/*.so; do
        [ -f "$_mf" ] && _mc=$((_mc + 1))
    done
    _mode=tracepoint
    _loader=default
    _circuit=0
    _scope=0
    _crash=0
    if [ -f "$VARDIR/runtime_state" ]; then
        _mode=$(grep -m1 '^mode=' "$VARDIR/runtime_state" 2>/dev/null | cut -d= -f2-)
        _loader=$(grep -m1 '^loader_mode=' "$VARDIR/runtime_state" 2>/dev/null | cut -d= -f2-)
        _circuit=$(grep -m1 '^circuit_open=' "$VARDIR/runtime_state" 2>/dev/null | cut -d= -f2-)
        _scope=$(grep -m1 '^scope_count=' "$VARDIR/runtime_state" 2>/dev/null | cut -d= -f2-)
        _crash=$(grep -m1 '^crash_count=' "$VARDIR/runtime_state" 2>/dev/null | cut -d= -f2-)
    fi
    case "$_mode" in
        fexit|kretprobe|tracepoint|uprobe|uprobe_fallback) ;;
        *) _mode=tracepoint ;;
    esac
    # 兼容旧状态：runtime_state 尚未落盘时，用 trigger_mode 兜底。
    if [ ! -f "$VARDIR/runtime_state" ] && [ -f "$VARDIR/trigger_mode" ]; then
        _trig=$(cat "$VARDIR/trigger_mode" 2>/dev/null)
        case "$_trig" in fexit|kretprobe|tracepoint|uprobe|uprobe_fallback) _mode=$_trig ;; esac
    fi
    case "$_loader" in
        default|elf_loader) ;;
        *) _loader=default ;;
    esac
    case "$_circuit" in 0|1) ;; *) _circuit=0 ;; esac
    case "$_scope" in ''|*[!0-9]*) _scope=0 ;; esac
    case "$_crash" in ''|*[!0-9]*) _crash=0 ;; esac
    if [ "$_mode" = "tracepoint" ] && [ -f "$VARDIR/use_uprobe.flag" ]; then
        _mode=uprobe
    fi
    # v0.3.1：单守护只认 zloader.pid + 内置 broker socket；不再看 companion.pid。
    _broker=0
    [ -S "$VARDIR/companion_broker.sock" ] && _broker=1
    [ -S "$_lsp_d/companion.sock" ] && _broker=1
    if [ "$_circuit" = "1" ]; then
        set_desc "[⛔ Circuit Open | $_mode/$_loader] paused after $_crash zygote crashes; scope=$_scope, modules=$_mc"
    elif alive_pid "$VARDIR/zloader.pid" "zloader" && [ "$_broker" = "1" ]; then
        set_desc "[✅ Active | $_mode/$_loader] single-daemon eBPF injection · broker=ok · modules=$_mc · scope=$_scope · crash=$_crash"
    else
        set_desc "[❌ Stopped | $_mode/$_loader] zloader or broker down (retrying) · modules=$_mc · scope=$_scope"
    fi
}

if [ "$1" = "--supervise" ]; then
    [ -f /sys/fs/cgroup/cgroup.procs ] && echo $$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null
    [ -f /dev/cpuset/cgroup.procs ] && echo $$ > /dev/cpuset/cgroup.procs 2>/dev/null
    [ -f /dev/stune/cgroup.procs ] && echo $$ > /dev/stune/cgroup.procs 2>/dev/null
    [ -f /sys/fs/cgroup/freezer/cgroup.procs ] && echo $$ > /sys/fs/cgroup/freezer/cgroup.procs 2>/dev/null
    if ! acquire_supervisor_lock; then
        echo "SUPERVISOR_LOCK_BUSY"
        exit 0
    fi
    trap 'rm -rf "$LOCK"' EXIT INT TERM
    echo "===== $(date '+%m-%d %H:%M:%S') zloader_core supervisor pid=$$ 启动 =====" >> "$LOG"

    # 单一低频主循环：companion / zloader / inotifyd 的存活检查全部收在这里，
    # 30s 一轮。以前是三个独立 while true（10s / 15s / 30s），每分钟十几次
    # pgrep + fork，既唤醒了 CPU 又给日志刷了噪声。
    while true; do
        [ -e "$MODDIR/disable" ] && exit 0
        [ -f "$VARDIR/integrity.tripped" ] && exit 0
        if [ -f "$VARDIR/zloader.exit" ] && grep -q 'reason=integrity_fuse_tripped' "$VARDIR/zloader.exit" 2>/dev/null; then
            exit 0
        fi

        # 每轮重读日志策略并按策略轮转（原生单进程，零 stat/tail/cut fork）
        rotate_all_logs

        # 开机未完成：5s 一探，只做这一件事，不碰任何守护
        if [ "$(getprop sys.boot_completed)" != "1" ]; then
            "$SLEEP" 5
            continue
        fi

        # v0.6.2-114 R0-2：冷开机 zygote64 低 PID 只读快照独立于 boot_reloaded，
        # 由 post-fs-data 清空标记；每轮开机只采样一次，已存在快照时不覆盖。
        if [ ! -e "$VARDIR/cold_zygote.pid" ] && [ ! -e "$VARDIR/cold_zygote.done" ]; then
            _czp=""
            for _cz in $(pidof zygote64 2>/dev/null); do _czp=$_cz; break; done
            case "$_czp" in ''|*[!0-9]*) _czp="" ;; esac
            if [ -n "$_czp" ] && [ "$_czp" -lt 4000 ]; then
                echo "$_czp" > "$VARDIR/cold_zygote.pid" 2>/dev/null
                echo "$(date '+%m-%d %H:%M:%S') cold_zygote.pid=$_czp (zygote64 < 4000)" >> "$LOG"
            fi
            touch "$VARDIR/cold_zygote.done" 2>/dev/null || :
        fi

        # 1) 开机完成后一次性热重载（post-fs-data 阶段第三方 App 的 UID 还没解析出来，
        #    那时同步等于白做；boot_reloaded 保证每次开机只做一次）
        if [ ! -e "$VARDIR/boot_reloaded" ]; then
            rm "$VARDIR/trying" 2>/dev/null || :
            touch "$VARDIR/boot_reloaded"
            # v0.2.0 boot_guard：开机确认完成，清零连续失败计数并撤销告警标记
            echo 0 > "$VARDIR/boot_guard.cnt"
            rm "$VARDIR/boot_guard.tripped" "$VARDIR/watchdog_fired" 2>/dev/null || :
            echo "$(date '+%m-%d %H:%M:%S') boot completed; auto-syncing scope (hot-reload, no restart)" >> "$LOG"
            "$SLEEP" 3
            # 只需 zl_scope_sync 重写 allow.list，zloader 内置热更新会自行检测变更
            [ -x "$MODDIR/bin/zl_scope_sync" ] && "$MODDIR/bin/zl_scope_sync" >> "$LOG" 2>&1
        fi

        # 1.5 v0.2.8 late-load 自愈：开机完成而 staging/loader 缺失时，
        #     由 reload 脚本幂等重建 loader、payload、enabled list 并拉起 zloader。
        #     30s 退避，避免 staging 持续不可写时每轮 fork 重试。
        _lsp=/dev/zloader-lsposed
        [ -f "$_lsp/liblsposed_loader.so" ] || _lsp=/debug_ramdisk/zloader-lsposed
        _boot_ready=0
        [ -f "$VARDIR/boot_stage_ok" ] && _boot_ready=1
        [ -f "$VARDIR/late_stage_ok" ] && _boot_ready=1
        if { [ ! -f "$_lsp/liblsposed_loader.so" ] || [ "$_boot_ready" = "0" ]; } && [ ! -d "$VARDIR/reload.lock" ]; then
            _now=$(date +%s)
            _last=$(cat "$VARDIR/late_stage_last" 2>/dev/null || echo 0)
            if [ $((_now - _last)) -ge 30 ]; then
                echo "$_now" > "$VARDIR/late_stage_last"
                echo "$(date '+%m-%d %H:%M:%S') late-load: staging missing, rebuild and start" >> "$LOG"
                ZLB_LATE_LOAD=1 "$MODDIR/bin/reload_zloader.sh" >> "$LOG" 2>&1
                update_desc
            fi
        fi

        # 2) v0.3.1 单守护：broker / module dir / fork worker 全在 zloader 内，
        #    不再单独拉起或判活 zl_companion。旧进程只在 post-fs-data 升级清理时杀掉。
        #    这里仅检查 zloader 的 broker socket 是否已就绪，供 update_desc 展示。

        # 3) zloader：先让路给 WebUI 的显式热重载，避免双实例
        # beta9: 临时档位若 standalone 已持有 zloader，则本循环不再拉起第二实例。
        if [ "$RUNTIME_MODE" = persistent ] || ! alive_pid "$VARDIR/standalone_zloader.pid" "zloader"; then
        if [ ! -d "$VARDIR/reload.lock" ]; then
            if alive_pid "$VARDIR/zloader.pid" "zloader"; then
                # 顺手把跑在 App cgroup 里的实例迁回根组，防被 freezer 整组冻住。
                # 只处理 pidfile 里那个已核过身份的 pid —— 旧实现每轮 pgrep 全表扫描，
                # 30 秒一次纯属白烧 CPU（红队 P1：常规路径必须零 pgrep）。
                _zp=$(cat "$VARDIR/zloader.pid" 2>/dev/null)
                if [ -n "$_zp" ] && grep -q '/uid_' "/proc/$_zp/cgroup" 2>/dev/null; then
                    [ -f /sys/fs/cgroup/cgroup.procs ] && echo "$_zp" > /sys/fs/cgroup/cgroup.procs 2>/dev/null
                fi
            elif [ -n "$(zloader_all_pids)" ]; then
                # 老实例（pidfile 缺失或身份对不上）：补写一次，下一轮起走快路径
                _zp=""; for _zp in $(zloader_all_pids); do break; done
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
                        ZLOADER_MODDIR="$MODDIR" ZLOADER_VARDIR="$VARDIR" setsid "$MODDIR/bin/zloader" "$_lsp/liblsposed_loader.so" </dev/null >>"$VARDIR/zloader.out" 2>&1 &
                        _new=$!
                        echo "$_new" > "$VARDIR/zloader.pid"
                        echo "===== $(date '+%m-%d %H:%M:%S') zloader supervised start pid=$_new =====" >> "$LOG"
                        "$SLEEP" 1
                        # 同 companion：setsid 可能二次 fork，核身份后兜底捞一次
                        if ! alive_pid "$VARDIR/zloader.pid" "zloader"; then
                            _zp=""; for _zp in $(zloader_all_pids); do break; done
                            [ -n "$_zp" ] && echo "$_zp" > "$VARDIR/zloader.pid"
                        fi
                        "$SLEEP" 4
                        if [ -e "$MODDIR/disable" ] || [ -f "$VARDIR/integrity.tripped" ]; then exit 0; fi
                        if [ -f "$VARDIR/zloader.exit" ] && grep -q 'reason=integrity_fuse_tripped' "$VARDIR/zloader.exit" 2>/dev/null; then exit 0; fi
                        update_desc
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
        update_desc

        "$SLEEP" 30
    done
fi

[ -e "$MODDIR/disable" ] && exit 0

# beta9: 临时档位下若 start_standalone.sh 已接管，避免再起一套 supervisor。
if [ "$RUNTIME_MODE" != persistent ] && [ -f "$VARDIR/standalone.active" ]; then
    exit 0
fi

# v0.3.1：启动前只做一次锁检查；真正的互斥由 --supervise 里的原子 mkdir 决定，
# 即使这里并发多启动一次，也只会有一个 supervisor 抢到锁，其余立即退出。
if [ -d "$LOCK" ]; then
    if supervisor_lock_alive; then
        exit 0
    fi
    rm -rf "$LOCK" 2>/dev/null
fi

# v0.6.0：早启动漏注自检 —— 只跑一次，跑完退出，不留任何轮询线程。
# 30 秒是等 media.module 真正起来的下限；提前跑会把"还没起"误判成"漏注"。
if [ -x "$MODDIR/bin/early_boot_check.sh" ]; then
    ( "$SLEEP" 30; ZLOADER_VARDIR="$VARDIR" sh "$MODDIR/bin/early_boot_check.sh" ) </dev/null >>"$LOG" 2>&1 &
fi

setsid sh "$MODDIR/service.sh" --supervise </dev/null >>"$LOG" 2>&1 &
"$SLEEP" 1
exit 0
