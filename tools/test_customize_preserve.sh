#!/system/bin/sh
# v0.3.5 任务 A 宿主机回归：覆盖安装保留、旧目录迁移、全新安装三条路径。
# 只截取 customize.sh 中 boot_guard 重置 + v0.3.5 保留段，替换硬编码路径后在
# 临时目录执行；不依赖 Magisk，不触碰宿主机 /data。
set -u

ROOT=${1:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}
SRC="$ROOT/module/zloader/customize.sh"
PFD="$ROOT/module/zloader/post-fs-data.sh"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/zl_preserve.XXXXXX") || exit 1
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

fail() {
    echo "FAIL: $*"
    exit 1
}

pass=0
ok() {
    pass=$((pass + 1))
    echo "PASS: $*"
}

# 截取从 VAR_DIR 定义到 p10 收口之前的安装逻辑。
sed -n '/^VAR_DIR=/,/^# p10 收口/p' "$SRC" | sed '$d' > "$TMP/block.sh"
[ -s "$TMP/block.sh" ] || fail "无法截取 customize.sh 保留段"

ui_print() { echo "$*" >&2; }
set_perm() { :; }

run_case() {
    _case=$1
    _var=$2
    _old=$3
    mkdir -p "$TMP/$_case"
    sed -e "s#/data/adb/zloader-vector#$TMP/$_case/var#g" \
        -e "s#/data/adb/modules/zloader_core/config#$TMP/$_case/old#g" \
        "$TMP/block.sh" > "$TMP/$_case/run.sh"
    (
        VAR_DIR="$TMP/$_case/var"
        OLD_CONFIG="$TMP/$_case/old"
        . "$TMP/$_case/run.sh"
    ) > "$TMP/$_case/out.log" 2>&1 || fail "$_case 执行失败"
}

# 场景 1：覆盖安装。已有文件必须字节级不变；旧目录只补齐缺失项。
case1="$TMP/upgrade"
mkdir -p "$case1/var/scopes" "$case1/old/scopes"
printf '# keep me\ncom.example.app\nuid:10086\n' > "$case1/var/allow.list"
printf 'com.example.deny\n' > "$case1/var/deny.list"
printf 'com.example.mod\n' > "$case1/var/enabled_modules.list"
printf 'demo.scope\n' > "$case1/var/scopes/demo.list"
: > "$case1/var/use_system_linker.flag"
: > "$case1/var/force_uprobe.flag"
printf 'old-only\n' > "$case1/old/zn_modules.list"
printf 'migrated.scope\n' > "$case1/old/scopes/migrated.list"
printf 'must-not-overwrite\n' > "$case1/old/allow.list"
printf '1\n' > "$case1/var/boot_guard.cnt"
: > "$case1/var/boot_guard.tripped"
: > "$case1/var/watchdog_fired"
: > "$case1/var/trying"
sha_before=$(sha256sum "$case1/var/allow.list" | cut -d' ' -f1)
run_case upgrade "$case1/var" "$case1/old"
allow_after=$(sha256sum "$case1/var/allow.list" | cut -d' ' -f1)
[ "$sha_before" = "$allow_after" ] || fail "allow.list 被改写"
printf 'com.example.deny\n' > "$TMP/expect_deny"
printf 'com.example.mod\n' > "$TMP/expect_enabled"
printf 'demo.scope\n' > "$TMP/expect_demo"
cmp -s "$case1/var/deny.list" "$TMP/expect_deny" || fail "deny.list 被改写"
cmp -s "$case1/var/enabled_modules.list" "$TMP/expect_enabled" || fail "enabled_modules.list 被改写"
cmp -s "$case1/var/scopes/demo.list" "$TMP/expect_demo" || fail "scopes/demo.list 被改写"
[ -f "$case1/var/zn_modules.list" ] || fail "zn_modules.list 未迁移"
grep -qx 'old-only' "$case1/var/zn_modules.list" || fail "zn_modules.list 内容不符"
[ -f "$case1/var/scopes/migrated.list" ] || fail "旧 scopes 未迁移"
[ ! -e "$case1/var/boot_guard.cnt" ] || fail "boot_guard.cnt 未清理"
[ ! -e "$case1/var/boot_guard.tripped" ] || fail "boot_guard.tripped 未清理"
[ ! -e "$case1/var/watchdog_fired" ] || fail "watchdog_fired 未清理"
[ ! -e "$case1/var/trying" ] || fail "trying 未清理"
grep -Fq 'Preserved existing scope:' "$case1/out.log" || fail "缺少保留回显"
grep -Fq 'allow.list: 3 entries' "$case1/out.log" || fail "allow.list 行数回显错误"
grep -Fq 'scopes/*.list: 2 file(s)' "$case1/out.log" || fail "scopes 数量回显错误"
ok "覆盖安装：已有配置零改写，缺失项迁移，boot_guard 清理"

# 场景 2：全新安装。不得写入 allow.list，且必须明确回显 Fresh install。
case2="$TMP/fresh"
mkdir -p "$case2/old"
run_case fresh "$case2/var" "$case2/old"
[ ! -f "$case2/var/allow.list" ] || fail "全新安装写入了 allow.list"
[ ! -f "$case2/var/enabled_modules.list" ] || fail "全新安装写入了 enabled_modules.list"
grep -Fq 'Fresh install: no existing scope found' "$case2/out.log" || fail "缺少全新安装回显"
ok "全新安装：不写脏数据，Fresh install 回显正确"

# 场景 3：仅旧目录迁移。旧文件全部补齐，来源可追溯。
case3="$TMP/migrate"
mkdir -p "$case3/old/scopes"
printf 'com.example.old\n' > "$case3/old/allow.list"
printf 'com.example.mod\n' > "$case3/old/enabled_modules.list"
: > "$case3/old/no_self_unload.flag"
printf 'legacy.scope\n' > "$case3/old/scopes/legacy.list"
run_case migrate "$case3/var" "$case3/old"
[ -f "$case3/var/allow.list" ] || fail "allow.list 未迁移"
[ -f "$case3/var/enabled_modules.list" ] || fail "enabled_modules.list 未迁移"
[ -f "$case3/var/no_self_unload.flag" ] || fail "no_self_unload.flag 未迁移"
[ -f "$case3/var/scopes/legacy.list" ] || fail "legacy scopes 未迁移"
cmp -s "$case3/var/allow.list" "$case3/old/allow.list" || fail "迁移后 allow.list 内容不符"
grep -Fq 'migrated 4' "$case3/out.log" || fail "迁移计数错误"
ok "旧目录迁移：4 个缺失文件按不覆盖原则补齐"

# 场景 4：post-fs-data 的 scopes 镜像只允许 VARDIR -> tmpfs，绝不允许把
# 模块目录 config/scopes 反向写回 VARDIR。
case4="$TMP/mirror"
mkdir -p "$case4/var/scopes" "$case4/mod/config/scopes" "$case4/lsp"
printf 'var-truth\n' > "$case4/var/scopes/demo.list"
printf 'module-old\n' > "$case4/mod/config/scopes/demo.list"
printf 'should-not-copy\n' > "$case4/mod/config/scopes/old.list"
sed -n '/^# 5.6b v0.3.5/,/^# 5.7/p' "$PFD" | sed '$d' > "$TMP/mirror.sh"
[ -s "$TMP/mirror.sh" ] || fail "无法截取 post-fs-data scopes 镜像段"
sed -e "s#/debug_ramdisk/zloader-lsposed#$case4/debug#g" "$TMP/mirror.sh" > "$TMP/mirror_run.sh"
sha_before=$(sha256sum "$case4/var/scopes/demo.list" | cut -d' ' -f1)
(
    VARDIR="$case4/var"
    LSPDIR="$case4/lsp"
    MODDIR="$case4/mod"
    LOG="$case4/post.log"
    chcon() { :; }
    . "$TMP/mirror_run.sh"
) > "$case4/out.log" 2>&1 || fail "scopes 镜像执行失败"
sha_after=$(sha256sum "$case4/var/scopes/demo.list" | cut -d' ' -f1)
[ "$sha_before" = "$sha_after" ] || fail "VARDIR scopes 被反向覆盖"
grep -qx 'var-truth' "$case4/var/scopes/demo.list" || fail "VARDIR demo 内容被改写"
[ ! -e "$case4/var/scopes/old.list" ] || fail "模块 config/scopes 泄漏回 VARDIR"
grep -qx 'var-truth' "$case4/lsp/scopes/demo.list" || fail "tmpfs 镜像未复制真源"
grep -q 'source=.*var/scopes' "$case4/out.log" || fail "镜像来源日志错误"
ok "post-fs-data：scopes 单向镜像，VARDIR 不被反向覆盖"

SA="$ROOT/module/zloader/start_standalone.sh"

# v0.4.0 启动方案优先级：boot_plan=uprobe 时自动导出；手动 force 开关优先。
sed -n '/^boot_plan_engine()/,/^}/p' "$SA" > "$TMP/plan_funcs.sh"
sed -n '/^apply_boot_plan_engine()/,/^}/p' "$SA" >> "$TMP/plan_funcs.sh"
[ -s "$TMP/plan_funcs.sh" ] || fail "无法截取 start_standalone 启动方案函数"

plan_u="$TMP/plan_uprobe"
mkdir -p "$plan_u"
printf 'RECOMMENDED_ENGINE=uprobe\n' > "$plan_u/boot_plan.conf"
(
    VARDIR="$plan_u"
    . "$TMP/plan_funcs.sh"
    apply_boot_plan_engine
    [ "${ZLOADER_FORCE_UPROBE:-}" = "1" ] || exit 1
) || fail "boot_plan=uprobe 未自动导出 ZLOADER_FORCE_UPROBE"
ok "start_standalone：boot_plan=uprobe 自动切档"

plan_f="$TMP/plan_force"
mkdir -p "$plan_f"
printf 'RECOMMENDED_ENGINE=uprobe\n' > "$plan_f/boot_plan.conf"
: > "$plan_f/force_uprobe.flag"
(
    VARDIR="$plan_f"
    . "$TMP/plan_funcs.sh"
    apply_boot_plan_engine
    [ -z "${ZLOADER_FORCE_UPROBE:-}" ] || exit 1
) || fail "手动 force_uprobe.flag 被 boot_plan 覆盖"
ok "start_standalone：手动 force_uprobe.flag 优先"

# v0.4.0 安装期完整门禁：用完整 customize.sh 在宿主临时目录跑，
# 路径按 case 替换，内核版本由 uname() 桩注入，不写宿主 /data。
run_full_case() {
    _fc=$1
    _fver=$2
    _fbpf=$3
    _fnodes=$4
    _fuprobe=$5
    _fcfg=${6:-}
    _ftrace=${7:-1}
    mkdir -p "$TMP/$_fc/var" "$TMP/$_fc/modules" "$TMP/$_fc/modpath"
    : > "$TMP/$_fc/runtime"
    chmod 0644 "$TMP/$_fc/runtime"
    : > "$TMP/$_fc/btf"
    if [ "$_fbpf" = "1" ]; then mkdir -p "$TMP/$_fc/bpf"; fi
    if [ "$_ftrace" = "1" ]; then mkdir -p "$TMP/$_fc/trace/events"; fi
    if [ -n "$_fcfg" ]; then
        printf '%s\n' "$_fcfg" | gzip > "$TMP/$_fc/config.gz"
    fi
    if [ "$_fnodes" = "1" ]; then
        mkdir -p "$TMP/$_fc/trace/events/sched" "$TMP/$_fc/trace/events/raw_syscalls"
        : > "$TMP/$_fc/trace/events/sched/sched_process_fork"
        : > "$TMP/$_fc/trace/events/raw_syscalls/sys_enter"
        : > "$TMP/$_fc/trace/events/raw_syscalls/sys_exit"
    fi
    if [ "$_fuprobe" = "1" ]; then : > "$TMP/$_fc/trace/uprobe_events"; fi
    sed -e "s#/data/adb/zloader-vector#$TMP/$_fc/var#g" \
        -e "s#/data/adb/modules#$TMP/$_fc/modules#g" \
        -e "s#/sys/fs/bpf#$TMP/$_fc/bpf#g" \
        -e "s#/system/lib64/libandroid_runtime.so#$TMP/$_fc/runtime#g" \
        -e "s#/sys/kernel/tracing#$TMP/$_fc/trace#g" \
        -e "s#/sys/kernel/debug/tracing#$TMP/$_fc/trace#g" \
        -e "s#/sys/kernel/btf/vmlinux#$TMP/$_fc/btf#g" \
        -e "s#/proc/config.gz#$TMP/$_fc/config.gz#g" \
        "$SRC" > "$TMP/$_fc/run.sh"
    (
        API=33
        ARCH=arm64
        MODPATH="$TMP/$_fc/modpath"
        KSU=true
        KSU_VER=SukiSU-Ultra
        ZLOADER_MODULES_DIR="$TMP/$_fc/modules"
        export ZLOADER_MODULES_DIR
        uname() { echo "$_fver"; }
        ui_print() { echo "$*" >&2; }
        abort() { echo "ABORT: $*" >&2; exit 1; }
        set_perm() { :; }
        . "$TMP/$_fc/run.sh"
    ) > "$TMP/$_fc/out.log" 2>&1
    echo $? > "$TMP/$_fc/rc"
}

# 新增 1：完整内核能力 → 生成 boot_plan，且不覆盖 force_uprobe.flag / allow.list。
f1="$TMP/full_gate"
mkdir -p "$f1/var"
printf 'com.example.app\n' > "$f1/var/allow.list"
: > "$f1/var/force_uprobe.flag"
sha_allow_before=$(sha256sum "$f1/var/allow.list" | cut -d' ' -f1)
sha_force_before=$(sha256sum "$f1/var/force_uprobe.flag" | cut -d' ' -f1)
run_full_case full_gate 6.1.128 1 1 1
[ "$(cat "$f1/rc")" = "0" ] || fail "完整内核应通过，rc=$(cat "$f1/rc")"
! grep -Fq '[FAIL]' "$f1/out.log" || fail "完整内核出现硬失败"
[ -f "$f1/var/boot_plan.conf" ] || fail "未生成 boot_plan.conf"
grep -qx 'ROOT_TYPE=sukisu' "$f1/var/boot_plan.conf" || fail "ROOT_TYPE 识别错误"
grep -qx 'KERNEL_VER=6.1.128' "$f1/var/boot_plan.conf" || fail "KERNEL_VER 错误"
grep -qx 'HAS_BPF=1' "$f1/var/boot_plan.conf" || fail "HAS_BPF 错误"
grep -qx 'HAS_BTF=1' "$f1/var/boot_plan.conf" || fail "HAS_BTF 错误"
grep -qx 'HAS_TRACEPOINT=1' "$f1/var/boot_plan.conf" || fail "HAS_TRACEPOINT 错误"
grep -qx 'RECOMMENDED_ENGINE=tracepoint' "$f1/var/boot_plan.conf" || fail "推荐引擎错误"
grep -qx 'BOOT_STRATEGY=persistent_post_fs' "$f1/var/boot_plan.conf" || fail "启动策略错误"
[ "$(stat -c %a "$f1/var/boot_plan.conf")" = "644" ] || fail "boot_plan.conf 权限不是 0644"
sha_allow_after=$(sha256sum "$f1/var/allow.list" | cut -d' ' -f1)
sha_force_after=$(sha256sum "$f1/var/force_uprobe.flag" | cut -d' ' -f1)
[ "$sha_allow_before" = "$sha_allow_after" ] || fail "allow.list 被安装期改写"
[ "$sha_force_before" = "$sha_force_after" ] || fail "force_uprobe.flag 被安装期改写"
ok "完整内核：boot_plan 生成，用户文件零改写"

# 新增 2：Linux 5.7 → 硬失败，不生成 boot_plan。
run_full_case old_kernel 5.7.0 1 1 1
[ "$(cat "$TMP/old_kernel/rc")" = "1" ] || fail "5.7 内核未 abort"
grep -q 'ABORT:' "$TMP/old_kernel/out.log" || fail "5.7 内核缺少 abort"
grep -q 'Linux 5.8' "$TMP/old_kernel/out.log" || fail "5.7 内核原因不明确"
[ ! -e "$TMP/old_kernel/var/boot_plan.conf" ] || fail "5.7 内核仍写了 boot_plan"
ok "旧内核：硬失败并给出 5.8 原因"

# 新增 3：缺 /sys/fs/bpf → 硬失败。
run_full_case no_bpf 6.1.128 0 1 1
[ "$(cat "$TMP/no_bpf/rc")" = "1" ] || fail "缺 BPF 未 abort"
grep -q 'ABORT:' "$TMP/no_bpf/out.log" || fail "缺 BPF 缺少 abort"
grep -q '挂载点' "$TMP/no_bpf/out.log" || fail "缺 BPF 原因不明确"
[ ! -e "$TMP/no_bpf/var/boot_plan.conf" ] || fail "缺 BPF 仍写了 boot_plan"
ok "缺 BPF：硬失败"

# 新增 4：tracepoint 与 uprobe 双缺 → 硬失败。
run_full_case no_engine 6.1.128 1 0 0
[ "$(cat "$TMP/no_engine/rc")" = "1" ] || fail "双引擎缺失未 abort"
grep -q 'ABORT:' "$TMP/no_engine/out.log" || fail "双引擎缺失缺少 abort"
grep -q '触发引擎' "$TMP/no_engine/out.log" || fail "双引擎缺失原因不明确"
[ ! -e "$TMP/no_engine/var/boot_plan.conf" ] || fail "双引擎缺失仍写了 boot_plan"
ok "双引擎缺失：硬失败"

# 实测返修 A：GKI 6.1 无 events/syscalls，仅 raw_syscalls 活体节点应判 tracepoint。
cfg_bpf='CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y'
run_full_case live_trace_cfg 6.1.128 1 1 0 "$cfg_bpf" 1
[ "$(cat "$TMP/live_trace_cfg/rc")" = "0" ] || fail "活体 tracefs 应通过，rc=$(cat "$TMP/live_trace_cfg/rc")"
! grep -Fq '[FAIL]' "$TMP/live_trace_cfg/out.log" || fail "活体 tracefs 被配置误杀"
[ ! -d "$TMP/live_trace_cfg/trace/events/syscalls" ] || fail "夹具不应伪造 events/syscalls"
grep -qx 'HAS_TRACEPOINT=1' "$TMP/live_trace_cfg/var/boot_plan.conf" || fail "HAS_TRACEPOINT 未置 1"
grep -qx 'RECOMMENDED_ENGINE=tracepoint' "$TMP/live_trace_cfg/var/boot_plan.conf" || fail "推荐引擎未保持 tracepoint"
ok "GKI 6.1 raw_syscalls 活体：无 events/syscalls 仍判 tracepoint"

# 实测返修 B：无 tracefs 且配置无 TRACEPOINTS/UPROBES → 硬阻断。
run_full_case no_trace_no_engine 6.1.128 1 0 0 "$cfg_bpf" 0
[ "$(cat "$TMP/no_trace_no_engine/rc")" = "1" ] || fail "无 tracefs 双引擎缺失未 abort"
grep -q 'ABORT:' "$TMP/no_trace_no_engine/out.log" || fail "无 tracefs 双引擎缺失缺少 abort"
grep -q '触发引擎' "$TMP/no_trace_no_engine/out.log" || fail "无 tracefs 双引擎缺失原因不明确"
[ ! -e "$TMP/no_trace_no_engine/var/boot_plan.conf" ] || fail "无 tracefs 双引擎缺失仍写 boot_plan"
ok "无 tracefs + 配置不支持：硬阻断"

# 实测返修 D：无 tracefs 时静态兜底改用 CONFIG_HAVE_SYSCALL_TRACEPOINTS。
cfg_tp='CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_TRACEPOINTS=y
CONFIG_HAVE_SYSCALL_TRACEPOINTS=y'
run_full_case cfg_tp_fallback 6.1.128 1 0 0 "$cfg_tp" 0
[ "$(cat "$TMP/cfg_tp_fallback/rc")" = "0" ] || fail "HAVE_SYSCALL_TRACEPOINTS 兜底未通过，rc=$(cat "$TMP/cfg_tp_fallback/rc")"
grep -qx 'HAS_TRACEPOINT=1' "$TMP/cfg_tp_fallback/var/boot_plan.conf" || fail "静态兜底 HAS_TRACEPOINT 未置 1"
grep -qx 'RECOMMENDED_ENGINE=tracepoint' "$TMP/cfg_tp_fallback/var/boot_plan.conf" || fail "静态兜底推荐引擎不是 tracepoint"
ok "无 tracefs：CONFIG_HAVE_SYSCALL_TRACEPOINTS 兜底为 tracepoint"

# 实测返修 E：仅旧 CONFIG_FTRACE_SYSCALLS 不再算 raw_syscalls 可用。
cfg_old='CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_TRACEPOINTS=y
CONFIG_FTRACE_SYSCALLS=y'
run_full_case cfg_old_syscall 6.1.128 1 0 0 "$cfg_old" 0
[ "$(cat "$TMP/cfg_old_syscall/rc")" = "1" ] || fail "旧 FTRACE_SYSCALLS 不应通过"
grep -q 'ABORT:' "$TMP/cfg_old_syscall/out.log" || fail "旧 FTRACE_SYSCALLS 缺少 abort"
[ ! -e "$TMP/cfg_old_syscall/var/boot_plan.conf" ] || fail "旧 FTRACE_SYSCALLS 仍写 boot_plan"
ok "无 tracefs：仅 CONFIG_FTRACE_SYSCALLS 被正确拒绝"

# 实测返修 C：persistent 默认 VARDIR；temp_root 与显式 VARDIR 语义保持。
sed -n '/^# v0.4.0 实测返修/,/^fi$/p' "$SA" > "$TMP/vardir_block.sh"
[ -s "$TMP/vardir_block.sh" ] || fail "无法截取 VARDIR 默认段"
(
    unset VARDIR
    RUNTIME_MODE=persistent
    MODDIR=/data/adb/modules/zloader_core
    . "$TMP/vardir_block.sh"
    [ "$VARDIR" = "/data/adb/zloader-vector" ] || exit 1
) || fail "persistent VARDIR 默认错误"
(
    unset VARDIR
    RUNTIME_MODE=temp_root
    MODDIR=/data/adb/modules/zloader_core
    . "$TMP/vardir_block.sh"
    [ "$VARDIR" = "$MODDIR/var" ] || exit 1
) || fail "temp_root VARDIR 默认错误"
(
    VARDIR=/custom/var
    RUNTIME_MODE=persistent
    MODDIR=/data/adb/modules/zloader_core
    . "$TMP/vardir_block.sh"
    [ "$VARDIR" = "/custom/var" ] || exit 1
) || fail "显式 VARDIR 被覆盖"
ok "start_standalone：persistent/temp_root/显式 VARDIR 正确"

echo "ALL PASS ($pass cases)"
