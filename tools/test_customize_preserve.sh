#!/system/bin/sh
# v0.3.5 任务 A 宿主机回归：覆盖安装保留、旧目录迁移、全新安装三条路径。
# 只截取 customize.sh 中 boot_guard 重置 + v0.3.5 保留段，替换硬编码路径后在
# 临时目录执行；不依赖 Magisk，不触碰宿主机 /data。
set -u

ROOT=${1:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}
SRC="$ROOT/module/zloader/customize.sh"
SRC_DIR="$ROOT/module/zloader"
ZLOADER_NO_AUTOSTART=1
export ZLOADER_NO_AUTOSTART
# 旧 29 项安装保留回归不准备 verify.sha256；只在本测试进程显式跳过。
ZLOADER_SKIP_VERIFY=1
export ZLOADER_SKIP_VERIFY
PFD="$ROOT/module/zloader/post-fs-data.sh"
COMMON="$ROOT/module/zloader/bin/common_lib.sh"
SERVICE="$ROOT/module/zloader/service.sh"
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
abort() { echo "ABORT: $*" >&2; exit 1; }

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
printf 'uid:10234\n' > "$case1/var/umount.list"
printf 'com.example.guard\n' > "$case1/var/umount_exclude.list"
printf 'custom\n' > "$case1/var/umount.mode"
printf 'uid:10000\n' > "$case1/old/umount.list"
printf 'off\n' > "$case1/old/umount.mode"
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
: > "$case1/var/zloader.exit"
sha_before=$(sha256sum "$case1/var/allow.list" | cut -d' ' -f1)
run_case upgrade "$case1/var" "$case1/old"
allow_after=$(sha256sum "$case1/var/allow.list" | cut -d' ' -f1)
[ "$sha_before" = "$allow_after" ] || fail "allow.list 被改写"
printf 'com.example.deny\n' > "$TMP/expect_deny"
printf 'com.example.mod\n' > "$TMP/expect_enabled"
printf 'demo.scope\n' > "$TMP/expect_demo"
printf 'uid:10234\n' > "$TMP/expect_umount"
printf 'com.example.guard\n' > "$TMP/expect_umount_exclude"
printf 'custom\n' > "$TMP/expect_umount_mode"
cmp -s "$case1/var/umount.list" "$TMP/expect_umount" || fail "umount.list 被改写或未保留"
cmp -s "$case1/var/umount_exclude.list" "$TMP/expect_umount_exclude" || fail "umount_exclude.list 被改写或未保留"
cmp -s "$case1/var/umount.mode" "$TMP/expect_umount_mode" || fail "umount.mode 被改写或未保留"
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
[ ! -e "$case1/var/zloader.exit" ] || fail "zloader.exit 未清理"
grep -Fq 'Preserved existing scope:' "$case1/out.log" || fail "缺少保留回显"
grep -Fq 'allow.list: 3 entries' "$case1/out.log" || fail "allow.list 行数回显错误"
grep -Fq 'umount.list: 1 entries' "$case1/out.log" || fail "umount.list 行数回显错误"
grep -Fq 'umount_exclude.list: 1 entries' "$case1/out.log" || fail "umount_exclude.list 行数回显错误"
grep -Fq 'umount.mode: 1 entries' "$case1/out.log" || fail "umount.mode 行数回显错误"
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
printf 'uid:10234\n' > "$case3/old/umount.list"
printf 'uid:20001\n' > "$case3/old/umount_exclude.list"
printf 'global\n' > "$case3/old/umount.mode"
printf 'com.example.mod\n' > "$case3/old/enabled_modules.list"
: > "$case3/old/no_self_unload.flag"
printf 'legacy.scope\n' > "$case3/old/scopes/legacy.list"
run_case migrate "$case3/var" "$case3/old"
[ -f "$case3/var/allow.list" ] || fail "allow.list 未迁移"
[ -f "$case3/var/enabled_modules.list" ] || fail "enabled_modules.list 未迁移"
[ -f "$case3/var/umount.list" ] || fail "umount.list 未迁移"
[ -f "$case3/var/umount_exclude.list" ] || fail "umount_exclude.list 未迁移"
[ -f "$case3/var/umount.mode" ] || fail "umount.mode 未迁移"
[ -f "$case3/var/no_self_unload.flag" ] || fail "no_self_unload.flag 未迁移"
[ -f "$case3/var/scopes/legacy.list" ] || fail "legacy scopes 未迁移"
cmp -s "$case3/var/allow.list" "$case3/old/allow.list" || fail "迁移后 allow.list 内容不符"
grep -Fq 'migrated 12' "$case3/out.log" || fail "迁移计数错误"
ok "旧目录迁移：7 个旧文件 + 5 项默认种子按不覆盖原则补齐（migrated=12）"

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
SOFT="$ROOT/module/zloader/bin/soft_reboot_prep.sh"

# v0.4.5 启动方案优先级：boot_plan=uprobe 时自动导出；手动 force 开关优先。
sed -n '/^boot_plan_engine()/,/^}/p' "$COMMON" > "$TMP/plan_funcs.sh"
sed -n '/^apply_boot_plan_engine()/,/^}/p' "$COMMON" >> "$TMP/plan_funcs.sh"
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

# v0.4.5 安装期完整门禁：用完整 customize.sh 在宿主临时目录跑，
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
        -e "s#/proc/cpuinfo#$TMP/$_fc/cpuinfo#g" \
        -e "s#/proc/self/maps#$TMP/$_fc/maps#g" \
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
        getprop() { grep -m1 "^$1=" "$TMP/$_fc/props" 2>/dev/null | cut -d= -f2-; }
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

# 新增 1b（v0.6.5-139）：K60 Pro（qcom + PAC + 39-bit VA）安装期画像写入 boot_plan，
# 输出适配提示，且不破坏任何用户手动 .flag / 配置。
f138="$TMP/soc_k60"
mkdir -p "$f138/var"
cat > "$f138/props" <<'PROPS'
ro.soc.manufacturer=Qualcomm
ro.soc.model=SM8550-AB
ro.board.platform=kalama
ro.hardware=qcom
PROPS
printf 'processor\t: 0\nFeatures\t: fp asimd paca pacg bti\n' > "$f138/cpuinfo"
cat > "$f138/maps" <<'MAPS'
7eb0e90000-7eb0ea0000 r-xp 00000000 00:00 0 /system/lib64/libandroid_runtime.so
7eb2000000-7eb2100000 rw-p 00000000 00:00 0 [stack]
MAPS
: > "$f138/var/force_uprobe.flag"
printf 'keep-me\n' > "$f138/var/use_system_linker.flag"
printf 'com.example.manual\n' > "$f138/var/allow.list"
sha138_flag_before=$(sha256sum "$f138/var/force_uprobe.flag" | cut -d' ' -f1)
sha138_linker_before=$(sha256sum "$f138/var/use_system_linker.flag" | cut -d' ' -f1)
sha138_allow_before=$(sha256sum "$f138/var/allow.list" | cut -d' ' -f1)
run_full_case soc_k60 6.1.128 1 1 1
[ "$(cat "$f138/rc")" = "0" ] || fail "K60 Pro 模拟安装应通过，rc=$(cat "$f138/rc")"
! grep -Fq '[FAIL]' "$f138/out.log" || fail "K60 Pro 模拟安装出现硬失败"
for _kv in 'SOC_VENDOR=qcom' 'SOC_MODEL=SM8550-AB' 'CPU_PAC=1' 'CPU_BTI=1' 'VA_BITS=39' 'SOC_PROFILE=qcom_pac_va39'; do
    grep -qx "$_kv" "$f138/var/boot_plan.conf" || fail "boot_plan 缺少 $_kv"
done
grep -Fq 'SoC profile: qcom_pac_va39' "$f138/out.log" || fail "缺少 SoC 适配 ui_print 提示"
grep -Fq 'entry_sp' "$f138/out.log" || fail "SoC 提示未说明 entry_sp 序言签名"
[ "$(sha256sum "$f138/var/force_uprobe.flag" | cut -d' ' -f1)" = "$sha138_flag_before" ] || fail "138 探测改写了 force_uprobe.flag"
[ "$(sha256sum "$f138/var/use_system_linker.flag" | cut -d' ' -f1)" = "$sha138_linker_before" ] || fail "138 探测改写了 use_system_linker.flag"
[ "$(sha256sum "$f138/var/allow.list" | cut -d' ' -f1)" = "$sha138_allow_before" ] || fail "138 探测改写了 allow.list"
[ "$(cat "$f138/var/use_system_linker.flag")" = "keep-me" ] || fail "use_system_linker.flag 内容被改写"
ok "138 SoC 画像：qcom/PAC/39-bit boot_plan 写入 + 手动 flag 零改写"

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
sed -n '/^# v0.4.5 实测返修/,/^fi$/p' "$SA" > "$TMP/vardir_block.sh"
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

# v0.4.5 用例 1：无 XP 载荷时 post-fs-data 不中止，reload staging 只依赖 loader。
RL="$ROOT/module/zloader/bin/reload_zloader.sh"
# v0.5.7：旧暂存段现在整段包在 `if [ "$STAGE_OK" != 1 ]` 里，截取范围延伸到
# `# 5.9 旧暂存路径结束` 标记，保证脚本片段自身语法完整（STAGE_OK 未设=走旧路径）。
sed -n '/^PAYLOAD_SRC=""/,/^# 5.9 旧暂存路径结束/p' "$PFD" | sed '$d' > "$TMP/standalone_postfs.sh"
[ -s "$TMP/standalone_postfs.sh" ] || fail "无法截取 post-fs-data 独立模式段"
mkdir -p "$TMP/standalone/mod/lib"
: > "$TMP/standalone/mod/lib/liblsposed_loader.so"
sed -e "s#for base in /dev /debug_ramdisk; do#for base in $TMP/standalone/lsp1 $TMP/standalone/lsp2; do#"     "$TMP/standalone_postfs.sh" > "$TMP/standalone_postfs_run.sh"
(
    MODDIR="$TMP/standalone/mod"
    # 旧暂存段现在包含 5.3b–5.6（VARDIR/LOG 依赖），补上测试替身。
    VARDIR="$TMP/standalone/var"
    LOG="$TMP/standalone/postfs.log"
    mkdir -p "$VARDIR"
    chcon() { :; }
    set_desc() { :; }
    zl_secure_lspdir() { chmod 0711 "$1" 2>/dev/null; }
    . "$TMP/standalone_postfs_run.sh"
) > "$TMP/standalone_postfs.log" 2>&1 || fail "无 XP 载荷时 post-fs-data 中止"
grep -Fq '未发现已启用的 XP 框架载荷，以独立模式运行' "$TMP/standalone_postfs.log" || fail "缺少独立模式日志"
! grep -Fq '[❌ Failed]' "$TMP/standalone_postfs.log" || fail "独立模式仍写 Failed"
_lsp="$TMP/standalone/lsp1/zloader-lsposed"
[ -f "$_lsp/liblsposed_loader.so" ] || fail "独立模式未部署 loader"
[ ! -e "$_lsp/liblsposed.so" ] || fail "无载荷却写了 liblsposed.so"
[ ! -e "$_lsp/primary_framework.id" ] || fail "独立模式残留 primary_framework.id"

# 旧框架关闭后，staging 里的旧 id / 旧 liblsposed.so 必须被 sync 清掉。
sed -n '/^sync_primary_identity()/,/^}/p' "$COMMON" > "$TMP/sync_identity_funcs.sh"
sed -n '/^find_payload()/,/^}/p' "$COMMON" >> "$TMP/sync_identity_funcs.sh"
[ -s "$TMP/sync_identity_funcs.sh" ] || fail "无法截取 sync_primary_identity"
sed -e "s#/data/adb/modules#$TMP/standalone/modules#g" "$TMP/sync_identity_funcs.sh" > "$TMP/sync_identity_run.sh"
mkdir -p "$TMP/standalone/modules" "$_lsp"
printf 'stale\n' > "$_lsp/primary_framework.id"
printf 'stale\n' > "$_lsp/liblsposed.so"
(
    LSPDIR="$_lsp"
    chcon() { :; }
    . "$TMP/sync_identity_run.sh"
    sync_primary_identity || exit 1
    [ ! -e "$_lsp/primary_framework.id" ] || exit 2
    [ ! -e "$_lsp/liblsposed.so" ] || exit 3
) > "$TMP/sync_identity.log" 2>&1 || fail "无载荷时未清除旧 primary_framework.id / liblsposed.so"
grep -Fq 'standalone mode' "$TMP/sync_identity.log" || fail "sync_primary_identity 未打印独立模式"
sed -n '/^staging_ready()/,/^}/p' "$RL" > "$TMP/staging_func.sh"
[ -s "$TMP/staging_func.sh" ] || fail "无法截取 staging_ready"
(
    LSPDIR="$_lsp"
    . "$TMP/staging_func.sh"
    staging_ready
) || fail "仅 loader 时 staging_ready 不应失败"
rm -f "$_lsp/liblsposed_loader.so"
(
    LSPDIR="$_lsp"
    . "$TMP/staging_func.sh"
    staging_ready && exit 1
    exit 0
) || fail "无 loader 时 staging_ready 应失败"
# 功能级 verify：ensure_staging 在无 liblsposed.so 时只部署 loader 并返回 0。
sed -n '/^staging_ready()/,/^}/p' "$RL" > "$TMP/staging_rebuild_funcs.sh"
for fn in zl_secure_lspdir find_payload sync_primary_identity ensure_thirdparty_modules ensure_zn_modules _zl_pkg_uid _zl_publish_uids publish_lsposed_uids _is_hma_module ensure_dynamic_execmem apply_single_rule find_tool_path; do sed -n "/^${fn}()/,/^}/p" "$COMMON" >> "$TMP/staging_rebuild_funcs.sh"; done
sed -n '/^ensure_staging()/,/^}/p' "$RL" >> "$TMP/staging_rebuild_funcs.sh"
sed -e "s#for _base in /dev /debug_ramdisk; do#for _base in $TMP/reload_stage/lsp1 $TMP/reload_stage/lsp2; do#"     "$TMP/staging_rebuild_funcs.sh" > "$TMP/staging_rebuild_run.sh"
mkdir -p "$TMP/reload_stage/mod/lib"
: > "$TMP/reload_stage/mod/lib/liblsposed_loader.so"
(
    LSPDIR=
    MODDIR="$TMP/reload_stage/mod"
    VARDIR="$TMP/reload_stage/var"
    MODULES_DIR="$TMP/reload_stage/modules"
    getprop() { echo 1; }
    late_conflict_check() { return 0; }
    chcon() { :; }
    . "$TMP/staging_rebuild_run.sh"
    ensure_staging || exit 1
    [ -f "$TMP/reload_stage/lsp1/zloader-lsposed/liblsposed_loader.so" ] || exit 2
    [ ! -e "$TMP/reload_stage/lsp1/zloader-lsposed/liblsposed.so" ] || exit 3
) > "$TMP/staging_rebuild.log" 2>&1 || fail "ensure_staging 在无 XP 载荷时中止"
grep -Fq 'late staging rebuilt' "$TMP/staging_rebuild.log" || fail "ensure_staging 未完成独立模式重建"
! grep -Fq '_spi_src=$(find_payload) || return 1' "$RL" || fail "reload 仍把 find_payload 当硬失败"
grep -Fq 'if [ -n "$_spi_src" ]; then' "$COMMON" || fail "reload 未按载荷存在性条件复制"
! grep -Fq '[ ! -f "$_lsp/liblsposed.so" ]' "$ROOT/module/zloader/service.sh" || fail "service 仍强依赖 liblsposed.so"
grep -Fq '[ -f "$LSPDIR/liblsposed_loader.so" ] || LSPDIR=/debug_ramdisk/zloader-lsposed' "$ROOT/module/zloader/bin/soft_reboot_prep.sh" || fail "soft_reboot_prep 未改为 loader 判据"
ok "无 XP 载荷：post-fs 继续、reload staging 只依赖 loader"

# v0.4.5 用例 2：仅启用 zygisk_lsposed 时，主载荷、id 与第三方排除列表同步正确。
_pd="$TMP/pf_lsposed"
mkdir -p "$_pd/mod/lib" "$_pd/modules/zygisk_lsposed/zygisk" \
    "$_pd/modules/lsposed/zygisk" "$_pd/modules/jingmatrix_lsposed/zygisk" \
    "$_pd/modules/demo/zygisk"
: > "$_pd/mod/lib/liblsposed_loader.so"
printf 'lsposed-payload\n' > "$_pd/modules/zygisk_lsposed/zygisk/arm64-v8a.so"
printf 'lsposed-payload\n' > "$_pd/modules/lsposed/zygisk/arm64-v8a.so"
printf 'jingmatrix-payload\n' > "$_pd/modules/jingmatrix_lsposed/zygisk/arm64-v8a.so"
printf 'third-party\n' > "$_pd/modules/demo/zygisk/arm64-v8a.so"
sed -n '/^PAYLOAD_SRC=""/,/^# 5.9 旧暂存路径结束/p' "$PFD" | sed '$d' \
    | sed -e "s#/data/adb/modules#$_pd/modules#g" \
          -e "s#for base in /dev /debug_ramdisk; do#for base in $_pd/lsp1 $_pd/lsp2; do#" \
    > "$TMP/pf_lsposed_run.sh"
(
    MODDIR="$_pd/mod"
    VARDIR="$_pd/var"
    LOG="$_pd/postfs.log"
    mkdir -p "$VARDIR"
    chcon() { :; }
    set_desc() { :; }
    zl_secure_lspdir() { chmod 0711 "$1" 2>/dev/null; }
    . "$TMP/pf_lsposed_run.sh"
) > "$TMP/pf_lsposed.log" 2>&1 || fail "zygisk_lsposed 主载荷部署失败"
_lsp="$_pd/lsp1/zloader-lsposed"
[ -f "$_lsp/liblsposed.so" ] || fail "zygisk_lsposed 未部署 liblsposed.so"
[ -f "$_lsp/primary_framework.id" ] || fail "zygisk_lsposed 未写 primary_framework.id"
[ "$(cat "$_lsp/primary_framework.id")" = "zygisk_lsposed" ] || fail "primary_framework.id 不是 zygisk_lsposed"
grep -Fq "discovered payload: $_pd/modules/zygisk_lsposed/zygisk/arm64-v8a.so" "$TMP/pf_lsposed.log" || fail "主载荷探测日志不正确"

# reload 的 find_payload 必须与 post-fs 使用同一候选顺序。
sed -n '/^find_payload()/,/^}/p' "$COMMON" > "$TMP/find_payload_func.sh"
sed -e "s#/data/adb/modules#$_pd/modules#g" "$TMP/find_payload_func.sh" > "$TMP/find_payload_run.sh"
(
    . "$TMP/find_payload_run.sh"
    _fp=$(find_payload) || exit 1
    [ "$_fp" = "$_pd/modules/zygisk_lsposed/zygisk/arm64-v8a.so" ] || exit 2
) || fail "reload find_payload 未按五框架优先级命中 zygisk_lsposed"

# 5.5 第三方扫描必须跳过所有核心框架，只部署 demo。
sed -n '/^# 5.5 v1.4.0/,/^# 5.6 v1.4.2/p' "$PFD" | sed '$d' > "$TMP/pf_scan.sh"
sed -e "s#/data/adb/modules#$_pd/modules#g" "$TMP/pf_scan.sh" > "$TMP/pf_scan_run.sh"
(
    LSPDIR="$_lsp"
    chcon() { :; }
    . "$TMP/pf_scan_run.sh"
) > "$TMP/pf_scan.log" 2>&1 || fail "第三方模块扫描失败"
[ -f "$_lsp/modules/demo.so" ] || fail "第三方 demo 模块未被部署"
[ ! -e "$_lsp/modules/zygisk_lsposed.so" ] || fail "zygisk_lsposed 被当成第三方模块"
[ ! -e "$_lsp/modules/lsposed.so" ] || fail "lsposed 被当成第三方模块"
[ ! -e "$_lsp/modules/jingmatrix_lsposed.so" ] || fail "jingmatrix_lsposed 被当成第三方模块"
ok "zygisk_lsposed：主载荷/id 正确，核心框架不进第三方扫描"

# v0.4.5 用例 3：reload_zloader.sh 读取 boot_plan.conf，手动 force 开关优先。
sed -n '/^boot_plan_engine()/,/^}/p' "$COMMON" > "$TMP/reload_plan_funcs.sh"
sed -n '/^apply_boot_plan_engine()/,/^}/p' "$COMMON" >> "$TMP/reload_plan_funcs.sh"
[ -s "$TMP/reload_plan_funcs.sh" ] || fail "无法截取 reload boot_plan 函数"
_rp="$TMP/reload_plan"
mkdir -p "$_rp"
printf 'RECOMMENDED_ENGINE=uprobe
' > "$_rp/boot_plan.conf"
(
    unset ZLOADER_FORCE_UPROBE
    VARDIR="$_rp"
    . "$TMP/reload_plan_funcs.sh"
    apply_boot_plan_engine
    [ "${ZLOADER_FORCE_UPROBE:-}" = "1" ]
) || fail "reload boot_plan=uprobe 未导出 ZLOADER_FORCE_UPROBE"
: > "$_rp/force_uprobe.flag"
(
    unset ZLOADER_FORCE_UPROBE
    VARDIR="$_rp"
    . "$TMP/reload_plan_funcs.sh"
    apply_boot_plan_engine
    [ -z "${ZLOADER_FORCE_UPROBE:-}" ]
) || fail "reload 手动 force_uprobe.flag 被 boot_plan 覆盖"
grep -A2 -B2 'apply_boot_plan_engine' "$RL" | grep -Fq 'if [ -f "$LSPDIR/liblsposed_loader.so" ]' || fail "reload 未在拉起 zloader 前应用 boot_plan"
ok "reload_zloader：boot_plan=uprobe 自动切档，手动 force 优先"

# v0.4.5-R4 用例 19：Vector 系主框架跳过动态 execmem 补丁。
{
    for fn in _module_scope_allows_server _module_enabled_for_injection find_execmem_module apply_sepolicy_compat; do sed -n "/^${fn}()/,/^}/p" "$COMMON"; done
} > "$TMP/sepolicy_compat_func.sh"
[ -s "$TMP/sepolicy_compat_func.sh" ] || fail "无法截取 apply_sepolicy_compat 及其按需判定"
_sp19="$TMP/sp19"
mkdir -p "$_sp19/modules/hma_oss_zygisk/zygisk"
: > "$_sp19/modules/hma_oss_zygisk/zygisk/arm64-v8a.so"
cat > "$_sp19/stub.sh" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$SP_LOG"
EOF
chmod +x "$_sp19/stub.sh"
(
    PRIMARY_ID=vector_zd
    ZLOADER_MODULES_DIR="$_sp19/modules"
    ZLOADER_SEPOLICY_TOOL="$_sp19/stub.sh"
    SP_LOG="$_sp19/calls.log"
    export ZLOADER_MODULES_DIR ZLOADER_SEPOLICY_TOOL SP_LOG
    . "$TMP/sepolicy_compat_func.sh"
    apply_sepolicy_compat
) > "$_sp19/out.log" 2>&1 || fail "vector_zd 动态补丁分支执行失败"
[ ! -e "$_sp19/calls.log" ] || fail "vector_zd 不应调用 sepolicy 工具"
grep -Fq 'sepolicy compat: skipped (primary=vector_zd)' "$_sp19/out.log" || fail "vector_zd 缺少跳过日志"
ok "vector_zd：跳过动态 execmem 补丁"

# v0.4.5-R4 用例 20：LSPosed 2.2.2 且有 HMA-OSS 时动态补齐 execmem。
_sp20="$TMP/sp20"
mkdir -p "$_sp20/modules/hma_oss_zygisk/zygisk"
: > "$_sp20/modules/hma_oss_zygisk/zygisk/arm64-v8a.so"
cp "$_sp19/stub.sh" "$_sp20/stub.sh"
chmod +x "$_sp20/stub.sh"
(
    PRIMARY_ID=zygisk_lsposed
    VARDIR="$_sp20/var"
    ZLOADER_MODULES_DIR="$_sp20/modules"
    ZLOADER_SEPOLICY_TOOL="$_sp20/stub.sh"
    SP_LOG="$_sp20/calls.log"
    mkdir -p "$VARDIR"
    printf '%s\n' hma_oss_zygisk > "$VARDIR/enabled_modules.list"
    export VARDIR ZLOADER_MODULES_DIR ZLOADER_SEPOLICY_TOOL SP_LOG
    . "$TMP/sepolicy_compat_func.sh"
    apply_sepolicy_compat
) > "$_sp20/out.log" 2>&1 || fail "lsposed 动态补丁分支执行失败"
[ -f "$_sp20/calls.log" ] || fail "lsposed 未调用 sepolicy 工具"
grep -Fq 'sepolicy patch allow system_server system_server process execmem' "$_sp20/calls.log" || fail "动态补丁规则不正确"
grep -Fq 'sepolicy compat: need execmem for hma_oss_zygisk' "$_sp20/out.log" || fail "缺少 HMA 命中日志"
ok "zygisk_lsposed：按需补齐 system_server execmem"

# v0.5.2 用例 31：仅“活跃且实际注入 system_server”的模块触发 execmem。
_sp31="$TMP/sp31"
mkdir -p "$_sp31/modules/hma_oss_zygisk/zygisk" "$_sp31/var/scopes"
: > "$_sp31/modules/hma_oss_zygisk/zygisk/arm64-v8a.so"
cp "$_sp19/stub.sh" "$_sp31/stub.sh"
chmod +x "$_sp31/stub.sh"
run_sp31() {
    rm -f "$_sp31/calls.log"
    (
        PRIMARY_ID=zygisk_lsposed
        VARDIR="$_sp31/var"
        ZLOADER_MODULES_DIR="$_sp31/modules"
        ZLOADER_SEPOLICY_TOOL="$_sp31/stub.sh"
        SP_LOG="$_sp31/calls.log"
        export VARDIR ZLOADER_MODULES_DIR ZLOADER_SEPOLICY_TOOL SP_LOG
        . "$TMP/sepolicy_compat_func.sh"
        apply_sepolicy_compat
    ) > "$_sp31/out.log" 2>&1
}
# A：模块已安装但没有 enabled_modules.list → 不活跃，不补
run_sp31 || fail "31-A 执行失败"
[ ! -e "$_sp31/calls.log" ] || fail "31-A 未启用模块误触发 execmem"
grep -Fq 'no enabled module needs system_server execmem' "$_sp31/out.log" || fail "31-A 缺少未启用日志"
grep -Fq 'sepolicy=skipped_not_needed' "$_sp31/out.log" || fail "31-A 缺少 skipped_not_needed 标记"
# B：已启用但作用域 @none → 不注入，不补
printf '%s\n' hma_oss_zygisk > "$_sp31/var/enabled_modules.list"
printf '%s\n' @none > "$_sp31/var/scopes/hma_oss_zygisk.list"
run_sp31 || fail "31-B 执行失败"
[ ! -e "$_sp31/calls.log" ] || fail "31-B @none 模块误触发 execmem"
grep -Fq 'sepolicy=skipped_not_needed' "$_sp31/out.log" || fail "31-B 缺少 skipped_not_needed 标记"
# C：已启用且作用域通配（缺失文件）→ 实际会进 system_server，补
rm -f "$_sp31/var/scopes/hma_oss_zygisk.list"
run_sp31 || fail "31-C 执行失败"
grep -Fq 'allow system_server system_server process execmem' "$_sp31/calls.log" || fail "31-C 活跃通配模块未补 execmem"
grep -Fq 'need execmem for hma_oss_zygisk' "$_sp31/out.log" || fail "31-C 未记录命中模块"
ok "v0.5.2：execmem 仅对已启用且会注入 system_server 的模块生效"

# v0.4.5-R6 用例 21：ksud patch 优先、live 回退，软重启标记与 standalone.active 清理。
grep -Fq 'sepolicy patch "$_awt_line"' "$COMMON" || fail "soft_reboot_prep 未优先 ksud sepolicy patch"
grep -Fq 'sepolicy live "$_awt_line"' "$COMMON" || fail "soft_reboot_prep 缺少 live 回退"
grep -Fq 'sepolicy patch "$_awt_line"' "$COMMON" || fail "start_standalone 未优先 ksud sepolicy patch"
grep -Fq 'sepolicy live "$_awt_line"' "$COMMON" || fail "start_standalone 缺少 live 回退"
grep -Fq 'date +%s > "$VARDIR/soft_reboot.ts"' "$SOFT" || fail "soft_reboot_prep 未写 soft_reboot.ts"
grep -Fq 'chmod 0644 "$VARDIR/soft_reboot.ts"' "$SOFT" || fail "soft_reboot.ts 未设 0644"
grep -Fq 'rm "$VARDIR/standalone.active" 2>/dev/null || :' "$SOFT" || fail "soft_reboot_prep 未清理 standalone.active"
ok "临时 Root：ksud patch 优先 + soft_reboot.ts + standalone.active 清理"

# v0.4.5-R6 用例 22：五框架主载荷探测、LSPosed 2.2 与无 XP 独立模式的 id 同步。
# 截取纯函数，在宿主临时目录跑真实优先级与清除逻辑。
{
    for fn in find_vector_dir find_primary_framework find_framework_32_payload vector_payload_64 vector_payload_32 detect_primary_framework sync_primary_framework clear_primary_framework; do sed -n "/^${fn}()/,/^}/p" "$COMMON"; done
} > "$TMP/r6_framework_funcs.sh"
[ -s "$TMP/r6_framework_funcs.sh" ] || fail "无法截取五框架探测函数"
grep -Fq "IFS='|' read -r PRIMARY_ID PRIMARY_DIR PRIMARY_PAYLOAD" "$TMP/r6_framework_funcs.sh" || fail "主框架返回值未拆出 PRIMARY_ID"
grep -Fq 'primary_framework.id' "$TMP/r6_framework_funcs.sh" || fail "未同步 primary_framework.id"

_r6="$TMP/r6_framework"
mkdir -p "$_r6/modules" "$_r6/compat" "$_r6/moddir" "$_r6/mirror"
for _id in vector_zd zygisk_vector zygisk_lsposed lsposed jingmatrix_lsposed; do
    mkdir -p "$_r6/modules/$_id/zygisk"
    : > "$_r6/modules/$_id/zygisk/arm64-v8a.so"
done
(
    MODULES_DIR="$_r6/modules"
    MODULES_COMPAT_DIR="$_r6/compat"
    MODDIR="$_r6/moddir"
    export MODULES_DIR MODULES_COMPAT_DIR MODDIR
    . "$TMP/r6_framework_funcs.sh"
    detect_primary_framework || exit 1
    [ "$PRIMARY_ID" = "vector_zd" ] || exit 1
    sync_primary_framework "$_r6/mirror" || exit 1
    [ "$(cat "$_r6/mirror/primary_framework.id")" = "vector_zd" ] || exit 1
) || fail "五框架优先级未落在 vector_zd 或 primary_framework.id 未同步"

rm -rf "$_r6/modules/vector_zd" "$_r6/modules/zygisk_vector" "$_r6/modules/zygisk_lsposed" "$_r6/modules/jingmatrix_lsposed"
mkdir -p "$_r6/modules/lsposed/zygisk"
: > "$_r6/modules/lsposed/zygisk/arm64-v8a.so"
(
    MODULES_DIR="$_r6/modules"
    MODULES_COMPAT_DIR="$_r6/compat"
    MODDIR="$_r6/moddir"
    export MODULES_DIR MODULES_COMPAT_DIR MODDIR
    . "$TMP/r6_framework_funcs.sh"
    detect_primary_framework || exit 1
    [ "$PRIMARY_ID" = "lsposed" ] || exit 1
    sync_primary_framework "$_r6/mirror" || exit 1
    [ "$(cat "$_r6/mirror/primary_framework.id")" = "lsposed" ] || exit 1
) || fail "LSPosed 2.2 主框架未正确探测/同步"

rm -rf "$_r6/modules/lsposed"
: > "$_r6/mirror/liblsposed.so"
printf 'stale\n' > "$_r6/mirror/primary_framework.id"
(
    MODULES_DIR="$_r6/modules"
    MODULES_COMPAT_DIR="$_r6/compat"
    MODDIR="$_r6/moddir"
    export MODULES_DIR MODULES_COMPAT_DIR MODDIR
    . "$TMP/r6_framework_funcs.sh"
    detect_primary_framework && exit 1
    clear_primary_framework "$_r6/mirror"
    [ ! -e "$_r6/mirror/liblsposed.so" ] || exit 1
    [ ! -e "$_r6/mirror/primary_framework.id" ] || exit 1
) || fail "无 XP 独立模式未探测为空或未清旧主载荷/id"
ok "五框架探测：vector_zd 优先、LSPosed 2.2、无 XP 独立模式均正确"


# v0.4.5 修订版 用例 23：action 无参时自动拉起；已有 root 守护时不重复拉起。
AC="$TMP/r2_action"
mkdir -p "$AC/bin" "$AC/var" "$AC/fake"
cp "$ROOT/module/zloader/action.sh" "$AC/action.sh"
cat > "$AC/bin/soft_reboot_prep.sh" <<'EOS'
#!/system/bin/sh
printf '%s\n' "$ZLOADER_VARDIR" >> "$SOFTLOG"
exit 0
EOS
cat > "$AC/fake/stat" <<'EOS'
#!/bin/sh
echo 0
EOS
# 宿主机上任何命令行含 bin/zloader 的进程都会让 action_zloader_pid 误判"已在跑"，
# 从而跳过拉起分支、不调 soft_reboot_prep。用例只验证拉起路径，这里显式隔离。
cat > "$AC/fake/pgrep" <<'EOS'
#!/bin/sh
exit 1
EOS
chmod 0755 "$AC/fake/stat" "$AC/fake/pgrep" "$AC/bin/soft_reboot_prep.sh"
: > "$AC/soft.log"
PATH="$AC/fake:$PATH" ZLOADER_VARDIR="$AC/var" SOFTLOG="$AC/soft.log" \
    sh "$AC/action.sh" > "$AC/auto.out" 2>&1 || fail "action 无参自动拉起执行失败"
grep -qx "$AC/var" "$AC/soft.log" || fail "action 无参未调用 soft_reboot_prep 或未透传 VARDIR"
grep -q '已自动拉起' "$AC/auto.out" || fail "action 自动拉起缺少中文提示"
grep -q 'Auto-start complete' "$AC/auto.out" || fail "action 自动拉起缺少英文提示"
: > "$AC/soft.log"
printf '%s\n' "$$" > "$AC/var/zloader.pid"
PATH="$AC/fake:$PATH" ZLOADER_VARDIR="$AC/var" SOFTLOG="$AC/soft.log" \
    sh "$AC/action.sh" > "$AC/running.out" 2>&1 || fail "action 已运行分支执行失败"
[ ! -s "$AC/soft.log" ] || fail "action 已有守护时重复拉起 soft_reboot_prep"
grep -q 'ZLoader-Vega runtime state' "$AC/running.out" || fail "action 已运行未打印状态"
ok "action：无参自动拉起，已有守护零重复"

# v0.4.5 修订版 用例 24：reload 补齐第三方镜像、zn_modules、uids、动态 execmem。
RELOAD="$ROOT/module/zloader/bin/reload_zloader.sh"
grep -Fq 'VARDIR=${ZLOADER_VARDIR:-/data/adb/zloader-vector}' "$RELOAD" || fail "reload 未支持 ZLOADER_VARDIR"
grep -Fq 'MODULES_DIR=${ZLOADER_MODULES_DIR:-/data/adb/modules}' "$RELOAD" || fail "reload 未支持 ZLOADER_MODULES_DIR"
grep -Fq 'MODDIR=$(cd "$_md/.." 2>/dev/null && pwd)' "$RELOAD" || fail "reload 未按脚本位置反推 MODDIR"
grep -Fq 'find_execmem_module' "$COMMON" || fail "reload 动态 execmem 未统一走 find_execmem_module"
sed -n '/^ensure_thirdparty_modules()/,/^ensure_dynamic_execmem()/p' "$COMMON" | sed '$d' > "$TMP/r2_reload_helpers.sh"
sed -n '/^ensure_dynamic_execmem()/,/^}/p' "$COMMON" >> "$TMP/r2_reload_helpers.sh"
for fn in _module_scope_allows_server _module_enabled_for_injection find_execmem_module ensure_zn_modules publish_lsposed_uids _zl_pkg_uid _zl_publish_uids find_tool_path apply_single_rule; do sed -n "/^${fn}()/,/^}/p" "$COMMON" >> "$TMP/r2_reload_helpers.sh"; done
[ -s "$TMP/r2_reload_helpers.sh" ] || fail "无法截取 reload 补齐函数"
_r2="$TMP/r2_reload"
mkdir -p "$_r2/modules/thirdparty/zygisk" "$_r2/modules/zloader_core/zygisk" "$_r2/modules/HMA-OSS/zygisk" "$_r2/var" "$_r2/lsp"
printf '%s\n' thirdparty HMA-OSS > "$_r2/var/enabled_modules.list"
printf 'fake64\n' > "$_r2/modules/thirdparty/zygisk/arm64-v8a.so"
printf 'fake32\n' > "$_r2/modules/thirdparty/zygisk/armeabi-v7a.so"
printf 'core64\n' > "$_r2/modules/zloader_core/zygisk/arm64-v8a.so"
: > "$_r2/runtime32"
printf 'lsposed\n' > "$_r2/lsp/primary_framework.id"
printf 'com.example\n' > "$_r2/var/allow.list"
printf 'com.example 10123 0\n' > "$_r2/packages.list"
cat > "$TMP/r2_sepolicy_tool" <<'EOS'
#!/bin/sh
printf '%s\n' "$*" > "$ZLOADER_TEST_POLICY_LOG"
exit 0
EOS
chmod 0755 "$TMP/r2_sepolicy_tool"
sed -e "s#/data/system/packages.list#$_r2/packages.list#g" -e "s#/system/lib/libandroid_runtime.so#$_r2/runtime32#g" "$TMP/r2_reload_helpers.sh" > "$TMP/r2_reload_helpers_run.sh"
(
    LSPDIR="$_r2/lsp"
    VARDIR="$_r2/var"
    MODULES_DIR="$_r2/modules"
    ZLOADER_SEPOLICY_TOOL="$TMP/r2_sepolicy_tool"
    ZLOADER_TEST_POLICY_LOG="$_r2/policy.log"
    export LSPDIR VARDIR MODULES_DIR ZLOADER_SEPOLICY_TOOL ZLOADER_TEST_POLICY_LOG
    . "$TMP/r2_reload_helpers_run.sh"
    ensure_thirdparty_modules || exit 1
    ensure_zn_modules || exit 1
    publish_lsposed_uids || exit 1
    ensure_dynamic_execmem || exit 1
) > "$_r2/run.log" 2>&1 || fail "reload 补齐函数执行失败"
[ "$(cat "$_r2/lsp/modules/thirdparty.so")" = "fake64" ] || fail "第三方 .so 未镜像"
[ ! -e "$_r2/lsp/modules/zloader_core.so" ] || fail "核心框架被误镜像"
[ "$(cat "$_r2/lsp/modules32/thirdparty.so")" = "fake32" ] || fail "32 位镜像未同步"
[ "$(stat -c %a "$_r2/lsp/zn_modules")" = "755" ] || fail "zn_modules 权限不是 0755"
grep -qx '1000' "$_r2/lsp/lsposed_uids.list" || fail "uids 首行不是 1000"
grep -qx '10123' "$_r2/lsp/lsposed_uids.list" || fail "allow 包名未换算为 uid"
grep -Fq 'allow system_server system_server process execmem' "$_r2/policy.log" || fail "动态 execmem 未调用 ksud 口径"
grep -Fq 'HMA-OSS' "$_r2/run.log" || fail "动态 execmem 未记录命中的活跃模块"
ok "reload：镜像/zn/uids/动态 execmem 全补齐"

# v0.4.5 修订版 用例 25：customize 的门控与后台热部署块，且不传 --reboot。
sed -n '/# v0.4.5 修订版：安装收尾/,$p' "$SRC" > "$TMP/auto_block.sh"
[ -s "$TMP/auto_block.sh" ] || fail "customize 缺少修订版自动热部署块"
for _tok in 'ZLOADER_NO_AUTOSTART' 'sys.boot_completed' 'boot_stage_ok' \
    'setsid sh -c' '/system/bin/sleep 2' 'ZLOADER_AUTO_VARDIR' \
    'soft_reboot_prep.sh' 'Auto-start: no active daemon detected; background hot-staging scheduled (safe to Soft Reboot)' \
    'pgrep -f "[b]in/zloader"'; do
    grep -Fq "$_tok" "$TMP/auto_block.sh" || fail "customize 自动块缺少：$_tok"
done
grep -Fq 'ZLOADER_VARDIR="$_av" sh "$_mod/bin/soft_reboot_prep.sh"' "$TMP/auto_block.sh" \
    || fail "customize 未透传 ZLOADER_VARDIR 调 soft_reboot_prep"
! grep -Fq -- '--reboot' "$TMP/auto_block.sh" || fail "customize 自动拉起误传 --reboot"
ok "customize：门控与无活体后台热部署正确"

# v0.4.8 用例 26：四脚本统一 source common_lib，且公共库语法通过。
for _sf in "$PFD" "$SA" "$RELOAD" "$SOFT"; do
    grep -Fq '. "$MODDIR/bin/common_lib.sh"' "$_sf" || fail "脚本未 source common_lib: ${_sf##*/}"
done
[ -f "$COMMON" ] || fail "common_lib.sh 缺失"
sh -n "$COMMON" || fail "common_lib.sh 语法失败"
ok "四脚本统一 source common_lib"

# v0.6.4-129 P0：受控目录 0711 + 父目录 system_file 标签 + 中性 socket 目录。
grep -Fq 'chmod 0711 /dev/.zloader /dev/.d' "$COMMON" || fail "common_lib 未将 /dev/.zloader 与 /dev/.d 设为 0711"
grep -Fq 'chcon u:object_r:system_file:s0 /dev/.zloader /dev/.d' "$COMMON" || fail "common_lib 未补父目录 system_file 标签"
grep -Fq 'chmod 0711 "$1"' "$COMMON" || fail "common_lib lsp 目录未设 0711"
# v0.4.8 用例 27：五份 Shell 总行数 ≤1650。
_total=$(wc -l "$PFD" "$SA" "$RELOAD" "$SOFT" "$COMMON" | tail -n 1 | awk '{print $1}')
case "$_total" in ''|*[!0-9]*) fail "无法统计脚本总行数" ;; esac
[ "$_total" -le 1650 ] || fail "五份脚本总行数 $_total 超过 1650"
ok "五份脚本总行数 $_total ≤1650"

# v0.4.9 用例 28：service.sh 复用 common_lib，不再保留重复判活/描述函数。
grep -Fq '. "$MODDIR/bin/common_lib.sh"' "$SERVICE" || fail "service 未 source common_lib"
! grep -Fq 'alive_pid() {' "$SERVICE" || fail "service 仍重复定义 alive_pid"
! grep -Fq 'root_pid_from() {' "$SERVICE" || fail "service 仍重复定义 root_pid_from"
! grep -Fq 'set_desc() {' "$SERVICE" || fail "service 仍重复定义 set_desc"
sh -n "$SERVICE" || fail "service.sh 语法失败"
ok "service 统一 source common_lib 且无重复 helper"

# v0.6.1 用例 30：双清单刷入自校验（verify 22 条盲化 + meta 3 条安装器，跳过可变白名单）。
sed -n '/^verify_package_integrity() {/,/^}/p' "$SRC" > "$TMP/verify_fn.sh"
[ -s "$TMP/verify_fn.sh" ] || fail "无法提取 verify_package_integrity"
gen_blind_manifest() {
    python3 - "$1" <<'PYGEN'
import hashlib, os, sys
root = sys.argv[1]
skip = {"customize.sh", "verify.sha256", "verify.meta.sha256", "module.prop", ".module.prop.tmp",
        "config/allow.list", "disable", "remove", "update", "skip_mount"}
salt = "00112233445566778899aabbccddeeff"
names = []
for base, _, files in os.walk(root):
    for f in files:
        p = os.path.join(base, f)
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        if rel in skip or rel.startswith("config/scopes/") or not os.path.isfile(p):
            continue
        names.append(rel)
rows = []
for rel in sorted(names, reverse=True):
    raw = hashlib.sha256(open(os.path.join(root, rel), "rb").read()).hexdigest()
    rows.append(hashlib.sha256(f"{salt}:{rel}:{raw}\n".encode()).hexdigest())
with open(os.path.join(root, "verify.sha256"), "w") as f:
    f.write(f"# salt:{salt}\n")
    for r in rows:
        f.write(r + "\n")
PYGEN
}
v30="$TMP/v30"
mkdir -p "$v30/mp/config"
i=1
while [ "$i" -le 22 ]; do
    printf 'payload-%02d\n' "$i" > "$v30/mp/payload-$(printf '%02d' "$i").bin"
    i=$((i + 1))
done
printf 'id=zloader_core\nversion=old\n' > "$v30/mp/module.prop"
printf 'com.example.allow\n' > "$v30/mp/config/allow.list"
printf 'tmp\n' > "$v30/mp/.module.prop.tmp"
printf '#!/sbin/sh\n' > "$v30/mp/customize.sh"
mkdir -p "$v30/mp/config/scopes"
printf 'com.example.scope\n' > "$v30/mp/config/scopes/demo.list"
gen_blind_manifest "$v30/mp"
[ "$(wc -l < "$v30/mp/verify.sha256" | tr -d ' ')" = "23" ] || fail "夹具清单不是 salt+22 行"
( MODPATH="$v30/mp"; unset ZLOADER_SKIP_VERIFY; . "$TMP/verify_fn.sh"; verify_package_integrity ) > "$v30/a.log" 2>&1 \
    || fail "30-A 合法盲化清单未通过"
grep -Fq 'Integrity check passed' "$v30/a.log" || fail "30-A 缺少通过回显"
# 运行期可变白名单（module.prop / allow.list / .module.prop.tmp）变化不得误报。
printf 'id=zloader_core\nversion=edited\n' > "$v30/mp/module.prop"
printf 'com.example.allow2\n' > "$v30/mp/config/allow.list"
printf 'tmp2\n' > "$v30/mp/.module.prop.tmp"
( MODPATH="$v30/mp"; unset ZLOADER_SKIP_VERIFY; . "$TMP/verify_fn.sh"; verify_package_integrity ) > "$v30/a2.log" 2>&1 \
    || fail "30-A2 可变白名单变化触发误报"
printf 'alphb\n' > "$v30/mp/payload-01.bin"
if ( MODPATH="$v30/mp"; unset ZLOADER_SKIP_VERIFY; . "$TMP/verify_fn.sh"; verify_package_integrity ) > "$v30/b.log" 2>&1; then
    fail "30-B 单字节篡改未被拦截"
fi
grep -Fq 'Integrity check FAILED' "$v30/b.log" || fail "30-B 缺少失败回显"
printf 'payload-01\n' > "$v30/mp/payload-01.bin"
printf 'extra\n' > "$v30/mp/extra.bin"
if ( MODPATH="$v30/mp"; unset ZLOADER_SKIP_VERIFY; . "$TMP/verify_fn.sh"; verify_package_integrity ) > "$v30/b2.log" 2>&1; then
    fail "30-B2 新增受保护文件未被拦截"
fi
rm -rf "$v30/mp/extra.bin"
rm -rf "$v30/mp/payload-20.bin"
if ( MODPATH="$v30/mp"; unset ZLOADER_SKIP_VERIFY; . "$TMP/verify_fn.sh"; verify_package_integrity ) > "$v30/b3.log" 2>&1; then
    fail "30-B3 删除受保护文件未被拦截"
fi
printf 'payload-20\n' > "$v30/mp/payload-20.bin"
cp "$v30/mp/verify.sha256" "$v30/good.verify"
printf '# salt:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\n' > "$v30/mp/verify.sha256"
tail -n 22 "$v30/good.verify" >> "$v30/mp/verify.sha256"
if ( MODPATH="$v30/mp"; unset ZLOADER_SKIP_VERIFY; . "$TMP/verify_fn.sh"; verify_package_integrity ) > "$v30/b4.log" 2>&1; then
    fail "30-B4 坏 salt 未被拦截"
fi
head -n 22 "$v30/good.verify" > "$v30/mp/verify.sha256"
if ( MODPATH="$v30/mp"; unset ZLOADER_SKIP_VERIFY; . "$TMP/verify_fn.sh"; verify_package_integrity ) > "$v30/b5.log" 2>&1; then
    fail "30-B5 缺一条盲化记录未被拦截"
fi
cp "$v30/good.verify" "$v30/mp/verify.sha256"
rm -f "$v30/mp/verify.sha256"
if ( MODPATH="$v30/mp"; unset ZLOADER_SKIP_VERIFY; . "$TMP/verify_fn.sh"; verify_package_integrity ) > "$v30/c.log" 2>&1; then
    fail "30-C 缺失清单未被拦截"
fi
grep -Fq 'Integrity manifest missing' "$v30/c.log" || fail "30-C 缺少缺失清单回显"

# 30-D：$ZIPFILE 内 META-INF 单字节篡改必须被流式拦截。
v30d="$v30/d"
mkdir -p "$v30d/mp" "$v30d/x/META-INF/com/google/android"
i=1
while [ "$i" -le 22 ]; do
    printf 'payload-%02d\n' "$i" > "$v30d/mp/payload-$(printf '%02d' "$i").bin"
    i=$((i + 1))
done
printf '#!/sbin/sh\n# installer copy\n' > "$v30d/mp/customize.sh"
gen_blind_manifest "$v30d/mp"
cp "$SRC_DIR/META-INF/com/google/android/update-binary" "$v30d/x/META-INF/com/google/android/update-binary"
cp "$SRC_DIR/META-INF/com/google/android/updater-script" "$v30d/x/META-INF/com/google/android/updater-script"
cp "$SRC_DIR/customize.sh" "$v30d/x/customize.sh"
( cd "$v30d/x" && sha256sum META-INF/com/google/android/update-binary META-INF/com/google/android/updater-script customize.sh > "$v30d/mp/verify.meta.sha256" )
make_meta_zip() {
    _out=$1
    rm -f "$_out"
    if command -v python3 >/dev/null 2>&1; then
        ( cd "$v30d/x" && python3 -m zipfile -c "$_out" META-INF customize.sh ) \
            || fail "30-D python3 -m zipfile 构造失败"
    elif command -v zip >/dev/null 2>&1; then
        ( cd "$v30d/x" && zip -q "$_out" \
            META-INF/com/google/android/update-binary \
            META-INF/com/google/android/updater-script customize.sh ) \
            || fail "30-D zip 构造失败"
    else
        fail "30-D 需要 python3 -m zipfile 或 zip 构造模拟包"
    fi
}
make_meta_zip "$v30d/pkg.zip"
( MODPATH="$v30d/mp"; ZIPFILE="$v30d/pkg.zip"; unset ZLOADER_SKIP_VERIFY; . "$TMP/verify_fn.sh"; verify_package_integrity ) > "$v30d/ok.log" 2>&1 \
    || fail "30-D 合法 ZIP 未通过"
grep -Fq 'Integrity check passed' "$v30d/ok.log" || fail "30-D 合法 ZIP 缺少通过回显"

printf 'X' >> "$v30d/x/customize.sh"
make_meta_zip "$v30d/pkg.zip"
if ( MODPATH="$v30d/mp"; ZIPFILE="$v30d/pkg.zip"; unset ZLOADER_SKIP_VERIFY; . "$TMP/verify_fn.sh"; verify_package_integrity ) > "$v30d/bad_cz.log" 2>&1; then
    fail "30-D customize.sh 单字节篡改未被拦截"
fi
grep -Fq 'customize.sh' "$v30d/bad_cz.log" || fail "30-D 未指出被篡改的 customize.sh"
cp "$SRC_DIR/customize.sh" "$v30d/x/customize.sh"
# 仅 2 条 META 安装器清单也必须被拦截（要求恰好 3 条）。
cp "$v30d/mp/verify.meta.sha256" "$v30d/good.meta"
head -n 2 "$v30d/good.meta" > "$v30d/mp/verify.meta.sha256"
make_meta_zip "$v30d/pkg.zip"
if ( MODPATH="$v30d/mp"; ZIPFILE="$v30d/pkg.zip"; unset ZLOADER_SKIP_VERIFY; . "$TMP/verify_fn.sh"; verify_package_integrity ) > "$v30d/bad_meta_count.log" 2>&1; then
    fail "30-D verify.meta.sha256 缺条未被拦截"
fi
grep -Fq 'expected 3 installer entries' "$v30d/bad_meta_count.log" || fail "30-D 缺少 3 条安装器计数回显"
cp "$v30d/good.meta" "$v30d/mp/verify.meta.sha256"
printf 'X' >> "$v30d/x/META-INF/com/google/android/update-binary"
make_meta_zip "$v30d/pkg.zip"
if ( MODPATH="$v30d/mp"; ZIPFILE="$v30d/pkg.zip"; unset ZLOADER_SKIP_VERIFY; . "$TMP/verify_fn.sh"; verify_package_integrity ) > "$v30d/bad.log" 2>&1; then
    fail "30-D META-INF 单字节篡改未被拦截"
fi
grep -Fq 'update-binary' "$v30d/bad.log" || fail "30-D 未指出被篡改的 META-INF 文件"
ok "双清单 verify.sha256(22)/verify.meta.sha256(3) 自校验：合法/白名单/篡改/增删/坏盐/缺行/缺失/安装器拦截均正确"

# v0.5.0 用例 29：不变量文档存在且编号完整（v0.5.2 扩至 12 条）。
DOC="$ROOT/docs/INVARIANTS.md"
[ -f "$DOC" ] || fail "docs/INVARIANTS.md 缺失"
_count=$(grep -c '^## INV-' "$DOC")
[ "$_count" -eq 12 ] || fail "docs/INVARIANTS.md 不变量数量为 $_count，期望 12"
for _inv in INV-01 INV-02 INV-03 INV-04 INV-05 INV-06 INV-07 INV-08 INV-09 INV-10 INV-11 INV-12; do
    grep -Fq "## $_inv " "$DOC" || fail "缺少不变量 $_inv"
done
grep -Fq 'PAYLOAD_BLOB_CACHE' "$DOC" || fail "不变量未覆盖载荷缓存"
grep -Fq 'after_specialize' "$DOC" || fail "不变量未覆盖 after_specialize"
grep -Fq 'companion_fd' "$DOC" || fail "不变量未覆盖 companion_fd"
ok "docs/INVARIANTS.md 12 条不变量完整"

# v0.5.9-R1 用例 32：zl_scope_sync 仅按自身目录定位 zloader，不依赖外部 MODDIR。
v32="$TMP/v32"
mkdir -p "$v32/fake_mod/bin"
cp "$SRC_DIR/bin/zl_scope_sync" "$v32/fake_mod/bin/zl_scope_sync"
cat > "$v32/fake_mod/bin/zloader" <<'FAKE_ZL'
#!/bin/sh
printf 'ARGS:%s\n' "$*"
FAKE_ZL
chmod 0755 "$v32/fake_mod/bin/zl_scope_sync" "$v32/fake_mod/bin/zloader"
_out32=$(env -u MODDIR sh "$v32/fake_mod/bin/zl_scope_sync" --dry-run 2>&1)
_rc32=$?
[ "$_rc32" -eq 0 ] || fail "zl_scope_sync 无 MODDIR 转发退出码 $_rc32"
[ "$_out32" = "ARGS:--sync-scope --dry-run" ] || fail "zl_scope_sync 转发参数错误：$_out32"
! printf '%s' "$_out32" | grep -Fq '/bin/bin/' || fail "zl_scope_sync 拼出 bin/bin/"
ok "zl_scope_sync：无 MODDIR 时按同目录转发且不拼 bin/bin"

# v0.5.9-R2 用例 33：统一 zloader 进程识别覆盖模块路径与内置路径。
if ! (
    . "$COMMON"
    zloader_pid_ok 0 /data/adb/modules/zloader_core/bin/zloader || exit 1
    zloader_pid_ok 0 /dev/zloader-builtin/zloader || exit 1
    zloader_pid_ok 2000 /dev/zloader-builtin/zloader && exit 1
    zloader_pid_ok 0 /dev/zloader-builtin/zloader32 && exit 1
    zloader_all_pids >/dev/null || exit 1
    exit 0
); then
    fail "zloader_all_pids 路径/uid 识别不符合预期"
fi
ok "zloader 进程识别：模块路径与 /dev/zloader-builtin/zloader 均命中，非 root/非 zloader 拒绝且成功返回"

# v0.6.0 P0：架构自检必须正反 4 组全对。
# 老用例没拦住 P0，因为夹具里的假 bin/zloader 没有 ELF 头，
# _zl_elf_arch 直接 return 1 短路了整段校验。
sed -n '/^_zl_elf_arch()/,/^_zl_arch_mismatch/p' "$SRC" | sed '$d' > "$TMP/elf_arch.sh"
sed -n '/^_zl_arch_mismatch()/,/^}/p' "$SRC" >> "$TMP/elf_arch.sh"
grep -Fq 'echo arm64' "$TMP/elf_arch.sh" || fail "无法截取 _zl_elf_arch / 架构名未统一为 arm64"

# 构造真实 ELF 头：e_ident(16) + e_type(2, ET_DYN) + e_machine 低字节。
mk_payload() {
    {
        printf '\177ELF'
        printf '\001\001\001\000\000\000\000\000\000\000\000\000'
        printf '\003\000'
        printf "$2"
    } > "$1"
}
mk_payload "$TMP/pl_arm64" '\267'
mk_payload "$TMP/pl_x64" '>'

_arch_of() {
    ( . "$TMP/elf_arch.sh"; _zl_elf_arch "$1" )
}
_mismatch() {
    ( . "$TMP/elf_arch.sh"; _zl_arch_mismatch "$1" "$2" )
}

# 1) ARCH=arm64 + arm64 载荷 → 必须放过
[ "$(_arch_of "$TMP/pl_arm64")" = "arm64" ] || fail "arm64 载荷未被识别为 arm64：$(_arch_of "$TMP/pl_arm64")"
! _mismatch arm64 arm64 || fail "ARCH=arm64 + arm64 载荷被误判 mismatch"
ok "架构自检 1/4：ARCH=arm64 + arm64 载荷 → PASS"

# 2) ARCH=arm64 + x86_64 载荷 → 必须 abort
_mismatch x86_64 arm64 || fail "ARCH=arm64 + x86_64 载荷未判 mismatch"
ok "架构自检 2/4：ARCH=arm64 + x86_64 载荷 → abort mismatch"

# 3) ARCH=x86_64 + x86_64 载荷 → 必须放过
[ "$(_arch_of "$TMP/pl_x64")" = "x86_64" ] || fail "x86_64 载荷未被识别为 x86_64"
! _mismatch x86_64 x86_64 || fail "ARCH=x86_64 + x86_64 载荷被误判 mismatch"
ok "架构自检 3/4：ARCH=x86_64 + x86_64 载荷 → PASS"

# 4) ARCH=x86_64 + arm64 载荷 → 必须 abort
_mismatch arm64 x86_64 || fail "ARCH=x86_64 + arm64 载荷未判 mismatch"
ok "架构自检 4/4：ARCH=x86_64 + arm64 载荷 → abort mismatch"

# 5) 真包实跑：拿构建产物里的真实 bin/zloader 过一遍函数，ARCH=arm64 必须 rc=0。
REAL_ZL="$ROOT/zloader/target/aarch64-linux-android/release/zloader"
if [ -f "$REAL_ZL" ]; then
    _real=$(_arch_of "$REAL_ZL")
    [ "$_real" = "arm64" ] || fail "真实构建产物架构识别错误：$_real"
    ! _mismatch "$_real" arm64 || fail "真实 arm64 产物在 ARCH=arm64 下被误判 mismatch"
    ok "架构自检（真实产物）：$REAL_ZL → arm64，ARCH=arm64 rc=0"
else
    ok "架构自检（真实产物）：跳过（$REAL_ZL 未构建）"
fi

# ---------------------------------------------------------------------------
# v0.6.0-R2（Bug 5）：early_boot_check.sh 四格矩阵
#   有注释头 / 无注释头纯包名 / 已命中 media_fuse / 无 MediaFuse 模块
# ---------------------------------------------------------------------------
EB="$ROOT/module/zloader/bin/early_boot_check.sh"
MM="com.android.providers.media.module"

# _run_eb <case> <scope_file_name> <scope_body> <module_status_body>
_run_eb() {
    _c=$1; _name=$2; _body=$3; _st=$4
    _v="$TMP/eb_$_c/var"
    mkdir -p "$_v/scopes"
    printf '%s' "$_body" > "$_v/scopes/$_name"
    if [ -n "$_st" ]; then
        printf '%s' "$_st" > "$_v/module_status.state"
    fi
    ZLOADER_VARDIR="$_v" ZLOADER_EARLY_BOOT_PID_OVERRIDE=4242 \
        sh "$EB" >"$TMP/eb_$_c.log" 2>&1 || fail "early_boot_check $_c 执行失败"
}

# 1) 有注释头 + 未命中 → 必须落盘告警
_run_eb hdr "fusehide.list" '# auto-classified: media_provider
com.android.providers.media.module
' 'zygisk_fusehide|ok|2|hits=core_system:system_server
'
[ -f "$TMP/eb_hdr/var/missed_early_boot.state" ] || fail "有注释头 + 未命中：漏注告警未生成"
ok "早启动自检 1/4：注释头 + 未命中 → missed_early_boot"

# 2) 无注释头、纯包名清单（真机 zaldsu_fusehide.list）+ 未命中 → 必须落盘
_run_eb plain "zaldsu_fusehide.list" "$MM
" 'zygisk_fusehide|ok|2|hits=core_system:system_server
'
[ -f "$TMP/eb_plain/var/missed_early_boot.state" ] || fail "无注释头纯包名：漏注告警未生成（Bug 5 未修）"
ok "早启动自检 2/4：无注释头纯包名 + 未命中 → missed_early_boot"

# 3) 有注释头 + 已命中 media_fuse → 不得告警
_run_eb hit "fusehide.list" '# auto-classified: media_provider
com.android.providers.media.module
' "zygisk_fusehide|ok|2|hits=media_fuse:$MM
"
[ ! -f "$TMP/eb_hit/var/missed_early_boot.state" ] || fail "已命中 media_fuse 却仍报漏注"
ok "早启动自检 3/4：已命中 media_fuse → 不告警"

# 4) 没有 MediaFuse 模块 → 不得告警，且清掉历史文件
_run_eb none "other_module.list" '# auto-classified: generic
com.example.app
' 'other_module|ok|1|hits=app:com.example.app
'
[ ! -f "$TMP/eb_none/var/missed_early_boot.state" ] || fail "无 MediaFuse 模块却生成告警"
ok "早启动自检 4/4：无 MediaFuse 模块 → 不告警"

# 新增 44（v0.6.5-139 任务A）：覆盖安装清理旧 zygote_blacklist.list 中精确匹配的
# usap64/usap32，保留 zygote_ocomp、注释、空行与用户条目；其他手动 flag 不改写。
f139="$TMP/usap_blacklist"
mkdir -p "$f139/var"
cat > "$f139/var/zygote_blacklist.list" <<'ZBL'
# user comment line
zygote_ocomp
usap64
usap32
com.example.custom_zygote
usap64_extra
ZBL
printf 'keep-force-uprobe\n' > "$f139/var/force_uprobe.flag"
printf 'keep-linker\n' > "$f139/var/use_system_linker.flag"
printf 'com.example.manual\n' > "$f139/var/allow.list"
sha139_force_before=$(sha256sum "$f139/var/force_uprobe.flag" | cut -d' ' -f1)
sha139_linker_before=$(sha256sum "$f139/var/use_system_linker.flag" | cut -d' ' -f1)
sha139_allow_before=$(sha256sum "$f139/var/allow.list" | cut -d' ' -f1)
run_full_case usap_blacklist 6.1.128 1 1 1
[ "$(cat "$f139/rc")" = "0" ] || fail "139 旧黑名单迁移安装应通过，rc=$(cat "$f139/rc")"
! grep -Fq '[FAIL]' "$f139/out.log" || fail "139 旧黑名单迁移出现硬失败"
grep -qx 'zygote_ocomp' "$f139/var/zygote_blacklist.list" || fail "zygote_ocomp 未保留"
grep -qx 'com.example.custom_zygote' "$f139/var/zygote_blacklist.list" || fail "用户自定义条目未保留"
grep -qx 'usap64_extra' "$f139/var/zygote_blacklist.list" || fail "非精确匹配行被误删"
grep -qx '# user comment line' "$f139/var/zygote_blacklist.list" || fail "注释行未保留"
! grep -qx 'usap64' "$f139/var/zygote_blacklist.list" || fail "usap64 未从旧配置移除"
! grep -qx 'usap32' "$f139/var/zygote_blacklist.list" || fail "usap32 未从旧配置移除"
grep -Fq '已自动放行 USAP 预派生池' "$f139/out.log" || fail "缺少 USAP 放行 ui_print 提示"
sha139_force_after=$(sha256sum "$f139/var/force_uprobe.flag" | cut -d' ' -f1)
sha139_linker_after=$(sha256sum "$f139/var/use_system_linker.flag" | cut -d' ' -f1)
sha139_allow_after=$(sha256sum "$f139/var/allow.list" | cut -d' ' -f1)
[ "$sha139_force_before" = "$sha139_force_after" ] || fail "force_uprobe.flag 被改写"
[ "$sha139_linker_before" = "$sha139_linker_after" ] || fail "use_system_linker.flag 被改写"
[ "$sha139_allow_before" = "$sha139_allow_after" ] || fail "allow.list 被改写"
[ -f "$f1/var/zygote_blacklist.list" ] || fail "全新安装未生成 zygote_blacklist.list"
grep -qx 'zygote_ocomp' "$f1/var/zygote_blacklist.list" || fail "全新安装默认黑名单缺 zygote_ocomp"
! grep -qE '^[[:space:]]*(usap64|usap32)[[:space:]]*$' "$f1/var/zygote_blacklist.list" || fail "全新安装默认黑名单仍包含 usap"
ok "v0.6.5-139 旧黑名单迁移：精确移除 usap64/usap32，保留 zygote_ocomp/注释/用户条目与其他 flag，全新种子无 usap"

echo "ALL PASS ($pass cases)"
