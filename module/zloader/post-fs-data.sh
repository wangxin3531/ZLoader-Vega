#!/system/bin/sh
umask 022
MODDIR=${0%/*}
cd "$MODDIR" || exit 0
. "$MODDIR/bin/common_lib.sh"

LOG=/data/adb/zloader-vector.log
VARDIR=${ZLOADER_VARDIR:-/data/adb/zloader-vector}


# beta9: 统一环境探测。常驻路径的 VARDIR 已按原默认值设好，档位判定沿用之。
if [ -f "$MODDIR/bin/env_detect.sh" ]; then
    . "$MODDIR/bin/env_detect.sh"
fi
# v0.4.5：读取安装期预制的 boot_plan.conf。优先级：
# 用户手动 force_uprobe.flag / use_uprobe.flag > boot_plan RECOMMENDED_ENGINE。
# 只在用户没有手动开关、且预制方案为 uprobe 时，通过环境变量通知注入器；
# 绝不创建或修改用户手动开关文件。文件缺失默认 tracepoint。
_BOOT_PLAN_ENGINE=tracepoint
if [ -f "$VARDIR/boot_plan.conf" ]; then
    _bpe=$(grep -m1 '^RECOMMENDED_ENGINE=' "$VARDIR/boot_plan.conf" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
    case "$_bpe" in
        uprobe) _BOOT_PLAN_ENGINE=uprobe ;;
        tracepoint) _BOOT_PLAN_ENGINE=tracepoint ;;
    esac
fi
unset ZLOADER_FORCE_UPROBE
if [ ! -f "$VARDIR/force_uprobe.flag" ] && [ ! -f "$VARDIR/use_uprobe.flag" ] && [ "$_BOOT_PLAN_ENGINE" = "uprobe" ]; then
    export ZLOADER_FORCE_UPROBE=1
fi

# 0. 开机先清残留锁（防止跨重启 PID 复用误判）；同时清"本次开机已热重载"标记，
#    让 service.sh 在 boot_completed 后必定再热重载一次
rm -rf "$VARDIR/supervisor.lock" "$VARDIR/reload.lock" "$VARDIR/scope_watch.lock"
rm "$VARDIR/boot_reloaded" 2>/dev/null || :
# v0.6.2-114 R0-2：冷开机采样标记与只读快照每轮重置，服务阶段独立采集一次。
rm -f "$VARDIR/cold_zygote.pid" "$VARDIR/cold_zygote.done" 2>/dev/null || :
# beta9: 上一轮遗留的初始化完成标记必须先清掉，避免热拉起档位误判
rm "$VARDIR/boot_stage_ok" 2>/dev/null || :
rm -rf /dev/zloader-lsposed /dev/.zloader/lsposed/scope.sock /dev/.zloader/lsposed/companion.sock /dev/.d/s /dev/.d/b /dev/.d/c 2>/dev/null || :
# v0.2.8：late-load 标记/退避只属于上一次运行，开机必须清掉，避免误判本次档位。
rm "$VARDIR/late_load.flag" "$VARDIR/late_stage_last" "$VARDIR/late_stage_ok" 2>/dev/null || :
mkdir -p "$VARDIR"
# v0.6.2-r4 P0-1：守护默认配置兜底。只在缺失时补默认值，升级保留存量自定义。
if [ ! -f "$VARDIR/skip.list" ]; then
    cat > "$VARDIR/skip.list" <<'EOF'
# ZLoader-Vega 默认跳过注入名单（仅 WebView/Chrome 隔离沙箱子进程；可按需自定义）
com.android.webview:sandboxed_process
com.google.android.webview:sandboxed_process
com.android.chrome:sandboxed_process
EOF
    chmod 0644 "$VARDIR/skip.list" 2>/dev/null
fi
if [ ! -f "$VARDIR/zygote_blacklist.list" ]; then
    printf 'zygote_ocomp\n' > "$VARDIR/zygote_blacklist.list"
    chmod 0644 "$VARDIR/zygote_blacklist.list" 2>/dev/null
fi
if [ ! -f "$VARDIR/umount.backend" ]; then
    printf 'auto\n' > "$VARDIR/umount.backend"
    chmod 0644 "$VARDIR/umount.backend" 2>/dev/null
fi
# 默认开启匿名内存隐蔽（空名 memfd + VMA 中性命名），已有 flag 原样保留。
if [ ! -f "$VARDIR/anon_mem.flag" ]; then
    : > "$VARDIR/anon_mem.flag"
    chmod 0644 "$VARDIR/anon_mem.flag" 2>/dev/null
fi
if [ ! -f "$VARDIR/anon_thirdparty.flag" ]; then
    : > "$VARDIR/anon_thirdparty.flag"
    chmod 0644 "$VARDIR/anon_thirdparty.flag" 2>/dev/null
fi

# 0.5 读取日志策略：clean_on_boot=1 时启动守护前原地清空上一轮旧运行日志
#     （保留当次 zloader-vector.log 启动记录）；max_kb 用于开机体积兜底检查。
POLICY="$VARDIR/log_policy.conf"
CLEAN_ON_BOOT=0
LOG_MAX_KB=256
if [ -f "$POLICY" ]; then
    _cb=$(grep -m1 '^clean_on_boot=' "$POLICY" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
    case "$_cb" in 1) CLEAN_ON_BOOT=1 ;; esac
    _mk=$(grep -m1 '^max_kb=' "$POLICY" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
    case "$_mk" in 0|128|256|512) LOG_MAX_KB=$_mk ;; *) LOG_MAX_KB=256 ;; esac
fi
LOG_MAX=$((LOG_MAX_KB * 1024))
if [ "$CLEAN_ON_BOOT" = "1" ]; then
    for _lf in "$VARDIR/inject.log" "$VARDIR/seed.log" "$VARDIR/zloader.out"; do
        : > "$_lf" 2>/dev/null
        rm "$_lf.1" 2>/dev/null || :
    done
fi

# 0.6 开机体积兜底：上次关机前若在阈值边缘，保证第一批日志写进干净文件。
if [ "$LOG_MAX_KB" != "0" ]; then
for _lf in "$LOG" "$VARDIR/zloader.out" "$VARDIR/inject.log" "$VARDIR/seed.log"; do
    [ -f "$_lf" ] || continue
    _sz=$(stat -c %s "$_lf" 2>/dev/null || echo 0)
    [ "$_sz" -gt "$LOG_MAX" ] || continue
    cp -f "$_lf" "$_lf.1" 2>/dev/null
    : > "$_lf" 2>/dev/null
done
fi

exec >>"$LOG" 2>&1
# 版本号不再写死：从 module.prop 读，避免升级后日志还标着旧版
VERSION=$(grep -m1 '^version=' "$MODDIR/module.prop" 2>/dev/null | cut -d= -f2-)
echo "===== $(date '+%m-%d %H:%M:%S') zloader_core post-fs-data (${VERSION:-unknown}) ====="

# 1. v0.2.6 单次开机失败自动终止（boot guard）
#     service.sh 在 sys.boot_completed=1 后把计数清零；因此这里读到 >=1
#     就说明上一次系统启动没有走完，本次必须在拉起任何守护前停机。
#     触发时同时落 tripped、写 disable、复位计数，用户手动重新启用不会
#     立即二次误触发。纯 mksh：只用 cat / case / test / echo / printf。
BG_CNT="$VARDIR/boot_guard.cnt"
BG_TRIP="$VARDIR/boot_guard.tripped"
# v0.3.1：sys.boot_completed=1 表示这是软重启 / 开机后手动执行 post-fs-data，
# 不是真正的冷启动。此时绝不能把上一次的计数当成“本次又失败了一次”，
# 否则 Redmi K Pad 的临时 Root 软重启会被 boot_guard 直接熔断。
_bc=$(getprop sys.boot_completed 2>/dev/null | tr -d ' \r')
case "$_bc" in
    ''|*[!0-9]*) _bc=0 ;;
esac
if [ "$_bc" = "1" ]; then
    echo 0 > "$BG_CNT" 2>/dev/null
    rm "$VARDIR/trying" 2>/dev/null || :
    echo "boot_guard: sys.boot_completed=1 (soft restart / manual run), counter reset"
else
    BG_N=0
    [ -f "$BG_CNT" ] && BG_N=$(cat "$BG_CNT" 2>/dev/null)
    case "$BG_N" in
        ''|*[!0-9]*) BG_N=0 ;;
    esac
    if [ "$BG_N" -ge 1 ]; then
        echo "! boot_guard: 上一次开机失败 1 次，自动停用 zloader_core（$BG_TRIP）"
        printf 'timestamp=%s\nreason=boot_failed_once\n' "$(date +%s)" > "$BG_TRIP" 2>/dev/null
        touch "$MODDIR/disable"
        echo 0 > "$BG_CNT" 2>/dev/null
        set_desc "[❌ Disabled] Boot-loop protection triggered after 1 failed boot; module disabled. Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
        exit 0
    fi
    # 正常冷启动分支：先记 1，等 service.sh 收到 boot_completed 再清零。
    echo 1 > "$BG_CNT"
    # 1.1 兼容旧版 trying 标记：旧包可能在开机中途留下它，同样按单次失败处理。
    if [ -e "$VARDIR/trying" ]; then
        echo "! 上次开机未完成（trying 存在），自动禁用 zloader_core"
        printf 'timestamp=%s\nreason=boot_failed_once\n' "$(date +%s)" > "$BG_TRIP" 2>/dev/null
        set_desc "[❌ Disabled] Boot-loop protection triggered after 1 failed boot; module disabled. Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
        touch "$MODDIR/disable"
        rm "$VARDIR/trying" 2>/dev/null || :
        echo 0 > "$BG_CNT" 2>/dev/null
        exit 0
    fi
fi

# 2. 冲突 Zygisk 注入器检测（不排斥已解耦的 zygisk_vector / zygisk_lsposed）
for m in zygisksu rezygisk neo_zygisk nyazygisk zloader_probe; do
    if [ -d "/data/adb/modules/$m" ] && [ ! -e "/data/adb/modules/$m/disable" ]; then
        echo "conflict: $m 仍处于启用状态，跳过启动"
        echo 0 > "$BG_CNT" 2>/dev/null
        set_desc "[❌ Conflict] Another Zygisk implementation is active; eBPF-based Zygote process injection framework skipped. Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
        exit 0
    fi
done

# 2.5 v0.2.6 多 Xposed / LSPosed 框架并发检测。
#     同时启用 vector_zd 与 zygisk_lsposed（或 lsposed / jingmatrix_lsposed）
#     会让两个框架争抢同一个进程的注入窗口；这里命中 >=2 就直接跳过启动，
#     并写 conflict.state 供 WebUI 高亮冲突模块。纯 mksh，无数组。
XP_COUNT=0
XP_MODS=""
for xm in vector_zd zygisk_vector zygisk_lsposed lsposed jingmatrix_lsposed; do
    xd="/data/adb/modules/$xm"
    if [ -d "$xd" ] && [ ! -e "$xd/disable" ] && [ ! -e "$xd/remove" ]; then
        XP_COUNT=$((XP_COUNT + 1))
        if [ -z "$XP_MODS" ]; then
            XP_MODS="$xm"
        else
            XP_MODS="$XP_MODS,$xm"
        fi
    fi
done
if [ "$XP_COUNT" -ge 2 ]; then
    echo "conflict: multiple Xposed frameworks active ($XP_MODS), skip startup"
    printf 'type=xp_framework\nmodules=%s\ntimestamp=%s\n' "$XP_MODS" "$(date +%s)" > "$VARDIR/conflict.state" 2>/dev/null
    echo 0 > "$BG_CNT" 2>/dev/null
    set_desc "[❌ Conflict] Multiple Xposed frameworks active ($XP_MODS); only one framework may be enabled. Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
    exit 0
fi
# 无冲突：清掉上一次遗留的 conflict.state，避免 WebUI 误报。
if [ -f "$VARDIR/conflict.state" ]; then
    : > "$VARDIR/conflict.state" 2>/dev/null
fi

# 3. 修复执行位
chmod 0755 "$MODDIR/bin/zloader" "$MODDIR/bin/zl_scope_sync" "$MODDIR/bin/on_scope_change.sh" "$MODDIR/bin/reload_zloader.sh" "$MODDIR/bin/export_diag.sh" "$MODDIR/bin/seed_enabled_modules.sh" "$MODDIR/bin/soft_reboot_prep.sh" 2>/dev/null
# 3.5 v0.1-beta6 P2-D：pgrep 只认属主为 root 的进程。
#     pgrep 匹配的是命令行，普通 App 一条 `exec -a zl_companion sleep 999999` 就能
#     造出一个"看起来是守护"的进程。清理阶段若把它算进来会误杀；判活阶段若把它
#     算进来就是"假活"——守护早就死了，supervisor 却永远不拉起。这里统一复核
#     /proc/<pid> 的属主（内核填，App 改不了）。本模块的守护一律由 root 拉起。
# 4. 自动发现已启用的 XP 框架载荷。
#    v0.4.5：统一按 vector_zd -> zygisk_vector -> zygisk_lsposed -> lsposed
#    -> jingmatrix_lsposed 的优先级探测，主载荷目录名同时写入 primary_framework.id。
PAYLOAD_SRC=""
PRIMARY_ID=""
for cand in \
    /data/adb/modules/vector_zd/zygisk/arm64-v8a.so \
    /data/adb/modules/zygisk_vector/zygisk/arm64-v8a.so \
    /data/adb/modules/zygisk_vector/extras/lsposed/liblspd.so \
    /data/adb/modules/zygisk_lsposed/zygisk/arm64-v8a.so \
    /data/adb/modules/zygisk_lsposed/extras/lsposed/liblspd.so \
    /data/adb/modules/lsposed/zygisk/arm64-v8a.so \
    /data/adb/modules/lsposed/extras/lsposed/liblspd.so \
    /data/adb/modules/jingmatrix_lsposed/zygisk/arm64-v8a.so \
    /data/adb/modules/jingmatrix_lsposed/extras/lsposed/liblspd.so; do
    mod_root=${cand%/zygisk/*}
    mod_root=${mod_root%/extras/*}
    if [ -f "$cand" ] && [ ! -e "$mod_root/disable" ] && [ ! -e "$mod_root/remove" ]; then
        PAYLOAD_SRC="$cand"
        PRIMARY_ID=${mod_root##*/}
        break
    fi
done

if [ -z "$PAYLOAD_SRC" ]; then
    echo "- 未发现已启用的 XP 框架载荷，以独立模式运行（仅宿主第三方 Zygisk / ZN 原生模块）"
fi
[ -n "$PAYLOAD_SRC" ] && echo "discovered payload: $PAYLOAD_SRC"

# 4.5 v0.4.5-R4：HMA-OSS 在 LSPosed 2.2.2 下需要 system_server execmem。
# 仅按当前主框架与已启用模块按需热补丁；最小 execmem 静态规则由 zloader_core/sepolicy.rule 自身提供。
apply_sepolicy_compat || true

# 5. v0.5.7：统一暂存入口。
#     目录骨架、载荷部署、32 位、第三方模块、白名单播种、ZN 清单、模块目录镜像、
#     作用域镜像、uid 列表，全部由 `zloader --stage` 一个进程做完；shell 只解析
#     一行 STAGE_OK|，并保留下面的旧路径做回退。
#     stage 失败（二进制缺失 / 被裁剪 / tmpfs 不可写）时 STAGE_OK=0，旧逻辑照跑。
export ZLB_NOLOAD=1
STAGE_OK=0
LSPDIR=""
# tmpfs 基址仍由 shell 先选：stage 只写被显式指定的目录，避免二进制自己猜路径。
for _base in /dev /debug_ramdisk; do
    if [ "$_base" = "/dev" ]; then _d="$_base/.zloader/lsposed"; else _d="$_base/zloader-lsposed"; fi
    mkdir -p "$_d" 2>/dev/null || continue
    zl_secure_lspdir "$_d"
    LSPDIR="$_d"
    break
done
if [ -n "$LSPDIR" ] && [ -x "$MODDIR/bin/zloader" ]; then
    _stage_out=$("$MODDIR/bin/zloader" --stage --vardir "$VARDIR" --lspdir "$LSPDIR" --modroot /data/adb/modules 2>>"$LOG")
    case "$_stage_out" in
        'STAGE_OK|'*) STAGE_OK=1 ;;
    esac
    echo "stage: ${_stage_out:-<no output>}"
    [ "$STAGE_OK" = "1" ] || echo "! --stage 未成功，回退 shell 暂存路径"
fi
if [ "$STAGE_OK" != "1" ]; then
# 5. 部署载荷到 App 可读 tmpfs
export ZLB_NOLOAD=1
LSPDIR=""
for base in /dev /debug_ramdisk; do
    if [ "$base" = "/dev" ]; then d="$base/.zloader/lsposed"; else d="$base/zloader-lsposed"; fi
    rm -rf "$d" 2>/dev/null
    if mkdir -p "$d" 2>/dev/null && zl_secure_lspdir "$d" && cp -f "$MODDIR/lib/liblsposed_loader.so" "$d/" 2>/dev/null; then
        LSPDIR="$d"
        break
    fi
done

if [ -z "$LSPDIR" ]; then
    echo "! 找不到可写的 payload 目录，退出"
    exit 0
fi

if [ -n "$PAYLOAD_SRC" ]; then
    cp -f "$PAYLOAD_SRC" "$LSPDIR/liblsposed.so"
    chmod 0644 "$LSPDIR/liblsposed.so"
    printf '%s\n' "$PRIMARY_ID" > "$LSPDIR/primary_framework.id"
    chmod 0644 "$LSPDIR/primary_framework.id"
else
    rm "$LSPDIR/primary_framework.id" "$LSPDIR/liblsposed.so" 2>/dev/null || :
fi
zl_secure_lspdir "$LSPDIR"
chmod 0644 "$LSPDIR/liblsposed_loader.so"
chcon -R u:object_r:system_file:s0 "$LSPDIR" 2>/dev/null; chcon u:object_r:system_file:s0 /dev/.zloader /dev/.d 2>/dev/null
echo "payload ready: $LSPDIR"

# 5.3b v0.3.2：Zygisk Next Native 模块暂存目录。监控进程扫描
#      /data/adb/modules/*/zn_modules.txt 后，把 .so 复制到这里，目标进程
#      只读 $LSPDIR/zn_modules.list，不直接访问 /data/adb。
ZNDIR="$LSPDIR/zn_modules"
rm -rf "$ZNDIR" 2>/dev/null
mkdir -p "$ZNDIR" 2>/dev/null
chmod 0755 "$ZNDIR" 2>/dev/null
rm "$LSPDIR/zn_modules.list" 2>/dev/null || :
chcon -R u:object_r:system_file:s0 "$ZNDIR" 2>/dev/null
# 5.4a v0.3.1：首次安装白名单自动播种。必须在 5.6 同步与 zl_scope_sync 之前，
# 让 FuseHide / HMA-OSS 在第一次开机就进入自动分类；文件已存在（含空文件）不覆盖。
if [ -x "$MODDIR/bin/seed_enabled_modules.sh" ]; then
    ZLOADER_VARDIR="$VARDIR" ZLOADER_LSPDIR="$LSPDIR" "$MODDIR/bin/seed_enabled_modules.sh" >> "$LOG" 2>&1 || true
    echo "enabled list seed: checked"
else
    echo "! bin/seed_enabled_modules.sh missing; first-install whitelist seed skipped"
fi

# 5.4 v1.0.3：32 位（armeabi-v7a）载荷部署。
#     判断依据：系统里存在 32 位 android_runtime。纯 64 位设备整段跳过，零报错、零日志噪声。
#     部署三件事：32 位 bridge、Vector 的 32 位载荷、第三方模块的 32 位 zygisk。
if [ -f /system/lib/libandroid_runtime.so ]; then
    if [ -f "$MODDIR/lib/liblsposed_loader32.so" ]; then
        cp -f "$MODDIR/lib/liblsposed_loader32.so" "$LSPDIR/" 2>/dev/null
        chmod 0644 "$LSPDIR/liblsposed_loader32.so" 2>/dev/null
        echo "32-bit loader deployed"
    fi

    P32=""
    for cand in \
        /data/adb/modules/vector_zd/zygisk/armeabi-v7a.so \
        /data/adb/modules/zygisk_vector/zygisk/armeabi-v7a.so \
        /data/adb/modules/zygisk_lsposed/zygisk/armeabi-v7a.so \
        /data/adb/modules/lsposed/zygisk/armeabi-v7a.so \
        /data/adb/modules/jingmatrix_lsposed/zygisk/armeabi-v7a.so; do
        r=${cand%/zygisk/*}
        if [ -f "$cand" ] && [ ! -e "$r/disable" ] && [ ! -e "$r/remove" ]; then
            P32="$cand"
            break
        fi
    done
    if [ -n "$P32" ]; then
        cp -f "$P32" "$LSPDIR/liblsposed32.so" 2>/dev/null
        chmod 0644 "$LSPDIR/liblsposed32.so" 2>/dev/null
        echo "32-bit payload: $P32"
    else
        echo "32-bit payload: not found (仅 64 位模块)"
    fi

    MOD32="$LSPDIR/modules32"
    rm -rf "$MOD32" 2>/dev/null
    mkdir -p "$MOD32" 2>/dev/null
    chmod 0755 "$MOD32" 2>/dev/null
    N32=0
    for mod in /data/adb/modules/*; do
        [ -d "$mod" ] || continue
        mid=${mod##*/}
        case "$mid" in
            vector_zd|zloader_core|zygisk_vector|zygisk_lsposed|lsposed|jingmatrix_lsposed|rezygisk|zygisksu) continue ;;
        esac
        [ -e "$mod/disable" ] && continue
        [ -e "$mod/remove" ] && continue
        SO32="$mod/zygisk/armeabi-v7a.so"
        [ -f "$SO32" ] || continue
        cp -f "$SO32" "$MOD32/$mid.so" 2>/dev/null && chmod 0644 "$MOD32/$mid.so" && N32=$((N32 + 1))
    done
    echo "zygisk 32-bit modules deployed: $N32"
    chcon -R u:object_r:system_file:s0 "$LSPDIR" 2>/dev/null; chcon u:object_r:system_file:s0 /dev/.zloader /dev/.d 2>/dev/null
else
    echo "32-bit: no /system/lib/libandroid_runtime.so, skipped"
fi
# 5.5 v1.4.0：通用 Zygisk API v4 多模块宿主 —— 扫描所有已启用模块的 arm64-v8a.so，
#     集中部署到 $LSPDIR/modules/<module_id>.so（0644）。主框架载荷已跳过。
MODDIRS="$LSPDIR/modules"
rm -rf "$MODDIRS" 2>/dev/null
mkdir -p "$MODDIRS" 2>/dev/null
chmod 0755 "$MODDIRS" 2>/dev/null
EXTRA_COUNT=0
for mod in /data/adb/modules/*; do
    [ -d "$mod" ] || continue
    mod_id=${mod##*/}
    case "$mod_id" in
        vector_zd|zloader_core|zygisk_vector|zygisk_lsposed|lsposed|jingmatrix_lsposed|rezygisk|zygisksu) continue ;;
    esac
    [ -e "$mod/disable" ] && continue
    [ -e "$mod/remove" ] && continue
    SO="$mod/zygisk/arm64-v8a.so"
    [ -f "$SO" ] || continue
    if cp -f "$SO" "$MODDIRS/$mod_id.so" 2>/dev/null; then
        chmod 0644 "$MODDIRS/$mod_id.so"
        EXTRA_COUNT=$((EXTRA_COUNT + 1))
        echo "deployed zygisk module: $mod_id"
    fi
done
chcon -R u:object_r:system_file:s0 "$MODDIRS" 2>/dev/null
echo "zygisk api v4 modules deployed: $EXTRA_COUNT"

# 5.6 v1.4.2：白名单同步到 App 可读 tmpfs。
#     liblsposed_loader.so 运行在 untrusted_app / system_server 上下文，
#     /data/adb 目录权限 + SELinux 隔离使其读不到 $VARDIR/enabled_modules.list。
#     故复制到与 liblsposed.so、modules/<id>.so 同级的 tmpfs 目录。
WL_SRC="$VARDIR/enabled_modules.list"
if [ -f "$WL_SRC" ]; then
    if cp -f "$WL_SRC" "$LSPDIR/enabled_modules.list" 2>/dev/null; then
        chmod 0644 "$LSPDIR/enabled_modules.list" 2>/dev/null
        chcon u:object_r:system_file:s0 "$LSPDIR/enabled_modules.list" 2>/dev/null
        echo "enabled list synced: $LSPDIR/enabled_modules.list"
    else
        echo "! enabled list 同步失败: $LSPDIR/enabled_modules.list"
    fi
    # 另一个 tmpfs 基址若也已被创建，同步一份，避免多路径不一致
    if [ -d "/debug_ramdisk/zloader-lsposed" ] && [ "/debug_ramdisk/zloader-lsposed" != "$LSPDIR" ]; then
        cp -f "$WL_SRC" "/debug_ramdisk/zloader-lsposed/enabled_modules.list" 2>/dev/null
        chmod 0644 "/debug_ramdisk/zloader-lsposed/enabled_modules.list" 2>/dev/null
        chcon u:object_r:system_file:s0 "/debug_ramdisk/zloader-lsposed/enabled_modules.list" 2>/dev/null
    fi
else
    # 源文件不存在则清掉旧副本，避免白名单已清空却仍残留生效
    rm "$LSPDIR/enabled_modules.list" 2>/dev/null || :
    echo "enabled list absent: 第三方模块保持关闭"
fi

fi

# 5.9 旧暂存路径结束：上面整段只在 stage 未成功时执行，5.6a 起两路共用。
# 5.6a v0.3.0：开机零窗口期自动分类。
#     在镜像 VARDIR/scopes 之前先跑一次自动分类/桥接，把密钥/HMA 与第三方
#     Seccomp 的独立作用域从第 0 秒起落盘；失败或脚本缺失都不阻断开机。
if [ -x "$MODDIR/bin/zl_scope_sync" ]; then
    ZLOADER_MODDIR="$MODDIR" ZLOADER_VARDIR="$VARDIR" "$MODDIR/bin/zl_scope_sync" >> "$LOG" 2>&1 || true
    echo "scope sync at post-fs-data: done"
else
    echo "scope sync at post-fs-data: bin/zl_scope_sync missing"
fi
if [ "$STAGE_OK" = "1" ]; then
    # 5.6b / 5.7 / 6 / 6.5 由 stage 重做：作用域镜像、白名单补齐、uid 列表、匿名标记。
    # 作用域是 5.6a 刚落盘的，所以 uid 必须在它之后再刷一遍。
    _mirror_out=$("$MODDIR/bin/zloader" --stage --mirror-only --vardir "$VARDIR" --lspdir "$LSPDIR" --modroot /data/adb/modules 2>>"$LOG")
    echo "stage-mirror: ${_mirror_out:-<no output>}"
else

# 5.6b v0.3.5：独立作用域目录单向镜像。
#     v0.3.5 起**持久化真源是 $VARDIR/scopes/<module_id>.list**；注入器、
#     zl_scope_sync 与 WebUI 都只认这里。模块目录 config/scopes 不再作为真源，
#     更不能反向覆盖 $VARDIR/scopes（v0.3.4 及更早的 rm -rf + 反向 cp 已删除）。
#     这里只把运行时真源复制到 App 可读 tmpfs，删除 tmpfs 旧副本不会碰 VAR_DIR。
#     纯 mksh：只用 test/cp/chmod/chcon 等基础命令。
SCOPE_SRC="$VARDIR/scopes"
SCOPE_DST="$LSPDIR/scopes"
mkdir -p "$SCOPE_SRC" 2>/dev/null
if [ -d "$SCOPE_SRC" ]; then
    rm -rf "$SCOPE_DST"
    mkdir -p "$SCOPE_DST"
    chmod 0755 "$SCOPE_DST" 2>/dev/null
    _scope_count=0
    for _sf in "$SCOPE_SRC"/*.list; do
        [ -f "$_sf" ] || continue
        _base=${_sf##*/}
        case "$_base" in
            */*|*..*) continue ;;
        esac
        if cp -f "$_sf" "$SCOPE_DST/$_base" 2>/dev/null; then
            chmod 0644 "$SCOPE_DST/$_base" 2>/dev/null
            _scope_count=$((_scope_count + 1))
        else
            echo "! scope 镜像失败: $_base"
        fi
    done
    chcon -R u:object_r:system_file:s0 "$SCOPE_DST" 2>/dev/null
    if [ -d "/debug_ramdisk/zloader-lsposed" ] && [ "/debug_ramdisk/zloader-lsposed" != "$LSPDIR" ]; then
        rm -rf "/debug_ramdisk/zloader-lsposed/scopes"
        mkdir -p "/debug_ramdisk/zloader-lsposed/scopes" 2>/dev/null
        chmod 0755 "/debug_ramdisk/zloader-lsposed/scopes" 2>/dev/null
        cp -f "$SCOPE_DST"/*.list "/debug_ramdisk/zloader-lsposed/scopes/" 2>/dev/null
        chmod 0644 "/debug_ramdisk/zloader-lsposed/scopes/"*.list 2>/dev/null
        chcon -R u:object_r:system_file:s0 "/debug_ramdisk/zloader-lsposed/scopes" 2>/dev/null
    fi
    echo "scope mirror synced: $SCOPE_DST ($_scope_count file(s), source=$SCOPE_SRC)"
fi

# 5.7 模块目录镜像：为 getModuleDir 准备 tmpfs 镜像目录
#     system_server / untrusted_app 打不开 /data/adb/modules/<id>（DAC 0700 + SELinux 域隔离），
#     所以把模块目录里会被 getModuleDir 读取的文件（dex / jar / so / 资源）
#     抄到 $MODDIRS/<id>/ 下（system_file 标签、0644），模块拿到 dirfd 后 openat 即可。
#     v0.1-beta6 P2-B：配置文件（json/conf/toml/txt/db）与密钥（jks/keystore/key/pem/pass）
#     一律不镜像 —— 0644 + system_file 等于对全机 App 公开，而这些文件里常带 token 与口令。
#     只镜像白名单里的模块；单文件 ≤16MB，总量 ≤64MB，防止把 tmpfs 撑爆。
MIRROR_TOTAL=0
MIRROR_LIST="$VARDIR/.mirror.list"
for mod in /data/adb/modules/*; do
    [ -d "$mod" ] || continue
    [ "$MIRROR_TOTAL" -lt 67108864 ] || break
    mod_id=${mod##*/}
    case "$mod_id" in
        vector_zd|zloader_core|zygisk_vector|zygisk_lsposed|lsposed|jingmatrix_lsposed|rezygisk|zygisksu) continue ;;
    esac
    [ -e "$mod/disable" ] && continue
    [ -e "$mod/remove" ] && continue
    if [ -f "$WL_SRC" ] && ! grep -qx "$mod_id" "$WL_SRC" 2>/dev/null; then
        continue
    fi
    dst="$MODDIRS/$mod_id"
    mkdir -p "$dst" 2>/dev/null || continue
    cnt=0
    # v0.1-beta6 P2-B 其一：不再用 `for f in $(find ...)`。
    # 未加引号的命令替换会按 IFS 拆词 —— 文件名里只要有一个空格（第三方模块的
    # "config backup.so"、带空格的资源目录），就会被拆成两个不存在的路径，静默漏抄；
    # 更糟的是含通配符的名字还会被路径展开二次解释。改成先落一份列表，再用
    # `while IFS= read -r` 逐行读，行内不做任何拆分。
    find "$mod" -maxdepth 4 -type f 2>/dev/null > "$MIRROR_LIST"
    while IFS= read -r f; do
        [ -f "$f" ] || continue
        rel=${f#"$mod"/}
        case "$rel" in
            webroot/*|*.apk|*.sh|sepolicy.rule|disable|remove|update|skip_mount|*.bak|*.sha256) continue ;;
            # v0.1-beta6 P2-B 其二：第三方模块的私密配置不进镜像。
            # 镜像落到 tmpfs 后是 system_file 0644 —— 任何 App 都读得到。而 *.json /
            # *.toml / *.conf / *.db 里常见 token、代理口令、订阅链接、白名单；
            # *.jks / *.key / *.pem / *.pass 更是直接就是密钥。getModuleDir 的用途
            # 是给模块读自己的 dex / so / 资源，不需要这些。
            *.json|*.conf|*.toml|*.txt|*.db|*.jks|*.keystore|*.key|*.pem|*.pass) continue ;;
        esac
        sz=$(stat -c %s "$f" 2>/dev/null || echo 0)
        [ "$sz" -gt 16777216 ] && continue
        [ "$MIRROR_TOTAL" -ge 67108864 ] && break
        case "$rel" in
            */*) mkdir -p "$dst/${rel%/*}" 2>/dev/null ;;
        esac
        if cp -f "$f" "$dst/$rel" 2>/dev/null; then
            chmod 0644 "$dst/$rel" 2>/dev/null
            MIRROR_TOTAL=$((MIRROR_TOTAL + sz))
            cnt=$((cnt + 1))
        fi
    done < "$MIRROR_LIST"
    rm "$MIRROR_LIST" 2>/dev/null || :
    [ "$cnt" -gt 0 ] && echo "mirrored module dir: $mod_id ($cnt files)"
done
chcon -R u:object_r:system_file:s0 "$MODDIRS" 2>/dev/null
echo "module dir mirror total: $MIRROR_TOTAL bytes"

# 6. 同步白名单（仅当运行时白名单不存在时用默认模板初始化，保留 WebUI 修改）
# v0.6.2-r6：不再自动追加 uid:1001；首次启动一次性剔除旧版自动注入的存量行，
# 之后用户显式手写/勾选的条目保持不动。
if [ ! -f "$VARDIR/allow.list" ] && [ -f "$MODDIR/config/allow.list" ]; then
    cp -f "$MODDIR/config/allow.list" "$VARDIR/allow.list"
    : > "$VARDIR/.r6_allow_seen" 2>/dev/null
    chmod 0644 "$VARDIR/.r6_allow_seen" 2>/dev/null
elif [ -f "$VARDIR/allow.list" ]; then
    if [ ! -f "$VARDIR/.r6_allow_seen" ]; then
        if grep -qx 'uid:1001' "$VARDIR/allow.list" 2>/dev/null; then
            grep -vx 'uid:1001' "$VARDIR/allow.list" > "$VARDIR/allow.list.r6tmp" 2>/dev/null && {
                chmod 0644 "$VARDIR/allow.list.r6tmp" 2>/dev/null
                mv -f "$VARDIR/allow.list.r6tmp" "$VARDIR/allow.list" 2>/dev/null || rm -f "$VARDIR/allow.list.r6tmp"
            }
        fi
        : > "$VARDIR/.r6_allow_seen" 2>/dev/null
        chmod 0644 "$VARDIR/.r6_allow_seen" 2>/dev/null
    fi
    grep -qx 'uid:2000' "$VARDIR/allow.list" 2>/dev/null || echo 'uid:2000' >> "$VARDIR/allow.list"
    cp -f "$VARDIR/allow.list" "$MODDIR/config/allow.list" 2>/dev/null
fi
echo "allow.list: $(grep -v '^#' "$VARDIR/allow.list" 2>/dev/null | grep -v '^$' | tr '
' ' ')"
# v0.6.4-123 内部迭代：排除名单默认初始化必须是空文件（无任何调试残留包名/UID）；
# 已存在则绝不改写，保护用户现有配置。
if [ ! -f "$VARDIR/umount_exclude.list" ]; then
    : > "$VARDIR/umount_exclude.list" 2>/dev/null
    chmod 0644 "$VARDIR/umount_exclude.list" 2>/dev/null
fi

# 6.5 v1.0.2：分流清单 —— LSPosed 只加载到这些 uid 的进程里
#     v0.3.0 起 allow.list 的自动同步区只承载 Vector-ZD 数据库作用域；
#     第三方模块的 scopes/*.list 目标只进入 monitor 的 eBPF 扩白集合，不再
#     混进这里。boot 阶段仍按 allow.list 原文换算 LSPosed uid；纯第三方目标
#     （只由 scopes/*.list 放行）不会出现在 allow，因此不会加载 LSPosed。
#     1000（system_server）恒在列首：清单异常时系统服务也不能哑。
LSP_UIDS="$LSPDIR/lsposed_uids.list"
LSP_TMP="$LSPDIR/.lsposed_uids.list.tmp"
PKG_LIST=/data/system/packages.list
ALLOW_SRC="$VARDIR/allow.list"
if [ -d "$LSPDIR" ]; then
    rm "$LSP_TMP" 2>/dev/null || :
    echo 1000 > "$LSP_TMP"
    if [ -f "$ALLOW_SRC" ]; then
        if grep -qx '\*' "$ALLOW_SRC" 2>/dev/null; then
            # 全放行：所有已装应用都算作用域内
            while read -r _pkg _uid _rest; do
                [ -n "$_uid" ] && echo "$_uid" >> "$LSP_TMP"
            done < "$PKG_LIST"
        else
            # uid:NNNN 原样收
            while read -r _line; do
                case "$_line" in
                    uid:*) _n=${_line#uid:}; [ -n "$_n" ] && echo "$_n" >> "$LSP_TMP" ;;
                esac
            done < "$ALLOW_SRC"
            # 包名查 packages.list 换 uid
            while read -r _name; do
                case "$_name" in
                    ''|'#'*|uid:*) continue ;;
                esac
                _u=$(grep -m1 "^$_name " "$PKG_LIST" 2>/dev/null | cut -d ' ' -f2)
                [ -n "$_u" ] && echo "$_u" >> "$LSP_TMP"
            done < "$ALLOW_SRC"
        fi
    fi
    sort -n -u "$LSP_TMP" > "$LSP_TMP.sorted" 2>/dev/null && mv -f "$LSP_TMP.sorted" "$LSP_TMP"
    chmod 0644 "$LSP_TMP" 2>/dev/null
    chcon u:object_r:system_file:s0 "$LSP_TMP" 2>/dev/null
    if mv -f "$LSP_TMP" "$LSP_UIDS" 2>/dev/null; then
        echo "lsposed uids: $(tr '\n' ' ' < "$LSP_UIDS")"
    else
        echo "! lsposed_uids.list 发布失败: $LSP_UIDS"
    fi
    if [ -d "/debug_ramdisk/zloader-lsposed" ] && [ "/debug_ramdisk/zloader-lsposed" != "$LSPDIR" ]; then
        cp -f "$LSP_UIDS" "/debug_ramdisk/zloader-lsposed/lsposed_uids.list" 2>/dev/null
        chmod 0644 "/debug_ramdisk/zloader-lsposed/lsposed_uids.list" 2>/dev/null
        chcon u:object_r:system_file:s0 "/debug_ramdisk/zloader-lsposed/lsposed_uids.list" 2>/dev/null
    fi
    # 可选开关：第三方模块 .so 的路径映射匿名化（默认关）。
    # /dev 是 tmpfs，重启就没了，所以以 /data 里的同名文件为准重建。
    if [ -f "$VARDIR/anon_thirdparty.flag" ] || [ -f "$VARDIR/anon_mem.flag" ]; then
        : > "$LSPDIR/anon_thirdparty.flag" 2>/dev/null
        : > "$LSPDIR/anon_mem.flag" 2>/dev/null
        chmod 0644 "$LSPDIR/anon_thirdparty.flag" "$LSPDIR/anon_mem.flag" 2>/dev/null
        chcon u:object_r:system_file:s0 "$LSPDIR/anon_thirdparty.flag" 2>/dev/null
        chcon u:object_r:system_file:s0 "$LSPDIR/anon_mem.flag" 2>/dev/null
        echo "anon_mem: on（空名 memfd + VMA 中性命名，默认开启）"
    else
        rm "$LSPDIR/anon_thirdparty.flag" "$LSPDIR/anon_mem.flag" 2>/dev/null || :
        echo "anon_mem: off"
    fi
fi

fi

# 7. 180 秒开机看门狗（软重启准备脚本调用本脚本时不重复挂看门狗）
if [ "${ZLB_SOFT_PREP:-0}" != "1" ]; then
# 7. 180 秒开机看门狗
(
    /system/bin/sleep 180
    if [ "$(getprop sys.boot_completed)" != "1" ]; then
        echo "===== $(date '+%m-%d %H:%M:%S') WATCHDOG: 180s 未完成开机，自动熔断 =====" >> "$LOG"
        for p in $(zloader_all_pids); do kill -9 "$p" 2>/dev/null; done
        set_desc "[❌ Disabled] Boot-loop protection triggered; eBPF-based Zygote process injection framework bypassed. Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
    touch "$MODDIR/disable"
        touch "$VARDIR/watchdog_fired"
    else
        printf '0\n' > "$VARDIR/boot_guard.cnt.tmp" && mv -f "$VARDIR/boot_guard.cnt.tmp" "$VARDIR/boot_guard.cnt"
        rm -f "$VARDIR/boot_guard.tripped"
        echo "watchdog: boot completed, boot_guard cleared, stood down" >> "$LOG"
    fi
) </dev/null >/dev/null 2>&1 &
fi

# 8. v0.3.1 单守护：只拉起 zloader，内置 broker / module dir / fork worker。
#    启动前清理升级遗留的旧 zl_companion 进程、PID 与 socket，避免旧实例抢占
#    companion_broker.sock 或让 ps 里继续出现第二个“守护”。
for p in $(root_pids '[z]l_companion'); do kill -9 "$p" 2>/dev/null; done
rm "$VARDIR/companion.pid" "$VARDIR/standalone_companion.pid" 2>/dev/null || :
rm "$VARDIR/companion.skip" "$VARDIR/companion.out" "$VARDIR/companion.log" "$VARDIR/module_status.state" 2>/dev/null || :
rm -f "$VARDIR/companion_broker.sock" "$LSPDIR/companion.sock" "$LSPDIR/scope.sock" /dev/.zloader/lsposed/scope.sock /dev/.zloader/lsposed/companion.sock /dev/.d/s /dev/.d/b /dev/.d/c 2>/dev/null || :

_builtin_alive=0
_cur_pids=$(zloader_all_pids)
if [ -n "$_cur_pids" ] && [ -f "$VARDIR/runtime_state" ]; then
    _cur_origin=$(grep -m1 '^origin=' "$VARDIR/runtime_state" 2>/dev/null | cut -d= -f2-)
    if [ "$_cur_origin" = "builtin" ]; then
        _builtin_alive=1
        echo "builtin zloader already active (pids=$_cur_pids), preserving early-boot daemon"
    fi
fi

if [ "$_builtin_alive" = "1" ]; then
    echo "builtin takeover: skip module daemon launch"
else
    for p in $(zloader_all_pids); do kill -9 "$p" 2>/dev/null; done
    cleanup_stale_zloader_pid "$VARDIR"
    ZLOADER_MODDIR="$MODDIR" ZLOADER_VARDIR="$VARDIR" setsid "$MODDIR/bin/zloader" "$LSPDIR/liblsposed_loader.so" </dev/null >>"$VARDIR/zloader.out" 2>&1 &
    echo "zloader launched launcher=$!"
    # v0.6.4-123 内部迭代：不把 shell 的 $! 直接写入 zloader.pid，
    # 由 zloader 自身 + 下方 sync_zloader_pidfile 写入与 pidof zloader 一致的主 PID。
fi

/system/bin/sleep 3
if [ -n "$(zloader_all_pids)" ]; then
    echo "zloader ALIVE after 3s"
    if [ "$_bc" != "1" ]; then
        echo "trying" > "$VARDIR/trying"
    else
        rm "$VARDIR/trying" 2>/dev/null || :
    fi
    sync_zloader_pidfile "$VARDIR" >/dev/null 2>&1 || :
    # 存活确认后第一时间原子清零 boot_guard.cnt（并撤销 trying/tripped），
    # 不等待 service.sh 尾部辅助逻辑，避免 late_start 中断误判失败。
    clear_boot_guard_after_zloader_alive "$VARDIR"
    # beta9: 初始化成功落盘标记，供 env_detect 区分常驻与开机后热拉起
    : > "$VARDIR/boot_stage_ok"
else
    echo "! zloader 3 秒内退出，原因见 $VARDIR/zloader.exit"
    set_desc "[❌ Failed] Daemon exited during startup; check logs. Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
fi
