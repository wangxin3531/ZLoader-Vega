#!/system/bin/sh
MODDIR=${0%/*}
cd "$MODDIR" || exit 0

LOG=/data/adb/zloader-vector.log
VARDIR=/data/adb/zloader-vector

# beta9: 统一环境探测。常驻路径的 VARDIR 已按原默认值设好，档位判定沿用之。
if [ -f "$MODDIR/bin/env_detect.sh" ]; then
    . "$MODDIR/bin/env_detect.sh"
fi

# 0. 开机先清残留锁（防止跨重启 PID 复用误判）；同时清"本次开机已热重载"标记，
#    让 service.sh 在 boot_completed 后必定再热重载一次
rm -rf "$VARDIR/supervisor.lock" "$VARDIR/reload.lock" "$VARDIR/scope_watch.lock"
rm -f "$VARDIR/boot_reloaded"
# beta9: 上一轮遗留的初始化完成标记必须先清掉，避免热拉起档位误判
rm -f "$VARDIR/boot_stage_ok"
mkdir -p "$VARDIR"

# 0.5 开机先给日志做一次体积检查：上次关机前若刚好在阈值边缘，
#     这一步能保证本次开机的第一批日志写进干净文件，而不是继续堆在旧账上。
LOG_MAX=262144
for _lf in "$LOG" "$VARDIR/zloader.out" "$VARDIR/inject.log" "$VARDIR/companion.out"; do
    [ -f "$_lf" ] || continue
    _sz=$(stat -c %s "$_lf" 2>/dev/null || echo 0)
    [ "$_sz" -gt "$LOG_MAX" ] || continue
    cp -f "$_lf" "$_lf.1" 2>/dev/null
    : > "$_lf" 2>/dev/null
done

exec >>"$LOG" 2>&1
# 版本号不再写死：从 module.prop 读，避免升级后日志还标着旧版
VERSION=$(grep -m1 '^version=' "$MODDIR/module.prop" 2>/dev/null | cut -d= -f2-)
set_desc() {
    _cur=$(grep -m1 '^description=' "$MODDIR/module.prop" 2>/dev/null | cut -d= -f2-)
    [ "$_cur" = "$1" ] && return 0
    grep -v '^description=' "$MODDIR/module.prop" > "$MODDIR/.module.prop.tmp" 2>/dev/null || return 0
    printf 'description=%s\n' "$1" >> "$MODDIR/.module.prop.tmp"
    chmod 0644 "$MODDIR/.module.prop.tmp" 2>/dev/null
    mv -f "$MODDIR/.module.prop.tmp" "$MODDIR/module.prop" 2>/dev/null
}
echo "===== $(date '+%m-%d %H:%M:%S') zloader_core post-fs-data (${VERSION:-unknown}) ====="

# 1. 上次开机熔断检查
if [ -e "$VARDIR/trying" ]; then
    echo "! 上次开机未完成（trying 存在），自动禁用 zloader_core"
    set_desc "[❌ Disabled] Boot-loop protection triggered; runtime bypassed. Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
    touch "$MODDIR/disable"
    rm -f "$VARDIR/trying"
    exit 0
fi

# 1.5 v0.2.0 防卡开机看门狗（boot guard）
#     计数在每次 post-fs-data 起始 +1，service.sh 在 sys.boot_completed=1 后清零。
#     连续 2 次没走完开机流程 → 说明上次拉起让设备卡在开机阶段，本次跳过拉起，
#     留 tripped 标记供 WebUI 与日志排查。纯 mksh：只用 cat / case / test / echo。
BG_CNT="$VARDIR/boot_guard.cnt"
BG_TRIP="$VARDIR/boot_guard.tripped"
BG_N=0
[ -f "$BG_CNT" ] && BG_N=$(cat "$BG_CNT" 2>/dev/null)
case "$BG_N" in
    ''|*[!0-9]*) BG_N=0 ;;
esac
BG_N=$((BG_N + 1))
echo "$BG_N" > "$BG_CNT"
if [ "$BG_N" -ge 2 ]; then
    echo "! boot_guard: 连续 ${BG_N} 次未完成开机，本次跳过拉起 zloader（$BG_TRIP）"
    : > "$BG_TRIP"
    set_desc "[❌ Disabled] Boot-loop protection triggered; runtime bypassed. Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
    exit 0
fi

# 2. 冲突 Zygisk 注入器检测（不排斥已解耦的 zygisk_vector / zygisk_lsposed）
for m in zygisksu rezygisk neo_zygisk nyazygisk zloader_probe; do
    if [ -d "/data/adb/modules/$m" ] && [ ! -e "/data/adb/modules/$m/disable" ]; then
        echo "conflict: $m 仍处于启用状态，跳过启动"
        set_desc "[❌ Conflict] Another Zygisk implementation is active; runtime skipped. Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
        exit 0
    fi
done

# 3. 修复执行位
chmod 0755 "$MODDIR/bin/zloader" "$MODDIR/bin/zl_companion" "$MODDIR/bin/zl_scope_sync" "$MODDIR/bin/on_scope_change.sh" "$MODDIR/bin/reload_zloader.sh" 2>/dev/null

# 3.5 v0.1-beta6 P2-D：pgrep 只认属主为 root 的进程。
#     pgrep 匹配的是命令行，普通 App 一条 `exec -a zl_companion sleep 999999` 就能
#     造出一个"看起来是守护"的进程。清理阶段若把它算进来会误杀；判活阶段若把它
#     算进来就是"假活"——守护早就死了，supervisor 却永远不拉起。这里统一复核
#     /proc/<pid> 的属主（内核填，App 改不了）。本模块的守护一律由 root 拉起。
root_pids() {
    for _rp in $(pgrep -f "$1" 2>/dev/null); do
        [ "$(stat -c %u "/proc/$_rp" 2>/dev/null)" = "0" ] && echo "$_rp"
    done
}

# 4. 自动发现已启用的 XP 框架载荷（v1.3.2：优先 vector_zd，回退 zygisk_vector / zygisk_lsposed）
PAYLOAD_SRC=""
for cand in     /data/adb/modules/vector_zd/zygisk/arm64-v8a.so     /data/adb/modules/zygisk_vector/zygisk/arm64-v8a.so     /data/adb/modules/zygisk_vector/extras/lsposed/liblspd.so     /data/adb/modules/zygisk_lsposed/zygisk/arm64-v8a.so     /data/adb/modules/zygisk_lsposed/extras/lsposed/liblspd.so; do
    mod_root=${cand%/zygisk/*}
    mod_root=${mod_root%/extras/*}
    if [ -f "$cand" ] && [ ! -e "$mod_root/disable" ]; then
        PAYLOAD_SRC="$cand"
        break
    fi
done

if [ -z "$PAYLOAD_SRC" ]; then
    echo "! 未发现已启用的框架载荷（请先安装并启用 Vector 2.2 模块），退出"
    set_desc "[❌ Failed] Runtime payload missing; injection inactive. Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
    exit 0
fi
echo "discovered payload: $PAYLOAD_SRC"

# 5. 部署载荷到 App 可读 tmpfs
export ZLB_NOLOAD=1
LSPDIR=""
for base in /dev /debug_ramdisk; do
    d="$base/zloader-lsposed"
    rm -rf "$d" 2>/dev/null
    if mkdir -p "$d" 2>/dev/null && cp -f "$MODDIR/lib/liblsposed_loader.so" "$d/" 2>/dev/null; then
        LSPDIR="$d"
        break
    fi
done

if [ -z "$LSPDIR" ]; then
    echo "! 找不到可写的 payload 目录，退出"
    exit 0
fi

cp -f "$PAYLOAD_SRC" "$LSPDIR/liblsposed.so"
chmod 0755 "$LSPDIR"
chmod 0644 "$LSPDIR/liblsposed_loader.so" "$LSPDIR/liblsposed.so"
chcon -R u:object_r:system_file:s0 "$LSPDIR" 2>/dev/null
echo "payload ready: $LSPDIR"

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
    for cand in /data/adb/modules/vector_zd/zygisk/armeabi-v7a.so /data/adb/modules/zygisk_vector/zygisk/armeabi-v7a.so /data/adb/modules/zygisk_lsposed/zygisk/armeabi-v7a.so; do
        r=${cand%/zygisk/*}
        if [ -f "$cand" ] && [ ! -e "$r/disable" ]; then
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
    N32=0
    for mod in /data/adb/modules/*; do
        [ -d "$mod" ] || continue
        mid=${mod##*/}
        case "$mid" in
            vector_zd|zloader_core|zygisk_vector|zygisk_lsposed|rezygisk|zygisksu) continue ;;
        esac
        [ -e "$mod/disable" ] && continue
        [ -e "$mod/remove" ] && continue
        SO32="$mod/zygisk/armeabi-v7a.so"
        [ -f "$SO32" ] || continue
        cp -f "$SO32" "$MOD32/$mid.so" 2>/dev/null && chmod 0644 "$MOD32/$mid.so" && N32=$((N32 + 1))
    done
    echo "zygisk 32-bit modules deployed: $N32"
    chcon -R u:object_r:system_file:s0 "$LSPDIR" 2>/dev/null
else
    echo "32-bit: no /system/lib/libandroid_runtime.so, skipped"
fi

# 5.5 v1.4.0：通用 Zygisk API v4 多模块宿主 —— 扫描所有已启用模块的 arm64-v8a.so，
#     集中部署到 $LSPDIR/modules/<module_id>.so（0644）。vector_zd 已作为主载荷部署，跳过。
MODDIRS="$LSPDIR/modules"
rm -rf "$MODDIRS" 2>/dev/null
mkdir -p "$MODDIRS" 2>/dev/null
EXTRA_COUNT=0
for mod in /data/adb/modules/*; do
    [ -d "$mod" ] || continue
    mod_id=${mod##*/}
    case "$mod_id" in
        vector_zd|zloader_core|zygisk_vector|zygisk_lsposed|rezygisk|zygisksu) continue ;;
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
    rm -f "$LSPDIR/enabled_modules.list" 2>/dev/null
    echo "enabled list absent: 第三方模块保持关闭"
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
        vector_zd|zloader_core|zygisk_vector|zygisk_lsposed|rezygisk|zygisksu) continue ;;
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
    rm -f "$MIRROR_LIST"
    [ "$cnt" -gt 0 ] && echo "mirrored module dir: $mod_id ($cnt files)"
done
chcon -R u:object_r:system_file:s0 "$MODDIRS" 2>/dev/null
echo "module dir mirror total: $MIRROR_TOTAL bytes"

# 6. 同步白名单（仅当运行时白名单不存在时用默认模板初始化，保留 WebUI 修改）
if [ ! -f "$VARDIR/allow.list" ] && [ -f "$MODDIR/config/allow.list" ]; then
    cp -f "$MODDIR/config/allow.list" "$VARDIR/allow.list"
elif [ -f "$VARDIR/allow.list" ]; then
    grep -qx 'uid:1001' "$VARDIR/allow.list" 2>/dev/null || echo 'uid:1001' >> "$VARDIR/allow.list"
    grep -qx 'uid:2000' "$VARDIR/allow.list" 2>/dev/null || echo 'uid:2000' >> "$VARDIR/allow.list"
    cp -f "$VARDIR/allow.list" "$MODDIR/config/allow.list" 2>/dev/null
fi
echo "allow.list: $(grep -v '^#' "$VARDIR/allow.list" 2>/dev/null | grep -v '^$' | tr '
' ' ')"

# 6.5 v1.0.2：分流清单 —— LSPosed 只加载到这些 uid 的进程里
#     allow.list 里同时装着「Vector-ZD 作用域」和「第三方模块扩白」两类目标，
#     loader 无从区分，以前一律给它们加载 liblsposed.so，导致纯第三方目标
#     （如春秋检测）在 /proc/self/maps 里直接看到 LSPosed 载荷。
#     这里只把 Vector-ZD 推下来的条目换算成 uid 写进 lsposed_uids.list；
#     第三方扩白的目标不在此列，它们只拿第三方模块。
#     1000（system_server）恒在列首：清单异常时系统服务也不能哑。
LSP_UIDS="$LSPDIR/lsposed_uids.list"
LSP_TMP="$LSPDIR/.lsposed_uids.list.tmp"
PKG_LIST=/data/system/packages.list
ALLOW_SRC="$VARDIR/allow.list"
if [ -d "$LSPDIR" ]; then
    rm -f "$LSP_TMP" 2>/dev/null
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
    if [ -f "$VARDIR/anon_thirdparty.flag" ]; then
        : > "$LSPDIR/anon_thirdparty.flag" 2>/dev/null
        chmod 0644 "$LSPDIR/anon_thirdparty.flag" 2>/dev/null
        chcon u:object_r:system_file:s0 "$LSPDIR/anon_thirdparty.flag" 2>/dev/null
        echo "anon_thirdparty: on（第三方 .so 映射匿名化）"
    else
        rm -f "$LSPDIR/anon_thirdparty.flag" 2>/dev/null
        echo "anon_thirdparty: off"
    fi
fi

# 7. 180 秒开机看门狗
(
    /system/bin/sleep 180
    if [ "$(getprop sys.boot_completed)" != "1" ]; then
        echo "===== $(date '+%m-%d %H:%M:%S') WATCHDOG: 180s 未完成开机，自动熔断 =====" >> "$LOG"
        for p in $(root_pids '[b]in/zloader'); do kill -9 "$p" 2>/dev/null; done
        for p in $(root_pids '[z]l_companion'); do kill -9 "$p" 2>/dev/null; done
        set_desc "[❌ Disabled] Boot-loop protection triggered; runtime bypassed. Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
    touch "$MODDIR/disable"
        touch "$VARDIR/watchdog_fired"
    else
        echo "watchdog: boot completed, stood down" >> "$LOG"
    fi
) </dev/null >/dev/null 2>&1 &

# 8. 先起 companion（本版起常驻：即使主载荷不实现 companion，
#    它仍要提供 getModuleDir 的 root 代理与第三方模块 companion 通道），再起 zloader
for p in $(root_pids '[z]l_companion'); do kill -9 "$p" 2>/dev/null; done
rm -f "$VARDIR/companion.skip" 2>/dev/null   # 升级残留：本版起不再使用该标记
setsid "$MODDIR/bin/zl_companion" </dev/null >>"$VARDIR/companion.out" 2>&1 &
echo $! > "$VARDIR/companion.pid"

i=0
while [ ! -S "$VARDIR/companion_broker.sock" ] && [ ! -S "$LSPDIR/companion.sock" ] && [ "$i" -lt 25 ]; do
    /system/bin/sleep 0.2
    i=$((i + 1))
done

for p in $(root_pids '[b]in/zloader'); do kill -9 "$p" 2>/dev/null; done
setsid "$MODDIR/bin/zloader" "$LSPDIR/liblsposed_loader.so" </dev/null >>"$VARDIR/zloader.out" 2>&1 &
echo "zloader started pid=$!"
echo $! > "$VARDIR/zloader.pid"

/system/bin/sleep 3
if [ -n "$(root_pids '[b]in/zloader')" ]; then
    echo "zloader ALIVE after 3s"
    echo "trying" > "$VARDIR/trying"
    # beta9: 初始化成功落盘标记，供 env_detect 区分常驻与开机后热拉起
    : > "$VARDIR/boot_stage_ok"
else
    echo "! zloader 3 秒内退出，原因见 $VARDIR/zloader.exit"
    set_desc "[❌ Failed] Daemon exited during startup; check logs. Supports Android 12–17 (ARM64/ARM32, Kernel 5.10–6.x)."
fi
