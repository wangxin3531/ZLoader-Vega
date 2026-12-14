#!/system/bin/sh
# v0.6.0：早启动漏注自检（一次性，非法常驻）。
#
# 背景：FuseHide 这类 MediaFuse 分区模块必须在 zygote fork 出
# com.android.providers.media.module 的那个瞬间被注入；一旦那一轮错过，
# 后面没有任何"再试一次"的机会（进程已经起来了，注入点过去了），
# 但 ZLoader 侧仍然显示 ok，用户看到的就是"模块启用了但没生效"。
#
# 这里在开机尾段做一次轻量核对，只读状态、只写一个告警文件：
#   已启用 MediaFuse 模块 + media.module 在跑 + 本轮注入记录没命中它
#   → 落盘 missed_early_boot.state 交给 diag 与 WebUI 展示。
# **绝不**在 FUSE 活跃读写期去强杀 MediaProvider —— 那会直接把正在
# 挂载/读写的存储路径扯断，代价远大于漏注本身。
#
# 零常驻：由 service.sh 延迟 30 秒后台调用一次本脚本，跑完即退出。

VARDIR=${ZLOADER_VARDIR:-/data/adb/zloader-vector}
STATE="$VARDIR/missed_early_boot.state"
SCOPES="$VARDIR/scopes"
MODSTATUS="$VARDIR/module_status.state"

# 1) 收集声明了 media_provider 分区的已启用模块。
# 判定一份 scope 清单是不是 MediaFuse 模块：
#   1) 头部注释 `# auto-classified: media_provider`；
#   2) 或正文里直接写了 MediaProvider 包名（无注释头的纯包名清单，Bug 5）。
_is_media_list() {
    _ml_f=$1
    case "$(head -n 3 "$_ml_f" 2>/dev/null)" in
        *"auto-classified: media_provider"*) return 0 ;;
    esac
    while IFS= read -r _ml_l; do
        case "$_ml_l" in
            \#*) continue ;;
        esac
        case "$_ml_l" in
            *"com.android.providers.media.module"*) return 0 ;;
            *"com.google.android.providers.media.module"*) return 0 ;;
        esac
    done < "$_ml_f"
    return 1
}

_media_mods=""
if [ -d "$SCOPES" ]; then
    for _f in "$SCOPES"/*.list; do
        [ -f "$_f" ] || continue
        _id=${_f##*/}
        _id=${_id%.list}
        if _is_media_list "$_f"; then
            _media_mods="$_media_mods $_id"
        fi
    done
fi

# 没有 MediaFuse 模块就没什么可漏的，清掉历史告警后退出。
if [ -z "$_media_mods" ]; then
    [ -f "$STATE" ] && rm "$STATE" 2>/dev/null
    exit 0
fi

# 2) media.module 是否在跑（纯 /proc 扫描，不依赖 pidof，不看 pid 名截断）。
_media_pid=""
_mm_name="com.android.providers.media.module"
# 宿主机回归/诊断注入点：显式给了 pid 就不再扫 /proc（真机不设这个变量，
# 脚本行为与线上完全一致）。
if [ -n "${ZLOADER_EARLY_BOOT_PID_OVERRIDE:-}" ]; then
    _media_pid=$ZLOADER_EARLY_BOOT_PID_OVERRIDE
else
    for _d in /proc/[0-9]*; do
        [ -r "$_d/cmdline" ] || continue
        _cl=$(tr '\000' '\n' < "$_d/cmdline" 2>/dev/null | head -n 1)
        if [ "$_cl" = "$_mm_name" ]; then
            _media_pid=${_d#/proc/}
            break
        fi
    done
fi

# 进程还没起来：这一轮注入谈不上"漏"，交给下一轮开机再看。
if [ -z "$_media_pid" ]; then
    [ -f "$STATE" ] && rm "$STATE" 2>/dev/null
    exit 0
fi

# 3) 本轮注入记录里有没有 media_fuse 命中。
_hit=""
if [ -f "$MODSTATUS" ]; then
    while IFS= read -r _line; do
        case "$_line" in
            *"hits="*"media_fuse:"*) _hit=1; break ;;
        esac
    done < "$MODSTATUS"
fi

if [ -n "$_hit" ]; then
    [ -f "$STATE" ] && rm "$STATE" 2>/dev/null
    exit 0
fi

# 4) 确认漏注：写告警。用原子替换，避免 WebUI 读到半行。
_ts=$(date +%s 2>/dev/null || echo 0)
_tmp="$STATE.tmp"
printf '%s|%s|%s|%s\n' "$_ts" "$(echo $_media_mods | tr ' ' ',')" "$_mm_name" "$_media_pid" > "$_tmp" 2>/dev/null || exit 0
chmod 0644 "$_tmp" 2>/dev/null
mv "$_tmp" "$STATE" 2>/dev/null
exit 0