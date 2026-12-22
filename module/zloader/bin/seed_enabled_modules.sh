#!/system/bin/sh
# v0.3.1 首次安装 enabled_modules.list 自动播种。
#
# 只在 $VARDIR/enabled_modules.list 完全不存在时工作；文件存在（哪怕用户
# 主动清空成 0 字节）一律原样保留，绝不覆盖用户配置。
#
# 扫描已启用且带有 zygisk 64/32 位 .so 的第三方模块，写入 0644 的
# $VARDIR/enabled_modules.list，并同步到 App 可读的 tmpfs 镜像
# $LSPDIR/enabled_modules.list。纯 mksh / toybox：只用 test/cp/chmod/sort/chcon。

VARDIR=${ZLOADER_VARDIR:-/data/adb/zloader-vector}
MODROOT=${ZLOADER_MODULES_ROOT:-/data/adb/modules}
LSPDIR=${ZLOADER_LSPDIR:-}
SEED_LOG="$VARDIR/seed.log"
WL="$VARDIR/enabled_modules.list"

mkdir -p "$VARDIR" 2>/dev/null

# 文件已存在（含空文件）→ 用户配置优先，直接退出。
[ -f "$WL" ] && exit 0

# 没有模块根目录时不做任何写入，避免凭空造出空文件后阻断后续首次播种。
[ -d "$MODROOT" ] || exit 0

TMP="$VARDIR/.enabled_modules.tmp.$$"
SORTED="$TMP.sorted"
: > "$TMP" 2>/dev/null || exit 0
COUNT=0
for mod in "$MODROOT"/*; do
    [ -d "$mod" ] || continue
    mid=${mod##*/}
    case "$mid" in
        ''|*[!A-Za-z0-9._-]*|*..*) continue ;;
    esac
    # 自身、Vega 主载荷与已知冲突注入器不进第三方白名单。
    case "$mid" in
        vector_zd|zloader_core|zygisk_vector|zygisk_lsposed|lsposed|jingmatrix_lsposed|rezygisk|zygisksu|zloader_probe) continue ;;
    esac
    [ -e "$mod/disable" ] && continue
    [ -e "$mod/remove" ] && continue
    [ -f "$mod/zygisk/arm64-v8a.so" ] || [ -f "$mod/zygisk/armeabi-v7a.so" ] || continue
    echo "$mid" >> "$TMP" 2>/dev/null && COUNT=$((COUNT + 1))
done

# 首次安装若一个第三方模块都没有，不落空文件：以后首次出现模块时仍能自动播种。
if [ "$COUNT" -le 0 ]; then
    rm "$TMP" "$SORTED" 2>/dev/null || :
    echo "seed: no enabled third-party zygisk module; enabled_modules.list left absent" >> "$SEED_LOG" 2>/dev/null
    exit 0
fi

sort -u "$TMP" > "$SORTED" 2>/dev/null || cp -f "$TMP" "$SORTED" 2>/dev/null
chmod 0644 "$SORTED" 2>/dev/null
if mv -f "$SORTED" "$WL" 2>/dev/null; then
    chmod 0644 "$WL" 2>/dev/null
    chcon u:object_r:system_file:s0 "$WL" 2>/dev/null
    echo "seed: enabled_modules.list created with $COUNT module(s) from $MODROOT" >> "$SEED_LOG" 2>/dev/null
else
    rm "$TMP" "$SORTED" 2>/dev/null || :
    echo "! seed: rename to $WL failed" >> "$SEED_LOG" 2>/dev/null
    exit 0
fi
rm "$TMP" 2>/dev/null || :

# 同步到 tmpfs：未显式传 LSPDIR 时按已部署 loader 的位置探测。
if [ -z "$LSPDIR" ]; then
    for _base in /dev /debug_ramdisk; do
        _d="$_base/zloader-lsposed"
        if [ -f "$_d/liblsposed_loader.so" ]; then
            LSPDIR="$_d"
            break
        fi
    done
fi
if [ -n "$LSPDIR" ] && [ -d "$LSPDIR" ]; then
    cp -f "$WL" "$LSPDIR/enabled_modules.list" 2>/dev/null
    chmod 0644 "$LSPDIR/enabled_modules.list" 2>/dev/null
    chcon u:object_r:system_file:s0 "$LSPDIR/enabled_modules.list" 2>/dev/null
    echo "seed: synced to $LSPDIR/enabled_modules.list" >> "$SEED_LOG" 2>/dev/null
fi
exit 0
