#!/system/bin/sh
# env_detect.sh — beta9 运行环境探测
# 由 post-fs-data.sh / service.sh / start_standalone.sh 共同 source。
# 纯 POSIX 结构，mksh 与 bash 均可直接 . 引入；不依赖任何第三方命令。

# 调用方应当已经设置 MODDIR；这里只做兜底。
[ -n "$MODDIR" ] || MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=.

# 探测用的 VARDIR：常驻脚本在 source 之前已设好，保持其默认行为不变；
# 独立启动脚本未设置时，按下面的档位给出独立目录默认值。
_zd_caller_var=${VARDIR:-}
_zd_var=${_zd_caller_var:-/data/adb/zloader-vector}

# 管理器环境变量：KernelSU / APatch / Magisk
_zd_mgr=0
if [ -n "$KSU" ] || [ -n "$APATCH" ] || [ -n "$MAGISK_VER_CODE" ]; then
    _zd_mgr=1
fi

# 是否位于 /data/adb/modules 下的常驻模块目录
_zd_native=0
case "$MODDIR" in
    /data/adb/modules/*) _zd_native=1 ;;
esac

# 本次开机是否已完成 post-fs-data 初始化
_zd_boot_ok=0
[ -f "$_zd_var/boot_stage_ok" ] && _zd_boot_ok=1

_zd_boot_completed=$(getprop sys.boot_completed 2>/dev/null)

# ---------------------------------------------------------------------------
# 档位判定：
#   persistent        常驻 root：管理器环境 + 开机阶段，或 boot_stage_ok 已落盘
#   temp_root         无管理器环境，或从 /data/local/tmp 等独立目录执行
#   temp_root_hybrid  开机后热拉起：有管理器/模块目录但 boot_stage_ok 缺失
# ---------------------------------------------------------------------------
RUNTIME_MODE=temp_root
ZLOADER_MODE_TRIGGER=no_manager

if [ "$_zd_boot_ok" = "1" ] && [ "$_zd_native" = "1" ]; then
    RUNTIME_MODE=persistent
    ZLOADER_MODE_TRIGGER=boot_stage_ok
elif [ "$_zd_native" = "0" ]; then
    # 独立目录（例如 /data/local/tmp/...）一律视为纯临时 root，
    # 不依赖 /data/adb 持久化。
    RUNTIME_MODE=temp_root
    ZLOADER_MODE_TRIGGER=standalone_dir
elif [ "$_zd_mgr" = "1" ] || [ -d /data/adb/modules ]; then
    if [ "$_zd_boot_completed" = "1" ]; then
        RUNTIME_MODE=temp_root_hybrid
        ZLOADER_MODE_TRIGGER=boot_completed_hot
    else
        RUNTIME_MODE=persistent
        ZLOADER_MODE_TRIGGER=manager_env
    fi
fi

# 目录变量：常驻档沿用调用方已有值；临时档位使用独立目录。
if [ "$RUNTIME_MODE" = persistent ]; then
    MODULES_DIR=${MODULES_DIR:-/data/adb/modules}
else
    # v0.2.1：调用方显式 VARDIR 优先，其次 ZLOADER_VARDIR，最后模块内 var。
    # 避免独立目录模式里外部环境变量反过来覆盖调用方已经定好的目录。
    if [ -z "$_zd_caller_var" ]; then
        VARDIR="${ZLOADER_VARDIR:-$MODDIR/var}"
    else
        VARDIR="$_zd_caller_var"
    fi
    MODULES_DIR="${ZLOADER_MODULES_DIR:-$MODDIR/modules}"
fi

# 兼容扫描：即使临时 root 也兼顾 /data/adb/modules 下已有的框架模块。
MODULES_COMPAT_DIR=
if [ -d /data/adb/modules ]; then
    MODULES_COMPAT_DIR=/data/adb/modules
fi

# 混合档启用 SELinux 热补丁检测与 system_server 晚加载流程；
# 供 start_standalone.sh / service.sh 直接判断。
ZLOADER_HOT_SEPOLICY=0
if [ "$RUNTIME_MODE" != persistent ]; then
    ZLOADER_HOT_SEPOLICY=1
fi

unset _zd_mgr _zd_native _zd_boot_ok _zd_boot_completed _zd_var _zd_caller_var
