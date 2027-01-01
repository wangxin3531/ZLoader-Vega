# v0.4.5 安装期完整内核 / Root / 启动方案体检
# 硬性前置：Android 12+（API >= 31）且 arm64；任一必需能力不满足直接 abort。

PLAN_DIR=/data/adb/zloader-vector
MODULES_SCAN=${ZLOADER_MODULES_DIR:-/data/adb/modules}
_HARD=0

# v0.6.1：仅当旧目录的 module.prop 精确匹配上一版 ZLoader Compat Shim 特征时清理；
# 真实 ZygiskNext（id=zygisksu 但 name/version 不同）绝不触碰。
_zl_old_shim=/data/adb/modules/zygisksu
if [ -f "$_zl_old_shim/module.prop" ] \
    && grep -Fxq 'id=zygisksu' "$_zl_old_shim/module.prop" 2>/dev/null \
    && grep -Fxq 'name=ZLoader code (Compat Shim)' "$_zl_old_shim/module.prop" 2>/dev/null \
    && grep -Fxq 'version=vega101' "$_zl_old_shim/module.prop" 2>/dev/null; then
    rm -rf "$_zl_old_shim"
    ui_print "- Removed legacy ZLoader compat shim"
fi

_zl_hard_fail() {
    _HARD=1
    ui_print "! [FAIL] $1"
}

_API=${API:-0}
case "$_API" in
    ''|*[!0-9]*) _API=0 ;;
esac
if [ "$_API" -lt 31 ]; then
    ui_print "! Unsupported SDK: ${API:-unknown}"
    abort "! Minimal supported SDK is 31 (Android 12)"
fi
ui_print "- Device SDK: $_API"

# v0.6.0：x86_64（含 Android 13+ 的 x64 AVD）开始受支持。
# 包内只携带构建时选定的架构载荷，装机端按 $ARCH 复核，避免把 arm64 载荷
# 装到 x86_64 设备上后 exec 失败却报"已运行"。
case "${ARCH:-}" in
    arm64|aarch64)
        ZL_ARCH=arm64
        ui_print "- Device platform: arm64"
        ;;
    x64|x86_64)
        ZL_ARCH=x86_64
        ui_print "- Device platform: x86_64"
        ;;
    *)
        ui_print "! Unsupported platform: ${ARCH:-unknown}"
        abort "! This module requires an arm64 or x86_64 device"
        ;;
esac

# 载荷架构自检：读不到 ELF 头就按"未知"放行（部分 root 实现会把文件重定向），
# 但 ELF 明确是别的架构时必须中止，否则后面全是误导性 PASS。
_zl_elf_arch() {
    [ -f "$1" ] || return 1
    # 红线：只用 dd + printf，不碰 od / xxd / hexdump / awk。
    _magic=$(dd if="$1" bs=1 count=4 2>/dev/null)
    [ "$_magic" = "$(printf '\177ELF')" ] || return 1
    # e_machine 在 ELF 头第 19-20 字节（小端）：aarch64=0xb7，x86_64=0x3e。
    _m=$(dd if="$1" bs=1 skip=18 count=1 2>/dev/null)
    # 返回值必须与上面 ZL_ARCH 的词表完全一致（arm64 / x86_64）。
    # v0.6.0 P0：这里曾经返回 aarch64，与 ZL_ARCH=arm64 永不相等，
    # 导致所有真实 arm64 设备在装机第一步就 abort。
    if [ "$_m" = "$(printf '\267')" ]; then
        echo arm64
    elif [ "$_m" = ">" ]; then
        echo x86_64
    else
        echo unknown
    fi
}

# 抽成纯判定函数，便于宿主回归直接调用真实逻辑而不是复刻一份。
_zl_arch_mismatch() {
    # $1 = 载荷架构（可能为空/unknown），$2 = 设备架构
    [ -n "$1" ] && [ "$1" != "unknown" ] && [ "$1" != "$2" ]
}

_zl_payload_arch=$(_zl_elf_arch "$MODPATH/bin/zloader")
if _zl_arch_mismatch "$_zl_payload_arch" "$ZL_ARCH"; then
    abort "! Payload arch mismatch: package=$_zl_payload_arch device=$ZL_ARCH"
fi
ui_print "- Payload arch: ${_zl_payload_arch:-unknown}"

KVER=$(uname -r 2>/dev/null)
KVER=${KVER%%-*}
KMAJ=${KVER%%.*}
KMIN=0
case "$KVER" in
    *.*) _K_REST=${KVER#*.}; KMIN=${_K_REST%%.*} ;;
    *) KMIN=0 ;;
esac
case "$KMAJ" in ''|*[!0-9]*) KMAJ=0 ;; esac
case "$KMIN" in ''|*[!0-9]*) KMIN=0 ;; esac
ui_print "- Kernel version: ${KVER:-unknown}"

_CFG=
if [ -r /proc/config.gz ]; then
    _CFG=/proc/config.gz
elif [ -r "/boot/config-$(uname -r)" ]; then
    _CFG="/boot/config-$(uname -r)"
fi

_zl_cfg_has() {
    [ -n "$_CFG" ] || return 1
    if [ "$_CFG" = /proc/config.gz ]; then
        gzip -cd "$_CFG" 2>/dev/null | grep -q "^$1=y"
    else
        grep -q "^$1=y" "$_CFG" 2>/dev/null
    fi
}

# 1) Linux 5.8+ RingBuf / 5.5+ bpf_send_signal_thread 基线
if [ "$KMAJ" -lt 5 ] || { [ "$KMAJ" -eq 5 ] && [ "$KMIN" -lt 8 ]; }; then
    _zl_hard_fail "内核 ${KVER:-unknown} 缺少 BPF_MAP_TYPE_RINGBUF（Linux 5.8+）与 bpf_send_signal_thread（Linux 5.5+）完整支持"
fi

# 2) eBPF 子系统完整性
HAS_BPF=0
_BPF_OK=1
if [ ! -d /sys/fs/bpf ]; then
    _BPF_OK=0
    _zl_hard_fail "缺少 /sys/fs/bpf 挂载点"
fi
if [ -n "$_CFG" ]; then
    if ! _zl_cfg_has CONFIG_BPF; then
        _BPF_OK=0
        _zl_hard_fail "内核未开启 CONFIG_BPF"
    fi
    if ! _zl_cfg_has CONFIG_BPF_SYSCALL; then
        _BPF_OK=0
        _zl_hard_fail "内核未开启 CONFIG_BPF_SYSCALL"
    fi
fi
if [ "$_BPF_OK" = "1" ]; then HAS_BPF=1; fi

# 3) 触发引擎完整性
_TRACEFS=
for _d in /sys/kernel/tracing /sys/kernel/debug/tracing; do
    if [ -d "$_d/events" ]; then
        _TRACEFS=$_d
        break
    fi
done
if [ -n "$_TRACEFS" ]; then
    ui_print "- tracefs: $_TRACEFS"
else
    ui_print "! tracefs: unavailable"
fi

_TP_NODE=0
_SYS_NODE=0
_UP_NODE=0
if [ -n "$_TRACEFS" ]; then
    [ -e "$_TRACEFS/events/sched/sched_process_fork" ] && _TP_NODE=1
    if [ -e "$_TRACEFS/events/raw_syscalls/sys_enter" ] && [ -e "$_TRACEFS/events/raw_syscalls/sys_exit" ]; then
        _SYS_NODE=1
    fi
    [ -e "$_TRACEFS/uprobe_events" ] && _UP_NODE=1
fi

HAS_TRACEPOINT=0
if [ "$_TP_NODE" = "1" ] && [ "$_SYS_NODE" = "1" ]; then
    # 活体 tracefs 为第一真源，与 monitor.rs 实际挂载点（sched_process_fork + raw_syscalls）严格一致
    HAS_TRACEPOINT=1
elif [ -z "$_TRACEFS" ] && [ -n "$_CFG" ]; then
    if _zl_cfg_has CONFIG_TRACEPOINTS && _zl_cfg_has CONFIG_HAVE_SYSCALL_TRACEPOINTS; then
        HAS_TRACEPOINT=1
    fi
fi

HAS_UPROBE=0
if [ "$_UP_NODE" = "1" ]; then
    # 活体 uprobe_events 优先；仅 tracefs 不可用时才看静态配置。
    HAS_UPROBE=1
elif [ -z "$_TRACEFS" ] && [ -n "$_CFG" ]; then
    if _zl_cfg_has CONFIG_UPROBES && _zl_cfg_has CONFIG_UPROBE_EVENTS; then
        HAS_UPROBE=1
    fi
fi

if [ "$HAS_TRACEPOINT" = "1" ]; then
    RECOMMENDED_ENGINE=tracepoint
    ui_print "- trigger: tracepoint ready"
elif [ "$HAS_UPROBE" = "1" ]; then
    RECOMMENDED_ENGINE=uprobe
    ui_print "- trigger: tracepoint unavailable, uprobe ready (recommended=uprobe)"
else
    RECOMMENDED_ENGINE=none
    _zl_hard_fail "内核既不支持 tracepoint/raw_syscalls 也不支持 uprobe_events，缺少可用触发引擎"
fi

# 4) 运行时目标完整性
if [ ! -r /system/lib64/libandroid_runtime.so ]; then
    _zl_hard_fail "/system/lib64/libandroid_runtime.so 不可读"
fi

# 5) 附加信息项（不阻塞）
HAS_BTF=0
[ -e /sys/kernel/btf/vmlinux ] && HAS_BTF=1

# 6) Root 方式识别
ROOT_TYPE=temp_root
_KSU_BIN=
for _kp in /data/adb/ksu/bin/ksud /data/adb/ksud /system/bin/ksud; do
    [ -x "$_kp" ] && { _KSU_BIN=$_kp; break; }
done
if [ "${KSU:-}" = "true" ] || [ -n "${KSU_VER:-}" ] || [ -n "$_KSU_BIN" ]; then
    ROOT_TYPE=ksu
    case "${KSU_VER:-}" in
        *[Ss][Uu][Kk][Ii][Ss][Uu]*) ROOT_TYPE=sukisu ;;
    esac
    if [ -e /data/adb/ksu/.sukisu ] || [ -e /data/adb/ksu/sukisu ]; then
        ROOT_TYPE=sukisu
    fi
    if [ "$ROOT_TYPE" = "ksu" ] && [ -n "$_KSU_BIN" ]; then
        _KSU_CLI_VER=$("$_KSU_BIN" --version 2>/dev/null)
        case "$_KSU_CLI_VER" in
            *[Ss][Uu][Kk][Ii][Ss][Uu]*) ROOT_TYPE=sukisu ;;
        esac
    fi
elif [ "${APATCH:-}" = "true" ] || [ -n "${APATCH_VER:-}" ] || [ -x /data/adb/apd ] || [ -x /data/adb/ap/bin/apd ] || [ -x /system/bin/apd ]; then
    ROOT_TYPE=apatch
elif [ -n "${MAGISK_VER_CODE:-}" ] || [ -n "${MAGISK_VER:-}" ]; then
    ROOT_TYPE=magisk
fi

# 7) 冲突模块预警（只警告，不中断）
CONFLICT_WARN=
_XPOSED_N=0
if [ -d "$MODULES_SCAN" ]; then
    for _m in "$MODULES_SCAN"/*; do
        [ -d "$_m" ] || continue
        [ -e "$_m/disable" ] && continue
        _mid=${_m##*/}
        case "$_mid" in
            zygisksu|rezygisk|neo_zygisk|nyazygisk|zloader_probe)
                CONFLICT_WARN="$CONFLICT_WARN $_mid" ;;
            *lsposed*|*LSPosed*|*edxposed*|*EdXposed*)
                _XPOSED_N=$((_XPOSED_N + 1)) ;;
        esac
    done
fi
CONFLICT_WARN=${CONFLICT_WARN# }
if [ "$_XPOSED_N" -gt 1 ]; then
    CONFLICT_WARN="$CONFLICT_WARN multiple-xposed"
fi
CONFLICT_WARN=${CONFLICT_WARN# }
if [ -n "$CONFLICT_WARN" ]; then
    ui_print "! Warning: conflicting module(s) active: $CONFLICT_WARN"
fi

# 8) 启动策略
# 纯临时 Root 没有 /data/adb 管理目录时，把方案落到 standalone 实际使用的
# 独立目录；持久 Root 仍固定 /data/adb/zloader-vector。
if [ "$ROOT_TYPE" = "temp_root" ]; then
    if [ -n "${ZLOADER_VARDIR:-}" ]; then
        PLAN_DIR=$ZLOADER_VARDIR
    elif [ -n "${MODPATH:-}" ]; then
        PLAN_DIR=$MODPATH/var
    fi
fi
case "$ROOT_TYPE" in
    ksu|sukisu|apatch|magisk) BOOT_STRATEGY=persistent_post_fs ;;
    temp_root) BOOT_STRATEGY=temp_root_standalone ;;
    *) BOOT_STRATEGY=temp_root_standalone ;;
esac

ui_print "- Root type: $ROOT_TYPE"
ui_print "- BPF: $HAS_BPF  BTF: $HAS_BTF  Tracepoint: $HAS_TRACEPOINT  Uprobe: $HAS_UPROBE"
ui_print "- Boot plan: engine=$RECOMMENDED_ENGINE strategy=$BOOT_STRATEGY"
if [ -n "${KSU_VER:-}" ]; then ui_print "- Root version: $KSU_VER"; fi

if [ "$_HARD" = "1" ]; then
    abort "! Installation blocked: kernel/environment does not meet ZLoader-Vega requirements"
fi

# 8.5) v0.6.5-139 安装期硬件画像：只读探测 SoC / PAC / BTI / 用户态 VA 位宽，
# 输出适配提示并追加到 boot_plan.conf；不触碰、不覆盖任何用户手动 .flag。
_zl_prop_val() { getprop "$1" 2>/dev/null | tr -d '\r'; }
_zl_soc_man=$(_zl_prop_val ro.soc.manufacturer)
SOC_MODEL=$(_zl_prop_val ro.soc.model)
_zl_soc_plat=$(_zl_prop_val ro.board.platform)
_zl_soc_hw=$(_zl_prop_val ro.hardware)
_zl_soc_all=$(printf '%s %s %s %s' "$_zl_soc_man" "$_zl_soc_plat" "$_zl_soc_hw" "$SOC_MODEL" | tr 'A-Z' 'a-z')
SOC_VENDOR=generic
case "$_zl_soc_all" in
    *qualcomm*|*qcom*|*snapdragon*|*kalama*|*taro*|*lahaina*|*waipio*|*pineapple*) SOC_VENDOR=qcom ;;
    *mediatek*|*mtk*|*dimensity*|*helio*|*mt6*|*mt8*) SOC_VENDOR=mtk ;;
    *exynos*|*samsung*) SOC_VENDOR=exynos ;;
    *google*|*tensor*) SOC_VENDOR=tensor ;;
    *kirin*|*hisilicon*|*huawei*) SOC_VENDOR=kirin ;;
esac
[ -n "$SOC_MODEL" ] || SOC_MODEL=${_zl_soc_plat:-${_zl_soc_hw:-unknown}}

CPU_PAC=0
CPU_BTI=0
if [ -r /proc/cpuinfo ]; then
    while IFS= read -r _zl_line; do
        case "$_zl_line" in
            Features*|features*)
                for _zl_tok in $_zl_line; do
                    case "$_zl_tok" in
                        paca|pacg) CPU_PAC=1 ;;
                        bti) CPU_BTI=1 ;;
                    esac
                done
                ;;
        esac
    done < /proc/cpuinfo
fi

VA_BITS=48
_zl_va_max=0
if [ -r /proc/self/maps ]; then
    while IFS= read -r _zl_map; do
        _zl_end=${_zl_map#*-}
        _zl_end=${_zl_end%% *}
        case "$_zl_end" in ''|*[!0-9a-fA-F]*) continue ;; esac
        [ "${#_zl_end}" -le 12 ] || continue
        _zl_dec=$((0x$_zl_end)) 2>/dev/null || continue
        if [ "$_zl_dec" -gt "$_zl_va_max" ]; then _zl_va_max=$_zl_dec; fi
    done < /proc/self/maps
fi
if [ "$_zl_va_max" -gt 0 ]; then
    if [ "$_zl_va_max" -le $((0x8000000000)) ]; then VA_BITS=39
    elif [ "$_zl_va_max" -le $((0x10000000000)) ]; then VA_BITS=40
    elif [ "$_zl_va_max" -le $((0x40000000000)) ]; then VA_BITS=42
    else VA_BITS=48; fi
fi

if [ "$SOC_VENDOR" = "qcom" ] && [ "$CPU_PAC" = "1" ] && [ "$VA_BITS" = "39" ]; then
    SOC_PROFILE=qcom_pac_va39
    _zl_soc_hint="高通骁龙 39-bit VA + PAC：启用 39-bit 动态 VA 剥离 + entry_sp 序言签名 + 12s 冷开机超时兜底"
elif [ "$SOC_VENDOR" = "qcom" ] && [ "$CPU_PAC" = "1" ] && [ "$VA_BITS" -ge 48 ]; then
    SOC_PROFILE=qcom_pac_va48
    _zl_soc_hint="高通骁龙 48-bit VA + PAC：启用 48-bit VA 剥离 + entry_sp 签名 + BTI 兼容"
elif [ "$SOC_VENDOR" = "mtk" ]; then
    SOC_PROFILE=mtk_dimensity
    _zl_soc_hint="联发科天玑：按实测 PAC/VA 位宽自适应（无 PAC 零签名开销直通异步跳板，开启 PAC 自动走 entry_sp 签名链）"
else
    SOC_PROFILE=generic_arm64
    _zl_soc_hint="其他 ARM64 平台：按实测硬件特性动态组合"
fi
ui_print "- SoC: vendor=$SOC_VENDOR model=$SOC_MODEL PAC=$CPU_PAC BTI=$CPU_BTI VA_BITS=$VA_BITS profile=$SOC_PROFILE"
ui_print "- SoC profile: $SOC_PROFILE - $_zl_soc_hint"

# 9) 预制启动方案；只写 boot_plan.conf，绝不覆盖任何用户手动配置文件
mkdir -p "$PLAN_DIR" 2>/dev/null
_PLAN_TMP="$PLAN_DIR/.boot_plan.conf.tmp"
if printf 'ROOT_TYPE=%s\nKERNEL_VER=%s\nHAS_BPF=%s\nHAS_BTF=%s\nHAS_TRACEPOINT=%s\nHAS_UPROBE=%s\nRECOMMENDED_ENGINE=%s\nBOOT_STRATEGY=%s\nCONFLICT_WARN=%s\nSOC_VENDOR=%s\nSOC_MODEL=%s\nCPU_PAC=%s\nCPU_BTI=%s\nVA_BITS=%s\nSOC_PROFILE=%s\n' \
    "$ROOT_TYPE" "${KVER:-unknown}" "$HAS_BPF" "$HAS_BTF" "$HAS_TRACEPOINT" "$HAS_UPROBE" "$RECOMMENDED_ENGINE" "$BOOT_STRATEGY" "$CONFLICT_WARN" \
    "$SOC_VENDOR" "$SOC_MODEL" "$CPU_PAC" "$CPU_BTI" "$VA_BITS" "$SOC_PROFILE" > "$_PLAN_TMP" 2>/dev/null; then
    chmod 0644 "$_PLAN_TMP" 2>/dev/null
    mv -f "$_PLAN_TMP" "$PLAN_DIR/boot_plan.conf" 2>/dev/null
    ui_print "- boot_plan.conf: $PLAN_DIR/boot_plan.conf"
else
    rm "$_PLAN_TMP" 2>/dev/null
    ui_print "! boot_plan.conf write failed"
fi

# Build9：刷入新包时重置上一次版本遗留的开机保护状态。
# 旧测试包若把 boot_guard 计数推到熔断或留下 trying 标记，post-fs-data 会直接
# 跳过拉起 zloader 或自动 disable 模块，导致新版本"刷了也不生效"。
# 这几个文件只影响本模块自身，删掉即回到干净状态；watchdog_fired 是旧版
# 常驻守护自熔断留下的 WebUI 橙色「熔断/保护中」标记，升级时必须一并清掉。
VAR_DIR=/data/adb/zloader-vector
# 临时 Root 若已把启动方案落到独立目录，覆盖保留也使用同一 VAR_DIR。
if [ "${ROOT_TYPE:-}" = "temp_root" ] && [ "${PLAN_DIR:-/data/adb/zloader-vector}" != "/data/adb/zloader-vector" ]; then
    VAR_DIR=$PLAN_DIR
fi

# v0.6.1 双清单：verify.sha256 锁定 22 个常驻只读载荷（首行随机盐 + 22 行纯 hex
# 盲化值 salt:rel:raw_sha256，无路径无空格）；verify.meta.sha256 流式校验
# $ZIPFILE 内 3 条刷入期安装器（2 条 META-INF + customize.sh）。纯 mksh/toybox。
verify_package_integrity() {
    if [ "${ZLOADER_SKIP_VERIFY:-0}" = "1" ]; then
        ui_print "- Integrity check skipped (ZLOADER_SKIP_VERIFY=1)"
        return 0
    fi
    command -v sha256sum >/dev/null 2>&1 || abort "! sha256sum unavailable: cannot verify package"
    [ -s "$MODPATH/verify.sha256" ] || abort "! Integrity manifest missing: verify.sha256"

    _zl_salt=""
    _zl_have_salt=0
    _zl_rows=0
    _zl_seen=" "
    while IFS= read -r _zl_line || [ -n "$_zl_line" ]; do
        [ -n "$_zl_line" ] || abort "! Integrity manifest malformed: empty line"
        case "$_zl_line" in
            *"$(printf '\r')"*) abort "! Integrity manifest malformed: CR" ;;
        esac
        if [ "$_zl_have_salt" = "0" ]; then
            case "$_zl_line" in
                '# salt:'*) ;;
                *) abort "! Integrity manifest malformed: missing salt header" ;;
            esac
            _zl_salt=${_zl_line#'# salt:'}
            [ "${#_zl_salt}" -eq 32 ] || abort "! Integrity manifest malformed: bad salt length"
            case "$_zl_salt" in
                *[!0-9a-f]*) abort "! Integrity manifest malformed: bad salt" ;;
            esac
            _zl_have_salt=1
            continue
        fi
        [ "${#_zl_line}" -eq 64 ] || abort "! Integrity manifest malformed: bad blinded row length"
        case "$_zl_line" in
            *[!0-9a-f]*) abort "! Integrity manifest malformed: bad blinded row" ;;
        esac
        case "$_zl_seen" in
            *" $_zl_line "*) abort "! Integrity manifest malformed: duplicate row" ;;
        esac
        _zl_seen="$_zl_seen$_zl_line "
        _zl_rows=$((_zl_rows + 1))
    done < "$MODPATH/verify.sha256"
    [ "$_zl_have_salt" = "1" ] || abort "! Integrity manifest malformed: no salt"
    [ "$_zl_rows" -eq 22 ] || abort "! Integrity manifest malformed: expected 22 rows, got $_zl_rows"

    _zl_checked=0
    _zl_found=$(find "$MODPATH" -type f 2>/dev/null)
    for _zl_f in $_zl_found; do
        _zl_rel=${_zl_f#"$MODPATH"/}
        case "$_zl_rel" in
            customize.sh|verify.sha256|verify.meta.sha256|module.prop|.module.prop.tmp|config/allow.list|config/scopes/*|disable|remove|update|skip_mount)
                continue ;;
        esac
        _zl_raw=$(sha256sum "$_zl_f" 2>/dev/null)
        _zl_raw=${_zl_raw%% *}
        [ "${#_zl_raw}" -eq 64 ] || abort "! Integrity check FAILED: cannot hash protected payload"
        _zl_blind=$(printf '%s:%s:%s\n' "$_zl_salt" "$_zl_rel" "$_zl_raw" | sha256sum)
        _zl_blind=${_zl_blind%% *}
        case "$_zl_seen" in
            *" $_zl_blind "*) ;;
            *) abort "! Integrity check FAILED: protected payload mismatch" ;;
        esac
        _zl_checked=$((_zl_checked + 1))
    done
    [ "$_zl_checked" -eq 22 ] \
        || abort "! Integrity check FAILED: expected 22 protected files, got $_zl_checked"

    # 再校验 $ZIPFILE 内 3 条刷入期安装器（2 条 META-INF + customize.sh）；
    # 该目录不会被安装器解压到 $MODPATH，必须直接从 ZIP 流式读取。
    if [ -n "${ZIPFILE:-}" ] && [ -r "$ZIPFILE" ] && command -v unzip >/dev/null 2>&1; then
        [ -s "$MODPATH/verify.meta.sha256" ] \
            || abort "! Integrity manifest missing: verify.meta.sha256"
        _zl_meta_rows=0
        while IFS= read -r _zl_line; do
            [ -n "$_zl_line" ] || continue
            case "$_zl_line" in
                \#*) continue ;;
            esac
            _zl_hash=${_zl_line%%  *}
            _zl_rel=${_zl_line#*  }
            [ "$_zl_hash" != "$_zl_line" ] && [ -n "$_zl_hash" ] && [ -n "$_zl_rel" ] \
                || abort "! Integrity manifest malformed: $_zl_line"
            _zl_actual=$(unzip -p "$ZIPFILE" "$_zl_rel" 2>/dev/null | sha256sum)
            _zl_actual=${_zl_actual%% *}
            [ "$_zl_actual" = "$_zl_hash" ] \
                || abort "! Integrity check FAILED: $_zl_rel"
            _zl_meta_rows=$((_zl_meta_rows + 1))
            _zl_checked=$((_zl_checked + 1))
        done < "$MODPATH/verify.meta.sha256"
        [ "$_zl_meta_rows" -eq 3 ] \
            || abort "! Integrity check FAILED: expected 3 installer entries, got $_zl_meta_rows"
    fi

    [ "$_zl_checked" -ge 22 ] \
        || abort "! Integrity check FAILED: no files verified"
    ui_print "- Integrity check passed ($_zl_checked files verified)"
}

verify_package_integrity

# v0.3.1：只有 tripped 存在（上次确实触发了熔断）才联动移除自动写入的 disable；
# 用户手动关闭模块留下的 disable 不在此列，绝不能被一次刷机顺手打开。
if [ -f "$VAR_DIR/boot_guard.tripped" ] || [ -f "$VAR_DIR/integrity.tripped" ]; then
    rm /data/adb/modules/zloader_core/disable 2>/dev/null
    ui_print "- boot guard tripped marker found; auto-disable removed"
fi
rm -f "$VAR_DIR/integrity.tripped" \
      "$VAR_DIR/boot_guard.tripped" \
      "$VAR_DIR/boot_guard.cnt" \
      "$VAR_DIR/trying" \
      "$VAR_DIR/zloader.exit" \
      "$VAR_DIR/watchdog_fired" 2>/dev/null
ui_print "- boot guard state reset"

# v0.3.5 任务 A：覆盖安装保留用户已有作用域与开关。
# 只做“目标缺失才从旧目录补齐”的单向迁移，绝不拿新包 config 反向覆盖 VAR_DIR。
# 纯 mksh：不使用外部文本改写、进程级命名空间逃逸，也不强制中止安装。
_zl_preserve_one() {
    _src="$1"
    _dst="$2"
    if [ -f "$_dst" ]; then
        return 0
    fi
    if [ ! -f "$_src" ]; then
        return 1
    fi
    case "$_dst" in
        */*) mkdir -p "${_dst%/*}" 2>/dev/null ;;
    esac
    if cp -f "$_src" "$_dst" 2>/dev/null; then
        chmod 0644 "$_dst" 2>/dev/null
        return 0
    fi
    return 2
}

_zl_count_lines() {
    if [ -f "$1" ]; then
        _lc=$(wc -l < "$1" 2>/dev/null)
        echo "${_lc:-0}"
    else
        echo "0"
    fi
}

OLD_CONFIG=/data/adb/modules/zloader_core/config
_zl_preserved=0
_zl_migrated=0
_zl_overlay=0
if [ -d "$VAR_DIR" ] || [ -d "$OLD_CONFIG/scopes" ]; then
    _zl_overlay=1
fi

# 固定配置文件：VAR_DIR 已有就原样保留；只有缺失时才从旧模块目录补。
for _base in allow.list deny.list umount.list umount_exclude.list umount.mode enabled_modules.list use_system_linker.flag no_self_unload.flag legacy_sock.flag force_uprobe.flag zn_modules.list anon_thirdparty.flag anon_mem.flag umount.backend skip.list zygote_blacklist.list umount_scope.list; do
    if [ -f "$VAR_DIR/$_base" ]; then
        _zl_preserved=$((_zl_preserved + 1))
    else
        _zl_preserve_one "$OLD_CONFIG/$_base" "$VAR_DIR/$_base"
        case $? in
            0) _zl_preserved=$((_zl_preserved + 1)); _zl_migrated=$((_zl_migrated + 1)) ;;
        esac
    fi
done

# v0.6.2-r3 T3：开箱即用默认值。仅首次安装或条目缺失时写入；已有用户配置绝不覆盖。
_zl_seed_default_text() {
    _dst="$1"
    if [ -f "$_dst" ]; then
        return 0
    fi
    mkdir -p "${_dst%/*}" 2>/dev/null
    _tmp="$_dst.tmp.$$"
    cat > "$_tmp" 2>/dev/null || return 0
    chmod 0644 "$_tmp" 2>/dev/null
    mv -f "$_tmp" "$_dst" 2>/dev/null || rm "$_tmp" 2>/dev/null || true
    _zl_migrated=$((_zl_migrated + 1))
}
# v0.6.2-r4 P0-1：升级迁移时剔除存量 skip.list 中 r3 误写入的系统进程；保留用户自定义条目。
_zl_prune_legacy_skip() {
    _sf="$VAR_DIR/skip.list"
    [ -f "$_sf" ] || return 0
    _tmp="$_sf.tmp.$$"
    : > "$_tmp" 2>/dev/null || return 0
    _changed=0
    while IFS= read -r _line || [ -n "$_line" ]; do
        case "$_line" in
            com.android.systemui|com.android.phone|com.android.settings|com.android.bluetooth|com.android.nfc|com.android.se|com.android.shell|com.android.providers.media.module|uid:1053)
                _changed=1 ;;
            *) printf '%s\n' "$_line" >> "$_tmp" 2>/dev/null ;;
        esac
    done < "$_sf"
    if [ "$_changed" = 1 ]; then
        chmod 0644 "$_tmp" 2>/dev/null
        mv -f "$_tmp" "$_sf" 2>/dev/null || rm "$_tmp" 2>/dev/null || true
        _zl_migrated=$((_zl_migrated + 1))
    else
        rm "$_tmp" 2>/dev/null || true
    fi
}
_zl_prune_legacy_skip
# v0.6.2-r6 P0-3：升级首次安装时剔除旧版默认注入的 uid:1001（仅一次，后续手写保留）。
_zl_prune_legacy_allow() {
    _af="$VAR_DIR/allow.list"
    _mf="$VAR_DIR/.r6_allow_seen"
    [ -f "$_af" ] || return 0
    [ -f "$_mf" ] && return 0
    if grep -qx 'uid:1001' "$_af" 2>/dev/null; then
        _tmp="$_af.tmp.$$"
        if grep -vx 'uid:1001' "$_af" > "$_tmp" 2>/dev/null; then
            chmod 0644 "$_tmp" 2>/dev/null
            if mv -f "$_tmp" "$_af" 2>/dev/null; then
                _zl_migrated=$((_zl_migrated + 1))
            else
                rm "$_tmp" 2>/dev/null
            fi
        else
            rm "$_tmp" 2>/dev/null
        fi
    fi
    : > "$_mf" 2>/dev/null
    chmod 0644 "$_mf" 2>/dev/null
}
_zl_prune_legacy_allow
# v0.6.5-139 任务A：覆盖升级自动从旧 zygote_blacklist.list 剔除精确匹配行
# usap64/usap32（USAP 预派生池进程必须正常注入），保留 zygote_ocomp、注释、
# 空行与用户自定义条目；不改写其他手动 flag。
_zl_prune_legacy_usap_blacklist() {
    _zb="$VAR_DIR/zygote_blacklist.list"
    [ -f "$_zb" ] || return 0
    _tmp="$_zb.tmp.$$"
    : > "$_tmp" 2>/dev/null || return 0
    _changed=0
    while IFS= read -r _line || [ -n "$_line" ]; do
        case "$_line" in
            usap64|usap32)
                _changed=1 ;;
            *)
                printf '%s\n' "$_line" >> "$_tmp" 2>/dev/null ;;
        esac
    done < "$_zb"
    if [ "$_changed" = 1 ]; then
        chmod 0644 "$_tmp" 2>/dev/null
        if mv -f "$_tmp" "$_zb" 2>/dev/null; then
            _zl_migrated=$((_zl_migrated + 1))
            ui_print "- zygote_blacklist.list: 已自动放行 USAP 预派生池（移除旧 usap64/usap32 默认条目）"
        else
            rm "$_tmp" 2>/dev/null || true
        fi
    else
        rm "$_tmp" 2>/dev/null || true
    fi
}
_zl_prune_legacy_usap_blacklist
_zl_seed_default_text "$VAR_DIR/skip.list" <<'EOF'
# ZLoader-Vega 默认跳过注入名单（仅 WebView/Chrome 隔离沙箱子进程；可按需自定义）
com.android.webview:sandboxed_process
com.google.android.webview:sandboxed_process
com.android.chrome:sandboxed_process
EOF
_zl_seed_default_text "$VAR_DIR/zygote_blacklist.list" <<'EOF'
# 副 Zygote 默认跳过（USAP 预派生池保持注入）
zygote_ocomp
EOF
_zl_seed_default_text "$VAR_DIR/umount.backend" <<'EOF'
auto
EOF
if [ ! -f "$VAR_DIR/anon_mem.flag" ]; then
    : > "$VAR_DIR/anon_mem.flag"
    chmod 0644 "$VAR_DIR/anon_mem.flag" 2>/dev/null
    _zl_migrated=$((_zl_migrated + 1))
fi
if [ ! -f "$VAR_DIR/anon_thirdparty.flag" ]; then
    : > "$VAR_DIR/anon_thirdparty.flag"
    chmod 0644 "$VAR_DIR/anon_thirdparty.flag" 2>/dev/null
    _zl_migrated=$((_zl_migrated + 1))
fi
# v0.6.4-123 内部迭代：排除名单默认初始化为空文件，不含任何调试残留包名/UID；
# 已有用户名单原样保留（不覆盖、不计数为迁移）。
if [ ! -f "$VAR_DIR/umount_exclude.list" ]; then
    : > "$VAR_DIR/umount_exclude.list" 2>/dev/null
    chmod 0644 "$VAR_DIR/umount_exclude.list" 2>/dev/null
fi

# 独立作用域：逐文件迁移，目标已存在时绝不覆盖。
if [ -d "$OLD_CONFIG/scopes" ]; then
    for _src in "$OLD_CONFIG/scopes"/*.list; do
        [ -f "$_src" ] || continue
        _name=${_src##*/}
        case "$_name" in
            */*|*..*) continue ;;
        esac
        if [ -f "$VAR_DIR/scopes/$_name" ]; then
            _zl_preserved=$((_zl_preserved + 1))
        else
            _zl_preserve_one "$_src" "$VAR_DIR/scopes/$_name"
            case $? in
                0) _zl_preserved=$((_zl_preserved + 1)); _zl_migrated=$((_zl_migrated + 1)) ;;
            esac
        fi
    done
fi
mkdir -p "$VAR_DIR/scopes" 2>/dev/null
_zl_scope_files=0
for _sf in "$VAR_DIR/scopes"/*.list; do
    [ -f "$_sf" ] || continue
    _zl_scope_files=$((_zl_scope_files + 1))
done

if [ "$_zl_overlay" = "1" ]; then
    ui_print "- Preserved existing scope: $_zl_preserved file(s), migrated $_zl_migrated"
    for _base in allow.list deny.list umount.list umount_exclude.list umount.mode enabled_modules.list zn_modules.list; do
        if [ -f "$VAR_DIR/$_base" ]; then
            ui_print "  $_base: $(_zl_count_lines "$VAR_DIR/$_base") entries"
        else
            ui_print "  $_base: absent"
        fi
    done
    for _base in use_system_linker.flag no_self_unload.flag legacy_sock.flag force_uprobe.flag; do
        if [ -f "$VAR_DIR/$_base" ]; then
            ui_print "  $_base: enabled"
        else
            ui_print "  $_base: disabled"
        fi
    done
    ui_print "  scopes/*.list: $_zl_scope_files file(s)"
else
    ui_print "- Fresh install: no existing scope found"
fi

# p10 收口：管理器解压后的 action.sh 可能丢失可执行位（RMX5060/SukiSU Nova 实测），
# 这里显式补 0755；与打包脚本写入 zip 的外部权限属性形成双保险。
if [ -f "$MODPATH/action.sh" ]; then
    set_perm "$MODPATH/action.sh" 0 0 0755
fi
if [ -f "$MODPATH/bin/export_diag.sh" ]; then
    set_perm "$MODPATH/bin/export_diag.sh" 0 0 0755
fi


# v0.4.5 修订版：安装收尾即完成一次安全热部署。只在开机完成、无 boot_stage_ok、
# 未显式禁用自动拉起且当前没有 root zloader 时，才在后台起一次性协程。
_zl_root_zloader_running() {
    _zl_pid=$(cat "$VAR_DIR/zloader.pid" 2>/dev/null)
    case "$_zl_pid" in
        ''|*[!0-9]*) ;;
        *)
            if [ -d "/proc/$_zl_pid" ] \
                && [ "$(stat -c %u "/proc/$_zl_pid" 2>/dev/null)" = "0" ] \
                && kill -0 "$_zl_pid" 2>/dev/null; then
                return 0
            fi
            ;;
    esac
    for _zl_p in $(pgrep -f '[b]in/zloader' 2>/dev/null); do
        [ "$(stat -c %u "/proc/$_zl_p" 2>/dev/null)" = "0" ] || continue
        if kill -0 "$_zl_p" 2>/dev/null; then
            return 0
        fi
    done
    return 1
}

_zl_auto_stage=1
if [ "${ZLOADER_NO_AUTOSTART:-0}" = "1" ] \
    || [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] \
    || [ -f "$VAR_DIR/boot_stage_ok" ]; then
    _zl_auto_stage=0
fi
if [ "$_zl_auto_stage" = "1" ] && _zl_root_zloader_running; then
    _zl_auto_stage=0
fi
if [ "$_zl_auto_stage" = "1" ]; then
    ui_print "- Auto-start: no active daemon detected; background hot-staging scheduled (safe to Soft Reboot)"
    ZLOADER_AUTO_VARDIR="$VAR_DIR" ZLOADER_AUTO_MODPATH="${MODPATH:-/data/adb/modules/zloader_core}" \
        setsid sh -c '
            _av=${ZLOADER_AUTO_VARDIR:-/data/adb/zloader-vector}
            _am=${ZLOADER_AUTO_MODPATH:-/data/adb/modules/zloader_core}
            /system/bin/sleep 2
            _mod=/data/adb/modules/zloader_core
            if [ ! -x "$_mod/bin/zloader" ]; then
                _mod=$_am
            fi
            if [ -e "$_mod/disable" ]; then
                :
            else
                _alive=0
                _ap=$(cat "$_av/zloader.pid" 2>/dev/null)
                case "$_ap" in
                    ""|*[!0-9]*) ;;
                    *)
                        if [ -d "/proc/$_ap" ] \
                            && [ "$(stat -c %u "/proc/$_ap" 2>/dev/null)" = "0" ] \
                            && kill -0 "$_ap" 2>/dev/null; then
                            _alive=1
                        fi
                        ;;
                esac
                if [ "$_alive" = "0" ]; then
                    for _ap in $(pgrep -f "[b]in/zloader" 2>/dev/null); do
                        if [ "$(stat -c %u "/proc/$_ap" 2>/dev/null)" = "0" ] \
                            && kill -0 "$_ap" 2>/dev/null; then
                            _alive=1
                            break
                        fi
                    done
                fi
                if [ "$_alive" = "0" ] && [ -f "$_mod/bin/soft_reboot_prep.sh" ]; then
                    ZLOADER_VARDIR="$_av" sh "$_mod/bin/soft_reboot_prep.sh"
                fi
            fi
        ' </dev/null >/dev/null 2>&1 &
fi
