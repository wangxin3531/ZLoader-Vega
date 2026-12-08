# ZLoader-Vega

简体中文 | [English](README_EN.md)

ZLoader-Vega 是一套基于 **eBPF 的 Zygote 进程注入与兼容框架**。它通过
`sched_process_exec` / `task_newtask` 跟踪 Zygote 派生进程，在目标进程
specialize 阶段完成载荷装载；**它不是 Zygisk 实现**，但提供
**Zygisk Next Native Module API（ZN API v3/v4）洁净室兼容层**，可按
`zn_modules.txt` 清单加载并注入原生模块。仓库内 `zygisk*` 命名指“兼容宿主
第三方 Zygisk 模块”的桥接层，不代表本框架自身是 Zygisk。

ZLoader-Vega 支持**不安装 Vector-ZD / LSPosed，独立刷入运行**；此时只加载
宿主第三方 Zygisk 模块与 ZN 原生模块，安装期不再把 XP 框架载荷作为硬前置。
安装 XP 框架时按 `vector_zd → zygisk_vector → zygisk_lsposed → lsposed →
jingmatrix_lsposed` 的优先级自动识别当前主框架，并把模块名写入
`primary_framework.id`；已适配 Vector-ZD、Vector 2.2 与 LSPosed 2.2。

发布产物与版本记录见 [GitHub Releases](https://github.com/wangxin3531/ZLoader-Vega/releases)
与 [CHANGELOG.md](CHANGELOG.md)。

## 核心特性

- **无 XP 框架独立运行**：`post-fs-data.sh`、`reload_zloader.sh`、`service.sh`
  与 `soft_reboot_prep.sh` 只要求 `liblsposed_loader.so`；缺少
  `liblsposed.so` 时记录独立模式日志并继续部署，不再中止或循环自愈。
- **五框架主载荷自动探测**：统一按 `vector_zd → zygisk_vector →
  zygisk_lsposed → lsposed → jingmatrix_lsposed` 探测，`primary_framework.id`
  贯通脚本、Rust 状态输出与 WebUI；适配 Vector-ZD、Vector 2.2、LSPosed 2.2。
- **安装期完整内核硬门禁**：`customize.sh` 在刷入前检查 Android API ≥ 31、
  arm64、Linux ≥ 5.8（RingBuf / `bpf_send_signal_thread`）、`/sys/fs/bpf`、
  `CONFIG_BPF` / `CONFIG_BPF_SYSCALL`，以及 `sched_process_fork` +
  `raw_syscalls/sys_enter` + `raw_syscalls/sys_exit` 或 `uprobe_events`
  至少一路可用；同时校验 `/system/lib64/libandroid_runtime.so` 可读。
- **启动方案预制**：安装期识别 KernelSU / SukiSU / APatch / Magisk / 纯临时
  Root，写出 `$VAR_DIR/boot_plan.conf`（`ROOT_TYPE`、内核版本、BPF/BTF、
  tracepoint/uprobe 能力、`RECOMMENDED_ENGINE`、`BOOT_STRATEGY`、冲突模块）。
  `post-fs-data.sh`、`start_standalone.sh` 与 `reload_zloader.sh` 读取该方案；
  用户手动 `force_uprobe.flag` / `use_uprobe.flag` 始终优先。
- **临时 Root 解耦**：companion 不再硬编码 `/data/adb/modules`，按
  `ZLOADER_MODULES_DIR` 优先、默认根回退解析模块与 `lsposed_uids.list`；
  `start_standalone.sh` 向 zloader/companion 显式导出 `ZLOADER_VARDIR` 与
  `ZLOADER_MODULES_DIR`。
- **standalone 运维命令**：`restart` 与 `doctor`；`status` 展示
  `RECOMMENDED_ENGINE`、`PERSISTENT_WORKERS`、`SCOPE_COUNT`、`CRASH_COUNT`。
- **私有 ELF 装载器**：默认私有装载路径，可写 `use_system_linker.flag`
  回退系统 linker；支持 RELR / ANDROID_REL / PT_TLS 与 phdr 快照。
- **零中断热刷**：作用域与配置变更通过 `SIGUSR1` 同进程刷新；100 条以上
  白名单批量走 `BPF_MAP_UPDATE_BATCH`，内核不支持时自动逐条回退。
- **单次开机防砖熔断**：冷启动未完成自动计数，一次失败即写入 `disable`；
  软重启/开机后手动执行只归零，不误熔断。
- **覆盖安装保留作用域**：`VAR_DIR` 下既有 `scopes`、`allow.list` 与运行
  状态不被清空，缺失文件才补齐。
- **双风格 WebUI**：内置 MIUIX · Monet（默认）与 Material 3，支持简体中文、
  繁體中文、English、日本語；概览页展示 `runtime_state`、档位、BTF、
  `crash_count` 与 `batch_map_update` 状态。
- **第三方模块配置桥接**：对 Seccomp / Generic 类 KSU 模块只读探测
  `config`、`apps.list`、`targets.txt` 等通用清单；密钥类与 HMA 类仍固定
  `system_server`。
- **ZN 原生模块兼容**：扫描 `/data/adb/modules/<id>/zn_modules.txt`，按
  `name=` / `path=` 选择目标进程，经 `sched_process_exec` 原生注入；目标侧
  提供 ZN API v4 10 槽函数表（PLT / inline hook、符号解析、companion 连接、
  runtime 查询），并保持 v3 模块前 8 槽兼容。
- **ARMv9 BTI 原生合规**：AArch64 的 Rust 标准库、C 依赖与自有 crate 统一
  `branch-protection=bti`，链接期 `bti-report=error` 校验；不使用
  `-Wl,-z,force-bti` 伪造。
- **零 `sepolicy.rule`**：模块包内策略文件只保留注释，0 条有效规则；作用域
  通道按 `SO_PEERCRED` / `pidfd_getfd` 最小化放行。
- **5 张 eBPF Map 上限**：严守 aya 0.12 的 5 Map 约束；`ZlbBootCfg` /
  `BOOT_CFG_SIZE` 锁死 `72 + 4096 = 4168` 字节。

## v0.4.x → v0.5.0 关键演进

- **四级自适应精准触发引擎**：`fexit → kretprobe → tracepoint → uprobe`。
  量产 Android GKI ARM64 因 kCFI 限制，自动落地
  `kretprobe/__sys_setresgid` 单钩子，不再重挂全局 `raw_syscalls/sys_exit`，
  零全局 sys_exit 开销。
- **安全版白名单精准 Namespace Umount**：`$VARDIR/umount.list` 显式 opt-in，
  默认关闭，禁止 `*`，并经过 UID 资格、namespace 三路比对、mountinfo 双层
  白名单与路径深度排序四道护栏；未配置时行为与旧版完全一致。
- **临时 Root 与软重启加固**：刷入后自动后台热部署；`action.sh` 无参一键拉起；
  软重启准备脚本与 boot guard 协同，避免误熔断。
- **热重载与脚本精简**：`inotify` 事件驱动零轮询热重载；`bin/common_lib.sh`
  收口公共启动方案、进程判活、框架探测、sepolicy、作用域发布与镜像逻辑，
  五份核心 Shell 保持精简。
- **测试与性能收口**：302 项 Rust 单测与确定性属性测试；v0.4.9 新增
  `packages.list` / 模块作用域 / `system_server` PID / 日志 FD 热路径缓存，
  每次 App 冷启动只做轻量 stat，不再全量读 200KB+ 清单或重复解析作用域。
- **v0.5.0 终极收口**：1.34 MB `liblsposed_loader.so` 走进程内
  `PAYLOAD_BLOB_CACHE`，注入热路径命中时只递增 `Arc` 引用计数；删除
  `TraceProbe` 实验死链路并保持 5 张 BPF Map；`conceal.rs` 严格 W^X；
  `after_specialize` 所有早退路径统一关闭 `companion_fd`；仓库新增
  `docs/INVARIANTS.md` 的 10 条形式化不变量与测试映射。

## 已支持设备与环境适配矩阵

| 设备 / 平台 | 芯片与系统 | 状态 |
|---|---|---|
| realme RMX5060 | MT6989 / Android 15 / GKI 6.1.128 | 实测通过 |
| Redmi K Pad | MT6991 / Android 16 / GKI 6.6 | 实测通过 |
| 天玑 9500 平台 | ARM64 / GKI 6.x | 适配验证 |
| 通用设备 | Android 12–17 / GKI 5.10–6.x | 满足下方条件后支持 |

通用要求：

- **Android**：理论支持 Android 12–17；当前在 Android 12–16 实测验证。
- **架构**：ARM64（arm64-v8a）/ ARM32（armeabi-v7a）。
- **内核**：GKI 5.10–6.x，需具备 BTF 与 eBPF 权限；安装期按 Linux ≥ 5.8
  硬门禁检查，并要求 `sched_process_fork` + `raw_syscalls/sys_enter` +
  `raw_syscalls/sys_exit` 或 `uprobe_events` 至少一路可用。
- **Root 方案**：KernelSU / SukiSU / APatch / Magisk，或纯临时 Root（独立目录）。
- **XP 框架**：可选。支持 Vector-ZD、Vector 2.2 与 LSPosed 2.2（含
  `zygisk_vector` / `zygisk_lsposed` / `lsposed` / `jingmatrix_lsposed`
  模块目录）；未安装时以独立模式运行，只加载第三方 Zygisk 与 ZN 原生模块，
  不提供 LSPosed/Xposed API。

## 目录结构

```text
ZLoader-Vega/
├── module/zloader/            # KSU/Magisk 模块（刷机包去掉二进制后的内容）
│   ├── post-fs-data.sh        # 开机部署载荷、白名单同步、看门狗
│   ├── service.sh             # 常驻 supervisor：存活检查、日志轮转、作用域热重载
│   ├── uninstall.sh           # 卸载优雅收尾（先 SIGTERM 退守护，再清残留）
│   ├── bin/                   # seed / soft_reboot_prep / scope_sync / 诊断导出等
│   ├── config/allow.list      # 默认注入白名单
│   └── webroot/index.html     # 四语言 WebUI
├── zloader/                   # 注入底座（Rust workspace）
│   ├── loader/ebpf/           # eBPF sched_process_exec / task_newtask / 聚合遥测
│   ├── loader/userspace/      # zloader 主程序 + monitor（scope.sock 服务端）
│   ├── api/lsposed-loader/    # 载荷注入 + zl_scope_sync；zn_api.rs 为 ZN 原生入口
│   ├── common/src/zn_manifest.rs  # zn_modules.txt 解析、ELF 校验与暂存
│   ├── companion/             # 单守护内置 broker / 常驻隔离 worker 池
│   ├── api/zygisk-compat/     # Zygisk API v4 兼容层（宿主第三方模块桥接）
│   ├── api/bridge/ common/ xbuild/
│   └── scripts/               # 构建与设备侧辅助脚本
├── third_party/aya/           # 内联的 aya eBPF 框架源码（含本地补丁）
├── tools/                     # 打包脚本、静态门禁与主机侧准入单测
├── CHANGELOG.md
├── LICENSE
└── update.json                # 发布更新清单
```

## 安装与使用

1. 将成品模块包刷入 Root 管理器并启用，重启后由 `post-fs-data.sh` 部署
   `liblsposed_loader.so`；若已安装并启用 Vector-ZD / LSPosed，则同时部署
   `liblsposed.so`，否则以独立模式继续。
2. **作用域管理**：在「作用域」页查看生效作用域，点「+ 选择应用」勾选目标
   应用或系统 uid，保存后通过 `--soft` 热刷生效。应用列表优先显示管理器提供
   的应用名，搜索框同时匹配应用名与包名；手工条目与 Vector 自动同步区块分别
   保存，互不覆盖。
3. **日志自动清理**：在「设置 → 运行日志」选择单份日志上限；可开关「开机自动
   清理旧日志」。策略写入 `/data/adb/zloader-vector/log_policy.conf`
   （`0644`，纯 LF），缺失时回落 `max_kb=256`、`keep_backup=0`、
   `clean_on_boot=0`、`diag_keep=5`。
4. **诊断包导出**：在「运行日志」页点「导出诊断包」，生成脱敏文本（不含序列
   号、IMEI、MAC 等个人标识）；按 `diag_keep` 自动只保留最近 3 / 5 / 10 份。
5. **独立运行排障**：执行 `start_standalone.sh doctor`，检查 `BOOT_PLAN`、
   `BROKER_SOCKET`、`RUNTIME_STATE` 与 `RECOMMENDED_ENGINE`；执行
   `start_standalone.sh restart` 可先停后起。

## 多 eBPF 模块共存边界

- 默认 `tracepoint` 档**不挂载 uprobe**，也不调用 `unmap_uprobes`，天然免疫
  多 uprobe 共存冲突，可与其他基于 tracepoint / kprobe 的 eBPF 模块并行。
- 仅当回退/强制到 `uprobe_fallback` 档时才装载 uprobe；此时建议避免与其他
  uprobe 类 eBPF 模块混挂，以减少同一符号上的探针叠加。

## 从源码构建

- **工具链**：Rust `nightly-2024-09-01`，target `aarch64-linux-android` 与
  `armv7-linux-androideabi`，`bpf-linker`，Android NDK。
- 在 `zloader/` 下使用 `scripts/build_linux.sh ebpf|userspace|all release`
  与 `scripts/build_armv7_linux.sh`（Linux 构建机）；NDK / Cargo 路径可用
  `ZL_NDK`、`ZL_CARGO_BIN` 覆盖。
- 打包与静态门禁由 `tools/pack_zl_v020.py` 完成：脚本 `sh -n`、WebUI
  `node --check`、版本一致性、白名单净化、禁用词与红线断言任一不满足即中止。

## 安全口径（可复验）

- 模块侧 `sepolicy.rule` 不保留任何自定义有效规则；作用域通道按对端凭据最小化放行。
- 白名单条目经过包名字符集校验，拒绝 `*`、`uid:0`、空白注入串与换行注入。
- companion 路径只接受 `/data/adb/modules/<id>/` 内的真实 `.so`，拒绝 `..`、空组件与越界路径。
- 源码包不含编译产物（`target/`、`build/`）、APK/SO/DEX 二进制、keystore 与明文口令。

## 致谢

- 注入底座原作者：[Mufanc/z-loader](https://github.com/Mufanc/z-loader)
- 上游 eBPF 框架：[aya](https://github.com/aya-rs/aya)（Apache-2.0 / MIT）
