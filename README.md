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

- **四级精准 eBPF 触发**：自适应 `fexit → kretprobe → tracepoint → uprobe`，零内核修改、零 LKM、零常驻 Zygote 钩子；量产 GKI ARM64 自动落地 `kretprobe/__sys_setresgid` 单钩子，静置功耗极低。
- **独立运行与多框架兼容**：支持不安装 XP 框架独立运行，仅加载第三方 Zygisk 与 ZN 原生模块（ZN API v3/v4 洁净室兼容层）；已安装时自动识别 Vector-ZD、Vector 2.2 与 LSPosed 2.2。
- **私有 ELF 装载与热路径缓存**：默认私有 ELF 装载（支持 RELR / PT_TLS 与严格 W^X），内置载荷与 `packages.list` / 作用域热路径缓存，显著降低 App 冷启动注入耗时。
- **安全版白名单精准 Umount**：默认关闭，按需在 `umount.list` 显式启用（禁止 `*`），经 UID 资格、Mount Namespace 三路比对与双层白名单四道护栏执行异步卸载。
- **双风格 WebUI 与零中断热刷**：内置 MIUIX · Monet 与 Material 3 四语言面板，作用域与配置变更通过 `inotify` / `SIGUSR1` 热重载，覆盖升级自动保留用户配置。
- **全场景 Root 与防砖保护**：原生适配 KernelSU / SukiSU / APatch / Magisk 与纯临时 Root；具备安装期内核门禁、单次冷启动熔断与内置 `verify.sha256` 防篡改自校验。
- **硬件与策略合规**：AArch64 全链路原生 ARMv9 BTI 保护，模块 `sepolicy.rule` 保持 0 条静态规则，严守 5 张 eBPF Map 上限。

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
