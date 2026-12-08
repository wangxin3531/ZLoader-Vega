# ZLoader-Vega

**简体中文** | [English](README_EN.md)

> 作者：`wangxin3531 / Mufanc`
> 开源协议：[GPL-3.0](LICENSE)（上游授权确认见 [Mufanc/z-loader#7](https://github.com/Mufanc/z-loader/issues/7)）

**ZLoader-Vega** 是一套基于 **eBPF 的 Android Zygote 与原生进程注入框架**（另寻蹊径的纯用户态 + 内核 eBPF 触发路线）。它通过内核 eBPF 跟踪 Zygote 派生进程，在目标进程 specialize 阶段完成载荷装载，具备零内核修改、零 LKM 依赖、零自定义 `sepolicy.rule`、默认 `tracepoint` 零 4 KB 匿名可执行脏页等特性。

本项目**不是 Zygisk 实现**，但提供第三方 Zygisk 模块桥接层以及 **Zygisk Next Native Module API（ZN API v3/v4）洁净室兼容层**，可按 `zn_modules.txt` 清单加载并注入原生模块。仓库内 `zygisk*` 命名仅指“兼容宿主第三方 Zygisk 模块”的桥接层。

完整变更记录见 [CHANGELOG.md](CHANGELOG.md)。

## 已支持的设备与环境矩阵

### 已真机实测设备

| 设备 / 平台 | SoC / 架构 | 系统与内核 | Root 方式 | 实测状态 |
| :--- | :--- | :--- | :--- | :--- |
| **realme RMX5060** | MT6989（天玑 9300+ / ARMv9.2-A 硬件 BTI） | Android 15 (API 35) / GKI `6.1.128-android14-11` / 4 KB 页 | 常驻 SukiSU Nova | **全项实测 PASS**（`tracepoint` 默认生效、104 条作用域覆盖保留、总物理内存 ~25.3 MB、3 个隔离常驻 Worker 零 FD 泄漏） |
| **Redmi K Pad (`25079RPDCC`)** | MT6991 / MT8799 (ARM64) | Android 16 (API 36) / GKI `6.6.77-android15-8-4k` / 4 KB 页 | 临时 Root 软重启 | **实测 PASS**（64/32 位 `compat_check` 与框架激活通过；已支持独立目录解耦与 `doctor` 运维命令） |
| **天玑 9500 平台设备** | 天玑 9500 (ARM64) | GKI `6.12.58` | 常驻 Root | **实测 PASS**（沿用同一验证热路径） |

> 同平台 GKI 5.10–6.x 机型大多可适配，具体取决于内核是否开启完整 eBPF（RingBuf / `bpf_send_signal_thread`）与 `tracepoint/raw_syscalls` 或 `uprobe_events`。

### 通用环境要求与支持范围

- **Android**：Android 12–17（API ≥ 31，已在 Android 12–16 实测验证）。
- **架构**：ARM64（`arm64-v8a`，原生 ARMv9 BTI 合规）/ ARM32（`armeabi-v7a`）。
- **内核**：Linux ≥ 5.8（GKI 5.10–6.x 推荐），需具备 `/sys/fs/bpf`、`CONFIG_BPF` / `CONFIG_BPF_SYSCALL`，以及 `tracepoint`（`sched_process_fork` + `raw_syscalls`）或 `uprobe_events` 至少一路可用；支持 CO-RE / BTF 自适应与无 BTF 兜底。
- **Root 方案**：KernelSU / SukiSU Nova / APatch / Magisk，或纯临时 Root（独立目录运行）。
- **边界说明**：不提供 LSPosed/Xposed API（可搭配 [Vector-ZD](https://github.com/wangxin3531/Vector-ZD) 使用）；ZN 兼容层只覆盖 Zygisk Next Native Module API，不承诺第三方模块的全部私有行为。

## 核心特性

- **私有 ELF 装载器**：默认私有装载路径，可写 `use_system_linker.flag` 回退系统 linker；支持 RELR / ANDROID_REL / PT_TLS 与 phdr 快照。
- **零中断热刷 & 单次开机防砖熔断**：作用域与配置通过 `SIGUSR1` 同进程刷新；冷启动未完成一次即自动写 `disable` 熔断，软重启不误触发。
- **双风格四语言 WebUI**：内置 MIUIX · Monet（默认）与 Material 3，支持简体中文、繁體中文、English、日本語；提供作用域可视化管理、日志自动轮转与一键脱敏诊断包导出。
- **ZN 原生模块兼容**：按 `/data/adb/modules/<id>/zn_modules.txt` 经 `sched_process_exec` 原生注入，提供 ZN API v4 10 槽函数表并向后兼容 v3。

## 目录结构

```text
ZLoader-Vega/
├── README.md                  # 项目说明与设备支持矩阵
├── CHANGELOG.md               # 版本变更记录
├── LICENSE                    # GNU GPL-3.0 协议
├── update.json                # 管理器在线更新清单
├── module/zloader/            # KSU / SukiSU / APatch / Magisk 模块模板
│   ├── customize.sh           # 安装期硬门禁体检、boot_plan 预制与作用域保留
│   ├── post-fs-data.sh        # 开机部署载荷、白名单同步、看门狗
│   ├── service.sh             # 常驻 supervisor：存活检查、日志轮转、作用域热重载
│   ├── start_standalone.sh    # 独立/临时 Root 启动、restart 与 doctor 体检
│   ├── uninstall.sh           # 卸载优雅收尾
│   ├── bin/                   # reload_zloader / seed / scope_sync / env_detect 等
│   └── webroot/index.html     # 四语言 WebUI
├── zloader/                   # 注入底座（Rust workspace）
│   ├── loader/ebpf/           # eBPF tracepoint / uprobe / 聚合遥测
│   ├── loader/userspace/      # zloader 主程序、monitor 与预检
│   ├── api/lsposed-loader/    # 载荷注入、私有 ELF 装载器、ZN API 与 zl_scope_sync
│   ├── companion/             # 单守护内置 broker 与常驻隔离 worker 池
│   ├── api/zygisk-compat/     # 第三方 Zygisk 模块 API v4 桥接层
│   └── common/ api/bridge/ xbuild/ scripts/
├── third_party/aya/           # 内联 aya eBPF 框架源码（含本地补丁）
└── tools/                     # 打包脚本、静态门禁与主机侧回归单测
```

## 从源码构建

- **工具链**：Rust `nightly-2024-09-01`，target `aarch64-linux-android` 与 `armv7-linux-androideabi`，`bpf-linker`，Android NDK。
- 在 `zloader/` 下执行 `scripts/build_linux.sh ebpf|userspace|all release` 与 `scripts/build_armv7_linux.sh`（可用 `ZL_NDK`、`ZL_CARGO_BIN` 覆盖路径）。
- 使用 `tools/pack_zl_v020.py` 与 `tools/test_customize_preserve.sh` 执行全量静态门禁、脚本语法与宿主机回归检查。

## 多 eBPF 模块共存边界

- 默认 `tracepoint` 档不挂载 uprobe，也不调用 `unmap_uprobes`，因此不会与其他 tracepoint / kprobe
  类 eBPF 模块争用同一符号，可与它们并行共存。
- 仅当回退到 `uprobe_fallback` 档时才会装载 uprobe；此时建议避免与其他 uprobe 类模块混挂，
  以减少同一符号上的探针叠加。

## 安全口径（可复验）

- 模块侧 `sepolicy.rule` 保持 0 条有效规则；作用域通道按 `SO_PEERCRED` / `pidfd_getfd` 最小化放行。
- 白名单条目经严格字符集校验，拒绝 `*`、`uid:0`、空白与换行注入；companion 路径严格拒绝 `..` 与越界访问。
- 源码仓库与源码包不含编译产物（`target/`、`__pycache__/`）、APK/SO/DEX 二进制、keystore 与明文口令。

## 致谢

- 上游注入底座原作者：[Mufanc/z-loader](https://github.com/Mufanc/z-loader)（GPL-3.0 开源授权确认见 [Issue #7](https://github.com/Mufanc/z-loader/issues/7)）
- 上游 eBPF 框架：[aya](https://github.com/aya-rs/aya)（Apache-2.0 / MIT）
