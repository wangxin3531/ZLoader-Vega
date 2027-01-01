# ZLoader-Vega

[![License: MITNC (MIT + Not Claude)](https://img.shields.io/badge/License-MITNC%20%28MIT%20%2B%20Not%20Claude%29-blue.svg)](LICENSE)

简体中文 | [English](README_EN.md)

ZLoader-Vega 是一套**基于 eBPF 的 Zygote 进程注入框架，提供洁净室兼容层，稳定适配部分主流 Zygisk / ZN 原生模块**。它通过 `sched_process_exec` / `task_newtask` 跟踪 Zygote 派生进程，在目标进程 specialize 阶段完成载荷装载；本身不是 Zygisk 实现，兼容层按公开 ABI 独立实现 Zygisk Next Native Module API（ZN API v3/v4），可加载 `zn_modules.txt` 清单中的原生模块与部分主流第三方 Zygisk 模块。

支持不安装 Vector-ZD / LSPosed 独立刷入运行；安装 XP 框架时按 `vector_zd → zygisk_vector → zygisk_lsposed → lsposed → jingmatrix_lsposed` 自动识别主框架并写入 `primary_framework.id`。

## 核心特性（8 条）

1. **零内核修改的 eBPF 注入**：不使用 LKM、不常驻 Hook Zygote、不隐藏 `/proc`；`sched_process_exec` / `task_newtask` 只负责发现与一次性 `SIGSTOP`，用户态完成注入后必定 `SIGCONT`。
2. **四级自适应精准触发**：`fexit → kretprobe → tracepoint → uprobe`。量产 GKI ARM64 优先落到 `kretprobe/__sys_setresgid` 单钩子，不重挂全局 `raw_syscalls/sys_exit`；BTI 5/5、`MISSING=0`。
3. **Zygisk Next 兼容层**：宿主第三方 Zygisk 模块 + ZN 原生模块双通道；ZN API v4 十槽函数表兼容 v3 前八槽，支持 PLT / inline hook、符号解析、companion 连接与运行时查询。
4. **无 XP 框架独立运行**：`liblsposed.so` 缺失时只加载第三方 Zygisk 与 ZN 模块并记录独立模式；五框架探测结果贯通脚本、Rust 状态与 WebUI。
5. **三态无痕 Umount 与动态 SELinux**：`off / custom / global` 三态，默认 `off`；自定义态走 `umount.list` 显式 opt-in，全局态覆盖 UID 10000–89999 普通 App，并可用 `umount_exclude.list` 勾选例外；禁止 `*`，经 UID 资格、mount 基准与路径深度排序四道护栏；`sepolicy.rule` 仅提供唯一最小静态白名单规则 `allow system_server system_server process execmem`，`execmem` 仍只在启用且实际注入 `system_server` 的模块存在时按需补丁（否则记录 `sepolicy=skipped_not_needed`），绝不写入 `/data/adb/modules/zygisk_lsposed/`；公共启动逻辑集中在 `bin/common_lib.sh`，事件驱动 `unmap_uprobes` 不重挂全局 sys_exit。
6. **单模块隔离、启动 ANR 与开机自愈（v0.5.5）**：`ModuleQuarantine` 按 `(module_id, uid)` 连续 3 次失败熔断，核心框架严格分账、绝不连坐；同一 UID 30 秒内重复启动且未收到 `prss ok` 累计启动 ANR，三振隔离；`watchdog_fired` / `boot_guard.tripped` 后只隔离上一轮 system_server 的非核心模块，`quarantine.state` 原子落盘，`SIGUSR1` 热重载清零。32/64 缺失 ABI 只记 debug 并安静跳过；companion 采用 500ms peek / 1500ms 请求有界超时；冷启动注入使用 `MAX_INFLIGHT_INJECT=4` 有界并发与同一 PID 严格去重。
7. **低开销与全量自校验**：始终 5 张 eBPF Map（4 显式 + aya-log）；最近 20 次冷启注入耗时透出 p50/p95，`BOOT_CFG_SIZE == 4168`；无后台轮询线程，静置 10 秒零额外唤醒；模块包 29 条目双清单：`verify.sha256` 以随机盐乱序盲化锁定 22 个常驻只读载荷（含根目录 `LICENSE` 与 `THIRD_PARTY_NOTICES.md`），`verify.meta.sha256` 锁定 2 个 `META-INF` 引导文件与一次性 `customize.sh`（3 条），安装期逐字节复核、运行期在启动/开机后/reload/周期节点复核。
8. **原生诊断与毫秒热重载（v0.5.8）**：`zloader --diag` 用单进程、零 `getprop`/`grep` fork 采集 18 个 section 并输出原有 `DIAG_SUM|`/`DIAG_OK|` 协议；`zloader --reload --soft` 直接定位守护 PID 发 `SIGUSR1`，WebUI 热重载不再起 shell；两者在二进制缺失或异常时由 `export_diag.sh` / `reload_zloader.sh` 无缝回退旧路径。Root 识别升级为 ZALDSu / FinaSU / SukiSU / KernelSU Next / KernelSU / APatch / Magisk 精准变体，`stage.rs` 增加 32/64 混装、幂等与符号链接逃逸防护。

## 支持环境与已实测适配矩阵

- **Android**：Android 12–17；当前 Android 12–16 实测验证。
- **架构**：ARM64（arm64-v8a）/ ARM32（armeabi-v7a）。
- **内核**：GKI 5.10–6.x，具备 BTF 与 eBPF 权限；安装期硬门禁 Linux ≥ 5.8，并要求 `sched_process_fork` + `raw_syscalls/sys_enter` + `raw_syscalls/sys_exit` 或 `uprobe_events` 至少一路可用。
- **Root**：KernelSU / SukiSU / APatch / Magisk，或纯临时 Root。
- **XP 框架**：可选；支持 Vector-ZD、Vector 2.2 与 LSPosed 2.2。

| 类别 | 实测/支持对象 | 状态 | 边界说明 |
|---|---|---|---|
| ZN API v3/v4 原生模块 | 使用公开 ZN API 函数表、PLT/inline hook、符号解析与 companion 查询的模块 | 已实测适配部分主流模块；v4 十槽兼容 v3 前八槽 | 依赖私有符号、未公开内核接口或特定厂商 linker 内部结构的模块不保证兼容 |
| 第三方 Zygisk 模块 | 按公开 Zygisk API 与 `onLoad`/specialize 生命周期编译的模块 | 已适配部分主流模块，按 `module_id` 隔离；失败模块进入 quarantine | 不承诺枚举式 100% 兼容；依赖未文档化 Zygisk Next 扩展或私有 ABI 的模块可能失败 |
| XP 框架 | Vector-ZD / Vector 2.2 / LSPosed 2.2 | 自动识别主框架并写入 `primary_framework.id`；无框架可独立运行 | 不内置、不分发 XP 框架 |
| 设备 / 平台 | realme RMX5060（MT6989 / Android 15 / GKI 6.1.128）、Redmi K Pad（MT6991 / Android 16 / GKI 6.6） | 实测通过 | 非 GKI 内核、缺 BTF/eBPF 权限或非标准 linker 布局不保证；请先在测试设备验证 |
| 通用设备 | Android 12–17 / GKI 5.10–6.x | 满足以上条件后支持 | 不在真实设备验证前承诺兼容 |

## 目录结构

```text
ZLoader-Vega/
├── module/zloader/            # KSU/Magisk 模块（刷机包内容）
│   ├── post-fs-data.sh        # 开机部署载荷、白名单同步、看门狗
│   ├── service.sh             # 常驻 supervisor、日志轮转、作用域热重载
│   ├── bin/                   # seed / soft_reboot_prep / scope_sync / 诊断
│   ├── webroot/index.html     # 四语言全屏 WebUI
│   └── sepolicy.rule          # 仅 1 条最小 execmem 白名单规则 + 注释
├── zloader/
│   ├── loader/ebpf/           # eBPF 发现、SIGSTOP/SIGCONT 与遥测
│   ├── loader/userspace/      # zloader + monitor + umount + quarantine
│   ├── api/lsposed-loader/    # 载荷注入、ZN API、FD/W^X 守卫
│   ├── companion/             # 单守护 broker 与 companion 超时
│   └── common/                # 共享常量、conceal、circuit
├── module/zloader/webroot_v2/ # WebUI V2 模块化源码与 assemble.py
├── third_party/aya/           # 内联 aya eBPF 框架（含本地补丁，独立许可）
├── tools/                     # 静态门禁、不变量引用检查、宿主回归
├── docs/INVARIANTS.md         # 12 条形式化不变量
├── docs/UMOUNT-TAKEOVER.md    # Umount 全权接管与回退说明
├── docs/BUILD-VALIDATION-139.md # 本地 / 只验不发 CI 验证说明
├── .github/FUNDING.yml        # 赞助配置模板（上线前管理员确认链接）
├── CHANGELOG.md
├── LICENSE
├── THIRD_PARTY_NOTICES.md
└── update.json
```

发布产物与版本记录见 [GitHub Releases](https://github.com/wangxin3531/ZLoader-Vega/releases) 与 [CHANGELOG.md](CHANGELOG.md)。

## 安装与使用

1. 在 KernelSU / SukiSU / APatch / Magisk 中刷入 `ZLoader-Vega-v0.6.5-139-<sha5>-release.zip`，重启后由 `post-fs-data.sh` 部署载荷并启动守护进程。
2. 打开模块 WebUI，在「作用域」中按包名或 UID 选择应用；未选择时保持默认 `off`，不会改动任何进程的 mount namespace。
3. 需要无痕卸载时，在作用域页的卸载配置卡选择「自定义」或「全局卸载」。自定义模式只处理 `umount.list` 中的普通应用；全局模式覆盖 UID 10000–89999，排除列表通过「管理」展开编辑并写入 `umount_exclude.list`，系统进程与孤立进程始终排除。切回 `off` 后常驻助手立即退出，不留下后台进程。
4. 推荐关闭 Root 管理器自带的默认卸载与隐藏挂载记录开关，由 ZLoader 统一接管；切换前备份、逐步验证与回退步骤见 [docs/UMOUNT-TAKEOVER.md](docs/UMOUNT-TAKEOVER.md)。接管说明只保留在该文档中，WebUI 不再常驻展示接管提示，也绝不修改 Root 管理器设置。

## 从源码构建

```bash
cd zloader
ZL_CARGO_BIN=/path/to/cargo bash scripts/build_linux.sh all release
ZL_CARGO_BIN=/path/to/cargo bash scripts/build_armv7_linux.sh
cd ..
cargo run --manifest-path zloader/Cargo.toml -p xbuild --offline -- pack --src-root . --variant release
```

构建需要 Android NDK、Rust nightly 与 `bpf-linker`；成品包、源码包与 Build Receipt 的 SHA-256 随内部迭代归档提供。

## 协议

本项目自研核心采用 **MITNC（MIT + Not Claude）** 协议，属于 **Source-Available（源码公开，基于 MITNC 协议）** 发布模式，完整条款见根目录 [`LICENSE`](LICENSE)。`third_party/aya` 目录保持物理隔离，作为独立第三方依赖适用其自身许可（原始版权与许可声明汇总见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)），不纳入本项目主协议。

### 历史与协议说明

1. ZLoader-Vega 获 Mufanc/z-loader 原作者授权；自 v0.6.3 起核心全部独立重写，版权人有权对新版本重定协议（MITNC）。
2. 全仓自研部分为零第三方 GPL 传染代码，兼容层以洁净室方式对齐公开 ABI，不复制第三方实现代码。
3. `third_party/aya` 为 MIT / Apache-2.0 宽松协议且物理隔离，原始版权与许可声明见 `third_party/aya/LICENSE-MIT`、`third_party/aya/LICENSE-APACHE` 与根目录 `THIRD_PARTY_NOTICES.md`。
4. 协议变更不追溯 v0.6.3 之前的历史版本；历史版本继续按其发布时附带的许可条款执行。

## 赞助支持

项目源码公开免费，不设付费墙。赞助完全自愿，仅用于真机测试与维护（测试设备、系统升级回归和后续适配），不影响功能与更新安排。配置模板见 `.github/FUNDING.yml`，具体链接由管理员在上线前确认。

## 致谢

感谢 [Mufanc/z-loader](https://github.com/Mufanc/z-loader) 提供的原始项目与基础思路。
