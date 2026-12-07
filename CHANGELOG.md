# CHANGELOG

本文件记录 ZLoader-Vega 的版本变更。仓库只发布源码与发布元数据，二进制成品包见
[Releases](https://github.com/wangxin3531/ZLoader-Vega/releases)。

---

## v0.3.0 · 2026-12-06

公开发布版（`versionCode=300`）。相比 `v0.2.0`，本版把注入链路、eBPF 稳定性、第三方模块
作用域与运维体验整体推进了一档，并在真机上完成全量回归。

### 一、核心装载与自卸载

- **`elf_loader` 私有装载器转为默认路径**：不再依赖系统 linker，`UND dladdr == 0` 已成为
  常规状态；保留 `use_system_linker.flag` 作为回退开关。
- **新增 `ZlbBootCfg v2`** 引导配置结构，统一三架构的装载参数与自卸载字段。
- **三架构尾调自卸载**：AArch64 / ARM32 / x86_64 均支持 `libc::munmap` 尾调回收桥接库映射；
  无常驻模块的进程在卸载后自动释放，不留下映射残留。

### 二、eBPF 与运行时稳定性

- **双轨通道**：`RingBuf` 与 `PerfEventArray` 并行支持，按内核能力自动选择。
- **消除 eBPF 侧 `.unwrap()`**，补全 Verifier 合规修复（`mode=tracepoint`、
  `fallback_reason=NONE` 可读）。
- **跳过嵌套 `AppZygote`**：只读探测阶段过滤嵌套派生，避免重复接管。
- **`late-load` 状态机**：配合 `SIGUSR1` 实现零中断热刷，`SIGTERM` 优雅退出。

### 三、独立作用域与自动归类

- **作用域文件拆分为 `scopes/<id>.list`**，与全局 `allow.list` 彻底分流：第三方目标只进
  eBPF 白名单，不会误触发主载荷加载。
- **五类自动归类引擎**：`keymint_system`、`applist_hide`、`seccomp_filter`、
  `media_provider`、`generic`，按模块类型决定收窄范围。
- **只读桥接第三方 KSU 模块通用配置**：支持无后缀 `config`、`apps.list`、`targets.txt` 等
  清单；应用隐藏类模块自动收窄至两个 `MediaProvider` 包。
- **`post-fs-data` 零窗口首启同步** 与 1.5 秒热重载。

### 四、临时 Root 支持情况

- **本版与以往所有版本均不支持临时 Root 模式**。模块依赖常驻守护进程完成开机部署、
  存活巡检与作用域热刷，临时提权环境不具备该前提条件。
- 包内 `start_standalone.sh` 为早期实验遗留脚本，不构成受支持的运行方式。

### 五、WebUI 与运维

- **MIUIX · Monet / Material 3 双风格**，四语言（简体中文、繁體中文、English、日本語）。
- **炭灰夜景配色**（`#1b1d22`/`#262930`、`#1d2026`/`#272b33`）。
- **作用域弹窗双字段搜索**：中文应用名与包名同时匹配。
- **日志自动轮转**（`log_policy.conf`）与一键脱敏诊断包导出。

### 六、配套框架依赖

- **本版尚未脱离 Vector-ZD**：启用 ZLoader-Vega 前必须先安装并启用
  [Vector-ZD](https://github.com/wangxin3531/Vector-ZD)，单独刷入本模块不会进入可用状态。
  与框架解耦的计划排在后续版本。

### 七、安全与门禁

- `sepolicy.rule` **0 条有效规则**。
- `bin/zloader` 0 处 `/ns/mnt`；`bin/zl_companion` 0 处 `/attr/current`。
- 全量脚本 `mksh` 合规；白名单条目经包名字符集校验。
- **212 项宿主单测通过 / 0 失败**，**393 条静态门禁 OK / 0 FAIL**。

---

## v0.2.0 · 2026-12-03

纯 tracepoint 引擎版。

- 默认注入引擎由 `uprobe` 切换为 **eBPF `tracepoint` + 栈上跳板**，不向目标进程代码段写入断点。
- 新增系统进程与 `sharedUserId` 应用（`uid < 10000`）的 `nice_name` / `app_data_dir` 精确解析。
- 新增 `use_uprobe.flag` 回退开关。
- `module.prop` 状态指示器更新为 `[✅ Active | tracepoint]` / `[✅ Active | uprobe]`。

---

## v0.1.0 · 2026-12-03

首个公开版本。

- 面向 Android 12–17 的进程级注入运行时，基于 eBPF `uprobe` + `ptrace`。
- 内置 WebUI 状态面板与动态 `module.prop` 状态指示（`✅` / `❌`）。
- 支持 `arm64-v8a` / `armeabi-v7a`，Linux 内核 5.10–6.x。

---

## 成品包校验

| 版本 | 文件 | 字节数 | SHA-256 |
|---|---|---:|---|
| v0.3.0 | `ZLoader-Vega-v0.3.0.zip` | 3,054,920 | `c5475b22f9c85a114b14aa1cb625ac4694002ba8bbd8f9c592a08ff80f43a041` |
| v0.3.0 | `ZLoader-Vega-Source-v0.3.0.zip` | 1,159,983 | `541bcde5d0e6febd66ae6e7a6eb9c7339c7c1f2dfad39fcb97301e74a6bc2734` |
| v0.2.0 | `ZLoader-Vega-v0.2.0.zip` | 2,886,011 | `7e961991555b1d97800c1df449ca5f6686caefe66a6d441e88a000b1815a7275` |
| v0.1.0 | `ZLoader-Vega-v0.1.0.zip` | 2,859,534 | `4682b98570bf495795a6a16032607eea8fd02971d122f4706acfe21a58a8b47d` |

---

## 支持边界

- **Android**：理论支持 Android 12–17。**Android 15（GKI 6.1.128）已完成真机全绿验证**。
- **内核**：GKI 5.10–6.x，需开启 BTF 与 eBPF。同平台 GKI 6.1 机型大多可适配，视具体内核
  是否开启 `CONFIG_UPROBES` / eBPF 而定。
- **架构**：`arm64-v8a` / `armeabi-v7a`。
- **Root 方案**：KernelSU / SukiSU / Magisk。

---

## 协议与致谢

- 本项目采用 **GNU General Public License v3.0**（见 [LICENSE](LICENSE)）。
- 注入底座衍生自 [Mufanc/z-loader](https://github.com/Mufanc/z-loader)，原作者已在
  [Issue #7](https://github.com/Mufanc/z-loader/issues/7) 明确表示无额外要求、欢迎继续
  公开发布与维护。
- 内联上游 eBPF 框架 [aya](https://github.com/aya-rs/aya) 遵循 Apache-2.0 / MIT 双协议，
  见 `third_party/aya/` 下的 `LICENSE-APACHE` 与 `LICENSE-MIT`。
