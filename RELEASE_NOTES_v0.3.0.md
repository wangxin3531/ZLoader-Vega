# ZLoader-Vega v0.3.0

面向 Android 12–17 的 eBPF Zygote 进程注入与兼容框架（`arm64-v8a` / `armeabi-v7a`，
Linux 内核 5.10–6.x）。本版相比 `v0.2.0` 在注入链路、eBPF 稳定性、第三方模块作用域与
运维体验上整体推进一档。

## 本版亮点

**装载与自卸载**
- `elf_loader` 私有装载器转为默认路径，不再依赖系统 linker（可用 `use_system_linker.flag` 回退）
- AArch64 / ARM32 / x86_64 三架构 `libc::munmap` 尾调自卸载，无常驻模块的进程自动回收映射

**eBPF 与运行时**
- `RingBuf` / `PerfEventArray` 双轨通道，按内核能力自动选择
- 消除 eBPF 侧 `.unwrap()`，补全 Verifier 合规修复
- 只读探测跳过嵌套 `AppZygote`，避免重复接管
- `late-load` 状态机 + `SIGUSR1` 零中断热刷 + `SIGTERM` 优雅退出

**独立作用域与自动归类**
- 每个模块使用 `scopes/<id>.list`，与全局 `allow.list` 彻底分流；第三方目标不再误触发主载荷
- 五类自动归类引擎：`keymint_system` / `applist_hide` / `seccomp_filter` / `media_provider` / `generic`
- 只读桥接第三方 KSU 模块通用配置；应用隐藏类模块自动收窄至两个存储提供者包

**WebUI 与运维**
- MIUIX · Monet / Material 3 双风格，四语言，含炭灰夜景配色
- 作用域弹窗支持中文应用名与包名双字段搜索
- 日志自动轮转 + 一键脱敏诊断包导出

## 安装

**前置：必须先安装 [Vector-ZD](https://github.com/wangxin3531/Vector-ZD)**

当前版本尚未脱离 Vector-ZD，单独刷入 ZLoader-Vega 不会进入可用状态。

**常规 Root（KernelSU / SukiSU / Magisk）**

1. 先刷入并启用 Vector-ZD
2. 再刷入 `ZLoader-Vega-v0.3.0.zip`
3. 重启
4. 打开模块 WebUI，在「作用域」页添加目标应用

## 成品包校验

| 文件 | 字节数 | SHA-256 |
|---|---:|---|
| `ZLoader-Vega-v0.3.0.zip` | 3,054,920 | `c5475b22f9c85a114b14aa1cb625ac4694002ba8bbd8f9c592a08ff80f43a041` |
| `ZLoader-Vega-Source-v0.3.0.zip` | 1,159,983 | `541bcde5d0e6febd66ae6e7a6eb9c7339c7c1f2dfad39fcb97301e74a6bc2734` |

## 兼容性

- **Android**：理论支持 Android 12–17；**Android 15（天玑 9300+ / GKI 6.1.128 / 4KB 页）已完成真机全绿验证**
- **内核**：GKI 5.10–6.x，需开启 BTF 与 eBPF。同平台 GKI 6.1 机型大多可适配，视具体内核是否开启 `CONFIG_UPROBES` / eBPF 而定
- **Root**：KernelSU / SukiSU / Magisk（需常驻 Root）
- **配套框架**：当前版本未脱离 Vector-ZD，启用前需先装该框架
- **临时 Root**：本版与以往版本均不支持，包内 `start_standalone.sh` 为早期实验遗留
- 默认 `tracepoint` 档不挂载 uprobe，可与其他 tracepoint / kprobe 类 eBPF 模块并行；仅在回退到 `uprobe_fallback` 档时建议避免与其他 uprobe 类模块混挂

## 升级

从 `v0.2.0` 或早期 `v0.3.0` 测试版直接覆盖刷入并重启即可。旧版自动生成的 `scopes/*.list` 会按新分类规则自动迁移；手工编辑过的独立作用域文件保持只读，不会被覆盖。

## 问题反馈

请在 Issues 中提供：

1. 机型 / ROM 版本 / Android 版本
2. 内核版本（`uname -r`）
3. Root 方案（KernelSU / SukiSU / Magisk 及版本）
4. 复现步骤
5. WebUI「运行日志 → 导出诊断包」生成的脱敏文件

## 协议与致谢

- 本项目采用 **GNU General Public License v3.0** 发布。
- 注入底座衍生自 [Mufanc/z-loader](https://github.com/Mufanc/z-loader)，原作者已在
  [Issue #7](https://github.com/Mufanc/z-loader/issues/7) 明确表示无额外要求、欢迎继续公开发布与维护。
- 内联上游 eBPF 框架 [aya](https://github.com/aya-rs/aya) 遵循 Apache-2.0 / MIT 双协议。
