# ZLoader-Vega

面向 Android 12–17 的基于 eBPF 的 Zygote 进程注入框架（`arm64-v8a` / `armeabi-v7a`，Linux 内核 5.10–6.x）。

[English](./README.md) | 简体中文

## 简介

ZLoader-Vega 通过内核态 eBPF 监听 Zygote 子进程孵化与特化流程，在不修改 Zygote 二进制、不依赖传统全量轮询的前提下，将目标载荷注入指定应用进程。

- **纯 Tracepoint 引擎（`v0.2.0`）**：通过 eBPF `tracepoint` 观测进程创建并完成无侵入接管，全程不向目标进程代码段写入断点。
- **Uprobe 回退机制**：如遇特定内核兼容需求，可通过 `/data/adb/zloader-vector/use_uprobe.flag` 回退至 `uprobe` 模式（`v0.1.0` 基线方案）。
- **原生载荷与模块兼容**：支持直接挂载 [Vector-ZD](https://github.com/wangxin3531/Vector-ZD) 等框架，并内置 `zygisk-compat` 兼容层以支持 Zygisk API 模块。
- **隐蔽与安全加固**：零侵入 SELinux 策略设计、基于 `SO_PEERCRED` 的作用域准入控制、支持 `sharedUid` 真实包名解析、可选第三方 `.so` 匿名化及开机防卡死保护。
- **内置 WebUI**：提供三语 WebUI，可直接查看运行状态、切换注入引擎模式与管理作用域。

## 环境要求

- **系统版本**：Android 12 – 17（`arm64-v8a` / `armeabi-v7a`）
- **内核版本**：Linux 5.10 – 6.x（需内核开启 eBPF / BTF 支持）
- **Root 环境**：KernelSU / SukiSU / APatch / Magisk（建议关闭自带 Zygisk 以避免冲突）

## 快速开始

1. 前往 [Releases](https://github.com/wangxin3531/ZLoader-Vega/releases) 下载最新版 `ZLoader-Vega-vX.Y.Z.zip`。
2. 在 Root 管理器中刷入模块并重启设备。
3. *（可选）* 如需 Xposed / ART Hook 能力，可配套刷入 [Vector-ZD](https://github.com/wangxin3531/Vector-ZD/releases)。
4. 重启后可在管理器中打开 WebUI，确认当前引擎模式（`tracepoint` / `uprobe`）与注入状态。

## 运行配置开关

以下标志文件位于 `/data/adb/zloader-vector/`，创建或删除后重启（或重载守护进程）生效：

| 标志文件 | 作用 |
| --- | --- |
| `use_uprobe.flag` | 将注入引擎从默认的 `tracepoint` 回退为 `uprobe` 模式 |
| `anon_thirdparty.flag` | 开启第三方 `.so` 内存映射匿名化 |

## 致谢

- [Mufanc](https://github.com/Mufanc) — eBPF Zygote 注入方向的早期探索与启发
