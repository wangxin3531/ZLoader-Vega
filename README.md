<div align="center">

![ZLoader-Vega Banner](assets/banner.png)

<img src="assets/logo.png" width="88" alt="ZLoader-Vega Logo" />

# ZLoader-Vega

**基于 eBPF 的零内核修改 Android 进程注入与 Zygisk 兼容框架**

[![Release](https://img.shields.io/github/v/release/wangxin3531/ZLoader-Vega?style=flat-square&color=2563eb)](https://github.com/wangxin3531/ZLoader-Vega/releases/latest)
[![License](https://img.shields.io/badge/License-MITNC-0f172a?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Android-12--17%20%7C%20GKI%205.10+-1e293b?style=flat-square)](#支持环境与实测平台)
[![Arch](https://img.shields.io/badge/Arch-ARM64%20%2B%20ARM32-334155?style=flat-square)](#支持环境与实测平台)

简体中文 | [English](README_EN.md)

</div>

---

> **版本状态**：`v0.6.5-139-b4038-release` 为 `0.6.5` 系列最终稳定封版。下一代精简架构 `ZLoader v1.0` 正在独立重构中。

## 核心特性

- **eBPF 零内核修改触发**：通过内核态 eBPF 捕获应用派生时机，无需修改内核源码、无需替换系统 `libandroid_runtime.so` 或劫持 `init`。
- **ARM64 PAC / 39-bit VA 深度适配**：安装期自动完成 SoC 平台、PAC/BTI 与用户态 VA 位宽画像；动态解析入口序言并以 `entry_sp` 签名跳板，完整兼容高通 5.15 等硬件 PAC 全开设备，并默认放行 USAP 预派生池。
- **Zygisk / ZN 洁净室兼容**：支持标准 Zygisk v4 与 ZN 原生模块（如 LSPosed、HMA-WEB），配套常驻独立 Companion Broker，支持 ARM64 + ARM32 双架构应用。
- **进程内无痕加固**：私有 ELF 装载与远端注入默认采用匿名 RX 映射并标记中性 VMA 名称（仅在受限时回退密封 memfd）；私有模块名中性化；目标进程侧零 logcat 与零文件日志写入。
- **三态挂载卸载与最小权限**：提供关闭 / 按作用域 / 全局三态 Umount 策略；`sepolicy.rule` 仅保留唯一最小白名单规则，绝不修改任何第三方模块目录。

## 支持环境与实测平台

- **系统与内核**：Android 12–17，GKI 5.10+（需内核开启 `CONFIG_BPF` / `CONFIG_BPF_SYSCALL`）
- **Root 管理器**：KernelSU / KernelSU Next / SukiSU Ultra / FinaSU / APatch / Magisk（使用前请禁用其他 Zygisk 注入器）

| 平台 | 代表机型 | 系统 / 内核 | 状态 |
|---|---|---|---|
| MediaTek 天玑 | RMX5060 / Redmi K Pad | Android 15–16 / GKI 6.1–6.6 | 已验证 |
| Qualcomm 骁龙（硬件 PAC） | Redmi K60 Pro (8 Gen 2) | Android 16 / GKI 5.15 (39-bit VA) | 已验证 |

## 快速安装

1. 前往 [Releases](https://github.com/wangxin3531/ZLoader-Vega/releases/latest) 下载 `ZLoader-Vega-v0.6.5-139-b4038-release.zip`。
2. 在 Root 管理器中刷入模块（若此前启用了其他 Zygisk 实现，请先关闭或卸载）并执行**完整冷重启**。
3. 在管理器内打开 **WebUI** 配置作用域（`allow` / `deny`）与 Umount 策略；如需排障，点击模块 **Action** 按钮即可一键导出诊断包。

## 社区与反馈

- GitHub [Issues](https://github.com/wangxin3531/ZLoader-Vega/issues)
- QQ 交流群：`1136233660`

## 致谢

感谢以下开源项目与社区先驱为 Android Root、eBPF 与模块化生态奠定的基础：

- **[Mufanc / z-loader](https://github.com/Mufanc/z-loader)**：提供原始项目授权与核心设计思路。
- **[KernelSU](https://github.com/tiann/KernelSU)**、**KernelSU Next**、**SukiSU Ultra**、**FinaSU** 与 **[APatch](https://github.com/bmax121/APatch)**：提供现代内核级 Root 环境、模块规范与 WebUI 生态支持。
- **[Magisk](https://github.com/topjohnwu/Magisk) & Zygisk**：奠定 Android 模块化机制与标准 Zygisk ABI 规范。
- **Zygisk Next (ZN)**：提供公开的 ZN Native Module ABI 规范参考。
- **[LSPosed](https://github.com/LSPosed/LSPosed) / Vector**：提供强大的 Xposed 框架生态与兼容性验证场景。
- **[Aya](https://github.com/aya-rs/aya)**：提供优秀的 Rust eBPF 开发与加载框架。

## 开源协议与第三方声明

- 本项目主体代码基于 **MITNC（MIT Non-Commercial）** 协议发布，允许学习、研究、修改与非商业分发，禁止商业使用；完整条款见 [LICENSE](LICENSE)。
- 仓库内 `third_party/aya` 遵循其原始 MIT / Apache-2.0 协议，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
