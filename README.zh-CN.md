# ZLoader-Vega

**面向 Android 12–17 的进程级 Zygisk API v4/v5 注入运行时**  
（`arm64-v8a` / `armeabi-v7a`，Linux 内核 5.10–6.x）

[English](README.md) | **中文**

## 特性

- **纯 tracepoint 引擎**：通过 eBPF `tracepoint` 观察进程创建，配合栈上跳板完成接管，全程不向目标进程写入代码段断点。（需要时可用 `use_uprobe.flag` 回退到旧 `uprobe` 引擎。）
- **进程身份精确解析**：为系统进程与 `sharedUserId` 应用（`uid < 10000`）解析准确的 `nice_name` 与 `app_data_dir`。
- **Zygisk API v4/v5 兼容**：标准 Zygisk 模块无需修改即可加载，兼容层严格对齐上游 `ApiTable` 布局。
- **无侵入运行时状态**：模块通过动态 `module.prop` 指示器实时展示状态（`[✅ Active | tracepoint]` / `[✅ Active | uprobe]`），不做后台轮询。
- **WebUI 状态面板**：单文件三语面板，由 KernelSU / SukiSU 直接托管，可查看运行状态、白名单与日志。

## 配套框架

本底座专配 **[Vector-ZD](https://github.com/wangxin3531/Vector-ZD)** —— 为其维护的 Xposed 框架。在 ZLoader-Vega 之上运行 Xposed 模块时，请搭配该框架使用。

## 支持环境

- Android 12–17（`arm64-v8a` / `armeabi-v7a`），Linux 内核 5.10–6.x

## 安装

1. 在 KernelSU / SukiSU / Magisk 中刷入模块 zip。
2. 重启。
3. 打开模块 WebUI 管理白名单。

成品包见 [Releases](../../releases) 页面。

## 构建

`zloader/` 为 Rust workspace；工具链需 `nightly`，并安装 `aarch64-linux-android` 与 `armv7-linux-androideabi` 目标，以及 `bpf-linker`。

```bash
cd zloader && bash scripts/build_native.sh release   # 64 位 + eBPF
cd zloader && bash scripts/build_armv7.sh            # 32 位载荷
```

## 致谢与协议

- 作者：**wangxin3531**
- 感谢 **Mufanc** 开创的 ZLoader 项目，本项目由其衍生而来。
- 仅供学习与技术研究交流；如仓库内含 [LICENSE](LICENSE)，以其为准。