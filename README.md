# ZLoader-Vega

**中文** | [English](README.en.md)

**轻量级 Android eBPF + ptrace 进程级按需注入底座** —— 不进 Zygote、默认不碰非白名单 App、零系统分区挂载、0 条 SELinux 策略。

> 本项目是一次「另寻蹊径」的开源探索分支，基于前辈成果做轻量实现尝试，**无意也不宣称替代** Riru、LSPosed、Zygisk 或 Zygisk Next。当前 `v0.1-beta10-r2`（versionCode 24），处于小范围多机型内测阶段。

## 致谢

衷心感谢以下原作者与上游项目：

- **ZLoader 原作者**：[Mufanc](https://github.com/Mufanc) / **XtrLumen** —— 底座设计思想与核心实现灵感来源
- **Vector / LSPosed**：[JingMatrix / Vector](https://github.com/JingMatrix/Vector) 与 **LSPosed** 团队 —— `Vector-ZD` 基于 Vector 源码构建

## 配套框架与独立仓库

**`Vector-ZD`** 基于 [Vector](https://github.com/JingMatrix/Vector) 源码构建。自 `beta10` 起，其源码已迁至独立 Fork 仓库维护：👉 [wangxin3531/Vector-ZD](https://github.com/wangxin3531/Vector-ZD)

- **`ZLoader-Vega` 侧**：当前 Xposed 框架层**仅原生联动适配 `Vector-ZD`**，同时兼容标准 **Zygisk API v4** 模块生态。
- **`Vector-ZD` 侧**：同样支持在标准 Zygisk 环境（Zygisk Next / ReZygisk / Magisk Zygisk）下独立运行。
- ⚠️ 请勿在同一设备上同时启用 `ZLoader-Vega` 与其他 Zygisk 实现，以免重复加载冲突。

## 核心特性

- **按需白名单注入**：只在白名单进程触发时介入，默认不碰其他 App。
- **0 条 `sepolicy.rule`**：底座 SELinux 策略归零，分流配置改为注入期内存直传。
- **匿名 socketpair broker**：`companion` 通道经 root 专属 broker 以 `socketpair` + `pidfd_getfd` 转交，不再落 `companion.sock` 文件。
- **桥接库用完自卸载**：三架构 `#[naked]` 尾调用 `dlclose`，非常驻 App 内不留 `/memfd: (deleted)` 残留。
- **常驻 / 临时 Root 双形态**：既支持常驻守护，也支持临时 Root 晚加载（`--late-inject`）。

## 适配与安装

| 平台 / 环境 | 状态 |
| :--- | :--- |
| 天玑 9300+ / Android 15（GKI 6.1） | 已真机验证 |
| Android 16（GKI 6.6，临时 KSU） | 已真机验证 |
| 其他 GKI 5.10 – 6.6 / Android 12 – 17 | 欢迎内测反馈 |

同平台 GKI 6.1 机型大多可适配，视具体内核是否开启 `CONFIG_UPROBES` / eBPF 而定。

**三步安装**：

1. 禁用其他同类底层注入模块，确认具备救砖手段（KSU / SukiSU 安全模式）。
2. 刷入 `ZLoader-Vega`，重启。
3. 刷入配套 [Vector-ZD](https://github.com/wangxin3531/Vector-ZD/releases)，重启生效。

> 联发科机型如配合 `Kill UID Seccomp`，请仅使用 `seccomp` 模式。

## 开源构建入口

| 目录 | 内容 |
| :--- | :--- |
| `zloader/` | 注入底座（Rust workspace）：eBPF 监控 + userspace loader + Zygisk 兼容层 |
| `module/zloader/` | KernelSU 模块脚本与三语 WebUI |
| `third_party/aya/` | vendored aya 源码（离线构建用） |
| `tools/` | 发版打包与验收脚本 |

构建入口：`cd zloader && bash scripts/build_native.sh release`（64 位 + eBPF）、`bash scripts/build_armv7.sh`（32 位载荷）。完整工具链与踩坑记录见 [CHANGELOG.md](CHANGELOG.md)。

## 反馈

欢迎在 **Issues** 提交机型适配反馈，请附：机型 / ROM / Android 版本 / `uname -r` / Root 方案，以及 `/data/adb/zloader-vector.log` 末尾片段。

## 协议

底座遵循各上游对应开源协议；`Vector-ZD` 沿用 [JingMatrix/Vector](https://github.com/JingMatrix/Vector) 的 Apache-2.0。仅供学习与技术研究交流。