# ZLoader-Vega × Vector-ZD（0.1 内测版）

> **致谢与开源声明**  
> 本项目是一次基于前辈开源成果的「另寻蹊径」轻量探索，**无意也不宣称替代 Riru、LSPosed、Zygisk 或 Zygisk Next**，仅作为 Android eBPF + ptrace 进程级按需注入路线的技术实践与分支实验。  
> 谨向以下原作者与上游项目致以诚挚谢意：
> - **ZLoader 原作者**：[Mufanc](https://github.com/Mufanc) / **XtrLumen**（底座设计思想与核心实现灵感来源）
> - **Vector / LSPosed 上游**：[JingMatrix / Vector](https://github.com/JingMatrix/Vector) 与 **LSPosed** 团队（`Vector-ZD` 基于 Vector 源码构建并适配本底座）

## 项目简介

本项目包含两个原生联动的模块，当前处于 **0.1 小范围多机型内测阶段**：

- **`ZLoader-Vega`**（`id=zloader_core`，当前版本 `v0.1-beta5` / `versionCode=14`）：基于 `eBPF + ptrace` 的进程级按需注入底座，支持 64/32 位双架构与常见 Zygisk API v4/v5 模块加载，内置四层防砖保护、WebUI 可视化管理与按需日志轮转。
- **`Vector-ZD`**（`id=vector_zd`，当前版本 `v0.1-beta4` / `versionCode=1000`）：**基于 Vector 源码构建**并针对 `ZLoader-Vega` 作用域推送（`scope.sock`）做原生适配的 Xposed 框架分支，管理器主页展示完整内核版本与框架版本信息。

## 核心特性（0.1 内测版）

- **64 / 32 位双架构与前向兼容**：完整支持 `arm64-v8a` 与 `armeabi-v7a`（含 32 位 Thumb 奇地址对齐），覆盖 Android 12–17（SDK 31–37）前向兼容逻辑与 ARMv8.3 PAC 符号导出。
- **按需注入与低占用守护**：通过 eBPF `LRU_HASH` 精准过滤目标 UID，单守护低频巡检并结合 `cmdline` 防 PID 复用，默认精简日志并自动 256 KB 原地截断轮转。
- **双闸门安全防护**：`companion.sock` 强制校验对端 `SO_PEERCRED` 与模块启用白名单；内置 180 秒开机看门狗与四层防砖机制。
- **原生生态联动**：与 `Vector-ZD` 通过 `scope.sock` + `inotifyd` 实现作用域即时同步，同时支持在 WebUI 中可视化管理已安装的第三方标准 Zygisk API v4/v5 模块。

## 适配状态与内测招募

| 平台 / 环境 | 当前状态 | 说明 |
| :--- | :--- | :--- |
| **欧加真天玑 9300 / 9300+（Android 15 / GKI 6.1）** | 已真机验证 | 主力测试机 Realme RMX5060（MT6989、内核 `6.1.128`、4KB 页、SukiSU Nova）全项通过 |
| **高通骁龙（含开启 ARMv8.3 PAC 机型）** | 急需实机样本 | 已完成静态与符号验证，尚缺高通实机回归 |
| **16KB 页大小机型（部分 Android 15/16 新旗舰）** | 急需实机样本 | 已移除硬编码 4KB 页假设，待实机验证 |
| **其他 GKI 5.10 – 6.6 / Android 12 – 17** | 欢迎内测反馈 | 需内核开启标准 eBPF 与 `CONFIG_UPROBES` |

> **兼容边界说明**：本底座优先保障与配套 `Vector-ZD` 及常规标准 Zygisk API v4/v5 模块的协同，暂未针对其他闭源或魔改分支框架做专项握手适配。

## 安装与安全须知

1. **刷前准备**：当前为 `0.1` 早期内测版，请务必具备基础救砖能力（如 KSU / SukiSU 安全模式或 TWRP 删除模块目录）。
2. **冲突检查**：请先禁用其他同类底层注入框架模块后再刷入 `ZLoader-Vega` 与 `Vector-ZD`，重启生效。
3. **联发科机型提示**：如同时使用 `Kill UID Seccomp`，在天玑平台上请仅使用 `seccomp` 模式，避免加载不兼容的 LKM 内核模块。
4. **下载校验**：请前往 [Releases](../../releases) 页面下载最新 Pre-release，并核对 SHA-256 校验值。

## 反馈与交流

欢迎在 **Issues** 提交多机型测试反馈，反馈异常时请附上：
1. 机型、ROM 版本、Android 版本、内核版本（`uname -r`）与 Root 方案；
2. `/dev/zloader-lsposed/compat_check.log`（或 `/data/adb/zloader-vector/compat_check.log`）内容；
3. `/data/adb/zloader-vector.log` 末尾关键片段。

## 开源协议

本项目遵循各上游源码对应的开源协议（`vector-zd/` 沿用 [JingMatrix/Vector](https://github.com/JingMatrix/Vector) 的 Apache-2.0 协议）。仅供学习与技术研究交流。
