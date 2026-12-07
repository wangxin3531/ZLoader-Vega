# ZLoader-Vega

> 版本：`v0.3.0` / `versionCode=300`（公开发布版）
> 作者：`wangxin3531 / Mufanc`

ZLoader-Vega 是一套基于 **eBPF 的 Zygote 进程注入与兼容框架**。它通过监控 `task_newtask`
跟踪 Zygote 派生进程，在目标进程 specialize 阶段完成载荷装载；**它不是 Zygisk 实现，
也不对外提供 Zygisk API**。仓库内 `zygisk*` 命名仅指“兼容宿主第三方 Zygisk 模块”的桥接层，
不代表本框架自身是 Zygisk。

## 核心特性

- **双触发档位**：默认 `tracepoint` 主档；内核不支持时回退到 `uprobe_fallback` 档。
- **`elf_loader` 私有装载路径**：默认不依赖系统 linker，三架构（AArch64 / ARM32 / x86_64）支持
  `libc::munmap` 尾调自卸载，无常驻模块的进程在卸载后自动回收桥接库映射；可写
  `use_system_linker.flag` 回退系统 linker。
- **零中断热刷**：作用域与配置变更通过 `SIGUSR1` 同进程刷新，无需重启注入器或目标应用。
- **单次开机防砖熔断**：开机未完成自动计数，一次失败即写入 `disable` 停止加载，避免循环重启。
- **双风格 WebUI**：内置 MIUIX · Monet（默认）与 Material 3 两套界面，含炭灰夜景配色，
  支持简体中文、繁體中文、English、日本語；作用域弹窗支持中文应用名与包名双字段搜索。
- **日志自动轮转**：可配置单份日志上限（128 / 256 / 512 KB 或关闭）、是否保留备份、
  开机是否清理旧日志；一键导出脱敏诊断包，并自动裁剪过期诊断包。
- **作用域可视化管理**：WebUI 点选应用/系统 uid，支持中文应用名/包名双字段搜索；手工区与自动同步区块解耦，写盘原子加固。
- **第三方模块配置桥接**：对 Seccomp 过滤类 / 通用类第三方 KSU 模块只读探测 `config`、
  `apps.list`、`targets.txt` 等通用清单；密钥类与应用隐藏类模块固定收窄至 `system_server`
  与存储提供者，不外溢。
- **五类自动归类引擎**：`keymint_system`、`applist_hide`、`seccomp_filter`、`media_provider`、
  `generic`，按模块类型决定作用域收窄范围，并自动收窄应用隐藏类模块至两个存储提供者包。
- **独立作用域文件**：每个模块使用 `scopes/<id>.list`，与全局 `allow.list` 彻底分流——
  第三方目标只进 eBPF 白名单，不会误触发主载荷加载。

## 环境要求与支持范围

- **Android**：理论支持 Android 12–17；当前在 Android 12–15 实测验证。
- **架构**：ARM64（arm64-v8a）/ ARM32（armeabi-v7a）。
- **内核**：GKI 5.10–6.x，需具备 BTF 与 eBPF 权限。
- **Root 方案**：KernelSU / SukiSU / Magisk（需常驻 Root）。
- **临时 Root**：**当前版本及以往版本均不支持临时 Root 模式**。模块依赖常驻守护进程完成
  开机部署与存活巡检，临时提权环境无法满足该前提；包内 `start_standalone.sh` 为早期实验遗留，
  请勿在临时 Root 环境下使用。
- **配套框架（必需）**：**当前版本尚未脱离 [Vector-ZD](https://github.com/wangxin3531/Vector-ZD)**，
  启用本模块前必须先安装并启用 Vector-ZD；单独刷入 ZLoader-Vega 无法工作。
- **不支持**：本模块自身不提供 Zygisk API。

## 目录结构

```
ZLoader-Vega/
├── module/zloader/            # KSU/Magisk 模块（刷机包去掉二进制后的内容）
│   ├── post-fs-data.sh        # 开机部署载荷、白名单同步、看门狗
│   ├── service.sh             # 常驻 supervisor：存活检查、日志轮转、作用域热重载
│   ├── uninstall.sh           # 卸载优雅收尾（先 SIGTERM 退守护，再清残留）
│   ├── bin/                   # companion / scope_sync / 诊断导出等脚本与二进制
│   ├── config/allow.list      # 默认注入白名单
│   └── webroot/index.html     # 四语言 WebUI
├── zloader/                   # 注入底座（Rust workspace）
│   ├── loader/ebpf/           # eBPF task_newtask 监控
│   ├── loader/userspace/      # zloader 主程序 + monitor（scope.sock 服务端）
│   ├── api/lsposed-loader/    # 载荷注入 + zl_companion + zl_scope_sync
│   ├── api/zygisk-compat/     # Zygisk API v4 兼容层（宿主第三方模块桥接）
│   ├── api/bridge/ common/ xbuild/
│   └── scripts/               # 构建与设备侧辅助脚本
├── third_party/aya/           # 内联的 aya eBPF 框架源码（含本地补丁）
└── tools/                     # 打包脚本、静态门禁与主机侧准入单测
```

## 安装与使用

0. **前置**：先安装并启用 [Vector-ZD](https://github.com/wangxin3531/Vector-ZD)。当前版本未与
   该框架解耦，缺少它时本模块不会进入可用状态。
1. 将成品模块包刷入 Root 管理器并启用，重启后由 `post-fs-data.sh` 部署载荷、`service.sh`
   拉起常驻守护。
2. **作用域管理**：在「作用域」页查看生效作用域，点「+ 选择应用」勾选目标应用或系统 uid，
   保存后通过 `--soft` 热刷生效。应用列表优先显示管理器提供的应用名，搜索框同时匹配应用名与
   包名。手工维护的条目与 Vector 自动同步区块分别保存，互不覆盖；Seccomp / Generic 类第三方
   模块的通用配置会在未手工覆写时自动桥接并刷新。
3. **日志自动清理**：在「设置 → 运行日志」选择单份日志上限；可开关「开机自动清理旧日志」。
   策略写入 `/data/adb/zloader-vector/log_policy.conf`（`0644`，纯 LF），缺失时回落默认值
   `max_kb=256`、`keep_backup=0`、`clean_on_boot=0`、`diag_keep=5`。
4. **诊断包导出**：在「运行日志」页点「导出诊断包」，生成脱敏文本（不含序列号、IMEI、MAC 等
   个人标识）；按 `diag_keep` 自动只保留最近 3 / 5 / 10 份。

## 多 eBPF 模块共存边界

- 默认 `tracepoint` 档**不挂载 uprobe**，也不调用 `unmap_uprobes`，因此天然免疫多 uprobe
  共存冲突，可与其他基于 tracepoint / kprobe 的 eBPF 模块并行。
- 仅当回退到 `uprobe_fallback` 档时，才会装载 uprobe；此时建议避免与其他 uprobe 类 eBPF
  模块混挂，以减少同一符号上的探针叠加。

## 从源码构建

- **工具链**：Rust `nightly-2024-09-01`，target `aarch64-linux-android` 与
  `armv7-linux-androideabi`，`bpf-linker`，Android NDK。
- 在 `zloader/` 下使用 `scripts/build_linux.sh ebpf|userspace release`（Linux 构建机）；
  Windows/MSYS 下使用 `scripts/build_native.sh` 与 `scripts/build_armv7.sh`。
- 打包与静态门禁由 `tools/pack_zl_v020.py` 完成：脚本 `sh -n`、WebUI `node --check`、
  版本一致性、白名单净化、禁用词与红线断言任一不满足即中止。

## 安全口径（可复验）

- 模块侧 `sepolicy.rule` 不保留任何自定义有效规则；作用域通道按对端凭据最小化放行。
- 白名单条目经过包名字符集校验，拒绝 `*`、`uid:0`、空白注入串与换行注入。
- 源码包不含编译产物（`target/`、`build/`）、APK/SO/DEX 二进制、keystore 与明文口令。

## 升级提示

- 从 `v0.2.0` 或早期 `v0.3.0` 测试版升级：直接覆盖刷入并重启即可。
- 旧版自动生成的 `scopes/*.list` 会按新分类规则自动迁移；**用户手工编辑过的独立作用域文件
  保持只读，不会被自动覆盖**。

## 开源协议与致谢

- **本仓库主项目采用 [GNU General Public License v3.0](LICENSE)** 发布。
- 注入底座衍生自 [Mufanc/z-loader](https://github.com/Mufanc/z-loader)；原作者已在
  [Issue #7](https://github.com/Mufanc/z-loader/issues/7) 明确表示「没有任何额外要求，
  欢迎继续公开发布和维护」。
- 内联上游 eBPF 框架 [aya](https://github.com/aya-rs/aya) 遵循 Apache-2.0 / MIT 双协议，
  见 `third_party/aya/` 下的 `LICENSE-APACHE` 与 `LICENSE-MIT`。
