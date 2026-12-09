# ZLoader-Vega

简体中文 | [English](README_EN.md)

ZLoader-Vega 是一套基于 **eBPF 的 Zygote 进程注入与兼容框架**。它通过
`sched_process_exec` / `task_newtask` 跟踪 Zygote 派生进程，在目标进程
specialize 阶段完成载荷装载；本身不是 Zygisk 实现，但提供
**Zygisk Next Native Module API（ZN API v3/v4）洁净室兼容层**，可加载
`zn_modules.txt` 清单中的原生模块与标准第三方 Zygisk 模块。

支持不安装 Vector-ZD / LSPosed 独立刷入运行；安装 XP 框架时按
`vector_zd → zygisk_vector → zygisk_lsposed → lsposed → jingmatrix_lsposed`
自动识别主框架并写入 `primary_framework.id`。

## 核心特性（7 条）

1. **零内核修改的 eBPF 注入**：不使用 LKM、不常驻 Hook Zygote、不隐藏
   `/proc`；`sched_process_exec` / `task_newtask` 只负责发现与一次性
   `SIGSTOP`，用户态完成注入后必定 `SIGCONT`。
2. **四级自适应精准触发**：`fexit → kretprobe → tracepoint → uprobe`。
   量产 GKI ARM64 优先落到 `kretprobe/__sys_setresgid` 单钩子，不重挂全局
   `raw_syscalls/sys_exit`；BTI 5/5、`MISSING=0`。
3. **Zygisk Next 兼容层**：宿主第三方 Zygisk 模块 + ZN 原生模块双通道；
   ZN API v4 十槽函数表兼容 v3 前八槽，支持 PLT / inline hook、符号解析、
   companion 连接与运行时查询。
4. **无 XP 框架独立运行**：`liblsposed.so` 缺失时只加载第三方 Zygisk 与 ZN
   模块并记录独立模式；五框架探测结果贯通脚本、Rust 状态与 WebUI。
5. **三态无痕 Umount 与动态 SELinux**：`off / custom / global` 三态，默认
   `off`；自定义态走 `umount.list` 显式 opt-in，全局态仅覆盖 UID
   10000–89999 普通 App；禁止 `*`，经 UID 资格、mount 基准与路径深度排序
   四道护栏；`execmem` 只在启用且实际注入 `system_server` 的模块存在时按需
   补丁，否则日志记录 `sepolicy=skipped_not_needed`，静态 `sepolicy.rule`
   始终 0 条有效规则；公共启动逻辑集中在 `bin/common_lib.sh`，事件驱动
   `unmap_uprobes` 不重挂全局 sys_exit。
6. **单模块隔离与兼容兜底（v0.5.2）**：内存态 `ModuleQuarantine` 按
   `(module_id, uid)` 连续 3 次失败熔断，核心框架严格分账、绝不连坐；
   `runtime_state` 透出 `quarantined_count`，`SIGUSR1` 热重载清零。32/64
   缺失 ABI 只记 debug 并安静跳过；companion 采用 500ms peek / 1500ms
   请求有界超时；冷启动注入使用 `MAX_INFLIGHT_INJECT=4` 有界并发与同一
   PID 严格去重。
7. **低开销与全量自校验**：始终 5 张 eBPF Map（4 显式 + aya-log），
   `BOOT_CFG_SIZE == 4168`；无后台轮询线程，静置 10 秒零额外唤醒；
   模块包 26 文件全量覆盖 `verify.sha256`（22 载荷）与
   `verify.meta.sha256`（2 个 `META-INF` 引导文件），安装期逐字节复核。

## 支持环境

- **Android**：Android 12–17；当前 Android 12–16 实测验证。
- **架构**：ARM64（arm64-v8a）/ ARM32（armeabi-v7a）。
- **内核**：GKI 5.10–6.x，具备 BTF 与 eBPF 权限；安装期硬门禁 Linux ≥ 5.8，
  并要求 `sched_process_fork` + `raw_syscalls/sys_enter` +
  `raw_syscalls/sys_exit` 或 `uprobe_events` 至少一路可用。
- **Root**：KernelSU / SukiSU / APatch / Magisk，或纯临时 Root。
- **XP 框架**：可选；支持 Vector-ZD、Vector 2.2 与 LSPosed 2.2。

| 设备 / 平台 | 芯片与系统 | 状态 |
|---|---|---|
| realme RMX5060 | MT6989 / Android 15 / GKI 6.1.128 | 实测通过 |
| Redmi K Pad | MT6991 / Android 16 / GKI 6.6 | 实测通过 |
| 天玑 9500 平台 | ARM64 / GKI 6.x | 适配验证 |
| 通用设备 | Android 12–17 / GKI 5.10–6.x | 满足条件后支持 |

## 目录结构

```text
ZLoader-Vega/
├── module/zloader/            # KSU/Magisk 模块（刷机包内容）
│   ├── post-fs-data.sh        # 开机部署载荷、白名单同步、看门狗
│   ├── service.sh             # 常驻 supervisor、日志轮转、作用域热重载
│   ├── bin/                   # seed / soft_reboot_prep / scope_sync / 诊断
│   ├── webroot/index.html     # 四语言全屏 WebUI
│   └── sepolicy.rule          # 仅注释，0 条有效规则
├── zloader/
│   ├── loader/ebpf/           # eBPF 发现、SIGSTOP/SIGCONT 与遥测
│   ├── loader/userspace/      # zloader + monitor + umount + quarantine
│   ├── api/lsposed-loader/    # 载荷注入、ZN API、FD/W^X 守卫
│   ├── companion/             # 单守护 broker 与 companion 超时
│   └── common/                # 共享常量、conceal、circuit
├── third_party/aya/           # 内联 aya eBPF 框架（含本地补丁）
├── tools/                     # 打包脚本、静态门禁、宿主回归
├── docs/INVARIANTS.md         # 12 条形式化不变量
├── CHANGELOG.md
├── LICENSE
└── update.json
```

## 安装与使用

1. 前往 [GitHub Releases](https://github.com/wangxin3531/ZLoader-Vega/releases) 下载最新的
   `ZLoader-Vega-vX.Y.Z.zip` 与 `SHA256SUMS`；当前版本为 `v0.5.2`（`versionCode=502`）。
2. 校验文件完整性：

   ```sh
   sha256sum -c SHA256SUMS
   ```

3. 在 KernelSU / SukiSU / APatch / Magisk 中刷入该 zip 并重启；安装期会自动执行内核能力
   门禁与包内 24 个文件的 SHA-256 复核，任一不符即中止刷入。
4. 打开模块 WebUI：
   - **作用域**：点「+ 选择应用」勾选目标应用，支持中文应用名与包名双字段搜索，保存后热刷生效。
   - **三态卸载**：在卸载页选择 `关闭`（默认）/ `自定义白名单`（填 `umount.list`）/ `全局卸载`
     （仅覆盖 UID 10000–89999 普通应用），三者随时切换，无需重启。
   - **运行日志**：可设置日志上限与开机清理策略，一键导出脱敏诊断包。

## 从源码构建

- **工具链**：Rust `nightly`，target `aarch64-linux-android` 与 `armv7-linux-androideabi`，
  `bpf-linker`，Android NDK。
- 在 `zloader/` 下执行 `scripts/build_linux.sh ebpf|userspace|all release` 与
  `scripts/build_armv7_linux.sh`（可用 `ZL_NDK` / `ZL_CARGO_BIN` 覆盖路径）。
- 用 `tools/pack_zl_v020.py` 打包并跑静态门禁，`tools/test_customize_preserve.sh` 跑安装脚本
  回归；任一断言失败即中止。

## 致谢

- 注入底座原作者：[Mufanc/z-loader](https://github.com/Mufanc/z-loader)
  （GPL-3.0 授权确认见 [Issue #7](https://github.com/Mufanc/z-loader/issues/7)）
- 上游 eBPF 框架：[aya](https://github.com/aya-rs/aya)（Apache-2.0 / MIT）
- 本项目以 **GPL-3.0** 发布，详见 [LICENSE](LICENSE)。
