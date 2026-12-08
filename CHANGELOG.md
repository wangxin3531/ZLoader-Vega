# Changelog

## v0.4.6 (versionCode=407)

- eBPF 新增精准 `setresgid` 返回钩子：`fexit` 挂钩 `__sys_setresgid`（同时覆盖 64 位与 32 位 compat），`kretprobe` 作为次选，均复用共享的 `handle_setresgid_hit` 白名单/停驻/派发逻辑；tracepoint 与 uprobe 保留为三级/四级回退。
- 用户态新增四级调度：`fexit → kretprobe → tracepoint → uprobe`，kretprobe 目标按 kallsyms 优先级选择 `__sys_setresgid` → `__arm64_sys_setresgid`（32 位追加 compat）→ `__x64_sys_setresgid`；新增 `use_tracepoint.flag` 手动跳过前两级。
- `trigger_mode` 与 `runtime_state` 如实写入 `fexit` / `kretprobe` / `tracepoint` / `uprobe`；`service.sh` 与 WebUI 概览同步识别两档新标签；SIGTERM 主动释放 fexit/kretprobe 链接。
- 版本推进到 `v0.4.6` / `407`，`update.json`、`module.prop`、WebUI、Rust 状态与打包脚本同步；新增 kretprobe 目标选择与两档 runtime_state 单测。
- 验证：Rust 单测 263 passed / 0 failed，脚本回归 25/25，打包门禁 464 OK / 0 FAILED，五份 ARM64 ELF BTI `MISSING=0`。

## v0.4.5-r2 (versionCode=406)

- `customize.sh` 刷入收尾自动识别无 root `bin/zloader` 活体：开机完成、无 `boot_stage_ok`、未设置 `ZLOADER_NO_AUTOSTART=1` 时，后台一次性协程热部署 `soft_reboot_prep.sh`（不传 `--reboot`），刷机输出明确提示可直接软重启。
- `action.sh` 无参点击自动拉起：未运行时调用 `soft_reboot_prep.sh` 并输出中英文提示；已有 root 守护时维持原状态打印与熔断清理，不重复拉起。
- `reload_zloader.sh` 的 `ensure_staging()` 改为幂等补齐：支持 `ZLOADER_VARDIR` / `ZLOADER_MODULES_DIR`、按脚本位置反推模块根；补第三方 Zygisk `.so`（含 32 位镜像）、`zn_modules`、`lsposed_uids.list`，并在非 Vector + HMA-OSS 时动态补 `system_server execmem`。
- `soft_reboot_prep.sh` 读取 `ZLOADER_VARDIR`，与安装 / Action 透传链路一致。
- 版本推进到 `v0.4.5-r2` / `406`，`update.json`、WebUI、Rust 状态与打包脚本同步；新增 3 项宿主机回归（总计 25 项）。

## v0.4.5 (versionCode=405)

- 取消对 Vector-ZD / LSPosed 的强绑定：未检测到 XP 框架载荷时以独立模式继续，仅加载宿主第三方 Zygisk 与 ZN 原生模块。
- 正式适配 Vector-ZD、Vector 2.2 与 LSPosed 2.2：统一按 `vector_zd → zygisk_vector → zygisk_lsposed → lsposed → jingmatrix_lsposed` 探测主载荷，`primary_framework.id` 贯通脚本、Rust 状态输出与 WebUI；`CORE_MODULES` 扩为五项并继续受 `lsposed_uids.list` 约束。
- `reload_zloader.sh` 对齐 `$VARDIR/boot_plan.conf`，手动 `force_uprobe.flag` / `use_uprobe.flag` 始终优先。
- `post-fs-data.sh`、`reload_zloader.sh`、`service.sh`、`soft_reboot_prep.sh` 的 staging 检查统一为只依赖 `liblsposed_loader.so`。
- 全链路版本号同步到 `v0.4.5` / `405`，恢复 `module.prop` 的 `updateJson` 更新清单。
- 仓库主页双语去版本号化：`README.md` 与 `README_EN.md` 改为长期维护结构，版本记录收敛到本文件与 GitHub Releases。

## v0.4.0 (versionCode=400)

- 安装期完整内核硬门禁：Android API ≥ 31、arm64、Linux ≥ 5.8、`/sys/fs/bpf`、BPF 配置与触发引擎能力。
- 安装期 Root 识别与 `boot_plan.conf` 启动方案；`post-fs-data.sh` / `start_standalone.sh` 读取推荐引擎。
- companion 临时 Root 路径解耦：`ZLOADER_MODULES_DIR` 优先、默认模块根回退。
- `start_standalone.sh` 增强：`restart` / `doctor` 与状态字段；persistent 模式默认 VARDIR 修正。
- `customize.sh` 触发引擎探测对齐 `monitor.rs` 的 `raw_syscalls/sys_enter` / `raw_syscalls/sys_exit`。

## v0.3.0 (versionCode=300)

- 模块独立作用域分流与 tracepoint 空派发短路。
- eBPF 栈拷贝修复与即时状态发布。
- WebUI 模块页作用域徽章与四模式面板。
- `zl_scope_sync` 扫描模块 `scopes` 并镜像启动脚本。
