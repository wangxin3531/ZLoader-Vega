# Changelog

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
