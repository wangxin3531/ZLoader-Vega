# Changelog

## v0.4.0 (`versionCode=400`)

对比 `v0.3.0`（`versionCode=300`）的核心更新：

### 架构与隔离稳定性
- **单守护二合一**：将原独立 `zl_companion` 并入 `zloader` 单一主守护，通过匿名 socketpair broker 与 `SCM_RIGHTS` 代理通信，彻底移除文件系统 socket 与自定义 SELinux 策略（`sepolicy.rule` 保持 0 条有效规则）。
- **单模块常驻隔离 Companion Worker 池**：每个模块独立常驻进程、仅 `dlopen` 一次、崩溃自隔离并自动拉起重试；同步返回后立即关闭 `client_fd`（含 socket inode ABA 防护），实测常驻 Worker 稳定在 `Threads=1 / FDs=4`，总物理内存约 25 MB，待机 0% CPU 空转。
- **ZN Native API（v3/v4）洁净室兼容层**：支持按 `zn_modules.txt` 经 `sched_process_exec` 注入原生模块，提供 10 槽 ZN API v4 函数表并兼容 v3。

### 硬件安全与内核适配
- **ARMv9 BTI 原生合规**：AArch64 全链路（含 Rust std、C 依赖与 TLSDESC trampoline）统一开启 `branch-protection=bti` 并经链接期 `bti-report=error` 门禁校验，`MISSING_BTI_C == 0`，不使用 `force-bti` 伪造。
- **CO-RE / BTF 自适应**：自动探测内核 BTF 并兼容无 BTF 裁剪内核。
- **双触发引擎精修**：默认 `tracepoint` 零 4 KB 匿名可执行脏页；修复 `uprobe` 模式 `uid=0` 误跳过与嵌套 `child_zygote` 识别；恢复标准 Zygisk `api_get_flags` 语义（返回 `0`）并传入真实 `gids`。

### 安装期门禁、启动方案与临时 Root
- **安装期完整内核硬门禁**：`customize.sh` 刷入前严格检查 API ≥ 31、arm64、Linux ≥ 5.8、`/sys/fs/bpf`、`CONFIG_BPF` / `CONFIG_BPF_SYSCALL` 及真实触发节点（`events/sched/sched_process_fork` + `events/raw_syscalls/sys_enter` + `events/raw_syscalls/sys_exit` 或 `uprobe_events`），不满足直接阻断并给出明确原因。
- **预制启动方案（`boot_plan.conf`）**：安装期识别 Root 类型与内核引擎能力并落盘 `boot_plan.conf`，`post-fs-data.sh`、`start_standalone.sh` 与 `reload_zloader.sh` 统一读取；用户手动 `force_uprobe.flag` / `use_uprobe.flag` 始终优先。
- **覆盖安装保留作用域**：升级刷入自动保留已有 `allow.list`、`deny.list`、`scopes/*.list`、`enabled_modules.list` 与自定义 flag。
- **临时 Root 独立目录解耦与运维工具**：companion 与 standalone 全面支持 `ZLOADER_VARDIR` / `ZLOADER_MODULES_DIR` 独立目录；`start_standalone.sh` 新增 `doctor` 与 `restart`，`status` 补全引擎/Worker/作用域/崩溃统计。

### 遥测与热刷性能
- **内核侧聚合遥测**：严守 aya 0.12 的 5 张 eBPF Map 上限，在 `ZYGOTE_CHILDREN` 负 key 槽位零额外 I/O 聚合统计，WebUI 直读展示。
- **批量 Map 热刷**：大作用域白名单优先走 `BPF_MAP_UPDATE_BATCH` 原子批量刷新，旧内核自动逐条回退。

### 已真机实测设备
- **realme RMX5060**（MT6989 / 天玑 9300+ / ARMv9.2-A BTI，Android 15，GKI `6.1.128`，常驻 SukiSU Nova）：`v0.4.0` 全项 PASS。
- **Redmi K Pad (`25079RPDCC`)**（MT6991/MT8799，Android 16，GKI `6.6.77`，临时 Root 软重启）：`v0.3.0` 基线 PASS，`v0.4.0` 增强独立目录适配。
- **天玑 9500 平台设备**（GKI `6.12.58`）：`v0.3.0` 基线 PASS。

---

## v0.3.0 (`versionCode=300`)

- 三机（RMX5060 / Redmi K Pad Android 16 临时 Root 软重启 / 天玑 9500 GKI 6.12.58）全绿基线版。
- 引入双触发引擎（`tracepoint` + `uprobe`）、私有 ELF 装载器、零中断 `SIGUSR1` 热刷、单次开机防砖熔断、AppZygote 嵌套跳过与四语言 WebUI。
