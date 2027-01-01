# ZLoader-Vega 内置加载契约 v3.1（ZALDSu / init_boot）

本契约面向将 ZLoader-Vega 以只读方式内置到 `init_boot` 的集成方。普通 Magisk / KernelSU 模块模式不受影响。

v2 变更：新增第 5 节「`zloader --stage` 统一暂存」，内置方不再需要自己实现开机暂存脚本；第 1–4 节语义不变。

## 1. 只读载荷布局

内置载荷必须放在以下三个目录之一，目录内容在启动阶段保持只读：

```text
/debug_ramdisk/zloader-builtin/
/system/etc/zloader-builtin/
/vendor/etc/zloader-builtin/
```

目录内至少包含：

```text
zloader
liblsposed_loader.so
liblsposed_loader32.so
```

`zloader` 以可执行权限运行；两个载荷按目标进程位数选择，64 位进程使用 `liblsposed_loader.so`，32 位进程使用 `liblsposed_loader32.so`。内置目录不写模块配置，不复制可写载荷。

## 2. 环境变量与状态目录

集成方启动内置 `zloader` 时必须设置：

```text
ZLOADER_ORIGIN=builtin
```

未设置或设置为其他值时，守护进程按普通模块来源运行。运行来源也会通过可执行文件路径前缀识别；环境变量优先。

状态目录沿用：

```text
/data/adb/zloader-vector
```

`runtime_state` 中新增两个只读字段：

```text
origin=module|builtin
native_skip=<累计跳过数>
```

`origin` 用于 WebUI 与 `post-fs-data.sh` 判断当前实例来源；`native_skip` 统计因未映射动态 libc 而零 ptrace 跳过的原生 exec 数量。

## 3. 早启动接管语义

`post-fs-data.sh` 在拉起模块守护前读取 `runtime_state`：

- 若 `origin=builtin` 且已有 `zloader` 进程存活，保留该内置常驻进程，不 `kill -9`、不重复 `setsid` 启动第二个守护；
- 仅继续执行作用域同步、目录镜像与配置热同步，随后正常进入存活检查并落盘 `boot_stage_ok`；
- 若 `origin` 缺失、为 `module` 或没有存活实例，完全沿用现有普通模块启动流程。

该判断只读，不修改内置载荷、不改变进程优先级，也不向内置进程发送信号。

## 4. 安全与资源约束

内置模式与模块模式共用同一套边界：

- `sepolicy.rule` 仅允许唯一最小静态白名单规则 `allow system_server system_server process execmem`，其余非注释行一律禁止；
- BPF Map 固定 5 张，不新增内核态 Map；
- 不引入 LKM，不依赖内核模块；
- 不改变 Android 12–17、ARM64/ARM32 的既有兼容范围；
- 多用户隔离仍不在本契约范围内。

集成方不得在内置目录写入运行时状态；所有可写状态、隔离清单与遥测均落在 `/data/adb/zloader-vector`。

## 5. `zloader --stage` 统一暂存

v0.5.7 起，开机暂存从 `post-fs-data.sh` 收敛为二进制里的一个同步子命令。模块模式与内置模式使用**同一份实现**，避免两套脚本各写各的布局。

### 5.1 调用形式

```text
zloader --stage --vardir <状态目录> --modroot <模块根> [--lspdir <tmpfs 根>]
             [--loader <64 位 loader>] [--loader32 <32 位 loader>]
             [--packages <packages.list>] [--mirror-only] [--force-32bit]
```

| 参数 | 缺省 | 说明 |
| --- | --- | --- |
| `--vardir` | `/data/adb/zloader-vector` | 运行时状态目录 |
| `--modroot` | `/data/adb/modules` | 模块扫描根 |
| `--lspdir` | 自动 | 依次尝试 `/dev/.zloader/lsposed`、`/debug_ramdisk/zloader-lsposed` |
| `--loader` / `--loader32` | 模块目录 | 内置方可显式指向只读载荷目录 |
| `--packages` | `/data/system/packages.list` | 宿主单测替身 |
| `--mirror-only` | 关 | 只刷新作用域镜像、uid 列表、匿名标记；不重做目录与载荷 |
| `--force-32bit` | 关 | 宿主无 `/system/lib` 时强制走 32 位分支，仅供测试 |

### 5.2 输出契约

成功时 stdout 只打一行，shell 仅解析这一行：

```text
STAGE_OK|primary=<主框架 id|none>|zn=<ZN 条目数>|scopes=<镜像数>|uids=<uid 数>|elapsed_us=<耗时>
```

失败时 stderr 打 `STAGE_FAIL|<原因>`，退出码 `1`（参数错误为 `2`）。调用方**必须**在非 0 或前缀不是 `STAGE_OK|` 时回退到自己的旧暂存路径，不得假设目录已完成。

### 5.3 覆盖范围

一次 `--stage` 完成：目录骨架（`zn_modules`/`scopes`/`modules`/`modules32`）、主框架载荷与 `primary_framework.id`、loader 与 32 位载荷、第三方 Zygisk `.so`（64/32 位）、首装白名单播种、白名单同步、ZN 清单暂存、模块目录镜像（≤16 MB/文件、≤64 MB 总量）、作用域镜像、`lsposed_uids.list` 原子发布、`anon_thirdparty.flag`。

SELinux 打标改为进程内 `lsetxattr("security.selinux", "u:object_r:system_file:s0")`；`ENOTSUP`/`EOPNOTSUPP`/`EPERM` 一律静默降级，不视为失败。

### 5.4 幂等与顺序

- `--stage` 会先清空并重建 `--lspdir`，等价旧脚本的 `rm -rf` + `mkdir -p`；`--mirror-only` 不清理。
- 白名单播种只在 `enabled_modules.list` **不存在**时发生；空文件视为用户意图，绝不覆盖。
- 首次开机建议顺序：`--stage` → 作用域同步 → `--stage --mirror-only`，保证 uid 列表包含刚写入的作用域。
- 内置方若已有常驻实例，`--stage` 不与守护进程交互，只写文件。

### 5.5 只读约束

`--stage` 对内置载荷目录只读；唯一会写的模块侧文件是 `<modroot>/zloader_core/config/allow.list`（WebUI 展示副本）与状态目录下的白名单/清单。

### 5.6 内置宿主两步接入

```text
1) <builtin_dir>/zloader --stage --vardir /data/adb/zloader-vector \
       --lspdir /dev/.zloader/lsposed --modroot /data/adb/modules
   解析 STAGE_OK| 前缀；失败则自行决定是否继续（建议直接跳过暂存，保持只读）
2) ZLOADER_ORIGIN=builtin <builtin_dir>/zloader <bridge>
```

第 2 步的守护进程只读暂存结果，不再做任何 `cp` / `chcon`。

### 5.7 运行时协议速查

- 热重载信号：**`SIGUSR1`**（不是 `SIGHUP`，后者按默认动作终止进程）。
- 独立配置文件（均在状态目录下）：`umount.mode`、`expand_external_scope.flag`、`umount.list`、`umount_exclude.list`、`enabled_modules.list`。
- `allow.list` 的 UID 行必须写成 `uid:<n>`（例如 `uid:1001`）；裸包名会按 `packages.list` 换 UID，`*` 表示全放行。
- 真实日志路径：`inject.log`、`seed.log`、`compat_check.log`、`companion.log`，均在状态目录下。

## 6. `zloader --diag` 与 `zloader --reload` 统一运维接口

模块版与 ZALDSu 内置版共用同一份 `zloader` 二进制，因此两个运维子命令在
两种形态下行为完全一致：内置管理器不需要自写诊断采集脚本，也不需要自己
查找 PID 再 `kill -USR1`。

### 6.1 `zloader --diag`（脱敏诊断包）

```text
<builtin_dir>/zloader --diag [--vardir <状态目录>] [--moddir <模块目录>]
    [--modroot <模块根>] [--outdir <输出目录>] [--packages <packages.list>]
    [--proc-root <测试用 /proc 替身>] [--dmesg-cmd <none|dmesg>]
```

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--vardir` | `/data/adb/zloader-vector` | 状态目录（白名单、作用域、日志） |
| `--moddir` | `/data/adb/modules/zloader_core` | 模块自身目录（module.prop / 载荷） |
| `--modroot` | `/data/adb/modules` | 已装模块根，用于清单采集 |
| `--outdir` | `/sdcard/Download` | 不可写时自动回落 `--vardir` |
| `--packages` | `/data/system/packages.list` | 独立管理器检测，零 `pm` |
| `--proc-root` | `/proc` | 仅测试/容器场景替换 |
| `--dmesg-cmd` | `dmesg` | `none` 表示完全跳过 dmesg |

stdout 协议（与 v0.5.7 的 shell 版本逐字一致）：

```text
DIAG_SUM|机型: <MODEL_LABEL> (Android <REL>/API <SDK>)
DIAG_SUM|内核: <KERNEL> · Page=<n> · BTF=<yes(nB)|no> · SELinux=<mode>
DIAG_SUM|Root: <ROOT_MGR>
DIAG_SUM|ZLoader: <ver> · origin=<...> · lifecycle=<...> · mode=<...> · alive=<yes|no>
DIAG_SUM|状态: crash=<n> · circuit=<n> · quarantine=<n> · native_skip=<n>
DIAG_SUM|文件: <文件名>
DIAG_OK|<绝对路径>|<字节数>|<MODEL_LABEL>
```

失败时输出 `DIAG_FAIL|<原因>` 并以非 0 退出，不产生半截协议行。

采集面：`basic`、`kernel_ebpf_env`、`root_manager`、`module_inventory`、
`zloader_files`、`module_prop`、`runtime_state`、`module_status`、`boot_guard`、
`quarantine`、`umount`、`conflict`、`flags`、`scope_lists`、`processes`、
`standalone_manager`、`perf_telemetry`、`logs`，共 18 个 section（旧 17 个
1:1 对齐，新增 `perf_telemetry`）。

只读与零网络：只读 `/proc`、`/sys`、状态文件与模块目录；不读 IMEI /
序列号 / MAC / IP / 账号凭证；不发起任何网络请求。唯一写入是诊断包本身
与按 `diag_keep` 裁剪旧包。

### 6.2 `zloader --reload --soft`（软热重载）

```text
<builtin_dir>/zloader --reload --soft [--vardir <状态目录>] [--moddir <模块目录>]
    [--proc-root <测试用 /proc 替身>]
```

| stdout | 退出码 | 含义 |
| --- | --- | --- |
| `DISABLED` | 0 | `<moddir>/disable` 存在，未做任何信号操作 |
| `SOFT_RELOAD <pid>` | 0 | 已向守护进程发送 `SIGUSR1` |
| `SOFT_RELOAD_FAILED <pid>` | 1 | 找到 PID 但信号发送失败 |
| `NOT_RUNNING` | 1 | 无存活守护进程，调用方应回落冷启动 |

PID 定位：先读 `<vardir>/zloader.pid` 并校验 `kill(pid,0)`、`/proc/<pid>/exe`
以 `/zloader` 结尾、非自身 PID；失败再扫 `/proc`，只接受 `uid==0`、exe 以
`/zloader` 结尾、且 cmdline 不含 `--stage` / `--diag` / `--reload` /
`--umount-worker` 的进程。全程零 shell、零锁文件。

### 6.3 shell 入口的自动回退

模块版 `bin/export_diag.sh` 与 `bin/reload_zloader.sh` 只是薄壳：

- 诊断：v0.5.9 起只保留薄入口，调用 `--diag`，仅当退出码 0 且输出含
  `DIAG_OK|` 时透传；否则输出 `DIAG_FAIL|` 与 `uname -a` 最小应急信息。
- 软重载：优先调用 `--reload --soft`；`NOT_RUNNING` 时按原语义打印
  `NOT_RUNNING (soft fallback to cold start)` 并转冷启动；二进制缺失或异常
  直接走旧 shell 分支。
- 冷启动的 `ensure_staging()`：`zloader` 存在时优先 `--stage`，失败再逐条
  `cp` / `chcon`。

因此内置宿主可以只依赖 `<builtin_dir>/zloader` 两个子命令，模块版则保留
shell 兜底，两条路径的输出协议一致。


### 6.4 `zloader --sync-scope`（原 `zl_scope_sync`）

```text
<builtin_dir>/zloader --sync-scope [--dry-run|-n]
    [--auto-classify|--no-auto-classify]
```

行为、stdout 末行 `ZL_SYNC added=… removed=… blocked=… total=… db=…
auto_classified=… bridged=…` 与退出码和 v0.5.8 的独立 `zl_scope_sync`
完全一致。模块版 `bin/zl_scope_sync` 是 4 行 mksh 转发壳：

```sh
exec "$MODDIR/bin/zloader" --sync-scope "$@"
```

失败时转发壳透传非 0，并额外在 stderr 打 `SYNC_FAIL|<原因>`。

### 6.5 `zloader --rotate-logs`

```text
<builtin_dir>/zloader --rotate-logs [--vardir <状态目录>]
```

读取 `<vardir>/log_policy.conf`：`max_kb=0|128|256|512`（0=关闭自动截断，
缺失/非法回落 256）、`keep_backup=0|1`。仅当文件大于阈值才轮转：

- `keep_backup=1`：复制 `.1` 后原地清空；
- `keep_backup=0`：原地保留最新 120 行尾部，并清理 `.1` / `.trim`。

目标为主日志 `../zloader-vector.log` 与 `<vardir>/{zloader.out,inject.log,seed.log}`。
成功输出 `ROTATE_OK|files=N|vardir=…`。

## 7. PID 隐藏双通道接入契约（ZALDSu 内置 & 外部 Root 管理器）

ZLoader-Vega 本体不内置任何 `.ko` / KPM，不修改 `/proc/<pid>/exe`，也不写入
静态 `sepolicy.rule`。PID 隐藏由内核侧实现，ZLoader 只提供零依赖、fail-safe
的注册适配层与可观测字段。

### 7.1 ZLoader-Vega 侧提供的稳定能力

1. 守护进程启动时原子写入 `<vardir>/zloader.pid`，权限固定 `0600`，内容为
   当前守护进程的真实 `tgid`。该动作发生在 `companion::start()` 之前，因此
   `setsid` 二次 fork 或 ZALDSu 原生直启（`ZLOADER_ORIGIN=builtin`）都不会
   留下短暂的 PID 文件失配。
2. 在 `<vardir>/runtime_state` 中发布：
   ```text
   daemon_pid=<pid>
   pid_hide=<node|hook|disabled|hook_err|none>
   ```
   `zloader --diag` 会自动采集该文件，无需另加诊断段。
3. **通道一（内核节点直写）**：宿主或伴生驱动在启动 `zloader` 时传入
   `ZLOADER_HIDE_PID_NODE=/proc/...`（也允许 `/sys/...`、`/dev/...`），由
   `zloader` 校验节点后写入 `<pid>\n`，成功后状态为 `node`。
4. **通道二（通用外部钩子）**：ZALDSu 内置方案、独立通用 KPM、独立通用
   LKM/KO 或其他带 PID 隐藏能力的第三方工具，统一在 `<vardir>/hide_pid.sh`
   放置可执行脚本（`0700 root:root`），脚本接收 `<pid> <origin>`（`origin`
   为 `builtin` 或 `module`），成功后状态为 `hook`。ZLoader 本体不硬编码探测
   任何特定第三方 CLI。
5. 熔断：存在 `<vardir>/disable_pid_hide.flag` 时直接跳过全部通道，状态为
   `disabled`。节点或钩子显式配置但校验/执行失败时为 `hook_err`；未检测到
   可用通道时为 `none`。所有失败只告警，不阻断 `zloader` 启动。

### 7.2 内核侧必须遵守的三条契约红线

1. **单目标精准过滤**：仅对已注册的单个 `zloader` `tgid` 返回 `-ESRCH` /
   跳过 `/proc` dentry，其他所有 PID 必须 100% 原样放行。严禁大范围屏蔽
   `/proc`，否则会触发检测器的 `PID 观测不可用`。
2. **仅对非特权调用方生效**：仅过滤 `uid >= 10000` 的普通应用；`uid == 0`
   的 root 调用方必须保持可见，确保 `service.sh`、`zloader --reload --soft`、
   `zloader --diag` 的正常判活与运维不被误伤。
3. **退出自动解绑**：内核必须在进程退出路径（`release_task`）自动清除已注册
   `tgid`，防止重启、崩溃或 PID 回绕后误伤后续无关进程。

### 7.3 安全校验与超时

- 节点路径只允许 `/proc/`、`/sys/`、`/dev/` 前缀，拒绝 `..`；`symlink_metadata`
  必须存在且非 symlink，属主 `uid == 0`，且 `mode & 0o002 == 0`。
- `hide_pid.sh` 必须是普通文件（非 symlink），`uid == 0`，
  `mode & 0o022 == 0`，且属主可执行；执行超时 2 秒，超时立即 `kill()` 并
  `wait()` 回收，避免僵尸进程。
