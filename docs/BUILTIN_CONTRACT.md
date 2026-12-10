# ZLoader-Vega 内置加载契约 v2（ZALDSu / init_boot）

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

- `sepolicy.rule` 保持 0 条有效静态规则；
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
| `--lspdir` | 自动 | 依次尝试 `/dev/zloader-lsposed`、`/debug_ramdisk/zloader-lsposed` |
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
       --lspdir /dev/zloader-lsposed --modroot /data/adb/modules
   解析 STAGE_OK| 前缀；失败则自行决定是否继续（建议直接跳过暂存，保持只读）
2) ZLOADER_ORIGIN=builtin <builtin_dir>/zloader <bridge>
```

第 2 步的守护进程只读暂存结果，不再做任何 `cp` / `chcon`。

### 5.7 运行时协议速查

- 热重载信号：**`SIGUSR1`**（不是 `SIGHUP`，后者按默认动作终止进程）。
- 独立配置文件（均在状态目录下）：`umount.mode`、`expand_external_scope.flag`、`umount.list`、`umount_exclude.list`、`enabled_modules.list`。
- `allow.list` 的 UID 行必须写成 `uid:<n>`（例如 `uid:1001`）；裸包名会按 `packages.list` 换 UID，`*` 表示全放行。
- 真实日志路径：`inject.log`、`seed.log`、`compat_check.log`、`companion.log`，均在状态目录下。
