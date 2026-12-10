# ZLoader-Vega 内置加载契约（ZALDSu / init_boot）

本契约面向将 ZLoader-Vega 以只读方式内置到 `init_boot` 的集成方。普通 Magisk / KernelSU 模块模式不受影响。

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
