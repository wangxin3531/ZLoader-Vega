# ZLoader-Vega 核心不变量清单（v0.6.5-139）

本文件把散落在代码、测试与打包门禁中的隐含约束固化为 12 条可复核的不变量。每条均给出声明、前置条件与断言、证明/反例排查，以及至少一项自动化测试或静态门禁的 1-to-1 映射。测试名可在对应 Rust 文件中直接检索；门禁名可在 `zloader/xbuild/src/pack/checks.rs` 与 `zloader/xbuild/src/pack/webui_checks.rs` 中直接检索。所有 `path::symbol` 引用由 `tools/check_invariants_refs.py` 只读核验。

## INV-01 eBPF 六键空间绝对不相交

**声明**：`pid > 0`、`uid | UID_KEY_TAG`、`ALLOW_ALL_KEY(-1)`、`NATIVE_ARMED_KEY(i32::MIN)`、`TELEM_KEY_BASE..=TELEM_KEY_END`、`native_hash_key(fnv1a_comm)` 六个键域两两互斥；任何 PID 增长、UID 版本变化或 comm 哈希碰撞都不能删除白名单项或污染遥测槽。

**前置条件与断言**：

- `UID_KEY_TAG = 1 << 30`，真实 PID 上界远低于该值；`pid < UID_KEY_TAG`。
- `TELEM_KEY_BASE = i32::MIN + 0x100`，遥测区间宽度 16；`NATIVE_ARMED_KEY = i32::MIN`。
- `NATIVE_HASH_KEY_BASE = i32::MIN + 0x1000`（`-2147479552`）；`NATIVE_HASH_KEY_MASK = 0x7fff_effe`。
- `native_hash_key(hash) = NATIVE_HASH_KEY_BASE.wrapping_add((hash & NATIVE_HASH_KEY_MASK) as i32)`，值域严格落在负区间 `[-2147479552, -2]`，避开 `NATIVE_ARMED_KEY`、`TELEM_KEY_BASE..=TELEM_KEY_END`、`ALLOW_ALL_KEY` 与所有正 PID / UID 键域。
- 断言：六个集合的交集为空；`BIT_INJECT` / `BIT_UMOUNT` 等位标志彼此正交，合并与拆分可逆。

**证明要点 / 边界反例**：用整数区间与位掩码直接做集合运算即可证明；重点反例是 PID 回收后复用、UID 超过 1,000,000、comm 哈希高位碰撞、遥测桶越界。测试对固定 seed 的随机输入逐项检查，不使用概率性“跑很多次碰运气”。

**1-to-1 自动化映射**：

- `zloader/loader/common/src/lib.rs::telem_key_space_disjoint_from_pids_and_bucket_mapping`
- `zloader/loader/common/src/lib.rs::property_six_key_spaces_are_disjoint_and_bits_are_orthogonal`
- `zloader/loader/userspace/src/monitor/tests.rs::merge_scope_bits_is_orthogonal_and_reversible`

## INV-02 BPF Map 数量硬上限 = 5

**声明**：eBPF 目标始终只有 4 张显式 `#[map]` 加 1 张 aya-log Map，共 5 张；不得为任何新功能重挂全局 `raw_syscalls/sys_exit` 或新增第六张 Map。

**前置条件与断言**：

- `zloader/loader/ebpf/src/main.rs` 中 `#[map]` 出现次数严格等于 4。
- 构建后的 `bin/zloader` 不含被删除的 `handle_sys_exit_setresuid_probe` 符号。
- aya 0.12 + Android GKI 的加载上限为 5 张 Map；超限会在 load 阶段直接失败，因此这是硬约束而非性能建议。

**证明要点 / 边界反例**：源码静态计数 + 成品二进制反证双保险；反例是把遥测、白名单、ZN 清单各自拆成独立 Map，或恢复 TraceProbe 的 `raw_syscalls/sys_exit` 程序。

**1-to-1 自动化映射**：

- `zloader/xbuild/src/pack/checks.rs::v0.5.0：eBPF 显式 #[map] 严格 4（含 aya-log 共 5）`
- `zloader/xbuild/src/pack/checks.rs::v0.5.0 废弃 TraceProbe 链路已清理`

## INV-03 `SIGSTOP → SIGCONT` 全路径必达性

**声明**：eBPF 任一 `stop_current()` 在事件 `emit` 失败时，内核侧必须立刻 `resume_current()`；用户态 `RequireInject` / `RequireInjectTp` / `RequireUmount` / `NativeExec` 的成功、早退、异常、超时、熔断分支都必须最终发出 `SIGCONT`，不得留下永久 T 状态进程。

**前置条件与断言**：

- eBPF 侧 `stop_current()` 与 `resume_current()` 成对出现；`emit` 返回 false 时走 `resume_current()`。
- 用户态注入入口以 `ResumeGuard` 作为栈上守卫，`Drop` 无条件 `kill(pid, SIGCONT)`；显式早退分支另行补发。
- `RequireUmount` 的子进程超时回收后，父分支仍执行 `SIGCONT`。
- 断言：所有 `SIGSTOP` 路径都能在函数退出前到达至少一次 `SIGCONT`；重复 `SIGCONT` 对已运行进程是无害空操作。

**证明要点 / 边界反例**：以控制流图检查每个 `return` / `?` 早退前的守卫生命周期；反例是 `emit` 失败后只记录日志、注入线程 panic、卸载子进程超时后父进程直接返回。

**1-to-1 自动化映射**：

- `zloader/loader/userspace/src/loader/tests.rs::late_trace_is_server_only`（覆盖早退判定）
- `zloader/loader/userspace/src/loader/tests.rs::uprobe_real_uid_from_x1_is_not_empty_dispatch`
- `zloader/xbuild/src/pack/checks.rs::v0.5.0：SIGSTOP/SIGCONT 守卫与早退分支静态门禁`

## INV-04 内存隐匿严格 W^X + 原子替换

**声明**：`conceal.rs` 用 `mremap(MREMAP_MAYMOVE | MREMAP_FIXED)` 原子替换映射；`perms_to_prot()` 对任何输入都不会同时返回 `PROT_WRITE | PROT_EXEC`。

**前置条件与断言**：

- `perms` 至少 3 字节；前 3 位分别映射 R/W/X；全无权限返回 `None`。
- 若解析结果同时含 W 与 X（异常 `rwxp`），保守剥离 `PROT_WRITE`，只保留 R/X。
- 替换后按原权限 `mprotect`；失败时再尝试去掉 W，绝不保留可写可执行页。
- 断言：遍历全部 `r/w/x/-/p/s` 四位组合（6^4 = 1296 种），`(prot & W) && (prot & X)` 恒为 false。

**证明要点 / 边界反例**：位运算分支穷举即可证明；反例是旧 maps 中被错误标记为 `rwxp` 的段、`mprotect` 第一次失败后的回退路径。

**1-to-1 自动化映射**：

- `zloader/common/src/conceal.rs::perms_to_prot_never_returns_wx_for_all_permutation_combinations`
- `zloader/common/src/conceal.rs::perms_to_prot_strips_write_on_rwxp_and_keeps_expected_bits`

## INV-05 ELF 缓存刷新零 `PROT_NONE` 越界

**声明**：`exec_cache_ranges()` 输出严格页对齐、单调递增、只覆盖 `PF_X` 页；刷新指令缓存时绝不触碰段间 `PROT_NONE` 空洞，也不触碰非可执行数据页。

**前置条件与断言**：

- 输入为已解析的 `PT_LOAD` 段；只选 `p_flags & PF_X` 的段。
- 起始地址向下页对齐，结束地址向上页对齐；相邻区间合并后仍单调不重叠。
- 断言：每个输出区间 `start <= end`、`start % page == 0`、`end % page == 0`；区间并集不跨越非 X 段空洞。

**证明要点 / 边界反例**：对段表做区间运算，页对齐是 `align_down/align_up` 的单调函数；反例是 16 KB 页设备、段尾不足一页、两个 X 段之间夹着 `PROT_NONE` 洞。

**1-to-1 自动化映射**：

- `zloader/crates/zld-zygisk-core/src/elf_loader/tests/part_b.rs::property_exec_cache_ranges_are_aligned_monotonic_and_cover_only_x_pages`

## INV-06 安全版精准 Umount 四护栏零系统误杀

**声明**：精准 Umount 只允许 UID 落在 `[10000, 90000)` 的普通 App；目标必须位于私有 Mount Namespace（`target != init && target != ppid`）；系统黑名单绝对否决；卸载在 async-signal-safe 子进程中执行并受超时回收。

**前置条件与断言**：

- UID 硬门槛拒绝 system/root/isolated 进程；`umount.list` 永不接受 `*`。
- mountinfo 双层黑名单覆盖 `/config`、`/sys`、`/proc`、`/dev`、`/apex`、裸分区根。
- 命名空间三路比对（target / init / 父进程）任一不满足即拒绝；子进程超时由父进程 `SIGKILL` 回收。
- 断言：历史 RMX5060 挂载全部拒绝；`system_server` 与系统 UID 永不卸载；空派发路径也不漏卸载。

**证明要点 / 边界反例**：以挂载点前缀树与 UID 区间做集合排除；反例是 overlay 的 `upperdir` 伪装、tmpfs 挂在 `/system` 子路径、裸 `/data` 分区、父进程命名空间相同。

**1-to-1 自动化映射**：

- `zloader/loader/userspace/src/umount.rs::namespace_guard_uses_root_and_data_mount_ids`
- `zloader/loader/userspace/src/umount.rs::historical_rmx5060_mounts_are_all_rejected`
- `zloader/loader/userspace/src/umount.rs::bare_partition_is_protected_even_for_overlay`
- `zloader/loader/userspace/src/umount.rs::property_blacklist_zero_false_positive_and_empty_dispatch_never_misses`
- `zloader/loader/userspace/src/umount.rs::property_umount_list_never_allows_star_or_system_uids`

## INV-07 熔断器软重启免疫与崩溃必断

**声明**：20 秒 `soft_reboot.ts` 保护窗内不误熔断；3 秒成对退出防抖只对真实连续崩溃计数；窗口外第三次计数崩溃必熔断，冷却到期后可自动复位。

**前置条件与断言**：

- 软重启标记时间戳在 20 秒内视为计划内重启，清零计数并跳过熔断。
- 同一批成对退出（Zygote + 子进程）在 3 秒窗口内只计一次。
- 第三次计数崩溃打开熔断；冷却结束后新崩溃重新计数。
- 断言：保护窗边界 19/20/21 秒、成对退出 2.9/3.1 秒、第三次与冷却复位均确定。

**证明要点 / 边界反例**：时间窗比较与计数状态机可直接枚举；反例是软重启标记过期、崩溃发生在成对退出窗口边缘、冷却期间继续累加。

**1-to-1 自动化映射**：

- `zloader/common/src/circuit.rs::circuit_breaker_trips_on_third_crash_in_window`
- `zloader/common/src/circuit.rs::circuit_breaker_window_expires_and_resets_count`
- `zloader/common/src/circuit.rs::property_skip_windows_never_open_and_cooldown_resets`
- `zloader/loader/userspace/src/monitor/tests.rs::soft_reboot_marker_window_20s_and_invalid_file`
- `zloader/loader/userspace/src/monitor/tests.rs::zygote_crash_pair_debounce_still_trips_on_third_counted_batch`

## INV-08 作用域双轨隔离与 `deny.list` 绝对优先

**声明**：`deny.list` 绝对否决；外部模块扩白只进入 extras，永不污染 `base_entries`（LSPosed 作用域）；`block_android_package=true` 时零 `system_server` 泄漏。

**前置条件与断言**：

- `base_entries` 只由主框架/基础作用域生成；外部扩展条目经 `module_scope_extras_only_accept_valid_entries` 过滤后单独存放。
- `deny.list` 在合并阶段最后执行，命中即删除，不受扩白顺序影响。
- `block_android_package` 只对 `android` / `system_server` 生效，且不误伤普通 App。
- 断言：外部模块无法进入 base；deny 删除后不因 extras 重新出现；system_server 不会被 `block_android_package=false` 误删。

**证明要点 / 边界反例**：以集合差与优先级顺序证明；反例是外部模块伪造 `system_server`、deny 条目带后缀、空 contexts 回退到 system_server。

**1-to-1 自动化映射**：

- `zloader/loader/userspace/src/monitor/tests.rs::module_scope_never_enters_base_entries_or_lsposed_uids`
- `zloader/loader/userspace/src/monitor/tests.rs::module_scope_extras_only_accept_valid_entries`
- `zloader/loader/userspace/src/monitor/tests.rs::property_scope_plan_flat_deny_and_extra_removal`
- `zloader/loader/userspace/src/sync_scope.rs::property_block_android_package_never_leaks_android_or_system_server`
- `zloader/loader/userspace/src/sync_scope.rs::keymint_injector_empty_contexts_does_not_fallback_to_system_server`

## INV-09 进程内缓存指纹失效单调性

**声明**：`PACKAGES_CACHE`、`MODULE_SCOPES_CACHE`、`PAYLOAD_BLOB_CACHE`、`TlogWriter` 均按 `(mtime_ns, len)` 或 `(dev, ino)` 校验；文件删除、覆盖修改、日志轮转后自动刷新，不返回陈旧数据。

**前置条件与断言**：

- `packages.list` 指纹为 `(mtime_ns, len)`；miss 后重读并原子替换。
- 模块作用域指纹由 enabled 清单 stat、scopes 目录 mtime、每个已加载 `<module>.list` stat 组成。
- 载荷缓存命中返回同一 `Arc`；修改长度或 mtime 后返回新 `Arc`；删除后返回 `Err` 并清空条目。
- `TlogWriter` 每 64 次写入或失败时核对 `(dev, ino)`，rename/unlink 后透明重开。
- 断言：命中路径零重读、零大块拷贝；失效路径必定重建；删除路径不命中旧值。

**证明要点 / 边界反例**：指纹是文件内容版本的必要条件而非充分条件；边界反例是“同长度同 mtime 的外部覆盖”、日志轮转后短写、目录 mtime 未更新的极端文件系统。实现选择保守：读后再次 stat，指纹不一致则不缓存本轮数据。

**1-to-1 自动化映射**：

- `zloader/loader/userspace/src/loader/tests.rs::packages_cache_hits_and_multi_user_fallback_use_app_id_datadir`
- `zloader/loader/userspace/src/loader/tests.rs::packages_cache_stamp_changes_when_file_mtime_or_len_changes`
- `zloader/loader/userspace/src/loader/tests.rs::module_scopes_cache_matches_legacy_for_256_random_inputs`
- `zloader/loader/userspace/src/loader/tests.rs::module_scopes_cache_invalidates_after_scope_file_change`
- `zloader/loader/userspace/src/loader/tests.rs::load_payload_cache_hit_returns_same_arc`
- `zloader/loader/userspace/src/loader/tests.rs::load_payload_cache_invalidates_on_length_or_mtime_change`
- `zloader/loader/userspace/src/loader/tests.rs::load_payload_cache_clears_on_delete_then_recovers`
- `zloader/loader/userspace/src/loader/tests.rs::tlog_writer_reuses_fd_and_reopens_after_rename_rotation`

## INV-10 升级零破坏与最小 SELinux 白名单

**声明**：覆盖安装保留 `allow.list` / `deny.list` / `umount.list` / `enabled_modules.list` / `scopes/*`；覆盖升级自动从旧 `zygote_blacklist.list` 剔除精确匹配行 `usap64` / `usap32` 并保留 `zygote_ocomp`、注释、空行与用户自定义条目；`sepolicy.rule` 仅允许唯一最小白名单规则 `allow system_server system_server process execmem`（其余有效规则为 0）；zloader_core 任何脚本绝不写入 `/data/adb/modules/zygisk_lsposed/`；`execmem` 仅按需动态 `ksud sepolicy patch` 兜底。

**前置条件与断言**：

- `customize.sh` 对五类用户数据只做缺失补种，不截断已有内容；旧 `zygote_blacklist.list` 迁移只删除 `usap64` / `usap32` 整行精确匹配，其他手动 `.flag` 不改写。
- `after_specialize` 的 `CompanionFdCloseGuard` 在空参数、空模块、非法 FD、重复调用与 panic 展开等所有退出路径关闭 `companion_fd`，确保 `companion_fd` 归零、FD 净增为 0。
- `sepolicy.rule` 去掉注释与空行后有效规则恒为 1 条且严格等于 `allow system_server system_server process execmem`；`customize.sh` / `post-fs-data.sh` 与 Rust 默认副 Zygote 黑名单均不含 `usap64` / `usap32` 且包含 `zygote_ocomp`。
- `zloader_core` 脚本对 `/data/adb/modules/zygisk_lsposed/` 仅做只读探测，不得出现 `rm` / `cp` / `mv` / `mkdir` / `touch` / `chmod` / `tee` / `sed -i` 或重定向写入。
- 动态补丁只在 `primary_framework.id` 非 Vector 且目标模块启用时触发；失败不阻断开机。
- 断言：升级安装后五类文件仍存在且内容不被覆盖；静态规则白名单门禁与第三方目录零写入门禁通过。

**证明要点 / 边界反例**：以“存在即保留、缺失才补种 + 精确行迁移”的文件操作顺序证明；反例是升级时 `rm -rf $VARDIR`、恢复 `usap64`/`usap32` 默认行、向 `sepolicy.rule` 追加宽泛 `allow` 或 socket 规则、向 `/data/adb/modules/zygisk_lsposed/` 写入、`after_specialize` 空参数早退漏关 `companion_fd`、动态补丁无条件执行。

**1-to-1 自动化映射**：

- `tools/test_customize_preserve.sh::覆盖安装：已有配置零改写，缺失项迁移，boot_guard 清理`
- `tools/test_customize_preserve.sh::v0.6.5-139 旧黑名单迁移`
- `tools/test_customize_preserve.sh::vector_zd：跳过动态 execmem 补丁`
- `tools/test_customize_preserve.sh::zygisk_lsposed：按需补齐 system_server execmem`
- 待补证：`CompanionFdCloseGuard` / `after_specialize` 关闭 `companion_fd` 的单元测试在当前源码树（`zloader/api/lsposed-loader/src/lib.rs` 及全仓）未检出对应实现，本项暂标待补证，不编造符号。
- `zloader/common/src/zygote.rs::default_blacklist_excludes_usap_and_keeps_zygote_ocomp`
- `zloader/xbuild/src/pack/checks.rs::v0.6.5-139 任务A：默认 zygote 黑名单移除 usap64/usap32，customize.sh 覆盖升级精确清理旧条目并保留用户配置，Rust 默认回退仅含 zygote_ocomp`
- `zloader/xbuild/src/pack/checks.rs::v0.6.5-139 任务B：sepolicy.rule 仅含唯一最小白名单规则 allow system_server system_server process execmem（允许注释/空行）且 zloader_core 脚本零写入 /data/adb/modules/zygisk_lsposed/`
- `zloader/xbuild/src/pack/checks.rs::v0.5.0：升级保留与最小 SELinux 白名单门禁`

## INV-11 `ModuleQuarantine` 单模块隔离绝不连坐核心框架

**声明**：隔离状态只按 `(module_id, uid)` 记录第三方模块；`LSPosed` / `Vector-ZD` / `zygisk_lsposed` / `vector_zd` / `zloader` 等核心 ID 永不进入隔离表。第三方模块连续失败 3 次后仅从该 UID 的 `ZLB_ENABLED_MODS_BUF` 清单中移除，同进程其他健康模块与核心框架照常派发。

**前置条件与断言**：

- `is_core_framework_id()` 先于任何计数执行；核心 ID 失败只进入独立 `core_streak`，不写 `entries`。
- `filter_modules_for_process_cached()` 在 scope 过滤之后调用隔离过滤；隔离项不改变全局 `enabled_modules.list`。
- `SIGUSR1` 热重载调用 `reset()`，清空全部隔离项与计数，供用户修好模块后立即重试。
- 断言：核心模块即使连续失败 100 次，`quarantined_count` 仍为 0；同 UID 的健康模块始终保留；隔离只影响对应 UID。

**证明要点 / 边界反例**：以核心白名单短路 + 每 UID 独立 Key 证明；反例是把核心失败计入第三方 streak、隔离后修改全局 enabled 清单、`SIGUSR1` 后仍残留熔断锁存。

**1-to-1 自动化映射**：

- `zloader/loader/userspace/src/quarantine.rs::core_frameworks_are_accounted_separately_and_never_quarantined`
- `zloader/loader/userspace/src/quarantine.rs::three_consecutive_failures_quarantine_one_uid_only`
- `zloader/loader/userspace/src/quarantine.rs::filter_preserves_comments_order_and_other_modules`
- `zloader/loader/userspace/src/quarantine.rs::reset_clears_latches_and_counters`

## INV-12 双清单分工：`verify.sha256` 锁常驻载荷，`verify.meta.sha256` 锁刷入期安装器

**声明**：v0.6.5-139（`versionCode=605`）模块包（29 条目）的 `verify.sha256` 以 `# salt:<32hex>` + 乱序盲化去路径格式覆盖 22 个常驻只读载荷（不含 Root 管理器安装后自动删除的 `customize.sh`）；`verify.meta.sha256` 覆盖 2 个 `META-INF` 引导文件与 `customize.sh` 共 3 条。两条清单均为纯 LF，哈希按 ZIP 实际解压字节计算，任一文件缺失、篡改或换行污染都必须被 `customize.sh` 与打包门禁双重拦截。

**前置条件与断言**：

- 成品包条目数恒为 29（25 载荷 + 2 `META-INF` + `verify.sha256` + `verify.meta.sha256`）。
- `verify.sha256` 共 23 行（1 行 salt + 22 行纯 64 位小写 hex）；`verify.meta.sha256` 共 3 行（`sha256  path`，含 `customize.sh`）。
- `customize.sh` 在刷入期校验常驻 22 条，并从 `$ZIPFILE` 流式校验 3 条刷入期安装器；`customize.sh` 与 `config/scopes/*` 属于运行期可变白名单，缺失或补回均不触发误熔断。
- 断言：任意一条哈希被替换、文件被追加 CR、条目缺失，安装器必须 `abort`；正常包全量比对通过；刷入通过后清理 `integrity.tripped` / `boot_guard.tripped` / `boot_guard.cnt` / `trying` / `zloader.exit`。

**证明要点 / 边界反例**：以 ZIP 条目枚举 + 逐条哈希复算证明；反例是 `customize.sh` 被管理器删除后仍计入运行期 22 项导致 `protected_count_mismatch`、`META-INF` 被安装器解压后路径变化、用 mtime 代替内容哈希、清单自身被 `verify.sha256` 自引用。

**1-to-1 自动化映射**：

- `zloader/xbuild/src/pack/checks.rs::v0.6.1 成品包条目数 = 29（25 载荷 + 2 META-INF + verify.sha256 + verify.meta.sha256）`
- `zloader/xbuild/src/pack/checks.rs::v0.6.1 verify.sha256 纯 LF、首行 salt + 22 行纯 64 位小写 hex 盲化乱序，整包反验通过`
- `zloader/xbuild/src/pack/checks.rs::v0.6.1 verify.meta.sha256 纯 LF、3 条刷入期清单（2 META-INF + customize.sh）`
- `zloader/loader/userspace/src/integrity.rs::valid_22_and_variable_whitelist_not_fused`
- `tools/test_customize_preserve.sh::双清单 verify.sha256(22)/verify.meta.sha256(3) 自校验：合法/白名单/篡改/增删/坏盐/缺行/缺失/安装器拦截均正确`
