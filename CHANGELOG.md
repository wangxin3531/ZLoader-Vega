## v0.6.5 (139) USAP 预派生池误拦截修复与最小 SELinux 白名单 (versionCode=605)

- **P0 USAP 默认黑名单移除**：`module/zloader/customize.sh` 默认种子与 `module/zloader/post-fs-data.sh` 回退模板仅保留 `zygote_ocomp`，移除 `usap64` / `usap32`，解决开启 USAP 预派生池后副 Zygote 池进程被误跳过的问题；`customize.sh` 覆盖安装时自动从已有 `zygote_blacklist.list` 剔除精确匹配行 `usap64` / `usap32`（保留 `zygote_ocomp`、注释、空行与用户自定义条目，其他手动 `.flag` 零改写）并通过 `ui_print` 提示已自动放行 USAP 预派生池；`tools/test_customize_preserve.sh` 新增旧配置迁移用例。
- **Rust 默认回退与单测**：`common/src/zygote.rs` 新增 `DEFAULT_ZYGOTE_BLACKLIST` / `default_zygote_blacklist()`（仅含 `zygote_ocomp`）；`monitor/zygote_watch.rs`、`monitor/state.rs`、`webui_json.rs` 在列表文件缺失时统一回退该默认列表，确保不会误拦截 USAP 进程；新增默认列表单测验证不含 `usap64` / `usap32` 且包含 `zygote_ocomp`。
- **P0 最小 SELinux 白名单**：`module/zloader/sepolicy.rule` 改为唯一最小规则 `allow system_server system_server process execmem` 并附用途与最小权限注释；更新 xbuild 历史“零规则 / 无 execmem”门禁为最小规则白名单门禁，同步 self-audit / env_detect 脚本侧白名单核验；新增门禁确认 zloader_core 任何脚本均不写入 `/data/adb/modules/zygisk_lsposed/`。
- **版本与冻结边界**：全仓版本同步 `v0.6.5-139`、`versionCode=605`，`checks.rs` `r7_ver_parts[1] == "139"`；`LICENSE`、`THIRD_PARTY_NOTICES.md`、`zloader/loader/userspace/src/umount.rs`、`zloader/loader/userspace/src/loader/scope_cache.rs` 逐字节冻结；138 及更早归档只读保留；仅本地内部归档三件套，不创建公开 Release/Tag，不执行 `git push`。

- **AppVis Checker 6.8 检测面加固（同 139 版本，不提升版本号）**：私有 ELF（`elf_loader/load.rs`）与远端注入（`loader/inject_elf.rs`）默认改用匿名可执行映射（单页 RW→RX 探测 + 缓存；仅 `execmem` 被拒时保留原密封 memfd 回退），不再在目标 `/proc/self/maps` 产生 `memfd: (deleted)` 载荷路径；匿名 RX 段 best-effort 打 `dalvik-jit-code-cache` 中性 VMA 名；私有模块 bootstrap 显示名改为 `private.so`，系统 `dl_iterate_phdr` 与 `getauxval(AT_PHDR)` 不暴露私有模块；`boot_cfg.rs` maps 泄漏审计新增空名 memfd、`liblsposed_loader.so`、`/liblsposed.so`、`/anon.so`、`zloader` 检查；`api/bridge` 与 `zld-zygisk-core/src/abi.rs` 的目标进程日志全部收敛至进程内 `trace_buf`（移除 `android_logger::init_once`、`__android_log_write`、`ZLBAPI`/`KernelSU` logcat tag 与 `/data/system/zloader_api.log` 等文件写入），root 侧 ptrace 读取后仍落根侧诊断日志；新增匿名 RX/memfd 回退、dl_iterate/auxv 隔离、maps 审计单测与 xbuild AppVis 6.8 门禁（目标 crates 禁止 `openlog`/`closelog`/`syslog`/`__system_property_set`/`add`/`update`）；`versionCode=605`、`scope_cache.rs` P0、真实 `ksu.exec` 桥接、冻结文件及 138/137 归档均保持不变。

## v0.6.5 (138) entry_sp 序言签名修复与安装期 SoC/PAC/VA 画像 (versionCode=605)

- **P0 ARM64 PAC 跳板签名因子**：`loader/pac.rs` 新增 `read_entry_words` / `parse_entry_sp_delta` / `resolve_entry_sp`，从 `SpecializeCommon` 入口前 16 条 AArch64 指令跟踪 `sub/add sp`、`stp ...[sp,#-imm]!` 与 `add x29,sp,#imm` / `mov x29,sp` 建立帧指针的位置，动态计算 `sp_delta`（`entry_sp = fp_spec + sp_delta`，不硬编码 `0x60`）；`handlers.rs` 将 `spec` 的入口地址传入 `arm_trampoline`，统一用 `entry_sp` 作为 `sign_lr` 修饰因子并在日志记录 `fp_spec` / `sp_delta` / `entry_sp`；PAC 开启而序言无法识别时拒绝武装跳板并安全回退同步 post，避免 FEAT_FPAC 下 `retaa` 验签 `SIGILL`；`detect_pac_at` 改用多指令扫描兼容 `bti c; paciasp`。
- **P0 单测**：`loader/tests.rs` 新增 0 偏移序言、K60 Pro 序言（`paciasp; stp x29,x30,[sp,#-0x80]!; add x29,sp,#0x20` → `sp_delta=0x60` 且 `entry_sp=fp_spec+0x60`，含直接 `stp -0x60 + mov x29,sp` 与 LSL #12 大栈分配）、无法识别序言安全回退三组用例。
- **安装期硬件画像**：`module/zloader/customize.sh` 在内核/Root 门禁后新增只读探测：归一 `SOC_VENDOR`（`qcom`/`mtk`/`exynos`/`tensor`/`kirin`/`generic`）与 `SOC_MODEL`；解析 `/proc/cpuinfo` Features 得到 `CPU_PAC` / `CPU_BTI`；按 `/proc/self/maps` 最高用户态映射结束地址判定 `VA_BITS`（39/40/42/48）；归类 `SOC_PROFILE`（`qcom_pac_va39` / `qcom_pac_va48` / `mtk_dimensity` / `generic_arm64`）并通过 `ui_print` 输出适配提示；`SOC_VENDOR`/`SOC_MODEL`/`CPU_PAC`/`CPU_BTI`/`VA_BITS`/`SOC_PROFILE` 追加写入 `boot_plan.conf`，严格保持用户手动 `.flag` 零改写。
- **安装器测试与门禁**：`tools/test_customize_preserve.sh` 增加 `getprop` 桩、`/proc/cpuinfo`/`/proc/self/maps` 夹具与 K60 Pro 模拟安装用例（校验 boot_plan 六字段、适配提示与 `force_uprobe.flag`/`use_system_linker.flag`/`allow.list` 零改写）；`xbuild` 同步 `r7_ver_parts[1] == "138"`，并新增 `entry_sp` 序言解析/回退单测与 `SOC_PROFILE`/`VA_BITS`/`CPU_PAC` 探测/写入门禁。
- **版本与冻结边界**：全仓版本同步 `v0.6.5-138`，`versionCode=605`；`LICENSE`、`THIRD_PARTY_NOTICES.md`、`zloader/loader/userspace/src/umount.rs`、`zloader/loader/userspace/src/loader/scope_cache.rs` 逐字节冻结；137 及更早归档只读保留；仅本地内部归档三件套，不创建公开 Release/Tag，不执行 `git push`。

## v0.6.5 (137) 39 位 VA + 硬件 PAC 动态掩码修复 (versionCode=605)

- **P0 39 位 VA + PAC `orig_lr` 误判**：`loader/handlers.rs` 将 `strip_pac_high_bits_for_map_check` 从固定 `LOW48` 升级为按 `/proc/<pid>/maps` 最大用户态结束地址动态推断掩码（`<= 0x0000_0080_0000_0000` → 39 位 `0x0000_007f_ffff_ffff`；`<= 0x0000_0100_0000_0000` → 40 位 `0x0000_00ff_ffff_ffff`；`<= 0x0000_0400_0000_0000` → 42 位 `0x0000_03ff_ffff_ffff`；其余 → 48 位 `0x0000_ffff_ffff_ffff`）；`walk_spec_lr_bounded` 命中后用动态掩码计算 `map_lr` 并校验 `is_exec_addr_in(&maps, map_lr)`，写回仍保留原始签名 `orig_lr`，日志继续输出 `orig_lr` / `map_lr` 与推导出的 VA 位宽（`va_bits`），修复 Redmi K60 Pro（SM8550 / 39 位 VA / `pac_enabled_keys=0xf`）实机样本 `orig_lr=0xeb77eb0e9866c` 被误判而退回同步 `post` 导致 `selinux_android_setcontext` `SIGABRT` 3 连崩的问题。
- **异步 post 跳板返回路径**：`loader/boot_cfg.rs` 写入 `ZLB_BOOT_CFG.return_addr` 改用同一动态掩码剥离（`write_boot_cfg` 新增 `va_mask` 参数，由调用方从 maps 推断），避免 39 位 VA + PAC 下 `trampoline` 非认证 `ret/br` 跳回残留 bit39..47 签名的非法地址；32 位路径保持完整 32 位返回地址；`pac.rs::is_exec_addr_in` 直接按传入的已剥离地址比对可执行映射。
- **单测与门禁**：`loader/tests.rs` 新增 39 位 VA + PAC 实机样本回归（`0xeb77eb0e9866c` → `0x7eb0e9866c` 且命中 `0x7eb0e90000..0x7eb0ea0000` 可执行映射）与 39/40/42/48 位掩码边界覆盖，保留既有 48 位 VA 用例；`xbuild` 升级 PAC 门禁并同步 `r7_ver_parts[1] == "137"`、WebUI / mock / 文档 / Rust 版本标头至 `v0.6.5-137`、`versionCode=605`。
- **版本与冻结边界**：`LICENSE`、`THIRD_PARTY_NOTICES.md`、`zloader/loader/userspace/src/umount.rs`、`zloader/loader/userspace/src/loader/scope_cache.rs` 逐字节保持不变；成品包保持 29 条目 / `verify.sha256` 23 行 / `verify.meta.sha256` 3 行；仅本地内部归档三件套，不创建公开 Release/Tag，不执行 `git push`。

## v0.6.5 (136) 编译端修复与完整诊断 ZIP 归档 (versionCode=605)

- **P0 system_server 冷开机超时**：`companion/src/protocol.rs` 的 `PRIMARY_COMPANION_TIMEOUT_MS` 从 3000ms 放宽到 12000ms；`loader/handlers.rs` 按 `is_server` 分档 `tp_specialize` 超时（普通 App 3000ms / `system_server` 12000ms），超时路径仍恢复寄存器并 detach/SIGCONT；新增两档超时选择单测。
- **P0 ARM64 PAC `orig_lr` 校验**：`handlers.rs` 在 `is_exec_addr_in(&maps, orig)` 前显式按低 48 位剥离 PAC 高位签名（写回仍保留原始 `orig_lr`）；新增带 PAC 高位的 `orig_lr` 命中可执行映射单测。
- **P0 熔断解除复位**：`monitor/fexit.rs` 提取 `reset_open_circuit_if_needed`，在冷却到点或删除 `circuit_open.state` 的解除分支补 `circuit.reset()`，避免内存熔断状态残留导致反复进入解除分支；新增单测验证不复位回归与第二次调用不重复触发。
- **UI 实验页开关修复**：`webroot_v2/src/finish.css` / `nova.css` 将 `.zv-switch` 轨道/滑块/隐藏 `<i>` 的 `.zv-shell` 选择器统一为 `:is(.zv-shell,.zv-editor)`，实验功能二级页（`.zv-editor`）开关恢复标准药丸形态；重新装配 `index.html` 并保持非空行 < 1800。
- **完整诊断 ZIP 归档**：`action.sh` 无参点击在守护检查/清熔断/状态摘要后自动执行 `zloader --diag`，输出 `/sdcard/Download/ZLoader-Vega-diag-<机型>-<时间戳>.zip`（不可写时回退 `/data/adb/zloader-vector/`）并打印路径与可读体积；`diag.rs` 升级纯 Rust ZIP（无外部 zip 二进制），包含 `00_summary.txt`、`logs/inject.log`（<=1MB 全量，否则头 300 行 + 尾 2000 行）、`logs/companion.log`、`logs/compat_check.log`、`logs/zloader-vector.log`、`logs/zloader.out`、`logs/seed.log`、`logs/recent_events.jsonl`（各上限 512KB 保留头+尾）、`system/dmesg.txt`、`system/logcat_filtered.txt`（`main,system,crash` 过滤 `zygote|system_server|zloader|lsposed|AndroidRuntime|DEBUG`）以及可选的 `framework/` 最新 `verbose_*.log` / `modules_*.log`；保留 `DIAG_SUM|` / `DIAG_OK|` 协议且不采集设备唯一标识/账号/网络配置。
- **门禁与版本口径**：同步 `xbuild` 超时门禁（12000 / 12000ms server / 3000ms App）、fexit 熔断分支 `circuit.reset()` 门禁、`.zv-switch` 覆盖 `.zv-editor` 门禁、`action.sh --diag` 一键诊断门禁与 diag 日志/ZIP 门禁；全仓版本更新为 `v0.6.5-136`、`versionCode=605`，成品包保持 29 条目 / 22 常驻载荷；冻结文件 `LICENSE`、`THIRD_PARTY_NOTICES.md`、`umount.rs`、`scope_cache.rs` 保持逐字节不变；仅本地内部归档三件套，不创建公开 Release/Tag，不执行 `git push`。

## v0.6.5 (135) WebUI 瘦身与四语言切换、失败诊断横幅、文档合规与成品包补齐 (versionCode=605)

- **作用域页瘦身与去常驻通知**：`pages.js` 移除 `#umountTakeoverHint` / `#umountConflictHint` 与 `.zv-takeover-*` CSS、四语言孤立接管文案（接管/回退说明仅保留在 `docs/UMOUNT-TAKEOVER.md`）；`renderModules()` 改为模块列表置顶，`#umountConfigCard` 移至模块列表下方，默认仅展示「全局卸载（关闭 / 默认 / 白名单）」与「后端策略」两行分段开关；仅白名单模式显示「编辑白名单」入口；排除列表收敛为单行摘要「排除列表 · N 条」+「管理」按钮，点击展开输入、列表与保存/清空操作。
- **顶栏语言切换与失败模块横幅**：顶栏刷新按钮左侧新增内联 SVG 语言按钮 `data-act="toggle-lang-menu"`，紧凑四语言浮层切换简中/繁中/English/日本語 并调用 `setLang()` 收起；概览页仅在 `state.data.modules` 存在 `loadState === 'failed'` 时顶部渲染 `#failedModulesBanner`，列出模块名并提供「导出诊断」按钮，执行 `--diag` 后在弹窗展示摘要并支持一键复制。
- **UI 同步与对比度修复**：`refreshData()` 与 `syncTabChrome()` 通过 `syncChromeMeta()` 使用真实 `meta.version` 同步 `.zv-footer` / `.nova-rail-foot`，使用真实模块数同步底栏作用域 `.nova-number`（0 时隐藏）；修正浅色主题 `.zv-btn.pri` 正常态与禁用态背景/文字对比度。
- **文档与合规**：新增 `THIRD_PARTY_NOTICES.md` 汇总 `third_party/aya` 的 MIT / Apache 2.0 原始版权与许可声明；新增 `.github/FUNDING.yml` 赞助配置模板；`README.md` / `README_EN.md` / `module.prop` 更新为实事求是定位「基于 eBPF 的 Zygote 进程注入框架，提供洁净室兼容层，稳定适配部分主流 Zygisk / ZN 原生模块」，补充已实测适配矩阵、边界说明、「历史与协议说明」（Source-Available，源码公开，基于 MITNC 协议）与赞助说明。
- **成品包与门禁**：`LICENSE`、`THIRD_PARTY_NOTICES.md` 打入成品刷机包根目录，成品包 29 条目、`verify.sha256` 23 行（1 salt + 22 常驻载荷）；源码包同步新文件与最新 `webroot_src/index.html`；xbuild 移除旧接管提示断言并新增 135 契约门禁（模块置顶、去常驻通知、顶栏语言切换、失败横幅、页脚/角标同步、双新增根文件、非空行 < 1,800）。
- **版本口径**：开发基线 `v0.6.5-134-95a6e-release`，目标版本 `v0.6.5-135-<sha5>-release`，`versionCode=605`；冻结边界保持不变，仅本地输出内部归档三件套，不创建公开 Release/Tag，不执行 `git push`，旧版 134 及更早归档只读保留。

## v0.6.5 (134) WebUI 精简重构与全链路核验 (versionCode=605)

- **四标签与子页**：底栏收敛为概览 / 作用域 / 工具 / 设置；移除独立事件页、`tab_ev`、`eventStreamEntryCard`、`renderEventStream` / `renderEventsTab` / `renderEventEntry` 与全部 `evt_*` 文案；工具主页仅保留同步作用域/软重载/重启守护/配置导入导出与「实验性功能与诊断」入口；二级页收拢显示 XP 框架、作用域 Dry-Run、显示与维护、诊断摘要、高级兼容开关与副 Zygote 黑名单。
- **移除兼容诊断与软重启**：删除概览兼容层诊断卡、`renderDiagnosticsCard()`、`compatEvents` 展示与 `skip_*` 文案；删除 `reboot-zygote`、`detectRebootEngine`、`rebootEngine`、`reboot_zygote_*` / `reboot_engine_*` / `confirm_reboot_zygote_*` 文案与 `action.sh reboot` 分支；保留重启守护进程。
- **性能与体积**：`refreshData()` 不再解析 `recent_events` / `compatEvents`；`mock.js` 移除 `recentEvents` / `compatEvents`；应用搜索输入 debounce 140ms 并保持焦点；应用图标改为 `data-icon-src` 分批异步加载，`enrichAppLabels` 增加会话级 `pkgLabelCache`；清理死 CSS 与旧主题覆盖，移除 `backdrop-filter` 与重阴影，CSS 源码 129,300 B → 81,872 B（-36.7%），装配单文件 240,083 B / 1,744 非空行（<260 KB / <1,800 行）。
- **版本口径**：开发基线 `v0.6.5-133-f419f-release`，目标版本 `v0.6.5-134-<sha5>-release`，`versionCode=605`；保留 `scope_cache.rs` P0 修复、真实 `ksu.exec` 桥接、冻结边界与旧版 133/132/131 归档，仅输出内部归档三件套，不创建公开 Release/Tag，不执行 `git push`。
- **门禁**：移除事件页/诊断卡/软重启的过期断言，新增 134 契约断言，详见 Build Receipt。

## v0.6.5 (133) 清理 WebUI 离线预览与版本迭代 (versionCode=605)

- **WebUI 清理**：`module/zloader/webroot_v2/src/pages.js` 删除顶栏 `data-act="sample-info"`（「示例数据」）按钮，只保留刷新按钮；`preview.js` 删除 `sampleHelp()` 弹窗与 `case 'sample-info'` 分支，侧栏底部与页脚仅显示版本号（`ZLoader-Vega · <version>`），`document.title` 去掉末尾 `· label('title')`，并移除不再使用的 `uiLabels.title`；`translations.js` 将 `count_scanned_apps`、`desc_debug_visible`、`ed_save` 还原为正式文案（`{0} 个已扫描应用`、`在概览底部显示性能指标。`、`保存` 等四语言），删除无用的 `vh_sample` / `vh_partial`。
- **版本口径**：开发基线 `v0.6.5-132-3460c-release`，目标版本 `v0.6.5-133-<sha5>-release`，`versionCode=605`；`scope_cache.rs` P0 修复、真实 `ksu.exec` 桥接与旧版 132/131 归档保持原样，仅输出内部归档三件套，不创建公开 Release/Tag，不执行 `git push`。
- **版本与门禁**：`module.prop`、`update.json` / `update-debug.json`、WebUI、`main.rs` / `diag.rs` / `self_audit.rs` / `compat.rs` / `webui_json.rs` / `monitor/state.rs` / `worker_entry.rs` 与 `zloader/xbuild/src/pack/{mod.rs,checks.rs,webui_checks.rs,proptests.rs,sha_manifest.rs}` 同步 `v0.6.5-133` 与动态 `<sha5>` 校验；验证结果见 Build Receipt。

## v0.6.5 (132) 全量整改与 WebUI V2 合入 (versionCode=605)

- **版本口径**：开发基线 `v0.6.5-131-release`（RMX5060 真机 4/4 全绿），目标版本 `v0.6.5-132-<sha5>-release`，`versionCode=605`；恢复打包器动态 5 位载荷 SHA-256 前缀版本后缀（`v0.6.5-132-<5位小写hex>-release`）；旧版 131 及更早归档原样保留，仅输出内部归档三件套，不创建公开 Release/Tag，不执行 `git push`。
- **任务 A 不变量文档与只读引用检查**：`docs/INVARIANTS.md` 标题与 INV-12 版本/打包器描述更新至 `v0.6.5-132` / `versionCode=605`（27 总条目、20 运行期、3 安装期）；全部过期 `tools/pack_zl_v020.py` 映射替换为 `zloader/xbuild/src/pack/checks.rs` 实际门禁标签，ELF 缓存测试映射迁移至 `zloader/crates/zld-zygisk-core/src/elf_loader/tests/part_b.rs`，缺失的 `after_specialize`/`CompanionFdCloseGuard` 测试按“待补证”标明不编造符号；新增只读 `tools/check_invariants_refs.py` 与 `tools/tests/test_check_invariants_refs.py`（校验路径存在 + 符号可定位，错误带原始行号并非零退出）。
- **任务 B 只验不发 CI 与文档**：新增 `.github/workflows/source-validation.yml`，仅 `pull_request` 与 `workflow_dispatch` 触发，只读权限，读取并打印仓库 ``rust-toolchain.toml`` / eBPF ``rust-toolchain.toml`` 的 Rust 版本及 NDK / bpf-linker 版本，依次执行不变量检查、cargo check、Rust 单测、宿主测试、安装器保留测试、Shell 语法检查、xbuild 打包审计与冻结边界校验；绝不上传模块、不建 Release、不打 Tag；新增 `docs/BUILD-VALIDATION-134.md` 说明本地/CI 验证流程。
- **任务 C Umount 全权接管说明**：新增 `docs/UMOUNT-TAKEOVER.md`，说明 Root 管理器自带 Umount 与 ZLoader 双重卸载风险、切换前记录与 `umount.list` / `umount_exclude.list` 备份、`Off` 健康体检 → 单普通测试应用 `custom` → 再评估 `global` 的逐步验证顺序与回退步骤；`README.md` / `README_EN.md` 链接同一说明，明确 ZLoader 仅只读提示、绝不自动修改 Root 管理器设置。
- **任务 D WebUI V2 模块化合入**：合入 `module/zloader/webroot_v2/`（`src/core.js`、`src/translations.js`、`src/pages.js`、`src/app.js`、`src/styles.css`、`src/index.template.html`、`src/mock.js`）与 `assemble.py`；拼装器对内联 CSS/JS 执行安全空行/注释剥离与规则合并，生成的 `module/zloader/webroot_src/index.html` 非空行保持 `< 2200`（1747 行）且 `src/` 保持可读；保留 `umountTakeoverHint` / `umountConflictHint` 四语言（含 KSU / SukiSU / FinaSU）文案、`evt_filter_lifecycle` / `dlclose_requested` 展示与历史 `eventStreamEntryCard` 引用说明（按既有 123 P2 门禁不生成重复 `id`），保持零 `<select>`、零内联事件、零外链，成品 `webroot/index.html` 与 `webroot_src/index.html` 逐字节一致；WebUI 默认/mock 版本同步 `v0.6.5-132-00000-release` 与 `versionCode: 605`。
- **版本与门禁**：`module.prop`、`update.json` / `update-debug.json`、WebUI、`main.rs` / `diag.rs` / `self_audit.rs` / `compat.rs` / `webui_json.rs`（默认 versionCode 回退 605）/ `monitor/state.rs` / `worker_entry.rs` 与 `zloader/xbuild/src/pack/{mod.rs,checks.rs,webui_checks.rs,proptests.rs,sha_manifest.rs}` 同步 `v0.6.5-132` 与动态 `<sha5>` 校验；不改动 `LICENSE` 与 `zloader/loader/userspace/src/umount.rs` 及运行时注入/隐藏/卸载/策略逻辑。`cargo check`、全量单测、宿主测试、安装器保留测试、`sh -n`、`node --check`、`xbuild pack --variant release`、`xbuild audit` 与 Headless Chromium 390×844 结果见 Build Receipt。

## v0.6.5 (131) 开机状态清零、兼容层离线 ELF 探测、事件配额与 conceal 收口 (versionCode=131)

- **版本口径**：开发基线 `v0.6.5-130-release`，目标版本 `v0.6.5-131-release`，`versionCode=131`；旧版 130 及更早归档原样保留，仅输出内部归档三件套，不创建公开 Release/Tag，不执行 `git push`。
- **P0 开机清零 `module_status.state`**：`module/zloader/post-fs-data.sh` 在清理 `companion.log` 的同一开机初始化阶段移除 `$VARDIR/module_status.state`，冷重启后仅记录本轮模块命中与事件，不再残留已卸载历史模块或过期 `@event|compat_degrade|...` 告警；不改动 `scopes/*.list`、`enabled_modules.list`、`allow.list` 等用户配置。
- **P1 `compat.rs` 离线 ELF 特征探测**：`probe_linker_layout()` 保留 `dlsym` 首选；未命中 `solist`/`sonext` 时调用 `symbols::resolve()` 读取当前 linker64 的 `.symtab`（可命中 `LOCAL` 的 `__dl__ZL6solist` / `__dl__ZL6sonext`），仍缺失则调用 `resolve_vaddr_and_size()` 解压 `.gnu_debugdata`（XZ / LZMA-alone）继续探测；同一路径确认两符号齐全即判定 `LinkerLayoutTier::Feature`，不再误报 `linker_layout_fallback`。全程只读 ELF，不修改目标进程 `solist` 或 `soinfo` 链表；新增 `.symtab LOCAL` 命中、`.gnu_debugdata` 命中与真实缺失回退 `path_fallback` 三项单测。
- **P1 `recent_events.jsonl` 防 debugfs 挤占**：`monitor/state.rs` 新增 `MAX_DEBUGFS_RECENT_EVENTS = 20`（总容量仍为 50）；内存环形队列与 JSONL 文件读写共用淘汰策略——先压 `debugfs` 配额，再在总容量超限时优先淘汰最旧的 `debugfs`，最后才淘汰最旧事件；新增连续写入 60 条 `debugfs` 后仍保留先前 `lifecycle` 与 `inject` 的回归单测。
- **P2 `common/src/conceal.rs` 死代码收口**：保留 `perms_to_prot()`（含 `prot &= !libc::PROT_WRITE` 严格 W^X 与全部排列单测）及 `anonymize_range()`；为 `conceal_self()` 标注 `#[deprecated(since = "0.6.5", ...)]`；彻底删除零引用的 `unlink_solist()`、`unlink_from_r_debug()`、`probe_solist_symbols()` 及相关 `_r_debug`/link_map 裸指针代码，满足 `INV-04` 与 xbuild W^X 门禁。
- **版本与门禁**：`module.prop`、`update.json` / `update-debug.json`、WebUI `index.html` / `mock.js`、运行时 `ZL_VERSION` / Pre-flight 标头 / companion 标头 / self-audit 与 xbuild 断言同步 `v0.6.5-131-release` / `versionCode=131`；xbuild 新增 131 P0/P1/P2 门禁校验（post-fs-data 清零、compat 离线 ELF 三场景、state debugfs 配额、conceal 清理与 W^X 保留）。`cargo check`（0 warning）、全量单测、`tools/run_host_tests.sh`、`tools/test_customize_preserve.sh`、`sh -n`、`node --check`、`xbuild pack --variant release`、`xbuild audit` 与 Headless Chromium 390×844 验证结果见 Build Receipt。

## v0.6.5 (130) 多能力作用域、私有 ELF Bionic 兼容与模块生命周期可观测性 (versionCode=130)

- **版本口径**：开发基线 `v0.6.4-129-d53c7-release`，目标版本 `v0.6.5-130-release`，`versionCode=130`（覆盖此前 604 口径）；旧版 129 及更早归档原样保留，仅输出内部归档三件套，不创建公开 Release/Tag，不执行 `git push`。
- **P0 多能力分类并集与 packages/ 自声明**：`classify_external_module()` 升级为 `ModuleCapabilities` 位标志并集，融合模块（如 `hma_web`）同时命中 `ApplistHide`（`hma/applist`）与 `MediaProvider`（`fusehide/mediaprovider/hfs/hma_web`）时合并 `system_server` 与三个 MediaProvider 包；自动头升级为 `# auto-classified: multi(...)` / `# auto-classified: manifest+...`；新增只读 `packages/` 目录扫描，仅接受 `[A-Za-z0-9._]+` 或 `android`→`system_server`，拒绝 `*`/空白/`..` 并告警；无 `# auto-classified:` 头的手工 `.list` 绝不覆写。
- **P1 私有 ELF 装载器严格化**：`symlookup.rs` 完善 `DT_NEEDED`（libc/libm/libdl/liblog）符号遍历、GNU/SysV Hash 与 Bionic 常见/版本化符号（`stat/fstat/lstat/__sF/__errno/__cxa_atexit` 等）兼容及 `STB_WEAK` 软零处理，`load.rs` 恢复私有 ELF 严格默认路径；鉴权/结构错误拒绝系统回退，仅 `MissingSymbol` 输出完整符号名诊断后按策略降级，禁止静默回退。新增 `elf_loader/tests/part_a.rs` 回归用例。
- **P1 模块生命周期可观测性**：`engine.rs` 在 `onLoad` / `pre*Specialize` / `post*Specialize` 后对 `DLCLOSE_MODULE_LIBRARY` 或初始化异常/加载失败上报结构化 `compat_event|module_lifecycle|` 事件（`module_id,pkg,pid,stage,reason=dlclose_requested|init_failed`）；`monitor/state.rs` 与 `webui_json.rs` 去重写入 `recent_events.jsonl`，WebUI 实时事件流新增 `lifecycle` 五语言筛选与高亮展示。
- **P2 路径中性化评估与媒体包覆盖**：评估确认 129 已将主通路收敛到 `/dev/.d/{s,b,c}`（0711 + owner 1000:0 + `system_file`），`/dev/.zloader/lsposed` 仅保留只读兼容符号链接以兼容既有 `zygisk_lsposed` / `vectord`；本轮不改变该兼容路径以免破坏现网客户端，`api/lsposed-loader` 与 `post-fs-data.sh` 兼容逻辑保持不变。`is_media_fuse_process()` 与 WebUI/作用域同步覆盖 `com.android.providers.media.module`、`com.google.android.providers.media.module`、`com.android.providers.media` 三包。
- **版本与门禁**：`module.prop`、`update.json` / `update-debug.json`、运行时 `ZL_VERSION`、WebUI mock 与 xbuild 门禁同步 `v0.6.5-130-release` / `versionCode=130`；打包器版本串固定为 `v0.6.5-130-<variant>`（仍打印载荷 SHA-256 前 5 位指纹）；`cargo check`、全量单测、`tools/run_host_tests.sh`、`tools/test_customize_preserve.sh`、`sh -n`、`node --check`、`xbuild pack --variant release`、`xbuild audit` 与 Headless Chromium 390×844 验证结果见 Build Receipt。

## v0.6.4-129 受控目录 0711 穿越修复与 Unix 套接字去特征化 (versionCode=604)

- **版本口径**：开发基线 `v0.6.4-127-ea95e-release`，目标版本推进至 `v0.6.4-129-<sha5>-release`，`versionCode` 严格维持 `604`；旧版 127/126/125/123 归档原样保留，仅输出内部归档三件套，不创建公开 Release/Tag，不执行 `git push`。
- **P0 掉权访问与标签修复**：`/dev/.zloader` 与 `/dev/.zloader/lsposed` 权限由 0710/0750 统一调整为 `0711`（owner 保持 `1000:0`），为父目录 `/dev/.zloader` 补齐 `u:object_r:system_file:s0` 标签（与子目录一致），修复 shell(2000) 与掉权后作用域 App 无法穿越读取载荷、寄生管理器冷重启打不开的问题；不新增任何 sepolicy 规则。
- **P1 Unix 套接字去特征化**：scope 同步套接字改绑 `/dev/.d/s`，companion broker 改绑 `/dev/.d/b`，legacy companion 回退改绑 `/dev/.d/c`；`/dev/.d` 为受控 0711 owner 1000:0 + `system_file` 隐藏目录，`/proc/net/unix` 不再暴露 `zloader`/`lsposed`/`scope.sock`/`companion`/`/data/adb` 等关键词；保留 0660 root:root + `SO_PEERCRED`（scope）与 0600 root:root（broker）鉴权。同步更新 loader/userspace、companion、common、api/lsposed-loader、module/zloader 脚本与诊断断言；重启/卸载清理旧套接字文件，并在载荷目录保留指向 `/dev/.d/s` 的只读兼容符号链接以兼容既有 vectord/lspd 客户端。
- **门禁与验证**：版本占位、运行时版本串、WebUI/mock 与 xbuild 门禁同步 `v0.6.4-129`；xbuild 新增 129 P0/P1 校验（0711+父目录标签、中性短名、全链路引用、旧 socket 清理）。`cargo check`（0 warning）、全量单测、`tools/run_host_tests.sh`、`tools/test_customize_preserve.sh`、`sh -n`、`node --check`、`xbuild pack --variant release`、`xbuild audit` 与独立双清单复算结果见 Build Receipt。

## v0.6.4-127 回退 P0 私有 ELF 严格化并完整保留 P1 受控路径 (versionCode=604)

- **版本口径**：目标版本推进至 `v0.6.4-127-<sha5>-release`，`versionCode` 严格维持 `604`；开发基线 `v0.6.4-126-748d0-release`（对照 `v0.6.4-125-72241-release` 回退 P0，完整保留 P1），旧版 126/125/123 归档原样保留，仅输出内部归档，不创建公开 Release/Tag。
- **P0 回退**：恢复 `zld-zygisk-core` 125 稳定符号解析与加载链路——`symlookup.rs` 恢复 `dlvsym`/`dlsym` 兜底（消除 `MissingSymbol("stat")`/`MissingSymbol("__sF")` 回归）、`load.rs` 恢复缺失 `DT_NEEDED` 依赖拉入、`dlfcn.rs` 恢复 `Private` 失败安全回退 `System`、`linker.rs` 普通加载路径恢复私有 ELF 失败回退标准 linker（同时保留 P1 `remote_dlopen_with_preinit()` / `PreInitBootCfg` 与 native ZN pre-init 注入能力）；`engine.rs` 恢复 125 `on_zygote` 稳定链路，`types_tls.rs` 与 `elf_loader/tests/part_a.rs` 恢复 `DT_NEEDED` / `RTLD_NOLOAD` 常量与断言。
- **P1 保留**：`/dev/.zloader`（0710、1000:0）与 `/dev/.zloader/lsposed`（0750、1000:0）受控路径、`zl_secure_lspdir()`、`post-fs-data.sh` 清理 `/dev/zloader-lsposed`、`FLAG_CACHE_READY` 掉权后缓存、native ZN `remote_memfd_payload()` + `ZLB_BOOT_CFG` 预初始化 + `close` 限时收尾全部保留；`docs/BUILTIN_CONTRACT.md` 2 处历史命令行示例同步为 `/dev/.zloader/lsposed`。
- **门禁与验证**：版本占位、运行时版本串、WebUI/mock 与 xbuild 门禁同步 `v0.6.4-127`；xbuild 新增 127 门禁校验 P0 回退与 P1 保留；`cargo check`、全量单测、`tools/run_host_tests.sh`、`tools/test_customize_preserve.sh`、`sh -n`、`node --check`、`xbuild pack` / `audit` 与 Headless Chromium 390×844 验证结果见 Build Receipt。

## v0.6.4-126 私有 ELF 严格化与受控路径收紧 (versionCode=604)

- **版本口径**：目标版本推进至 `v0.6.4-126-<sha5>-release`，`versionCode` 严格维持 `604`；开发基线 `v0.6.4-125-72241-release`，旧版产物原样保留，仅输出内部归档，不创建公开 Release/Tag。
- **P0 私有 ELF 严格化**：桥接库与 Zygisk/LSPosed 主载荷默认只走私有 ELF 映射，移除私有装载失败后的系统 `dlopen`/`android_dlopen_ext` 静默回退、移除 `DT_NEEDED` 的 `libc::dlopen` 拉入，以及 `versioned_dlsym` 的 `RTLD_NOLOAD`/`dlclose` 触碰；目标为 `zygote64` 的 `[anon:linker_alloc]` 脏页清零与 `linker64 solist` 零新增。
- **P1 路径收紧**：`/dev` 载荷目录迁移至 `/dev/.zloader/lsposed`（父目录 0710、载荷目录 0750、owner 1000:root），普通 App（untrusted_app）无法 stat/ls 目录及 `scope.sock`；`zygote64`/system_server/vectord/lspd 作用域同步与 IPC 保持兼容；`scope.sock` 权限保持 0660 与 SO_PEERCRED 校验；native exec 的 ZN 模块改由目标进程 memfd + pre-init boot_cfg 注入，不依赖目标访问载荷目录。
- **门禁与验证**：版本占位、运行时版本串、WebUI/mock 与 xbuild 断言同步 `v0.6.4-126`；`cargo check`、全量单测、`tools/run_host_tests.sh`、`tools/test_customize_preserve.sh`、`sh -n`、`node --check`、`xbuild pack` / `audit` 与 Headless Chromium 390×844 验证结果见 Build Receipt。

## v0.6.4-125 WebUI 体验修复与卸载接管引导 (versionCode=604)

- **版本口径**：目标版本推进至 `v0.6.4-125-<sha5>-release`，`versionCode` 严格维持 `604`；开发基线 `v0.6.4-123-ad06d-release`，旧版产物原样保留，仅输出内部归档。
- **WebUI 三项交互修复**：作用域页「全局卸载 (U)」徽章动态读取当前三态（关闭 / 默认 / 白名单），仅白名单模式强调 `umount_scope.list` 生效；概览页「全局卸载 (U)」卡片可点击（含轻箭头）跳转工具页并平滑滚动/高亮 `#umountConfigCard`；兼容层诊断事件行改上下布局，徽章 `white-space:nowrap` 单行、详情完整换行不截断。
- **卸载全权接管引导（只读）**：`#umountConfigCard` 顶部新增四语言接管建议，明确提示关闭 KSU / SukiSU / FinaSU 管理器的默认卸载与隐藏挂载记录开关，由 ZLoader 统一接管；仅消费既有 `envProbe` / `ksuProtocol` 只读信息，在 ZLoader 全局卸载启用时显示温和冲突提醒，不修改管理器配置或数据库、不新增后台轮询。
- **门禁与验证**：版本占位符、运行时版本串与 xbuild 版本门禁同步为 `v0.6.4-125`，WebUI 新增接管引导与只读边界门禁；`cargo check`、全量单测、`tools/run_host_tests.sh`、`tools/test_customize_preserve.sh`、`sh -n`、`node --check`、`xbuild pack` / `audit` 及 Headless Chromium 390×844 验证结果见 Build Receipt。

## v0.6.4-123 实机排查收口：P0 boot_guard/service 健壮性、P1 debugfs/tracefs 私有化与排除名单净化、P2 WebUI 体验优化 (versionCode=604)

- **版本口径**：版本推进至 `v0.6.4-123-<sha5>-release`，`versionCode` 严格维持 `604`（不升 605）；旧版 122 及更早产物保持原样。
- **P0 boot_guard 误杀根治**：`post-fs-data.sh` 180s 看门狗在 `sys.boot_completed=1` 成功分支原子清零 `boot_guard.cnt`（`boot_guard.cnt.tmp` + `mv -f`）、清理 `boot_guard.tripped` 并记录 `watchdog: boot completed, boot_guard cleared, stood down`；`service.sh` 的 `probe_runtime_env` 先写 `env_probe.json.tmp`，仅非空且含 `"kernel"` 才原子覆盖，`probe_runtime_env` 与 `--stage --mirror-only` 的非零返回均显式容错，保证 `--supervise` 必然拉起。
- **P1-A Scene 后挂 debugfs/tracefs 时序竞争**：`RequireUmount` 处理入口联动 `isolate_debugfs_on_event("require_umount")`；`isolate_nonstd_debugfs_propagation()` 在 init mount namespace 无非标 `/dev/*` shared debugfs/tracefs 时零 fork、零日志快速返回；目标 ns 清理对匹配的非标 debugfs 与 `/dev/*` tracefs 先 `MS_PRIVATE` 再 `MNT_DETACH`（持久 worker 与 fork 子进程路径同步），真实命中写入 `recent_events` 与 `debugfsHits`。
- **P1-B 排除名单净化与模式保护**：`umount_scope.list` 与 `umount_exclude.list` 彻底解耦，切换卸载模式、保存/同步作用域与配置导入不再批量镜像写入排除名单；读取白名单不再回退排除名单；新增 `zloader --clear-umount-exclude` / `--webui-json clear-umount-exclude` 清空 `umount_exclude.list`、归零 `umount_exclude_scope` 并通过 `signal_soft_reload()` 触发 `SIGUSR1` 热重载。
- **P2 WebUI 三项体验优化**：工具页实时事件流收敛为紧凑入口卡 `#eventStreamEntryCard`（总数徽标 + 最新 1 条单行预览 + 查看全部）并新增复用 `.zv-editor` 的全屏 `#eventStreamPage`（返回/刷新/五类筛选胶囊/50 条倒序列表）；作用域编辑器应用行拆为 `.zv-scope-meta` 双列（`.zv-scope-pkg` 弹性 ellipsis + `.zv-scope-uid` 固定胶囊）；工具页新增 `#umountConfigCard` 合并全局卸载模式与后端策略、排除/白名单计数及「清空排除名单」按钮；概览页移除底部重复模式切换卡仅保留只读摘要；四语言词典同步补齐。
- **门禁与验证**：`cargo check --workspace --offline -j1` 0 error / 0 warning；`PROPTEST_CASES=512 cargo test --release --workspace --offline -j1`、host tests、customize、`xbuild pack --variant release`、`xbuild audit` 全绿；WebUI 单文件非空行保持 `<2200`、零 `<select>`、零内联事件、零外链，源码与成品逐字节一致；完整测试统计与 RMX5060 真机验收清单见 Build Receipt。

## v0.6.4-122 全量功能增强与 WebUI 交互深化 (versionCode=604)

- **版本口径**：版本推进至 `v0.6.4-122-<sha5>-release`，`versionCode` 严格维持 `604`（不升 605）；旧版 121 及更早产物保持原样。
- **实时事件环与统一统计**：`RuntimeState` 新增容量 50 的 `VecDeque<RuntimeEvent>`，在真实注入/隔离/debugfs 清理/熔断事件点追加并落盘 `recent_events.jsonl`（临时文件 + rename，跨 CLI/WebUI 进程可读）；`--webui-json` 透出 `recentEvents`、`isolatedSkipCount`、`envProbe`、`debugfsHits`，`counts.modules` 统一对齐 `modules_loaded`，消除概览与健康卡模块口径差异。
- **Scope Dry-Run 与 CLI 控制**：新增 `zloader --dry-run <uid> <pkg>`（复用线上注入/隔离/卸载判定，输出注入/跳过/卸载/隔离/命中模块/原因 JSON）以及 `--clean-debugfs-now`、`--module-toggle <id> <0|1>`、`--clear-circuit`、`--export-config [path]`、`--import-config <path>` 与对应 `--webui-json` action。
- **配置备份与恢复**：将 `allow.list`、模块作用域、`umount_scope.list` 与功能 flags 导出为单文件 JSON（schema=1）；导入前置校验 schema/模块 id/条目/flag 值后原子落盘，重写 `enabled_modules.list` 触发 inotify 热重载，非法备份不改动线上配置。
- **WebUI 六项增强**：概览引擎卡合并为单行 `● 运行中 · epoll 零空转`、已加载模块统一读取 `modulesLoaded`、熔断顶部告警与一键复位；设置页健康体检中心可展开（内核/Root/兼容层、`0 条 (纯净)` SELinux、隔离拦截计数、debugfs 命中与立即清理）及配置导出/导入；工具页 Scope Dry-Run 亮灯结果与实时事件流筛选（全部/注入/隔离/清理/熔断）；作用域页模块卡新增单模块热启停开关。四语言词典同步补齐。
- **控件级 CSS 精修**：Fluent 空心描边胶囊开关（44×22、空心圆点、`aria-checked` 右移 21px）、MIUIX 分组列表分割线与紧凑内边距、Fluent 圆角/描边与 Material/MIUIX 分组行结构；WebUI 仍为单文件内联、零 `<select>`、零内联事件、零外链，源码与成品同步，非空行门禁调整为 `<2200`。
- **验证**：`cargo check --workspace` 0 warning；新增 Dry-Run/配置备份/事件环/CLI dispatch 单测；`cargo test --release`、host tests、customize、`xbuild pack/audit` 与 Playwright 四主题/交互实测结果见 Build Receipt。

## v0.6.4-121 WebUI 结构级精修与四项实机缺陷返修 (versionCode=604)

- **版本口径**：按用户明确要求，版本推进至 `v0.6.4-121-<sha5>-release`，`versionCode` 维持 `604`（不升 605）；旧版 120/119/118/117/114 产物保持原样。
- **BUG-1 四主题结构级区分**：Fluent（1px 细描边、8px 卡片、无投影、通栏贴底底栏 + 激活短蓝条 + 6px 控件）、Glasmio（渐变画布、悬浮 26px 毛玻璃胶囊底栏、18px 玻璃卡片）、Material（M3 tonal 无硬边框、24px 大圆角、通栏底栏 + 图标胶囊高亮）、MIUIX（紧凑 16px 卡片、极简通栏底栏、纯黑 OLED 暗色），不再仅靠变量区分。
- **BUG-2 Glasmio 下拉穿模**：下拉展开时父卡片切换 `dropdown-host-open` 抬升 `z-index:80` 并 `overflow:visible`；菜单使用高不透明度磨砂底（浅色 `0.94` / 深色 `0.95`）、`z-index:999`、清晰边框与深投影；关闭/选中/点击外部同步清理父卡片层叠状态。
- **BUG-3 风格描述截断**：`.card-desc/.setting-desc/.ui-style-desc` 解除 `nowrap + ellipsis`，改为自然换行（`white-space:normal; line-height:1.48`），并精简四语言 `st_ui_style_desc` 文案。
- **BUG-4 健康自检模块口径**：新增 `formatHealthModules(loaded, skipped)` 与 `renderHealthSummary`，统一输出 `已加载 / 总计`（`total = loaded + skipped`），有跳过项时附带 `(跳过数)`，杜绝分子大于分母。
- **边界与门禁**：仅修改单文件 WebUI（源码与成品同步）、版本元数据与对应 WebUI 门禁，底层 Rust/eBPF/Shell 逻辑零改动；`xbuild` 版本与精修门禁更新为 `v0.6.4-121` / `versionCode=604`，继续保持单文件零外链、非空行 <1500、无原生 `<select>` 与内联事件。

## v0.6.4-120 全量演进、四主题 WebUI 与跨内核兼容封板 (versionCode=604)

- **事件循环与热路径**：移除 debugfs 15s 周期 sleep，改为 zygote 启动 / RequireInject / RequireInjectTp / NativeExec / 软重载事件驱动巡检；继续使用单 Tokio epoll 事件循环 + inotify 父目录原子 rename 监听（config/allow/scope），空闲待机零周期唤醒；内核事件 fd 与 scope.sock 控制通道同循环响应。
- **进程隔离与隐藏**：新增 `zloader_should_inject` / `is_isolated_or_app_zygote` 零接触前置过滤（isolated/app_zygote UID 90000..99999 与 uid<10000 在 mmap/memfd/ptrace 之前拒绝），保留 system_server 与既有 shell/管理器兼容；确认 memfd 空名、映射后 close、VMA 名称不含 zloader/zygisk/inject。
- **跨内核兼容矩阵**：`env_detect.sh` 新增 `probe_runtime_env`（kernel/root_mode/compat_tier/support_32 JSON）与 `audit_sepolicy_clean`；`compat.rs` 新增 `kernel_compat_tier`（gki-5.x/gki-6.x/fallback）与兼容降级事件，自审计新增 `sepolicy_rules=0 (PASS)` 摘要，WebUI 新增 `sepolicyActiveRules` 数据源。
- **WebUI 四主题**：Fluent（默认浅色）/ Glasmio / Material / MIUIX CSS 变量与背景引擎、自定义下拉（无原生 select、无内联事件、localStorage `zl.ui` 持久化）、运行健康自检卡（状态徽标 + 后端/模块/策略摘要）与四语言词典齐备；单文件行数保持 <1500 非空行。
- **封板对齐**：版本推进至 `v0.6.4-120-<sha5>-release`、`versionCode=604`，`xbuild` 新增四条演进线门禁，并继续执行协议/红线/双清单门禁。

## v0.6.3-119 debugfs 传播组隔离、MITNC 协议切换与正式版封板 (versionCode=603)

- **debugfs 传播组自动隔离（119）**：守护启动时及运行期每 15 秒巡检 init 与 zygote/zygote64 等 zygote mount namespace；仅针对仍带 `shared:<N>` 且位于 `/dev/**` 的非标 debugfs 挂载点，在独立子进程中 `setns` 后执行 `mount(NULL, target, NULL, MS_PRIVATE, NULL)`，不卸载 init 侧挂载；目标已私有化时选择器为空，热路径无触发不产生日志。
- **peer group 空洞自检与诊断（119）**：解析 `/proc/1/mountinfo`，若非标 `/dev/**` debugfs 的 `shared:<N>` 小于全系统最大 shared 编号，则写入结构化事件 `@event|compat_degrade|debugfs|peer_group_mid|id=<N>,max=<MAX>`；`self-audit` 与 `compat_check.log` 同步记录，WebUI 诊断卡新增四语言提示（建议延后模块自启如 `sleep 30`）。

- **协议统一（118）**：全仓自研部分切换为 **MITNC (MIT + Not Claude)** 单一协议；根 `LICENSE` 写入完整 MITNC 正文（标准 MIT 条款 + Not Claude 附加限制：禁止 Anthropic/Claude 相关主体使用及模型训练、读取、衍生使用），根目录不再保留其他协议全文；各 `Cargo.toml` 统一改用 `license-file` 指向根 `LICENSE`；README / README_EN 与 WebUI 关于卡统一展示 MITNC；`third_party/aya` 保持原样隔离。
- **协议门禁与封板（118）**：`xbuild` 新增 MITNC 协议门禁，校验根 `LICENSE` 含 MITNC/Not Claude 且自研目录与成品包不含旧协议残留；清理版本与构建文档残留；复核 `umount.rs` 自研挂载白名单仅命中真实 Root/模块暴露路径与非标 `/dev` debugfs，冷启动无目标继续短路跳过 fork/setns；确认 `companion.log`/`zloader.out`/`inject.log`/`seed.log` 保持 256KB / 120 行轮转。
- **挂载隔离与诊断增强（115）**：新增动态非标 debugfs 隔离（仅 `/dev/**`、fstype=debugfs）、卸载自审计与结构化状态事件。
- **WebUI 玻璃拟态与兼容层收敛（116）**：WebUI 升级玻璃拟态与诊断区块；Companion 增加断连超时退避，TEE 边界收口，兼容层事件结构化并加入非标 debugfs 快速通道。
- **洁净室与 Hook 加固（117）**：specialize 收尾/异常回滚清空 `exemptFd` 登记；`hookJniNativeMethods` 补齐名称/签名/重复登记边界与异常清理；PLT/GOT Hook 单页权限复原、原始目标链与 owner 回滚；linker64 / solist 三级布局探测与 `linker_layout_fallback` 结构化事件；日志轮转常量与回归单测。

## vega101 生态兼容、副 Zygote 黑名单与 WebUI 合流 (versionCode=1004)

- **原地返修 R1（Zygisk 安装兼容壳 + 0.6.0 功能补全）**：新增 `/data/adb/modules/zygisksu` 哨兵保护兼容壳（`.zloader_compat_shim` + 空 `bin/` + 最小 `module.prop`），安装/启动兜底创建、卸载仅凭哨兵清理，绝不覆盖真实 ZygiskNext；冲突检测与 Rust 三处模块扫描同步跳过哨兵目录。补齐 `use_uprobe` 状态回传、`no_self_unload` 开关、日志轮转、修复早启动/解除熔断、`--diag` 1800 字符预览复制、作用域页全局卸载 (U) 白名单编辑（`umount_scope.list`）与条件化“套用推荐预设”按钮；新增对应单测与 xbuild 门禁。
- 确定性版本命名升级为 `vega101-<sha256前10位>[-debug]`，`versionCode=1004`。
- W1：`common::memfd` 固化只读共享策略页（空名 sealed memfd），monitor 启动/配置热更新原子换 fd，backend 直接 mmap 读取，零 IPC。
- W2：postAppSpecialize 返回前清除内部环境变量并关闭泄漏空名 memfd；保留 stdin/stdout/stderr 与 `exempt_fds`。
- W3：companion accept 后 peercred + 1.5s 收发超时 guard；isolatedProcess 在守护不可达时直接跳过加载。
- W4：私有 ELF 卸载先注销 PT_GNU_EH_FRAME/dladdr 快照并清理 atexit 记录，再 `mprotect(PROT_NONE)` + `munmap`，不调用 `dlclose`。
- W5：新增 `$VARDIR/zygote_blacklist.list` 与工具页开关（zygote_ocomp/usap64/usap32），状态透出 `zygoteBlacklist`。
- 合流最新独立成品 WebUI；诊断摘要与 `action.sh` 输出 `provider=ZLoader code`、`compat_abi=zygisk_v1_to_v5`、`zn_api=v4`；`zl_scope_sync` 自动发现并归类新刷入的常规 Zygisk 模块。

## vega100 兼容层加固、独立 WebUI 与属性测试 (versionCode=1003)

- 模块名 `z-loader`，确定性版本命名 `vega100-<sha256前10位>[-debug]`，`versionCode=1003`。
- 全 Rust 兼容层与 ZN 多作用域/五类分类、`PT_GNU_EH_FRAME` 与 `dladdr` 审计、多 Zygote 识别。
- 独立单文件 WebUI（零 WASM/零外链）：总览/作用域/工具/设置四页、四语言、三主题、400+ 应用虚拟滚动、全局 umount 三态。
- 新增 SplitMix64 属性测试：版本哈希、畸形 ELF、dladdr、作用域合并、umount 往返、应用名 JSON 转义。

## ZLD-100 公共 Rust Zygisk 兼容层剥离与 v0.2 合同落地 (versionCode=1000)

- 新增 `zld-zygisk-core`（`rlib`，零 aya/eBPF/tokio、零 `/dev/zloader-lsposed` 硬编码），XLoader M4-A 可零修改引入。
- 落地 v0.2 冻结合同：`RuntimeBackend` 七方法 + 常量/枚举/结构体、`xipc` 16B 帧头与 5 条 opcode。
- `lsposed-loader` 瘦身为纯用户态 eBPF 宿主外壳，`VegaEbpfBackend` 承接模块发现 / companion / 状态上报 / 封口。
- W2 四项语义：`exemptFd` 真豁免、`getModuleDir` `F_DUPFD_CLOEXEC` 所有权、`setOption(0)` 联动强制卸载（新增 companion 0x04 命令）、严格 5 步 `AfterSpecialize`。
- W3：companion worker 支持 `ZLD_NO_PDEATHSIG=1` 分离式短命派发。
- W4：版本号切换为 `ZLD-100` / `1000`，打包与 WebUI 同步。

## v0.6.0 Zygisk 生态适配、原生诊断重载与三分区收口 (versionCode=600)

- **R2 六个真机 Bug 修复（RMX5060 诊断包）**：`process_hit_tag` 改为优先使用 `handlers.rs` 已解析的真实 `(pkg, is_server)`，只有拿不到包名时才回退 `/proc/<pid>/cmdline` 并显式过滤 `zygote/zygote64/usap32/usap64` 占位名，历史 `app:zygote64` 脏命中在合并时清洗；共享 `uid=1000` 的非 `system_server` 进程必须被包名作用域显式点名才置 `want=1`，否则走 `empty_dispatch`（新增 `uid1000_skip=` 计数），`com.oplus.healthservice` 这类系统服务不再空注；注入热路径把 `spec_range` / `rw_stack_range` / `is_exec_addr` 三处 `/proc/<pid>/maps` 读取合并为一次快照，并新增 `inject_seg_us=stop/spec/elf/boot/trace/umount` 微秒分段遥测；`umount` 增加白名单必要条件预筛与 0 目标短路（不再为空转跑 namespace 基线比对），`NothingToUmount` 回到亚毫秒量级；`stage.rs` 接受 `--moddir`（等同 `--modroot`），开机不再 `STAGE_FAIL|未知参数 --moddir`；`early_boot_check.sh` 同时识别 `# auto-classified: media_provider` 注释头与正文里的 MediaProvider 包名（无注释头纯包名清单不再漏判）；`quarantine.state` 加载时按内存口径回写，消除磁盘有条目、`quarantined_count=0` 的分裂。

- **R2 离线属性测试套件（5 组，固定种子 SplitMix64）**：状态合并与命中标签（800 组：零 panic、无空原因 `fail|`、无 `app:zygote64`、`hits<=6` 且去重、解析→序列化→再解析幂等）、三分区路由与 `parse_meta_scope`（600+800 组：通配符/超 256 条必拒，含 App 条目绝不自动纠偏，全 CoreSystem 的 MediaProvider 必判错位）、共享 UID 分流（1000 组：空载荷绝不进 ptrace）、`/proc/pid/maps` 与畸形 ELF/RELR（800+200+600 组：零 panic、区间有序、畸形头一律 `Err`）、`umount` 预筛与全扫描等价性（600 组语料逐条比对，含 `OVERLAY`/`TMPFS` 大小写）。

- **R1 装机 P0 修复**：`customize.sh` 的 `_zl_elf_arch()` 返回 `aarch64` 而架构门是 `ZL_ARCH=arm64`，真实 arm64 设备 100% `abort`。返回值统一到 `arm64`/`x86_64` 词表，判定抽成纯函数 `_zl_arch_mismatch()`；回归夹具改为构造真实 ELF 头并补正反 4 组断言与真包实跑。

- **R1 Stage A 四项**：`module_status.state` 增 `hits=分区:进程名`（最多 6 条、每条 ≤48 字符、兼容老文件）；新增 `bin/early_boot_check.sh` 早启动漏注一次性自检（只写 `missed_early_boot.state`，绝不强杀 MediaProvider）；`diag` 增 `scope_partitions` 段与第 7 条摘要；WebUI 增分区徽标、错位重置（`zloader --reset-scope`）与漏注横幅（软重启）。

## v0.5.9 架构大整理与极致瘦身 (versionCode=509)

- **R5 清理 SUSFS 死分支**：删除 `pid_hide.rs` 中无效的 `ksu_susfs --help` / `hide_pid` 自动探测死分支与 `PidHideStatus::Susfs`，PID 隐藏接入收口为 `ZLOADER_HIDE_PID_NODE` 内核节点直写和 `<vardir>/hide_pid.sh` 通用外部钩子两条零耦合通道。同步删除 `run_capture()`、`susfs_help_has_hide_pid()`、`SUSFS_CANDIDATES`，枚举紧凑重排为 `none/node/hook/disabled/hook_err`；契约第 7 节、单测（新增 `node_metadata_validation`、`returns_none_without_channels`）与反向防回退门禁同步更新。

- **R4 状态误报修复与双路线 PID 隐藏**：`linker.rs` 的 `module_status.state` 合并重构为纯函数 `merge_module_status()`，只在 `dlopen ok` / `dlopen FAILED` 两个分支创建条目；白名单跳过、ABI 跳过、`entry ok`、`dlclose` 等跟踪行不再生成 `fail|`。旧版空原因 `fail|` 记录在合并时过滤，全部为脏记录时原子清空状态文件。新增守护启动自写 `<vardir>/zloader.pid`（`0600`）与 `pid_hide.rs` 双路线适配：`ZLOADER_HIDE_PID_NODE` 内核节点直写、`<vardir>/hide_pid.sh` 外部钩子、`ksu_susfs hide_pid` 自动探测，全部带路径/属主/权限校验与 1–2 秒超时；`runtime_state` 新增 `daemon_pid=` / `pid_hide=`，`BUILTIN_CONTRACT.md` 新增第 7 节三条内核契约红线。保持 0 LKM、0 活跃静态 `sepolicy.rule`、5 个 BPF Map 与零常驻线程增量。

- **R3 WebUI P0 返修**：`webroot_src/index.template.html` 在 `{{ZL_SCRIPT}}` 后补齐 `</script>`，修复打包后 177,470 B 内联 JS 被 WebView 按 HTML 解析导致的 `SyntaxError: Unexpected token '<'`。打包门禁新增“脚本非空且闭合”硬断言（`parts==1` 且 `strip()>=1000` 字节），并把 `</style>` / `</script>` 计数纳入成品校验；`service.sh` 的 `alive_pid` 判活子串改为 `zloader`，兼容 `/dev/zloader-builtin/zloader`。

- **R2 线程收敛与 /dev 暴露面收紧**：Tokio 运行时从 `new_multi_thread(2 worker)` 收为 `new_current_thread`（4 blocking / 5s keepalive / 512KB stack），主线程直接承担 RingBuf、scope.sock 与信号循环；companion spawner 改为首次真实 fork 时懒拉起，去掉启动期无条件预拉；`zl-broker` / `zl-worker-spawner` / `zl-legacy` / `zl-umount` 及短命 worker 线程统一改为 `io-*` 中性名。LSPosed DB 监听从独立 `io-scope` 线程搬入 current_thread 的 `AsyncFd`，事件到达后防抖 800ms 再读 SQLite，稳态仅主线程 + `io-broker`。`scope.sock` 父目录在创建后强制 `chmod 0755` + `chown 0:0`，三条早启动 shell 统一 `umask 022` 并对 `/dev/zloader-lsposed` 及子目录显式 `chmod 0755`；`common_lib.sh` 新增 `zloader_all_pids()`，post-fs-data / reload / service / standalone / soft-reboot 全部改用该 helper，兼容 `/dev/zloader-builtin/zloader`。

- **R1 修复（P0）**：`bin/zl_scope_sync` 原以 `MODDIR=${MODDIR:-${0%/*}}` + `$MODDIR/bin/zloader` 定位，脚本自身位于 `bin/` 时会拼出 `bin/bin/zloader`，且 5 处调用方均未导出 `MODDIR`，导致开机/WebUI/定时同步全部 127。现改为 `_dir=${0%/*}` 直接取脚本同目录，`_bin="$_dir/zloader"`，仅在不可执行时回落 `/data/adb/modules/zloader_core/bin/zloader`。新增 `test_customize_preserve.sh` 真执行用例（`env -u MODDIR` + 假 zloader，断言精确参数）与打包静态门禁（禁用旧 `MODDIR` 拼接模式）。
- **M1 单一 SQLite**：`zl_scope_sync` 与 `filter` 整体迁入 `loader/userspace`，注册为 `zloader --sync-scope`；`api/lsposed-loader` 删除 `rusqlite` / `notify` / `[[bin]]` / `filter.rs` / `bin/zl_scope_sync.rs`，全项目只保留 `zloader` 内一份 bundled SQLite。`liblsposed_loader.so` 从 1.3 MB 降至 458 KB、`liblsposed_loader32.so` 从 1.1 MB 降至 292 KB，两份载荷 0 处 `SQLite format 3`；`bin/zl_scope_sync` 改为 7 行同目录 mksh 转发壳，`monitor.rs` 默认直调内置 `check_process`，显式 `--filter <so>` 兼容路径保留。
- **M2 壳层去 Shell 化**：`export_diag.sh` 523 → 29 行，只探测内置二进制并调 `--diag`，失败输出 `DIAG_FAIL|` + `uname -a`；`service.sh` 删除 24 行 `sync_scope_mirror()`，改调 `zloader --stage --mirror-only`；`load_log_policy` + `rotate_log` 收口为 `zloader --rotate-logs`，原样保留 `max_kb=0|128|256|512`、`keep_backup=0|1` 与原地保留 120 行尾部语义，supervisor 原子锁、30s 退避、软重启联动不变。
- **M3 四个巨石拆分**：`loader.rs` 6541 → `loader/` 13 个文件（350–950 行）、`monitor.rs` 4895 → `monitor/` 9 个文件（157–998 行）、`elf_loader.rs` 4833 → `elf_loader/` 9 个入口文件 + 2 个测试分片（32–900 行）、`companion/lib.rs` 3313 → `src/` 6 个文件（269–694 行），单文件均 ≤1500 行。采用同模块 `include!` 分片而非真子模块，保持私有字段、`self::` 路径、`macro_rules!` 作用域与全部 `unsafe` 语义逐字不变；打包门禁改为目录内全部 `*.rs` 拼接检索。
- **M4 WebUI 源文件化**：`webroot/index.html` 拆为 `webroot_src/index.template.html` + `style.css` + `app.js`，打包脚本在任何读取前内联生成单文件 `webroot/index.html`，断言占位符全部替换且 `webroot_src/` 不进模块包。
- **版本与门禁**：`module.prop` / `update.json` / `RUNTIME_VERSION` / WebUI / 打包脚本统一 `v0.5.9` / `509`；新增 M1 体积与零 SQLite、M1 转发壳非 ELF、M2 薄脚本与原生轮转、M3 单文件行数、M4 占位符内联五组硬门禁；BTI 门禁按实际 ELF 产物数调整为 4 份。

## v0.5.8 原生诊断 / 热重载与多 Root 兼容 (versionCode=508)

- **`zloader --diag` 原生诊断包**：新增 `diag.rs`，单进程完成旧 `export_diag.sh` 全部 17 个 section 并新增 `perf_telemetry`；属性走 bionic `__system_property_get`，`/proc/config.gz` 进程内 `flate2` 解压，`kallsyms` 流式命中即止，大日志从文件尾按块 seek 只取末 N 行；stdout 协议 `DIAG_SUM|`×6 + `DIAG_OK|` 与旧脚本逐字一致，失败输出 `DIAG_FAIL|` 并非 0 退出；诊断包 `0644` 落盘并按 `diag_keep`（3/5/10）裁剪新旧两套命名。
- **多 Root 精准识别**：`diag.rs` 与 shell 回退共用一套优先级（ZALDSu / FinaSU / SukiSU / KernelSU Next / KernelSU / APatch / Magisk），结合 CLI 首行、`/data/adb/ksu/.zloader_builtin` 标记与 `packages.list` 变体包名；无 CLI 的 KernelSU / APatch / Magisk 分别落 `(no-cli)`，`root_manager` 段新增 `detected_variant=` 与 `zaldsu_builtin_marker=`。
- **`zloader --reload --soft` 原生热重载**：新增 `reload.rs`，先校验 `zloader.pid`（存活 + exe 以 `/zloader` 结尾 + 非自身），再扫 `/proc` 兜底，排除 `--stage` / `--diag` / `--reload` / `--umount-worker` 短命进程，只对 `uid==0` 守护发 `SIGUSR1`；输出 `DISABLED` / `SOFT_RELOAD <pid>` / `SOFT_RELOAD_FAILED <pid>` / `NOT_RUNNING`，零 shell、零锁。
- **shell 薄壳与自动回退**：`export_diag.sh` 优先 `--diag`，仅退出码 0 且含 `DIAG_OK|` 才透传，否则整段旧采集照跑；`reload_zloader.sh` 优先 `--reload --soft`，`NOT_RUNNING` 按原语义转冷启动；`ensure_staging()` 优先 `--stage --lspdir`，失败再逐条 `cp`/`chcon`。
- **`stage.rs` 边界加固**：`.so` 候选统一走 `safe_source()`，canonicalize 后必须仍在模块目录内，模块外符号链接不会被暂存；`mirror_walk()` 继续拒绝全部符号链接。新增符号链接逃逸、32/64 混装与纯 32 位、连续两次 `run_stage` 幂等三组单测。
- **内置契约 v3**：`docs/BUILTIN_CONTRACT.md` 新增第 6 节，列全 `--diag` / `--reload --soft` 参数表、stdout 协议、退出码与只读保证，明确 ZALDSu 内置版直接调用同一二进制即可与模块版 100% 一致。
- **版本与门禁**：`module.prop` / `update.json` / `RUNTIME_VERSION` / WebUI / 打包脚本统一 `v0.5.8` / `508`；新增 diag/reload 分发、shell 接入、多 Root 变体、契约 v3 五条静态门禁，保留 v0.5.7-R1 的 README 违禁词与致谢段严格门禁。

## v0.5.7 注入提速与统一暂存 (versionCode=507)

- **R1 镜像权限显式化**：`stage.rs::mirror_walk()` 不再直接 `create_dir_all` / `fs::copy`，目录统一 `ensure_dir()`（0755）、文件统一 `copy_file(..., 0o644)`；修复 Root 管理器解包的 `0600` 被原样继承、`getModuleDir()` 侧 `openat()` 撞 DAC `EACCES` 的隐患，并补 0600→0644 / 目录→0755 单测。
- **R1 禁用模块跳过**：`mirror_module_dirs()` 在 `is_dir()` 后增加 `module_disabled()` 判断，与旧 `post-fs-data.sh` 的 disable/remove 跳过对齐，禁用模块不再被镜像进 tmpfs。
- **R1 作用域镜像清旧**：`sync_scopes()` 写入前先删 `scopes/*.list` 旧副本（`/debug_ramdisk/zloader-lsposed/scopes` 镜像同步清理），`--mirror-only` 刷新不会残留已删模块的 `.list`；补 stale.list 清理单测。
- **R1 致谢段收口**：README 中英文致谢只保留 `Mufanc/z-loader` 一句，打包门禁追加致谢段截取断言（含 `Mufanc/z-loader`，不含 `aya` / `KernelSU` / `SukiSU` / `APatch` / `Magisk`）。
- **私有装载器去掉多余 maps 重扫**：`remote_elf_load()` 末尾的 `update_maps()` 已删除。bridge 本来只在私有装载器的匿名映射里，`wrapper.maps` 的消费者只有 `unmap_uprobes()`（找 `[uprobes]` 区间）与 dead-code 调试入口，都不依赖它出现在 maps 中；一次注入少一次全量 `/proc/<pid>/maps` 文本解析与模块表重建。
- **maps 快照改轻量解析**：新增 `FastMap` + `parse_maps_text()` + `build_modules()`，只保留区间与路径原文，不再为每条匿名映射构造 `PathBuf`；按文件名去重取首段基址的语义与原 procfs 实现逐条等价（单测覆盖含空格路径、匿名段、`[stack]` 与 `memfd:`）。
- **导出符号表预建**：`RemoteImage` 在解析期生成 `exported_syms`（仅 `shndx != 0`、非空名、非 VERSYM_HIDDEN），每次注入只做 `bias + value`，不再遍历整张 dynsym 逐条判 hidden。
- **静态重定位校验前移**：PT_LOAD 归属与 PF_X 文本重定位拒绝从每次注入的重定位循环移到 `RemoteImage::parse()`，只随载荷变化算一次；热路径只留本地缓冲边界检查，语义与报错文案保持不变。
- **导入计划缓存**：新增 `IMPORT_PLAN`，键为 (桥接库路径, 位宽, 载荷缓冲首地址)，载荷文件变化导致 `Arc` 重建时自动失效；命中时按“库基址 + 记录偏移”直接解析，未命中才走符号表/dlsym，成功后回填。
- **符号表 TTL**：`symbols::resolve()` 增加 30 秒核验窗口（仅 `/apex/`、`/system/lib*`、`/vendor/lib*` 这类不可变系统库），窗口内不再 `fs::metadata` + 比对 len/mtime；其余路径每次仍按 len+mtime 复核，替换文件照样能命中。
- **微秒分段打点**：`private ELF load ok` 日志追加 `probe/reloc/map/init/total` 五段微秒值，便于真机定位剩余热点（不改变原有 `elapsed=` 字段）。
- **`zloader --stage` 统一暂存**：新增 `stage.rs`，一个单线程进程完成目录骨架、主框架与 32 位载荷、第三方 Zygisk 模块、首装白名单播种、白名单同步、ZN 清单（复用 `zn_manifest::stage_entries`，布局与运行期一致）、模块目录镜像（16 MB/文件、64 MB 总量）、作用域镜像、`lsposed_uids.list` 原子发布与 `anon_thirdparty.flag`；成功只向 stdout 打一行 `STAGE_OK v1 ...`。
- **SELinux 打标进程内完成**：`chcon -R` 改为 `lsetxattr("security.selinux", ...)`，`ENOTSUP/EOPNOTSUPP/EPERM` 静默降级，不再为每个文件 fork 一次 `/system/bin/chcon`。
- **`post-fs-data.sh` 接入与回退**：新增 stage 调用与 `STAGE_OK` 解析，`--stage` 成功路径跳过旧的三段 `cp`/`find`/`chcon` 循环；失败或解析异常时 `STAGE_OK=0`，原 shell 路径整段照跑。首启用 `--stage` → 作用域同步 → `--stage --mirror-only` 保证 uid 表包含刚落盘的作用域。
- **内置契约 v2**：`docs/BUILTIN_CONTRACT.md` 升 v2，新增第 5 节，写明 `--stage` 调用形式、`STAGE_OK` 输出契约、退出码、幂等与只读约束。
- **README 门禁与清理**：打包脚本新增 README 双语违禁词门禁（开发回执/工单/返工/红队/development receipt/work order/red-team 等），并要求保留 `Mufanc/z-loader` 出处；README 删去内部研发话术，版本串同步 v0.5.7。
- **版本与门禁**：`module.prop` / `update.json` / `RUNTIME_VERSION` / WebUI / 打包脚本统一 `v0.5.7` / `507`；新增热路径四项与 stage 两条静态门禁；保持 5 张 BPF Map、0 条静态 sepolicy、BTI 与 A64 16 KB 对齐红线。

## v0.5.6 R2 诊断导出提速与异常自动诊断 (versionCode=506)

- **实机根因**：RMX5060 上诊断包本身生成正常（`67,372 B`），但整脚本耗时 `27.186s`（`user 12.531s / sys 13.612s`），超过 WebUI `sh()` 的 10 秒超时，前端误报导出失败。
- **三处热点改常量读取**：进程识别由全 `/proc/[0-9]*` 串行 `readlink` 改为 `pidof zloader` 取 1–2 个候选再校验（`ps -A` 仅作兜底），`/proc/kallsyms` 由整表正则扫描改为 `grep -m2 -F 'sys_setresgid'`，`standalone_manager` 改读 `/data/system/packages.list`、`pm list packages` 仅作兜底；`ROOT_MGR` 补 `/data/adb/ksu/bin/ksud` 分支并回填 `ksud -V` 版本串。`zloader.pid` 只有在 `pidof` 结果中出现时才作为主 PID，避免旧 pid 被复用后误报。
- **超时兜底**：`sh(cmd, timeoutMs)` 新增可选第二参（默认 `10000`，其余调用不受影响），`exportDiag()` 改为 `30000`。
- **关于作者群入口**：设置页「关于作者」新增 `btn-qq-group`「QQ 交流群 · 1136233660」，点击复制群号并 toast 提示，四语言词条同步。
- **异常自动诊断**：`renderHome()` 末尾检测 `!disabled && (circuit || bootTrip || watchdog || !running)`，用 `STATE._autoDiagDone` 保证每次打开 WebUI 最多自动触发一次；`exportDiag({autoFault:true})` 弹出故障横幅 + 群反馈指引 + 群号优先按钮组，手动导出保持清爽形态（路径、大小、脱敏声明、摘要、复制摘要、GitHub）。全程零后台联网。
- **门禁**：新增诊断脚本热点常量读取、WebUI 超时/群入口/自动诊断两条静态门禁；包内 24/24 SHA-256 重算通过。

## v0.5.6 R1 全面离线诊断包与群反馈引导 (versionCode=506)

- **守护挂掉也能出包**：`export_diag.sh` 改为纯只读采集，全部信息来自系统节点与状态文件；`zloader` 未启动、崩溃或熔断时仍可一键导出，不依赖任何守护侧接口。
- **机型自动命名**：按 `ro.product.marketname` → `ro.vendor.oplus.market.name` → `ro.product.odm.marketname` → `ro.product.model` 顺序取机型名，清洗路径非法字符与空白后截断 48 字节，落盘为 `<机型>诊断包-<时间戳>.txt`；Download 不可写时自动回落状态目录。过期清理按 `diag_keep` 保留最新 N 份，兼容新旧两套命名，统一用 `unlink`，不出现 `rm -f` / `awk` / `zip`。
- **采集面补全**：新增 `kernel_ebpf_env`（BTF 大小、bpf/tracefs/debugfs 挂载、`unprivileged_bpf_disabled`、`bpf_jit_enable`、`setresgid` kallsyms、`/proc/config.gz` 关键 CONFIG）、`root_manager`（ksud/apd/magisk 版本、ksu/ap/magisk 目录、metamodule）、`module_inventory`（模块 id/name/ver/disabled/zygisk 元信息）、`zloader_files`（四大载荷权限与大小、三个内置目录、静态 sepolicy 有效规则数）；补齐 `watchdog_fired`、`quarantine.state`、`ss_last_modules.list`、`umount.mode`、`umount.list`、`umount_exclude.list`、`force_uprobe.flag`；进程段同时用 pid 文件与 `/proc/*/exe` 双路识别，输出 State/VmRSS/Threads/上下文切换/FD_COUNT；日志段 `inject.log` 300 行 + 关键命中 50 行、`zloader-vector.log` 200 行、`zloader.out` 200 行、`seed.log` 120 行、过滤后 dmesg 60 行。
- **stdout 协议**：脚本尾部输出 6 行 `DIAG_SUM|` 精简摘要与 `DIAG_OK|<path>|<size>|<model>`，供 WebUI 直接渲染；脱敏红线不变，只读工程信息，不采集设备唯一标识、网络身份与账号。
- **WebUI 反馈弹窗**：`exportDiag()` 不再依赖 `STATE.home` 与守护存活，解析 `DIAG_SUM` 后弹出状态区（完整路径、大小、脱敏声明）、高亮反馈卡（QQ 群 `1136233660` + 文件名 + 「文件 → Download」路径）、核心摘要预览与三枚按钮（复制摘要、复制群号、GitHub Issues）；剪贴板走 `navigator.clipboard` + `textarea/execCommand` 双兜底；新增体检面板 `btn-health-export-diag` 第三入口；四语言词条同步；容器 `padding-bottom:84px` 避开手势条；全程零 `fetch` / `XMLHttpRequest` 后台上传。
- **门禁**：新增诊断包机型命名、全面采集字段、`unlink` 清理、WebUI 群反馈与零联网两条静态门禁；包内 24/24 SHA-256 重算通过。

## v0.5.6 内置加载契约、Native Exec v2 与运行策略预设 (versionCode=506)

- **内置加载来源识别**：新增 `detect_runtime_origin_from()`，支持 `ZLOADER_ORIGIN=builtin` 与 `/debug_ramdisk/zloader-builtin/`、`/system/etc/zloader-builtin/`、`/vendor/etc/zloader-builtin/` 三大前缀；`runtime_state` 在 `quarantined_count` 后、`updated_at` 前追加 `origin` 与 `native_skip`，原有字段名与顺序不变；WebUI 体检面板展示运行来源与跳过计数。
- **早启动接管**：`post-fs-data.sh` 在拉起模块守护前只读检查 `runtime_state`；若已有 `origin=builtin` 的守护存活，则保留该实例、不 `kill -9`、不重复 `setsid`，仅继续作用域同步与配置镜像，随后正常写入 `boot_stage_ok`。普通模块模式路径不变。
- **Native Exec v2**：新增 `maps_has_dynamic_libc()` / `native_proc_has_dynamic_libc()`，在 `Tracee::new` 与 attach 前只读检查目标是否映射可读的动态 `libc.so` / `libc.so.6`；静态链接或尚未映射 libc 的进程直接零 ptrace 跳过并累计 `native_skip`。`handle_native_exec` 首行挂 `ResumeGuard`，删除 attach 失败与结果失败处重复的手工 `SIGCONT`，由 Drop 统一兜底。
- **WebUI 运行策略预设**：设置页新增独立 `policy-preset-grid` 三套策略——极简隐身（私有加载器 + global 卸载 + 关闭外部同步）、均衡日常（私有加载器 + custom 卸载 + 开启外部同步）、兼容排障（系统 Linker + off 卸载 + 开启外部同步）；单条 mksh 命令以 `unlink` 移除 flag、`printf` + `mv` 原子写 `umount.mode`，不出现 `rm -f` 与 `awk`；`renderHome` 按三项组合高亮，四语言词条与 `v0.5.6` 版本串同步。
- **红队修正**：工单写的 `auto_expand_external.flag` 在当前代码树中不存在，真实后端开关是 `expand_external_scope.flag`（`common/scope.rs`、`monitor.rs`、`export_diag.sh`、WebUI 设置页均只读该文件）。策略预设按真实开关落盘，避免“界面显示已关闭但同步仍开启”的假生效。
- **版本与门禁**：`module.prop` / `update.json` / `README` 双语 / `companion` 启动标头 / 打包脚本统一 `v0.5.6` / `506`；新增内置来源、Native 预检、策略预设与真实 flag 的静态门禁；保持 5 张 BPF Map、0 条静态 sepolicy、BTI 与 A64 16 KB 对齐红线。

## v0.5.5 稳定性收口与体检遥测 (versionCode=505)

- **Android 16/17 Linker 适配**：`versioned_dlsym` 支持 `sym@@VER` / `sym@VER` 单双 `@` 拆分，`dlvsym` 使用基础符号名与内联版本；RELR 重定位表在应用前校验 `ent` 与 `table_sz` 对齐，异常布局直接拒绝，避免新 linker 下越界解析。
- **崩溃与启动超时双感知**：保留崩溃计数隔离，新增同一 UID 30 秒内重复启动且未收到 `prss ok` 的启动 ANR 计数，三振后隔离非核心模块；system_server 单独记录上一轮实际模块清单，为开机自愈提供依据。
- **开机自愈 v2**：只认 `watchdog_fired` / `boot_guard.tripped` 作为失败证据，显式忽略每次冷启都会被 post-fs-data 写成 1 的 `boot_guard.cnt`，避免正常开机误隔离；只隔离上一轮 system_server 加载过的非核心第三方模块，核心框架与非法模块 ID 始终跳过。`quarantine.state` 原子落盘并在守护启动时恢复，SIGUSR1 软刷同时清空隔离与待确认启动。
- **冷启注入遥测**：最近 20 次注入耗时写入无锁环形缓冲，`runtime_state` 追加 `inject_samples` / `inject_p50_us` / `inject_p95_us`，保留原 `inject_avg_us`；概览与体检面板展示 p50/p95、ZLoader 常驻内存、线程数与 FD 数。
- **WebUI 一键环境体检**：新增六张状态卡（eBPF/BTF、16 KB 页与二进制、零规则 SELinux、常驻功耗、冷启遥测、模块隔离清单），支持一键重置隔离；版本串同步 `v0.5.5`。
- **版本与门禁**：`module.prop` / `update.json` / `README` 双语 / 打包脚本统一 `v0.5.5` / `505`；新增 v0.5.5 静态门禁，保持 5 张 BPF Map、0 条静态 sepolicy、BTI 与 A64 16 KB 对齐红线。

## v0.5.4 深度无痕与全局卸载例外 (versionCode=504)

- **全局卸载例外清单**：新增 `umount_exclude.list`，Global 模式下 `BIT_UMOUNT` 改为反义例外位；eBPF 复用 `VAL_UMOUNT_ALL` + 同一 `ZYGOTE_PID` Map，零新增 Map / 线程 / 位标志。Custom 仍为纳入语义，Global 为排除语义，热重载、播种、scope.sock、runtime_state 四处同源刷新。
- **WebUI 双清单**：Global 页改为可勾选例外并写入 `umount_exclude.list`，切模式后重新载入对应清单；概览与卸载页新增 `umount_exclude_scope`，四语言文案同步。
- **ELF 头魔数擦除**：私有 ELF 重定位与 IFUNC 完成后，仅对 `vaddr=0`、非 PF_X、可容纳 ELF 头的首段清零完整 ELF 头（`0..ehdr_size`，ELF64 64 字节 / ELF32 52 字节）；擦除前校验不与 `.dynsym/.dynstr/.dynamic/reloc/.eh_frame_hdr/.ARM.exidx` 重叠，失败即跳过，保留全部动态链接元数据。
- **ptrace 窗口压缩（R1 紧急止血）**：撤除 `PTRACE_DETACH(SIGSTOP)` 前置逻辑，避免内核暂存 SIGSTOP 与随后 `SIGCONT` 竞态导致目标永久 `TASK_STOPPED`；注入成功后直接在 `TASK_TRACED` 暂停态完成 umount，再由 `Tracee::drop()` 的 `detach(None)` 统一放行。正常路径仍不回读 `/proc/<pid>/status`，`inject_avg_us` 遥测保留；`detach_once` 增加停止信号运行时禁令与防复发单测。
- **升级与门禁**：`customize.sh` 覆盖保留 `umount_exclude.list`；宿主测试新增 ELF 头擦除、Global 反义判定、双清单摘要字段覆盖；版本统一 `v0.5.4` / `504`。

## v0.5.3 R2 误熔断修复与 16 KB 兼容收口 (versionCode=503)

- **ColorOS 16 误熔断 P0**：eBPF `task_rename` / `sched_process_exit` 强制 `tid == tgid == event.pid`，只允许线程组主进程写/删 `ZYGOTE_PID`；用户态新增 `/proc/<pid>/status` 的 `PPid==1 && Uid==0 && Tgid==pid` 主 Zygote 白名单，未核验的启动立即摘表，未在白名单内的退出事件绝不累计 `crash_count`。
- **16 KB Page Size 全链路**：AArch64 链接显式 `-Wl,-z,max-page-size=16384`；打包脚本逐条检查模块包内 AArch64 ELF 的 `PT_LOAD p_align >= 0x4000`；`abi.rs` 页边界测试改用运行时 `page_size()`，ELF 加载补齐 `ps=16384` 的 `select_loads` / `relro_bounds` / `exec_cache_ranges` 与 4 KB 旧库 `MisalignedSegment` 降级测试；`runtime_state` 透出缓存的 `page_size`。
- **并发与 FD 竞态清零**：助手请求/回包统一 `MSG_NOSIGNAL`，父端 `SO_SNDTIMEO=500ms`；`shutdown_worker` / `fallback_to_fork` 先 take 并释放 `UMOUNT_WORKER_SLOT`，锁外回收子进程；热重载切 Off 改走 `spawn_blocking`；`child_sock` 仅在目标子进程 `pre_exec` 内清 `FD_CLOEXEC`；删除 `loader.rs` 过时 dead_code 辅助函数。
- **交付**：标准 `v0.5.3` / `503`，模块包 26 文件、24/24 内置 SHA-256，BTI 5/5 `MISSING=0`，`sepolicy.rule` 0 条有效规则，全量 LF / `update-binary` 0755 / WebUI `node --check` 通过。

## v0.5.3 常驻极简卸载助手与守护进程瘦身 (versionCode=503)

- **零 fork 常驻卸载助手**：单二进制 `--umount-worker`，懒启动、单线程同步循环；父进程用 `socketpair(SOCK_SEQPACKET)` + `SCM_RIGHTS` 传 pidfd，助手只做 `setns → 读 mountinfo → 护栏筛选 → umount2(MNT_DETACH) → 无条件归位`。断连/超时/损坏自动 SIGKILL+waitpid 并回退既有 fork 路径；Off 模式关闭父端 socket，助手 EOF 零残留退出。
- **Tokio 运行时瘦身**：8 核设备默认 worker 线程 8 → 2，阻塞线程上限 8、15 秒回收、线程栈 2MB → 512KB；既有注入/卸载并发预算不变。
- **热重载摘要防抖**：`last_sig` 从 9 元组全文改为 FNV-1a 64-bit 摘要，allow/packages/deny/umount 原文不再常驻。
- **轻量遥测**：`runtime_state` 新增 `umount_worker=persistent|fork|idle` 与 `umount_avg_us`，零磁盘新文件；WebUI 卸载页副文案展示平均耗时。
- **工程收口**：`module.prop` / `update.json` / WebUI / 打包脚本 / 体检文本统一 `v0.5.3`、`503`；模块包继续 26 文件、24/24 内置 SHA-256，BTI 5/5 `MISSING=0`，`sepolicy.rule` 0 条有效静态规则。

## v0.5.2 正式版收口 (versionCode=502)

- **无痕卸载**：`umount_process_mounts` 改为 `pidfd_open + setns(pidfd, CLONE_NEWNS)` 的短命辅助子进程模型；父进程不再读取目标 `/proc/{pid}/ns/mnt`、`mountinfo`、`status`，改由子进程读取自己的 `/proc/self/mountinfo`，从源头避免提前实例化目标 procfs inode。
- **命名空间护栏**：新增 `extract_root_mount_id` / `mount_namespace_is_private` 的 mount_id 判定，对比目标与 init（及缓存的 zygote）的 `/` 与 `/data` mount_id；任一相同或无法解析即拒绝卸载。
- **三态无痕卸载**：新增 `off / custom / global` 三态，默认 `off` 严格 fail-closed；`umount.mode` 原子写、inotify/SIGUSR1 双路径热同步；全局态由 `ALLOW_ALL_KEY` 的 `VAL_UMOUNT_ALL=0x80` 正交驱动，不新增 Map，仍为 5 张 eBPF Map。
- **概览与卸载页统计统一**：`runtime_state` 统一输出 `umount_mode / umount_scope / umount_checked / umount_ok`；概览卡片与全屏卸载页共用同一格式化口径，四语言文案同步“检查 X 次 · 卸载挂载 Y 个”。
- **六项功耗与延迟收口**：`pidfd_open + poll` 回收子进程、mount 基准只缓存两个整数、独立 `MAX_INFLIGHT_UMOUNT=6` 信号量、`setresgid` 停点 100/500/1000/2000µs 自适应退避、inotify 过滤自身运行态输出、SIGUSR1 热重载即时刷新运行态。
- **升级与交付门禁**：`customize.sh` 覆盖保留 `umount.mode`；模块包保持 26 文件、22 条载荷 + 2 条 META-INF 校验（24/24），`update-binary` 0755，BTI 5/5 `MISSING=0`，版本号统一回退为 `v0.5.2` / `502`。

# Changelog

## v0.5.2 (versionCode=502)

- **赛道 A · 精准卸载扩展**：`umount.rs` 管理器源大小写不敏感覆盖 `ksu/sukisu/kernelsu/ksud/apatch/apd/magisk/magic_mount/meta-overlayfs/hymofs/hybrid/zygisk/zygisknext`；overlay 选项补 `workdir=`，路径补 `/data/adb/modules_update`、`/data/adb/meta`、`/data/adb/zloader` 与 `/adb/modules_update`、`/adb/meta`；新增 500 组确定性属性测试，黑名单/裸分区仍 0 误杀。
- **赛道 A · 注入痕迹审计**：`maps_path_leaks` 统一扫描 `liblsposed_loader` 与 Vector 载荷残留路径；`FdLeakProbe` 先于 `CompanionFdCloseGuard` 析构，空参数/空模块/非法 FD/panic 全路径 FD 净增为 0；`post_inject` 在 `Tracee` 释放并发 `SIGCONT` 前完成 umount。
- **赛道 A · 动态 SELinux**：`find_execmem_module` 只在模块启用、作用域允许 `system_server` 且未自带 `execmem` 规则时命中；无必要时统一输出 `sepolicy=skipped_not_needed`，脚本回归 31 项全通过。
- **赛道 B · ModuleQuarantine**：新增内存态 `(module_id, uid)` 隔离器，3 次连续失败熔断，核心框架严格分账；`runtime_state` 增加 `quarantined_count`，`SIGUSR1` 热重载清零；不新增线程、磁盘轮询或 BPF Map。
- **赛道 B · 兼容与并发**：32/64 缺失 ABI 只记 debug 并安静跳过；companion `PEEK=500ms` / `REQ=1500ms` 有界超时；冷启动注入增加 `MAX_INFLIGHT_INJECT=4` 有界信号量与同一 PID 严格去重，空闲零轮询。
- **工程收口**：`module.prop` / `update.json` / WebUI / 打包脚本 / companion / 体检文本统一 `v0.5.2`、`502`；`docs/INVARIANTS.md` 扩至 12 条，新增 `ModuleQuarantine` 不连坐与 `verify.meta.sha256` 全量覆盖约束；模块包保持 26 文件全量自校验。


## v0.5.1 (versionCode=501)

- **WebUI 全屏二级页**：取消半屏 sheet，统一 `←` 返回、标题与右侧“保存并热生效”；`history.pushState/popstate` 接管 Android 返回，四模式压缩为单行分段条，搜索/筛选/`+` 合并单行，列表占满剩余高度。
- **应用图标三层管线**：优先 `ksu.getPackagesIcon` 批量 Base64 与 `getPackagesInfo` 自带 icon 字段，其次 `$packageManager.getApplicationIcon`，最后 1500ms 超时的 `ksu://icon/<pkg>`；彩色首字徽章默认可见，`system_server (uid:1000)` 使用专属齿轮 SVG；`IntersectionObserver` 懒加载，禁止裂图与空白。
- **真实 UID 全链路**：优先 `ksu.getPackagesInfo` 的 `uid`；缺失时仅用一次 `pm list packages -U` 或只读 `/data/system/packages.list` 建立映射，禁止逐包循环；应用行显示 `UID 10352`，支持中文名/包名/纯数字 UID/`uid:xxxx` 搜索，`sharedUserId` 显示“同 UID”。
- **Night Emerald 与四套预设**：深墨绿 `#0a0f0d` 底、`#161c19` 卡片、22px 圆角、深翠绿 Hero 渐变与 `#22C55E` 水印；四套 Night Emerald / MIUIX Glass / Material You / Compact Pro 均按深/浅双态补齐 17 项变量；night 浅色为 `#f3f6fa` / 纯白卡片 / `#111827` 深色文字，glass/monet/compact 使用各自浅色变体，无深底串色；动效档位（灵动弹簧/简洁过渡/减弱动效）与列表紧凑度（舒适/紧凑）持久化并尊重 `prefers-reduced-motion`。
- **v0.5.1 修订版 真机修复**：移除作用域页重复的已选芯片条；原生复选框改为自定义圆角勾选；修复深色 `compact` 黑底黑字与浅色深底串色；图标内联 `onload/onerror` 回调显式导出到 `window`，真图加载后正确隐藏首字；源码包 `update-binary` 保持 `0755`；`pack_zl_v020.py` 修正 `stderr` 变量，脚本回归 30-D 兼容无 `zip` 的最小宿主。
- **`umount.list` 可视化热生效**：新增全屏白名单页，只展示 UID 10000–89999 普通 App，禁止 `*` 与系统 UID；保存后原子写 `$VARDIR/umount.list`（纯 LF、0644），触发 `on_scope_change.sh --soft` / `SIGUSR1`，Toast 显示“已即时热生效 · N 项 · xxms”，首页 `umount_scope` 即时更新；单模块作用域同样返回耗时回执。
- **防篡改补全**：新增 `verify.meta.sha256`（2 条 `META-INF` 条目，纯 LF/0644），模块包 25 → 26；`customize.sh` 在 22 项载荷校验后流式校验 `$ZIPFILE` 内 `META-INF/*`，缺失或单字节篡改立即 abort，最终输出 `Integrity check passed (N files verified)`；脚本回归 ≥30 项。

## v0.5.0 (versionCode=500)

- **终极收口里程碑**：汇总自 v0.4.6 以来的四级精准触发引擎、v0.4.7 安全版白名单精准 Umount、v0.4.8 Shell `common_lib.sh` 大瘦身与确定性属性测试、v0.4.9 六项热路径缓存与 WebUI/双语 README，完成 v0.5.0 最后四项用户态收口。
- **1.34 MB 载荷零盘缓存**：新增 `PAYLOAD_BLOB_CACHE` / `CachedPayload` / `load_payload_bytes_cached()`，以 `(mtime_ns, len)` 指纹缓存 `Arc<Vec<u8>>`；`remote_elf_load` 与 memfd 注入路径共用同一份载荷，命中时零重读、零大块拷贝，ELF 解析结果按 Arc 指针复用。
- **TraceProbe 死链路清理**：删除 `EbpfEvent::TraceProbe`、`handle_sys_exit_setresuid_probe`、`probe_trace_snapshot`、monitor 的 `probe_tp.flag` 加载段与事件分支；不恢复 `raw_syscalls/sys_exit`，eBPF 仍为 4 张显式 `#[map]` + aya-log 共 5 张。
- **严格 W^X**：`conceal.rs::perms_to_prot()` 对异常 `rwxp` 保守剥离 `PROT_WRITE`，任何输入都不会同时返回写与执行权限；新增 6^4 全排列测试。
- **FD 零泄漏加固**：`after_specialize` 以 `CompanionFdCloseGuard` 覆盖空参数、空模块、非法 FD、重复调用与 panic 展开等全部早退路径，`companion_fd` 必须归零。
- **形式化不变量**：新增 `docs/INVARIANTS.md`，固化六键空间不相交、5 Map 上限、SIGCONT 必达、W^X、ELF 缓存页对齐、Umount 四护栏、熔断窗口、作用域双轨、缓存指纹单调性与升级零破坏 10 条不变量，并映射到测试/门禁。
- **验证与版本**：新增载荷缓存 3 项单测、W^X 全排列、`after_specialize` 3 项 FD 回归与微基准；全量 Rust 单测 302 passed / 0 failed，脚本回归 29/29，打包门禁 483 OK / 0 FAILED；A64/ARM32 双架构重编，5 份 ARM64 产物 BTI `MISSING=0`。版本推进到 `v0.5.0` / `500`。

## v0.4.9 (versionCode=410)

- App 冷启动 `SIGSTOP` 热路径 6 项提速：`PACKAGES_CACHE` 用 `(mtime_ns,len)` + app_id 索引替代每次全量读 200KB+ `packages.list`；`handle_proc_tp` 从一份 `/proc/<pid>/status` 同时提取 `Name`/`PPid`；`SYSTEM_SERVER_PID` 缓存避免 uid=1000 伴随服务全 `/proc` 扫描；`MODULE_SCOPES_CACHE` 缓存已解析模块作用域并逐文件 stat 失效；`is_umount_uid()` 去整表 `HashSet` clone；`tlog()` 复用持久 O_APPEND FD 并每 64 次/失败时核对 inode。
- 去冗余：删除 `proc_ppid()`；`NativeExec` 只克隆命中条目，ZN 暂存发布改用只读借用；`service.sh` 统一 source `bin/common_lib.sh`，删除重复的 `set_desc` / `alive_pid` / `root_pid_from`。
- WebUI 概览新增精准卸载卡片：读取 `umount_scope` / `umount_ok`，默认关闭与白名单计数文案随状态切换；双语 README 同步 v0.4.x → v0.5.0 四级引擎、白名单 umount、临时 Root、inotify 与 `common_lib.sh` 演进。
- 新增 8 项宿主机单测（含 256 组模块作用域缓存与旧纯函数等价属性测试、packages 多用户兜底、日志 rename 轮转自动重开）；版本推进到 `v0.4.9` / `410`。

## v0.4.8 (versionCode=409)

- 修复两处 `empty_dispatch` 漏卸：uprobe 与 tracepoint 在判定“无模块可注入”时，若目标 UID 同时命中 `umount.list`，先执行白名单 umount 再 `SIGCONT`；`system_server` / 系统 UID 永不卸载。
- `RequireUmount` 从主事件循环改为 `task::spawn` 异步派发，内部 `spawn_blocking` 执行 500ms 上限卸载；结束前无条件 `SIGCONT`，成功卸载立即刷新一次 `runtime_state`，不再等 5 秒节流。
- 新增 `bin/common_lib.sh` 统一四脚本公共逻辑（启动方案、进程判活、五框架探测、sepolicy、late-load 冲突、UID 发布、ZN/第三方镜像）；四脚本统一 `source`，五份 Shell 总行数降至 1355（≤1650），兼容 mksh/toybox。
- 新增 7 组确定性 SplitMix64 属性测试：键空间/位标志、mountinfo 双层黑名单、空派发判定、ELF `exec_cache_ranges`、熔断软重启窗口、`block_android_package`、`scope_plan` deny/extras、`umount.list` 解析。
- 脚本回归从 25 扩到 27：新增“四脚本统一 source common_lib”和“五脚本总行数 ≤1650”；版本推进到 `v0.4.8` / `409`，打包清单 22 项（新增 `bin/common_lib.sh`）。

## v0.4.7 (versionCode=408)

- 新增安全版白名单精准 Mount Namespace Umount：复用 v0.4.6 的四级精准 `setresgid` 钩子，普通 App 经 `umount.list` 显式 opt-in 后，在独立 mount namespace 中执行模块挂载卸载；默认全关，清单不存在或有效条目为 0 时行为与 v0.4.6 完全等价。
- 新增 `BIT_UMOUNT=0x40` 与 `is_umount_eligible_uid()`：只接受 app id 10,000–89,999 的普通 App；同一 UID 的 `BIT_INJECT` / `BIT_UMOUNT` 正交并存，热更新差分移除互不影响。
- `umount.rs` 四道护栏：UID 资格、目标/init/父进程 namespace 三路比对、mountinfo 双层黑白名单过滤与路径深度排序、`fork + setns + umount2(MNT_DETACH)` 子进程执行；父进程 500ms 超时 SIGKILL 回收，任何路径最终 SIGCONT。
- 未新增第二张全局 `raw_syscalls/sys_exit` 监听，umount 完全复用既有四级 `setresgid` 钩子；零新增 BPF Map，继续维持 5 张 Map；`RequireUmount` 事件升级为 `(pid, uid)`；`runtime_state` 追加 `umount_scope=` / `umount_ok=`。
- `customize.sh` 覆盖安装保留 `umount.list`，脚本回归同步；版本推进到 `v0.4.7` / `408`。
- 验证：Rust 单测 278 passed / 0 failed（umount 模块 13 项 + UID 资格 1 项 + 位合并 1 项，共新增 15 项），脚本回归 25/25，打包门禁 464 OK / 0 FAILED，五份 ARM64 ELF BTI `MISSING=0`。

## v0.4.6 (versionCode=407)

- eBPF 新增精准 `setresgid` 返回钩子：`fexit` 挂钩 `__sys_setresgid`（同时覆盖 64 位与 32 位 compat），`kretprobe` 作为次选，均复用共享的 `handle_setresgid_hit` 白名单/停驻/派发逻辑；tracepoint 与 uprobe 保留为三级/四级回退。
- 用户态新增四级调度：`fexit → kretprobe → tracepoint → uprobe`，kretprobe 目标按 kallsyms 优先级选择 `__sys_setresgid` → `__arm64_sys_setresgid`（32 位追加 compat）→ `__x64_sys_setresgid`；新增 `use_tracepoint.flag` 手动跳过前两级。
- `trigger_mode` 与 `runtime_state` 如实写入 `fexit` / `kretprobe` / `tracepoint` / `uprobe`；`service.sh` 与 WebUI 概览同步识别两档新标签；SIGTERM 主动释放 fexit/kretprobe 链接。
- 版本推进到 `v0.4.6` / `407`，`update.json`、`module.prop`、WebUI、Rust 状态与打包脚本同步；新增 kretprobe 目标选择与两档 runtime_state 单测。
- 验证：Rust 单测 263 passed / 0 failed，脚本回归 25/25，打包门禁 464 OK / 0 FAILED，五份 ARM64 ELF BTI `MISSING=0`。

## v0.4.5 修订版 (versionCode=406)

- `customize.sh` 刷入收尾自动识别无 root `bin/zloader` 活体：开机完成、无 `boot_stage_ok`、未设置 `ZLOADER_NO_AUTOSTART=1` 时，后台一次性协程热部署 `soft_reboot_prep.sh`（不传 `--reboot`），刷机输出明确提示可直接软重启。
- `action.sh` 无参点击自动拉起：未运行时调用 `soft_reboot_prep.sh` 并输出中英文提示；已有 root 守护时维持原状态打印与熔断清理，不重复拉起。
- `reload_zloader.sh` 的 `ensure_staging()` 改为幂等补齐：支持 `ZLOADER_VARDIR` / `ZLOADER_MODULES_DIR`、按脚本位置反推模块根；补第三方 Zygisk `.so`（含 32 位镜像）、`zn_modules`、`lsposed_uids.list`，并在非 Vector + HMA-OSS 时动态补 `system_server execmem`。
- `soft_reboot_prep.sh` 读取 `ZLOADER_VARDIR`，与安装 / Action 透传链路一致。
- 版本推进到 `v0.4.5 修订版` / `406`，`update.json`、WebUI、Rust 状态与打包脚本同步；新增 3 项宿主机回归（总计 25 项）。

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
