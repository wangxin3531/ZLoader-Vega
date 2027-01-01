# ZLoader-Vega × AppVis Checker 6.8 检测面覆盖说明（v0.6.5-139 基线）

> 适用对象：`com.probe.appvis` AppVis Checker 6.8（仅只读）。
> 版本口径：`v0.6.5-139-<sha5>-release`，`versionCode=605`；不改版本号，不重打包旧 `v0.6.5-139-f2a61-release`。
> 职责边界：本文件只覆盖 ZLoader-Vega 侧检测面；文件/系统调用可达性（A6）、原始 `syscall`（A7）、Java `PackageManager` 可见性（B1）与跨层一致性（B2）由 HMA-WEB 归口，不在本轮重复验收。

## 1. 检测面与实现对应

| 检测面 | 目标要求 | ZLoader-Vega 实现 / 审计结论 | 代码位置 |
|---|---|---|---|
| `/proc/self/status` | 不出现 ZLoader / LSPosed 线程名、状态字段残留 | 目标进程不创建新线程、不调用 `prctl(PR_SET_NAME)`/`pthread_setname_np`；不修改 `TracerPid` 等字段；唯一读取仅为既有 `Groups:` 解析（只读，不写入） | `api/bridge/src/lib.rs::parse_groups_line`、`current_process_groups` |
| `/proc/self/maps` | 不出现 ZLoader / LSPosed / 载荷 memfd / 非原厂库路径 | 私有 ELF 与远端注入优先匿名 RX（`mmap RW → mprotect RX`），正常路径不创建载荷 memfd；匿名段 best-effort 追加中性 VMA 名 `dalvik-jit-code-cache`；仅 `execmem` 被拒时回退既有密封 memfd 路径（保留功能兼容）；maps 泄漏审计新增空名 memfd、`liblsposed_loader.so`、`/liblsposed.so`、`/anon.so`、`zloader` 规则 | `crates/zld-zygisk-core/src/elf_loader/load.rs`、`crates/zld-zygisk-core/src/anon.rs`、`loader/userspace/src/loader/inject_elf.rs`、`loader/userspace/src/loader/boot_cfg.rs::maps_path_leaks` |
| `dl_iterate_phdr` | 系统遍历不返回私有载荷/私有模块名 | 私有 ELF 由内部私有负载器管理，不挂入系统 `solist`；bootstrap 私有模块名中性化为 `private.so`；系统 `dl_iterate_phdr` 仅见原厂库与允许的公开库 | `crates/zld-zygisk-core/src/elf_loader/registry.rs`、`elf_loader/load.rs` |
| `getauxval(AT_PHDR)` / `AT_BASE` | 不指向私有载荷映射 | 私有 ELF 不修改 auxv；新增单测逐项对比系统 `dl_iterate_phdr` 模块集合与 `getauxval`，确认私有模块不可见 | `crates/zld-zygisk-core/src/elf_loader/tests/part_b.rs::private_module_not_visible_in_system_dl_iterate_or_auxv` |
| 系统属性读取 | 不新增 ZLoader 相关系统属性或可读残留 | 目标侧 crates 零 `__system_property_set` / `__system_property_add` / `__system_property_update` 调用；既有 `__system_property_get` 仅按既有白名单读取 ROM 属性（只读）；xbuild 门禁静态扫描目标 crates 禁止属性写接口 | `zloader/xbuild/src/pack/checks.rs`（AppVis 6.8 门禁） |
| 时间面 | 不引入可测注入延迟/频率异常；不 hook `clock_gettime` | 目标侧不 hook/vDSO 拦截 `clock_gettime`；既有 `clock_gettime(CLOCK_MONOTONIC)` 仅用于 companion 重试 backoff（正常耗时调用，非偏移注入）；注入路径未新增 sleep/poll 延时 | `api/lsposed-loader/src/lib.rs::monotonic_ms` |
| 线程与日志通道 | 不新增线程；不写 `openlog` / `closelog` / `syslog`；不写可检测 logcat/文件 | `bridge` 移除 `android_logger::init_once`、`__android_log_write` 与带 `ZLoader-Bridge` 的 tag；`setcontext_hook::trace_api` 与 `trace_zygote` 仅写进程内 `trace_buf`；`zld-zygisk-core::abi::trace_api_prio` 仅写 `bridge::trace_buf`；移除 `ZLBAPI` / 伪装 `KernelSU` tag 与 `/data/system/zloader_api.log`、`/data/local/tmp/zloader_api.log`、`/data/adb/zloader-vector/api.log` 文件写入；root 注入器经 ptrace 读回后仅落根侧诊断日志 | `api/bridge/src/lib.rs`、`crates/zld-zygisk-core/src/abi.rs` |

## 2. 保留与不变量

- `module/zloader/sepolicy.rule` 严格保持唯一有效规则：`allow system_server system_server process execmem`。
- `versionCode=605`、`v0.6.5-139` 版本口径不变；不改 `LICENSE`、`THIRD_PARTY_NOTICES.md`、`umount.rs`、`scope_cache.rs`。
- 不引入外部依赖；不新增系统属性、不新增全局 seccomp/挂载副作用、不触碰第三方模块目录。
- `verify.sha256` 22 条常驻只读载荷（含 `# salt:` 共 23 行）、`verify.meta.sha256` 3 条；成品 29 条目结构保持不变。
- 已知残余边界：宿主内核 6.6 对 `PR_SET_VMA_ANON_NAME` 返回 `EINVAL`（Android 13+/16 上按 ROM 能力生效，best-effort，不作为硬断言）；若目标进程 SELinux 域拒绝 `execmem`，会回退到原密封 memfd 路径，maps 中会出现空名 `/memfd: (deleted)`，此时由 `boot_cfg` 审计与 root 诊断记录告警。

## 3. 本地验证记录（2027-01-01，云端 Linux 宿主）

- `cargo check --manifest-path zloader/Cargo.toml --workspace --offline -j1`：0 error / 0 warning。
- `PROPTEST_CASES=512 cargo test --manifest-path zloader/Cargo.toml --workspace --offline -j1 -- --test-threads=1`：601 passed / 0 failed / 0 ignored（8 个非空 test 段：bridge 7、common 110、companion 36、ebpf_common 6、loader 286、lsposed-loader 3、xbuild 3、zld-zygisk-core 150）。
- `bash tools/run_host_tests.sh "$PWD/zloader"`：106 passed / 0 failed（lsposed-loader 3 + common 103）。
- `bash tools/test_customize_preserve.sh "$PWD"`：`ALL PASS (44 cases)`。
- `find module/zloader -name '*.sh' -print0 | xargs -0 -n1 sh -n`：退出码 0。
- `python3 tools/check_invariants_refs.py`：`OK: 51 reference(s) verified`；`python3 -m unittest discover -s tools/tests -p 'test_check_invariants_refs.py'`：3 tests OK。
- `xbuild pack --variant release` / `xbuild audit`：见对应 Build Receipt（断言计数、成品 SHA-256 与解包反验结果）。

### 3.1 AppVis Checker 6.8 真机 10 次验收记录（待真机执行，当前未实测）

> 无真机连接与 AppVis APK 环境，下表为待填模板；不得在未执行时填写结果。

| # | 日期时间 | 环境 | 检测结论 | 异常应用数 | 原生单通道耗时 (ms) | 全量 25/29 规则耗时 (ms) | 备注 |
|---:|---|---|---|---:|---:|---:|---|
| 1 | 待填 | 待填（RMX5060 / Android 16 或 K60 Pro / Android 13） | 待测 | 待测 | 待测 | 待测 | 期望「环境状态正常」、0 条、52–106 / 7000–9800 |
| 2 | 待填 | 待填 | 待测 | 待测 | 待测 | 待测 | 同上 |
| 3 | 待填 | 待填 | 待测 | 待测 | 待测 | 待测 | 同上 |
| 4 | 待填 | 待填 | 待测 | 待测 | 待测 | 待测 | 同上 |
| 5 | 待填 | 待填 | 待测 | 待测 | 待测 | 待测 | 同上 |
| 6 | 待填 | 待填 | 待测 | 待测 | 待测 | 待测 | 同上 |
| 7 | 待填 | 待填 | 待测 | 待测 | 待测 | 待测 | 同上 |
| 8 | 待填 | 待填 | 待测 | 待测 | 待测 | 待测 | 同上 |
| 9 | 待填 | 待填 | 待测 | 待测 | 待测 | 待测 | 同上 |
| 10 | 待填 | 待填 | 待测 | 待测 | 待测 | 待测 | 同上 |

真机执行前置：刷入本 139 新包 → 冷重启 → 打开 AppVis Checker 6.8 → 点「开始检测」；记录每次结论、异常应用列表、耗时与截图/日志；确认与未注入基线同量级且无单次探针异常抖动。

### 3.2 回归结果（真机项待执行，本地项已跑）

| 项 | 本地验证 | 真机验证 |
|---|---|---|
| Honeypot Detector v2.6.1（含 `[B14]` 时序阶跃） | 未执行（宿主无 Android 运行环境） | 待执行：全绿 |
| Duck Detector | 未执行 | 待执行：0 危险 / 0 警告 |
| LSPosed + Scene 共存 | 未执行（注释/编译与私有 ELF 单测通过） | 待执行：模块正常加载、Scene 正常 |
| ZN 模块加载 | 未执行 | 待执行：正常加载 |
| Rust 全量单测 / 宿主测试 / 安装器测试 / xbuild audit | 已执行通过（见第 3 节与 Build Receipt） | — |

## 4. 风险与回滚步骤

### 风险

1. **匿名 RX 依赖目标域 `execmem`**：普通 appdomain 在 AOSP/LineageOS 策略中允许自 `process execmem`，`system_server` 依赖本轮保持的唯一 `sepolicy.rule` 白名单；若某些 ROM 收紧 appdomain 的 `execmem`，目标进程会回退到原 memfd 路径，不影响功能但 `/proc/self/maps` 会出现空名 `/memfd: (deleted)`，可能在对应 ROM 上被检测到。
2. **`PR_SET_VMA_ANON_NAME` 兼容性**：宿主内核实测返回 `EINVAL`；Android 侧是否生效取决于内核/ROM，代码为 best-effort，不依赖该命名完成加载。
3. **`trace_buf` 容量**：目标侧日志全部进入固定 8192 B 内存缓冲，调试期大量 `setcontext`/模块 trace 可能提前覆盖；root 侧已落盘的诊断日志仍保留早期注入段。
4. **系统 `dl_iterate_phdr` 兼容性**：私有模块由私有负载器管理，不加入系统链；若未来把私有模块注册到系统 `dl_iterate_phdr`，需重新通过 `private_module_not_visible_in_system_dl_iterate_or_auxv` 与 AppVis 检测。
5. **未真机验证**：本轮未跑 AppVis 6.8 10 次检测、Honeypot v2.6.1、Duck Detector、LSPosed + Scene 与 ZN 真机回归，不能宣称真机全绿。

### 回滚

1. **源码回滚（推荐）**：以已归档的 `ZLoader-Vega-source-v0.6.5-139-f2a61-release.zip` 为干净基线，反向应用本次 `ZLoader-Vega-v0.6.5-139-AppVis-6.8.patch` 即可回到 f2a61 源码；核心改动仅在 12 个源码文件（`api/bridge/src/lib.rs`、`crates/zld-zygisk-core/src/{abi.rs,anon.rs,lib.rs,elf_loader/{load.rs,mod.rs,registry.rs,tests/part_b.rs}}`、`loader/userspace/src/loader/{boot_cfg.rs,inject_elf.rs,tests.rs}`、`xbuild/src/pack/checks.rs`）。
2. **二进制回滚**：如需立即撤销运行时行为，重新刷入只读保留的 `ZLoader-Vega-v0.6.5-139-f2a61-release.zip`，冷重启；不要覆盖该旧归档。
3. **回滚后确认**：`sha256sum` 核对旧包为 `07e9d29b0b6dc5aac7a677df64da104b37fe8b4c06690cf2c48694120abcfd65`；确认 `scope_cache.rs`、`sepolicy.rule`、`LICENSE` 未变；真机重新跑 Honeypot v2.6.1 与 Duck Detector 作为基线对照。
