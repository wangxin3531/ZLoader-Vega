# ZLoader-Vega v0.6.5-139 源码验证说明

## 触发与安全边界

`.github/workflows/source-validation.yml` 是只验不发（validation-only）的 CI：

- 仅由 `pull_request` 与 `workflow_dispatch` 触发；
- `permissions: contents: read`，只读权限；
- 不上传模块成品、不创建 Release、不打 Tag、不执行发布类命令；
- 不修改仓库中的任何 `rust-toolchain.toml` 文件。

## 工具链版本读取

工作流运行前直接从仓库现有文件读取并打印版本：

- `zloader/rust-toolchain.toml`：`channel = "nightly-2024-09-01"`（Rust 宿主/主工作区）
- `zloader/loader/ebpf/rust-toolchain.toml`：`channel = "nightly"`（eBPF 工具链）
- `rustc --version` / `cargo --version`
- Android NDK：`$ZL_NDK` / `$ANDROID_NDK_LATEST_HOME` / `$ANDROID_NDK_HOME` 或 runner 默认 Android SDK NDK 目录，并读取 `source.properties`
- `bpf-linker --version`（若版本二进制不支持该标志则打印 help 与路径信息）

本次 139 本地验证环境记录（详见 139 Build Receipt）：

- `rustc 1.82.0-nightly (a7399ba69 2024-08-31)`
- `cargo 1.82.0-nightly (8f40fc59f 2024-08-21)`
- Android NDK `29.0.14206865`
- `bpf-linker` 位于 `/home/user/toolchains/cargo/bin/bpf-linker`（该构建不支持 `--version`，内嵌 `aya-rustc-llvm-proxy 0.9.2`，二进制 SHA-256 `435d4025d959877e2e894146cbaa2c25e51e2c095329e493a9aa130346db1841`）

## 验证步骤顺序

1. `python3 tools/check_invariants_refs.py` 与 `python3 -m unittest discover -s tools/tests -p 'test_check_invariants_refs.py'`
2. `cargo check --workspace --offline -j1`
3. `PROPTEST_CASES=512 cargo test --workspace --offline -j1 -- --test-threads=1`
4. `bash tools/run_host_tests.sh`
5. `bash tools/test_customize_preserve.sh`
6. `sh -n` 检查 `module/zloader/*.sh`（含 `post-fs-data.sh`）
7. `xbuild pack --variant release` 与 `xbuild audit`（需要提供基线 `ZLoader-Vega-ZLD-100.zip`，CI 通过只读 secret `ZL_BASE_ZIP` 传入）
8. 冻结边界校验：`LICENSE`、`zloader/loader/userspace/src/umount.rs` 与 `zloader/loader/userspace/src/loader/scope_cache.rs` 的 SHA-256 必须与基线逐字节一致（`scope_cache.rs` 保留 132/133 已合入的 `include_server` P0 修复版本）：
   - `LICENSE`: `2d27f9956068313b06d49760d289b641b949b2551f21493ae99e01848a781ca3`
   - `THIRD_PARTY_NOTICES.md` 随成品包与源码包同步，SHA-256 `3b8dc1112e60e7da261de6db73454ccd3275d73490594555d092dac5822aa596`；`LICENSE` 与 `THIRD_PARTY_NOTICES.md` 均纳入 `verify.sha256` 的 22 个常驻只读载荷（成品包 29 条目）。
   - `zloader/loader/userspace/src/umount.rs`: `099bbeddd2e3a6770c64e4c9a7454f1148ba264b0ea61d841f0323922fa008c2`
   - `zloader/loader/userspace/src/loader/scope_cache.rs`: `34b5d7d776b743a2c2aef09a1a754438391dfe944a987ce09bac77975c1e8df7`

## 本地对应命令

```bash
python3 tools/check_invariants_refs.py
python3 -m unittest discover -s tools/tests -p 'test_check_invariants_refs.py'
export PATH=/home/user/toolchains/cargo/bin:$PATH
export RUSTUP_HOME=/home/user/toolchains/rustup
export RUSTUP_TOOLCHAIN=nightly-2024-09-01
export ZL_NDK=/home/user/toolchains/android-sdk/ndk/29.0.14206865
export CARGO_BUILD_JOBS=1
export EBPF_TARGET=bpfel-unknown-none
export PROFILE=release
cd zloader
cargo check --workspace --offline -j1
PROPTEST_CASES=512 cargo test --workspace --offline -j1 -- --test-threads=1
cd ..
bash tools/run_host_tests.sh "$PWD/zloader"
bash tools/test_customize_preserve.sh "$PWD"
sh -n module/zloader/post-fs-data.sh module/zloader/customize.sh module/zloader/service.sh module/zloader/post-fs-data.sh
# 或：find module/zloader -name '*.sh' -print0 | xargs -0 -n1 sh -n
```

## AppVis Checker 6.8 检测面加固补丁（同 139 版本）

- **范围与红线**：基线仍为 `v0.6.5-139`（`versionCode=605`），不改 `LICENSE`/`sepolicy.rule`（唯一 `allow system_server system_server process execmem`）、`scope_cache.rs`、真实 `ksu.exec` 桥接与冻结文件；不引入外部依赖；仅本地内部归档，不创建公开 Release/Tag、不执行 `git push`；旧 `v0.6.5-139-f2a61-release` 归档只读保留。
- **改动摘要**：
  - `zloader/crates/zld-zygisk-core/src/elf_loader/load.rs` + `anon.rs` + `lib.rs` + `elf_loader/mod.rs`：私有 ELF 默认匿名 RX（单页 `mmap RW → mprotect RX → munmap` 探测并 `OnceLock` 缓存）；仅 `execmem` 被拒时回退既有密封 memfd；匿名 RX 段 best-effort 使用 `PR_SET_VMA_ANON_NAME` 命名 `dalvik-jit-code-cache`（失败忽略）。
  - `zloader/loader/userspace/src/loader/inject_elf.rs`：远端注入在目标进程做同款单页匿名 RX 探测；成功时跳过 `remote_file_back_page` memfd 路径，权限收口后对 `can_write` 的 RX 范围 best-effort 打中性 VMA 名。
  - `zloader/crates/zld-zygisk-core/src/elf_loader/registry.rs`：bootstrap 私有模块名由 `liblsposed_loader.so` 改为 `private.so`。
  - `zloader/loader/userspace/src/loader/boot_cfg.rs` 与 `zloader/loader/userspace/src/loader/tests.rs`：maps 泄漏审计覆盖 `/memfd: (deleted)`、`liblsposed_loader.so`、`/liblsposed.so`、`/anon.so` 与 `zloader`；保留 ART 风格匿名 VMA 与普通 `memfd:jit-cache` 为 clean。
  - `zloader/api/bridge/src/lib.rs` 与 `zloader/crates/zld-zygisk-core/src/abi.rs`：目标进程侧日志统一写入进程内 `trace_buf`，移除 liblog（`__android_log_write` / 带 ZLoader 标识 logger 初始化）和 `zloader_api.log` 等文件日志；root 注入器经 ptrace 读取后仍落根侧诊断日志。
  - `zloader/crates/zld-zygisk-core/src/elf_loader/tests/part_b.rs`：新增匿名 RX 无载荷 memfd、强制文件回退 memfd、安全 `dl_iterate_phdr`/`getauxval` 不可见私有模块 3 项回归。
  - `zloader/xbuild/src/pack/checks.rs`：新增 AppVis 6.8 门禁，校验上述代码/测试/日志收敛及目标 crates 禁止 `openlog`/`closelog`/`syslog`/`__system_property_set`/`__system_property_add`/`__system_property_update`。
- **本地验证**：`cargo check --workspace` 0 warning；`PROPTEST_CASES=512 cargo test --workspace --offline -j1 -- --test-threads=1` 601 passed / 0 failed；`tools/run_host_tests.sh` 106 passed；`tools/test_customize_preserve.sh` 44 cases；`sh -n` 全通过；`check_invariants_refs.py` 51 references；xbuild pack/audit 断言数与成品 SHA 见对应 Build Receipt。
- **真机状态**：本轮未连接真机，AppVis Checker 6.8 连续 10 次检测与耗时、Honeypot v2.6.1、Duck Detector、LSPosed + Scene 回归待真机验收；详细检测面映射、验收记录模板与回滚步骤见 `docs/APPVIS-6.8-COVERAGE.md`。
