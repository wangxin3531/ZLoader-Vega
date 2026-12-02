# CHANGELOG · ZLoader-Vega

> 本文件为历史留档：历代版本改动索引、构建工具链说明与踩坑记录、安全审计流水账。
> 项目主页请见 [README.md](README.md)。

---

## v0.1-beta10-r3（versionCode 25）· 2026-12-03

取代 `v0.1-beta10-r2`（已删除 Release 与 Tag）。

- **修复第三方扩白 App 的 companion 通道误拒（r3 关键热修）**：重构 `zl_companion` 匿名 broker 的 UID 校验逻辑（`broker_peer_allowed`），修复 `r2` 中未写入 `allow.list`、仅由第三方模块（如 `fuckgetpriority` / `hma_oss_zygisk` / `oh_my_keymint`）扩白加载的 App 调用 `getModuleDir()` 失败的问题。
- 其余沿用 `r2`：SELinux 策略 0 条活跃规则、匿名 `socketpair` + `pidfd_getfd` broker、三架构 `#[naked]` 尾调用 `dlclose` 自卸载、`elf_loader` 符号复核与 `ABS` 重定位修正、临时 Root 首次镜像部署、`no_self_unload.flag` / `legacy_sock.flag` 排障开关。
- 实测：天玑 9300+（Android 15 / GKI 6.1）、Android 16（GKI 6.6 / 临时 KSU）。

# ZLoader-Vega（v0.1-beta10-r2 源码快照）

> 快照时间：2026-12-03
> 本仓库：**`ZLoader-Vega`** 底座，`v0.1-beta10-r2`（versionCode **24**），含 naked trampoline 与 aarch64/x86_64 栈修正
> 配套框架：**`Vector-ZD`** `v0.1-beta10`（versionCode **1004**）→ [wangxin3531/Vector-ZD](https://github.com/wangxin3531/Vector-ZD)

> **仓库拆分说明（自 beta10 起）**
> `Vector-ZD` 源码已迁移至独立 Fork 仓库维护，不再与本仓库同仓发布。本仓库仅保留 `ZLoader-Vega` 底座源码、`module/zloader/`、`third_party/aya/` 与 `tools/`。

> **兼容性说明**
> - **`Vector-ZD` 侧**：不仅原生深度联动 `ZLoader-Vega`（`scope.sock` 作用域实时热同步、`--late-inject` 临时 Root 晚加载），**同时也兼容标准 Zygisk 环境**（Zygisk Next / ReZygisk / Magisk Zygisk），可在非 `ZLoader-Vega` 环境下独立运行。
> - **`ZLoader-Vega` 侧**：当前的 Xposed 框架层**仅原生联动适配 `Vector-ZD`**（同时兼容标准 Zygisk API v4 模块生态）。请勿在同一设备上同时启用 `ZLoader-Vega` 与其他 Zygisk 实现，以免重复加载冲突。

> 本包只含**源码与构建脚本**，不含任何编译产物、签名文件、APK/SO 二进制、keystore，
> 也不含任何明文口令（见第六节的强制扫描口径）。
> `module/zloader/` 下是 KernelSU 模块的安装期脚本与 WebUI，**与成品 zip 内的同名文本文件逐字节一致**（取法见第五节），可直接对照成品模块阅读与修改。

> **本快照的实际版本以 `module/zloader/module.prop`（24）为准**。下文「v0.1-beta7 热修索引」等章节为历史改动记录，
> 保留以备追溯，不代表本包版本号。

> **致谢**：上游框架 [JingMatrix/Vector](https://github.com/JingMatrix/Vector)（Apache-2.0）与 LSPosed；注入底座原作者 Mufanc / XtrLumen。`ZLoader-Vega` 是轻量级进程按需注入的分支探索。

## v0.1-beta7 热修索引（相对 beta6 仅两处源码改动）

| 项 | 文件 | 改动 |
|---|---|---|
| 1 | `zloader/api/lsposed-loader/src/abi.rs` · `api_get_module_dir()` | 路径优先级从「tmpfs→companion→local」改为「**companion→tmpfs→local**」：beta6 把 `*.json/.conf/.toml/.txt/.db` 从 tmpfs 镜像排除后，旧顺序会让第三方模块（HMA-OSS/FuseHide 等）永远读到残缺镜像，改后由 companion 代理返回完整真身目录，tmpfs 降为兜底 |
| 2 | `zloader/loader/userspace/src/monitor.rs` · `spawn_scope_server()` | `scope.sock` 由 `0600 root:root` 改为 `0660 root:root`（`chmod 0o660` + `chown(0,0)`，**属组保持 root**，绝不用 `0:1000`）；`peer_uid()` 改为返回完整凭据的 `peer_cred()`，`SO_PEERCRED` 准入从 `Some(0)` 改为**双字段** `uid==0 \|\| (uid==1000 && gid==0)`，放行仅 `seteuid` 降权的 vectord(euid=1000/egid=0)、挡住 system_server(1000:1000)；`sepolicy.rule` 不变 |

配套版本标头同步：`compat.rs` 的 Pre-flight、`zl_companion.rs` 启动日志、`module.prop`（versionCode 15→16）。
验收：模块包 119+21 项断言、源码包 14 项断言、闸门单测 20/20 + 双字段准入单测 7/7 全部通过；详见 `ZLoader-Vega-v0.1-beta7-热修报告.md`。

---

## 一、目录结构

```
ZLoader-Vega-Source-v0.1-beta6/
├── README.md                  ← 本文件
├── (vector-zd/ 已迁出)        ← 自 beta10 起迁移到 github.com/wangxin3531/Vector-ZD
│   ├── manager/               Compose 管理器（Kotlin，APK）：build.gradle.kts 是 P1-A 的修复点
│   ├── daemon/                vectord 守护进程（Kotlin）
│   ├── zygisk/                Zygisk 载荷 module.cpp + 模块安装脚本
│   ├── dex2oat/               oat_hook / dex2oat 拦截（C++）
│   ├── xposed/ services/ legacy/ native/ hiddenapi/ external/
│   ├── gradle.properties      ← v0.1-beta6：签名四项**键名保留、值为空**
│   └── build.gradle.kts settings.gradle.kts gradle/ gradlew
├── zloader/                   ← 注入底座（Rust workspace）
│   ├── loader/ebpf/           eBPF task_newtask 监控
│   ├── loader/userspace/      zloader 主程序 + monitor（scope.sock 服务端在此）
│   ├── api/zygisk-compat/     Zygisk API v4 兼容层（abi.rs 是签名关键）
│   ├── api/lsposed-loader/    LSPlant 载荷注入 + zl_companion + zl_scope_sync
│   │   ├── src/bin/zl_companion.rs   ← v0.1-beta6：1001/2000 硬拒绝 + vector_zd 作用域
│   │   ├── src/bin/zl_scope_sync.rs  ← v0.1-beta6：包名字符集校验
│   │   ├── src/abi.rs                ← v0.1-beta6：trace_api 去 unwrap
│   │   └── src/plthook.rs            ← v0.1-beta5：页大小改为运行时取
│   ├── api/bridge/ common/ xbuild/
│   │   └── common/src/conceal.rs     ← v0.1-beta5 新增：page_size()
│   ├── bin/                   clang wrapper（构建用）
│   └── scripts/               build_native.sh（64 位）/ build_armv7.sh（32 位）/ 打包脚本
├── module/
│   ├── zloader/               KSU 模块：post-fs-data.sh / service.sh / sepolicy.rule /
│   │                          webroot/index.html（三语 WebUI）/ config/allow.list / bin/*.sh
│   └── (module/vector-zd 已迁出) ← 随 Vector-ZD 仓库发布；customize.sh / post-fs-data.sh / service.sh /
│                              action.sh / cli / daemon / system.prop / sepolicy.rule / META-INF/
└── tools/                     本次发版实际使用的脚本（路径为构建机绝对路径）
    ├── pack_zl01b6.py         ZLoader 模块包打包 + 119 项验收
    ├── pack_vz_b6.py          Vector-ZD 模块包打包 + 25 项验收
    ├── pack_src_b6.py         本源码包的生成脚本（含零明文口令 / 零密钥文件断言）
    └── gate_test_b6.py        主机侧准入闸门单测（抽取真实函数体编译执行，20 断言）
```

---

## 二、v0.1-beta6 的源码改动索引

本版是**双端联合安全收口**：清零 3 个上线阻断项（P1-A/B/C）、5 组纵深加固（P2）、3 个顺手缺陷（P3），
不改 `/dev/zloader-lsposed/` 固定路径、不动 `Vector-ZD/sepolicy.rule` 的 `xposed_data` 规则、不回退
beta2–beta5 的任何不变量。

### 2.1 P1-A · 清除明文签名口令，禁止静默退化 debug 签名

| 文件 | 改动 |
| --- | --- |
| `vector-zd/gradle.properties` | `androidStoreFile / androidStorePassword / androidKeyAlias / androidKeyPassword` 四项**键名保留、值为空**；口令只从环境变量或本机 `~/.gradle/gradle.properties` 取 |
| `vector-zd/manager/build.gradle.kts` | 新增 `secret(prop, env)` 解析链（Gradle 属性 → 环境变量 → `~/.android-keys/`）；`signed` 改为"keystore 存在 **且** 双口令非空"；`gradle.taskGraph.whenReady` 里对 release 任务抛 `GradleException` —— 缺料直接失败，不再 `logger.info("signing with debug")` 了事 |

原本的写法有两个独立风险：仓库里躺着可直接使用的口令；以及缺 keystore 时静默套 debug key。
后者更隐蔽 —— debug key 签出来的 `manager.apk` 能装能跑，但 daemon 编译进去的证书指纹认不出它，
`InstallerVerifier` 直接拒装，用户侧只看到"模块装上了却不生效"。现在两种都不可能发生。

### 2.2 P1-B · 清除 `daemon.apk` 调试后门

| 文件 | 改动 |
| --- | --- |
| `module/vector-zd/daemon` | 删除 `/data/local/tmp` 候选路径与随之而来的 JDWP 调试网关；classpath 固定 `$dir/daemon.apk`，文件不可读直接 `exit 1` |
| `module/vector-zd/cli` | 同一口径；模块目录名从上游遗留的 `zygisk_vector` 修正为 `vector_zd` |

`daemon` 由 root 的 `post-fs-data` / `service.sh` 拉起，而它优先加载的那个目录属主是 `shell:shell`、
权限 0771 —— `adb shell`（uid 2000）放一份替换包进去，"重启一次"就把 root 执行权交出去了。

### 2.3 P1-C · `sepolicy.rule` 拆分 + `scope.sock` 补齐 `SO_PEERCRED`

| 文件 | 改动 |
| --- | --- |
| `module/zloader/sepolicy.rule` | 单个 `zloader_sock` 拆成 `zloader_companion_sock`（对 `untrusted_app / priv_app / platform_app / system_server` 放行）与 `zloader_scope_sock`（**只给 `su`**，一条 `domain` 规则都不留） |
| `loader/userspace/src/monitor.rs` | `SCOPE_SOCK_CONTEXT` 改名；新增 `PeerUcred`（自定 12 字节布局，不依赖 NDK 里 cfg 门控不一致的 `libc::ucred`）与凭据读取函数；`accept()` 后立刻核凭据，其余直接丢弃且不回写任何字节；删除 L1034 那句无效的 `/proc/self/attr/context` 写入 |

> **beta7 修订说明**：上表是 beta6 引入该机制时的历史状态（当时 `peer_uid()` 仅放行 `Some(0)`）。beta7 起凭据函数改为 `peer_cred()`（返回完整 pid/uid/gid），准入改为双字段 `uid==0 || (uid==1000 && gid==0)`，socket 权限为 `0660 root:root`——详见文首「v0.1-beta7 热修索引」。

原规则 `allow domain zloader_sock unix_stream_socket { connectto ... }` 一条盖住两个 socket，
等于把"改作用域"的通道也对 `isolated_app`、`adbd` 全域放开。作用域被改写就等于注入范围被接管。

### 2.4 P2-A / P2-C · 剥离 `uid:1001` / `uid:2000` 的 companion 越权

| 文件 | 改动 |
| --- | --- |
| `api/lsposed-loader/src/bin/zl_companion.rs` | `peer_allowed_by()` 对非 `0/1000` 的 uid 先做硬拒绝：`1001`(radio)、`2000`(shell)、以及 `< 10000` 的系统域身份**即便写进 allow.list 或命中 `*` 也一律拒**；`module_allowed_by()` 增加请求方 uid 参数，普通 App 请求 `vector_zd` 时必须在 `lsposed_uids.list` 里（新增 `lsposed_snapshot()`，mtime+长度缓存），`0/1000` 保持放行 |

`post-fs-data.sh` 历史上会往 allow.list 里补 `uid:1001` / `uid:2000`（兼容旧行为），WebUI 也能写 `*`，
两条路都能让它们"合法"过闸门 1；过了之后 `0x01` 能把任意已启用模块的 root dirfd 交出去。

### 2.5 P2-D · `service.sh` 判活加属主核验

| 文件 | 改动 |
| --- | --- |
| `module/zloader/service.sh` | `alive_pid` 增加 `stat -c %u /proc/<pid>` **必须为 0**；新增 `root_pid_from()` 统一替换全部 `pgrep` 回写点；supervisor 自检同样加属主核验 |
| `module/zloader/post-fs-data.sh` | 新增 `root_pids()`，看门狗清理与"3 秒后是否存活"全部改用它 |
| `module/zloader/bin/reload_zloader.sh` | 同一套 `root_pids()` |

`pgrep -f` 只看命令行。App 一条 `exec -a zl_companion sleep 999999` 就能造出"看起来是守护"的进程：
判活会认为守护还活着、永不再拉起（一次开机即失注入）；清理阶段则会误杀。`/proc/<pid>` 目录属主由内核填，伪造不了。

### 2.6 P2-E / P2-B · `0x02` 直连模块真身；敏感配置不进镜像

| 文件 | 改动 |
| --- | --- |
| `zl_companion.rs` | `0x02` 只 dlopen `/data/adb/modules/<id>/zygisk/arm64-v8a.so`，不再优先用 tmpfs 里那份 world-readable 镜像 |
| `post-fs-data.sh` 5.7 节 | 镜像排除 `*.json *.conf *.toml *.txt *.db *.jks *.keystore *.key *.pem *.pass`；`for f in $(find ...)` 改成"find 落列表 + `while IFS= read -r`"，含空格文件名不再被拆词 |

镜像落在 tmpfs 上是 `system_file 0644`，任何 App 都读得到；第三方模块的 `*.json` / `*.toml` 里常带 token
与订阅链接，`*.jks` / `*.key` 直接就是密钥。

### 2.7 P3 · 三个小缺陷

| 文件 | 改动 |
| --- | --- |
| `monitor.rs` | `extra_scope_entries()` 取消 `contains("hma")` 之类子串模糊匹配，改为四张**精确模块 ID 别名表**（`FUSEHIDE_IDS` / `KEYMINT_IDS` / `HMA_IDS` / `FUCKGETPRIORITY_IDS`） |
| `zl_scope_sync.rs` | 新增 `valid_pkg()`：包名只允许 `[A-Za-z0-9_.]`、点分段非空、≤255 字节；从 DB 读出的 `app_pkg_name` 不合规一律丢弃 |
| `abi.rs` | `trace_api()` 的 `CString::new(msg).unwrap()` → 先转义内部 NUL 再 `unwrap_or_default()` |

`*` 写进 allow.list 就是"放行全部进程"，`uid:0` 就是"把 root 拉进注入范围"，带换行的值还能一次注入多行 ——
而这张 DB 摆在 root 可写、第三方工具都会碰的目录里。

### 2.8 沿用的上游关键改动（v1.0.x / v0.1-beta2~beta5，未变）

- `api/zygisk-compat/src/abi.rs`：按 Zygisk API v4 重排 `ApiTable` 16 槽位（144 字节），编译期 `offset_of!` 断言锁死布局。
- `api/lsposed-loader/src/lib.rs`：`wants_lsposed(uid, is_server)` 分流；主载荷加载从 `on_dlopen` 移到 `on_specialize`。
- `api/lsposed-loader/src/anon.rs`：第三方 `.so` 匿名化，先 `mprotect` 再 `mremap(MREMAP_FIXED)`。
- `loader/userspace/src/monitor.rs`：三源合并分流清单，`refresh_lsposed_uids()` 必须在 `augment_with_module_targets()` 之前。
- memfd 命名与 ART `jit-cache` 解耦（beta3）：maps 显示 `/memfd: (deleted)`，自检字段 `memfd_anon`。
- 日志分级（beta4）：`common/src/logcfg.rs` 的 `debug.flag` + `log_level()`。
- companion 对端鉴权与两道闸门（beta5）、`plthook` 运行时页大小（beta5）、`tlog_debug!` 宏化（beta5）。

---

## 三、构建

### 3.1 ZLoader（Rust）

工具链：`nightly-2024-09-01`、target `aarch64-linux-android` + `armv7-linux-androideabi`、`bpf-linker` 0.13.0、NDK r27。

```bash
rustup toolchain install nightly-2024-09-01 --profile minimal
rustup target add aarch64-linux-android armv7-linux-androideabi --toolchain nightly-2024-09-01
cargo install bpf-linker

cd zloader
bash scripts/build_native.sh release    # Windows/MSYS：eBPF + 64 位 userspace
bash scripts/build_armv7.sh             # 32 位载荷 liblsposed_loader32.so
```

Linux 上用 `scripts/build_linux.sh ebpf|userspace release`，逻辑等价。

**踩坑 1（beta5 起）**：`aya` 的 vendored 源码在 `src/lib.rs` 顶部有 `#![deny(unused_qualifications)]`，rustc 1.82 会把
`mem::size_of` 判成不必要限定，导致 53 处编译错误。命令行 `RUSTFLAGS='-A unused_qualifications'` **管不到 crate 内部的
lint 属性**，只能改那一行（`//unused_qualifications,`）。这是 aya 上游与 1.82 nightly 的兼容问题，别改我们的代码绕。

**踩坑 2（beta6 新增）**：`scripts/build_native.sh` 的 PATH 里必须显式加 **rustup toolchain 的 bin 目录**。
`$CARGO_HOME/bin` 只有 cargo 的 shim，没有 `rustc`；`rustversion` / `libsqlite3-sys` 的 build.rs 会调
`rustc --version`，缺了这行 eBPF 阶段直接报 `failed to run rustc --version: program not found`。

**踩坑 3（beta6 新增）**：32 位载荷在离线机器上可能没有 `armv7-linux-androideabi` 的 std（`rustup target add` 要联网）。
`build_armv7.sh` 用 `-Z build-std=std,panic_abort` 现场从 `rust-src` 编一份，产物等价（编译期多花约 1 分钟）。

**`.so` 体积说明**：两个脚本都设了

```sh
export LIBSQLITE3_FLAGS="-USQLITE_ENABLE_FTS3 ... -USQLITE_ENABLE_FTS5 -USQLITE_ENABLE_RTREE -USQLITE_ENABLE_STAT2 -USQLITE_ENABLE_STAT4 -USQLITE_ENABLE_DBSTAT_VTAB"
```

把 `rusqlite(bundled)` 里用不上的 SQLite 模块裁掉。若直接在工程根目录 `cargo build`（不经过脚本），会得到带
FTS5/RTREE 的完整 SQLite，体积约 1.58 MB —— **两个都能跑**，`zl_scope_sync` 只查普通表，不碰虚表。

### 3.2 Vector-ZD（Gradle + CMake）— **已迁出本仓库**

> 自 `beta10` 起 `Vector-ZD` 源码维护在独立仓库 [wangxin3531/Vector-ZD](https://github.com/wangxin3531/Vector-ZD)，以下说明保留供历史参考。

本版**未重新编译 APK**（`manager.apk` / `daemon.apk` 沿用 beta4 产物，字节未变，故 sha256 也未变）。
需要重建时：JDK 17+、Android SDK 35/37、NDK r26/r27、CMake 3.22+。

```bash
cd vector-zd
printf 'sdk.dir=%s\nndk.dir=%s\n' "$ANDROID_HOME" "$ANDROID_NDK_HOME" > local.properties
export ANDROID_STORE_FILE=/path/to/vector-zd.jks
export ANDROID_STORE_PASSWORD=...   # 不要写进任何文件
export ANDROID_KEY_PASSWORD=...
./gradlew :manager:assembleRelease :daemon:assembleRelease
./gradlew :zygisk:externalNativeBuildRelease :dex2oat:externalNativeBuildRelease
```

**Release 缺料会直接失败**（P1-A）。要跑单测/UI 预览用 `assembleDebug`，它仍允许 debug 签名。
`external/` 下的 lsplant / dobby / lsplt / axml / apache / fmt / xz-embedded 均为**源码内联**（非 submodule 空壳）。

---

## 四、模块脚本层的使用方式

`module/zloader/` 与 `module/vector-zd/` 就是刷机包去掉二进制后的内容：

- 改 `service.sh` / `webroot/index.html` 后，用 `tools/pack_zl01b6.py` 重新打包（脚本里的 `BINS` 指向 `zloader/target/...`，换机器改路径）。
- 改 `daemon` / `cli` / `module.prop` 后用 `tools/pack_vz_b6.py`；它只重算被改过的那几个 `*.sha256`。
- 两个打包脚本都做**整份验收**（含 LF / `sh -n` / 禁用词 / 逐项安全断言），任何一项不合格就 `exit 1`。

---

## 五、源码包与成品包的一致性

`module/` 下的文本文件是**从成品 zip 直接提取**的（跳过 `bin/` 下的 ELF、`lib/*.so`、`*.apk`、`*.dex`、`*.sha256`），
`pack_src_b6.py` 每次生成后都会逐条比对，不一致直接失败：

```bash
unzip -p ZLoader-Vega-v0.1-beta6.zip service.sh | sha256sum
sha256sum module/zloader/service.sh
# 两行哈希应完全一致
```

`zloader/` 与 `vector-zd/` 两个源码树是**构建输入**，与成品包的对应关系是"编译产物"而非"逐字节一致"。

---

## 六、本包的安全口径（可复验）

1. **零明文口令**：全包扫描 `^\s*(androidStorePassword|androidKeyPassword|storePassword|keyPassword)\s*=\s*\S+`，命中数必须为 **0**。
2. **零密钥文件**：`.jks` / `.keystore` / `.pass` / `.p12` / `.bks` 文件数必须为 **0**。
3. **零后门路径**：`module/vector-zd/daemon` 与 `cli` 中 `/data/local/tmp` 出现次数为 **0**。
4. **零品牌残留**：旧项目名与旧标语（两条禁用词，词表见 `tools/pack_src_b6.py`，
   在脚本里以拼接形式书写，避免源码包自己命中自己的扫描）全包命中为 **0**。
5. 以上四条由 `tools/pack_src_b6.py` 在生成源码包时强制执行，任一不满足即中止。

---

## 七、已知限制

1. 本包是**工作区快照**，不含 `.git` 历史；上游为 `JingMatrix/Vector`（Apache-2.0）与 ZLoader-Vega 定制分支。
2. 未附带签名密钥与任何成品模块 APK；正式发版需自备 keystore（`apksigner` + `zipalign -p 4096`）。
3. `local.properties`、`.gradle/`、`target/`、`*/build/`、`zygisk/release/`、`.git/`、子模块 gitlink 已剔除，重新构建时自动生成。
4. `tools/` 下脚本记录了本次发版的全部断言（119 + 25 + 20 项），路径是构建机绝对路径，换机器按需改。
5. `api/zygisk-compat/src/lib.rs` 仍有 3 处 `self.ctx.lock().unwrap()`（与 beta5 P2 同类，但该 crate 产物
   `libzygisk_compat.so` 不随本包发布，也不在本次任务书清单内，留待后续迭代）。
6. 真机行为（`scope.sock` 鉴权是否误伤、`vector_zd` 目录是否仍能被作用域内 App 正常取到、
   守护进程数、WebUI 开关）只能上机验证，清单见发版报告第七节。
7. `Vector-ZD` 的 `manager.apk` 首页仍是原生 Compose 界面，未做 LSPosed 化管理器外壳（需改 Kotlin/dex，本机无法构建）。

---

## 八、致谢

- 上游框架：[JingMatrix/Vector](https://github.com/JingMatrix/Vector)（Apache-2.0）及上游 LSPosed
- 注入底座原作者：Mufanc / XtrLumen
- Zygisk API 兼容层参考：Zygisk Next / KernelSU
