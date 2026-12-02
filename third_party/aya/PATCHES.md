# aya vendored 源码说明（N-7 清偿）

本目录是 `aya` 的完整源码副本，供 `zloader/Cargo.toml` 与 `loader/ebpf/Cargo.toml`
的 `[patch]` 路径引用，使源码包**脱离构建机的绝对路径**也可解析依赖。

## 基准

| 项 | 值 |
|---|---|
| 上游 | `https://github.com/aya-rs/aya` |
| 基准 commit | `c302f8370d34568df513a80036c3c5c44d41dad4`（短号 `c302f83`）|
| 获取方式 | `https://codeload.github.com/aya-rs/aya/tar.gz/c302f8370d34568df513a80036c3c5c44d41dad4` |
| 版本 | `aya` / `aya-ebpf` 等均为 `0.12.0` 线 |
| 许可 | MIT OR Apache-2.0（保留上游 `LICENSE-*`）|

## 本地改动（仅 2 处，见 `zloader-local.patch`）

| # | 文件 | 改动 | 原因 |
|---|---|---|---|
| 1 | `aya/src/lib.rs` | 注释掉 `unused_qualifications` 这一条 `deny` | rustc `1.82.0-nightly` 会对 aya 内部代码报该 lint，`deny` 直接变 error |
| 2 | `ebpf/aya-ebpf-cty/src/lib.rs` | `#![deny(warnings)]` → `#![allow(warnings)]` | 新版 rustc 的 check-cfg 把 `bpf_target_arch` / `host_arch` 判为 `unexpected_cfgs`，叠加 `deny(warnings)` 后编译失败 |

应用/复核：

```sh
patch -p1 < zloader-local.patch   # 在 third_party/aya/ 下执行
```

> 除上述两处 lint 适配外，其余文件与基准 commit 逐字节一致。本目录不含 `.git`、
> 私钥、证书或任何口令（源码包第六节扫描口径覆盖本目录）。
