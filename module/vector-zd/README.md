# Vector-ZD v0.1-beta8

基于 Vector 源码构建（致谢 JingMatrix / Vector 及上游 LSPosed），适配 ZLoader-Vega
注入底座的 Xposed 实现。本分支的版本号与上游 `JingMatrix/Vector` 各自独立。

- 模块 ID：`vector_zd`
- 版本：`v0.1-beta8`（0.1 内测版第八迭代 · 设置页与仓库源）
- 版本码：`1002`
- 架构：`arm64-v8a` + `armeabi-v7a`（双架构）
- 依赖：KernelSU / APatch（Zygisk 形式加载），Android 14+ 64 位设备

## 本版（beta8）改动

- 底栏第四项由「日志」改为「设置」，采用 LSPosed 风格分组卡片：
  管理器与寄生模式 / 备份与恢复（SAF 导入导出）/ 外观与通用 / 关于与仓库。
  日志降级为设置页内的次级入口，默认仍静音。
- 首页「系统信息」精修字号与对齐（内核版本、作者用 13sp 紧凑行高），
  并在卡片下方新增直达 `wangxin3531/ZLoader-Vega` 的仓库入口。
- 版本号在 `build.gradle.kts`、`zygisk/module/module.prop`、`module/vector-zd/module.prop`
  三处统一为 `0.1-beta8` / `1002`，修掉 beta6 时 APK 内部仍是 `1000` 的错位。
- 仓库索引源补入 `modules.lsposed.org` 作为第二顺位（生产站受 Cloudflare Access
  保护，能答则用），本地目录缓存由 10 分钟压到 3 分钟。

## 历史（beta6）安全改动

- **移除 `daemon` / `cli` 的 `/data/local/tmp/daemon.apk` 调试入口**。
  旧实现优先加载该目录下的同名 APK，而该目录是 0771 `shell:shell` —— 任何
  `adb shell` 都能放一份替换包进去，重启后由 root 加载，等于把 root 执行权交给
  shell 用户。现在 classpath 只能是模块目录里的 `daemon.apk`，并去掉了随之附带的
  `-XjdwpProvider:adbconnection` 调试网关。
- `cli` 的模块目录名从上游遗留的 `zygisk_vector` 修正为 `vector_zd`。
- 源码仓库不再保存签名口令（`gradle.properties` 只留空键名），Release 构建
  拿不到 keystore 或口令时直接失败，不再静默退化为 debug 签名。

## 特性

- eBPF + ptrace 进程级注入白名单，作用域由 ZLoader 下发
- 64 位 `dex2oat` wrapper，作用域内 App 只关闭内联优化，
  不再改写全局 `dalvik.vm.dex2oat-flags`
- `daemon` 自带 PATH，KernelSU 下可直接 `resetprop` / `pgrep`
- `post-fs-data` 清锁 + `service.sh` 校验 cmdline，跨重启不再假死
- 系统信息卡片含「内核版本」，点击整行可复制（`uname -r` 原值）
- 日志默认 INFO 级，仅 `debug.flag` 存在时才升到 TRACE
- 离线构建：不检查、不拉取、不展示任何上游更新

## 安装

1. 在 KernelSU 中刷入本 zip，重启。
2. 打开管理器 `Vector-ZD`，为需要的 App 勾选作用域。
3. `logcat -s Vector` 应能看到 system_server 注入成功。

## 说明

本项目是基于 Vector（`JingMatrix/Vector`，上游承袭 LSPosed）源码构建的定制分支，
不是原版 LSPosed，也不宣称替代 Riru / LSPosed / Zygisk / Zygisk Next 的原生实现。
管理器不做任何联网更新检查，请以本项目发布的 zip 为准。
