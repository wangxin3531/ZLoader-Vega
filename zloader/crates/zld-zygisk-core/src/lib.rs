//! `zld-zygisk-core` —— ZLoader-Vega / XLoader M4 公共纯 Rust Zygisk 兼容层。
//!
//! v0.2 合同边界（本 crate 的红线）：
//! * **零** `aya` / eBPF / `tokio` 依赖；
//! * **零** `/dev/.zloader/lsposed` / `/data/adb` 硬编码路径；
//! * **零** 全局 companion socket；所有外部访问经 [`backend::RuntimeBackend`]；
//! * `crate-type = ["rlib"]`，供 `lsposed-loader`（cdylib）与 XLoader M4-A 共同引用。
//!
//! 模块分工：
//! * [`backend`]：v0.2 冻结常量 / 类型 / `RuntimeBackend` trait；
//! * [`xipc`]：v0.2 匿名 IPC 帧协议（纯编解码）；
//! * [`engine`]：Zygisk 生命周期（dlopen/specialize/5 步 after_specialize）；
//! * `abi` / `api`：Zygisk API 函数表与模块句柄；
//! * `elf_loader` / `dlfcn` / `plthook` / `zn_api` / `anon`：自研 ELF 加载与钩子；
//! * `host_shims`：仅宿主机单测使用的链接桩。

pub mod backend;
pub mod engine;
pub mod xipc;

#[cfg(test)]
mod proptests;

/// 串行化所有 `/proc/self/fd` 计数与 memfd 创建测试，避免并行单测互相污染全局 FD 表。
#[cfg(test)]
pub(crate) static FD_SENSITIVE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());


mod abi;
pub mod anon;
mod api;
mod dlfcn;
mod elf_loader;
#[cfg(all(test, not(target_os = "android")))]
mod host_shims;
#[cfg(any(target_arch = "aarch64", test))]
mod inline_hook_aarch64;
mod logs;
mod plthook;
mod zn_api;
mod zn_symbols;

pub use abi::{deref_jni_env, is_placeholder_proc_name, merge_exempt_fds_with_env, read_nice_name};
pub use backend::{
    install_backend, ModuleAbiKind, ModuleDescriptor, ModuleRuntimeState, ModuleRuntimeStatus, TargetArch,
    ProcessContext, RuntimeBackend, ScopeZone,
};
pub use engine::{before_specialize, run_bridge};

/// 宿主后端可用的统一诊断输出（logcat + 落盘 + bridge trace 环形缓冲）。
///
/// 核心内部用 `abi::trace_api`，宿主外壳不必复制一套日志策略。
pub fn trace(msg: &str) {
    abi::trace_api(msg);
}

/// 高优先级错误日志（`logcat *:E` 可见）。
pub fn trace_err(msg: &str) {
    abi::trace_api_err(msg);
}

/// 让 `bridge::ZLB_ZYGOTE_INIT` 不被链接器 GC 掉。
///
/// release 开了 `strip = "symbols"` + 死代码消除，而这个符号在 cdylib 里没人引用；
/// 不钉住就会被整块删掉，注入 zygote 后 `find_symbol_addr` 找不到它。
#[used]
static KEEP_ZYGOTE_INIT: extern "C" fn() = bridge::ZLB_ZYGOTE_INIT;

/// 供宿主 cdylib 直接转出的桥接入口：`#[no_mangle] pub fn bridge_main()`。
///
/// 宿主必须先 `install_backend(...)` 再调用本函数；未安装时用 [`backend::NullBackend`]，
/// 行为是"不加载任何模块"，绝不 panic。
pub fn bridge_main() {
    run_bridge();
}