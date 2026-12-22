//! 仅宿主机单测（x86_64 Linux）使用的链接桩。
//!
//! `cargo test` 会把整个 crate 链接成一个普通 Linux 可执行文件，而 bionic 专有
//! 符号（`__android_log_write`、`android_dlopen_ext`）在宿主机 libc 里并不存在，
//! 于是链接直接失败。这里给出**只用于测试链接**的空实现：不参与 android 构建，
//! 不改变任何运行语义（单测路径不会真的写 logcat 或 dlopen 系统 so）。
//!
//! 边界：这只是让 `elf_loader` 的纯逻辑单测能在 x86_64 宿主跑起来的桥，
//! 不是"在 Linux 上模拟 bionic"。任何依赖真实 bionic 行为的断言都不该写进单测。
#![cfg(all(test, not(target_os = "android")))]

use std::ffi::{c_char, c_int, c_void};

#[no_mangle]
pub extern "C" fn __android_log_write(_prio: c_int, _tag: *const c_char, _text: *const c_char) -> c_int {
    0
}

#[no_mangle]
pub extern "C" fn android_dlopen_ext(
    _filename: *const c_char,
    _flags: c_int,
    _ext_info: *const c_void,
) -> *const c_void {
    std::ptr::null()
}

/// `bridge` crate 的 ctor 会引用外部 `bridge_main`（由 cdylib 提供）。
/// 宿主机单测没有 cdylib，这里给一个空桩避免链接失败。
#[no_mangle]
pub extern "C" fn bridge_main() {
    // ctor 会紧接着调 `G_BRIDGE.on_dlopen()`，必须先注册一个真实实现；
    // 未注册时 bridge 内部会 panic。NullBackend 下不会加载任何模块。
    crate::engine::run_bridge();
}
