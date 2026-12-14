//! 宿主机单测链接桩（v0.6.0）。
//!
//! `cargo test` 在 Linux 上链接普通 ELF 可执行文件时，bionic 的
//! `__android_log_write` / `android_dlopen_ext` 不存在，链接直接失败。
//! 这里给测试目标补空实现，仅 `cfg(all(test, not(android)))` 生效，
//! 不影响 android 产物。
#![cfg(all(test, not(target_os = "android")))]

use core::ffi::{c_char, c_int, c_void};

#[no_mangle]
pub unsafe extern "C" fn __android_log_write(
    _prio: c_int,
    _tag: *const c_char,
    _text: *const c_char,
) -> c_int {
    0
}

#[no_mangle]
pub unsafe extern "C" fn android_dlopen_ext(
    _filename: *const c_char,
    _flags: c_int,
    _extinfo: *const c_void,
) -> *mut c_void {
    core::ptr::null_mut()
}
