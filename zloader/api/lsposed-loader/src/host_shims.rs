//! 仅宿主机单测（x86_64 Linux）使用的链接桩。
//!
//! `cargo test` 会把 cdylib 链接成普通 Linux 可执行文件，bionic 专有符号
//! （`__android_log_write`、`android_dlopen_ext`）在宿主 libc 里不存在。
//! 这里只给**测试链接**用的空实现，不参与 android 构建，不改变运行语义。
#![cfg(all(test, not(target_os = "android")))]

use std::ffi::{c_char, c_int, c_void};

#[no_mangle]
pub extern "C" fn __android_log_write(
    _prio: c_int,
    _tag: *const c_char,
    _text: *const c_char,
) -> c_int {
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