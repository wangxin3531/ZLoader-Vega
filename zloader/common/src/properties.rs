//! `__system_property_get` 的安全封装。
//!
//! v1.0.5：原实现里 `CString::new(name).unwrap()` 与
//! `CStr::from_bytes_until_nul(&buffer).unwrap()` 都有 panic 风险，
//! 而本 crate 会被链进 zygote（`panic = "abort"`）—— 属性名一旦含 NUL 或
//! 属性服务返回空，整个 zygote 直接死。这里全部改成返回空串。

#[cfg(target_os = "android")]
mod imp {
    use std::ffi::{CStr, CString};

    extern "C" {
        fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> u32;
    }

    pub fn getprop(name: &str) -> String {
        let Ok(name) = CString::new(name) else {
            return String::new();
        };

        let mut buffer = [0u8; 128];
        unsafe {
            __system_property_get(name.as_ptr(), buffer.as_mut_ptr() as _);
        }

        // 属性值一定是 NUL 结尾；万一没有（内核/厂商实现异常），就当空串。
        CStr::from_bytes_until_nul(&buffer)
            .map(|c| c.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

/// 非 Android 平台（宿主机单元测试）走环境变量。
///
/// 这样 `cargo test -p common` 能在开发机上直接跑参数表 / PAC 识别的用例，
/// 不需要真机，也不需要链接 `libcutils`。
#[cfg(not(target_os = "android"))]
mod imp {
    pub fn getprop(name: &str) -> String {
        std::env::var(name).unwrap_or_default()
    }
}

pub use imp::getprop;
