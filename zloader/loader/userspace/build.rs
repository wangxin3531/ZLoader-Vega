use std::env;

fn main() {
    // v0.3.7：只给 ARM64 Android 的 zloader 可执行文件加 main 包裹；
    // 不能污染 cdylib 目标，因此使用 cargo:rustc-link-arg-bin。
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64")
        && env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android")
    {
        println!("cargo:rustc-link-arg-bin=zloader=-Wl,--wrap=main");
    }
}
