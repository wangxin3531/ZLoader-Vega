use std::env;
use glob::glob;

fn main() {
    // https://github.com/rusqlite/rusqlite/issues/1380#issuecomment-1689765485
    if env::var("TARGET") == Ok("x86_64-linux-android".into()) {
        let android_ndk = env::var("ANDROID_NDK").unwrap();

        let pattern = format!("{android_ndk}/toolchains/llvm/prebuilt/*/lib/clang/*/lib/linux");
        let link_search: String = glob(&pattern).unwrap()
            .flatten()
            .last().unwrap()
            .to_str().unwrap()
            .into();

        println!("cargo:rustc-link-lib=static=clang_rt.builtins-x86_64-android");
        println!("cargo:rustc-link-search={link_search}");
    }

    // v0.3.7：只给 ARM64 Android 的 zl_scope_sync 可执行文件加 main 包裹；
    // liblsposed_loader.so 是 cdylib，不能收到这个链接参数。
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64")
        && env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android")
    {
        println!("cargo:rustc-link-arg-bin=zl_scope_sync=-Wl,--wrap=main");
    }
}
