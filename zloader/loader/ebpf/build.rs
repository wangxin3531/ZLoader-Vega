fn main() {
    println!("cargo:rustc-check-cfg=cfg(ebpf_target_arch, values(\"x86_64\", \"aarch64\", \"arm\"))");
    println!("cargo:rustc-check-cfg=cfg(is_debug)");
}
