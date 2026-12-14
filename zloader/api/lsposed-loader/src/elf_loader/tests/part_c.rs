    use super::*;

    /// v0.6.0：重定位常量必须按**指令集**分，不是按位宽分。
    /// 这条在 aarch64 上锁死旧值，防止为了 x86_64 改动时把 arm64 回归掉。
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn aarch64_reloc_constants_unchanged() {
        assert_eq!(reloc::MACHINE, 183);
        assert_eq!(reloc::RELATIVE, 1027);
        assert_eq!(reloc::GLOB_DAT, 1025);
        assert_eq!(reloc::JUMP_SLOT, 1026);
        assert_eq!(reloc::ABS, 257);
        assert_eq!(reloc::IRELATIVE, 1032);
        assert_eq!(reloc::TLS_DESC, 1031);
    }

    /// x86_64 的 System V 重定位编号，逐项对齐 psABI：
    /// RELATIVE=8 / R_X86_64_64=1 / GLOB_DAT=6 / JUMP_SLOT=7 / IRELATIVE=37 /
    /// DTPMOD64=16 / DTPOFF64=17 / TPOFF64=18 / TLSDESC=36 / EM_X86_64=62。
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_64_reloc_constants_match_psabi() {
        assert_eq!(reloc::MACHINE, 62);
        assert_eq!(reloc::RELATIVE, 8);
        assert_eq!(reloc::ABS, 1);
        assert_eq!(reloc::GLOB_DAT, 6);
        assert_eq!(reloc::JUMP_SLOT, 7);
        assert_eq!(reloc::IRELATIVE, 37);
        assert_eq!(reloc::TLS_DTPMOD, 16);
        assert_eq!(reloc::TLS_DTPREL, 17);
        assert_eq!(reloc::TLS_TPREL, 18);
        assert_eq!(reloc::TLS_DESC, 36);
        assert_eq!(reloc::SYM_INDEX_SHIFT, 32);
        assert_eq!(reloc::TYPE_MASK, 0xffff_ffff);
    }

    #[test]
    fn thread_pointer_is_readable_and_stable() {
        let a = thread_pointer();
        let b = thread_pointer();
        assert_eq!(a, b, "同一线程两次读 TP 必须一致");
        assert_ne!(a, 0, "TP 不能为 0：TPOFF/TLSDESC 的私有 TLS 偏移模型全靠它");
        // TP 一定落在用户地址空间内（高半区内核地址不可能）。
        assert!(a < (1usize << 47), "TP 落在非用户地址空间: 0x{a:x}");
    }

    /// 按 TLSDESC 的真实调用约定调用描述符里的 resolver：入口 `%rax = &desc`，
    /// 结果在 `%rax`。这条测试在宿主机 x86_64 上等价于 bionic 的 call *(%rax)。
    #[cfg(target_arch = "x86_64")]
    unsafe fn call_desc_via_tlsdesc(desc: *const TlsDesc) -> usize {
        let ret: usize;
        core::arch::asm!(
            "call qword ptr [rax]",
            inout("rax") desc => ret,
            lateout("rcx") _, lateout("rdx") _, lateout("rsi") _, lateout("rdi") _,
            lateout("r8") _, lateout("r9") _, lateout("r10") _, lateout("r11") _,
        );
        ret
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_64_tlsdesc_trampoline_uses_rax_convention() {
        let tp = thread_pointer();
        // modid=0 是未注册模块：resolver 必须走回退分支 0 - TP，而不是崩。
        let desc = TlsDesc {
            resolver: zlb_tlsdesc_resolver_trampoline as usize,
            arg: 0x10,
        };
        assert_ne!(desc.resolver, 0);
        let got = unsafe { call_desc_via_trampoline(&desc) };
        assert_eq!(got, 0usize.wrapping_sub(tp), "回退值必须是 0 - TP");
    }

    #[cfg(target_arch = "x86_64")]
    unsafe fn call_desc_via_trampoline(desc: *const TlsDesc) -> usize {
        call_desc_via_tlsdesc(desc)
    }
