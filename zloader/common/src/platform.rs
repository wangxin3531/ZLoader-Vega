//! 平台级能力探测：ARMv8.3-A 指针认证（PAC）。
//!
//! 高通骁龙 8 Gen 2/3/Elite 一类的核心在 `SpecializeCommon` 的 prologue 里
//! 插了 `paciasp` / `pacibsp`：函数返回前用 `autiasp` / `autibsp` 校验 x30。
//! 我们劫持返回地址时如果写的是**裸地址**，`aut*sp` 校验失败 → 跳到垃圾地址 → 崩溃。
//!
//! 天玑平台多数没有 PAC，两条指令在 ARMv8.3 的 Hint 空间里，硬件按 NOP 执行，
//! 所以"检测 + 只在需要时签名"这套逻辑对两家芯片是同一份代码、零额外开销。

/// 目标函数入口处的 PAC 形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PacMode {
    /// 无 PAC（天玑多数机型、老内核）
    #[default]
    None,
    /// `paciasp`（A 密钥）
    KeyA,
    /// `pacibsp`（B 密钥）
    KeyB,
}

impl PacMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::KeyA => "KeyA",
            Self::KeyB => "KeyB",
        }
    }

    pub fn needs_signing(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// `paciasp` 的机器码（ARMv8.3 Hint 空间）。
pub const PAC_INSN_A: u32 = 0xd503_233f;
/// `pacibsp` 的机器码。
pub const PAC_INSN_B: u32 = 0xd503_237f;

/// 从前几条指令里识别 PAC 形态。
///
/// 任务书要求只看 `SpecializeCommon` 入口前 4 条（16 字节）：
/// 编译器一定把 `paciasp` 插在 prologue 的最前面，4 条足够覆盖
/// `paciasp; stp x29,x30,...` 与 `pacibsp; sub sp,...` 两种常见形态。
pub fn detect_pac(words: &[u32]) -> PacMode {
    for w in words.iter().take(4) {
        if *w == PAC_INSN_A {
            return PacMode::KeyA;
        }
        if *w == PAC_INSN_B {
            return PacMode::KeyB;
        }
    }
    PacMode::None
}

/// 把 16 字节的原始指令流（小端）解析成 4 条 u32，再识别 PAC。
pub fn detect_pac_from_bytes(bytes: &[u8]) -> PacMode {
    let mut words = [0u32; 4];
    for (i, chunk) in bytes.chunks_exact(4).take(4).enumerate() {
        words[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    detect_pac(&words)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_paciasp() {
        // paciasp; stp x29, x30, [sp, #-0x10]!
        let words = [0xd503233f, 0xa9bf7bfd, 0x910003fd, 0x00000000];
        assert_eq!(detect_pac(&words), PacMode::KeyA);
    }

    #[test]
    fn detects_pacibsp() {
        let words = [0xd503237f, 0xa9bf7bfd, 0x910003fd, 0x00000000];
        assert_eq!(detect_pac(&words), PacMode::KeyB);
    }

    #[test]
    fn detects_none_for_plain_prologue() {
        // stp x29, x30, [sp, #-0x30]!; mov x29, sp; ...
        let words = [0xa9bd7bfd, 0x910003fd, 0x00000000, 0x00000000];
        assert_eq!(detect_pac(&words), PacMode::None);
    }

    #[test]
    fn only_first_four_instructions_count() {
        let words = [0xa9bd7bfd, 0x910003fd, 0x00000000, 0x00000000, 0xd503233f];
        assert_eq!(detect_pac(&words), PacMode::None, "第 5 条不算入口 prologue");
    }

    #[test]
    fn key_a_wins_when_both_present() {
        let words = [0xd503233f, 0xd503237f, 0, 0];
        assert_eq!(detect_pac(&words), PacMode::KeyA);
    }

    #[test]
    fn parses_little_endian_bytes() {
        let bytes = [0x3f, 0x23, 0x03, 0xd5, 0xfd, 0x7b, 0xbf, 0xa9, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(detect_pac_from_bytes(&bytes), PacMode::KeyA);
    }

    #[test]
    fn short_buffer_is_safe() {
        assert_eq!(detect_pac_from_bytes(&[]), PacMode::None);
        assert_eq!(detect_pac_from_bytes(&[0x3f, 0x23]), PacMode::None);
    }

    #[test]
    fn labels() {
        assert_eq!(PacMode::None.label(), "None");
        assert_eq!(PacMode::KeyA.label(), "KeyA");
        assert_eq!(PacMode::KeyB.label(), "KeyB");
        assert!(!PacMode::None.needs_signing());
        assert!(PacMode::KeyB.needs_signing());
    }
}
