//! Build7：AArch64 帧指针链定位。
//!
//! 纯逻辑、可注入 `peek`，宿主单测能完整覆盖；loader 侧只在拿真实
//! `ptrace::read` 时把它当闭包传进来。

/// 有效地址掩码：PAC / TBI 会把标记写进高 16 位，比较前一律抹掉。
pub const LOW48: usize = usize::MAX >> 16; // 64 位 == 0x0000_FFFF_FFFF_FFFF；32 位仅占位，不参与 walk

/// 沿 x29 帧指针链找 `SpecializeCommon` 保存 LR 的栈槽，返回 `(lr_slot, orig_lr)`。
///
/// 逐帧校验：fp 8 字节对齐、落在 `[sp, sp+16KB]`、单调递增，最多 8 帧；
/// 任何一条不满足立即返回 `None`，不会越界读也不会死循环。
pub fn walk_spec_lr<F>(
    peek: F,
    sp: usize,
    fp: usize,
    lr: usize,
    lo: usize,
    hi: usize,
) -> Option<(usize, usize)>
where
    F: Fn(usize) -> Option<u64>,
{
    let in_spec = |a: usize| {
        let a = a & LOW48;
        a >= lo && a < hi
    };

    // 情况 1：当前 LR 已在 SpecializeCommon 内（setresuid 叶子包装常见），
    // 此时 x29 就是 SpecializeCommon 的帧。
    if in_spec(lr) && fp != 0 {
        let orig = peek(fp.wrapping_add(8))? as usize;
        if orig != 0 && !in_spec(orig) {
            return Some((fp.wrapping_add(8), orig));
        }
        return None;
    }

    // 情况 2：向上走帧链，找"返回地址落在 SpecializeCommon 内"的那一帧；
    // 它保存的 parent 才是 SpecializeCommon 的帧。
    let max_fp = sp.saturating_add(16 * 1024);
    let mut cur = fp;
    let mut prev = 0usize;
    for _ in 0..8 {
        if cur == 0 || cur & 7 != 0 || cur < sp || cur > max_fp {
            return None;
        }
        if prev != 0 && cur <= prev {
            return None;
        }
        let parent = peek(cur)? as usize;
        let ret = peek(cur.wrapping_add(8))? as usize;
        if in_spec(ret) {
            let fp_spec = parent;
            if fp_spec == 0 || fp_spec & 7 != 0 || fp_spec < sp || fp_spec > max_fp {
                return None;
            }
            let orig = peek(fp_spec.wrapping_add(8))? as usize;
            if orig == 0 || in_spec(orig) {
                return None;
            }
            return Some((fp_spec.wrapping_add(8), orig));
        }
        prev = cur;
        cur = parent;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn mem(pairs: &[(usize, u64)]) -> HashMap<usize, u64> {
        pairs.iter().copied().collect()
    }

    /// 情况 1：LR 已在 SpecializeCommon 区间（setresuid 叶子包装），直接取 x29 帧的 LR 槽。
    #[test]
    fn leaf_lr_inside_spec_uses_x29() {
        let sp = 0x7f00_0000_1000usize;
        let fp = sp + 0x10;
        let lo = 0x7000_0000_0000usize;
        let hi = lo + 0x40;
        let orig = 0x6000_0000_1234usize;
        let m = mem(&[(fp + 8, orig as u64)]);
        let peek = |a: usize| m.get(&a).copied();

        assert_eq!(walk_spec_lr(peek, sp, fp, lo + 0x20, lo, hi), Some((fp + 8, orig)));
    }

    /// 情况 2：嵌套 1 帧 —— 当前帧的返回地址落在 SpecializeCommon 内，父帧才是 spec 帧。
    #[test]
    fn nested_one_frame_walks_to_parent() {
        let sp = 0x7f00_0000_1000usize;
        let fp_cur = sp + 0x20;
        let fp_spec = sp + 0x50;
        let lo = 0x7000_0000_0000usize;
        let hi = lo + 0x80;
        let orig = 0x6000_0000_4455usize;
        let m = mem(&[
            (fp_cur, fp_spec as u64),
            (fp_cur + 8, (lo + 0x44) as u64),
            (fp_spec + 8, orig as u64),
        ]);
        let peek = |a: usize| m.get(&a).copied();

        assert_eq!(
            walk_spec_lr(peek, sp, fp_cur, 0x5000_0000_0001, lo, hi),
            Some((fp_spec + 8, orig))
        );
    }

    /// 边界保护：非对齐、低于 sp、越出 16 KB、成环，一律 None。
    #[test]
    fn rejects_unaligned_out_of_range_and_cycle() {
        let sp = 0x7f00_0000_1000usize;
        let lo = 0x7000_0000_0000usize;
        let hi = lo + 0x80;

        let m = mem(&[(sp + 0x11, sp as u64)]);
        assert!(walk_spec_lr(|a| m.get(&a).copied(), sp, sp + 0x11, 0x5000_0000_0001, lo, hi).is_none());
        assert!(walk_spec_lr(|_| Some(0), sp, sp - 0x8, 0x5000_0000_0001, lo, hi).is_none());
        assert!(walk_spec_lr(|_| Some(0), sp, sp + 0x5000, 0x5000_0000_0001, lo, hi).is_none());

        let fp = sp + 0x20;
        let m2 = mem(&[(fp, fp as u64), (fp + 8, 0x6000_0000_0001u64)]);
        assert!(walk_spec_lr(|a| m2.get(&a).copied(), sp, fp, 0x5000_0000_0001, lo, hi).is_none());
    }

    /// 命中 spec 但原返回地址仍在 spec 内 → 视为不可用，返回 None。
    #[test]
    fn rejects_orig_lr_still_inside_spec() {
        let sp = 0x7f00_0000_1000usize;
        let fp = sp + 0x10;
        let lo = 0x7000_0000_0000usize;
        let hi = lo + 0x40;
        let m = mem(&[(fp + 8, (lo + 0x10) as u64)]);
        assert!(walk_spec_lr(|a| m.get(&a).copied(), sp, fp, lo + 0x20, lo, hi).is_none());
    }
}
