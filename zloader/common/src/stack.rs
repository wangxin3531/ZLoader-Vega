//! Build7：AArch64 帧指针链定位。
//!
//! 纯逻辑、可注入 `peek`，宿主单测能完整覆盖；loader 侧只在拿真实
//! `ptrace::read` 时把它当闭包传进来。

/// 有效地址掩码：PAC / TBI 会把标记写进高 16 位，比较前一律抹掉。
pub const LOW48: usize = usize::MAX >> 16; // 64 位 == 0x0000_FFFF_FFFF_FFFF；32 位仅占位，不参与 walk

/// 判断地址是否落在 `[lo, hi)` 内，比较前自动抹掉 PAC/TBI 高 16 位。
/// 区间缺失或非法时返回 false，绝不把 `None` 当成命中。
pub fn addr_in_range(addr: usize, range: Option<(usize, usize)>) -> bool {
    match range {
        Some((lo, hi)) if lo < hi => {
            let a = addr & LOW48;
            a >= lo && a < hi
        }
        _ => false,
    }
}

/// 清理 AArch64 `PSTATE.BTYPE`（bits [11:10]）。
///
/// ARMv9 的 BTI 会在间接跳转落点上检查 BTYPE；ptrace 写回 `pc` 时若保留
/// 内核/调试器带来的 BTYPE，可能让目标进程在合法落点上触发 BTI 异常。
/// 这里只清两位，保留 NZCV、DAIF、SSBS 等其余状态。
pub const fn clear_btype(pstate: u64) -> u64 {
    pstate & !(0b11u64 << 10)
}

#[inline]
fn valid_frame(fp: usize, stack_lo: usize, stack_hi: usize) -> bool {
    fp != 0
        && fp & 7 == 0
        && fp >= stack_lo
        && fp.checked_add(16).is_some_and(|end| end <= stack_hi)
}

/// 沿 x29 帧指针链找 `SpecializeCommon` 保存 LR 的栈槽，返回 `(lr_slot, orig_lr)`。
///
/// 这是兼容旧调用点的包装：栈上界沿用历史上的 `sp + 16 KB`。loader 的真实
/// 调用应使用 `walk_spec_lr_bounded`，并把 `/proc/<pid>/maps` 里当前 `sp`
/// 所在的可读写栈区间传进来，避免固定窗口跨过 Guard Page。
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
    walk_spec_lr_bounded(peek, sp, fp, lr, lo, hi, sp, sp.saturating_add(16 * 1024))
}

/// 带真实栈区间约束的帧指针链 walk。
///
/// `stack_lo..stack_hi` 必须来自 `/proc/<pid>/maps` 中包含当前 `sp` 的 `rw`
/// 映射。每次读 `fp` / `fp + 8` 前都校验：8 字节对齐、严格落在区间内、
/// 读 16 字节不越过区间末端；帧指针只能单调递增，最多 8 帧。任何一条
/// 不满足立即返回 `None`，绝不越界读，也绝不进入循环。
// 参数已按调用点固定约定展开，保持显式传参避免叠加临时结构体。
#[allow(clippy::too_many_arguments)]
pub fn walk_spec_lr_bounded<F>(
    peek: F,
    sp: usize,
    fp: usize,
    lr: usize,
    lo: usize,
    hi: usize,
    stack_lo: usize,
    stack_hi: usize,
) -> Option<(usize, usize)>
where
    F: Fn(usize) -> Option<u64>,
{
    if stack_lo >= stack_hi || sp < stack_lo || sp >= stack_hi {
        return None;
    }

    let in_spec = |a: usize| {
        let a = a & LOW48;
        lo < hi && a >= lo && a < hi
    };

    // 情况 1：当前 LR 已在 SpecializeCommon 内（setresuid 叶子包装常见），
    // 此时 x29 就是 SpecializeCommon 的帧。
    if in_spec(lr) && valid_frame(fp, stack_lo, stack_hi) {
        let slot = fp.checked_add(8)?;
        let orig = peek(slot)? as usize;
        if orig != 0 && !in_spec(orig) {
            return Some((slot, orig));
        }
        return None;
    }

    // 情况 2：向上走帧链，找"返回地址落在 SpecializeCommon 内"的那一帧；
    // 它保存的 parent 才是 SpecializeCommon 的帧。
    let mut cur = fp;
    let mut prev = 0usize;
    for _ in 0..8 {
        if !valid_frame(cur, stack_lo, stack_hi) {
            return None;
        }
        if prev != 0 && cur <= prev {
            return None;
        }
        let slot = cur.checked_add(8)?;
        let parent = peek(cur)? as usize;
        let ret = peek(slot)? as usize;
        if in_spec(ret) {
            if !valid_frame(parent, stack_lo, stack_hi) || parent <= cur {
                return None;
            }
            let orig_slot = parent.checked_add(8)?;
            let orig = peek(orig_slot)? as usize;
            if orig == 0 || in_spec(orig) {
                return None;
            }
            return Some((orig_slot, orig));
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

    /// 正常链：使用真实栈区间也能命中父帧。
    #[test]
    fn bounded_normal_chain() {
        let stack_lo = 0x7f00_0000_0000usize;
        let stack_hi = stack_lo + 0x4000;
        let sp = stack_lo + 0x1000;
        let fp_cur = stack_lo + 0x1200;
        let fp_spec = stack_lo + 0x1280;
        let lo = 0x7000_0000_0000usize;
        let hi = lo + 0x80;
        let orig = 0x6000_0000_abcdusize;
        let m = mem(&[
            (fp_cur, fp_spec as u64),
            (fp_cur + 8, (lo + 0x44) as u64),
            (fp_spec + 8, orig as u64),
        ]);
        assert_eq!(
            walk_spec_lr_bounded(|a| m.get(&a).copied(), sp, fp_cur, 0x5000_0000_0001, lo, hi, stack_lo, stack_hi),
            Some((fp_spec + 8, orig))
        );
    }

    /// 越界 fp：低于 stack_lo、以及读 16 字节越过 stack_hi，都必须拒绝。
    #[test]
    fn bounded_rejects_fp_outside_stack() {
        let stack_lo = 0x7f00_0000_0000usize;
        let stack_hi = stack_lo + 0x2000;
        let sp = stack_lo + 0x800;
        let lo = 0x7000_0000_0000usize;
        let hi = lo + 0x40;

        assert!(walk_spec_lr_bounded(|_| Some(0), sp, stack_lo - 8, 0x5000_0000_0001, lo, hi, stack_lo, stack_hi).is_none());
        assert!(walk_spec_lr_bounded(|_| Some(0), sp, stack_hi - 8, 0x5000_0000_0001, lo, hi, stack_lo, stack_hi).is_none());
    }

    /// 非对齐 fp：8 字节对齐校验必须生效，且不能调用 peek。
    #[test]
    fn bounded_rejects_unaligned_without_peek() {
        let stack_lo = 0x7f00_0000_0000usize;
        let stack_hi = stack_lo + 0x2000;
        let sp = stack_lo + 0x800;
        let lo = 0x7000_0000_0000usize;
        let hi = lo + 0x40;
        assert!(walk_spec_lr_bounded(|_| panic!("peek must not run"), sp, sp + 1, 0x5000_0000_0001, lo, hi, stack_lo, stack_hi).is_none());
    }

    /// 循环指针：parent 指回当前帧时必须终止。
    #[test]
    fn bounded_rejects_cycle() {
        let stack_lo = 0x7f00_0000_0000usize;
        let stack_hi = stack_lo + 0x2000;
        let sp = stack_lo + 0x800;
        let fp = stack_lo + 0x900;
        let lo = 0x7000_0000_0000usize;
        let hi = lo + 0x40;
        let m = mem(&[(fp, fp as u64), (fp + 8, 0x6000_0000_0001u64)]);
        assert!(walk_spec_lr_bounded(|a| m.get(&a).copied(), sp, fp, 0x5000_0000_0001, lo, hi, stack_lo, stack_hi).is_none());
    }

    /// BTYPE 只清 bits [11:10]，其余 PSTATE 位保持不变。
    #[test]
    fn clear_btype_only_clears_bits_10_11() {
        assert_eq!(clear_btype(0xffff_ffff_ffff_ffff), 0xffff_ffff_ffff_f3ff);
        assert_eq!(clear_btype(0x0000_0000_0000_0c00), 0);
        assert_eq!(clear_btype(0x0000_0000_0000_0400), 0);
        assert_eq!(clear_btype(0x0000_0000_0000_0800), 0);
        assert_eq!(clear_btype(0x0000_0000_0000_0000), 0);
        assert_eq!(clear_btype(0xF000_0000_0000_0C05), 0xF000_0000_0000_0005);
    }
    #[test]
    fn addr_in_range_handles_pac_tbi_and_edges() {
        let lo = 0x0000_7000_0000_0000usize;
        let hi = lo + 0x2000;
        assert!(addr_in_range(lo, Some((lo, hi))));
        assert!(addr_in_range(lo + 0x1fff, Some((lo, hi))));
        assert!(!addr_in_range(hi, Some((lo, hi))));
        assert!(!addr_in_range(lo - 1, Some((lo, hi))));
        assert!(!addr_in_range(lo, None));
        assert!(!addr_in_range(lo, Some((hi, lo))));

        // PAC/TBI 高 16 位 tag：掩码后仍应命中。
        let tagged_lo = 0x0000_7000_0000_0000usize | 0x0001_0000_0000_0000usize;
        let tagged_mid = 0x0000_7000_0000_0800usize | 0x00ff_0000_0000_0000usize;
        assert!(addr_in_range(tagged_lo, Some((lo, hi))));
        assert!(addr_in_range(tagged_mid, Some((lo, hi))));
    }

}
