//! AArch64 inline hook：前 4 条指令完整重定位、链式挂钩与跳板生命周期。
//!
//! 纯编码/解码与链式状态机在所有宿主架构上可编译并单测；真正改内存的
//! 路径在 Linux 上运行（Android AArch64 生产与 x86_64 宿主单测共用同一实现，
//! 宿主测试只写伪造 AArch64 字节、不执行跳板）。

use std::collections::HashMap;
use std::ffi::{c_int, c_void};
use std::sync::Mutex;

use crate::zn_api::{ZN_FAILED, ZN_SUCCESS};

// ---------------------------------------------------------------------------
// AArch64 指令编码/重定位
// ---------------------------------------------------------------------------

const NOP: u32 = 0xD503_201F;
const BR_X16: u32 = 0xD61F_0200;
const BLR_X16: u32 = 0xD63F_0200;
const LDR_X16_LIT: u32 = 0x5800_0010;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RelocError {
    Alignment,
    BranchIntoPatchWindow { index: usize, target: usize },
    LiteralIntoPatchWindow { index: usize, target: usize },
    BtiConflict { index: usize, word: u32 },
    UnsupportedEncoding { index: usize, word: u32 },
    PoolRange,
    TooLarge,
}

#[derive(Default)]
struct Emitter {
    code: Vec<u8>,
    fixups: Vec<(usize, u64)>,
}

impl Emitter {
    fn emit(&mut self, word: u32) {
        self.code.extend_from_slice(&word.to_le_bytes());
    }

    fn pos(&self) -> usize {
        self.code.len()
    }

    /// `LDR Xt, #literal`；literal 地址在收尾统一落入池并回填 imm19。
    fn emit_ldr_rt_lit(&mut self, rt: u32, value: u64) {
        let off = self.pos();
        self.emit(0x5800_0000 | ((rt & 31) << 0));
        self.fixups.push((off, value));
    }

    fn emit_ldr_x16_lit(&mut self, value: u64) {
        self.emit_ldr_rt_lit(16, value);
    }

    fn emit_abs_br(&mut self, target: usize) {
        self.emit_ldr_x16_lit(target as u64);
        self.emit(BR_X16);
    }

    fn emit_abs_blr(&mut self, target: usize) {
        self.emit_ldr_x16_lit(target as u64);
        self.emit(BLR_X16);
    }

    /// 收尾：跳回 `target + 16`，再补 literal pool 并回填每条伪 LDR。
    fn finish(mut self, target: usize) -> Result<Vec<u8>, RelocError> {
        while self.code.len() % 8 != 0 {
            self.emit(NOP);
        }
        // LDR x16, #8 ; BR x16 ; .quad target + 16
        let jump_off = self.pos();
        let ldr = LDR_X16_LIT | ((2u32) << 5); // imm19=2 => +8
        self.emit(ldr);
        self.emit(BR_X16);
        self.code.extend_from_slice(&((target.wrapping_add(16)) as u64).to_le_bytes());

        let fixups = self.fixups.clone();
        for (insn_off, value) in fixups {
            while self.code.len() % 8 != 0 {
                self.emit(NOP);
            }
            let lit_off = self.pos();
            let delta = lit_off as isize - insn_off as isize;
            if delta < 0 || delta % 4 != 0 {
                return Err(RelocError::PoolRange);
            }
            let imm19 = delta / 4;
            if imm19 < 0 || imm19 >= (1 << 19) {
                return Err(RelocError::PoolRange);
            }
            let old = u32::from_le_bytes(
                self.code[insn_off..insn_off + 4].try_into().unwrap(),
            );
            let rt = old & 31;
            let full = (LDR_X16_LIT & !31) | (((imm19 as u32) & 0x7_ffff) << 5) | (rt & 31);
            self.code[insn_off..insn_off + 4].copy_from_slice(&full.to_le_bytes());
            self.code.extend_from_slice(&value.to_le_bytes());
        }
        let _ = jump_off;
        if self.code.len() > 4096 {
            return Err(RelocError::TooLarge);
        }
        Ok(self.code)
    }
}

fn sign_extend(v: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    (((v as u64) << shift) as i64) >> shift
}

fn pc_rel(pc: usize, imm_words: i64) -> usize {
    (pc as i64).wrapping_add(imm_words.wrapping_mul(4)) as usize
}

fn is_bti(word: u32) -> bool {
    // bti / bti c / bti j / bti jc：HINT #32..#35 的 BTYPE 变体。
    (word & 0xFFFF_FF3F) == 0xD503_241F || word == 0xD503_245F
        || word == 0xD503_249F || word == 0xD503_24DF
}

fn branch_target(word: u32, pc: usize) -> Option<usize> {
    // B / BL
    if word & 0xFC00_0000 == 0x1400_0000 || word & 0xFC00_0000 == 0x9400_0000 {
        let imm = sign_extend(word & 0x03FF_FFFF, 26);
        return Some(pc_rel(pc, imm));
    }
    // B.cond（bit4 必须为 0）
    if word & 0xFF00_0000 == 0x5400_0000 && word & 0x10 == 0 {
        let imm = sign_extend((word >> 5) & 0x7_FFFF, 19);
        return Some(pc_rel(pc, imm));
    }
    // CBZ / CBNZ
    if word & 0x7F00_0000 == 0x3400_0000 || word & 0x7F00_0000 == 0x3500_0000 {
        let imm = sign_extend((word >> 5) & 0x7_FFFF, 19);
        return Some(pc_rel(pc, imm));
    }
    // TBZ / TBNZ
    if word & 0x7F00_0000 == 0x3600_0000 || word & 0x7F00_0000 == 0x3700_0000 {
        let imm = sign_extend((word >> 5) & 0x3FFF, 14);
        return Some(pc_rel(pc, imm));
    }
    None
}

fn literal_target(word: u32, pc: usize) -> Option<(bool, u32, usize)> {
    // 通用 LDR literal 与 SIMD LDR literal 共用 bits29:24=011000，V 位区分。
    if word & 0x3B00_0000 != 0x1800_0000 {
        return None;
    }
    let opc = (word >> 30) & 3;
    let v = (word >> 26) & 1 != 0;
    let imm = sign_extend((word >> 5) & 0x7_FFFF, 19);
    Some((v, opc, pc_rel(pc, imm)))
}

fn undefined_encoding_err(index: usize, word: u32) -> RelocError {
    RelocError::UnsupportedEncoding { index, word }
}

/// 重定位前 4 条指令，返回完整 trampoline 字节码（含返回 `target+16` 与 literal pool）。
pub(crate) fn relocate_entry(orig: [u32; 4], target: usize) -> Result<Vec<u8>, RelocError> {
    if target & 3 != 0 {
        return Err(RelocError::Alignment);
    }
    for (i, &word) in orig.iter().enumerate() {
        if is_bti(word) {
            // 目标入口的 BTI landing pad 若被 LDR/BR 覆盖会破坏间接分支约束；
            // 跳板里的 BTI 也不能替代原入口的 landing pad。
            return Err(RelocError::BtiConflict { index: i, word });
        }
    }
    let end = target.wrapping_add(16);
    for (i, &word) in orig.iter().enumerate() {
        let pc = target.wrapping_add(i * 4);
        if let Some(t) = branch_target(word, pc) {
            if t >= target && t < end {
                return Err(RelocError::BranchIntoPatchWindow { index: i, target: t });
            }
        }
        if let Some((_, _, t)) = literal_target(word, pc) {
            if t >= target && t < end {
                return Err(RelocError::LiteralIntoPatchWindow { index: i, target: t });
            }
        }
    }

    let mut e = Emitter::default();
    for (i, &word) in orig.iter().enumerate() {
        let pc = target.wrapping_add(i * 4);

        // ADR / ADRP
        let adr_op = word & 0x9F00_0000;
        if adr_op == 0x1000_0000 || adr_op == 0x9000_0000 {
            let rd = word & 31;
            let immlo = ((word >> 29) & 3) as u32;
            let immhi = (word >> 5) & 0x7_FFFF;
            let imm21 = (immhi << 2) | immlo;
            let simm = sign_extend(imm21, 21);
            let value = if adr_op == 0x9000_0000 {
                // ADRP：基于 4KB 对齐的 PC 页再左移 12。
                (pc & !0xFFFusize).wrapping_add((simm as isize).wrapping_shl(12) as usize)
            } else {
                (pc as isize).wrapping_add(simm as isize) as usize
            };
            e.emit_ldr_rt_lit(rd, value as u64);
            continue;
        }

        // B / BL
        if word & 0xFC00_0000 == 0x1400_0000 || word & 0xFC00_0000 == 0x9400_0000 {
            let imm = sign_extend(word & 0x03FF_FFFF, 26);
            let t = pc_rel(pc, imm);
            if word & 0xFC00_0000 == 0x9400_0000 {
                e.emit_abs_blr(t);
            } else {
                e.emit_abs_br(t);
            }
            continue;
        }

        // B.cond：反转条件，不成立跳过 2 条指令（LDR+BR）继续执行后续跳板指令。
        if word & 0xFF00_0000 == 0x5400_0000 && word & 0x10 == 0 {
            let cond = word & 0xF;
            let imm = sign_extend((word >> 5) & 0x7_FFFF, 19);
            let t = pc_rel(pc, imm);
            // 跳桩占 2 条指令（8 字节），B.cond 位于桩前 4 字节，故 imm19=3。
            let skip_not_taken = 0x5400_0000 | (3u32 << 5) | ((cond ^ 1) & 0xF);
            e.emit(skip_not_taken);
            e.emit_abs_br(t);
            continue;
        }

        // CBZ / CBNZ：反转 op 位，若原条件不成立则跳过 8 字节的绝对跳桩。
        if word & 0x7F00_0000 == 0x3400_0000 || word & 0x7F00_0000 == 0x3500_0000 {
            let imm = sign_extend((word >> 5) & 0x7_FFFF, 19);
            let t = pc_rel(pc, imm);
            let flipped = word ^ (1 << 24);
            let skip = (flipped & !(0x7_FFFFu32 << 5)) | (3u32 << 5);
            e.emit(skip);
            e.emit_abs_br(t);
            continue;
        }

        // TBZ / TBNZ：反转 op 位并缩短 imm14，跳过 8 字节跳桩。
        if word & 0x7F00_0000 == 0x3600_0000 || word & 0x7F00_0000 == 0x3700_0000 {
            let imm = sign_extend((word >> 5) & 0x3FFF, 14);
            let t = pc_rel(pc, imm);
            let flipped = word ^ (1 << 24);
            let skip = (flipped & !(0x3FFFu32 << 5)) | (3u32 << 5);
            e.emit(skip);
            e.emit_abs_br(t);
            continue;
        }

        // LDR literal（通用 / SIMD）
        if let Some((v, opc, t)) = literal_target(word, pc) {
            let rt = word & 31;
            let load = match (v, opc) {
                (false, 0) => 0xB940_0000u32, // LDR Wt, [X16]
                (false, 1) => 0xF940_0000u32, // LDR Xt, [X16]
                (false, 2) => 0xB980_0000u32, // LDRSW Xt, [X16]
                (true, 0) => 0xBD40_0000u32,  // LDR St, [X16]
                (true, 1) => 0xFD40_0000u32,  // LDR Dt, [X16]
                (true, 2) => 0x3DC0_0000u32,  // LDR Qt, [X16]
                _ => return Err(undefined_encoding_err(i, word)),
            };
            e.emit_ldr_x16_lit(t as u64);
            e.emit(load | (16 << 5) | rt);
            continue;
        }

        // 非 PC 相对普通指令：按原样搬入跳板。
        e.emit(word);
    }
    e.finish(target)
}

/// 生成覆盖目标前 16 字节的绝对跳转：`LDR x16, #8; BR x16; .quad hook`。
pub(crate) fn entry_patch(hook: usize) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&(LDR_X16_LIT | (2u32 << 5)).to_le_bytes());
    out[4..8].copy_from_slice(&BR_X16.to_le_bytes());
    out[8..16].copy_from_slice(&(hook as u64).to_le_bytes());
    out
}

// ---------------------------------------------------------------------------
// 内存页、缓存维护与链式管理
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HookError {
    Null,
    BadTarget,
    DuplicateOtherHook,
    Reloc(RelocError),
    MapFailed,
    ProtectFailed,
    Missing,
}

struct Chain {
    original_bytes: [u8; 16],
    tramp: usize,
    page_len: usize,
    prot: c_int,
    /// 安装顺序：[hook1, hook2, ...]；入口始终指向最后一个（最新）hook。
    hooks: Vec<usize>,
}

static CHAINS: Mutex<Option<HashMap<usize, Chain>>> = Mutex::new(None);

#[cfg(target_arch = "aarch64")]
unsafe fn flush_icache(addr: usize, len: usize) {
    if len == 0 {
        return;
    }
    let ctr: u64;
    std::arch::asm!("mrs {}, ctr_el0", out(reg) ctr);
    let dmin = (4u64 << (ctr & 0xF)).max(4) as usize;
    let imin = (4u64 << ((ctr >> 16) & 0xF)).max(4) as usize;
    let end = addr.saturating_add(len);

    let mut p = addr & !(dmin.saturating_sub(1));
    while p < end {
        std::arch::asm!("dc cvau, {}", in(reg) p);
        p = p.saturating_add(dmin);
    }
    std::arch::asm!("dsb ish");

    let mut p = addr & !(imin.saturating_sub(1));
    while p < end {
        std::arch::asm!("ic ivau, {}", in(reg) p);
        p = p.saturating_add(imin);
    }
    std::arch::asm!("dsb ish");
    std::arch::asm!("isb");
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn flush_icache(_addr: usize, _len: usize) {}

#[cfg(unix)]
unsafe fn page_region(addr: usize) -> Option<(usize, usize, c_int)> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    for line in maps.lines() {
        let mut it = line.split_whitespace();
        let (Some(range), Some(perms)) = (it.next(), it.next()) else { continue };
        let Some((s, e)) = range.split_once('-') else { continue };
        let (Ok(s), Ok(e)) = (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16)) else { continue };
        if addr < s || addr >= e {
            continue;
        }
        let b = perms.as_bytes();
        let mut prot = 0;
        if b.first() == Some(&b'r') { prot |= libc::PROT_READ; }
        if b.get(1) == Some(&b'w') { prot |= libc::PROT_WRITE; }
        if b.get(2) == Some(&b'x') { prot |= libc::PROT_EXEC; }
        return Some((s, e, prot));
    }
    None
}

#[cfg(unix)]
fn page_bounds(addr: usize, len: usize) -> (usize, usize) {
    let ps = common::conceal::page_size().max(4096);
    let start = addr & !(ps - 1);
    let end = (addr.saturating_add(len).saturating_add(ps - 1)) & !(ps - 1);
    (start, end)
}

/// 只对覆盖目标 16 字节的页临时加 PROT_WRITE，写完立即还原原 prot。
#[cfg(unix)]
unsafe fn write_target_bytes(
    target: usize,
    bytes: &[u8],
    orig_prot: c_int,
) -> Result<(), HookError> {
    let (start, end) = page_bounds(target, bytes.len());
    let len = end - start;
    if libc::mprotect(start as *mut c_void, len, orig_prot | libc::PROT_WRITE) != 0 {
        return Err(HookError::ProtectFailed);
    }
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), target as *mut u8, bytes.len());
    let rc = libc::mprotect(start as *mut c_void, len, orig_prot);
    flush_icache(target, bytes.len());
    if rc != 0 {
        return Err(HookError::ProtectFailed);
    }
    Ok(())
}

#[cfg(unix)]
unsafe fn patch_entry(target: usize, chain: &Chain, hook: usize) -> Result<(), HookError> {
    let patch = entry_patch(hook);
    // 再次读取映射权限，确保复用链时还原的是当前页的准确 prot。
    let (_, _, prot) = page_region(target).ok_or(HookError::BadTarget)?;
    let _ = chain;
    write_target_bytes(target, &patch, prot)
}

#[cfg(unix)]
unsafe fn alloc_trampoline(code: &[u8]) -> Result<(usize, usize), HookError> {
    let ps = common::conceal::page_size().max(4096);
    if code.len() > ps {
        return Err(HookError::Reloc(RelocError::TooLarge));
    }
    let page = libc::mmap(
        std::ptr::null_mut(),
        ps,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        -1,
        0,
    );
    if page == libc::MAP_FAILED {
        return Err(HookError::MapFailed);
    }
    std::ptr::copy_nonoverlapping(code.as_ptr(), page as *mut u8, code.len());
    if libc::mprotect(page, ps, libc::PROT_READ | libc::PROT_EXEC) != 0 {
        libc::munmap(page, ps);
        return Err(HookError::ProtectFailed);
    }
    flush_icache(page as usize, code.len());
    Ok((page as usize, ps))
}

fn hook_err_rc(e: &HookError) -> c_int {
    let msg = match e {
        HookError::Reloc(RelocError::BtiConflict { index, word }) => {
            format!("inlineHook: BTI landing pad 冲突 index={index} word={word:#010x}")
        }
        HookError::Reloc(RelocError::BranchIntoPatchWindow { index, target }) => {
            format!("inlineHook: 分支落点位于被覆盖窗口 index={index} target={target:#x}")
        }
        HookError::Reloc(RelocError::LiteralIntoPatchWindow { index, target }) => {
            format!("inlineHook: literal 命中被覆盖窗口 index={index} target={target:#x}")
        }
        HookError::Reloc(RelocError::UnsupportedEncoding { index, word }) => {
            format!("inlineHook: 不支持的 PC 相对编码 index={index} word={word:#010x}")
        }
        other => format!("inlineHook: {other:?}"),
    };
    crate::abi::trace_api(&msg);
    ZN_FAILED
}

/// 安装或追加一层 hook。返回值：0 成功，非 0 失败。
#[cfg(unix)]
pub(crate) unsafe fn inline_hook_impl(
    target: usize,
    hook: usize,
    original: *mut *mut c_void,
) -> c_int {
    if target == 0 || hook == 0 || original.is_null() {
        return ZN_FAILED;
    }
    let mut map_guard = match CHAINS.lock() {
        Ok(g) => g,
        Err(_) => return ZN_FAILED,
    };
    let map = map_guard.get_or_insert_with(HashMap::new);

    if let Some(chain) = map.get_mut(&target) {
        if let Some(&top) = chain.hooks.last() {
            if top == hook {
                // 重复安装同一 hook 幂等；original 回填同链上一层。
                let prev = chain.hooks.len().checked_sub(2)
                    .map(|i| chain.hooks[i])
                    .unwrap_or(chain.tramp);
                *original = prev as *mut c_void;
                return ZN_SUCCESS;
            }
            if chain.hooks.contains(&hook) {
                return ZN_FAILED;
            }
            let prev = top;
            chain.hooks.push(hook);
            if let Err(e) = patch_entry(target, chain, hook) {
                chain.hooks.pop();
                return hook_err_rc(&e);
            }
            *original = prev as *mut c_void;
            return ZN_SUCCESS;
        }
        return ZN_FAILED;
    }

    let (region_start, region_end, prot) = match page_region(target) {
        Some(v) => v,
        None => {
            drop(map_guard);
            return ZN_FAILED;
        }
    };
    let _ = region_start;
    if target & 3 != 0 || region_end.saturating_sub(target) < 16 {
        abi_log_bad_target(target);
        return ZN_FAILED;
    }

    let mut old_bytes = [0u8; 16];
    std::ptr::copy_nonoverlapping(target as *const u8, old_bytes.as_mut_ptr(), 16);
    if old_bytes.iter().all(|&b| b == 0) {
        // 全零页/未初始化入口不可打补丁，否则会把 UDF 当成普通指令搬走。
        crate::abi::trace_api(&format!("inlineHook: target={target:#x} 前 16 字节全零，拒绝"));
        drop(map_guard);
        return ZN_FAILED;
    }
    let mut words = [0u32; 4];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u32::from_le_bytes(old_bytes[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let code = match relocate_entry(words, target) {
        Ok(c) => c,
        Err(e) => {
            drop(map_guard);
            return hook_err_rc(&HookError::Reloc(e));
        }
    };
    let (tramp, page_len) = match alloc_trampoline(&code) {
        Ok(v) => v,
        Err(e) => {
            drop(map_guard);
            return hook_err_rc(&e);
        }
    };

    let mut chain = Chain {
        original_bytes: old_bytes,
        tramp,
        page_len,
        prot,
        hooks: vec![hook],
    };
    if let Err(e) = patch_entry(target, &chain, hook) {
        libc::munmap(tramp as *mut c_void, page_len);
        chain.tramp = 0;
        return hook_err_rc(&e);
    }
    map.insert(target, chain);
    *original = tramp as *mut c_void;
    ZN_SUCCESS
}

fn abi_log_bad_target(target: usize) {
    crate::abi::trace_api(&format!("inlineHook: target={target:#x} 未对齐或不足 16 字节"));
}

/// 摘除最新一层 hook；仅当链空时恢复原始 16 字节并 munmap 跳板。
#[cfg(unix)]
pub(crate) unsafe fn inline_unhook_impl(target: usize) -> c_int {
    if target == 0 {
        return ZN_FAILED;
    }
    let mut map_guard = match CHAINS.lock() {
        Ok(g) => g,
        Err(_) => return ZN_FAILED,
    };
    let Some(map) = map_guard.as_mut() else { return ZN_FAILED };
    let Some(chain) = map.get_mut(&target) else { return ZN_FAILED };
    let popped = match chain.hooks.pop() {
        Some(h) => h,
        None => return ZN_FAILED,
    };

    if let Some(&new_top) = chain.hooks.last() {
        let (_, _, prot) = match page_region(target) {
            Some(v) => v,
            None => {
                chain.hooks.push(popped);
                return ZN_FAILED;
            }
        };
        let _ = prot;
        if let Err(e) = patch_entry(target, chain, new_top) {
            chain.hooks.push(popped);
            return hook_err_rc(&e);
        }
        return ZN_SUCCESS;
    }

    // 链空：恢复原始字节；失败则回滚 hook 栈且绝不释放跳板。
    let (_, _, prot) = match page_region(target) {
        Some(v) => v,
        None => {
            chain.hooks.push(popped);
            return ZN_FAILED;
        }
    };
    let _ = prot;
    let bytes = chain.original_bytes;
    if let Err(e) = write_target_bytes(target, &bytes, chain.prot) {
        chain.hooks.push(popped);
        return hook_err_rc(&e);
    }
    let tramp = chain.tramp;
    let len = chain.page_len;
    let _ = chain;
    map.remove(&target);
    libc::munmap(tramp as *mut c_void, len);
    ZN_SUCCESS
}

/// 供公共 API 在 AArch64 生产/宿主测试入口调用。
#[cfg(unix)]
pub(crate) unsafe fn hook_entry(
    target: *mut c_void,
    addr: *mut c_void,
    original: *mut *mut c_void,
) -> c_int {
    inline_hook_impl(target as usize, addr as usize, original)
}

#[cfg(unix)]
pub(crate) unsafe fn unhook_entry(target: *mut c_void) -> c_int {
    inline_unhook_impl(target as usize)
}

#[cfg(not(unix))]
pub(crate) unsafe fn hook_entry(
    _target: *mut c_void,
    _addr: *mut c_void,
    _original: *mut *mut c_void,
) -> c_int {
    ZN_FAILED
}

#[cfg(not(unix))]
pub(crate) unsafe fn unhook_entry(_target: *mut c_void) -> c_int {
    ZN_FAILED
}

// ---------------------------------------------------------------------------
// 单测（宿主 x86_64 可跑：只生成/搬运 AArch64 字节，不执行跳板）
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn le_words(code: &[u8]) -> Vec<u32> {
        code.chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect()
    }

    fn lit_value_at(code: &[u8], insn_off: usize) -> u64 {
        let w = u32::from_le_bytes(code[insn_off..insn_off + 4].try_into().unwrap());
        assert_eq!(w & 0x3F00_0000, 0x1800_0000, "not LDR literal: {w:#010x}");
        let imm19 = ((w >> 5) & 0x7FFFF) as i32;
        let imm19 = if imm19 & 0x40000 != 0 { imm19 | !0x7FFFF } else { imm19 };
        let lit_off = (insn_off as isize + imm19 as isize * 4) as usize;
        u64::from_le_bytes(code[lit_off..lit_off + 8].try_into().unwrap())
    }

    fn enc_adr(rd: u32, delta: i64) -> u32 {
        let imm = ((delta as i32) & 0x1F_FFFF) as u32;
        let immlo = imm & 3;
        let immhi = (imm >> 2) & 0x7FFFF;
        0x1000_0000 | (immlo << 29) | (immhi << 5) | (rd & 31)
    }

    fn enc_adrp(rd: u32, page_delta: i64) -> u32 {
        let imm = ((page_delta >> 12) as i32 & 0x1F_FFFF) as u32;
        let immlo = imm & 3;
        let immhi = (imm >> 2) & 0x7FFFF;
        0x9000_0000 | (immlo << 29) | (immhi << 5) | (rd & 31)
    }

    fn enc_b(delta: i64) -> u32 {
        0x1400_0000 | (((delta / 4) as i32 as u32) & 0x03FF_FFFF)
    }

    fn enc_bl(delta: i64) -> u32 {
        0x9400_0000 | (((delta / 4) as i32 as u32) & 0x03FF_FFFF)
    }

    fn enc_bcond(cond: u32, delta: i64) -> u32 {
        0x5400_0000 | ((((delta / 4) as i32 as u32) & 0x7FFFF) << 5) | cond
    }

    fn enc_cbz(sf: u32, nonzero: bool, rt: u32, delta: i64) -> u32 {
        0x3400_0000 | (sf << 31) | ((nonzero as u32) << 24)
            | ((((delta / 4) as i32 as u32) & 0x7FFFF) << 5) | rt
    }

    fn enc_tbz(b5: u32, nonzero: bool, rt: u32, delta: i64) -> u32 {
        0x3600_0000 | (b5 << 31) | ((nonzero as u32) << 24)
            | ((((delta / 4) as i32 as u32) & 0x3FFF) << 5) | rt
    }

    fn enc_ldr_lit(opc: u32, v: u32, rt: u32, delta: i64) -> u32 {
        0x1800_0000 | (opc << 30) | (v << 26)
            | ((((delta / 4) as i32 as u32) & 0x7FFFF) << 5) | rt
    }

    #[test]
    fn relocates_adr_adrp_ldr_literals_and_direct_branches() {
        let target = 0x7000_0100usize;
        let pc1 = target + 4;
        let page = pc1 & !0xFFF;
        let words = [
            enc_adr(3, 0x48),
            enc_adrp(5, -0x2000),
            enc_ldr_lit(1, 0, 2, 0x80), // LDR X2, literal at target+8+0x80
            enc_b(0x200),
        ];
        let code = relocate_entry(words, target).expect("reloc");
        let ws = le_words(&code);
        // ADR x3: 1 条 LDR X3 literal + 池中绝对目标
        assert_eq!(ws[0] & 0xFF00_0000, 0x5800_0000);
        assert_eq!(ws[0] & 31, 3);
        assert_eq!(lit_value_at(&code, 0), (target as i64 + 0x48) as u64);
        // ADRP x5: 绝对页基址
        let adrp_off = 4usize;
        assert_eq!(ws[1] & 31, 5);
        assert_eq!(lit_value_at(&code, adrp_off), (page - 0x2000) as u64);
        // LDR X2 literal: LDR x16,lit; LDR x2,[x16]; 池中原 literal 地址
        let ldr_off = 8usize;
        assert_eq!(ws[2] & 0xFF00_0000, 0x5800_0000);
        assert_eq!(ws[2] & 31, 16);
        assert_eq!(ws[3], 0xF940_0000 | (16 << 5) | 2);
        assert_eq!(lit_value_at(&code, ldr_off), (target + 8 + 0x80) as u64);
        // B: LDR x16,lit; BR x16; 池中绝对目标
        let b_off = 16usize;
        assert_eq!(ws[4] & 0xFF00_0000, 0x5800_0000);
        assert_eq!(ws[4] & 31, 16);
        assert_eq!(ws[5], BR_X16);
        assert_eq!(lit_value_at(&code, b_off), (target + 12 + 0x200) as u64);
        // 末尾回跳 target+16（位于第 4 条原指令之后、literal pool 之前）
        assert_eq!(ws[6], (LDR_X16_LIT & !31) | (2 << 5) | 16);
        assert_eq!(ws[7], BR_X16);
        let end_lit = u64::from_le_bytes(code[32..40].try_into().unwrap());
        assert_eq!(end_lit, (target + 16) as u64);
    }

    #[test]
    fn relocates_conditional_cbz_tbz_and_all_ldr_literal_forms() {
        let target = 0x7100_0040usize;
        let words = [
            enc_bcond(0x0, 0x40),           // B.EQ target+0x40
            enc_cbz(1, false, 4, -0x20),    // CBZ X4, target+4-0x20
            enc_tbz(1, true, 6, 0x100),     // TBNZ bit>=32, X6, target+8+0x100
            enc_ldr_lit(2, 0, 7, 0x24),     // LDRSW X7 literal
        ];
        let code = relocate_entry(words, target).expect("reloc");
        let ws = le_words(&code);
        // B.EQ -> B.NE skip 8 bytes
        assert_eq!(ws[0], 0x5400_0000 | (3 << 5) | 1);
        assert_eq!(ws[1] & 0xFF00_0000, 0x5800_0000);
        assert_eq!(ws[1] & 31, 16);
        assert_eq!(ws[2], BR_X16);
        assert_eq!(lit_value_at(&code, 4), (target + 0x40) as u64);
        // CBZ X4 -> CBNZ X4 skip stub
        let cbz_off = 12usize;
        assert_eq!(ws[3], 0xB500_0000 | (3 << 5) | 4);
        assert_eq!(lit_value_at(&code, cbz_off + 4), (target + 4 - 0x20) as u64);
        // TBNZ -> TBZ skip stub
        let tbz_off = 24usize;
        assert_eq!(ws[6], 0xB600_0000 | (3 << 5) | 6);
        assert_eq!(lit_value_at(&code, tbz_off + 4), (target + 8 + 0x100) as u64);
        // LDRSW X7 -> LDR x16,lit; LDRSW x7,[x16]
        let ldr_off = 36usize;
        assert_eq!(ws[9] & 0xFF00_0000, 0x5800_0000);
        assert_eq!(ws[9] & 31, 16);
        assert_eq!(ws[10], 0xB980_0000 | (16 << 5) | 7);
        assert_eq!(lit_value_at(&code, ldr_off), (target + 12 + 0x24) as u64);

        for (opc, v, rt, expected) in [
            (0, 0, 2, 0xB940_0000u32 | (16 << 5) | 2),
            (1, 0, 2, 0xF940_0000u32 | (16 << 5) | 2),
            (2, 0, 2, 0xB980_0000u32 | (16 << 5) | 2),
            (0, 1, 3, 0xBD40_0000u32 | (16 << 5) | 3),
            (1, 1, 4, 0xFD40_0000u32 | (16 << 5) | 4),
            (2, 1, 5, 0x3DC0_0000u32 | (16 << 5) | 5),
        ] {
            let c = relocate_entry(
                [enc_ldr_lit(opc, v, rt, 0x18), NOP, NOP, NOP],
                0x7200_0000,
            )
            .unwrap();
            let w = le_words(&c);
            assert_eq!(w[0] & 0xFF00_0000, 0x5800_0000);
            assert_eq!(w[1], expected, "opc={opc} v={v}");
            assert_eq!(lit_value_at(&c, 0), 0x7200_0000 + 0x18);
        }
    }

    #[test]
    fn rejects_bti_unknown_and_branch_or_literal_into_window() {
        let target = 0x7300_0000usize;
        assert_eq!(
            relocate_entry([0xD503_245F, NOP, NOP, NOP], target),
            Err(RelocError::BtiConflict { index: 0, word: 0xD503_245F })
        );
        assert_eq!(
            relocate_entry([0xD503_24DF, NOP, NOP, NOP], target),
            Err(RelocError::BtiConflict { index: 0, word: 0xD503_24DF })
        );
        // PRFM literal 不支持
        let prfm = enc_ldr_lit(3, 0, 0, 0x20);
        assert_eq!(
            relocate_entry([prfm, NOP, NOP, NOP], target),
            Err(RelocError::UnsupportedEncoding { index: 0, word: prfm })
        );
        // B 自环到 target+8
        assert_eq!(
            relocate_entry([enc_b(8), NOP, NOP, NOP], target),
            Err(RelocError::BranchIntoPatchWindow { index: 0, target: target + 8 })
        );
        // LDR literal 落入被覆盖的前 16 字节
        assert_eq!(
            relocate_entry([enc_ldr_lit(1, 0, 0, 8), NOP, NOP, NOP], target),
            Err(RelocError::LiteralIntoPatchWindow { index: 0, target: target + 8 })
        );
        assert_eq!(
            relocate_entry([NOP, NOP, NOP, NOP], target + 2),
            Err(RelocError::Alignment)
        );
    }

    #[cfg(unix)]
    fn is_mapped(addr: usize) -> bool {
        std::fs::read_to_string("/proc/self/maps")
            .map(|m| m.lines().any(|l| {
                let r = l.split_whitespace().next().unwrap_or("");
                if let Some((s, e)) = r.split_once('-') {
                    let (Ok(s), Ok(e)) = (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16)) else { return false };
                    addr >= s && addr < e
                } else { false }
            }))
            .unwrap_or(false)
    }

    #[cfg(unix)]
    #[test]
    fn chained_three_level_hooks_and_trampoline_lifecycle() {
        unsafe {
            let ps = common::conceal::page_size().max(4096);
            let page = libc::mmap(
                std::ptr::null_mut(), ps,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1, 0,
            );
            assert_ne!(page, libc::MAP_FAILED);
            let target = page as usize;
            let orig_words = [0xD503_201F, 0x9100_0400, 0xAA1F_03E0, 0xD503_201F]; // NOP; ADD x0,x0,#1; MOV x31?; NOP
            for (i, w) in orig_words.iter().enumerate() {
                std::ptr::write_unaligned((target + i * 4) as *mut u32, *w);
            }
            assert_eq!(libc::mprotect(page, ps, libc::PROT_READ | libc::PROT_EXEC), 0);
            let orig_bytes: [u8; 16] = std::slice::from_raw_parts(target as *const u8, 16)
                .try_into().unwrap();

            let h1 = 0x1111_0000usize;
            let h2 = 0x2222_0000usize;
            let h3 = 0x3333_0000usize;
            let mut o1 = std::ptr::null_mut();
            let mut o2 = std::ptr::null_mut();
            let mut o3 = std::ptr::null_mut();

            assert_eq!(hook_entry(target as *mut c_void, h1 as *mut c_void, &mut o1), ZN_SUCCESS);
            let tramp = o1 as usize;
            assert_ne!(tramp, 0);
            assert!(is_mapped(tramp));
            assert_eq!(std::slice::from_raw_parts(target as *const u8, 16), &entry_patch(h1));
            // 跳板头部是重定位后的 4 条原指令（NOP 原样保留）
            assert_eq!(std::ptr::read_unaligned(tramp as *const u32), 0xD503_201F);

            // 第二、三层链式挂钩
            assert_eq!(hook_entry(target as *mut c_void, h2 as *mut c_void, &mut o2), ZN_SUCCESS);
            assert_eq!(o2 as usize, h1);
            assert_eq!(std::slice::from_raw_parts(target as *const u8, 16), &entry_patch(h2));
            assert_eq!(hook_entry(target as *mut c_void, h3 as *mut c_void, &mut o3), ZN_SUCCESS);
            assert_eq!(o3 as usize, h2);
            assert_eq!(std::slice::from_raw_parts(target as *const u8, 16), &entry_patch(h3));
            assert!(is_mapped(tramp), "多层链存活期间跳板不得释放");

            // 重复同 hook 幂等且仍回填上一层
            let mut odup = std::ptr::null_mut();
            assert_eq!(hook_entry(target as *mut c_void, h3 as *mut c_void, &mut odup), ZN_SUCCESS);
            assert_eq!(odup as usize, h2);
            // 不同 hook 重复 target 的语义是追加层，不是冲突；冲突只发生在调用方自己管理单层时
            let mut o4 = std::ptr::null_mut();
            assert_eq!(hook_entry(target as *mut c_void, 0x4444_0000usize as *mut c_void, &mut o4), ZN_SUCCESS);
            assert_eq!(o4 as usize, h3);
            assert_eq!(unhook_entry(target as *mut c_void), ZN_SUCCESS); // pop h4
            assert_eq!(std::slice::from_raw_parts(target as *const u8, 16), &entry_patch(h3));

            // 依次摘除 h3 -> h2 -> h1
            assert_eq!(unhook_entry(target as *mut c_void), ZN_SUCCESS);
            assert_eq!(std::slice::from_raw_parts(target as *const u8, 16), &entry_patch(h2));
            assert!(is_mapped(tramp));
            assert_eq!(unhook_entry(target as *mut c_void), ZN_SUCCESS);
            assert_eq!(std::slice::from_raw_parts(target as *const u8, 16), &entry_patch(h1));
            assert!(is_mapped(tramp));
            assert_eq!(unhook_entry(target as *mut c_void), ZN_SUCCESS);
            assert_eq!(std::slice::from_raw_parts(target as *const u8, 16), &orig_bytes);
            assert!(!is_mapped(tramp), "链空后必须 munmap 跳板页");
            assert_eq!(unhook_entry(target as *mut c_void), ZN_FAILED);

            libc::munmap(page, ps);
        }
    }
}