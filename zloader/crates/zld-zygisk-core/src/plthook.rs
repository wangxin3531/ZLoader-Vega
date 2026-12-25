//! PLT/GOT hook（AArch64）
//!
//! Zygisk 的 `api->pltHookRegister` / `pltHookCommit` 语义是：
//!   Register(target, symbol, new, old)  先登记"想把哪个库里的哪个符号换掉"
//!   Commit()                            真正批量改写，并把原函数地址回填到 *old
//!
//! `target` 的含义随 API 版本不同：
//!   * API v1–v3：`const char *regex`，库路径正则（见 [`register`]）
//!   * API v4+  ：`dev_t / ino_t`，目标库的 `st_dev`/`st_ino`（见 [`register_by_dev_ino`]）
//!
//! Vector 就是在 system_server 里用这个把 ServiceManager 的 `activity` 服务换成代理
//! （详见工单 §2.28.14）。之前这两个槽是空壳，所以服务替换从来没发生。
//!
//! 实现方式：直接改 ELF 的 GOT 项（`.got.plt` 里的 R_AARCH64_JUMP_SLOT / GLOB_DAT），
//! 不做 inline hook —— AArch64 上改 GOT 不需要指令重定位，安全得多。
//!
//! 匹配规则：Zygisk 传的是正则，但这里只做"去转义 + 子串匹配"，
//! 覆盖 `libart.so`、`.*libart.*`、`^/system/lib64/.*` 这类常见写法。
//! 遇到复杂正则只会在日志里体现，不会误伤。

use std::ffi::{c_void, CStr};
use std::sync::Mutex;

/// 运行时页大小统一由 common 提供（Android 15 起有 16 KB 页机型）。
/// 硬编码 4 KB 会让 mprotect 落在半页边界上：轻则 EINVAL 让补丁静默失效，
/// 重则改到相邻页的只读代码段直接 SIGSEGV。
use common::conceal::page_size;


// 自己定义 DT_*：libc 里的这些常量在 android target 上不全/类型不一致
#[cfg(target_pointer_width = "64")]
const DT_NULL: u64 = 0;
#[cfg(target_pointer_width = "64")]
const DT_PLTRELSZ: u64 = 2;
#[cfg(target_pointer_width = "64")]
const DT_STRTAB: u64 = 5;
#[cfg(target_pointer_width = "64")]
const DT_SYMTAB: u64 = 6;
#[cfg(target_pointer_width = "64")]
const DT_STRSZ: u64 = 10;
const PF_R: u32 = 4;
#[cfg(target_pointer_width = "64")]
const DT_RELA: u64 = 7;
#[cfg(target_pointer_width = "64")]
const DT_RELASZ: u64 = 8;
#[cfg(target_pointer_width = "64")]
const DT_JMPREL: u64 = 23;

#[cfg(target_pointer_width = "64")]
const R_AARCH64_JUMP_SLOT: u32 = 1026;
#[cfg(target_pointer_width = "64")]
const R_AARCH64_GLOB_DAT: u32 = 1025;

/// 按 strtab 上限读取符号名；不直接解引用裸 C 字符串，也不触发 libc `strlen`。
/// `strtab .. strtab + str_size` 必须已由 `in_loaded_seg` 校验。
fn bounded_strtab(strtab: usize, str_size: usize, off: usize) -> Option<&'static str> {
    if strtab == 0 || off >= str_size {
        return None;
    }
    let start = strtab.checked_add(off)?;
    let remain = str_size - off;
    let bytes = unsafe { std::slice::from_raw_parts(start as *const u8, remain) };
    let nul = bytes.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&bytes[..nul]).ok()
}

#[derive(Clone)]
struct Entry {
    lib_pattern: String,
    symbol: String,
    new_fn: usize,
    old_out: usize, // *mut *mut c_void 的地址，0 表示不要回填
    /// v0.3.2：hook_by_base 的登记来源；0 表示普通 register。
    /// 还原时只删除同一 base+symbol 的条目，不会误删标准 Zygisk 的 hook。
    base_key: usize,
    /// v0.6.3-119：登记该 hook 的模块 owner（回调窗口外为空串）。
    owner: String,
}

static REGISTRY: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

/// v0.3.2：`pltHook(base_addr, ...)` 的单次精确基址过滤。
/// 0 表示普通 commit（按路径/正则匹配）；非 0 时 callback 只处理 dlpi_addr 相同的库。
/// 所有调用都在 REGISTRY 锁内串行化，避免并发 pltHook 互相污染过滤条件。
static ONLY_BASE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[allow(dead_code)]
pub fn register(lib_pattern: &str, symbol: &str, new_fn: usize, old_out: usize) {
    register_owned(lib_pattern, symbol, new_fn, old_out, "");
}

/// v0.6.3-119：带模块归属的登记入口；`owner` 用于失败回滚/卸载时按模块复原。
pub fn register_owned(
    lib_pattern: &str, symbol: &str, new_fn: usize, old_out: usize, owner: &str,
) {
    if let Ok(mut r) = REGISTRY.lock() {
        r.push(Entry {
            lib_pattern: lib_pattern.to_string(),
            symbol: symbol.to_string(),
            new_fn,
            old_out,
            base_key: 0,
            owner: owner.to_string(),
        });
    }
}

// ============================================================================
// v1.4.3：Zygisk API v4 的 pltHookRegister(dev_t, ino_t, symbol, new, old)
//
// 模块给的是目标库的 `(st_dev, st_ino)`，而不是路径/正则。
// 这里读 /proc/self/maps 反查出对应的路径，再转成普通 register 登记。
// **dev / inode 全程按整数处理，绝不会被当成指针解引用** —— 这是 v1.4.2 及更早
// 版本崩溃的根因。
// ============================================================================

/// Linux/bionic 的 `makedev` 编码（与内核 `new_encode_dev` 对应）。
/// maps 第 4 字段 `major:minor` 是内核编码结果的还原，重新编码即可与 `st_dev` 比较。
fn makedev(major: u64, minor: u64) -> u64 {
    ((major & 0xffff_f000) << 32)
        | ((major & 0x0000_0fff) << 8)
        | ((minor & 0xffff_ff00) << 12)
        | (minor & 0x0000_00ff)
}

/// 在 `/proc/self/maps` 中按 `(dev, inode)` 找所有映射文件的路径。
/// `inode == 0` 时只按 dev 匹配（部分模块不填 inode）。
fn resolve_paths(dev: u64, inode: u64) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Ok(text) = std::fs::read_to_string("/proc/self/maps") else {
        return out;
    };
    for line in text.lines() {
        // 格式：start-end perms offset major:minor inode pathname
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let Some((maj_s, min_s)) = parts[3].split_once(':') else { continue };
        let Ok(maj) = u64::from_str_radix(maj_s, 16) else { continue };
        let Ok(min) = u64::from_str_radix(min_s, 16) else { continue };
        let Ok(ino) = u64::from_str_radix(parts[4], 10) else { continue };

        if makedev(maj, min) != dev {
            continue;
        }
        if inode != 0 && ino != inode {
            continue;
        }

        let path = parts[5..].join(" ");
        // 只取真实文件路径；[anon:...]、/memfd:...、/dev/ashmem/... 之类跳过
        if !path.starts_with('/') {
            continue;
        }
        let clean = path.replace(" (deleted)", "");
        if !out.iter().any(|p| p == &clean) {
            out.push(clean);
        }
    }
    out
}

/// API v4 入口。返回是否匹配到至少一个库（未匹配不算错误，只记日志）。
#[allow(dead_code)]
pub fn register_by_dev_ino(
    dev: u64, inode: u64, symbol: &str, new_fn: usize, old_out: usize,
) -> bool {
    register_by_dev_ino_owned(dev, inode, symbol, new_fn, old_out, "")
}

pub fn register_by_dev_ino_owned(
    dev: u64, inode: u64, symbol: &str, new_fn: usize, old_out: usize, owner: &str,
) -> bool {
    let paths = resolve_paths(dev, inode);
    if paths.is_empty() {
        return false;
    }
    for p in &paths {
        register_owned(p, symbol, new_fn, old_out, owner);
    }
    true
}

/// 极简正则：去掉转义与常见元字符后做子串匹配
fn pattern_matches(pattern: &str, path: &str) -> bool {
    let mut p = pattern.to_string();
    for (from, to) in [
        (r"\.", "."), (r"\-", "-"), (r"\_", "_"),
        ("^", ""), ("$", ""), (".*", ""), (".+", ""),
    ] {
        p = p.replace(from, to);
    }
    let p = p.trim();
    if p.is_empty() || p == "*" {
        return true;
    }
    path.contains(p) || path.rsplit('/').next().map_or(false, |base| base.contains(p))
}

// ============================================================================
// v1.0.4：GOT 页权限的精准恢复
//
// 旧实现每写一项就去 mprotect 一页（按 4 KB 算），写完全程不还原。RELRO 段
// 本来是 `r--p`，hook 完之后变成 `rw-p` 一直挂着 —— 这是最典型的内存篡改
// 特征，任何扫 /proc/self/maps 的检测器都能一眼看出来。
//
// 新实现从 maps 查出该地址所在 VMA 的**原始**权限，只临时加 W，写完立刻还原。
// 绝不能统一还原成 PROT_READ：可写的 .got.plt 被强设只读，后续懒绑定会直接
// 段错误（任务书里点名的"防炸红线"）。
// ============================================================================

/// 将 /proc/self/maps 的权限字符串解析为 mprotect 位；含未知字符返回 None。
fn prot_from_perms(perms: &str) -> Option<libc::c_int> {
    let b = perms.as_bytes();
    if b.len() < 3 {
        return None;
    }
    let mut prot = 0;
    match b[0] {
        b'r' => prot |= libc::PROT_READ,
        b'-' => {}
        _ => return None,
    }
    match b[1] {
        b'w' => prot |= libc::PROT_WRITE,
        b'-' => {}
        _ => return None,
    }
    match b[2] {
        b'x' => prot |= libc::PROT_EXEC,
        b'-' => {}
        _ => return None,
    }
    Some(prot)
}

/// 单页跨度：GOT 槽位所在页的 `[start, start+len)`；用于严格限制 mprotect 范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PageSpan {
    start: usize,
    len: usize,
}

fn page_span_for(addr: usize, ps: usize) -> Option<PageSpan> {
    if ps == 0 || !ps.is_power_of_two() {
        return None;
    }
    let start = addr & !(ps - 1);
    let end = start.checked_add(ps)?;
    Some(PageSpan { start, len: end - start })
}

/// 返回 `addr` 所在映射的 `(start, end, prot)`，并从 maps 读取原始权限。
///
/// 用 VMA 的真实起止判断地址合法性；实际 mprotect 只作用于该地址所在单页，
/// 不再整段改写 VMA。若地址所在页跨出该 VMA 边界（异常布局）则返回 None。
fn map_region_of(addr: usize) -> Option<(usize, usize, libc::c_int)> {
    let text = std::fs::read_to_string("/proc/self/maps").ok()?;
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(range), Some(perms)) = (it.next(), it.next()) else {
            continue;
        };
        let Some((s, e)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(s, 16),
            usize::from_str_radix(e, 16),
        ) else {
            continue;
        };
        if addr < start || addr >= end {
            continue;
        }
        let prot = prot_from_perms(perms)?;
        return Some((start, end, prot));
    }
    None
}

/// AArch64 缓存维护：数据缓存清理到 PoU，再同步并失效指令缓存。
/// GOT 是数据页，但写回并恢复只读后立即做一次完整维护，避免旧缓存/预取
/// 状态与改写后的目标地址不一致；其它架构为无操作。
#[inline]
fn flush_cache(addr: usize, len: usize) {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        const LINE: usize = 64;
        let start = addr & !(LINE - 1);
        let end = addr.saturating_add(len.max(1));
        let mut p = start;
        while p < end {
            core::arch::asm!("dc cvau, {p}", p = in(reg) p, options(nostack, preserves_flags));
            p = p.saturating_add(LINE);
        }
        core::arch::asm!("dsb ish", options(nostack, preserves_flags));
        let mut p = start;
        while p < end {
            core::arch::asm!("ic ivau, {p}", p = in(reg) p, options(nostack, preserves_flags));
            p = p.saturating_add(LINE);
        }
        core::arch::asm!("dsb ish", options(nostack, preserves_flags));
        core::arch::asm!("isb", options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (addr, len);
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// 单页精准改写守卫：仅对命中槽位所在单个页面临时加 W，写后刷新缓存并
/// 按 `/proc/self/maps` 读到的原始权限（如 `r--p` / `rw-p`）严格还原。
struct ProtGuard {
    last_page: Option<(PageSpan, libc::c_int)>,
}

impl ProtGuard {
    fn new() -> Self {
        Self { last_page: None }
    }

    /// 写一个 GOT 槽位；失败（无法读 maps / 提权失败 / 地址异常）时不写并返回 false。
    unsafe fn write<T: Copy>(&mut self, addr: *mut T, value: T) -> bool {
        let a = addr as usize;
        let Some(span) = page_span_for(a, page_size()) else {
            return false;
        };
        let orig = match self.last_page {
            Some((sp, p)) if sp == span => p,
            _ => match map_region_of(a) {
                Some((start, end, p)) => {
                    // 单页必须完整落在该 VMA 内，否则 mprotect 会碰相邻映射。
                    if span.start < start || span.start.saturating_add(span.len) > end {
                        return false;
                    }
                    p
                }
                None => return false,
            },
        };
        let len = std::mem::size_of::<T>();
        if orig & libc::PROT_WRITE != 0 {
            std::ptr::write_volatile(addr, value);
            flush_cache(a, len);
            return true;
        }
        if libc::mprotect(
            span.start as *mut c_void,
            span.len,
            orig | libc::PROT_WRITE,
        ) != 0
        {
            self.last_page = None;
            return false;
        }
        self.last_page = Some((span, orig));
        std::ptr::write_volatile(addr, value);
        flush_cache(a, len);
        let restored = libc::mprotect(span.start as *mut c_void, span.len, orig) == 0;
        self.last_page = None;
        if !restored {
            crate::abi::trace_api(&format!(
                "plthook: restore original prot failed page={:#x} orig={:#x}",
                span.start, orig
            ));
        }
        true
    }
}

/// v0.6.3-119：已改写槽位链。同一槽位重复 Hook 时保留首次原始目标地址，
/// 并用 links 记录各 owner 的覆盖链；owner 回滚/卸载时弹出该 owner 的条目，
/// 仍有后续 owner 时写回链顶函数，否则恢复原始目标。
#[derive(Clone)]
struct PatchLink {
    owner: String,
    new_fn: usize,
}

#[derive(Clone)]
struct PatchedSlot {
    addr: usize,
    width: usize,
    base: usize,
    symbol: String,
    original: usize,
    links: Vec<PatchLink>,
}

static PATCHED: Mutex<Vec<PatchedSlot>> = Mutex::new(Vec::new());

fn read_slot(addr: usize, width: usize) -> Option<usize> {
    match width {
        8 => Some(unsafe { std::ptr::read_volatile(addr as *const u64) } as usize),
        4 => Some(unsafe { std::ptr::read_volatile(addr as *const u32) } as usize),
        _ => None,
    }
}

/// 精准改写一个槽位并登记链；返回该槽位首次记录的原始目标地址。
unsafe fn patch_slot(
    addr: usize, width: usize, base: usize, symbol: &str, new_fn: usize, owner: &str,
) -> Option<usize> {
    let mut patched = PATCHED.lock().ok()?;
    let existing = patched.iter().position(|p| p.addr == addr && p.width == width);
    let original = match existing {
        Some(i) => patched[i].original,
        None => read_slot(addr, width)?,
    };
    let mut guard = ProtGuard::new();
    let ok = match width {
        8 => guard.write(addr as *mut u64, new_fn as u64),
        4 => guard.write(addr as *mut u32, new_fn as u32),
        _ => false,
    };
    if !ok {
        return None;
    }
    if let Some(i) = existing {
        patched[i].links.push(PatchLink { owner: owner.to_string(), new_fn });
    } else {
        patched.push(PatchedSlot {
            addr,
            width,
            base,
            symbol: symbol.to_string(),
            original,
            links: vec![PatchLink { owner: owner.to_string(), new_fn }],
        });
    }
    Some(original)
}

/// 把一个已登记槽位写回目标值（仍走单页权限严格恢复）。
fn restore_slot_value(addr: usize, width: usize, value: usize) -> bool {
    let mut guard = ProtGuard::new();
    unsafe {
        match width {
            8 => guard.write(addr as *mut u64, value as u64),
            4 => guard.write(addr as *mut u32, value as u32),
            _ => false,
        }
    }
}

/// 复原指定模块 owner 打过的全部槽位；返回复原的槽位数。
pub fn restore_owner(owner: &str) -> usize {
    if owner.is_empty() {
        return 0;
    }
    let Ok(mut patched) = PATCHED.lock() else { return 0 };
    let mut restored = 0usize;
    let mut i = 0usize;
    while i < patched.len() {
        let has_owner = patched[i].links.iter().any(|l| l.owner == owner);
        if !has_owner {
            i += 1;
            continue;
        }
        patched[i].links.retain(|l| l.owner != owner);
        let target = patched[i].links.last().map(|l| l.new_fn).unwrap_or(patched[i].original);
        let addr = patched[i].addr;
        let width = patched[i].width;
        if restore_slot_value(addr, width, target) {
            restored += 1;
            if patched[i].links.is_empty() {
                patched.remove(i);
                continue;
            }
        }
        i += 1;
    }
    restored
}

/// 按加载基址（+可选符号）复原槽位；用于 `unhook_by_base` 与回滚兜底。
pub fn restore_by_base(base: usize, symbol: &str) -> usize {
    let Ok(mut patched) = PATCHED.lock() else { return 0 };
    let mut restored = 0usize;
    let mut i = 0usize;
    while i < patched.len() {
        let hit = patched[i].base == base
            && (symbol.is_empty() || patched[i].symbol == symbol);
        if !hit {
            i += 1;
            continue;
        }
        if restore_slot_value(patched[i].addr, patched[i].width, patched[i].original) {
            restored += 1;
            patched.remove(i);
        } else {
            i += 1;
        }
    }
    restored
}

/// 安全兜底：复原全部已登记槽位（模块整体卸载/测试清理用）。
#[allow(dead_code)]
pub fn restore_all() -> usize {
    let Ok(mut patched) = PATCHED.lock() else { return 0 };
    let mut restored = 0usize;
    for slot in patched.iter() {
        if restore_slot_value(slot.addr, slot.width, slot.original) {
            restored += 1;
        }
    }
    if restored == patched.len() {
        patched.clear();
    }
    restored
}

pub fn commit() -> bool {
    // v1.0.4：先 take 出来再打补丁。
    // 多个模块先后调 pltHookCommit() 时，若登记表不清空，第二次会把已经换过的
    // GOT 再换一遍，并把 new_fn 当成"原始地址"回填进 *old_out —— 模块于是拿到
    // 自己的钩子去调用自己，死循环。take 一次性拿走，天然幂等。
    let regs = match REGISTRY.lock() {
        Ok(mut r) => std::mem::take(&mut *r),
        Err(_) => return false,
    };
    if regs.is_empty() {
        return true;
    }

    let mut hooks = 0usize;
    // data 借用 hooks，作用域收在块里，出块后 hooks 才能读。
    let mut back;
    {
        let mut data = (regs, &mut hooks);
        unsafe {
            libc::dl_iterate_phdr(Some(callback), &mut data as *mut _ as *mut c_void);
        }
        back = data.0;
    }

    crate::abi::trace_api(&format!("pltHookCommit: {hooks} GOT entr(ies) patched"));

    // 一项都没打上（目标库尚未加载）：把登记表放回去，允许模块稍后重试。
    // 打上过就保持清空 —— 重复补丁比漏补危险得多。
    if hooks == 0 && !back.is_empty() {
        if let Ok(mut r) = REGISTRY.lock() {
            back.append(&mut *r);
            *r = back;
        }
    }

    hooks > 0
}

#[cfg(target_pointer_width = "64")]
unsafe extern "C" fn callback(
    info: *mut libc::dl_phdr_info,
    _size: usize,
    data: *mut c_void,
) -> i32 {
    if info.is_null() || data.is_null() {
        return 0;
    }
    let (regs, hooks) = &mut *(data as *mut (Vec<Entry>, &mut usize));
    let info = &*info;

    let name = if info.dlpi_name.is_null() {
        String::new()
    } else {
        CStr::from_ptr(info.dlpi_name).to_string_lossy().into_owned()
    };
    if name.is_empty() {
        return 0;
    }
    let only_base = ONLY_BASE.load(std::sync::atomic::Ordering::Acquire);
    let base = info.dlpi_addr as usize;
    if only_base != 0 && base != only_base {
        return 0;
    }
    if !regs.iter().any(|e| pattern_matches(&e.lib_pattern, &name)) {
        return 0;
    }

    let phdr = info.dlpi_phdr;
    let phnum = info.dlpi_phnum as usize;
    if phdr.is_null() || phnum == 0 {
        return 0;
    }

    // 先收集当前库所有可读 PT_LOAD；动态表、符号表、字符串表、重定位表、
    // 每一条 r/sym 以及 GOT 槽都必须落在这里，绝不对任意指针解引用。
    let mut segs: Vec<(usize, usize)> = Vec::new();
    let mut dynamic = 0usize;
    let mut dynamic_sz = 0usize;
    for i in 0..phnum {
        let ph = &*phdr.add(i);
        if ph.p_type == libc::PT_LOAD && ph.p_flags & PF_R != 0 {
            let start = base.wrapping_add(ph.p_vaddr as usize);
            if let Some(end) = start.checked_add(ph.p_memsz as usize) {
                if end > start {
                    segs.push((start, end));
                }
            }
        }
        if ph.p_type == libc::PT_DYNAMIC {
            dynamic = base.wrapping_add(ph.p_vaddr as usize);
            dynamic_sz = ph.p_memsz as usize;
        }
    }
    let in_loaded_seg = |addr: usize, len: usize| -> bool {
        let Some(end) = addr.checked_add(len) else { return false };
        segs.iter().any(|&(s, e)| addr >= s && end <= e)
    };
    if dynamic == 0 || dynamic_sz < 16 || !in_loaded_seg(dynamic, 16) {
        return 0;
    }

    let (mut symtab, mut strtab, mut jmprel, mut pltrelsz, mut rela, mut relasz, mut strsz) =
        (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let dyn_entries = dynamic_sz / 16;
    for i in 0..dyn_entries {
        let Some(addr) = dynamic.checked_add(i * 16) else { break };
        if !in_loaded_seg(addr, 16) {
            break;
        }
        let tag = *(addr as *const u64);
        let val = *((addr + 8) as *const u64);
        if tag == DT_NULL {
            break;
        }
        match tag {
            DT_SYMTAB => symtab = val as usize,
            DT_STRTAB => strtab = val as usize,
            DT_STRSZ => strsz = val as usize,
            DT_JMPREL => jmprel = val as usize,
            DT_PLTRELSZ => pltrelsz = val as usize,
            DT_RELA => rela = val as usize,
            DT_RELASZ => relasz = val as usize,
            _ => {}
        }
    }

    let fix = |v: usize| -> usize {
        if v == 0 {
            0
        } else if v < base {
            base.wrapping_add(v)
        } else {
            v
        }
    };
    let symtab = fix(symtab);
    let strtab = fix(strtab);
    let jmprel = fix(jmprel);
    let rela = fix(rela);
    let sym_size = std::mem::size_of::<Elf64Sym>();
    if symtab == 0 || strtab == 0
        || !in_loaded_seg(symtab, sym_size)
        || !in_loaded_seg(strtab, 1)
    {
        return 0;
    }
    let str_remain = segs.iter()
        .find(|&&(s, e)| strtab >= s && strtab < e)
        .map(|&(_s, e)| e - strtab)
        .unwrap_or(0);
    let str_limit = if strsz != 0 { strsz.min(str_remain) } else { str_remain.min(4096) };
    if str_limit == 0 {
        return 0;
    }

    let patch_table = |table: usize, size: usize, hooks: &mut usize| {
        if table == 0 || size == 0 || !in_loaded_seg(table, size) {
            return;
        }
        let count = size / std::mem::size_of::<Elf64Rela>();
        for i in 0..count {
            let Some(addr) = table.checked_add(i * std::mem::size_of::<Elf64Rela>()) else { break };
            if !in_loaded_seg(addr, std::mem::size_of::<Elf64Rela>()) {
                break;
            }
            let r = &*(addr as *const Elf64Rela);
            let rtype = (r.r_info & 0xffff_ffff) as u32;
            if rtype != R_AARCH64_JUMP_SLOT && rtype != R_AARCH64_GLOB_DAT {
                continue;
            }
            let sym_idx = (r.r_info >> 32) as usize;
            if sym_idx == 0 {
                continue;
            }
            let Some(sym_addr) = sym_idx.checked_mul(sym_size).and_then(|x| symtab.checked_add(x)) else { continue };
            if !in_loaded_seg(sym_addr, sym_size) {
                continue;
            }
            let sym = &*(sym_addr as *const Elf64Sym);
            if sym.st_name == 0 {
                continue;
            }
            let Some(sym_name) = bounded_strtab(strtab, str_limit, sym.st_name as usize) else {
                continue;
            };
            for e in regs.iter() {
                if e.symbol != sym_name || !pattern_matches(&e.lib_pattern, &name) {
                    continue;
                }
                let Some(got_addr) = base.checked_add(r.r_offset as usize) else { continue };
                if !in_loaded_seg(got_addr, 8) {
                    continue;
                }
                let Some(original) = (unsafe {
                    patch_slot(got_addr, 8, base, sym_name, e.new_fn, &e.owner)
                }) else { continue };
                if e.old_out != 0 {
                    std::ptr::write_volatile(e.old_out as *mut usize, original);
                }
                *hooks += 1;

                crate::abi::trace_api(&format!(
                    "pltHook: {name} {sym_name} {original:#x} -> {:#x}",
                    e.new_fn
                ));
            }
        }
    };

    patch_table(jmprel, pltrelsz, hooks);
    patch_table(rela, relasz, hooks);

    0
}

/// v0.3.2：按加载基址精确改一个 PLT/GOT 槽，供 `ZygiskNextAPI::pltHook` 使用。
///
/// `base` 是 `dl_iterate_phdr` 的 `dlpi_addr`（即 ELF load bias）。找不到该库、
/// 或符号不存在时返回 false；不会触碰其它库。调用方负责单所有权检查。
pub fn hook_by_base(
    base: usize, symbol: &str, new_fn: usize, old_out: usize,
) -> bool {
    if base == 0 || symbol.is_empty() {
        return false;
    }
    let mut regs = match REGISTRY.lock() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let owner = crate::abi::current_module_id();
    regs.push(Entry {
        lib_pattern: "*".to_string(),
        symbol: symbol.to_string(),
        new_fn,
        old_out,
        base_key: base,
        owner,
    });
    ONLY_BASE.store(base, std::sync::atomic::Ordering::Release);
    let mut hooks = 0usize;
    {
        let mut data = (&mut *regs, &mut hooks);
        unsafe {
            libc::dl_iterate_phdr(Some(callback), &mut data as *mut _ as *mut c_void);
        }
    }
    ONLY_BASE.store(0, std::sync::atomic::Ordering::Release);
    // 没命中就撤回临时登记，避免污染后续 commit。
    if hooks == 0 {
        let _ = regs.pop();
    }
    drop(regs);
    crate::abi::trace_api(&format!(
        "zn pltHook: base={base:#x} symbol={symbol} hooks={hooks}"
    ));
    hooks > 0
}

/// v0.3.2：删除 hook_by_base 成功登记的条目（还原时调用）。
/// 只匹配 base_key + symbol，不触碰普通 `register(dev/ino)` 的 hook。
pub fn unhook_by_base(base: usize, symbol: &str) {
    if let Ok(mut regs) = REGISTRY.lock() {
        regs.retain(|e| !(e.base_key == base && e.symbol == symbol));
    }
    // v0.6.3-119：同时把已改写的 GOT 槽位按原始权限安全复原。
    let restored = restore_by_base(base, symbol);
    if restored > 0 {
        crate::abi::trace_api(&format!(
            "zn pltHook: restored {restored} GOT slot(s) base={base:#x} symbol={symbol}"
        ));
    }
}

/// 32 位（armeabi-v7a）版本。
///
/// 与 64 位不是"改几个常量"那么简单：
///   * Elf32_Dyn 每项 8 字节（d_tag: i32 + d_val: u32），64 位是 16 字节；
///   * 32 位 ARM 用 **DT_REL**（无 addend）而不是 DT_RELA；
///   * r_info 的拆法是 `sym = info >> 8`、`type = info & 0xff`；
///   * 重定位类型是 R_ARM_JUMP_SLOT(22) / R_ARM_GLOB_DAT(21)；
///   * GOT 项本身 4 字节。
#[cfg(target_pointer_width = "32")]
unsafe extern "C" fn callback(
    info: *mut libc::dl_phdr_info,
    _size: usize,
    data: *mut c_void,
) -> i32 {
    const DT_NULL32: i32 = 0;
    const DT_PLTRELSZ32: i32 = 2;
    const DT_STRTAB32: i32 = 5;
    const DT_SYMTAB32: i32 = 6;
    const DT_STRSZ32: i32 = 10;
    const DT_REL32: i32 = 17;
    const DT_RELSZ32: i32 = 18;
    const DT_JMPREL32: i32 = 23;

    const R_ARM_JUMP_SLOT: u32 = 22;
    const R_ARM_GLOB_DAT: u32 = 21;

    if info.is_null() || data.is_null() {
        return 0;
    }
    let (regs, hooks) = &mut *(data as *mut (Vec<Entry>, &mut usize));
    let info = &*info;

    let name = if info.dlpi_name.is_null() {
        String::new()
    } else {
        CStr::from_ptr(info.dlpi_name).to_string_lossy().into_owned()
    };
    if name.is_empty() {
        return 0;
    }
    let only_base = ONLY_BASE.load(std::sync::atomic::Ordering::Acquire);
    let base = info.dlpi_addr as usize;
    if only_base != 0 && base != only_base {
        return 0;
    }
    if !regs.iter().any(|e| pattern_matches(&e.lib_pattern, &name)) {
        return 0;
    }

    let phdr = info.dlpi_phdr;
    let phnum = info.dlpi_phnum as usize;
    if phdr.is_null() || phnum == 0 {
        return 0;
    }

    let mut segs: Vec<(usize, usize)> = Vec::new();
    let mut dynamic = 0usize;
    let mut dynamic_sz = 0usize;
    for i in 0..phnum {
        let ph = &*phdr.add(i);
        if ph.p_type == libc::PT_LOAD && ph.p_flags & PF_R != 0 {
            let start = base.wrapping_add(ph.p_vaddr as usize);
            if let Some(end) = start.checked_add(ph.p_memsz as usize) {
                if end > start {
                    segs.push((start, end));
                }
            }
        }
        if ph.p_type == libc::PT_DYNAMIC {
            dynamic = base.wrapping_add(ph.p_vaddr as usize);
            dynamic_sz = ph.p_memsz as usize;
        }
    }
    let in_loaded_seg = |addr: usize, len: usize| -> bool {
        let Some(end) = addr.checked_add(len) else { return false };
        segs.iter().any(|&(s, e)| addr >= s && end <= e)
    };
    if dynamic == 0 || dynamic_sz < 8 || !in_loaded_seg(dynamic, 8) {
        return 0;
    }

    let (mut symtab, mut strtab, mut jmprel, mut pltrelsz, mut rel, mut relsz, mut strsz) =
        (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let dyn_entries = dynamic_sz / 8;
    for i in 0..dyn_entries {
        let Some(addr) = dynamic.checked_add(i * 8) else { break };
        if !in_loaded_seg(addr, 8) {
            break;
        }
        let tag = *(addr as *const u32) as i32;
        let val = *((addr + 4) as *const u32) as usize;
        if tag == DT_NULL32 {
            break;
        }
        match tag {
            DT_SYMTAB32 => symtab = val,
            DT_STRTAB32 => strtab = val,
            DT_STRSZ32 => strsz = val,
            DT_JMPREL32 => jmprel = val,
            DT_PLTRELSZ32 => pltrelsz = val,
            DT_REL32 => rel = val,
            DT_RELSZ32 => relsz = val,
            _ => {}
        }
    }

    let fix = |v: usize| -> usize {
        if v == 0 {
            0
        } else if v < base {
            base.wrapping_add(v)
        } else {
            v
        }
    };
    let symtab = fix(symtab);
    let strtab = fix(strtab);
    let jmprel = fix(jmprel);
    let rel = fix(rel);
    let sym_size = std::mem::size_of::<Elf32Sym>();
    if symtab == 0 || strtab == 0
        || !in_loaded_seg(symtab, sym_size)
        || !in_loaded_seg(strtab, 1)
    {
        return 0;
    }
    let str_remain = segs.iter()
        .find(|&&(s, e)| strtab >= s && strtab < e)
        .map(|&(_s, e)| e - strtab)
        .unwrap_or(0);
    let str_limit = if strsz != 0 { strsz.min(str_remain) } else { str_remain.min(4096) };
    if str_limit == 0 {
        return 0;
    }

    let mut patch_table = |table: usize, size: usize, hooks: &mut usize| {
        if table == 0 || size == 0 || !in_loaded_seg(table, size) {
            return;
        }
        let count = size / std::mem::size_of::<Elf32Rel>();
        for i in 0..count {
            let Some(addr) = table.checked_add(i * std::mem::size_of::<Elf32Rel>()) else { break };
            if !in_loaded_seg(addr, std::mem::size_of::<Elf32Rel>()) {
                break;
            }
            let r = &*(addr as *const Elf32Rel);
            let rtype = r.r_info & 0xff;
            if rtype != R_ARM_JUMP_SLOT && rtype != R_ARM_GLOB_DAT {
                continue;
            }
            let sym_idx = (r.r_info >> 8) as usize;
            if sym_idx == 0 {
                continue;
            }
            let Some(sym_addr) = sym_idx.checked_mul(sym_size).and_then(|x| symtab.checked_add(x)) else { continue };
            if !in_loaded_seg(sym_addr, sym_size) {
                continue;
            }
            let sym = &*(sym_addr as *const Elf32Sym);
            if sym.st_name == 0 {
                continue;
            }
            let Some(sym_name) = bounded_strtab(strtab, str_limit, sym.st_name as usize) else {
                continue;
            };
            for e in regs.iter() {
                if e.symbol != sym_name || !pattern_matches(&e.lib_pattern, &name) {
                    continue;
                }
                let Some(got_addr) = base.checked_add(r.r_offset as usize) else { continue };
                if !in_loaded_seg(got_addr, 4) {
                    continue;
                }
                let Some(original) = (unsafe {
                    patch_slot(got_addr, 4, base, sym_name, e.new_fn, &e.owner)
                }) else { continue };
                if e.old_out != 0 {
                    std::ptr::write_volatile(e.old_out as *mut usize, original);
                }
                *hooks += 1;

                crate::abi::trace_api(&format!(
                    "pltHook32: {name} {sym_name} {original:#x} -> {:#x}",
                    e.new_fn
                ));
            }
        }
    };

    patch_table(jmprel, pltrelsz, hooks);
    patch_table(rel, relsz, hooks);

    0
}

#[cfg(target_pointer_width = "32")]
#[repr(C)]
struct Elf32Rel {
    r_offset: u32,
    r_info: u32,
}

#[cfg(target_pointer_width = "32")]
#[repr(C)]
struct Elf32Sym {
    st_name: u32,
    st_value: u32,
    st_size: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
struct Elf64Rela {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
struct Elf64Sym {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn perms_of(addr: usize) -> String {
        let text = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
        for line in text.lines() {
            let mut it = line.split_whitespace();
            let (Some(range), Some(perms)) = (it.next(), it.next()) else { continue };
            let Some((s, e)) = range.split_once('-') else { continue };
            let (Ok(start), Ok(end)) = (
                usize::from_str_radix(s, 16),
                usize::from_str_radix(e, 16),
            ) else { continue };
            if addr >= start && addr < end {
                return perms.to_string();
            }
        }
        String::new()
    }

    #[test]
    fn page_span_is_strictly_single_runtime_page() {
        let ps = page_size();
        let span = page_span_for(ps * 3 + 17, ps).unwrap();
        assert_eq!(span.start, ps * 3);
        assert_eq!(span.len, ps);
        assert!(page_span_for(0, 0).is_none());
        assert!(page_span_for(0, 123).is_none());
        assert_eq!(prot_from_perms("r--p"), Some(libc::PROT_READ));
        assert_eq!(prot_from_perms("rw-p"), Some(libc::PROT_READ | libc::PROT_WRITE));
        assert_eq!(prot_from_perms("r-xp"), Some(libc::PROT_READ | libc::PROT_EXEC));
        assert!(prot_from_perms("bad").is_none());
    }

    #[test]
    fn single_page_got_patch_restores_original_permissions_and_chain() {
        let ps = page_size();
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                ps * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert!(!addr.is_null(), "mmap failed: {}", std::io::Error::last_os_error());
        let base = addr as usize;
        let slot = base as *mut u64;
        unsafe {
            std::ptr::write_volatile(slot, 0x1111_2222_3333_4444);
            assert_eq!(libc::mprotect(base as *mut c_void, ps, libc::PROT_READ), 0);
        }
        assert_eq!(perms_of(base), "r--p");
        let owner = format!("plthook-test-{}", std::process::id());
        let orig1 = unsafe { patch_slot(base, 8, 0xabc000, "target", 0x5555, &owner) };
        assert_eq!(orig1, Some(0x1111_2222_3333_4444));
        assert_eq!(unsafe { std::ptr::read_volatile(slot) }, 0x5555);
        assert_eq!(perms_of(base), "r--p", "写入后必须严格恢复原始只读权限");
        let orig2 = unsafe { patch_slot(base, 8, 0xabc000, "target", 0x6666, &owner) };
        assert_eq!(orig2, Some(0x1111_2222_3333_4444), "重复 Hook 必须保留原始目标地址链");
        assert_eq!(unsafe { std::ptr::read_volatile(slot) }, 0x6666);
        assert_eq!(restore_owner(&owner), 1);
        assert_eq!(unsafe { std::ptr::read_volatile(slot) }, 0x1111_2222_3333_4444);
        assert_eq!(perms_of(base), "r--p", "复原后仍必须保持原始权限");
        // 第二页保持原权限，未被扩段 mprotect 影响。
        assert_eq!(perms_of(base + ps), "rw-p");
        unsafe {
            assert_eq!(libc::mprotect(base as *mut c_void, ps, libc::PROT_READ | libc::PROT_WRITE), 0);
            libc::munmap(addr, ps * 2);
        }
    }
}
