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
}

static REGISTRY: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

/// v0.3.2：`pltHook(base_addr, ...)` 的单次精确基址过滤。
/// 0 表示普通 commit（按路径/正则匹配）；非 0 时 callback 只处理 dlpi_addr 相同的库。
/// 所有调用都在 REGISTRY 锁内串行化，避免并发 pltHook 互相污染过滤条件。
static ONLY_BASE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub fn register(lib_pattern: &str, symbol: &str, new_fn: usize, old_out: usize) {
    if let Ok(mut r) = REGISTRY.lock() {
        r.push(Entry {
            lib_pattern: lib_pattern.to_string(),
            symbol: symbol.to_string(),
            new_fn,
            old_out,
            base_key: 0,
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
pub fn register_by_dev_ino(
    dev: u64, inode: u64, symbol: &str, new_fn: usize, old_out: usize,
) -> bool {
    let paths = resolve_paths(dev, inode);
    if paths.is_empty() {
        return false;
    }
    for p in &paths {
        register(p, symbol, new_fn, old_out);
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

/// 返回 `addr` 所在映射的 `(start, end, prot)`。
///
/// 用 VMA 的真实起止而不是按页掩码硬算：部分设备内核页大小是 16 KB，
/// 按 4 KB 对齐会拿到非页对齐地址，mprotect 直接 EINVAL。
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
        let b = perms.as_bytes();
        let mut prot = 0;
        if b.first() == Some(&b'r') {
            prot |= libc::PROT_READ;
        }
        if b.get(1) == Some(&b'w') {
            prot |= libc::PROT_WRITE;
        }
        if b.get(2) == Some(&b'x') {
            prot |= libc::PROT_EXEC;
        }
        return Some((start, end, prot));
    }
    None
}

/// 单个回调内的 VMA 缓存：同一页上连续的 GOT 项只查一次 maps。
/// mprotect 会拆分/合并 VMA，所以每次动过权限就作废缓存。
struct ProtGuard {
    region: Option<(usize, usize, libc::c_int)>,
}

impl ProtGuard {
    fn new() -> Self {
        Self { region: None }
    }

    /// 临时放开写权限 → 写 → 按原始权限还原。
    unsafe fn write<T: Copy>(&mut self, addr: *mut T, value: T) {
        let a = addr as usize;
        let cached = match self.region {
            Some((s, e, p)) if a >= s && a < e => Some((s, e, p)),
            _ => map_region_of(a),
        };
        let Some((start, end, orig)) = cached else {
            // maps 里查不到（理论上不会发生）：退回"只放开这一页"，至少不崩。
            // 页大小按运行时取，16 KB 页机型上不会算错；mprotect 失败就放弃这一项，
            // 硬写只会在只读页上 SIGSEGV。
            let ps = page_size();
            let page = a & !(ps - 1);
            if libc::mprotect(
                page as *mut c_void,
                ps,
                libc::PROT_READ | libc::PROT_WRITE,
            ) != 0
            {
                return;
            }
            *addr = value;
            return;
        };
        self.region = Some((start, end, orig));

        // 本来就是可写页（.got.plt 未开 full RELRO）：直接写，权限一动不动。
        if orig & libc::PROT_WRITE != 0 {
            *addr = value;
            return;
        }

        let len = end - start;
        if libc::mprotect(start as *mut c_void, len, orig | libc::PROT_WRITE) != 0 {
            // 放开失败就放弃这一项 —— 硬写只会 SIGSEGV。
            self.region = None;
            return;
        }
        *addr = value;
        let _ = libc::mprotect(start as *mut c_void, len, orig);
        self.region = None;
    }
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

    let mut guard = ProtGuard::new();
    let mut patch_table = |table: usize, size: usize, hooks: &mut usize| {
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
                let got = got_addr as *mut usize;
                let original = *got;
                if e.old_out != 0 {
                    *(e.old_out as *mut usize) = original;
                }
                guard.write(got, e.new_fn);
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
    regs.push(Entry {
        lib_pattern: "*".to_string(),
        symbol: symbol.to_string(),
        new_fn,
        old_out,
        base_key: base,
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

    let mut guard = ProtGuard::new();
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
                let got = got_addr as *mut u32;
                let original = *got;
                if e.old_out != 0 {
                    *(e.old_out as *mut usize) = original as usize;
                }
                guard.write(got, e.new_fn as u32);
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
