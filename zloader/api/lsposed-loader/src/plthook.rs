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

use std::ffi::{c_char, c_void, CStr};
use std::sync::Mutex;

/// 运行时页大小统一由 common 提供（Android 15 起有 16 KB 页机型）。
/// 硬编码 4 KB 会让 mprotect 落在半页边界上：轻则 EINVAL 让补丁静默失效，
/// 重则改到相邻页的只读代码段直接 SIGSEGV。
use common::conceal::page_size;


// 自己定义 DT_*：libc 里的这些常量在 android target 上不全/类型不一致
const DT_NULL: u64 = 0;
const DT_PLTRELSZ: u64 = 2;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_JMPREL: u64 = 23;

const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_AARCH64_GLOB_DAT: u32 = 1025;

#[derive(Clone)]
struct Entry {
    lib_pattern: String,
    symbol: String,
    new_fn: usize,
    old_out: usize, // *mut *mut c_void 的地址，0 表示不要回填
}

static REGISTRY: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

pub fn register(lib_pattern: &str, symbol: &str, new_fn: usize, old_out: usize) {
    if let Ok(mut r) = REGISTRY.lock() {
        r.push(Entry {
            lib_pattern: lib_pattern.to_string(),
            symbol: symbol.to_string(),
            new_fn,
            old_out,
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
    // 主程序没有名字，跳过（我们只 hook 共享库）
    if name.is_empty() {
        return 0;
    }

    // v1.0.4：入口预过滤，必须排在解析 PT_DYNAMIC 之前。
    // 实机 SIGSEGV 证据：模块调用 pltHookCommit() 时 dl_iterate_phdr 会遍历进程内
    // 数百个共享库（含 vDSO、[anon]、loader 自身），旧实现对每一个都去解析动态表；
    // 其中不少库的 DT_* 存的是相对偏移，按绝对地址解引用必崩
    // （CRASH pc=... at=/dev/zloader-lsposed/liblsposed_loader.so+0x6eaa8）。
    if !regs.iter().any(|e| pattern_matches(&e.lib_pattern, &name)) {
        return 0;
    }

    let base = info.dlpi_addr as usize;
    let phdr = info.dlpi_phdr;
    let phnum = info.dlpi_phnum as usize;

    // 找到 PT_DYNAMIC
    let mut dynamic: *const u64 = std::ptr::null();
    for i in 0..phnum {
        let ph = &*phdr.add(i);
        if ph.p_type == libc::PT_DYNAMIC {
            dynamic = (base + ph.p_vaddr as usize) as *const u64;
            break;
        }
    }
    if dynamic.is_null() {
        return 0;
    }

    // 解析 dynamic：symtab / strtab / jmprel / relasz
    let (mut symtab, mut strtab, mut jmprel, mut pltrelsz, mut rela, mut relasz) =
        (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);

    let mut d = dynamic;
    loop {
        let tag = *d;
        let val = *d.add(1);
        d = d.add(2);
        match tag {
            DT_NULL => break,
            DT_SYMTAB => symtab = val as usize,
            DT_STRTAB => strtab = val as usize,
            DT_JMPREL => jmprel = val as usize,
            DT_PLTRELSZ => pltrelsz = val as usize,
            DT_RELA => rela = val as usize,
            DT_RELASZ => relasz = val as usize,
            _ => {}
        }
    }

    // v1.0.4：动态表指针归一化。
    // bionic 对部分库（尤其是 dlopen 进来、经 RELR 压缩重定位的）在 PT_DYNAMIC 里
    // 保留的是**相对偏移**而非重定位后的绝对地址，直接解引用就是 SIGSEGV。
    // 判据 `v < base` 足以区分：绝对地址必然落在映射区内（远大于 base），
    // 相对偏移必然小于 base。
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

    if symtab == 0 || strtab == 0 {
        return 0;
    }

    let mut guard = ProtGuard::new();
    let mut patch_table = |table: usize, size: usize, hooks: &mut usize| {
        if table == 0 || size == 0 {
            return;
        }
        let count = size / std::mem::size_of::<Elf64Rela>();
        for i in 0..count {
            let r = &*((table + i * std::mem::size_of::<Elf64Rela>()) as *const Elf64Rela);
            let rtype = (r.r_info & 0xffff_ffff) as u32;
            if rtype != R_AARCH64_JUMP_SLOT && rtype != R_AARCH64_GLOB_DAT {
                continue;
            }
            let sym_idx = (r.r_info >> 32) as usize;
            if sym_idx == 0 {
                continue;
            }
            let sym = &*((symtab + sym_idx * std::mem::size_of::<Elf64Sym>()) as *const Elf64Sym);
            if sym.st_name == 0 {
                continue;
            }
            let sym_name = CStr::from_ptr((strtab + sym.st_name as usize) as *const c_char);
            let Ok(sym_name) = sym_name.to_str() else { continue };

            for e in regs.iter() {
                if e.symbol != sym_name || !pattern_matches(&e.lib_pattern, &name) {
                    continue;
                }
                let got = (base + r.r_offset as usize) as *mut usize;
                let original = *got;
                if e.old_out != 0 {
                    *(e.old_out as *mut usize) = original;
                }
                // v1.0.4：按 maps 原始权限临时放开 / 写完还原，不再留下 rw-p 痕迹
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

    // v1.0.4：与 64 位同源的入口预过滤 —— 解析 PT_DYNAMIC 之前就筛掉无关库，
    // 避免对 compat 进程里同样存在的 vDSO / 匿名映射做无谓的动态表解引用。
    if !regs.iter().any(|e| pattern_matches(&e.lib_pattern, &name)) {
        return 0;
    }

    let base = info.dlpi_addr as usize;
    let phdr = info.dlpi_phdr;
    let phnum = info.dlpi_phnum as usize;

    let mut dynamic: *const u32 = std::ptr::null();
    for i in 0..phnum {
        let ph = &*phdr.add(i);
        if ph.p_type == libc::PT_DYNAMIC {
            dynamic = (base + ph.p_vaddr as usize) as *const u32;
            break;
        }
    }
    if dynamic.is_null() {
        return 0;
    }

    let (mut symtab, mut strtab, mut jmprel, mut pltrelsz, mut rel, mut relsz) =
        (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);

    let mut d = dynamic;
    loop {
        let tag = *d as i32;
        let val = *d.add(1) as usize;
        d = d.add(2);
        match tag {
            DT_NULL32 => break,
            DT_SYMTAB32 => symtab = val,
            DT_STRTAB32 => strtab = val,
            DT_JMPREL32 => jmprel = val,
            DT_PLTRELSZ32 => pltrelsz = val,
            DT_REL32 => rel = val,
            DT_RELSZ32 => relsz = val,
            _ => {}
        }
    }

    // v1.0.4：与 64 位同一套归一化。ARM 上 DT_REL/Dt_JMPREL 存相对偏移的情况
    // 同样存在（bionic 的 linker 在 32 位路径上更保守），不修就是必崩。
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

    if symtab == 0 || strtab == 0 {
        return 0;
    }

    let mut guard = ProtGuard::new();
    let mut patch_table = |table: usize, size: usize, hooks: &mut usize| {
        if table == 0 || size == 0 {
            return;
        }
        let count = size / std::mem::size_of::<Elf32Rel>();
        for i in 0..count {
            let r = &*((table + i * std::mem::size_of::<Elf32Rel>()) as *const Elf32Rel);
            let rtype = r.r_info & 0xff;
            if rtype != R_ARM_JUMP_SLOT && rtype != R_ARM_GLOB_DAT {
                continue;
            }
            let sym_idx = (r.r_info >> 8) as usize;
            if sym_idx == 0 {
                continue;
            }
            let sym = &*((symtab + sym_idx * std::mem::size_of::<Elf32Sym>()) as *const Elf32Sym);
            if sym.st_name == 0 {
                continue;
            }
            let sym_name = CStr::from_ptr((strtab + sym.st_name as usize) as *const c_char);
            let Ok(sym_name) = sym_name.to_str() else { continue };

            for e in regs.iter() {
                if e.symbol != sym_name || !pattern_matches(&e.lib_pattern, &name) {
                    continue;
                }
                let got = (base + r.r_offset as usize) as *mut u32;
                let original = *got;
                if e.old_out != 0 {
                    *(e.old_out as *mut usize) = original as usize;
                }
                // v1.0.4：同 64 位 —— 按原权限临时放开，写完还原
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

#[repr(C)]
struct Elf64Rela {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
}

#[repr(C)]
struct Elf64Sym {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}
