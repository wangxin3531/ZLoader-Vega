//! 内存隐匿：把 liblsposed_loader.so 自身的**文件映射**替换成内容完全相同的**匿名映射**，
//! 使 `/proc/self/maps` 不再暴露 `/data/adb/modules/.../liblsposed_loader.so` 这条路径。
//!
//! ## 为什么不用 mmap(MAP_FIXED)
//!
//! 需求里写的是 `mmap(..., MAP_FIXED, -1, 0)` 覆写。但那个做法有个致命窗口期：
//! MAP_FIXED 会先把目标区间 unmap 掉，新映射是零填充，**要再过一步才能把内容写回去**。
//! 这段窗口里如果任何线程正在执行该页（.text）或在读 .rodata，立刻就是 SIGSEGV / 执行垃圾指令。
//! 而本库的 `bridge_main` / `on_specialize` / trampoline 就在 .text 里。
//!
//! 这里改用 `mremap(MREMAP_MAYMOVE | MREMAP_FIXED)`：
//! 先在临时匿名页里把内容完整复制好，再让内核在 mmap_lock 下**原子地**把该匿名页
//! 搬到目标地址。整个替换对其它 CPU 是原子的，替换后内容与原文件映射逐字节相同，
//! 正在执行的指令流不受影响。语义上等价于"覆写成匿名"，但没有窗口期。
//!
//! ## 权限
//!
//! 替换后按原 maps 的 perms 逐段 mprotect 回去。`.text` 是 `PROT_READ|PROT_EXEC`，
//! 数据段是 `PROT_READ|PROT_WRITE`，**任何时刻都不会出现 RWX**（严格 W^X）。
//!
//! ## 失败隔离
//!
//! 逐段处理，单段任何一步失败只跳过该段（并回滚临时页），绝不 panic、绝不影响注入主链路。
//! 设 `ZLB_NO_CONCEAL=1` 可整体关闭。

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};

/// 每个进程只做一次
static DONE: AtomicBool = AtomicBool::new(false);

// linux/prctl.h: #define PR_SET_VMA 0x53564d41
const PR_SET_VMA: libc::c_int = 0x5356_4d41;
const PR_SET_VMA_ANON_NAME: libc::c_ulong = 0;

// libc crate 在 android 目标上只给了 SYS_mremap 系统调用号，没有封装函数，
// 这里直接声明 bionic 导出的符号（libc.so 里确实有 mremap）。
extern "C" {
    fn mremap(
        old_address: *mut libc::c_void,
        old_size: libc::size_t,
        new_size: libc::size_t,
        flags: libc::c_int,
        new_address: *mut libc::c_void,
    ) -> *mut libc::c_void;
}
const MREMAP_MAYMOVE: libc::c_int = 1;
const MREMAP_FIXED: libc::c_int = 2;

/// 运行时页大小（4 KB / 16 KB）。掩码运算要求 2 的幂，拿到怪值一律当 4 KB。
pub fn page_size() -> usize {
    // sysconf 不会失败；退化成 4096 也只是少对齐几页
    let v = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let mut ps = if v > 0 { v as usize } else { 4096 };
    if !ps.is_power_of_two() {
        ps = 4096;
    }
    ps
}

/// v0.2.0：按运行时页大小向上取整。
///
/// 4 KB 设备上等价于 `(len + 0xfff) & !0xfff`；16 KB 设备上必须按 16384 对齐，
/// 否则 memfd 映射长度不足一页，mmap 出来的尾部会超出文件尺寸 → SIGBUS。
/// `ps` 传入 0 或非 2 的幂时退回 4096，与 `page_size()` 的兜底口径一致。
pub fn align_up(len: usize, ps: usize) -> usize {
    let ps = if ps.is_power_of_two() && ps > 0 { ps } else { 4096 };
    (len + ps - 1) & !(ps - 1)
}

#[cfg(test)]
mod page_align_tests {
    use super::align_up;
    #[test]
    fn align_up_4k() {
        assert_eq!(align_up(1, 4096), 4096);
        assert_eq!(align_up(4096, 4096), 4096);
        assert_eq!(align_up(4097, 4096), 8192);
    }

    #[test]
    fn align_up_16k() {
        assert_eq!(align_up(1, 16384), 16384);
        assert_eq!(align_up(16384, 16384), 16384);
        assert_eq!(align_up(16385, 16384), 32768);
        assert_eq!(align_up(20000, 16384), 32768);
    }

    #[test]
    fn align_up_bad_ps_falls_back_4k() {
        assert_eq!(align_up(1, 0), 4096);
        assert_eq!(align_up(4097, 3000), 8192);
    }
}

#[cfg(test)]
mod wx_strict_tests {
    use super::perms_to_prot;

    #[test]
    fn perms_to_prot_never_returns_wx_for_all_permutation_combinations() {
        let alphabet = [b'r', b'w', b'x', b'-', b'p', b's'];
        let mut checked = 0usize;
        for a in alphabet {
            for b in alphabet {
                for c in alphabet {
                    for d in alphabet {
                        let s = String::from_utf8(vec![a, b, c, d]).unwrap();
                        if let Some(prot) = perms_to_prot(&s) {
                            assert!(
                                (prot & libc::PROT_WRITE == 0)
                                    || (prot & libc::PROT_EXEC == 0),
                                "W^X violated for perms={s:?} prot={prot:#x}"
                            );
                        }
                        checked += 1;
                    }
                }
            }
        }
        assert_eq!(checked, 6usize.pow(4));
    }

    #[test]
    fn perms_to_prot_strips_write_on_rwxp_and_keeps_expected_bits() {
        assert_eq!(perms_to_prot("r-xp"), Some(libc::PROT_READ | libc::PROT_EXEC));
        assert_eq!(perms_to_prot("rw-p"), Some(libc::PROT_READ | libc::PROT_WRITE));
        assert_eq!(perms_to_prot("rwxp"), Some(libc::PROT_READ | libc::PROT_EXEC));
        assert_eq!(perms_to_prot("--xp"), Some(libc::PROT_EXEC));
        assert_eq!(perms_to_prot("---p"), None);
        assert_eq!(perms_to_prot("r"), None);
        assert_eq!(perms_to_prot("bad!!"), None);
    }
}

/// maps 的 perms 字段（如 "r-xp" / "rw-p" / "r--p"）→ mprotect 的 prot
fn perms_to_prot(perms: &str) -> Option<libc::c_int> {
    let b = perms.as_bytes();
    if b.len() < 3 {
        return None;
    }
    let mut prot = 0;
    if b[0] == b'r' {
        prot |= libc::PROT_READ;
    }
    if b[1] == b'w' {
        prot |= libc::PROT_WRITE;
    }
    if b[2] == b'x' {
        prot |= libc::PROT_EXEC;
    }
    // v0.5.0 严格 W^X：极端 maps（rwxp）也绝不把 W 和 X 同时交给 mprotect。
    // 代码页只需要可执行；保守剥离写权限，避免任何瞬时 RWX 窗口。
    if prot & libc::PROT_WRITE != 0 && prot & libc::PROT_EXEC != 0 {
        prot &= !libc::PROT_WRITE;
    }
    // 全无权限的段（---p）跳过，替换它没有意义
    if prot == 0 {
        return None;
    }
    Some(prot)
}

/// 把一段文件映射匿名化。返回 Ok(true) 表示已替换。
///
/// # Safety
/// 调用者需保证该进程此刻不会在 start..end 之间执行"正在被替换"的指令。
/// 由于 mremap 是原子替换且内容相同，这个约束实际上是自动满足的；
/// 但仍要求区间是真正的文件映射（由 /proc/self/maps 提供，天然成立）。
unsafe fn anonymize_range(start: usize, end: usize, prot: libc::c_int, label: &str) -> bool {
    let len = end.saturating_sub(start);
    if len == 0 || start % page_size() != 0 {
        return false;
    }

    // 1. 临时匿名页（先给读写，方便 memcpy）
    let tmp = libc::mmap(
        std::ptr::null_mut(),
        len,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        -1,
        0,
    );
    if tmp == libc::MAP_FAILED {
        return false;
    }

    // 2. 完整备份原内容（此时目标区间还是原文件映射，可读）
    std::ptr::copy_nonoverlapping(start as *const u8, tmp as *mut u8, len);

    // 3. 原子替换：把备份页搬到目标地址
    let moved = mremap(tmp, len, len, MREMAP_MAYMOVE | MREMAP_FIXED, start as *mut _);
    if moved == libc::MAP_FAILED {
        libc::munmap(tmp, len);
        return false;
    }

    // 4. 恢复原权限（严格按原 perms，绝不加 W+X）
    if libc::mprotect(start as *mut _, len, prot) != 0 {
        // 权限没设对就用原 perms 再试一次；仍失败则保持 RW，至少不会执行越权
        let _ = libc::mprotect(start as *mut _, len, prot & !libc::PROT_WRITE);
    }

    // 5. 伪装 VMA 名称（仅匿名映射可命名）
    let name = b"dalvik-jit-code-cache\0";
    libc::prctl(
        PR_SET_VMA,
        PR_SET_VMA_ANON_NAME as libc::c_ulong,
        start as libc::c_ulong,
        len as libc::c_ulong,
        name.as_ptr() as libc::c_ulong,
    );

    log::info!("conceal: {label} {start:#x}-{end:#x} ({len} B) -> anon");
    true
}

/// 扫描 /proc/self/maps，把路径含 `name_hint` 的所有段匿名化。
/// 返回成功替换的段数。
pub fn conceal_self(name_hint: &str) -> usize {
    if std::env::var_os("ZLB_NO_CONCEAL").is_some() {
        log::info!("conceal: 被 ZLB_NO_CONCEAL 关闭");
        return 0;
    }
    if DONE.swap(true, Ordering::SeqCst) {
        return 0; // 本进程已做过
    }

    let text = match fs::read_to_string("/proc/self/maps") {
        Ok(t) => t,
        Err(e) => {
            log::warn!("conceal: 读 maps 失败 {e}");
            return 0;
        }
    };

    let mut done = 0usize;
    for line in text.lines() {
        // 形如： 7c1a200000-7c1a200000 r-xp 00000000 fd:01 1234 /data/adb/.../liblsposed_loader.so
        let mut it = line.split_whitespace();
        let (range, perms) = match (it.next(), it.next()) {
            (Some(a), Some(b)) => (a, b),
            _ => continue,
        };
        // 第 3/4/5 个字段是 offset / dev / inode，路径在第 6 个
        let _off = it.next();
        let _dev = it.next();
        let _inode = it.next();
        let path = it.next().unwrap_or("");
        if path.is_empty() || !path.contains(name_hint) {
            continue;
        }

        let (s, e) = match range.split_once('-') {
            Some(v) => v,
            None => continue,
        };
        let (start, end) = match (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16)) {
            (Ok(a), Ok(b)) => (a, b),
            _ => continue,
        };
        let prot = match perms_to_prot(perms) {
            Some(p) => p,
            None => continue,
        };

        let label = if perms.contains('x') { ".text" } else if perms.contains('w') { ".data" } else { ".rodata" };
        // SAFETY: 区间来自 /proc/self/maps，必然是页对齐的文件映射；
        // mremap 原子替换且内容相同，不会破坏正在执行的指令流。
        if unsafe { anonymize_range(start, end, prot, label) } {
            done += 1;
        }
    }

    log::info!("conceal: 共匿名化 {done} 段（hint={name_hint}）");
    done
}

// ---------------------------------------------------------------------------
// solist / _r_debug 摘链
// ---------------------------------------------------------------------------

/// glibc 兼容的 link_map（bionic 的 `_r_debug.r_map` 也用它，ABI 公开且稳定）
#[repr(C)]
struct LinkMap {
    l_addr: usize,
    l_name: *const libc::c_char,
    l_ld: *const libc::c_void,
    l_next: *mut LinkMap,
    l_prev: *mut LinkMap,
}

/// struct r_debug { int r_version; struct link_map* r_map; ElfW(Addr) r_brk; ... }
/// 64 位上 r_version 占 4 字节 + 4 字节对齐填充，所以 r_map 在偏移 8。
const R_DEBUG_R_MAP_OFFSET: usize = 8;

static DONE_UNLINK: AtomicBool = AtomicBool::new(false);

fn conceal_disabled() -> bool {
    std::env::var_os("ZLB_NO_CONCEAL").is_some()
}

/// 从 `_r_debug.r_map`（link_map 双向链表）里摘掉本库节点。
///
/// 只改指针，**不 free**：link_map 由 linker 自己管理，释放它会破坏句柄池。
/// 摘掉之后 `dladdr` / backtrace 不再把我们的地址解析成模块名，但已加载的代码
/// 与符号不受影响（那两条链走的是 solist，不是这里）。
unsafe fn unlink_from_r_debug(name_hint: &str) -> bool {
    let sym = libc::dlsym(libc::RTLD_DEFAULT, b"_r_debug\0".as_ptr() as *const libc::c_char);
    if sym.is_null() {
        log::warn!("unlink: 找不到 _r_debug，跳过 r_map 摘链");
        return false;
    }

    let r_map_slot = (sym as *mut usize).add(R_DEBUG_R_MAP_OFFSET / std::mem::size_of::<usize>());
    let mut cur = *r_map_slot as *mut LinkMap;
    if cur.is_null() {
        log::warn!("unlink: _r_debug.r_map 为空");
        return false;
    }

    let mut depth = 0usize;
    while !cur.is_null() && depth < 4096 {
        let name_ptr = (*cur).l_name;
        if !name_ptr.is_null() {
            let name = std::ffi::CStr::from_ptr(name_ptr).to_string_lossy();
            if name.contains(name_hint) {
                let prev = (*cur).l_prev;
                let next = (*cur).l_next;
                if prev.is_null() {
                    // 它是链头，直接更新 r_map
                    *r_map_slot = next as usize;
                } else {
                    (*prev).l_next = next;
                }
                if !next.is_null() {
                    (*next).l_prev = prev;
                }
                // 断开自身（不 free）
                (*cur).l_next = std::ptr::null_mut();
                (*cur).l_prev = std::ptr::null_mut();
                log::info!("unlink: r_map 已摘除 {name} (l_addr={:#x})", (*cur).l_addr);
                return true;
            }
        }
        cur = (*cur).l_next;
        depth += 1;
    }

    log::warn!("unlink: r_map 里没找到 {name_hint}");
    false
}

/// 探查 bionic solist 的两个内部符号是否存在。
///
/// **为什么只探查不摘除**：
/// bionic 的 `soinfo->next` 偏移不是公开 ABI，Android 每个大版本都可能调整
/// （Android 15 对 soinfo 做过重排）。release 版 linker64 是 stripped 的，
/// `__dl__ZL6solist` / `__dl__ZL10g_dl_mutex` 这类内部符号通常根本不在
/// `.dynsym` 里。拿不到确定偏移就去遍历链表，等于按猜测的步长读任意内存，
/// 猜错一字节就是 SIGSEGV —— 而且崩在被注入的 App 里，很难归因。
///
/// 所以这里只报告可用性，交给上层日志判断；真正的 solist 摘除需要按具体
/// Android 版本核对 soinfo 布局后再实现。
unsafe fn probe_solist_symbols() -> (bool, bool) {
    let solist = libc::dlsym(libc::RTLD_DEFAULT, b"__dl__ZL6solist\0".as_ptr() as *const libc::c_char);
    let sonext = libc::dlsym(libc::RTLD_DEFAULT, b"__dl__ZL6sonext\0".as_ptr() as *const libc::c_char);
    (!solist.is_null(), !sonext.is_null())
}

/// 摘链入口。返回摘掉的节点数（0 或 1）。
///
/// 调用时机极其关键：**必须等 Vector-ZD 的模块 entry 跑完、8 个导出符号都
/// 已经 dlsym 完**再调。提前摘链会让后续 dlsym 找不到符号。
pub fn unlink_solist(name_hint: &str) -> usize {
    if conceal_disabled() {
        log::info!("unlink: 被 ZLB_NO_CONCEAL 关闭");
        return 0;
    }
    if DONE_UNLINK.swap(true, Ordering::SeqCst) {
        return 0;
    }

    let (has_solist, has_sonext) = unsafe { probe_solist_symbols() };
    log::info!(
        "unlink: solist 符号可用={has_solist} sonext 符号可用={has_sonext}（偏移未知，本轮不摘 solist）"
    );

    let n = if unsafe { unlink_from_r_debug(name_hint) } { 1 } else { 0 };
    log::info!("unlink: 完成，摘除 {n} 个节点（hint={name_hint}）");
    n
}
