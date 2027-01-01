//! v1.0.2 可选开关：抹掉第三方 Zygisk 模块 `.so` 的**路径映射痕迹**。
//!
//! 背景：模块加载后 `/proc/self/maps` 里会留下
//! `/dev/.zloader/lsposed/modules/<id>.so` 这样的条目，检测类 App 一眼就能看出来。
//! 本模块把这几个文件映射替换成"内容相同、来源匿名"的内存。
//!
//! 铁律（踩过坑，别改）：
//!   * **只在 `!is_server` 时调用** —— system_server 里做这件事历史上直接把系统搞崩；
//!   * **绝不动 `liblsposed_loader.so` 自身** —— 本模块的代码就在那个映射里执行，
//!     替换正在执行的 `.text` 必然 SIGSEGV（v1.3.2 的 conceal_self 事故）；
//!   * **默认关闭**，靠 `/dev/.zloader/lsposed/anon_thirdparty.flag` 显式开启，
//!     方便真机二分：怀疑是匿名化引发的问题，删 flag 重启即可排除。
//!
//! 流程（顺序不能反）：
//!   1. 匿名 mmap 一块可写内存；
//!   2. 把原映射的内容拷进去（此时原映射仍是可读的）；
//!   3. **对匿名块**执行 `mprotect`，恢复成目标区间原本的保护位
//!      （含 `PROT_EXEC`）—— 保护位取错的话，替换完代码页不可执行，模块当场废掉；
//!   4. `mremap(MREMAP_FIXED)` 用匿名块原子顶替目标区间 —— 地址不变，
//!      模块里已装好的钩子、GOT 全都指得准。
//!
//! 第 3 步同时是一道**自保护闸**：Android 上 `untrusted_app` 默认被 SELinux 拦
//! `execmem`，给匿名页加 `PROT_EXEC` 会直接失败。失败就放弃这一段、原映射原样保留，
//! 宁可匿名化不成功，也不能把还能用的模块换成不可执行的内存。
//!
//! 为什么不逐页 `mmap(MAP_FIXED)`：那会在目标区间留下一个新 vma，
//! 但内核要求先解除旧映射，中间存在"目标地址短暂无映射"的窗口，
//! 恰好有线程在里面执行就完了。`mremap` 是原子的。

use crate::abi::trace_api;

/// bionic 的 `mremap` 标志位，libc crate 没给 android 暴露。
const MREMAP_MAYMOVE: libc::c_int = 1;
const MREMAP_FIXED: libc::c_int = 2;
/// Linux `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, addr, len, name)`：
/// 给空名 memfd / 匿名映射打上 ART JIT 风格的中性 VMA 名，避免裸匿名可执行段。
const PR_SET_VMA: libc::c_int = 0x53564d41;
const PR_SET_VMA_ANON_NAME: libc::c_ulong = 0;
pub const ANON_VMA_NAME: &[u8] = b"dalvik-jit-code-cache\0";
// 前缀由宿主后端提供（`RuntimeBackend::module_payload_prefix`），核心不写死路径。

/// 开关是否打开（后端每次调用都重新判定，用户删 flag 即时生效）。

struct Seg {
    start: usize,
    end: usize,
    prot: i32,
    path: String,
}

fn parse_prot(perms: &str) -> i32 {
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
    prot
}

/// T3：为空名 memfd 映射打上 `dalvik-jit-code-cache` VMA 名；失败保持匿名映射语义。
pub unsafe fn name_anon_vma(addr: usize, len: usize) -> bool {
    let rc = libc::prctl(
        PR_SET_VMA,
        PR_SET_VMA_ANON_NAME,
        addr as libc::c_ulong,
        len as libc::c_ulong,
        ANON_VMA_NAME.as_ptr() as libc::c_ulong,
    );
    rc == 0
}

/// 分配一段空名 memfd 缓冲（失败回退 MAP_ANONYMOUS）。返回 (addr, fd)；fd=-1 表示匿名回退。
unsafe fn alloc_anon_buffer(len: usize) -> (usize, libc::c_int) {
    let name = common::memfd::MEMFD_NAME_C;
    let fd = libc::syscall(
        libc::SYS_memfd_create,
        name.as_ptr() as *const libc::c_char,
        (libc::MFD_CLOEXEC) as libc::c_uint,
    ) as libc::c_int;
    if fd >= 0 {
        if libc::ftruncate(fd, len as libc::off_t) == 0 {
            let p = libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            );
            if p != libc::MAP_FAILED {
                return (p as usize, fd);
            }
        }
        libc::close(fd);
    }
    let p = libc::mmap(
        std::ptr::null_mut(),
        len,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        -1,
        0,
    );
    if p == libc::MAP_FAILED {
        (libc::MAP_FAILED as usize, -1)
    } else {
        (p as usize, -1)
    }
}

/// 把 `[start, end)` 这段文件映射换成同内容的匿名内存（空名 memfd 优先）。
/// 成功返回 true。替换后 VMA 名统一为 `dalvik-jit-code-cache`，maps 不暴露模块路径。
unsafe fn replace_with_anon(seg: &Seg) -> bool {
    let len = seg.end - seg.start;
    if len == 0 {
        return false;
    }

    let (anon_addr, memfd) = alloc_anon_buffer(len);
    if anon_addr == libc::MAP_FAILED as usize {
        return false;
    }
    let anon = anon_addr as *mut libc::c_void;
    std::ptr::copy_nonoverlapping(seg.start as *const u8, anon as *mut u8, len);

    // 关键：保护位要打在**匿名块**上，mremap 会把它带过去。
    // 这一步失败（典型是 SELinux 拒 execmem）就整段放弃，原映射保持不动。
    if libc::mprotect(anon, len, seg.prot) != 0 {
        libc::munmap(anon, len);
        if memfd >= 0 { libc::close(memfd); }
        return false;
    }

    let flags = MREMAP_MAYMOVE | MREMAP_FIXED;
    let r = libc::syscall(
        libc::SYS_mremap,
        anon,
        len,
        len,
        flags,
        seg.start as *mut libc::c_void,
    );
    if r == -1 {
        libc::munmap(anon, len);
        if memfd >= 0 { libc::close(memfd); }
        return false;
    }
    // mremap 完成后映射已在新地址；空名 memfd 的 fd 可立即关闭，映射保持有效。
    if memfd >= 0 {
        libc::close(memfd);
    }
    // VMA 中性名：ART JIT cache 同名，规避裸 r-xp /memfd: 痕迹。
    let _ = name_anon_vma(seg.start, len);
    true
}

/// 遍历 `/proc/self/maps`，把第三方模块的每一段替换成匿名内存。
pub fn anonymize_third_party() {
    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
        trace_api("anon: 读 /proc/self/maps 失败，跳过");
        return;
    };

    let mut segs: Vec<Seg> = Vec::new();
    for line in maps.lines() {
        let mut it = line.split_whitespace();
        let (Some(range), Some(perms)) = (it.next(), it.next()) else { continue };
        // 依次跳过 offset / dev / inode，剩下的是路径
        let _ = it.next();
        let _ = it.next();
        let _ = it.next();
        let path = it.next().unwrap_or("");
        if !path.starts_with(crate::backend::backend().module_payload_prefix()) {
            continue;
        }
        let Some((s, e)) = range.split_once('-') else { continue };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(s, 16),
            usize::from_str_radix(e, 16),
        ) else {
            continue;
        };
        segs.push(Seg { start, end, prot: parse_prot(perms), path: path.to_string() });
    }

    if segs.is_empty() {
        trace_api("anon: 没有第三方模块映射需要处理");
        return;
    }

    let total = segs.len();
    let mut ok = 0usize;
    for seg in &segs {
        // 双保险：哪怕前缀判断失误，也绝不动本库自身
        if seg.path.contains("liblsposed_loader") || seg.path.contains("liblsposed.so") {
            continue;
        }
        let done = unsafe { replace_with_anon(seg) };
        if done {
            ok += 1;
        }
        trace_api(&format!(
            "anon: {} {:#x}-{:#x} prot={:#x} -> {}",
            seg.path,
            seg.start,
            seg.end,
            seg.prot,
            if done { "匿名" } else { "失败（原映射保持不动）" }
        ));
    }
    trace_api(&format!("anon: 完成 {ok}/{total} 段"));
}


#[cfg(test)]
mod t3_anon_mem_tests {
    use super::*;

    #[test]
    fn t3_anon_mem_uses_empty_memfd_and_art_like_vma_name() {
        assert_eq!(common::memfd::MEMFD_NAME, "");
        assert_eq!(ANON_VMA_NAME, b"dalvik-jit-code-cache\0");
        assert_eq!(PR_SET_VMA, 0x53564d41);
        // 在宿主上验证空名 memfd + PR_SET_VMA 可用性（老内核不支持命名则容忍）。
        unsafe {
            let (addr, fd) = alloc_anon_buffer(4096);
            assert_ne!(addr, libc::MAP_FAILED as usize);
            assert!(fd >= 0 || fd == -1);
            assert!(libc::mprotect(addr as *mut libc::c_void, 4096, libc::PROT_READ | libc::PROT_WRITE) == 0);
            let _ = name_anon_vma(addr, 4096);
            if fd >= 0 { libc::close(fd); }
            libc::munmap(addr as *mut libc::c_void, 4096);
        }
    }
}
