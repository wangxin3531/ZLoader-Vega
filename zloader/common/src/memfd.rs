//! memfd 命名：与 ART 的 `jit-cache` 彻底解耦。
//!
//! ## 为什么要改
//!
//! `memfd_create("jit-cache")` 会让目标进程的 `/proc/<pid>/maps` 出现
//! `/memfd:jit-cache (deleted)`。而 ART 自己在
//! `art/runtime/jit/jit_code_cache.cc` 里也用 `memfd_create("jit-cache")`
//! 建 JIT 代码缓存 —— 同一个进程里于是出现**两个不同 inode、同一个显示名**
//! 的映射。后果有三层：
//!
//! 1. **风控侧反常**：正常 Android 进程的 `/memfd:jit-cache` 只有 ART 那一份。
//!    多出一份同名但 inode/大小/权限都不同的映射，本身就是异常信号；
//! 2. **自己没法自证**：v0.1-beta2 真机验证时就踩了 —— 用
//!    `grep -c "jit-cache"` 数出 3 条，差点当成载荷加载成功，实际三条
//!    全是 ART 的 32 MB `r--s` 段；
//! 3. **理论上的连带风险**：ART 在低内存回收时会按映射特征筛选，撞名等于
//!    把自己的代码页混进别人的候选集。
//!
//! ## 改成什么
//!
//! 空名字。内核里 `d_name` 为空，maps 显示 `/memfd: (deleted)`（**冒号后紧跟
//! 一个空格**），与任何具名运行时区域都不冲突，同时依然不暴露任何路径。
//! 宿主机实测（Linux 6.8）：
//!
//! ```text
//! name=''          -> ... /memfd: (deleted)
//! name='jit-cache' -> ... /memfd:jit-cache (deleted)
//! ```
//!
//! ## 两个名字要分开
//!
//! `android_dlopen_ext` 的 `filename` 参数**不能**传空串：bionic 会把空
//! filename 当成"主可执行文件"处理（`solist` 里 soname 为空的特殊语义）。
//! 所以 maps 侧用空名，dlopen 侧单独给一个中性 soname，两者互不影响。
//!
//! maps 里显示的名字来自 `vm_file` 的 dentry，**不是** `filename` 参数 ——
//! 所以 `filename` 取什么都不影响 maps，只影响 `dl_iterate_phdr` 的 `dlpi_name`。

/// `memfd_create` 的名字。空串 = 内核里没有可读名字，maps 显示 `/memfd: (deleted)`。
pub const MEMFD_NAME: &str = "";

/// 传给 `syscall(SYS_memfd_create)` 的那一份，含结尾 NUL。
/// 空名只需要一个 `\0`。
pub const MEMFD_NAME_C: &[u8] = b"\0";

/// `android_dlopen_ext` 的 filename。仅作 soinfo 的 soname 标识，不参与查找。
/// 取一个中性的普通库名，避免在任何枚举 `dlpi_name` 的地方留下特征。
pub const MEMFD_SONAME: &[u8] = b"/anon.so\0";

/// maps 里按名字识别本模块映射用的前缀。
///
/// **结尾的空格不能省**：空名 memfd 的显示形态是 `/memfd: (deleted)`，
/// 而 ART 的是 `/memfd:jit-cache (deleted)`。带空格才能只命中前者。
pub const MEMFD_MAPS_PREFIX: &str = "/memfd: ";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_is_empty_and_nul_terminated() {
        assert!(MEMFD_NAME.is_empty());
        assert_eq!(MEMFD_NAME_C, &[0u8]);
        assert_eq!(MEMFD_NAME_C.len(), MEMFD_NAME.len() + 1);
    }

    #[test]
    fn soname_is_not_empty() {
        // bionic 对空 filename 有"主可执行文件"的特殊语义，必须非空。
        assert!(!MEMFD_SONAME.is_empty());
        assert_eq!(*MEMFD_SONAME.last().unwrap(), 0);
        assert_eq!(MEMFD_SONAME.len(), b"/anon.so".len() + 1);
    }

    #[test]
    fn maps_prefix_only_matches_anonymous() {
        let ours = "7f00-7f01 r-xp 00000000 00:01 2048  /memfd: (deleted)";
        let art = "6880-6a80 r--s 00000000 00:01 2078  /memfd:jit-cache (deleted)";
        assert!(ours.contains(MEMFD_MAPS_PREFIX));
        assert!(!art.contains(MEMFD_MAPS_PREFIX));
    }

    #[test]
    fn no_jit_cache_leaks_into_constants() {
        for s in [MEMFD_NAME, core::str::from_utf8(MEMFD_SONAME).unwrap()] {
            assert!(!s.contains("jit-cache"), "常量里仍有 jit-cache: {s}");
        }
    }
}
