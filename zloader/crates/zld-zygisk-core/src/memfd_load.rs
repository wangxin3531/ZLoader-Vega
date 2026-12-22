//! v0.2：载荷内存化加载（memfd）。
//!
//! 为什么要这个模块：
//! `/dev/zloader-lsposed/*.so` 是 tmpfs 上的**真实文件**，一旦 dlopen，
//! `/proc/<pid>/maps` 就会原样留下这条路径 —— 检测方 grep 一次就拿到完整特征，
//! 而且 fork 出的每个 App 都继承同一行。改成 memfd 之后，内核里没有可追溯的
//! dentry，maps 只显示 `/memfd: (deleted)`，bytecode 扫描和
//! "有没有 /data/adb 路径的 so" 这类规则同时失效。
//!
//! 边界（和 `anon.rs` 的铁律一致）：
//!   * 只处理**还没加载**的文件。已经在执行的映射一律不动 —— 替换正在跑的
//!     `.text` 必 SIGSEGV；
//!   * memfd 建不出来（老内核 / SELinux / 内存不足）时由调用方回退到直接
//!     `File::open`，不阻断模块加载；
//!   * 写完立刻打 seal（GROW/SHRINK/WRITE/SEAL），加载后代码页不可能被改写。
//!
//! 注意：maps 里显示的名字来自 `vm_file` 的 dentry，不是 `android_dlopen_ext`
//! 的 filename 参数。v0.1-beta2 曾用 `jit-cache` 作名字，与 ART 自己的 JIT 代码
//! 缓存撞名，导致同一进程出现两个不同 inode 的同名映射；v0.1-beta3 起改用空名
//! （`common::memfd::MEMFD_NAME`），maps 显示 `/memfd: (deleted)`。

use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;

use anyhow::Result;
use memfd::{FileSeal, MemfdOptions};

/// 把 `path` 整个读进一个带 seal 的 memfd，返回可直接交给
/// `android_dlopen_ext(ANDROID_DLEXT_USE_LIBRARY_FD)` 的 fd。
///
/// `tag` 会出现在 `/proc/<pid>/maps` 的 `/memfd:<tag> (deleted)` 里。
///
/// v0.1-beta3 起统一传空串（`common::memfd::MEMFD_NAME`）：与 ART 的
/// `jit-cache` 彻底解耦，maps 显示 `/memfd: (deleted)`，既不撞名也不可追溯。
/// 空 tag 在 `memfd_create` 里是合法的，内核只把 `d_name` 留空。
pub fn open_as_memfd(path: &str, tag: &str) -> Result<OwnedFd> {
    let mut src = File::open(path)?;
    let mfd = MemfdOptions::default().allow_sealing(true).create(tag)?;

    {
        // as_file() 是 &File，&File 实现了 Write；copy 走 sendfile/splice 之外的
        // 普通读写，1.6MB 量级一次就够了。
        let mut dst = mfd.as_file();
        let n = io::copy(&mut src, &mut dst)?;
        if n == 0 {
            anyhow::bail!("{path} 为空，拒绝以空 memfd 加载");
        }
    }

    // 写完封死。任何一步失败都不算致命 —— 没有 seal 的 memfd 依然能加载，
    // 只是少了一层"代码页不可改写"的保护。
    let _ = mfd.add_seal(FileSeal::SealGrow);
    let _ = mfd.add_seal(FileSeal::SealShrink);
    let _ = mfd.add_seal(FileSeal::SealWrite);
    let _ = mfd.add_seal(FileSeal::SealSeal);

    Ok(mfd.into_file().into())
}
