//! v0.2.2：自研用户态 ELF 加载器（**不调用系统 linker 加载目标模块**）。
//!
//! 设计目标：
//!   * 模块与桥接库不走 `dlopen` / `android_dlopen_ext`，不进入 bionic 的 `soinfo`
//!     链表，`solist` 枚举里看不到它们；
//!   * 全部 `PT_LOAD` 先走一整块匿名 `PROT_NONE` 预留，独立非可写 PF_X 段再用
//!     空名密封 memfd 做一次文件背书 r-xp 映射，避免 2.87 MB 匿名可执行段；其余段
//!     `mprotect(RW)+fill_segment`，重定位后按 `PF_R/PF_W/PF_X` 收口；
//!   * 解析 `DT_VERSYM` / `DT_VERNEED` / `DT_VERNEEDNUM`，按版本要求定向查 soname；
//!   * 私有模块表记录 base/phdr/phnum/TLS modid，模块导入的 `dl_iterate_phdr` 先遍历
//!     私有表再委托系统 libc；`__cxa_atexit` / `__cxa_finalize` 走模块级私有队列，
//!     不写宿主 libc 全局 exit-handler 表；
//!   * 支持 `DT_RELR` / `DT_ANDROID_REL[A]` / `PT_TLS`（DTPMOD/DTPREL/TLSDESC）。
//!
//! 回退边界：
//!   * `DT_TEXTREL` → `TextReloc`，调用方回退系统 linker 调试档；
//!   * 未支持的重定位类型 / 强未定义符号 → 回退；
//!   * 任何映射或解析失败都 munmap 已映射区间。

#![allow(clippy::missing_safety_doc)]
#![allow(unsafe_op_in_unsafe_fn)]

use std::collections::HashMap;
use std::ffi::{c_void, CString};
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;

use anyhow::Result;

// ---------------------------------------------------------------------------
// 常量
// ---------------------------------------------------------------------------


include!("types_tls.rs");
include!("registry.rs");
include!("parse.rs");
include!("symlookup.rs");
include!("elf_ext.rs");
include!("handle.rs");
include!("load.rs");
include!("map.rs");
include!("hash.rs");
include!("tests.rs");
