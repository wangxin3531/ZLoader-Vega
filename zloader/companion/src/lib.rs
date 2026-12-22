//! companion —— zloader 内置的 `connectCompanion` / `getModuleDir` 服务端（原 zl_companion 合并）
//!
//! 进程模型：
//!   * 常驻 root 进程，监听 `/dev/zloader-lsposed/companion.sock`；
//!   * 启动时尝试 `dlopen("/dev/zloader-lsposed/liblsposed.so")` 并解析
//!     `zygisk_companion_entry(int)`；**解析不到也照样常驻**（v1.4.4 起），
//!     因为本进程还负责 getModuleDir 的 root 代理；
//!   * accept 后先 peek 首字节决定走哪条路：
//!       0x01 → 目录代理：open("/data/adb/modules/<id>") 后 SCM_RIGHTS 回传 dirfd；
//!       0x02 → 第三方 companion：懒加载 <id> 的 arm64-v8a.so，把同一个 fd 交给
//!              它的 zygisk_companion_entry；
//!       其它 → 主载荷 entry（若存在），否则安全关闭。
//!
//! SELinux（设计要点，别退回"只 chcon 路径"的做法）：
//!   App / system_server 能否 connect，由两道检查决定：
//!     1. `connectto` —— 检查的是**服务端 socket 对象的 SID**。它在 socket()
//!        诞生时就定下，等于创建进程的域（本机是 ksu/su），**之后 chcon 路径不会
//!        改变它**。所以必须在 socket() 之前写 `/proc/self/attr/sockcreate`
//!        （等价 libselinux 的 setsockcreatecon），把 socket 对象本身标成
//!        zloader_companion_sock；
//!     2. `sock_file write` —— 这道检查才看路径 inode 的标签，所以路径也要标成
//!        zloader_companion_sock（对应规则在 sepolicy.rule）。
//!   两道检查的类型都收敛到 zloader_companion_sock，规则只需放行这一个类型；
//!   system_file 只作 setxattr 失败时的兜底标签。
//!   v0.1-beta6 P1-C：scope.sock 已拆成独立的 zloader_scope_sock（只给 su），
//!   两个 socket 的信任级别不同，**不要**再合并回一个类型。
//!
//! 线程模型下的两个坑（已处理）：
//!   * ABA 双重关闭：载荷（v2.2.2 被混淆，无法静态判断）若在 entry 内部自己
//!     close(fd)，这个 fd 号可能已被别的线程 accept / 本进程 open 复用，再 close
//!     会误杀别人的连接 —— 用 socket inode 做身份校验后再关；
//!   * 载荷若在 entry 里 fork+exec，accept 出来的 fd 不能被继承 —— accept4 带 SOCK_CLOEXEC。
//!   * 残余风险：载荷若在 entry 里直接 exit()/_exit()，会带走整个守护进程
//!     （线程不像进程可隔离）。依赖 service.sh 的守护循环在 15s 内拉起。

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::Write;
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicUsize, Ordering};

// 多线程写 /proc/self/attr/sockcreate 需串行化（进程全局属性）

/// v0.2（ZLD-100）：`REQ_FORCE_UNMOUNT` 的真正执行者由宿主（loader）注入。
///
/// companion 是独立 crate，不能反向依赖 loader 的 `umount`；用一个函数指针
/// 把「root 侧卸挂」能力接进来，保持 crate 依赖单向。
static FORCE_UNMOUNT_HANDLER: OnceLock<fn(i32, u32) -> bool> = OnceLock::new();

/// 注册强制卸载回调。重复注册被忽略（保留首个，进程内只有 loader 会调）。
pub fn set_force_unmount_handler(f: fn(i32, u32) -> bool) {
    let _ = FORCE_UNMOUNT_HANDLER.set(f);
}

include!("allow.rs");
include!("protocol.rs");
include!("workers.rs");
include!("worker_entry.rs");
include!("tests.rs");
include!("broker.rs");
