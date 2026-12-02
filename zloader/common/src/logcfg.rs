//! 运行期日志开关。
//!
//! 老做法是 `debug_select!` 在编译期二选一：debug 构建给 `Trace`，release 构建给
//! `Info`。问题在于「想看细节」和「想省日志」变成了两次重新编译、两次刷模块。
//! 这里改成读一个开关文件：
//!
//! * 文件不存在 → `Info`，只留启动/退出、模块加载成败、作用域变更、错误；
//! * 文件存在   → `Trace`，`debug!` / `trace!` 全部放行。
//!
//! 开关在**进程启动时**读取一次（`android_logger::init_once` 只生效一次），
//! 所以 `touch` 之后要重启注入器——WebUI 上就是点一下「热重载注入器」。
//!
//! 为什么不做得更花哨（比如每次日志都 stat 一遍）：`log` 的级别过滤发生在宏内部，
//! 每行都 stat 等于给热路径加一次 syscall，得不偿失。启动读一次足够。

use std::path::Path;

use log::LevelFilter;

/// 调试开关文件。`touch /data/adb/zloader-vector/debug.flag` 后重启注入器生效。
pub const DEBUG_FLAG: &str = "/data/adb/zloader-vector/debug.flag";

/// 调试开关是否打开。
///
/// 会被 `tlog_debug` 这类「逐进程」日志调用，所以只做一次 `stat`，
/// 不读内容、不解析、不分配。文件不存在时 `exists()` 走的是 VFS 缓存，开销可忽略。
pub fn debug_enabled() -> bool {
    Path::new(DEBUG_FLAG).exists()
}

/// 当前进程应采用的日志级别。
///
/// 默认 `Info`：既保留排障所需的关键节点，又不让每次 fork / 每个非目标进程
/// 都往磁盘写一行。
pub fn log_level() -> LevelFilter {
    if debug_enabled() {
        LevelFilter::Trace
    } else {
        LevelFilter::Info
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_info_when_flag_absent() {
        // 宿主机上这个路径必然不存在；存在反而说明环境被污染了，跳过断言。
        if !Path::new(DEBUG_FLAG).exists() {
            assert_eq!(log_level(), LevelFilter::Info);
            assert!(!debug_enabled());
        }
    }

    #[test]
    fn flag_path_is_absolute_and_under_vardir() {
        assert!(DEBUG_FLAG.starts_with("/data/adb/zloader-vector/"));
        assert!(DEBUG_FLAG.ends_with("debug.flag"));
    }
}
