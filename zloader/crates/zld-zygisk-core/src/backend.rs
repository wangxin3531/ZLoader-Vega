//! `RuntimeBackend` —— XLoader (M4) × ZLoader-Vega (ZLD-100) v0.2 冻结接口。
//!
//! 设计边界：
//! * 本模块只定义**类型与 trait**，不含任何路径、socket、eBPF 依赖；
//! * `zld-zygisk-core` 内部所有对外部世界的访问都收敛到 `&'static dyn RuntimeBackend`；
//! * ZLoader-Vega 侧由 `VegaEbpfBackend` 实现（`/dev/zloader-lsposed/` 发现、companion
//!   socket、用户态 umount），XLoader M4-A 侧可自带实现而不改本 crate 一行。

use std::os::fd::RawFd;
use std::sync::OnceLock;

// ---------------------------------------------------------------------------
// 冻结常量（v0.2）
// ---------------------------------------------------------------------------

/// 进程已获 root 授权（Zygisk 官方 `getFlags` 语义）。
pub const PROCESS_GRANTED_ROOT: u32 = 1 << 0;
/// 进程在 DenyList 上。
pub const PROCESS_ON_DENYLIST: u32 = 1 << 1;
/// 模块描述符：主框架载荷（永不 `dlclose`）。
pub const MOD_FLAG_PRIMARY: u32 = 1 << 0;
/// 模块描述符：具备 companion 通道。
pub const MOD_FLAG_HAS_COMPANION: u32 = 1 << 1;

// ---------------------------------------------------------------------------
// 冻结枚举 / 结构体（v0.2）
// ---------------------------------------------------------------------------

/// 进程在三分区模型里的归属（v0.2 合同字节级取值）。
///
/// `Unknown = 0` 只用于信息缺失，绝不据此扩大注入面。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeZone {
    /// `system_server` / uid 1000 等核心系统身份。
    CoreSystem = 1,
    /// 存储 FUSE 相关的 media 进程。
    MediaFuse = 2,
    /// 普通 App。
    App = 3,
    Unknown = 0,
}

/// 目标进程的 CPU 位宽（编译期决定，运行期不做猜测）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetArch {
    Arm64,
    Arm32,
    X86_64,
    Unknown,
}

impl TargetArch {
    /// 当前进程应使用的位宽。
    pub const fn current() -> Self {
        #[cfg(all(target_arch = "aarch64", target_pointer_width = "64"))]
        {
            TargetArch::Arm64
        }
        #[cfg(all(target_arch = "arm", target_pointer_width = "32"))]
        {
            TargetArch::Arm32
        }
        #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
        {
            TargetArch::X86_64
        }
        #[cfg(not(any(
            all(target_arch = "aarch64", target_pointer_width = "64"),
            all(target_arch = "arm", target_pointer_width = "32"),
            all(target_arch = "x86_64", target_pointer_width = "64")
        )))]
        {
            TargetArch::Unknown
        }
    }
}

/// 模块遵循的 Zygisk ABI 家族（v0.2 合同定义，与 CPU 位宽正交）。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleAbiKind {
    /// 官方 Zygisk API v1–v5。
    StandardV1ToV5 = 1,
    /// Zygisk Next v3/v4 扩展家族。
    ZygiskNextV3V4 = 2,
}

/// 一次 `Specialize` 的目标进程上下文。
#[derive(Debug, Clone)]
pub struct ProcessContext {
    pub pid: i32,
    pub uid: i32,
    pub is_system_server: bool,
    /// 真实包名/进程名。取不到时为 `None`，**不得**回填 `zygote64` 之类的占位名。
    pub process_name: Option<String>,
    pub zone: ScopeZone,
    pub arch: TargetArch,
}

impl ProcessContext {
    /// 上报/记录用的规范名：优先包名，其次 system_server，最后 `pid:<n>`。
    ///
    /// 明确禁止回退到 `/proc/<pid>/cmdline` 里的 `zygote64` / `usap32` —— 那是
    /// v0.6.0 修掉的 `app:zygote64` 误记来源。
    pub fn nice_name(&self) -> String {
        if let Some(name) = self.process_name.as_deref() {
            let name = name.trim();
            if !name.is_empty() {
                return name.to_string();
            }
        }
        if self.is_system_server {
            "system_server".to_string()
        } else {
            format!("pid:{}", self.pid)
        }
    }
}

/// 后端下发给核心的一个待加载模块。
#[derive(Debug, Clone)]
pub struct ModuleDescriptor {
    /// 模块 ID（`[A-Za-z0-9_-]{1,63}`，由后端保证合法）。
    pub module_id: String,
    /// 上报用的规范名，通常是包名或模块 ID，绝不含 `app:zygote64`。
    pub nice_name: String,
    /// 模块 `.so` 的绝对路径。核心只负责 `open` + 加载，不再自己拼路径。
    pub so_path: String,
    /// [`MOD_FLAG_PRIMARY`] / [`MOD_FLAG_HAS_COMPANION`] 组合。
    pub flags: u32,
    pub arch: TargetArch,
    /// 模块遵循的 Zygisk ABI 家族。
    pub abi: ModuleAbiKind,
    /// 后端已打开的 ELF memfd（`>= 0` 时核心直接映射，映射后立即 `close`）。
    /// `-1` 表示未提供，核心回退按 [`Self::so_path`] 打开。
    pub elf_memfd: RawFd,
    /// 内部只读模板 fd（`getModuleDir` 的 `F_DUPFD_CLOEXEC` 源）。
    /// `-1` 表示后端暂无模板，核心会回退 `RuntimeBackend::module_dir()`。
    pub module_dir_fd: RawFd,
}

impl ModuleDescriptor {
    pub fn is_primary(&self) -> bool {
        self.flags & MOD_FLAG_PRIMARY != 0
    }

    pub fn has_companion(&self) -> bool {
        self.flags & MOD_FLAG_HAS_COMPANION != 0
    }
}

/// 模块在一次 `Specialize` 结束时的最终状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleRuntimeState {
    /// 仍常驻在目标进程地址空间。
    LoadedResident,
    /// 模块自己要求 `DLCLOSE_MODULE_LIBRARY` 并已卸载。
    LoadedAndSelfUnloaded,
    /// 加载/回调失败（已被隔离，不影响其它模块）。
    LoadFailed,
    /// 后端判定本进程不需要该模块。
    Skipped,
}

/// `report_module_status()` 的载荷。
#[derive(Debug, Clone)]
pub struct ModuleRuntimeStatus {
    pub module_id: String,
    pub nice_name: String,
    pub state: ModuleRuntimeState,
    /// 失败原因；成功时为 `None`。禁止空字符串冒充原因。
    pub reason: Option<String>,
}

// ---------------------------------------------------------------------------
// 冻结 trait（7 个方法）+ v0.2 扩展位（带默认实现）
// ---------------------------------------------------------------------------

/// 宿主后端。核心只通过它接触外部世界。
pub trait RuntimeBackend: Send + Sync {
    /// 控制通道 fd；`-1` 表示当前无可用的匿名控制通道。
    fn control_fd(&self) -> RawFd;

    /// 本进程应该加载哪些模块（已按 uid/包名/作用域过滤、已排序）。
    fn fetch_modules_for_process(&self, ctx: &ProcessContext) -> Vec<ModuleDescriptor>;

    /// 为模块建立 companion 连接；失败返回 `-1`（绝不 panic）。
    ///
    /// v0.2 合同签名接收 `module_id`，XLoader 可直接序列化为 `OP_CONNECT_COMPANION`。
    fn connect_companion(&self, module_id: &str) -> RawFd;

    /// 模块把一个 fd 登记进豁免表后的回调（后端可记录/审计）。
    fn on_exempt_fd(&self, fd: RawFd);

    /// `setOption(FORCE_DENYLIST_UNMOUNT)`：请求对目标进程强制卸载。
    ///
    /// 返回 `0` 或负 errno（`-ENOENT` / `-EAGAIN` / `-ETIMEDOUT` …）。
    fn request_force_unmount(&self, uid: u32, pid: i32) -> i32;

    /// 上报模块最终状态。
    fn report_module_status(&self, status: &ModuleRuntimeStatus);

    /// 封口并关闭控制通道：此后 `connect_companion()` 必须确定性返回 `-1`。
    fn seal_and_close_control(&self);

    // ---- v0.2 扩展位（默认实现保证 M4-A 只实现上面 7 个也能编译） ----

    /// `getModuleDir()` 的模板缺失时的兜底（companion → 镜像 → 本地目录）。
    fn module_dir(&self, _module: &ModuleDescriptor) -> RawFd {
        -1
    }

    /// Zygisk `getFlags()` 的真实来源（root 授权 / DenyList）。
    ///
    /// v0.6.3：`PROCESS_GRANTED_ROOT` 仅在进程真实 uid==0 时置位；
    /// `PROCESS_ON_DENYLIST` 来自共享策略页的真实 umount/denylist 作用域，
    /// 不再恒返回 0，也绝不用“是否在注入作用域”冒充。
    fn process_flags(&self, ctx: &ProcessContext) -> u32 {
        let mut flags = 0u32;
        if ctx.uid == 0 {
            flags |= PROCESS_GRANTED_ROOT;
        }
        if ctx.uid != 0 {
            let policy = self.global_policy_v2();
            let name = ctx.process_name.as_deref().unwrap_or("");
            if common::memfd::policy_should_denylist(&policy, name, name, ctx.uid) {
                flags |= PROCESS_ON_DENYLIST;
            }
        }
        flags
    }

    /// `zn_modules.list` 的正文（Zygisk Next 模块清单，核心只解析不拼路径）。
    fn zn_module_list(&self) -> Option<String> {
        None
    }

    /// 是否强制走系统 linker 调试档。
    fn use_system_linker(&self) -> bool {
        false
    }

    /// 是否对第三方模块做路径匿名化（`anon.rs`）。
    fn anon_third_party(&self) -> bool {
        false
    }

    /// 第三方模块载荷目录前缀，用于 `anon.rs` 判断"这个映射是不是我们的模块"。
    fn module_payload_prefix(&self) -> &'static str {
        ""
    }

    /// `<vardir>/no_self_unload.flag` 是否存在（存在则桥接库不自我卸载）。
    fn no_self_unload(&self) -> bool {
        false
    }

    /// vega101 W1：只读共享策略页 fd。默认读取启动时注入的环境变量；
    /// 宿主实现可直接返回守护发布的 sealed memfd，零 IPC 查询。
    fn global_policy_fd(&self) -> RawFd {
        common::memfd::policy_fd_from_env()
    }

    /// vega101 W1：直接 mmap 共享页读取全局策略（魔数/序号校验失败回退默认值）。
    fn global_policy(&self) -> common::memfd::SharedProcFlags {
        let fd = self.global_policy_fd();
        if fd >= 0 {
            if let Ok(flags) = common::memfd::map_shared_flags(fd) {
                return flags;
            }
        }
        common::memfd::SharedProcFlags::default()
    }

    /// T4：直接 mmap v2 共享策略页（活跃作用域/卸载作用域/跳过名单）。
    fn global_policy_v2(&self) -> common::memfd::SharedPolicy {
        let fd = self.global_policy_fd();
        if fd >= 0 {
            if let Ok(p) = common::memfd::map_shared_policy(fd) {
                return p;
            }
        }
        common::memfd::SharedPolicy::default()
    }

    /// T4：派生侧直接内存查表判断当前进程是否在共享跳过名单内，零 IPC。
    fn policy_should_skip(&self, ctx: &ProcessContext) -> bool {
        let policy = self.global_policy_v2();
        let pkg = ctx.process_name.as_deref().unwrap_or("");
        common::memfd::policy_should_skip(
            &policy, pkg, pkg, ctx.uid, ctx.is_system_server,
        )
    }
}

/// 未安装后端时的空实现：不加载任何模块，所有查询返回安全默认值。
///
/// 单测、独立 `cargo test -p zld-zygisk-core` 与 XLoader 早期集成都跑在它上面，
/// 因此它必须**永不 panic、永不 open 任何路径**。
pub struct NullBackend;

impl RuntimeBackend for NullBackend {
    fn control_fd(&self) -> RawFd {
        -1
    }
    fn fetch_modules_for_process(&self, _ctx: &ProcessContext) -> Vec<ModuleDescriptor> {
        Vec::new()
    }
    fn connect_companion(&self, _module_id: &str) -> RawFd {
        -1
    }
    fn on_exempt_fd(&self, _fd: RawFd) {}
    fn request_force_unmount(&self, _uid: u32, _pid: i32) -> i32 {
        0
    }
    fn report_module_status(&self, _status: &ModuleRuntimeStatus) {}
    fn seal_and_close_control(&self) {}
}

static BACKEND: OnceLock<&'static dyn RuntimeBackend> = OnceLock::new();
static NULL_BACKEND: NullBackend = NullBackend;

/// 注册宿主后端。进程内只允许注册一次，重复注册被忽略（保留首个，避免热重载竞态）。
pub fn install_backend(backend: &'static dyn RuntimeBackend) -> bool {
    BACKEND.set(backend).is_ok()
}

/// 取当前后端；未注册时返回 [`NullBackend`]。
pub fn backend() -> &'static dyn RuntimeBackend {
    BACKEND.get().copied().unwrap_or(&NULL_BACKEND)
}

/// 是否已注册真实后端（供单测断言安装状态）。
pub fn has_backend() -> bool {
    BACKEND.get().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_flag_values() {
        assert_eq!(PROCESS_GRANTED_ROOT, 0x1);
        assert_eq!(PROCESS_ON_DENYLIST, 0x2);
        assert_eq!(MOD_FLAG_PRIMARY, 0x1);
        assert_eq!(MOD_FLAG_HAS_COMPANION, 0x2);
    }

    #[test]
    fn descriptor_flags_helpers() {
        let d = ModuleDescriptor {
            module_id: "zygisk_vector".into(),
            nice_name: "com.example".into(),
            so_path: "/x.so".into(),
            flags: MOD_FLAG_PRIMARY | MOD_FLAG_HAS_COMPANION,
            arch: TargetArch::Arm64,
            abi: ModuleAbiKind::StandardV1ToV5,
            elf_memfd: -1,
            module_dir_fd: -1,
        };
        assert!(d.is_primary());
        assert!(d.has_companion());

        let d = ModuleDescriptor { flags: 0, ..d };
        assert!(!d.is_primary());
        assert!(!d.has_companion());
    }

    #[test]
    fn nice_name_never_falls_back_to_zygote() {
        let mut ctx = ProcessContext {
            pid: 4242,
            uid: 10123,
            is_system_server: false,
            process_name: None,
            zone: ScopeZone::App,
            arch: TargetArch::Arm64,
        };
        assert_eq!(ctx.nice_name(), "pid:4242");
        ctx.process_name = Some("  ".into());
        assert_eq!(ctx.nice_name(), "pid:4242");
        ctx.process_name = Some("com.android.providers.media.module".into());
        assert_eq!(ctx.nice_name(), "com.android.providers.media.module");
        ctx.process_name = None;
        ctx.is_system_server = true;
        assert_eq!(ctx.nice_name(), "system_server");
    }

    #[test]
    fn null_backend_is_safe_and_empty() {
        let b = NullBackend;
        let ctx = ProcessContext {
            pid: 1,
            uid: 0,
            is_system_server: false,
            process_name: None,
            zone: ScopeZone::Unknown,
            arch: TargetArch::Unknown,
        };
        assert_eq!(b.control_fd(), -1);
        assert!(b.fetch_modules_for_process(&ctx).is_empty());
        assert_eq!(b.module_dir(&ModuleDescriptor {
            module_id: "m".into(),
            nice_name: "m".into(),
            so_path: "/m.so".into(),
            flags: 0,
            arch: TargetArch::Unknown,
            abi: ModuleAbiKind::StandardV1ToV5,
            elf_memfd: -1,
            module_dir_fd: -1,
        }), -1);
        // v0.6.3：真实 uid=0 才置 PROCESS_GRANTED_ROOT；普通 uid 且无 denylist 作用域为 0。
        assert_eq!(b.process_flags(&ctx), PROCESS_GRANTED_ROOT);
        let mut app = ctx.clone();
        app.uid = 10123;
        app.process_name = Some("com.example.app".into());
        assert_eq!(b.process_flags(&app), 0);
        assert!(b.zn_module_list().is_none());
    }

    #[test]
    fn global_policy_maps_sealed_memfd_without_ipc() {
        struct FdBackend(RawFd);
        impl RuntimeBackend for FdBackend {
            fn control_fd(&self) -> RawFd { -1 }
            fn fetch_modules_for_process(&self, _: &ProcessContext) -> Vec<ModuleDescriptor> { Vec::new() }
            fn connect_companion(&self, _: &str) -> RawFd { -1 }
            fn on_exempt_fd(&self, _: RawFd) {}
            fn request_force_unmount(&self, _: u32, _: i32) -> i32 { 0 }
            fn report_module_status(&self, _: &ModuleRuntimeStatus) {}
            fn seal_and_close_control(&self) {}
            fn global_policy_fd(&self) -> RawFd { self.0 }
        }
        let flags = common::memfd::SharedProcFlags::new(2, true, false);
        let owned = common::memfd::create_sealed_flags(flags).expect("memfd");
        let fd = std::os::fd::AsRawFd::as_raw_fd(&owned);
        let b = FdBackend(fd);
        assert_eq!(b.global_policy(), flags);
        assert_eq!(b.global_policy(), flags);
        let bad = FdBackend(-1);
        assert_eq!(bad.global_policy().magic, 0);
        assert_eq!(NullBackend.global_policy().magic, 0);
    }

    #[test]
    fn current_arch_matches_build_target() {
        #[cfg(all(target_arch = "aarch64", target_pointer_width = "64"))]
        assert_eq!(TargetArch::current(), TargetArch::Arm64);
    }
}