use std::fmt::{Debug, Formatter};
use std::mem;
use std::os::fd::{AsFd, OwnedFd};
use std::pin::Pin;

use anyhow::Result;
use fragile::Fragile;
use jni_sys::JNIEnv;
use common::zygote::SpecializeArgs;

use crate::abi::{ApiAbi, AppSpecializeArgs, ModuleAbi, ModuleContext, ServerSpecializeArgs};
use crate::backend::{ModuleDescriptor, ProcessContext};
use crate::dlfcn::{dlopen_fd, dlsym, LibraryHandle};

pub struct ZygiskModule {
    id: String,
    entry: fn(*const ApiAbi, JNIEnv),
    api: Fragile<Pin<Box<ApiAbi>>>,
    /// v1.0.4：dlopen 句柄。模块喊 `DLCLOSE_MODULE_LIBRARY` 时用它真正卸载，
    /// 让 .so 从 `/proc/self/maps` 里消失（否则一开模块就全网裸奔）。
    handle: LibraryHandle,
    /// v0.6.4-121：entry/pre 异常回滚后置位；之后 afterSpecialize 的 dlclose
    /// 阶段必须跳过本模块，禁止重复 dlclose 或再次访问已释放的 dir_fd/映射。
    rollback_done: bool,
    /// v0.6.5-130：生命周期事件所需的进程/包名快照（不依赖已被回滚的 ctx）。
    process_pkg: String,
    process_pid: i32,
}

impl Debug for ZygiskModule {
    fn fmt(&self, fmt: &mut Formatter<'_>) -> std::fmt::Result {
        write!(fmt, "ZygiskModule {{ id = {} }}", self.id)
    }
}

macro_rules! impl_callback {
    ($name: ident, $args_type: ty) => {
        pub fn $name(&self, args: $args_type) -> bool {
            let Some(module) = self.module() else {
                return false;
            };
            (module.$name)(module.imp, args);
            true
        }
    };
}

impl ZygiskModule {
    pub fn new(
        descriptor: ModuleDescriptor,
        process: ProcessContext,
        fd: OwnedFd,
    ) -> Result<Pin<Box<Self>>> {
        let handle = dlopen_fd(fd.as_fd(), libc::RTLD_NOW)?;
        // v0.6.3：入口符号缺失时必须先回滚已加载的库句柄/内存映射，再返回错误，
        // 不能把已 dlopen 的句柄留在栈上随 drop 静默泄漏。
        let sym = match dlsym(&handle, "zygisk_module_entry") {
            Ok(sym) => sym,
            Err(err) => {
                handle.close();
                return Err(anyhow::anyhow!("symbol_missing: zygisk_module_entry ({err})"));
            }
        };
        let entry_fn: fn(*const ApiAbi, JNIEnv) = unsafe { mem::transmute(sym) };
        let id = descriptor.module_id.clone();
        let process_pkg = process.nice_name();
        let process_pid = process.pid;

        Ok(Box::pin(Self {
            id,
            entry: entry_fn,
            api: Fragile::new(Box::pin(ApiAbi::new(descriptor, process))),
            handle,
            rollback_done: false,
            process_pkg,
            process_pid,
        }))
    }

    /// 本模块的 `ModuleContext` 指针（供回调窗口绑定 / exemptFd 归属）。
    pub fn ctx_ptr(&self) -> *mut ModuleContext {
        self.api().impl_ptr
    }

    /// 关闭本模块的 `getModuleDir` 模板 fd（`AfterSpecialize` 第 ④ 步，幂等）。
    /// 只关模板，模块通过 `F_DUPFD_CLOEXEC` 拿到的副本不受影响。
    pub fn close_cached_dir_fd(&self) {
        let ctx = self.api().impl_ptr;
        if ctx.is_null() {
            return;
        }
        unsafe {
            let fd = (*ctx).cached_dir_fd;
            if fd >= 0 {
                libc::close(fd);
                (*ctx).cached_dir_fd = -1;
            }
        }
    }

    /// 本模块登记过的豁免 fd 快照（去重后）。
    pub fn exempted_fds(&self) -> Vec<i32> {
        let ctx = self.api().impl_ptr;
        if ctx.is_null() {
            return Vec::new();
        }
        unsafe { (*ctx).exempted_fds.clone() }
    }

    /// v0.6.4-121：specialize 收尾后清空豁免 fd 集合（只清登记，不关 fd），
    /// 防止常驻桥接库把本轮放行的 fd 号带到下一次清理/复用。
    pub fn clear_exempted_fds(&self) -> usize {
        let ctx = self.api().impl_ptr;
        if ctx.is_null() {
            return 0;
        }
        unsafe { crate::abi::clear_ctx_exempted_fds(&mut *ctx) }
    }
    
    #[allow(dead_code)]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// v0.6.5-130：生命周期事件字段（module_id 由调用方 desc 提供）。
    pub fn process_pkg(&self) -> &str {
        &self.process_pkg
    }

    pub fn process_pid(&self) -> i32 {
        self.process_pid
    }
    
    fn api(&self) -> &ApiAbi {
        self.api.get()
    }
    
    /// v1.4.4：`+0x00` 现在是 ModuleContext 指针，module_abi 挂在上下文里。
    /// 模块若从未注册（entry 里没调 registerModule），这里返回 None ——
    /// 调用方跳过回调即可，绝不解引用空指针（本 crate 是 panic=abort，
    /// 一次空指针解引用就是 system_server 软重启）。
    /// 是否已在 entry 中调用 `registerModule` 注册有效 ABI。
    pub fn is_registered(&self) -> bool {
        self.module().is_some()
    }

    fn module(&self) -> Option<&ModuleAbi> {
        unsafe {
            let impl_ptr = self.api().impl_ptr;
            if impl_ptr.is_null() {
                return None;
            }
            let abi = (*impl_ptr).module_abi;
            if abi.is_null() {
                None
            } else {
                Some(&*abi)
            }
        }
    }
    
    pub fn entry(&self, env: JNIEnv) {
        (self.entry)(self.api(), env);
    }

    // ========================================================================
    // v1.0.4：DLCLOSE_MODULE_LIBRARY
    // ========================================================================

    /// 模块是否调过 `setOption(DLCLOSE_MODULE_LIBRARY)`。
    /// 模块句柄是否仍处于已加载状态（未被 dlclose 回收）。
    pub fn is_loaded(&self) -> bool {
        !self.handle.is_null()
    }

    pub fn dlclose_requested(&self) -> bool {
        unsafe {
            let ctx = self.api().impl_ptr;
            !ctx.is_null() && (*ctx).dlclose_requested
        }
    }

    /// 真正卸载本模块的 `.so`；返回 `true` 表示本次执行了 dlclose。
    ///
    /// 顺序有讲究：**先把 `ModuleContext.module_abi` 置空再 dlclose**。
    /// 置空后 `module()` 一律返回 `None`，任何迟到的回调都会走"未注册"分支
    /// 直接返回 false，绝不会跳进已卸载的代码页；反过来做就是 UAF。
    /// 模块自己的 `entry` 指针同样悬垂，但 `entry` 只在 zygote 阶段调用过，
    /// 那时还没到 dlclose。
    pub fn dlclose_if_requested(&mut self) -> bool {
        // v0.6.4-121：已异常回滚的模块句柄/目录 fd 已释放，禁止重复 dlclose。
        if self.rollback_done || self.handle.is_null() || !self.dlclose_requested() {
            return false;
        }
        unsafe {
            let ctx = self.api().impl_ptr;
            if !ctx.is_null() {
                (*ctx).module_abi = std::ptr::null();
            }
        }
        // v0.6.4-121：先按 owner 复原该模块打过的 PLT/GOT 槽位（幂等），
        // 再真正卸载库句柄；未登记过 patch 时为空操作。
        let restored = crate::plthook::restore_owner(&self.id);
        if restored > 0 {
            crate::abi::trace_api(&format!(
                "mod[{}]: restored {restored} PLT/GOT slot(s) before dlclose",
                self.id
            ));
        }
        self.clear_exempted_fds();
        // v0.1-beta9：自研加载器与系统 linker 两条卸载路径在这里统一收口。
        // 必须先把字段换走再 close：beta9 原版 `self.handle.clone().close()` 让 Arc 计数
        // 永远 ≥ 2，`Arc::try_unwrap` 必然失败，Custom 句柄从不真正 unload。
        let handle = std::mem::replace(&mut self.handle, LibraryHandle::null());
        handle.close();
        true
    }

    /// v0.6.3：失败模块回滚（dlopen 后 entry/pre 异常或返回失败时调用）。
    ///
    /// 顺序仍遵循先清 `module_abi` 再关闭句柄，防止任何迟到回调跳进已卸载映射；
    /// 同时关闭 getModuleDir 模板 fd 并复位模块级请求标志，重复调用幂等。
    pub fn rollback_failed_load(&mut self) -> bool {
        let ctx = self.api().impl_ptr;
        if !ctx.is_null() {
            unsafe {
                (*ctx).module_abi = std::ptr::null();
                (*ctx).dlclose_requested = false;
                (*ctx).force_unmount_requested = false;
            }
        }
        self.close_cached_dir_fd();
        let restored = crate::plthook::restore_owner(&self.id);
        let cleared = self.clear_exempted_fds();
        if restored > 0 || cleared > 0 {
            crate::abi::trace_api(&format!(
                "mod[{}]: rollback restored {restored} PLT/GOT slot(s), cleared {cleared} exemptFd(s)",
                self.id
            ));
        }
        self.rollback_done = true;
        let handle = std::mem::replace(&mut self.handle, LibraryHandle::null());
        let had_handle = !handle.is_null();
        handle.close();
        had_handle
    }

    pub fn args_app(&self, args: &SpecializeArgs) -> Option<AppSpecializeArgs> {
        let m = self.module()?;
        let ctx = self.api().impl_ptr;
        let slot = if ctx.is_null() {
            std::ptr::null_mut()
        } else {
            unsafe { std::ptr::addr_of_mut!((*ctx).empty_fds_to_ignore) }
        };
        Some(AppSpecializeArgs::new_with_empty_fds_slot(args, m.version, slot))
    }

    pub fn args_server(&self, args: &SpecializeArgs) -> Option<ServerSpecializeArgs> {
        self.module().map(|m| ServerSpecializeArgs::new(args, m.version))
    }
    
    impl_callback!(pras, &AppSpecializeArgs);
    impl_callback!(poas, &AppSpecializeArgs);
    impl_callback!(prss, &ServerSpecializeArgs);
    impl_callback!(poss, &ServerSpecializeArgs);
}
