//! Zygisk Next Native Module API v3/v4（洁净室兼容层）
//!
//! 只实现公开 `zygisk_next_api.h` 的 ABI 表面：结构体布局、10 槽函数表、
//! `zn_module` / `zn_companion_module` 入口。底层 PLT/inline/symbol resolver
//! 全部复用 ZLoader-Vega 自己的 `plthook` 与私有 `elf_loader`。
//!
//! 目标进程只读 `/dev/zloader-lsposed/zn_modules.list`；原始
//! `/data/adb/modules/<id>/zn_modules.txt` 由 root 侧 monitor 扫描、暂存。

use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::sync::{Mutex, OnceLock};

use anyhow::Result;
use common::zn_manifest::{parse_runtime_line, RuntimeZnEntry};

use crate::abi;
use crate::dlfcn::{dlopen_fd, dlsym, LibraryHandle};
use crate::plthook;
use crate::zn_symbols::{self, ZnSymbolResolver};

pub const ZN_SUCCESS: c_int = 0;
pub const ZN_FAILED: c_int = 1;

#[cfg(target_pointer_width = "64")]
const ZN_ELF_CLASS: u8 = 2;
#[cfg(target_pointer_width = "32")]
const ZN_ELF_CLASS: u8 = 1;


// ---------------------------------------------------------------------------
// 公开 ABI 结构体
// ---------------------------------------------------------------------------

type PltHookFn = unsafe extern "C" fn(
    base_addr: *mut c_void,
    symbol: *const c_char,
    hook_handler: *mut c_void,
    original: *mut *mut c_void,
) -> c_int;

type InlineHookFn = unsafe extern "C" fn(
    target: *mut c_void,
    addr: *mut c_void,
    original: *mut *mut c_void,
) -> c_int;

type InlineUnhookFn = unsafe extern "C" fn(target: *mut c_void) -> c_int;

type NewSymbolResolverFn = unsafe extern "C" fn(
    path: *const c_char,
    base_addr: *mut c_void,
) -> *mut ZnSymbolResolver;

type FreeSymbolResolverFn = unsafe extern "C" fn(resolver: *mut ZnSymbolResolver);

type GetBaseAddressFn = unsafe extern "C" fn(resolver: *mut ZnSymbolResolver) -> *mut c_void;

type SymbolLookupFn = unsafe extern "C" fn(
    resolver: *mut ZnSymbolResolver,
    name: *const c_char,
    prefix: bool,
    size: *mut usize,
) -> *mut c_void;

type SymbolCallback =
    unsafe extern "C" fn(*const c_char, *mut c_void, usize, *mut c_void) -> bool;

type ForEachSymbolsFn = unsafe extern "C" fn(
    resolver: *mut ZnSymbolResolver,
    callback: Option<SymbolCallback>,
    data: *mut c_void,
);

type ConnectCompanionFn = unsafe extern "C" fn(handle: *mut c_void) -> c_int;

type GetRuntimeFn = unsafe extern "C" fn() -> *const ZygiskNextRuntime;

/// 公开头文件 v4 的 10 个函数槽，顺序和 C ABI 对齐必须完全一致。
#[repr(C)]
pub struct ZygiskNextAPI {
    pub plt_hook: Option<PltHookFn>,
    pub inline_hook: Option<InlineHookFn>,
    pub inline_unhook: Option<InlineUnhookFn>,
    pub new_symbol_resolver: Option<NewSymbolResolverFn>,
    pub free_symbol_resolver: Option<FreeSymbolResolverFn>,
    pub get_base_address: Option<GetBaseAddressFn>,
    pub symbol_lookup: Option<SymbolLookupFn>,
    pub for_each_symbols: Option<ForEachSymbolsFn>,
    pub connect_companion: Option<ConnectCompanionFn>,
    pub get_runtime: Option<GetRuntimeFn>,
}

#[repr(C)]
#[allow(dead_code)]
pub struct ZygiskNextModule {
    pub target_api_version: c_int,
    pub on_module_loaded:
        Option<unsafe extern "C" fn(*mut c_void, *const ZygiskNextAPI)>,
}

#[repr(C)]
#[allow(dead_code)]
pub struct ZygiskNextCompanionModule {
    pub target_api_version: c_int,
    pub on_companion_loaded: Option<unsafe extern "C" fn()>,
    pub on_module_connected: Option<unsafe extern "C" fn(c_int)>,
}

/// HYOS 运行时公开类型的最小洁净室定义。当前 Android 目标不提供运行时，
/// `getRuntime()` 安全返回 NULL；字段布局为后续 Redmi K Pad 预留。
#[repr(C)]
pub struct ZnHyosAppSpecializeArgs {
    pub uid: c_int,
    pub gid: c_int,
    pub process_name: *const c_char,
    pub nice_name: *const c_char,
}

#[repr(C)]
pub struct ZygiskNextHyosModule {
    pub target_api_version: c_int,
    pub on_hyos_app_specialize:
        Option<unsafe extern "C" fn(*mut c_void, *const ZnHyosAppSpecializeArgs)>,
}

#[repr(C)]
pub struct ZygiskNextRuntime {
    /// 对齐公开 `enum ZygiskNextRuntimeType`；当前只有 HYOS=1。
    pub runtime_type: c_int,
    pub module: *const ZygiskNextHyosModule,
}

#[repr(C)]
#[allow(dead_code)]
pub struct ZygiskNextRuntimeType;

#[allow(dead_code)]
impl ZygiskNextRuntimeType {
    pub const HYOS: c_int = 1;
}

/// 模块拿到的 self_handle 实际指向本结构。模块只把它原样传回
/// `connectCompanion`，不直接解引用字段，因此布局不对外承诺。
struct ZnModuleHandle {
    module_id: String,
}

struct LoadedModule {
    // 句柄必须一直活着，否则 module 的代码页会被卸载。
    _library: LibraryHandle,
    // Box 保证 self_handle 指针稳定；Vec 移动不影响 Box 内容。
    _self_handle: Box<ZnModuleHandle>,
}

static LOADED: Mutex<Vec<LoadedModule>> = Mutex::new(Vec::new());
/// 每进程按 (module_id, library) 幂等，on_dlopen + on_specialize 双入口不会重复加载。
static LOADED_KEYS: Mutex<Option<HashSet<(String, String)>>> = Mutex::new(None);

struct HyosRegistration {
    module_id: String,
    self_handle: usize,
    callback: unsafe extern "C" fn(*mut c_void, *const ZnHyosAppSpecializeArgs),
}

static HYOS_MODULES: Mutex<Vec<HyosRegistration>> = Mutex::new(Vec::new());

/// 只在 Android 上读取系统属性并缓存一次结果；ColorOS/其他设备恒为 false，
/// 后续每次 specialize 只读缓存布尔值，零属性访问、零日志、getRuntime() 返回 NULL。
pub(crate) fn is_hyperos_device() -> bool {
    static HYPEROS: OnceLock<bool> = OnceLock::new();
    *HYPEROS.get_or_init(|| {
        #[cfg(target_os = "android")]
        unsafe {
            let mut buf = [0u8; 96];
            let name = CString::new("ro.mi.os.version.name").unwrap();
            let n = libc::__system_property_get(name.as_ptr(), buf.as_mut_ptr() as *mut c_char);
            if n > 0 {
                return true;
            }
            let name2 = CString::new("ro.mi.os.version.code").unwrap();
            return libc::__system_property_get(name2.as_ptr(), buf.as_mut_ptr() as *mut c_char) > 0;
        }
        #[cfg(not(target_os = "android"))]
        {
            false
        }
    })
}

fn register_hyos_module(
    module_id: &str,
    self_handle: usize,
    sym: *const c_void,
) {
    unsafe {
        let version = std::ptr::read_unaligned(sym as *const i32);
        let entry = module_entry_ptr(sym);
        if version <= 0 || entry == 0 {
            abi::trace_api(&format!(
                "zn[{module_id}]: zn_hyos_module version={version} 无效，忽略 HYOS 回调"
            ));
            return;
        }
        let callback: unsafe extern "C" fn(*mut c_void, *const ZnHyosAppSpecializeArgs) =
            std::mem::transmute(entry);
        HYOS_MODULES.lock().unwrap_or_else(|e| e.into_inner()).push(HyosRegistration {
            module_id: module_id.to_string(),
            self_handle,
            callback,
        });
        abi::trace_api(&format!(
            "zn[{module_id}]: HYOS on_hyos_app_specialize 已登记 v{version} -> {entry:#x}"
        ));
    }
}

/// HYOS 运行时回调：依次分发给已登记模块；单个回调不掏空其它模块。
pub(crate) unsafe fn dispatch_hyos_app_specialize(args: *const ZnHyosAppSpecializeArgs) {
    let snapshot: Vec<(String, usize, unsafe extern "C" fn(*mut c_void, *const ZnHyosAppSpecializeArgs))> = {
        let guard = HYOS_MODULES.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .map(|r| (r.module_id.clone(), r.self_handle, r.callback))
            .collect()
    };
    if snapshot.is_empty() {
        return;
    }
    for (module_id, handle, cb) in snapshot {
        abi::trace_api(&format!("zn[{module_id}]: dispatch on_hyos_app_specialize"));
        cb(handle as *mut c_void, args);
    }
}

/// 引擎在 on_specialize 阶段调用；非 HyperOS 直接返回，无任何副作用。
pub(crate) fn dispatch_hyos_app_specialize_for_process(process: &crate::backend::ProcessContext) {
    if !is_hyperos_device() {
        return;
    }
    let count = HYOS_MODULES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .len();
    if count == 0 {
        return;
    }
    let process_name = CString::new(process.nice_name()).unwrap_or_else(|_| CString::new("").unwrap());
    let nice_name = CString::new(process.nice_name()).unwrap_or_else(|_| CString::new("").unwrap());
    let args = ZnHyosAppSpecializeArgs {
        uid: process.uid,
        gid: process.uid,
        process_name: process_name.as_ptr(),
        nice_name: nice_name.as_ptr(),
    };
    unsafe { dispatch_hyos_app_specialize(&args) };
}

// ---------------------------------------------------------------------------
// 模块发现 / 加载
// ---------------------------------------------------------------------------

fn current_exe() -> Option<String> {
    std::fs::read_link("/proc/self/exe")
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

fn current_comm() -> String {
    std::fs::read_to_string("/proc/self/comm")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn current_cmdline0() -> String {
    let Ok(raw) = std::fs::read("/proc/self/cmdline") else { return String::new() };
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).trim().to_string()
}

fn is_zygote_context(comm: &str) -> bool {
    // 只跳过真正的 Zygote 进程；system_server / 应用进程走 on_specialize 加载。
    comm == "zygote" || comm == "zygote64" || comm == "zygote32" || comm == "zygote_ocomp"
        || comm == "main"
        || common::zygote::is_nested_zygote_comm(comm.as_bytes())
}

fn runtime_entries() -> Vec<RuntimeZnEntry> {
    // v0.2：清单正文由后端提供（Vega 读 tmpfs `zn_modules.list`，M4 可自备来源）。
    let Some(text) = crate::backend::backend().zn_module_list() else {
        return Vec::new();
    };
    text
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') {
                None
            } else {
                parse_runtime_line(l)
            }
        })
        .collect()
}

#[cfg(target_pointer_width = "64")]
unsafe fn module_entry_ptr(sym: *const c_void) -> usize {
    std::ptr::read_unaligned((sym as *const u8).add(8) as *const usize)
}

#[cfg(target_pointer_width = "32")]
unsafe fn module_entry_ptr(sym: *const c_void) -> usize {
    std::ptr::read_unaligned((sym as *const u8).add(4) as *const usize)
}

fn load_one(entry: &RuntimeZnEntry) -> Result<bool> {
    // 目标进程位宽必须与模块 ELF class 一致；staging 由 root 完成，
    // 这里再以实际文件头复核，防止 64 位进程误加载 32 位 .so。
    let head = std::fs::read(&entry.library)?;
    if head.len() < 6 || head[4] != ZN_ELF_CLASS {
        abi::trace_api_err(&format!(
            "zn[{}]: ELF class={} 与本进程 {} 位不匹配，拒绝",
            entry.module_id,
            head.get(4).copied().unwrap_or(0),
            if ZN_ELF_CLASS == 2 { 64 } else { 32 }
        ));
        return Ok(false);
    }
    let fd = crate::engine::open_payload(&entry.library)?;
    let library = dlopen_fd(fd.as_fd(), libc::RTLD_NOW)?;
    let sym = match dlsym(&library, "zn_module") {
        Ok(s) => s,
        Err(_) => {
            abi::trace_api(&format!(
                "zn[{}]: {} 无 zn_module，跳过",
                entry.module_id, entry.library
            ));
            return Ok(false);
        }
    };
    if sym.is_null() {
        return Ok(false);
    }
    unsafe {
        let version = std::ptr::read_unaligned(sym as *const i32);
        if version != 3 && version != 4 {
            abi::trace_api(&format!(
                "zn[{}]: target_api_version={version} 超出 3/4，跳过",
                entry.module_id
            ));
            return Ok(false);
        }
        let entry_ptr = module_entry_ptr(sym);
        if entry_ptr == 0 {
            abi::trace_api(&format!("zn[{}]: onModuleLoaded 为空，跳过", entry.module_id));
            return Ok(false);
        }

        let mut handle = Box::new(ZnModuleHandle { module_id: entry.module_id.clone() });
        let handle_ptr = (&mut *handle) as *mut ZnModuleHandle as *mut c_void;
        // 可选 HYOS 扩展入口：仅模块显式导出 zn_hyos_module 时登记。
        let hyos_sym = dlsym(&library, "zn_hyos_module")
            .ok()
            .filter(|p| !p.is_null());
        LOADED.lock().unwrap_or_else(|e| e.into_inner()).push(LoadedModule {
            _library: library,
            _self_handle: handle,
        });
        if let Some(hyos_sym) = hyos_sym {
            register_hyos_module(&entry.module_id, handle_ptr as usize, hyos_sym);
        }
        let callback: unsafe extern "C" fn(*mut c_void, *const ZygiskNextAPI) =
            std::mem::transmute(entry_ptr);
        abi::trace_api(&format!(
            "zn[{}]: zn_module v{version} onModuleLoaded -> {entry_ptr:#x} ({})",
            entry.module_id, entry.library
        ));
        callback(handle_ptr, &API_V4);
    }
    Ok(true)
}

fn load_for_current_process_impl(extra_name: Option<&str>) -> usize {
    let exe = current_exe().unwrap_or_default();
    let comm = current_comm();
    if extra_name.is_none() && is_zygote_context(&comm) {
        abi::trace_api(&format!(
            "zn: skip zygote context comm={comm:?} exe={exe}"
        ));
        return 0;
    }
    let cmdline0 = current_cmdline0();
    let entries = runtime_entries();
    if entries.is_empty() {
        return 0;
    }
    let mut loaded = 0usize;
    let mut keys_guard = LOADED_KEYS.lock().unwrap_or_else(|e| e.into_inner());
    let keys = keys_guard.get_or_insert_with(HashSet::new);
    for e in entries {
        if !e.selector.matches_process(&exe, &comm, &cmdline0, extra_name) {
            continue;
        }
        let key = (e.module_id.clone(), e.library.clone());
        if !keys.insert(key.clone()) {
            continue;
        }
        match load_one(&e) {
            Ok(true) => loaded += 1,
            Ok(false) => {}
            Err(err) => {
                // 失败不占用幂等标记，允许后续入口重试。
                keys.remove(&key);
                abi::trace_api_err(&format!("zn[{}]: load failed: {err:#}", e.module_id));
            }
        }
    }
    if loaded > 0 {
        let label = extra_name.filter(|s| !s.trim().is_empty())
            .unwrap_or(if !cmdline0.is_empty() { cmdline0.as_str() } else { comm.as_str() });
        abi::trace_api(&format!(
            "zn: loaded {loaded} module(s) in {exe} target={label} comm={comm}"
        ));
    }
    loaded
}

/// 在目标进程 `on_dlopen` 阶段调用；zygote 进程零加载，原生 daemon 按 exe/comm/path 匹配。
pub fn load_for_current_process() -> usize {
    load_for_current_process_impl(None)
}

/// 在 `on_specialize` 阶段调用：Zygote 应用进程与 system_server 以真实包名/
/// 进程名匹配清单，同时继续按 exe/comm/path 匹配。
pub fn load_for_current_process_named(process_name: &str) -> usize {
    load_for_current_process_impl(Some(process_name))
}

use std::os::fd::AsFd;

// ---------------------------------------------------------------------------
// 函数表实现
// ---------------------------------------------------------------------------

static API_V4: ZygiskNextAPI = ZygiskNextAPI {
    plt_hook: Some(zn_plt_hook),
    inline_hook: Some(zn_inline_hook),
    inline_unhook: Some(zn_inline_unhook),
    new_symbol_resolver: Some(zn_new_symbol_resolver),
    free_symbol_resolver: Some(zn_free_symbol_resolver),
    get_base_address: Some(zn_get_base_address),
    symbol_lookup: Some(zn_symbol_lookup),
    for_each_symbols: Some(zn_for_each_symbols),
    connect_companion: Some(zn_connect_companion),
    get_runtime: Some(zn_get_runtime),
};

#[derive(Clone, Copy)]
struct PltOwner {
    hook: usize,
    original: usize,
}

static PLT_OWNERS: Mutex<Option<HashMap<(usize, String), PltOwner>>> = Mutex::new(None);

unsafe extern "C" fn zn_plt_hook(
    base_addr: *mut c_void,
    symbol: *const c_char,
    hook_handler: *mut c_void,
    original: *mut *mut c_void,
) -> c_int {
    if base_addr.is_null() || symbol.is_null() {
        return ZN_FAILED;
    }
    let symbol = match CStr::from_ptr(symbol).to_str() {
        Ok(s) if !s.is_empty() => s,
        _ => return ZN_FAILED,
    };
    let base = base_addr as usize;
    let hook = hook_handler as usize;
    let mut owners = match PLT_OWNERS.lock() {
        Ok(g) => g,
        Err(_) => return ZN_FAILED,
    };
    let map = owners.get_or_insert_with(HashMap::new);
    let key = (base, symbol.to_string());

    if let Some(owner) = map.get(&key).copied() {
        // hook_handler == original 表示还原；其它不同 hook 一律单所有权拒绝。
        if hook == owner.original {
            let ok = plthook::hook_by_base(base, symbol, owner.original, 0);
            if ok {
                plthook::unhook_by_base(base, symbol);
                map.remove(&key);
                return ZN_SUCCESS;
            }
        }
        abi::trace_api(&format!(
            "zn pltHook conflict: base={base:#x} symbol={symbol} existing={:#x} new={hook:#x}",
            owner.hook
        ));
        return ZN_FAILED;
    }

    let mut old = 0usize;
    let ok = plthook::hook_by_base(
        base, symbol, hook,
        if original.is_null() { 0 } else { original as usize },
    );
    if !ok {
        return ZN_FAILED;
    }
    if !original.is_null() {
        old = unsafe { *original as usize };
    }
    map.insert(key, PltOwner { hook, original: old });
    ZN_SUCCESS
}

#[cfg(all(unix, any(target_arch = "aarch64", test)))]
unsafe extern "C" fn zn_inline_hook(
    target: *mut c_void,
    addr: *mut c_void,
    original: *mut *mut c_void,
) -> c_int {
    if target.is_null() || addr.is_null() || original.is_null() {
        return ZN_FAILED;
    }
    crate::inline_hook_aarch64::hook_entry(target, addr, original)
}

#[cfg(not(all(unix, any(target_arch = "aarch64", test))))]
unsafe extern "C" fn zn_inline_hook(
    _target: *mut c_void, _addr: *mut c_void, _original: *mut *mut c_void,
) -> c_int {
    ZN_FAILED
}

#[cfg(all(unix, any(target_arch = "aarch64", test)))]
unsafe extern "C" fn zn_inline_unhook(target: *mut c_void) -> c_int {
    if target.is_null() {
        return ZN_FAILED;
    }
    crate::inline_hook_aarch64::unhook_entry(target)
}

#[cfg(not(all(unix, any(target_arch = "aarch64", test))))]
unsafe extern "C" fn zn_inline_unhook(_target: *mut c_void) -> c_int {
    ZN_FAILED
}

// ---------------------------------------------------------------------------
// 符号解析
// ---------------------------------------------------------------------------

unsafe extern "C" fn zn_new_symbol_resolver(
    path: *const c_char, base_addr: *mut c_void,
) -> *mut ZnSymbolResolver {
    if path.is_null() {
        return std::ptr::null_mut();
    }
    let path = match CStr::from_ptr(path).to_str() {
        Ok(v) if !v.is_empty() => v,
        _ => return std::ptr::null_mut(),
    };
    let base_opt = if base_addr.is_null() { None } else { Some(base_addr as usize) };
    let resolver = match zn_symbols::open_resolver(path, base_opt) {
        Ok(r) => r,
        Err(err) => {
            abi::trace_api_err(&format!("zn newSymbolResolver: 解析 {path} 失败: {err}"));
            return std::ptr::null_mut();
        }
    };
    abi::trace_api(&format!(
        "zn newSymbolResolver: {path} base={:#x} symbols={} .gnu_debugdata.hit={} .gnu_debugdata.symbols={}",
        resolver.base(),
        resolver.symbols().len(),
        resolver.debugdata_hit(),
        resolver.debugdata_symbols()
    ));
    if let Some(err) = resolver.debugdata_error() {
        abi::trace_api(&format!(
            "zn newSymbolResolver: {path} .gnu_debugdata 已忽略（主符号仍可用）: {err}"
        ));
    }
    Box::into_raw(Box::new(resolver))
}

unsafe extern "C" fn zn_free_symbol_resolver(resolver: *mut ZnSymbolResolver) {
    if !resolver.is_null() {
        drop(Box::from_raw(resolver));
    }
}

unsafe extern "C" fn zn_get_base_address(resolver: *mut ZnSymbolResolver) -> *mut c_void {
    if resolver.is_null() { std::ptr::null_mut() } else { (*resolver).base() as *mut c_void }
}

unsafe extern "C" fn zn_symbol_lookup(
    resolver: *mut ZnSymbolResolver,
    name: *const c_char,
    prefix: bool,
    size: *mut usize,
) -> *mut c_void {
    if resolver.is_null() || name.is_null() {
        return std::ptr::null_mut();
    }
    let name = match CStr::from_ptr(name).to_str() {
        Ok(v) if !v.is_empty() => v,
        _ => return std::ptr::null_mut(),
    };
    let r = &*resolver;
    let mut sym_size = 0usize;
    let Some(addr) = r.lookup(name, prefix, &mut sym_size) else {
        return std::ptr::null_mut();
    };
    if !size.is_null() {
        *size = sym_size;
    }
    addr as *mut c_void
}

unsafe extern "C" fn zn_for_each_symbols(
    resolver: *mut ZnSymbolResolver,
    callback: Option<SymbolCallback>,
    data: *mut c_void,
) {
    if resolver.is_null() {
        return;
    }
    let Some(cb) = callback else { return };
    for sym in (*resolver).symbols() {
        let Ok(cname) = CString::new(sym.name.as_str()) else { continue };
        if !cb(cname.as_ptr(), sym.addr as *mut c_void, sym.size, data) {
            break;
        }
    }
}

unsafe extern "C" fn zn_connect_companion(handle: *mut c_void) -> c_int {
    if handle.is_null() {
        return -1;
    }
    let h = &*(handle as *const ZnModuleHandle);
    abi::connect_companion_for_id(&h.module_id)
}

static HYOS_DISPATCH_MODULE: ZygiskNextHyosModule = ZygiskNextHyosModule {
    target_api_version: ZygiskNextRuntimeType::HYOS,
    on_hyos_app_specialize: Some(zn_dispatch_hyos_specialize),
};

unsafe extern "C" fn zn_dispatch_hyos_specialize(
    _handle: *mut c_void,
    args: *const ZnHyosAppSpecializeArgs,
) {
    dispatch_hyos_app_specialize(args);
}

unsafe extern "C" fn zn_get_runtime() -> *const ZygiskNextRuntime {
    if !is_hyperos_device() {
        return std::ptr::null();
    }
    static RUNTIME_PTR: OnceLock<usize> = OnceLock::new();
    let ptr = *RUNTIME_PTR.get_or_init(|| {
        let rt = Box::new(ZygiskNextRuntime {
            runtime_type: ZygiskNextRuntimeType::HYOS,
            module: &HYOS_DISPATCH_MODULE as *const ZygiskNextHyosModule,
        });
        Box::into_raw(rt) as usize
    });
    ptr as *const ZygiskNextRuntime
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn abi_layout_v4_offsets_and_symbol_resolver_lookup() {
        assert_eq!(std::mem::size_of::<ZygiskNextAPI>(), std::mem::size_of::<usize>() * 10);
        assert_eq!(offset_of!(ZygiskNextAPI, plt_hook), 0);
        assert_eq!(offset_of!(ZygiskNextAPI, inline_hook), std::mem::size_of::<usize>());
        assert_eq!(offset_of!(ZygiskNextAPI, get_runtime), std::mem::size_of::<usize>() * 9);
        assert_eq!(std::mem::size_of::<ZygiskNextModule>(), std::mem::size_of::<usize>() * 2);
        assert_eq!(offset_of!(ZygiskNextModule, on_module_loaded), std::mem::size_of::<usize>());
        assert_eq!(std::mem::size_of::<ZygiskNextCompanionModule>(), std::mem::size_of::<usize>() * 3);
        assert_eq!(offset_of!(ZygiskNextCompanionModule, on_module_connected), std::mem::size_of::<usize>() * 2);

        // 用当前进程可执行文件验证 resolver：宿主测试二进制有 .symtab。
        let exe = std::env::current_exe().expect("current exe");
        let path = CString::new(exe.to_string_lossy().as_ref()).unwrap();
        let r = unsafe { zn_new_symbol_resolver(path.as_ptr(), std::ptr::null_mut()) };
        if !r.is_null() {
            let base = unsafe { zn_get_base_address(r) } as usize;
            assert!(base > 0, "resolver base 必须有效");
            let mut size = 0usize;
            let sym = CString::new("main").unwrap();
            let _ = unsafe { zn_symbol_lookup(r, sym.as_ptr(), false, &mut size) };
            let prefix = CString::new("ma").unwrap();
            let _ = unsafe { zn_symbol_lookup(r, prefix.as_ptr(), true, &mut size) };
            unsafe { zn_free_symbol_resolver(r) };
        }

        // 重复 inlineHook 冲突：在非 AArch64 宿主上安装必然失败，不能返回成功。
        let mut orig = std::ptr::null_mut();
        let dummy = 0x1000usize as *mut c_void;
        let rc = unsafe { zn_inline_hook(dummy, dummy, &mut orig) };
        assert_eq!(rc, ZN_FAILED);

        // pltHook 单所有权：同一 base+symbol 换第二个 hook 必须 ZN_FAILED。
        let base = 0x1234usize;
        let sym = CString::new("zn_test_symbol").unwrap();
        {
            let mut owners = PLT_OWNERS.lock().unwrap();
            owners.get_or_insert_with(HashMap::new).insert(
                (base, "zn_test_symbol".to_string()),
                PltOwner { hook: 0x2000, original: 0x3000 },
            );
        }
        let mut old = std::ptr::null_mut();
        let rc = unsafe {
            zn_plt_hook(base as *mut c_void, sym.as_ptr(), 0x4000usize as *mut c_void, &mut old)
        };
        assert_eq!(rc, ZN_FAILED);
        if let Ok(mut owners) = PLT_OWNERS.lock() {
            if let Some(map) = owners.as_mut() {
                map.remove(&(base, "zn_test_symbol".to_string()));
            }
        }
    }

    #[test]
    fn api_debugdata_fixture_lookup_prefix_and_for_each_symbols() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        static CALLBACK_COUNT: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn collect(
            name: *const c_char,
            _addr: *mut c_void,
            _size: usize,
            data: *mut c_void,
        ) -> bool {
            if name.is_null() || data.is_null() {
                return false;
            }
            let name = CStr::from_ptr(name).to_string_lossy().into_owned();
            let out = &mut *(data as *mut Vec<String>);
            out.push(name);
            CALLBACK_COUNT.fetch_add(1, AtomicOrdering::Relaxed);
            true
        }

        let dir = std::env::temp_dir().join(format!("zl_zn_api_fixture_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let fixture = dir.join("gnu_debugdata_fixture.elf");
        std::fs::write(&fixture, crate::zn_symbols::tests::api_test_fixture()).unwrap();
        let cpath = CString::new(fixture.to_string_lossy().as_ref()).unwrap();
        let r = unsafe { zn_new_symbol_resolver(cpath.as_ptr(), std::ptr::null_mut()) };
        assert!(!r.is_null(), "resolver with .gnu_debugdata should parse");
        let mut size = 0usize;
        let exact = CString::new("main_exact").unwrap();
        assert_eq!(
            unsafe { zn_symbol_lookup(r, exact.as_ptr(), false, &mut size) } as usize,
            0x2340
        );
        assert_eq!(size, 0x20);
        let prefix = CString::new("debug_int").unwrap();
        let debug_sym = unsafe { zn_symbol_lookup(r, prefix.as_ptr(), true, &mut size) } as usize;
        assert_eq!(debug_sym, 0x3456);
        assert_eq!(size, 0x10);
        let missing = CString::new("main_exac").unwrap();
        assert!(unsafe { zn_symbol_lookup(r, missing.as_ptr(), false, &mut size) }.is_null());
        let mut seen: Vec<String> = Vec::new();
        CALLBACK_COUNT.store(0, AtomicOrdering::Relaxed);
        unsafe {
            zn_for_each_symbols(
                r,
                Some(collect),
                &mut seen as *mut Vec<String> as *mut c_void,
            )
        };
        assert!(seen.contains(&"main_exact".to_string()), "seen={seen:?}");
        assert!(seen.contains(&"debug_internal".to_string()), "seen={seen:?}");
        assert_eq!(CALLBACK_COUNT.load(AtomicOrdering::Relaxed), seen.len());
        unsafe { zn_free_symbol_resolver(r) };
        let _ = std::fs::remove_file(&fixture);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn hyos_runtime_null_on_non_hyperos_and_specialize_dispatch() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        static HIT: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn probe(
            _handle: *mut c_void,
            args: *const ZnHyosAppSpecializeArgs,
        ) {
            assert!(!args.is_null());
            let a = &*args;
            assert_eq!(a.uid, 10123);
            assert!(!a.process_name.is_null() && !a.nice_name.is_null());
            assert_eq!(CStr::from_ptr(a.process_name).to_str().unwrap(), "com.example.probe");
            assert_eq!(CStr::from_ptr(a.nice_name).to_str().unwrap(), "com.example.probe");
            HIT.fetch_add(1, AtomicOrdering::Relaxed);
        }
        // 宿主非 Android / 非 HyperOS：getRuntime 必须安全返回 NULL。
        assert!(unsafe { zn_get_runtime() }.is_null());
        HYOS_MODULES.lock().unwrap_or_else(|e| e.into_inner()).push(HyosRegistration {
            module_id: "probe".into(),
            self_handle: 0x1234,
            callback: probe,
        });
        let pn = CString::new("com.example.probe").unwrap();
        let nn = CString::new("com.example.probe").unwrap();
        let args = ZnHyosAppSpecializeArgs {
            uid: 10123,
            gid: 10123,
            process_name: pn.as_ptr(),
            nice_name: nn.as_ptr(),
        };
        unsafe { dispatch_hyos_app_specialize(&args) };
        assert_eq!(HIT.load(AtomicOrdering::Relaxed), 1);
        HYOS_MODULES.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}
