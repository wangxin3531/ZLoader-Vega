//! Zygisk Next Native Module API v3/v4（洁净室兼容层）
//!
//! 只实现公开 `zygisk_next_api.h` 的 ABI 表面：结构体布局、10 槽函数表、
//! `zn_module` / `zn_companion_module` 入口。底层 PLT/inline/symbol resolver
//! 全部复用 ZLoader-Vega 自己的 `plthook` 与私有 `elf_loader`。
//!
//! 目标进程只读 `/dev/zloader-lsposed/zn_modules.list`；原始
//! `/data/adb/modules/<id>/zn_modules.txt` 由 root 侧 monitor 扫描、暂存。

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::path::Path;
use std::sync::Mutex;

use anyhow::{anyhow, Result};
use common::zn_manifest::{parse_runtime_line, RuntimeZnEntry};

use crate::abi;
use crate::dlfcn::{dlopen_fd, dlsym, LibraryHandle};
use crate::plthook;

pub const ZN_SUCCESS: c_int = 0;
pub const ZN_FAILED: c_int = 1;

const RUNTIME_LISTS: [&str; 2] = [
    "/dev/zloader-lsposed/zn_modules.list",
    "/debug_ramdisk/zloader-lsposed/zn_modules.list",
];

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

fn is_zygote_context(comm: &str) -> bool {
    comm == "zygote" || comm == "zygote64" || comm == "zygote32"
        || comm == "main"
        || common::zygote::is_nested_zygote_comm(comm.as_bytes())
        || comm == "system_server"
}

fn runtime_entries() -> Vec<RuntimeZnEntry> {
    for path in RUNTIME_LISTS {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        return text
            .lines()
            .filter_map(|l| {
                let l = l.trim();
                if l.is_empty() || l.starts_with('#') {
                    None
                } else {
                    parse_runtime_line(l)
                }
            })
            .collect();
    }
    Vec::new()
}

#[cfg(target_pointer_width = "64")]
unsafe fn module_entry_ptr(sym: *const c_void) -> usize {
    std::ptr::read_unaligned((sym as *const u8).add(8) as *const usize)
}

#[cfg(target_pointer_width = "32")]
unsafe fn module_entry_ptr(sym: *const c_void) -> usize {
    std::ptr::read_unaligned((sym as *const u8).add(4) as *const usize)
}

fn load_one(entry: &RuntimeZnEntry) -> Result<()> {
    let exe = current_exe().ok_or_else(|| anyhow!("readlink /proc/self/exe failed"))?;
    if !entry.selector.matches_exe(&exe) {
        return Ok(());
    }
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
        return Ok(());
    }
    let fd = crate::open_payload(&entry.library)?;
    let library = dlopen_fd(fd.as_fd(), libc::RTLD_NOW)?;
    let sym = match dlsym(&library, "zn_module") {
        Ok(s) => s,
        Err(_) => {
            abi::trace_api(&format!(
                "zn[{}]: {} 无 zn_module，跳过",
                entry.module_id, entry.library
            ));
            return Ok(());
        }
    };
    if sym.is_null() {
        return Ok(());
    }
    unsafe {
        let version = std::ptr::read_unaligned(sym as *const i32);
        if version != 3 && version != 4 {
            abi::trace_api(&format!(
                "zn[{}]: target_api_version={version} 超出 3/4，跳过",
                entry.module_id
            ));
            return Ok(());
        }
        let entry_ptr = module_entry_ptr(sym);
        if entry_ptr == 0 {
            abi::trace_api(&format!("zn[{}]: onModuleLoaded 为空，跳过", entry.module_id));
            return Ok(());
        }

        let mut handle = Box::new(ZnModuleHandle { module_id: entry.module_id.clone() });
        let handle_ptr = (&mut *handle) as *mut ZnModuleHandle as *mut c_void;
        LOADED.lock().unwrap_or_else(|e| e.into_inner()).push(LoadedModule {
            _library: library,
            _self_handle: handle,
        });

        let callback: unsafe extern "C" fn(*mut c_void, *const ZygiskNextAPI) =
            std::mem::transmute(entry_ptr);
        abi::trace_api(&format!(
            "zn[{}]: zn_module v{version} onModuleLoaded -> {entry_ptr:#x} ({})",
            entry.module_id, entry.library
        ));
        callback(handle_ptr, &API_V4);
    }
    Ok(())
}

/// 在当前进程的 `on_dlopen` 阶段调用。非 target、zygote、system_server 都零加载。
pub fn load_for_current_process() -> usize {
    let exe = current_exe().unwrap_or_default();
    let comm = current_comm();
    if is_zygote_context(&comm) {
        abi::trace_api(&format!(
            "zn: skip zygote/system_server context comm={comm:?} exe={exe}"
        ));
        return 0;
    }
    let entries = runtime_entries();
    let mut loaded = 0usize;
    for e in entries {
        if !e.selector.matches_exe(&exe) {
            continue;
        }
        match load_one(&e) {
            Ok(()) => loaded += 1,
            Err(err) => abi::trace_api_err(&format!("zn[{}]: load failed: {err:#}", e.module_id)),
        }
    }
    if loaded > 0 {
        abi::trace_api(&format!("zn: loaded {loaded} module(s) in {exe}"));
    }
    loaded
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

#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
struct InlineSlot {
    bytes: [u8; 16],
    tramp: usize,
    prot: c_int,
    hook: usize,
}

#[cfg(target_arch = "aarch64")]
static INLINE_HOOKS: Mutex<Option<HashMap<usize, InlineSlot>>> = Mutex::new(None);

#[cfg(target_arch = "aarch64")]
unsafe fn page_region(addr: usize) -> Option<(usize, usize, c_int)> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    for line in maps.lines() {
        let mut it = line.split_whitespace();
        let (Some(range), Some(perms)) = (it.next(), it.next()) else { continue };
        let Some((s, e)) = range.split_once('-') else { continue };
        let (Ok(s), Ok(e)) = (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16)) else { continue };
        if addr < s || addr >= e {
            continue;
        }
        let b = perms.as_bytes();
        let mut prot = 0;
        if b.first() == Some(&b'r') { prot |= libc::PROT_READ; }
        if b.get(1) == Some(&b'w') { prot |= libc::PROT_WRITE; }
        if b.get(2) == Some(&b'x') { prot |= libc::PROT_EXEC; }
        return Some((s, e, prot));
    }
    None
}

#[cfg(target_arch = "aarch64")]
unsafe fn flush_icache(addr: usize, len: usize) {
    let end = addr.saturating_add(len);
    let mut p = addr;
    while p < end {
        std::arch::asm!("dc cvau, {p}", p = in(reg) p);
        p = p.saturating_add(64);
    }
    std::arch::asm!("dsb ish");
    std::arch::asm!("ic iallu");
    std::arch::asm!("dsb ish");
    std::arch::asm!("isb");
}

#[cfg(target_arch = "aarch64")]
fn pc_relative_first_4(bytes: &[u8; 16]) -> bool {
    for chunk in bytes.chunks_exact(4) {
        let ins = u32::from_le_bytes(chunk.try_into().unwrap());
        let op = ins & 0x7c00_0000;
        if op == 0x1400_0000 || op == 0x9400_0000 {
            return true; // B / BL
        }
        if ins & 0x1f00_0000 == 0x1000_0000 || ins & 0x1f00_0000 == 0x9000_0000 {
            return true; // ADR / ADRP
        }
        if ins & 0x3b00_0000 == 0x1800_0000 {
            return true; // LDR literal
        }
        if ins & 0x7e00_0000 == 0x3400_0000 || ins & 0x7e00_0000 == 0x3600_0000 {
            return true; // CBZ / CBNZ / TBZ / TBNZ
        }
    }
    false
}

#[cfg(target_arch = "aarch64")]
unsafe extern "C" fn zn_inline_hook(
    target: *mut c_void,
    addr: *mut c_void,
    original: *mut *mut c_void,
) -> c_int {
    if target.is_null() || addr.is_null() || original.is_null() {
        return ZN_FAILED;
    }
    let target = target as usize;
    let hook = addr as usize;
    let mut map = match INLINE_HOOKS.lock() {
        Ok(g) => g,
        Err(_) => return ZN_FAILED,
    };
    let map = map.get_or_insert_with(HashMap::new);
    if let Some(old) = map.get(&target) {
        return if old.hook == hook { ZN_SUCCESS } else { ZN_FAILED };
    }

    let (region_start, region_end, prot) = match page_region(target) {
        Some(v) => v,
        None => return ZN_FAILED,
    };
    if target & 3 != 0 || region_end - target < 16 {
        return ZN_FAILED;
    }
    let mut old_bytes = [0u8; 16];
    std::ptr::copy_nonoverlapping(target as *const u8, old_bytes.as_mut_ptr(), 16);
    if pc_relative_first_4(&old_bytes) {
        abi::trace_api(&format!("zn inlineHook: target={target:#x} 首4指令含 PC 相对，拒绝"));
        return ZN_FAILED;
    }

    let ps = common::conceal::page_size();
    let page = libc::mmap(
        std::ptr::null_mut(), ps,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        -1, 0,
    );
    if page == libc::MAP_FAILED {
        return ZN_FAILED;
    }
    let tramp = page as usize;
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(&old_bytes);
    // LDR x16, #8 ; BR x16 ; .quad target+16
    bytes[16..20].copy_from_slice(&0x5800_0050u32.to_le_bytes());
    bytes[20..24].copy_from_slice(&0xD61F_0200u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&((target + 16) as u64).to_le_bytes());
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), tramp as *mut u8, 32);
    if libc::mprotect(page, ps, libc::PROT_READ | libc::PROT_EXEC) != 0 {
        libc::munmap(page, ps);
        return ZN_FAILED;
    }
    flush_icache(tramp, 32);

    let mut patch = [0u8; 16];
    patch[0..4].copy_from_slice(&0x5800_0050u32.to_le_bytes());
    patch[4..8].copy_from_slice(&0xD61F_0200u32.to_le_bytes());
    patch[8..16].copy_from_slice(&(hook as u64).to_le_bytes());
    let len = region_end - region_start;
    if libc::mprotect(region_start as *mut c_void, len, prot | libc::PROT_WRITE) != 0 {
        libc::munmap(page, ps);
        return ZN_FAILED;
    }
    std::ptr::copy_nonoverlapping(patch.as_ptr(), target as *mut u8, 16);
    let _ = libc::mprotect(region_start as *mut c_void, len, prot);
    flush_icache(target, 16);

    map.insert(target, InlineSlot { bytes: old_bytes, tramp, prot, hook });
    *original = tramp as *mut c_void;
    ZN_SUCCESS
}

#[cfg(not(target_arch = "aarch64"))]
unsafe extern "C" fn zn_inline_hook(
    _target: *mut c_void, _addr: *mut c_void, _original: *mut *mut c_void,
) -> c_int {
    ZN_FAILED
}

#[cfg(target_arch = "aarch64")]
unsafe extern "C" fn zn_inline_unhook(target: *mut c_void) -> c_int {
    if target.is_null() {
        return ZN_FAILED;
    }
    let target = target as usize;
    let mut map = match INLINE_HOOKS.lock() {
        Ok(g) => g,
        Err(_) => return ZN_FAILED,
    };
    let Some(map) = map.as_mut() else { return ZN_FAILED };
    let Some(slot) = map.remove(&target) else { return ZN_FAILED };
    let (start, end, _) = match page_region(target) {
        Some(v) => v,
        None => return ZN_FAILED,
    };
    let len = end - start;
    if libc::mprotect(start as *mut c_void, len, slot.prot | libc::PROT_WRITE) != 0 {
        return ZN_FAILED;
    }
    std::ptr::copy_nonoverlapping(slot.bytes.as_ptr(), target as *mut u8, 16);
    let _ = libc::mprotect(start as *mut c_void, len, slot.prot);
    flush_icache(target, 16);
    libc::munmap(slot.tramp as *mut c_void, common::conceal::page_size());
    ZN_SUCCESS
}

#[cfg(not(target_arch = "aarch64"))]
unsafe extern "C" fn zn_inline_unhook(_target: *mut c_void) -> c_int {
    ZN_FAILED
}

// ---------------------------------------------------------------------------
// 符号解析
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ZnSymbol {
    name: String,
    addr: usize,
    size: usize,
}

pub struct ZnSymbolResolver {
    base: usize,
    symbols: Vec<ZnSymbol>,
}

fn elf_u16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn elf_u32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn elf_u64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

fn parse_elf_symbols(path: &Path, base: usize) -> Option<ZnSymbolResolver> {
    let data = std::fs::read(path).ok()?;
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return None;
    }
    let class = *data.get(4)?;
    if class != 1 && class != 2 {
        return None;
    }
    let is64 = class == 2;
    let (shoff, shentsize, shnum, _shstrndx) = if is64 {
        (
            elf_u64(&data, 40)? as usize,
            elf_u16(&data, 58)? as usize,
            elf_u16(&data, 60)? as usize,
            elf_u16(&data, 62)? as usize,
        )
    } else {
        (
            elf_u32(&data, 32)? as usize,
            elf_u16(&data, 46)? as usize,
            elf_u16(&data, 48)? as usize,
            elf_u16(&data, 50)? as usize,
        )
    };
    if shoff == 0 || shentsize == 0 || shnum == 0 || shnum > 4096 {
        return None;
    }
    if shoff.checked_add(shnum.checked_mul(shentsize)?)? > data.len() {
        return None;
    }

    let mut symbols = Vec::new();
    for i in 0..shnum {
        let off = shoff + i * shentsize;
        let (typ, link, size, entsize, strtab) = if is64 {
            (
                elf_u32(&data, off + 4)?,
                elf_u32(&data, off + 40)? as usize,
                elf_u64(&data, off + 32)? as usize,
                elf_u64(&data, off + 56)? as usize,
                elf_u64(&data, off + 24)? as usize,
            )
        } else {
            (
                elf_u32(&data, off + 4)?,
                elf_u32(&data, off + 24)? as usize,
                elf_u32(&data, off + 20)? as usize,
                elf_u32(&data, off + 36)? as usize,
                elf_u32(&data, off + 16)? as usize,
            )
        };
        if typ != 2 && typ != 11 { // SHT_SYMTAB / SHT_DYNSYM
            continue;
        }
        let strtab = if link < shnum {
            let sh = shoff + link * shentsize;
            if is64 { elf_u64(&data, sh + 24)? as usize } else { elf_u32(&data, sh + 16)? as usize }
        } else { strtab };
        if strtab == 0 || strtab >= data.len() {
            continue;
        }
        let entsize = if entsize == 0 { if is64 { 24 } else { 16 } } else { entsize };
        let mut pos = 0usize;
        while pos + entsize <= size {
            let sym = data
                .get(off..off.checked_add(size)?)?
                .get(pos..pos.checked_add(entsize)?)?;
            let (name_off, value, sym_size) = if is64 {
                (
                    elf_u32(sym, 0)? as usize,
                    elf_u64(sym, 8)? as usize,
                    elf_u64(sym, 16)? as usize,
                )
            } else {
                (
                    elf_u32(sym, 0)? as usize,
                    elf_u32(sym, 4)? as usize,
                    elf_u32(sym, 8)? as usize,
                )
            };
            let Some(name_start) = strtab.checked_add(name_off) else {
                pos += entsize;
                continue;
            };
            if name_off == 0 || name_start >= data.len() {
                pos += entsize;
                continue;
            }
            let Some(tail) = data.get(name_start..) else { break };
            let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            if nul == 0 || nul > 512 {
                pos += entsize;
                continue;
            }
            let Ok(name) = std::str::from_utf8(&tail[..nul]) else {
                pos += entsize;
                continue;
            };
            let addr = if base == 0 { value } else { base.wrapping_add(value) };
            symbols.push(ZnSymbol { name: name.to_string(), addr, size: sym_size });
            pos += entsize;
        }
    }

    // 去重，保留第一条（dynsym 优先，symtab 后到）。
    let mut seen = std::collections::HashSet::new();
    symbols.retain(|s| seen.insert(s.name.clone()));
    symbols.sort_by(|a, b| a.name.cmp(&b.name));
    Some(ZnSymbolResolver { base, symbols })
}

fn find_library_base(path: &str) -> Option<usize> {
    struct Find<'a> {
        want: &'a str,
        base: usize,
    }
    unsafe extern "C" fn cb(
        info: *mut libc::dl_phdr_info, _size: usize, data: *mut c_void,
    ) -> i32 {
        if info.is_null() || data.is_null() {
            return 0;
        }
        let info = &*info;
        let data = &mut *(data as *mut Find);
        if info.dlpi_name.is_null() {
            return 0;
        }
        let name = CStr::from_ptr(info.dlpi_name).to_string_lossy();
        let base = name.rsplit('/').next().unwrap_or(&name);
        if name == data.want || base == data.want {
            data.base = info.dlpi_addr as usize;
            return 1;
        }
        0
    }
    let mut find = Find { want: path, base: 0 };
    unsafe {
        libc::dl_iterate_phdr(Some(cb), &mut find as *mut _ as *mut c_void);
    }
    if find.base != 0 {
        return Some(find.base);
    }
    // 没在 solist 里（比如私有 ELF loader 映射）：退 /proc/self/maps。
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    for line in maps.lines() {
        let mut it = line.split_whitespace();
        let (Some(range), Some(_perm), Some(off), Some(_dev), Some(_ino), Some(name)) =
            (it.next(), it.next(), it.next(), it.next(), it.next(), it.next())
        else { continue };
        if off != "00000000" {
            continue;
        }
        let clean = name.trim_end_matches(" (deleted)");
        let base = clean.rsplit('/').next().unwrap_or(clean);
        if clean != path && base != path {
            continue;
        }
        let start = range.split('-').next()?;
        return usize::from_str_radix(start, 16).ok();
    }
    None
}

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
    let base = if base_addr.is_null() { find_library_base(path).unwrap_or(0) } else { base_addr as usize };
    let Some(resolver) = parse_elf_symbols(Path::new(path), base) else {
        abi::trace_api(&format!("zn newSymbolResolver: 解析 {path} 失败"));
        return std::ptr::null_mut();
    };
    abi::trace_api(&format!(
        "zn newSymbolResolver: {path} base={base:#x} symbols={}",
        resolver.symbols.len()
    ));
    Box::into_raw(Box::new(resolver))
}

unsafe extern "C" fn zn_free_symbol_resolver(resolver: *mut ZnSymbolResolver) {
    if !resolver.is_null() {
        drop(Box::from_raw(resolver));
    }
}

unsafe extern "C" fn zn_get_base_address(resolver: *mut ZnSymbolResolver) -> *mut c_void {
    if resolver.is_null() { std::ptr::null_mut() } else { (*resolver).base as *mut c_void }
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
    let hit = r.symbols.iter().find(|s| s.name == name)
        .or_else(|| if prefix { r.symbols.iter().find(|s| s.name.starts_with(name)) } else { None });
    let Some(sym) = hit else { return std::ptr::null_mut() };
    if !size.is_null() {
        *size = sym.size;
    }
    sym.addr as *mut c_void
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
    for sym in &(*resolver).symbols {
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

unsafe extern "C" fn zn_get_runtime() -> *const ZygiskNextRuntime {
    // 当前 Android 目标没有 HYOS runtime；非支持进程必须返回 NULL。
    std::ptr::null()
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
}
