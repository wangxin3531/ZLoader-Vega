
#[repr(C)]
pub struct DlPhdrInfo {
    dlpi_addr: usize,
    dlpi_name: *const libc::c_char,
    dlpi_phdr: *const c_void,
    dlpi_phnum: u16,
    dlpi_adds: u64,
    dlpi_subs: u64,
    dlpi_tls_modid: usize,
    dlpi_tls_data: *mut c_void,
}

type PhdrCallback = extern "C" fn(*const DlPhdrInfo, usize, *mut c_void) -> libc::c_int;
type DlIterateFn = extern "C" fn(PhdrCallback, *mut c_void) -> libc::c_int;
type DladdrFn = unsafe extern "C" fn(*const c_void, *mut libc::Dl_info) -> libc::c_int;

/// 取**系统** dl_iterate_phdr。bridge 自己的 GOT 已被改到本函数，按符号调用会无限递归；
/// RTLD_NEXT 对不在 solist 的 bridge 也拿不到 caller soinfo，所以直接从 libc 的磁盘
/// ELF 解析符号偏移 + maps 基址，完全绕开 linker。
fn system_dl_iterate_phdr() -> Option<DlIterateFn> {
    static REAL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let addr = *REAL.get_or_init(|| {
        // 优先走 bionic 的 RTLD_DEFAULT：loader 本体不在 solist，不会命中自身。
        // 显式防递归：若 linker 把 bridge 的私有封装返回，直接拒绝。
        let p = unsafe {
            libc::dlsym(libc::RTLD_DEFAULT, b"dl_iterate_phdr\0".as_ptr() as *const libc::c_char) as usize
        };
        if p != 0 && p != private_dl_iterate_phdr as usize && p != zlb_private_dl_iterate_phdr as usize {
            return p;
        }
        // 兜底只扫 libc.so / libdl.so，绝不盲扫进程内全部 .so。
        let libs: Vec<LoadedLib> = loaded_libraries().into_iter()
            .filter(|l| l.soname == "libc.so" || l.soname == "libdl.so")
            .collect();
        unsafe { external_symbol(&libs, "dl_iterate_phdr", None, None).map(|(a, _)| a).unwrap_or(0) }
    });
    if addr == 0 { None } else { Some(unsafe { std::mem::transmute::<usize, DlIterateFn>(addr) }) }
}

/// 取**系统** dladdr。bridge 自己的 GOT 已被改到 private_dladdr / zlb_private_dladdr，
/// 直接调用 `libc::dladdr` 会尾递归回自身；RTLD_NEXT 对不在 solist 的 bridge 也可能
/// 拿不到 caller soinfo，所以再用 libdl.so / libc.so 的磁盘 ELF 兜底，完全绕开 linker。
///
/// 解析结果必须排除两个私有封装，避免把自身地址当宿主真实实现。全程只走
/// `libc::dlsym`（其 GOT 未被改写）和 external_symbol，不触碰 `libc::dladdr` 的 PLT。
fn system_dladdr() -> Option<DladdrFn> {
    static REAL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    // bionic 的 libc crate 不导出 RTLD_NEXT；Android 与 glibc 的伪句柄都是 (void*)-1。
    const RTLD_NEXT: *mut c_void = -1isize as *mut c_void;
    let addr = *REAL.get_or_init(|| {
        let is_private = |p: usize| {
            p == private_dladdr as usize || p == zlb_private_dladdr as usize
        };
        // RTLD_NEXT：正常情况下从 bridge 的下一个 solist 条目取到 bionic/glibc 的 dladdr。
        let p = unsafe {
            libc::dlsym(RTLD_NEXT, b"dladdr\0".as_ptr() as *const libc::c_char) as usize
        };
        if p != 0 && !is_private(p) {
            return p;
        }
        // 兜底只扫 libdl.so / libc.so，绝不盲扫进程内全部 .so。
        let libs: Vec<LoadedLib> = loaded_libraries().into_iter()
            .filter(|l| l.soname == "libdl.so" || l.soname == "libc.so")
            .collect();
        for soname in ["libdl.so", "libc.so"] {
            if let Some((a, _)) = unsafe { external_symbol(&libs, "dladdr", Some(soname), None) } {
                if !is_private(a) {
                    return a;
                }
            }
        }
        0
    });
    if addr == 0 { None } else { Some(unsafe { std::mem::transmute::<usize, DladdrFn>(addr) }) }
}

/// 快照必须持有 CString 的所有权：解锁后若 unload() 摘掉模块并释放 name，
/// 裸指针会在 callback 里变成 UAF。clone CString 保证 callback 全程存活。
type PrivateSnapshot = (
    usize, usize, u16, CString, usize,
    Option<std::sync::Arc<Vec<ElfPhdr>>>, Option<(usize, usize)>, Option<(usize, usize)>,
);

fn private_modules_snapshot() -> Vec<PrivateSnapshot> {
    let modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
    modules.iter().map(|m| (
        m.bias, m.phdr, m.phnum, m.name.clone(), m.tls_modid,
        m.phdr_copy.clone(), m.eh_frame_hdr, m.exidx,
    )).collect()
}

extern "C" fn private_dl_iterate_phdr(callback: PhdrCallback, data: *mut c_void) -> libc::c_int {
    let adds = PRIVATE_DLPI_ADDS.load(std::sync::atomic::Ordering::Acquire);
    let subs = PRIVATE_DLPI_SUBS.load(std::sync::atomic::Ordering::Acquire);
    let snapshot = private_modules_snapshot();
    for (bias, phdr, phnum, name, tls_modid, phdr_copy, _eh, _ex) in snapshot {
        let name_ptr = name.as_ptr();
        let tls_data = tls_block_current(tls_modid).unwrap_or(0) as *mut c_void;
        let phdr_ptr = phdr_copy.as_ref().map(|v| v.as_ptr() as usize).unwrap_or(phdr);
        let info = DlPhdrInfo {
            dlpi_addr: bias,
            dlpi_name: name_ptr,
            dlpi_phdr: phdr_ptr as *const c_void,
            dlpi_phnum: phnum,
            dlpi_adds: adds,
            dlpi_subs: subs,
            dlpi_tls_modid: tls_modid,
            dlpi_tls_data: tls_data,
        };
        let r = callback(&info, std::mem::size_of::<DlPhdrInfo>(), data);
        if r != 0 {
            return r;
        }
    }
    match system_dl_iterate_phdr() {
        Some(real) => real(callback, data),
        None => 0,
    }
}

/// 标准 `dladdr` 语义的私有模块实现：先匹配私有模块区间，再二分最近导出符号；
/// 未命中时透传宿主真实 `system_dladdr`，绝不再调用被 GOT 重定向到自身的
/// `libc::dladdr`（否则在 loader 私有装载下会无限自递归）。
extern "C" fn private_dladdr(addr: *const c_void, info: *mut libc::Dl_info) -> libc::c_int {
    if info.is_null() { return 0; }
    unsafe { std::ptr::write_bytes(info, 0, 1); }
    let a = addr as usize;
    {
        let modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = modules.iter().find(|m| a >= m.base && a < m.base.saturating_add(m.size)) {
            let _ = m.export_versions.len();
            unsafe {
                (*info).dli_fname = m.name.as_ptr();
                (*info).dli_fbase = m.base as *mut c_void;
            }
            let idx = m.exports.partition_point(|entry| entry.0 <= a);
            if idx > 0 {
                let mut j = idx - 1;
                while j > 0 && m.export_hidden.get(j).copied().unwrap_or(false) { j -= 1; }
                if !m.export_hidden.get(j).copied().unwrap_or(false) {
                    let (sym_addr, name) = &m.exports[j];
                    unsafe {
                        (*info).dli_sname = name.as_ptr();
                        (*info).dli_saddr = *sym_addr as *mut c_void;
                    }
                }
            }
            return 1;
        }
    }
    match system_dladdr() {
        Some(real) => unsafe { real(addr, info) },
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn zlb_private_dladdr(addr: *const c_void, info: *mut libc::Dl_info) -> libc::c_int {
    private_dladdr(addr, info)
}

// 供“远程私有装载的 bridge”在自身 GOT 里指向自己：导出薄封装，
// 避免 bridge 的 __cxa_atexit / dl_iterate_phdr 落进宿主 libc 全局表。
#[no_mangle]
pub extern "C" fn zlb_private_cxa_atexit(func: usize, arg: usize, dso: usize) -> libc::c_int {
    private_cxa_atexit(func, arg, dso)
}

#[no_mangle]
pub extern "C" fn zlb_private_cxa_finalize(dso: usize) {
    private_cxa_finalize(dso)
}

#[no_mangle]
pub extern "C" fn zlb_private_dl_iterate_phdr(callback: PhdrCallback, data: *mut c_void) -> libc::c_int {
    private_dl_iterate_phdr(callback, data)
}

#[cfg(target_arch = "arm")]
type ExidxLookupFn = unsafe extern "C" fn(usize, *mut libc::c_int) -> *const u32;

#[cfg(target_arch = "arm")]
unsafe fn system_unwind_find_exidx(pc: usize, count: *mut libc::c_int) -> *const u32 {
    let p = libc::dlsym(libc::RTLD_DEFAULT,
        b"_Unwind_Find_exidx\0".as_ptr() as *const libc::c_char);
    if p.is_null() { return ptr::null(); }
    let f: ExidxLookupFn = std::mem::transmute(p);
    f(pc, count)
}

/// ARM32 EHABI：私有模块的 .ARM.exidx 不在系统 link_map 里，libgcc 的
/// `_Unwind_Find_exidx` 找不到。先按模块 pc 区间命中私有 exidx，未命中透传系统真实实现。
#[cfg(target_arch = "arm")]
#[no_mangle]
pub extern "C" fn zlb_private_unwind_find_exidx(pc: usize, count: *mut libc::c_int) -> *const u32 {
    let modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
    for m in modules.iter() {
        if pc >= m.base && pc < m.base.saturating_add(m.size) {
            if let Some((addr, size)) = m.exidx {
                if !count.is_null() {
                    unsafe { *count = (size / 8).min(i32::MAX as usize) as libc::c_int; }
                }
                return addr as *const u32;
            }
        }
    }
    drop(modules);
    unsafe { system_unwind_find_exidx(pc, count) }
}

fn register_bootstrap_module(base: usize, size: usize, phoff: usize, phnum: usize) {
    let mut modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
    if modules.iter().any(|m| m.base == base) { return; }
    modules.push(PrivateModule {
        base, size, bias: base, phdr: base.saturating_add(phoff), phnum: phnum as u16,
        phdr_copy: None,
        name: std::ffi::CString::new("liblsposed_loader.so").unwrap_or_default(),
        exports: Vec::new(), export_versions: Vec::new(), export_hidden: Vec::new(),
        tls_modid: 0, tls_memsz: 0, tls_align: 1, tls_init: Vec::new(),
        eh_frame_hdr: None, exidx: None,
    });
    PRIVATE_DLPI_ADDS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

/// v0.2.4：带映射跨度的注册入口；地址落在 [base, base+size) 的 dladdr 可命中 bridge。
#[no_mangle]
pub extern "C" fn zlb_register_bootstrap_module_v2(base: usize, size: usize, phoff: usize, phnum: usize) {
    register_bootstrap_module(base, size, phoff, phnum)
}

/// 旧三参数入口保留：没有 size 时只能登记 phdr，dladdr 区间退化为 0。
#[no_mangle]
pub extern "C" fn zlb_register_bootstrap_module(base: usize, phoff: usize, phnum: usize) {
    register_bootstrap_module(base, 0, phoff, phnum)
}

fn private_symbol(name: &str) -> Option<usize> {
    match name {
        "__tls_get_addr" => Some(private_tls_get_addr as usize),
        "dl_iterate_phdr" => Some(private_dl_iterate_phdr as usize),
        "dladdr" => Some(private_dladdr as usize),
        "__cxa_atexit" => Some(private_cxa_atexit as usize),
        "__cxa_finalize" => Some(private_cxa_finalize as usize),
        #[cfg(target_arch = "arm")]
        "__gnu_Unwind_Find_exidx" => Some(zlb_private_unwind_find_exidx as usize),
        _ => None,
    }
}

fn page_size() -> usize {
    let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if n <= 0 || (n as usize) & (n as usize - 1) != 0 {
        4096 // 仅为 sysconf 异常时的兜底；所有实际映射口径仍以 sysconf 为准
    } else {
        n as usize
    }
}

#[inline]
fn align_down(v: usize, a: usize) -> usize {
    v & !(a - 1)
}
#[inline]
fn align_up(v: usize, a: usize) -> usize {
    align_down(v + a - 1, a)
}

/// vega101 W4：卸载路径对称注销私有模块的 PT_GNU_EH_FRAME/ARM.exidx 与
/// dladdr/dl_iterate_phdr 快照，并递增 dlpi_subs 使 unwind 缓存失效。
/// 系统 linker 从未注册这些模块，因此不需要（也不得强制）dlclose。
pub(crate) fn deregister_private_eh_frame(base: usize) -> bool {
    let mut modules = PRIVATE_MODULES.lock().unwrap_or_else(|e| e.into_inner());
    let before = modules.len();
    modules.retain(|m| m.base != base);
    let removed = modules.len() != before;
    if removed {
        PRIVATE_DLPI_SUBS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }
    removed
}

