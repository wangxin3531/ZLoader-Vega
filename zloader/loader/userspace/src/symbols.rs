use std::{fmt, fs};
use std::path::{Path, PathBuf};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use anyhow::{bail, Context, Result};
use cpp_demangle::{DemangleOptions, DemangleWrite, Symbol};
use object::{File, Object, ObjectKind, ObjectSection, ObjectSymbol, SymbolFlags};

pub struct ArgCounter {
    count: usize
}

impl DemangleWrite for ArgCounter {
    fn write_string(&mut self, s: &str) -> fmt::Result {
        match s.trim() {
            "(" => self.count = 0,
            "," => self.count += 1,
            _ => ()
        }

        Ok(())
    }
}

impl ArgCounter {
    fn new() -> Self {
        Self { count: 0 }
    }

    pub fn count(sym: &str) -> Result<usize> {
        let sym = Symbol::new(sym)?;
        let mut counter = Self::new();

        sym.structured_demangle(&mut counter, &DemangleOptions::default())?;

        Ok(counter.count + 1)
    }
}

struct CachedSymbols {
    len: u64,
    modified: Option<std::time::SystemTime>,
    symbols: Arc<HashMap<String, (usize, u8)>>,
    /// v0.5.7：上次核验时间。TTL 内直接命中，连 `fs::metadata` 都不做。
    validated: Instant,
}

/// v0.5.7：符号表缓存核验间隔。
///
/// 旧实现每次 `resolve` 都要 `fs::metadata` + 比对 len/mtime —— 一次注入里
/// libc/libdl 会被查十几次，全是重复的 stat。只对**不可变系统路径**启用 TTL：
/// `/apex`、`/system/lib`、`/vendor/lib` 在开机后不会被原地改写。其余路径
/// （模块自带 .so、临时目录）仍每次按 len+mtime 复核，避免缓存住被替换的库。
const SYMBOL_TTL: Duration = Duration::from_secs(30);

/// 注意用**字符串前缀**而不是 `Path::starts_with`：后者按路径分量比较，
/// `/vendor/lib64/...` 不会被 `/vendor/lib` 命中，而 64 位系统库恰好都在 lib64。
fn immutable_system_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    ["/apex/", "/system/lib", "/vendor/lib"]
        .iter()
        .any(|p| s.starts_with(p))
}

/// TTL 是否仍然新鲜：只有不可变系统路径 + 未过期才允许跳过 stat。
fn cache_fresh(path: &Path, validated: Instant, now: Instant) -> bool {
    immutable_system_path(path) && now.saturating_duration_since(validated) < SYMBOL_TTL
}

fn lookup_cached(entry: &CachedSymbols, name: &str) -> Result<usize> {
    match entry.symbols.get(name) {
        Some((_, 10)) => bail!("symbol `{name}` is STT_GNU_IFUNC, requires remote dlsym"),
        Some((addr, _)) => Ok(*addr),
        None => Err(anyhow::anyhow!(
            "failed to resolve symbol {name} (or IFUNC requires dlsym)"
        )),
    }
}

static SYMBOL_CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedSymbols>>> = OnceLock::new();

/// 进程内缓存动态符号表：v0.2.5 对每个外部导入优先在本地 libc/liblog 解析，
/// 同一库会被查询几十次；不能每次都重新读 1MB+ 的 ELF 再扫一遍符号。
pub fn resolve<P : AsRef<Path>>(library: P, name: &str) -> Result<usize> {
    let path = library.as_ref().to_path_buf();
    let cache = SYMBOL_CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    // 快路径：TTL 内不 stat，直接查表。
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(&path) {
            if cache_fresh(&path, entry.validated, Instant::now()) {
                return lookup_cached(entry, name);
            }
        }
    }

    // 慢路径：TTL 过期，才做 len + mtime 复核。
    let meta = fs::metadata(&path).ok();
    let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let modified = meta.and_then(|m| m.modified().ok());

    {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(&path) {
            if entry.len == len && entry.modified == modified {
                entry.validated = Instant::now();
                return lookup_cached(entry, name);
            }
        }
    }

    let data = fs::read(&path)?;
    let object = File::parse(data.as_slice())?;
    let mut map: HashMap<String, (usize, u8)> = HashMap::new();
    for sym in object.dynamic_symbols().chain(object.symbols()) {
        // P0 收口：只缓存已定义且地址非零的符号。SHN_UNDEF 占位符（例如 liblog.so
        // 导出表中未定义的 free / __cxa_atexit）若被缓存为 0，GOT 会被写成
        // liblog_base + 0，目标进程必崩 SIGSEGV。
        if sym.is_undefined() || sym.address() == 0 {
            continue;
        }
        let Ok(sym_name) = sym.name() else { continue };
        let st_type = match sym.flags() {
            SymbolFlags::Elf { st_info, .. } => st_info & 0xf,
            _ => 0,
        };
        // .dynsym 在前、.symtab 在后：先出现的条目（含 STT_GNU_IFUNC=10）
        // 不得被后扫到的 .symtab 覆盖。
        map.entry(sym_name.to_string()).or_insert((sym.address() as usize, st_type));
    }
    let symbols = Arc::new(map);
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(path, CachedSymbols {
        len: data.len() as u64,
        modified,
        symbols: symbols.clone(),
        validated: Instant::now(),
    });
    match symbols.get(name) {
        Some((_, 10)) => bail!("symbol `{name}` is STT_GNU_IFUNC, requires remote dlsym"),
        Some((addr, _)) => Ok(*addr),
        None => Err(anyhow::anyhow!("failed to resolve symbol {name} (or IFUNC requires dlsym)")),
    }
}

pub fn resolve_for_uprobe<P : AsRef<Path>>(library: P, prefix: &str) -> Result<(String, u64)> {
    let data = fs::read(library)?;

    fn internal(data: &[u8], prefix: &str, mirror: Option<&File>) -> Result<(String, u64)> {
        let object = File::parse(data)?;

        let mut symbols = object.dynamic_symbols().chain(object.symbols());
        let symbol = symbols.find(|sym| sym.name().is_ok_and(|name| name.starts_with(prefix)));

        if let Some(symbol) = symbol {
            let name: String = symbol.name()?.into();
            let addr = match object.kind() {
                ObjectKind::Dynamic | ObjectKind::Executable => {
                    let index = symbol.section_index()
                        .context(format!("symbol `{prefix}` does not appear in section"))?;

                    let section = if let Some(mirror) = mirror {
                        let name = object.section_by_index(index)?.name()?;
                        mirror
                            .section_by_name(name)
                            .context(format!("can't find section `{name}` in mirror"))?
                    } else {
                        object.section_by_index(index)?
                    };

                    let (offset, _length) = section.file_range()
                        .context(format!("symbol `{prefix}` in section `{:?}` which has no offset", section.name()?))?;

                    symbol.address() - section.address() + offset
                }
                _ => symbol.address()
            };
            
            return Ok((name, addr))
        }

        if let Some(section) = object.section_by_name(".gnu_debugdata") {
            let raw = section.data()?;
            let inner = decompress_debugdata(raw)?;
            return internal(&inner, prefix, Some(&object));
        }

        bail!("failed to resolve symbol `{prefix}`")
    }

    internal(&data, prefix, None)
}

/// 解析符号的 `(ELF 虚拟地址, 大小)`，查找顺序与 `resolve_for_uprobe` 一致：

/// v0.6.2 F6：兼容 `.gnu_debugdata` 的 XZ 与 legacy LZMA-alone 两种封装。
fn decompress_debugdata(raw: &[u8]) -> Result<Vec<u8>> {
    use std::io::Write;
    struct Capped { buf: Vec<u8>, cap: usize }
    impl Write for Capped {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            if self.buf.len().saturating_add(data.len()) > self.cap {
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "debugdata cap exceeded"));
            }
            self.buf.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    const CAP: usize = 64 * 1024 * 1024;
    let mut out = Capped { buf: Vec::new(), cap: CAP };
    const XZ_MAGIC: &[u8] = &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
    if raw.starts_with(XZ_MAGIC) {
        let mut cur = std::io::Cursor::new(raw);
        lzma_rs::xz_decompress(&mut cur, &mut out)?;
    } else {
        if raw.len() < 13 { bail!("lzma debugdata header too short"); }
        let mut cur = std::io::BufReader::new(std::io::Cursor::new(raw));
        let opts = lzma_rs::decompress::Options { memlimit: Some(CAP), ..Default::default() };
        lzma_rs::lzma_decompress_with_options(&mut cur, &mut out, &opts)?;
    }
    Ok(out.buf)
}

/// `.dynsym` → `.symtab` → 解压 `.gnu_debugdata`（XZ / legacy LZMA-alone）后再查。
///
/// 返回 `st_value`（虚拟地址），**不是**文件偏移，可直接叠加 `/proc/<pid>/maps`
/// 的加载基址；Android 15 量产 ROM 的系统库是 stripped ELF，`SpecializeCommon`
/// 这类匿名命名空间局部符号只存在于 `.gnu_debugdata` 里。
#[cfg(any(target_arch = "aarch64", test))]
pub fn resolve_vaddr_and_size<P: AsRef<Path>>(library: P, prefix: &str) -> Result<(usize, usize)> {
    let data = fs::read(library)?;

    fn internal(data: &[u8], prefix: &str) -> Result<(usize, usize)> {
        let object = File::parse(data)?;

        let mut zero_sized = None;
        for symbol in object.dynamic_symbols().chain(object.symbols()) {
            if !symbol.name().is_ok_and(|name| name.starts_with(prefix)) {
                continue;
            }
            let addr = symbol.address() as usize;
            let size = symbol.size() as usize;
            if addr != 0 {
                return Ok((addr, size));
            }
            zero_sized = Some((addr, size));
        }

        if let Some(section) = object.section_by_name(".gnu_debugdata") {
            let raw = section.data()?;
            let inner = decompress_debugdata(raw)?;
            return internal(&inner, prefix);
        }

        if zero_sized.is_some() {
            return Ok(zero_sized.unwrap());
        }

        bail!("failed to resolve symbol `{prefix}`")
    }

    internal(&data, prefix)
}

#[cfg(test)]
mod symbols_tests {
    use super::*;

    fn put16(b: &mut [u8], o: usize, v: u16) { b[o..o + 2].copy_from_slice(&v.to_le_bytes()); }
    fn put32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
    fn put64(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }

    /// 手工构造最小 ELF64：`.dynsym` 含一个 SHN_UNDEF（st_value=0）的 `free`，
    /// 和一个已定义、非零地址的 `defined_sym`。
    fn elf64_undefined_symbol_fixture() -> Vec<u8> {
        let mut b = vec![0u8; 0x300];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELF64
        b[5] = 1; // little endian
        b[6] = 1;
        put16(&mut b, 16, 3);   // ET_DYN
        put16(&mut b, 18, 183); // EM_AARCH64
        put32(&mut b, 20, 1);
        put64(&mut b, 32, 64);    // e_phoff
        put64(&mut b, 40, 0x180); // e_shoff
        put16(&mut b, 52, 64);    // e_ehsize
        put16(&mut b, 54, 56);    // e_phentsize
        put16(&mut b, 56, 1);     // e_phnum
        put16(&mut b, 58, 64);    // e_shentsize
        put16(&mut b, 60, 4);     // e_shnum
        put16(&mut b, 62, 3);     // e_shstrndx

        // PT_LOAD（覆盖整份夹具，便于对象解析器读取 section 数据）。
        let p0 = 64;
        put32(&mut b, p0, 1);
        put32(&mut b, p0 + 4, 5);
        put64(&mut b, p0 + 8, 0);
        put64(&mut b, p0 + 16, 0);
        put64(&mut b, p0 + 24, 0);
        put64(&mut b, p0 + 32, 0x300);
        put64(&mut b, p0 + 40, 0x300);
        put64(&mut b, p0 + 48, 0x1000);

        // .dynstr @ 0x80：\0 free\0 defined_sym\0 .shstrtab\0
        let dynstr = b"\0free\0defined_sym\0.shstrtab\0";
        b[0x80..0x80 + dynstr.len()].copy_from_slice(dynstr);

        // .dynsym @ 0xC0：3 × Elf64_Sym(24)。
        // sym1: st_name=1 "free"，SHN_UNDEF=0，st_value=0。
        let s1 = 0xC0 + 24;
        put32(&mut b, s1, 1);
        b[s1 + 4] = 0x12; // STB_GLOBAL | STT_FUNC
        put16(&mut b, s1 + 6, 0); // st_shndx = SHN_UNDEF
        put64(&mut b, s1 + 8, 0); // st_value = 0
        // sym2: st_name=6 "defined_sym"，已定义，st_value=0x1234。
        let s2 = s1 + 24;
        put32(&mut b, s2, 6);
        b[s2 + 4] = 0x12;
        put16(&mut b, s2 + 6, 1);
        put64(&mut b, s2 + 8, 0x1234);

        // .shstrtab @ 0x120：\0 .dynsym\0 .dynstr\0 .shstrtab\0
        let shstr = b"\0.dynsym\0.dynstr\0.shstrtab\0";
        b[0x120..0x120 + shstr.len()].copy_from_slice(shstr);

        // Section headers @ 0x180：null / .dynsym / .dynstr / .shstrtab。
        let sh1 = 0x180 + 64;
        put32(&mut b, sh1, 1);       // sh_name ".dynsym"
        put32(&mut b, sh1 + 4, 11);  // SHT_DYNSYM
        put64(&mut b, sh1 + 8, 0);
        put64(&mut b, sh1 + 16, 0);
        put64(&mut b, sh1 + 24, 0xC0); // sh_offset
        put64(&mut b, sh1 + 32, 72);   // sh_size
        put32(&mut b, sh1 + 40, 2);     // sh_link .dynstr
        put32(&mut b, sh1 + 44, 0);
        put64(&mut b, sh1 + 48, 8);     // sh_addralign
        put64(&mut b, sh1 + 56, 24);    // sh_entsize

        let sh2 = sh1 + 64;
        put32(&mut b, sh2, 9);        // ".dynstr"
        put32(&mut b, sh2 + 4, 3);    // SHT_STRTAB
        put64(&mut b, sh2 + 24, 0x80);
        put64(&mut b, sh2 + 32, dynstr.len() as u64);
        put64(&mut b, sh2 + 48, 1);

        let sh3 = sh2 + 64;
        put32(&mut b, sh3, 0x11);     // ".shstrtab"
        put32(&mut b, sh3 + 4, 3);
        put64(&mut b, sh3 + 24, 0x120);
        put64(&mut b, sh3 + 32, shstr.len() as u64);
        put64(&mut b, sh3 + 48, 1);

        b
    }

    #[test]
    fn resolve_skips_undefined_and_zero_addr_symbols() {
        let dir = std::env::temp_dir().join(format!("zl_sym_audit_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("liblog.so");
        std::fs::write(&path, elf64_undefined_symbol_fixture()).unwrap();

        // SHN_UNDEF + st_value=0 的占位符：必须 Err，绝不允许返回 Ok(0)。
        let err = resolve(&path, "free")
            .expect_err("undefined/zero 符号必须返回 Err，不能 Ok(0)");
        assert!(
            format!("{err:#}").contains("failed to resolve symbol free"),
            "{err:#}"
        );

        // 对照：已定义且非零地址的符号仍应正常解析，避免合法符号被一并跳过。
        let addr = resolve(&path, "defined_sym").expect("已定义非零符号应解析成功");
        assert_eq!(addr, 0x1234);
    }
}

#[cfg(test)]
mod v057_ttl_tests {
    use super::*;
    use std::time::Duration;

    /// v0.5.7：只有不可变系统路径允许 TTL 跳过 stat；普通路径（模块自带 .so、
    /// 临时目录）必须每次复核，否则会把被替换的库缓存住。
    #[test]
    fn ttl_only_applies_to_immutable_system_paths() {
        let now = Instant::now();
        let fresh = now - Duration::from_secs(5);
        let stale = now - Duration::from_secs(31);

        assert!(cache_fresh(Path::new("/apex/com.android.runtime/lib64/bionic/libc.so"), fresh, now));
        assert!(cache_fresh(Path::new("/system/lib64/libc.so"), fresh, now));
        assert!(cache_fresh(Path::new("/vendor/lib64/libutils.so"), fresh, now));

        // 过期必须回落到 stat 复核。
        assert!(!cache_fresh(Path::new("/system/lib64/libc.so"), stale, now));
        // 非系统路径永不享受 TTL。
        assert!(!cache_fresh(Path::new("/data/adb/modules/demo/libdemo.so"), fresh, now));
        assert!(!cache_fresh(Path::new("/tmp/libtmp.so"), fresh, now));
    }
}
