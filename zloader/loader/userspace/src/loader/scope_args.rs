

mod args {
    use std::fmt::{Debug, Formatter};

    pub enum Arg {
        Numeric(u64),
        Slice(Vec<u8>)
    }

    impl Debug for Arg {
        fn fmt(&self, fmt: &mut Formatter<'_>) -> std::fmt::Result {
            match self {
                Arg::Numeric(value) => {
                    write!(fmt, "Numeric(0x{:x})", value)
                }
                Arg::Slice(value) => {
                    write!(fmt, "Slice([ data_len = {} ]))", value.len())
                }
            }
        }
    }

    pub trait UnsizedKind : Into<u64> {
        #[inline]
        fn into_arg(self) -> Arg {
            Arg::Numeric(self.into())
        }
    }

    impl<T : Into<u64>> UnsizedKind for T { }

    pub trait SizedKind : Into<i64> {
        #[inline]
        fn into_arg(self) -> Arg {
            Arg::Numeric(self.into() as u64)
        }
    }

    impl<T : Into<i64>> SizedKind for T { }

    pub trait SizeKind : Into<usize> {
        #[inline]
        fn into_arg(self) -> Arg {
            Arg::Numeric(self.into() as u64)
        }
    }

    impl<T : Into<usize>> SizeKind for T { }

    pub trait SliceKind<'a> : Into<&'a [u8]> {
        fn into_arg(self) -> Arg {
            Arg::Slice(self.into().to_vec())
        }
    }

    impl<'a, T : Into<&'a [u8]>> SliceKind<'a> for T { }
}

macro_rules! arg {
    ($arg: expr) => {
        {
            use args::*;
            match $arg {
                arg => (&arg).into_arg()
            }
        }
    };
}

macro_rules! args {
    ($( $arg : expr ),*) => {
        &[ $(arg!($arg)),* ]
    };
}


trait ToUnixString {
    fn unix(self) -> Vec<u8>;
}

impl<T : Into<Vec<u8>>> ToUnixString for T {
    fn unix(self) -> Vec<u8> {
        CString::new(self)
            .expect("the supplied str contains an internal 0 byte")
            .into_bytes_with_nul()
    }
}


/// v0.5.7：轻量 maps 快照。
///
/// 旧实现用 `procfs::MemoryMap`，每条记录都带 `PathBuf`；Android 上 3000+ 行
/// maps 里绝大多数是匿名段，光是给它们构造/丢弃 `PathBuf` 就是纯浪费。这里只
/// 保留地址区间与路径原文（`Option<String>`），解析 = 一次 `read_to_string` +
/// 单遍切分，不再走 procfs 的逐字段结构体装配。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FastMap {
    pub(crate) start: usize,
    pub(crate) end: usize,
    /// 路径列原文（`/data/.../libfoo.so`、`[stack]`、`memfd:xxx (deleted)` 等）；
    /// 匿名映射为 `None`。
    pub(crate) path: Option<String>,
}

/// 纯函数：解析 `/proc/<pid>/maps` 文本。
///
/// 行格式：`start-end perms offset dev inode [pathname]`，pathname 可含空格，
/// 因此其余四列跳过后要把剩下的部分整体拼回（不能只取第 6 列）。
pub(crate) fn parse_maps_text(text: &str) -> Vec<FastMap> {
    let mut out = Vec::with_capacity(256);
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(range) = it.next() else { continue };
        let Some((s, e)) = range.split_once('-') else { continue };
        let (Ok(start), Ok(end)) = (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16)) else {
            continue;
        };
        if start >= end { continue; }
        // perms / offset / dev / inode 四列固定存在，直接跳过。
        for _ in 0..4 {
            if it.next().is_none() { break; }
        }
        let rest: Vec<&str> = it.collect();
        let path = if rest.is_empty() { None } else { Some(rest.join(" ")) };
        out.push(FastMap { start, end, path });
    }
    out.sort_by_key(|m| m.start);
    out
}

/// 纯函数：从 dynsym 里挑出可导出的条目。
///
/// 三个条件缺一不可：已定义（`shndx != 0`）、名字非空、未被 VERSYM_HIDDEN 标记。
/// 预建之后，每次注入的符号装配就只剩一次 `HashSet` 插入。
fn collect_exported_syms(
    syms: &[RSym],
    hidden: &[bool],
) -> Vec<(String, usize)> {
    syms.iter()
        .enumerate()
        .filter(|(i, s)| {
            s.shndx != 0 && !s.name.is_empty() && !hidden.get(*i).copied().unwrap_or(false)
        })
        .map(|(_, s)| (s.name.clone(), s.value))
        .collect()
}

/// 纯函数：与旧 procfs 行为等价地按文件名登记模块基址。
///
/// 只认绝对路径（`[stack]`/`memfd:` 这类特殊项天然被排除），同名多段映射
/// 只保留地址最靠前的一段 —— 即映射首段基址。
pub(crate) fn build_modules(maps: &[FastMap]) -> HashMap<String, (PathBuf, usize)> {
    let mut modules = HashMap::new();
    for map in maps {
        let Some(raw) = map.path.as_deref() else { continue };
        if !raw.starts_with('/') { continue; }
        let Some(name) = raw.rsplit('/').next() else { continue };
        if name.is_empty() { continue; }
        modules
            .entry(name.to_string())
            .or_insert_with(|| (PathBuf::from(raw), map.start));
    }
    modules
}
