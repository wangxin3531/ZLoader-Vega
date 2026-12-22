//! `checks.rs`（由历史门禁断言转译而来）使用的轻量运行时。
//!
//! 只服务于打包器内部审计：把 Python 风格的字符串/字节/列表/字典运算
//! 映射成 Rust 的显式辅助函数，便于逐条复现历史 592 项断言。

#![allow(dead_code)]

pub use std::collections::BTreeMap;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use super::elf_audit;

#[derive(Clone, Debug)]
pub enum V {
    S(String),
    B(Vec<u8>),
    I(i64),
    Bool(bool),
    L(Vec<V>),
    D(BTreeMap<String, V>),
    Zip(String),
    ZipInfo(String, u32),
    Proc(i32, String, String),
    Match(usize),
    Opaque(String),
    N,
}

impl V {
    pub fn as_i(&self) -> i64 {
        match self {
            V::I(i) => *i,
            V::Bool(b) => if *b { 1 } else { 0 },
            V::S(s) => s.trim().parse().unwrap_or(0),
            _ => 0,
        }
    }
}

pub fn v_dict(pairs: &[(V, V)]) -> V {
    let mut d = BTreeMap::new();
    for (k, v) in pairs {
        d.insert(disp(k), v.clone());
    }
    V::D(d)
}

pub fn push(v: &mut V, x: V) {
    if let V::L(l) = v {
        l.push(x);
    }
}

fn disp(v: &V) -> String {
    match v {
        V::S(s) => s.clone(),
        V::B(b) => String::from_utf8_lossy(b).into_owned(),
        V::I(i) => i.to_string(),
        V::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        V::L(l) => format!("[{}]", l.iter().map(disp).collect::<Vec<_>>().join(", ")),
        V::D(d) => format!("{{{}}}", d.iter().map(|(k, v)| format!("{k}: {}", disp(v))).collect::<Vec<_>>().join(", ")),
        V::N => "None".to_string(),
        other => format!("{other:?}"),
    }
}

fn py_repr(v: &V) -> String {
    match v {
        V::S(s) => format!("'{}'", s),
        V::B(b) => {
            let mut out = String::from("b'");
            for &c in b {
                if c == b'\\' || c == b'\'' {
                    out.push('\\');
                    out.push(c as char);
                } else if (0x20..0x7f).contains(&c) {
                    out.push(c as char);
                } else if c == b'\n' {
                    out.push_str("\\n");
                } else {
                    out.push_str(&format!("\\x{c:02x}"));
                }
            }
            out.push('\'');
            out
        }
        other => disp(other),
    }
}

pub struct Ctx {
    pub new: BTreeMap<String, Vec<u8>>,
    pub zip_attrs: BTreeMap<String, u32>,
    pub src_root: String,
    pub rust: String,
    pub module: String,
    pub a64: String,
    pub arm32: String,
    pub arch64: String,
    pub web_src: String,
    pub web_out: String,
    pub out_zip: String,
    pub ver: String,
    pub vcode: String,
    pub variant: String,
    pub target_arch: String,
    pub total: usize,
    pub fails: Vec<String>,
    pub matches: RefCell<Vec<Vec<String>>>,
    re_cache: RefCell<HashMap<String, regex::Regex>>,
    text_cache: RefCell<HashMap<String, V>>,
    walk_cache: RefCell<HashMap<String, V>>,
    pub checked_names: Vec<String>,
    pub quiet: bool,
}

impl Ctx {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        src_root: &str,
        new: BTreeMap<String, Vec<u8>>,
        zip_attrs: BTreeMap<String, u32>,
        out_zip: &str,
        ver: &str,
        vcode: &str,
    ) -> Self {
        let root = src_root.trim_end_matches('/').to_string();
        let rust = format!("{root}/zloader");
        let module = format!("{root}/module/zloader");
        let a64 = format!("{rust}/target/aarch64-linux-android/release");
        let arm32 = format!("{rust}/target/armv7-linux-androideabi/release");
        let arch64 = a64.clone();
        let web_src = format!("{module}/webroot_src");
        let web_out = format!("{module}/webroot/index.html");
        Self {
            new,
            zip_attrs,
            src_root: root,
            rust,
            module,
            a64,
            arm32,
            arch64,
            web_src,
            web_out,
            out_zip: out_zip.to_string(),
            ver: ver.to_string(),
            vcode: vcode.to_string(),
            variant: if ver.contains("debug") { "debug".to_string() } else { "normal".to_string() },
            target_arch: "arm64".to_string(),
            total: 0,
            fails: Vec::new(),
            matches: RefCell::new(Vec::new()),
            re_cache: RefCell::new(HashMap::new()),
            text_cache: RefCell::new(HashMap::new()),
            walk_cache: RefCell::new(HashMap::new()),
            checked_names: Vec::new(),
            quiet: false,
        }
    }

    // ---------------- 基础工具 ----------------
    pub fn tb(&self, v: &V) -> bool {
        match v {
            V::S(s) => !s.is_empty(),
            V::B(b) => !b.is_empty(),
            V::I(i) => *i != 0,
            V::Bool(b) => *b,
            V::L(l) => !l.is_empty(),
            V::D(d) => !d.is_empty(),
            V::N => false,
            _ => true,
        }
    }

    pub fn g(&self, name: &str) -> V {
        let s = |x: &str| V::S(x.to_string());
        match name {
            "new" => V::Opaque("@new".to_string()),
            "VER" | "PKG_VER" => s(&self.ver),
            "VCODE" => s(&self.vcode),
            "TARGET_ARCH" => s(&self.target_arch),
            "SRC_ROOT" => s(&self.src_root),
            "RUST" => s(&self.rust),
            "MOD" => s(&self.module),
            "A64" => s(&self.a64),
            "ARM32" => s(&self.arm32),
            "ARCH64" => s(&self.arch64),
            "WEB_SRC" => s(&self.web_src),
            "WEB_OUT" => s(&self.web_out),
            "OUT" => s(&self.out_zip),
            "CORE_SRC" => s(&format!("{}/crates/zld-zygisk-core/src", self.rust)),
            "HOST_SRC" => s(&format!("{}/api/lsposed-loader/src", self.rust)),
            "__file__" => s(&format!("{}/tools/pack_zl_v020.py", self.src_root)),
            "fails" => V::L(self.fails.iter().map(|f| V::S(f.clone())).collect()),
            "EXEC" => V::L(
                [
                    "bin/zloader", "bin/zl_scope_sync", "bin/on_scope_change.sh",
                    "bin/reload_zloader.sh", "bin/env_detect.sh", "bin/export_diag.sh",
                    "bin/seed_enabled_modules.sh", "bin/soft_reboot_prep.sh", "bin/early_boot_check.sh",
                    "bin/common_lib.sh", "start_standalone.sh", "customize.sh",
                    "post-fs-data.sh", "service.sh", "action.sh", "uninstall.sh",
                    "META-INF/com/google/android/update-binary",
                ]
                .iter()
                .map(|x| V::S(x.to_string()))
                .collect(),
            ),
            "FORBIDDEN" => V::L(
                [
                    r"(^|[|;&][ \t]*)awk[ \t(]",
                    r"(^|[|;&][ \t]*)nohup[ \t]",
                    r"(^|[|;&][ \t]*)od[ \t]",
                    r"sed\s+-i",
                    r"\[:space:\]",
                    r"read\s+-t\s+0",
                    r"(^|[|;&][ \t]*)unshare[ \t]",
                ]
                .iter()
                .map(|x| V::S(x.to_string()))
                .collect(),
            ),
            "TEXT" => {
                let rels = [
                    "bin/on_scope_change.sh", "bin/reload_zloader.sh", "bin/common_lib.sh",
                    "bin/env_detect.sh", "bin/export_diag.sh", "bin/seed_enabled_modules.sh",
                    "bin/soft_reboot_prep.sh", "bin/early_boot_check.sh", "start_standalone.sh",
                    "customize.sh", "post-fs-data.sh", "service.sh", "action.sh", "sepolicy.rule",
                    "uninstall.sh", "module.prop", "webroot/index.html",
                    "config/allow.list", "META-INF/com/google/android/update-binary",
                    "META-INF/com/google/android/updater-script",
                ];
                let mut d = BTreeMap::new();
                for r in rels {
                    d.insert(r.to_string(), V::S(format!("{}/{}", self.module, r)));
                }
                V::D(d)
            }
            "BINS" => {
                let mut d = BTreeMap::new();
                d.insert("bin/zloader".to_string(), V::S(format!("{}/zloader", self.arch64)));
                d.insert("bin/zl_scope_sync".to_string(), V::S(format!("{}/bin/zl_scope_sync", self.module)));
                d.insert("lib/liblsposed_loader.so".to_string(), V::S(format!("{}/liblsposed_loader.so", self.arch64)));
                d.insert("lib/liblsposed_loader32.so".to_string(), V::S(format!("{}/liblsposed_loader.so", self.arm32)));
                V::D(d)
            }
            "@re.S" => V::I(16),
            "@re.M" => V::I(8),
            "@re.I" => V::I(2),
            other => V::Opaque(format!("@mod:{other}")),
        }
    }

    pub fn len(&self, v: &V) -> usize {
        match v {
            V::S(s) => s.chars().count(),
            V::B(b) => b.len(),
            V::I(i) => disp(&V::I(*i)).len(),
            V::L(l) => l.len(),
            V::D(d) => d.len(),
            V::Opaque(o) if o == "@new" => self.new.len(),
            _ => 0,
        }
    }

    pub fn get(&self, base: &V, key: &V) -> V {
        match (base, key) {
            (V::Opaque(o), V::S(k)) if o == "@new" => {
                self.new.get(k).map(|b| V::B(b.clone())).unwrap_or(V::N)
            }
            (V::D(d), V::S(k)) => d.get(k).cloned().unwrap_or(V::N),
            (V::L(l), V::I(i)) => {
                let idx = if *i < 0 { l.len() as i64 + *i } else { *i };
                if idx < 0 || idx as usize >= l.len() { V::N } else { l[idx as usize].clone() }
            }
            (V::S(s), V::I(i)) => {
                let chars: Vec<char> = s.chars().collect();
                let idx = if *i < 0 { chars.len() as i64 + *i } else { *i };
                if idx < 0 || idx as usize >= chars.len() { V::N } else { V::S(chars[idx as usize].to_string()) }
            }
            (V::B(b), V::I(i)) => {
                let idx = if *i < 0 { b.len() as i64 + *i } else { *i };
                if idx < 0 || idx as usize >= b.len() { V::N } else { V::I(b[idx as usize] as i64) }
            }
            _ => V::N,
        }
    }

    pub fn set(&mut self, base: &mut V, key: &V, val: V) {
        match (base, key) {
            (V::D(d), V::S(k)) => {
                d.insert(k.clone(), val);
            }
            (V::L(l), V::I(i)) => {
                if *i >= 0 && (*i as usize) < l.len() {
                    l[*i as usize] = val;
                }
            }
            _ => {}
        }
    }

    pub fn slice(&self, base: &V, lo: Option<i64>, hi: Option<i64>) -> V {
        let bounds = |len: usize| -> (usize, usize) {
            let len = len as i64;
            let mut a = lo.unwrap_or(0);
            let mut b = hi.unwrap_or(len);
            if a < 0 { a += len; }
            if b < 0 { b += len; }
            let a = a.clamp(0, len) as usize;
            let b = b.clamp(0, len) as usize;
            (a, b.max(a))
        };
        match base {
            V::S(s) => {
                // 非负边界按字节偏移（与 find/index 的返回值一致）；出现负索引时按字符。
                if lo.unwrap_or(0) >= 0 && hi.unwrap_or(0) >= 0 {
                    let a = (lo.unwrap_or(0) as usize).min(s.len());
                    let b = (hi.unwrap_or(s.len() as i64) as usize).min(s.len());
                    let (a, b) = (a.min(b), a.max(b));
                    let (mut a, mut b) = (a, b);
                    while a < s.len() && !s.is_char_boundary(a) { a += 1; }
                    while b < s.len() && !s.is_char_boundary(b) { b += 1; }
                    V::S(s[a..b].to_string())
                } else {
                    let chars: Vec<char> = s.chars().collect();
                    let (a, b) = bounds(chars.len());
                    V::S(chars[a..b].iter().collect())
                }
            }
            V::B(x) => {
                let (a, b) = bounds(x.len());
                V::B(x[a..b].to_vec())
            }
            V::L(l) => {
                let (a, b) = bounds(l.len());
                V::L(l[a..b].to_vec())
            }
            other => other.clone(),
        }
    }

    pub fn contains(&self, a: &V, b: &V) -> bool {
        match (a, b) {
            (V::S(x), V::S(s)) => s.contains(x.as_str()),
            (V::B(x), V::B(s)) => !x.is_empty() && s.windows(x.len()).any(|w| w == &x[..]),
            (V::B(x), V::S(s)) => !x.is_empty() && s.as_bytes().windows(x.len()).any(|w| w == &x[..]),
            (V::S(x), V::B(s)) => !x.is_empty() && s.windows(x.len()).any(|w| w == x.as_bytes()),
            (V::I(x), V::B(s)) => s.contains(&(*x as u8)),
            (x, V::L(l)) => l.iter().any(|e| self.eq(e, x)),
            (V::S(k), V::D(d)) => d.contains_key(k),
            (V::S(k), V::Opaque(o)) if o == "@new" => self.new.contains_key(k),
            _ => false,
        }
    }

    pub fn eq(&self, a: &V, b: &V) -> bool {
        match (a, b) {
            (V::S(x), V::S(y)) => x == y,
            (V::B(x), V::B(y)) => x == y,
            (V::I(x), V::I(y)) => x == y,
            (V::Bool(x), V::Bool(y)) => x == y,
            (V::N, V::N) => true,
            (V::L(x), V::L(y)) => x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| self.eq(p, q)),
            (V::S(x), V::B(y)) | (V::B(y), V::S(x)) => x.as_bytes() == &y[..],
            (V::Opaque(x), V::Opaque(y)) => x == y,
            _ => false,
        }
    }

    fn ord_key(v: &V) -> (u8, i64, String) {
        match v {
            V::I(i) => (0, *i, String::new()),
            V::S(s) => (1, 0, s.clone()),
            V::B(b) => (1, 0, String::from_utf8_lossy(b).into_owned()),
            V::Bool(b) => (0, if *b { 1 } else { 0 }, String::new()),
            V::N => (-1i8 as u8, 0, String::new()),
            other => (2, 0, disp(other)),
        }
    }
    pub fn lt(&self, a: &V, b: &V) -> bool {
        // Python set 的 < 是严格子集；D 表示 set。
        match (a, b) {
            (V::D(x), V::D(y)) => x.len() < y.len() && x.keys().all(|k| y.contains_key(k)),
            _ => Self::ord_key(a) < Self::ord_key(b),
        }
    }
    pub fn le(&self, a: &V, b: &V) -> bool {
        match (a, b) {
            (V::D(x), V::D(y)) => x.keys().all(|k| y.contains_key(k)),
            _ => Self::ord_key(a) <= Self::ord_key(b),
        }
    }
    pub fn gt(&self, a: &V, b: &V) -> bool { self.lt(b, a) }
    pub fn ge(&self, a: &V, b: &V) -> bool { self.le(b, a) }
    pub fn is_(&self, a: &V, b: &V) -> bool {
        match (a, b) {
            (V::N, V::N) => true,
            _ => self.eq(a, b),
        }
    }

    pub fn add(&self, a: &V, b: &V) -> V {
        match (a, b) {
            (V::I(x), V::I(y)) => V::I(x + y),
            (V::S(x), V::S(y)) => V::S(format!("{x}{y}")),
            (V::B(x), V::B(y)) => {
                let mut v = x.clone();
                v.extend_from_slice(y);
                V::B(v)
            }
            (V::L(x), V::L(y)) => {
                let mut v = x.clone();
                v.extend(y.clone());
                V::L(v)
            }
            (V::S(x), other) => V::S(format!("{x}{}", disp(other))),
            _ => V::N,
        }
    }

    pub fn sub(&self, a: &V, b: &V) -> V {
        match (a, b) {
            (V::I(x), V::I(y)) => V::I(x - y),
            (V::L(x), V::L(y)) => V::L(
                x.iter().filter(|e| !y.iter().any(|f| self.eq(e, f))).cloned().collect(),
            ),
            (V::D(x), V::D(y)) => V::D(
                x.iter().filter(|(k, _)| !y.contains_key(*k)).map(|(k, v)| (k.clone(), v.clone())).collect(),
            ),
            _ => V::N,
        }
    }

    pub fn mul(&self, a: &V, b: &V) -> V {
        match (a, b) {
            (V::I(x), V::I(y)) => V::I(x * y),
            (V::S(s), V::I(n)) => V::S(s.repeat((*n).max(0) as usize)),
            _ => V::N,
        }
    }
    pub fn div(&self, a: &V, b: &V) -> V {
        match (a, b) {
            (V::I(x), V::I(y)) if *y != 0 => V::I(x / y),
            _ => V::N,
        }
    }
    pub fn floordiv(&self, a: &V, b: &V) -> V {
        match (a, b) {
            (V::I(x), V::I(y)) if *y != 0 => V::I(x.div_euclid(*y)),
            _ => V::N,
        }
    }
    pub fn modulo(&self, a: &V, b: &V) -> V {
        match (a, b) {
            (V::I(x), V::I(y)) if *y != 0 => V::I(x.rem_euclid(*y)),
            _ => V::N,
        }
    }
    pub fn bitand(&self, a: &V, b: &V) -> V {
        match (a, b) {
            (V::I(x), V::I(y)) => V::I(x & y),
            _ => V::N,
        }
    }
    pub fn rshift(&self, a: &V, b: &V) -> V {
        match (a, b) {
            (V::I(x), V::I(y)) => V::I(x >> y),
            _ => V::N,
        }
    }
    pub fn bitor(&self, a: &V, b: &V) -> V {
        match (a, b) {
            (V::L(x), V::L(y)) => {
                let mut out = x.clone();
                for e in y {
                    if !out.iter().any(|o| self.eq(o, e)) {
                        out.push(e.clone());
                    }
                }
                V::L(out)
            }
            (V::I(x), V::I(y)) => V::I(x | y),
            (V::D(x), V::D(y)) => {
                let mut out = x.clone();
                for k in y.keys() {
                    out.entry(k.clone()).or_insert(V::Bool(true));
                }
                V::D(out)
            }
            _ => V::N,
        }
    }

    pub fn attr(&self, v: &V, name: &str) -> V {
        match (v, name) {
            (V::ZipInfo(_, attr), "external_attr") => V::I(*attr as i64),
            (V::ZipInfo(n, _), "filename") => V::S(n.clone()),
            (V::Proc(rc, _, _), "returncode") => V::I(*rc as i64),
            (V::Proc(_, out, _), "stdout") => V::S(out.clone()),
            (V::Proc(_, _, err), "stderr") => V::S(err.clone()),
            (V::Match(id), "group") => V::Opaque(format!("@bound_group:{id}")),
            _ => V::N,
        }
    }

    pub fn iter(&self, v: &V) -> Vec<V> {
        match v {
            V::L(l) => l.clone(),
            V::D(d) => d.keys().map(|k| V::S(k.clone())).collect(),
            V::S(s) => s.chars().map(|c| V::S(c.to_string())).collect(),
            V::B(b) => b.iter().map(|c| V::I(*c as i64)).collect(),
            V::Opaque(o) if o == "@new" => self.new.keys().map(|k| V::S(k.clone())).collect(),
            _ => Vec::new(),
        }
    }

    pub fn unpack(&self, v: &V) -> Vec<V> {
        match v {
            V::L(l) => l.clone(),
            other => vec![other.clone()],
        }
    }

    pub fn all_of<F: Fn(&Ctx, V) -> bool>(&self, items: Vec<V>, f: F) -> bool {
        items.into_iter().all(|x| f(self, x))
    }
    pub fn any_of<F: Fn(&Ctx, V) -> bool>(&self, items: Vec<V>, f: F) -> bool {
        items.into_iter().any(|x| f(self, x))
    }
    pub fn list_of<F: Fn(&Ctx, V) -> V>(&self, items: Vec<V>, f: F) -> V {
        V::L(items.into_iter().map(|x| f(self, x)).collect())
    }
    pub fn list_of_if<F: Fn(&Ctx, V) -> bool, G: Fn(&Ctx, V) -> V>(&self, items: Vec<V>, pred: F, f: G) -> V {
        V::L(items.into_iter().filter(|x| pred(self, x.clone())).map(|x| f(self, x)).collect())
    }
    pub fn flat_map<F: Fn(&Ctx, V) -> V>(&self, items: Vec<V>, f: F) -> V {
        let mut out = Vec::new();
        for x in items {
            match f(self, x) {
                V::L(l) => out.extend(l),
                other => out.push(other),
            }
        }
        V::L(out)
    }

    pub fn join(&self, parts: &[V]) -> V {
        let mut s = String::new();
        for p in parts {
            s.push_str(&disp(p));
        }
        V::S(s)
    }

    pub fn fmt(&self, v: &V, spec: Option<&str>) -> String {
        match spec {
            None => disp(v),
            Some(sp) => {
                let sp = sp.trim();
                let sp = if sp.starts_with("f'") && sp.ends_with('\'') && sp.len() >= 3 {
                    sp[2..sp.len() - 1].trim()
                } else {
                    sp
                };
                if sp == "x" || sp == "X" {
                    let n = match v { V::I(i) => *i, _ => 0 };
                    return if sp == "x" { format!("{n:x}") } else { format!("{n:X}") };
                }
                let (fill_left, width) = if let Some(rest) = sp.strip_prefix('>') {
                    (true, rest.trim_end_matches(|c: char| c.is_alphabetic()).parse::<usize>().unwrap_or(0))
                } else {
                    (false, sp.trim_end_matches(|c: char| c.is_alphabetic()).parse::<usize>().unwrap_or(0))
                };
                let s = disp(v);
                let pad = width.saturating_sub(s.chars().count());
                if fill_left {
                    format!("{}{}", " ".repeat(pad), s)
                } else {
                    format!("{}{}", s, " ".repeat(pad))
                }
            }
        }
    }

    // ---------------- 文件 / 进程 / 正则 ----------------
    pub fn open_read(&self, args: &[V], _kw: &[(&str, V)]) -> V {
        let path = args.first().map(disp).unwrap_or_default();
        let binary = args.iter().skip(1).any(|a| matches!(a, V::S(s) if s.contains('b')));
        let key = format!("{}:{path}", if binary { "b" } else { "s" });
        if let Some(v) = self.text_cache.borrow().get(&key) {
            return v.clone();
        }
        let val = if binary {
            V::B(std::fs::read(&path).unwrap_or_default())
        } else {
            match std::fs::read(&path) {
                Ok(b) => V::S(String::from_utf8_lossy(&b).into_owned()),
                Err(_) => V::S(String::new()),
            }
        };
        self.text_cache.borrow_mut().insert(key, val.clone());
        val
    }

    pub fn open_read_best_effort(&self, path: &V) -> V {
        let p = disp(path);
        V::S(std::fs::read(&p).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default())
    }

    fn src_dir_concat(&self, root: &str) -> String {
        let key = format!("tree:{root}");
        if let Some(V::S(x)) = self.text_cache.borrow().get(&key) {
            return x.clone();
        }
        // read_src_tree：文件直接读；目录递归拼接全部 *.rs（按文件名排序）
        let p = Path::new(root);
        if p.is_file() {
            return String::from_utf8_lossy(&std::fs::read(p).unwrap_or_default()).into_owned();
        }
        let mut files = Vec::new();
        fn walk(d: &Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(rd) = std::fs::read_dir(d) else { return };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().map_or(false, |x| x == "rs") {
                    out.push(p);
                }
            }
        }
        walk(p, &mut files);
        files.sort();
        let joined = files
            .iter()
            .map(|f| String::from_utf8_lossy(&std::fs::read(f).unwrap_or_default()).into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        self.text_cache.borrow_mut().insert(key, V::S(joined.clone()));
        joined
    }

    fn read_src_tree(&self, rel: &str) -> V {
        V::S(self.src_dir_concat(&format!("{}/{}", self.rust, rel)))
    }

    fn read_merged(&self, names: &[V]) -> V {
        let cache_key = format!("merged:{}", names.iter().map(disp).collect::<Vec<_>>().join("|"));
        if let Some(v) = self.text_cache.borrow().get(&cache_key) {
            return v.clone();
        }
        let host = format!("{}/api/lsposed-loader/src", self.rust);
        let core = format!("{}/crates/zld-zygisk-core/src", self.rust);
        let mut out = Vec::new();
        for n in names {
            let name = disp(n);
            for base in [&host, &core] {
                let p = format!("{base}/{name}");
                if Path::new(&p).exists() {
                    out.push(String::from_utf8_lossy(&std::fs::read(&p).unwrap_or_default()).into_owned());
                }
            }
        }
        let val = V::S(out.join("\n"));
        self.text_cache.borrow_mut().insert(cache_key, val.clone());
        val
    }

    fn os_walk(&self, root: &str) -> V {
        if let Some(v) = self.walk_cache.borrow().get(root) {
            return v.clone();
        }
        let mut out = Vec::new();
        fn rec(dir: &Path, out: &mut Vec<V>) {
            let Ok(rd) = std::fs::read_dir(dir) else { return };
            let mut dirs = Vec::new();
            let mut files = Vec::new();
            for e in rd.flatten() {
                let p = e.path();
                let name = e.file_name().to_string_lossy().into_owned();
                // zld100-debug W3：用 dirent 类型判断目录（免 stat 跟随符号链接）。
                let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
                if is_dir {
                    dirs.push((name, p));
                } else {
                    files.push(name);
                }
            }
            dirs.sort_by(|a, b| a.0.cmp(&b.0));
            files.sort();
            out.push(V::L(vec![
                V::S(dir.to_string_lossy().into_owned()),
                V::L(dirs.iter().map(|d| V::S(d.0.clone())).collect()),
                V::L(files.iter().map(|f| V::S(f.clone())).collect()),
            ]));
            for (name, p) in dirs {
                // zld100-debug W3：剪枝构建产物/版本库/缓存目录（等价 Python os.walk topdown 的 dirs[:] 过滤），
                // 不再为 6GB+ 的 target 逐个目录做 readdir/stat。调用方本来就按 "/target" 过滤。
                if matches!(name.as_str(), "target" | ".git" | "__pycache__" | ".android-keys" | "node_modules") {
                    continue;
                }
                rec(&p, out);
            }
        }
        rec(Path::new(root), &mut out);
        let val = V::L(out);
        self.walk_cache.borrow_mut().insert(root.to_string(), val.clone());
        val
    }

    fn regex_flags(kw: &[(&str, V)], pos: Option<&V>) -> String {
        let mut flags = String::new();
        if let Some(V::I(n)) = pos {
            let n = *n;
            if n & 16 != 0 { flags.push('s'); }
            if n & 8 != 0 { flags.push('m'); }
            if n & 2 != 0 { flags.push('i'); }
        }
        for (k, v) in kw {
            if *k == "flags" {
                let mut f = match v { V::I(i) => *i, _ => 0 };
                if f & 16 != 0 { flags.push('s'); }
                if f & 8 != 0 { flags.push('m'); }
                if f & 2 != 0 { flags.push('i'); }
                let _ = &mut f;
            }
        }
        flags
    }

    fn build_re(&self, pat: &str, flags: &str) -> Result<regex::Regex, String> {
        let p = if flags.is_empty() { pat.to_string() } else { format!("(?{flags}){pat}") };
        if let Some(re) = self.re_cache.borrow().get(&p) {
            return Ok(re.clone());
        }
        let re = regex::Regex::new(&p).map_err(|e| format!("bad regex {pat:?}: {e}"))?;
        self.re_cache.borrow_mut().insert(p, re.clone());
        Ok(re)
    }

    pub fn call(&self, name: &str, args: &[V], kw: &[(&str, V)]) -> V {
        if std::env::var_os("ZL_PROF").is_some() {
            let t = std::time::Instant::now();
            let r = self.call_inner(name, args, kw);
            let ms = t.elapsed().as_secs_f64() * 1000.0;
            if ms > 100.0 {
                eprintln!("[prof-call] {name} {ms:.0} ms");
            }
            return r;
        }
        self.call_inner(name, args, kw)
    }

    fn call_inner(&self, name: &str, args: &[V], kw: &[(&str, V)]) -> V {
        match name {
            "hashlib.sha256" | "sha256" => {
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                match args.first() {
                    Some(V::B(b)) => h.update(b),
                    Some(V::S(s)) => h.update(s.as_bytes()),
                    _ => {}
                }
                V::S(format!("{:x}", h.finalize()))
            }
            "read_src_tree" => self.read_src_tree(&disp(&args[0])),
            "read_merged" => self.read_merged(args),
            "zipfile.ZipFile" => V::Zip(disp(&args[0])),
            "os.path.join" => {
                let mut out = String::new();
                for a in args {
                    let p = disp(a);
                    if p.starts_with('/') || out.is_empty() {
                        out = p;
                    } else if out.ends_with('/') {
                        out.push_str(p.trim_start_matches('/'));
                    } else {
                        out.push('/');
                        out.push_str(p.trim_start_matches('/'));
                    }
                }
                V::S(out)
            }
            "os.path.exists" => V::Bool(Path::new(&disp(&args[0])).exists()),
            "os.path.isfile" => V::Bool(Path::new(&disp(&args[0])).is_file()),
            "os.path.isdir" => V::Bool(Path::new(&disp(&args[0])).is_dir()),
            "os.path.dirname" => {
                let p = disp(&args[0]);
                let d = Path::new(&p).parent().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
                V::S(d)
            }
            "os.path.relpath" => {
                let p = Path::new(&disp(&args[0])).to_path_buf();
                let base = Path::new(&disp(&args[1])).to_path_buf();
                V::S(diff_path(&base, &p))
            }
            "os.listdir" => {
                let mut names: Vec<String> = std::fs::read_dir(disp(&args[0]))
                    .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
                    .unwrap_or_default();
                names.sort();
                V::L(names.into_iter().map(V::S).collect())
            }
            "os.walk" => self.os_walk(&disp(&args[0])),
            "re.findall" => {
                let pat = disp(&args[0]);
                let text = disp(&args[1]);
                let flags = Self::regex_flags(kw, args.get(2));
                match self.build_re(&pat, &flags) {
                    Ok(re) => {
                        let has_group = re.captures_len() > 1;
                        let mut out = Vec::new();
                        for c in re.captures_iter(&text) {
                            if has_group {
                                if let Some(m) = c.get(1) {
                                    out.push(V::S(m.as_str().to_string()));
                                }
                            } else {
                                out.push(V::S(c[0].to_string()));
                            }
                        }
                        V::L(out)
                    }
                    Err(_) => V::L(Vec::new()),
                }
            }
            "re.search" => {
                let pat = disp(&args[0]);
                let text = disp(&args[1]);
                let flags = Self::regex_flags(kw, args.get(2));
                match self.build_re(&pat, &flags) {
                    Ok(re) => match re.captures(&text) {
                        Some(c) => {
                            let groups: Vec<String> = (0..c.len())
                                .map(|i| c.get(i).map(|m| m.as_str().to_string()).unwrap_or_default())
                                .collect();
                            let mut store = self.matches.borrow_mut();
                            store.push(groups);
                            V::Match(store.len() - 1)
                        }
                        None => V::N,
                    },
                    Err(_) => V::N,
                }
            }
            "re.sub" => {
                let pat = disp(&args[0]);
                let repl = disp(&args[1]);
                let text = disp(&args[2]);
                let flags = Self::regex_flags(kw, args.get(3));
                match self.build_re(&pat, &flags) {
                    Ok(re) => V::S(re.replace_all(&text, repl.as_str()).into_owned()),
                    Err(_) => V::S(text),
                }
            }
            "struct.unpack_from" => {
                let fmt = disp(&args[0]);
                let data = match &args[1] { V::B(b) => b.clone(), V::S(s) => s.as_bytes().to_vec(), _ => Vec::new() };
                let mut off: i64 = if args.len() > 2 { match &args[2] { V::I(i) => *i, _ => 0 } } else { 0 };
                let body = fmt.trim_start_matches(|c| c == '<' || c == '=' || c == '>');
                let mut out = Vec::new();
                let mut idx = 0usize;
                while idx < body.len() {
                    let ch = body.as_bytes()[idx] as char;
                    let (size, signed) = match ch {
                        'H' | 'h' => (2usize, ch == 'h'),
                        'I' | 'i' | 'L' | 'l' | 'f' => (4, ch == 'i' || ch == 'l'),
                        'Q' | 'q' => (8, ch == 'q'),
                        'B' | 'b' => (1, ch == 'b'),
                        'x' => { idx += 1; continue; }
                        _ => { idx += 1; continue; }
                    };
                    if off < 0 || (off as usize) + size > data.len() {
                        out.push(V::I(-1));
                        off += size as i64;
                        idx += 1;
                        continue;
                    }
                    let o = off as usize;
                    let v: u64 = data[o..o + size].iter().rev().fold(0u64, |acc, &b| (acc << 8) | b as u64);
                    let val = if signed && size == 8 {
                        v as i64
                    } else if signed {
                        let bits = size * 8;
                        let sign = 1u64 << (bits - 1);
                        if v & sign != 0 { (v as i64) - (1i64 << bits) } else { v as i64 }
                    } else {
                        v as i64
                    };
                    out.push(V::I(val));
                    off += size as i64;
                    idx += 1;
                }
                V::L(out)
            }
            "subprocess.run" => {
                let argv: Vec<String> = match args.first() {
                    Some(V::L(l)) => l.iter().map(disp).collect(),
                    _ => Vec::new(),
                };
                if argv.is_empty() {
                    return V::Proc(127, String::new(), "empty argv".into());
                }
                let out = Command::new(&argv[0]).args(&argv[1..]).output();
                match out {
                    Ok(o) => V::Proc(
                        o.status.code().unwrap_or(-1),
                        String::from_utf8_lossy(&o.stdout).into_owned(),
                        String::from_utf8_lossy(&o.stderr).into_owned(),
                    ),
                    Err(e) => V::Proc(127, String::new(), e.to_string()),
                }
            }
            "sorted" => {
                let mut l = match args.first() { Some(V::L(l)) => l.clone(), Some(V::S(s)) => s.chars().map(|c| V::S(c.to_string())).collect(), _ => Vec::new() };
                l.sort_by(|a, b| Self::ord_key(a).cmp(&Self::ord_key(b)));
                V::L(l)
            }
            "set" => {
                let mut d = BTreeMap::new();
                for e in self.iter(&args[0]) {
                    if let V::S(s) = e {
                        d.insert(s, V::Bool(true));
                    }
                }
                V::D(d)
            }
            "sum" => {
                let mut s = 0i64;
                for e in self.iter(&args[0]) {
                    if let V::I(i) = e { s += i; }
                }
                V::I(s)
            }
            "max" | "min" => {
                let l = self.iter(args.first().unwrap_or(&V::N));
                let mut best: Option<V> = None;
                for e in l {
                    best = Some(match best {
                        None => e,
                        Some(b) => {
                            let take = if name == "max" { self.gt(&e, &b) } else { self.lt(&e, &b) };
                            if take { e } else { b }
                        }
                    });
                }
                let default = kw.iter().find(|(k, _)| *k == "default").map(|(_, v)| v.clone()).unwrap_or(V::N);
                best.unwrap_or(default)
            }
            "str" => V::S(disp(args.first().unwrap_or(&V::N))),
            "repr" => V::S(py_repr(args.first().unwrap_or(&V::N))),
            "bool" => V::Bool(args.first().map_or(false, |a| self.tb(a))),
            "next" => {
                let l = args.first().cloned().unwrap_or(V::N);
                let default = args.get(1).cloned().unwrap_or(V::N);
                match l { V::L(v) => v.into_iter().next().unwrap_or(default), _ => default }
            }
            "dict" => V::D(BTreeMap::new()),
            "bytes" => match args.first() {
                Some(V::B(b)) => V::B(b.clone()),
                Some(V::S(s)) => V::B(s.as_bytes().to_vec()),
                Some(V::L(l)) => V::B(l.iter().filter_map(|x| if let V::I(i) = x { Some(*i as u8) } else { None }).collect()),
                _ => V::B(Vec::new()),
            },
            "int" => match args.first() {
                Some(V::S(s)) => V::I(s.trim().parse().unwrap_or(0)),
                Some(V::I(i)) => V::I(*i),
                _ => V::I(0),
            },
            "elf_has_aarch64_bti" => V::Bool(elf_audit::has_aarch64_bti(&disp(&args[0]))),
            "verify_all_bti_landing_pads" => {
                let blob = match &args[0] {
                    V::B(b) => b.clone(),
                    other => std::fs::read(disp(other)).unwrap_or_default(),
                };
                match elf_audit::verify_all_bti_landing_pads(&blob) {
                    Ok(rep) => {
                        let mut d = BTreeMap::new();
                        d.insert("rel_code".to_string(), V::I(rep.rel_code as i64));
                        d.insert("rel_missing".to_string(), V::L(rep.rel_missing.iter().map(|x| V::I(*x as i64)).collect()));
                        d.insert("func_exported".to_string(), V::I(rep.func_exported as i64));
                        d.insert("func_missing".to_string(), V::L(rep.func_missing.iter().map(|x| V::I(*x as i64)).collect()));
                        d.insert("MISSING_BTI_C".to_string(), V::I(rep.missing_bti_c() as i64));
                        V::D(d)
                    }
                    Err(_) => V::N,
                }
            }
            "elf_phdrs" => {
                let blob = match &args[0] { V::B(b) => b.clone(), other => std::fs::read(disp(other)).unwrap_or_default() };
                match elf_audit::phdrs(&blob) {
                    Ok(ph) => V::L(
                        ph.into_iter()
                            .map(|p| V::L(vec![
                                V::I(p.p_type as i64), V::I(p.p_flags as i64), V::I(p.p_offset as i64),
                                V::I(p.p_vaddr as i64), V::I(p.p_filesz as i64), V::I(p.p_memsz as i64),
                            ]))
                            .collect(),
                    ),
                    Err(_) => V::L(Vec::new()),
                }
            }
            "elf64_load_aligns" => {
                let blob = match &args[0] { V::B(b) => b.clone(), other => std::fs::read(disp(other)).unwrap_or_default() };
                match elf_audit::elf64_load_aligns(&blob) {
                    Ok(Some(v)) => V::L(v.into_iter().map(|x| V::I(x as i64)).collect()),
                    Ok(None) => V::N,
                    Err(_) => V::N,
                }
            }
            "elf_dyn_has_textrel" => {
                let blob = match &args[0] { V::B(b) => b.clone(), other => std::fs::read(disp(other)).unwrap_or_default() };
                V::Bool(elf_audit::dyn_has_textrel(&blob))
            }
            other => {
                eprintln!("[dsl] unsupported call: {other}");
                V::N
            }
        }
    }

    pub fn m(&self, recv: &V, name: &str, args: &[V], kw: &[(&str, V)]) -> V {
        match (recv, name) {
            (V::Zip(z), "namelist") => {
                let _ = z;
                V::L(self.new.keys().map(|k| V::S(k.clone())).collect())
            }
            (V::Zip(_), "read") => {
                let k = disp(&args[0]);
                self.new.get(&k).map(|b| V::B(b.clone())).unwrap_or(V::N)
            }
            (V::Zip(_), "getinfo") => {
                let k = disp(&args[0]);
                let attr = *self.zip_attrs.get(&k).unwrap_or(&0);
                V::ZipInfo(k, attr)
            }
            (V::Zip(_), "infolist") => V::L(
                self.new
                    .keys()
                    .map(|k| V::ZipInfo(k.clone(), *self.zip_attrs.get(k).unwrap_or(&0)))
                    .collect(),
            ),
            (V::Match(id), "group") => {
                let g = args.first().map(|a| match a { V::I(i) => *i as usize, _ => 0 }).unwrap_or(0);
                let store = self.matches.borrow();
                V::S(store.get(*id).and_then(|v| v.get(g)).cloned().unwrap_or_default())
            }
            (V::Opaque(o), "group") if o.starts_with("@bound_group:") => {
                let id: usize = o.trim_start_matches("@bound_group:").parse().unwrap_or(0);
                let g = args.first().map(|a| match a { V::I(i) => *i as usize, _ => 0 }).unwrap_or(0);
                let store = self.matches.borrow();
                store.get(id).and_then(|v| v.get(g)).cloned().map(V::S).unwrap_or(V::S(String::new()))
            }
            (V::S(s), "count") => V::I(s.matches(&disp(&args[0])).count() as i64),
            (V::S(s), "strip") => match args.first() {
                Some(a) => V::S(s.trim_matches(|c: char| disp(a).contains(c)).to_string()),
                None => V::S(s.trim().to_string()),
            },
            (V::S(s), "lstrip") => match args.first() {
                Some(a) => V::S(s.trim_start_matches(|c: char| disp(a).contains(c)).to_string()),
                None => V::S(s.trim_start().to_string()),
            },
            (V::S(s), "rstrip") => match args.first() {
                Some(a) => V::S(s.trim_end_matches(|c: char| disp(a).contains(c)).to_string()),
                None => V::S(s.trim_end().to_string()),
            },
            (V::S(s), "startswith") => V::Bool(s.starts_with(&disp(&args[0]))),
            (V::S(s), "endswith") => V::Bool(s.ends_with(&disp(&args[0]))),
            (V::S(s), "replace") => V::S(s.replace(&disp(&args[0]), &disp(&args[1]))),
            (V::S(s), "lower") => V::S(s.to_lowercase()),
            (V::S(s), "upper") => V::S(s.to_uppercase()),
            (V::S(s), "find") => V::I(find_from(s, &disp(&args[0]), args.get(1)).map(|i| i as i64).unwrap_or(-1)),
            (V::S(s), "rfind") => V::I(s.rfind(&disp(&args[0])).map(|i| i as i64).unwrap_or(-1)),
            (V::S(s), "index") => {
                let from = args.get(1).and_then(|a| if let V::I(i) = a { Some(*i) } else { None }).unwrap_or(0);
                V::I(find_from(s, &disp(&args[0]), args.get(1)).map(|i| i as i64).unwrap_or(-1).max(if from > 0 { -1 } else { -1 }))
            }
            (V::S(s), "encode") => V::B(s.as_bytes().to_vec()),
            (V::S(s), "split") => {
                let sep = args.first().map(disp);
                let maxsplit: i64 = args.get(1).and_then(|a| if let V::I(i) = a { Some(*i) } else { None }).unwrap_or(-1);
                let parts: Vec<String> = match sep.as_deref() {
                    None => s.split_whitespace().map(|x| x.to_string()).collect(),
                    Some(sp) => {
                        if maxsplit >= 0 {
                            s.splitn(maxsplit as usize + 1, sp).map(|x| x.to_string()).collect()
                        } else {
                            s.split(sp).map(|x| x.to_string()).collect()
                        }
                    }
                };
                V::L(parts.into_iter().map(V::S).collect())
            }
            (V::S(s), "splitlines") => V::L(s.lines().map(|l| V::S(l.to_string())).collect()),
            (V::B(b), "splitlines") => V::L(String::from_utf8_lossy(b).lines().map(|l| V::S(l.to_string())).collect()),
            (V::S(s), "join") => {
                let sep = s.clone();
                let items = self.iter(args.first().unwrap_or(&V::N));
                V::S(items.iter().map(disp).collect::<Vec<_>>().join(&sep))
            }
            (V::S(s), "hexdigest") => V::S(s.clone()),
            (V::S(s), "format") => V::S(s.clone()),
            (V::B(b), "decode") => V::S(String::from_utf8_lossy(b).into_owned()),
            (V::B(b), "count") => {
                let sub: Vec<u8> = match args.first() { Some(V::B(x)) => x.clone(), Some(V::S(x)) => x.as_bytes().to_vec(), _ => Vec::new() };
                if sub.is_empty() { V::I(0) } else { V::I(b.windows(sub.len()).filter(|w| *w == &sub[..]).count() as i64) }
            }
            (V::B(b), "startswith") => match args.first() {
                Some(V::B(x)) => V::Bool(b.starts_with(x)),
                Some(V::S(x)) => V::Bool(b.starts_with(x.as_bytes())),
                _ => V::Bool(false),
            },
            (V::B(b), "endswith") => match args.first() {
                Some(V::B(x)) => V::Bool(b.ends_with(x)),
                Some(V::S(x)) => V::Bool(b.ends_with(x.as_bytes())),
                _ => V::Bool(false),
            },
            (V::B(b), "find") => {
                let sub: Vec<u8> = match args.first() { Some(V::B(x)) => x.clone(), Some(V::S(x)) => x.as_bytes().to_vec(), _ => Vec::new() };
                let pos = if sub.is_empty() { None } else { b.windows(sub.len()).position(|w| w == &sub[..]) };
                V::I(pos.map(|p| p as i64).unwrap_or(-1))
            }
            (V::L(l), "index") => {
                let pos = l.iter().position(|e| self.eq(e, &args[0]));
                V::I(pos.map(|p| p as i64).unwrap_or(-1))
            }
            (V::L(l), "count") => V::I(l.iter().filter(|e| self.eq(e, &args[0])).count() as i64),
            (V::L(l), "pop") => l.last().cloned().unwrap_or(V::N),
            (V::D(d), "get") => {
                let k = disp(&args[0]);
                d.get(&k).cloned().unwrap_or_else(|| args.get(1).cloned().unwrap_or(V::N))
            }
            (V::D(d), "items") => V::L(d.iter().map(|(k, v)| V::L(vec![V::S(k.clone()), v.clone()])).collect()),
            (V::D(d), "keys") => V::L(d.keys().map(|k| V::S(k.clone())).collect()),
            (V::D(d), "values") => V::L(d.values().cloned().collect()),
            (V::Opaque(o), "items") if o == "@new" => V::L(
                self.new.iter().map(|(k, v)| V::L(vec![V::S(k.clone()), V::B(v.clone())])).collect(),
            ),
            (V::Opaque(o), "get") if o == "@new" => {
                let k = disp(&args[0]);
                self.new.get(&k).map(|b| V::B(b.clone())).unwrap_or_else(|| args.get(1).cloned().unwrap_or(V::N))
            }
            (V::Opaque(o), "keys") if o == "@new" => V::L(self.new.keys().map(|k| V::S(k.clone())).collect()),
            (V::Opaque(o), "values") if o == "@new" => V::L(self.new.values().map(|b| V::B(b.clone())).collect()),
            // 模块对象上的方法（os.unlink / os.makedirs 等）极少出现，按 name 分派到 call
            (V::Opaque(o), n) if o.starts_with("@mod:") => {
                let full = format!("{}.{}", o.trim_start_matches("@mod:"), n);
                self.call(&full, args, kw)
            }
            _ => {
                eprintln!("[dsl] unsupported method: {recv:?}.{name}({args:?})");
                V::N
            }
        }
    }

    // ---------------- 门禁辅助（替代历史 subprocess / try-except 段） ----------------
    pub fn print(&self, args: &[V]) {
        if self.quiet {
            return;
        }
        println!("{}", args.iter().map(disp).collect::<Vec<_>>().join(" "));
    }

    pub fn check(&mut self, name: &V, ok: bool, tag: &V) {
        if std::env::var_os("ZL_PROF").is_some() {
            static T0: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
            let t0 = T0.get_or_init(std::time::Instant::now);
            eprintln!("[prof] #{:3} {:>7.0} ms  {}", self.total + 1, t0.elapsed().as_secs_f64() * 1000.0, disp(name));
        }
        self.total += 1;
        let nm = disp(name);
        self.checked_names.push(nm.clone());
        let tag_s = match tag {
            V::N => String::new(),
            _ => disp(tag),
        };
        if !self.quiet || !ok {
            println!("{}{}{}", if ok { "  OK    " } else { "  FAIL  " }, nm,
                if tag_s.is_empty() { String::new() } else { format!("  [{tag_s}]") });
        }
        if !ok {
            self.fails.push(nm);
        }
    }

    /// 取 `webroot/index.html` 第一段 `<script>...</script>` 喂 `node --check`。
    pub fn node_check_webui(&self) -> (bool, String) {
        let html = self.new.get("webroot/index.html").cloned().unwrap_or_default();
        let html = String::from_utf8_lossy(&html).into_owned();
        // 只校验无属性胶水脚本块；带 id/type 的块是 WASM base64 数据，不是 JS。
        let Some(start) = html.find("<script>") else { return (false, "no <script>".into()) };
        let body_start = start + "<script>".len();
        let Some(end_rel) = html[body_start..].find("</script>") else { return (false, "unclosed <script>".into()) };
        let js = html[body_start..body_start + end_rel].trim().to_string();
        let tmp = std::env::temp_dir().join(format!("zl_webui_{}.js", std::process::id()));
        if std::fs::write(&tmp, js.as_bytes()).is_err() {
            return (false, "write temp js failed".into());
        }
        let out = Command::new("node").arg("--check").arg(&tmp).output();
        let _ = std::fs::remove_file(&tmp);
        match out {
            Ok(o) => {
                let ok = o.status.success();
                let mut err = String::from_utf8_lossy(&o.stderr).into_owned();
                if err.chars().count() > 160 {
                    err = err.chars().take(160).collect();
                }
                (ok, err.replace('\r', "").replace('\n', " "))
            }
            Err(e) => (false, e.to_string()),
        }
    }

    /// BTI 着陆垫门禁（原 Try/except 段）：读 ctx.new 对应包内字节 + 构建产物。
    pub fn bti_landing_gate(&self) -> (V, V) {
        let mut out: BTreeMap<String, V> = BTreeMap::new();
        if self.target_arch != "arm64" {
            return (V::D(out), V::N);
        }
        let files: [(&str, String, bool); 2] = [
            ("bin/zloader", format!("{}/zloader", self.arch64), true),
            ("lib/liblsposed_loader.so", format!("{}/liblsposed_loader.so", self.arch64), true),
        ];
        for (label, path, in_pkg) in files.iter() {
            let artifact = match std::fs::read(path) {
                Ok(b) => b,
                Err(e) => return (V::D(BTreeMap::new()), V::S(format!("KeyError({label}): {e}"))),
            };
            if *in_pkg {
                match self.new.get(*label) {
                    None => return (V::D(BTreeMap::new()), V::S(format!("KeyError({label})"))),
                    Some(pkg_bytes) if pkg_bytes != &artifact => {
                        return (V::D(BTreeMap::new()), V::S(format!("ValueError({label} package bytes != build artifact)")));
                    }
                    _ => {}
                }
            }
            match elf_audit::verify_all_bti_landing_pads(&artifact) {
                Ok(rep) => {
                    let mut d = BTreeMap::new();
                    d.insert("rel_code".to_string(), V::I(rep.rel_code as i64));
                    d.insert("rel_missing".to_string(), V::L(rep.rel_missing.iter().map(|x| V::I(*x as i64)).collect()));
                    d.insert("func_exported".to_string(), V::I(rep.func_exported as i64));
                    d.insert("func_missing".to_string(), V::L(rep.func_missing.iter().map(|x| V::I(*x as i64)).collect()));
                    d.insert("MISSING_BTI_C".to_string(), V::I(rep.missing_bti_c() as i64));
                    out.insert(label.to_string(), V::D(d));
                }
                Err(e) => return (V::D(BTreeMap::new()), V::S(format!("ValueError({label}: {e})"))),
            }
        }
        (V::D(out), V::N)
    }

    /// AArch64 16 KB 页对齐门禁（原 Try/except 段）。
    pub fn align_gate(&self) -> (V, V) {
        let mut out: BTreeMap<String, V> = BTreeMap::new();
        for (label, blob) in &self.new {
            match elf_audit::elf64_load_aligns(blob) {
                Ok(Some(aligns)) => {
                    if aligns.is_empty() {
                        return (V::D(BTreeMap::new()), V::S(format!("ValueError({label}: no PT_LOAD)")));
                    }
                    let min = *aligns.iter().min().unwrap_or(&0) as i64;
                    out.insert(label.clone(), V::L(vec![V::I(min), V::I(aligns.len() as i64)]));
                }
                Ok(None) => {}
                Err(e) => return (V::D(BTreeMap::new()), V::S(format!("ValueError({label}: {e})"))),
            }
        }
        (V::D(out), V::N)
    }
}

fn find_from(hay: &str, needle: &str, start: Option<&V>) -> Option<usize> {
    let st = match start { Some(V::I(i)) => (*i).max(0) as usize, _ => 0 };
    if st > hay.len() { return None; }
    hay[st..].find(needle).map(|p| p + st)
}

/// posixpath.relpath 的简化等价：逐段消去公共前缀。
fn diff_path(base: &Path, target: &Path) -> String {
    let b: Vec<String> = base.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    let t: Vec<String> = target.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    let mut i = 0;
    while i < b.len() && i < t.len() && b[i] == t[i] {
        i += 1;
    }
    let mut out: Vec<String> = Vec::new();
    for _ in i..b.len() {
        out.push("..".to_string());
    }
    out.extend(t[i..].iter().cloned());
    if out.is_empty() { ".".to_string() } else { out.join("/") }
}

