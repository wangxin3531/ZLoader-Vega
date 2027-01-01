//! `SpecializeCommon` 的参数布局，以及 Android 12–17（SDK 31–37）的弹性参数表。
//!
//! v1.0.5 的两条硬约束：
//!   1. **本 crate 编译进 zygote 进程**（`panic = "abort"`），任何 `unwrap()` /
//!      `panic!()` 都会把整个 zygote 打死 —— 所以这里全部改成"读不到就当未知，
//!      未知就返回空/空指针"，绝不 panic。
//!   2. 布局表要能吃下 **20 参（12–14）**、**22 参（15–17）**，并且对 Android 17
//!      可能出现的**尾部追加参数**保持前向兼容：只解释前 22 个已知槽位，
//!      多出来的原样透传。
//!
//! 槽位表为什么写成常量数组而不是一堆 `if sdk >= N`：
//! 32 位下 `jlong` 占两个 4 字节槽，槽号与字段序号不是简单偏移；
//! 用一张显式的表，构造、校验、单元测试都只看同一份数据，不会两处改漏。

use std::{cmp::Ordering, mem, ptr, slice};
use jni_sys::{jint, jintArray, jlong, JNIEnv, jobjectArray, jstring};
use crate::lazy::Lazy;
use crate::properties::getprop;

static SDK_VERSION: Lazy<i32> = Lazy::new(|| {
    // v1.0.5：`unwrap()` → `unwrap_or(0)`。
    // 属性服务尚未就绪、或厂商裁剪了 `ro.build.version.sdk` 时这里拿到空串，
    // 旧写法会在 Lazy 初始化那一刻 panic，而本 crate 是 panic=abort 构建。
    getprop("ro.build.version.sdk").trim().parse().unwrap_or(0)
});

/// 当前设备的 API level。读不到属性时返回 `0`，调用方一律按"未知"处理。
pub fn sdk_version() -> i32 {
    *SDK_VERSION
}

/// 本版本支持的 SDK 下界 / 上界（Android 12 – Android 17）。
pub const SDK_MIN: i32 = 31;
pub const SDK_MAX: i32 = 37;

/// 嵌套 Zygote（AppZygote / WebViewZygote）的 comm 判定。
///
/// 这些进程由 zygote fork 但不承载普通 App 的 SpecializeCommon 生命周期，
/// 不能进入 ZYGOTE_PID 注入表，也不能被 ptrace 注入；否则会干扰 AMS /
/// WebView 的 AppZygote 握手，严重时直接卡死 system_server。
///
/// Android 的 comm 可能带结尾 NUL / 换行，也可能是 `app_zygote32/64` 变体；
/// 这里按 NUL 截断并剥离尾部 CR/LF 后精确匹配，绝不用 `starts_with` 吞掉主 `zygote`。
/// 另追加 `*_zygote` 后缀规则，覆盖 `detector_zygote`、`ivecheck_zygote` 这类
/// 被 15 字节 TASK_COMM_LEN 截断的 child zygote 名字。
pub fn is_nested_zygote_comm(comm: &[u8]) -> bool {
    let end = comm.iter().position(|b| *b == 0).unwrap_or(comm.len());
    let mut c = &comm[..end];
    while let [rest @ .., last] = c {
        if *last == b'\n' || *last == b'\r' {
            c = rest;
        } else {
            break;
        }
    }
    matches!(c,
        b"app_zygote" | b"app_zygote32" | b"app_zygote64"
        | b"app_zygote_32" | b"app_zygote_64"
        | b"webview_zygote" | b"webview_zygote32" | b"webview_zygote64"
        | b"webview_zygote_32" | b"webview_zygote_64")
        || (c.len() > b"_zygote".len() && c.ends_with(b"_zygote"))
}

/// 隔离进程 UID 判定，保持既有 `uid % 100_000 >= 90_000` 规则。
pub fn is_isolated_app(uid: u32) -> bool {
    uid % 100_000 >= 90_000
}

/// 参数**个数**（不是槽数）。Android 12–14 是 20 个，15–17 是 22 个。
///
/// 返回 `None` 表示这个 SDK 不在本版本的支持范围内 —— 调用方应放弃注入而不是猜。
pub fn argc_for(sdk: i32) -> Option<usize> {
    match sdk {
        31..=34 => Some(20),
        35..=37 => Some(22),
        _ => None,
    }
}

/// 参数**槽数**：AArch32 下一个 `jlong` 占两个 4 字节槽。
pub fn slots_for(sdk: i32, is_32: bool) -> Option<usize> {
    let argc = argc_for(sdk)?;
    if !is_32 {
        Some(argc)
    } else {
        // 三个 capabilities 都是 jlong；SDK 31–34 只有 permitted/effective 两个。
        let longs = if sdk >= 35 { 3 } else { 2 };
        Some(argc + longs)
    }
}

// ---------------------------------------------------------------------------
// 槽位表：下标是 `SpecializeArgs` 的字段序号，值是相对 `args` 指针的槽号。
// ---------------------------------------------------------------------------

/// 64 位（AArch64）：一个参数一槽，槽号 == 字段序号。
const SLOT64_20: [usize; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
];
const SLOT64_22: [usize; 22] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
];

/// 32 位（AArch32，20 参 / 2 个 jlong）：
/// perm 6-7、eff 8-9，之后 mount 10、se 11、nice 12、server 13、child 14、
/// iset 15、datadir 16、top 17、pkg 18、allow 19、mdata 20、mstorage 21。
pub const SLOT32_20: [usize; 20] = [
    0, 1, 2, 3, 4, 5, 6, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
];

/// 32 位（AArch32，22 参 / 3 个 jlong）：
/// perm 6-7、eff 8-9、bound 10-11，之后 mount 12、se 13、nice 14、server 15、
/// child 16、iset 17、datadir 18、top 19、pkg 20、allow 21、mdata 22、
/// mstorage 23、msysprop 24。
pub const SLOT32_22: [usize; 22] = [
    0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
];

/// 取当前 SDK / 位宽对应的槽位表。
///
/// `sdk >= 35` 一律用 22 参表（含 >37 的未知版本：前向兼容只解释已知前缀，
/// 比"拒绝服务"更符合任务书"尾部追加参数保持原样透传"的要求）。
/// `sdk < 31` 返回 `None` —— 那不是本版本要支持的系统，宁可不注入。
fn slot_table(sdk: i32, is_32: bool) -> Option<&'static [usize]> {
    if sdk < SDK_MIN {
        return None;
    }
    match (is_32, sdk >= 35) {
        (false, false) => Some(&SLOT64_20),
        (false, true) => Some(&SLOT64_22),
        (true, false) => Some(&SLOT32_20),
        (true, true) => Some(&SLOT32_22),
    }
}

#[repr(C)]
#[derive(Debug, Clone)]
pub struct SpecializeArgs {
    ptr: *const u64,
    /// 构造时的 SDK。`as_slice()` / `argc()` 用它，而不是每次重读属性 ——
    /// 单测和离线解析才能拿到稳定视图。
    sdk: i32,
    pub env: *mut JNIEnv,
    pub uid: *mut jint,
    pub gid: *mut jint,
    pub gids: *mut jintArray,
    pub runtime_flags: *mut jint,
    pub rlimits: *mut jobjectArray,
    pub permitted_capabilities: *mut jlong,
    pub effective_capabilities: *mut jlong,
    pub bounding_capabilities: *mut jlong,
    pub mount_external: *mut jint,
    pub managed_se_info: *mut jstring,
    pub managed_nice_name: *mut jstring,
    pub is_system_server: *mut bool,
    pub is_child_zygote: *mut bool,
    pub managed_instruction_set: *mut jstring,
    pub managed_app_data_dir: *mut jstring,
    pub is_top_app: *mut bool,
    pub pkg_data_info_list: *mut jobjectArray,
    pub allowlisted_data_info_list: *mut jobjectArray,
    pub mount_data_dirs: *mut bool,
    pub mount_storage_dirs: *mut bool,
    pub mount_sysprop_overrides: *mut bool,
}

impl Default for SpecializeArgs {
    fn default() -> Self {
        // 全零 == 所有字段都是空指针，`env()` / `is_system_server()` 会走保护分支。
        unsafe { mem::zeroed() }
    }
}

impl From<*mut u64> for SpecializeArgs {
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn from(value: *mut u64) -> Self {
        Self::from_with_sdk(value, sdk_version())
    }
}

impl SpecializeArgs {
    /// 按指定 SDK 从**扁平值数组**解析。
    ///
    /// `value` 必须直接是参数值数组的首地址（AArch64 一个参数一个 8 字节槽；
    /// AArch32 一个 4 字节槽、jlong 占两槽）。**绝不能**传"指向每个字段槽的
    /// 指针数组" —— 那样 env 会变成槽地址，解引用直接 SIGSEGV。
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    pub fn from_with_sdk(value: *mut u64, sdk: i32) -> Self {
        let mut out = Self {
            ptr: value,
            sdk,
            ..Default::default()
        };

        // 未知 SDK / 空指针：保持全空。调用方读到 null 会安全退化（不注入 system_server
        // 特判、env 为 null），但**绝不会崩** —— 这就是任务书要的"去 panic 加固"。
        let Some(table) = slot_table(sdk, mem::size_of::<usize>() == 4) else {
            return out;
        };
        if value.is_null() {
            return out;
        }

        const STRIDE: usize = mem::size_of::<usize>();
        let base = value as *const u8;
        let at = |field: usize| -> *mut u8 {
            // table 的长度就是该 SDK 下的字段数；越界字段保持 null。
            match table.get(field) {
                Some(slot) => unsafe { base.add(slot * STRIDE) as *mut u8 },
                None => ptr::null_mut(),
            }
        };

        out.env = at(0) as _;
        out.uid = at(1) as _;
        out.gid = at(2) as _;
        out.gids = at(3) as _;
        out.runtime_flags = at(4) as _;
        out.rlimits = at(5) as _;
        out.permitted_capabilities = at(6) as _;
        out.effective_capabilities = at(7) as _;
        out.bounding_capabilities = at(8) as _;
        out.mount_external = at(9) as _;
        out.managed_se_info = at(10) as _;
        out.managed_nice_name = at(11) as _;
        out.is_system_server = at(12) as _;
        out.is_child_zygote = at(13) as _;
        out.managed_instruction_set = at(14) as _;
        out.managed_app_data_dir = at(15) as _;
        out.is_top_app = at(16) as _;
        out.pkg_data_info_list = at(17) as _;
        out.allowlisted_data_info_list = at(18) as _;
        out.mount_data_dirs = at(19) as _;
        out.mount_storage_dirs = at(20) as _;
        out.mount_sysprop_overrides = at(21) as _;

        out
    }
}

impl SpecializeArgs {
    /// 当前位宽 / SDK 下的参数**槽数**（不是"参数个数"：32 位 jlong 占 2 槽）。
    /// 未知 SDK 返回 0。
    pub fn argc(&self) -> usize {
        slots_for(self.sdk, mem::size_of::<usize>() == 4).unwrap_or(0)
    }

    /// 参数的原始槽视图。
    ///
    /// Android 12–14 是 20 槽、15–17 是 22 槽；其它情况返回空切片而不是 panic。
    ///
    /// 32 位下返回空切片：`SpecializeArgs` 在 32 位里是按 4 字节槽存的，
    /// 按 `&[u64]` 暴露会**越界读**（25 槽 × 4B = 100B，而 22 × 8B = 176B）。
    /// 32 位模块请直接用结构体字段指针访问参数。
    pub fn as_slice(&self) -> &[u64] {
        if mem::size_of::<usize>() == 4 || self.ptr.is_null() {
            return &[];
        }
        let Some(n) = argc_for(self.sdk) else {
            return &[];
        };
        unsafe { slice::from_raw_parts(self.ptr, n) }
    }

    /// 取 JNIEnv。空指针保护：环境不可用时返回 null，由调用方判断。
    pub fn env(&self) -> JNIEnv {
        if self.env.is_null() {
            return ptr::null();
        }
        unsafe { *self.env }
    }

    /// 是否 system_server。空指针保护：未知一律按 false 处理。
    pub fn is_system_server(&self) -> bool {
        if self.is_system_server.is_null() {
            return false;
        }
        unsafe { *self.is_system_server }
    }

    /// 是否 child zygote（app_zygote / webview_zygote）。
    /// 空指针保护：参数表不可用或 SDK 无此槽位时按 false 处理。
    pub fn is_child_zygote(&self) -> bool {
        if self.is_child_zygote.is_null() {
            return false;
        }
        unsafe { *self.is_child_zygote }
    }
}

// ---------------------------------------------------------------------------
// 参数签名校验（SDK 37 前向兼容的判定核心）
// ---------------------------------------------------------------------------

/// 参数的类型类别。只区分到"能不能安全地当一个指针/整数/布尔用"的粒度，
/// 不比对具体类型名 —— 不同 NDK 版本会把 `jlong` demangle 成 `long` 或
/// `long long`，`jobjectArray` 可能带 `_` 前缀，死抠字符串必然误报。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgClass {
    /// 非 char 的指针（`_JNIEnv*`、`unsigned int const*`）
    Ptr,
    /// 字符指针（`char const*`）
    Str,
    /// jobjectArray / jarray 一类
    Obj,
    /// 32 位整数（`int`、`unsigned int`、`jint`）
    I32,
    /// 64 位整数（`long`、`long long`、`jlong`）
    I64,
    /// `bool`
    Bool,
    /// 认不出来
    Other,
}

/// 把一个 demangle 后的参数类型串归类。
pub fn classify_type(raw: &str) -> ArgClass {
    let t = raw.trim();
    if t.is_empty() {
        return ArgClass::Other;
    }

    if t.ends_with('*') {
        if t.contains("char") {
            ArgClass::Str
        } else if t.contains("jobjectArray")
            || t.contains("jarray")
            || t.contains("jobject")
            || t.contains("jclass")
            || t.contains("jstring")
        {
            ArgClass::Obj
        } else {
            ArgClass::Ptr
        }
    } else if t == "bool" {
        ArgClass::Bool
    } else if t == "long" || t == "long long" || t == "unsigned long"
        || t == "unsigned long long" || t.contains("int64")
    {
        ArgClass::I64
    } else if t.contains("int") || t.contains("uid_t") || t.contains("gid_t") {
        ArgClass::I32
    } else {
        ArgClass::Other
    }
}

/// 22 参（SDK 35–37）的核心槽位类型表。
pub const CORE22: [ArgClass; 22] = [
    ArgClass::Ptr,  // 0  JNIEnv*
    ArgClass::I32,  // 1  uid_t
    ArgClass::I32,  // 2  gid_t
    ArgClass::Ptr,  // 3  const gid_t*
    ArgClass::I32,  // 4  int runtime_flags
    ArgClass::Obj,  // 5  jobjectArray rlimits
    ArgClass::I64,  // 6  jlong permitted_capabilities
    ArgClass::I64,  // 7  jlong effective_capabilities
    ArgClass::I64,  // 8  jlong bounding_capabilities
    ArgClass::I32,  // 9  int mount_external
    ArgClass::Str,  // 10 const char* se_info
    ArgClass::Str,  // 11 const char* nice_name
    ArgClass::Bool, // 12 bool is_system_server
    ArgClass::Bool, // 13 bool is_child_zygote
    ArgClass::Str,  // 14 const char* instruction_set
    ArgClass::Str,  // 15 const char* app_data_dir
    ArgClass::Bool, // 16 bool is_top_app
    ArgClass::Obj,  // 17 jobjectArray pkg_data_info_list
    ArgClass::Obj,  // 18 jobjectArray allowlisted_data_info_list
    ArgClass::Bool, // 19 bool mount_data_dirs
    ArgClass::Bool, // 20 bool mount_storage_dirs
    ArgClass::Bool, // 21 bool mount_sysprop_overrides
];

/// 20 参（SDK 31–34）的核心槽位类型表。
pub const CORE20: [ArgClass; 20] = [
    ArgClass::Ptr,  // 0  JNIEnv*
    ArgClass::I32,  // 1  uid_t
    ArgClass::I32,  // 2  gid_t
    ArgClass::Ptr,  // 3  const gid_t*
    ArgClass::I32,  // 4  int runtime_flags
    ArgClass::Obj,  // 5  jobjectArray rlimits
    ArgClass::I64,  // 6  jlong permitted_capabilities
    ArgClass::I64,  // 7  jlong effective_capabilities
    ArgClass::I32,  // 8  int mount_external
    ArgClass::Str,  // 9  const char* se_info
    ArgClass::Str,  // 10 const char* nice_name
    ArgClass::Bool, // 11 bool is_system_server
    ArgClass::Bool, // 12 bool is_child_zygote
    ArgClass::Str,  // 13 const char* instruction_set
    ArgClass::Str,  // 14 const char* app_data_dir
    ArgClass::Bool, // 15 bool is_top_app
    ArgClass::Obj,  // 16 jobjectArray pkg_data_info_list
    ArgClass::Obj,  // 17 jobjectArray allowlisted_data_info_list
    ArgClass::Bool, // 18 bool mount_data_dirs
    ArgClass::Bool, // 19 bool mount_storage_dirs
];

/// 核心参数前缀是否与预期布局一致。
///
/// `types` 是 demangle 出来的**全部**参数类型；只比对前 20 / 22 个。
/// 多出来的尾部参数不参与比较（这正是 Android 17 前向兼容要放行的形态）。
pub fn core_signature_matches(types: &[String], sdk: i32) -> bool {
    let (want, need): (&[ArgClass], usize) = if sdk >= 35 {
        (&CORE22, 22)
    } else {
        (&CORE20, 20)
    };
    if types.len() < need {
        return false;
    }
    types
        .iter()
        .take(need)
        .zip(want.iter())
        .all(|(got, expect)| classify_type(got) == *expect)
}

/// `SpecializeCommon` 参数表的校验结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgCheck {
    /// 参数个数与 SDK 完全匹配
    Pass,
    /// Android 17（或更高）尾部追加了参数，前 22 个核心参数类型一致
    PassForwardCompat,
    /// 参数少于 20 个
    TooFew,
    /// 参数个数与 SDK 不匹配
    Mismatch,
    /// 个数对了但核心参数顺序/类型错位
    CoreSignatureMismatch,
    /// SDK 不在 31–37 范围内
    UnsupportedSdk,
}

impl ArgCheck {
    pub fn is_pass(self) -> bool {
        matches!(self, Self::Pass | Self::PassForwardCompat)
    }

    /// 写进 `compat_check.log` 的结论列。
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::PassForwardCompat => "PASS (Android 17 forward-compat)",
            Self::TooFew => "FAIL (actual_argc < 20)",
            Self::Mismatch => "FAIL (argc mismatch)",
            Self::CoreSignatureMismatch => "FAIL (core signature mismatch)",
            Self::UnsupportedSdk => "FAIL (unsupported SDK)",
        }
    }
}

/// 按任务书 1.3 的规则判定 `SpecializeCommon` 的参数表。
///
/// | SDK | 期望 |
/// | --- | --- |
/// | 31–34 | 20 |
/// | 35–36 | 22 |
/// | 37 | 22，或 >22 且前 22 个核心参数类型一致 |
///
/// 任何情况下 `actual < 20` 都直接拦截。
pub fn check_argc(sdk: i32, actual: usize, core_ok: bool) -> ArgCheck {
    if actual < 20 {
        return ArgCheck::TooFew;
    }
    match sdk {
        31..=34 => {
            if actual == 20 {
                ArgCheck::Pass
            } else {
                ArgCheck::Mismatch
            }
        }
        35..=36 => {
            if actual == 22 {
                ArgCheck::Pass
            } else {
                ArgCheck::Mismatch
            }
        }
        37 => match actual.cmp(&22) {
            Ordering::Equal => ArgCheck::Pass,
            Ordering::Greater => {
                if core_ok {
                    ArgCheck::PassForwardCompat
                } else {
                    ArgCheck::CoreSignatureMismatch
                }
            }
            Ordering::Less => ArgCheck::Mismatch,
        },
        _ => ArgCheck::UnsupportedSdk,
    }
}

/// 实际参与注入的参数槽数：只解释已知前缀，尾部新增参数原样透传。
///
/// 返回 `None` 表示 SDK 不支持（调用方应放弃注入）。
pub fn inject_slots(sdk: i32, actual_argc: usize, is_32: bool) -> Option<usize> {
    let known = argc_for(sdk)?;
    let argc = actual_argc.min(known);
    if !is_32 {
        Some(argc)
    } else {
        let longs = if sdk >= 35 { 3 } else { 2 };
        Some(argc + longs)
    }
}

/// vega101 W5：副 Zygote 黑名单文件名（位于 vardir）。
pub const ZYGOTE_BLACKLIST_FILE: &str = "zygote_blacklist.list";

/// v0.6.5-139 任务A：文件缺失时的内置默认副 Zygote 黑名单。
/// 仅保留真正副 Zygote（zygote_ocomp）；USAP 预派生池（usap64/usap32）
/// 必须正常注入，不得出现在默认回退列表中。
pub const DEFAULT_ZYGOTE_BLACKLIST: &[&str] = &["zygote_ocomp"];

/// 返回内置默认副 Zygote 黑名单（每次独立 Vec，供文件缺失场景回退）。
pub fn default_zygote_blacklist() -> Vec<String> {
    DEFAULT_ZYGOTE_BLACKLIST.iter().map(|s| (*s).to_string()).collect()
}

/// 解析副 Zygote 黑名单：每行一个进程名，忽略空行、`#` 注释与行尾注释；
/// 仅接受 1–32 位安全进程名字符，保留首次出现顺序并去重。
pub fn parse_zygote_blacklist(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.len() > 32 {
            continue;
        }
        if !line.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-') {
            continue;
        }
        let name = line.to_ascii_lowercase();
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// 判断进程名（/proc/pid/comm 或 argv0）是否命中黑名单。
pub fn is_zygote_blacklisted(comm: &[u8], blacklist: &[String]) -> bool {
    let end = comm.iter().position(|b| *b == 0).unwrap_or(comm.len());
    let mut c = &comm[..end];
    while let [rest @ .., last] = c {
        if *last == b'\n' || *last == b'\r' { c = rest; } else { break; }
    }
    if c.is_empty() { return false; }
    let s = String::from_utf8_lossy(c).to_ascii_lowercase();
    // argv0 可能是绝对路径，取 basename 比对。
    let base = s.rsplit('/').next().unwrap_or(&s);
    blacklist.iter().any(|b| b == &s || b == base)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build6 回归：JNIInvokeInterface 只有 3 个 reserved，手算 `[5]` 会误调
    /// DetachCurrentThread（zygote 子进程主线程上直接 SIGABRT @ libc）。
    #[test]
    fn jni_invoke_interface_offsets_lock_strong_typed() {
        use core::mem::{offset_of, size_of};
        type T = jni_sys::JNIInvokeInterface_;
        let p = size_of::<usize>();
        // jni-sys 0.4 的字段分层：v1_1 有 reserved0..2/Destroy/Attach/Detach，
        // v1_2 才追加 GetEnv（union 变体自身 offset 为 0，字段相对起点不变）。
        assert_eq!(offset_of!(T, v1_1.DestroyJavaVM), 3 * p);
        assert_eq!(offset_of!(T, v1_1.AttachCurrentThread), 4 * p);
        assert_eq!(offset_of!(T, v1_1.DetachCurrentThread), 5 * p);
        assert_eq!(offset_of!(T, v1_2.GetEnv), 6 * p);
        assert_ne!(
            offset_of!(T, v1_1.AttachCurrentThread),
            offset_of!(T, v1_1.DetachCurrentThread)
        );
    }

    /// Build5 回归：`zlb_tp_specialize` 曾把 `slots[i] = &vals[i]` 传进来，
    /// 所有字段被当成"栈地址"读 —— env 直接 SIGSEGV、is_system_server 读栈地址
    /// 最低字节误判。这里锁死"扁平值数组"契约，含 as_slice 拷贝后的二次解析。
    #[test]
    fn specialize_args_flat_layout_roundtrip() {
        const ENV: usize = 0x1122_3344_5566_7788;
        const NICE: usize = 0x2233_4455_6677_88AA;
        const DATA: usize = 0x3344_5566_7788_99BB;
        let uid: u32 = 10_323;
        let gid: u32 = 10_323;

        let mut vals = [0u64; 22];
        vals[0] = ENV as u64;
        vals[1] = uid as u64;
        vals[2] = gid as u64;
        vals[11] = NICE as u64;
        vals[12] = 1;
        vals[15] = DATA as u64;

        let args = SpecializeArgs::from_with_sdk(vals.as_mut_ptr(), 35);
        assert_eq!(args.env() as usize, ENV, "env 必须是真实值而不是槽地址");
        assert_eq!(unsafe { *args.uid }, uid as jint);
        assert_eq!(unsafe { *args.gid }, gid as jint);
        assert!(args.is_system_server());
        assert_eq!(unsafe { *args.managed_nice_name } as usize, NICE);
        assert_eq!(unsafe { *args.managed_app_data_dir } as usize, DATA);
        assert_eq!(args.as_slice(), &vals[..22]);

        // 二次构造：模拟消息层 `lock.args.extend(args.as_slice())` 之后再解析，
        // 确认拷贝仍是扁平值、字段逐比特一致。
        let copy = args.as_slice().to_vec();
        let again = SpecializeArgs::from_with_sdk(copy.as_ptr() as *mut u64, 35);
        assert_eq!(again.env() as usize, ENV);
        assert_eq!(unsafe { *again.uid }, uid as jint);
        assert_eq!(unsafe { *again.gid }, gid as jint);
        assert!(again.is_system_server());
        assert_eq!(unsafe { *again.managed_nice_name } as usize, NICE);
        assert_eq!(unsafe { *again.managed_app_data_dir } as usize, DATA);
        assert_eq!(again.as_slice(), &copy[..]);
    }

    fn types(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// 22 参（SDK 35 / Android 15）的真实 demangle 类型序列。
    fn core22_types() -> Vec<String> {
        types(&[
            "_JNIEnv*",
            "unsigned int",
            "unsigned int",
            "unsigned int const*",
            "int",
            "_jobjectArray*",
            "long",
            "long",
            "long",
            "int",
            "char const*",
            "char const*",
            "bool",
            "bool",
            "char const*",
            "char const*",
            "bool",
            "_jobjectArray*",
            "_jobjectArray*",
            "bool",
            "bool",
            "bool",
        ])
    }

    /// 20 参（SDK 31–34）的真实 demangle 类型序列。
    fn core20_types() -> Vec<String> {
        types(&[
            "_JNIEnv*",
            "unsigned int",
            "unsigned int",
            "unsigned int const*",
            "int",
            "_jobjectArray*",
            "long",
            "long",
            "int",
            "char const*",
            "char const*",
            "bool",
            "bool",
            "char const*",
            "char const*",
            "bool",
            "_jobjectArray*",
            "_jobjectArray*",
            "bool",
            "bool",
        ])
    }

    // ---- 参数个数 / 槽数 ----

    #[test]
    fn argc_sdk_31_to_34_is_20() {
        for sdk in 31..=34 {
            assert_eq!(argc_for(sdk), Some(20), "SDK {sdk}");
        }
    }

    #[test]
    fn argc_sdk_35_to_37_is_22() {
        for sdk in 35..=37 {
            assert_eq!(argc_for(sdk), Some(22), "SDK {sdk}");
        }
    }

    #[test]
    fn argc_unknown_is_none() {
        for sdk in [0, 1, 29, 30, 38, 99] {
            assert_eq!(argc_for(sdk), None, "SDK {sdk}");
        }
    }

    #[test]
    fn slots_64bit_equals_argc() {
        assert_eq!(slots_for(31, false), Some(20));
        assert_eq!(slots_for(34, false), Some(20));
        assert_eq!(slots_for(35, false), Some(22));
        assert_eq!(slots_for(37, false), Some(22));
    }

    #[test]
    fn slots_32bit_adds_one_per_jlong() {
        // 20 参 + 2 个 jlong 各占两槽 => 22 槽
        assert_eq!(slots_for(31, true), Some(22));
        assert_eq!(slots_for(34, true), Some(22));
        // 22 参 + 3 个 jlong => 25 槽
        assert_eq!(slots_for(35, true), Some(25));
        assert_eq!(slots_for(37, true), Some(25));
    }

    #[test]
    fn slot_tables_are_strictly_increasing() {
        for table in [&SLOT64_20[..], &SLOT64_22[..], &SLOT32_20[..], &SLOT32_22[..]] {
            assert!(table.windows(2).all(|w| w[1] > w[0]), "槽位表必须严格递增");
        }
    }

    // ---- 签名校验 ----

    #[test]
    fn core22_matches_real_signature() {
        assert!(core_signature_matches(&core22_types(), 35));
        assert!(core_signature_matches(&core22_types(), 36));
        assert!(core_signature_matches(&core22_types(), 37));
    }

    #[test]
    fn core20_matches_real_signature() {
        for sdk in 31..=34 {
            assert!(core_signature_matches(&core20_types(), sdk), "SDK {sdk}");
        }
    }

    #[test]
    fn core_rejects_20_against_sdk35() {
        // Android 15 的 22 参布局拿去比对 20 参表 → 第 9 位就错位了
        assert!(!core_signature_matches(&core20_types(), 35));
    }

    #[test]
    fn core_rejects_swapped_uid_gid() {
        let mut t = core22_types();
        t.swap(1, 2); // 两个都是 I32，交换看不出来
        assert!(core_signature_matches(&t, 35));

        let mut t = core22_types();
        t[1] = "char const*".into(); // uid 变成字符串 → 必须拦
        assert!(!core_signature_matches(&t, 35));
    }

    #[test]
    fn core_accepts_23rd_trailing_param() {
        let mut t = core22_types();
        t.push("bool".into()); // Android 17 尾巴上多一个参数
        assert!(core_signature_matches(&t, 37));
    }

    #[test]
    fn core_rejects_23rd_with_broken_prefix() {
        let mut t = core22_types();
        t[8] = "int".into(); // bounding_capabilities 从 jlong 退回 int
        t.push("bool".into());
        assert!(!core_signature_matches(&t, 37));
    }

    #[test]
    fn core_rejects_truncated_signature() {
        let t = core22_types()[..21].to_vec();
        assert!(!core_signature_matches(&t, 35));
        assert!(!core_signature_matches(&t, 37));
    }

    #[test]
    fn classify_type_variants() {
        assert_eq!(classify_type("_JNIEnv*"), ArgClass::Ptr);
        assert_eq!(classify_type("unsigned int const*"), ArgClass::Ptr);
        assert_eq!(classify_type("char const*"), ArgClass::Str);
        assert_eq!(classify_type("_jobjectArray*"), ArgClass::Obj);
        assert_eq!(classify_type("long"), ArgClass::I64);
        assert_eq!(classify_type("long long"), ArgClass::I64);
        assert_eq!(classify_type("int"), ArgClass::I32);
        assert_eq!(classify_type("unsigned int"), ArgClass::I32);
        assert_eq!(classify_type("bool"), ArgClass::Bool);
        assert_eq!(classify_type(""), ArgClass::Other);
    }

    // ---- argc 判定 ----

    #[test]
    fn check_argc_20_for_sdk31_to_34() {
        for sdk in 31..=34 {
            assert_eq!(check_argc(sdk, 20, false), ArgCheck::Pass, "SDK {sdk}");
            assert_eq!(check_argc(sdk, 22, true), ArgCheck::Mismatch, "SDK {sdk}");
            assert_eq!(check_argc(sdk, 19, false), ArgCheck::TooFew, "SDK {sdk}");
        }
    }

    #[test]
    fn check_argc_22_for_sdk35_and_36() {
        for sdk in 35..=36 {
            assert_eq!(check_argc(sdk, 22, true), ArgCheck::Pass, "SDK {sdk}");
            assert_eq!(check_argc(sdk, 20, true), ArgCheck::Mismatch, "SDK {sdk}");
            assert_eq!(check_argc(sdk, 23, true), ArgCheck::Mismatch, "SDK {sdk}");
        }
    }

    #[test]
    fn check_argc_sdk37_forward_compat() {
        assert_eq!(check_argc(37, 22, true), ArgCheck::Pass);
        assert_eq!(check_argc(37, 23, true), ArgCheck::PassForwardCompat);
        assert_eq!(check_argc(37, 24, true), ArgCheck::PassForwardCompat);
        // 核心错位 → 拦
        assert_eq!(check_argc(37, 23, false), ArgCheck::CoreSignatureMismatch);
        // 少于 22 但不是 <20（比如 21）→ 个数不符
        assert_eq!(check_argc(37, 21, true), ArgCheck::Mismatch);
    }

    #[test]
    fn check_argc_rejects_unsupported_sdk() {
        assert_eq!(check_argc(30, 20, true), ArgCheck::UnsupportedSdk);
        assert_eq!(check_argc(38, 22, true), ArgCheck::UnsupportedSdk);
        assert_eq!(check_argc(0, 22, true), ArgCheck::UnsupportedSdk);
    }

    #[test]
    fn check_argc_too_few_always_wins() {
        assert_eq!(check_argc(37, 19, true), ArgCheck::TooFew);
        assert_eq!(check_argc(35, 0, false), ArgCheck::TooFew);
    }

    #[test]
    fn labels_are_stable() {
        assert_eq!(ArgCheck::Pass.label(), "PASS");
        assert_eq!(
            ArgCheck::PassForwardCompat.label(),
            "PASS (Android 17 forward-compat)"
        );
        assert!(!ArgCheck::Mismatch.is_pass());
        assert!(ArgCheck::PassForwardCompat.is_pass());
    }

    // ---- 注入槽数（尾部透传） ----

    #[test]
    fn inject_slots_truncates_tail() {
        assert_eq!(inject_slots(37, 23, false), Some(22));
        assert_eq!(inject_slots(37, 22, false), Some(22));
        assert_eq!(inject_slots(35, 22, false), Some(22));
        assert_eq!(inject_slots(33, 20, false), Some(20));
    }

    #[test]
    fn inject_slots_32bit_counts_jlong_twice() {
        assert_eq!(inject_slots(31, 20, true), Some(22));
        assert_eq!(inject_slots(35, 22, true), Some(25));
        assert_eq!(inject_slots(37, 23, true), Some(25));
    }

    #[test]
    fn inject_slots_unknown_sdk_is_none() {
        assert_eq!(inject_slots(30, 20, false), None);
        assert_eq!(inject_slots(38, 22, false), None);
    }
}

#[cfg(test)]
mod build11_slot_tests {
    use super::*;

    /// Build 11：`managed_se_info` / `managed_instruction_set` 的槽位必须与
    /// `zlb_tp_specialize` 填的 `vals[10] / vals[14]`（32 位对应 tbl 下标）一致。
    #[test]
    fn se_info_and_instruction_set_offsets_are_stable() {
        // 64 位扁平槽：槽号 == 字段下标。
        let mut vals = [0u64; 22];
        vals[0] = 1;
        vals[10] = 0xAAAA_0000_0010;
        vals[11] = 0xBBBB_0000_0011;
        vals[14] = 0xEEEE_0000_0014;
        let args = SpecializeArgs::from_with_sdk(vals.as_mut_ptr(), 35);
        let base = vals.as_ptr() as usize;
        assert_eq!(args.managed_se_info as usize, base + 10 * 8);
        assert_eq!(args.managed_nice_name as usize, base + 11 * 8);
        assert_eq!(args.managed_instruction_set as usize, base + 14 * 8);

        // 32 位槽表：SDK>=35 用 SLOT32_22，老布局用 SLOT32_20。
        // se_info：field10 → [13]（SDK35）/ field9 → [11]（老）。
        assert_eq!(SLOT32_22[10], 13);
        assert_eq!(SLOT32_20[9], 11);
        // instruction_set：field14 → [17]（SDK35）/ field13 → [15]（老）。
        assert_eq!(SLOT32_22[14], 17);
        assert_eq!(SLOT32_20[13], 15);
    }
}


#[cfg(test)]
mod nested_zygote_tests {
    use super::*;

    #[test]
    fn nested_zygote_comm_matches_app_and_webview_zygote_only() {
        for comm in [b"app_zygote".as_slice(), b"app_zygote32", b"app_zygote64",
                     b"webview_zygote", b"webview_zygote32", b"webview_zygote64"] {
            assert!(is_nested_zygote_comm(comm), "必须识别嵌套 Zygote: {comm:?}");
        }
        assert!(is_nested_zygote_comm(b"app_zygote\0"));
        assert!(is_nested_zygote_comm(b"webview_zygote64\0"));
        // /proc/<pid>/comm 可能带尾换行；15 字节 TASK_COMM_LEN 会截成 *_zygote。
        assert!(is_nested_zygote_comm(b"app_zygote\n"));
        assert!(is_nested_zygote_comm(b"detector_zygote"));
        assert!(is_nested_zygote_comm(b"detector_zygote\n"));
        assert!(is_nested_zygote_comm(b"ivecheck_zygote"));
        for comm in [b"zygote".as_slice(), b"zygote64", b"zygote\0", b"zygote64\0",
                     b"main", b"system_server", b"app_zygote_extra", b"_zygote"] {
            assert!(!is_nested_zygote_comm(comm), "主 Zygote / 其他进程不能误判: {comm:?}");
        }
        assert!(is_isolated_app(90_000));
        assert!(is_isolated_app(1_099_001));
        assert!(!is_isolated_app(89_999));
        assert!(!is_isolated_app(1_000));
    }

    #[test]
    fn child_zygote_flag_has_null_safe_accessor() {
        let mut vals = [0u64; 22];
        vals[13] = 1;
        let child = SpecializeArgs::from_with_sdk(vals.as_mut_ptr(), 35);
        assert!(child.is_child_zygote());
        let server = SpecializeArgs::from_with_sdk(vals.as_mut_ptr(), 35);
        assert!(!server.is_system_server());
        vals[13] = 0;
        let normal = SpecializeArgs::from_with_sdk(vals.as_mut_ptr(), 35);
        assert!(!normal.is_child_zygote());
        assert!(!SpecializeArgs::default().is_child_zygote());
    }
}


#[cfg(test)]
mod zygote_blacklist_tests {
    use super::*;

    #[test]
    fn parse_blacklist_filters_comments_invalid_and_dedups() {
        let t = "# vendor\nzygote_ocomp\n usap64 \nusap64\nbad name\n\nfoo/bar\nZygote_Ocomp # tail\n";
        assert_eq!(parse_zygote_blacklist(t), vec!["zygote_ocomp", "usap64"]);
        assert!(parse_zygote_blacklist("").is_empty());
        assert!(parse_zygote_blacklist(&"a".repeat(33)).is_empty());
    }

    #[test]
    fn blacklist_matches_comm_with_nul_newline_and_argv0_path() {
        let bl = vec!["zygote_ocomp".to_string(), "usap64".to_string()];
        assert!(is_zygote_blacklisted(b"zygote_ocomp\0", &bl));
        assert!(is_zygote_blacklisted(b"usap64\n", &bl));
        assert!(is_zygote_blacklisted(b"/system/bin/zygote_ocomp", &bl));
        assert!(!is_zygote_blacklisted(b"zygote64", &bl));
        assert!(!is_zygote_blacklisted(b"", &bl));
        assert!(!is_zygote_blacklisted(b"zygote_ocomp", &[]));
    }

    #[test]
    fn default_blacklist_excludes_usap_and_keeps_zygote_ocomp() {
        let bl = default_zygote_blacklist();
        assert!(bl.iter().any(|x| x == "zygote_ocomp"));
        assert!(!bl.iter().any(|x| x == "usap64" || x == "usap32"));
        assert!(is_zygote_blacklisted(b"zygote_ocomp\0", &bl));
        assert!(!is_zygote_blacklisted(b"usap64\0", &bl));
        assert!(!is_zygote_blacklisted(b"/system/bin/usap32", &bl));
    }
}
