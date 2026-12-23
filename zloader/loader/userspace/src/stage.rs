//! v0.5.7：`zloader --stage` —— 开机暂存的唯一实现。
//!
//! 以前这套逻辑散在 `post-fs-data.sh` 里：9 条 `cp`、5 轮 `find`、2 次
//! `chcon -R`（每个文件一个 fork），还有 `sort | uniq` 管道。开机窗口只有
//! 十几秒，这些 fork 全是纯开销。
//!
//! 这里把它收成一个**单进程、可单测**的子命令：目录骨架、主框架与第三方
//! 模块暂存、白名单播种、作用域镜像、uid 列表、匿名标记一次做完；SELinux
//! 打标改走 `lsetxattr` 直接写扩展属性，不再 fork `/system/bin/chcon`。
//!
//! 约定（与 `docs/BUILTIN_CONTRACT.md` v2 一致）：
//! - 成功时向 stdout 打一行 `STAGE_OK v1 lspdir=... primary=... zn=... ...`，
//!   shell 只解析这一行，不再自己判断暂存是否完整；
//! - 失败时向 stderr 打 `STAGE_FAIL|<原因>` 并以非 0 退出，shell 回退旧路径；
//! - 宿主/内置场景可用 `--lspdir` 指定自己的 tmpfs 根，不碰 `/dev`。

use std::collections::{BTreeSet, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};

/// 与 `umount::UMOUNT_WORKER_FLAG` 同级的进程内入口标记。
const STAGE_FLAG: &str = "--stage";
/// 本模块自身的模块 id；既不参与播种，也不镜像目录。
const SELF_ID: &str = "zloader_core";
/// 载荷 ABI 表：v0.6.0 之前这里写死 arm64/armeabi-v7a 两套名字，x86_64 机器
/// 上候选表全落空、第三方模块也永远暂存不到。现在把"名字"和"选哪套名字"分开：
/// 运行时只看 `host_abi()`，单测可以在宿主上把四条分支都跑一遍。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
// 跨 ABI 枚举完整覆盖四种载荷；单架构构建仅构造当前 host 对应的变体。
#[allow(dead_code)]
pub(crate) enum PayloadAbi {
    Arm64,
    Arm32,
    X86_64,
    X86,
}

/// 主框架候选（顺序即优先级），与旧 shell 的 9 条 `-f` 探测一一对应。
const FW_ARM64: &[&str] = &[
    "vector_zd/zygisk/arm64-v8a.so",
    "zygisk_vector/zygisk/arm64-v8a.so",
    "zygisk_vector/extras/lsposed/liblspd.so",
    "zygisk_lsposed/zygisk/arm64-v8a.so",
    "zygisk_lsposed/extras/lsposed/liblspd.so",
    "lsposed/zygisk/arm64-v8a.so",
    "lsposed/extras/lsposed/liblspd.so",
    "jingmatrix_lsposed/zygisk/arm64-v8a.so",
    "jingmatrix_lsposed/extras/lsposed/liblspd.so",
];
/// x86_64 与 arm64 是同一组模块目录，只有 `zygisk/*.so` 的 ABI 名不同；
/// `extras/lsposed/liblspd.so` 不带 ABI 名，原样保留。
const FW_X86_64: &[&str] = &[
    "vector_zd/zygisk/x86_64.so",
    "zygisk_vector/zygisk/x86_64.so",
    "zygisk_vector/extras/lsposed/liblspd.so",
    "zygisk_lsposed/zygisk/x86_64.so",
    "zygisk_lsposed/extras/lsposed/liblspd.so",
    "lsposed/zygisk/x86_64.so",
    "lsposed/extras/lsposed/liblspd.so",
    "jingmatrix_lsposed/zygisk/x86_64.so",
    "jingmatrix_lsposed/extras/lsposed/liblspd.so",
];
/// 32 位主载荷候选：只有 `zygisk/armeabi-v7a.so` 这一种形态。
const FW_ARM32: &[&str] = &[
    "vector_zd/zygisk/armeabi-v7a.so",
    "zygisk_vector/zygisk/armeabi-v7a.so",
    "zygisk_lsposed/zygisk/armeabi-v7a.so",
    "lsposed/zygisk/armeabi-v7a.so",
    "jingmatrix_lsposed/zygisk/armeabi-v7a.so",
];
/// x86_64 设备上的 32 位兼容层用 `x86.so`。
const FW_X86: &[&str] = &[
    "vector_zd/zygisk/x86.so",
    "zygisk_vector/zygisk/x86.so",
    "zygisk_lsposed/zygisk/x86.so",
    "lsposed/zygisk/x86.so",
    "jingmatrix_lsposed/zygisk/x86.so",
];

impl PayloadAbi {
    pub(crate) fn primary_so(self) -> &'static str {
        match self {
            PayloadAbi::Arm64 => "arm64-v8a.so",
            PayloadAbi::X86_64 => "x86_64.so",
            PayloadAbi::Arm32 => "armeabi-v7a.so",
            PayloadAbi::X86 => "x86.so",
        }
    }

    /// 第二位宽（32 位兼容）载荷名。arm64 设备上就是 armeabi-v7a.so。
    pub(crate) fn secondary_so(self) -> &'static str {
        match self {
            PayloadAbi::Arm64 => "armeabi-v7a.so",
            PayloadAbi::Arm32 => "armeabi-v7a.so",
            PayloadAbi::X86_64 => "x86.so",
            PayloadAbi::X86 => "x86.so",
        }
    }
}

pub(crate) fn framework_candidates(abi: PayloadAbi) -> &'static [&'static str] {
    match abi {
        PayloadAbi::Arm64 => FW_ARM64,
        PayloadAbi::X86_64 => FW_X86_64,
        PayloadAbi::Arm32 => FW_ARM32,
        PayloadAbi::X86 => FW_X86,
    }
}

pub(crate) fn framework32_candidates(abi: PayloadAbi) -> &'static [&'static str] {
    match abi {
        PayloadAbi::Arm64 => FW_ARM32,
        PayloadAbi::Arm32 => FW_ARM32,
        PayloadAbi::X86_64 => FW_X86,
        PayloadAbi::X86 => FW_X86,
    }
}

/// 64 位进程的主 ABI。stage 跑在 64 位 loader 里，编译期确定，不需要探测。
pub(crate) fn host_abi() -> PayloadAbi {
    #[cfg(target_arch = "aarch64")]
    { PayloadAbi::Arm64 }
    #[cfg(target_arch = "x86_64")]
    { PayloadAbi::X86_64 }
    #[cfg(target_arch = "arm")]
    { PayloadAbi::Arm32 }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "arm")))]
    { PayloadAbi::Arm64 }
}

/// 32 位兼容 loader 用的 ABI。
/// 已知注入器/主框架：不当第三方模块暂存，也不写进播种白名单。
const RESERVED_IDS: &[&str] = &[
    "vector_zd", "zloader_core", "zygisk_vector", "zygisk_lsposed",
    "lsposed", "jingmatrix_lsposed", "rezygisk", "zygisksu",
];
/// 播种时额外跳过探针模块（它会自己声明 zygisk 载荷，但不该进白名单）。
const SEED_SKIP_IDS: &[&str] = &[
    "vector_zd", "zloader_core", "zygisk_vector", "zygisk_lsposed",
    "lsposed", "jingmatrix_lsposed", "rezygisk", "zygisksu", "zloader_probe",
];
/// 模块目录镜像的单文件 / 总量上限。
const MIRROR_FILE_MAX: u64 = 16 * 1024 * 1024;
const MIRROR_TOTAL_MAX: u64 = 64 * 1024 * 1024;
/// 镜像排除：目录名、文件名、扩展名。
const MIRROR_SKIP_DIRS: &[&str] = &["webroot"];
const MIRROR_SKIP_FILES: &[&str] = &[
    "sepolicy.rule", "disable", "remove", "update", "skip_mount",
];
const MIRROR_SKIP_EXTS: &[&str] = &[
    "apk", "sh", "json", "conf", "toml", "txt", "db", "jks",
    "keystore", "key", "pem", "pass", "bak", "sha256",
];

pub struct StageOptions {
    pub vardir: PathBuf,
    pub lspdir: PathBuf,
    pub modroot: PathBuf,
    /// 内置/宿主场景下显式指定 loader 载荷；缺省按模块目录找。
    pub loader: Option<PathBuf>,
    pub loader32: Option<PathBuf>,
    /// 只刷新作用域镜像 + uid 列表 + 匿名标记，不重做目录与载荷。
    pub mirror_only: bool,
    /// 测试用：强制走 32 位分支（宿主没有 `/system/lib/libandroid_runtime.so`）。
    pub force_32bit: bool,
    /// `/data/system/packages.list` 的替身，供宿主单测注入。
    pub packages: PathBuf,
}

impl Default for StageOptions {
    fn default() -> Self {
        Self {
            vardir: PathBuf::from("/data/adb/zloader-vector"),
            lspdir: PathBuf::new(),
            modroot: PathBuf::from("/data/adb/modules"),
            loader: None,
            loader32: None,
            mirror_only: false,
            force_32bit: false,
            packages: PathBuf::from("/data/system/packages.list"),
        }
    }
}

pub struct StageReport {
    pub primary: String,
    pub zn: usize,
    pub scopes: usize,
    pub uids: usize,
    pub elapsed_us: u128,
}

impl StageReport {
    /// shell 唯一需要解析的一行，格式与工单契约逐字一致。
    pub fn line(&self) -> String {
        format!(
            "STAGE_OK|primary={}|zn={}|scopes={}|uids={}|elapsed_us={}",
            self.primary, self.zn, self.scopes, self.uids, self.elapsed_us
        )
    }
}

/// `main()` 最前面的分发口。命中 `--stage` 时返回退出码。
pub fn maybe_run_stage() -> Option<i32> {
    if std::env::args().nth(1).as_deref() != Some(STAGE_FLAG) {
        return None;
    }
    let opts = match parse_args(std::env::args().skip(2)) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("STAGE_FAIL|{e}");
            return Some(2);
        }
    };
    match run_stage(&opts) {
        Ok(report) => {
            println!("{}", report.line());
            Some(0)
        }
        Err(e) => {
            eprintln!("STAGE_FAIL|{e:#}");
            Some(1)
        }
    }
}

fn parse_args<I: Iterator<Item = String>>(mut it: I) -> Result<StageOptions> {
    let mut opts = StageOptions::default();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--vardir" => opts.vardir = PathBuf::from(it.next().ok_or_else(|| anyhow!("--vardir 缺值"))?),
            "--lspdir" => opts.lspdir = PathBuf::from(it.next().ok_or_else(|| anyhow!("--lspdir 缺值"))?),
            "--modroot" => opts.modroot = PathBuf::from(it.next().ok_or_else(|| anyhow!("--modroot 缺值"))?),
            // v0.6.0-R2（Bug 4）：兼容历史调用方传的 `--moddir`。语义等同 `--modroot`，
            // 只做接受与校验，避免开机 `STAGE_FAIL|未知参数 --moddir`。
            "--moddir" => opts.modroot = PathBuf::from(it.next().ok_or_else(|| anyhow!("--moddir 缺值"))?),
            "--loader" => opts.loader = Some(PathBuf::from(it.next().ok_or_else(|| anyhow!("--loader 缺值"))?)),
            "--loader32" => opts.loader32 = Some(PathBuf::from(it.next().ok_or_else(|| anyhow!("--loader32 缺值"))?)),
            "--packages" => opts.packages = PathBuf::from(it.next().ok_or_else(|| anyhow!("--packages 缺值"))?),
            "--mirror-only" => opts.mirror_only = true,
            "--force-32bit" => opts.force_32bit = true,
            other => bail!("未知参数 {other}"),
        }
    }
    Ok(opts)
}

pub fn run_stage(o: &StageOptions) -> Result<StageReport> {
    let started = Instant::now();
    let mut lspdir = o.lspdir.clone();
    if lspdir.as_os_str().is_empty() {
        lspdir = pick_lspdir()?;
    }

    let mut report = StageReport {
        primary: "none".to_string(),
        zn: 0,
        scopes: 0,
        uids: 0,
        elapsed_us: 0,
    };

    if !o.mirror_only {
        // 等价旧 shell 的 `rm -rf` + `mkdir -p`：tmpfs 每次开机都是空的，
        // 重来一遍可以保证不残留上次的结构。
        reset_dir(&lspdir)?;
        for sub in ["zn_modules", "scopes", "modules", "modules32"] {
            ensure_dir(&lspdir.join(sub))?;
        }
        report.primary = stage_framework(o, &lspdir)?;
        stage_loader(o, &lspdir)?;
        stage_framework32(o, &lspdir)?;
        stage_third_party(o, &lspdir)?;
        seed_enabled_modules(o)?;
        sync_enabled_list(o, &lspdir)?;
        report.zn = stage_zn(o, &lspdir)?;
        mirror_module_dirs(o, &lspdir)?;
    }

    report.scopes = sync_scopes(o, &lspdir)?;
    init_allow_list(o)?;
    report.uids = publish_uids(o, &lspdir)?;
    sync_anon_flag(o, &lspdir)?;
    chcon_tree(&lspdir);

    report.elapsed_us = started.elapsed().as_micros();
    Ok(report)
}

/// `/dev` 优先，其次 `/debug_ramdisk`；两个都不可写就报错让 shell 回退。
fn pick_lspdir() -> Result<PathBuf> {
    let mut last = None;
    for base in ["/dev", "/debug_ramdisk"] {
        let dir = Path::new(base).join("zloader-lsposed");
        match ensure_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) => last = Some(e),
        }
    }
    Err(anyhow!(
        "找不到可写的载荷目录: {}",
        last.map(|e| e.to_string()).unwrap_or_else(|| "unknown".into())
    ))
}

fn reset_dir(dir: &Path) -> io::Result<()> {
    if dir.exists() {
        fs::remove_dir_all(dir)?;
    }
    fs::create_dir_all(dir)
}

fn ensure_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    fs::write(&tmp, bytes)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn copy_file(src: &Path, dst: &Path, mode: u32) -> io::Result<u64> {
    let n = fs::copy(src, dst)?;
    fs::set_permissions(dst, fs::Permissions::from_mode(mode))?;
    Ok(n)
}

/// 模块 id 合法性：与旧 shell 的 `[A-Za-z0-9._-]` + 拒绝 `..` 完全一致。
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// v0.5.8：`.so` 候选只接受「真实路径仍在本模块目录内」的文件。
/// `is_file()` 会跟随符号链接，模块里一条指向 `/data/local/tmp/evil.so`
/// 的链接就能把模块外的内容带进 tmpfs；这里用 canonicalize 兜住。
fn safe_source(src: &Path, module_dir: &Path) -> bool {
    if !src.is_file() {
        return false;
    }
    let (Ok(root), Ok(real)) = (fs::canonicalize(module_dir), fs::canonicalize(src)) else {
        return false;
    };
    real.starts_with(&root)
}

fn module_disabled(dir: &Path) -> bool {
    dir.join("disable").exists() || dir.join("remove").exists()
}

fn sorted_subdirs(root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(root) else { return out };
    for ent in rd.filter_map(|e| e.ok()) {
        let path = ent.path();
        if !path.is_dir() {
            continue;
        }
        let Some(id) = path.file_name().and_then(|s| s.to_str()) else { continue };
        out.push((id.to_string(), path));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn stage_framework(o: &StageOptions, lspdir: &Path) -> Result<String> {
    for rel in framework_candidates(host_abi()) {
        let mut parts = rel.splitn(2, '/');
        let (Some(id), Some(tail)) = (parts.next(), parts.next()) else { continue };
        let dir = o.modroot.join(id);
        if module_disabled(&dir) {
            continue;
        }
        let src = dir.join(tail);
        if !safe_source(&src, &dir) {
            continue;
        }
        copy_file(&src, &lspdir.join("liblsposed.so"), 0o644)
            .with_context(|| format!("部署主框架载荷 {}", src.display()))?;
        write_atomic(
            &lspdir.join("primary_framework.id"),
            format!("{id}\n").as_bytes(),
            0o644,
        )?;
        return Ok(id.to_string());
    }
    // 无主框架 = 独立模式：清掉可能残留的两个文件。
    let _ = fs::remove_file(lspdir.join("liblsposed.so"));
    let _ = fs::remove_file(lspdir.join("primary_framework.id"));
    Ok("none".to_string())
}

fn default_loader_paths(o: &StageOptions) -> [PathBuf; 2] {
    [
        o.modroot.join(SELF_ID).join("lib/liblsposed_loader.so"),
        o.modroot.join(SELF_ID).join("lib64/liblsposed_loader.so"),
    ]
}

fn stage_loader(o: &StageOptions, lspdir: &Path) -> Result<()> {
    let candidates: Vec<PathBuf> = match &o.loader {
        Some(p) => vec![p.clone()],
        None => default_loader_paths(o).to_vec(),
    };
    for src in candidates {
        if src.is_file() {
            copy_file(&src, &lspdir.join("liblsposed_loader.so"), 0o644)
                .with_context(|| format!("部署 64 位 loader {}", src.display()))?;
            return Ok(());
        }
    }
    // 内置 host 自带 loader 时不强求模块目录里也有一份。
    Ok(())
}

fn has_32bit_runtime(o: &StageOptions) -> bool {
    o.force_32bit || Path::new("/system/lib/libandroid_runtime.so").exists()
}

fn stage_framework32(o: &StageOptions, lspdir: &Path) -> Result<()> {
    if !has_32bit_runtime(o) {
        return Ok(());
    }
    let loader32 = o
        .loader32
        .clone()
        .unwrap_or_else(|| o.modroot.join(SELF_ID).join("lib/liblsposed_loader32.so"));
    if loader32.is_file() {
        copy_file(&loader32, &lspdir.join("liblsposed_loader32.so"), 0o644)?;
    }
    for rel in framework32_candidates(host_abi()) {
        let mut parts = rel.splitn(2, '/');
        let (Some(id), Some(tail)) = (parts.next(), parts.next()) else { continue };
        let dir = o.modroot.join(id);
        if module_disabled(&dir) {
            continue;
        }
        let src = dir.join(tail);
        if safe_source(&src, &dir) {
            copy_file(&src, &lspdir.join("liblsposed32.so"), 0o644)?;
            return Ok(());
        }
    }
    let _ = fs::remove_file(lspdir.join("liblsposed32.so"));
    Ok(())
}

fn stage_third_party(o: &StageOptions, lspdir: &Path) -> Result<()> {
    let with32 = has_32bit_runtime(o);
    for (id, dir) in sorted_subdirs(&o.modroot) {
        if !valid_id(&id) || RESERVED_IDS.contains(&id.as_str()) {
            continue;
        }
        if module_disabled(&dir) {
            continue;
        }
        let so64 = dir.join(format!("zygisk/{}", host_abi().primary_so()));
        if safe_source(&so64, &dir) {
            copy_file(&so64, &lspdir.join("modules").join(format!("{id}.so")), 0o644)
                .with_context(|| format!("暂存 64 位 Zygisk 模块 {id}"))?;
        }
        if with32 {
            let so32 = dir.join(format!("zygisk/{}", host_abi().secondary_so()));
            if safe_source(&so32, &dir) {
                copy_file(&so32, &lspdir.join("modules32").join(format!("{id}.so")), 0o644)
                    .with_context(|| format!("暂存 32 位 Zygisk 模块 {id}"))?;
            }
        }
    }
    Ok(())
}

/// 首次安装播种：`enabled_modules.list` 不存在时按磁盘上的模块生成一份。
/// 已存在（含空文件）绝不覆盖 —— 用户删空白名单是明确意图。
fn seed_enabled_modules(o: &StageOptions) -> Result<()> {
    let list = o.vardir.join("enabled_modules.list");
    if list.exists() {
        return Ok(());
    }
    let mut ids: BTreeSet<String> = BTreeSet::new();
    for (id, dir) in sorted_subdirs(&o.modroot) {
        if !valid_id(&id) || SEED_SKIP_IDS.contains(&id.as_str()) {
            continue;
        }
        if module_disabled(&dir) {
            continue;
        }
        if dir.join(format!("zygisk/{}", host_abi().primary_so())).is_file()
            || dir.join(format!("zygisk/{}", host_abi().secondary_so())).is_file()
        {
            ids.insert(id);
        }
    }
    if ids.is_empty() {
        return Ok(());
    }
    let mut text = String::new();
    for id in &ids {
        text.push_str(id);
        text.push('\n');
    }
    fs::create_dir_all(&o.vardir).ok();
    write_atomic(&list, text.as_bytes(), 0o644)?;
    Ok(())
}

fn debug_ramdisk_mirror(lspdir: &Path) -> Option<PathBuf> {
    let mirror = PathBuf::from("/debug_ramdisk/zloader-lsposed");
    if mirror == lspdir || !mirror.is_dir() {
        return None;
    }
    Some(mirror)
}

fn sync_enabled_list(o: &StageOptions, lspdir: &Path) -> Result<()> {
    let src = o.vardir.join("enabled_modules.list");
    if !src.is_file() {
        return Ok(());
    }
    let bytes = fs::read(&src)?;
    write_atomic(&lspdir.join("enabled_modules.list"), &bytes, 0o644)?;
    if let Some(m) = debug_ramdisk_mirror(lspdir) {
        let _ = write_atomic(&m.join("enabled_modules.list"), &bytes, 0o644);
    }
    Ok(())
}

/// ZN 原生模块暂存：直接复用 monitor 运行期那份 `zn_manifest` 实现，
/// 布局与 `zn_modules.list` 文本 100% 一致，避免两套暂存各写各的。
fn stage_zn(o: &StageOptions, lspdir: &Path) -> Result<usize> {
    let scan = common::zn_manifest::scan_modules(&o.modroot);
    let staged = common::zn_manifest::stage_entries(&scan.entries, &lspdir.join("zn_modules"))
        .context("ZN 暂存失败")?;
    let text = common::zn_manifest::runtime_text_runtime(&staged);
    write_atomic(&lspdir.join("zn_modules.list"), text.as_bytes(), 0o644)?;
    if let Some(m) = debug_ramdisk_mirror(lspdir) {
        let _ = write_atomic(&m.join("zn_modules.list"), text.as_bytes(), 0o644);
    }
    Ok(staged.len())
}

fn read_enabled_set(o: &StageOptions) -> HashSet<String> {
    let mut set = HashSet::new();
    let Ok(text) = fs::read_to_string(o.vardir.join("enabled_modules.list")) else {
        return set;
    };
    for line in text.lines() {
        let id = line.trim();
        if valid_id(id) {
            set.insert(id.to_string());
        }
    }
    set
}

/// 模块目录镜像：只镜像白名单模块，深度 ≤4，排除 webroot/脚本/配置/密钥，
/// 单文件 ≤16 MB、总量 ≤64 MB。目标侧 `getModuleDir()` 只读这里。
fn mirror_module_dirs(o: &StageOptions, lspdir: &Path) -> Result<()> {
    let enabled = read_enabled_set(o);
    let dst_root = lspdir.join("modules");
    let mut total: u64 = 0;
    for id in &enabled {
        if id == SELF_ID || RESERVED_IDS.contains(&id.as_str()) {
            continue;
        }
        let src = o.modroot.join(id);
        if !src.is_dir() || module_disabled(&src) {
            continue;
        }
        let dst = dst_root.join(id);
        mirror_walk(&src, &dst, 0, &mut total);
    }
    Ok(())
}

fn mirror_walk(src: &Path, dst: &Path, depth: usize, total: &mut u64) {
    if depth > 4 || *total >= MIRROR_TOTAL_MAX {
        return;
    }
    let Ok(rd) = fs::read_dir(src) else { return };
    for ent in rd.filter_map(|e| e.ok()) {
        let path = ent.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else { continue };
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if MIRROR_SKIP_DIRS.contains(&name) {
                continue;
            }
            // 目录统一 0755：tmpfs 上要给 untrusted_app / system_server 留 x 位。
            if ensure_dir(dst).is_err() {
                continue;
            }
            mirror_walk(&path, &dst.join(name), depth + 1, total);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if MIRROR_SKIP_FILES.contains(&name) {
            continue;
        }
        if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
            if MIRROR_SKIP_EXTS.iter().any(|e| e.eq_ignore_ascii_case(ext)) {
                continue;
            }
        }
        if meta.len() > MIRROR_FILE_MAX {
            continue;
        }
        if *total + meta.len() > MIRROR_TOTAL_MAX {
            continue;
        }
        if ensure_dir(dst).is_err() {
            continue;
        }
        // 源文件常是 Root 管理器解包的 0600；必须显式落 0644，否则目标侧
        // openat() 会撞 DAC EACCES（旧 shell 镜像也是逐文件 chmod 0644）。
        if copy_file(&path, &dst.join(name), 0o644).is_ok() {
            *total += meta.len();
        }
    }
}

/// 只删除镜像目录里的 `*.list`，不碰目录本身与其他文件。
fn clean_scope_lists(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.filter_map(|e| e.ok()) {
        let path = ent.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else { continue };
        if name.ends_with(".list") {
            let _ = fs::remove_file(&path);
        }
    }
}

/// 作用域镜像：`$VARDIR/scopes/*.list` → `$LSPDIR/scopes/`。
fn sync_scopes(o: &StageOptions, lspdir: &Path) -> Result<usize> {
    let src_dir = o.vardir.join("scopes");
    let dst_dir = lspdir.join("scopes");
    ensure_dir(&dst_dir).ok();
    // v0.5.7-R1：先清旧副本，避免模块被删除后它的作用域文件还留在 tmpfs。
    clean_scope_lists(&dst_dir);
    if let Some(m) = debug_ramdisk_mirror(lspdir) {
        clean_scope_lists(&m.join("scopes"));
    }
    let Ok(rd) = fs::read_dir(&src_dir) else { return Ok(0) };
    let mut n = 0usize;
    for ent in rd.filter_map(|e| e.ok()) {
        let path = ent.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else { continue };
        if !name.ends_with(".list") || name.contains("..") || name.contains('/') {
            continue;
        }
        if !path.is_file() {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else { continue };
        if write_atomic(&dst_dir.join(name), &bytes, 0o644).is_ok() {
            n += 1;
        }
        if let Some(m) = debug_ramdisk_mirror(lspdir) {
            let _ = write_atomic(&m.join("scopes").join(name), &bytes, 0o644);
        }
    }
    Ok(n)
}

/// `allow.list` 默认初始化：模板只在缺失时拷贝；已存在则补齐 `uid:2000`
/// 与 LSPosed 管理器包名（v0.6.2-r4：包含独立管理器 `org.lsposed.manager`；
/// v0.6.2-r6：不再默认注入 `uid:1001`），并反向回写模块 `config/allow.list`
/// （WebUI 展示那份）。
fn init_allow_list(o: &StageOptions) -> Result<()> {
    let runtime = o.vardir.join("allow.list");
    let module_copy = o.modroot.join(SELF_ID).join("config/allow.list");
    if !runtime.exists() {
        if module_copy.is_file() {
            fs::create_dir_all(&o.vardir).ok();
            let bytes = fs::read(&module_copy)?;
            write_atomic(&runtime, &bytes, 0o644)?;
        } else {
            return Ok(());
        }
    }
    let mut text = fs::read_to_string(&runtime).unwrap_or_default();
    let mut changed = false;
    for must in [
        "uid:2000",
        "org.matrix.vector.manager",
        "org.lsposed.manager",
    ] {
        let has = text.lines().any(|l| l.trim() == must);
        if !has {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(must);
            text.push('\n');
            changed = true;
        }
    }
    if changed {
        write_atomic(&runtime, text.as_bytes(), 0o644)?;
    }
    if module_copy.parent().map(|p| p.is_dir()).unwrap_or(false) {
        let _ = write_atomic(&module_copy, text.as_bytes(), 0o644);
    }
    Ok(())
}

/// `uid:1000` 打头，`*` 展开成全部已安装包 uid；否则 uid 直收 + 包名查表。
fn publish_uids(o: &StageOptions, lspdir: &Path) -> Result<usize> {
    let allow = fs::read_to_string(o.vardir.join("allow.list")).unwrap_or_default();
    let mut all = false;
    let mut raw: Vec<(bool, String)> = Vec::new();
    for line in allow.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if l == "*" {
            all = true;
            continue;
        }
        if let Some(rest) = l.strip_prefix("uid:") {
            raw.push((true, rest.trim().to_string()));
        } else {
            raw.push((false, l.to_string()));
        }
    }
    let needs_map = all || raw.iter().any(|(is_uid, _)| !is_uid);
    let map = if needs_map { read_packages(&o.packages) } else { Vec::new() };

    let mut uids: BTreeSet<i64> = BTreeSet::new();
    uids.insert(1000);
    if all {
        for (_, uid) in &map {
            uids.insert(*uid);
        }
    } else {
        for (is_uid, v) in &raw {
            if *is_uid {
                if let Ok(uid) = v.parse::<i64>() {
                    uids.insert(uid);
                }
            } else if let Some((_, uid)) = map.iter().find(|(pkg, _)| pkg == v) {
                uids.insert(*uid);
            }
        }
    }
    let mut text = String::new();
    for uid in &uids {
        text.push_str(&uid.to_string());
        text.push('\n');
    }
    write_atomic(&lspdir.join("lsposed_uids.list"), text.as_bytes(), 0o644)?;
    if let Some(m) = debug_ramdisk_mirror(lspdir) {
        let _ = write_atomic(&m.join("lsposed_uids.list"), text.as_bytes(), 0o644);
    }
    Ok(uids.len())
}

/// `/data/system/packages.list`：`包名 uid ...`，只取前两列。
fn read_packages(path: &Path) -> Vec<(String, i64)> {
    let Ok(text) = fs::read_to_string(path) else { return Vec::new() };
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(pkg), Some(uid)) = (it.next(), it.next()) else { continue };
        if let Ok(uid) = uid.parse::<i64>() {
            out.push((pkg.to_string(), uid));
        }
    }
    out
}

fn sync_anon_flag(o: &StageOptions, lspdir: &Path) -> Result<()> {
    // T3：anon_mem 与历史 anon_thirdparty.flag 任一存在即开启，空名 memfd 映射匿名化默认开启。
    let enabled = o.vardir.join("anon_thirdparty.flag").exists()
        || o.vardir.join("anon_mem.flag").exists();
    for name in ["anon_thirdparty.flag", "anon_mem.flag"] {
        let dst = lspdir.join(name);
        if enabled {
            write_atomic(&dst, b"", 0o644)?;
            if let Some(m) = debug_ramdisk_mirror(lspdir) {
                let _ = write_atomic(&m.join(name), b"", 0o644);
            }
        } else {
            let _ = fs::remove_file(&dst);
            if let Some(m) = debug_ramdisk_mirror(lspdir) {
                let _ = fs::remove_file(m.join(name));
            }
        }
    }
    Ok(())
}

/// `chcon -R u:object_r:system_file:s0` 的进程内替代：直接写扩展属性。
/// 宿主 / 非 SELinux 内核上 `ENOTSUP`/`EPERM` 一律静默跳过 —— 标签只是加固，
/// 不是功能前提。
fn chcon_one(path: &Path) {
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else { return };
    const CTX: &[u8] = b"u:object_r:system_file:s0\0";
    const ATTR: &[u8] = b"security.selinux\0";
    unsafe {
        libc::lsetxattr(
            c.as_ptr(),
            ATTR.as_ptr() as *const libc::c_char,
            CTX.as_ptr() as *const libc::c_void,
            CTX.len(),
            0,
        );
    }
}

fn chcon_tree(dir: &Path) {
    chcon_one(dir);
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.filter_map(|e| e.ok()) {
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if meta.is_dir() {
            chcon_tree(&path);
        } else if meta.is_file() {
            chcon_one(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v0.6.0-R2（Bug 4）：开机 `STAGE_FAIL|未知参数 --moddir` 回归。
    /// `--moddir` 必须被当作 `--modroot` 接受，缺值仍然报错。
    #[test]
    fn parse_args_accepts_legacy_moddir() {
        // 与入口一致：`--stage` 在 dispatch 处被剥掉（`args().skip(2)`），
        // 这里传入的只是它后面的参数序列。
        let opts = parse_args(
            ["--mirror-only", "--vardir", "/data/adb/zloader-vector", "--moddir", "/data/adb/modules/zloader"]
                .iter()
                .map(|s| s.to_string()),
        )
        .expect("--moddir 必须被接受");
        assert_eq!(opts.modroot, PathBuf::from("/data/adb/modules/zloader"));
        assert!(opts.mirror_only);
        assert_eq!(opts.vardir, PathBuf::from("/data/adb/zloader-vector"));

        assert!(parse_args(["--moddir"].iter().map(|s| s.to_string())).is_err());
    }

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> Self {
            let mut p = std::env::temp_dir();
            let uniq = format!(
                "zl-stage-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            p.push(uniq);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path { &self.0 }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    fn touch(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn base_opts(root: &TempRoot) -> StageOptions {
        StageOptions {
            vardir: root.path().join("var"),
            lspdir: root.path().join("lsp"),
            modroot: root.path().join("modules"),
            loader: None,
            loader32: None,
            mirror_only: false,
            force_32bit: false,
            packages: root.path().join("packages.list"),
        }
    }

    #[test]
    fn maps_parser_keeps_path_with_spaces_and_sorts() {
        let text = "\
1000-2000 r-xp 00000000 fd:00 1 /system/lib64/libc.so
3000-4000 rw-p 00000000 00:00 0
2000-3000 r--p 00000000 fd:00 2 /data/app/My App/base.apk
";
        let maps = crate::loader::parse_maps_text(text);
        assert_eq!(maps.len(), 3);
        assert_eq!(maps[0].start, 0x1000);
        assert_eq!(maps[1].start, 0x2000);
        assert_eq!(maps[1].path.as_deref(), Some("/data/app/My App/base.apk"));
        assert_eq!(maps[2].path, None);
    }

    #[test]
    fn maps_modules_use_basename_and_first_segment() {
        let maps = vec![
            crate::loader::FastMap { start: 0x1000, end: 0x2000, path: Some("/a/libfoo.so".into()) },
            crate::loader::FastMap { start: 0x2000, end: 0x3000, path: Some("/a/libfoo.so".into()) },
            crate::loader::FastMap { start: 0x3000, end: 0x4000, path: Some("[stack]".into()) },
            crate::loader::FastMap { start: 0x4000, end: 0x5000, path: Some("memfd:x (deleted)".into()) },
        ];
        let modules = crate::loader::build_modules(&maps);
        assert_eq!(modules.len(), 1);
        assert_eq!(modules["libfoo.so"].1, 0x1000);
    }

    #[test]
    fn stage_stages_framework_loader_and_third_party() {
        let root = TempRoot::new("full");
        let mut o = base_opts(&root);
        touch(&o.modroot.join(format!("{}/zygisk/{}", "zygisk_vector", host_abi().primary_so())), b"FW64");
        touch(&o.modroot.join("zygisk_vector/disable"), b"");
        touch(&o.modroot.join(format!("{}/zygisk/{}", "lsposed", host_abi().primary_so())), b"FW64-LSP");
        touch(&o.modroot.join("lsposed/extras/lsposed/liblspd.so"), b"FW64-EXTRA");
        touch(&o.modroot.join("zloader_core/lib/liblsposed_loader.so"), b"LOADER");
        touch(&o.modroot.join(format!("{}/zygisk/{}", "my_mod", host_abi().primary_so())), b"TP");
        touch(&o.modroot.join(format!("{}/zygisk/{}", "my_mod", host_abi().secondary_so())), b"TP32");
        touch(&o.modroot.join(format!("{}/zygisk/{}", "bad..id", host_abi().primary_so())), b"BAD");
        o.force_32bit = true;

        let r = run_stage(&o).unwrap();
        assert_eq!(r.primary, "lsposed");
        assert_eq!(fs::read(o.lspdir.join("liblsposed.so")).unwrap(), b"FW64-LSP");
        assert_eq!(fs::read(o.lspdir.join("primary_framework.id")).unwrap(), b"lsposed\n");
        assert_eq!(fs::read(o.lspdir.join("liblsposed_loader.so")).unwrap(), b"LOADER");
        assert_eq!(fs::read(o.lspdir.join("modules/my_mod.so")).unwrap(), b"TP");
        assert_eq!(fs::read(o.lspdir.join("modules32/my_mod.so")).unwrap(), b"TP32");
        assert!(!o.lspdir.join("modules/bad..id.so").exists());
        assert!(r.line().starts_with("STAGE_OK|primary="), "{}", r.line());
    }

    #[test]
    fn stage_respects_disable_and_priority() {
        let root = TempRoot::new("prio");
        let mut o = base_opts(&root);
        touch(&o.modroot.join(format!("{}/zygisk/{}", "vector_zd", host_abi().primary_so())), b"V");
        touch(&o.modroot.join(format!("{}/zygisk/{}", "zygisk_vector", host_abi().primary_so())), b"Z");
        touch(&o.modroot.join("zygisk_vector/remove"), b"");
        let r = run_stage(&o).unwrap();
        assert_eq!(r.primary, "vector_zd");
        assert_eq!(fs::read(o.lspdir.join("liblsposed.so")).unwrap(), b"V");
        o.mirror_only = false;
        let r2 = run_stage(&o).unwrap();
        assert_eq!(r2.primary, "vector_zd");
    }

    #[test]
    fn stage_seeds_whitelist_only_when_missing() {
        let root = TempRoot::new("seed");
        let o = base_opts(&root);
        touch(&o.modroot.join(format!("{}/zygisk/{}", "alpha", host_abi().primary_so())), b"a");
        touch(&o.modroot.join(format!("{}/zygisk/{}", "beta", host_abi().secondary_so())), b"b");
        touch(&o.modroot.join("gamma/module.prop"), b"g");
        touch(&o.modroot.join(format!("{}/zygisk/{}", "zloader_probe", host_abi().primary_so())), b"p");
        fs::create_dir_all(&o.vardir).unwrap();

        run_stage(&o).unwrap();
        let seeded = fs::read_to_string(o.vardir.join("enabled_modules.list")).unwrap();
        assert_eq!(seeded, "alpha\nbeta\n");
        assert_eq!(
            fs::read_to_string(o.lspdir.join("enabled_modules.list")).unwrap(),
            "alpha\nbeta\n"
        );

        // 用户手动改成空文件后，再跑一次不得重新播种。
        fs::write(o.vardir.join("enabled_modules.list"), b"").unwrap();
        run_stage(&o).unwrap();
        assert_eq!(fs::read_to_string(o.vardir.join("enabled_modules.list")).unwrap(), "");
    }

    #[test]
    fn stage_publishes_uids_from_allow_list_and_packages() {
        let root = TempRoot::new("uids");
        let o = base_opts(&root);
        fs::create_dir_all(&o.vardir).unwrap();
        fs::write(o.vardir.join("allow.list"), b"uid:1001\ncom.example.app\nuid:1000\n").unwrap();
        fs::write(&o.packages, b"com.example.app 10123 0 /data/user/0/com.example.app default:targetSdkVersion=34\n").unwrap();

        let r = run_stage(&o).unwrap();
        // allow.list 初始化会补齐 `uid:2000`（shell 旧行为），uid 表因此有 4 条。
        let text = fs::read_to_string(o.lspdir.join("lsposed_uids.list")).unwrap();
        assert_eq!(text, "1000\n1001\n2000\n10123\n");
        assert_eq!(r.uids, 4);

        fs::write(o.vardir.join("allow.list"), b"*\n").unwrap();
        run_stage(&o).unwrap();
        let text = fs::read_to_string(o.lspdir.join("lsposed_uids.list")).unwrap();
        assert!(text.starts_with("1000\n"));
        assert!(text.contains("10123\n"));
    }

    #[test]
    fn stage_mirror_forces_0644_and_0755() {
        let root = TempRoot::new("perm");
        let o = base_opts(&root);
        fs::create_dir_all(&o.vardir).unwrap();
        fs::write(o.vardir.join("enabled_modules.list"), b"alpha\n").unwrap();
        touch(&o.modroot.join(format!("{}/zygisk/{}", "alpha", host_abi().primary_so())), b"a");
        touch(&o.modroot.join("alpha/res/raw/data.bin"), b"payload");
        // 模拟 Root 管理器解包：目录 0700、文件 0600。
        fs::set_permissions(o.modroot.join("alpha/res"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(o.modroot.join("alpha/res/raw"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(o.modroot.join("alpha/res/raw/data.bin"), fs::Permissions::from_mode(0o600)).unwrap();

        run_stage(&o).unwrap();
        let file = o.lspdir.join("modules/alpha/res/raw/data.bin");
        let fmeta = fs::metadata(&file).unwrap();
        assert_eq!(fmeta.permissions().mode() & 0o777, 0o644, "镜像文件必须 0644");
        for dir in [
            o.lspdir.join("modules/alpha"),
            o.lspdir.join("modules/alpha/res"),
            o.lspdir.join("modules/alpha/res/raw"),
        ] {
            let dmeta = fs::metadata(&dir).unwrap();
            assert_eq!(dmeta.permissions().mode() & 0o777, 0o755, "镜像目录必须 0755: {}", dir.display());
        }
    }

    #[test]
    fn stage_rejects_symlink_escape() {
        use std::os::unix::fs::symlink;
        let root = TempRoot::new("symlink");
        let mut o = base_opts(&root);
        let dir = o.modroot.join("evil_mod");
        touch(&dir.join("zygisk/legit.so"), b"L");
        fs::create_dir_all(dir.join("zygisk")).unwrap();
        symlink("/etc/passwd", dir.join(format!("zygisk/{}", host_abi().primary_so()))).unwrap();
        touch(&o.vardir.join("enabled_modules.list"), b"evil_mod\n");
        touch(&dir.join("res/ok.bin"), b"OK");
        fs::create_dir_all(dir.join("res")).unwrap();
        symlink("/etc/passwd", dir.join("res/leak.bin")).unwrap();
        fs::create_dir_all(&o.vardir).unwrap();
        fs::write(o.vardir.join("enabled_modules.list"), b"evil_mod\n").unwrap();

        run_stage(&o).unwrap();
        assert!(!o.lspdir.join("modules/evil_mod.so").exists(), "模块外链接不得被暂存");
        assert!(!o.lspdir.join("modules/evil_mod/res/leak.bin").exists(), "镜像必须拒绝符号链接");
        assert!(o.lspdir.join("modules/evil_mod/res/ok.bin").exists(), "常规文件仍要镜像");
    }

    #[test]
    fn stage_handles_mixed_and_pure32_payloads() {
        let root = TempRoot::new("bits");
        let mut o = base_opts(&root);
        o.force_32bit = true;
        touch(&o.modroot.join(format!("{}/zygisk/{}", "both", host_abi().primary_so())), b"B64");
        touch(&o.modroot.join(format!("{}/zygisk/{}", "both", host_abi().secondary_so())), b"B32");
        touch(&o.modroot.join(format!("{}/zygisk/{}", "only32", host_abi().secondary_so())), b"O32");
        run_stage(&o).unwrap();
        assert_eq!(fs::read(o.lspdir.join("modules/both.so")).unwrap(), b"B64");
        assert_eq!(fs::read(o.lspdir.join("modules32/both.so")).unwrap(), b"B32");
        assert!(!o.lspdir.join("modules/only32.so").exists());
        assert_eq!(fs::read(o.lspdir.join("modules32/only32.so")).unwrap(), b"O32");
    }

    #[test]
    fn stage_is_idempotent_across_two_runs() {
        let root = TempRoot::new("idem");
        let o = base_opts(&root);
        touch(&o.modroot.join(format!("{}/zygisk/{}", "zygisk_vector", host_abi().primary_so())), b"FW");
        touch(&o.modroot.join("zloader_core/lib/liblsposed_loader.so"), b"LD");
        touch(&o.modroot.join(format!("{}/zygisk/{}", "mod_a", host_abi().primary_so())), b"A");
        touch(&o.modroot.join("mod_a/res/data.bin"), b"DATA");
        // 首跑建立白名单，第二次走同一条路径复算。
        let r1 = run_stage(&o).unwrap();
        let snap1 = snapshot(&o.lspdir);
        let r2 = run_stage(&o).unwrap();
        let snap2 = snapshot(&o.lspdir);
        assert_eq!(snap1, snap2, "第二次暂存结果必须与第一次逐字节一致");
        assert_eq!(r1.primary, r2.primary);
        assert!(snap1.iter().all(|(p, _)| !p.contains(".tmp.")), "不得残留临时文件");
    }

    fn snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
        fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, Vec<u8>)>) {
            let Ok(rd) = fs::read_dir(dir) else { return };
            for ent in rd.filter_map(|e| e.ok()) {
                let p = ent.path();
                if p.is_dir() {
                    walk(&p, base, out);
                } else if let Ok(bytes) = fs::read(&p) {
                    out.push((p.strip_prefix(base).unwrap().display().to_string(), bytes));
                }
            }
        }
        let mut out = Vec::new();
        walk(root, root, &mut out);
        out.sort();
        out
    }

    #[test]
    fn stage_mirror_only_cleans_stale_scope_lists() {
        let root = TempRoot::new("stale");
        let mut o = base_opts(&root);
        fs::create_dir_all(o.vardir.join("scopes")).unwrap();
        fs::write(o.vardir.join("scopes/keep.list"), b"*").unwrap();
        run_stage(&o).unwrap();
        // 模拟上一轮残留：镜像目录里多出一份已删除模块的 scope。
        fs::write(o.lspdir.join("scopes/stale.list"), b"gone").unwrap();

        o.mirror_only = true;
        run_stage(&o).unwrap();
        assert!(!o.lspdir.join("scopes/stale.list").exists(), "stale.list 必须被清理");
        assert_eq!(fs::read_to_string(o.lspdir.join("scopes/keep.list")).unwrap(), "*");
    }

    #[test]
    fn stage_mirrors_scopes_and_module_dirs() {
        let root = TempRoot::new("mirror");
        let o = base_opts(&root);
        fs::create_dir_all(o.vardir.join("scopes")).unwrap();
        fs::write(o.vardir.join("scopes/com.example.app.list"), b"*").unwrap();
        fs::write(o.vardir.join("enabled_modules.list"), b"alpha\n").unwrap();
        touch(&o.modroot.join(format!("{}/zygisk/{}", "alpha", host_abi().primary_so())), b"a");
        touch(&o.modroot.join("alpha/webroot/index.html"), b"<html>");
        touch(&o.modroot.join("alpha/module.prop"), b"prop");
        touch(&o.modroot.join("alpha/classes.dex"), b"dex");
        touch(&o.modroot.join("alpha/secret.key"), b"k");

        run_stage(&o).unwrap();
        assert_eq!(fs::read_to_string(o.lspdir.join("scopes/com.example.app.list")).unwrap(), "*");
        assert_eq!(fs::read(o.lspdir.join("modules/alpha/module.prop")).unwrap(), b"prop");
        assert_eq!(fs::read(o.lspdir.join("modules/alpha/classes.dex")).unwrap(), b"dex");
        assert!(!o.lspdir.join("modules/alpha/webroot/index.html").exists());
        assert!(!o.lspdir.join("modules/alpha/secret.key").exists());
    }

    #[test]
    fn stage_zn_reuses_runtime_manifest() {
        let root = TempRoot::new("zn");
        let o = base_opts(&root);
        touch(&o.modroot.join("zn_mod/zn_modules.txt"), b"name=libzn.so libzn.so\n");
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // 小端
        elf[18] = 183; // EM_AARCH64
        touch(&o.modroot.join("zn_mod/libzn.so"), &elf);
        run_stage(&o).unwrap();
        let list = fs::read_to_string(o.lspdir.join("zn_modules.list")).unwrap();
        assert!(list.starts_with("name\tlibzn.so\t"), "{list}");
        assert!(o.lspdir.join("zn_modules/0_zn_mod.so").is_file());
    }

    #[test]
    fn stage_mirror_only_keeps_payload() {
        let root = TempRoot::new("mirroronly");
        let mut o = base_opts(&root);
        touch(&o.modroot.join(format!("{}/zygisk/{}", "vector_zd", host_abi().primary_so())), b"V");
        run_stage(&o).unwrap();
        let before = fs::read(o.lspdir.join("liblsposed.so")).unwrap();
        o.mirror_only = true;
        fs::remove_file(o.modroot.join(format!("{}/zygisk/{}", "vector_zd", host_abi().primary_so()))).unwrap();
        let r = run_stage(&o).unwrap();
        assert_eq!(r.primary, "none");
        assert_eq!(fs::read(o.lspdir.join("liblsposed.so")).unwrap(), before);
    }

    #[test]
    fn mirror_only_preserves_existing_payload_via_ensure_dir() {
        let root = TempRoot::new("mirror_empty_lspdir");
        let mut o = base_opts(&root);
        let lsp = root.path().join("lsp_preexisting");
        fs::create_dir_all(lsp.join("modules")).unwrap();
        touch(&lsp.join("liblsposed_loader.so"), b"LOADER_KEEP");
        touch(&lsp.join("liblsposed.so"), b"FW_KEEP");
        touch(&lsp.join("modules/demo.so"), b"MOD_KEEP");
        ensure_dir(&lsp).unwrap();
        o.lspdir = lsp.clone();
        o.mirror_only = true;
        let r = run_stage(&o).unwrap();
        assert_eq!(r.primary, "none");
        assert_eq!(fs::read(lsp.join("liblsposed_loader.so")).unwrap(), b"LOADER_KEEP");
        assert_eq!(fs::read(lsp.join("liblsposed.so")).unwrap(), b"FW_KEEP");
        assert_eq!(fs::read(lsp.join("modules/demo.so")).unwrap(), b"MOD_KEEP");
    }

    #[test]
    fn valid_id_rejects_traversal_and_separators() {
        assert!(valid_id("alpha_1.2-3"));
        assert!(!valid_id(""));
        assert!(!valid_id("a/b"));
        assert!(!valid_id(".."));
        assert!(!valid_id("a..b"));
        assert!(!valid_id("a b"));
    }
}
