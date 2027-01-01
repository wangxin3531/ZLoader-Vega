




/// 把"启动时已经在跑"的 zygote 直接写进 eBPF 的 ZYGOTE_PID 集合。
///
/// 为什么需要：
///   * 注入器如果在 zygote 改名之后才起来（手动重启、模块热更新、重启后时序错开），
///     task_rename 钩子就永远等不到事件，ZYGOTE_PID 一直是空的，
///     后面所有 fork 都会被挡掉，表现为"注入器活着但一条日志都没有"。
///   * 调试时也不用每次重启手机。
///
/// 判断用 cmdline 而不是 comm：Android 12+ 的 zygote 主线程名字会被 ART 改成 "main"，
/// /proc/<pid>/comm 读出来是 main（2026-11-09 RMX5060 实测），cmdline 才是 zygote64。
/// v0.6.2-r4 P0-3：状态目录唯一来源与 `--self-audit` / `webui_json` 对齐：
/// 优先 `ZLOADER_VARDIR`，未设置时固定 `/data/adb/zloader-vector`；
/// 不再因目录存在性在 vector/probe 之间漂移导致 ksu_protocol.state 写偏。
pub(crate) fn state_dir() -> &'static str {
    static DIR: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        if let Ok(v) = env::var("ZLOADER_VARDIR") {
            let t = v.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
        "/data/adb/zloader-vector".to_string()
    })
    .as_str()
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// R6：主动软重启窗口。`soft_reboot_prep.sh --reboot` 在 `ctl.restart zygote`
/// 前写入 unix 秒；20 秒内zygote 成对退出属于预期，不累计熔断。
pub(crate) fn is_recent_soft_reboot(state_dir: &str, now_secs: u64) -> bool {
    let path = format!("{}/soft_reboot.ts", state_dir.trim_end_matches('/'));
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return false;
    };
    let Ok(ts) = raw.trim().parse::<u64>() else {
        return false;
    };
    now_secs >= ts && now_secs - ts <= SOFT_REBOOT_GRACE_SECS
}

/// 非主动软重启下，距上一次真正计数的崩溃不足 3 秒视为同一批成对退出。
fn is_same_zygote_crash_batch(last: Option<Instant>, now: Instant) -> bool {
    last.and_then(|t| now.checked_duration_since(t))
        .map(|d| d < ZYGOTE_CRASH_PAIR_DEBOUNCE)
        .unwrap_or(false)
}
/// 无 XP 框架时返回 None，调用方不得再硬塞 `vector_zd`。
pub(crate) fn active_primary_framework_id() -> Option<String> {
    for path in [
        "/dev/.zloader/lsposed/primary_framework.id",
        "/debug_ramdisk/zloader-lsposed/primary_framework.id",
    ] {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let id = raw.trim();
            if !id.is_empty() {
                return Some(id.to_string());
            }
        }
    }
    None
}

// ============================================================================
// v1.4.4：随第三方 Zygisk 模块启用的目标进程自动扩白名单
//
// 背景：FuseHide 这类模块必须在 MediaProvider（com.android.providers.media.module）
// 里跑，HMA-OSS 必须在 system_server（uid 1000）里跑，但它们不一定会把作用域
// 自己同步到 allow.list —— 用户开了模块却完全没注入，表现为"模块已启用、无效果"。
//
// 这里从 enabled_modules.list 反推必需的目标，作为**内存里的附加条目**参与
// eBPF 白名单计算；不写回 allow.list（那是 Vector-ZD 推下来的作用域，
// 不应被我们污染）。
// ============================================================================

/// v0.2.1 审计尾项：候选路径动态拼接，优先当前 state_dir()（跟随 ZLOADER_VARDIR），
/// 再回退历史 /data/adb 与两个 tmpfs 镜像位置。
fn enabled_module_list_candidates() -> Vec<String> {
    let mut out = vec![format!("{}/enabled_modules.list", state_dir())];
    for p in [
        "/data/adb/zloader-vector/enabled_modules.list",
        "/dev/.zloader/lsposed/enabled_modules.list",
        "/debug_ramdisk/zloader-lsposed/enabled_modules.list",
    ] {
        if !out.iter().any(|x| x == p) {
            out.push(p.to_string());
        }
    }
    out
}

/// 读已启用的 Zygisk 模块 ID（去重、忽略注释与空行）。
fn enabled_module_ids() -> Vec<String> {
    let mut text: Option<String> = None;
    for p in enabled_module_list_candidates() {
        if let Ok(t) = std::fs::read_to_string(&p) {
            text = Some(t);
            break;
        }
    }
    let Some(text) = text else { return Vec::new() };
    let mut out: Vec<String> = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if !out.iter().any(|x| x == l) {
            out.push(l.to_string());
        }
    }
    out
}

/// 包名合法性：至少一个点，只允许 [A-Za-z0-9._]，不含 `/`。
fn plausible_package(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 127
        && name.contains('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
}

/// 从 `injector.toml` 里尽最大努力抠出目标包名。
///
/// **v0.1-beta 起只在 `omk_expand_scoop.flag` 存在时才会被调用**：默认路径完全不读
/// 这个文件，普通 App 的包名没有机会进白名单。
///
/// 不引入 toml 依赖：只认 `package = "x"` / `packages = ["a", "b"]` / `scoop = ["a@0"]` 这类行，
/// 抠不到就跳过（Oh My Keymint 也支持运行时选择，不阻塞其余逻辑）。
///
/// `scoop` 是 Oh My Keymint 实际写出的键名（`scoop = ["com.android.settings@0"]`），
/// 早期只看 `package*` 的版本会把它整条漏掉，于是钥匙串目标永远进不了白名单。
/// 值里的 `@user_id` 是工作资料后缀，不是包名的一部分，先摘掉再校验。
fn packages_from_injector_toml(path: &str) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else { return Vec::new() };
    let mut out: Vec<String> = Vec::new();
    // 跨行数组状态：`scoop = [` 之后的行都属于数组，直到遇到 `]`。
    // OMK 实际写出的就是多行形式，只按行解析会整段漏掉。
    let mut collecting = false;

    for raw in text.lines() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }

        if collecting {
            add_quoted_targets(line, &mut out);
            if line.contains(']') {
                collecting = false;
            }
            continue;
        }

        let Some((key, val)) = line.split_once('=') else { continue };
        let k = key.trim().to_ascii_lowercase();
        if !k.contains("package") && k != "scoop" {
            continue;
        }
        let val = val.trim();
        add_quoted_targets(val, &mut out);
        // 本行开了 [ 却没闭合 -> 后续行继续收
        if val.starts_with('[') && !val.contains(']') {
            collecting = true;
        }
    }
    out
}

/// 去掉引号外的 `#` 注释。包名里不会出现 `#`，但 `"#"` 这种值不该被截断。
fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_str = !in_str,
            '#' if !in_str => return &line[..i],
            _ => {}
        }
    }
    line
}

/// 把一段文本里所有双引号包起来的值当候选包名塞进 `out`（去 `@user_id`、去重）。
fn add_quoted_targets(text: &str, out: &mut Vec<String>) {
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else { break };
        let raw = &after[..end];
        // `com.foo@0` → `com.foo`；保留原始大小写，只按 `@` 切一次
        let name = raw.split('@').next().unwrap_or("").trim();
        if plausible_package(name) && !out.iter().any(|x| x == name) {
            out.push(name.to_string());
        }
        rest = &after[end + 1..];
    }
}

/// FuckGetPriority：目标包名由它自己的 config 指定，格式是「一行一个包名」。
/// 只有配置里明确 `Enabled=1`（或 `enabled=true`）才生效——模块停用时
/// 不该继续把它的目标拉进白名单，那等于替一个没运行的模块开洞。
fn packages_from_fuckgetpriority() -> Vec<String> {
    const CANDIDATES: [&str; 3] = [
        "/data/adb/fuckgetpriority/config",
        "/data/adb/modules/fuckgetpriority/config",
        "/data/adb/modules/fuckgetpriority_zygisk/config",
    ];
    let Some(text) = CANDIDATES.iter().find_map(|p| std::fs::read_to_string(p).ok()) else {
        return Vec::new();
    };

    let mut enabled = false;
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            if k.trim().eq_ignore_ascii_case("enabled") {
                let v = v.trim().trim_matches('"').to_ascii_lowercase();
                enabled = v == "1" || v == "true" || v == "yes" || v == "on";
            }
            continue;
        }
        if plausible_package(l) && !out.iter().any(|x| x == l) {
            out.push(l.to_string());
        }
    }
    if enabled { out } else { Vec::new() }
}

/// 按已启用模块返回需要额外放行的目标（包名或 `uid:N`）。
///
/// v0.1-beta：keymint 的默认结果恒为 `["uid:1000"]`，不再随 injector.toml 的
/// `scoop` 浮动；热更新签名与首次 seed 共用本函数，两处口径天然一致。
///
/// v0.1-beta6 P3-1：模块判定从子串模糊匹配改成**精确 ID 集合**匹配。
/// 旧实现是 `modules.iter().any(|m| m.to_ascii_lowercase().contains(k))`，
/// 于是 `hmah_backup`、`oh_my_keymint_test`、`fake_fusehide` 这类完全无关的模块名
/// 也会命中，把 uid:1000 或第三方目标拉进作用域 —— 一个只为测试留下的模块名就能
/// 悄悄扩大注入面。现在只认下面这几张别名表里的**完整 ID**，新增别名只能往表里加全名。
const FUSEHIDE_IDS: [&str; 3] = ["fusehide", "zygisk_fusehide", "zaldsu_fusehide"];
const KEYMINT_IDS: [&str; 3] = ["oh_my_keymint", "oh-my-keymint", "keymint"];
const HMA_IDS: [&str; 4] = ["hmah", "hmah_oss", "hma_oss", "hma_oss_zygisk"];
const FUCKGETPRIORITY_IDS: [&str; 3] = ["fuckgetpriority", "fuckgetpriority_zygisk", "fuck_get_priority"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeOrigin {
    System,
    External,
    ModuleScope,
}

impl ScopeOrigin {
    fn label(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::External => "external",
            Self::ModuleScope => "module",
        }
    }
}

#[derive(Clone)]
struct ScopeExtra {
    entry: String,
    origin: ScopeOrigin,
    modules: Vec<String>,
}

fn push_extra(out: &mut Vec<ScopeExtra>, entry: String, origin: ScopeOrigin, module_ids: &[String]) {
    let entry = entry.trim();
    if entry.is_empty() {
        return;
    }
    if let Some(existing) = out.iter_mut().find(|e| e.entry == entry) {
        // 同一个目标被多个模块扩白时保留全部来源；系统必需上下文优先。
        if origin == ScopeOrigin::System {
            existing.origin = ScopeOrigin::System;
        }
        for id in module_ids {
            if !existing.modules.iter().any(|x| x == id) {
                existing.modules.push(id.clone());
            }
        }
        return;
    }
    out.push(ScopeExtra {
        entry: entry.to_string(),
        origin,
        modules: module_ids.to_vec(),
    });
}

/// 在已启用模块列表里按完整的 ID 别名表匹配，返回真实目录名。
fn matching_module_ids(modules: &[String], table: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for id in modules {
        let lower = id.trim().to_ascii_lowercase();
        if table.iter().any(|k| *k == lower) && !out.iter().any(|x| x == id) {
            out.push(id.clone());
        }
    }
    out
}

/// 模块 ID 只用于拼 `scopes/<id>.list`，必须挡住路径分隔符与 `..`。
fn safe_module_scope_id(id: &str) -> bool {
    let id = id.trim();
    !id.is_empty()
        && id.len() <= 128
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// 合法 `uid:N`（只接受正整数，拒绝 uid:0 / 非数字）。
fn valid_scope_uid_entry(entry: &str) -> bool {
    entry
        .strip_prefix("uid:")
        .and_then(|rest| rest.trim().parse::<u32>().ok())
        .map(|uid| uid > 0)
        .unwrap_or(false)
}

/// 直接读取已启用模块的独立作用域文件，生成 eBPF 扩白项。
///
/// 这些项只允许进入 `ScopePlan::merged`，绝不能回填 `base_entries` ——
/// `base_entries` 是 Vector-ZD 的 LSPosed 分流依据，第三方模块目标一旦混进去
/// 就会让未勾选的 App 被强制加载 `liblsposed.so`。
fn module_scope_extras(modules: &[String], scopes_dir: &std::path::Path) -> Vec<ScopeExtra> {
    let mut out: Vec<ScopeExtra> = Vec::new();
    for id in modules {
        let id = id.trim();
        if !safe_module_scope_id(id) || common::scope::is_framework_module(id) {
            continue;
        }
        let path = scopes_dir.join(format!("{id}.list"));
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        for raw in text.lines() {
            let entry = raw.split('#').next().unwrap_or("").trim();
            if entry.is_empty() || entry == "*" || entry == "@none" {
                continue;
            }
            let mapped = if entry == "system_server" || entry == "uid:1000" {
                "uid:1000".to_string()
            } else if valid_scope_uid_entry(entry) {
                entry.to_string()
            } else if plausible_package(entry) && !entry.contains("..") {
                entry.to_string()
            } else {
                continue;
            };
            push_extra(&mut out, mapped, ScopeOrigin::ModuleScope, &[id.to_string()]);
        }
    }
    out
}

/// 按已启用模块返回需要额外放行的目标，并标注来源与关联模块。
///
/// 系统必需上下文（MediaProvider / uid:1000）默认保留；外部普通 App
/// 只在 `expand_external` 或兼容的 `omk_expand_scoop.flag` 显式开启时展开。
fn extra_scope_entries(modules: &[String], expand_external: bool) -> Vec<ScopeExtra> {
    let mut out: Vec<ScopeExtra> = Vec::new();

    // 第三方模块独立作用域：只做 eBPF 白名单扩白，不参与 LSPosed 分流。
    // 必须放在系统别名之前，以便同名目标（如 FuseHide 的 MediaProvider）被
    // push_extra 升级为 system 来源，但条目本身始终留在 extras。
    let scopes_dir = std::path::PathBuf::from(format!("{}/scopes", state_dir()));
    out.extend(module_scope_extras(modules, &scopes_dir));

    // Zygisk - FuseHide：挂 MediaProvider 的 FUSE worker（系统必需上下文）
    let fusehide = matching_module_ids(modules, &FUSEHIDE_IDS);
    if !fusehide.is_empty() {
        for p in [
            "com.android.providers.media.module",
            "com.google.android.providers.media.module",
            "com.android.providers.media",
        ] {
            push_extra(&mut out, p.to_string(), ScopeOrigin::System, &fusehide);
        }
    }

    // Oh My Keymint：默认只放行系统侧上下文；injector.toml 目标必须由
    // expand_external 或历史 omk_expand_scoop.flag 显式打开。
    let keymint = matching_module_ids(modules, &KEYMINT_IDS);
    if !keymint.is_empty() {
        let omk_expand = common::scope::expand_flag_present(common::scope::OMK_EXPAND_FLAG);
        let expand = expand_external || omk_expand;
        let targets = if expand {
            packages_from_injector_toml(common::scope::OMK_INJECTOR_TOML)
        } else {
            Vec::new()
        };
        for e in common::scope::keymint_scope(expand, &targets) {
            let origin = if e == common::scope::SYSTEM_SERVER_ENTRY {
                ScopeOrigin::System
            } else {
                ScopeOrigin::External
            };
            push_extra(&mut out, e, origin, &keymint);
        }
    }

    // HMA-OSS：必须在 system_server（uid 1000）里完成 dex 加载
    let hma = matching_module_ids(modules, &HMA_IDS);
    if !hma.is_empty() {
        push_extra(&mut out, "uid:1000".to_string(), ScopeOrigin::System, &hma);
    }

    // FuckGetPriority：外部配置里的普通 App 名单，统一受 expand_external 总闸控制。
    let fgp = matching_module_ids(modules, &FUCKGETPRIORITY_IDS);
    if !fgp.is_empty() {
        for p in common::scope::external_app_scope(
            expand_external,
            &packages_from_fuckgetpriority(),
        ) {
            push_extra(&mut out, p, ScopeOrigin::External, &fgp);
        }
    }

    out
}

/// 一次 seed / 热更新 / scope.sock 的完整作用域计划。
struct ScopePlan {
    /// 原始 allow.list 条目（已去注释/空行/重复），用于 LSPosed 分流。
    base_entries: Vec<String>,
    /// allow.list + 已启用的系统/外部扩白条目，已按 deny.list 过滤。
    merged: Vec<String>,
    /// 实际保留的扩白条目（含来源标签）。
    extras: Vec<ScopeExtra>,
    /// 被 deny.list 命中的条目。
    denied: Vec<String>,
    expand_external: bool,
}

fn read_deny_entries() -> Vec<String> {
    let path = format!("{}/{}", state_dir(), common::scope::DENY_LIST_NAME);
    std::fs::read_to_string(path)
        .map(|text| common::scope::parse_scope_entries(&text))
        .unwrap_or_default()
}

fn scope_plan(allow_text: &str, expand_external: bool) -> ScopePlan {
    let deny_entries = read_deny_entries();
    let modules = enabled_module_ids();
    let extras_all = extra_scope_entries(&modules, expand_external);
    scope_plan_with_extras(allow_text, &deny_entries, extras_all, expand_external)
}

/// 纯函数核心：`base_entries` 只从 allow.list 来；`extras` 只并入 `merged`。
fn scope_plan_with_extras(
    allow_text: &str,
    deny_entries: &[String],
    extras_all: Vec<ScopeExtra>,
    expand_external: bool,
) -> ScopePlan {
    let base_entries = common::scope::parse_scope_entries(allow_text);
    let (base_kept, base_denied) = common::scope::apply_deny_list(&base_entries, deny_entries);
    let extra_text: Vec<String> = extras_all.iter().map(|e| e.entry.clone()).collect();
    let (extra_kept, extra_denied) = common::scope::apply_deny_list(&extra_text, &deny_entries);
    let extras: Vec<ScopeExtra> = extras_all
        .into_iter()
        .filter(|e| extra_kept.iter().any(|x| x == &e.entry))
        .collect();

    let mut merged = base_kept.clone();
    for e in &extras {
        if !merged.iter().any(|x| x == &e.entry) {
            merged.push(e.entry.clone());
        }
    }

    let mut denied = base_denied;
    for d in extra_denied {
        if !denied.iter().any(|x| x == &d) {
            denied.push(d);
        }
    }

    ScopePlan { base_entries: base_kept, merged, extras, denied, expand_external }
}

/// v0.2.6：把当前生效的作用域写成 WebUI 可直接读取的明细。
/// 格式固定为 `pkg|uid|origin|modules`；每一行都只来自 root 侧的 policy 计算，
/// 不在目标 App 里读 packages.list，也不把 allow.list 原文暴露给 WebView。
fn write_scope_detail(plan: &ScopePlan, packages_text: &str) {
    let primary = active_primary_framework_id();
    let mut packages: HashMap<&str, i32> = HashMap::new();
    for line in packages_text.lines() {
        let mut it = line.split_whitespace();
        let (Some(name), Some(uid)) = (it.next(), it.next().and_then(|v| v.parse::<i32>().ok()))
        else {
            continue;
        };
        packages.entry(name).or_insert(uid);
    }

    let mut body = String::new();
    for entry in &plan.merged {
        if entry == "*" {
            match primary.as_deref() {
                Some(id) => body.push_str(&format!("*|*|lsposed|{id}\n")),
                None => body.push_str("*|*|lsposed|-\n"),
            }
            continue;
        }
        let mut origin = "lsposed";
        let mut modules: Vec<String> = primary.iter().cloned().collect();
        if let Some(extra) = plan.extras.iter().find(|e| &e.entry == entry) {
            origin = extra.origin.label();
            for id in &extra.modules {
                if !modules.iter().any(|x| x == id) {
                    modules.push(id.clone());
                }
            }
        }
        let (pkg, uid) = if let Some(num) = entry.strip_prefix("uid:") {
            (format!("uid:{num}"), num.to_string())
        } else {
            let uid = packages.get(entry.as_str())
                .map(|u| u.to_string())
                .unwrap_or_else(|| "-".to_string());
            (entry.clone(), uid)
        };
        let mods = if modules.is_empty() { "-".to_string() } else { modules.join(",") };
        body.push_str(&format!("{pkg}|{uid}|{origin}|{mods}\n"));
    }
    write_atomic(&format!("{}/scope_detail.state", state_dir()), &body);
}

fn zn_staging_dir() -> std::path::PathBuf {
    for base in ["/dev/.zloader/lsposed", "/debug_ramdisk/zloader-lsposed"] {
        if std::path::Path::new(base).is_dir() {
            return std::path::Path::new(base).join("zn_modules");
        }
    }
    std::path::PathBuf::from("/dev/.zloader/lsposed/zn_modules")
}

fn zn_list_path() -> String {
    for base in ["/dev/.zloader/lsposed", "/debug_ramdisk/zloader-lsposed"] {
        if std::path::Path::new(base).is_dir() {
            return format!("{base}/zn_modules.list");
        }
    }
    "/dev/.zloader/lsposed/zn_modules.list".to_string()
}

fn staged_zn_entries() -> Vec<RuntimeZnEntry> {
    ZN_STAGED
        .get()
        .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()).clone())
        .unwrap_or_default()
}

/// v0.6.4-127 P1：NativeExec 可能同时命中同一进程的多条 ZN 清单；
/// 全部传给 handle_native_exec，为每条清单准备独立 memfd 载荷。
fn find_staged_zn_entries(
    exe: &str, comm: &str, cmdline0: &str, extra_name: Option<&str>,
) -> Vec<RuntimeZnEntry> {
    let Some(lock) = ZN_STAGED.get() else { return Vec::new(); };
    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .iter()
        .filter(|e| e.selector.matches_process(exe, comm, cmdline0, extra_name))
        .cloned()
        .collect()
}

/// 给 ZN 公共文件打 SELinux 标签与权限：tmpfs rename 后的新 inode 不带原标签，
/// 目标进程无法读取未标记成 system_file 的文件。失败不致命（宿主单测/无 SELinux）。
#[cfg(target_os = "linux")]
fn publish_zn_path_attrs(path: &std::path::Path, mode: u32) {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    if let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
        let name = b"security.selinux\0";
        let value = b"u:object_r:system_file:s0";
        unsafe {
            libc::lsetxattr(
                cpath.as_ptr(),
                name.as_ptr() as *const libc::c_char,
                value.as_ptr() as *const libc::c_void,
                value.len(),
                0,
            );
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn publish_zn_path_attrs(_path: &std::path::Path, _mode: u32) {}

fn publish_zn_tree_attrs(root: &std::path::Path) {
    publish_zn_path_attrs(root, 0o755);
    let Ok(rd) = std::fs::read_dir(root) else { return };
    for entry in rd.flatten() {
        let path = entry.path();
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        publish_zn_path_attrs(&path, if is_dir { 0o755 } else { 0o644 });
        if is_dir {
            publish_zn_tree_attrs(&path);
        }
    }
}

fn with_staged_zn_entries<R>(f: impl FnOnce(&[RuntimeZnEntry]) -> R) -> R {
    let lock = ZN_STAGED.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    f(&guard)
}

fn native_key_of(selector: &ZnSelector) -> Option<i32> {
    let name = match selector {
        ZnSelector::Name(v) => v.as_str(),
        ZnSelector::Path(v) => std::path::Path::new(v).file_name()?.to_str()?,
    };
    Some(native_hash_key(fnv1a_comm(name.as_bytes())))
}

/// 只通过 SCOPE_MAP 的共享句柄写负 key；take_map 之后这是唯一入口。
fn apply_native_keys(old: &[RuntimeZnEntry], new: &[RuntimeZnEntry]) {
    let Some(shared) = SCOPE_MAP.get() else { return };
    let mut map = shared.lock().unwrap_or_else(|e| e.into_inner());
    for e in old {
        if let Some(key) = native_key_of(&e.selector) {
            let _ = map.remove(&key);
        }
    }
    if new.is_empty() {
        let _ = map.remove(&NATIVE_ARMED_KEY);
        return;
    }
    if let Err(err) = map.insert(NATIVE_ARMED_KEY, BIT_NATIVE_ARMED, 0) {
        warn!("ZN: insert NATIVE_ARMED_KEY failed: {err}");
    }
    for e in new {
        if let Some(key) = native_key_of(&e.selector) {
            if let Err(err) = map.insert(key, BIT_NATIVE_ARMED | BIT_NATIVE_INJECT, 0) {
                warn!("ZN[{}]: insert native key {key} failed: {err}", e.module_id);
            }
        }
    }
}

/// 扫描 /data/adb/modules/*/zn_modules.txt，把清单复制到目标可读的
/// `/dev/.zloader/lsposed/zn_modules/`，并写 tab 分隔的 `zn_modules.list`。
/// 不直接让目标读 /data：目标进程的 SELinux 域通常没有权限。
pub(crate) fn refresh_zn_manifest() -> usize {
    let old = staged_zn_entries();
    let scan = zn_manifest::scan_modules(std::path::Path::new("/data/adb/modules"));
    for err in &scan.errors {
        crate::loader::tlog(format!("[zn] scan: {err}"));
    }
    let dir = zn_staging_dir();
    let staged = match zn_manifest::stage_entries(&scan.entries, &dir) {
        Ok(v) => v,
        Err(err) => {
            warn!("ZN: stage_entries failed: {err:#}");
            Vec::new()
        }
    };
    let list = zn_list_path();
    let text = zn_manifest::runtime_text_runtime(&staged);
    write_atomic(&list, &text);
    publish_zn_tree_attrs(std::path::Path::new(&dir));
    publish_zn_path_attrs(std::path::Path::new(&list), 0o644);
    let n = staged.len();
    ZN_COUNT.store(n, Ordering::Relaxed);
    *ZN_STAGED.get_or_init(|| std::sync::Mutex::new(Vec::new()))
        .lock().unwrap_or_else(|e| e.into_inner()) = staged.clone();
    apply_native_keys(&old, &staged);
    crate::loader::tlog(format!(
        "[zn] scan: modules={} entries={n} errors={} list={list}",
        scan.modules, scan.errors.len()
    ));
    publish_runtime_state();
    n
}

fn umount_list_path() -> String {
    format!("{}/umount.list", state_dir())
}

fn umount_exclude_list_path() -> String {
    format!("{}/umount_exclude.list", state_dir())
}

fn current_umount_uids() -> HashSet<i32> {
    UMOUNT_UID_CACHE
        .get()
        .map(|c| c.read().unwrap_or_else(|e| e.into_inner()).clone())
        .unwrap_or_default()
}

fn current_umount_excluded_uids() -> HashSet<i32> {
    UMOUNT_EXCLUDE_UID_CACHE
        .get()
        .map(|c| c.read().unwrap_or_else(|e| e.into_inner()).clone())
        .unwrap_or_default()
}

pub(crate) fn is_umount_uid(uid: i32) -> bool {
    if uid < 0 {
        return false;
    }
    // v0.4.9：直接在读锁护卫下判 contains，避免每次热路径深拷贝整个 HashSet。
    UMOUNT_UID_CACHE
        .get()
        .map(|cache| {
            cache
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&uid)
        })
        .unwrap_or(false)
}

pub(crate) fn is_umount_excluded_uid(uid: i32) -> bool {
    if uid < 0 {
        return false;
    }
    UMOUNT_EXCLUDE_UID_CACHE
        .get()
        .map(|cache| {
            cache
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&uid)
        })
        .unwrap_or(false)
}

pub(crate) fn umount_scope_count() -> usize {
    UMOUNT_SCOPE_COUNT.load(Ordering::Relaxed)
}

pub(crate) fn umount_exclude_scope_count() -> usize {
    UMOUNT_EXCLUDE_SCOPE_COUNT.load(Ordering::Relaxed)
}

/// v0.6.0-R2：注入窗口分段计时槽位（微秒）。
#[cfg(any(target_arch = "aarch64", feature = "zld-debug", test))]
pub(crate) const SEG_STOP: usize = 0;
#[cfg(any(target_arch = "aarch64", feature = "zld-debug", test))]
pub(crate) const SEG_SPEC: usize = 1;
#[cfg(any(target_arch = "aarch64", feature = "zld-debug", test))]
pub(crate) const SEG_ELF: usize = 2;
#[cfg(any(target_arch = "aarch64", feature = "zld-debug", test))]
pub(crate) const SEG_BOOT: usize = 3;
#[cfg(any(target_arch = "aarch64", feature = "zld-debug", test))]
pub(crate) const SEG_TRACE: usize = 4;
#[cfg(any(target_arch = "aarch64", feature = "zld-debug", test))]
pub(crate) const SEG_UMOUNT: usize = 5;
#[cfg(any(target_arch = "aarch64", feature = "zld-debug", test))]
const SEG_COUNT: usize = 6;
#[cfg(any(feature = "zld-debug", test))]
const SEG_LABELS: [&str; SEG_COUNT] = ["stop", "spec", "elf", "boot", "trace", "umount"];

#[cfg(any(target_arch = "aarch64", feature = "zld-debug", test))]
static SEG_TOTAL_US: [AtomicU64; SEG_COUNT] = [
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
];
#[cfg(any(target_arch = "aarch64", feature = "zld-debug", test))]
static SEG_SAMPLES: [AtomicU64; SEG_COUNT] = [
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
];
/// v0.6.0-R2（Bug 2）：共享 uid=1000 被判定为空派发而放行的次数。
static UID1000_SKIP: AtomicU64 = AtomicU64::new(0);

/// 记一段注入子阶段耗时。`seg` 越界直接忽略，绝不 panic。
#[cfg(any(target_arch = "aarch64", test))]
pub(crate) fn note_inject_seg(seg: usize, elapsed_us: u64) {
    if seg >= SEG_COUNT {
        return;
    }
    SEG_TOTAL_US[seg].fetch_add(elapsed_us, Ordering::Relaxed);
    SEG_SAMPLES[seg].fetch_add(1, Ordering::Relaxed);
}

/// `inject_seg_us=stop=..,spec=..,elf=..,boot=..,trace=..,umount=..`（各自均值）。
#[cfg(any(feature = "zld-debug", test))]
pub(crate) fn inject_seg_line() -> String {
    let mut out = String::from("inject_seg_us=");
    for i in 0..SEG_COUNT {
        if i > 0 {
            out.push(',');
        }
        let n = SEG_SAMPLES[i].load(Ordering::Relaxed);
        let avg = if n == 0 { 0 } else { SEG_TOTAL_US[i].load(Ordering::Relaxed) / n };
        out.push_str(SEG_LABELS[i]);
        out.push('=');
        out.push_str(&avg.to_string());
    }
    out
}

#[cfg(any(target_arch = "aarch64", test))]
pub(crate) fn note_uid1000_skip() {
    UID1000_SKIP.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn uid1000_skip_count() -> u64 {
    UID1000_SKIP.load(Ordering::Relaxed)
}

pub(crate) fn note_umount_checked(elapsed_us: u64) {
    UMOUNT_CHECKED_COUNT.fetch_add(1, Ordering::Relaxed);
    UMOUNT_TOTAL_US.fetch_add(elapsed_us, Ordering::Relaxed);
    UMOUNT_TIMED_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// 累计微秒 / 检查次数；零检查返回 0，不做浮点除法。
pub(crate) fn umount_avg_us() -> u64 {
    let count = UMOUNT_TIMED_COUNT.load(Ordering::Relaxed);
    if count == 0 {
        return 0;
    }
    UMOUNT_TOTAL_US.load(Ordering::Relaxed) / count
}

pub(crate) fn note_umount_success(count: usize) {
    if count > 0 {
        UMOUNT_OK_COUNT.fetch_add(count, Ordering::Relaxed);
    }
}

/// v0.6.3：累计非标 debugfs 隔离卸载成功命中数（runtime_state 展示）。
pub(crate) fn note_nonstd_debugfs_umount_hits(count: usize) {
    if count > 0 {
        NONSTD_DEBUGFS_UMOUNT_HITS.fetch_add(count, Ordering::Relaxed);
    }
}

/// v0.5.4：一次 attach→detach 的注入窗口耗时，单位微秒。
pub(crate) fn note_inject_avg_us(elapsed_us: u64) {
    INJECT_TOTAL_US.fetch_add(elapsed_us, Ordering::Relaxed);
    INJECT_TIMED_COUNT.fetch_add(1, Ordering::Relaxed);
    let idx = INJECT_RING_POS.fetch_add(1, Ordering::Relaxed) % INJECT_RING_CAP;
    INJECT_RING[idx].store(elapsed_us.max(1), Ordering::Relaxed);
}

/// v0.5.5：从 20 槽环形缓冲取样本数、p50、p95；零锁读取，槽位可能被并发覆盖。
pub(crate) fn inject_percentiles3_us() -> (usize, u64, u64, u64) {
    let mut buf = [0u64; INJECT_RING_CAP];
    let mut n = 0usize;
    for slot in &INJECT_RING {
        let v = slot.load(Ordering::Relaxed);
        if v > 0 {
            buf[n] = v;
            n += 1;
        }
    }
    if n == 0 {
        return (0, 0, 0, 0);
    }
    buf[..n].sort_unstable();
    // nearest-rank: ceil(p*n) 取第 k 小（1-based），至少为第 1 个
    let rank = |p: usize| ((p * n).div_ceil(100).saturating_sub(1)).min(n - 1);
    let p50 = buf[rank(50)];
    let p95 = buf[rank(95)];
    let p99 = buf[rank(99)];
    (n, p50, p95, p99)
}

pub(crate) fn inject_avg_us() -> u64 {
    let count = INJECT_TIMED_COUNT.load(Ordering::Relaxed);
    if count == 0 {
        return 0;
    }
    INJECT_TOTAL_US.load(Ordering::Relaxed) / count
}

fn install_umount_uids(uids: Vec<i32>) -> usize {
    let n = uids.len();
    let set: HashSet<i32> = uids.into_iter().collect();
    *UMOUNT_UID_CACHE
        .get_or_init(|| Arc::new(RwLock::new(HashSet::new())))
        .write()
        .unwrap_or_else(|e| e.into_inner()) = set;
    UMOUNT_SCOPE_COUNT.store(n, Ordering::Relaxed);
    n
}

fn install_umount_excluded_uids(uids: Vec<i32>) -> usize {
    let n = uids.len();
    let set: HashSet<i32> = uids.into_iter().collect();
    *UMOUNT_EXCLUDE_UID_CACHE
        .get_or_init(|| Arc::new(RwLock::new(HashSet::new())))
        .write()
        .unwrap_or_else(|e| e.into_inner()) = set;
    UMOUNT_EXCLUDE_SCOPE_COUNT.store(n, Ordering::Relaxed);
    n
}

fn umount_has_wildcard(text: &str) -> bool {
    text.lines()
        .any(|line| line.split('#').next().unwrap_or("").trim() == "*")
}

/// 启动/热更新共用：读取 umount.list / umount_exclude.list + packages.list，
/// 分别解析成 UID 集合并刷新缓存。
pub(crate) fn refresh_umount_manifest() -> usize {
    let path = umount_list_path();
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let exclude_path = umount_exclude_list_path();
    let exclude_text = std::fs::read_to_string(&exclude_path).unwrap_or_default();
    let packages = std::fs::read_to_string(PACKAGES_LIST).unwrap_or_default();
    if umount_has_wildcard(&text) {
        warn!("umount.list 含 *，通配符不安全，已忽略");
    }
    if umount_has_wildcard(&exclude_text) {
        warn!("umount_exclude.list 含 *，通配符不安全，已忽略");
    }
    let entries = crate::umount::parse_umount_list(&text);
    let uids = crate::umount::resolve_umount_uids(&entries, &packages);
    let n = install_umount_uids(uids);
    let exclude_entries = crate::umount::parse_umount_list(&exclude_text);
    let exclude_uids = crate::umount::resolve_umount_uids(&exclude_entries, &packages);
    let exclude_n = install_umount_excluded_uids(exclude_uids);
    if n > 0 {
        info!("umount.list: scope={n} (默认关；仅显式 opt-in 的普通 App 生效)");
    } else {
        debug!("umount.list: scope=0，umount 全关");
    }
    if exclude_n > 0 {
        info!("umount_exclude.list: excluded={exclude_n} (仅 Global 模式生效)");
    } else {
        debug!("umount_exclude.list: excluded=0");
    }
    // T4：卸载作用域变化后重新编译共享策略页并原子换 fd。
    refresh_global_policy();
    n
}
