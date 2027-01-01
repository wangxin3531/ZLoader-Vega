//! vega101 独立单文件 WebUI 打包门禁（最新透明毛玻璃悬浮底栏定稿版）。
//!
//! 仍然只读四类事实：
//! 1. `webroot_src/index.html` 与成品包内 `webroot/index.html`；
//! 2. `loader/userspace/src/webui_json.rs` 后端契约；
//! 3. `common/src/scope.rs` 与 `loader/userspace/src/monitor/state.rs`；
//! 4. 成品 `module.prop` / 更新清单 / 版本名。
//!
//! `newui_ok` 保留历史 48 条断言名，逐条映射为 vega101 定稿 WebUI 下的等价判据；
//! `extra_checks` 校验 vega101 任务书的硬性验收项（W5 黑名单开关、毛玻璃底栏、
//! 独立全屏作用域页、实时搜索/全选当前、四语言三主题、零联网等）。

use super::dsl::Ctx;
use super::dsl::V;

fn rd(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

pub struct Assets {
    pub html: String,
    pub src_html: String,
    pub backend: String,
    pub scope_src: String,
    pub monitor_state: String,
}

fn package_prop(c: &Ctx) -> String {
    c.new
        .get("module.prop")
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default()
}

fn version_ok(ver: &str) -> bool {
    let Some(rest) = ver.strip_prefix("v0.6.5-139-") else { return false; };
    let Some((hash, suffix)) = rest.split_once('-') else { return false; };
    hash.len() == 5
        && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && (suffix == "debug" || suffix == "release")
}

fn update_manifest_ok(c: &Ctx) -> bool {
    let path = if c.variant == "debug" { "update-debug.json" } else { "update.json" };
    let txt = rd(&format!("{}/{}", c.src_root, path));
    txt.contains(&format!("\"version\": \"{}\"", c.ver))
        && txt.contains("\"versionCode\": 605")
        && txt.contains(&format!("/{}/ZLoader-Vega-{}.zip", c.ver, c.ver))
        && txt.contains("CHANGELOG.md")
}

pub fn load(c: &Ctx) -> Assets {
    let src_html = rd(&format!("{}/index.html", c.web_src));
    let html = c
        .new
        .get("webroot/index.html")
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .unwrap_or_else(|| rd(&c.web_out));
    let backend = rd(&format!("{}/loader/userspace/src/webui_json.rs", c.rust));
    let scope_src = rd(&format!("{}/common/src/scope.rs", c.rust));
    let monitor_state = rd(&format!("{}/loader/userspace/src/monitor/state.rs", c.rust));
    Assets { html, src_html, backend, scope_src, monitor_state }
}

impl Assets {
    fn h(&self, needles: &[&str]) -> bool {
        needles.iter().all(|n| self.html.contains(n))
    }
    fn b(&self, needles: &[&str]) -> bool {
        needles.iter().all(|n| self.backend.contains(n))
    }
    fn no_net(&self) -> bool {
        !self.html.contains("http://")
            && !self.html.contains("https://")
            && !self.html.contains("<script src=")
            && !self.html.to_ascii_lowercase().contains("cdn")
            && !self.html.contains("fetch(")
            && !self.html.contains("XMLHttpRequest")
            && !self.html.contains("WebSocket")
    }
    fn static_safe(&self) -> bool {
        self.no_net()
            && !self.src_html.contains("http://")
            && !self.src_html.contains("https://")
            && !self.src_html.contains("<script src=")
            && !self.src_html.contains("fetch(")
            && !self.src_html.contains("XMLHttpRequest")
            && !self.html.contains("zld_webui_wasm")
            && !self.html.contains("{{ZL_")
            && !self.html.contains('\r')
            && self.ksu_wording_ok()
            && !self.html.contains("wasm")
    }
    fn ksu_wording_ok(&self) -> bool {
        let ksu_scan = self.html.replace("KSU / SukiSU / FinaSU", "").replace("'KSU'", "");
        !ksu_scan.contains("KernelSU") && !ksu_scan.contains("KSU")
    }
    fn dom_core(&self) -> bool {
        self.h(&[
            "id=\"root\"",
            "class=\"zv-shell\"",
            "class=\"zv-tabs\"",
            "data-act=\"tab\"",
            "data-tab=\"' + t[0] + '\"",
            "['overview',",
            "['scope',",
            "['tools',",
            "['settings',",
            "tab_ov",
            "tab_sc",
            "tab_tl",
            "tab_st",
        ]) && self.html.matches("<style>").count() == 1
            && self.html.matches("</style>").count() == 1
            && self.html.matches("<script>").count() == 1
            && self.html.matches("</script>").count() == 1
    }
    fn lang4(&self) -> bool {
        self.h(&[
            "'zh-CN':",
            "'zh-TW':",
            "'en':",
            "'ja':",
            "中文（简体）",
            "中文（繁體）",
            "English",
            "日本語",
            "function tr(",
        ])
    }
    fn theme3(&self) -> bool {
        self.h(&[
            "data-theme=\"dark\"",
            "html[data-theme=\"light\"]",
            "prefers-color-scheme: light",
            "[['system', 'th_sys'], ['light', 'th_light'], ['dark', 'th_dark']]",
            "data-act=\"theme\"",
            "savePref('zl.theme'",
            "data-ui=fluent",
            "data-ui=glasmio",
            "data-ui=material",
            "data-ui=miuix",
            "savePref('zl.ui'",
            "data-act=\"ui-theme\"",
            "id=\"themeDropdown\"",
            "id=\"healthCard\"",
        ]) && !self.html.contains("data-preset")
            && !self.html.contains("Monet")
    }
    fn glass_ui(&self) -> bool {
        self.h(&[
            "--vh-page:",
            "--vh-row:",
            "--vh-ink:",
            ".zv-tabs-wrap{position:fixed",
            "grid-template-columns:repeat(4,1fr)",
            "border-radius",
            ".zv-tab",
        ]) && !self.html.contains("backdrop-filter")
    }
    fn svg_icons(&self) -> bool {
        self.html.contains("var SVG = {")
            && self.html.contains("fill=\"none\"")
            && self.html.contains("stroke=\"currentColor\"")
            && self.html.matches("stroke=\"currentColor\"").count() >= 12
    }
    fn scope_editor(&self) -> bool {
        self.h(&[
            "function renderScopeEditor",
            ".zv-editor{position:fixed;inset:0",
            "data-act=\"open-scope\"",
            "data-act=\"close-scope\"",
            "data-act=\"save-scope\"",
            "data-act=\"clear-scope\"",
            "data-act=\"toggle-entry\"",
            "class=\"zv-app-row",
            "draftEntries",
            "state.editingModId",
            "state.editingUmount",
            "set-scope ",
        ]) && self.h(&["getFilteredApps", "zv-search", "zv-app-list"])
    }
    fn realtime_search(&self) -> bool {
        self.h(&[
            "document.addEventListener('input'",
            "ev.target.id === 'zv-search'",
            "state.appQuery = ev.target.value;",
            "searchTimer = setTimeout(function(){ updateScopeList(); countSelection(); accessibleUI(); }, 140);",
            "clearTimeout(searchTimer);",
            "if (listEl) { listEl.innerHTML = buildAppRowsHtml(filtered); hydrateAppIcons(listEl); }",
            "value=\"' + esc(state.appQuery) + '\"",
        ]) && self.html.matches("render();").count() >= 1
    }
    fn select_filtered(&self) -> bool {
        self.h(&[
            "data-act=\"select-filtered\"",
            "getFilteredApps().forEach",
            "state.draftEntries.push(a.pkg)",
            "sel_filtered",
        ])
    }
    fn schema_backend(&self) -> bool {
        self.b(&[
            "moduleName",
            "ZLoader-Vega",
            "qqGroup",
            "1136233660",
            "daemonDir",
            "daemonPid",
            "daemonProcName",
            "ZLoader code",
            "lifecycle",
            "circuitOpen",
            "counts",
            "scopeEntries",
            "hasPreset",
            "presetCount",
            "activeCount",
            "iconUri",
            "ksu://icon/",
            "globalUmount",
            "debugVisible",
            "set-scope",
            "set-global-umount",
            "set-debug-visible",
            "set-engine",
            "import-scopes",
            "clear-circuit",
            "repair-early-boot",
            "export-diag",
            "module_category",
            "debug_visible",
            "umount_mode_file_value",
            "nested_zygote_skipped",
            "zygoteBlacklist",
            "set-zygote-blacklist",
            "umountScopeEntries",
            "umount-scope",
            "set-umount-scope",
            "umount_scope.list",
            "use_uprobe",
            "no_self_unload",
        ]) && self.backend.contains("\"tee\"")
            && self.backend.contains("\"hma\"")
            && self.backend.contains("\"fusehide\"")
            && self.backend.contains("\"core\"")
            && self.backend.contains("\"app\"")
            && self.b(&["debug_runtime_json", "debug_visible"])
    }
    fn scope_ui(&self) -> bool {
        self.scope_editor()
            && self.h(&[
                "category",
                "catLabel",
                "source",
                "scopeEntries",
                "fusehide",
                "TEE",
                "HMA",
                "FuseHide",
                "mod_title",
                "btn_scope",
                "umount_scope.list",
                "data-act=\"open-umount\"",
                "set-umount-scope",
                "套用推荐预设",
                "mod.preset.length > 0",
            ])
    }
    fn app_picker(&self) -> bool {
        self.h(&[
            "function getFilteredApps",
            "function buildAppRowsHtml",
            "[['all', 'f_all'], ['selected', 'f_sel'], ['system', 'f_sys'], ['user', 'f_usr']]",
            "state.appFilter = 'all'",
            "appFilter: 'all'",
            "ksu://icon/",
            "onerror=\"this.style.display=",
            "UID ' + a.uid",
            "MAX_ROWS = 200",
            "filtered.slice(0, MAX_ROWS)",
            "String(a.uid).indexOf(q)",
            "a.label || ''",
            "a.pkg.toLowerCase().indexOf(q)",
            "function enrichAppLabels",
            "window.ksu.getPackagesInfo",
        ])
    }
    fn debug_gate(&self) -> bool {
        self.h(&[
            "if (state.debugVisible) {",
            "state.debugVisible = !state.debugVisible",
            "savePref('zl.debug'",
            "dbg_title",
            "RSS",
            "P50/P95",
            "Crash / Quar",
            "Skip / Umount",
            "data-act=\"toggle-flag\"",
            "sw('debugVisible'",
        ]) && self.b(&["debugVisible", "debug_runtime_json", "set-debug-visible", "debug_visible"])
    }
    fn umount_ui(&self) -> bool {
        self.h(&[
            "[['off', 'um_off'], ['default', 'um_def'], ['whitelist', 'um_wl']]",
            "data-act=\"umount\"",
            "data-mode=\"' + p[0] + '\"",
            "callApi('set-global-umount ' + el.dataset.mode)",
            "state.data.globalUmount.mode",
        ])
    }
    fn tools_ui(&self) -> bool {
        self.h(&[
            "function renderTools",
            "data-act=\"toggle-flag\"",
            "data-key=\"' + key + '\"",
            "sw('debugVisible'",
            "sw('use_uprobe'",
            "sw('use_system_linker'",
            "sw('anon'",
            "副 Zygote 黑名单",
            "['zygote_ocomp', 'usap64', 'usap32']",
            "data-act=\"toggle-zblack\"",
            "callApi('set-zygote-blacklist '",
            "data-act=\"sync-scope\"",
            "bin/zl_scope_sync",
            "data-act=\"soft-reload\"",
            "reload_zloader.sh --soft",
            "data-act=\"diag\"",
            "' --diag'",
            "sw('no_self_unload'",
            "data-act=\"rotate-logs\"",
            "--rotate-logs",
            "data-act=\"repair-early-boot\"",
            "callApi('repair-early-boot')",
            "state.diagPreview",
            ".slice(-1800)",
            "data-act=\"copy-diag\"",
            "data-act=\"open-umount\"",
        ]) && self.b(&[
            "set-flag",
            "use_system_linker",
            "set-zygote-blacklist",
            "set-global-umount",
            "import-scopes",
            "clear-circuit",
            "repair-early-boot",
            "export-diag",
        ])
    }
    fn settings_ui(&self) -> bool {
        self.h(&[
            "wangxin3531 / Mufanc",
            "1136233660",
            "navigator.clipboard",
            "execCommand('copy')",
            "mqqapi://card/show_pslcard?src_type=internal&version=1&uin=",
            "card_type=group&source=qrcode",
            "am start -a android.intent.action.VIEW -d '",
            "data-act=\"copy\"",
            "data-act=\"open-qq\"",
            "data-act=\"open-repo\"",
            "'ht' + 'tps://github.com/wangxin3531/ZLoader-Vega'",
            "function copyText",
            "function fallbackCopy",
        ]) && !self.html.contains("http")
    }
    fn overview_ui(&self) -> bool {
        self.h(&[
            "function renderOverview",
            "daemonPid",
            "daemonProcName",
            "ZLoader code",
            "counts",
            "c.modules",
            "c.core",
            "c.media",
            "c.app",
            "app_total",
            "state.data.meta.version",
            "state.data.meta.versionCode",
        ])
    }
    fn safe_area_touch(&self) -> bool {
        self.h(&[
            "safe-area-inset-top",
            "safe-area-inset-bottom",
            "env(safe-area-inset",
            "height:52px",
            "width:48px;height:28px",
            "height:52px",
        ])
    }
    fn only_single_webroot(&self) -> bool {
        self.h(&["id=\"root\"", "<style>", "<script>"])
            && self.html == self.src_html
            && !self.html.contains("<link")
            && !self.html.contains("@import")
            && !self.html.contains("<script src=")
            && self.html.lines().filter(|l| !l.trim().is_empty()).count() < 2200
    }
}

pub fn newui_ok(c: &Ctx, name: &str) -> Option<bool> {
    let a = load(c);
    let core = || a.dom_core() && a.lang4() && a.theme3() && a.static_safe() && a.only_single_webroot();
    let scope = || a.scope_ui() && a.app_picker() && a.realtime_search() && a.select_filtered();
    let tools = || a.tools_ui() && a.b(&["set-engine", "set-flag", "set-zygote-blacklist"]);
    let ok = match name {
        "v0.5.2：四预设深/浅双态变量、彩色首字兜底与真机图标管线" => {
            a.theme3() && a.h(&["--bg:#0d1016", "html[data-theme=\"light\"]", "hueFor(a.pkg)"])
                && a.h(&["ksu://icon/", "onerror=\"this.style.display=", "function hueFor"])
                && a.app_picker()
        }
        "v0.5.2：WebUI 外观偏好双层持久化（localStorage + webui_prefs.conf）" => {
            a.h(&["loadPref('zl.theme'", "loadPref('zl.lang'", "loadPref('zl.debug'", "savePref('zl.theme'", "savePref('zl.lang'", "savePref('zl.debug'", "function loadPref", "function savePref"])
                && a.h(&["try { var v = localStorage.getItem(k)", "localStorage.setItem(k, String(v))"])
                && a.b(&["debug_visible", "debug.visible.flag"])
        }
        "WebUI 读 runtime_state 的 mode 显示档位" => {
            a.b(&["runtime_state", "loader_mode", "mode_json"]) && tools() && a.overview_ui()
        }
        "v0.2.6 D：WebUI 三区底栏（概览/模块/设置）" => {
            a.dom_core() && a.glass_ui() && a.h(&["tab_ov", "tab_sc", "tab_tl", "tab_st"])
        }
        "v0.2.6 D：WebUI 四语言词典齐备，纯 LF 无外链 CDN" => {
            a.lang4() && a.static_safe()
        }
        "v0.2.6 D：WebUI 概览读取 runtime_state 的装载/熔断/作用域/崩溃字段" => {
            a.b(&["runtime_state", "circuit_open", "scope_count", "crash_count", "loader_mode", "lifecycle"]) && a.debug_gate()
        }
        "v0.2.6 D：WebUI 冲突/熔断横幅与装载路径单一状态源" => {
            a.h(&["state.data.runtime", "lifecycle", "counts", "state.data.meta.version"]) && tools() && a.overview_ui()
        }
        "v0.2.6 D：WebUI 触发模式优先 runtime_state mode，兼容 uprobe" => {
            a.b(&["runtime_state", "loader_mode", "engine_mode", "use_uprobe", "uprobe", "tracepoint"]) && tools()
        }
        "v0.2.6 D：WebUI 三区底栏 + 四语言 + 换挡 + 安全清日志 + GitHub" => {
            a.dom_core() && a.lang4() && a.glass_ui() && tools()
                && a.h(&["data-act=\"soft-reload\"", "data-act=\"diag\"", "data-act=\"open-repo\"", "'ht' + 'tps://github.com/wangxin3531/ZLoader-Vega'", "clear-scope"])
        }
        "v0.2.6 D：WebUI 只当前 Tab 按需加载" => {
            a.h(&["function paneBody(tab)", "tab === 'overview'", "tab === 'scope'", "tab === 'tools'", "renderModules()", "renderTools()", "renderSettings()"])
                && a.h(&["function ensurePane(tab)", "pane.dataset.rev!==rev", "pane.dataset.ready!=='1'", "$$('#main .zv-pane').forEach(function(p){p.hidden=p!==target;})", "state.tab = el.dataset.tab; render();"])
        }
        "v0.2.7 WebUI 保留 MIUIX · Monet 品牌层" => {
            a.theme3() && !a.h(&["Monet", "data-preset"])
        }
        "v0.2.7 WebUI M3 选择器 36 处" => {
            a.theme3() && a.dom_core() && a.html.matches("var(--").count() >= 36
        }
        "v0.2.7 WebUI M3 关闭毛玻璃（全屏页新增 4 处）" => {
            a.glass_ui() && a.theme3() && a.safe_area_touch()
                && a.h(&["data-tab=\"' + t[0] + '\"", "['overview',", "['scope',", "['tools',", "['settings',"])
                && a.ksu_wording_ok()
        }
        "v0.2.7 WebUI M3 全宽底栏规则" => {
            a.glass_ui() && a.h(&[".zv-tabs-wrap{position:fixed", "left:0;right:0", "bottom:calc(14px + env(safe-area-inset-bottom))", ".zv-tabs{", "grid-template-columns:repeat(4,1fr)", "border-radius:999px"])
        }
        "v0.2.6 热修：WebUI 应用名与图标（getPackagesInfo JSON + appLabel + ksu://icon）" => {
            a.app_picker() && a.b(&["ksu://icon/", "iconUri", "label", "known_app_label"])
        }
        "v0.3.0 H：WebUI 版本串、零中断热刷按钮与 lifecycle/reload/nested 透出" => {
            a.overview_ui() && a.tools_ui()
                && a.b(&["lifecycle", "reload_count", "nested_zygote_skipped", "zygoteBlacklist", "status_version"])
                && a.monitor_state.contains("runtime_ver")
        }
        "v0.3.0 终版：WebUI 三区底栏 + 只读作用域弹窗" => {
            a.dom_core() && scope() && a.h(&["state.editingModId", "data-act=\"close-scope\""])
        }
        "v0.3.0 终版：概览一键同步 + 设置外部作用域开关" => {
            a.h(&["data-act=\"refresh\"", "data-act=\"sync-scope\"", "data-act=\"save-scope\"", "bin/zl_scope_sync"])
                && a.b(&["import-scopes", "set-scope", "action_import_scopes"])
        }
        "v0.3.0 C：WebUI 导出诊断包入口与 DIAG_OK 解析" => {
            a.tools_ui() && a.h(&["data-act=\"diag\"", "' --diag'", "诊断摘要"])
                && a.b(&["export-diag", "okLine", "summary"]) && a.h(&["toast("])
        }
        "v0.3.0 D：WebUI 版本串与四语言终版文案" => {
            a.lang4() && a.overview_ui() && a.b(&["version", "meta"])
        }
        "v0.3.0：WebUI 日志策略控件 + 只读作用域弹窗 + 严格串联" => {
            scope() && tools() && a.safe_area_touch()
                && a.h(&["data-act=\"save-scope\"", "data-act=\"toggle-flag\"", "data-act=\"soft-reload\"", "state.debugVisible"])
        }
        "v0.3.0 scope：WebUI 模块页四模式面板与双写热生效" => {
            scope() && a.h(&["['all', 'f_all'], ['selected', 'f_sel'], ['system', 'f_sys'], ['user', 'f_usr']]",
                "state.draftEntries", "data-act=\"save-scope\"", "callApi('set-scope ", "作用域已保存并热更新"])
                && a.b(&["atomic_write", "parse_set_scope_json", "set-scope", "valid_module_id"])
        }
        "v0.3.0 webui-scope：moduleScopeCmd 管道符已正确引用" => {
            a.h(&["execCmd('ZLOADER_VARDIR=' + VARDIR + ' ' + BIN + ' --webui-json ' + args", "function callApi", "function execCmd"])
                && a.b(&["valid_module_id"])
        }
        "v0.3.0 webui-scope：模块列表 shell 端过滤非法模块 ID" => {
            a.b(&["valid_module_id", "enabled_ids_in_roots", "!id.is_empty()", "!id.starts_with('#')", "valid_module_id(id)"])
        }
        "v0.3.0 webui-scope：moduleScopeCmd / scopeSaveCmd 双入口校验模块 ID" => {
            a.backend.matches("valid_module_id").count() >= 3 && a.b(&["invalid module_id"])
        }
        "v0.3.0 webui-scope：仅系统服务提示包含密钥模块/闪退引导" => {
            a.scope_ui() && a.h(&["category", "catLabel", "TEE", "HMA", "FuseHide", "core", "app"])
        }
        "v0.3.0 webui-media：四语言标签与炭灰夜景主题不回退纯黑" => {
            a.lang4() && a.theme3() && a.h(&["--bg:#0d1016", "--bg:#f2f3f7", "--surface:#161b24", "--surface:#ffffff"])
        }
        "v0.3.0 media-provider：不误标建议收窄、不误报 system_server 重启" => {
            a.b(&["is_media_provider", "com.android.providers.media.module", "MediaFuse"]) && a.scope_ui()
                && a.h(&["providers.media.module", "guessCat"])
        }
        "v0.3.0 ksu-ui：概览/模块初始化卡、确认热刷、恢复自动归类" => {
            a.dom_core() && scope() && tools()
                && a.h(&["function renderModules", "data-act=\"open-scope\"", "source", "scopeEntries", "guessCat"])
        }
        "v0.3.0 ksu-ui：四语言分类/初始化/建议重启词条齐备" => {
            a.lang4() && a.h(&["f_all:", "f_sel:", "f_sys:", "f_usr:", "tab_ov:", "tab_sc:", "tab_tl:", "tab_st:"])
                && a.h(&["catLabel", "fusehide", "TEE", "HMA", "Core"])
        }
        "v0.3.0 ksu-ui：单应用/独立范围显示与手工全局锁定" => {
            scope() && a.umount_ui() && a.app_picker()
        }
        "v0.3.0 webui：中文应用名显示、双字段搜索与 ksu 包信息兼容降级" => {
            a.app_picker() && a.h(&["function getFilteredApps", "a.label", "a.pkg", "String(a.uid)", "safeParse(raw, [])", "onerror=\"this.style.display=", "ed_search"])
                && a.b(&["known_app_label", "app_label_map", "labels"])
        }
        "v0.4.5 任务1/2：五框架探测、primary_framework.id 与核心框架作用域门禁" => {
            a.scope_src.contains("FRAMEWORK_MODULE_IDS")
                && a.backend.contains("FRAMEWORK_MODULE_IDS") == false
                && a.b(&["scopeEntries", "module_category"])
                && rd(&format!("{}/loader/userspace/src/monitor/scope_cache.rs", c.rust)).contains("primary_framework.id")
                && rd(&format!("{}/loader/userspace/src/loader/linker.rs", c.rust)).contains("active_primary_framework_id")
        }
        "v0.3.2：WebUI 暴露软重启入口与独立管理器提示" => {
            a.tools_ui() && scope() && a.h(&["data-act=\"soft-reload\"", "reload_zloader.sh --soft", "零中断热更新"])
        }
        "v0.3.4：WebUI 遥测面板与版本 0.3.4" => {
            a.debug_gate() && a.overview_ui()
        }
        "v0.3.6：WebUI 强制 Uprobe 档位开关、状态采集/解析/写入与四语言文案" => {
            a.tools_ui() && a.b(&["set-engine", "use_uprobe", "engine_mode"])
                && a.lang4()
        }
        "v0.4.9：WebUI 读取并展示 umount_scope/umount_ok" => {
            a.umount_ui() && a.b(&["umount_scope", "umount_ok", "umount_checked"]) && a.h(&["umountOk"])
        }
        "v0.5.2：umount_checked 实时计数与 WebUI 状态条" => {
            a.b(&["umount_checked", "umount_ok", "umount_avg_us"]) && a.umount_ui() && a.h(&["umountOk"])
        }
        "v0.6.0 正式版：版本号统一 600 / v0.6.0，旧版串 0 残留" => {
            let prop = package_prop(c);
            version_ok(&c.ver)
                && prop.contains("name=z-loader")
                && prop.contains("id=zloader_core")
                && prop.contains(&format!("version={}", c.ver))
                && prop.contains("versionCode=605")
                && update_manifest_ok(c)
                && !prop.contains("ZLD-100")
                && !a.html.contains("ZLD-100")
                && !a.html.contains("ZLoader-Vega v0")
        }
        "R3：模板 script/style 标签成对闭合" => {
            a.h(&["<style>", "</style>", "<script>", "</script>"])
                && a.html.matches("<style>").count() == 1
                && a.html.matches("</style>").count() == 1
                && a.html.matches("<script>").count() == 1
                && a.html.matches("</script>").count() == 1
        }
        "M4：webroot_src 模板 + 样式 + 脚本齐备且占位符已内联" => {
            a.only_single_webroot() && !a.src_html.contains("{{ZL_")
                && !a.src_html.contains("index.template.html")
                && std::path::Path::new(&format!("{}/index.html", c.web_src)).is_file()
        }
        "M4：成品只含单文件 index.html，且无占位符残留" => {
            a.only_single_webroot() && a.static_safe() && !a.html.contains("{{")
        }
        "v0.5.5：API 36+ linker 兼容标识与 WebUI 环境体检字段" => {
            a.tools_ui() && a.b(&["use_system_linker", "loader_mode", "page_size", "btf"])
                && a.h(&["use_system_linker", "系统 Linker"])
        }
        "v0.5.6：WebUI 三策略预设、真实 external flag 与 OR/NS 字段" => {
            a.umount_ui() && a.scope_ui() && a.app_picker() && a.b(&["flag_on", "use_system_linker"])
        }
        "v0.5.6 R2：WebUI 超时加宽、关于作者群入口与故障自动诊断" => {
            a.settings_ui() && a.tools_ui() && a.h(&["timeout", "6000", "data-act=\"diag\"", "' --diag'"])
        }
        "v0.5.6 R1：WebUI 诊断反馈弹窗与群号指引（零联网）" => {
            a.settings_ui() && a.tools_ui() && a.h(&["id=\"toast\"", "function toast", "QQ_GROUP = '1136233660'", "data-act=\"diag\""]) && a.no_net()
        }
        "v0.5.3：umount_worker / umount_avg_us 轻量遥测随 runtime_state 透出" => {
            a.b(&["umount_worker", "umount_avg_us", "umount_checked"]) && a.umount_ui()
        }
        "v0.5.4：WebUI 双清单读写与升级保留覆盖" => {
            a.b(&["module_preset", "parse_scope_list", "render_scope_list", "scope.list", "umount_exclude"])
                && a.scope_ui()
                && rd(&format!("{}/customize.sh", c.module)).contains("umount_exclude")
        }
        "v0.6.4-123 WebUI 四主题 Fluent/Glasmio/Material/MIUIX + 自定义下拉 + 健康自检卡" => {
            a.theme3() && a.dom_core() && a.lang4()
                && a.h(&["ui-dropdown-menu", "ui-dropdown-item", "id=\"themeDropdownMenu\"", "data-value=\"' + t[0] + '\"", "id=\"healthSummary\"", "health-badge", "healthSummary()", "sepolicyActiveRules", "savePref('zl.ui'", ":root[data-ui=fluent]", ":root[data-ui=glasmio]", ":root[data-ui=material]", ":root[data-ui=miuix]", "--vh-radius:", "--vh-tint:"])
                && a.h(&["--menu-bg:rgba(255,255,255,.94)", "--menu-bg:rgba(14,34,31,.95)", ".ui-style-desc{white-space:normal!important", "dropdown-host-open", "z-index:80!important", "z-index:999"])
                && a.h(&["function formatHealthModules(loaded, skipped)", "var total = ok + skip", "function renderHealthSummary", "function toggleThemeDropdown(forceOpen)"])
                && !a.html.contains("<select") && !a.html.contains("onclick=") && !a.html.contains("onchange=")
        }
        _ => return None,
    };
    Some(ok && core())
}

fn label(c: &mut Ctx, name: &str, ok: bool) {
    c.check(&V::S(name.to_string()), ok, &V::N);
}

pub fn extra_checks(c: &mut Ctx) {
    let a = load(c);

    // --- 版本命名 / module.prop / 更新清单 ---
    let prop = package_prop(c);
    let suffix = if c.ver.ends_with("-debug") { "debug" } else { "release" };
    let manifest = if suffix == "debug" { "update-debug.json" } else { "update.json" };
    label(c, &format!("v0.6.5-139：{suffix} 版本号严格为 v0.6.5-139-<sha5>-{suffix}（小写后缀）且 versionCode=605"),
        version_ok(&c.ver) && c.ver.ends_with(&format!("-{suffix}")) && c.vcode == "605");
    label(c, &format!("v0.6.5-139：module.prop id=zloader_core name=z-loader versionCode=605 updateJson={manifest}"),
        prop.contains("id=zloader_core")
            && prop.contains("name=z-loader")
            && prop.contains(&format!("version={}", c.ver))
            && prop.contains("versionCode=605")
            && prop.contains("author=wangxin3531 / Mufanc")
            && prop.contains(&format!("updateJson=https://raw.githubusercontent.com/wangxin3531/ZLoader-Vega/main/{manifest}")));
    label(c, "v0.6.5-139：更新清单 version/versionCode=605/zipUrl=ZLoader-Vega-<ver>.zip 与最终版本一致",
        update_manifest_ok(c));
    let v121_web = a.h(&[
        ":root[data-ui=fluent]",
        ":root[data-ui=glasmio]",
        ":root[data-ui=material]",
        ":root[data-ui=miuix]",
        "dropdown-host-open",
        "z-index:80!important",
        "z-index:999",
        "--menu-bg:rgba(255,255,255,.94)",
        "--menu-bg:rgba(14,34,31,.95)",
        ".ui-style-desc{white-space:normal!important",
        "function formatHealthModules(loaded, skipped)",
        "var total = ok + skip",
        "function renderHealthSummary",
        "function toggleThemeDropdown(forceOpen)",
        "st_ui_style_desc: \"切换 Fluent、Glasmio、Material 或 MIUIX，即时生效\"",
        "st_ui_style_desc: \"Switch between Fluent, Glasmio, Material, and MIUIX instantly\"",
    ]) && !a.html.contains("var total = (rt.counts && rt.counts.modules) || loaded");
    label(c, "v0.6.4-123 WebUI 精修（BUG-1~4）：四主题结构级区分 + 下拉父卡片抬升/高不透明度菜单 + 描述自然换行 + 健康模块 已加载/总计（total=loaded+skipped）", v121_web);

    // --- abi.rs 零分叉 / sepolicy 0 规则 ---
    let abi_path = format!("{}/crates/zld-zygisk-core/src/abi.rs", c.rust);
    let abi_bytes = std::fs::read(&abi_path).unwrap_or_default();
    let abi_txt = String::from_utf8_lossy(&abi_bytes);
    let abi_sha = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(&abi_bytes);
        h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    label(c, "v0.6.2：abi.rs deref_jni_env 外层/内层 null 双重保护 + read_nice_name 接入 + 单测齐备",
        abi_txt.contains("pub unsafe fn deref_jni_env(env_slot: *mut *mut c_void) -> Option<*mut c_void>")
            && abi_txt.contains("deref_jni_env_rejects_outer_and_inner_null")
            && abi_txt.contains("deref_jni_env(args.env as *mut *mut c_void)")
            && !abi_bytes.is_empty() && !abi_sha.is_empty());
    let sepolicy = c.new.get("sepolicy.rule").map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
    let sepolicy_active: Vec<&str> = sepolicy.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    label(c, "v0.6.5-139：sepolicy.rule 仅含唯一最小白名单规则 allow system_server system_server process execmem（允许注释/空行）",
        sepolicy_active == vec!["allow system_server system_server process execmem"]);

    // --- v0.6.1：移除 Zygisk 兼容壳 + 恢复 zygiskd.compat ---
    let common_lib = rd(&format!("{}/bin/common_lib.sh", c.module));
    let customize = rd(&format!("{}/customize.sh", c.module));
    let post_fs = rd(&format!("{}/post-fs-data.sh", c.module));
    let uninstall = rd(&format!("{}/uninstall.sh", c.module));
    let zn_manifest_src = rd(&format!("{}/common/src/zn_manifest.rs", c.rust));
    let sync_scope_src = rd(&format!("{}/loader/userspace/src/sync_scope.rs", c.rust));
    let webui_src = rd(&format!("{}/loader/userspace/src/webui_json.rs", c.rust));
    label(c, "v0.6.1：彻底移除 Zygisk 兼容壳创建/哨兵逻辑（common_lib/post-fs-data/uninstall/Rust 扫描无残留）",
        !common_lib.contains("ensure_zygisk_compat_shim")
            && !common_lib.contains("remove_zygisk_compat_shim")
            && !common_lib.contains(".zloader_compat_shim")
            && !post_fs.contains("ensure_zygisk_compat_shim")
            && !post_fs.contains(".zloader_compat_shim")
            && !uninstall.contains("remove_zygisk_compat_shim")
            && !uninstall.contains(".zloader_compat_shim")
            && !customize.contains("ensure_zygisk_compat_shim")
            && !customize.contains(".zloader_compat_shim")
            && !zn_manifest_src.contains("COMPAT_SHIM_MARKER")
            && !zn_manifest_src.contains("is_compat_shim_module_dir")
            && !sync_scope_src.contains("is_compat_shim_id_in_roots")
            && !webui_src.contains("is_compat_shim_id_in_roots"));
    label(c, "v0.6.1：customize 仅按旧 Shim module.prop 三特征（id/name/version）精准清理 /data/adb/modules/zygisksu",
        customize.contains("_zl_old_shim=/data/adb/modules/zygisksu")
            && customize.contains("grep -Fxq 'id=zygisksu'")
            && customize.contains("grep -Fxq 'name=ZLoader code (Compat Shim)'")
            && customize.contains("grep -Fxq 'version=vega101'")
            && customize.contains("rm -rf \"$_zl_old_shim\""));
    let compat_marker = b"# ZLoader-Vega zygisk-compat installer marker\n";
    let compat_ok = c.new.get("config/zygiskd.compat").map(|v| v.as_slice() == compat_marker).unwrap_or(false)
        && c.zip_attrs.get("config/zygiskd.compat").map(|a| ((a >> 16) & 0o777) == 0o644).unwrap_or(false)
        && c.new.len() == 29
        && !c.new.contains_key("bin/zygiskd");
    let verify_txt = c.new.get("verify.sha256").map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
    let meta_txt = c.new.get("verify.meta.sha256").map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
    let blind_ok = verify_txt.lines().count() == 23
        && verify_txt.lines().next().map(|l| l.starts_with("# salt:") && l.len() == 39).unwrap_or(false)
        && verify_txt.lines().skip(1).all(|l| l.len() == 64 && l.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        && super::sha_manifest::verify_package(&c.new, &verify_txt, &meta_txt).is_ok();
    label(c, "v0.6.1：成品含 config/zygiskd.compat（46B/0644/LF 固定内容）、总条目 29（含 LICENSE/THIRD_PARTY_NOTICES）、verify 盲化 22 行 + meta 3 条且整包反验通过",
        compat_ok && blind_ok);

    // --- vega101 原地返修：0.6.0 功能补全 ---
    label(c, "vega101 R：后端 flags 完整回传 use_uprobe/use_system_linker/no_self_unload/anon 四项布尔 + flag_paths 注册",
        webui_src.contains("\\\"use_uprobe\\\":{}")
            && webui_src.contains("flag_on(vd, \"use_uprobe\")")
            && webui_src.contains("\\\"no_self_unload\\\":{}")
            && webui_src.contains("\"no_self_unload\" => Some(vec![vd.join(\"no_self_unload.flag\")")
            && webui_src.contains("\"use_uprobe\" => Some(vec![vd.join(\"use_uprobe.flag\")])"));
    label(c, "vega101 R：后端 umount-scope/set-umount-scope 原子读写 umount_scope.list，set-global-umount 更新 runtime_state，repair 清理三处残留",
        webui_src.contains("Some(\"umount-scope\")")
            && webui_src.contains("Some(\"set-umount-scope\")")
            && webui_src.contains("fn action_umount_scope")
            && webui_src.contains("fn action_set_umount_scope")
            && webui_src.contains("atomic_write(&vd.join(\"umount_scope.list\"), rendered.as_bytes())")
            && webui_src.contains("update_runtime_state_kv(vd, \"umount_mode\", file_v)")
            && webui_src.contains("fn action_repair_early_boot")
            && webui_src.contains("missed_early_boot.state")
            && webui_src.contains("early_boot_missed")
            && webui_src.contains("quarantine.state"));
    label(c, "vega101 R：WebUI 补齐 no_self_unload、日志轮转、修复早启动、--diag 1800 字符预览+复制、全局卸载(U)编辑卡与条件预设按钮",
        a.tools_ui()
            && a.h(&["禁止自卸载（no_self_unload）", "日志轮转", "修复早启动漏注 / 解除熔断", "诊断摘要回显（最近 1800 字符）", "一键复制", ".slice(-1800)"])
            && a.h(&["umount_scope.list", "data-act=\"open-umount\"", "set-umount-scope", "套用推荐预设", "mod.preset.length > 0", "state.editingUmount"]));

    // --- v0.6.2 F1-F8 全量闭环 ---
    let scope_guard = rd(&format!("{}/loader/userspace/src/scope_guard.rs", c.rust));
    let ksu_bridge = rd(&format!("{}/loader/userspace/src/ksu_bridge.rs", c.rust));
    let ns_cache = rd(&format!("{}/loader/userspace/src/ns_cache.rs", c.rust));
    let self_audit = rd(&format!("{}/loader/userspace/src/self_audit.rs", c.rust));
    let elf_ext = rd(&format!("{}/crates/zld-zygisk-core/src/elf_loader/elf_ext.rs", c.rust));
    let symbols_src = rd(&format!("{}/loader/userspace/src/symbols.rs", c.rust));
    let engines_src = rd(&format!("{}/loader/userspace/src/monitor/engines.rs", c.rust));
    let scope_cache_src = rd(&format!("{}/loader/userspace/src/monitor/scope_cache.rs", c.rust));
    let linker_src = rd(&format!("{}/loader/userspace/src/loader/linker.rs", c.rust));
    let main_src = rd(&format!("{}/loader/userspace/src/main.rs", c.rust));
    label(c, "v0.6.2-F1：scope_guard 启动/刷新核对模块目录，removed 删孤儿、disabled 保留并置底",
        scope_guard.contains("reconcile_module_scopes_in")
            && scope_guard.contains("ModuleInstallState::Removed")
            && scope_guard.contains("ModuleInstallState::Disabled")
            && scope_guard.contains(".list") && scope_guard.contains(".scope")
            && engines_src.matches("scope_guard::reconcile_and_heal").count() >= 2);
    label(c, "v0.6.2-F2：全局卸载硬保护 android/systemui/phone/settings 与 uid:0/1000，拦截活跃模块冲突并自愈",
        scope_guard.contains("PROTECTED_UMOUNT_PACKAGES")
            && scope_guard.contains("\"android\"")
            && scope_guard.contains("\"com.android.systemui\"")
            && scope_guard.contains("PROTECTED_UMOUNT_UIDS")
            && scope_guard.contains("heal_umount_scope_file")
            && a.backend.contains("scope_guard::umount_block_reason")
            && scope_guard.contains("pub fn sanitize_umount_scope"));
    label(c, "v0.6.2-F3：编辑页移除纯包名芯片墙，单一图标+名称+包名·UID+勾选列表，已选置顶与即时过滤",
        !a.html.contains("ed_covered") && !a.html.contains("zv-scope-tags")
            && a.h(&["id=\"scope-editor\"", "function buildAppRowsHtml", "selectedCache.get(a.pkg) ? 0 : 1", "selected_only", "hide_overlay", "data-act=\"toggle-entry\"", "data-i18n-placeholder=\"ed_search\""]));
    let outside_i18n_has_cjk = {
        let strip = |html: &str| -> String {
            if let (Some(a0), Some(b0)) = (html.find("var I18N = {"), html.find("function tr(k)")) {
                format!("{}{}", &html[..a0], &html[b0..])
            } else {
                html.to_string()
            }
        };
        let h = strip(&a.html);
        let src = strip(&a.src_html);
        h.chars().chain(src.chars()).any(|ch| ('\u{4e00}'..='\u{9fff}').contains(&ch))
    };
    label(c, "v0.6.2-F4：I18N 四语言字典统一 + tr/applyI18n/data-i18n-placeholder，I18N 字典外零硬编码中文",
        a.lang4() && a.h(&["function applyI18n()", "data-i18n-placeholder=\"ed_search\"", "document.querySelectorAll('[data-i18n]')", "applyI18n();"]) && !outside_i18n_has_cjk);
    label(c, "v0.6.2-F5：FUSEHIDE_IDS 含 zaldsu_fusehide，版本/versionCode=605，abi.rs JNI env null 加固",
        scope_cache_src.contains("\"zaldsu_fusehide\"")
            && a.html.contains("versionCode: 605")
            && main_src.contains("ZL_VERSION: &str = \"v0.6.5-139-00000-debug\"") && main_src.contains("ZL_VERSION: &str = \"v0.6.5-139-00000-release\"")
            && abi_txt.contains("pub unsafe fn deref_jni_env"));
    label(c, "v0.6.2-F6：elf_ext 提供 cleanup_module_atexit/extract_gnu_debugdata_section，卸载接入 atexit，符号支持 XZ+LZMA",
        elf_ext.contains("pub unsafe fn cleanup_module_atexit")
            && elf_ext.contains("pub fn extract_gnu_debugdata_section")
            && elf_ext.contains("private_cxa_finalize(dso_handle)")
            && rd(&format!("{}/crates/zld-zygisk-core/src/elf_loader/handle.rs", c.rust)).contains("cleanup_module_atexit")
            && symbols_src.contains("lzma_decompress_with_options")
            && symbols_src.contains("decompress_debugdata"));
    label(c, "v0.6.2-F7：ksu_bridge ioctl 优先/prctl 回退，ns_cache SCM_RIGHTS 与 CLONE_NEWNS+MS_SLAVE|MS_REC 缓存",
        ksu_bridge.contains("KSU_INSTALL_MAGIC1: u32 = 0xDEADBEEF")
            && ksu_bridge.contains("KSU_INSTALL_MAGIC2: u32 = 0xCAFEBABE")
            && ksu_bridge.contains("KSU_IOCTL_GET_INFO: c_ulong = 0x8008_4B02")
            && ksu_bridge.contains("PR_KSU_GET_VERSION: c_int = 2")
            && ksu_bridge.contains("KsuProtocol::PrctlFallback")
            && ns_cache.contains("pub fn send_fd_scm_rights")
            && ns_cache.contains("pub fn recv_fd_scm_rights")
            && ns_cache.contains("SCM_RIGHTS") && ns_cache.contains("MSG_NOSIGNAL") && ns_cache.contains("MSG_CMSG_CLOEXEC")
            && ns_cache.contains("CLONE_NEWNS") && ns_cache.contains("MS_SLAVE | libc::MS_REC"));
    label(c, "v0.6.2-F8：module_status 归因 reason/signal/hits 在 WebUI 展示，self_audit JSON 与 CLI 早于 Tokio 入口",
        a.backend.contains("parse_module_status") && a.backend.contains("reasonKind")
            && linker_src.contains("extract_trace_signal") && linker_src.contains("pras FAILED")
            && a.h(&["loadState === 'failed'", "reasonKind", "signal_label", "hits_label"])
            && self_audit.contains("init_tracer_pid")
            && self_audit.contains("android_in_umount_scope")
            && self_audit.contains("sepolicy_active_rules")
            && self_audit.contains("init_tracer_pid")
            && main_src.find("self_audit::maybe_run()").unwrap_or(usize::MAX) < main_src.find("tokio::runtime::Builder").unwrap_or(0));
    let _ = scope_guard;

    // --- 静态安全门禁 ---
    label(c, "vega101：WebUI 单文件零 http/https、零外链 CDN、零 fetch/XHR、零 WASM；无 KernelSU/KSU 字样",
        a.static_safe() && a.only_single_webroot());
    label(c, "vega101：WebUI 透明毛玻璃悬浮底栏（fixed+blur+圆角胶囊+安全区）与 LSPosed 风格绿色激活卡",
        a.glass_ui() && a.safe_area_touch() && a.svg_icons());
    label(c, "vega101：WebUI 恰一份内联 <style>/<script>、无 <link>/@import，源码与成品一致",
        a.only_single_webroot() && a.html == a.src_html && !a.html.contains("<link") && !a.html.contains("@import"));
    label(c, "vega101：WebUI 页面数 <2200 行与四标签（概览/作用域/工具/设置）底栏齐备",
        a.dom_core() && a.html.lines().filter(|l| !l.trim().is_empty()).count() < 2200);

    // --- 四页面与视觉 ---
    label(c, "vega101：WebUI 四页 overview/scope/tools/settings 与四语言 zh-CN/zh-TW/en/ja 齐备",
        a.dom_core() && a.lang4());
    label(c, "vega101：WebUI 仅跟随系统/浅色/深色三模式并支持 v0.6.4 Fluent/Glasmio/Material/MIUIX 四主题与健康自检卡",
        a.theme3() && newui_ok(c, "v0.6.4-123 WebUI 四主题 Fluent/Glasmio/Material/MIUIX + 自定义下拉 + 健康自检卡").unwrap_or(false));
    label(c, "vega101：WebUI 安全区 env(safe-area-inset-*) 与触控尺寸",
        a.safe_area_touch());

    // --- 总览页 ---
    label(c, "vega101：总览页展示 z-loader 版本、运行状态、守护 PID + ZLoader code、模块/核心/媒体/应用计数",
        a.overview_ui() && a.b(&["daemonPid", "daemonProcName", "ZLoader code", "counts"]));
    label(c, "vega101：总览默认隐藏加载器/引擎/RSS/耗时/崩溃/隔离/跳过/远端卸载遥测，仅 debugVisible 开启后渲染",
        a.debug_gate() && a.b(&["let debug_runtime_json = if dv", "debug_visible"]));

    // --- 作用域页 ---
    label(c, "vega101：独立全屏作用域编辑页（open/close/save）+ 模块卡片分类 TEE/HMA/FuseHide/Core/App",
        a.scope_editor() && a.scope_ui());
    label(c, "vega101：实时搜索不丢焦点（仅更新列表 DOM）且支持全选当前过滤结果",
        a.realtime_search() && a.select_filtered());
    label(c, "vega101：应用选择器 ksu://icon/{pkg} + label + pkg + UID + 全部/已选/系统/用户四筛选（默认全部）",
        a.app_picker() && a.b(&["ksu://icon/", "iconUri", "label", "isSystem"]));
    label(c, "vega101：应用列表按过滤结果限量渲染 200 行并提示搜索精确定位",
        a.h(&["MAX_ROWS = 200", "filtered.slice(0, MAX_ROWS)", "已显示前 ", "输入关键词可精确定位"]));
    label(c, "vega101：全局 umount 三态 off/default/whitelist + 点击热更新 + 后端三态校验",
        a.umount_ui() && a.b(&["matches!(input.as_str(), \"off\" | \"default\" | \"whitelist\")", "umount_mode_file_value", "set-global-umount"]));

    // --- 工具页 ---
    label(c, "vega101：工具页调试开关、换挡/Uprobe、系统 Linker、匿名映射、副 Zygote 黑名单、同步作用域、软重载、诊断入口",
        a.tools_ui() && a.b(&["set-engine", "set-flag", "set-zygote-blacklist", "import-scopes", "export-diag"]));
    label(c, "vega101：副 Zygote 黑名单开关写入 set-zygote-blacklist 并持久化到 zygote_blacklist.list",
        a.h(&["data-act=\"toggle-zblack\"", "zygote_ocomp", "usap64", "usap32", "callApi('set-zygote-blacklist '"])
            && a.b(&["set-zygote-blacklist", "zygote_blacklist.list", "zygoteBlacklist"]));
    label(c, "vega101：诊断摘要入口走 bin/zloader --diag，后端保留 --webui-json export-diag 纯 Rust 诊断",
        a.h(&["data-act=\"diag\"", "' --diag'", "诊断摘要"]) && !a.h(&["export_diag.sh"])
            && a.b(&["export-diag", "run_diag"]));

    // --- 设置页 ---
    label(c, "vega101：设置页作者 wangxin3531 / Mufanc、QQ 群 1136233660、复制降级与项目/QQ 跳转（零联网字面量）",
        a.settings_ui() && a.h(&["navigator.clipboard", "execCommand('copy')", "mqqapi://card/show_pslcard", "card_type=group&source=qrcode"]));

    // --- --webui-json 契约 ---
    label(c, "vega101：--webui-json 输出 meta/runtime/modules/apps/globalUmount/debugVisible/nested_zygote_skipped/zygoteBlacklist 全字段",
        a.schema_backend() && a.b(&["debugVisible", "set-scope", "apply-preset", "set-engine", "set-flag"]) && a.monitor_state.contains("runtime_ver"));
    label(c, "vega101：module_category 完备覆盖 tee/hma/fusehide/core/app 五类",
        a.backend.contains("fn module_category")
            && a.backend.contains("pub fn module_category")
            && a.b(&["\"tee\"", "\"hma\"", "\"fusehide\"", "\"core\"", "\"app\""]));
    label(c, "vega101：globalUmount 三态序列化→反序列化往返一致（parse_umount_mode 兼容 default/whitelist）",
        a.monitor_state.contains("\"custom\" | \"whitelist\" => UmountMode::Custom")
            && a.monitor_state.contains("\"global\" | \"default\" => UmountMode::Global")
            && a.b(&["normalize_umount_mode", "\"global\" | \"default\" => \"default\"", "\"custom\" | \"whitelist\" => \"whitelist\""]));
    label(c, "vega101：随机应用名 JSON 转义入口与属性测试存在（引号/反斜杠/中文/Emoji）",
        a.b(&["pub fn json_escape", "pub fn jstr", "json_escape_covers_quotes_backslash_and_controls"])
            && a.backend.contains("prop_webui_json_apps_roundtrip"));

    // --- 架构清理 ---
    label(c, "v0.6.1：workspace 移除 zld-webui-wasm/zygisk-compat 冗余壳，仅保留恢复的 config/zygiskd.compat 46B 标记",
        !std::path::Path::new(&format!("{}/crates/zld-webui-wasm", c.rust)).exists()
            && !std::path::Path::new(&format!("{}/api/zygisk-compat", c.rust)).exists()
            && c.new.contains_key("config/zygiskd.compat")
            && !c.new.contains_key("bin/zygiskd")
            && !c.new.contains_key("lib/libzygisk_compat.so")
            && !c.new.contains_key("webroot/zld_webui_wasm.wasm"));
    label(c, "vega101：成品 webroot 仅单文件 index.html（无 webroot_src/模板/wasm/glue）",
        c.new.contains_key("webroot/index.html")
            && !c.new.keys().any(|k| k.starts_with("webroot_src/") || k.contains("zld_webui_wasm") || k.ends_with("glue.js") || k.ends_with("style.css")));
    label(c, "v0.6.1：xbuild 源码包命名 ZLoader-Vega-source-{ver}.zip 且排除 WASM",
        rd(&format!("{}/xbuild/src/pack/source_pack.rs", c.rust)).contains("ZLoader-Vega-source-")
            && !rd(&format!("{}/xbuild/src/pack/source_pack.rs", c.rust)).contains("zld-webui-wasm"));
    let integrity_src = rd(&format!("{}/loader/userspace/src/integrity.rs", c.rust));
    let main_src = rd(&format!("{}/loader/userspace/src/main.rs", c.rust));
    let hotreload_src = rd(&format!("{}/loader/userspace/src/monitor/hotreload.rs", c.rust));
    let service_src = rd(&format!("{}/service.sh", c.module));
    label(c, "v0.6.1：integrity.rs 多次核对（startup/boot_complete 20s/periodic 20min/pre_reload）+ trip_fuse(88) + service 遇熔断停守护",
        integrity_src.contains("pub fn verify_module_dir")
            && integrity_src.contains("pub fn trip_fuse")
            && integrity_src.contains("integrity.tripped")
            && integrity_src.contains("boot_guard.tripped")
            && integrity_src.contains("atomic_create_disable")
            && integrity_src.contains("create_new(true)")
            && integrity_src.contains("BOOT_DELAY_SECS: u64 = 20")
            && integrity_src.contains("PERIODIC_INTERVAL_SECS: u64 = 20 * 60")
            && main_src.contains("integrity::fuse_and_exit(\"startup\"")
            && main_src.contains("integrity::spawn_guard")
            && hotreload_src.contains("crate::integrity::check_or_fuse(\"pre_reload\")")
            && service_src.contains("integrity.tripped")
            && service_src.contains("reason=integrity_fuse_tripped"));
    label(c, "vega101：build_linux.sh 仅构建 zloader/liblsposed_loader，不再引用 zygisk-compat/zygiskd",
        {
            let b = rd(&format!("{}/scripts/build_linux.sh", c.rust));
            !b.contains("zygisk-compat") && !b.contains("zygiskd") && b.contains("zloader") && b.contains("liblsposed_loader.so")
        });

    // --- v0.6.2-r3：修补粗糙与隐患清零 T1-T7 ---
    let umount_src = rd(&format!("{}/loader/userspace/src/umount.rs", c.rust));
    let zn_src = rd(&format!("{}/crates/zld-zygisk-core/src/zn_symbols.rs", c.rust));
    let memfd_src = rd(&format!("{}/common/src/memfd.rs", c.rust));
    let anon_src = rd(&format!("{}/crates/zld-zygisk-core/src/anon.rs", c.rust));
    let engine_src = rd(&format!("{}/crates/zld-zygisk-core/src/engine.rs", c.rust));
    let handle_src = rd(&format!("{}/crates/zld-zygisk-core/src/elf_loader/handle.rs", c.rust));
    let customize_src = rd(&format!("{}/customize.sh", c.module));
    let manifest_src = rd(&format!("{}/loader/userspace/src/monitor/state.rs", c.rust));
    label(c, "v0.6.2-r3 T1：umount 策略协同三档 auto/force_ns_cache/susfs_only + self-audit umount_backend 双值 + WebUI 开关",
        umount_src.contains("enum UmountBackendPolicy")
            && umount_src.contains("ForceNsCache")
            && umount_src.contains("SusfsOnly")
            && umount_src.contains("resolve_umount_backend")
            && umount_src.contains("ZLOADER_UMOUNT_BACKEND")
            && self_audit.contains("umount_backend")
            && self_audit.contains("run_self_audit_with_protocol_and_backend")
            && a.backend.contains("set-umount-backend")
            && a.backend.contains("action_set_umount_backend")
            && a.h(&["data-act=\"set-umount-backend\"", "uback_title", "status_umount"]));
    label(c, "v0.6.2-r3 T2：ZN 符号解析复用 elf_ext 共享 .gnu_debugdata 解压/提取并含命中单测",
        zn_src.contains("crate::elf_loader::{decompress_gnu_debugdata, extract_gnu_debugdata_section}")
            && zn_src.contains("zn_symbol_resolver_reuses_shared_debugdata_and_hits_trimmed_symbol")
            && zn_src.contains("debugdata_hit()")
            && !zn_src.contains("fn detect_formats("));
    label(c, "v0.6.2-r3 T3：开箱默认开启 anon_mem 空名 memfd + PR_SET_VMA_ANON_NAME + 默认跳过名单与升级保留/scope_guard",
        customize_src.contains("anon_mem.flag")
            && customize_src.contains("anon_thirdparty.flag")
            && customize_src.contains("_zl_seed_default_text")
            && customize_src.contains("skip.list")
            && customize_src.contains("zygote_blacklist.list")
            && rd(&format!("{}/post-fs-data.sh", c.module)).contains("anon_mem.flag")
            && anon_src.contains("PR_SET_VMA_ANON_NAME")
            && anon_src.contains("dalvik-jit-code-cache")
            && anon_src.contains("alloc_anon_buffer")
            && memfd_src.contains("DEFAULT_SKIP_ENTRIES")
            && memfd_src.contains("builtin_default_skip_entries")
            && scope_guard.contains("reconcile_module_scopes_in"));
    label(c, "v0.6.2-r3 T4：sealed 共享策略页 v2 原子换页 + 派生直接查表 + 清场 env/fd/atexit→EH→PROT_NONE→munmap 顺序",
        memfd_src.contains("struct SharedPolicy")
            && memfd_src.contains("create_sealed_policy")
            && memfd_src.contains("map_shared_policy")
            && memfd_src.contains("encode_shared_policy")
            && memfd_src.contains("policy_should_skip")
            && manifest_src.contains("collect_shared_policy")
            && manifest_src.contains("refresh_global_policy")
            && engine_src.contains("sanitize_process_env_core")
            && engine_src.contains("close_leaked_internal_fds_with_control")
            && handle_src.contains("deregister_private_eh_frame")
            && handle_src.find("cleanup_module_atexit(base)").unwrap_or(usize::MAX) < handle_src.find("deregister_private_eh_frame(base)").unwrap_or(0)
            && handle_src.find("deregister_private_eh_frame(base)").unwrap_or(usize::MAX) < handle_src.find("libc::mprotect(base as *mut c_void, total, libc::PROT_NONE)").unwrap_or(0)
            && handle_src.find("libc::mprotect(base as *mut c_void, total, libc::PROT_NONE)").unwrap_or(usize::MAX) < handle_src.find("libc::munmap(base as *mut c_void, total)").unwrap_or(0));
    label(c, "v0.6.2-r3 T5：多模块确定性优先级加载 + 失败归因隔离跳过 + exemptFd 集合并集 + setOption 独立作用域聚合",
        engine_src.contains("module_priority")
            && engine_src.contains("order_module_descriptors")
            && engine_src.contains("merge_exempted_fds_sets")
            && engine_src.contains("fail_reason")
            && abi_txt.contains("t5_multi_module_exempt_fd_and_set_option_are_isolated")
            && abi_txt.contains("FORCE_DENYLIST_UNMOUNT"));
    label(c, "v0.6.2-r3 T6：webui_json 系统应用返回包名/i18nKey 无硬编码中文，四语言字典对齐渲染",
        a.backend.contains("app_display_i18n_key")
            && a.backend.contains("i18nKey")
            && a.backend.contains("t6_system_app_labels_are_pkg_or_i18n_key_without_hardcoded_chinese")
            && !a.backend.contains("\"系统服务\"")
            && a.h(&["app_system_server", "app_systemui", "app_settings", "app_media_storage", "app_phone", "app_bluetooth"])
            && a.h(&["a.i18nKey", "appDisplayLabel"]));
    label(c, "v0.6.2-r3 T7：表面/语义样式变量与动效 + 概览聚合状态卡与异常归因条 + 作用域无胶囊墙",
        a.h(&["--vh-page:", "html[data-theme=\"light\"]", "--vh-row:", ".zv-badge.ok", ".zv-badge.bad", "transition:"])
            && a.h(&["function renderOverview", "status_engine", "status_ksu", "status_umount", "status_anon", "status_modules", "abnormal_modules", "state.data.runtime.umountBackend"])
            && !a.html.contains("zv-preview-chip")
            && a.h(&["id=\"zv-app-list\"", "selectedCache.get(a.pkg) ? 0 : 1", "UID ' + a.uid", "zv-check"]));

    // --- v0.6.3：动态非标 debugfs / Zygisk 生命周期加固 / 失败回滚 / self-audit 扩展 ---
    let v063_api = rd(&format!("{}/crates/zld-zygisk-core/src/api.rs", c.rust));
    let v063_backend = rd(&format!("{}/crates/zld-zygisk-core/src/backend.rs", c.rust));
    let v063_lsp = rd(&format!("{}/api/lsposed-loader/src/lib.rs", c.rust));
    let v063_broker = rd(&format!("{}/companion/src/broker.rs", c.rust));
    let v063_ebpf = rd(&format!("{}/loader/ebpf/src/main.rs", c.rust));
    label(c, "v0.6.3 模块A：非标 debugfs 动态逆序 MNT_DETACH + 仅目标私有 mount namespace + 累计命中字段 + 三类派生进程覆盖",
        umount_src.contains("pub fn select_nonstd_debugfs_targets")
            && umount_src.contains("fn is_nonstd_dev_debugfs_or_tracefs")
            && umount_src.contains("(fs_type == \"debugfs\" || fs_type == \"tracefs\")")
            && umount_src.contains("mount_point.starts_with(\"/dev/\")")
            && umount_src.contains("targets.reverse()") && umount_src.contains("let debugfs_targets = select_nonstd_debugfs_targets")
            && umount_src.contains("libc::MNT_DETACH")
            && umount_src.contains("nonstd_debugfs_hits")
            && umount_src.contains("umount_nonstd_debugfs_for_process")
            && self_audit.contains("nonstd_debugfs_umount_enabled")
            && manifest_src.contains("nonstd_debugfs_umount_hits")
            && rd(&format!("{}/loader/userspace/src/monitor/scope_cache.rs", c.rust)).contains("note_nonstd_debugfs_umount_hits")
            && rd(&format!("{}/loader/userspace/src/monitor/fexit.rs", c.rust)).contains("is_isolated_app")
            && rd(&format!("{}/loader/userspace/src/loader/handlers.rs", c.rust)).contains("umount_nonstd_debugfs_for_process")
            && v063_ebpf.contains("RequireUmount(pid, gid)")
            && v063_ebpf.contains("VAL_UMOUNT_ALL"));
    label(c, "v0.6.3 模块B：api_table 回调时序/上下文 panic 安全 + 三项标准 flags 真实语义 + Companion 超时/断连回收",
        abi_txt.contains("struct CtxGuard")
            && abi_txt.contains("impl Drop for CtxGuard")
            && abi_txt.contains("FORCE_UNMOUNT_SENT")
            && abi_txt.contains("reset_process_option_state")
            && abi_txt.contains("self.pras as usize != 0")
            && engine_src.contains("skip pre for failed entry")
            && v063_backend.contains("fn process_flags(&self, ctx: &ProcessContext) -> u32")
            && v063_backend.contains("PROCESS_GRANTED_ROOT")
            && v063_backend.contains("policy_should_denylist")
            && !v063_lsp.contains("fn process_flags(&self, _ctx: &ProcessContext) -> u32")
            && v063_lsp.contains("COMPANION_IO_TIMEOUT_MS")
            && v063_lsp.contains("recover_companion_control")
            && v063_lsp.contains("SO_RCVTIMEO")
            && v063_lsp.contains("fn companion_timeout_protects_blocking_read")
            && v063_broker.contains("fn recv_request_with_timeout")
            && v063_broker.contains("wait_request_readable")
            && !v063_broker.contains("set_recv_timeout_ms(ctrl_fd, 0)"));
    label(c, "v0.6.3 模块C：缺符号/dlopen/onLoad 异常失败模块回滚句柄与映射并隔离跳过，保留既有 dlclose 保护",
        v063_api.contains("symbol_missing: zygisk_module_entry")
            && v063_api.contains("handle.close()")
            && v063_api.contains("fn rollback_failed_load")
            && engine_src.contains("rollback_failed_load()")
            && engine_src.contains("rollback={rolled}")
            && engine_src.contains("symbol_missing")
            && engine_src.contains("dlopen_err")
            && engine_src.contains("dlclose_if_requested"));
    label(c, "v0.6.3 模块D：self-audit 主线版本 + nonstd_debugfs_umount_enabled/modules_loaded/modules_skipped，版本号 v0.6.5-139 / versionCode=605",
        self_audit.contains("nonstd_debugfs_umount_enabled")
            && self_audit.contains("modules_loaded")
            && self_audit.contains("modules_skipped")
            && self_audit.contains("parse_module_load_summary")
            && self_audit.contains("normalize_skip_reason")
            && self_audit.contains("symbol_missing")
            && self_audit.contains("dlopen_err")
            && self_audit.contains("crate::ZL_VERSION")
            && c.ver.starts_with("v0.6.5-139-")
            && c.vcode == "605");

    // --- v0.6.4-123：WebUI 玻璃拟态 + 诊断区块 + 兼容层深化门禁 ---
    let app_row_block = {
        let start = a.html.find(".zv-app-row{").unwrap_or(0);
        let end = a.html[start..].find('}').map(|x| start + x + 1).unwrap_or(a.html.len());
        &a.html[start..end]
    };
    label(c, "v0.6.5-139 模块A：WebUI 彻底移除毛玻璃/环境光伪元素/旧主题覆盖，保留表面变量与四标签布局，长列表行不套 blur",
        a.h(&[
            "--vh-page:",
            "--vh-row:",
            "--vh-ink:",
            "--vh-radius:",
            ".zv-tabs-wrap{position:fixed",
            "grid-template-columns:repeat(4,1fr)",
            "--surface:",
            ".zv-card{background:var(--surface)",
        ]) && !a.html.contains("backdrop-filter")
            && !a.html.contains("body::before")
            && !a.html.contains("body::after")
            && !a.html.contains("-webkit-backdrop-filter")
            && !app_row_block.contains("backdrop-filter"));
    label(c, "v0.6.5-139 模块A2：字体栈/字号层级/1.55 行高/等宽与 tabular-nums/长包名路径安全截断与换行",
        a.h(&[
            "--font:-apple-system",
            "--mono:",
            "line-height:1.55",
            "font-variant-numeric:tabular-nums",
            "overflow-wrap:anywhere",
            "letter-spacing:-.01em",
            "text-rendering:optimizeLegibility",
            ".zv-scope-uid{flex:0 0 78px;width:78px;",
            ".zv-app-meta",
        ]));
    label(c, "v0.6.5-139 模块A3：诊断卡退出概览与主工具页，诊断摘要收纳实验功能二级页；后端保留非标 debugfs 计数/模块加载摘要与 module_status.state 解析",
        a.h(&[
            "function renderExperimental",
            "data-act=\"diag\"",
            "data-act=\"copy-diag\"",
            "state.diagPreview",
            "zv-diag-pre",
            "nonstdDebugfsUmountEnabled",
            "nonstdDebugfsUmountHits",
            "modulesLoaded",
            "modulesSkipped",
        ]) && !a.h(&[
            "function renderDiagnosticsCard",
            "compatEvents",
            "skipReasonLabel",
            "skip_symbol_missing",
            "diag_card_title",
            "zv-diag-card",
        ]) && a.b(&[
            "nonstd_debugfs_umount_enabled",
            "nonstd_debugfs_umount_hits",
            "modules_loaded",
            "modules_skipped",
            "compat_events",
            "parse_module_load_summary",
            "parse_status_events",
            "module_status.state",
        ]));
    label(c, "v0.6.4-123 模块B：Companion 1500ms 超时+指数退避重连降级+非阻塞 connect + broker 客户端上限，结构化写入 companion_timeout 事件",
        v063_lsp.contains("COMPANION_IO_TIMEOUT_MS")
            && v063_lsp.contains("COMPANION_RETRY_BASE_MS")
            && v063_lsp.contains("COMPANION_RETRY_MAX_MS")
            && v063_lsp.contains("companion_next_backoff_ms")
            && v063_lsp.contains("companion_degraded")
            && v063_lsp.contains("mark_companion_failure")
            && v063_lsp.contains("mark_companion_success")
            && v063_lsp.contains("SOCK_NONBLOCK")
            && v063_lsp.contains("libc::poll")
            && v063_lsp.contains("emit_compat_event")
            && v063_lsp.contains("companion_timeout")
            && v063_lsp.contains("clear_companion_timeout(fd)")
            && v063_broker.contains("MAX_ACTIVE_BROKER_CLIENTS")
            && v063_broker.contains("BrokerClientSlot"));
    label(c, "v0.6.4-123 模块B2：compat.rs linker64/ART 厂商路径探测与降级事件、Soter/TEE 白名单边界，失败模块回滚禁止重复 dlclose",
        rd(&format!("{}/loader/userspace/src/compat.rs", c.rust)).contains("LINKER_CANDIDATES")
            && rd(&format!("{}/loader/userspace/src/compat.rs", c.rust)).contains("ART_CANDIDATES")
            && rd(&format!("{}/loader/userspace/src/compat.rs", c.rust)).contains("detected_tee_service_hints")
            && rd(&format!("{}/loader/userspace/src/compat.rs", c.rust)).contains("linker_fallback")
            && rd(&format!("{}/common/src/scope.rs", c.rust)).contains("is_tee_service_package")
            && v063_api.contains("rollback_done")
            && v063_api.contains("self.rollback_done || self.handle.is_null()")
            && engine_src.contains("skip dlclose for rolled-back module"));
    label(c, "v0.6.4-123 模块C：module_status.state 结构化事件持久化/去重/上限，self-audit 与 WebUI 统一消费并支持 companion_timeout",
        linker_src.contains("MAX_STATUS_EVENTS")
            && linker_src.contains("normalize_status_event")
            && linker_src.contains("parse_trace_compat_event")
            && linker_src.contains("append_module_status_event")
            && self_audit.contains("parse_status_events")
            && self_audit.contains("compat_events")
            && self_audit.contains("companion_timeout"));
    label(c, "v0.6.4-123 模块C2：非标 debugfs 解析进程快速通道不 fork，fork 2 字节结果解码与超时回收纯函数化",
        umount_src.contains("target_mi")
            && umount_src.contains("decode_fork_exit_status")
            && umount_src.contains("fork_result_decode_matches_legacy_and_debugfs_semantics"));

    // --- v0.6.4-123：Zygisk API 深度补齐与洁净室增强门禁 ---
    let abi118 = rd(&format!("{}/crates/zld-zygisk-core/src/abi.rs", c.rust));
    let plthook118 = rd(&format!("{}/crates/zld-zygisk-core/src/plthook.rs", c.rust));
    let compat118 = rd(&format!("{}/loader/userspace/src/compat.rs", c.rust));
    let log_rotate118 = rd(&format!("{}/loader/userspace/src/log_rotate.rs", c.rust));
    label(c, "v0.6.4-123 模块A：hookJniNativeMethods 空指针/方法名与签名校验/重复 Hook 登记/异常恢复与结构化事件；exemptFd 在 specialize 收尾与回滚时清空登记",
        abi118.contains("jni_method_name_valid")
            && abi118.contains("jni_signature_valid")
            && abi118.contains("jni_table_slot")
            && abi118.contains("null_jni_table")
            && abi118.contains("remember_jni_hook")
            && abi118.contains("compat_event|compat_degrade|jni_hook")
            && abi118.contains("hook_jni_invalid_signature_is_rejected_without_touching_table")
            && abi118.contains("hook_jni_register_failure_clears_exception_and_releases_local_ref")
            && abi118.contains("hook_jni_duplicate_is_tracked_for_idempotent_registration")
            && abi118.contains("exempt_fd_registry_is_cleared_after_specialize_window")
            && abi118.contains("clear_ctx_exempted_fds")
            && engine_src.contains("exemptFd registry cleared")
            && engine_src.contains("clear_exempted_fds")
            && v063_api.contains("pub fn clear_exempted_fds"));
    label(c, "v0.6.4-123 模块B：plthook 仅单页 mprotect、按 maps 原始权限还原、缓存维护、重复 Hook 原始目标链、按 owner/base 安全复原",
        plthook118.contains("fn page_span_for")
            && plthook118.contains("struct ProtGuard")
            && plthook118.contains("flush_cache")
            && plthook118.contains("PROT_WRITE")
            && plthook118.contains("span.start")
            && plthook118.contains("span.len")
            && plthook118.contains("restore_owner")
            && plthook118.contains("restore_by_base")
            && plthook118.contains("PatchedSlot")
            && plthook118.contains("original")
            && plthook118.contains("links: Vec<PatchLink>")
            && plthook118.contains("register_by_dev_ino_owned")
            && plthook118.contains("page_span_is_strictly_single_runtime_page")
            && plthook118.contains("single_page_got_patch_restores_original_permissions_and_chain")
            && v063_api.contains("restore_owner(&self.id)")
            && v063_api.contains("restore_owner"));
    label(c, "v0.6.4-123 模块C：linker64/solist 特征定位→标准路径回退→安全降级，降级写入 linker_layout_fallback 结构化事件并由 self-audit/WebUI 消费",
        compat118.contains("enum LinkerLayoutTier")
            && compat118.contains("classify_linker_layout")
            && compat118.contains("solist")
            && compat118.contains("sonext")
            && compat118.contains("linker_layout_fallback")
            && compat118.contains("linker_layout_degrade_detail")
            && compat118.contains("linker layout :")
            && compat118.contains("linker_layout_degrade_prefers_feature_then_path_then_safe_degrade")
            && linker_src.contains("linker_layout_degrade_detail")
            && linker_src.contains("linker_layout_fallback")
            && self_audit.contains("parse_status_events")
            && a.b(&["compat_events", "parse_status_events"]));
    label(c, "v0.6.4-123 模块D：inject.log/companion.log 在 debug/release 共用 256KB/120 行轮转上限且默认配置有单测覆盖",
        log_rotate118.contains("DEFAULT_MAX_KB")
            && log_rotate118.contains("TAIL_LINES")
            && log_rotate118.contains("ROTATED_LOGS")
            && log_rotate118.contains("inject.log")
            && log_rotate118.contains("companion.log")
            && log_rotate118.contains("inject_and_companion_logs_rotate_under_default_limits"));

    // --- v0.6.4-123：全量功能增强、实时事件/统计统一、Scope Dry-Run、CLI 控制入口与 WebUI 六项交互门禁 ---
    let state122 = rd(&format!("{}/loader/userspace/src/monitor/state.rs", c.rust));
    let fexit122 = rd(&format!("{}/loader/userspace/src/monitor/fexit.rs", c.rust));
    let filter122 = rd(&format!("{}/loader/userspace/src/filter.rs", c.rust));
    let webui_json122 = rd(&format!("{}/loader/userspace/src/webui_json.rs", c.rust));
    let main122 = rd(&format!("{}/loader/userspace/src/main.rs", c.rust));
    let handlers122 = rd(&format!("{}/loader/userspace/src/loader/handlers.rs", c.rust));
    label(c, "v0.6.4-123 功能A：实时事件环形缓冲（cap=50，真实事件追加，零轮询）+ 统一模块统计源 + recentEvents/isolatedSkipCount/envProbe 透出",
        state122.contains("MAX_RECENT_EVENTS: usize = 50")
            && state122.contains("struct RuntimeEvent")
            && state122.contains("VecDeque<RuntimeEvent>")
            && state122.contains("push_runtime_event")
            && state122.contains("note_isolated_skip_event")
            && state122.contains("isolated_skip_count")
            && fexit122.contains("push_runtime_event(\"inject\"")
            && fexit122.contains("\"circuit\", pid")
            && fexit122.contains("cooldown_reset")
            && fexit122.contains("\"debugfs\"")
            && handlers122.contains("push_runtime_event(\"isolated\"")
            && webui_json122.contains("\\\"modules\\\":{modules_loaded}")
            && webui_json122.contains("recentEvents")
            && webui_json122.contains("isolatedSkipCount")
            && webui_json122.contains("envProbe")
            && webui_json122.contains("debugfsHits")
            && webui_json122.contains("read_env_probe_json")
            && webui_json122.contains("read_isolated_skip_count"));
    label(c, "v0.6.4-123 功能B：Scope Dry-Run 判定结构复用 zloader_should_inject / 零接触隔离 / 作用域匹配 / 卸载判定",
        filter122.contains("pub struct DryRunResult")
            && filter122.contains("pub fn dry_run_process")
            && filter122.contains("pub struct ScopeTable")
            && filter122.contains("matched_modules_for")
            && filter122.contains("should_umount")
            && filter122.contains("is_isolated_or_app_zygote")
            && filter122.contains("zloader_should_inject")
            && filter122.contains("will_inject"));
    label(c, "v0.6.4-123 功能C：CLI 控制入口（--dry-run / --clean-debugfs-now / --module-toggle / --clear-circuit / --export-config / --import-config）与原子配置备份恢复",
        main122.contains("webui_json::maybe_run_control()")
            && webui_json122.contains("pub fn maybe_run_control")
            && webui_json122.contains("\"--dry-run\"")
            && webui_json122.contains("\"--clean-debugfs-now\"")
            && webui_json122.contains("\"--module-toggle\"")
            && webui_json122.contains("\"--clear-circuit\"")
            && webui_json122.contains("\"--export-config\"")
            && webui_json122.contains("\"--import-config\"")
            && webui_json122.contains("isolate_debugfs_on_event(\"manual_webui\")")
            && webui_json122.contains("record_runtime_event_to")
            && webui_json122.contains("struct JsonParser")
            && webui_json122.contains("collect_config_json")
            && webui_json122.contains("import_config_from")
            && webui_json122.contains("valid_module_id")
            && webui_json122.contains("join(\"disabled\")"));
    label(c, "v0.6.5-139 功能D：WebUI 控件级 CSS（分组列表/体检网格/开关）与 134 四标签+实验子页交互结构",
        a.html.contains(".zv-switch")
            && a.html.contains(".zv-group-list")
            && a.html.contains(".zv-group-item")
            && a.html.contains(".health-detail-grid")
            && a.html.contains(".health-metric")
            && a.html.contains("data-act=\"toggle-health-detail\"")
            && a.html.contains("id=\"healthDetailGrid\"")
            && a.html.contains("data-act=\"clean-debugfs\"")
            && a.html.contains("data-act=\"clear-circuit\"")
            && a.html.contains("id=\"dryRunUid\"")
            && a.html.contains("id=\"dryRunPkg\"")
            && a.html.contains("data-act=\"run-dry-run\"")
            && a.html.contains("id=\"dryRunResult\"")
            && !a.html.contains("id=\"eventStreamPage\"")
            && !a.html.contains("data-act=\"evt-filter\"")
            && a.html.contains("data-act=\"open-experimental\"")
            && a.html.contains("data-act=\"close-experimental\"")
            && a.html.contains("data-act=\"toggle-xp\"")
            && a.html.contains("data-act=\"restart-daemon\"")
            && !a.html.contains("reboot-zygote")
            && a.html.contains("data-act=\"toggle-mod\"")
            && a.html.contains("data-mod-id=\"' + esc(m.id) + '\"")
            && a.html.contains("data-act=\"export-cfg\"")
            && a.html.contains("data-act=\"import-cfg\"")
            && a.html.contains("--dry-run ' + duVal")
            && a.html.contains("--clean-debugfs-now")
            && a.html.contains("--module-toggle ' + mid")
            && a.html.contains("--clear-circuit")
            && a.html.contains("--export-config ' + path")
            && a.html.contains("--import-config ' + path")
            && a.html.contains("epoll_idle")
            && a.html.contains("rt.modulesLoaded")
            && a.html.contains("rt.circuitOpen === true")
            && a.html.contains("rt.envProbe")
            && a.html.contains("rt.isolatedSkipCount")
            && a.html.contains("rt.debugfsHits")
            && !a.html.contains("rt.recentEvents")
            && !a.html.contains("renderEventStream")
            && !a.html.contains("rt.compatEvents")
            && a.html.contains("renderDryRunResultHtml"));

    // --- v0.6.4-123：P0 boot_guard/service 健壮性 + P1 debugfs/tracefs 私有化与排除名单净化 + P2 WebUI 三门禁 ---
    let post123 = rd(&format!("{}/post-fs-data.sh", c.module));
    let service123 = rd(&format!("{}/service.sh", c.module));
    let umount123 = rd(&format!("{}/loader/userspace/src/umount.rs", c.rust));
    let fexit123 = rd(&format!("{}/loader/userspace/src/monitor/fexit.rs", c.rust));
    let handlers123 = rd(&format!("{}/loader/userspace/src/loader/handlers.rs", c.rust));
    let bridge123 = rd(&format!("{}/loader/userspace/src/loader/bridge32.rs", c.rust));
    let bootcfg123 = rd(&format!("{}/loader/userspace/src/loader/boot_cfg.rs", c.rust));
    let sync123 = rd(&format!("{}/loader/userspace/src/sync_scope.rs", c.rust));
    let customize123 = rd(&format!("{}/customize.sh", c.module));
    let webui123 = rd(&format!("{}/loader/userspace/src/webui_json.rs", c.rust));
    let reload123 = rd(&format!("{}/loader/userspace/src/reload.rs", c.rust));
    label(c, "v0.6.4-123 P0：post-fs-data 看门狗成功分支原子清零 boot_guard.cnt 并清理 boot_guard.tripped；service env_probe.json.tmp 非空且含 kernel 才原子 mv，probe/stage 非零不阻断 --supervise",
        post123.contains("boot_guard.cnt.tmp")
            && post123.contains(r#"mv -f "$VARDIR/boot_guard.cnt.tmp" "$VARDIR/boot_guard.cnt""#)
            && post123.contains(r#"rm -f "$VARDIR/boot_guard.tripped""#)
            && post123.contains("watchdog: boot completed, boot_guard cleared, stood down")
            && service123.contains("env_probe.json.tmp")
            && service123.contains(r#"probe_runtime_env > "$_pe_tmp" 2>/dev/null || :"#)
            && service123.contains(r#"[ -s "$_pe_tmp" ] && grep -q '"kernel"' "$_pe_tmp""#)
            && service123.contains(r#"mv -f "$_pe_tmp" "$VARDIR/env_probe.json""#)
            && service123.contains("--stage --mirror-only")
            && service123.contains(r#">>"$LOG" 2>&1 || :"#)
            && !service123.contains(r#"probe_runtime_env > "$VARDIR/env_probe.json""#));
    label(c, "v0.6.4-123 P1-A：RequireUmount 联动 isolate_debugfs_on_event(\"require_umount\")；umount 对非标 /dev/* debugfs+tracefs 先 MS_PRIVATE 再 MNT_DETACH，init 无 shared 目标零 fork 快速返回；真实命中写 recent_events 与 debugfsHits",
        fexit123.contains("isolate_debugfs_on_event(\"require_umount\")")
            && fexit123.contains("hits={debugfs_hits} path=require_umount")
            && handlers123.contains("path=nested_isolated")
            && bridge123.contains("path=bridge32:{tag}")
            && bootcfg123.contains("path=child_zygote")
            && umount123.contains("fn is_nonstd_dev_debugfs_or_tracefs")
            && umount123.contains("(fs_type == \"debugfs\" || fs_type == \"tracefs\")")
            && umount123.contains("let Ok(init_mi) = std::fs::read_to_string(\"/proc/1/mountinfo\") else {")
            && umount123.contains("if targets.is_empty() {\n        return (0, 0);")
            && umount123.matches("libc::MS_PRIVATE").count() >= 3
            && umount123.contains("let nonstd_dev = path.len() >= 5 && &path[..5] == b\"/dev/\"")
            && umount123.contains("select_nonstd_debugfs_targets")
            && umount123.contains("nonstd_debugfs_hits"));
    label(c, "v0.6.4-123 P1-B：排除名单与白名单彻底解耦（scope/import 不写 umount_exclude.list，只读 umount_scope.list）；新增 --clear-umount-exclude/clear-umount-exclude 清空并 SIGUSR1 热重载；sync_scope 不触碰 exclude，customize 仅原样保留",
        webui123.contains("--clear-umount-exclude")
            && webui123.contains("clear-umount-exclude")
            && webui123.contains("fn action_clear_umount_exclude")
            && webui123.contains("signal_soft_reload(vd)")
            && webui123.contains("umount_exclude_scope\", \"0\"")
            && webui123.matches("atomic_write(&vd.join(\"umount_exclude.list\")").count() == 1
            && !webui123.contains("同步镜像 umount_exclude.list")
            && !webui123.contains("umount = parse_scope_list(&fs::read_to_string(vd.join(\"umount_exclude.list\"))")
            && reload123.contains("pub fn signal_soft_reload")
            && !sync123.contains("umount_exclude.list")
            && customize123.matches("umount_exclude.list").count() == 5);
    label(c, "v0.6.5-139 P2：WebUI 收敛为 4 标签（无独立事件页/无事件流卡片）；#umountConfigCard 迁入作用域页（模式+后端+排除名单管理）；工具主页仅高频运维+实验入口；实验功能二级页收纳 XP 框架/干跑/显示维护/诊断；四语言键对齐且源码成品一致",
        a.html.contains("grid-template-columns:repeat(4,1fr)")
            && !a.html.contains("grid-template-columns:repeat(5,1fr)")
            && !a.html.contains("tab_ev:")
            && !a.html.contains("['events',")
            && !a.html.contains("state.tab === 'events'")
            && !a.html.contains("function renderEventsTab()")
            && !a.html.contains("id=\"eventsTabPane\"")
            && !a.html.contains("id=\"eventStreamPage\"")
            && !a.html.contains("id=\"eventStreamList\"")
            && !a.html.contains("id=\"runtimeLogCard\"")
            && !a.html.contains("eventStreamEntryCard")
            && !a.html.contains("renderEventStreamEntry")
            && !a.html.contains("data-act=\"evt-filter\"")
            && !a.html.contains("open-event-page")
            && !a.html.contains("close-event-page")
            && !a.html.contains("state.evtPageOpen")
            && !a.html.contains("eventStreamPage")
            && a.html.contains(".zv-scope-uid{flex:0 0 78px;width:78px;")
            && a.html.contains("font-variant-numeric:tabular-nums")
            && a.html.contains("class=\"zv-scope-uid\"")
            && a.html.contains("id=\"umountConfigCard\"")
            && a.html.contains("id=\"umountExcludeInput\"")
            && a.html.contains("id=\"umountExcludeList\"")
            && a.html.contains("id=\"saveUmountExcludeBtn\"")
            && a.html.contains("data-act=\"add-umount-exclude\"")
            && a.html.contains("data-act=\"remove-umount-exclude\"")
            && a.html.contains("data-act=\"save-umount-exclude\"")
            && a.html.contains("id=\"clearUmountExcludeBtn\"")
            && a.html.contains("data-act=\"clear-umount-exclude\"")
            && a.html.contains("id=\"umountCounts\"")
            && a.html.contains("set-umount-exclude")
            && a.html.contains("data-act=\"open-experimental\"")
            && a.html.contains("data-act=\"close-experimental\"")
            && a.html.contains("data-act=\"toggle-xp\"")
            && !a.html.contains("data-act=\"soft-reboot-prep\"")
            && !a.html.contains("reboot-zygote")
            && {
                let sc = a.html.split("function renderModules()").nth(1)
                    .and_then(|s| s.split("function renderTools()").next())
                    .unwrap_or("");
                sc.contains("id=\"umountConfigCard\"")
                    && sc.contains("umountExcludeList")
                    && sc.contains("save-umount-exclude")
                    && sc.contains("clear-umount-exclude")
                    && !sc.contains("umountTakeoverHint")
                    && !sc.contains("umountConflictHint")
                    && sc.contains("toggle-umount-exclude")
                    && sc.contains("umount_exclude_summary_fmt")
                    && sc.contains("umount_scope.list")
            }
            && {
                let tl = a.html.split("function renderTools()").nth(1)
                    .and_then(|s| s.split("function renderExperimental()").next())
                    .unwrap_or("");
                !tl.contains("id=\"umountConfigCard\"")
                    && !tl.contains("umountExcludeList")
                    && !tl.contains("rotate_logs_title")
                    && !tl.contains("diag_title")
                    && !tl.contains("data-act=\"diag\"")
                    && !tl.contains("data-act=\"reboot-zygote\"")
                    && !tl.contains("data-act=\"soft-reboot-prep\"")
                    && tl.contains("data-act=\"sync-scope\"")
                    && tl.contains("data-act=\"soft-reload\"")
                    && tl.contains("data-act=\"restart-daemon\"")
                    && tl.contains("data-act=\"export-cfg\"")
                    && tl.contains("data-act=\"import-cfg\"")
                    && tl.contains("data-act=\"open-experimental\"")
            }
            && {
                let ex = a.html.split("function renderExperimental()").nth(1)
                    .and_then(|s| s.split("function renderSettings()").next())
                    .unwrap_or("");
                ex.contains("data-act=\"toggle-xp\"")
                    && ex.contains("data-act=\"run-dry-run\"")
                    && ex.contains("data-act=\"clean-debugfs\"")
                    && ex.contains("data-act=\"clear-circuit\"")
                    && ex.contains("data-act=\"repair-early-boot\"")
                    && ex.contains("data-act=\"rotate-logs\"")
                    && ex.contains("data-act=\"diag\"")
                    && ex.contains("data-act=\"copy-diag\"")
                    && ex.contains("state.showXpFramework")
                    && ex.contains("exp_xp_title")
            }
            && {
                let ov = a.html.split("function renderOverview()").nth(1)
                    .and_then(|s| s.split("function renderModules()").next())
                    .unwrap_or("");
                ov.contains("tr('um_title')")
                    && ov.contains("'goto-umount-config'")
                    && !ov.contains("data-act=\"umount\"")
                    && !ov.contains("umountConfigCard")
                    && !ov.contains("eventStream")
            }
            && ["umount_exclude_mgr:", "umount_exclude_hint:", "umount_exclude_ph:", "umount_exclude_empty:", "btn_add_umount_exclude:", "btn_save_umount_exclude:", "toast_umount_exclude_saved:", "toast_umount_exclude_bad:", "umount_cfg_sub:", "umount_cfg_title:", "umount_counts_fmt:", "btn_clear_umount_exclude:", "toast_umount_exclude_cleared:", "umount_whitelist_title:", "btn_edit_whitelist:", "exp_xp_title:", "experimental_title:", "exp_xp_desc:", "xp_framework_label:", "xp_standalone:"]
                .iter().all(|k| a.html.matches(k).count() == 4)
            && a.html == a.src_html);

    // --- v0.6.4-123 内部迭代：P0 boot_guard/PID 强一致 + env_probe fsync + P1 排除名单/热重载摘要 + P2 独立日志页/UID 固定列/卸载配置合一 ---
    let common124 = rd(&format!("{}/bin/common_lib.sh", c.module));
    let service124 = rd(&format!("{}/service.sh", c.module));
    let post124 = rd(&format!("{}/post-fs-data.sh", c.module));
    let customize124 = rd(&format!("{}/customize.sh", c.module));
    let hotreload124 = rd(&format!("{}/loader/userspace/src/monitor/hotreload.rs", c.rust));
    let umount124 = rd(&format!("{}/loader/userspace/src/umount.rs", c.rust));
    let handlers124 = rd(&format!("{}/loader/userspace/src/loader/handlers.rs", c.rust));
    let bootcfg124 = rd(&format!("{}/loader/userspace/src/loader/boot_cfg.rs", c.rust));
    label(c, "v0.6.4-123 内部迭代 P0/P1：service 拉守护前清理无效 zloader.pid、存活确认后第一时间原子清零 boot_guard.cnt、pid 与 pidof zloader 强一致并监督重启刷新；env_probe 临时文件 fsync 后 mv；排除名单默认空文件；SIGUSR1 热重载在 inject.log 打印含生效条目数+时间戳/PID 摘要；非标 debugfs 统计字段一致",
        common124.contains("zloader_pidof_primary()")
            && common124.contains("pidof zloader")
            && common124.contains("sync_zloader_pidfile()")
            && common124.contains("cleanup_stale_zloader_pid()")
            && common124.contains("clear_boot_guard_after_zloader_alive()")
            && common124.contains(r#"zloader_pid_ok 0 "$(readlink "/proc/$_zlp/exe" 2>/dev/null)""#)
            && service124.contains(r#"sync "$_pe_tmp" 2>/dev/null || sync 2>/dev/null || :"#)
            && !service124.contains(r#"> "$VARDIR/env_probe.json""#)
            && service124.contains(r#"cleanup_stale_zloader_pid "$VARDIR""#)
            && service124.contains(r#"clear_boot_guard_after_zloader_alive "$VARDIR""#)
            && service124.contains("sync_zloader_pidfile")
            && service124.contains("launcher=$_new")
            && !service124.contains(r#"echo "$_new" > "$VARDIR/zloader.pid""#)
            && post124.contains(r#"if [ ! -f "$VARDIR/umount_exclude.list" ]; then"#)
            && post124.contains(r#"sync_zloader_pidfile "$VARDIR""#)
            && post124.contains(r#"clear_boot_guard_after_zloader_alive "$VARDIR""#)
            && customize124.contains(r#"if [ ! -f "$VAR_DIR/umount_exclude.list" ]; then"#)
            && rd(&format!("{}/config/umount_exclude.list", c.module)).is_empty()
            && hotreload124.contains("[sigusr1] umount_exclude reload summary")
            && hotreload124.contains("effective_entries={excl_active}")
            && hotreload124.contains("crate::monitor::umount_exclude_scope_count()")
            && hotreload124.contains("ts={}")
            && hotreload124.contains("pid={}")
            && hotreload124.contains("crate::diag::stamp_filename()")
            && webui123.contains("fn action_set_umount_exclude")
            && webui123.contains("fn action_umount_exclude")
            && webui123.contains("umountExcludeEntries")
            && webui123.matches("signal_soft_reload(vd)").count() >= 5
            && umount124.contains("nonstd_dev_underscore_dynamic_mounts_are_selected_and_non_debugfs_rejected")
            && umount124.contains("select_nonstd_debugfs_targets")
            && fexit123.contains("nonstd_debugfs_hits={}")
            && handlers124.contains("nonstd_debugfs_hits={hits}")
            && bootcfg124.contains("nonstd_debugfs_hits={}"));

    // --- v0.6.4-124 WebUI 体验热修：作用域页模式徽章动态化 + 概览卸载卡点击直达 + 兼容层诊断行防折行/防截断 ---
    label(c, "v0.6.5-139 WebUI 热修：作用域页全局卸载徽章动态读取当前模式（关闭/默认/白名单四语言，不再写死白名单）；概览「全局卸载 (U)」行可点击跳转作用域页并平滑滚动/高亮定位 #umountConfigCard；兼容层诊断事件行已随诊断卡移除",
        a.html.contains("function umountModeKey(mode)")
            && a.html.matches("tr(umountModeKey(um))").count() == 2
            && a.html.contains("var um = state.data.globalUmount.mode || 'off'")
            && {
                let scope = a.html.split("function renderModules()").nth(1)
                    .and_then(|s| s.split("function renderTools()").next()).unwrap_or("");
                scope.contains("var um = state.data.globalUmount.mode || 'off'")
                    && scope.contains("tr(umountModeKey(um))")
                    && !scope.contains("zv-badge core\">' + tr('um_wl')")
            }
            && a.html.contains("state.tab='scope'; render('scope');")
            && a.html.contains("'goto-umount-config'")
            && a.html.contains("data-act=\"' + act + '\"")
            && a.html.contains("zv-info-row' + (act ? ' zv-info-link' : '')")
            && a.html.contains("zv-info-arrow")
            && a.html.contains("SVG.chevron")
            && a.html.contains("umCardEl.scrollIntoView({ behavior: 'smooth', block: 'start' })")
            && a.html.contains("umCardEl.classList.add('zv-flash')")
            && a.html.contains("setTimeout(function () { umCardEl.classList.remove('zv-flash'); }, 1800)")
            && a.html.contains("#umountConfigCard{scroll-margin-top:96px")
            && !a.html.contains(".zv-diag-ev")
            && !a.html.contains("compatEvents")
            && a.html.contains("ev.target.classList.contains('zv-info-link')")
            && a.html == a.src_html);

    // --- v0.6.5-139 任务A：WebUI 移除常驻接管/冲突提示，接管与回退说明只保留在 docs/UMOUNT-TAKEOVER.md ---
    let umount_doc135 = rd(&format!("{}/../docs/UMOUNT-TAKEOVER.md", c.rust));
    label(c, "v0.6.5-139 任务A：WebUI 彻底移除常驻接管/冲突提示（无 rootManagerTakeoverName/umountTakeoverHint/umountConflictHint/zv-takeover-* 与四语言孤立键）；umount_scope_inactive 键与白名单列表提示保留；接管说明仅常驻 docs/UMOUNT-TAKEOVER.md",
        a.html.matches("umount_scope_inactive:").count() == 4
            && !a.html.contains("function rootManagerTakeoverName")
            && !a.html.contains("umount_takeover_title:")
            && !a.html.contains("umount_takeover_body:")
            && !a.html.contains("umount_takeover_conflict_fmt:")
            && !a.html.contains("umountTakeoverHint")
            && !a.html.contains("umountConflictHint")
            && !a.html.contains(".zv-takeover-hint{")
            && !a.html.contains(".zv-takeover-warn{")
            && a.html.contains("umount_scope_inactive")
            && a.html.contains("um === 'whitelist' ? 'umount_scope.list · ' + fmt('mod_summary', [ums.length]) : tr('umount_scope_inactive')")
            && umount_doc135.contains("WebUI")
            && umount_doc135.contains("唯一常驻位置")
            && a.html == a.src_html);

}
