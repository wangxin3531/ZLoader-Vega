(function(){
"use strict";

var VARDIR = "/data/adb/zloader-vector";
var MODDIR = "/data/adb/modules/zloader_core";
var PREFS_CONF = VARDIR + "/webui_prefs.conf";
var LIST = VARDIR + "/enabled_modules.list";
var REPO_VEGA = "https://github.com/wangxin3531/ZLoader-Vega";
var REPO_VECTOR = "https://github.com/wangxin3531/Vector-ZD";
var MOD_ID_RE = /^(?!\.)(?!.*\.\.)[A-Za-z0-9._-]+$/;
var PRIMARY_XP_IDS = ["vector_zd", "zygisk_vector", "zygisk_lsposed", "lsposed", "jingmatrix_lsposed"];
var POLICY_CONF = VARDIR + "/log_policy.conf";
var EXPAND_EXTERNAL_FLAG = VARDIR + "/expand_external_scope.flag";

var ACCENTS = [
  { id:"blue",    name:"MIUIX Blue", hex:"#3482ff" },
  { id:"indigo",  name:"Indigo",     hex:"#6366f1" },
  { id:"emerald", name:"Emerald",    hex:"#10b981" },
  { id:"amber",   name:"Amber",      hex:"#f59e0b" },
  { id:"coral",   name:"Coral",      hex:"#f43f5e" },
  { id:"sakura",  name:"Sakura",     hex:"#ec4899" }
];

var COLOR_STYLES = [
  { id:"TonalSpot",  desc:"Balanced tonal glass (Default)" },
  { id:"Neutral",    desc:"Low-chroma serene monochrome" },
  { id:"Vibrant",    desc:"High-chroma vivid accents" },
  { id:"Expressive", desc:"Dual-tone shifted ambient hue" },
  { id:"Rainbow",    desc:"Prismatic tri-stop glow" },
  { id:"FruitSalad", desc:"Playful split-complementary" }
];

var LANG_NAMES = {
  "zh-CN": "简体中文",
  "zh-TW": "繁體中文",
  "en": "English",
  "ja": "日本語"
};

var I18N = {
  "zh-CN": {
    subtitle:"eBPF Zygote 注入框架",
    tabHome:"概览", tabModules:"模块", tabSettings:"设置",
    running:"运行中", stopped:"未运行", disabled:"已停用", breaker:"熔断 / 保护中",
    triggerEngine:"触发引擎", loaderEngine:"加载器", scopeEntries:"作用域条目", bootGuardShort:"开机保护",
    loaderSwitchTitle:"运行档位切换", privateLoader:"私有 ELF 加载器（推荐）",
    privateLoaderHint:"默认开启；关闭后写入 use_system_linker.flag 回退系统 linker，重启注入器生效",
    forceUprobe:"强制 Uprobe 触发引擎",
    forceUprobeHint:"默认关闭（自动选择 tracepoint）；开启后写入 force_uprobe.flag 强制走 uprobe 档，失败自动回退 tracepoint，重启注入器生效",
    forceUprobeActive:"uprobe 已生效", forceUprobeFallback:"已回退 tracepoint",
    loaderPrivate:"私有 ELF", loaderSystem:"系统 linker", loaderActive:"当前生效", loaderPending:"重启后生效",
    restart:"重启注入器", softReload:"零中断热刷", softReloading:"已发送 SIGUSR1 热刷", softRebootPrep:"软重启准备", softRebootPrepDone:"准备完成，请点击管理器「软重启」", diagnostics:"诊断摘要", restarting:"已触发重启注入器", managerTitle:"独立管理器共存", managerText:"检测到独立版 org.matrix.vector.manager：寄生入口默认让位于独立 APK。如需寄生模式，请卸载独立 APK 并强停 com.android.shell。",
    conflictTitle:"检测到多框架冲突", conflictMods:"冲突模块",
    bootTitle:"开机熔断保护已触发", bootText:"上次开机未完成，已自动写入 disable 停止加载。",
    bootOk:"正常", bootTripped:"已熔断", circuitOk:"熔断器正常", circuitOpen:"熔断开启",
    crashCount:"崩溃计数",
    telemTitle:"eBPF 遥测", telemHint:"内核侧聚合 · 零额外磁盘 I/O",
    telemFork:"Zygote fork", telemTp:"白名单命中", telemSkipUid:"UID 跳过", telemSkipNested:"嵌套跳过",
    telemUprobe:"Uprobe 命中", telemNative:"原生命中", telemEmitFail:"通道满兜底", telemHit:"命中总数", telemSkip:"跳过总数",
    telemKernelLatency:"内核探针耗时", telemE2eLatency:"端到端注入耗时", telemEmpty:"等待首轮遥测数据",
    mainPayload:"主载荷", mainTag:"主载荷", thirdPartyMods:"第三方 Zygisk 模块", ksuScan:"KSU 模块目录扫描",
    modCountUnit:"个模块", noThirdMods:"暂未发现第三方 Zygisk 模块", noMainFramework:"独立运行模式（未启用 XP 框架）",
    statusOk:"作用中", statusFail:"加载失败", statusPending:"待触发",
    enabled:"已启用", modDisabled:"已停用", failReason:"失败原因",
    moduleOn:"模块已启用", moduleOff:"模块已停用", needReload:"重启注入器或目标应用生效",
    moduleScope:"作用域", scopePanelTitle:"模块作用域", cancel:"取消",
    scopeGlobal:"跟随全局", scopeSystem:"仅系统服务", scopeScoped:"独立指定应用", scopeNone:"不注入进程",
    scopeGlobalHint:"未配置作用域文件或含 *，沿用全局模块清单", scopeSystemHint:"仅对 system_server (uid:1000) 注入；密钥/系统级模块建议选此项，避免误注入普通应用导致闪退",
    scopeScopedHint:"只对勾选的应用与指定 UID 注入", scopeNoneHint:"该模块不再注入任何进程",
    scopeGlobalBadge:"全局", scopeSystemBadge:"仅系统", scopeScopedBadge:"独立", scopeNoneBadge:"不注入",
    scopeSearchApp:"搜索应用名或包名…", scopeManualPkg:"手动输入包名", scopeAddPkg:"添加", scopeInvalidPkg:"包名格式不合法",
    scopeNoSelection:"请至少选择一个应用或系统服务", scopeNoApps:"暂无可选第三方应用，可在上方手动输入包名",
    scopeAppsLoading:"应用列表加载中...", scopeSave:"保存并热生效", scopeSaved:"作用域已保存，已同步并热生效",
    scopeSaveFail:"保存作用域失败: ", scopeLoadFail:"读取作用域失败: ", scopeSystemServer:"system_server (uid:1000)",
    scopeTitle:"当前生效作用域", searchPlaceholder:"搜索应用名、包名、UID 或模块名...",
    scopeInitTitle:"第三方模块作用域初始化", scopeInitDesc:"已自动识别第三方模块并生成保守作用域；确认后立即热生效。",
    scopeInitConfirm:"确认并立即热生效", scopeInitAdjust:"逐项微调", scopeInitPending:"待确认", scopeInitSuggest:"建议指定目标应用",
    scopeInitAuto:"自动归类", scopeInitManual:"手工配置", scopeInitSourceDefault:"默认兜底", scopeInitSourceBridged:"已桥接外部配置",
    scopeInitRestartHint:"含密钥/隐藏列表类模块：system_server 作用域建议重启后完全生效。", scopeInitHotHint:"确认后执行零中断热刷；下次开机仍会自动归类。",
    scopeInitDone:"已热生效，重开目标应用即可生效", scopeInitDoneRestart:"已热生效；涉及系统服务模块，建议重启一次使全链路状态最干净", scopeInitFail:"初始化失败：",
    scopeAutoBadge:"自动", scopeManualBadge:"手工",
    scopeRestoreAuto:"恢复自动归类", scopeRestoreHint:"删除当前手工作用域，按分类规则重新生成。", scopeRestoreDone:"已恢复自动归类并热刷", scopeRestoreFail:"恢复自动归类失败：",
    catKeymint:"密钥/系统", catApplist:"隐藏列表", catSeccomp:"Seccomp 过滤", catMedia:"存储路径 / MediaProvider", catGeneric:"通用模块",
    scopeEntriesHint:"点击只读查看当前生效作用域", umountTitle:"精准卸载", umountDefault:"精准卸载：默认关闭", umountWhitelist:"精准卸载：白名单 ", umountCount:" · 已卸载 ", umountTimes:" 次", umountHintOff:"umount.list 未生效", umountHintOn:"白名单卸载已生效", scopeActiveUnit:"条生效", noMatch:"没有匹配结果", emptyList:"列表为空",
    scopeConflictHint:"分区错位：期望 {exp}，实际 {act}（{rp}）", scopeConflictRepaired:"已自动纠正", scopeConflictManual:"需手动确认", scopeResetAuto:"重置为自动分类",
    earlyBootMissedHint:"早启动漏注：{mods} 已启用，但 {proc} 本轮没有被注入。请软重启后重新检查，不要直接结束该进程。", earlyBootMissedAction:"软重启重载",
    scopeReadonly:"只读", scopeReadonlyHint:"数据来自 root 侧 scope_detail.state，仅供查看，不支持增删改。", scopeUid:"UID", uidShort:"UID", sameUid:"同 UID", filterAll:"全部", filterSelected:"已选", filterUser:"用户应用", manualToggle:"手动输入", manualHint:"包名或 uid:xxxx", uidSearchHint:"搜索应用名、包名或 UID…", scenePreset:"场景预设", scenePresetHint:"四套一键夜景 / 通透 / 莫奈 / 极客主题", presetNight:"暗夜翡翠", presetGlass:"澎湃通透", presetMonet:"莫奈静谧", presetCompact:"极客紧凑", motionLevel:"动效档位", motionHint:"弹簧 / 简洁 / 减弱，尊重系统减少动效", motionSpring:"灵动弹簧", motionSimple:"简洁过渡", motionReduced:"减弱动效", densityLevel:"列表紧凑度", densityHint:"舒适留白或一屏看全", densityComfort:"舒适", densityCompact:"紧凑", umountPageTitle:"无痕卸载", umountPageHint:"只允许 UID 10000–89999 的普通应用；禁止 * 与系统 UID", umountStatSelected:"已选应用", umountStatChecked:"触发检查", umountStatCheckedUnit:"次", umountStatMounted:"卸载挂载", umountStatMountedUnit:"个", umountStatAvg:"平均", umountSelected:"已选", umountHotDone:"已即时热生效", umountNoApps:"没有符合安全护栏的应用", umountModeOff:"关闭", umountModeCustom:"自定义", umountModeGlobal:"全局卸载", umountOffTitle:"无痕卸载：已关闭", umountDefaultHint:"默认关闭 · 点击配置", umountCustomTitle:"自定义白名单", umountCustomUnit:"个应用", umountGlobalTitle:"全局卸载", umountGlobalScope:"全部普通应用", umountStatOff:"已关闭", umountStatCustom:"自定义", umountStatGlobal:"全局生效", umountGlobalExcept:"排除", umountGlobalExceptUnit:"个应用", umountGlobalListTitle:"勾选要排除的应用", umountStatInject:"注入平均", umountSaveExclude:"保存排除列表", umountModeHintOff:"卸载功能已关闭（默认），切换为「自定义」或「全局卸载」即可启用", umountModeHintGlobal:"默认对全部普通应用启用无痕卸载；勾选应用会写入例外清单，不再卸载。系统与孤立进程始终排除。",
    policyPreset:"运行策略预设", policyPresetHint:"一键组合加载器、卸载与作用域同步", policyStealth:"极简隐身", policyBalanced:"均衡日常", policyCompat:"兼容排障", policyAppliedHint:"策略已应用；加载器切换需重启生效，卸载与作用域已热生效", originLabel:"运行来源", originModule:"普通模块", originBuiltin:"内置加载", nativeSkip:"Native 跳过", scopeSyncTitle:"作用域同步", expandExternal:"自动同步外部模块作用域", expandExternalHint:"开启后同步第三方模块配置的普通 App；关闭时仅同步 Vector 作用域", expandExternalSaved:"已切换并触发零中断热刷", expandExternalFail:"切换失败：",
    syncScope:"一键同步并热刷", syncing:"正在同步作用域...", syncDone:"作用域已同步并热刷", syncFail:"同步失败：",
    diagExport:"导出诊断包", diagExporting:"正在生成脱敏诊断包...", diagExported:"已导出至", diagExportFail:"导出失败：", diagPrivacy:"不含序列号、IMEI、MAC 等个人标识",
    diagExportedDir:"已导出至下载目录", diagSheetSuffix:"诊断包", diagSummaryTitle:"核心摘要", diagFeedbackTitle:"反馈方式",
    diagFeedbackQQ:"请打开 QQ 群 {qq}，进入群文件或聊天窗口点击「文件 → Download」，选择 {file} 发送反馈。",
    diagCopySummary:"复制核心摘要", diagCopyQQ:"复制 QQ 群号 (1136233660)", diagGithub:"GitHub 反馈",
    diagCopied:"核心摘要已复制", diagQQCopied:"已复制群号 1136233660，请进群上传 Download 目录下的诊断包", diagCopyFail:"复制失败，请长按文本手动复制", diagGithubCopied:"已复制 Issues 链接",
    diagHealthHint:"守护未运行也可导出，结果保存到 Download 目录",
    aboutQQGroup:"QQ 交流群 · 1136233660", aboutQQCopied:"已复制 QQ 群号：1136233660",
    diagAutoFaultTitle:"检测到熔断或注入器未正常运行", diagAutoFaultLead:"已自动生成脱敏诊断包。",
    appearance:"外观与色彩引擎", uiStyle:"UI 风格", uiStyleHint:"默认 MIUIX 高通透玻璃风格，可切换 Material 3",
    themeMode:"深浅模式", themeModeHint:"跟随系统、暗夜翡翠或冰川浅色",
    themeSystem:"跟随系统", themeDark:"深色 (暗夜翡翠)", themeLight:"浅色",
    colorStyle:"色彩风格", colorStyleHint:"动态色相与通透氛围策略", accentColor:"强调色",
    general:"通用与安全", language:"界面语言", languageHint:"简体中文 / 繁體中文 / English / 日本語",
    bootGuard:"单次开机失败自动终止", bootGuardHint:"由 boot_guard.cnt 与 disable 文件共同保证",
    logsTitle:"运行日志", clearAllLogs:"一键清空", tail:"查看", clear:"清空",
    cleared:"日志已清空", clearFail:"清空失败：", emptyLog:"(日志为空)",
    logMaxTitle:"日志自动清理上限", logMaxHint:"单份日志超过上限后自动轮转",
    logMax128:"128 KB（轻量）", logMax256:"256 KB（默认）", logMax512:"512 KB（详尽）", logMaxOff:"关闭（仅手动）",
    cleanBoot:"开机自动清理旧日志", cleanBootHint:"下次开机清空上一轮运行日志，保留当次启动记录",
    policySaved:"日志策略已保存", policySaveFail:"日志策略保存失败：",
    aboutTitle:"关于作者", authorLine:"作者：wangxin3531 · 致谢 Mufanc",
    aboutDesc:"面向 Android 12–17 (ARM64/ARM32) 的轻量级 eBPF Zygote 注入与兼容框架，采用私有 ELF 加载器与单次开机熔断保护。",
    loading:"加载中...", saved:"已保存", writeFail:"写入失败：", badModuleId:"非法模块 ID",
    loaderSwitched:"加载器档位已切换，请重启注入器生效", forceUprobeSwitched:"触发引擎档位已切换，请点击「重启注入器」生效", healthCheck:"环境体检", healthCheckTitle:"一键环境体检", healthCheckLoading:"正在采集运行状态…", healthCheckFail:"体检失败：", healthCardEbpf:"eBPF 与 BTF", healthCardPage:"16 KB 页与二进制", healthCardSel:"SELinux 基线", healthCardPower:"常驻功耗基线", healthCardInject:"冷启遥测（最近 20 次）", healthCardQuarantine:"模块隔离清单", healthOk:"正常", healthWarn:"需关注", healthNoQuarantine:"暂无隔离模块", healthResetQuarantine:"重置隔离", healthResetDone:"已重置隔离状态", memLabel:"内存", threadsLabel:"线程", umountAvgShort:"卸载均值", injectAvgShort:"注入均值", injectP95Short:"p95", noBridge:"未检测到 KSU WebUI 桥接，当前为预览模式"
  },
  "zh-TW": {
    subtitle:"eBPF Zygote 注入框架",
    tabHome:"概覽", tabModules:"模組", tabSettings:"設定",
    running:"執行中", stopped:"未執行", disabled:"已停用", breaker:"熔斷 / 保護中",
    triggerEngine:"觸發引擎", loaderEngine:"載入器", scopeEntries:"作用域條目", bootGuardShort:"開機保護",
    loaderSwitchTitle:"執行檔位切換", privateLoader:"私有 ELF 載入器（推薦）",
    privateLoaderHint:"預設開啟；關閉後寫入 use_system_linker.flag 回退系統 linker，重啟注入器生效",
    forceUprobe:"強制 Uprobe 觸發引擎",
    forceUprobeHint:"預設關閉（自動選擇 tracepoint）；開啟後寫入 force_uprobe.flag 強制走 uprobe 檔，失敗自動回退 tracepoint，重啟注入器生效",
    forceUprobeActive:"uprobe 已生效", forceUprobeFallback:"已回退 tracepoint",
    loaderPrivate:"私有 ELF", loaderSystem:"系統 linker", loaderActive:"目前生效", loaderPending:"重啟後生效",
    restart:"重啟注入器", softReload:"零中斷熱刷", softReloading:"已送出 SIGUSR1 熱刷", softRebootPrep:"軟重啟準備", softRebootPrepDone:"準備完成，請點擊管理器「軟重啟」", diagnostics:"診斷摘要", restarting:"已觸發重啟注入器", managerTitle:"獨立管理器共存", managerText:"偵測到獨立版 org.matrix.vector.manager：寄生入口預設讓位於獨立 APK。如需寄生模式，請卸載獨立 APK 並強停 com.android.shell。",
    conflictTitle:"偵測到多框架衝突", conflictMods:"衝突模組",
    bootTitle:"開機熔斷保護已觸發", bootText:"上次開機未完成，已自動寫入 disable 停止載入。",
    bootOk:"正常", bootTripped:"已熔斷", circuitOk:"熔斷器正常", circuitOpen:"熔斷開啟",
    crashCount:"崩潰計數",
    telemTitle:"eBPF 遙測", telemHint:"核心端聚合 · 零額外磁碟 I/O",
    telemFork:"Zygote fork", telemTp:"白名單命中", telemSkipUid:"UID 跳過", telemSkipNested:"巢狀跳過",
    telemUprobe:"Uprobe 命中", telemNative:"原生命中", telemEmitFail:"通道滿兜底", telemHit:"命中總數", telemSkip:"跳過總數",
    telemKernelLatency:"核心探針耗時", telemE2eLatency:"端到端注入耗時", telemEmpty:"等待首輪遙測資料",
    mainPayload:"主載荷", mainTag:"主載荷", thirdPartyMods:"第三方 Zygisk 模組", ksuScan:"KSU 模組目錄掃描",
    modCountUnit:"個模組", noThirdMods:"暫未發現第三方 Zygisk 模組", noMainFramework:"獨立運行模式（未啟用 XP 框架）",
    statusOk:"作用中", statusFail:"載入失敗", statusPending:"待觸發",
    enabled:"已啟用", modDisabled:"已停用", failReason:"失敗原因",
    moduleOn:"模組已啟用", moduleOff:"模組已停用", needReload:"重啟注入器或目標應用生效",
    moduleScope:"作用域", scopePanelTitle:"模組作用域", cancel:"取消",
    scopeGlobal:"跟隨全域", scopeSystem:"僅系統服務", scopeScoped:"獨立指定應用", scopeNone:"不注入程序",
    scopeGlobalHint:"未設定作用域檔案或含 *，沿用全域模組清單", scopeSystemHint:"僅對 system_server (uid:1000) 注入；密鑰/系統級模組建議選此項，避免誤注入一般應用導致閃退",
    scopeScopedHint:"只對勾選的應用與指定 UID 注入", scopeNoneHint:"該模組不再注入任何程序",
    scopeGlobalBadge:"全域", scopeSystemBadge:"僅系統", scopeScopedBadge:"獨立", scopeNoneBadge:"不注入",
    scopeSearchApp:"搜尋應用名稱或包名…", scopeManualPkg:"手動輸入包名", scopeAddPkg:"新增", scopeInvalidPkg:"包名格式不合法",
    scopeNoSelection:"請至少選擇一個應用或系統服務", scopeNoApps:"暫無可選第三方應用，可在上方手動輸入包名",
    scopeAppsLoading:"應用清單載入中...", scopeSave:"儲存並熱生效", scopeSaved:"作用域已儲存，已同步並熱生效",
    scopeSaveFail:"儲存作用域失敗: ", scopeLoadFail:"讀取作用域失敗: ", scopeSystemServer:"system_server (uid:1000)",
    scopeTitle:"目前生效作用域", searchPlaceholder:"搜尋應用名、套件名、UID 或模組名...",
    scopeInitTitle:"第三方模組作用域初始化", scopeInitDesc:"已自動識別第三方模組並產生保守作用域；確認後立即熱生效。",
    scopeInitConfirm:"確認並立即熱生效", scopeInitAdjust:"逐項微調", scopeInitPending:"待確認", scopeInitSuggest:"建議指定目標應用",
    scopeInitAuto:"自動歸類", scopeInitManual:"手動配置", scopeInitSourceDefault:"預設兜底", scopeInitSourceBridged:"已橋接外部配置",
    scopeInitRestartHint:"含密鑰/隱藏清單類模組：system_server 作用域建議重啟後完全生效。", scopeInitHotHint:"確認後執行零中斷熱刷；下次開機仍會自動歸類。",
    scopeInitDone:"已熱生效，重開目標應用即可生效", scopeInitDoneRestart:"已熱生效；涉及系統服務模組，建議重啟一次使全鏈路狀態最乾淨", scopeInitFail:"初始化失敗：",
    scopeAutoBadge:"自動", scopeManualBadge:"手動",
    scopeRestoreAuto:"恢復自動歸類", scopeRestoreHint:"刪除目前手動作用域，依分類規則重新產生。", scopeRestoreDone:"已恢復自動歸類並熱刷", scopeRestoreFail:"恢復自動歸類失敗：",
    catKeymint:"密鑰/系統", catApplist:"隱藏清單", catSeccomp:"Seccomp 過濾", catMedia:"儲存路徑 / MediaProvider", catGeneric:"通用模組",
    scopeEntriesHint:"點擊以唯讀方式查看目前生效作用域", umountTitle:"精準卸載", umountDefault:"精準卸載：預設關閉", umountWhitelist:"精準卸載：白名單 ", umountCount:" · 已卸載 ", umountTimes:" 次", umountHintOff:"umount.list 未生效", umountHintOn:"白名單卸載已生效", scopeActiveUnit:"條生效", noMatch:"沒有符合的結果", emptyList:"清單為空",
    scopeConflictHint:"分區錯位：期望 {exp}，實際 {act}（{rp}）", scopeConflictRepaired:"已自動糾正", scopeConflictManual:"需手動確認", scopeResetAuto:"重設為自動分類",
    earlyBootMissedHint:"早啟動漏注：{mods} 已啟用，但 {proc} 本輪沒有被注入。請軟重啟後重新檢查，不要直接結束該程序。", earlyBootMissedAction:"軟重啟重載",
    scopeReadonly:"唯讀", scopeReadonlyHint:"資料來自 root 側 scope_detail.state，僅供檢視，不支援增刪改。", scopeUid:"UID", uidShort:"UID", sameUid:"同 UID", filterAll:"全部", filterSelected:"已選", filterUser:"使用者應用", manualToggle:"手動輸入", manualHint:"套件名或 uid:xxxx", uidSearchHint:"搜尋應用名稱、套件名或 UID…", scenePreset:"場景預設", scenePresetHint:"四套一鍵夜景 / 通透 / 莫奈 / 極客主題", presetNight:"暗夜翡翠", presetGlass:"澎湃通透", presetMonet:"莫奈靜謐", presetCompact:"極客緊湊", motionLevel:"動效檔位", motionHint:"彈簧 / 簡潔 / 減弱，尊重系統減少動效", motionSpring:"靈動彈簧", motionSimple:"簡潔過渡", motionReduced:"減弱動效", densityLevel:"清單緊湊度", densityHint:"舒適留白或一屏看全", densityComfort:"舒適", densityCompact:"緊湊", umountPageTitle:"無痕卸載", umountPageHint:"只允許 UID 10000–89999 的普通應用；禁止 * 與系統 UID", umountStatSelected:"已選應用", umountStatChecked:"觸發檢查", umountStatCheckedUnit:"次", umountStatMounted:"卸載掛載", umountStatMountedUnit:"個", umountStatAvg:"平均", umountSelected:"已選", umountHotDone:"已即時熱生效", umountNoApps:"沒有符合安全護欄的應用", umountModeOff:"關閉", umountModeCustom:"自訂", umountModeGlobal:"全域卸載", umountOffTitle:"無痕卸載：已關閉", umountDefaultHint:"預設關閉 · 點擊設定", umountCustomTitle:"自訂白名單", umountCustomUnit:"個應用", umountGlobalTitle:"全域卸載", umountGlobalScope:"全部一般應用", umountStatOff:"已關閉", umountStatCustom:"自訂", umountStatGlobal:"全域生效", umountGlobalExcept:"排除", umountGlobalExceptUnit:"個應用", umountGlobalListTitle:"勾選要排除的應用", umountStatInject:"注入平均", umountSaveExclude:"儲存排除清單", umountModeHintOff:"卸載功能已關閉（預設），切換為「自訂」或「全域卸載」即可啟用", umountModeHintGlobal:"預設對全部一般應用啟用無痕卸載；勾選應用會寫入例外清單，不再卸載。系統與孤立進程始終排除。",
    policyPreset:"執行策略預設", policyPresetHint:"一鍵組合載入器、卸載與作用域同步", policyStealth:"極簡隱身", policyBalanced:"均衡日常", policyCompat:"相容排障", policyAppliedHint:"策略已套用；載入器切換需重新啟動，卸載與作用域已熱生效", originLabel:"執行來源", originModule:"一般模組", originBuiltin:"內建載入", nativeSkip:"Native 跳過", scopeSyncTitle:"作用域同步", expandExternal:"自動同步外部模組作用域", expandExternalHint:"開啟後同步第三方模組設定的普通 App；關閉時僅同步 Vector 作用域", expandExternalSaved:"已切換並觸發零中斷熱刷", expandExternalFail:"切換失敗：",
    syncScope:"一鍵同步並熱刷", syncing:"正在同步作用域...", syncDone:"作用域已同步並熱刷", syncFail:"同步失敗：",
    diagExport:"匯出診斷包", diagExporting:"正在產生脫敏診斷包...", diagExported:"已匯出至", diagExportFail:"匯出失敗：", diagPrivacy:"不含序號、IMEI、MAC 等個人識別",
    diagExportedDir:"已匯出至下載目錄", diagSheetSuffix:"診斷包", diagSummaryTitle:"核心摘要", diagFeedbackTitle:"回報方式",
    diagFeedbackQQ:"請開啟 QQ 群 {qq}，進入群檔案或聊天視窗點「檔案 → Download」，選擇 {file} 送出回報。",
    diagCopySummary:"複製核心摘要", diagCopyQQ:"複製 QQ 群號 (1136233660)", diagGithub:"GitHub 回報",
    diagCopied:"核心摘要已複製", diagQQCopied:"已複製群號 1136233660，請進群上傳 Download 目錄下的診斷包", diagCopyFail:"複製失敗，請長按文字手動複製", diagGithubCopied:"已複製 Issues 連結",
    diagHealthHint:"守護未執行也可匯出，結果儲存到 Download 目錄",
    aboutQQGroup:"QQ 交流群 · 1136233660", aboutQQCopied:"已複製 QQ 群號：1136233660",
    diagAutoFaultTitle:"偵測到熔斷或注入器未正常執行", diagAutoFaultLead:"已自動產生脫敏診斷包。",
    appearance:"外觀與色彩引擎", uiStyle:"UI 風格", uiStyleHint:"預設 MIUIX 高通透玻璃風格，可切換 Material 3",
    themeMode:"深淺模式", themeModeHint:"跟隨系統、暗夜翡翠或冰川淺色",
    themeSystem:"跟隨系統", themeDark:"深色 (暗夜翡翠)", themeLight:"淺色",
    colorStyle:"色彩風格", colorStyleHint:"動態色相與通透氛圍策略", accentColor:"強調色",
    general:"一般與安全", language:"介面語言", languageHint:"简体中文 / 繁體中文 / English / 日本語",
    bootGuard:"單次開機失敗自動終止", bootGuardHint:"由 boot_guard.cnt 與 disable 檔案共同保證",
    logsTitle:"執行日誌", clearAllLogs:"一鍵清空", tail:"檢視", clear:"清空",
    cleared:"日誌已清空", clearFail:"清空失敗：", emptyLog:"(日誌為空)",
    logMaxTitle:"日誌自動清理上限", logMaxHint:"單份日誌超過上限後自動輪轉",
    logMax128:"128 KB（輕量）", logMax256:"256 KB（預設）", logMax512:"512 KB（詳盡）", logMaxOff:"關閉（僅手動）",
    cleanBoot:"開機自動清理舊日誌", cleanBootHint:"下次開機清空上一輪執行日誌，保留當次啟動記錄",
    policySaved:"日誌策略已儲存", policySaveFail:"日誌策略儲存失敗：",
    aboutTitle:"關於作者", authorLine:"作者：wangxin3531 · 致謝 Mufanc",
    aboutDesc:"面向 Android 12–17 (ARM64/ARM32) 的輕量級 eBPF Zygote 注入與相容框架，採用私有 ELF 載入器與單次開機熔斷保護。",
    loading:"載入中...", saved:"已儲存", writeFail:"寫入失敗：", badModuleId:"無效模組 ID",
    loaderSwitched:"載入器檔位已切換，請重啟注入器生效", forceUprobeSwitched:"觸發引擎檔位已切換，請點擊「重啟注入器」生效", healthCheck:"環境體檢", healthCheckTitle:"一鍵環境體檢", healthCheckLoading:"正在收集執行狀態…", healthCheckFail:"體檢失敗：", healthCardEbpf:"eBPF 與 BTF", healthCardPage:"16 KB 頁與二進位", healthCardSel:"SELinux 基線", healthCardPower:"常駐功耗基準", healthCardInject:"冷啟遙測（最近 20 次）", healthCardQuarantine:"模組隔離清單", healthOk:"正常", healthWarn:"需注意", healthNoQuarantine:"暫無隔離模組", healthResetQuarantine:"重置隔離", healthResetDone:"已重置隔離狀態", memLabel:"記憶體", threadsLabel:"執行緒", umountAvgShort:"卸載均值", injectAvgShort:"注入均值", injectP95Short:"p95", noBridge:"未偵測到 KSU WebUI 橋接，目前為預覽模式"
  },
  "en": {
    subtitle:"eBPF Zygote Injection Framework",
    tabHome:"Home", tabModules:"Modules", tabSettings:"Settings",
    running:"Running", stopped:"Stopped", disabled:"Disabled", breaker:"Circuit / Guard",
    triggerEngine:"Trigger", loaderEngine:"Loader", scopeEntries:"Scope", bootGuardShort:"Boot Guard",
    loaderSwitchTitle:"Run Mode", privateLoader:"Private ELF Loader (Recommended)",
    privateLoaderHint:"On by default; turning off writes use_system_linker.flag to fall back to system linker after reload",
    forceUprobe:"Force Uprobe Trigger",
    forceUprobeHint:"Off by default (auto-selects tracepoint). Turning on writes force_uprobe.flag to force the uprobe path; failures fall back to tracepoint. Reload the injector to apply.",
    forceUprobeActive:"uprobe active", forceUprobeFallback:"Fell back to tracepoint",
    loaderPrivate:"Private ELF", loaderSystem:"System linker", loaderActive:"Active", loaderPending:"Applies on reload",
    restart:"Restart Injector", softReload:"Zero-downtime Reload", softReloading:"SIGUSR1 soft reload sent", softRebootPrep:"Soft Reboot Prep", softRebootPrepDone:"Prep done; tap the manager Soft Reboot button", diagnostics:"Diagnostics", restarting:"Injector reload triggered", managerTitle:"Standalone Manager", managerText:"org.matrix.vector.manager is installed; the parasitic entry yields to the standalone APK. To use parasitic mode, uninstall the standalone APK and force-stop com.android.shell.",
    conflictTitle:"Framework Conflict Detected", conflictMods:"Conflicting modules",
    bootTitle:"Boot-Loop Guard Tripped", bootText:"Previous boot did not complete; disable file was created automatically.",
    bootOk:"Healthy", bootTripped:"Tripped", circuitOk:"Circuit closed", circuitOpen:"Circuit open",
    crashCount:"Crashes",
    telemTitle:"eBPF Telemetry", telemHint:"Kernel-side aggregates · zero extra disk I/O",
    telemFork:"Zygote fork", telemTp:"Allowlist hit", telemSkipUid:"UID skip", telemSkipNested:"Nested skip",
    telemUprobe:"Uprobe hit", telemNative:"Native hit", telemEmitFail:"Channel full fallback", telemHit:"Total hits", telemSkip:"Total skips",
    telemKernelLatency:"Kernel probe latency", telemE2eLatency:"End-to-end injection latency", telemEmpty:"Waiting for first telemetry sample",
    mainPayload:"Primary Payload", mainTag:"Primary", thirdPartyMods:"Third-Party Zygisk Modules", ksuScan:"KSU modules directory",
    modCountUnit:"modules", noThirdMods:"No third-party Zygisk modules found", noMainFramework:"Standalone mode (no XP framework)",
    statusOk:"Active", statusFail:"Failed", statusPending:"Pending",
    enabled:"Enabled", modDisabled:"Disabled", failReason:"Failure detail",
    moduleOn:"Module enabled", moduleOff:"Module disabled", needReload:"Reload injector or target app",
    moduleScope:"Scope", scopePanelTitle:"Module scope", cancel:"Cancel",
    scopeGlobal:"Follow global", scopeSystem:"System only", scopeScoped:"Selected apps", scopeNone:"No injection",
    scopeGlobalHint:"No scope file or contains *, use the global module list", scopeSystemHint:"Inject only system_server (uid:1000); recommended for key/system modules to avoid crashing normal apps",
    scopeScopedHint:"Inject only the checked apps and listed UIDs", scopeNoneHint:"This module will not inject any process",
    scopeGlobalBadge:"Global", scopeSystemBadge:"System", scopeScopedBadge:"Scoped", scopeNoneBadge:"None",
    scopeSearchApp:"Search app name or package…", scopeManualPkg:"Enter package name", scopeAddPkg:"Add", scopeInvalidPkg:"Invalid package name",
    scopeNoSelection:"Select at least one app or system service", scopeNoApps:"No third-party apps; enter a package name above",
    scopeAppsLoading:"Loading apps...", scopeSave:"Save and apply", scopeSaved:"Scope saved, synced and hot-applied",
    scopeSaveFail:"Failed to save scope: ", scopeLoadFail:"Failed to read scope: ", scopeSystemServer:"system_server (uid:1000)",
    scopeTitle:"Active Scope", searchPlaceholder:"Search app, package, UID, or module...",
    scopeInitTitle:"Third-Party Module Scope Bootstrap", scopeInitDesc:"Third-party modules were auto-classified with conservative scopes. Confirm to apply now.",
    scopeInitConfirm:"Confirm & Apply Now", scopeInitAdjust:"Fine-tune", scopeInitPending:"Pending", scopeInitSuggest:"Specify target apps",
    scopeInitAuto:"Auto", scopeInitManual:"Manual", scopeInitSourceDefault:"Default fallback", scopeInitSourceBridged:"Bridged external config",
    scopeInitRestartHint:"Keymint/app-list modules included: a reboot is recommended for full system_server scope.", scopeInitHotHint:"Confirm applies a zero-downtime reload; modules stay auto-classified on next boot.",
    scopeInitDone:"Hot-applied; reopen the target app to take effect", scopeInitDoneRestart:"Hot-applied; system service modules may need one reboot for a clean full-chain state", scopeInitFail:"Bootstrap failed: ",
    scopeAutoBadge:"Auto", scopeManualBadge:"Manual",
    scopeRestoreAuto:"Restore auto-classification", scopeRestoreHint:"Delete the manual scope file and regenerate it from classification rules.", scopeRestoreDone:"Auto-classification restored and hot-applied", scopeRestoreFail:"Restore auto-classification failed: ",
    catKeymint:"Keymint/System", catApplist:"App list hide", catSeccomp:"Seccomp filter", catMedia:"Storage / MediaProvider", catGeneric:"Generic module",
    scopeEntriesHint:"Tap to view the active scope (read-only)", umountTitle:"Precise umount", umountDefault:"Precise umount: disabled by default", umountWhitelist:"Precise umount: whitelist ", umountCount:" · unmounted ", umountTimes:" times", umountHintOff:"umount.list is not active", umountHintOn:"Whitelist umount is active", scopeActiveUnit:"active", noMatch:"No matching entries", emptyList:"List is empty",
    scopeConflictHint:"Partition mismatch: expected {exp}, got {act} ({rp})", scopeConflictRepaired:"auto-corrected", scopeConflictManual:"needs review", scopeResetAuto:"Reset to auto",
    earlyBootMissedHint:"Early-boot miss: {mods} is enabled but {proc} was not injected this boot. Soft-reload and recheck; do not kill that process.", earlyBootMissedAction:"Soft reload",
    scopeReadonly:"Read-only", scopeReadonlyHint:"Sourced from root-side scope_detail.state. View only; no add, edit, or delete.", scopeUid:"UID", uidShort:"UID", sameUid:"Same UID", filterAll:"All", filterSelected:"Selected", filterUser:"User apps", manualToggle:"Manual", manualHint:"package or uid:xxxx", uidSearchHint:"Search app name, package, or UID…", scenePreset:"Scene presets", scenePresetHint:"Four one-tap night, glass, Monet, and compact themes", presetNight:"Night Emerald", presetGlass:"MIUIX Glass", presetMonet:"Material You", presetCompact:"Compact Pro", motionLevel:"Motion level", motionHint:"Spring, simple, or reduced; respects system reduced motion", motionSpring:"Spring", motionSimple:"Simple", motionReduced:"Reduced", densityLevel:"List density", densityHint:"Comfortable whitespace or more on one screen", densityComfort:"Comfortable", densityCompact:"Compact", umountPageTitle:"Umount", umountPageHint:"Only ordinary apps with UID 10000–89999; * and system UIDs are forbidden", umountStatSelected:"Selected apps", umountStatChecked:"Checks", umountStatCheckedUnit:"times", umountStatMounted:"Mounts removed", umountStatMountedUnit:"items", umountStatAvg:"avg", umountSelected:"Selected", umountHotDone:"Applied instantly", umountNoApps:"No app matches the safety guard", umountModeOff:"Off", umountModeCustom:"Custom", umountModeGlobal:"Global", umountOffTitle:"Umount: off", umountDefaultHint:"Off by default · tap to configure", umountCustomTitle:"Custom whitelist", umountCustomUnit:"apps", umountGlobalTitle:"Global umount", umountGlobalScope:"All ordinary apps", umountStatOff:"Off", umountStatCustom:"Custom", umountStatGlobal:"Global active", umountGlobalExcept:"Excluded", umountGlobalExceptUnit:"apps", umountGlobalListTitle:"Tick apps to exclude", umountStatInject:"inject avg", umountSaveExclude:"Save exceptions", umountModeHintOff:"Umount is off by default. Switch to Custom or Global to enable it.", umountModeHintGlobal:"Umount applies to all ordinary apps by default. Tick an app to add it to the exception list and leave it untouched. System and isolated processes are always excluded.",
    policyPreset:"Runtime policy", policyPresetHint:"One-tap loader, umount, and scope sync combo", policyStealth:"Stealth", policyBalanced:"Balanced", policyCompat:"Compatibility", policyAppliedHint:"Policy applied; loader changes need a reboot, umount and scope are live", originLabel:"Runtime origin", originModule:"Module", originBuiltin:"Built-in", nativeSkip:"Native skipped", scopeSyncTitle:"Scope Sync", expandExternal:"Auto-sync external module scopes", expandExternalHint:"When on, sync ordinary apps configured by third-party modules; when off, sync Vector scopes only", expandExternalSaved:"Toggled; zero-downtime reload triggered", expandExternalFail:"Toggle failed: ",
    syncScope:"Sync & Hot Reload", syncing:"Synchronizing scope...", syncDone:"Scope synced and hot-reloaded", syncFail:"Sync failed: ",
    diagExport:"Export diagnostics", diagExporting:"Building sanitized diagnostics...", diagExported:"Saved to", diagExportFail:"Export failed: ", diagPrivacy:"No serial, IMEI, MAC, or other personal identifiers",
    diagExportedDir:"Saved to Download", diagSheetSuffix:" diagnostics", diagSummaryTitle:"Summary", diagFeedbackTitle:"How to report",
    diagFeedbackQQ:"Open QQ group {qq}, go to group files or the chat, tap “File → Download”, pick {file} and send it back.",
    diagCopySummary:"Copy summary", diagCopyQQ:"Copy QQ group (1136233660)", diagGithub:"GitHub issues",
    diagCopied:"Summary copied", diagQQCopied:"Group 1136233660 copied — upload the Download package in the group", diagCopyFail:"Copy failed, long-press the text to copy", diagGithubCopied:"Issues link copied",
    diagHealthHint:"Works even if the daemon is down; saved to Download",
    aboutQQGroup:"QQ group · 1136233660", aboutQQCopied:"QQ group number copied: 1136233660",
    diagAutoFaultTitle:"Circuit breaker tripped or injector not running", diagAutoFaultLead:"A sanitized diagnostics package was generated automatically.",
    appearance:"Appearance & Color Engine", uiStyle:"UI Style", uiStyleHint:"MIUIX translucent glass by default, Material 3 optional",
    themeMode:"Theme Mode", themeModeHint:"Follow system, Night Emerald, or light",
    themeSystem:"System", themeDark:"Dark (Night Emerald)", themeLight:"Light",
    colorStyle:"Color Style", colorStyleHint:"Dynamic hue and translucent atmosphere", accentColor:"Accent Color",
    general:"General & Safety", language:"Language", languageHint:"简体中文 / 繁體中文 / English / 日本語",
    bootGuard:"Auto-disable after one failed boot", bootGuardHint:"Enforced by boot_guard.cnt and the disable file",
    logsTitle:"Runtime Logs", clearAllLogs:"Clear All", tail:"Tail", clear:"Clear",
    cleared:"Logs cleared", clearFail:"Clear failed: ", emptyLog:"(Log is empty)",
    logMaxTitle:"Log rotation limit", logMaxHint:"Auto-rotate each log once it exceeds the limit",
    logMax128:"128 KB (Light)", logMax256:"256 KB (Default)", logMax512:"512 KB (Detailed)", logMaxOff:"Off (manual only)",
    cleanBoot:"Clear old logs on boot", cleanBootHint:"Wipe previous run logs at next boot; keep this boot's startup record",
    policySaved:"Log policy saved", policySaveFail:"Save failed: ",
    aboutTitle:"About", authorLine:"Author: wangxin3531 · Credits: Mufanc",
    aboutDesc:"Lightweight eBPF Zygote injection and compatibility framework for Android 12–17 (ARM64/ARM32) with private ELF loader and single-boot guard.",
    loading:"Loading...", saved:"Saved", writeFail:"Write failed: ", badModuleId:"Invalid module ID",
    loaderSwitched:"Loader mode updated; restart injector to apply", forceUprobeSwitched:"Trigger engine mode updated; tap Restart Injector to apply", healthCheck:"Health Check", healthCheckTitle:"Environment Health Check", healthCheckLoading:"Collecting runtime state…", healthCheckFail:"Health check failed: ", healthCardEbpf:"eBPF & BTF", healthCardPage:"16 KB page & binary", healthCardSel:"SELinux baseline", healthCardPower:"Resident power baseline", healthCardInject:"Cold-start telemetry (last 20)", healthCardQuarantine:"Quarantined modules", healthOk:"OK", healthWarn:"Attention", healthNoQuarantine:"No quarantined modules", healthResetQuarantine:"Reset quarantine", healthResetDone:"Quarantine state reset", memLabel:"Memory", threadsLabel:"threads", umountAvgShort:"umount avg", injectAvgShort:"inject avg", injectP95Short:"p95", noBridge:"KSU WebUI bridge not detected (preview mode)"
  },
  "ja": {
    subtitle:"eBPF Zygote インジェクション基盤",
    tabHome:"概要", tabModules:"モジュール", tabSettings:"設定",
    running:"動作中", stopped:"停止中", disabled:"無効", breaker:"保護 / 遮断中",
    triggerEngine:"トリガー", loaderEngine:"ローダー", scopeEntries:"スコープ数", bootGuardShort:"起動保護",
    loaderSwitchTitle:"実行モード切替", privateLoader:"プライベート ELF ローダー（推奨）",
    privateLoaderHint:"既定で有効。無効にすると use_system_linker.flag を作成し、再起動後にシステム linker へ切替",
    forceUprobe:"Uprobe トリガーを強制",
    forceUprobeHint:"既定は無効（tracepoint を自動選択）。有効にすると force_uprobe.flag を書き込み uprobe を強制し、失敗時は tracepoint へ自動フォールバック。インジェクター再起動後に適用",
    forceUprobeActive:"uprobe 適用中", forceUprobeFallback:"tracepoint にフォールバック",
    loaderPrivate:"Private ELF", loaderSystem:"System linker", loaderActive:"適用中", loaderPending:"再起動後に適用",
    restart:"インジェクター再起動", softReload:"無停止リロード", softReloading:"SIGUSR1 を送信しました", softRebootPrep:"ソフト再起動準備", softRebootPrepDone:"準備完了。マネージャーの「ソフト再起動」を押してください", diagnostics:"診断サマリー", restarting:"再起動を開始しました", managerTitle:"スタンドアロンマネージャー", managerText:"org.matrix.vector.manager がインストールされています。寄生エントリはスタンドアロン APK を優先します。寄生モードを使うには、スタンドアロン APK をアンインストールし、com.android.shell を強制停止してください。",
    conflictTitle:"フレームワーク競合を検出", conflictMods:"競合モジュール",
    bootTitle:"起動ループ保護が作動", bootText:"前回の起動が未完了のため disable を作成して停止しました。",
    bootOk:"正常", bootTripped:"作動済み", circuitOk:"ブレーカー正常", circuitOpen:"ブレーカー開放",
    crashCount:"クラッシュ",
    telemTitle:"eBPF テレメトリ", telemHint:"カーネル側集計 · 追加ディスク I/O なし",
    telemFork:"Zygote fork", telemTp:"ホワイトリスト命中", telemSkipUid:"UID スキップ", telemSkipNested:"ネストスキップ",
    telemUprobe:"Uprobe 命中", telemNative:"ネイティブ命中", telemEmitFail:"チャネル満杯フォールバック", telemHit:"命中合計", telemSkip:"スキップ合計",
    telemKernelLatency:"カーネルプローブ遅延", telemE2eLatency:"エンドツーエンド注入遅延", telemEmpty:"最初のテレメトリを待機中",
    mainPayload:"メインペイロード", mainTag:"メイン", thirdPartyMods:"サードパーティ Zygisk モジュール", ksuScan:"KSU モジュール走査",
    modCountUnit:"個", noThirdMods:"サードパーティ Zygisk モジュールはありません", noMainFramework:"スタンドアロンモード（XP フレームワーク未使用）",
    statusOk:"動作中", statusFail:"読込失敗", statusPending:"待機中",
    enabled:"有効", modDisabled:"無効", failReason:"失敗理由",
    moduleOn:"モジュールを有効化", moduleOff:"モジュールを無効化", needReload:"再起動または対象アプリ再起動で反映",
    moduleScope:"スコープ", scopePanelTitle:"モジュールスコープ", cancel:"キャンセル",
    scopeGlobal:"グローバルに従う", scopeSystem:"システムのみ", scopeScoped:"指定アプリのみ", scopeNone:"プロセスに注入しない",
    scopeGlobalHint:"スコープファイルなし、または * を含むためグローバル一覧に従う", scopeSystemHint:"system_server (uid:1000) のみに注入。鍵/システム系モジュールは通常アプリへの誤注入によるクラッシュ防止のため、この設定を推奨",
    scopeScopedHint:"選択したアプリと指定 UID のみに注入", scopeNoneHint:"このモジュールはどのプロセスにも注入しない",
    scopeGlobalBadge:"グローバル", scopeSystemBadge:"システム", scopeScopedBadge:"指定", scopeNoneBadge:"注入なし",
    scopeSearchApp:"アプリ名またはパッケージ名を検索…", scopeManualPkg:"パッケージ名を入力", scopeAddPkg:"追加", scopeInvalidPkg:"パッケージ名が不正です",
    scopeNoSelection:"アプリまたはシステムサービスを 1 つ以上選択してください", scopeNoApps:"選択できるサードパーティ製アプリがありません。上で手動入力できます",
    scopeAppsLoading:"アプリ一覧を読み込み中...", scopeSave:"保存して反映", scopeSaved:"スコープを保存し、同期して反映しました",
    scopeSaveFail:"スコープ保存失敗: ", scopeLoadFail:"スコープ読取失敗: ", scopeSystemServer:"system_server (uid:1000)",
    scopeTitle:"現在の有効スコープ", searchPlaceholder:"アプリ名・パッケージ名・UID・モジュール名で検索...",
    scopeInitTitle:"サードパーティモジュールスコープ初期化", scopeInitDesc:"サードパーティモジュールを自動分類し、保守的なスコープを生成しました。確認後すぐに反映します。",
    scopeInitConfirm:"確認して今すぐ反映", scopeInitAdjust:"個別調整", scopeInitPending:"確認待ち", scopeInitSuggest:"対象アプリの指定を推奨",
    scopeInitAuto:"自動分類", scopeInitManual:"手動設定", scopeInitSourceDefault:"既定フォールバック", scopeInitSourceBridged:"外部設定を橋渡し",
    scopeInitRestartHint:"鍵/アプリ非表示系を含むため、system_server スコープは再起動後に完全反映されます。", scopeInitHotHint:"確認後は無停止リロードを実行し、次回起動時も自動分類されます。",
    scopeInitDone:"反映済み。対象アプリを再度開いてください", scopeInitDoneRestart:"反映済み。システムサービス系モジュールは再起動で全経路を完全反映できます", scopeInitFail:"初期化失敗: ",
    scopeAutoBadge:"自動", scopeManualBadge:"手動",
    scopeRestoreAuto:"自動分類に戻す", scopeRestoreHint:"現在の手動スコープを削除し、分類ルールで再生成します。", scopeRestoreDone:"自動分類に戻し、反映しました", scopeRestoreFail:"自動分類への復元失敗: ",
    catKeymint:"鍵/システム", catApplist:"アプリ非表示", catSeccomp:"Seccomp フィルタ", catMedia:"ストレージ / MediaProvider", catGeneric:"汎用モジュール",
    scopeEntriesHint:"タップして現在の有効スコープを読み取り専用で表示", umountTitle:"精密アンマウント", umountDefault:"精密アンマウント：既定で無効", umountWhitelist:"精密アンマウント：ホワイトリスト ", umountCount:" · アンマウント ", umountTimes:" 回", umountHintOff:"umount.list は未適用", umountHintOn:"ホワイトリストアンマウント有効", scopeActiveUnit:"件有効", noMatch:"一致する項目がありません", emptyList:"リストは空です",
    scopeConflictHint:"パーティション不一致：期待 {exp}、実際 {act}（{rp}）", scopeConflictRepaired:"自動修正済み", scopeConflictManual:"要確認", scopeResetAuto:"自動分類に戻す",
    earlyBootMissedHint:"早期起動の注入漏れ：{mods} は有効ですが、今回は {proc} に注入されていません。ソフト再読み込み後に再確認してください。プロセスは終了しないでください。", earlyBootMissedAction:"ソフト再読み込み",
    scopeReadonly:"読み取り専用", scopeReadonlyHint:"root 側の scope_detail.state を参照。閲覧のみで、追加・編集・削除はできません。", scopeUid:"UID", uidShort:"UID", sameUid:"同一 UID", filterAll:"すべて", filterSelected:"選択済み", filterUser:"ユーザーアプリ", manualToggle:"手動入力", manualHint:"パッケージ名または uid:xxxx", uidSearchHint:"アプリ名・パッケージ名・UID を検索…", scenePreset:"シーンプリセット", scenePresetHint:"夜景・透過・モネ・コンパクトの4テーマ", presetNight:"ナイトエメラルド", presetGlass:"MIUIX Glass", presetMonet:"Material You", presetCompact:"Compact Pro", motionLevel:"モーション", motionHint:"スプリング / シンプル / 低減。システム設定を尊重", motionSpring:"スプリング", motionSimple:"シンプル", motionReduced:"低減", densityLevel:"リスト密度", densityHint:"ゆったり、または一画面に多く", densityComfort:"ゆったり", densityCompact:"コンパクト", umountPageTitle:"アンマウント", umountPageHint:"UID 10000–89999 の一般アプリのみ。* とシステム UID は禁止", umountStatSelected:"選択済みアプリ", umountStatChecked:"チェック", umountStatCheckedUnit:"回", umountStatMounted:"アンマウント", umountStatMountedUnit:"件", umountStatAvg:"平均", umountSelected:"選択済み", umountHotDone:"即時反映済み", umountNoApps:"安全ガードに合うアプリがありません", umountModeOff:"オフ", umountModeCustom:"カスタム", umountModeGlobal:"グローバル", umountOffTitle:"アンマウント：オフ", umountDefaultHint:"既定でオフ · タップして設定", umountCustomTitle:"カスタム許可リスト", umountCustomUnit:"個のアプリ", umountGlobalTitle:"グローバルアンマウント", umountGlobalScope:"すべての一般アプリ", umountStatOff:"オフ", umountStatCustom:"カスタム", umountStatGlobal:"グローバル有効", umountGlobalExcept:"除外", umountGlobalExceptUnit:"個のアプリ", umountGlobalListTitle:"除外するアプリを選択", umountStatInject:"注入平均", umountSaveExclude:"除外リストを保存", umountModeHintOff:"アンマウントは既定でオフです。「カスタム」または「グローバル」に切り替えると有効になります。", umountModeHintGlobal:"既定で全一般アプリをアンマウントします。アプリを選択すると例外リストに入り、アンマウントされません。システムと分離プロセスは常に除外されます。",
    policyPreset:"実行ポリシー", policyPresetHint:"ローダー・アンマウント・スコープを一括設定", policyStealth:"極簡ステルス", policyBalanced:"バランス", policyCompat:"互換診断", policyAppliedHint:"ポリシーを適用しました。ローダー変更は再起動が必要、アンマウントとスコープは即時反映", originLabel:"実行元", originModule:"通常モジュール", originBuiltin:"組み込み", nativeSkip:"Native スキップ", scopeSyncTitle:"スコープ同期", expandExternal:"外部モジュールのスコープを自動同期", expandExternalHint:"有効時はサードパーティモジュールが設定した通常アプリも同期し、無効時は Vector スコープのみ同期します", expandExternalSaved:"切替済み。無停止リロードを実行しました", expandExternalFail:"切替失敗: ",
    syncScope:"同期してホットリロード", syncing:"スコープを同期中...", syncDone:"スコープを同期しホットリロードしました", syncFail:"同期失敗: ",
    diagExport:"診断パッケージを出力", diagExporting:"マスク済み診断を生成中...", diagExported:"保存先", diagExportFail:"出力失敗: ", diagPrivacy:"シリアル・IMEI・MAC などの個人識別子を含みません",
    diagExportedDir:"Download に保存しました", diagSheetSuffix:" 診断パッケージ", diagSummaryTitle:"概要", diagFeedbackTitle:"報告方法",
    diagFeedbackQQ:"QQ グループ {qq} を開き、グループファイルまたはチャットで「ファイル → Download」から {file} を選んで送信してください。",
    diagCopySummary:"概要をコピー", diagCopyQQ:"QQ グループ番号をコピー (1136233660)", diagGithub:"GitHub で報告",
    diagCopied:"概要をコピーしました", diagQQCopied:"グループ番号 1136233660 をコピーしました。Download の診断パッケージをアップロードしてください", diagCopyFail:"コピーに失敗しました。長押しで手動コピーしてください", diagGithubCopied:"Issues リンクをコピーしました",
    diagHealthHint:"デーモン停止中でも出力可能。Download に保存されます",
    aboutQQGroup:"QQ グループ · 1136233660", aboutQQCopied:"QQ グループ番号をコピーしました: 1136233660",
    diagAutoFaultTitle:"サーキットブレーカ作動またはインジェクタ未稼働", diagAutoFaultLead:"マスク済み診断パッケージを自動生成しました。",
    appearance:"外観とカラーエンジン", uiStyle:"UI スタイル", uiStyleHint:"既定は MIUIX 透過ガラス、Material 3 へ切替可能",
    themeMode:"テーマ", themeModeHint:"システム連動・ナイトエメラルド・ライト",
    themeSystem:"システム連動", themeDark:"ダーク (ナイトエメラルド)", themeLight:"ライト",
    colorStyle:"カラー展開", colorStyleHint:"動的色相と透過アンビエント設定", accentColor:"アクセント色",
    general:"一般と保護", language:"表示言語", languageHint:"简体中文 / 繁體中文 / English / 日本語",
    bootGuard:"起動失敗 1 回で自動停止", bootGuardHint:"boot_guard.cnt と disable ファイルで制御",
    logsTitle:"動作ログ", clearAllLogs:"一括削除", tail:"表示", clear:"削除",
    cleared:"ログを削除しました", clearFail:"削除失敗: ", emptyLog:"(ログは空です)",
    logMaxTitle:"ログ自動削除の上限", logMaxHint:"各ログが上限を超えると自動でローテーション",
    logMax128:"128 KB (軽量)", logMax256:"256 KB (既定)", logMax512:"512 KB (詳細)", logMaxOff:"オフ (手動のみ)",
    cleanBoot:"起動時に旧ログを消去", cleanBootHint:"次回起動時に前回の実行ログを消去。今回の起動記録は保持",
    policySaved:"ログ設定を保存しました", policySaveFail:"保存失敗: ",
    aboutTitle:"作者について", authorLine:"作者: wangxin3531 · 謝辞: Mufanc",
    aboutDesc:"Android 12–17 (ARM64/ARM32) 向け軽量 eBPF Zygote インジェクション基盤。プライベート ELF ローダーと起動保護を搭載。",
    loading:"読み込み中...", saved:"保存しました", writeFail:"書き込み失敗: ", badModuleId:"不正なモジュール ID",
    loaderSwitched:"ローダー設定を変更しました。再起動で反映されます", forceUprobeSwitched:"トリガーモードを切り替えました。「インジェクター再起動」を押して適用してください", healthCheck:"環境診断", healthCheckTitle:"環境ヘルスチェック", healthCheckLoading:"実行状態を収集中…", healthCheckFail:"診断失敗: ", healthCardEbpf:"eBPF と BTF", healthCardPage:"16 KB ページとバイナリ", healthCardSel:"SELinux ベースライン", healthCardPower:"常駐消費電力ベースライン", healthCardInject:"コールドスタート計測（直近 20 回）", healthCardQuarantine:"隔離モジュール一覧", healthOk:"正常", healthWarn:"要注意", healthNoQuarantine:"隔離モジュールなし", healthResetQuarantine:"隔離をリセット", healthResetDone:"隔離状態をリセットしました", memLabel:"メモリ", threadsLabel:"スレッド", umountAvgShort:"アンマウント平均", injectAvgShort:"注入平均", injectP95Short:"p95", noBridge:"KSU WebUI ブリッジ未検出（プレビュー）"
  }
};

var STATE = {
  tab: "home",
  lang: "zh-CN",
  uiStyle: "miuix",
  themeMode: "system",
  colorStyle: "TonalSpot",
  accent: "blue",
  scopeQuery: "",
  pkgMap: {},
  uidMap: {},
  iconMap: {},
  preset: "night",
  motion: "spring",
  density: "comfortable",
  _lastDark: null,
  _prefsDirty: false,
  _prefsLoading: false,
  _prefsApplying: false,
  umount: null,
  home: null,
  modules: null,
  scope: null,
  settings: null,
  apps: null,
  moduleApps: null,
  moduleScope: null,
  scopeCategories: [],
  scopeStamp: []
};

var execSeq = 0, uidPromise = null;
var toastTimer = null;

function lsGet(k, def){
  try { var v = localStorage.getItem(k); return v !== null ? v : def; } catch(e) { return def; }
}
function lsSet(k, v){
  try { localStorage.setItem(k, v); } catch(e) {}
}

/* v0.5.2：WebUI 外观偏好双层持久化（localStorage L1 + /data/adb/zloader-vector/webui_prefs.conf L2） */
var PREF_KEYS = ["lang", "ui_style", "theme", "color_style", "accent", "preset", "motion", "density"];
var PREF_STATE = {
  lang: "lang", ui_style: "uiStyle", theme: "themeMode", color_style: "colorStyle",
  accent: "accent", preset: "preset", motion: "motion", density: "density"
};
var PREF_LS = {
  lang: "zl_lang", ui_style: "zl_ui_style", theme: "zl_theme", color_style: "zl_color_style",
  accent: "zl_accent", preset: "zl_preset", motion: "zl_motion", density: "zl_density"
};
var _prefsWriteChain = Promise.resolve();

function hasRootBridge(){
  try { return typeof ksu !== "undefined" && ksu && typeof ksu.exec === "function"; }
  catch(e) { return false; }
}
function prefValueOk(key, v){
  if (typeof v !== "string" || !/^[A-Za-z0-9_-]+$/.test(v)) return false;
  if (key === "lang") return !!I18N[v];
  if (key === "ui_style") return v === "miuix" || v === "m3";
  if (key === "theme") return v === "dark" || v === "light" || v === "system";
  if (key === "color_style") return COLOR_STYLES.some(function(s){ return s.id === v; });
  if (key === "accent") return ACCENTS.some(function(a){ return a.id === v; });
  if (key === "preset") return v === "night" || v === "glass" || v === "monet" || v === "compact";
  if (key === "motion") return v === "spring" || v === "simple" || v === "subtle" || v === "reduced";
  if (key === "density") return v === "comfortable" || v === "compact";
  return false;
}
function prefsSnapshot(){
  var p = {};
  PREF_KEYS.forEach(function(k){ p[k] = String(STATE[PREF_STATE[k]]); });
  /* 磁盘契约使用 subtle；前端历史值 simple 归一化写入，读取时再还原。 */
  if (p.motion === "simple") p.motion = "subtle";
  return p;
}
function prefsValid(p){
  return !!p && PREF_KEYS.every(function(k){ return prefValueOk(k, p[k]); });
}
function writeDiskPrefs(p){
  if (!hasRootBridge()) return Promise.resolve(false);
  var fmt = "lang=%s\\nui_style=%s\\ntheme=%s\\ncolor_style=%s\\naccent=%s\\npreset=%s\\nmotion=%s\\ndensity=%s\\n";
  var args = PREF_KEYS.map(function(k){ return "'" + p[k] + "'"; }).join(" ");
  var tmp = PREFS_CONF + ".tmp";
  var cmd = "mkdir -p '" + VARDIR + "' && printf '" + fmt + "' " + args +
    " > '" + tmp + "' && chmod 0644 '" + tmp + "' && mv -f '" + tmp + "' '" + PREFS_CONF + "'";
  return sh(cmd).then(function(r){ return r.errno === 0; }).catch(function(){ return false; });
}
function saveDiskPrefs(){
  STATE._prefsDirty = true;
  if (!hasRootBridge()) return Promise.resolve(false);
  var p = prefsSnapshot();
  if (!prefsValid(p)) return Promise.resolve(false);
  _prefsWriteChain = _prefsWriteChain.then(function(){ return writeDiskPrefs(p); },
                                           function(){ return writeDiskPrefs(p); });
  return _prefsWriteChain;
}
function loadDiskPrefs(){
  if (STATE._prefsLoading || !hasRootBridge()) return Promise.resolve(false);
  STATE._prefsLoading = true;
  return sh("cat '" + PREFS_CONF + "' 2>/dev/null || true").then(function(r){
    STATE._prefsLoading = false;
    if (STATE._prefsDirty || !r || r.errno !== 0) return false;
    var disk = {};
    String(r.stdout || "").split(/\r?\n/).forEach(function(line){
      var pos = line.indexOf("=");
      if (pos <= 0) return;
      var k = line.slice(0, pos), v = line.slice(pos + 1).trim();
      if (PREF_KEYS.indexOf(k) < 0 || !prefValueOk(k, v)) return;
      disk[k] = v;
    });
    if (!Object.keys(disk).length) return false;
    STATE._prefsApplying = true;
    try {
      PREF_KEYS.forEach(function(k){
        if (!disk[k]) return;
        var v = disk[k];
        if (k === "motion" && v === "subtle") v = "simple";
        STATE[PREF_STATE[k]] = v;
        lsSet(PREF_LS[k], v);
      });
      /* 先同步上次深浅态，避免回填 theme=dark + preset=glass 时误触发自动 night。 */
      STATE._lastDark = resolveDark();
      applyI18n();
      applyAppearance();
      if (STATE.settings) renderSettings(STATE.settings);
    } finally {
      STATE._prefsApplying = false;
    }
    return true;
  }).catch(function(){
    STATE._prefsLoading = false;
    return false;
  });
}

function detectLang(){
  var saved = lsGet("zl_lang", "");
  if (saved && I18N[saved]) return saved;
  var nav = (navigator.language || "zh-CN").toLowerCase();
  if (nav.indexOf("ja") === 0) return "ja";
  if (nav.indexOf("zh-tw") === 0 || nav.indexOf("zh-hk") === 0 || nav.indexOf("zh-hant") === 0) return "zh-TW";
  if (nav.indexOf("zh") === 0) return "zh-CN";
  return "en";
}

function t(k){
  var dict = I18N[STATE.lang] || I18N["zh-CN"];
  return dict[k] || I18N["zh-CN"][k] || k;
}

function esc(s){
  return String(s == null ? "" : s)
    .replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;")
    .replace(/"/g,"&quot;").replace(/'/g,"&#39;");
}

function fmtSize(n){
  var v = Number(n) || 0;
  if (v < 1024) return v + " B";
  if (v < 1048576) return (v / 1024).toFixed(1) + " KB";
  return (v / 1048576).toFixed(2) + " MB";
}

function toast(msg){
  var el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function(){ el.classList.remove("show"); }, 2200);
}

/* ================= Monet Dynamic Color & MIUIX Theme Engine ================= */
function hexToHsl(hex){
  var r = parseInt(hex.slice(1,3),16)/255;
  var g = parseInt(hex.slice(3,5),16)/255;
  var b = parseInt(hex.slice(5,7),16)/255;
  var max = Math.max(r,g,b), min = Math.min(r,g,b);
  var h = 0, s = 0, l = (max + min) / 2;
  if (max !== min) {
    var d = max - min;
    s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
    if (max === r) h = ((g - b) / d + (g < b ? 6 : 0)) * 60;
    else if (max === g) h = ((b - r) / d + 2) * 60;
    else h = ((r - g) / d + 4) * 60;
  }
  return { h: Math.round(h), s: Math.round(s * 100), l: Math.round(l * 100) };
}

function resolveDark(){
  if (STATE.themeMode === "dark") return true;
  if (STATE.themeMode === "light") return false;
  return !window.matchMedia || window.matchMedia("(prefers-color-scheme: dark)").matches;
}

function applyAppearance(){
  var _presetBefore = STATE.preset;
  var isDark = resolveDark();
  var root = document.documentElement;
  if (STATE._lastDark !== null && isDark && !STATE._lastDark) {
    STATE.preset = "night";
    lsSet("zl_preset", "night");
  }
  STATE._lastDark = isDark;
  root.setAttribute("data-ui", STATE.uiStyle);
  root.setAttribute("data-theme", isDark ? "dark" : "light");
  root.setAttribute("data-style", STATE.colorStyle);

  var accObj = ACCENTS.filter(function(a){ return a.id === STATE.accent; })[0] || ACCENTS[0];
  var hsl = hexToHsl(accObj.hex);
  var h = hsl.h, s = hsl.s, l = isDark ? Math.max(56, hsl.l) : Math.min(50, hsl.l);
  var h2 = (h + 28) % 360, s2 = s, ambA = isDark ? 0.18 : 0.14, ambB = isDark ? 0.12 : 0.10;

  if (STATE.colorStyle === "Neutral") {
    s = Math.max(14, Math.round(s * 0.28));
    s2 = s;
    ambA = isDark ? 0.10 : 0.07;
    ambB = isDark ? 0.06 : 0.05;
  } else if (STATE.colorStyle === "Vibrant") {
    s = Math.min(98, Math.round(s * 1.16));
    s2 = Math.min(98, s);
    h2 = (h + 18) % 360;
    ambA = isDark ? 0.25 : 0.18;
    ambB = isDark ? 0.18 : 0.14;
  } else if (STATE.colorStyle === "Expressive") {
    h2 = (h + 52) % 360;
    s2 = Math.min(92, s + 8);
    ambA = isDark ? 0.22 : 0.16;
    ambB = isDark ? 0.19 : 0.14;
  } else if (STATE.colorStyle === "Rainbow") {
    h2 = (h + 120) % 360;
    s = Math.min(95, s + 6);
    s2 = 90;
    ambA = isDark ? 0.24 : 0.18;
    ambB = isDark ? 0.22 : 0.16;
  } else if (STATE.colorStyle === "FruitSalad") {
    h2 = (h + 150) % 360;
    s2 = Math.min(94, s + 10);
    ambA = isDark ? 0.22 : 0.17;
    ambB = isDark ? 0.20 : 0.15;
  }

  root.style.setProperty("--accent", "hsl(" + h + "," + s + "%," + l + "%)");
  root.style.setProperty("--accent-2", "hsl(" + h2 + "," + s2 + "%," + (isDark ? 60 : 52) + "%)");
  root.style.setProperty("--accent-soft", "hsla(" + h + "," + s + "%," + l + "%," + (isDark ? "0.18" : "0.13") + ")");
  root.style.setProperty("--accent-border", "hsla(" + h + "," + s + "%," + l + "%," + (isDark ? "0.34" : "0.26") + ")");
  root.style.setProperty("--bg-ambient-1", "hsla(" + h + "," + s + "%," + (isDark ? 56 : 62) + "%," + ambA + ")");
  root.style.setProperty("--bg-ambient-2", "hsla(" + h2 + "," + s2 + "%," + (isDark ? 56 : 62) + "%," + ambB + ")");

  var uiEl = document.getElementById("val-ui-style");
  if (uiEl) uiEl.textContent = STATE.uiStyle === "miuix" ? "MIUIX" : "Material 3";
  var tmEl = document.getElementById("val-theme-mode");
  if (tmEl) tmEl.textContent = STATE.themeMode === "dark" ? t("themeDark") : (STATE.themeMode === "light" ? t("themeLight") : t("themeSystem"));
  var csEl = document.getElementById("val-color-style");
  if (csEl) csEl.textContent = STATE.colorStyle;
  var anEl = document.getElementById("val-accent-name");
  if (anEl) anEl.textContent = accObj.name;
  var lnEl = document.getElementById("val-lang");
  if (lnEl) lnEl.textContent = LANG_NAMES[STATE.lang] || STATE.lang;

  root.setAttribute("data-preset", STATE.preset || "night");
  root.setAttribute("data-motion", STATE.motion || "spring");
  root.setAttribute("data-density", STATE.density || "comfortable");
  var moEl = document.getElementById("val-motion");
  if (moEl) moEl.textContent = STATE.motion === "reduced" ? t("motionReduced") : (STATE.motion === "simple" ? t("motionSimple") : t("motionSpring"));
  var deEl = document.getElementById("val-density");
  if (deEl) deEl.textContent = STATE.density === "compact" ? t("densityCompact") : t("densityComfort");

  renderSwatches();
  renderPresets();
  if (_presetBefore !== STATE.preset && !STATE._prefsApplying) saveDiskPrefs();
}

function renderPresets(){
  var nodes = document.querySelectorAll("#preset-grid .preset-btn");
  for (var i = 0; i < nodes.length; i++) nodes[i].classList.toggle("active", nodes[i].getAttribute("data-preset") === STATE.preset);
}

function setPreset(id){
  STATE.preset = id;
  lsSet("zl_preset", id);
  applyAppearance();
  saveDiskPrefs();
  toast(t("saved"));
}

function setMotion(id){
  STATE.motion = id;
  lsSet("zl_motion", id);
  applyAppearance();
  saveDiskPrefs();
  toast(t("saved"));
}

function setDensity(id){
  STATE.density = id;
  lsSet("zl_density", id);
  applyAppearance();
  saveDiskPrefs();
  toast(t("saved"));
}

function renderSwatches(){
  var wrap = document.getElementById("accent-swatches");
  if (!wrap) return;
  wrap.innerHTML = ACCENTS.map(function(a){
    return '<button class="swatch' + (STATE.accent === a.id ? ' active' : '') + '" data-accent="' + a.id + '" style="background:' + a.hex + '" title="' + esc(a.name) + '"></button>';
  }).join("");
}

function applyI18n(){
  document.documentElement.lang = STATE.lang;
  var nodes = document.querySelectorAll("[data-i18n]");
  for (var i = 0; i < nodes.length; i++) {
    nodes[i].textContent = t(nodes[i].getAttribute("data-i18n"));
  }
  var phs = document.querySelectorAll("[data-i18n-ph]");
  for (var j = 0; j < phs.length; j++) {
    phs[j].setAttribute("placeholder", t(phs[j].getAttribute("data-i18n-ph")));
  }
  applyAppearance();
}

/* ================= KSU Shell Bridge ================= */
function sh(cmd, timeoutMs){
  var _limit = (typeof timeoutMs === "number" && timeoutMs > 0) ? timeoutMs : 10000;
  return new Promise(function(resolve){
    if (typeof ksu === "undefined" || !ksu.exec) {
      return resolve({ errno: 127, stdout: "", stderr: "no ksu bridge" });
    }
    var cb = "_zl_cb_" + (++execSeq) + "_" + Math.floor(Math.random() * 1e6);
    var done = false;
    var timer = setTimeout(function(){
      if (done) return;
      done = true;
      try { delete window[cb]; } catch(e) {}
      resolve({ errno: 124, stdout: "", stderr: "timeout" });
    }, _limit);
    window[cb] = function(errno, stdout, stderr){
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { delete window[cb]; } catch(e) {}
      resolve({ errno: Number(errno) || 0, stdout: String(stdout || ""), stderr: String(stderr || "") });
    };
    try { ksu.exec(cmd, "{}", cb); }
    catch(e) {
      if (!done) {
        done = true;
        clearTimeout(timer);
        try { delete window[cb]; } catch(err) {}
        resolve({ errno: 1, stdout: "", stderr: String(e) });
      }
    }
  });
}

/* ================= Full-screen secondary page ================= */
var _pageOpen = false, _pagePushed = false;
function setPageAction(label, fn, dirty){
  STATE.pageAction = fn || null;
  var btn = document.getElementById("sheet-action");
  if (!btn) return;
  btn.hidden = !fn;
  btn.classList.toggle("show", !!fn);
  btn.classList.toggle("dirty", !!dirty);
  btn.textContent = label || t("scopeSave");
}
function openSheet(title, htmlOrText, isHtml){
  document.getElementById("sheet-title").textContent = title;
  var body = document.getElementById("sheet-body");
  body.onclick = null;
  body.oninput = null;
  body.onchange = null;
  if (isHtml) body.innerHTML = htmlOrText;
  else body.innerHTML = '<pre class="sheet-pre">' + esc(htmlOrText) + '</pre>';
  setPageAction(null);
  var ov = document.getElementById("sheet-overlay");
  ov.classList.remove("closing");
  ov.classList.add("show");
  _pageOpen = true;
  if (!_pagePushed && window.history && history.pushState) {
    try { history.pushState({ zlPage: 1 }, "", ""); _pagePushed = true; } catch(e) {}
  }
}
function closeSheet(fromHistory){
  var ov = document.getElementById("sheet-overlay");
  if (!_pageOpen) { ov.classList.remove("show", "closing"); return; }
  _pageOpen = false;
  ov.classList.remove("show");
  ov.classList.add("closing");
  setTimeout(function(){ if (!_pageOpen) ov.classList.remove("closing"); }, 260);
  STATE.scopeQuery = "";
  STATE.moduleScope = null;
  STATE.umount = null;
  setPageAction(null);
  if (!fromHistory && _pagePushed) {
    _pagePushed = false;
    try { history.back(); } catch(e) {}
  }
}
window.addEventListener("popstate", function(){
  if (_pageOpen) closeSheet(true);
});

/* ================= 1. Home ================= */
function homeCmd(){
  return "V=" + VARDIR + "; M=" + MODDIR + "; " +
    "P=0; _p=$(cat $V/zloader.pid 2>/dev/null); if [ \"x$_p\" != \"x\" ]; then kill -0 $_p 2>/dev/null && P=1; fi; " +
    "if [ \"$P\" = 0 ]; then pgrep -f \"[b]in/zloader\" >/dev/null 2>&1 && P=1; fi; " +
    "D=0; [ -e $M/disable ] && D=1; " +
    "W=0; [ -e $V/watchdog_fired ] && W=1; " +
    "T=0; [ -e $V/trying ] && T=1; " +
    "BG=0; [ -f $V/boot_guard.cnt ] && BG=$(cat $V/boot_guard.cnt 2>/dev/null); case \"$BG\" in ''|*[!0-9]*) BG=0 ;; esac; " +
    "BGT=0; [ -e $V/boot_guard.tripped ] && BGT=1; " +
    "C=0; CM=; if [ -f $V/conflict.state ]; then CM=$(grep -m1 \"^modules=\" $V/conflict.state 2>/dev/null | cut -d= -f2-); if [ -n \"$CM\" ]; then C=1; fi; fi; " +
    "LM=0; if [ -f $V/use_system_linker.flag ]; then LM=1; fi; " +
    "TM=unknown; CS=0; SC=0; CC=0; LMD=elf_loader; LF=unknown; RC=0; NZ=0; UM=off; US=0; UO=0; UC=0; UE=0; IA=0; " +
    "UA=0; UW=unknown; IS=0; IP50=0; IP95=0; ZRSS=0; ZTHR=0; ZFD=0; QC=0; PSZ=0; BTF=0; OR=module; NS=0; " +
    "if [ -f $V/runtime_state ]; then " +
      "TM=$(grep -m1 \"^mode=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "CS=$(grep -m1 \"^circuit_open=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "SC=$(grep -m1 \"^scope_count=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "CC=$(grep -m1 \"^crash_count=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "LMD=$(grep -m1 \"^loader_mode=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "LF=$(grep -m1 \"^lifecycle=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "RC=$(grep -m1 \"^reload_count=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "NZ=$(grep -m1 \"^nested_zygote_skipped=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "TL=$(grep -m1 \"^telem=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "US=$(grep -m1 \"^umount_scope=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "UO=$(grep -m1 \"^umount_ok=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "UC=$(grep -m1 \"^umount_checked=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "UM=$(grep -m1 \"^umount_mode=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "UE=$(grep -m1 \"^umount_exclude_scope=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "IA=$(grep -m1 \"^inject_avg_us=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "UA=$(grep -m1 \"^umount_avg_us=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "UW=$(grep -m1 \"^umount_worker=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "IS=$(grep -m1 \"^inject_samples=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "IP50=$(grep -m1 \"^inject_p50_us=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "IP95=$(grep -m1 \"^inject_p95_us=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "QC=$(grep -m1 \"^quarantined_count=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "PSZ=$(grep -m1 \"^page_size=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "BTF=$(grep -m1 \"^btf=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); " +
      "OR=$(grep -m1 \"^origin=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); [ -z \"$OR\" ] && OR=module; " +
      "NS=$(grep -m1 \"^native_skip=\" $V/runtime_state 2>/dev/null | cut -d= -f2-); [ -z \"$NS\" ] && NS=0; " +
      "if [ -f $V/umount.mode ]; then UM=$(head -n 1 $V/umount.mode 2>/dev/null | tr -d '\r\n' | tr 'A-Z' 'a-z'); fi; " +
      "case \"$UM\" in custom|global) ;; *) UM=off ;; esac; " +
    "fi; " +
    "ZP=; set -- $(pidof zloader 2>/dev/null); ZP=$1; " +
    "if [ -n \"$ZP\" ] && [ -r \"/proc/$ZP/status\" ]; then " +
      "ZRSS=$(grep -m1 \"^VmRSS:\" \"/proc/$ZP/status\" 2>/dev/null | tr -dc '0-9'); " +
      "ZTHR=$(grep -m1 \"^Threads:\" \"/proc/$ZP/status\" 2>/dev/null | tr -dc '0-9'); " +
      "ZFD=$(ls \"/proc/$ZP/fd\" 2>/dev/null | wc -l | tr -dc '0-9'); " +
    "fi; " +
   "VE=$(grep -m1 \"^version=\" $M/module.prop 2>/dev/null | cut -d= -f2-); " +
    "UP=0; [ -f /dev/zloader-lsposed/use_uprobe.flag ] && UP=1; " +
    "FU=0; [ -f $V/force_uprobe.flag ] && FU=1; " +
    "FR=\"\"; [ -f $V/force_uprobe_fallback.reason ] && FR=$(head -n 1 $V/force_uprobe_fallback.reason 2>/dev/null | tr '|' '/'); " +
    "AR=64; [ -f /system/lib/libandroid_runtime.so ] && AR=32; " +
    "echo \"OV|$P|$D|$W|$T|$BG|$BGT|$C|$CM|$LM|$TM|$CS|$SC|$CC|$LMD|$VE|$UP|$AR|$LF|$RC|$NZ|$TL|$US|$UO|$UC|$UM|$FU|$FR|$UE|$IA|$UA|$UW|$IS|$IP50|$IP95|$ZRSS|$ZTHR|$ZFD|$QC|$PSZ|$BTF|$OR|$NS\"";
}

function parseHome(out){
  var d = {
    running:false, disabled:false, watchdog:false, trying:false,
    bootGuard:0, bootTrip:false, conflict:false, conflictMods:"",
    useSysFlag:false, mode:"unknown", circuit:false, scopeCount:0,
    crashCount:0, loaderMode:"elf_loader", version:"v0.6.0", uprobe:false, arch:"64",
    lifecycle:"unknown", reloadCount:0, nestedSkipped:0,
    telemRaw:"", telem:parseTelem(""),
    umountScope:0, umountOk:0, umountChecked:0, umountMode:"off",
    forceUprobe:false, forceUprobeReason:"", umountExcludeScope:0, injectAvgUs:0,
    umountAvgUs:0, umountWorker:"unknown", injectSamples:0, injectP50Us:0,
    injectP95Us:0, zRssKb:0, zThreads:0, zFdCount:0, quarantinedCount:0,
    pageSize:0, btf:false, origin:"module", nativeSkip:0
  };
  (out || "").split("\n").forEach(function(l){
    if (l.indexOf("OV|") !== 0) return;
    var f = l.slice(3).split("|");
    d.running = f[0] === "1";
    d.disabled = f[1] === "1";
    d.watchdog = f[2] === "1";
    d.trying = f[3] === "1";
    d.bootGuard = parseInt(f[4], 10) || 0;
    d.bootTrip = f[5] === "1";
    d.conflict = f[6] === "1";
    d.conflictMods = f[7] || "";
    d.useSysFlag = f[8] === "1";
    d.mode = f[9] || "unknown";
    d.circuit = f[10] === "1";
    d.scopeCount = parseInt(f[11], 10) || 0;
    d.crashCount = parseInt(f[12], 10) || 0;
    d.loaderMode = f[13] || "elf_loader";
    d.version = f[14] || "v0.6.0";
    d.uprobe = f[15] === "1";
    d.arch = f[16] === "32" ? "64+32-bit" : "64-bit";
    d.lifecycle = f[17] || "unknown";
    d.reloadCount = parseInt(f[18], 10) || 0;
    d.nestedSkipped = parseInt(f[19], 10) || 0;
    d.telemRaw = f[20] || "";
    d.telem = parseTelem(d.telemRaw);
    d.umountScope = parseInt(f[21], 10) || 0;
    d.umountOk = parseInt(f[22], 10) || 0;
    d.umountChecked = parseInt(f[23], 10) || 0;
    d.umountMode = f[24] || "off";
    d.forceUprobe = f[25] === "1";
    d.forceUprobeReason = f[26] || "";
    d.umountExcludeScope = parseInt(f[27], 10) || 0;
    d.injectAvgUs = parseInt(f[28], 10) || 0;
    d.umountAvgUs = parseInt(f[29], 10) || 0;
    d.umountWorker = f[30] || "unknown";
    d.injectSamples = parseInt(f[31], 10) || 0;
    d.injectP50Us = parseInt(f[32], 10) || 0;
    d.injectP95Us = parseInt(f[33], 10) || 0;
    d.zRssKb = parseInt(f[34], 10) || 0;
    d.zThreads = parseInt(f[35], 10) || 0;
    d.zFdCount = parseInt(f[36], 10) || 0;
    d.quarantinedCount = parseInt(f[37], 10) || 0;
    d.pageSize = parseInt(f[38], 10) || 0;
    d.btf = f[39] === "1";
    d.origin = f[40] || "module";
    d.nativeSkip = parseInt(f[41], 10) || 0;
  });
  return d;
}

function parseTelem(s){
  var o = {fork:0,tp:0,skip_uid:0,skip_nested:0,uprobe:0,native:0,emit_fail:0,hit:0,skip:0,kb:[0,0,0,0],eb:[0,0,0,0,0]};
  if (!s) return o;
  function bucket(key, n){
    var m = s.match(new RegExp("(?:^|,)" + key + "=([0-9]+(?:,[0-9]+)*)"));
    if (!m) return;
    var vals = m[1].split(",").map(function(x){ return parseInt(x, 10) || 0; });
    for (var i=0; i<n && i<vals.length; i++) o[key][i] = vals[i];
  }
  s.split(",").forEach(function(part){
    var eq = part.indexOf("=");
    if (eq < 0) return;
    var k = part.slice(0, eq), v = part.slice(eq + 1);
    if (k !== "kb" && k !== "eb" && Object.prototype.hasOwnProperty.call(o, k)) {
      o[k] = parseInt(v, 10) || 0;
    }
  });
  bucket("kb", 4);
  bucket("eb", 5);
  return o;
}

function renderTelem(x){
  x = x || parseTelem("");
  var stats = [
    [t("telemFork"), x.fork], [t("telemTp"), x.tp], [t("telemSkipUid"), x.skip_uid],
    [t("telemSkipNested"), x.skip_nested], [t("telemUprobe"), x.uprobe],
    [t("telemNative"), x.native], [t("telemEmitFail"), x.emit_fail],
    [t("telemHit"), x.hit], [t("telemSkip"), x.skip]
  ];
  var statsEl = document.getElementById("telem-stats");
  if (statsEl) {
    statsEl.innerHTML = stats.map(function(row){
      return '<div class="telem-stat"><div class="telem-k">' + esc(row[0]) +
        '</div><div class="telem-v">' + String(row[1] || 0) + '</div></div>';
    }).join("");
  }
  function bars(id, vals, labels){
    var el = document.getElementById(id);
    if (!el) return;
    var max = 0;
    vals.forEach(function(v){ if (v > max) max = v; });
    if (max <= 0) {
      el.innerHTML = '<div class="telem-empty">' + esc(t("telemEmpty")) + '</div>';
      return;
    }
    el.innerHTML = vals.map(function(v, i){
      var pct = Math.round((v / max) * 100);
      return '<div class="telem-bar-row"><div class="telem-bar-label">' + esc(labels[i]) +
        '</div><div class="telem-bar-track"><div class="telem-bar-fill" style="width:' + pct +
        '%"></div></div><div class="telem-bar-val">' + v + '</div></div>';
    }).join("");
  }
  bars("telem-kb", x.kb, ["≤1μs", "1–5μs", "5–20μs", ">20μs"]);
  bars("telem-eb", x.eb, ["≤1ms", "1–5ms", "5–20ms", "20–100ms", ">100ms"]);
}

function umountModeOf(st){
  var m = st && st.mode ? st.mode : "off";
  return (m === "custom" || m === "global") ? m : "off";
}
function umountStatsText(st){
  var checked = parseInt(st && st.checked, 10) || 0;
  var ok = parseInt(st && st.ok, 10) || 0;
  return t("umountStatChecked") + " " + checked + " " + t("umountStatCheckedUnit") +
    " · " + t("umountStatMounted") + " " + ok + " " + t("umountStatMountedUnit");
}
function umountHomeSummary(mode, scope, checked, ok, excludeScope){
  mode = umountModeOf({mode:mode});
  var st = {checked:checked, ok:ok};
  if (mode === "global") {
    var ex = parseInt(excludeScope, 10) || 0;
    var scopeText = ex > 0 ? t("umountGlobalExcept") + " " + ex + " " + t("umountGlobalExceptUnit") : t("umountGlobalScope");
    return {main:t("umountGlobalTitle") + " · " + scopeText, sub:umountStatsText(st)};
  }
  if (mode === "custom") {
    return {main:t("umountCustomTitle") + " · " + (parseInt(scope,10)||0) + " " + t("umountCustomUnit"), sub:umountStatsText(st)};
  }
  var allZero = (parseInt(checked,10)||0) === 0 && (parseInt(ok,10)||0) === 0;
  return {main:t("umountOffTitle"), sub: allZero ? t("umountDefaultHint") : umountStatsText(st)};
}
function umountPageStats(mode, selectedCount, st){
  mode = umountModeOf({mode:mode});
  var suffix = umountStatsText(st);
  var avg = parseInt(st && st.avg_us, 10) || 0;
  if (avg > 0) suffix += " · " + t("umountStatAvg") + " " + avg + " µs";
  var inject = parseInt(st && st.inject_avg_us, 10) || 0;
  if (inject > 0) suffix += " · " + t("umountStatInject") + " " + inject + " µs";
  if (mode === "global") return t("umountStatGlobal") + " · " + t("umountGlobalExcept") + " " + selectedCount + " " + t("umountGlobalExceptUnit") + " · " + suffix;
  if (mode === "custom") return t("umountStatCustom") + " " + selectedCount + " " + t("umountCustomUnit") + " · " + suffix;
  return t("umountStatOff") + " · " + suffix;
}

function fmtUs(v){
  v = parseInt(v, 10) || 0;
  if (v <= 0) return "--";
  return v >= 1000 ? (v / 1000).toFixed(2) + " ms" : v + " µs";
}
function healthRow(k, v){
  return '<div class="health-row"><span>' + esc(k) + '</span><b>' + esc(v) + '</b></div>';
}
function healthCard(title, rows, warn){
  return '<div class="card"><div class="health-title"><span class="health-dot' + (warn ? ' warn' : '') + '"></span>' +
    esc(title) + '</div>' + rows + '</div>';
}
function openHealthCheck(){
  openSheet(t("healthCheckTitle"), '<div class="health-grid"><div class="card">' + esc(t("healthCheckLoading")) + '</div></div>', true);
  sh(homeCmd()).then(function(r){
    var d = parseHome(r.stdout);
    STATE.home = d;
    var cmd = "V=" + VARDIR + "; M=" + MODDIR + "; " +
      "SEP=0; [ -f $M/sepolicy.rule ] && SEP=$(grep -vE '^[[:space:]]*(#|$)' $M/sepolicy.rule 2>/dev/null | wc -l | tr -dc '0-9'); [ -z \"$SEP\" ] && SEP=0; " +
      "LIB=0; LS=0; [ -f $M/lib/liblsposed_loader.so ] && { LIB=1; LS=$(stat -c%s $M/lib/liblsposed_loader.so 2>/dev/null); }; " +
      "echo \"H|$SEP|$LIB|$LS\"; " +
      "if [ -r $V/quarantine.state ]; then while IFS= read -r _l; do [ -n \"$_l\" ] && echo \"Q|$_l\"; done < $V/quarantine.state; fi";
    return sh(cmd).then(function(h){ renderHealthPanel(d, h.stdout); });
  }).catch(function(e){
    openSheet(t("healthCheckTitle"), '<div class="health-grid"><div class="card">' + esc(t("healthCheckFail") + String(e)) + '</div></div>', true);
  });
}
function renderHealthPanel(d, out){
  var sep = 0, lib = 0, libSize = 0, q = [];
  (out || "").split("\n").forEach(function(l){
    if (l.indexOf("H|") === 0) {
      var f = l.slice(2).split("|");
      sep = parseInt(f[0], 10) || 0;
      lib = f[1] === "1";
      libSize = parseInt(f[2], 10) || 0;
    } else if (l.indexOf("Q|") === 0) {
      var body = l.slice(2);
      var kv = {};
      body.split("|").forEach(function(part){
        var p = part.indexOf("=");
        if (p > 0) kv[part.slice(0, p)] = part.slice(p + 1);
      });
      if (kv.module) q.push({ module:kv.module, uid:kv.uid || "?", reason:kv.reason || "unknown", failures:kv.failures || "0" });
    }
  });
  var cards = [];
  cards.push(healthCard(t("healthCardEbpf"),
    healthRow("mode", d.mode || "unknown") +
    healthRow("btf", d.btf ? "True" : "False") +
    healthRow("lifecycle", d.lifecycle || "unknown") +
    healthRow("circuit_open", d.circuit ? "1" : "0") +
    healthRow(t("originLabel"), d.origin === "builtin" ? t("originBuiltin") : t("originModule")),
    !!d.circuit));
  var page = d.pageSize > 0 ? (Math.round(d.pageSize / 1024) + " KB") : "--";
  cards.push(healthCard(t("healthCardPage"),
    healthRow("page_size", page) +
    healthRow("liblsposed_loader.so", lib ? (t("healthOk") + " · " + fmtSize(libSize)) : t("healthWarn")),
    !lib));
  cards.push(healthCard(t("healthCardSel"),
    healthRow("sepolicy.rule", String(sep) + " " + (sep === 0 ? t("healthOk") : t("healthWarn"))),
    sep !== 0));
  cards.push(healthCard(t("healthCardPower"),
    healthRow("VmRSS", d.zRssKb > 0 ? ((d.zRssKb / 1024).toFixed(1) + " MB") : "--") +
    healthRow("Threads", d.zThreads > 0 ? String(d.zThreads) : "--") +
    healthRow("FD_COUNT", d.zFdCount > 0 ? String(d.zFdCount) : "--"), false));
  cards.push(healthCard(t("healthCardInject"),
    healthRow("inject_samples", String(d.injectSamples) + " / 20") +
    healthRow("inject_avg_us", fmtUs(d.injectAvgUs)) +
    healthRow("p50", fmtUs(d.injectP50Us)) +
    healthRow("p95", fmtUs(d.injectP95Us)) +
    healthRow("umount_avg_us", fmtUs(d.umountAvgUs)) +
    healthRow("umount_worker", d.umountWorker || "unknown") +
    (d.nativeSkip > 0 ? healthRow("native_skip", String(d.nativeSkip)) : ""), false));
  var qRows = q.length
    ? q.map(function(x){
        return '<div class="health-row health-q"><span>' + esc(x.module) + ' · uid ' + esc(x.uid) + '</span><b>' + esc(x.reason) + ' · ' + esc(x.failures) + '</b></div>';
      }).join("")
    : '<div class="health-row"><span>' + esc(t("healthNoQuarantine")) + '</span><b>0</b></div>';
  if (q.length) {
    qRows += '<div class="health-actions"><button class="btn danger sm" id="btn-reset-quarantine">' + esc(t("healthResetQuarantine")) + '</button></div>';
  }
  cards.push(healthCard(t("healthCardQuarantine"), qRows, q.length > 0));
  cards.push('<div class="card"><div class="health-title"><span class="health-dot"></span>' + esc(t("diagExport")) + '</div>' +
    '<div class="health-row"><span>' + esc(t("diagHealthHint")) + '</span></div>' +
    '<div class="health-actions"><button class="btn sm" id="btn-health-export-diag">' + esc(t("diagExport")) + '</button></div></div>');
  openSheet(t("healthCheckTitle"), '<div class="health-grid">' + cards.join("") + '</div>', true);
  var hexp = document.getElementById("btn-health-export-diag");
  if (hexp) hexp.onclick = exportDiag;
  var reset = document.getElementById("btn-reset-quarantine");
  if (reset) reset.onclick = function(){
    reset.disabled = true;
    sh('set -- $(pidof zloader); [ -n "$1" ] && kill -USR1 "$1"').then(function(){
      toast(t("healthResetDone"));
      setTimeout(openHealthCheck, 300);
    });
  };
}

function policyPresetOf(d){
  if (!d || !STATE.settings || typeof STATE.settings.expandExternal !== "boolean") return "";
  var privateLoader = !d.useSysFlag;
  var mode = d.umountMode || "off";
  var expand = !!STATE.settings.expandExternal;
  if (privateLoader && mode === "global" && !expand) return "stealth";
  if (privateLoader && mode === "custom" && expand) return "balanced";
  if (!privateLoader && mode === "off" && expand) return "compat";
  return "";
}
function renderPolicyPreset(d){
  var active = policyPresetOf(d);
  var nodes = document.querySelectorAll("#policy-preset-grid .preset-btn");
  for (var i = 0; i < nodes.length; i++) {
    nodes[i].classList.toggle("active", nodes[i].getAttribute("data-policy") === active);
  }
}

function renderHome(d){
  if (d.version) document.getElementById("ver-pill").textContent = d.version;
  var conflict = document.getElementById("banner-conflict");
  conflict.classList.toggle("show", d.conflict);
  if (d.conflict) document.getElementById("conflict-text").textContent = t("conflictMods") + ": " + (d.conflictMods || "--");

  var boot = document.getElementById("banner-boot");
  boot.classList.toggle("show", d.bootTrip);
  if (d.bootTrip) document.getElementById("boot-text").textContent = t("bootText");

  var hero = document.getElementById("hero");
  hero.classList.remove("running","breaker","stopped");
  var title = t("stopped"), orbSvg = '<svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>';
  if (d.disabled) {
    hero.classList.add("stopped"); title = t("disabled");
  } else if (d.watchdog || d.trying || d.circuit || d.conflict || d.bootTrip) {
    hero.classList.add("breaker"); title = t("breaker");
    orbSvg = '<svg viewBox="0 0 24 24"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>';
  } else if (d.running) {
    hero.classList.add("running"); title = t("running");
    orbSvg = '<svg viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg>';
  } else {
    hero.classList.add("stopped");
  }
  document.getElementById("hero-orb").innerHTML = orbSvg;
  document.getElementById("hero-title").textContent = title;
  var heroMeta = (d.version || "v0.6.0") + " · " + d.arch + " · " + (d.mode || "tracepoint")
      + " · " + (d.lifecycle || "unknown") + " · reload=" + (d.reloadCount || 0) + " · nested=" + (d.nestedSkipped || 0);
  if (d.zRssKb > 0) heroMeta += " · " + t("memLabel") + " " + (d.zRssKb / 1024).toFixed(1) + " MB · " + d.zThreads + " " + t("threadsLabel");
  document.getElementById("hero-meta").textContent = heroMeta;

  var modeText = d.mode || "tracepoint";
  if (d.mode === "fexit") modeText = "fexit · BTF";
  else if (d.mode === "kretprobe") modeText = "kretprobe";
  document.getElementById("home-mode").textContent = modeText;
  var trigSub = d.arch;
  var uprobeMismatch = !!d.forceUprobe !== (d.mode === "uprobe");
  if (d.forceUprobe && d.mode === "uprobe") {
    trigSub += " · " + t("forceUprobeActive");
  } else if (uprobeMismatch) {
    if (d.forceUprobe && d.forceUprobeReason) trigSub += " · " + t("forceUprobeFallback");
    else trigSub += " · " + t("loaderPending");
  }
  document.getElementById("home-arch").textContent = trigSub;

  var isRuntimePrivate = d.loaderMode === "elf_loader";
  var wantPrivate = !d.useSysFlag;
  document.getElementById("home-loader").textContent = isRuntimePrivate ? t("loaderPrivate") : t("loaderSystem");
  document.getElementById("home-loader-sub").textContent = (isRuntimePrivate === wantPrivate) ? t("loaderActive") : t("loaderPending");

  document.getElementById("home-scope").textContent = String(d.scopeCount);
  var scopeSub = document.getElementById("home-scope-sub");
  if (scopeSub) scopeSub.textContent = t("scopeEntriesHint") + " · " + t("crashCount") + ": " + d.crashCount;

  var umount = document.getElementById("home-umount");
  var umountSub = document.getElementById("home-umount-sub");
  var umountSum = umountHomeSummary(d.umountMode, d.umountScope, d.umountChecked, d.umountOk, d.umountExcludeScope);
  if (umount) umount.textContent = umountSum.main;
  var umountSubText = umountSum.sub;
  if (d.umountChecked > 0 || d.umountOk > 0 || d.umountAvgUs > 0 || d.injectAvgUs > 0 || d.injectP95Us > 0) {
    var parts = [];
    if (d.umountChecked > 0) parts.push(t("umountStatChecked") + " " + d.umountChecked + " " + t("umountStatCheckedUnit"));
    if (d.umountOk > 0) parts.push(t("umountStatMounted") + " " + d.umountOk + " " + t("umountStatMountedUnit"));
    if (d.umountAvgUs > 0) parts.push(t("umountAvgShort") + " " + d.umountAvgUs + " µs");
    if (d.injectAvgUs > 0) parts.push(t("injectAvgShort") + " " + (d.injectAvgUs / 1000).toFixed(2) + " ms");
    if (d.injectP95Us > 0) parts.push(t("injectP95Short") + " " + (d.injectP95Us / 1000).toFixed(2) + " ms");
    umountSubText = parts.join(" · ");
  }
  if (umountSub) umountSub.textContent = umountSubText;

  document.getElementById("home-boot").textContent = d.bootTrip ? t("bootTripped") : t("bootOk");
  document.getElementById("home-circuit").textContent = d.circuit ? t("circuitOpen") : (t("circuitOk") + " · cnt=" + d.bootGuard);
  renderTelem(d.telem);

  var sw = document.getElementById("sw-loader");
  sw.classList.toggle("on", wantPrivate);
  sw.setAttribute("aria-checked", wantPrivate ? "true" : "false");

  var upHint = t("forceUprobeHint");
  if (uprobeMismatch) {
    if (d.forceUprobe && d.forceUprobeReason) upHint += " · " + t("forceUprobeFallback") + ": " + d.forceUprobeReason;
    else upHint += " · " + t("loaderPending");
  }
  document.getElementById("uprobe-hint").textContent = upHint;
  var swUp = document.getElementById("sw-uprobe");
  swUp.classList.toggle("on", !!d.forceUprobe);
  swUp.setAttribute("aria-checked", d.forceUprobe ? "true" : "false");
  renderPolicyPreset(d);

  // 熔断 / 启动失败一次性自动诊断：每次打开 WebUI 最多触发一次
  var isFault = !d.disabled && (d.circuit || d.bootTrip || d.watchdog || !d.running);
  if (isFault && !STATE._autoDiagDone && typeof ksu !== "undefined" && ksu.exec) {
    STATE._autoDiagDone = true;
    exportDiag({ autoFault: true });
  }
}

function loadManagerStatus(){
  // v0.3.4：只读检测独立管理器；无 KSU bridge 时静默隐藏。
  sh("pm list packages org.matrix.vector.manager 2>/dev/null | grep -q '^package:org.matrix.vector.manager$' && echo 1 || echo 0").then(function(r){
    var banner = document.getElementById("banner-manager");
    if (!banner) return;
    var installed = r && r.errno !== 127 && String(r.stdout || "").trim() === "1";
    banner.classList.toggle("show", installed);
  });
}

function loadHome(){
  return sh(homeCmd()).then(function(r){
    if (r.errno === 127) {
      STATE.home = { running:true, disabled:false, watchdog:false, trying:false, bootGuard:0, bootTrip:false, conflict:false, conflictMods:"", useSysFlag:false, mode:"tracepoint", circuit:false, scopeCount:28, crashCount:0, loaderMode:"elf_loader", version:"v0.6.0", uprobe:false, arch:"64+32-bit",
        lifecycle:"unknown", reloadCount:0, nestedSkipped:0, telemRaw:"", telem:parseTelem(""), forceUprobe:false, forceUprobeReason:"" };
      renderHome(STATE.home);
      loadManagerStatus();
      return;
    }
    STATE.home = parseHome(r.stdout);
    renderHome(STATE.home);
    loadManagerStatus();
    loadScopeInit();
  });
}

function setLoader(wantPrivate){
  var cmd = "V=" + VARDIR + "; mkdir -p \"$V\"; " +
    (wantPrivate ? "rm -f \"$V/use_system_linker.flag\"" : ": > \"$V/use_system_linker.flag\"") + "; echo ok";
  sh(cmd).then(function(r){
    if (r.errno === 127) {
      if (STATE.home) { STATE.home.useSysFlag = !wantPrivate; renderHome(STATE.home); }
      toast(t("noBridge"));
      return;
    }
    if (r.errno !== 0) return toast(t("writeFail") + (r.stderr || ""));
    toast(t("loaderSwitched"));
    loadHome();
  });
}

function setUprobe(wantUprobe){
  var cmd = "V=" + VARDIR + "; mkdir -p \"$V\"; " +
    (wantUprobe
      ? ": > \"$V/force_uprobe.flag\" && rm -f \"$V/force_uprobe_fallback.reason\""
      : "rm -f \"$V/force_uprobe.flag\" \"/dev/zloader-lsposed/force_uprobe.flag\" \"$V/force_uprobe_fallback.reason\"") +
    " && echo ok";
  sh(cmd).then(function(r){
    if (r.errno === 127) {
      if (STATE.home) { STATE.home.forceUprobe = wantUprobe; STATE.home.forceUprobeReason = ""; renderHome(STATE.home); }
      toast(t("noBridge"));
      return;
    }
    if (r.errno !== 0) return toast(t("writeFail") + (r.stderr || ""));
    toast(t("forceUprobeSwitched"));
    loadHome();
  });
}

/* ================= 2. Modules ================= */
function modulesCmd(){
  return "V=" + VARDIR + "; " +
    "if [ -f $V/module_status.state ]; then while IFS= read -r _l; do [ -n \"$_l\" ] && echo \"ST|$_l\"; done < $V/module_status.state; fi; " +
    "if [ -f $V/enabled_modules.list ]; then while IFS= read -r _l; do case \"$_l\" in ''|'#'*) continue ;; esac; echo \"EL|$_l\"; done < $V/enabled_modules.list; fi; " +
    "pf=; [ -f /dev/zloader-lsposed/primary_framework.id ] && pf=$(cat /dev/zloader-lsposed/primary_framework.id 2>/dev/null); " +
    "[ -z \"$pf\" ] && [ -f /debug_ramdisk/zloader-lsposed/primary_framework.id ] && pf=$(cat /debug_ramdisk/zloader-lsposed/primary_framework.id 2>/dev/null); " +
    "[ -n \"$pf\" ] && echo \"PF|$pf\"; " +
    "for m in /data/adb/modules/*; do " +
      "[ -d \"$m\" ] || continue; id=${m##*/}; [ \"$id\" = zloader_core ] && continue; " +
      "case \"$id\" in *[!A-Za-z0-9._-]*|*..*) continue ;; esac; " +
      "nm=$(grep -m1 \"^name=\" \"$m/module.prop\" 2>/dev/null | cut -d= -f2-); " +
      "vr=$(grep -m1 \"^version=\" \"$m/module.prop\" 2>/dev/null | cut -d= -f2-); " +
      "h64=0; h32=0; [ -f \"$m/zygisk/arm64-v8a.so\" ] || [ -f \"$m/extras/lsposed/liblspd.so\" ] && h64=1; [ -f \"$m/zygisk/armeabi-v7a.so\" ] && h32=1; " +
      "case \"$id\" in " + PRIMARY_XP_IDS.join("|") + ") : ;; *) [ \"$h64\" = 0 ] && [ \"$h32\" = 0 ] && continue ;; esac; " +
      "ds=0; [ -e \"$m/disable\" ] && ds=1; " +
      "echo \"M|$id|$nm|$vr|$h64|$h32|$ds\"; " +
      "sc=\"$V/scopes/$id.list\"; sm=global; sn=0; " +
      "if [ -f \"$sc\" ]; then " +
        "vals=$(grep -v '^[[:space:]]*#' \"$sc\" 2>/dev/null | grep -v '^[[:space:]]*$'); " +
        "if [ -n \"$vals\" ]; then " +
          "if echo \"$vals\" | grep -qxF '@none'; then sm=none; " +
          "elif echo \"$vals\" | grep -qxF '*'; then sm=global; " +
          "else " +
            "sn=$(echo \"$vals\" | wc -l | tr -d ' '); " +
            "sysc=$(echo \"$vals\" | grep -cE '^(system_server|uid:1000)$'); " +
            "if [ \"$sn\" = \"1\" ] && [ \"$sysc\" = \"1\" ]; then sm=system; else sm=scoped; fi; " +
          "fi; " +
        "fi; " +
      "fi; " +
      "org=; cat=; if [ -f $V/module_categories.state ]; then while IFS='|' read -r _cid _ccat _corig _csrc; do [ \"$_cid\" = \"$id\" ] && { cat=$_ccat; org=$_corig; break; }; done < $V/module_categories.state; fi; " +
      "echo \"SC|$id|$sm|$sn|$org|$cat\"; " +
    "done; " +
    // v0.6.0：分区错位与早启动漏注随模块列表一起带回，省一次 round-trip。
    "if [ -f $V/scope_conflict.state ]; then while IFS= read -r _l; do [ -n \"$_l\" ] && echo \"CF|$_l\"; done < $V/scope_conflict.state; fi; " +
    "if [ -f $V/missed_early_boot.state ]; then while IFS= read -r _l; do [ -n \"$_l\" ] && echo \"ME|$_l\"; done < $V/missed_early_boot.state; fi";
}

function parseModules(out){
  var status = {}, mods = [], enabled = {}, hasList = false, scopes = {}, primaryId = "";
  var conflicts = {}, missed = "";
  (out || "").split("\n").forEach(function(l){
    if (l.indexOf("ST|") === 0) {
      var p = l.slice(3).split("|");
      if (p[0]) {
        var det = p.slice(2);
        var hits = "";
        if (det.length >= 2 && String(det[1]).indexOf("hits=") === 0) {
          hits = String(det[1]).slice(5);
          det = [det[0]];
        }
        status[p[0]] = { state: p[1] || "", detail: det.join("|"), hits: hits };
      }
    } else if (l.indexOf("PF|") === 0) {
      primaryId = l.slice(3).trim();
    } else if (l.indexOf("EL|") === 0) {
      var e = l.slice(3).trim();
      if (e) { enabled[e] = true; hasList = true; }
    } else if (l.indexOf("M|") === 0) {
      var q = l.slice(2).split("|");
      if (!q[0]) return;
      mods.push({ id:q[0], name:q[1]||q[0], version:q[2]||"", h64:q[3]==="1", h32:q[4]==="1", disableFile:q[5]==="1" });
    } else if (l.indexOf("SC|") === 0) {
      var s = l.slice(3).split("|");
      if (s[0]) scopes[s[0]] = { mode:s[1]||"global", count:parseInt(s[2], 10) || 0, origin:s[3]||"", category:s[4]||"" };
    } else if (l.indexOf("CF|") === 0) {
      // id|category|expected|actual|repaired|manual
      var c = l.slice(3).split("|");
      if (c[0] && MOD_ID_RE.test(c[0])) {
        conflicts[c[0]] = { expected:c[2]||"", actual:c[3]||"", repaired:(c[4]||"") === "repaired" };
      }
    } else if (l.indexOf("ME|") === 0) {
      var mline = l.slice(3).split("|");
      if (mline.length >= 3) missed = { mods:mline[1]||"", proc:mline[2]||"" };
    }
  });
  mods.forEach(function(m){
    m.enabled = !m.disableFile && (!hasList || !!enabled[m.id] || PRIMARY_XP_IDS.indexOf(m.id) >= 0);
    var sc = scopes[m.id] || { mode:"global", count:0, origin:"", category:"" };
    m.scopeMode = sc.mode;
    m.scopeCount = sc.count;
    m.scopeOrigin = sc.origin;
    m.category = sc.category;
  });
  return { status: status, mods: mods, primaryId: primaryId, conflicts: conflicts, missed: missed };
}

function scopeModeLabel(mode, count){
  if (mode === "none") return t("scopeNoneBadge");
  if (mode === "system") return t("scopeSystemBadge");
  if (mode === "scoped") return t("scopeScopedBadge") + (count ? " · " + count : "");
  return t("scopeGlobalBadge");
}

function categoryLabel(cat){
  if (cat === "keymint_system") return t("catKeymint");
  if (cat === "applist_hide") return t("catApplist");
  if (cat === "seccomp_filter") return t("catSeccomp");
  if (cat === "media_provider") return t("catMedia");
  if (cat === "generic") return t("catGeneric");
  return "";
}

function categoryBadgeHtml(m){
  var label = categoryLabel(m.category);
  return label ? '<span class="tag cat">' + esc(label) + '</span>' : "";
}

function scopeBadgeHtml(m){
  var mode = m.scopeMode || "global";
  var prefix = m.scopeOrigin === "auto" ? t("scopeAutoBadge") + " · "
    : m.scopeOrigin === "manual" ? t("scopeManualBadge") + " · " : "";
  return '<span class="tag scope-' + esc(mode) + '">' + esc(prefix + scopeModeLabel(mode, m.scopeCount || 0)) + '</span>';
}

function statusBadgeHtml(id, st){
  if (st && st.state === "ok") {
    var cnt = st.detail && /^\d+$/.test(st.detail) ? (" · " + st.detail) : "";
    return '<span class="tag ok">✓ ' + esc(t("statusOk") + cnt) + '</span>';
  }
  if (st && st.state === "fail") {
    return '<span class="tag err" data-fail-mod="' + esc(id) + '" data-fail-reason="' + esc(st.detail || "unknown") + '">✗ ' + esc(t("statusFail")) + '</span>';
  }
  return '<span class="tag pend">○ ' + esc(t("statusPending")) + '</span>';
}

var PARTITION_LABEL = { core_system:"core", media_fuse:"fuse", app:"app" };

/// 把 `hits=core_system:system_server,media_fuse:...` 渲成一组小徽标。
/// 只展示分区与进程名，绝不把完整 allow.list 之类的敏感清单塞进 WebView。
function hitBadgeHtml(st){
  if (!st || !st.hits) return "";
  var seen = {}, out = "";
  String(st.hits).split(",").forEach(function(raw){
    var pair = raw.split(":");
    var part = pair[0] || "";
    var proc = pair.slice(1).join(":") || "";
    if (!part || seen[raw]) return;
    seen[raw] = 1;
    var label = PARTITION_LABEL[part] || part;
    var cls = part === "media_fuse" ? "tag accent" : (part === "core_system" ? "tag" : "tag");
    out += '<span class="' + cls + '" title="' + esc(raw) + '">' + esc(label) + (proc ? " · " + esc(proc) : "") + '</span>';
  });
  return out;
}

/// 分区错位提示 + 一键重置。只对第三方模块出现；主框架不参与分类。
function scopeConflictHtml(m, cf){
  if (!cf) return "";
  var need = cf.expected && cf.actual && cf.expected !== cf.actual;
  if (!need) return "";
  var desc = t("scopeConflictHint")
    .replace("{exp}", esc(cf.expected))
    .replace("{act}", esc(cf.actual))
    .replace("{rp}", esc(cf.repaired ? t("scopeConflictRepaired") : t("scopeConflictManual")));
  return '<div class="sec-note warn-note">' +
      '<span>' + desc + '</span>' +
      '<button class="btn sm" data-scope-restore="' + esc(m.id) + '">' + esc(t("scopeResetAuto")) + '</button>' +
    '</div>';
}

function modCardHtml(m, isMain, st){
  var abbr = (m.name || m.id || "M").replace(/[^A-Za-z0-9\u4e00-\u9fa5]/g,"").slice(0,2).toUpperCase() || "MD";
  var archTags = "";
  if (m.h64) archTags += '<span class="tag accent">64-bit</span>';
  if (m.h32) archTags += '<span class="tag accent">32-bit</span>';
  if (m.version) archTags = '<span class="tag">' + esc(m.version) + '</span>' + archTags;
  var foot = isMain ? "" :
    '<div class="mod-foot">' +
      '<div class="mod-foot-left">' +
        '<button class="btn sm" data-module-scope="' + esc(m.id) + '">' + esc(t("moduleScope")) + '</button>' +
        '<span class="mod-foot-label">' + esc(m.enabled ? t("enabled") : t("modDisabled")) + '</span>' +
      '</div>' +
      '<button class="switch' + (m.enabled ? ' on' : '') + '" data-module-toggle="' + esc(m.id) + '" data-enabled="' + (m.enabled ? '1' : '0') + '" role="switch" aria-checked="' + (m.enabled ? 'true' : 'false') + '"></button>' +
    '</div>';
  return '<div class="card mod-card">' +
    '<div class="mod-top">' +
      '<div class="mod-avatar">' + esc(abbr) + '</div>' +
      '<div class="mod-info">' +
        '<div class="mod-name-row">' +
          '<span class="mod-name">' + esc(m.name) + '</span>' +
          (isMain ? '<span class="tag accent">' + esc(t("mainTag")) + '</span>' : '') +
        '</div>' +
        '<div class="mod-id">' + esc(m.id) + '</div>' +
        '<div class="mod-tags">' + statusBadgeHtml(m.id, st) + (isMain ? '' : hitBadgeHtml(st)) + archTags + (isMain ? '' : categoryBadgeHtml(m) + scopeBadgeHtml(m)) + '</div>' +
      '</div>' +
    '</div>' +
    (isMain ? '' : scopeConflictHtml(m, STATE.conflicts && STATE.conflicts[m.id])) +
    foot +
  '</div>';
}

/// 早启动漏注横幅：只在确实检测到漏注时出现，且明确告诉用户
/// "别去强杀 MediaProvider"，避免用户按提示自己动手把存储搞崩。
function renderEarlyBootBanner(missed){
  var host = document.getElementById("early-boot-banner");
  if (!host) return;
  if (!missed) { host.innerHTML = ""; host.style.display = "none"; return; }
  host.style.display = "";
  host.innerHTML = '<div class="card"><div class="sec-note warn-note">' +
    '<span>' + esc(t("earlyBootMissedHint").replace("{mods}", missed.mods || "").replace("{proc}", missed.proc || "")) + '</span>' +
    '<button class="btn sm" data-soft-reboot="1">' + esc(t("earlyBootMissedAction")) + '</button>' +
    '</div></div>';
}

function renderModules(d){
  STATE.conflicts = d.conflicts || {};
  renderEarlyBootBanner(d.missed);
  var main = [], third = [];
  (d.mods || []).forEach(function(m){
    if (PRIMARY_XP_IDS.indexOf(m.id) >= 0) main.push(m); else third.push(m);
  });
  if (d.primaryId) {
    main.sort(function(a, b){
      return (a.id === d.primaryId ? 0 : 1) - (b.id === d.primaryId ? 0 : 1);
    });
  }
  document.getElementById("mod-count").textContent = (d.mods.length) + " " + t("modCountUnit");
  document.getElementById("mod-main-list").innerHTML = main.length
    ? main.map(function(m){ return modCardHtml(m, true, d.status[m.id]); }).join("")
    : '<div class="card"><div class="empty">' + esc(t("noMainFramework")) + '</div></div>';
  document.getElementById("mod-third-list").innerHTML = third.length
    ? third.map(function(m){ return modCardHtml(m, false, d.status[m.id]); }).join("")
    : '<div class="card"><div class="empty">' + esc(t("noThirdMods")) + '</div></div>';
}

function loadModules(){
  return sh(modulesCmd()).then(function(r){
    if (r.errno === 127) {
      STATE.modules = {
        status: { vector_zd:{state:"ok",detail:"28"}, hma_oss_zygisk:{state:"ok",detail:"12"}, oh_my_keymint:{state:"ok",detail:"6"} },
        mods: [
          { id:"vector_zd", name:"Vector-ZD", version:"v1.0.0", h64:true, h32:true, disableFile:false, enabled:true },
          { id:"hma_oss_zygisk", name:"HMA-OSS Zygisk", version:"future-16548b68", h64:true, h32:true, disableFile:false, enabled:true },
          { id:"oh_my_keymint", name:"CustomMyKeymint", version:"1.4.6", h64:true, h32:false, disableFile:false, enabled:true }
        ]
      };
      renderModules(STATE.modules);
      return;
    }
    STATE.modules = parseModules(r.stdout);
    renderModules(STATE.modules);
    renderInitCards();
  });
}

/* ================= 2a. Scope auto-classification bootstrap ================= */
function scopeInitCmd(){
  return "V=" + VARDIR + "; M=" + MODDIR + "; " +
    "if [ -f \"$M/config/scope_init.stamp\" ]; then while IFS= read -r _l; do [ -n \"$_l\" ] && echo \"SI|$_l\"; done < \"$M/config/scope_init.stamp\"; fi; " +
    "if [ -f $V/module_categories.state ]; then while IFS='|' read -r _cid _ccat _corig _csrc; do [ -n \"$_cid\" ] && echo \"CA|$_cid|$_ccat|$_corig|$_csrc\"; done < $V/module_categories.state; fi";
}

function parseScopeInit(out){
  var categories = [], stamp = [];
  (out || "").split("\n").forEach(function(l){
    if (l.indexOf("CA|") === 0) {
      var p = l.slice(3).split("|");
      if (p[0] && MOD_ID_RE.test(p[0])) {
        categories.push({ id:p[0], category:p[1]||"generic", origin:p[2]||"auto", source:p.slice(3).join("|")||"default" });
      }
    } else if (l.indexOf("SI|") === 0) {
      var id = l.slice(3).trim();
      if (id && MOD_ID_RE.test(id)) stamp.push(id);
    }
  });
  return { categories: categories, stamp: stamp };
}

function loadScopeInit(){
  return sh(scopeInitCmd()).then(function(r){
    if (r.errno === 127) { STATE.scopeCategories = []; STATE.scopeStamp = []; renderInitCards(); return; }
    var parsed = parseScopeInit(r.stdout);
    STATE.scopeCategories = parsed.categories;
    STATE.scopeStamp = parsed.stamp;
    if (!STATE.modules) {
      loadModules();
    } else {
      renderInitCards();
    }
  });
}

function initCategoryName(cat){ return categoryLabel(cat) || t("catGeneric"); }

function initModuleName(id){
  if (STATE.modules && STATE.modules.mods) {
    var m = STATE.modules.mods.filter(function(x){ return x.id === id; })[0];
    if (m && m.name) return m.name;
  }
  return id;
}

function initModuleScope(id){
  if (!STATE.modules || !STATE.modules.mods) return null;
  return STATE.modules.mods.filter(function(x){ return x.id === id; })[0] || null;
}

function initPendingRows(){
  var cats = STATE.scopeCategories || [];
  var stamp = STATE.scopeStamp || [];
  if (!stamp.length) return cats;
  return cats.filter(function(c){ return stamp.indexOf(c.id) < 0; });
}

function initRowHtml(c){
  var m = initModuleScope(c.id);
  var origin = c.origin === "manual" ? t("scopeInitManual") : t("scopeInitAuto");
  var source = c.source === "default" || !c.source ? t("scopeInitSourceDefault")
    : c.source.indexOf("bridged:") === 0 ? t("scopeInitSourceBridged") : c.source;
  var scope = m ? (m.scopeMode === "system" ? t("scopeSystem") + " (uid:1000)" : scopeModeLabel(m.scopeMode, m.scopeCount)) : "--";
  var suggest = (c.category === "seccomp_filter" || c.category === "generic") && c.source === "default";
  return '<div class="scope-init-row">' +
    '<div class="scope-init-main"><div class="scope-init-name">' + esc(initModuleName(c.id)) + '</div>' +
      '<div class="scope-init-meta" title="' + esc(c.source) + '">' + esc(c.id) + ' · ' + esc(origin) + ' · ' + esc(c.source) + '</div></div>' +
    '<div class="scope-init-tags">' +
      '<span class="tag cat">' + esc(initCategoryName(c.category)) + '</span>' +
      '<span class="tag">' + esc(origin) + '</span>' +
      '<span class="tag">' + esc(source) + '</span>' +
      (suggest ? '<span class="tag pend">' + esc(t("scopeInitSuggest")) + '</span>' : '') +
      '<span class="tag scope-' + esc(m ? m.scopeMode : "global") + '">' + esc(scope) + '</span>' +
    '</div></div>';
}

function renderInitCards(){
  var pending = initPendingRows();
  var html = "";
  if ((STATE.scopeCategories || []).length && pending.length) {
    var keymint = pending.some(function(c){ return c.category === "keymint_system" || c.category === "applist_hide"; });
    html = '<div class="card scope-init-card">' +
      '<div class="scope-init-head"><div><div class="scope-init-title">' + esc(t("scopeInitTitle")) + '</div>' +
        '<div class="scope-init-desc">' + esc(t("scopeInitDesc")) + '</div></div>' +
        '<span class="tag accent">' + esc(t("scopeInitPending")) + '</span></div>' +
      '<div class="scope-init-list">' + pending.map(initRowHtml).join("") + '</div>' +
      '<div class="scope-init-hint">' + esc(keymint ? t("scopeInitRestartHint") : t("scopeInitHotHint")) + '</div>' +
      '<div class="scope-init-actions"><button class="btn primary sm" data-scope-init-confirm="1">' + esc(t("scopeInitConfirm")) + '</button>' +
        '<button class="btn sm" data-scope-init-adjust="1">' + esc(t("scopeInitAdjust")) + '</button></div></div>';
  }
  var a = document.getElementById("scope-init-home");
  var b = document.getElementById("scope-init-modules");
  if (a) a.innerHTML = html;
  if (b) b.innerHTML = html;
}

function confirmScopeInit(){
  var ids = (STATE.scopeCategories || []).map(function(c){ return c.id; })
    .filter(function(id){ return MOD_ID_RE.test(id); }).sort();
  if (!ids.length) return;
  var args = ids.map(function(id){ return "'" + id + "'"; }).join(" ");
  var cmd = "V=" + VARDIR + "; M=" + MODDIR + "; B=\"$M/bin/zl_scope_sync\"; " +
    "if [ -x \"$B\" ]; then \"$B\" >/dev/null 2>&1 || exit 8; fi; " +
    "if [ -x \"$M/bin/reload_zloader.sh\" ]; then sh \"$M/bin/reload_zloader.sh\" --soft >/dev/null 2>&1 || exit 7; fi; " +
    "mkdir -p \"$M/config\" && chmod 0755 \"$M/config\" 2>/dev/null; " +
    "T=\"$M/config/scope_init.stamp.tmp\"; printf '%s\\n' " + args + " > \"$T\" && chmod 0644 \"$T\" && mv -f \"$T\" \"$M/config/scope_init.stamp\" || exit 6; echo INIT_OK";
  sh(cmd).then(function(r){
    if (r.errno === 127) return toast(t("noBridge"));
    if (r.errno !== 0 || (r.stdout || "").indexOf("INIT_OK") === -1) return toast(t("scopeInitFail") + (r.stderr || ""));
    var needRestart = initPendingRows().some(function(c){ return c.category === "keymint_system" || c.category === "applist_hide"; });
    toast(needRestart ? t("scopeInitDoneRestart") : t("scopeInitDone"));
    loadScopeInit(); loadHome(); loadModules();
  });
}

function adjustScopeInit(){
  switchTab("modules");
  setTimeout(function(){
    var el = document.getElementById("mod-third-list");
    if (el && el.scrollIntoView) el.scrollIntoView({ behavior:"smooth", block:"start" });
  }, 80);
}

function restoreAutoScope(id){
  if (!MOD_ID_RE.test(id)) return toast(t("badModuleId"));
  var cmd = "V=" + VARDIR + "; M=" + MODDIR + "; F=\"$M/config/scopes/" + id + ".list\"; R=\"$V/scopes/" + id + ".list\"; " +
    "rm -f \"$F\" \"$R\" || exit 6; B=\"$M/bin/zl_scope_sync\"; if [ -x \"$B\" ]; then \"$B\" >/dev/null 2>&1 || exit 8; fi; " +
    "if [ -x \"$M/bin/reload_zloader.sh\" ]; then sh \"$M/bin/reload_zloader.sh\" --soft >/dev/null 2>&1 || exit 7; fi; echo AUTO_OK";
  sh(cmd).then(function(r){
    if (r.errno === 127) return toast(t("noBridge"));
    if (r.errno !== 0 || (r.stdout || "").indexOf("AUTO_OK") === -1) return toast(t("scopeRestoreFail") + (r.stderr || ""));
    closeSheet();
    toast(t("scopeRestoreDone"));
    loadScopeInit(); loadModules(); loadHome();
  });
}

/// 漏注横幅上的「软重启」：只走已有的 --soft 重载，不碰 MediaProvider 进程。
function softReloadNow(){
  sh("sh " + MODDIR + "/bin/reload_zloader.sh --soft >/dev/null 2>&1; echo soft-reloaded").then(function(r){
    if (r.errno === 127) return toast(t("noBridge"));
    toast(t("softReloading"));
    setTimeout(function(){ loadHome(); loadModules(); }, 800);
  });
}

function toggleModule(id, wantOn){
  if (!MOD_ID_RE.test(id)) return toast(t("badModuleId"));
  var m = "/data/adb/modules/" + id;
  var cmd = "M=" + m + "; L=" + LIST + "; mkdir -p " + VARDIR + "; " +
    "if [ \"" + (wantOn ? "1" : "0") + "\" = \"1\" ]; then rm -f \"$M/disable\"; else touch \"$M/disable\"; fi; " +
    "if [ \"" + (wantOn ? "0" : "1") + "\" = \"1\" ]; then rm -f \"$M/remove\"; fi; " +
    "if [ ! -f \"$L\" ]; then : > \"$L\"; fi; T=\"${L}.tmp\"; grep -vxF '" + id + "' \"$L\" > \"$T\" 2>/dev/null || : > \"$T\"; " +
    (wantOn ? "printf '%s\\n' '" + id + "' >> \"$T\"; " : "") +
    "mv -f \"$T\" \"$L\"; chmod 0644 \"$L\" 2>/dev/null; " +
    "for D in /dev/zloader-lsposed /debug_ramdisk/zloader-lsposed; do if [ -d \"$D\" ]; then cp -f \"$L\" \"$D/enabled_modules.list\" 2>/dev/null; chmod 0644 \"$D/enabled_modules.list\" 2>/dev/null; chcon u:object_r:system_file:s0 \"$D/enabled_modules.list\" 2>/dev/null || true; fi; done; echo ok";
  sh(cmd).then(function(r){
    if (r.errno === 127) {
      if (STATE.modules) {
        STATE.modules.mods.forEach(function(item){ if (item.id === id) item.enabled = wantOn; });
        renderModules(STATE.modules);
      }
      toast(t("noBridge"));
      return;
    }
    if (r.errno !== 0) return toast(t("writeFail") + (r.stderr || ""));
    toast((wantOn ? t("moduleOn") : t("moduleOff")) + " · " + t("needReload"));
    setTimeout(loadModules, 450);
  });
}

/* ================= 2b. Module scope config ================= */
var SCOPE_PKG_RE = /^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*$/;
function validScopePkg(p){ return !!p && p.length <= 255 && SCOPE_PKG_RE.test(p); }
function validScopeUid(t){ return /^uid:[1-9][0-9]*$/.test(t); }

function moduleScopeCmd(id){
  if (!MOD_ID_RE.test(id)) return "echo 'BADID'; exit 2";
  return "V=" + VARDIR + "; F=\"$V/scopes/" + id + ".list\"; " +
    "if [ -f \"$F\" ]; then echo 'MS|FILE'; while IFS= read -r _l; do echo \"SL|$_l\"; done < \"$F\"; else echo 'MS|ABSENT'; fi";
}

function parseModuleScope(out){
  var entries = [], absent = true;
  (out || "").split("\n").forEach(function(l){
    if (l.indexOf("MS|") === 0) {
      absent = l.slice(3).trim() !== "FILE";
    } else if (l.indexOf("SL|") === 0) {
      entries.push(l.slice(3));
    }
  });
  return { entries: entries, absent: absent };
}

function applyScopeEntries(s, entries){
  s.packages = [];
  s.extras = [];
  s.system = false;
  var clean = [];
  (entries || []).forEach(function(raw){
    var v = String(raw || "").trim();
    if (!v || v.charAt(0) === "#") return;
    clean.push(v);
  });
  if (clean.indexOf("*") !== -1 || !clean.length) {
    s.mode = "global";
    return;
  }
  if (clean.indexOf("@none") !== -1) {
    s.mode = "none";
    return;
  }
  clean.forEach(function(v){
    if (v === "system_server" || v === "uid:1000") s.system = true;
    else if (validScopePkg(v)) { if (s.packages.indexOf(v) < 0) s.packages.push(v); }
    else if (validScopeUid(v)) { if (s.extras.indexOf(v) < 0) s.extras.push(v); }
  });
  if (s.packages.length || s.extras.length) s.mode = "scoped";
  else if (s.system) s.mode = "system";
  else s.mode = "global";
}

function scopeModeDesc(mode){
  if (mode === "system") return t("scopeSystemHint");
  if (mode === "scoped") return t("scopeScopedHint");
  if (mode === "none") return t("scopeNoneHint");
  return t("scopeGlobalHint");
}

function scopeModeButton(mode, s){
  var label = mode === "global" ? t("scopeGlobal")
    : mode === "system" ? t("scopeSystem")
    : mode === "scoped" ? t("scopeScoped") : t("scopeNone");
  return '<button class="scope-mode' + (s.mode === mode ? ' active' : '') + '" data-scope-mode="' + mode + '">' +
    '<b>' + esc(label) + '</b><span>' + esc(scopeModeDesc(mode)) + '</span></button>';
}

function appLabelForPkg(pkg, list){
  var p = String(pkg || "");
  var arr = list || [];
  for (var i = 0; i < arr.length; i++) {
    if (arr[i] && arr[i].pkg === p && arr[i].label) return String(arr[i].label);
  }
  if (STATE.pkgMap[p]) return String(STATE.pkgMap[p]);
  return p;
}

function moduleAppList(s){
  var out = [];
  function add(pkg, label, uid){
    if (!validScopePkg(pkg)) return;
    for (var i = 0; i < out.length; i++) if (out[i].pkg === pkg) return;
    out.push({ pkg:pkg, label:String(label || appLabelForPkg(pkg, s.appList) || pkg), uid:String(uid || STATE.uidMap[pkg] || "") });
  }
  (s.appList || []).forEach(function(x){ if (x && x.pkg) add(x.pkg, x.label, x.uid); });
  (s.apps || []).forEach(function(p){ add(p, appLabelForPkg(p, s.appList)); });
  (s.packages || []).forEach(function(p){ add(p, appLabelForPkg(p, s.appList)); });
  return out;
}

function appUidOf(pkg, list){
  if (pkg === "system_server") return "1000";
  var arr = list || [];
  for (var i = 0; i < arr.length; i++) if (arr[i] && arr[i].pkg === pkg && arr[i].uid) return String(arr[i].uid);
  return String(STATE.uidMap[pkg] || "");
}

function uidCountMap(list){
  var m = {};
  (list || []).forEach(function(a){ var u = String(a.uid || ""); if (u) m[u] = (m[u] || 0) + 1; });
  return m;
}

function appRowHtml(a, selected, s, systemRow){
  var pkg = a.pkg, label = a.label || pkg, uid = a.uid || appUidOf(pkg, s._allApps);
  var shared = !systemRow && uid && s._uids[uid] > 1;
  var icon = appIconHtml(pkg, label);
  var check = systemRow
    ? '<input class="app-check" type="checkbox" data-scope-system="1"' + (selected ? ' checked' : '') + '>'
    : '<input class="app-check" type="checkbox" data-scope-pkg="' + esc(pkg) + '"' + (selected ? ' checked' : '') + '>';
  return '<label class="app-row" data-pkg="' + esc(pkg) + '">' + icon +
    '<div class="app-main"><div class="app-name-row"><span class="app-name">' + esc(label) + '</span>' +
      (uid ? '<span class="uid-pill">' + esc(t("uidShort")) + ' ' + esc(uid) + '</span>' : '') +
      (shared ? '<span class="same-uid">' + esc(t("sameUid")) + '</span>' : '') +
    '</div><div class="app-pkg">' + esc(pkg) + '</div></div>' + check + '</label>';
}

function moduleAppSorted(list, selected){
  var sel = selected || [];
  return list.slice().sort(function(a, b){
    var sa = sel.indexOf(a.pkg) >= 0 ? 0 : 1;
    var sb = sel.indexOf(b.pkg) >= 0 ? 0 : 1;
    if (sa !== sb) return sa - sb;
    var la = String(a.label || a.pkg).toLowerCase();
    var lb = String(b.label || b.pkg).toLowerCase();
    return la < lb ? -1 : la > lb ? 1 : 0;
  });
}

function scopeAppsInner(s){
  var all = moduleAppSorted(moduleAppList(s), s.packages);
  s._allApps = all;
  s._uids = uidCountMap(all);
  var q = (s.query || "").trim().toLowerCase();
  var filter = s.filter || "all";
  var rows = [];
  var systemPkg = { pkg:"system_server", label:t("scopeSystemServer"), uid:"1000" };
  var match = function(a){
    var uid = String(a.uid || appUidOf(a.pkg, all));
    return !q || String(a.label || "").toLowerCase().indexOf(q) >= 0
      || String(a.pkg || "").toLowerCase().indexOf(q) >= 0
      || uid.toLowerCase().indexOf(q.replace(/^uid:/, "")) >= 0;
  };
  if (s.mode === "system" || s.mode === "scoped") {
    if (filter !== "user" && match(systemPkg)) rows.push(appRowHtml(systemPkg, s.system || s.mode === "system", s, true));
  }
  if (s.mode === "scoped") {
    all.filter(function(a){
      if (filter === "selected" && s.packages.indexOf(a.pkg) < 0) return false;
      return match(a);
    }).forEach(function(a){ rows.push(appRowHtml(a, s.packages.indexOf(a.pkg) >= 0, s, false)); });
  }
  if (!rows.length && !s.appsLoading) return '<div class="app-list-empty">' + esc(all.length ? t("noMatch") : t("scopeNoApps")) + '</div>';
  return rows.join("");
}
function renderModuleScopeApps(){
  var el = document.getElementById("scope-app-list");
  if (!el || !STATE.moduleScope) return;
  var s = STATE.moduleScope;
  el.innerHTML = scopeAppsInner(s);
  var head = document.getElementById("scope-list-count");
  if (head) head.textContent = (s.filter === "selected" ? t("filterSelected") : t("filterAll")) + " · " + (s._allApps || []).length;
  observeIcons();
}

function pageModeLabel(mode){
  if (mode === "system") return t("scopeSystem");
  if (mode === "scoped") return t("scopeScoped");
  if (mode === "none") return t("scopeNone");
  return t("scopeGlobal");
}

function renderModuleScope(){
  var s = STATE.moduleScope;
  if (!s) return;
  s.filter = s.filter || "all";
  var selected = s.packages.length + (s.system ? 1 : 0) + s.extras.length;
  setPageAction(t("scopeSave") + (selected ? " · " + selected : ""), saveModuleScope, selected > 0);
  var modes = ["global","system","scoped","none"].map(function(mode){
    return '<button class="page-mode' + (s.mode === mode ? ' active' : '') + '" data-scope-mode="' + mode + '">' + esc(pageModeLabel(mode)) + '</button>';
  }).join("");
  var tools = "";
  if (s.mode === "scoped" || s.mode === "system") {
    tools = '<div class="search-tools"><div class="search-wrap">' +
      '<svg class="search-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>' +
      '<input class="search-input" id="scope-app-search" type="search" autocomplete="off" placeholder="' + esc(t("uidSearchHint")) + '" value="' + esc(s.query || "") + '"></div>' +
      '<button class="tool-plus" id="scope-manual-toggle" aria-label="' + esc(t("manualToggle")) + '">+</button></div>' +
      '<div class="filter-row"><button class="filter-pill' + (s.filter === "all" ? ' active' : '') + '" data-scope-filter="all">' + esc(t("filterAll")) + '</button>' +
      '<button class="filter-pill' + (s.filter === "selected" ? ' active' : '') + '" data-scope-filter="selected">' + esc(t("filterSelected")) + '</button>' +
      '<button class="filter-pill' + (s.filter === "user" ? ' active' : '') + '" data-scope-filter="user">' + esc(t("filterUser")) + '</button></div>' +
      (s.manualOpen ? '<div class="manual-row"><input class="search-input" id="scope-manual-pkg" type="text" autocomplete="off" placeholder="' + esc(t("manualHint")) + '"><button class="btn soft sm" id="scope-add-pkg">' + esc(t("scopeAddPkg")) + '</button></div>' : '');
  }
  var content = "";
  if (s.mode === "scoped" || s.mode === "system") {
    content = tools +
      '<div class="app-list-head"><span id="scope-list-count">' + esc(s.filter === "selected" ? t("filterSelected") : t("filterAll")) + '</span><span>' + (s.mode === "system" ? esc(t("scopeSystemHint")) : esc(t("scopeScopedHint"))) + '</span></div>' +
      '<div class="app-list scope-app-list" id="scope-app-list">' + (s.appsLoading ? '<div class="shimmer"></div><div class="shimmer"></div><div class="shimmer"></div>' : scopeAppsInner(s)) + '</div>';
  } else {
    content = '<div class="umount-hero"><b>' + esc(pageModeLabel(s.mode)) + '</b><span>' + esc(scopeModeDesc(s.mode)) + '</span></div>' +
      '<div class="app-list-empty">' + esc(s.mode === "none" ? t("scopeNoneHint") : t("scopeGlobalHint")) + '</div>';
  }
  var body = document.getElementById("sheet-body");
  body.innerHTML = '<div class="page-kicker">ZLoader-Vega · Scope</div><div class="page-title">' + esc(s.id) + '</div>' +
    '<div class="page-sub">' + esc(scopeModeDesc(s.mode)) + '</div>' +
    '<div class="page-mode-grid">' + modes + '</div>' +
    content +
    '<div class="scope-restore-row"><div class="scope-restore-hint">' + esc(t("scopeRestoreHint")) + '</div>' +
      '<button class="btn sm" id="scope-restore-auto">' + esc(t("scopeRestoreAuto")) + '</button></div>';
  body.onclick = function(ev){
    var mb = ev.target.closest("[data-scope-mode]");
    if (mb) { s.mode = mb.getAttribute("data-scope-mode"); renderModuleScope(); return; }
    var fb = ev.target.closest("[data-scope-filter]");
    if (fb) { s.filter = fb.getAttribute("data-scope-filter"); renderModuleScope(); return; }
    if (ev.target.closest("#scope-manual-toggle")) { s.manualOpen = !s.manualOpen; renderModuleScope(); return; }
    if (ev.target.closest("#scope-add-pkg")) {
      var inp = document.getElementById("scope-manual-pkg");
      var val = inp ? inp.value.trim() : "";
      if (validScopeUid(val)) {
        if (s.extras.indexOf(val) < 0) s.extras.push(val);
      } else if (validScopePkg(val)) {
        if (s.packages.indexOf(val) < 0) s.packages.push(val);
      } else return toast(t("scopeInvalidPkg"));
      s.manualOpen = false; renderModuleScope(); return;
    }
    if (ev.target.closest("#scope-restore-auto")) return restoreAutoScope(s.id);
    if (ev.target.closest("#scope-cancel-btn")) return closeSheet();
  };
  body.oninput = function(ev){
    if (!ev.target || ev.target.id !== "scope-app-search") return;
    s.query = ev.target.value;
    renderModuleScopeApps();
  };
  body.onchange = function(ev){
    if (!ev.target) return;
    if (ev.target.hasAttribute("data-scope-system")) {
      if (s.mode === "system") { s.mode = "scoped"; s.system = true; }
      else s.system = ev.target.checked;
      renderModuleScope(); return;
    }
    var pkg = ev.target.getAttribute && ev.target.getAttribute("data-scope-pkg");
    if (pkg) {
      if (ev.target.checked) { if (s.packages.indexOf(pkg) < 0) s.packages.push(pkg); }
      else s.packages = s.packages.filter(function(p){ return p !== pkg; });
      renderModuleScope();
    }
  };
  observeIcons();
}

function packageEntriesFromInfo(info){
  var arr = normalizePkgList(info), out = [];
  if (!arr && info && typeof info === "object" && info.packages) arr = normalizePkgList(info.packages);
  (arr || []).forEach(function(x){
    var p = typeof x === "string" ? x : (x && (x.packageName || x.pkg || x.name));
    var label = (x && typeof x === "object") ? (x.appLabel || x.label || x.appName || "") : "";
    var uid = (x && typeof x === "object") ? (x.uid || x.uidOf || x.userId || "") : "";
    var icon = (x && typeof x === "object") ? iconSrc(x.icon || x.iconBase64 || x.appIcon || x.iconData) : "";
    if (!validScopePkg(p)) return;
    for (var i = 0; i < out.length; i++) if (out[i].pkg === p) {
      if (!out[i].uid && uid) out[i].uid = String(uid);
      if (!out[i].label && label) out[i].label = String(label);
      if (!out[i].icon && icon) out[i].icon = String(icon);
      return;
    }
    out.push({ pkg:p, label:String(label || ""), uid:String(uid || ""), icon:icon || "" });
  });
  return out;
}

function validAppUid(uid){
  uid = String(uid || "");
  if (!/^[0-9]+$/.test(uid)) return false;
  var n = +uid;
  return n >= 10000 && n <= 99999;
}

function parseUidMapOutput(out){
  var map = {};
  (out || "").split("\n").forEach(function(line){
    var l = line.trim();
    if (!l) return;
    if (l.indexOf("PKG|") === 0) {
      var p = l.split("|");
      if (p.length >= 3 && validScopePkg(p[1]) && validAppUid(p[2])) map[p[1]] = String(p[2]);
      return;
    }
    if (l.indexOf("package:") === 0) l = l.slice(8);
    var uidm = l.match(/\buid:(\d+)\b/);
    if (!uidm) return;
    var pkg = l.split(/\s+/)[0];
    if (validScopePkg(pkg) && validAppUid(uidm[1])) map[pkg] = uidm[1];
  });
  return map;
}

function loadUidMap(force){
  if (uidPromise && !force) return uidPromise;
  uidPromise = new Promise(function(resolve){
    var cmd = "pm list packages -U -3 2>/dev/null; if [ -r /data/system/packages.list ]; then while read -r _p _u _r; do echo \"PKG|$_p|$_u\"; done < /data/system/packages.list; fi";
    sh(cmd).then(function(r){
      var map = parseUidMapOutput(r.stdout || "");
      for (var p in map) if (map.hasOwnProperty(p)) STATE.uidMap[p] = map[p];
      resolve(map);
    }).catch(function(){ resolve({}); });
  });
  return uidPromise;
}

function modulePmEntries(){
  return loadUidMap(true).then(function(map){
    var entries = [];
    for (var p in map) if (map.hasOwnProperty(p) && validScopePkg(p) && validAppUid(map[p])) {
      entries.push({ pkg:p, label:"", uid:String(map[p]) });
    }
    if (entries.length) {
      entries.sort(function(a, b){ return a.pkg < b.pkg ? -1 : a.pkg > b.pkg ? 1 : 0; });
      return entries;
    }
    return new Promise(function(resolve){
      sh("pm list packages -3").then(function(r){
        var out = [];
        (r.stdout || "").split("\n").forEach(function(line){
          var l = line.trim();
          if (l.indexOf("package:") === 0) l = l.slice(8);
          if (validScopePkg(l)) out.push({ pkg:l, label:"", uid:String(STATE.uidMap[l] || "") });
        });
        resolve(out);
      }).catch(function(){ resolve([]); });
    });
  });
}

function moduleUserPackages(){
  var api = null;
  try { api = (typeof ksu !== "undefined" && ksu) ? ksu : (window.ksu || null); } catch(e) {}
  var direct = null;
  if (api && typeof api.getPackagesInfo === "function") {
    try { direct = api.getPackagesInfo(); } catch(e) {}
  }
  if (!direct && api && typeof api.listPackages === "function") {
    try { direct = api.listPackages("user"); } catch(e) {}
  }
  if (direct) {
    return Promise.resolve(direct).then(function(raw){
      var entries = packageEntriesFromInfo(raw);
      if (!entries.length) return modulePmEntries();
      return loadUidMap().then(function(map){
        entries.forEach(function(e){
          if (!e.uid) e.uid = String((map && map[e.pkg]) || STATE.uidMap[e.pkg] || "");
        });
        return entries;
      });
    }).catch(function(){ return modulePmEntries(); });
  }
  return modulePmEntries();
}
function loadModuleAppLabels(pkgs){
  var need = (pkgs || []).filter(function(p){ return validScopePkg(p) && !STATE.pkgMap[p]; });
  if (!need.length) return Promise.resolve([]);
  var batches = [];
  for (var i = 0; i < need.length; i += 80) batches.push(need.slice(i, i + 80));
  return Promise.all(batches.map(function(batch){ return loadPackages(batch); })).then(function(all){
    var infos = [];
    (all || []).forEach(function(batch){ (batch || []).forEach(function(x){ infos.push(x); }); });
    infos.forEach(function(p){
      if (!p) return;
      var name = p.packageName || p.pkg || p.name || "";
      var label = p.appLabel || p.label || p.appName || "";
      var icon = iconSrc(p.icon || p.iconBase64 || p.appIcon || p.iconData);
      if (name && label) STATE.pkgMap[name] = String(label);
      if (name && icon) STATE.iconMap[name] = icon;
    });
    return infos;
  });
}

function loadModuleScopeApps(){
  var s = STATE.moduleScope;
  if (!s) return;
  if (STATE.moduleApps && STATE.moduleApps.length) {
    s.appList = STATE.moduleApps;
    s.appsLoading = false;
    renderModuleScope();
    return;
  }
  s.appsLoading = true;
  renderModuleScope();
  moduleUserPackages().then(function(entries){
    var all = (entries || []).slice();
    (s.packages || []).forEach(function(p){
      if (!validScopePkg(p)) return;
      var exists = false;
      for (var i = 0; i < all.length; i++) if (all[i].pkg === p) { exists = true; break; }
      if (!exists) all.push({ pkg:p, label:"" });
    });
    all.forEach(function(x){
      if (!x || !x.pkg) return;
      if (x.label) STATE.pkgMap[x.pkg] = String(x.label);
      if (x.icon) STATE.iconMap[x.pkg] = iconSrc(x.icon);
    });
    var names = all.map(function(x){ return x.pkg; });
    return loadModuleAppLabels(names).then(function(){
      var list = all.map(function(x){
        var label = appLabelForPkg(x.pkg, [{ pkg:x.pkg, label:x.label }]);
        return { pkg:x.pkg, label:label, uid:String(x.uid || STATE.uidMap[x.pkg] || "") };
      });
      list = moduleAppSorted(list, s.packages);
      STATE.moduleApps = list;
      if (STATE.moduleScope === s) {
        s.appList = list;
        s.appsLoading = false;
        renderModuleScope();
      }
    });
  }).catch(function(){
    if (STATE.moduleScope === s) {
      s.appsLoading = false;
      renderModuleScope();
    }
  });
}

function openModuleScope(id){
  if (!MOD_ID_RE.test(id)) return toast(t("badModuleId"));
  var m = STATE.modules && STATE.modules.mods.filter(function(x){ return x.id === id; })[0];
  var s = { id:id, mode:"global", packages:[], extras:[], system:false, apps:[], appList:(STATE.moduleApps || []), appsLoading:false, query:"", filter:"all", manualOpen:false, origin:(m ? (m.scopeOrigin || "") : "") };
  STATE.moduleScope = s;
  openSheet((m ? m.name : id) + " · " + t("scopePanelTitle"), '<div class="empty">' + esc(t("loading")) + '</div>', true);
  sh(moduleScopeCmd(id)).then(function(r){
    if (STATE.moduleScope !== s) return;
    if (r.errno !== 0) { toast(t("scopeLoadFail") + (r.stderr || "")); return; }
    var parsed = parseModuleScope(r.stdout);
    s.absent = parsed.absent;
    applyScopeEntries(s, parsed.entries);
    renderModuleScope();
    loadModuleScopeApps();
  });
}

function scopeSaveCmd(id, mode, entries){
  if (!MOD_ID_RE.test(id)) return "echo 'BADID'; exit 2";
  if (!/^(global|system|scoped|none)$/.test(mode)) return "echo 'BADMODE'; exit 2";
  var R = VARDIR + "/scopes/" + id + ".list";
  var P = MODDIR + "/config/scopes/" + id + ".list";
  var cmd = "V=" + VARDIR + "; M=" + MODDIR + "; R=\"" + R + "\"; P=\"" + P + "\"; " +
    "mkdir -p \"${R%/*}\" \"${P%/*}\" || exit 6; chmod 0755 \"${R%/*}\" \"${P%/*}\" 2>/dev/null; ";
  if (mode === "global") {
    cmd += "T=\"${R}.tmp\"; printf '%s\\n' '*' > \"$T\" && chmod 0644 \"$T\" && mv -f \"$T\" \"$R\" && cp -f \"$R\" \"$P\" && chmod 0644 \"$P\" || exit 6; ";
  } else {
    var args = entries.map(function(e){ return "'" + e + "'"; }).join(" ");
    cmd += "T=\"${R}.tmp\"; printf '%s\\n' " + args + " > \"$T\" && chmod 0644 \"$T\" && mv -f \"$T\" \"$R\" && cp -f \"$R\" \"$P\" && chmod 0644 \"$P\" || exit 6; ";
  }
  cmd += "B=\"$M/bin/zl_scope_sync\"; if [ -x \"$B\" ]; then \"$B\" >/dev/null 2>&1 || exit 8; fi; " +
    "if [ -x \"$M/bin/reload_zloader.sh\" ]; then sh \"$M/bin/reload_zloader.sh\" --soft >/dev/null 2>&1 || exit 7; fi; echo SCOPE_OK";
  return cmd;
}

function saveModuleScope(){
  var s = STATE.moduleScope;
  if (!s) return;
  var entries = [];
  if (s.mode === "none") entries = ["@none"];
  else if (s.mode === "system") entries = ["system_server"];
  else if (s.mode === "scoped") {
    entries = s.packages.slice();
    if (s.system) entries.push("system_server");
    s.extras.forEach(function(u){ if (entries.indexOf(u) < 0) entries.push(u); });
    if (!entries.length) return toast(t("scopeNoSelection"));
  }
  var bad = entries.filter(function(e){ return !(validScopePkg(e) || validScopeUid(e) || e === "system_server" || e === "@none"); });
  if (bad.length) return toast(t("scopeInvalidPkg"));
  toast(t("syncing"));
  var started = Date.now(), applied = entries.length;
  sh(scopeSaveCmd(s.id, s.mode, entries)).then(function(r){
    if (r.errno === 127) return toast(t("noBridge"));
    if (r.errno !== 0 || (r.stdout || "").indexOf("SCOPE_OK") === -1) {
      return toast(t("scopeSaveFail") + (r.stderr || r.stdout || ""));
    }
    closeSheet();
    toast(t("scopeSaved") + " · " + applied + " · " + (Date.now() - started) + "ms");
    loadScopeInit();
    loadModules();
    loadHome();
  });
}

/* ================= 3. Scope read-only detail ================= */
function scopeCmd(){
  return "V=" + VARDIR + "; " +
    "if [ -f $V/scope_detail.state ]; then while IFS= read -r _l; do [ -n \"$_l\" ] && echo \"SD|$_l\"; done < $V/scope_detail.state; fi";
}

function parseScope(out){
  var rows = [];
  (out || "").split("\n").forEach(function(l){
    if (l.indexOf("SD|") !== 0) return;
    var p = l.slice(3).split("|");
    if (p[0]) rows.push({ pkg:p[0], uid:p[1]||"-", origin:p[2]||"lsposed", modules:p[3]||"-" });
  });
  return { rows: rows };
}

function normalizePkgList(info){
  var obj = info;
  if (typeof obj === "string") {
    try { obj = JSON.parse(obj); } catch(e) { obj = []; }
  }
  if (obj && obj.packages) obj = obj.packages;
  if (obj && obj.data) obj = obj.data;
  if (!Array.isArray(obj) && obj && typeof obj === "object") {
    var arr = [];
    Object.keys(obj).forEach(function(k){
      var v = obj[k];
      if (v && typeof v === "object") {
        if (!v.packageName && !v.pkg) v.packageName = k;
        arr.push(v);
      } else if (typeof v === "string") {
        arr.push({ packageName: k, appLabel: v });
      }
    });
    obj = arr;
  }
  return Array.isArray(obj) ? obj : [];
}

function loadPackages(pkgs){
  return new Promise(function(resolve){
    var request = (pkgs || []).filter(function(p){ return p && p !== "*" && p.indexOf("uid:") !== 0 && !STATE.pkgMap[p]; });
    if (!request.length) return resolve([]);
    var list = [];
    var ksuApi = null;
    try { ksuApi = (typeof ksu !== "undefined" && ksu) ? ksu : (window.ksu || null); } catch(e) {}

    /* 1) Primary: Synchronous 1-arg ksu.getPackagesInfo(JSON.stringify(request)) */
    if (ksuApi && typeof ksuApi.getPackagesInfo === "function") {
      try {
        var syncRes = ksuApi.getPackagesInfo(JSON.stringify(request));
        if (syncRes) list = normalizePkgList(syncRes);
      } catch(e) {}
    }

    /* 2) Fallback: WebUI-X $packageManager bridge */
    if (!list.length && typeof window.$packageManager !== "undefined") {
      request.forEach(function(pkg){
        try {
          var ai = window.$packageManager.getApplicationInfo(pkg, 0, 0);
          var lbl = ai ? window.$packageManager.getApplicationLabel(ai) : "";
          if (lbl) list.push({ packageName: pkg, appLabel: String(lbl) });
        } catch(e) {}
      });
    }

    if (list.length) return resolve(list);

    /* 3) Legacy async 2-arg callback fallback */
    if (ksuApi && typeof ksuApi.getPackagesInfo === "function") {
      var done = false;
      var cbName = "_zl_pkg_" + (++execSeq);
      var tm = setTimeout(function(){ if (!done) { done = true; try { delete window[cbName]; } catch(e){} resolve([]); } }, 2200);
      window[cbName] = function(res){
        if (done) return;
        done = true; clearTimeout(tm);
        try { delete window[cbName]; } catch(e){}
        resolve(normalizePkgList(res));
      };
      try { ksuApi.getPackagesInfo(JSON.stringify(request), cbName); }
      catch(e) { if (!done) { done = true; clearTimeout(tm); resolve([]); } }
      return;
    }
    resolve([]);
  });
}

function appInitial(label, pkg){
  var src = (label || pkg || "?").trim();
  if (src.indexOf("uid:") === 0) return "ID";
  if (/[\u4e00-\u9fa5]/.test(src.charAt(0))) return src.charAt(0);
  var parts = src.split(/[.\s_-]+/).filter(Boolean);
  var w = parts.length > 1 ? parts[parts.length - 1] : src;
  return w.slice(0, 2).toUpperCase();
}

/* v0.5.2：首字徽章默认可见，8 组柔和渐变由包名稳定散列。 */
var ICON_TONES = [
  "linear-gradient(135deg,#6474ff,#8b5cf6)",
  "linear-gradient(135deg,#34d399,#059669)",
  "linear-gradient(135deg,#fbbf24,#f97316)",
  "linear-gradient(135deg,#22d3ee,#3b82f6)",
  "linear-gradient(135deg,#f472b6,#c084fc)",
  "linear-gradient(135deg,#fb7185,#f43f5e)",
  "linear-gradient(135deg,#a78bfa,#6366f1)",
  "linear-gradient(135deg,#94a3b8,#64748b)"
];
function appIconTone(pkg){
  var s = String(pkg || ""), h = 0;
  for (var i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
  return ICON_TONES[h % ICON_TONES.length];
}
function iconSrc(v){
  if (typeof v !== "string") return "";
  v = v.trim();
  if (!v) return "";
  if (v.indexOf("data:image/") === 0) return v;
  if (/^(https?:\/\/|ksu:\/\/|file:\/\/|content:\/\/)/.test(v)) return v;
  if (v.indexOf("base64:") === 0) v = v.slice(7);
  var b64 = v.replace(/^data:.*?base64,/, "").replace(/\s+/g, "");
  if (b64.length > 80 && /^[A-Za-z0-9+/=]+$/.test(b64)) return "data:image/png;base64," + b64;
  return "";
}
function zlKsuApi(){
  try { return (typeof ksu !== "undefined" && ksu) ? ksu : (window.ksu || null); } catch(e) { return null; }
}

function appIconHtml(pkg, label){
  var init = esc(appInitial(label, pkg));
  var tone = appIconTone(pkg);
  if (pkg === "system_server" || pkg === "uid:1000") {
    return '<div class="app-icon-box" title="system_server"><svg class="gear" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg></div>';
  }
  if (!pkg || pkg === "*" || pkg.indexOf("uid:") === 0) {
    return '<div class="app-icon-box"><span class="app-icon-fallback" style="background:' + tone + '">' + init + '</span></div>';
  }
  var native = iconSrc(STATE.iconMap && STATE.iconMap[pkg]);
  var stage = native ? "native" : "pending";
  return '<div class="app-icon-box" data-pkg="' + esc(pkg) + '">' +
    '<img class="app-icon" data-pkg="' + esc(pkg) + '" data-icon-stage="' + stage + '"' +
      (native ? ' src="' + esc(native) + '"' : '') + ' loading="lazy" alt="" onload="zlIconLoaded(this)" onerror="zlIconFallback(this)">' +
    '<span class="app-icon-fallback" style="background:' + tone + '">' + init + '</span>' +
  '</div>';
}

function clearIconTimer(img){
  if (img && img._zlIconTimer) { clearTimeout(img._zlIconTimer); img._zlIconTimer = null; }
}
function setIconSrc(img, src, stage){
  src = iconSrc(src);
  if (!src) return false;
  clearIconTimer(img);
  img.setAttribute("data-icon-stage", stage);
  img.style.display = "";
  img.src = src;
  if (stage === "ksu") {
    img._zlIconTimer = setTimeout(function(){
      if (img.getAttribute("data-icon-stage") === "ksu" && (!img.complete || img.naturalWidth === 0)) zlIconFallback(img);
    }, 1500);
  }
  return true;
}
function finalIconFallback(img){
  clearIconTimer(img);
  img.setAttribute("data-icon-stage", "failed");
  img.style.display = "none";
  var box = img.parentNode;
  if (box) box.classList.remove("icon-loaded");
}
function setKsuIcon(img){
  var pkg = img.getAttribute("data-pkg") || "";
  if (!pkg) { finalIconFallback(img); return; }
  setIconSrc(img, "ksu://icon/" + encodeURIComponent(pkg), "ksu");
}
function tryPackageManagerIcon(img){
  var pkg = img.getAttribute("data-pkg") || "";
  try {
    var api = window.$packageManager;
    if (api && typeof api.getApplicationIcon === "function") {
      var icon = api.getApplicationIcon(pkg);
      if (icon && typeof icon.toDataURL === "function") icon = icon.toDataURL();
      if (setIconSrc(img, iconSrc(icon), "pm")) return;
    }
  } catch(e) {}
  setKsuIcon(img);
}
function zlIconLoaded(img){
  if (!img || !img.complete || img.naturalWidth === 0) { zlIconFallback(img); return; }
  clearIconTimer(img);
  var box = img.parentNode;
  if (box) box.classList.add("icon-loaded");
}
function zlIconFallback(img){
  if (!img) return;
  clearIconTimer(img);
  var stage = img.getAttribute("data-icon-stage") || "";
  if (stage === "native") { tryPackageManagerIcon(img); return; }
  if (stage === "pm") { setKsuIcon(img); return; }
  finalIconFallback(img);
}
/* 内联 onload/onerror 只能访问全局函数，显式导出闭包回调。 */
window.zlIconLoaded = zlIconLoaded;
window.zlIconFallback = zlIconFallback;
function parseIconPayload(res, pkgs){
  var out = {};
  function add(p, v){ var s = iconSrc(v); if (p && s && validScopePkg(p)) out[p] = s; }
  var obj = res;
  if (typeof obj === "string") {
    var direct = iconSrc(obj);
    if (direct && pkgs.length === 1) { out[pkgs[0]] = direct; return out; }
    try { obj = JSON.parse(obj); } catch(e) { return out; }
  }
  if (obj && obj.packages) obj = obj.packages;
  if (Array.isArray(obj)) {
    obj.forEach(function(x){
      if (!x) return;
      if (typeof x === "string") { if (pkgs.length === 1) add(pkgs[0], x); return; }
      add(x.packageName || x.pkg || x.name, x.icon || x.iconBase64 || x.appIcon || x.iconData || x.data);
    });
    return out;
  }
  if (obj && typeof obj === "object") {
    if (pkgs.length === 1 && (obj.icon || obj.iconBase64 || obj.appIcon)) {
      add(pkgs[0], obj.icon || obj.iconBase64 || obj.appIcon);
    }
    Object.keys(obj).forEach(function(k){
      var v = obj[k];
      if (typeof v === "string") {
        if (pkgs.indexOf(k) >= 0 || validScopePkg(k)) add(k, v);
      } else if (v && typeof v === "object") {
        add(v.packageName || v.pkg || k, v.icon || v.iconBase64 || v.appIcon || v.iconData || v.data);
      }
    });
  }
  return out;
}
function requestPackagesIcons(pkgs){
  return new Promise(function(resolve){
    var api = zlKsuApi();
    if (!api || typeof api.getPackagesIcon !== "function") { resolve({}); return; }
    var cbName = "_zl_icon_" + (++execSeq), done = false, tm = null;
    function finish(res){
      if (done) return;
      done = true;
      if (tm) clearTimeout(tm);
      try { delete window[cbName]; } catch(e) {}
      resolve(parseIconPayload(res, pkgs));
    }
    try {
      var sync = api.getPackagesIcon(JSON.stringify(pkgs));
      if (sync && typeof sync.then === "function") { sync.then(finish).catch(function(){ finish({}); }); return; }
      if (sync) { finish(sync); return; }
    } catch(e) {}
    try {
      var arr = api.getPackagesIcon(pkgs);
      if (arr && typeof arr.then === "function") { arr.then(finish).catch(function(){ finish({}); }); return; }
      if (arr) { finish(arr); return; }
    } catch(e) {}
    tm = setTimeout(function(){ finish({}); }, 1800);
    window[cbName] = finish;
    try { api.getPackagesIcon(JSON.stringify(pkgs), cbName); }
    catch(e) { if (tm) clearTimeout(tm); finish({}); }
  });
}
var _iconQueue = {};
var _iconQueueTimer = null;
function flushIconQueue(){
  _iconQueueTimer = null;
  var pkgs = Object.keys(_iconQueue).slice(0, 120);
  if (!pkgs.length) return;
  requestPackagesIcons(pkgs).then(function(map){
    pkgs.forEach(function(pkg){
      var imgs = _iconQueue[pkg] || [];
      delete _iconQueue[pkg];
      imgs.forEach(function(img){
        if (map && map[pkg]) {
          STATE.iconMap[pkg] = map[pkg];
          setIconSrc(img, map[pkg], "native");
        } else {
          tryPackageManagerIcon(img);
        }
      });
    });
    if (Object.keys(_iconQueue).length) _iconQueueTimer = setTimeout(flushIconQueue, 80);
  }).catch(function(){
    pkgs.forEach(function(pkg){
      var imgs = _iconQueue[pkg] || [];
      delete _iconQueue[pkg];
      imgs.forEach(tryPackageManagerIcon);
    });
  });
}
function queueNativeIcon(img){
  var pkg = img.getAttribute("data-pkg") || "";
  if (!pkg) { tryPackageManagerIcon(img); return; }
  var known = iconSrc(STATE.iconMap && STATE.iconMap[pkg]);
  if (known) { setIconSrc(img, known, "native"); return; }
  _iconQueue[pkg] = _iconQueue[pkg] || [];
  if (_iconQueue[pkg].indexOf(img) < 0) _iconQueue[pkg].push(img);
  if (!_iconQueueTimer) _iconQueueTimer = setTimeout(flushIconQueue, 80);
}
function loadIconForImage(img){
  if (!img || img.getAttribute("data-icon-begun")) return;
  img.setAttribute("data-icon-begun", "1");
  var pkg = img.getAttribute("data-pkg") || "";
  if (!pkg) { finalIconFallback(img); return; }
  var known = iconSrc(STATE.iconMap && STATE.iconMap[pkg]);
  if (known) { setIconSrc(img, known, "native"); return; }
  queueNativeIcon(img);
}
var _iconObserver = null;
function observeIcons(){
  if (!window.IntersectionObserver) {
    var all = document.querySelectorAll(".app-icon[data-pkg]");
    for (var j = 0; j < all.length; j++) loadIconForImage(all[j]);
    return;
  }
  if (!_iconObserver) {
    _iconObserver = new IntersectionObserver(function(entries){
      entries.forEach(function(entry){
        if (!entry.isIntersecting) return;
        loadIconForImage(entry.target);
        _iconObserver.unobserve(entry.target);
      });
    }, { rootMargin: "120px" });
  }
  var imgs = document.querySelectorAll(".app-icon[data-pkg]");
  for (var i = 0; i < imgs.length; i++) {
    if (!imgs[i].getAttribute("data-observed")) {
      imgs[i].setAttribute("data-observed", "1");
      _iconObserver.observe(imgs[i]);
    }
  }
}

function scopeRowLabel(r){
  if (STATE.pkgMap[r.pkg]) return STATE.pkgMap[r.pkg];
  if (r.pkg === "*") return "ALL";
  if (r.pkg.indexOf("uid:") === 0) return "System " + r.pkg;
  return r.pkg;
}

function renderScopeSheet(){
  var list = document.getElementById("scope-sheet-list");
  if (!list) return;
  var d = STATE.scope || { rows: [] };
  var q = (STATE.scopeQuery || "").trim().toLowerCase();
  var rows = d.rows.filter(function(r){
    if (!q) return true;
    return scopeRowLabel(r).toLowerCase().indexOf(q) !== -1
      || r.pkg.toLowerCase().indexOf(q) !== -1
      || (r.uid || "").toLowerCase().indexOf(q) !== -1
      || (r.origin || "").toLowerCase().indexOf(q) !== -1
      || (r.modules || "").toLowerCase().indexOf(q) !== -1;
  });
  var count = document.getElementById("scope-sheet-count");
  if (count) count.textContent = rows.length + " " + t("scopeActiveUnit");
  if (!rows.length) {
    list.innerHTML = '<div class="empty">' + esc(q ? t("noMatch") : t("emptyList")) + '</div>';
    return;
  }
  list.innerHTML = rows.map(function(r){
    var label = scopeRowLabel(r);
    var modChips = (r.modules || "-").split(",").filter(Boolean).map(function(m){
      return '<span class="tag accent">' + esc(m.trim()) + '</span>';
    }).join("");
    return '<div class="scope-item">' +
      appIconHtml(r.pkg, label) +
      '<div class="scope-body">' +
        '<div class="scope-name">' + esc(label) + '</div>' +
        '<div class="scope-pkg">' + esc(r.pkg) + (r.uid && r.uid !== "-" ? (" · " + t("scopeUid") + " " + esc(r.uid)) : "") + '</div>' +
        '<div class="scope-chips"><span class="tag">' + esc(r.origin) + '</span>' + modChips + '</div>' +
      '</div>' +
    '</div>';
  }).join("");
  observeIcons();
}

function openScopeDetail(){
  openSheet(t("scopeTitle"),
    '<div class="scope-readonly-hint">' + esc(t("scopeReadonlyHint")) + '</div>' +
    '<div class="search-wrap"><svg class="search-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>' +
      '<input class="search-input" id="scope-sheet-search" type="search" autocomplete="off" placeholder="' + esc(t("searchPlaceholder")) + '" value="' + esc(STATE.scopeQuery || "") + '">' +
    '</div>' +
    '<div class="scope-sheet-head"><span class="tag">' + esc(t("scopeReadonly")) + '</span><span id="scope-sheet-count">0</span></div>' +
    '<div class="card" id="scope-sheet-list"><div class="empty">' + esc(t("loading")) + '</div></div>', true);
  var body = document.getElementById("sheet-body");
  body.oninput = function(ev){
    if (!ev.target || ev.target.id !== "scope-sheet-search") return;
    STATE.scopeQuery = ev.target.value;
    renderScopeSheet();
  };
  sh(scopeCmd()).then(function(r){
    if (!document.getElementById("scope-sheet-list")) return;
    if (r.errno === 127) {
      STATE.scope = { rows: [
        { pkg:"uid:1000", uid:"1000", origin:"system", modules:"vector_zd,oh_my_keymint,hma_oss_zygisk" },
        { pkg:"com.ss.android.ugc.aweme", uid:"10312", origin:"lsposed", modules:"vector_zd" }
      ] };
      STATE.pkgMap["com.ss.android.ugc.aweme"] = "抖音";
      renderScopeSheet();
      return;
    }
    STATE.scope = parseScope(r.stdout);
    renderScopeSheet();
    loadPackages(STATE.scope.rows.map(function(x){ return x.pkg; })).then(function(infos){
      (infos || []).forEach(function(p){
        if (!p) return;
        var name = p.packageName || p.pkg || p.name || "";
        var label = p.appLabel || p.label || p.appName || "";
        if (name && label) STATE.pkgMap[name] = String(label);
      });
      renderScopeSheet();
    });
  });
}

function syncAndReload(){
  if (typeof ksu === "undefined" || !ksu.exec) return toast(t("noBridge"));
  toast(t("syncing"));
  var cmd = "V=" + VARDIR + "; M=" + MODDIR + "; B=$M/bin/zl_scope_sync; " +
    "if [ ! -x \"$B\" ]; then echo NO_SYNC; exit 3; fi; " +
    "OUT=$($B 2>&1); RC=$?; if [ $RC -ne 0 ]; then echo \"$OUT\"; exit $RC; fi; " +
    "sh $M/bin/reload_zloader.sh --soft >/dev/null 2>&1 || exit 4; echo \"$OUT\"; echo SYNC_OK";
  sh(cmd).then(function(r){
    if (r.errno !== 0 || (r.stdout || "").indexOf("SYNC_OK") === -1) {
      toast(t("syncFail") + (r.stderr || r.stdout || ""));
      return;
    }
    toast(t("syncDone"));
    loadHome();
    if (document.getElementById("scope-sheet-list")) openScopeDetail();
  });
}

function setExpandExternal(wantOn){
  if (typeof ksu === "undefined" || !ksu.exec) return toast(t("noBridge"));
  var cmd = "V=" + VARDIR + "; M=" + MODDIR + "; F=$V/expand_external_scope.flag; mkdir -p \"$V\"; " +
    (wantOn ? ": > \"$F\"" : "rm -f \"$F\"") + " || exit 5; " +
    "DB=0; [ -f /data/adb/lspd/config/modules_config.db ] && DB=1; [ -f /data/adb/lspd/config/modules_config_lsposed.db ] && DB=1; " +
    "if [ \"$DB\" = 1 ] && [ -x \"$M/bin/zl_scope_sync\" ]; then \"$M/bin/zl_scope_sync\" >/dev/null 2>&1 || true; fi; " +
    "if [ -x \"$M/bin/reload_zloader.sh\" ]; then sh \"$M/bin/reload_zloader.sh\" --soft >/dev/null 2>&1 || true; fi; echo EXPAND_OK";
  sh(cmd).then(function(r){
    if (r.errno !== 0 || (r.stdout || "").indexOf("EXPAND_OK") === -1) {
      toast(t("expandExternalFail") + (r.stderr || ""));
      return;
    }
    if (STATE.settings) STATE.settings.expandExternal = !!wantOn;
    renderSettings(STATE.settings || { bootGuard:0, bootTrip:false, disabled:false, logs:[], policy:{ maxKb:256, cleanBoot:false }, expandExternal:!!wantOn });
    toast(t("expandExternalSaved"));
    loadHome();
  });
}

function applyPolicyPreset(name){
  if (typeof ksu === "undefined" || !ksu.exec) { toast(t("noBridge")); return; }
  // 工单写 auto_expand_external.flag；当前后端真实开关是 expand_external_scope.flag。
  var presets = {
    stealth:  { sys:false, expand:false, umount:"global" },
    balanced: { sys:false, expand:true,  umount:"custom" },
    compat:   { sys:true,  expand:true,  umount:"off" }
  };
  var p = presets[name];
  if (!p) return;
  var cmd = "V=" + VARDIR + "; M=" + MODDIR + "; F=\"$V/use_system_linker.flag\"; A=\"$V/expand_external_scope.flag\"; U=\"$V/umount.mode\"; T=\"${U}.tmp.$$\"; " +
    "mkdir -p \"$V\" || exit 5; " +
    (p.sys ? ': > "$F"' : '[ -e "$F" ] && unlink "$F"') + "; " +
    (p.expand ? ': > "$A"' : '[ -e "$A" ] && unlink "$A"') + "; " +
    "printf '%s\\n' '" + p.umount + "' > \"$T\" || { echo POLICY_FAIL; exit 6; }; " +
    "chmod 0644 \"$T\" 2>/dev/null; mv -f \"$T\" \"$U\" || { echo POLICY_FAIL; exit 6; }; " +
    "DB=0; [ -f /data/adb/lspd/config/modules_config.db ] && DB=1; [ -f /data/adb/lspd/config/modules_config_lsposed.db ] && DB=1; " +
    "if [ \"$DB\" = 1 ] && [ -x \"$M/bin/zl_scope_sync\" ]; then \"$M/bin/zl_scope_sync\" >/dev/null 2>&1 || true; fi; " +
    "P=$(cat \"$V/zloader.pid\" 2>/dev/null); if [ -z \"$P\" ] || ! kill -0 \"$P\" 2>/dev/null; then set -- $(pidof zloader 2>/dev/null); P=$1; fi; [ -n \"$P\" ] && kill -USR1 \"$P\" 2>/dev/null; " +
    "echo POLICY_OK";
  sh(cmd).then(function(r){
    var line = (r.stdout || "").trim().split("\n").pop();
    if (r.errno === 127) return toast(t("noBridge"));
    if (r.errno !== 0 || line.indexOf("POLICY_OK") !== 0) {
      return toast(t("expandExternalFail") + (r.stderr || r.stdout || ""));
    }
    if (STATE.settings) STATE.settings.expandExternal = !!p.expand;
    if (STATE.home) {
      STATE.home.useSysFlag = !!p.sys;
      STATE.home.umountMode = p.umount;
      renderHome(STATE.home);
    }
    toast(t("policyAppliedHint"));
    loadHome();
  });
}

var DIAG_QQ_GROUP = "1136233660";
var DIAG_ISSUES_URL = "https://github.com/wangxin3531/ZLoader-Vega/issues";

/* 剪贴板：Clipboard API 优先，textarea + execCommand 兜底，保证 Android WebView 可用 */
function copyText(text, done){
  var finish = function(ok){ if (done) done(!!ok); };
  var fallback = function(){
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-1000px";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    var ok = false;
    try {
      ta.select();
      ta.setSelectionRange(0, text.length);
      ok = document.execCommand("copy");
    } catch(e) { ok = false; }
    document.body.removeChild(ta);
    finish(ok);
  };
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function(){ finish(true); }).catch(fallback);
      return;
    }
  } catch(e) {}
  fallback();
}

function exportDiag(opts){
  var auto = !!(opts && opts.autoFault);
  if (typeof ksu === "undefined" || !ksu.exec) {
    if (!auto) toast(t("noBridge"));
    return;
  }
  if (!auto) toast(t("diagExporting"));
  sh("sh " + MODDIR + "/bin/export_diag.sh", 30000).then(function(r){
    var sums = [], okLine = "";
    (r.stdout || "").split("\n").forEach(function(l){
      l = String(l).replace(/\r$/, "");
      if (l.indexOf("DIAG_SUM|") === 0) sums.push(l.slice(9));
      if (l.indexOf("DIAG_OK|") === 0) okLine = l;
    });
    var f = okLine.split("|");
    var code = (r && typeof r.errno === "number") ? r.errno : 0;
    if (code !== 0 || !okLine || f.length < 3) {
      toast(t("diagExportFail") + (r.stderr || ""));
      return;
    }
    var path = f[1] || "";
    var size = parseInt(f[2], 10) || 0;
    var model = f[3] || "";
    var fileName = path.split("/").pop() || path;
    var summary = sums.join("\n");
    var feedback = t("diagFeedbackQQ")
      .split("{qq}").join("<b>" + DIAG_QQ_GROUP + "</b>")
      .split("{file}").join("<b>" + esc(fileName) + "</b>");
    var statusHtml =
      '<div style="font-size:13.5px;font-weight:650;margin-bottom:4px;color:var(--text)">' + esc(t("diagExportedDir")) + '</div>' +
      '<div style="font-family:var(--mono);font-size:11.5px;word-break:break-all;color:var(--text-2);margin-bottom:6px">' + esc(path) + '</div>' +
      '<div style="font-size:12.5px;color:var(--text-2);margin-bottom:14px">' + esc(fmtSize(size)) + " · " + esc(t("diagPrivacy")) + '</div>';
    var summaryHtml =
      '<div class="diag-block-title">' + esc(t("diagSummaryTitle")) + '</div>' +
      '<pre class="diag-sum-pre" id="diag-sum-pre">' + esc(summary || okLine) + "</pre>";
    var html;
    if (auto) {
      // 异常自动触发：故障横幅 + 群反馈指引 + 群号优先
      html = '<div class="diag-wrap">' +
        '<div class="diag-fault"><div class="diag-fault-title">' + esc(t("diagAutoFaultTitle")) + '</div>' +
        esc(t("diagAutoFaultLead")) + " " + feedback + '</div>' +
        statusHtml + summaryHtml +
        '<div class="btn-row" style="margin-top:14px">' +
          '<button class="btn primary" id="diag-copy-qq">' + esc(t("diagCopyQQ")) + '</button>' +
          '<button class="btn soft" id="diag-copy-sum">' + esc(t("diagCopySummary")) + '</button>' +
          '<button class="btn" id="diag-github">' + esc(t("diagGithub")) + '</button>' +
        '</div>' +
      '</div>';
    } else {
      // 手动导出：清爽形态，不重复群横幅
      html = '<div class="diag-wrap">' + statusHtml + summaryHtml +
        '<div class="btn-row" style="margin-top:14px">' +
          '<button class="btn primary" id="diag-copy-sum">' + esc(t("diagCopySummary")) + '</button>' +
          '<button class="btn" id="diag-github">' + esc(t("diagGithub")) + '</button>' +
        '</div>' +
      '</div>';
    }
    openSheet((model || t("diagExport")) + t("diagSheetSuffix"), html, true);

    var bs = document.getElementById("diag-copy-sum");
    if (bs) bs.onclick = function(){
      copyText(summary || okLine, function(ok){ toast(ok ? t("diagCopied") : t("diagCopyFail")); });
    };
    var bq = document.getElementById("diag-copy-qq");
    if (bq) bq.onclick = function(){
      copyText(DIAG_QQ_GROUP, function(ok){ toast(ok ? t("diagQQCopied") : t("diagCopyFail")); });
    };
    var bg = document.getElementById("diag-github");
    if (bg) bg.onclick = function(){
      var opened = false;
      try {
        var a = document.createElement("a");
        a.href = DIAG_ISSUES_URL;
        a.target = "_blank";
        a.rel = "noopener";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        opened = true;
      } catch(e) {}
      if (!opened) copyText(DIAG_ISSUES_URL, function(ok){ if (ok) toast(t("diagGithubCopied")); });
    };
    toast(t("diagExported"));
  }).catch(function(e){
    toast(t("diagExportFail") + String(e));
  });
}

/* ================= 4. Settings ================= */
function settingsCmd(){
  return "V=" + VARDIR + "; M=" + MODDIR + "; " +
    "BG=0; [ -f $V/boot_guard.cnt ] && BG=$(cat $V/boot_guard.cnt 2>/dev/null); case \"$BG\" in ''|*[!0-9]*) BG=0 ;; esac; " +
    "BGT=0; [ -e $V/boot_guard.tripped ] && BGT=1; " +
    "D=0; [ -e $M/disable ] && D=1; " +
    "MK=256; CB=0; if [ -f $V/log_policy.conf ]; then " +
      "MK=$(grep -m1 '^max_kb=' $V/log_policy.conf 2>/dev/null | cut -d= -f2- | tr -d ' \\r'); case \"$MK\" in 0|128|256|512) ;; *) MK=256 ;; esac; " +
      "CB=$(grep -m1 '^clean_on_boot=' $V/log_policy.conf 2>/dev/null | cut -d= -f2- | tr -d ' \\r'); case \"$CB\" in 1) ;; *) CB=0 ;; esac; " +
    "fi; " +
    "ES=0; [ -e $V/expand_external_scope.flag ] && ES=1; " +
    "echo \"BG|$BG|$BGT|$D\"; " +
    "echo \"PL|$MK|$CB\"; " +
    "echo \"ES|$ES\"; " +
    "for n in inject.log seed.log zloader-vector.log; do " +
      "if [ \"$n\" = zloader-vector.log ]; then f=/data/adb/zloader-vector.log; else f=$V/$n; fi; " +
      "sz=$(stat -c %s \"$f\" 2>/dev/null || echo 0); echo \"LG|$n|$sz\"; " +
    "done";
}

function parseSettings(out){
  var d = { bootGuard:0, bootTrip:false, disabled:false, logs:[], policy:{ maxKb:256, cleanBoot:false }, expandExternal:false };
  (out || "").split("\n").forEach(function(l){
    if (l.indexOf("BG|") === 0) {
      var p = l.slice(3).split("|");
      d.bootGuard = parseInt(p[0], 10) || 0;
      d.bootTrip = p[1] === "1";
      d.disabled = p[2] === "1";
    } else if (l.indexOf("PL|") === 0) {
      var q = l.slice(3).split("|");
      var mk = parseInt(q[0], 10);
      d.policy.maxKb = (q[0] === "0" || mk === 128 || mk === 256 || mk === 512) ? mk : 256;
      d.policy.cleanBoot = q[1] === "1";
    } else if (l.indexOf("ES|") === 0) {
      d.expandExternal = l.slice(3).trim() === "1";
    } else if (l.indexOf("LG|") === 0) {
      var q = l.slice(3).split("|");
      if (q[0]) d.logs.push({ name:q[0], size:parseInt(q[1], 10) || 0 });
    }
  });
  return d;
}

function logPath(name){
  return name === "zloader-vector.log" ? "/data/adb/zloader-vector.log" : (VARDIR + "/" + name);
}

function logMaxLabel(mk){
  if (mk === 0) return t("logMaxOff");
  if (mk === 128) return t("logMax128");
  if (mk === 512) return t("logMax512");
  return t("logMax256");
}

function renderSettings(d){
  var bEl = document.getElementById("set-boot-status");
  bEl.textContent = d.bootTrip ? t("bootTripped") : (t("bootOk") + " (cnt=" + d.bootGuard + ")");
  bEl.className = "row-val " + (d.bootTrip ? "err" : "ok");

  var pol = d.policy || { maxKb:256, cleanBoot:false };
  var maxEl = document.getElementById("val-log-max");
  if (maxEl) maxEl.textContent = logMaxLabel(pol.maxKb);
  var sw = document.getElementById("sw-clean-boot");
  if (sw) {
    sw.classList.toggle("on", !!pol.cleanBoot);
    sw.setAttribute("aria-checked", pol.cleanBoot ? "true" : "false");
  }
  var expandSw = document.getElementById("sw-expand-external");
  if (expandSw) {
    expandSw.classList.toggle("on", !!d.expandExternal);
    expandSw.setAttribute("aria-checked", d.expandExternal ? "true" : "false");
  }
  renderPolicyPreset(STATE.home || null);

  var card = document.getElementById("logs-card");
  if (!d.logs.length) {
    card.innerHTML = '<div class="empty">' + esc(t("emptyList")) + '</div>';
    return;
  }
  card.innerHTML = d.logs.map(function(lg){
    return '<div class="row">' +
      '<div class="row-left">' +
        '<div class="row-label" style="font-family:var(--mono);font-size:13px">' + esc(lg.name) + '</div>' +
        '<div class="row-sub">' + esc(fmtSize(lg.size)) + '</div>' +
      '</div>' +
      '<div style="display:flex;gap:6px">' +
        '<button class="btn sm" data-log-tail="' + esc(lg.name) + '">' + esc(t("tail")) + '</button>' +
        '<button class="btn sm danger" data-log-clear="' + esc(lg.name) + '">' + esc(t("clear")) + '</button>' +
      '</div>' +
    '</div>';
  }).join("");
}

function loadSettings(){
  return sh(settingsCmd()).then(function(r){
    if (r.errno === 127) {
      STATE.settings = {
        bootGuard:0, bootTrip:false, disabled:false, expandExternal:false,
        logs: [
          { name:"inject.log", size:18420 },
          { name:"seed.log", size:2140 },
          
          { name:"zloader-vector.log", size:6412 }
        ]
      };
      renderSettings(STATE.settings);
      return;
    }
    STATE.settings = parseSettings(r.stdout);
    renderSettings(STATE.settings);
  });
}

function tailLog(name){
  var p = logPath(name);
  sh("if [ -f '" + p + "' ]; then tail -n 120 '" + p + "'; else echo ''; fi").then(function(r){
    openSheet(name, (r.stdout && r.stdout.trim()) ? r.stdout : t("emptyLog"), false);
  });
}

function clearLog(name){
  var p = logPath(name);
  sh("if [ -f '" + p + "' ]; then : > '" + p + "'; fi; echo ok").then(function(r){
    if (r.errno === 0) { toast(t("cleared")); loadSettings(); }
    else toast(t("clearFail") + (r.stderr || ""));
  });
}

function writeLogPolicy(patch){
  if (typeof ksu === "undefined" || !ksu.exec) { toast(t("noBridge")); return Promise.resolve(false); }
  var cur = (STATE.settings && STATE.settings.policy) || { maxKb:256, cleanBoot:false };
  var mk = patch.maxKb !== undefined ? patch.maxKb : cur.maxKb;
  var cb = patch.cleanBoot !== undefined ? (patch.cleanBoot ? 1 : 0) : (cur.cleanBoot ? 1 : 0);
  var tmp = POLICY_CONF + ".tmp";
  var cmd = "F=" + POLICY_CONF + "; T=" + tmp + "; mkdir -p \"$(dirname \"$F\")\"; " +
    "if [ -f \"$F\" ]; then grep -v '^max_kb=' \"$F\" | grep -v '^clean_on_boot=' > \"$T\"; else : > \"$T\"; fi; " +
    "printf 'max_kb=%s\\n' '" + mk + "' >> \"$T\"; " +
    "printf 'clean_on_boot=%s\\n' '" + cb + "' >> \"$T\"; " +
    "mv -f \"$T\" \"$F\" && chmod 0644 \"$F\" 2>/dev/null && echo POLICY_OK";
  return sh(cmd).then(function(r){
    if (r.errno === 127) { toast(t("noBridge")); return false; }
    if (r.errno !== 0 || (r.stdout || "").indexOf("POLICY_OK") === -1) {
      toast(t("policySaveFail") + (r.stderr || ""));
      return false;
    }
    if (STATE.settings) STATE.settings.policy = { maxKb:mk, cleanBoot:cb === 1 };
    renderSettings(STATE.settings);
    toast(t("policySaved"));
    return true;
  });
}

function openUrl(url){
  sh("am start -a android.intent.action.VIEW -d '" + url + "' >/dev/null 2>&1; echo ok").then(function(r){
    if (r.errno !== 0) {
      try { window.open(url, "_blank"); } catch(e) {}
    }
  });
}

/* ================= Navigation & Pickers ================= */
function switchTab(name){
  STATE.tab = name;
  var tabs = document.querySelectorAll(".tab-btn");
  for (var i = 0; i < tabs.length; i++) {
    var active = tabs[i].getAttribute("data-tab") === name;
    tabs[i].classList.toggle("active", active);
    tabs[i].setAttribute("aria-selected", active ? "true" : "false");
  }
  var views = document.querySelectorAll(".view");
  for (var j = 0; j < views.length; j++) {
    views[j].classList.toggle("active", views[j].id === "view-" + name);
  }
  if (name === "home") loadHome();
  else if (name === "modules") loadModules();
  else if (name === "settings") loadSettings();
}

/* ================= 3b. Umount whitelist ================= */
function umountReadCmd(){
  return "V=" + VARDIR + "; US=0; UO=0; UC=0; UW=idle; UA=0; UE=0; IA=0; M=off; if [ -f \"$V/runtime_state\" ]; then US=$(grep -m1 \"^umount_scope=\" \"$V/runtime_state\" 2>/dev/null | cut -d= -f2-); UO=$(grep -m1 \"^umount_ok=\" \"$V/runtime_state\" 2>/dev/null | cut -d= -f2-); UC=$(grep -m1 \"^umount_checked=\" \"$V/runtime_state\" 2>/dev/null | cut -d= -f2-); UW=$(grep -m1 \"^umount_worker=\" \"$V/runtime_state\" 2>/dev/null | cut -d= -f2-); UA=$(grep -m1 \"^umount_avg_us=\" \"$V/runtime_state\" 2>/dev/null | cut -d= -f2-); IA=$(grep -m1 \"^inject_avg_us=\" \"$V/runtime_state\" 2>/dev/null | cut -d= -f2-); UE=$(grep -m1 \"^umount_exclude_scope=\" \"$V/runtime_state\" 2>/dev/null | cut -d= -f2-); M=$(grep -m1 \"^umount_mode=\" \"$V/runtime_state\" 2>/dev/null | cut -d= -f2-); fi; if [ -f \"$V/umount.mode\" ]; then M=$(head -n 1 \"$V/umount.mode\" 2>/dev/null | tr -d '\r\n' | tr 'A-Z' 'a-z'); fi; case \"$M\" in custom|global) ;; *) M=off ;; esac; echo \"UMSTAT|$M|$US|$UO|$UC|$UW|$UA|$UE|$IA\"; if [ -r \"$V/umount.list\" ]; then while IFS= read -r _l; do [ -n \"$_l\" ] && echo \"UM|$_l\"; done < \"$V/umount.list\"; fi; if [ -r \"$V/umount_exclude.list\" ]; then while IFS= read -r _l; do [ -n \"$_l\" ] && echo \"UMX|$_l\"; done < \"$V/umount_exclude.list\"; fi";
}
function parseUmount(out){
  var pkgs = {}, uids = {}, excludePkgs = {}, excludeUids = {}, stats = {mode:"off", scope:0, ok:0, checked:0, exclude:0};
  function put(prefix, line, pset, uset){
    var v = line.slice(prefix.length).trim();
    if (/^uid:[0-9]+$/.test(v)) {
      var n = v.slice(4);
      if (validAppUid(n)) uset[n] = true;
    } else if (validScopePkg(v)) pset[v] = true;
  }
  (out || "").split("\n").forEach(function(line){
    if (line.indexOf("UMSTAT|") === 0) {
      var sf = line.slice(7).split("|");
      stats.mode = sf[0] || "off";
      stats.scope = parseInt(sf[1], 10) || 0;
      stats.ok = parseInt(sf[2], 10) || 0;
      stats.checked = parseInt(sf[3], 10) || 0;
      stats.worker = sf[4] || "idle";
      stats.avg_us = parseInt(sf[5], 10) || 0;
      stats.exclude = parseInt(sf[6], 10) || 0;
      stats.inject_avg_us = parseInt(sf[7], 10) || 0;
      return;
    }
    if (line.indexOf("UM|") === 0) return put("UM|", line, pkgs, uids);
    if (line.indexOf("UMX|") === 0) return put("UMX|", line, excludePkgs, excludeUids);
  });
  return { pkgs:pkgs, uids:uids, excludePkgs:excludePkgs, excludeUids:excludeUids, stats:stats };
}
function umountRowHtml(a, selected, s, disabled){
  var uid = String(a.uid || "");
  var shared = uid && s._uids[uid] > 1;
  var icon = appIconHtml(a.pkg, a.label || a.pkg);
  return '<label class="app-row" data-pkg="' + esc(a.pkg) + '">' + icon +
    '<div class="app-main"><div class="app-name-row"><span class="app-name">' + esc(a.label || a.pkg) + '</span>' +
      (uid ? '<span class="uid-pill">' + esc(t("uidShort")) + ' ' + esc(uid) + '</span>' : '') +
      (shared ? '<span class="same-uid">' + esc(t("sameUid")) + '</span>' : '') +
    '</div><div class="app-pkg">' + esc(a.pkg) + '</div></div>' +
    '<input class="app-check" type="checkbox" data-umount-pkg="' + esc(a.pkg) + '" data-umount-uid="' + esc(uid) + '"' + (selected ? ' checked' : '') + (disabled ? ' disabled' : '') + '></label>';
}
function umountVisible(s){
  var q = (s.query || "").trim().toLowerCase(), filter = s.filter || "all";
  var rows = [];
  var head = {};
  (s.apps || []).forEach(function(a){
    var uid = String(a.uid || STATE.uidMap[a.pkg] || "");
    if (!validAppUid(uid)) return;
    if (!q || String(a.label || "").toLowerCase().indexOf(q) >= 0 || String(a.pkg).toLowerCase().indexOf(q) >= 0 || uid.indexOf(q.replace(/^uid:/, "")) >= 0) {
      if (filter === "selected" && !s.selectedPkgs[a.pkg] && !s.selectedUids[uid]) return;
      head[uid] = (head[uid] || 0) + 1;
      rows.push(a);
    }
  });
  s._uids = head;
  return rows;
}
function umountStatsHtml(s, selectedCount){
  var mode = umountModeOf(s.stats);
  return '<div class="umount-stat"><span>' + esc(umountPageStats(mode, selectedCount, s.stats || {})) + '</span></div>';
}
function umountModeSwitchHtml(mode){
  var opts = [["off", t("umountModeOff")], ["custom", t("umountModeCustom")], ["global", t("umountModeGlobal")]];
  return '<div class="mode-seg" role="group" aria-label="' + esc(t("umountTitle")) + '">' +
    opts.map(function(o){
      var active = mode === o[0];
      return '<button type="button" class="mode-btn' + (active ? ' active' : '') + '" role="button" aria-pressed="' + active + '" data-umount-mode="' + o[0] + '">' + esc(o[1]) + '</button>';
    }).join("") + '</div>';
}
function renderUmountPage(){
  var s = STATE.umount;
  if (!s) return;
  var mode = umountModeOf(s.stats);
  var selectedCount = Object.keys(s.selectedPkgs).length + Object.keys(s.selectedUids).length;
  var editable = mode === "custom" || mode === "global";
  var canSave = editable && (mode === "global" || selectedCount > 0);
  var saveLabel = mode === "global" ? t("umountSaveExclude") : t("scopeSave");
  setPageAction(saveLabel + (editable && selectedCount ? " · " + selectedCount : ""),
    editable ? saveUmount : null, canSave);
  var rows = umountVisible(s);
  var body = document.getElementById("sheet-body");
  var listHtml = '';
  if (s.appsLoading) {
    listHtml = '<div class="shimmer"></div><div class="shimmer"></div><div class="shimmer"></div>';
  } else if (mode === "off") {
    listHtml = '<div class="umount-mode-hint">' + esc(t("umountModeHintOff")) + '</div>';
  } else {
    var headTitle = mode === "global"
      ? t("umountGlobalListTitle")
      : (selectedCount + ' ' + t("umountSelected") + ' · ' + rows.length);
    var countText = mode === "global"
      ? (selectedCount + ' ' + t("umountGlobalExceptUnit"))
      : (selectedCount + ' ' + t("umountSelected") + ' · ' + rows.length);
    listHtml = '<div class="umount-mode-hint' + (mode === "global" ? ' global' : '') + '">' + esc(mode === "global" ? t("umountModeHintGlobal") : t("umountPageHint")) + '</div>' +
      '<div class="search-tools"><div class="search-wrap">' +
      '<svg class="search-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>' +
      '<input class="search-input" id="umount-search" type="search" autocomplete="off" placeholder="' + esc(t("uidSearchHint")) + '" value="' + esc(s.query || "") + '"></div></div>' +
      '<div class="filter-row"><button class="filter-pill' + (s.filter === "all" ? ' active' : '') + '" data-umount-filter="all">' + esc(t("filterAll")) + '</button>' +
      '<button class="filter-pill' + (s.filter === "selected" ? ' active' : '') + '" data-umount-filter="selected">' + esc(t("filterSelected")) + '</button></div>' +
      '<div class="app-list-head"><span id="umount-count">' + esc(headTitle) + '</span><span>UID 10000–89999</span></div>' +
      '<div class="app-list" id="umount-list">' + (rows.length ? rows.map(function(a){ return umountRowHtml(a, s.selectedPkgs[a.pkg] || s.selectedUids[String(a.uid)], s, false); }).join("") : '<div class="app-list-empty">' + esc(t("umountNoApps")) + '</div>') + '</div>';
  }
  body.innerHTML = '<div class="page-kicker">ZLoader-Vega · UMOUNT</div><div class="page-title">' + esc(t("umountPageTitle")) + '</div>' +
    '<div class="page-sub">' + esc(t("umountPageHint")) + '</div>' +
    umountModeSwitchHtml(mode) + umountStatsHtml(s, selectedCount) + listHtml +
    '<div class="umount-foot">' + esc(t("umountHotDone")) + ' · LF · 0644</div>';
  body.oninput = function(ev){
    if (mode === "off" || !ev.target || ev.target.id !== "umount-search") return;
    s.query = ev.target.value;
    var list = document.getElementById("umount-list");
    if (list) {
      var next = umountVisible(s);
      list.innerHTML = next.length ? next.map(function(a){ return umountRowHtml(a, s.selectedPkgs[a.pkg] || s.selectedUids[String(a.uid)], s, false); }).join("") : '<div class="app-list-empty">' + esc(t("umountNoApps")) + '</div>';
    }
    observeIcons();
  };
  body.onclick = function(ev){
    var mb = ev.target.closest("[data-umount-mode]");
    if (mb) { setUmountMode(mb.getAttribute("data-umount-mode")); return; }
    if (mode === "off") return;
    var fb = ev.target.closest("[data-umount-filter]");
    if (fb) { s.filter = fb.getAttribute("data-umount-filter"); renderUmountPage(); }
  };
  body.onchange = function(ev){
    if (mode === "off") return;
    var pkg = ev.target.getAttribute && ev.target.getAttribute("data-umount-pkg");
    if (!pkg) return;
    var uid = ev.target.getAttribute("data-umount-uid") || "";
    if (ev.target.checked) s.selectedPkgs[pkg] = true; else delete s.selectedPkgs[pkg];
    if (uid && validAppUid(uid)) { if (ev.target.checked) s.selectedUids[uid] = true; else delete s.selectedUids[uid]; }
    renderUmountPage();
  };
  observeIcons();
}
function openUmountPage(){
  var s = { query:"", filter:"all", apps:[], appList:[], appsLoading:true, selectedPkgs:{}, selectedUids:{}, stats:{mode:"off", scope:0, ok:0, checked:0, exclude:0} };
  STATE.umount = s;
  openSheet(t("umountPageTitle"), '<div class="empty">' + esc(t("loading")) + '</div>', true);
  setPageAction(null, null, false);
  Promise.all([sh(umountReadCmd()), moduleUserPackages()]).then(function(res){
    if (STATE.umount !== s) return;
    var parsed = parseUmount(res[0] && res[0].stdout);
    s.stats = parsed.stats;
    var mode = umountModeOf(parsed.stats);
    s.selectedPkgs = mode === "global" ? parsed.excludePkgs : parsed.pkgs;
    s.selectedUids = mode === "global" ? parsed.excludeUids : parsed.uids;
    s.apps = (res[1] || []).filter(function(a){ return a && validScopePkg(a.pkg) && validAppUid(a.uid || STATE.uidMap[a.pkg]); });
    var allowed = {};
    s.apps.forEach(function(a){ allowed[a.pkg] = true; });
    [s.selectedPkgs, parsed.excludePkgs].forEach(function(set){ Object.keys(set).forEach(function(p){ if (!allowed[p]) delete set[p]; }); });
    var names = s.apps.map(function(a){ return a.pkg; });
    return loadModuleAppLabels(names).then(function(){
      s.apps.forEach(function(a){ a.label = appLabelForPkg(a.pkg, [{ pkg:a.pkg, label:a.label }]); });
      s.appsLoading = false;
      if (STATE.umount === s) renderUmountPage();
    });
  }).catch(function(){
    if (STATE.umount === s) { s.appsLoading = false; renderUmountPage(); }
  });
}
function umountSaveCmd(entries, targetName){
  var target = targetName === "umount_exclude.list" ? "umount_exclude.list" : "umount.list";
  var args = entries.map(function(e){ return "'" + e + "'"; }).join(" ");
  return "V=" + VARDIR + "; M=" + MODDIR + "; R=\"$V/" + target + "\"; " +
    "mkdir -p \"$V\" 2>/dev/null; T=\"${R}.tmp.$$\"; : > \"$T\" || { echo UMOUNT_FAIL; exit 6; }; " +
    "for _p in " + (args || ":") + "; do case \"$_p\" in system_server|android) continue;; uid:*) _u=${_p#uid:}; case \"$_u\" in *[!0-9]*|'') continue;; esac; [ \"$_u\" -ge 10000 ] && [ \"$_u\" -le 89999 ] || continue; printf '%s\\n' \"$_p\" >> \"$T\";; *) case \"$_p\" in *[!A-Za-z0-9._-]*|'') continue;; esac; printf '%s\\n' \"$_p\" >> \"$T\";; esac; done; " +
    "chmod 0644 \"$T\" 2>/dev/null; T0=$(date +%s%N 2>/dev/null); case \"$T0\" in ''|*[!0-9]*) T0=$(date +%s);; esac; " +
    "mv -f \"$T\" \"$R\" || { echo UMOUNT_FAIL; exit 6; }; chmod 0644 \"$R\" 2>/dev/null; N=$(wc -l < \"$R\" 2>/dev/null | tr -d ' '); " +
    "if [ -x \"$M/bin/on_scope_change.sh\" ]; then \"$M/bin/on_scope_change.sh\" --soft >/dev/null 2>&1 || true; fi; " +
    "P=$(cat \"$V/zloader.pid\" 2>/dev/null); [ -n \"$P\" ] && kill -USR1 \"$P\" 2>/dev/null; " +
    "T1=$(date +%s%N 2>/dev/null); case \"$T1\" in ''|*[!0-9]*) T1=$(date +%s);; esac; " +
    "if [ ${#T0} -ge 13 ]; then MS=$(( (T1-T0)/1000000 )); else MS=$(( (T1-T0)*1000 )); fi; echo \"UMOUNT_OK|$N|$MS\"";
}
function umountModeCmd(mode){
  return "V=" + VARDIR + "; M=" + MODDIR + "; F=\"$V/umount.mode\"; T=\"${F}.tmp.$$\"; " +
    "mkdir -p \"$V\" 2>/dev/null; printf '%s\\n' '" + mode + "' > \"$T\" || { echo UMMODE_FAIL; exit 6; }; " +
    "chmod 0644 \"$T\" 2>/dev/null; mv -f \"$T\" \"$F\" || { echo UMMODE_FAIL; exit 6; }; chmod 0644 \"$F\" 2>/dev/null; " +
    "if [ -x \"$M/bin/on_scope_change.sh\" ]; then \"$M/bin/on_scope_change.sh\" --soft >/dev/null 2>&1 || true; fi; " +
    "P=$(cat \"$V/zloader.pid\" 2>/dev/null); [ -n \"$P\" ] && kill -USR1 \"$P\" 2>/dev/null; " +
    "echo \"UMMODE_OK|" + mode + "\"";
}
function setUmountMode(mode){
  var s = STATE.umount;
  if (!s || ["off","custom","global"].indexOf(mode) < 0) return;
  if (umountModeOf(s.stats) === mode) return;
  toast(t("syncing"));
  sh(umountModeCmd(mode)).then(function(r){
    var line = (r.stdout || "").trim().split("\n").pop();
    if (r.errno === 127) return toast(t("noBridge"));
    if (r.errno !== 0 || line.indexOf("UMMODE_OK|") !== 0) {
      return toast(t("scopeSaveFail") + (r.stderr || r.stdout || ""));
    }
    if (STATE.umount !== s) return;
    s.stats.mode = mode;
    s.query = ""; s.filter = "all";
    renderUmountPage();
    toast(t("umountHotDone") + " · " + t(mode === "off" ? "umountModeOff" : (mode === "custom" ? "umountModeCustom" : "umountModeGlobal")));
    setTimeout(function(){ refreshUmountState(s); }, 300);
  });
}
function refreshUmountState(target){
  return sh(umountReadCmd()).then(function(r){
    if (r.errno === 127) return;
    var parsed = parseUmount(r.stdout);
    var s = STATE.umount;
    if (s && (!target || s === target)) {
      s.stats = parsed.stats;
      var mode = umountModeOf(parsed.stats);
      s.selectedPkgs = mode === "global" ? parsed.excludePkgs : parsed.pkgs;
      s.selectedUids = mode === "global" ? parsed.excludeUids : parsed.uids;
      renderUmountPage();
    }
    return loadHome();
  });
}
function saveUmount(){
  var s = STATE.umount;
  var mode = s ? umountModeOf(s.stats) : "off";
  if (!s || (mode !== "custom" && mode !== "global")) return;
  var entries = [];
  Object.keys(s.selectedPkgs).forEach(function(p){ if (validScopePkg(p)) entries.push(p); });
  Object.keys(s.selectedUids).forEach(function(u){ if (validAppUid(u)) entries.push("uid:" + u); });
  var started = Date.now();
  var target = mode === "global" ? "umount_exclude.list" : "umount.list";
  toast(t("syncing"));
  sh(umountSaveCmd(entries, target)).then(function(r){
    var line = (r.stdout || "").trim().split("\n").pop();
    if (r.errno === 127) return toast(t("noBridge"));
    if (r.errno !== 0 || line.indexOf("UMOUNT_OK|") !== 0) return toast(t("scopeSaveFail") + (r.stderr || r.stdout || ""));
    var parts = line.split("|"), n = parts[1] || entries.length, ms = parts[2] || (Date.now() - started);
    closeSheet();
    toast(t("umountHotDone") + " · " + (mode === "global" ? t("umountGlobalExceptUnit") : "项") + " " + n + " · " + ms + "ms");
    setTimeout(function(){ refreshUmountState(null); }, 300);
  });
}

function openPicker(title, options, currentVal, onPick){
  var html = options.map(function(o){
    var sel = o.val === currentVal;
    return '<button class="picker-opt' + (sel ? ' selected' : '') + '" data-pick="' + esc(o.val) + '">' +
      '<div><div>' + esc(o.label) + '</div>' + (o.sub ? '<div class="picker-opt-sub">' + esc(o.sub) + '</div>' : '') + '</div>' +
      '<span>' + (sel ? '✓' : '') + '</span>' +
    '</button>';
  }).join("");
  openSheet(title, html, true);
  var body = document.getElementById("sheet-body");
  body.onclick = function(ev){
    var btn = ev.target.closest("[data-pick]");
    if (!btn) return;
    body.onclick = null;
    closeSheet();
    onPick(btn.getAttribute("data-pick"));
  };
}

/* ================= Event Wiring ================= */
document.querySelector(".tabbar").addEventListener("click", function(ev){
  var btn = ev.target.closest("[data-tab]");
  if (btn) switchTab(btn.getAttribute("data-tab"));
});

document.getElementById("btn-refresh").addEventListener("click", function(){
  var btn = this;
  btn.classList.add("spin");
  var p = STATE.tab === "home" ? loadHome()
        : STATE.tab === "modules" ? loadModules()
        : loadSettings();
  Promise.resolve(p).then(function(){ setTimeout(function(){ btn.classList.remove("spin"); }, 320); });
});

document.getElementById("sw-loader").addEventListener("click", function(){
  var wantPrivate = !this.classList.contains("on");
  setLoader(wantPrivate);
});

document.getElementById("sw-uprobe").addEventListener("click", function(){
  var wantUprobe = !this.classList.contains("on");
  setUprobe(wantUprobe);
});

document.getElementById("btn-restart").addEventListener("click", function(){
  sh("setsid sh " + MODDIR + "/bin/reload_zloader.sh </dev/null >/dev/null 2>&1 & echo started").then(function(r){
    if (r.errno === 127) return toast(t("noBridge"));
    toast(t("restarting"));
    setTimeout(loadHome, 1200);
  });
});

document.getElementById("btn-soft").addEventListener("click", function(){
  sh("sh " + MODDIR + "/bin/reload_zloader.sh --soft >/dev/null 2>&1; echo soft-reloaded").then(function(r){
    if (r.errno === 127) return toast(t("noBridge"));
    toast(t("softReloading"));
    setTimeout(loadHome, 800);
  });
});

document.getElementById("btn-soft-reboot-prep").addEventListener("click", function(){
  sh("sh " + MODDIR + "/bin/soft_reboot_prep.sh 2>&1").then(function(r){
    if (r.errno === 127) return toast(t("noBridge"));
    openSheet(t("softRebootPrep"), r.stdout || t("softRebootPrepDone"), false);
    setTimeout(loadHome, 1200);
  });
});

document.getElementById("btn-diag").addEventListener("click", function(){
  var cmd = "V=" + VARDIR + "; " +
    "echo '=== runtime_state ==='; cat $V/runtime_state 2>/dev/null; " +
    "echo '=== boot_guard ==='; echo \"cnt=$(cat $V/boot_guard.cnt 2>/dev/null || echo 0) tripped=$([ -e $V/boot_guard.tripped ] && echo yes || echo no)\"; " +
    "echo '=== conflict ==='; cat $V/conflict.state 2>/dev/null || echo none; " +
    "echo '=== recent inject ==='; tail -n 12 $V/inject.log 2>/dev/null";
  sh(cmd).then(function(r){
    openSheet(t("diagnostics"), r.stdout || t("noBridge"), false);
  });
});

document.getElementById("view-home").addEventListener("click", function(ev){
  if (ev.target.closest("[data-scope-init-confirm]")) return confirmScopeInit();
  if (ev.target.closest("[data-scope-init-adjust]")) return adjustScopeInit();
});

document.getElementById("view-modules").addEventListener("click", function(ev){
  if (ev.target.closest("[data-scope-init-confirm]")) return confirmScopeInit();
  if (ev.target.closest("[data-scope-init-adjust]")) return adjustScopeInit();
  var sw = ev.target.closest("[data-module-toggle]");
  if (sw) {
    var id = sw.getAttribute("data-module-toggle");
    var wantOn = sw.getAttribute("data-enabled") !== "1";
    toggleModule(id, wantOn);
    return;
  }
  var scBtn = ev.target.closest("[data-module-scope]");
  if (scBtn) {
    openModuleScope(scBtn.getAttribute("data-module-scope"));
    return;
  }
  var rsBtn = ev.target.closest("[data-scope-restore]");
  if (rsBtn) { restoreAutoScope(rsBtn.getAttribute("data-scope-restore")); return; }
  var srBtn = ev.target.closest("[data-soft-reboot]");
  if (srBtn) { softReloadNow(); return; }
  var failTag = ev.target.closest("[data-fail-mod]");
  if (failTag) {
    openSheet(failTag.getAttribute("data-fail-mod") + " · " + t("failReason"), failTag.getAttribute("data-fail-reason"), false);
  }
});

document.getElementById("metric-scope").addEventListener("click", openScopeDetail);
document.getElementById("metric-scope").addEventListener("keydown", function(ev){
  if (ev.key === "Enter" || ev.key === " ") {
    ev.preventDefault();
    openScopeDetail();
  }
});

document.getElementById("btn-sync").addEventListener("click", syncAndReload);

document.getElementById("btn-export-diag").addEventListener("click", exportDiag);
document.getElementById("btn-export-diag-home").addEventListener("click", exportDiag);
document.getElementById("btn-health-check").addEventListener("click", openHealthCheck);

document.getElementById("row-ui-style").addEventListener("click", function(){
  openPicker(t("uiStyle"), [
    { val:"miuix", label:"MIUIX", sub:"Translucent glass & deep contrast" },
    { val:"m3",    label:"Material 3", sub:"Tonal surfaces & pill indicators" }
  ], STATE.uiStyle, function(v){
    STATE.uiStyle = v; lsSet("zl_ui_style", v); applyAppearance(); saveDiskPrefs(); toast(t("saved"));
  });
});

document.getElementById("row-theme-mode").addEventListener("click", function(){
  openPicker(t("themeMode"), [
    { val:"system", label:t("themeSystem") },
    { val:"dark",   label:t("themeDark") },
    { val:"light",  label:t("themeLight") }
  ], STATE.themeMode, function(v){
    STATE.themeMode = v; lsSet("zl_theme", v); applyAppearance(); saveDiskPrefs(); toast(t("saved"));
  });
});

document.getElementById("row-color-style").addEventListener("click", function(){
  openPicker(t("colorStyle"), COLOR_STYLES.map(function(s){
    return { val:s.id, label:s.id, sub:s.desc };
  }), STATE.colorStyle, function(v){
    STATE.colorStyle = v; lsSet("zl_color_style", v); applyAppearance(); saveDiskPrefs(); toast(t("saved"));
  });
});

document.getElementById("accent-swatches").addEventListener("click", function(ev){
  var sw = ev.target.closest("[data-accent]");
  if (!sw) return;
  STATE.accent = sw.getAttribute("data-accent");
  lsSet("zl_accent", STATE.accent);
  applyAppearance();
  saveDiskPrefs();
});

document.getElementById("row-lang").addEventListener("click", function(){
  openPicker(t("language"), [
    { val:"zh-CN", label:"简体中文" },
    { val:"zh-TW", label:"繁體中文" },
    { val:"en",    label:"English" },
    { val:"ja",    label:"日本語" }
  ], STATE.lang, function(v){
    STATE.lang = v; lsSet("zl_lang", v);
    applyI18n();
    if (STATE.home) renderHome(STATE.home);
    if (STATE.modules) renderModules(STATE.modules);
    if (document.getElementById("scope-sheet-list")) renderScopeSheet();
    if (STATE.settings) renderSettings(STATE.settings);
    saveDiskPrefs();
    toast(t("saved"));
  });
});

document.getElementById("logs-card").addEventListener("click", function(ev){
  var tailBtn = ev.target.closest("[data-log-tail]");
  if (tailBtn) return tailLog(tailBtn.getAttribute("data-log-tail"));
  var clrBtn = ev.target.closest("[data-log-clear]");
  if (clrBtn) return clearLog(clrBtn.getAttribute("data-log-clear"));
});

document.getElementById("btn-clear-logs").addEventListener("click", function(){
  var cmd = "V=" + VARDIR + "; for f in $V/inject.log $V/seed.log /data/adb/zloader-vector.log; do [ -f \"$f\" ] && : > \"$f\"; done; echo ok";
  sh(cmd).then(function(r){
    if (r.errno === 0) { toast(t("cleared")); loadSettings(); }
    else if (r.errno === 127) toast(t("noBridge"));
    else toast(t("clearFail") + (r.stderr || ""));
  });
});

document.getElementById("row-log-max").addEventListener("click", function(){
  var pol = (STATE.settings && STATE.settings.policy) || { maxKb:256, cleanBoot:false };
  openPicker(t("logMaxTitle"), [
    { val:"128", label:t("logMax128") },
    { val:"256", label:t("logMax256") },
    { val:"512", label:t("logMax512") },
    { val:"0",   label:t("logMaxOff") }
  ], String(pol.maxKb), function(v){ writeLogPolicy({ maxKb:parseInt(v, 10) }); });
});

document.getElementById("sw-clean-boot").addEventListener("click", function(){
  var pol = (STATE.settings && STATE.settings.policy) || { maxKb:256, cleanBoot:false };
  writeLogPolicy({ cleanBoot: !pol.cleanBoot });
});

document.getElementById("sw-expand-external").addEventListener("click", function(){
  var on = !(STATE.settings && STATE.settings.expandExternal);
  setExpandExternal(on);
});

document.getElementById("btn-gh-vega").addEventListener("click", function(){ openUrl(REPO_VEGA); });
var _qqGroupBtn = document.getElementById("btn-qq-group");
if (_qqGroupBtn) _qqGroupBtn.addEventListener("click", function(){
  copyText(DIAG_QQ_GROUP, function(ok){ toast(ok ? t("aboutQQCopied") : t("diagCopyFail")); });
});
document.getElementById("btn-gh-vector").addEventListener("click", function(){ openUrl(REPO_VECTOR); });

document.getElementById("sheet-close").addEventListener("click", function(){ closeSheet(); });
document.getElementById("sheet-action").addEventListener("click", function(){
  if (typeof STATE.pageAction === "function") STATE.pageAction();
});
document.getElementById("sheet-overlay").addEventListener("click", function(ev){
  if (ev.target === this) closeSheet();
});
document.getElementById("preset-grid").addEventListener("click", function(ev){
  var b = ev.target.closest("[data-preset]");
  if (b) setPreset(b.getAttribute("data-preset"));
});
document.getElementById("policy-preset-grid").addEventListener("click", function(ev){
  var b = ev.target.closest("[data-policy]");
  if (b) applyPolicyPreset(b.getAttribute("data-policy"));
});
document.getElementById("row-motion").addEventListener("click", function(){
  openPicker(t("motionLevel"), [
    { val:"spring", label:t("motionSpring") },
    { val:"simple", label:t("motionSimple") },
    { val:"reduced", label:t("motionReduced") }
  ], STATE.motion, setMotion);
});
document.getElementById("row-density").addEventListener("click", function(){
  openPicker(t("densityLevel"), [
    { val:"comfortable", label:t("densityComfort") },
    { val:"compact", label:t("densityCompact") }
  ], STATE.density, setDensity);
});
document.getElementById("metric-umount").addEventListener("click", openUmountPage);
document.getElementById("metric-umount").addEventListener("keydown", function(ev){ if (ev.key === "Enter" || ev.key === " ") openUmountPage(); });

if (window.matchMedia) {
  try {
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", function(){
      if (STATE.themeMode === "system") applyAppearance();
    });
  } catch(e) {}
}

/* ================= Init ================= */
STATE.lang = detectLang();
STATE.uiStyle = lsGet("zl_ui_style", "miuix");
STATE.themeMode = lsGet("zl_theme", "dark");
STATE.colorStyle = lsGet("zl_color_style", "TonalSpot");
STATE.accent = lsGet("zl_accent", "blue");
STATE.preset = lsGet("zl_preset", "night");
STATE.motion = lsGet("zl_motion", "spring");
STATE.density = lsGet("zl_density", "comfortable");
applyI18n();
switchTab("home");
loadDiskPrefs();
})();
