  var state = {
    tab: 'overview',
    theme: loadPref('zl.theme', 'dark'),
    ui: loadPref('zl.ui', 'miuix'),
    lang: loadPref('zl.lang', 'zh-CN'),
    debugVisible: loadPref('zl.debug', '0') === '1',
    showXpFramework: loadPref('zl.showxp', '0') === '1',
    rev: 0,
    exInput: '',
    data: JSON.parse(JSON.stringify(MOCK_DATA)),
    editingModId: null,
    editingUmount: false,
    diagPreview: '',
    expOpen: false,
    langMenuOpen: false,
    excludeOpen: false,
    draftEntries: [],
    umountExcludeDraft: null,
    appFilter: 'all',
    appQuery: '',
    healthOpen: false,
    warningOpen: false,
    openReasons: {},
    dryRunUid: '10288',
    dryRunPkg: 'com.tencent.mm',
    dryRunResult: null,
    appOnlySelected: false,
    hideOverlay: true,
    isMock: !(window.ksu && typeof window.ksu.exec === 'function')
  };

  function loadPref(k, d) { try { var v = localStorage.getItem(k); return v !== null ? v : d; } catch (_) { return d; } }
  function savePref(k, v) { try { localStorage.setItem(k, String(v)); } catch (_) {} }
  function esc(s) { return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }

  var toastTimer = null;
  function paintToast(msg, kind, reason) {
    var el = document.getElementById('toast'), dot = document.getElementById('toast-dot'), txt = document.getElementById('toast-msg');
    if (!el) return;
    el.classList.remove('ok', 'warn', 'bad'); el.classList.add(kind);
    if (dot) dot.className = 'zv-toast-dot ' + kind;
    var line = reason ? (msg + ' · ' + reason) : msg;
    if (txt) txt.textContent = line; else el.textContent = line;
    el.classList.add('show'); clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.classList.remove('show'); }, 2200);
  }
  var UI_THEMES = [['fluent', 'Fluent'], ['glasmio', 'Glasmio'], ['material', 'Material'], ['miuix', 'MIUIX']];
  function uiLabel(v) {
    for (var i = 0; i < UI_THEMES.length; i++) if (UI_THEMES[i][0] === v) return UI_THEMES[i][1];
    return 'Fluent';
  }
  function applyTheme() {
    var t = state.theme;
    if (t === 'system') {
      t = (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) ? 'light' : 'dark';
    }
    var ui = uiLabel(state.ui) === 'Fluent' && state.ui !== 'fluent' ? 'fluent' : state.ui;
    state.ui = ui;
    document.documentElement.dataset.theme = t;
    document.documentElement.dataset.ui = ui;
    document.documentElement.lang = state.lang;
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', t === 'light' ? '#eef1f7' : '#0d1016');
  }
  function toggleThemeDropdown(forceOpen) {
    var dd = document.getElementById('themeDropdown');
    if (!dd) return;
    var hostCard = dd.closest ? dd.closest('.zv-card') : null;
    var willOpen = typeof forceOpen === 'boolean' ? forceOpen : !dd.classList.contains('open');
    dd.classList.toggle('open', willOpen);
    if (hostCard) hostCard.classList.toggle('dropdown-host-open', willOpen);
    var btn = document.getElementById('themeDropdownBtn');
    if (btn) btn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
  }
  function formatHealthModules(loaded, skipped) {
    var ok = Math.max(0, Number(loaded) || 0);
    var skip = Math.max(0, Number(skipped) || 0);
    var total = ok + skip;
    const count=tr('health_modules')+' '+ok+' / '+total;
    return skip?count+' · '+novaText('\u8df3\u8fc7','\u7565\u904e','Skipped','スキップ')+' '+skip:count;
  }
  function renderHealthSummary(rt) {
    var loaded = rt.modulesLoaded != null ? rt.modulesLoaded : ((rt.counts && rt.counts.modules) || 0);
    var skipped = (rt.modulesSkipped || []).length;
    var sepCount = Number(rt.sepolicyActiveRules != null ? rt.sepolicyActiveRules : 0);
    var backend = rt.umountBackend || state.data.umountBackend || (state.data.runtime && state.data.runtime.umountBackend) || 'auto';
    const heading=backend==='auto'?tr('uback_auto'):backend;
    return heading+' · '+formatHealthModules(loaded, skipped)+' · '+tr('health_sepolicy')+' '+sepCount;
  }
  function healthSummary() {
    var rt = state.data.runtime || {};
    var skipped = (rt.modulesSkipped || []).length;
    var bad = rt.running === false || !!rt.circuitOpen;
    var warn = !bad && (skipped > 0 || (rt.lifecycle && rt.lifecycle !== 'active' && rt.lifecycle !== 'late_load'));
    var kind = bad ? 'bad' : warn ? 'warn' : 'ok';
    var key = bad ? 'health_bad' : warn ? 'health_warn' : 'health_ok';
    return { kind: kind, label: tr(key), summary: renderHealthSummary(rt) };
  }
  function healthHint(){
    return state.healthOpen?novaText('\u6536\u8d77\u8be6\u60c5','\u6536\u5408\u8a73\u60c5','Hide details','\u8a73\u7d30を\u9589じる'):tr('health_tap_hint');
  }
  function healthEnvText(rt) {
    var ep = (rt && rt.envProbe) || {};
    var unk = tr('health_unknown');
    return (ep.kernel || unk) + ' · ' + (ep.root_mode || unk) + ' · ' + (ep.compat_tier || unk);
  }
  function renderHealthCard() {
    var h = healthSummary();
    var rt = state.data.runtime || {};
    var sep = Number(rt.sepolicyActiveRules != null ? rt.sepolicyActiveRules : 0) || 0;
    var sepTxt = sep === 0 ? tr('health_selinux_pure') : fmt('health_selinux_count_fmt', [sep]);
    var iso = Number(rt.isolatedSkipCount != null ? rt.isolatedSkipCount : 0) || 0;
    var dbg = Number(rt.debugfsHits != null ? rt.debugfsHits : (rt.nonstdDebugfsUmountHits || 0)) || 0;
    var grid = '<div id="healthDetailGrid" class="health-detail-grid"' + (state.healthOpen ? '' : ' hidden') + '>' +
      '<div class="health-metric wide"><span class="health-metric-k">' + tr('health_env_label') + '</span><span class="health-metric-v">' + esc(healthEnvText(rt)) + '</span></div>' +
      '<div class="health-metric"><span class="health-metric-k">' + tr('health_selinux_label') + '</span><span class="health-metric-v">' + esc(sepTxt) + '</span></div>' +
      '<div class="health-metric"><span class="health-metric-k">' + tr('health_isolated_label') + '</span><span class="health-metric-v">' + esc(fmt('health_isolated_fmt', [iso])) + '</span></div>' +
      '<div class="health-metric wide"><span class="health-metric-k"><span>' + tr('health_debugfs_label') + '</span><button class="health-mini-btn" data-act="clean-debugfs" type="button">' + tr('btn_clean_debugfs') + '</button></span><span class="health-metric-v">' + esc(fmt('health_debugfs_fmt', [dbg])) + '</span></div>' +
      '</div>';
    return '<section class="setting-card zv-card" id="healthCard">'+
      '<button class="nova-health" type="button" data-act="toggle-health-detail" aria-controls="healthDetailGrid" aria-expanded="'+state.healthOpen+'">'+
      '<span class="zv-card-title">'+novaIcon('shield')+'<span>'+esc(tr('health_title'))+'</span><span class="health-badge '+h.kind+'">'+esc(h.label)+'</span></span>'+
      '<span class="zv-card-sub" id="healthSummary">'+esc(h.summary)+'</span>'+
      '<span class="nova-health-action">'+esc(tr('health_desc'))+'<span class="health-tap-hint">'+esc(healthHint())+'</span>'+SVG.chevron+'</span></button>'+
      grid+'</section>';
  }
  if (window.matchMedia) {
    try {
      window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', function () {
        if (state.theme === 'system') {applyTheme();refreshLook();}
      });
    } catch (_) {}
  }

  function appDisplayLabel(a) {
    if (!a) return '';
    if (a.i18nKey) {
      var k = tr(a.i18nKey);
      if (k && k !== a.i18nKey) return k;
    }
    return (a.label || '') || a.pkg || '';
  }

  function catLabel(c) { return tr('cat_' + (c === 'tee' || c === 'hma' || c === 'fusehide' ? c : c === 'core' ? 'core' : 'app')); }
  function reasonKindLabel(k) { return tr('reason_' + (['load','pre','entry','signal','timeout','panic'].indexOf(k) >= 0 ? k : 'other')); }
  function umountModeKey(mode) { return mode === 'off' ? 'um_off' : mode === 'default' ? 'um_def' : 'um_wl'; }
  function hueFor(s) { var h = 0; for (var i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) % 360; return h; }
