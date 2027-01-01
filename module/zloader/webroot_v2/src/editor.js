  const readOnlyExamples = new Set(MOCK_DATA.apps.filter(a=>a.uid<10000 || a.readOnly).map(a=>a.pkg));
  function isProtectedPkg(pkg) { return PROTECTED_PKGS.indexOf(pkg) >= 0 || pkg === 'system_server' || readOnlyExamples.has(pkg); }
  var CORE_UID_EQUIV = ['uid:1000', 'system_server', 'android'];
  function entryEquivalent(a, b) {
    if (a === b) return true;
    return CORE_UID_EQUIV.indexOf(a) >= 0 && CORE_UID_EQUIV.indexOf(b) >= 0;
  }
  function entryMatchesApp(entry, app) { return !!(app && entryEquivalent(entry, app.pkg)); }
  function isAppSelected(a) {
    return (state.draftEntries || []).some(function (e) { return entryMatchesApp(e, a); });
  }
  function selectedEntryForApp(pkg) {
    var list = state.draftEntries || [];
    for (var i = 0; i < list.length; i++) if (entryEquivalent(list[i], pkg)) return list[i];
    return null;
  }
  function getCustomDraftEntries() {
    var apps = state.data.apps || [];
    var seen = {};
    var out = [];
    (state.draftEntries || []).forEach(function (e) {
      if (!e || seen[e]) return;
      seen[e] = true;
      if (!apps.some(function (a) { return a.pkg === e; })) out.push(e);
    });
    return out;
  }
  function customEntryLabel(e) {
    if (e === 'uid:1000' || e === 'system_server' || e === 'android') return tr('app_system_server');
    return String(e || '');
  }
  function getFilteredCustomEntries() {
    if (state.appFilter === 'user') return [];
    var q = state.appQuery.trim().toLowerCase();
    return getCustomDraftEntries().filter(function (e) {
      if (state.appFilter === 'system' && CORE_UID_EQUIV.indexOf(e) < 0) return false;
      if (!q) return true;
      return String(e).toLowerCase().indexOf(q) >= 0 || customEntryLabel(e).toLowerCase().indexOf(q) >= 0;
    });
  }
  function scopeTotalCount() { return (state.data.apps || []).length + getCustomDraftEntries().length; }
  function isOverlayApp(a) {
    var p = String(a.pkg || '').toLowerCase();
    return p.indexOf('.overlay') >= 0 || p.indexOf('.rro') >= 0 || (a.isSystem && p.indexOf('overlay') >= 0);
  }
  function activeBindings() {
    var map = {};
    (state.data.modules || []).forEach(function (m) {
      if (m.enabled === false || m.disabled) return;
      (m.scopeEntries || []).forEach(function (e) {
        if (e.indexOf('uid:') === 0 || e === '*') return;
        (map[e] || (map[e] = [])).push(m.id);
      });
    });
    return map;
  }
  function getFilteredApps() {
    if (!state.appFilter) state.appFilter = 'all';
    var q = state.appQuery.trim().toLowerCase();
    return state.data.apps.filter(function (a) {
      if (state.editingUmount && state.hideOverlay && isOverlayApp(a)) return false;
      var sel = isAppSelected(a);
      if (state.appOnlySelected && !sel) return false;
      if (state.appFilter === 'selected' && !sel) return false;
      if (state.appFilter === 'system' && !a.isSystem) return false;
      if (state.appFilter === 'user' && a.isSystem) return false;
      if (!q) return true;
      return appDisplayLabel(a).toLowerCase().indexOf(q) >= 0 || (a.label || '').toLowerCase().indexOf(q) >= 0 || a.pkg.toLowerCase().indexOf(q) >= 0 || String(a.uid).indexOf(q) >= 0;
    });
  }

  function buildCustomRowsHtml(customEntries) {
    return customEntries.map(function (entry) {
      var label = customEntryLabel(entry);
      var ch = label.charAt(0).toUpperCase() || '#';
      var hue = hueFor(entry);
      var uidText = String(entry).indexOf('uid:') === 0 ? 'UID ' + String(entry).slice(4) : tr('custom_entry_badge');
      return '<button class="zv-app-row on" data-act="toggle-entry" data-entry="' + esc(entry) + '">' +
        '<div class="zv-app-ico" style="--swatch-hue:' + hue + '" aria-hidden="true">' + esc(ch) + '</div>' +
        '<div class="zv-app-meta"><div class="zv-app-name">' + esc(label) + '</div>' +
        '<div class="zv-scope-meta"><span class="zv-scope-pkg">' + esc(entry) + '</span><span class="zv-scope-uid">' + esc(uidText) + '</span></div></div>' +
        '<div class="zv-check">✓</div></button>';
    }).join('');
  }

  function buildAppRowsHtml(filtered) {
    var customEntries = getFilteredCustomEntries();
    if (!filtered.length && !customEntries.length) return '<div style="padding:28px;text-align:center;color:var(--text2)">' + tr('no_match') + '</div>';
    var MAX_ROWS = 200;
    var listLimit = Math.max(MAX_ROWS, Number(state.appListLimit) || MAX_ROWS);
    var bindings = state.editingUmount ? activeBindings() : {};
    var labelCache = new Map(), selectedCache = new Map();
    filtered.forEach(function (a) { labelCache.set(a.pkg, String(appDisplayLabel(a))); selectedCache.set(a.pkg, isAppSelected(a)); });
    filtered = filtered.slice().sort(function (a, b) {
      var sa = selectedCache.get(a.pkg) ? 0 : 1, sb = selectedCache.get(b.pkg) ? 0 : 1;
      if (sa !== sb) return sa - sb;
      return labelCache.get(a.pkg).localeCompare(labelCache.get(b.pkg));
    });
    var slice = filtered.length > MAX_ROWS ? filtered.slice(0, MAX_ROWS) : filtered;
    if (listLimit > MAX_ROWS && filtered.length > slice.length) slice = filtered.slice(0, listLimit);
    var html = buildCustomRowsHtml(customEntries) + slice.map(function (a) {
      var selEntry = selectedEntryForApp(a.pkg);
      var on = !!selEntry;
      var rowEntry = selEntry || a.pkg;
      var ch = appDisplayLabel(a).charAt(0).toUpperCase();
      var hue = hueFor(a.pkg);
      var iconUrl = 'ksu://icon/' + a.pkg;
      var iconImg = state.isMock ? '' : '<img data-icon-src="' + esc(iconUrl) + '" loading="lazy" decoding="async" alt="" onerror="this.style.display=\'none\'">';
      var isBlocked = state.editingUmount && isProtectedPkg(a.pkg);
      var owners = state.editingUmount ? (bindings[a.pkg] || []) : [];
      var extra = '';
      if (isBlocked) extra = '<span class="zv-badge app">' + tr('protected_badge') + '</span>';
      else if (owners.length) extra = '<span class="zv-badge tee">' + fmt('conflict_badge', [owners.join(',')]) + '</span>';
      return '<button class="zv-app-row' + (on ? ' on' : '') + ((isBlocked || owners.length) ? ' disabled' : '') + '" data-act="toggle-entry" data-entry="' + esc(rowEntry) + '">' +
        '<div class="zv-app-ico" style="--swatch-hue:' + hue + '" aria-hidden="true">' + esc(ch) +
          iconImg +
        '</div>' +
        '<div class="zv-app-meta"><div class="zv-app-name">' + esc(appDisplayLabel(a)) + '</div>' +
        '<div class="zv-scope-meta"><span class="zv-scope-pkg">' + esc(a.pkg) + '</span><span class="zv-scope-uid">UID ' + a.uid + '</span></div></div>' +
        extra + '<div class="zv-check">' + (on ? '✓' : '') + '</div></button>';
    }).join('');
    if (filtered.length > MAX_ROWS) {
      html += '<div class="zv-showing-limit">' + esc(fmt('showing_limit', [slice.length, filtered.length])) + '</div><button class="zv-btn full zv-load-more" type="button" data-act="load-more-apps">' + esc(tr('scope_load_more')) + '</button>';
    }
    return html;
  }

  var iconHydrateSeq = 0;
  function hydrateAppIcons(scope) {
    var seq = ++iconHydrateSeq;
    var imgs = Array.from((scope || document).querySelectorAll('img[data-icon-src]'));
    if (!imgs.length) return;
    var i = 0;
    function pump() {
      if (seq !== iconHydrateSeq) return;
      var end = Math.min(i + 12, imgs.length);
      for (; i < end; i++) {
        var im = imgs[i];
        var src = im.getAttribute('data-icon-src');
        if (src) { im.src = src; im.removeAttribute('data-icon-src'); }
      }
      if (i < imgs.length) { if (window.requestAnimationFrame) requestAnimationFrame(pump); else setTimeout(pump, 0); }
    }
    if (window.requestAnimationFrame) requestAnimationFrame(pump); else setTimeout(pump, 0);
  }
  function updateScopeList() {
    var filtered = getFilteredApps();
    var listEl = document.getElementById('zv-app-list');
    var metaEl = document.getElementById('zv-match-count');
    var clrEl = document.getElementById('zv-search-clear');
    if (listEl) { listEl.innerHTML = buildAppRowsHtml(filtered); hydrateAppIcons(listEl); }
    if (metaEl) metaEl.textContent = (filtered.length + getFilteredCustomEntries().length) + ' / ' + scopeTotalCount() + ' · ' + fmt('selected_count', [state.draftEntries.length]);
    if (clrEl) clrEl.classList.toggle('show', state.appQuery.length > 0);
  }

  function renderScopeEditor() {
    var isUm = state.editingUmount;
    var mod = isUm ? { id: 'umount_scope.list', name: tr('um_title'), category: 'core', preset: [] }
      : state.data.modules.find(function (m) { return m.id === state.editingModId; });
    if (!mod) return '';
    var filtered = getFilteredApps();
    var hasPreset = !isUm && !!mod.preset && mod.preset.length > 0;
    var presetBtn = hasPreset
      ? '<button class="zv-btn" data-act="apply-preset">' + tr('preset_btn') + '</button>' : '';
    return '<div class="zv-editor" role="dialog" aria-modal="true" aria-labelledby="vega-edit-title" id="scope-editor">' +
      '<div class="zv-editor-hd">' +
        '<button class="zv-icon-btn" data-act="close-scope" aria-label="' + esc(label('back')) + '" >' + SVG.back + '</button>' +
        '<div class="zv-editor-title"><b id="vega-edit-title">' + esc(mod.name) + '</b><small>' + esc(mod.id) + ' · ' + fmt('selected_count', [state.draftEntries.length]) + '</small></div>' +
        '<span class="zv-badge ' + esc(mod.category) + '">' + catLabel(mod.category) + '</span>' +
      '</div>' +
      '<div class="zv-editor-body"><div class="nova-editor-controls">' +
        '<div class="zv-search-wrap">' +
          '<input id="zv-search" class="zv-search" type="search" data-i18n-placeholder="ed_search" placeholder="' + tr('ed_search') + '" value="' + esc(state.appQuery) + '">' +
          '<button id="zv-search-clear" class="zv-search-clear' + (state.appQuery ? ' show' : '') + '" data-act="clear-search" aria-label="' + esc(novaText('\u6e05\u7a7a\u641c\u7d22','\u6e05\u9664\u641c\u5c0b','Clear search','\u691c\u7d22をクリア')) + '">×</button>' +
        '</div>' +
        '<div class="zv-toolbar">' +
          '<button class="zv-chip' + (state.appOnlySelected ? ' on' : '') + '" data-act="toggle-selected-only" data-i18n="selected_only">' + tr('selected_only') + '</button>' +
          '<button class="zv-chip' + (state.hideOverlay ? ' on' : '') + '" data-act="toggle-hide-overlay" data-i18n="hide_overlay">' + tr('hide_overlay') + '</button>' +
          '<button class="zv-btn danger" data-act="clear-scope">' + tr('ed_clear') + '</button>' +
          presetBtn +
        '</div>' +
        '<div class="zv-seg cols4">' +
          [['all', 'f_all'], ['selected', 'f_sel'], ['system', 'f_sys'], ['user', 'f_usr']].map(function (p) {
            return '<button class="zv-seg-btn' + (state.appFilter === p[0] ? ' on' : '') + '" data-act="filter" data-val="' + p[0] + '">' + tr(p[1]) + '</button>';
          }).join('') +
        '</div>' +
        '<div class="zv-list-meta">' +
          '<span id="zv-match-count" class="zv-card-sub">' + (filtered.length + getFilteredCustomEntries().length) + ' / ' + scopeTotalCount() + ' · ' + fmt('selected_count', [state.draftEntries.length]) + '</span>' +
          '<button class="zv-link-btn" data-act="select-filtered">' + tr('sel_filtered') + '</button>' +
        '</div>' +
        '</div><div id="zv-app-list" class="zv-app-list">' + buildAppRowsHtml(filtered) + '</div>' +
      '</div>' +
      '<div class="zv-editor-foot">' +
        '<button class="zv-btn" style="flex:1" data-act="close-scope">' + tr('ed_cancel') + '</button>' +
        '<button class="zv-btn pri" style="flex:2" data-act="save-scope">' + tr('ed_save') + '</button>' +
      '</div></div>';
  }
