  function renderTopBar() {
    var titleMap = { overview: tr('tab_ov'), scope: tr('tab_sc'), tools: tr('tab_tl'), settings: tr('tab_st') };
    var langDefs = [['zh-CN', 'lang_zh_cn'], ['zh-TW', 'lang_zh_tw'], ['en', 'lang_en'], ['ja', 'lang_ja']];
    return '<header class="zv-topbar">' +
      '<h1 class="zv-page-title">' + vegaHead(titleMap[state.tab]) + '</h1>' +
      '<div class="zv-topbar-actions">' +
        '<div class="zv-lang-wrap">' +
          '<button class="zv-icon-btn" data-act="toggle-lang-menu" type="button" aria-label="' + esc(tr('lang_menu_label')) + '" aria-haspopup="menu" aria-expanded="' + (state.langMenuOpen ? 'true' : 'false') + '">' + SVG.language + '</button>' +
          '<div class="zv-lang-menu" id="langMenu" role="menu"' + (state.langMenuOpen ? '' : ' hidden') + '>' +
            langDefs.map(function (p) {
              return '<button class="zv-lang-item' + (state.lang === p[0] ? ' on' : '') + '" type="button" role="menuitemradio" aria-checked="' + (state.lang === p[0] ? 'true' : 'false') + '" data-act="lang" data-val="' + p[0] + '">' + esc(tr(p[1])) + '</button>';
            }).join('') +
          '</div>' +
        '</div>' +
        '<button class="zv-icon-btn" data-act="refresh" type="button" aria-label="' + esc(label('refresh')) + '">' + SVG.refresh + '</button>' +
      '</div>' +
    '</header>';
  }

  function formatKsuProtocol(raw) {
    var s = String(raw || '').trim();
    if (!s || s === 'unavailable' || s === 'unknown') return tr('ksu_unavailable');
    if (s.indexOf('ioctl:') === 0) return 'IOCTL';
    if (s.indexOf('prctl:') === 0) return 'PRCTL';
    return s.toUpperCase();
  }
  function formatKsuVersion(raw) {
    var s = String(raw || '').trim();
    if (s.indexOf('ioctl:') === 0 || s.indexOf('prctl:') === 0) {
      var v = s.slice(6).trim();
      return v ? 'v' + v : '';
    }
    return '';
  }
  function infoRow(ico, title, sub, act) {
    return '<div class="zv-info-row' + (act ? ' zv-info-link' : '') + '"' + (act ? ' data-act="' + act + '" role="button" tabindex="0"' : '') + '><div class="zv-info-ico">' + ico + '</div><div class="zv-info-txt"><b>' + title + '</b><small>' + esc(sub) + '</small></div>' + (act ? '<span class="zv-info-arrow" aria-hidden="true">' + SVG.chevron + '</span>' : '') + '</div>';
  }

  function failedModulesBanner(failed) {
    if (!failed.length) return '';
    var names = failed.map(function (m) { return m.name || m.id; }).join(' · ');
    return '<section class="zv-card zv-failed-banner" id="failedModulesBanner" role="alert">' +
      '<div class="zv-failed-copy"><div class="zv-card-title">' + tr('failed_banner_title') + '</div>' +
      '<div class="zv-card-sub">' + esc(fmt('failed_banner_desc_fmt', [names])) + '</div></div>' +
      '<button class="zv-btn pri" data-act="banner-diag" type="button">' + tr('btn_export_diag') + '</button></section>';
  }

  function renderOverview() {
    var rt = state.data.runtime, c = rt.counts, um = state.data.globalUmount.mode || 'off';
    var ub = rt.umountBackend || 'auto';
    var ubKey = ub === 'force_ns_cache' ? 'uback_force_ns' : ub === 'susfs_only' ? 'uback_susfs_only' : 'uback_auto';
    var ubBadge = esc(String(ub).toUpperCase());
    var failed = (state.data.modules || []).filter(function (m) { return m.loadState === 'failed'; });
    var ksuRaw = rt.ksuProtocol || 'unknown';
    var ksuKnown = ksuRaw !== 'unavailable' && ksuRaw !== 'unknown';
    var ksuDisplay = formatKsuProtocol(ksuRaw);
    var ksuVersion = formatKsuVersion(ksuRaw);
    var ksuSub = (ksuVersion ? ksuVersion + ' · ' : '') + tr('pid_lbl') + ' ' + rt.daemonPid;
    var loadedModules = Number(rt.modulesLoaded != null ? rt.modulesLoaded : (c && c.modules) || 0) || 0;
    var h = failedModulesBanner(failed);
    if (rt.circuitOpen === true) {
      h += '<section class="circuit-alert" id="circuitAlert">' +
        '<div class="circuit-alert-txt"><b>' + tr('circuit_alert_title') + '</b><small>' + tr('circuit_alert_desc') + '</small></div>' +
        '<button class="zv-btn" data-act="clear-circuit" type="button">' + tr('btn_clear_circuit') + '</button></section>';
    }
    h += vegaPanorama(rt);
    h += vegaGrid(rt,ksuDisplay,ksuKnown,ksuSub,ubKey,ub,um,loadedModules);
    if (state.showXpFramework) {
      var xpName = rt.primaryFramework ? String(rt.primaryFramework) : '';
      h += '<section class="zv-card" id="xpFrameworkCard"><div class="zv-card-title">' + novaIcon('layers') + tr('xp_framework_label') + '</div>' +
        '<div class="zv-card-sub">' + esc(xpName || tr('xp_standalone')) + '</div></section>';
    }
    var cmod = c.modules != null ? c.modules : loadedModules;
    h += '<section class="zv-card group">' +
      infoRow(SVG.layers, tr('mod_on'), fmt('count_active_modules', [cmod]) + ' · ' + esc(rt.daemonProcName || 'ZLoader code')) +
      infoRow(SVG.shield, tr('core') + ' / ' + tr('media') + ' / ' + tr('app'), c.core + ' / ' + c.media + ' / ' + c.app) +
      '<div class="zv-card-sub" style="padding:4px 0 0">ZLoader-Vega · ' + esc(state.data.meta.version) + ' · v' + esc(state.data.meta.versionCode) + ' · Zygisk v1–v5 · ZN v4</div>' +
    '</section>';
    h += '<section class="zv-card group">' +
      infoRow(SVG.apps, tr('app_total'), fmt('count_scanned_apps', [state.data.apps.length])) +
      infoRow(SVG.unmount, tr('um_title'), tr(umountModeKey(um)) + ' · ' + ubBadge, 'goto-umount-config') +
    '</section>';
    if (state.debugVisible) {
      var d = rt.debug || {};
      h += '<section class="zv-card">' +
        '<div class="zv-card-hd"><div><div class="zv-card-title">' + novaIcon('events') + tr('dbg_title') + '</div><div class="zv-card-sub">' + tr('dbg_sub') + '</div></div></div>' +
        '<div class="zv-stat-grid">' +
          '<div class="zv-stat"><div class="zv-stat-num">' + ((d.rssKb || 0) / 1024).toFixed(1) + 'M</div><div class="zv-stat-lbl">RSS</div></div>' +
          '<div class="zv-stat"><div class="zv-stat-num">' + (d.p50Us || 0) + '/' + (d.p95Us || 0) + '</div><div class="zv-stat-lbl">P50/P95 (µs)</div></div>' +
          '<div class="zv-stat"><div class="zv-stat-num">' + (d.crashCount || 0) + ' / ' + (d.quarantinedCount || 0) + '</div><div class="zv-stat-lbl">Crash / Quar</div></div>' +
          '<div class="zv-stat"><div class="zv-stat-num">' + (d.skipCount || 0) + ' / ' + (d.umountOk || 0) + '</div><div class="zv-stat-lbl">Skip / Umount</div></div>' +
        '</div></section>';
    }
    return h;
  }

  function renderModules() {
    var mods = state.data.modules || [];
    var ums = state.data.umountScope || [];
    var um = state.data.globalUmount.mode || 'off';
    var ub = state.data.runtime.umountBackend || 'auto';
    var exclCnt = Number(state.data.umountExcludeCount != null ? state.data.umountExcludeCount : 0) || 0;
    var exclDraft = Array.isArray(state.umountExcludeDraft) ? state.umountExcludeDraft : (Array.isArray(state.data.umountExcludeEntries) ? state.data.umountExcludeEntries.slice() : []);
    var exclOpen = !!state.excludeOpen;
    var globalCount = um === 'whitelist' ? 'umount_scope.list · ' + fmt('mod_summary', [ums.length]) : tr('umount_scope_inactive');
    const modHeading=novaText('\u5171 '+mods.length+' \u4e2a','\u5171 '+mods.length+' \u500b',mods.length+(mods.length===1?' module':' modules'),mods.length+' \u4ef6');
    const umountCard = '<section class="zv-card zv-umount-card" id="umountConfigCard"><div class="zv-card-title">' + novaIcon('unmount') + tr('umount_cfg_title') + '<span class="zv-badge core">' + tr(umountModeKey(um)) + '</span></div>' +
      '<div class="zv-umount-row"><div class="zv-umount-label">' + tr('um_title') + '</div>' +
        '<div class="zv-seg">' + [['off', 'um_off'], ['default', 'um_def'], ['whitelist', 'um_wl']].map(function (p) {
          return '<button class="zv-seg-btn' + (um === p[0] ? ' on' : '') + '" data-act="umount" data-mode="' + p[0] + '" type="button">' + tr(p[1]) + '</button>';
        }).join('') + '</div></div>' +
      '<div class="zv-umount-row"><div class="zv-umount-label">' + tr('uback_title') + '</div>' +
        '<div class="zv-seg">' + [['auto', 'uback_auto'], ['force_ns_cache', 'uback_force_ns'], ['susfs_only', 'uback_susfs_only']].map(function (p) {
          return '<button class="zv-seg-btn' + (ub === p[0] ? ' on' : '') + '" data-act="set-umount-backend" data-val="' + p[0] + '" type="button">' + tr(p[1]) + '</button>';
        }).join('') + '</div></div>' +
      (um === 'whitelist' ? '<div class="zv-row-item zv-umount-whitelist"><div class="zv-row-txt"><b>' + tr('umount_whitelist_title') + '</b><small>' + esc(globalCount) + '</small></div><button class="zv-btn" type="button" data-act="open-umount">' + tr('btn_edit_whitelist') + '</button></div>' : '') +
      '<div class="zv-row-item zv-umount-exclude-row"><div class="zv-row-txt"><b id="umountCounts">' + esc(fmt('umount_exclude_summary_fmt', [exclCnt])) + '</b></div>' +
        '<button class="zv-btn" type="button" data-act="toggle-umount-exclude" aria-expanded="' + (exclOpen ? 'true' : 'false') + '" aria-controls="umountExcludePanel">' + tr(exclOpen ? 'umount_exclude_collapse' : 'umount_exclude_manage') + '</button></div>' +
      (exclOpen ? '<div class="zv-umount-exclude-panel" id="umountExcludePanel"><div class="zv-card-sub">' + tr('umount_exclude_hint') + '</div>' +
        '<div class="zv-dryrun-inputs" style="margin-top:6px">' +
          '<input id="umountExcludeInput" maxlength="96" class="zv-input" type="text" autocomplete="off" placeholder="' + esc(tr('umount_exclude_ph')) + '" value="' + esc(state.exInput || '') + '">' +
          '<button class="zv-btn" data-act="add-umount-exclude" type="button">' + tr('btn_add_umount_exclude') + '</button>' +
        '</div>' +
        '<div class="zv-exclude-list" id="umountExcludeList">' + (exclDraft.length ? exclDraft.map(function (e) {
          return '<span class="zv-exclude-chip">' + esc(e) + '<button type="button" data-act="remove-umount-exclude" data-entry="' + esc(e) + '" aria-label="remove">×</button></span>';
        }).join('') : '<span class="zv-card-sub">' + tr('umount_exclude_empty') + '</span>') + '</div>' +
        '<div class="zv-card-actions"><button class="zv-btn pri" id="saveUmountExcludeBtn" data-act="save-umount-exclude" type="button">' + tr('btn_save_umount_exclude') + '</button><button class="zv-btn danger" id="clearUmountExcludeBtn" data-act="clear-umount-exclude" type="button">' + tr('btn_clear_umount_exclude') + '</button></div></div>' : '') +
    '</section>';
    const cards=mods.map((m,index)=>{
      const enabled=m.enabled!==false,failed=m.loadState==='failed';
      const title=m.name||m.id;
      const origin=m.source==='auto'?novaText('\u81ea\u52a8','\u81ea\u52d5','Auto','\u81ea\u52d5'):m.source==='manual'?novaText('\u624b\u52a8','\u624b\u52d5','Manual','\u624b\u52d5'):m.source;
      const stateText=!enabled?tr('mod_disabled'):failed?tr('mod_failed'):m.loadState==='loaded'?tr('mod_loaded'):tr('status_on');
      const tone=!enabled?'muted':failed?'bad':'ok';
      const failLine=failed?'<details class="nova-reason" data-index="'+index+'"'+(state.openReasons?.[index]?' open':'')+'>'+
        '<summary>'+SVG.info+'<span>'+esc(m.signal||tr('reason_label'))+' · '+esc(m.reasonKind ? reasonKindLabel(m.reasonKind) : reasonKindLabel('other'))+'</span>'+SVG.chevron+'</summary>'+
        '<p>'+problemText(m)+'</p></details>':'';
      return '<article class="zv-mod-card'+(enabled?'':' disabled')+(failed?' nova-failed':'')+'" data-index="'+index+'">'+
        '<div class="nova-mod-head">'+moduleMark(m.category)+'<div class="zv-mod-info">'+
          '<h3 class="zv-mod-name">'+esc(title)+'</h3><div class="zv-mod-id">'+esc(m.id)+'</div></div>'+
          '<button class="zv-switch'+(enabled?' on':'')+'" data-act="toggle-mod" data-mod-id="' + esc(m.id) + '" aria-checked="'+enabled+'" type="button" aria-label="'+esc(title)+'"><i></i></button></div>'+
        '<div class="nova-mod-meta"><span class="zv-badge '+esc(m.category)+'">'+esc(catLabel(m.category))+'</span><span>'+esc(origin)+'</span>'+
          '<span class="nova-condition '+tone+'">'+esc(stateText)+'</span></div>'+
        '<button class="nova-open" type="button" data-act="open-scope" data-id="'+esc(m.id)+'" aria-label="'+esc(title+' · '+tr('btn_scope')+' · '+fmt('mod_summary',[m.scopeEntries.length]))+'">'+
          SVG.scope+'<span>'+esc(tr('btn_scope'))+'</span><span class="nova-total">'+esc(fmt('mod_summary',[m.scopeEntries.length]))+'</span>'+SVG.chevron+'</button>'+
        failLine+'</article>';
    });
    return '<div class="nova-head"><h2 id="mod-heading">'+esc(tr('mod_title'))+'</h2><span>'+esc(modHeading)+'</span></div>'+
      '<div class="zv-mod-list" aria-labelledby="mod-heading">'+cards.join('')+'</div>'+umountCard;
  }

  function renderTools() {
    return '<section class="zv-card" id="toolsOpsCard"><div class="zv-card-title">' + novaIcon('tools') + tr('tl_ops') + '</div>' +
      '<div class="zv-row-item"><div class="zv-row-txt"><b>' + tr('sync_scope_title') + '</b><small>' + tr('sync_scope_desc') + '</small><small class="zv-mono">bin/zl_scope_sync</small></div><button class="zv-btn pri" data-act="sync-scope" type="button">' + tr('btn_sync') + '</button></div>' +
      '<div class="zv-row-item"><div class="zv-row-txt"><b>' + tr('soft_reload_title') + '</b><small>' + tr('soft_reload_desc') + '</small><small class="zv-mono">reload_zloader.sh --soft</small></div><button class="zv-btn" data-act="soft-reload" type="button">' + tr('btn_reload') + '</button></div>' +
      '<div class="zv-row-item"><div class="zv-row-txt"><b>' + tr('restart_daemon_title') + '</b><small>' + tr('restart_daemon_desc') + '</small><small class="zv-mono">reload_zloader.sh</small></div><button class="zv-btn" data-act="restart-daemon" type="button">' + tr('btn_restart_daemon') + '</button></div>' +
    '</section>' +
    '<section class="zv-card" id="configBackupCard"><div class="zv-card-title">' + novaIcon('archive') + tr('cfg_title') + '</div><div class="zv-card-sub">' + tr('cfg_sub') + '</div>' +
      '<div class="zv-seg cols2" style="margin-top:10px"><button class="zv-btn" data-act="export-cfg" type="button">' + tr('btn_export_cfg') + '</button><button class="zv-btn pri" data-act="import-cfg" type="button">' + tr('btn_import_cfg') + '</button></div></section>' +
    '<section class="zv-card"><button class="zv-row-item zv-exp-entry" type="button" data-act="open-experimental">' +
      '<div class="zv-row-txt"><b>' + tr('experimental_title') + '</b><small>' + tr('experimental_sub') + '</small></div>' +
      '<span class="zv-info-arrow" aria-hidden="true">' + SVG.chevron + '</span>' +
    '</button></section>';
  }

  function renderExperimental() {
    var f = state.data.flags || {};
    var rt = state.data.runtime || {};
    function sw(key, titleKey, descKey, val) {
      return '<div class="zv-row-item zv-group-item"><div class="zv-row-txt"><b>' + tr(titleKey) + '</b><small>' + tr(descKey) + '</small></div>' +
        '<button class="zv-switch' + (val ? ' on' : '') + '" aria-checked="' + (val ? 'true' : 'false') + '" data-act="toggle-flag" data-key="' + key + '" type="button" aria-label="' + esc(tr(titleKey)) + '"><i></i></button></div>';
    }
    var xpName = rt.primaryFramework ? String(rt.primaryFramework) : tr('xp_standalone');
    return '<div class="zv-editor zv-exp-page" id="experimental-page" role="dialog" aria-modal="true" aria-labelledby="vega-exp-title">' +
      '<div class="zv-editor-hd"><button class="zv-icon-btn" data-act="close-experimental" aria-label="' + esc(label('back')) + '" type="button">' + SVG.back + '</button>' +
        '<div class="zv-editor-title"><b id="vega-exp-title">' + tr('experimental_title') + '</b><small>' + tr('experimental_sub') + '</small></div></div>' +
      '<div class="zv-editor-body"><div class="zv-exp-body">' +
        '<section class="zv-card"><div class="zv-card-title">' + novaIcon('layers') + tr('exp_xp_title') + '</div><div class="zv-group-list">' +
          '<div class="zv-row-item zv-group-item"><div class="zv-row-txt"><b>' + tr('exp_xp_title') + '</b><small>' + tr('exp_xp_desc') + '</small><small class="zv-mono">' + esc(xpName) + '</small></div>' +
          '<button class="zv-switch' + (state.showXpFramework ? ' on' : '') + '" aria-checked="' + (state.showXpFramework ? 'true' : 'false') + '" data-act="toggle-xp" type="button" aria-label="' + esc(tr('exp_xp_title')) + '"><i></i></button></div>' +
        '</div></section>' +
        '<section class="zv-card" id="dryRunCard"><div class="zv-card-title">' + novaIcon('apps') + tr('dryrun_title') + '</div><div class="zv-card-sub">' + tr('dryrun_sub') + '</div>' +
          '<div class="zv-dryrun-inputs">' +
            '<input id="dryRunUid" class="zv-input" type="number" inputmode="numeric" value="' + esc(state.dryRunUid || '') + '" placeholder="' + esc(tr('dryrun_uid_ph')) + '">' +
            '<input id="dryRunPkg" class="zv-input" type="text" value="' + esc(state.dryRunPkg || '') + '" placeholder="' + esc(tr('dryrun_pkg_ph')) + '">' +
            '<button class="zv-btn pri" data-act="run-dry-run" type="button">' + tr('btn_dry_run') + '</button>' +
          '</div><div id="dryRunResult" role="status" class="dryrun-result">' + (state.dryRunResult ? renderDryRunResultHtml(state.dryRunResult) : '') + '</div></section>' +
        '<section class="zv-card"><div class="zv-card-title">' + novaIcon('settings') + tr('tl_disp') + '</div><div class="zv-group-list">' +
          sw('debugVisible', 'flag_debug_visible', 'desc_debug_visible', state.debugVisible) +
          '<div class="zv-row-item"><div class="zv-row-txt"><b>' + tr('health_debugfs_label') + '</b><small>' + fmt('health_debugfs_fmt', [Number(rt.debugfsHits != null ? rt.debugfsHits : (rt.nonstdDebugfsUmountHits || 0)) || 0]) + '</small><small class="zv-mono">--clean-debugfs-now</small></div><button class="zv-btn" data-act="clean-debugfs" type="button">' + tr('btn_clean_debugfs') + '</button></div>' +
          '<div class="zv-row-item"><div class="zv-row-txt"><b>' + tr('exp_clear_circuit_title') + '</b><small>' + tr('circuit_alert_desc') + '</small><small class="zv-mono">--clear-circuit</small></div><button class="zv-btn" data-act="clear-circuit" type="button">' + tr('btn_clear_circuit') + '</button></div>' +
          '<div class="zv-row-item"><div class="zv-row-txt"><b>' + tr('repair_title') + '</b><small>' + tr('repair_desc') + '</small></div><button class="zv-btn" data-act="repair-early-boot" type="button">' + tr('btn_repair') + '</button></div>' +
          '<div class="zv-row-item"><div class="zv-row-txt"><b>' + tr('rotate_logs_title') + '</b><small>' + tr('rotate_logs_desc') + '</small><small class="zv-mono">--rotate-logs</small></div><button class="zv-btn" data-act="rotate-logs" type="button">' + tr('btn_rotate') + '</button></div>' +
        '</div></section>' +
        '<section class="zv-card"><div class="zv-card-title">' + novaIcon('cpu') + tr('diag_title') + '</div>' +
          '<div class="zv-card-sub">' + tr('diag_desc') + '</div>' +
          '<div class="zv-card-actions"><button class="zv-btn" data-act="diag" type="button">' + tr('btn_diag') + '</button></div>' +
          (state.diagPreview
            ? '<div class="zv-card-hd"><div class="zv-card-title">' + tr('diag_preview_title') + '</div>' +
              '<button class="zv-btn pri" data-act="copy-diag" type="button">' + tr('btn_copy_diag') + '</button></div>' +
              '<pre class="zv-diag-pre">' + esc(state.diagPreview) + '</pre>'
            : '') +
        '</section>' +
        '<section class="zv-card"><div class="zv-card-title">' + novaIcon('shield') + tr('exp_adv_title') + '</div><div class="zv-group-list">' +
          sw('use_uprobe', 'flag_use_uprobe', 'desc_use_uprobe', f.use_uprobe) +
          sw('use_system_linker', 'flag_use_system_linker', 'desc_use_system_linker', f.use_system_linker) +
          sw('no_self_unload', 'flag_no_self_unload', 'desc_no_self_unload', f.no_self_unload) +
          sw('anon', 'flag_anon', 'desc_anon', f.anon) +
        '</div></section>' +
        '<section class="zv-card"><div class="zv-card-title">' + novaIcon('shield') + tr('zblack_title') + '</div><div class="zv-group-list">' +
          ['zygote_ocomp', 'usap64', 'usap32'].map(function (nm) {
            var on = (state.data.zygoteBlacklist || []).indexOf(nm) >= 0;
            return '<div class="zv-row-item zv-group-item"><div class="zv-row-txt"><b>' + nm + '</b><small>' + fmt('zblack_desc', [nm]) + '</small></div>' +
              '<button class="zv-switch' + (on ? ' on' : '') + '" aria-checked="' + (on ? 'true' : 'false') + '" data-act="toggle-zblack" data-name="' + nm + '" type="button"><i></i></button></div>';
          }).join('') +
        '</div></section>' +
      '</div></div></div>';
  }

  function renderSettings() {
    var langDefs = [['zh-CN', 'lang_zh_cn'], ['zh-TW', 'lang_zh_tw'], ['en', 'lang_en'], ['ja', 'lang_ja']];
    return renderHealthCard() +
    '<section class="zv-card"><div class="zv-card-title">' + novaIcon('layers') + tr('st_ui_style') + '</div>' +
      '<div class="ui-dropdown" id="themeDropdown"><button type="button" class="ui-dropdown-btn" id="themeDropdownBtn" data-act="ui-toggle" aria-haspopup="listbox" aria-expanded="false"><span id="themeCurrentLabel">' + uiLabel(state.ui) + '</span><span>▾</span></button>' +
      '<div class="ui-dropdown-menu" id="themeDropdownMenu" role="listbox"><span hidden data-value="miuix"></span>' +
      UI_THEMES.map(function (t) {
        var on = state.ui === t[0];
        return '<button type="button" role="option" aria-selected="' + (on ? 'true' : 'false') + '" class="ui-dropdown-item' + (on ? ' on' : '') + '" data-act="ui-theme" data-value="' + t[0] + '"><span>' + t[1] + '</span><span class="check">' + (on ? '✓' : '') + '</span></button>';
      }).join('') +
      '</div></div>' +
      vegaLooks() + '<div class="zv-card-sub ui-style-desc">' + tr('st_ui_style_desc') + '</div></section>' +
    '<section class="zv-card"><div class="zv-card-title">' + novaIcon('theme') + tr('st_theme') + '</div>' +
      '<div class="zv-seg">' +
        [['system', 'th_sys'], ['light', 'th_light'], ['dark', 'th_dark']].map(function (p) {
          return '<button class="zv-seg-btn' + (state.theme === p[0] ? ' on' : '') + '" data-act="theme" data-val="' + p[0] + '">' + tr(p[1]) + '</button>';
        }).join('') +
      '</div></section>' +
    '<section class="zv-card"><div class="zv-card-title">' + novaIcon('language') + tr('st_lang') + '</div>' +
      '<div class="zv-lang-grid">' +
        langDefs.map(function (p) {
          return '<button class="zv-btn' + (state.lang === p[0] ? ' pri' : '') + '" data-act="lang" data-val="' + p[0] + '" data-i18n="' + p[1] + '">' + tr(p[1]) + '</button>';
        }).join('') +
      '</div></section>' +
    '<section class="zv-card"><div class="zv-card-title">' + novaIcon('info') + tr('st_about') + '</div>' +
      '<div class="zv-kv"><div class="zv-kv-info"><small>' + tr('author') + '</small><b>' + esc(AUTHOR) + '</b></div><button class="zv-btn" data-act="copy" data-val="' + esc(AUTHOR) + '">' + tr('copy') + '</button></div>' +
      '<div class="zv-kv"><div class="zv-kv-info"><small>' + tr('license') + '</small><b>' + esc(LICENSE_NAME) + '</b></div></div>' +
      '<div class="zv-kv"><div class="zv-kv-info"><small>' + tr('qq') + '</small><b>' + esc(QQ_GROUP) + '</b></div><button class="zv-btn" data-act="copy" data-val="' + esc(QQ_GROUP) + '">' + tr('copy') + '</button></div>' +
      '<div class="zv-seg cols2" style="margin-top:8px"><button class="zv-btn full" data-act="open-repo" type="button">' + tr('open_repo') + '</button><button class="zv-btn pri full" data-act="open-qq" type="button">' + tr('open_qq') + '</button></div>' +
      '<div class="zv-hero-meta" style="text-align:center;margin-top:2px">ZLoader-Vega · ' + esc(state.data.meta.version) + ' · v' + esc(state.data.meta.versionCode) + '</div>' +
    '</section>';
  }
