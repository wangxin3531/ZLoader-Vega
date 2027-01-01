  /* Real KSU/WebUI bridge, toast/actions helpers and app icon enrichment. */
  var toastState = null;
  function tryHaptic(ms) { try { if (navigator && typeof navigator.vibrate === 'function') navigator.vibrate(ms); } catch (_) {} }
  function toastReason(kind, reasonKey) {
    var k = kind === 'bad' ? 'bad' : kind === 'warn' ? 'warn' : 'ok';
    var rk = reasonKey || (k === 'bad' ? 'toast_reason_failed' : k === 'warn' ? 'toast_reason_timeout' : 'toast_reason_ok');
    return { kind: k, reasonKey: rk };
  }
  function toast(msg, kind, reason) { toastState = null; var kr = toastReason(kind, null); paintToast(msg, kr.kind, reason || tr(kr.reasonKey)); }
  function toastKey(k, args, kind, reasonKey) {
    var kr = toastReason(kind, reasonKey);
    toastState = { k: k, args: args || [] }; toastState.kind = kr.kind; toastState.reasonKey = kr.reasonKey;
    paintToast(fmt(k, args), kr.kind, tr(kr.reasonKey));
  }
  function refreshToastLang() {
    var el = document.getElementById('toast');
    if (!el) return;
    if (toastState) {
      if (el.classList.contains('show')) { var txt = document.getElementById('toast-msg'); var line = fmt(toastState.k, toastState.args) + ' · ' + tr(toastState.reasonKey); if (txt) txt.textContent = line; else el.textContent = line; }
      return;
    }
    if (el.classList.contains('show')) { el.classList.remove('show'); var m = document.getElementById('toast-msg'); if (m) m.textContent = ''; }
  }
  function setBusy(el, busy) {
    if (!el) return;
    if (busy) {
      if (el.dataset.busy === '1') return;
      el.dataset.busy = '1'; el.dataset.origHtml = el.innerHTML; el.disabled = true; el.classList.add('busy');
      el.innerHTML = '<span class="zv-spinner"></span>' + esc(tr('busy_running'));
    } else {
      if (el.dataset.busy !== '1') return;
      delete el.dataset.busy; el.disabled = false; el.classList.remove('busy');
      if (el.dataset.origHtml !== undefined) el.innerHTML = el.dataset.origHtml;
      delete el.dataset.origHtml;
    }
  }
  var activeActions = {};
  async function runBusy(key, el, fn) {
    if (activeActions[key]) return;
    activeActions[key] = true; setBusy(el, true);
    try { return await fn(); }
    catch (err) { var em = String((err && err.message) || err || ''); toast(tr('toast_reason_failed'), 'bad', em.slice(0, 80)); }
    finally { activeActions[key] = false; setBusy(el, false); }
  }
  function execCmd(cmd) {
    return new Promise(function (resolve) {
      if (!window.ksu || typeof window.ksu.exec !== 'function') {
        return resolve({ code: -1, out: '', err: 'mock' });
      }
      var done = false, name = '__zlCb' + (++cbSeq);
      var timer = setTimeout(function () { finish(-2, '', 'timeout'); }, 6000);
      function finish(c, o, e) {
        if (done) return; done = true; clearTimeout(timer);
        try { delete window[name]; } catch (_) {}
        resolve({ code: c | 0, out: o || '', err: e || '' });
      }
      window[name] = finish;
      try {
        var ret = window.ksu.exec(cmd, '{}', name);
        if (ret && typeof ret.then === 'function') {
          ret.then(function (r) { finish(r && r.errno, r && r.stdout, r && r.stderr); }, function (er) { finish(-3, '', String(er)); });
        }
      } catch (err) { finish(-4, '', String(err)); }
    });
  }
  function callApi(args) {
    return execCmd('ZLOADER_VARDIR=' + VARDIR + ' ' + BIN + ' --webui-json ' + args);
  }
  function safeParse(s, fallback) { try { return JSON.parse(s); } catch (_) { return fallback; } }
  function apiErrorText(res) {
    var j = safeParse((res && res.out) || '', null);
    if (j && j.error) {
      var key = j.i18nKey || '';
      var args = Array.isArray(j.i18nArgs) ? j.i18nArgs : [];
      if (key === 'umount.prohibited') return fmt('err_umount_prohibited', [args.join(', ')]);
      if (key === 'umount.conflict') return fmt('err_umount_conflict', [args.join(', ')]);
      if (key === 'error.invalid_request') return fmt('err_invalid_request', [args.join(', ') || j.error]);
      if (key === 'error.operation_failed') return fmt('err_operation_failed', [args.join(', ') || j.error]);
      return fmt('err_operation_failed', [args.join(', ') || j.error]);
    }
    var raw = ((res && (res.out || res.err)) || '').trim();
    if (!raw || raw === 'mock') return tr('toast_repair_fail');
    return fmt('err_operation_failed', [raw]);
  }
  function resOutcome(res) {
    var code = res ? res.code : -1, err = String((res && res.err) || ''), out = String((res && res.out) || '');
    if (code === -2 || /\btimeout\b/i.test(err) || /\btimed out\b/i.test(out)) return 'timeout';
    var body = (out || err).trim();
    if (/"ok"\s*:\s*false/.test(body) || /(^|\n)\s*(!|FAIL\b|ERROR\b|DIAG_FAIL\b)/i.test(body)) return 'failed';
    if (code !== 0 && code !== -1) return 'failed';
    return 'ok';
  }
  function outcomeKind(o) { return o === 'timeout' ? 'warn' : o === 'failed' ? 'bad' : 'ok'; }
  function outcomeReason(o) { return o === 'timeout' ? 'toast_reason_timeout' : o === 'failed' ? 'toast_reason_failed' : 'toast_reason_ok'; }
  function toastResult(res, okKey) { var o = resOutcome(res); toast(echoResult(res, okKey), outcomeKind(o), tr(outcomeReason(o))); }
  function toastApiError(res) { var o = resOutcome(res); if (o === 'ok') o = 'failed'; toast(apiErrorText(res), outcomeKind(o), tr(outcomeReason(o))); }
  function echoResult(res, okKey) {
    var t = state.isMock ? '' : (((res && (res.out || res.err)) || '').trim());
    if (!t) t = tr(okKey);
    return t.length > 180 ? t.slice(-180) : t;
  }
  var pkgLabelCache = {};
  function enrichAppLabels(apps) {
    if (!apps.length) return apps;
    var missing = [];
    if (window.ksu && typeof window.ksu.getPackagesInfo === 'function') {
      apps.forEach(function (a) {
        if (!a.i18nKey && !(a.label && a.label !== a.pkg) && !Object.prototype.hasOwnProperty.call(pkgLabelCache, a.pkg)) missing.push(a.pkg);
      });
    }
    if (missing.length) {
      try {
        var raw = window.ksu.getPackagesInfo(JSON.stringify(missing));
        var info = safeParse(raw, []);
        if (Array.isArray(info)) info.forEach(function (it) {
          if (it && it.packageName) pkgLabelCache[it.packageName] = it.appLabel || '';
        });
        missing.forEach(function (p) { if (!Object.prototype.hasOwnProperty.call(pkgLabelCache, p)) pkgLabelCache[p] = ''; });
      } catch (_) {}
    }
    return apps.map(function (a) {
      var lbl = a.i18nKey ? appDisplayLabel(a) : ((a.label && a.label !== a.pkg) ? a.label : (pkgLabelCache[a.pkg] || a.label || a.pkg));
      return Object.assign({}, a, { label: lbl });
    });
  }
  function guessCat(id, entries) {
    var l = String(id || '').toLowerCase();
    entries = entries || [];
    if (l.indexOf('fusehide') >= 0 || entries.some(function (e) { return String(e).indexOf('providers.media.module') >= 0; })) return 'fusehide';
    if (l.indexOf('hma') >= 0 || l.indexOf('hidemyapp') >= 0) return 'hma';
    if (l.indexOf('keymint') >= 0 || l.indexOf('tricky') >= 0 || l.indexOf('tee') >= 0) return 'tee';
    if (entries.indexOf('uid:1000') >= 0) return 'core';
    return 'app';
  }
  function applyI18n() {
    document.documentElement.lang = state.lang;
    var nodes = document.querySelectorAll('[data-i18n]');
    for (var i = 0; i < nodes.length; i++) nodes[i].textContent = tr(nodes[i].getAttribute('data-i18n'));
    var phs = document.querySelectorAll('[data-i18n-placeholder]');
    for (var j = 0; j < phs.length; j++) phs[j].placeholder = tr(phs[j].getAttribute('data-i18n-placeholder'));
    refreshToastLang();
  }
  function copyText(txt, label) {
    var done = fmt('toast_copied', [label || txt]);
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt).then(function () { toast(done, 'ok', tr('toast_reason_ok')); }, function () { fallbackCopy(txt, done); });
    } else fallbackCopy(txt, done);
  }
  function fallbackCopy(txt, done) {
    var ta = document.createElement('textarea'); ta.value = txt; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); toast(done || fmt('toast_copied', [txt]), 'ok', tr('toast_reason_ok')); } catch (_) { toastKey('toast_copy_failed', [], 'bad', 'toast_reason_failed'); }
    document.body.removeChild(ta);
  }
  function renderDryRunResultHtml(r) {
    if (!r) return '';
    var inj = !!(r.should_inject || r.will_inject);
    var skip = !inj;
    var um = !!r.will_umount;
    var iso = !!r.isolated;
    var h = '';
    h += '<span class="dryrun-pill ' + (inj ? 'ok' : 'bad') + '">' + tr(inj ? 'dryrun_inject_yes' : 'dryrun_inject_no') + '</span>';
    h += '<span class="dryrun-pill ' + (skip ? 'warn' : 'ok') + '">' + tr(skip ? 'dryrun_skip_yes' : 'dryrun_skip_no') + '</span>';
    h += '<span class="dryrun-pill ' + (um ? 'warn' : '') + '">' + tr(um ? 'dryrun_umount_yes' : 'dryrun_umount_no') + '</span>';
    h += '<span class="dryrun-pill ' + (iso ? 'bad' : '') + '">' + tr(iso ? 'dryrun_isolated_yes' : 'dryrun_isolated_no') + '</span>';
    var mods = (Array.isArray(r.matched_modules) && r.matched_modules.length) ? r.matched_modules.join(', ') : tr('dryrun_none_mods');
    h += '<span class="dryrun-pill info mods">' + esc(fmt('dryrun_mods_fmt', [mods])) + '</span>';
    if (r.reason) h += '<span class="dryrun-pill mods">' + esc(fmt('dryrun_reason_fmt', [String(r.reason)])) + '</span>';
    return h;
  }
  async function refreshData() {
    if (state.isMock) { toastKey('toast_demo_refresh', [], 'ok', 'toast_reason_ok'); render(); return; }
    var res = await Promise.all([callApi('status'), callApi('modules'), callApi('apps'), callApi('umount-scope')]);
    var st = safeParse(res[0].out, {});
    var md = safeParse(res[1].out, {});
    var ap = safeParse(res[2].out, {});
    var um = safeParse(res[3].out, {});
    if (st && st.ok !== undefined) {
      state.data.meta = Object.assign({}, state.data.meta, st.meta || {});
      if (st.version) state.data.meta.version = st.version;
      state.data.runtime = {
        running: (st.pid || 0) > 0,
        daemonPid: st.pid || 0,
        daemonProcName: (st.runtime && st.runtime.daemonProcName) || 'ZLoader code',
        lifecycle: st.lifecycle || 'active',
        ksuProtocol: (st.runtime && st.runtime.ksuProtocol) || (st.meta && st.meta.ksuProtocol) || st.ksuProtocol || 'unknown',
        counts: {
          core: (st.zones && st.zones.core) || 0,
          media: (st.zones && st.zones.media) || 0,
          app: (st.zones && st.zones.app) || 0,
          modules: (md.modules && md.modules.length) || 0
        },
        debug: {
          rssKb: st.rss_kb || 0, p50Us: st.inject_p50_us || 0, p95Us: st.inject_p95_us || 0,
          crashCount: st.crash_count || 0, quarantinedCount: st.quarantined_count || 0,
          skipCount: (st.native_skip || 0) + (st.uid1000_skip || 0), umountOk: st.umount_ok || 0
        }
      };
      if (st.flags) state.data.flags = Object.assign({}, state.data.flags, st.flags);
      state.data.zygoteBlacklist = Array.isArray(st.zygoteBlacklist) ? st.zygoteBlacklist : [];
      if (st.globalUmount && st.globalUmount.mode) state.data.globalUmount.mode = st.globalUmount.mode;
      state.data.runtime.umountBackend = st.umountBackend || st.umount_backend || state.data.runtime.umountBackend || 'auto';
      var rd = st.runtime || {};
      state.data.runtime.nonstdDebugfsUmountEnabled = rd.nonstdDebugfsUmountEnabled !== undefined ? !!rd.nonstdDebugfsUmountEnabled : st.nonstd_debugfs_umount_enabled !== false;
      state.data.runtime.nonstdDebugfsUmountHits = Number(rd.nonstdDebugfsUmountHits !== undefined ? rd.nonstdDebugfsUmountHits : (st.nonstd_debugfs_umount_hits || 0)) || 0;
      state.data.runtime.modulesLoaded = Number(rd.modulesLoaded !== undefined ? rd.modulesLoaded : (st.modules_loaded || 0)) || 0;
      state.data.runtime.modulesSkipped = Array.isArray(rd.modulesSkipped) ? rd.modulesSkipped : (Array.isArray(st.modules_skipped) ? st.modules_skipped : []);
      state.data.runtime.counts.modules = state.data.runtime.modulesLoaded;
      state.data.runtime.debugfsHits = Number(rd.debugfsHits !== undefined ? rd.debugfsHits : (st.debugfsHits !== undefined ? st.debugfsHits : state.data.runtime.nonstdDebugfsUmountHits)) || 0;
      state.data.runtime.isolatedSkipCount = Number(rd.isolatedSkipCount !== undefined ? rd.isolatedSkipCount : (st.isolatedSkipCount || 0)) || 0;
      state.data.runtime.sepolicyActiveRules = Number(rd.sepolicyActiveRules !== undefined ? rd.sepolicyActiveRules : (st.sepolicy_active_rules || 0)) || 0;
      state.data.runtime.circuitOpen = rd.circuitOpen === true || st.circuit_open === true || st.circuitOpen === true || st.circuitOpen === 1;
      state.data.runtime.envProbe = rd.envProbe || st.envProbe || { kernel: 'unknown', root_mode: 'unknown', compat_tier: 'unknown', support_32: 0 };
      state.data.runtime.primaryFramework = rd.primaryFramework || st.primaryFramework || state.data.runtime.primaryFramework || '';
      if (Array.isArray(st.umountScopeEntries)) state.data.umountScope = st.umountScopeEntries.slice();
      state.data.umountExcludeCount = Number(st.umount_exclude_scope != null ? st.umount_exclude_scope : (state.data.umountExcludeCount || 0)) || 0;
      if (Array.isArray(st.umountExcludeEntries)) state.data.umountExcludeEntries = st.umountExcludeEntries.slice();
      state.umountExcludeDraft = Array.isArray(state.data.umountExcludeEntries) ? state.data.umountExcludeEntries.slice() : [];
    }
    if (um && Array.isArray(um.entries)) state.data.umountScope = um.entries.slice();
    if (Array.isArray(md.modules)) {
      state.data.modules = md.modules.map(function (m) {
        var preset = Array.isArray(m.preset) ? m.preset.slice() : [];
        return {
          id: m.id, name: m.name || m.id,
          category: m.category || guessCat(m.id, m.entries || []),
          source: m.source || 'manual',
          scopeEntries: Array.isArray(m.entries) ? m.entries : (Array.isArray(m.scopeEntries) ? m.scopeEntries : []),
          preset: preset,
          presetCount: preset.length || m.presetCount || 0,
          enabled: m.enabled !== false,
          disabled: !!m.disabled || m.enabled === false,
          loadState: m.loadState || 'unknown',
          reason: m.reason || '',
          reasonKind: m.reasonKind || '',
          signal: m.signal || '',
          hits: Array.isArray(m.hits) ? m.hits : []
        };
      });
    }
    if (Array.isArray(ap.apps)) {
      state.data.apps = enrichAppLabels(ap.apps.map(function (a) {
        return { pkg: a.pkg, uid: a.uid || 0, label: a.label || a.pkg, i18nKey: a.i18nKey || '', isSystem: !!(a.system || a.isSystem) };
      }));
    }
    var ro = 'ok';
    res.forEach(function (r) { var o = resOutcome(r); if (o === 'timeout') ro = 'timeout'; else if (o === 'failed' && ro === 'ok') ro = 'failed'; });
    toastKey('toast_synced', [], outcomeKind(ro), outcomeReason(ro));
    if (typeof syncChromeMeta === 'function') syncChromeMeta();
    state.rev = (state.rev || 0) + 1;
    render();
  }
