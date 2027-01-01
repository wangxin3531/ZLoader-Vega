/* Vega 135 • Local display fixtures. No device data. */
  var MOCK_DATA = {
    meta: { moduleName: 'z-loader', version: window.ZLOADER_MOCK_VERSION || 'v0.6.5-139-00000-release', versionCode: 605, author: AUTHOR, qqGroup: null },
    runtime: {
      running: true, daemonPid: 1089, daemonProcName: 'ZLoader code', lifecycle: 'active', ksuProtocol: 'unavailable', primaryFramework: 'zygisk_lsposed', umountBackend: 'auto',
      counts: { core: 1, media: 2, app: 26, modules: 2 },
      nonstdDebugfsUmountEnabled: true, nonstdDebugfsUmountHits: 59, debugfsHits: 59, isolatedSkipCount: 7,
      modulesLoaded: 2, modulesSkipped: [{ id: 'zaldsu_fusehide', reason: 'entry PANIC signal=SIGSEGV', reasonKind: 'entry' }],
      sepolicyActiveRules: 0, circuitOpen: false,
      envProbe: { kernel: '6.1.141-android16', root_mode: 'FinaSU', compat_tier: 'KMI 6.1', support_32: 1 },
      debug: { rssKb: 18432, p50Us: 112, p95Us: 340, crashCount: 0, quarantinedCount: 1, skipCount: 14, umountOk: 28 }
    },
    globalUmount: { mode: 'whitelist' },
    umountScope: ['com.example.keep'],
    umountExcludeCount: 2,
    umountExcludeEntries: ['com.example.keep', 'uid:10288'],
    debugVisible: false,
    zygoteBlacklist: [],
    flags: { use_uprobe: false, use_system_linker: false, no_self_unload: false, anon: true },
    modules: [
      { id: 'hma_oss_zygisk', name: 'HMA-OSS Zygisk', category: 'hma', source: 'auto', scopeEntries: ['uid:1000'], preset: ['uid:1000'], presetCount: 1, enabled: true, loadState: 'loaded' },
      { id: 'oh_my_keymint', name: 'CustomMyKeymint', category: 'tee', source: 'manual', scopeEntries: ['com.oplus.engineermode'] },
      { id: 'zaldsu_fusehide', name: 'ZALDSu FuseHide Bridge', category: 'fusehide', source: 'manual', scopeEntries: ['com.android.providers.media.module', 'com.google.android.providers.media.module'], loadState: 'failed', reason: 'entry PANIC signal=SIGSEGV', signal: 'SIGSEGV', reasonKind: 'entry', hits: ['core_system:system_server'] }
    ],
    apps: [
      { pkg: 'com.android.providers.media.module', uid: 10275, label: 'Media Storage', isSystem: true },
      { pkg: 'com.google.android.providers.media.module', uid: 10276, label: 'Google Media Storage', isSystem: true },
      { pkg: 'com.oplus.engineermode', uid: 1000, label: 'Engineering Mode', isSystem: true },
      { pkg: 'ai.x.grok', uid: 10393, label: 'Grok', isSystem: false },
      { pkg: 'ai.x.grok.bot', uid: 10330, label: 'Grok Bot', isSystem: false },
      { pkg: 'bin.mt.plus.canary', uid: 10319, label: 'MT Manager', isSystem: false },
      { pkg: 'com.tencent.mm', uid: 10288, label: 'WeChat', isSystem: false },
      { pkg: 'com.coolapk.market', uid: 10312, label: 'CoolApk', isSystem: false },
      { pkg: 'com.termux', uid: 10341, label: 'Termux', isSystem: false },
      { pkg: 'android.ext.services', uid: 10190, label: 'Android Extension Services', isSystem: true }
    ]
  };

  const demoCount = 420;
  const exampleLabels = ['Atlas', 'Beacon', 'Calendar', 'Daybook', 'Echo', 'Field Notes', 'Gallery', 'Harbor', 'Iris', 'Journal', 'Kepler', 'Library', 'Maps', 'Notepad', 'Orchid', 'Photos', 'Quartz', 'Radio', 'Sketch', 'Timer', 'Uplink', 'Vault', 'Weather', 'Yellow', 'Zenith'];
  for(let n=MOCK_DATA.apps.length+1;n<=demoCount;n++){
    const label = exampleLabels[(n-1) % exampleLabels.length];
    const seq = String(n).padStart(3,'0');
    MOCK_DATA.apps.push({pkg:'org.example.'+label.toLowerCase().replaceAll(' ','')+(n%25===0?'.overlay.app':'.app')+seq,
      label:label+' '+seq,uid:20000+n,isSystem:n%5===0});
  }
