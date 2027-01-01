/* In-memory interactions for the Vega 131 visual edition. */
const $ = s => document.querySelector(s);
const $$ = s => Array.from(document.querySelectorAll(s));
const clone = value => JSON.parse(JSON.stringify(value));
const tabMap = [
  ['overview', SVG.home, 'tab_ov'],
  ['scope', SVG.scope, 'tab_sc'],
  ['tools', SVG.tools, 'tab_tl'],
  ['settings', SVG.settings, 'tab_st']
];
const uiLabels = {
  refresh:['\u5237\u65b0','\u91cd\u65b0\u6574\u7406','Refresh','\u66f4\u65b0'],
  back:['\u8fd4\u56de','\u8fd4\u56de','Back','\u623b\u308b'],
  tabbar:['\u4e3b\u5bfc\u822a','\u4e3b\u5c0e\u89bd','Main navigation','\u30e1\u30a4\u30f3\u30ca\u30d3\u30b2\u30fc\u30b7\u30e7\u30f3'],
  after:['\u5df2\u66f4\u65b0\u672c\u9875','\u5df2\u66f4\u65b0\u672c\u9801','Updated','\u66f4\u65b0\u3057\u307e\u3057\u305f'],
  note:['\u672a\u4fdd\u5b58\u7684\u52fe\u9009\u66f4\u6539\u5c06\u88ab\u4e22\u5f03\u3002','\u672a\u5132\u5b58\u7684\u52fe\u9078\u66f4\u6539\u5c07\u88ab\u4e22\u68c4\u3002','Unsaved selection changes will be discarded.','\u672a\u4fdd\u5b58\u306e\u9078\u629e\u5909\u66f4\u306f\u7834\u68c4\u3055\u308c\u307e\u3059\u3002'],
  discard:['\u653e\u5f03\u672a\u4fdd\u5b58\u7684\u52fe\u9009\uff1f','\u653e\u68c4\u672a\u5132\u5b58\u7684\u52fe\u9078\uff1f','Discard unsaved selections?','\u672a\u4fdd\u5b58の\u9078\u629eを\u7834\u68c4しますか\uff1f'],
  copied:['\u5df2\u590d\u5236','\u5df2\u8907\u88fd','Copied','\u30b3\u30d4\u30fc\u3057\u307e\u3057\u305f'],
  copyManually:['\u957f\u6309\u6587\u672c\u5373\u53ef\u590d\u5236','\u9577\u6309\u6587\u5b57\u5373\u53ef\u8907\u88fd','Press and hold to copy','\u9577\u62bc\u3057\u3067\u30b3\u30d4\u30fc\u3067\u304d\u307e\u3059']
};
function label(key){
  const i=['zh-CN','zh-TW','en','ja'].indexOf(state.lang);
  return uiLabels[key]?.[i]||uiLabels[key]?.[0]||key;
}
function notify(key){
  paintToast(label(key),'ok','');
}
function clearFeedback(){
  clearTimeout(toastTimer);
  $('#toast').classList.remove('show');
  $('#toast-msg').textContent='';
}


const root=document.getElementById('root');
let backup=null,editorCursor=null,editorBack=null,confirmFn=null,searchTimer=null;
const positions={};
const modal=document.createElement('dialog');
modal.className='vega-dialog';
modal.setAttribute('aria-labelledby','vega-dialog-heading');
document.body.appendChild(modal);
function closeModal(){modal.close();confirmFn=null}
function ask(title,body,action=null,accept=tr('btn_confirm')){
  if(modal.open)closeModal();
  clearFeedback();
  confirmFn=action;
  modal.innerHTML='<h2 id="vega-dialog-heading">'+esc(title)+'</h2><div class="vega-dialog-text">'+esc(body)+'</div>'+
    '<div class="vega-dialog-row"><button data-act="dismiss" class="zv-btn">'+esc(action?tr('btn_cancel'):tr('btn_confirm'))+'</button>'+
    (action?'<button class="zv-btn pri" data-act="accept">'+esc(accept)+'</button>':'')+'</div>';
  modal.showModal();
}
function openDiagModal(text){
  if(modal.open)closeModal();
  clearFeedback();
  confirmFn=null;
  modal.innerHTML='<h2 id="vega-dialog-heading">'+esc(tr('diag_modal_title'))+'</h2>'+
    '<pre class="zv-diag-pre" id="diagModalPre">'+esc(text)+'</pre>'+
    '<div class="vega-dialog-row"><button data-act="dismiss" class="zv-btn" type="button">'+esc(tr('btn_confirm'))+'</button>'+
    '<button class="zv-btn pri" data-act="copy-diag" type="button">'+esc(tr('btn_copy_diag'))+'</button></div>';
  modal.showModal();
}
modal.addEventListener('cancel',()=>{confirmFn=null});
modal.addEventListener('click',event=>{
  if(event.target!==modal)return;
  const r=modal.getBoundingClientRect();
  if(event.clientX<r.left||event.clientX>r.right||event.clientY<r.top||event.clientY>r.bottom)closeModal();
});
function refreshLook(){
  const bar=$('meta[name="theme-color"]');
  bar.content=getComputedStyle(document.documentElement).getPropertyValue('--vh-page').trim()||bar.content;
}
function fromMemory(){
  if(!Object.hasOwn(I18N,state.lang))state.lang='zh-CN';
  if(!['dark','light','system'].includes(state.theme))state.theme='dark';
  if(!UI_THEMES.some(([id])=>state.ui===id))state.ui='miuix';
}
function accessibleUI(){
  $$('.zv-switch').forEach(btn=>{
    btn.setAttribute('role','switch');
    const title=btn.closest('.zv-row-item,.zv-mod-card')?.querySelector('.zv-row-txt b,.zv-mod-name');
    if(title)btn.setAttribute('aria-label',title.textContent);
  });
  $$('.zv-seg-btn,.zv-chip').forEach(el=>el.setAttribute('aria-pressed',String(el.classList.contains('on'))));
  $$('.zv-lang-grid button').forEach(el=>el.setAttribute('aria-pressed',String(el.classList.contains('pri'))));
  $$('input[placeholder]').forEach(el=>el.setAttribute('aria-label',el.getAttribute('placeholder')));
  $$('.zv-app-row').forEach(b=>{
    b.setAttribute('aria-pressed',String(b.classList.contains('on')));
    if(b.classList.contains('disabled'))b.disabled=true;
  });
}
function paintTab(tab){
  const modCount=(state.data.modules||[]).length;
  const tabs=tabMap.map(t=>{
    const id=t[0], glyph=t[1], key=t[2];
    const badge=id==='scope'?'<span class="nova-number"'+(modCount===0?' hidden':'')+'>'+modCount+'</span>':'';
    const active=id===tab;
    return '<button type="button" class="zv-tab'+(active?' on':'')+'" data-act="tab" data-tab="' + t[0] + '"'+(active?' aria-current="page"':'')+'>'+
      '<span class="ico" aria-hidden="true">'+glyph+'</span><span class="nav-label">'+esc(tr(key))+'</span>'+badge+'</button>';
  }).join('');
  return '<div class="zv-tabs-wrap"><div class="nova-rail-head">'+vegaBrand()+'</div><nav class="zv-tabs" aria-label="'+esc(label('tabbar'))+'">'+tabs+'</nav>'+
    '<div class="nova-rail-foot">'+esc(state.data.meta.version)+'</div></div>';
}
function bumpRev(){ state.rev = (state.rev || 0) + 1; }
function paneBody(tab){
  return tab === 'overview' ? renderOverview()
    : tab === 'scope' ? renderModules()
    : tab === 'tools' ? renderTools()
    : renderSettings();
}
function buildShell(){
  root.innerHTML='<div class="zv-shell" data-lang="'+esc(state.lang)+'">'+renderTopBar()+
    '<main id="main" class="zv-main" data-page="'+state.tab+'">'+
      ['overview','scope','tools','settings'].map(function(t){return '<div class="zv-pane" data-pane="'+t+'" hidden></div>';}).join('')+
      '<div class="zv-footer">ZLoader-Vega · '+esc(state.data.meta.version)+'</div></main>'+
    paintTab(state.tab)+'</div>';
}
function syncChromeMeta(){
  const ver=state.data&&state.data.meta&&state.data.meta.version?String(state.data.meta.version):'';
  const modCount=(state.data&&Array.isArray(state.data.modules))?state.data.modules.length:0;
  $$('.zv-footer').forEach(function(el){el.textContent='ZLoader-Vega · '+ver});
  $$('.nova-rail-foot').forEach(function(el){el.textContent=ver});
  $$('.zv-tab .nova-number').forEach(function(el){el.textContent=String(modCount);el.hidden=modCount===0});
}
function syncTabChrome(route){
  const shell=root.querySelector('.zv-shell'); if(!shell)return;
  const main=shell.querySelector('#main'); if(main)main.dataset.page=state.tab;
  const titleEl=shell.querySelector('.zv-page-title'); if(titleEl)titleEl.innerHTML=vegaHead(tr(route[2]));
  $$('.zv-tab').forEach(function(btn){
    const active=btn.dataset.tab===state.tab;
    btn.classList.toggle('on',active);
    if(active)btn.setAttribute('aria-current','page'); else btn.removeAttribute('aria-current');
  });
  syncChromeMeta();
}
function ensurePane(tab){
  const main=root.querySelector('#main'); if(!main)return null;
  const pane=main.querySelector('.zv-pane[data-pane="'+tab+'"]'); if(!pane)return null;
  const rev=String(state.rev||0)+':'+state.lang+':'+state.ui;
  if(pane.dataset.rev!==rev||pane.dataset.ready!=='1'){
    pane.innerHTML=paneBody(tab);
    pane.dataset.rev=rev; pane.dataset.ready='1';
  }
  return pane;
}
function render(){
  var next = arguments[0] || state.tab, settings = arguments[1] || {};
  clearFeedback();
  const previous=state.tab;
  const main=$('.zv-main');
  if(main)positions[previous]=main.scrollTop;
  const scrollBefore=$('.zv-editor-body')?.scrollTop||0;
  const controlsBefore=$('.nova-editor-controls')?.scrollTop||0;
  const focusBefore=document.activeElement;
  const focusId=focusBefore?.id;
  const buttonIndex=focusBefore?.matches('button')?$$('#root button').indexOf(focusBefore):-1;
  const route=tabMap.find(item=>item[0]===next)||tabMap[0];
  state.tab=route[0];
  applyTheme();
  const edit=!!(state.editingModId||state.editingUmount);
  const exp=!!state.expOpen;
  if(edit||exp){
    const body=paneBody(state.tab);
    root.innerHTML='<div class="zv-shell" inert>'+renderTopBar()+
      '<main id="main" class="zv-main" data-page="'+state.tab+'">'+body+
      '<div class="zv-footer">ZLoader-Vega · '+esc(state.data.meta.version)+'</div></main>'+
      paintTab(state.tab)+'</div>'+(exp?renderExperimental():'')+(edit?renderScopeEditor():'');
    document.title=exp ? 'ZLoader-Vega · '+tr('experimental_title') : 'ZLoader-Vega · '+tr(route[2]);
    const content=$('.zv-main');
    if($('#umountExcludeInput'))$('#umountExcludeInput').value=state.exInput||'';
    content.scrollTop=settings.top?0:positions[state.tab]||0;
    if(exp){
      $('.zv-editor-body').scrollTop=0;
      if(settings.open)$('.zv-exp-page .zv-icon-btn')?.focus({preventScroll:true});
    }else{
      $('.zv-editor-body').scrollTop=settings.editorTop?0:scrollBefore;
      $('.nova-editor-controls').scrollTop=controlsBefore;
      if(settings.open)$('.zv-editor-hd button')?.focus({preventScroll:true});
    }
    hydrateAppIcons(root);
    accessibleUI();
    syncChromeMeta();
    refreshLook();
    return;
  }
  let shell=root.querySelector('.zv-shell');
  if(!shell||!root.querySelector('#main .zv-pane')||shell.dataset.lang!==state.lang){
    buildShell();
  }else{
    syncTabChrome(route);
  }
  const target=ensurePane(state.tab);
  syncChromeMeta();
  $$('#main .zv-pane').forEach(function(p){p.hidden=p!==target;});
  document.title='ZLoader-Vega · '+tr(route[2]);
  const content=$('#main');
  if(content)content.scrollTop=settings.top?0:positions[state.tab]||0;
  if(previous!==state.tab&&content)content.classList.add('arrive');
  if(state.tab==='scope'&&$('#umountExcludeInput'))$('#umountExcludeInput').value=state.exInput||'';
  if(settings.focus){
    $(settings.focus)?.focus({preventScroll:true});
  }else if(previous===state.tab&&!settings.open){
    const targetEl=(focusId&&document.getElementById(focusId))||$$('#root button')[buttonIndex];
    if(targetEl&&!targetEl.closest('[hidden]')&&targetEl.dataset.act===focusBefore?.dataset.act)targetEl.focus({preventScroll:true});
  }
  hydrateAppIcons(target||root);
  accessibleUI();
  refreshLook();
}
function applySetting(key,value){
  state[key]=value;
  if(key==='ui')savePref('zl.ui',value);
  else if(key==='theme')savePref('zl.theme',value);
  else if(key==='lang')savePref('zl.lang',value);
  else if(key==='debug')savePref('zl.debug',value);
  render('settings',key==='ui'?{focus:'#look-'+value}:{});
}
function setLang(code){
  if(!Object.prototype.hasOwnProperty.call(I18N,code))return;
  state.lang=code; state.langMenuOpen=false; savePref('zl.lang',code);
  toastKey('toast_lang_switched',[],'ok','toast_reason_ok');
  applyI18n(); render(state.tab);
}
function jump(selector){
  $(selector)?.scrollIntoView({block:'start',behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth'});
}
async function copyText(text){
  try {await navigator.clipboard.writeText(text);notify('copied')}
  catch {ask(label('copyManually'),text)}
}
function openEditor(el){
  clearTimeout(searchTimer);
  const mod=state.data.modules.find(m=>m.id===el.dataset.id);
  if(!mod&&el.dataset.act!=='open-umount')return;
  editorBack=el.dataset.act==='open-umount'?'[data-act="open-umount"]':'[data-act="open-scope"][data-id="'+mod.id+'"]';
  editorCursor=(mod?mod.scopeEntries:state.data.umountScope).slice();
  Object.assign(state,{draftEntries:editorCursor.slice(),editingModId:mod?mod.id:null,editingUmount:!mod,appListLimit:200,appFilter:'all',appOnlySelected:false,hideOverlay:false,appQuery:''});
  render(state.tab,{open:true,editorTop:true});
  try{history.pushState({vegaPane:'list'},'')}catch{}
}
function openExperimental(){
  state.expOpen=true;
  render(state.tab,{open:true});
}
function closeExperimental(){
  if(!state.expOpen)return;
  state.expOpen=false;
  render(state.tab,{focus:'[data-act="open-experimental"]'});
}
function leaveEditor(keep,fromHistory=false){
  function finish(){
    const mod=state.data.modules.find(m=>m.id===state.editingModId);
    if(keep){
      if(mod)mod.scopeEntries=state.draftEntries.slice();
      else state.data.umountScope=state.draftEntries.slice();
    }
    state.editingModId=null;state.editingUmount=false;
    render(state.tab,{focus:editorBack});
    if(!fromHistory&&history.state?.vegaPane==='list')history.back();
    if(keep)notify('after');
  }
  if(!keep&&JSON.stringify(state.draftEntries)!==JSON.stringify(editorCursor)){
    if(fromHistory)try{history.pushState({vegaPane:'list'},'');fromHistory=false}catch{}
    ask(label('discard'),label('note'),finish);
  }else finish();
}


function paintEditor(reset=false){
  clearTimeout(searchTimer);
  render(state.tab,{editorTop:reset});
}
function moduleFor(id){return state.data.modules.find(item=>item.id===id)}
function currentEditor(){return moduleFor(state.editingModId)}
function selectApp(entry,button){
  if(button.disabled||button.classList.contains('disabled'))return;
  const all=state.draftEntries;
  const index=all.indexOf(entry);
  if(index===-1)all.push(entry);
  else all.splice(index,1);
  if(state.appOnlySelected||state.appFilter==='selected'||!state.data.apps.some(a=>a.pkg===entry)){
    updateScopeList();accessibleUI();
  }else{
    const checked=index===-1;
    button.classList.toggle('on',checked);
    button.setAttribute('aria-pressed',String(checked));
    button.querySelector('.zv-check').textContent=checked?'✓':'';
  }
  countSelection();
}
function countSelection(){
  const total=fmt('selected_count',[state.draftEntries.length]);
  const mod=currentEditor();
  const sub=$('.zv-editor-title small');
  if(sub)sub.textContent=(mod?mod.id:tr('um_title'))+' · '+total;
  const meta=$('#zv-match-count');
  if(meta)meta.textContent=(getFilteredApps().length+getFilteredCustomEntries().length)+' / '+scopeTotalCount()+' · '+total;
}
function selectVisible(){
  const entries=new Set(state.draftEntries);
  const overlap=state.editingUmount?activeBindings():{};
  for(const a of getFilteredApps()){
    if(state.editingUmount&&(isProtectedPkg(a.pkg)||overlap[a.pkg]?.length))continue;
    if(!isAppSelected(a))entries.add(a.pkg);
  }
  state.draftEntries=[...entries];paintEditor();
}
function textFilter(){
  state.appListLimit=200;
  updateScopeList();countSelection();accessibleUI();
  $('.zv-editor-body').scrollTop=0;
}
async function scopeActions(el){
  const d=el.dataset, act=d.act;
  switch(act){
    case 'close-scope': return leaveEditor(false);
    case 'save-scope': return runBusy('save-scope', el, async function(){
      if(state.editingUmount){
        if(!state.isMock){
          var upayload=JSON.stringify({entries:state.draftEntries}).replace(/'/g,'');
          var ur=await callApi("set-umount-scope '"+upayload+"'");
          var uj=safeParse((ur&&ur.out)||'',null);
          if(ur&&ur.code!==0&&ur.code!==-1){toastApiError(ur);return;}
          if(uj&&uj.ok===false){toastApiError(ur);return;}
        }
        state.data.umountScope=state.draftEntries.slice();
        state.editingUmount=false; state.editingModId=null;
        bumpRev();
        toastKey('toast_umount_saved',[],'ok','toast_reason_ok');
        render(state.tab,{focus:editorBack});
        if(history.state?.vegaPane==='list')history.back();
        return;
      }
      var mod=state.data.modules.find(function(x){return x.id===state.editingModId;});
      if(!mod)return;
      if(!state.isMock){
        var payload=JSON.stringify({entries:state.draftEntries}).replace(/'/g,'');
        var sr=await callApi('set-scope ' + mod.id + " '" + payload + "'");
        var sj=safeParse((sr&&sr.out)||'',null);
        if(sj&&sj.ok===false){toastApiError(sr);return;}
      }
      mod.scopeEntries=state.draftEntries.slice();
      state.editingModId=null; state.editingUmount=false;
      bumpRev();
      toastKey('toast_scope_saved',[],'ok','toast_reason_ok');
      render(state.tab,{focus:editorBack});
      if(history.state?.vegaPane==='list')history.back();
    });
    case 'clear-search':
      state.appQuery='';
      var si=document.getElementById('zv-search');
      if(si){si.value='';si.focus();}
      updateScopeList(); countSelection(); return;
    case 'clear-scope': state.draftEntries=[]; return paintEditor();
    case 'apply-preset': {
      var pm=currentEditor();
      if(!pm||!pm.preset||!pm.preset.length){toastKey('toast_no_preset',[],'warn','toast_reason_failed');return;}
      state.draftEntries=pm.preset.slice(); toastKey('toast_preset_applied',[],'ok','toast_reason_ok'); return paintEditor();
    }
    case 'filter':
      state.appFilter=d.val;state.appOnlySelected=state.appFilter==='selected';state.appListLimit=200;return paintEditor(true);
    case 'toggle-selected-only':
      state.appOnlySelected=!state.appOnlySelected;
      if(state.appFilter==='selected')state.appFilter='all';
      return paintEditor(true);
    case 'toggle-hide-overlay':state.hideOverlay=!state.hideOverlay;return paintEditor(true);
    case 'load-more-apps':{
      const next=$$('#zv-app-list .zv-app-row').length;
      const y=$('.zv-editor-body').scrollTop;
      state.appListLimit+=200;updateScopeList();accessibleUI();
      $('.zv-editor-body').scrollTop=y;
      $$('#zv-app-list .zv-app-row')[next]?.focus({preventScroll:true});
      return;
    }
    case 'select-filtered': {
      var added=0, bindings=state.editingUmount?activeBindings():{};
      getFilteredApps().forEach(function(a){
        if(state.editingUmount&&(isProtectedPkg(a.pkg)||(bindings[a.pkg]||[]).length))return;
        if(!isAppSelected(a)){ state.draftEntries.push(a.pkg); added++; }
      });
      toastKey('toast_added_filtered',[added],'ok','toast_reason_ok');
      paintEditor(); return;
    }
    case 'toggle-entry': {
      var entry=d.entry;
      if(state.editingUmount){
        if(isProtectedPkg(entry)){toastKey('toast_umount_protected',[entry],'warn','toast_reason_failed');return;}
        var b=activeBindings()[entry]||[];
        if(b.length){toastKey('toast_umount_conflict',[entry,b.join(', ')],'warn','toast_reason_failed');return;}
      }
      return selectApp(entry,el);
    }
  }
}
function uiAction(el){
  const d=el.dataset;
  const act=d.act;
  if(act==='dismiss')return closeModal();
  if(act==='accept'){const fn=confirmFn;closeModal();fn?.();return}
  if($('#scope-editor'))return scopeActions(el);
  tryHaptic(10);
  switch(act){
    case 'tab':state.tab = el.dataset.tab; render(); break;
    case 'refresh':
      return runBusy(act,el,async function(){
        const spin=el.querySelector('svg');
        if(spin&&!matchMedia('(prefers-reduced-motion: reduce)').matches)spin.animate([{transform:'rotate(0)'},{transform:'rotate(360deg)'}],{duration:425,easing:'ease-out'});
        if(state.isMock){
          toastKey('toast_demo_refresh',[],'ok','toast_reason_ok');
          return;
        }
        await refreshData();
      });
    case 'goto-umount-config':{
      state.tab='scope'; render('scope');
      var umCardEl=document.getElementById('umountConfigCard');
      if(umCardEl){
        umCardEl.classList.add('zv-flash');
        try { umCardEl.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
        catch(_){ try{umCardEl.scrollIntoView();}catch(__){} }
        setTimeout(function () { umCardEl.classList.remove('zv-flash'); }, 1800);
      }
      return;
    }
    case 'toggle-health-detail':
      state.healthOpen=!state.healthOpen;
      $('#healthDetailGrid').hidden=!state.healthOpen;
      el.setAttribute('aria-expanded',String(state.healthOpen));
      el.querySelector('.health-tap-hint').textContent=healthHint();return;
    case 'clean-debugfs':
      return runBusy('clean-debugfs',el,async function(){
        if(state.isMock){state.data.runtime.debugfsHits=0;bumpRev();toastKey('toast_debugfs_cleaned',[0],'ok','toast_reason_ok');render();return;}
        var cres=await execCmd('ZLOADER_VARDIR=' + VARDIR + ' ' + BIN + ' --clean-debugfs-now');
        var co=safeParse((cres&&cres.out)||'',null);
        if(resOutcome(cres)!=='ok'||(co&&co.ok===false)){toastResult(cres,'toast_debugfs_cleaned');return;}
        var hits=Number((co&&(co.hits!=null?co.hits:co.isolated))||0)||0;
        await refreshData();
        toastKey('toast_debugfs_cleaned',[hits],'ok','toast_reason_ok');
      });
    case 'clear-circuit':
      return runBusy('clear-circuit',el,async function(){
        if(state.isMock){state.data.runtime.circuitOpen=false;if(state.data.runtime.debug)state.data.runtime.debug.crashCount=0;bumpRev();toastKey('toast_circuit_reset',[],'ok','toast_reason_ok');render();return;}
        var ccres=await execCmd('ZLOADER_VARDIR=' + VARDIR + ' ' + BIN + ' --clear-circuit');
        var cco=safeParse((ccres&&ccres.out)||'',null);
        if(resOutcome(ccres)!=='ok'||(cco&&cco.ok===false)){toastResult(ccres,'toast_circuit_reset');return;}
        await refreshData();
        toastKey('toast_circuit_reset',[],'ok','toast_reason_ok');
      });
    case 'ui-toggle':return toggleThemeDropdown();
    case 'ui-theme':
      toggleThemeDropdown(false);
      state.ui=d.value;
      if(UI_THEMES.every(function(x){return x[0]!==state.ui;}))state.ui='fluent';
      savePref('zl.ui',state.ui); applyTheme(); render('settings',{focus:'#look-'+state.ui}); return;
    case 'theme':
      state.theme=d.val; savePref('zl.theme',state.theme); render('settings'); return;
    case 'lang':return setLang(d.val);
    case 'toggle-lang-menu':{
      var lmEl=document.getElementById('langMenu');
      if(!lmEl)return;
      state.langMenuOpen=!state.langMenuOpen;
      lmEl.hidden=!state.langMenuOpen;
      el.setAttribute('aria-expanded',String(state.langMenuOpen));
      return;
    }
    case 'copy':return copyText(d.val);
    case 'copy-diag':if(state.diagPreview)copyText(state.diagPreview,tr('diag_title'));return;
    case 'open-qq':
      return runBusy('open-qq',el,async function(){
        var uri='mqqapi://card/show_pslcard?src_type=internal&version=1&uin='+QQ_GROUP+'&card_type=group&source=qrcode';
        if(!state.isMock)await execCmd("am start -a android.intent.action.VIEW -d '"+uri+"'");
        copyText(QQ_GROUP);
      });
    case 'open-repo':
      return runBusy('open-repo',el,async function(){
        var u='ht' + 'tps://github.com/wangxin3531/ZLoader-Vega';
        if(!state.isMock){var ores=await execCmd("am start -a android.intent.action.VIEW -d '"+u+"'");toastResult(ores,'toast_repo_open');}
        else toastKey('toast_repo_open',[],'ok','toast_reason_ok');
      });
    case 'open-scope':
    case 'open-umount':return openEditor(el);
    case 'open-experimental':return openExperimental();
    case 'close-experimental':return closeExperimental();
    case 'toggle-xp':
      state.showXpFramework=!state.showXpFramework;
      savePref('zl.showxp', state.showXpFramework ? '1' : '0');
      bumpRev();
      toastKey('toast_flag',[tr('exp_xp_title'),tr(state.showXpFramework?'toast_enabled':'toast_disabled')],'ok','toast_reason_ok');
      render(); return;
    case 'toggle-mod':{
      var mid=d.modId;
      var nowOn=el.getAttribute('aria-checked')==='true'; var nextOn=!nowOn;
      return runBusy('toggle-mod-'+mid,el,async function(){
        if(!mid)return;
        if(state.isMock){var tm=moduleFor(mid);if(tm){tm.enabled=nextOn;tm.disabled=!nextOn;}bumpRev();toastKey('toast_mod_toggled',[],'ok','toast_reason_ok');render();return;}
        var mres=await execCmd('ZLOADER_VARDIR=' + VARDIR + ' ' + BIN + ' --module-toggle ' + mid + ' ' + (nextOn?'1':'0'));
        var mo=safeParse((mres&&mres.out)||'',null);
        if(resOutcome(mres)!=='ok'||(mo&&mo.ok===false)){toastResult(mres,'toast_mod_toggled');return;}
        await refreshData(); toastKey('toast_mod_toggled',[],'ok','toast_reason_ok');
      });
    }
    case 'toggle-flag':
      return runBusy('toggle-flag-'+d.key,el,async function(){
        var k=d.key;
        if(k==='debugVisible'){
          state.debugVisible = !state.debugVisible; savePref('zl.debug', state.debugVisible ? '1' : '0');
          toastKey(state.debugVisible?'toast_debug_on':'toast_debug_off',[],'ok','toast_reason_ok');
          bumpRev();
        }else{
          state.data.flags[k]=!state.data.flags[k];
          var fres=state.isMock?null:await callApi('set-flag ' + k + ' ' + (state.data.flags[k]?'on':'off'));
          var fo=fres?resOutcome(fres):'ok';
          toastKey('toast_flag',[tr('flag_'+k),tr(state.data.flags[k]?'toast_enabled':'toast_disabled')],outcomeKind(fo),outcomeReason(fo));
          bumpRev();
        }
        render();
      });
    case 'toggle-zblack':
      return runBusy('toggle-zblack-'+d.name,el,async function(){
        var zn=d.name; var zl=state.data.zygoteBlacklist||(state.data.zygoteBlacklist=[]);
        var zi=zl.indexOf(zn); if(zi>=0)zl.splice(zi,1); else zl.push(zn);
        var zres=state.isMock?null:await callApi('set-zygote-blacklist ' + zn + ' ' + (zi<0?'on':'off'));
        var zo=zres?resOutcome(zres):'ok';
        toastKey('toast_zblack',[zn,tr(zi<0?'toast_enabled':'toast_disabled')],outcomeKind(zo),outcomeReason(zo));
        bumpRev();
        render();
      });
    case 'run-dry-run':{
      var duEl=document.getElementById('dryRunUid'), dpEl=document.getElementById('dryRunPkg');
      var duVal=String(duEl?duEl.value:(state.dryRunUid||'')).trim();
      var dpVal=String(dpEl?dpEl.value:(state.dryRunPkg||'')).trim();
      state.dryRunUid=duVal; state.dryRunPkg=dpVal;
      if(!duVal||!dpVal){toastKey('dryrun_need_pkg',[],'warn','toast_reason_failed');return;}
      if(!/^[0-9]+$/.test(duVal)){toastKey('dryrun_invalid_uid',[],'warn','toast_reason_failed');return;}
      if(!/^[A-Za-z0-9._-]+$/.test(dpVal)){toastKey('toast_dryrun_err',[],'bad','toast_reason_failed');return;}
      return runBusy('run-dry-run',el,async function(){
        var dres;
        if(state.isMock){
          var uidN=Number(duVal); var iso=(uidN%100000)>=90000;
          var scoped=(state.data.modules||[]).some(function(m){return m.enabled!==false;})&&!iso;
          dres={ok:true,uid:uidN,pkg:dpVal,isolated:iso,should_inject:scoped,will_inject:scoped,will_umount:iso||!scoped,
            matched_modules:scoped?(state.data.modules||[]).filter(function(m){return m.enabled!==false;}).map(function(m){return m.id;}):[],
            reason:iso?'isolated_or_app_zygote_zero_touch':(scoped?'scope_matched':'not_in_scope')};
        }else{
          var dr=await execCmd('ZLOADER_VARDIR=' + VARDIR + ' ' + BIN + ' --dry-run ' + duVal + ' ' + dpVal);
          var dj=safeParse((dr&&dr.out)||'',null);
          if(resOutcome(dr)!=='ok'||!dj||dj.ok===false){
            state.dryRunResult=null; var drBox=document.getElementById('dryRunResult'); if(drBox)drBox.innerHTML='';
            toastKey('toast_dryrun_err',[],'bad','toast_reason_failed'); return;
          }
          dres=dj;
        }
        state.dryRunResult=dres;
        var box=document.getElementById('dryRunResult'); if(box)box.innerHTML=renderDryRunResultHtml(dres);
      });
    }
    case 'umount':
      return runBusy('umount',el,async function(){
        state.data.globalUmount.mode=el.dataset.mode;
        var mres=state.isMock?null:await callApi('set-global-umount ' + el.dataset.mode);
        var mo=mres?resOutcome(mres):'ok';
        var modeKey=el.dataset.mode==='off'?'um_off':el.dataset.mode==='default'?'um_def':'um_wl';
        toastKey('toast_umount_switched',[tr(modeKey)],outcomeKind(mo),outcomeReason(mo));
        bumpRev();
        render();
      });
    case 'set-umount-backend':
      return runBusy('set-umount-backend',el,async function(){
        var nv=d.val; state.data.runtime.umountBackend=nv;
        var bres=state.isMock?null:await callApi('set-umount-backend ' + nv);
        var bo=bres?resOutcome(bres):'ok';
        var nk=nv==='force_ns_cache'?'uback_force_ns':nv==='susfs_only'?'uback_susfs_only':'uback_auto';
        toastKey('toast_uback_switched',[tr(nk)],outcomeKind(bo),outcomeReason(bo));
        bumpRev();
        render();
      });
    case 'toggle-umount-exclude':
      state.excludeOpen=!state.excludeOpen;
      if(state.excludeOpen&&!Array.isArray(state.umountExcludeDraft))state.umountExcludeDraft=(state.data.umountExcludeEntries||[]).slice();
      bumpRev();
      render();
      if(state.excludeOpen)$('#umountExcludeInput')?.focus();
      return;
    case 'add-umount-exclude':{
      var eInp=document.getElementById('umountExcludeInput');
      var evalEntry=String((eInp&&eInp.value)||'').trim();
      if(!/^(uid:[0-9]+|[A-Za-z0-9._]+)$/.test(evalEntry)||evalEntry==='*'||evalEntry==='uid:1000'){
        toastKey('toast_umount_exclude_bad',[],'warn','toast_reason_failed'); return;
      }
      var curExcl=Array.isArray(state.umountExcludeDraft)?state.umountExcludeDraft.slice():(state.data.umountExcludeEntries||[]).slice();
      if(curExcl.indexOf(evalEntry)<0)curExcl.push(evalEntry);
      state.umountExcludeDraft=curExcl; state.exInput=''; bumpRev(); render(); return;
    }
    case 'remove-umount-exclude':{
      var remEntry=d.entry||'';
      var baseExcl=Array.isArray(state.umountExcludeDraft)?state.umountExcludeDraft:(state.data.umountExcludeEntries||[]);
      state.umountExcludeDraft=baseExcl.filter(function(x){return x!==remEntry;}); bumpRev(); render(); return;
    }
    case 'save-umount-exclude':
      return runBusy('save-umount-exclude',el,async function(){
        var draftExcl=Array.isArray(state.umountExcludeDraft)?state.umountExcludeDraft.slice():(state.data.umountExcludeEntries||[]).slice();
        if(state.isMock){state.data.umountExcludeEntries=draftExcl.slice();state.data.umountExcludeCount=draftExcl.length;state.umountExcludeDraft=draftExcl.slice();state.excludeOpen=false;bumpRev();toastKey('toast_umount_exclude_saved',[draftExcl.length],'ok','toast_reason_ok');render();return;}
        var exPayload=JSON.stringify({entries:draftExcl}).replace(/'/g,'');
        var exRes=await callApi("set-umount-exclude '"+exPayload+"'");
        var exObj=safeParse((exRes&&exRes.out)||'',null);
        if(resOutcome(exRes)!=='ok'||(exObj&&exObj.ok===false)){toastResult(exRes,'toast_umount_exclude_saved');return;}
        state.excludeOpen=false;
        await refreshData();
        toastKey('toast_umount_exclude_saved',[Number((exObj&&exObj.count)||draftExcl.length)],'ok','toast_reason_ok');
      });
    case 'clear-umount-exclude':
      return runBusy('clear-umount-exclude',el,async function(){
        if(state.isMock){var mcl=Number(state.data.umountExcludeCount||0)||0;state.data.umountExcludeCount=0;state.data.umountExcludeEntries=[];state.umountExcludeDraft=[];state.excludeOpen=false;bumpRev();toastKey('toast_umount_exclude_cleared',[mcl],'ok','toast_reason_ok');render();return;}
        var cr=await execCmd('ZLOADER_VARDIR=' + VARDIR + ' ' + BIN + ' --clear-umount-exclude');
        var co=safeParse((cr&&cr.out)||'',null);
        if(resOutcome(cr)!=='ok'||(co&&co.ok===false)){toastResult(cr,'toast_umount_exclude_cleared');return;}
        await refreshData(); toastKey('toast_umount_exclude_cleared',[Number((co&&co.cleared)||0)],'ok','toast_reason_ok');
      });
    case 'export-cfg':
      return runBusy('export-cfg',el,async function(){
        var path='/sdcard/Download/zloader-backup.json';
        if(state.isMock){toastKey('toast_cfg_exported',[path],'ok','toast_reason_ok');return;}
        var er=await execCmd('ZLOADER_VARDIR=' + VARDIR + ' ' + BIN + ' --export-config ' + path);
        var eo=safeParse((er&&er.out)||'',null);
        if(resOutcome(er)!=='ok'||(eo&&eo.ok===false)){toastResult(er,'toast_cfg_exported');return;}
        toastKey('toast_cfg_exported',[path],'ok','toast_reason_ok');
      });
    case 'import-cfg':
      return runBusy('import-cfg',el,async function(){
        var path='/sdcard/Download/zloader-backup.json';
        if(state.isMock){toastKey('toast_cfg_imported',[],'ok','toast_reason_ok');return;}
        var ir=await execCmd('ZLOADER_VARDIR=' + VARDIR + ' ' + BIN + ' --import-config ' + path);
        var io=safeParse((ir&&ir.out)||'',null);
        if(resOutcome(ir)!=='ok'||(io&&io.ok===false)){toastResult(ir,'toast_cfg_imported');return;}
        await refreshData(); toastKey('toast_cfg_imported',[],'ok','toast_reason_ok');
      });
    case 'sync-scope':
      return runBusy('sync-scope',el,async function(){
        var sres=state.isMock?{code:0,out:''}:await execCmd(MODDIR + '/bin/zl_scope_sync');
        var so=resOutcome(sres);
        if(so==='ok'){toastKey('toast_scope_sync',[],'ok','toast_reason_ok');if(!state.isMock)await refreshData();}
        else toastResult(sres,'toast_scope_sync');
      });
    case 'soft-reload':
      return runBusy('soft-reload',el,async function(){
        var sres=state.isMock?{code:0,out:''}:await execCmd(MODDIR + '/bin/reload_zloader.sh --soft');
        toastResult(sres,'toast_soft_reload');
      });
    case 'restart-daemon':
      return ask(tr('confirm_restart_daemon_title'),tr('confirm_restart_daemon_desc'),function(){
        return runBusy('confirm-restart-daemon',el,async function(){
          var dres2=state.isMock?{code:0,out:''}:await execCmd('sh /data/adb/modules/zloader_core/bin/reload_zloader.sh');
          var dropped=resOutcome(dres2);
          toastResult(dres2,'toast_restart_daemon');
          if(!state.isMock&&dropped==='ok'&&dres2&&dres2.code===0)await refreshData();
        });
      });
    case 'rotate-logs':
      return runBusy('rotate-logs',el,async function(){
        var rres=state.isMock?{code:0,out:''}:await execCmd('ZLOADER_VARDIR=' + VARDIR + ' ' + BIN + ' --rotate-logs');
        toastResult(rres,'toast_logs_rotated');
      });
    case 'repair-early-boot':
      return runBusy('repair-early-boot',el,async function(){
        if(state.isMock){toastKey('toast_repair_ok',[0],'ok','toast_reason_ok');}
        else{var rp=await callApi('repair-early-boot');var rj=safeParse(rp.out,{});if(rj&&rj.ok)toastKey('toast_repair_ok',[rj.repaired||0],'ok','toast_reason_ok');else toastApiError(rp);}
      });
    case 'banner-diag':
      return runBusy('banner-diag',el,async function(){
        var bres=state.isMock?{code:0,out:'DIAG_SUM|mock\nDIAG_OK|/data/adb/zloader-vector/diag/mock.txt'}:await execCmd('ZLOADER_VARDIR=' + VARDIR + ' ' + BIN + ' --diag');
        var bout=((bres&&(bres.out||bres.err))||'').trim();
        var bok=resOutcome(bres);
        state.diagPreview=(bout||'DIAG_FAIL|no output').slice(-1800);
        if(bok==='ok')toastKey('toast_diag_ok',[],'ok','toast_reason_ok'); else toastResult(bres,'toast_diag_ok');
        openDiagModal(state.diagPreview);
      });
    case 'diag':
      return runBusy('diag',el,async function(){
        var dres=state.isMock?{code:0,out:'DIAG_SUM|mock\nDIAG_OK|/data/adb/zloader-vector/diag/mock.txt'}:await execCmd('ZLOADER_VARDIR=' + VARDIR + ' ' + BIN + ' --diag');
        var dout=((dres&&(dres.out||dres.err))||'').trim();
        var do_=resOutcome(dres);
        state.diagPreview=(dout||'DIAG_FAIL|no output').slice(-1800);
        if(do_==='ok')toastKey('toast_diag_ok',[],'ok','toast_reason_ok'); else toastResult(dres,'toast_diag_ok');
        render(); jump('.zv-diag-pre');
      });
  }
}
document.addEventListener('toggle',event=>{
  const detail=event.target;
  if(!detail.isConnected||detail.nodeName!=='DETAILS')return;
  if(detail.classList.contains('nova-issue'))state.warningOpen=detail.open;
  if(detail.classList.contains('nova-reason')){
    state.openReasons={...state.openReasons,[detail.dataset.index]:detail.open};
  }
},true);
document.addEventListener('click',event=>{
  if(state.langMenuOpen&&!event.target.closest('.zv-lang-wrap')){
    state.langMenuOpen=false;
    const lmEl=document.getElementById('langMenu');
    if(lmEl)lmEl.hidden=true;
    const lbEl=document.querySelector('[data-act="toggle-lang-menu"]');
    if(lbEl)lbEl.setAttribute('aria-expanded','false');
  }
  const button=event.target.closest('[data-act]');
  if(button&&!button.disabled)uiAction(button);
});

document.addEventListener('input', function (ev) {
  if (ev.target && ev.target.id === 'zv-search') {
    state.appQuery = ev.target.value;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(function(){ updateScopeList(); countSelection(); accessibleUI(); }, 140);
  } else if (ev.target && ev.target.id === 'dryRunUid') {
    state.dryRunUid = ev.target.value;
  } else if (ev.target && ev.target.id === 'dryRunPkg') {
    state.dryRunPkg = ev.target.value;
  } else if (ev.target && ev.target.id === 'umountExcludeInput') {
    state.exInput = ev.target.value;
  }
});
window.addEventListener('popstate',()=>{
  if($('#scope-editor'))leaveEditor(false,true);
});
document.addEventListener('keydown', function (ev) {
  if(modal.open||ev.isComposing)return;
  var el=ev.target;
  if(ev.key==='Escape'&&state.langMenuOpen){state.langMenuOpen=false;const lmEl=document.getElementById('langMenu');if(lmEl)lmEl.hidden=true;const lbEl=document.querySelector('[data-act="toggle-lang-menu"]');if(lbEl){lbEl.setAttribute('aria-expanded','false');lbEl.focus();}return;}
  if((ev.key === 'Enter' || ev.key === ' ') && ev.target && ev.target.id === 'healthCard') {
    ev.preventDefault(); ev.target.click(); return;
  } else if((ev.key === 'Enter' || ev.key === ' ') && ev.target && ev.target.classList && ev.target.classList.contains('zv-info-link')) {
    ev.preventDefault(); ev.target.click(); return;
  }
  if(ev.key==='Escape'){ if($('#scope-editor'))leaveEditor(false); else if(state.expOpen)closeExperimental(); return; }
  if(ev.key==='Enter'&&el.id==='umountExcludeInput'){$('[data-act="add-umount-exclude"]')?.click();return}
  if(ev.key==='Enter'&&['dryRunPkg','dryRunUid'].includes(el.id)){var b=$('[data-act="run-dry-run"]');if(b)b.click();return}
  if(['Enter',' '].includes(ev.key)&&el.matches('[role="button"]:not(button)')){
    ev.preventDefault();el.click();return;
  }
  if(el.matches('.nova-option')&&['ArrowLeft','ArrowRight','ArrowDown','ArrowUp','Home','End'].includes(ev.key)){
    ev.preventDefault(); var list=$$('.nova-option'); var columns=getComputedStyle(el.parentElement).gridTemplateColumns.split(' ').length;
    var step={ArrowLeft:-1,ArrowRight:1,ArrowDown:columns,ArrowUp:-columns}[ev.key];
    var index=ev.key==='Home'?0:ev.key==='End'?list.length-1:(list.indexOf(el)+step+list.length)%list.length;
    list[index].focus();return;
  }
  if(el.matches('.zv-tab')&&['ArrowRight','ArrowLeft','ArrowDown','ArrowUp','Home','End'].includes(ev.key)){
    ev.preventDefault(); var tabs=$$('.zv-tab'); var delta=['ArrowRight','ArrowDown'].includes(ev.key)?1:-1;
    var i=ev.key==='Home'?0:ev.key==='End'?tabs.length-1:(tabs.indexOf(el)+delta+tabs.length)%tabs.length;
    tabs[i].focus();
  }
});
applyI18n();
fromMemory();render();
if(!state.isMock)refreshData();
