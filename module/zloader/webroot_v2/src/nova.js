/* Vega — project identity and compact visual hierarchy. */
function vegaLogo(){
  return '<svg class="nova-logo" viewBox="0 0 40 40" aria-hidden="true"><path fill="currentColor" d="M1 8 12 11 21 28 17 36Z" opacity=".7"/><path fill="currentColor" d="m17 36 11-28 11-4-17 31Z"/><path fill="currentColor" d="m19 2 1.9 5.1L26 9l-5.1 1.9L19 16l-1.9-5.1L12 9l5.1-1.9Z"/></svg>';
}
function vegaBrand(){
  return '<span class="nova-brand">'+vegaLogo()+'<span>ZLoader<span class="nova-name">-Vega</span></span></span>';
}
function vegaHead(title){
  return state.tab==='overview'?vegaBrand()+'<span class="nova-wide-title">'+esc(title)+'</span>':esc(title);
}
function novaIcon(name,tone=''){
  return '<i class="nova-mini '+tone+'" aria-hidden="true">'+SVG[name]+'</i>';
}
function novaText(zh,tw,en,ja){
  return ({'zh-CN':zh,'zh-TW':tw,en,ja})[state.lang]||en;
}
function buildSky(){
  const stars=Array.from({length:80},(_,i)=>'<circle cx="'+((i*193.37)%720).toFixed(1)+'" cy="'+((i*i*67.3+i*41)%189).toFixed(1)+'" r="'+[.75,1,1.25,1.6][i%4]+'" opacity="'+(.18+(i*17%70)/100)+'"/>').join('');
  return `<svg class="nova-sky" aria-hidden="true" viewBox="0 0 720 320" preserveAspectRatio="none">
    <defs>
      <linearGradient id="vzSky" x2=".19" y2="1"><stop stop-color="#111c50"/><stop offset=".48" stop-color="#394aa2"/><stop offset=".83" stop-color="#8274d5"/><stop offset="1" stop-color="#fca58e"/></linearGradient>
      <radialGradient id="vzHaze"><stop stop-color="#ffcca9"/><stop offset=".28" stop-color="#ff9b9e" stop-opacity=".85"/><stop offset="1" stop-color="#ed7ab0" stop-opacity="0"/></radialGradient>
      <radialGradient id="vzLight"><stop stop-color="#ecffff"/><stop offset=".18" stop-color="#87cfff" stop-opacity=".7"/><stop offset="1" stop-color="#9ad9ff" stop-opacity="0"/></radialGradient>
      <linearGradient id="vzFade"><stop stop-color="#121b44" stop-opacity=".96"/><stop offset=".4" stop-color="#19295d" stop-opacity=".78"/><stop offset=".79" stop-color="#18296e" stop-opacity="0"/></linearGradient>
      <linearGradient id="vzWater" x2="0" y2="1"><stop stop-color="#f3aec2"/><stop offset=".3" stop-color="#8484cc"/><stop offset="1" stop-color="#243263"/></linearGradient>
      <path id="vzTree" d="m0 0-3 11 2-1-5 10 3-1-5 10h6v5h4v-5h6L3 19l3 1-5-10 2 1Z"/>
    </defs>
    <path fill="url(#vzSky)" d="M0 0h720v320H0z"/>
    <ellipse cx="544" cy="223" rx="232" ry="114" fill="url(#vzHaze)"/>
    <g fill="#fff">${stars}</g>
    <g stroke="#e4f5ff" fill="none">
      <path stroke-opacity=".22" stroke-dasharray="4 6" d="M373 195Q530 -24 768 63"/>
      <path stroke-opacity=".46" stroke-width="1.4" d="m455 121 32-58 57 16 47-34 59 23-21 57-85-46 12 63-101-21Z"/>
      <path d="M350 108 461 34" stroke-opacity=".28" stroke-width="2"/>
    </g>
    <g fill="#fff"><circle cx="455" cy="121" r="2.8"/><circle cx="487" cy="63" r="3.2"/><circle cx="591" cy="45" r="3.4"/><circle cx="650" cy="68" r="2.9"/><circle cx="629" cy="125" r="2.8"/><circle cx="556" cy="142" r="2.5"/><circle cx="350" cy="108" r="2.4"/>
    <circle class="vega-aura" cx="544" cy="79" r="60" fill="url(#vzLight)"/><path d="M544 45Q545 77 573 79 545 80 544 113 543 80 515 79 543 77 544 45Z"/><circle cx="544" cy="79" r="6"/></g>
    <path fill="#7968b6" d="m225 228 68-48 19 6 47-33 72 48 49-16 8 4 37-19 39 27 43-8 72 19 41 8v104H225Z"/>
    <path fill="#5657a5" d="m161 230 47-54 19 12 49-40 40 32 41 9 44-28 44 28 23 10 36 25 40-11 33-28 8 2 60-40 29 12 46-15v163H161Z"/>
    <path fill="#efa9c1" d="m645 147-60 40 20-4 12-9 7 2 5-7 8-1ZM401 161l43 28-18-5-20-9 1 6-19-8Z"/>
    <path fill="#343d85" d="m251 229 20-69 46-33 59 49 14 3 29 31 61 23 91-6 47-44 66-31 36-48v190H251Z"/>
    <path fill="#9292cd" d="m317 127 59 49 15 4-31-4-19-17-1 9-26-19-3-7-12 13Z"/>
    <path fill="url(#vzWater)" d="M245 234h475v86H245z"/>
    <g fill="#ffdfbb" opacity=".74"><path d="m476 235 113 1-82 2 59 4-96-1 54-3Zm32 15 52-1-31 3 25 3-58-3Z"/><path d="M471 260h81l-48 2zM445 269h51l-33 2z"/></g>
    <path fill="#232d68" d="M0 208 174 135l50 28 39-9 65 60 77 16 48 12-114 8 59 24-8 46H0ZM720 135l-28 32-35 9-57 49-57 19 108 1-8 26 77 7Z"/>
    <path fill="#101f48" d="m0 185 179 17 71 34 122 17 101 32-49 5-92 30H0ZM720 184l-54 47-43 1-52 25 53 7-72 19-61 11-72 26h301Z"/>
    <g fill="#101f48">${Array.from({length:35},(_,i)=>{const x=594+(i*37)%146,sz=.35+((i*71)%116)/100;return '<use href="#vzTree" transform="translate('+x+' '+(261-(x-594)*.38-31*sz)+') scale('+sz+')"/>'}).join('')}</g>
    <path fill="url(#vzFade)" d="M0 0h720v320H0Z"/>
  </svg>`;
}

const novaSky=buildSky();
function vegaPanorama(rt){
  return '<section class="nova-banner">'+novaSky+
    '<div class="nova-copy"><span class="nova-engine">'+esc(tr('status_engine'))+'</span>'+
    '<h2><i class="'+(rt.running?'ok':'')+'"></i>'+esc(tr(rt.running?'running':'stopped'))+'</h2>'+
    '<div class="nova-build">'+esc(state.data.meta.version)+'</div><div class="nova-api">Zygisk v1–v5  ·  ZN v4</div></div></section>';
}
function stCard(key,value,dot,sub,cls){
  const m=dot==='ok'?'mint':dot==='warn'?'gold':dot;
  const accent=m==='mint'?'mint':m==='gold'?'gold':m==='blue'?'blue':m==='violet'?'violet':'mint';
  const iconMap={status_ksu:'cpu',status_umount:'unmount',status_anon:'shield',status_modules:'layers'};
  return '<div class="nova-metric '+accent+' '+(cls||'')+'"><div class="metric-top">'+novaIcon(iconMap[key]||'cpu')+'<b>'+esc(tr(key))+'</b></div>'+
    '<strong>'+value+'</strong><small>'+sub+'</small></div>';
}
function vegaGrid(rt,ksuDisplay,ksuKnown,ksuSub,backend,ub,mode,loaded){
  const count=state.data.modules.length;
  const heading=novaText('\u8fd0\u884c\u72b6\u6001','\u57f7\u884c\u72c0\u614b','Runtime','\u7a3c\u50cd\u72b6\u6cc1');
  return '<div class="nova-head"><h2 id="runtime-heading">'+heading+'</h2><span>'+esc(tr(rt.running?'epoll_idle':'stopped'))+'</span></div>'+
    '<section class="nova-grid" aria-labelledby="runtime-heading">'+
      stCard('status_ksu', ksuDisplay, ksuKnown ? 'ok' : 'warn', esc(ksuSub), 'ksu-card')+
      stCard('status_umount',tr(backend),'blue',esc(String(ub).toUpperCase())+' · '+esc(tr(umountModeKey(mode))),'')+
      stCard('status_anon',tr(state.data.flags.anon?'status_on':'status_off'),state.data.flags.anon?'ok':'warn',tr('flag_anon'),'')+
      stCard('status_modules',loaded+' / '+count,'blue',fmt('count_active_modules',[loaded]),'')+
    '</section>';
}

function vegaLooks(){
  const options=UI_THEMES.map(([id,name])=>{
    const selected=state.ui===id;
    return '<button type="button" class="nova-option" id="look-'+id+'" data-act="ui-theme" data-value="'+id+'" aria-pressed="'+selected+'">'+
      '<span class="nova-specimen '+id+'" aria-hidden="true"><i></i><b></b><em></em><em></em></span>'+
      '<span class="nova-look-label">'+esc(name)+'</span><i aria-hidden="true">'+SVG.check+'</i></button>';
  }).join('');
  return '<div class="nova-options" role="group" aria-label="'+esc(tr('st_ui_style'))+'">'+options+'</div>';
}
function problemText(m){
  const pieces=[tr('reason_label')+' · '+(m.reason||'-')];
  if(m.signal&&!String(m.reason||'').includes(m.signal))pieces.push(tr('signal_label')+' · '+m.signal);
  if(m.hits?.length)pieces.push(tr('hits_label')+' · '+m.hits.join(', '));
  return pieces.map(value=>'<span>'+esc(value)+'</span>').join('');
}
function moduleMark(kind){
  const [icon,color]=({hma:['shield','cyan'],tee:['key','violet'],fusehide:['folder','gold'],global:['unmount','blue']})[kind]||['layers','blue'];
  return novaIcon(icon,color);
}
