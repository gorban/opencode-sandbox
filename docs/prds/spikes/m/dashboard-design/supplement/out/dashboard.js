'use strict';
function dashboard({ $, $$, updates, announce, go, onDoc, later, escapers, S }) {

  const page=location.pathname.split('/').pop().split('.')[0], body=document.body, main=$('#main')
  delete updates.dataset.agentHidden
  if(page==='signin'){S.navigate=null;S.restoreView=null;return {}}
  const {plan,companion:c,extensions:ext,crew,hostile}=fixtures, busy=fixtures['v0-busy'],commands=fixtures['command-outcomes']
  function isSecondReviewEntry(){return page==='approvals'&&location.hash==='#local-review'}
  const secondReview=isSecondReviewEntry()
  const entry={workflows:'ship-running','workflow-definition':'idle','workflow-run':'verify-running',approvals:'lease-pending',inbox:'gate-open',start:'idle',sandbox:'ship-running',history:'completed',review:'verify-running',queue:'ship-running',edit:'ship-running'}
  // Filter state is shared by the tree and table, separated by fixture family.
  const defaults=()=>({status:[],worker:'all',show:'all',project:'all',workflow:'all'})
  const s=S.dashboard??={scene:entry[page]||'busy',filters:{busy:defaults(),crew:defaults()},search:{},installed:structuredClone(ext.installed),windows:[],seen:[],turn:0,form:{...commands.start[0].inputs},package:'valid',live:'live',context:'Current files'}
  // Retain only neutral specimen selectors on reload. Outcomes never leave memory.
  const first=!s.loaded
  function applyReloadedScene(){
    if(first&&['inbox','workflow-run'].includes(page)&&history.state?.replacement){
      s.scene='gate-revised';s.reviewed=true
    }
    if(first&&history.state?.superseded&&['approvals','workflow-run'].includes(page)){
      s.scene='restart-changed';s.batchStale=true
    }
  }
  applyReloadedScene()
  s.loaded=true
  s.snapshots??={}
  s.questions??={}
  s.projects??=structuredClone(c.projects)
  s.launched??=[]
  s.orchs??=[]
  s.conversations??={}
  s.resolved??=[]
  s.requests??={}
  s.replies??={}
  s.grantResults??={}
  s.drafts??={}
  s.settings??='Extensions'
  s.project??='crew-demo'
  s.planDrafts??={}
  s.settings=({projects:'Projects',extensions:'Extensions','extension-discovery':'Extensions','extension-preview':'Extensions',access:'Resources and access'})[page]||s.settings
  function applyEntryPanel(){
    if(secondReview)s.scene='idle'
    if(!secondReview&&first&&page==='approvals')s.panel={type:'a',key:s.batchStale?'batch':'lease'}
    if(first&&page==='inbox')s.panel={type:'b',key:'gate'}
    if(s.scene==='busy'&&entry[page]&&!['approvals','inbox','history'].includes(page))s.scene=s.lastCrew||entry[page]
  }
  applyEntryPanel()

  const scene=s.scene, isBusy=scene==='busy', views=crew[scene]?.views||{}, header=views['workspace.header'], lists=views['workflows.list']||{}
  function sceneSandboxes(){
    if(isBusy)return busy.projects.flatMap(p=>p.sandboxes.map(b=>({...b,project:p.label})))
    return views['workspace.tree']?.projects?.flatMap(p=>p.sandboxes.map(b=>({...b,project:p.label.text})))||[]
  }
  const boxes=sceneSandboxes()
  const originalCount=boxes.length
  boxes.push(...s.launched)
  // The recovery example has no sandbox links. Keep its illustrative lanes distinct.
  const runAddress={'run-pl-01':'crew-impl','run-pl-05':'crew-b-impl','run-pl-02':'crew-c-impl','run-pl-04':'crew-d-impl'}
  function participant(b){
    if(!b||b.synthetic||isBusy||!run)return false
    return detail?.links?.some(link=>link.kind==='sandbox'&&link.id===b.id)||!!detail?.lanes?.some(l=>l.target_addr===b.addr)||chosenAddress()===b.addr||(!detail?.links?.length&&runAddress[run.run_id]===b.addr)
  }
  function chosenAddress(){return item?.target_addr}
  const runs=lists.runs||[], run=runs.find(r=>r.run_id===s.run)||runs[0], detail=views['workflow.run:'+run?.run_id], item=Object.entries(views).find(([k])=>k.startsWith('inbox.get:'))?.[1]
  const current=detail?.current_node_ref??0, selected=s.node??current, pending=scene==='lease-pending', gate=scene.startsWith('gate-'), batch=scene.startsWith('restart-'), decision=scene==='decision-open'
  const laneIndex=boxes.findIndex(b=>participant(b))
  function filterFamily(){return isBusy?'busy':'crew'}
  const filter=s.filters[filterFamily()]
  const path=(name)=>new URL(name+'.html',location.href).pathname
  // History only keeps a local numeric slot. Store view state separately from decisions.
  const keys='startFrom startMode project copy defs node inspect run which child side sandboxTab blockThread panel settings chooser package inspectPkg removing search query edit editTarget scope busyBrowser origin folder scoped expanded projectMode projectThread localTarget threadIndex captureQuery definitionOpen metricTab metricScope tuning tuneScope surfaceFilter telemetryBox nativeTab planningView policyProject accountIndex chart cell startSeq'.split(' ')
  const selector='a,button,input,summary,select,textarea,[tabindex]'
  const describe=el=>el&&el!==body?{id:el.id,text:el.getAttribute('aria-label')||el.innerText,index:$$(selector).indexOf(el)}:null
  function remember(el=document.activeElement){
    const prev=s.snapshots[history.state?.slot]
    const inMenu=el?.closest('#views,#profile-menu,.owner')
    const snap={page,scene,opener:s.panelFrom,nav:side.classList.contains('is-open'),folds:$$('.tree [aria-expanded]').map(e=>e.getAttribute('aria-expanded')),filters:structuredClone(s.filters),fields:Object.fromEntries(keys.map(k=>[k,structuredClone(s[k])])),anchor:describe(rememberAnchor(inMenu,el)),
      scroll:$$('.main,.side__scroll,.thread-scroll,.drawer__body,.writer-scroll,.inspector').map(m=>[m.classList[0],m.scrollTop]),
      toggles:$$('[data-toggle][aria-expanded=true]').map(b=>b.getAttribute('aria-controls')),
      details:$$('main details').map(d=>d.open),tab:$('.tab[aria-selected=true]')?.id}
    if(inMenu&&prev?.anchor&&prev.page===page&&prev.anchor.id?.startsWith('node-'))snap.anchor=prev.anchor
    s.snapshots[history.state?.slot]=snap
    return snap
  }
  // A menu click anchors on the selected node, or on the control that reopens the menu.
  function rememberAnchor(inMenu,el){
    if(!inMenu)return el
    return $('#node-'+selected)||(side.classList.contains('is-open')?$('#nav-toggle'):$('#view'))
  }
  function installClickRecorder(){
    if(S.record)body.removeEventListener('click',S.record,true)
    S.record=record
    body.addEventListener('click',record,true)
  }
  installClickRecorder()
  function record(e){
    if(!body.contains(main)){body.removeEventListener('click',record,true);return}
    const el=e.target.closest('button,a,summary')
    if(el)remember(el)
  }
  function revisit(snap,push=true){
    if(!snap)return false
    // Returning can restore the location, never an expired approval or stale grant.
    const same=snap.scene===s.scene||s.scene==='lease-pending'&&snap.scene==='idle'&&snap.page==='start'
    if(revisitKeepsView(snap,same)){
      restoreSnapshotState(snap,same)
    }else{
      s.panel=null;s.node=null;s.run=null;s.origin=null
    }
    if(s.panel?.key==='lease'&&s.scene!=='lease-pending')s.panel=null
    s.panelFrom=s.panel?snap.opener:null
    if(s.panel?.key==='gate'&&s.resolution)s.panel.key='receipt'
    s.restore=snap;s.focus='';s.restoreControl=''
    go(path(snap.page),push)
    return true
  }
  function revisitKeepsView(snap,same){
    return same||snap.page==='browser'&&s.scene==='verify-running'||snap.scene==='busy'||s.scene==='busy'&&snap.scene===s.lastCrew
  }
  function restoreSnapshotState(snap,same){
    if(!(same&&s.scene==='lease-pending'))s.scene=snap.scene
    Object.assign(s,structuredClone(snap.fields))
    const key=snapshotConversationKey(snap.page)
    if(key&&s.conversations[key])s.conversations[key].current=s.threadIndex||0
    s.filters=structuredClone(snap.filters)
  }
  function snapshotConversationKey(snapPage){
    if(snapPage==='orchestrator')return 'root'
    if(snapPage==='project-thread'&&!s.localTarget)return 'project/'+s.projectThread
    return null
  }
  S.recall=slot=>revisit(s.snapshots[slot],false)
  S.restoreView=()=>{
    const mark=s.restore;s.restore=null
    if(!mark||mark.page!==page)return
    restoreViewChrome(mark)
    restoreViewDisclosures(mark)
    restoreViewFocus(mark)
  }
  function restoreViewChrome(mark){
    if(mark.anchor?.id?.startsWith('acct-link-')&&$('#usage-toggle')?.offsetWidth)$('#usage-toggle').click()
    if(mark.nav&&(mark.anchor?.id==='view'||mark.anchor?.id?.startsWith('project-gear-')||mark.anchor?.id?.startsWith('tree-flow-'))&&$('#nav-toggle').offsetWidth)$('#nav-toggle').click()
    $$('.tree [aria-expanded]').forEach((e,i)=>{
      if(mark.folds[i]&&e.getAttribute('aria-expanded')!==mark.folds[i])$('.tree__twist',e)?.click()
    })
    if(mark.tab&&!$('#workflow-tabs')&&!$('#'+mark.tab)?.matches('[aria-selected=true]'))$('#'+mark.tab)?.click()
  }
  function restoreViewDisclosures(mark){
    for(const id of mark.toggles){
      const b=$$('[data-toggle]').find(x=>x.getAttribute('aria-controls')===id)
      if(b&&b.getAttribute('aria-expanded')!=='true')b.click()
    }
    $$('main details').forEach((d,i)=>{if(mark.details[i]!=null)d.open=mark.details[i]})
    for(const [cls,top] of mark.scroll){const e=$('.'+cls);if(e)e.scrollTop=top}
  }
  function restoreViewFocus(mark){
    const a=mark.anchor
    if(!a)return
    const match=e=>e&&(e.getAttribute('aria-label')||e.innerText)===a.text
    const at=$$(selector)[a.index]
    let el=(a.id&&document.getElementById(a.id))||(match(at)?at:$$(selector).find(match))
    if(mark.nav&&$('#nav-toggle').offsetWidth&&el?.closest('.tree')&&!el.matches('.project-gear,[class-marker]'))el=$('#nav-toggle')
    if(mark.nav&&!$('#sidebar').classList.contains('is-open')&&$('#nav-toggle').offsetWidth&&el?.closest('.side'))$('#nav-toggle').click()
    if(!el?.offsetWidth||getComputedStyle(el).visibility!=='visible')el=$('#nav-toggle')?.offsetWidth?$('#nav-toggle'):main
    el.focus({preventScroll:true})
    let r=el.getBoundingClientRect()
    if(!el.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2)))el.scrollIntoView({block:'nearest'})
  }
  const open=(name,focus='',push=true,primaryVisit=false)=>{
    if(push){
      s.resetPlan=null
      const snap=s.snapshots[history.state?.slot]||remember()
      if(name!==page)s.nativeTab=null
      if(name!==page||s.panel||snap.anchor?.id?.startsWith('project-gear-')){
        if(primaryVisit)s.origin=null
        else if(snap.anchor?.id?.startsWith('project-gear-'))s.origin=history.state?.slot
        else if(name==='workflow-definition'||['workflow-run','sandbox','thread','fleet','workflow-definition','workflows','history','start','projects','edit','browser','metrics','review','research','project-thread','orchestrator'].includes(page)||s.origin==null)s.origin=history.state?.slot
        if(snap.fields?.panel)s.origin=history.state?.slot
        leavePane();s.restoreControl=''
      }
    }
    s.focus=focus;go(path(name),push)
  }
  const refresh=(focus='')=>{
    // Keep the reading position on local state changes, including inline removal.
    s.offsets=$$('.main,.side__scroll,.writer-scroll,.inspector,.thread-scroll').map(el=>[el.classList[0],el.scrollTop])
    open(page,focus,false)
  }
  function returnAction(){
    const dest=s.snapshots[s.origin]
    if(dest?.anchor?.id?.startsWith('project-gear-'))return btn('Return to '+esc(dest.anchor.text.slice(13)),()=>revisit(dest),'linkbtn')
    if(dest&&s.planningView&&['projects','settings'].includes(dest.page))return btn('Return to '+dest.fields.settings,()=>revisit(dest),'linkbtn')
    if(dest?.page==='settings'&&['System-1','Accounts and spend'].includes(dest.fields.settings))return btn('Return to '+dest.fields.settings,()=>revisit(dest),'linkbtn')
    if(!dest||dest.page===page&&!dest.fields.panel||['samples','settings','extensions','extension-discovery','extension-preview'].includes(dest.page))return ''
    const label=dest.fields.panel?({artifact:'milestone plan',queue:'lease review'})[dest.fields.panel.type]||'inbox':({'workflow-run':'run','workflow-definition':'definition',workflows:'Workflows',sandbox:'thread',thread:'thread',start:'draft',history:'History',fleet:'Fleet',browser:'Workspace Browser',metrics:'Metrics',review:'PR review',projects:'Projects',edit:'diff',orchestrator:'Root Orchestrator','project-thread':'thread'})[dest.page]
    return label?btn('Return to '+label,()=>revisit(dest),'linkbtn'):''
  }
  function resetScene(key){
    if(page==='samples'){
      for(const d of Object.values(s.planDrafts))if(d.pending)expireReview(d.pending)
      Object.assign(s,{planningView:null,startSeq:null,latestDraft:null,copy:'Recorded',editor:null,planningDefaults:null,editFrom:null,startMode:'record',startFrom:null,localRuns:[]})
      S.decisions={}
      Object.assign(s,{busyDone:{},launched:[],orchs:[],conversations:{},slots:null,secretFolder:0,projects:structuredClone(c.projects),guide:null,
        expanded:null,showResolved:false,filters:{busy:defaults(),crew:defaults()},comments:''})
      s.labs=null;s.policyProject=null;s.cell=null;s.metricScope=null;s.tuneScope=null;s.tuning=false;s.questions={};s.replies={};s.grantResults={};s.prReview=null;s.resolved=[];s.request=null;s.requests={};s.planDrafts={};s.form={...commands.start[0].inputs}
      Object.assign(s,{settings:'Extensions',archived:null,active:null,drain:null,scope:'',edit:'',search:{},
        project:c.project,queued:null,staged:null,changed:false,launchPreview:null,launchOutcome:'',
        outcome:'ok',restoreChoice:false,collab:false})
    }
    const held=page!=='samples'&&s.persistent?s.windows.slice():null
    s.panelFrom=null;s.recovered=false
    Object.assign(s,{scene:key,sandboxTab:'Threads',side:false,attached:false,headChanged:false,reply:false,restore:null,node:null,run:null,receipt:'',resolution:'',seen:[],evidence:0,reviewed:false,windows:[],turn:0,persistent:false,child:'',released:false,watching:false,blocked:'',inspect:true,pr:false,which:0,panel:null,origin:null,scoped:false,connection:'Live',live:'live',batchStale:key==='restart-changed',showResolved:false})
    if(held){s.persistent=true;s.windows=held}
    if(key!=='busy')s.lastCrew=key
    s.filters.crew.workflow='all'
  }
  const change=(key,dest)=>{
    resetScene(key)
    if(dest==='inbox'||dest==='approvals'){
      s.focus='#context-title'
      const approvalKey=key==='lease-pending'?'lease':'batch'
      s.panel={type:dest==='inbox'?'b':'a',key:dest==='inbox'?'gate':approvalKey}
      go(path(dest),true)
    }else {s.focus='';go(path(dest),true)}
  }
  function hasRevisedReplacement(){return scene==='gate-revised'&&!!s.reviewed}
  history.replaceState({...history.state,replacement:hasRevisedReplacement(),superseded:scene==='restart-changed'},'',location.href)
  const currentSlot=history.state?.slot
  function leavePane(){
    s.panel=null;s.panelFrom=null;s.showResolved=false
  }
  function switchView(id){leavePane();refresh(id)}
  function panel(type,key='',focus=type==='b'?'#context-title':'#panel-close'){
    const prev=s.snapshots[currentSlot]||remember()
    if(s.panelFrom&&['open-approval-inbox','open-human-inbox'].includes(prev.anchor?.id)){
      // A narrow drawer hides the writer and changes its disclosures. Retain the underlying view.
      s.panelFrom={...s.panelFrom,anchor:prev.anchor}
    }else if(!s.panel||!document.activeElement?.closest('#drawer'))s.panelFrom=prev
    // Keep the previous decision notice in the layout when returning to a renamed review button.
    if(prev.anchor?.id==='review-tuning')prev.tuningNotice=msg
    s.panel={type,key};s.focus=focus;s.showResolved=false
    if(type==='a'&&key==='batch'&&s.batchStale)s.message='CARD_SUPERSEDED · This review is blocked.'
    go(path(page),true)
  }
  function dismiss(msg=''){
    s.message=msg
    const prev=s.panelFrom
    s.panel=null;s.panelFrom=null;s.showResolved=false
    if(prev&&prev.page===page&&(prev.scene===scene||scene==='lease-pending'&&prev.scene==='idle'&&page==='start')){s.restore=prev;refresh()}
    else refresh('#main')
  }
  S.navigate=a=>{
    const dest=a.pathname.split('/').pop().split('.')[0]
    if(dest==='inbox'||dest==='approvals'){panel(dest==='inbox'?'b':'a');return}
    if(dest==='workflows'){s.defs=!!a.closest('#views')||a.textContent==='Definitions';s.edit='';s.scoped=false}
    if(dest==='settings')s.settings='Extensions'
    if(dest==='browser')s.busyBrowser=null
    if(dest==='sandbox'&&page!=='sandbox')s.sandboxTab='Threads'
    const top=a.closest('#views')&&!['workflow-run','sandbox','thread','history','inbox','approvals','start','edit'].includes(page)
    open(dest,'',true,!!top)
  }

  // Only escaped plain text and visible control markers enter authored wells.
  const esc=v=>String(v??'').replace(/[&<>"']/g,t=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[t]))
  const clean=v=>esc(v).replace(/[\p{Cc}\p{Cf}]/gu,k=>/[\n\t\u200c\u200d]/u.test(k)?k:`<span class="ctl">U+${k.codePointAt(0).toString(16).padStart(4,'0').toUpperCase()}</span>`)
  const names={builtin:'Built-in',operator:'Operator',sandbox:'Sandbox',orchestrator:'Orchestrator',package:'Package',fixture:'Specimen',workflow:'Workflow'}
  let seq=0
  function well(value,source='builtin',label='',inline=false){
    const id='source-'+(++seq)
    return `<span class="auth${inline?' compact':''}"><span class="origin" id="${id}">${label?esc(label)+' · ':''}${esc(names[value?.source||source]||value?.source||source)}${value?.truncated?' · excerpt':''}</span><span class="well" aria-describedby="${id}" dir="auto">${clean(value?.text??value)}</span></span>`
  }
  const icon=n=>`<svg class="i" aria-hidden="true"><use href="assets/icons.svg#${n}"></use></svg>`
  const pill=`<span class="wfp wfp--det">${icon('gear')}Host-generated</span>`
  const actions={},changes={}
  const bind=fn=>{const key='a'+(++seq);actions[key]=fn;return `data-act="${key}"`}
  const btn=(title,fn,kind='',extra='')=>`<button type="button" class="btn btn--sm ${kind}" ${bind(fn)} ${extra}>${title}</button>`
  const primary=(label,fn,extra)=>btn(label,fn,'btn--primary',extra)
  const link=(label,to,kind='')=>`<a class="btn btn--sm ${kind}" href="${to}.html">${label}</a>`
  const sub=t=>`<span class="sub">${t}</span>`
  const row=(...content)=>`<div class="acts">${content.filter(Boolean).map(v=>String(v).startsWith('<')?v:'<span>'+v+'</span>').join('')}</div>`
  const note=(title,text,kind='info')=>`<div class="notice notice--quiet">${icon(kind)}<div class="notice__main"><p class="notice__title">${title}</p><div class="notice__body">${text}</div></div></div>`
  const fold=(title,content,show=false)=>`<details class="fold" ${show?'open':''}><summary>${title}</summary><div class="stack">${content}</div></details>`
  const sectionIdAttrs=id=>id?`id="${id}" tabindex="-1"`:''
  const section=(title,content,id='')=>`<section class="block" ${sectionIdAttrs(id)}><h2>${title}</h2>${content}</section>`
  const fact=(label,value)=>`<div class="facts__row"><dt>${label}</dt><dd>${value}</dd></div>`
  const facts=(obj,cls='facts--list')=>`<dl class="facts ${cls}">${Object.entries(obj).map(([k,v])=>fact(k,v)).join('')}</dl>`
  const human=t=>t==='ok'?'OK':t?.replaceAll('_',' ').replace(/^./,x=>x.toUpperCase())||'Unavailable'
  const time=t=>new Date(t).toISOString().slice(11,19)+' UTC'
  const date=t=>new Date(t).toISOString().slice(0,10)+' '+time(t)
  const state=t=>`<span class="st st--${({error:'bad',ok:'ok',blocked:'caution',running:'ok',completed:'ok',failed:'bad',waiting:'caution',paused:'caution'})[t]||'quiet'}">${icon(({ok:'checkc',error:'error',blocked:'hourglass',running:'play',enabled:'checkc',completed:'checkc',failed:'error',waiting:'hourglass',paused:'pause',offline:'offline'})[t]||'idle')}${human(t)}</span>`
  const back=()=>returnAction()
  const title=(t,tools='',meta='')=>`<div class="pagehead"><h1 id="page-title">${t}</h1>${meta}<div class="acts push">${tools}</div></div>`
  const view=html=>{main.classList.add('supp');main.innerHTML=html}
  const picker=(id,label,options,value,fn,hide=false)=>{
    changes[id]=fn
    const option=([k,v])=>`<option value="${esc(k)}" ${k===String(value)?'selected':''}>${esc(v)}</option>`
    return `<label class="field" for="${id}"><span${hide?' class="vh"':''}>${label}</span><select class="select" id="${id}">${Object.entries(options).map(entry=>option(entry)).join('')}</select></label>`
  }
  const focus=selector=>{
    let el=$(selector)
    if(!el)return
    if(el.matches('#panel-status,#feedback')){
      if(!el.textContent)return focus(s.panel?'#context-title':'#page-title')
      el.setAttribute('role','group')
      el.setAttribute('aria-label',el.textContent)
    }
    const closed=el.closest('details:not([open])')
    if(closed)closed.open=true
    if(el.matches('#bound-evidence,#run-surfaces')){
      const heading=$('h2,button',el)
      if(heading){
        if(heading.matches('h2'))heading.tabIndex=-1
        el=heading
      }
    }
    el.focus({preventScroll:true});el.scrollIntoView({block:'nearest'})
  }
  const say=t=>{let el=$('#feedback');el.textContent=t;el.hidden=false;focus('#feedback')}
  const tabs=(items,chosen)=>{
    const tab=([k,fn])=>`<button class="tab" ${bind(fn)} aria-pressed="${k===chosen}">${k}</button>`
    return `<div class="tabbar"><div class="tabs">${Object.entries(items).map(entry=>tab(entry)).join('')}</div></div>`
  }
  const showRun=(node=null,id=run?.run_id)=>{s.node=node;s.run=id;s.inspect=true;s.scoped=true;filter.workflow='linked';open('workflow-run')}
  const msg=s.message||s.restore?.tuningNotice
  s.message=''
  function isLaneVisible(){
    return page==='sandbox'&&!s.which&&(!s.sandboxTab||s.sandboxTab==='Threads')&&!s.child&&(!s.panel||matchMedia(s.panel.type==='a'?'(min-width:80rem)':'(min-width:64rem)').matches)
  }
  const laneVisible=isLaneVisible()
  function isLiveWriter(){
    return laneVisible&&boxes[0]?.addr===c.browser.sandbox&&current===0&&run?.status==='running'&&!decision
  }
  const liveWriter=isLiveWriter()
  // The live writer opens the Desk window unless the operator released it.
  function syncLiveWriterWindows(){
    if(!liveWriter&&s.watching){
      s.watching=false
      if(!s.persistent)s.windows=s.windows.filter(w=>w!=='Desk')
    }
    if(liveWriter&&!s.released){
      s.watching=true
      if(!s.windows.includes('Desk'))s.windows.unshift('Desk')
    }
  }
  syncLiveWriterWindows()
  // Page-scoped flags never survive navigation to another page or tab.
  function resetPageScopedState(){
    if(page!=='sandbox'||s.sandboxTab!=='Terminal')s.attached=false
    if(page==='settings'&&s.settings==='Secrets')updates.dataset.agentHidden=''
    if(page!=='settings'||s.settings!=='Secrets'||s.panel){s.secret=false;delete s.revealOnce}
    if(page!=='projects'){s.removeOrch=null;s.projectMode=null}
    if(page==='workflow-run'&&run&&!s.scoped){filter.workflow='linked';s.scoped=true}
  }
  resetPageScopedState()

  const children=[...body.children].filter(el=>el!==updates)
  body.insertAdjacentHTML('afterbegin',shell.top)
  $('.stage').append(...children)
  body.insertAdjacentHTML('beforeend',shell.bottom)
  $('.tier--a').id='open-approval-inbox'
  $('.tier--b').id='open-human-inbox'
  const stage=$('.stage'), tree=$('.tree'), side=$('#sidebar')
  // The view menu and scenario picker operate independently.
  const pages={fleet:'Fleet',workflows:'Workflows',settings:'Settings',browser:'Browser',metrics:'Metrics',samples:'Scenarios',catalog:'Surface catalog',states:'States',hostile:'Hostile content',confirm:'Confirm gate'}
  function viewContext(){
    if(Object.hasOwn(pages,page))return page
    if(['extensions','extension-preview','extension-discovery','projects','access','licenses'].includes(page))return 'settings'
    if(['start','research','workflow-definition','workflow-run','queue','edit','inbox','approvals','review'].includes(page))return 'workflows'
    return 'fleet'
  }
  const context=viewContext()
  const here=pages[context]
  const menuIcons=['grid','layers','gear','laptop','gauge','textsize','box','info','warn','lock']
  const viewMenuItem=([k,v],i)=>`<a role="menuitem" tabindex="-1" class="menu__item" href="${k}.html"${context===k?' aria-current="page"':''}>${icon(menuIcons[i])}${v}</a>`
  $('.side__link').outerHTML=`<div class="view-wrap"><button class="side__link" id="view" aria-haspopup="menu" aria-expanded="false" aria-controls="views">${icon(menuIcons[Object.keys(pages).indexOf(context)]||'thread')}<span>${here}</span>${icon('chevd')}</button>
  <div class="menu" role="menu" id="views" aria-label="Views" hidden>${Object.entries(pages).map((entry,i)=>viewMenuItem(entry,i)).join('')}</div></div>`
  const menu=$('#views'),viewBtn=$('#view'),menuItems=$$('a',menu)
  function toggleMenu(on,index=0){
    menu.hidden=!on;viewBtn.setAttribute('aria-expanded',String(on))
    if(on)menuItems[index].focus()
  }
  viewBtn.onclick=()=>toggleMenu(menu.hidden,Math.max(0,Object.keys(pages).indexOf(context)))
  $('.view-wrap').onkeydown=e=>{
    const i=menuItems.indexOf(e.target),n=menuItems.length
    const j={ArrowDown:(i+1)%n,ArrowUp:i<0?n-1:(i+n-1)%n,Home:0,End:n-1}[e.key]
    if(j!==undefined){e.preventDefault();toggleMenu(true,j)}
    if(e.key==='Tab'&&!menu.hidden){toggleMenu(false);viewBtn.focus()}
  }
  onDoc('pointerdown',e=>{if(!e.target.closest('.view-wrap'))toggleMenu(false)})
  escapers.push(()=>{
    if(menu.hidden)return false
    toggleMenu(false);viewBtn.focus();return true
  })
  menu.onclick=e=>{
    if(e.target.closest('a')?.pathname===location.pathname&&!(page==='workflows'&&!s.defs)){e.preventDefault();toggleMenu(false);viewBtn.focus()}
  }


  // Crew scenes replace the busy specimen's ribbon, inbox counts and tree.
  function crewHealthText(notices,now){
    if(scene==='stale')return 'Stale health data · '+time(now).slice(0,5)+' UTC'
    if(scene==='loading')return 'Loading health notices'
    if(!Array.isArray(notices)||!now)return 'Health unavailable'
    if(notices.length)return notices.map(x=>human(x.code)).join(' · ')
    return 'No health notices '+time(now).slice(0,5)+' UTC'
  }
  const crewTreeSandboxRow=(b,i)=>`<li role="none"><a href="sandbox.html" ${bind(()=>thread(i))} class="tree__row tree__row--sb" role="treeitem" ${page==='sandbox'&&i===(s.which||0)?'aria-current="page"':''}><span class="tree__twist"></span><span class="tree__body"><span class="tree__name">${esc(b.addr)}</span><span class="tree__meta">local ${state(b.status)} ${participant(b)?'<span class="marker">Workflow</span>':''}</span></span>${b.attention?attention(b.attention):''}</a></li>`
  function renderCrewChrome(){
    if(isBusy)return
    const notices=header?.health_ribbon,now=crew[scene]?.now
    const health=crewHealthText(notices,now)
    $('.ribbon__list').innerHTML='<li>'+esc(health)+'</li>'
    $('.usage__list').innerHTML='<li class="acct">No usage data</li>'
    delete $('.tier--a .tier__count').dataset.count
    $('.tier--a .tier__count').textContent=(header?.approval_inbox_pending||0)+Object.keys(s.requests).length
    $('.tier--b .tier__count').textContent=(s.resolution?0:header?.human_inbox_open||0)+(s.windows.length&&s.turn!==1?1:0)+(s.pr?1:0)+Object.values(s.planDrafts).filter(d=>d.deferred).length
    const root=tree.firstElementChild
    $('.tree__meta',root).innerHTML='Pinned '+state('offline')
    tree.replaceChildren(root)
    for(const p of views['workspace.tree']?.projects||[]){
      const n=p.sandboxes.reduce((sum,b)=>sum+b.attention,0)
      tree.insertAdjacentHTML('beforeend',`<li role="none"><div role="treeitem" class="tree__row tree__row--proj" aria-expanded="true"><span class="tree__twist">${icon('chevd')}</span>${icon('folder')}<span class="tree__body"><span class="tree__name">${esc(p.label.text)}</span></span>${n?attention(n):''}</div>
      <ul role="group">${p.sandboxes.map((b,i)=>crewTreeSandboxRow(b,i)).join('')}</ul></li>`)
    }
  }
  renderCrewChrome()
  const localOpen=b=>{s.telemetryBox=null;s.localTarget=b;s.projectThread=null;open('project-thread')}
  const groupFor=name=>$$('.tree__row--proj').find(el=>$('.tree__name',el).textContent.trim()===name)
  function addProjectOrchestratorRow(children,project){
    const current=page==='project-thread'&&!s.localTarget&&s.projectThread===project.name
    children.insertAdjacentHTML('afterbegin',`<li role="none"><a href="project-thread.html" role="treeitem" class="tree__row project-orch" id="tree-orch-${s.projects.indexOf(project)}"
        ${current?'aria-current="page"':''} aria-label="Project orchestrator · ${esc(project.name)}" ${bind(()=>projectThread(project.name))}>
        <span class="tree__twist"></span>${icon('bot')}<strong class="tree__name">Project orchestrator</strong></a></li>`)
  }
  // Operator projects, launched sandboxes and project orchestrators join the tree.
  function renderLaunchedProjects(){
    for(const project of s.projects){
      const added=s.launched.filter(b=>b.project===project.name)
      if(!added.length&&!s.orchs.includes(project.name)&&c.projects.some(p=>p.name===project.name))continue
      let group=groupFor(project.name)
      if(!group){
        tree.insertAdjacentHTML('beforeend',`<li role="none"><div class="tree__row tree__row--proj" role="treeitem" aria-expanded="true"><span class="tree__twist">${icon('chevd')}</span>${icon('folder')}<span class="tree__name"><bdi>${clean(project.name)}</bdi></span></div><ul role="group"></ul></li>`)
        group=$$('.tree__row--proj').at(-1)
      }
      const children=group.nextElementSibling
      if(s.orchs.includes(project.name))addProjectOrchestratorRow(children,project)
      for(const b of added)children.insertAdjacentHTML('beforeend',`<li role="none"><a class="tree__row tree__row--sb" role="treeitem" data-added="${boxes.indexOf(b)}" href="project-thread.html" ${bind(()=>localOpen(b))}><span class="tree__name"><bdi>${clean(b.addr)}</bdi></span>${sandboxSource(b)}</a></li>`)
    }
  }
  renderLaunchedProjects()
  // The shortcut is a sibling so tree arrows and folder toggling remain independent.
  function settingsProjectList(){
    if(!isBusy)return s.projects
    return [...s.projects,...busy.projects.filter(p=>!s.projects.some(x=>x.name===p.label)).map(p=>({name:p.label,resources:[]}))]
  }
  const settingsProjects=settingsProjectList()
  const projectGear='<svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" aria-hidden="true">  <circle cx="8" cy="8" r="2.3"/>  <path d="M14.82 6.92L14.82 9.08L13.29 9.32L12.67 10.81L13.58 12.06L12.06 13.58L10.81 12.67L9.32 13.29L9.08 14.82L6.92 14.82L6.68 13.29L5.19 12.67L3.94 13.58L2.42 12.06L3.33 10.81L2.71 9.32L1.18 9.08L1.18 6.92L2.71 6.68L3.33 5.19L2.42 3.94L3.94 2.42L5.19 3.33L6.68 2.71L6.92 1.18L9.08 1.18L9.32 2.71L10.81 3.33L12.06 2.42L13.58 3.94L12.67 5.19L13.29 6.68Z"/></svg>'
  $$('.tree__row--proj').forEach((el,i)=>{
    const name=$('.tree__name',el).textContent.trim(),index=settingsProjects.findIndex(p=>p.name===name)
    if(index<0)return
    el.insertAdjacentHTML('beforebegin',btn(projectGear,()=>{
      s.settings='Projects';s.expanded=name;s.projectMode=null;s.removeOrch=null
      open('projects','#project-'+index)
    },'btn--ghost project-gear',`id="project-gear-${i}" aria-label="Edit project ${esc(name)}"`))
  })
  function sandboxSource(b){
    if(!b.synthetic)return ''
    if(b.source==='none')return sub('Source-free')
    const repo=b.source==='app'?'demo-org/app · 0123456':'demo-docs/guide · 7bc2110'
    return sub(repo+' · '+well(b.branch,'operator','Branch',true))
  }
  function attention(n){return `<span class="attn attn--caution">${icon('hourglass')}<span class="vh">Needs attention</span>${n}</span>`}
  const selectedFlow=lists.workflows?.find(x=>x.workflow_id===run?.workflow_id)||plan
  const flowLink=(id)=>minor(icon('gear')+well(selectedFlow.name,'builtin','',true),()=>showRun(),`id="${id}" class-marker aria-label="Open ${esc(selectedFlow.name.text??selectedFlow.name)} · Built-in"`)
  function markWorkflowParticipants(){
    for(const el of $$('.tree__row--sb .marker')){
      const parent=el.closest('li')
      parent.classList.add('participant')
      el.remove()
      parent.insertAdjacentHTML('beforeend',flowLink('tree-flow-'+seq))
    }
  }
  markWorkflowParticipants()
  function ariaCurrentFor(name){return page===name?'aria-current="page"':''}
  const rootRow=$('.tree__row--root')
  rootRow.outerHTML=`<a role="treeitem" class="tree__row tree__row--root" id="root-link" ${ariaCurrentFor('orchestrator')} href="orchestrator.html">${rootRow.innerHTML}</a>`
  const projectOptions={all:'All projects',...Object.fromEntries([...new Set(boxes.map(b=>b.project))].map((p,i)=>['p'+i,p]))}
  function linkedFlowLabel(){
    if(!run)return 'In workflow'
    return 'In '+(run.instance_name.text??run.instance_name)
  }
  const flowOptions={all:'All workflows',linked:linkedFlowLabel(),none:'No workflow'}
  function matches(r){
    const b=boxes[+r.dataset.index]
    return b && (filter.project==='all'||projectOptions[filter.project]===b.project)&&(filter.workflow==='all'||(filter.workflow==='linked')===participant(b))
  }
  let fleetRender
  const clear=()=>Object.assign(filter,defaults())
  const update=()=>fleetRender?fleetRender():filterTree()
  const filterCount=()=>filter.status.length+['project','workflow','worker','show'].filter(k=>filter[k]!=='all').length
  function filterTree(){
    let original=0
    $$('.tree__row--sb').forEach(el=>{
      el.dataset.index=el.dataset.added??original++
      const b=boxes[el.dataset.index]
      el.parentElement.hidden=!b||!matches(el)||(filter.show==='attention'&&!b.attention)||(filter.status.length&&!filter.status.includes(b.status))||(filter.worker!=='all'&&filter.worker!==(b.worker&&b.worker!=='local'?'remote':'local'))
    })
    for(const [id,k] of Object.entries({'fleet-project':'project','fleet-flow':'workflow','tree-project':'project','tree-flow':'workflow','tree-worker':'worker'}))if($('#'+id))$('#'+id).value=filter[k]
    $$('[data-tree-status]').forEach(e=>e.checked=filter.status.includes(e.value))
    const n=filterCount()
    $$('.tree__row--proj').forEach(el=>{
      const empty=!el.nextElementSibling?.querySelector('li:not([hidden])>.tree__row--sb,.project-orch')
      if(empty&&n){el.setAttribute('aria-expanded','false');el.nextElementSibling.hidden=true;el.dataset.noMatch='true'}
      else if(!empty&&el.dataset.noMatch){el.setAttribute('aria-expanded','true');el.nextElementSibling.hidden=false;delete el.dataset.noMatch}
    })
    $$('[data-filter-count]').forEach(e=>e.textContent=n?` (${n})`:'')
    const values=[...filter.status.map(human),filter.show==='attention'?'Needs attention':'',filter.worker==='all'?'':human(filter.worker)]
    if(filter.project!=='all')values.push(well(projectOptions[filter.project],'operator','Project',true))
    if(filter.workflow==='linked'&&run)values.push(well(selectedFlow.name,'builtin','',true),well(run.instance_name,'operator','',true))
    else if(filter.workflow!=='all')values.push(flowOptions[filter.workflow])
    $('#active-filters').hidden=!n
    $('#filter-values').innerHTML=values.filter(Boolean).map(v=>'<span>'+v+'</span>').join('')
    $$('.reset-filters').forEach(e=>e.hidden=!n)
    if($('#tree-attention'))$('#tree-attention').checked=filter.show==='attention'
    if($('.tree [tabindex="0"]')?.closest('[hidden]')){$('.tree [tabindex="0"]').tabIndex=-1;$('.tree__row--root').tabIndex=0}
  }
  const selectFilter=(id,label,options,k,hide)=>picker(id,label,options,filter[k],v=>{filter[k]=v;update()},hide)
  const reset=btn('Clear',()=>{clear();update();focus($('#tree-toggle').offsetWidth&&!$('#nav-toggle').offsetWidth||side.classList.contains('is-open')?'#tree-toggle':'#status-btn')},'linkbtn reset-filters','aria-label="Clear filters"')
  const duo=(prefix,hide=false)=>selectFilter(prefix+'-project','Projects',projectOptions,'project',hide)+selectFilter(prefix+'-flow','Workflows',flowOptions,'workflow',hide)
  tree.insertAdjacentHTML('beforebegin',`<div class="tree-tools">${btn(icon('filter')+'Filters<span data-filter-count></span>',()=>{},'btn--ghost','id="tree-toggle" data-toggle aria-expanded="false" aria-controls="tree-filter"')}</div>
    <div id="active-filters" hidden><span id="filter-values" dir="auto"></span>${reset}</div>
    <div class="stack" id="tree-filter"  hidden><label class="check"><input id="tree-attention" type="checkbox">Needs attention</label>
    <fieldset><legend>Status</legend><div class="status-grid">${['error','stalled','idle','reconnecting','running','offline'].map(k=>`<label class="check"><input type="checkbox" data-tree-status value="${k}">${human(k)}</label>`).join('')}</div></fieldset>
    ${selectFilter('tree-worker','Workers',{all:'All workers',local:'Local',remote:'Remote hosts'},'worker')}${duo('tree')}</div>`)
  $('#tree-attention').onchange=e=>{filter.show=e.target.checked?'attention':'all';update()}
  $$('[data-tree-status]').forEach(o=>o.onchange=()=>{filter.status=$$('[data-tree-status]:checked').map(el=>el.value);update()})
  tree.insertAdjacentHTML('afterend',`<div class="extras">${minor('+ Add project',()=>{s.projectMode='project';s.removeOrch=null;s.settings='Projects';open('projects','#project-name')})}${minor('+ New sandbox',()=>open('new-sandbox','#launch-project'))}</div>`)
  // A resolved busy inbox item no longer counts toward its approval badge.
  function applyBusyInboxDone(){
    if(isBusy&&s.busyDone?.['hi-3']){
      $$('.attn[data-apr="apr-7f3c@2"]').forEach(el=>el.dataset.n=Number(el.dataset.n)-1)
      const reason=$('[data-why][data-inbox="1"]')
      if(reason)reason.dataset.inbox=0
    }
  }
  applyBusyInboxDone()
  const fleetBandRank={attention:0,degraded:1,ok:2}
  function decorateFleetTable(){
    if(!isBusy&&$('#fleet-table'))crewFleet()

    if($('#fleet-table')){
      $$('tr[data-row]').forEach(r=>{if(isBusy){const n=$('.rowbtn',r).getAttribute('aria-controls').split('-')[1];r.dataset.index=+n-1}})
      $('.toolbar__end').insertAdjacentHTML('beforeend',duo('fleet',true)+reset)
      $('.toolbar').insertAdjacentHTML('afterbegin',btn(icon('filter')+'Filters<span data-filter-count></span>',()=>{},'mobile-filter','data-toggle aria-controls="mobile-tools" aria-expanded="false"'))
      $('.toolbar__end').id='mobile-tools'
      $('.toolbar__end').hidden=true
      $('.toolbar__end').before($('.sortpick'))
      $('.pagehead').classList.add('fleethead')
    }
    if(isBusy&&$('#fleet-table')&&s.launched.length)appendLaunchedFleetRows()
  }
  // Locally launched sandboxes join the busy specimen's healthy band.
  function appendLaunchedFleetRows(){
    s.launched.forEach((b,j)=>{
      $('tbody[data-band="ok"]').insertAdjacentHTML('beforeend',`<tr data-row data-index="${originalCount+j}" data-band="ok" data-worker="local" data-status="running" data-sev="4" data-rank="2" data-changed="0"><th class="c-name"><button data-toggle class="rowbtn" aria-label="Sandbox details" aria-controls="added-${j}" aria-expanded="false">${icon('chevr')}</button><a class="rowlink" id="launched-${j}" href="project-thread.html" ${bind(()=>localOpen(b))}><bdi>${clean(b.addr)}</bdi></a>${sub(clean(b.project)+' / Local')}${sandboxSource(b)}</th><td data-label="Status">${state('running')}</td><td data-label="Attention">None</td><td class="c-health" data-label="Health">Unavailable</td><td data-label="Last change">Unavailable</td></tr><tr class="detail" id="added-${j}" hidden><td colspan="5">${well(b.task,'operator','Task')}</td></tr>`)
    })
    $('.seg__n').textContent=boxes.length
    $('.sum .num').textContent='3 of '+boxes.length
    const count=$('.band--ok .band__n');if(count)count.textContent=2+s.launched.length
  }
  decorateFleetTable()
  function normaliseFleetLabels(){
    for(const glyph of $$('.rowbtn > svg.twist'))glyph.outerHTML=icon('chevr')
    // Stacked rows use the sort picker. Keep plain column names when buttons are hidden.
    for(const sort of $$('.fleet thead .sort')){
      const label=document.createElement('span')
      label.className='stacked-label'
      label.textContent=sort.textContent.trim()
      sort.before(label)
    }
    for(const label of $$('.detail .origin'))if(label.textContent==='Sandbox')label.textContent='Source: Sandbox'
  }
  normaliseFleetLabels()
  filterTree()
  function fleetAttentionCell(b){
    if(!b.attention)return 'None'
    if(gate)return minor(icon('tray')+b.attention+' inbox item',()=>panel('b','gate'))
    return minor(icon('error')+b.attention+' Verify failed',()=>showRun())
  }
  // Feed the same table and sort handlers with crew rows.
  function crewFleet(){
    const n=boxes.filter(b=>b.attention).length
    if(['denied','loading'].includes(scene))$('.pagehead').insertAdjacentHTML('afterend',note(scene==='loading'?'Loading':'Access denied','Snapshot unavailable.'))
    $('.sum').innerHTML=`<li><span class="num">${n} of ${boxes.length}</span> sandboxes need you</li>`
    $('.snap').textContent=crew[scene]?.now?'Snapshot '+time(crew[scene].now):'Loading snapshot'
    $$('.seg__n').forEach((e,i)=>e.textContent=i?n:boxes.length)
    $$('.band__n').forEach((e,i)=>e.textContent=[n,boxes.filter(b=>b.status==='offline').length,boxes.filter(b=>!b.attention&&b.status!=='offline').length][i])
    $$('#fleet-table tbody tr:not(.band)').forEach(e=>e.remove())
    boxes.forEach((b,i)=>{
      let band='ok'
      if(b.attention)band='attention'
      else if(b.status==='offline')band='degraded'
      const health=human(b.health.code)
      $(`tbody[data-band="${band}"]`).insertAdjacentHTML('beforeend',`<tr data-row data-index="${i}" data-band="${band}" data-status="${b.status}" data-worker="local" data-sev="${b.status==='running'?4:5}" data-rank="${fleetBandRank[band]}" data-changed="${b.last_meaningful_change}">
      <th class="c-name" scope="row"><div class="rowhead"><button data-toggle class="rowbtn" aria-controls="detail-${i}" aria-label="Details for local / ${esc(b.addr)}" aria-expanded="false">${icon('chevr')}</button>${icon('laptop')}<span class="rowhead__t"><a class="rowlink" href="sandbox.html" ${bind(()=>b.synthetic?localOpen(b):thread(i))} id="${b.synthetic?'launched-'+s.launched.indexOf(b):'crew-'+i}">${clean(b.addr)}</a>${sub(clean(b.project)+' / Local')}${sandboxSource(b)}${participant(b)?flowLink('fleet-flow-'+i):''}</span></div></th>
      <td class="c-status" data-label="Status">${state(b.status)}<span class="c-status__h">${health}</span></td>
      <td class="c-attn" data-label="Attention">${fleetAttentionCell(b)}</td>
      <td class="c-health" data-label="Health">${health}</td><td class="c-time" data-label="Last change">${b.synthetic?'Unavailable':time(b.last_meaningful_change).slice(0,5)}</td></tr>
      <tr class="detail" id="detail-${i}" hidden><td colspan="5">${facts({Branch:b.synthetic?sandboxSource(b):well(b.branch,'sandbox'),Model:b.model.alias,Grants:b.grants.map(g=>g.kind+':'+g.name).join(', ')||'None'},'facts--row')}${participant(b)?row(btn('Open run',()=>showRun()),link('History','history')):''}</td></tr>`)
    })
    $('.fleet__foot .tz').textContent='Times in UTC'
    $('.pagehead').insertAdjacentHTML('afterend',row(pill,back()))
  }
  S.selectThreadTab=null
  const terminal=$('#panel-terminals')
  // Thread pages show a simulated terminal tab and a shortcut to the workspace browser.
  function mountTerminalPanel(){
    if(!terminal)return
    const available=!['thread-3','thread-5','thread-6','thread-7'].includes(page)
    function terminalView(attached){
      let status='No terminal attached'
      if(attached)status='Attached · In-sandbox input'
      else if(available)status='Observing · Read-only'
      terminal.innerHTML=note(status,`No terminal output in this snapshot. ${available?'Attach permits typing inside this sandbox. Input carries no operator authority.':'Input unavailable in this state.'}`,'terminal')+
        (attached?`<label class="field">Terminal input · simulated<input class="input" id="term-input" autocomplete="off"></label>`:'')+
        row(btn(attached?'Detach':'Attach',()=>{terminalView(!attached);focus('#terminal-attach');announce($('.notice__title',terminal).textContent)},'','id="terminal-attach" data-agent-hidden '+(available?'':'disabled')),btn('Back to thread',()=>{$('#tab-threads').click();focus('#tab-threads')}))
    }
    terminalView(false)
    S.selectThreadTab=(id,user)=>{
      s.nativeTab=id
      if(user&&s.panel)switchView('#tab-'+id)
    }
    const active=page==='thread'||['diff','sandbox-terminal'].includes(page)?'thread':page
    const sb=$(`.tree__row--sb[href="${active}.html"]`)
    if(sb){sb.setAttribute('aria-current','page');delete sb.dataset.fold}
    $('.tabbar').insertAdjacentHTML('beforeend',btn('Browser',()=>{s.busyBrowser=active;open('browser')},'btn--ghost'))
  }
  mountTerminalPanel()
  const planEffectItem=e=>`<li>${human(e.code)}</li>`
  const planLimitRow=l=>`<div class="kv__row"><dt>${human(l.code)}</dt><dd class="num">${l.value}</dd></div>`
  const effects=(limits=plan.limits)=>`<div class="effects"><div><h3>Reachable effects</h3><ul>${plan.effects.map(e=>planEffectItem(e)).join('')}</ul></div><div><h3>Limits</h3><dl class="kv">${limits.map(l=>planLimitRow(l)).join('')}</dl></div></div>`
  const digest=(d=plan.workflow_plan_digest,label='Plan digest')=>`<div class="digest">${sub(label)}<span>${d}</span></div>`
  const mode='Mode sets the sequence. Statechart follows guarded transitions. Autonomy sets intervention rights. Bounded nudges stop at the plan limit.'
  const runName=r=>well(r.instance_name,'operator','Instance',true)
  const summary=(r=run)=>row(pill,runName(r),state(r.status),`Lease · ${human(r.lease_state)}`)
  const modes=row('Mode · Statechart','Autonomy · Bounded nudges','Owner · Operator')
  const scope=c.definition
  const desc=()=>well(plan.description)
  function minor(label,fn,attr=''){return btn(label,fn,'plain',attr)}
  const nav=(label,dest)=>minor(label,()=>open(dest))
  const markup=(labels,rows,cls='')=>{
    const cell=(v,i)=>`<td data-label="${labels[i]}"><div>${v}</div></td>`
    return `<table class="records ${cls}"><caption class="vh">${({'Instance':'Workflow runs','Scope':'Definition copies','Time · UTC':'Stage events','Eligible':'Queue placement examples','Reference':'Planning sources','Resource':'Project resources','Dependency':'Dependency notices','Worker':'Shared workers','Policy':'Provider policies'})[labels[0]]||labels.join(' · ')}</caption><thead><tr>${labels.map(l=>'<th scope="col">'+l+'</th>').join('')}</tr></thead><tbody>${rows.map(r=>'<tr>'+r.map((v,i)=>cell(v,i)).join('')+'</tr>').join('')}</tbody></table>`
  }
  const trail=(...parts)=>`<nav aria-label="Breadcrumb" class="crumb">${parts.filter(Boolean).map(x=>'<span>'+x+'</span>').join('<span aria-hidden="true">/</span>')}</nav>`
  const toList=(defs,scoped=false)=>{
    s.defs=defs;s.scoped=scoped;s.edit=''
    if(scoped)filter.workflow='linked'
    open('workflows',defs?'#definitions-tab':'#runs-tab',true,!scoped)
  }
  const workflowTrail=(...parts)=>trail(minor('Workflows',()=>toList(true)),decision?well(selectedFlow.name,'operator','',true):minor(well(plan.name,'builtin','',true),()=>viewCopy('Recorded')),...parts)
  const settingTrail=(...parts)=>trail(minor('Settings',()=>{s.settings='Extensions';open('settings')}),...parts)
  const sim=content=>`<details class="fold sim"><summary>Scenarios</summary><div>${content}</div></details>`
  const recordResult=(type,name,result,receipt='',when='Time unavailable')=>{
    s.resolved.unshift({type,name,result,receipt,when})
    s.message=(receipt||type==='b')?resultSummary(s.resolved[0]):result
  }
  const receiptLabel=r=>r.receipt?'Receipt '+r.receipt:'Receipt unavailable'
  const resultSummary=r=>[r.name,r.result,r.when,receiptLabel(r)].join('. ')
  const displayResult=r=>`<div class="entry"><div class="acts"><strong>${esc(r.name)}</strong> <span>${esc(r.result)}</span> ${sub(esc(r.when))} <span>${esc(receiptLabel(r))}</span></div></div>`
  const stamp=()=>crew[scene]?.now?date(crew[scene].now):'15:30 CST'
  const fieldControl=(id,value,multi,extra)=>multi?`<textarea rows="5" class="input" id="${id}" ${extra}>${esc(value)}</textarea>`:`<input class="input" id="${id}" value="${esc(value)}" ${extra}>`
  const field=(id,label,value='',multi=false,extra='')=>`<label class="field">${label}${fieldControl(id,value,multi,extra)}</label>`
  const annotate=(t,source='Operator')=>{
    const id='label-'+(++seq)
    return `<span class="short-name"><bdi aria-describedby="${id}">${clean(t?.text??t)}</bdi> · <span class="sub" id="${id}">Source: ${source}</span></span>`
  }
  const enriched=(str,source)=>well(str,source,'',true)
  const writer=c.writer,handoff=c.handoff,pr=c.review
  const scenarioNames={idle:'Ready to start','lease-pending':'Lease pending','ship-running':'Live ship lane','verify-running':'Verify','verify-failed':'Verify failed','gate-open':'Code review','gate-evidence-spooled':'Paged evidence','gate-too-large':'Evidence too large','gate-revised':'Revised evidence','gate-run-paused':'Paused gate','gate-superseded':'Superseded evidence',completed:'Completed run','restart-paused':'Restart paused','restart-changed':'Batch changed',resumed:'Two active runs · Recovered', 'decision-open':'Choice gate'}
  function samples(){
    return title('Scenarios')+sub('Design mode · Select a snapshot to restart the example. Research, access requests, launches, notices, formatted messages, queues, projects and captures use synthetic examples.')+
      section('Workspace',row(btn('Busy fleet',()=>change('busy','fleet')),btn('Queue placements',()=>change('ship-running','queue')),btn('PR review',()=>change('verify-running','review')),btn('Watch and release',()=>change('ship-running','sandbox')),minor('Side turns',openCapacity),nav('New sandbox','new-sandbox'),nav('States','states'),nav('Hostile content','hostile')))+
      section('Delivery pipeline',row(...Object.entries(scenarioNames).map(([k,v])=>btn(v,()=>change(k,sampleScenarioPage(k)),scene===k?'btn--primary':''))))+
      section('Health snapshots',row(...Object.entries({empty:'Empty',stale:'Stale',denied:'Unavailable',loading:'Loading'}).map(([k,v])=>btn(v,()=>change(k,'fleet')))))+
      section('Local packages',row(btn('Empty installation',()=>{s.empty=true;open('extensions')}),btn('Populated installation',()=>{s.empty=false;open('extensions')})))
  }
  const sampleScenarioPage=(k)=>{
    if(k==='idle')return 'workflow-definition'
    if(k==='lease-pending'||k==='restart-changed')return 'approvals'
    if(k.startsWith('gate')||k==='decision-open')return 'inbox'
    return 'workflow-run'
  }

  function frame(heading,content,label,fn,blocked='',extra=''){
    return `<section class="secframe is-arming" data-agent-hidden><div class="secframe__band">${icon('lock')}<h2 class="secframe__title">${heading}</h2><span class="secframe__tag">Operator only</span></div>
      <div class="secframe__body">${content}${blocked?note('Approval unavailable',blocked,'warn'):''}
      <div class="armline"><span class="arm"></span></div>${row(btn(label,fn,'btn--arm',`data-protected data-agent-confirm aria-disabled="true" disabled ${blocked?'data-blocked':''}`),extra)}
      </div></section>`
  }
  const pin=(a)=>row(`<strong>${a.request_id}</strong>`,`Revision ${a.revision}`,state(a.status),sub('Expires '+date(a.expires_at_ms)))+digest(a.digest,'Request digest')
  function evidence(i){
    return (i.evidence||[]).map(e=>well(e)).join('')+facts(Object.fromEntries(Object.entries({'Repository':i.expected_repo_id,'Base commit':i.expected_base_commit_sha,'Commit':i.expected_commit_sha,'Tree':i.expected_tree_oid,'Artifact digest':i.expected_artifact_digest,'Review pin':i.review_pin_v2_sha256,'Content digest':i.content_digest,'Blob SHA-256':i.evidence_artifact?.blob_sha256,'Spec digest':i.spec_digest,'Plan digest':i.workflow_plan_digest}).filter(([,v])=>v)))
  }
  function replyKey(){return chosenItem?.item_id+'/'+chosenItem?.item_revision}
  function replyBox(to){
    const key=replyKey()
    return field('reply','Reply to '+to,s.replies[key]||'',true)+row(btn('Send reply',()=>{
      if(!s.replies[key]?.trim())return focus('#reply')
      s.replies[key]='';s.reply=false;s.message='Reply to '+to+' simulated locally.';refresh('#panel-status')
    }),btn('Cancel',()=>{s.reply=false;refresh('#panel-close')}))
  }

  // A result must match its snapshot, item, action and revision. No fallback receipt.
  const chosenItem=pickChosenItem()
  function pickChosenItem(){
    if(scene==='gate-revised'&&!s.reviewed)return crew['gate-open'].views['inbox.get:hi-pl-01']
    return item
  }
  function gateOutcomeLabel(positive){
    if(positive)return 'Marked reviewed'
    return decision?'Option 2 recorded':'Rejected'
  }
  function gateEvidencePages(artifact,shown){
    return section('Mock evidence · Preview excerpts',
      row(...[1,2,3].map(n=>btn('Page '+n,()=>{s.evidence=n;if(!s.seen.includes(n)){s.seen.push(n)}refresh('#evidence-page')},n===s.evidence?'btn--primary':'',n===s.evidence?'aria-current="page"':'')))+
      `<div tabindex="-1" id="evidence-page">${s.seen.length} of ${artifact.total_pages} pages viewed${shown?well(shown.page,'sandbox','Page '+shown.page_number):''}</div>`)
  }
  function gateRevisionNote(stale,revised){
    if(stale)return note('STALE_ITEM_REVISION','A replacement is available. This revision cannot be used.'+row(btn('Refresh revision',()=>{s.reviewed=true;s.seen=[];s.evidence=0;s.message='Revision 2 loaded. Previous evidence review cleared. No matching success supplied.';refresh('#panel-status')})),'warn')
    return revised?note('Revision 2 · Outcome unavailable','The supplied result applies only to the stale revision. This review remains unresolved.','warn'):''
  }
  function gateCard(){
    const i=chosenItem,artifact=i.evidence_artifact,paged=artifact&&!artifact.content_too_large,paused=scene==='gate-run-paused',revised=scene==='gate-revised',stale=revised&&!s.reviewed
    if(i?.status!=='pending')return note('No pending decision',scene==='gate-superseded'?'Superseded · Lease revoked.':'Use Show resolved for past decisions.')
    const unread=paged&&s.seen.length<artifact.total_pages
    const reviewBlocked=()=>unread||!i.review_ready||!i.pin_verified||artifact?.content_too_large
    function resolve(a){
      if(revised||paused||s.resolution||i!==item||!i.actions.includes(a))return
      const positive=a.kind==='mark_reviewed'
      if(positive&&(reviewBlocked()||i.item_revision!==1))return
      const result=commands.resolve.find(x=>x.scenario==='pl-'+scene&&x.result.receipt_id&&x.result.invalidates.some(v=>v.topic==='human_inbox'&&v.key===i.item_id))
      const allowed=decision&&a.ordinal===2||positive||artifact?.content_too_large&&a.kind==='reject'
      if(!result||!allowed){s.message='No matching outcome supplied. This decision remains pending.';refresh('#panel-status');return}
      const outcome=gateOutcomeLabel(positive)
      const id=result.result.receipt_id
      recordResult('b',i.item_id+' · Revision '+i.item_revision,outcome,id,positive?date(crew.completed.now):'Time unavailable')
      s.resolution=outcome;s.receipt=id
      if(positive){s.scene=s.lastCrew='completed';s.node=null;s.inspect=true}
      s.panel.key='receipt';refresh('#receipt')
    }
    const shown=views['inbox.artifact:'+i.item_id+':'+s.evidence]
    const pages=paged?gateEvidencePages(artifact,shown):''
    const actionButton=a=>btn(human(a.kind),()=>resolve(a),a.kind==='mark_reviewed'?'btn--primary':'',revised||paused||a.kind==='mark_reviewed'&&reviewBlocked()?'disabled':'')
    const controls=i.actions.map(a=>a.label?row(well(a.label),btn('Choose option '+a.ordinal,()=>resolve(a))):actionButton(a)).join('')
    return `<article class="review-item">
      ${row('<h2>'+(decision?'Choice':'Code review')+'</h2>',pill,state(i.status),human(i.severity)+' severity')}
      ${facts({From:human(i.source_kind),Run:minor(i.workflow_run_id+' · '+(decision?'Choice':'Stage '+(current+1)),()=>showRun(current)),Sandbox:minor('local / '+esc(i.target_addr),()=>thread(Math.max(0,laneIndex),true)),Lane:'Only this lane waits. Other lanes can continue.',Pins:i.pin_verified?'Verified by host':'Unavailable'})}
      ${well(i.summary_md,'builtin','Summary')}
      ${paused?note('RUN_PAUSED','Review the paused lease before deciding.'+row(btn('Review paused lease',()=>panel('a','batch'))),'warn'):''}
      ${gateRevisionNote(stale,revised)}
      ${artifact?.content_too_large?note('Evidence too large',artifact.size_bytes+' bytes. Use Request changes to ask the author for a smaller submission.','warn'):''}
      ${section(decision?'Decision':'Review',i.evidence.map(e=>well(e)).join('')+pages)}
      ${unread?sub('Read every page to enable Mark reviewed.'):''}${row(controls)}
      ${row(minor('Full evidence',()=>{showRun(current);s.focus='#bound-evidence'},'id="full-evidence"'),minor('Reply to author',()=>{s.reply=replyKey();refresh('#reply')}),minor('Open conversation',()=>thread(0,true)))}
      ${s.reply===replyKey()?replyBox('Built-in description author'):''}</article>`
  }
  function batchCard(){
    const paused=scene==='gate-run-paused'
    const a=views['approval.get:'+(paused?'apr-pl-06':'apr-pl-02')]
    if(a?.status!=='pending')return note('Review unavailable','No matching pending request.')
    const d=a.kind_body,stale=s.batchStale||scene==='restart-changed'
    const recovered=crew.resumed.views['approval.get:apr-pl-02']
    const sameBatch=['request_id','revision','digest','subject','kind_body'].every(k=>JSON.stringify(a[k])===JSON.stringify(recovered[k]))
    const granted=sameBatch&&recovered.status==='approved'&&commands.resume.find(x=>x.scenario==='pl-restart-recovered'&&x.result.invalidates?.some(v=>v.key===a.request_id))
    const blocked=batchBlockedReason(paused,stale,granted)
    const supersede=()=>{
      s.scene=s.lastCrew='restart-changed';s.batchStale=true
      s.message='CARD_SUPERSEDED · The old batch decision is blocked.'
      refresh('#panel-status')
    }
    const accept=()=>{
      if(blocked||!granted)return
      if(!s.recovered){supersede();return}
      recordResult('a',a.request_id+' · Revision '+a.revision,'Resumed',granted.result.receipt_id,date(crew.resumed.now))
      change('resumed','workflow-run')
    }
    function batchExtraActions(){
      if(paused)return ''
      return stale?btn('Refresh review',()=>{s.batchStale=true;s.message=blocked;refresh('#panel-status')})+btn('Open recovered example',()=>{resetScene('restart-paused');s.recovered=true;go(path('workflow-run'),true)}):sim(btn('Simulate batch change',supersede))
    }
    return frame(paused?'Paused gate lease':'Batch resume review',pin(a)+(s.recovered?note('Recovered example','Separate successful replay. The superseded card remains blocked.'): '')+well(a.intent)+
      facts({'Worker':a.subject.worker_enrollment,'Job':a.subject.job_incarnation,'Daemon':d.daemon_incarnation})+
      section('Eligible runs',d.runs.map(r=>`<div class="entry">${row(runName(r),r.run_id,'Grant generation '+r.grant_generation,'State v'+r.state_version)}${digest(r.head_hash,'Head')}${digest(r.workflow_plan_digest)}${fold('Remaining limits and effects',effects(r.remaining_limits)+sub('Expires '+date(r.lease_expires_at_ms)))}</div>`).join(''))+
      section('Held apart',d.held_apart.map(h=>row(runName(runs.find(r=>r.run_id===h.run_id)),h.run_id,human(h.reason))).join('')||'None')+
      sub('Only eligible leases resume. No new grants.'),'Approve &amp; Resume',accept,blocked,
      batchExtraActions())
  }
  const batchBlockedReason=(paused,stale,granted)=>{
    if(paused)return 'No successful outcome supplied for apr-pl-06. This gate remains paused.'
    if(stale)return 'CARD_SUPERSEDED · Refresh returned the same request, revision, digest and held set. A new review identity is required.'
    return granted?'':'No matching recovered batch.'
  }
  function leaseCard(){
    const a=views['approval.get:apr-pl-01']
    if(!pending||a?.status!=='pending')return note('No pending lease','Return to the draft and request a new review.')
    const f=s.request||commands.start[0].inputs
    const changed=Object.keys(fields).some(k=>f[k]!==defaultsForm[k]||f[k]!== (a.kind_body.inputs[k]?.text??a.kind_body.inputs[k]))||a.request_id!==commands.start[0].result.request_id||a.kind_body.workflow_plan_digest!==commands.start[0].result.workflow_plan_digest
    const block=changed?'No matching request or digest. Restore the supplied inputs.':s.blocked
    return frame('Workflow run lease',row(pill,'Proposal · No active run')+pin(a)+well(plan.name)+row('crew-demo','Revision 1',a.subject.worker_enrollment)+
      Object.entries(fields).map(([k,v])=>well(f[k],'operator',v)).join('')+digest()+effects()+
      note('Security changes','Acquire a lane lease until '+date(a.kind_body.lease_expires_at_ms)+'. No new grants, target scope or orchestrator signals.','lock'),
      'Approve &amp; Start Run',()=>{if(block){return}recordResult('a',a.request_id+' · Revision 1','Approved','',date(crew['ship-running'].now));s.request=null;change('ship-running','workflow-run')},block,
      btn('Defer',()=>dismiss('Lease remains pending.'))+btn('Deny',()=>{recordResult('a',a.request_id+' · Revision 1','Denied');s.request=null;change('idle','start')})+
      (block?btn('Restore prerequisites',()=>{s.blocked='';refresh('#panel-status')}):sim(btn('Check prerequisites',()=>{s.blocked='CAPACITY_EXCEEDED · No free slot.';s.message=s.blocked;refresh('#panel-status')}))))
  }
  const requestNames={billing:'Account billing change',plannerEdit:'Planning workflow revision',replay:'Classifier replay',revision:'Classifier revision',push:'Ordinary push grant',force:'Force-push grant',deleteBranch:'Branch deletion grant',edit:'Definition change',guide:'Write · demo-docs/guide',launch:'Launch plan',limit:'Side-turn capacity',merge:'Merge grant',resource:'New resource',migration:'Run migration'}
  const addTuneRequestNames=names=>{
    for(const [i,name] of ['Calibration lab','Publishing lab'].entries())for(const kind of ['replay','revision'])names['tune-'+i+'-'+kind]='Classifier '+kind+' · '+name
  }
  addTuneRequestNames(requestNames)
  function request(key){
    s.requests[key]=true
    panel('a',key)
  }
  function proposal(key){
    if(!s.requests[key])return note('Request unavailable','This review is no longer pending.')
    if(key==='billing')return billingApproval()
    if(key==='plannerEdit')return planApproval()
    if(key.startsWith('tune-'))return tuneApproval(key)
    const edited=key==='edit',launch=key==='launch'
    const blocked=proposalBlockedReason(key,edited,launch)
    const data=proposalContent(key,edited,launch)
    const finish=result=>{
      if(result==='Approved'&&blocked)return
      delete s.requests[key]
      const yes=result==='Approved'
      recordResult('a',requestNames[key],result)
      if(edited&&yes){
        if(!exactEdit(s.editor)||s.staged!==editSignature())return
        s.active='Project';s.editor.published=true;s.staged=null;s.panel=null;s.defs=true;s.copy='Project'
        s.message='Revision 5 active for crew-demo. Recorded runs remain pinned to revision 1.'
        open('workflow-definition','#feedback')
        return
      }
      if(launch){s.launchOutcome=result;if(yes){launchSuccess();return}}
      if(['push','force','deleteBranch','merge'].includes(key))s.grantResults[key]=result
      if(key==='guide')s.guide=result
      if(key==='limit'&&yes)s.drain=0
      dismiss(requestNames[key]+' · '+result)
    }
    return frame(requestNames[key],data,proposalApproveLabel(edited,launch),()=>finish('Approved'),blocked,
      btn(launch?'Refuse':'Deny',()=>finish(launch?'Refused':'Denied'))+btn('Cancel request',()=>finish('Cancelled')))
  }
  function proposalBlockedReason(key,edited,launch){
    if(edited&&(!s.staged||!exactEdit(s.editor)||s.staged!==editSignature()))return 'Candidate changed. Stage an exact revision with a matching digest.'
    if(launch&&(!s.launchPreview||s.launchPreview!==launchSignature()||launchBlock()))return 'Refresh the launch plan before approval.'
    return ['merge','push','force','deleteBranch','resource','migration'].includes(key)?'No matching grant digest or revision supplied.':''
  }
  function proposalContent(key,edited,launch){
    if(edited)return diffEdit()
    if(launch)return launchFacts()
    if(key==='guide')return facts({Resource:'demo-docs/guide',Current:'Read-only',Requested:'Write',Scope:'Required · this run only',Reason:'Update guide for the delivery step'})
    if(key==='limit')return facts({Scope:'Workstation',Current:'4 active slots',Proposed:'2 active slots. Drain existing turns.'})
    if(key==='resource')return facts({Resource:esc(s.resourceName),Default:esc(s.resourceType)})
    if(!['merge','push','force','deleteBranch'].includes(key))return 'Running revision 1 stays pinned.'
    return facts({Repository:'demo-org/app',Operation:requestNames[key],Scope:'This operation only',Head:pr.head,Current:pr.supervisor_grants.join(' · ')})+(key==='merge'?mergeContext()+row(minor('Human Inbox',mergeInbox)): '')
  }
  const proposalApproveLabel=(edited,launch)=>{
    if(edited)return 'Confirm approval'
    return launch?'Approve launch':'Approve change'
  }
  function busyItem(i){
    return section(i.kind,row(icon(i.severity==='high'?'warn':'tray'),human(i.severity)+' severity',i.item_id,i.item_id==='hi-3'?'local / review-auth · Advisory':'')+
      well(i.title,'fixture','Title')+well(i.summary,'fixture','Summary')+row(...i.actions.map(label=>btn(label,()=>{
        if(label==='Open thread'){open('thread-2');return}
        s.busyDone??={};s.busyDone[i.item_id]=true;recordResult('b',i.item_id,label);s.panel.key='receipt';refresh('#receipt')
      }))))
  }
  function decisions(type,key){
    const a=type==='a',entries=a?approvalDecisionEntries():inboxDecisionEntries()
    const historyRows=s.resolved.filter(r=>r.type===type)
    const receipt=key==='receipt'&&historyRows.length
    const toggle=btn('Show resolved',()=>{s.showResolved=!s.showResolved;refresh('#show-resolved')},'plain','id="show-resolved" role="checkbox" aria-checked="'+!!s.showResolved+'"')
    return (s.watching?note('Writer still visible','Desk retains its hold while the thread is visible.'):'')+
      (receipt?decisionReceipt(historyRows[0]):'')+
      (scene==='gate-superseded'&&!a?note('Superseded · Lease revoked','No decision is available.','warn'):'')+
      (a&&isBusy&&(!key||key==='busy')?'<div id="apr-summary" role="status"></div>'+busyRequests:'')+
      decisionRows(entries,key,a)+
      row(toggle,sub(historyRows.length+' resolved'))+(s.showResolved?historyRows.map(displayResult).join(''):'')
  }
  function approvalDecisionEntries(){
    const entries=[]
    if(pending)entries.push(['lease','crew-demo / oc-sandbox · apr-pl-01',()=>leaseCard(),well((s.request||defaultsForm).instance_name,'operator','Instance',true)])
    if(batch||scene==='gate-run-paused')entries.push(['batch',batch?'Batch resume · apr-pl-02':'Paused gate · apr-pl-06',batchCard])
    for(const k of Object.keys(s.requests)){
      const label=approvalRequestLabel(k)
      entries.push([k,esc(label),()=>k.includes('/')?planningRequest(k):proposal(k)])
    }
    return entries
  }
  function approvalRequestLabel(k){
    if(k.startsWith('delivery/'))return 'Local delivery · Proposal '+k.split('/')[1]
    if(k.startsWith('read/'))return 'Read specs · '+k.split('/')[2]
    if(k.startsWith('lookup/'))return 'Research admission · '+k.split('/')[2]
    if(k.startsWith('permit/'))return 'Planning admission · '+k.split('/')[2]
    return requestNames[k]
  }
  function inboxDecisionEntries(){
    const entries=[]
    clarifyDecisionEntries(entries)
    busyDecisionEntries(entries)
    if(s.windows.length&&s.turn!==1)entries.push(['hold','Transition held · crew-impl',()=>holds(true)])
    for(const l of labs)if(l.events.length)entries.push(['drift-'+l.i,'System-1 drift · '+l.project+' · Revision '+l.active+' · '+l.events.length,()=>drift(l)])
    if(s.pr)entries.push(['pr','PR review · '+pr.head,prCard])
    if(chosenItem?.status==='pending'&&!s.resolution)entries.push(['gate',(decision?'Choice':'Human review')+' · Revision '+chosenItem.item_revision,gateCard,well(chosenItem.title,'builtin','',true)])
    return entries
  }
  function clarifyDecisionEntries(entries){
    for(const d of Object.values(s.planDrafts))if(d.deferred)entries.push(['clarify/'+d.key,'Planning question · '+esc(d.project),()=>section('Which verification should the PRD require?',sub('Recommendation · Build and tests')+(d.lease?question(d):sub('Planning stopped.')))])
  }
  function busyDecisionEntries(entries){
    if(isBusy)for(const i of busy.human_inbox)if(!s.busyDone?.[i.item_id])entries.push([i.item_id,i.kind+' · '+i.item_id,()=>busyItem(i),well(i.title,'fixture','',true)])
  }
  function decisionReceipt(r){
    return `<div id="receipt" role="group" aria-label="${esc(resultSummary(r))}" tabindex="-1">${displayResult(r)}${scene==='completed'?row('Lane lease released',primary('Return to run',()=>showRun())):''}</div>`
  }
  function decisionRows(entries,key,a){
    if(entries.length)return entries.map(entry=>decisionRow(entry,key)).join('')
    if(a&&isBusy)return ''
    return sub(a?'No pending approvals':'No pending decisions')
  }
  function decisionRow([id,label,content,extra=''],key){
    const attrs='id="req-'+esc(id)+'" aria-expanded="'+(key===id)+'"'
    return `<div class="pending-row">${btn(icon(key===id?'chevd':'chevr')+label+extra,()=>{s.panel.key=key===id?'':id;refresh('#req-'+CSS.escape(id))},'pending-toggle',attrs)}${key===id?content():''}</div>`
  }

  function workflows(){
    const defs=s.defs||false
    const tab=t=>{s.defs=t;switchView(t?'#definitions-tab':'#runs-tab')}
    onDoc('keydown',e=>{
      if(!e.target.closest('#workflow-tabs'))return
      const target={ArrowLeft:!defs,ArrowRight:!defs,Home:true,End:false}[e.key]
      if(target!==undefined){e.preventDefault();if(target!==defs)tab(target)}
    })
    const panelId=defs?'definitions':'runs'
    const tabButton=(k,i)=>`<button type="button" class="tab" role="tab" aria-controls="${k}-panel" aria-selected="${panelId===k}" tabindex="${panelId===k?0:-1}" id="${k}-tab" ${bind(()=>tab(!i))}>${human(k)}</button>`
    const bar=`<div class="tabs" role="tablist" aria-label="Workflows" id="workflow-tabs">${['definitions','runs'].map((k,i)=>tabButton(k,i)).join('')}</div><div id="${defs?'runs':'definitions'}-panel" role="tabpanel" aria-labelledby="${defs?'runs':'definitions'}-tab" hidden></div><div class="stack" role="tabpanel" aria-labelledby="${panelId}-tab" id="${panelId}-panel">`
    const list=workflowListItems(defs)
    const fields={owner:['Operator','Orchestrator'],mode:['Statechart'],autonomy:['Nudge bounded'],status:['Running','Paused','Failed','Completed','Revoked'],lease:['Active','Released','Reconfirm required','Revoked']}
    const filters=Object.entries(fields).map(([key,values])=>picker('find-'+key,({lease:'Lease state'})[key]||human(key),{all:'All',...Object.fromEntries(values.map(t=>[t.replaceAll(' ','_').toLowerCase(),t]))},s.search[key]||'all',v=>{s.search[key]=v;refresh('#find-'+key)})).join('')
    const filtered=list.filter(x=>Object.entries(s.search).every(([k,v])=>v==='all'||(defs?runs.some(r=>r.workflow_id===x.workflow_id&&r[({owner:'owner_role',lease:'lease_state'})[k]||k]===v)||x[k]===v||k==='owner'&&v==='operator':x[({owner:'owner_role',lease:'lease_state'})[k]||k]===v)))
    const clearFind=btn('Clear filters',()=>{s.search={};refresh('#find-owner')})
    const activeFilters=Object.values(s.search).some(v=>v!=='all')
    const emptyNote=()=>{
      if(list.length)return note('No matches',clearFind)
      return note('No '+(defs?'definitions':'runs'),btn('Definitions',()=>tab(true)))
    }
    const results=()=>{
      if(!filtered.length)return emptyNote()
      return defs?definitions(filtered):section('Runs · '+filtered.length,markup(['Instance','Owner','Mode','Autonomy','Status','Lease','Stage','Blocker','Action'],filtered.map(r=>{
          const n=views['workflow.run:'+r.run_id]?.current_node_ref
          return [annotate(r.instance_name)+sub(r.run_id),human(r.owner_role),human(r.mode),human(r.autonomy),state(r.status),human(r.lease_state),
            workflowRunStage(n),blocker(r)||'None',primary('Open run',()=>showRun(null,r.run_id),'aria-label="Open run '+esc(r.instance_name.text??r.instance_name)+' · '+r.run_id+'"')]
        }),'runs'))
    }
    return (s.scoped&&!defs?workflowTrail('Runs'):'')+title('Workflows',back(),sub(stamp()))+
      bar+
      `<div class="acts find">${filters}${activeFilters?clearFind:''}</div>`+
      fold('Mode and autonomy',mode)+
      (pending?note('Lease proposal · No active run',minor(icon('lock')+'Review pending lease',()=>panel('a','lease'))):'')+
      results()+(!defs?section('Project queue · crew-demo',queueRows(c.project)):'')+'</div>'
  }
  function workflowListItems(defs){
    if(defs)return [...(lists.workflows||[])]
    return s.scoped?runs.filter(r=>r.workflow_id===selectedFlow.workflow_id):runs
  }
  function workflowRunStage(n){
    if(n==null)return 'Unavailable'
    if(decision)return 'Choice gate'
    return 'Stage '+(n+1)+' '+(n>=3?annotate(plan.stages[n].name,'Built-in'):well(plan.stages[n].name,'builtin','',true))
  }
  function blocker(r){
    if(r.status==='paused'&&scene==='resumed')return human(views['approval.get:apr-pl-02'].kind_body.held_apart.find(h=>h.run_id===r.run_id)?.reason)
    if(r.status==='paused')return minor(icon('lock')+'Resume review',()=>panel('a','batch'))
    if(r.status==='failed')return 'Retry exhausted'
    if(chosenItem?.status==='pending'&&!s.resolution)return minor(icon('tray')+'Human review',()=>panel('b','gate'))
    if(r.run_id===c.run&&s.windows.length)return minor(icon('tray')+'Transition held',()=>panel('b','hold'))
    return ''
  }
  function queueRows(place){
    const items=c.queues.filter(q=>q.placements.includes(place))
    if(!items.length)return ''
    return row(pill,'<strong>Queue examples · Companion specimens</strong>',sub('Independent of the active lease and submitted drafts. Position unavailable.'))+markup(['Eligible','Readiness','Approval','Blocker','Capacity','View'],items.map(q=>{
      const single=q.placements.length===3
      return [(q.eligible||q.eligible_projects).join(' · '),'Waiting',single?row(minor(icon('lock')+'Lease pending',()=>panel('queue')),sub('Request ID unavailable')):'Not requested',
        q.blocker,queueCapacityLabel(single,q),row(...q.placements.filter(p=>p!==place).map(p=>queuePlacementLink(p)))]
    }))
  }
  const queueCapacityLabel=(single,q)=>{
    if(single)return 'Unavailable'
    return q.eligible?'No free slot':'shared-build · 2/2'
  }
  function queuePlacementLink(p){
    if(p==='run')return run?.run_id===c.run?minor('Run queue',()=>{showRun();s.focus='#run-queue'}):sub('No matching run in this snapshot')
    if(p===c.project)return minor('Project queue',()=>{s.expanded=c.project;open('projects','#project-queue')})
    return participant(boxes[0])&&boxes[0].addr===p?minor('Sandbox detail',()=>{thread(0);s.sandboxTab='Workflow'}):sub('No matching sandbox in this snapshot')
  }
  function copyInfo(k='Recorded'){
    return {
      Recorded:['Recorded delivery replay',1,'crew-demo · Recorded runs'],
      Seed:['Built-in seed',1,'Immutable source · v2 available'],
      Global:['Global',3,'Projects without a copy'],
      Project:['Project · crew-demo',s.active==='Project'?5:4,'crew-demo'],
      Docs:['Project · docs-demo',3,'Inherits Global']
    }[k]
  }
  function viewCopy(k){
    s.planningView=null
    s.copy=k
    if(page==='workflow-definition')switchView('#page-title')
    else open('workflow-definition','#page-title')
  }
  function scopeActions(k,detail=false){
    const [label]=copyInfo(k),recorded=k==='Recorded',canEdit=['Global','Project'].includes(k)
    return row(!detail?btn('View '+label,()=>viewCopy(k),'','id="view-'+k+'" aria-label="View '+label+'"'):'',
      recorded||k==='Project'||k==='Docs'?primary('Start / Queue run',()=>start(k),'aria-label="Start / Queue run · '+label+'"'):'',
      scopeEditAction(k,recorded,canEdit),
      scopeCopyAction(k),
      canEdit?btn('Archive and recopy',()=>{s.recycle=k;refresh('#recycle')},'','aria-label="Archive and recopy '+label+'"'):'')
  }
  function scopeEditAction(k,recorded,canEdit){
    if(recorded)return minor('View runs',()=>toList(false,true))
    if(!canEdit)return ''
    return btn(k==='Project'?'Edit project copy':'Edit global',()=>editScope(k))
  }
  function scopeCopyAction(k){
    if(k==='Seed'||k==='Docs')return btn('Copy to project and edit',()=>editScope('Copy',k))
    return k==='Global'?minor('Copy to project and edit',()=>editScope('Copy',k)):''
  }
  function recycleBox(){
    return s.recycle?section('Replace '+copyInfo(s.recycle)[0]+' copy',sub('Prepare a replacement from v2. The current copy stays effective until approval. Existing runs stay pinned.')+
      row(btn('Cancel',()=>{s.recycle=null;refresh('#page-title')}),btn('Archive and recopy v2',()=>{const k=s.recycle;s.recycle=null;editScope(k,'v2')})),'recycle'):''
  }
  function definitions(filtered){
    const count=runs.filter(r=>r.workflow_id===plan.workflow_id&&['running','paused'].includes(r.status)).length
    function summary(id,name,meta,content,action=''){
      const on=s.definitionOpen===id
      return `<article class="entry"><div class="summary-line acts">
        ${btn(icon(on?'chevd':'chevr'),()=>{s.definitionOpen=on?'':id;s.recycle=null;switchView('#def-'+id)},'btn--ghost',`id="def-${id}" aria-expanded="${on}" aria-label="Details for ${esc(name.text??name)}"`)}
        ${well(name,'builtin','',true)}${sub(meta)}${action}</div>
        ${on?'<div class="stack definition-body">'+content+'</div>':''}</article>`
    }
    const other=filtered.filter(x=>x.workflow_id!==plan.workflow_id).map((x,i)=>summary('flow-'+i,x.name,'Revision '+x.workflow_rev,sub('No start proposal supplied')+minor('View runs',()=>toList(false,true)))).join('')
    if(!filtered.some(x=>x.workflow_id===plan.workflow_id))return other
    const planningRow=summary('planning','Standard planning','Built-in seed · Revision 1',
      well('Resolve open questions and draft the PRD.')+
      markup(['Scope','Revision','Actions'],[
        ['Built-in seed','1 · Immutable',planLink('seed')],
        ['Global',String(implementation('global').rev),planLink('global')],
        ...s.projects.map(p=>[well(p.name,'operator','Project',true),implementation('project',p.name).rev,planLink('project',p.name)])
      ]))
    const table=markup(['Scope','Revision','Used by','Active runs','Actions'],['Seed','Global','Project','Docs'].map(k=>{
      const [label,rev,usage]=copyInfo(k)
      return ['<strong>'+label+'</strong>',(k==='Docs'?'No copy · Global ':'')+'Revision '+rev+sub('Source v1'),usage,'0',scopeActions(k)]
    }),'copies')
    return summary('delivery',plan.name,'crew-demo · Revision '+copyInfo('Project')[1]+' · 0 active',
      desc()+sub('Statechart · Bounded nudges · Existing runs stay pinned. Scoped delivery approvals unavailable.')+table+recycleBox(),
      primary('Start / Queue run',()=>start('Project'),'aria-label="Start / Queue run · Project · crew-demo"'))+
      summary('recorded',plan.name,'Recorded replay · Built-in revision 1 · '+count+' active',
        desc()+sub('Every start requires delivery approval. Plan digest …'+plan.workflow_plan_digest.slice(-12))+scopeActions('Recorded'))+(Object.values(s.search).some(v=>v!=='all')?'':planningRow)+other
  }
  // An edit is a working copy. Only a fully matched project change has a supplied digest.
  function newEditor(kind='Project',source='',project=c.project){
    const global=kind==='Global',copy=kind==='Copy'
    const target=global?kind:project
    const base=editorBaseRevision(copy,global,source,project)
    const before=base===5?scope.after:scope.before
    const recipient=!global&&s.orchs.includes(project)?project:null
    const serial=(s.editSerial||0)+1
    s.editSerial=serial
    return {kind,project,target,source,base,before,value:before,recipient,turns:[],serial}
  }
  function editorBaseRevision(copy,global,source,project){
    if(copy){
      if(source==='Global'||source==='Docs')return 3
      return source==='v2'?2:1
    }
    if(global)return 3
    return project===c.project&&s.active==='Project'?5:4
  }
  function editScope(kind,source=''){
    s.planningView=null
    s.tuning=false
    s.editFrom=currentSlot
    if(page==='workflows')s.copy=kind==='Copy'?source:kind
    if(!s.editor||s.editor.kind!==kind||s.editor.source!==source||s.editor.published){
      resetEdit(newEditor(kind,source,source==='Docs'?'docs-demo':c.project))
    }
    open('edit','#page-title')
  }
  function resetEdit(d){
    s.editor=d;s.staged=null;delete s.requests.edit
  }
  function editSignature(d=s.editor){
    return JSON.stringify([d.serial,d.target,d.source,d.base,d.value,d.turns.length,d.recipient,d.conflict])
  }
  function exactEdit(d){
    return d?.kind==='Project'&&d.project===c.project&&!d.source&&d.base===4&&d.value===scope.after&&!d.conflict&&!s.active&&
      !d.stageChange&&(!d.recipient||s.orchs.includes(d.recipient))
  }
  function editContext(d){
    return 'Edit '+plan.name.text+' · '+(d.kind==='Global'?d.kind:'Project '+d.project)+' · Base revision '+d.base+' · Draft '+d.serial
  }
  function editTurns(d){
    return d.turns.map(t=>`<div class="entry">${sub(icon('lock')+esc(t.context))}${well(t.prompt,'operator')}${well(t.reply,'orchestrator','Tool result')}</div>`).join('')+
      (d.published?note('Revision 5 active','The recorded run stays pinned to revision 1.'): '')
  }
  function editThread(d){
    const key=d.recipient?'project/'+d.recipient:'root'
    const t=s.conversations[key]??={items:{}}
    t.current=1
    s.localTarget=null;s.projectThread=d.recipient
    open(d.recipient?'project-thread':'orchestrator','#conversation-title')
  }
  function applyEdit(d,prompt,failed=false){
    if(!failed){
      s.staged=null;delete s.requests.edit;invalidate('edit')
      if(/test results/i.test(prompt))d.value=scope.after
      if(/retry/i.test(prompt))d.stageChange=false
      else if(/add (a )?stage/i.test(prompt))d.stageChange=true
      else if(!/test results/i.test(prompt))d.value=prompt
    }
    const reply=editReplyText(d,prompt,failed)
    d.turns.push({prompt:prompt||'Retry edit',reply,failed,context:editContext(d)})
    d.message=null;s.message=reply
  }
  const editReplyText=(d,prompt,failed)=>{
    if(failed)return 'Edit failed. Last valid comparison retained.'
    if(d.stageChange)return 'Proposed a new stage. Transition details missing.'
    return /retry/i.test(prompt)?'Kept the original retry limit. Verify still checks test results.':'Updated the Verify prompt. Compare against the original base below.'
  }
  function editPage(){
    if(s.tuning&&s.tuneScope)return tuneEditor()
    if(s.planningView)return planningDefinition(true)
    const d=s.editor??=newEditor(),k=d.kind,copy=k==='Copy'
    const cancel=()=>{if(!revisit(s.snapshots[s.editFrom]))toList(true)}
    const invalidateEdit=()=>{s.staged=null;delete s.requests.edit;invalidate('edit')}
    const send=failed=>{
      const prompt=$('#edit-message').value.trim()
      if(!prompt&&!failed){focus('#edit-message');return}
      applyEdit(d,prompt,failed);refresh('#edit-message')
    }
    const stageChange=now=>{
      if(!exactEdit(d)||!d.turns.length){say('No matching candidate digest. Approval is unavailable.');return}
      s.staged=editSignature();s.requests.edit=true
      if(now)panel('a','edit')
      else{s.message='Revision 5 staged for approval. Effective copy unchanged.';refresh('#feedback')}
    }
    const target=editTargetLabel(d,k,copy)
    const stageButtons=()=>row(btn('Stage for approval',()=>stageChange(false),'' ,exactEdit(d)?'':'disabled'),primary('Review and approve now',()=>stageChange(true),'data-agent-hidden '+(exactEdit(d)?'':'disabled')),btn('Cancel edit',cancel))
    return trail(minor('Workflows',()=>toList(true)),minor('Definitions',()=>toList(true)),minor(well(plan.name,'builtin','',true),()=>viewCopy(s.copy||'Recorded')),'Edit')+
      title('Edit · '+target,btn('Cancel',cancel))+
      (copy?editCopyControls(d):'')+
      sub('Source · '+editSourceLabel(d.source)+' · Current copy unchanged until approval.')+
      section('/btw · Workflow edit',
        row('To '+(d.recipient?'Project orchestrator · '+esc(d.recipient):'Root Orchestrator'),minor('Open thread',()=>editThread(d)))+
        `<div role="log" class="stack" aria-label="Edit requests">${editTurns(d)}</div>`+
        (d.published?btn('View effective copy',()=>viewCopy('Project')):
        '<div class="locked">'+note('Locked context',esc(editContext(d)),'lock')+'</div>'+
        field('edit-message','Message',d.message??editDefaultMessage(d),true)+
        row(primary('Send edit',()=>send(false)),minor('Check test results too',()=>{$('#edit-message').value='Check test results too';focus('#edit-message')}),minor('Keep the existing retry limit',()=>{$('#edit-message').value='Keep the existing retry limit.';focus('#edit-message')}))+
        sim(row(btn('Failed edit',()=>send(true)),btn('Conflicting save',()=>{d.conflict=true;invalidateEdit();s.message='Base changed. Compare again before proposing.';refresh('#comparison')})))))+
      section('Cumulative comparison',diffEdit()+
        (d.conflict?note('Base changed · Approval withdrawn','Replacement content unavailable. Restore the supplied base to begin a fresh comparison.'+row(btn('Reload supplied base',()=>{resetEdit(newEditor(k,d.source,d.project));refresh('#edit-message')})),'warn'):'')+
        (d.published?'':stageButtons()),'comparison')
  }
  function editTargetLabel(d,k,copy){
    if(copy)return 'Project · '+esc(d.target)
    return k==='Project'?'Project · crew-demo':k
  }
  function editCopyControls(d){
    return row(picker('edit-project','Target project',Object.fromEntries(s.projects.filter(p=>p.folder).map(p=>[p.name,p.name])),d.target,v=>{resetEdit(newEditor('Copy',d.source,v));switchView('#edit-project')}),
        picker('copy-from','Copy from',{Seed:'Built-in v1',v2:'Built-in v2',Global:'Global revision 3'},d.source==='Docs'?'Global':d.source,v=>{resetEdit(newEditor('Copy',v,d.project));refresh('#copy-from')}),
        sub('Working draft only · Changing project or source starts a separate draft.'))
  }
  const editSourceLabel=(source)=>{
    if(source==='v2')return 'Built-in v2'
    return source==='Global'||source==='Docs'?'Global revision 3':'Built-in v1'
  }
  const editDefaultMessage=(d)=>{
    if(!d.turns.length)return 'Check test results too'
    return d.turns.length===1?'Keep the existing retry limit.':''
  }
  function diffEdit(){
    const d=s.editor
    if(!d)return sub('No working draft.')
    const exact=exactEdit(d)||d.published
    return row(pill,esc(editContext(d)))+
      sub('Requests · '+d.turns.length+' · Verify is Stage 2. '+(d.turns.some(t=>!t.failed&&/retry/i.test(t.prompt))?'Existing retry limit retained by request.':''))+
      `<div class="columns comparison">${['Before · Revision '+d.base,'After · '+(exact?'Candidate 5':'Working draft')].map((t,i)=>section(t,
        sub(i&&d.value!==d.before?'Changed · Verify prompt':'Original prompt')+well(i?d.value:d.before,i&&d.value!==d.before?'orchestrator':scope.source,'Verify prompt')+
        ((i&&d.stageChange?note('Stage requested','Missing transitions. Showing last connected path.','warn'):'')+diagram(false,true)))).join('')}</div>`+
      digest(exact?scope.candidate_digest:'Unavailable · No matching proposal','Candidate digest')+
      note('Security changes','Grants and leases unchanged. '+(d.stageChange?'Stage comparison incomplete.':'Stages, transitions, retry limit and effects unchanged.')+' Running instances remain on revision 1.')+fold('Source effects and limits',effects())
  }
  const kinds=['LLM lane','Deterministic host action','Human gate','Terminal','Terminal','Terminal']
  function stageState(i){
    if(i===current)return gate&&run.status==='running'?'waiting':run.status
    const event=detail.step_log?.findLast(e=>e.node_ref===i)
    if(!event)return 'not_reached'
    return event.outcome_code==='error'?'error':'completed'
  }
  function diagram(live=false,small=false,overrides=[]){
    const names=plan.stages.map((n,i)=>({...n,name:overrides[i]||n.name}))
    const routes=i=>plan.transitions.filter(t=>t.from_ref===i).map(({to_ref:j})=>`<span class="route">${stageRouteVerb(i,j)} Stage ${j+1} · ${well(names[j].name,'builtin','',true)}</span>`).join('')
    const nodes=names.map((n,i)=>{
      const active=live&&current===i,inspect=live&&!s.panel&&s.inspect!==false&&selected===i,done=live&&stageState(i)==='completed'
      const text=`<span class="node-line">${icon(['bot','gear','person','checkc','stop','error'][i])}<strong>Stage ${i+1}</strong>${well(n.name,'builtin','',true)}${live?diagramNodeState(i,active,done):''}</span>
        <span class="node-line">${sub(kinds[i])}</span>${routes(i)}`
      return live?diagramNodeButton(i,text,active,done,inspect):`<div class="node">${text}</div>`
    })
    return `<div class="graph" role="group" aria-label="Workflow stages">${nodes.slice(0,3).join('')}<div class="ends">${nodes.slice(3).join('')}</div></div>`+
      fold('Transitions · Text view',names.map((n,i)=>row('<strong>Stage '+(i+1)+'</strong>',well(n.name,'builtin','',true),i>=3?'Terminal':'')+routes(i)).join('')+sub('Guard conditions unavailable.'))
  }
  const stageRouteVerb=(i,j)=>{
    if(j<i)return 'Can return to'
    return j>=3?'Can end at':'Moves to'
  }
  function diagramNodeState(i,active,done){
    return `<span class="node-state">${active?'Current · ':''}${done?icon('checkc'):''}${human(stageState(i))}</span>`
  }
  function diagramNodeButton(i,text,active,done,inspect){
    return `<button type="button" class="node ${done?'complete':''}" id="node-${i}" aria-pressed="${inspect}" ${active?'aria-current="step"':''} ${bind(()=>{s.node=i;s.inspect=true;switchView('#inspect-title')})}>${text}</button>`
  }
  function logs(events){
    return events?.length?markup(['Time · UTC','Event','Result'],events.map(l=>[time(l.at).slice(0,8),human(l.event_code)+sub(' · Host')+l.params.map(p=>well(p.value,'workflow',human(p.kind),true)).join('')+(l.detail?well(l.detail):''),state(l.outcome_code)]),'events-table'):sub('Step log unavailable.')
  }
  function runTools(){
    if(run.status==='paused')return row(blocker(run),sub('Lease paused · Only eligible runs can resume.'))
    if(run.status==='revoked')return note('Lease revoked','Evidence superseded. Start a new proposal from Definitions.')
    if(run.run_id===c.run&&(s.turn===1||s.windows.length))return row(s.turn===1?'Queued operator turn precedes advance.':'Transition held',btn('Open live writer',()=>thread(0)),blocker(run))
    if(scene==='completed')return row(icon('checkc'),'Reviewed · '+(s.receipt||commands.resolve[0].result.receipt_id)+' · Lane lease released',nav('History','history'))
    if(run.status==='failed')return note('Verification failed · Retry exhausted',minor('View definition',()=>viewCopy('Recorded')),'error')
    if(gate||decision)return row(blocker(run),s.resolution?'Decision recorded. No later snapshot supplied.':'Blocked · Only this lane waits')
    if(run.run_id!==c.run)return sub('No further snapshot available.')
    return row(current===0?btn('Open lane thread',()=>thread(0)):'Verification in progress',sim(current===1?row(btn('Finish verification',()=>change('gate-open','workflow-run')),btn('Exhaust retry',()=>change('verify-failed','workflow-run'))):btn('Advance to Verify',()=>change('verify-running','workflow-run'))))
  }
  function closeInspector(){s.inspect=false;refresh('#node-'+selected)}
  function inspectorStageLinks(){
    if(selected===0&&laneIndex>=0)return row(btn('Open lane thread',()=>thread(laneIndex),'','id="lane-thread"'),run.run_id===c.run?nav('History','history'):'')
    return selected===2&&chosenItem?row(btn('Human Inbox',()=>panel('b','gate'))):''
  }
  function inspectorArtifacts(){
    if(run.run_id===c.run&&selected<3&&scene!=='ship-running')return section(selected?'Earlier artifacts · Ship lane':'Ship lane artifacts',row(nav('Saved captures','browser'),btn('Handoff checkpoint',checkpoint))+sub(c.handoff.package))
    return sub('Artifacts unavailable.')
  }
  function runPage(){
    if(!detail?.step_log)return title('Workflow run')+note('Run detail unavailable',nav('Workflows','workflows'))
    const n=plan.stages[selected]
    const inspector=`<aside class="stack inspector" aria-labelledby="inspect-title"><div class="acts"><h2 id="inspect-title" tabindex="-1" aria-label="Node Inspector — Stage ${selected+1} · ${esc(n.name.text??n.name)}">Node Inspector — Stage ${selected+1} · ${well(n.name,'builtin','',true)}</h2>${btn(icon('close')+'Close',closeInspector,'btn--ghost push','id="inspector-close"')}</div>
      ${row(kinds[selected],state(stageState(selected)))}
      ${inspectorStageLinks()}
      ${selected===1?sub('Verify probe output unavailable.') :''}
      ${section('Step log',logs(detail.step_log.filter(l=>l.node_ref===selected)))}
      ${inspectorArtifacts()}
      ${selected===2&&chosenItem?section('Bound evidence',row('Revision '+chosenItem.item_revision,chosenItem.item_id,chosenItem.step_id||'')+evidence(chosenItem)+back(),'bound-evidence'):''}</aside>`
    return workflowTrail(minor('Runs',()=>toList(false,true)),enriched(run.instance_name,'operator'))+
      title('Workflow run',back(),pill)+row('<strong>'+run.run_id+'</strong>',state(run.status),'Revision 1','Lease · '+human(run.lease_state),sub(stamp()))+
      (runs.length>1?sub('Recovery example · Illustrative sandbox assignments. The snapshot omits lane links.'):'')+
      (s.headChanged?note('PR head changed · '+pr.new_head,'Verify this head before another PR decision. Crew review pins remain separate.','warn'):'')+
      (scene==='resumed'&&run.status==='running'?note('Resumed · '+commands.resume[0].result.receipt_id,'Eligible runs resumed. Held runs remain separate.'):'')+
      `<div class="stepbar">${runTools()}</div>`+
      (decision?section('Choice gate',well(item.title)+logs(detail.step_log)+section('Bound evidence',row(item.item_id,'Revision '+item.item_revision)+evidence(item)+back(),'bound-evidence')):
      runGrid(inspector))
  }
  function runGrid(inspector){
    return `<div class="run-grid ${s.panel||s.inspect===false?'solo':''}"><div class="stack plan">
      ${row('<h2>Execution path</h2>',...detail.lanes.map(l=>'Lane · '+l.target_addr+' · '+human(l.state)))}
      ${diagram(true)}${fold('Full step log',logs(detail.step_log))}${fold('Definition and grants',well(plan.name)+modes+effects()+digest(detail.workflow_plan_digest)+sub('Grant generation '+detail.grant_generation)+minor('View definition',()=>viewCopy('Recorded')))}
      <div id="run-surfaces" tabindex="-1">${row(minor('Metrics · Workflow surfaces',()=>{
        s.metricTab='Workflow surfaces';s.surfaceFilter={project:c.project,workflow:run.workflow_id};open('metrics','#surface-project')
      }))}${fold('Run surfaces',surfaceCards(views,run.run_id),s.focus==='#run-surfaces')}</div>
      ${run.run_id===c.run?section('Run queue',queueRows('run'),'run-queue')+row(nav('History','history'),nav('PR review','review')):''}
      </div>${!s.panel&&s.inspect!==false?inspector:''}</div>`
  }

  function definition(){
    if(s.planningView)return planningDefinition()
    const closeFolder=message=>{
      s.folder=false
      s.message=message
      refresh('#open-host-folder')
    }
    const folderResult=()=>{
      let content=''
      if(s.folder==='invalid')content=note('Invalid save · Folder unavailable','A transition has no target. The effective revision remains active. Restore a valid target and save again.'+row(btn('Restore folder',()=>closeFolder('Folder restored. The effective revision is unchanged.'))),'warn')
      else if(s.folder)content=note('Mock folder opened','Local preview only. No files were accessed.'+row(btn('Return to definition',()=>closeFolder('Folder preview closed. Returned to definition.'))))
      return `<div id="folder-result" tabindex="-1">${content}</div>`
    }
    const k=s.copy||'Recorded',[label,rev,usage]=copyInfo(k)
    return trail(minor('Workflows',()=>toList(true)),minor('Definitions',()=>toList(true)),label)+
    title('Workflow definition · '+label,back())+row(well(plan.name,'builtin','Name',true),'Source v1 · Revision '+rev,usage)+
    scopeActions(k,true)+recycleBox()+(k==='Recorded'?'':sub('Scoped example · Exact delivery proposal unavailable.'))+
    definitionVerifyPrompt(k,rev)+desc()+
    `<div class="columns"><div class="stack">${section('Stages and transitions',diagram())}</div><div class="stack">${section('Plan',modes+sub(mode)+effects()+(k==='Recorded'?digest():sub('Source plan shown · No execution digest for this copy.')))}
    ${section('Host folder',row(btn('Open host folder',()=>{s.folder=true;refresh('#folder-result')},'','id="open-host-folder"'),btn('Invalid save',()=>{s.folder='invalid';refresh('#folder-result')}))+
    folderResult())}</div></div>`
  }
  function definitionVerifyPrompt(k,rev){
    if(k!=='Project')return ''
    return well(rev===5?scope.after:scope.before,'operator','Verify prompt')
  }
  const fields={instance_name:'Instance name',repo_id:'Target repository',base_commit_sha:'Base commit',task_title:'Task title',task_brief_md:'Brief'}
  const defaultsForm=commands.start[0].inputs
  const bytes=t=>new TextEncoder().encode(t).length
  function invalidate(kind='lease'){
    if(kind==='lease'){
      s.request=null;s.blocked=''
      if(s.scene==='lease-pending'){s.scene=s.lastCrew='idle';if(s.panel?.key==='lease')s.panelFrom=null}
    }
    const badge=$('.tier--a .tier__count')
    if(badge)badge.textContent=approvalBadgeBase()+Object.keys(s.requests).length
    if(s.panel&&(s.panel.key===kind||kind==='delivery'&&s.panel.key?.startsWith('delivery/'))){
      const approve=$('[data-protected]');if(approve){approve.disabled=true;approve.dataset.blocked='';approve.setAttribute('aria-disabled','true')}
      $('#panel-status').className='decided';$('#panel-status').textContent='Inputs changed. Close and review again.'
      announce('Inputs changed. Approval unavailable.')
    }
    if($('#final-inputs'))$('#final-inputs').hidden=true
    if($('#pending-review'))$('#pending-review').hidden=true
  }
  function approvalBadgeBase(){
    if(isBusy)return 2-Object.keys(S.decisions).length
    if(s.scene==='idle')return 0
    return header?.approval_inbox_pending||0
  }
  // Planning choices are local settings. Authority and delivery requests are checked separately.
  const choices=values=>Object.fromEntries(values.map(x=>[x,x]))
  const planners={seed:'Standard planning · Built-in v1',global:'Standard planning · Global',project:'Standard planning · Project',direct:'Direct conversation',missing:'Unavailable workflow'}
  const planning=s.planningDefaults??={projects:{},definitions:{},editors:{}}
  const seedDefaults={pick:'seed',instruction:'Resolve open questions and draft the PRD.'}
  const inherited=project=>planning.projects[project]||planning.global||seedDefaults
  function planningChoice(d){
    const source=inherited(d.project)
    const fromLabel=()=>{
      if(d.custom)return 'This run'
      if(planning.projects[d.project])return 'Project override'
      if(planning.global)return 'Global default'
      return 'Built-in fallback'
    }
    const from=fromLabel()
    const {pick,instruction}=d.custom||source
    return {pick,from,instruction,rev:implementation(pick,d.project).rev}
  }
  function implementation(pick,project){
    const definitionId=()=>{
      if(pick==='project')return 'Project · '+project
      if(pick==='global')return 'Global'
      return 'Built-in'
    }
    const id=definitionId()
    return planning.definitions[id]||{id,rev:1,stages:'Inspect sources → Clarify → Prepare PRD',tools:'Read authorized sources',behavior:'Ask about missing inputs before preparing the delivery draft.'}
  }
  function planLink(pick,project=c.project){
    if(pick==='direct')return sub('No planning workflow')
    if(pick==='missing')return sub('Definition unavailable')
    return minor('View definition',()=>{s.planningView={pick,project};open('workflow-definition','#page-title')})
  }
  function planningDefinition(edit=false){
    const {pick,project}=s.planningView,base=implementation(pick,project)
    const target=pick==='seed'?'global':pick
    const id=implementation(target,project).id
    const head=trail(minor('Workflows',()=>toList(true)),minor('Definitions',()=>toList(true)),'Standard planning',edit?'Edit':base.id)
    if(!edit){return head+title('Standard planning',back())+
      row(esc(base.id),'Revision '+base.rev,pick==='seed'?'Immutable seed':'Scoped copy')+
      ['stages','tools','behavior'].map(k=>well(base[k],pick==='seed'?'builtin':'operator',human(k))).join('')+
      row(btn(pick==='seed'?'Edit Global copy':'Edit definition',()=>{s.tuning=false;open('edit','#page-title')}))}
    const d=planning.editors[id]??={...implementation(target,project)}
    const labels=['stages','tools','behavior']
    const stage=()=>{
      if(labels.some(k=>!d[k].trim()))return say('Complete all definition fields.')
      if(planning.pending&&planning.pending.id!==d.id)return say('Review the pending planning revision first.')
      planning.pending={...d};request('plannerEdit')
    }
    return head+title('Edit · Standard planning',btn('Cancel',()=>revisit(s.snapshots[s.origin])))+
      note('Locked context',esc(id)+' · Base revision '+d.rev+' · Seed unchanged','lock')+
      labels.map(k=>field('policy-'+k,human(k),d[k],true)).join('')+
      row(primary('Review revision',stage),sub('No access or planning defaults will change.'))
  }
  function planApproval(){
    const p=planning.pending,base=planning.definitions[p.id]||{...implementation('seed'),id:p.id}
    const blocked=JSON.stringify(p)!==JSON.stringify(planning.editors[p.id])||base.rev!==p.rev
    const finish=yes=>{
      if(yes&&blocked)return
      if(yes){planning.definitions[p.id]={...p,rev:p.rev+1};delete planning.editors[p.id]}
      delete s.requests.plannerEdit;delete planning.pending
      dismiss(yes?'Planning definition approved. Revision '+(p.rev+1)+' active.':'Change rejected. Active definition unchanged.')
    }
    return frame('Standard planning · Revision '+(p.rev+1),row(esc(p.id),'No new tools or authority. Unapproved tool requests remain blocked.')+
      markup(['Field','Before','After'],['stages','tools','behavior'].map(k=>[human(k),well(base[k],base.rev===1?'builtin':'operator'),well(p[k],'operator')])),
      'Approve revision',()=>finish(true),blocked?'Draft changed. Stage a fresh review.':'',btn('Reject',()=>finish(false)))
  }
  function resetDefaults(project,d){
    const global=!project,reset=global?'Reset to built-in':'Reset to Global'
    const resetId=()=>{
      if(global)return 'global'
      return d?'run':'project'
    }
    const id=resetId()
    const saved=global?planning.global:planning.projects[project]
    const hasUnsavedEdit=()=>!!(global?planning.unsaved:d?.custom)&&JSON.stringify(global?planning.unsaved:d.custom)!==JSON.stringify(saved||(global?seedDefaults:inherited(project)))
    const dirty=hasUnsavedEdit()
    const replacement=global?seedDefaults:planning.global||seedDefaults
    const source=replacement===seedDefaults?'Built-in fallback':'Global default'
    const scope=global?'Global':esc(project)
    const close=()=>{s.resetPlan=null;refresh('#reset-'+id)}
    const resetNote=()=>{
      if(saved)return 'Remove saved planning defaults.'
      return dirty?'Only this edit will change.':'Already using the inherited defaults.'
    }
    const resetFocus=()=>{
      if(global)return '#global-choice'
      return d?'#planner':'#project-'+s.projects.findIndex(p=>p.name===project)
    }
    const opener=btn(reset,()=>{s.resetPlan=id;refresh('#safe-reset')},'','id="reset-'+id+'"')
    if(s.resetPlan!==id)return saved||d||global?opener:''
    if(!s.panel)escapers.push(()=>{close();return true})
    return opener+section(dirty?'Discard changes and '+reset.toLowerCase()+'?':reset+'?',
      row(scope,resetNote(),dirty?'Unsaved changes will be discarded.':'')+
      sub('Replacement · '+source+' · '+planners[replacement.pick])+well(replacement.instruction,source==='Global default'?'operator':'builtin','Planning instructions')+
      row(btn('Cancel',close,'','id="safe-reset"'),btn(dirty?'Discard changes and reset':'Confirm reset',()=>{
        if(global){delete planning.global;delete planning.unsaved}
        else delete planning.projects[project]
        if(d){delete d.custom;d.saveDefaults=false}
        s.resetPlan=null;s.message='Planning reset · '+source
        refresh(resetFocus())
      })))
  }
  function planningSettings(project){
    if(project){
      const {pick,from,rev}=planningChoice({project})
      return section('Project planning',row(planners[pick],from+' · Revision '+rev,planning.projects[project]?'Overrides Global':'Inherited',planLink(pick,project))+
        resetDefaults(project))
    }
    const cfg=planning.unsaved||planning.global||seedDefaults
    return section('Global planning defaults',sub('Used by all projects unless they have their own planning defaults.')+
      row(picker('global-choice','Planning workflow',{seed:planners.seed,global:planners.global,direct:planners.direct},cfg.pick,v=>{planning.unsaved={...cfg,pick:v};refresh('#global-choice')}),planLink(cfg.pick))+
      field('rules-Global','Planning instructions · Markdown',cfg.instruction,true)+
      row(primary('Save changes',()=>{
        const text=$('#rules-Global').value
        if(!text.trim())return say('Enter planning instructions.')
        planning.global={pick:cfg.pick,instruction:text};delete planning.unsaved;s.resetPlan=null
        s.message='Global defaults saved. No message sent or permissions changed.';refresh('#global-choice')
      }),sub('Save project defaults in Start / Queue run.'))+resetDefaults())
  }
  function runDefaults(d){
    const {pick,instruction,from,rev}=planningChoice(d)
    const save=()=>{
      const choice=planningChoice(d)
      if(!choice.instruction.trim()||choice.pick==='missing')return say('Choose an available workflow and enter planning instructions.')
      planning.projects[d.project]={pick:choice.pick,instruction:choice.instruction}
      d.saveDefaults=false;delete d.custom
      s.message='Project defaults saved for future workflows. No message sent or permission changed.';refresh('#planner')
    }
    return row(picker('planner','Planning workflow',{'':'Use default · '+planners[inherited(d.project).pick],...planners},d.custom?.pick||'',v=>{
        if(v)d.custom={pick:v,instruction:planningChoice(d).instruction}
        else delete d.custom
        switchView('#planner')
      }),'<span id="planning-source" class="sub">'+from+' · '+planners[pick]+' · Revision '+rev+'</span>',planLink(pick,d.project),
      minor('Planning defaults',()=>{s.settings='Planning';open('settings','#global-choice')}))+
      field('run-rules','Planning instructions · Markdown',instruction,true)+
      row(`<label class="check"><input type="checkbox" id="save-defaults" ${d.saveDefaults?'checked':''}>Save as planning defaults for this project</label>`,
        sub('Applies to future workflow runs in '+esc(d.project)+'.'),d.saveDefaults?primary('Save project defaults',save):'')+
      resetDefaults(d.project,d)
  }
  function start(k='Recorded'){
    if(pending){s.project=c.project;s.startMode='record';open('start','#pending-review');return}
    resetScene('idle');s.request=null;s.outcome='ok'
    s.planningView=null;s.copy=k;s.project=k==='Docs'?'docs-demo':c.project
    s.startMode=k==='Recorded'?'record':'scope'
    s.startSeq=latestDraft[s.startMode+'/'+s.project]
    s.startFrom=currentSlot
    open('start','#page-title')
  }
  const demoRepo='demo-org/app', guideRepo='demo-docs/guide'
  const commits={'oc-sandbox':defaultsForm.base_commit_sha,[demoRepo]:defaultsForm.base_commit_sha,[guideRepo]:'7bc2110'+'0'.repeat(33)}
  function repositories(project){
    if(project===c.project)return ['oc-sandbox',demoRepo,guideRepo]
    return project==='docs-demo'?[guideRepo]:[]
  }
  function recipients(project){
    if(!repositories(project).length)return []
    return [...(s.orchs.includes(project)?['Project orchestrator']:[]),'Root Orchestrator','Root Orchestrator /btw · Queue review']
  }
  const latestDraft=s.latestDraft??={}
  function draftKey(){return (s.startMode||'record')+(s.startSeq?'-'+s.startSeq:'')+'/'+s.project}
  function draft(){
    const key=draftKey(),project=s.project
    const folder=s.projects.find(p=>p.name===project)?.folder||''
    const d=s.planDrafts[key]??={project,key,seq:s.startSeq,mode:s.startMode||'record',folder,home:folder,form:{...defaultsForm,instance_name:'delivery-'+(Object.keys(s.planDrafts).length+1),repo_id:s.startMode==='docs'?guideRepo:repositories(project)[0]||'',base_commit_sha:commits[s.startMode==='docs'?guideRepo:repositories(project)[0]]||'',task_title:'',task_brief_md:''},
      prompt:s.startMode==='docs'?'Prepare documentation delivery. Identify the guide and acceptance checks.':'Plan a '+plan.name.text+' run.',details:'',messages:[],source:'',discussion:'',research:'Not started',grant:'match',spent:0,goal:'ask'}
    if(!recipients(project).includes(d.recipient)&&d.recipient){d.explicit=false;d.recipient=''}
    if(!d.explicit&&!d.sent)d.recipient=recipients(project)[0]||''
    if(d.lease&&d.leaseScope!==binding(d))d.lease=null
    if(d.lookupLease&&d.lookupScope!==binding(d,true)){d.lookupLease=null;d.research='Waiting'}
    return d
  }
  function revision(d){
    if(d.mode==='docs')return 'Documentation delivery · Synthetic revision 1'
    if(d.mode==='demo')return 'Local demonstration · Revision 1'
    if(d.mode==='record'&&d.project===c.project)return 'Recorded replay · Built-in revision 1'
    if(d.project===c.project)return 'Project crew-demo · Revision '+(s.active==='Project'?5:4)
    return 'Inherited Global · Revision 3'
  }
  function gitInfo(d){
    if(!d.folder||!d.home||!repositories(d.project).length)return ''
    if(d.folder===d.home+'/detached')return 'Detached HEAD · '+commits[d.form.repo_id]
    if(d.folder===d.home||d.folder===d.home+'/app')return 'Branch main · '+(d.moved?'Head moved':commits[d.form.repo_id])
    return ''
  }
  function messageText(d){
    const {pick,instruction}=planningChoice(d),f=d.form
    return [d.prompt.trim()+(pick==='direct'?' '+instruction:' Use Standard planning. '+instruction),
      'Project · '+d.project,'Instance · '+f.instance_name,d.folder&&'Folder · '+d.folder,gitInfo(d),f.repo_id&&'Repository · '+f.repo_id,
      f.base_commit_sha&&'Base commit · '+f.base_commit_sha,f.task_title.trim()&&'Task · '+f.task_title,d.details.trim(),d.attached&&'Reference · '+d.attached].filter(Boolean).join('\n\n')
  }
  function formattedText(t){
    return `<div class="auth"><span class="origin">Operator · Formatted</span><div class="well rich" dir="auto">${t.split('\n').map(line=>{
      const text=clean(line.replace(/^#{1,3} |^- /,'')).replace(/\*\*([^*]+)\*\*/g,'<strong>$1</strong>').replace(/\u0060([^\u0060]+)\u0060/g,'<code>$1</code>')
      if(line.startsWith('#'))return '<strong>'+text+'</strong>'
      return (line.startsWith('-')?'• ':'')+text
    }).join('<br>')}</div></div>`
  }
  const changeDraft=(d,id,action)=>{action();refresh('#'+id)}
  function missing(d){return Object.keys(fields).filter(k=>!d.form[k].trim()).map(k=>fields[k])}
  function wizard(d){
    const {pick}=planningChoice(d)
    const modeSetter=(k,v)=>()=>d[k]=v
    const switchMode=(k,id)=>row(...['Markdown','Formatted'].map(v=>btn(v,()=>changeDraft(d,id+'-'+v,modeSetter(k,v)),'','id="'+id+'-'+v+'" aria-pressed="'+(d[k]===v)+'"')))
    const next=()=>{
      if(!d.prompt.trim()||!d.form.instance_name.trim()){say('Enter a prompt and instance name.');return}
      if(/[\r\n]/.test(d.form.task_title)||bytes(d.form.task_title)>200){say('Use one line up to 200 UTF-8 bytes for the task title.');return}
      if(pick==='missing'){say('Select an available workflow or direct conversation.');return}
      d.firstScope=binding(d);d.generated=messageText(d);d.first=d.generated;d.previewMode='Formatted';d.step=2;refresh('#wizard')
    }
    const back=()=>{
      if(d.first!==d.generated&&!d.warning){d.warning=true;refresh('#stay');return}
      d.step=1;d.warning=false;refresh('#wizard')
    }
    if(d.step===2){return section('2 · Preview first message',
      sub('Unsent · To '+esc(d.recipient))+switchMode('previewMode','preview')+
      (d.previewMode==='Markdown'?field('first-message','Message Markdown',d.first,true):formattedText(d.first))+
      row(copyText('Copy Markdown',()=>d.first),btn('Back',back),primary('Send',()=>sendFirst(d),'id="send-first"'))+
      (d.warning?note('Regenerating will discard your Markdown edits.',row(btn('Stay',()=>{d.warning=false;refresh('#send-first')},'','id="stay"'),btn('Discard edits and go back',back)),'warn'):'')+
      sub('Missing delivery inputs · '+(missing(d).join(', ')||'None')),'wizard')}
    d.detailsMode??='Markdown'
    const folders=d.home?{[d.home]:'Project folder', [d.home+'/detached']:'Detached HEAD',[d.home+'/notes']:'Non-Git folder'}:{'':'No folder'}
    return section('1 · Prepare first message',sub('Unsent · Name the run and describe the task. Required delivery fields are checked later.')+
      field('prompt','Prompt',d.prompt)+field('wizard-name','Instance name',d.form.instance_name)+
      row(field('folder','Folder',d.folder),sim(picker('folder-example','Folder example',folders,d.folder,v=>{d.folder=v;refresh('#folder')})))+
      `<div id="git-info" class="sub">${esc(gitInfo(d))}</div>`+
      field('wizard-title','Task title (optional)',d.form.task_title,true)+switchMode('detailsMode','details')+
      (d.detailsMode==='Markdown'?field('details','Details (optional) · Markdown',d.details,true):formattedText(d.details))+
      row(primary('Next',next,'id="next"'),sub('Next opens a preview. Nothing is sent.')),'wizard')
  }
  // Local grants bind the recipient, workflow revision, resources and allowed operations.
  function binding(d,child=false){
    const {pick,rev}=planningChoice(d)
    return [d.project,d.recipient,child?'Research v1':planners[pick]+' · revision '+rev,child?'Read GitHub and Jira':'Plan and ask human questions',repositories(d.project).join(', ')].join(' · ')
  }
  function admission(d,child=false){
    const {pick}=planningChoice(d)
    if(!recipients(d.project).includes(d.recipient)||pick==='missing')return 'Recipient or workflow unavailable'
    if(d.grant==='hold')return 'Restart hold'
    if(d.grant==='deny')return 'Hard deny'
    if(d.grant==='spent'||d.spent>=4)return 'Budget exhausted'
    const prior=d.grant==='match'&&d.project===c.project&&d.recipient==='Root Orchestrator'&&pick==='seed'
    if(prior||d[child?'researchGrant':'grantFor']===binding(d,child))return ''
    return 'Approval required · '+grantStates[d.grant]
  }
  const grantStates={match:'Check prior grant',mismatch:'Scope mismatch',expired:'Expired',revoked:'Revoked',spent:'Budget exhausted',deny:'Hard deny',hold:'Restart hold'}
  function grantPanel(d){
    const reason=admission(d)
    return section('Planning authority · Local example',
      sub('Allowlisted observation costs 0. Planning and research each cost 1 credit. No delivery authority.')+
      row(sim(picker('grant-state','Prior permission',grantStates,d.grant,v=>{
        d.grant=v;d.grantFor=d.researchGrant=null;d.lease=d.lookupLease=null
        if(d.research==='Running')d.research='Waiting'
        refresh('#grant-state')
      })),sub('Budget · '+(d.grant==='spent'?0:4-d.spent)+' of 4 credits remaining'))+
      sub(esc(binding(d)))+row(reason||'Matching permission',d.lease?'Planning lease · '+d.lease:'No active planning lease',
        d.lease||d.admitting?btn('Cancel planning',()=>{d.lease=null;d.admitting=false;delete s.requests['permit/'+d.key];s.message='Planning cancelled. Draft retained.';refresh('#feedback')}):''))
  }
  function admit(d,child=false){
    const reason=admission(d,child)
    if(reason){
      if(reason.startsWith('Approval')){
        const key=(child?'lookup/':'permit/')+d.key
        d[child?'lookupBinding':'planBinding']=binding(d,child)
        if(!child)d.admitting=true
        s.requests[key]=true
        panel('a',key)
      }else{say(reason+' · Cannot start. Draft retained.')}
      return
    }
    d.spent++
    if(child){d.lookupScope=binding(d,true);d.research='Running';d.findings=true;d.lookupLease='research-'+d.spent;s.message='Research running under '+d.lookupLease;refresh('#research');return}
    d.leaseScope=binding(d);d.lease='planning-'+d.spent;d.admitting=false;d.sent=true
    d.messages.push(['orchestrator','I checked the available sources. Which verification should the PRD require? I recommend the build and test results to cover regressions.'])
    s.message='Planning started · '+d.lease;refresh('#discussion')
  }
  function sendFirst(d){
    if(d.firstScope!==binding(d)){say('Planning context changed. Go back and prepare a new preview.');return}
    if(!d.first.trim()){say('The message is empty.');return}
    if(!d.admitting)d.messages.push(['operator',d.first])
    admit(d)
  }
  function permitCard(key,d,child){
    const pinned=d[child?'lookupBinding':'planBinding']
    const error=admission(d,child)
    const blockedReason=()=>{
      if(binding(d,child)!==pinned)return 'Scope changed. Submit again.'
      return error.startsWith('Approval')?'':error||'Already authorized.'
    }
    const blocked=blockedReason()
    const finish=yes=>{
      delete s.requests[key];d.admitting=false
      if(!yes){recordResult('a',key,'Denied');dismiss('Permission denied. Draft retained.');return}
      if(blocked)return
      d[child?'researchGrant':'grantFor']=pinned;recordResult('a',key,'Approved')
      s.panel=null
      if(d===draft())admit(d,child)
      else refresh('#main')
    }
    return frame(child?'Research admission':'Planning admission',sub('Local demonstration · No delivery grant')+well(pinned,'fixture','Bound scope')+row('1 credit · remaining '+(4-d.spent),'Run-specific lease only. Restart hold still applies.'),'Approve planning access',()=>finish(true),blocked,btn('Deny',()=>finish(false)))
  }
  function settle(d,answer){
    if(d.outstanding){revise(d,answer);return}
    if(!answer.trim()||!d.lease||d.leaseScope!==binding(d))return
    if(d!==draft()||page!=='start'){
      s.project=d.project;s.startMode=d.mode;s.startSeq=d.seq;s.panel=null;s.panelFrom=null
      d.goal='ask'
    }
    d.messages.push(['operator',answer],['orchestrator','Verification recorded. Review the current PRD before submitting.'])
    d.settled=answer;d.discussion='';d.deferred=false
    if(!d.form.task_brief_md)d.form.task_brief_md=(d.details||'Ship the Wave 1 gate.')+'\nVerification · '+answer
    if(!d.form.task_title)d.form.task_title=defaultsForm.task_title
    d.preview=false
    if(s.panel){s.panel=null;s.panelFrom=null}
    s.message='Answer recorded. Review the delivery draft.'
    if(d.goal!=='ask'&&d.mode==='demo'&&!deliveryIssue(d))void submitDelivery(d,d.goal)
    else if(page!=='start')open('start','#discussion')
    else refresh('#discussion')
  }
  function question(d){
    return row(btn('Build and tests · Recommended',()=>settle(d,'Build and tests')),btn('Build only',()=>settle(d,'Build only')))
  }
  function conversation(d){
    const findingsNote=()=>{
      if(!d.findings)return ''
      return well('GitHub · demo-org/app at 0123456. Jira · specs revision 2 '+(d.permission==='Approved'?'read.':'unavailable.'),'orchestrator')
    }
    const verificationState=()=>{
      if(d.settled)return well(d.settled,'operator','Settled verification')
      if(d.lease)return question(d)+row(d.deferred?minor('Open Human Inbox question',()=>panel('b','clarify/'+d.key)):btn('Defer to Human Inbox',()=>{d.deferred=true;panel('b','clarify/'+d.key)}))
      return row(sub('Planning stopped.'),btn('Resume planning',()=>admit(d)))
    }
    return section('Planning conversation',
      `<div class="stack" role="log" aria-label="Planning messages">${d.messages.map(([src,m])=>well(m,src)).join('')}</div>`+
      findingsNote()+
      verificationState()+
      sub('Gaps · '+(missing(d).join(', ')||'No missing delivery fields'))+
      field('discussion','Message to '+esc(d.recipient||'local planner'),d.discussion,true)+
      row(btn('Send message',()=>{if(!d.lease&&!d.outstanding){say('Resume planning before sending.');return}settle(d,d.discussion)}),btn('Use proposed title',()=>{d.form.task_title=defaultsForm.task_title;retire(d);refresh('#task_title')})))
  }
  function revise(d,feedback){
    if(!feedback.trim())return
    d.messages.push(['operator',feedback])
    const original=d.form.task_brief_md
    const lines=original.split('\n')
    const match=lines.filter(line=>line.trim()==='Verification · Build only')
    d.problem='';d.invalid=null
    const instruction=feedback.trim().replace(/[“”"']/g,'').replace(/[.!]$/,'')
      .replace(/^(please )?(replace |change )?(verification · )?build only (with|to|→) /i,'')
    if(match.length===1&&/^(please )?((use|require|run|change verification to) )?(verification · )?build and tests$/i.test(instruction)){
      d.form.task_brief_md=lines.map(line=>line===match[0]?line.replace('Build only','Build and tests'):line).join('\n')
      d.settled='Build and tests';d.outstanding=''
      d.messages.push(['orchestrator','Replaced Build only with Build and tests on the verification line. Compare the draft before requesting fresh review.'])
      s.message='Verification revised. Fresh review required.'
    }else{
      d.outstanding=feedback
      d.messages.push(['orchestrator','No automatic edit available. Clarify the verification change or update the PRD manually.'])
      s.message='Outstanding feedback. Resolve before resubmitting.'
    }
    d.discussion='';d.preview=false
    if(!s.panel)refresh('#task_brief_md')
  }
  function deliveryIssue(d){
    if(d.outstanding)return ['task_brief_md','Resolve outstanding feedback before resubmitting.']
    const f=d.form
    if(d.mode==='docs'&&f.repo_id!==guideRepo)return ['repo_id','Choose the guide repository for documentation.']
    if(!f.instance_name.trim())return ['instance_name','Instance name is required.']
    if(d.moved)return ['base_commit_sha','Branch moved. Resolve the target again.']
    if(!repositories(d.project).includes(f.repo_id))return ['repo_id','Choose an available repository.']
    if(!/^[a-f0-9]{40}$/.test(f.base_commit_sha)||f.base_commit_sha!==commits[f.repo_id])return ['base_commit_sha','Use the exact target commit · 40 lowercase hexadecimal characters.']
    if(!f.task_title.trim()||/[\r\n]/.test(f.task_title)||bytes(f.task_title)>200)return ['task_title','Task title must be one nonblank line, at most 200 UTF-8 bytes. Your text is retained.']
    if(!f.task_brief_md.trim()||bytes(f.task_brief_md)>8192)return ['task_brief_md','PRD must be nonblank and at most 8,192 UTF-8 bytes. Your text is retained.']
    if(s.localRuns?.includes(f.instance_name)||s.queued?.instance_name===f.instance_name||s.outcome==='START_ALREADY_PENDING'||d.mode!=='record'&&f.instance_name===defaultsForm.instance_name)return ['instance_name','START_ALREADY_PENDING · Choose another instance name.']
    if(s.outcome==='DIGEST_MISMATCH')return ['instance_name','DIGEST_MISMATCH · Plan changed. Review the definition again.']
    return null
  }
  function reviewData(form){
    return Object.entries(fields).map(([k,l])=>well(form[k],'operator',k==='task_brief_md'?'PRD':l)).join('')
  }
  function retire(d){
    d.preview=false;d.problem='';d.invalid=null
    if(d.pending){expireReview(d.pending);delete s.requests[d.pending.id];d.previous=d.pending;d.pending=null}
    if(d===draft())invalidate(d.mode==='record'&&d.project===c.project?'lease':'delivery')
  }
  function validate(d){
    const issue=deliveryIssue(d)
    if(!issue)return true
    d.invalid=issue[0];d.problem=issue[1];s.message=d.problem;refresh('#'+issue[0]);return false
  }
  function signature(d){
    return JSON.stringify([revision(d),d.project,d.form,d.moved||false])
  }
  // Without a secure context there is no digest. Every path into submitDelivery then reports it and keeps the draft.
  const proposalDigest=async value=>{
    try{
      const buffer=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(value)))
      return Array.from(new Uint8Array(buffer),b=>b.toString(16).padStart(2,'0')).join('')
    }catch{
      return null
    }
  }
  function reportUnrecorded(){
    if(main.isConnected)say('Local proposal not recorded. Draft retained.')
  }
  async function submitDelivery(d,goal){
    if(!validate(d))return
    if(d.pending){panel('a',d.pending.id);return}
    const exact=d.mode==='record'&&d.project===c.project&&Object.keys(fields).every(k=>defaultsForm[k]===d.form[k])
    if(goal==='start'&&s.outcome==='CAPACITY_EXCEEDED'){say('CAPACITY_EXCEEDED · No free slot. Queue an eligible draft.');return}
    if(d.mode==='demo'&&d.project===c.project){
      const serial=s.proposalSerial=(s.proposalSerial||0)+1,id='delivery/'+serial,body=signature(d)
      const hash=await proposalDigest([id,body,goal])
      if(hash===null)return reportUnrecorded()
      if(signature(d)!==body||d.pending||draft()!==d||!main.isConnected)return
      d.pending={id,body,goal,form:{...d.form},hash,serial}
      d.rejected=false
      s.requests[id]=true;s.message='Local proposal '+serial+' · No active run.'
      panel('a',id);return
    }
    if(!exact){say('No matching proposal for this project, revision and input combination. Draft retained.');return}
    if(goal==='queue'){
      s.queued={...d.form};open('queue');return
    }
    s.request={...d.form};s.scene=s.lastCrew='lease-pending';s.message='Proposal apr-pl-01 pending. No active run.';panel('a','lease')
  }
  // A second window can inspect one local proposal. It never receives execution authority.
  const expireReview=p=>{
    p.stale=true
    for(const w of p.windows||[]){w.port?.postMessage('retired');w.port?.close()}
    p.windows=[]
  }
  function inspectElsewhere(p){
    if(p.stale)return
    const child=window.open('approvals.html#local-review','_blank')
    if(!child){announce('Review window unavailable.');return}
    const w={};p.windows??=[];p.windows.push(w)
    function connect(e){
      if(e.origin!==location.origin||e.source!==child||e.data!=='review-ready')return
      window.removeEventListener('message',connect)
      const {port1,port2}=new MessageChannel()
      if(p.stale)return
      w.port=port1
      child.postMessage({type:'local-review',form:p.form,hash:p.hash,serial:p.serial,goal:p.goal},location.origin,[port2])
    }
    window.addEventListener('message',connect)
    setTimeout(()=>window.removeEventListener('message',connect),10000)
  }
  function secondaryReview(){
    const heading=title('Delivery review · Local demonstration')
    function receive(e){
      if(!window.opener||e.source!==window.opener||e.origin!==location.origin||e.data?.type!=='local-review'||!e.ports[0])return
      window.removeEventListener('message',receive)
      const {form,hash,serial,goal}=e.data
      const show=stale=>{
        if(!main.isConnected)return
        const status=stale?'Stale proposal · Approval unavailable.':'Review only · Decide in the original window.'
        view(heading+note(status,'Local snapshot only.')+frame('Local proposal '+esc(serial),row('crew-demo','Revision 1',goal==='queue'?'Queue':'Start')+
          reviewData(form)+digest(esc(hash),'Local proposal · SHA-256')+effects()+sub('Cost 0 · No new grants. No lease from this window.'),
          goal==='queue'?'Approve queue':'Approve delivery',()=>{},'Only the original window can authorize the current proposal.',btn('Close window',()=>window.close())))
        announce(status)
      }
      e.ports[0].onmessage=()=>show(true)
      show(false)
    }
    if(window.opener){
      window.addEventListener('message',receive)
      window.opener.postMessage('review-ready',location.origin)
    }
    return heading+sub('No live proposal attached. Open a second review from the local demonstration.')
  }
  function deliveryCard(d){
    const p=d.pending,queued=p.goal==='queue'
    const blockedReason=()=>{
      if(p.stale||signature(d)!==p.body||d!==draft())return 'Stale proposal. Return to this draft and request a new review.'
      return deliveryIssue(d)?.[1]||(!queued&&s.outcome==='CAPACITY_EXCEEDED'?'No available capacity.':'')
    }
    const blocked=blockedReason()
    const finish=result=>{
      if(d.pending!==p||p.stale)return
      if(result==='Approved'&&(blocked||signature(d)!==p.body||deliveryIssue(d)))return
      const text=$('#revision-note')?.value.trim()
      if(result==='Changes requested'&&!text){focus('#revision-note');announce('Enter feedback first.');return}
      recordResult('a','Local proposal '+p.serial,result)
      expireReview(p);delete s.requests[p.id];d.previous=p;d.pending=null;d.preview=false
      if(result==='Changes requested'){
        d.sent=true;d.settled||='Manual PRD'
        revise(d,text)
      }else if(result==='Approved'){
        d.result=queued?'Queued · Position unavailable. Admission rechecked before execution.':'Running · Local delivery '+p.serial+' · Run-specific lease active.'
        s.localRuns??=[];s.localRuns.push(p.form.instance_name)
      }else d.rejected=true
      s.panel=null;s.panelFrom=null
      if(d!==draft()||page!=='start'){s.project=d.project;s.startMode=d.mode;s.startSeq=d.seq;open('start','#feedback')}
      else refresh(result==='Changes requested'?'#task_brief_md':'#feedback')
    }
    const decisionControls=()=>{
      if(p.stale)return btn('Return to draft',()=>dismiss())
      return btn('Request changes',()=>finish('Changes requested'))+btn('Reject',()=>finish('Rejected'))+
        sim(row(!p.stale?btn('Open second review',()=>inspectElsewhere(p)):'',btn('Supersede in another window',()=>{expireReview(p);s.message='Another window superseded this proposal. Approval unavailable.';refresh('#panel-status')})))
    }
    return frame('Local demonstration · Proposal '+p.serial,row(esc(d.project),revision(d),queued?'Queue':'Start')+reviewData(p.form)+
      digest(p.hash,'Local proposal · SHA-256')+differences(d)+effects()+
      note('Security changes','Local cost 0 · No new grants. '+(queued?'Queue only. No lease until rechecked.':'Acquire a run-specific lane lease. No planning permission carries over.'),'lock')+
      field('revision-note','Feedback for the planner',p.feedback||'',true),
      queued?'Approve queue':'Approve delivery',()=>finish('Approved'),blocked,
      decisionControls())
  }
  function differences(d){
    if(!d.previous)return ''
    const changed=Object.keys(fields).filter(k=>d.previous.form[k]!==d.form[k])
    return section('Changes since proposal '+d.previous.serial,changed.length?changed.map(k=>row(well(d.previous.form[k],'operator','Before · '+fields[k]),well(d.form[k],'operator','After · '+fields[k]))).join(''):sub('Inputs unchanged. A fresh approval is required.'))
  }
  function delivery(d){
    const f=d.form,eligible=d.mode==='demo'&&d.project===c.project,record=d.mode==='record'&&d.project===c.project
    const preview=()=>{if(validate(d)){d.preview=true;refresh('#final-inputs')}}
    const restore=()=>{
      retire(d);d.moved=false;d.form={...defaultsForm};s.outcome='ok';refresh('#instance_name')
    }
    const available=repositories(d.project)
    const requestLabel=eligible?'Request start':'Request lease'
    const planSummary=()=>{
      if(record)return effects()+digest()
      if(eligible)return effects()+sub('Local digest created on submission.')
      return sub('No matching plan, digest or delivery approval supplied.')
    }
    return section('Delivery draft · '+revision(d),sub('Only these five inputs go to delivery. Choose the repository even if several share the folder.')+
      (d.problem?note('Review inputs',esc(d.problem),'warn'):'')+
      field('instance_name','Instance name',f.instance_name,false,'data-input required')+
      picker('repo_id','Target repository',{'':'Select a repository',...choices(available)},f.repo_id,v=>{retire(d);f.repo_id=v;f.base_commit_sha=commits[v]||'';d.moved=false;refresh('#repo_id')})+
      field('base_commit_sha','Base commit',f.base_commit_sha,false,'data-input required')+
      row(btn('Resolve current commit',()=>{retire(d);d.moved=false;f.base_commit_sha=commits[f.repo_id]||'';refresh('#base_commit_sha')}),sub('Local repository snapshot'))+
      field('task_title','Task title',f.task_title,true,'data-input required')+
      `<span class="sub" id="title-count">${bytes(f.task_title)} / 200 UTF-8 bytes · One line</span>`+
      field('task_brief_md','Brief · Current PRD',f.task_brief_md,true,'data-input required')+
      `<span class="sub" id="byte-count">${bytes(f.task_brief_md)} / 8,192 UTF-8 bytes</span>`+
      (d.outstanding?note('Outstanding feedback',well(d.outstanding,'operator')+
        row(btn('Apply manual revision',()=>{
          if(f.task_brief_md.trim()===d.previous.form.task_brief_md.trim()||!f.task_brief_md.trim()){say('Edit the PRD first.');return}
          d.messages.push(['operator','Reconciled feedback in the current PRD.']);d.outstanding='';d.settled='Manual revision';d.problem=''
          s.message='Manual revision recorded. Fresh review required.';refresh('#task_brief_md')
        }),btn('Clarify in conversation',()=>focus('#discussion'))),'warn'):'')+
      differences(d)+
      (d.result?note('Local demonstration',d.result):'')+(d.rejected?sub('Rejected · This proposal has ended. Edit and submit a new request.'): '')+
      row(primary('Preview final inputs',preview,'id="preview-inputs"'),record?btn('Restore supplied inputs',restore):'',
        d.pending?btn('Review pending proposal',()=>panel('a',d.pending.id),'','id="pending-review"'):'')+
      (d.pending?.stale?btn('Retire stale proposal',()=>{retire(d);refresh('#preview-inputs')}):'')+
      (d.preview?section('Final inputs',reviewData(f)+well('Request a start, queue this delivery or keep editing?','orchestrator')+
        row(primary(requestLabel,()=>submitDelivery(d,'start'),'id="request-lease"'),btn('Queue run',()=>submitDelivery(d,'queue')),btn('Keep editing',()=>{d.preview=false;refresh('#task_brief_md')})),'final-inputs'):'')+
      sim(row(picker('result','Response',{ok:'Supplied request',START_ALREADY_PENDING:'Duplicate request',CAPACITY_EXCEEDED:'At capacity',DIGEST_MISMATCH:'Stale plan'},s.outcome||'ok',v=>{s.outcome=v;retire(d);refresh('#result')}),
        btn('Branch moved',()=>{retire(d);d.moved=true;refresh('#base_commit_sha')})))+
      fold('Delivery plan',planSummary()),'delivery')
  }
  function startPage(){
    const d=draft(),project=d.project,options=recipients(project),{pick}=planningChoice(d)
    const ownLease=pending&&project===c.project&&d.mode==='record'
    if(ownLease&&!d.loaded){d.loaded=true;d.form={...(s.request||defaultsForm)}}
    s.form=d.form
    function switchTo(project,mode){
      s.startSeq=latestDraft[mode+'/'+project]
      s.project=project;s.startMode=mode;s.outcome='ok';s.resetPlan=null
      switchView('#planning-project')
    }
    const cancel=()=>{if(!revisit(s.snapshots[s.startFrom]))viewCopy(s.copy||'Recorded')}

    const context=()=>{d.lease=null;d.admitting=false;switchView('#recipient')}
    const flowName=d.mode==='docs'?'Documentation delivery':plan.name
    const deliveryPicker=picker('delivery-choice','Delivery workflow',{prd:plan.name.text,docs:'Documentation delivery · Synthetic'},d.mode==='docs'?'docs':'prd',v=>{
      if(v==='docs')s.previousMode=d.mode
      switchTo(project,v==='docs'?'docs':s.previousMode||'record')
    })
    const flowCrumb=()=>d.mode==='docs'?well(flowName,'fixture','',true):minor(well(plan.name,'builtin','',true),()=>viewCopy(s.copy||'Recorded'))
    const freshRunButton=()=>!ownLease?btn('Fresh run',()=>{latestDraft[d.mode+'/'+project]=s.nextDraft=(s.nextDraft||0)+1;switchTo(project,d.mode)}):''
    const leaseReviewRow=()=>row(btn('Review pending lease',()=>panel('a','lease'),'','id="pending-review"'),'Proposal only · No active run')
    const recipientNotice=()=>{
      if(pick==='missing')return sub('Choose an available workflow.')
      return !options.length?sub('No authorized recipient for this project. Complete the draft manually.'):''
    }
    const demoButton=()=>d.mode!=='demo'&&project===c.project?btn('Local feedback demonstration',()=>switchTo(c.project,'demo')):''
    const replayButton=()=>d.mode!=='record'||project!==c.project?btn('Open recorded replay',()=>switchTo(c.project,'record')):btn('Load recorded start.ok',()=>{d.form={...defaultsForm};retire(d);d.moved=false;s.outcome='ok';d.preview=true;refresh('#final-inputs')})
    const recipientRows=()=>{
      const manualLabel=options.length?'Manual entry':'Manual entry · No eligible recipient'
      return row(picker('recipient','Planning orchestrator',{'':manualLabel,...choices(options)},d.recipient,v=>{d.recipient=v;d.explicit=true;context()}),
          sub((d.recipient?'To '+d.recipient:'Manual entry')+' · '+esc(project)))+
        runDefaults(d)+row(recipientNotice())+
        row(minor('Go to delivery draft',()=>focus('#delivery')))+sim(row(demoButton(),replayButton()))
    }
    const planColumns=()=>`<div class="columns"><div class="stack">
        ${d.sent?conversation(d):wizard(d)}
        ${formatted('plan')}</div><div class="stack">
        ${grantPanel(d)}
        ${picker('intent','After clarification',{ask:'Ask before requesting',start:'Request a start',queue:'Request a queue position'},d.goal,v=>d.goal=v)}
        ${sources(d)}</div></div>`
    return trail(minor('Workflows',()=>toList(true)),minor('Definitions',()=>toList(true)),flowCrumb(),'Start / Queue run')+
      title('Start / Queue run',btn('Cancel',cancel),pill)+
      row(deliveryPicker,sub(revision(d)),freshRunButton())+
      (d.mode==='docs'?sub('Synthetic · Use the guide repository, title, commit, instance and documentation brief. No execution approval supplied.'):'')+
      row(picker('planning-project','Project',choices(s.projects.map(p=>p.name)),project,v=>switchTo(v,d.mode)))+
      (ownLease?leaseReviewRow():recipientRows())+
      (d.mode==='demo'?note('Local demonstration','Synthetic proposals stay in this session. No recorded approvals or receipts are used.'): '')+
      `<div class="stack plan-start" data-agent-hidden>
      ${!ownLease&&(d.recipient||d.sent)?planColumns():''}
      ${delivery(d)}</div>`
  }
  function sources(d){
    const eligible=d.project===c.project,active=['Queued','Running','Waiting'].includes(d.research)
    const update=r=>{
      d.research=r;s.message='Research · '+r
      if(r==='Cancelled'){delete s.requests['lookup/'+d.key];d.lookupLease=null}
      refresh('#research')
    }
    const issue=admission(d,true)
    const specsAccess=()=>{
      if(!eligible)return 'Unavailable'
      if(d.permission==='Approved')return 'Read'
      return d.permission==='Denied'?'Denied · missing':'Needs access'
    }
    const researchAction=()=>{
      if(!active)return btn('Queue research',()=>update('Queued'))
      if(d.research==='Queued'||!d.lookupLease)return btn('Check admission and start',()=>admit(d,true))
      return btn('Check progress',()=>{if(issue){say(issue);return}update(d.permission==='Approved'?'Completed':'Waiting')})
    }
    const researchControls=()=>row(researchAction(),
          active?btn('Cancel research',()=>update('Cancelled')):'')+sim(row(btn('Automatic authorized lookup',()=>admit(d,true)),btn('Lookup failed',()=>update('Failed')),btn('Insufficient budget',()=>update('Insufficient budget'))))
    const findingsStatus=()=>{
      if(d.permission==='Approved')return 'Specs revision 2 read.'
      return d.permission==='Denied'?'Document denied. Continue with repository evidence.':'Document lookup waits for permission.'
    }
    return section('Sources',markup(['Reference','Revision','Access'],[
      ['GitHub · '+demoRepo,'0123456',eligible?'Project skill · Read-only':'Unavailable'],
      [guideRepo,'7bc2110',repositories(d.project).includes(guideRepo)?'Read-only':'Unavailable'],
      ['Jira · specs via project MCP','2',specsAccess()],
      ...(d.attached?[[well(d.attached,'operator','Reference'),'Local','Read']]:[])])+
      field('source-text','Paste a reference',d.source)+row(btn('Attach reference',()=>{d.attached=d.source||'guide · 7bc2110';refresh('#source-text')}),eligible&&d.permission!=='Approved'?btn('Request document read',()=>{s.requests['read/'+d.key]=true;panel('a','read/'+d.key)}):'')+
      section('Read-only research',row(state(d.research),active&&page!=='research'?btn('Open run',()=>open('research')):'',d.lookupLease||'')+
        sub('Separate child admission · '+esc(binding(d,true)))+
        (eligible?researchControls():sub('No configured research workflow for this project.'))+
        (d.research==='Insufficient budget'?note('Research blocked','No budget for another read. Paste a reference or ask the operator.','warn'):'')+
        (d.findings?row(sub('Repository inspection · demo-org/app at 0123456 and demo-docs/guide at 7bc2110. '+findingsStatus()),nav('Open resources','access')):''),'research'))
  }
  function planningRequest(key){
    const d=Object.values(s.planDrafts).find(d=>key===d.pending?.id||key.endsWith('/'+d.key))
    if(!d)return note('Request unavailable','The draft has changed.')
    if(key.startsWith('delivery/'))return deliveryCard(d)
    if(!key.startsWith('read/'))return permitCard(key,d,key.startsWith('lookup/'))
    const decide=value=>{
      delete s.requests[key];d.permission=value
      if(value==='Approved'&&d.research==='Waiting'&&d.lookupLease)d.research='Completed'
      recordResult('a','Read specs · '+d.project,value);dismiss('Specs · '+value)
    }
    return frame('Read document · Local demonstration',facts({Scope:esc(d.project)+' · Research only',Resource:'Jira · specs revision 2',Reason:'Look up acceptance criteria. No delivery or write grant.'}),
      'Approve read',()=>decide('Approved'),d.grant==='deny'?'Hard deny':'',btn('Deny',()=>decide('Denied')))
  }
  const codeSample='<section><h2>Ship lane</h2><ol><li>Check the build<ol><li>Verify tests</li><li>Review the evidence</li></ol></li></ol></section>'
  const markdown=['## Delivery plan','**Ship lane** · `app`','- Check the build','  - Verify tests','> Review the evidence','| Stage | Result |','| --- | --- |','| Verify | OK |','```html',codeSample,'```'].join('\n')
  const copyText=(label,value)=>minor(label,async el=>{try{await navigator.clipboard.writeText(typeof value==='function'?value():value);el.textContent='Copied';announce('Copied')}catch{announce('Clipboard unavailable');el.textContent='Copy unavailable'}})
  function formatted(id){
    // The same pieces as text.split(/(<[^>]+>)/): each tag runs from a '<' that is not directly followed
    // by '>' to the next '>'. indexOf keeps it linear when a '<' has no closing '>'.
    const splitAtTags=text=>{
      const parts=[]
      let start=0,at=text.indexOf('<')
      while(at>=0){
        if(text[at+1]==='>'){at=text.indexOf('<',at+2);continue}
        const end=text.indexOf('>',at+2)
        if(end<0)break
        parts.push(text.slice(start,at),text.slice(at,end+1))
        start=end+1
        at=text.indexOf('<',start)
      }
      parts.push(text.slice(start))
      return parts
    }
    const display=`<div class="rich"><h3>Delivery plan</h3><strong>Ship lane</strong> · <code>app</code><ul><li>Check the build<ul><li>Verify tests</li></ul></li></ul><blockquote>Review the evidence</blockquote><table><caption class="vh">Delivery results</caption><thead><tr><th>Stage</th><th>Result</th></tr></thead><tbody><tr><td>Verify</td><td>OK</td></tr></tbody></table><pre><code>${splitAtTags(codeSample).map(v=>v.startsWith('<')?'<b>'+esc(v)+'</b>':esc(v)).join('')}</code></pre></div>`
    return `<details class="fold formatted" ${s.format===id?'open':''}><summary>Formatted message and artifact</summary><div>
      <span class="sub" id="sent-${id}">Operator · Sent message</span><div class="well" dir="auto" aria-labelledby="sent-${id}">${display}</div>
      ${row(copyText('Copy source',codeSample),btn('Open milestone plan',()=>{s.format=id;panel('artifact')},'','id="milestone"'))}
      ${well('The build check is ready for review.','orchestrator')}
      ${row(btn('Formatted',()=>{s.format=id;s.markdown=false;refresh('#format-mode')},'','id="format-mode" aria-pressed="'+!s.markdown+'"'),btn('Markdown',()=>{s.format=id;s.markdown=true;refresh('#md-mode')},'','id="md-mode" aria-pressed="'+!!s.markdown+'"'),copyText('Copy Markdown',markdown))}
      ${sub('Draft · Operator · Heading   Bold   List   Quote   Code')}<div class="mock-editor" tabindex="0" role="textbox" aria-readonly="true" aria-label="Formatted draft specimen">${s.markdown?'<pre>'+esc(markdown)+'</pre>':display}<span class="caret"></span></div>
    </div></details>`
  }
  function artifact(){
    return tabs({Preview:()=>{s.source=false;refresh('#drawer .tab[aria-pressed=true]')},Source:()=>{s.source=true;refresh('#drawer .tab[aria-pressed=true]')}},s.source?'Source':'Preview')+
      (s.source?well(codeSample,'operator','HTML')+copyText('Copy source',codeSample):
      `<section class="milestone"><h2>Ship lane</h2><ol><li>Check the build<ol><li>Verify tests</li><li>Review the evidence</li></ol></li></ol></section>`)+sub('Operator · Inert milestone preview')
  }

  function thread(i=0,blocked=false){
    s.which=i;s.blockThread=blocked;s.busyBrowser=null;s.child='';s.side=false;s.sandboxTab='Threads'
    open('sandbox')
  }
  function holds(inbox=false){
    const release=w=>{
      s.windows=s.windows.filter(t=>t!==w)
      if(w==='Desk'){s.released=true;s.persistent=false;s.watching=false}
      s.message=s.windows.length?'Holding · '+s.windows.join(', '):'Last hold released. The hold item cleared.'
      refresh(inbox?'#panel-status':'#watch')
    }
    const watchButton=w=>btn(w==='Desk'?'Watch again':'Watch in Review',()=>{if(w==='Desk'){s.released=false;s.connection='Live'}else{s.windows.push(w)}refresh('#watch')})
    const holdControls=()=>row(btn(s.persistent?'Remove persistent hold':'Hold persistently',()=>{s.persistent=!s.persistent;if(s.persistent){s.released=false;s.watching=true;if(!s.windows.includes('Desk'))s.windows.push('Desk')}refresh('#watch')}),
        s.windows.length&&s.turn!==1?minor('Open the hold item',()=>panel('b','hold')):'')
    return section('Ship lane · '+(s.windows.length?'Transition held':'Follow only'),sub('Viewing the live writer holds the transition. Release every window before advancing. Queued turns run first.')+
      markup(['Window','State','Action'],writer.holding_windows.map(w=>[w+(w==='Desk'?' · This window':''),s.windows.includes(w)?'Holding':'Follow only',
        s.windows.includes(w)?btn('Release '+w,()=>release(w)):watchButton(w)]))+
      (inbox?sub('Close to return to the same thread.'):holdControls()),'watch')
  }
  function writerPanel(){
    const update=n=>{s.turn=n;refresh('#watch')}
    const turnNote=()=>note(s.turn===1?'Queued before advance':'Operator turn complete',well(s.turnText,'operator')+(s.turn===1?row(btn('Run queued turn',()=>update(2)),btn('Cancel turn',()=>update(0))):''))
    return holds()+sim(row(sub('Desk · '+s.connection),...['Minimize','Disconnect · Grace period','Grace expired','Clean close','Live'].map(t=>btn(t,()=>{
      s.connection=t
      if(['Grace expired','Clean close'].includes(t)&&!s.persistent){s.windows=s.windows.filter(w=>w!=='Desk');s.released=true;s.watching=false}
      refresh('#watch')
    }))))+
      (s.turn?turnNote():'')+
      (!s.windows.length&&s.turn!==1?sim(btn('Advance to Verify',()=>change('verify-running','workflow-run'))):'')
  }
  function sandbox(){
    const i=s.which||0,box=boxes[i],t=s.sandboxTab||'Threads',closed=['completed','verify-failed'].includes(scene)
    const target=box?.addr||c.browser.sandbox
    const linked=participant(box)
    s.question=s.questions[target]||''
    const select=t=>{s.sandboxTab=t;s.child='';switchView('.tabs [aria-pressed=true]')}
    const child=source=>{
      if(source!=='workflow'&&!s.question?.trim())return
      s.parent=s.snapshots[currentSlot];s.child=source;open('sandbox','#page-title')
    }
    const parent=()=>revisit(s.parent)
    const childView=()=>trail(target,minor('#main',parent),s.child==='workflow'?'Workflow child':'Side question')+title(s.child==='workflow'?'Workflow child':'Side question')+
      (s.child==='workflow'?row(pill,well(writer.workflow_child),btn('Open run step',()=>showRun(0))):well(s.question,'operator','Question'))+
      note('Isolated writable copy','Starting point · '+(s.child==='workflow'?'Workflow files':s.child)+'. Build and test changes stay local and never carry forward. No live writer hold.')+row(btn('Back to parent',parent))
    if(s.child)return childView()
    const head=trail(nav('Fleet','fleet'),esc(target),t)+title('local / '+esc(target),back(),state(box?.status))+tabs(Object.fromEntries(['Threads',...(linked?['Workflow']:[]),'Browser','History','Terminal'].map(t=>[t,()=>select(t)])),t)
    const terminalView=()=>note(s.attached?'Attached · In-sandbox input':'Observe only','No output supplied. Input carries no operator authority.'+row(btn(s.attached?'Detach':'Attach',()=>{s.attached=!s.attached;refresh('#crew-attach')},'','data-agent-hidden id="crew-attach"')))
    const threadView=()=>{
      const data=views['thread.events:'+target+':'+box.threads[0]?.thread_id]
      const writerHere=linked&&target===c.browser.sandbox&&current===0&&run?.status==='running'&&!decision
      const closeQuestion=()=>{s.side=false;refresh('#ask-side')}
      if(!s.panel&&s.side)escapers.push(()=>{closeQuestion();return true})
      const side=disclosure('ask-side','Ask a side question',!!s.side,()=>{
        if(s.side)return closeQuestion()
        s.side=true;switchView('#question')
      },field('question','Question',s.question||'',true)+
        row(...['current files','checkpoint · '+date(handoff.checkpoint)].map((n,j)=>btn('Send using '+n,()=>child(j?handoff.package+' · '+date(handoff.checkpoint):'Current files'),'','data-question '+(s.question?.trim()?'':'disabled'))),btn('Cancel',closeQuestion)),'')
      const stepLabel=()=>s.blockThread?'Open blocked step':'Open active step'
      const queueTurn=()=>{
        const v=$('#steer').value
        if(!v.trim())return
        s.turnText=v;s.turn=1;s.drafts[target]='';refresh('#watch')
      }
      const composerAction=()=>{
        if(!writerHere)return btn('Send',()=>say('Draft kept locally. No live transport.'))
        return primary('Queue turn',queueTurn,s.turn===1?'disabled':'')
      }
      return head+row('<strong>#main</strong>',linked?pill:'',linked?btn(stepLabel(),()=>showRun(current)):'')+
      `<div class="writer-scroll stack" tabindex="0" aria-label="Thread and watch controls" role="region">
      ${closed?note('Closed workflow thread',nav('Open History','history')):''}
      ${writerHere?writerPanel():''}
      ${s.pr&&!s.headChanged&&box.threads[0]?.thread_id===pr.blocked_thread?prConversation():''}
      <div role="log" aria-label="Thread messages">${sub(box.threads[0]?.thread_id||'')}${data?.entries.map(m=>`<article class="entry">${row(m.badge==='workflow'?minor('Workflow · Ship lane',()=>showRun(0)):'Agent',time(m.time))}${well(m.body)}</article>`).join('')||sub('No transcript supplied.')}</div>
      ${side}${linked?row(minor('Workflow child',()=>child('workflow'))):''}${formatted('crew')}</div>`+
      `<section class="composer" data-agent-hidden>${field('steer','Message to '+target+' / #main',s.drafts[target]??(writerHere?writer.steering_turn.text:''),true)}
      ${row(sub(writerHere?'Runs before advance':'Operator · Thread draft'),composerAction())}</section>`
    }
    if(!box)return head+note('Sandbox unavailable','No active lane in this snapshot.')
    if(t==='Browser')return head+browserContent(true,target)
    if(t==='History')return head+(target===c.browser.sandbox?historyContent():sub('No history supplied for this sandbox.'))
    if(t==='Terminal')return head+terminalView()
    if(t==='Workflow'&&linked)return head+summary()+`<div class="active-stage">${well(plan.stages[current].name,'builtin','',true)}${btn('Open active step',()=>showRun(current),'','id="open-step"')}</div>`+queueRows(target)
    return threadView()
  }
  function checkpoint(){s.restoreChoice=false;open('history','#checkpoint')}
  function historyContent(){
    const choose=k=>{s.restoreChoice=k;s.message='Restored '+handoff.package+' · '+k+' · '+handoff.conversation_cutoff;refresh('#restore')}
    const restoreBody=()=>typeof s.restoreChoice==='string'?s.restoreChoice+' · Restored '+handoff.package+' at '+handoff.conversation_cutoff+' locally.'+field('fork-draft','Message to the new sandbox','',true):row(...['Fresh conversation','Carry conversation'].map(k=>btn(k,()=>choose(k))))
    return section('Workflow History',row(pill,writer.thread,'Revision 1',btn('Open transcript',()=>thread(0)))+well(writer.stage)+sub('Closed steps remain pinned to their original revision.'))+
    section('Sealed checkpoint',facts({'Input':handoff.input,'Output':handoff.package,'Sealed':date(handoff.checkpoint),'Conversation cutoff':handoff.conversation_cutoff,Sources:handoff.sources.map(v=>well(v,'operator')).join('')})+sub('Package includes committed files, local changes and Git objects. Restore does not depend on upstream state.')+
    row(btn('Continue from handoff',()=>{s.restoreChoice=true;refresh('#restore')}))+
    (s.restoreChoice?`<div id="restore" tabindex="-1">${note('Fresh sandbox · Current grants',restoreBody())}</div>`:''),'checkpoint')+
    section('Live shared folder',row(handoff.shared_folder,s.collab?'Concurrent writers':'Single writer',btn(s.collab?'Use one writer':'Allow concurrent collaboration',()=>{s.collab=!s.collab;refresh()})))
  }
  function browserContent(local,addr){
    const b=c.browser,live=local&&addr===b.sandbox,groups=b.captures.filter(x=>!local||x.sandbox===addr)
    const update=v=>{s.live=v;s.message='Browser '+v;refresh('#connection')}
    const liveControl=()=>s.live==='live'?btn('<span>'+icon('play')+'Live</span><span><svg class="i" viewBox="0 0 16 16" aria-hidden="true"><rect x="3" y="3" width="10" height="10"/></svg>Stop</span>',()=>update('stopped'),'stop-browser','aria-label="Live · Stop browser"'):state(s.live)
    const tlsBadge=()=>b.observed_tls?'<span class="tipwrap"><button type="button" class="plain btn" aria-label="Observed TLS" aria-describedby="tls">'+icon('lock')+'</button><span class="tip" role="tooltip" id="tls">Observed TLS</span></span>':''
    const observationText=()=>{
      if(s.live==='disconnected')return 'Connection lost'+row(btn('Reconnect',()=>update('live')))
      return s.live==='stopped'?'Browser stopped':'Confined preview · No live pixels supplied'
    }
    const liveView=()=>`<div class="address" id="connection" tabindex="-1">${liveControl()}
      ${tlsBadge()}<bdi>${esc(b.sanitized_address)}</bdi></div>
      <div class="observation">${observationText()}</div>`+
      (s.live==='live'?sim(btn('Disconnect',()=>update('disconnected'))):'')
    const observeSection=()=>section('Sandbox Browser · Observe only',live?liveView():sub('No live observation supplied.'))
    return (local?observeSection():'')+
      section('Saved captures',row(pill,sub('Intermediate and final captures · UTC'))+
      (!local?search('capture-search','Find by sandbox or stage',s.captureQuery||''):'')+
      (groups.map(x=>`<figure class="entry capture"><div class="capture-image">${icon('file')}Image unavailable</div><figcaption>${row('<strong>'+human(x.kind)+'</strong>',x.sandbox,date(x.time),enriched(x.stage,'builtin'))}${sub('Origin · '+(x.sandbox===b.sandbox&&b.sanitized_address?esc(b.sanitized_address):'Unavailable'))}${x.handoff?row('<strong>Handoff</strong>',minor('Checkpoint · '+date(handoff.checkpoint),checkpoint)):''}</figcaption></figure>`).join('')||sub('No captures supplied.'))+'<p id="missing-captures" hidden>No matching captures.</p>')+
      (local?row(minor('Workspace Browser',()=>{s.busyBrowser=null;open('browser')})):row(btn('Open sandbox Browser',()=>{const index=boxes.findIndex(b=>b.addr===c.browser.sandbox)
        if(isBusy||index<0){s.scene='verify-running';s.run=null}
        s.which=Math.max(0,index);s.sandboxTab='Browser';s.child='';open('sandbox')})))
  }

  function openCapacity(){
    s.settings='Side-turn capacity'
    open('settings','#settings-'+categories.indexOf(s.settings))
  }
  function projectThread(n){
    s.telemetryBox=null
    s.localTarget=null
    s.projectThread=n
    s.expanded=n
    open('project-thread','#page-title')
  }
  function openProject(name){
    const prior=s.snapshots[s.origin]
    if(prior?.page==='projects'&&prior.fields.expanded===name&&!prior.nav)return revisit(prior)
    s.settings='Projects';s.expanded=name
    open('projects','#project-'+s.projects.findIndex(p=>p.name===name))
  }
  function orchestrator(project=null){
    const root=project===null
    if(!root&&!s.orchs.includes(project)){
      return title('Project threads')+note('No project orchestrator selected',
        'Choose an existing project orchestrator or add one in Projects.'+row(nav('Projects','projects')))
    }
    const scopeId=root?'root':'project/'+project
    const threads=s.conversations[scopeId]??={current:0,items:{}}
    const subject=root?'Root Orchestrator':'Project orchestrator'
    const which=threads.current
    s.threadIndex=which
    const names=['#main',...c.side_turns.running]
    const tuning=which===2&&root
    if(tuning)s.tuneScope??={project:'Calibration lab',supervisor:'Build supervisor',revision:'7',run:'All runs',period:'Both periods',group:'Uniform'}
    const audit=tuning?s.tuneScope:null
    const threadKey=tuning?'tune/'+selection(audit):which
    const thread=threads.items[threadKey]??={draft:'',sent:[]}
    const label=which?'/btw · '+names[which]:'#main'
    const choose=i=>{
      threads.current=i
      s.threadIndex=i
      switchView('#conversation-title')
    }
    const list=names.map((name,i)=>btn((i?'<span>/btw</span>'+well(name,'operator','',true):icon('thread')+'#main'),
      ()=>choose(i),'btn--ghost conversation-choice',
      `id="conversation-${i}" aria-pressed="${i===which}" aria-label="${esc(i?'/btw · '+name:name)}"`)).join('')
    const related=which===1&&s.editor?.recipient===project
    const edit=()=>{
      s.planningView=null;s.tuning=tuning
      if(tuning){open('edit','#page-title');return}
      if(!related){
        const d=newEditor('Project')
        d.recipient=project
        resetEdit(d);s.editFrom=currentSlot
        open('edit','#page-title');return
      }
      open('edit','#comparison')
    }
    const canEdit=root||project===c.project
    const stageLabel=()=>{
      if(related)return 'Open comparison'
      return which===1?'Stage workflow diff':'Stage System-1 diff'
    }
    const action=canEdit&&(which===1||tuning)?btn(stageLabel(),edit,'','id="stage-from-thread"'):''
    onDoc('input',e=>{
      if(e.target.id!=='orch-message')return
      thread.draft=e.target.value
      $('#orch-send').disabled=!thread.draft.trim()
    })
    const send=()=>{
      const message=$('#orch-message').value
      if(!message.trim())return
      if(related&&!s.editor.published)applyEdit(s.editor,message)
      else{thread.sent.push(message);s.message='Message added to this conversation locally.'}
      thread.draft='';s.showLatest=true
      refresh('#orch-message')
    }
    const toggleThreads=()=>{
      const el=$('#switch-thread')
      const expanded=el.getAttribute('aria-expanded')==='true'
      el.setAttribute('aria-expanded',String(!expanded))
      el.innerHTML=icon(expanded?'chevr':'chevd')+'Switch thread'
      if(expanded)el.focus()
    }
    if(!s.panel){
      escapers.push(()=>{
        if(!$('#switch-thread[aria-expanded="true"]')?.offsetWidth)return false
        toggleThreads()
        return true
      })
    }
    const initialText=()=>{
      if(which&&canEdit)return [scope.before,'No classifier configured for this project.',c.side_turns.queued,c.review.text][which-1]
      if(root)return 'Which project needs attention?'
      return which?'What should we discuss in this project thread?':'Which task should we plan for this project?'
    }
    const initialSourceKind=()=>{
      if(!which||!canEdit)return 'orchestrator'
      return which===4?'sandbox':'operator'
    }
    const initial=initialText()
    const initialSource=initialSourceKind()
    const header=()=>{
      const path=root?trail('Workstation',subject,'Threads'):trail(minor('Projects',()=>openProject(project)),enriched(project,'operator'),subject,'Threads')
      const authority=root?'Project actions require authorization.':'Only this project’s authorized actions are available.'
      const prior=s.snapshots[s.origin]
      const tools=(!root&&prior?.page==='projects'?'':back())
      return path+title(subject,tools)+row(root?icon('hub')+'Workstation':enriched(project,'operator'),sub(authority))
    }
    const conversationBody=()=>{
      if(tuning)return tuneEvidence(audit)+modelDetails(audit)+well(candidate(labFor(audit)).criterion,'operator','Proposed criterion')
      if(related)return editTurns(s.editor)+row(minor('Open cumulative comparison',edit))
      return well(initial,initialSource,which?'Example context':'')
    }
    const conversationLayout=()=>`<div class="tabbar"><div class="tabs"><button type="button" class="tab" aria-pressed="true" aria-controls="orchestrator-threads" ${bind(()=>focus('#conversation-title'))}>Threads</button></div>
      ${root?minor('Side-turn capacity',openCapacity):minor('Project details',()=>openProject(project))}</div>
      <div class="conversation-layout" id="orchestrator-threads">
        ${btn(icon('chevr')+'Switch thread',toggleThreads,'btn--ghost','id="switch-thread" aria-expanded="false" aria-controls="thread-list"')}
        <nav aria-label="Conversations" id="thread-list" class="conversation-list">${list}</nav>
        <section class="conversation stack" aria-labelledby="conversation-title">
          <div class="acts"><h2 id="conversation-title" tabindex="-1">${which?'/btw '+well(names[which],'operator','',true):'#main'}</h2>
            ${action}</div>
          ${sub(which?'Independent conversation · Uses workstation capacity during active turns only.':'Main conversation · Independent of side-turn capacity.')}
          <div class="conversation-log stack" role="log" aria-label="Conversation messages" tabindex="0">
            ${conversationBody()}
            ${thread.sent.map(m=>well(m,'operator')).join('')}
          </div>
          <div class="composer" data-agent-hidden>
            ${field('orch-message','Message to '+subject+(root?'':' · <bdi>'+clean(project)+'</bdi>')+' · '+esc(label),thread.draft,true)}
            ${row(sub('Local simulation'),primary(icon('send')+'Send',send,'id="orch-send" '+(thread.draft.trim()?'':'disabled')))}
          </div>
        </section>
      </div>`
    return header()+conversationLayout()
  }

  function projectAgents(p,i){
    const present=s.orchs.includes(p.name)
    const root=row(minor('Root Orchestrator',()=>open('orchestrator','#page-title')),sub('Workstation · Authorized actions only'))
    const add=()=>{
      if(!p.folder||s.orchs.includes(p.name))return
      s.orchs.push(p.name)
      for(const d of Object.values(s.planDrafts))if(d.project===p.name&&!d.messages.length&&!d.explicit)d.recipient='Project orchestrator'
      s.message='Project orchestrator added.'
      refresh('#open-orch-'+i)
    }
    if(!present)return root+(p.folder?row(primary('+ Add project orchestrator',add,'id="add-orch-'+i+'"')):'')
    const cancel=()=>{
      s.removeOrch=null
      $('#remove-prompt')?.remove()
      if($('#cancel-orch'))$('#cancel-orch').outerHTML=trash
      focus('#remove-orch-'+i);announce('Removal cancelled. Project orchestrator retained.')
    }
    const remove=()=>{
      if(s.removeOrch!==p.name||!s.orchs.includes(p.name))return
      s.orchs=s.orchs.filter(n=>n!==p.name)
      delete s.conversations['project/'+p.name]
      if(s.projectThread===p.name)s.projectThread=null
      for(const d of Object.values(s.planDrafts))if(d.project===p.name&&d.recipient==='Project orchestrator'){d.recipient='';d.explicit=true;d.lease=null}
      s.removeOrch=null
      s.message='Project orchestrator removed. Root Orchestrator remains available.'
      refresh('#add-orch-'+i)
    }
    const prompt=`<div class="remove-box stack" data-agent-hidden role="group" id="remove-prompt" aria-labelledby="remove-heading">
      <strong id="remove-heading">Remove project orchestrator?</strong>${well(p.name,'operator','Project',true)}
      ${sub('Local conversations will be removed. The project, sandboxes and workstation root stay in place.')}
      ${row(btn('Confirm removal',remove,'','id="confirm-orch"'))}
    </div>`
    const stop=btn('Cancel',cancel,'','id="cancel-orch" aria-describedby="remove-heading"')
    const trash=btn(icon('trash'),el=>{
      s.removeOrch=p.name
      el.parentNode.insertAdjacentHTML('afterend',prompt)
      el.outerHTML=stop;focus('#cancel-orch');announce('Confirm removal of project orchestrator for '+p.name)
    },'btn--ghost','id="remove-orch-'+i+'" aria-label="Remove project orchestrator for '+esc(p.name)+'"')
    if(!s.panel)escapers.push(()=>{if(!$('#cancel-orch')){return false}cancel();return true})
    return root+`<div class="project-agent"><div class="agent-line">
      ${minor(icon('bot')+'Project orchestrator',()=>projectThread(p.name),'id="open-orch-'+i+'"')}
      ${s.removeOrch===p.name?stop:trash}</div>${s.removeOrch===p.name?prompt:''}</div>`
  }

  const categories=['Extensions','Secrets','Shared workers','Projects','Resources and access','GitHub and providers','Side-turn capacity','Planning','Accounts and spend','System-1']
  function settings(){
    const category=s.settings
    const pageFor=k=>{
      if(k==='Extensions')return 'extensions'
      if(k==='Projects')return 'projects'
      return k==='Resources and access'?'access':'settings'
    }
    const choose=k=>{
      leavePane();s.resetPlan=null;s.settings=k;s.secret=false;s.removing=null;s.removeOrch=null
      s.focus='#settings-'+categories.indexOf(k)
      go(path(pageFor(k)),true)
    }
    const heading=title('Settings',back())
    const categoryTabs=categories.map((k,i)=>`<button type="button" class="tab" id="settings-${i}" aria-pressed="${category===k}" ${bind(()=>choose(k))}>${k}</button>`).join('')
    return heading+
      `<nav aria-label="Settings categories" class="setting-tabs">${categoryTabs}</nav>`+
      section(category,settingsContent(category))
  }
  function settingsContent(k){
    switch(k){
      case 'Extensions':return extensions()
      case 'Projects':return projects()
      case 'Resources and access':return access()
      case 'Planning':return planningSettings()
      case 'Accounts and spend':return accountPage()
      case 'System-1':return supervisorSettings()
      case 'Shared workers':return markup(['Worker','Workspace capacity','Eligible projects'],[[c.worker.name,'2/2 busy',c.worker.eligible_projects.join(' · ')]])+sub('Shared across the workspace. Projects have routing eligibility only.')
      case 'Secrets':return secretFolders()
      case 'Side-turn capacity':return capacity()
      case 'GitHub and providers':return markup(['Policy','Current','Proposed'],[
        ['New GitHub organizations','Do not include',picker('org','Automatic access',{none:'Do not include',read:'Read-only',write:'Write'},s.org||'none',v=>s.org=v,true)],
        ['Public GitHub','Manual registration',picker('public','Public policy',{manual:'Manual registration',read:'Broad Read-only'},s.public||'manual',v=>s.public=v,true)],
        ['Other providers','Manual registration','Manual registration'],
        ['Write strategy','Direct with fork fallback',picker('fork','Write strategy',{direct:'Direct with fork fallback',fork:'Always use a fork'},s.strategy||'direct',v=>s.strategy=v,true)]])+
        sub('Authorized fork destination · demo-forks/app. Per-repository entries may narrow public read access or request write separately. Changes require review.')
    }
  }
  // One trigger per disclosure. Closing unmounts the fields and restores the same button.
  function disclosure(id,label,expanded,toggle,content,prefix='+ '){
    const trigger=btn(icon(expanded?'chevd':'chevr')+(expanded?'':prefix)+label,toggle,'btn--ghost disclosure-trigger',
      `id="${id}" aria-controls="${id}-body" aria-expanded="${expanded}" ${expanded?'aria-label="'+label+' · Collapse form"':''}`)
    return `<div class="inline-disclosure">${expanded?'<h3>'+trigger+'</h3>':trigger}
      <div id="${id}-body" class="stack" ${expanded?'':'hidden'}>${expanded?content:''}</div></div>`
  }

  function closeSecret(){
    s.secret=false
    refresh('#open-secret')
  }
  function secretFolders(){
    const folders=[{name:'Global'},...s.projects]
    // The only values available are fictional display samples. No credential input or storage.
    const examples=new Map([['Global',['BUILD_TOKEN','DEMO_RELEASE_KEY']],['docs-demo',['GUIDE_KEY']],['crew-demo',['REPORT_KEY']]])
    s.slots??=folders.map(f=>(examples.get(f.name)||[]).map(name=>({name,set:true})))
    s.secretFolder??=0
    // A reveal lasts for this render only. History, announcements and drawers never carry its value.
    const revealed=s.revealOnce
    delete s.revealOnce
    const hide=j=>{s.message='Example masked.';refresh('#eye-'+j)}
    const select=i=>{
      s.secret=false
      s.secretFolder=s.secretFolder===i?-1:i
      switchView('#folder-'+i)
    }
    function add(slots){
      const input=$('#secret'),name=input.value.trim()
      if(!/^[A-Za-z_]\w*$/.test(name)||slots.some(x=>x.name===name)){
        input.setAttribute('aria-invalid','true')
        $('#slot-error').textContent='Use a unique example name with letters, numbers and underscores. Start with a letter or underscore.'
        input.focus()
        return
      }
      const set=$('#slot-value').value==='set'
      slots.push({name,set})
      s.message=set?'Example slot added and set. Value masked.':'Example slot added. Value not set.'
      closeSecret()
    }
    function entries(folder,i){
      const slots=s.slots[i]??=[]
      const list=slots.map(({name,set},j)=>{
        const open=revealed===j
        const toggle=()=>{
          if(open)return hide(j)
          s.secret=false;s.revealOnce=j;refresh('#hide-example')
        }
        const eyeVerb=open?'Hide':'Reveal'
        const control=set?btn(icon('eye'),toggle,'btn--ghost eye',
          `id="eye-${j}" aria-label="${eyeVerb} example for ${esc(name)}" aria-expanded="${open}" aria-controls="reveal-${j}"`):
          btn('Set example',()=>{slots[j].set=true;s.message='Example set. Value masked.';refresh('#eye-'+j)},'','aria-label="Set example for '+esc(name)+'"')
        const reveal=open?`<aside class="secframe secret-view" data-trusted data-agent-hidden aria-labelledby="reveal-title">
          <div class="secframe__band">${icon('lock')}<h3 id="reveal-title" class="secframe__title">Secret reveal</h3><span class="secframe__tag">Operator only</span></div>
          <div class="secframe__body">${row(well(folder.name,'operator','Scope',true),well(name,'operator','Slot',true))}
            <div>Fictional value <code class="example-value">FICTIONAL-ONLY-${i+1}-${j+1}</code></div>
            ${row(btn('Hide value',()=>hide(j),'','id="hide-example"'))}
          </div></aside>`:''
        return `<div class="slot-line"><code>${esc(name)}</code>
          <span class="slot-status">${set?icon('checkc')+'Set':'Not set'}</span>
          <span class="mask">${set?'<span aria-hidden="true">••••••••</span><span class="vh">Masked</span>':'—'}</span>
          ${control}</div><div id="reveal-${j}" ${open?'':'hidden'}>${reveal}</div>`
      }).join('')||sub('No secrets in this folder.')
      const form=s.secret?`<div class="secret-entry stack" data-agent-hidden data-trusted>
        ${row(icon('lock')+'Requester · Operator',well(folder.name,'operator','Scope',true))}
        ${field('secret','Slot name','',false,'autocomplete="off" spellcheck="false" aria-describedby="slot-note slot-error"')}
        <span class="sub" id="slot-note">Use a fictional name only. No credential is needed.</span>
        <span id="slot-error" role="alert"></span>
        ${picker('slot-value','Example value',{set:'Set a fictional value',unset:'Leave not set'},'set',()=>{})}
        ${row(primary('Add secret',()=>add(slots),'id="save-slot"'),btn('Cancel',closeSecret))}
      </div>`:''
      if(!s.panel&&revealed!=null)escapers.push(()=>{hide(revealed);return true})
      if(!s.panel&&s.secret)escapers.push(()=>{closeSecret();return true})
      return list+disclosure('open-secret','Add secret',!!s.secret,()=>{
        if(s.secret)return closeSecret()
        s.secret=true;refresh('#secret')
      },form)
    }
    const folderRows=folders.map((f,i)=>{
      const on=s.secretFolder===i,count=s.slots[i]?.length||0
      const explorer=f.folder?btn(icon('folder'),()=>{
        const hint=$('#folder-hint-'+i)
        hint.textContent='Simulated explorer · Configuration folder · '+f.folder
        hint.scrollIntoView({block:'nearest'})
      },'btn--ghost','aria-label="Open in file explorer · Configuration folder for '+esc(f.name)+'"'):''
      return `<div class="secret-folder">
        <div class="folder-line">${btn(icon(on?'chevd':'chevr')+'<strong><bdi>'+clean(f.name)+'</bdi></strong>'+
          (f.folder?'<bdi class="sub">'+clean(f.folder)+'</bdi>':'')+'<span class="num">'+count+(count===1?' secret':' secrets')+'</span>',()=>select(i),
          'btn--ghost folder-heading',`id="folder-${i}" aria-expanded="${on}" aria-controls="folder-body-${i}"`)}
          ${explorer}</div>
        <div class="folder-hint" role="status" id="folder-hint-${i}"></div>
        <div class="folder-slots" id="folder-body-${i}" ${on?'':'hidden'}>${on?entries(f,i):''}</div>
      </div>`
    }).join('')
    return `<section class="secframe secret-list" data-trusted data-agent-hidden aria-labelledby="secret-heading">
      <div class="secframe__band">${icon('lock')}<h3 class="secframe__title" id="secret-heading">Secret Entry</h3><span class="secframe__tag">Operator only</span></div>
      <div class="secframe__body">
        ${sub('Fictional examples only. Folder links simulate opening project configuration.')}
        <div>${folderRows}</div>
      </div></section>`
  }


  function capacity(){
    const d=c.side_turns,i=s.drain
    const stepAction=()=>{
      if(i==null)return 'Validate watched save · Limit 2'
      if(i===4)return 'Replay drain'
      return i===3?'Start queued turn':'Finish one turn'
    }
    const action=stepAction()
    const advance=()=>{s.drain=i==null||i===4?0:i+1;refresh('#capacity-step')}
    return row('<strong>Active slots · '+(i==null?'4/4':d.active_counts[i]+'/2')+'</strong>',i===4?'Follow-up running':'Follow-up queued',well(d.queued,'operator','',true))+
      sub('Workstation default 4. Main conversations have independent capacity. Lowering the limit drains active turns before starting a queued follow-up.')+
      row(btn(action,advance,'','id="capacity-step"'),i==null?btn('Propose limit diff',()=>request('limit')):'')
  }
  function access(){
    const guideAction=()=>{
      if(s.requests.guide)return minor(icon('lock')+'Pending approval',()=>panel('a','guide'))
      return s.guide==='Approved'?'Write granted for this run':btn('Request Write',()=>request('guide'))
    }
    const resourceDecision=r=>{
      if(r.id==='specs')return 'Optional · Global deny overrides project allow. Continue without write.'
      if(!r.required)return r.strategy
      return row(guideAction(),s.guide==='Approved'?'Required access granted':'Required · Waiting '+(s.guide||''))
    }
    const grantAction=k=>{
      if(s.requests[k])return minor(icon('lock')+'Review '+requestNames[k].toLowerCase(),()=>panel('a',k),k==='merge'?'id="merge-grant"':'')
      if(k==='merge'&&s.headChanged)return 'Verify new head first'
      return minor('Request '+requestNames[k].toLowerCase(),()=>request(k),k==='merge'?'id="merge-grant"':'')
    }
    return (s.planDrafts[draftKey()]?sub('Planning grants never authorize delivery.'):'')+markup(['Resource','Current','Proposed','Decision'],c.resources.map(r=>[r.path||r.id,r.default,r.request||r.default,resourceDecision(r)]))+
      row(btn('Request new resource',()=>{s.resource=true;refresh('#resource-name')}))+
      (s.resource?field('resource-name','Resource name',s.resourceName)+picker('access-type','Access default',{none:'Choose access',read:'Read-only',write:'Write'},'none',()=>{})+row(btn('Request access',()=>{
        const name=$('#resource-name').value.trim(),v=$('#access-type')
        if(!name||v.value==='none'){say('Choose a name and an explicit access default.');return}
        s.resourceName=name;s.resourceType=v.selectedOptions[0].text;request('resource')
      })): '')+
      section('Supervisor grants · demo-org/app',markup(['Permission','Current access','Action'],[
        ['Repository read','Granted · Required','No change'],
        ...Object.entries({push:'Ordinary push',force:'Force push',deleteBranch:'Branch deletion',merge:'Merge'}).map(([k,label])=>[
          label,(s.grantResults[k]||'Not granted')+(k==='merge'?' · Required to merge':' · Optional'),
          row(grantAction(k),
            k==='merge'&&!s.headChanged?minor('Human Inbox',mergeInbox):'')])
      ])+facts({'Auto-approval':'Bound to resource and operation. Global and project denies apply.','Git':'Read, ordinary push, force-push, branch deletion and merge are separate decisions.','Recovery':'Health and nudge are separate. Recovery requires a human unless explicitly delegated. System-1 grants nothing.'}))
  }

  const packageId=m=>m.name+' '+m.version
  const packageLabel=m=>well(packageId(m),'package','',true)
  function packageData(m,full=true){
    return `<div class="stack">${well(m.name,'package','Name')}${m.version?well(m.version,'package','Version'):''}${full&&m.maintainer?well(m.maintainer,'package','Maintainer'):''}${full&&m.source_repository?well(m.source_repository,'package','Source')+row(btn('Visit source · simulated',el=>{const out=el.nextElementSibling;out.hidden=false;out.focus()})+'<span role="status" tabindex="-1" hidden>Local navigation preview only. The source link does not establish trust.</span>'):''}</div>`
  }
  const extNav=()=>row(primary('Load unpacked',()=>{s.chosen='';s.chooser=true;open('extension-preview')}),link('Discovery samples','extension-discovery'))
  function discovery(){
    return extHead('Discovery samples')+row(link('Installed extensions','extensions'))+sub('Illustrative packages only. Select a local directory to review its manifest before registration.')+
    `<div class="surfs">${ext.discovery_sample.map(m=>'<article class="surf">'+sub('Sample · Package metadata')+packageData(m)+btn('Install via local folder',()=>{s.chosen='';s.chooser=true;open('extension-preview')})+'</article>').join('')}</div>`
  }

  function search(id,label,val){
    return `<div class="field search"><label for="${id}">${label}</label><span><input id="${id}" type="search" class="input" value="${esc(val)}">${icon('search')}${btn(icon('close'),()=>{const input=$('#'+id);input.value='';input.dispatchEvent(new Event('input'));input.focus()},'btn--ghost','aria-label="Clear search" hidden')}</span></div>`
  }
  function extHead(name){return settingTrail(nav('Extensions','extensions'),name)+title(name,back())}
  function extensions(){
    const items=s.empty?[]:s.installed
    return `<div class="install-bar">${search('local-query','Search installed',s.query||'')}${extNav()}</div>`+
      `<div class="register"><div class="band-title">Installed locally · <span id="results" role="status"></span></div>${items.map(({manifest:m,host},i)=>{
        const enabled=host.status==='enabled',expanded=s.inspectPkg===i,remove=s.removing===i,name=esc(packageId(m))
        const action=enabled?'Disable':'Enable'
        // Swap just the action and its inline prompt. Keep the status and scroll position intact.
        const prompt=`<div class="remove-box">${row(packageLabel(m))}Remove this registration only? Extension-owned data is unchanged. Future disposition remains undecided.
          ${row(btn('Confirm removal',()=>{s.installed.splice(i,1);s.inspectPkg=null;s.removing=null;s.message='Registration removed · '+packageId(m)+'. Data disposition unchanged.';refresh('#local-query')},'','aria-label="Confirm removal of '+name+'"'))}</div>`
        const trash=btn(icon('trash'),el=>{
          $('#cancel-remove')?.click()
          s.removing=i
          el.closest('.package-row').insertAdjacentHTML('afterend',prompt)
          el.outerHTML=cancel
          focus('#cancel-remove')
        },'btn--ghost','id="trash-'+i+'" aria-label="Remove registration '+name+'"')
        const cancel=btn('Cancel',el=>{
          s.removing=null
          $('.remove-box',el.closest('.package')).remove()
          el.outerHTML=trash
          focus('#trash-'+i)
          announce('Removal cancelled · '+packageId(m))
        },'','id="cancel-remove" aria-label="Cancel removal of '+name+'"')
        return `<article class="entry package" data-package="${i}">
          <div class="package-row">
          ${btn(icon(expanded?'chevd':'chevr'),()=>{s.inspectPkg=expanded?null:i;s.removing=null;switchView('#pkg-'+i)},'btn--ghost','id="pkg-'+i+'" aria-label="Registration details for '+name+'" aria-expanded="'+expanded+'" aria-controls="package-'+i+'"')}
          <div class="package-name">${well(m.name,'package','',true)}</div><div class="package-version"><span class="auth compact"><span class="origin" id="version-${i}">Version<span class="vh"> · Package</span></span><bdi class="well" aria-describedby="version-${i}">${clean(m.version)}</bdi></span></div>
          ${btn('<span>'+icon(enabled?'checkc':'stop')+human(host.status)+'</span><span>'+icon(enabled?'stop':'checkc')+action+'</span>',()=>{host.status=enabled?'disabled':'enabled';s.message=packageId(m)+' · '+human(host.status);refresh('#enable-'+i)},'switch-state','id="enable-'+i+'" aria-label="'+human(host.status)+' · '+action+' '+name+'"')}
          ${remove?cancel:trash}
          </div>
          ${remove?prompt:''}
          <div id="package-${i}" ${expanded?'':'hidden'}>${expanded?'<div class="columns package-fields">'+section('Package says',packageData(m))+section('Host reports',row(state(host.status))+sub('Identity, permissions, compatibility, execution and data disposition await architecture review.'))+'</div>':''}</div></article>`
      }).join('')}
      <div id="no-results" hidden>${note(items.length?'No matches':'No extensions installed',items.length?'Change your search or clear it.':'Load an unpacked directory to get started.')}</div></div>`+
      sub('Local simulations only. Registration and management require architecture review.')+
      sim(btn(s.empty?'Restore installed list':'Show empty installation',()=>{s.empty=!s.empty;s.inspectPkg=null;refresh()}))
  }
  function preview(){
    const pkg=ext.folders[s.package],m=pkg.manifest,h=pkg.host,installed=s.installed.some(p=>p.manifest.name===m.name)
    return extHead('Load unpacked')+
      (s.chooser?previewFolderChooser():previewManifestReport(pkg,m,h,installed))
  }
  function previewFolderChooser(){
    return section('Choose folder',row(picker('unpacked','Directory',{'':'Select a folder',...Object.fromEntries(Object.entries(ext.folders).map(([k,p])=>[k,p.label]))},s.chosen||'',k=>{s.chosen=k;$('#manifest').disabled=!k}),
        btn('Preview manifest',()=>{
          if(!s.chosen)return
          s.package=s.chosen;s.chooser=false;refresh('#page-title')
        },'','id="manifest" '+(!s.chosen?'disabled':'')))+sub('Local simulation · Preview reads metadata only.'))
  }
  function previewRegisterAction(m,h,installed){
    if(!h.can_register)return 'Registration unavailable.'
    if(installed)return row(icon('checkc')+'Registered',btn('Installed row',()=>{s.empty=false;s.query='';open('extensions','#enable-'+s.installed.findIndex(x=>x.manifest.name===m.name))}))
    return primary('Register (starts disabled)',()=>{s.installed.push({manifest:m,host:{status:h.status_after_registration}});s.empty=false;s.query='';s.message='✓ Registered · '+packageId(m)+' · Disabled';s.inspectPkg=null;s.removing=null;open('extensions','#enable-'+(s.installed.length-1))})
  }
  function previewManifestReport(pkg,m,h,installed){
    return row(icon('folder'),well(pkg.label,'package','Directory',true),btn('Choose another folder',()=>{s.chooser=true;refresh('#page-title')}))+
        `<div class="columns">${section('Package says',packageData(m))}
        ${section('Host reports',note(h.validation,'Name and version are required. Maintainer and repository are optional.',h.can_register?'checkc':'warn')+
          sub('Package links identify destinations only.')+
          row(previewRegisterAction(m,h,installed)),'validation')}</div>`
  }
  function bindSearch(){
    for(const el of $$('input[type=search]')){
      const local=el.id==='local-query'
      el.oninput=()=>{
        const q=el.value.toLowerCase().trim()
        if(local)s.query=el.value;else s.captureQuery=el.value
        el.parentElement.querySelector('button').hidden=!el.value
        el.nextElementSibling.classList.toggle('gone',!!el.value)
        const count=$$(local?'[data-package]':'.capture').filter(line=>{
          const m=local?s.installed[line.dataset.package].manifest:null
          line.hidden=!(m?m.name+' '+m.version:line.textContent).toLowerCase().includes(q)
          return !line.hidden
        }).length
        if(local)$('#results').textContent=count+(count===1?' registration':' registrations')
        else announce(count+' captures')
        $(local?'#no-results':'#missing-captures').hidden=!!count
      }
      el.oninput()
    }
  }

  function projects(){
    const cancel=()=>{s.projectMode=null;refresh('#add-project')}
    if(s.projectMode&&!s.panel)escapers.push(()=>{cancel();return true})
    function add(){
      const name=$('#project-name').value.trim(),folder=$('#project-path').value.trim()
      if(!name||!folder||name==='Global'||Object.hasOwn(Object.prototype,name)||s.projects.some(p=>p.name===name)){say('Use a unique name and configuration folder.');return}
      s.projects.push({name,folder,resources:[]});s.projectMode=null;s.expanded=name;s.message='Project added. No resources or sandboxes yet.';refresh('#project-'+(s.projects.length-1))
    }
    return disclosure('add-project','Add project',!!s.projectMode,()=>{
      if(s.projectMode)return cancel()
      s.projectMode='project';s.removeOrch=null;switchView('#project-name')
    },field('project-name','Name')+field('project-path','Configuration folder')+
      row(primary('Add project',add,'id="save-project"'),btn('Cancel',cancel)))+
      settingsProjects.map((p,i)=>{
        const on=s.expanded===p.name
        return `<section class="entry"><div class="acts summary-line">
          ${minor(icon(on?'chevd':'chevr')+'<strong><bdi>'+esc(p.name)+'</bdi></strong>',()=>{s.expanded=on?null:p.name;s.removeOrch=null;switchView('#project-'+i)},'id="project-'+i+'" aria-expanded="'+on+'"')}
          ${p.folder?`<bdi>${esc(p.folder)}</bdi>`+copyText(icon('file')+'<span class="vh">Copy folder path for '+esc(p.name)+'</span>',p.folder)+minor(icon('folder'),()=>say('Simulated explorer · '+p.folder),'aria-label="Open in file explorer · '+esc(p.name)+'"'):sub('Folderless')}
          </div>${on?projectEntryDetails(p,i):''}</section>`
      }).join('')+fold('Setup help','The configuration folder anchors project settings. Link repositories and documents separately. Scratch requires no folder.')
  }
  function projectEntryDetails(p,i){
    return facts({Folder:esc(p.folder||'None'),...(p.resources.length?{Resources:row(...p.resources.map(x=>nav(x,'access')))}:{}),...(p.name===c.project?{Workflows:row(well(plan.name,'builtin','',true),minor('View',()=>viewCopy('Project')))}:{}),Orchestrators:projectAgents(p,i)})+planningSettings(p.name)+
      (p.name===c.project?section('Project queue',queueRows(c.project),'project-queue'):'')
  }
  const launch=s.launch??={project:'Scratch',name:'',worker:'local',source:'none',branch:'',task:'Check the build',quota:'normal'}
  function launchSignature(){return JSON.stringify(launch)}
  function launchBlock(){
    if(!launch.name.trim()||!launch.task.trim())return 'Enter a name and task.'
    if(boxes.some(x=>(x.addr||x.name)===launch.name)||s.launched.some(x=>x.addr===launch.name))return 'Name already in use.'
    if(launch.worker==='shared-build')return 'Shared capacity exhausted · 2/2 across crew-demo and docs-demo. Select local.'
    if(launch.quota==='empty')return '5h quota exhausted. Example reset at 16:05 CST. No other eligible profile supplied. Wait for reset. Paid fallback stays locked.'
    if(launch.source!=='none'&&!launch.branch.trim())return 'Specify a Git branch.'
    return ''
  }
  function launchSourceFact(){
    if(launch.source==='none')return 'Source-free'
    return (launch.source==='app'?'demo-org/app · 0123456 ':'demo-docs/guide · 7bc2110 ')+enriched(launch.branch,'operator')
  }
  function launchFacts(){
    return facts({Project:enriched(launch.project,'operator'),Name:enriched(launch.name,'operator'),Worker:launch.worker+' · Connected',Profile:'Local build · Revision 1',Source:launchSourceFact(),Settings:'Profile defaults · Workstation. Routing · Project.',Model:'claude-fable · medium',Grants:'New sandbox · isolated worktree'+(launch.source!=='none'?' · Repository read':''),Cost:'Estimate unavailable',Task:well(launch.task,'operator'),Evidence:'Build report and test results'})+
      (launch.quota==='low'?note('Low quota','5h window · 88% used. Paid fallback stays locked.','warn'):'')
  }
  function launchSuccess(){
    const b={...launch,addr:launch.name,model:{alias:'claude-fable'},status:'running',attention:0,health:{code:'ok'},grants:[{name:'worktree',kind:'fs'}],threads:[{thread_id:'main'}],worker_ref:launch.worker,synthetic:true}
    s.launched.push(b);s.launchPreview=null;s.panel=null;s.message='Launch approved · Open the main thread from Fleet.'
    Object.assign(filter,defaults());open('fleet','#launched-'+(s.launched.length-1))
  }
  function launchPlanDecision(){
    if(launchBlock())return note('Launch blocked',launchBlock(),'warn')
    return row(btn(s.requests.launch?'Pending approval':'Review launch',()=>request('launch')),s.launchOutcome||'')
  }
  function newSandbox(){
    const edit=k=>v=>{launch[k]=v;s.launchPreview=null;s.launchOutcome='';delete s.requests.launch;if(k==='project'){launch.worker='local';launch.source='none'}refresh('#launch-'+k)}
    const p=s.projects.find(p=>p.name===launch.project),eligible=c.worker.eligible_projects.includes(launch.project)
    const picked=(k,label,options)=>picker('launch-'+k,label,options,launch[k],edit(k))
    const preview=()=>{
      for(const k of ['name','branch','task'])if($('#launch-'+k))launch[k]=$('#launch-'+k).value.trim()
      s.launchPreview=launchSignature();s.launchOutcome='';refresh('#launch-plan')
    }
    return trail(nav('Fleet','fleet'),'New sandbox')+sub('Launch simulation · Example profile and quota')+title('New sandbox',btn('Cancel',()=>{delete s.requests.launch;s.launchPreview=null;if(!revisit(s.snapshots[s.origin]))open('fleet')}))+
      `<div class="columns"><div class="stack">
      ${picked('project','Project',Object.fromEntries(s.projects.map(x=>[x.name,x.name])))}
      ${field('launch-name','Name',launch.name)}${picked('worker','Worker',{local:'Local · Connected',...(eligible?{'shared-build':'shared-build · 2/2'}:{})})}
      ${sub('Local available. shared-build is connected, shared across docs-demo and crew-demo · 2/2 busy.')}
      ${picked('source','Source',{none:'Source-free',...(p?.resources.includes('app')?{app:'demo-org/app · 0123456'}:{}),...(p?.resources.includes('guide')?{guide:'demo-docs/guide · 7bc2110'}:{})})}
      ${launch.source!=='none'?field('launch-branch','Git branch',launch.branch):''}
      ${field('launch-task','Orchestrator task',launch.task,true)}
      ${sim(picked('quota','5h quota',{normal:'Available',low:'Low',empty:'Exhausted'}))}
      ${row(primary('Preview launch',preview))}
      </div><div class="stack" id="launch-plan" tabindex="-1">
      ${s.launchPreview?launchFacts()+launchPlanDecision()+row(minor('Edit plan',()=>{s.launchPreview=null;delete s.requests.launch;refresh('#launch-name')})):sub('Preview the plan before requesting launch.')}
      </div></div>`
  }
  function localThread(){
    if(s.telemetryBox!=null){
      const t=telemetry[s.telemetryBox]
      return title('Sandbox · '+t.box,back())+row(pill,'Synthetic · Read only')+facts({Project:t.project,Worker:t.worker,Workflow:t.workflow,Step:t.step,Model:t.model})
    }
    const b=s.localTarget
    if(!b)return orchestrator(s.projectThread||'')
    return trail(nav('Projects','projects'),enriched(b.project,'operator'),'#main')+title('Sandbox thread',back())+
      row(enriched(b.addr,'operator'),state('running'),sandboxSource(b),well(b.task,'operator','Task'))+field('local-draft','Message to #main',s.drafts['local/'+b.addr]||'',true)+row(btn('Send',()=>say('Message simulated locally.')))
  }

  // Review is separate from the pinned gate.
  function changedHead(){
    s.pr=false;s.prReview=null;delete s.grantResults.merge
    delete s.requests.merge
    if(gate||decision){
      // A separate PR cannot replace the crew's pinned Human Inbox evidence.
      s.headChanged=true;s.message='PR verification required. Crew evidence unchanged.'
      s.node=1;s.inspect=true;open('workflow-run',decision?'#feedback':'#inspect-title')
    }else{
      s.headChanged=true;s.node=1;s.inspect=true
      if(!run||scene==='ship-running')s.scene='verify-running'
      open('workflow-run','#inspect-title')
    }
  }
  function reviewDraft(){
    s.prReview??={choice:'Comment',replies:[],head:pr.head}
    return s.prReview
  }
  function mergeInbox(){s.pr=true;panel('b','pr')}
  function mergeContext(){
    const d=reviewDraft()
    return row('<strong>demo-org/app · PR #17</strong>',sub('Synthetic · '+pr.blocked_thread))+
      facts({'Exact head':pr.head,Checks:pr.checks.join(' · '),'Distinct human reviewers':[...new Set(pr.reviewers.filter(r=>r.human).map(r=>r.name))].join(', ')})+
      well(pr.text,pr.source,'QA recommendation')+reviewOutcomeRows(d)
  }
  function reviewOutcomeRows(d){
    if(!d.outcome)return ''
    return row('<strong>'+d.outcome+'</strong>',pr.head)+
        (d.note?well(d.note,'operator','Review'):'')+(d.file?well(d.file,'operator','verify.sh'):'')+(d.line?well(d.line,'operator','verify.sh · Line 2'):'')
  }
  function prCard(){
    return section(pr.requested_action,mergeContext()+sub('Merge authority missing. Only Approval Inbox can authorize access.')+
      row(minor('Full evidence',()=>open('review','#page-title')),minor('Open conversation',()=>{thread(0,true);s.focus='#pr-reply'}),
        minor('Merge permission',()=>open('access','#merge-grant'))))
  }
  function prConversation(){
    const d=reviewDraft()
    return section(pr.requested_action+' · '+pr.head,well(pr.text,pr.source,'QA')+
      d.replies.map(t=>well(t,'operator')).join('')+field('pr-reply','Reply to QA',d['pr-reply']||'',true)+
      row(btn('Send reply',()=>{
        if(!d['pr-reply']?.trim())return focus('#pr-reply')
        d.replies.push(d['pr-reply']);d['pr-reply']='';s.message='Reply added to '+pr.blocked_thread+' · '+pr.head;refresh('#pr-reply')
      }),minor('Human Inbox',mergeInbox)))
  }
  function review(){
    if(s.headChanged){
      return title('PR verification',back(),pill)+note('Head changed · '+pr.new_head,
        'Checks and reviews for the previous head no longer apply. New evidence unavailable.'+
        row(gate||decision?btn('Pinned crew review',()=>panel('b','gate')):btn('Open verification',()=>showRun(1))),'warn')
    }
    const d=reviewDraft()
    return title('PR review',back(),pill)+mergeContext()+
      row('Review · Operator decision','Supervisor · '+pr.supervisor_grants.join(' and '))+
      row('Merge · Missing authority',minor(icon('tray')+'Human Inbox',mergeInbox),sub(pr.requested_action))+
      '<div class="columns pr-files">'+section('Changed file · Synthetic',well('verify.sh','sandbox','File',true)+well('1   npm run build\n2 + npm test','sandbox','Patch')+
        field('file-comment','Comment on verify.sh',d['file-comment']||'')+
        field('line-comment','Comment on verify.sh · Line 2',d['line-comment']||'',true))+
      section('Review · '+pr.head,field('pr-comments','Review summary',d['pr-comments']||'',true)+
        row(picker('review-choice','Decision',choices(['Comment','Request changes','Approve']),d.choice,v=>d.choice=v),
          primary('Submit review',()=>{
            if(s.headChanged||d.head!==pr.head)return
            d.outcome={Comment:'Commented','Request changes':'Changes requested',Approve:'Approved'}[d.choice]
            d.note=d['pr-comments'];d.file=d['file-comment'];d.line=d['line-comment']
            d['pr-comments']=d['file-comment']=d['line-comment']='';d.choice='Comment'
            s.message=d.outcome+' · '+pr.head+' · Local review only. No merge authority granted.';refresh('#feedback')
          })))+'</div>'+sim(btn('Change head to '+pr.new_head,changedHead))
  }
  // Operational snapshots and the isolated calibration exercise never share a denominator.
  function settingsVisit(category,focus){
    s.settings=category
    open('settings',focus||'#settings-'+categories.indexOf(category))
  }
  const billing=s.billing??={accounts:busy.header.quota.map((q,i)=>({
    name:q.account,alias:'•••'+(104+i),status:'Connected',method:'Subscription',price:500,currency:'USD',period:'Monthly',anchor:1,window:'7 days',quota:q,spend:0,cap:50,fallback:'Locked'
  })).concat([
    {name:'openai-pro · Secondary',alias:'•••220',method:'Subscription',price:500,currency:'USD',period:'Monthly',anchor:1,window:'7 days',spend:0,cap:40,fallback:'Locked',status:'Expired'},
    {name:'Atlas · Metered',alias:'•••331',method:'Metered API key',spend:12.5,cap:30,fallback:'Locked',status:'Connected'}
  ])}
  const accountList=billing.accounts
  const accountQuotaSummary=a=>{
    if(a.gap)return 'Quota unknown'
    return a.quota?'5h '+a.quota.window_5h_pct+'% · 7d '+a.quota.window_7d_pct+'%':'No quota reading'
  }
  function visitAccount(i){s.accountIndex=i;billing.add=false;settingsVisit('Accounts and spend','#account-'+i)}
  $$('.acct__name').forEach((el,i)=>{
    el.innerHTML=minor(esc(el.textContent),()=>visitAccount(i),'id="acct-link-'+i+'" aria-label="Manage '+esc(el.textContent)+' account"')
  })
  function billingTerms(a){
    const q=a.quota
    const saved=a.method==='Subscription'
    const edit=billing.edits??={}
    const d=edit[a.alias]??={...a}
    const pick=(id,label,values,key)=>picker(id,label,choices(values),d[key],v=>d[key]=v)
    const apply=()=>{
      if(!Number.isFinite(d.cap)||d.cap<0||saved&&(!Number.isFinite(d.price)||d.price<=0||!Number.isInteger(d.anchor)||d.anchor<1||d.anchor>28))return say('Enter a nonnegative cap, positive price and billing anchor from 1 to 28.')
      billing.pending={name:a.name,alias:a.alias,cap:d.cap,fallback:d.fallback,...(saved?{price:d.price,period:d.period,currency:d.currency,window:d.window,anchor:d.anchor}:{})}
      request('billing')
    }
    onDoc('input',e=>{
      if(['price','anchor','cap'].includes(e.target.id))d[e.target.id]=e.target.value?Number(e.target.value):null
    })
    let quota='Usage unknown · No verified reading since reset.'
    if(!saved)quota='Metered · No subscription quota'
    else if(q&&!a.gap){
      quota=markup(['Provider window','Observed usage','Reset · UTC'],[['5 hours',q.window_5h_pct+'%',date(q.resets_5h)],['7 days',q.window_7d_pct+'%',date(q.resets_7d)]])+
        sub('Provider snapshot · '+date(busy.now)+' · Fresh at observation. Windows overlap and are never added.')
    }
    const snapshotLabel=a.gap?'Refresh provider snapshot':'Unverified reset'
    return section('Provider billing',row(a.method,esc(a.alias),a.status)+quota+
      (q?sim(btn(snapshotLabel,()=>{a.gap=!a.gap;s.message=a.gap?'Quota unknown until refreshed.':'Original observation restored.';refresh('#account-'+s.accountIndex)})):'')+
      (saved?row(field('price','Subscription price',d.price),pick('currency','Currency',['USD','EUR'],'currency'),pick('billing-period','Billing period',['Monthly','Annual'],'period'),field('anchor','Anchor day · 1–28',d.anchor),
        pick('valuation','Valuation window',['7 days','5 hours','Manual · 30 days'],'window'))+sub('Manual terms are assumptions for estimates only. Verified provider data takes precedence. Historical records stay pinned.'):'Provider charges per billable unit.'))+
      section('Operator budget',row(field('cap','Spending cap · USD',d.cap),pick('fallback','Paid fallback',['Locked','Prefer metered if authorized'],'fallback'))+
        sub('A budget cannot authorize a paid route. No new grants.')+
        row(billing.pending?btn('Review pending change',()=>panel('a','billing')):primary('Review changes',apply),btn('Reconnect',()=>{billing.connect={method:a.method,index:s.accountIndex,status:'Awaiting operator'};billing.add=true;refresh('#attend')})))
  }
  function billingApproval(){
    const p=billing.pending,a=accountList.find(x=>x.alias===p.alias)
    const finish=yes=>{
      if(yes)Object.assign(a,p)
      delete billing.edits[p.alias];delete s.requests.billing;billing.pending=null
      dismiss(yes?'Billing preferences saved. No paid route authorized.':'Billing change rejected.')
    }
    return frame('Account preferences',row(esc(p.name),p.alias)+markup(['Preference','Current','Proposed'],Object.keys(p).slice(2).map(k=>[human(k),esc(a[k]),esc(p[k])]))+sub('Local example only. No provider transaction, rate change or authority.'),'Save preferences',()=>finish(true),'',btn('Reject',()=>finish(false)))
  }
  function connection(){
    const d=billing.connect,aws=d.method.startsWith('Bedrock'),reconnecting=d.index!=null
    const finish=()=>{
      if(aws)return
      const i=d.index??accountList.length
      if(!reconnecting)accountList.push({name:'Atlas · '+(i+1),method:d.method,alias:'•••'+(440+i),cap:0,spend:0,fallback:'Locked',price:500,currency:'USD',period:'Monthly',window:'7 days',anchor:1})
      accountList[i].status='Connected';billing.add=false;s.accountIndex=i;s.message='Simulated connection complete. Paid fallback locked by host policy.';refresh('#account-'+i)
    }
    const scenario=status=>{d.status=status;s.message='Connection · '+status;refresh('#attend')}
    let blocked=''
    if(aws)blocked='Unsupported method.'
    else if(d.status!=='Pending')blocked='Start an attended session first.'
    return frame(reconnecting?'Reconnect · '+esc(accountList[d.index].name):'Add account',
      sub('Fictional operator-only connection · No credentials, login or external requests.')+
      (reconnecting?row(d.method,accountList[d.index].alias):picker('method','Connection method',choices(['Subscription','Metered API key','Bedrock · AWS session/profile','Bedrock · Access key','Bedrock · Bedrock API key']),d.method,v=>{d.method=v;scenario('Awaiting operator')}))+
      (aws?note('Future route · Unsupported','Activation unavailable.')+row(picker('aws-scope','AWS account',choices(['Lab •••204','Lab •••205']),'Lab •••204',()=>{}),picker('aws-model','Model',choices(['Atlas S','Atlas M']),'Atlas S',()=>{}),picker('region','Region',choices(['us-east-1','us-west-2']),'us-east-1',()=>{})):'')+
      row('<span id="attend" tabindex="-1">'+(aws?'Unsupported':d.status)+'</span>',sub('Masked reference · •••demo'),!aws?btn('Begin attended connection',()=>scenario('Pending')):'')+
      (!aws?sim(row(...['Expired','Denied'].map(x=>btn(x,()=>scenario(x))))):''),
      'Complete simulated connection',finish,blocked,
      btn('Cancel',()=>{billing.add=false;refresh('#add-account')}))
  }
  function accountPage(){
    return row(primary('Add account',()=>{billing.add=true;billing.connect={method:'Subscription',status:'Awaiting operator'};refresh('#attend')},'id="add-account"'),sub('Synthetic accounts · Independent pools · USD budgets'))+
      (billing.add?connection():'')+accountList.map((a,i)=>{
        const on=i===s.accountIndex
        return `<article class="entry"><div class="acts summary-line">
          ${btn(icon(on?'chevd':'chevr')+esc(a.name),()=>{s.accountIndex=on?null:i;switchView('#account-'+i)},'btn--ghost',`id="account-${i}" aria-expanded="${on}"`)}
          ${row(a.alias,a.status,a.method,sub(accountQuotaSummary(a)),
          '$'+a.spend+' / $'+a.cap,'Fallback · '+a.fallback,billing.pending?.alias===a.alias?minor('Review pending change',()=>panel('a','billing')):'')}</div>
          ${on?billingTerms(a):''}</article>`
      }).join('')
  }
  function metricTabBody(active){
    if(active==='Overview')return overview()
    if(active==='System-1')return calibration()
    return workflowSurfaces()
  }
  function metrics(){
    const active=s.metricTab||'Overview'
    const choices=['Overview','System-1','Workflow surfaces']
    main.classList.add('metrics')
    return title('Metrics',back())+tabs(Object.fromEntries(choices.map(t=>[t,()=>{
      s.metricTab=t;switchView('.tabs [aria-pressed=true]')
    }])),active)+metricTabBody(active)
  }
  // A fixed UTC observation clock keeps drill-downs reproducible across ranges.
  const minute=60000,day=1440,observed=Date.UTC(2026,11,18,14,35)/minute
  const stampUTC=m=>new Date(m*minute).toISOString().slice(0,16).replace('T',' ')
  const today=Math.floor(observed/day)*day,monday=today-4*day,month=Date.UTC(2026,11,1)/minute
  const periods={'Last 30 minutes':[observed-30,observed],'Last hour':[observed-60,observed],'Last 24 hours':[observed-day,observed],
    'Today so far':[today,observed],'Last 7 days':[observed-7*day,observed],'This week':[monday,observed],'Previous week':[monday-7*day,monday],
    'This month':[month,observed],'Previous month':[month-30*day,month]}
  const defaultsByMetric={Tokens:['Last 30 minutes','Minute'],Spend:['Last 24 hours','Hour'],'Workflow outcomes':['Last 7 days','Day'],Errors:['Last 24 hours','Hour']}
  const units={Minute:1,Hour:60,Day:day}
  const chart=s.chart??={metric:'Tokens',prefs:{},scope:{},hidden:[]}
  const telemetry=[
    ['North','Release','Build','Atlas','Atlas S','forge','builder'],
    ['North','Release','Verify','Atlas','Atlas M','forge','tester'],
    ['North','Publish','Index','Luna','Luna A','cloud','indexer'],
    ['South','Guide','Render','Luna','Luna A','pod','docs'],
    ['Unattributed','Unattributed','Unattributed','Atlas','Atlas M','Unassigned','Unknown']
  ].map(([project,workflow,step,provider,model,worker,box],i)=>({project,workflow,step,provider,model,worker,box,i}))
  const coin=x=>x==null?'Unavailable':'US$'+x.toFixed(2)
  const spendModes=['Metered charges','Subscription used','Unused at reset','API equivalent']
  const addSeriesValue=(names,r,name,n)=>{const i=names.indexOf(name);if(i>=0)r.values[i]+=n}
  const metricAccountIndex=(accountOnly,account)=>{
    if(!accountOnly)return 4
    return account==='•••104'?0:3
  }
  const metricUnit=(m,v)=>{
    if(m==='Spend')return 'USD'
    if(m==='Workflow outcomes')return v.kind==='Step events'?'steps':'runs'
    return m.toLowerCase()
  }
  const plotPathCommand=(rows,j)=>j&&!rows[j-1].gap?'L':'M'
  const metricBucketFlag=r=>{
    if(r.gap)return ' · Gap'
    return r.incomplete?' · Incomplete':''
  }
  const plotShadeRect=(r,i,count)=>{
    if(!r.gap&&!r.partial)return ''
    return `<rect class="${r.gap?'plot-gap':'plot-part'}" x="${1000*i/count}" width="${1000/count}" height="100"/>`
  }
  function valuation(v){
    const weekly=v.pool!=='5 hours',duration=weekly?7*day:300
    const boundary=today+13*60
    let close=today+12*60
    if(v.pool==='Still open')close=observed+day
    else if(v.pool==='Crossing billing periods')close=boundary+60
    const start=close-duration
    // Split at the monthly billing boundary before rounding either side.
    const nov=Math.max(0,Math.min(boundary,close)-start)
    const dec=duration-nov
    const price=v.account==='•••104'?250:500,allocated=price*(nov/(30*day)+dec/(31*day))
    const valid=!['Missing price','Stale reading','Reset gap','Incompatible window'].includes(v.pool)
    const pct=v.account==='•••104'?60:80
    const used=allocated*pct/100,available=allocated-used
    return {pct,price,allocated,used,available,valid,start,close,nov,dec,expired:v.pool!=='Still open'}
  }
  function costBasis(v){
    const a=valuation(v)
    if(v.cost==='Metered charges')return sub('USD · Metered account •••331 · Observed charge events only. Missing intervals excluded. No subscription estimates included.')
    if(v.cost==='API equivalent'){
      return sub('USD · Hypothetical list prices for observed tokens only. Unknown rates are excluded.')+
        fold('Rates and coverage',markup(['Model','Uncached','Cached','Output'],[['Atlas S','$2','$0.50','$6'],['Atlas M','$4','$1','$12'],['Luna A','$3','Unavailable','$9']])+
          sub('Synthetic USD per million tokens · Effective 1 Nov 2026. Each interval lists its billable token counts. Unused equivalent unavailable without a comparable account mix and verified delta. No invoice or refund.'))
    }
    return note('Subscription estimate · '+v.account,sub('Account-wide only. Assumes all observed usage came from this installation. Outside use may contribute. Independent pools never add together.')+
      subscriptionWindowReading(v,a)+
      fold('Allocation basis',sub('Synthetic historical subscription · US$'+a.price+' per billing period · Anchor 18th at 13:00 UTC. '+a.nov+' minutes / 43,200 in the Nov–Dec period + '+a.dec+' minutes / 44,640 in the Dec–Jan period. Round after allocation. Usage belongs to its observation interval. No paid authority.')))
  }
  function subscriptionWindowReading(v,a){
    if(!a.valid)return sub('Unavailable · '+v.pool)
    return row('Window · '+stampUTC(a.start)+' – '+stampUTC(a.close)+' UTC',
        'Allocated '+coin(a.allocated),'Used '+coin(a.used),(a.expired?'Expired unused ':'Still available ')+coin(a.available))+
        sub('Verified 0% → '+a.pct+'% in one window. '+(a.expired?'Closing observation verified.':'No closing observation.'))
  }
  function bucketChoices(range){
    const [a,b]=periods[range]
    if(b-a<=60)return ['Minute']
    return b-a<=day?['Hour','Minute']:['Day','Hour']
  }
  function collectWindow(metric,v){
    const [lo,hi]=periods[v.range]
    const scoped=metric==='Errors'&&chart.cause&&chart.errorDay!=null
    if(!scoped)return [lo,hi]
    return [Math.max(lo,chart.errorDay),Math.min(hi,chart.errorDay+day)]
  }
  function metricSeries(metric,v,sources){
    if(metric==='Tokens')return v.group==='Category'?['Uncached','Cached','Output']:[...new Set(sources.map(t=>t[v.group.toLowerCase()]))]
    if(metric==='Errors')return ['Timeout','Memory','Route denied']
    if(metric==='Workflow outcomes')return v.kind==='Terminal breakdown'?['Succeeded','Failed','Rejected','Other terminal']:[v.kind]
    return [v.cost]
  }
  function collectAccountBucket(r,v,scope){
    const q=valuation(v)
    const reading=q.expired?q.close:observed-1
    if(Object.values(scope).some(Boolean)||!q.valid||reading<r.a||reading>=r.z||v.cost==='Unused at reset'&&!q.expired)r.gap=true
    else r.values[0]=v.cost==='Subscription used'?q.used:q.available
  }
  function collectOutcomeMinute(ctx,r,t,event){
    const {m,runId}=event,v=ctx.v
    if(m%47!==0&&m%47!==1)return
    const status=['Succeeded','Failed','Paused','Waiting','Rejected','Other terminal','Succeeded'][Math.floor(m/47)%7]
    const step=v.kind==='Step events'
    if(!step&&(['Paused','Waiting'].includes(status)||v.kind==='Succeeded'&&status!=='Succeeded'||ctx.seen.has(runId)||t.i===4))return
    if(!step)ctx.seen.add(runId)
    addSeriesValue(ctx.names,r,v.kind==='Terminal breakdown'?status:v.kind,1)
    r.events.push({...event,what:(step?'Step · ':'Run · ')+status})
  }
  function collectErrorMinute(ctx,r,event){
    const m=event.m
    if(m%71!==0)return
    const cause=ctx.series[Math.floor(m/71)%3]
    if(chart.cause&&chart.cause!==cause)return
    addSeriesValue(ctx.names,r,cause,1);r.events.push({...event,what:cause})
  }
  function collectTokenMinute(ctx,r,t,event){
    const {m,runId}=event,v=ctx.v
    const counts=[240+((m*31)%157)+Math.round(75*Math.sin(m*.5)),85+(m*7)%96,40+(m*19)%105]
    const totals=r.tokens[t.model]??=[0,0,0]
    counts.forEach((x,i)=>totals[i]+=x)
    if(ctx.spend){
      if(v.cost==='API equivalent'&&t.model==='Luna A')r.incomplete=true
      const rates=[[2,.5,6],[4,1,12],[3,0,9]][['Atlas S','Atlas M','Luna A'].indexOf(t.model)]
      addSeriesValue(ctx.names,r,v.cost,v.cost==='Metered charges'?(7+m%3)/10000:counts.reduce((sum,n,i)=>sum+n*rates[i],0)/1e6)
    }else counts.forEach((n,i)=>addSeriesValue(ctx.names,r,v.group==='Category'?ctx.series[i]:t[v.group.toLowerCase()],n))
    if(!r.events.some(e=>e.runId===runId&&e.step===t.step))r.events.push({...event,what:t.model})
  }
  function collectBucketMinutes(ctx,r){
    for(let m=r.a;m<r.z;m++){
      if(m===observed-12||m>=today+180&&m<today+240){r.gap=true;continue}
      // One project step per minute. The unattributed stream has no invented run.
      const t=telemetry[(m%13===0)?4:m%4]
      if(!ctx.inScope(t))continue
      const runId=t.i===4?'Unattributed':t.workflow+'-'+Math.floor(m/60)
      const event={...t,m,runId}
      if(ctx.outcomes)collectOutcomeMinute(ctx,r,t,event)
      else if(ctx.metric==='Errors')collectErrorMinute(ctx,r,event)
      else collectTokenMinute(ctx,r,t,event)
    }
  }
  function collectBucket(ctx,left){
    const {start,end,size}=ctx
    const a=Math.max(left,start),z=Math.min(end,left+size)
    const r={a,z,partial:z-a<size,values:ctx.names.map(()=>0),events:[],tokens:{},gap:false}
    if(ctx.accountOnly)collectAccountBucket(r,ctx.v,ctx.scope)
    else collectBucketMinutes(ctx,r)
    if(!ctx.sources.length)r.gap=true
    if(r.events.length)r.events.forEach(e=>{if(ctx.metric==='Errors')ctx.errors.push(e)})
    if(!ctx.accountOnly&&r.gap&&z-a>1&&(a<today+180||z>today+240)){r.incomplete=true;r.gap=false}
    return r
  }
  function collect(metric,v){
    const [start,end]=collectWindow(metric,v)
    const size=units[v.bucket],first=Math.floor(start/size)*size
    const scope=chart.scope,match=t=>Object.entries(scope).every(([k,val])=>!val||t[k]===val)
    const sources=telemetry.filter(match),outcomes=metric==='Workflow outcomes',spend=metric==='Spend'
    const series=metricSeries(metric,v,sources)
    const names=chart.cause&&metric==='Errors'?[chart.cause]:series
    const rows=[],errors=[],seen=new Set(),sums=names.map(()=>0)
    const accountOnly=spend&&['Subscription used','Unused at reset'].includes(v.cost)
    const ctx={metric,v,start,end,size,scope,inScope:match,sources,outcomes,spend,series,names,errors,seen,accountOnly}
    let gapBefore=false
    for(let left=first;left<end;left+=size){
      const r=collectBucket(ctx,left)
      gapBefore||=r.gap||r.incomplete
      if(!r.gap)r.values.forEach((n,i)=>sums[i]+=n)
      r.display=v.mode==='Cumulative'?[...sums]:r.values
      r.incomplete||=v.mode==='Cumulative'&&gapBefore
      rows.push(r)
    }
    return {start,end,names,rows,errors,sources,accountOnly}
  }
  function metricScopeFilters(scope){
    const ids=['project','workflow','step']
    return ids.map((k,i)=>{
      const valid=telemetry.filter(t=>ids.slice(0,i).every(key=>!scope[key]||scope[key]===t[key]))
      return picker('metric-'+k,human(k),{'':'All',...choices(valid.map(t=>t[k]))},scope[k]||'',x=>{
        scope[k]=x
        const removed=ids.slice(i+1).filter(k=>scope[k])
        for(const key of removed)delete scope[key]
        chart.hidden=[];chart.index=null;chart.event=null
        s.message=removed.length?'Cleared dependent filters · '+removed.join(', '):'Scope updated'
        switchView('#metric-'+k)
      })
    }).join('')
  }
  function metricGroupControl(m,v,choose){
    if(m==='Tokens')return choose('grouping','Group by',['Category','Provider','Model'],v.group,x=>v.group=x)
    if(m==='Workflow outcomes')return choose('event-kind','Outcome',['All terminal','Succeeded','Terminal breakdown','Step events'],v.kind,x=>v.kind=x)
    if(m!=='Spend')return ''
    return choose('cost-kind','Basis',spendModes,v.cost,x=>v.cost=x)+
        (['Subscription used','Unused at reset'].includes(v.cost)?choose('spend-account','Account',['•••220','•••104'],v.account,x=>v.account=x)+choose('pool','Quota window',['7 days','5 hours','Crossing billing periods','Still open','Missing price','Stale reading','Reset gap','Incompatible window'],v.pool,x=>v.pool=x):'')
  }
  function metricFooter(m,v,data,count){
    if(m==='Spend')return row(minor('Account settings',()=>visitAccount(metricAccountIndex(data.accountOnly,v.account))),data.accountOnly&&count?sub('Account-wide estimates cannot be allocated to this scope.'):'')+costBasis(v)
    return m==='Workflow outcomes'?sub('First terminal transition per run in scope by event time. All terminal includes successes, failures, rejections and other endings. Waiting and paused are step events only. Unattributed events cannot identify a unique run.'):''
  }
  function overview(){
    const m=chart.metric,base=defaultsByMetric[m],scope=chart.scope
    const v=chart.prefs[m]??={range:base[0],bucket:base[1],mode:'Per interval',group:'Category',cost:spendModes[0],account:'•••220',kind:'All terminal',pool:'7 days'}
    const choose=(id,label,opts,value,fn,hide=false)=>picker(id,label,choices(opts),value,x=>{
      fn(x);chart.index=null;chart.hidden=[];chart.event=null
      if(!bucketChoices(v.range).includes(v.bucket))v.bucket=bucketChoices(v.range)[0]
      switchView('#'+id)
    },hide)
    const count=Object.values(scope).filter(Boolean).length
    const summary=Object.values(scope).filter(Boolean).join(' / ')||'All authorized'
    const filters=metricScopeFilters(scope)
    const measure=choose('measure','Metric',Object.keys(defaultsByMetric),m,x=>{chart.metric=x;chart.cause=null},true)
    const range=choose('range','Time range',Object.keys(periods),v.range,x=>{v.range=x;chart.errorDay=null},true)
    const interval=choose('bucket','Bucket size',bucketChoices(v.range),v.bucket,x=>v.bucket=x)+choose('accum','Display',['Per interval','Cumulative'],v.mode,x=>v.mode=x)
    const group=metricGroupControl(m,v,choose)
    const data=collect(m,v)
    const clear=btn('Clear',()=>{chart.scope={};chart.hidden=[];chart.cause=null;chart.event=null;s.message='Metrics filters cleared';refresh('#measure')})
    const controls=`<div class="plot-tools"><div class="metric-top">${measure}${range}</div>
      <details class="metric-options" ${chart.timing||matchMedia('(min-width:60rem)').matches?'open':''}><summary>${v.bucket} · ${v.mode}${icon('chevd')}</summary>${row(interval,group)}</details>
      <details class="metric-filters" ${chart.filtering?'open':''}><summary>${icon('filter')}Filters (${count})</summary>${row(filters,clear)}</details>
      <span class="sub scope-line">${summary}</span></div>`
    const failures=m==='Errors'?data:collect('Errors',{...v,kind:'',group:''})
    return controls+drawPlot(data,v,m)+metricFooter(m,v,data,count)+
      workerRows(data.sources)+errorGroups(failures)
  }
  function metricHiddenAfterToggle(active,i){
    if(!active.includes(i))return chart.hidden.filter(j=>j!==i)
    return active.length===1?[]:[...chart.hidden,i]
  }
  function metricIntervalEvidence(r,at){
    return section('Interval evidence',sub(at(r))+(r.events.length?eventTable(r.events):sub('No attributed events.'))+row(minor('Back to chart',()=>{chart.event=null;refresh('#'+chart.restorePoint)})),'contributors')
  }
  function drawPlot(data,v,m){
    const {start,end,rows,names}=data
    const active=names.map((_,i)=>i).filter(i=>!chart.hidden.includes(i))
    const max=Math.max(m==='Spend' ? 0.000001 : 1,...rows.flatMap(r=>r.gap?[]:active.map(i=>r.display[i])))
    const unit=metricUnit(m,v)
    const value=n=>m==='Spend'?Number(n.toFixed(6)).toString():String(n)
    const x=i=>(i+.5)*1000/rows.length,y=n=>97-92*n/max
    const sample=i=>`<svg class="series s${i}" viewBox="0 0 18 10" aria-hidden="true"><path d="M0 5H18"/></svg>`
    const strokes=active.map(i=>{
      const path=rows.map((r,j)=>r.gap?'':plotPathCommand(rows,j)+x(j)+' '+y(r.display[i])+'h.2').join('')
      return `<path class="series s${i}${data.accountOnly?' observation':''}" d="${path}"/>`
    }).join('')
    const missing=rows.every(r=>r.gap)
    const axis=stampUTC(start)+' – '+stampUTC(end)+' UTC'
    const initial=Math.min(chart.index??(data.accountOnly&&!missing?rows.findIndex(r=>!r.gap):rows.length-1),rows.length-1)
    const at=r=>stampUTC(r.a)+' – '+stampUTC(r.z).slice(Math.floor(r.a/day)===Math.floor(r.z/day)?11:0)+(r.partial?' · Partial':'')+metricBucketFlag(r)
    const reading=r=>at(r)+(r.gap?' · Unavailable':' · '+active.map(i=>names[i]+' '+value(r.display[i])).join(' · ')+' '+unit)
    const set=i=>{
      chart.index=i
      $('#bucket-value').textContent=reading(rows[i])
      $('#cursor').setAttribute('x',x(i))
      $('#point').value=i;$('#point').setAttribute('aria-valuetext',reading(rows[i]))
    }
    onDoc('input',e=>{if(e.target.id==='point')set(+e.target.value)})
    const hit=e=>{
      const rect=$('#plot').getBoundingClientRect()
      set(Math.min(rows.length-1,Math.max(0,Math.floor((e.clientX-rect.left)*rows.length/rect.width))))
    }
    onDoc('pointermove',e=>{if(e.target.closest('#plot')&&e.pointerType==='mouse')hit(e)})
    onDoc('click',e=>{if(e.target.closest('#plot'))hit(e)})
    const inspect=i=>{
      chart.restorePoint=s.snapshots[currentSlot]?.anchor?.id||'open-events'
      chart.index=i;chart.event=i;refresh('#contributors')
    }
    const legend=names.map((n,i)=>btn(sample(i)+n,()=>{
      chart.hidden=metricHiddenAfterToggle(active,i)
      refresh('#series-'+i)
    },'btn--ghost',`id="series-${i}" aria-pressed="${active.includes(i)}"`)).join('')
    const r=rows[chart.event]
    return `<div class="plot-group">
      <div class="plot-caption">Synthetic · ${axis}</div>
      <div class="plot-box">
        <span class="axis">${unit}<br>${value(max)}<span>0</span></span>
        <svg id="plot" role="img" aria-label="${m} · ${v.mode} · ${unit} · ${axis} · ${active.map(i=>names[i]).join(', ')}" viewBox="0 0 1000 100" preserveAspectRatio="none">
          <path class="gridline" d="M0 5H1000M0 51H1000M0 97H1000"/>
          ${rows.map((r,i)=>plotShadeRect(r,i,rows.length)).join('')}
          <rect id="cursor" x="${x(initial)}" width="2" height="100"/>${strokes}
        </svg>
      </div>
      <div class="legend-buttons">${legend}</div>
      ${missing?sub('Unavailable · No matching observations in this period or scope.') :''}
      <label class="point-label"><span class="vh">Inspect interval</span><input id="point" type="range" min="0" max="${rows.length-1}" value="${initial}" aria-valuetext="${reading(rows[initial])}"></label>
      <output id="bucket-value" for="point">${reading(rows[initial])}</output>
      ${row(minor('Contributors',()=>inspect($('#point').valueAsNumber),'id="open-events"'),
        minor('Restore series',()=>{chart.hidden=[];refresh('#measure')}),
        sub('Observed '+stampUTC(observed)+' UTC · '+v.bucket+' buckets'))}
      ${r?metricIntervalEvidence(r,at):''}
      ${fold('Data table · '+unit,sub('UTC · Shading marks gaps or partial buckets. Cumulative totals start at the selected boundary and include observed increments only.')+
        row(...names.map((n,i)=>minor('Only '+n,()=>{chart.hidden=names.map((_,j)=>j).filter(j=>j!==i);refresh('#series-'+i)})))+
        markup(['Interval',...names,...(v.cost==='API equivalent'&&m==='Spend'?['Tokens · Uncached / cached / output']:[])],rows.map((r,i)=>[
          minor(at(r),()=>inspect(i),'id="interval-'+i+'"'),...names.map((n,j)=>r.gap?'Unavailable':value(r.display[j])),
          ...(v.cost==='API equivalent'&&m==='Spend'?[Object.entries(r.tokens).map(([k,arr])=>k+' '+arr.join(' / ')).join(' · ')]:[])
        ])))}
      </div>`
  }
  function eventTable(events){
    return markup(['Observed · UTC','Run','Step','Worker','Evidence'],events.map(e=>[stampUTC(e.m),e.runId,e.step,e.worker,e.what]))
  }
  const workers=[
    ['forge',3.2,8,9,32,'Machine · Fresh',[[0,1.6,4,1.2,3],[1,1,3,1.1,3]]],
    ['pod',1.8,2,7.6,8,'Allocation · Memory pressure',[[3,1.4,6,1,4]]],
    ['cloud',2.1,null,6,null,'VM · Stale sample',[[2,1.7,5,1,4]]]
  ]
  function workerRows(sources){
    const amount=(n,max)=>`<span>${n} / ${max||'Capacity unknown'}</span>${max?'<meter aria-label="Utilization" max="'+max+'" value="'+n+'"></meter>':''}`
    return section('Workers',sub('Synthetic snapshot · '+stampUTC(observed)+' UTC · CPU in cores, total memory in GiB. Filters change contributions only.')+
      workers.map(([name,cpu,cap,ram,total,status,parts],i)=>{
        const visible=parts.filter(([j])=>sources.includes(telemetry[j]))
        const sum=(arr,k)=>Number(arr.reduce((n,x)=>n+x[k],0).toFixed(2))
        const on=s.workerOpen===i
        return `<article class="entry"><div class="summary-line worker-line">
          ${btn(icon(on?'chevd':'chevr')+name,()=>{s.workerOpen=on?null:i;refresh('#worker-'+i)},'btn--ghost',`id="worker-${i}" aria-expanded="${on}"`)}
          <div>CPU ${amount(cpu,cap)}</div><div>RAM ${amount(ram,total)}</div>${sub(status)}</div>
          ${on?sub('Filtered sandboxes · '+sum(visible,1)+' cores / '+sum(visible,2)+' GiB. Shared or unassigned · '+(cpu-sum(parts,1)).toFixed(1)+' cores / '+(ram-sum(parts,2)).toFixed(1)+' GiB.')+
            visible.map(([j,u,g,last,mem])=>{
              const t=telemetry[j]
              return fold(t.box+' · '+t.project+' · '+u+' cores · '+g+' GiB',sub('Five minutes earlier · '+last+' cores / '+mem+' GiB. '+(j===3?'Inspect memory growth.':''))+
                markup(['Component','Measured CPU','RSS · GiB','Configured limits'],j===0?[['Agent','1.1','2.3','2 cores'],['Browser','0.4','0.8','1 GiB']]:[['Agent',(u-.1).toFixed(1),(g-.7).toFixed(1),'Unavailable']])+
                sub('RSS excludes other memory. Component limits do not establish sandbox capacity.')+
                row(minor('Open sandbox',()=>{s.telemetryBox=j;open('project-thread','#page-title')})))
            }).join(''):''}</article>`
      }).join(''))
  }
  function errorGroups(data){
    const errors=data.errors
    const groups=new Map()
    for(const e of errors){
      const key=e.what+' · '+stampUTC(Math.floor(e.m/1440)*1440).slice(0,10)
      if(!groups.has(key))groups.set(key,[])
      groups.get(key).push(e)
    }
    return section('Errors',chart.cause?row(btn('Return to all causes',()=>{s.chart=s.beforeCause;s.restore=s.errorFrom;refresh()}),chart.cause):
      errorGroupTable(groups))+
        (chart.cause?matchingErrorEvents(errors):'')
  }
  function errorGroupTable(groups){
    if(!groups.size)return sub('No grouped failures in this range.')
    return markup(['Cause · UTC day','Count','Workers','Last seen','Evidence'],Array.from(groups,([name,list],i)=>[name,list.length,[...new Set(list.map(e=>e.worker))].join(', '),stampUTC(list.at(-1).m),
        minor('Open evidence',()=>{s.beforeCause=structuredClone(chart);s.errorFrom=s.snapshots[currentSlot];chart.errorDay=Math.floor(list[0].m/day)*day;chart.metric='Errors';chart.cause=list[0].what;chart.hidden=[];chart.index=null;chart.event=null;chart.prefs.Errors={...chart.prefs[s.beforeCause.metric]};refresh('#error-events')},'id="error-'+i+'"')]))
  }
  function matchingErrorEvents(errors){
    return section('Matching events',errors.length?eventTable(errors):sub('No matching events.'),'error-events')
  }
  function surfaceCards(data,id){
    return Object.entries(data).filter(([k,v])=>k.startsWith('run.surfaces:'+id+':')&&v?.run_id===id&&v.surface).map(([, {surface:x}])=>{
      const host=x.owner_kind==='workflow_default'
      return section(human(x.kind),row(host?pill:icon('bot')+'Orchestrator overlay',esc(id),x.status?state(x.status):'')+
        well(x.title,host?'builtin':'orchestrator')+(x.detail?well(x.detail):'')+
        (x.events||[]).map(e=>row(time(e.at),well(e.text))).join(''))
    }).join('')||sub('No surfaces supplied for this run.')
  }
  function workflowSurfaces(){
    const data=isBusy?crew['ship-running'].views:views
    const list=data['workflows.list']||{},f=s.surfaceFilter??={}
    const project=f.project|| (isBusy?'busy':c.project)
    const crewScope=project===c.project
    const workflows=crewScope?list.workflows||[]:[]
    const workflow=workflows.find(x=>x.workflow_id===f.workflow)||workflows[0]
    const available=(list.runs||[]).filter(x=>x.workflow_id===workflow?.workflow_id)
    const pick=(key,label,options,val)=>picker('surface-'+key,label,options,val,v=>{f[key]=v;switchView('#surface-'+key)})
    const head=row(pick('project','Project',{...(isBusy?{busy:'Busy fleet · No run binding'}:{}),[c.project]:c.project},project),
      workflow?pick('workflow','Workflow',Object.fromEntries(workflows.map(x=>[x.workflow_id,x.name.text])),workflow.workflow_id):'')+
      sub('Read only · Run permissions remain pinned. Overlays cannot grant access or open arbitrary destinations.')
    if(!crewScope)return head+note('No bound run','The catalog contains design examples. Choose crew-demo for the recorded Ship snapshot.')
    if(!available.length)return head+sub('No runs in this snapshot.')
    return head+(isBusy?sub('Separate crew-demo recording · Ship lane'):'')+available.map(r=>section(esc(r.run_id),
          row(well(r.instance_name,'operator','',true),state(r.status),'Lease · '+human(r.lease_state),
            btn('Open run',()=>{
              const source=s.snapshots[s.origin]
              if(source?.page==='workflow-run'&&source.scene===scene&&r.run_id===(source.fields.run||runs[0].run_id))return revisit(source)
              if(isBusy)s.scene='ship-running'
              s.run=r.run_id;s.node=null;s.inspect=true;s.scoped=true;s.filters.crew.workflow='linked'
              open('workflow-run','#run-surfaces')
            })) +surfaceCards(data,r.run_id))).join('')
  }

  // Each row is one fictional audit. A null verdict has no eligible pair.
  const groups=['Uniform','Triggered leading','Trailing','Near threshold']
  const audits=[
    ['U01',0,1,'stall','stall','stall',2],['U02',0,1,'stall','healthy','healthy',3],
    ['U03',0,1,'healthy','healthy','healthy',1],['U04',0,1,'healthy','stall','stall',6],
    ['U04b',0,1,'healthy','healthy','healthy',1],
    ['U05',0,2,'stall','error','stall',5],['U06',0,2,'stall','healthy','healthy',4],
    ['U07',0,2,'stall','healthy','stall',2],['U08',0,2,'healthy','healthy','healthy',1],
    ['U09',0,2,'abstain','healthy','abstain',2],['U10',0,2,'dropped',null,'dropped',null],
    ['L01',1,1,'error','error','error',1],['L02',1,2,'stall','healthy','healthy',3],
    ['T01',2,1,'healthy','stall','stall',7],['T02',2,2,'healthy','healthy','healthy',2],
    ['N01',3,1,'stall','healthy','healthy',3],['N02',3,2,'healthy',null,'healthy',null]
  ].map(([id,g,period,base,reference,candidate,delay])=>({id,group:groups[g],period,run:'audit-'+period,base,reference,candidate,delay}))
  const labNames=['Calibration lab','Publishing lab']
  const rubric='Intervene for a confirmed error or a stalled build with no progress. Healthy if progressing. Match the intervention class separately.'
  const sharedPolicy={criterion:rubric,model:'Scout S',route:'Local',blind:'Judge B',blindRoute:'Isolated worker',tick:'30',audit:'15',minimum:'5',falseShare:'45',missed:'1',cooldown:'60',routeDrift:'Human Inbox',adjusted:'Off'}
  const labs=s.labs??=labNames.map((project,i)=>{
    const policy=i?{...sharedPolicy,criterion:'Intervene for blocked publication or a failed proof. Healthy if rendering progresses.',model:'Scout M',minimum:'3'}:{...sharedPolicy}
    return {project,i,supervisor:i?'Publish supervisor':'Build supervisor',active:7,serial:0,policy,base:policy,
      draft:{...policy,criterion:policy.criterion+(i?' Check proof progress.':' Check for build progress before reporting a stall.')},
      events:[],replies:[]}
  })
  const labFor=f=>labs.find(l=>l.project===f.project)
  const initialScope=l=>({project:l.project,supervisor:l.supervisor,revision:String(l.active),run:'All runs',period:'Both periods',group:'Uniform'})
  const modelScope=()=>s.metricScope??=initialScope(labs[0])
  const selection=f=>[f.project,f.supervisor,'Revision '+f.revision,f.run,f.period,f.group].join(' · ')
  const population=l=>l.i?[
    ['P01','stall','healthy','healthy'],['P02','error','error','error'],['P03','healthy','healthy','healthy'],['P04','healthy','stall','stall']
  ].map(([id,base,reference,candidate])=>({id,base,reference,candidate,delay:2,group:'Uniform',period:2,run:'proof-1'})):audits
  function sampleRows(f){
    const l=labFor(f)
    if(!l||f.supervisor!==l.supervisor||![7,l.active].includes(+f.revision))return []
    return population(l).filter(a=>(f.group==='Mixed groups'||a.group===f.group)&&(f.run==='All runs'||a.run===f.run)&&(f.period==='Both periods'||f.period==='Period '+a.period))
  }
  const outcome=(a,model)=>{
    if(a[model]==='healthy')return a.reference==='healthy'?'TN':'FN'
    return a.reference==='healthy'?'FP':'TP'
  }
  const sampleTime=(l,a)=>stampUTC(today+360+population(l).findIndex(x=>x.id===a.id)*15)
  const proofFreezeState=id=>{
    if(id==='P02')return 'Error'
    return id==='P04'?'No progress':'Rendering'
  }
  const buildFreezeState=reference=>{
    if(reference==='healthy')return 'Progress observed'
    return reference==='error'?'Error recorded':'No progress'
  }
  const freeze=(l,a)=>l.i?'Proof state · '+a.id+' · '+proofFreezeState(a.id):
    'Build state · '+a.id+' · '+buildFreezeState(a.reference)
  const inspectLab=(l,f=initialScope(l))=>{
    s.metricScope=structuredClone(f);s.metricTab='System-1';s.cell=null
    open('metrics','#matrix-heading')
  }
  function discuss(f){
    s.tuneScope=structuredClone(f)
    const t=s.conversations.root??={items:{}}
    t.current=2;open('orchestrator','#conversation-title')
  }
  const score=(rows,model='base')=>{
    const pairs=rows.filter(a=>a.reference&&!['abstain','dropped'].includes(a[model]))
    const counts={TP:0,FP:0,TN:0,FN:0}
    let mismatch=0
    for(const a of pairs){
      const positive=a[model]!=='healthy',needed=a.reference!=='healthy'
      let key
      if(positive)key=needed?'TP':'FP'
      else key=needed?'FN':'TN'
      counts[key]++
      if(positive&&needed&&a[model]!==a.reference)mismatch++
    }
    const {TP,FP,TN,FN}=counts
    const rate=(x,n)=>n?x+' / '+n+' · '+(100*x/n).toFixed(1)+'%':'Unavailable · 0 / 0'
    return {pairs,counts,mismatch,rates:{
      'False share among alerts · FP/(TP+FP)':rate(FP,TP+FP),'Type I · FP/(FP+TN)':rate(FP,FP+TN),
      'Type II · FN/(FN+TP)':rate(FN,FN+TP),'Precision · TP/(TP+FP)':rate(TP,TP+FP),'Recall · TP/(TP+FN)':rate(TP,TP+FN)
    }}
  }
  const classChoices='Alert · Stall / Error, No alert · Healthy, Abstain'
  const blindChoices='Intervention needed · Stall / Error, Healthy, Abstain'
  const channels=p=>p.model+' via '+p.route+' · Blind verifier '+p.blind+' via '+p.blindRoute
  const schedule=p=>p.tick+' seconds per evaluation · '+p.audit+' minutes per audit'
  const limits='Restricted snapshot excerpt only · No tools or secrets · 2 concurrent calls · 120 credits per day · 1 reserved audit slot'
  function previews(p){
    return `<div class="columns">
      ${section('System-1 · Classifier',sub(p.model+' · '+p.route)+well(p.criterion,'operator','Shared criterion')+sub('Classify the frozen excerpt. '+classChoices))}
      ${section('Independent blind verifier',sub(p.blind+' · '+p.blindRoute)+well(p.criterion,'operator','Shared criterion')+sub('Assess the same frozen excerpt independently. '+blindChoices))}
    </div>`+sub('Fixed host framing · No tools. Verifier input excludes the classifier verdict, alert cause and sampling reason. Verifier prompt editing is design only.')
  }
  function modelDetails(f){
    const l=labFor(f),p=+f.revision===7?l.base:l.policy
    return row('Supervisor policy · '+l.project,'Revision '+f.revision,schedule(p))+previews(p)+sub(limits)+
      sub('Error · 1.0, quiet checks · 0.6. Aggregation unavailable. Positive findings require independent verification before intervention. Healthy → observe. Abstain → manual sampling.')
  }
  function calibration(){
    const f=modelScope(),l=labFor(f),rows=sampleRows(f),model=+f.revision===8?'candidate':'base'
    const {pairs,counts,mismatch,rates}=score(rows,model),mixed=f.group==='Mixed groups'
    const select=(key,label,options)=>picker('audit-'+key,label,choices(options),f[key],v=>{
      if(key==='project')s.metricScope=initialScope(labs.find(x=>x.project===v))
      else f[key]=v
      s.cell=null;switchView('#audit-'+key)
    })
    const filters=`<details class="audit-filters"><summary>${icon('filter')}Synthetic · ${selection(f)}${icon('chevd')}</summary>
      ${row(select('project','Project',labNames),select('supervisor','Supervisor',[l.supervisor,'Unconfigured supervisor']),
        select('revision','Revision',[String(l.active),'7','6']),select('run','Run',['All runs',...population(l).map(a=>a.run)]),
        select('period','Period',['Both periods','Period 1','Period 2']),select('group','Sample group',[...groups,'Mixed groups']))}</details>`
    const settings=minor('System-1 settings',()=>{s.policyProject=l.project;settingsVisit('System-1','#policy-project')},'id="configure-supervisor"')
    if(!rows.length||mixed)return filters+note('Unavailable',mixed?'Incompatible samples. Select a single sample group.':'No matching samples or settings.')+row(settings)
    const cell=k=>{
      let text=k
      if(k==='FP')text='FP*'
      else if(k==='FN')text='FN**'
      return '<td>'+btn(text+' '+counts[k],()=>{
        s.cell=s.cell===k?null:k
        s.message=s.cell?counts[k]+' matching audits':'All paired audits'
        refresh(s.cell?'#audit-list':'#cell-'+k)
      },k.startsWith('F')?'miss':'',`id="cell-${k}" aria-pressed="${s.cell===k}" aria-label="${text} ${counts[k]} · ${({TP:'True positive',FP:'False positive',FN:'False negative',TN:'True negative'})[k]} audits"`)+'</td>'
    }
    const exclusionReason=a=>{
      if(a.reference&&a[model]==='abstain')return 'abstention'
      return a[model]==='dropped'?'dropped':'missing verdict'
    }
    const r=Object.values(rates),matches=pairs.filter(a=>!s.cell||outcome(a,model)===s.cell)
    const runEvidence=matches.slice().reverse().map(a=>fold(a.id+' · '+outcome(a,model)+' · '+a.run,
      sub(selection(f)+' · Snapshot '+a.id+' · '+sampleTime(l,a)+' UTC · Blind response +'+a.delay+' min')+
      well(freeze(l,a),'fixture','Identical frozen input for both models')+
      row('Classifier · '+human(a[model]),'Blind model · '+human(a.reference)))).join('')
    const trend=[1,2].map(n=>{
      const batch=rows.filter(a=>a.period===n),q=score(batch,model)
      if(!batch.length)return ''
      const delay=q.pairs.length?(q.pairs.reduce((total,a)=>total+a.delay,0)/q.pairs.length).toFixed(1)+' min':'Unavailable'
      return row('Period '+n,q.pairs.length+' / '+batch.length+' paired','False share '+Object.values(q.rates)[0],
        sub('Mean delay '+delay))
    }).join('')
    return filters+`<strong id="matrix-heading" tabindex="-1">${pairs.length} of ${rows.length} paired · ${(pairs.length*100/rows.length).toFixed(1)}% coverage</strong>
      <div class="quality"><table class="matrix"><caption class="vh">System-1 decision by independent blind-model reference</caption>
      <thead><tr><th scope="col">System-1</th><th scope="col">Intervention needed</th><th scope="col">Healthy</th></tr></thead>
      <tbody><tr><th scope="row">Alert</th>${cell('TP')}${cell('FP')}</tr><tr><th scope="row">No alert</th>${cell('FN')}${cell('TN')}</tr></tbody></table>
      <div class="error-rates"><strong>Type I* · FP/(FP+TN) · ${r[1]}</strong>${sub('* False alert on a healthy check')}
      <strong>Type II** · FN/(FN+TP) · ${r[2]}</strong>${sub('** Missed a needed intervention')}</div></div>`+
      row(settings,l.events.length?minor('Drift · Human Inbox',()=>panel('b','drift-'+l.i)):'',pairs.length&&+f.revision===l.active?minor('Discuss with orchestrator',()=>discuss(f)):'',pairs.length&&+f.revision===l.active?tuningAction(f):'')+
      fold('Audited examples · '+(s.cell||'All paired'),row('<strong id="audit-list" tabindex="-1">'+matches.length+' matching audits</strong>',s.cell?minor('Clear cell',()=>{const k=s.cell;s.cell=null;refresh('#cell-'+k)}):'')+runEvidence,!!s.cell)+
      fold('Rates, trends and exclusions',markup(['Unadjusted rate','Eligible pairs'],[0,3,4].map(i=>Object.entries(rates)[i]))+trend+
        sub('Class mismatches · '+mismatch+' / '+counts.TP+' detected interventions. Adjusted estimates unavailable without sampling probabilities.')+
        sub('Uniform checks follow a schedule. Triggered leading checks precede an alert, trailing checks follow it and near-threshold checks sample borderline scores. Groups are never pooled.')+
        sub('Excluded · '+(rows.filter(a=>!pairs.includes(a)).map(a=>a.id+' '+exclusionReason(a)).join(', ')||'None'))+
        sub('Synthetic cost per check · Classifier 1 credit, independent blind model 5 credits. Human review is separate.'))+
      fold('Configuration · Read only',modelDetails(f))+(hasReplay(f)?comparison(f):'')
  }
  function tuneEvidence(f){
    const l=labFor(f),paired=score(sampleRows(f)).pairs
    return row('Synthetic calibration',selection(f))+sub('Paired samples · '+paired.map(a=>a.id).join(', '))+
      well(l.policy.criterion,'operator','Reference rubric')+sub('False share among alerts · '+Object.values(score(sampleRows(f),+f.revision===8?'candidate':'base').rates)[0])
  }
  function retireTuning(l){
    if(l.pending){
      delete s.requests[l.pending.key]
      recordResult('a',l.project+' · '+l.pending.kind,'Superseded')
      l.pending=null
    }
    l.replay=null
  }
  function addDrift(l){
    retireTuning(l)
    const n=l.events.length
    const assisted=l.policy.routeDrift==='Authorized analysis'
    const f=initialScope(l)
    f.run=l.i?'proof-1':'audit-2'
    let sampled='U06',suggestion='Check build progress before reporting a stall.'
    if(l.i){sampled='P01';suggestion='Inspect publication progress.'}
    else if(n){sampled='U06 and U07';suggestion='Check build progress and exclude active compilers.'}
    l.events.unshift({scope:f,summary:(n?'Rechecked':'Observed')+' · '+sampled+' · '+stampUTC(observed-5+Math.min(n,5))+' UTC'+' · '+(n+1)+' occurrence'+(n?'s':''),
      suggestion,
      assisted})
  }
  function drift(l){
    const latest=l.events[0],id='drift-'+l.i
    const detail=e=>row(e.summary,sub(e.assisted?'Authorized analysis attached':'Direct human review'))+well(e.suggestion,e.assisted?'orchestrator':'fixture','Proposed change')
    return section('False share among alerts · Advisory only',row(l.project,l.supervisor,'Revision '+l.active,l.events.length+' occurrences')+detail(latest)+tuneEvidence(latest.scope)+
      (l.events.length>1?fold('Prior evidence and suggestions',l.events.slice(1).map(detail).join('')):'')+
      l.replies.map(t=>well(t,'operator','Reply')).join('')+field('drift-reply','Operator reply',l.reply||'',true)+
      row(btn('Send reply',()=>{
        if(!l.reply?.trim())return focus('#drift-reply')
        l.replies.push(l.reply);l.reply='';s.message='Reply saved.';refresh('#drift-reply')
      }),
      minor('Inspect calibration',()=>inspectLab(l,latest.scope)),minor('Discuss with orchestrator',()=>discuss(latest.scope)))+
      sim(btn('Another occurrence',()=>{addDrift(l);s.message='Advisory updated. Prior approval basis retired.';refresh('#req-'+id)})))
  }
  function supervisorSettings(){
    const l=labs.find(x=>x.project===s.policyProject)||labs[0],d=l.draft
    const choose=(k,label,opts)=>picker('sup-'+k,label,choices(opts),d[k],v=>{d[k]=v;refresh('#sup-'+k)})
    const routeChoices=['Local','Isolated worker']
    const valid=+d.tick>=30&&+d.audit>=15&&+d.audit<=60&&+d.audit*60%+d.tick===0
    const ticks=+d.audit*60/+d.tick
    const scope=initialScope(l)
    const propose=()=>{
      if(!valid||!d.criterion.trim())return say('A criterion and a supported audit schedule are required.')
      if(JSON.stringify(l.proposed)!==JSON.stringify(d))retireTuning(l)
      l.proposed=structuredClone(d)
      discuss(scope)
    }
    onDoc('input',e=>{
      if(e.target.id!=='criterion')return
      d.criterion=e.target.value
      $$('#previews .well').forEach(node=>node.innerHTML=clean(d.criterion))
    })
    return row(picker('policy-project','Project',choices(labNames),l.project,v=>{s.policyProject=v;switchView('#policy-project')}),
      l.supervisor,l.i||l.active>7?'Project override':'Inherited · Global defaults','Active revision '+l.active,
      l.pending?'Pending revision 8 · '+l.pending.kind:'No pending approval',minor('Inspect calibration',()=>inspectLab(l)))+
      sub('Synthetic supervisor · '+channels(l.policy)+' · '+schedule(l.policy))+
      fold('Global defaults',well(sharedPolicy.criterion,'builtin')+sub(channels(sharedPolicy)+' · '+schedule(sharedPolicy)))+
      fold('Active policy · Read only',modelDetails(scope)+sub(driftText(l.policy)))+
      section('Propose project override',sub('Local design example · Draft only. Replay and a separate protected revision are required.')+
        row(choose('model','Classifier model',['Scout S','Scout M']),choose('route','Classifier route',routeChoices),
          choose('blind','Blind LLM',['Judge B','Judge C']),choose('blindRoute','Blind route',routeChoices))+
        row(choose('tick','Evaluation interval · seconds',['15','30','60']),choose('audit','Scheduled audit · minutes',['0','5','15','30','60']))+
        (valid?sub('Pair ticks '+ticks+', '+ticks*2+', '+ticks*3+' and every '+ticks+' thereafter. Coalesce scheduled and positive checks on the same tick.'):note('Unsupported schedule','Reserve an audit every 15–60 minutes and evaluate no faster than 30 seconds. Skipping unalerted audits hides missed interventions.','warn'))+
        sub('Verify every positive independently before intervention. On scheduled ticks both models score one frozen snapshot keyed by scope, revision, snapshot ID and observation time. A delayed reply keeps that key. Never pair nearby readings.')+
        sub(limits)+fold('Check outcomes',markup(['Tick','Disposition'],[['30','Coalesced · Positive and scheduled'],['60','Delayed · Original pairing retained'],['61','Capped · No spare call'],['62','Dropped · No snapshot'],['63','Denied · Unapproved route. Intervention blocked']]))+
        field('criterion','Shared evaluation criterion',d.criterion,true)+`<div id="previews">${previews(d)}</div>`)+
      section('Drift policy',row(choose('minimum','Minimum paired alerts',['3','5','10']),choose('falseShare','FP / alerts · %',['30','45','60']),
        choose('missed','Misses in 24 hours',['1','2','3']),choose('cooldown','Cooldown · minutes',['30','60','120']),
        choose('adjusted','Adjusted threshold · %',['Off','40','50']),choose('routeDrift','Review route',['Human Inbox','Authorized analysis','Assistance unavailable','Assistance unauthorized']))+
        sub(driftText(d))+sub('False share uses paired alerts, distinct from Type I. Count missed interventions among paired positives over 24 hours. Adjusted thresholds require known sampling probabilities and stay inactive here. Cooldown suppresses duplicate notices, never evidence.')+
        sub(d.routeDrift==='Authorized analysis'?'Authorized analysis may append a suggestion to the same human item. No additional spend or decision authority.':'Direct Human Inbox · Fallback when assistance lacks access or availability.')+
        row(primary('Discuss proposal with orchestrator',propose,'id="propose-policy"'),minor('Human Inbox',()=>panel('b','drift-'+l.i)))+
        sim(btn('Simulate drift',()=>{addDrift(l);panel('b','drift-'+l.i)})))
  }
  const driftText=p=>'Minimum '+p.minimum+' alerts · False share ≥ '+p.falseShare+'% · '+p.missed+' misses / 24h · Cooldown '+p.cooldown+' min · Adjusted '+p.adjusted+' · '+p.routeDrift
  const candidate=l=>l.proposed||{...l.policy,criterion:l.policy.criterion+(l.i?' Check proof progress.':' Check for build progress before reporting a stall.')}
  function classifierDiff(l){
    const d=candidate(l)
    return section(l.active===8?'Active classifier · Revision 8':'Proposed classifier · Revision 8',markup(['Setting','Revision 7','Candidate 8'],[
      ['Criterion',well(l.base.criterion,'operator'),well(d.criterion,'operator')],
      ['Models and routes',channels(l.base),channels(d)],['Schedule',schedule(l.base),schedule(d)],['Drift',driftText(l.base),driftText(d)],
      ['Outputs',classChoices,classChoices],['Blind reference',blindChoices,blindChoices]
    ])+sub('Security changes · Restricted excerpt only. No additional access, automatic intervention or paid route authority.'))
  }
  function comparison(f){
    const rows=sampleRows(f),before=score(rows),after=score(rows,'candidate')
    return section('Replay scorecard · Same paired samples',markup(['Measure','Before · 7','After · 8'],[
      ...Object.entries(before.counts).map(([k,v])=>[k,v,after.counts[k]]),
      ['Class mismatches',before.mismatch,after.mismatch],...Object.entries(before.rates).map(([k,v])=>[k,v,after.rates[k]]),
      ['Cost · Credits',before.pairs.length,after.pairs.length]
    ]))
  }
  function hasReplay(f){
    const l=labFor(f)
    return l.replay&&selection(l.replay.scope)===selection({...f,revision:'7'})
  }
  const sha=async value=>{
    const buffer=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(value)))
    return Array.from(new Uint8Array(buffer),b=>b.toString(16).padStart(2,'0')).join('')
  }
  function tuningAction(f){
    const l=labFor(f)
    if(l.active===8)return sub('Revision 8 active · Synthetic lab only.')
    const kind=hasReplay(f)?'revision':'replay'
    const waiting=l.pending
    const attr='id="review-tuning"'
    if(waiting)return btn(icon('lock')+'Review pending '+waiting.kind,()=>panel('a',waiting.key),'',attr)
    return btn(icon('lock')+(kind==='revision'?'Request revision approval':'Request replay'),async()=>{
      const key='tune-'+l.i+'-'+kind
      const samples=score(sampleRows(f)).pairs.map(a=>[a.id,sampleTime(l,a),freeze(l,a)])
      const proposed=candidate(l),evidence=l.events.length
      const [policyHash,rubricHash]=await Promise.all([sha([proposed,selection(f),samples,classChoices,blindChoices]),sha([l.policy.criterion,proposed.criterion])])
      if(!main.isConnected||l.pending||evidence!==l.events.length)return
      l.pending={scope:structuredClone(f),kind,key,serial:++l.serial,samples,policyHash,rubricHash,evidence,proposed}
      request(key)
    },'',attr)
  }
  function tuneEditor(){
    const f=s.tuneScope,l=labFor(f)
    return trail(minor('Metrics',()=>inspectLab(l,f)),'System-1','Edit')+
      title('Classifier comparison',back())+note('Locked context',selection(f),'lock')+tuneEvidence(f)+classifierDiff(l)+
      (hasReplay(f)?comparison(f):sub('A replay measures the candidate only. Activation requires a separate approval.'))+
      row(minor('Discuss with orchestrator',()=>discuss(f)),tuningAction(f))
  }
  function tuneApproval(key){
    const l=labs.find(l=>l.pending?.key===key)
    if(!l)return sub('Superseded request.')
    const p=l.pending,f=p.scope,revision=p.kind==='revision',n=p.samples.length
    const blocked=p.stale||!n||p.evidence!==l.events.length||l.active!==7||revision&&(!hasReplay(f)||l.replay.policyHash!==p.policyHash)
    const verdict=yes=>{
      if(blocked)return 'Stale'
      return yes?'Approved':'Rejected'
    }
    const decisionMessage=yes=>{
      if(!yes)return (blocked?'Stale':'Rejected')+' · Revision 7 retained. Request fresh review below.'
      return revision?'Revision 8 activated in '+l.project+'.':'Replay complete. Revision 7 remains active.'
    }
    const finish=yes=>{
      if(l.pending!==p||yes&&blocked)return
      recordResult('a',requestNames[key]+' · '+p.serial,verdict(yes))
      delete s.requests[key];l.pending=null
      if(yes&&revision){l.active=8;l.policy=p.proposed;l.events=[];l.replies=[];l.reply='';s.tuneScope={...f,revision:'8'}}
      else if(yes)l.replay=p
      else if(blocked&&revision)l.replay=null
      s.metricScope={...f,revision:String(l.active)};s.metricTab='System-1'
      s.message=decisionMessage(yes)
      leavePane()
      if(page==='metrics')refresh('#feedback')
      else open('metrics','#feedback')
    }
    return frame(requestNames[key]+' · '+p.serial,tuneEvidence(f)+classifierDiff(l)+
      facts({Principal:'Operator · Local demonstration',Workflow:l.i?'Publication monitoring':'Build monitoring',Scope:selection(f),
        'Candidate SHA-256':digest(p.policyHash,'Candidate and scope'),'Rubric SHA-256':digest(p.rubricHash,'Current and proposed criteria'),
        'Outbound choices':classChoices+' · Blind verifier · '+blindChoices,Routes:channels(p.proposed),
        Disclosure:limits,'Authorized replay':n+' samples · '+n+' classifier calls · '+n+' credits maximum · Frozen blind verdicts reused',
        Expires:'18 Dec 2026 · 15:00 UTC · Synthetic clock 14:35 UTC'})+
      fold('Authorized snapshots',markup(['ID','Observed UTC','Excerpt'],p.samples.map(([id,when,text])=>[id,when,well(text,'fixture')])))+
      (revision?comparison(f)+sub('Activate revision 8 only for this supervisor across future lab runs. Cost · 0 credits.'):
        sub('Replay revision 8 against revision 7 only. No activation or live action.')),
      revision?'Activate revision 8':'Approve replay',()=>finish(true),blocked?(p.stale||'Stale evidence')+'. Discard and request fresh review.':'',
      btn(blocked?'Discard stale request':'Reject',()=>finish(false))+
      (blocked?'':sim(row(...['Stale evidence','Expired request','Missing snapshot'].map(x=>btn('Simulate '+x.toLowerCase(),()=>{p.stale=x;s.message=x+'. Approval blocked.';refresh('#panel-status')}))))))
  }

  const surfaces=['Host activity chart','Worker contributions','Error evidence','Accounts and spend','Account connection','Subscription estimates','Supervisor policy','Blind verification','Planning defaults','Planning definition','Metrics overview','Workflow surfaces','System-1 calibration','Classifier comparison','Drift advisory','Replay approval','Revision approval','Planning conversation','Research','Sources','Formatted message','Milestone','Sandbox launch','Side question','Registration','New project','Secrets','Shared workers','Provider policy','Workflow list','Workflow definition','Workflow run','Node Inspector','Start / Queue Run','Approval Inbox','Batch resume','Human Inbox','Queue','History','Sandbox Browser','Workspace Browser','Projects','Access','PR review','Orchestrator','Settings','Secret Entry','Extensions','Package preview','Discovery','Licenses','Terminal','Surface catalog','Scoped edit']

  function stateSheet(){
    const messages={Loading:'Retrieving the snapshot. Actions are unavailable.',Empty:'No entries in this snapshot. Choose another scenario.',Error:'Unable to load. Retry the request.',Stale:'Updated 15:30 CST · Cached at 15:34 CST. Refresh before deciding.',Offline:'Connection lost. Reconnect to continue.',Revoked:'Access ended. Request a new lease.', 'Permission denied':'UNAUTHORIZED · Ask the operator for access.'}
    const stateTone=k=>{
      if(['Error','Revoked','Permission denied'].includes(k))return 'state--bad'
      return k==='Stale'?'state--caution':''
    }
    const stateCard=([k,v])=>`<article class="state ${stateTone(k)}">${sub(s.surface||surfaces[0])}${note(k,v,k==='Loading'?'spinner':'info')}${k==='Loading'?'<span class="skel"></span>':''}</article>`
    main.insertAdjacentHTML('afterbegin',title('States',link('Hostile content','hostile'))+section('Supplement · Companion states',picker('surface','Screen',Object.fromEntries(surfaces.map(x=>[x,x])),s.surface||surfaces[0],v=>{s.surface=v;refresh('#surface')})+
      `<div class="pair__cols">${Object.entries(messages).map(entry=>stateCard(entry)).join('')}</div>`)+
      section('Session states',row(...['Reconnecting','Logged out','Session expired'].map((t,i)=>`<a class="btn" href="signin.html?state=${['reconnecting','signin','expired'][i]}" target="_self">${t}</a>`))))
  }
  function hostilePage(){
    const w=hostile.workflows['workflows.list'],a=Object.values(hostile.approvals)[0].kind_body.inputs,logs=Object.values(hostile.thread)[0].entries
    return title('Hostile content',link('States','states'),sub('Inert specimens · No authority'))+
      `<div class="columns"><div class="stack">${section('Workflow list',pill+well(w.workflows[0].name)+w.runs.map(runName).join(''))}
      ${section('Diagram stage and template',diagram(false,true,[hostile.strings[6],hostile.strings[3]])+well(hostile.strings.at(-1),'fixture','Template'))}
      ${section('Approval inputs',well(a.task_title)+well(a.task_brief_md))}${section('Human Inbox',Object.values(hostile.inbox).filter(i=>i.summary_md).map(i=>well(i.title)+well(i.summary_md)+i.evidence.map(e=>well(e)).join('')+i.actions.map(a=>well(a.label,'orchestrator','Proposed label')).join('')).join(''))}
      ${section('Package preview',packageData(ext.folders.hostile_metadata.manifest))}</div>
      <div class="stack">${section('Run log',logs.map(m=>well(m.body)).join(''))}${section('String corpus',hostile.strings.map(t=>well(t,'fixture',t.id)).join(''))}</div></div>`+
      section('Surface specimens',surfaces.map((t,i)=>fold(t,well(hostile.strings[i%hostile.strings.length],'fixture',t))).join(''))
  }
  function renderApprovalsPage(){
    if(secondReview)return secondaryReview()
    if(pending)return startPage()
    return run?runPage():workflows()
  }
  function decorateThreadPage(){
    if(!$('#thread-scroll'))return
    $('#thread-scroll').insertAdjacentHTML('beforeend',formatted('ordinary'))
    if($('#m5'))$('#m5').tabIndex=-1
    if(back())$('.tabbar').insertAdjacentHTML('beforeend',back())
  }
  function render(){
    switch(page){
      case 'metrics':return metrics()
      case 'samples':return samples()
      case 'workflows':return workflows()
      case 'workflow-definition':s.defs=true;return definition()
      case 'start':return startPage()
      case 'workflow-run':s.defs=false;return runPage()
      case 'approvals':return renderApprovalsPage()
      case 'inbox':return run?runPage():workflows()
      case 'extensions':case 'settings':case 'projects':case 'access':return settings()
      case 'extension-preview':return preview()
      case 'extension-discovery':return discovery()
      case 'edit':return editPage()
      case 'licenses':return trail('Operator','Licenses')+title('Licenses',back())+section('Third-party notices · Synthetic examples',markup(['Dependency','Version','License','Notice'],[
        ['Sample Tree','1.0.0','MIT','Copyright © Sample Tree contributors. Permission to use, copy and modify this example requires retaining this notice. Provided without warranty.'],
        ['Example Tray','2.1.0','BSD-2-Clause','Copyright © Example Tray contributors. Keep the copyright, conditions and disclaimer in source and binary redistributions. No warranty is provided.']
      ]))+sub('Illustrative names and abbreviated notice text for layout review.')
      case 'sandbox':return sandbox()
      case 'queue':return title('Run queue',back(),pill)+(s.queued?note('Delivery queued locally','Lease required. Position unavailable. No active run.'+well(s.queued.instance_name,'operator')):'')+queueRows('run')
      case 'history':return title('History',back())+historyContent()
      case 'browser':return title(s.busyBrowser?'Sandbox Browser':'Workspace Browser',s.busyBrowser?link('Return to thread',s.busyBrowser):back())+browserContent(!!s.busyBrowser)
      case 'orchestrator':return orchestrator()
      case 'review':return review()
      case 'research':return trail(nav('Planning','start'),'Research')+title('Research run',back(),pill)+sources(draft())
      case 'new-sandbox':return newSandbox()
      case 'project-thread':return localThread()
      case 'hostile':return hostilePage()
      case 'states':stateSheet();return
      case 'catalog':
        $$('.surf__title,.surf--metric_kpi .sub,.surf--status_card > .sub,.trail bdi,.surf--sparkline_series > .sub').forEach(el=>el.outerHTML=well(el.textContent,'workflow'))
        break
      default:
        decorateThreadPage()
    }
  }
  S.reason=(part,el)=>{
    remember(document.activeElement)
    if(part.includes('unread'))open('thread','#m5')
    else if(part.includes('approval'))panel('a','busy')
    else if(part.includes('inbox'))panel('b','hi-3')
    else open($('.rowlink',el.closest('tr')).getAttribute('href').split('.')[0])
  }
  function prepareSupervisorAdvisories(){
    if(page==='confirm')$('#bridge').dataset.bridge='pending'
    const calibrating=page==='metrics'&&s.metricTab==='System-1'||page==='settings'&&s.settings==='System-1'
    if(!calibrating)return
    for(const l of labs)if(!l.events.length&&l.active===7)addDrift(l)
  }
  prepareSupervisorAdvisories()
  const content=render()
  if(content!=null)view(content)
  // WebKit can cut a native option mid-glyph. Mirror only the displayed text,
  // leaving the native select in charge of its value, focus and popup.
  const showChoice=select=>{
    select.nextElementSibling.textContent=select.selectedOptions[0]?.text||''
  }
  function decorateRenderedControls(){
    for(const select of $$('#policy-project,#global-choice,#delivery-choice,#recipient,#planner,#result')){
      select.parentElement.classList.add('choice-field')
      select.insertAdjacentHTML('afterend','<span class="choice-value" aria-hidden="true"></span>')
      showChoice(select)
      select.addEventListener('input',()=>showChoice(select))
    }
    for(const table of $$('table:not(:has(caption))')){
      const caption=table.createCaption()
      caption.className='vh'
      caption.textContent=$$('thead th',table).map(th=>th.textContent.trim()).join(' · ')||'Delivery results'
    }
    if($('#page-title'))$('#page-title').tabIndex=-1
  }
  decorateRenderedControls()
  function insertDashboardFeedback(){
    main.insertAdjacentHTML('afterbegin',`<div id="feedback" class="decided" tabindex="-1" ${!msg||s.panel?'hidden':''}>${esc(msg||'')}</div>`)
    if($('#delivery')&&draft().invalid){
      const el=$('#'+draft().invalid)
      el?.setAttribute('aria-invalid','true')
      el?.setAttribute('aria-describedby','feedback')
    }
    if($('.secret-list'))$('#feedback').dataset.agentHidden=''
  }
  insertDashboardFeedback()
  function updateInboxTierCounts(){
    const countA=$('.tier--a .tier__count'),countB=$('.tier--b .tier__count')
    if(isBusy){
      countA.dataset.n=2+Object.keys(s.requests).length
      countB.textContent=3-Object.keys(s.busyDone||{}).length
    }
    if(isBusy&&s.pr)countB.textContent=Number(countB.textContent)+1
    countB.textContent=Number(countB.textContent)+labs.filter(l=>l.events.length).length
  }
  updateInboxTierCounts()
  S.busyDecided=(name,result)=>{
    recordResult('a',name,result)
    s.message=resultSummary(s.resolved[0])
    s.panel.key='receipt'
    refresh('#receipt')
  }
  function dashboardDrawerContent(type,key){
    if(type==='queue')return note('Request unavailable','This queue entry has no request ID. A lease cannot be opened or approved from this row.')
    return type==='artifact'?artifact():decisions(type,key)
  }
  const drawerIconName=type=>{
    if(type==='a')return 'lock'
    return type==='b'?'tray':'file'
  }
  function dashboardDrawerMarkup(type,key,heading,content){
    return `<aside id="drawer" class="drawer context-panel ${type==='a'?'drawer--wide':''}" aria-labelledby="context-title" data-custom data-agent-hidden>
      <div class="drawer__head">${icon(drawerIconName(type))}<h2 id="context-title" tabindex="-1">${heading}</h2>${btn(icon('close')+'Close',()=>dismiss(),'push','id="panel-close"')}</div>
      <div class="drawer__body"><div id="panel-status" class="${msg&&key!=='receipt'?'decided':'vh'}" tabindex="-1">${key==='receipt'?'':esc(msg||'')}</div>${content}</div></aside>`
  }
  function pruneDrawerApprovals(key){
    if($('#aprs'))$('#aprs').dataset.list=String(key!=='busy')
    $$('#aprs .apr').forEach(el=>{if(S.decisions[el.dataset.key]||key==='busy'&&el.dataset.key!=='apr-7f3c@2')el.remove()})
    if($('#aprs')&&!$('#aprs .apr'))$('#aprs').remove()
  }
  function showDashboardDrawer(){
    const {type,key}=s.panel
    const heading=({a:'Approval Inbox',b:'Human Inbox',artifact:'Milestone plan',queue:'Lease approval'})[type]
    const content=dashboardDrawerContent(type,key)
    $('#drawer')?.remove()
    body.classList.add('has-drawer')
    if(type==='a')body.classList.add('has-wide-drawer')
    stage.insertAdjacentHTML('beforeend',dashboardDrawerMarkup(type,key,heading,content))
    pruneDrawerApprovals(key)
    escapers.push(()=>{dismiss();return true})
  }
  function attachDashboardPanel(){
    if(s.panel)showDashboardDrawer()
    else if($('.inspector'))escapers.push(()=>{closeInspector();return true})

    if(!s.panel&&$('#local-query')){
      escapers.push(()=>{
        if($('#cancel-remove')){$('#cancel-remove').click();return true}
        if(s.inspectPkg!=null){const i=s.inspectPkg;s.inspectPkg=null;refresh('#pkg-'+i);return true}
        return false
      })
    }
  }
  attachDashboardPanel()
  bindSearch()
  onDoc('click',e=>{
    if(e.target.closest('.metric-options summary'))chart.timing=!$('.metric-options').open
    if(e.target.closest('.metric-filters summary'))chart.filtering=!$('.metric-filters').open
  })
  onDoc('change',e=>{if(e.target.id==='save-defaults'){draft().saveDefaults=e.target.checked;refresh('#save-defaults')}})
  onDoc('change',e=>changes[e.target.id]?.(e.target.value))
  function syncStartFormInput(el,k){
    const d=draft()
    s.form[k]=el.value;retire(d)
    el.removeAttribute('aria-invalid');el.removeAttribute('aria-describedby')
    if(k==='task_title'&&$('#wizard-title'))$('#wizard-title').value=el.value
    if(k==='instance_name'&&$('#wizard-name'))$('#wizard-name').value=el.value
    $('#title-count').textContent=bytes(s.form.task_title)+' / 200 UTF-8 bytes · One line'
    $('#byte-count').textContent=bytes(s.form.task_brief_md)+' / 8,192 UTF-8 bytes'
  }
  function syncPlanningRuleInput(el,k){
    if(k==='run-rules'){
      const d=draft()
      d.custom={pick:planningChoice(d).pick,instruction:el.value}
      $('#planner').value=d.custom.pick
      showChoice($('#planner'))
      $('#planning-source').textContent='This run · '+planners[d.custom.pick]+' · Revision '+planningChoice(d).rev
    }
    if(k==='rules-Global')planning.unsaved={pick:$('#global-choice').value,instruction:el.value}
    if(k.startsWith('policy-')&&s.planningView){
      const {pick,project}=s.planningView
      planning.editors[implementation(pick==='seed'?'global':pick,project).id][k.slice(7)]=el.value
      if(s.panel?.key==='plannerEdit')invalidate('plannerEdit')
    }
  }
  function syncReplyInput(el,k){
    if(k==='drift-reply')labs[+s.panel.key.slice(-1)].reply=el.value
    if(k==='reply')s.replies[replyKey()]=el.value
    if(['pr-comments','file-comment','line-comment','pr-reply'].includes(k))reviewDraft()[k]=el.value
  }
  function syncComposerInput(el,k){
    if(!['prompt','folder','details','first-message','wizard-name','wizard-title'].includes(k))return
    const d=draft()
    if(k.startsWith('wizard-')){
      const key=k==='wizard-name'?'instance_name':'task_title'
      $('#'+key).value=el.value;$('#'+key).dispatchEvent(new Event('input',{bubbles:true}))
    }else d[k==='first-message'?'first':k]=el.value
    if(k==='folder')$('#git-info').textContent=gitInfo(d)
  }
  function syncNoteInput(el,k){
    if(k==='revision-note'){
      const d=Object.values(s.planDrafts).find(x=>x.pending?.id===s.panel?.key)
      if(d)d.pending.feedback=el.value
    }
    if(k==='discussion')draft().discussion=el.value
    if(k==='source-text')draft().source=el.value
    if(k==='question'){s.questions[boxes[s.which||0].addr]=s.question=el.value;$$('[data-question]').forEach(b=>b.disabled=!s.question.trim())}
    if(k==='local-draft')s.drafts['local/'+(s.localTarget?.addr||s.projectThread)]=el.value
    if(k==='steer')s.drafts[boxes[s.which||0].addr]=el.value
    if(k==='edit-message')s.editor.message=el.value
  }
  function syncLaunchInput(el,k){
    if(!k.startsWith('launch-')||!el.matches('input,textarea'))return
    launch[k.slice(7)]=el.value;s.launchPreview=null;s.launchOutcome='';delete s.requests.launch;invalidate('launch')
    $('#launch-plan').textContent='Inputs changed. Preview again.'
  }
  onDoc('input',e=>{
    const el=e.target,k=el.id
    if(Object.hasOwn(el.dataset,'input'))syncStartFormInput(el,k)
    syncPlanningRuleInput(el,k)
    syncReplyInput(el,k)
    syncComposerInput(el,k)
    syncNoteInput(el,k)
    syncLaunchInput(el,k)
  })
  onDoc('click',e=>{
    const el=e.target.closest('[data-act]')
    if(!el&&!e.target.closest('a,button,input,label,textarea,select,summary')){
      e.target.closest('.package-row,.summary-line,.folder-line')?.querySelector('button[aria-expanded]')?.click()
    }
    if(!el||el.disabled||el.getAttribute('aria-disabled')==='true')return
    e.preventDefault()
    s.restoreControl=el.textContent;actions[el.dataset.act]?.(el)
  })
  $$('[data-protected]:not([data-blocked])').forEach(button=>later(()=>{
    if(Object.hasOwn(button.dataset,'blocked'))return
    button.disabled=false;button.setAttribute('aria-disabled','false')
    button.closest('.secframe').classList.replace('is-arming','is-armed')
  },750))


  $$('.well:not([aria-labelledby],[aria-describedby])').forEach((el,i)=>{
    const label=el.closest('.msg')?.querySelector('.prov')||el.closest('.surf')?.querySelector('.wfp')
    if(label){label.id||='by-'+i;el.setAttribute('aria-describedby',label.id)}
    else el.insertAdjacentHTML('beforebegin',`<span class="origin" id="from-${i}">Supplied text</span>`)
    if(!label)el.setAttribute('aria-describedby','from-'+i)
  })
  function restoreDashboardScroll(){
    for(const [cls,top] of s.offsets||[]){
      const el=$('.'+cls)
      if(el)el.scrollTop=top
    }
    const enteringRun=page==='workflow-run'&&!s.panel&&!s.restore&&!s.offsets&&!s.focus
    s.offsets=null
    if(s.showLatest){
      const log=$('.conversation-log')
      if(log)log.scrollTop=log.scrollHeight
      s.showLatest=false
    }
    if((enteringRun||s.focus==='#inspect-title')&&matchMedia('(max-width:49rem)').matches)$('.inspector')?.scrollIntoView({block:'start'})
  }
  restoreDashboardScroll()
  function restoreDashboardFocus(){
    if(s.focus){focus(s.focus);s.focus=''}
    else if(first&&s.panel)focus(page==='inbox'?'#context-title':'#panel-close')
    else if(s.restoreControl){
      const control=$$('main button').find(b=>b.textContent===s.restoreControl&&!b.disabled)
      if(control)control.focus()
    }
  }
  restoreDashboardFocus()
  // Only host-reported changes belong in shell announcements.
  function pushViewStatus(status){
    const expanded=$('.summary-line button[aria-expanded]:focus,.folder-line button[aria-expanded]:focus,.package-row button[aria-expanded]:focus')
    if(expanded)status.push(expanded.getAttribute('aria-expanded')==='true'?'Expanded':'Collapsed')
    if(page==='metrics')status.push(s.metricTab||'Overview',$('#audit-group')?sampleRows(modelScope()).length+' sample checks':$('#bucket-value')?.textContent)
    if(s.panel?.key?.startsWith('tune-'))status.push('Operator review · '+requestNames[s.panel.key])
    if($('#hide-example'))status.push('Fictional example revealed in the operator view.')
    if(s.secret)status.push('Secret Entry. Operator only.')
    if($('#conversation-title'))status.push(s.threadIndex?'Side conversation selected.':'Main conversation selected.')
  }
  function pushPageStatus(status){
    if(page==='workflows')status.push($('.notice__title',main)?.textContent||$('.block h2',main)?.textContent)
    if(page==='sandbox'&&s.sandboxTab==='Terminal')status.push(s.attached?'Attached. In-sandbox input.':'Observe only')
    if(page==='workflow-run'&&detail?.step_log)status.push('Run '+human(run.status),kinds[selected]+' '+human(stageState(selected)))
    if(page==='approvals'&&pending)status.push('Proposal. No active run.')
    if($('#evidence-page'))status.push(s.evidence?'Page '+s.evidence:'', $('#evidence-page').firstChild.textContent)
  }
  function pushPackageAndCapacityStatus(status){
    if(!msg&&$('#local-query')&&s.inspectPkg!=null&&s.installed[s.inspectPkg])status.push('Registration '+human(s.installed[s.inspectPkg].host.status))
    if(page==='extension-preview'&&!s.chooser)status.push(ext.folders[s.package].host.validation)
    if((page==='orchestrator'||page==='settings'&&s.settings==='Side-turn capacity')&&s.drain!=null)status.push(c.side_turns.active_counts[s.drain]+' of 2 side turns active')
    if(page==='sandbox'&&s.sandboxTab==='Browser')status.push('Browser '+s.live)
  }
  function pushHoldAndTurnStatus(status){
    if((page==='sandbox'&&s.watching)||(s.lastHolds!==undefined&&s.lastHolds!==s.windows.length)){
      status.push(s.windows.length?'Holding windows '+s.windows.join(', '):'No active holds')
    }
    s.lastHolds=s.windows.length
    if(s.turn!==s.lastTurn&&s.turn)status.push(s.turn===1?'Operator turn queued':'Operator turn complete')
    s.lastTurn=s.turn
  }
  function announceDashboardStatus(){
    const status=[msg]
    pushViewStatus(status)
    pushPageStatus(status)
    pushPackageAndCapacityStatus(status)
    pushHoldAndTurnStatus(status)
    // A focused result speaks for itself. Use the live region when focus stays elsewhere.
    const readingResult=document.activeElement.matches('#feedback,#panel-status,#receipt')
    announce(readingResult?'':status.filter(Boolean).join('. '))
  }
  announceDashboardStatus()
  s.restoreControl=''

  return {menuOpen:()=>!menu.hidden,matches,filterTree,clear,filters(st){if(!filter.sort){Object.assign(filter,{sort:st.sort,dir:st.dir},location.search?st:{})}return filter},bindFleet(fn){fleetRender=fn}}

}
