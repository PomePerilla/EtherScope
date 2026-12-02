// Runs against the locally launched, isolated EtherScope --ui-test preview.
import { targets, connect, until } from './tauri-cdp.mjs';
import { mkdir, writeFile, readFile } from 'node:fs/promises';
import path from 'node:path';
import assert from 'node:assert/strict';
const out=path.resolve(process.argv[2]??'output/evidence/3.0.0-preview.1/traffic-overview');
await mkdir(out,{recursive:true});
await until(async()=>{try{return (await targets()).length>0}catch{return false}},20000);
const main=await connect((await targets()).find(t=>!new URL(t.url).searchParams.has('panel')));
await until(()=>main.evaluate('!!window.__TAURI_INTERNALS__?.invoke && !!document.querySelector(".toolbar")'));
const wait=ms=>new Promise(r=>setTimeout(r,ms)), checks=[], matrix=[];
const ui=expr=>main.evaluate(expr);
const button=async(label)=> {const match=JSON.stringify(label);await ui(`[...document.querySelectorAll('button')].find(b=>b.textContent.trim()===${match}).click()`);};
const select=async (selector,value)=>{
 const query=JSON.stringify(selector),option=JSON.stringify(value);
 await ui(`(()=>{const el=document.querySelector(${query});el.value=${option};el.dispatchEvent(new Event('change',{bubbles:true}));})()`);
};
const styles=['area','line','bars'];
const setStyle=async (style)=>{
 await select('.traffic-chart-style',style);
 await until(()=>ui(`document.querySelector('.overview-traffic')?.dataset.chartStyle===${JSON.stringify(style)}`));
};
const shot=async(name)=>writeFile(path.join(out,name+'.png'),Buffer.from((await main.call('Page.captureScreenshot',{format:'png'})).data,'base64'));
let failure, prefs;
try {
 prefs=await main.invoke('preferences');
 const layout={workbenchMode:'overview',timelineHeight:306,docks:{tcp:'closed',application:'closed'}};
 const setPrefs=(language,theme)=>main.invoke('save_preferences',{value:{...prefs,language,theme,layoutV1:layout}});
 await setPrefs('zh-CN','dark');
 await main.invoke('plugin:window|set_size',{label:'main',value:{Logical:{width:1440,height:900}}});
 await main.request('open',{path:path.resolve('samples/synthetic-protocols.pcap')});
 await until(async()=>(await main.invoke('view_info')).received==='12');
 const info=await main.invoke('view_info'),context=info.context;
 await until(()=>ui('document.querySelector("[data-overview-summary]")?.textContent.includes("12")'));
 await wait(450);
 await ui('document.querySelector(".overview-summary button").click()');
 await ui(`(()=>{const i=document.querySelector('.overview-reference input');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(i,'192.0.2.1');i.dispatchEvent(new Event('input',{bubbles:true}))})()`);
 await until(()=>ui('document.querySelector(".overview-reference input")?.value==="192.0.2.1"'));
 await ui('document.querySelector(".overview-reference .primary").click()');
 await until(async()=>(await main.request('overview',{context})).overview.reference.addresses[0]==='192.0.2.1');
 await until(()=>ui('document.querySelector(".overview-summary button").textContent.includes("192.0.2.1")'));
 const {overview}=await main.request('overview',{context});
 assert.equal(overview.full.directions.reduce((n,d)=>n+Number(d.packets),0),12);
 assert.ok(Number(overview.full.directions[0].packets)>0);
 checks.push({name:'Local reference and full-frame conservation',counts:overview.full});
 // Restrict the preview to unknown frames without changing the packet list until Apply.
 await ui(`[...document.querySelectorAll('.application-choice input')].slice(0,5).forEach(i=>i.click())`);
 assert.equal((await main.invoke('view_info')).total,12);
 await ui('document.querySelector(".overview-apply").click()');
 await until(async()=> (await main.invoke('view_info')).filter.application?.protocols.join(',')==='unknown');
 await until(()=>ui('!!document.querySelector(".conditions .chip")'));
 await ui('document.querySelector("[aria-label=筛选操作]").click()');
 await until(()=>ui(`[...document.querySelectorAll('[role=menuitem]')].some(b=>b.textContent==='撤回筛选'&&!b.disabled)`));
 await ui(`[...document.querySelectorAll('[role=menuitem]')].find(b=>b.textContent==='撤回筛选').click()`);
 await until(async()=>!(await main.invoke('view_info')).filter.application);
 await ui('document.querySelector(".application-picker-head button").click()');
 checks.push({name:'Preview, explicit apply, undo'});
 await main.request('open',{path:path.resolve('samples/overview-local-traffic.pcap')});
 await until(async()=> (await main.invoke('view_info')).received==='1458');
 const demo=(await main.invoke('view_info'));assert.equal(demo.received,'1458');const demoContext=demo.context;
 await until(()=>ui('document.querySelector(".overview-traffic")?.dataset.directionView==="total" && document.querySelector(".traffic-direction-view")?.disabled'));
 await main.request('overviewReference',{context:demoContext,reference:{label:'Demo',addresses:['192.0.2.1'],macs:[]}});
 await until(()=>ui('document.querySelector(".overview-summary button")?.textContent.includes("192.0.2.1") && !document.querySelector(".overview-direction-hint")'));
 await wait(400);
 const demoCounts=(await main.request('overview',{context:demoContext})).overview.full;
 assert.equal(demoCounts.packets,'1458');
 assert.deepEqual(demoCounts.directions.slice(0,2).map(row=>row.packets),['891','567']);
 await ui('document.querySelector(".traffic-chart-style").focus()');
 await main.call('Input.dispatchKeyEvent',{type:'keyDown',key:'ArrowDown',code:'ArrowDown',windowsVirtualKeyCode:40});
 await main.call('Input.dispatchKeyEvent',{type:'keyUp',key:'ArrowDown',code:'ArrowDown',windowsVirtualKeyCode:40});
 await until(()=>ui('document.querySelector(".overview-traffic")?.dataset.chartStyle==="line"'));
 const ruler=await ui('document.querySelector(".time-ruler").textContent');
 const canvases=[];
 for (const style of styles) {
   await setStyle(style);
   await wait(100);
   canvases.push(await ui('document.querySelector(".overview-traffic canvas").toDataURL()'));
   await shot('traffic-'+style+'-dark');
   assert.deepEqual((await main.request('overview',{context:demoContext})).overview.full,demoCounts);
   assert.equal(await ui('document.querySelector(".time-ruler").textContent'),ruler);
 }
 assert.equal(new Set(canvases).size,3);
 await until(async()=>(await main.invoke('preferences')).layoutV1.trafficChartStyle==='bars');
 await select('.traffic-direction-view','mirror');
 await until(()=>ui('document.querySelector(".overview-traffic")?.dataset.directionView==="mirror"'));
 await select('.traffic-chart-metric','bits');
 await until(()=>ui('document.querySelector(".traffic-chart-unit")?.textContent.includes("Mbit/s")'));
 await select('.traffic-chart-metric','count');
 await until(()=>ui('document.querySelector(".traffic-chart-unit")?.textContent.includes("包／桶")'));
 await select('.traffic-chart-metric','packets');
 await select('.traffic-direction-view','overlay');
 checks.push({name:'Three distinct charts and keyboard selection share counts and time scale',counts:demoCounts});
 const chartBounds=await ui('(()=>{const r=document.querySelector(".overview-traffic").getBoundingClientRect();return {x:r.left,y:r.top,w:r.width,h:r.height}})()');
 const point={x:chartBounds.x+chartBounds.w*.62,y:chartBounds.y+chartBounds.h*.5};
 await main.call('Input.dispatchMouseEvent',{type:'mouseMoved',...point});
 await until(()=>ui('document.querySelector(".overview-readout")?.textContent.includes("packets/s")'));
 const beforeSeek=(await main.invoke('view_info')).selectedPacket;
 await main.call('Input.dispatchMouseEvent',{type:'mousePressed',button:'left',clickCount:1,...point});
 await main.call('Input.dispatchMouseEvent',{type:'mouseReleased',button:'left',clickCount:1,...point});
 await until(async()=>(await main.invoke('view_info')).selectedPacket!==beforeSeek);
 await button('[ 入点');
 await until(()=>ui('!!document.querySelector(".work-duration")'));
 const windowSpan=await ui('document.querySelector(".work-duration")?.textContent');
 assert.ok(windowSpan);
 await setStyle('area');
 assert.equal(await ui('document.querySelector(".work-duration")?.textContent'),windowSpan);
 await button('清除选区');
 checks.push({name:'Pointer readout, packet seek and work area survive style change'});
 // Measure steady-state JS heap and the new canvas backing at identical native size and packet count.
 const measureMode=async(mode)=>{
   await main.invoke('save_preferences',{value:{...prefs,language:'zh-CN',theme:'dark',layoutV1:{...layout,workbenchMode:mode}}});
   await until(()=>ui(`Boolean(document.querySelector('.traffic-timeline')?.hidden)===${mode==='inspect'}`));
   await wait(350);
   await main.call('HeapProfiler.collectGarbage');
   const heap=await main.call('Runtime.getHeapUsage');
   const rgbaBytes=await ui("Array.from(document.querySelectorAll('.traffic-timeline canvas')).reduce((sum,c)=>sum+c.width*c.height*4,0)");
   return {mode,jsHeapBytes:heap.usedSize,rgbaBytes};
 };
 const collapsed=await measureMode('inspect'),expanded=await measureMode('timeline');
 const pageIncrement=(expanded.jsHeapBytes-collapsed.jsHeapBytes)+(expanded.rgbaBytes-collapsed.rgbaBytes);
 checks.push({name:'Timeline JS heap and canvas backing estimate',collapsed,expanded,pageIncrement});
 await setPrefs('zh-CN','dark');
 await until(()=>ui('!!document.querySelector(".overview-traffic")'));
 await button('运行性能');
 await until(()=>ui('document.querySelector(".overview-performance")?.innerText.includes("WebView")'));
 await wait(1500);
 const perf=(await main.request('overview',{context:demoContext,withPerformance:true,performanceMetric:'memory'})).performance;
 assert.ok(perf.samples.length && perf.samples.length<=512 && perf.samples.some(s=>s.privateMib>0));
 assert.equal(await ui('document.querySelector(".time-ruler").getBoundingClientRect().height'),0);
 await shot('runtime-performance'); checks.push({name:'Runtime samples and independent clock',samples:perf.samples.length});
 const record=path.join(out,'overview.json');
 await main.request('exportOverview',{context:demoContext,path:record});
 await until(async()=>{try{return JSON.parse(await readFile(record,'utf8')).traffic.overview.full.packets==='1458'}catch{return false}});
 checks.push({name:'JSON export'});
 await button('总览');
 for (const language of ['zh-CN','zh-TW','en']) for (const theme of ['dark','light']) {
   await setPrefs(language,theme);
   await until(()=>ui(`document.documentElement.lang===${JSON.stringify(language)} && document.documentElement.dataset.theme===${JSON.stringify(theme)}`));
   for(const [w,h] of [[900,580],[1024,768],[1440,900]])for(const scale of [1,1.5,2]){
     await main.call('Emulation.setDeviceMetricsOverride',{width:w,height:h,deviceScaleFactor:scale,mobile:false});
     for(const style of styles){
       await setStyle(style);
       await wait(100);
       const g=await ui(`(()=>{
         const plot=document.querySelector('.overview-traffic'), panel=plot.closest('.traffic-timeline');
         const r=plot.getBoundingClientRect(), tabs=panel.querySelector('.overview-tabs').getBoundingClientRect();
         const row=panel.querySelector('.timeline-controls').getBoundingClientRect();
         const visible=[...panel.querySelectorAll('.traffic-chart-style,.traffic-chart-metric,.traffic-direction-view')].every(el=>{
           const b=el.getBoundingClientRect();
           return b.left>=row.left-1&&b.right<=row.right+1&&b.height>0;
         });
         return {graph:[r.width,r.height],tabRight:tabs.right,viewport:innerWidth,visible,alert:document.querySelector('[role=alert]')?.textContent??''};
       })()`);
       assert.ok(g.graph[0]>100&&g.graph[1]>30&&g.tabRight<=g.viewport+1&&g.visible&&!g.alert,JSON.stringify({language,theme,w,h,scale,style,g}));
       matrix.push({language,theme,w,h,scale,style,...g});
       if(language==='en'&&theme==='light'&&w===1440&&scale===1&&style==='line')await shot('traffic-line-light-en');
       if(language==='zh-CN'&&theme==='dark'&&w===900&&scale===1&&style==='bars')await shot('traffic-bars-compact');
     }
     await until(async()=>(await main.invoke('preferences')).layoutV1.trafficChartStyle==='bars');
   }
 }
 await main.call('Emulation.clearDeviceMetricsOverride');
 for(const [width,height] of [[900,580],[1024,768],[1440,900]]){
   await main.invoke('plugin:window|set_size',{label:'main',value:{Logical:{width,height}}});
   await until(()=>ui(`Math.abs(innerWidth-${width})<=1&&Math.abs(innerHeight-${height})<=1`));
   checks.push({name:'Native size',width,height,dpr:await ui('devicePixelRatio')});
 }
 await setPrefs('zh-CN','dark');
 await main.request('open',{path:path.resolve('output/evidence/3.0.0-preview.1/native-capture/captured.pcapng')});
 await until(async()=>{
   const state=await main.invoke('view_info');
   return state.context.dataGeneration!==demoContext.dataGeneration && state.received==='11' && !state.task.opening;
 });
 const newInfo=await main.invoke('view_info');
 await main.request('bind',{panel:'application',binding:{context:newInfo.context,packetId:'4',conversationId:null}});
 await main.invoke('open_analysis',{kind:'application'});
 await until(async()=>(await targets()).some(t=>new URL(t.url).searchParams.get('panel')==='application'));
 const app=await connect((await targets()).find(t=>new URL(t.url).searchParams.get('panel')==='application'));
 try{
   await until(()=>app.evaluate('document.querySelectorAll("[data-message]").length>=2'));
   const source=await main.request('analysis',{panel:'application'});
   const first=source.messages[0].key,second=source.messages[1].key;
   const page=await main.invoke('analysis_view',{panel:'application',offset:1,count:1,selected:first,events:false});
   assert.equal(page.messageTotal,source.messages.length);
   assert.deepEqual(page.messageKeys,[second]);
   assert.deepEqual(new Set(page.messages.map(row=>row.key)),new Set([first,second]));
   assert.equal(page.firstKey,first);
   const stale=await main.invoke('analysis_view',{panel:'application',offset:source.messages.length,count:1,selected:'expired-key',events:false});
   assert.equal(stale.messages.length,0);assert.equal(stale.requestedSelection,'expired-key');
   checks.push({name:'Paged analysis keeps the offscreen selection and rejects expired keys'});
   await app.evaluate('document.querySelectorAll("[data-message]")[1].click()');
   const overviewButton = '[title="在总览中查看"],[title="View in overview"],[title="在總覽中檢視"]';
   try {
     await until(()=>app.evaluate(`[...document.querySelectorAll(${JSON.stringify(overviewButton)})].some(b=>!b.disabled)`));
   } catch (error) {
     const diagnostics=await app.evaluate(`(()=>{return {language:document.documentElement.lang, buttons:[...document.querySelectorAll('button[title]')].map(b=>[b.title,b.disabled]),selection:document.querySelector('[data-message][aria-selected="true"]')?.dataset.message}})()`);
     throw Error('Overview action unavailable: '+JSON.stringify(diagnostics),{cause:error});
   }
   await app.evaluate(`document.querySelector(${JSON.stringify(overviewButton)}).click()`);
   await until(()=>ui('!!document.querySelector(".overview-target")'));
   await setStyle('line');
   assert.ok(await ui('!!document.querySelector(".overview-target")'));
   await ui('document.querySelector(".overview-apply").click()');
   await until(async()=>!!(await main.invoke('view_info')).filter.application?.target?.messageKey);
   const selected=await main.invoke('view_info');
   const msg=source.messages.find(m=>m.key===selected.filter.application.target.messageKey);
   const rows=await main.invoke('packet_rows',{context:newInfo.context,offset:0,count:512});
   assert.deepEqual(rows.rows.map(r=>r.id).sort(),[...new Set(msg.availablePacketIds)].sort());
   checks.push({name:'Native analysis window to exact source packets',rows:rows.total});
   await shot('analysis-selection');
 }finally{app.close()}
} catch(e){failure=e.stack??String(e)}
finally{await main.call('Emulation.clearDeviceMetricsOverride').catch(()=>{});if(prefs)await main.invoke('save_preferences',{value:prefs}).catch(()=>{});main.close();await writeFile(path.join(out,'native-ui.json'),JSON.stringify({checks,matrix,failure,passed:!failure},null,2));console.log(JSON.stringify({checks:checks.map(c=>c.name),matrix:matrix.length,failure},null,2))}
if(failure)process.exitCode=1;
