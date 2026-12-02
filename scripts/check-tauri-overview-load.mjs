import {targets,connect,until} from './tauri-cdp.mjs';
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import path from 'node:path';
import assert from 'node:assert/strict';
const out=path.resolve(process.argv[2]),port=Number(process.argv[3]), sleep=ms=>new Promise(r=>setTimeout(r,ms));
const pages=[],actions={}, updates=new Set(), started=Date.now();
let failure, stopMs, perf, final, runStart;
function count(k){actions[k]=(actions[k]??0)+1}
try {
 const findTarget=async (panel)=>{
   let target;
   await until(async()=>{
     try { target=(await targets(port)).find(t=>t.webSocketDebuggerUrl&&new URL(t.url).searchParams.get('panel')===panel); return Boolean(target); }
     catch { return false; }
   },20000);
   return target;
 };
 const main=await connect(await findTarget(null));pages.push(main);
 await until(()=>main.evaluate('!!window.__TAURI_INTERNALS__?.invoke && !!document.querySelector(".pm-header,.toolbar")'));
 const prefs=await main.invoke('preferences');
 await main.invoke('plugin:window|set_size',{label:'main',value:{Logical:{width:1440,height:900}}});
 await main.invoke('save_preferences',{value:{...prefs,language:'zh-CN',theme:'dark',layoutV1:{workbenchMode:'timeline',timelineHeight:280,docks:{application:'float',tcp:'closed'}}}});
 const meridian=await main.evaluate('!!document.querySelector(".pm-header")');
 const showTraffic=async()=>{
   if(!meridian)return;
   await main.evaluate(`document.querySelector('.pm-side-nav [href="#traffic"]').click()`);
   await until(()=>main.evaluate('!document.querySelector(".pm-traffic").hidden'));
 };
 await showTraffic();
 await mkdir(path.join(out,'recording'),{recursive:true});
 await main.request('benchmarkReplay',{path:path.join(out,'input.pcap'),recording:{directory:path.join(out,'recording'),prefix:'bench-'+Date.now(),segmentMib:64,maximumFiles:10,diskMib:512,format:'pcap'}});
 runStart=Date.now();
 await until(async()=>Number((await main.invoke('view_info')).received)>10);
 const context=(await main.invoke('view_info')).context;
 await main.request('bind',{panel:'application',binding:{context,packetId:'4',conversationId:null}});
 await main.invoke('open_analysis',{kind:'application'});
 const app=await connect(await findTarget('application'));pages.push(app);
 let iterations=0, docked=false;
 const nav = () => main.evaluate(`(() => {
   const graph=document.querySelector(".pm-traffic .timeline-whole-trace path");
   const rail=document.querySelector(".pm-traffic .timeline-navigation-rail input");
   const plot=document.querySelector(".pm-traffic .timeline-lanes")?.getBoundingClientRect();
   return graph&&rail&&plot?.width ? {path:graph.getAttribute("d"),range:rail.getAttribute("aria-valuetext"),
     zoomed:!rail.disabled,x:Math.floor(plot.left+plot.width*.2),y:Math.floor(plot.top+20)} : null;
 })()`);
 const wheel = (p, dy) => main.call("Input.dispatchMouseEvent", {type:"mouseWheel",x:p.x,y:p.y,deltaX:0,deltaY:dy,modifiers:2});
 let zoomedTrace;

 while(Date.now()-runStart<75000){
   const info=await main.invoke('view_info');
   if(Number(info.received)>=60000)break;
   if(info.captureState==='failed')throw Error(JSON.stringify(info.task));
   const pane=docked?main:app;
   if (meridian && iterations===1) {
     await until(async()=>Boolean(await nav()));
     const point=await nav();
     await wheel(point,-120);
     await until(async()=>Boolean((await nav())?.zoomed));
     zoomedTrace=await nav();
   }
   if (zoomedTrace && iterations===3) {
     await until(async()=>{
       const updated=await nav();
       return updated?.zoomed&&updated.range===zoomedTrace.range&&updated.path!==zoomedTrace.path;
     });
     count("navigator-live-while-zoomed");
     await main.evaluate(`[...document.querySelectorAll(".pm-traffic .timeline-head button")].find(b=>b.textContent.trim()==="适合全部")?.click()`);
     await until(async()=>!(await nav())?.zoomed);
   }

   if(iterations%5===0){
     const style=['line','bars','area'][Math.floor(iterations/5)%3];
     const changed=await main.evaluate(`(()=>{
       const control=document.querySelector('.traffic-chart-style');
       if(!control||!document.querySelector('.overview-traffic')?.getClientRects().length)return false;
       control.value=${JSON.stringify(style)};
       control.dispatchEvent(new Event('change',{bubbles:true}));
       return true;
     })()`);
     if(changed){
       await until(()=>main.evaluate(`document.querySelector('.overview-traffic')?.dataset.chartStyle===${JSON.stringify(style)}`));
       count('chart-'+style);
     }
   }
   // Seek near a multi-page message through the virtualized list while the source grows.
   if (!actions.bytePage && iterations % 2===0){
     const rows=await main.invoke('analysis_view',{panel:'application',offset:512,count:512,selected:null,events:false});
     const candidate=rows.messages.findLast(row=>row.length>4096);
     if(candidate){const index=rows.messageOffset+rows.messageKeys.indexOf(candidate.key);
       await pane.evaluate(`(()=>{const list=document.querySelector('.message-list');if(list) list.scrollTop=${Math.max(0,index-2)} * parseFloat(getComputedStyle(list).getPropertyValue('--table-row-height'))})()`);
       await sleep(260);
     }
   }
   const selected=await pane.evaluate(`(()=>{const rows=[...document.querySelectorAll('[data-message]')];if(!rows.length)return null;const large=rows.find(r=>Number(r.lastElementChild.textContent)>4096);(large??rows.at(-1)).click();return rows[0].dataset.message+'|'+rows.at(-1).dataset.message})()`);
   if(selected){updates.add(selected);count('message');
     let turned=false;
     for(let attempt=0;attempt<5&&!turned;attempt++){
       await sleep(50);
       turned=await pane.evaluate(`(()=>{const b=document.querySelector('[aria-label=下一页]:not(:disabled)');if(!b)return false;b.click();return true})()`);
     }
     if(turned)count('bytePage');
     const field=await pane.evaluate(`(()=>{const f=document.querySelector('.field-row[tabindex]');if(!f)return false;f.click();return true})()`);
     if(field)count('field');
     const page=await pane.evaluate(`(()=>{const b=document.querySelector('[aria-label=下一页]:not(:disabled)');if(!b)return false;b.click();return true})()`);
     if(page)count('bytePage');
   }
   if(meridian && iterations===4){
     await app.evaluate('document.querySelector("[title=在会话页打开]").click()');
     await until(()=>main.evaluate('!document.querySelector(".pm-sessions").hidden'));
     await until(()=>main.evaluate('!!document.querySelector(".pm-sessions [data-message]")'));
     docked=true;
     count('dockToggle');
   } else if(meridian && iterations===8){
     await main.evaluate(`[...document.querySelectorAll('.pm-sessions button')].find(el=>el.textContent.trim()==='独立窗口').click()`);
     await showTraffic();
     docked=false;
     count('dockToggle');
   } else if(!meridian){
   if(iterations===4||iterations===8){
     const moved=await pane.evaluate(`(()=>{const b=document.querySelector('[aria-label="${docked?'独立窗口':'右侧停靠'}"]');if(!b)return false;b.click();return true})()`);
     if(moved){await sleep(550);docked=await main.evaluate('!!document.querySelector(".dock-title")');count('dockToggle')}
   }
   }
   iterations++;await sleep(1250);
 }
 const available=await main.invoke('view_info'); assert.equal(available.received,'60000');
 const stopStart=performance.now();await main.request('stop');await until(async()=> (await main.invoke('view_info')).captureState==='idle',5000);
 stopMs=Math.round(performance.now()-stopStart);await until(async()=>!(await main.invoke('view_info')).recording.active,5000);
 final=await main.invoke('view_info');
 perf=await main.request('overview',{context,withPerformance:true,performanceMetric:'latency',bins:128});
 const record=path.join(out,'retained.pcap');await main.request('export',{context,path:record,format:'pcap',visibleOnly:false});
 await until(async()=>{try{return (await readFile(record)).length>24}catch{return false}},20000);
 assert.equal(perf.overview.full.packets,'60000');
 assert.equal(final.retained,10000);assert.equal(final.queueDropped,'0');
 assert.equal(final.recording.packets,'60000');assert.ok(actions.field&&actions.bytePage&&actions.dockToggle);assert.ok(updates.size>1);
 for(const style of ["area","line","bars"])assert.ok(actions["chart-"+style]);
 if(meridian) assert.ok(actions["navigator-live-while-zoomed"]);
} catch(e){failure=e.stack??String(e)}
finally{
 const res={passed:!failure&&stopMs<=1000,elapsedSeconds:(Date.now()-(runStart??started))/1000,stopMs,actions,distinctRenderedMessageRanges:updates.size,received:final?.received,queueDropped:final?.queueDropped,recording:final?.recording,full:perf?.overview.full,ledgerBytes:perf?.overview.memoryBytes,performance:perf?.performance.samples,failure};
 await writeFile(path.join(out,'load.json'),JSON.stringify(res,null,2));
 console.log(JSON.stringify({...res,performance:undefined,full:undefined},null,2));pages.forEach(p=>p.close());
 if(!res.passed)process.exitCode=1;
}
