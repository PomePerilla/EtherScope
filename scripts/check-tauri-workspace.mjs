import {targets,connect,until} from './tauri-cdp.mjs';import {writeFile,mkdir} from 'node:fs/promises';import path from 'node:path';import assert from 'node:assert/strict';
const out=path.resolve(process.argv[2] ?? 'output/evidence/3.0.0-preview.1/workspace-ui');await mkdir(out,{recursive:true});
const main=await connect((await targets()).find(t=>!new URL(t.url).searchParams.has('panel')));const reports=[];
await until(()=>main.evaluate('!!window.__TAURI_INTERNALS__?.invoke && !!document.querySelector(".toolbar")'));
try{
 const defaults=await main.invoke('preferences');
 await main.invoke('save_preferences',{value:{...defaults,theme:'dark',language:'zh-CN',layoutV1:{workbenchMode:'inspect'}}});
 await main.invoke('plugin:window|set_size',{label:'main',value:{Logical:{width:1440,height:900}}});
 await until(()=>main.evaluate('Math.abs(innerWidth-1440)<=1 && Math.abs(innerHeight-900)<=1'));
 await main.request('open',{path:path.resolve('output/evidence/3.0.0-preview.1/native-capture/captured.pcapng')});
 await until(()=>main.evaluate('document.querySelectorAll("[data-packet]").length>0'));
 let info=await main.invoke('view_info');assert.equal(info.retained,11);
 await main.evaluate(`document.querySelector('[data-packet="4"]').click()`);
 await until(async()=> (await main.invoke('view_info')).selectedPacket==='4');
 reports.push({scenario:'real_file_open',passed:true,packets:info.retained});
 const shot=async(name,page=main)=>{const r=await page.call('Page.captureScreenshot',{format:'png'});await writeFile(path.join(out,name+'.png'),Buffer.from(r.data,'base64'));};
 await shot('01-three-panes');
 await main.evaluate(`document.querySelectorAll('nav button').forEach(b=>{if(b.textContent.includes('分析'))b.click()})`);
 await until(()=>main.evaluate(`!![...document.querySelectorAll('[role=menuitem]')].find(b=>b.textContent==='应用分析')`));
 await main.evaluate(`[...document.querySelectorAll('[role=menuitem]')].find(b=>b.textContent==='应用分析').click()`);
 await until(()=>main.evaluate(`document.querySelectorAll('[data-message]').length>=2`));
 assert.equal(await main.evaluate(`document.querySelectorAll('.dock-title').length`),1);
 await shot('02-docked-http');reports.push({scenario:'packet_to_docked_http',passed:true});
 const before=await main.evaluate(`document.querySelector('[data-message][aria-selected=true]').dataset.message`);
 await main.evaluate(`document.querySelector('[aria-label="独立窗口"]').click()`);
 await until(async()=> (await targets()).some(t=>new URL(t.url).searchParams.get('panel')==='application'));
 const app=await connect((await targets()).find(t=>new URL(t.url).searchParams.get('panel')==='application'));
 try{await until(()=>app.evaluate(`document.querySelectorAll('[data-message]').length>=2`));await shot('03-floating-http',app);reports.push({scenario:'native_float',passed:true,before,after:await app.evaluate(`document.querySelector('[data-message][aria-selected=true]')?.dataset.message`)});}finally{app.close();}
 const filter={addresses:{mac:'',ip:'',macDirection:'either',ipDirection:'either',protocol:'TCP',icmpType:null,conversation:null},expression:'tcp.port == 1'};
 await main.request('filter',{context:info.context,filter});await until(()=>main.evaluate(`document.body.innerText.includes('筛选结果为空')`));await shot('04-empty-filter');
 await main.request('undo',{context:info.context});await until(()=>main.evaluate('document.querySelectorAll("[data-packet]").length>0'));reports.push({scenario:'filter_and_undo',passed:true});
 const preferences=await main.invoke('preferences');await main.invoke('save_preferences',{value:{...preferences,theme:'light',language:'en'}});await until(()=>main.evaluate(`document.documentElement.dataset.theme==='light'&&document.body.innerText.includes('Packets')`));await shot('05-light-english');reports.push({scenario:'language_and_theme',passed:true});
 await main.invoke('save_preferences',{value:preferences});
}finally{main.close();await writeFile(path.join(out,'workspace-check.json'),JSON.stringify(reports,null,2));}
console.log(JSON.stringify(reports,null,2));
