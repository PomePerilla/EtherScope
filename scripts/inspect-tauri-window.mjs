// Own-application diagnostic capture. Enable a loopback CDP port only for this check.
import {writeFile,mkdir} from 'node:fs/promises';
import path from 'node:path';
const [port='9224',directory='output/evidence/3.0.0-preview.1/ui-inspection']=process.argv.slice(2);
await mkdir(directory,{recursive:true});
const targets=await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
const results=[];
for(const target of targets.filter(t=>t.type==='page')){
 const socket=new WebSocket(target.webSocketDebuggerUrl);await new Promise((resolve,reject)=>{socket.onopen=resolve;socket.onerror=reject;});
 let next=0;const pending=new Map();socket.onmessage=event=>{const message=JSON.parse(String(event.data));if(message.id&&pending.has(message.id)){pending.get(message.id)(message);pending.delete(message.id);}};
 const call=(method,params={})=>new Promise((resolve,reject)=>{const id=++next;const timer=setTimeout(()=>reject(new Error('CDP timed out: '+method)),10000);pending.set(id,value=>{clearTimeout(timer);value.error?reject(new Error(JSON.stringify(value.error))):resolve(value.result);});socket.send(JSON.stringify({id,method,params}));});
 const evaluation=await call('Runtime.evaluate',{expression:'JSON.stringify({url:location.href,text:document.body.innerText,ready:document.readyState,tauri:typeof window.__TAURI_INTERNALS__,rows:document.querySelectorAll("[data-packet]").length})',returnByValue:true});
 let value;try{value=JSON.parse(evaluation.result.value);}catch{value={evaluation};}
 const label=new URL(target.url).searchParams.get('panel')||'main';
 const screenshot=await call('Page.captureScreenshot',{format:'png'});
 await writeFile(path.join(directory,label+'.png'),Buffer.from(screenshot.data,'base64'));results.push({label,...value});socket.close();
}
await writeFile(path.join(directory,'inspection.json'),JSON.stringify(results,null,2));console.log(JSON.stringify(results,null,2));
