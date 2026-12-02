// CDP is enabled only by --ui-test / --resource-gate for the owned preview.
export async function targets(port=Number(process.env.ETHERSCOPE_CDP_PORT??9224)){return (await(await fetch(`http://127.0.0.1:${port}/json/list`)).json()).filter(t=>t.type==='page'&&/^https?:\/\/tauri\.localhost\//.test(t.url));}
export async function connect(target){
 const socket=new WebSocket(target.webSocketDebuggerUrl);await new Promise((resolve,reject)=>{socket.onopen=resolve;socket.onerror=reject;});
 let next=0;const pending=new Map();socket.onmessage=e=>{const v=JSON.parse(String(e.data));if(v.id&&pending.has(v.id)){pending.get(v.id)(v);pending.delete(v.id);}};
 const call=(method,params={})=>new Promise((resolve,reject)=>{const id=++next;const timer=setTimeout(()=>{pending.delete(id);reject(Error('CDP timeout: '+method));},15000);pending.set(id,v=>{clearTimeout(timer);v.error?reject(Error(JSON.stringify(v.error))):resolve(v.result);});socket.send(JSON.stringify({id,method,params}));});
 const evaluate=async expression=>{const r=await call('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;};
 return {call,evaluate,close:()=>socket.close(),invoke:(command,args={})=>evaluate(`window.__TAURI_INTERNALS__.invoke(${JSON.stringify(command)},${JSON.stringify(args)})`),request:(action,payload={})=>evaluate(`window.__TAURI_INTERNALS__.invoke('request',{requestId:'cdp-'+String(performance.now()),action:${JSON.stringify(action)},payload:${JSON.stringify(payload)}}).then(r=>r.result)`)};
}
export async function until(condition,timeout=10000){const start=Date.now();for(;;){if(await condition())return;if(Date.now()-start>timeout)throw Error('UI condition timed out');await new Promise(r=>setTimeout(r,100));}}
