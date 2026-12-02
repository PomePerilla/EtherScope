// Exercise the packaged frontend against its native host with isolated settings.
import { targets, connect, until } from './tauri-cdp.mjs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import assert from 'node:assert/strict';
import path from 'node:path';

const out = path.resolve(process.argv[2]);
await mkdir(out, { recursive: true });
await until(async () => {
  try { return (await targets()).some(t => !new URL(t.url).searchParams.has('panel')); }
  catch { return false; }
}, 20000);
const main = await connect((await targets()).find(t => !new URL(t.url).searchParams.has('panel')));
const ui = expression => main.evaluate(expression);
const click = selector => ui(`document.querySelector(${JSON.stringify(selector)}).click()`);
const status = () => main.invoke('view_info');
const shot = async name => {
  const {data} = await main.call('Page.captureScreenshot', {format:'png'});
  await writeFile(path.join(out, name + '.png'), Buffer.from(data, 'base64'));
};
const shortcut = async (key, virtualKey, modifiers = 0) => {
  await main.call('Input.dispatchKeyEvent', {type:'keyDown',key,windowsVirtualKeyCode:virtualKey,modifiers});
  await main.call('Input.dispatchKeyEvent', {type:'keyUp',key,windowsVirtualKeyCode:virtualKey,modifiers});
};
const menuAction = async label => {
  await until(() => ui(`[...document.querySelectorAll('[role=menuitem]')].some(b=>!b.disabled&&b.textContent.trim()===${JSON.stringify(label)})`));
  await ui(`[...document.querySelectorAll('[role=menuitem]')].find(b=>b.textContent.trim()===${JSON.stringify(label)}).click()`);
};
const checks = [], matrix = [];
let failure;
try {
  await until(() => ui('!!window.__TAURI_INTERNALS__?.invoke && !!document.querySelector(".toolbar")'));
  const prefs = await main.invoke('preferences');
  const setPrefs = (theme, language, layoutV1, extra = {}) =>
    main.invoke('save_preferences', {value: {...prefs, theme, language, layoutV1, ...extra}});
  const resize = (width,height) =>
    main.invoke('plugin:window|set_size',{label:'main',value:{Logical:{width,height}}});
  const load = async (file, packets) => {
    const start = (await status()).context.dataGeneration;
    await main.request('open', {path:path.resolve(file)});
    await until(async () => {
      const current = await status();
      return !current.task.opening && current.context.dataGeneration !== start && current.received === String(packets);
    });
    return status();
  };

  await setPrefs('dark','zh-CN',{});
  await resize(1440,900);
  assert.deepEqual(await ui('[...document.querySelectorAll(".workspace-switcher button")].map(x=>x.textContent.trim())'), ['报文','流量总览']);
  assert.ok(await ui('document.querySelector(".traffic-timeline").hidden'));
  assert.equal(await ui('getComputedStyle(document.documentElement).getPropertyValue("--workspace").trim()'), '#161616');
  await ui('document.fonts.ready.then(()=>true)');
  assert.ok(await ui(`[...document.fonts].some(face=>face.family.includes('IBM Plex Sans')&&face.status==='loaded')`));
  await until(() => ui('!!document.querySelector(".empty-workspace")'));
  await shot('packets-empty');

  await click('[aria-label="更多"]');
  await until(() => ui('!!document.activeElement.closest("[role=menu]")'));
  await shortcut('ArrowDown',40);
  await shortcut('Escape',27);
  assert.equal(await ui('document.activeElement.getAttribute("aria-label")'), '更多');
  await shortcut('k',75,2);
  await until(() => ui('!!document.querySelector(".command-palette")'));
  await shortcut('Escape',27);
  checks.push('Default workbench, menu focus and Ctrl+K');

  await setPrefs('dark','zh-CN',{workbenchMode:'timeline',timelineHeight:285});
  await until(() => ui('!document.querySelector(".traffic-timeline").hidden'));
  await setPrefs('dark','zh-CN',{workbenchMode:'analysis',docks:{tcp:'closed',application:'closed'}});
  await until(() => ui('document.querySelector(".traffic-timeline").hidden'));
  await click('[aria-label="更多"]');
  await menuAction('显示报文页时间轴');
  await until(() => ui('!document.querySelector(".traffic-timeline").hidden'));
  await click('[aria-label="更多"]');
  await menuAction('隐藏报文页时间轴');
  await until(() => ui('document.querySelector(".traffic-timeline").hidden'));
  checks.push('Legacy layout migration and inline timeline switch');

  let info = await load('samples/overview-local-traffic.pcap',1458);
  await until(() => ui('!!document.querySelector("[data-packet]")'));
  await shot('packets-dark');
  const aligned = () => ui(`(()=>{
    const height = e => e?.getBoundingClientRect().height;
    const rows = [...document.querySelectorAll('.packet-row')];
    return height(document.querySelector('.table-head'))===24 && rows.length>1 &&
      rows.every(row => height(row)===24) &&
      Math.abs(rows[1].getBoundingClientRect().top-rows[0].getBoundingClientRect().top-24)<0.1;
  })()`);
  assert.ok(await aligned());
  const initial = await status();
  const address = '2001:db8:1234:5678:90ab:cdef:1234:5678';
  const filter = { ...initial.filter, addresses: { ...initial.filter.addresses, ip:address, protocol:'UDP' },
    expression:'frame.len >= 1 and frame.len <= 65535' };
  await main.request('filter',{context:info.context,filter});
  await until(() => ui('document.querySelectorAll(".conditions .chip").length===3'));
  assert.ok(await ui(`[...document.querySelectorAll('.conditions .chip')].some(e=>e.title===${JSON.stringify(address)})`));
  await click('[aria-label="筛选操作"]');
  await menuAction('最近筛选');
  await until(() => ui('!!document.querySelector("[role=menu] [role=menuitem]")'));
  await shortcut('Escape',27);
  await click('[aria-label="筛选操作"]');
  await menuAction('清空筛选');
  await until(() => ui('!document.querySelector(".conditions")'));
  await shortcut('z',90,2);
  await until(() => ui('document.querySelectorAll(".conditions .chip").length===3'));
  await click('[aria-label="筛选操作"]');
  await menuAction('清空筛选');
  await until(() => ui('!!document.querySelector(".packet-row") && !document.querySelector(".conditions")'));
  checks.push('PCAP rows, mixed conditions, recent, clear and undo');

  const selected = (await status()).selectedPacket;
  await click('.workspace-switcher button:last-child');
  await until(() => ui('!!document.querySelector(".overview-full .overview-traffic")'));
  await click('.workspace-switcher button:first-child');
  assert.equal((await status()).selectedPacket,selected);
  checks.push('Page switch preserves packet identity');

  for (const format of ['pcap','pcapng']) {
    const destination = path.join(out,'roundtrip.'+format);
    info = await status();
    await main.request('export',{context:info.context,path:destination,format,visibleOnly:false});
    await until(async () => {
      try { return !(await status()).task.exporting && (await readFile(destination)).length>24; }
      catch { return false; }
    });
    await load(destination,1458);
  }
  checks.push('PCAP and PCAPNG export and reopen');

  // Run the real capture button against local-only HTTP traffic.
  const interfaces = await main.invoke('interfaces');
  const loopback = interfaces.find(item=>item.name.toLowerCase().includes('loopback'));
  assert.ok(loopback,'Npcap loopback interface is required for native capture');
  const server = createServer((request,response)=>response.end('EtherScope UI capture check'));
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  try {
    const port = server.address().port;
    const waitForCapture = async expected => until(async()=> (await status()).captureState===expected);
    await setPrefs('dark','zh-CN',{workbenchMode:'inspect'}, {device:loopback.name,bpf:`tcp port ${port}`});
    await until(()=>ui('!document.querySelector(".capture-action").disabled'));
    const bounds = ()=>ui('(()=>{const r=document.querySelector(".capture-action").getBoundingClientRect();return [r.x,r.y,r.width]})()');
    const buttonBefore = await bounds();
    await click('.capture-action');
    await waitForCapture('capturing');
    await until(()=>ui('document.querySelector(".capture-action").textContent.trim()==="停止"'));
    assert.deepEqual(await bounds(),buttonBefore);
    assert.match(await (await fetch('http://127.0.0.1:'+port+'/')).text(), /capture check/);
    await until(async()=>Number((await status()).received)>0);
    await click('.capture-action');
    await waitForCapture('idle');
    const recorded = await status();
    assert.equal(recorded.queueDropped,'0');
    checks.push({scenario:'Npcap capture and stop use one button',packets:recorded.received});
  } finally {
    await new Promise(resolve=>server.close(resolve));
  }

  await load('samples/overview-local-traffic.pcap',1458);
  for (const theme of ['dark','light']) for(const language of ['zh-CN','zh-TW','en']){
    await setPrefs(theme,language,{workbenchMode:'inspect'});
    await until(()=>ui(`document.documentElement.lang===${JSON.stringify(language)}&&document.documentElement.dataset.theme===${JSON.stringify(theme)}`));
    for(const [width,height] of [[900,580],[1024,768],[1440,900]])for(const scale of [1,1.5,2]){
      await main.call('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:scale,mobile:false});
      await until(()=>ui(`innerWidth===${width} && innerHeight===${height}`));
      const layout=await ui(`(()=>{
        const controls=[...document.querySelectorAll('.title button,.toolbar button,.filter-bar button,.filter-bar input,.filter-bar select')];
        return {visible:controls.every(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0&&r.left>=0&&r.right<=innerWidth&&r.bottom<=innerHeight}),
          chartHidden:document.querySelector('.traffic-timeline').hidden, alert:document.querySelector('[role=alert]')?.textContent ?? ''};
      })()`);
      assert.ok(layout.visible&&layout.chartHidden&&!layout.alert,JSON.stringify({width,height,scale,language,theme,layout}));
      assert.ok(await aligned());
      matrix.push({width,height,scale,language,theme});
      if(language==='en'&&theme==='light'&&width===1440&&scale===1)await shot('packets-light');
      if(language==='zh-CN'&&theme==='dark'&&width===900&&scale===1)await shot('packets-compact');
    }
  }
  await main.call('Emulation.clearDeviceMetricsOverride');
  for(const [width,height] of [[900,580],[1024,768],[1440,900]]){
    await resize(width,height);
    await until(()=>ui(`Math.abs(innerWidth-${width})<=1&&Math.abs(innerHeight-${height})<=1`));
    checks.push({scenario:'Native window size',width,height,dpr:await ui('devicePixelRatio')});
  }
  await setPrefs('dark','zh-CN',{workbenchMode:'inspect'},{device:loopback.name,bpf:'tcp port ('});
  await until(async()=> (await main.invoke('preferences')).bpf==='tcp port (');
  await new Promise(resolve=>setTimeout(resolve,400));
  await click('.capture-action');
  await until(()=>ui('!!document.querySelector("[role=alert]")'));
  checks.push('Capture error notification');
  await shot('capture-error');
  const closeError = '.error button';
  await click(closeError);
} catch (error) {
  failure = error.stack ?? String(error);
} finally {
  await main.call('Emulation.clearDeviceMetricsOverride').catch(()=>{});
  main.close();
  await writeFile(path.join(out,'carbon-ui.json'),JSON.stringify({checks,matrix,failure,passed:!failure},null,2));
  console.log(JSON.stringify({checks,matrix:matrix.length,failure},null,2));
}
if(failure)process.exitCode=1;
