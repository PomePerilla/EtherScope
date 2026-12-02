// Owned, isolated --ui-test preview only. Exercises real Tauri IPC and embedded assets.
import { targets, connect, until } from './tauri-cdp.mjs';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import assert from 'node:assert/strict';
const out = path.resolve(process.argv[2] ?? 'output/evidence/3.0.0-preview.1/ae-workbench');
await mkdir(out, { recursive: true });
await until(async () => { try { return (await targets()).some(t => !new URL(t.url).searchParams.has('panel')); } catch { return false; } }, 20000);
const main = await connect((await targets()).find(t => !new URL(t.url).searchParams.has('panel')));
await until(()=>main.evaluate('!!window.__TAURI_INTERNALS__?.invoke && !!document.querySelector(".toolbar")'));
const scenarios = [], matrix = [];
const wait = ms => new Promise(r => setTimeout(r, ms));
const click = selector => main.evaluate(`document.querySelector(${JSON.stringify(selector)}).click()`);
const button = text => main.evaluate(`[...document.querySelectorAll('button')].find(b=>b.textContent.trim()===${JSON.stringify(text)}).click()`);
const shot = async name => {
  const image = await main.call('Page.captureScreenshot', { format: 'png' });
  await writeFile(path.join(out, name + '.png'), Buffer.from(image.data, 'base64'));
};
let preferences, failure;
const emptyFilter = { addresses: { mac: '', ip: '', macDirection: 'either', ipDirection: 'either', protocol: '', icmpType: null, conversation: null }, expression: '', timeRange: null };
async function open(capture) {
  await main.request('open', { path: path.resolve(capture) });
  await until(async () => !(await main.invoke('view_info')).task.opening);
  await until(() => main.evaluate('document.querySelectorAll("[data-packet]").length>0'));
  return main.invoke('view_info');
}
async function ruler(ratio) {
  const rect = await main.evaluate('(()=>{const r=document.querySelector(".time-ruler").getBoundingClientRect();return {x:r.x,y:r.y,w:r.width,h:r.height}})()');
  const x = rect.x + rect.w * ratio, y = rect.y + rect.h / 2;
  await main.call('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 });
  await main.call('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 });
  await wait(300);
}
try {
  preferences = await main.invoke('preferences');
  await main.evaluate('document.querySelector(".modal > .section-title button")?.click()');
  await main.invoke('save_preferences', { value: { ...preferences, theme: 'dark', language: 'zh-CN', filter: emptyFilter, layoutV1: { workbenchMode: 'timeline', timelineHeight: 330 } } });
  let info = await open('samples/synthetic-protocols.pcap');
  await main.request('filter', { context: info.context, filter: emptyFilter });
  await button('协议轨道');
  await until(() => main.evaluate('document.querySelectorAll(".track-label").length===6'));
  const timeline = await main.request('timeline', { context: info.context, bins: 128 });
  assert.equal(timeline.lanes.reduce((n, l) => n + l.counts.reduce((a, b) => a + b, 0), 0), 12);
  await shot('01-timeline-dark');
  scenarios.push({ name: 'real_protocol_tracks', passed: true, packets: 12, protocols: timeline.lanes.length });
  const clock = await main.evaluate('document.querySelector("[data-cell=timestampNs]").textContent');
  assert.match(clock, /^\d{2}:\d{2}:\d{2}\.\d{3}$/);
  await main.evaluate('document.querySelector("[data-packet=\\"11\\"] [data-cell=source]").dispatchEvent(new MouseEvent("contextmenu",{bubbles:true,clientX:160,clientY:260}))');
  await until(() => main.evaluate(`[...document.querySelectorAll('[role=menuitem]')].some(b=>b.textContent==='源地址 · 作为唯一筛选')`));
  await main.evaluate(`[...document.querySelectorAll('[role=menuitem]')].find(b=>b.textContent==='源地址 · 作为唯一筛选').click()`);
  await until(async () => (await main.invoke('view_info')).filter.expression.startsWith('eth.src'));
  assert.ok((await main.invoke('view_info')).total > 0);
  await click('[aria-label="筛选操作"]');
  await until(()=>main.evaluate(`[...document.querySelectorAll('[role=menuitem]')].some(b=>b.textContent==='撤回筛选'&&!b.disabled)`));
  await main.evaluate(`[...document.querySelectorAll('[role=menuitem]')].find(b=>b.textContent==='撤回筛选').click()`);
  await until(async () => !(await main.invoke('view_info')).filter.expression);
  scenarios.push({ name: 'readable_clock_and_mac_context_filter', passed: true, clock });
  await ruler(.6);
  info = await main.invoke('view_info');
  assert.ok(['7', '8'].includes(info.selectedPacket));
  assert.equal(info.follow, false);
  await click('[aria-label="标记当前报文"]');
  await until(() => main.evaluate('document.querySelectorAll(".time-marker").length===1'));
  scenarios.push({ name: 'ruler_locates_packet_and_marker', passed: true, id: info.selectedPacket });
  const combined = { ...emptyFilter, addresses: { ...emptyFilter.addresses, protocol: 'ICMP' }, expression: 'frame.len >= 38' };
  await main.request('filter', { context: info.context, filter: combined });
  await wait(250);
  await ruler(.2); await button('[ 入点');
  await ruler(.8); await button('出点 ]');
  await button('筛选选区');
  await until(async () => Boolean((await main.invoke('view_info')).filter.timeRange));
  info = await main.invoke('view_info');
  assert.equal(info.filter.addresses.protocol, 'ICMP');
  assert.equal(info.filter.expression, combined.expression);
  const rows = await main.invoke('packet_rows', { context: info.context, offset: 0, count: 512 });
  for (const row of rows.rows) {
    assert.equal(row.protocol, 'ICMP');
    assert.ok(BigInt(row.timestampNs) >= BigInt(info.filter.timeRange.startNs));
    assert.ok(BigInt(row.timestampNs) <= BigInt(info.filter.timeRange.endNs));
  }
  await shot('02-work-area-and-filter');
  await click('[aria-label="筛选操作"]');
  await until(()=>main.evaluate(`[...document.querySelectorAll('[role=menuitem]')].some(b=>b.textContent==='撤回筛选'&&!b.disabled)`));
  await main.evaluate(`[...document.querySelectorAll('[role=menuitem]')].find(b=>b.textContent==='撤回筛选').click()`);
  await until(async () => !(await main.invoke('view_info')).filter.timeRange);
  assert.equal((await main.invoke('view_info')).filter.addresses.protocol, 'ICMP');
  scenarios.push({ name: 'work_area_and_combination_undo', passed: true, filtered: rows.total });
  await main.request('filter', { context: info.context, filter: emptyFilter });
  await wait(250);
  await click('[aria-label="放大时间轴"]');
  await wait(350);
  assert.ok(Number(await main.evaluate('document.querySelector(".timeline-zoom").value')) > 0);
  await button('适合全部');
  await wait(350);
  assert.equal(Number(await main.evaluate('document.querySelector(".timeline-zoom").value')), 0);
  await ruler(.1);
  await click('[aria-label="回放定位"]');
  await wait(350);
  assert.ok((await main.invoke('view_info')).selectedPacket);
  await main.evaluate('document.querySelector("[aria-label=暂停回放]")?.click()');
  scenarios.push({ name: 'zoom_fit_and_playback', passed: true });
  const oldContext = info.context;
  info = await open('output/evidence/3.0.0-preview.1/native-capture/captured.pcapng');
  await until(() => main.evaluate('document.querySelectorAll(".time-marker").length===0'));
  let staleRejected = false;
  try { await main.request('seekTime', { context: oldContext, timestampNs: timeline.firstNs }); } catch { staleRejected = true; }
  assert.ok(staleRejected);
  await main.call('Input.dispatchKeyEvent',{type:'keyDown',key:'k',code:'KeyK',windowsVirtualKeyCode:75,modifiers:2});
  await main.call('Input.dispatchKeyEvent',{type:'keyUp',key:'k',code:'KeyK',windowsVirtualKeyCode:75,modifiers:2});
  await until(() => main.evaluate('!!document.querySelector(".command-palette")'));
  await shot('03-command-palette');
  await main.call('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
  await main.call('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
  await until(() => main.evaluate('!document.querySelector("[role=dialog]")'));
  await main.evaluate(`[...document.querySelectorAll('nav button')].find(b=>b.textContent.includes('分析')).click()`);
  await until(() => main.evaluate(`[...document.querySelectorAll('[role=menuitem]')].some(b=>b.textContent==='应用分析')`));
  await main.evaluate(`[...document.querySelectorAll('[role=menuitem]')].find(b=>b.textContent==='应用分析').click()`);
  await until(() => main.evaluate('document.querySelectorAll("[data-message]").length>=2'));
  await shot('04-analysis-workbench');
  const secondKey = await main.evaluate('(()=>{const rows=document.querySelectorAll("[data-message]");rows[1].click();return rows[1].dataset.message})()');
  await click('[aria-label="独立窗口"]');
  await until(async () => (await targets()).some(t => new URL(t.url).searchParams.get('panel') === 'application'));
  const auxiliary = await connect((await targets()).find(t => new URL(t.url).searchParams.get('panel') === 'application'));
  try {
    await until(() => auxiliary.evaluate('document.querySelectorAll("[data-message]").length>=2'));
    assert.equal(await auxiliary.evaluate('document.querySelector("[data-message][aria-selected=true]")?.dataset.message'), secondKey);
    scenarios.push({ name: 'native_float_preserves_second_message', passed: true, key: secondKey });
    await auxiliary.evaluate('document.querySelector("[aria-label=右侧停靠]").click()');
    await until(() => main.evaluate('document.querySelectorAll("[data-message]").length>=2'));
    assert.equal(await main.evaluate('document.querySelector("[data-message][aria-selected=true]")?.dataset.message'), secondKey);
    const firstKey = await main.evaluate('(()=>{const row=document.querySelector("[data-message]");row.click();return row.dataset.message})()');
    await click('[aria-label="独立窗口"]');
    await until(async () => (await auxiliary.evaluate('document.querySelector("[data-message][aria-selected=true]")?.dataset.message')) === firstKey);
    await auxiliary.evaluate('document.querySelector("[aria-label=底部停靠]").click()');
    await wait(700);
    assert.equal(await main.evaluate('!!document.querySelector(".dock-title")'), false);
    await main.call('Emulation.setDeviceMetricsOverride', { width:1440,height:1100,deviceScaleFactor:1,mobile:false });
    await until(() => main.evaluate('!!document.querySelector(".workspace.dock-bottom .dock-title")'));
    assert.ok(await main.evaluate('document.querySelector(".central").getBoundingClientRect().height>=398'));
    await until(() => main.evaluate('document.querySelectorAll("[data-message]").length>=2'));
    await main.evaluate('document.querySelectorAll("[data-message]")[1].click()');
    await main.call('Emulation.clearDeviceMetricsOverride');
    await until(() => main.evaluate('!document.querySelector(".dock-title")'));
    await until(async () => (await auxiliary.evaluate('document.querySelector("[data-message][aria-selected=true]")?.dataset.message')) === secondKey);
    scenarios.push({ name: 'repeated_dock_float_and_bottom_space_guard', passed: true, centralMinimum:398 });
  } finally { auxiliary.close(); }
  await main.invoke('save_preferences', { value: { ...preferences, theme: 'dark', language: 'zh-CN', filter: emptyFilter, layoutV1: { workbenchMode: 'timeline', timelineHeight: 280 } } });
  await main.invoke('set_panel_visibility', { kind: 'application', visible: false });
  // Emulation varies the content viewport and raster density, not the monitor DPI.
  for (const language of ['zh-CN', 'zh-TW', 'en']) for (const theme of ['dark', 'light']) {
    await main.invoke('save_preferences', { value: { ...preferences, theme, language, filter: emptyFilter, layoutV1: { workbenchMode: 'timeline', timelineHeight: 280 } } });
    await until(() => main.evaluate(`document.documentElement.lang===${JSON.stringify(language)}&&document.documentElement.dataset.theme===${JSON.stringify(theme)}`));
    for (const [width, height] of [[900, 580], [1024, 768], [1440, 900]]) for (const scale of [1, 1.5, 2]) {
      await main.call('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile: false });
      await wait(130);
      const geometry = await main.evaluate(`(()=>{
        const rect=e=>{const r=e.getBoundingClientRect();return {x:r.x,y:r.y,w:r.width,h:r.height}};
        const buttons=[...document.querySelectorAll('.title button')].map(rect);
        const toolbar=[...document.querySelectorAll('.toolbar > button')].map(rect);
        const overlap=buttons.some((a,i)=>buttons.slice(i+1).some(b=>Math.min(a.x+a.w,b.x+b.w)-Math.max(a.x,b.x)>1&&Math.min(a.y+a.h,b.y+b.h)-Math.max(a.y,b.y)>1));
        return {width:innerWidth,height:innerHeight,dpr:devicePixelRatio,titleOverlap:overlap,coreVisible:toolbar.every(r=>r.x>=-1&&r.x+r.w<=innerWidth+1&&r.y>=0&&r.y+r.h<=innerHeight),timelineHeight:document.querySelector('[data-timeline]')?.clientHeight,unexpectedDialog:!!document.querySelector('[role=dialog]'),alert:document.querySelector('[role=alert]')?.textContent??''};
      })()`);
      matrix.push({ language, theme, width, height, rasterScale: scale, ...geometry, passed: !geometry.titleOverlap && geometry.coreVisible && !geometry.alert && !geometry.unexpectedDialog });
      if (language === 'en' && theme === 'light' && width === 1440 && scale === 1) await shot('05-light-english');
      if (language === 'zh-CN' && theme === 'dark' && width === 900 && scale === 1) await shot('06-compact-900x580');
    }
  }
  assert.ok(matrix.every(c => c.passed), JSON.stringify(matrix.filter(c => !c.passed)));
  scenarios.push({ name: 'content_viewport_and_raster_matrix', passed: true, cases: matrix.length, scope: 'CDP content viewport and raster-density emulation; actual monitor DPI unchanged' });
  await main.call('Emulation.clearDeviceMetricsOverride');
  const nativeSizes = [];
  for (const [width, height] of [[900, 580], [1024, 768], [1440, 900]]) {
    await main.invoke('plugin:window|set_size', { label: 'main', value: { Logical: { width, height } } });
    await until(() => main.evaluate(`Math.abs(innerWidth-${width})<=1&&Math.abs(innerHeight-${height})<=1`));
    nativeSizes.push({ width, height, dpr: await main.evaluate('devicePixelRatio') });
  }
  scenarios.push({ name: 'native_window_sizes', passed: true, cases: nativeSizes, scope: 'Current single monitor DPI; no OS DPI change' });
} catch (error) { failure = error.stack || String(error); }
finally {
  await main.call('Emulation.clearDeviceMetricsOverride').catch(() => {});
  if (preferences) await main.invoke('save_preferences', { value: preferences }).catch(() => {});
  main.close();
  const result = { kind: 'owned_native_tauri_timeline_ui', passed: !failure, scenarios, matrix, failure: failure ?? null };
  await writeFile(path.join(out, 'timeline-ui.json'), JSON.stringify(result, null, 2));
  console.log(JSON.stringify({ passed: result.passed, scenarios, failedMatrix: matrix.filter(c => !c.passed), failure }, null, 2));
}
if (failure) process.exitCode = 1;
