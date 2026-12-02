import { targets, connect, until } from './tauri-cdp.mjs';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import assert from 'node:assert/strict';
const out = path.resolve(process.argv[2]), duration = Number(process.argv[3] ?? 52) * 1000;
await mkdir(out, { recursive: true });
const pages = [], actions = [];
let failure;
const wait = ms => new Promise(r => setTimeout(r, ms));
try {
  await until(async () => { try { return (await targets()).length >= 3; } catch { return false; } }, 20000);
  const all = await targets();
  const main = await connect(all.find(t => !new URL(t.url).searchParams.has('panel'))); pages.push(main);
  const app = await connect(all.find(t => new URL(t.url).searchParams.get('panel') === 'application')); pages.push(app);
  const info = await main.invoke('view_info');
  const prefs = await main.invoke('preferences');
  await main.invoke('save_preferences', { value: { ...prefs, language: 'zh-CN', theme: 'dark', layoutV1: { workbenchMode: 'timeline', timelineHeight: 280, docks: { tcp: 'float', application: 'float' } } } });
  for (const panel of ['tcp', 'application']) await main.request('bind', { panel, binding: { context: info.context, packetId: '4', conversationId: null } });
  await until(() => app.evaluate('document.querySelectorAll("[data-message]").length>=2'), 20000);
  const start = Date.now(); let count = 0;
  while (Date.now() - start < duration) {
    const action = count % 6;
    if (action === 0) {
      await app.evaluate('(()=>{const rows=[...document.querySelectorAll("[data-message]")];if(!rows.length)throw Error("No messages to select");rows.at(-1).click()})()');
      actions.push({ action: 'message', elapsedMs: Date.now() - start });
    } else if (action === 1) {
      await app.evaluate('(()=>{const node=document.querySelector(".field-row[tabindex]");if(!node)throw Error("No field to select");node.click()})()');
      await until(() => app.evaluate('!!document.querySelector(".field-row.selected")'));
      actions.push({ action: 'field', elapsedMs: Date.now() - start });
    } else if (action === 2) {
      await main.evaluate('(()=>{const node=document.querySelector("[aria-label=放大时间轴]");if(!node||node.disabled)throw Error("Timeline zoom unavailable");node.click()})()');
      actions.push({ action: 'timeline_zoom', elapsedMs: Date.now() - start });
    } else if (action === 3) {
      await main.evaluate('(()=>{const node=[...document.querySelectorAll("button")].find(b=>b.textContent==="适合全部");if(!node||node.disabled)throw Error("Timeline fit unavailable");node.click()})()');
      actions.push({ action: 'timeline_fit', elapsedMs: Date.now() - start });
    } else if (action === 4) {
      await app.evaluate('(()=>{const node=[...document.querySelectorAll("button")].find(b=>b.textContent.includes("字段说明"));if(!node)throw Error("Field help unavailable");node.click()})()');
      actions.push({ action: 'field_help', elapsedMs: Date.now() - start });
    } else {
      const metrics = await main.request('statistics', { context: info.context });
      assert.equal(metrics.packets, '10000');
      actions.push({ action: 'full_retained_statistics', elapsedMs: Date.now() - start });
    }
    count++; await wait(1250);
  }
  assert.ok(actions.length >= 6);
  assert.ok(await app.evaluate('!!document.querySelector("[data-message][aria-selected=true]")'));
} catch (error) { failure = error.stack || String(error); }
finally {
  pages.forEach(p => p.close());
  const result = { passed: !failure, actions, failure: failure ?? null };
  await writeFile(path.join(out, 'interactions.json'), JSON.stringify(result, null, 2));
  console.log(JSON.stringify(result, null, 2));
}
if (failure) process.exitCode = 1;
