import assert from "node:assert/strict";
import path from "node:path";
import { createServer } from "node:http";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { connect, targets, until } from "./tauri-cdp.mjs";

const out = path.resolve(process.argv[2]);
const port = Number(process.argv[3]) || 9250;
const checks = [],
  matrix = [];
await mkdir(out, { recursive: true });
await until(async () => {
  try {
    return (await targets(port)).length > 0;
  } catch {
    return false;
  }
}, 20000);
const main = await connect(
  (await targets(port)).find(
    (target) => !new URL(target.url).searchParams.has("panel"),
  ),
);
const ui = (expression) => main.evaluate(expression);
const status = () => main.invoke("view_info");
const click = (selector) =>
  ui(`document.querySelector(${JSON.stringify(selector)}).click()`);
const visible = (selector) =>
  ui(
    `!!document.querySelector(${JSON.stringify(selector)})?.getClientRects().length`,
  );
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const resize = (width, height) =>
  main.invoke("plugin:window|set_size", {
    label: "main",
    value: { Logical: { width, height } },
  });
const button = (label, selector = "button") =>
  ui(
    `[...document.querySelectorAll(${JSON.stringify(selector)})].find(b=>!b.disabled&&b.getClientRects().length&&b.textContent.trim()===${JSON.stringify(label)}).click()`,
  );
const shot = async (name, page = main) => {
  const result = await page.call("Page.captureScreenshot", { format: "png" });
  await writeFile(
    path.join(out, name + ".png"),
    Buffer.from(result.data, "base64"),
  );
};
const go = async (route) => {
  if (
    (await visible(".pm-menu-toggle")) &&
    !(await ui(
      'document.querySelector(".pm-menu-toggle").getAttribute("aria-expanded")==="true"',
    ))
  ) {
    await click(".pm-menu-toggle");
  }
  await click('.pm-side-nav [href="#' + route + '"]');
  await until(() =>
    visible(
      route === "capture"
        ? ".pm-capture"
        : route === "traffic"
          ? ".pm-traffic"
          : ".pm-sessions",
    ),
  );
};
const open = async (file, packetCount) => {
  const before = (await status()).context;
  await main.request("open", { path: path.resolve(file) });
  await until(async () => {
    const state = await status();
    return (
      !state.task.opening &&
      state.context.sourceId === 1 &&
      (before.sourceId !== 1 ||
        before.dataGeneration !== state.context.dataGeneration) &&
      (packetCount === undefined || state.received === String(packetCount))
    );
  });
  return status();
};
const exportFile = async (file, format) => {
  const state = await status();
  await main.request("export", {
    context: state.context,
    path: file,
    format,
    visibleOnly: false,
  });
  await until(async () => {
    try {
      return (
        !(await status()).task.exporting && (await readFile(file)).length > 24
      );
    } catch {
      return false;
    }
  });
};
const setInput = async (selector, value) => {
  await ui(
    `(()=>{const input=document.querySelector(${JSON.stringify(selector)}); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(input,${JSON.stringify(value)}); input.dispatchEvent(new Event('input',{bubbles:true}));})()`,
  );
};
const setSelect = async (selector, value) =>
  ui(
    `(()=>{const input=document.querySelector(${JSON.stringify(selector)});input.value=${JSON.stringify(value)};input.dispatchEvent(new Event('change',{bubbles:true}));})()`,
  );
const shortcut = async (key, code, modifiers = 0) => {
  await main.call("Input.dispatchKeyEvent", {
    type: "keyDown",
    key,
    windowsVirtualKeyCode: code,
    modifiers,
  });
  await main.call("Input.dispatchKeyEvent", {
    type: "keyUp",
    key,
    windowsVirtualKeyCode: code,
    modifiers,
  });
};
let failure;
try {
  await until(() =>
    ui(
      '!!window.__TAURI_INTERNALS__?.invoke && !!document.querySelector(".pm-header")',
    ),
  );
  const prefs = await main.invoke("preferences");
  assert.equal(prefs.theme, "light");
  assert.equal(
    await ui(
      'getComputedStyle(document.querySelector(".pm-header")).backgroundColor',
    ),
    "rgb(22, 22, 22)",
  );
  assert.ok(await visible(".pm-capture .cds--css-grid"));
  assert.ok(
    await ui(`(() => {
    const button = document.querySelector(".pm-open-action");
    const icon = button.querySelector("svg").getBoundingClientRect();
    const label = document.createRange();
    label.selectNode([...button.childNodes].find(n => n.nodeType === Node.TEXT_NODE));
    return button.getBoundingClientRect().height === 32 && label.getBoundingClientRect().right <= icon.left - 4;
  })()`),
    "Carbon small button and label/icon spacing",
  );
  assert.equal((await status()).context.sourceId, 0);
  await resize(1440, 900);
  await until(() => ui("innerWidth===1440&&innerHeight===900"));
  await until(() => visible(".empty-workspace"));
  await shot("capture-empty");
  checks.push("Capture startup and branded shell");

  let info = await open("samples/overview-local-traffic.pcap", 1458);
  await until(() => visible('[data-packet="4"]'));
  await click('[data-packet="4"]');
  await until(() => visible(".pm-inspector .field-row"));
  assert.equal((await status()).selectedPacket, "4");
  await click(".pm-inspector .field-row[tabindex]");
  if (await visible(".pm-inspector [role=tab]"))
    await button("原始字节", ".pm-inspector [role=tab]");
  await until(() => visible(".pm-inspector .hex-scroll .hex-values"));
  await until(() => visible(".pm-inspector .highlight"));
  if (await visible(".pm-inspector [role=tab]"))
    await button("字段", ".pm-inspector [role=tab]");
  await shot("capture-light");
  await click(".pm-inspector-title button");
  await until(() => ui('document.activeElement.dataset.packet==="4"'));
  checks.push("Field/bytes tab linkage and packet focus restoration");

  await button("筛选", ".pm-table-actions button");
  await until(() => visible("#filter-ip"));
  await setInput("#filter-ip", "2001:db8:1234:5678:90ab:cdef:1234:5678");
  await setInput("#display-expression", "frame.len >= 1");
  await button("应用筛选", ".pm-filter-actions button");
  await until(() =>
    ui('document.querySelectorAll(".conditions .chip").length===2'),
  );
  assert.equal((await status()).total, 0);
  await shortcut("z", 90, 2);
  await until(() => visible('[data-packet="4"]'));
  assert.equal((await status()).total, 1458);
  checks.push("Grouped display filters, removable conditions, and undo");

  for (const format of ["pcap", "pcapng"]) {
    const file = path.join(out, "roundtrip." + format);
    await exportFile(file, format);
    info = await open(file, 1458);
  }
  checks.push("Classic PCAP and PCAPNG round trips");

  await go("traffic");
  await until(() => visible(".pm-traffic .track-label"));
  assert.ok(
    await ui(`(() => {
    const switcher = document.querySelector(".overview-tabs");
    const time = document.querySelector(".timecode");
    const bounds = switcher.getBoundingClientRect();
    const lastButton = switcher.lastElementChild.getBoundingClientRect();
    return bounds.height === 32 && bounds.right >= lastButton.right - 1 &&
      (!time.getClientRects().length || lastButton.right < time.getBoundingClientRect().left);
  })()`),
    "Carbon content switcher size and alignment",
  );
  await main.request("overviewReference", {
    context: info.context,
    reference: { label: "Demo", addresses: ["192.0.2.1"], macs: [] },
  });
  await until(() =>
    ui(
      'document.querySelector(".overview-summary button")?.textContent.includes("192.0.2.1")',
    ),
  );
  const totals = (await main.request("overview", { context: info.context }))
    .overview.full;
  assert.deepEqual(
    totals.directions.slice(0, 2).map((d) => d.packets),
    ["891", "567"],
  );
  await until(() => visible(".pm-traffic .track-label"));
  await shot("traffic-tracks-full");
  const anchor = await ui(`(() => {
    const r = document.querySelector('.pm-traffic .timeline-lanes').getBoundingClientRect();
    return {x: Math.round(r.left + r.width * .3), y: Math.round(r.top + 18)};
  })()`);
  const viewport = () =>
    ui(
      `document.querySelector('.pm-traffic .timeline-navigation-rail input').getAttribute('aria-valuetext')`,
    );
  const allTime = await viewport();
  await main.call("Input.dispatchMouseEvent", {
    type: "mouseWheel",
    ...anchor,
    deltaX: 0,
    deltaY: -120,
    modifiers: 2,
  });
  await until(async () => (await viewport()) !== allTime);
  const zoomedTime = await viewport();
  await main.call("Input.dispatchMouseEvent", {
    type: "mouseWheel",
    ...anchor,
    deltaX: 90,
    deltaY: 0,
  });
  await until(async () => (await viewport()) !== zoomedTime);
  await until(() =>
    ui(
      `document.querySelector(".pm-traffic .timeline-render-layer").style.transform === ""`,
    ),
  );
  await shot("traffic-tracks-panned");
  await button("适合全部", ".pm-traffic .timeline-head button");
  await until(async () => (await viewport()) === allTime);
  checks.push(
    "Protocol tracks default; native WebView wheel pinch, horizontal pan, fit all",
  );
  await until(() => visible(".pm-traffic .timeline-aggregate-plot canvas"));
  for (const style of ["line", "area", "bars"]) {
    await setSelect(".traffic-chart-style", style);
    await until(() =>
      visible('.overview-traffic[data-chart-style="' + style + '"]'),
    );
    await shot("traffic-" + style);
  }
  const picker = ".pm-traffic .application-picker";
  if (!(await visible(picker)))
    await click(".pm-traffic .application-picker-toggle");
  const originalTotal = (await status()).total;
  await click(picker + ' button[aria-label="仅选此项 HTTP/2"]');
  await until(() =>
    ui(`!document.querySelector(".pm-traffic .track-label") &&
    /0$/.test(document.querySelector(".pm-traffic .overview-window-count")?.textContent)`),
  );
  await button("查看对应报文", ".timeline-controls button");
  await until(() => visible(".pm-traffic .timeline-status"));
  assert.equal(
    await ui(
      'document.querySelector(".pm-traffic .timeline-status").textContent',
    ),
    "此范围内没有可定位的报文",
  );
  assert.equal(
    (await status()).total,
    originalTotal,
    "preview leaves the packet list unchanged",
  );
  await shot("traffic-no-matches");
  await click(picker + ' button[aria-label="仅选此项 DNS"]');
  await until(() =>
    ui(`(() => {
    const count = document.querySelector(".pm-traffic .overview-window-count b");
    const lane = document.querySelector(".pm-traffic .track-label");
    return Number(count?.textContent.replaceAll(",", "")) > 0 &&
      count.textContent.replaceAll(",", "") === lane?.lastElementChild.textContent;
  })()`),
  );
  assert.ok(
    !(await visible(".pm-traffic .timeline-status")),
    "new preview clears the previous lookup message",
  );
  await shot("traffic-dns-preview");
  const lane = await ui(`(() => {
    const canvas = document.querySelector(".pm-traffic .timeline-render-layer > canvas");
    const rect = canvas.getBoundingClientRect();
    return { left: rect.left, width: rect.width, y: Math.ceil(rect.top + 10) };
  })()`);
  const dnsSelection = { protocols: ["dns"] };
  const dns = await main.request("overview", {
    context: info.context,
    tracks: true,
    selection: dnsSelection,
    bins: Math.min(512, Math.max(64, Math.floor(lane.width / 3))),
  });
  const dnsLane = dns.lanes.find((row) => row.protocol === "UDP");
  const bin = dnsLane.counts.findIndex((n, i) => i > 4 && n > 0);
  assert.ok(bin >= 0, "DNS fixture has a populated protocol bucket");
  const lo = BigInt(dns.viewStartNs);
  const span = BigInt(dns.viewEndNs) - lo;
  const divisions = BigInt(dns.bins);
  const startNs = String(
    lo + (BigInt(bin) * span + divisions - 1n) / divisions,
  );
  const endNs = String(
    bin === dns.bins - 1
      ? lo + span
      : lo + (BigInt(bin + 1) * span + divisions - 1n) / divisions - 1n,
  );
  const x = Math.round(lane.left + (lane.width * (bin + 0.5)) / dns.bins);
  await main.call("Input.dispatchMouseEvent", {
    type: "mouseMoved",
    x,
    y: lane.y,
  });
  await until(() =>
    ui(
      `document.querySelector(".pm-traffic .timeline-tooltip")?.textContent.includes("UDP")`,
    ),
  );
  for (const type of ["mousePressed", "mouseReleased"])
    await main.call("Input.dispatchMouseEvent", {
      type,
      button: "left",
      clickCount: 1,
      x,
      y: lane.y,
    });
  await until(async () => {
    const packetId = (await status()).selectedPacket;
    return (
      packetId &&
      Boolean(
        await main.request("seekTraffic", {
          context: info.context,
          selection: dnsSelection,
          track: "UDP",
          packetId,
          timestampNs: startNs,
          range: { startNs, endNs },
        }),
      )
    );
  });

  await button("查看对应报文", ".timeline-controls button");
  try {
    await until(() => visible(".pm-capture .pm-inspector"));
  } catch (error) {
    const state = await ui(`({
      notice: document.querySelector(".pm-traffic .timeline-status")?.textContent,
      active: document.querySelector(".pm-page:not([hidden]) .pm-page-title")?.textContent,
      viewport: document.querySelector(".pm-traffic .timeline-navigation-rail input")?.getAttribute("aria-valuetext"),
      count: document.querySelector(".pm-traffic .overview-window-count")?.textContent,
    })`);
    throw new Error(
      JSON.stringify({ state, packet: (await status()).selectedPacket }),
      { cause: error },
    );
  }
  assert.ok((await status()).selectedPacket);
  checks.push(
    "Shared traffic summary and protocol tracks: three styles and source-bound time-to-packet navigation",
  );

  const located = await status();
  const packet = await main.invoke("packet_details", {
    context: located.context,
    id: located.selectedPacket,
  });
  assert.equal(packet.id, located.selectedPacket);
  const frame = await main.invoke("packet_bytes", {
    context: located.context,
    id: located.selectedPacket,
    offset: 0,
  });
  const bytes = frame.bytes;
  assert.equal(bytes[23], 17, "located IPv4 frame is UDP");
  assert.ok(
    bytes[34] * 256 + bytes[35] === 53 || bytes[36] * 256 + bytes[37] === 53,
    "located packet is from the DNS preview",
  );
  checks.push(
    "Application preview synchronizes chart, track counts and packet lookup; empty preview stays on Traffic",
  );
  await go("traffic");
  await button("全部", picker + " button");
  await go("capture");

  // Allow the UI's debounced chart preference to persist before the independent import.
  await until(
    async () =>
      (await main.invoke("preferences")).layoutV1?.trafficChartStyle === "bars",
  );
  const legacy = path.join(out, "legacy-settings.json");
  const previous = {
    ...prefs,
    theme: "dark",
    language: "en",
    bpf: "ip",
    layoutV1: { columns: [1, 2, 3], workbenchMode: "overview" },
  };
  const legacyText = JSON.stringify(previous);
  await writeFile(legacy, legacyText);
  const imported = await main.invoke("import_preferences", { path: legacy });
  assert.equal(imported.language, "en");
  assert.equal(imported.bpf, "ip");
  assert.equal(imported.layoutV1.columns, undefined);
  assert.equal(await readFile(legacy, "utf8"), legacyText);
  checks.push("Read-only legacy preferences import");

  const captureDevice = (await main.invoke("interfaces")).find((i) =>
    i.name.toLowerCase().includes("loopback"),
  );
  assert.ok(captureDevice, "Npcap loopback interface required");
  const server = createServer((_, response) =>
    response.end("Packet Meridian local HTTP"),
  );
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    await main.invoke("save_preferences", {
      value: {
        ...prefs,
        device: captureDevice.name,
        bpf: "tcp port " + server.address().port,
      },
    });
    await go("capture");
    await until(() =>
      ui('!document.querySelector(".pm-capture-action").disabled'),
    );
    await click(".pm-capture-action");
    await until(async () => (await status()).captureState === "capturing");
    await (
      await fetch("http://127.0.0.1:" + server.address().port + "/")
    ).text();
    await until(async () => Number((await status()).received) >= 5);
    await until(() =>
      ui(
        'document.querySelector(".pm-capture-action").textContent.trim()==="停止"',
      ),
    );
    await click(".pm-capture-action");
    await until(async () => (await status()).captureState === "idle");
    info = await status();
    assert.equal(info.queueDropped, "0");
    const count = Number(info.received);
    checks.push({
      scenario: "Native Npcap loopback capture and safe stop",
      packets: count,
    });
    const file = path.join(out, "http-loopback.pcapng");
    await exportFile(file, "pcapng");
    info = await open(file, count);
    await go("sessions");
    await until(() => visible(".pm-sessions .analysis-source button"));
    const priorAnalysis = await main.invoke("analysis_view", {
      panel: "tcp",
      offset: 0,
      count: 1,
      selected: null,
      events: false,
    });
    if (priorAnalysis.binding.context.sourceId !== info.context.sourceId) {
      assert.equal(priorAnalysis.canLocate, false);
      checks.push(
        "Source switch disables locating a packet in the previous capture",
      );
    }
    await button("分析当前来源", ".pm-sessions .analysis-source button");
    await until(async () => {
      const analysis = await main.invoke("analysis_view", {
        panel: "tcp",
        offset: 0,
        count: 1,
        selected: null,
        events: false,
      });
      return (
        analysis.canLocate &&
        analysis.binding.context.sourceId === info.context.sourceId &&
        analysis.binding.context.dataGeneration === info.context.dataGeneration
      );
    });
    await until(
      async () =>
        (await visible("[data-session]")) &&
        ui(
          'document.querySelector(".pm-sessions .analysis-source .source")?.title==="http-loopback.pcapng"',
        ),
    );
    await click("[data-session]");
    await until(() => visible("[data-message]"));
    await shot("sessions");
    await button("独立窗口", ".pm-sessions button");
    await until(async () =>
      (await targets(port)).some(
        (t) => new URL(t.url).searchParams.get("panel") === "tcp",
      ),
    );
    const floating = await connect(
      (await targets(port)).find(
        (t) => new URL(t.url).searchParams.get("panel") === "tcp",
      ),
    );
    try {
      await until(() =>
        floating.evaluate('!!document.querySelector("[data-message]")'),
      );
      await shot("sessions-floating", floating);
      await go("capture");
      await floating.evaluate(
        'document.querySelector("[title=在会话页打开]").click()',
      );
      await until(() => visible(".pm-sessions"));
      await until(
        async () =>
          !(await floating.invoke("plugin:window|is_visible", {
            label: "tcp",
          })),
      );
    } finally {
      floating.close();
    }
    const locate = await ui(
      `[...document.querySelectorAll('.pm-sessions button')].some(b=>b.textContent.trim()==='定位'&&!b.disabled)`,
    );
    if (!locate) await click("[data-message]");
    await until(() =>
      ui(
        `[...document.querySelectorAll('.pm-sessions button')].some(b=>b.textContent.trim()==='定位'&&!b.disabled)`,
      ),
    );
    await button("在总览中查看", ".pm-sessions .analysis-actions button");
    try {
      await until(() => visible(".pm-traffic"));
    } catch (error) {
      const state = await ui(`({
        notice: document.querySelector(".pm-sessions .panel-notice")?.textContent,
        status: document.querySelector("footer")?.textContent,
        page: document.querySelector(".pm-page:not([hidden]) .pm-page-title")?.textContent,
      })`);
      throw new Error("Message to traffic: " + JSON.stringify(state), {
        cause: error,
      });
    }
    await until(() => visible(".pm-traffic .overview-summary"));
    await go("sessions");
    await until(() =>
      ui(
        `[...document.querySelectorAll('.pm-sessions button')].some(b=>b.textContent.trim()==='定位'&&!b.disabled)`,
      ),
    );
    await button("定位", ".pm-sessions button");
    await until(() => visible(".pm-capture .pm-inspector"));
    checks.push(
      "Native TCP session, floating window, and reverse navigation to traffic and packet",
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }

  await go("traffic");
  if ((await ui("document.documentElement.lang")) === "zh-CN")
    await button("协议轨道", ".pm-traffic .overview-tabs button");
  for (const language of ["zh-CN", "zh-TW", "en"])
    for (const theme of ["light", "dark"]) {
      await main.invoke("save_preferences", {
        value: { ...prefs, language, theme },
      });
      await until(() =>
        ui(
          `document.documentElement.lang===${JSON.stringify(language)}&&document.documentElement.dataset.theme===${JSON.stringify(theme)}`,
        ),
      );
      for (const [width, height] of [
        [900, 580],
        [1024, 768],
        [1440, 900],
      ])
        for (const scale of [1, 1.5, 2]) {
          await main.call("Emulation.setDeviceMetricsOverride", {
            width,
            height,
            deviceScaleFactor: scale,
            mobile: false,
          });
          await wait(80);
          for (const route of ["capture", "traffic", "sessions"]) {
            await go(route);
            const result = await ui(`(()=>{
          const controls=[...document.querySelectorAll('.pm-header button,.pm-page:not([hidden]) .pm-view-heading button')];
          const bounds=document.querySelector('.pm-page:not([hidden])').getBoundingClientRect();
          return {width:innerWidth,height:innerHeight,visible:controls.filter(n=>n.getClientRects().length).every(n=>{const r=n.getBoundingClientRect();return r.left>=0&&r.right<=innerWidth+1&&r.bottom<=innerHeight}),
            contentHeight:bounds.height,alert:document.querySelector('.pm-error')?.textContent??''};
        })()`);
            assert.ok(
              result.visible && result.contentHeight > 100 && !result.alert,
              JSON.stringify({ language, theme, route, scale, result }),
            );
            matrix.push({ language, theme, width, height, scale, route });
          }
          if (
            width === 900 &&
            scale === 1 &&
            language === "zh-CN" &&
            theme === "dark"
          ) {
            await go("capture");
            await shot("capture-compact");
            await go("traffic");
            await shot("traffic-compact");
          }
        }
    }
  await main.call("Emulation.clearDeviceMetricsOverride");
  for (const [width, height] of [
    [900, 580],
    [1024, 768],
    [1440, 900],
  ]) {
    await resize(width, height);
    await until(() =>
      ui(
        `Math.abs(innerWidth-${width})<=1&&Math.abs(innerHeight-${height})<=1`,
      ),
    );
    checks.push({
      scenario: "Native geometry",
      width,
      height,
      dpr: await ui("devicePixelRatio"),
    });
  }
  for (const scale of [1, 1.5, 2]) {
    await main.invoke("plugin:webview|set_webview_zoom", {
      label: "main",
      value: scale,
    });
    await until(() => ui(`Math.abs(innerWidth - ${1440 / scale}) <= 2`));
    await go("capture");
    assert.ok(await visible(".pm-capture-action"));
    checks.push({
      scenario: "Native WebView content zoom",
      scale,
      width: await ui("innerWidth"),
      height: await ui("innerHeight"),
    });
  }
  await main.invoke("plugin:webview|set_webview_zoom", {
    label: "main",
    value: 1,
  });
  await until(() => ui("innerWidth === 1440"));
  await main.invoke("save_preferences", {
    value: { ...prefs, language: "zh-CN", theme: "dark" },
  });
  await until(() => ui("document.documentElement.lang === 'zh-CN'"));
  // Stretch a local fixture across enough time and packets to exercise the rolling cache.
  const seed = await readFile("samples/overview-local-traffic.pcap");
  const size = seed.readUInt32LE(32);
  const frameSeed = seed.subarray(24, 40 + size);
  const totalFrames = 11500;
  const history = Buffer.alloc(24 + frameSeed.length * totalFrames);
  seed.copy(history, 0, 0, 24);
  for (let i = 0; i < totalFrames; i++) {
    const at = 24 + i * frameSeed.length;
    frameSeed.copy(history, at);
    history.writeUInt32LE(1700000000 + Math.floor(i / 50), at);
    history.writeUInt32LE((i % 50) * 20000, at + 4);
  }
  const longCapture = path.join(out, "traffic-history.pcap");
  await writeFile(longCapture, history);
  const longInfo = await open(longCapture, totalFrames);
  await go("traffic");
  await until(() => visible('.pm-traffic [data-coverage="mixed"]'));
  await shot("traffic-cache-coverage");
  const point = await ui(`(() => {
    const r = document.querySelector(".pm-traffic .timeline-lanes").getBoundingClientRect();
    return { x: Math.ceil(r.left + 2), y: Math.ceil(r.top + 32) };
  })()`);
  for (let i = 0; i < 6; i++)
    await main.call("Input.dispatchMouseEvent", {
      type: "mouseWheel",
      ...point,
      deltaX: 0,
      deltaY: -120,
      modifiers: 2,
    });
  await until(() => visible('.pm-traffic [data-coverage="history"]'));
  await until(() => visible(".pm-traffic .timeline-bucket-note"));
  assert.ok(await visible(".pm-traffic .timeline-retained-mark"));
  await until(() =>
    ui(
      '!document.querySelector(".pm-traffic .track-label") && !document.querySelector(".pm-traffic .timeline-render-layer").style.transform',
    ),
  );
  assert.ok(
    await ui(
      `[...document.querySelectorAll(".pm-traffic .timeline-bottom button")].some(b=>b.textContent.trim()==="打开录制文件")`,
    ),
  );
  await shot("traffic-history-only");
  const index = await main.request("overview", {
    context: longInfo.context,
    navigation: true,
    tracks: true,
    startNs: "1700000000000000000",
    endNs: "1700000002500000000",
  });
  assert.equal(index.overview.full.packets, String(totalFrames));
  assert.equal(
    index.overview.navigation.reduce((sum, b) => sum + Number(b.packets), 0),
    totalFrames,
  );
  assert.equal(index.overview.partialHistory, true);
  checks.push(
    "Offline 11,500-frame fixture: full navigator includes evicted frames and historic zoom shows coverage and bucketed edges",
  );
} catch (error) {
  failure = error.stack ?? String(error);
} finally {
  await main.call("Emulation.clearDeviceMetricsOverride").catch(() => {});
  await main
    .invoke("plugin:webview|set_webview_zoom", { label: "main", value: 1 })
    .catch(() => {});
  main.close();
  await writeFile(
    path.join(out, "native-ui.json"),
    JSON.stringify({ checks, matrix, failure, passed: !failure }, null, 2),
  );
  console.log(
    JSON.stringify({ checks, matrix: matrix.length, failure }, null, 2),
  );
}
if (failure) process.exitCode = 1;
