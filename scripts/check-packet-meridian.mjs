import assert from "node:assert/strict";
import path from "node:path";
import { createServer } from "node:http";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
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
const setMotion = (value) =>
  main.call("Emulation.setEmulatedMedia", {
    features: [{ name: "prefers-reduced-motion", value }],
  });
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
  await page.evaluate(`(() => {
    const animations = document.getAnimations().filter((animation) =>
      animation.playState === "running" && animation.effect?.getComputedTiming().endTime <= 400
    );
    if (animations.length === 0) return;
    return Promise.race([
      Promise.allSettled(animations.map((animation) => animation.finished)),
      new Promise((resolve) => setTimeout(resolve, 450)),
    ]);
  })()`);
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
  await until(() => visible(".pm-" + route));
  await until(() =>
    ui(
      `document.querySelector('${'.pm-side-nav [href="#' + route + '"]'}')?.getAttribute("aria-current") === "page"`,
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
  await until(() =>
    ui(
      'document.querySelector(".pm-capture .pm-heading-copy p")?.textContent === ' +
        JSON.stringify(path.basename(file)),
    ),
  );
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
  await setMotion("no-preference");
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
  await ui("document.fonts.ready.then(() => true)");
  assert.ok(
    await ui(`(() => {
    const button = document.querySelector(".pm-open-action");
    const icon = button.querySelector("svg").getBoundingClientRect();
    const label = document.createRange();
    label.selectNode([...button.childNodes].find(n => n.nodeType === Node.TEXT_NODE));
    return Math.abs(button.getBoundingClientRect().height - 32) < 0.1 && label.getBoundingClientRect().right <= icon.left - 4;
  })()`),
    "Carbon small button and label/icon spacing",
  );
  assert.equal((await status()).context.sourceId, 0);
  await resize(1440, 900);
  await until(() => ui("innerWidth===1440&&innerHeight===900"));
  await until(() => visible(".empty-workspace"));
  assert.ok(
    await ui(`(() => {
    const title = getComputedStyle(document.querySelector(".pm-capture h1"));
    const body = getComputedStyle(document.body);
    return !document.querySelector(".empty-workspace :is(p, button, svg)") &&
      title.fontSize === "20px" && title.lineHeight === "28px" &&
      body.fontSize === "14px" && body.lineHeight === "20px" &&
      body.fontFamily.includes("IBM Plex Sans");
  })()`),
    "Capture empty state and Carbon type scale",
  );
  await shot("capture-empty");
  const modalFrames = await ui(`(() => {
    const launcher = document.querySelector('button[aria-label="快捷键"]');
    launcher.focus();
    launcher.click();
    return new Promise((resolve) => {
      const frames = [];
      const start = performance.now();
      const sample = () => {
        const modal = document.querySelector(".pm-modal.is-visible");
        if (modal) frames.push(Number(getComputedStyle(modal).opacity));
        if (performance.now() - start < 320) requestAnimationFrame(sample);
        else resolve(frames);
      };
      requestAnimationFrame(sample);
    });
  })()`);
  assert.ok(
    modalFrames.some((opacity) => opacity > 0 && opacity < 1) &&
      modalFrames.at(-1) === 1,
    "Modal opacity transitions through visible intermediate frames " +
      JSON.stringify(modalFrames),
  );
  await until(() => visible('.pm-modal [role="dialog"] dl'));
  assert.ok(
    await ui(
      `!document.querySelector('.pm-modal [role="dialog"] :is(p, .cds--modal-footer)')`,
    ),
  );
  await until(() => visible('.pm-modal [role="dialog"] .cds--modal-close'));
  const exitFrames = await ui(`(() => {
    const close = document.querySelector(".pm-modal .cds--modal-close");
    close.focus();
    close.dispatchEvent(new KeyboardEvent("keydown", {
      key: "Escape", code: "Escape", bubbles: true, cancelable: true
    }));
    return new Promise((resolve) => {
      const frames = [];
      const start = performance.now();
      const sample = () => {
        const modal = document.querySelector(".pm-modal");
        frames.push(modal ? Number(getComputedStyle(modal).opacity) : 0);
        if (modal && performance.now() - start < 320) requestAnimationFrame(sample);
        else resolve(frames);
      };
      requestAnimationFrame(sample);
    });
  })()`);
  assert.ok(
    exitFrames.some((opacity) => opacity > 0 && opacity < 1) &&
      exitFrames.at(-1) === 0,
    "Modal fade-out preserves intermediate frames through dismissal",
  );
  checks.push({
    scenario: "Native modal entrance and exit",
    enterFrames: modalFrames.length,
    exitFrames: exitFrames.length,
  });
  await until(() =>
    ui(`!document.querySelector(".pm-modal.is-visible") &&
    document.activeElement.getAttribute("aria-label") === "快捷键"`),
  );
  assert.ok(
    await ui(`(() => {
    const rules = getComputedStyle(document.documentElement);
    const toMs = (kind) => {
      const time = rules.getPropertyValue("--pm-motion-" + kind).trim();
      return Number.parseFloat(time) * (time.endsWith("ms") ? 1 : 1000);
    };
    return toMs("control") === 70 && toMs("popover") === 110 && toMs("panel") === 150;
  })()`),
    "Carbon productive motion durations",
  );
  await click('button[aria-label="快捷键"]');
  await until(() => visible(".pm-modal .cds--modal-close"));
  await click(".pm-modal .cds--modal-close");
  await until(() => ui('!document.querySelector(".pm-modal.is-visible")'));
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
  assert.ok(
    await ui(`(() => {
    const field = document.querySelector(".pm-inspector .field-row");
    const bytes = getComputedStyle(document.querySelector(".pm-inspector .hex-values"));
    return !!field && !document.querySelector(".pm-inspector .field-help") &&
      bytes.fontSize === "12px" && bytes.fontFamily.includes("IBM Plex Mono");
  })()`),
    "Data typography and compact inspector",
  );
  await shot("capture-light");
  await click(".pm-inspector-title button");
  await until(() => ui('document.activeElement.dataset.packet==="4"'));
  checks.push("Field/bytes tab linkage and packet focus restoration");

  const findSelector = ".find-bar input";
  const submitFind = async (query, isComposing = false) => {
    await setInput(findSelector, query);
    await ui(`document.querySelector(".find-bar input").dispatchEvent(new KeyboardEvent("keydown", {
      key:"Enter", bubbles:true, cancelable:true, isComposing:${isComposing}
    }))`);
  };
  await shortcut("f", 70, 2);
  await until(() => ui('document.activeElement.matches(".find-bar input")'));
  assert.equal(await main.invoke("metrics_mode"), true);
  const ids = await main.request("searchPacketIds", {
    context: info.context,
    selected: null,
  });
  const firstUdp = (
    await main.request("searchPackets", {
      context: info.context,
      ids: ids.slice(0, 32),
      query: { content: "summary", text: "UDP" },
    })
  ).hits[0];
  assert.ok(firstUdp);
  const httpFetch = `(() => {
    const original = window.fetch;
    const pending = new Map();
    const seen = new Set();
    const holds = new Set();
    window.pmFind = {pending, seen, holds, restore: () => { window.fetch = original; }};
    window.fetch = async (resource, options) => {
      const body = String(resource).endsWith("/request") && typeof options?.body === "string" && JSON.parse(options.body);
      const response = await original(resource, options);
      if (body?.action !== "searchPackets" || body.requestId.startsWith("cdp-")) return response;
      const query = body.payload.query.text;
      seen.add(query);
      if (!holds.delete(query)) return response;
      return new Promise((release) => pending.set(query, () => {
        pending.delete(query);
        release(response);
      }));
    };
  })()`;
  await ui(httpFetch);
  const hold = (query) =>
    ui("window.pmFind.holds.add(" + JSON.stringify(query) + "); true");
  const held = (query) =>
    until(() => ui(`window.pmFind.pending.has(${JSON.stringify(query)})`));
  const releaseFind = (query) =>
    ui(`window.pmFind.pending.get(${JSON.stringify(query)})()`);
  const settlePaint = () =>
    ui(
      "new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))",
    );
  try {
    await submitFind("   ");
    await submitFind("UDP", true);
    await settlePaint();
    assert.equal(
      await ui("window.pmFind.seen.size"),
      0,
      "empty and composing searches never invoke the engine",
    );

    const old = "DNS";
    const latest = "UDP";
    await hold(old);
    await submitFind(old);
    await held(old);
    await hold(latest);
    await submitFind(latest);
    await held(latest);
    await releaseFind(latest);
    await until(() => visible(".search-results button"));
    assert.equal(
      (await status()).selectedPacket,
      "4",
      "search keeps prior packet selected",
    );
    await releaseFind(old);
    await settlePaint();
    assert.equal((await status()).selectedPacket, "4");
    await click(".search-results button");
    await until(async () => (await status()).selectedPacket === firstUdp.id);
    await settlePaint();
    await until(() => visible('.search-results [aria-current="true"]'));
    await shortcut("F3", 114);
    await until(() =>
      ui(
        'document.querySelector(".search-navigation span").textContent.startsWith("2 /")',
      ),
    );
    await shortcut("F3", 114, 8);
    await until(() =>
      ui(
        'document.querySelector(".search-navigation span").textContent.startsWith("1 /")',
      ),
    );
    await shot("packet-search-summary");

    await click(".pm-inspector-title button");
    await shortcut("f", 70, 2);
    await until(() => ui('document.activeElement.matches(".find-bar input")'));
    const filtered = "198.51.100.53";
    await hold(filtered);
    await submitFind(filtered);
    await held(filtered);
    await main.request("filter", {
      context: info.context,
      filter: { ...(await status()).filter, expression: "frame.number >= 2" },
    });
    await until(() =>
      ui(
        'document.querySelector(".conditions")?.textContent.includes("frame.number >= 2")',
      ),
    );
    let selectedAfterChange = (await status()).selectedPacket;
    await releaseFind(filtered);
    await settlePaint();
    assert.equal((await status()).selectedPacket, selectedAfterChange);
    await main.request("undo", { context: info.context });
    await until(() =>
      ui(
        '!document.querySelector(".conditions")?.textContent.includes("frame.number >= 2")',
      ),
    );

    const sorted = "DNS";
    await hold(sorted);
    await submitFind(sorted);
    await held(sorted);
    await main.request("sort", {
      context: info.context,
      sort: { column: "id", descending: true },
    });
    await until(() =>
      ui(
        'document.querySelector(".table-head [aria-sort=descending]") && !document.querySelector(".search-status")',
      ),
    );
    selectedAfterChange = (await status()).selectedPacket;
    await releaseFind(sorted);
    await settlePaint();
    assert.equal((await status()).selectedPacket, selectedAfterChange);
    assert.ok(await ui('!document.querySelector(".search-results")'));
    await main.request("sort", {
      context: info.context,
      sort: { column: "id", descending: false },
    });
    await until(() =>
      ui('!!document.querySelector(".table-head [aria-sort=ascending]")'),
    );

    const switched = "127.0.0.1";
    await hold(switched);
    await submitFind(switched);
    await held(switched);
    await setSelect("#capture-source", "0");
    await until(async () => (await status()).context.sourceId === 0);
    await until(() =>
      ui(
        '!document.querySelector(".pm-capture .pm-heading-copy p")?.textContent.includes(".pcap")',
      ),
    );
    selectedAfterChange = (await status()).selectedPacket;
    await releaseFind(switched);
    await settlePaint();
    assert.equal((await status()).selectedPacket, selectedAfterChange);
    await setSelect("#capture-source", "1");
    await until(async () => (await status()).context.sourceId === 1);
    await until(() =>
      ui(
        'document.querySelector(".pm-capture .pm-heading-copy p")?.textContent.includes(".pcap")',
      ),
    );

    const dismissed = "UDP";
    await hold(dismissed);
    await submitFind(dismissed);
    await held(dismissed);
    await shortcut("Escape", 27);
    await until(() => ui('!document.querySelector(".find-bar")'));
    selectedAfterChange = (await status()).selectedPacket;
    await releaseFind(dismissed);
    await settlePaint();
    assert.equal((await status()).selectedPacket, selectedAfterChange);
  } finally {
    await ui("window.pmFind.restore()");
  }
  checks.push(
    "Packet find rejects delayed replies after a newer query, filter and sort changes, a source switch, and Escape",
  );

  await shortcut("f", 70, 2);
  await setSelect('select[aria-label="搜索内容"]', "fields");
  await setSelect('select[aria-label="搜索范围"]', "selected");
  await submitFind("eth.type");
  await until(() => visible(".search-results button"));
  await click(".search-results button");
  await until(() => visible('.field-row[aria-selected="true"]'));
  assert.equal((await status()).selectedPacket, firstUdp.id);
  await shot("packet-search-fields");
  await shortcut("Escape", 27);
  if (await visible(".pm-inspector-title button"))
    await click(".pm-inspector-title button");

  const pcapSeed = await readFile("samples/overview-local-traffic.pcap");
  const frameBytes = Buffer.alloc(4300);
  pcapSeed.copy(frameBytes, 0, 40, 40 + pcapSeed.readUInt32LE(32));
  const signature = Buffer.from("搜索", "utf8");
  signature.copy(frameBytes, 4094);
  const pcap = Buffer.concat([pcapSeed.subarray(0, 40), frameBytes]);
  pcap.writeUInt32LE(frameBytes.length, 32);
  pcap.writeUInt32LE(frameBytes.length, 36);
  const searchFixture = path.join(out, "search-cross-page.pcap");
  await writeFile(searchFixture, pcap);
  await open(searchFixture, 1);
  await shortcut("f", 70, 2);
  await setSelect('select[aria-label="搜索范围"]', "visible");
  await setSelect('select[aria-label="搜索内容"]', "text");
  await submitFind("搜索");
  await until(() => visible(".search-results button"));
  await setSelect('select[aria-label="字节编码"]', "hex");
  await submitFind(signature.toString("hex"));
  await until(() => visible(".search-results button"));
  await click(".search-results button");
  await until(() => visible(".hex-scroll .highlight"));
  assert.equal(
    await ui(
      'document.querySelector(".hex-scroll .highlight").textContent.trim()',
    ),
    "e6 90",
  );
  await button("›", ".bytes-pane .pagination button");
  await until(() =>
    ui(
      'document.querySelector(".hex-scroll .highlight")?.textContent.trim() === "9c e7 b4 a2"',
    ),
  );
  await shot("packet-search-cross-page");
  await shortcut("Escape", 27);
  info = await open("samples/overview-local-traffic.pcap", 1458);
  await until(() =>
    ui(
      'document.querySelector(".pm-capture .pm-heading-copy p")?.textContent === "overview-local-traffic.pcap"',
    ),
  );
  await until(() => visible('[data-packet="4"]'));
  checks.push(
    "Selected packet protocol-field search, UTF-8 and hexadecimal bytes, cross-page highlighting",
  );

  await button("筛选", ".pm-table-actions button");
  await until(() => visible("#filter-ip"));
  assert.equal(
    await ui(
      'getComputedStyle(document.querySelector(".pm-filter-editor")).animationName',
    ),
    "pm-reveal",
  );
  await setMotion("reduce");
  await until(() =>
    ui(`(() => {
    const filter = getComputedStyle(document.querySelector(".pm-filter-editor"));
    return matchMedia("(prefers-reduced-motion: reduce)").matches &&
      parseFloat(filter.animationDuration) === 0;
  })()`),
  );
  await setMotion("no-preference");
  checks.push("Productive motion and system reduced-motion mode");
  await click('button[aria-controls="expression-examples"]');
  await until(() => visible("#expression-examples .compact"));
  await click("#expression-examples .compact");
  assert.equal(
    await ui('document.querySelector("#display-expression").value'),
    "tcp",
  );
  await click('button[aria-controls="expression-examples"]');
  await until(async () => !(await visible("#expression-examples")));
  const typeInto = async (selector, text) => {
    await ui(
      "(() => {const input = document.querySelector(" +
        JSON.stringify(selector) +
        "); input.focus(); input.select();})()",
    );
    await main.call("Input.insertText", { text });
    await ui(
      "new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))",
    );
  };
  await typeInto("#filter-ip", "2001:db8:1234:5678:90ab:cdef:1234:5678");
  await typeInto("#display-expression", "frame.len >= 1");
  assert.equal(
    await ui('document.querySelector("#filter-ip").value'),
    "2001:db8:1234:5678:90ab:cdef:1234:5678",
  );
  assert.equal(
    await ui('document.querySelector("#display-expression").value'),
    "frame.len >= 1",
  );
  await button("应用筛选", ".pm-filter-actions button");
  try {
    await until(() =>
      ui('document.querySelectorAll(".conditions .chip").length===2'),
    );
  } catch (cause) {
    throw new Error(
      "Applied filter " + JSON.stringify((await status()).filter),
      { cause },
    );
  }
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
      'document.querySelector(".overview-summary button.compact")?.textContent.includes("192.0.2.1")',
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
  await until(() =>
    ui(
      '!document.querySelector(".pm-traffic .timeline-editor").dataset.updating',
    ),
  );
  await shot("traffic-tracks-panned");
  await button("适合全部", ".pm-traffic .timeline-head button");
  await until(async () => (await viewport()) === allTime);
  await until(() =>
    ui(
      '!document.querySelector(".pm-traffic .timeline-editor").dataset.updating',
    ),
  );
  await ui(`(() => {
    window.pmFrameSamples = [];
    window.pmCountFrames = true;
    const sample = () => {
      if (!window.pmCountFrames) return;
      const canvas = document.querySelector(".pm-traffic .overview-traffic canvas");
      const layer = document.querySelector(".pm-traffic .timeline-render-layer");
      let ink = false;
      if (canvas?.width && canvas.height && canvas.getClientRects().length) {
        const colors = getComputedStyle(canvas);
        const trace = ["total", "reference", "up", "down"].map((key) => {
          const rgb = colors.getPropertyValue("--traffic-" + key).trim().slice(1);
          return [0, 2, 4].map((at) => Number.parseInt(rgb.slice(at, at + 2), 16));
        });
        const pixel = canvas.getContext("2d").getImageData(0, 0, canvas.width, canvas.height).data;
        for (let i = 0; i < pixel.length; i += 4) {
          if (pixel[i + 3] < 24) continue;
          if (trace.some((c) => c.every((v, channel) => Math.abs(v - pixel[i + channel]) <= 12))) {
            ink = true;
            break;
          }
        }
      }
      window.pmFrameSamples.push({ time: performance.now(), ink, hidden: getComputedStyle(layer).visibility === "hidden" });
      requestAnimationFrame(sample);
    };
    requestAnimationFrame(sample);
  })()`);
  const wheel = (point, deltaX, deltaY, modifiers = 0) =>
    main.call("Input.dispatchMouseEvent", {
      type: "mouseWheel",
      ...point,
      deltaX,
      deltaY,
      modifiers,
    });
  for (let i = 0; i < 9; i++) await wheel(anchor, 0, -120, 2);
  await until(() =>
    ui(`(() => {
    const e = document.querySelector(".pm-traffic .timeline-editor");
    return !e.dataset.updating && BigInt(e.dataset.frameEnd) - BigInt(e.dataset.frameStart) < 9000000000n;
  })()`),
  );
  // Jump to the far end while the zoomed region is small; no overlap with the old frame.
  const nav = ".pm-traffic .timeline-navigation-rail input";
  await ui(`document.querySelector(${JSON.stringify(nav)}).focus()`);
  await shortcut("End", 35);
  await until(() =>
    ui(`(() => {
    const e = document.querySelector(".pm-traffic .timeline-editor");
    return !e.dataset.updating && BigInt(e.dataset.frameEnd) >= 1700000089000000000n;
  })()`),
  );
  const dragAnchor = await ui(`(() => {
    const r = document.querySelector(".pm-traffic .timeline-surface").getBoundingClientRect();
    return {x: Math.round(r.left + r.width * .48), y: Math.round(r.top + r.height * .34)};
  })()`);
  const mouse = (type, point, modifiers, pressed) =>
    main.call("Input.dispatchMouseEvent", {
      type,
      ...point,
      modifiers,
      button: type === "mouseMoved" ? "none" : "left",
      buttons: pressed ? 1 : 0,
      clickCount: type === "mouseMoved" ? 0 : 1,
    });
  const committedStart = () =>
    ui(
      'document.querySelector(".pm-traffic .timeline-editor").dataset.frameStart',
    );
  await ui("window.pmDragStarted = performance.now()");
  const startBeforeDrag = await committedStart();
  const spanBeforeDrag = await ui(`(() => {
    const panel = document.querySelector(".pm-traffic .timeline-editor");
    return String(BigInt(panel.dataset.frameEnd) - BigInt(panel.dataset.frameStart));
  })()`);
  const dragWidth = await ui(
    'document.querySelector(".pm-traffic .timeline-surface").clientWidth',
  );
  const expectedStart = String(
    BigInt(startBeforeDrag) +
      (BigInt(spanBeforeDrag) *
        BigInt(Math.round((-184 / dragWidth) * 1_000_000))) /
        1_000_000n,
  );

  await mouse("mousePressed", dragAnchor, 8, true);
  for (let offset = 10; offset <= 140; offset += 10) {
    await mouse(
      "mouseMoved",
      { ...dragAnchor, x: dragAnchor.x + offset },
      8,
      true,
    );
    await wait(6);
  }
  await ui("window.pmReleased = performance.now()");
  await mouse(
    "mouseReleased",
    { ...dragAnchor, x: dragAnchor.x + 184 },
    8,
    false,
  );
  const settleMs = await ui(`new Promise((resolve) => {
    const sample = () => {
      const panel = document.querySelector(".pm-traffic .timeline-editor");
      if (!panel.dataset.updating && panel.dataset.frameStart === ${JSON.stringify(expectedStart)})
        resolve(performance.now() - window.pmReleased);
      else if (performance.now() - window.pmReleased > 2000) resolve(null);
      else requestAnimationFrame(sample);
    };
    requestAnimationFrame(sample);
  })`);
  assert.ok(settleMs !== null, "mouse pan commits its final viewport");
  assert.equal(await committedStart(), expectedStart);
  const dragTiming = await ui(
    "({start: window.pmDragStarted, end: window.pmReleased})",
  );
  await shot("traffic-deep-zoom");
  const frames = await ui(`(() => {
    window.pmCountFrames = false;
    return window.pmFrameSamples;
  })()`);
  assert.ok(
    frames.length >= 3 && frames.every((f) => f.ink && !f.hidden),
    JSON.stringify(frames),
  );
  checks.push({
    scenario:
      "Real WebView deep zoom and nonoverlapping pan retain plotted data in every sampled frame",
    frames: frames.length,
  });
  const dragFrames = frames.filter(
    (frame) => frame.time >= dragTiming.start && frame.time <= dragTiming.end,
  );
  assert.ok(dragFrames.length >= 2, "mouse pan produced several frames");
  const intervals = dragFrames
    .slice(1)
    .map((frame, i) => frame.time - dragFrames[i].time)
    .sort((a, b) => a - b);
  checks.push({
    scenario: "Native mouse pan release and frame intervals",
    releaseToViewportMs: settleMs,
    frameIntervalP95Ms: intervals[Math.floor(intervals.length * 0.95)],
    maxFrameIntervalMs: intervals.at(-1),
  });
  await setMotion("reduce");
  try {
    const ruler = await ui(`(() => {
      const r = document.querySelector(".pm-traffic .time-ruler").getBoundingClientRect();
      return {x: Math.round(r.left + r.width * .2), y: Math.round(r.top + r.height * .45)};
    })()`);
    const timecode = () =>
      ui('document.querySelector(".pm-traffic .timecode").title');
    await mouse("mousePressed", ruler, 0, true);
    const initialTimecode = await timecode();
    const cancelState = await ui(`(() => {
      const node = document.querySelector(".pm-traffic .time-ruler");
      const mouseId = [1, 2, 3, 4, 5].find((id) => node.hasPointerCapture(id));
      if (mouseId === undefined) return false;
      node.dispatchEvent(new PointerEvent("pointermove", { bubbles:true, pointerId:mouseId, clientX:${ruler.x + 80} }));
      node.dispatchEvent(new PointerEvent("pointercancel", { bubbles:true, pointerId:mouseId }));
      return true;
    })()`);
    assert.ok(cancelState, "ruler held native pointer capture");
    await mouse("mouseReleased", { ...ruler, x: ruler.x + 100 }, 0, false);
    await settlePaint();
    assert.equal(
      await timecode(),
      initialTimecode,
      "cancel clears the unpainted ruler position",
    );
    await mouse("mousePressed", ruler, 0, true);
    await mouse("mouseMoved", { ...ruler, x: ruler.x + 55 }, 0, true);
    await mouse("mouseReleased", { ...ruler, x: ruler.x + 115 }, 0, false);
    await until(async () => (await timecode()) !== initialTimecode);
    assert.ok(
      BigInt((await timecode()).split(" ")[0]) >
        BigInt(initialTimecode.split(" ")[0]),
    );
  } finally {
    await setMotion("no-preference");
  }
  checks.push("Native ruler release, cancellation and reduced motion");
  await button("适合全部", ".pm-traffic .timeline-head button");
  await until(() =>
    ui(
      '!document.querySelector(".pm-traffic .timeline-editor").dataset.updating',
    ),
  );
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
  await button("运行性能", ".pm-traffic .overview-tabs button");
  await until(() => visible(".pm-traffic .overview-performance canvas"));
  const runtimeMetric = '.pm-traffic select[aria-label="时间轴指标"]';
  await setSelect(runtimeMetric, "memory");
  const runtimeInfo = await status();
  await until(async () => {
    const { performance } = await main.request("overview", {
      context: runtimeInfo.context,
      withPerformance: true,
      performanceMetric: "memory",
    });
    return (
      performance?.samples.filter((sample) => sample.privateMib != null)
        .length >= 3
    );
  }, 15000);
  await until(() =>
    ui(`(() => {
      const canvas = document.querySelector(".pm-traffic .overview-performance canvas");
      const editor = document.querySelector(".pm-traffic .timeline-editor");
      if (!canvas || editor.dataset.updating) return false;
      const color = getComputedStyle(canvas).getPropertyValue("--cds-link-primary").trim().slice(1);
      const rgb = [0, 2, 4].map((index) => Number.parseInt(color.slice(index, index + 2), 16));
      const pixels = canvas.getContext("2d").getImageData(0, 0, canvas.width, canvas.height).data;
      let ink = 0;
      for (let i = 0; i < pixels.length; i += 4) {
        if (pixels[i + 3] > 80 && rgb.every((v, j) => Math.abs(v - pixels[i + j]) <= 12)) {
          if (++ink >= 40) return true;
        }
      }
      return false;
    })()`),
  );
  await shot("traffic-performance");
  await setSelect(runtimeMetric, "latency");
  await until(() =>
    ui(
      '!document.querySelector(".pm-traffic .timeline-editor").dataset.updating',
    ),
  );
  checks.push(
    "Runtime performance plot draws a continuous trace after metric changes and repeated updates",
  );
  await button("协议轨道", ".pm-traffic .overview-tabs button");
  await until(() => visible(".pm-traffic .track-label"));
  await click(".pm-traffic .timeline-head button.cds--overflow-menu");
  await until(() =>
    ui(
      '!![...document.querySelectorAll("[role=menuitem]")].find(n => n.textContent.includes("回放速度"))',
    ),
  );
  assert.ok(
    await ui(
      '[...document.querySelectorAll("[role=menuitem]")].some(n => n.textContent.includes("保存总览"))',
    ),
  );
  await shortcut("Escape", 27);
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
    assert.ok(
      await ui(`(() => {
      const status = document.querySelector(".pm-sessions .analysis-status");
      return status?.tagName === "DIV" && status.textContent.trim() &&
        status.querySelector(".status-dot") && !status.querySelector("button") &&
        !document.querySelector(".pm-sessions .pm-heading-copy p") &&
        document.querySelector(".pm-sessions .session-state").textContent === "已建立";
    })()`),
      "Inline session status without explanatory controls",
    );
    const beforeStream = await main.invoke("analysis_view", {
      panel: "tcp",
      offset: 0,
      count: 1,
      selected: null,
      events: false,
    });
    await main.request("bind", {
      panel: "tcp",
      binding: {
        context: beforeStream.binding.context,
        conversationId: null,
        packetId: null,
      },
    });
    await button("流字节", ".pm-sessions .tab-buttons button");
    await until(() =>
      ui(
        'document.querySelector(".pm-sessions .stream-empty")?.textContent.trim() === "选择 TCP 会话"',
      ),
    );
    await shot("stream-no-session");
    await ui(`(() => {
      const original = window.fetch;
      window.pmStream = { release: null, restore: () => { window.fetch = original; } };
      window.fetch = async (resource, options) => {
        const body = String(resource).endsWith("/request") && typeof options?.body === "string" && JSON.parse(options.body);
        const response = await original(resource, options);
        if (body?.action !== "streamBytes" || body.requestId.startsWith("cdp-") || body.payload.direction !== 0 || window.pmStream.release) return response;
        return new Promise((release) => { window.pmStream.release = () => release(response); });
      };
    })()`);
    try {
      await click("[data-session]");
      await until(() => ui("!!window.pmStream.release"));
      await setSelect('.pm-sessions select[aria-label="流方向"]', "1");
      const analysis = await main.invoke("analysis_view", {
        panel: "tcp",
        offset: 0,
        count: 1,
        selected: null,
        events: false,
      });
      const expectedDirection = await main.request("streamBytes", {
        binding: analysis.binding,
        direction: 1,
        offset: 0,
      });
      assert.equal(expectedDirection.availability.state, "ready");
      if (expectedDirection.page.total) {
        const first = expectedDirection.page.bytes
          .slice(0, 6)
          .map((b) => b.toString(16).padStart(2, "0"))
          .join(" ");
        await until(() =>
          ui(
            'document.querySelector(".pm-sessions .hex-values")?.textContent.trim().startsWith(' +
              JSON.stringify(first) +
              ")",
          ),
        );
        await ui("window.pmStream.release()");
        await wait(100);
        assert.ok(
          await ui(
            'document.querySelector(".pm-sessions .hex-values")?.textContent.trim().startsWith(' +
              JSON.stringify(first) +
              ")",
          ),
        );
      } else {
        await until(() =>
          ui(
            'document.querySelector(".pm-sessions .stream-empty")?.textContent.trim() === "此方向无负载"',
          ),
        );
        await ui("window.pmStream.release()");
        await wait(100);
        assert.ok(
          await ui('!!document.querySelector(".pm-sessions .stream-empty")'),
        );
      }
      assert.ok(await ui('!document.querySelector(".pm-error")'));
      await shot("stream-bytes-ready");
    } finally {
      await ui("window.pmStream.restore()");
    }
    await button("消息页", ".pm-sessions .tab-buttons button");
    await until(() => visible("[data-message]"));
    checks.push(
      "Stream bytes wait inline for selection and reject an earlier direction response",
    );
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
          for (const route of ["capture", "traffic", "sessions", "files"]) {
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
            if (route === "capture") {
              await shortcut("f", 70, 2);
              const searchGeometry = await ui(`(() => {
                const form = document.querySelector(".search-controls");
                const nav = document.querySelector(".pm-wide .pm-side-nav");
                return {
                  fits: !!form && [...form.elements].every((node) => {
                    const r = node.getBoundingClientRect();
                    return r.width > 0 && r.right <= innerWidth + 1 && r.left >= 0;
                  }),
                  sidebar: nav?.getBoundingClientRect().width ?? null,
                  row: nav?.querySelector("a")?.getBoundingClientRect().height ?? null,
                };
              })()`);
              assert.ok(
                searchGeometry.fits,
                JSON.stringify({
                  language,
                  theme,
                  width,
                  height,
                  scale,
                  searchGeometry,
                }),
              );
              if (searchGeometry.sidebar !== null) {
                assert.equal(searchGeometry.sidebar, 192);
                assert.equal(searchGeometry.row, 32);
              }
              if (
                width === 900 &&
                scale === 2 &&
                language === "en" &&
                theme === "dark"
              )
                await shot("packet-search-compact");
              await shortcut("Escape", 27);
            }
            if (
              route === "files" &&
              language === "en" &&
              theme === "dark" &&
              width === 900 &&
              scale === 2
            )
              await shot("files-compact-en");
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
    await go("traffic");
    const traffic = await ui(`(() => {
      const panel = document.querySelector(".pm-traffic");
      const plot = panel.querySelector(".timeline-lanes").getBoundingClientRect();
      const locate = [...panel.querySelectorAll(".timeline-controls button")].find(b => b.textContent.includes("查看") || b.textContent.includes("View") || b.textContent.includes("檢視"));
      const b = locate?.getBoundingClientRect();
      return plot.width >= 180 && plot.height >= 76 && (!b || (b.right <= innerWidth + 2 && b.top >= 0));
    })()`);
    assert.ok(traffic, "timeline fits the native content zoom");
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
  // Replay a split HTTP request around ordinary frames, then compare its recording byte for byte.
  const makeTcpFrame = (source, destination, seq, ack, flags, payload = "") => {
    const frame = Buffer.alloc(54 + Buffer.byteLength(payload));
    frame.writeUInt16BE(0x0800, 12);
    frame[14] = 0x45;
    frame.writeUInt16BE(frame.length - 14, 16);
    frame[22] = 64;
    frame[23] = 6;
    Buffer.from([
      192,
      0,
      2,
      source === 80 ? 2 : 1,
      192,
      0,
      2,
      source === 80 ? 1 : 2,
    ]).copy(frame, 26);
    frame.writeUInt16BE(source, 34);
    frame.writeUInt16BE(destination, 36);
    frame.writeUInt32BE(seq, 38);
    frame.writeUInt32BE(ack, 42);
    frame[46] = 0x50;
    frame[47] = flags;
    frame.writeUInt16BE(65535, 48);
    frame.write(payload, 54);
    return frame;
  };
  const splitPrefix = "GET /split HTTP/1.1\r\nHost: split.test\r\n";
  const firstPart = makeTcpFrame(50000, 80, 100, 500, 24, splitPrefix);
  const secondPart = makeTcpFrame(
    50000,
    80,
    100 + splitPrefix.length,
    500,
    24,
    "\r\n",
  );
  const unknown = makeTcpFrame(50001, 80, 800, 900, 24, "GET /pending");
  const syn = makeTcpFrame(50000, 80, 99, 0, 2);
  const synAck = makeTcpFrame(80, 50000, 499, 100, 18);
  const padding = Buffer.alloc(42);
  padding.writeUInt16BE(0x0800, 12);
  padding[14] = 0x45;
  padding.writeUInt16BE(28, 16);
  padding[22] = 64;
  padding[23] = 17;
  Buffer.from([192, 0, 2, 1, 192, 0, 2, 2]).copy(padding, 26);
  padding.writeUInt16BE(4500, 34);
  padding.writeUInt16BE(4500, 36);
  padding.writeUInt16BE(8, 38);
  const recordingFrames = [
    syn,
    synAck,
    makeTcpFrame(50000, 80, 100, 500, 16),
    firstPart,
    ...Array.from({ length: 320 }, () => padding),
    secondPart,
    unknown,
    ...Array.from({ length: 500 }, () => padding),
  ];
  const splitCapture = path.join(out, "recording-split-http.pcap");
  await writeFile(
    splitCapture,
    Buffer.concat([
      pcapSeed.subarray(0, 24),
      ...recordingFrames.flatMap((frame, index) => {
        const header = Buffer.alloc(16);
        header.writeUInt32LE(1700000000, 0);
        header.writeUInt32LE(index * 1000, 4);
        header.writeUInt32LE(frame.length, 8);
        header.writeUInt32LE(frame.length, 12);
        return [header, frame];
      }),
    ]),
  );
  await go("capture");
  await ui(
    'document.querySelector(".pm-side-nav [data-tool=recording]").focus()',
  );
  await click(".pm-side-nav [data-tool=recording]");
  await until(() => visible(".pm-modal select"));
  await setSelect(".pm-modal select", "matching");
  await until(
    async () =>
      (await main.invoke("preferences")).recording.mode === "matching",
  );
  await click(".pm-modal .cds--modal-close");
  await until(() => ui('!document.querySelector(".pm-modal.is-visible")'));
  await until(() => ui('document.activeElement.dataset.tool === "recording"'));
  const beforeRecording = (await status()).context;
  const criterion = 'tcp.flags.syn or http.host == "split.test"';
  await main.request("filter", {
    context: beforeRecording,
    filter: { ...(await status()).filter, expression: criterion },
  });
  const matchOutput = path.join(out, "filtered-recording");
  await mkdir(matchOutput, { recursive: true });
  await main.request("benchmarkReplay", {
    path: splitCapture,
    recording: {
      mode: "matching",
      directory: matchOutput,
      prefix: "matches",
      format: "pcapng",
      segmentMib: 1,
      maximumFiles: 16,
    },
  });
  await until(async () => (await status()).recording.filtered?.pending > 0);
  const duringRecording = await status();
  await main.request("filter", {
    context: duringRecording.context,
    filter: { ...duringRecording.filter, expression: "udp" },
  });
  await until(async () => {
    const state = await status();
    return (
      state.filter.expression === "udp" &&
      state.recording.filtered?.criteria.expression === criterion
    );
  });
  await shot("filtered-recording-running");
  await until(async () => {
    const state = await status();
    return state.captureState === "idle" && !state.recording.active;
  }, 6000);
  const afterRecording = (await status()).recording;
  assert.equal(afterRecording.error, "");
  assert.equal(afterRecording.filtered.pending, 0);
  assert.equal(afterRecording.files.length, 1);
  assert.equal(afterRecording.filtered.undetermined, 1);
  const written = await readFile(afterRecording.files[0]);
  const contents = [];
  for (let block = 0; block < written.length;) {
    const type = written.readUInt32LE(block);
    const size = written.readUInt32LE(block + 4);
    assert.ok(size >= 12 && size <= written.length - block);
    if (type === 6) {
      const capturedLength = written.readUInt32LE(block + 20);
      contents.push(written.subarray(block + 28, block + 28 + capturedLength));
    }
    block += size;
  }
  assert.deepEqual(contents, [syn, synAck, firstPart, secondPart]);
  checks.push({
    scenario: "Filtered PCAPNG records late HTTP facts in capture order",
    written: contents.length,
    pending: afterRecording.filtered.pending,
    undetermined: afterRecording.filtered.undetermined,
  });

  await writeFile(
    path.join(matchOutput, "unfinished.pcapng.partial"),
    "partial",
  );
  await mkdir(path.join(matchOutput, "subfolder.pcapng"), { recursive: true });
  const settingsForFiles = await main.invoke("preferences");
  await main.invoke("save_preferences", {
    value: {
      ...settingsForFiles,
      recording: { ...settingsForFiles.recording, directory: matchOutput },
    },
  });
  const finalized = path.basename(afterRecording.files[0]);
  const recordingButton =
    '.pm-file-group[aria-labelledby="pm-file-directory-title"] .pm-file-open';
  const recentButton =
    '.pm-file-group[aria-labelledby="pm-file-recent-title"] .pm-file-open';
  const rowFor = (selector, name) =>
    ui(
      "[...document.querySelectorAll(" +
        JSON.stringify(selector) +
        ")].some(n => n.firstElementChild.textContent === " +
        JSON.stringify(name) +
        ")",
    );
  const clickRow = (selector, name) =>
    ui(
      "[...document.querySelectorAll(" +
        JSON.stringify(selector) +
        ")].find(n => n.firstElementChild.textContent === " +
        JSON.stringify(name) +
        ").click()",
    );
  await go("files");
  await until(() => rowFor(recordingButton, finalized));
  assert.equal(
    await ui(
      "document.querySelectorAll(" +
        JSON.stringify(recordingButton) +
        ").length",
    ),
    1,
  );
  await shot("files-recording-directory");
  await clickRow(recordingButton, finalized);
  await until(
    async () => (await status()).sourcePath === afterRecording.files[0],
  );
  await until(() => visible(".pm-capture"));
  await go("files");
  await until(() => rowFor(recentButton, finalized));
  const movedRecording = path.join(matchOutput, "moved-" + finalized);
  await rename(afterRecording.files[0], movedRecording);
  const beforeMissing = (await status()).context;
  await clickRow(recentButton, finalized);
  await until(() => visible(".pm-files .pm-file-error"));
  assert.deepEqual((await status()).context, beforeMissing);
  assert.ok(await visible(".pm-files"));
  await click(
    '.pm-file-group[aria-labelledby="pm-file-directory-title"] header button',
  );
  await until(() => rowFor(recordingButton, path.basename(movedRecording)));
  await ui(`[...document.querySelectorAll('.pm-file-group[aria-labelledby="pm-file-recent-title"] .pm-file-row')].find(
    (row) => row.querySelector('.pm-file-open span').textContent === ${JSON.stringify(finalized)}
  ).querySelector('button:not(.pm-file-open)').click()`);
  await until(async () => !(await rowFor(recentButton, finalized)));
  assert.ok((await readFile(movedRecording)).length > 24);
  await resize(900, 580);
  await until(() => visible(".pm-menu-toggle"));
  await click(".pm-menu-toggle");
  await click(".pm-side-nav [data-tool=diagnostics]");
  await until(() => visible(".pm-modal .cds--modal-close"));
  await click(".pm-modal .cds--modal-close");
  await until(() => ui('document.activeElement.matches(".pm-menu-toggle")'));
  await resize(1440, 900);
  await go("capture");
  checks.push(
    "File workspace reopens finalized recordings, handles missing entries, refreshes and restores drawer focus",
  );

  await open(splitCapture, recordingFrames.length);
  await go("sessions");
  await button("分析当前来源", ".pm-sessions .analysis-source button");
  await until(() =>
    ui('document.querySelectorAll(".pm-sessions [data-session]").length >= 2'),
  );
  const targetSessions = await ui(
    '[...document.querySelectorAll(".pm-sessions [data-session]")].slice(0, 2).map(row => row.dataset.session)',
  );
  await ui(`(() => {
    const original = window.fetch;
    window.pmBind = { calls: [], release: null, restore: () => { window.fetch = original; } };
    window.fetch = async (resource, options) => {
      const body = String(resource).endsWith("/request") && typeof options?.body === "string" && JSON.parse(options.body);
      const response = await original(resource, options);
      if (body?.action !== "bind" || body.requestId.startsWith("cdp-")) return response;
      window.pmBind.calls.push(body.payload.binding.conversationId);
      if (window.pmBind.release) return response;
      return new Promise((release) => { window.pmBind.release = () => release(response); });
    };
  })()`);
  try {
    const pickSession = (session) =>
      click('.pm-sessions [data-session="' + session + '"]');
    await pickSession(targetSessions[0]);
    await until(() => ui("!!window.pmBind.release"));
    await pickSession(targetSessions[1]);
    await pickSession(targetSessions[0]);
    await pickSession(targetSessions[1]);
    await ui("window.pmBind.release()");
    await until(async () => {
      const analysis = await main.invoke("analysis_view", {
        panel: "tcp",
        offset: 0,
        count: 1,
        events: false,
      });
      return analysis.binding.conversationId === targetSessions[1];
    });
    assert.deepEqual(await ui("window.pmBind.calls"), targetSessions);
  } finally {
    await ui("window.pmBind.restore()");
  }
  await go("capture");
  checks.push(
    "While a TCP bind reply is held, only the latest queued selection is sent",
  );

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
  await main.request("benchmarkReplay", { path: longCapture });
  await until(async () => Number((await status()).received) >= 30);
  await shortcut("f", 70, 2);
  await setSelect('select[aria-label="搜索内容"]', "summary");
  await submitFind("UDP");
  await until(() => visible(".search-results button"));
  await until(
    () => ui('document.querySelector(".search-results button").disabled'),
    15000,
  );
  assert.ok(
    await ui(
      'document.querySelector(".search-results button").textContent.includes("报文已淘汰")',
    ),
  );
  await shortcut("Escape", 27);
  await until(async () => (await status()).captureState === "idle", 6000);
  checks.push("Search result rows mark packets evicted during live replay");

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
