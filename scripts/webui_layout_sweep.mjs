#!/usr/bin/env node
// Walks every route of a running WebUI at four widths in headless Chrome and reports
// what a reader would trip over: sideways scroll, controls with no accessible name,
// Japanese text, page errors, SVG text lying over other SVG text or over the side of its box, and, from 375 px up,
// SVG text drawn smaller than 8 px, curves of a chart that differ in nothing but their colour, a value that touches
// its label, and an arrow whose tip is in a box and not on its side. Checklist rows 4.2.5, 4.2.6, 4.2.7, 4.2.8b, 4.2.13, 4.6.18b and 4.8.9. Needs Node 22 or later (for its WebSocket)
// and a Chrome.
//
//   node scripts/webui_layout_sweep.mjs https://demo.example [--routes /a,/b] [--widths 320,1280] [--smallest 8] [--font "DejaVu Sans"] [--ignore-marks] [--no-sandbox]
//
// --font draws every text in one installed font (Linux, through fontconfig). The pages ship no font, so a
// figure has to hold its words in whatever the reader has; DejaVu Sans is the widest of the common ones.
// --ignore-marks leaves dashes and points out of the comparison of curves, so that the check must fail: CI proves with it
// that charts were there to be compared. Without a backend, the topology is answered from the backend's source and /vpn with a reading.
//
// It only reads: no control is pressed, except the selects that change a figure (/protocol-lab's network, /e2e's
// way of the key), walked so that overlap is measured on each, the tabs of a page's own view
// switch (`/`, `/ca`, `/tls` and `/qkd-protocols`), so
// that each view is measured and not only the one a bare address shows, and the Step of /cv-qkd's run and of
// /bb84's, pressed once so that the run's figure is measured before its first step and
// with a step's numbers in it (a block or a round is computed in the browser; nothing
// is sent). It opens what a page folds away (details), which it measures as well. Exit status 1 if anything is found.
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROUTES = ["/", "/e2e", "/paper-flow", "/bb84",
  "/physics", "/pqc", "/verify", "/hil", "/vpn", "/protocol-lab", "/qkd-protocols", "/pki", "/tls", "/ca", "/pgp", "/dnssec",
  "/interop", "/cv-qkd"];
const WIDTHS = [320, 375, 768, 1280];
// Pages whose run is drawn in a figure, a step at a time: the figure's id, the attribute that counts its steps
// and what a step is called.
const RUN_FIGURES = { "/cv-qkd": ["cvqkd-run-svg", "data-block", "block"], "/bb84": ["bb84-run-svg", "data-round", "round"] };
// What a page must have drawn by itself: a chart or a figure that did not load would pass every measurement.
let answers = {};
/** The page on which a value once touched its label has this many rows with the stack's answers; without them, none. */
const MUST_HAVE_ROWS = { "/vpn": 30 };
const MUST_DRAW = { "/": "#topology-svg", "/qkd-protocols": ".js-plotly-plot .main-svg", "/cv-qkd": ".js-plotly-plot .main-svg" };
// Pages with selects that put another figure in the same place: each one's label, a box to tick for the longest words, and
// whether they are on the page's first view alone.
const FIGURE_SELECTS = { "/protocol-lab": { labels: ["Published network", "Network for many demands"] }, "/e2e": { labels: ["How far the QKD key reaches"], tick: "the two users add" }, "/qkd-protocols": { labels: ["Which experiment"], firstView: true } };
const STEP_WAIT_MS = 6000;
const SETTLE_MS = 2500;

const args = process.argv.slice(2);
const base = args[0]?.replace(/\/$/, "");
if (!base) { console.error("usage: webui_layout_sweep.mjs <base-url> [--routes a,b] [--widths 320,1280]"); process.exit(2); }
const opt = (name) => { const i = args.indexOf(name); return i < 0 ? null : args[i + 1]; };
const routes = opt("--routes")?.split(",") ?? ROUTES;
const widths = opt("--widths")?.split(",").map(Number) ?? WIDTHS;
const SMALLEST_PX = Number(opt("--smallest") ?? 8), SMALLEST_FROM_WIDTH = 375;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const profile = mkdtempSync(join(tmpdir(), "webui-sweep-"));
const font = opt("--font"), env = { ...process.env };
if (font) {
  env.FONTCONFIG_FILE = join(profile, "fonts.conf");
  writeFileSync(env.FONTCONFIG_FILE, `<?xml version="1.0"?><!DOCTYPE fontconfig SYSTEM "fonts.dtd"><fontconfig><dir>/usr/share/fonts</dir><cachedir>${profile}/fonts</cachedir>
    <match target="pattern"><edit name="family" mode="assign" binding="strong"><string>${font}</string></edit></match></fontconfig>`);
  const got = spawnSync("fc-match", ["sans-serif", "family"], { env, encoding: "utf8" }).stdout?.trim();
  if (got !== font) { console.error(`${font} is not installed (fontconfig gives ${got || "nothing"})`); process.exit(2); }
}
const chrome = spawn(process.env.CHROME ?? "google-chrome", ["--headless=new", "--remote-debugging-port=0",
  `--user-data-dir=${profile}`, "--disable-gpu", "--no-first-run", "--no-default-browser-check", ...(args.includes("--no-sandbox") ? ["--no-sandbox"] : []),
  "about:blank"], { stdio: "ignore", env });

// Port 0 lets Chrome pick a free port, which it writes to DevToolsActivePort in its own profile. A fixed port could
// reach another browser already listening there and drive it instead of the one started here.
let ws;
// A minute: the first start on a CI runner, with the fonts new to it, took longer than ten seconds on 2026-12-30.
for (let i = 0; i < 240 && !ws; i++) {
  await sleep(250);
  try {
    const port = readFileSync(join(profile, "DevToolsActivePort"), "utf8").split("\n")[0].trim();
    const page = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === "page");
    if (page) ws = new WebSocket(page.webSocketDebuggerUrl);
  } catch { /* Chrome is not up yet */ }
}
if (!ws) { console.error("could not reach Chrome"); chrome.kill(); process.exit(2); }
await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });

let id = 0;
const waiting = new Map();
let errors = [];
ws.onmessage = (e) => {
  const m = JSON.parse(e.data);
  if (m.id && waiting.has(m.id)) { waiting.get(m.id)(m); waiting.delete(m.id); return; }
  if (m.method === "Fetch.requestPaused") {
    send("Fetch.fulfillRequest", { requestId: m.params.requestId, responseCode: 200, responseHeaders: [{ name: "Content-Type", value: "application/json" }], body: Buffer.from(JSON.stringify(answers[new URL(m.params.request.url).pathname])).toString("base64") });
  }
  if (m.method === "Runtime.exceptionThrown") errors.push(m.params.exceptionDetails.text.slice(0, 120));
  if (m.method === "Runtime.consoleAPICalled" && m.params.type === "error") {
    errors.push(String(m.params.args?.[0]?.value ?? "console.error").slice(0, 120));
  }
};
const send = (method, params = {}) => new Promise((res) => { const i = ++id; waiting.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
// An exception in the page comes back as an empty object: on 2027-01-02 that stopped this script at a place that had nothing to do with it.
const evaluate = async (expression) => {
  const { exceptionDetails: wrong, result } = (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true })).result ?? {};
  if (wrong) throw new Error(`in the page: ${wrong.exception?.description ?? wrong.text}\n${expression.slice(0, 200)}`);
  return result?.value;
};

// Runs in the page. Overlap is text against text, in each SVG, as it lies on the screen.
const MEASURE = `(async () => {
  // What is folded away is measured too: a reader opens it at this width. /tls computes one fold's table when it opens.
  const folds = [...document.querySelectorAll("main details:not([open])")];
  for (const d of folds) d.open = true;
  if (folds.length) await new Promise((r) => setTimeout(r, 500));
  const named = (el) => !!(el.getAttribute("aria-label") || el.getAttribute("title") || el.textContent.trim()
    || (el.labels && el.labels.length) || el.getAttribute("aria-labelledby"));
  const controls = [...document.querySelectorAll("main button, main select, main input, main textarea, main a[href], nav button, header button")];
  const hit = (a, b) => a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;
  // On screen, so a parent's transform counts, which getBBox ignores. A text's box is its
  // line box, taller than its glyphs, so two stacked lines would always touch: the box
  // measured is the middle of it, about where the glyphs are.
  const ink = (t) => {
    const r = t.getBoundingClientRect();
    return { x: r.x, width: r.width, y: r.y + r.height * 0.24, height: r.height * 0.56 };
  };
  const overlaps = [], small = new Set(), inside = new Set();
  let tips = 0;
  for (const svg of document.querySelectorAll("main svg:not(.main-svg)")) {
    const boxes = [...svg.querySelectorAll("text")]
      .filter((t) => t.textContent.trim() && getComputedStyle(t).visibility !== "hidden" && !t.closest('[visibility="hidden"]')
        && getComputedStyle(t).display !== "none")
      .map((t) => {
        const m = t.getScreenCTM(), px = parseFloat(getComputedStyle(t).fontSize) * Math.hypot(m.a, m.b), s = t.textContent.trim().slice(0, 30);
        if (px > 0 && px < SMALLEST - 0.05 && innerWidth >= SMALLEST_FROM) small.add(s + " at " + px.toFixed(1) + " px");
        return { s, b: ink(t) };
      });
    for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) {
      if (hit(boxes[i].b, boxes[j].b)) overlaps.push(boxes[i].s + " x " + boxes[j].s);
    }
    // A text whose middle lies in a box must end inside it. Bars and markers are no boxes for text.
    const frames = [...svg.querySelectorAll("rect")].map((e) => e.getBoundingClientRect()).filter((f) => f.width >= 40 && f.height >= 12);
    for (const { s, b } of boxes) for (const f of frames) {
      const x = b.x + b.width / 2, y = b.y + b.height / 2;
      if (x > f.left && x < f.right && y > f.top && y < f.bottom && (b.x < f.left - 0.5 || b.x + b.width > f.right + 0.5)) overlaps.push(s + " x the side of its box");
    }
  }
  // The tip of an arrow stands on the border of the box it points to, or short of it, and not in the box. A box is a rectangle with no other in it, also a
  // turned one; an arrow to a circle in a box ends on the circle.
  for (const svg of document.querySelectorAll("main svg:not(.main-svg)")) {
    const all = [...svg.querySelectorAll("rect")].map((e) => ({ e, b: e.getBoundingClientRect() })).filter(({ b }) => b.width >= 24 && b.height >= 12);
    const boxes = all.filter(({ b: f }) => !all.some(({ b: g }) => g !== f && g.left >= f.left && g.right <= f.right && g.top >= f.top && g.bottom <= f.bottom));
    const to = (e, x, y) => { const p = new DOMPoint(x, y).matrixTransform(e.getScreenCTM().inverse()); return [p.x, p.y]; };
    const deep = (e, x, y) => { const [u, v] = to(e, x, y), { x: l, y: t, width: w, height: h } = e.getBBox(); return Math.min(u - l, l + w - u, v - t, t + h - v); };
    const round = [...svg.querySelectorAll("circle")].filter((c) => c.r.baseVal.value >= 8 && c.getScreenCTM());
    for (const line of svg.querySelectorAll("path, line, polyline")) {
      const marked = getComputedStyle(line).markerEnd !== "none";
      if (!(marked || line.getAttribute("d") === "M0 0L-9 -4.5V4.5Z") || !line.getScreenCTM() || !line.getTotalLength()) continue;
      const { x, y } = (marked ? line.getPointAtLength(line.getTotalLength()) : new DOMPoint(0, 0)).matrixTransform(line.getScreenCTM());
      tips += 1;
      const box = boxes.find(({ e }) => deep(e, x, y) > 2.5);
      if (box && !round.some((c) => { const [u, v] = to(c, x, y); return Math.abs(Math.hypot(u - c.cx.baseVal.value, v - c.cy.baseVal.value) - c.r.baseVal.value) < 2.5; })) {
        const { b } = box, said = [...svg.querySelectorAll("text")].find((t) => { const r = t.getBoundingClientRect(), u = r.x + r.width / 2, v = r.y + r.height / 2; return u > b.left && u < b.right && v > b.top && v < b.bottom; })?.textContent;
        inside.add((svg.id || svg.getAttribute("aria-label")?.slice(0, 40) || "a figure") + ": " + deep(box.e, x, y).toFixed(1) + " into the box of " + (said ?? "no text"));
      }
    }
  }
  // Two traces of a chart that are drawn alike but for their colour: their dash, their points' shape and their fill are the same.
  const alike = [];
  for (const plot of document.querySelectorAll("main .js-plotly-plot")) {
    const look = (t) => IGNORE_MARKS ? "" : [t.type, /lines/.test(t.mode ?? "") && (t.line?.dash ?? "solid"), /markers/.test(t.mode ?? "") && (t.marker?.symbol ?? "circle"), t.fill ?? ""].join(" ");
    const traces = (plot._fullData ?? []).filter((t) => /lines|markers/.test(t.mode ?? "") && (t.y ?? []).some((v) => v !== null));
    traces.forEach((t, i) => traces.slice(i + 1).forEach((u) => {
      if (look(t) === look(u) && (t.line?.color ?? t.marker?.color) !== (u.line?.color ?? u.marker?.color)) alike.push(t.name + " and " + u.name);
    }));
  }
  // A label and a value at the two ends of a row: a value on its label's line starts clear of it, also where the column is
  // narrower than this window makes it. Without the stack most values are a dash, so each is measured with a long one, which
  // the running IPsec lane shows on /vpn.
  const abut = new Set(), column = document.querySelector("main"), was = column.style.width;
  let rows = 0;
  for (const w of innerWidth >= 1200 ? [null, 1000, 900, 800, 700, 600, 380] : [null]) {
    column.style.width = w ? w + "px" : was;
    for (const row of column.querySelectorAll("div")) {
      const s = getComputedStyle(row);
      if (s.display !== "flex" || s.justifyContent !== "space-between" || row.children.length !== 2) continue;
      const text = document.createTreeWalker(row.children[1], 4).nextNode(), said = text?.data;
      if (text) text.data = "AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_256/KE1_ML_KEM_768/PPK";
      const [k, v] = [...row.children].map((e) => e.getBoundingClientRect());
      if (text) text.data = said;
      if (!w) rows += 1;
      if (k.width && v.width && v.top < k.bottom - 1 && v.left < k.right + 2) abut.add(row.textContent.trim().slice(0, 40) + (w ? " in a column of " + w + " px" : ""));
    }
  }
  column.style.width = was;
  return {
    abut: [...abut], rows, alike, drawn: !!document.querySelector(MUST_DRAW ?? "main"), scrollWidth: document.documentElement.scrollWidth,
    unnamed: controls.filter((c) => !named(c)).length,
    controls: controls.length,
    japanese: /[\\u3040-\\u30ff\\u4e00-\\u9fff]/.test(document.body.innerText),
    chars: document.body.innerText.length,
    overlaps, small: [...small], inside: [...inside], tips,
  };
})()`.replace("SMALLEST_FROM", SMALLEST_FROM_WIDTH).replace("SMALLEST", SMALLEST_PX).replace("IGNORE_MARKS", args.includes("--ignore-marks"));

await send("Page.enable");
await send("Runtime.enable");
// The sweep's own requests carry the probe mark, which the public site leaves out of its access log
// (deploy/Caddyfile, log_skip; deploy/README.md, "Counting page loads by route").
await send("Network.enable");
await send("Network.setExtraHTTPHeaders", { headers: { "X-Pqcqkd-Probe": "gate" } });
// A build served without the stack: the Topology tab would only say that nothing answered, and its figure go unmeasured, and
// /vpn's rows too. These are what the two lanes answered on 2026-12-31.
const live = await fetch(`${base}/api/topology`, { headers: { "X-Pqcqkd-Probe": "gate" } }).then((r) => r.ok && r.json()).catch(() => null);
if (!live?.nodes) {
  const main = readFileSync(new URL("../services/webui-backend/app/main.py", import.meta.url), "utf8").split('@app.get("/api/topology")')[1].split("return {")[0];
  const rowsOf = (first) => [...main.matchAll(new RegExp(`\\{"${first}"[^}]*\\}`, "g"))].map((m) => JSON.parse(m[0]));
  const way = { spi: "ca1ea9db", bytes: 0, packets: 0 }, ends = { ppk_required_both_ends: true, ppk_used_both_ends: true, pq_key_exchange_both_ends: true, spi_paired: true };
  const end = { name: "ipsec", status: "established", active_sa: 1, proposal: "AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_256/KE1_ML_KEM_768/PPK", last_handshake: "6s ago", pq_key_exchange: true, ppk_used: true,
    ppk_id: "ppk-qkd@pqcqkd.local", ppk_required: true, child_sas: [{ name: "tunnel", unique_id: 55, reqid: 1, state: "INSTALLED", mode: "TUNNEL-in-UDP", esp_proposal: "AES_GCM_16-256", in: way, out: way }] };
  const wg = { name: "wireguard", status: "established", active_sa: 1, peers_fresh: 1, fresh_within_s: 180, proposal: null, last_handshake: "114s ago", last_handshake_s: 114, peers: 1, peers_with_psk: 1, interface: "wg0",
    psk_source: "arnika: HKDF-SHA3-256(QKD || PQC-HPKE)" };
  const count = { count: 20, distinct_ids: 20, auth_failed: 0, ppk_applied: 20, error: null }, sampled = { observed_at: Date.now() / 1000, cache_ttl_s: 5 };
  answers = {
    "/api/topology": { nodes: rowsOf("id"), edges: rowsOf("source") },
    "/api/vpn/protocols": { wireguard: { ...wg, data_tunnel: { ...wg, interface: "wg1", psk_source: "rosenpass" } }, ipsec: { ...end, nodes: { alice: end, bob: end }, ...ends }, ...sampled },
    "/api/vpn/ppk-rotations": { window_s: 600, requested_window_s: 600, capped: false, nodes: { "alice-ipsec": count, "bob-ipsec": count }, ...sampled },
  };
  await send("Fetch.enable", { patterns: Object.keys(answers).map((path) => ({ urlPattern: `*${path}*` })) });
}
const findings = [];
let layouts = 0, rows = 0, arrows = 0;
for (const width of widths) {
  await send("Emulation.setDeviceMetricsOverride", { width, height: width < 768 ? 812 : 900, deviceScaleFactor: 1, mobile: width < 768 });
  for (const route of routes) {
    errors = [];
    await send("Page.navigate", { url: base + route });
    await sleep(SETTLE_MS);
    const measure = MEASURE.replace("MUST_DRAW", JSON.stringify(MUST_DRAW[route] ?? null));
    const checks = [await evaluate(measure)];
    const { labels = [], tick, firstView } = FIGURE_SELECTS[route] ?? {};
    if (tick && !await evaluate(`(() => { const b = [...document.querySelectorAll("main label")].find((l) => l.textContent.trim().startsWith(${JSON.stringify(tick)}))?.querySelector("input");
      b?.click(); return b?.checked ?? false; })()`)) errors.push(`no box ticked: ${tick}`);
    const walk = async () => {
      for (const label of labels) {
        const at = `document.querySelector('select[aria-label="${label}"]')`;
        const values = await evaluate(`[...(${at}?.options ?? [])].map((o) => o.value)`) ?? [];
        if (values.length < 2) errors.push(`no select to walk: ${label}`);
        for (const value of values) {
          await evaluate(`(() => { const el = ${at};
            Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(el, ${JSON.stringify(value)});
            el.dispatchEvent(new Event("change", { bubbles: true })); })()`);
          await sleep(300);
          if (await evaluate(`${at}.value`) !== value) errors.push(`${label} did not take ${value}`);
          checks.push(await evaluate(measure));
        }
      }
    };
    await walk();
    // A page with views of its own: each view after the first, chosen by its tab, then the first again.
    const views = await evaluate(`document.querySelectorAll('main [role="tablist"] [role="tab"]').length`);
    for (let v = 1; v <= views; v++) {
      await evaluate(`document.querySelectorAll('main [role="tablist"] [role="tab"]')[${v % views}].click()`);
      await sleep(SETTLE_MS);
      if (v < views) { checks.push(await evaluate(measure)); if (!firstView) await walk(); }
    }
    if (RUN_FIGURES[route]) {
      const [figure, counter, unit] = RUN_FIGURES[route];
      const count = `document.getElementById(${JSON.stringify(figure)})?.getAttribute(${JSON.stringify(counter)}) ?? ""`;
      // What was measured above is the run before its first step: the figure must say so.
      const before = await evaluate(count);
      if (before !== "0") errors.push(`${route}'s figure shows ${unit} ${before || "?"} before Step is pressed`);
      // The run's Step, not the replay's under it: the first button that reads Step.
      const stepped = await evaluate(`(() => { const b = [...document.querySelectorAll("main button")]
        .find((x) => x.textContent.trim().replace(/^[^A-Za-z]+/, "") === "Step");
        if (!b || b.disabled) return false; b.click(); return true; })()`);
      // The step is computed in a Web Worker: wait for the figure to show it, then for its stages to finish lighting.
      let drawn = await evaluate(count);
      for (let waited = 0; drawn !== "1" && waited < STEP_WAIT_MS; waited += 100) { await sleep(100); drawn = await evaluate(count); }
      await sleep(1500);
      if (!stepped || drawn !== "1") errors.push(`${route}'s Step drew no ${unit} (the figure shows ${unit} ${drawn || "?"})`);
      checks.push(await evaluate(measure));
    }
    layouts += 1;
    const its = Math.max(...checks.map((c) => c.rows));
    rows += its;
    const found = checks.some((c) => c.drawn) ? [] : [`never drew ${MUST_DRAW[route]}`];
    if (its < (MUST_HAVE_ROWS[route] ?? 0)) found.push(`only ${its} rows of a label and a value`);
    for (const c of checks) {
      if (c.scrollWidth > width) found.push(`scrolls sideways by ${c.scrollWidth - width}px`);
      if (c.unnamed) found.push(`${c.unnamed} of ${c.controls} controls unnamed`);
      if (c.japanese) found.push("Japanese text");
      if (c.chars < 40) found.push(`only ${c.chars} characters rendered`);
      for (const o of c.overlaps) found.push(`text over text, or over the side of its box: ${o}`);
      for (const a of c.alike) found.push(`curves told apart by colour alone: ${a}`);
      for (const a of c.abut) found.push(`a value touches its label: ${a}`);
      for (const t of c.inside) found.push(`an arrow ends in a box and not on its side: ${t}`);
      arrows += c.tips;
      if (c.small.length) found.push(`${c.small.length} texts of a figure under ${SMALLEST_PX} px: ${c.small.slice(0, 4).join("; ")}`);
    }
    for (const e of errors) found.push(`error: ${e}`);
    const unique = [...new Set(found)];
    console.log(`${String(width).padStart(4)} ${route.padEnd(16)} ${unique.length ? unique.join("; ") : "ok"}${views ? ` (${views} views)` : ""}`);
    if (unique.length) findings.push({ width, route, found: unique });
  }
}
if (!opt("--routes") && !rows) findings.push({ found: ["no row of a label and a value was measured"] });
console.log(`${layouts} layouts, ${rows} rows of a label and a value, ${arrows} arrows, ${findings.length} with findings`);
ws.close();
const gone = new Promise((r) => { if (chrome.exitCode !== null || chrome.signalCode !== null) r(); else chrome.once("exit", r); });
chrome.kill();
await Promise.race([gone, sleep(5000)]);
try { rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch { /* Chrome may still hold it */ }
process.exit(findings.length ? 1 : 0);
