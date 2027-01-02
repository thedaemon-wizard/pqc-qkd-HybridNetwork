#!/usr/bin/env node
/**
 * The pictures of shared links, services/webui-frontend/public/cards/: each page's own figure on the page's own ground, 1200 by 630.
 * Run it on a stack that runs, after a figure has changed, and look at what it wrote:
 *
 *   node scripts/page_cards.mjs http://127.0.0.1:5173 [tls.shipped ...]
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "services", "webui-frontend"), out = path.join(root, "public", "cards");
const cards = JSON.parse(fs.readFileSync(path.join(root, "src", "lib", "pageCards.json"), "utf8"));
/** The figure of each card; the top of the page where there is none. What is not an <svg> is shown in its place on the page. */
const FIGURE = {
  index: "#overview-arch-svg", e2e: "#e2e-arch-svg", "paper-flow": "#paper-flow-topology-svg", bb84: "#bb84-optics-svg", physics: 'main :has(> svg[aria-label^="Key rate in bit/s"])', hil: "#hil-wiring-svg",
  vpn: "#vpn-packet-svg", "protocol-lab": "#protocol-lab-topology-svg", "qkd-protocols": "#qkd-round-svg", pki: "#pki-flow", tls: "#tls-sequence", "tls.shipped": "#tls-shipped-lists",
  ca: "#ca-flow", pgp: "#pgp-sequence", dnssec: "#dnssec-chain-svg", "cv-qkd": "#cvqkd-optics-svg",
};
/** What is done on a page first: a pair that uses ML-KEM, and a run that has ended. */
const FIRST = {
  "tls.shipped": `const e = document.querySelector('select[aria-label="The client runs"]'); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(e, [...e.options].find((o) => o.value.startsWith("Ubuntu 26")).value); e.dispatchEvent(new Event("change", { bubbles: true }));`,
  pqc: `[...document.querySelectorAll("button")].find((b) => b.textContent === "Run round-trips").click();`,
};
const [base, ...only] = process.argv.slice(2), sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
if (!base) { console.log("usage: page_cards.mjs URL [NAME ...]"); process.exit(2); }

const profile = fs.mkdtempSync(path.join(os.tmpdir(), "page-cards-"));
const chrome = spawn(process.env.CHROME ?? "google-chrome", ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--disable-gpu", "--no-first-run", "--hide-scrollbars", "about:blank"], { stdio: "ignore" });
let ws, failed = 0;
for (let i = 0; i < 60 && !ws; i++) {
  await sleep(250);
  try {
    const port = fs.readFileSync(path.join(profile, "DevToolsActivePort"), "utf8").split("\n")[0];
    ws = new WebSocket((await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === "page").webSocketDebuggerUrl);
  } catch { /* not up yet */ }
}
await new Promise((ok, no) => { ws.onopen = ok; ws.onerror = no; });
let id = 0; const waiting = new Map();
ws.onmessage = (e) => { const m = JSON.parse(e.data); waiting.get(m.id)?.(m); waiting.delete(m.id); };
const send = (method, params = {}) => new Promise((ok) => { waiting.set(++id, ok); ws.send(JSON.stringify({ id, method, params })); });

fs.mkdirSync(out, { recursive: true });
for (const { address } of cards) {
  const name = address.slice(1).replace("?tab=", ".") || "index";
  if (only.length && !only.includes(name)) continue;
  // 800 by 420 at one and a half: a page's text stays readable when a feed draws the card at half its width.
  await send("Emulation.setDeviceMetricsOverride", { width: 800, height: 420, deviceScaleFactor: 1.5, mobile: false });
  await send("Page.navigate", { url: base + address });
  const said = (await send("Runtime.evaluate", { awaitPromise: true, returnByValue: true, expression: `(async () => {
    const wanted = ${JSON.stringify(FIGURE[name] ?? "main h1, main h2")};
    for (let i = 0; i < 80 && !document.querySelector(wanted); i++) { // a chart is loaded when its place comes into view
      if (i > 5) window.scrollTo(0, (i - 5) * 300);
      await new Promise((ok) => setTimeout(ok, 200));
    }
    ${FIRST[name] ?? ""}
    await new Promise((ok) => setTimeout(ok, 1500));
    const figure = document.querySelector(wanted);
    if (!figure) return "nothing matches " + wanted;
    const box = figure.getBoundingClientRect(), svg = ${!!FIGURE[name]} && figure.tagName === "svg";
    if (svg) {
      const over = document.createElement("div"), copy = figure.cloneNode(true);
      over.style.cssText = "position:fixed;inset:0;z-index:99999;display:flex;align-items:center;justify-content:center;background:" + getComputedStyle(document.body).backgroundColor;
      // A tall figure, a sequence of messages, fills the width and shows its beginning: fitted in whole it was too small to read.
      const fit = 396 / box.height, wide = 776 / box.width, tall = fit < 0.75 * wide, k = Math.min(wide, tall ? wide : fit);
      if (tall) { over.style.alignItems = "flex-start"; over.style.paddingTop = "12px"; }
      if (!copy.getAttribute("viewBox")) copy.setAttribute("viewBox", "0 0 " + box.width + " " + box.height);
      copy.style.cssText += ";flex:none;max-width:none;min-width:0;width:" + box.width * k + "px;height:" + box.height * k + "px";
      over.append(copy); document.body.append(over);
    } else {
      const main = document.querySelector("main"); // alone: the navigation is the same on every page
      main.parentElement.style.display = "block";
      for (const e of main.parentElement.children) if (e !== main) e.style.display = "none";
      await new Promise((ok) => setTimeout(ok, 800));
      window.scrollTo(0, figure.getBoundingClientRect().y + scrollY - 12);
    }
    await new Promise((ok) => setTimeout(ok, 300));
    return "";
  })()` })).result;
  const why = said.exceptionDetails ? said.exceptionDetails.exception?.description ?? "the script failed" : said.result.value;
  if (why) { failed++; console.log(`${name}: ${why}`); continue; }
  const png = Buffer.from((await send("Page.captureScreenshot", { format: "png" })).result.data, "base64");
  fs.writeFileSync(path.join(out, `${name}.png`), png);
  console.log(`${name}: ${png.readUInt32BE(16)} x ${png.readUInt32BE(20)}, ${Math.round(png.length / 1024)} kB`);
}
chrome.kill();
await sleep(300);
fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
process.exit(failed ? 1 : 0);
