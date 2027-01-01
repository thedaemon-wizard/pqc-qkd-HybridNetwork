#!/usr/bin/env node
/**
 * What a reader can do on /pki, /pgp, /tls, /dnssec, /ca, /pqc and /interop that the unit tests do not see: steps in an
 * unusual order, a damaged file, a key that cannot be made, a backend that goes away, and what the exports hold. Each line
 * was a defect on 2026-12-29 and is "ok" while it stays mended (checklist row 4.3.27).
 *
 *   npx vite build   (in services/webui-frontend)
 *   node scripts/crypto_pages_smoke.mjs [--no-sandbox]
 *
 * It serves dist/ and drives it in headless Chrome. No request leaves this machine: /api is answered here, or refused.
 * Exit 1 when a line fails.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

const FRONT = path.resolve(import.meta.dirname, "../services/webui-frontend");
const DIST = path.join(FRONT, "dist");
const TYPES = {
  ".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".json": "application/json",
  ".svg": "image/svg+xml", ".wasm": "application/wasm",
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- the site, and an /api that does what the check asks for ----------------------------------------------------------
/** down: no algorithms; ok: liboqs answers; drop: its connection breaks; slow: it takes 2.5 s to say that it is there. */
let backend = "down";
let matrixMissing = false;

async function api(req, res, url) {
  const json = (o, status = 200) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(o)); };
  if (url === "/api/pqc/algorithms") {
    if (backend === "slow") await sleep(2500);
    return backend === "down" ? json({}, 503) : json({});
  }
  if (url === "/api/pqc/roundtrip") return backend === "drop" ? res.destroy() : json({ algo: "ML-KEM-768", ss_len: 32, ct_len: 1088 });
  if (url === "/api/pqc/interop") {
    let body = "";
    for await (const chunk of req) body += chunk;
    const { ml_kem768 } = await import(path.join(FRONT, "node_modules/@noble/post-quantum/ml-kem.js"));
    const { sha256 } = await import(path.join(FRONT, "node_modules/@noble/hashes/sha2.js"));
    const e = ml_kem768.encapsulate(Uint8Array.from(Buffer.from(JSON.parse(body).public_key_b64, "base64")));
    return json({ ciphertext_b64: Buffer.from(e.cipherText).toString("base64"), ciphertext_len: 1088,
      shared_secret_sha256: Buffer.from(sha256(e.sharedSecret)).toString("hex"), server_impl: "stub" });
  }
  return json({}, 502);
}

const site = http.createServer((req, res) => {
  const url = req.url.split("?")[0];
  if (url.startsWith("/api")) return void api(req, res, url);
  if (matrixMissing && url.includes("interopMatrix")) return void res.writeHead(404).end();
  let file = path.join(DIST, url);
  if (!fs.existsSync(file) || fs.statSync(file).isDirectory()) file = path.join(DIST, "index.html");
  res.writeHead(200, { "content-type": TYPES[path.extname(file)] ?? "application/octet-stream" });
  fs.createReadStream(file).pipe(res);
});

// ---- the browser --------------------------------------------------------------------------------------------------------
/** In the page, before its own code: finds controls by their words, reads what is saved, and notes tasks over 50 ms. */
const HELPERS = `(() => {
  const blobs = [], long = [], make = URL.createObjectURL;
  URL.createObjectURL = (b) => { blobs.push(b); return make.call(URL, b); };
  new PerformanceObserver((l) => l.getEntries().forEach((e) => long.push(Math.round(e.duration)))).observe({ type: "longtask", buffered: true });
  const labelled = (l) => document.querySelector('[aria-label="' + l + '"]');
  const put = (e, value, event) => {
    const of = { SELECT: HTMLSelectElement, TEXTAREA: HTMLTextAreaElement, INPUT: HTMLInputElement }[e.tagName];
    Object.getOwnPropertyDescriptor(of.prototype, "value").set.call(e, value);
    e.dispatchEvent(new Event(event, { bubbles: true }));
  };
  window.T = {
    click(words) {
      const b = [...document.querySelectorAll("button")].filter((x) => x.offsetParent)
        .find((x) => (words instanceof RegExp ? words.test(x.innerText) : x.innerText.trim() === words));
      if (!b) throw new Error("no button " + words);
      b.click();
    },
    select: (l, v) => put(labelled(l), v, "change"), type: (l, v) => put(labelled(l), v, "input"), value: (l) => labelled(l).value,
    main: () => document.querySelector("main").innerText,
    panel: (t) => [...document.querySelectorAll("h2, h3")].find((x) => x.innerText.includes(t))?.parentElement.innerText ?? "",
    file(l, name, text) {
      const d = new DataTransfer();
      d.items.add(new File([text], name));
      labelled(l).files = d.files;
      labelled(l).dispatchEvent(new Event("change", { bubbles: true }));
    },
    async saved(words) {
      blobs.length = 0;
      T.click(words);
      for (let i = 0; i < 60 && !blobs.length; i++) await new Promise((r) => setTimeout(r, 50));
      return blobs.length ? blobs[0].text() : null;
    },
    longest: () => Math.max(0, ...long.splice(0)),
    tasks: () => long.splice(0).sort((x, y) => y - x),
  };
})()`;
/** RSA keys cannot be made, or take their time: WebCrypto makes them, so these are the only algorithms that can wait. */
const RSA_FAILS = `crypto.subtle.generateKey = () => Promise.reject(new Error("RSA key generation refused"))`;
const RSA_IS_SLOW = `{ const g = crypto.subtle.generateKey.bind(crypto.subtle);
  crypto.subtle.generateKey = async (...a) => { await new Promise((r) => setTimeout(r, 1200)); return g(...a); } }`;
const RSA = "id-MLDSA65-RSA4096-PSS-SHA512";

const profile = fs.mkdtempSync(path.join(os.tmpdir(), "crypto-pages-"));
const chrome = spawn(process.env.CHROME ?? "google-chrome", ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`,
  "--disable-gpu", "--no-first-run", ...(process.argv.includes("--no-sandbox") ? ["--no-sandbox"] : []), "about:blank"], { stdio: "ignore" });
process.on("exit", () => chrome.kill("SIGKILL"));

async function connect() {
  for (let i = 0; i < 150; i++) {
    await sleep(150);
    try {
      const port = fs.readFileSync(path.join(profile, "DevToolsActivePort"), "utf8").split("\n")[0];
      const pages = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      const ws = new WebSocket(pages.find((x) => x.type === "page").webSocketDebuggerUrl);
      await new Promise((ok, no) => { ws.onopen = ok; ws.onerror = no; });
      return ws;
    } catch { /* not up yet */ }
  }
  throw new Error("Chrome did not start");
}
await new Promise((ok) => site.listen(0, "127.0.0.1", ok));
const ws = await connect();
const waiting = new Map(), thrown = [];
let calls = 0, traced = () => {};
ws.onmessage = (e) => {
  const m = JSON.parse(e.data);
  waiting.get(m.id)?.(m);
  waiting.delete(m.id);
  if (m.method === "Runtime.exceptionThrown") thrown.push(m.params.exceptionDetails.exception?.description?.split("\n")[0] ?? "an exception");
  if (m.method?.startsWith("Tracing.")) traced(m);
};
const send = (method, params = {}) => new Promise((ok) => { waiting.set(++calls, ok); ws.send(JSON.stringify({ id: calls, method, params })); });
async function run(js) {
  const { result } = await send("Runtime.evaluate", { expression: js, awaitPromise: true, returnByValue: true });
  if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description ?? js);
  return result.result.value;
}
/** The rows of a CSV export, by the name of their first column's value. */
const firstColumn = (csv) => new Set(csv.trim().split("\n").slice(1).map((l) => l.split(",")[0].replaceAll('"', "")));
/** Runs `js` and gives the page `ms` to answer. */
const then = async (js, ms = 400) => { await run(js); await sleep(ms); };
async function until(js, ms) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(100)) if (await run(js)) return;
  throw new Error(`not in ${ms} ms: ${js}`);
}
async function open(route, ready) {
  await send("Page.navigate", { url: `http://127.0.0.1:${site.address().port}${route}` });
  await sleep(300);
  await until(`window.T && !!document.querySelector("main") && (${ready})`, 30_000);
  await sleep(300);
}
await send("Runtime.enable");
await send("Page.enable");
// What the pages save goes with the profile, not into the Downloads folder of whoever runs this.
await send("Page.setDownloadBehavior", { behavior: "allow", downloadPath: profile });
await send("Page.addScriptToEvaluateOnNewDocument", { source: HELPERS });

let failed = 0;
/** One line: `what` holds, or what was seen in its place. */
const say = (what, ok, seen) => { failed += ok ? 0 : 1; console.log(ok ? `ok   ${what}` : `FAIL ${what}: ${String(seen).replace(/\s+/g, " ").slice(0, 160)}`); };
const live = (starts) => `[...document.querySelectorAll("main p[aria-live]")].some((p) => p.innerText.startsWith("${starts}"))`;

// ---- /pki ---------------------------------------------------------------------------------------------------------------
const PKI = live("This chain"), CMS = `T.panel("Sign a message as CMS")`, CHECKED = `T.panel("Check a certificate file")`;
await open("/pki", PKI);
const leafPem = await run(`T.saved(/Save the end entity as PEM/)`);
await then(`T.click(/^Sign with/)`, 700);
const signedPem = await run(`T.saved(/Download the SignedData/)`);
await then(`T.file("SignedData file", "cut.pem", ${JSON.stringify(signedPem.slice(0, 900))})`);
let seen = await run("T.main()");
say("/pki: a SignedData file cut short does not take the page down, and is named as cut", /no END line/.test(seen) && !/failed to render/.test(seen), seen);

await open("/pki", PKI);
await then(`T.click(/^Sign with/)`, 700);
await then(`T.select("End-entity algorithm", "ML-DSA-87")`, 900);
say("/pki: a SignedData does not stay under a chain it was not made with", !/It verifies: every/.test(await run(CMS)), "it still verifies");
await then(`T.click(/^Sign with/)`, 700);
await then(`T.type("Message to sign", "")`);
await then(`[...document.querySelectorAll("label")].find((x) => /^Detached: the/.test(x.innerText.trim())).querySelector("input").click()`);
await then(`T.click("One changed bit of the content")`, 700);
seen = await run(CMS);
say("/pki: an empty message has no bit to change, and the page says so", /empty/.test(seen) && !/It verifies: every/.test(seen), "it verifies");

await open("/pki", PKI);
await then(`T.saved(/Save the end entity as PEM/).then((pem) => T.file("Certificate file", "leaf.pem", pem))`);
await then(`T.click("Make a new chain")`, 900);
say("/pki: a file checked with the root above does not stay under another root", !/issued by the root above$/m.test(await run(CHECKED)), "issued by the root above");
await then(`T.file("Certificate file", "cut.pem", ${JSON.stringify(leafPem.slice(0, 900))})`);
seen = (await run(CHECKED)).split("\n").pop();
say("/pki: a certificate file cut short is named as cut", /no END line/.test(seen), seen);
await then(`T.file("Certificate file", "two.pem", ${JSON.stringify(leafPem + leafPem)})`);
say("/pki: a file of several certificates is said to have its first one checked", /the first of its 2 certificates/.test(await run(CHECKED)), await run(CHECKED));
await then(`T.click(/Reissue it with keyEncipherment/)`, 600);
const row = await run(`[...document.querySelectorAll("#pki-chain table")[1].rows].find((r) => /Serial/.test(r.innerText)).innerText`);
const { end_entity } = JSON.parse(await run(`T.saved("JSON")`));
say("/pki: the JSON export holds the end entity that the table shows", end_entity.serial.startsWith(row.split("0x")[1].replace("\u2026", "")), `${end_entity.serial} for ${row}`);
say("/pki: the breakage that is on is not said by its colour alone",
  await run(`[...document.querySelectorAll("main button[aria-pressed=true]")].filter((x) => x.offsetParent).length === 1`), "no aria-pressed");

await open("/pki", PKI);
await run(RSA_FAILS);
await then(`T.select("End-entity algorithm", "${RSA}")`, 800);
say("/pki: a chain that cannot be made says so", await run(`T.main().includes("RSA key generation refused")`), "nothing is said");
await open("/pki", PKI);
await run(`T.select("Root algorithm", "${RSA}")`);
await until(live(`This chain: the root ${RSA}`), 60_000);
await then(`T.click(/Change one byte of the end entity/)`);
await run(RSA_IS_SLOW);
await then(`T.click(/Check it with another root/)`, 200);
await then(`T.click("Put it back")`, 6000);
say("/pki: Put it back holds against a breakage that is still being made", !(await run(`/Broken: /.test(T.main())`)), "it is broken again");

// ---- /pgp ---------------------------------------------------------------------------------------------------------------
const PGP = `/Read what another tool made/.test(T.main())`;
const verdict = async () => (await run(`T.panel("Read what another tool made")`)).split("\n").find((l) => l.startsWith("The signature")) ?? "";
await open("/pgp", PGP);
await then(`T.type("Alice's text", "Edited, not sent")`);
const pgp = JSON.parse(await run(`T.saved("JSON")`));
say("/pgp: the JSON export has the text that was sent, not an edit", pgp.text === pgp.plaintext, `${pgp.text} beside ${pgp.plaintext}`);
await then(`T.click(/Fill in this page/)`);
await then(`T.click("Read and check")`);
say("/pgp: the page's own signature passes after an edit that was not sent", /passes \(/.test(await verdict()), await verdict());
await open("/pgp", PGP);
await then(`T.click(/Fill in this page/)`);
await then(`T.click("Read and check")`);
await then(`T.type("Signed text", "something else")`);
say("/pgp: a verdict goes when the signed text is edited", !/passes \(/.test(await verdict()), await verdict());

// ---- /tls ---------------------------------------------------------------------------------------------------------------
await open("/tls", `!!document.querySelector("#tls-run tbody tr")`);
await then(`T.select("Also offer x25519", "reused")`);
seen = await run(`[...document.querySelectorAll("#tls-run tbody tr")].find((r) => /ClientHello/.test(r.innerText)).innerText`);
say("/tls: the table of messages has the ClientHello's second share", /x25519 share/.test(seen), seen);
await open("/tls?tab=retry", `!!document.querySelector("#tls-retry")`);
await then(`T.select("Server's groups", "p256")`);
await then(`T.click(/Run this retry/)`);
thrown.length = 0;
await then(`T.select("The server asks for", "x25519")`);
seen = await run(`[...document.querySelectorAll("#tls-retry p")].find((x) => /supported_groups:/.test(x.innerText)).innerText`);
say("/tls: any group the server may ask for can be chosen after a retry", !thrown.length && /takes x25519\./.test(seen), thrown[0] ?? seen);
await open("/tls", `!!document.querySelector("#tls-run tbody tr")`);
const tls = JSON.parse(await run(`T.saved("JSON")`));
say("/tls: the JSON export holds the handshakes of the other two tabs", !!(tls.retried_handshake?.messages.length && tls.psk_handshake?.messages.length), Object.keys(tls));
await open("/cv-qkd", `/Run/.test(T.main())`);
await run(`T.click(/Run/)`);
await until(`(JSON.parse(sessionStorage.getItem("pqc-qkd-keylab-v1") || "{}").keys || []).length`, 90_000);
await open("/tls?tab=psk", `/The PSK: identity/.test(T.main())`);
await then(`T.select("PSK source", "keylab")`);
seen = await run(`[...document.querySelectorAll("p")].find((x) => x.innerText.startsWith("The PSK: identity")).innerText`);
say("/tls: a key from the Key Lab is shown under its own identity and source", /identity keylab:/.test(seen) && !/SHA-256 of "/.test(seen), seen);

// ---- /dnssec ------------------------------------------------------------------------------------------------------------
const ZONE = live("This zone");
await open("/dnssec", ZONE);
await run(RSA_FAILS);
await then(`T.select("DNSSEC algorithm", "8")`, 600);
say("/dnssec: keys that cannot be made are said on the page", await run(`T.main().includes("RSA key generation refused")`), "nothing is said");
await open("/dnssec", ZONE);
await run(RSA_IS_SLOW);
await then(`T.select("DNSSEC algorithm", "8")`, 200);
await then(`T.select("Denial of existence", "nsec3")`, 5000);
seen = await run(`[...document.querySelectorAll("p[aria-live]")].map((p) => p.innerText).find((t) => t.startsWith("This zone"))`);
say("/dnssec: a choice made while keys are being made does not undo the one before it",
  /algorithm 8 /.test(seen) && await run(`T.value("Denial of existence") === "nsec3"`), seen);

say("/dnssec: the JSON export holds an SSH client's steps to each host key", JSON.parse(await run(`T.saved("JSON")`)).ssh_host_keys?.length === 2, "none");

// ---- /ca ----------------------------------------------------------------------------------------------------------------
const CA = live("This hierarchy");
await open("/ca", CA);
await sleep(3000);
const ca = JSON.parse(await run(`T.saved("JSON")`));
say("/ca: the JSON export holds what the OCSP, token and Merkle tree tabs made", !!(ca.ocsp && ca.token && ca.merkle_tree), Object.keys(ca));
const tabs = firstColumn(await run(`T.saved("CSV")`));
say("/ca: the CSV export holds the checks of the tabs that have some",
  ["hierarchy", "OCSP", "CMP", "CMP; PBMAC1", "ACME; the server", "ACME; the client", "ACME; the CRL"].every((t) => tabs.has(t)), [...tabs]);
await run(RSA_FAILS);
await then(`T.select("End-entity algorithm", "${RSA}")`, 1000);
say("/ca: a hierarchy that cannot be made says so", await run(`T.main().includes("RSA key generation refused")`), "nothing is said");
await open("/ca?tab=cmp", CA);
await sleep(3000);
await then(`T.select("PBMAC1 hash", "SHA-512")`, 3000);
await run("T.longest()");
await then(`T.select("PBKDF2 iterations", "100000")`, 8000);
const heldByMac = await run("T.longest()");
// 1,600 ms and more before; a runner of CI is two to three times slower than the machine that measured 200.
say("/ca: 100,000 iterations with SHA-512 do not hold the page", heldByMac <= 600, `${heldByMac} ms`);
await open("/ca?tab=mtc", CA);
await until(`T.panel("Break the site's certificate") !== ""`, 30_000);
await then(`[...document.querySelectorAll("h3")].find((x) => x.innerText.includes("Break the site's certificate")).parentElement.querySelector("button").click()`);
await then(`T.click("Put the certificate back")`);
seen = await run(`[...document.querySelectorAll("#ca-panel-mtc p[aria-live]")].map((x) => x.innerText).find((t) => /entries in the log/.test(t))`);
say("/ca: the Merkle tree's line does not say broken once the certificate is back", !/broke the/.test(seen), seen);
const LDP = `[...document.querySelectorAll("h3")].find((x) => x.innerText.includes("Landmark Distribution Points, a model")).parentElement.querySelector("p[aria-live]")?.innerText ?? ""`;
await then(`T.click(/Verify the site/)`, 600);
const accepted = await run(LDP);
await then(`T.select("Cosigner algorithm", "ML-DSA-87")`, 900);
seen = await run(LDP);
say("/ca: a landmark verdict goes with the choices it was made with", /Accepted/.test(accepted) && !/Accepted/.test(seen), `${accepted} | ${seen}`);

// ---- /pqc and /interop --------------------------------------------------------------------------------------------------
const PQC = `/Run round-trips/.test(T.main())`, CROSS = `T.panel("Independent cross-check")`;
await open("/pqc", PQC);
// What a signature of each family costs, as the page prints it: the last "Elapsed" is the signature's.
const elapsed = async () => Number((await run("T.main()")).match(/Elapsed\s*([\d.]+) ms/g)?.at(-1)?.match(/[\d.]+/)[0]);
await run(`T.select("Signature algorithm", "ML-DSA-65")`);
await run(`T.click("Run round-trips")`);
await until(`/Rejects tampered/.test(T.main())`, 60_000);
const lattice = await elapsed();
await run("T.longest()");
await run(`T.select("Signature algorithm", "SLH-DSA-SHA2-192s")`);
await run(`T.click("Run round-trips")`);
await until(`/Rejects tampered/.test(T.main())`, 60_000);
const heldBySlh = await run("T.longest()");
say("/pqc: SLH-DSA does not hold the page", heldBySlh <= 600, `${heldBySlh} ms`);
const hashes = await elapsed();
say("/pqc: the page shows that a signature from hashes alone costs far more than one from a lattice", hashes > 20 * lattice, `${hashes} ms against ${lattice} ms`);
backend = "ok";
await open("/pqc", PQC);
await run(`T.click("Run round-trips")`);
await until(`/✓ pass/.test(${CROSS})`, 30_000);
backend = "drop";
await run(`T.click("Run round-trips")`);
await until(`/✗/.test(T.main())`, 30_000);
say("/pqc: an earlier pass is not left beside a run whose backend failed", !/✓ pass/.test(await run(CROSS)), "✓ pass beside ✗");
backend = "slow";
await open("/pqc", PQC);
await then(`T.click("Run round-trips")`, 6000);
say("/pqc: Run pressed before the backend is known to be there still cross-checks", /Our SHA-256/.test(await run(CROSS)), await run(CROSS));
await open("/interop", `/comparisons with/.test(T.main())`);
await then(`T.select("Lab", "/dnssec")`);
const labs = firstColumn(await run(`T.saved("CSV")`));
say("/interop: the rows shown can be saved", labs.size === 1 && labs.has("/dnssec"), [...labs]);
matrixMissing = true;
await open("/interop", `/The comparisons/.test(T.main())`);
await sleep(2500);
seen = await run(`document.querySelector("main p[aria-live]").innerText`);
say("/interop: a matrix that cannot be loaded is said to be", !/^Loading/.test(seen), seen);

// ---- /cv-qkd --------------------------------------------------------------------------------------------------------------
await open("/cv-qkd", `[...document.querySelectorAll("main button")].some((b) => b.offsetParent && b.innerText.trim() === "▶ Run")`);
await sleep(1500);
// The longest pieces of work of the page's own thread, in that thread's own time: how busy the machine is beside it does not count, and a loop timed the same
// way says how fast it is. A limit on the clock did not hold: on 2027-01-01 a runner of CI took 285 ms where the machine it was set on takes 72 to 88, of a page
// that had not changed. The sixth longest of nine blocks: 1.4 to 2.7 loops with the charts LivePlot.tsx draws, 6.3 to 11.7 with those before it, on twenty
// cores and on two with two busy programs beside it.
const LOOP = `(() => { let x = 0; for (let i = 0; i < 4e6; i++) x = (x * 31 + i) % 1000003; return x; })()`;
async function longestWork(what) {
  const seen = [], done = new Promise((ok) => { traced = (m) => m.method === "Tracing.tracingComplete" ? ok() : seen.push(...m.params.value); });
  await send("Tracing.start", { categories: "disabled-by-default-devtools.timeline,__metadata", transferMode: "ReportEvents" });
  await what();
  await send("Tracing.end");
  await done;
  const main = new Set(seen.filter((e) => e.name === "thread_name" && e.args.name === "CrRendererMain").map((e) => `${e.pid} ${e.tid}`));
  return seen.filter((e) => e.name === "RunTask" && main.has(`${e.pid} ${e.tid}`)).map((e) => (e.tdur ?? 0) / 1000).sort((a, b) => b - a);
}
const loop = (await longestWork(async () => { for (let i = 0; i < 9; i++) await run(LOOP); }))[4];
const work = await longestWork(() => then(`T.click("▶ Run")`, 8000)), blocks = Number(/block (\d+)/.exec(await run("T.main()"))?.[1]);
console.log(`     /cv-qkd: ${blocks} blocks, the longest pieces of work ${work.slice(0, 8).map((x) => x.toFixed(0)).join(", ")} ms, a loop ${loop.toFixed(1)} ms`);
say("/cv-qkd: a run goes on and does not hold the page", blocks >= 4 && work[5] <= 4.5 * loop, `${blocks} blocks, ${(work[5] / loop).toFixed(2)} times the loop`);

console.log(failed ? `${failed} failed` : "all ok");
const gone = new Promise((ok) => chrome.on("exit", ok));
chrome.kill();
await gone;
site.closeAllConnections();
site.close();
// A process of Chrome's can still write there for a moment, and then the folder is not empty.
for (let i = 0; i < 40; i++) try { fs.rmSync(profile, { recursive: true, force: true }); break; } catch { await sleep(250); }
process.exit(failed ? 1 : 0);
