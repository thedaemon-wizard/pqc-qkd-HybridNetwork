import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

import { pageHeads } from "./pageHeads.ts";
import { thirdPartyLicences } from "./thirdPartyLicences.ts";

/**
 * The @noble/post-quantum version that is actually installed, injected as
 * `__NOBLE_PQ_VERSION__` so /pqc names the library the bundle shipped.
 *
 * It was a hand-typed literal in src/lib/sim/pqc.ts that stayed at 0.7.0 after
 * the dependency moved to 0.7.1, so the page footer and the exported run log
 * misattributed every result. Read from the installed package rather than from
 * package.json's range: the range says what is allowed, this says what was
 * bundled. Read with fs because the package's `exports` map does not expose
 * its package.json. No fallback: without node_modules there is no build.
 */
const installed = (pkg: string): string => JSON.parse(readFileSync(
  fileURLToPath(new URL(`./node_modules/${pkg}/package.json`, import.meta.url)),
  "utf8")).version;
const NOBLE_PQ_VERSION = installed("@noble/post-quantum");

/**
 * The four @noble libraries a CBOM of /pki, /tls or /ca names as implementing its
 * algorithms (src/lib/cbom/cbom.ts), read the same way and for the same reason:
 * the CBOM says which version did the work, so it is the installed one.
 */
const NOBLE_VERSIONS = Object.fromEntries(
  ["@noble/post-quantum", "@noble/curves", "@noble/hashes", "@noble/ciphers"].map((pkg) => [pkg, installed(pkg)]));

/**
 * The licence files of the npm packages in the bundle, in dist-licences/ beside
 * dist/ (thirdPartyLicences.ts says why it is not inside it); the image copies
 * them to /usr/share/licenses/npm/.
 */
const ROOT = fileURLToPath(new URL(".", import.meta.url));
const licences = thirdPartyLicences(ROOT, fileURLToPath(new URL("./dist-licences", import.meta.url)));

export default defineConfig({
  plugins: [react(), licences.main, pageHeads()],
  worker: {
    plugins: () => [licences.worker()],
  },
  // react-plotly.js loads all of plotly.js, 1.4 MB (gzip) with maps and some forty kinds of chart. Its core draws lines and
  // points; a file that draws another kind registers it (src/plotlyParts.test.ts checks that it does).
  resolve: { alias: [{ find: /^plotly\.js\/dist\/plotly$/, replacement: "plotly.js/lib/core" }] },
  // The unit tests run without a window, which plotly.js reads as it loads; they put a stand-in for react-plotly.js.
  test: { alias: [{ find: /^plotly\.js\/lib\/\w+$/, replacement: fileURLToPath(new URL("./src/lib/noPlotly.ts", import.meta.url)) }] },
  // The minifier rewrites index.html's inline <style>, and the site's Content-Security-Policy allows that block by its
  // hash (deploy/Caddyfile). scripts/csp_smoke.py is what fails.
  build: { cssMinify: false },
  define: {
    // Node's name for the global object, which plotly.js's parts use.
    global: "globalThis",
    __NOBLE_PQ_VERSION__: JSON.stringify(NOBLE_PQ_VERSION),
    __NOBLE_VERSIONS__: JSON.stringify(NOBLE_VERSIONS),
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:8000",
      // The "/ws" dev-proxy entry was removed 2026-08-28 alongside the
      // matching nginx location: webui-backend declares no websocket
      // routes and nothing in src/ opens a socket, so this forwarded
      // upgrades to a 404 in development exactly as nginx did in
      // production. Keeping it would have made the dev server disagree
      // with the deployed one about a route that works in neither.
    },
  },
});
