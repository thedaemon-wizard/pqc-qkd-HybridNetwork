/**
 * The marker in index.html keeps plotly.js from inserting an inline <style>.
 *
 * deploy/Caddyfile sends a Content-Security-Policy that allows one inline
 * <style>, the block in index.html, by its hash. plotly.js inserts one more as
 * it loads, unless `#plotly.js-style-global.no-inline-styles` exists first: its
 * src/lib/dom.js then returns before creating the stylesheet. The rules come
 * from dist/plotly.css instead, which src/main.tsx imports, so the build serves
 * them as a file.
 *
 * Read from the files, like the other source guards here. Whether a browser
 * then reports no violation is scripts/csp_smoke.py, which CI runs on the build.
 */
import { describe, expect, it } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

const HERE = new URL(".", import.meta.url).pathname;
const ROOT = join(HERE, "..");
const INDEX = readFileSync(join(ROOT, "index.html"), "utf8");
const MAIN = readFileSync(join(HERE, "main.tsx"), "utf8");
const PLOTLY = readFileSync(join(ROOT, "node_modules/plotly.js/src/lib/dom.js"), "utf8");

/** Opening tags inside index.html's body, comments removed. */
function bodyTags(): string[] {
  const body = INDEX.slice(INDEX.indexOf("<body>") + "<body>".length).replace(/<!--[\s\S]*?-->/g, "");
  return [...body.matchAll(/<[a-z][^>]*>/g)].map((m) => m[0]);
}

describe("CSP marker for plotly.js", () => {
  it("has the marker plotly.js checks before inserting its stylesheet", () => {
    expect(PLOTLY).toContain("matches('.no-inline-styles')");
    expect(PLOTLY).toContain("'plotly.js-style-' + uid");
    expect(bodyTags()).toContain('<div id="plotly.js-style-global" class="no-inline-styles" hidden>');
  });

  it("imports plotly.js's stylesheet in place of the inline rules", () => {
    expect(MAIN).toMatch(/^import "plotly\.js\/dist\/plotly\.css";$/m);
    expect(readFileSync(join(ROOT, "node_modules/plotly.js/dist/plotly.css"), "utf8")).toContain(".modebar");
  });

  it("keeps the marker out of the React root and before the script", () => {
    const tags = bodyTags();
    const root = tags.indexOf('<div id="root">');
    expect(root).toBeGreaterThan(0);
    expect(tags.slice(0, root).every((t) => t.endsWith(" hidden>"))).toBe(true);
    expect(tags.findIndex((t) => t.startsWith("<script"))).toBeGreaterThan(root);
  });
});
