/**
 * A visitor downloads the page they open, not all eighteen. Until 2026-12-29 every address fetched one file of 2.0 MB
 * (gzip), most of it a plotting library that five pages use; / now fetches 0.10 MB. One static import of a page, here or in
 * a file that every page shares, would bring that back without a sign.
 */
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

const read = (f: string) => readFileSync(new URL(f, import.meta.url), "utf8");
/** The files a first visit always fetches: main.tsx and what it reaches by static imports inside src/. */
function shell(): Record<string, string> {
  const seen: Record<string, string> = {};
  const queue = ["./main.tsx"];
  while (queue.length) {
    const file = queue.pop()!;
    if (file in seen) continue;
    seen[file] = read(file);
    for (const [, to] of seen[file].matchAll(/^(?:import|export) (?!type )[^;]*?from "(\.{1,2}\/[^"]+)";/gm)) {
      const base = new URL(to, new URL(file, "file:///")).pathname.slice(1);
      const found = [".tsx", ".ts", ""].map((e) => `./${base}${e}`).find((f) => { try { read(f); return true; } catch { return false; } });
      if (found) queue.push(found);
    }
  }
  return seen;
}

it("fetches a page's file only when the page is opened", () => {
  const files = Object.keys(shell());
  expect(files).toContain("./App.tsx");
  expect(files.filter((f) => f.startsWith("./pages/"))).toEqual([]);
  expect([...read("./App.tsx").matchAll(/lazy\(\(\) => import\("\.\/pages\//g)]).toHaveLength(18);
  expect([...read("./pages/RunningStack.tsx").matchAll(/lazy\(\(\) => import\("/g)]).toHaveLength(5);
});

it("keeps the plotting and 3D libraries and the cryptography out of what every page fetches", () => {
  for (const [file, src] of Object.entries(shell())) expect(src, file).not.toMatch(/from "(react-plotly\.js|plotly\.js|three|@noble\/)/);
});

it("loads the site again, once, when a new build has replaced the file", () => {
  const main = read("./main.tsx");
  expect(main).toMatch(/addEventListener\("vite:preloadError"/);
  expect(main).toMatch(/if \(Date\.now\(\) - last < 60_000\) return;/);
});
