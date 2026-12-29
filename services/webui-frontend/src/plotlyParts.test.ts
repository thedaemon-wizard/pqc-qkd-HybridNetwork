/**
 * vite.config.ts gives react-plotly.js the core of plotly.js, which draws lines and points, and not the whole library. A
 * chart of a kind that its file has not registered is drawn as lines and points, with no error on the page.
 */
import { readFileSync, readdirSync } from "node:fs";
import { expect, it } from "vitest";

const files = (readdirSync(new URL(".", import.meta.url), { recursive: true }) as string[])
  .filter((f) => /\.tsx$/.test(f)).map((f) => [f, readFileSync(new URL(f, import.meta.url), "utf8")] as const)
  .filter(([, src]) => /from "(react-plotly\.js|\.\/LivePlot)"/.test(src));
/** The kinds of chart plotly.js has: one file each in its lib/. */
const all = new Set(readdirSync(new URL("../node_modules/plotly.js/lib", import.meta.url)).map((f) => f.replace(/\.js$/, "")));
const kinds = (src: string) => new Set([...src.matchAll(/\btype: "([a-z0-9]+)"/g)].map((m) => m[1]).filter((k) => all.has(k)));

it("registers every kind of chart in the file that draws it", () => {
  expect(files.length).toBeGreaterThan(6);
  const drawn: string[] = [];
  for (const [file, src] of files) {
    for (const kind of kinds(src)) {
      if (kind === "scatter") continue;
      drawn.push(kind);
      expect(src, `${file} draws ${kind}`).toContain(`import ${kind} from "plotly.js/lib/${kind}";`);
      expect(/^Plotly\.register\(\[(.*)\]\);$/m.exec(src)?.[1].split(", "), file).toContain(kind);
    }
  }
  expect(drawn.sort()).toEqual(["contour", "sankey", "surface"]);
});

it("is told of no other import of the whole library", () => {
  const config = readFileSync(new URL("../vite.config.ts", import.meta.url), "utf8");
  expect(config).toContain('replacement: "plotly.js/lib/core"');
  for (const [file, src] of files) expect(src, file).not.toMatch(/from "plotly\.js(\/dist[^"]*)?"/);
});
