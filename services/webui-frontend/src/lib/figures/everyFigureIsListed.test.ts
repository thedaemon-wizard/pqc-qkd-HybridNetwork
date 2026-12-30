/** docs/figures.md has every drawing of the pages, every published figure they are compared with, and tests that exist (checklist row 4.2.14). */
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import * as sources from "./sourceFigures";

const SRC = join(new URL(".", import.meta.url).pathname, "../.."), DOC = readFileSync(join(SRC, "../../../docs/figures.md"), "utf8");
const listed = [...DOC.matchAll(/`((?:components|pages|lib)\/[\w./]+\.tsx?)`/g)].map((m) => m[1]);
/** What draws: an svg, a canvas with the role of an image, and what fills in the shared flow figure. Not a comment that names an svg. */
const drawings = readdirSync(SRC, { recursive: true, encoding: "utf8" }).filter((f) => /\.tsx$/.test(f) && !/\.test\./.test(f))
  .filter((f) => /role="img"|<svg [a-z]|<FlowFigureSvg /.test(readFileSync(join(SRC, f), "utf8"))).filter((f) => f !== "components/FlowFigureSvg.tsx");

describe("docs/figures.md", () => {
  it("lists every drawing", () => {
    expect(drawings.length).toBeGreaterThan(30);
    expect(drawings.filter((f) => !listed.includes(f))).toEqual([]);
  });
  it("names every published figure that a drawing is compared with", () => {
    const figures = Object.values(sources).map((f) => f.source);
    expect(figures.length).toBeGreaterThan(16);
    expect(figures.filter((s) => !DOC.includes(s))).toEqual([]);
  });
  it("names no file that is not there", () => {
    expect(listed.filter((f) => !existsSync(join(SRC, f)))).toEqual([]);
  });
});
