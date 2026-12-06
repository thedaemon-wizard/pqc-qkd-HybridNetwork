/**
 * The interop matrix's data and helpers (checklist row 4.4k.1): every upstream reference is owner/repo#N and links to
 * GitHub, the summary counts what the rows hold, and the page says it is the repository's record of its own tests,
 * not a certification. tests/test_interop_matrix_matches_the_repo.py (row 7.30) holds the rows to the repository.
 */
import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import data from "./interopMatrix.json";
import { matrixSummary, upstreamUrl, type InteropEntry } from "./interopMatrix";
import InteropMatrix from "../../pages/InteropMatrix";

const rows = data as InteropEntry[];
const HERE = new URL(".", import.meta.url).pathname;

describe("the interop matrix", () => {
  it("links each upstream report to GitHub, and refuses anything else", () => {
    const refs = rows.flatMap((e) => e.known_differences.map((d) => d.upstream).filter((u): u is string => !!u));
    expect(refs.length).toBeGreaterThan(10);
    for (const r of refs) expect(upstreamUrl(r)).toMatch(/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/issues\/\d+$/);
    expect(upstreamUrl("letsencrypt/pebble#583")).toBe("https://github.com/letsencrypt/pebble/issues/583");
    expect(() => upstreamUrl("not a reference")).toThrow();
  });

  it("counts what the rows hold", () => {
    const s = matrixSummary(rows);
    expect(s.entries).toBe(rows.length);
    expect(s.implementations).toBe(new Set(rows.map((e) => e.implementation)).size);
    expect(s.upstream).toBeLessThanOrEqual(s.differences);
    expect(new Set(rows.map((e) => e.lab))).toEqual(new Set(["/pki", "/ca", "/tls", "/pgp", "/dnssec", "CBOM"]));
  });

  it("says, before any row, that it is the repository's record of its own tests and not a certification", () => {
    const shown = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(InteropMatrix)))
      .replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");
    expect(shown).toMatch(/It is the repository's record of its own tests, not a certification of anything/);
    expect(shown).not.toMatch(/\b(validated|certified|compliant|approved)\b/i);
    const page = readFileSync(join(HERE, "../../pages/InteropMatrix.tsx"), "utf8");
    expect(page).not.toMatch(/fetch\(|https?:\/\/(?!github\.com)/);
  });
});
