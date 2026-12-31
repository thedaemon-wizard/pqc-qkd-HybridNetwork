/**
 * The interop matrix's data and helpers (checklist row 4.4k.1): every upstream reference is owner/repo#N and links to
 * GitHub, the summary counts what the rows hold, and the page says it is the repository's record of its own tests,
 * not a certification. tests/test_interop_matrix_matches_the_repo.py (row 7.30) holds the rows to the repository.
 */
import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import data from "./interopMatrix.json";
import { differencesLine, matrixSummary, shortVersion, upstreamUrl, type InteropEntry } from "./interopMatrix";
import InteropMatrix from "../../pages/InteropMatrix";
import { isPostQuantum, SHIPPED, SYSTEMS, type System } from "../tls/shippedPairs";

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

  it("holds every known difference as a summary with its upstream report or null, so no bullet shows empty", () => {
    for (const e of rows) {
      for (const k of e.known_differences as unknown[]) {
        expect(typeof k, e.id).toBe("object");
        const d = k as { summary?: unknown; upstream?: unknown };
        expect(typeof d.summary === "string" && d.summary.trim().length > 0, e.id).toBe(true);
        expect(d.upstream === null || typeof d.upstream === "string", e.id).toBe(true);
      }
    }
  });

  it("counts what the rows hold", () => {
    const s = matrixSummary(rows);
    expect(s.entries).toBe(rows.length);
    expect(s.implementations).toBe(new Set(rows.map((e) => e.implementation)).size - 2); // OpenSSL and strongSwan have two names each
    expect(s.upstream).toBeLessThanOrEqual(s.differences);
    expect(new Set(rows.map((e) => e.lab))).toEqual(new Set(["/pki", "/ca", "/tls", "/pgp", "/dnssec", "/cv-qkd", "CBOM"]));
  });

  it("gives the version on a closed row without its explanation, and a commit by seven digits", () => {
    expect(shortVersion("v2.1.0 (commit c9999d77599a9f0f0281ad745ad59a83f177b22c)")).toBe("v2.1.0");
    expect(shortVersion("commit c0cfeee0654850a5f407628a00381e6e685227cd")).toBe("commit c0cfeee");
    for (const e of rows) {
      const [start, commit = ""] = shortVersion(e.version).split(/(?<=\b[0-9a-f]{7})(?=$| )/);
      expect(start.trim().length, e.id).toBeGreaterThan(0);
      expect(e.version.startsWith(start), `${e.id}: ${start}${commit}`).toBe(true);
    }
  });

  it("says on a closed row how many differences it names and how many have an upstream report", () => {
    const d = (upstream: string | null) => ({ summary: "x", upstream });
    expect(differencesLine({ known_differences: [] })).toBe("no difference named");
    expect(differencesLine({ known_differences: [d(null)] })).toBe("1 known difference");
    expect(differencesLine({ known_differences: [d(null), d("a/b#1")] })).toBe("2 known differences, 1 with an upstream report");
    // The page folds nothing it does not count: what a row holds is read from the same entry, under that line.
    const page = readFileSync(join(HERE, "../../pages/InteropMatrix.tsx"), "utf8");
    const folded = /<details>([\s\S]*?)<\/details>/.exec(page)![1];
    for (const field of ["differencesLine(e)", "e.what_is_checked", "e.known_differences.map", "e.checklist_rows", "e.ci_job", "e.version", "e.licence"]) expect(folded).toContain(field);
  });

  it("says, before any row, that it is the repository's record of its own tests and not a certification", () => {
    const shown = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(InteropMatrix)))
      .replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");
    expect(shown).toMatch(/It is the repository's record of its own tests, not a certification of anything/);
    expect(shown).not.toMatch(/\b(validated|certified|compliant|approved)\b/i);
    const page = readFileSync(join(HERE, "../../pages/InteropMatrix.tsx"), "utf8");
    expect(page).not.toMatch(/fetch\(|https?:\/\/(?!github\.com)/);
    expect(shown).toMatch(/One end upgraded before the other .*checklist row 2\.20.*checklist row 4\.4g\.53.*checklist row 4\.4m\.3/);
  });

  it("says of releases against each other what CI's table holds: the hybrid only where both ends have it (row 4.4g.53)", () => {
    const pairs = readFileSync(join(HERE, "../../../../../tools/go-skew/expected.tsv"), "utf8").trim().split("\n").slice(1).map((l) => l.split("\t"));
    const ends = ["go1.23.12", "go1.24.13", "go1.27.5", "go1.27.5-line1.23", "openssl-3.5"];
    expect(new Set(pairs.map(([c, s]) => `${c} ${s}`)).size).toBe(ends.length ** 2);
    const without = new Set(["go1.23.12", "go1.27.5-line1.23"]);
    for (const [client, server, group] of pairs) {
      const both = client === "go1.23.12" && server === "go1.23.12" ? "X25519Kyber768Draft00" : "X25519MLKEM768";
      if (group.includes("768")) expect(group, `${client} to ${server}`).toBe(both);
      expect(group === "X25519MLKEM768", `${client} to ${server}`).toBe(!without.has(client) && !without.has(server));
    }
  });

  it("says of OpenSSH releases what the record of the Linux systems holds: OpenSSH 8.9's client is classical with every server, a later one where the server has none of its hybrids (row 4.4m.3)", () => {
    const { systems, pairs } = SHIPPED, plain = SYSTEMS.filter((n) => !systems[n].set);
    expect([plain.length, systems["Ubuntu 22.04"].openssh]).toEqual([10, "8.9p1"]);
    for (const p of pairs) {
      const c = systems[p.client as System], s = systems[p.server as System], shared = c.ssh_client.some((m) => isPostQuantum(m) && s.ssh_server.includes(m));
      expect(isPostQuantum(p.ssh), `${p.client} to ${p.server}`).toBe(c.openssh !== "8.9p1" && shared);
    }
  });
});
