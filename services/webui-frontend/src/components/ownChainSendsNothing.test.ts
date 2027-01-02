import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const read = (f: string) => readFileSync(new URL(f, import.meta.url), "utf8");

/** /tls says of a pasted chain that nothing is sent or kept (checklist row 4.4m.11). */
describe("the panel for a reader's own certificates", () => {
  it("has no way to send or keep what is pasted", () => {
    for (const f of ["./OwnChainPanel.tsx", "../lib/tls/ownChain.ts"]) {
      expect(read(f), f).not.toMatch(/fetch\(|XMLHttpRequest|sendBeacon|WebSocket|EventSource|localStorage|sessionStorage|indexedDB|document\.cookie|history\.|useSearchParams|import\(|ExportToolbar/);
    }
    // The one file it saves goes to the reader's device: without `gallery` nothing is uploaded (lib/exporters.ts).
    expect(read("./OwnChainPanel.tsx").match(/downloadCSV\([^\n]*/g)).toEqual(['downloadCSV("tls-own-chain", r.links.map((x) => ({ ...x, keyExchange: r.exchange?.group ?? "" })))} disabled={!r.links.length}>Save as CSV</Button>']);
    expect(read("../lib/exporters.ts")).toContain("if (!opts.gallery) return;");
  });
});
