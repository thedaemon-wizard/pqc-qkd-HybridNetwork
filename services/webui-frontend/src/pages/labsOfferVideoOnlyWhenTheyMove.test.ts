/**
 * The labs offer WebM and GIF only where something moves (docs/lab-diagrams-design.md
 * section 2, rule 6). The export toolbar offers them unless a page passes
 * `animated={false}`; until 2026-11-30 none of `/pki`, `/tls` and `/ca` did, so each offered
 * ten seconds of video of a page that does not move. A lab whose figure replays
 * (`useReplay`) keeps them; one without a replay must pass `animated={false}`, as `/pgp`
 * did from its first version (2026-12-03) until its figure replayed (2026-12-03, row 4.4i.7). `/dnssec`
 * replays from its first version (2026-12-04, row 4.4j.3), and `/pki` since its figure replays its chain
 * (2026-12-04, row 4.4f.19).
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const HERE = new URL(".", import.meta.url).pathname;
const LABS = { "/pki": "PkiLab.tsx", "/tls": "TlsLab.tsx", "/ca": "CaLab.tsx", "/pgp": "PgpLab.tsx", "/dnssec": "DnssecLab.tsx" } as const;

describe.each(Object.entries(LABS))("%s", (_route, file) => {
  const page = readFileSync(join(HERE, file), "utf8");
  const toolbar = page.slice(page.indexOf("<ExportToolbar"), page.indexOf("/>", page.indexOf("<ExportToolbar")));

  it("mounts one export toolbar", () => {
    expect(page.match(/<ExportToolbar/g)).toHaveLength(1);
  });

  it("offers WebM and GIF only if its figure replays", () => {
    const replays = /useReplay\(/.test(page);
    expect(/animated=\{false\}/.test(toolbar)).toBe(!replays);
  });
});

it("all five labs replay, /pki the last to", () => {
  const replaying = Object.values(LABS).filter((f) => /useReplay\(/.test(readFileSync(join(HERE, f), "utf8")));
  expect(replaying).toEqual(["PkiLab.tsx", "TlsLab.tsx", "CaLab.tsx", "PgpLab.tsx", "DnssecLab.tsx"]);
});
