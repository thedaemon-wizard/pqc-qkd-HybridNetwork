/**
 * The labs offer WebM and GIF only where something moves (docs/lab-diagrams-design.md
 * section 2, rule 6). The export toolbar offers them unless a page passes
 * `animated={false}`; until 2026-11-30 none of `/pki`, `/tls` and `/ca` did, so each offered
 * ten seconds of video of a page that does not move. A lab whose figure replays
 * (`useReplay`) keeps them; one without a replay must pass `animated={false}`, as `/pgp`
 * does from its first version (2026-12-03).
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const HERE = new URL(".", import.meta.url).pathname;
const LABS = { "/pki": "PkiLab.tsx", "/tls": "TlsLab.tsx", "/ca": "CaLab.tsx", "/pgp": "PgpLab.tsx" } as const;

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

it("/tls and /ca replay so far; /pki and /pgp do not yet", () => {
  const replaying = Object.values(LABS).filter((f) => /useReplay\(/.test(readFileSync(join(HERE, f), "utf8")));
  expect(replaying).toEqual(["TlsLab.tsx", "CaLab.tsx"]);
});
