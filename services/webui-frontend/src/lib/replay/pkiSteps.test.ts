/**
 * The steps `/pki` replays, read from the page's own record (checklist row 4.4f.18): the root's key and certificate,
 * the end entity's key and certificate, then every check the page's tables list, in their order and with their names,
 * each outlining the parts of the chain it reads; each way of breaking the chain stops the replay at the first check it
 * fails, the one `expectedToFail` names first, and names the others the table shows failing. Every part a step lights,
 * reads or changes is drawn, in both layouts, and the narrow one fits a 320 px screen.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import {
  checkBroken, checkChain, expectedToFail, makeChain, makeMlDsaChain, TAMPERS, tamper, type Chain, type TamperId,
} from "../pki/build";
import {
  clip, describeRun, EDGE_IDS, partIds, pkiFigure, pkiSteps, readsOf, slotLines, textWidth, wrap, type ChainFigure, type ChainStep,
  type PkiRun,
} from "./pkiSteps";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 11, 4, 12));
const SLOW_MS = 120_000;
const good = (chain: Chain): PkiRun => ({ chain, reports: checkChain(chain.root.cert, chain.leaf.cert, chain.madeAt), broken: null });
async function broken(chain: Chain, id: TamperId): Promise<PkiRun> {
  const t = await tamper(chain, id, seeded(`figure/${id}`));
  return { chain, reports: checkBroken(chain, t), broken: { id, t } };
}
const checksOf = (steps: ChainStep[]) => steps.filter((s) => s.check);

type TextBox = { what: string; x: number; y: number; w: number; h: number };
/** A text as a box a little larger than its glyphs: as wide as `textWidth` says, from its ascenders to its descenders. */
function textBox(what: string, x: number, y: number, size: number, anchor: "start" | "middle" | "end", bold = false): TextBox {
  const w = textWidth(what, size, bold);
  return { what, x: anchor === "start" ? x : anchor === "middle" ? x - w / 2 : x - w, y: y - 0.75 * size, w, h: 0.97 * size };
}
/** Every text the figure writes whatever the step: the parts, the header, the arrows, the ticks' counts, the dashed box. */
function fixedTexts(f: ChainFigure): TextBox[] {
  const out = [textBox(f.header.text, f.header.x, f.header.y, f.font.title, "start", true)];
  for (const b of f.boxes) for (const t of b.texts) out.push(textBox(t.text, t.x, t.y, t.size, t.anchor, !!t.weight));
  for (const e of f.edges) if (e.label) out.push(textBox(e.label.text, e.label.x, e.label.y, f.font.value, e.label.anchor));
  for (const t of f.ticks) out.push(textBox(`${t.count} of ${t.count} checks`, t.caption.x, t.caption.y, f.font.value, "start"));
  out.push(textBox(f.ci.title, f.ci.x + 10, f.ci.y + 17, f.font.label, "start", true));
  f.ci.lines.forEach((l, k) => out.push(textBox(l, f.ci.x + 10, f.ci.y + 17 + (k + 1) * f.ci.lineH, f.font.value, "start")));
  return out;
}
/** What the figure writes for the step shown, in its box at the bottom. */
const stepTexts = (f: ChainFigure, step: ChainStep | undefined) => slotLines(f, step).map((l, k) =>
  textBox(l.text, f.slot.x + 10, f.slot.y + 6 + (k + 1) * f.slot.lineH - 3, l.muted ? f.font.value : f.font.title, "start", !l.muted));
const overlaps = (a: TextBox, b: TextBox) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
/** The pairs of texts that touch. */
function touching(boxes: TextBox[]): string[] {
  const out: string[] = [];
  for (let a = 0; a < boxes.length; a++) {
    for (let b = a + 1; b < boxes.length; b++) if (overlaps(boxes[a], boxes[b])) out.push(`"${boxes[a].what}" and "${boxes[b].what}"`);
  }
  return out;
}
const drawn = (f: ChainFigure) => new Set([...f.boxes.map((b) => b.id), ...f.edges.map((e) => e.id)]);

/** ML-DSA alone, and composites with each kind of traditional part, as root and as end entity. */
const CHAINS = [
  ["ML-DSA-65", "ML-DSA-44"],
  ["id-MLDSA65-ECDSA-P256-SHA512", "id-MLDSA44-Ed25519-SHA512"],
  ["id-MLDSA87-Ed448-SHAKE256", "ML-DSA-44"],
  ["id-MLDSA44-RSA2048-PSS-SHA256", "id-MLDSA65-RSA3072-PKCS15-SHA512"],
] as const;

describe("a chain of ML-DSA alone, as the page first makes it", () => {
  const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44", AT, seeded("figure/first"));
  const run = good(chain);
  const steps = pkiSteps(run);

  it("makes the root's key and certificate, then the end entity's, then runs the page's checks in the page's order", () => {
    expect(steps.slice(0, 4).map((s) => s.label)).toEqual(["root key", "root certificate", "end-entity key", "end-entity certificate"]);
    const table = run.reports.flatMap((r) => r.checks.map((c) => `${r.which}: ${c.name}`));
    expect(checksOf(steps).map((s) => `${s.actor}: ${s.check!.name}`)).toEqual(table);
    expect(table).toHaveLength(28);
    expect(steps).toHaveLength(32);
    expect(steps.every((s) => !s.failure && (!s.check || s.check.ok))).toBe(true);
  });

  it("says each check as the table does, passing, with the detail the table gives", () => {
    const sig = steps.find((s) => s.actor === "end entity" && s.check?.name === "signature verifies over the TBSCertificate")!;
    const row = run.reports[1].checks.find((c) => c.name === "signature verifies over the TBSCertificate")!;
    expect(sig.label).toBe("✓ signature verifies over the TBSCertificate");
    expect(sig.text).toBe(`The end entity's certificate, checked with the root's key: signature verifies over the TBSCertificate. It passes: ${row.detail}.`);
    expect(sig.slot.context).toBe("End entity · check 4 of 14 · with the root's key");
    expect(sig.tick).toEqual({ who: "end entity", index: 3, of: 14 });
  });

  it("outlines what each check reads: the signature with the issuer's key and the TBSCertificate, the names, the identifiers", () => {
    const reads = (who: string, name: string) => steps.find((s) => s.actor === who && s.check?.name === name)!.reads;
    expect(reads("root", "signature verifies over the TBSCertificate")).toEqual(["root.sig", "root.key", "root.tbs"]);
    expect(reads("end entity", "signature verifies over the TBSCertificate")).toEqual(["leaf.sig", "root.key", "leaf.tbs"]);
    expect(reads("root", "issuer is its own subject")).toEqual(["root.issuer", "root.subject"]);
    expect(reads("end entity", "issuer is the root's subject")).toEqual(["leaf.issuer", "root.subject"]);
    expect(reads("end entity", "authority key identifier is the issuer key's")).toEqual(["leaf.aki", "root.ski"]);
    expect(reads("end entity", "valid at the time asked")).toEqual(["leaf.validity", "clock"]);
    expect(reads("root", "may sign certificates")).toEqual(["root.ku"]);
  });

  it("shows the time asked from the first check that reads it, and it is when the chain was made", () => {
    const first = steps.findIndex((s) => s.lights.includes("clock"));
    expect(steps[first].check?.name).toBe("valid at the time asked");
    expect(steps.filter((s) => s.lights.includes("clock"))).toHaveLength(1);
    expect(describeRun(run).clock.value).toBe("2026-12-04T12:00:00Z");
  });

  it("draws no M' and no part of a key or a signature: nothing here is a composite", () => {
    const ids = partIds(describeRun(run));
    expect(ids.filter((x) => x.endsWith(".ml") || x.endsWith(".trad") || x.endsWith(".mprime"))).toEqual([]);
    expect(ids).toContain("leaf.aki");
    expect(ids).not.toContain("root.aki");
  });
});

describe.each(CHAINS)("a %s root over a %s end entity", (rootAlg, leafAlg) => {
  let chain: Chain;
  const runs: [string, PkiRun][] = [];
  beforeAll(async () => {
    chain = await makeChain(rootAlg, leafAlg, AT, seeded(`figure/${rootAlg}/${leafAlg}`));
    runs.push(["good", good(chain)]);
    for (const t of TAMPERS) if (expectedToFail(chain, t.id) !== null) runs.push([t.id, await broken(chain, t.id)]);
  }, SLOW_MS);

  it("knows the parts every check of every run reads, and draws every part a step lights, reads or changes, in both layouts", () => {
    for (const [name, run] of runs) {
      const steps = pkiSteps(run);
      for (const r of run.reports) {
        for (const c of r.checks) {
          const ctx = { side: r.which === "root" ? "root" : "leaf", key: "root.key", keyHalves: false, aki: true, ownKey: true } as const;
          expect(readsOf(c.name, ctx), `${name}: ${c.name}`).not.toBeNull();
        }
      }
      for (const narrow of [false, true]) {
        const ids = drawn(pkiFigure(run, narrow));
        for (const s of steps) {
          for (const id of [...s.lights, ...s.reads, ...(s.changes ?? [])]) expect(ids.has(id), `${name} (${narrow ? "narrow" : "wide"}): ${s.label}: ${id}`).toBe(true);
        }
        for (const e of EDGE_IDS) expect(ids.has(e)).toBe(true);
      }
    }
  });

  it("passes every check, unbroken, and lights every part it draws by its end", () => {
    const run = runs[0][1];
    const steps = pkiSteps(run);
    expect(steps.some((s) => s.failure || (s.check && !s.check.ok))).toBe(false);
    const lit = new Set(steps.flatMap((s) => s.lights));
    const parts = partIds(describeRun(run));
    expect(parts.filter((p) => !lit.has(p))).toEqual([]);
    expect(checksOf(steps)).toHaveLength(run.reports[0].checks.length + run.reports[1].checks.length);
  });

  it("names a composite's parts, and reads each half of its signature with the same half of its key, over M'", () => {
    const run = runs[0][1];
    const steps = pkiSteps(run);
    const composite = chain.root.alg.kind === "composite";
    const ml = steps.find((s) => s.actor === "end entity" && s.check?.name === "ML-DSA part verifies over M'");
    const trad = steps.find((s) => s.actor === "end entity" && s.check?.name === "traditional part verifies over M'");
    expect(!!ml).toBe(composite);
    if (composite) {
      expect(ml!.reads).toEqual(["leaf.sig.ml", "root.key.ml", "leaf.mprime", "leaf.tbs"]);
      expect(trad!.reads).toEqual(["leaf.sig.trad", "root.key.trad", "leaf.mprime", "leaf.tbs"]);
      expect(describeRun(run).rootKey.halves).toEqual([`${chain.root.alg.set.name} part`, "traditional part"]);
    }
    if (chain.leaf.alg.kind === "composite") {
      const enc = steps.find((s) => s.actor === "end entity" && s.check?.name === "its traditional part is encoded as RFC 10073 section 4 asks")!;
      expect(enc.reads).toEqual(["leaf.spki.trad"]);
    }
    const rsa = /RSA/.test(rootAlg);
    expect(steps[0].text.includes("by the browser's WebCrypto")).toBe(rsa);
  });

  it("stops each way of breaking it at the first check it fails, the one expectedToFail names first, and names the others", () => {
    for (const [id, run] of runs.slice(1)) {
      const steps = pkiSteps(run);
      const expected = expectedToFail(chain, id as TamperId)!;
      const last = steps[steps.length - 1];
      expect(last.check, id).toEqual({ name: expected[0], ok: false });
      expect(last.actor, id).toBe("end entity");
      expect(last.failure, id).toMatchObject({ message: expected[0], from: "end entity", by: "the checks" });
      expect(last.slot.label, id).toBe(`✗ ${expected[0]}: the checks stop here`);
      const rest = expected.slice(1);
      expect(last.text, id).toContain(rest.length
        ? `and ${rest.length} more ${rest.length === 1 ? "fails" : "fail"}: ${rest.join("; ")}.` : "this is the only one that fails.");
      // Nothing before it fails, and the root passes all its checks.
      expect(steps.slice(0, -1).filter((s) => s.check && !s.check.ok), id).toEqual([]);
      expect(checksOf(steps).filter((s) => s.actor === "root"), id).toHaveLength(run.reports[0].checks.length);
      // The breakage is a step of its own, before the checks, saying what the page says it changed.
      const b = steps.find((s) => s.label === "broken")!;
      expect(b.text, id).toContain(run.broken!.t.what);
      expect(b.changes!.length, id).toBeGreaterThan(0);
      expect(steps.indexOf(b), id).toBe(4);
    }
  });

  it("checks the end entity with what the breakage gives: another root key, or one part of the root's", () => {
    for (const [id, run] of runs.slice(1)) {
      const spec = describeRun(run);
      const want = id === "other-key" ? "other.key" : id === "strip-ml-dsa" ? "root.key.ml" : id === "strip-traditional" ? "root.key.trad" : "root.key";
      expect(spec.issuer.id, id).toBe(want);
      expect(!!spec.otherKey, id).toBe(id === "other-key");
      const steps = pkiSteps(run);
      const sig = steps.find((s) => s.actor === "end entity" && s.check && /verifies/.test(s.check.name));
      if (sig) expect(sig.reads.some((p) => p.startsWith(want)), `${id}: ${sig.reads}`).toBe(true);
    }
  });

  it("is placed inside its figure, in both layouts, each field's name and value apart", () => {
    for (const [name, run] of runs) {
      for (const narrow of [false, true]) {
        const f = pkiFigure(run, narrow);
        expect(f.width).toBe(narrow ? 340 : 760);
        for (const b of f.boxes) {
          expect(b.x >= 0 && b.y >= 0 && b.x + b.w <= f.width && b.y + b.h <= f.height, `${name} ${b.id}`).toBe(true);
          for (const t of b.texts) {
            const w = textWidth(t.text, t.size, !!t.weight);
            const left = t.anchor === "start" ? t.x : t.anchor === "middle" ? t.x - w / 2 : t.x - w;
            expect(left >= b.x && left + w <= b.x + b.w, `${name} ${narrow ? "narrow" : "wide"} ${b.id}: "${t.text}"`).toBe(true);
          }
          const [label, value] = b.texts;
          if (b.kind === "row" && value && value.anchor === "end") {
            expect(label.x + textWidth(label.text, label.size) + 8 <= value.x - textWidth(value.text, value.size), `${name} ${b.id}`).toBe(true);
          }
        }
        for (const e of f.edges) for (const [x, y] of e.points) expect(x >= 0 && x <= f.width && y >= 0 && y <= f.height).toBe(true);
        for (const line of f.ci.lines) expect(textWidth(line, f.font.value)).toBeLessThanOrEqual(f.ci.w - 20);
      }
    }
  });

  it("writes no text over another, at any step, in either layout, and says every step within its box", () => {
    const wrong: string[] = [];
    for (const [name, run] of runs) {
      const steps = pkiSteps(run);
      for (const narrow of [false, true]) {
        const f = pkiFigure(run, narrow);
        const where = `${name} ${narrow ? "narrow" : "wide"}`;
        const fixed = fixedTexts(f);
        wrong.push(...touching(fixed).map((t) => `${where}: ${t}`));
        wrong.push(...fixed.filter((t) => t.x < 0 || t.x + t.w > f.width).map((t) => `${where}: "${t.what}" leaves the figure`));
        for (let i = -1; i < steps.length; i++) {
          const said = stepTexts(f, steps[i]);
          if (said.length > f.slot.lines) wrong.push(`${where} at ${i}: ${said.length} lines`);
          for (const t of said) {
            if (t.x + t.w > f.slot.x + f.slot.w - 6 || t.y + t.h > f.slot.y + f.slot.h) wrong.push(`${where} at ${i}: "${t.what}" leaves its box`);
          }
          wrong.push(...touching(said).map((t) => `${where} at ${i}: ${t}`));
        }
      }
    }
    expect(wrong).toEqual([]);
  });
});

describe("the narrow layout", () => {
  const chain = makeMlDsaChain("ML-DSA-87", "ML-DSA-65", AT, seeded("figure/narrow"));
  const f = pkiFigure(good(chain), true);

  it("is 340 wide, so that the 262 px a 320 px screen leaves the figure draws no text under 8 px", () => {
    const shown = 320 - 2 * 16 - 2 * 13;
    const sizes = [f.font.title, f.font.label, f.font.value, ...f.boxes.flatMap((b) => b.texts.map((t) => t.size))];
    expect(Math.min(...sizes) * (shown / f.width)).toBeGreaterThanOrEqual(8);
    expect(f.narrow).toBe(true);
  });

  it("puts the end entity's column under the root's, and each key right above its certificate", () => {
    const at = (id: string) => f.boxes.find((b) => b.id === id)!;
    expect(at("leaf.cert").y).toBeGreaterThan(at("root.cert").y + at("root.cert").h);
    expect(at("root.cert").y).toBeGreaterThan(at("root.key").y + at("root.key").h);
    expect(at("leaf.cert").y).toBeGreaterThan(at("leaf.key").y + at("leaf.key").h);
    expect(at("clock").y).toBeLessThan(at("leaf.key").y);
  });
});

describe("wrapping text to a width", () => {
  it("keeps every line within the width, and cuts a word wider than a line", () => {
    const text = "Job frontend: RFC 9881's certificates (Appendix C) and RFC 10073's (Appendix E) through these checks";
    for (const width of [60, 140, 300]) {
      const lines = wrap(text, width, 11);
      for (const l of lines) expect(textWidth(l, 11)).toBeLessThanOrEqual(width);
      expect(lines.join(" ").replace(/\s+/g, "")).toBe(text.replace(/\s+/g, ""));
    }
    expect(wrap("MLDSA87-ECDSA-brainpoolP384r1-SHA512", 80, 10).every((l) => textWidth(l, 10) <= 80)).toBe(true);
  });

  it("clips to a number of lines, the last ending in an ellipsis", () => {
    const lines = clip("one two three four five six seven eight nine ten", 60, 11, 2);
    expect(lines).toHaveLength(2);
    expect(lines[1].endsWith("…")).toBe(true);
    expect(textWidth(lines[1], 11)).toBeLessThanOrEqual(60);
    expect(clip("short", 60, 11, 2)).toEqual(["short"]);
  });
});
