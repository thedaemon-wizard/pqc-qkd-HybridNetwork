/**
 * The steps `/ca` replays, from the hierarchy's record and its path checks
 * (docs/lab-diagrams-design.md section 4): the root signs itself, each tier's request goes
 * up and its certificate comes down, the issuing CA publishes its CRL, and the relying
 * party checks every tier from the root down. Each of the ten ways of breaking it turns
 * red the tier `HIERARCHY_TAMPERS` names, with the check `expectedHierarchyFailure` names,
 * and no other; a refused request issues nothing. Every part a step lights is drawn.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { checkPath, COMPOSITE_DEFAULT, expectedHierarchyFailure, HIERARCHY_TAMPERS, makeHierarchy, makeMlDsaHierarchy,
  type Hierarchy } from "../pki/hierarchy";
import { caEdges, caNodes, caSlots, caSteps } from "./caSteps";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 10, 30, 12));
const ML_DSA = ["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"] as const;
const stepsOf = (h: Hierarchy) => caSteps(h, checkPath(h, new Date(h.madeAt.getTime() + 60_000)));
const resultOf = (steps: ReturnType<typeof caSteps>, tier: string) => steps.filter((s) => s.actor === tier && s.check).at(-1)!;

describe("a hierarchy of ML-DSA alone", () => {
  const h = makeMlDsaHierarchy(ML_DSA, AT, seeded("ca figure"));
  const steps = stepsOf(h);

  it("is made in order, requests up and certificates down, then its CRL, then checked from the root down", () => {
    expect(steps.slice(0, 8).map((s) => s.label)).toEqual(
      ["self-signed", "request", "certificate", "request", "certificate", "request", "certificate", "CRL"]);
    expect(steps.slice(8).map((s) => s.actor)).toEqual(["root", "intermediate", "issuing", "end entity"]);
    expect(steps.slice(8).every((s) => s.check?.ok)).toBe(true);
    expect(resultOf(steps, "end entity").label).toMatch(/^✓ \d+ checks pass, not revoked$/);
  });

  it("lights every tier, both arrows of each tier below the root, and the CRL", () => {
    const lit = new Set(steps.flatMap((s) => s.lights));
    expect([...lit].sort()).toEqual([
      "edge:certificate:end entity", "edge:certificate:intermediate", "edge:certificate:issuing",
      "edge:request:end entity", "edge:request:intermediate", "edge:request:issuing",
      "node:crl", "node:end entity", "node:intermediate", "node:issuing", "node:root",
    ]);
  });

  it("draws every part a step lights, and has a slot for every result", () => {
    const drawn = new Set([...caNodes(h).map((n) => `node:${n.id}`), ...caEdges(h).map((e) => `edge:${e.id}`)]);
    for (const s of steps) for (const id of s.lights) expect(drawn.has(id), id).toBe(true);
    const slots = new Set(caSlots(h).map((s) => s.id));
    for (const s of steps.filter((x) => x.check)) expect(slots.has(s.actor!), s.actor).toBe(true);
  });
});

describe.each(HIERARCHY_TAMPERS.map((t) => [t.id, t] as const))("broken: %s", (id, t) => {
  const h = makeMlDsaHierarchy(ML_DSA, AT, seeded(`ca figure/${id}`), id);
  const steps = stepsOf(h);
  const expected = expectedHierarchyFailure(h, id);

  it(`turns red the ${t.tier} alone, with the check it fails`, () => {
    const red = steps.filter((s) => s.actor && s.check && !s.check.ok).map((s) => s.actor);
    expect(red).toEqual([t.tier]);
    const result = resultOf(steps, t.tier);
    if (id === "request-signature") {
      expect(result.label).toBe("✗ no certificate: its request was refused");
    } else {
      expect(result.label).toBe(`✗ ${expected[0]}${expected.length > 1 ? ` (+${expected.length - 1})` : ""}`);
      expect(result.check!.name).toBe(expected.join(" and "));
    }
  });

  if (id === "request-signature") {
    it("refuses the request: no certificate comes down to the end entity", () => {
      const refused = steps.find((s) => s.label === "request refused")!;
      expect(refused.check).toEqual({ name: expected[0], ok: false });
      expect(steps.flatMap((s) => s.lights)).not.toContain("edge:certificate:end entity");
    });
  }
});

describe("the composite default", () => {
  it("names each tier's composite in its box, and a CRL signed with another key fails both halves", async () => {
    const h = await makeHierarchy(COMPOSITE_DEFAULT, AT, seeded("ca figure/composite"), "crl-other-key");
    expect(caNodes(h).slice(0, 4).map((n) => n.sub)).toEqual(COMPOSITE_DEFAULT.map((n) => n.replace(/^id-/, "")));
    const result = resultOf(stepsOf(h), "end entity");
    expect(result.label).toBe("✗ CRL: ML-DSA part verifies over M' (+1)");
    expect(result.check!.name).toBe("CRL: ML-DSA part verifies over M' and CRL: traditional part verifies over M'");
  });
});
