/**
 * Where the level-routing figure draws its two routes and its captions (levelRoutingView.ts): every hop from the
 * decision's first node, each route on its own side of a link so a link both take shows both, and the captions'
 * plates, sized for the longest caption, clear of each other and of the nodes on every layout (checklist row 4.4c.31).
 */
import { describe, expect, it } from "vitest";

import { compareRouting } from "./levelRouting";
import { CAPTION_TEMPLATE, DEMAND_NUMBER_R, ROUTE_OFFSET, demandNumberAt, hopSegments } from "./levelRoutingView";
import { rateNetwork } from "./manyDemands";
import { PRESETS, presetById } from "./publishedNetworks";
import { formatBits } from "../../replay/levelRoutingSteps";
import { nodeBox, placeEdgeLabels, type Box } from "./view";

const touch = (a: Box, b: Box) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;

describe("the routes", () => {
  const secoqc = presetById("secoqc-vienna-2008");

  it("are drawn hop by hop from the decision's first node", () => {
    const segs = hopSegments(secoqc, { nodes: ["FRM", "ERD", "SIE", "BRT"], linkIds: ["ERD-FRM", "SIE-ERD", "SIE-BRT"] }, -1, 0);
    const at = (id: string) => secoqc.nodes.find((n) => n.id === id)!;
    expect(segs.map((s) => s.hop)).toEqual([0, 1, 2]);
    expect([segs[0].x1, segs[0].y1]).toEqual([at("FRM").x, at("FRM").y]);
    expect([segs[2].x2, segs[2].y2]).toEqual([at("BRT").x, at("BRT").y]);
    expect(segs[1].length).toBeCloseTo(Math.hypot(at("SIE").x - at("ERD").x, at("SIE").y - at("ERD").y), 9);
  });

  it("put the two routes on opposite sides of a shared link, whichever way each crosses it", () => {
    const one = hopSegments(secoqc, { nodes: ["SIE", "BRT"], linkIds: ["SIE-BRT"] }, -1, ROUTE_OFFSET)[0];
    const other = hopSegments(secoqc, { nodes: ["BRT", "SIE"], linkIds: ["SIE-BRT"] }, 1, ROUTE_OFFSET)[0];
    const same = hopSegments(secoqc, { nodes: ["BRT", "SIE"], linkIds: ["SIE-BRT"] }, -1, ROUTE_OFFSET)[0];
    // SIE (230, 80) to BRT (230, 250) is vertical: the sides are 2 x the offset apart in x, whatever the direction.
    expect(Math.abs(one.x1 - other.x2)).toBeCloseTo(2 * ROUTE_OFFSET, 9);
    expect(one.x1).toBeCloseTo(same.x2, 9);
  });

  it("refuses a link or node the layout does not have", () => {
    expect(() => hopSegments(secoqc, { nodes: ["FRM", "XXX"], linkIds: ["ERD-FRM"] }, 1, 1)).toThrow(/no node XXX/);
    expect(() => hopSegments(secoqc, { nodes: ["FRM", "ERD"], linkIds: ["NO-LINK"] }, 1, 1)).toThrow(/no link NO-LINK/);
  });
});

describe.each(PRESETS.map((p) => [p.meta.id, p] as const))("the captions on %s", (_id, preset) => {
  const placed = placeEdgeLabels(preset, () => CAPTION_TEMPLATE);
  const plates = [...placed.values()];

  it("have a plate for every link, inside the canvas, touching no other plate and no node", () => {
    const [W, H] = preset.viewBox;
    expect([...placed.keys()].sort()).toEqual(preset.links.map((l) => l.id).sort());
    for (const b of plates) {
      expect(b.x >= 0 && b.y >= 0 && b.x + b.w <= W && b.y + b.h <= H, b.linkId).toBe(true);
      for (const n of preset.nodes) expect(touch(b, nodeBox(n)), `${b.linkId} and ${n.id}`).toBe(false);
      for (const o of plates) if (o !== b) expect(touch(b, o), `${b.linkId} and ${o.linkId}`).toBe(false);
    }
  });

  it("are sized for the longest caption any replayed draw writes", () => {
    for (const table of ["three", "supply"] as const) {
      for (const ex of compareRouting(preset, { table }).examples) {
        for (const [id, d] of Object.entries(ex.links)) {
          expect(`level ${d.level} · ${formatBits(d.supplyBits)}`.length, id).toBeLessThanOrEqual(CAPTION_TEMPLATE.length);
        }
      }
    }
  });
});

describe("the numbers of the demands", () => {
  // Until 2026-12-30 the place was counted along the way a demand travels, so 1 one way and 2 the other lay on each other.
  // On a phone two short links of Tokyo's have no room for five of them, only for fewer.
  it.each([["wide", 6, []], ["compact", 9, ["tokyo-2010 K1-O1", "tokyo-2010 K2-O2"]]] as const)("do not hide one another on the links (%s)", (form, gap, short) => {
    const r = DEMAND_NUMBER_R[form], crowded: string[] = [];
    for (const p of PRESETS) for (const { id } of rateNetwork(p).links) {
      const at = [1, 2, 3, 4, 5].map((d) => demandNumberAt(p, id, d, (d - 2.5) * gap, form === "compact"));
      if (at.some((u, i) => at.slice(i + 1).some((v) => Math.hypot(u.x - v.x, u.y - v.y) < 2 * r))) crowded.push(`${p.meta.id} ${id}`);
    }
    expect(crowded).toEqual(short);
  });
});
