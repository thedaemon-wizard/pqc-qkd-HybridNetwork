/**
 * The layered figure (components/QkdnLayersFigure.tsx) and what each tab puts in it (lib/sim/layersContent.ts):
 * ITU-T Y.3800 Fig. 3's four bands in its order (and its two managers beside them), ITU-T Y.3802's line names, keys solid and synchronisation and control dotted,
 * every box and label inside the figure, no label over a line, tab C's key layers dimmed, and the text alternatives.
 * The every-tab gate measures the same in a browser (VERIFICATION_CHECKLIST row 4.4l.42).
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import QkdnLayersFigure, { QKDN_LAYERS_MANAGERS, QKDN_LAYERS_NAMES_NOTE, layersLayout, type LayersContent } from "./QkdnLayersFigure";
import { layersForTabA, layersForTabB, layersForTabC } from "../lib/sim/layersContent";
import { NETWORK_DEFAULTS } from "../lib/sim/classicalKeyAssignment";
import type { BlockResult, RunLink } from "../lib/sim/cvqkdRun";

const link = { vA: 10, transmittance: 0.38, eta: 0.426, beta: 0.95 } as unknown as RunLink;
const block = { index: 0, finalBits: 1_802_508 } as unknown as BlockResult;
const TABS: [string, LayersContent][] = [
  ["a", layersForTabA({ block, blocks: 1, link, keys: 256, settings: { ...NETWORK_DEFAULTS }, disclosed: 5e7 })],
  ["b", layersForTabB({ blockAB: block, blockBA: { ...block, finalBits: 1_000 } as BlockResult, disclosed: 5e7, beta: 0.95 })],
  ["c", layersForTabC({ TA: 0.8, VB: 20, m: 5e7, N: 1e8, beta: 0.95, stage: null })],
];
/** A label's box, from its anchor and an 11 px font's width per character (generous: 6.4 px). */
function labelBox(l: { lx: number; ly: number; anchor: string; label: string }) {
  const w = l.label.length * 6.4;
  const x0 = l.anchor === "middle" ? l.lx - w / 2 : l.anchor === "end" ? l.lx - w : l.lx;
  return { x0, x1: x0 + w, y0: l.ly - 9, y1: l.ly + 2 };
}

describe("the layered figure", () => {
  for (const [tab, c] of TABS) {
    for (const narrow of [false, true]) {
      it(`tab ${tab.toUpperCase()}, ${narrow ? "narrow" : "wide"}: four bands, boxes and labels inside, no label over a line`, () => {
        const v = layersLayout(c, narrow);
        expect(v.bands.map((b) => b.text)).toEqual(["Service layer", "QKDN control layer", "Key management layer", "Quantum layer"]);
        // Fig. 3's managers: the user network's beside the service layer, the QKDN's beside the other three.
        expect(v.managers.map((m) => [m.id, m.arrows.length])).toEqual(narrow ? [] : [["user-manager", 1], ["qkdn-manager", 4]]);
        for (const m of v.managers) {
          expect(m.x + m.w).toBeLessThanOrEqual(v.W);
          expect(Math.max(...v.boxes.map((b) => b.x + b.w))).toBeLessThan(m.x);
        }
        for (const b of v.boxes) {
          expect(b.x).toBeGreaterThanOrEqual(0);
          expect(b.x + b.w).toBeLessThanOrEqual(v.W);
          expect(b.y + b.h).toBeLessThanOrEqual(v.H);
          for (const t of b.lines) expect(28 + t.length * 6.4).toBeLessThanOrEqual(b.w + 4);
        }
        for (const l of v.links) {
          const box = labelBox(l);
          expect(box.x0).toBeGreaterThanOrEqual(0);
          expect(box.x1).toBeLessThanOrEqual(v.W);
          for (const m of v.links) {
            const [x0, x1] = [Math.min(m.x0, m.x1) - 1, Math.max(m.x0, m.x1) + 1], [y0, y1] = [Math.min(m.y0, m.y1) - 1, Math.max(m.y0, m.y1) + 1];
            const hit = box.x0 < x1 && box.x1 > x0 && box.y0 < y1 && box.y1 > y0;
            expect(hit, `"${l.label}" over the line ${m.id}`).toBe(false);
          }
        }
      });
    }
  }

  it("names the lines as ITU-T Y.3802 does, keys solid and synchronisation and control dotted", () => {
    const v = layersLayout(TABS[0][1], false);
    const kind = Object.fromEntries(v.links.map((l) => [l.id, l.kind]));
    expect(kind).toMatchObject({ Qqc: "quantum", Qsync: "sync", Qdist: "sync", "Kq-1-a": "key", "Kq-1-b": "key", "Kx-1": "key",
                                 "Ak-a": "key", "Ak-b": "key", Ax: "data", Ck: "control", Cq: "control" });
    expect(v.boundaryY).not.toBeNull();
    const html = renderToStaticMarkup(createElement(QkdnLayersFigure, { content: TABS[0][1], block: 1, motion: "still", periodMs: 1000, narrow: false }));
    expect(html).toContain(QKDN_LAYERS_NAMES_NOTE.replace(/'/g, "&#x27;"));
    expect(html).toContain(QKDN_LAYERS_MANAGERS.replace(/'/g, "&#x27;"));
    expect(html).toContain('stroke-dasharray="2 4"');
    expect(html).toContain('data-boundary');
    expect(html).toContain('aria-hidden="true"');
  });

  it("dims tab C's key management and service layers, and says why", () => {
    const html = renderToStaticMarkup(createElement(QkdnLayersFigure, { content: TABS[2][1], block: 0, motion: "still", periodMs: 1000, narrow: false }));
    expect(html.match(/opacity="0\.45"/g)).toHaveLength(4);
    expect(TABS[2][1].label).toContain("makes no key");
    expect(TABS[2][1].rates).toEqual({ generate: 6, fetch: 0, consume: 0 });
  });

  it("carries tab A's block, the Key Lab's keys and SD-KMS's stores, and tab B's two links", () => {
    const a = TABS[0][1];
    expect(a.qkdB).toEqual(["QKD module: Bob", "block 1: 1,802,508 bits counted", expect.stringMatching(/^buffer [0-9,]+ of 10,000 \(SD-KMS\)$/)]);
    expect(a.kmA).toBe("Key Lab: 256 key(s)");
    expect(a.label).toContain("Block 1: 1,802,508 bits counted, 256 key(s) in the Key Lab.");
    expect(a.label).toContain("SD-KMS (Makris et al., Fig. 1) at 6 minutes of a one-hour run");
    const b = TABS[1][1];
    expect(b.kmA).toBe("1,803,508 bits, both links");
    expect(b.quantum.map((q) => [q.id, q.arrow])).toEqual([["Qqc-1", "end"], ["Qqc-2", "start"], ["Qdist", "both"]]);
  });
});
