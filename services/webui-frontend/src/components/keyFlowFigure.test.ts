/**
 * Tab A's three-layer key-flow figure (src/components/KeyFlowFigure.tsx): the SD-KMS layers as SVG boxes with their
 * numbers, the text alternative, the particles on a Canvas hidden from assistive technology, and its clock of six
 * minutes per block.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import KeyFlowFigure, { KEY_FLOW_SVG_ID, keyFlowLabel } from "./KeyFlowFigure";
import { NETWORK_DEFAULTS } from "../lib/sim/classicalKeyAssignment";
import { keyFlowAt } from "../lib/sim/keyFlowClock";

const ODD = /\bNaN\b|\bundefined\b|Infinity|\[object /;
const draw = (block: number, narrow = false) => renderToStaticMarkup(createElement(KeyFlowFigure, {
  settings: { ...NETWORK_DEFAULTS }, block, running: false, reducedMotion: false, narrow,
}));

describe("the three-layer key-flow figure", () => {
  it("draws the QKD, KMS and application layers with the link, the provider's buffer, the agents and the encryptors", () => {
    const html = draw(0);
    expect(html).toContain(`id="${KEY_FLOW_SVG_ID}"`);
    for (const t of ["QKD layer", "KMS layer", "Application layer", "QKD provider&#x27;s buffer", "KMS agents fetch 1 key/s", "IPsec encryptors, 4 nodes"]) {
      expect(html).toContain(t);
    }
    expect((html.match(/data-box=/g) ?? []).length).toBe(4);
    expect((html.match(/data-arrow=/g) ?? []).length).toBe(3);
    expect(html).toContain('data-key-flow-particles');
    expect(html).toMatch(/<canvas aria-hidden="true"/);
    expect(html).not.toMatch(ODD);
  });

  it("each block is six minutes of the SD-KMS run, and the buffer's numbers are the model's", () => {
    const at = keyFlowAt({ ...NETWORK_DEFAULTS }, 3 * 360);
    const html = draw(3);
    expect(html).toContain('data-minutes="18"');
    expect(html).toContain(`${Math.round(at.buffer).toLocaleString("en-US")} of 10,000 keys`);
    expect(keyFlowLabel({ ...NETWORK_DEFAULTS }, 3)).toContain("at 18 minutes of a one-hour run");
    expect(keyFlowLabel({ ...NETWORK_DEFAULTS }, 10)).toContain("10,000 of 10,000 keys (full)");
  });

  it("has a narrow layout of four boxes stacked, for a phone", () => {
    const html = draw(1, true);
    expect(html).toContain('data-layout="narrow"');
    expect((html.match(/data-box=/g) ?? []).length).toBe(4);
    expect(html).not.toMatch(ODD);
  });
});
