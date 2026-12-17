/**
 * /cv-qkd's phase model as the page draws it (src/components/CvQkdPhasePart.tsx): what it
 * calls itself, its controls, and what its readout says of a block with the option on and
 * of one with it off. The words are read where they are written, so that the page and the
 * every-tab gate (scripts/spa_tabs_smoke.py, phase `run`) cannot drift apart.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import {
  LINEWIDTH_LABEL, PHASE_LABEL, PHASE_NOTE, PILOTS_AVERAGED_LABEL, PILOT_INTERVAL_LABEL, PILOT_PHOTONS_LABEL,
  PhaseControls, PhaseReadout, SYMBOL_RATE_LABEL,
} from "./CvQkdPhasePart";
import { RUN_DEFAULTS, linkAt, runBlock } from "../lib/sim/cvqkdRun";
import { PHASE_DEFAULTS } from "../lib/sim/cvqkdPhase";
import { PAGE_DEFAULTS } from "../lib/sim/cvqkdWdm";

const LINK = linkAt({ ...PAGE_DEFAULTS }, 20, true);
const ON = { ...RUN_DEFAULTS, phase: { ...PHASE_DEFAULTS, on: true } };
const ODD = /\bNaN\b|\bundefined\b|\bInfinity\b|\[object /;
const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the phase model's controls", () => {
  it("say what the model is before anything is set, are all there, and are off by default", () => {
    expect(PHASE_NOTE).toBe("a model of the page's own simulation, after Marie and Alléaume (2017); not a test of any device");
    expect(PHASE_DEFAULTS.on).toBe(false);
    const html = renderToStaticMarkup(createElement(PhaseControls, { link: LINK, settings: RUN_DEFAULTS, onSettings: () => undefined }));
    const t = text(html);
    expect(t).toContain(PHASE_NOTE);
    for (const label of [PHASE_LABEL, LINEWIDTH_LABEL, SYMBOL_RATE_LABEL, PILOT_INTERVAL_LABEL, PILOT_PHOTONS_LABEL, PILOTS_AVERAGED_LABEL])
      expect(html).toContain(`aria-label="${label.replace(/'/g, "&#x27;")}"`);
    expect(html).not.toMatch(/type="checkbox"[^>]*checked/);
    expect(t).toContain("Eq. (6) and Eq. (18)");
    expect(t).toContain("Eq. (14)");
    expect(t).toContain("Eq. (8)");
    expect(t).not.toMatch(ODD);
  });
});

describe("what its readout says of a block", () => {
  it("with the option on: the excess noise the residual phase adds, beside the block's estimate", () => {
    const b = runBlock(LINK, ON, 20261214, 0);
    expect(b.phase).not.toBeNull();
    const html = renderToStaticMarkup(createElement(PhaseReadout, { last: b, link: LINK, narrow: false }));
    const t = text(html);
    expect(t).toContain("The residual phase noise adds");
    expect((html.match(/<tr>/g) ?? []).length).toBeGreaterThanOrEqual(4);
    expect(t).toContain("V_est");
    expect(t).not.toMatch(ODD);
  });

  it("with the option off: nothing to read, and no readout at all", () => {
    const b = runBlock(LINK, RUN_DEFAULTS, 20261214, 0);
    expect(b.phase).toBeNull();
    expect(renderToStaticMarkup(createElement(PhaseReadout, { last: b, link: LINK, narrow: false }))).toBe("");
    expect(renderToStaticMarkup(createElement(PhaseReadout, { last: null, link: LINK, narrow: false }))).toBe("");
  });
});
