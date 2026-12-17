/**
 * /cv-qkd's receiver model as the page draws it (src/components/CvQkdReceiverPart.tsx):
 * what it calls itself, its controls, and what it says of a block the linear-range check
 * discards and of one with the model off. The words are read where they are written, so
 * that the page and the every-tab gate (scripts/spa_tabs_smoke.py, phase `run`) cannot
 * drift apart.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import {
  ADDED_LABEL, HIDE_LABEL, MODEL_NOTE, OFFSET_LABEL, RANGE_LABEL, RECEIVER_LABEL, ReceiverControls, ReceiverReadout,
} from "./CvQkdReceiverPart";
import { RUN_DEFAULTS, linkAt, runBlock } from "../lib/sim/cvqkdRun";
import { RECEIVER_DEFAULTS } from "../lib/sim/cvqkdReceiver";
import { figureLine, noKeyText, runLine, stageTexts } from "../lib/sim/cvqkdRunView";
import { EMPTY_RUN } from "../lib/sim/cvqkdRunner";
import { PAGE_DEFAULTS, PAGE_LENGTH_KM } from "../lib/sim/cvqkdWdm";

const LINK = linkAt({ ...PAGE_DEFAULTS }, 20, true);
const ON = { ...RUN_DEFAULTS, receiver: { ...RECEIVER_DEFAULTS, on: true } };
const ODD = /\bNaN\b|\bundefined\b|\bInfinity\b|\[object /;
const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the receiver model's controls", () => {
  it("say what the model is before anything is set, and are all there, off by default", () => {
    expect(MODEL_NOTE).toBe("a model of the page's own simulated receiver, after Qin et al. (2018); not a test of any device");
    const html = renderToStaticMarkup(createElement(ReceiverControls, { link: LINK, settings: RUN_DEFAULTS, onSettings: () => undefined }));
    expect(text(html)).toContain(MODEL_NOTE);
    for (const label of [RECEIVER_LABEL, RANGE_LABEL, OFFSET_LABEL, ADDED_LABEL]) expect(html).toContain(`aria-label="${label.replace(/'/g, "&#x27;")}"`);
    expect(text(html)).toContain(HIDE_LABEL);
    expect(html).not.toMatch(/type="checkbox"[^>]*checked/);
    expect(text(html)).toContain("Sec. VIII b");
    expect(text(html)).not.toMatch(ODD);
  });
});

describe("what it says of a block", () => {
  it("with the model on: the check discards the block, and its estimates sit beside the channel as simulated", () => {
    const b = runBlock(LINK, ON, 20261213, 0);
    expect(b.check.flagged).toBe(true);
    const html = renderToStaticMarkup(createElement(ReceiverReadout, { last: b, link: LINK, narrow: false }));
    const t = text(html);
    expect(html).toContain('data-check-flagged="true"');
    expect(t).toContain("Discarded by the check.");
    expect(t).toContain(MODEL_NOTE);
    expect((html.match(/<tr>/g) ?? []).length).toBe(5); // the head and four rows
    expect(t).toContain("The estimate is biased");
    expect(t).toContain("would not be secret");
    expect(t).toContain("The check discards the block, so none of those bits is counted.");
    expect(t).not.toMatch(ODD);
    // The words the every-tab gate reads in the page's line for such a block.
    const line = runLine({ ...EMPTY_RUN, blocks: 1, last: b }, LINK);
    expect(line).toContain(noKeyText(b, LINK));
    for (const say of ["the linear-range check's interval", "Alice and Bob discard it before reconciliation"]) expect(line).toContain(say);
  });

  it("with the model off: the check passes, and there is nothing to set beside the estimates", () => {
    const b = runBlock(LINK, RUN_DEFAULTS, 20261213, 0);
    const html = renderToStaticMarkup(createElement(ReceiverReadout, { last: b, link: LINK, narrow: false }));
    expect(html).toContain('data-check-flagged="false"');
    expect(text(html)).toContain("with the receiver model off");
    expect(html).not.toContain("<table");
    expect(renderToStaticMarkup(createElement(ReceiverReadout, { last: null, link: LINK, narrow: false }))).toBe("");
  });
});

describe("the figure's boxes with the model on", () => {
  it("keep each line inside its box, as cvQkdRunSvgLightsWhatRan.test.ts holds them without it, and say what the check did", () => {
    const models = [{ ...RECEIVER_DEFAULTS, on: true }, { ...RECEIVER_DEFAULTS, on: true, offset: -1000, linearRange: 1000, addedNoise: 10 },
                    { ...RECEIVER_DEFAULTS, on: true, offset: 0, addedNoise: 0 }];
    for (const receiver of models) {
      const s = { ...RUN_DEFAULTS, receiver };
      const b = runBlock(LINK, s, 20261213, 0);
      for (const state of [EMPTY_RUN, { ...EMPTY_RUN, blocks: 1, last: b }]) {
        for (const box of stageTexts(LINK, s, PAGE_LENGTH_KM, 0.0132, 1, state)) {
          const most = ["alice", "channel", "bob"].includes(box.id) ? 41 : 29;
          expect(box.lines.length).toBeLessThanOrEqual(3);
          for (const line of box.lines) {
            expect(line.length, `${box.id}: ${line}`).toBeLessThanOrEqual(most);
            expect(line).not.toMatch(ODD);
          }
        }
      }
      const estimation = stageTexts(LINK, s, PAGE_LENGTH_KM, 0.0132, 1, { ...EMPTY_RUN, blocks: 1, last: b }).find((x) => x.id === "estimation")!;
      expect(estimation.lines[0]).toBe(b.check.flagged ? "the check discards the block" : "the check passes");
      if (b.check.flagged) expect(figureLine({ ...EMPTY_RUN, blocks: 1, last: b })).toMatch(/the linear-range check discards the block\.$/);
    }
  });
});
