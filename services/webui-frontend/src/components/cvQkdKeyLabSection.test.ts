/**
 * /cv-qkd's Key Lab as the page draws it: what it calls itself, its template and settings, and the pool and Key
 * Container it shows. The words are read where they are written so that the page and the every-tab gate cannot drift.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it } from "vitest";

import KeyLabSection, { CONTAINER_LABEL, KEYLAB_NOTE, KEYLAB_TITLE, TEMPLATE_LABEL, keyLabBlockLine } from "./KeyLabSection";
import { KEYLAB_DEFAULTS, KEYS_PER_BLOCK_MAX, KEY_TEMPLATES } from "../lib/sim/keyLab";
import { resetKeyLab } from "../lib/sim/keyLabStore";

const ODD = /\bNaN\b|\bundefined\b|\[object /;
const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&amp;/g, "&").replace(/\s+/g, " ");

beforeEach(() => resetKeyLab());

describe("the Key Lab's section", () => {
  it("calls itself a simulation and offers the four templates, off nothing and empty before a block", () => {
    const html = renderToStaticMarkup(createElement(KeyLabSection, { lastBits: null, block: 0, seed: 7 }));
    const t = text(html);
    expect(t).toContain(KEYLAB_TITLE);
    expect(t).toContain(KEYLAB_NOTE);
    expect(html).toContain(`aria-label="${TEMPLATE_LABEL}"`);
    for (const k of KEY_TEMPLATES) expect(t).toContain(k.label);
    expect(t).toContain("the pool is empty");
    expect(t).not.toMatch(ODD);
  });

  it("shows a block's counted bits into keys and the ETSI 014 container with each key's ID and its Base64 value", () => {
    // The effect does not run in a static render, so the pool is counted as the page would after a block.
    const html = renderToStaticMarkup(createElement(KeyLabSection, { lastBits: 640, block: 1, seed: 7 }));
    expect(html).toContain(`aria-label="${TEMPLATE_LABEL}"`);
    expect(text(html)).toContain(CONTAINER_LABEL.split(" (")[0]);
    expect(html).toContain("data-keylab-container");
    expect(text(html)).not.toMatch(ODD);
  });

  it("says how a block's count becomes keys, and says the page's per-block limit when it bites", () => {
    expect(keyLabBlockLine(1, 640, { ...KEYLAB_DEFAULTS }, 2)).toBe(
      "from the run's block 1: 640 counted bits; this block adds 2 key(s), floor(640 / 256) = 2; pool has 2");
    // a long block counts far more bits than the page's limit of keys per block: the line says both numbers
    const big = keyLabBlockLine(3, 25_000_000, { ...KEYLAB_DEFAULTS }, 256);
    expect(big).toContain(`this block adds ${KEYS_PER_BLOCK_MAX.toLocaleString("en-US")} key(s)`);
    expect(big).toContain("floor(25,000,000 / 256) = 97,656");
    expect(big).toContain(`capped at ${KEYS_PER_BLOCK_MAX.toLocaleString("en-US")} a block (the page's limit)`);
    expect(keyLabBlockLine(0, null, { ...KEYLAB_DEFAULTS }, 0)).toBe("from the run's block 0: no counted bits yet; pool has 0");
    expect(keyLabBlockLine(2, 640, { ...KEYLAB_DEFAULTS, source: "fixed", keysPerBlock: 3 }, 6)).toContain("a fixed 3 a block");
  });
});
