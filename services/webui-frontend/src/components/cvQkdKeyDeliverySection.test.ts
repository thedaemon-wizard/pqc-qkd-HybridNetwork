/**
 * /cv-qkd's key-ID delivery as the page draws it: it calls itself a simulation, offers the scenarios and policies,
 * names the Key Lab's 256-bit keys, and is empty before a block has made one.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it } from "vitest";

import KeyDeliverySection, {
  DELIVER_LABEL, DELIVERY_KEY_LABEL, DELIVERY_POLICY_LABEL, DELIVERY_SCENARIO_LABEL, KEY_DELIVERY_NOTE,
  KEY_DELIVERY_TITLE,
} from "./KeyDeliverySection";
import { DELIVERY_POLICIES, DELIVERY_SCENARIOS } from "../lib/sim/keyDelivery";
import { EMPTY_KEYLAB, KEYLAB_DEFAULTS, addBlockKeys } from "../lib/sim/keyLab";
import { resetKeyLab, setKeyLabState } from "../lib/sim/keyLabStore";

const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&amp;/g, "&").replace(/\s+/g, " ");

beforeEach(() => resetKeyLab());

describe("the key-ID delivery's section", () => {
  it("calls itself a simulation and says the pool has no 256-bit key before a block", () => {
    const html = renderToStaticMarkup(createElement(KeyDeliverySection, { block: 0 }));
    const t = text(html);
    expect(t).toContain(KEY_DELIVERY_TITLE);
    expect(t).toContain(KEY_DELIVERY_NOTE);
    expect(t).toContain("no 256-bit key in the pool");
    expect(html).toContain(`aria-label="${DELIVERY_KEY_LABEL}"`);
    expect(html).toContain(`aria-label="${DELIVERY_SCENARIO_LABEL}"`);
    expect(html).toContain(`aria-label="${DELIVERY_POLICY_LABEL}"`);
    for (const s of DELIVERY_SCENARIOS) expect(t).toContain(s.label);
    for (const p of DELIVERY_POLICIES) expect(t).toContain(p.label);
    expect(t).toContain(DELIVER_LABEL);
  });

  it("names a live 256-bit key from the Key Lab's pool and offers the delivery button", () => {
    setKeyLabState(addBlockKeys({ ...EMPTY_KEYLAB, settings: { ...KEYLAB_DEFAULTS } }, 20261222, 1, 512));
    const html = renderToStaticMarkup(createElement(KeyDeliverySection, { block: 1 }));
    expect(html).toMatch(/<option[^>]*>[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}<\/option>/);
    expect(text(html)).toContain("2 live 256-bit key(s) at block 1");
    expect(html).not.toMatch(/<button[^>]*disabled[^>]*>Deliver one key/);
  });
});
