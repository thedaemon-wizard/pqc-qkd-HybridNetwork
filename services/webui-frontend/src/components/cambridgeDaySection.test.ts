/** What /protocol-lab's "A day of the Cambridge network" says on first load, and whose data it is. */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import CambridgeDaySection from "./CambridgeDaySection";
import data from "../lib/sim/protocolLab/cambridgeDay";

const render = (narrow: boolean) => renderToStaticMarkup(createElement(CambridgeDaySection, { narrow }));
const html = render(false);
const text = html.replace(/<!-- -->/g, "").replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");

describe("the section on the measured day", () => {
  it("says first whose measurements they are, and gives both sets of counts in one sentence", () => {
    expect(text).toContain("Published measurements, not this project's.");
    expect(text).toContain("Measured: 186 refills, 9 over the link, 142 round by ENGI while it was out, and 35 over the link again. In the replay: 183, that is 9, 139 and 35. The store never ran below 799 keys in the measurement or 797 in the replay.");
    expect(text).not.toMatch(/conform|complian|validated|reproduce/i);
  });

  it("names what the replay was given, and what the record shows beside the article's text", () => {
    expect(text).toContain("It is given how fast they took them, 0.43 a second, and when the link was out, so the number of refills nearly follows.");
    expect(text).toContain("the record has one every 2.3");
    expect(text).toContain("Each new key took about 162 bytes through a tunnel");
    expect(text).toContain("At this pace that is 560 bit/s of QKD key. CAPE-TREL made 2.58 Mbit/s on average over 580 days, some 4600 times as much.");
  });

  it("gives what the licence asks for, and draws both stores and every refill of the part shown", () => {
    for (const said of [data.creators, data.title, `doi:${data.doi}`, data.licence, `Changed: ${data.changes}`]) expect(text).toContain(said);
    for (const href of [data.url, data.licence_url]) expect(html).toContain(`href="${href}"`);
    for (const h of [html, render(true)]) {
      expect(h).toMatch(/<svg id="protocol-lab-cambridge-day-svg"[^>]*role="img" aria-label="Keys in the store of TREL and CAPE/);
      expect(h.match(/<polyline/g)).toHaveLength(2);
      expect([h.match(/data-refill="measured"/g)!.length, h.match(/data-refill="replayed"/g)!.length]).toEqual([23, 22]);
      expect(h).not.toMatch(/NaN|undefined|Infinity/);
    }
  });
});
