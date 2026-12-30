/** What /protocol-lab's "How much key must a store hold on a real link?" says on first load, and whose data it is. */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import KeyStoreSection, { minutes } from "./KeyStoreSection";
import data from "../lib/sim/protocolLab/keyStore";

const render = (narrow: boolean) => renderToStaticMarkup(createElement(KeyStoreSection, { narrow }));
const html = render(false);
const text = html.replace(/<!-- -->/g, "").replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/\s+/g, " ");

describe("the section on the key store", () => {
  it("says first that the measurements are published ones and not this project's", () => {
    expect(text).toContain("Published measurements, not this project's.");
    expect(text).toContain("over fibre along railway tracks in the Central Bohemian Region, from 24 January to 13 February 2023");
    expect(text).toContain("How a gap counts, and the store, are this project's calculation, not the authors'.");
    expect(text).not.toMatch(/conform|complian|validated|commercial/i);
  });

  it("answers in one sentence, for both ways of counting a gap", () => {
    expect(text).toContain("A steady demand of 95 % of the mean rate of T12 needs a store of 3.0 minutes of that demand if the link kept its rate through the gaps in the record, and 16.6 minutes if it made no key in them.");
    expect(html).toMatch(/<p role="status" data-key-store="t12"/);
  });

  it("names its limits", () => {
    expect(text).toContain("The record has 623 gaps, intervals longer than 1.5 times the usual 160 seconds; in 510 of them one reading is missing.");
    expect(text).toContain("The published rates are relative to their mean, so the store is in minutes of the demand.");
    expect(text).toContain("There, 95 % of the mean rate would have needed a store of 5.3 days of that demand.");
    expect(text).toContain("the relative standard deviation of the key rate of T12 as (5.26 ± 1.06) %; over all readings published it is 6.06 %.");
    expect(text).toContain("With its 24 hours and 95 % confidence, a demand of 95 % would need 55.8 minutes of that demand.");
    expect(text).toContain("concluded that the implementations until then were not secure");
    expect(text).toContain("from them alone the store would come out at 2.1 minutes");
  });

  it("gives what the licence asks for: title, creator, source, licence and what was changed", () => {
    expect(data.licence).toBe("CC BY 4.0");
    for (const said of [data.title, ...data.creators, `doi:${data.doi}`, data.licence, `Changed: ${data.changes}`]) expect(text).toContain(said);
    for (const href of [data.url, data.licence_url]) expect(html).toContain(`href="${href}"`);
  });

  it("offers both systems as buttons and the demand as a named slider, and draws the demand and both emptiest times", () => {
    expect(html.match(/<button type="button" aria-pressed="(true|false)"[^>]*>(T12|COW)</g)).toHaveLength(2);
    expect(html).toMatch(/<input type="range" min="50" max="99" step="1" aria-valuetext="95 % of the mean rate"/);
    for (const h of [html, render(true)]) {
      expect(h).toMatch(/<svg id="protocol-lab-key-store-svg"[^>]*role="img" aria-label="Hourly key rate of T12/);
      expect(h.match(/data-emptiest=/g)).toHaveLength(2);
      expect(h.match(/data-demand=/g)).toHaveLength(1);
      expect(h).not.toMatch(/NaN|undefined|Infinity/);
    }
    expect(text).toContain("24 Jan 31 Jan 7 Feb 13 Feb");
  });

  it("writes a store in minutes, and never as nothing at all", () => {
    expect([0, 0.04, 3.04, 99.94, 102.96].map(minutes)).toEqual(["less than 0.1 minutes", "less than 0.1 minutes", "3.0 minutes", "99.9 minutes", "103 minutes"]);
  });
});
