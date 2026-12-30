/** What /protocol-lab's "Many demands at once" says on first load, and that its figure's captions fit their plates. */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import ManyDemandsSection, { demandsRun, pairsRun, rateText } from "./ManyDemandsSection";
import { CAPTION_TEMPLATE } from "../lib/sim/protocolLab/levelRoutingView";
import { ROUTE_RULES, rateNetwork } from "../lib/sim/protocolLab/manyDemands";
import { presetById } from "../lib/sim/protocolLab/publishedNetworks";

const html = renderToStaticMarkup(createElement(ManyDemandsSection, { narrow: false }));
const text = html.replace(/<!-- -->/g, "").replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/\s+/g, " ");

describe("the section on many demands", () => {
  it("says that it is a simulation, what it takes as given, and that no document it read sets the rules", () => {
    expect(text).toContain("Simulation in your browser. A relayed key is spent on every link of its route");
    expect(text).toContain("The average rates the sources published are taken as constant capacities, which the real links did not have.");
    expect(text).toContain("No ITU-T or ETSI document we read sets a routing metric or a rule for sharing");
    expect(text).toContain("Nothing here says which is better in general.");
    expect(text).toContain("Nothing here claims to follow a Recommendation.");
    expect(text).not.toMatch(/conform|complian/i);
  });

  it("offers the networks with a choice, and says in a line each why not the others", () => {
    const options = /aria-label="Network for many demands".*?<\/select>/.exec(html)![0].match(/value="[^"]+"/g);
    expect(options).toEqual(['value="cambridge-2019"', 'value="secoqc-vienna-2008"', 'value="tokyo-2010"', 'value="nicosia-2026-n1"']);
    expect(text).toContain("MadQCI, Madrid (2024) cannot be used here: its source gives a rate for each system, often several to a link, and none for a link as a whole.");
    expect(text).toContain("Nicosia (2026), switch to N4 cannot be used here: in this position of its switch some pairs of nodes have no route.");
    expect(text).toContain("Thuringia medical-data chain (2026) cannot be used here: its links with a rate form a chain, so every pair of nodes has one route");
  });

  it("starts with three demands placed, on which the four rules and the best all differ", () => {
    expect(text).toContain("Step 3 of 3: demand 3, BRT to SIE, gets 2 kbit/s of 2 kbit/s over BRT > SIE. Dry: ERD-BRT.");
    expect(text).toContain("1: BRT to FRM BRT > ERD > FRM 2 kbit/s 1 kbit/s 2 kbit/s");
    const delivered = [...html.matchAll(/data-rule="[^"]+"[^>]*><td[^>]*>[^<]*<\/td><td[^>]*>([^<]*)</g)].map((m) => m[1]);
    expect(delivered).toEqual(["4 kbit/s", "3.1 kbit/s", "3.6 kbit/s", "4.1 kbit/s", "5 kbit/s"]);
  });

  it("writes captions no longer than the plates are sized for, and says the figure's step in its text alternative", () => {
    for (const id of ["cambridge-2019", "secoqc-vienna-2008", "tokyo-2010"]) {
      const p = presetById(id), { a, b } = rateNetwork(p).links[0];
      const demands = [123_456, 654_321].map((bps) => ({ from: a, to: b, bps: bps / 100, priority: 1 }));
      for (const run of [...ROUTE_RULES.map((r) => pairsRun(p, r)), demandsRun(p, demands, "hops")]) {
        for (const c of run.frames.flatMap((f) => Object.values(f.captions))) expect(c.length, c).toBeLessThanOrEqual(CAPTION_TEMPLATE.length);
      }
    }
    expect(html).toMatch(/<svg id="protocol-lab-demands-svg"[^>]*aria-label="SECOQC Vienna \(2008\)[^"]*Step 3 of 3: demand 3/);
  });

  it("writes a rate to four digits", () => {
    expect([1000 / 3, 700, 1025, 81_700, 2_310_000].map(rateText)).toEqual(["333.3 bit/s", "700 bit/s", "1.025 kbit/s", "81.7 kbit/s", "2.31 Mbit/s"]);
  });
});
