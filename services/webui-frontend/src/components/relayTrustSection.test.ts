/** What /protocol-lab's "Who can read a relayed key?" says on first load, on three kinds of network. */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";

import RelayTrustSection from "./RelayTrustSection";
import { presetById } from "../lib/sim/protocolLab/publishedNetworks";

const shown = (id: string) => renderToStaticMarkup(createElement(MemoryRouter, null,
  createElement(RelayTrustSection, { preset: presetById(id), narrow: false })))
  .replace(/<!-- -->/g, "").replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");

describe("the relayed-key section", () => {
  it("starts on a pair whose key can be split where there is one, and says who reads what", () => {
    const text = shown("tokyo-2010");
    expect(text).toContain("Simulation in your browser.");
    expect(text).toContain("9 pairs of this network's nodes have no link of their own. 2 of them have two routes that share no relay");
    expect(text).toContain("A random key split over node-disjoint routes none K1 + O2 arXiv:0904.4072");
    expect(text).toContain("Hop by hop, under a post-quantum layer the two ends add none none, even all together XSTR.hyb-qsafe 7.2, 8.3");
    expect(text).toContain("With nothing taken over, only the two ends can compute the key R. Tick what the attacker has.");
  });
  it("says when no key can be split, and when no key needs a relay", () => {
    expect(shown("madqci-2024")).toContain("None has two routes that share no relay");
    expect(shown("madqci-2024")).toContain("not possible: these two nodes have no second separate route");
    expect(shown("cambridge-2019")).toContain("Every two nodes of this network have a link of their own");
  });
  it("says that the networks' papers describe neither of the last two ways", () => {
    const text = shown("madqci-2024");
    expect(text).toContain("The papers on the six networks describe neither of these two ways of relaying a key.");
    expect(text).toContain("which is informative, for the post-quantum layer");
  });
  it("offers three longer chains, and says which two relays can read a key that is shared past the neighbour", () => {
    const text = shown("tokyo-2010");
    for (const n of [4, 5, 6]) expect(text).toContain(`the ends of a chain of ${n} relays`);
    expect(text).toContain("also when they stand an odd number of places apart, as the first and the fourth do. The paper's condition names neighbours alone.");
  });
  it("claims no conformance and names what it leaves out", () => {
    const text = shown("secoqc-vienna-2008");
    expect(text).toContain("Nothing here claims to follow a Recommendation.");
    expect(text).toContain("a node that changes what it relays is not modelled");
  });
});
