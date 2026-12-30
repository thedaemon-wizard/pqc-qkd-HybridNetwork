/**
 * /protocol-lab's six networks beside the figures they are taken from: the same nodes, the same links between them and the nodes in the
 * same order from left to right and from top to bottom. The middles are read by eye from a print of each figure on 2026-12-29, in
 * any unit; no figure is in the repository.
 */
import { describe, expect, it } from "vitest";
import { PRESETS } from "../sim/protocolLab/publishedNetworks";
import { orderKept } from "./likeness";

const NICOSIA = {
  nodes: { N3: [1175, 137], N4: [1277, 137], N2: [1175, 227], N1: [1277, 227], N5: [1335, 172], N6: [1393, 227], N7: [1335, 282] },
  links: ["N3 N4", "N2 N3", "N1 N5", "N5 N6", "N6 N7", "N1 N7"],
};
const FIGURES: Record<string, { nodes: Record<string, number[]>; links: string[] }> = {
  // Dynes et al. (2019), Fig. 1(c).
  "cambridge-2019": { nodes: { CAPE: [165, 541], TREL: [651, 473], ENGI: [586, 680] }, links: ["CAPE TREL", "ENGI TREL", "CAPE ENGI"] },
  // Peev et al. (2009), Fig. 2, which writes FRM for the node of the text's Forum.
  "secoqc-vienna-2008": {
    nodes: { SIE: [306, 138], ERD: [470, 138], FRM: [558, 138], STP: [178, 257], BRT: [306, 257], GUD: [470, 257] },
    links: ["ERD SIE", "ERD FRM", "BRT SIE", "ERD GUD", "BRT ERD", "GUD SIE", "BRT STP", "BRT GUD"],
  },
  // Sasaki et al. (2011), Fig. 1(b).
  "tokyo-2010": {
    nodes: { K1: [951, 480], O1: [1068, 480], K3: [861, 572], K2: [951, 572], O2: [1068, 572], HONGO: [1155, 572] },
    links: ["K1 O1", "K1 K2", "O1 O2", "K2 K3", "K2 O2", "HONGO O2"],
  },
  // Martin et al. (2024), Fig. 3.
  "madqci-2024": {
    nodes: { QUIRON: [1025, 180], QUIJOTE: [1167, 245], QUEVEDO: [1352, 245], NORTE: [1539, 245], CONCEPCION: [1725, 237], QUINTIN: [1025, 350],
      QUIJANO: [1353, 402], QUINTO: [1512, 402], DISTRITO: [1678, 420] },
    links: ["QUIJOTE QUIRON", "QUIJOTE QUINTIN", "QUEVEDO QUIJOTE", "NORTE QUEVEDO", "CONCEPCION NORTE", "DISTRITO NORTE", "CONCEPCION DISTRITO",
      "QUEVEDO QUIJANO", "QUIJANO QUINTO"],
  },
  // Dosan et al. (2026), Fig. 1(c).
  "thuringia-2026": { nodes: { SND: [200, 1175], ERF: [290, 1198], IOF: [375, 1198], UKJ: [460, 1175] }, links: ["ERF SND", "ERF IOF", "IOF UKJ"] },
  // Minder et al. (2026), Fig. 1(b): solid lines, and one of the two dotted ones for each position of the switch.
  "nicosia-2026-n1": { ...NICOSIA, links: [...NICOSIA.links, "N1 N2"] },
  "nicosia-2026-n4": { ...NICOSIA, links: [...NICOSIA.links, "N2 N4"] },
};

describe("a published network is drawn as its source draws it", () => {
  it.each(PRESETS.map((p) => [p.meta.id, p] as const))("%s", (id, preset) => {
    const figure = FIGURES[id];
    expect(preset.nodes.map((n) => n.id).sort()).toEqual(Object.keys(figure.nodes).sort());
    expect(preset.links.map((l) => [l.a, l.b].sort().join(" ")).sort()).toEqual([...figure.links].sort());
    const both = preset.nodes.map((n) => ({ from: { x: figure.nodes[n.id][0], y: figure.nodes[n.id][1] }, to: n }));
    expect(orderKept(both)).toBe(1);
    // "QKD switch" in five boxes of Martin et al.'s Fig. 3; the dotted line that Minder et al.'s Fig. 1(b) has beside the one in use.
    expect(preset.nodes.filter((n) => n.opticalSwitch).map((n) => n.id)).toEqual(id === "madqci-2024" ? ["QUIJOTE", "QUEVEDO", "NORTE", "CONCEPCION", "DISTRITO"] : []);
    expect(preset.switchedAway?.id).toBe({ "nicosia-2026-n1": "N2-N4", "nicosia-2026-n4": "N2-N1" }[id]);
    // Mirrored, as Nicosia was until 2026-12-29, it would not pass.
    if (both.length > 1) expect(orderKept(both.map(({ from, to }) => ({ from, to: { x: -to.x, y: to.y } })))).toBeLessThan(0.7);
  });
});
