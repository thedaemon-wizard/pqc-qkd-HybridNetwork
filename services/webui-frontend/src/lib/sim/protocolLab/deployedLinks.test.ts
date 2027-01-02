import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { DEPLOYED, furthestApart, KINDS, SOURCES } from "./deployedLinks";
import { PRESETS, quantityValue } from "./publishedNetworks";
import { BLOCK_S, projectRateAtLoss } from "./rates";

const REFERENCES = readFileSync(new URL("../../../../../../docs/references.md", import.meta.url), "utf8");
/** What each source prints, typed in a second time from it: the loss in dB and the rate in kbit/s. */
const PRINTED: Record<string, readonly (readonly [number, number])[]> = {
  "https://www.ndff.ac.uk/news/case-study-uk-quantum-network": [[11, 10.6], [20, 6.3], [24, 1.5], [28, 2.0]],
  "https://arxiv.org/abs/2012.08457": [[9, 11.5]], "https://arxiv.org/abs/2109.13558": [[6.7, 1.7]], "https://doi.org/10.1140/epjqt/s40507-019-0075-x": [[21, 3.4]],
  "https://arxiv.org/abs/2203.11359": [[14, 2.08], [14.3, 3.13], [25, 0.61]], "https://doi.org/10.1038/s41377-024-01488-0": [[25.49, 5.35]],
  "https://openqkd.eu/wp-content/uploads/2024/05/D8-7.pdf": [[5.5, 112]], "https://arxiv.org/abs/2611.17265": [[24.703, 0.0135], [32.1, 0.0043]],
  "https://arxiv.org/abs/2606.06107": [[23, 4.75], [23, 0.16], [36, 0.0246]],
  "https://openqkd.eu/wp-content/uploads/2024/05/D8-7.pdf#page=55": [[3.8, 8.7], [4.3, 12], [4.8, 11], [5.1, 9], [5.2, 3.2], [5.9, 7.8], [6.6, 4.5], [6.9, 10], [10.2, 8.4], [10.5, 8.1], [11.1, 7.4], [11.4, 5.5], [11.8, 6.2], [12.1, 3.3], [19.8, 0.09]],
};

describe("reported links (checklist row 4.4c.52)", () => {
  it("has the numbers that each source prints, and every source in docs/references.md", () => {
    for (const [url, rows] of Object.entries(PRINTED)) {
      expect(DEPLOYED.filter((l) => l.url === url).map((l) => [l.lossDb, l.kbps]), url).toEqual(rows.map(([db, k]) => [db, expect.closeTo(k, 9)]));
      expect(REFERENCES, url).toContain(url.split("/").pop()!.split("#")[0]);
    }
  });

  it("takes the rest from the page's own networks, each link once, and none whose loss is another band's", () => {
    const own = PRESETS.flatMap((p) => [...p.links, ...(p.switchedAway ? [p.switchedAway] : [])].map((l) => [p.meta.url, l] as const));
    const usable = new Set(own.filter(([, l]) => l.kind === "qkd" && l.loss && l.rate && !l.lossIsNotTheQuantumChannels).map(([url, l]) => `${url} ${quantityValue(l.loss!)} ${quantityValue(l.rate!) / 1000}`));
    const taken = DEPLOYED.filter((l) => !(l.url in PRINTED));
    expect(new Set(taken.map((l) => `${l.url} ${l.lossDb} ${l.kbps}`))).toEqual(usable);
    expect(taken).toHaveLength(usable.size);
    expect(new Set(DEPLOYED.map((l) => `${l.network} ${l.link}`)).size).toBe(DEPLOYED.length);
    expect(own.some(([, l]) => l.lossIsNotTheQuantumChannels)).toBe(true);
    expect(new Set(DEPLOYED.map((l) => l.kind))).toEqual(new Set(KINDS));
  });

  it("says of each what light, which year and how the rate was obtained, and keeps the digits that were printed", () => {
    for (const l of DEPLOYED) {
      expect(l.how, l.link).toBeTruthy();
      expect(l.year, l.link).toBeGreaterThan(2007);
      expect(`${Number(/[\d.]+/.exec(l.loss)![0])} ${Number(l.rate.split(" ")[0])}`, l.link).toBe(`${l.lossDb} ${Number(l.rate.split(" ")[0])}`);
    }
    const said = (link: string) => DEPLOYED.find((l) => l.link.startsWith(link))!;
    expect([said("SND to ERF").loss, said("SND to ERF").rate, said("ENGI").loss, said("CAPE to TREL").rate]).toEqual([">17 dB", "12.7 bit/s", "~2.5 dB", "2.58 Mbit/s"]);
    // Cambridge prints the loss of its fibres; Nicosia the loss of the whole channel, with its filters, and the fibre's beside it (its Table S3).
    expect([said("TREL to ENGI").lossOf, said("N4 to N3").lossOf, said("N7 to N6").lossOf]).toEqual(["the fibre", "the whole quantum channel; the fibre alone 1.9 dB", "the whole quantum channel; the fibre alone 0.8 dB"]);
    expect([said("N7 to N6").loss, said("N7 to N6").rate]).toEqual(["13.0 dB", "3.7 kbit/s"]);
    expect([DEPLOYED.length, SOURCES]).toEqual([52, 14]); // OPENQKD D8.7 has two of the networks and is one document
  });

  it("finds the two links of one kind that lose nearly the same and lie the furthest apart", () => {
    const { fast, slow, times } = furthestApart(DEPLOYED, 1);
    expect([fast.network, fast.lossDb, fast.kbps, slow.network, slow.lossDb, slow.kbps]).toEqual(["Cambridge", 4.2, 2400, "Nicosia", 5.1, 3.9]);
    expect(times).toBeCloseTo(2400 / 3.9);
  });

  it("draws this project's model for a key from each second and from each ten minutes, as the reference in Python has them", () => {
    // services/bb84-kme/app/backends/_skr.py, skr_bps_from_config, with config/qkd_params.yaml and block_size_N of 1e9 and 6e11, at 10, 19, 20, 30 and 40 dB.
    const reference = { 1: [387565.3, 5254.9, 0, 0, 0], 600: [610676.0, 84900.8, 67310.9, 5888.0, 228.6] };
    expect(BLOCK_S).toBe(1);
    for (const [s, bps] of Object.entries(reference)) expect([10, 19, 20, 30, 40].map((db) => Number(projectRateAtLoss(db, Number(s)).toFixed(1))), `${s} s`).toEqual(bps);
    expect(projectRateAtLoss(10)).toBe(projectRateAtLoss(10, 1));
  });
});
