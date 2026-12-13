/**
 * What /cv-qkd's code computes, written out for other implementations to check in the CI job cvqkd-oss (checklist
 * rows 4.4l.13 to 4.4l.15): at every point of tools/cvqkd-oss/grid.json, gg02Terms' I(A:B), Holevo bound and rate for
 * homodyne and for heterodyne detection (qosst-skr and qosst-sim's closed forms are held to them); for the grid's links
 * and states, linearModel's slope and noise variance (the moments Piquasso's state must have after the receiver);
 * and for each state, wignerSurface's two Gaussians at the fibre's output, of one symbol and of the average over
 * Alice's modulation (Piquasso's Wigner function is held to them). Skipped unless CVQKD_OSS_EXPORT names a file.
 *
 * The loops are tools/cvqkd-oss/lab.py's, v_a outermost and beta innermost, so a list here and a list there are
 * index for index; the grid itself is written into the file, and the checkers refuse a file made from another.
 * Nothing is drawn: this is the page's closed forms and nothing of its run.
 */
import { describe, expect, it } from "vitest";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fibreTransmittance, gg02Terms, type Detection } from "./cvqkdWdm";
import { linearModel, type RunLink } from "./cvqkdRun";
import { wignerSurface } from "./cvqkdRunFigures";

const OUT = process.env.CVQKD_OSS_EXPORT;
const HERE = new URL(".", import.meta.url).pathname;
const DETECTIONS: Detection[] = ["homodyne", "heterodyne"];

interface Grid {
  rates: { v_a: number[]; length_km: number[]; xi: number[]; eta: number[]; v_el: number[]; beta: number[] };
  alpha_db_per_km: number;
  links: Record<string, { v_a: number; transmittance: number; xi: number; eta: number; v_el: number; beta: number }>;
  states: { v_a: number; transmittance: number; xi: number; eta: number; v_el: number }[];
  symbol: [number, number];
  wigner_points: number;
}

const asLink = (detection: Detection, s: { v_a: number; transmittance: number; xi: number; eta: number; v_el: number; beta?: number }): RunLink =>
  ({ detection, vA: s.v_a, eta: s.eta, vEl: s.v_el, beta: s.beta ?? 1, transmittance: s.transmittance, xi: s.xi });

const model = (s: Parameters<typeof asLink>[1]) => Object.fromEntries(DETECTIONS.map((d) => {
  const { slope, noiseVar } = linearModel(asLink(d, s));
  return [d, { slope, noise_var: noiseVar }];
}));

describe.skipIf(!OUT)("what /cv-qkd computes, for qosst-skr, qosst-sim and Piquasso to check", () => {
  it("writes the rate at every point of the grid, the linear model of its links and states, and the Wigner function", () => {
    const grid = JSON.parse(readFileSync(join(HERE, "../../../../..", "tools/cvqkd-oss/grid.json"), "utf8")) as Grid;
    const g = grid.rates;
    expect(Object.keys(g)).toEqual(["v_a", "length_km", "xi", "eta", "v_el", "beta"]);
    const transmittance = g.length_km.map((km) => fibreTransmittance(grid.alpha_db_per_km, km));
    const rates = Object.fromEntries(DETECTIONS.map((detection) => {
      const iAb: number[] = [];
      const chiBe: number[] = [];
      const rate: number[] = [];
      for (const vA of g.v_a) for (const t of transmittance) for (const xi of g.xi) for (const eta of g.eta)
        for (const vEl of g.v_el) for (const beta of g.beta) {
          const terms = gg02Terms(vA, t, xi, eta, vEl, beta, detection);
          iAb.push(terms.iAb);
          chiBe.push(terms.chiBe);
          rate.push(terms.rate);
        }
      return [detection, { i_ab: iAb, chi_be: chiBe, rate }];
    }));
    const points = g.v_a.length * g.length_km.length * g.xi.length * g.eta.length * g.v_el.length * g.beta.length;
    for (const d of DETECTIONS) {
      expect(rates[d].rate).toHaveLength(points);
      for (const list of [rates[d].i_ab, rates[d].chi_be, rates[d].rate]) expect(list.every(Number.isFinite)).toBe(true);
    }

    const links = Object.fromEntries(Object.entries(grid.links).map(([name, s]) => [name, model(s)]));
    const states = grid.states.map((s) => {
      const w = wignerSurface(asLink("homodyne", s), grid.symbol, grid.wigner_points);
      return {
        ...model(s),
        wigner: { axis: w.axis, symbol: w.symbol, average: w.average, centre: w.centre,
                  symbol_var: w.symbolVar, average_var: w.averageVar },
      };
    });
    expect(states).toHaveLength(6);
    expect(states[0].wigner.symbol).toHaveLength(grid.wigner_points);

    mkdirSync(dirname(OUT!), { recursive: true });
    writeFileSync(OUT!, JSON.stringify({ grid, transmittance, rates, links, states }));
  });
});
