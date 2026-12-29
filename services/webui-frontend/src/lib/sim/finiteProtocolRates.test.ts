/**
 * The finite rates of /qkd-protocols against numbers this project did not make (docs/keyrate.md section 9.8), and against the
 * asymptotic rates they are drawn beside.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  bb84FiniteRate, bbm92KeyLength, climb, finiteRates, mdiFiniteRate, mdiGainDiag, type MdiGains,
} from "./finiteProtocolRates";
import { limKeyLength } from "./keyrate";
import { PUBLISHED_RATE_PARAMS as P, mdiGainRect, ratePoint } from "./protocolRates";
import { FINITE_SIGNALS, RATE_PROTOCOLS, dvLengths } from "./qkdFamilies";

const TOOLS = join(new URL(".", import.meta.url).pathname, "../../../../../tools");
const fixture = (path: string) => JSON.parse(readFileSync(join(TOOLS, path), "utf8"));
const prob = (x: number) => 1 / (1 + Math.exp(-x));

describe("BBM92 against J. S. Sidhu's program for the same paper", () => {
  const theirs = fixture("bbm92-finite/key_rates.json") as { qber: number; f: number; eps: number; rows: { m: number; rate: number }[] };
  const best = (m: number, qber = theirs.qber) => climb(([beta, share, split]) => {
    const k = (m * prob(beta)) / 2; // at most half of the block, as there
    return bbm92KeyLength(m - k, k, qber, theirs.f, theirs.eps, prob(share), prob(split)) / m;
  }, [3, 1, 0]).value;

  it("finds the same best rate at 49 block lengths", () => {
    expect(theirs.rows).toHaveLength(49);
    // Theirs is a random search with 150 starts. At 3700 and 3800 its rate is 2 % above this one, and above the smooth line
    // through its own other 47 points, so those two are held to 2.5 % and the rest to 0.01 %.
    for (const { m, rate } of theirs.rows) {
      expect(Math.abs(best(m) / rate - 1), `m = ${m}`).toBeLessThan(m === 3700 || m === 3800 ? 0.025 : 1e-4);
    }
  });

  it("has the paper's one printed rate, at the error rate of that program and not at the caption's", () => {
    expect(best(3100)).toBeCloseTo(1.962e-3, 6);
    expect(best(3100, 0.0451)).toBeCloseTo(3.57e-3, 5);
  });
});

it("BB84: the key length the page uses is near SatQuMA's for the same counts", () => {
  const theirs = fixture("satquma/key_lengths.json");
  for (const row of theirs.rows) {
    const { nX_k: nXk, nZ_k: nZk, mX_k: mXk, mZ_k: mZk } = row.counts;
    const ours = limKeyLength({ nXk, nZk, mXk, mZk, mus: row.mus, ps: row.ps, epsSec: theirs.eps_sec, epsCor: theirs.eps_cor, fEC: theirs.f_EC }).ell;
    // The bounds of tests/test_finite_key_against_satquma.py, which has the reason for the difference.
    expect(ours / row.satquma.ell).toBeGreaterThan(0.58);
    expect(ours / row.satquma.ell).toBeLessThan(1.032);
  }
});

/**
 * The gains of the four detectors, counted over the relative phase: the system model of Xu, Curty, Qi and Lo, arXiv:1305.6965,
 * Appendix B, with half of the misalignment in each arm. Polarisation angles, one beam splitter, no closed form.
 */
function counted(eta: number, pd: number, eD: number): MdiGains {
  const turn = Math.asin(Math.sqrt(eD / 2)), PHASES = 16;
  const gain = (basis: "x" | "z") => (muA: number, muB: number) => {
    let q = 0, wrong = 0;
    for (const bitA of [0, 1]) for (const bitB of [0, 1]) for (let i = 0; i < PHASES; i++) {
      const angle = (bit: number) => (basis === "x" ? Math.PI / 4 : 0) + (bit * Math.PI) / 2 + turn;
      const click = [Math.cos, Math.sin].map((part) => {
        const a = Math.sqrt(eta * muA) * part(angle(bitA)), b = Math.sqrt(eta * muB) * part(angle(bitB));
        const beat = 2 * a * b * Math.cos((2 * Math.PI * (i + 0.5)) / PHASES);
        return [-1, 1].map((sign) => 1 - (1 - pd) * Math.exp(-(a * a + b * b + sign * beat) / 2));
      });
      const [[cH, dH], [cV, dV]] = click;
      const minus = cH * dV * (1 - cV) * (1 - dH) + cV * dH * (1 - cH) * (1 - dV);
      const plus = cH * cV * (1 - dH) * (1 - dV) + dH * dV * (1 - cH) * (1 - cV);
      const same = bitA === bitB;
      q += minus + plus;
      wrong += basis === "z" ? (same ? minus + plus : 0) : (same ? minus : plus);
    }
    return { q: q / (4 * PHASES), e: q > 0 ? wrong / q : 0.5 };
  };
  return { x: gain("x"), z: gain("z") };
}

describe("MDI-QKD", () => {
  it("has the gains of a direct count in both bases", () => {
    const count = counted(0.05, 3e-6, 0);
    for (const [a, b] of [[0.4, 0.4], [0.4, 0], [0.05, 0.05], [0.2, 0.6], [0, 0]]) {
      for (const [ours, theirs] of [[mdiGainDiag(0.05, 0.05, a, b, 3e-6, 0), count.x(a, b)], [mdiGainRect(0.05, 0.05, a, b, 3e-6, 0), count.z(a, b)]]) {
        expect(ours.q / theirs.q).toBeCloseTo(1, 4);
        expect(ours.e).toBeCloseTo(theirs.e, 5);
      }
    }
  });

  /** Xu, Xu and Lo's own optimum: two decoys, one of them the vacuum, both sides alike, every setting free. */
  const best = (gains: MdiGains, signals: number, deviations: number) => {
    const rate = ([m, n, a, b, xMu, xNu, x0]: number[]) => {
      const sum = 1 + Math.exp(a) + Math.exp(b), muA = Math.exp(m), nuA = Math.exp(n);
      return mdiFiniteRate(gains, { muA, nuA, muB: muA, nuB: nuA, pMu: Math.exp(a) / sum, pNu: Math.exp(b) / sum,
                                    xMu: prob(xMu), xNu: prob(xNu), x0: prob(x0) }, 1.16, signals, deviations);
    };
    // One start for many counts and one for few, where the decoys take most of the pulses.
    const found = [[Math.log(0.25), Math.log(0.05), 1.6, 0.9, -3.5, 0.9, 1.6], [Math.log(0.26), Math.log(0.075), 0, 1, -0.6, 1.1, 2.2]]
      .map((start) => climb(rate, start));
    return found[0].value > found[1].value ? found[0] : found[1];
  };

  // Table V, "2decoy-Ana": km, pairs of pulses, bits per pair.
  const TABLE_V: [number, number, number][] = [
    [0, 1e12, 6.65e-5], [0, 1e14, 1.67e-4], [50, 1e12, 1.67e-6], [50, 1e14, 1.01e-5], [100, 1e12, 5.97e-10], [100, 1e14, 4.48e-7],
  ];
  // Half of the table's 6.02e-6 for each detector, as the caption of Table II says.
  const theirSystem = (km: number) => counted(0.145 * 10 ** (-0.01 * km), 3.01e-6, 0.015);

  it.each(TABLE_V)("has Xu, Xu and Lo's rate at %d km with %d signals, at 5 standard deviations", (km, signals, published) => {
    // 1 %, and 2 % for the last kilometres of a curve, where 1 % in the deviations is 10 % in the rate.
    expect(Math.abs(best(theirSystem(km), signals, 5).value / published - 1)).toBeLessThan(km === 100 && signals === 1e12 ? 0.02 : 0.01);
  });

  it("ends about where another group's run of the same method ends", () => {
    // Zhou, Yu and Wang, arXiv:1502.01262v4, Table II, first line: a rate at 30 km and none at 35, for 1e10 pairs and 5.3
    // standard deviations. They do not write out their model of the gains; with this page's the key ends at 29 km.
    const at = (km: number) => {
      const eta = 0.145 * 10 ** (-0.01 * km);
      return best({ z: (a, b) => mdiGainRect(eta, eta, a, b, 6.02e-6, 0.015), x: (a, b) => mdiGainDiag(eta, eta, a, b, 6.02e-6, 0.015) }, 1e10, 5.3).value;
    };
    expect(at(29)).toBeGreaterThan(0);
    expect(at(30)).toBeLessThan(0);
  });

  it("chooses the settings they list at 50 km", () => {
    const [m, n, a, b, xMu, xNu, x0] = best(theirSystem(50), 1e12, 5).at;
    const sum = 1 + Math.exp(a) + Math.exp(b);
    const theirs = [0.25, 0.05, 0.58, 0.3, 0.03, 0.71, 0.83];
    [Math.exp(m), Math.exp(n), Math.exp(a) / sum, Math.exp(b) / sum, prob(xMu), prob(xNu), prob(x0)]
      .forEach((v, i) => expect(Math.abs(v - theirs[i])).toBeLessThan(0.02));
  });
});

describe("beside the asymptotic rate", () => {
  const km = dvLengths();
  const asymptotic = (name: (typeof RATE_PROTOCOLS)[number], share: number, pF: number) => km.map((l) => ratePoint(name, l, P, share, pF).rate);

  it.each(RATE_PROTOCOLS)("%s: under it at every length, and more with more signals", (name) => {
    for (const [share, pF] of name === "mdi" ? [[0.5, 0], [0.2, 0], [0.5, 1e-6]] : [[0.5, 0], [0.2, 0]]) {
      let above = asymptotic(name, share, pF);
      for (const signals of [...FINITE_SIGNALS].reverse().map(Number)) {
        const here = [...finiteRates(name, km, P, share, pF, signals)];
        expect(here).toHaveLength(km.length);
        expect(here[0]).toBeGreaterThan(0);
        here.forEach((r, i) => expect(r, `${signals} signals, ${km[i]} km`).toBeLessThanOrEqual(above[i]));
        above = here;
      }
    }
  });

  it.each([["bb84", 0.94], ["bbm92", 0.99], ["mdi", 0.85]] as const)("%s: approaches it", (name, close) => {
    const limit = [0, 50, 100].map((l) => ratePoint(name, l, P).rate);
    const share = (signals: number) => [...finiteRates(name, [0, 50, 100], P, 0.5, 0, signals)].map((r, i) => r / limit[i]);
    const some = share(1e16), many = share(1e20);
    many.forEach((s, i) => { expect(s).toBeGreaterThan(some[i]); expect(s).toBeGreaterThan(close); expect(s).toBeLessThan(1); });
  });

  it("finds MDI-QKD's key where the settings for many signals are far from the best ones", () => {
    // 7.1e-8 by a search from other starts; until 2026-12-29 this one gave up at 0 km and drew no curve.
    const [first] = finiteRates("mdi", [0], { ...P, pd: 1e-4 }, 0.5, 0, 1e10);
    expect(first).toBeGreaterThan(6.9e-8);
  });

  it("is a number, and ends, for every value the page's inputs take", () => {
    const edge = { alphaDbPerKm: [0, 10], etaD: [0, 1], pd: [0, 1], eD: [0, 0.5], f: [1, 5] };
    for (let bits = 0; bits < 32; bits++) {
      const [alphaDbPerKm, etaD, pd, eD, f] = Object.values(edge).map((v, i) => v[(bits >> i) & 1]);
      for (const name of RATE_PROTOCOLS) {
        for (const r of finiteRates(name, [0, 50, 400], { alphaDbPerKm, etaD, pd, eD, f }, 0.1, name === "mdi" ? 1e-4 : 0, 1e10)) {
          expect(Number.isFinite(r) && r >= 0).toBe(true);
        }
      }
    }
  });
});

it("a decoy as bright as the signal gives no key", () => {
  expect(bb84FiniteRate(0.1, 6e-6, 0.015, 1.16, 1e12, { mu: 0.3, nu: 0.3, pMu: 0.6, pNu: 0.2, qx: 0.9 })).toBe(-Infinity);
});
