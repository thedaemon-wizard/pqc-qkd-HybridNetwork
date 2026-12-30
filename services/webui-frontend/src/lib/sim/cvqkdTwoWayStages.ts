/**
 * Tab C's run, stage by stage: the improved two-way CV-QKD protocol in the order its parts happen (Sun et al.,
 * Symmetry 18, 382, 2026, Fig. 1, as src/components/CvQkdTwoWaySvg.tsx draws it), each stage with the quantities the
 * page's model (lib/sim/cvqkdTwoWay.ts, twoWaySummary) computes for it, and, on the two legs and the rate, this page's
 * assumption for classical channels in the fibre (legRaman and idealRateWithLegs, docs/keyrate.md section 10.14).
 *
 * The values are the closed-form model's, the same numbers the panel's table, its KPIs and the fibre's row show, at
 * the parameters set: a stage computes nothing of its own and draws no symbol, so every cycle shows the same values
 * until a parameter changes. Each value goes with the stage whose part of the protocol it describes: Bob's state's
 * variance and its two mode-matching coefficients where he prepares it; T and χ where the state crosses the fibre;
 * Alice's variance and coefficients at her beam splitter; V_A2 (Eq. (27), no return-leg factor) at the output she
 * keeps; V_B2 (Eq. (27), with T and the return leg's χ) at the output that returns to Bob; σ_SNU at the receiver;
 * the finite-size bounds and Eq. (39)'s elements, which take t_min and σ_max², after parameter estimation; the
 * mutual information, the Holevo bounds and the rates last.
 *
 * Not a per-block Monte Carlo of the two-way scheme: none is computed here (docs/keyrate.md section 10.13).
 */
import type { CvParams } from "./cvqkdWdm";
import { idealRateWithLegs, legRaman, twoWaySummary, type TwoWayParams } from "./cvqkdTwoWay";
import { fmtShort, fmtSnu, fmtT } from "./cvqkdRunView";
import { fmtNoise, fmtRate } from "../replay/ramanSteps";

export type TwoWayStageId = "bob-prepares" | "forward-leg" | "alice-interferes" | "alice-homodyne" | "return-leg"
  | "bob-heterodyne" | "estimation" | "key-rate";

/** The stages in the order of the protocol. */
export const TWO_WAY_STAGE_IDS: readonly TwoWayStageId[] = [
  "bob-prepares", "forward-leg", "alice-interferes", "alice-homodyne", "return-leg", "bob-heterodyne", "estimation", "key-rate",
];

/**
 * The stages that use the protocol's classical channel, Qdist on the layered figure: parameter estimation, whose m
 * signals are disclosed over it, and the key rate, whose reconciliation (at the efficiency β_R) runs over it. They are
 * the figure's "classical" lane (src/components/CvQkdTwoWaySvg.tsx); the six before them are the quantum exchange.
 */
export const CLASSICAL_STAGE_IDS: readonly TwoWayStageId[] = ["estimation", "key-rate"];

/** The figure's box for each stage (src/components/CvQkdTwoWaySvg.tsx). */
export const STAGE_BOX: Readonly<Record<TwoWayStageId, string>> = Object.freeze({
  "bob-prepares": "bob-prepare", "forward-leg": "fibre-ba", "alice-interferes": "alice-bs", "alice-homodyne": "alice-homodyne",
  "return-leg": "fibre-ab", "bob-heterodyne": "bob-heterodyne", estimation: "estimation", "key-rate": "key-rate",
});

export interface StageValue {
  /** The quantity, as the panel's table names it. */
  name: string;
  /** Its value as a number, or null where the model gives none (a matrix that is not a state). */
  value: number | null;
  /** As the page writes it. */
  shown: string;
  /** Where it comes from: the paper's equation, its table, or this page's assumption. */
  source: string;
}

export interface TwoWayStage {
  id: TwoWayStageId;
  /** From 1, in the order of the protocol. */
  n: number;
  title: string;
  values: StageValue[];
}

const NOT_PHYSICAL = "not physical";
const v = (name: string, value: number | null, shown: string, source: string): StageValue => ({ name, value, shown, source });
const orNot = (x: number | null | undefined, f: (y: number) => string) => (x === null || x === undefined ? NOT_PHYSICAL : f(x));

/** The stages and their values at these parameters; `wdm` is the page's classical channels, at the power set. */
export function twoWayStages(params: TwoWayParams, wdm: CvParams, summary = twoWaySummary(params)): TwoWayStage[] {
  const s = summary;
  const [xiF, xiR] = legRaman(params, wdm);
  const rateWith = idealRateWithLegs(params, [params.eps + xiF, params.eps + xiR]);
  const assumption = "this page's assumption";
  const stages: Omit<TwoWayStage, "n">[] = [
    { id: "bob-prepares", title: "Bob prepares a coherent state ξ_B", values: [
      v("V_B", params.VB, `${fmtSnu(params.VB)} SNU`, "parameter"),
      v("ηm_BA", s.eta.ba, fmtT(s.eta.ba), "Table 1"),
      v("ηm_BB", s.eta.bb, fmtT(s.eta.bb), "Table 1"),
    ] },
    { id: "forward-leg", title: "The forward leg: ξ_B over the fibre, Bob to Alice", values: [
      v("L", params.lengthKm, `${params.lengthKm} km`, "parameter"),
      v("T", s.T, fmtT(s.T), "T = 10^(-αL/10)"),
      v("χ", s.chi, `${fmtSnu(s.chi)} SNU`, "Eq. (28)"),
      v("Raman noise on this leg", xiF, `${fmtNoise(xiF)} SNU`, assumption),
    ] },
    { id: "alice-interferes", title: "Alice interferes ξ_B with her ξ_A at T_A", values: [
      v("V_A", params.VA, `${fmtSnu(params.VA)} SNU`, "parameter"),
      v("T_A", params.TA, fmtT(params.TA), "parameter"),
      v("ηm_AA", s.eta.aa, fmtT(s.eta.aa), "Table 1"),
      v("ηm_AB", s.eta.ab, fmtT(s.eta.ab), "Table 1"),
    ] },
    { id: "alice-homodyne", title: "Alice measures one output: homodyne", values: [
      v("V_A2, ideal", s.ideal.VA2, `${fmtSnu(s.ideal.VA2)} SNU`, "Eq. (27)"),
    ] },
    { id: "return-leg", title: "The return leg: the other output back to Bob", values: [
      v("T", s.T, fmtT(s.T), "the same fibre"),
      v("Raman noise on this leg", xiR, `${fmtNoise(xiR)} SNU`, assumption),
      v("V_B2, ideal", s.ideal.VB2, `${fmtSnu(s.ideal.VB2)} SNU`, "Eq. (27)"),
    ] },
    { id: "bob-heterodyne", title: "Bob measures it: heterodyne, T_B = 1/2", values: [
      v("σ_SNU", s.sigmaSnu, fmtSnu(s.sigmaSnu), "Eq. (8)"),
    ] },
    { id: "estimation", title: "Parameter estimation: m signals disclosed", values: [
      v("m", params.m, `${fmtShort(params.m)} of N = ${fmtShort(params.N)}`, "parameter"),
      v("z_{ε_PE/2}", s.bounds.z, fmtT(s.bounds.z), "Eq. (24)"),
      v("t_min", s.bounds.tMin, fmtT(s.bounds.tMin), "Eq. (22)"),
      v("σ_max²", s.bounds.sigmaMax2, s.bounds.sigmaMax2.toFixed(6), "Eq. (23)"),
      v("V_B2, finite size", s.fan.VB2, `${fmtSnu(s.fan.VB2)} SNU`, "Eq. (39)"),
      v("V_A2, finite size", s.fan.VA2, `${fmtSnu(s.fan.VA2)} SNU`, "Eq. (39)"),
      v("C_B2A2, finite size", s.fan.CB2A2, `${fmtSnu(s.fan.CB2A2)} SNU`, "Eq. (39)"),
    ] },
    { id: "key-rate", title: "The key rate: Holevo bounds and Eq. (16)", values: [
      v("I_AB, ηm = 1", s.iabIdeal, fmtT(s.iabIdeal), "Eq. (41)"),
      v("Holevo bound, ideal", s.holevoIdeal?.holevo ?? null, orNot(s.holevoIdeal?.holevo, fmtT), "Eqs. (42)-(49)"),
      v("Ideal asymptotic rate", s.idealRate, orNot(s.idealRate, fmtT), "β_R I_AB(ηm = 1) − Holevo"),
      v("I_AB", s.iab, fmtT(s.iab), "Eq. (41)"),
      v("Holevo bound, finite size", s.holevoFan?.holevo ?? null, orNot(s.holevoFan?.holevo, fmtT), "Eqs. (42)-(49)"),
      v("Δ(n)", s.delta, fmtT(s.delta), "Eq. (17)"),
      v("Finite-size key rate", s.finiteRate, orNot(s.finiteRate, fmtT), "Eq. (16)"),
      v("Ideal rate with the classical channels", rateWith, rateWith === null ? NOT_PHYSICAL : fmtRate(rateWith), assumption),
    ] },
  ];
  return stages.map((x, i) => ({ ...x, n: i + 1 }));
}

/** Where tick `ticks` of the stage run stands: tick 0 is before the first stage; tick k is stage ((k - 1) mod S) + 1 of
 * cycle ⌊(k - 1) / S⌋ + 1. */
export function stageAt(ticks: number, count = TWO_WAY_STAGE_IDS.length): { cycle: number; stage: number; index: number } {
  if (ticks <= 0) return { cycle: 0, stage: 0, index: -1 };
  const index = (ticks - 1) % count;
  return { cycle: Math.floor((ticks - 1) / count) + 1, stage: index + 1, index };
}

/** A stage's values in one line, as the figure's readout and the run log write them. */
export function stageLine(stage: TwoWayStage): string {
  return stage.values.map((x) => `${x.name} = ${x.shown} (${x.source})`).join("; ");
}
