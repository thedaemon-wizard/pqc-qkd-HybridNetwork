/**
 * The rows /cv-qkd's physical layer draws (src/components/FibreLayerSvg.tsx), one per fibre, from the same models the
 * runs use: tab A's fibre and tab B's two fibres with the one-way Raman model (lib/sim/cvqkdWdm.ts, Kumar, Qin and
 * Alléaume 2015), and tab C's fibre with this page's assumption for the two-way protocol (lib/sim/cvqkdTwoWay.ts,
 * legRaman and idealRateWithLegs), which its paper does not model. Pure functions, so the rows are the same on every
 * load and can be held to the models in tests.
 */
import type { End, FibreLeg, FibreRow } from "../../components/FibreLayerSvg";
import { fmtNoise, fmtRate } from "../replay/ramanSteps";
import { nullKeyExcessNoise, ramanTerms, rateAt, type CvParams } from "./cvqkdWdm";
import { idealRateWithLegs, legRaman, rateAt as twoWayRateAt, type TwoWayParams } from "./cvqkdTwoWay";

/** The parameters at the what-if power, when one is picked; the parameters as set otherwise. */
export function atPower(p: CvParams, whatIf: number | null): CvParams {
  return whatIf === null ? p : { ...p, powerDbm: whatIf };
}

/**
 * One one-way GG02 fibre: its quantum signal runs `from` to `to`, and the shared section's channels run with it
 * (forwardChannels) and against it (backwardChannels), as tab A counts them for Alice to Bob. On tab B's second fibre,
 * whose signal runs Bob to Alice, the same inputs are read relative to that signal, so its channels with the signal
 * run Bob to Alice.
 */
export function oneWayRow(key: string, title: string, p: CvParams, lengthKm: number, from: End, to: End,
                          estimate: number | null = null): FibreRow {
  const [withNoise, againstNoise] = ramanTerms(p, lengthKm);
  const leg: FibreLeg = { from, to, withNoise, againstNoise, own: p.xi0, nullKey: nullKeyExcessNoise(p, lengthKm), estimate };
  const toBob = from === "Alice";
  const raman = withNoise + againstNoise;
  const without = rateAt(p, lengthKm, false), withIt = rateAt(p, lengthKm, true);
  return {
    key, title, lengthKm, alphaDbPerKm: p.alphaDbPerKm,
    channelsAB: toBob ? p.forwardChannels : p.backwardChannels,
    channelsBA: toBob ? p.backwardChannels : p.forwardChannels,
    powerDbm: p.powerDbm, legs: [leg],
    readout: `Raman ${fmtNoise(raman)} SNU at the channel input, ${fmtNoise(p.xi0 + raman)} with the system's own: `
      + `${fmtRate(withIt)} (${fmtRate(without)} without the classical channels).`,
  };
}

/**
 * Tab C's fibre, with this page's assumption, not the paper's: the forward leg (Bob to Alice) and the return leg
 * (Alice to Bob) each take the Raman noise of the channels running with and against them, referred to their own
 * input; the rates are the ideal scenario's (perfect mode matching, asymptotic).
 */
export function roundTripRow(key: string, title: string, tw: TwoWayParams, wdm: CvParams): FibreRow & { rates: { without: number | null; with: number | null } } {
  const q = { ...wdm, alphaDbPerKm: tw.alphaDbPerKm };
  const [xiF, xiR] = legRaman(tw, wdm);
  // The forward leg runs Bob to Alice: the channels running Bob to Alice (backwardChannels) are with it.
  const [fWith, fAgainst] = ramanTerms({ ...q, forwardChannels: wdm.backwardChannels, backwardChannels: wdm.forwardChannels }, tw.lengthKm);
  const [rWith, rAgainst] = ramanTerms(q, tw.lengthKm);
  const without = twoWayRateAt(tw, "ideal");
  const withIt = idealRateWithLegs(tw, [tw.eps + xiF, tw.eps + xiR]);
  const r = (x: number | null) => (x === null ? "not physical" : fmtRate(x));
  return {
    key, title, lengthKm: tw.lengthKm, alphaDbPerKm: tw.alphaDbPerKm,
    channelsAB: wdm.forwardChannels, channelsBA: wdm.backwardChannels, powerDbm: wdm.powerDbm,
    legs: [
      { from: "Bob", to: "Alice", withNoise: fWith, againstNoise: fAgainst, own: tw.eps, nullKey: null },
      { from: "Alice", to: "Bob", withNoise: rWith, againstNoise: rAgainst, own: tw.eps, nullKey: null },
    ],
    readout: `This page's assumption, not the paper's: the ideal rate (perfect mode matching, asymptotic) is ${r(withIt)} `
      + `with the classical channels, ${r(without)} without.`,
    rates: { without, with: withIt },
  };
}
