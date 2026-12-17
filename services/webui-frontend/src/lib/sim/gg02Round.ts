/**
 * One round of GG02, for the continuous-variable view of /qkd-protocols.
 *
 * IDEALISED, and the page says so: a fibre with no loss and no excess noise, a
 * perfect receiver, no eavesdropper. What is left is shot noise, which a coherent
 * state and its measurement always carry. It shows the logic of a round, as
 * qkdRounds.ts does for the discrete-variable protocols: what Alice prepares, what
 * Bob measures, what is kept. It is not a rate, a security test or a key generator,
 * it keeps no count, and no key comes from it. The rates are cvqkdWdm.ts.
 *
 * The conventions are cvqkdWdm.ts's and docs/keyrate.md section 10.1's (Fossier et
 * al. 2009, section II A): shot-noise units, Alice's two quadratures drawn from a
 * centred Gaussian of variance V_A, Bob's results referred to the channel input.
 * Homodyne detection reads one quadrature, chosen at random, with the state's own
 * unit of shot noise. Heterodyne detection reads both, and measuring the second
 * costs one more unit (the 1 in chi_het). So with T = 1, xi = 0, eta = 1, v_el = 0:
 *
 *   homodyne    q_B = q_A + n,  Var n = 1    I(A:B) = (1/2) log2(1 + V_A)
 *   heterodyne  q_B = q_A + n,  Var n = 2    I(A:B) = log2(1 + V_A / 2)
 *
 * which is gg02Terms(V_A, 1, 0, 1, 0, beta, detection).iAb. gg02Round.test.ts holds
 * the two together, so the round and the rate cannot come to mean different things.
 *
 * The steps after the measurement are the ones Laudenbach et al. (2018), section
 * 3.2, name: sifting, parameter estimation, information reconciliation (reverse
 * here, as in Fossier et al.) and privacy amplification. The last three act on many
 * rounds at once: a round here lights them in order and runs none of them.
 */
import type { Detection } from "./cvqkdWdm";

export type Quadrature = "x" | "p";

/** The two receivers, under /cv-qkd's names for them. */
export const GG02_DETECTION_NAMES: Record<Detection, string> = {
  homodyne: "Homodyne: one quadrature per symbol",
  heterodyne: "Heterodyne: both quadratures",
};

/** What each part of a round is, in order. */
export const GG02_PARTS: Record<Detection, readonly string[]> = {
  homodyne: [
    "Alice modulates a coherent state", "The pulse crosses the fibre", "Bob measures one quadrature",
    "Sifting: Bob says which one", "Parameter estimation", "Reverse reconciliation", "Privacy amplification",
  ],
  heterodyne: [
    "Alice modulates a coherent state", "The pulse crosses the fibre", "Bob measures both quadratures",
    "No sifting: both are kept", "Parameter estimation", "Reverse reconciliation", "Privacy amplification",
  ],
};

/** From this part on, a step acts on a block of rounds and not on one. The page runs none of them. */
export const GG02_BLOCK_PARTS_FROM = 4;

/** The part in which the pulse is on the fibre. */
const CHANNEL_PART = 1;

export interface Gg02Round {
  detection: Detection;
  /** Alice's modulation variance for this round (SNU). */
  vA: number;
  /** The centre of the coherent state Alice sends. */
  alice: { x: number; p: number };
  /** Homodyne: the quadrature Bob chose. Heterodyne: null, he measures both. */
  chosen: Quadrature | null;
  /** Bob's results, referred to the channel input; null for a quadrature he did not measure. */
  bob: { x: number | null; p: number | null };
  /** The quadratures whose values Alice and Bob both keep. */
  kept: readonly Quadrature[];
  why: string;
}

/** The noise on each of Bob's results, referred to the channel input, in shot-noise units. */
export const measurementNoise = (detection: Detection): number => (detection === "homodyne" ? 1 : 2);

/** A standard normal value from two uniform draws in [0, 1), by Box and Muller's transform. */
export function gaussian(u1: number, u2: number): number {
  // 1 - u1 is in (0, 1], so the logarithm is finite.
  return Math.sqrt(-2 * Math.log(1 - u1)) * Math.cos(2 * Math.PI * u2);
}

/**
 * A round from uniform draws in [0, 1), so a test can script every case: Alice's x
 * and p (two draws each), then for homodyne detection Bob's choice (one) and his
 * noise (two), or for heterodyne detection his noise on x and on p (two each).
 */
export function playGg02Round(detection: Detection, vA: number, draw: () => number): Gg02Round {
  if (!(vA > 0) || !Number.isFinite(vA)) throw new RangeError(`the modulation variance must be positive, not ${vA}`);
  const sigma = Math.sqrt(vA);
  const alice = { x: sigma * gaussian(draw(), draw()), p: sigma * gaussian(draw(), draw()) };
  const noise = Math.sqrt(measurementNoise(detection));
  if (detection === "homodyne") {
    const chosen: Quadrature = draw() < 0.5 ? "x" : "p";
    const value = alice[chosen] + noise * gaussian(draw(), draw());
    return {
      detection, vA, alice, chosen,
      bob: { x: chosen === "x" ? value : null, p: chosen === "p" ? value : null },
      kept: [chosen],
      why: `Bob measured ${chosen}, so Alice keeps her ${chosen} and sets her ${chosen === "x" ? "p" : "x"} aside`,
    };
  }
  return {
    detection, vA, alice, chosen: null,
    bob: { x: alice.x + noise * gaussian(draw(), draw()), p: alice.p + noise * gaussian(draw(), draw()) },
    kept: ["x", "p"],
    why: "Bob measured both quadratures, so nothing is set aside",
  };
}

/** The part of a round being played at progress `p` (0..1). */
export const gg02PartAt = (detection: Detection, p: number): number =>
  Math.min(GG02_PARTS[detection].length - 1, Math.floor(Math.max(0, p) * GG02_PARTS[detection].length));

/** Where the pulse is along the fibre at progress `p`, 0 at Alice and 1 at Bob; null when it is not on the fibre. */
export function pulsePosition(detection: Detection, p: number): number | null {
  const at = p * GG02_PARTS[detection].length;
  if (at < CHANNEL_PART || at >= CHANNEL_PART + 1) return null;
  return Math.max(0, Math.min(1, at - CHANNEL_PART));
}

/** A quadrature value as the page prints it: a sign and two decimals, in units where the shot noise has variance 1. */
export const quadratureText = (v: number): string => `${v < 0 ? "−" : "+"}${Math.abs(v).toFixed(2)}`;
