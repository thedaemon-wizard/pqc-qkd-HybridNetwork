/**
 * The numbers behind the four figures of /cv-qkd's run: the circles of its phase space,
 * the Wigner function of what reaches Bob, and the finite-size rate against length. All
 * of it follows from the link's Gaussian parameters (docs/keyrate.md section 10.6); the
 * symbols and the estimates the figures add to it come from the blocks.
 */
import {
  asymptoticRate, expectedFiniteRate, linearModel, linkAt, simulatedLink, type RunLink, type RunSettings, type SymbolSample,
} from "./cvqkdRun";
import { curveLengths, type CvParams } from "./cvqkdWdm";

/** A circle about a centre, closed, for a line trace. */
export function circle(radius: number, cx = 0, cy = 0, points = 72): { x: number[]; y: number[] } {
  const x: number[] = [];
  const y: number[] = [];
  for (let i = 0; i <= points; i++) {
    const a = (2 * Math.PI * i) / points;
    x.push(cx + radius * Math.cos(a));
    y.push(cy + radius * Math.sin(a));
  }
  return { x, y };
}

/** The standard deviations the phase-space figure draws as circles (SNU^1/2). */
export function phaseSpaceRadii(link: RunLink): { alice: number; bob: number; noise: number; shot: number } {
  const { slope, noiseVar } = linearModel(link);
  return {
    alice: Math.sqrt(link.vA),
    // Of Bob's values over all symbols, and of his value for one symbol Alice sent.
    bob: Math.sqrt(slope * slope * link.vA + noiseVar),
    noise: Math.sqrt(noiseVar),
    shot: 1,
  };
}

/** Bob's values of a sample as points in phase space: both quadratures with heterodyne detection, and with homodyne
 *  detection the one he measured, on its own axis. */
export function bobPoints(sample: SymbolSample): { x: number[]; y: number[]; measured: ("x" | "p" | "both")[] } {
  if (sample.yX.length > 0) return { x: sample.yX, y: sample.yP, measured: sample.yX.map(() => "both" as const) };
  return {
    x: sample.y.map((v, i) => (sample.quadrature[i] === 0 ? v : 0)),
    y: sample.y.map((v, i) => (sample.quadrature[i] === 0 ? 0 : v)),
    measured: sample.quadrature.map((q) => (q === 0 ? "x" as const : "p" as const)),
  };
}

export interface WignerSurface {
  /** The grid's coordinates on both axes (SNU^1/2). */
  axis: number[];
  /** W(x, p) of the state that reaches Bob for one symbol: rows are p, columns x. */
  symbol: number[][];
  /** The same averaged over Alice's modulation. */
  average: number[][];
  /** Where the one symbol's state is centred, and the two variances per quadrature (SNU). */
  centre: [number, number];
  symbolVar: number;
  averageVar: number;
}

/**
 * The Wigner function at the fibre's output, before Bob's receiver, in units where the
 * vacuum's variance is 1 per quadrature: a Gaussian of variance 1 + T xi about
 * sqrt(T) (x_A, p_A) for one symbol, and of variance T V_A + 1 + T xi about the origin
 * once averaged over Alice's Gaussian modulation. Each integrates to 1.
 */
export function wignerSurface(link: RunLink, symbol: [number, number], points = 61): WignerSurface {
  const root = Math.sqrt(link.transmittance);
  const centre: [number, number] = [root * symbol[0], root * symbol[1]];
  const symbolVar = 1 + link.transmittance * link.xi;
  const averageVar = link.transmittance * link.vA + symbolVar;
  const reach = Math.max(3 * Math.sqrt(averageVar), Math.hypot(...centre) + 3 * Math.sqrt(symbolVar));
  const axis = Array.from({ length: points }, (_, i) => -reach + (2 * reach * i) / (points - 1));
  const gauss = (v: number, x0: number, p0: number) => axis.map((p) => axis.map((x) =>
    Math.exp(-((x - x0) ** 2 + (p - p0) ** 2) / (2 * v)) / (2 * Math.PI * v)));
  return { axis, symbol: gauss(symbolVar, centre[0], centre[1]), average: gauss(averageVar, 0, 0), centre, symbolVar, averageVar };
}

export interface RateCurves {
  lengths: number[];
  /** beta I(A:B) - chi(B:E), bits per symbol, 0 where there is no key. */
  asymptotic: number[];
  /** The kept share of it: what the finite-size rate tends to as the block grows. */
  keptShareOfAsymptotic: number[];
  /** The finite-size rate with the estimators at their expected values. */
  finite: number[];
  /** The longest fibre on the 1 km grid with a finite-size key from 0 km on, or null where 0 km has none. */
  finiteReachKm: number | null;
}

/** The run's rates against fibre length for the page's parameters, on the page's 1 km grid. */
export function rateCurves(p: CvParams, s: RunSettings, withClassical: boolean): RateCurves {
  const lengths = curveLengths();
  const asymptotic: number[] = [];
  const keptShareOfAsymptotic: number[] = [];
  const finite: number[] = [];
  for (const km of lengths) {
    const link = linkAt(p, km, withClassical);
    const a = Math.max(asymptoticRate(simulatedLink(link, s)), 0);
    const r = expectedFiniteRate(link, s);
    asymptotic.push(Number.isFinite(a) ? a : 0);
    keptShareOfAsymptotic.push(Number.isFinite(a) ? r.keptShare * a : 0);
    finite.push(r.rate);
  }
  const end = finite.findIndex((r) => !(r > 0));
  return { lengths, asymptotic, keptShareOfAsymptotic, finite,
           finiteReachKm: end === 0 ? null : lengths[(end < 0 ? lengths.length : end) - 1] };
}
