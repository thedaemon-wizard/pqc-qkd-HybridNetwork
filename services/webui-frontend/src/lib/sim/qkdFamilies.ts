/**
 * /qkd-protocols' three views, and the one place their curves are computed.
 *
 * The page shows discrete-variable (DV) protocols, continuous-variable (CV) ones, and
 * both on the same axes. Nothing here is a model of its own: the DV curves are
 * protocolRates.ts (docs/keyrate.md section 9) and the CV curves are cvqkdWdm.ts with
 * no classical channel in the fibre (section 10.1), the functions /cv-qkd draws. Each
 * view calls the functions below, so the comparison draws each family with the
 * functions that family's own view draws it with.
 *
 * A teaching model in the browser: nothing here feeds the running stack, and no key
 * comes from it.
 */
import { colors } from "../commonStyles";
import { tabAfterKey } from "../disclosure";
import {
  PAGE_DEFAULTS, curveLengths, maxDistanceKm as cvMaxDistanceKm, rateAt,
  type CvParams, type Detection,
} from "./cvqkdWdm";
import { finiteRates } from "./finiteProtocolRates";
import { maxDistanceKm, ratePoint, type RateParams, type RateProtocol } from "./protocolRates";

export type QkdView = "dv" | "cv" | "compare";

/** The views in the order of their tabs; the first is the one a bare /qkd-protocols shows. */
export const QKD_VIEWS: readonly QkdView[] = ["dv", "cv", "compare"];

/** Each tab's visible text, which is its accessible name. */
export const VIEW_TABS: Record<QkdView, string> = {
  dv: "Discrete variable (DV)",
  cv: "Continuous variable (CV)",
  compare: "Compare DV and CV",
};

/** The query parameter that names the view, so a view can be linked: /qkd-protocols?view=cv. */
export const VIEW_PARAM = "view";

/** The view a query names; the first view for none, or for a value that names no view. */
export function viewFromQuery(value: string | null | undefined): QkdView {
  return QKD_VIEWS.find((v) => v === value) ?? QKD_VIEWS[0];
}

/** The query for a view, the page's other parameters (`seed`) kept. The first view needs none. */
export function queryForView(current: URLSearchParams, view: QkdView): URLSearchParams {
  const next = new URLSearchParams(current);
  if (view === QKD_VIEWS[0]) next.delete(VIEW_PARAM);
  else next.set(VIEW_PARAM, view);
  return next;
}

/** The view an arrow key, Home or End moves to from `view`, as a tab list's keys do; null for any other key. */
export function viewAfterKey(view: QkdView, key: string): QkdView | null {
  return tabAfterKey(QKD_VIEWS, view, key);
}

/** What a view gives the page's one export toolbar: its log, its JSON and its CSV rows. */
export interface ViewExports {
  log: () => string;
  json: () => unknown;
  csv: () => Record<string, unknown>[];
}

/** How fast a round plays, in every view that plays one. */
export const ROUND_SPEEDS = [
  { id: "slow", label: "Slow (4.8 s per round)", ms: 4800 },
  { id: "normal", label: "Normal (2.4 s per round)", ms: 2400 },
  { id: "fast", label: "Fast (0.9 s per round)", ms: 900 },
] as const;
export const DEFAULT_ROUND_SPEED_MS = 2400;
/** Of a round's time, the part played; the rest shows its outcome. */
export const ROUND_PLAY_SHARE = 0.85;

// ---- Discrete variable: protocolRates.ts -------------------------------------------

export const RATE_PROTOCOLS: readonly RateProtocol[] = ["bb84", "bbm92", "mdi"];
export const DV_CURVE_NAMES: Record<RateProtocol, string> = {
  bb84: "BB84, decoy states",
  bbm92: "BBM92, thermal PDC source",
  mdi: "MDI-QKD, decoy states",
};
export const DV_CURVE_COLOURS: Record<RateProtocol, string> = {
  bb84: colors.accent, bbm92: colors.qkd, mdi: colors.success,
};
/** Points along a curve, so that two curves are not told apart by their colours alone. */
export const curveMarks = (symbol: string) => ({ symbol, size: 6, maxdisplayed: 9 });
export const DV_CURVE_SYMBOLS: Record<RateProtocol, string> = { bb84: "circle", bbm92: "square", mdi: "triangle-up" };
export const DV_CURVE_MAX_KM = 400;
export const DV_CURVE_STEP_KM = 5;

export const dvLengths = (): number[] =>
  Array.from({ length: DV_CURVE_MAX_KM / DV_CURVE_STEP_KM + 1 }, (_, i) => i * DV_CURVE_STEP_KM);

export type DvPoint = { rate: number; intensity: number | null };

/** Each protocol's rate at each length. Only MDI-QKD has a relay that announces results, so only its curve takes p_f. */
export function dvCurves(lengths: readonly number[], params: RateParams, relayShare: number, pF: number): Record<RateProtocol, DvPoint[]> {
  return Object.fromEntries(RATE_PROTOCOLS.map((name) => [
    name, lengths.map((l) => ratePoint(name, l, params, relayShare, name === "mdi" ? pF : 0)),
  ])) as Record<RateProtocol, DvPoint[]>;
}

/** The longest fibre with key for each protocol, in km. */
export function dvReach(params: RateParams, relayShare: number, pF: number): Record<RateProtocol, number> {
  return Object.fromEntries(RATE_PROTOCOLS.map((name) => [
    name, maxDistanceKm(name, params, relayShare, name === "mdi" ? pF : 0),
  ])) as Record<RateProtocol, number>;
}

/** The choices for the number of signals sent, as strings because String(1e12) is "1000000000000". */
export const FINITE_SIGNALS = ["1e10", "1e11", "1e12", "1e13", "1e14"] as const;
export const DEFAULT_FINITE_SIGNALS = "1e12";
export type DvFiniteCurves = Record<RateProtocol, number[]>;

/**
 * Each protocol's rate with that many signals, one length at a time: the search behind a rate takes up to some milliseconds,
 * so the page takes these in slices. Only MDI-QKD's takes p_f, as above.
 */
export function* dvFiniteRates(lengths: readonly number[], params: RateParams, relayShare: number, pF: number, signals: number): Generator<[RateProtocol, number]> {
  for (const name of RATE_PROTOCOLS) {
    for (const rate of finiteRates(name, lengths, params, relayShare, name === "mdi" ? pF : 0, signals)) yield [name, rate];
  }
}

// ---- Continuous variable: cvqkdWdm.ts, with no classical channel -------------------

export const DETECTIONS: readonly Detection[] = ["homodyne", "heterodyne"];
export const CV_CURVE_NAMES: Record<Detection, string> = {
  homodyne: "GG02, homodyne detection",
  heterodyne: "GG02, heterodyne detection",
};
export const CV_CURVE_COLOURS: Record<Detection, string> = {
  homodyne: colors.pqc, heterodyne: colors.vpn,
};
export const CV_CURVE_SYMBOLS: Record<Detection, string> = { homodyne: "diamond", heterodyne: "x" };

/**
 * /cv-qkd's parameters (Qi et al. 2010, Table 2) with no classical channel in the
 * fibre. The Raman fields are those of the type and are never read here: every call
 * below asks for the rate without classical channels.
 */
export const CV_VIEW_DEFAULTS: Readonly<CvParams> = Object.freeze({ ...PAGE_DEFAULTS, forwardChannels: 0, backwardChannels: 0 });

/** The lengths /cv-qkd draws its curve at. */
export const cvLengths = curveLengths;

/** GG02's rate at each length for one receiver, in bits per symbol, 0 where there is no key. */
export function cvCurve(detection: Detection, lengths: readonly number[], params: CvParams): number[] {
  return lengths.map((l) => rateAt({ ...params, detection }, l, false));
}

/** The longest fibre with key for each receiver, in km. */
export function cvReach(params: CvParams): Record<Detection, number> {
  return Object.fromEntries(DETECTIONS.map((detection) => [
    detection, cvMaxDistanceKm({ ...params, detection }, false),
  ])) as Record<Detection, number>;
}

/** The same receiver over another fibre: the comparison draws every curve over one fibre. */
export const onFibre = (params: CvParams, alphaDbPerKm: number): CvParams => ({ ...params, alphaDbPerKm });

/** The receiver's and the fibre's values, which are all of CvParams that the rate without classical channels reads. */
export function cvReceiver(params: CvParams): Pick<CvParams, "vA" | "eta" | "vEl" | "xi0" | "beta" | "alphaDbPerKm"> {
  const { vA, eta, vEl, xi0, beta, alphaDbPerKm } = params;
  return { vA, eta, vEl, xi0, beta, alphaDbPerKm };
}
