/**
 * /cv-qkd's run with a local local oscillator (LLO) whose phase is tracked from pilot pulses:
 * a model of the page's own simulation, after Marie and Alléaume (2017), arXiv:1605.03642v2,
 * Phys. Rev. A 95, 012316, with the survey of Laudenbach et al. (2018), arXiv:1703.09278v3,
 * Adv. Quantum Technol. 1, 1800011, chapter 9.4, for the same effect. Not a test of any
 * device: nothing here is measured, and it says nothing of real equipment.
 *
 * The model (docs/keyrate.md section 10.10). Two free-running lasers of combined linewidth
 * dnu = dnu_A + dnu_B have a relative phase that drifts as a Gaussian process, the first
 * source's Eq. (6): var(theta_{i+1} | theta_i) = 2 pi dnu |t_{i+1} - t_i|. A reference pulse
 * estimates the phase and the signal is corrected by it, so a symbol carries the residual
 * variance of the drift since its reference, the first source's Eq. (18), together with the
 * estimation variance of the reference measurement, its Eq. (14), divided by the number of
 * reference pulses averaged (Laudenbach et al., Eqs. (9.49) to (9.54)):
 *
 *   V_drift   = 2 pi dnu * (pilotInterval / symbolRate)              [Eq. (18)]
 *   V_error   = (chi + 1) / (pilotsAveraged * 4 * pilotPhotons)      [Eq. (14), N averages]
 *   V_est     = V_drift + V_error
 *
 * with chi the receiver's added noise as the first source's Eq. (2) puts it for a pulse that
 * meets the receiver directly, delta (1 + v_el) / eta - 1, delta = 1 for homodyne and 2 for
 * heterodyne detection, whose two arms each add v_el. Eq. (14)'s E_R is an amplitude in
 * shot-noise units, where a pulse of n photons has E_R^2 = 4 n. The path-length difference of the first source's V_channel
 * (Eq. (17)) is not modelled. The excess noise the residual phase adds, referred to the
 * channel's input, is the first source's Eq. (8) for Gaussian-modulated coherent states and a
 * Gaussian residual phase:
 *
 *   xi_phase = 2 V_A (1 - exp(-V_est / 2))
 *
 * which for small V_est is V_A V_est, the form the survey's Eq. (9.54) has. Everything here is
 * closed-form arithmetic: the option adds xi_phase to the link's excess noise, and the run's
 * estimates and rate then see that noise as the drawn channel's own. tools/cvqkd_run.py is the
 * reference; both reproduce cvqkdPhaseGolden.json.
 */
import type { RunLink } from "./cvqkdRun";
import type { Detection } from "./cvqkdWdm";

/** Real values Bob keeps per symbol: the delta of the first source's Eq. (2), one quadrature or both. */
const deltaOf = (d: Detection): 1 | 2 => (d === "heterodyne" ? 2 : 1);

/** The option: off by default, when the run is exactly the one cvqkdRun.ts draws without it. */
export interface PhaseModel {
  on: boolean;
  /** The two lasers' combined linewidth, dnu_A + dnu_B, in hertz. */
  linewidthHz: number;
  /** The symbol rate, 1 / T_s, in hertz: the drift grows over a symbol period by 2 pi dnu / symbolRate. */
  symbolRateHz: number;
  /** Symbols between a reference pulse and the signal it corrects (the first source's t_R - t_S). */
  pilotInterval: number;
  /** Mean photons per reference pulse where the receiver sees it (a quarter of the first source's E_R^2). */
  pilotPhotons: number;
  /** Reference pulses averaged into one phase estimate, N of the survey's Eq. (9.52). */
  pilotsAveraged: number;
}

/**
 * The page's defaults, chosen for a visible but not dominating effect at its own link: a
 * 10 kHz combined linewidth, a 1 GBd symbol rate, a reference every 10 symbols, 1,000 photons
 * per reference and 10 of them averaged, which at 20 km adds about 7e-3 SNU. The page states
 * them; they are nothing a device states.
 */
export const PHASE_DEFAULTS: Readonly<PhaseModel> = Object.freeze({
  on: false, linewidthHz: 1e4, symbolRateHz: 1e9, pilotInterval: 10, pilotPhotons: 1e3, pilotsAveraged: 10,
});

export const LINEWIDTH_MIN = 1;
export const LINEWIDTH_MAX = 1e9;
export const SYMBOL_RATE_MIN = 1e5;
export const SYMBOL_RATE_MAX = 1e11;
export const PILOT_INTERVAL_MIN = 1;
export const PILOT_INTERVAL_MAX = 1e6;
export const PILOT_PHOTONS_MIN = 1;
export const PILOT_PHOTONS_MAX = 1e12;
export const PILOTS_AVERAGED_MIN = 1;
export const PILOTS_AVERAGED_MAX = 1e6;

/** The phase model of a run's settings: the defaults where none is set, so that a run without one is the run as it was. */
export const phaseOf = (p: PhaseModel | undefined): PhaseModel => p ?? PHASE_DEFAULTS;

/** The residual phase noise's variance, V_est of the module's formulas (rad^2). */
export function phaseVariances(link: RunLink, m: PhaseModel): { vDrift: number; vError: number; vEst: number; chi: number } {
  const delta = deltaOf(link.detection);
  const chi = (delta * (1 + link.vEl)) / link.eta - 1;
  const vDrift = 2 * Math.PI * m.linewidthHz * (m.pilotInterval / m.symbolRateHz);
  const vError = (chi + 1) / (m.pilotsAveraged * 4 * m.pilotPhotons);
  return { vDrift, vError, vEst: vDrift + vError, chi };
}

/** The excess noise the residual phase adds, at the channel's input (SNU): the first source's Eq. (8). */
export function phaseExcess(link: RunLink, m: PhaseModel): number {
  const { vEst } = phaseVariances(link, m);
  return 2 * link.vA * (1 - Math.exp(-vEst / 2));
}

/** The detection the model was computed for, kept for the readout's wording. */
export type PhaseDetection = Detection;
