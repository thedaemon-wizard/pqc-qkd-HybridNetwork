/**
 * /physics: the longest fibre that still gives a key when 1550 nm data light runs through it both ways. A model, not a
 * measurement, and not the page's decoy-state rate: the asymptotic single-photon BB84 of Wiśniewski and Czerwinski,
 * arXiv:2612.29498v1 (a preprint), with the settings of its section 4. Equation numbers are that paper's.
 */
import { erfc } from "./cvqkdReceiver";
import { fibreTransmittance, LIGHT_M_PER_S, PLANCK_J_S, ramanAtReceiver } from "./cvqkdWdm";

export type QuantumNm = 1548 | 1310;

/** The fibre's loss and the Raman coefficient, 1/(km nm), at the quantum wavelength. */
const CHANNEL = {
  1548: { alphaDbPerKm: 0.2, raman: 1.5e-9 },
  1310: { alphaDbPerKm: 0.35, raman: 0 },
} as const;
const DATA = { metres: 1550e-9, alphaDbPerKm: 0.2 } as const;
const EFFICIENCY = 0.1;
const DARK_COUNTS_PER_S = 2 * 50_000;
/** The share of the data light that leaks into the quantum receiver: 90 dB of isolation. */
const LEAK = 1e-9;
/** The shortest window section 4.3 allows. It is the best one wherever the key ends in the page's range (fibreDistance.test.ts). */
const WINDOW_S = 1e-12;
/** Eq. (51). */
const CHI = 0.282143;

/** What Tables IV and V cover: the controls' limits. */
export const POWERS_MW = [0.1, 0.5, 1, 5, 10] as const;
export const FILTER_GHZ = { min: 20, max: 1200 } as const;

/** Eq. (22)'s integral of exp(-(w - w_q)^2 / s_f^2), over s_f. Eq. (26) as printed has 1 in its place. */
export const FILTER_INTEGRAL = Math.sqrt(Math.PI);

/** The share of the signal that passes the filter and falls in the window, Eqs. (9) and (14), at the best photon width. */
function acceptance(filterGhz: number): number {
  const x = Math.PI * filterGhz * 1e9 * WINDOW_S;
  const share = (r: number) => (1 - erfc((x * r) / Math.hypot(1, r))) / Math.hypot(1, r);
  // r is the photon's width over the filter's; the one maximum lies in (0, 1), Eq. (53).
  let lo = 0;
  let hi = 1;
  for (let i = 0; i < 80; i++) {
    const third = (hi - lo) / 3;
    if (share(lo + third) < share(hi - third)) lo += third; else hi -= third;
  }
  return share(lo);
}

/** L_max of Eq. (66), in km. `filterGhz` is s_f / 2 pi; `powerMw` is launched at each end. */
export function longestFibreKm(nm: QuantumNm, powerMw: number, filterGhz: number, filterIntegral = FILTER_INTEGRAL): number {
  const { alphaDbPerKm, raman } = CHANNEL[nm];
  const watts = powerMw * 1e-3;
  const accepted = acceptance(filterGhz);
  const hasKey = (km: number): boolean => {
    const signal = EFFICIENCY * fibreTransmittance(alphaDbPerKm, km) * accepted;
    // ramanAtReceiver takes one loss for both lights: right at 1548 nm, and at 1310 nm the paper's coefficient is 0.
    const [forward, backward] = ramanAtReceiver(km, alphaDbPerKm, nm, raman, watts, watts);
    const ramanPerS = (forward + backward) * filterIntegral * filterGhz * 1e9;
    const leakPerS = LEAK * watts * (1 + fibreTransmittance(DATA.alphaDbPerKm, km)) * DATA.metres / (PLANCK_J_S * LIGHT_M_PER_S);
    const background = WINDOW_S * (EFFICIENCY * (ramanPerS + leakPerS) + DARK_COUNTS_PER_S);
    return CHI * signal > (1 - signal) * background;
  };
  // Every term of background / signal grows with length, so the key ends once.
  let lo = 0;
  let hi = 400;
  while (hi - lo > 1e-5) {
    const mid = (lo + hi) / 2;
    if (hasKey(mid)) lo = mid; else hi = mid;
  }
  return lo;
}
