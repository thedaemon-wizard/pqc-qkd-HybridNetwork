/**
 * Key rates that another group calculated for a deployed link of fibre and free space, calculated again here from the noise and
 * the transmittance they measured (checklist row 4.4l.68). tools/published-measurements/hybrid_channel.py wrote cvHybridChannel.json.
 */
import DATA from "./cvHybridChannel.json";
import { gg02Rate } from "./cvqkdWdm";

export { DATA as HYBRID_CHANNEL };
export type Cluster = (typeof DATA.clusters)[number];

/** The variance of the transmittance's square root within a cluster. */
export const fadingVariance = (c: Cluster) => c.eta - c.sqrt_eta ** 2;
/**
 * docs/keyrate.md section 10.1's heterodyne rate with a trusted receiver, for a transmittance of the squared mean root, times the
 * cluster's share of the frames. A fading link adds Var(sqrt eta) V_M to the noise at the channel's output (the article's section 4).
 */
export function rateHere(c: Cluster, withFading = true): number {
  const t = withFading ? c.sqrt_eta ** 2 : c.eta, atOutput = c.xi_out + (withFading ? fadingVariance(c) * c.vm : 0);
  return c.share * gg02Rate(c.vm, t, atOutput / t, DATA.detector_efficiency, c.v_el, DATA.beta, "heterodyne");
}
export const ratios = (withFading = true) => DATA.clusters.map((c) => rateHere(c, withFading) / c.rate).sort((a, b) => a - b);
export const medianOf = (sorted: number[]) => (sorted[(sorted.length - 1) >> 1] + sorted[sorted.length >> 1]) / 2;
