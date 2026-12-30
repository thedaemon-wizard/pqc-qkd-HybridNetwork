/**
 * A day of the Cambridge network as it was measured, and the same day in this page's replay of it (row 4.4c.50).
 * cambridgeDay.json holds the store of keys that TREL and CAPE share and each refill of it, from the data set behind
 * Fig. 3(b) of the network's paper; tools/cambridge-day/day.py wrote it.
 */
import { ProtocolLabSim } from "../protocolLabSim";
import { RunSeeds } from "../runSeed";
import data from "./cambridgeDay.json";

export default data;
export type Way = "direct" | "ring";
export interface Refill { t: number; way: Way }

/** When the application began to take keys, from a full store. */
export const BEGAN = data.store[3][0];
/** The first refill is the filling of the empty store, over all three tunnels; the others came as the store ran down. */
export const REFILLS: readonly Refill[] = data.refills.slice(1).map(([t, way]) => ({ t: t as number, way: way as Way }));
const change = (to: Way) => REFILLS.findIndex((r, i) => i > 0 && r.way === to && REFILLS[i - 1].way !== to);
const between = (i: number) => (REFILLS[i - 1].t + REFILLS[i].t) / 2;
/** The outage of CAPE-TREL. The data have no times for it, and the article's figure marks them near 1.3 and 19.6 hours; here each is halfway between the refills on either side. */
export const OUTAGE = { from: between(change("ring")), to: between(change("direct")) } as const;

const taken = data.store.slice(3).reduce((sum, [, v], i, s) => sum + Math.max(0, (s[i - 1]?.[1] ?? v) - v), 0);
/** Keys a second that the application took, over the whole day after it began. */
export const KEYS_PER_S = taken / (data.seconds - BEGAN);
const later = data.refills.slice(1).map(([, , bytes]) => bytes as number);
/** Bytes through one tunnel for one key, the mean over the refills after the first. */
export const BYTES_PER_KEY = later.reduce((a, b) => a + b) / data.store.slice(4).reduce((sum, [, v], i, s) => sum + Math.max(0, v - (s[i - 1]?.[1] ?? v)), 0);

export interface Replay { store: [number, number][]; refills: Refill[]; failed: number }
/** The page's own replay (the scenario "Cambridge global-key refill and link outage") run through the measured day: from a full store at BEGAN, with OUTAGE. */
export function replayDay(outage: { from: number; to: number } = OUTAGE): Replay {
  const sim = new ProtocolLabSim(() => {}, { seeds: new RunSeeds(1), newKsid: () => "day", presetId: "cambridge-2019" });
  sim.loadPreset("cambridge-2019", "cambridge-otp-reroute-2019");
  const out: Replay = { store: [[BEGAN, sim.snapshot().service!.stored]], refills: [], failed: 0 };
  let down = false;
  for (;;) {
    const before = sim.snapshot(), t = BEGAN + before.sim_time_s, seen = before.service!.refills;
    if (t >= data.seconds) return out;
    const cut = t >= outage.from && t < outage.to;
    if (cut !== down) { if (cut) sim.injectFailure({ kind: "link", id: "CAPE-TREL", reason: "outage" }); else sim.clearFailure({ kind: "link", id: "CAPE-TREL" }); down = cut; }
    sim.step();
    const s = sim.snapshot(), now = BEGAN + s.sim_time_s;
    if (s.service!.refills > seen) {
      out.refills.push({ t: now, way: s.route!.nodes.length === 2 ? "direct" : "ring" });
      out.store.push([now, before.service!.stored - ((s.requests_ok ?? 0) - (before.requests_ok ?? 0))]); // what was left when the refill came
    }
    out.store.push([now, s.service!.stored]);
    out.failed = (s.requests_failed ?? 0) + s.service!.failedRefills;
  }
}
