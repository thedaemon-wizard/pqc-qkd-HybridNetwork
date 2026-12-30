/**
 * How much key a store must hold so that a steady demand never finds it empty, on the measured key rate of a real link.
 *
 * fieldKeyRate.json holds the key two QKD systems had made by each full hour of three weeks, summed from the readings
 * J. Weiss published (Zenodo 15873852, CC BY 4.0) by tools/qkd-field-rate/key_store.py, whose header says how a reading
 * and a gap in the record are counted. A store that starts full, and loses what does not fit, must hold the largest fall
 * of (key made - key taken). An hourly sum hides the short dips inside the hour, so the file also has the key made by
 * both ends of the fall that decides the store for each demand it lists. The function below therefore gives, for those
 * demands, the store over every reading and not an hourly approximation: keyStore.test.ts holds it to the stored answers.
 */
import data from "./fieldKeyRate.json";

export type LinkId = keyof typeof data.links;
/** What a gap in the record counts as: the link kept its rate through it, or made no key in it. */
export type Gaps = "kept" | "none";

export interface Store {
  /** Minutes of the demand. */
  minutes: number;
  /** When the fall that decides it starts and ends, in seconds since the first reading. At `to` the store is emptiest. */
  from: number;
  to: number;
}

/** `made[i]`: the key made by time `t[i]` in seconds, in any unit. The demand is `share` of the mean rate over all of `t`. */
export function storeNeeded(t: readonly number[], made: readonly number[], share: number): Store {
  const last = t.length - 1;
  const take = (share * (made[last] - made[0])) / (t[last] - t[0]);
  let high = -Infinity, highAt = t[0], fall = 0, from = t[0], to = t[0];
  t.forEach((time, i) => {
    const level = made[i] - take * time;
    if (level > high) { high = level; highAt = time; }
    if (high - level > fall) { fall = high - level; from = highAt; to = time; }
  });
  return { minutes: fall / take / 60, from, to };
}

/**
 * The store the article's own rule asks for (Weiss et al., Quantum Inf. Process. 25, 187 (2026), Eq. 9 with its Fig. 4's 24 hours and
 * z = 1.65 for 95 % confidence), in minutes of the demand: a fall by z standard deviations is taken to last the whole period.
 */
export const storeByRule = (relativeSd: number, share: number, hours = 24, z = 1.65) => Math.max(0, ((z * relativeSd - (1 - share)) * hours * 60) / share);

export const dateOf = (id: LinkId, t: number) => new Date(Date.parse(data.links[id].first) + t * 1000);

/** The key made by each full hour of the record's clock, with the record's first and last reading, gaps counted as kept: what the chart draws. */
export function hourly(id: LinkId): { t: number[]; made: number[] } {
  const { t_s, made_s } = data.links[id];
  const at = t_s.flatMap((t, i) => (i === 0 || i === t_s.length - 1 || dateOf(id, t).getTime() % 3_600_000 === 0 ? [i] : []));
  return { t: at.map((i) => t_s[i]), made: at.map((i) => made_s.kept[i]) };
}

export default data;
