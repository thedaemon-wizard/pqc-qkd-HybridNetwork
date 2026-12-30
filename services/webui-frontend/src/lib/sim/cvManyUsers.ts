/**
 * Continuous-variable QKD from one sender to many users over a passive splitter: every pulse reaches everybody, and each user makes a key of
 * their own from what they measure. The two protocols and their settings are Hajomer et al.'s (Light: Science & Applications 13, 291, 2024;
 * arXiv:2402.16044v1, whose numbers of sections and figures are used here, sections 2 and 3, Fig. 2):
 * a user either counts all the other users to the eavesdropper, or trusts those who made their keys before. docs/keyrate.md section 10.17.
 */
import { g } from "./cvqkdWdm";
import { blockSplit, estimate, expectedStats, finiteRate, RUN_DEFAULTS, type RunLink } from "./cvqkdRun";
import { matMul, symplecticEigenvalues, type Matrix } from "./cvqkdTwoWay";

export interface ManyUsersSystem {
  /** Alice's modulation, the noise added in the fibre at its far end, and the detectors' own noise, in shot-noise units. */ modulation: number; excess: number; electronic: number;
  /** What the detectors catch, and the efficiency of the error correction. */ detectors: number; beta: number;
}
/** Fig. 2's caption. */
export const FIG2: ManyUsersSystem = Object.freeze({ modulation: 4, excess: 0.005, electronic: 0.02, detectors: 0.86, beta: 0.95 });

/** A covariance matrix from one number for each pair of modes: `z` marks the pairs whose p quadratures have the other sign. */
function covariance(entries: readonly (readonly [number, number, number, boolean?])[], modes: number): Matrix {
  const m: Matrix = Array.from({ length: 2 * modes }, () => Array<number>(2 * modes).fill(0));
  for (const [i, j, v, z] of entries) for (const q of [0, 1]) { const s = q && z ? -v : v; m[2 * i + q][2 * j + q] = s; m[2 * j + q][2 * i + q] = s; }
  return m;
}
const entropy = (m: Matrix, modes: number): number => (symplecticEigenvalues(m, modes) ?? [NaN]).reduce((s, v) => s + g(v), 0);

/**
 * Key per pulse of one user when `trusted` others hold their share of the light and Eve does not; negative when there is none. `share` is what
 * gets from Alice to one user's detector. The trusted users' modes are alike, so all that is correlated with the rest sits in one of their sums.
 */
export function keyOfOneUser(share: number, trusted: number, s: ManyUsersSystem): number {
  const V = s.modulation + 1, c = Math.sqrt(V * V - 1), others = trusted > 0, b = share * s.modulation + 1 + s.excess, t = s.detectors;
  const noise = 1 + (2 * s.electronic) / (1 - t), n = Math.sqrt(noise * noise - 1), ab = Math.sqrt(share) * c;
  // Modes: 0 Alice's, 1 the user's, 2 and 3 the detector's trusted noise, 4 the sum of the trusted users'.
  const sum = trusted * share * s.modulation + 1 + s.excess, ac = Math.sqrt(trusted * share) * c, bc = Math.sqrt(trusted) * share * s.modulation;
  const before = covariance([[0, 0, V], [1, 1, b], [0, 1, ab, true], ...(others ? [[2, 2, sum], [0, 2, ac, true], [1, 2, bc]] as const : [])], others ? 3 : 2);
  // Behind the beam splitter of transmittance t: what is measured (y) and what is left.
  const r = Math.sqrt(t), q = Math.sqrt(1 - t), y = t * b + (1 - t) * noise;
  const after = covariance([[0, 0, V], [1, 1, (1 - t) * b + t * noise], [2, 2, noise], [0, 1, -q * ab, true], [1, 2, r * n, true],
    ...(others ? [[3, 3, sum], [0, 3, ac, true], [1, 3, -q * bc]] as const : [])], others ? 4 : 3);
  const withY = [[0, r * ab, true], [1, r * q * (noise - b), false], [2, q * n, true], ...(others ? [[3, r * bc, false]] as const : [])] as const;
  const k: Matrix = Array.from({ length: after.length }, () => [0, 0]);
  for (const [i, v, z] of withY) { k[2 * i][0] = v; k[2 * i + 1][1] = z ? -v : v; }
  const taken = matMul(k, k[0].map((_, j) => k.map((row) => row[j] / (y + 1)))), left = after.map((row, i) => row.map((v, j) => v - taken[i][j]));
  const holevo = entropy(before, others ? 3 : 2) - entropy(left, others ? 4 : 3);
  const information = Math.log2((y + 1) / (t * (1 + s.excess) + (1 - t) * noise + 1));
  return s.beta * information - holevo;
}

export interface ManyUsers { /** Key per pulse of each user, in the order in which they trust each other. */ each: number[]; total: number }
/** `lossDb` is the fibre's; the splitter's 10 log10(N) comes on top. */
export function manyUsers(lossDb: number, users: number, trust: boolean, s: ManyUsersSystem = FIG2): ManyUsers {
  const share = 10 ** (-lossDb / 10) / users;
  const alone = Math.max(0, keyOfOneUser(share, 0, s)), each = Array.from({ length: users }, (_, i) => (trust && i ? Math.max(0, keyOfOneUser(share, i, s)) : alone));
  return { each, total: each.reduce((a, b) => a + b, 0) };
}

/** What a run of so many pulses leaves of one user's key per pulse when nobody is trusted: /cv-qkd's finite-size rate, half of the pulses spent on the estimate. */
export function keyAfter(share: number, pulses: number, s: ManyUsersSystem): number {
  const link: RunLink = { detection: "heterodyne", vA: s.modulation, eta: s.detectors, vEl: s.electronic, beta: s.beta, transmittance: share, xi: s.excess / share };
  const run = { ...RUN_DEFAULTS, blockSymbols: pulses }, split = blockSplit(run, link.detection);
  return finiteRate(estimate(expectedStats(link, split.disclosedPairs), link, run.epsPe), link, split, run).rate;
}
/** The fewest pulses that leave a key, within 1 %; null when 10^12 do not. */
export function shortestRun(share: number, s: ManyUsersSystem): number | null {
  let none = 4, some = 12;  // powers of ten
  if (!(keyAfter(share, 10 ** some, s) > 0)) return null;
  while (some - none > 0.004) { const mid = (none + some) / 2; if (keyAfter(share, 10 ** mid, s) > 0) some = mid; else none = mid; }
  return 10 ** some;
}

/** One user of the experiment: what gets through to them, and the noise in shot-noise units, `excess` at the fibre's end and `electronic` of each of the two detectors. */
export interface UserLink { share: number; excess: number; electronic: number }
/** `keyOfOneUser` for users who differ, with all their modes written out: the trusted ones are `friends`. */
export function keyWith(user: UserLink, friends: readonly UserLink[], modulation: number, detectors: number, beta: number): number {
  const V = modulation + 1, c = Math.sqrt(V * V - 1), t = detectors, all = [user, ...friends], n = all.length + 1;
  const noise = 1 + (2 * user.electronic) / (1 - t), e = Math.sqrt(noise * noise - 1), r = Math.sqrt(t), q = Math.sqrt(1 - t);
  const link = (a: UserLink, b: UserLink) => Math.sqrt(a.share * b.share) * modulation + (a === b ? 1 + a.excess : 0);
  const modes: [number, number, number, boolean?][] = [[0, 0, V]];
  all.forEach((a, i) => { modes.push([0, i + 1, Math.sqrt(a.share) * c, true]); all.slice(i).forEach((b, k) => modes.push([i + 1, i + 1 + k, link(a, b)])); });
  // After the detector's beam splitter: mode 1 is what the detector loses, mode n the other half of its noise, and y is measured.
  const own = link(user, user), y = t * own + (1 - t) * noise, turned = modes.map(([i, j, v, z]): [number, number, number, boolean?] => (i === 1 && j === 1 ? [1, 1, (1 - t) * own + t * noise] : i === 1 || j === 1 ? [i, j, -q * v, z] : [i, j, v, z]));
  const after = covariance([...turned, [n, n, noise], [1, n, r * e, true]], n + 1);
  const k: Matrix = Array.from({ length: 2 * n + 2 }, () => [0, 0]);
  const seen = (i: number, v: number, z = false) => { k[2 * i][0] = v; k[2 * i + 1][1] = z ? -v : v; };
  seen(0, r * Math.sqrt(user.share) * c, true); seen(1, r * q * (noise - own)); seen(n, q * e, true); friends.forEach((f, i) => seen(i + 2, r * link(user, f)));
  const left = after.map((row, i) => row.map((v, j) => v - (k[i][0] * k[j][0] + k[i][1] * k[j][1]) / (y + 1)));
  return beta * Math.log2((y + 1) / (t * (1 + user.excess) + (1 - t) * noise + 1)) - (entropy(covariance(modes, n), n) - entropy(left, n + 1));
}

/** The experiment: 100 million pulses a second, and detectors that catch 68.5 % of the light. */
export const DENMARK = Object.freeze({ modulation: 1.26, detectors: 0.685, pulsesPerS: 1e8 });
/**
 * Its Table 1, users 1 to 8: transmittance, electronic and excess noise in thousandths, efficiency of the error correction and share of its blocks that failed, in per cent, and the
 * key in kbit/s with no other user trusted and with those before trusted. The table's excess noise is what the detectors see: its Fig. 4(a) has the same values divided by 0.685.
 */
export const DENMARK_REPORTED = Object.freeze([
  [0.0369, 51.24, 0.794, 90.79, 4.5, 242.8, 322.6], [0.0424, 52.76, 1.558, 93.23, 43, 40.4, 53.1], [0.0439, 55.42, 1.23, 91.37, 22.3, 154.3, 208.9], [0.0397, 49.74, 0.912, 91.5, 15.3, 227.1, 323.5],
  [0.0461, 60.14, 0.814, 91.44, 13.6, 375.4, 549.2], [0.0337, 53.14, 1.002, 91.9, 21.5, 92.01, 121.2], [0.0398, 75.18, 1.578, 94.8, 55.4, 20.73, 20.73], [0.0463, 52.66, 0.866, 90.78, 9.5, 360.5, 509.6],
] as const);
export interface DenmarkUser { user: number; reported: { alone: number; trusted: number }; calculated: { alone: number; trusted: number } }
/** Both keys of each user by the formula, in kbit/s. The users trust each other in the paper's order: whoever has less key at an efficiency of 95 % comes first. */
export function denmark(): DenmarkUser[] {
  const { modulation, detectors, pulsesPerS } = DENMARK, links = DENMARK_REPORTED.map(([share, electronic, excess]): UserLink => ({ share, electronic: electronic / 1e3, excess: excess / 1e3 / detectors }));
  const order = links.map((_, i) => i).sort((a, b) => keyWith(links[a], [], modulation, detectors, 0.95) - keyWith(links[b], [], modulation, detectors, 0.95));
  return DENMARK_REPORTED.map(([, , , beta, failed, alone, trusted], i) => {
    const kbps = (friends: UserLink[]) => (Math.max(0, keyWith(links[i], friends, modulation, detectors, beta / 100)) * (1 - failed / 100) * pulsesPerS) / 1e3;
    return { user: i + 1, reported: { alone, trusted }, calculated: { alone: kbps([]), trusted: kbps(order.slice(0, order.indexOf(i)).map((j) => links[j])) } };
  });
}
