/**
 * Another group's set-ups of strongSwan 6.1.0 between two servers, beside what this page's way of counting gives for them
 * (checklist row 4.3.32). tools/published-measurements/sessions.py wrote publishedSessions.json.
 */
import SESSIONS from "./publishedSessions.json";

export { SESSIONS };
export type Kind = "classical" | "hybrid";
export const KINDS: readonly { id: Kind; name: string; exchanges: number }[] = [
  { id: "classical", name: "X25519 alone", exchanges: 2 }, { id: "hybrid", name: "X25519 and ML-KEM-768", exchanges: 3 },
];
export const MTUS = ["400", "800", "1500"] as const;
type Mtu = (typeof MTUS)[number];
export const setupsS = (kind: Kind, mtu?: Mtu): number[] => (mtu ? [mtu] : MTUS).flatMap((m) => SESSIONS[kind].lossy_ms[m]).map((ms) => ms / 1000);

/** The waits before a request is sent again: strongSwan's defaults, 4 s and then 1.8 times as long. */
const FIRST_S = 4, SECOND_S = FIRST_S * 1.8;
/** Where the set-ups lie: with no wait, after the first ping was lost (it is sent again after a second), and after one or two waits of a request. */
export const PLACES = [
  { id: "none", afterS: 0, name: "no wait" }, { id: "ping", afterS: 1, name: "first ping again" },
  { id: "once", afterS: FIRST_S, name: "request again" }, { id: "twice", afterS: FIRST_S + SECOND_S, name: "twice" },
] as const;
export type Place = (typeof PLACES)[number]["id"];

const median = (v: number[]) => { const s = [...v].sort((a, b) => a - b), m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
/** Round trips until the first ping is answered: the time that the added delay adds, over that delay. */
export const roundTripsSeen = (kind: Kind) => (median(setupsS(kind)) - SESSIONS[kind].clean_median_ms / 1000) / SESSIONS.one_way_s;

/** The IKE messages of a request as UDP payloads, in bytes. ML-KEM-768's takes two; the sizes are those of this repository's lane (/?tab=rotation). */
const REQUESTS: Record<Kind, readonly (readonly number[])[]> = { classical: [[288], [320]], hybrid: [[288], [1236, 78], [320]] };
/** The IPv4 packets that a UDP payload is cut into on a line with this MTU. */
export const packetsOf = (payload: number, mtu: number) => Math.ceil((payload + 8) / (Math.floor((mtu - 20) / 8) * 8));

/** How many of the set-ups are expected to have waited: only what the client sends is lost there, each packet on its own. */
export function expected(kind: Kind): Record<Exclude<Place, "none">, number> {
  const p = SESSIONS.loss, out = { ping: 0, once: 0, twice: 0 };
  for (const mtu of MTUS) {
    // A piece arrives when each of its packets does; the responder keeps the pieces it has, and all are sent again after the wait.
    const missing = (tries: number) => 1 - REQUESTS[kind].flat().reduce((ok, bytes) => ok * (1 - (1 - (1 - p) ** packetsOf(bytes, Number(mtu))) ** tries), 1);
    const runs = SESSIONS[kind].lossy_ms[mtu].length;
    out.ping += runs * p; out.once += runs * missing(1); out.twice += runs * missing(2);
  }
  return out;
}

/** The waits in one set-up time: which of the sums of 0, 4 or 11.2 s and 0 or 1 s it lies just above. */
export function waits(seconds: number): { requests: number; ping: boolean } {
  const [requests, ping] = [2, 1, 0].flatMap((r) => [[r, 1], [r, 0]]).find(([r, q]) => seconds > [0, FIRST_S, FIRST_S + SECOND_S][r] + q)!;
  return { requests, ping: ping === 1 };
}
export function seen(kind: Kind): Record<Exclude<Place, "none">, number> {
  const all = setupsS(kind).map(waits);
  return { ping: all.filter((w) => w.ping).length, once: all.filter((w) => w.requests >= 1).length, twice: all.filter((w) => w.requests === 2).length };
}
