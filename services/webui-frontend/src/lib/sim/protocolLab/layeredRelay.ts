import type { ReplayStep } from "../../replay/replay";

/**
 * One key relayed over one trusted node, as ITU-T Y.3800 (10/2019), Fig. 3, draws a QKD network: node A, trusted node B and
 * node C, K_AB and K_BC from the two QKD links, and K_1 for the two applications. The relay is
 * case 2 of the note in clause 8.2.2: a key drawn at node A goes to C under each link's key as a one-time pad. Real bytes, drawn in
 * the browser; the tags that would authenticate the messages between key managers are left out.
 */
export const KEY_BYTES = 8;
export interface LayeredRelay {
  kAB: Uint8Array; kBC: Uint8Array; k1: Uint8Array;
  /** What goes over the KM link from A to B, what B holds after it, what goes from B to C, and what C has at the end. */
  onAB: Uint8Array; atB: Uint8Array; onBC: Uint8Array; atC: Uint8Array;
}
const xor = (a: Uint8Array, b: Uint8Array) => a.map((x, i) => x ^ b[i]);

export function layeredRelay(random: (n: number) => Uint8Array): LayeredRelay {
  const [kAB, kBC, k1] = [random(KEY_BYTES), random(KEY_BYTES), random(KEY_BYTES)];
  const onAB = xor(k1, kAB), atB = xor(onAB, kAB), onBC = xor(atB, kBC);
  return { kAB, kBC, k1, onAB, atB, onBC, atC: xor(onBC, kBC) };
}

/** A step lights links and parts of the figure (components/QkdnRelaySection.tsx) by name; `shows` are the values that exist from it on. */
export interface RelayStep extends ReplayStep { shows: readonly (keyof LayeredRelay)[] }
export const RELAY_STEPS: readonly RelayStep[] = [
  { label: "The links make keys", text: "Each QKD link makes a key at both of its ends: K_AB between A and B, K_BC between B and C.", lights: ["QKD link"], shows: ["kAB", "kBC"] },
  { label: "Keys go up to the KMs", text: "The QKD modules hand their keys up to the key manager (KM) of their node.", lights: ["QKD module>KM"], shows: [] },
  { label: "The controller sets the route", text: "The QKDN controller sets the route for a key from A to C: over the trusted node B. It handles no key.", lights: ["QKDN controller>KM"], shows: [] },
  { label: "A sends K_1 under K_AB", text: "The KM at A draws K_1 and sends K_1 \u2295 K_AB over the KM link.", lights: ["KM link A-B", "KM A"], shows: ["k1", "onAB"] },
  { label: "B holds K_1", text: "The KM at B takes K_AB off. The trusted node now holds K_1 in the clear, which is why it has to be trusted.", lights: ["KM B"], shows: ["atB"] },
  { label: "B sends K_1 under K_BC", text: "The KM at B sends K_1 \u2295 K_BC to C.", lights: ["KM link B-C"], shows: ["onBC"] },
  { label: "C has K_1", text: "The KM at C takes K_BC off. A and C now have the same K_1.", lights: ["KM C"], shows: ["atC"] },
  { label: "K_1 goes to the applications", text: "The KMs at A and C supply K_1 to the two applications. Here it leaves the QKD network, and the applications answer for it.", lights: ["KM>Application"], shows: [] },
  { label: "The applications use K_1", text: "The applications encrypt their own link with K_1.", lights: ["Application link"], shows: [] },
];
