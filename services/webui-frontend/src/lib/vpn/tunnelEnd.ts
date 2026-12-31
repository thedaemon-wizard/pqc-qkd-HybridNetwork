import type { FlowFigure, FlowLink, FlowPart } from "../figures/flowFigures";
import type { ReplayStep } from "../replay/replay";
import record from "./tunnelEnd.json";

/** A strongSwan tunnel whose keys cannot be renewed, as tools/tunnel-end/tunnel_end.py measured it (checklist row 4.7.15). */
export const TUNNEL_END = record;
export type Cover = "nothing" | "trap" | "drop" | "one side";
export type Pair = keyof typeof record.pairs;
export type When = keyof typeof record.at_s;
export interface Pinged { encrypted: number; clear: number; answers: number }
export interface Seen { alice: Pinged; bob: Pinged; policies: number[]; ike_up: boolean; refused: boolean }
export const COVERS: Record<Cover, string> = { nothing: "nothing", trap: "a trap policy on both", drop: "a drop policy on both", "one side": "a drop policy on Alice's side alone" };
export const PAIR_NAMES: Record<Pair, string> = { nothing: "Nothing", trap: "A trap policy on both", drop: "A drop policy on both", "one side": "A drop policy on Alice's side alone", agree: "(The two ends agree: the tunnel is renewed)" };
export const WHENS = Object.keys(record.at_s) as When[];
export const seen = (pair: Pair, when: When): Seen => record.pairs[pair][when];
/** What Alice's pings did once charon had been stopped on her side. */
export const stopped = (pair: Pair): Pinged => record.pairs[pair]["charon stopped"].alice;
const counts = (p: Pinged) => `${p.encrypted} packets encrypted, ${p.clear} in clear, ${p.answers} of 2 pings answered`;

/** `lights`: what the figure shows. `from`: who pings in that step. */
export interface EndStep extends ReplayStep { from?: "alice" | "bob" }
export function tunnelEndSteps(cover: Cover): EndStep[] {
  const [fresh, failed, over] = WHENS.map((w) => seen(cover, w)), policy = cover === "trap" ? "trap" : "drop";
  const says = (who: "alice" | "bob") => {
    const name = who === "alice" ? "Alice" : "Bob", p = over[who], own = over.policies[who === "alice" ? 0 : 1] > 0;
    return `${name} pings ${who === "alice" ? "Bob" : "Alice"}. ` + (own ? `${name}'s kernel lets nothing out${policy === "trap" ? ", and the new tunnel that the trap asks for is refused again" : ""}: ${counts(p)}.`
      : p.answers ? `No policy covers the packets, so the kernel sends them like any other, over the ordinary route: ${counts(p)}.`
        : `Bob has no policy left, so his packets leave in clear. Alice's kernel throws them away on arrival, so he gets no answer, and it looks as if nothing had left: ${counts(p)}.`);
  };
  return [
    { label: "The tunnel is new", text: `IKE used X25519 and ML-KEM-768, and the tunnel's first keys come from it. The key exchanges in the tunnel's own proposals have not been compared yet: the first exchange leaves them out. Alice pings Bob: ${counts(fresh.alice)}.`, lights: ["encrypted"], from: "alice" },
    { label: "The new keys are refused", text: `After ${record.rekey_s} s, in place of an hour, new keys are due. Bob requires ML-KEM-768 for them too. Alice has no setting for them, and strongSwan's default does not contain it. The old keys go on: ${counts(failed.alice)}.`, lights: ["encrypted"], from: "alice" },
    { label: "The old keys expire", text: `After ${record.life_s} s charon deletes the tunnel's keys and takes the tunnel's policies out of both kernels. IKE's own connection stays up. ${over.policies[0] === 0 ? "No policy for these two networks is left." : over.policies[1] === 0 ? "Alice's drop policy stays; Bob has none." : `The ${policy} policies stay.`}`, lights: ["expired"] },
    { label: "Alice pings again", text: says("alice"), lights: [over.alice.clear ? "clear" : "stopped"], from: "alice" },
    { label: "Bob pings Alice", text: says("bob"), lights: [over.bob.clear ? "clear" : "stopped"], from: "bob" },
  ];
}

const part = (node: string, name: string, x: number, y: number, w: number, unused = false): FlowPart => ({ node, name, kind: "box", x, y, w, h: 44, unused });
const way = (name: string, kind: FlowLink["kind"], ...ps: [number, number][]): FlowLink => ({ name, kind, heads: "both", ps });
/** Two gateways and the cable between them; past the lifetime the tunnel's two ends are dashed. `clear`: whose packets take the ordinary route, and whether they are answered. */
export function tunnelEndFigure(over: boolean, clear: { from: "alice" | "bob"; answered: boolean } | null): FlowFigure {
  const route: [number, number][] = [[196, 146], [196, 196], [664, 196], [664, 146]];
  return {
    W: 860, H: 236, loops: [], frames: [{ label: "Alice", x: 14, y: 24, w: 316, h: 200 }, { label: "Bob", x: 530, y: 24, w: 316, h: 200 }],
    parts: [
      part("Alice", "ping", 66, 124, 76), part("Alice", "kernel's policies", 196, 124, 128), part("Alice", "ESP", 280, 58, 76, over),
      part("Bob", "ESP", 580, 58, 76, over), part("Bob", "kernel's policies", 664, 124, 128), part("Bob", "ping", 794, 124, 76),
    ],
    links: [
      way("ping>policies", "step", [104, 124], [132, 124]), way("policies>ping", "step", [728, 124], [756, 124]),
      { ...way("encrypted", "message", [196, 102], [196, 58], [242, 58]), heads: "none", unused: over }, { ...way("encrypted", "message", [318, 58], [542, 58]), unused: over, label: { x: 430, y: 46, text: "encrypted" } },
      { ...way("encrypted", "message", [618, 58], [664, 58], [664, 102]), heads: "none", unused: over },
      { ...way("clear", "step", ...(clear?.from === "bob" ? [...route].reverse() : route)), heads: clear && !clear.answered ? "end" : "both", unused: !clear, state: clear ? "open" : undefined, label: { x: 430, y: 184, text: "in clear, by the ordinary route" } },
    ],
  };
}
