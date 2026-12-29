import type { ReplayStep } from "../replay/replay";
import RECORD from "./packetSizes.json";

/**
 * What the two VPN lanes make of an application's IPv4 packet, field by field. IPsec: ESP in tunnel mode (RFC 4303, section 3.1.2) with
 * AES-256-GCM (RFC 4106), in UDP (RFC 3948, section 3.4). WireGuard: a transport data message (Donenfeld, section 5.4.6) of wg1, carried
 * in one of wg0. The sizes are computed here; packetSizes.json has those that tools/packet_sizes.py read from a running stack.
 */
export const PACKET_RECORD = RECORD;
export type Lane = "ipsec" | "wireguard";
export const LANE_NAMES: Readonly<Record<Lane, string>> = { ipsec: "IPsec", wireguard: "WireGuard" };
/** The sizes of the inner packet that were measured; the last is the largest that the lane carries whole. */
export const innerSizes = (lane: Lane): number[] => RECORD[lane].map((r) => r.inner);

export interface Layer {
  id: string; name: string; cipher: string; tag: string;
  header: readonly (readonly [name: string, bytes: number])[];
  /** What is added behind `n` bytes before they are encrypted. */
  padding: (n: number) => number;
  /** Whether the tag covers the header itself, as ESP's does; WireGuard's header holds the nonce and the session's index. */
  checksHeader: boolean;
  /** What its keys come from. */
  keys: string;
  wrap: string; open: string;
}
const up = (n: number, to: number) => Math.ceil(n / to) * to;
const wireguard = (id: string, mtu: number, keys: string, wrap: string, open: string): Layer => ({
  id, name: id, cipher: "ChaCha20-Poly1305", tag: "tag", header: [["WG", 16]], padding: (n) => Math.min(up(n, 16), mtu) - n, checksHeader: false, keys, wrap, open,
});
/** Each lane's tunnels, the application's side first. */
export const LAYERS: Readonly<Record<Lane, readonly Layer[]>> = {
  ipsec: [{
    id: "esp", name: "ESP", cipher: "AES-256-GCM", tag: "ICV", header: [["ESP", 8], ["IV", 8]], padding: (n) => up(n + 2, 4) - n, checksHeader: true,
    keys: "ECP-256, ML-KEM-768 and the PPK",
    wrap: "ESP adds a trailer that fills the packet up to a multiple of 4 bytes, encrypts both and adds the check value (ICV). In front go the SPI, which names the keys, a sequence number and the IV; before them UDP and a new IP header.",
    open: "Bob finds the keys by the SPI, checks that the sequence number is new and that the ICV fits, decrypts, and passes the packet on only if its addresses are those of this tunnel.",
  }],
  wireguard: [
    wireguard("wg1", 1360, "X25519 and the preshared key that Rosenpass writes",
      "wg1 fills the packet up to a multiple of 16 bytes, encrypts it and adds a tag. In front go the message's type, the session's index at Bob and a counter; before them UDP and an IP header to Bob's wg0 address.",
      "wg1 checks that the counter is new and that the tag fits, decrypts, and passes the packet on only if its source is an address that belongs to this peer."),
    wireguard("wg0", 1420, "X25519 and the preshared key that arnika writes",
      "For wg0 this is a packet like any other: it fills, encrypts and wraps it in the same way, now to Bob's address on the network between the nodes.",
      "Bob's wg0 finds the session by its index, checks the counter and the tag, decrypts and finds a packet for wg1."),
  ],
};

/** `under`: the tunnels that encrypt the field in this packet, the innermost first; `onWire`: those that do so on the wire. `of`: the tunnel that added it, or null for the application's. */
export interface Field { name: string; bytes: number; of: string | null; under: string[]; onWire: string[] }
export interface PacketRow { id: string; layer: Layer | null; fields: Field[]; bytes: number }
/** The packet as the application sends it and after each tunnel; the last is what is on the wire. */
export function packetRows(lane: Lane, inner: number): PacketRow[] {
  const rows: PacketRow[] = [{ id: "app", layer: null, bytes: inner, fields: [{ name: "IP", bytes: 20, of: null, under: [], onWire: LAYERS[lane].map((l) => l.id) }, { name: "data", bytes: inner - 20, of: null, under: [], onWire: LAYERS[lane].map((l) => l.id) }] }];
  for (const [i, layer] of LAYERS[lane].entries()) {
    const outside = LAYERS[lane].slice(i + 1).map((l) => l.id);
    const last = rows[rows.length - 1], added = (name: string, bytes: number, under: string[] = []): Field => ({ name, bytes, of: layer.id, under, onWire: [...under, ...outside] });
    const fields = [
      added("IP", 20), added("UDP", 8), ...layer.header.map(([name, bytes]) => added(name, bytes)),
      ...last.fields.map((f) => ({ ...f, under: [...f.under, layer.id] })),
      added(layer.id === "esp" ? "trailer" : "padding", layer.padding(last.bytes), [layer.id]), added(layer.tag, 16),
    ];
    rows.push({ id: layer.id, layer, fields, bytes: fields.reduce((n, f) => n + f.bytes, 0) });
  }
  return rows;
}

/** What a listener on the wire may come to know: the keys of these tunnels. */
export const LISTENERS: Readonly<Record<Lane, readonly { id: string; label: string; known: readonly string[] }[]>> = {
  ipsec: [{ id: "none", label: "no key", known: [] }, { id: "esp", label: "the tunnel's keys", known: ["esp"] }],
  wireguard: [
    { id: "none", label: "no key", known: [] }, { id: "wg0", label: "wg0's keys", known: ["wg0"] }, { id: "wg1", label: "wg1's keys", known: ["wg1"] },
    { id: "both", label: "the keys of both", known: ["wg0", "wg1"] },
  ],
};
/** Whether the listener reads the field: on the wire every tunnel around it has to be open. */
export const readableField = (f: Pick<Field, "onWire">, known: readonly string[]): boolean => f.onWire.every((l) => known.includes(l));
export function listenerLine(lane: Lane, inner: number, known: readonly string[]): string {
  const wire = packetRows(lane, inner).at(-1)!, app = wire.fields.filter((f) => f.of === null);
  if (app.every((f) => readableField(f, known))) return "The listener reads the application's packet.";
  const outside = `the addresses of the two nodes, the UDP ports, ${lane === "ipsec" ? "the SPI, the sequence number and the IV" : "the session's index and the counter"}, and that the packet has ${wire.bytes.toLocaleString("en-US")} bytes`;
  if (known.includes("wg0")) return "The listener opens wg0 and finds wg1's packet, still encrypted.";
  if (known.includes("wg1")) return "wg1's keys alone open nothing: its packet is inside wg0's.";
  return `The listener reads ${outside}. The application's packet is encrypted${lane === "wireguard" ? " twice" : ""}.`;
}

/** Down through the tunnels at Alice, across, and up again at Bob. `lights` names the row and the side. */
export function packetSteps(lane: Lane, inner: number): ReplayStep[] {
  const layers = LAYERS[lane], wire = packetRows(lane, inner).at(-1)!.bytes, size = (n: number) => `${n.toLocaleString("en-US")} bytes`;
  return [
    { label: "Alice sends", text: `An application at Alice sends Bob a packet of ${size(inner)}.`, actor: "a", lights: ["app"] },
    ...layers.map((l): ReplayStep => ({ label: `${l.name} encrypts`, text: l.wrap, actor: "a", lights: [l.id] })),
    { label: "On the wire", text: `${size(wire)} cross the network, ${wire - inner} more than the application sent.`, message: { from: "a", to: "b", name: "packet" }, lights: [layers[layers.length - 1].id] },
    ...[...layers].reverse().map((l): ReplayStep => ({ label: `${l.name} opens`, text: l.open, actor: "b", lights: [l.id] })),
    { label: "Bob receives", text: "Bob's application gets the packet as Alice's sent it.", actor: "b", lights: ["app"] },
  ];
}
