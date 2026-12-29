import type { ReplayStep } from "../replay/replay";
import RECORD from "./ikeMessages.json";

/**
 * What the six IKE messages of a rotation carry, and which keys protect what. The payloads are read from strongSwan's log
 * (ikeMessages.json); the keys are those of RFC 7296 section 2.14, RFC 9370 section 2.2.2, RFC 9242 section 3.3.1 and RFC 8784
 * section 3. No key is computed here.
 */
export const IKE_RECORD = { measured: RECORD.measured, rotations: RECORD.rotations, strongswan: RECORD.strongswan };
/** The secrets that go into the keys, in the order in which they are mixed in. */
export type Secret = "ecdh" | "kem" | "ppk";
export const SECRETS: Readonly<Record<Secret, string>> = { ecdh: "ECP-256", kem: "ML-KEM-768", ppk: "the PPK" };
interface Row { id: string; label: string; text: string }
export interface MessageRow extends Row { kind: "message"; from: "a" | "b"; exchange: string; payloads: string[]; notes: string[]; under: Secret[] }
export interface KeysRow extends Row { kind: "keys"; formula: string; from: Secret[] }
export interface TrafficRow extends Row { kind: "traffic"; under: Secret[] }
export type IkeRow = MessageRow | KeysRow | TrafficRow;

const SAYS: Record<string, string> = {
  "init-1": "Alice opens with her P-256 share (KE), a nonce (No), the algorithms she accepts, with ML-KEM-768 as a further key exchange (SA), and says that she supports IKE_INTERMEDIATE and a PPK. Nothing encrypts this message; the authentication later covers it.",
  "init-2": "Bob answers in kind. From here on both ends have a first set of keys.",
  "kem-1": "Alice's ML-KEM-768 encapsulation key, as a second KE payload. Only the P-256 secret protects it.",
  "kem-2": "Bob's ML-KEM-768 ciphertext, protected in the same way.",
  "auth-1": "Alice's identity, her authentication, the tunnel she asks for, and the name of the PPK, not the PPK. The keys now need both key exchanges.",
  "auth-2": "Bob's identity, his authentication and the tunnel he accepts. The empty PPK notification says that he used the PPK.",
};
const UNDER: Record<string, Secret[]> = { IKE_SA_INIT: [], IKE_INTERMEDIATE: ["ecdh"], IKE_AUTH: ["ecdh", "kem"] };
/** The notifications that are part of the figures of RFC 8784 section 3 and RFC 9242 section 3.1; the others are listed apart. */
const MAIN = new Set(["N(USE_PPK)", "N(PPK_ID)", "N(IKE_INT_SUP)"]);
const message = (id: string): MessageRow => {
  const m = RECORD.messages.find((x) => x.id === id)!;
  const main = m.payloads.filter((p) => !p.startsWith("N(") || MAIN.has(p));
  return { kind: "message", id, from: m.from as "a" | "b", exchange: m.exchange, payloads: main, notes: m.payloads.filter((p) => !main.includes(p)), under: UNDER[m.exchange],
    label: m.exchange, text: `${m.exchange} ${m.from === "a" ? "from Alice" : "from Bob"}: ${SAYS[id]}` };
};
const keys = (id: string, label: string, formula: string, from: Secret[], text: string): KeysRow => ({ kind: "keys", id, label, formula, from, text });

export const IKE_ROWS: readonly IkeRow[] = [
  message("init-1"), message("init-2"),
  keys("keys-0", "first keys", "SKEYSEED = prf(Ni | Nr, g^ir)", ["ecdh"], "Both ends derive the first keys from the P-256 secret and the two nonces (RFC 7296, section 2.14)."),
  message("kem-1"), message("kem-2"),
  keys("keys-1", "second keys", "SKEYSEED(1) = prf(SK_d(0), SK(1) | Ni | Nr)", ["ecdh", "kem"],
    "Both ends derive all keys again from the last SK_d and the ML-KEM secret (RFC 9370, section 2.2.2). The next messages are protected with these keys."),
  keys("keys-ppk", "the PPK goes in", "SK_d = prf+(PPK, SK_d'), SK_pi and SK_pr likewise", ["ecdh", "kem", "ppk"],
    "Three of the keys go through the PPK: SK_d, from which the tunnel's keys come, and the two of the authentication (RFC 8784, section 3). The keys that encrypt IKE do not. Alice does this before her IKE_AUTH, Bob once he has read the PPK's name in it. arnika makes the PPK of the QKD key and of a key it exchanges with ML-KEM-1024 and P-384."),
  message("auth-1"), message("auth-2"),
  { kind: "traffic", id: "esp", label: "ESP, the tunnel's packets", under: ["ecdh", "kem", "ppk"],
    text: "The tunnel's keys come from SK_d and the nonces (RFC 7296, section 2.17), so its packets are protected by all three secrets." },
];

/** What a listener who kept the packets can read later, once these secrets are known: what no other secret protects. */
export const readable = (under: readonly Secret[], known: readonly Secret[]): boolean => under.every((s) => known.includes(s));
export const LATER: readonly { id: string; label: string; known: Secret[] }[] = [
  { id: "none", label: "none of the secrets", known: [] },
  { id: "ecdh", label: "the P-256 secret", known: ["ecdh"] },
  { id: "both", label: "the P-256 and the ML-KEM-768 secret", known: ["ecdh", "kem"] },
  { id: "all", label: "both, and the PPK", known: ["ecdh", "kem", "ppk"] },
];
/** One sentence on what is then readable. */
export function readableLine(known: readonly Secret[]): string {
  const open = IKE_ROWS.filter((r): r is MessageRow | TrafficRow => r.kind !== "keys" && readable(r.under, known)).map((r) => (r.kind === "traffic" ? "the tunnel's traffic" : r.exchange));
  const names = [...new Set(open)], shut = [...new Set(IKE_ROWS.filter((r) => r.kind !== "keys" && !readable((r as MessageRow).under, known)).map((r) => (r.kind === "traffic" ? "the tunnel's traffic" : (r as MessageRow).exchange)))];
  const and = (v: string[]) => (v.length > 1 ? `${v.slice(0, -1).join(", ")} and ${v.at(-1)}` : v[0]);
  return `Readable: ${and(names)}.${shut.length ? ` Not readable: ${and(shut)}.` : ""}`;
}

export const ikeSteps = (): ReplayStep[] => IKE_ROWS.map((r) => ({ label: r.label, text: r.text, lights: [r.id],
  ...(r.kind === "message" ? { message: { from: r.from === "a" ? "initiator" : "responder", to: r.from === "a" ? "responder" : "initiator", name: r.exchange } } : { actor: "both" }) }));
