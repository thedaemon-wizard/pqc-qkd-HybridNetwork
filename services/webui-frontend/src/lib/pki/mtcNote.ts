/**
 * /ca's issuance log checkpoint as a signed note, the form c2sp.org/mtc-tlog asks each issuance log to serve (v0.1.0,
 * and v0.2.0 of 4 December 2026, which changed only its landmarks section)
 * ("a checkpoint that includes a signature from its CA cosigner, formatted as a note signature"):
 *
 * - c2sp.org/tlog-checkpoint v1.1.0: the note text is the log origin, the tree size in ASCII decimal and the root hash in
 *   base64, each on its own line; extension lines may follow, and ML-DSA-44 cosignatures do not cover them;
 * - c2sp.org/signed-note v1.1.0: the text, a blank line, then one line per signature, an em dash, a space, the key name,
 *   a space and the base64 of a four-byte key ID followed by the signature; a verifier ignores signatures from keys it
 *   does not know, refuses the whole note if one from a key it knows fails, and refuses it if none from a key it knows
 *   verifies;
 * - c2sp.org/tlog-cosignature v1.1.0: an ML-DSA-44 checkpoint cosignature (signature type 0x06) is the eight-byte
 *   timestamp followed by an ML-DSA-44 signature over the CosignedSubtree structure for [0, tree size), the structure
 *   draft-ietf-plants-merkle-tree-certs-09 section 5.3.2 signs with every cosigner's algorithm; its key ID is the first
 *   four bytes of SHA-256(cosigner name || "\n" || 0x06 || the 1312-byte public key).
 *
 * The reader mirrors golang.org/x/mod/sumdb/note (`Open`, and `parseCheckpoint` and `formatSubtreeV1` of mldsa.go at
 * dd05bf97a6a5, 2026-12-03), the implementation Go 1.27's go command checks sum.golang.org's ML-DSA-44 signatures with,
 * so that CI can hold the two to the same verdict on every note this page makes and breaks. Only ML-DSA-44 has a
 * signature type for checkpoints: a cosigner of ML-DSA-65 or -87 (draft-09 allows any ML-DSA set) has no note
 * signature, and the note leaves it out. It also reads signed-note's Ed25519 signatures (type 0x01, over the note text
 * itself), which sum.golang.org's checkpoint carries beside its ML-DSA-44 one (goSumDb.ts); this page signs none.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { setByName } from "./build";
import { verifyMlDsa } from "./mldsaKeys";
import { oidName, type Cosigner } from "./mtcCert";
import type { Checkpoint } from "./mtcVerify";

/** c2sp.org/signed-note: the signature type of an Ed25519 signature over the note text. */
export const SIG_TYPE_ED25519 = 0x01;
/** c2sp.org/signed-note: the signature type of a timestamped ML-DSA-44 checkpoint cosignature. */
export const SIG_TYPE_MLDSA44 = 0x06;
const MLDSA44 = setByName("ML-DSA-44");
const SIG_PREFIX = "— ";
/** x/mod's limit on signature lines; signed-note asks a verifier to accept at least 16. */
export const MAX_SIGNATURES = 100;
const MAX_INT64 = (1n << 63n) - 1n;
const HASH_BYTES = 32;

const te = new TextEncoder();

export function base64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

/** Standard base64 with padding, refusing a non-canonical encoding (RFC 4648 section 3.5, as signed-note asks). */
export function fromBase64(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) return null;
  let bin: string;
  try {
    bin = atob(s);
  } catch {
    return null;
  }
  const out = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return base64(out) === s ? out : null;
}

const u64 = (v: bigint) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v);
  return b;
};

/** A key name: non-empty, with no Unicode space and no plus sign (signed-note). */
export function isValidName(name: string): boolean {
  return name !== "" && !/[\s+\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/u.test(name);
}

/** The key ID of signed-note's recommendation: SHA-256(name || "\n" || signature type || public key), first four bytes. */
export function keyHash(name: string, sigType: number, publicKey: Uint8Array): number {
  const h = sha256(new Uint8Array([...te.encode(name), 0x0a, sigType, ...publicKey]));
  return new DataView(h.buffer, h.byteOffset).getUint32(0);
}

const hex8 = (n: number) => n.toString(16).padStart(8, "0");

/** The checkpoint's note text: origin, tree size, root hash, then any extension lines, each ending in a newline. */
export function checkpointText(origin: string, treeSize: bigint, rootHash: Uint8Array, extensions: readonly string[] = []): string {
  return [origin, treeSize.toString(), base64(rootHash), ...extensions].map((l) => `${l}\n`).join("");
}

/**
 * CosignedSubtree (tlog-cosignature, and draft-09 section 5.3.2) over named strings: the label, the cosigner name, the
 * timestamp, the log origin, start, end and the subtree hash. mtcCert's encodeCosignedSubtree builds the same bytes
 * from IDs; this one takes the names, as a note carries them.
 */
export function cosignedSubtreeMessage(name: string, timestamp: bigint, origin: string, start: bigint, end: bigint, hash: Uint8Array): Uint8Array {
  const n = te.encode(name);
  const o = te.encode(origin);
  if (n.length < 1 || n.length > 255) throw new RangeError("a cosigner name is 1 to 255 bytes");
  if (o.length < 1 || o.length > 255) throw new RangeError("a log origin is 1 to 255 bytes");
  if (timestamp > MAX_INT64) throw new RangeError("the timestamp is too large");
  if (timestamp !== 0n && start !== 0n) throw new RangeError("a timestamp is only over [0, tree size)");
  if (hash.length !== HASH_BYTES) throw new RangeError("a subtree hash is 32 bytes");
  if (start === end && base64(hash) !== base64(sha256(new Uint8Array(0)))) throw new RangeError("an empty subtree's hash is SHA-256 of nothing");
  return new Uint8Array([...te.encode("subtree/v1\n\0"), n.length, ...n, ...u64(timestamp), o.length, ...o, ...u64(start), ...u64(end), ...hash]);
}

/** A verifier a relying party is configured with: a name, its key ID, its signature type and that type's public key. */
export interface NoteVerifier {
  name: string;
  keyHash: number;
  sigType: typeof SIG_TYPE_ED25519 | typeof SIG_TYPE_MLDSA44;
  publicKey: Uint8Array;
}

/** The verifier key string of signed-note (and x/mod's NewVerifier): name+keyID+base64(type || public key). */
export function verifierKey(name: string, publicKey: Uint8Array): string {
  if (!isValidName(name)) throw new RangeError(`not a key name: ${JSON.stringify(name)}`);
  if (publicKey.length !== MLDSA44.pkBytes) throw new RangeError("an ML-DSA-44 public key is 1312 bytes");
  return `${name}+${hex8(keyHash(name, SIG_TYPE_MLDSA44, publicKey))}+${base64(new Uint8Array([SIG_TYPE_MLDSA44, ...publicKey]))}`;
}

/** Reads a verifier key of type 0x01 or 0x06, checking its key ID; null for anything else. */
export function parseVerifierKey(vkey: string): NoteVerifier | null {
  // Cut at the first two plus signs only, as x/mod does: the base64 of the key may hold more.
  const a = vkey.indexOf("+");
  const b = a < 0 ? -1 : vkey.indexOf("+", a + 1);
  if (b < 0) return null;
  const [name, hash16, key64] = [vkey.slice(0, a), vkey.slice(a + 1, b), vkey.slice(b + 1)];
  const key = fromBase64(key64);
  if (!isValidName(name) || !/^[0-9a-f]{8}$/.test(hash16) || !key) return null;
  const sigType = key[0];
  if (sigType !== SIG_TYPE_ED25519 && sigType !== SIG_TYPE_MLDSA44) return null;
  const publicKey = key.subarray(1);
  if (publicKey.length !== (sigType === SIG_TYPE_ED25519 ? 32 : MLDSA44.pkBytes)) return null;
  const hash = parseInt(hash16, 16);
  return hash === keyHash(name, sigType, publicKey) ? { name, keyHash: hash, sigType, publicKey } : null;
}

/** An ML-DSA-44 checkpoint cosignature as a note carries it: the eight-byte timestamp, then the signature. */
export function cosignatureBytes(timestamp: bigint, signature: Uint8Array): Uint8Array {
  return new Uint8Array([...u64(timestamp), ...signature]);
}

/** One signature line: em dash, space, name, space, base64(key ID || signature), newline. */
export function signatureLine(name: string, hash: number, signature: Uint8Array): string {
  const id = new Uint8Array(4);
  new DataView(id.buffer).setUint32(0, hash);
  return `${SIG_PREFIX}${name} ${base64(new Uint8Array([...id, ...signature]))}\n`;
}

/**
 * The checkpoint, as signed by the issuer's cosigners (MtcIssuer.checkpoint, which signs each with its timestamp), as
 * a signed note: one line per ML-DSA-44 cosigner, in the order given; cosigners of other sets have no note signature
 * and are left out.
 */
export function checkpointNote(checkpoint: Checkpoint, origin: string, cosigners: readonly Cosigner[]): string {
  const text = checkpointText(origin, checkpoint.treeSize, checkpoint.rootHash);
  const lines = checkpoint.signatures.flatMap((s) => {
    const c = cosigners.find((k) => base64(k.id) === base64(s.cosignerId));
    if (!c || c.set.name !== "ML-DSA-44") return [];
    const name = oidName(c.id);
    return [signatureLine(name, keyHash(name, SIG_TYPE_MLDSA44, c.publicKey), cosignatureBytes(s.timestamp ?? 0n, s.signature))];
  });
  return `${text}\n${lines.join("")}`;
}

/** The verifier of a cosigner, for a relying party that accepts it. */
export function noteVerifier(c: Cosigner): NoteVerifier | null {
  if (c.set.name !== "ML-DSA-44") return null;
  const name = oidName(c.id);
  return { name, keyHash: keyHash(name, SIG_TYPE_MLDSA44, c.publicKey), sigType: SIG_TYPE_MLDSA44, publicKey: c.publicKey };
}

export interface ParsedCheckpoint {
  origin: string;
  treeSize: bigint;
  rootHash: Uint8Array;
  extensions: string;
}

/** x/mod's parseCheckpoint: at least three lines, a canonical decimal size, a 32-byte hash, non-empty extension lines. */
export function parseCheckpoint(text: string): ParsedCheckpoint | null {
  if ((text.match(/\n/g) ?? []).length < 3 || text.length > 1e6 || !text.endsWith("\n")) return null;
  const first = text.indexOf("\n");
  const second = text.indexOf("\n", first + 1);
  const third = text.indexOf("\n", second + 1);
  const origin = text.slice(0, first);
  const size = text.slice(first + 1, second);
  const hash = text.slice(second + 1, third);
  const extensions = text.slice(third + 1);
  if (!/^(0|[1-9][0-9]*)$/.test(size) || BigInt(size) > MAX_INT64) return null;
  let raw: Uint8Array;
  try {
    raw = Uint8Array.from(atob(hash), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
  if (raw.length !== HASH_BYTES) return null;
  for (const line of extensions === "" ? [] : extensions.slice(0, -1).split("\n")) if (line === "") return null;
  return { origin, treeSize: BigInt(size), rootHash: raw, extensions };
}

/** An ML-DSA-44 checkpoint cosignature over `text` (x/mod's mldsa44Verify with formatSubtreeV1). */
export function verifyCheckpointCosignature(v: NoteVerifier, text: string, sig: Uint8Array): boolean {
  if (sig.length !== 8 + MLDSA44.sigBytes) return false;
  const timestamp = new DataView(sig.buffer, sig.byteOffset).getBigUint64(0);
  if (timestamp > MAX_INT64) return false;
  const c = parseCheckpoint(text);
  // ML-DSA-44 cosignatures do not cover extension lines, so they are not accepted at all; and the text must be the
  // checkpoint's own encoding (a non-canonical size or hash does not count as the same checkpoint).
  if (!c || c.extensions !== "" || text !== checkpointText(c.origin, c.treeSize, c.rootHash)) return false;
  let message: Uint8Array;
  try {
    message = cosignedSubtreeMessage(v.name, timestamp, c.origin, 0n, c.treeSize, c.rootHash);
  } catch {
    return false;
  }
  return verifyMlDsa(MLDSA44, v.publicKey, message, sig.subarray(8));
}

/** An Ed25519 note signature over `text`, read as RFC 8032 section 5.1.7 reads one (`zip215: false`, as composite.ts). */
function verifyEd25519(v: NoteVerifier, text: string, sig: Uint8Array): boolean {
  return sig.length === 64 && ed25519.verify(sig, te.encode(text), v.publicKey, { zip215: false });
}

export interface NoteSignature {
  name: string;
  keyHash: number;
}
/** A signature that verified; an ML-DSA-44 cosignature carries the time it was made, an Ed25519 signature none. */
export type VerifiedSignature = NoteSignature & { timestamp?: bigint };

export type NoteResult =
  | { ok: true; text: string; checkpoint: ParsedCheckpoint; verified: VerifiedSignature[]; unverified: NoteSignature[] }
  | { ok: false; error: "malformed note" | "invalid signature" | "unverified note"; detail: string };

/**
 * x/mod's Open over a checkpoint note: the note's checks, then each signature line in order. A known key that fails
 * stops the note; a line from an unknown key is set aside; a repeated line or a key's second signature is dropped; and
 * a note no known key has signed is refused.
 */
export function openCheckpointNote(note: string, known: readonly NoteVerifier[]): NoteResult {
  const fail = (error: Exclude<NoteResult, { ok: true }>["error"], detail: string): NoteResult => ({ ok: false, error, detail });
  for (const ch of note) {
    const cp = ch.codePointAt(0)!;
    // Bytes that are not UTF-8 are refused where the note is decoded (TextDecoder with fatal), as x/mod refuses them.
    if (cp < 0x20 && cp !== 0x0a) return fail("malformed note", "a control character other than a newline");
  }
  const split = note.lastIndexOf("\n\n");
  if (split < 0) return fail("malformed note", "no blank line before the signatures");
  const text = note.slice(0, split + 1);
  let sigs = note.slice(split + 2);
  if (sigs === "" || !sigs.endsWith("\n")) return fail("malformed note", "no signature lines, or the last does not end with a newline");

  const verified: VerifiedSignature[] = [];
  const unverified: NoteSignature[] = [];
  const seen = new Set<string>();
  const seenUnverified = new Set<string>();
  let count = 0;
  while (sigs !== "") {
    const i = sigs.indexOf("\n");
    const line = sigs.slice(0, i);
    sigs = sigs.slice(i + 1);
    if (!line.startsWith(SIG_PREFIX)) return fail("malformed note", `a signature line does not start with an em dash and a space: ${line.slice(0, 40)}`);
    const rest = line.slice(SIG_PREFIX.length);
    const space = rest.indexOf(" ");
    const name = space < 0 ? rest : rest.slice(0, space);
    const b64 = space < 0 ? "" : rest.slice(space + 1);
    const sig = fromBase64(b64);
    if (!sig || !isValidName(name) || b64 === "" || sig.length < 5) return fail("malformed note", `a signature line that does not parse: ${name}`);
    const hash = new DataView(sig.buffer, sig.byteOffset).getUint32(0);
    if (++count > MAX_SIGNATURES) return fail("malformed note", `more than ${MAX_SIGNATURES} signatures`);
    const v = known.find((k) => k.name === name && k.keyHash === hash);
    if (!v) {
      if (!seenUnverified.has(line)) {
        seenUnverified.add(line);
        unverified.push({ name, keyHash: hash });
      }
      continue;
    }
    const key = `${name}+${hash}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const mldsa = v.sigType === SIG_TYPE_MLDSA44;
    if (!(mldsa ? verifyCheckpointCosignature : verifyEd25519)(v, text, sig.subarray(4))) {
      return fail("invalid signature", `the signature of ${name} (key ID ${hex8(hash)}) does not verify`);
    }
    verified.push({ name, keyHash: hash, ...(mldsa ? { timestamp: new DataView(sig.buffer, sig.byteOffset + 4).getBigUint64(0) } : {}) });
  }
  if (verified.length === 0) return fail("unverified note", "no signature from a key this relying party knows");
  // An Ed25519 signature may be over any text: x/mod's Open leaves this check to its caller (sumdb's client, ParseTree).
  const checkpoint = parseCheckpoint(text);
  if (!checkpoint) return fail("malformed note", "the signed text is not a checkpoint");
  return { ok: true, text, checkpoint, verified, unverified };
}

/** Ways of breaking the note, each with the verdict x/mod gives (and the page must give). */
export const NOTE_TAMPERS = [
  { id: "timestamp", label: "Change the CA's timestamp", error: "invalid signature" },
  { id: "origin", label: "Name another log in the origin line", error: "invalid signature" },
  { id: "size", label: "Grow the tree size by one", error: "invalid signature" },
  { id: "signature", label: "Change one byte of a witness's signature", error: "invalid signature" },
  { id: "extension", label: "Add an extension line", error: "invalid signature" },
  { id: "keyid", label: "Give the CA's line another key ID", error: "accepted without the CA" },
  { id: "all-keyids", label: "Give every line another key ID", error: "unverified note" },
  { id: "noblank", label: "Remove the blank line", error: "malformed note" },
] as const;
export type NoteTamperId = (typeof NOTE_TAMPERS)[number]["id"];

/** The note broken one way; `caName` names the CA cosigner's line, the first. */
export function tamperNote(note: string, t: NoteTamperId, caName: string): string {
  const split = note.lastIndexOf("\n\n");
  const text = note.slice(0, split + 1);
  const lines = note.slice(split + 2).split("\n").slice(0, -1);
  const rebuild = (txt: string, ls: string[]) => `${txt}\n${ls.map((l) => `${l}\n`).join("")}`;
  const parsed = parseCheckpoint(text)!;
  const editSig = (line: string, f: (b: Uint8Array) => void) => {
    const [, name, b64] = /^— (\S+) (\S+)$/u.exec(line)!;
    const b = fromBase64(b64)!;
    f(b);
    return `${SIG_PREFIX}${name} ${base64(b)}`;
  };
  switch (t) {
    case "timestamp":
      return rebuild(text, lines.map((l) => (l.startsWith(`${SIG_PREFIX}${caName} `) ? editSig(l, (b) => { b[11] ^= 1; }) : l)));
    case "origin":
      return rebuild(checkpointText(`${parsed.origin}0`, parsed.treeSize, parsed.rootHash), lines);
    case "size":
      return rebuild(checkpointText(parsed.origin, parsed.treeSize + 1n, parsed.rootHash), lines);
    case "signature":
      return rebuild(text, lines.map((l, k) => (k === lines.length - 1 ? editSig(l, (b) => { b[100] ^= 1; }) : l)));
    case "extension":
      return rebuild(checkpointText(parsed.origin, parsed.treeSize, parsed.rootHash, ["an extension line"]), lines);
    case "keyid":
      return rebuild(text, lines.map((l) => (l.startsWith(`${SIG_PREFIX}${caName} `) ? editSig(l, (b) => { b[0] ^= 0xff; }) : l)));
    case "all-keyids":
      return rebuild(text, lines.map((l) => editSig(l, (b) => { b[0] ^= 0xff; })));
    case "noblank":
      return note.slice(0, split + 1) + note.slice(split + 2);
  }
}
