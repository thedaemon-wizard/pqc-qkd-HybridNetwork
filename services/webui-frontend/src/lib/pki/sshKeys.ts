/**
 * SSH's encodings of the two ML-DSA composites of draft-ietf-sshm-composite-sigs, ssh-mldsa44-ed25519 and
 * ssh-mldsa87-p384, taken to and from RFC 10073's, which composite.ts makes and verifies: strings and mpints (RFC 4251
 * section 5), the blob of two strings a public key and a signature are, and ssh-mldsa87-p384's own framing of its P-384
 * half. The host keys /dnssec publishes as SSHFP records (src/lib/dnssec/sshfp.ts) and the CI job `ssh-mldsa`
 * (sshHostKeySignatures.test.ts) use it.
 */
import { concat } from "../dnssec/wire";
import { COMPOSITE_BY_NAME } from "./composite";
import { decode, expect as expectDer, tlv, TAG } from "./der";

/** The two composites, by their SSH names (sections 4.1 and 4.2 of the draft: RFC 10073's, with the empty context). */
export const SSH_COMPOSITES = {
  "ssh-mldsa44-ed25519": COMPOSITE_BY_NAME["id-MLDSA44-Ed25519-SHA512"],
  "ssh-mldsa87-p384": COMPOSITE_BY_NAME["id-MLDSA87-ECDSA-P384-SHA512"],
} as const;
export type SshCompositeName = keyof typeof SSH_COMPOSITES;
const COMPOSITE_P384 = SSH_COMPOSITES["ssh-mldsa87-p384"];

const utf8 = (s: string) => new TextEncoder().encode(s);
/** An SSH string (RFC 4251 section 5): a uint32 length and the bytes. */
export function sshString(b: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + b.length);
  new DataView(out.buffer).setUint32(0, b.length);
  out.set(b, 4);
  return out;
}
/** A blob of two strings, name then value: a public key (RFC 4253 section 6.6) or a signature. */
export function readPair(blob: Uint8Array): [string, Uint8Array] {
  const view = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
  const n = view.getUint32(0);
  const name = new TextDecoder().decode(blob.subarray(4, 4 + n));
  const m = view.getUint32(4 + n);
  const value = blob.subarray(8 + n, 8 + n + m);
  if (8 + n + m !== blob.length) throw new Error(`${name}: ${blob.length - 8 - n - m} bytes after the value`);
  return [name, value];
}
/** The reverse of `readPair`. */
export const pair = (name: string, value: Uint8Array) => concat(sshString(utf8(name)), sshString(value));
const u32 = (b: Uint8Array, at: number) => new DataView(b.buffer, b.byteOffset + at, 4).getUint32(0);

/**
 * A positive mpint (RFC 4251 section 5) at `at`, in its one form: no leading 0x00 unless the next byte's top bit is
 * set, and not empty (zero), negative or short; its value bytes, which are also the DER INTEGER's (X.690 section
 * 8.3.2), and where it ends.
 */
function readMpint(b: Uint8Array, at: number): [Uint8Array, number] | null {
  if (at + 4 > b.length) return null;
  const n = u32(b, at);
  const v = b.subarray(at + 4, at + 4 + n);
  if (v.length !== n || n === 0 || v[0] & 0x80 || (v[0] === 0 && (n === 1 || !(v[1] & 0x80)))) return null;
  return [v, at + 4 + n];
}
/** A positive integer's mpint from its DER INTEGER content, which has the same form. */
const mpint = (v: Uint8Array) => sshString(v);

/**
 * ssh-mldsa87-p384's key and signature (draft-ietf-sshm-composite-sigs-04, ssh-mldsa87-p384's parts of sections 4.1.2
 * and 4.2.2: ML-DSA-87's 2592-byte key then the point Q as a string; its 4627-byte signature then r and s as mpints) in
 * RFC 10073's encodings (section 4: the key's halves concatenated, the ECDSA signature an Ecdsa-Sig-Value), or null
 * when they are not framed as the draft says.
 */
export function p384FromSsh(key: Uint8Array, sig: Uint8Array): { key: Uint8Array; sig: Uint8Array } | null {
  const pkLen = COMPOSITE_P384.mldsa.pkBytes;
  const sigLen = COMPOSITE_P384.mldsa.sigBytes;
  if (key.length < pkLen + 4 || u32(key, pkLen) !== key.length - pkLen - 4) return null;
  const r = readMpint(sig, sigLen);
  const s = r && readMpint(sig, r[1]);
  if (!r || !s || s[1] !== sig.length) return null;
  return {
    key: concat(key.subarray(0, pkLen), key.subarray(pkLen + 4)),
    sig: concat(sig.subarray(0, sigLen), tlv(TAG.SEQUENCE, concat(tlv(TAG.INTEGER, r[0]), tlv(TAG.INTEGER, s[0])))),
  };
}
/** ssh-mldsa87-p384's public key as the draft has it: ML-DSA-87's key, then the point Q as a string. */
export function p384KeyToSsh(key: Uint8Array): Uint8Array {
  const pkLen = COMPOSITE_P384.mldsa.pkBytes;
  return concat(key.subarray(0, pkLen), sshString(key.subarray(pkLen)));
}
/** The reverse, for what the page signs: RFC 10073's key and signature framed as the draft has them. */
export function p384ToSsh(key: Uint8Array, sig: Uint8Array): { key: Uint8Array; sig: Uint8Array } {
  const sigLen = COMPOSITE_P384.mldsa.sigBytes;
  const [r, s] = expectDer(decode(sig.subarray(sigLen)), TAG.SEQUENCE, "Ecdsa-Sig-Value").children
    .map((c) => expectDer(c, TAG.INTEGER, "INTEGER").value);
  return { key: p384KeyToSsh(key), sig: concat(sig.subarray(0, sigLen), mpint(r), mpint(s)) };
}
