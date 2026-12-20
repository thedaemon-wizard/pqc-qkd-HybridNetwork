/**
 * /pki's ML-DSA and composite verifiers on the SSH host key signatures of the CI job `ssh-mldsa` (checklist rows 4.4m.1
 * and 4.4m.2), in both directions where the other side can do it:
 *
 * - the page verifies the host key signatures OpenSSH 10.6p2, Go's x/crypto/ssh v0.62.0, wolfSSH 1.6.0 and russh
 *   0.66.2 made in the job's handshakes (tools/ssh-mldsa/matrix.py), each over the exchange hash H it was made on:
 *   x/crypto's server wrote down each signature it made with H, x/crypto's client read each server's KEX reply off the
 *   wire before NEWKEYS with the session identifier, which is H (RFC 4253 sections 7.2 and 8), and russh's client wrote
 *   down the host key, the signature and the H it had verified them over (its agent session binding). ssh-mldsa-44, -65
 *   and -87 are pure ML-DSA with the empty context (draft-sfluhrer-ssh-mldsa-08 sections 6 and 8), verified with
 *   verifyMlDsa; ssh-mldsa44-ed25519 is RFC 10073's id-MLDSA44-Ed25519-SHA512 with the empty context
 *   (draft-ietf-sshm-composite-sigs-01 sections 4.2.1 and 4.2.2), verified with verifyComposite as it stands, since its
 *   key and signature are RFC 10073's concatenations; ssh-mldsa87-p384 is id-MLDSA87-ECDSA-P384-SHA512, but the draft
 *   frames its traditional halves the SSH way (its parts of sections 4.1.2 and 4.2.2: the point Q as an SSH string, r
 *   and s as two mpints, where RFC 10073 section 4 has the bare point and an Ecdsa-Sig-Value), so the test takes them to
 *   RFC 10073's encodings, refusing an mpint that is not in its one form (RFC 4251 section 5), and verifyComposite
 *   verifies the result. Only russh has ssh-mldsa87-p384, so those signatures come from russh's handshakes with itself.
 *   Each verifies, and none does with a bit of the signature or of H changed. wolfSSH's ML-DSA-44 and Ed25519 composite
 *   is among them only from the job's wolfSSH built with that composite's name changed to ssh-mldsa44-ed25519, which
 *   x/crypto's and russh's clients can negotiate (wolfSSH 1.6.0 names it ssh-mldsa44-ed25519@openssh.com); its other
 *   five composites have names of wolfSSH's own, which no other implementation has;
 * - x/crypto verifies signatures the page makes with keys it makes, each algorithm's, through ssh.ParsePublicKey and
 *   PublicKey.Verify, and refuses each with a bit of the signature changed; and russh's ssh-key (PublicKey::from_bytes,
 *   Signature::try_from, Verifier::verify) does the same with its two composites, the page's ssh-mldsa87-p384 key and
 *   signature framed the draft's way.
 *
 * Runs only with SSH_CAPTURES (the captures directory of the job's run), XCRYPTO_PEER (the x/crypto peer) and
 * RUSSH_PEER (the russh peer).
 */
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { COMPOSITE_BY_NAME, generateComposite, signComposite, verifyComposite } from "./composite";
import { decode, expect as expectDer, tlv, TAG } from "./der";
import { ML_DSA, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";

const CAPTURES = process.env.SSH_CAPTURES ?? "";
const PEER = process.env.XCRYPTO_PEER ?? "";
const RUSSH_PEER = process.env.RUSSH_PEER ?? "";
const COMPOSITE = COMPOSITE_BY_NAME["id-MLDSA44-Ed25519-SHA512"];
const COMPOSITE_P384 = COMPOSITE_BY_NAME["id-MLDSA87-ECDSA-P384-SHA512"];
const PURE: Record<string, MlDsaSet> = {
  "ssh-mldsa-44": ML_DSA["2.16.840.1.101.3.4.3.17"],
  "ssh-mldsa-65": ML_DSA["2.16.840.1.101.3.4.3.18"],
  "ssh-mldsa-87": ML_DSA["2.16.840.1.101.3.4.3.19"],
};
const OPENSSH = "OpenSSH 10.6p2";
const XCRYPTO = "Go x/crypto/ssh v0.62.0";
const WOLFSSH = "wolfSSH 1.6.0";
const WOLFSSH_RENAMED = "wolfSSH 1.6.0 with its composite renamed ssh-mldsa44-ed25519";
const RUSSH = "russh 0.66.2";
/** The signer and algorithm of every host key signature the job's handshakes must have given the page. */
const MUST_HAVE = [
  `${OPENSSH} ssh-mldsa44-ed25519`,
  `${XCRYPTO} ssh-mldsa-44`, `${XCRYPTO} ssh-mldsa-65`, `${XCRYPTO} ssh-mldsa-87`, `${XCRYPTO} ssh-mldsa44-ed25519`,
  `${WOLFSSH} ssh-mldsa-44`, `${WOLFSSH} ssh-mldsa-65`, `${WOLFSSH} ssh-mldsa-87`,
  `${WOLFSSH_RENAMED} ssh-mldsa44-ed25519`,
  `${RUSSH} ssh-mldsa44-ed25519`, `${RUSSH} ssh-mldsa87-p384`,
];

const utf8 = (s: string) => new TextEncoder().encode(s);
const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64");
const unb64 = (s: string) => new Uint8Array(Buffer.from(s, "base64"));

/** An SSH string (RFC 4251 section 5): a uint32 length and the bytes. */
function sshString(b: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + b.length);
  new DataView(out.buffer).setUint32(0, b.length);
  out.set(b, 4);
  return out;
}
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) {
    out.set(p, i);
    i += p.length;
  }
  return out;
};
/** A blob of two strings, name then value: a public key (RFC 4253 section 6.6) or a signature. */
function readPair(blob: Uint8Array): [string, Uint8Array] {
  const view = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
  const n = view.getUint32(0);
  const name = new TextDecoder().decode(blob.subarray(4, 4 + n));
  const m = view.getUint32(4 + n);
  const value = blob.subarray(8 + n, 8 + n + m);
  if (8 + n + m !== blob.length) throw new Error(`${name}: ${blob.length - 8 - n - m} bytes after the value`);
  return [name, value];
}
const pair = (name: string, value: Uint8Array) => concat(sshString(utf8(name)), sshString(value));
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
 * ssh-mldsa87-p384's key and signature (draft-ietf-sshm-composite-sigs-01, ssh-mldsa87-p384's parts of sections 4.1.2
 * and 4.2.2: ML-DSA-87's 2592-byte key then the point Q as a string; its 4627-byte signature then r and s as mpints) in
 * RFC 10073's encodings (section 4: the key's halves concatenated, the ECDSA signature an Ecdsa-Sig-Value), or null
 * when they are not framed as the draft says.
 */
function p384FromSsh(key: Uint8Array, sig: Uint8Array): { key: Uint8Array; sig: Uint8Array } | null {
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
/** The reverse, for what the page signs: RFC 10073's key and signature framed as the draft has them. */
function p384ToSsh(key: Uint8Array, sig: Uint8Array): { key: Uint8Array; sig: Uint8Array } {
  const pkLen = COMPOSITE_P384.mldsa.pkBytes;
  const sigLen = COMPOSITE_P384.mldsa.sigBytes;
  const [r, s] = expectDer(decode(sig.subarray(sigLen)), TAG.SEQUENCE, "Ecdsa-Sig-Value").children
    .map((c) => expectDer(c, TAG.INTEGER, "INTEGER").value);
  return { key: concat(key.subarray(0, pkLen), sshString(key.subarray(pkLen))), sig: concat(sig.subarray(0, sigLen), mpint(r), mpint(s)) };
}
const flipped = (b: Uint8Array, at: number) => {
  const c = b.slice();
  c[at] ^= 0x01;
  return c;
};

/** The page's verdict on a host key signature: the key's and the signature's names first, then the algorithm's own. */
function pageVerifies(algorithm: string, hostKey: Uint8Array, h: Uint8Array, signature: Uint8Array): boolean {
  const [keyName, key] = readPair(hostKey);
  const [sigName, sig] = readPair(signature);
  if (keyName !== algorithm || sigName !== algorithm) return false;
  if (algorithm === "ssh-mldsa44-ed25519") return verifyComposite(COMPOSITE, key, h, sig).ok;
  if (algorithm === "ssh-mldsa87-p384") {
    const rfc = p384FromSsh(key, sig);
    return !!rfc && verifyComposite(COMPOSITE_P384, rfc.key, h, rfc.sig).ok;
  }
  const set = PURE[algorithm];
  return !!set && verifyMlDsa(set, key, h, sig);
}

type Capture = { label: string; seen_by: string; algorithm: string; host_key: string; h: string; signature: string };
const captures: Capture[] = CAPTURES
  ? readFileSync(join(CAPTURES, "captures.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as Capture)
  : [];

describe.skipIf(!CAPTURES || !PEER || !RUSSH_PEER)("/pki's verifiers and the SSH host key signatures of OpenSSH, x/crypto, wolfSSH and russh", () => {
  it("the handshakes gave a signature of every signer and algorithm that has a peer to agree with", () => {
    expect(captures.length).toBeGreaterThanOrEqual(MUST_HAVE.length);
    const have = new Set(captures.map((c) => `${c.label} ${c.algorithm}`));
    expect([...have].sort()).toEqual([...MUST_HAVE].sort());
  });

  it("the page verifies each host key signature over its H, and none with a bit of the signature or of H changed", () => {
    for (const c of captures) {
      const hostKey = unb64(c.host_key);
      const h = unb64(c.h);
      const signature = unb64(c.signature);
      const what = `${c.label} ${c.algorithm}, seen by ${c.seen_by}`;
      expect(h.length, what).toBe(32); // SHA-256, the hash of mlkem768x25519-sha256 (RFC 10042 section 2.3)
      expect(pageVerifies(c.algorithm, hostKey, h, signature), what).toBe(true);
      expect(pageVerifies(c.algorithm, hostKey, h, flipped(signature, signature.length - 40)), what).toBe(false);
      expect(pageVerifies(c.algorithm, hostKey, flipped(h, 0), signature), what).toBe(false);
    }
  });

  it("the composite's two halves are each checked: its ML-DSA-44 half alone changed, then its Ed25519 half alone", () => {
    const c = captures.find((x) => x.label === OPENSSH)!;
    const [, key] = readPair(unb64(c.host_key));
    const [, sig] = readPair(unb64(c.signature));
    const h = unb64(c.h);
    expect(verifyComposite(COMPOSITE, key, h, flipped(sig, 100))).toMatchObject({ mldsa: false, traditional: true, ok: false });
    expect(verifyComposite(COMPOSITE, key, h, flipped(sig, sig.length - 1))).toMatchObject({ mldsa: true, traditional: false, ok: false });
  });

  it("russh's ssh-mldsa87-p384 halves are each checked, and its framing is held to the draft's", () => {
    const c = captures.find((x) => x.label === RUSSH && x.algorithm === "ssh-mldsa87-p384")!;
    const [, key] = readPair(unb64(c.host_key));
    const [, sig] = readPair(unb64(c.signature));
    const h = unb64(c.h);
    const ok = p384FromSsh(key, sig)!;
    expect(ok.key.length).toBe(COMPOSITE_P384.mldsa.pkBytes + 97); // ML-DSA-87's key, then 0x04 and two 48-byte coordinates
    expect(verifyComposite(COMPOSITE_P384, ok.key, h, ok.sig)).toMatchObject({ mldsa: true, traditional: true, ok: true });
    const mldsaChanged = p384FromSsh(key, flipped(sig, 100))!;
    expect(verifyComposite(COMPOSITE_P384, mldsaChanged.key, h, mldsaChanged.sig)).toMatchObject({ mldsa: false, traditional: true, ok: false });
    const ecdsaChanged = p384FromSsh(key, flipped(sig, sig.length - 1))!;
    expect(verifyComposite(COMPOSITE_P384, ecdsaChanged.key, h, ecdsaChanged.sig)).toMatchObject({ mldsa: true, traditional: false, ok: false });
    // The draft's framing, not RFC 10073's: r's mpint given a redundant leading zero is refused, and so is the bare point.
    const at = COMPOSITE_P384.mldsa.sigBytes;
    const rLen = u32(sig, at);
    const padded = concat(sig.subarray(0, at), sshString(concat(Uint8Array.of(0), sig.subarray(at + 4, at + 4 + rLen))),
      sig.subarray(at + 4 + rLen));
    expect(p384FromSsh(key, padded)).toBeNull();
    expect(p384FromSsh(ok.key, sig)).toBeNull();
  });

  it("x/crypto verifies what the page signs with each algorithm, and refuses it with a bit changed", async () => {
    const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
    const cases: { name: string; algorithm: string; public_key: string; data: string; signature: string }[] = [];
    const data = random(32);
    for (const [algorithm, set] of Object.entries(PURE)) {
      const { publicKey, secretKey } = set.impl.keygen(random(32));
      const sig = set.impl.sign(data, secretKey); // the empty context
      for (const [name, s] of [[algorithm, sig], [`${algorithm} changed`, flipped(sig, 7)]] as const) {
        cases.push({ name, algorithm, public_key: b64(pair(algorithm, publicKey)), data: b64(data), signature: b64(pair(algorithm, s)) });
      }
    }
    const { publicKey, priv } = await generateComposite(COMPOSITE, random);
    const sig = await signComposite(priv, data);
    for (const [name, s] of [["ssh-mldsa44-ed25519", sig], ["ssh-mldsa44-ed25519 changed", flipped(sig, sig.length - 1)]] as const) {
      cases.push({ name, algorithm: "ssh-mldsa44-ed25519", public_key: b64(pair("ssh-mldsa44-ed25519", publicKey)),
        data: b64(data), signature: b64(pair("ssh-mldsa44-ed25519", s)) });
    }
    const dir = join(CAPTURES, "page-signs");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "cases.json"), JSON.stringify(cases));
    const out = execFileSync(PEER, ["verify", dir], { encoding: "utf8" }).trim().split("\n");
    expect(out).toEqual([
      "ssh-mldsa-44: verified, ssh-mldsa-44",
      "ssh-mldsa-44 changed: refused, ssh: signature did not verify",
      "ssh-mldsa-65: verified, ssh-mldsa-65",
      "ssh-mldsa-65 changed: refused, ssh: signature did not verify",
      "ssh-mldsa-87: verified, ssh-mldsa-87",
      "ssh-mldsa-87 changed: refused, ssh: signature did not verify",
      "ssh-mldsa44-ed25519: verified, ssh-mldsa44-ed25519",
      "ssh-mldsa44-ed25519 changed: refused, ssh: signature did not verify",
    ]);
  });

  it("russh verifies what the page signs with each of its two composites, and refuses it with a bit changed", async () => {
    const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
    const data = random(32);
    const cases: { name: string; algorithm: string; public_key: string; data: string; signature: string }[] = [];
    const add = (algorithm: string, key: Uint8Array, sig: Uint8Array) => {
      for (const [name, s] of [[algorithm, sig], [`${algorithm} changed`, flipped(sig, sig.length - 1)]] as const) {
        cases.push({ name, algorithm, public_key: b64(pair(algorithm, key)), data: b64(data), signature: b64(pair(algorithm, s)) });
      }
    };
    const ed = await generateComposite(COMPOSITE, random);
    add("ssh-mldsa44-ed25519", ed.publicKey, await signComposite(ed.priv, data));
    const p384 = await generateComposite(COMPOSITE_P384, random);
    const framed = p384ToSsh(p384.publicKey, await signComposite(p384.priv, data));
    expect(p384FromSsh(framed.key, framed.sig)).not.toBeNull();
    add("ssh-mldsa87-p384", framed.key, framed.sig);
    const dir = join(CAPTURES, "page-signs-russh");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "cases.json"), JSON.stringify(cases));
    const out = execFileSync(RUSSH_PEER, ["verify", dir], { encoding: "utf8" }).trim().split("\n");
    expect(out).toEqual([
      "ssh-mldsa44-ed25519: verified, ssh-mldsa44-ed25519",
      "ssh-mldsa44-ed25519 changed: refused, signature error",
      "ssh-mldsa87-p384: verified, ssh-mldsa87-p384",
      "ssh-mldsa87-p384 changed: refused, signature error",
    ]);
  });
});
