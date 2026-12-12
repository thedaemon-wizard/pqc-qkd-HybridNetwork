/**
 * /pki's ML-DSA and composite verifiers on the SSH host key signatures of the CI job `ssh-mldsa` (checklist row 4.4m.1),
 * in both directions where the other side can do it:
 *
 * - the page verifies the host key signatures OpenSSH 10.6p2, Go's x/crypto/ssh v0.61.0 and wolfSSH 1.6.0 made in the
 *   job's handshakes (tools/ssh-mldsa/matrix.py), each over the exchange hash H it was made on: x/crypto's server wrote
 *   down each signature it made with H, and x/crypto's client read each server's KEX reply off the wire before NEWKEYS
 *   with the session identifier, which is H (RFC 4253 sections 7.2 and 8). ssh-mldsa-44, -65 and -87 are pure ML-DSA
 *   with the empty context (draft-sfluhrer-ssh-mldsa-08 sections 6 and 8), verified with verifyMlDsa;
 *   ssh-mldsa44-ed25519 is RFC 10073's id-MLDSA44-Ed25519-SHA512 with the empty context
 *   (draft-ietf-sshm-composite-sigs-01 sections 4.2.1 and 4.2.2), verified with verifyComposite. Each verifies, and none
 *   does with a bit of the signature or of H changed. wolfSSH's ML-DSA-44 and Ed25519 composite is among them only from
 *   the job's wolfSSH built with that composite's name changed to ssh-mldsa44-ed25519, which x/crypto's client can
 *   negotiate (wolfSSH 1.6.0 names it ssh-mldsa44-ed25519@openssh.com); its other five composites have names of
 *   wolfSSH's own, which no other implementation has;
 * - x/crypto verifies signatures the page makes with keys it makes, each algorithm's, through ssh.ParsePublicKey and
 *   PublicKey.Verify, and refuses each with a bit of the signature changed.
 *
 * Runs only with SSH_CAPTURES (the captures directory of the job's run) and XCRYPTO_PEER (the x/crypto peer).
 */
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { COMPOSITE_BY_NAME, generateComposite, signComposite, verifyComposite } from "./composite";
import { ML_DSA, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";

const CAPTURES = process.env.SSH_CAPTURES ?? "";
const PEER = process.env.XCRYPTO_PEER ?? "";
const COMPOSITE = COMPOSITE_BY_NAME["id-MLDSA44-Ed25519-SHA512"];
const PURE: Record<string, MlDsaSet> = {
  "ssh-mldsa-44": ML_DSA["2.16.840.1.101.3.4.3.17"],
  "ssh-mldsa-65": ML_DSA["2.16.840.1.101.3.4.3.18"],
  "ssh-mldsa-87": ML_DSA["2.16.840.1.101.3.4.3.19"],
};
const OPENSSH = "OpenSSH 10.6p2";
const XCRYPTO = "Go x/crypto/ssh v0.61.0";
const WOLFSSH = "wolfSSH 1.6.0";
const WOLFSSH_RENAMED = "wolfSSH 1.6.0 with its composite renamed ssh-mldsa44-ed25519";
/** The signer and algorithm of every host key signature the job's handshakes must have given the page. */
const MUST_HAVE = [
  `${OPENSSH} ssh-mldsa44-ed25519`,
  `${XCRYPTO} ssh-mldsa-44`, `${XCRYPTO} ssh-mldsa-65`, `${XCRYPTO} ssh-mldsa-87`, `${XCRYPTO} ssh-mldsa44-ed25519`,
  `${WOLFSSH} ssh-mldsa-44`, `${WOLFSSH} ssh-mldsa-65`, `${WOLFSSH} ssh-mldsa-87`,
  `${WOLFSSH_RENAMED} ssh-mldsa44-ed25519`,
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
  const set = PURE[algorithm];
  return !!set && verifyMlDsa(set, key, h, sig);
}

type Capture = { label: string; seen_by: string; algorithm: string; host_key: string; h: string; signature: string };
const captures: Capture[] = CAPTURES
  ? readFileSync(join(CAPTURES, "captures.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as Capture)
  : [];

describe.skipIf(!CAPTURES || !PEER)("/pki's verifiers and the SSH host key signatures of OpenSSH, x/crypto and wolfSSH", () => {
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
});
