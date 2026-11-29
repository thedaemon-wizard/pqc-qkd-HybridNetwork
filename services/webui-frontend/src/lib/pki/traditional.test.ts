/**
 * Plain RSA, ECDSA and EdDSA certificate signatures, the way a composite's
 * traditional part is presented alone: each of the 13 traditional parts the 18
 * composites of RFC 10073 use signs a certificate here over its TBSCertificate,
 * which must pass, and fail only its signature check once a byte changes; and the
 * parameters of each algorithm are held to their RFC.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { ed448 } from "@noble/curves/ed448.js";
import { brainpoolP256r1, brainpoolP384r1 } from "@noble/curves/misc.js";
import { p256, p384, p521 } from "@noble/curves/nist.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { COMPOSITES, type Trad } from "./composite";
import { bitString, context, decode, integer, oid, readBitStringBytes, seq, set, time, tlv, utf8String, TAG } from "./der";
import { ML_DSA } from "./mldsaKeys";
import { OID, TRAD_OID } from "./oids";
import { isTraditionalSignatureOid, readTraditionalAlgorithm, traditionalAlgorithmIdentifier, traditionalName } from "./traditional";
import { checkCertificate, readCertificate } from "./x509";

const CURVES = { "P-256": p256, "P-384": p384, "P-521": p521, brainpoolP256r1, brainpoolP384r1 } as const;
const AT = new Date(Date.UTC(2026, 10, 29, 12));
const seed = (label: string, n: number) => shake256(new TextEncoder().encode(label), { dkLen: n });
const failed = (checks: { name: string; ok: boolean }[]) => checks.filter((c) => !c.ok).map((c) => c.name);

/** The 13 traditional parts of the 18 composites, each once. */
const KINDS: Trad[] = [...new Map(COMPOSITES.map((c) => [traditionalName(c.trad), c.trad])).values()];

interface Signer { publicKey: Uint8Array; sign: (m: Uint8Array) => Promise<Uint8Array> }

async function signer(t: Trad): Promise<Signer> {
  switch (t.kind) {
    case "ed25519": {
      const sk = seed("ed25519", 32);
      return { publicKey: ed25519.getPublicKey(sk), sign: async (m) => ed25519.sign(m, sk) };
    }
    case "ed448": {
      const sk = seed("ed448", 57);
      return { publicKey: ed448.getPublicKey(sk), sign: async (m) => ed448.sign(m, sk) };
    }
    case "ecdsa": {
      const curve = CURVES[t.curve];
      const sk = curve.utils.randomSecretKey(seed(t.curve, curve.lengths.seed ?? 48));
      return { publicKey: curve.getPublicKey(sk, false), sign: async (m) => curve.sign(m, sk, { prehash: true, format: "der" }) };
    }
    default: {
      const name = t.kind === "rsa-pss" ? "RSA-PSS" : "RSASSA-PKCS1-v1_5";
      const pair = await crypto.subtle.generateKey({ name, hash: t.hash, modulusLength: t.bits,
        publicExponent: Uint8Array.of(1, 0, 1) }, true, ["sign", "verify"]) as CryptoKeyPair;
      const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
      const params = t.kind === "rsa-pss" ? { name, saltLength: t.saltLength } : { name };
      return { publicKey: readBitStringBytes(decode(spki).children[1]),
        sign: async (m) => new Uint8Array(await crypto.subtle.sign(params, pair.privateKey, new Uint8Array(m))) };
    }
  }
}

/** A certificate signed with `t` over its TBSCertificate, for an ML-DSA-44 subject key, without extensions. */
async function plainCertificate(t: Trad, s: Signer): Promise<Uint8Array> {
  const algId = traditionalAlgorithmIdentifier(t);
  const name = seq(set(seq(oid(OID.commonName), utf8String("plain traditional signer"))));
  const subject = ML_DSA[Object.keys(ML_DSA)[0]];
  const tbs = seq(context(0, integer(2)), integer(1), algId, name,
    seq(time(new Date(AT.getTime() - 60_000)), time(new Date(AT.getTime() + 86_400_000))), name,
    seq(seq(oid(subject.oid)), bitString(subject.impl.keygen(seed("subject", 32)).publicKey)));
  return seq(tbs, algId, bitString(await s.sign(tbs)));
}

describe.each(KINDS.map((t) => [traditionalName(t), t] as const))("%s alone", (_name, t) => {
  let s: Signer;
  let der: Uint8Array;
  beforeAll(async () => {
    s = await signer(t);
    der = await plainCertificate(t, s);
  }, 60_000);

  it("passes every check when it signs the TBSCertificate itself", () => {
    expect(failed(checkCertificate(readCertificate(der), s.publicKey, AT, t))).toEqual([]);
  });

  it("fails only its signature check with a byte of the signature changed", () => {
    const broken = der.slice();
    broken[broken.length - 3] ^= 0x01;
    expect(failed(checkCertificate(readCertificate(broken), s.publicKey, AT, t))).toEqual(["signature verifies over the TBSCertificate"]);
  });

  it("reads back from its AlgorithmIdentifier as the same algorithm", () => {
    const { bits: _bits, ...signature } = { bits: undefined, ...t };
    expect(readTraditionalAlgorithm(decode(traditionalAlgorithmIdentifier(t)), t)).toEqual(signature);
  });
});

describe("the parameters each algorithm must carry", () => {
  const algId = (...parts: Uint8Array[]) => decode(seq(...parts));
  const NULL = tlv(TAG.NULL, new Uint8Array());

  it("are the 13 kinds of RFC 10073's traditional parts", () => {
    expect(KINDS).toHaveLength(13);
  });

  it("name no curve for ECDSA: the issuer's does, and its hash must be the one RFC 10073 pairs with it", () => {
    const sha256 = algId(oid(TRAD_OID.ecdsaWithSHA256));
    expect(() => readTraditionalAlgorithm(sha256)).toThrow(/names no curve/);
    expect(() => readTraditionalAlgorithm(sha256, { kind: "ecdsa", curve: "P-384" })).toThrow(/pairs with SHA-384/);
    expect(readTraditionalAlgorithm(sha256, { kind: "ecdsa", curve: "brainpoolP256r1" })).toEqual({ kind: "ecdsa", curve: "brainpoolP256r1" });
  });

  it("are absent for ECDSA and EdDSA, NULL for PKCS #1 v1.5, and given in full for RSASSA-PSS", () => {
    expect(() => readTraditionalAlgorithm(algId(oid(TRAD_OID.ed25519), NULL))).toThrow(/MUST be absent/);
    expect(() => readTraditionalAlgorithm(algId(oid(TRAD_OID.ecdsaWithSHA384), NULL), { kind: "ecdsa", curve: "P-384" }))
      .toThrow(/MUST be absent/);
    expect(() => readTraditionalAlgorithm(algId(oid(TRAD_OID.sha256WithRSAEncryption)))).toThrow(/MUST be NULL/);
    expect(() => readTraditionalAlgorithm(algId(oid(TRAD_OID.rsassaPss)))).toThrow(/RFC 4055 section 3.1 needs them/);
    const sha = (h: string) => seq(oid(h));
    const pss = (hash: string, mgfHash: string) => algId(oid(TRAD_OID.rsassaPss),
      seq(context(0, sha(hash)), context(1, seq(oid(TRAD_OID.mgf1), sha(mgfHash))), context(2, integer(32))));
    expect(readTraditionalAlgorithm(pss(TRAD_OID.sha256, TRAD_OID.sha256))).toEqual({ kind: "rsa-pss", hash: "SHA-256", saltLength: 32 });
    expect(() => readTraditionalAlgorithm(pss(TRAD_OID.sha256, TRAD_OID.sha384))).toThrow(/MGF1 with SHA-256/);
    expect(() => readTraditionalAlgorithm(algId(oid(TRAD_OID.rsassaPss), seq(context(2, integer(32)))))).toThrow(/defaulted hash/);
  });

  it("refuse an identifier that is not one of them, ML-DSA's among others", () => {
    const mlDsa = ML_DSA[Object.keys(ML_DSA)[0]].oid;
    expect(isTraditionalSignatureOid(mlDsa)).toBe(false);
    expect(() => readTraditionalAlgorithm(algId(oid(mlDsa)))).toThrow(/not a signature algorithm this page checks/);
  });
});
