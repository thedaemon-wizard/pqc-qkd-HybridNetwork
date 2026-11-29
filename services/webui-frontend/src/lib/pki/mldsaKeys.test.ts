/**
 * RFC 9881's ML-DSA keys, and the checks that refuse the three bad ones of C.4.
 *
 * The arithmetic behind the tr and t0 checks is written out in mldsaKeys.ts from
 * FIPS 204, not taken from @noble/post-quantum. It is trusted only because, on every
 * consistent key of Appendix C, it reproduces the t0 inside the key and the public
 * key that noble derives and the RFC prints; then each bad key must fail exactly
 * the check RFC 9881 says finds it.
 */
import { describe, expect, it } from "vitest";
import { decode, fromBase64, readBitStringBytes } from "./der";
import { checkPrivateKey, ML_DSA, readPrivateKeyInfo, recomputeT, skDecode } from "./mldsaKeys";
import { INCONSISTENT, PRIVATE_KEYS, PUBLIC_KEYS, type MlDsaSetName } from "./vectors/rfc9881AppendixC";

const SETS: MlDsaSetName[] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
const der = fromBase64;
const spkiKey = (name: MlDsaSetName) => readBitStringBytes(decode(der(PUBLIC_KEYS[name])).children[1]);

describe.each(SETS)("%s (RFC 9881 C.1 and C.2)", (name) => {
  const seed = readPrivateKeyInfo(der(PRIVATE_KEYS[name].seed));
  const expanded = readPrivateKeyInfo(der(PRIVATE_KEYS[name].expanded));
  const both = readPrivateKeyInfo(der(PRIVATE_KEYS[name].both));

  it("reads the three formats as the RFC labels them", () => {
    expect([seed.form, expanded.form, both.form]).toEqual(["seed", "expanded", "both"]);
    expect(seed.set.name).toBe(name);
    expect(seed.seed!.length).toBe(32);
    expect(expanded.expanded!.length).toBe(seed.set.skBytes);
  });

  it("holds one key in all three: the seed regenerates the expanded key", () => {
    const regenerated = seed.set.impl.keygen(seed.seed!);
    expect(regenerated.secretKey).toEqual(expanded.expanded);
    expect(both.expanded).toEqual(expanded.expanded);
    expect(both.seed).toEqual(seed.seed);
  });

  it("derives, without noble, the public key noble derives and the RFC prints", () => {
    const sk = expanded.expanded!;
    const derived = recomputeT(expanded.set, skDecode(expanded.set, sk));
    expect(derived.publicKey).toEqual(expanded.set.impl.getPublicKey(sk));
    expect(derived.publicKey).toEqual(spkiKey(name));
  });

  it("recomputes the t0 that is inside the key", () => {
    const parts = skDecode(expanded.set, expanded.expanded!);
    expect(recomputeT(expanded.set, parts).t0).toEqual(parts.t0);
  });

  it.each(["seed", "expanded", "both"] as const)("passes every check in the %s format, with the C.2 public key", (form) => {
    const key = readPrivateKeyInfo(der(PRIVATE_KEYS[name][form]));
    const { checks, publicKey } = checkPrivateKey(key, spkiKey(name));
    expect(checks.filter((c) => !c.ok)).toEqual([]);
    expect(checks.map((c) => c.name)).toContain("public key matches");
    expect(publicKey).toEqual(spkiKey(name));
  });
});

describe("RFC 9881 C.4: each bad key fails the one check that finds it", () => {
  const failed = (i: number) => checkPrivateKey(readPrivateKeyInfo(der(INCONSISTENT[i]))).checks.filter((c) => !c.ok).map((c) => c.name);

  it("1, both formats that disagree: the seed does not regenerate the expanded key", () => {
    expect(failed(0)).toEqual(["seed regenerates the expanded key"]);
  });

  it("2, expanded only: tr is not H(pk) of the public key s1 and s2 imply", () => {
    expect(failed(1)).toEqual(["tr is H(pk)"]);
  });

  it("3, expanded only: t0 is not the low bits of A*s1 + s2", () => {
    expect(failed(2)).toEqual(["t0 is the low bits of A*s1 + s2"]);
  });

  it("all three are ML-DSA-44, in the forms the RFC says", () => {
    const keys = INCONSISTENT.map((p) => readPrivateKeyInfo(der(p)));
    expect(keys.map((k) => k.set.name)).toEqual(["ML-DSA-44", "ML-DSA-44", "ML-DSA-44"]);
    expect(keys.map((k) => k.form)).toEqual(["both", "expanded", "expanded"]);
  });
});

describe("malformed keys are refused", () => {
  const base = der(PRIVATE_KEYS["ML-DSA-44"].seed);

  it("an AlgorithmIdentifier with parameters (RFC 9881 section 2: MUST be absent)", () => {
    // 30 34 | 02 01 00 | 30 0b 06 09 <oid> | 04 22 80 20 <seed>: add 05 00 (NULL) inside the AlgorithmIdentifier.
    const bad = Uint8Array.from([0x30, 0x36, ...base.slice(2, 5), 0x30, 0x0d, ...base.slice(7, 18), 0x05, 0x00, ...base.slice(18)]);
    expect(() => readPrivateKeyInfo(bad)).toThrow(/MUST be absent/);
  });

  it("a seed of the wrong length", () => {
    const bad = Uint8Array.from([0x30, 0x33, ...base.slice(2, 18), 0x04, 0x21, 0x80, 0x1f, ...base.slice(22, 53)]);
    expect(() => readPrivateKeyInfo(bad)).toThrow(/a seed is 32 bytes/);
  });

  it("an identifier that is not ML-DSA", () => {
    const bad = base.slice();
    bad[17] = 0x14; // arc 20 of NIST sigAlgs, not one of the ML-DSA identifiers
    expect(() => readPrivateKeyInfo(bad)).toThrow(/not one of the ML-DSA identifiers/);
  });

  it("knows the three identifiers and their sizes (FIPS 204 Table 2)", () => {
    expect(Object.values(ML_DSA).map((s) => [s.name, s.pkBytes, s.skBytes, s.sigBytes])).toEqual([
      ["ML-DSA-44", 1312, 2560, 2420], ["ML-DSA-65", 1952, 4032, 3309], ["ML-DSA-87", 2592, 4896, 4627],
    ]);
  });
});
