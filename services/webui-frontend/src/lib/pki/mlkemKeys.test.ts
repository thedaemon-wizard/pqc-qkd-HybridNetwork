/**
 * RFC 9935's ML-KEM keys and certificates, and the checks that refuse the four bad keys
 * of C.4.1.
 *
 * The keys of C.1 must read back in their three forms, regenerate one another, and be
 * written back byte for byte; the certificates of C.3 must verify with the ML-DSA keys
 * of RFC 9881 Appendix C that signed them; and each bad key of C.4.1 must fail the
 * checks the RFC says find it, and only those.
 */
import { describe, expect, it } from "vitest";
import { sha1 } from "@noble/hashes/legacy.js";
import { authorityKeyId, subjectKeyId } from "./build";
import { decode, fromBase64, hex, readBitStringBytes } from "./der";
import {
  checkEncapsulationKey, checkMlKemPrivateKey, KEM_KEY_CHECK, ML_KEM_BY_NAME, mlKemPrivateKeyInfo, mlKemSpki, readMlKemPrivateKeyInfo,
  readMlKemSpki, splitExpanded, type MlKemSetName,
} from "./mlkemKeys";
import { checkCertificate, keyUsage, readCertificate } from "./x509";
import { CERTIFICATES as MLDSA_CERTIFICATES, type MlDsaSetName } from "./vectors/rfc9881AppendixC";
import { CERTIFICATES, INCONSISTENT, PRIVATE_KEYS, PUBLIC_KEYS } from "./vectors/rfc9935AppendixC";

const SETS: MlKemSetName[] = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];
const SIGNER: Record<MlKemSetName, MlDsaSetName> = { "ML-KEM-512": "ML-DSA-44", "ML-KEM-768": "ML-DSA-65", "ML-KEM-1024": "ML-DSA-87" };
const der = fromBase64;
const ek = (name: MlKemSetName) => readMlKemSpki(der(PUBLIC_KEYS[name])).publicKey;
const failing = (checks: { name: string; ok: boolean }[]) => checks.filter((c) => !c.ok).map((c) => c.name);

describe.each(SETS)("%s (RFC 9935 C.1 and C.2)", (name) => {
  const set = ML_KEM_BY_NAME[name];
  const seed = readMlKemPrivateKeyInfo(der(PRIVATE_KEYS[name].seed));
  const expanded = readMlKemPrivateKeyInfo(der(PRIVATE_KEYS[name].expanded));
  const both = readMlKemPrivateKeyInfo(der(PRIVATE_KEYS[name].both));

  it("reads the three formats by their tags, as section 6 says", () => {
    expect([seed.form, expanded.form, both.form]).toEqual(["seed", "expanded", "both"]);
    const innerTag = (b64: string) => decode(decode(der(b64)).children[2].value).tag;
    expect([innerTag(PRIVATE_KEYS[name].seed), innerTag(PRIVATE_KEYS[name].expanded), innerTag(PRIVATE_KEYS[name].both)]).toEqual([0x80, 0x04, 0x30]);
    expect([seed.set, seed.seed!.length, expanded.expanded!.length]).toEqual([set, 64, set.dkBytes]);
  });

  it("holds one key in all three: the seed 00..3f regenerates the expanded key, and its ek is C.2's key", () => {
    expect(hex(seed.seed!)).toBe(hex(Uint8Array.from({ length: 64 }, (_, i) => i)));
    const regenerated = set.impl.keygen(Uint8Array.from(seed.seed!));
    expect(regenerated.secretKey).toEqual(expanded.expanded);
    expect([both.seed, both.expanded]).toEqual([seed.seed, expanded.expanded]);
    expect(regenerated.publicKey).toEqual(ek(name));
    expect(splitExpanded(set, expanded.expanded!).ek).toEqual(ek(name));
  });

  it("writes each form back byte for byte", () => {
    for (const form of ["seed", "expanded", "both"] as const) {
      expect(hex(mlKemPrivateKeyInfo(set, form, seed.seed, expanded.expanded))).toBe(hex(der(PRIVATE_KEYS[name][form])));
    }
    expect(hex(mlKemSpki(set, ek(name)))).toBe(hex(der(PUBLIC_KEYS[name])));
  });

  it.each(["seed", "expanded", "both"] as const)("passes every check in the %s format, with the C.2 public key", (form) => {
    const { checks, publicKey } = checkMlKemPrivateKey(readMlKemPrivateKeyInfo(der(PRIVATE_KEYS[name][form])), { expectedPublicKey: ek(name) });
    expect(failing(checks)).toEqual([]);
    expect(checks.map((c) => c.name)).toEqual([
      ...(form === "both" ? [KEM_KEY_CHECK.seed] : []), KEM_KEY_CHECK.hash, KEM_KEY_CHECK.modulus, KEM_KEY_CHECK.pairwise, KEM_KEY_CHECK.publicKey]);
    expect(publicKey).toEqual(ek(name));
  });

  it("has a public key of the set's size with its parameters absent, that passes the modulus check", () => {
    const spki = decode(der(PUBLIC_KEYS[name]));
    expect(spki.children[0].children.length).toBe(1);
    expect(ek(name).length).toBe(set.ekBytes);
    expect(failing(checkEncapsulationKey(set, ek(name)))).toEqual([]);
  });
});

describe("the encapsulation key checks of FIPS 203 section 7.2", () => {
  const set = ML_KEM_BY_NAME["ML-KEM-768"];
  it("a coefficient of q or more fails the modulus check, and noble refuses to encapsulate to it", () => {
    const bad = Uint8Array.from(ek("ML-KEM-768"));
    bad[0] = 0xff;
    bad[1] |= 0x0f; // the first coefficient becomes 4095
    expect(failing(checkEncapsulationKey(set, bad))).toEqual([KEM_KEY_CHECK.modulus]);
    expect(() => set.impl.encapsulate(bad)).toThrow(/modulus/);
  });
  it("a key of another set's size fails the size check alone", () => {
    expect(failing(checkEncapsulationKey(set, ek("ML-KEM-512")))).toEqual([KEM_KEY_CHECK.size]);
  });
  it("parameters in the AlgorithmIdentifier are refused (RFC 9935 section 3)", () => {
    const spki = der(PUBLIC_KEYS["ML-KEM-512"]);
    const withNull = Uint8Array.from([0x30, 0x82, 0x03, 0x34, 0x30, 0x0d, ...spki.subarray(6, 17), 0x05, 0x00, ...spki.subarray(17)]);
    expect(() => readMlKemSpki(withNull)).toThrow(/MUST be absent/);
  });
  it("a seed of 63 bytes is refused", () => {
    const short = mlKemPrivateKeyInfo(set, "seed", new Uint8Array(63));
    expect(() => readMlKemPrivateKeyInfo(short)).toThrow(/64 bytes/);
  });
});

describe.each(SETS)("the %s certificate of RFC 9935 C.3", (name) => {
  const cert = readCertificate(der(CERTIFICATES[name]));
  const signer = readCertificate(der(MLDSA_CERTIFICATES[SIGNER[name]]));

  it("holds the C.2 key, is signed by RFC 9881's key of the paired ML-DSA set, and names it", () => {
    expect(cert.publicKey).toEqual(ek(name));
    expect(cert.version).toBe(3);
    expect(hex(authorityKeyId(cert)!)).toBe(hex(subjectKeyId(signer)!));
    expect(subjectKeyId(cert)!.length).toBe(20); // how it was computed, the RFC does not say: not SHA-1 or SHA-256 of the key or its SPKI
    expect(hex(subjectKeyId(cert)!)).not.toBe(hex(sha1(ek(name))));
    expect(keyUsage(cert)).toEqual(["keyEncipherment"]);
  });

  it("passes every check with that key, keyEncipherment its only usage", () => {
    const checks = checkCertificate(cert, signer.publicKey, new Date(Date.UTC(2026, 10, 30)));
    expect(failing(checks)).toEqual([]);
    expect(checks.map((c) => c.name)).toEqual(expect.arrayContaining(["subject key is a well-formed ML-KEM key", "key usage allowed for an ML-KEM key"]));
  });

  it("does not verify with another ML-DSA key of RFC 9881", () => {
    const other = readCertificate(der(MLDSA_CERTIFICATES[SIGNER[name] === "ML-DSA-44" ? "ML-DSA-65" : "ML-DSA-44"]));
    expect(failing(checkCertificate(cert, other.publicKey, new Date(Date.UTC(2026, 10, 30)))).length).toBeGreaterThan(0);
  });
});

describe("RFC 9935 C.4.1: each bad key fails the checks the RFC says find it", () => {
  const checked = (i: number) => checkMlKemPrivateKey(readMlKemPrivateKeyInfo(der(INCONSISTENT[i])));

  it("1, both forms that disagree: the seed consistency check", () => {
    const key = readMlKemPrivateKeyInfo(der(INCONSISTENT[0]));
    expect(key.form).toBe("both");
    const { checks } = checked(0);
    expect(failing(checks)).toEqual([KEM_KEY_CHECK.seed]);
    // Its expanded key is another key pair, consistent in itself: only z is the seed's.
    expect(checks[0].detail).toContain("(dk_PKE, ek, H(ek) differ)");
  });

  it("2, expanded only with s_0 changed: the pairwise check, while its H(ek) still matches", () => {
    const { checks } = checked(1);
    expect(readMlKemPrivateKeyInfo(der(INCONSISTENT[1])).form).toBe("expanded");
    expect(failing(checks)).toEqual([KEM_KEY_CHECK.pairwise]);
  });

  it("3, expanded only with H(ek) changed: the hash check and the pairwise check", () => {
    const { checks } = checked(2);
    expect(failing(checks)).toEqual([KEM_KEY_CHECK.hash, KEM_KEY_CHECK.pairwise]);
    expect(checks.find((c) => c.name === KEM_KEY_CHECK.pairwise)!.detail).toMatch(/hash check/);
  });

  it("4, both forms that differ only in z: the seed consistency check alone", () => {
    const { checks } = checked(3);
    expect(failing(checks)).toEqual([KEM_KEY_CHECK.seed]);
    expect(checks[0].detail).toContain("(z differs)");
  });

  it("all four are ML-KEM-512 keys, and none is one of C.1's", () => {
    for (const b64 of INCONSISTENT) {
      const key = readMlKemPrivateKeyInfo(der(b64));
      expect(key.set.name).toBe("ML-KEM-512");
      expect(key.expanded).not.toEqual(readMlKemPrivateKeyInfo(der(PRIVATE_KEYS["ML-KEM-512"].expanded)).expanded);
    }
  });
});

describe("keys made here", () => {
  it.each(SETS)("%s: a seed gives a key that passes every check in all three forms", (name) => {
    const set = ML_KEM_BY_NAME[name];
    const seed = Uint8Array.from({ length: 64 }, (_, i) => (i * 37 + 11) & 0xff);
    const { secretKey, publicKey } = set.impl.keygen(Uint8Array.from(seed));
    for (const form of ["seed", "expanded", "both"] as const) {
      const key = readMlKemPrivateKeyInfo(mlKemPrivateKeyInfo(set, form, seed, secretKey));
      expect(failing(checkMlKemPrivateKey(key, { expectedPublicKey: publicKey }).checks)).toEqual([]);
    }
    expect(readBitStringBytes(decode(mlKemSpki(set, publicKey)).children[1])).toEqual(publicKey);
  });
});
