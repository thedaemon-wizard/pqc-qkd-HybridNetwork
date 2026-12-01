/**
 * The checks /ca and /pki gained where three outside tools and the lab's own checks all passed a broken artifact
 * (checklist row 4.4h.18): a composite key's traditional part (RFC 10073 sections 4 and 6), a CRL's extensions
 * marked critical (RFC 5280 sections 5.2.3 and 5.2.1), and a request's attributes and the key usage they ask for
 * (RFC 2986 section 4.1, RFC 2985 section 5.4.2, RFC 9881 section 5).
 *
 * Every key of RFC 10073 Appendix E passes the two composite checks; each breakage below fails the one check that
 * names it, and nothing else that looks at the key.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { KU, keyUsageExt, mlDsaParty } from "./build";
import { COMPOSITE_BY_NAME, type CompositeAlg } from "./composite";
import { CRL_CHECK, checkRevocation, readCrl } from "./crl";
import { ATTRIBUTES_CHECK, checkRequest, EXTENSION_REQUEST, readRequest, requestInfo } from "./csr";
import { bitString, concat, context, decode, integer, oid, seq, tlv, TAG } from "./der";
import { makeMlDsaHierarchy, TIERS } from "./hierarchy";
import { OID } from "./oids";
import { APPENDIX_E } from "./vectors/rfc10073Appendices";
import { checkSubjectKey, COMPOSITE_KEY_CHECK, REQUESTED_USAGE_CHECK, readCertificate } from "./x509";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`negative artifacts/${label}/${n++}`), { dkLen: len });
}

const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
/** The Appendix E public key of a composite, as an SPKI's parts. */
const sample = (name: string) => b64(APPENDIX_E.tests.find((t) => t.tcId === name)!.pk);
const subject = (alg: CompositeAlg, publicKey: Uint8Array) => ({ spkiOid: alg.oid, spkiAlgorithm: decode(seq(oid(alg.oid))), publicKey });
const failing = (alg: CompositeAlg, publicKey: Uint8Array) => checkSubjectKey(subject(alg, publicKey)).filter((c) => !c.ok);
/** The key with its traditional part replaced. */
const withTrad = (alg: CompositeAlg, pk: Uint8Array, trad: Uint8Array) => concat(pk.subarray(0, alg.mldsa.pkBytes), trad);
const tradOf = (alg: CompositeAlg, pk: Uint8Array) => pk.subarray(alg.mldsa.pkBytes);

describe("a composite key's traditional part", () => {
  const composites = APPENDIX_E.tests.filter((t) => COMPOSITE_BY_NAME[t.tcId]);

  it.each(composites.map((t) => [t.tcId] as const))("%s of Appendix E passes both checks", (name) => {
    const alg = COMPOSITE_BY_NAME[name];
    const checks = checkSubjectKey(subject(alg, sample(name)));
    expect(checks.filter((c) => !c.ok)).toEqual([]);
    expect(checks.map((c) => c.name)).toEqual(expect.arrayContaining([COMPOSITE_KEY_CHECK.encoding, COMPOSITE_KEY_CHECK.key]));
  });

  const P256 = COMPOSITE_BY_NAME["id-MLDSA65-ECDSA-P256-SHA512"];
  const p256 = sample(P256.name);
  const point = tradOf(P256, p256);

  it.each([
    ["a compressed point", concat(Uint8Array.of(0x02 | (point[64] & 1)), point.subarray(1, 33)), /33 bytes, a compressed point/],
    ["a point a byte short", point.subarray(0, 64), /64 bytes, an uncompressed point/],
    ["a point with a byte after it", concat(point, Uint8Array.of(0)), /66 bytes, an uncompressed point/],
    ["a P-384 point in a P-256 composite", tradOf(COMPOSITE_BY_NAME["id-MLDSA65-ECDSA-P384-SHA512"], sample("id-MLDSA65-ECDSA-P384-SHA512")), /97 bytes/],
  ] as const)("ECDSA: %s fails the encoding check", (_, trad, detail) => {
    const bad = failing(P256, withTrad(P256, p256, trad));
    expect(bad.map((c) => c.name)).toEqual([COMPOSITE_KEY_CHECK.encoding, COMPOSITE_KEY_CHECK.key]);
    expect(bad[0].detail).toMatch(detail);
    expect(bad[0].detail).toMatch(/section 4 asks for an uncompressed P-256 point, 0x04 and 64 bytes \(65 in all\)/);
  });

  it("ECDSA: a point off the curve is encoded right, and fails as a key", () => {
    const off = Uint8Array.from(point);
    off[64] ^= 0x01;
    const bad = failing(P256, withTrad(P256, p256, off));
    expect(bad.map((c) => c.name)).toEqual([COMPOSITE_KEY_CHECK.key]);
    expect(bad[0].detail).toBe("not a point on P-256 (section 4 leaves this to the primitive; the lab checks it)");
  });

  it("EdDSA: a key of the wrong length fails the encoding check", () => {
    const ed25519 = COMPOSITE_BY_NAME["id-MLDSA65-Ed25519-SHA512"];
    const pk = sample(ed25519.name);
    const bad = failing(ed25519, withTrad(ed25519, pk, tradOf(ed25519, pk).subarray(0, 31)));
    expect(bad.map((c) => c.name)).toEqual([COMPOSITE_KEY_CHECK.encoding, COMPOSITE_KEY_CHECK.key]);
    expect(bad[0].detail).toBe("31 bytes; an Ed25519 public key is 32 (RFC 8032 section 3)");
    const ed448 = COMPOSITE_BY_NAME["id-MLDSA87-Ed448-SHAKE256"];
    const pk448 = sample(ed448.name);
    expect(failing(ed448, withTrad(ed448, pk448, tradOf(ed448, pk448).subarray(0, 56)))[0].detail)
      .toBe("56 bytes; an Ed448 public key is 57 (RFC 8032 section 3)");
  });

  const RSA2048 = COMPOSITE_BY_NAME["id-MLDSA44-RSA2048-PSS-SHA256"];
  const rsa2048 = sample(RSA2048.name);

  it("RSA: an RSAPublicKey inside a SubjectPublicKeyInfo fails the encoding check", () => {
    const spki = seq(seq(oid("1.2.840.113549.1.1.1"), tlv(TAG.NULL, new Uint8Array())), bitString(tradOf(RSA2048, rsa2048)));
    const bad = failing(RSA2048, withTrad(RSA2048, rsa2048, spki));
    expect(bad.map((c) => c.name)).toEqual([COMPOSITE_KEY_CHECK.encoding, COMPOSITE_KEY_CHECK.key]);
    expect(bad[0].detail).toMatch(/^not an RSAPublicKey in DER \(RFC 8017 A\.1\.1; section 4\)/);
  });

  it("RSA: a modulus of another size is encoded right, and fails as a key of the algorithm", () => {
    const rsa3072 = tradOf(COMPOSITE_BY_NAME["id-MLDSA65-RSA3072-PSS-SHA512"], sample("id-MLDSA65-RSA3072-PSS-SHA512"));
    const bad = failing(RSA2048, withTrad(RSA2048, rsa2048, rsa3072));
    expect(bad.map((c) => c.name)).toEqual([COMPOSITE_KEY_CHECK.key]);
    expect(bad[0].detail).toBe("3072-bit modulus; section 6 gives this algorithm an RSA size of 2048, exponent 65537");
  });

  it("RSA: an even exponent fails as a key", () => {
    const der = decode(tradOf(RSA2048, rsa2048));
    const even = seq(der.children[0].raw, integer(65538));
    const bad = failing(RSA2048, withTrad(RSA2048, rsa2048, even));
    expect(bad.map((c) => c.name)).toEqual([COMPOSITE_KEY_CHECK.key]);
    expect(bad[0].detail).toMatch(/exponent 65538; RFC 8017 section 3\.1 wants an odd exponent from 3 to n - 1$/);
  });
});

describe("a CRL's extensions", () => {
  const AT = new Date(Date.UTC(2026, 11, 1, 12));
  const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("crl"));
  const issuing = h.tiers[TIERS.indexOf("issuing")];
  const ee = h.tiers[TIERS.indexOf("end entity")];

  it("pass when neither cRLNumber nor authorityKeyIdentifier is critical, as /ca makes them", () => {
    const crl = readCrl(h.crl!.der);
    const check = checkRevocation(crl, ee.cert!, issuing.cert!, new Date(h.madeAt.getTime() + 60_000)).find((c) => c.name === CRL_CHECK.nonCritical)!;
    expect(check).toEqual({ name: CRL_CHECK.nonCritical, ok: true,
      detail: "neither cRLNumber nor authorityKeyIdentifier is marked critical (RFC 5280 sections 5.2.3 and 5.2.1)" });
  });

  it("fail when the CRL number is marked critical", () => {
    const crl = readCrl(h.crl!.der);
    const critical = { ...crl, extensions: crl.extensions.map((e) => (e.oid === OID.cRLNumber ? { ...e, critical: true } : e)) };
    const bad = checkRevocation(critical, ee.cert!, issuing.cert!, new Date(h.madeAt.getTime() + 60_000)).filter((c) => !c.ok);
    expect(bad.map((c) => c.name)).toEqual([CRL_CHECK.nonCritical]);
    expect(bad[0].detail).toMatch(/^cRLNumber marked critical; RFC 5280 section 5\.2\.3 says a CRL issuer MUST mark the CRL number non-critical/);
  });
});

describe("a request's attributes", () => {
  const p = mlDsaParty("ML-DSA-44", "Lab subject", seeded("csr"));
  /** The request of `p` with these attributes, signed with its key. */
  const request = (attributes: Uint8Array[]) => {
    const info = decode(requestInfo(p));
    const withAttrs = seq(...info.children.slice(0, 3).map((c) => c.raw), context(0, concat(...attributes)));
    return readRequest(seq(withAttrs, seq(oid(p.alg.oid)), bitString(p.signNow(withAttrs))));
  };
  const extensionRequest = (...values: Uint8Array[]) => seq(oid(EXTENSION_REQUEST), tlv(TAG.SET, concat(...values)));
  const failingNames = (attrs: Uint8Array[]) => checkRequest(request(attrs)).filter((c) => !c.ok).map((c) => c.name);

  it("none, as /ca makes requests: every check passes", () => {
    const checks = checkRequest(request([]));
    expect(checks.filter((c) => !c.ok)).toEqual([]);
    expect(checks.find((c) => c.name === ATTRIBUTES_CHECK)!.detail).toBe("no attributes (the issuer decides the extensions)");
  });

  it("an extensionRequest for digitalSignature: every check passes, the usage checked as a certificate's", () => {
    const checks = checkRequest(request([extensionRequest(seq(keyUsageExt([KU.digitalSignature])))]));
    expect(checks.filter((c) => !c.ok)).toEqual([]);
    expect(checks.find((c) => c.name === REQUESTED_USAGE_CHECK)!.detail).toBe("keyUsage: digitalSignature");
  });

  it("an extensionRequest with no value fails the attributes check", () => {
    expect(failingNames([extensionRequest()])).toEqual([ATTRIBUTES_CHECK]);
    expect(checkRequest(request([extensionRequest()])).find((c) => c.name === ATTRIBUTES_CHECK)!.detail)
      .toBe("extensionRequest has no value; RFC 2986 section 4.1 gives values SIZE(1..MAX)");
  });

  it("two extensionRequest attributes fail the attributes check", () => {
    const twice = [extensionRequest(seq(keyUsageExt([KU.digitalSignature]))), extensionRequest(seq(keyUsageExt([KU.digitalSignature])))];
    expect(failingNames(twice)).toEqual([ATTRIBUTES_CHECK]);
    expect(checkRequest(request(twice)).find((c) => c.name === ATTRIBUTES_CHECK)!.detail)
      .toBe("extensionRequest appears 2 times, and an issuer cannot tell which to read");
  });

  it("an extensionRequest with two values fails the attributes check", () => {
    expect(checkRequest(request([extensionRequest(seq(keyUsageExt([KU.digitalSignature])), seq(keyUsageExt([KU.digitalSignature])))])).find((c) => c.name === ATTRIBUTES_CHECK)!.detail)
      .toBe("extensionRequest has 2 values; RFC 2985 section 5.4.2 makes it SINGLE VALUE");
  });

  it("keyEncipherment asked for an ML-DSA key fails the requested-usage check", () => {
    const req = request([extensionRequest(seq(keyUsageExt([KU.keyEncipherment])))]);
    expect(checkRequest(req).filter((c) => !c.ok).map((c) => c.name)).toEqual([REQUESTED_USAGE_CHECK]);
    expect(checkRequest(req).find((c) => c.name === REQUESTED_USAGE_CHECK)!.detail)
      .toBe("keyUsage includes keyEncipherment, which RFC 9881 section 5 does not allow");
  });

  it("a composite key with a compressed point fails the traditional-part check in a request too", () => {
    const alg = COMPOSITE_BY_NAME["id-MLDSA65-ECDSA-P256-SHA512"];
    const pk = sample(alg.name);
    const point = tradOf(alg, pk);
    const compressed = withTrad(alg, pk, concat(Uint8Array.of(0x02 | (point[64] & 1)), point.subarray(1, 33)));
    expect(checkSubjectKey(subject(alg, compressed)).filter((c) => !c.ok).map((c) => c.name))
      .toEqual([COMPOSITE_KEY_CHECK.encoding, COMPOSITE_KEY_CHECK.key]);
  });
});

it("readCertificate is unchanged for a certificate with extensions", () => {
  const AT = new Date(Date.UTC(2026, 11, 1, 12));
  const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("cert"));
  const cert = readCertificate(h.tiers[0].der!);
  expect(cert.extensions.map((e) => [e.oid, e.critical])).toEqual(expect.arrayContaining([[OID.basicConstraints, true], [OID.keyUsage, true]]));
});
