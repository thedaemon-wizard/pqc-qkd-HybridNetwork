/**
 * OCSP with ML-DSA (src/lib/pki/ocsp.ts, checklist row 4.4h.79): RFC 9654's own example of a 32-octet nonce extension
 * byte for byte; a request for the end entity's certificate, CertID hashed with SHA-256 (RFC 9919), answered by the
 * issuing CA and by its delegated responder, each answer passing RFC 6960 section 3.2's checks with the status the
 * responder holds; and each way of breaking it caught by the check that names it, the responder refusing what RFC
 * 9654 and RFC 9919 make it refuse.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { mlDsaParty } from "./build";
import { KEY_COMPROMISE } from "./crl";
import { context, decode, equalBytes, hex, integer, octetString, seq } from "./der";
import { makeMlDsaHierarchy } from "./hierarchy";
import {
  certIdFor, checkOcspResponse, delegateCertificate, keyHash, NONCE, nonceExtension, OCSP_CHECK, OCSP_LIFETIME_MS, OCSP_OID, ocspRequest,
  readOcspRequest, readOcspResponse, respond, type CertStatus, type ResponderOptions,
} from "./ocsp";
import { RFC9654_NONCE_EXTENSION } from "./vectors/rfc9654Section2";
import { readCertificate } from "./x509";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`ocsp/${label}/${n++}`), { dkLen: len });
}
const fromHex = (h: string) => Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16)));
const failing = (checks: { name: string; ok: boolean }[]) => checks.filter((c) => !c.ok).map((c) => c.name);

const AT = new Date(Date.UTC(2026, 11, 6, 12));
const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("hierarchy"));
const ca = h.tiers[2];
const ee = h.tiers[3];
const LATER = new Date(h.madeAt.getTime() + 60_000);
const id = certIdFor(ee.cert!, ca.cert!);
const nonce = seeded("nonce")(NONCE.requesterMin);
const good = (): CertStatus => ({ kind: "good" });

function options(extra: Partial<ResponderOptions> = {}): ResponderOptions {
  return { ca: ca.cert!, signer: { party: ca.party }, statusOf: (s) => (s === ee.cert!.serial ? good() : undefined), at: LATER, ...extra };
}

describe("RFC 9654's example", () => {
  it("encodes its 32-octet nonce extension byte for byte (section 2.1)", () => {
    const example = fromHex(RFC9654_NONCE_EXTENSION);
    expect(hex(nonceExtension(example.subarray(17)))).toBe(RFC9654_NONCE_EXTENSION);
  });
});

describe("a request and the issuing CA's answer", () => {
  it("asks for one certificate, its CertID hashed with SHA-256 over the issuer's name and key, with a 32-octet nonce", () => {
    const req = readOcspRequest(ocspRequest(id, nonce));
    expect([req.version, req.certIds.length, req.singleExtensions, req.signed, req.nonce?.length]).toEqual([1, 1, 0, false, 32]);
    expect(req.certIds[0].hashOid).toBe("2.16.840.1.101.3.4.2.1");
    expect(req.certIds[0].issuerNameHash).toHaveLength(32);
    expect(req.certIds[0].serial).toBe(ee.cert!.serial);
  });

  it("writes the CertID's hash identifier with its parameters absent (RFC 9919 section 3.1.1, RFC 5754 section 2)", () => {
    const certId = decode(ocspRequest(id, nonce)).children[0].children[0].children[0].children[0];
    const alg = certId.children[0];
    expect([alg.children.length, hex(alg.raw)]).toEqual([1, "300b0609608648016503040201"]);
  });

  it("answers a CertID in the request's own encoding, its hash parameters NULL as OpenSSL writes them", async () => {
    const withNull = fromHex("300d06096086480165030402010500");
    const der = await respond(ocspRequestFromCertId(certIdDer(withNull), nonce), options());
    const answered = readOcspResponse(der).basic!.responses[0].certId.raw!;
    expect(hex(decode(answered).children[0].raw)).toBe(hex(withNull));
    expect(failing(checkOcspResponse(der, { certId: id, nonce, ca: ca.cert!, at: LATER }).checks)).toEqual([]);
  });

  it("is answered by the CA itself: signed with its ML-DSA key, byKey, every check passing, the certificate good", async () => {
    const der = await respond(ocspRequest(id, nonce), options());
    const r = readOcspResponse(der);
    expect([r.status, r.basic!.version, r.basic!.certs.length]).toEqual([0, 1, 0]);
    expect(equalBytes(r.basic!.responderId.byKey!, keyHash(ca.party.publicKey))).toBe(true);
    expect(r.basic!.responses[0].nextUpdate!.getTime() - r.basic!.responses[0].thisUpdate.getTime()).toBe(OCSP_LIFETIME_MS);
    const { checks, status } = checkOcspResponse(der, { certId: id, nonce, ca: ca.cert!, at: LATER });
    expect(failing(checks)).toEqual([]);
    expect(checks.map((c) => c.name)).toEqual(Object.values(OCSP_CHECK));
    expect(status).toEqual({ kind: "good" });
  });

  it("is answered by a delegated responder, its certificate carried in certs, with id-kp-OCSPSigning and nocheck", async () => {
    const delegate = mlDsaParty("ML-DSA-65", "Lab OCSP responder", seeded("delegate"));
    const der0 = await delegateCertificate(delegate, ca.party, h.madeAt, new Date(h.madeAt.getTime() + 7 * 86_400_000), seeded("delegate cert"));
    const der = await respond(ocspRequest(id, nonce), options({ signer: { party: delegate, der: der0 } }));
    const r = readOcspResponse(der);
    expect(r.basic!.certs.map(hex)).toEqual([hex(der0)]);
    expect(equalBytes(r.basic!.responderId.byKey!, keyHash(delegate.publicKey))).toBe(true);
    const { checks } = checkOcspResponse(der, { certId: id, nonce, ca: ca.cert!, at: LATER });
    expect(failing(checks)).toEqual([]);
    expect(checks.find((c) => c.name === OCSP_CHECK.authorized)!.detail).toBe(
      "a delegate: id-kp-OCSPSigning, issued by the CA and verifying under its key, id-pkix-ocsp-nocheck");
    const cert = readCertificate(der0);
    expect(cert.extensions.map((e) => e.oid)).toEqual(expect.arrayContaining([OCSP_OID.extKeyUsage, OCSP_OID.nocheck]));
  });

  it("takes a delegated responder whose id-kp-OCSPSigning is in a critical extKeyUsage, which RFC 5280 section 4.2.1 (extended key usage) allows", async () => {
    const delegate = mlDsaParty("ML-DSA-65", "Lab OCSP responder, critical purpose", seeded("delegate critical"));
    const der0 = await delegateCertificate(delegate, ca.party, h.madeAt, new Date(h.madeAt.getTime() + 7 * 86_400_000),
      seeded("delegate critical cert"), true, true);
    expect(readCertificate(der0).extensions.find((e) => e.oid === OCSP_OID.extKeyUsage)!.critical).toBe(true);
    const der = await respond(ocspRequest(id, nonce), options({ signer: { party: delegate, der: der0 } }));
    const { checks } = checkOcspResponse(der, { certId: id, nonce, ca: ca.cert!, at: LATER });
    expect(failing(checks)).toEqual([]);
    expect(checks.find((c) => c.name === OCSP_CHECK.authorized)!.ok).toBe(true);
  });

  it("says revoked, with the time and the reason the responder holds", async () => {
    const at = new Date(h.madeAt.getTime() + 30_000);
    const der = await respond(ocspRequest(id, nonce), options({ statusOf: () => ({ kind: "revoked", at, reason: KEY_COMPROMISE }) }));
    expect(checkOcspResponse(der, { certId: id, nonce, ca: ca.cert!, at: LATER }).status).toEqual({ kind: "revoked", at, reason: KEY_COMPROMISE });
  });

  it("says unknown for a serial the CA has no record of", async () => {
    const other = { ...id, serial: id.serial + 1n };
    const der = await respond(ocspRequest(other, nonce), options());
    expect(checkOcspResponse(der, { certId: other, nonce, ca: ca.cert!, at: LATER }).status).toEqual({ kind: "unknown" });
  });

  it("names the signer byName when asked, which a client SHOULD read too (RFC 9919 section 3.2.2)", async () => {
    const der = await respond(ocspRequest(id, nonce), options({ byName: true }));
    const r = readOcspResponse(der);
    expect(equalBytes(r.basic!.responderId.byName!.raw, ca.cert!.subject.raw)).toBe(true);
    expect(failing(checkOcspResponse(der, { certId: id, nonce, ca: ca.cert!, at: LATER }).checks)).toEqual([]);
  });
});

describe("what the responder refuses (RFC 9654, RFC 9919)", () => {
  it.each([[0], [129]])("a nonce of %i octets: malformedRequest, nothing signed", async (n) => {
    const der = await respond(ocspRequest(id, new Uint8Array(n)), options());
    expect(readOcspResponse(der)).toEqual({ status: 1 });
  });

  it.each([[8], [33], [128]])("a nonce of %i octets: answered without a nonce, as RFC 9654 allows", async (n) => {
    const der = await respond(ocspRequest(id, seeded(`nonce ${n}`)(n)), options());
    expect(readOcspResponse(der).basic!.nonce).toBeUndefined();
  });

  it.each([[16], [32]])("a nonce of %i octets: echoed", async (n) => {
    const v = seeded(`echo ${n}`)(n);
    expect(hex(readOcspResponse(await respond(ocspRequest(id, v), options())).basic!.nonce!)).toBe(hex(v));
  });

  it("a CertID whose issuer key hash is another CA's: unauthorized, the responder holding no record (RFC 9919 section 3.2.3)", async () => {
    const other = certIdFor(ee.cert!, h.tiers[1].cert!);
    expect(readOcspResponse(await respond(ocspRequest(other, nonce), options()))).toEqual({ status: 6 });
  });

  it("a request that does not parse: malformedRequest", async () => {
    expect(readOcspResponse(await respond(Uint8Array.of(0x30, 0x03, 0x02, 0x01, 0x00), options()))).toEqual({ status: 1 });
  });
});

describe("each way of breaking the answer, caught by the check that names it", () => {
  const check = (der: Uint8Array, at = LATER, n = nonce) => failing(checkOcspResponse(der, { certId: id, nonce: n, ca: ca.cert!, at }).checks);

  it("a byte of the signature changed", async () => {
    const der = await respond(ocspRequest(id, nonce), options());
    const broken = der.slice();
    broken[broken.length - 100] ^= 0x01;
    expect(check(broken)).toEqual([OCSP_CHECK.signature]);
  });

  it("another nonce than the request's", async () => {
    const der = await respond(ocspRequest(id, seeded("other nonce")(32)), options());
    expect(check(der)).toEqual([OCSP_CHECK.nonce]);
  });

  it("a delegate whose certificate lacks id-kp-OCSPSigning", async () => {
    const delegate = mlDsaParty("ML-DSA-65", "Lab responder without the purpose", seeded("no eku"));
    const der0 = await delegateCertificate(delegate, ca.party, h.madeAt, new Date(h.madeAt.getTime() + 86_400_000), seeded("no eku cert"), false);
    const der = await respond(ocspRequest(id, nonce), options({ signer: { party: delegate, der: der0 } }));
    expect(check(der)).toEqual([OCSP_CHECK.authorized]);
  });

  it("a delegate another CA issued (the intermediate, which did not issue the certificate)", async () => {
    const delegate = mlDsaParty("ML-DSA-65", "Lab responder of another CA", seeded("other ca"));
    const der0 = await delegateCertificate(delegate, h.tiers[1].party, h.madeAt, new Date(h.madeAt.getTime() + 86_400_000), seeded("other ca cert"));
    const der = await respond(ocspRequest(id, nonce), options({ signer: { party: delegate, der: der0 } }));
    expect(check(der)).toEqual([OCSP_CHECK.authorized]);
  });

  it("a ResponderID byKey of another key", async () => {
    const der = await respond(ocspRequest(id, nonce), options());
    const target = keyHash(ca.party.publicKey);
    const broken = der.slice();
    const at = indexOf(broken, target);
    broken[at] ^= 0x01;
    // The ResponderID is inside the signed data, so the signature fails with it.
    expect(check(broken)).toEqual([OCSP_CHECK.signature, OCSP_CHECK.responderId]);
  });

  it("an answer read after its nextUpdate, and so after thisUpdate is recent enough", async () => {
    const der = await respond(ocspRequest(id, nonce), options());
    expect(check(der, new Date(LATER.getTime() + OCSP_LIFETIME_MS + 1000))).toEqual([OCSP_CHECK.thisUpdate, OCSP_CHECK.nextUpdate]);
  });

  it("an answer for another certificate than the one asked about", async () => {
    const other = { ...id, serial: id.serial + 1n };
    const der = await respond(ocspRequest(other, nonce), options());
    expect(check(der)).toEqual([OCSP_CHECK.certId]);
  });
});

function indexOf(hay: Uint8Array, needle: Uint8Array): number {
  for (let i = 0; i + needle.length <= hay.length; i++) if (equalBytes(hay.subarray(i, i + needle.length), needle)) return i;
  throw new Error("not found");
}

describe("the encodings", () => {
  it("writes GeneralizedTime in Zulu with seconds (RFC 9919 section 3.2.4) for every time", async () => {
    const der = await respond(ocspRequest(id, nonce), options());
    const times: string[] = [];
    const walk = (n: ReturnType<typeof decode>) => {
      if (n.tag === 0x18) times.push(new TextDecoder().decode(n.value));
      for (const c of n.children ?? []) walk(c);
    };
    walk(decode(readOcspResponse(der).basic!.raw));
    expect(times.length).toBeGreaterThanOrEqual(3);
    for (const t of times) expect(t).toMatch(/^\d{14}Z$/);
  });
});

/** The page's CertID for the end entity with its hash AlgorithmIdentifier replaced by `alg`. */
function certIdDer(alg: Uint8Array): Uint8Array {
  return seq(alg, octetString(id.issuerNameHash), octetString(id.issuerKeyHash), integer(id.serial));
}

/** An OCSPRequest of one Request around `certId`'s DER, with a nonce: what ocspRequest makes, but from given bytes. */
function ocspRequestFromCertId(certId: Uint8Array, n: Uint8Array): Uint8Array {
  return seq(seq(seq(seq(certId)), context(2, seq(nonceExtension(n)))));
}
