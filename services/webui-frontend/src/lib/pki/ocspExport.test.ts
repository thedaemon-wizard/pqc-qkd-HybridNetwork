/**
 * `/ca`'s OCSP, written out for OpenSSL 4.1.1 in the CI job `enterprise-pki` (checklist row 4.4h.80). With
 * PKI_EXPORT_DIR set, this writes under enterprise-pki/ocsp/:
 * - root.pem, untrusted.pem (the intermediate and the issuing CA) and issuing.pem: an ML-DSA hierarchy made now;
 * - good.pem and revoked.pem: two end entities the issuing CA issued, the second revoked an hour ago, keyCompromise;
 * - delegate.pem and delegate.key: a delegated responder the issuing CA issued (id-kp-OCSPSigning, nocheck), and its
 *   ML-DSA-65 key in RFC 9881 section 6's seed form, so that OpenSSL answers as the CA's delegate without the CA's
 *   own key leaving the page; index.txt, the status of both in OpenSSL's ca database form;
 * - the page's requests (CertID hashed with SHA-256, a 32-octet nonce): req-good.der and req-revoked.der, and two
 *   nonces RFC 9654 says a responder MUST refuse, req-nonce0.der (0 octets) and req-nonce129.der (129 octets);
 * - the page's answers: resp-good-ca.der (the CA itself) and resp-revoked-delegate.der (the delegate), each checked by
 *   the page first, and resp-good-changed.der, the first with a byte of its signature changed, which OpenSSL must refuse;
 *   cases.tsv names what OpenSSL must make of each;
 * - under composite/, the page's default hierarchy, whose issuing CA is the composite id-MLDSA65-ECDSA-P384-SHA512
 *   (RFC 10073), which OpenSSL 4.1.1 does not have and Bouncy Castle 1.87 does (row 4.4h.82): the hierarchy, the end
 *   entity, the request, the CA's own answer, and that answer with a byte changed in the ML-DSA part of its signature
 *   and in the ECDSA part, with their cases.tsv.
 * Without PKI_EXPORT_DIR the file is skipped.
 */
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { issue, KU, mlDsaParty } from "./build";
import { KEY_COMPROMISE } from "./crl";
import { integer, octetString, oid, seq, tlv, toPem } from "./der";
import { COMPOSITE_DEFAULT, makeHierarchy, makeMlDsaHierarchy } from "./hierarchy";
import { certIdFor, checkOcspResponse, delegateCertificate, NONCE, ocspRequest, readOcspResponse, respond, type CertStatus } from "./ocsp";
import { commonName, readCertificate } from "./x509";

const OUT = process.env.PKI_EXPORT_DIR;
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
/** OpenSSL's ca database times: YYMMDDHHMMSSZ. */
const dbTime = (d: Date) => d.toISOString().replace(/^\d\d(\d\d)-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d).*$/, "$1$2$3$4$5$6Z");

describe.skipIf(!OUT)("/ca's OCSP, written out", () => {
  it("writes the hierarchy, the delegate and its key, the database, the page's requests and its answers", async () => {
    const dir = join(OUT!, "enterprise-pki", "ocsp");
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const write = (f: string, b: Uint8Array | string) => writeFileSync(join(dir, f), b);

    const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(), random);
    const [root, intermediate, ca, ee] = h.tiers;
    write("root.pem", toPem("CERTIFICATE", root.der!));
    write("untrusted.pem", toPem("CERTIFICATE", intermediate.der!) + toPem("CERTIFICATE", ca.der!));
    write("issuing.pem", toPem("CERTIFICATE", ca.der!));
    write("good.pem", toPem("CERTIFICATE", ee.der!));

    // A second end entity, revoked an hour ago.
    const other = mlDsaParty("ML-DSA-44", "Lab end entity, revoked (simulated)", random);
    const revokedDer = await issue({ subject: other, issuer: ca.party, notBefore: new Date(h.madeAt.getTime() - 60_000),
      notAfter: new Date(h.madeAt.getTime() + 30 * 86_400_000), ca: false, usages: [KU.digitalSignature], random });
    write("revoked.pem", toPem("CERTIFICATE", revokedDer));
    const revokedAt = new Date(Math.floor((h.madeAt.getTime() - 3_600_000) / 1000) * 1000);

    // The delegate: its key from a seed the page writes in the seed form (RFC 9881 section 6).
    const seed = random(32);
    const delegate = mlDsaParty("ML-DSA-65", "Lab OCSP responder (simulated)", () => seed);
    const delegateDer = await delegateCertificate(delegate, ca.party, new Date(h.madeAt.getTime() - 60_000),
      new Date(h.madeAt.getTime() + 7 * 86_400_000), random);
    write("delegate.pem", toPem("CERTIFICATE", delegateDer));
    write("delegate.key", toPem("PRIVATE\x20KEY", seq(integer(0), seq(oid(delegate.alg.oid)), octetString(tlv(0x80, seed)))));

    const good = readCertificate(ee.der!);
    const revoked = readCertificate(revokedDer);
    const subjectOf = (c: typeof good) => `/O=PQC-QKD Hybrid PoC lab/CN=${commonName(c.subject)}`;
    const serialHex = (c: typeof good) => { const s = c.serial.toString(16).toUpperCase(); return s.length % 2 ? `0${s}` : s; };
    write("index.txt", `V\t${dbTime(good.notAfter)}\t\t${serialHex(good)}\tunknown\t${subjectOf(good)}\n`
      + `R\t${dbTime(revoked.notAfter)}\t${dbTime(revokedAt)},keyCompromise\t${serialHex(revoked)}\tunknown\t${subjectOf(revoked)}\n`);

    const caCert = readCertificate(ca.der!);
    const statusOf = (s: bigint): CertStatus | undefined => (s === good.serial ? { kind: "good" }
      : s === revoked.serial ? { kind: "revoked", at: revokedAt, reason: KEY_COMPROMISE } : undefined);
    const at = new Date();
    const goodId = certIdFor(good, caCert);
    const revokedId = certIdFor(revoked, caCert);
    const nonce = random(NONCE.requesterMin);
    const reqGood = ocspRequest(goodId, nonce);
    const reqRevoked = ocspRequest(revokedId, nonce);
    write("req-good.der", reqGood);
    write("req-revoked.der", reqRevoked);
    write("req-nonce0.der", ocspRequest(goodId, new Uint8Array(0)));
    write("req-nonce129.der", ocspRequest(goodId, random(129)));
    write("nonce.hex", Array.from(nonce, (b) => b.toString(16).padStart(2, "0")).join(""));

    const respGood = await respond(reqGood, { ca: caCert, signer: { party: ca.party }, statusOf, at });
    const respRevoked = await respond(reqRevoked, { ca: caCert, signer: { party: delegate, der: delegateDer }, statusOf, at });
    for (const [der, id] of [[respGood, goodId], [respRevoked, revokedId]] as const) {
      expect(checkOcspResponse(der, { certId: id, nonce, ca: caCert, at }).checks.filter((c) => !c.ok)).toEqual([]);
    }
    write("resp-good-ca.der", respGood);
    write("resp-revoked-delegate.der", respRevoked);
    const changed = respGood.slice();
    changed[changed.length - 100] ^= 0x01;
    write("resp-good-changed.der", changed);
    // What OpenSSL must make of each of the page's answers: the status it reads, or refused.
    write("cases.tsv", "resp-good-ca.der\treq-good.der\tgood\nresp-revoked-delegate.der\treq-revoked.der\trevoked keyCompromise\n"
      + "resp-good-changed.der\treq-good.der\trefused\n");

    // The page's default hierarchy, its issuing CA a composite (RFC 10073): the CA's own answer, and two changed.
    const cdir = join(dir, "composite");
    mkdirSync(cdir, { recursive: true });
    const cwrite = (f: string, b: Uint8Array | string) => writeFileSync(join(cdir, f), b);
    const ch = await makeHierarchy(COMPOSITE_DEFAULT, new Date(), random);
    const [croot, cint, cca, cee] = ch.tiers;
    cwrite("root.pem", toPem("CERTIFICATE", croot.der!));
    cwrite("untrusted.pem", toPem("CERTIFICATE", cint.der!) + toPem("CERTIFICATE", cca.der!));
    cwrite("issuing.pem", toPem("CERTIFICATE", cca.der!));
    cwrite("good.pem", toPem("CERTIFICATE", cee.der!));
    const ccaCert = readCertificate(cca.der!);
    const cgoodId = certIdFor(readCertificate(cee.der!), ccaCert);
    const creq = ocspRequest(cgoodId, nonce);
    cwrite("req-good.der", creq);
    const cat = new Date();
    const cresp = await respond(creq, { ca: ccaCert, signer: { party: cca.party }, statusOf: () => ({ kind: "good" }), at: cat });
    expect(checkOcspResponse(cresp, { certId: cgoodId, nonce, ca: ccaCert, at: cat }).checks.filter((c) => !c.ok)).toEqual([]);
    cwrite("resp-good-ca.der", cresp);
    // The composite signature is the ML-DSA-65 signature (3309 bytes), then the ECDSA one (RFC 10073 section 4.2).
    const sig = readOcspResponse(cresp).basic!.signature;
    const at0 = indexOf(cresp, sig);
    const changedAt = (k: number) => { const c = cresp.slice(); c[at0 + k] ^= 0x01; return c; };
    cwrite("resp-good-changed-mldsa.der", changedAt(100));
    cwrite("resp-good-changed-ecdsa.der", changedAt(sig.length - 10));
    cwrite("cases.tsv", "resp-good-ca.der\treq-good.der\tgood\nresp-good-changed-mldsa.der\treq-good.der\trefused\n"
      + "resp-good-changed-ecdsa.der\treq-good.der\trefused\n");
  });
});

function indexOf(hay: Uint8Array, needle: Uint8Array): number {
  for (let i = 0; i + needle.length <= hay.length; i++) {
    let j = 0;
    while (j < needle.length && hay[i + j] === needle[j]) j++;
    if (j === needle.length) return i;
  }
  throw new Error("not found");
}
