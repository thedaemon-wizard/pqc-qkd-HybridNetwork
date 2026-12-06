/**
 * `/ca`'s OCSP reads OpenSSL 4.1.1's, in the CI job `enterprise-pki` (checklist row 4.4h.80), after
 * tools/enterprise-pki/openssl41_ocsp_agrees.py has had OpenSSL answer the page's requests as the CA's delegated
 * responder and make a request of its own, in the directory src/lib/pki/ocspExport.test.ts wrote:
 * - In RFC 9919's form (-resp_key_id, -ndays), OpenSSL's answers pass every check of the page's, the end entity good
 *   and the other revoked an hour before, keyCompromise, the page's 32-octet nonce echoed.
 * - Pinned, where OpenSSL's defaults differ from RFC 9919 and RFC 9654: its answer without those options names the
 *   responder byName and carries no nextUpdate, which RFC 9919 section 3.2.4 requires; it answers successful, echoing
 *   the nonce, a request whose nonce is 0 octets or 129, where RFC 9654 section 2.1 says a responder MUST refuse it with
 *   malformedRequest; its own request hashes the CertID with SHA-1, where RFC 9919 section 3.1.1 says SHA-256, and
 *   carries a 16-octet nonce, where RFC 9654 says a requester uses at least 32 (the two nonce points are
 *   openssl/openssl#33181, open since 2026-10-10), its hash identifier with NULL parameters, which RFC 3370 says
 *   SHOULD be absent for SHA-1. The page answers a CertID in the request's own encoding, NULL parameters included.
 * - The page answers OpenSSL's request as the same delegate (its key read back from delegate.key), the SHA-1 CertID
 *   and the 16-octet nonce echoed, which the checker then has OpenSSL verify.
 * Without OCSP_DIR the file is skipped.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { mlDsaParty } from "./build";
import { KEY_COMPROMISE } from "./crl";
import { decode, fromBase64, hex } from "./der";
import { certIdFor, checkOcspResponse, OCSP_CHECK, OCSP_OID, readOcspRequest, readOcspResponse, respond } from "./ocsp";
import { readCertificate } from "./x509";

const DIR = process.env.OCSP_DIR;
const pem = (f: string) => fromBase64(readFileSync(join(DIR!, f), "utf8").replace(/-----[^-]+-----/g, ""));
const der = (f: string) => new Uint8Array(readFileSync(join(DIR!, f)));
const failing = (checks: { name: string; ok: boolean }[]) => checks.filter((c) => !c.ok).map((c) => c.name);

describe.skipIf(!DIR)("OpenSSL 4.1.1's OCSP, read by the page", () => {
  const ca = () => readCertificate(pem("issuing.pem"));
  const nonce = () => Uint8Array.from(readFileSync(join(DIR!, "nonce.hex"), "utf8").trim().match(/../g)!.map((b) => parseInt(b, 16)));
  const at = () => new Date();

  it("answers as the CA's delegate in RFC 9919's form: every check passes, good and revoked as its database says", () => {
    const good = checkOcspResponse(der("ossl-good.der"), { certId: certIdFor(readCertificate(pem("good.pem")), ca()), nonce: nonce(), ca: ca(), at: at() });
    expect(failing(good.checks)).toEqual([]);
    expect(good.status).toEqual({ kind: "good" });
    const revoked = checkOcspResponse(der("ossl-revoked.der"), { certId: certIdFor(readCertificate(pem("revoked.pem")), ca()), nonce: nonce(), ca: ca(), at: at() });
    expect(failing(revoked.checks)).toEqual([]);
    expect(revoked.status?.kind === "revoked" && revoked.status.reason).toBe(KEY_COMPROMISE);
    const r = readOcspResponse(der("ossl-good.der")).basic!;
    expect([!!r.responderId.byKey, r.certs.length, r.nonce?.length]).toEqual([true, 1, 32]);
  });

  it("by default names the responder byName and leaves out nextUpdate, which RFC 9919 section 3.2.4 requires (pinned)", () => {
    const { checks } = checkOcspResponse(der("ossl-default.der"), { certId: certIdFor(readCertificate(pem("good.pem")), ca()), nonce: nonce(), ca: ca(), at: at() });
    expect(failing(checks)).toEqual([OCSP_CHECK.nextUpdate]);
    expect(checks.find((c) => c.name === OCSP_CHECK.responderId)!.detail).toBe("byName, the signer's subject");
  });

  it.each([["ossl-nonce0.der", 0], ["ossl-nonce129.der", 129]])(
    "answers %s successful, echoing the %i-octet nonce RFC 9654 says it MUST refuse with malformedRequest (pinned)", (f, n) => {
      const r = readOcspResponse(der(f));
      expect([r.status, r.basic?.nonce?.length]).toEqual([0, n]);
    });

  it("asks with a SHA-1 CertID and a 16-octet nonce (pinned: RFC 9919 section 3.1.1, SHA-256; RFC 9654, at least 32)", () => {
    const q = readOcspRequest(der("ossl-req.der"));
    expect([q.certIds.length, q.certIds[0].hashOid, q.nonce?.length, q.singleExtensions]).toEqual([1, OCSP_OID.sha1, 16, 0]);
    // Its hash identifier carries NULL parameters, where RFC 3370 section 2.1 says implementations SHOULD generate SHA-1
    // identifiers with them absent (and MUST accept both).
    expect(decode(q.certIds[0].raw!).children[0].children.map((c) => c.tag)).toEqual([0x06, 0x05]);
  });

  it("is answered by the page as the same delegate, its SHA-1 CertID and 16-octet nonce echoed, for OpenSSL to verify", async () => {
    const q = readOcspRequest(der("ossl-req.der"));
    // The delegate's key, from the seed form the export wrote (RFC 9881 section 6): the last 32 octets of the key.
    const key = pem("delegate.key");
    const seed = key.subarray(key.length - 32);
    expect(hex(decode(key).children[2].value.subarray(0, 2))).toBe("8020");
    const delegate = mlDsaParty("ML-DSA-65", "Lab OCSP responder (simulated)", () => seed);
    const delegateDer = pem("delegate.pem");
    expect(hex(readCertificate(delegateDer).publicKey)).toBe(hex(delegate.publicKey));
    const good = readCertificate(pem("good.pem"));
    const answer = await respond(der("ossl-req.der"), { ca: ca(), signer: { party: delegate, der: delegateDer },
      statusOf: (s) => (s === good.serial ? { kind: "good" } : undefined), at: at() });
    const { checks, status } = checkOcspResponse(answer, { certId: q.certIds[0], nonce: q.nonce, ca: ca(), at: at() });
    expect([failing(checks), status]).toEqual([[], { kind: "good" }]);
    writeFileSync(join(DIR!, "page-answer.der"), answer);
  });
});
