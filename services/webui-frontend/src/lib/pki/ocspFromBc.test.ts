/**
 * `/ca`'s OCSP reads Bouncy Castle 1.87's, in the CI job `enterprise-pki` (checklist row 4.4h.82), after
 * tools/enterprise-pki/OcspAgrees.java has had Bouncy Castle answer the page's two requests as the CA's delegated
 * responder (BasicOCSPRespBuilder, ResponderID byKey, the nonce echoed, a day to nextUpdate), in the directory
 * src/lib/pki/ocspExport.test.ts wrote: each answer passes every check of the page's, the end entity good and the
 * other revoked, keyCompromise. Without OCSP_DIR the file is skipped.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { KEY_COMPROMISE } from "./crl";
import { fromBase64 } from "./der";
import { certIdFor, checkOcspResponse, readOcspRequest, readOcspResponse } from "./ocsp";
import { readCertificate } from "./x509";

const DIR = process.env.OCSP_DIR;
const pem = (f: string) => fromBase64(readFileSync(join(DIR!, f), "utf8").replace(/-----[^-]+-----/g, ""));
const der = (f: string) => new Uint8Array(readFileSync(join(DIR!, f)));
const failing = (checks: { name: string; ok: boolean }[]) => checks.filter((c) => !c.ok).map((c) => c.name);

describe.skipIf(!DIR)("Bouncy Castle 1.87's OCSP answers, read by the page", () => {
  it.each([["bc-good.der", "good.pem", "req-good.der"], ["bc-revoked.der", "revoked.pem", "req-revoked.der"]])(
    "%s passes every check, with the status Bouncy Castle gave", (answer, cert, request) => {
      const ca = readCertificate(pem("issuing.pem"));
      const nonce = readOcspRequest(der(request)).nonce;
      const { checks, status } = checkOcspResponse(der(answer), { certId: certIdFor(readCertificate(pem(cert)), ca), nonce, ca, at: new Date() });
      expect(failing(checks)).toEqual([]);
      if (cert === "good.pem") expect(status).toEqual({ kind: "good" });
      else expect(status?.kind === "revoked" && status.reason).toBe(KEY_COMPROMISE);
      const b = readOcspResponse(der(answer)).basic!;
      expect([!!b.responderId.byKey, b.certs.length, b.nonce?.length]).toEqual([true, 1, 32]);
    });
});
