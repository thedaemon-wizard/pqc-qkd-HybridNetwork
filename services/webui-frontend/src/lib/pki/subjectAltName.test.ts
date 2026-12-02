/**
 * subjectAltName for `/ca`'s ACME section (RFC 8555 section 7.4: the CSR names exactly the
 * order's identifiers, as dNSNames): a request asks for a subjectAltName in its
 * extensionRequest (RFC 2985 section 5.4.2) and passes every check; its issuer reads the
 * names back and issues a certificate that carries them, not critical, which passes every
 * check under the issuer's key; and the extension is the DER RFC 5280 defines.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { issue, KU, mlDsaParty, subjectAltNameExt } from "./build";
import { checkRequest, makeRequestNow, readRequest, requestedExtensions } from "./csr";
import { hex } from "./der";
import { OID } from "./oids";
import { altNamesOf, checkCertificate, readCertificate, subjectAltNames } from "./x509";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`san/${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 11, 2, 12));

describe("a subjectAltName of dNSNames, asked for and issued", () => {
  const random = seeded("parties");
  const ca = mlDsaParty("ML-DSA-65", "Lab issuing CA (simulated)", random);
  const ee = mlDsaParty("ML-DSA-44", "lab.example", random);
  const names = ["lab.example", "www.lab.example"];

  it("is the DER RFC 5280 defines: not critical, each name a dNSName [2]", () => {
    expect(hex(subjectAltNameExt(["a.example"]))).toBe(`3014${"0603551d11"}040d300b8209${hex(new TextEncoder().encode("a.example"))}`);
    expect(() => subjectAltNameExt([])).toThrow();
  });

  it("goes in the request's extensionRequest, which passes every check and reads back", () => {
    const req = readRequest(makeRequestNow(ee, [subjectAltNameExt(names)]));
    expect(checkRequest(req).filter((c) => !c.ok)).toEqual([]);
    const asked = requestedExtensions(req);
    expect(asked.map((e) => [e.oid, e.critical])).toEqual([[OID.subjectAltName, false]]);
    expect(altNamesOf(asked[0].value)).toEqual(names);
    expect(requestedExtensions(readRequest(makeRequestNow(ee)))).toEqual([]);
  });

  it("is carried by the certificate the issuer makes from it, which passes every check", async () => {
    const asked = requestedExtensions(readRequest(makeRequestNow(ee, [subjectAltNameExt(names)])));
    const der = await issue({ subject: ee, issuer: ca, notBefore: new Date(AT.getTime() - 60_000), notAfter: new Date(AT.getTime() + 86_400_000),
      ca: false, usages: [KU.digitalSignature], random: seeded("issue"),
      extensions: asked.map((e) => subjectAltNameExt(altNamesOf(e.value))) });
    const cert = readCertificate(der);
    expect(subjectAltNames(cert)).toEqual(names);
    expect(cert.extensions.find((e) => e.oid === OID.subjectAltName)?.critical).toBe(false);
    expect(checkCertificate(cert, ca.publicKey, AT).filter((c) => !c.ok)).toEqual([]);
  });
});
