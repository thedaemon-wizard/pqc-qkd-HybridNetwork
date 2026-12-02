/**
 * subjectAltName for `/ca`'s ACME section (RFC 8555 section 7.4: the CSR names exactly the
 * order's identifiers, as dNSNames): a request asks for a subjectAltName in its
 * extensionRequest (RFC 2985 section 5.4.2) and passes every check; its issuer reads the
 * names back and issues a certificate that carries them, not critical, which passes every
 * check under the issuer's key; and the extension is the DER RFC 5280 defines. A certificate
 * whose subject is empty must carry it critical (RFC 5280 section 4.2.1, subject alternative name), and the checks
 * refuse one that does not, or that has none.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { issue, KU, mlDsaParty, subjectAltNameExt } from "./build";
import { checkRequest, makeRequestNow, readRequest, requestedExtensions } from "./csr";
import { hex, seq } from "./der";
import { OID } from "./oids";
import { altNamesOf, checkCertificate, PROFILE_CHECK, readCertificate, subjectAltNames } from "./x509";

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

  it("is the same DER with critical TRUE after the extnID when asked critical", () => {
    expect(hex(subjectAltNameExt(["a.example"], true))).toBe(`3017${"0603551d11"}0101ff040d300b8209${hex(new TextEncoder().encode("a.example"))}`);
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

  describe("in a certificate whose subject is empty (RFC 5280 section 4.2.1, subject alternative name)", () => {
    const nameless = { ...ee, name: seq() };
    const issueTo = (extensions: Uint8Array[]) => issue({ subject: nameless, issuer: ca, notBefore: new Date(AT.getTime() - 60_000),
      notAfter: new Date(AT.getTime() + 86_400_000), ca: false, usages: [KU.digitalSignature], random: seeded("nameless"), extensions });
    const marking = async (extensions: Uint8Array[]) =>
      checkCertificate(readCertificate(await issueTo(extensions)), ca.publicKey, AT).find((c) => c.name === PROFILE_CHECK.marking)!;

    it("critical, it passes every check, and the marking check says why", async () => {
      const cert = readCertificate(await issueTo([subjectAltNameExt(names, true)]));
      expect(cert.subject.children).toHaveLength(0);
      expect(checkCertificate(cert, ca.publicKey, AT).filter((c) => !c.ok)).toEqual([]);
      expect((await marking([subjectAltNameExt(names, true)])).detail).toMatch(/; the subject is empty and subjectAltName is critical \(section 4\.2\.1, subject alternative name\)$/);
    });

    it("not critical, or absent, the marking check refuses it, and only that check", async () => {
      for (const [extensions, why] of [[[subjectAltNameExt(names)], "subjectAltName is not critical"], [[], "there is no subjectAltName"]] as const) {
        const cert = readCertificate(await issueTo([...extensions]));
        expect(checkCertificate(cert, ca.publicKey, AT).filter((c) => !c.ok).map((c) => c.name)).toEqual([PROFILE_CHECK.marking]);
        expect((await marking([...extensions])).detail).toBe(`the subject is empty and ${why}, and RFC 5280 section 4.2.1 (subject alternative name) says the issuing CA MUST ${
          why.startsWith("there") ? "include one, marked critical, then" : "mark it critical then"}`);
      }
    });
  });
});
