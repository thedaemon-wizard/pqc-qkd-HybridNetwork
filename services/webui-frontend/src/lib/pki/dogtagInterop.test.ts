/**
 * Dogtag PKI 11.10.1 (dogtagpki/pki; GPL-2.0-only AND LGPL-2.0-only, its Fedora package says, CI only), the third
 * open-source CA the PKI Consortium's PKI and trust services draft names (section 10.1) beside EJBCA Community Edition
 * and step-ca, and /ca, each reading what the other makes (checklist rows 4.4h.112 and 4.4h.113). tools/dogtag/ builds
 * a CI-only image of Fedora 45, pinned by its digest, with Fedora's build of the release (dogtag-pki-ca-11.10.1-1.fc45)
 * and 389 Directory Server from Fedora 45's frozen release repository, and runs it with no network: for each CA,
 * ML-DSA-65 and ML-DSA-87, pkispawn installs it from Dogtag's own sample configuration for a CA whose system
 * certificates are all ML-DSA (ca-pqc.cfg), so its signing key, its self-signed certificate and its other system
 * certificates are Dogtag's own, made in its NSS database.
 *
 * The page's side: its PKCS#10 requests (csr.ts), written by this file with DOGTAG_REQUESTS_OUT set, for an ML-DSA-44,
 * -65 and -87 end entity and an ML-DSA-65 CA, each signed with the key it asks a certificate for; one ML-DSA-65 request
 * with a bit of its signature changed; and one for RFC 10073's MLDSA65-ECDSA-P384-SHA512. Each goes to the CA's
 * enrolment servlet as an unauthenticated client sends one (profile caMLDSAServerCert, and caCACert for the CA), and
 * the CA's administrator approves those it takes. Dogtag reads the page's requests: it takes the three ML-DSA ones and
 * the CA one, refuses the changed one ("Invalid PKCS #10 signature", its log says), and refuses the composite one,
 * whose key its JSS provider has no algorithm for (pinned: Dogtag 11.10.1 has ML-DSA and ML-KEM, and no composite).
 *
 * /ca reads Dogtag's: each CA's root passes every check /ca makes of a root; each certificate it issued for the page's
 * requests holds the request's key and subject, and its path from the root passes every check /ca makes of a path, as
 * do the CA certificate for the page's CA key and the CA's own system certificates; its CRL, ML-DSA-signed, a v2 CRL
 * with a cRLNumber, passes for each end entity, and after the ML-DSA-44 certificate is revoked with reason
 * keyCompromise, fails "not revoked" for it alone, with a higher number; and its OCSP responder's answer to OpenSSL's
 * request about each end entity, signed by the CA's ML-DSA OCSP signing certificate, names the CertID the page computes,
 * good or revoked as the CRL says. Pinned, Dogtag's: the answers carry no nextUpdate, which RFC 6960 section 2.4 makes
 * optional and RFC 9919 section 3.2.4, the profile /ca's client holds answers to, requires, so they fail that check
 * alone; and the end-entity certificates carry no subjectKeyIdentifier, which RFC 5280 section 4.2.1 (subject key
 * identifier) says SHOULD be in one, and which /ca's checks do not ask of an end entity.
 *
 * fixtures/dogtag-11.10.1/ holds a set made on 2026-12-19 (the page's requests, the certificates, CRLs and OCSP
 * messages, the CA's refusals; no key). With DOGTAG_DIR set, the set the CI job dogtag makes is checked too. Each CA's
 * set is checked a minute after the later of its last CRL and its last OCSP answer.
 */
import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { party, setByName } from "./build";
import { COMPOSITES } from "./composite";
import { CRL_CHECK, KEY_COMPROMISE, checkRevocation, readCrl } from "./crl";
import { makeRequest, readRequest } from "./csr";
import { equalBytes, pemBlocks, toPem } from "./der";
import { checkCertificatePath } from "./hierarchy";
import { OCSP_CHECK, OCSP_OID, certIdFor, checkOcspResponse, readOcspRequest, readOcspResponse, sameCertId } from "./ocsp";
import { OID } from "./oids";
import { readCertificate, type Certificate } from "./x509";

const HERE = new URL(".", import.meta.url).pathname;
const OUT = process.env.DOGTAG_REQUESTS_OUT ?? "";
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

const CAS = ["ML-DSA-65", "ML-DSA-87"] as const;
const END_ENTITIES = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
const COMPOSITE = COMPOSITES.find((c) => c.name === "id-MLDSA65-ECDSA-P384-SHA512")!;
/** The page's requests Dogtag takes: file, algorithm, common name. */
const REQUESTS: readonly [string, string, string][] = [
  ...END_ENTITIES.map((s): [string, string, string] => [`ee-${s}`, s, `dogtag-ee-${s.slice(-2)}.lab.example`]),
  ["subca-ML-DSA-65", "ML-DSA-65", "Lab issuing CA (simulated)"],
];
/** The two it must refuse, and the reason its debug log must give. */
const REFUSED: Record<string, RegExp> = {
  "ee-tampered": /^ee-tampered\.csr caMLDSAServerCert: .*<Status>1<\/Status><Error>Invalid Request<\/Error>.* \| Unable to parse PKCS #10 request: Request Subject: CN=dogtag-ee-tampered\.lab\.example,O=PQC-QKD Hybrid PoC lab: Invalid PKCS #10 signature$/,
  "ee-composite": new RegExp(`^ee-composite\\.csr caMLDSAServerCert: .*<Status>1</Status><Error>Invalid Request</Error>.* \\| Unable to parse PKCS #10 request: subject key, java\\.security\\.NoSuchAlgorithmException: no such algorithm: OID\\.${COMPOSITE.oid.replace(/\./g, "\\.")} for provider Mozilla-JSS$`),
};

describe.skipIf(!OUT)("the page's requests for Dogtag, written to DOGTAG_REQUESTS_OUT", () => {
  it("are three ML-DSA end entities and an ML-DSA CA, one with a bit of its signature changed, and one composite", async () => {
    mkdirSync(OUT, { recursive: true });
    const write = (file: string, der: Uint8Array) => writeFileSync(join(OUT, `${file}.csr`), toPem("CERTIFICATE REQUEST", der));
    for (const [file, alg, cn] of REQUESTS) write(file, await makeRequest(await party(alg, cn, random)));
    const changed = await makeRequest(await party("ML-DSA-65", "dogtag-ee-tampered.lab.example", random));
    changed[changed.length - 1] ^= 0x01;
    write("ee-tampered", changed);
    write("ee-composite", await makeRequest(await party(COMPOSITE.name, "dogtag-ee-composite.lab.example", random)));
    expect(readRequest(pemBlocks(readFileSync(join(OUT, "ee-composite.csr"), "utf8"), "CERTIFICATE REQUEST")[0]).spkiOid).toBe(COMPOSITE.oid);
  });
});

const sets = [join(HERE, "fixtures", "dogtag-11.10.1"), process.env.DOGTAG_DIR].filter((d): d is string => !!d);

describe.each(sets.map((s) => [s] as const))("what Dogtag PKI 11.10.1 made, read by /ca's checks: %s", (set) => {
  const requestOf = (file: string) => readRequest(pemBlocks(readFileSync(join(set, "requests", `${file}.csr`), "utf8"), "CERTIFICATE REQUEST")[0]);

  it("has the page's requests and both CAs", () => {
    for (const f of [...REQUESTS.map((r) => r[0]), ...Object.keys(REFUSED)]) expect(existsSync(join(set, "requests", `${f}.csr`)), f).toBe(true);
    for (const ca of CAS) expect(existsSync(join(set, ca, "root.pem")), ca).toBe(true);
  });

  describe.each(CAS.map((ca) => [ca] as const))("the %s CA", (ca) => {
    const dir = join(set, ca);
    const cert = (f: string): Certificate => readCertificate(pemBlocks(readFileSync(join(dir, `${f}.pem`), "utf8"), "CERTIFICATE")[0]);
    const crl = (f: string) => readCrl(pemBlocks(readFileSync(join(dir, `${f}.pem`), "utf8"), "X509 CRL")[0]);
    const root = cert("root");
    const empty = crl("crl-empty");
    const revoked = crl("crl-revoked");
    const ocsp = (ee: string) => ({
      request: readOcspRequest(readFileSync(join(dir, `ocsp-ee-${ee}.req`))),
      response: Uint8Array.from(readFileSync(join(dir, `ocsp-ee-${ee}.resp`))),
    });
    const lastAnswer = Math.max(...END_ENTITIES.map((ee) => readOcspResponse(ocsp(ee).response).basic!.producedAt.getTime()));
    const at = new Date(Math.max(empty.thisUpdate.getTime(), revoked.thisUpdate.getTime(), lastAnswer) + 60_000);
    const failing = (path: Certificate[], endsWithEndEntity = true) =>
      checkCertificatePath(path, at, { endsWithEndEntity }).flatMap((checks, i) => checks.filter((c) => !c.ok).map((c) => `${i}: ${c.name}: ${c.detail}`));
    const oid = setByName(ca).oid;

    it(`its root is self-signed with an ${ca} key and passes every check /ca makes of a root`, () => {
      expect([root.spkiOid, root.publicKey.length]).toEqual([oid, setByName(ca).pkBytes]);
      expect(equalBytes(root.issuer.raw, root.subject.raw)).toBe(true);
      expect(failing([root], false)).toEqual([]);
    });

    it.each(END_ENTITIES.map((s) => [s] as const))("issued the page's %s request a certificate for its key and subject, whose path passes every check", (s) => {
      const req = requestOf(`ee-${s}`);
      const ee = cert(`ee-${s}`);
      expect(ee.spkiOid).toBe(setByName(s).oid);
      expect(equalBytes(ee.publicKey, req.publicKey)).toBe(true);
      expect(equalBytes(ee.subject.raw, req.subject.raw)).toBe(true);
      expect(failing([root, ee])).toEqual([]);
      // Pinned: Dogtag's caMLDSAServerCert profile gives no subjectKeyIdentifier (RFC 5280 section 4.2.1: SHOULD).
      expect(ee.extensions.some((e) => e.oid === OID.subjectKeyIdentifier)).toBe(false);
    });

    it("issued the page's ML-DSA-65 CA request a CA certificate for its key, whose path passes every check /ca makes of a CA", () => {
      const req = requestOf("subca-ML-DSA-65");
      const sub = cert("subca-ML-DSA-65");
      expect(equalBytes(sub.publicKey, req.publicKey)).toBe(true);
      expect(failing([root, sub], false)).toEqual([]);
    });

    it("its own system certificates, on ML-DSA keys Dogtag made, pass every check /ca makes of a path from its root", () => {
      for (const name of ["sslserver", "subsystem", "ca_ocsp_signing", "ca_audit_signing"]) {
        const sys = cert(`system-${name}`);
        expect(sys.spkiOid, name).toBe(oid);
        expect(failing([root, sys]), name).toEqual([]);
      }
    });

    it(`its CRL, signed with ${ca}, passes every check for each end entity, and carries a cRLNumber`, () => {
      expect([empty.version, typeof empty.number, empty.revoked.length]).toEqual([2, "bigint", 0]);
      for (const s of END_ENTITIES) {
        expect(checkRevocation(empty, cert(`ee-${s}`), root, at).filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`), s).toEqual([]);
      }
    });

    it("its CRL after the ML-DSA-44 certificate is revoked fails only not revoked for it, with reason keyCompromise, and passes for the others", () => {
      const ee44 = cert("ee-ML-DSA-44");
      expect(revoked.revoked.map((r) => [r.serial, r.reason])).toEqual([[ee44.serial, KEY_COMPROMISE]]);
      expect(revoked.number! > empty.number!).toBe(true);
      expect(checkRevocation(revoked, ee44, root, at, empty.number).filter((c) => !c.ok).map((c) => c.name)).toEqual([CRL_CHECK.notRevoked]);
      for (const s of END_ENTITIES.slice(1)) {
        expect(checkRevocation(revoked, cert(`ee-${s}`), root, at, empty.number).filter((c) => !c.ok).map((c) => c.name), s).toEqual([]);
      }
    });

    it.each(END_ENTITIES.map((s) => [s] as const))("its OCSP answer about the %s certificate names the CertID the page computes, is signed by its OCSP signing certificate, and fails only nextUpdate (pinned)", (s) => {
      const ee = cert(`ee-${s}`);
      const { request, response } = ocsp(s);
      expect(request.certIds).toHaveLength(1);
      const certId = certIdFor(ee, root, "sha1");
      expect(sameCertId(request.certIds[0], certId)).toBe(true);
      const { checks, status } = checkOcspResponse(response, { certId, nonce: request.nonce, ca: root, at });
      expect(checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([OCSP_CHECK.nextUpdate]);
      expect(status?.kind).toBe(s === "ML-DSA-44" ? "revoked" : "good");
      const basic = readOcspResponse(response).basic!;
      const signer = readCertificate(basic.certs[0]);
      expect(equalBytes(signer.raw, cert("system-ca_ocsp_signing").raw)).toBe(true);
      expect(signer.extensions.some((e) => e.oid === OCSP_OID.extKeyUsage)).toBe(true);
    });

    it("refused the page's request with a changed signature and its composite request, with the reasons its log gives", () => {
      const lines = readFileSync(join(dir, "refused.txt"), "utf8").split("\n").filter((l) => l);
      expect(lines).toHaveLength(Object.keys(REFUSED).length);
      for (const [file, line] of Object.entries(REFUSED)) expect(lines.some((l) => line.test(l)), file).toBe(true);
      for (const file of Object.keys(REFUSED)) expect(existsSync(join(dir, `${file}.pem`)), file).toBe(false);
    });

    it("a changed byte in an end-entity certificate's signature is refused", () => {
      const changed = Uint8Array.from(cert("ee-ML-DSA-65").raw);
      changed[changed.length - 1] ^= 0x01;
      const names = checkCertificatePath([root, readCertificate(changed)], at)[1].filter((c) => !c.ok).map((c) => c.name);
      expect(names.length).toBeGreaterThan(0);
      expect(names.every((n) => /verif/.test(n))).toBe(true);
    });
  });
});
