/**
 * What strongSwan 6.2.0's pki makes, read by /ca's checks (checklist row 4.4h.98). tools/strongswan-pki/make_hierarchies.sh
 * runs pki in the strongSwan node image (nodes/strongswan/Dockerfile, whose pki loads the openssl, ml and compsigs
 * plugins) and writes:
 * - mldsa/: a hierarchy of /ca's shape -- a root (ML-DSA-87), an intermediate CA (ML-DSA-65, pathLen 1), an issuing CA
 *   (ML-DSA-65, pathLen 0) and an end entity (ML-DSA-44) -- each tier but the root issued from the PKCS#10 request it
 *   made with its own key, and two CRLs of its issuing CA, one with no entry (cRLNumber 1) and the next listing the end
 *   entity (cRLNumber 2);
 * - composite/: for each of RFC 10073's eighteen composites, a self-signed CA certificate, a request made with the same
 *   key, and an end entity the ML-DSA issuing CA issued from that request.
 *
 * Every path passes every check /ca makes of its own; every request passes every check /ca's CA makes of one and
 * carries the key its certificate certifies; the CRL with no entry passes and the next fails "not revoked" alone, as it
 * must. A changed byte in either half of a composite signature, of a certificate and of a request, is refused.
 *
 * A composite cannot be a CA below a root in what pki makes: strongSwan 6.2.0's pki --issue and --signcrl load a CA's
 * key with the type of the CA certificate's public key, and no 6.2.0 plugin loads a composite private key of that type
 * from a file (strongSwan's master registers those loaders in the pem and pkcs8 plugins from 2026-12-11, after the
 * release). The script tries one and fails if it ever succeeds.
 *
 * fixtures/strongswan-6.2.0/ holds a set made on 2026-12-12 (the certificates, requests and CRLs; no key was kept). With
 * STRONGSWAN_DIR set, the set the CI job images makes is checked too. Each set is checked a minute after its later
 * CRL. The other direction, strongSwan's pki on /ca's own hierarchies, is tools/strongswan-pki/swan_pki_agrees.py.
 */
import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { COMPOSITE_BY_NAME } from "./composite";
import { CRL_CHECK, checkRevocation, readCrl } from "./crl";
import { checkRequest, readRequest } from "./csr";
import { pemBlocks, readOid } from "./der";
import { checkCertificatePath, checkPath, TIERS, type Hierarchy } from "./hierarchy";
import { readCertificate, type Certificate } from "./x509";

const HERE = new URL(".", import.meta.url).pathname;
const FILES = ["0-root", "1-intermediate", "2-issuing", "3-end-entity"];
/** id-ml-dsa-87, -65, -65 and -44 (RFC 9881), tier by tier. */
const ML_DSA = ["2.16.840.1.101.3.4.3.19", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.17"];
/** pki --gen's name of each of RFC 10073's eighteen composites, and RFC 10073's name of the same algorithm. */
const SWAN_COMPOSITE: Record<string, string> = {
  "mldsa44+rsa2048pss": "id-MLDSA44-RSA2048-PSS-SHA256", "mldsa44+rsa2048pkcs15": "id-MLDSA44-RSA2048-PKCS15-SHA256",
  "mldsa44+ed25519": "id-MLDSA44-Ed25519-SHA512", "mldsa44+ecdsa256": "id-MLDSA44-ECDSA-P256-SHA256",
  "mldsa65+rsa3072pss": "id-MLDSA65-RSA3072-PSS-SHA512", "mldsa65+rsa3072pkcs15": "id-MLDSA65-RSA3072-PKCS15-SHA512",
  "mldsa65+rsa4096pss": "id-MLDSA65-RSA4096-PSS-SHA512", "mldsa65+rsa4096pkcs15": "id-MLDSA65-RSA4096-PKCS15-SHA512",
  "mldsa65+ecdsa256": "id-MLDSA65-ECDSA-P256-SHA512", "mldsa65+ecdsa384": "id-MLDSA65-ECDSA-P384-SHA512",
  "mldsa65+ecdsa256bp": "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", "mldsa65+ed25519": "id-MLDSA65-Ed25519-SHA512",
  "mldsa87+ecdsa384": "id-MLDSA87-ECDSA-P384-SHA512", "mldsa87+ecdsa384bp": "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512",
  "mldsa87+ed448": "id-MLDSA87-Ed448-SHAKE256", "mldsa87+rsa3072pss": "id-MLDSA87-RSA3072-PSS-SHA512",
  "mldsa87+rsa4096pss": "id-MLDSA87-RSA4096-PSS-SHA512", "mldsa87+ecdsa521": "id-MLDSA87-ECDSA-P521-SHA512",
};

const sets = [join(HERE, "fixtures", "strongswan-6.2.0"), process.env.STRONGSWAN_DIR].filter((d): d is string => !!d);

const failing = (checks: { name: string; ok: boolean; detail: string }[]) => checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`);
const changedAt = (der: Uint8Array, at: number) => {
  const out = Uint8Array.from(der);
  out[at < 0 ? out.length + at : at] ^= 0x01;
  return out;
};

describe.each(sets.map((s) => [s] as const))("what strongSwan 6.2.0's pki made, read by /ca's checks: %s", (set) => {
  const read = (file: string, label: string) => pemBlocks(readFileSync(join(set, file), "utf8"), label)[0];
  const cert = (file: string): Certificate => readCertificate(read(file, "CERTIFICATE"));
  const certs = FILES.map((f) => cert(`mldsa/${f}.pem`));
  const empty = readCrl(read("mldsa/crl-empty.pem", "X509 CRL"));
  const revoked = readCrl(read("mldsa/crl-revoked.pem", "X509 CRL"));
  const at = new Date(Math.max(empty.thisUpdate.getTime(), revoked.thisUpdate.getTime()) + 60_000);

  it("is the ML-DSA hierarchy and the eighteen composites, and no more", () => {
    expect(readdirSync(set).sort()).toEqual(["composite", "mldsa"]);
    expect(readdirSync(join(set, "mldsa")).sort()).toEqual([...FILES.flatMap((f, i) => (i ? [`${f}-request.pem`, `${f}.pem`] : [`${f}.pem`])),
      "crl-empty.pem", "crl-revoked.pem"].sort());
    expect(readdirSync(join(set, "composite")).sort()).toEqual(Object.keys(SWAN_COMPOSITE)
      .flatMap((t) => [`${t}-end-entity.pem`, `${t}-request.pem`, `${t}-root.pem`]).sort());
  });

  describe("mldsa", () => {
    const h = { tiers: TIERS.map((tier, i) => ({ tier, cert: certs[i], der: certs[i].raw })), madeAt: at } as unknown as Hierarchy;

    it("is an ML-DSA hierarchy of /ca's shape", () => {
      expect(certs.map((c) => c.spkiOid)).toEqual(ML_DSA);
    });

    it("passes every check /ca makes of its own path", () => {
      expect(checkPath(h, at).flatMap((r) => failing(r.checks).map((f) => `${r.tier}: ${f}`))).toEqual([]);
    });

    it("its three requests pass every check /ca's CA makes of a request, and carry the keys their certificates certify", () => {
      FILES.slice(1).forEach((f, i) => {
        const req = readRequest(read(`mldsa/${f}-request.pem`, "CERTIFICATE REQUEST"));
        expect(failing(checkRequest(req)).map((x) => `${f}: ${x}`)).toEqual([]);
        expect([req.spkiOid, req.publicKey]).toEqual([certs[i + 1].spkiOid, certs[i + 1].publicKey]);
      });
    });

    it("its CRL with no entry passes every check /ca makes of a CRL, and carries a cRLNumber", () => {
      expect(failing(checkRevocation(empty, certs[3], certs[2], at))).toEqual([]);
      expect([empty.version, empty.number, empty.revoked.length]).toEqual([2, 1n, 0]);
    });

    it("its next CRL, listing the end entity, fails only not revoked, as it must, its number increasing on the last", () => {
      const checks = checkRevocation(revoked, certs[3], certs[2], at, empty.number);
      expect(checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([CRL_CHECK.notRevoked]);
      expect(checks.find((c) => c.name === CRL_CHECK.increases)?.ok).toBe(true);
      expect([revoked.number, revoked.revoked.map((r) => r.serial)]).toEqual([2n, [certs[3].serial]]);
    });

    it("a changed byte in the issuing CA's signature is refused", () => {
      const broken = readCertificate(changedAt(certs[2].raw, -1));
      const names = checkCertificatePath([certs[0], certs[1], broken], at, { endsWithEndEntity: false })[2].filter((c) => !c.ok).map((c) => c.name);
      expect(names.length).toBeGreaterThan(0);
      expect(names.every((n) => /verif/.test(n))).toBe(true);
    });
  });

  describe.each(Object.entries(SWAN_COMPOSITE))("composite %s (%s)", (type, rfcName) => {
    const root = cert(`composite/${type}-root.pem`);
    const req = readRequest(read(`composite/${type}-request.pem`, "CERTIFICATE REQUEST"));
    const ee = cert(`composite/${type}-end-entity.pem`);
    const oid = COMPOSITE_BY_NAME[rfcName].oid;

    it("its self-signed CA certificate passes every check /ca makes of a root", () => {
      expect([root.spkiOid, readOid(root.outerAlgorithm.children[0])]).toEqual([oid, oid]);
      expect(failing(checkCertificatePath([root], at, { endsWithEndEntity: false })[0])).toEqual([]);
    });

    it("its request passes every check /ca's CA makes of a request, with the root's key", () => {
      expect(failing(checkRequest(req))).toEqual([]);
      expect([req.spkiOid, req.publicKey]).toEqual([oid, root.publicKey]);
    });

    it("the end entity the ML-DSA issuing CA issued from it passes every check of its path", () => {
      expect([ee.spkiOid, ee.publicKey]).toEqual([oid, root.publicKey]);
      expect(failing(checkCertificatePath([...certs.slice(0, 3), ee], at)[3])).toEqual([]);
    });
  });

  // A composite signature is the ML-DSA signature followed by the traditional one (RFC 10073 section 5.2), and a
  // certificate's or a request's DER ends with its signature: the last byte is the traditional half's, and the byte
  // before an Ed448 signature (114 bytes, RFC 8032 section 5.2.6) the ML-DSA half's.
  it.each([
    ["mldsa87+ed448", "the last byte of its ML-DSA half", -(114 + 1)],
    ["mldsa65+rsa4096pss", "the last byte of its traditional half", -1],
  ])("a changed byte in %s's signatures, %s, is refused", (type, _where, offset) => {
    const broken = readCertificate(changedAt(cert(`composite/${type}-root.pem`).raw, offset));
    expect(failing(checkCertificatePath([broken], at, { endsWithEndEntity: false })[0]).some((f) => /verif/.test(f))).toBe(true);
    const req = readRequest(changedAt(read(`composite/${type}-request.pem`, "CERTIFICATE REQUEST"), offset));
    expect(failing(checkRequest(req)).some((f) => /verif/.test(f))).toBe(true);
  });
});
