/**
 * What rcgen 0.14.12 makes, read by /ca's checks, and the paths rustls-webpki 0.103.17 refused, refused by /ca for the
 * same reason (checklist row 4.4h.96). tools/webpki-rcgen makes both: `make` writes, as rcgen makes them,
 * - an ML-DSA hierarchy of /ca's shape -- a root (ML-DSA-87), an intermediate CA (ML-DSA-65, pathLen 1), an issuing CA
 *   (ML-DSA-65, pathLen 0) and an end entity (ML-DSA-44) -- each tier but the root with the PKCS#10 request rcgen writes
 *   for its key, and two CRLs of the issuing CA, one with no entry (cRLNumber 1) and the next listing the end entity
 *   (cRLNumber 2), as tools/enterprise-pki/pyca_hierarchy.py makes pyca's;
 * - each tier's private key as rcgen serializes it (<tier>-key.der, PKCS#8);
 * - rfc9881/<set>-<form>-end-entity.pem: for each set of RFC 9881 Appendix C and each form of its C.1 private key
 *   (seed, expanded, both), the end entity rcgen issued with that key under the set's C.3 certificate, rcgen taking
 *   the issuer's name and key identifier from it (Issuer::from_ca_cert_der);
 * and `check`, after webpki has validated /ca's own ML-DSA hierarchies, writes the four breakages of the good one it
 * makes, each refused by webpki: the end entity after its notAfter and before its notBefore, offered with the CAs of
 * another of /ca's hierarchies (the same names, other keys), and with a byte of its signature changed.
 *
 * fixtures/rcgen-0.14.12/ holds a set made on 2026-12-12 with the crates tools/webpki-rcgen/Cargo.lock pins (the
 * certificates, the requests and the CRLs; the private keys were not kept). With RCGEN_DIR set, the set the CI job
 * tls-demo makes is checked too, and its keys; with WEBPKI_DERIVED_DIR set, the four breakages webpki refused there.
 * Each rcgen set is checked at the time its CRLs were made, plus a minute, so the fixtures do not age out.
 */
import { describe, expect, it } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { CRL_CHECK, checkRevocation, readCrl } from "./crl";
import { checkRequest, readRequest } from "./csr";
import { equalBytes, fromBase64, pemBlocks } from "./der";
import { checkCertificatePath, checkPath, TIERS, type Hierarchy } from "./hierarchy";
import { checkPrivateKey, readPrivateKeyInfo } from "./mldsaKeys";
import { CERTIFICATES, type MlDsaSetName } from "./vectors/rfc9881AppendixC";
import { readCertificate, type Certificate } from "./x509";

const HERE = new URL(".", import.meta.url).pathname;
const FILES = ["0-root", "1-intermediate", "2-issuing", "3-end-entity"];
/** id-ml-dsa-87, -65, -65 and -44 (RFC 9881), tier by tier. */
const ML_DSA = ["2.16.840.1.101.3.4.3.19", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.17"];
const SETS: MlDsaSetName[] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
const FORMS = ["seed", "expanded", "both"] as const;
const NAMES = ["root CA", "intermediate CA", "issuing CA", "end entity"];

const failing = (checks: { name: string; ok: boolean }[][], names = NAMES) =>
  checks.flatMap((c, i) => c.filter((x) => !x.ok).map((x) => `${names[i]}: ${x.name}`));

const dirs = [join(HERE, "fixtures", "rcgen-0.14.12"), process.env.RCGEN_DIR].filter((d): d is string => !!d);

describe.each(dirs.map((d) => [d] as const))("what rcgen 0.14.12 made, read by /ca's checks: %s", (dir) => {
  const read = (name: string, label: string) => pemBlocks(readFileSync(join(dir, `${name}.pem`), "utf8"), label)[0];
  const certs: Certificate[] = FILES.map((f) => readCertificate(read(f, "CERTIFICATE")));
  const empty = readCrl(read("crl-empty", "X509 CRL"));
  const revoked = readCrl(read("crl-revoked", "X509 CRL"));
  const at = new Date(empty.thisUpdate.getTime() + 60_000);
  // The hierarchy as /ca holds its own, without the parties' keys, which checkPath does not use.
  const h = { tiers: TIERS.map((tier, i) => ({ tier, cert: certs[i], der: certs[i].raw })), madeAt: at } as unknown as Hierarchy;

  it("is an ML-DSA hierarchy of /ca's shape", () => {
    expect(certs.map((c) => c.spkiOid)).toEqual(ML_DSA);
  });

  it("passes every check /ca makes of its own path", () => {
    const failed = checkPath(h, at).flatMap((r) => r.checks.filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}: ${c.detail}`));
    expect(failed).toEqual([]);
  });

  it("its three requests pass every check /ca's CA makes of a request, and carry the keys their certificates certify", () => {
    FILES.slice(1).forEach((f, i) => {
      const req = readRequest(read(`${f}-request`, "CERTIFICATE REQUEST"));
      expect(checkRequest(req).filter((c) => !c.ok).map((c) => `${f}: ${c.name}: ${c.detail}`)).toEqual([]);
      expect(req.spkiOid).toBe(certs[i + 1].spkiOid);
      expect(req.publicKey).toEqual(certs[i + 1].publicKey);
    });
  });

  it("its CRL with no entry passes every check /ca makes of a CRL", () => {
    const checks = checkRevocation(empty, certs[3], certs[2], at);
    expect(checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`)).toEqual([]);
    expect([empty.version, empty.number, empty.revoked.length]).toEqual([2, 1n, 0]);
  });

  it("its next CRL, listing the end entity, fails only not revoked, as it must, its number increasing on the last", () => {
    const checks = checkRevocation(revoked, certs[3], certs[2], at, empty.number);
    expect(checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([CRL_CHECK.notRevoked]);
    expect(checks.find((c) => c.name === CRL_CHECK.increases)?.ok).toBe(true);
    expect([revoked.number, revoked.revoked.map((r) => r.serial)]).toEqual([2n, [certs[3].serial]]);
  });

  it("each end entity rcgen issued with an RFC 9881 C.1 key, in each of its three forms, passes /ca's checks under the set's C.3 certificate", () => {
    const issued = SETS.flatMap((set) => FORMS.map((form) => {
      const ca = readCertificate(fromBase64(CERTIFICATES[set]));
      const ee = readCertificate(read(join("rfc9881", `${set}-${form}-end-entity`), "CERTIFICATE"));
      const failed = failing(checkCertificatePath([ca, ee], at, { names: ["C.3 CA", "end entity"] }), ["C.3 CA", "end entity"]);
      return `${set} ${form}: ${failed.length ? failed.join(", ") : "every check passes"}`;
    }));
    expect(issued).toEqual(SETS.flatMap((set) => FORMS.map((form) => `${set} ${form}: every check passes`)));
  });
});

describe.skipIf(!process.env.RCGEN_DIR)("the keys rcgen 0.14.12 serialized, read by /ca", () => {
  const dir = process.env.RCGEN_DIR ?? "";

  it("each tier's PKCS#8 is RFC 9881's seed form, and every check of /ca's passes with its certificate's key", () => {
    const read = FILES.map((f) => {
      const cert = readCertificate(pemBlocks(readFileSync(join(dir, `${f}.pem`), "utf8"), "CERTIFICATE")[0]);
      const key = readPrivateKeyInfo(new Uint8Array(readFileSync(join(dir, `${f}-key.der`))));
      const { checks, publicKey } = checkPrivateKey(key, cert.publicKey);
      return [f, key.form, key.set.name, checks.filter((c) => !c.ok).map((c) => c.name), equalBytes(publicKey, cert.publicKey)];
    });
    expect(read).toEqual([
      ["0-root", "seed", "ML-DSA-87", [], true],
      ["1-intermediate", "seed", "ML-DSA-65", [], true],
      ["2-issuing", "seed", "ML-DSA-65", [], true],
      ["3-end-entity", "seed", "ML-DSA-44", [], true],
    ]);
  });
});

/** What /ca's checks find failing in each breakage webpki refused, and webpki's reason. */
const DERIVED: Record<string, { webpki: string; ca: string[] }> = {
  // webpki stops at the end entity, the first certificate it checks; every tier of the hierarchy has the same notBefore.
  "not-yet-valid": { webpki: "CertNotValidYet", ca: NAMES.map((n) => `${n}: valid at the time asked`) },
  expired: { webpki: "CertExpired", ca: ["end entity: valid at the time asked"] },
  "other-issuer-key": { webpki: "InvalidSignatureForPublicKey",
    ca: ["end entity: signature verifies over the TBSCertificate", "end entity: authority key identifier is the issuer's"] },
  "changed-signature": { webpki: "InvalidSignatureForPublicKey", ca: ["end entity: signature verifies over the TBSCertificate"] },
};

describe.skipIf(!process.env.WEBPKI_DERIVED_DIR)("the breakages rustls-webpki 0.103.17 refused, read by /ca's checks", () => {
  const dir = process.env.WEBPKI_DERIVED_DIR ?? "";

  it("refuses each, for webpki's reason", () => {
    const tsv = join(dir, "cases.tsv");
    expect(existsSync(tsv)).toBe(true);
    const rows = readFileSync(tsv, "utf8").split("\n").filter(Boolean).map((l) => l.split("\t"));
    const seen = Object.fromEntries(rows.map(([name, at, said]) => {
      const chain = FILES.map((f) => readCertificate(pemBlocks(readFileSync(join(dir, `${name}-${f}.pem`), "utf8"), "CERTIFICATE")[0]));
      return [name, { webpki: said, ca: failing(checkCertificatePath(chain, new Date(Number(at)), { names: NAMES })) }];
    }));
    expect([rows.length, seen]).toEqual([Object.keys(DERIVED).length, DERIVED]);
  });
});
