/**
 * What cert-manager v1.22.0-beta.0 makes, read by /ca's checks (checklist row 4.4h.90). A pre-release, and its ML-DSA
 * private keys are alpha, behind the MLDSAPrivateKeys feature gate. tools/cert-manager-mldsa drives cert-manager's public
 * package pkg/util/pki through the steps its key manager, request manager, SelfSigned and CA issuers and issuing controller
 * take, and writes each Certificate's Secret (tls.key, tls.crt and ca.crt) and its CertificateRequest's spec.request
 * (request.pem), with cases.tsv naming each and its issuer:
 * - an ML-DSA-44, -65 and -87 CA (SelfSigned issuer) with an end entity of the same set each (CA issuer);
 * - a hierarchy of /ca's shape: an ML-DSA-87 root, ML-DSA-65 intermediate and issuing CAs, an ML-DSA-44 end entity;
 * - two mixed chains, which cert-manager's design allows for a staged migration: an ECDSA P-384 CA (the default curve of
 *   this version) with an ML-DSA-65 end entity, and an ML-DSA-65 CA with an ECDSA end entity;
 * - an ML-DSA-65 CA of a day with an end entity of cert-manager's default 90 days, which its CA issuer does not cut.
 *
 * Every path passes every check /ca makes, but the last end entity, which fails only "valid within its issuer's period
 * (a CA practice)" (RFC 5280 does not ask it). Every ML-DSA request passes every check /ca's CA makes of one and carries
 * the key its certificate certifies (/ca's CA takes no ECDSA request); every ML-DSA key is RFC 9881's seed form and
 * regenerates the certificate's key; each Secret's tls.crt is the certificate and the CAs between it and the root, from
 * the bottom up, and ca.crt the root. cert-manager refused three Certificates, as refused.tsv pins. With reverse/ (the
 * tool given /ca's export), its CA issuer signed /ca's good end entity's request with the ML-DSA-65 CA, and that path
 * passes every check too.
 *
 * Runs only with CERT_MANAGER_DIR set, as the CI job enterprise-pki sets it: no fixtures are kept, since the set holds
 * private keys.
 */
import { describe, expect, it } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { checkRequest, readRequest } from "./csr";
import { equalBytes, pemBlocks } from "./der";
import { checkCertificatePath, CHECK, checkPath, TIERS, type Hierarchy } from "./hierarchy";
import { checkPrivateKey, ML_DSA, readPrivateKeyInfo } from "./mldsaKeys";
import { basicConstraints, keyUsage, readCertificate, type Certificate } from "./x509";

const DIR = process.env.CERT_MANAGER_DIR;
const OID: Record<string, string> = {
  "MLDSA 44": "2.16.840.1.101.3.4.3.17", "MLDSA 65": "2.16.840.1.101.3.4.3.18", "MLDSA 87": "2.16.840.1.101.3.4.3.19",
  "ECDSA 0": "1.2.840.10045.2.1",
};

interface Case { name: string; issuer: string; key: string; isCA: boolean }

describe.skipIf(!DIR)("what cert-manager v1.22.0-beta.0's pkg/util/pki makes, read by /ca's checks", () => {
  const dir = DIR ?? "";
  // Vitest runs a skipped suite's body to collect it: without CERT_MANAGER_DIR there is nothing to read.
  const cases: Case[] = (DIR ? readFileSync(join(dir, "cases.tsv"), "utf8").trim().split("\n") : []).map((l) => {
    const [name, issuer, alg, size, isCA] = l.split("\t");
    return { name, issuer, key: `${alg} ${size}`, isCA: isCA === "true" };
  });
  const byName = new Map(cases.map((c) => [c.name, c]));
  const certs = (name: string, file: string): Certificate[] =>
    pemBlocks(readFileSync(join(dir, name, file), "utf8"), "CERTIFICATE").map(readCertificate);
  const own = (name: string) => certs(name, "tls.crt")[0];
  /** The names from the root down to `name`, by each Certificate's issuer. */
  const lineage = (name: string): string[] => {
    const c = byName.get(name)!;
    return c.issuer === "-" ? [name] : [...lineage(c.issuer), name];
  };
  const pathOf = (name: string) => lineage(name).map(own);
  /** A minute after the last certificate of the path was made: within every validity, so the set does not age. */
  const atOf = (path: Certificate[]) => new Date(Math.max(...path.map((c) => c.notBefore.getTime())) + 60_000);
  const failing = (name: string) => {
    const path = pathOf(name);
    // A CA's own path stops at that CA: it is checked as one prepared to issue below it.
    return checkCertificatePath(path, atOf(path), { endsWithEndEntity: !byName.get(name)!.isCA }).flatMap((checks, i) =>
      checks.filter((c) => !c.ok).map((c) => `${lineage(name)[i]}: ${c.name}`));
  };
  const PINNED: Record<string, string[]> = { "outlives-ee": [`outlives-ee: ${CHECK.within}`] };

  it("is the 16 Certificates asked for, each with its Secret and its request", () => {
    expect(cases.map((c) => c.name)).toEqual([
      "mldsa44-root", "mldsa44-ee", "mldsa65-root", "mldsa65-ee", "mldsa87-root", "mldsa87-ee",
      "shape-0-root", "shape-1-intermediate", "shape-2-issuing", "shape-3-end-entity",
      "mixed-ecdsa-root", "mixed-ecdsa-root-mldsa65-ee", "mixed-mldsa65-root", "mixed-mldsa65-root-ecdsa-ee",
      "outlives-root", "outlives-ee",
    ]);
    for (const c of cases) {
      for (const f of ["tls.key", "tls.crt", "ca.crt", "request.pem"]) expect(existsSync(join(dir, c.name, f)), `${c.name}/${f}`).toBe(true);
    }
  });

  for (const c of cases) describe(c.name, () => {
    const name = c.name;
    const cert = own(name);

    it("has the key it was asked for", () => {
      expect(cert.spkiOid).toBe(OID[c.key]);
    });

    it(PINNED[name] ? "its path fails only the check pinned for it" : "its path passes every check /ca makes", () => {
      expect(failing(name)).toEqual(PINNED[name] ?? []);
    });

    // /ca's CA takes ML-DSA, ML-KEM and composite requests only: an ECDSA request is outside the lab, not checked here.
    it.skipIf(!c.key.startsWith("MLDSA"))("its request passes every check /ca's CA makes of a request, and carries the certificate's key", () => {
      const req = readRequest(pemBlocks(readFileSync(join(dir, name, "request.pem"), "utf8"), "CERTIFICATE REQUEST")[0]);
      expect(checkRequest(req).filter((x) => !x.ok).map((x) => `${x.name}: ${x.detail}`)).toEqual([]);
      expect([req.spkiOid, equalBytes(req.publicKey, cert.publicKey)]).toEqual([cert.spkiOid, true]);
    });

    it("its Secret: tls.crt is the certificate and the CAs below the root, from the bottom up, ca.crt the root", () => {
      const path = pathOf(name);
      const expected = [...path].reverse().filter((x) => !equalBytes(x.issuer.raw, x.subject.raw) || equalBytes(x.raw, cert.raw));
      expect(certs(name, "tls.crt").map((x) => x.raw)).toEqual(expected.map((x) => x.raw));
      expect(certs(name, "ca.crt").map((x) => x.raw)).toEqual([path[0].raw]);
    });

    it.skipIf(!c.key.startsWith("MLDSA"))("its key is RFC 9881's seed form, and regenerates the certificate's key", () => {
      const key = readPrivateKeyInfo(pemBlocks(readFileSync(join(dir, name, "tls.key"), "utf8"), "PRIVATE\x20KEY")[0]);
      expect([key.form, key.set.oid]).toEqual(["seed", cert.spkiOid]);
      expect(checkPrivateKey(key, cert.publicKey).checks.filter((x) => !x.ok).map((x) => x.name)).toEqual([]);
    });

    it("carries the key usages and basic constraints cert-manager gives an unset spec.usages", () => {
      expect(keyUsage(cert)).toEqual(c.isCA ? ["digitalSignature", "keyCertSign"] : ["digitalSignature"]);
      expect(basicConstraints(cert)).toEqual({ cA: c.isCA });
    });
  });

  it("/ca's shape reads as /ca reads its own hierarchy", () => {
    const path = pathOf("shape-3-end-entity");
    expect(path.map((x) => ML_DSA[x.spkiOid].name)).toEqual(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"]);
    const at = atOf(path);
    const h = { tiers: TIERS.map((tier, i) => ({ tier, cert: path[i], der: path[i].raw })), madeAt: at } as unknown as Hierarchy;
    expect(checkPath(h, at).flatMap((r) => r.checks.filter((x) => !x.ok).map((x) => `${r.tier}: ${x.name}: ${x.detail}`))).toEqual([]);
  });

  it("cert-manager refused the three Certificates it must refuse, each where and why pinned", () => {
    expect(readFileSync(join(dir, "refused.tsv"), "utf8").trim().split("\n")).toEqual([
      "key-encipherment\tCA issuer\tSignCSRTemplate: key usages [key encipherment] are not allowed for ML-DSA keys",
      "signature-algorithm\trequest manager\tGenerateCSR: signature algorithm SHA256WithRSA is not supported for ML-DSA keys; the signature algorithm follows from the key's parameter set",
      "size-128\trequest manager\tGeneratePrivateKeyForCertificate: unsupported ML-DSA key size specified: 128",
    ]);
  });

  it.skipIf(!existsSync(join(dir, "reverse", "ca-request-signed")))("its CA issuer signed /ca's end entity's request, and the path passes every check", () => {
    const signed = join(dir, "reverse", "ca-request-signed");
    const ee = pemBlocks(readFileSync(join(signed, "tls.crt"), "utf8"), "CERTIFICATE").map(readCertificate);
    const root = pemBlocks(readFileSync(join(signed, "ca.crt"), "utf8"), "CERTIFICATE").map(readCertificate);
    const req = readRequest(pemBlocks(readFileSync(join(signed, "request.pem"), "utf8"), "CERTIFICATE REQUEST")[0]);
    expect([ee.length, root.length, equalBytes(root[0].raw, own("mldsa65-root").raw)]).toEqual([1, 1, true]);
    expect([ML_DSA[ee[0].spkiOid].name, equalBytes(ee[0].publicKey, req.publicKey), equalBytes(ee[0].subject.raw, req.subject.raw)])
      .toEqual(["ML-DSA-44", true, true]);
    const path = [root[0], ee[0]];
    expect(checkCertificatePath(path, atOf(path)).flatMap((cs) => cs.filter((x) => !x.ok).map((x) => `${x.name}: ${x.detail}`))).toEqual([]);
    expect([keyUsage(ee[0]), basicConstraints(ee[0])]).toEqual([["digitalSignature"], { cA: false }]);
  });
});
