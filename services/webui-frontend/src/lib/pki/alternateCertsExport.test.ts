/**
 * An outer certificate alternateCerts.ts issues, written out for verifiers that do not know the draft
 * (tools/alternate-certs/verifiers_agree.py, CI jobs `enterprise-pki` and `nss`, checklist row 4.4h.123). With
 * PKI_EXPORT_DIR set, this writes under alternate-certs/, each file PEM:
 * - root.pem: a self-signed ECDSA P-384 CA;
 * - outer.pem: the certificate it issues to an ECDSA P-256 key for www.lab.example, which carries one of an ML-DSA-65
 *   CA for the same key, valid from an hour ago for thirty days;
 * - changed.pem: outer.pem with one byte changed in the ML-DSA signature it carries. It still parses, so that only the
 *   ECDSA signature over it can give it away.
 * Without PKI_EXPORT_DIR the file is skipped: alternateCerts.test.ts already makes and checks such a certificate.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { alternatesOf, ecdsaParty, issueWithAlternate } from "./alternateCerts";
import { issue, KU, mlDsaParty } from "./build";
import { hex, toPem } from "./der";
import { checkCertificatePath } from "./hierarchy";
import { readCertificate } from "./x509";

const OUT = process.env.PKI_EXPORT_DIR;
const HOUR = 3_600_000;

describe.skipIf(!OUT)("an outer certificate, written out for verifiers that do not know the draft", () => {
  it("passes /ca's path checks, carries one alternate, and a changed copy fails on its signature alone", async () => {
    const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
    const now = new Date();
    const dates = (days: number) => ({ notBefore: new Date(now.getTime() - HOUR), notAfter: new Date(now.getTime() + days * 24 * HOUR) });
    const ca = ecdsaParty("P-384", "Lab ECDSA root (simulated)", random);
    const site = ecdsaParty("P-256", "www.lab.example", random);
    const root = readCertificate(await issue({ subject: ca, issuer: ca, ca: true, usages: [KU.keyCertSign, KU.cRLSign], random, ...dates(365) }));
    const { outer, alternate } = await issueWithAlternate({ subject: site, outerIssuer: ca, dnsNames: ["www.lab.example"], random, ...dates(30),
      alternateIssuer: mlDsaParty("ML-DSA-65", "Lab ML-DSA root (simulated)", random) });

    const at = hex(outer.raw).indexOf(hex(alternate.signature)) / 2;
    const changed = Uint8Array.from(outer.raw);
    changed[at] ^= 1;
    const failed = (leaf: Uint8Array) => checkCertificatePath([root, readCertificate(leaf)], now).flat().filter((c) => !c.ok).map((c) => c.name);
    expect(alternatesOf(outer).certificates.map((c) => hex(c.raw))).toEqual([hex(alternate.raw)]);
    expect(failed(outer.raw)).toEqual([]);
    expect(failed(changed)).toEqual([expect.stringMatching(/signature/)]);

    const dir = join(OUT!, "alternate-certs");
    mkdirSync(dir, { recursive: true });
    for (const [file, der] of Object.entries({ root: root.raw, outer: outer.raw, changed })) writeFileSync(join(dir, `${file}.pem`), toPem("CERTIFICATE", der));
  });
});
