/**
 * What /ca makes, and RFC 10073's own samples, written out for the tools of the CI job
 * `enterprise-pki`, Bouncy Castle 1.87 so far.
 *
 * With PKI_EXPORT_DIR set, this writes under enterprise-pki/ what tools/enterprise-pki/CaAgrees.java
 * reads:
 * - hierarchies/<case>-<i>-<tier>.pem and -request.pem, <case>-crl.pem (the issuing CA's CRL),
 *   and cases.tsv naming each case, how
 *   it was broken (if it was), the tier /ca names for that, when it was made, and the
 *   algorithm of each tier from the root down:
 *   - ML-DSA alone (ML-DSA-87, -65, -65, -44), good and broken in each of the ten ways /ca
 *     breaks a hierarchy or its CRL;
 *   - the page's default, a composite at every tier, the same eleven ways;
 *   - nine hierarchies that rotate the eighteen composites through the tiers, so that every
 *     composite signs at least one certificate and one request;
 * - appendix-e/: the 21 samples of RFC 10073 Appendix E, each a self-signed certificate with
 *   a signature over the appendix's message without a context and one with its context, and
 *   samples.tsv naming them.
 * Each case is first checked by /ca itself, as hierarchy.test.ts does. Without PKI_EXPORT_DIR
 * the file is skipped: hierarchy.test.ts already makes and checks these hierarchies.
 */
import { appendFileSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ALGORITHMS } from "./build";
import { fromBase64, toPem } from "./der";
import {
  checkPath, COMPOSITE_DEFAULT, expectedHierarchyFailure, HIERARCHY_TAMPERS, makeHierarchy, makeMlDsaHierarchy, TIERS,
  type Hierarchy, type HierarchyTamperId,
} from "./hierarchy";
import { APPENDIX_E } from "./vectors/rfc10073Appendices";

const OUT = process.env.PKI_EXPORT_DIR;
const DIR = OUT ? join(OUT, "enterprise-pki") : "";
const AT = new Date(Date.UTC(2026, 10, 29, 12));
const LATER = new Date(AT.getTime() + 86_400_000);
const ML_DSA = ["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"] as const;
const CASES = [["good", undefined], ...HIERARCHY_TAMPERS.map((t) => [t.id, t.id])] as [string, HierarchyTamperId | undefined][];
const fileTier = (tier: string) => tier.replace(" ", "-");

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`enterprise-pki/${label}/${n++}`), { dkLen: len });
}

const failing = (h: Hierarchy) => checkPath(h, LATER).flatMap((r) =>
  [...r.request, ...r.checks].filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}`));

/** /ca's own verdict first: nothing fails a good one, and a broken one fails the one check it names. */
function expectOwnVerdict(h: Hierarchy, t?: HierarchyTamperId) {
  const tamper = HIERARCHY_TAMPERS.find((x) => x.id === t);
  expect(failing(h)).toEqual(tamper ? expectedHierarchyFailure(h, tamper.id).map((n) => `${tamper.tier}: ${n}`) : []);
}

function write(label: string, h: Hierarchy, algs: readonly string[]) {
  h.tiers.forEach((tier, i) => {
    const stem = join(DIR, "hierarchies", `${label}-${i}-${fileTier(TIERS[i])}`);
    if (tier.der) writeFileSync(`${stem}.pem`, toPem("CERTIFICATE", tier.der));
    if (tier.request) writeFileSync(`${stem}-request.pem`, toPem("CERTIFICATE REQUEST", tier.request));
  });
  if (h.crl) writeFileSync(join(DIR, "hierarchies", `${label}-crl.pem`), toPem("X509 CRL", h.crl.der));
  const tamper = HIERARCHY_TAMPERS.find((x) => x.id === h.broken);
  appendFileSync(join(DIR, "cases.tsv"),
    [label, h.broken ?? "-", tamper ? fileTier(tamper.tier) : "-", h.madeAt.getTime(), algs.join(",")].join("\t") + "\n");
}

describe.skipIf(!OUT)("what /ca makes, and RFC 10073's samples, written out for the enterprise-pki job", () => {
  beforeAll(() => {
    rmSync(DIR, { recursive: true, force: true });
    mkdirSync(join(DIR, "hierarchies"), { recursive: true });
    mkdirSync(join(DIR, "appendix-e"), { recursive: true });
  });

  it.each(CASES)("ML-DSA alone, %s", (label, t) => {
    const h = makeMlDsaHierarchy(ML_DSA, AT, seeded(`ml-dsa ${label}`), t);
    expectOwnVerdict(h, t);
    write(`ml-dsa-${label}`, h, ML_DSA);
  });

  it.each(CASES)("the page's default, composites, %s", async (label, t) => {
    const h = await makeHierarchy(COMPOSITE_DEFAULT, AT, seeded(`default ${label}`), t);
    expectOwnVerdict(h, t);
    write(`default-${label}`, h, COMPOSITE_DEFAULT);
  }, 60_000);

  it("nine hierarchies rotate the eighteen composites through the tiers, each signing a certificate and a request", async () => {
    const composites = ALGORITHMS.filter((a) => a.kind === "composite").map((a) => a.name);
    expect(composites).toHaveLength(18);
    const signsACertificate = new Set<string>();
    const signsARequest = new Set<string>();
    for (let k = 0; k < composites.length; k += 2) {
      const algs = TIERS.map((_, i) => composites[(k + i * 5) % composites.length]);
      const h = await makeHierarchy(algs, AT, seeded(`rotation ${k}`));
      expectOwnVerdict(h);
      algs.slice(0, 3).forEach((a) => signsACertificate.add(a));
      algs.slice(1).forEach((a) => signsARequest.add(a));
      write(`rotation-${k}`, h, algs);
    }
    expect([signsACertificate.size, signsARequest.size]).toEqual([18, 18]);
  }, 300_000);

  it("the 21 samples of RFC 10073 Appendix E, with the message and the context", () => {
    expect(APPENDIX_E.tests).toHaveLength(21);
    const e = join(DIR, "appendix-e");
    writeFileSync(join(e, "m.bin"), fromBase64(APPENDIX_E.m));
    writeFileSync(join(e, "ctx.bin"), fromBase64(APPENDIX_E.ctx));
    for (const t of APPENDIX_E.tests) {
      writeFileSync(join(e, `${t.tcId}.pem`), toPem("CERTIFICATE", fromBase64(t.x5c)));
      writeFileSync(join(e, `${t.tcId}.s`), fromBase64(t.s));
      writeFileSync(join(e, `${t.tcId}.s-ctx`), fromBase64(t.sWithContext));
    }
    writeFileSync(join(e, "samples.tsv"), APPENDIX_E.tests.map((t) => t.tcId).join("\n") + "\n");
  });
});
