/**
 * The small-scalar check of a composite key's ECDSA part (checklist row 4.4h.84): the CA/B Forum's draft
 * cabforum/servercert#683 (an open pull request, not adopted) would have a CA refuse, from 2027-03-15, any ECDSA key
 * whose private scalar is below 256. Every curve RFC 10073 pairs with ML-DSA is checked, a key at k·G is named with
 * its k, and only that check fails; a composite without an ECDSA part has no such check.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { brainpoolP256r1, brainpoolP384r1 } from "@noble/curves/misc.js";
import { p256, p384, p521 } from "@noble/curves/nist.js";
import { COMPOSITES, smallEcdsaScalar, SMALL_SCALAR_BOUND, type EcCurve } from "./composite";
import { decode, oid, seq } from "./der";
import { checkSubjectKey, COMPOSITE_KEY_CHECK } from "./x509";

const CURVES = { "P-256": p256, "P-384": p384, "P-521": p521, brainpoolP256r1, brainpoolP384r1 } as const;
const point = (curve: EcCurve, k: bigint) => CURVES[curve].Point.BASE.multiply(k).toBytes(false);

describe("the small-scalar check of an ECDSA part (cabforum/servercert#683, a draft)", () => {
  it.each(Object.keys(CURVES) as EcCurve[])("%s: names k for k·G below 256, and nothing from 256 on", (curve) => {
    expect(SMALL_SCALAR_BOUND).toBe(256);
    for (const k of [1, 2, 7, 128, 255]) expect(smallEcdsaScalar(curve, point(curve, BigInt(k)))).toBe(k);
    expect(smallEcdsaScalar(curve, point(curve, 256n))).toBeNull();
    const big = CURVES[curve].Point.Fn.ORDER - 7n;
    expect(smallEcdsaScalar(curve, point(curve, big))).toBeNull();
  });

  const subject = (name: string, trad: Uint8Array) => {
    const alg = COMPOSITES.find((c) => c.name === name)!;
    return { spkiOid: alg.oid, spkiAlgorithm: decode(seq(oid(alg.oid))), publicKey: new Uint8Array([...new Uint8Array(alg.mldsa.pkBytes), ...trad]) };
  };

  it("refuses a request whose ECDSA part is 7·G with that check alone, and names its scalar", () => {
    const checks = checkSubjectKey(subject("id-MLDSA65-ECDSA-P384-SHA512", point("P-384", 7n)));
    expect(checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([COMPOSITE_KEY_CHECK.smallScalar]);
    expect(checks.find((c) => c.name === COMPOSITE_KEY_CHECK.smallScalar)!.detail).toMatch(/it is 7·G on P-384: its private scalar is 7/);
  });

  it("passes a key with a large scalar, and has no such check for an EdDSA part", () => {
    const fine = checkSubjectKey(subject("id-MLDSA65-ECDSA-P256-SHA512", point("P-256", 0x1234567890abcdefn)));
    expect(fine.every((c) => c.ok)).toBe(true);
    expect(fine.map((c) => c.name)).toContain(COMPOSITE_KEY_CHECK.smallScalar);
    const ed = COMPOSITES.find((c) => c.trad.kind === "ed25519")!;
    const edChecks = checkSubjectKey({ spkiOid: ed.oid, spkiAlgorithm: decode(seq(oid(ed.oid))), publicKey: new Uint8Array(ed.mldsa.pkBytes + 32).fill(0) });
    expect(edChecks.map((c) => c.name)).not.toContain(COMPOSITE_KEY_CHECK.smallScalar);
  });

  it("is made only once the ECDSA part is a point: a broken point fails the key check, not this one", () => {
    const bad = point("P-384", 5n).slice(); bad[bad.length - 1] ^= 1;
    const checks = checkSubjectKey(subject("id-MLDSA65-ECDSA-P384-SHA512", bad));
    expect(checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([COMPOSITE_KEY_CHECK.key]);
  });
});

describe("the note on ECDSA P-256 CA keys (row 4.4h.84)", () => {
  it("names the composites that pair ML-DSA with P-256, and no other", async () => {
    const { ALGORITHMS, pairsWithP256 } = await import("./build");
    const named = ALGORITHMS.filter((a) => pairsWithP256(a.name)).map((a) => a.name);
    expect(named.length).toBeGreaterThan(0);
    expect(named.every((n) => /ECDSA-P256-/.test(n))).toBe(true);
    expect(ALGORITHMS.filter((a) => /ECDSA-P256-/.test(a.name)).map((a) => a.name)).toEqual(named);
    const { COMPOSITE_DEFAULT } = await import("./hierarchy");
    expect(COMPOSITE_DEFAULT.slice(0, 3).some(pairsWithP256)).toBe(false);
  });

  it("gives each of the four root programs' dated statements for its own program, Google's on private PKIs, and no more", () => {
    // Chrome: the Chrome Root Program's post (CCADB public group, 2026-12-04) blocks TLS server certificates that chain to
    // a root in the Chrome Root Store; Google's post, updated on 2026-12-11, adds that the change will not block P-256 root
    // or intermediate CAs in locally trusted private PKIs. Apple: Root Program Policy 2.1 (effective 2026-12-10), section
    // 1.7.1. Microsoft: the Trusted Root Program's announcement of 2026-12-04, which gives a "planned removal
    // implementation timeline". Mozilla: its post to dev-security-policy of 2026-12-11 ("Mozilla's PQ Transition and Intent
    // to Distrust P-256 CA Certificates for TLS in Firefox on March 15, 2027"), for publicly trusted chains, leaf
    // certificates with P-256 keys not affected. Each is given for its own program, dated; only Google says anything of
    // private PKIs, and the page makes no general claim that private PKIs are unaffected.
    const page = readFileSync(new URL("../../pages/CaLab.tsx", import.meta.url), "utf8").replace(/\s+/g, " ");
    const start = page.indexOf("A CA tier here pairs ML-DSA with ECDSA P-256");
    const end = page.indexOf("The default hierarchy&apos;s CAs use P-384.", start);
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const note = page.slice(start, end + "The default hierarchy&apos;s CAs use P-384.".length);
    expect(note).toContain("each for the CA certificates in its own program");
    expect(note).toContain("chain to a root in the Chrome Root Store");
    expect(note).toContain("Apple&apos;s Root Program Policy 2.1 (effective 10 December 2026)");
    expect(note).toContain("from 15 January 2027, and on 15 March 2027 Apple will block every CA certificate in its program");
    expect(note).toContain("Microsoft plans to remove trust in the ECDSA P-256 root certificates of its Trusted Root Program");
    expect(note).toContain("in Windows on 23 February 2027 and in Microsoft Edge on 15 March 2027 (Microsoft, 4 December 2026)");
    expect(note).toContain("On 15 March 2027 Firefox will stop accepting publicly trusted certificate chains that include a P-256"
      + " signature, and will no longer trust intermediate or root certificates with a P-256 key; leaf certificates with P-256"
      + " keys are not affected (Mozilla, 11 December 2026)");
    expect(note).toContain("Google&apos;s post, updated on 11 December 2026, says Chrome&apos;s change will not block P-256 root or"
      + " intermediate CAs in locally trusted private PKIs");
    expect(note).toContain("Apple&apos;s and Microsoft&apos;s statements name the certificates in their own programs only, and"
      + " Mozilla&apos;s publicly trusted chains only");
    expect(note).toContain("The hierarchies /ca makes are private");
    expect(note).toContain("so this is a note, not a check");
    expect(page).not.toMatch(/stop trusting CA keys using ECDSA P-256/);
    expect(note).not.toMatch(/private PKIs? (is|are) not affected|does not affect private|unaffected/i);
    expect(note).toContain("Four root programs have dated this");
    expect(note).not.toMatch(/Microsoft will remove trust/);
    expect(note).not.toMatch(/\b(Safari|other browsers?|every browser|all browsers)\b/i);
    expect(note.match(/\b(Firefox|Mozilla)\b/g)).toEqual(["Firefox", "Mozilla", "Mozilla"]);
    expect(note.match(/private PKI/g)).toHaveLength(1);
  });
});
