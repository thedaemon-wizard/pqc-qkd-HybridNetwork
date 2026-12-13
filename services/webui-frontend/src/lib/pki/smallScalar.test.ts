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

describe("the note on Chrome's ECDSA P-256 CA keys (row 4.4h.84)", () => {
  it("names the composites that pair ML-DSA with P-256, and no other", async () => {
    const { ALGORITHMS, pairsWithP256 } = await import("./build");
    const named = ALGORITHMS.filter((a) => pairsWithP256(a.name)).map((a) => a.name);
    expect(named.length).toBeGreaterThan(0);
    expect(named.every((n) => /ECDSA-P256-/.test(n))).toBe(true);
    expect(ALGORITHMS.filter((a) => /ECDSA-P256-/.test(a.name)).map((a) => a.name)).toEqual(named);
    const { COMPOSITE_DEFAULT } = await import("./hierarchy");
    expect(COMPOSITE_DEFAULT.slice(0, 3).some(pairsWithP256)).toBe(false);
  });

  it("says the rule is for chains to the Chrome Root Store, gives Google's dated statement on private PKIs, and says no more", () => {
    // The Chrome Root Program's post (CCADB public group, 2026-12-04) blocks TLS server certificates that chain to a
    // root in the Chrome Root Store. Google's post, updated on 2026-12-11, adds that the change will not block P-256 root
    // or intermediate CAs in locally trusted private PKIs; the page gives that as Google's, dated, and no wider: nothing
    // of other browsers or software, and no general claim that private PKIs are unaffected.
    const page = readFileSync(new URL("../../pages/CaLab.tsx", import.meta.url), "utf8").replace(/\s+/g, " ");
    const start = page.indexOf("A CA tier here pairs ML-DSA with ECDSA P-256");
    const end = page.indexOf("The default hierarchy&apos;s CAs use P-384.", start);
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const note = page.slice(start, end + "The default hierarchy&apos;s CAs use P-384.".length);
    expect(note).toContain("chain to a root in the Chrome Root Store");
    expect(note).toContain("Google&apos;s post, updated on 11 December 2026, says the change will not block P-256 root or"
      + " intermediate CAs in locally trusted private PKIs.");
    expect(note).toContain("The hierarchies /ca makes are private");
    expect(note).toContain("so this is a note, not a check");
    expect(page).not.toMatch(/stop trusting CA keys using ECDSA P-256/);
    expect(note).not.toMatch(/private PKIs? (is|are) not affected|does not affect private|unaffected/i);
    expect(note).not.toMatch(/\b(Edge|Microsoft|Firefox|Mozilla|Safari|Apple|other browsers?|every browser|all browsers)\b/i);
    expect(note.match(/private PKI/g)).toHaveLength(1);
  });
});
