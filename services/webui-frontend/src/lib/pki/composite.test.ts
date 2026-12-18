/**
 * Composite ML-DSA held to RFC 10073: the message representatives of Appendix D,
 * and for each of the 18 algorithms of Appendix E its two signatures, its
 * self-signed certificate, a new signature made with its private key, and each
 * half failing on its own when it is changed.
 */
import { describe, expect, it } from "vitest";
import { bitString, fromBase64, hex, octetString, seq } from "./der";
import {
  COMPOSITES, COMPOSITE_BY_NAME, ID_PKIX_ALG, messageRepresentative, readCompositePrivateKey, signComposite, split,
  verifyComposite, verifyTraditional,
} from "./composite";
import { ML_DSA } from "./mldsaKeys";
import { checkCertificate, readCertificate } from "./x509";
import { APPENDIX_E, M_PRIME_EXAMPLES } from "./vectors/rfc10073Appendices";

const fromHex = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
const M = fromBase64(APPENDIX_E.m);
const CTX = fromBase64(APPENDIX_E.ctx);
const COMPOSITE_CASES = APPENDIX_E.tests.filter((t) => COMPOSITE_BY_NAME[t.tcId]);
const PURE_CASES = APPENDIX_E.tests.filter((t) => !COMPOSITE_BY_NAME[t.tcId]);
const failed = (checks: { name: string; ok: boolean }[]) => checks.filter((c) => !c.ok).map((c) => c.name);

describe("the table of RFC 10073 section 6", () => {
  it("has its 18 algorithms, on arcs 37 to 54 of id-pkix alg, each with a COMPSIG- label", () => {
    expect(COMPOSITES).toHaveLength(18);
    expect(COMPOSITES.map((c) => c.oid)).toEqual(Array.from({ length: 18 }, (_, i) => `${ID_PKIX_ALG}.${37 + i}`));
    for (const c of COMPOSITES) expect(c.label).toMatch(/^COMPSIG-MLDSA(44|65|87)-/);
  });

  it("is exactly the set Appendix E has vectors for, besides ML-DSA alone", () => {
    expect(COMPOSITE_CASES.map((t) => t.tcId).sort()).toEqual(COMPOSITES.map((c) => c.name).sort());
    expect(PURE_CASES.map((t) => t.tcId)).toEqual(["id-ML-DSA-44", "id-ML-DSA-65", "id-ML-DSA-87"]);
  });
});

describe("Appendix D: the message representative M'", () => {
  it.each(M_PRIME_EXAMPLES.map((e) => [e.ctx ? "with a context" : "without a context", e] as const))("%s", (_w, e) => {
    expect(hex(messageRepresentative(COMPOSITE_BY_NAME[e.alg], fromHex(e.m), fromHex(e.ctx)))).toBe(e.mPrime);
  });
});

describe.each(COMPOSITE_CASES.map((t) => [t.tcId, t] as const))("Appendix E, %s", (name, t) => {
  const alg = COMPOSITE_BY_NAME[name];
  const pk = fromBase64(t.pk);
  const s = fromBase64(t.s);
  const sWithContext = fromBase64(t.sWithContext);

  it("verifies s over m, and sWithContext over m with the appendix's context", () => {
    expect(verifyComposite(alg, pk, M, s).ok).toBe(true);
    expect(verifyComposite(alg, pk, M, sWithContext, CTX).ok).toBe(true);
  });

  it("refuses each signature under the other's context", () => {
    expect(verifyComposite(alg, pk, M, s, CTX).ok).toBe(false);
    expect(verifyComposite(alg, pk, M, sWithContext).ok).toBe(false);
  });

  it("fails only the half that is changed", () => {
    const mldsaBroken = s.slice();
    mldsaBroken[10] ^= 0x01;
    expect(verifyComposite(alg, pk, M, mldsaBroken)).toMatchObject({ mldsa: false, traditional: true, ok: false });
    const tradBroken = s.slice();
    tradBroken[tradBroken.length - 3] ^= 0x01;
    expect(verifyComposite(alg, pk, M, tradBroken)).toMatchObject({ mldsa: true, traditional: false, ok: false });
  });

  it("takes the key as the concatenation alone: a SEQUENCE of its two halves does not verify (row 4.4h.110)", () => {
    // Section 5.1 defines the key as mldsaPK || tradPK in the subjectPublicKey BIT STRING. Bouncy Castle 1.87's KeyFactory
    // also read a SEQUENCE of the two as OCTET STRINGs or BIT STRINGs, a second SubjectPublicKeyInfo for one key; its
    // main reads only the concatenation (bcgit/bc-java commit 7b6d1e7783). /ca splits the bytes it is given at the
    // ML-DSA key's length, so neither SEQUENCE is the key.
    const [mldsaPk, tradPk] = split(pk, alg.mldsa.pkBytes)!;
    for (const form of [seq(octetString(mldsaPk), octetString(tradPk)), seq(bitString(mldsaPk), bitString(tradPk))]) {
      expect(verifyComposite(alg, form, M, s).ok).toBe(false);
    }
    expect(verifyComposite(alg, pk, M, s).ok).toBe(true);
  });

  it("has a traditional half that does not verify as a plain signature over m", () => {
    const [, tradPk] = split(pk, alg.mldsa.pkBytes)!;
    const [, tradSig] = split(s, alg.mldsa.sigBytes)!;
    expect(verifyTraditional(alg.trad, tradPk, M, tradSig)).toBe(false);
  });

  it("has a self-signed certificate that passes every check", () => {
    const cert = readCertificate(fromBase64(t.x5c));
    expect(cert.publicKey).toEqual(pk);
    const at = new Date(cert.notBefore.getTime() + 86_400_000);
    expect(failed(checkCertificate(cert, cert.publicKey, at))).toEqual([]);
  });

  it("signs anew with sk, and the new signature verifies with pk", async () => {
    const priv = await readCompositePrivateKey(alg, fromBase64(t.sk));
    const again = await signComposite(priv, M, CTX);
    expect(verifyComposite(alg, pk, M, again, CTX).ok).toBe(true);
  });
});

describe.each(PURE_CASES.map((t) => [t.tcId, t] as const))("Appendix E, %s alone", (name, t) => {
  const set = Object.values(ML_DSA).find((x) => `id-${x.name}` === name)!;
  const pk = fromBase64(t.pk);

  it("verifies s over m, and sWithContext over m with the context, as pure ML-DSA", () => {
    expect(set.impl.verify(fromBase64(t.s), M, pk)).toBe(true);
    expect(set.impl.verify(fromBase64(t.sWithContext), M, pk, { context: CTX })).toBe(true);
  });

  it("has a self-signed certificate the ML-DSA checks pass", () => {
    const cert = readCertificate(fromBase64(t.x5c));
    expect(failed(checkCertificate(cert, pk, new Date(cert.notBefore.getTime() + 86_400_000)))).toEqual([]);
  });
});
