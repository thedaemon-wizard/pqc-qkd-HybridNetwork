/**
 * /ca's MTC certificates beside Chrome's Quantum-resistant Root Program Policy v1.0.0 (checklist row 4.4h.85): the
 * policy's ML-DSA AlgorithmIdentifier bytes are this code's encodings, and each row says where this run meets the
 * policy's certificate profiles and where /ca's model differs (a cosigner certificate without cRLSign, log entries
 * without extKeyUsage or certificatePolicies, cosigners other than ML-DSA-44, a composite site key).
 */
import { describe, expect, it } from "vitest";
import { p384 } from "@noble/curves/nist.js";
import { setByName } from "./build";
import { COMPOSITES } from "./composite";
import { bitString, hex, oid, seq } from "./der";
import { CQRP_ML_DSA_ALG_ID, cqrpProfile } from "./mtcCqrp";
import { newWorld } from "./mtcScenario";

function seeded(): (n: number) => Uint8Array {
  let k = 0;
  return (n) => Uint8Array.from({ length: n }, (_, i) => (k * 31 + i * 7 + 1) & 0xff).map((b, i) => (i === 0 ? (k++, b) : b));
}
const rows = (w: ReturnType<typeof newWorld>) => cqrpProfile(w.caCertificate, w.site[0].standalone);
const byRule = (r: ReturnType<typeof rows>, start: string) => r.find((x) => x.rule.startsWith(start))!;

describe("/ca's MTC certificates beside Chrome's CQRP v1.0.0", () => {
  it("the policy's AlgorithmIdentifier bytes are this code's encodings of the three ML-DSA sets", () => {
    for (const name of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
      expect(hex(seq(oid(setByName(name).oid)))).toBe(CQRP_ML_DSA_ALG_ID[name]);
    }
  });

  it("by default: an ML-DSA-44 cosigner and site key, keyUsage digitalSignature; it differs on cRLSign, extKeyUsage and certificatePolicies", () => {
    const r = rows(newWorld("caAndOne", seeded()));
    expect(r).toHaveLength(8);
    expect(r.filter((x) => !x.ok).map((x) => x.rule.split(/[ ,(]/).slice(0, 2).join(" "))).toEqual(["keyUsage critical", "extKeyUsage with", "certificatePolicies with"]);
    expect(byRule(r, "keyUsage critical, as").detail).toMatch(/asserting keyCertSign: MTC -09 section 5\.5 asks for keyCertSign, and the policy adds cRLSign/);
    expect(byRule(r, "an ML-DSA-44 key").detail).toBe("ML-DSA-44, those bytes");
  });

  it("with ML-DSA-65 cosigners the cosigner row differs, naming the set", () => {
    const r = rows(newWorld("caAndOne", seeded(), "ML-DSA-65"));
    expect(byRule(r, "an ML-DSA-44 key")).toMatchObject({ ok: false, detail: expect.stringMatching(/^ML-DSA-65 \(300b0609608648016503040312\): the policy allows only ML-DSA-44/) });
  });

  it("with a composite site key, as /ca's end entity has by default, the Subscriber key row differs", () => {
    const alg = COMPOSITES.find((c) => c.name === "id-MLDSA65-ECDSA-P384-SHA512")!;
    const point = p384.Point.BASE.multiply(0x1234567890n).toBytes(false);
    const spki = seq(seq(oid(alg.oid)), bitString(new Uint8Array([...new Uint8Array(alg.mldsa.pkBytes), ...point])));
    const r = rows(newWorld("caAndOne", seeded(), "ML-DSA-44", spki));
    expect(byRule(r, "an ML-DSA-44, -65 or -87 key")).toMatchObject({ ok: false, detail: expect.stringMatching(/a composite of RFC 10073 is in neither the policy nor the Baseline Requirements/) });
  });
});
