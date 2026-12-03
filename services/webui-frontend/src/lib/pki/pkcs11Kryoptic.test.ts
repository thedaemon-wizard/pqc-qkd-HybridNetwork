/**
 * Kryoptic 1.5.5 (latchset/kryoptic, Apache-2.0), a PKCS#11 3.2 software token built from submodules/kryoptic with its
 * post-quantum mechanisms, holds /ca's model to the same steps (the CI job enterprise-pki, checklist row 4.4h.42). The
 * Python tool tools/enterprise-pki/pkcs11_token.py calls Kryoptic's C functions; this file asks it, step by step, what
 * pkcs11Model.test.ts asks the model.
 *
 * Kryoptic gives the answer PKCS#11 3.2's text gives at every step but two, pinned in DIFFERENCES: after C_Logout the
 * standard makes the handles of private objects invalid, "even if a user is later logged back into the token" (section
 * 5.6.10), and lists CKR_KEY_HANDLE_INVALID among C_SignInit's return values (section 5.13.1); Kryoptic answers a
 * signature with the private key's old handle with CKR_GENERAL_ERROR while logged out, and signs with it once the user
 * has logged in again, C_FindObjects giving that same handle. Its signatures verify outside it, its private key
 * reports what the model's does, and /ca's hierarchy whose issuing CA signs through it passes every check /ca makes.
 *
 * The same for ML-KEM (checklist row 4.4h.45): Kryoptic answers the 13 ML-KEM steps as the text does, the shared secret it
 * encapsulates is the one it decapsulates, and an end entity whose ML-KEM-768 key is in Kryoptic gets its certificate
 * from /ca's issuing CA by CMP's indirect method, Kryoptic decapsulating the envelope's ciphertext.
 *
 * Runs only with LAB_PKCS11_MODULE (libkryoptic_pkcs11.so) and LAB_PKCS11_HEADER (the pkcs11.h it was built with) set.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { checkPath, makeMlDsaHierarchy } from "./hierarchy";
import { ML_DSA, verifyMlDsa } from "./mldsaKeys";
import { Pkcs11Token } from "./pkcs11Model";
import { Pkcs11ProcessDriver } from "./pkcs11ProcessDriver";
import {
  cmpWithTokenKey, hierarchyWithTokenCa, KEM_STEPS, ModelDriver, runKemScript, runTokenScript, SIGNED_MESSAGE, TOKEN_STEPS, type StepId,
} from "./pkcs11Script";
import { equalBytes } from "./der";

const MODULE = process.env.LAB_PKCS11_MODULE ?? "";
const HEADER = process.env.LAB_PKCS11_HEADER ?? "";
const ML_DSA_65 = ML_DSA["2.16.840.1.101.3.4.3.18"];

/** Where Kryoptic 1.5.5's answer is not the one PKCS#11 3.2's text gives, and why. */
const DIFFERENCES: Partial<Record<StepId, { rv: string; why: string }>> = {
  "sign-logged-out": { rv: "CKR_GENERAL_ERROR", why: "after C_Logout the private key's handle is invalid (section 5.6.10); "
    + "C_SignInit's return values include CKR_KEY_HANDLE_INVALID (section 5.13.1), and Kryoptic answers CKR_GENERAL_ERROR" },
  "sign-old-handle": { rv: "CKR_OK", why: "a handle made invalid by C_Logout stays invalid after the user logs in again "
    + "(section 5.6.10); Kryoptic signs with it, and C_FindObjects gives that same handle" },
};


function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`pkcs11 kryoptic/${label}/${n++}`), { dkLen: len });
}

describe.skipIf(!MODULE || !HEADER)("Kryoptic 1.5.5 and /ca's model of a PKCS#11 3.2 token", () => {
  it("answer each step alike, but for the two pinned differences from PKCS#11 3.2's text", async () => {
    const kryoptic = new Pkcs11ProcessDriver(MODULE, HEADER);
    try {
      const k = await runTokenScript(kryoptic);
      const m = await runTokenScript(new ModelDriver(new Pkcs11Token(seeded("model"))));
      const expected = TOKEN_STEPS.map((s) => [s.id, DIFFERENCES[s.id]?.rv ?? s.expect, s.handles]);
      expect(k.results.map((r) => [r.id, r.rv, r.handles])).toEqual(expected);
      // The model gives the standard's answer at the two steps where Kryoptic does not.
      for (const id of Object.keys(DIFFERENCES) as StepId[]) {
        expect(m.results.find((r) => r.id === id)!.rv).toBe(TOKEN_STEPS.find((s) => s.id === id)!.expect);
      }
      // Kryoptic's signatures (three: the one after logging in again among them) verify outside it under its public key,
      // and its private key reports what the model's does.
      expect(k.publicKey).toHaveLength(ML_DSA_65.pkBytes);
      expect(k.signatures).toHaveLength(3);
      for (const s of k.signatures) expect(verifyMlDsa(ML_DSA_65, k.publicKey!, SIGNED_MESSAGE, s)).toBe(true);
      expect(k.kept).toEqual(m.kept);
    } finally {
      kryoptic.close();
    }
  }, 120_000);

  it("an issuing CA whose ML-DSA-65 key is in Kryoptic: the hierarchy passes every check /ca makes", async () => {
    const kryoptic = new Pkcs11ProcessDriver(MODULE, HEADER);
    try {
      const h = await hierarchyWithTokenCa(kryoptic, new Date(), seeded("hierarchy"));
      const at = new Date(h.madeAt.getTime() + 60_000);
      expect(checkPath(h, at).flatMap((r) => [...r.request, ...r.checks].filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}: ${c.detail}`))).toEqual([]);
      expect(h.tiers[2].cert!.spkiOid).toBe(ML_DSA_65.oid);
      expect(h.crl).toBeDefined();
    } finally {
      kryoptic.close();
    }
  }, 120_000);

  it("answer each ML-KEM step alike, as PKCS#11 3.2's text does; Kryoptic's two shared secrets are one", async () => {
    const kryoptic = new Pkcs11ProcessDriver(MODULE, HEADER);
    try {
      const k = await runKemScript(kryoptic);
      const m = await runKemScript(new ModelDriver(new Pkcs11Token(seeded("kem model"))));
      expect(k.results.map((r) => [r.id, r.rv])).toEqual(KEM_STEPS.map((s) => [s.id, s.expect]));
      expect(m.results).toEqual(k.results);
      expect(k.ciphertext).toHaveLength(1088);
      expect(k.encapsulated).toHaveLength(32);
      expect(equalBytes(k.encapsulated!, k.decapsulated!)).toBe(true);
      expect(equalBytes(k.changed!, k.encapsulated!)).toBe(false);
      expect(k.newKey).toEqual(m.newKey);
      expect(k.kept).toEqual(m.kept);
    } finally {
      kryoptic.close();
    }
  }, 120_000);

  it("an end entity whose ML-KEM-768 key is in Kryoptic gets its certificate by CMP's indirect method, every check passing", async () => {
    const kryoptic = new Pkcs11ProcessDriver(MODULE, HEADER);
    try {
      const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(), seeded("cmp hierarchy"));
      const run = await cmpWithTokenKey(kryoptic, h, "ML-KEM-768", seeded("cmp"), new Date(h.madeAt.getTime() + 60_000));
      expect(run.stop).toBeUndefined();
      expect(run.checks.filter((c) => !c.ok).map((c) => `${c.by} ${c.on}: ${c.name}: ${c.detail}`)).toEqual([]);
      expect(run.published).toBe(true);
    } finally {
      kryoptic.close();
    }
  }, 120_000);
});

