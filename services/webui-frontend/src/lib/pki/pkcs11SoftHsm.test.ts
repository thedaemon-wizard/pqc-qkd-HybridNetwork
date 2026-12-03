/**
 * SoftHSMv2 (softhsm/SoftHSMv2, BSD-2-Clause), a PKCS#11 software token, built from submodules/softhsmv2 at its main
 * branch (no release yet has its PKCS#11 3.2 ML-DSA and ML-KEM) with those mechanisms and linked to OpenSSL 4.1.1, is
 * the second software token /ca's model is held to (the CI job enterprise-pki, checklist row 4.4h.50), beside Kryoptic
 * (pkcs11Kryoptic.test.ts). The same Python tool calls its C functions; this file asks it what the model is asked.
 *
 * It is a token for /ca's signing and decapsulation steps alone. It backs no key up, clones no partition and carries
 * nothing over a QKD link: the HSM backup use case of docs/threat-model.md section 7 is still not implemented.
 *
 * SoftHSMv2 gives the answer PKCS#11 3.2's text gives at every ML-DSA step but two and every ML-KEM step but one,
 * pinned in DIFFERENCES and KEM_DIFFERENCES. After C_Logout it keeps the private key's old handle invalid, even once the
 * user has logged in again, as section 5.6.10 asks (Kryoptic signs with it); but it names that with
 * CKR_OBJECT_HANDLE_INVALID, where C_SignInit's return values (section 5.13.1) have CKR_KEY_HANDLE_INVALID. And it
 * answers a ciphertext one byte short with CKR_GENERAL_ERROR, which section 5.1 defines as an unrecoverable error, where
 * the model, and Kryoptic, give CKR_WRAPPED_KEY_LEN_RANGE, which C_DecapsulateKey's list (section 5.18.9) names, though
 * section 5.1's definition of it still says only C_UnwrapKey returns it. Its signatures verify outside it, its keys report what the model's do, and /ca's
 * hierarchy and CMP exchange pass every check with its keys inside it.
 *
 * Runs only with LAB_PKCS11_MODULE (libsofthsm2.so) and LAB_PKCS11_HEADER (a PKCS#11 3.2 pkcs11.h in the OASIS form;
 * CI passes Kryoptic's, as SoftHSMv2's own header declares the function list with macros the tool does not read) set.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { equalBytes } from "./der";
import { checkPath, makeMlDsaHierarchy } from "./hierarchy";
import { ML_DSA, verifyMlDsa } from "./mldsaKeys";
import { Pkcs11Token } from "./pkcs11Model";
import { Pkcs11ProcessDriver } from "./pkcs11ProcessDriver";
import {
  cmpWithTokenKey, hierarchyWithTokenCa, KEM_STEPS, ModelDriver, runKemScript, runTokenScript, SIGNED_MESSAGE, TOKEN_STEPS,
  type KemStepId, type StepId,
} from "./pkcs11Script";

const MODULE = process.env.LAB_PKCS11_MODULE ?? "";
const HEADER = process.env.LAB_PKCS11_HEADER ?? "";
const ML_DSA_65 = ML_DSA["2.16.840.1.101.3.4.3.18"];

/** Where SoftHSMv2's answer to an ML-DSA step is not the one PKCS#11 3.2's text gives, and why. */
const DIFFERENCES: Partial<Record<StepId, { rv: string; why: string }>> = {
  "sign-logged-out": { rv: "CKR_OBJECT_HANDLE_INVALID", why: "after C_Logout the private key's handle is invalid (section "
    + "5.6.10), and SoftHSMv2 refuses it, but with CKR_OBJECT_HANDLE_INVALID; C_SignInit's return values (section "
    + "5.13.1) have CKR_KEY_HANDLE_INVALID" },
  "sign-old-handle": { rv: "CKR_OBJECT_HANDLE_INVALID", why: "the old handle stays invalid after the user logs in again, "
    + "as section 5.6.10 asks; the same code as above" },
};

/** Where SoftHSMv2's answer to an ML-KEM step is not the one PKCS#11 3.2's text gives, and why. */
const KEM_DIFFERENCES: Partial<Record<KemStepId, { rv: string; why: string }>> = {
  "short-ciphertext": { rv: "CKR_GENERAL_ERROR", why: "a ciphertext one byte short of ML-KEM-768's 1088 is refused, but "
    + "with CKR_GENERAL_ERROR, where the model, and Kryoptic, answer CKR_WRAPPED_KEY_LEN_RANGE" },
};

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`pkcs11 softhsm/${label}/${n++}`), { dkLen: len });
}

describe.skipIf(!MODULE || !HEADER)("SoftHSMv2 (main) and /ca's model of a PKCS#11 3.2 token", () => {
  it("answer each step alike, but for the two pinned differences from PKCS#11 3.2's text", async () => {
    const softhsm = new Pkcs11ProcessDriver(MODULE, HEADER);
    try {
      const k = await runTokenScript(softhsm);
      const m = await runTokenScript(new ModelDriver(new Pkcs11Token(seeded("model"))));
      const expected = TOKEN_STEPS.map((s) => [s.id, DIFFERENCES[s.id]?.rv ?? s.expect, s.handles]);
      expect(k.results.map((r) => [r.id, r.rv, r.handles])).toEqual(expected);
      // The model gives the standard's answer at the two steps where SoftHSMv2 does not.
      for (const id of Object.keys(DIFFERENCES) as StepId[]) {
        expect(m.results.find((r) => r.id === id)!.rv).toBe(TOKEN_STEPS.find((s) => s.id === id)!.expect);
      }
      // SoftHSMv2's two signatures (the old handle signs nothing) verify outside it under its public key, and its
      // private key reports what the model's does.
      expect(k.publicKey).toHaveLength(ML_DSA_65.pkBytes);
      expect(k.signatures).toHaveLength(2);
      for (const s of k.signatures) expect(verifyMlDsa(ML_DSA_65, k.publicKey!, SIGNED_MESSAGE, s)).toBe(true);
      expect(k.kept).toEqual(m.kept);
    } finally {
      softhsm.close();
    }
  }, 120_000);

  it("an issuing CA whose ML-DSA-65 key is in SoftHSMv2: the hierarchy passes every check /ca makes", async () => {
    const softhsm = new Pkcs11ProcessDriver(MODULE, HEADER);
    try {
      const h = await hierarchyWithTokenCa(softhsm, new Date(), seeded("hierarchy"));
      const at = new Date(h.madeAt.getTime() + 60_000);
      expect(checkPath(h, at).flatMap((r) => [...r.request, ...r.checks].filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}: ${c.detail}`))).toEqual([]);
      expect(h.tiers[2].cert!.spkiOid).toBe(ML_DSA_65.oid);
      expect(h.crl).toBeDefined();
    } finally {
      softhsm.close();
    }
  }, 120_000);

  it("answer each ML-KEM step alike, but for the one pinned difference; SoftHSMv2's two shared secrets are one", async () => {
    const softhsm = new Pkcs11ProcessDriver(MODULE, HEADER);
    try {
      const k = await runKemScript(softhsm);
      const m = await runKemScript(new ModelDriver(new Pkcs11Token(seeded("kem model"))));
      expect(k.results.map((r) => [r.id, r.rv])).toEqual(KEM_STEPS.map((s) => [s.id, KEM_DIFFERENCES[s.id]?.rv ?? s.expect]));
      expect(m.results.map((r) => [r.id, r.rv])).toEqual(KEM_STEPS.map((s) => [s.id, s.expect]));
      expect(k.ciphertext).toHaveLength(1088);
      expect(k.encapsulated).toHaveLength(32);
      expect(equalBytes(k.encapsulated!, k.decapsulated!)).toBe(true);
      expect(equalBytes(k.changed!, k.encapsulated!)).toBe(false);
      expect(k.newKey).toEqual(m.newKey);
      expect(k.kept).toEqual(m.kept);
    } finally {
      softhsm.close();
    }
  }, 120_000);

  it("an end entity whose ML-KEM-768 key is in SoftHSMv2 gets its certificate by CMP's indirect method, every check passing", async () => {
    const softhsm = new Pkcs11ProcessDriver(MODULE, HEADER);
    try {
      const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(), seeded("cmp hierarchy"));
      const run = await cmpWithTokenKey(softhsm, h, "ML-KEM-768", seeded("cmp"), new Date(h.madeAt.getTime() + 60_000));
      expect(run.stop).toBeUndefined();
      expect(run.checks.filter((c) => !c.ok).map((c) => `${c.by} ${c.on}: ${c.name}: ${c.detail}`)).toEqual([]);
      expect(run.published).toBe(true);
    } finally {
      softhsm.close();
    }
  }, 120_000);
});
