/**
 * wolfPKCS11 2.2.0 (wolfSSL/wolfPKCS11, GPL-3.0-or-later or wolfSSL Inc.'s commercial licence), a PKCS#11 3.2 module
 * whose ML-DSA and ML-KEM are wolfCrypt's, is the third software token /ca's model is held to (checklist row 4.4h.94),
 * beside Kryoptic (row 4.4h.42) and the second token (row 4.4h.50). It is built only in the CI job wolfssl, from the
 * archive of its release tag v2.2.0-stable with wolfSSL 5.9.4 linked into it (tools/wolfssl/build.sh), and loaded only
 * there; the same Python tool calls its C functions, reading the function list from wolfPKCS11's own pkcs11.h.
 *
 * Its source at that tag has, of PKCS#11 3.2's ML-DSA mechanisms, CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA and CKM_HASH_ML_DSA
 * (sections 6.67.4 to 6.67.6), not the HashML-DSA mechanisms with a fixed hash, CKM_HASH_ML_DSA_SHA512 among them; and of
 * ML-KEM's, CKM_ML_KEM_KEY_PAIR_GEN and CKM_ML_KEM (sections 6.68.4 and 6.68.5), with C_EncapsulateKey and
 * C_DecapsulateKey (sections 5.18.8 and 5.18.9). It is a token for /ca's signing and decapsulation steps alone: it backs
 * no key up, clones no partition and carries nothing over a QKD link.
 *
 * Asked as the other two tokens are, it refuses both key pairs, so nothing after them can be asked: the script's private
 * key template names CKA_ALLOWED_MECHANISMS, an attribute of every key (section 4.8.2, Table 26), its one mechanism
 * CKM_ML_DSA or CKM_ML_KEM (sections 6.67.5 and 6.68.5), and wolfPKCS11 2.2.0 takes no such attribute. Its
 * WP11_Object_SetAttr has no case for it, and the default's BAD_FUNC_ARG becomes C_GenerateKeyPair's
 * CKR_ATTRIBUTE_VALUE_INVALID, which section 4.1.1 keeps for an invalid value of a valid attribute; its
 * C_GetAttributeValue reads the attribute as unavailable. That run is pinned whole in AS_ASKED and AS_ASKED_KEM: each
 * step that needs a key gets the script's handle 0, which wolfPKCS11 refuses with CKR_OBJECT_HANDLE_INVALID (section
 * 5.1: 0 is never a valid handle).
 *
 * So the same steps are asked again of keys made without CKA_ALLOWED_MECHANISMS (the tool's "allowed": false), the
 * only change to the template. Then wolfPKCS11 gives the text's answer at 16 of the 19 ML-DSA steps and 10 of the 13
 * ML-KEM steps; the differences are pinned in DIFFERENCES and KEM_DIFFERENCES with their sections. At "other-mechanism"
 * it agrees for another reason than the model: its key allows any mechanism, but it has no CKM_HASH_ML_DSA_SHA512,
 * and section 5.1 lets CKR_MECHANISM_INVALID name an unknown mechanism. Its signatures verify outside it, its private
 * keys report what the model's do, and /ca's hierarchy and CMP exchange pass every check with its keys inside it.
 *
 * Runs only with LAB_PKCS11_MODULE (libwolfpkcs11.so) and LAB_PKCS11_HEADER (wolfPKCS11's pkcs11.h) set.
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

const REFUSED_TEMPLATE = "wolfPKCS11 2.2.0 takes no CKA_ALLOWED_MECHANISMS (section 4.8.2, Table 26), and answers "
  + "C_GenerateKeyPair (section 5.18.2) with CKR_ATTRIBUTE_VALUE_INVALID, which section 4.1.1 keeps for an invalid value of "
  + "a valid attribute";
const NO_KEY = "no key was made, and the script's handle 0 is refused with CKR_OBJECT_HANDLE_INVALID";

/** wolfPKCS11's answer to each ML-DSA step asked as the other tokens are asked: the key pairs refused, so no key after. */
const AS_ASKED: Partial<Record<StepId, { rv: string; handles?: number; why: string }>> = {
  "generate": { rv: "CKR_ATTRIBUTE_VALUE_INVALID", why: REFUSED_TEMPLATE },
  "generate-no-sign": { rv: "CKR_ATTRIBUTE_VALUE_INVALID", why: REFUSED_TEMPLATE },
  ...Object.fromEntries((["sign", "read-value", "read-seed", "make-extractable", "make-insensitive", "other-mechanism", "no-sign",
    "sign-logged-out", "sign-old-handle", "sign-new-handle"] as StepId[]).map((id) => [id, { rv: "CKR_OBJECT_HANDLE_INVALID", why: NO_KEY }])),
  "find": { rv: "CKR_OK", handles: 0, why: "no key was made, so there is none to find" },
};

/** The same for the ML-KEM steps. */
const AS_ASKED_KEM: Partial<Record<KemStepId, { rv: string; why: string }>> = {
  "kem-generate": { rv: "CKR_ATTRIBUTE_VALUE_INVALID", why: REFUSED_TEMPLATE },
  "kem-generate-no-decapsulate": { rv: "CKR_ATTRIBUTE_VALUE_INVALID", why: REFUSED_TEMPLATE },
  ...Object.fromEntries((["encapsulate", "read-encapsulated", "decapsulate", "read-decapsulated", "kem-read-value", "kem-read-seed",
    "changed-ciphertext", "short-ciphertext", "no-decapsulate", "kem-sign"] as KemStepId[]).map((id) => [id, { rv: "CKR_OBJECT_HANDLE_INVALID", why: NO_KEY }])),
};

/** Where wolfPKCS11's answer to an ML-DSA step, its keys made without CKA_ALLOWED_MECHANISMS, is not the text's, and why. */
const DIFFERENCES: Partial<Record<StepId, { rv: string; why: string }>> = {
  "read-seed": { rv: "CKR_ATTRIBUTE_TYPE_INVALID", why: "CKM_ML_DSA_KEY_PAIR_GEN contributes CKA_SEED to the new private key "
    + "(section 6.67.4), which C_GetAttributeValue then refuses as sensitive (section 5.7.5, case 1); wolfPKCS11 keeps no seed "
    + "for a key it generates and answers as for an attribute the key does not have (case 2)" },
  "sign-logged-out": { rv: "CKR_OBJECT_HANDLE_INVALID", why: "after C_Logout the private key's handle is invalid (section "
    + "5.6.10), and wolfPKCS11 refuses it, but with CKR_OBJECT_HANDLE_INVALID; C_SignInit's return values (section 5.13.1) "
    + "have CKR_KEY_HANDLE_INVALID" },
  "sign-old-handle": { rv: "CKR_OK", why: "a handle made invalid by C_Logout stays invalid after the user logs in again "
    + "(section 5.6.10); wolfPKCS11 hides the key while the user is logged out and signs with the old handle once the user "
    + "has logged in again" },
};

/** Where wolfPKCS11's answer to an ML-KEM step, its keys made without CKA_ALLOWED_MECHANISMS, is not the text's, and why. */
const KEM_DIFFERENCES: Partial<Record<KemStepId, { rv: string; why: string }>> = {
  "kem-read-seed": { rv: "CKR_ATTRIBUTE_TYPE_INVALID", why: "CKM_ML_KEM_KEY_PAIR_GEN contributes CKA_SEED to the new "
    + "private key (section 6.68.4), which C_GetAttributeValue refuses as sensitive (section 5.7.5, case 1); wolfPKCS11 keeps "
    + "no seed for a key it generates" },
  "short-ciphertext": { rv: "CKR_FUNCTION_FAILED", why: "a ciphertext one byte short of ML-KEM-768's 1088 is refused, but "
    + "with CKR_FUNCTION_FAILED, which section 5.1 defines as a failure whose reason the return value does not give, where "
    + "the model gives CKR_WRAPPED_KEY_LEN_RANGE, which C_DecapsulateKey's list (section 5.18.9) names" },
  "kem-sign": { rv: "CKR_KEY_FUNCTION_NOT_PERMITTED", why: "with no CKA_ALLOWED_MECHANISMS on the ML-KEM key, signing with it "
    + "under CKM_ML_DSA is both the wrong type of key for the mechanism and a function the key does not permit; section 5.1 "
    + "gives CKR_KEY_TYPE_INCONSISTENT the higher priority, and wolfPKCS11 checks CKA_SIGN first" },
};

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`pkcs11 wolfpkcs11/${label}/${n++}`), { dkLen: len });
}

describe.skipIf(!MODULE || !HEADER)("wolfPKCS11 2.2.0 and /ca's model of a PKCS#11 3.2 token", () => {
  it("asked as the other tokens are, refuses both ML-DSA key pairs for CKA_ALLOWED_MECHANISMS, and so every step needing a key", async () => {
    const wolf = new Pkcs11ProcessDriver(MODULE, HEADER);
    try {
      const k = await runTokenScript(wolf);
      expect(k.results.map((r) => [r.id, r.rv, r.handles]))
        .toEqual(TOKEN_STEPS.map((s) => [s.id, AS_ASKED[s.id]?.rv ?? s.expect, AS_ASKED[s.id] ? AS_ASKED[s.id]!.handles : s.handles]));
      expect([k.signatures, k.publicKey]).toEqual([[], undefined]);
    } finally {
      wolf.close();
    }
  }, 120_000);

  it("asked as the other tokens are, refuses both ML-KEM key pairs for the same attribute", async () => {
    const wolf = new Pkcs11ProcessDriver(MODULE, HEADER);
    try {
      const k = await runKemScript(wolf);
      expect(k.results.map((r) => [r.id, r.rv])).toEqual(KEM_STEPS.map((s) => [s.id, AS_ASKED_KEM[s.id]?.rv ?? s.expect]));
    } finally {
      wolf.close();
    }
  }, 120_000);

  it("its keys made without CKA_ALLOWED_MECHANISMS, answers each ML-DSA step as the model does but for three pinned differences", async () => {
    const wolf = new Pkcs11ProcessDriver(MODULE, HEADER, { allowedMechanisms: false });
    try {
      const k = await runTokenScript(wolf);
      const m = await runTokenScript(new ModelDriver(new Pkcs11Token(seeded("model"))));
      expect(k.results.map((r) => [r.id, r.rv, r.handles])).toEqual(TOKEN_STEPS.map((s) => [s.id, DIFFERENCES[s.id]?.rv ?? s.expect, s.handles]));
      // The model gives the standard's answer at the three steps where wolfPKCS11 does not.
      for (const id of Object.keys(DIFFERENCES) as StepId[]) {
        expect(m.results.find((r) => r.id === id)!.rv).toBe(TOKEN_STEPS.find((s) => s.id === id)!.expect);
      }
      // Three signatures (the old handle signs too) verify outside it under its public key; the private key reports what
      // the model's does.
      expect(k.publicKey).toHaveLength(ML_DSA_65.pkBytes);
      expect(k.signatures).toHaveLength(3);
      for (const s of k.signatures) expect(verifyMlDsa(ML_DSA_65, k.publicKey!, SIGNED_MESSAGE, s)).toBe(true);
      expect(k.kept).toEqual(m.kept);
    } finally {
      wolf.close();
    }
  }, 120_000);

  it("an issuing CA whose ML-DSA-65 key is in wolfPKCS11: the hierarchy passes every check /ca makes", async () => {
    const wolf = new Pkcs11ProcessDriver(MODULE, HEADER, { allowedMechanisms: false });
    try {
      const h = await hierarchyWithTokenCa(wolf, new Date(), seeded("hierarchy"));
      const at = new Date(h.madeAt.getTime() + 60_000);
      expect(checkPath(h, at).flatMap((r) => [...r.request, ...r.checks].filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}: ${c.detail}`))).toEqual([]);
      expect(h.tiers[2].cert!.spkiOid).toBe(ML_DSA_65.oid);
      expect(h.crl).toBeDefined();
    } finally {
      wolf.close();
    }
  }, 120_000);

  it("its keys made without CKA_ALLOWED_MECHANISMS, answers each ML-KEM step alike but for three; its two shared secrets are one", async () => {
    const wolf = new Pkcs11ProcessDriver(MODULE, HEADER, { allowedMechanisms: false });
    try {
      const k = await runKemScript(wolf);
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
      wolf.close();
    }
  }, 120_000);

  it("an end entity whose ML-KEM-768 key is in wolfPKCS11 gets its certificate by CMP's indirect method, every check passing", async () => {
    const wolf = new Pkcs11ProcessDriver(MODULE, HEADER, { allowedMechanisms: false });
    try {
      const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(), seeded("cmp hierarchy"));
      const run = await cmpWithTokenKey(wolf, h, "ML-KEM-768", seeded("cmp"), new Date(h.madeAt.getTime() + 60_000));
      expect(run.stop).toBeUndefined();
      expect(run.checks.filter((c) => !c.ok).map((c) => `${c.by} ${c.on}: ${c.name}: ${c.detail}`)).toEqual([]);
      expect(run.published).toBe(true);
    } finally {
      wolf.close();
    }
  }, 120_000);
});
