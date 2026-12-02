/**
 * /ca's model of a PKCS#11 3.2 token (checklist row 4.4h.41): each step of the shared list gets the answer PKCS#11 3.2's
 * text gives, its signatures verify outside the token under the public key it gave, its private key reports how it was
 * kept, and a hierarchy whose issuing CA signs through it passes every check /ca makes. The same steps against
 * Kryoptic are in pkcs11Kryoptic.test.ts.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { equalBytes } from "./der";
import { runCmp } from "./cmp";
import { checkPath, makeMlDsaHierarchy } from "./hierarchy";
import { ML_DSA, verifyMlDsa } from "./mldsaKeys";
import { ML_KEM_BY_NAME } from "./mlkemKeys";
import { Pkcs11Token } from "./pkcs11Model";
import {
  cmpWithTokenKey, hierarchyWithTokenCa, KEM_STEPS, KEY_ID, ModelDriver, runKemScript, runTokenScript, SIGNED_MESSAGE, TOKEN_STEPS, USER_PIN,
} from "./pkcs11Script";
import { readCertificate } from "./x509";
import { checkCertificate } from "./x509";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`pkcs11/${label}/${n++}`), { dkLen: len });
}
const ML_DSA_65 = ML_DSA["2.16.840.1.101.3.4.3.18"];
const AT = new Date(Date.UTC(2026, 11, 3, 12));

describe("the model of a PKCS#11 3.2 token", () => {
  it("answers each step as PKCS#11 3.2's text does", async () => {
    const { results } = await runTokenScript(new ModelDriver(new Pkcs11Token(seeded("steps"))));
    expect(results.map((r) => [r.id, r.rv, r.handles])).toEqual(TOKEN_STEPS.map((s) => [s.id, s.expect, s.handles]));
  });

  it("signs what verifies outside the token under the public key it gave, and keeps the private key as it was made", async () => {
    const run = await runTokenScript(new ModelDriver(new Pkcs11Token(seeded("signatures"))));
    expect(run.publicKey).toHaveLength(ML_DSA_65.pkBytes);
    // "sign" and "sign-new-handle" succeed; the two refused signatures give none.
    expect(run.signatures).toHaveLength(2);
    for (const s of run.signatures) expect(verifyMlDsa(ML_DSA_65, run.publicKey!, SIGNED_MESSAGE, s)).toBe(true);
    expect(run.kept).toEqual({ CKA_SENSITIVE: true, CKA_EXTRACTABLE: false, CKA_ALWAYS_SENSITIVE: true, CKA_NEVER_EXTRACTABLE: true,
      CKA_LOCAL: true, CKA_SIGN: true, CKA_PRIVATE: true, CKA_TOKEN: true });
  });

  it("records each call with its return value, the PINs left out", () => {
    const token = new Pkcs11Token(seeded("calls"));
    const d = new ModelDriver(token);
    return d.init("so", USER_PIN, "Lab issuing CA (simulated)").then(() => {
      expect(token.calls.map((c) => [c.fn, c.rv])).toEqual([["C_Initialize", "CKR_OK"], ["C_InitToken", "CKR_OK"], ["C_OpenSession", "CKR_OK"],
        ["C_Login", "CKR_OK"], ["C_InitPIN", "CKR_OK"], ["C_Logout", "CKR_OK"], ["C_Login", "CKR_OK"]]);
      expect(token.calls.map((c) => c.args).join(" ")).not.toContain(USER_PIN);
    });
  });

  it("refuses what the standard refuses outside the shared steps", () => {
    const token = new Pkcs11Token(seeded("more"));
    expect(token.C_OpenSession()).toBe("CKR_CRYPTOKI_NOT_INITIALIZED");
    expect(token.C_Initialize()).toBe("CKR_OK");
    expect(token.C_Initialize()).toBe("CKR_CRYPTOKI_ALREADY_INITIALIZED");
    expect(token.C_InitToken("so", "t")).toBe("CKR_OK");
    expect(token.C_OpenSession()).toBe("CKR_OK");
    expect(token.C_Login("CKU_USER", USER_PIN)).toBe("CKR_USER_PIN_NOT_INITIALIZED");
    expect(token.C_InitPIN(USER_PIN)).toBe("CKR_USER_NOT_LOGGED_IN");
    expect(token.C_Login("CKU_SO", "so")).toBe("CKR_OK");
    expect(token.C_GenerateKeyPair("ML-DSA-65", KEY_ID).rv).toBe("CKR_USER_NOT_LOGGED_IN");
    expect(token.C_InitPIN(USER_PIN)).toBe("CKR_OK");
    expect(token.C_Logout()).toBe("CKR_OK");
    expect(token.C_Logout()).toBe("CKR_USER_NOT_LOGGED_IN");
    expect(token.C_Login("CKU_USER", USER_PIN)).toBe("CKR_OK");
    const g = token.C_GenerateKeyPair("ML-DSA-65", KEY_ID);
    expect(token.C_Sign(SIGNED_MESSAGE).rv).toBe("CKR_OPERATION_NOT_INITIALIZED");
    expect(token.C_SignInit(g.publicHandle!, "CKM_ML_DSA")).toBe("CKR_KEY_TYPE_INCONSISTENT");
    expect(token.C_SignInit(g.privateHandle!, "CKM_ML_DSA")).toBe("CKR_OK");
    expect(token.C_SignInit(g.privateHandle!, "CKM_ML_DSA")).toBe("CKR_OPERATION_ACTIVE");
    expect(token.C_Sign(SIGNED_MESSAGE).rv).toBe("CKR_OK");
    // The public key's value and parameter set can be read; the token's own attributes cannot be set.
    expect(equalBytes(token.C_GetAttributeValue(g.publicHandle!, "CKA_VALUE").value as Uint8Array, new Uint8Array(0))).toBe(false);
    expect(token.C_GetAttributeValue(g.publicHandle!, "CKA_PARAMETER_SET").value).toBe(2);
    expect(token.C_SetAttributeValue(g.privateHandle!, "CKA_NEVER_EXTRACTABLE", false)).toBe("CKR_ATTRIBUTE_READ_ONLY");
    // CKA_SENSITIVE may stay TRUE and CKA_EXTRACTABLE FALSE: the standard forbids only the other way.
    expect(token.C_SetAttributeValue(g.privateHandle!, "CKA_SENSITIVE", true)).toBe("CKR_OK");
    expect(token.C_SetAttributeValue(g.privateHandle!, "CKA_EXTRACTABLE", false)).toBe("CKR_OK");
    expect(token.C_GetAttributeValue(9999, "CKA_VALUE").rv).toBe("CKR_OBJECT_HANDLE_INVALID");
  });
});

describe("an issuing CA whose ML-DSA-65 key is in the model token", () => {
  it("signs its request, the end entity's certificate and the CRL, and the hierarchy passes every check /ca makes", async () => {
    const token = new Pkcs11Token(seeded("ca token"));
    const h = await hierarchyWithTokenCa(new ModelDriver(token), AT, seeded("ca hierarchy"));
    const at = new Date(h.madeAt.getTime() + 60_000);
    expect(checkPath(h, at).flatMap((r) => [...r.request, ...r.checks].filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}`))).toEqual([]);
    const [, , issuing, ee] = h.tiers;
    // The issuing CA's certificate holds the key the token made, and the token's signature on the end entity's
    // certificate verifies under it.
    expect(issuing.cert!.spkiOid).toBe(ML_DSA_65.oid);
    expect(checkCertificate(ee.cert!, issuing.cert!.publicKey, at).filter((c) => !c.ok)).toEqual([]);
    // Every signature made with the issuing CA's key went through C_SignInit and C_Sign: the request, the end entity's
    // certificate and the CRL.
    expect(token.calls.filter((c) => c.fn === "C_Sign" && c.rv === "CKR_OK")).toHaveLength(3);
    expect(token.calls.every((c) => c.rv === "CKR_OK")).toBe(true);
  });
});

describe("ML-KEM in the model token (checklist row 4.4h.44)", () => {
  it("answers each ML-KEM step as PKCS#11 3.2's text does; the two shared secrets are one, the changed ciphertext's another", async () => {
    const run = await runKemScript(new ModelDriver(new Pkcs11Token(seeded("kem steps"))));
    expect(run.results.map((r) => [r.id, r.rv])).toEqual(KEM_STEPS.map((s) => [s.id, s.expect]));
    expect(run.ciphertext).toHaveLength(1088);
    expect(run.encapsulated).toHaveLength(32);
    expect(equalBytes(run.encapsulated!, run.decapsulated!)).toBe(true);
    expect(run.changed).toHaveLength(32);
    expect(equalBytes(run.changed!, run.encapsulated!)).toBe(false);
    // The new key's attributes as sections 5.18.8 and 5.18.9 set them, the template asking it extractable and not sensitive.
    expect(run.newKey).toEqual({ CKA_EXTRACTABLE: true, CKA_SENSITIVE: false, CKA_ALWAYS_SENSITIVE: false, CKA_NEVER_EXTRACTABLE: false,
      CKA_LOCAL: false });
    expect(run.kept).toEqual({ CKA_SENSITIVE: true, CKA_EXTRACTABLE: false, CKA_ALWAYS_SENSITIVE: true, CKA_NEVER_EXTRACTABLE: true,
      CKA_LOCAL: true, CKA_DECAPSULATE: true, CKA_PRIVATE: true, CKA_TOKEN: true });
  });

  it("an end entity whose ML-KEM-768 key is in the token gets its certificate by CMP's indirect method, every check passing", async () => {
    const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("cmp hierarchy"));
    const token = new Pkcs11Token(seeded("cmp token"));
    const run = await cmpWithTokenKey(new ModelDriver(token), h, "ML-KEM-768", seeded("cmp"), new Date(h.madeAt.getTime() + 60_000));
    expect(run.stop).toBeUndefined();
    expect(run.checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([]);
    expect(run.published).toBe(true);
    // The certificate it opened holds the key the token made, and the token decapsulated once, the key never leaving it.
    const publicKey = token.calls.find((c) => c.fn === "C_GenerateKeyPair") && readCertificate(run.certificate!).publicKey;
    expect(publicKey).toHaveLength(1184);
    expect(token.calls.filter((c) => c.fn === "C_DecapsulateKey").map((c) => c.rv)).toEqual(["CKR_OK"]);
    expect(token.calls.some((c) => c.fn === "C_GetAttributeValue" && c.args.endsWith("CKA_VALUE") && c.rv === "CKR_ATTRIBUTE_SENSITIVE")).toBe(false);
  });

  it("with a token key that may not decapsulate, the end entity gets no shared secret and no certificate", async () => {
    const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("cmp hierarchy 2"));
    const token = new Pkcs11Token(seeded("cmp token 2"));
    const d = new ModelDriver(token);
    await d.init("so", USER_PIN, "t");
    const g = await d.generate("ML-KEM-768", "end entity", false);
    await expect(runCmp(h, ML_KEM_BY_NAME["ML-KEM-768"], seeded("cmp 2"), new Date(h.madeAt.getTime() + 60_000), undefined,
      { kemKey: { publicKey: g.publicKey!, decapsulate: async (ct) => {
        const r = await d.decapsulate(g.privateHandle!, ct);
        if (r.rv !== "CKR_OK") throw new Error(`the token did not decapsulate: ${r.rv}`);
        return new Uint8Array(32);
      } } })).rejects.toThrow("the token did not decapsulate: CKR_KEY_FUNCTION_NOT_PERMITTED");
  });
});
