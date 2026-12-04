/**
 * The requests /ca's key-in-a-token model is held to, one list for two tokens: the model (`pkcs11Model.ts`) in the tab
 * and its unit tests, and Kryoptic 1.5.5 in the CI job enterprise-pki (`pkcs11Kryoptic.test.ts`, through
 * `tools/enterprise-pki/pkcs11_token.py`). Each step names the request and the answer PKCS#11 3.2's text gives; the
 * two tokens must agree step by step, except where a pinned difference says why not (checklist rows 4.4h.41, 4.4h.42).
 *
 * Then the issuing CA of /ca's hierarchy with its key in the token: the token signs the issuing CA's request, the end
 * entity's certificate and the CRL, and the hierarchy passes /ca's checks as one whose keys are all in the tab does.
 */
import { algorithm, keyIdentifier, name, party, type Party, type SetName } from "./build";
import { COMMON_NAME, hierarchyOf, type Hierarchy } from "./hierarchy";
import { mlDsaSet } from "./mldsaKeys";
import { runCmp, type CmpRun, type CmpTamperId } from "./cmp";
import { ML_KEM_BY_NAME, type MlKemSetName } from "./mlkemKeys";
import {
  KEM_KEPT_ATTRIBUTES, KEPT_ATTRIBUTES, NEW_KEY_ATTRIBUTES, Pkcs11Token, type AttributeName, type AttributeValue, type MechanismName,
  type ObjectClass, type Rv,
} from "./pkcs11Model";

/** What a test asks of a token, the same way of either: the model here, Kryoptic through the Python tool. */
export interface TokenDriver {
  /** C_Initialize, C_InitToken, C_OpenSession, the security officer's C_Login, C_InitPIN, C_Logout and the user's C_Login. */
  init(soPin: string, pin: string, label: string): Promise<Rv | string>;
  /** A key pair; `use` is CKA_SIGN for ML-DSA, CKA_DECAPSULATE for ML-KEM. */
  generate(set: SetName | MlKemSetName, id: string, use: boolean): Promise<{ rv: Rv | string; publicHandle?: number; privateHandle?: number;
    publicKey?: Uint8Array; kept?: Partial<Record<AttributeName, boolean>> }>;
  find(cls: ObjectClass, id: string): Promise<{ rv: Rv | string; handles: number[] }>;
  /** C_SignInit and, when it succeeds, C_Sign: the first return value that is not CKR_OK, or the signature. */
  sign(handle: number, mechanism: MechanismName, data: Uint8Array): Promise<{ rv: Rv | string; signature?: Uint8Array }>;
  get(handle: number, attr: AttributeName): Promise<{ rv: Rv | string; value?: Uint8Array | boolean | number }>;
  /** C_EncapsulateKey with CKM_ML_KEM: the ciphertext and the shared secret's handle. */
  encapsulate(handle: number): Promise<{ rv: Rv | string; ciphertext?: Uint8Array; handle?: number }>;
  /** C_DecapsulateKey with CKM_ML_KEM: the shared secret's handle. */
  decapsulate(handle: number, ciphertext: Uint8Array): Promise<{ rv: Rv | string; handle?: number }>;
  set(handle: number, attr: AttributeName, value: AttributeValue): Promise<Rv | string>;
  login(pin: string): Promise<Rv | string>;
  logout(): Promise<Rv | string>;
}

/** The model as a driver. */
export class ModelDriver implements TokenDriver {
  constructor(readonly token: Pkcs11Token) {}
  async init(soPin: string, pin: string, label: string) {
    for (const rv of [this.token.C_Initialize(), this.token.C_InitToken(soPin, label), this.token.C_OpenSession(),
      this.token.C_Login("CKU_SO", soPin), this.token.C_InitPIN(pin), this.token.C_Logout()]) {
      if (rv !== "CKR_OK") return rv;
    }
    return this.token.C_Login("CKU_USER", pin);
  }
  async generate(set: SetName | MlKemSetName, id: string, use: boolean) {
    const kem = set.startsWith("ML-KEM");
    const g = this.token.C_GenerateKeyPair(set, id, kem ? { decapsulate: use } : { sign: use });
    if (g.rv !== "CKR_OK") return { rv: g.rv };
    const publicKey = this.token.C_GetAttributeValue(g.publicHandle!, "CKA_VALUE").value as Uint8Array;
    const kept = Object.fromEntries((kem ? KEM_KEPT_ATTRIBUTES : KEPT_ATTRIBUTES)
      .map((a) => [a, this.token.C_GetAttributeValue(g.privateHandle!, a).value as boolean]));
    return { rv: g.rv, publicHandle: g.publicHandle, privateHandle: g.privateHandle, publicKey, kept };
  }
  async find(cls: ObjectClass, id: string) {
    return this.token.C_FindObjects(cls, id);
  }
  async sign(handle: number, mechanism: MechanismName, data: Uint8Array) {
    const rv = this.token.C_SignInit(handle, mechanism);
    return rv === "CKR_OK" ? this.token.C_Sign(data) : { rv };
  }
  async get(handle: number, attr: AttributeName) {
    const r = this.token.C_GetAttributeValue(handle, attr);
    const v = r.value;
    return { rv: r.rv, ...(v instanceof Uint8Array || typeof v === "boolean" || typeof v === "number" ? { value: v } : {}) };
  }
  async encapsulate(handle: number) {
    const r = this.token.C_EncapsulateKey(handle);
    return { rv: r.rv, ...(r.ciphertext ? { ciphertext: r.ciphertext, handle: r.secretHandle } : {}) };
  }
  async decapsulate(handle: number, ciphertext: Uint8Array) {
    const r = this.token.C_DecapsulateKey(handle, ciphertext);
    return { rv: r.rv, ...(r.secretHandle !== undefined ? { handle: r.secretHandle } : {}) };
  }
  async set(handle: number, attr: AttributeName, value: AttributeValue) {
    return this.token.C_SetAttributeValue(handle, attr, value);
  }
  async login(pin: string) {
    return this.token.C_Login("CKU_USER", pin);
  }
  async logout() {
    return this.token.C_Logout();
  }
}

export const SO_PIN = "lab-so-pin";
export const USER_PIN = "lab-user-pin";
export const KEY_ID = "issuing";
const MESSAGE = new TextEncoder().encode("a TBSCertificate stands here");

export type StepId =
  | "init" | "generate" | "generate-no-sign" | "sign" | "read-value" | "read-seed" | "make-extractable" | "make-insensitive"
  | "other-mechanism" | "no-sign" | "login-again" | "logout" | "sign-logged-out" | "find-logged-out" | "wrong-pin" | "login"
  | "sign-old-handle" | "find" | "sign-new-handle";

/** The steps, in order, each with the answer PKCS#11 3.2's text gives (and, for a find, how many handles). */
export const TOKEN_STEPS: readonly { id: StepId; label: string; expect: Rv; handles?: number }[] = [
  { id: "init", label: "a new token, the user's PIN set by the security officer, the user logged in", expect: "CKR_OK" },
  { id: "generate", label: "an ML-DSA-65 key pair made in the token, the private key sensitive and not extractable", expect: "CKR_OK" },
  { id: "generate-no-sign", label: "an ML-DSA-44 key pair whose private key may not sign (CKA_SIGN FALSE)", expect: "CKR_OK" },
  { id: "sign", label: "sign with CKM_ML_DSA", expect: "CKR_OK" },
  { id: "read-value", label: "read the private key's CKA_VALUE", expect: "CKR_ATTRIBUTE_SENSITIVE" },
  { id: "read-seed", label: "read the private key's CKA_SEED", expect: "CKR_ATTRIBUTE_SENSITIVE" },
  { id: "make-extractable", label: "set the private key's CKA_EXTRACTABLE to TRUE", expect: "CKR_ATTRIBUTE_READ_ONLY" },
  { id: "make-insensitive", label: "set the private key's CKA_SENSITIVE to FALSE", expect: "CKR_ATTRIBUTE_READ_ONLY" },
  { id: "other-mechanism", label: "sign with CKM_HASH_ML_DSA_SHA512, which CKA_ALLOWED_MECHANISMS leaves out", expect: "CKR_MECHANISM_INVALID" },
  { id: "no-sign", label: "sign with the key whose CKA_SIGN is FALSE", expect: "CKR_KEY_FUNCTION_NOT_PERMITTED" },
  { id: "login-again", label: "log in while logged in", expect: "CKR_USER_ALREADY_LOGGED_IN" },
  { id: "logout", label: "log out", expect: "CKR_OK" },
  { id: "sign-logged-out", label: "sign with the private key's handle after logging out", expect: "CKR_KEY_HANDLE_INVALID" },
  { id: "find-logged-out", label: "look for the private key while logged out", expect: "CKR_OK", handles: 0 },
  { id: "wrong-pin", label: "log in with a wrong PIN", expect: "CKR_PIN_INCORRECT" },
  { id: "login", label: "log in", expect: "CKR_OK" },
  { id: "sign-old-handle", label: "sign with the handle from before logging out", expect: "CKR_KEY_HANDLE_INVALID" },
  { id: "find", label: "look for the private key again", expect: "CKR_OK", handles: 1 },
  { id: "sign-new-handle", label: "sign with the handle C_FindObjects gave", expect: "CKR_OK" },
];

export interface StepResult {
  id: StepId;
  rv: Rv | string;
  handles?: number;
}

/** The token's answer to each step, and the key it made and what it signed, for checking outside the token. */
export async function runTokenScript(d: TokenDriver): Promise<{ results: StepResult[]; publicKey?: Uint8Array;
  kept?: Partial<Record<AttributeName, boolean>>; signatures: Uint8Array[] }> {
  const results: StepResult[] = [];
  const signatures: Uint8Array[] = [];
  const note = (id: StepId, rv: Rv | string, handles?: number) => results.push({ id, rv, ...(handles === undefined ? {} : { handles }) });
  const signed = (id: StepId, s: { rv: Rv | string; signature?: Uint8Array }) => {
    if (s.signature) signatures.push(s.signature);
    note(id, s.rv);
  };
  note("init", await d.init(SO_PIN, USER_PIN, "Lab issuing CA (simulated)"));
  const g = await d.generate("ML-DSA-65", KEY_ID, true);
  note("generate", g.rv);
  const n = await d.generate("ML-DSA-44", "no-sign", false);
  note("generate-no-sign", n.rv);
  const h = g.privateHandle ?? 0;
  signed("sign", await d.sign(h, "CKM_ML_DSA", MESSAGE));
  note("read-value", (await d.get(h, "CKA_VALUE")).rv);
  note("read-seed", (await d.get(h, "CKA_SEED")).rv);
  note("make-extractable", await d.set(h, "CKA_EXTRACTABLE", true));
  note("make-insensitive", await d.set(h, "CKA_SENSITIVE", false));
  note("other-mechanism", (await d.sign(h, "CKM_HASH_ML_DSA_SHA512", MESSAGE)).rv);
  note("no-sign", (await d.sign(n.privateHandle ?? 0, "CKM_ML_DSA", MESSAGE)).rv);
  note("login-again", await d.login(USER_PIN));
  note("logout", await d.logout());
  signed("sign-logged-out", await d.sign(h, "CKM_ML_DSA", MESSAGE));
  const lost = await d.find("CKO_PRIVATE_KEY", KEY_ID);
  note("find-logged-out", lost.rv, lost.handles.length);
  note("wrong-pin", await d.login("not-the-pin"));
  note("login", await d.login(USER_PIN));
  signed("sign-old-handle", await d.sign(h, "CKM_ML_DSA", MESSAGE));
  const found = await d.find("CKO_PRIVATE_KEY", KEY_ID);
  note("find", found.rv, found.handles.length);
  signed("sign-new-handle", await d.sign(found.handles[0] ?? 0, "CKM_ML_DSA", MESSAGE));
  return { results, signatures, ...(g.publicKey ? { publicKey: g.publicKey } : {}), ...(g.kept ? { kept: g.kept } : {}) };
}

/** The message every step signs, for verifying the signatures outside the token. */
export const SIGNED_MESSAGE = MESSAGE;

/** A key holder whose ML-DSA key is in a token: its signatures are the token's (C_SignInit and C_Sign with CKM_ML_DSA). */
export function tokenParty(set: SetName, publicKey: Uint8Array, commonName: string,
  sign: (tbs: Uint8Array) => Promise<Uint8Array>): Party {
  if (publicKey.length !== mlDsaSet(algorithm(set).oid).pkBytes) throw new Error(`${publicKey.length} bytes is not an ${set} public key`);
  return { alg: algorithm(set), publicKey, name: name(commonName), keyId: keyIdentifier(publicKey), sign };
}

/**
 * /ca's hierarchy with the issuing CA's ML-DSA-65 key made in the token: the root (ML-DSA-87), the intermediate
 * (ML-DSA-65) and the end entity (ML-DSA-44) in the tab, as on the page, the issuing CA signing through the token.
 */
export async function hierarchyWithTokenCa(d: TokenDriver, at: Date, random: (n: number) => Uint8Array<ArrayBuffer>): Promise<Hierarchy> {
  return (await tokenCa(d, at, random)).hierarchy;
}

/** The same, with the private key's handle and what C_GetAttributeValue says of how the key is kept. */
export async function tokenCa(d: TokenDriver, at: Date, random: (n: number) => Uint8Array<ArrayBuffer>): Promise<{ hierarchy: Hierarchy;
  handle: number; kept: Partial<Record<AttributeName, boolean>> }> {
  const rv = await d.init(SO_PIN, USER_PIN, "Lab issuing CA (simulated)");
  if (rv !== "CKR_OK") throw new Error(`the token was not made ready: ${rv}`);
  const g = await d.generate("ML-DSA-65", KEY_ID, true);
  if (g.rv !== "CKR_OK" || g.privateHandle === undefined || g.publicKey === undefined) throw new Error(`no key pair in the token: ${g.rv}`);
  const handle = g.privateHandle;
  const issuing = tokenParty("ML-DSA-65", g.publicKey, COMMON_NAME["issuing"], async (tbs) => {
    const s = await d.sign(handle, "CKM_ML_DSA", tbs);
    if (s.rv !== "CKR_OK" || !s.signature) throw new Error(`the token did not sign: ${s.rv}`);
    return s.signature;
  });
  const parties = [await party("ML-DSA-87", COMMON_NAME["root"], random), await party("ML-DSA-65", COMMON_NAME["intermediate"], random),
    issuing, await party("ML-DSA-44", COMMON_NAME["end entity"], random)];
  return { hierarchy: await hierarchyOf(parties, at, random), handle, kept: g.kept ?? {} };
}

/**
 * The page's ways of asking the token for what it must refuse, once the hierarchy is made: each is one more request
 * (two for the PIN, after logging out), and the token must answer with the return value PKCS#11 3.2's text gives.
 */
export const TOKEN_BREAKS = [
  { id: "read-value", label: "Read the private key's value", expect: "CKR_ATTRIBUTE_SENSITIVE",
    why: "a sensitive or unextractable key's CKA_VALUE cannot be revealed (section 4.2, footnote 7)" },
  { id: "make-extractable", label: "Make the private key extractable", expect: "CKR_ATTRIBUTE_READ_ONLY",
    why: "CKA_EXTRACTABLE cannot be changed once it is FALSE (section 4.2, footnote 12)" },
  { id: "other-mechanism", label: "Sign with HashML-DSA and SHA-512", expect: "CKR_MECHANISM_INVALID",
    why: "the key's CKA_ALLOWED_MECHANISMS names CKM_ML_DSA alone" },
  { id: "no-sign", label: "Sign with a key that may not sign", expect: "CKR_KEY_FUNCTION_NOT_PERMITTED",
    why: "that key's CKA_SIGN is FALSE (section 5.13.1)" },
  { id: "wrong-pin", label: "Log out and log in with a wrong PIN", expect: "CKR_PIN_INCORRECT",
    why: "the PIN is not the user's (section 5.6.8)" },
  { id: "sign-logged-out", label: "Log out, then sign with the key's handle", expect: "CKR_KEY_HANDLE_INVALID",
    why: "C_Logout makes the handles of private objects invalid (section 5.6.10); Kryoptic 1.5.5 answers CKR_GENERAL_ERROR here, pinned in CI" },
] as const;
export type TokenBreakId = (typeof TOKEN_BREAKS)[number]["id"];

/** The answer to the break `id`, asked of the model token whose issuing CA's private key is `handle`. */
export async function breakToken(d: ModelDriver, handle: number, id: TokenBreakId): Promise<Rv | string> {
  switch (id) {
    case "read-value": return (await d.get(handle, "CKA_VALUE")).rv;
    case "make-extractable": return d.set(handle, "CKA_EXTRACTABLE", true);
    case "other-mechanism": return (await d.sign(handle, "CKM_HASH_ML_DSA_SHA512", MESSAGE)).rv;
    case "no-sign": {
      const n = await d.generate("ML-DSA-44", "no-sign", false);
      return (await d.sign(n.privateHandle ?? 0, "CKM_ML_DSA", MESSAGE)).rv;
    }
    case "wrong-pin": {
      await d.logout();
      return d.login("not-the-pin");
    }
    case "sign-logged-out": {
      await d.logout();
      return (await d.sign(handle, "CKM_ML_DSA", MESSAGE)).rv;
    }
  }
}

// --- ML-KEM in the token: the end entity's key for CMP's indirect method -----------------------------------------------

export type KemStepId =
  | "kem-init" | "kem-generate" | "kem-generate-no-decapsulate" | "encapsulate" | "read-encapsulated" | "decapsulate"
  | "read-decapsulated" | "kem-read-value" | "kem-read-seed" | "changed-ciphertext" | "short-ciphertext" | "no-decapsulate"
  | "kem-sign";

/**
 * The ML-KEM steps, each with the answer PKCS#11 3.2's text gives (sections 5.18.8, 5.18.9 and 6.68). Left out: the
 * steps whose answer the text leaves open, such as a public key given to C_DecapsulateKey, where its list of return
 * values names an unwrapping key's.
 */
export const KEM_STEPS: readonly { id: KemStepId; label: string; expect: Rv }[] = [
  { id: "kem-init", label: "a new token, the user's PIN set by the security officer, the user logged in", expect: "CKR_OK" },
  { id: "kem-generate", label: "an ML-KEM-768 key pair made in the token, the private key sensitive and not extractable", expect: "CKR_OK" },
  { id: "kem-generate-no-decapsulate", label: "an ML-KEM-512 key pair whose private key may not decapsulate (CKA_DECAPSULATE FALSE)", expect: "CKR_OK" },
  { id: "encapsulate", label: "C_EncapsulateKey to the ML-KEM-768 public key", expect: "CKR_OK" },
  { id: "read-encapsulated", label: "read the encapsulated secret's CKA_VALUE", expect: "CKR_OK" },
  { id: "decapsulate", label: "C_DecapsulateKey of that ciphertext with the private key", expect: "CKR_OK" },
  { id: "read-decapsulated", label: "read the decapsulated secret's CKA_VALUE", expect: "CKR_OK" },
  { id: "kem-read-value", label: "read the private key's CKA_VALUE", expect: "CKR_ATTRIBUTE_SENSITIVE" },
  { id: "kem-read-seed", label: "read the private key's CKA_SEED", expect: "CKR_ATTRIBUTE_SENSITIVE" },
  { id: "changed-ciphertext", label: "decapsulate the ciphertext with one bit changed: ML-KEM rejects implicitly", expect: "CKR_OK" },
  { id: "short-ciphertext", label: "decapsulate the ciphertext one byte short", expect: "CKR_WRAPPED_KEY_LEN_RANGE" },
  { id: "no-decapsulate", label: "decapsulate with the key whose CKA_DECAPSULATE is FALSE", expect: "CKR_KEY_FUNCTION_NOT_PERMITTED" },
  { id: "kem-sign", label: "sign with the ML-KEM private key, which allows CKM_ML_KEM alone", expect: "CKR_MECHANISM_INVALID" },
];

/**
 * The token's answer to each ML-KEM step, the two shared secrets and the one from the changed ciphertext, how the
 * private key is kept and what the new key's attributes are, for checking outside the token.
 */
export async function runKemScript(d: TokenDriver): Promise<{ results: { id: KemStepId; rv: Rv | string }[]; publicKey?: Uint8Array;
  encapsulated?: Uint8Array; decapsulated?: Uint8Array; changed?: Uint8Array; kept?: Partial<Record<AttributeName, boolean>>;
  newKey: Partial<Record<AttributeName, boolean>>; ciphertext?: Uint8Array }> {
  const results: { id: KemStepId; rv: Rv | string }[] = [];
  const note = (id: KemStepId, rv: Rv | string) => results.push({ id, rv });
  const bytes = (v: unknown) => (v instanceof Uint8Array ? v : undefined);
  note("kem-init", await d.init(SO_PIN, USER_PIN, "Lab end entity (simulated)"));
  const g = await d.generate("ML-KEM-768", "end entity", true);
  note("kem-generate", g.rv);
  const n = await d.generate("ML-KEM-512", "no-decapsulate", false);
  note("kem-generate-no-decapsulate", n.rv);
  const e = await d.encapsulate(g.publicHandle ?? 0);
  note("encapsulate", e.rv);
  const ev = await d.get(e.handle ?? 0, "CKA_VALUE");
  note("read-encapsulated", ev.rv);
  const ct = e.ciphertext ?? new Uint8Array(0);
  const dd = await d.decapsulate(g.privateHandle ?? 0, ct);
  note("decapsulate", dd.rv);
  const dv = await d.get(dd.handle ?? 0, "CKA_VALUE");
  note("read-decapsulated", dv.rv);
  const newKey: Partial<Record<AttributeName, boolean>> = {};
  for (const a of NEW_KEY_ATTRIBUTES) {
    const r = await d.get(dd.handle ?? 0, a);
    if (typeof r.value === "boolean") newKey[a] = r.value;
  }
  note("kem-read-value", (await d.get(g.privateHandle ?? 0, "CKA_VALUE")).rv);
  note("kem-read-seed", (await d.get(g.privateHandle ?? 0, "CKA_SEED")).rv);
  const changedCt = Uint8Array.from(ct);
  if (changedCt.length) changedCt[0] ^= 1;
  const c = await d.decapsulate(g.privateHandle ?? 0, changedCt);
  note("changed-ciphertext", c.rv);
  const cv = c.handle !== undefined ? await d.get(c.handle, "CKA_VALUE") : { rv: c.rv };
  note("short-ciphertext", (await d.decapsulate(g.privateHandle ?? 0, ct.subarray(0, Math.max(0, ct.length - 1)))).rv);
  note("no-decapsulate", (await d.decapsulate(n.privateHandle ?? 0, ct)).rv);
  note("kem-sign", (await d.sign(g.privateHandle ?? 0, "CKM_ML_DSA", MESSAGE)).rv);
  return { results, newKey, ...(g.publicKey ? { publicKey: g.publicKey } : {}), ...(g.kept ? { kept: g.kept } : {}),
    ...(e.ciphertext ? { ciphertext: e.ciphertext } : {}), ...(bytes(ev.value) ? { encapsulated: bytes(ev.value) } : {}),
    ...(bytes(dv.value) ? { decapsulated: bytes(dv.value) } : {}), ...("value" in cv && bytes(cv.value) ? { changed: bytes(cv.value) } : {}) };
}

/**
 * /ca's CMP exchange by the indirect method (RFC 9810) with the end entity's ML-KEM key made in the token: the token
 * gives the encapsulation key for the request, and decapsulates the certificate's envelope when it comes back; the end
 * entity reads the shared secret (C_GetAttributeValue on the new secret key) and takes the steps that follow. `tamper`
 * breaks the exchange as the page's CMP section does.
 */
export async function cmpWithTokenKey(d: TokenDriver, h: Hierarchy, setName: MlKemSetName, random: (n: number) => Uint8Array,
  at: Date, tamper?: CmpTamperId): Promise<CmpRun> {
  const rv = await d.init(SO_PIN, USER_PIN, "Lab end entity (simulated)");
  if (rv !== "CKR_OK") throw new Error(`the token was not made ready: ${rv}`);
  const g = await d.generate(setName, "end entity", true);
  if (g.rv !== "CKR_OK" || g.privateHandle === undefined || g.publicKey === undefined) throw new Error(`no key pair in the token: ${g.rv}`);
  const handle = g.privateHandle;
  return runCmp(h, ML_KEM_BY_NAME[setName], random, at, tamper, { kemKey: { publicKey: g.publicKey, decapsulate: async (kemct) => {
    const r = await d.decapsulate(handle, kemct);
    if (r.rv !== "CKR_OK" || r.handle === undefined) throw new Error(`the token did not decapsulate: ${r.rv}`);
    const v = await d.get(r.handle, "CKA_VALUE");
    if (!(v.value instanceof Uint8Array)) throw new Error(`the shared secret could not be read: ${v.rv}`);
    return v.value;
  } } });
}
