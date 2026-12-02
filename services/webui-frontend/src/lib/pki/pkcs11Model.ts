/**
 * A model of a PKCS#11 3.2 token (OASIS Standard, 3 June 2026) that holds ML-DSA keys, for /ca's issuing CA whose key is
 * kept in a token rather than in the tab (checklist rows 4.4h.41 and 4.4h.42). One slot, one token and one read-write
 * session, which is what a CA's signing needs: C_InitToken with the security officer's PIN, C_InitPIN for the user,
 * C_Login, a key pair made inside the token with CKM_ML_DSA_KEY_PAIR_GEN, and C_SignInit and C_Sign with CKM_ML_DSA.
 * The private key is made sensitive and not extractable, with CKM_ML_DSA the one mechanism it allows.
 *
 * To each request the model answers what the standard's text says a token answers, by name (CKR_...), and records the
 * call (`calls`). The CI job enterprise-pki holds it to Kryoptic 1.5.5, a PKCS#11 3.2 software token, request by request
 * (`pkcs11Kryoptic.test.ts`), and pins the two answers where Kryoptic differs from the text: after C_Logout the standard
 * makes the handles of private objects invalid, "even if a user is later logged back into the token" (section
 * 5.6.10, C_Logout).
 *
 * A model, not a token: its keys are in the tab's memory like the rest of /ca's. It shows what an application can and
 * cannot do with a key held behind the PKCS#11 interface, not where any key is stored; no QKD key and no ETSI GS QKD
 * interface is involved.
 */
import { mlDsaSet, type MlDsaSet } from "./mldsaKeys";
import { ML_KEM_BY_NAME, type MlKemSet, type MlKemSetName } from "./mlkemKeys";
import { setByName, type SetName } from "./build";

/** The return values the model can give (PKCS#11 3.2 section 5.1), by name. */
export type Rv =
  | "CKR_OK" | "CKR_ATTRIBUTE_READ_ONLY" | "CKR_ATTRIBUTE_SENSITIVE" | "CKR_ATTRIBUTE_TYPE_INVALID"
  | "CKR_CRYPTOKI_ALREADY_INITIALIZED" | "CKR_CRYPTOKI_NOT_INITIALIZED" | "CKR_KEY_FUNCTION_NOT_PERMITTED"
  | "CKR_KEY_HANDLE_INVALID" | "CKR_KEY_TYPE_INCONSISTENT" | "CKR_MECHANISM_INVALID" | "CKR_OBJECT_HANDLE_INVALID"
  | "CKR_OPERATION_ACTIVE" | "CKR_OPERATION_NOT_INITIALIZED" | "CKR_PIN_INCORRECT" | "CKR_SESSION_HANDLE_INVALID"
  | "CKR_USER_ALREADY_LOGGED_IN" | "CKR_USER_NOT_LOGGED_IN" | "CKR_USER_PIN_NOT_INITIALIZED" | "CKR_TOKEN_NOT_RECOGNIZED"
  | "CKR_WRAPPED_KEY_LEN_RANGE" | "CKR_UNWRAPPING_KEY_HANDLE_INVALID" | "CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT";

/** The mechanisms the model knows, with their PKCS#11 3.2 values (pkcs11.h). */
export const MECHANISM = { CKM_ML_DSA_KEY_PAIR_GEN: 0x1c, CKM_ML_DSA: 0x1d, CKM_HASH_ML_DSA_SHA512: 0x26,
  CKM_ML_KEM_KEY_PAIR_GEN: 0x0f, CKM_ML_KEM: 0x17 } as const;
export type MechanismName = keyof typeof MECHANISM;
const SIGNING: readonly MechanismName[] = ["CKM_ML_DSA", "CKM_HASH_ML_DSA_SHA512"];

/** The parameter sets of CKA_PARAMETER_SET for ML-DSA keys (CKP_ML_DSA_44 = 1, 65 = 2, 87 = 3). */
export const PARAMETER_SET: Record<SetName, number> = { "ML-DSA-44": 1, "ML-DSA-65": 2, "ML-DSA-87": 3 };
/** The same for ML-KEM keys (CKP_ML_KEM_512 = 1, 768 = 2, 1024 = 3). */
export const KEM_PARAMETER_SET: Record<MlKemSetName, number> = { "ML-KEM-512": 1, "ML-KEM-768": 2, "ML-KEM-1024": 3 };

export type ObjectClass = "CKO_PUBLIC_KEY" | "CKO_PRIVATE_KEY" | "CKO_SECRET_KEY";
export type AttributeName =
  | "CKA_CLASS" | "CKA_TOKEN" | "CKA_PRIVATE" | "CKA_LABEL" | "CKA_ID" | "CKA_VALUE" | "CKA_SEED" | "CKA_KEY_TYPE"
  | "CKA_PARAMETER_SET" | "CKA_SENSITIVE" | "CKA_EXTRACTABLE" | "CKA_ALWAYS_SENSITIVE" | "CKA_NEVER_EXTRACTABLE"
  | "CKA_LOCAL" | "CKA_SIGN" | "CKA_VERIFY" | "CKA_ALLOWED_MECHANISMS" | "CKA_ENCAPSULATE" | "CKA_DECAPSULATE" | "CKA_VALUE_LEN";
export type AttributeValue = boolean | number | string | Uint8Array | readonly MechanismName[];

/** The attributes of a private key that report how it has been kept (PKCS#11 3.2 section 4.10, private key objects). */
export const KEPT_ATTRIBUTES: readonly AttributeName[] = ["CKA_SENSITIVE", "CKA_EXTRACTABLE", "CKA_ALWAYS_SENSITIVE",
  "CKA_NEVER_EXTRACTABLE", "CKA_LOCAL", "CKA_SIGN", "CKA_PRIVATE", "CKA_TOKEN"];
/** The same for an ML-KEM private key, whose use is CKA_DECAPSULATE. */
export const KEM_KEPT_ATTRIBUTES: readonly AttributeName[] = KEPT_ATTRIBUTES.map((a) => (a === "CKA_SIGN" ? "CKA_DECAPSULATE" : a));
/** The attributes C_EncapsulateKey and C_DecapsulateKey set on the new key, whatever the template (sections 5.18.8, 5.18.9). */
export const NEW_KEY_ATTRIBUTES: readonly AttributeName[] = ["CKA_EXTRACTABLE", "CKA_SENSITIVE", "CKA_ALWAYS_SENSITIVE",
  "CKA_NEVER_EXTRACTABLE", "CKA_LOCAL"];

/**
 * Attributes a C_SetAttributeValue may not change: those the token sets (the class, the key type and parameter set,
 * the key's value and seed, and ALWAYS_SENSITIVE, NEVER_EXTRACTABLE and LOCAL), and, by footnotes 11 and 12 of section
 * 4.2, CKA_SENSITIVE once TRUE and CKA_EXTRACTABLE once FALSE.
 */
const SET_BY_THE_TOKEN: readonly AttributeName[] = ["CKA_CLASS", "CKA_KEY_TYPE", "CKA_PARAMETER_SET", "CKA_VALUE", "CKA_SEED",
  "CKA_VALUE_LEN", "CKA_ALWAYS_SENSITIVE", "CKA_NEVER_EXTRACTABLE", "CKA_LOCAL"];

interface TokenObject {
  readonly attrs: Map<AttributeName, AttributeValue>;
  readonly alg: { kind: "ml-dsa"; set: MlDsaSet } | { kind: "ml-kem"; set: MlKemSet } | { kind: "secret" };
}

/**
 * The template /ca gives C_EncapsulateKey and C_DecapsulateKey for the shared secret: a generic secret the application
 * may read, as its CMP then derives the key-encryption key from it (section 6.68.5: the mechanism gives CKA_VALUE, the
 * template the rest). Extractable and not sensitive, so C_GetAttributeValue reveals CKA_VALUE.
 */
const SHARED_SECRET: [AttributeName, AttributeValue][] = [["CKA_CLASS", "CKO_SECRET_KEY"], ["CKA_KEY_TYPE", "CKK_GENERIC_SECRET"],
  ["CKA_TOKEN", false], ["CKA_PRIVATE", true], ["CKA_EXTRACTABLE", true], ["CKA_SENSITIVE", false]];

/** One call to the token, as /ca shows it: the function, what it was asked, and the return value. */
export interface Pkcs11Call { fn: string; args: string; rv: Rv }

export type UserType = "CKU_SO" | "CKU_USER";

export class Pkcs11Token {
  readonly calls: Pkcs11Call[] = [];
  private initialized = false;
  private soPin?: string;
  private userPin?: string;
  private session = 0;
  private user?: UserType;
  private readonly objects: TokenObject[] = [];
  /** Live handles. C_Logout takes away those of private objects for good; C_FindObjects hands out new ones. */
  private readonly handles = new Map<number, TokenObject>();
  private nextHandle = 1;
  private operation?: { key: TokenObject; mechanism: MechanismName };

  constructor(private readonly random: (n: number) => Uint8Array) {}

  private log(fn: string, args: string, rv: Rv): Rv {
    this.calls.push({ fn, args, rv });
    return rv;
  }

  private handleOf(o: TokenObject): number {
    const h = this.nextHandle++;
    this.handles.set(h, o);
    return h;
  }

  /** Whether the session can see `o`: a private object only while the user is logged in (section 4.4). */
  private visible(o: TokenObject): boolean {
    return o.attrs.get("CKA_PRIVATE") !== true || this.user === "CKU_USER";
  }

  C_Initialize(): Rv {
    if (this.initialized) return this.log("C_Initialize", "NULL", "CKR_CRYPTOKI_ALREADY_INITIALIZED");
    this.initialized = true;
    return this.log("C_Initialize", "NULL", "CKR_OK");
  }

  /** A fresh token: the security officer's PIN set, no user PIN yet, no objects. */
  C_InitToken(soPin: string, label: string): Rv {
    const args = `slot 1, SO PIN, label "${label}"`;
    if (!this.initialized) return this.log("C_InitToken", args, "CKR_CRYPTOKI_NOT_INITIALIZED");
    this.soPin = soPin;
    this.userPin = undefined;
    this.objects.length = 0;
    this.handles.clear();
    return this.log("C_InitToken", args, "CKR_OK");
  }

  C_OpenSession(): Rv {
    const args = "slot 1, CKF_SERIAL_SESSION | CKF_RW_SESSION";
    if (!this.initialized) return this.log("C_OpenSession", args, "CKR_CRYPTOKI_NOT_INITIALIZED");
    if (this.soPin === undefined) return this.log("C_OpenSession", args, "CKR_TOKEN_NOT_RECOGNIZED");
    this.session = 1;
    return this.log("C_OpenSession", args, "CKR_OK");
  }

  C_Login(user: UserType, pin: string): Rv {
    const args = user;
    if (!this.session) return this.log("C_Login", args, "CKR_SESSION_HANDLE_INVALID");
    if (this.user) return this.log("C_Login", args, "CKR_USER_ALREADY_LOGGED_IN");
    const expected = user === "CKU_SO" ? this.soPin : this.userPin;
    if (user === "CKU_USER" && expected === undefined) return this.log("C_Login", args, "CKR_USER_PIN_NOT_INITIALIZED");
    if (pin !== expected) return this.log("C_Login", args, "CKR_PIN_INCORRECT");
    this.user = user;
    return this.log("C_Login", args, "CKR_OK");
  }

  /** The security officer sets the user's PIN (section 5.5.8, C_InitPIN). */
  C_InitPIN(pin: string): Rv {
    if (this.user !== "CKU_SO") return this.log("C_InitPIN", "user PIN", "CKR_USER_NOT_LOGGED_IN");
    this.userPin = pin;
    return this.log("C_InitPIN", "user PIN", "CKR_OK");
  }

  /**
   * Section 5.6.10, C_Logout: "any of the application's handles to private objects become invalid (even if a user is
   * later logged back into the token, those handles remain invalid)". An operation under way ends with it.
   */
  C_Logout(): Rv {
    if (!this.user) return this.log("C_Logout", "", "CKR_USER_NOT_LOGGED_IN");
    this.user = undefined;
    for (const [h, o] of [...this.handles]) if (o.attrs.get("CKA_PRIVATE") === true) this.handles.delete(h);
    this.operation = undefined;
    return this.log("C_Logout", "", "CKR_OK");
  }

  /**
   * CKM_ML_DSA_KEY_PAIR_GEN (section 6.67.4) or CKM_ML_KEM_KEY_PAIR_GEN (section 6.68.4) inside the token: the public
   * key's CKA_VALUE is the encoded public key of FIPS 204 or FIPS 203; the private key keeps its seed (CKA_SEED, 32
   * bytes for ML-DSA, 64 for ML-KEM's d and z) and the expanded key (CKA_VALUE), sensitive and not extractable, so
   * ALWAYS_SENSITIVE and NEVER_EXTRACTABLE hold, and CKA_LOCAL is TRUE since it was made here. Its one allowed mechanism
   * is CKM_ML_DSA or CKM_ML_KEM; its use, CKA_SIGN or CKA_DECAPSULATE, is TRUE unless asked otherwise.
   */
  C_GenerateKeyPair(setName: SetName | MlKemSetName, id: string, opts: { sign?: boolean; decapsulate?: boolean } = {}):
    { rv: Rv; publicHandle?: number; privateHandle?: number } {
    const kem = setName.startsWith("ML-KEM");
    const args = `${kem ? "CKM_ML_KEM_KEY_PAIR_GEN" : "CKM_ML_DSA_KEY_PAIR_GEN"}, CKA_PARAMETER_SET ${setName}, CKA_ID "${id}"`;
    if (!this.session) return { rv: this.log("C_GenerateKeyPair", args, "CKR_SESSION_HANDLE_INVALID") };
    if (this.user !== "CKU_USER") return { rv: this.log("C_GenerateKeyPair", args, "CKR_USER_NOT_LOGGED_IN") };
    let alg: TokenObject["alg"];
    let seed: Uint8Array;
    let keys: { publicKey: Uint8Array; secretKey: Uint8Array };
    if (kem) {
      const set = ML_KEM_BY_NAME[setName as MlKemSetName];
      seed = this.random(64);
      keys = set.impl.keygen(seed);
      alg = { kind: "ml-kem", set };
    } else {
      const set = setByName(setName as SetName);
      seed = this.random(32);
      keys = set.impl.keygen(seed);
      alg = { kind: "ml-dsa", set };
    }
    const common: [AttributeName, AttributeValue][] = [["CKA_TOKEN", true], ["CKA_ID", id], ["CKA_LABEL", id],
      ["CKA_KEY_TYPE", kem ? "CKK_ML_KEM" : "CKK_ML_DSA"],
      ["CKA_PARAMETER_SET", kem ? KEM_PARAMETER_SET[setName as MlKemSetName] : PARAMETER_SET[setName as SetName]], ["CKA_LOCAL", true]];
    const pub: TokenObject = { alg, attrs: new Map<AttributeName, AttributeValue>([["CKA_CLASS", "CKO_PUBLIC_KEY"], ...common,
      ["CKA_PRIVATE", false], [kem ? "CKA_ENCAPSULATE" : "CKA_VERIFY", true], ["CKA_VALUE", keys.publicKey]]) };
    const priv: TokenObject = { alg, attrs: new Map<AttributeName, AttributeValue>([["CKA_CLASS", "CKO_PRIVATE_KEY"], ...common,
      ["CKA_PRIVATE", true], ["CKA_SENSITIVE", true], ["CKA_EXTRACTABLE", false], ["CKA_ALWAYS_SENSITIVE", true],
      ["CKA_NEVER_EXTRACTABLE", true], kem ? ["CKA_DECAPSULATE", opts.decapsulate ?? true] : ["CKA_SIGN", opts.sign ?? true],
      ["CKA_ALLOWED_MECHANISMS", [kem ? "CKM_ML_KEM" : "CKM_ML_DSA"]], ["CKA_VALUE", keys.secretKey], ["CKA_SEED", seed]]) };
    this.objects.push(pub, priv);
    const publicHandle = this.handleOf(pub);
    const privateHandle = this.handleOf(priv);
    return { rv: this.log("C_GenerateKeyPair", args, "CKR_OK"), publicHandle, privateHandle };
  }

  /** The secret key C_EncapsulateKey and C_DecapsulateKey make (sections 5.18.8, 5.18.9), from the template and the rules. */
  private sharedSecret(value: Uint8Array): number {
    const o: TokenObject = { alg: { kind: "secret" }, attrs: new Map<AttributeName, AttributeValue>([...SHARED_SECRET,
      ["CKA_VALUE", value], ["CKA_VALUE_LEN", value.length], ["CKA_ALWAYS_SENSITIVE", false], ["CKA_NEVER_EXTRACTABLE", false],
      ["CKA_LOCAL", false]]) };
    this.objects.push(o);
    return this.handleOf(o);
  }

  /**
   * Section 5.18.8, C_EncapsulateKey, with CKM_ML_KEM (section 6.68.5, ML-KEM.Encaps of FIPS 203): the public key's
   * CKA_ENCAPSULATE must be TRUE. The ciphertext, and the handle of a new secret key holding the shared secret.
   */
  C_EncapsulateKey(handle: number, mechanism: MechanismName = "CKM_ML_KEM"): { rv: Rv; ciphertext?: Uint8Array; secretHandle?: number } {
    const args = `${mechanism}, ${handle}, a generic secret`;
    if (!this.session) return { rv: this.log("C_EncapsulateKey", args, "CKR_SESSION_HANDLE_INVALID") };
    const key = this.handles.get(handle);
    if (!key || !this.visible(key)) return { rv: this.log("C_EncapsulateKey", args, "CKR_KEY_HANDLE_INVALID") };
    if (mechanism !== "CKM_ML_KEM") return { rv: this.log("C_EncapsulateKey", args, "CKR_MECHANISM_INVALID") };
    if (key.alg.kind !== "ml-kem" || key.attrs.get("CKA_CLASS") !== "CKO_PUBLIC_KEY") return { rv: this.log("C_EncapsulateKey", args, "CKR_KEY_TYPE_INCONSISTENT") };
    if (key.attrs.get("CKA_ENCAPSULATE") !== true) return { rv: this.log("C_EncapsulateKey", args, "CKR_KEY_FUNCTION_NOT_PERMITTED") };
    const { cipherText, sharedSecret } = key.alg.set.impl.encapsulate(key.attrs.get("CKA_VALUE") as Uint8Array, this.random(32));
    const secretHandle = this.sharedSecret(sharedSecret);
    return { rv: this.log("C_EncapsulateKey", args, "CKR_OK"), ciphertext: cipherText, secretHandle };
  }

  /**
   * Section 5.18.9, C_DecapsulateKey, with CKM_ML_KEM (section 6.68.5, ML-KEM.Decaps of FIPS 203). The private key's
   * CKA_DECAPSULATE "MUST be CK_TRUE"; the standard names no return value for it in C_DecapsulateKey's list, and the
   * model gives section 5.1's CKR_KEY_FUNCTION_NOT_PERMITTED, as Kryoptic does. A ciphertext of the wrong length gets
   * CKR_WRAPPED_KEY_LEN_RANGE, which that list names. A ciphertext of the right length always decapsulates: ML-KEM
   * rejects implicitly, the secret then another one. Where the list names the unwrapping key (a handle that is not
   * valid, a key that is not ML-KEM's private key), the model uses those names.
   */
  C_DecapsulateKey(handle: number, ciphertext: Uint8Array, mechanism: MechanismName = "CKM_ML_KEM"): { rv: Rv; secretHandle?: number } {
    const args = `${mechanism}, ${handle}, ${ciphertext.length}-byte ciphertext, a generic secret`;
    if (!this.session) return { rv: this.log("C_DecapsulateKey", args, "CKR_SESSION_HANDLE_INVALID") };
    const key = this.handles.get(handle);
    if (!key || !this.visible(key)) return { rv: this.log("C_DecapsulateKey", args, "CKR_UNWRAPPING_KEY_HANDLE_INVALID") };
    const allowed = key.attrs.get("CKA_ALLOWED_MECHANISMS") as readonly MechanismName[] | undefined;
    if ((allowed && !allowed.includes(mechanism)) || mechanism !== "CKM_ML_KEM") return { rv: this.log("C_DecapsulateKey", args, "CKR_MECHANISM_INVALID") };
    if (key.alg.kind !== "ml-kem" || key.attrs.get("CKA_CLASS") !== "CKO_PRIVATE_KEY") {
      return { rv: this.log("C_DecapsulateKey", args, "CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT") };
    }
    if (key.attrs.get("CKA_DECAPSULATE") !== true) return { rv: this.log("C_DecapsulateKey", args, "CKR_KEY_FUNCTION_NOT_PERMITTED") };
    if (ciphertext.length !== key.alg.set.ctBytes) return { rv: this.log("C_DecapsulateKey", args, "CKR_WRAPPED_KEY_LEN_RANGE") };
    const shared = key.alg.set.impl.decapsulate(ciphertext, key.attrs.get("CKA_VALUE") as Uint8Array);
    return { rv: this.log("C_DecapsulateKey", args, "CKR_OK"), secretHandle: this.sharedSecret(shared) };
  }

  /**
   * Section 5.7.5, C_GetAttributeValue: an attribute that cannot be revealed, because the object is sensitive or
   * unextractable (footnote 7 of section 4.2), gives CKR_ATTRIBUTE_SENSITIVE, its length CK_UNAVAILABLE_INFORMATION.
   */
  C_GetAttributeValue(handle: number, attr: AttributeName): { rv: Rv; value?: AttributeValue } {
    const args = `${handle}, ${attr}`;
    const o = this.handles.get(handle);
    if (!o || !this.visible(o)) return { rv: this.log("C_GetAttributeValue", args, "CKR_OBJECT_HANDLE_INVALID") };
    const secret = attr === "CKA_VALUE" || attr === "CKA_SEED";
    if (o.attrs.get("CKA_CLASS") !== "CKO_PUBLIC_KEY" && secret
      && (o.attrs.get("CKA_SENSITIVE") === true || o.attrs.get("CKA_EXTRACTABLE") === false)) {
      return { rv: this.log("C_GetAttributeValue", args, "CKR_ATTRIBUTE_SENSITIVE") };
    }
    if (!o.attrs.has(attr)) return { rv: this.log("C_GetAttributeValue", args, "CKR_ATTRIBUTE_TYPE_INVALID") };
    return { rv: this.log("C_GetAttributeValue", args, "CKR_OK"), value: o.attrs.get(attr) };
  }

  /** Section 5.7.6 with footnotes 11 and 12 of section 4.2: CKA_SENSITIVE can only become TRUE, CKA_EXTRACTABLE only FALSE. */
  C_SetAttributeValue(handle: number, attr: AttributeName, value: AttributeValue): Rv {
    const args = `${handle}, ${attr} = ${String(value)}`;
    const o = this.handles.get(handle);
    if (!o || !this.visible(o)) return this.log("C_SetAttributeValue", args, "CKR_OBJECT_HANDLE_INVALID");
    if (SET_BY_THE_TOKEN.includes(attr)) return this.log("C_SetAttributeValue", args, "CKR_ATTRIBUTE_READ_ONLY");
    if (attr === "CKA_SENSITIVE" && o.attrs.get(attr) === true && value !== true) return this.log("C_SetAttributeValue", args, "CKR_ATTRIBUTE_READ_ONLY");
    if (attr === "CKA_EXTRACTABLE" && o.attrs.get(attr) === false && value !== false) return this.log("C_SetAttributeValue", args, "CKR_ATTRIBUTE_READ_ONLY");
    o.attrs.set(attr, value);
    return this.log("C_SetAttributeValue", args, "CKR_OK");
  }

  /** C_FindObjectsInit, C_FindObjects and C_FindObjectsFinal (section 5.7.7) in one: objects of `cls` with CKA_ID `id`. */
  C_FindObjects(cls: ObjectClass, id: string): { rv: Rv; handles: number[] } {
    const args = `CKA_CLASS ${cls}, CKA_ID "${id}"`;
    if (!this.session) return { rv: this.log("C_FindObjects", args, "CKR_SESSION_HANDLE_INVALID"), handles: [] };
    const found = this.objects.filter((o) => o.attrs.get("CKA_CLASS") === cls && o.attrs.get("CKA_ID") === id && this.visible(o));
    const handles = found.map((o) => [...this.handles].find(([, x]) => x === o)?.[0] ?? this.handleOf(o));
    return { rv: this.log("C_FindObjects", args, "CKR_OK"), handles };
  }

  /**
   * Section 5.13.1, C_SignInit, checked in the order Kryoptic checks them: the key's handle, the key's
   * CKA_ALLOWED_MECHANISMS, the mechanism, the key's type, then CKA_SIGN. The standard names no return value for a
   * mechanism outside CKA_ALLOWED_MECHANISMS; CKR_MECHANISM_INVALID ("cannot be used in the selected token with the
   * selected function") is Kryoptic's.
   */
  C_SignInit(handle: number, mechanism: MechanismName): Rv {
    const args = `${mechanism}, ${handle}`;
    if (!this.session) return this.log("C_SignInit", args, "CKR_SESSION_HANDLE_INVALID");
    if (this.operation) return this.log("C_SignInit", args, "CKR_OPERATION_ACTIVE");
    const key = this.handles.get(handle);
    if (!key || !this.visible(key)) return this.log("C_SignInit", args, "CKR_KEY_HANDLE_INVALID");
    const allowed = key.attrs.get("CKA_ALLOWED_MECHANISMS") as readonly MechanismName[] | undefined;
    if (allowed && !allowed.includes(mechanism)) return this.log("C_SignInit", args, "CKR_MECHANISM_INVALID");
    if (!SIGNING.includes(mechanism)) return this.log("C_SignInit", args, "CKR_MECHANISM_INVALID");
    if (key.attrs.get("CKA_CLASS") !== "CKO_PRIVATE_KEY") return this.log("C_SignInit", args, "CKR_KEY_TYPE_INCONSISTENT");
    if (key.attrs.get("CKA_SIGN") !== true) return this.log("C_SignInit", args, "CKR_KEY_FUNCTION_NOT_PERMITTED");
    this.operation = { key, mechanism };
    return this.log("C_SignInit", args, "CKR_OK");
  }

  /**
   * Section 5.13.2, C_Sign, single-part. CKM_ML_DSA with no parameter (section 6.67.5) is ML-DSA.Sign of FIPS 204 with an
   * empty context and CKH_HEDGE_PREFERRED, which lets a token sign hedged or deterministically; the model signs hedged.
   * The operation ends whatever the outcome.
   */
  C_Sign(data: Uint8Array): { rv: Rv; signature?: Uint8Array } {
    const args = `${data.length} bytes`;
    if (!this.operation) return { rv: this.log("C_Sign", args, "CKR_OPERATION_NOT_INITIALIZED") };
    const { key } = this.operation;
    this.operation = undefined;
    if (key.alg.kind !== "ml-dsa") return { rv: this.log("C_Sign", args, "CKR_KEY_TYPE_INCONSISTENT") };
    const signature = key.alg.set.impl.sign(data, key.attrs.get("CKA_VALUE") as Uint8Array, { extraEntropy: this.random(32) });
    return { rv: this.log("C_Sign", args, "CKR_OK"), signature };
  }
}

/** The ML-DSA set of a public key's CKA_PARAMETER_SET, for the verifier outside the token. */
export function setOfParameter(value: number): MlDsaSet {
  const name = (Object.keys(PARAMETER_SET) as SetName[]).find((n) => PARAMETER_SET[n] === value);
  if (!name) throw new Error(`CKA_PARAMETER_SET ${value} is not an ML-DSA parameter set`);
  return mlDsaSet(setByName(name).oid);
}
