/**
 * A content-encryption key sent to an ML-KEM key in the CMS, as RFC 9629 and RFC 9936
 * define it, and the content it protects: in an EnvelopedData (RFC 5652, AES-CBC), the
 * form CMP gives an encrypted certificate, or in an AuthEnvelopedData (RFC 5083,
 * AES-GCM), the form of RFC 9936 Appendix C.
 *
 * The recipient's entry is an OtherRecipientInfo ([4] IMPLICIT) of type id-ori-kem
 * holding a KEMRecipientInfo (RFC 9629 section 3): version 0, rid, kem, kemct, kdf,
 * kekLength, ukm [0] EXPLICIT OPTIONAL, wrap and encryptedKey. The originator
 * encapsulates to the recipient's key; both sides derive the key-encryption key as
 * KDF(IKM = the shared secret, L = kekLength, info = DER(CMSORIforKEMOtherInfo {wrap,
 * kekLength, ukm})) (RFC 9629 section 5), which with HKDF takes the empty string as its
 * salt (RFC 9936 section 2.2.1); the content-encryption key is wrapped with it (AES key
 * wrap, RFC 3394). RFC 9936 section 2.1 makes HKDF with SHA-256 mandatory, with AES-128
 * key wrap for ML-KEM-512 and AES-256 key wrap for ML-KEM-768 and ML-KEM-1024, and lets
 * implementations support others; the lab also reads HKDF with SHA-384 and SHA-512 (RFC 8619)
 * and AES key wrap with padding (RFC 5649), which .NET 11 and the CNSA 2.0 S/MIME profile use.
 *
 * `openEnvelope` reads one back step by step, each step named, so a page can show the
 * one a changed message fails. Changing the KEM ciphertext does not make decapsulation
 * fail (ML-KEM rejects implicitly, returning a pseudorandom secret); it makes the key
 * unwrap fail, which is where the steps report it.
 */
import { aeskw, aeskwp, cbc, gcm } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import {
  concat, context, decode, equalBytes, expect, hex, integer, octetString, oid, readInteger, readOid, seq, TAG, tlv,
  type DerNode,
} from "./der";
import { ML_KEM, type MlKemSet, type MlKemSetName } from "./mlkemKeys";
import { CMS_OID } from "./oids";

/** The key wrap RFC 9936 section 2.1 makes mandatory with each set, and its key length. */
export const MANDATORY_WRAP: Record<MlKemSetName, { oid: string; kekLength: number }> = {
  "ML-KEM-512": { oid: CMS_OID.aes128Wrap, kekLength: 16 },
  "ML-KEM-768": { oid: CMS_OID.aes256Wrap, kekLength: 32 },
  "ML-KEM-1024": { oid: CMS_OID.aes256Wrap, kekLength: 32 },
};
/** The key-encryption algorithms the lab reads, with their key lengths: AES key wrap (RFC 3394) and with padding (RFC 5649). */
const WRAP_KEY_LENGTH: Record<string, number> = {
  [CMS_OID.aes128Wrap]: 16, [CMS_OID.aes256Wrap]: 32, [CMS_OID.aes128WrapPad]: 16, [CMS_OID.aes256WrapPad]: 32,
};
const PADDED_WRAP = new Set<string>([CMS_OID.aes128WrapPad, CMS_OID.aes256WrapPad]);
/** AES key wrap, or AES key wrap with padding, under `kek`, as `wrapOid` names it. */
const keyWrap = (wrapOid: string, kek: Uint8Array) => (PADDED_WRAP.has(wrapOid) ? aeskwp(kek) : aeskw(kek));

/** The KDFs the lab reads: HKDF with SHA-256 (mandatory, RFC 9936 section 2.1), SHA-384 and SHA-512 (RFC 8619). */
export type KdfHash = "SHA-256" | "SHA-384" | "SHA-512";
const KDF_OID: Record<KdfHash, string> = { "SHA-256": CMS_OID.hkdfWithSha256, "SHA-384": CMS_OID.hkdfWithSha384, "SHA-512": CMS_OID.hkdfWithSha512 };
const KDF_BY_OID = Object.fromEntries(Object.entries(KDF_OID).map(([k, v]) => [v, k])) as Record<string, KdfHash>;
const KDF_HASH = { "SHA-256": sha256, "SHA-384": sha384, "SHA-512": sha512 } as const;

export type ContentCipher = "aes128-cbc" | "aes256-cbc" | "aes128-gcm" | "aes256-gcm";
const CIPHER_OID: Record<ContentCipher, string> = {
  "aes128-cbc": CMS_OID.aes128Cbc, "aes256-cbc": CMS_OID.aes256Cbc, "aes128-gcm": CMS_OID.aes128Gcm, "aes256-gcm": CMS_OID.aes256Gcm,
};
const CIPHER_BY_OID = Object.fromEntries(Object.entries(CIPHER_OID).map(([k, v]) => [v, k])) as Record<string, ContentCipher>;
export const CEK_BYTES = (c: ContentCipher) => (c.startsWith("aes128") ? 16 : 32);

/** DER of CMSORIforKEMOtherInfo (RFC 9629 section 5): the info input of the KDF. */
export function cmsOriForKemOtherInfo(wrapOid: string, kekLength: number, ukm?: Uint8Array): Uint8Array {
  return seq(seq(oid(wrapOid)), integer(kekLength), ...(ukm ? [context(0, octetString(ukm))] : []));
}

/** HKDF with SHA-256 (or the SHA-384 or SHA-512 `hash` names), salt the empty string (RFC 9936 section 2.2.1). */
export function deriveKek(sharedSecret: Uint8Array, otherInfo: Uint8Array, kekLength: number, hash: KdfHash = "SHA-256"): Uint8Array {
  return hkdf(KDF_HASH[hash], sharedSecret, new Uint8Array(0), otherInfo, kekLength);
}

/** A recipient: its ML-KEM key and the subject key identifier the rid names it by. */
export interface KemRecipient {
  set: MlKemSet;
  publicKey: Uint8Array;
  keyId: Uint8Array;
}

/** What the originator made for one recipient, the RecipientInfo and its parts. */
export interface MadeRecipientInfo {
  recipientInfo: Uint8Array;
  kemct: Uint8Array;
  sharedSecret: Uint8Array;
  otherInfo: Uint8Array;
  kek: Uint8Array;
  encryptedKey: Uint8Array;
}

/**
 * The RecipientInfo for `r`: encapsulate to its key (with `message` as the m of FIPS 203
 * Algorithm 17 if given, for repeatable tests), derive the key-encryption key, wrap `cek`.
 */
export function kemRecipientInfo(r: KemRecipient, cek: Uint8Array,
  opts: { message?: Uint8Array; ukm?: Uint8Array; wrapOid?: string; kdf?: KdfHash } = {}): MadeRecipientInfo {
  const wrapOid = opts.wrapOid ?? MANDATORY_WRAP[r.set.name].oid;
  const kdf = opts.kdf ?? "SHA-256";
  const kekLength = WRAP_KEY_LENGTH[wrapOid];
  if (!kekLength) throw new Error(`${wrapOid} is not AES key wrap, with or without padding, with a 128- or 256-bit key`);
  const { cipherText: kemct, sharedSecret } = r.set.impl.encapsulate(r.publicKey, opts.message);
  const otherInfo = cmsOriForKemOtherInfo(wrapOid, kekLength, opts.ukm);
  const kek = deriveKek(sharedSecret, otherInfo, kekLength, kdf);
  const encryptedKey = keyWrap(wrapOid, kek).encrypt(cek);
  const recipientInfo = encodeKemRecipientInfo({ keyId: r.keyId, set: r.set, kemct, kdf, kekLength, ukm: opts.ukm, wrapOid, encryptedKey });
  return { recipientInfo, kemct, sharedSecret, otherInfo, kek, encryptedKey };
}

/** The fields of a KEMRecipientInfo, as the originator fills them. */
export interface KemRecipientFields {
  keyId: Uint8Array;
  set: MlKemSet;
  kemct: Uint8Array;
  /** HKDF's hash; SHA-256 when absent. */
  kdf?: KdfHash;
  kekLength: number;
  ukm?: Uint8Array;
  wrapOid: string;
  encryptedKey: Uint8Array;
}

/** The OtherRecipientInfo ([4] IMPLICIT, type id-ori-kem) holding a KEMRecipientInfo of these fields. */
export function encodeKemRecipientInfo(f: KemRecipientFields): Uint8Array {
  const kemri = seq(
    integer(0),
    tlv(0x80, f.keyId), // rid: subjectKeyIdentifier [0] IMPLICIT
    seq(oid(f.set.oid)),
    octetString(f.kemct),
    seq(oid(KDF_OID[f.kdf ?? "SHA-256"])),
    integer(f.kekLength),
    ...(f.ukm ? [context(0, octetString(f.ukm))] : []),
    seq(oid(f.wrapOid)),
    octetString(f.encryptedKey),
  );
  return context(4, concat(oid(CMS_OID.oriKem), kemri));
}

/** A SET OF in DER: its elements in ascending order of their encodings (X.690 section 11.6). */
export function setOf(elements: Uint8Array[]): Uint8Array {
  const order = (a: Uint8Array, b: Uint8Array) => {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  };
  return tlv(TAG.SET, concat(...[...elements].sort(order)));
}

const contentInfo = (type: string, content: Uint8Array) => seq(oid(type), context(0, content));

/**
 * An EnvelopedData in a ContentInfo, its content encrypted with AES-CBC (PKCS #7
 * padding, RFC 5652 section 6.3). Its version is 3 because a RecipientInfo is an ori
 * (RFC 5652 section 6.1).
 */
export function envelopedData(recipientInfos: Uint8Array[], contentType: string, content: Uint8Array, cek: Uint8Array, iv: Uint8Array,
  cipher: "aes128-cbc" | "aes256-cbc" = "aes256-cbc"): Uint8Array {
  return contentInfo(CMS_OID.envelopedData, bareEnvelopedData(recipientInfos, contentType, content, cek, iv, cipher));
}

/**
 * The EnvelopedData itself, without the ContentInfo around it: what CMP carries in an
 * EncryptedKey (RFC 9810 section 5.2.2), as its `[0]` choice.
 */
export function bareEnvelopedData(recipientInfos: Uint8Array[], contentType: string, content: Uint8Array, cek: Uint8Array, iv: Uint8Array,
  cipher: "aes128-cbc" | "aes256-cbc" = "aes256-cbc"): Uint8Array {
  if (cek.length !== CEK_BYTES(cipher) || iv.length !== 16) throw new Error(`${cipher} takes a ${CEK_BYTES(cipher)}-byte key and a 16-byte IV`);
  const eci = seq(oid(contentType), seq(oid(CIPHER_OID[cipher]), octetString(iv)), tlv(0x80, cbc(cek, iv).encrypt(content)));
  return seq(integer(3), setOf(recipientInfos), eci);
}

/**
 * An AuthEnvelopedData in a ContentInfo (RFC 5083), its content encrypted with AES-GCM
 * (RFC 5084: a 12-byte nonce, a 16-byte tag in mac); with no authAttrs, the additional
 * authenticated data is empty.
 */
export function authEnvelopedData(recipientInfos: Uint8Array[], contentType: string, content: Uint8Array, cek: Uint8Array, nonce: Uint8Array,
  cipher: "aes128-gcm" | "aes256-gcm" = "aes256-gcm"): Uint8Array {
  if (cek.length !== CEK_BYTES(cipher) || nonce.length !== 12) throw new Error(`${cipher} takes a ${CEK_BYTES(cipher)}-byte key and a 12-byte nonce`);
  const sealed = gcm(cek, nonce).encrypt(content);
  const aeci = seq(oid(contentType), seq(oid(CIPHER_OID[cipher]), seq(octetString(nonce), integer(16))), tlv(0x80, sealed.subarray(0, -16)));
  return contentInfo(CMS_OID.authEnvelopedData, seq(integer(0), setOf(recipientInfos), aeci, octetString(sealed.subarray(-16))));
}

// --- reading it back ------------------------------------------------------------------

/** One step of opening an envelope. */
export interface OpenStep {
  name: string;
  ok: boolean;
  detail: string;
}

export const OPEN_STEP = {
  form: "CMS: an EnvelopedData or AuthEnvelopedData of its version",
  recipient: "CMS: a KEMRecipientInfo names the key",
  kemri: "KEMRecipientInfo: version 0, its kem the key's set",
  kemct: "KEMRecipientInfo: kemct is a ciphertext of the set's size",
  kdf: "KEMRecipientInfo: kdf is HKDF with SHA-256, SHA-384 or SHA-512, without parameters",
  kekLength: "KEMRecipientInfo: kekLength is the wrap algorithm's key length",
  unwrap: "the content-encryption key unwraps",
  decrypt: "the content decrypts",
} as const;

/** The parts of a KEMRecipientInfo, read without judging them. */
export interface ReadKemRecipientInfo {
  version: bigint;
  keyId?: Uint8Array;
  kemOid: string;
  kemHasParameters: boolean;
  kemct: Uint8Array;
  kdf: DerNode;
  kekLength: number;
  ukm?: Uint8Array;
  wrapOid: string;
  encryptedKey: Uint8Array;
}

function readKemRecipientInfo(node: DerNode): ReadKemRecipientInfo {
  const c = expect(node, TAG.SEQUENCE, "KEMRecipientInfo").children;
  let i = 0;
  const version = readInteger(c[i++]);
  const rid = c[i++];
  const kem = expect(c[i++], TAG.SEQUENCE, "kem");
  const kemct = expect(c[i++], TAG.OCTET_STRING, "kemct").value;
  const kdf = expect(c[i++], TAG.SEQUENCE, "kdf");
  const kekLength = Number(readInteger(c[i++]));
  const ukm = c[i]?.tag === 0xa0 ? expect(c[i++].children[0], TAG.OCTET_STRING, "ukm").value : undefined;
  const wrapOid = readOid(expect(c[i++], TAG.SEQUENCE, "wrap").children[0]);
  const encryptedKey = expect(c[i++], TAG.OCTET_STRING, "encryptedKey").value;
  return { version, keyId: rid.tag === 0x80 ? rid.value : undefined, kemOid: readOid(kem.children[0]), kemHasParameters: kem.children.length > 1,
    kemct, kdf, kekLength, ukm, wrapOid, encryptedKey };
}

/** The envelope's parts, read without judging them. */
export interface ReadEnvelope {
  type: "enveloped" | "authEnveloped";
  version: bigint;
  hasOriginatorInfo: boolean;
  /** Each KEMRecipientInfo among the recipientInfos (other kinds are skipped). */
  kemRecipients: ReadKemRecipientInfo[];
  otherRecipients: number;
  contentType: string;
  cipher?: ContentCipher;
  cipherOid: string;
  /** The IV (CBC) or nonce (GCM), the tag length for GCM. */
  iv: Uint8Array;
  icvLength?: number;
  encryptedContent: Uint8Array;
  mac?: Uint8Array;
  aad: Uint8Array;
}

export function readEnvelope(der: Uint8Array): ReadEnvelope {
  const top = expect(decode(der), TAG.SEQUENCE, "ContentInfo").children;
  const type = readOid(top[0]);
  if (type !== CMS_OID.envelopedData && type !== CMS_OID.authEnvelopedData) throw new Error(`ContentInfo of type ${type}, not an EnvelopedData or AuthEnvelopedData`);
  const body = expect(expect(top[1], 0xa0, "content").children[0], TAG.SEQUENCE, "EnvelopedData").children;
  let i = 0;
  const version = readInteger(body[i++]);
  const hasOriginatorInfo = body[i]?.tag === 0xa0; // originatorInfo [0] IMPLICIT, not used here
  if (hasOriginatorInfo) i++;
  const ris = expect(body[i++], TAG.SET, "recipientInfos").children;
  const kemRecipients: ReadKemRecipientInfo[] = [];
  let otherRecipients = 0;
  for (const ri of ris) {
    if (ri.tag === 0xa4 && readOid(ri.children[0]) === CMS_OID.oriKem) kemRecipients.push(readKemRecipientInfo(ri.children[1]));
    else otherRecipients++;
  }
  const eci = expect(body[i++], TAG.SEQUENCE, "EncryptedContentInfo").children;
  const alg = expect(eci[1], TAG.SEQUENCE, "contentEncryptionAlgorithm").children;
  const cipherOid = readOid(alg[0]);
  const gcmParams = cipherOid === CMS_OID.aes128Gcm || cipherOid === CMS_OID.aes256Gcm;
  const params = gcmParams ? expect(alg[1], TAG.SEQUENCE, "GCMParameters").children : [];
  const iv = gcmParams ? expect(params[0], TAG.OCTET_STRING, "aes-nonce").value : expect(alg[1], TAG.OCTET_STRING, "AES-IV").value;
  const encryptedContent = expect(eci[2], 0x80, "encryptedContent").value;
  const authEnveloped = type === CMS_OID.authEnvelopedData;
  let aad: Uint8Array = new Uint8Array(0);
  let mac: Uint8Array | undefined;
  if (authEnveloped) {
    if (body[i]?.tag === 0xa1) aad = concat(Uint8Array.of(TAG.SET), body[i++].raw.subarray(1)); // authAttrs as a SET OF (RFC 5083 section 2.2)
    mac = expect(body[i++], TAG.OCTET_STRING, "mac").value;
  }
  return { type: authEnveloped ? "authEnveloped" : "enveloped", version, hasOriginatorInfo, kemRecipients, otherRecipients,
    contentType: readOid(eci[0]), cipher: CIPHER_BY_OID[cipherOid], cipherOid, iv,
    icvLength: gcmParams ? (params[1] ? Number(readInteger(params[1])) : 12) : undefined, encryptedContent, mac, aad };
}

/**
 * The recipient's side: its key and the identifier it is named by. The key is either here (`secretKey`), or held
 * elsewhere, in a token, which then does ML-KEM.Decaps for the recipient (`decapsulate`: the shared secret for a
 * ciphertext); only the shared secret reaches the steps that follow.
 */
export interface KemKeyHolder {
  set: MlKemSet;
  secretKey?: Uint8Array;
  decapsulate?: (kemct: Uint8Array) => Uint8Array;
  keyId: Uint8Array;
}

/** The kemct of the one KEMRecipientInfo of a bare EnvelopedData, for a recipient whose key decapsulates elsewhere first. */
export function kemCiphertextOf(bareEnvelopedData: Uint8Array): Uint8Array | undefined {
  try {
    const env = readEnvelope(contentInfo(CMS_OID.envelopedData, bareEnvelopedData));
    return env.kemRecipients.length === 1 ? env.kemRecipients[0].kemct : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Open an envelope with the recipient's key, one named step at a time, stopping at the
 * first that fails. `content` is there only if every step is ok.
 */
/** Open a bare EnvelopedData (as CMP carries one) as `openEnvelope` opens a ContentInfo. */
export function openBareEnvelopedData(der: Uint8Array, holder: KemKeyHolder, opts: OpenOptions = {}) {
  return openEnvelope(contentInfo(CMS_OID.envelopedData, der), holder, opts);
}

export interface OpenOptions {
  /**
   * Take the one KEMRecipientInfo without matching its rid. RFC 9810 section 5.2.8.3.2 lets
   * an end entity ignore the rid of an encrypted certificate, since it names the
   * certificate the end entity has not decrypted yet.
   */
  ignoreRid?: boolean;
}

export function openEnvelope(der: Uint8Array, holder: KemKeyHolder, opts: OpenOptions = {}):
  { steps: OpenStep[]; content?: Uint8Array; contentType?: string; cek?: Uint8Array } {
  const steps: OpenStep[] = [];
  const step = (name: string, ok: boolean, detail: string) => {
    steps.push({ name, ok, detail });
    return ok;
  };
  let env: ReadEnvelope;
  try {
    env = readEnvelope(der);
  } catch (e) {
    step(OPEN_STEP.form, false, (e as Error).message);
    return { steps };
  }
  // RFC 5652 section 6.1: an ori makes an EnvelopedData version 3, or 4 when its originatorInfo
  // carries certificates or CRLs of the other type; RFC 5083 fixes an AuthEnvelopedData at 0.
  const versionOk = env.type === "authEnveloped" ? env.version === 0n : env.version === 3n || (env.hasOriginatorInfo && env.version === 4n);
  if (!step(OPEN_STEP.form, versionOk,
    `${env.type === "enveloped" ? "EnvelopedData" : "AuthEnvelopedData"} version ${env.version}` +
      (versionOk ? "" : `; ${env.type === "enveloped" ? "RFC 5652 section 6.1 makes it 3 when a RecipientInfo is an ori" : "RFC 5083 fixes it at 0"}`))) return { steps };
  const ri = opts.ignoreRid
    ? (env.kemRecipients.length === 1 ? env.kemRecipients[0] : undefined)
    : env.kemRecipients.find((r) => r.keyId && equalBytes(r.keyId, holder.keyId));
  const found = opts.ignoreRid
    ? (ri ? "the one KEMRecipientInfo, its rid not used (RFC 9810 section 5.2.8.3.2)"
      : `${env.kemRecipients.length} KEMRecipientInfo; without the rid, the end entity cannot tell which is its own`)
    : (ri ? `rid ${hex(holder.keyId)}` : `none of the ${env.kemRecipients.length} KEMRecipientInfo names key ${hex(holder.keyId)}`);
  if (!step(OPEN_STEP.recipient, !!ri, found)) return { steps };
  const r = ri!;
  const set = ML_KEM[r.kemOid];
  const kemOk = r.version === 0n && set === holder.set && !r.kemHasParameters;
  if (!step(OPEN_STEP.kemri, kemOk, `version ${r.version}, kem ${set?.name ?? r.kemOid}${r.kemHasParameters ? " with parameters" : ""}` +
    (kemOk ? "" : r.version !== 0n ? "; RFC 9936 section 2.1 says it MUST be 0" : set !== holder.set ? `; the key is ${holder.set.name}` : "; RFC 9935 section 3 says the parameters MUST be absent"))) return { steps };
  if (!step(OPEN_STEP.kemct, r.kemct.length === holder.set.ctBytes, `${r.kemct.length} bytes; ${holder.set.name} ciphertexts are ${holder.set.ctBytes}`)) return { steps };
  const kdfHash = KDF_BY_OID[readOid(r.kdf.children[0])];
  const kdfOk = !!kdfHash && r.kdf.children.length === 1;
  if (!step(OPEN_STEP.kdf, kdfOk, kdfOk
    ? `HKDF with ${kdfHash} (RFC 8619)${kdfHash === "SHA-256" ? ", the one RFC 9936 section 2.1 makes mandatory" : ", which RFC 9936 section 2.1 lets an implementation support"}`
    : `${readOid(r.kdf.children[0])}${r.kdf.children.length > 1 ? " with parameters" : ""}: the lab reads HKDF with SHA-256, SHA-384 or SHA-512, whose parameters RFC 8619 says MUST be absent`)) return { steps };
  const wrapLength = WRAP_KEY_LENGTH[r.wrapOid];
  if (!step(OPEN_STEP.kekLength, wrapLength === r.kekLength, wrapLength
    ? `kekLength ${r.kekLength}; the wrap algorithm takes ${wrapLength}-byte keys (RFC 9936 section 2.2.1: implementations MUST confirm it)`
    : `${r.wrapOid} is not AES key wrap, with or without padding, with a 128- or 256-bit key`)) return { steps };
  if (!holder.decapsulate && !holder.secretKey) throw new Error("the recipient holds neither its decapsulation key nor a way to decapsulate");
  const decaps = holder.decapsulate ?? ((ct: Uint8Array) => holder.set.impl.decapsulate(ct, Uint8Array.from(holder.secretKey!)));
  const sharedSecret = decaps(r.kemct);
  const kek = deriveKek(sharedSecret, cmsOriForKemOtherInfo(r.wrapOid, r.kekLength, r.ukm), r.kekLength, kdfHash);
  let cek: Uint8Array;
  try {
    cek = keyWrap(r.wrapOid, kek).decrypt(r.encryptedKey);
  } catch (e) {
    step(OPEN_STEP.unwrap, false, `AES key unwrap${PADDED_WRAP.has(r.wrapOid) ? " with padding" : ""} fails its integrity check (${(e as Error).message}): the key-encryption key is not the one the originator used`);
    return { steps };
  }
  step(OPEN_STEP.unwrap, true, `a ${cek.length}-byte content-encryption key`);
  if (!env.cipher || cek.length !== CEK_BYTES(env.cipher)) {
    step(OPEN_STEP.decrypt, false, env.cipher ? `${env.cipher} takes a ${CEK_BYTES(env.cipher)}-byte key, the unwrapped one is ${cek.length}` : `${env.cipherOid} is neither AES-CBC nor AES-GCM`);
    return { steps };
  }
  try {
    let content: Uint8Array;
    if (env.type === "authEnveloped") {
      if (env.icvLength !== 16 || !env.mac || env.mac.length !== 16) throw new Error(`a ${env.icvLength}-byte tag; the lab reads 16`);
      content = gcm(cek, env.iv, env.aad).decrypt(concat(env.encryptedContent, env.mac));
    } else {
      content = cbc(cek, env.iv).decrypt(env.encryptedContent);
    }
    step(OPEN_STEP.decrypt, true, `${content.length} bytes of ${env.contentType === CMS_OID.data ? "id-data" : env.contentType} with ${env.cipher}`);
    return { steps, content, contentType: env.contentType, cek };
  } catch (e) {
    step(OPEN_STEP.decrypt, false, `${env.cipher}: ${(e as Error).message}`);
    return { steps };
  }
}
