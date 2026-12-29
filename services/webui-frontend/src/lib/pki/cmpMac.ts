/**
 * A first certificate by CMP (RFC 9810) for an end entity that holds none: its messages are protected with a MAC from
 * secret information it shares with the CA, PBMAC1 (RFC 8018 section 7.1), the password-based MAC RFC 9481 section
 * 6.1.2 gives CMP, which its section 7.1 makes mandatory and recommends over the older PasswordBasedMac.
 *
 * Four messages, the flow of RFC 9810 Appendix C.4 (the basic authenticated scheme), each a PKIMessage protected with
 * PBMAC1 over the DER of ProtectedPart { header, body } (section 5.1.3, shared secret information), with the
 * reference number the CA issued with the secret as senderKID:
 *
 *   ir        the end entity's initialization request: one CertReqMsg (RFC 4211) with its name and a new ML-DSA
 *             key, and proof of possession by a signature of that key over the DER of the certReq (POPOSigningKey
 *             without poposkInput, RFC 9810 section 5.2.8 on POPOSigningKey);
 *   ip        the issuing CA's response: the certificate, in the clear, the root in caPubs, and the two CA
 *             certificates between in extraCerts, which no protection covers;
 *   certConf  the end entity's CertStatus: the certificate's hash, as cmp.ts computes it (section 5.3.18);
 *   pkiconf   the CA's acknowledgement.
 *
 * Where this differs from Appendix C.4: that profile assumes the end entity can authenticate the CA's signature by
 * out-of-band means. This end entity cannot; it holds the secret and nothing else. It takes the root from caPubs,
 * which section 5.3.2 says may be directly trusted when the message is protected with shared secret information, and
 * so trusts only what the MAC covers.
 *
 * As RFC 9483 section 4.1.5 has it for MAC-based protection, the end entity's sender name carries the reference in a
 * commonName, the CA answers with the request's PBMAC1 parameters, which the section says should stay constant
 * through the operation, and no message carries a protection certificate. This is not that profile whole: every
 * message here is cmp2021(3), the one version this lab's CA supports (cmp.ts), which the end entity knows as it knows
 * the secret, out of band (RFC 9810 section 7), where RFC 9483 section 3.1 sends cmp2000 unless cmp2021 syntax is
 * needed; under an ML-DSA issuing CA the certConf names SHA-512 in hashAlg, which is such syntax.
 *
 * PBMAC1's AlgorithmIdentifier carries its parameters (RFC 8018 Appendices A.2 and A.5): PBKDF2 with a salt, an
 * iteration count, a key length and a PRF, and the MAC. RFC 9481 sets no minimum for them. This lab's parties take
 * PBKDF2 (the only KDF RFC 8018 section 7.1 allows) with HMAC-SHA-256, -384 or -512 as PRF and as MAC (RFC 9481
 * section 6.2.1 lists the SHA-2 HMACs; section 7.1 names HMAC-SHA-256), a salt of at least eight octets and at least
 * 1,000 iterations, which RFC 8018 sections 4.1 and 4.2 recommend and do not require, at most a million iterations,
 * so that a message nobody has authenticated yet cannot keep a party computing, and a key length that is given and is
 * the MAC's output length. The last two are this lab's own.
 *
 * A request the CA cannot take for its header or its protection is answered with an error message (RFC 9483 section
 * 3.6.2; RFC 9810 section 5.3.21, which has a CA always sign one). Its failInfo names what failed, by RFC 9810's
 * PKIFailureInfo and RFC 9483 section 3.5: badAlg for an algorithm identifier the CA does not support, PasswordBasedMac
 * or PBMAC1 parameters it refuses; wrongIntegrity for a signature where a MAC was due; badMessageCheck for a
 * senderKID that identifies no secret and for a MAC that does not verify. An end entity that has no certificate yet
 * has no trust anchor to check that signature with, and stops either way. A request whose template or proof of
 * possession the CA refuses is answered with an ip whose status is rejection (RFC 9483 section 3.6.2), MAC-protected,
 * since the request's MAC verified; the end entity then stops, as on any error (section 3.6.1).
 *
 * The shared secret here is the lab's: a fixed, published value, printed on the page. It protects nothing. A real
 * one comes from a random number generator, its entropy at least the security strength of the key material the
 * operation manages, here the new key and the root in caPubs (RFC 9810 section 8.7), and reaches the end entity out
 * of band.
 */
import { hmac } from "@noble/hashes/hmac.js";
import { pbkdf2, pbkdf2Async } from "@noble/hashes/pbkdf2.js";
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import type { CHash } from "@noble/hashes/utils.js";
import { ALGORITHM_BY_OID, issue, keyIdentifier, KU, name as labName, setByName, type Party, type SetName } from "./build";
import {
  CERT_HASHES, certConfBody, certHashFor, encodeHeader, errorBody, FAIL_INFO, pkiconfBody, protectedMessage, PVNO_CMP2021, readCertConf,
  readError, readPkiMessage, rejection, type CertHash, type ReadMessage,
} from "./cmp";
import {
  bitString, concat, context, decode, equalBytes, expect, hex, integer, octetString, oid, readBitStringBytes, readInteger, readOid, seq,
  set as derSet, TAG, tlv, utf8String, type DerNode,
} from "./der";
import { checkCertificatePath, type Hierarchy } from "./hierarchy";
import { ML_DSA, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";
import { MAC_OID, OID, TRAD_OID } from "./oids";
import { checkSignature, commonName, readCertificate, type CertCheck, type Certificate } from "./x509";

const utf8 = (s: string) => new TextEncoder().encode(s);
const EMPTY = new Uint8Array(0);

// --- the lab's shared secret ------------------------------------------------------------------------------------------

/** The reference number the lab's CA issued with the secret: the end entity's name, and its senderKID. */
export const LAB_CMP_REFERENCE = "pqcqkd-lab-device-0001";
/** The sentence the lab's shared secret is made from, printed with it. */
export const LAB_CMP_SECRET_SENTENCE = "PQC-QKD lab CMP shared secret: a published test value, not a secret";

/**
 * The lab's shared secret: the SHA-256 of LAB_CMP_SECRET_SENTENCE written as 64 hexadecimal digits, and those 64
 * characters, in ASCII, as the secret's octets, so that a tool that takes a password as text holds the same octets.
 */
export function labCmpSecret(): { reference: string; text: string; secret: Uint8Array } {
  const text = hex(sha256(utf8(LAB_CMP_SECRET_SENTENCE)));
  return { reference: LAB_CMP_REFERENCE, text, secret: utf8(text) };
}

// --- PBMAC1 and PasswordBasedMac --------------------------------------------------------------------------------------

export const MAC_HASH_NAMES = ["SHA-256", "SHA-384", "SHA-512"] as const;
export type MacHashName = (typeof MAC_HASH_NAMES)[number];
const MAC_HASH: Record<MacHashName, { hmacOid: string; hash: CHash; length: number }> = {
  "SHA-256": { hmacOid: MAC_OID.hmacWithSha256, hash: sha256, length: 32 },
  "SHA-384": { hmacOid: MAC_OID.hmacWithSha384, hash: sha384, length: 48 },
  "SHA-512": { hmacOid: MAC_OID.hmacWithSha512, hash: sha512, length: 64 },
};
const HASH_BY_HMAC_OID: Record<string, MacHashName> = Object.fromEntries(MAC_HASH_NAMES.map((n) => [MAC_HASH[n].hmacOid, n]));
const HMAC_NAME: Record<string, string> = { ...Object.fromEntries(MAC_HASH_NAMES.map((n) => [MAC_HASH[n].hmacOid, `HMAC-${n}`])),
  [MAC_OID.hmacWithSha1]: "HMAC-SHA-1", [MAC_OID.hmacSha1]: "HMAC-SHA-1" };
const OWF_NAME: Record<string, string> = { [TRAD_OID.sha256]: "SHA-256", [TRAD_OID.sha384]: "SHA-384", [TRAD_OID.sha512]: "SHA-512" };

/** What this lab's parties ask of PBMAC1's parameters; the header comment says where each comes from. */
export const PBMAC1_POLICY = { minSaltBytes: 8, minIterations: 1_000, maxIterations: 1_000_000 } as const;
export const DEFAULT_ITERATIONS = 10_000;
export const SALT_BYTES = 16;

/** PBMAC1's parameters as a sender chooses them: one hash for the PRF and the MAC, and the key as long as its output. */
export interface Pbmac1Choice { salt: Uint8Array; iterations: number; hash: MacHashName; keyLength?: number }

/** An HMAC's AlgorithmIdentifier, its parameters NULL. */
const hmacAlgorithm = (hmacOid: string) => seq(oid(hmacOid), tlv(TAG.NULL, EMPTY));

/**
 * id-PBMAC1 with PBMAC1-params { keyDerivationFunc: id-PBKDF2 with PBKDF2-params { salt, iterationCount, keyLength,
 * prf }, messageAuthScheme } (RFC 8018 Appendices A.2 and A.5).
 */
export function pbmac1Algorithm(c: Pbmac1Choice): Uint8Array {
  const h = MAC_HASH[c.hash];
  const pbkdf2Params = seq(octetString(c.salt), integer(c.iterations), integer(c.keyLength ?? h.length), hmacAlgorithm(h.hmacOid));
  return seq(oid(MAC_OID.pbmac1), seq(seq(oid(MAC_OID.pbkdf2), pbkdf2Params), hmacAlgorithm(h.hmacOid)));
}

/** id-PasswordBasedMac with PBMParameter { salt, owf, iterationCount, mac } (RFC 9810 section 5.1.3 on shared secret information). */
export function passwordBasedMacAlgorithm(p: { salt: Uint8Array; iterations: number }): Uint8Array {
  return seq(oid(MAC_OID.passwordBasedMac), seq(octetString(p.salt), seq(oid(TRAD_OID.sha256)), integer(p.iterations),
    hmacAlgorithm(MAC_OID.hmacWithSha256)));
}

/** What a message's protectionAlg is: PBMAC1 with its parameters as sent, PasswordBasedMac, or another algorithm. */
export type ProtectionAlg =
  | { kind: "pbmac1"; kdf: string; salt?: Uint8Array; iterations?: bigint; keyLength?: bigint; prf: string; mac: string }
  | { kind: "passwordBasedMac"; salt: Uint8Array; owf: string; iterations: bigint; mac: string }
  | { kind: "other"; oid: string };

export function readProtectionAlg(alg: DerNode): ProtectionAlg {
  const [id, params] = expect(alg, TAG.SEQUENCE, "protectionAlg").children;
  const algOid = readOid(id);
  if (algOid === MAC_OID.pbmac1) {
    const [kdf, mac] = expect(params, TAG.SEQUENCE, "PBMAC1-params").children;
    const [kdfOid, kdfParams] = expect(kdf, TAG.SEQUENCE, "keyDerivationFunc").children;
    const out: ProtectionAlg = { kind: "pbmac1", kdf: readOid(kdfOid), prf: MAC_OID.hmacWithSha1,
      mac: readOid(expect(mac, TAG.SEQUENCE, "messageAuthScheme").children[0]) };
    if (out.kdf !== MAC_OID.pbkdf2) return out;
    const [salt, count, ...rest] = expect(kdfParams, TAG.SEQUENCE, "PBKDF2-params").children;
    // salt is a CHOICE: an OCTET STRING, or an AlgorithmIdentifier RFC 8018 reserves and defines no source for.
    if (salt.tag === TAG.OCTET_STRING) out.salt = salt.value;
    out.iterations = readInteger(count);
    for (const r of rest) {
      if (r.tag === TAG.INTEGER) out.keyLength = readInteger(r);
      // prf DEFAULT algid-hmacWithSHA1 (RFC 8018 Appendix A.2): absent, it is HMAC-SHA-1.
      if (r.tag === TAG.SEQUENCE) out.prf = readOid(r.children[0]);
    }
    return out;
  }
  if (algOid === MAC_OID.passwordBasedMac) {
    const [salt, owf, count, mac] = expect(params, TAG.SEQUENCE, "PBMParameter").children;
    return { kind: "passwordBasedMac", salt: expect(salt, TAG.OCTET_STRING, "salt").value, owf: readOid(owf.children[0]),
      iterations: readInteger(count), mac: readOid(mac.children[0]) };
  }
  return { kind: "other", oid: algOid };
}

/** What a protectionAlg is, in words, for a check's detail. */
export function describeProtectionAlg(a: ProtectionAlg): string {
  if (a.kind === "pbmac1") {
    return `PBMAC1: ${a.kdf === MAC_OID.pbkdf2 ? "PBKDF2" : `a KDF ${a.kdf}`} with ${HMAC_NAME[a.prf] ?? a.prf}, ${a.salt?.length ?? 0} octets of salt, `
      + `${a.iterations ?? "no"} iterations and ${a.keyLength === undefined ? "no key length" : `a key of ${a.keyLength} octets`}; ${HMAC_NAME[a.mac] ?? a.mac}`;
  }
  if (a.kind === "passwordBasedMac") {
    return `PasswordBasedMac: ${OWF_NAME[a.owf] ?? a.owf} as the one-way function, ${a.iterations} times, ${a.salt.length} octets of salt; ${HMAC_NAME[a.mac] ?? a.mac}`;
  }
  return ALGORITHM_BY_OID[a.oid] ? `a signature, ${ALGORITHM_BY_OID[a.oid].name}` : `algorithm ${a.oid}`;
}

/** Why this lab's parties do not take these PBMAC1 parameters, or null when they do. */
export function pbmac1Refusal(a: Extract<ProtectionAlg, { kind: "pbmac1" }>): string | null {
  if (a.kdf !== MAC_OID.pbkdf2) return "the key derivation function is not PBKDF2, the one RFC 8018 section 7.1 allows";
  const prf = HASH_BY_HMAC_OID[a.prf];
  const mac = HASH_BY_HMAC_OID[a.mac];
  if (!prf) return `the PRF is ${HMAC_NAME[a.prf] ?? a.prf}, not HMAC with SHA-256, SHA-384 or SHA-512`;
  if (!mac) return `the MAC is ${HMAC_NAME[a.mac] ?? a.mac}, not HMAC with SHA-256, SHA-384 or SHA-512`;
  if (!a.salt) return "the salt is not given as an octet string";
  if (a.salt.length < PBMAC1_POLICY.minSaltBytes) {
    return `the salt is ${a.salt.length} octets, under the ${PBMAC1_POLICY.minSaltBytes} RFC 8018 section 4.1 recommends`;
  }
  if (a.iterations === undefined || a.iterations < BigInt(PBMAC1_POLICY.minIterations)) {
    return `the iteration count is ${a.iterations ?? "absent"}, under the 1,000 RFC 8018 section 4.2 recommends as a minimum`;
  }
  if (a.iterations > BigInt(PBMAC1_POLICY.maxIterations)) {
    return `the iteration count is ${a.iterations}, over this party's limit of 1,000,000 for a message it has not authenticated yet`;
  }
  if (a.keyLength === undefined) return "no key length is given, and this party derives a key only of a length the message names";
  if (a.keyLength !== BigInt(MAC_HASH[mac].length)) {
    return `the key length is ${a.keyLength} octets, not the ${MAC_HASH[mac].length} of ${HMAC_NAME[a.mac]}'s output, which this party asks for`;
  }
  return null;
}

/**
 * PBMAC1 (RFC 8018 section 7.1): DK = PBKDF2(PRF, secret, salt, c, dkLen), then the MAC of `message` under DK. It
 * computes what the parameters say, whether or not a party would take them (`pbmac1Refusal`); it throws only for
 * parameters this code cannot compute with.
 */
export function pbmac1(secret: Uint8Array, a: Extract<ProtectionAlg, { kind: "pbmac1" }>, message: Uint8Array): Uint8Array {
  const prf = HASH_BY_HMAC_OID[a.prf];
  const mac = HASH_BY_HMAC_OID[a.mac];
  if (a.kdf !== MAC_OID.pbkdf2 || !prf || !mac || !a.salt || a.iterations === undefined || a.keyLength === undefined) {
    throw new Error(`PBMAC1 cannot be computed from ${describeProtectionAlg(a)}`);
  }
  const id = keyId(prf, secret, a.salt, Number(a.iterations), Number(a.keyLength));
  if (lastKey?.id !== id) lastKey = { id, key: pbkdf2(MAC_HASH[prf].hash, secret, a.salt, { c: Number(a.iterations), dkLen: Number(a.keyLength) }) };
  return hmac(MAC_HASH[mac].hash, lastKey.key, message);
}

/** The last key PBKDF2 gave: every MAC of an exchange is under one, and 100,000 iterations take a third of a second. */
let lastKey: { id: string; key: Uint8Array } | undefined;
const keyId = (prf: MacHashName, secret: Uint8Array, salt: Uint8Array, c: number, dkLen: number) => [prf, hex(secret), hex(salt), c, dkLen].join("/");
/** The key of `choice` derived ahead of its exchange, a slice at a time, so that a page is not held while it is. */
async function deriveAhead(secret: Uint8Array, choice: Pbmac1Choice): Promise<void> {
  const h = MAC_HASH[choice.hash];
  const key = await pbkdf2Async(h.hash, secret, choice.salt, { c: choice.iterations, dkLen: choice.keyLength ?? h.length });
  lastKey = { id: keyId(choice.hash, secret, choice.salt, choice.iterations, choice.keyLength ?? h.length), key };
}

/**
 * PasswordBasedMac with SHA-256 and HMAC-SHA-256 (RFC 9810 section 5.1.3 on shared secret information): the one-way function applied
 * iterationCount times, first to the secret with the salt appended, and the result the HMAC's key. Here only so that
 * the page can send a request protected the older way, for its CA to refuse; the CA computes none.
 */
export function passwordBasedMac(secret: Uint8Array, p: { salt: Uint8Array; iterations: number }, message: Uint8Array): Uint8Array {
  let key = sha256(concat(secret, p.salt));
  for (let i = 1; i < p.iterations; i++) key = sha256(key);
  return hmac(sha256, key, message);
}

// --- encoding ---------------------------------------------------------------------------------------------------------

/** The PKIBody choices of this exchange (RFC 9810 section 5.1.2). */
export const MAC_BODY = { ir: 0, ip: 1, pkiconf: 19, error: 23, certConf: 24 } as const;
export type MacMessageName = keyof typeof MAC_BODY;
const ACCEPTED = 0n;
const REJECTION = 2n;
const bitOf = (n: (typeof FAIL_INFO)[number]) => FAIL_INFO.indexOf(n);

/** A Name of one RDN, a commonName: what RFC 9483 section 4.1.5 asks of the sender of a MAC-protected message. */
export const referenceName = (reference: string) => seq(derSet(seq(oid(OID.commonName), utf8String(reference))));

/** A PKIMessage protected with a MAC: header, body, the MAC as the protection, and extraCerts when there are any. */
function macMessage(header: Uint8Array, body: Uint8Array, mac: Uint8Array, extraCerts: Uint8Array[] = []): Uint8Array {
  return seq(header, body, context(0, bitString(mac)), ...(extraCerts.length ? [context(1, seq(...extraCerts))] : []));
}

/**
 * ir: one CertReqMsg with certReqId 0, the subject's name and key in the template, and proof of possession by
 * `signature` over the DER of the certReq (signature [1] POPOSigningKey, its poposkInput omitted).
 */
export function certRequest(subject: Uint8Array, spki: Uint8Array): Uint8Array {
  return seq(integer(0), seq(context(5, subject), tlv(0xa6, decode(spki).value)));
}
export function irBody(certReq: Uint8Array, algorithm: Uint8Array, signature: Uint8Array): Uint8Array {
  return context(MAC_BODY.ir, seq(seq(certReq, tlv(0xa1, concat(algorithm, bitString(signature))))));
}

/** ip: the certificate in certOrEncCert's certificate [0], accepted, with `caPubs` when given. */
export function ipBody(certReqId: bigint, certificate: Uint8Array, caPubs: Uint8Array[] = []): Uint8Array {
  const response = seq(integer(certReqId), seq(integer(ACCEPTED)), seq(context(0, certificate)));
  return context(MAC_BODY.ip, seq(...(caPubs.length ? [context(1, seq(...caPubs))] : []), seq(response)));
}

/** ip: a rejection, without a certifiedKeyPair (RFC 9483 section 3.6.2). */
export function ipRejectionBody(certReqId: bigint, bits: readonly number[], why: string): Uint8Array {
  return context(MAC_BODY.ip, seq(seq(seq(integer(certReqId), rejection(bits, why)))));
}

// --- reading ----------------------------------------------------------------------------------------------------------

export interface ReadIr {
  certReqId: bigint;
  /** The DER of the certReq, which the proof of possession signs. */
  certReq: Uint8Array;
  subject?: DerNode;
  spki?: Uint8Array;
  pop: { kind: "signature"; algorithm: DerNode; signature: Uint8Array; hasInput: boolean } | { kind: "none" } | { kind: "other"; tag: number };
}

export function readIr(body: DerNode): ReadIr {
  const msg = expect(body, TAG.SEQUENCE, "CertReqMessages").children[0];
  const [certReq, popo] = expect(msg, TAG.SEQUENCE, "CertReqMsg").children;
  const [id, template] = expect(certReq, TAG.SEQUENCE, "CertRequest").children;
  const out: ReadIr = { certReqId: readInteger(id), certReq: certReq.raw, pop: { kind: "none" } };
  for (const f of template.children) {
    if (f.tag === 0xa5) out.subject = f.children[0];
    if (f.tag === 0xa6) out.spki = tlv(TAG.SEQUENCE, f.value);
  }
  if (popo?.tag === 0xa1) {
    const hasInput = popo.children[0]?.tag === 0xa0;
    const [algorithm, signature] = popo.children.slice(hasInput ? 1 : 0);
    out.pop = { kind: "signature", algorithm, signature: readBitStringBytes(signature), hasInput };
  } else if (popo) {
    out.pop = { kind: "other", tag: popo.tag };
  }
  return out;
}

export interface ReadIp {
  caPubs: Uint8Array[];
  certReqId: bigint;
  status: bigint;
  statusString: string[];
  failInfo: number[];
  certificate?: Uint8Array;
}

export function readIp(body: DerNode): ReadIp {
  const parts = expect(body, TAG.SEQUENCE, "CertRepMessage").children;
  const caPubs = parts[0]?.tag === 0xa1 ? parts[0].children[0].children.map((c) => c.raw) : [];
  const responses = parts.find((c) => c.tag === TAG.SEQUENCE);
  const [id, status, certifiedKeyPair] = expect(responses?.children[0], TAG.SEQUENCE, "CertResponse").children;
  // PKIStatusInfo is ErrorMsgContent's first field: read as one, for its status, its text and its failInfo bits.
  const info = readError(decode(seq(status.raw)));
  const certOrEncCert = certifiedKeyPair?.tag === TAG.SEQUENCE ? certifiedKeyPair.children[0] : undefined;
  return { caPubs, certReqId: readInteger(id), status: info.status, statusString: info.statusString, failInfo: info.failInfo,
    ...(certOrEncCert?.tag === 0xa0 ? { certificate: certOrEncCert.children[0].raw } : {}) };
}

// --- the exchange -----------------------------------------------------------------------------------------------------

export type MacParty = "end entity" | "issuing CA";
export interface CmpMacMessage { name: MacMessageName; from: MacParty; der: Uint8Array }
export interface CmpMacCheck extends CertCheck { by: MacParty; on: MacMessageName }

export const CMP_MAC_CHECK = {
  decodes: "the message, and what it carries, decode",
  body: "the body is the message expected",
  version: "the version is cmp2021",
  algorithm: "the protection is PBMAC1",
  parameters: "PBMAC1's parameters are ones this party takes",
  reference: "senderKID names secret information this party holds",
  mac: "the MAC verifies with the shared secret",
  transaction: "the transactionID is the request's",
  senderNonce: "senderNonce is there, 128 bits or more",
  nonce: "recipNonce is the nonce this party sent",
  template: "the template holds a name and a well-formed ML-DSA key",
  pop: "proof of possession: the signature over the certReq verifies with the new key",
  accepted: "the request was accepted, and a certificate came",
  path: "the certificate chains to the root in caPubs, through extraCerts",
  sameKey: "the certificate holds the end entity's key and name",
  hashAlg: "the hash is named, by hashAlg or by the signature algorithm",
  certHash: "certHash is the hash of the certificate the CA issued",
  errorSigned: "the error is signed, and verifies with the certificate it carries",
  rejection: "the error is a rejection that names why",
} as const;

/** Each way the page breaks the exchange, the message it breaks, who must stop and the failInfo the CA answers with. */
export const CMP_MAC_TAMPERS = [
  { id: "wrong-secret", label: "Protect the request with another secret", on: "ir", stops: "issuing CA", failInfo: "badMessageCheck" },
  { id: "salt-changed", label: "Change the salt after the request is protected", on: "ir", stops: "issuing CA", failInfo: "badMessageCheck" },
  { id: "iterations-changed", label: "Change the iteration count after the request is protected", on: "ir", stops: "issuing CA", failInfo: "badMessageCheck" },
  { id: "truncated-mac", label: "Cut the request's MAC to half its length", on: "ir", stops: "issuing CA", failInfo: "badMessageCheck" },
  { id: "unknown-reference", label: "Name a reference number the CA does not know", on: "ir", stops: "issuing CA", failInfo: "badMessageCheck" },
  { id: "password-based-mac", label: "Protect the request with PasswordBasedMac, the older algorithm", on: "ir", stops: "issuing CA", failInfo: "badAlg" },
  { id: "weak-iterations", label: "Protect the request with 100 PBKDF2 iterations", on: "ir", stops: "issuing CA", failInfo: "badAlg" },
  { id: "short-salt", label: "Protect the request with a 4-octet salt", on: "ir", stops: "issuing CA", failInfo: "badAlg" },
  { id: "pop", label: "Change one byte of the proof of possession", on: "ir", stops: "issuing CA", failInfo: "badPOP" },
  { id: "ip-mac", label: "Change one byte of the response's MAC", on: "ip", stops: "end entity", failInfo: null },
] as const;
export type CmpMacTamperId = (typeof CMP_MAC_TAMPERS)[number]["id"];

export interface CmpMacRun {
  set: SetName;
  /** The reference number the end entity names, and PBMAC1's parameters as it chose them. */
  reference: string;
  choice: Pbmac1Choice;
  messages: CmpMacMessage[];
  checks: CmpMacCheck[];
  /** The certificate the end entity took, if it did, and the root it then trusts. */
  certificate?: Uint8Array;
  trustAnchor?: Uint8Array;
  /** Whether the CA may publish the certificate: only after a good certConf. */
  published: boolean;
  /** The end entity's ML-DSA seed, for the CI export of what /ca makes; the page neither shows nor saves it. */
  keySeed: Uint8Array;
  stop?: { by: MacParty; on: MacMessageName; why: string };
  tamper?: CmpMacTamperId;
}

/** Where a party's checks go, and where it stopped: a run's record, or one request's at a CA served over HTTP (cmpServer.ts). */
export type MacLedger = Pick<CmpMacRun, "checks" | "stop">;
type Ledger = MacLedger;

function note(l: Ledger, by: MacParty, on: MacMessageName, name: string, ok: boolean, detail: string): boolean {
  l.checks.push({ by, on, name, ok, detail });
  return ok;
}

/** Whether `by` found anything wrong with `on`; if so the exchange stops there. */
function stops(l: Ledger, by: MacParty, on: MacMessageName): boolean {
  const failed = l.checks.filter((c) => c.by === by && c.on === on && !c.ok);
  if (!failed.length) return false;
  l.stop = { by, on, why: failed.map((c) => c.name).join("; ") };
  return true;
}

/** The secrets a party holds, by reference number. */
export type Secrets = Readonly<Record<string, Uint8Array>>;

/**
 * What every recipient checks of a MAC-protected message: the body, the version, that the protection is PBMAC1 with
 * parameters it takes, that senderKID names a secret it holds (and that the sender's commonName, if it has one, is
 * that reference), and the MAC; then the transaction and the nonce it answers. The MAC is computed only once the
 * algorithm, its parameters and the reference pass. Returns the secret's reference when the MAC verified.
 */
function received(l: Ledger, by: MacParty, m: ReadMessage, name: MacMessageName, secrets: Secrets, transactionID: Uint8Array | undefined,
  nonce?: Uint8Array): string | undefined {
  note(l, by, name, CMP_MAC_CHECK.body, m.bodyType === MAC_BODY[name],
    `PKIBody choice [${m.bodyType}]${m.bodyType === MAC_BODY[name] ? `, ${name}` : `; ${name} is [${MAC_BODY[name]}]`}`);
  note(l, by, name, CMP_MAC_CHECK.version, m.pvno === PVNO_CMP2021, `pvno ${m.pvno}${m.pvno === 2n ? ", cmp2000" : ""}`);
  const alg = protectionOf(m);
  const isPbmac1 = alg?.kind === "pbmac1";
  note(l, by, name, CMP_MAC_CHECK.algorithm, isPbmac1, !alg ? "no protectionAlg that decodes"
    : isPbmac1 ? "id-PBMAC1, the MAC RFC 9481 section 7.1 makes mandatory"
      : alg.kind === "passwordBasedMac" ? `${describeProtectionAlg(alg)}. This party takes PBMAC1 alone: RFC 9481 section 7.1 lists `
        + "PasswordBasedMac as optional and recommends PBMAC1 instead, and RFC 9810 section 5.1.3 on shared secret information keeps it for backward compatibility"
        : `${describeProtectionAlg(alg)}: every message of this exchange is MAC-protected (RFC 9483 section 4.1.5)`);
  const refusal = alg?.kind === "pbmac1" ? pbmac1Refusal(alg) : undefined;
  if (alg?.kind === "pbmac1") note(l, by, name, CMP_MAC_CHECK.parameters, !refusal, refusal ?? describeProtectionAlg(alg));
  const reference = m.senderKID ? new TextDecoder().decode(m.senderKID) : undefined;
  const secret = reference === undefined ? undefined : secrets[reference];
  let senderCn: string | undefined;
  try {
    senderCn = commonName(m.sender);
  } catch {
    senderCn = undefined;
  }
  // A CA's messages name the CA as sender and carry the reference in senderKID (RFC 9810 Appendix C.4); the end
  // entity's carry it in both (RFC 9483 section 4.1.5), or name nobody, a NULL-DN (RFC 9810 section 5.1.1).
  const named = by === "end entity" || senderCn === undefined || senderCn === reference;
  note(l, by, name, CMP_MAC_CHECK.reference, !!secret && named, reference === undefined ? "no senderKID"
    : !secret ? "this party holds no secret information under the reference senderKID gives"
      : !named ? "the sender's commonName is not the reference senderKID gives (RFC 9483 section 4.1.5)"
        : `the reference of ${m.senderKID!.length} octets senderKID gives`);
  let verified = false;
  if (alg?.kind === "pbmac1" && !refusal && secret && named) {
    const mac = pbmac1(secret, alg, m.protectedPart);
    verified = !!m.protection && equalBytes(m.protection, mac);
    note(l, by, name, CMP_MAC_CHECK.mac, verified, verified ? `${mac.length} octets over the ${m.protectedPart.length}-byte ProtectedPart`
      : !m.protection ? "the message carries no protection"
        : m.protection.length !== mac.length ? `the protection is ${m.protection.length} octets, and ${HMAC_NAME[alg.mac]} gives ${mac.length}`
          : "the protection is not the MAC this party computes with its secret over the ProtectedPart");
  }
  if (transactionID) note(l, by, name, CMP_MAC_CHECK.transaction, !!m.transactionID && equalBytes(m.transactionID, transactionID), "transactionID");
  else note(l, by, name, CMP_MAC_CHECK.transaction, !!m.transactionID?.length, m.transactionID?.length ? `${m.transactionID.length} octets` : "none");
  if (nonce) note(l, by, name, CMP_MAC_CHECK.nonce, !!m.recipNonce && equalBytes(m.recipNonce, nonce), "recipNonce");
  else note(l, by, name, CMP_MAC_CHECK.senderNonce, (m.senderNonce?.length ?? 0) >= 16, `${m.senderNonce?.length ?? 0} octets`);
  return verified ? reference : undefined;
}

/**
 * The failInfo bits for the header and protection checks of a request that failed (RFC 9483 section 3.5; RFC 9810's
 * PKIFailureInfo). A protection that is no password-based MAC at all is wrongIntegrity, "password based instead of
 * signature or vice versa"; a password-based MAC the CA does not take is badAlg.
 */
export function headerFailInfo(l: Ledger, on: MacMessageName, kind: ProtectionAlg["kind"] | undefined): number[] {
  const failed = new Set(l.checks.filter((c) => c.by === "issuing CA" && c.on === on && !c.ok).map((c) => c.name));
  const bits: number[] = [];
  if (failed.has(CMP_MAC_CHECK.algorithm)) bits.push(bitOf(kind === "passwordBasedMac" ? "badAlg" : "wrongIntegrity"));
  if (failed.has(CMP_MAC_CHECK.parameters)) bits.push(bitOf("badAlg"));
  if (failed.has(CMP_MAC_CHECK.reference) || failed.has(CMP_MAC_CHECK.mac)) bits.push(bitOf("badMessageCheck"));
  if (failed.has(CMP_MAC_CHECK.body)) bits.push(bitOf("badRequest"));
  if (failed.has(CMP_MAC_CHECK.transaction)) bits.push(bitOf("badDataFormat"));
  if (failed.has(CMP_MAC_CHECK.senderNonce)) bits.push(bitOf("badSenderNonce"));
  if (failed.has(CMP_MAC_CHECK.nonce)) bits.push(bitOf("badRecipientNonce"));
  if (failed.has(CMP_MAC_CHECK.version)) bits.push(bitOf("unsupportedVersion"));
  return [...new Set(bits)].sort((a, b) => a - b);
}

/** What kind of protection a message names, or undefined when its protectionAlg is absent or does not decode. */
export function protectionOf(m: ReadMessage): ProtectionAlg | undefined {
  try {
    return m.protectionAlg ? readProtectionAlg(m.protectionAlg) : undefined;
  } catch {
    return undefined;
  }
}

/** The issuing CA reads ir: as any recipient, then the template's ML-DSA key and the proof of possession. */
function caReadsIr(l: Ledger, ir: ReadMessage, secrets: Secrets): { req?: ReadIr; set?: MlDsaSet; publicKey?: Uint8Array; reference?: string } {
  const reference = received(l, "issuing CA", ir, "ir", secrets, undefined);
  if (l.checks.some((c) => c.on === "ir" && !c.ok)) return {};
  const req = readIr(ir.body);
  let set: MlDsaSet | undefined;
  let publicKey: Uint8Array | undefined;
  try {
    const [algorithm, key] = expect(decode(req.spki!), TAG.SEQUENCE, "SubjectPublicKeyInfo").children;
    set = ML_DSA[readOid(algorithm.children[0])];
    publicKey = readBitStringBytes(key);
  } catch {
    set = undefined;
  }
  const keyOk = !!set && !!publicKey && publicKey.length === set.pkBytes && !!req.subject;
  note(l, "issuing CA", "ir", CMP_MAC_CHECK.template, keyOk,
    `${set?.name ?? "not an ML-DSA"} key of ${publicKey?.length ?? 0} bytes, subject ${req.subject ? "present" : "absent"}`);
  let proved = false;
  let how = "no proof of possession by signature";
  if (req.pop.kind === "signature" && keyOk) {
    let popSet: MlDsaSet | undefined;
    try {
      popSet = ML_DSA[readOid(req.pop.algorithm.children[0])];
    } catch {
      popSet = undefined;
    }
    if (req.pop.hasInput) how = "poposkInput is there, which the template's subject and key make unnecessary (RFC 9810 section 5.2.8 on POPOSigningKey)";
    else if (popSet !== set) how = "the signature's algorithm is not the key's";
    else {
      proved = verifyMlDsa(set!, publicKey!, req.certReq, req.pop.signature);
      how = proved ? `${set!.name} over the ${req.certReq.length}-byte DER of the certReq`
        : "the signature does not verify over the DER of the certReq with the key in the template";
    }
  }
  note(l, "issuing CA", "ir", CMP_MAC_CHECK.pop, proved, how);
  return { req, ...(set ? { set } : {}), ...(publicKey ? { publicKey } : {}), ...(reference ? { reference } : {}) };
}

/**
 * The end entity reads ip: as any recipient, the request accepted, then the certificate: its path to the root the
 * MAC-protected caPubs carried, through the CA certificates of extraCerts (which no protection covers, so they are
 * taken only as far as the path's checks pass), and its key and name the ones asked for.
 */
function eeReadsIp(l: Ledger, ip: ReadMessage, secrets: Secrets, transactionID: Uint8Array, nonce: Uint8Array, asked: { publicKey: Uint8Array; subject: Uint8Array },
  at: Date): { certificate?: Uint8Array; cert?: Certificate; trustAnchor?: Uint8Array } {
  received(l, "end entity", ip, "ip", secrets, transactionID, nonce);
  if (stops(l, "end entity", "ip")) return {};
  const rep = readIp(ip.body);
  const named = rep.failInfo.map((b) => FAIL_INFO[b] ?? `bit ${b}`).join(", ");
  note(l, "end entity", "ip", CMP_MAC_CHECK.accepted, rep.status === ACCEPTED && !!rep.certificate, rep.status === ACCEPTED
    ? (rep.certificate ? "status accepted" : "status accepted, and no certificate")
    : `status ${rep.status}${rep.status === REJECTION ? " (rejection)" : ""}${named ? `, failInfo ${named}` : ""}`
      + `${rep.statusString.length ? `: "${rep.statusString.join(" ")}"` : ""}; it sends no certConf (RFC 9483 section 4.1.1)`);
  if (stops(l, "end entity", "ip")) return {};
  const certificate = rep.certificate!;
  const cert = readCertificate(certificate);
  // The path, root first: from the certificate up, each issuer found by its name among caPubs and extraCerts.
  const pool = [...rep.caPubs, ...ip.extraCerts].map((der) => ({ der, cert: readCertificate(der) }));
  const path: { der: Uint8Array; cert: Certificate }[] = [{ der: certificate, cert }];
  while (path.length <= pool.length && !equalBytes(path[0].cert.issuer.raw, path[0].cert.subject.raw)) {
    const issuer = pool.find((c) => equalBytes(c.cert.subject.raw, path[0].cert.issuer.raw));
    if (!issuer) break;
    path.unshift(issuer);
  }
  const anchored = rep.caPubs.length === 1 && equalBytes(path[0].der, rep.caPubs[0]);
  const failed = anchored ? checkCertificatePath(path.map((p) => p.cert), at).flatMap((checks, i) => checks.filter((c) => !c.ok)
    .map((c) => `certificate ${i + 1}: ${c.name}`)) : [];
  note(l, "end entity", "ip", CMP_MAC_CHECK.path, anchored && !failed.length, !anchored
    ? (rep.caPubs.length !== 1 ? `caPubs holds ${rep.caPubs.length} certificates, not the one trust anchor` : "no path from the certificate reaches the root in caPubs")
    : failed.length ? failed.join("; ")
      : `${path.length} certificates, each passing its checks; the root is trusted because the MAC covers caPubs (RFC 9810 section 5.3.2)`);
  const same = equalBytes(cert.publicKey, asked.publicKey) && equalBytes(cert.subject.raw, asked.subject);
  note(l, "end entity", "ip", CMP_MAC_CHECK.sameKey, same, `${cert.publicKey.length}-byte key, subject ${commonName(cert.subject) ?? "without a commonName"}`);
  if (stops(l, "end entity", "ip")) return { certificate };
  return { certificate, cert, trustAnchor: rep.caPubs[0] };
}

const CERT_HASH_BY_OID: Record<string, CertHash> = Object.fromEntries(CERT_HASHES.map((h) => [h.oid, h]));

/** The issuing CA reads certConf: as any recipient, then certHash, the hash of `issued`, named as section 5.3.18 has it. */
function caReadsCertConf(l: Ledger, cc: ReadMessage, secrets: Secrets, issued: Uint8Array, transactionID: Uint8Array, nonce: Uint8Array) {
  received(l, "issuing CA", cc, "certConf", secrets, transactionID, nonce);
  if (l.checks.some((c) => c.on === "certConf" && !c.ok)) return;
  const status = readCertConf(cc.body);
  const signatureOid = readOid(readCertificate(issued).outerAlgorithm.children[0]);
  const algName = ALGORITHM_BY_OID[signatureOid]?.name ?? signatureOid;
  const own = ALGORITHM_BY_OID[signatureOid] ? certHashFor(signatureOid) : undefined;
  const used = status.hashAlg !== undefined ? CERT_HASH_BY_OID[status.hashAlg] : own && !own.inHashAlg ? own.hash : undefined;
  note(l, "issuing CA", "certConf", CMP_MAC_CHECK.hashAlg, !!used, status.hashAlg !== undefined
    ? (used ? `hashAlg names ${used.name}` : `hashAlg ${status.hashAlg} is not a hash this CA computes`)
    : used ? `${used.name}, the pre-hash ${algName} names; no hashAlg, as RFC 9810 section 5.3.18 asks`
      : `no hashAlg, and ${algName} names no hash for the certificate (RFC 9810 section 5.3.18)`);
  const same = !!used && equalBytes(status.certHash, used.hash(issued));
  note(l, "issuing CA", "certConf", CMP_MAC_CHECK.certHash, same, same ? "the end entity took the certificate the CA issued"
    : "the hash is not the hash of the certificate the CA issued");
}

/** The end entity reads an error the CA answered its request with: what it can check without a trust anchor. */
function eeReadsError(l: Ledger, m: ReadMessage, transactionID: Uint8Array, nonce: Uint8Array) {
  note(l, "end entity", "error", CMP_MAC_CHECK.body, m.bodyType === MAC_BODY.error, `PKIBody choice [${m.bodyType}]`);
  note(l, "end entity", "error", CMP_MAC_CHECK.version, m.pvno === PVNO_CMP2021, `pvno ${m.pvno}`);
  let signed = false;
  let signer = "no certificate in extraCerts";
  try {
    const cert = readCertificate(m.extraCerts[0]);
    signer = commonName(cert.subject) ?? "a certificate without a commonName";
    signed = !!m.protectionAlg && !!m.protection
      && checkSignature({ outerAlgorithm: m.protectionAlg, signature: m.protection, tbs: m.protectedPart }, cert.publicKey, "ProtectedPart").every((c) => c.ok);
  } catch {
    signed = false;
  }
  note(l, "end entity", "error", CMP_MAC_CHECK.errorSigned, signed, signed
    ? `signed by "${signer}", as RFC 9810 section 5.3.21 has a CA sign an error; the end entity holds no trust anchor yet, so it cannot tell `
      + "whose certificate that is, and it stops either way (RFC 9483 section 3.6.1)"
    : `the signature does not verify with the certificate the message carries (${signer})`);
  note(l, "end entity", "error", CMP_MAC_CHECK.transaction, !!m.transactionID && equalBytes(m.transactionID, transactionID), "transactionID");
  note(l, "end entity", "error", CMP_MAC_CHECK.nonce, !!m.recipNonce && equalBytes(m.recipNonce, nonce), "recipNonce");
  const e = readError(m.body);
  const named = e.failInfo.map((b) => FAIL_INFO[b] ?? `bit ${b}`).join(", ");
  note(l, "end entity", "error", CMP_MAC_CHECK.rejection, e.status === REJECTION && e.failInfo.length > 0,
    `status ${e.status} (rejection is 2), failInfo ${named || "none"}${e.statusString.length ? `: "${e.statusString.join(" ")}"` : ""}`);
}

/** A sentence for an error's statusString: the checks that failed, with what the CA found. */
export function whyRefused(l: Ledger, on: MacMessageName): string {
  return l.checks.filter((c) => c.by === "issuing CA" && c.on === on && !c.ok).map((c) => `${c.name}: ${c.detail}`).join("; ").slice(0, 400);
}

/**
 * The issuing CA's error message for a request it cannot take (RFC 9810 section 5.3.21): a rejection with the failInfo
 * bits of the checks that failed, in cmp2021, answering the request's transaction and senderNonce, signed with the
 * CA's key, its certificate in extraCerts.
 */
export async function caError(ca: { party: Party; der: Uint8Array }, request: ReadMessage, bits: number[], why: string, random: (n: number) => Uint8Array,
  at: Date): Promise<Uint8Array> {
  const header = encodeHeader({ sender: ca.party.name, recipient: request.sender.raw, messageTime: at,
    protectionAlg: seq(oid(ca.party.alg.oid)), senderKID: ca.party.keyId, transactionID: request.transactionID ?? EMPTY,
    senderNonce: random(16), ...(request.senderNonce ? { recipNonce: request.senderNonce } : {}) });
  return protectedMessage(header, errorBody(bits, why), ca.party, [ca.der]);
}

/**
 * The issuing CA of `h` answering an ir another implementation sent (the CI's exchange with OpenSSL's cmp client,
 * checklist row 4.4h.103): its checks of the request, as runCmpMac's CA makes them, and, where its header or its
 * protection fails them, the error message it answers with. A request that passes is answered by runCmpMac's ip; this
 * function does not serve that, and says so by answering nothing.
 */
export async function caAnswersIr(h: Hierarchy, secrets: Secrets, der: Uint8Array, random: (n: number) => Uint8Array, at: Date):
  Promise<{ checks: CmpMacCheck[]; protection?: ProtectionAlg; error?: Uint8Array }> {
  const ca = h.tiers[2];
  if (!ca.cert || !ca.der) throw new Error("CMP needs the issuing CA's certificate");
  const l: Ledger = { checks: [] };
  const request = readPkiMessage(der);
  caReadsIr(l, request, secrets);
  const protection = protectionOf(request);
  const bits = headerFailInfo(l, "ir", protection?.kind);
  if (!bits.length) return { checks: l.checks, ...(protection ? { protection } : {}) };
  return { checks: l.checks, ...(protection ? { protection } : {}),
    error: await caError({ party: ca.party, der: ca.der }, request, bits, whyRefused(l, "ir"), random, at) };
}

/**
 * PBMAC1 over `part` with the parameters of the AlgorithmIdentifier `alg`, as a sender computes it: a sender may choose
 * parameters a recipient refuses, and the MAC is computed as PBMAC1 defines it either way.
 */
function macOver(secret: Uint8Array, alg: Uint8Array, part: Uint8Array): Uint8Array {
  const a = readProtectionAlg(decode(alg));
  if (a.kind !== "pbmac1") throw new Error("not PBMAC1");
  return pbmac1(secret, a, part);
}

/**
 * What the issuing CA keeps of an ir it answered with a certificate, to read the certConf that follows and to answer
 * it: the certificate, the ip's senderNonce, which certConf's recipNonce must be, the request's certReqId, and the
 * header fields its messages of the operation repeat (the request's protectionAlg, which stays constant through it,
 * RFC 9483 section 4.1.5; its senderKID; its sender, as recipient; its transactionID).
 */
export interface MacIssued {
  certificate: Uint8Array;
  ipNonce: Uint8Array;
  certReqId: bigint;
  protectionAlg: Uint8Array;
  senderKID: Uint8Array;
  recipient: Uint8Array;
  transactionID: Uint8Array;
}

/** The header of a message the issuing CA sends in the operation `issued` opened. */
function caMacHeader(ca: Party, issued: MacIssued, senderNonce: Uint8Array, recipNonce: Uint8Array, at: Date): Uint8Array {
  return encodeHeader({ sender: ca.name, recipient: issued.recipient, messageTime: at, protectionAlg: issued.protectionAlg,
    senderKID: issued.senderKID, transactionID: issued.transactionID, senderNonce, recipNonce });
}

/**
 * The issuing CA of `h` answering the ir `ir`: runCmpMac's CA, and the CA cmpServer.ts serves over HTTP. Its checks
 * (caReadsIr) go into `l`; where they fail, it stops there, and answers with an error message it signs for a header
 * or a protection it cannot take (RFC 9810 section 5.3.21), or with an ip that rejects, MAC-protected like the request,
 * for a template or a proof of possession it refuses (RFC 9483 section 3.6.2). Otherwise it issues the certificate
 * (digitalSignature alone) and returns it in an ip MAC-protected with the request's parameters, the root in caPubs
 * and the two CA certificates between in extraCerts. `breakMac` changes one byte of that ip's MAC (the page's "ip-mac").
 */
export async function caAnswersIrMessage(l: Ledger, h: Hierarchy, secrets: Secrets, ir: ReadMessage, random: (n: number) => Uint8Array,
  at: Date, breakMac = false): Promise<{ message: CmpMacMessage; issued?: MacIssued }> {
  const [root, intermediate, ca] = h.tiers;
  if (!root.der || !intermediate.der || !ca.cert || !ca.der) throw new Error("CMP needs the hierarchy's three CA certificates");
  const got = caReadsIr(l, ir, secrets);
  if (stops(l, "issuing CA", "ir")) {
    const bits = headerFailInfo(l, "ir", protectionOf(ir)?.kind);
    if (bits.length) {
      // The header or the protection: an error message, signed (RFC 9810 section 5.3.21).
      return { message: { name: "error", from: "issuing CA", der: await caError({ party: ca.party, der: ca.der }, ir, bits, whyRefused(l, "ir"), random, at) } };
    }
    // The request itself: an ip with status rejection, MAC-protected like the request (RFC 9483 section 3.6.2).
    const failed = new Set(l.checks.filter((c) => c.on === "ir" && !c.ok).map((c) => c.name));
    const header = encodeHeader({ sender: ca.party.name, recipient: ir.sender.raw, messageTime: at, protectionAlg: ir.protectionAlg!.raw,
      senderKID: ir.senderKID!, transactionID: ir.transactionID!, senderNonce: random(16), recipNonce: ir.senderNonce! });
    const rejected = ipRejectionBody(got.req?.certReqId ?? 0n, [bitOf(failed.has(CMP_MAC_CHECK.pop) && !failed.has(CMP_MAC_CHECK.template) ? "badPOP" : "badCertTemplate")],
      whyRefused(l, "ir"));
    return { message: { name: "ip", from: "issuing CA", der: macMessage(header, rejected, macOver(secrets[got.reference!], ir.protectionAlg!.raw, seq(header, rejected))) } };
  }

  // --- ip: the CA issues the certificate and returns it, with the root in caPubs and the two CAs between in extraCerts
  const notAfter = new Date(Math.min(at.getTime() + 30 * 86_400_000, ca.cert.notAfter.getTime()));
  const certificate = await issue({ subject: { alg: { oid: got.set!.oid }, publicKey: got.publicKey!, name: got.req!.subject!.raw, keyId: keyIdentifier(got.publicKey!) },
    issuer: ca.party, notBefore: new Date(at.getTime() - 60_000), notAfter, ca: false, usages: [KU.digitalSignature], random });
  const ipNonce = random(16);
  // The CA answers with the request's parameters, which stay constant through the operation (RFC 9483 section 4.1.5).
  const issued: MacIssued = { certificate, ipNonce, certReqId: got.req!.certReqId, protectionAlg: ir.protectionAlg!.raw, senderKID: ir.senderKID!,
    recipient: ir.sender.raw, transactionID: ir.transactionID! };
  const ipHeader = caMacHeader(ca.party, issued, ipNonce, ir.senderNonce!, at);
  const ipBodyDer = ipBody(got.req!.certReqId, certificate, [root.der]);
  let ipMac = macOver(secrets[got.reference!], issued.protectionAlg, seq(ipHeader, ipBodyDer));
  if (breakMac) ipMac = Uint8Array.from(ipMac, (v, i) => (i === 0 ? v ^ 0x01 : v));
  return { message: { name: "ip", from: "issuing CA", der: macMessage(ipHeader, ipBodyDer, ipMac, [ca.der, intermediate.der]) }, issued };
}

/**
 * The issuing CA of `h` answering a certConf in the operation `issued` opened: its checks (caReadsCertConf) go into
 * `l`; where they fail it stops, and answers nothing, as runCmpMac's CA does; otherwise a pkiconf MAC-protected with the
 * request's parameters and the secret its senderKID names.
 */
export async function caAnswersMacCertConf(l: Ledger, h: Hierarchy, secrets: Secrets, issued: MacIssued, cc: ReadMessage,
  random: (n: number) => Uint8Array, at: Date): Promise<CmpMacMessage | undefined> {
  const ca = h.tiers[2];
  caReadsCertConf(l, cc, secrets, issued.certificate, issued.transactionID, issued.ipNonce);
  if (stops(l, "issuing CA", "certConf")) return undefined;
  const header = caMacHeader(ca.party, issued, random(16), cc.senderNonce!, at);
  const body = pkiconfBody();
  const secret = secrets[new TextDecoder().decode(issued.senderKID)];
  return { name: "pkiconf", from: "issuing CA", der: macMessage(header, body, macOver(secret, issued.protectionAlg, seq(header, body))) };
}

export interface CmpMacOptions {
  /** The new key's ML-DSA set (ML-DSA-65 by default). */
  set?: SetName;
  /** PBMAC1's hash, for its PRF and its MAC (SHA-256 by default), and PBKDF2's iteration count. */
  hash?: MacHashName;
  iterations?: number;
}

/**
 * The exchange between an end entity that holds no certificate, only the lab's shared secret and its reference, and
 * `h`'s issuing CA. Every check is recorded with who made it and on which message; the exchange stops where a check
 * fails, as a party that cannot go on would.
 */
export async function runCmpMac(h: Hierarchy, random: (n: number) => Uint8Array, at: Date, tamper?: CmpMacTamperId,
  opts: CmpMacOptions = {}): Promise<CmpMacRun> {
  const [root, intermediate, ca] = h.tiers;
  if (!root.der || !intermediate.der || !ca.cert || !ca.der) throw new Error("CMP needs the hierarchy's three CA certificates");
  const lab = labCmpSecret();
  const caSecrets: Secrets = { [lab.reference]: lab.secret };
  const setName = opts.set ?? "ML-DSA-65";
  const set = setByName(setName);
  const reference = tamper === "unknown-reference" ? "pqcqkd-lab-device-9999" : lab.reference;
  const eeSecret = tamper === "wrong-secret" ? utf8(`${lab.text.slice(0, -1)}${lab.text.endsWith("0") ? "1" : "0"}`) : lab.secret;
  const eeSecrets: Secrets = { [reference]: eeSecret };
  const choice: Pbmac1Choice = {
    salt: random(tamper === "short-salt" ? 4 : SALT_BYTES), iterations: tamper === "weak-iterations" ? 100 : opts.iterations ?? DEFAULT_ITERATIONS,
    hash: opts.hash ?? "SHA-256",
  };
  await deriveAhead(eeSecret, choice);
  const keySeed = random(32);
  const run: CmpMacRun = { set: setName, reference, choice, messages: [], checks: [], published: false, keySeed, ...(tamper ? { tamper } : {}) };

  // --- ir: the end entity's request, protected with PBMAC1 from the shared secret
  const keys = set.impl.keygen(keySeed);
  const subject = labName(reference);
  const spki = seq(seq(oid(set.oid)), bitString(keys.publicKey));
  const certReq = certRequest(subject, spki);
  let popSignature = set.impl.sign(certReq, keys.secretKey);
  if (tamper === "pop") popSignature = Uint8Array.from(popSignature, (v, i) => (i === 10 ? v ^ 0x01 : v));
  const transactionID = random(16);
  const irNonce = random(16);
  const algorithm = pbmac1Algorithm(choice);
  const mac = macOver;
  const eeHeader = (protectionAlg: Uint8Array, senderNonce: Uint8Array, recipNonce?: Uint8Array) => encodeHeader({ sender: referenceName(reference),
    recipient: ca.party.name, messageTime: at, protectionAlg, senderKID: utf8(reference), transactionID, senderNonce, recipNonce });
  const body = irBody(certReq, seq(oid(set.oid)), popSignature);
  let ir: Uint8Array;
  if (tamper === "password-based-mac") {
    const pbm = { salt: choice.salt, iterations: DEFAULT_ITERATIONS };
    const header = eeHeader(passwordBasedMacAlgorithm(pbm), irNonce);
    ir = macMessage(header, body, passwordBasedMac(eeSecret, pbm, seq(header, body)));
  } else {
    const header = eeHeader(algorithm, irNonce);
    let protection = mac(eeSecret, algorithm, seq(header, body));
    if (tamper === "truncated-mac") protection = protection.subarray(0, protection.length / 2);
    // Changed after the MAC was computed: the header that goes out names another salt, or another count.
    const sent = tamper === "salt-changed" ? eeHeader(pbmac1Algorithm({ ...choice, salt: Uint8Array.from(choice.salt, (v, i) => (i === 0 ? v ^ 0x01 : v)) }), irNonce)
      : tamper === "iterations-changed" ? eeHeader(pbmac1Algorithm({ ...choice, iterations: choice.iterations + 1 }), irNonce) : header;
    ir = macMessage(sent, body, protection);
  }
  run.messages.push({ name: "ir", from: "end entity", der: ir });
  const irRead = readPkiMessage(ir);
  const answer = await caAnswersIrMessage(run, h, caSecrets, irRead, random, at, tamper === "ip-mac");
  run.messages.push(answer.message);
  if (answer.message.name === "error") {
    eeReadsError(run, readPkiMessage(answer.message.der), transactionID, irNonce);
    return run;
  }
  if (!answer.issued) {
    // The ip rejects the request: the end entity reads it, and the CA is where the exchange stopped.
    const failed = new Set(run.checks.filter((c) => c.on === "ir" && !c.ok).map((c) => c.name));
    eeReadsIp(run, readPkiMessage(answer.message.der), eeSecrets, transactionID, irNonce, { publicKey: keys.publicKey, subject }, at);
    run.stop = { by: "issuing CA", on: "ir", why: [...failed].join("; ") };
    return run;
  }
  const issued = answer.issued;
  const ipRead = readPkiMessage(answer.message.der);
  const taken = eeReadsIp(run, ipRead, eeSecrets, transactionID, irNonce, { publicKey: keys.publicKey, subject }, at);
  if (taken.certificate) run.certificate = taken.certificate;
  if (run.stop) return run;
  run.trustAnchor = taken.trustAnchor;

  // --- certConf: the certificate's hash, MAC-protected with the same secret
  const mine = certHashFor(readOid(taken.cert!.outerAlgorithm.children[0]));
  const ccNonce = random(16);
  const ccHeader = eeHeader(algorithm, ccNonce, ipRead.senderNonce);
  const ccBody = certConfBody(mine.hash.hash(taken.certificate!), issued.certReqId, mine.inHashAlg ? mine.hash.oid : undefined);
  const certConf = macMessage(ccHeader, ccBody, mac(eeSecret, algorithm, seq(ccHeader, ccBody)));
  run.messages.push({ name: "certConf", from: "end entity", der: certConf });
  const ccRead = readPkiMessage(certConf);
  const pkiconf = await caAnswersMacCertConf(run, h, caSecrets, issued, ccRead, random, at);
  if (!pkiconf) return run;
  run.published = true;

  // --- pkiconf
  run.messages.push(pkiconf);
  received(run, "end entity", readPkiMessage(pkiconf.der), "pkiconf", eeSecrets, transactionID, ccNonce);
  stops(run, "end entity", "pkiconf");
  return run;
}

/** A MAC-protected CMP exchange made elsewhere: the secrets both parties hold, by reference, and the messages sent. */
export interface CmpMacExchange {
  secrets: Secrets;
  /** The messages that were sent, in order; an exchange that ended early has fewer. */
  messages: CmpMacMessage[];
}

/**
 * An exchange another implementation made, read with the checks /ca's own parties make of each other's messages: the
 * issuing CA reads ir and certConf, the end entity ip and pkiconf, and the exchange stops where a check fails. The
 * transaction is ir's, each recipNonce must be the senderNonce of the message it answers, the end entity's key and
 * name are the request's, and the certificate the CA issued is the one its ip carries.
 */
export function checkCmpMacExchange(ex: CmpMacExchange, at: Date): Pick<CmpMacRun, "messages" | "checks" | "published" | "stop" | "certificate" | "trustAnchor"> {
  const run: Pick<CmpMacRun, "messages" | "checks" | "published" | "stop" | "certificate" | "trustAnchor"> = { messages: ex.messages, checks: [], published: false };
  const read: Partial<Record<MacMessageName, ReadMessage>> = {};
  const reads = (name: MacMessageName, by: MacParty, check: (m: ReadMessage) => void): boolean => {
    const sent = ex.messages.find((m) => m.name === name);
    if (!sent) return false;
    try {
      read[name] = readPkiMessage(sent.der);
      check(read[name]!);
    } catch (e) {
      note(run, by, name, CMP_MAC_CHECK.decodes, false, (e as Error).message);
    }
    return !stops(run, by, name);
  };
  const tid = () => read.ir?.transactionID ?? EMPTY;
  let asked: { publicKey: Uint8Array; subject: Uint8Array } | undefined;
  if (!reads("ir", "issuing CA", (m) => {
    const got = caReadsIr(run, m, ex.secrets);
    if (got.publicKey && got.req?.subject) asked = { publicKey: got.publicKey, subject: got.req.subject.raw };
  }) || !asked) return run;
  if (!reads("ip", "end entity", (m) => {
    const taken = eeReadsIp(run, m, ex.secrets, tid(), read.ir!.senderNonce ?? EMPTY, asked!, at);
    if (taken.certificate) run.certificate = taken.certificate;
    if (taken.trustAnchor) run.trustAnchor = taken.trustAnchor;
  }) || !run.certificate) return run;
  if (!reads("certConf", "issuing CA", (m) => caReadsCertConf(run, m, ex.secrets, run.certificate!, tid(), read.ip!.senderNonce ?? EMPTY))) return run;
  run.published = true;
  reads("pkiconf", "end entity", (m) => { received(run, "end entity", m, "pkiconf", ex.secrets, tid(), read.certConf!.senderNonce ?? EMPTY); });
  return run;
}
