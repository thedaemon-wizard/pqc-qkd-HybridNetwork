/**
 * A content-encryption key sent to an ML-KEM key in a KEMRecipientInfo (RFC 9629,
 * RFC 9936), checked against RFC 9936 Appendix C value by value: Bob's keys are RFC
 * 9935's ML-KEM-512 example, his decapsulation gives the printed shared secret, the KDF
 * input and output, the wrapped key, and the whole AuthEnvelopedData rebuilt here byte
 * for byte; Bob reads "Hello, world!". Then round trips for the three sets in both
 * containers, and each change to a message fails the step that names it.
 */
import { describe, expect, it } from "vitest";
import { aeskw } from "@noble/ciphers/aes.js";
import { sha1 } from "@noble/hashes/legacy.js";
import { shake256 } from "@noble/hashes/sha3.js";
import {
  authEnvelopedData, cmsOriForKemOtherInfo, deriveKek, encodeKemRecipientInfo, envelopedData, kemRecipientInfo, MANDATORY_WRAP, OPEN_STEP,
  openEnvelope, readEnvelope, type KemKeyHolder,
} from "./cms";
import { concat, context, decode, fromBase64, hex, integer, oid, seq, TAG } from "./der";
import { ML_KEM_BY_NAME, readMlKemPrivateKeyInfo, readMlKemSpki, type MlKemSetName } from "./mlkemKeys";
import { CMS_OID } from "./oids";
import { EXAMPLE } from "./vectors/rfc9936AppendixC";
import { PRIVATE_KEYS, PUBLIC_KEYS } from "./vectors/rfc9935AppendixC";

const bytes = (h: string) => Uint8Array.from(h.replace(/\s/g, "").match(/../g)!.map((b) => parseInt(b, 16)));
const text = (b: Uint8Array) => new TextDecoder().decode(b);
const SET = ML_KEM_BY_NAME["ML-KEM-512"];
const cms = fromBase64(EXAMPLE.cms);
const bob = readMlKemPrivateKeyInfo(fromBase64(EXAMPLE.privateKey));
const bobDk = SET.impl.keygen(Uint8Array.from(bob.seed!)).secretKey;
const bobEk = readMlKemSpki(fromBase64(EXAMPLE.publicKey)).publicKey;
const holder: KemKeyHolder = { set: SET, secretKey: bobDk, keyId: bytes(EXAMPLE.keyId) };
const failing = (steps: { name: string; ok: boolean }[]) => steps.filter((s) => !s.ok).map((s) => s.name);

describe("RFC 9936 Appendix C, value by value", () => {
  it("Bob's keys are RFC 9935's ML-KEM-512 example: the same public key, and the seed 00..3f", () => {
    expect(hex(fromBase64(EXAMPLE.publicKey))).toBe(hex(fromBase64(PUBLIC_KEYS["ML-KEM-512"])));
    expect(hex(bob.seed!)).toBe(hex(readMlKemPrivateKeyInfo(fromBase64(PRIVATE_KEYS["ML-KEM-512"].seed)).seed!));
    expect(bob.form).toBe("seed");
  });

  it("names Bob's key by SHA-1 of its public key bits, RFC 5280's first method", () => {
    expect(hex(bytes(EXAMPLE.keyId))).toBe(hex(sha1(bobEk)));
  });

  it("Bob's decapsulation of the ciphertext gives the printed shared secret", () => {
    expect(hex(SET.impl.decapsulate(bytes(EXAMPLE.ciphertext), bobDk))).toBe(hex(bytes(EXAMPLE.sharedSecret)));
  });

  it("CMSORIforKEMOtherInfo, the KEK by HKDF with SHA-256 and an empty salt, and the wrapped key are the printed ones", () => {
    const info = cmsOriForKemOtherInfo(CMS_OID.aes128Wrap, 16);
    expect(hex(info)).toBe(hex(bytes(EXAMPLE.otherInfo)));
    const kek = deriveKek(bytes(EXAMPLE.sharedSecret), info, 16);
    expect(hex(kek)).toBe(hex(bytes(EXAMPLE.kek)));
    expect(hex(aeskw(kek).encrypt(bytes(EXAMPLE.cek)))).toBe(hex(bytes(EXAMPLE.wrappedCek)));
  });

  it("reads as an AuthEnvelopedData with one KEMRecipientInfo, AES-128-GCM and a 16-byte tag", () => {
    const env = readEnvelope(cms);
    expect([env.type, env.version, env.kemRecipients.length, env.otherRecipients, env.cipher, env.icvLength, env.contentType])
      .toEqual(["authEnveloped", 0n, 1, 0, "aes128-gcm", 16, CMS_OID.data]);
    const r = env.kemRecipients[0];
    expect([hex(r.keyId!), r.kemOid, r.kekLength, r.wrapOid, hex(r.kemct), hex(r.encryptedKey)])
      .toEqual([hex(bytes(EXAMPLE.keyId)), SET.oid, 16, CMS_OID.aes128Wrap, hex(bytes(EXAMPLE.ciphertext)), hex(bytes(EXAMPLE.wrappedCek))]);
  });

  it("is rebuilt here byte for byte from the printed values and the nonce it carries", () => {
    const nonce = readEnvelope(cms).iv;
    const ri = encodeKemRecipientInfo({ keyId: bytes(EXAMPLE.keyId), set: SET, kemct: bytes(EXAMPLE.ciphertext), kekLength: 16,
      wrapOid: CMS_OID.aes128Wrap, encryptedKey: bytes(EXAMPLE.wrappedCek) });
    const rebuilt = authEnvelopedData([ri], CMS_OID.data, new TextEncoder().encode(EXAMPLE.plaintext), bytes(EXAMPLE.cek), nonce, "aes128-gcm");
    expect(hex(rebuilt)).toBe(hex(cms));
  });

  it("Bob opens it: every step passes, the content-encryption key is the printed one, the content is \"Hello, world!\"", () => {
    const opened = openEnvelope(cms, holder);
    expect(failing(opened.steps)).toEqual([]);
    expect(opened.steps.map((s) => s.name)).toEqual(Object.values(OPEN_STEP));
    expect(hex(opened.cek!)).toBe(hex(bytes(EXAMPLE.cek)));
    expect(text(opened.content!)).toBe(EXAMPLE.plaintext);
  });
});

/** A recipient whose keys come from a fixed seed. */
function recipient(name: MlKemSetName, label: string) {
  const set = ML_KEM_BY_NAME[name];
  const { publicKey, secretKey } = set.impl.keygen(shake256(new TextEncoder().encode(`cms/${label}`), { dkLen: 64 }));
  const keyId = sha1(publicKey);
  return { set, publicKey, secretKey, keyId };
}
const fixed = (label: string, n: number) => shake256(new TextEncoder().encode(`cms/fixed/${label}`), { dkLen: n });

describe.each(["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] as MlKemSetName[])("%s round trips", (name) => {
  const r = recipient(name, name);
  const content = new TextEncoder().encode(`a certificate for ${name}, or anything else`);

  it("uses the key wrap RFC 9936 section 2.1 makes mandatory for the set", () => {
    const made = kemRecipientInfo(r, fixed("cek", 32), { message: fixed("m", 32) });
    const read = readEnvelope(envelopedData([made.recipientInfo], CMS_OID.data, content, fixed("cek", 32), fixed("iv", 16))).kemRecipients[0];
    expect([read.wrapOid, read.kekLength]).toEqual([MANDATORY_WRAP[name].oid, MANDATORY_WRAP[name].kekLength]);
    expect(made.kemct.length).toBe(r.set.ctBytes);
  });

  it.each([["EnvelopedData, AES-256-CBC", "cbc"], ["AuthEnvelopedData, AES-256-GCM", "gcm"]] as const)("%s opens to the content", (_, mode) => {
    const cek = fixed(`cek/${mode}`, 32);
    const { recipientInfo } = kemRecipientInfo(r, cek);
    const env = mode === "cbc" ? envelopedData([recipientInfo], CMS_OID.data, content, cek, fixed("iv", 16))
      : authEnvelopedData([recipientInfo], CMS_OID.data, content, cek, fixed("nonce", 12));
    const opened = openEnvelope(env, r);
    expect(failing(opened.steps)).toEqual([]);
    expect(text(opened.content!)).toBe(text(content));
    expect(readEnvelope(env).version).toBe(mode === "cbc" ? 3n : 0n);
  });
});

describe("two recipients", () => {
  const a = recipient("ML-KEM-768", "a");
  const b = recipient("ML-KEM-1024", "b");
  const cek = fixed("two", 32);
  const env = envelopedData([kemRecipientInfo(b, cek).recipientInfo, kemRecipientInfo(a, cek).recipientInfo], CMS_OID.data,
    new TextEncoder().encode("for both"), cek, fixed("iv2", 16));

  it("each opens it with its own key, and a third key is named by neither", () => {
    expect(text(openEnvelope(env, a).content!)).toBe("for both");
    expect(text(openEnvelope(env, b).content!)).toBe("for both");
    expect(failing(openEnvelope(env, recipient("ML-KEM-768", "c")).steps)).toEqual([OPEN_STEP.recipient]);
  });

  it("puts the RecipientInfos SET in DER order", () => {
    const ris = decode(env).children[1].children[0].children[1].children.map((n) => hex(n.raw));
    expect(ris).toEqual([...ris].sort());
  });
});

describe("each change to the envelope fails the step it names", () => {
  const r = recipient("ML-KEM-768", "tamper");
  const cek = fixed("tamper", 32);
  const content = new TextEncoder().encode("the issued certificate");
  const fields = () => {
    const made = kemRecipientInfo(r, cek, { message: fixed("tamper-m", 32) });
    return { keyId: r.keyId, set: r.set, kemct: made.kemct, kekLength: 32, wrapOid: CMS_OID.aes256Wrap, encryptedKey: made.encryptedKey };
  };
  const gcmWith = (ri: Uint8Array) => authEnvelopedData([ri], CMS_OID.data, content, cek, fixed("n", 12));
  const flip = (b: Uint8Array, i: number) => {
    const out = Uint8Array.from(b);
    out[i < 0 ? out.length + i : i] ^= 0x01;
    return out;
  };
  const open = (env: Uint8Array) => failing(openEnvelope(env, r).steps);

  it("unchanged, it opens", () => {
    expect(open(gcmWith(encodeKemRecipientInfo(fields())))).toEqual([]);
  });

  it("one bit of the KEM ciphertext: decapsulation rejects implicitly, so the key does not unwrap", () => {
    const f = fields();
    expect(open(gcmWith(encodeKemRecipientInfo({ ...f, kemct: flip(f.kemct, 100) })))).toEqual([OPEN_STEP.unwrap]);
  });

  it("one bit of the wrapped key: it does not unwrap", () => {
    const f = fields();
    expect(open(gcmWith(encodeKemRecipientInfo({ ...f, encryptedKey: flip(f.encryptedKey, 3) })))).toEqual([OPEN_STEP.unwrap]);
  });

  it("a ukm the originator did not use: the KDF's info differs, so the key does not unwrap", () => {
    expect(open(gcmWith(encodeKemRecipientInfo({ ...fields(), ukm: Uint8Array.of(1, 2, 3) })))).toEqual([OPEN_STEP.unwrap]);
  });

  it("a kekLength other than the wrap algorithm's key length", () => {
    expect(open(gcmWith(encodeKemRecipientInfo({ ...fields(), kekLength: 16 })))).toEqual([OPEN_STEP.kekLength]);
  });

  it("a KEM ciphertext of another set's size", () => {
    expect(open(gcmWith(encodeKemRecipientInfo({ ...fields(), kemct: new Uint8Array(768) })))).toEqual([OPEN_STEP.kemct]);
  });

  it("the rid of another key", () => {
    expect(open(gcmWith(encodeKemRecipientInfo({ ...fields(), keyId: flip(r.keyId, 0) })))).toEqual([OPEN_STEP.recipient]);
  });

  it("a kem of another set", () => {
    expect(open(gcmWith(encodeKemRecipientInfo({ ...fields(), set: ML_KEM_BY_NAME["ML-KEM-1024"] })))).toEqual([OPEN_STEP.kemri]);
  });

  it("one bit of the encrypted content, or of the tag: AES-GCM does not decrypt", () => {
    const env = gcmWith(encodeKemRecipientInfo(fields()));
    const read = readEnvelope(env);
    const at = (needle: Uint8Array) => hex(env).indexOf(hex(needle)) / 2;
    expect(open(flip(env, at(read.encryptedContent)))).toEqual([OPEN_STEP.decrypt]);
    expect(open(flip(env, -1))).toEqual([OPEN_STEP.decrypt]);
  });

  /** The OtherRecipientInfo around a KEMRecipientInfo whose contents (hex) were edited, lengths recomputed. */
  const reWrap = (kemriBody: string) => context(4, concat(oid(CMS_OID.oriKem), seq(bytes(kemriBody))));
  const kemriBody = () => hex(decode(encodeKemRecipientInfo(fields())).children[1].value);

  it("a kdf other than HKDF with SHA-256, or with parameters", () => {
    const hkdf = hex(seq(oid(CMS_OID.hkdfWithSha256)));
    const sha384 = hex(seq(oid(`${CMS_OID.hkdfWithSha256.slice(0, -2)}29`))); // id-alg-hkdf-with-sha384 (RFC 8619)
    const withNull = hex(seq(oid(CMS_OID.hkdfWithSha256), Uint8Array.of(TAG.NULL, 0)));
    expect(open(gcmWith(reWrap(kemriBody().replace(hkdf, sha384))))).toEqual([OPEN_STEP.kdf]);
    expect(open(gcmWith(reWrap(kemriBody().replace(hkdf, withNull))))).toEqual([OPEN_STEP.kdf]);
  });

  it("a KEMRecipientInfo of version 1", () => {
    const body = kemriBody();
    expect(body.startsWith(hex(integer(0)))).toBe(true);
    expect(open(gcmWith(reWrap(hex(integer(1)) + body.slice(6))))).toEqual([OPEN_STEP.kemri]);
  });

  it("an EnvelopedData of version 0, or a ContentInfo of another type", () => {
    const env = envelopedData([encodeKemRecipientInfo(fields())], CMS_OID.data, content, cek, fixed("iv", 16));
    const versionAt = hex(env).indexOf("020103") / 2;
    const v0 = Uint8Array.from(env);
    v0[versionAt + 2] = 0;
    expect(open(v0)).toEqual([OPEN_STEP.form]);
    const other = hex(env).replace(hex(oid(CMS_OID.envelopedData)), hex(oid(CMS_OID.data)));
    expect(open(bytes(other))).toEqual([OPEN_STEP.form]);
  });

  it("EnvelopedData's AES-CBC has no integrity of its own: one bit of the IV changes the content, and nothing fails", () => {
    const env = envelopedData([encodeKemRecipientInfo(fields())], CMS_OID.data, content, cek, fixed("iv", 16));
    const ivAt = hex(env).indexOf(hex(fixed("iv", 16))) / 2;
    const opened = openEnvelope(flip(env, ivAt), r);
    expect(failing(opened.steps)).toEqual([]);
    expect(text(opened.content!)).not.toBe(text(content));
  });
});
