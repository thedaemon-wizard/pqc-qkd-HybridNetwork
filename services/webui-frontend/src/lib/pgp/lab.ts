/**
 * The OpenPGP lab's run (checklist row 4.4i.4): Alice's and Bob's version 6 keys of RFC 9980's mandatory
 * pair, made in this tab from fresh random bytes; Alice's text encrypted to Bob's ML-KEM-768+X25519 subkey and
 * signed with her ML-DSA-65+Ed25519 key (write.ts), with a detached signature beside it; and the message read
 * back as Bob reads it (packets.ts, rfc9980.ts), one step at a time: the PKESK and whom it names, the two key
 * shares, the KEK, the session key, the SEIPD's message key and IV, the OCB chunks, the packets inside and
 * both halves of Alice's signature.
 *
 * Each way of breaking it changes one thing. On the message: either key share's ciphertext, the wrapped session
 * key, an octet of the encrypted data, or the key Bob reads it with. On the detached signature: its salt, either
 * half, the key it is checked with, or the text. A broken read stops where it can go no further (no session key,
 * no plaintext); a broken signature fails the halves RFC 9980 section 5.2.3 says it must, and is valid only if
 * both halves are.
 */
import { hex } from "../pki/der";
import { concat, fingerprintV6, PACKET, readLiteral, readPackets, readPkeskV6, readSignatureV6, readV6Key, type Packet } from "./packets";
import { decapsulate, decryptSeipdV2, KEM_ALGORITHMS, seipdV2Keys, SIGNATURE_ALGORITHMS, verifyComposite, type CompositeVerification } from "./rfc9980";
import { detachedSignature, encryptAndSign, makeCompositeKey, packet, transferable, type CompositeKey, type Encryption, type Random } from "./write";

export type PgpTamperId = "ecdh" | "mlkem" | "wrapped" | "seipd" | "recipient" | "salt" | "eddsa" | "mldsa" | "signer" | "text";

export interface PgpTamper {
  id: PgpTamperId;
  label: string;
  /** What it changes: Bob's read of the message, or the check of the detached signature. */
  on: "message" | "signature";
}

export const PGP_TAMPERS: readonly PgpTamper[] = [
  { id: "ecdh", label: "Change the X25519 ciphertext", on: "message" },
  { id: "mlkem", label: "Change the ML-KEM-768 ciphertext", on: "message" },
  { id: "wrapped", label: "Change the wrapped session key", on: "message" },
  { id: "seipd", label: "Change an octet of the encrypted data", on: "message" },
  { id: "recipient", label: "Read it with Alice's key instead of Bob's", on: "message" },
  { id: "salt", label: "Change the signature's salt", on: "signature" },
  { id: "eddsa", label: "Change the Ed25519 half", on: "signature" },
  { id: "mldsa", label: "Change the ML-DSA-65 half", on: "signature" },
  { id: "signer", label: "Check it with Carol's key", on: "signature" },
  { id: "text", label: "Check it against another text", on: "signature" },
];

export interface PgpReadStep {
  name: string;
  how: string;
  value?: Uint8Array;
  ok: boolean;
  /** Why the step failed, or what it found. */
  note?: string;
}

export interface PgpRun {
  text: string;
  created: number;
  alice: CompositeKey;
  bob: CompositeKey;
  carol: CompositeKey;
  aliceCertificate: Uint8Array;
  bobCertificate: Uint8Array;
  /** The values encrypting made, on Alice's side. */
  sent: Encryption;
  /** The message as Bob receives it: changed if a tamper on the message is on. */
  message: Uint8Array;
  /** The detached signature as it is checked: changed if a tamper on the signature is on. */
  detached: Uint8Array;
  /** Bob's read of the message, step by step, up to the step it could go no further from. */
  read: PgpReadStep[];
  /** Where the read stopped, if it did. */
  stopped?: string;
  /** The literal data, if the message decrypted. */
  plaintext?: string;
  /** The signature inside the message, if it decrypted. */
  inner?: CompositeVerification;
  /** The detached signature, checked with the key and against the text the tamper names. */
  detachedCheck: CompositeVerification;
  tamper: PgpTamperId | null;
}

const flip = (b: Uint8Array, i: number) => {
  const o = Uint8Array.from(b);
  o[i] ^= 0x01;
  return o;
};

/** The packets framed again, as write.ts frames them: used to put a changed body back into a message. */
const join = (packets: Packet[]) => concat(...packets.map((p) => packet(p.tag, p.body)));

/** The message with one octet of a PKESK field or of the SEIPD changed. */
function tamperMessage(message: Uint8Array, t: PgpTamperId): Uint8Array {
  const packets = readPackets(message);
  const k = KEM_ALGORITHMS[35];
  return join(packets.map((p) => {
    if (p.tag === PACKET.pkesk) {
      // The fields follow the version, the fingerprint's length, the key version and fingerprint, and the algorithm.
      const start = 2 + p.body[1] + 1;
      if (t === "ecdh") return { tag: p.tag, body: flip(p.body, start) };
      if (t === "mlkem") return { tag: p.tag, body: flip(p.body, start + k.ecdhLength + 10) };
      if (t === "wrapped") return { tag: p.tag, body: flip(p.body, p.body.length - 3) };
    }
    if (p.tag === PACKET.seipd && t === "seipd") return { tag: p.tag, body: flip(p.body, 40) };
    return p;
  }));
}

/** The detached signature with its salt, or one octet of either half, changed. */
function tamperSignature(sigPacket: Uint8Array, t: PgpTamperId): Uint8Array {
  const [p] = readPackets(sigPacket);
  const sig = readSignatureV6(p.body);
  const a = SIGNATURE_ALGORITHMS[30];
  const saltAt = p.body.length - sig.material.length - sig.salt.length;
  const materialAt = p.body.length - sig.material.length;
  if (t === "salt") return packet(p.tag, flip(p.body, saltAt));
  if (t === "eddsa") return packet(p.tag, flip(p.body, materialAt));
  if (t === "mldsa") return packet(p.tag, flip(p.body, materialAt + a.eddsaSignatureLength + 5));
  return sigPacket;
}

/** Bob's read of `message` with `reader`'s subkey (Bob's, unless the tamper reads it with Alice's). */
function readMessage(message: Uint8Array, reader: CompositeKey, readerName: string, sender: CompositeKey): {
  read: PgpReadStep[]; stopped?: string; plaintext?: string; inner?: CompositeVerification;
} {
  const read: PgpReadStep[] = [];
  const packets = readPackets(message);
  const pkesk = readPkeskV6(packets.find((p) => p.tag === PACKET.pkesk)!.body);
  const named = hex(pkesk.fingerprint ?? new Uint8Array(0));
  const mine = hex(reader.sub.fingerprint);
  read.push({ name: "The PKESK", how: "RFC 9580 section 5.1.2: version 6, algorithm 35 (ML-KEM-768+X25519), the recipient subkey's fingerprint",
    value: pkesk.fingerprint, ok: named === mine,
    note: named === mine ? `names ${readerName}'s subkey` : `names another subkey, not ${readerName}'s: a reader would skip it; read on to see the keys disagree` });

  const d = decapsulate(pkesk, reader.sub.material, reader.sub.secret);
  read.push({ name: "ML-KEM-768 key share", how: "RFC 9980 section 4.2.4: decapsulate the ML-KEM ciphertext with the subkey's ML-KEM seed", value: d.mlkemKeyShare, ok: true });
  read.push({ name: "X25519 key share", how: "X25519 of the subkey's secret and the ephemeral public key the PKESK carries", value: d.ecdhKeyShare, ok: true });
  read.push({ name: "KEK", how: "multiKeyCombine, RFC 9980 section 4.2.1: SHA3-256 over both shares, the ECDH ciphertext and public key, the algorithm ID and the domain separator",
    value: d.kek, ok: true });
  if (!d.sessionKey) {
    read.push({ name: "Session key", how: "AES-256 key unwrap (RFC 3394) of the wrapped key, with the KEK", ok: false,
      note: "AES key wrap's integrity check refused the wrapped key: this KEK is not the one it was wrapped with" });
    return { read, stopped: "Session key" };
  }
  read.push({ name: "Session key", how: "AES-256 key unwrap (RFC 3394) of the wrapped key, with the KEK", value: d.sessionKey, ok: true });

  const seipd = packets.find((p) => p.tag === PACKET.seipd)!.body;
  const keys = seipdV2Keys(seipd, d.sessionKey)!;
  read.push({ name: "Message key", how: "HKDF-SHA256 of the session key, salted with the SEIPD's salt, info its header and parameters (RFC 9580 section 5.13.2)",
    value: keys.messageKey, ok: true });
  read.push({ name: "IV", how: "the last 7 octets of the same HKDF output; chunk i's nonce is the IV and i in eight octets", value: keys.iv, ok: true });
  const plain = decryptSeipdV2(seipd, d.sessionKey);
  const chunks = Math.ceil((seipd.length - 36 - 16) / (keys.chunkSize + 16));
  if (!plain) {
    read.push({ name: "OCB chunks and final tag", how: `AES-256-OCB (RFC 7253) on ${chunks} chunk${chunks === 1 ? "" : "s"} of up to ${keys.chunkSize} octets, then the final tag`,
      ok: false, note: "a tag did not authenticate: the encrypted data is not what was sent" });
    return { read, stopped: "OCB chunks and final tag" };
  }
  read.push({ name: "OCB chunks and final tag", how: `AES-256-OCB (RFC 7253) on ${chunks} chunk${chunks === 1 ? "" : "s"} of up to ${keys.chunkSize} octets, then the final tag`,
    ok: true, note: `${plain.length} octets of plaintext` });

  const inner = readPackets(plain);
  const literal = readLiteral(inner.find((p) => p.tag === PACKET.literal)!.body);
  const sig = readSignatureV6(inner.find((p) => p.tag === PACKET.signature)!.body);
  const text = new TextDecoder().decode(literal.data);
  read.push({ name: "Packets inside", how: "a one-pass signature, the Literal Data and the signature (RFC 9580 sections 5.4, 5.9, 5.2)", ok: true,
    note: `${inner.length} packets; the literal data is ${literal.data.length} octets of UTF-8 text` });
  const check = verifyComposite(sig, sender.primary.material, literal.data);
  read.push({ name: "Ed25519 half", how: "Ed25519 over the data digest (RFC 9580 section 5.2.4: salt, text with CR LF line ends, hashed part, trailer; SHA2-256)",
    ok: check.eddsa });
  read.push({ name: "ML-DSA-65 half", how: "ML-DSA-65 over the same digest, with an empty context (RFC 9980 section 5.2.3)", ok: check.mldsa });
  read.push({ name: "Alice's signature", how: "valid only if both halves are (RFC 9980 section 5.2.3)", ok: check.valid });
  return { read, plaintext: text, inner: check };
}

/**
 * One run: Alice's and Bob's keys (and Carol's, to check with the wrong key), Alice's `text` encrypted to Bob and
 * signed, a detached signature, Bob's read of the message, and the check of the detached signature, with `tamper`
 * changing one thing. `created` is the keys' and signatures' time, in seconds.
 */
export function runPgp(random: Random, text: string, created: number, tamper: PgpTamperId | null = null,
  keys?: { alice: CompositeKey; bob: CompositeKey; carol: CompositeKey }): PgpRun {
  const alice = keys?.alice ?? makeCompositeKey(random, created);
  const bob = keys?.bob ?? makeCompositeKey(random, created);
  const carol = keys?.carol ?? makeCompositeKey(random, created);
  const aliceCertificate = transferable(alice, random).certificate;
  const bobCertificate = transferable(bob, random).certificate;
  const sent = encryptAndSign(bob, alice, text, random, created);
  const signed = detachedSignature(alice, text, random, created);
  const t = PGP_TAMPERS.find((x) => x.id === tamper);

  const message = t?.on === "message" && tamper !== "recipient" ? tamperMessage(sent.message, tamper!) : sent.message;
  const reader = tamper === "recipient" ? alice : bob;
  const { read, stopped, plaintext, inner } = readMessage(message, reader, tamper === "recipient" ? "Alice" : "Bob", alice);

  const detached = t?.on === "signature" ? tamperSignature(signed, tamper!) : signed;
  const sig = readSignatureV6(readPackets(detached)[0].body);
  const checkedWith = tamper === "signer" ? carol : alice;
  const checkedText = tamper === "text" ? `${text}!` : text;
  const detachedCheck = verifyComposite(sig, checkedWith.primary.material, new TextEncoder().encode(checkedText));

  return { text, created, alice, bob, carol, aliceCertificate, bobCertificate, sent, message, detached, read, stopped, plaintext, inner,
    detachedCheck, tamper };
}

/** The fingerprint of a certificate's primary key and of its subkey, read back from the certificate. */
export function certificateFingerprints(certificate: Uint8Array): { primary: Uint8Array; sub: Uint8Array } {
  const ps = readPackets(certificate);
  return {
    primary: fingerprintV6(readV6Key(ps.find((p) => p.tag === PACKET.publicKey)!.body).publicBody),
    sub: fingerprintV6(readV6Key(ps.find((p) => p.tag === PACKET.publicSubkey)!.body).publicBody),
  };
}
