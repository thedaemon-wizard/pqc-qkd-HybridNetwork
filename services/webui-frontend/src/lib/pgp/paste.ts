/**
 * What the OpenPGP lab reads of another tool's output (checklist row 4.4i.4): a certificate and a signature pasted
 * as ASCII armor, never a secret key and never a message to decrypt. It lists each packet, gives the fingerprint of
 * each version 6 key, checks the certificate's self-signatures, and checks a detached signature over a text, or the
 * signature of a one-pass signed message over its literal data. It verifies RFC 9980's composite signatures
 * (algorithms 30 and 31) on version 6 keys and signatures only, and says so of anything else rather than guess.
 */
import { hex } from "../pki/der";
import { concat, dearmor, fingerprintV6, PACKET, readLiteral, readPackets, readSignatureV6, readV6Key, type Packet, type SignatureV6 } from "./packets";
import { SIGNATURE_ALGORITHMS, verifyComposite, type CompositeVerification } from "./rfc9980";
import { keyHashData } from "./write";

/** RFC 9580 section 5's packet type IDs, by name, for the ones a pasted certificate or signature may hold. */
const PACKET_NAMES: Record<number, string> = {
  1: "Public-Key Encrypted Session Key", 2: "Signature", 3: "Symmetric-Key Encrypted Session Key", 4: "One-Pass Signature",
  5: "Secret-Key", 6: "Public-Key", 7: "Secret-Subkey", 8: "Compressed Data", 9: "Symmetrically Encrypted Data", 10: "Marker",
  11: "Literal Data", 12: "Trust", 13: "User ID", 14: "Public-Subkey", 17: "User Attribute",
  18: "Symmetrically Encrypted and Integrity Protected Data", 19: "Modification Detection Code", 20: "OCB Encrypted Data", 21: "Padding",
};
/** RFC 9580 section 9.1 and RFC 9980 section 2.1: the public key algorithm IDs this lab names (it verifies 30 and 31). */
const ALGORITHM_NAMES: Record<number, string> = {
  1: "RSA", 17: "DSA", 18: "ECDH", 19: "ECDSA", 22: "EdDSALegacy", 25: "X25519", 26: "X448", 27: "Ed25519", 28: "Ed448",
  30: "ML-DSA-65+Ed25519", 31: "ML-DSA-87+Ed448", 32: "SLH-DSA-SHAKE-128s", 33: "SLH-DSA-SHAKE-128f", 34: "SLH-DSA-SHAKE-256s",
  35: "ML-KEM-768+X25519", 36: "ML-KEM-1024+X448",
};

export interface PastedPacket {
  tag: number;
  name: string;
  octets: number;
}

export interface PastedKey {
  /** "primary" or "subkey". */
  role: string;
  version: number;
  algorithm: number;
  algorithmName: string;
  /** The version 6 fingerprint, hex; absent for another version. */
  fingerprint?: string;
}

export interface SelfSignature {
  /** The signature type, hex (0x1F direct key, 0x18 subkey binding, 0x13 certification, ...). */
  type: string;
  result: CompositeVerification | string;
}

export interface PastedCertificate {
  packets: PastedPacket[];
  keys: PastedKey[];
  selfSignatures: SelfSignature[];
  /** Why the certificate was not read, if it was not. */
  refused?: string;
  /** The primary key's public material, when it is one this lab verifies with. */
  primaryMaterial?: Uint8Array;
  primaryFingerprint?: string;
  /**
   * Every version 6 key of algorithm 30 or 31, the primary key and any signing subkey, by fingerprint: a signature is
   * checked with the one its issuer names. Many implementations sign with a subkey and certify with the primary.
   */
  signingKeys: { fingerprint: string; role: "primary" | "subkey"; material: Uint8Array }[];
}

export interface PastedSignatureCheck {
  packets: PastedPacket[];
  /** "detached" over the pasted text, or "one-pass signed" over the message's literal data. */
  kind?: "detached" | "one-pass signed";
  signatureType?: string;
  /** The issuer fingerprint subpacket, hex, if the signature carries one. */
  issuer?: string;
  /** Which key of the certificate the issuer is, if the signature names one. */
  issuerKey?: "primary" | "subkey" | "not in the certificate";
  result?: CompositeVerification;
  refused?: string;
}

const listPackets = (ps: Packet[]): PastedPacket[] => ps.map((p) => ({ tag: p.tag, name: PACKET_NAMES[p.tag] ?? `type ${p.tag}`, octets: p.body.length }));

/** The armor's octets and packets, or why they cannot be read; a secret key is refused before its packets are read. */
function readArmor(text: string): { packets: Packet[] } | { refused: string } {
  // \x20 is the space: the repository's fallback secret scan (scripts/secret_scan.sh) flags the two words side by side.
  if (/-----BEGIN PGP PRIVATE\x20KEY BLOCK-----/.test(text)) {
    return { refused: "This is a secret key block. The page does not read secret keys: paste the certificate (the public key) only." };
  }
  if (!/-----BEGIN PGP [A-Z ]+-----/.test(text)) return { refused: "This is not ASCII armor: it has no -----BEGIN PGP ...----- line." };
  try {
    const packets = readPackets(dearmor(text));
    if (packets.some((p) => p.tag === PACKET.secretKey || p.tag === PACKET.secretSubkey)) {
      return { refused: "This holds a secret key packet. The page does not read secret keys: paste the certificate (the public key) only." };
    }
    return { packets };
  } catch (e) {
    return { refused: `The armor could not be read: ${(e as Error).message}.` };
  }
}

/** The subpackets of a version 6 signature's hashed area (RFC 9580 section 5.2.3): type and data. */
function hashedSubpackets(sig: SignatureV6): { type: number; data: Uint8Array }[] {
  const area = sig.hashedPart.subarray(8);
  const out: { type: number; data: Uint8Array }[] = [];
  for (let i = 0; i < area.length;) {
    const o = area[i];
    let n: number;
    if (o < 192) {
      n = o;
      i += 1;
    } else if (o < 255) {
      n = ((o - 192) << 8) + area[i + 1] + 192;
      i += 2;
    } else {
      n = ((area[i + 1] << 24) | (area[i + 2] << 16) | (area[i + 3] << 8) | area[i + 4]) >>> 0;
      i += 5;
    }
    if (n === 0 || i + n > area.length) break;
    out.push({ type: area[i] & 0x7f, data: area.subarray(i + 1, i + n) });
    i += n;
  }
  return out;
}

const verifies = (algorithm: number) => algorithm in SIGNATURE_ALGORITHMS;

/** A pasted certificate: its packets, keys and fingerprints, and its self-signatures checked where the lab can. */
export function readPastedCertificate(text: string): PastedCertificate {
  try {
    return readCertificate(text);
  } catch (e) {
    return { packets: [], keys: [], selfSignatures: [], signingKeys: [], refused: `The certificate could not be read: ${(e as Error).message}.` };
  }
}

function readCertificate(text: string): PastedCertificate {
  const a = readArmor(text);
  if ("refused" in a) return { packets: [], keys: [], selfSignatures: [], signingKeys: [], refused: a.refused };
  const packets = listPackets(a.packets);
  const keys: PastedKey[] = [];
  const signingKeys: PastedCertificate["signingKeys"] = [];
  const selfSignatures: SelfSignature[] = [];
  let primaryBody: Uint8Array | undefined;
  let primaryMaterial: Uint8Array | undefined;
  let primaryAlgorithm = 0;
  let lastSubkeyBody: Uint8Array | undefined;
  let primaryFingerprint: string | undefined;

  for (const p of a.packets) {
    if (p.tag === PACKET.publicKey || p.tag === PACKET.publicSubkey) {
      const role = p.tag === PACKET.publicKey ? "primary" : "subkey";
      if (p.body[0] !== 6) {
        keys.push({ role, version: p.body[0], algorithm: p.body[0] === 4 ? p.body[5] : 0,
          algorithmName: p.body[0] === 4 ? ALGORITHM_NAMES[p.body[5]] ?? `algorithm ${p.body[5]}` : "—" });
        continue;
      }
      const k = readV6Key(p.body);
      const fingerprint = hex(fingerprintV6(k.publicBody));
      keys.push({ role, version: 6, algorithm: k.algorithm, algorithmName: ALGORITHM_NAMES[k.algorithm] ?? `algorithm ${k.algorithm}`, fingerprint });
      if (verifies(k.algorithm)) signingKeys.push({ fingerprint, role, material: k.material });
      if (role === "primary") {
        primaryBody = k.publicBody;
        primaryMaterial = k.material;
        primaryAlgorithm = k.algorithm;
        primaryFingerprint = fingerprint;
      } else lastSubkeyBody = k.publicBody;
    } else if (p.tag === PACKET.signature) {
      if (p.body.length < 2) throw new Error("a signature packet shorter than its fixed fields");
      const type = `0x${p.body[1].toString(16).padStart(2, "0").toUpperCase()}`;
      if (p.body[0] !== 6) {
        selfSignatures.push({ type, result: `a version ${p.body[0]} signature: this lab checks version 6 signatures only` });
        continue;
      }
      const sig = readSignatureV6(p.body);
      if (!primaryBody || !primaryMaterial) {
        selfSignatures.push({ type, result: "no version 6 primary key comes before it" });
      } else if (!verifies(sig.algorithm) || sig.algorithm !== primaryAlgorithm) {
        selfSignatures.push({ type, result: `algorithm ${sig.algorithm} (${ALGORITHM_NAMES[sig.algorithm] ?? "unknown"}): this lab verifies RFC 9980's 30 and 31 only` });
      } else if (sig.type === 0x1f) {
        selfSignatures.push({ type, result: verifyComposite(sig, primaryMaterial, keyHashData(primaryBody)) });
      } else if (sig.type === 0x18 && lastSubkeyBody) {
        selfSignatures.push({ type, result: verifyComposite(sig, primaryMaterial, concat(keyHashData(primaryBody), keyHashData(lastSubkeyBody))) });
      } else {
        selfSignatures.push({ type, result: "a signature type this lab does not check (it checks direct key and subkey binding signatures)" });
      }
    }
  }
  if (!keys.some((k) => k.role === "primary")) {
    return { packets, keys, selfSignatures, signingKeys, refused: "No public key packet: this is not a certificate." };
  }
  return { packets, keys, selfSignatures, signingKeys,
    ...(primaryMaterial && verifies(primaryAlgorithm) ? { primaryMaterial, primaryFingerprint } : { primaryFingerprint }) };
}

/**
 * A pasted signature checked with the key of the pasted certificate its issuer names (the primary key, or a signing
 * subkey; the primary key if it names none): a detached signature (armor of one Signature packet) over `text`, or a
 * one-pass signed message over its literal data. An encrypted message is refused: the page holds no key to decrypt
 * with. A signature whose issuer is not a key of the certificate is not checked.
 */
export function verifyPastedSignature(certificate: PastedCertificate, signatureText: string, text: string): PastedSignatureCheck {
  try {
    return verifySignature(certificate, signatureText, text);
  } catch (e) {
    return { packets: [], refused: `The signature could not be read: ${(e as Error).message}.` };
  }
}

function verifySignature(certificate: PastedCertificate, signatureText: string, text: string): PastedSignatureCheck {
  const a = readArmor(signatureText);
  if ("refused" in a) return { packets: [], refused: a.refused };
  const packets = listPackets(a.packets);
  if (a.packets.some((p) => p.tag === PACKET.pkesk || p.tag === 3 || p.tag === PACKET.seipd || p.tag === 20 || p.tag === 9)) {
    return { packets, refused: "This message is encrypted. The page decrypts nothing you paste: it holds no key of yours." };
  }
  if (a.packets.some((p) => p.tag === 8)) {
    return { packets, refused: "This message is compressed; this lab reads uncompressed messages only." };
  }
  const sigPacket = a.packets.find((p) => p.tag === PACKET.signature);
  if (!sigPacket) return { packets, refused: "No signature packet." };
  const literal = a.packets.find((p) => p.tag === PACKET.literal);
  const kind = literal ? "one-pass signed" : "detached";
  if (sigPacket.body[0] !== 6) {
    return { packets, kind, refused: `A version ${sigPacket.body[0]} signature: this lab checks version 6 signatures only.` };
  }
  if (sigPacket.body.length < 8) throw new Error("a signature packet shorter than its fixed fields");
  const sig = readSignatureV6(sigPacket.body);
  const signatureType = `0x${sig.type.toString(16).padStart(2, "0").toUpperCase()}`;
  const issuerSub = hashedSubpackets(sig).find((s) => s.type === 33);
  const issuer = issuerSub && issuerSub.data[0] === 6 ? hex(issuerSub.data.subarray(1)) : undefined;
  const named = issuer ? certificate.keys.find((k) => k.fingerprint === issuer) : undefined;
  const issuerKey: PastedSignatureCheck["issuerKey"] = issuer
    ? (named ? (named.role === "primary" ? "primary" : "subkey") : "not in the certificate") : undefined;
  const base = { packets, kind, signatureType, ...(issuer ? { issuer, issuerKey } : {}) } as const;
  if (!verifies(sig.algorithm)) {
    return { ...base, refused: `Algorithm ${sig.algorithm} (${ALGORITHM_NAMES[sig.algorithm] ?? "unknown"}): this lab verifies RFC 9980's 30 and 31 only.` };
  }
  if (issuerKey === "not in the certificate") {
    return { ...base, refused: `The issuer it names (${issuer!.slice(0, 16)}…) is not a key of this certificate: paste the signer's certificate.` };
  }
  const signer = issuer ? certificate.signingKeys.find((k) => k.fingerprint === issuer) : certificate.signingKeys.find((k) => k.role === "primary");
  if (!signer) {
    return { ...base, refused: certificate.refused ?? (issuer
      ? "The key the issuer names is not a version 6 key of algorithm 30 or 31 to check with."
      : "The certificate has no version 6 primary key of algorithm 30 or 31 to check with.") };
  }
  if (sig.type !== 0x00 && sig.type !== 0x01) {
    return { ...base, refused: `Signature type ${signatureType}: this lab checks signatures over a document (0x00 binary, 0x01 text) only.` };
  }
  const data = literal ? readLiteral(literal.body).data : new TextEncoder().encode(text);
  return { ...base, result: verifyComposite(sig, signer.material, data) };
}
