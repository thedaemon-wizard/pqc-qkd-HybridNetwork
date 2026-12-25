/**
 * The TLS 1.3 handshake messages /tls builds and reads (RFC 9846 section 4):
 * ClientHello and ServerHello with their extensions, EncryptedExtensions,
 * CertificateRequest, Certificate, CertificateVerify and Finished. The encoders are held to RFC 8448
 * Section 3 by messages.test.ts: its ClientHello and ServerHello, read and written
 * again, come back byte for byte.
 */
import { concat } from "../pki/der";
import { handshakeMessage, HANDSHAKE } from "./keySchedule";

export const EXTENSION = {
  serverName: 0x0000, supportedGroups: 0x000a, signatureAlgorithms: 0x000d, padding: 0x0015, preSharedKey: 0x0029, earlyData: 0x002a,
  supportedVersions: 0x002b, cookie: 0x002c, pskKeyExchangeModes: 0x002d, keyShare: 0x0033,
} as const;

/** SignatureScheme values: ML-DSA (draft-ietf-tls-mldsa, IANA 0x0904-0x0906) and RSA-PSS as RFC 8448 uses. */
export const SIGNATURE_SCHEME = { mldsa44: 0x0904, mldsa65: 0x0905, mldsa87: 0x0906, rsa_pss_rsae_sha256: 0x0804 } as const;
/** The scheme of each ML-DSA set, by the set's name. */
export const SCHEME_OF: Record<string, number> = {
  "ML-DSA-44": SIGNATURE_SCHEME.mldsa44, "ML-DSA-65": SIGNATURE_SCHEME.mldsa65, "ML-DSA-87": SIGNATURE_SCHEME.mldsa87,
};
export const TLS_AES_128_GCM_SHA256 = 0x1301;

export interface Extension {
  type: number;
  data: Uint8Array;
}

const u8 = (n: number) => Uint8Array.of(n & 0xff);
const u16 = (n: number) => Uint8Array.of((n >> 8) & 0xff, n & 0xff);
const u24 = (n: number) => Uint8Array.of((n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
/** An opaque vector with a 1-, 2- or 3-byte length. */
export const vec = (lengthBytes: 1 | 2 | 3, body: Uint8Array) =>
  concat(lengthBytes === 1 ? u8(body.length) : lengthBytes === 2 ? u16(body.length) : u24(body.length), body);

/** Reads the fields of a handshake message in order, refusing to read past its end. */
export class Reader {
  at = 0;
  constructor(readonly b: Uint8Array) {}
  take(n: number): Uint8Array {
    if (this.at + n > this.b.length) throw new Error(`a handshake message ends at byte ${this.b.length}, before ${this.at + n}`);
    const out = this.b.subarray(this.at, this.at + n);
    this.at += n;
    return out;
  }
  num(n: 1 | 2 | 3): number {
    return this.take(n).reduce((x, v) => (x << 8) | v, 0);
  }
  vec(n: 1 | 2 | 3): Uint8Array {
    return this.take(this.num(n));
  }
  done(): void {
    if (this.at !== this.b.length) throw new Error(`${this.b.length - this.at} bytes left over`);
  }
}

function readExtensions(r: Reader): Extension[] {
  const all = new Reader(r.vec(2));
  const out: Extension[] = [];
  while (all.at < all.b.length) out.push({ type: all.num(2), data: all.vec(2) });
  return out;
}

const writeExtensions = (exts: Extension[]) => vec(2, concat(...exts.map((e) => concat(u16(e.type), vec(2, e.data)))));

function body(message: Uint8Array, type: number): Reader {
  const r = new Reader(message);
  const t = r.num(1);
  if (t !== type) throw new Error(`a handshake message of type ${t}, not ${type}`);
  const b = new Reader(r.vec(3));
  r.done();
  return b;
}

export interface ClientHello {
  random: Uint8Array;
  sessionId: Uint8Array;
  cipherSuites: number[];
  extensions: Extension[];
}

export function readClientHello(message: Uint8Array): ClientHello {
  const r = body(message, HANDSHAKE.clientHello);
  if (r.num(2) !== 0x0303) throw new Error("legacy_version is not 0x0303");
  const random = r.take(32);
  const sessionId = r.vec(1);
  const suites = new Reader(r.vec(2));
  const cipherSuites: number[] = [];
  while (suites.at < suites.b.length) cipherSuites.push(suites.num(2));
  const compression = r.vec(1);
  if (compression.length !== 1 || compression[0] !== 0) throw new Error("legacy_compression_methods is not the single null method");
  const extensions = readExtensions(r);
  r.done();
  return { random, sessionId, cipherSuites, extensions };
}

export function writeClientHello(ch: ClientHello): Uint8Array {
  return handshakeMessage(HANDSHAKE.clientHello, concat(u16(0x0303), ch.random, vec(1, ch.sessionId),
    vec(2, concat(...ch.cipherSuites.map(u16))), vec(1, u8(0)), writeExtensions(ch.extensions)));
}

export interface ServerHello {
  random: Uint8Array;
  sessionId: Uint8Array;
  cipherSuite: number;
  extensions: Extension[];
}

export function readServerHello(message: Uint8Array): ServerHello {
  const r = body(message, HANDSHAKE.serverHello);
  if (r.num(2) !== 0x0303) throw new Error("legacy_version is not 0x0303");
  const random = r.take(32);
  const sessionId = r.vec(1);
  const cipherSuite = r.num(2);
  if (r.num(1) !== 0) throw new Error("legacy_compression_method is not 0");
  const extensions = readExtensions(r);
  r.done();
  return { random, sessionId, cipherSuite, extensions };
}

export function writeServerHello(sh: ServerHello): Uint8Array {
  return handshakeMessage(HANDSHAKE.serverHello, concat(u16(0x0303), sh.random, vec(1, sh.sessionId), u16(sh.cipherSuite), u8(0),
    writeExtensions(sh.extensions)));
}

export function extension(exts: Extension[], type: number): Uint8Array | undefined {
  return exts.find((e) => e.type === type)?.data;
}

/** KeyShareClientHello: client_shares<0..2^16-1>, each KeyShareEntry { NamedGroup group; opaque key_exchange<1..2^16-1>; }. */
export const clientKeyShare = (entries: { group: number; share: Uint8Array }[]): Extension =>
  ({ type: EXTENSION.keyShare, data: vec(2, concat(...entries.map((e) => concat(u16(e.group), vec(2, e.share))))) });

export function readClientKeyShare(data: Uint8Array): { group: number; share: Uint8Array }[] {
  const r = new Reader(data);
  const all = new Reader(r.vec(2));
  r.done();
  const out: { group: number; share: Uint8Array }[] = [];
  while (all.at < all.b.length) out.push({ group: all.num(2), share: all.vec(2) });
  return out;
}

/** KeyShareServerHello: one KeyShareEntry. */
export const serverKeyShare = (group: number, share: Uint8Array): Extension =>
  ({ type: EXTENSION.keyShare, data: concat(u16(group), vec(2, share)) });

export function readServerKeyShare(data: Uint8Array): { group: number; share: Uint8Array } {
  const r = new Reader(data);
  const group = r.num(2);
  const share = r.vec(2);
  r.done();
  return { group, share };
}

/** signature_algorithms: the SignatureSchemes its sender takes in a CertificateVerify and in certificates (RFC 9846 section 4.3.3). */
const signatureAlgorithms = (schemes: readonly number[]): Extension =>
  ({ type: EXTENSION.signatureAlgorithms, data: vec(2, concat(...schemes.map(u16))) });

/** The extensions a TLS 1.3-only ClientHello needs here: versions, groups, signature schemes and the key share. */
export function clientHelloExtensions(groups: number[], schemes: number[], keyShares: { group: number; share: Uint8Array }[]): Extension[] {
  return [
    { type: EXTENSION.supportedVersions, data: vec(1, u16(0x0304)) },
    { type: EXTENSION.supportedGroups, data: vec(2, concat(...groups.map(u16))) },
    signatureAlgorithms(schemes),
    clientKeyShare(keyShares),
  ];
}

export const encryptedExtensions = (exts: Extension[] = []) => handshakeMessage(HANDSHAKE.encryptedExtensions, writeExtensions(exts));

/**
 * CertificateRequest (RFC 9846 section 4.4.2): a certificate_request_context, empty in the handshake, and extensions, of
 * which signature_algorithms MUST be there. certificate_authorities and oid_filters are optional, and not sent here.
 */
export const certificateRequest = (schemes: readonly number[]) =>
  handshakeMessage(HANDSHAKE.certificateRequest, concat(vec(1, new Uint8Array()), writeExtensions([signatureAlgorithms(schemes)])));

/** The SignatureSchemes a CertificateRequest takes; its other extensions are left unread, as the client MUST ignore those it does not know. */
export function readCertificateRequest(message: Uint8Array): number[] {
  const r = body(message, HANDSHAKE.certificateRequest);
  if (r.vec(1).length) throw new Error("the certificate_request_context is not empty, and this is the handshake");
  const data = extension(readExtensions(r), EXTENSION.signatureAlgorithms);
  r.done();
  if (!data) throw new Error("the CertificateRequest has no signature_algorithms");
  const list = new Reader(new Reader(data).vec(2));
  const schemes: number[] = [];
  while (list.at < list.b.length) schemes.push(list.num(2));
  return schemes;
}

/** Certificate: an empty certificate_request_context and each certificate with no extensions (RFC 9846 section 4.5.1). */
export function certificateMessage(chain: Uint8Array[]): Uint8Array {
  return handshakeMessage(HANDSHAKE.certificate, concat(vec(1, new Uint8Array()),
    vec(3, concat(...chain.map((der) => concat(vec(3, der), vec(2, new Uint8Array())))))));
}

export function readCertificateMessage(message: Uint8Array): Uint8Array[] {
  const r = body(message, HANDSHAKE.certificate);
  r.vec(1);
  const list = new Reader(r.vec(3));
  r.done();
  const out: Uint8Array[] = [];
  while (list.at < list.b.length) {
    out.push(list.vec(3));
    list.vec(2);
  }
  return out;
}

/**
 * The content a CertificateVerify signs: 64 spaces, the context string, a zero byte and the transcript hash (RFC 9846
 * section 4.5.2). The string names the end that signs, so that neither end's signature passes for the other's.
 */
export function certificateVerifyContent(transcriptHash: Uint8Array, signer: "server" | "client" = "server"): Uint8Array {
  return concat(new Uint8Array(64).fill(0x20), new TextEncoder().encode(`TLS 1.3, ${signer} CertificateVerify`), u8(0), transcriptHash);
}

export const certificateVerifyMessage = (scheme: number, signature: Uint8Array) =>
  handshakeMessage(HANDSHAKE.certificateVerify, concat(u16(scheme), vec(2, signature)));

export function readCertificateVerify(message: Uint8Array): { scheme: number; signature: Uint8Array } {
  const r = body(message, HANDSHAKE.certificateVerify);
  const scheme = r.num(2);
  const signature = r.vec(2);
  r.done();
  return { scheme, signature };
}

export function readFinished(message: Uint8Array): Uint8Array {
  const r = body(message, HANDSHAKE.finished);
  const v = r.take(r.b.length);
  r.done();
  return v;
}
