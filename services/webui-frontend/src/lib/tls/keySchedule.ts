/**
 * The TLS 1.3 key schedule of RFC 9846 section 7.1, the traffic keys of section
 * 7.3 and the Finished value of section 4.5.3, over SHA-256 (the hash of
 * TLS_AES_128_GCM_SHA256, which RFC 8448's traces use). RFC 9846 obsoletes RFC
 * 8446 and renames two secrets, the master secret to the main secret and the
 * resumption master secret to the resumption secret; the labels are unchanged
 * ("master", "res master"), so RFC 8448's traces still hold. keySchedule.test.ts
 * holds every value here to RFC 8448 Section 3.
 *
 * The key schedule's first input is a PSK, the second the asymmetric shared secret
 * (RFC 9846 section 7.1). Without a PSK the Early Secret is extracted from zeros;
 * with one it is extracted from the PSK, and the binder key is derived from it with
 * "ext binder" for a PSK provisioned outside TLS or "res binder" for one a previous
 * connection made. pskKeySchedule.test.ts holds that branch to RFC 8448 Section 4,
 * whose PSK is a resumption PSK; OpenSSL holds the external label in CI (row 4.4g.28).
 *
 * After a HelloRetryRequest the transcript does not start again: the first ClientHello
 * stays in it as a synthetic message of type message_hash that carries its hash, then
 * the HelloRetryRequest, then the second ClientHello (the transcript hash of RFC 9846
 * section 4.1). A flight whose `before` holds those two is hashed that way;
 * helloRetryKeySchedule.test.ts holds it to RFC 8448 Section 5.
 */
import { expand, extract } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concat } from "../pki/der";

export const HASH_LENGTH = 32;
/** TLS_AES_128_GCM_SHA256: a 16-byte key and a 12-byte IV (RFC 9846 section 7.3). */
export const KEY_LENGTH = 16;
export const IV_LENGTH = 12;

const utf8 = (s: string) => new TextEncoder().encode(s);
const ZEROS = new Uint8Array(HASH_LENGTH);

/** struct { uint16 length; opaque label<7..255> = "tls13 " + Label; opaque context<0..255>; } HkdfLabel. */
export function hkdfLabel(label: string, context: Uint8Array, length: number): Uint8Array {
  const full = utf8(`tls13 ${label}`);
  if (full.length < 7 || full.length > 255) throw new Error(`the label "tls13 ${label}" is outside 7..255 bytes`);
  if (context.length > 255) throw new Error("an HkdfLabel context is at most 255 bytes");
  return concat(Uint8Array.of(length >> 8, length & 0xff), Uint8Array.of(full.length), full, Uint8Array.of(context.length), context);
}

export function hkdfExpandLabel(secret: Uint8Array, label: string, context: Uint8Array, length: number): Uint8Array {
  return expand(sha256, secret, hkdfLabel(label, context, length), length);
}

/** The hash of the handshake messages, each with its type and length (RFC 9846 section 4.1). */
export function transcriptHash(...messages: Uint8Array[]): Uint8Array {
  return sha256(concat(...messages));
}

/**
 * The synthetic message that takes the first ClientHello's place in the transcript once the server has answered it
 * with a HelloRetryRequest: handshake type message_hash (254), a length of Hash.length, and Hash(ClientHello1) (the
 * transcript hash of RFC 9846 section 4.1). A server can keep that hash in its cookie and nothing else of ClientHello1.
 */
export function messageHash(clientHello1: Uint8Array): Uint8Array {
  return handshakeMessage(HANDSHAKE.messageHash, sha256(clientHello1));
}

/** The same synthetic message from the hash alone, as a server that kept only the hash, in its cookie, builds it. */
export function messageHashOf(hashOfClientHello1: Uint8Array): Uint8Array {
  if (hashOfClientHello1.length !== HASH_LENGTH) throw new Error(`Hash(ClientHello1) is ${HASH_LENGTH} bytes, not ${hashOfClientHello1.length}`);
  return handshakeMessage(HANDSHAKE.messageHash, hashOfClientHello1);
}

/** Derive-Secret(Secret, Label, Messages), given the transcript hash of Messages. */
export function deriveSecret(secret: Uint8Array, label: string, hashOfMessages: Uint8Array): Uint8Array {
  return hkdfExpandLabel(secret, label, hashOfMessages, HASH_LENGTH);
}

export interface Flight {
  /** The ClientHello the ServerHello answers: the second one after a HelloRetryRequest. */
  clientHello: Uint8Array;
  serverHello: Uint8Array;
  /**
   * What the transcript holds before that ClientHello: nothing, or after a HelloRetryRequest the message_hash of the
   * first ClientHello and the HelloRetryRequest (`retryTranscript`).
   */
  before?: Uint8Array[];
  /** EncryptedExtensions, a CertificateRequest if the server sends one, Certificate, CertificateVerify and the server's Finished, in order. */
  serverFlight: Uint8Array[];
  /** The client's Finished, for the resumption secret, after the client's Certificate and CertificateVerify where it sends them. */
  clientFinished?: Uint8Array;
}

/** One secret of the schedule: its RFC 9846 name, the label it is derived with, and how. */
export interface ScheduleStep {
  name: string;
  how: string;
  value: Uint8Array;
}

/**
 * A PSK the schedule starts from: an external one, provisioned outside TLS, or a resumption one, made by a previous
 * connection. Each is used with SHA-256 here, the hash an external PSK defaults to (RFC 9846 section 4.3.11).
 */
export interface SchedulePsk {
  key: Uint8Array;
  kind: "external" | "resumption";
}

/** The label of the binder key for each kind of PSK: the two differ so that one kind cannot pass for the other. */
export const BINDER_LABEL = { external: "ext binder", resumption: "res binder" } as const;

/** Early Secret = HKDF-Extract(salt = 0, IKM = the PSK), or IKM = Hash.length zeros without one (RFC 9846 section 7.1). */
export function earlySecretOf(psk?: Uint8Array): Uint8Array {
  return extract(sha256, psk ?? ZEROS, ZEROS);
}

/** binder_key = Derive-Secret(Early Secret, "ext binder" or "res binder", ""), the BaseKey of the PSK binder. */
export function binderKeyOf(earlySecret: Uint8Array, label: string): Uint8Array {
  return deriveSecret(earlySecret, label, transcriptHash());
}

/**
 * The two secrets the Early Secret gives over the ClientHello, which only 0-RTT data uses: client_early_traffic_secret
 * ("c e traffic") and early_exporter_secret ("e exp master"). /tls sends no early data; RFC 8448 Section 4 prints both.
 */
export function earlySecrets(earlySecret: Uint8Array, clientHello: Uint8Array) {
  const toClientHello = transcriptHash(clientHello);
  return {
    clientEarlyTrafficSecret: deriveSecret(earlySecret, "c e traffic", toClientHello),
    earlyExporterSecret: deriveSecret(earlySecret, "e exp master", toClientHello),
  };
}

export interface KeySchedule {
  earlySecret: Uint8Array;
  /** The binder key, when the schedule starts from a PSK. */
  binderKey?: Uint8Array;
  derivedForHandshake: Uint8Array;
  handshakeSecret: Uint8Array;
  transcriptHashToServerHello: Uint8Array;
  clientHandshakeTrafficSecret: Uint8Array;
  serverHandshakeTrafficSecret: Uint8Array;
  derivedForMain: Uint8Array;
  mainSecret: Uint8Array;
  transcriptHashToServerFinished: Uint8Array;
  clientApplicationTrafficSecret: Uint8Array;
  serverApplicationTrafficSecret: Uint8Array;
  exporterSecret: Uint8Array;
  transcriptHashToClientFinished?: Uint8Array;
  resumptionSecret?: Uint8Array;
  /** Every step above in the order of RFC 9846's Figure 5, for a page to draw. */
  steps: ScheduleStep[];
}

/**
 * What a transcript holds before the second ClientHello: the message_hash of the first, then the HelloRetryRequest
 * (the transcript hash of RFC 9846 section 4.1). The transcript is not reset by the new ClientHello (section 2.1).
 */
export function retryTranscript(clientHello1: Uint8Array, helloRetryRequest: Uint8Array): Uint8Array[] {
  return [messageHash(clientHello1), helloRetryRequest];
}

/**
 * The 1-RTT schedule from the (EC)DHE or hybrid shared secret and the handshake messages: without a PSK (the Early
 * Secret's IKM is Hash.length zeros), or from `psk`, when the binder key is derived too. The PSK changes the Early
 * Secret and, through the "derived" salt of each later HKDF-Extract, every secret after it.
 */
export function keySchedule(sharedSecret: Uint8Array, flight: Flight, psk?: SchedulePsk): KeySchedule {
  const steps: ScheduleStep[] = [];
  const step = (name: string, how: string, value: Uint8Array) => { steps.push({ name, how, value }); return value; };
  const emptyHash = transcriptHash();
  const earlySecret = step("Early Secret", psk ? `HKDF-Extract(salt = 0, IKM = the ${psk.key.length}-byte ${psk.kind} PSK)`
    : "HKDF-Extract(salt = 0, IKM = 0): no PSK", earlySecretOf(psk?.key));
  const binderKey = psk ? step("binder_key", `Derive-Secret(Early Secret, "${BINDER_LABEL[psk.kind]}", "")`,
    binderKeyOf(earlySecret, BINDER_LABEL[psk.kind])) : undefined;
  const derivedForHandshake = step("derived", 'Derive-Secret(Early Secret, "derived", "")', deriveSecret(earlySecret, "derived", emptyHash));
  const handshakeSecret = step("Handshake Secret", `HKDF-Extract(salt = derived, IKM = the ${sharedSecret.length}-byte shared secret)`,
    extract(sha256, sharedSecret, derivedForHandshake));
  const start = [...(flight.before ?? []), flight.clientHello];
  const toServerHello = transcriptHash(...start, flight.serverHello);
  const clientHandshakeTrafficSecret = step("client_handshake_traffic_secret", 'Derive-Secret(., "c hs traffic", ClientHello...ServerHello)',
    deriveSecret(handshakeSecret, "c hs traffic", toServerHello));
  const serverHandshakeTrafficSecret = step("server_handshake_traffic_secret", 'Derive-Secret(., "s hs traffic", ClientHello...ServerHello)',
    deriveSecret(handshakeSecret, "s hs traffic", toServerHello));
  const derivedForMain = step("derived", 'Derive-Secret(Handshake Secret, "derived", "")', deriveSecret(handshakeSecret, "derived", emptyHash));
  const mainSecret = step("Main Secret", "HKDF-Extract(salt = derived, IKM = 0)", extract(sha256, ZEROS, derivedForMain));
  const toServerFinished = transcriptHash(...start, flight.serverHello, ...flight.serverFlight);
  const clientApplicationTrafficSecret = step("client_application_traffic_secret_0",
    'Derive-Secret(Main Secret, "c ap traffic", ClientHello...server Finished)', deriveSecret(mainSecret, "c ap traffic", toServerFinished));
  const serverApplicationTrafficSecret = step("server_application_traffic_secret_0",
    'Derive-Secret(Main Secret, "s ap traffic", ClientHello...server Finished)', deriveSecret(mainSecret, "s ap traffic", toServerFinished));
  const exporterSecret = step("exporter_secret", 'Derive-Secret(Main Secret, "exp master", ClientHello...server Finished)',
    deriveSecret(mainSecret, "exp master", toServerFinished));
  const out: KeySchedule = {
    earlySecret, ...(binderKey ? { binderKey } : {}), derivedForHandshake, handshakeSecret, transcriptHashToServerHello: toServerHello,
    clientHandshakeTrafficSecret, serverHandshakeTrafficSecret, derivedForMain, mainSecret,
    transcriptHashToServerFinished: toServerFinished, clientApplicationTrafficSecret, serverApplicationTrafficSecret,
    exporterSecret, steps,
  };
  if (flight.clientFinished) {
    const toClientFinished = transcriptHash(...start, flight.serverHello, ...flight.serverFlight, flight.clientFinished);
    out.transcriptHashToClientFinished = toClientFinished;
    out.resumptionSecret = step("resumption_secret", 'Derive-Secret(Main Secret, "res master", ClientHello...client Finished)',
      deriveSecret(mainSecret, "res master", toClientFinished));
  }
  return out;
}

/** The write key and IV of a traffic secret (RFC 9846 section 7.3). */
export function trafficKeys(secret: Uint8Array): { key: Uint8Array; iv: Uint8Array } {
  return { key: hkdfExpandLabel(secret, "key", new Uint8Array(), KEY_LENGTH), iv: hkdfExpandLabel(secret, "iv", new Uint8Array(), IV_LENGTH) };
}

/** finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length) (RFC 9846 section 4.5.3). */
export function finishedKey(baseKey: Uint8Array): Uint8Array {
  return hkdfExpandLabel(baseKey, "finished", new Uint8Array(), HASH_LENGTH);
}

/** verify_data = HMAC(finished_key, Transcript-Hash(Handshake Context, Certificate*, CertificateVerify*)). */
export function verifyData(baseKey: Uint8Array, transcript: Uint8Array): Uint8Array {
  return hmac(sha256, finishedKey(baseKey), transcript);
}

/** A handshake message: its type, a 24-bit length and the body (RFC 9846 section 4). */
export function handshakeMessage(type: number, body: Uint8Array): Uint8Array {
  const n = body.length;
  return concat(Uint8Array.of(type, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff), body);
}

export const HANDSHAKE = {
  clientHello: 1, serverHello: 2, encryptedExtensions: 8, certificate: 11, certificateRequest: 13, certificateVerify: 15, finished: 20, messageHash: 254,
} as const;
