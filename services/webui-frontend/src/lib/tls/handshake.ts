/**
 * A TLS 1.3 full handshake with both ends in one tab: the client and the server
 * each compute their side separately from what the other sent, so the schedules
 * they reach can be compared. The server authenticates with an ML-DSA certificate
 * made by /pki's library (CertificateVerify with the ML-DSA SignatureScheme of
 * draft-ietf-tls-mldsa); the client checks the chain against the root it trusts,
 * the signature and the Finished. The server can ask for the client's certificate
 * too (clientAuth.ts), and then checks it the same way, and its purpose. Record
 * protection is left out: the messages are shown as RFC 8448 shows them before
 * encryption, beside the keys that would protect them.
 *
 * Each way of breaking it names the end that must stop and the alert it sends.
 */
import { checkChain, type Chain } from "../pki/build";
import { ML_DSA, verifyMlDsa } from "../pki/mldsaKeys";
import { concat, equalBytes } from "../pki/der";
import { readCertificate, type Certificate } from "../pki/x509";
import { checkClientAnswer, clientAnswer, type ClientAuthentication, type ClientCertificateId, type ClientPki } from "./clientAuth";
import {
  clientFinish, clientShare, ecdhOf, GROUPS, HYBRIDS, isHybrid, partsOf, serverRespond, TlsAlert, type AlertName, type GroupName,
} from "./hybrid";
import {
  HANDSHAKE, handshakeMessage, keySchedule, trafficKeys, transcriptHash, verifyData, type KeySchedule,
} from "./keySchedule";
import {
  certificateMessage, certificateRequest, certificateVerifyContent, certificateVerifyMessage, clientHelloExtensions, encryptedExtensions,
  EXTENSION, extension, readCertificateMessage, readCertificateVerify, readClientHello, readClientKeyShare, readFinished,
  readServerHello, readServerKeyShare, SCHEME_OF, serverKeyShare, TLS_AES_128_GCM_SHA256, writeClientHello,
  writeServerHello,
} from "./messages";

/**
 * Each way of breaking a handshake, the groups it applies to (the hybrids, the groups whose ECDH part is X25519, those on
 * a NIST curve, or all) or that it needs a client certificate the server accepts, the end that must stop and the alert it
 * sends.
 */
export const TLS_TAMPERS = [
  { id: "ek-modulus", label: "Send an encapsulation key with a coefficient of q or more", for: "hybrid", stops: "server", alert: "illegal_parameter" },
  { id: "ek-length", label: "Send an encapsulation key one byte short", for: "hybrid", stops: "server", alert: "illegal_parameter" },
  { id: "ct-length", label: "Answer with a ciphertext one byte short", for: "hybrid", stops: "client", alert: "illegal_parameter" },
  { id: "x25519-zero", label: "Send a low-order X25519 share", for: "x25519", stops: "server", alert: "illegal_parameter" },
  { id: "ecdh-form", label: "Send a P-256 or P-384 share that is not in uncompressed form", for: "nist", stops: "server",
    alert: "illegal_parameter" },
  { id: "ecdh-curve", label: "Send a P-256 or P-384 share that is not on the curve", for: "nist", stops: "server", alert: "illegal_parameter" },
  { id: "certificate-verify", label: "Change one byte of the server's CertificateVerify", for: "all", stops: "client", alert: "decrypt_error" },
  { id: "finished", label: "Change one byte of the server's Finished", for: "all", stops: "client", alert: "decrypt_error" },
  { id: "client-context", label: "Sign the client's CertificateVerify under the server's context string", for: "client", stops: "server",
    alert: "decrypt_error" },
  { id: "client-finished", label: "Change one byte of the Finished after the client's certificate", for: "client", stops: "server",
    alert: "decrypt_error" },
] as const;
export type TlsTamperId = (typeof TLS_TAMPERS)[number]["id"];
export type TlsTamper = (typeof TLS_TAMPERS)[number];

/** Whether a way of breaking the handshake has the part it breaks in `group`, or in the client's answer if it sends one. */
export function tamperApplies(t: TlsTamper, group: GroupName, clientSends?: ClientCertificateId | null): boolean {
  const ecdh = ecdhOf(group).name;
  return t.for === "all" || (t.for === "hybrid" && isHybrid(group)) || (t.for === "x25519" && ecdh === "X25519")
    || (t.for === "nist" && (ecdh === "P-256" || ecdh === "P-384"))
    || (t.for === "client" && (clientSends === "client-auth" || clientSends === "no-purpose"));
}

/** Who the tamper is for, said for a button that does not apply. */
export const TAMPER_FOR: Record<TlsTamper["for"], string> = {
  hybrid: "Only the hybrid groups have this part", x25519: "Only x25519 and X25519MLKEM768 have an X25519 share",
  nist: "Only SecP256r1MLKEM768 and SecP384r1MLKEM1024 have a P-256 or P-384 share",
  client: "Only a client that answers with a certificate the server accepts sends this", all: "",
};

export interface Sent {
  name: string;
  from: "client" | "server";
  bytes: Uint8Array;
  /** What part of the message is the key share, when it carries one. */
  share?: { offset: number; length: number; parts: { name: string; length: number }[] };
  /** The x25519 share a ClientHello carries after it, and where its key is from. */
  second?: "independent" | "reused";
}

/** The second share in words, after the first; "" for a message with one share or none. */
export const secondShareText = (s: Sent): string => (!s.second ? ""
  : `; and an x25519 share, 32 bytes, ${s.second === "reused" ? "the hybrid's X25519 part again" : "from a key of its own"}`);

export interface HandshakeResult {
  group: GroupName;
  sent: Sent[];
  /** Each end's own shared secret, and its ML-KEM and ECDH parts for a hybrid. */
  client?: { sharedSecret: Uint8Array; kem?: Uint8Array; ecdh: Uint8Array; schedule?: KeySchedule };
  server?: { sharedSecret: Uint8Array; kem?: Uint8Array; ecdh: Uint8Array; schedule?: KeySchedule };
  alert?: { from: "client" | "server"; alert: AlertName; why: string };
  /** The client's checks of the server's authentication, when it got that far. */
  checks?: { name: string; ok: boolean; detail: string }[];
  /** The server's checks of the client's answer, when it asked for a certificate and got that far, and the CA it trusts for clients. */
  clientAuth?: ClientAuthentication & { ca: Certificate };
}

/** A u-coordinate of small order on Curve25519 (RFC 7748 section 6 points to such points): X25519 with it is all zero. */
const LOW_ORDER = new Uint8Array(32);

function flip(b: Uint8Array, at: number): Uint8Array {
  const out = b.slice();
  out[at] ^= 0x01;
  return out;
}

/** Where the ML-KEM part and the ECDH part of a hybrid share start, and how long they are. */
function places(group: GroupName, from: "client" | "server") {
  const e = ecdhOf(group);
  if (!isHybrid(group)) return { kem: { at: 0, length: 0 }, ecdh: { at: 0, length: e.share } };
  const h = HYBRIDS[group];
  const kemLength = from === "client" ? h.kem.ek : h.kem.ct;
  return h.kemFirst ? { kem: { at: 0, length: kemLength }, ecdh: { at: kemLength, length: e.share } }
    : { kem: { at: e.share, length: kemLength }, ecdh: { at: 0, length: e.share } };
}

const without = (b: Uint8Array, at: number) => new Uint8Array([...b.subarray(0, at), ...b.subarray(at + 1)]);

function locate(message: Uint8Array, share: Uint8Array): number {
  outer: for (let i = message.length - share.length; i >= 0; i--) {
    for (let j = 0; j < share.length; j++) if (message[i + j] !== share[j]) continue outer;
    return i;
  }
  return -1;
}

/**
 * A second key share of x25519 the client may offer beside a hybrid's, and whether the page's server checks it.
 *
 * - `alsoX25519: "independent"`: an x25519 share from a key of its own, as RFC 9846 section 4.3.8 asks of each key share.
 * - `alsoX25519: "reused"` (X25519MLKEM768 only): the x25519 share is the X25519 part of the hybrid's share, the same
 *   key, as s2n-tls 1.7.17 sends it under some of its policies (row 4.4g.25), and rustls's aws-lc-rs client with a
 *   key-share selector that picks both groups, as its defaults did before 0.23.49 (checklist row 4.4g.22). RFC 9954
 *   allows a component's share to be reused within one ClientHello; RFC 9846 section 4.3.8 says each key share's
 *   key_exchange MUST be generated independently, and that a server MAY check for violations and abort with
 *   illegal_parameter.
 * - `serverChecksIndependence`: the page's server makes that check, and stops if the x25519 share is the hybrid's
 *   X25519 part. Without it the server takes the hybrid, as a server that prefers it would, and the handshake finishes.
 */
export interface HandshakeOptions {
  alsoX25519?: "independent" | "reused";
  serverChecksIndependence?: boolean;
  /** The server sends a CertificateRequest, and the client answers it with one of its certificates, or none. */
  clientAuth?: { pki: ClientPki; sends: ClientCertificateId };
}

/** Whether `run` can offer a second x25519 share in this way beside `group`'s: beside a hybrid, and reused only beside X25519MLKEM768. */
export function secondShareApplies(group: GroupName, how: NonNullable<HandshakeOptions["alsoX25519"]>): boolean {
  return isHybrid(group) && (how === "independent" || group === "X25519MLKEM768");
}

/** The x25519 entries of a ClientHello's key_share whose bytes are the X25519 part of an X25519MLKEM768 entry in it. */
export function reusedX25519Entries(entries: { group: number; share: Uint8Array }[]): number {
  const hybrid = entries.find((e) => e.group === GROUPS.X25519MLKEM768);
  if (!hybrid) return 0;
  const part = hybrid.share.subarray(hybrid.share.length - 32);
  return entries.filter((e) => e.group === GROUPS.x25519 && equalBytes(e.share, part)).length;
}

/** Run one handshake of `group`, the server authenticated by `chain`'s end entity (ML-DSA alone), broken as `tamper` says. */
export function runHandshake(group: GroupName, chain: Chain, random: (n: number) => Uint8Array, tamper?: TlsTamperId,
  options: HandshakeOptions = {}): HandshakeResult {
  if (options.alsoX25519 && !secondShareApplies(group, options.alsoX25519)) {
    throw new Error(options.alsoX25519 === "reused" ? `only X25519MLKEM768 has an X25519 part to reuse, not ${group}`
      : `a second x25519 share goes beside a hybrid, not beside ${group}`);
  }
  const t = TLS_TAMPERS.find((x) => x.id === tamper);
  const asked = options.clientAuth;
  if (t && !tamperApplies(t, group, asked?.sends)) throw new Error(`${t.label}: ${group} has no such part`);
  const leafSet = chain.leaf.alg.set;
  const scheme = SCHEME_OF[leafSet.name];
  if (chain.leaf.alg.kind !== "ml-dsa" || !chain.leaf.signNow || scheme === undefined) {
    throw new Error("the server's certificate must be signed with ML-DSA alone, which signs at once");
  }
  const result: HandshakeResult = { group, sent: [] };
  const send = (name: string, from: "client" | "server", bytes: Uint8Array, share?: Uint8Array) => {
    const s: Sent = { name, from, bytes };
    if (share) s.share = { offset: locate(bytes, share), length: share.length, parts: partsOf(group, from) };
    result.sent.push(s);
    return bytes;
  };
  const stop = (from: "client" | "server", e: unknown) => {
    if (!(e instanceof TlsAlert)) throw e;
    result.alert = { from, alert: e.alert, why: e.why };
    return result;
  };
  const code = GROUPS[group];

  // --- The client's first flight
  const keys = clientShare(group, random);
  let offered = keys.share;
  const mine = places(group, "client");
  // The first coefficient of the encapsulation key becomes 0xfff, 4095, which is not below q.
  if (tamper === "ek-modulus") offered = Uint8Array.from(offered, (v, i) => (i === mine.kem.at ? 0xff : i === mine.kem.at + 1 ? v | 0x0f : v));
  if (tamper === "ek-length") offered = without(offered, mine.kem.at + mine.kem.length - 1);
  if (tamper === "x25519-zero") offered = Uint8Array.from(offered, (v, i) => (i >= mine.ecdh.at && i < mine.ecdh.at + 32 ? LOW_ORDER[i - mine.ecdh.at] : v));
  // 2 is the first byte of a compressed point; the share keeps its length, so only its form is wrong.
  if (tamper === "ecdh-form") offered = Uint8Array.from(offered, (v, i) => (i === mine.ecdh.at ? 0x02 : v));
  if (tamper === "ecdh-curve") offered = Uint8Array.from(offered, (v, i) => (i === mine.ecdh.at + mine.ecdh.length - 1 ? v ^ 0x01 : v));
  const shares = [{ group: code, share: offered }];
  // The second share. Reused, it is the same bytes as the hybrid's X25519 part, the last 32 bytes of its client share (RFC 10024 section 4.1),
  // so a tamper of that part shows in both.
  if (options.alsoX25519 === "reused") shares.push({ group: GROUPS.x25519, share: offered.slice(offered.length - 32) });
  if (options.alsoX25519 === "independent") shares.push({ group: GROUPS.x25519, share: clientShare("x25519", random).share });
  const clientHello = send("ClientHello", "client", writeClientHello({
    random: random(32), sessionId: random(32), cipherSuites: [TLS_AES_128_GCM_SHA256],
    extensions: clientHelloExtensions(shares.map((e) => e.group), [scheme], shares),
  }), offered);
  if (options.alsoX25519) result.sent[0].second = options.alsoX25519;

  // --- The server reads it, answers, and authenticates
  const ch = readClientHello(clientHello);
  const entries = readClientKeyShare(extension(ch.extensions, EXTENSION.keyShare)!);
  const ks = entries.find((e) => e.group === code)!;
  let server;
  try {
    if (options.serverChecksIndependence && reusedX25519Entries(entries) > 0) {
      throw new TlsAlert("illegal_parameter", "the x25519 key share is the X25519 part of the X25519MLKEM768 key share: each key "
        + "share MUST be generated independently, and a server MAY check that and abort (RFC 9846 section 4.3.8)");
    }
    server = serverRespond(group, ks.share, random);
  } catch (e) {
    return stop("server", e);
  }
  let answered = server.share;
  const theirs = places(group, "server");
  if (tamper === "ct-length") answered = without(answered, theirs.kem.at + theirs.kem.length - 1);
  const serverHello = send("ServerHello", "server", writeServerHello({
    random: random(32), sessionId: ch.sessionId, cipherSuite: TLS_AES_128_GCM_SHA256,
    // supported_versions in a ServerHello is the selected version alone (RFC 9846 section 4.3.1).
    extensions: [{ type: EXTENSION.supportedVersions, data: Uint8Array.of(0x03, 0x04) }, serverKeyShare(code, answered)],
  }), answered);
  const ee = send("EncryptedExtensions", "server", encryptedExtensions());
  const request = asked && send("CertificateRequest", "server", certificateRequest(Object.values(SCHEME_OF)));
  // What the server's Certificate follows in its flight, in the order RFC 9846 section 4.4.2 gives a CertificateRequest.
  const toRequest = request ? [ee, request] : [ee];
  const cert = send("Certificate", "server", certificateMessage([chain.leaf.der]));
  let signature = chain.leaf.signNow(certificateVerifyContent(transcriptHash(clientHello, serverHello, ...toRequest, cert)));
  if (tamper === "certificate-verify") signature = flip(signature, 10);
  const cv = send("CertificateVerify", "server", certificateVerifyMessage(scheme, signature));
  const serverDraft = keySchedule(server.sharedSecret, { clientHello, serverHello, serverFlight: [...toRequest, cert, cv] });
  let serverVerify = verifyData(serverDraft.serverHandshakeTrafficSecret, transcriptHash(clientHello, serverHello, ...toRequest, cert, cv));
  if (tamper === "finished") serverVerify = flip(serverVerify, 0);
  const serverFinished = send("Finished", "server", handshakeMessage(HANDSHAKE.finished, serverVerify));

  // --- The client reads the server's flight
  const sh = readServerHello(serverHello);
  const got = readServerKeyShare(extension(sh.extensions, EXTENSION.keyShare)!);
  let client;
  try {
    client = clientFinish(keys, got.share);
  } catch (e) {
    return stop("client", e);
  }
  const checks: { name: string; ok: boolean; detail: string }[] = [];
  const leafDer = readCertificateMessage(cert)[0];
  const leaf = readCertificate(leafDer);
  const chainReport = checkChain(chain.root.cert, leaf, chain.madeAt);
  const chainOk = chainReport.every((r) => r.checks.every((c) => c.ok));
  checks.push({ name: "the certificate chains to the root the client trusts", ok: chainOk,
    detail: chainOk ? `${leaf.signature.length}-byte ${chain.root.alg.name} signature on a ${leafSet.name} end entity, every /pki check passes`
      : "a check of /pki fails on the chain" });
  const cvRead = readCertificateVerify(cv);
  const set = ML_DSA[leaf.spkiOid];
  const signed = !!set && cvRead.scheme === scheme
    && verifyMlDsa(set, leaf.publicKey, certificateVerifyContent(transcriptHash(clientHello, serverHello, ...toRequest, cert)), cvRead.signature);
  checks.push({ name: "CertificateVerify verifies", ok: signed,
    detail: `${set?.name ?? "?"} (SignatureScheme 0x${cvRead.scheme.toString(16).padStart(4, "0")}) over 64 spaces, the context string, a zero byte and the transcript hash` });
  if (!signed) {
    result.checks = checks;
    return stop("client", new TlsAlert("decrypt_error", "the server's CertificateVerify does not verify (RFC 9846 section 4.5.2)"));
  }
  const serverFlight = [...toRequest, cert, cv, serverFinished];
  const clientDraft = keySchedule(client.sharedSecret, { clientHello, serverHello, serverFlight });
  const finishedOk = equalBytes(readFinished(serverFinished),
    verifyData(clientDraft.serverHandshakeTrafficSecret, transcriptHash(clientHello, serverHello, ...toRequest, cert, cv)));
  checks.push({ name: "the server's Finished is right", ok: finishedOk,
    detail: "HMAC(finished_key, transcript hash) with the server's handshake traffic secret, as the client computed it" });
  result.checks = checks;
  if (!finishedOk) return stop("client", new TlsAlert("decrypt_error", "the server's Finished is not the client's own (RFC 9846 section 4.5.3)"));
  let clientFinished: Uint8Array | undefined;
  if (asked) {
    const before = [clientHello, serverHello, ...serverFlight];
    const answer = clientAnswer({ request: request!, before, client: asked.pki.client, certificate: asked.pki.certificates[asked.sends],
      handshakeTrafficSecret: clientDraft.clientHandshakeTrafficSecret, signAs: tamper === "client-context" ? "server" : "client" });
    // The last byte of a Finished is its HMAC's.
    if (tamper === "client-finished") answer[answer.length - 1].bytes = flip(answer[answer.length - 1].bytes, answer[answer.length - 1].bytes.length - 1);
    const sent = answer.map((m) => send(m.name, "client", m.bytes));
    // The server reads the answer under the key its own schedule gave it.
    result.clientAuth = { ca: asked.pki.ca.cert, ...checkClientAnswer({ answer: sent, before, ca: asked.pki.ca.cert, at: asked.pki.madeAt,
      required: asked.sends === "none-required", handshakeTrafficSecret: serverDraft.clientHandshakeTrafficSecret }) };
    if (result.clientAuth.alert) stop("server", result.clientAuth.alert);
    else clientFinished = concat(...sent);
  } else {
    clientFinished = send("Finished", "client", handshakeMessage(HANDSHAKE.finished,
      verifyData(clientDraft.clientHandshakeTrafficSecret, clientDraft.transcriptHashToServerFinished)));
  }

  // The client has finished by the time the server refuses its answer, so both schedules are there then too, without the resumption secret.
  const flight = { clientHello, serverHello, serverFlight, clientFinished };
  result.client = { sharedSecret: client.sharedSecret, kem: client.kemSharedSecret, ecdh: client.ecdhSharedSecret,
    schedule: keySchedule(client.sharedSecret, flight) };
  result.server = { sharedSecret: server.sharedSecret, kem: server.kemSharedSecret, ecdh: server.ecdhSharedSecret,
    schedule: keySchedule(server.sharedSecret, flight) };
  return result;
}

/** Whether both ends reached the same value at every step of the schedule. */
export function schedulesAgree(r: HandshakeResult): boolean {
  const a = r.client?.schedule;
  const b = r.server?.schedule;
  return !!a && !!b && a.steps.length === b.steps.length && a.steps.every((s, i) => equalBytes(s.value, b.steps[i].value));
}

export { trafficKeys };
