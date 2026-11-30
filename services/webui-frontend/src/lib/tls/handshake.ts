/**
 * A TLS 1.3 full handshake with both ends in one tab: the client and the server
 * each compute their side separately from what the other sent, so the schedules
 * they reach can be compared. The server authenticates with an ML-DSA certificate
 * made by /pki's library (CertificateVerify with the ML-DSA SignatureScheme of
 * draft-ietf-tls-mldsa); the client checks the chain against the root it trusts,
 * the signature and the Finished. Record protection is left out: the messages are
 * shown as RFC 8448 shows them before encryption, beside the keys that would
 * protect them.
 *
 * Each way of breaking it names the end that must stop and the alert it sends.
 */
import { checkChain, type Chain } from "../pki/build";
import { ML_DSA } from "../pki/mldsaKeys";
import { equalBytes } from "../pki/der";
import { readCertificate } from "../pki/x509";
import { clientFinish, clientShare, GROUPS, serverRespond, SIZES, TlsAlert, type AlertName, type GroupName } from "./hybrid";
import {
  HANDSHAKE, handshakeMessage, keySchedule, trafficKeys, transcriptHash, verifyData, type KeySchedule,
} from "./keySchedule";
import {
  certificateMessage, certificateVerifyContent, certificateVerifyMessage, clientHelloExtensions, encryptedExtensions,
  EXTENSION, extension, readCertificateMessage, readCertificateVerify, readClientHello, readClientKeyShare, readFinished,
  readServerHello, readServerKeyShare, serverKeyShare, SIGNATURE_SCHEME, TLS_AES_128_GCM_SHA256, writeClientHello,
  writeServerHello,
} from "./messages";

export const TLS_TAMPERS = [
  { id: "ek-modulus", label: "Send an encapsulation key with a coefficient of q or more", hybridOnly: true,
    stops: "server", alert: "illegal_parameter" },
  { id: "ek-length", label: "Send an encapsulation key one byte short", hybridOnly: true, stops: "server", alert: "illegal_parameter" },
  { id: "ct-length", label: "Answer with a ciphertext one byte short", hybridOnly: true, stops: "client", alert: "illegal_parameter" },
  { id: "x25519-zero", label: "Send a low-order X25519 share", hybridOnly: false, stops: "server", alert: "illegal_parameter" },
  { id: "certificate-verify", label: "Change one byte of the server's CertificateVerify", hybridOnly: false,
    stops: "client", alert: "decrypt_error" },
  { id: "finished", label: "Change one byte of the server's Finished", hybridOnly: false, stops: "client", alert: "decrypt_error" },
] as const;
export type TlsTamperId = (typeof TLS_TAMPERS)[number]["id"];

export interface Sent {
  name: string;
  from: "client" | "server";
  bytes: Uint8Array;
  /** What part of the message is the key share, when it carries one. */
  share?: { offset: number; length: number; parts: { name: string; length: number }[] };
}

export interface HandshakeResult {
  group: GroupName;
  sent: Sent[];
  /** Each end's own shared secret, and its parts for X25519MLKEM768. */
  client?: { sharedSecret: Uint8Array; kem?: Uint8Array; x25519: Uint8Array; schedule?: KeySchedule };
  server?: { sharedSecret: Uint8Array; kem?: Uint8Array; x25519: Uint8Array; schedule?: KeySchedule };
  alert?: { from: "client" | "server"; alert: AlertName; why: string };
  /** The client's checks of the server's authentication, when it got that far. */
  checks?: { name: string; ok: boolean; detail: string }[];
}

const SCHEME_OF: Record<string, number> = {
  "ML-DSA-44": SIGNATURE_SCHEME.mldsa44, "ML-DSA-65": SIGNATURE_SCHEME.mldsa65, "ML-DSA-87": SIGNATURE_SCHEME.mldsa87,
};
/** A u-coordinate of small order on Curve25519 (RFC 7748 section 6 points to such points): X25519 with it is all zero. */
const LOW_ORDER = new Uint8Array(32);

function flip(b: Uint8Array, at: number): Uint8Array {
  const out = b.slice();
  out[at] ^= 0x01;
  return out;
}

function shareLayout(group: GroupName, from: "client" | "server") {
  if (group === "x25519") return [{ name: "X25519", length: SIZES.x25519 }];
  return from === "client"
    ? [{ name: "ML-KEM-768 encapsulation key", length: SIZES.encapsulationKey }, { name: "X25519", length: SIZES.x25519 }]
    : [{ name: "ML-KEM-768 ciphertext", length: SIZES.ciphertext }, { name: "X25519", length: SIZES.x25519 }];
}

function locate(message: Uint8Array, share: Uint8Array): number {
  outer: for (let i = message.length - share.length; i >= 0; i--) {
    for (let j = 0; j < share.length; j++) if (message[i + j] !== share[j]) continue outer;
    return i;
  }
  return -1;
}

/** Run one handshake of `group`, the server authenticated by `chain`'s end entity (ML-DSA alone), broken as `tamper` says. */
export function runHandshake(group: GroupName, chain: Chain, random: (n: number) => Uint8Array, tamper?: TlsTamperId): HandshakeResult {
  const t = TLS_TAMPERS.find((x) => x.id === tamper);
  if (t?.hybridOnly && group !== "X25519MLKEM768") throw new Error(`${t.label} needs X25519MLKEM768`);
  const leafSet = chain.leaf.alg.set;
  const scheme = SCHEME_OF[leafSet.name];
  if (chain.leaf.alg.kind !== "ml-dsa" || !chain.leaf.signNow || scheme === undefined) {
    throw new Error("the server's certificate must be signed with ML-DSA alone, which signs at once");
  }
  const result: HandshakeResult = { group, sent: [] };
  const send = (name: string, from: "client" | "server", bytes: Uint8Array, share?: Uint8Array) => {
    const s: Sent = { name, from, bytes };
    if (share) s.share = { offset: locate(bytes, share), length: share.length, parts: shareLayout(group, from) };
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
  if (tamper === "ek-modulus") offered = Uint8Array.from(offered, (v, i) => (i === 0 ? 0xff : i === 1 ? v | 0x0f : v));
  if (tamper === "ek-length") {
    offered = new Uint8Array([...offered.subarray(0, SIZES.encapsulationKey - 1), ...offered.subarray(SIZES.encapsulationKey)]);
  }
  if (tamper === "x25519-zero") offered = new Uint8Array([...offered.subarray(0, offered.length - SIZES.x25519), ...LOW_ORDER]);
  const clientHello = send("ClientHello", "client", writeClientHello({
    random: random(32), sessionId: random(32), cipherSuites: [TLS_AES_128_GCM_SHA256],
    extensions: clientHelloExtensions([code], [scheme], [{ group: code, share: offered }]),
  }), offered);

  // --- The server reads it, answers, and authenticates
  const ch = readClientHello(clientHello);
  const ks = readClientKeyShare(extension(ch.extensions, EXTENSION.keyShare)!).find((e) => e.group === code)!;
  let server;
  try {
    server = serverRespond(group, ks.share, random);
  } catch (e) {
    return stop("server", e);
  }
  let answered = server.share;
  if (tamper === "ct-length") answered = new Uint8Array([...answered.subarray(0, SIZES.ciphertext - 1), ...answered.subarray(SIZES.ciphertext)]);
  const serverHello = send("ServerHello", "server", writeServerHello({
    random: random(32), sessionId: ch.sessionId, cipherSuite: TLS_AES_128_GCM_SHA256,
    // supported_versions in a ServerHello is the selected version alone (RFC 9846 section 4.3.1).
    extensions: [{ type: EXTENSION.supportedVersions, data: Uint8Array.of(0x03, 0x04) }, serverKeyShare(code, answered)],
  }), answered);
  const ee = send("EncryptedExtensions", "server", encryptedExtensions());
  const cert = send("Certificate", "server", certificateMessage([chain.leaf.der]));
  let signature = chain.leaf.signNow(certificateVerifyContent(transcriptHash(clientHello, serverHello, ee, cert)));
  if (tamper === "certificate-verify") signature = flip(signature, 10);
  const cv = send("CertificateVerify", "server", certificateVerifyMessage(scheme, signature));
  const serverDraft = keySchedule(server.sharedSecret, { clientHello, serverHello, serverFlight: [ee, cert, cv] });
  let serverVerify = verifyData(serverDraft.serverHandshakeTrafficSecret, transcriptHash(clientHello, serverHello, ee, cert, cv));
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
    && set.impl.verify(cvRead.signature, certificateVerifyContent(transcriptHash(clientHello, serverHello, ee, cert)), leaf.publicKey);
  checks.push({ name: "CertificateVerify verifies", ok: signed,
    detail: `${set?.name ?? "?"} (SignatureScheme 0x${cvRead.scheme.toString(16).padStart(4, "0")}) over 64 spaces, the context string, a zero byte and the transcript hash` });
  if (!signed) {
    result.checks = checks;
    return stop("client", new TlsAlert("decrypt_error", "the server's CertificateVerify does not verify (RFC 9846 section 4.5.2)"));
  }
  const clientDraft = keySchedule(client.sharedSecret, { clientHello, serverHello, serverFlight: [ee, cert, cv, serverFinished] });
  const finishedOk = equalBytes(readFinished(serverFinished),
    verifyData(clientDraft.serverHandshakeTrafficSecret, transcriptHash(clientHello, serverHello, ee, cert, cv)));
  checks.push({ name: "the server's Finished is right", ok: finishedOk,
    detail: "HMAC(finished_key, transcript hash) with the server's handshake traffic secret, as the client computed it" });
  result.checks = checks;
  if (!finishedOk) return stop("client", new TlsAlert("decrypt_error", "the server's Finished is not the client's own (RFC 9846 section 4.5.3)"));
  const clientFinished = send("Finished", "client", handshakeMessage(HANDSHAKE.finished,
    verifyData(clientDraft.clientHandshakeTrafficSecret, clientDraft.transcriptHashToServerFinished)));

  const flight = { clientHello, serverHello, serverFlight: [ee, cert, cv, serverFinished], clientFinished };
  result.client = { sharedSecret: client.sharedSecret, kem: client.kemSharedSecret, x25519: client.x25519SharedSecret,
    schedule: keySchedule(client.sharedSecret, flight) };
  result.server = { sharedSecret: server.sharedSecret, kem: server.kemSharedSecret, x25519: server.x25519SharedSecret,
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
