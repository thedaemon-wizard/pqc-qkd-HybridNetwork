/**
 * A TLS 1.3 handshake through a HelloRetryRequest, both ends in one tab (the message flow of RFC 9846 section 2.1,
 * for a ClientHello whose key_share the server cannot use): the client's first ClientHello carries key shares for
 * some of the groups it lists, the server takes a group it sent no share for and answers with a HelloRetryRequest that
 * names it, the client checks that and sends a second ClientHello with one share, of that group, and the handshake
 * goes on as handshake.ts runs it: the server authenticated with an ML-DSA certificate, each end computing its own
 * schedule, the record layer left out.
 *
 * What a retry changes is the transcript (keySchedule.ts): it starts with message_hash, the synthetic message that
 * carries the hash of the first ClientHello, then the HelloRetryRequest, then the second ClientHello. The client
 * builds message_hash from the ClientHello it sent. The server here takes the hash from its cookie, as a server that
 * kept nothing of the first ClientHello would (helloRetry.ts); it also still has the first ClientHello, both ends
 * being one tab, and uses it for one thing, the comparison of the two ClientHellos that only a server keeping state
 * can make.
 *
 * The groups are the ones handshake.ts runs and the two NIST curves alone, secp256r1 and secp384r1 (RFC 8448 Section 5
 * retries to P-256), with the checks of a peer's share hybrid.ts makes. A client may list a group this code does not
 * run (secp521r1, or the pure ML-KEM groups of an Internet-Draft); it is listed, never run.
 *
 * Each way of breaking the run names the end that must stop and the alert it sends. Three are RFC 9846's own MUSTs
 * with their alerts: a second HelloRetryRequest (unexpected_message, section 4.2.4), a retry for a group the client
 * already sent a share for, and one for a group it did not list (illegal_parameter, section 4.3.8). Three stop the
 * server at the second ClientHello with illegal_parameter, the page's choice of alert, for which the RFC names none: a
 * changed random, the first key share kept beside the new one, and a cookie the server did not make; OpenSSL 3.5 sends
 * the same alert for the last two in CI and takes the first (row 4.4g.36). The last has the server hash the first
 * ClientHello itself where message_hash belongs: every secret that depends on the transcript then differs, the
 * client's check of the CertificateVerify fails first (decrypt_error, section 4.5.2), and its check of the Finished
 * would fail too; with record protection the client could not have opened the server's flight at all.
 */
import { checkChain, type Chain } from "../pki/build";
import { ML_DSA, verifyMlDsa } from "../pki/mldsaKeys";
import { equalBytes } from "../pki/der";
import { readCertificate } from "../pki/x509";
import type { Sent } from "./handshake";
import {
  checkHelloRetryRequest, cookieExtension, isHelloRetryRequest, makeCookie, openCookie, readCookie, readHelloRetryRequest,
  secondClientHello, secondClientHelloFault, writeHelloRetryRequest, type HelloRetryRequest,
} from "./helloRetry";
import {
  clientFinish, clientShare, ecdhKeyPair, ecdhShared, HYBRIDS, isHybrid, partsOf, serverRespond, TlsAlert, type AlertName,
  type EcdhPart, type GroupName,
} from "./hybrid";
import {
  HANDSHAKE, handshakeMessage, keySchedule, messageHash, messageHashOf, transcriptHash, verifyData, type KeySchedule,
} from "./keySchedule";
import {
  certificateMessage, certificateVerifyContent, certificateVerifyMessage, clientHelloExtensions, clientKeyShare, encryptedExtensions,
  EXTENSION, extension, readCertificateMessage, readCertificateVerify, readClientHello, readClientKeyShare, readFinished, readServerHello,
  readServerKeyShare, serverKeyShare, SIGNATURE_SCHEME, TLS_AES_128_GCM_SHA256, writeClientHello, writeServerHello,
} from "./messages";

/** NamedGroup values of every group a client here may list (IANA's TLS Supported Groups registry), by name. */
export const LISTED_GROUPS = {
  secp256r1: 0x0017, secp384r1: 0x0018, secp521r1: 0x0019, x25519: 0x001d, SecP256r1MLKEM768: 0x11eb, X25519MLKEM768: 0x11ec,
  SecP384r1MLKEM1024: 0x11ed, MLKEM768: 0x0201, MLKEM1024: 0x0202,
} as const;
export type ListedGroupName = keyof typeof LISTED_GROUPS;

/** The groups a retried handshake can run over here: those of handshake.ts, and P-256 and P-384 alone. */
export const RETRY_GROUP_NAMES = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x25519", "secp256r1", "secp384r1"] as const;
export type RetryGroupName = (typeof RETRY_GROUP_NAMES)[number];
export const canRun = (group: string): group is RetryGroupName => (RETRY_GROUP_NAMES as readonly string[]).includes(group);
/** A group's name by its code point, or the code point in hex for one this page does not name. */
export const groupName = (code: number): string => (Object.keys(LISTED_GROUPS) as ListedGroupName[]).find((g) => LISTED_GROUPS[g] === code)
  ?? `0x${code.toString(16).padStart(4, "0")}`;

const NIST_ALONE: Record<"secp256r1" | "secp384r1", EcdhPart> = {
  secp256r1: HYBRIDS.SecP256r1MLKEM768.ecdh, secp384r1: HYBRIDS.SecP384r1MLKEM1024.ecdh,
};
const isNistAlone = (group: RetryGroupName): group is "secp256r1" | "secp384r1" => group === "secp256r1" || group === "secp384r1";

interface Secret { sharedSecret: Uint8Array; kem?: Uint8Array; ecdh: Uint8Array }
interface ClientSide { share: Uint8Array; finish: (serverShare: Uint8Array) => Secret }

/** The client's key pair and share for a group, and how it finishes the exchange from the server's share. */
export function retryClientShare(group: RetryGroupName, random: (n: number) => Uint8Array): ClientSide {
  if (isNistAlone(group)) {
    const part = NIST_ALONE[group];
    const { privateKey, share } = ecdhKeyPair(part, random);
    return { share, finish: (peer) => { const s = ecdhShared(part, privateKey, peer); return { sharedSecret: s, ecdh: s }; } };
  }
  const keys = clientShare(group, random);
  return { share: keys.share, finish: (peer) => {
    const f = clientFinish(keys, peer);
    return { sharedSecret: f.sharedSecret, ecdh: f.ecdhSharedSecret, ...(f.kemSharedSecret ? { kem: f.kemSharedSecret } : {}) };
  } };
}

/** The server's side for a group: its checks of the client's share, its own share and the shared secret. */
export function retryServerRespond(group: RetryGroupName, clientShareBytes: Uint8Array, random: (n: number) => Uint8Array): Secret & { share: Uint8Array } {
  if (isNistAlone(group)) {
    const part = NIST_ALONE[group];
    const { privateKey, share } = ecdhKeyPair(part, random);
    const s = ecdhShared(part, privateKey, clientShareBytes);
    return { share, sharedSecret: s, ecdh: s };
  }
  const r = serverRespond(group, clientShareBytes, random);
  return { share: r.share, sharedSecret: r.sharedSecret, ecdh: r.ecdhSharedSecret, ...(r.kemSharedSecret ? { kem: r.kemSharedSecret } : {}) };
}

/** The parts of a group's share or shared secret, with their lengths, for a page to name. */
export function retryParts(group: RetryGroupName, what: "client" | "server" | "secret"): { name: string; length: number }[] {
  if (!isNistAlone(group)) return partsOf(group as GroupName, what);
  const part = NIST_ALONE[group];
  return [{ name: what === "secret" ? `${part.name} shared secret` : part.name, length: what === "secret" ? part.secret : part.share }];
}

/** Whether a group mixes ML-KEM with ECDH, for a page's wording. */
export const retryIsHybrid = (group: RetryGroupName) => !isNistAlone(group) && isHybrid(group as GroupName);

/** What the client's first ClientHello offers: supported_groups, most preferred first, and the groups it sends shares for. */
export interface RetryOffer {
  supportedGroups: readonly ListedGroupName[];
  keyShares: readonly ListedGroupName[];
}

/** Why a retried handshake cannot be run for an offer and the group asked for, or null when it can. */
export function retryCannotRun(offer: RetryOffer, askedFor: ListedGroupName): string | null {
  const unrunnable = offer.keyShares.filter((g) => !canRun(g));
  if (unrunnable.length) return `this page does not run ${unrunnable.join(" or ")}, which the client sends a share for`;
  if (!canRun(askedFor)) return `this page does not run ${askedFor}`;
  if (!offer.supportedGroups.includes(askedFor)) return `the client does not list ${askedFor}`;
  if (offer.keyShares.includes(askedFor)) return `the client already sends a share for ${askedFor}: the server answers with a ServerHello`;
  return null;
}

/** Each way of breaking a retried handshake, the end that must stop and the alert it sends. */
export const RETRY_TAMPERS = [
  { id: "second-retry", label: "Answer the second ClientHello with another HelloRetryRequest", stops: "client", alert: "unexpected_message" },
  { id: "retry-shared-group", label: "Ask for a group the client already sent a share for", stops: "client", alert: "illegal_parameter" },
  { id: "retry-unlisted-group", label: "Ask for a group the client did not list", stops: "client", alert: "illegal_parameter" },
  { id: "second-hello-random", label: "Send the second ClientHello with a new random", stops: "server", alert: "illegal_parameter" },
  { id: "second-hello-shares", label: "Keep the first key share beside the new one", stops: "server", alert: "illegal_parameter" },
  { id: "cookie-changed", label: "Change one byte of the cookie the client copies", stops: "server", alert: "illegal_parameter" },
  { id: "no-message-hash", label: "Have the server hash the first ClientHello itself, not message_hash", stops: "client", alert: "decrypt_error" },
] as const;
export type RetryTamperId = (typeof RETRY_TAMPERS)[number]["id"];
export type RetryTamper = (typeof RETRY_TAMPERS)[number];

/** Whether a way of breaking the run has what it breaks: two of them need the first ClientHello to carry a key share. */
export function retryTamperApplies(t: RetryTamper, offer: RetryOffer): boolean {
  return (t.id !== "retry-shared-group" && t.id !== "second-hello-shares") || offer.keyShares.length > 0;
}

export interface RetryCheck { by: "client" | "server"; name: string; ok: boolean; detail: string }

export const RETRY_CHECK = {
  retry: "the HelloRetryRequest asks for a group the client listed and sent no share for",
  cookie: "the cookie is one this server made",
  second: "the second ClientHello is the first, changed only as RFC 9846 allows",
  hello: "the ServerHello keeps the HelloRetryRequest's cipher suite, version and group",
  chain: "the certificate chains to the root the client trusts",
  signature: "CertificateVerify verifies",
  finished: "the server's Finished is right",
} as const;

export interface RetryResult {
  offer: RetryOffer;
  /** The group the server took, which the HelloRetryRequest of an unbroken run names. */
  group: RetryGroupName;
  /** The group the HelloRetryRequest names: `group`, or the one a broken server asked for. */
  askedFor: ListedGroupName;
  sent: Sent[];
  checks: RetryCheck[];
  /** Hash(ClientHello1) and the message_hash built from it, as the client has them. */
  hashOfClientHello1: Uint8Array;
  messageHash: Uint8Array;
  /** The cookie the server made: Hash(ClientHello1), the group, and its HMAC. */
  cookie: Uint8Array;
  /** What each end put where the first ClientHello was in its transcript, once it got that far. */
  transcriptStart: { client?: "message_hash"; server?: "message_hash, from the cookie" | "ClientHello1 itself" };
  /** The transcript hash to the ServerHello, as each end computed it. */
  transcriptToServerHello: { client?: Uint8Array; server?: Uint8Array };
  client?: Secret & { schedule?: KeySchedule };
  server?: Secret & { schedule?: KeySchedule };
  alert?: { from: "client" | "server"; alert: AlertName; why: string };
}

const SCHEME_OF: Record<string, number> = {
  "ML-DSA-44": SIGNATURE_SCHEME.mldsa44, "ML-DSA-65": SIGNATURE_SCHEME.mldsa65, "ML-DSA-87": SIGNATURE_SCHEME.mldsa87,
};
const flip = (b: Uint8Array, at: number) => Uint8Array.from(b, (v, i) => (i === at ? v ^ 0x01 : v));

function locate(message: Uint8Array, share: Uint8Array): number {
  outer: for (let i = message.length - share.length; i >= 0; i--) {
    for (let j = 0; j < share.length; j++) if (message[i + j] !== share[j]) continue outer;
    return i;
  }
  return -1;
}

/** The first group, in the registry's order, that the client did not list: what a broken server asks for. */
export function unlistedGroup(offer: RetryOffer): ListedGroupName {
  return (Object.keys(LISTED_GROUPS) as ListedGroupName[]).find((g) => !offer.supportedGroups.includes(g)) ?? "secp521r1";
}

/**
 * Run one handshake: the client offers `offer`, the server takes `group`, for which no share came, and asks for it
 * with a HelloRetryRequest; `chain`'s end entity (ML-DSA alone) authenticates the server; `tamper` breaks it.
 */
export function runRetryHandshake(offer: RetryOffer, group: ListedGroupName, chain: Chain, random: (n: number) => Uint8Array,
  tamper?: RetryTamperId): RetryResult {
  const cannot = retryCannotRun(offer, group);
  if (cannot || !canRun(group)) throw new Error(`no retried handshake for this offer: ${cannot}`);
  const t = RETRY_TAMPERS.find((x) => x.id === tamper);
  if (t && !retryTamperApplies(t, offer)) throw new Error(`${t.label}: the first ClientHello carries no key share`);
  const leafSet = chain.leaf.alg.set;
  const scheme = SCHEME_OF[leafSet.name];
  if (chain.leaf.alg.kind !== "ml-dsa" || !chain.leaf.signNow || scheme === undefined) {
    throw new Error("the server's certificate must be signed with ML-DSA alone, which signs at once");
  }
  const askedFor: ListedGroupName = tamper === "retry-shared-group" ? offer.keyShares[0]
    : tamper === "retry-unlisted-group" ? unlistedGroup(offer) : group;
  const result: RetryResult = { offer, group, askedFor, sent: [], checks: [], hashOfClientHello1: new Uint8Array(0),
    messageHash: new Uint8Array(0), cookie: new Uint8Array(0), transcriptStart: {}, transcriptToServerHello: {} };
  const send = (name: string, from: "client" | "server", bytes: Uint8Array, share?: { bytes: Uint8Array; of: RetryGroupName }) => {
    const s: Sent = { name, from, bytes };
    if (share) s.share = { offset: locate(bytes, share.bytes), length: share.bytes.length, parts: retryParts(share.of, from) };
    result.sent.push(s);
    return bytes;
  };
  const note = (by: "client" | "server", name: string, ok: boolean, detail: string) => { result.checks.push({ by, name, ok, detail }); };
  const stop = (from: "client" | "server", e: unknown) => {
    if (!(e instanceof TlsAlert)) throw e;
    result.alert = { from, alert: e.alert, why: e.why };
    return result;
  };

  // --- The client's first flight: a share for each group of key_share, in the order of supported_groups
  const first = offer.keyShares.map((g) => ({ group: g as RetryGroupName, keys: retryClientShare(g as RetryGroupName, random) }));
  const clientHello1 = send("ClientHello1", "client", writeClientHello({
    random: random(32), sessionId: random(32), cipherSuites: [TLS_AES_128_GCM_SHA256],
    extensions: clientHelloExtensions(offer.supportedGroups.map((g) => LISTED_GROUPS[g]), [scheme],
      first.map((e) => ({ group: LISTED_GROUPS[e.group], share: e.keys.share }))),
  }), first[0] ? { bytes: first[0].keys.share, of: first[0].group } : undefined);
  result.hashOfClientHello1 = transcriptHash(clientHello1);
  result.messageHash = messageHash(clientHello1);

  // --- The server takes a group no share came for and asks for it, with a cookie that carries Hash(ClientHello1)
  const ch1 = readClientHello(clientHello1);
  const cookieKey = random(32);
  result.cookie = makeCookie(cookieKey, clientHello1, LISTED_GROUPS[askedFor]);
  const helloRetryRequest = send("HelloRetryRequest", "server", writeHelloRetryRequest({
    sessionId: ch1.sessionId, cipherSuite: TLS_AES_128_GCM_SHA256, selectedGroup: LISTED_GROUPS[askedFor], cookie: result.cookie,
  }));

  // --- The client checks the HelloRetryRequest and retries
  let hrr: HelloRetryRequest;
  try {
    hrr = checkHelloRetryRequest(clientHello1, helloRetryRequest, false, groupName);
    note("client", RETRY_CHECK.retry, true, `${askedFor}, with a ${hrr.cookie?.length ?? 0}-byte cookie; the session ID, cipher suite and version are the ClientHello's`);
  } catch (e) {
    if (e instanceof TlsAlert) note("client", RETRY_CHECK.retry, false, e.why);
    return stop("client", e);
  }
  result.transcriptStart.client = "message_hash";
  const clientBefore = [result.messageHash, helloRetryRequest];
  const keys = retryClientShare(group, random);
  let clientHello2 = secondClientHello(clientHello1, hrr, { group: LISTED_GROUPS[group], share: keys.share });
  if (tamper) {
    const two = readClientHello(clientHello2);
    if (tamper === "second-hello-random") clientHello2 = writeClientHello({ ...two, random: random(32) });
    if (tamper === "second-hello-shares") {
      const kept = { group: LISTED_GROUPS[first[0].group], share: first[0].keys.share };
      clientHello2 = writeClientHello({ ...two, extensions: two.extensions.map((x) => (x.type === EXTENSION.keyShare
        ? clientKeyShare([{ group: LISTED_GROUPS[group], share: keys.share }, kept]) : x)) });
    }
    if (tamper === "cookie-changed") {
      clientHello2 = writeClientHello({ ...two, extensions: two.extensions.map((x) => (x.type === EXTENSION.cookie
        ? cookieExtension(flip(readCookie(x.data), 0)) : x)) });
    }
  }
  send("ClientHello2", "client", clientHello2, { bytes: keys.share, of: group });

  // --- The server reads the second ClientHello: its cookie first, as a server without state would, then the comparison
  let server;
  let serverBefore: Uint8Array[];
  try {
    const cookie = extension(readClientHello(clientHello2).extensions, EXTENSION.cookie);
    if (!cookie) {
      throw new TlsAlert("illegal_parameter", "the second ClientHello carries no cookie, though the HelloRetryRequest provided one "
        + "(the cookie of RFC 9846 section 4.3.2, which a client MUST copy; the alert is this page's choice)");
    }
    let opened;
    try {
      opened = openCookie(cookieKey, readCookie(cookie));
      note("server", RETRY_CHECK.cookie, true, `its HMAC verifies: Hash(ClientHello1) and ${groupName(opened.selectedGroup)} are what this server put in it`);
    } catch (e) {
      if (e instanceof TlsAlert) note("server", RETRY_CHECK.cookie, false, e.why);
      throw e;
    }
    const fault = secondClientHelloFault(clientHello1, helloRetryRequest, clientHello2, groupName);
    note("server", RETRY_CHECK.second, !fault, fault ?? `one key share, of ${group}, and the cookie; the rest is the first ClientHello's`);
    if (fault) {
      throw new TlsAlert("illegal_parameter", `the second ClientHello is not the first changed only as allowed: ${fault} (RFC 9846 section `
        + "4.2.2 lists what a ClientHello sent after a HelloRetryRequest may change; it names no alert for a server that checks, and "
        + "this one sends illegal_parameter)");
    }
    const share = readClientKeyShare(extension(readClientHello(clientHello2).extensions, EXTENSION.keyShare)!)[0].share;
    server = retryServerRespond(group, share, random);
    // The transcript's start: message_hash rebuilt from the cookie's hash, or, broken, the first ClientHello itself.
    serverBefore = tamper === "no-message-hash" ? [clientHello1, helloRetryRequest] : [messageHashOf(opened.hashOfClientHello1), helloRetryRequest];
    result.transcriptStart.server = tamper === "no-message-hash" ? "ClientHello1 itself" : "message_hash, from the cookie";
  } catch (e) {
    return stop("server", e);
  }

  // --- The server's answer: a ServerHello, or, broken, a second HelloRetryRequest
  let serverHello: Uint8Array;
  if (tamper === "second-retry") {
    const again = offer.supportedGroups.find((g) => g !== group && !offer.keyShares.includes(g)) ?? group;
    serverHello = send("HelloRetryRequest", "server", writeHelloRetryRequest({ sessionId: ch1.sessionId,
      cipherSuite: TLS_AES_128_GCM_SHA256, selectedGroup: LISTED_GROUPS[again], cookie: makeCookie(cookieKey, clientHello2, LISTED_GROUPS[again]) }));
  } else {
    serverHello = send("ServerHello", "server", writeServerHello({
      random: random(32), sessionId: ch1.sessionId, cipherSuite: TLS_AES_128_GCM_SHA256,
      extensions: [{ type: EXTENSION.supportedVersions, data: Uint8Array.of(0x03, 0x04) }, serverKeyShare(LISTED_GROUPS[group], server.share)],
    }), { bytes: server.share, of: group });
  }
  const serverStart = [...serverBefore, clientHello2, serverHello];
  let ee: Uint8Array | undefined;
  let cert: Uint8Array | undefined;
  let cv: Uint8Array | undefined;
  let serverFinished: Uint8Array | undefined;
  if (tamper !== "second-retry") {
    result.transcriptToServerHello.server = transcriptHash(...serverStart);
    ee = send("EncryptedExtensions", "server", encryptedExtensions());
    cert = send("Certificate", "server", certificateMessage([chain.leaf.der]));
    cv = send("CertificateVerify", "server", certificateVerifyMessage(scheme,
      chain.leaf.signNow(certificateVerifyContent(transcriptHash(...serverStart, ee, cert)))));
    const draft = keySchedule(server.sharedSecret, { before: serverBefore, clientHello: clientHello2, serverHello, serverFlight: [ee, cert, cv] });
    serverFinished = send("Finished", "server", handshakeMessage(HANDSHAKE.finished,
      verifyData(draft.serverHandshakeTrafficSecret, transcriptHash(...serverStart, ee, cert, cv))));
  }

  // --- The client reads the answer: a second HelloRetryRequest stops it; a ServerHello must keep what the first one fixed
  let client: Secret;
  try {
    if (isHelloRetryRequest(serverHello)) checkHelloRetryRequest(clientHello2, serverHello, true, groupName);
    const sh = readServerHello(serverHello);
    const got = readServerKeyShare(extension(sh.extensions, EXTENSION.keyShare)!);
    const version = extension(sh.extensions, EXTENSION.supportedVersions);
    try {
      if (sh.cipherSuite !== hrr.cipherSuite) {
        throw new TlsAlert("illegal_parameter", "the ServerHello's cipher suite is not the HelloRetryRequest's (RFC 9846 section 4.2.4)");
      }
      if (!version || ((version[0] << 8) | version[1]) !== hrr.selectedVersion) {
        throw new TlsAlert("illegal_parameter", "the ServerHello's selected version is not the HelloRetryRequest's (RFC 9846 section 4.2.4)");
      }
      if (got.group !== hrr.selectedGroup) {
        throw new TlsAlert("illegal_parameter", `the ServerHello's key share is of ${groupName(got.group)}, not of the group the `
          + "HelloRetryRequest asked for (RFC 9846 section 4.3.8: the key share a ServerHello answers a retry with)");
      }
      note("client", RETRY_CHECK.hello, true, `TLS_AES_128_GCM_SHA256, TLS 1.3 and a key share of ${group}`);
    } catch (e) {
      if (e instanceof TlsAlert) note("client", RETRY_CHECK.hello, false, e.why);
      throw e;
    }
    client = keys.finish(got.share);
  } catch (e) {
    return stop("client", e);
  }
  const clientStart = [...clientBefore, clientHello2, serverHello];
  result.transcriptToServerHello.client = transcriptHash(...clientStart);

  const leaf = readCertificate(readCertificateMessage(cert!)[0]);
  const chainOk = checkChain(chain.root.cert, leaf, chain.madeAt).every((r) => r.checks.every((c) => c.ok));
  note("client", RETRY_CHECK.chain, chainOk, chainOk ? `${leaf.signature.length}-byte ${chain.root.alg.name} signature on a ${leafSet.name} end entity, every /pki check passes`
    : "a check of /pki fails on the chain");
  const cvRead = readCertificateVerify(cv!);
  const set = ML_DSA[leaf.spkiOid];
  const signed = !!set && cvRead.scheme === scheme
    && verifyMlDsa(set, leaf.publicKey, certificateVerifyContent(transcriptHash(...clientStart, ee!, cert!)), cvRead.signature);
  note("client", RETRY_CHECK.signature, signed, signed ? `${set.name} over the transcript hash that starts with message_hash`
    : "the signature is not over the client's transcript hash, which starts with message_hash");
  const serverFlight = [ee!, cert!, cv!, serverFinished!];
  const clientDraft = keySchedule(client.sharedSecret, { before: clientBefore, clientHello: clientHello2, serverHello, serverFlight });
  const finishedOk = equalBytes(readFinished(serverFinished!),
    verifyData(clientDraft.serverHandshakeTrafficSecret, transcriptHash(...clientStart, ee!, cert!, cv!)));
  const serverSchedule = (clientFinished?: Uint8Array) => keySchedule(server.sharedSecret,
    { before: serverBefore, clientHello: clientHello2, serverHello, serverFlight, ...(clientFinished ? { clientFinished } : {}) });
  if (!signed) {
    // The client stops at the signature. Its Finished check is recorded too, and each end's schedule as far as it got,
    // so that a page can show that every secret that depends on the transcript differs, not the signature alone.
    note("client", RETRY_CHECK.finished, finishedOk, finishedOk ? "the client's own HMAC" : "not the HMAC the client computes over its transcript");
    result.client = { ...client, schedule: clientDraft };
    result.server = { sharedSecret: server.sharedSecret, ecdh: server.ecdh, ...(server.kem ? { kem: server.kem } : {}), schedule: serverSchedule() };
    return stop("client", new TlsAlert("decrypt_error", "the server's CertificateVerify does not verify over the client's transcript "
      + "(RFC 9846 section 4.5.2)" + (finishedOk ? "" : "; its Finished is not the client's own either, and with record protection the "
        + "client could not have opened the server's flight: the two ends' handshake traffic secrets differ")));
  }
  note("client", RETRY_CHECK.finished, finishedOk, "HMAC(finished_key, transcript hash) with the server's handshake traffic secret, as the client computed it");
  if (!finishedOk) return stop("client", new TlsAlert("decrypt_error", "the server's Finished is not the client's own (RFC 9846 section 4.5.3)"));
  const clientFinished = send("Finished", "client", handshakeMessage(HANDSHAKE.finished,
    verifyData(clientDraft.clientHandshakeTrafficSecret, clientDraft.transcriptHashToServerFinished)));
  result.client = { ...client, schedule: keySchedule(client.sharedSecret,
    { before: clientBefore, clientHello: clientHello2, serverHello, serverFlight, clientFinished }) };
  result.server = { sharedSecret: server.sharedSecret, ecdh: server.ecdh, ...(server.kem ? { kem: server.kem } : {}),
    schedule: serverSchedule(clientFinished) };
  return result;
}

/** Whether both ends reached the same value at every step of the schedule. */
export function retrySchedulesAgree(r: RetryResult): boolean {
  const a = r.client?.schedule;
  const b = r.server?.schedule;
  return !!a && !!b && a.steps.length === b.steps.length && a.steps.every((s, i) => equalBytes(s.value, b.steps[i].value));
}
