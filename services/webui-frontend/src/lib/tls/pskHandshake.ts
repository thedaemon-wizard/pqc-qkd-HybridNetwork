/**
 * A TLS 1.3 handshake authenticated by an external PSK in psk_dhe_ke mode over a hybrid group of RFC 10024, both ends
 * in one tab: the key schedule takes the PSK as its first input and the hybrid shared secret as its second (RFC 9846
 * section 7.1, drawn for a hybrid in RFC 9954 section 3.3), so every secret after the Early Secret depends on the PSK and
 * on both halves of the hybrid secret.
 *
 * The flight is RFC 9846's for a PSK (section 2.2): the client's ClientHello carries its key share,
 * psk_key_exchange_modes with psk_dhe_ke alone, and last the pre_shared_key extension with the PSK's identity and its
 * binder; the server checks the binder, answers with its key share and the index of the identity it took, then sends
 * EncryptedExtensions and its Finished, and no Certificate or CertificateVerify: the PSK authenticates it. The client
 * offers no signature_algorithms (section 9.2 needs it only without pre_shared_key), so a server that does not know the
 * PSK cannot fall back to a certificate. Without another specification an external PSK MUST NOT be combined with
 * certificates (RFC 9846 Appendix F.1); RFC 9973 is that specification, and is not modelled here.
 *
 * Each check is one section 4.3.11 or 4.3.9 makes MUST, and each way of breaking the run names the end that must stop
 * and the alert it sends: decrypt_error for a binder that does not validate (section 6.2), illegal_parameter for a
 * pre_shared_key that is not the last extension, for an identity the client did not offer and for a ServerHello without
 * the key share psk_dhe_ke requires. The record layer is left out here; record.ts has it for handshake.ts.
 *
 * The PSK is a fixed configured value (psk.ts): nothing here takes a key from a key manager.
 */
import { equalBytes, concat } from "../pki/der";
import {
  clientFinish, clientShare, ecdhOf, GROUPS, HYBRIDS, partsOf, serverRespond, TlsAlert, type AlertName, type ClientKeys, type HybridName,
} from "./hybrid";
import type { Sent } from "./handshake";
import {
  BINDER_LABEL, HANDSHAKE, handshakeMessage, keySchedule, trafficKeys, transcriptHash, verifyData, type KeySchedule,
} from "./keySchedule";
import {
  clientKeyShare, encryptedExtensions, EXTENSION, extension, readClientHello, readClientKeyShare, readFinished, readServerHello,
  readServerKeyShare, serverKeyShare, TLS_AES_128_GCM_SHA256, vec, writeClientHello, writeServerHello, type Extension,
} from "./messages";
import {
  binderFor, offeredPsks, PSK_KE_MODE, pskKeyExchangeModes, readOfferedPsks, readPskKeyExchangeModes, readSelectedPsk, selectedPsk,
  truncateClientHello, withBinders, type ExternalPsk,
} from "./psk";

/** The hybrid groups a PSK handshake runs over here, X25519MLKEM768 first. */
export const PSK_GROUPS: HybridName[] = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"];

/** Each way of breaking a PSK handshake, the end that must stop and the alert it sends. */
export const PSK_TAMPERS = [
  { id: "psk-binder", label: "Change one byte of the client's PSK binder", stops: "server", alert: "decrypt_error" },
  { id: "psk-server-key", label: "Give the server another key under the same PSK identity", stops: "server", alert: "decrypt_error" },
  { id: "psk-res-binder", label: "Make the binder with the resumption label, res binder", stops: "server", alert: "decrypt_error" },
  { id: "psk-not-last", label: "Send pre_shared_key before the last extension", stops: "server", alert: "illegal_parameter" },
  { id: "psk-identity", label: "Select an identity the client did not offer", stops: "client", alert: "illegal_parameter" },
  { id: "psk-no-key-share", label: "Answer without a key share, as psk_ke would", stops: "client", alert: "illegal_parameter" },
] as const;
export type PskTamperId = (typeof PSK_TAMPERS)[number]["id"];

const SHA256_SUITE = TLS_AES_128_GCM_SHA256;
const u16 = (n: number) => Uint8Array.of((n >> 8) & 0xff, n & 0xff);
const flip = (b: Uint8Array, at: number) => Uint8Array.from(b, (v, i) => (i === at ? v ^ 0x01 : v));

/** What the client sends and keeps: the ClientHello, its key pairs, and the binder with what it was computed from. */
export interface PskClientHello {
  clientHello: Uint8Array;
  keys: ClientKeys;
  /** The bytes of the ClientHello the binder covers, Truncate(ClientHello). */
  truncatedLength: number;
  binder: Uint8Array;
  label: string;
}

/**
 * The client's first flight: supported_versions, supported_groups and key_share for `group`, psk_key_exchange_modes
 * with psk_dhe_ke alone, and pre_shared_key with `psk`'s identity (obfuscated_ticket_age 0, as an external PSK's is)
 * and its binder, last. `label` is the binder key's label: "ext binder" unless the run is broken.
 */
export function pskClientHello(group: HybridName, psk: ExternalPsk, random: (n: number) => Uint8Array,
  broken: { label?: string; changeBinder?: boolean; pskNotLast?: boolean } = {}): PskClientHello {
  const keys = clientShare(group, random);
  const label = broken.label ?? BINDER_LABEL.external;
  const placeholder = new Uint8Array(32);
  const extensions: Extension[] = [
    { type: EXTENSION.supportedVersions, data: vec(1, u16(0x0304)) },
    { type: EXTENSION.supportedGroups, data: vec(2, u16(GROUPS[group])) },
    clientKeyShare([{ group: GROUPS[group], share: keys.share }]),
    pskKeyExchangeModes([PSK_KE_MODE.psk_dhe_ke]),
    offeredPsks([{ identity: psk.identity, obfuscatedTicketAge: 0 }], [placeholder]),
  ];
  const written = writeClientHello({ random: random(32), sessionId: random(32), cipherSuites: [SHA256_SUITE], extensions });
  const truncated = truncateClientHello(written, [placeholder]);
  let binder = binderFor(psk.key, truncated, label);
  if (broken.changeBinder) binder = flip(binder, 0);
  let clientHello = withBinders(written, [binder]);
  if (broken.pskNotLast) {
    // The same extensions with pre_shared_key moved before psk_key_exchange_modes; nothing else changes.
    const ch = readClientHello(clientHello);
    const psks = ch.extensions.at(-1)!;
    clientHello = writeClientHello({ ...ch, extensions: [...ch.extensions.slice(0, -2), psks, ch.extensions.at(-2)!] });
  }
  return { clientHello, keys, truncatedLength: truncated.length, binder, label };
}

/** What the server sends for a PSK handshake and what it computed. */
export interface PskServerFlight {
  serverHello: Uint8Array;
  encryptedExtensions: Uint8Array;
  finished: Uint8Array;
  ciphertext?: Uint8Array;
  kemSharedSecret?: Uint8Array;
  ecdhSharedSecret?: Uint8Array;
  /** The IKM of the Handshake Secret: the hybrid shared secret, or 32 zeros for a server that answered as psk_ke. */
  sharedSecret: Uint8Array;
  /** The server's schedule up to its Finished. */
  schedule: KeySchedule;
}

/**
 * The server's side, holding one PSK (`held`): the checks of RFC 9846 sections 4.3.11, 4.3.9 and 9.2 (pre_shared_key
 * last, psk_key_exchange_modes there and with psk_dhe_ke, the identity it holds and its binder), each a TlsAlert when it
 * fails, then its ServerHello, EncryptedExtensions and Finished. `broken` makes it answer with an
 * index past the client's identities, or without a key share (as a psk_ke server would, its Handshake Secret then from
 * zeros), for the client's checks to catch.
 */
export function pskServerRespond(group: HybridName, clientHello: Uint8Array, held: ExternalPsk, random: (n: number) => Uint8Array,
  broken: { selected?: number; noKeyShare?: boolean } = {}): PskServerFlight {
  const ch = readClientHello(clientHello);
  const psks = extension(ch.extensions, EXTENSION.preSharedKey);
  if (!psks) throw new TlsAlert("handshake_failure", "the ClientHello offers no PSK, and this server holds no certificate to answer without one");
  if (ch.extensions.at(-1)!.type !== EXTENSION.preSharedKey) {
    throw new TlsAlert("illegal_parameter", "pre_shared_key is not the last extension of the ClientHello (RFC 9846 section 4.3.11)");
  }
  const modes = extension(ch.extensions, EXTENSION.pskKeyExchangeModes);
  if (!modes) {
    throw new TlsAlert("missing_extension", "pre_shared_key comes without psk_key_exchange_modes (RFC 9846 sections 4.3.9 and 9.2)");
  }
  if (!readPskKeyExchangeModes(modes).includes(PSK_KE_MODE.psk_dhe_ke)) {
    throw new TlsAlert("handshake_failure", "the client does not offer psk_dhe_ke, the only mode this server takes (RFC 9846 section 4.3.9)");
  }
  const offered = readOfferedPsks(psks);
  const index = offered.identities.findIndex((i) => equalBytes(i.identity, held.identity));
  if (index < 0) throw new TlsAlert("handshake_failure", "no offered identity is the PSK this server holds, and it has no certificate");
  // The binder of the identity taken, and only that one, over the ClientHello up to its binders (RFC 9846 section 4.3.11).
  const truncated = truncateClientHello(clientHello, offered.binders);
  if (!equalBytes(offered.binders[index], binderFor(held.key, truncated, BINDER_LABEL.external))) {
    throw new TlsAlert("decrypt_error", "the PSK binder does not validate with the PSK this server holds under that identity "
      + "(RFC 9846 section 4.3.11; decrypt_error, section 6.2)");
  }
  const entry = readClientKeyShare(extension(ch.extensions, EXTENSION.keyShare) ?? vec(2, new Uint8Array()))
    .find((e) => e.group === GROUPS[group]);
  if (!entry) throw new TlsAlert("handshake_failure", `the ClientHello has no ${group} key share, and this server sends no HelloRetryRequest`);
  const answer = serverRespond(group, entry.share, random);
  const sharedSecret = broken.noKeyShare ? new Uint8Array(32) : answer.sharedSecret;
  const serverHello = writeServerHello({
    random: random(32), sessionId: ch.sessionId, cipherSuite: SHA256_SUITE,
    extensions: [
      { type: EXTENSION.supportedVersions, data: u16(0x0304) },
      ...(broken.noKeyShare ? [] : [serverKeyShare(GROUPS[group], answer.share)]),
      selectedPsk(broken.selected ?? index),
    ],
  });
  const ee = encryptedExtensions();
  const psk = { key: held.key, kind: "external" as const };
  const schedule = keySchedule(sharedSecret, { clientHello, serverHello, serverFlight: [ee] }, psk);
  const finished = handshakeMessage(HANDSHAKE.finished, verifyData(schedule.serverHandshakeTrafficSecret, transcriptHash(clientHello, serverHello, ee)));
  return {
    serverHello, encryptedExtensions: ee, finished, sharedSecret, schedule,
    ...(broken.noKeyShare ? {} : { ciphertext: answer.ciphertext, kemSharedSecret: answer.kemSharedSecret, ecdhSharedSecret: answer.ecdhSharedSecret }),
  };
}

/**
 * The client's checks of the ServerHello for a PSK it offered (RFC 9846 section 4.3.11): the cipher suite's hash is the
 * PSK's (SHA-256), the server took an identity the client offered, and the server's key share is there, as psk_dhe_ke
 * requires. Each failure is illegal_parameter. Returns the server's key share.
 */
export function checkPskServerHello(serverHello: Uint8Array, offered: number, group: HybridName): Uint8Array {
  const sh = readServerHello(serverHello);
  if (sh.cipherSuite !== SHA256_SUITE) {
    throw new TlsAlert("illegal_parameter", "the server's cipher suite does not have SHA-256, the PSK's hash (RFC 9846 section 4.3.11)");
  }
  const selected = extension(sh.extensions, EXTENSION.preSharedKey);
  if (!selected) throw new TlsAlert("handshake_failure", "the server did not take the PSK, and this client has no certificate to check");
  const index = readSelectedPsk(selected);
  if (index >= offered) {
    throw new TlsAlert("illegal_parameter", `the server selected identity ${index}, past the ${offered} the client offered `
      + "(RFC 9846 section 4.3.11)");
  }
  const share = extension(sh.extensions, EXTENSION.keyShare);
  if (!share) {
    throw new TlsAlert("illegal_parameter", "the ServerHello has no key share, which psk_dhe_ke, the only PSK mode the client "
      + "offered, requires (RFC 9846 sections 4.3.9 and 4.3.11)");
  }
  const entry = readServerKeyShare(share);
  if (entry.group !== GROUPS[group]) throw new TlsAlert("illegal_parameter", `the server's key share is for group ${entry.group}, not ${group}`);
  return entry.share;
}

/** One check an end made, by the end that made it. */
export interface PskCheck { by: "client" | "server"; name: string; ok: boolean; detail: string }

export interface PskHandshakeResult {
  group: HybridName;
  /** The identity offered, as text, and whether the server held another key under it. */
  identity: string;
  serverHeldAnotherKey: boolean;
  sent: Sent[];
  binder: { truncatedLength: number; value: Uint8Array; label: string };
  client?: { sharedSecret: Uint8Array; kem: Uint8Array; ecdh: Uint8Array; schedule?: KeySchedule };
  server?: { sharedSecret: Uint8Array; kem?: Uint8Array; ecdh?: Uint8Array; schedule?: KeySchedule };
  checks: PskCheck[];
  alert?: { from: "client" | "server"; alert: AlertName; why: string };
}

/** Run one PSK handshake of `group` with `psk` on both ends, broken as `tamper` says. */
export function runPskHandshake(group: HybridName, psk: ExternalPsk, random: (n: number) => Uint8Array, tamper?: PskTamperId): PskHandshakeResult {
  const hello = pskClientHello(group, psk, random, {
    label: tamper === "psk-res-binder" ? BINDER_LABEL.resumption : undefined,
    changeBinder: tamper === "psk-binder", pskNotLast: tamper === "psk-not-last",
  });
  const held: ExternalPsk = tamper === "psk-server-key" ? { identity: psk.identity, key: flip(psk.key, psk.key.length - 1) } : psk;
  const result: PskHandshakeResult = {
    group, identity: new TextDecoder().decode(psk.identity), serverHeldAnotherKey: held !== psk, sent: [], checks: [],
    binder: { truncatedLength: hello.truncatedLength, value: hello.binder, label: hello.label },
  };
  const send = (name: string, from: "client" | "server", bytes: Uint8Array, share?: Uint8Array) => {
    const s: Sent = { name, from, bytes };
    if (share) {
      const at = locate(bytes, share);
      if (at >= 0) s.share = { offset: at, length: share.length, parts: partsOf(group, from) };
    }
    result.sent.push(s);
    return bytes;
  };
  const stop = (from: "client" | "server", e: unknown) => {
    if (!(e instanceof TlsAlert)) throw e;
    result.alert = { from, alert: e.alert, why: e.why };
    return result;
  };

  send("ClientHello", "client", hello.clientHello, hello.keys.share);

  // --- The server
  let flight: PskServerFlight;
  try {
    flight = pskServerRespond(group, hello.clientHello, held, random,
      { selected: tamper === "psk-identity" ? 1 : undefined, noKeyShare: tamper === "psk-no-key-share" });
  } catch (e) {
    if (e instanceof TlsAlert && e.alert === "decrypt_error") {
      result.checks.push({ by: "server", name: "the binder validates", ok: false, detail: e.why });
    }
    return stop("server", e);
  }
  result.checks.push({ by: "server", name: "the binder validates", ok: true,
    detail: `HMAC over the first ${hello.truncatedLength} bytes of the ClientHello, with the binder key its PSK gives ("${BINDER_LABEL.external}")` });
  const share = readServerHello(flight.serverHello).extensions.find((x) => x.type === EXTENSION.keyShare);
  send("ServerHello", "server", flight.serverHello, share ? readServerKeyShare(share.data).share : undefined);
  send("EncryptedExtensions", "server", flight.encryptedExtensions);
  send("Finished", "server", flight.finished);
  result.server = { sharedSecret: flight.sharedSecret, kem: flight.kemSharedSecret, ecdh: flight.ecdhSharedSecret, schedule: flight.schedule };

  // --- The client
  let serverShare: Uint8Array;
  try {
    serverShare = checkPskServerHello(flight.serverHello, 1, group);
  } catch (e) {
    result.checks.push({ by: "client", name: "the ServerHello takes the PSK it offered, with a key share", ok: false,
      detail: e instanceof TlsAlert ? e.why : String(e) });
    return stop("client", e);
  }
  result.checks.push({ by: "client", name: "the ServerHello takes the PSK it offered, with a key share", ok: true,
    detail: `identity 0 of 1, TLS_AES_128_GCM_SHA256 (SHA-256, the PSK's hash), a ${group} key share` });
  let mine;
  try {
    mine = clientFinish(hello.keys, serverShare);
  } catch (e) {
    return stop("client", e);
  }
  const pskInput = { key: psk.key, kind: "external" as const };
  const draft = keySchedule(mine.sharedSecret, { clientHello: hello.clientHello, serverHello: flight.serverHello, serverFlight: [flight.encryptedExtensions] }, pskInput);
  const finishedOk = equalBytes(readFinished(flight.finished),
    verifyData(draft.serverHandshakeTrafficSecret, transcriptHash(hello.clientHello, flight.serverHello, flight.encryptedExtensions)));
  result.checks.push({ by: "client", name: "the server's Finished is right", ok: finishedOk,
    detail: "HMAC(finished_key, transcript hash) with the server's handshake traffic secret, from the PSK and the hybrid secret" });
  if (!finishedOk) return stop("client", new TlsAlert("decrypt_error", "the server's Finished is not the client's own (RFC 9846 section 4.5.3)"));
  const clientFinished = handshakeMessage(HANDSHAKE.finished,
    verifyData(draft.clientHandshakeTrafficSecret, transcriptHash(hello.clientHello, flight.serverHello, flight.encryptedExtensions, flight.finished)));
  send("Finished", "client", clientFinished);

  const whole = { clientHello: hello.clientHello, serverHello: flight.serverHello, serverFlight: [flight.encryptedExtensions, flight.finished], clientFinished };
  result.client = { sharedSecret: mine.sharedSecret, kem: mine.kemSharedSecret!, ecdh: mine.ecdhSharedSecret, schedule: keySchedule(mine.sharedSecret, whole, pskInput) };
  result.server.schedule = keySchedule(flight.sharedSecret, whole, { key: held.key, kind: "external" });
  return result;
}

/** Whether both ends reached the same value at every step of the schedule. */
export function pskSchedulesAgree(r: PskHandshakeResult): boolean {
  const a = r.client?.schedule;
  const b = r.server?.schedule;
  return !!a && !!b && a.steps.length === b.steps.length && a.steps.every((s, i) => equalBytes(s.value, b.steps[i].value));
}

function locate(message: Uint8Array, part: Uint8Array): number {
  outer: for (let i = message.length - part.length; i >= 0; i--) {
    for (let j = 0; j < part.length; j++) if (message[i + j] !== part[j]) continue outer;
    return i;
  }
  return -1;
}

/**
 * Who could compute the client's application traffic key from a finished run: someone who has some of its three inputs —
 * the PSK, the ML-KEM shared secret and the ECDH one — and must guess the rest. Each case recomputes the schedule from
 * the parts it has and a guess (`guess`) for each part it lacks, over the run's own messages, all of them given in the
 * clear, and says whether the key it reaches is the run's.
 *
 * This shows that each input changes the key; it does not show that a guess cannot do better. That rests on HKDF:
 * HMAC-SHA-256 keyed by the PSK's Early Secret (RFC 9973 section 7) and the hybrid secret as a dual-PRF combiner
 * (RFC 9954 section 6).
 */
export interface Eavesdropper {
  id: "psk-leaked" | "kem-broken" | "both-x25519-holds" | "all-three";
  knows: { psk: boolean; kem: boolean; ecdh: boolean };
  key: Uint8Array;
  same: boolean;
}

export const EAVESDROPPERS: readonly Omit<Eavesdropper, "key" | "same">[] = [
  { id: "psk-leaked", knows: { psk: true, kem: false, ecdh: true } },
  { id: "kem-broken", knows: { psk: false, kem: true, ecdh: true } },
  { id: "both-x25519-holds", knows: { psk: true, kem: true, ecdh: false } },
  { id: "all-three", knows: { psk: true, kem: true, ecdh: true } },
];

/** What each case of EAVESDROPPERS says, for a group whose ECDH part is named `ecdh`. */
export function eavesdropperLabel(id: Eavesdropper["id"], ecdh: string): string {
  return {
    "psk-leaked": `The PSK leaked and ${ecdh} fell to a quantum computer; ML-KEM holds`,
    "kem-broken": `ML-KEM was broken and ${ecdh} fell to a quantum computer; the PSK holds`,
    "both-x25519-holds": `The PSK leaked and ML-KEM was broken; ${ecdh} holds (no quantum computer)`,
    "all-three": `The PSK leaked, ML-KEM was broken and ${ecdh} fell`,
  }[id];
}

export function eavesdroppers(run: PskHandshakeResult, psk: ExternalPsk, guess: (n: number) => Uint8Array): Eavesdropper[] {
  const c = run.client;
  if (!c?.schedule) return [];
  const h = HYBRIDS[run.group];
  const sent = (name: string, from: "client" | "server") => run.sent.find((s) => s.name === name && s.from === from)!.bytes;
  const whole = { clientHello: sent("ClientHello", "client"), serverHello: sent("ServerHello", "server"),
    serverFlight: [sent("EncryptedExtensions", "server"), sent("Finished", "server")] };
  const real = trafficKeys(c.schedule.clientApplicationTrafficSecret).key;
  return EAVESDROPPERS.map((e) => {
    const kem = e.knows.kem ? c.kem : guess(c.kem.length);
    const ecdh = e.knows.ecdh ? c.ecdh : guess(c.ecdh.length);
    const key = e.knows.psk ? psk.key : guess(psk.key.length);
    const shared = h.kemFirst ? concat(kem, ecdh) : concat(ecdh, kem);
    const schedule = keySchedule(shared, whole, { key, kind: "external" });
    const derived = trafficKeys(schedule.clientApplicationTrafficSecret).key;
    return { ...e, key: derived, same: equalBytes(derived, real) };
  });
}

/** The ECDH part's name for `group`, for the labels above. */
export const ecdhNameOf = (group: HybridName) => ecdhOf(group).name;
