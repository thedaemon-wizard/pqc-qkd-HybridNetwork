/**
 * The page's TLS code as the client of a handshake that OpenSSL 3.5's s_server turns into a retry (the CI job
 * tls-demo, checklist row 4.4g.36). Two servers of the demo image, each with the three hybrids of RFC 10024, P-256 and
 * P-384 in `-groups`, and so without x25519, a key log and `-rev`, which answers each line reversed:
 *
 * - one that keeps state (TLS_HRR_PORT, TLS_HRR_KEYLOG). For each of its five groups the page's ClientHello lists
 *   x25519 and that group and carries a share for x25519 alone, which the server cannot use. Its answer must be a
 *   HelloRetryRequest that passes the page's client checks (helloRetry.ts), names the group and carries no cookie; the
 *   page's second ClientHello goes back, the ServerHello must keep the cipher suite and the group, and the handshake
 *   is completed: the server's flight opened under the handshake traffic key the page derives over a transcript that
 *   starts with message_hash, its ML-DSA-44 CertificateVerify and its Finished checked over that transcript, the
 *   page's Finished and one line sent, the line read back reversed, and every secret the server logged the page's;
 * - servers that keep none (`-stateless`), which answer a first ClientHello with a HelloRetryRequest that carries a
 *   cookie. s_server honours `-stateless` only without `-rev`, and only until its first handshake is done
 *   (apps/s_server.c sets its `stateless` flag back to 0 there), so each of these tests has a server of its own:
 *   TLS_HRR_STATELESS_PORTS names their three ports, and TLS_HRR_STATELESS_DIR the directory where the server on port
 *   P writes its key log, keys-P.txt, and its output, output-P.txt. With a share the server cannot use, the
 *   HelloRetryRequest also names a group; with a share it can use it names none, and the second ClientHello is the
 *   first with the cookie added. Each is completed in the same way, the server rebuilding its transcript from what it
 *   put in the cookie; these servers echo nothing, so the line the page sends under its application traffic key must
 *   appear in the server's output.
 *
 * Then what the page's own server refuses of a second ClientHello (RETRY_TAMPERS, stops "server") is sent to OpenSSL:
 * the first key share kept beside the new one, and a key share of another group than the one asked for, each of which
 * it must answer with illegal_parameter (47), the alert the page's server sends; a cookie with one byte changed, sent
 * to the server that keeps no state, likewise; and a second ClientHello with a new random, which OpenSSL takes, where
 * the page's server stops: RFC 9846's MUST there is the client's, and OpenSSL does not compare the two ClientHellos.
 * That difference is pinned.
 *
 * TLS_HRR_TRANSCRIPT=without-message-hash is the control: the page then hashes the first ClientHello itself where
 * message_hash belongs, and every handshake must fail at the first record of the server's flight, which it cannot
 * open, and nowhere else.
 *
 * A third kind of server is met as far as its ServerHello (TLS_HRR_SECRETS_PORT, TLS_HRR_SECRETS_KEYLOG; TLS_PEER
 * names it): Go's crypto/tls in the CI job enterprise-pki (tools/tls/go_keylog_server.go, row 4.4g.38), whose three
 * groups are the hybrids. The page's ClientHello carries an x25519 share again; the server must ask for the hybrid,
 * and the handshake traffic secrets the page computes from its ServerHello, over the transcript that starts with
 * message_hash, must be the ones the server logs. Computed with the first ClientHello itself, or from the second
 * ClientHello on, they must not be: with the control set, the test fails on that.
 *
 * The records are opened and sealed by testRecords.ts; the page leaves the record layer out.
 */
import { readFileSync } from "node:fs";
import { connect, type Socket } from "node:net";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { concat, hex } from "../pki/der";
import { ML_DSA, verifyMlDsa } from "../pki/mldsaKeys";
import { readCertificate } from "../pki/x509";
import {
  checkHelloRetryRequest, cookieExtension, isHelloRetryRequest, readCookie, secondClientHello, secondClientHelloFault,
} from "./helloRetry";
import { LISTED_GROUPS, retryClientShare, type RetryGroupName } from "./helloRetryHandshake";
import { HANDSHAKE, handshakeMessage, keySchedule, retryTranscript, trafficKeys, transcriptHash, verifyData } from "./keySchedule";
import {
  certificateVerifyContent, clientHelloExtensions, clientKeyShare, EXTENSION, extension, readCertificateMessage, readCertificateVerify,
  readClientHello, readFinished, readServerHello, readServerKeyShare, SIGNATURE_SCHEME, TLS_AES_128_GCM_SHA256, writeClientHello,
} from "./messages";
import { ALERT_NAMES, openRecord, plainRecord, RECORD, RecordReader, sealRecord, splitMessages, type TlsRecord } from "./testRecords";

const PORT = Number(process.env.TLS_HRR_PORT ?? 0);
const KEYLOG = process.env.TLS_HRR_KEYLOG ?? "";
const STATELESS_PORTS = (process.env.TLS_HRR_STATELESS_PORTS ?? "").split(",").filter((p) => p !== "").map(Number);
const STATELESS_DIR = process.env.TLS_HRR_STATELESS_DIR ?? "";
const SECRETS_PORT = Number(process.env.TLS_HRR_SECRETS_PORT ?? 0);
const SECRETS_KEYLOG = process.env.TLS_HRR_SECRETS_KEYLOG ?? "";
const PEER = process.env.TLS_PEER ?? "OpenSSL";
/** The control: the page hashes the first ClientHello itself where message_hash belongs. */
const WITHOUT_MESSAGE_HASH = process.env.TLS_HRR_TRANSCRIPT === "without-message-hash";
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
/** The groups both servers are given; x25519 is not one of them. */
const SERVER_GROUPS: RetryGroupName[] = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp256r1", "secp384r1"];
const SCHEMES = [SIGNATURE_SCHEME.mldsa44, SIGNATURE_SCHEME.mldsa65, SIGNATURE_SCHEME.mldsa87];
const NEW_SESSION_TICKET = 4;
const LINE = "a line from the page's TLS code after a retry";
const ILLEGAL_PARAMETER = 47;

/** A server, its key log and, for one that echoes nothing, the file its output goes to. */
interface Server { port: number; keylog: string; output?: string }
const STATEFUL: Server = { port: PORT, keylog: KEYLOG };
/** The nth server that keeps no state: each is good for one handshake. */
const stateless = (n: number): Server => ({ port: STATELESS_PORTS[n], keylog: join(STATELESS_DIR, `keys-${STATELESS_PORTS[n]}.txt`),
  output: join(STATELESS_DIR, `output-${STATELESS_PORTS[n]}.txt`) });
const HAS_STATELESS = STATELESS_PORTS.length === 3 && STATELESS_DIR !== "";

/** Every line of a key log for one client random, by label. */
function logged(keylog: string, clientRandom: Uint8Array): Map<string, string> {
  const out = new Map<string, string>();
  for (const line of readFileSync(keylog, "utf8").split("\n")) {
    const [label, r, secret] = line.trim().split(" ");
    if (secret && r?.toLowerCase() === hex(clientRandom)) out.set(label, secret.toLowerCase());
  }
  return out;
}

async function opened(port: number): Promise<{ socket: Socket; reader: RecordReader }> {
  const socket = connect(port, "127.0.0.1");
  const reader = new RecordReader(socket, PEER);
  await new Promise<void>((resolve, reject) => { socket.once("connect", resolve); socket.once("error", reject); });
  return { socket, reader };
}

/** The next record that is not a change_cipher_spec, which a server in middlebox compatibility mode sends after its first message (RFC 9846 Appendix E.4). */
async function next(reader: RecordReader): Promise<TlsRecord> {
  for (;;) {
    const r = await reader.next();
    if (r.type !== RECORD.changeCipherSpec) return r;
  }
}

/** The one handshake message of a record in the clear, which must be of type server_hello. */
async function helloFrom(reader: RecordReader): Promise<Uint8Array> {
  const r = await next(reader);
  expect([r.type, r.body[0]]).toEqual([RECORD.handshake, HANDSHAKE.serverHello]);
  const length = 4 + ((r.body[1] << 16) | (r.body[2] << 8) | r.body[3]);
  expect(r.body.length).toBe(length);
  return r.body.slice(0, length);
}

/** The alert the server sends instead of an answer, by its description, or what came instead. */
async function alertFrom(reader: RecordReader): Promise<number | string> {
  try {
    const r = await next(reader);
    return `a record of type ${r.type}, first byte ${r.body[0]}`;
  } catch (e) {
    const m = /sent an alert, level \d+, description (\d+)/.exec((e as Error).message);
    return m ? Number(m[1]) : (e as Error).message;
  }
}

interface Start {
  socket: Socket;
  reader: RecordReader;
  clientHello1: Uint8Array;
  helloRetryRequest: Uint8Array;
  hrr: ReturnType<typeof checkHelloRetryRequest>;
  /** The client's key for the group the handshake will run over, and its share. */
  keys: ReturnType<typeof retryClientShare>;
  group: RetryGroupName;
  /** The second ClientHello as the page's client makes it. */
  clientHello2: Uint8Array;
}

/**
 * The first ClientHello, listing `first` (when it is not the group) and `group`, with a share for `first` alone, and
 * the server's HelloRetryRequest, checked as the page's client checks one.
 */
async function start(server: Server, group: RetryGroupName, first: RetryGroupName): Promise<Start> {
  const firstKeys = retryClientShare(first, random);
  const listed = first === group ? [group] : [first, group];
  const clientHello1 = writeClientHello({
    random: random(32), sessionId: random(32), cipherSuites: [TLS_AES_128_GCM_SHA256],
    extensions: clientHelloExtensions(listed.map((g) => LISTED_GROUPS[g]), SCHEMES, [{ group: LISTED_GROUPS[first], share: firstKeys.share }]),
  });
  const { socket, reader } = await opened(server.port);
  // A ClientHello's record may carry legacy_record_version 0x0301.
  socket.write(concat(Uint8Array.of(RECORD.handshake, 0x03, 0x01, clientHello1.length >> 8, clientHello1.length & 0xff), clientHello1));
  const helloRetryRequest = await helloFrom(reader);
  expect(isHelloRetryRequest(helloRetryRequest)).toBe(true);
  const hrr = checkHelloRetryRequest(clientHello1, helloRetryRequest);
  const keys = first === group ? firstKeys : retryClientShare(group, random);
  const clientHello2 = secondClientHello(clientHello1, hrr,
    hrr.selectedGroup === undefined ? undefined : { group: LISTED_GROUPS[group], share: keys.share });
  return { socket, reader, clientHello1, helloRetryRequest, hrr, keys, group, clientHello2 };
}

/** Sends the second ClientHello and completes the handshake; every check is the page's own code. */
async function complete(server: Server, s: Start): Promise<void> {
  const { socket, reader, clientHello1, helloRetryRequest, hrr, clientHello2 } = s;
  // A real server's HelloRetryRequest passes the page's server check of the second ClientHello it leads to.
  expect(secondClientHelloFault(clientHello1, helloRetryRequest, clientHello2)).toBeNull();
  socket.write(plainRecord(RECORD.handshake, clientHello2));

  // The ServerHello keeps what the HelloRetryRequest fixed (RFC 9846 sections 4.2.4 and 4.3.8).
  const serverHello = await helloFrom(reader);
  expect(isHelloRetryRequest(serverHello)).toBe(false);
  const sh = readServerHello(serverHello);
  expect(sh.cipherSuite).toBe(hrr.cipherSuite);
  const share = readServerKeyShare(extension(sh.extensions, EXTENSION.keyShare)!);
  expect(share.group).toBe(LISTED_GROUPS[s.group]);
  const { sharedSecret } = s.keys.finish(share.share);

  // The transcript: message_hash of the first ClientHello, the HelloRetryRequest, the second ClientHello.
  const before = WITHOUT_MESSAGE_HASH ? [clientHello1, helloRetryRequest] : retryTranscript(clientHello1, helloRetryRequest);
  const start = [...before, clientHello2, serverHello];
  const serverHandshake = trafficKeys(keySchedule(sharedSecret, { before, clientHello: clientHello2, serverHello, serverFlight: [] }).serverHandshakeTrafficSecret);

  const flight: Uint8Array[] = [];
  let stream: Uint8Array = new Uint8Array(0);
  for (let seq = 0; flight.at(-1)?.[0] !== HANDSHAKE.finished;) {
    const r = await next(reader);
    expect(r.type).toBe(RECORD.applicationData);
    let inner;
    try {
      inner = openRecord(serverHandshake, seq++, r);
    } catch (e) {
      throw new Error(`the server's flight does not open under the page's handshake traffic key: ${(e as Error).message}`);
    }
    expect(inner.type).toBe(RECORD.handshake);
    const split = splitMessages(concat(stream, inner.content));
    stream = split.rest;
    flight.push(...split.messages);
  }
  expect(flight.map((m) => m[0])).toEqual([HANDSHAKE.encryptedExtensions, HANDSHAKE.certificate, HANDSHAKE.certificateVerify, HANDSHAKE.finished]);
  const [ee, cert, cv, fin] = flight;

  // The demo's ML-DSA-44 end entity signs the transcript hash, message_hash first.
  const leaf = readCertificate(readCertificateMessage(cert)[0]);
  const set = ML_DSA[leaf.spkiOid];
  expect(set?.name).toBe("ML-DSA-44");
  const cvRead = readCertificateVerify(cv);
  expect(cvRead.scheme).toBe(SIGNATURE_SCHEME.mldsa44);
  expect(verifyMlDsa(set, leaf.publicKey, certificateVerifyContent(transcriptHash(...start, ee, cert)), cvRead.signature)).toBe(true);
  expect(verifyMlDsa(set, leaf.publicKey, certificateVerifyContent(transcriptHash(clientHello2, serverHello, ee, cert)), cvRead.signature)).toBe(false);

  const draft = keySchedule(sharedSecret, { before, clientHello: clientHello2, serverHello, serverFlight: [ee, cert, cv, fin] });
  expect(hex(readFinished(fin))).toBe(hex(verifyData(draft.serverHandshakeTrafficSecret, transcriptHash(...start, ee, cert, cv))));

  const clientFinished = handshakeMessage(HANDSHAKE.finished, verifyData(draft.clientHandshakeTrafficSecret, draft.transcriptHashToServerFinished));
  const schedule = keySchedule(sharedSecret, { before, clientHello: clientHello2, serverHello, serverFlight: [ee, cert, cv, fin], clientFinished });
  socket.write(sealRecord(trafficKeys(schedule.clientHandshakeTrafficSecret), 0, RECORD.handshake, clientFinished));
  // One line under the client's application traffic key, which names this connection.
  const line = `${LINE}, ${hex(random(8))}`;
  socket.write(sealRecord(trafficKeys(schedule.clientApplicationTrafficSecret), 0, RECORD.applicationData, new TextEncoder().encode(`${line}\n`)));
  if (server.output) {
    // This server echoes nothing: it took the page's Finished and opened the line if the line is in its output.
    let seen = false;
    for (let i = 0; i < 50 && !seen; i++) {
      seen = readFileSync(server.output, "utf8").includes(line);
      if (!seen) await new Promise((r) => setTimeout(r, 100));
    }
    expect(seen, `the server's output has "${line}"`).toBe(true);
  } else {
    // -rev answers the line with its characters reversed and a newline; a NewSessionTicket may come first.
    const want = `${[...line].reverse().join("")}\n`;
    const serverApplication = trafficKeys(schedule.serverApplicationTrafficSecret);
    let echo = "";
    for (let seq = 0; echo.length < want.length;) {
      const inner = openRecord(serverApplication, seq++, await next(reader));
      if (inner.type === RECORD.handshake && inner.content[0] === NEW_SESSION_TICKET) continue;
      expect(inner.type).toBe(RECORD.applicationData);
      echo += new TextDecoder().decode(inner.content);
    }
    expect(echo).toBe(want);
  }

  // Every secret the server logged for this connection is the page's, the five of a 1-RTT handshake.
  const ours: { [label: string]: Uint8Array } = {
    CLIENT_HANDSHAKE_TRAFFIC_SECRET: schedule.clientHandshakeTrafficSecret,
    SERVER_HANDSHAKE_TRAFFIC_SECRET: schedule.serverHandshakeTrafficSecret,
    CLIENT_TRAFFIC_SECRET_0: schedule.clientApplicationTrafficSecret,
    SERVER_TRAFFIC_SECRET_0: schedule.serverApplicationTrafficSecret,
    EXPORTER_SECRET: schedule.exporterSecret,
  };
  const clientRandom = readClientHello(clientHello1).random;
  let log = logged(server.keylog, clientRandom);
  for (let i = 0; i < 20 && log.size < Object.keys(ours).length; i++) {
    await new Promise((r) => setTimeout(r, 100));
    log = logged(server.keylog, clientRandom);
  }
  expect([...log.keys()].sort()).toEqual(Object.keys(ours).sort());
  for (const [label, secret] of log) expect(`${label} ${secret}`).toBe(`${label} ${hex(ours[label])}`);
}

describe.skipIf(!PORT || !KEYLOG)(`the page's TLS code retries with ${PEER}, which keeps state between the two ClientHellos`, () => {
  it.each(SERVER_GROUPS)("to %s: a HelloRetryRequest without a cookie, then a completed handshake and the page's secrets in the key log", async (group) => {
    const s = await start(STATEFUL, group, "x25519");
    try {
      expect([s.hrr.selectedGroup, s.hrr.cookie, s.hrr.selectedVersion]).toEqual([LISTED_GROUPS[group], undefined, 0x0304]);
      await complete(STATEFUL, s);
    } finally {
      s.socket.destroy();
    }
  }, 30_000);
});

describe.skipIf(!HAS_STATELESS)(`the page's TLS code retries with ${PEER}, which keeps nothing but its cookie`, () => {
  it("to X25519MLKEM768 from an x25519 share: a cookie and the group asked for, then a completed handshake", async () => {
    const s = await start(stateless(0), "X25519MLKEM768", "x25519");
    try {
      expect(s.hrr.selectedGroup).toBe(LISTED_GROUPS.X25519MLKEM768);
      expect(s.hrr.cookie!.length).toBeGreaterThan(0);
      expect(hex(readCookie(extension(readClientHello(s.clientHello2).extensions, EXTENSION.cookie)!))).toBe(hex(s.hrr.cookie!));
      await complete(stateless(0), s);
    } finally {
      s.socket.destroy();
    }
  }, 30_000);

  it("with a share the server can use: a cookie and no group, the second ClientHello the first with the cookie added, then a completed handshake", async () => {
    const s = await start(stateless(1), "SecP256r1MLKEM768", "SecP256r1MLKEM768");
    try {
      expect(s.hrr.selectedGroup).toBeUndefined();
      expect(s.hrr.cookie!.length).toBeGreaterThan(0);
      const [one, two] = [readClientHello(s.clientHello1), readClientHello(s.clientHello2)];
      expect(two.extensions.slice(0, -1).map((e) => `${e.type}:${hex(e.data)}`)).toEqual(one.extensions.map((e) => `${e.type}:${hex(e.data)}`));
      expect(two.extensions.at(-1)!.type).toBe(EXTENSION.cookie);
      await complete(stateless(1), s);
    } finally {
      s.socket.destroy();
    }
  }, 30_000);
});

describe.skipIf(!PORT || !KEYLOG || WITHOUT_MESSAGE_HASH)(`what ${PEER} makes of the second ClientHellos the page's server refuses`, () => {
  it("the first key share kept beside the new one: illegal_parameter, as the page's server sends", async () => {
    const s = await start(STATEFUL, "X25519MLKEM768", "x25519");
    try {
      const one = readClientHello(s.clientHello1);
      const kept = extension(one.extensions, EXTENSION.keyShare)!.subarray(2);
      const two = readClientHello(s.clientHello2);
      const both = writeClientHello({ ...two, extensions: two.extensions.map((e) => (e.type === EXTENSION.keyShare
        ? { type: e.type, data: concat(Uint8Array.of(((e.data.length - 2 + kept.length) >> 8) & 0xff, (e.data.length - 2 + kept.length) & 0xff), e.data.subarray(2), kept) } : e)) });
      expect(secondClientHelloFault(s.clientHello1, s.helloRetryRequest, both)).toMatch(/2 shares/);
      s.socket.write(plainRecord(RECORD.handshake, both));
      expect(ALERT_NAMES[(await alertFrom(s.reader)) as number]).toBe("illegal_parameter");
    } finally {
      s.socket.destroy();
    }
  }, 30_000);

  it("a key share of another group than the one asked for: illegal_parameter, as the page's server sends", async () => {
    const s = await start(STATEFUL, "X25519MLKEM768", "x25519");
    try {
      // The server asked for X25519MLKEM768 (the first of its groups the client lists); the client answers with P-256, which it also lists.
      const one = readClientHello(s.clientHello1);
      const listed = { type: EXTENSION.supportedGroups, data: Uint8Array.of(0, 6, 0, 0x1d, 0x11, 0xec, 0, 0x17) };
      void one;
      const other = retryClientShare("secp256r1", random);
      const two = readClientHello(s.clientHello2);
      const wrong = writeClientHello({ ...two, extensions: two.extensions.map((e) => (e.type === EXTENSION.keyShare
        ? clientKeyShare([{ group: LISTED_GROUPS.secp256r1, share: other.share }]) : e)) });
      void listed;
      expect(secondClientHelloFault(s.clientHello1, s.helloRetryRequest, wrong)).toMatch(/not of 0x11ec/);
      s.socket.write(plainRecord(RECORD.handshake, wrong));
      expect(await alertFrom(s.reader)).toBe(ILLEGAL_PARAMETER);
    } finally {
      s.socket.destroy();
    }
  }, 30_000);

  it("a second ClientHello with a new random: the page's server stops; this server answers with a ServerHello (pinned)", async () => {
    const s = await start(STATEFUL, "X25519MLKEM768", "x25519");
    try {
      const changed = writeClientHello({ ...readClientHello(s.clientHello2), random: random(32) });
      expect(secondClientHelloFault(s.clientHello1, s.helloRetryRequest, changed)).toMatch(/its random is not the first ClientHello's/);
      s.socket.write(plainRecord(RECORD.handshake, changed));
      const answer = await helloFrom(s.reader);
      expect(isHelloRetryRequest(answer)).toBe(false);
      expect(readServerKeyShare(extension(readServerHello(answer).extensions, EXTENSION.keyShare)!).group).toBe(LISTED_GROUPS.X25519MLKEM768);
    } finally {
      s.socket.destroy();
    }
  }, 30_000);
});

describe.skipIf(!HAS_STATELESS || WITHOUT_MESSAGE_HASH)(`what ${PEER}, keeping no state, makes of a cookie it did not make`, () => {
  it("one byte of the cookie changed: illegal_parameter, as the page's server sends", async () => {
    const s = await start(stateless(2), "X25519MLKEM768", "x25519");
    try {
      const two = readClientHello(s.clientHello2);
      const changed = writeClientHello({ ...two, extensions: two.extensions.map((e) => (e.type === EXTENSION.cookie
        ? cookieExtension(readCookie(e.data).map((v, i, all) => (i === all.length - 1 ? v ^ 0x01 : v))) : e)) });
      s.socket.write(plainRecord(RECORD.handshake, changed));
      expect(await alertFrom(s.reader)).toBe(ILLEGAL_PARAMETER);
    } finally {
      s.socket.destroy();
    }
  }, 30_000);
});

describe.skipIf(!SECRETS_PORT || !SECRETS_KEYLOG)(`the page's TLS code and ${PEER} reach the same handshake traffic secrets through a HelloRetryRequest`, () => {
  it.each(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"] as const)("to %s, from an x25519 share the server cannot use", async (group) => {
    const server: Server = { port: SECRETS_PORT, keylog: SECRETS_KEYLOG };
    const s = await start(server, group, "x25519");
    try {
      expect(s.hrr.selectedGroup).toBe(LISTED_GROUPS[group]);
      expect(secondClientHelloFault(s.clientHello1, s.helloRetryRequest, s.clientHello2)).toBeNull();
      s.socket.write(plainRecord(RECORD.handshake, s.clientHello2));
      const serverHello = await helloFrom(s.reader);
      expect(isHelloRetryRequest(serverHello)).toBe(false);
      const sh = readServerHello(serverHello);
      expect(sh.cipherSuite).toBe(s.hrr.cipherSuite);
      const share = readServerKeyShare(extension(sh.extensions, EXTENSION.keyShare)!);
      expect(share.group).toBe(LISTED_GROUPS[group]);
      const { sharedSecret } = s.keys.finish(share.share);
      const flight = { clientHello: s.clientHello2, serverHello, serverFlight: [] };
      const right = keySchedule(sharedSecret, { ...flight, before: retryTranscript(s.clientHello1, s.helloRetryRequest) });
      const raw = keySchedule(sharedSecret, { ...flight, before: [s.clientHello1, s.helloRetryRequest] });
      const restarted = keySchedule(sharedSecret, flight);
      const ours = WITHOUT_MESSAGE_HASH ? raw : right;
      const clientRandom = readClientHello(s.clientHello1).random;
      // The server logs its handshake secrets once it has sent the ServerHello; give the file a moment.
      let log = logged(server.keylog, clientRandom);
      for (let i = 0; i < 20 && !log.has("SERVER_HANDSHAKE_TRAFFIC_SECRET"); i++) {
        await new Promise((r) => setTimeout(r, 100));
        log = logged(server.keylog, clientRandom);
      }
      expect(log.get("CLIENT_HANDSHAKE_TRAFFIC_SECRET")).toBe(hex(ours.clientHandshakeTrafficSecret));
      expect(log.get("SERVER_HANDSHAKE_TRAFFIC_SECRET")).toBe(hex(ours.serverHandshakeTrafficSecret));
      for (const wrong of [raw, restarted]) {
        expect(log.get("CLIENT_HANDSHAKE_TRAFFIC_SECRET")).not.toBe(hex(wrong.clientHandshakeTrafficSecret));
        expect(log.get("SERVER_HANDSHAKE_TRAFFIC_SECRET")).not.toBe(hex(wrong.serverHandshakeTrafficSecret));
      }
    } finally {
      s.socket.destroy();
    }
  }, 30_000);
});
