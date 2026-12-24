/**
 * The page's TLS code as a TLS 1.3 server, for another implementation's TLS 1.3 client: wolfSSL 5.9.6's (the CI job
 * wolfssl, tools/tls/wolfssl_keylog.c, checklist row 4.4g.31). serverFlight.test.ts holds the page's client side to
 * other servers; this holds its server side to a client that checks it.
 *
 * For each hybrid of RFC 10024 the test listens on the IPv4 loopback address, on a port the system picks, and starts
 * the client, which offers that group alone, with a key share for it, and trusts only the root of a chain /pki's
 * library makes for the run: an ML-DSA-65 root over an end entity of ML-DSA-44 for X25519MLKEM768, of ML-DSA-65 for
 * SecP256r1MLKEM768 and of ML-DSA-87 for SecP384r1MLKEM1024, so that the client verifies a CertificateVerify of each
 * SignatureScheme, 0x0904 to 0x0906. The page's own functions read the ClientHello (it must offer TLS 1.3,
 * TLS_AES_128_GCM_SHA256, the group and the end entity's scheme, and carry one key share, of the group) and answer it
 * as runHandshake's server does: serverRespond for the server share and the shared secret, then the ServerHello,
 * EncryptedExtensions, a Certificate of the end entity alone, a CertificateVerify the end entity's key signs and the
 * Finished, sealed under the server handshake traffic key the page derived (testRecords.ts: the page leaves the record
 * layer out). The client must take that flight and send its Finished, which must be the HMAC the page computes over the
 * transcript to the server's Finished; then a line under its application traffic key, which the page opens with the key
 * it derived and answers, "the page heard: " and the line, under the server's, then sends close_notify and closes its
 * side of the connection. The client must print the answer and
 * exit 0, and every secret it logged for the connection, under the random of the ClientHello the page read, must be the
 * page's.
 *
 * Two refusals hold the client's checks to account, each over X25519MLKEM768 with the ML-DSA-44 end entity. Given the
 * root of another chain, the client must refuse the certificate; given a CertificateVerify with one byte of the
 * signature changed, it must refuse the signature. Each time it sends an alert under its handshake traffic key, sends
 * no Finished and exits 1. RFC 9846 section 4.5.2 makes the second alert decrypt_error, which the client MUST send if
 * it sends any; for the first the RFC names no alert, and the description of unknown_ca in section 6.2 fits it, which a
 * client SHOULD then send. TLS_ALERT_OTHER_ROOT and TLS_ALERT_CHANGED_SIGNATURE name the alerts the run expects (those
 * two unless they are set), so the CI step pins what the client sends. wolfSSL sends each under its handshake traffic
 * key; OpenSSL's s_client (master, the CI job mlkem1024x448) sends each in the clear, as an unprotected alert record,
 * which TLS_ALERTS_IN_THE_CLEAR=1 pins for its run.
 *
 * Runs only with TLS_CLIENT set: the client program and its first arguments, separated by spaces, to which the test
 * adds PORT KEYLOG ROOT_PEM GROUP; TLS_PEER names the client in the test's title, and TLS_CLIENT_LOG, when it is set,
 * is a file each run's output is appended to. TLS_GROUPS names the hybrids to run, separated by spaces (RFC 10024's
 * three unless it is set; the CI job mlkem1024x448 names MLKEM1024X448 alone, with an ML-DSA-87 end entity, row 4.4g.45).
 */
import { spawn } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type AddressInfo, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { makeMlDsaChain, type Chain, type SetName } from "../pki/build";
import { concat, equalBytes, hex, toPem } from "../pki/der";
import { GROUPS, serverRespond, type HybridName } from "./hybrid";
import { HANDSHAKE, handshakeMessage, keySchedule, trafficKeys, transcriptHash, verifyData } from "./keySchedule";
import {
  certificateMessage, certificateVerifyContent, certificateVerifyMessage, encryptedExtensions, EXTENSION, extension,
  readClientHello, readClientKeyShare, readFinished, serverKeyShare, SIGNATURE_SCHEME, TLS_AES_128_GCM_SHA256,
  writeServerHello,
} from "./messages";
import { ALERT_NAMES, hybridsNamed, openRecord, plainRecord, RECORD, RecordReader, sealRecord, splitMessages, type Keys } from "./testRecords";

const CLIENT = (process.env.TLS_CLIENT ?? "").split(/\s+/).filter((a) => a !== "");
const PEER = process.env.TLS_PEER ?? "the client";
/** Where each run of the client's output is appended, when set: the CI step prints it. */
const CLIENT_LOG = process.env.TLS_CLIENT_LOG ?? "";
const ALERT_OTHER_ROOT = process.env.TLS_ALERT_OTHER_ROOT ?? "unknown_ca";
const ALERT_CHANGED_SIGNATURE = process.env.TLS_ALERT_CHANGED_SIGNATURE ?? "decrypt_error";
/** Whether the client sends those alerts in the clear (TLS_ALERTS_IN_THE_CLEAR=1, OpenSSL's) or under its handshake traffic key. */
const ALERTS_IN_THE_CLEAR = process.env.TLS_ALERTS_IN_THE_CLEAR === "1";
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
/** RFC 10024's three hybrids, or those TLS_GROUPS names, separated by spaces (MLKEM1024X448 for the CI job mlkem1024x448). */
const HYBRID_GROUPS = hybridsNamed(process.env.TLS_GROUPS);
/** The end entity's ML-DSA set for each group, so that the three runs cover the three SignatureSchemes. */
const SET_OF: Record<HybridName, SetName> = {
  X25519MLKEM768: "ML-DSA-44", SecP256r1MLKEM768: "ML-DSA-65", SecP384r1MLKEM1024: "ML-DSA-87", MLKEM1024X448: "ML-DSA-87",
};
const SCHEME_OF: Record<SetName, number> = {
  "ML-DSA-44": SIGNATURE_SCHEME.mldsa44, "ML-DSA-65": SIGNATURE_SCHEME.mldsa65, "ML-DSA-87": SIGNATURE_SCHEME.mldsa87,
};
const ANSWER_PREFIX = "the page heard: ";
const TLS13 = 0x0304;
const WORK = CLIENT.length ? mkdtempSync(join(tmpdir(), "page-tls-server-")) : "";

afterAll(() => { if (WORK) rmSync(WORK, { recursive: true, force: true }); });

/** A u16 list of an extension's data (supported_groups, signature_algorithms): a 2-byte length, then the values. */
function u16List(data: Uint8Array | undefined): number[] {
  if (!data) return [];
  const out: number[] = [];
  for (let i = 2; i + 1 < data.length; i += 2) out.push((data[i] << 8) | data[i + 1]);
  return out;
}

/** supported_versions in a ClientHello: a 1-byte length, then the versions. */
function versions(data: Uint8Array | undefined): number[] {
  if (!data) return [];
  const out: number[] = [];
  for (let i = 1; i + 1 < data.length; i += 2) out.push((data[i] << 8) | data[i + 1]);
  return out;
}

/** The ClientHello, from the plaintext handshake records it came in. */
async function readClientHelloMessage(reader: RecordReader): Promise<Uint8Array> {
  let stream: Uint8Array = new Uint8Array(0);
  for (;;) {
    const r = await reader.next();
    expect(r.type).toBe(RECORD.handshake);
    const split = splitMessages(concat(stream, r.body));
    if (split.messages.length) {
      expect(split.messages).toHaveLength(1);
      expect(split.rest).toHaveLength(0);
      return split.messages[0];
    }
    stream = split.rest;
  }
}

/** The next protected record from the client, past any change_cipher_spec (RFC 9846 Appendix E.4), opened. */
async function nextProtected(reader: RecordReader, keys: Keys, seq: number): Promise<{ type: number; content: Uint8Array }> {
  for (;;) {
    const r = await reader.next();
    if (r.type === RECORD.changeCipherSpec) continue;
    expect(r.type).toBe(RECORD.applicationData);
    return openRecord(keys, seq, r);
  }
}

interface ClientRun { code: number | null; output: string }

/** Starts the client against `port`, trusting `root`, offering `group`; its exit code and what it printed. */
function startClient(port: number, keylog: string, root: string, group: HybridName): Promise<ClientRun> {
  return new Promise((resolve) => {
    const proc = spawn(CLIENT[0], [...CLIENT.slice(1), String(port), keylog, root, group], { stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    proc.stdout.on("data", (d: Buffer) => { output += d.toString(); });
    proc.stderr.on("data", (d: Buffer) => { output += d.toString(); });
    proc.on("close", (code) => {
      // What the client said, for the job's log: the group and cipher suite it names, the answer, or its error.
      if (CLIENT_LOG) appendFileSync(CLIENT_LOG, `${PEER} (${group}) exited ${code}: ${output.trim()}\n`);
      resolve({ code, output });
    });
  });
}

/** Every line of the key log for one client random, by label. */
function logged(keylog: string, clientRandom: Uint8Array): Map<string, string> {
  const out = new Map<string, string>();
  let text = "";
  try { text = readFileSync(keylog, "utf8"); } catch { return out; }
  for (const line of text.split("\n")) {
    const [label, r, secret] = line.trim().split(" ");
    if (secret && r?.toLowerCase() === hex(clientRandom)) out.set(label, secret.toLowerCase());
  }
  return out;
}

type Break = "other-root" | "changed-signature";

interface ServedRun {
  client: ClientRun;
  /** The client's key log, and the random of its ClientHello, which names its lines. */
  keylog: string;
  clientRandom: Uint8Array;
  /** The page's secrets, by the key log's labels. */
  secrets: Record<string, Uint8Array>;
  /** The alert the client sent instead of its Finished, by name, and whether it came in the clear rather than under its key. */
  alert?: string;
  alertInTheClear?: boolean;
  answer?: string;
}

/**
 * One connection: the page's server side for `group`, authenticated by `chain`'s end entity, broken as `broken` says.
 * Everything the page checks is asserted here; what the client did is returned.
 */
async function serve(group: HybridName, chain: Chain, broken?: Break): Promise<ServedRun> {
  const set = SET_OF[group];
  const signNow = chain.leaf.signNow;
  if (!signNow) throw new Error("the end entity must sign with ML-DSA alone, at once");
  const dir = mkdtempSync(join(WORK, `${group}-`));
  const keylog = join(dir, "keys.txt");
  const rootPem = join(dir, "root.pem");
  const trusted = broken === "other-root" ? makeMlDsaChain("ML-DSA-65", set).root.der : chain.root.der;
  writeFileSync(rootPem, toPem("CERTIFICATE", trusted));

  const server = createServer();
  const accepted = new Promise<Socket>((resolve) => server.once("connection", resolve));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  const client = startClient(port, keylog, rootPem, group);
  const socket = await accepted;
  server.close();
  const reader = new RecordReader(socket, PEER);
  try {
    // The ClientHello: TLS 1.3, the page's one cipher suite, the group alone with its key share, the end entity's scheme.
    const clientHello = await readClientHelloMessage(reader);
    const ch = readClientHello(clientHello);
    expect(versions(extension(ch.extensions, EXTENSION.supportedVersions))).toContain(TLS13);
    expect(ch.cipherSuites).toContain(TLS_AES_128_GCM_SHA256);
    expect(u16List(extension(ch.extensions, EXTENSION.supportedGroups))).toEqual([GROUPS[group]]);
    expect(u16List(extension(ch.extensions, EXTENSION.signatureAlgorithms))).toContain(SCHEME_OF[set]);
    const shares = readClientKeyShare(extension(ch.extensions, EXTENSION.keyShare)!);
    expect(shares.map((s) => s.group)).toEqual([GROUPS[group]]);

    // The server's answer, as runHandshake's server makes it.
    const respond = serverRespond(group, shares[0].share, random);
    const serverHello = writeServerHello({
      random: random(32), sessionId: ch.sessionId, cipherSuite: TLS_AES_128_GCM_SHA256,
      extensions: [{ type: EXTENSION.supportedVersions, data: Uint8Array.of(0x03, 0x04) }, serverKeyShare(GROUPS[group], respond.share)],
    });
    const ee = encryptedExtensions();
    const cert = certificateMessage([chain.leaf.der]);
    const signature = signNow(certificateVerifyContent(transcriptHash(clientHello, serverHello, ee, cert)));
    if (broken === "changed-signature") signature[10] ^= 1;
    const cv = certificateVerifyMessage(SCHEME_OF[set], signature);
    const draft = keySchedule(respond.sharedSecret, { clientHello, serverHello, serverFlight: [ee, cert, cv] });
    const fin = handshakeMessage(HANDSHAKE.finished,
      verifyData(draft.serverHandshakeTrafficSecret, transcriptHash(clientHello, serverHello, ee, cert, cv)));
    const flight = keySchedule(respond.sharedSecret, { clientHello, serverHello, serverFlight: [ee, cert, cv, fin] });
    const serverHandshake = trafficKeys(flight.serverHandshakeTrafficSecret);
    // One write: a client that refuses the Certificate stops reading, and an alert it sent would be lost to a write
    // that fails after it closed.
    socket.write(concat(plainRecord(RECORD.handshake, serverHello),
      ...[ee, cert, cv, fin].map((m, seq) => sealRecord(serverHandshake, seq, RECORD.handshake, m))));

    const secrets: Record<string, Uint8Array> = {
      CLIENT_HANDSHAKE_TRAFFIC_SECRET: flight.clientHandshakeTrafficSecret,
      SERVER_HANDSHAKE_TRAFFIC_SECRET: flight.serverHandshakeTrafficSecret,
      CLIENT_TRAFFIC_SECRET_0: flight.clientApplicationTrafficSecret,
      SERVER_TRAFFIC_SECRET_0: flight.serverApplicationTrafficSecret,
      EXPORTER_SECRET: flight.exporterSecret,
    };

    // The client's Finished, under its handshake traffic key, or the alert it sends instead: under that key, or in the
    // clear, as OpenSSL's client sends it (row 4.4g.45).
    let first: { type: number; content: Uint8Array };
    try {
      first = await nextProtected(reader, trafficKeys(flight.clientHandshakeTrafficSecret), 0);
    } catch (e) {
      if (!reader.clearAlert) throw e;
      const d = reader.clearAlert.description;
      return { client: await client, keylog, clientRandom: ch.random, secrets, alert: ALERT_NAMES[d] ?? `description ${d}`, alertInTheClear: true };
    }
    if (first.type === RECORD.alert) {
      return { client: await client, keylog, clientRandom: ch.random, secrets,
        alert: ALERT_NAMES[first.content[1]] ?? `description ${first.content[1]}`, alertInTheClear: false };
    }
    expect(first.type).toBe(RECORD.handshake);
    expect(first.content[0]).toBe(HANDSHAKE.finished);
    const clientFinished = Uint8Array.from(first.content);
    expect(hex(readFinished(clientFinished))).toBe(hex(verifyData(flight.clientHandshakeTrafficSecret, flight.transcriptHashToServerFinished)));
    expect(equalBytes(readFinished(clientFinished), verifyData(flight.clientHandshakeTrafficSecret,
      transcriptHash(clientHello, serverHello, ee, cert, cv)))).toBe(false);

    // A line under the client's application traffic key; the answer under the server's.
    const line = await nextProtected(reader, trafficKeys(flight.clientApplicationTrafficSecret), 0);
    expect(line.type).toBe(RECORD.applicationData);
    const answer = `${ANSWER_PREFIX}${new TextDecoder().decode(line.content)}`;
    const serverApplication = trafficKeys(flight.serverApplicationTrafficSecret);
    socket.write(sealRecord(serverApplication, 0, RECORD.applicationData, new TextEncoder().encode(answer)));
    // Then close_notify (RFC 9846 section 6.1), a warning, and the end of the connection, so that a client that reads
    // until the server closes (OpenSSL's s_client) stops; one that closes first (wolfSSL's) does not need it.
    socket.end(sealRecord(serverApplication, 1, RECORD.alert, Uint8Array.of(1, 0)));
    return { client: await client, keylog, clientRandom: ch.random, secrets, answer };
  } finally {
    socket.destroy();
  }
}

describe.skipIf(!CLIENT.length)(`the page's TLS code serves ${PEER} and checks it as the server`, () => {
  it.each(HYBRID_GROUPS)(`over %s: the client verifies the page's chain and CertificateVerify, both Finished, and every logged secret`, async (group) => {
    const run = await serve(group, makeMlDsaChain("ML-DSA-65", SET_OF[group]));
    expect(run.alert).toBeUndefined();
    expect(run.client.output).toContain(`read: ${run.answer}`);
    expect(run.client.code).toBe(0);
    const log = logged(run.keylog, run.clientRandom);
    expect([...log.keys()].sort()).toEqual(Object.keys(run.secrets).sort());
    for (const [label, secret] of log) expect(`${label} ${secret}`).toBe(`${label} ${hex(run.secrets[label])}`);
  }, 30_000);

  it(`refuses the page's certificate when it trusts another root: ${ALERT_OTHER_ROOT}, before any Finished`, async () => {
    const run = await serve("X25519MLKEM768", makeMlDsaChain("ML-DSA-65", "ML-DSA-44"), "other-root");
    expect(run.alert).toBe(ALERT_OTHER_ROOT);
    expect(run.alertInTheClear).toBe(ALERTS_IN_THE_CLEAR);
    expect(run.client.code).toBe(1);
  }, 30_000);

  it(`refuses a CertificateVerify with a changed byte: ${ALERT_CHANGED_SIGNATURE}, before any Finished`, async () => {
    const run = await serve("X25519MLKEM768", makeMlDsaChain("ML-DSA-65", "ML-DSA-44"), "changed-signature");
    expect(run.alert).toBe(ALERT_CHANGED_SIGNATURE);
    expect(run.alertInTheClear).toBe(ALERTS_IN_THE_CLEAR);
    expect(run.client.code).toBe(1);
  }, 30_000);
});
