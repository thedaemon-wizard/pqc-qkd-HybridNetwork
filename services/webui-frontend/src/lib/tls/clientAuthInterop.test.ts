/**
 * /tls's client authentication against another TLS 1.3 implementation, both ways (the CI job tls-demo, checklist row
 * 4.4g.55): OpenSSL 3.5's s_server and s_client, and Go 1.27.5's crypto/tls (tools/go-client-auth).
 *
 * The test makes, with /pki's library, an ML-DSA-65 root over an ML-DSA-44 server certificate, and /tls's client CA with
 * its certificates for one ML-DSA-44 client key: for clientAuth, without an extended key usage, for serverAuth alone,
 * from another CA, and one the page does not offer, for anyExtendedKeyUsage alone. It writes them as PEM, the keys in RFC
 * 9881 section 6's seed form, and starts the peer with them.
 *
 * The page as the client: the peer's servers, one that requires a client certificate and one that only asks, get a
 * ClientHello over X25519MLKEM768. Their flight, opened under the page's handshake traffic key, must hold a
 * CertificateRequest the page's reader takes, the page's server certificate, and a CertificateVerify and Finished over a
 * transcript with the CertificateRequest in it. The page's answer (clientAnswer) goes back with one line after it: the
 * peer takes it, and sends the line back reversed, or refuses it with an alert, which must open under its application
 * traffic key (RFC 9846 section 4.5.3).
 *
 * The page as the server: it sends the peer's client the flight with its own CertificateRequest, and holds the answer to
 * checkClientAnswer, the function the page's server uses. A refusal goes back as that function's alert under the server's
 * application traffic key, and the peer's client must name the same alert; otherwise the page answers the client's line.
 *
 * EXPECTED pins what each server says to each client; where a peer differs from the page, the row says so.
 *
 * Runs only with TLS_CLIENT_AUTH_PEER set, to "openssl" or "go", and TLS_CLIENT_AUTH_COMMAND, the command that runs
 * `openssl` or tools/go-client-auth, with its first arguments, separated by spaces; TLS_CLIENT_AUTH_WORK is a directory
 * the command sees under the same path. TLS_CLIENT_AUTH_SWAP=1 is the negative control: the clientAuth and serverAuth
 * certificates change places, and the seven cases that send either must then fail, and no others.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { connect, createServer, type AddressInfo, type Socket } from "node:net";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { makeMlDsaChain } from "../pki/build";
import { concat, equalBytes, hex, integer, octetString, oid, seq, tlv, toPem } from "../pki/der";
import { ML_DSA, verifyMlDsa } from "../pki/mldsaKeys";
import { ANY_EXTENDED_KEY_USAGE } from "../pki/oids";
import { checkClientAnswer, clientAnswer, issueClientCertificate, makeClientPki } from "./clientAuth";
import { clientFinish, clientShare, GROUPS, serverRespond } from "./hybrid";
import { HANDSHAKE, handshakeMessage, keySchedule, trafficKeys, transcriptHash, verifyData } from "./keySchedule";
import {
  certificateMessage, certificateRequest, certificateVerifyContent, certificateVerifyMessage, clientHelloExtensions, encryptedExtensions,
  EXTENSION, extension, readCertificateMessage, readCertificateVerify, readClientHello, readClientKeyShare, readFinished, readServerHello,
  readServerKeyShare, SCHEME_OF, serverKeyShare, TLS_AES_128_GCM_SHA256, writeClientHello, writeServerHello,
} from "./messages";
import { ALERT_NAMES, openRecord, plainRecord, RECORD, RecordReader, sealRecord, splitMessages, type Keys } from "./testRecords";

const PEER = process.env.TLS_CLIENT_AUTH_PEER as "openssl" | "go" | undefined;
const COMMAND = (process.env.TLS_CLIENT_AUTH_COMMAND ?? "").split(/\s+/).filter((a) => a !== "");
const WORK = process.env.TLS_CLIENT_AUTH_WORK ?? "";
const SWAP = process.env.TLS_CLIENT_AUTH_SWAP === "1";
const GROUP = "X25519MLKEM768";
const LINE = "a line from the client";
const REVERSED = [...LINE].reverse().join("");
const SCHEMES = Object.values(SCHEME_OF);
type Sends = "client-auth" | "no-purpose" | "server-auth" | "other-ca" | "any-purpose" | "none";
type Asks = "required" | "optional";

/**
 * What a client that sends each certificate hears from a server that requires one, or only asks for one: "accepted", or
 * the alert. The page's own server is the first column.
 */
const EXPECTED: [Sends, Asks, { page: string; openssl: string; go: string }][] = [
  ["client-auth", "required", { page: "accepted", openssl: "accepted", go: "accepted" }],
  ["no-purpose", "required", { page: "accepted", openssl: "accepted", go: "accepted" }],
  ["server-auth", "required", { page: "unsupported_certificate", openssl: "unsupported_certificate", go: "bad_certificate" }],
  ["server-auth", "optional", { page: "unsupported_certificate", openssl: "unsupported_certificate", go: "bad_certificate" }],
  ["other-ca", "required", { page: "unknown_ca", openssl: "unknown_ca", go: "unknown_ca" }],
  ["any-purpose", "required", { page: "accepted", openssl: "unsupported_certificate", go: "accepted" }],
  ["none", "required", { page: "certificate_required", openssl: "certificate_required", go: "certificate_required" }],
  ["none", "optional", { page: "accepted", openssl: "accepted", go: "accepted" }],
];

/** Fresh random bytes; the 32-byte draws are kept, since each ML-DSA key's seed is one. */
const seeds: Uint8Array[] = [];
const random = (n: number) => {
  const b = crypto.getRandomValues(new Uint8Array(n));
  if (n === 32) seeds.push(b);
  return b;
};
const at = new Date();
const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44", at, random);
const serverSeed = seeds[1];
const pki = makeClientPki(at, random);
const clientSeed = seeds[3];
const certificates: Partial<Record<Sends, Uint8Array>> = { ...pki.certificates,
  "any-purpose": issueClientCertificate(pki.ca.party, pki.client, at, random, [ANY_EXTENDED_KEY_USAGE]) };
if (SWAP) [certificates["client-auth"], certificates["server-auth"]] = [certificates["server-auth"], certificates["client-auth"]];

const SET = ML_DSA[chain.leaf.cert.spkiOid];
const file = (name: string) => join(WORK, name);
const keyPem = (seed: Uint8Array) => toPem("PRIVATE\x20KEY", seq(integer(0), seq(oid(SET.oid)), octetString(tlv(0x80, seed))));

/** The peer's arguments as a server on `port`, and as a client of the page's port. */
function serverArgs(port: number, asks: Asks): string[] {
  return PEER === "go" ? ["server", String(port), file("server.pem"), file("server.key"), file("client-ca.pem"), asks]
    : ["s_server", "-tls1_3", "-accept", `127.0.0.1:${port}`, "-cert", file("server.pem"), "-key", file("server.key"), "-CAfile", file("client-ca.pem"),
      asks === "required" ? "-Verify" : "-verify", "1", "-verify_return_error", "-rev"];
}
function clientArgs(port: number, sends: Sends): string[] {
  const cert = sends === "none" ? [] : [file(`${sends}.pem`), file("client.key")];
  return PEER === "go" ? ["client", String(port), file("root.pem"), ...cert]
    : ["s_client", "-tls1_3", "-connect", `127.0.0.1:${port}`, "-CAfile", file("root.pem"), "-verify_return_error", "-quiet", "-no_ign_eof",
      ...(cert.length ? ["-cert", cert[0], "-key", cert[1]] : [])];
}

const running: ChildProcess[] = [];
function start(args: string[]): { proc: ChildProcess; output: () => string; ended: Promise<void> } {
  const proc = spawn(COMMAND[0], [...COMMAND.slice(1), ...args], { stdio: ["pipe", "pipe", "pipe"] });
  running.push(proc);
  let output = "";
  proc.stdout!.on("data", (d: Buffer) => { output += d.toString(); });
  proc.stderr!.on("data", (d: Buffer) => { output += d.toString(); });
  return { proc, output: () => output, ended: new Promise((resolve) => proc.on("close", () => resolve())) };
}

async function listening() {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { server, port: (server.address() as AddressInfo).port };
}

async function connected(port: number): Promise<Socket> {
  const socket = connect(port, "127.0.0.1");
  await new Promise<void>((resolve, reject) => { socket.once("connect", resolve); socket.once("error", reject); });
  return socket;
}

/** Starts the peer's server on a free port, and waits until it takes a connection. */
async function startServer(asks: Asks): Promise<number> {
  const { server, port } = await listening();
  await new Promise((resolve) => server.close(resolve));
  const { output } = start(serverArgs(port, asks));
  for (let i = 0; i < 100; i++) {
    try {
      (await connected(port)).destroy();
      return port;
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
  }
  throw new Error(`the server did not start: ${output()}`);
}

/** Handshake messages from protected records, until `last` is among them. */
async function readFlight(reader: RecordReader, keys: Keys, last: number): Promise<Uint8Array[]> {
  const flight: Uint8Array[] = [];
  let stream: Uint8Array = new Uint8Array(0);
  for (let seq = 0; flight.at(-1)?.[0] !== last;) {
    const r = await reader.next();
    if (r.type === RECORD.changeCipherSpec) continue;
    const inner = openRecord(keys, seq++, r);
    if (inner.type !== RECORD.handshake) throw new Error(`a record of type ${inner.type}, content ${hex(inner.content)}, in the flight`);
    const split = splitMessages(concat(stream, inner.content));
    stream = split.rest;
    flight.push(...split.messages);
  }
  return flight;
}

const text = new TextDecoder();
const line = (s: string) => new TextEncoder().encode(`${s}\n`);

/** One connection of the page's client to the peer's server at `port`: "accepted", or the alert's name. */
async function pageAsClient(port: number, sends: Sends, signAs: "client" | "server" = "client"): Promise<string> {
  const keys = clientShare(GROUP, random);
  const clientHello = writeClientHello({ random: random(32), sessionId: random(32), cipherSuites: [TLS_AES_128_GCM_SHA256],
    extensions: clientHelloExtensions([GROUPS[GROUP]], SCHEMES, [{ group: GROUPS[GROUP], share: keys.share }]) });
  const socket = await connected(port);
  const reader = new RecordReader(socket);
  try {
    socket.write(plainRecord(RECORD.handshake, clientHello));
    const [serverHello] = splitMessages((await reader.next()).body).messages;
    const { sharedSecret } = clientFinish(keys, readServerKeyShare(extension(readServerHello(serverHello).extensions, EXTENSION.keyShare)!).share);
    const handshake = keySchedule(sharedSecret, { clientHello, serverHello, serverFlight: [] });
    const flight = await readFlight(reader, trafficKeys(handshake.serverHandshakeTrafficSecret), HANDSHAKE.finished);
    expect(flight.map((m) => m[0])).toEqual([HANDSHAKE.encryptedExtensions, HANDSHAKE.certificateRequest, HANDSHAKE.certificate,
      HANDSHAKE.certificateVerify, HANDSHAKE.finished]);
    const [ee, request, cert, cv, fin] = flight;
    expect(equalBytes(readCertificateMessage(cert)[0], chain.leaf.der)).toBe(true);
    const signed = readCertificateVerify(cv);
    expect(signed.scheme).toBe(SCHEME_OF["ML-DSA-44"]);
    expect(verifyMlDsa(SET, chain.leaf.publicKey, certificateVerifyContent(transcriptHash(clientHello, serverHello, ee, request, cert)), signed.signature)).toBe(true);
    expect(hex(readFinished(fin))).toBe(hex(verifyData(handshake.serverHandshakeTrafficSecret, transcriptHash(clientHello, serverHello, ee, request, cert, cv))));

    const schedule = keySchedule(sharedSecret, { clientHello, serverHello, serverFlight: flight });
    const answer = clientAnswer({ request, before: [clientHello, serverHello, ...flight], client: pki.client, certificate: certificates[sends],
      handshakeTrafficSecret: schedule.clientHandshakeTrafficSecret, signAs });
    const mine = trafficKeys(schedule.clientHandshakeTrafficSecret);
    socket.write(concat(...answer.map((m, i) => sealRecord(mine, i, RECORD.handshake, m.bytes)),
      sealRecord(trafficKeys(schedule.clientApplicationTrafficSecret), 0, RECORD.applicationData, line(LINE))));

    const theirs = trafficKeys(schedule.serverApplicationTrafficSecret);
    for (let seq = 0; ; seq++) {
      const inner = openRecord(theirs, seq, await reader.next());
      if (inner.type === RECORD.handshake) continue; // a NewSessionTicket
      if (inner.type === RECORD.alert) return ALERT_NAMES[inner.content[1]] ?? `alert ${inner.content[1]}`;
      expect(text.decode(inner.content)).toBe(`${REVERSED}\n`);
      return "accepted";
    }
  } finally {
    socket.destroy();
  }
}

/** One connection of the peer's client to the page's server: what the page decides, and what the client prints. */
async function pageAsServer(sends: Sends, asks: Asks): Promise<{ decided: string; printed: string }> {
  const { server, port } = await listening();
  const accepted = new Promise<Socket>((resolve) => server.once("connection", resolve));
  const client = start(clientArgs(port, sends));
  if (PEER === "openssl") client.proc.stdin!.write(`${LINE}\n`);
  const socket = await accepted;
  server.close();
  const reader = new RecordReader(socket, "the client");
  try {
    const [clientHello] = splitMessages((await reader.next()).body).messages;
    const ch = readClientHello(clientHello);
    const share = readClientKeyShare(extension(ch.extensions, EXTENSION.keyShare)!).find((e) => e.group === GROUPS[GROUP])!;
    const respond = serverRespond(GROUP, share.share, random);
    const serverHello = writeServerHello({ random: random(32), sessionId: ch.sessionId, cipherSuite: TLS_AES_128_GCM_SHA256,
      extensions: [{ type: EXTENSION.supportedVersions, data: Uint8Array.of(0x03, 0x04) }, serverKeyShare(GROUPS[GROUP], respond.share)] });
    const flight = [encryptedExtensions(), certificateRequest(SCHEMES), certificateMessage([chain.leaf.der])];
    const soFar = () => transcriptHash(clientHello, serverHello, ...flight);
    flight.push(certificateVerifyMessage(SCHEME_OF["ML-DSA-44"], chain.leaf.signNow!(certificateVerifyContent(soFar()))));
    const draft = keySchedule(respond.sharedSecret, { clientHello, serverHello, serverFlight: flight });
    flight.push(handshakeMessage(HANDSHAKE.finished, verifyData(draft.serverHandshakeTrafficSecret, soFar())));
    const schedule = keySchedule(respond.sharedSecret, { clientHello, serverHello, serverFlight: flight });
    const mine = trafficKeys(schedule.serverHandshakeTrafficSecret);
    socket.write(concat(plainRecord(RECORD.handshake, serverHello), ...flight.map((m, i) => sealRecord(mine, i, RECORD.handshake, m))));

    const answer = await readFlight(reader, trafficKeys(schedule.clientHandshakeTrafficSecret), HANDSHAKE.finished);
    const result = checkClientAnswer({ answer, before: [clientHello, serverHello, ...flight], ca: pki.ca.cert, at, required: asks === "required",
      handshakeTrafficSecret: schedule.clientHandshakeTrafficSecret });
    const application = trafficKeys(schedule.serverApplicationTrafficSecret);
    if (result.alert) {
      const code = Number(Object.entries(ALERT_NAMES).find(([, n]) => n === result.alert!.alert)![0]);
      socket.end(sealRecord(application, 0, RECORD.alert, Uint8Array.of(2, code)));
      await client.ended;
      return { decided: result.alert.alert, printed: client.output() };
    }
    expect(!!result.certificate).toBe(sends !== "none");
    const got = openRecord(trafficKeys(schedule.clientApplicationTrafficSecret), 0, await reader.next());
    expect([got.type, text.decode(got.content)]).toEqual([RECORD.applicationData, `${LINE}\n`]);
    socket.end(concat(sealRecord(application, 0, RECORD.applicationData, line(REVERSED)), sealRecord(application, 1, RECORD.alert, Uint8Array.of(1, 0))));
    await client.ended;
    return { decided: "accepted", printed: client.output() };
  } finally {
    socket.destroy();
  }
}

/** How each client says it received an alert. */
const GO_ALERT: Record<string, string> = { unsupported_certificate: "tls: unsupported certificate", unknown_ca: "tls: unknown certificate authority",
  certificate_required: "tls: certificate required" };
const heard = (outcome: string) => (outcome === "accepted" ? REVERSED
  : PEER === "go" ? `remote error: ${GO_ALERT[outcome]}`
    : `SSL alert number ${Object.entries(ALERT_NAMES).find(([, n]) => n === outcome)![0]}`);

describe.skipIf(!PEER)(`/tls's client authentication and ${PEER === "go" ? "Go's crypto/tls" : "OpenSSL"}`, () => {
  const ports: Partial<Record<Asks, number>> = {};

  beforeAll(async () => {
    mkdirSync(WORK, { recursive: true });
    for (const [seed, publicKey] of [[serverSeed, chain.leaf.publicKey], [clientSeed, pki.client.publicKey]]) {
      expect(equalBytes(SET.impl.keygen(seed).publicKey, publicKey)).toBe(true);
    }
    const write = (name: string, der: Uint8Array) => writeFileSync(file(name), toPem("CERTIFICATE", der));
    write("root.pem", chain.root.der);
    write("server.pem", chain.leaf.der);
    write("client-ca.pem", pki.ca.der);
    for (const [name, der] of Object.entries(certificates)) write(`${name}.pem`, der);
    writeFileSync(file("server.key"), keyPem(serverSeed));
    writeFileSync(file("client.key"), keyPem(clientSeed));
    ports.required = await startServer("required");
    ports.optional = await startServer("optional");
  }, 60_000);

  afterAll(async () => {
    for (const p of running) if (p.exitCode === null) p.kill();
    await Promise.all(running.map((p) => (p.exitCode === null && p.signalCode === null ? new Promise((resolve) => p.on("close", resolve)) : undefined)));
  }, 30_000);

  it.each(EXPECTED)("the page's client, sending %s, to a server where a certificate is %s", async (sends, asks, outcome) => {
    expect(await pageAsClient(ports[asks]!, sends)).toBe(outcome[PEER!]);
  }, 30_000);

  it("the page's client, signing under the server's context string: decrypt_error", async () => {
    expect(await pageAsClient(ports.required!, "client-auth", "server")).toBe("decrypt_error");
  }, 30_000);

  it.each(EXPECTED)("their client, sending %s, to the page's server where a certificate is %s", async (sends, asks, outcome) => {
    const { decided, printed } = await pageAsServer(sends, asks);
    expect(decided).toBe(outcome.page);
    expect(printed).toContain(heard(outcome.page));
  }, 30_000);
});
