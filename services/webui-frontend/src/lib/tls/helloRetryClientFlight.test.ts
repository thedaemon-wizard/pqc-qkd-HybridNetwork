/**
 * The page's TLS code as the server of a handshake it turns into a retry, for OpenSSL 3.5's s_client (the CI job
 * tls-demo, checklist row 4.4g.36). helloRetryOpenssl.test.ts holds the page's client side to OpenSSL's server; this
 * holds its server side, and the alerts the page's client sends, to OpenSSL's client.
 *
 * The test listens on the IPv4 loopback address, on a port the system picks, and starts `openssl s_client` with
 * `-groups x25519:<group>`, for which OpenSSL 3.5 lists both groups and sends a key share for the first alone. The
 * client trusts only the root of a chain /pki's library makes for the run (an ML-DSA-65 root over an ML-DSA-44 end
 * entity). The page's functions read the ClientHello and answer it as runRetryHandshake's server does: a
 * HelloRetryRequest for the group, with the page's cookie; the second ClientHello must pass the page's own check of
 * one (secondClientHelloFault) and carry the cookie, whose HMAC must verify; the server takes Hash(ClientHello1) from
 * the cookie, as a server without state would, and sends its ServerHello and its flight sealed under the handshake
 * traffic key it derives over a transcript that starts with message_hash. The client must verify the chain, the
 * CertificateVerify and the Finished and send its own Finished, which must be the HMAC the page computes; then the
 * line it was given on its standard input, under its application traffic key. It must exit 0, and every secret it
 * logged, under the random of its ClientHello, must be the page's.
 *
 * Then the page's server is broken the four ways that stop the page's own client (RETRY_TAMPERS, stops "client"),
 * and OpenSSL's client must stop too: a second HelloRetryRequest with unexpected_message (10), a retry for the group
 * it already sent a share for and one for a group it did not list with illegal_parameter (47), the alerts RFC 9846
 * sections 4.2.4 and 4.3.8 name and the page's client sends; and a server that hashes the first ClientHello itself,
 * where message_hash belongs, with bad_record_mac (20), since it cannot open the server's flight. The page, which
 * leaves the record layer out, stops at the CertificateVerify with decrypt_error instead; that difference is the
 * page's, and is said on it.
 *
 * Runs only with TLS_HRR_OPENSSL set: the command that runs OpenSSL 3.5's `openssl`, with its first arguments,
 * separated by spaces, to which the test adds `s_client` and its options; and TLS_HRR_WORK, a directory the command
 * sees under the same path, where the test writes the root and the client its key log.
 */
import { spawn } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type AddressInfo, type Socket } from "node:net";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeMlDsaChain } from "../pki/build";
import { concat, equalBytes, hex, toPem } from "../pki/der";
import {
  makeCookie, openCookie, readCookie, secondClientHelloFault, supportedGroupsOf, writeHelloRetryRequest,
} from "./helloRetry";
import { LISTED_GROUPS, retryServerRespond, type ListedGroupName, type RetryGroupName } from "./helloRetryHandshake";
import {
  HANDSHAKE, handshakeMessage, keySchedule, messageHashOf, trafficKeys, transcriptHash, verifyData,
} from "./keySchedule";
import {
  certificateMessage, certificateVerifyContent, certificateVerifyMessage, encryptedExtensions, EXTENSION, extension, readClientHello,
  readClientKeyShare, readFinished, serverKeyShare, SIGNATURE_SCHEME, TLS_AES_128_GCM_SHA256, writeServerHello,
} from "./messages";
import { ALERT_NAMES, openRecord, plainRecord, RECORD, RecordReader, sealRecord, splitMessages, type Keys } from "./testRecords";

const OPENSSL = (process.env.TLS_HRR_OPENSSL ?? "").split(/\s+/).filter((a) => a !== "");
const WORK = process.env.TLS_HRR_WORK ?? "";
const PEER = process.env.TLS_PEER ?? "OpenSSL";
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const LINE = "a line from the client after a retry";
const GROUPS_TO_RETRY: RetryGroupName[] = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp256r1", "secp384r1"];
/** OpenSSL's names for the groups, as its -groups option takes them. */
const OPENSSL_NAME: Record<RetryGroupName, string> = {
  X25519MLKEM768: "X25519MLKEM768", SecP256r1MLKEM768: "SecP256r1MLKEM768", SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
  x25519: "x25519", secp256r1: "P-256", secp384r1: "P-384",
};
type Break = "second-retry" | "retry-shared-group" | "retry-unlisted-group" | "no-message-hash";

interface ClientRun { code: number | null; output: string }

/** Starts s_client against `port`, offering x25519 and `group`, trusting `root`, with one line on its standard input. */
function startClient(port: number, dir: string, group: RetryGroupName): Promise<ClientRun> {
  return new Promise((resolve) => {
    const proc = spawn(OPENSSL[0], [...OPENSSL.slice(1), "s_client", "-connect", `127.0.0.1:${port}`, "-tls1_3",
      "-groups", `x25519:${OPENSSL_NAME[group]}`, "-CAfile", join(dir, "root.pem"), "-verify_return_error", "-keylogfile", join(dir, "keys.txt"),
      "-brief"], { stdio: ["pipe", "pipe", "pipe"] });
    let output = "";
    proc.stdout.on("data", (d: Buffer) => { output += d.toString(); });
    proc.stderr.on("data", (d: Buffer) => { output += d.toString(); });
    proc.on("close", (code) => resolve({ code, output }));
    proc.stdin.on("error", () => undefined);
    proc.stdin.end(`${LINE}\n`);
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

/** A ClientHello, from the plaintext handshake records it came in; a change_cipher_spec before it is skipped. */
async function readClientHelloMessage(reader: RecordReader): Promise<Uint8Array> {
  let stream: Uint8Array = new Uint8Array(0);
  for (;;) {
    const r = await reader.next();
    if (r.type === RECORD.changeCipherSpec) continue;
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

/** The alert the client sends in the clear instead of going on, by name, or what came instead. */
async function alertFrom(reader: RecordReader): Promise<string> {
  try {
    for (;;) {
      const r = await reader.next();
      if (r.type !== RECORD.changeCipherSpec) return `a record of type ${r.type}`;
    }
  } catch (e) {
    const m = /sent an alert, level \d+, description (\d+)/.exec((e as Error).message);
    return m ? (ALERT_NAMES[Number(m[1])] ?? `description ${m[1]}`) : (e as Error).message;
  }
}

interface ServedRun {
  client: ClientRun;
  /** The groups the first ClientHello listed and sent shares for, by name. */
  listed: string[];
  shared: string[];
  alert?: string;
  line?: string;
  /** The client's key log lines for the connection, and the page's secrets by the same labels. */
  log: Map<string, string>;
  secrets: Record<string, Uint8Array>;
}

const nameOf = (code: number) => (Object.keys(LISTED_GROUPS) as ListedGroupName[]).find((g) => LISTED_GROUPS[g] === code) ?? `0x${code.toString(16)}`;

/** One connection: the page's server side, retrying to `group`, broken as `broken` says; what the client did is returned. */
async function serve(group: RetryGroupName, label: string, broken?: Break): Promise<ServedRun> {
  const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44");
  const signNow = chain.leaf.signNow;
  if (!signNow) throw new Error("the end entity must sign with ML-DSA alone, at once");
  const dir = join(WORK, label);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "root.pem"), toPem("CERTIFICATE", chain.root.der));

  const server = createServer();
  const accepted = new Promise<Socket>((resolve) => server.once("connection", resolve));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  const client = startClient(port, dir, group);
  const socket = await accepted;
  server.close();
  const reader = new RecordReader(socket, PEER);
  try {
    // The first ClientHello: both groups listed, a share for x25519 alone.
    const clientHello1 = await readClientHelloMessage(reader);
    const ch1 = readClientHello(clientHello1);
    const listed = supportedGroupsOf(ch1).map(nameOf);
    const shared = readClientKeyShare(extension(ch1.extensions, EXTENSION.keyShare)!).map((e) => nameOf(e.group));
    const done = (more: Partial<ServedRun>): Promise<ServedRun> => client.then((c) => ({ client: c, listed, shared,
      log: logged(join(dir, "keys.txt"), ch1.random), secrets: {}, ...more }));

    // The HelloRetryRequest, with the page's cookie; broken, it asks for the group already shared, or one not listed.
    const cookieKey = random(32);
    const asked = broken === "retry-shared-group" ? LISTED_GROUPS.x25519
      : broken === "retry-unlisted-group" ? (group === "secp384r1" ? LISTED_GROUPS.secp256r1 : LISTED_GROUPS.secp384r1) : LISTED_GROUPS[group];
    const helloRetryRequest = writeHelloRetryRequest({ sessionId: ch1.sessionId, cipherSuite: TLS_AES_128_GCM_SHA256, selectedGroup: asked,
      cookie: makeCookie(cookieKey, clientHello1, asked) });
    socket.write(plainRecord(RECORD.handshake, helloRetryRequest));
    if (broken === "retry-shared-group" || broken === "retry-unlisted-group") return await done({ alert: await alertFrom(reader) });

    // The second ClientHello: the page's server check of it passes, and its cookie is the page's.
    const clientHello2 = await readClientHelloMessage(reader);
    expect(secondClientHelloFault(clientHello1, helloRetryRequest, clientHello2)).toBeNull();
    const ch2 = readClientHello(clientHello2);
    const opened = openCookie(cookieKey, readCookie(extension(ch2.extensions, EXTENSION.cookie)!));
    expect(hex(opened.hashOfClientHello1)).toBe(hex(transcriptHash(clientHello1)));
    const shares = readClientKeyShare(extension(ch2.extensions, EXTENSION.keyShare)!);
    expect(shares.map((e) => e.group)).toEqual([LISTED_GROUPS[group]]);

    if (broken === "second-retry") {
      socket.write(plainRecord(RECORD.handshake, writeHelloRetryRequest({ sessionId: ch1.sessionId, cipherSuite: TLS_AES_128_GCM_SHA256,
        selectedGroup: LISTED_GROUPS[group], cookie: makeCookie(cookieKey, clientHello2, LISTED_GROUPS[group]) })));
      return await done({ alert: await alertFrom(reader) });
    }

    // The server's answer, over a transcript that starts with message_hash, rebuilt from the cookie's hash.
    const respond = retryServerRespond(group, shares[0].share, random);
    const before = broken === "no-message-hash" ? [clientHello1, helloRetryRequest] : [messageHashOf(opened.hashOfClientHello1), helloRetryRequest];
    const serverHello = writeServerHello({
      random: random(32), sessionId: ch1.sessionId, cipherSuite: TLS_AES_128_GCM_SHA256,
      extensions: [{ type: EXTENSION.supportedVersions, data: Uint8Array.of(0x03, 0x04) }, serverKeyShare(LISTED_GROUPS[group], respond.share)],
    });
    const start = [...before, clientHello2, serverHello];
    const ee = encryptedExtensions();
    const cert = certificateMessage([chain.leaf.der]);
    const cv = certificateVerifyMessage(SIGNATURE_SCHEME.mldsa44, signNow(certificateVerifyContent(transcriptHash(...start, ee, cert))));
    const draft = keySchedule(respond.sharedSecret, { before, clientHello: clientHello2, serverHello, serverFlight: [ee, cert, cv] });
    const fin = handshakeMessage(HANDSHAKE.finished, verifyData(draft.serverHandshakeTrafficSecret, transcriptHash(...start, ee, cert, cv)));
    const flight = keySchedule(respond.sharedSecret, { before, clientHello: clientHello2, serverHello, serverFlight: [ee, cert, cv, fin] });
    const serverHandshake = trafficKeys(flight.serverHandshakeTrafficSecret);
    socket.write(concat(plainRecord(RECORD.handshake, serverHello),
      ...[ee, cert, cv, fin].map((m, seq) => sealRecord(serverHandshake, seq, RECORD.handshake, m))));
    if (broken === "no-message-hash") return await done({ alert: await alertFrom(reader) });

    const secrets: Record<string, Uint8Array> = {
      CLIENT_HANDSHAKE_TRAFFIC_SECRET: flight.clientHandshakeTrafficSecret,
      SERVER_HANDSHAKE_TRAFFIC_SECRET: flight.serverHandshakeTrafficSecret,
      CLIENT_TRAFFIC_SECRET_0: flight.clientApplicationTrafficSecret,
      SERVER_TRAFFIC_SECRET_0: flight.serverApplicationTrafficSecret,
      EXPORTER_SECRET: flight.exporterSecret,
    };

    // The client's Finished, under its handshake traffic key, over the transcript to the server's Finished.
    const first = await nextProtected(reader, trafficKeys(flight.clientHandshakeTrafficSecret), 0);
    expect(first.type).toBe(RECORD.handshake);
    expect(first.content[0]).toBe(HANDSHAKE.finished);
    expect(hex(readFinished(Uint8Array.from(first.content)))).toBe(hex(verifyData(flight.clientHandshakeTrafficSecret, flight.transcriptHashToServerFinished)));
    expect(equalBytes(readFinished(Uint8Array.from(first.content)),
      verifyData(flight.clientHandshakeTrafficSecret, transcriptHash(clientHello2, serverHello, ee, cert, cv, fin)))).toBe(false);

    // Its line, under its application traffic key.
    const data = await nextProtected(reader, trafficKeys(flight.clientApplicationTrafficSecret), 0);
    expect(data.type).toBe(RECORD.applicationData);
    return await done({ secrets, line: new TextDecoder().decode(data.content) });
  } finally {
    socket.destroy();
  }
}

describe.skipIf(!OPENSSL.length || !WORK)(`the page's TLS code, as the server, retries ${PEER}'s client and checks it`, () => {
  it.each(GROUPS_TO_RETRY)("to %s: the client's second ClientHello passes the page's check, both Finished verify, and every logged secret is the page's", async (group) => {
    const run = await serve(group, `good-${group}`);
    expect(run.listed).toEqual(["x25519", group]);
    expect(run.shared).toEqual(["x25519"]);
    expect(run.alert).toBeUndefined();
    expect(run.line).toBe(`${LINE}\n`);
    expect(run.client.code, run.client.output).toBe(0);
    expect(run.client.output).toMatch(/Verification: OK/);
    expect([...run.log.keys()].sort()).toEqual(Object.keys(run.secrets).sort());
    for (const [label, secret] of run.log) expect(`${label} ${secret}`).toBe(`${label} ${hex(run.secrets[label])}`);
  }, 60_000);

  it.each([
    ["second-retry", "unexpected_message", "a second HelloRetryRequest"],
    ["retry-shared-group", "illegal_parameter", "a retry for x25519, which it already sent a share for"],
    ["retry-unlisted-group", "illegal_parameter", "a retry for P-384, which it did not list"],
    ["no-message-hash", "bad_record_mac", "a server that hashes the first ClientHello itself, whose flight it cannot open"],
  ] as const)("%s: the client sends %s for %s, logs no application secret and exits 1", async (broken, alert, _what) => {
    const run = await serve("X25519MLKEM768", `broken-${broken}`, broken);
    expect(run.alert).toBe(alert);
    expect(run.client.code, run.client.output).toBe(1);
    expect([...run.log.keys()].filter((l) => l.endsWith("TRAFFIC_SECRET_0"))).toEqual([]);
  }, 60_000);
});
