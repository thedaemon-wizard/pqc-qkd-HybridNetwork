/**
 * The page's TLS code completes a TLS 1.3 handshake with another TLS 1.3 server: Erlang/OTP 29's ssl (the CI job
 * enterprise-pki, tools/tls/erlang_keylog_server.escript, checklist row 4.4g.15), GnuTLS 3.8.14's gnutls-serv
 * (the same job, tools/tls/gnutls_keylog_server.sh, row 4.4g.16), the commit of Botan's master that adds ML-DSA to its
 * TLS (the same job, tools/tls/botan_keylog_server.cpp, row 4.4g.17, a pre-release check ahead of Botan 3.15.0) and
 * NSS 3.134's selfserv (the CI job nss, row 4.4g.18), and s2n-tls 1.7.15's s2nd with AWS-LC 5.15.0 (the CI job
 * tls-demo, row 4.4g.26).
 *
 * opensslKeylog.test.ts stops at the ServerHello. This goes on. For each hybrid of RFC 10024, a ClientHello this code
 * makes (offering the ML-DSA signature schemes only) goes to the server over TCP; from the ServerHello the client's side
 * of /tls computes the shared secret and the server's handshake traffic key, and with it this test opens the records that
 * follow (AES-128-GCM, RFC 9846 sections 5.2 and 5.3; the page leaves the record layer out, so the few lines that open
 * and seal a record are here). The messages inside are checked with the page's own functions, as runHandshake checks
 * the flight of its in-tab server: the Certificate holds the certificates the server was given, as TLS_SERVER_CERT has
 * them, its end entity first and of the ML-DSA set TLS_SERVER_SET names (ML-DSA-65 unless it is set: Erlang and GnuTLS
 * serve one ML-DSA-65 certificate, selfserv the TLS demo's ML-DSA-44 end entity and the ML-DSA-65 root that signed it);
 * its CertificateVerify, with that set's SignatureScheme, verifies over the transcript hash (verifyMlDsa, section
 * 4.5.2); the Finished is the HMAC the client computes (section 4.5.3). A changed byte of the signature or of the signed
 * content must not verify, and a Finished over a shorter transcript must not match, so a check that passed anything
 * would show.
 *
 * The client then sends its Finished, which the server checks, and one line of application data under the client's
 * application traffic key; the server answers under its own. With TLS_ECHO unset it echoes the line after
 * TLS_ECHO_PREFIX ("<TLS_PEER> heard: " unless it is set: Erlang's escript and the Botan server say who heard the line,
 * and gnutls-serv's echo mode sends the bytes back as they came, so its run sets it empty). With TLS_ECHO=selfserv the
 * server is NSS's selfserv, which reads a request up to an empty line and answers with a fixed HTTP/1.0 header, the
 * request as it came and "EOF" with three CRLFs (cmd/selfserv/selfserv.c), so the line goes with an empty line after it.
 * Every secret the server wrote to its key log for the connection (the handshake and application traffic secrets, and
 * the exporter secret where a server logs it: GnuTLS, Botan and NSS do, Erlang/OTP 29 does not) must be the one the
 * page's key schedule reaches from the same messages, and the answer must open with the server's application traffic
 * key the page derived.
 *
 * Which secrets a server logs, and when, is pinned where TLS_LOGGED_BEFORE_CLIENT_FINISHED and TLS_LOGGED_AT_END name
 * them (labels, separated by spaces): the first set is read once the server's Finished has been checked and before the
 * client's Finished is sent, the second after the echo. Erlang/OTP 29 has logged the two handshake traffic secrets by
 * then and its application traffic secrets only once it has the client's Finished; GnuTLS 3.8.14, Botan and NSS 3.134
 * have logged all five before the client's Finished, which the application traffic secrets and the exporter secret do
 * not depend on (RFC 9846 section 7.1: their transcript ends with the server's Finished).
 *
 * Runs only with TLS_INTEROP_PORT (the server's port on 127.0.0.1), TLS_KEYLOG (its key log) and TLS_SERVER_CERT (the
 * PEM certificates it serves, its end entity first) set; TLS_PEER names the server in the test's title.
 */
import { gcm } from "@noble/ciphers/aes.js";
import { readFileSync } from "node:fs";
import { connect, type Socket } from "node:net";
import { describe, expect, it } from "vitest";
import { concat, equalBytes, hex, pemBlocks } from "../pki/der";
import { ML_DSA, verifyMlDsa } from "../pki/mldsaKeys";
import { readCertificate } from "../pki/x509";
import { clientFinish, clientShare, GROUPS, type HybridName } from "./hybrid";
import { HANDSHAKE, handshakeMessage, keySchedule, trafficKeys, transcriptHash, verifyData } from "./keySchedule";
import {
  certificateVerifyContent, clientHelloExtensions, EXTENSION, extension, readCertificateMessage, readCertificateVerify,
  readFinished, readServerHello, readServerKeyShare, SIGNATURE_SCHEME, TLS_AES_128_GCM_SHA256, writeClientHello,
} from "./messages";

const PORT = Number(process.env.TLS_INTEROP_PORT ?? 0);
const KEYLOG = process.env.TLS_KEYLOG ?? "";
const SERVER_CERT = process.env.TLS_SERVER_CERT ?? "";
const PEER = process.env.TLS_PEER ?? "the server";
/** The ML-DSA set of the server's end entity, whose SignatureScheme its CertificateVerify must use. */
const SERVER_SET = process.env.TLS_SERVER_SET ?? "ML-DSA-65";
const SCHEME_OF_SET: { [set: string]: number } = {
  "ML-DSA-44": SIGNATURE_SCHEME.mldsa44, "ML-DSA-65": SIGNATURE_SCHEME.mldsa65, "ML-DSA-87": SIGNATURE_SCHEME.mldsa87,
};
/** What the server puts before the line it sends back. */
const ECHO_PREFIX = process.env.TLS_ECHO_PREFIX ?? `${PEER} heard: `;
/** selfserv's answer to a request that is not a GET: this header, the request as it came, then SELFSERV_END. */
const SELFSERV_HEADER = "HTTP/1.0 200 OK\r\nServer: Generic Web Server\r\nDate: Tue, 26 Aug 1997 22:10:05 GMT\r\n"
  + "Content-type: text/plain\r\n\r\n";
const SELFSERV_END = "EOF\r\n\r\n\r\n";
/** The labels the server is to have logged before the client's Finished, and by the end, where they are given. */
const LOGGED_BEFORE_CLIENT_FINISHED = labelSet(process.env.TLS_LOGGED_BEFORE_CLIENT_FINISHED);
const LOGGED_AT_END = labelSet(process.env.TLS_LOGGED_AT_END);
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const HYBRID_GROUPS: HybridName[] = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"];
const SCHEMES = [SIGNATURE_SCHEME.mldsa44, SIGNATURE_SCHEME.mldsa65, SIGNATURE_SCHEME.mldsa87];
const RECORD = { changeCipherSpec: 20, alert: 21, handshake: 22, applicationData: 23 } as const;
const NEW_SESSION_TICKET = 4;
const LINE = "a line from the page's TLS code\n";
/** What the client sends, and what the server must answer. selfserv reads a request up to an empty line. */
const SELFSERV = process.env.TLS_ECHO === "selfserv";
/**
 * With TLS_ECHO=s2nd the server is s2n-tls's s2nd in its HTTPS mode (-w, bin/https.c), which reads nothing and, once the
 * handshake is done, answers with "HTTP/1.1 200 OK", a Content-Length and a page that names the key exchange group and
 * the cipher it negotiated: the answer is complete when the body is that long, and must name the group the run offered.
 */
const S2ND = process.env.TLS_ECHO === "s2nd";
const REQUEST = SELFSERV ? `${LINE}\n` : LINE;
const ANSWER = SELFSERV ? `${SELFSERV_HEADER}${REQUEST}${SELFSERV_END}` : `${ECHO_PREFIX}${LINE}`;
/** Whether the answer read so far is all of it. */
function complete(echo: string): boolean {
  if (!S2ND) return echo.length >= ANSWER.length;
  const end = echo.indexOf("\r\n\r\n");
  const length = /\r\nContent-Length: (\d+)\r\n/.exec(echo.slice(0, end + 2));
  return end >= 0 && !!length && new TextEncoder().encode(echo.slice(end + 4)).length >= Number(length[1]);
}
/** The labels of the four traffic secrets in a key log (the SSLKEYLOGFILE format). */
const TRAFFIC_SECRETS = [
  "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
  "SERVER_HANDSHAKE_TRAFFIC_SECRET",
  "CLIENT_TRAFFIC_SECRET_0",
  "SERVER_TRAFFIC_SECRET_0",
];

interface Keys { key: Uint8Array; iv: Uint8Array }
interface TlsRecord { type: number; header: Uint8Array; body: Uint8Array }

/** The per-record nonce: the IV XORed with the 64-bit record sequence number (RFC 9846 section 5.3). */
function nonce(iv: Uint8Array, seq: number): Uint8Array {
  const n = iv.slice();
  for (let i = 0, s = seq; i < 8; i++, s = Math.floor(s / 256)) n[11 - i] ^= s & 0xff;
  return n;
}

/** Opens a protected record; the record header is the additional data, the inner content type ends the plaintext. */
function openRecord(keys: Keys, seq: number, r: TlsRecord): { type: number; content: Uint8Array } {
  const inner = gcm(keys.key, nonce(keys.iv, seq), r.header).decrypt(r.body);
  let end = inner.length;
  while (end > 0 && inner[end - 1] === 0) end--;
  if (end === 0) throw new Error("a protected record with no content type");
  return { type: inner[end - 1], content: inner.subarray(0, end - 1) };
}

/** Seals content of a type into an application_data record (no padding). */
function sealRecord(keys: Keys, seq: number, type: number, content: Uint8Array): Uint8Array {
  const length = content.length + 1 + 16;
  const header = Uint8Array.of(RECORD.applicationData, 0x03, 0x03, length >> 8, length & 0xff);
  return concat(header, gcm(keys.key, nonce(keys.iv, seq), header).encrypt(concat(content, Uint8Array.of(type))));
}

/** Reads whole records from a socket, one at a time. */
class RecordReader {
  private buffer: Uint8Array = new Uint8Array(0);
  private waiting?: () => void;
  private ended?: Error;

  constructor(private socket: Socket) {
    socket.on("data", (chunk: Buffer) => { this.buffer = concat(this.buffer, Uint8Array.from(chunk)); this.waiting?.(); });
    socket.on("close", () => { this.ended ??= new Error("the server closed the connection"); this.waiting?.(); });
    socket.on("error", (e) => { this.ended = e; this.waiting?.(); });
  }

  async next(): Promise<TlsRecord> {
    for (;;) {
      if (this.buffer.length >= 5) {
        const length = (this.buffer[3] << 8) | this.buffer[4];
        if (this.buffer.length >= 5 + length) {
          const header = this.buffer.slice(0, 5);
          const body = this.buffer.slice(5, 5 + length);
          this.buffer = this.buffer.slice(5 + length);
          if (header[0] === RECORD.alert) throw new Error(`the server sent an alert, level ${body[0]}, description ${body[1]}`);
          return { type: header[0], header, body };
        }
      }
      if (this.ended) throw this.ended;
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("nothing from the server within 10 s")), 10_000);
        this.waiting = () => { clearTimeout(timer); this.waiting = undefined; resolve(); };
      });
    }
  }
}

/** Splits a handshake byte stream into whole messages; what is left over is returned with them. */
function splitMessages(stream: Uint8Array): { messages: Uint8Array[]; rest: Uint8Array } {
  const messages: Uint8Array[] = [];
  let at = 0;
  while (stream.length - at >= 4) {
    const length = (stream[at + 1] << 16) | (stream[at + 2] << 8) | stream[at + 3];
    if (stream.length - at < 4 + length) break;
    messages.push(stream.slice(at, at + 4 + length));
    at += 4 + length;
  }
  return { messages, rest: stream.slice(at) };
}

/** Every line of the key log for one client random, by label. */
function logged(clientRandom: Uint8Array): Map<string, string> {
  const out = new Map<string, string>();
  for (const line of readFileSync(KEYLOG, "utf8").split("\n")) {
    const [label, random, secret] = line.trim().split(" ");
    if (secret && random?.toLowerCase() === hex(clientRandom)) out.set(label, secret.toLowerCase());
  }
  return out;
}

/** Labels separated by spaces, sorted; undefined where the variable is not set. */
function labelSet(labels: string | undefined): string[] | undefined {
  return labels === undefined ? undefined : labels.split(" ").filter((label) => label !== "").sort();
}

/**
 * The labels logged for one client random, sorted, once they are the expected ones or after 2 s: a server may write a
 * secret to its key log just after it has sent the record that needed it.
 */
async function labelsOnceLogged(clientRandom: Uint8Array, expected: string[]): Promise<string[]> {
  let labels = [...logged(clientRandom).keys()].sort();
  for (let i = 0; i < 20 && labels.join(" ") !== expected.join(" "); i++) {
    await new Promise((resolve) => setTimeout(resolve, 100));
    labels = [...logged(clientRandom).keys()].sort();
  }
  return labels;
}

describe.skipIf(!PORT || !KEYLOG || !SERVER_CERT)(`the page's TLS code completes a handshake with ${PEER} and checks it as the client`, () => {
  it.each(HYBRID_GROUPS)(`over %s: ${SERVER_SET} CertificateVerify, both Finished, the application keys and every logged secret`, async (group) => {
    const keys = clientShare(group, random);
    const clientRandom = random(32);
    const clientHello = writeClientHello({
      random: clientRandom, sessionId: random(32), cipherSuites: [TLS_AES_128_GCM_SHA256],
      extensions: clientHelloExtensions([GROUPS[group]], SCHEMES, [{ group: GROUPS[group], share: keys.share }]),
    });
    const socket = connect(PORT, "127.0.0.1");
    const reader = new RecordReader(socket);
    try {
      await new Promise<void>((resolve, reject) => { socket.once("connect", resolve); socket.once("error", reject); });
      socket.write(concat(Uint8Array.of(RECORD.handshake, 0x03, 0x01, clientHello.length >> 8, clientHello.length & 0xff), clientHello));

      // The ServerHello, in the clear; from it, the shared secret and the server's handshake traffic key.
      const first = await reader.next();
      expect([first.type, first.body[0]]).toEqual([RECORD.handshake, HANDSHAKE.serverHello]);
      const serverHello = first.body.slice(0, 4 + ((first.body[1] << 16) | (first.body[2] << 8) | first.body[3]));
      expect(readServerHello(serverHello).cipherSuite).toBe(TLS_AES_128_GCM_SHA256);
      const share = readServerKeyShare(extension(readServerHello(serverHello).extensions, EXTENSION.keyShare)!);
      expect(share.group).toBe(GROUPS[group]);
      const { sharedSecret } = clientFinish(keys, share.share);
      const serverHandshake = trafficKeys(keySchedule(sharedSecret, { clientHello, serverHello, serverFlight: [] }).serverHandshakeTrafficSecret);

      // The protected flight, up to the server's Finished. A server in middlebox compatibility mode also sends one
      // change_cipher_spec record, unprotected (RFC 9846 Appendix E.4).
      const flight: Uint8Array[] = [];
      let stream: Uint8Array = new Uint8Array(0);
      for (let seq = 0; flight.at(-1)?.[0] !== HANDSHAKE.finished;) {
        const r = await reader.next();
        if (r.type === RECORD.changeCipherSpec) continue;
        expect(r.type).toBe(RECORD.applicationData);
        const inner = openRecord(serverHandshake, seq++, r);
        expect(inner.type).toBe(RECORD.handshake);
        const split = splitMessages(concat(stream, inner.content));
        stream = split.rest;
        flight.push(...split.messages);
      }
      expect(flight.map((m) => m[0])).toEqual([HANDSHAKE.encryptedExtensions, HANDSHAKE.certificate, HANDSHAKE.certificateVerify,
        HANDSHAKE.finished]);
      const [ee, cert, cv, fin] = flight;

      // The Certificate holds the certificates the server was given, in their order: the end entity first, of the set
      // expected. The end entity is compared first, so a certificate the server was not given fails on this line.
      const chain = readCertificateMessage(cert);
      expect(equalBytes(chain[0], pemBlocks(readFileSync(SERVER_CERT, "utf8"), "CERTIFICATE")[0])).toBe(true);
      expect(chain.map((c) => hex(c))).toEqual(pemBlocks(readFileSync(SERVER_CERT, "utf8"), "CERTIFICATE").map((c) => hex(c)));
      const leaf = readCertificate(chain[0]);
      const set = ML_DSA[leaf.spkiOid];
      expect(set?.name).toBe(SERVER_SET);

      // CertificateVerify: the set's scheme over 64 spaces, the context string, a zero byte and the transcript hash.
      const cvRead = readCertificateVerify(cv);
      expect(cvRead.scheme).toBe(SCHEME_OF_SET[SERVER_SET]);
      const content = certificateVerifyContent(transcriptHash(clientHello, serverHello, ee, cert));
      expect(verifyMlDsa(set, leaf.publicKey, content, cvRead.signature)).toBe(true);
      const changedSignature = cvRead.signature.slice();
      changedSignature[10] ^= 1;
      expect(verifyMlDsa(set, leaf.publicKey, content, changedSignature)).toBe(false);
      const changedContent = content.slice();
      changedContent[content.length - 1] ^= 1;
      expect(verifyMlDsa(set, leaf.publicKey, changedContent, cvRead.signature)).toBe(false);

      // The server's Finished: HMAC(finished_key, transcript hash) with the server's handshake traffic secret.
      const draft = keySchedule(sharedSecret, { clientHello, serverHello, serverFlight: [ee, cert, cv, fin] });
      expect(hex(readFinished(fin))).toBe(hex(verifyData(draft.serverHandshakeTrafficSecret, transcriptHash(clientHello, serverHello, ee, cert, cv))));
      expect(equalBytes(readFinished(fin), verifyData(draft.serverHandshakeTrafficSecret, transcriptHash(clientHello, serverHello, ee, cert))))
        .toBe(false);

      // What the server has logged by its Finished, before it can have the client's.
      if (LOGGED_BEFORE_CLIENT_FINISHED) {
        expect(await labelsOnceLogged(clientRandom, LOGGED_BEFORE_CLIENT_FINISHED)).toEqual(LOGGED_BEFORE_CLIENT_FINISHED);
      }

      // The client's Finished, under the client's handshake traffic key, and a line under its application traffic key.
      const clientFinished = handshakeMessage(HANDSHAKE.finished,
        verifyData(draft.clientHandshakeTrafficSecret, draft.transcriptHashToServerFinished));
      const schedule = keySchedule(sharedSecret, { clientHello, serverHello, serverFlight: [ee, cert, cv, fin], clientFinished });
      socket.write(sealRecord(trafficKeys(schedule.clientHandshakeTrafficSecret), 0, RECORD.handshake, clientFinished));
      socket.write(sealRecord(trafficKeys(schedule.clientApplicationTrafficSecret), 0, RECORD.applicationData, new TextEncoder().encode(REQUEST)));

      // The answer, under the server's application traffic key, in one record or more; a NewSessionTicket may come first.
      const serverApplication = trafficKeys(schedule.serverApplicationTrafficSecret);
      let echo = "";
      for (let seq = 0; !complete(echo);) {
        const inner = openRecord(serverApplication, seq++, await reader.next());
        if (inner.type === RECORD.handshake && inner.content[0] === NEW_SESSION_TICKET) continue;
        expect(inner.type).toBe(RECORD.applicationData);
        echo += new TextDecoder().decode(inner.content);
      }
      if (S2ND) {
        expect(echo).toMatch(/^HTTP\/1\.1 200 OK\r\nContent-Length: \d+\r\n\r\n/);
        expect(echo).toContain(`Key Exchange Group: ${group}\n`);
        expect(echo).toContain("Cipher negotiated: TLS_AES_128_GCM_SHA256\n");
      } else {
        expect(echo).toBe(ANSWER);
      }

      // Every secret the server logged for this connection is the page's: the four traffic secrets at least (Erlang/OTP
      // 29 logs these and not the exporter secret), and the exporter secret too if the server logs it (GnuTLS and NSS do).
      if (LOGGED_AT_END) expect(await labelsOnceLogged(clientRandom, LOGGED_AT_END)).toEqual(LOGGED_AT_END);
      const ours: { [label: string]: Uint8Array } = {
        CLIENT_HANDSHAKE_TRAFFIC_SECRET: schedule.clientHandshakeTrafficSecret,
        SERVER_HANDSHAKE_TRAFFIC_SECRET: schedule.serverHandshakeTrafficSecret,
        CLIENT_TRAFFIC_SECRET_0: schedule.clientApplicationTrafficSecret,
        SERVER_TRAFFIC_SECRET_0: schedule.serverApplicationTrafficSecret,
        EXPORTER_SECRET: schedule.exporterSecret,
      };
      const log = logged(clientRandom);
      expect(TRAFFIC_SECRETS.filter((label) => !log.has(label))).toEqual([]);
      expect([...log.keys()].filter((label) => !(label in ours))).toEqual([]);
      for (const [label, secret] of log) expect(`${label} ${secret}`).toBe(`${label} ${hex(ours[label])}`);
    } finally {
      socket.destroy();
    }
  }, 30_000);
});
