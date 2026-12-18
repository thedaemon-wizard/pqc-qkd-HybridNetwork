/**
 * The page's TLS code completes a TLS 1.3 handshake with another TLS 1.3 server: Erlang/OTP 29's ssl (the CI job
 * enterprise-pki, tools/tls/erlang_keylog_server.escript, checklist row 4.4g.15), GnuTLS 3.8.14's gnutls-serv
 * (the same job, tools/tls/gnutls_keylog_server.sh, row 4.4g.16), the commit of Botan's master that adds ML-DSA to its
 * TLS (the same job, tools/tls/botan_keylog_server.cpp, row 4.4g.17, a pre-release check ahead of Botan 3.15.0),
 * NSS 3.134's selfserv (the CI job nss, row 4.4g.18), s2n-tls 1.7.16's s2nd with AWS-LC 5.15.0 (the CI job
 * tls-demo, row 4.4g.26), a wolfSSL 5.9.4 server (the CI job wolfssl, tools/tls/wolfssl_keylog.c, row 4.4g.30), the
 * JDK's SunJSSE (the CI job jdk, tools/jdk/TlsEchoServer.java, row 4.4g.32) and Conscrypt 2.10.0's (the CI job
 * conscrypt, tools/conscrypt/ConscryptTlsServer.java, row 4.4g.39).
 *
 * opensslKeylog.test.ts stops at the ServerHello. This goes on. For each hybrid of RFC 10024 (or those TLS_GROUPS
 * names, separated by spaces: Conscrypt's BoringSSL has X25519MLKEM768 alone of the three), a ClientHello this code
 * makes (offering the ML-DSA signature schemes only, unless the server is one that signs with ECDSA, below) goes to the
 * server over TCP; from the ServerHello the client's side of /tls computes the shared secret and the server's handshake
 * traffic key, and with it this test opens the records that
 * follow (AES-128-GCM, RFC 9846 sections 5.2 and 5.3; the page leaves the record layer out, so the few lines that open
 * and seal a record are in testRecords.ts, which no page imports). The messages inside are checked with the page's own
 * functions, as runHandshake checks the flight of its in-tab server: the Certificate holds the certificates the server
 * was given, as TLS_SERVER_CERT has them, its end entity first and of the ML-DSA set TLS_SERVER_SET names (ML-DSA-65
 * unless it is set: Erlang and GnuTLS serve one ML-DSA-65 certificate, selfserv the TLS demo's ML-DSA-44 end entity
 * and the ML-DSA-65 root that signed it, wolfSSL an ML-DSA-87 end entity and the ML-DSA-65 root that signed it, both
 * made by /pki's library); its CertificateVerify, with that set's SignatureScheme, verifies over the transcript hash
 * (verifyMlDsa, section 4.5.2); the Finished is the HMAC the client computes (section 4.5.3). A changed byte of the
 * signature or of the signed content must not verify, and a Finished over a shorter transcript must not match, so a
 * check that passed anything would show.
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
 * The JDK's SunJSSE has no ML-DSA SignatureScheme, so it serves an ECDSA P-256 end entity: with TLS_SERVER_SET=ECDSA-P256
 * the ClientHello offers ecdsa_secp256r1_sha256 after the ML-DSA schemes, and the CertificateVerify is verified with
 * that scheme by /pki's own ECDSA (verifyTraditional, the code that checks a composite's traditional half). The JDK writes
 * no key log either, and nor does Conscrypt, so with TLS_EXPORTER_LABEL set the server is to send, after the echoed
 * line, "exporter " and 32 bytes in hex of TLS-Exporter(that label, the line without its newline, 32) from its
 * exporter_secret (RFC 9846 section 7.5), and the page's must be the same: the exporter_secret depends on the shared
 * secret and on every message up to the server's Finished, and the records already show the four traffic secrets agree,
 * each side opening what the other sealed.
 *
 * Runs only with TLS_INTEROP_PORT (the server's port on 127.0.0.1), TLS_SERVER_CERT (the PEM certificates it serves,
 * its end entity first) and TLS_KEYLOG (its key log) or TLS_EXPORTER_LABEL set; TLS_PEER names the server in the
 * test's title.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { readFileSync } from "node:fs";
import { connect } from "node:net";
import { describe, expect, it } from "vitest";
import { type EcCurve, verifyTraditional } from "../pki/composite";
import { concat, equalBytes, hex, pemBlocks } from "../pki/der";
import { ML_DSA, verifyMlDsa } from "../pki/mldsaKeys";
import { ecdsaKey } from "../pki/traditional";
import { readCertificate } from "../pki/x509";
import { clientFinish, clientShare, GROUPS, type HybridName } from "./hybrid";
import {
  deriveSecret, HANDSHAKE, handshakeMessage, hkdfExpandLabel, keySchedule, trafficKeys, transcriptHash, verifyData,
} from "./keySchedule";
import {
  certificateVerifyContent, clientHelloExtensions, EXTENSION, extension, readCertificateMessage, readCertificateVerify,
  readFinished, readServerHello, readServerKeyShare, SIGNATURE_SCHEME, TLS_AES_128_GCM_SHA256, writeClientHello,
} from "./messages";
import { openRecord, RECORD, RecordReader, sealRecord, splitMessages } from "./testRecords";

const PORT = Number(process.env.TLS_INTEROP_PORT ?? 0);
const KEYLOG = process.env.TLS_KEYLOG ?? "";
const SERVER_CERT = process.env.TLS_SERVER_CERT ?? "";
const PEER = process.env.TLS_PEER ?? "the server";
/** The ML-DSA set of the server's end entity, whose SignatureScheme its CertificateVerify must use. */
const SERVER_SET = process.env.TLS_SERVER_SET ?? "ML-DSA-65";
const SCHEME_OF_SET: { [set: string]: number } = {
  "ML-DSA-44": SIGNATURE_SCHEME.mldsa44, "ML-DSA-65": SIGNATURE_SCHEME.mldsa65, "ML-DSA-87": SIGNATURE_SCHEME.mldsa87,
};
/** The ECDSA end entity a server without ML-DSA in its TLS serves, and its scheme (RFC 9846 section 4.3.3). */
const ECDSA_SETS: { [set: string]: { curve: EcCurve; scheme: number } } = { "ECDSA-P256": { curve: "P-256", scheme: 0x0403 } };
const ECDSA = ECDSA_SETS[SERVER_SET];
/** The label of the exporter the server sends after the echoed line, where it writes no key log. */
const EXPORTER_LABEL = process.env.TLS_EXPORTER_LABEL ?? "";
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
const ALL_HYBRIDS: HybridName[] = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"];
/** The hybrids to run, one ClientHello each: all three, or those TLS_GROUPS names, separated by spaces. */
const HYBRID_GROUPS: HybridName[] = hybridsNamed(process.env.TLS_GROUPS);
const SCHEMES = [SIGNATURE_SCHEME.mldsa44, SIGNATURE_SCHEME.mldsa65, SIGNATURE_SCHEME.mldsa87, ...(ECDSA ? [ECDSA.scheme] : [])];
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
/** Whether the answer read so far is all of `answer`. */
function complete(echo: string, answer: string): boolean {
  if (!S2ND) return echo.length >= answer.length;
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

/** TLS-Exporter(label, context_value, length) from the exporter_secret (RFC 9846 section 7.5), over SHA-256. */
function tlsExporter(exporterSecret: Uint8Array, label: string, context: Uint8Array, length: number): Uint8Array {
  return hkdfExpandLabel(deriveSecret(exporterSecret, label, transcriptHash()), "exporter", sha256(context), length);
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

/** The hybrids `names` lists, in its order, or all three where it is not set; a name that is none of them is an error. */
function hybridsNamed(names: string | undefined): HybridName[] {
  if (names === undefined) return ALL_HYBRIDS;
  const listed = names.split(" ").filter((n) => n !== "");
  const unknown = listed.filter((n) => !(ALL_HYBRIDS as string[]).includes(n));
  if (unknown.length || !listed.length) throw new Error(`TLS_GROUPS names ${unknown.join(", ") || "no group"}; the hybrids are ${ALL_HYBRIDS.join(", ")}`);
  return listed as HybridName[];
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

const CHECKED = [KEYLOG ? "every logged secret" : "", EXPORTER_LABEL ? "the exporter" : ""].filter(Boolean).join(" and ");
describe.skipIf(!PORT || !SERVER_CERT || (!KEYLOG && !EXPORTER_LABEL))(`the page's TLS code completes a handshake with ${PEER} and checks it as the client`, () => {
  it.each(HYBRID_GROUPS)(`over %s: ${SERVER_SET} CertificateVerify, both Finished, the application keys and ${CHECKED}`, async (group) => {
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
      if (ECDSA) expect(ecdsaKey(leaf.spkiAlgorithm)).toEqual({ kind: "ecdsa", curve: ECDSA.curve });
      else expect(set?.name).toBe(SERVER_SET);
      const verifies = (m: Uint8Array, sig: Uint8Array) => (ECDSA
        ? verifyTraditional({ kind: "ecdsa", curve: ECDSA.curve }, leaf.publicKey, m, sig) : verifyMlDsa(set, leaf.publicKey, m, sig));

      // CertificateVerify: the set's scheme over 64 spaces, the context string, a zero byte and the transcript hash.
      const cvRead = readCertificateVerify(cv);
      expect(cvRead.scheme).toBe(ECDSA ? ECDSA.scheme : SCHEME_OF_SET[SERVER_SET]);
      const content = certificateVerifyContent(transcriptHash(clientHello, serverHello, ee, cert));
      expect(verifies(content, cvRead.signature)).toBe(true);
      const changedSignature = cvRead.signature.slice();
      changedSignature[10] ^= 1;
      expect(verifies(content, changedSignature)).toBe(false);
      const changedContent = content.slice();
      changedContent[content.length - 1] ^= 1;
      expect(verifies(changedContent, cvRead.signature)).toBe(false);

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
      // Where the server writes no key log, the exporter it computed for the line follows the line.
      const answer = ANSWER + (EXPORTER_LABEL
        ? `exporter ${hex(tlsExporter(schedule.exporterSecret, EXPORTER_LABEL, new TextEncoder().encode(LINE.trimEnd()), 32))}\n` : "");
      const serverApplication = trafficKeys(schedule.serverApplicationTrafficSecret);
      let echo = "";
      for (let seq = 0; !complete(echo, answer);) {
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
        expect(echo).toBe(answer);
      }

      // Every secret the server logged for this connection is the page's: the four traffic secrets at least (Erlang/OTP
      // 29 logs these and not the exporter secret), and the exporter secret too if the server logs it (GnuTLS and NSS do).
      if (!KEYLOG) return;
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
