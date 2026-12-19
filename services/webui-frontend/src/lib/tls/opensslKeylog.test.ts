/**
 * The page's TLS code against another TLS 1.3 server: OpenSSL (the CI job tls-demo, checklist row 4.4g.9) and Go's crypto/tls
 * (the CI job enterprise-pki, tools/tls/go_keylog_server.go, row 4.4g.11). For each hybrid of RFC 10024, a ClientHello
 * this code makes goes to the server over TCP, and the server's ServerHello comes back. The client's
 * handshake traffic secrets, computed here from that ServerHello, must be the ones the server writes to its key log.
 * This code computes them from the shared secret it puts together (the ML-KEM part decapsulated and the ECDH part
 * computed, in the group's order) and from the hash of the two messages. They depend on every byte of the shared secret,
 * so a part out of order, of the wrong length or computed differently would show. Nothing past the ServerHello is read:
 * the handshake traffic secrets need only these two messages, so the record layer the page leaves out is not needed.
 *
 * Runs only with TLS_INTEROP_PORT (the server's port on 127.0.0.1) and TLS_KEYLOG (its key log) set; TLS_PEER names the
 * server in the test's title (OpenSSL by default), and TLS_GROUPS the hybrids to run, separated by spaces (RFC 10024's
 * three unless it is set; the CI job mlkem1024x448 names MLKEM1024X448, rows 4.4g.44 and 4.4g.45).
 *
 * Botan 3.14.1 (the CI job enterprise-pki, tools/tls/botan_keylog_server.cpp, row 4.4g.14) does not sign with ML-DSA in
 * TLS, so with TLS_ALSO_OFFER_ECDSA=1 the ClientHello also offers ecdsa_secp256r1_sha256, after the ML-DSA schemes, and
 * Botan authenticates with an ECDSA P-256 certificate. The signature scheme does not enter the handshake traffic
 * secrets: they depend on the key exchange and the two hello messages only. The commit of Botan's master that adds
 * ML-DSA to its TLS (the same job and server, row 4.4g.17, a pre-release check ahead of Botan 3.15.0) signs with an
 * ML-DSA-65 certificate, so its run offers the ML-DSA schemes only, and serverFlight.test.ts completes the handshake.
 *
 * Erlang/OTP 29's ssl (the CI job enterprise-pki, tools/tls/erlang_keylog_server.escript, row 4.4g.15) signs with its
 * ML-DSA-65 certificate; with it, serverFlight.test.ts goes on past the ServerHello and completes the handshake.
 *
 * GnuTLS 3.8.14's gnutls-serv (the same job, tools/tls/gnutls_keylog_server.sh, row 4.4g.16) signs with ML-DSA-65 too,
 * and serverFlight.test.ts completes the handshake with it as well. Its ML-KEM and ML-DSA are leancrypto's, built into
 * libgnutls, and its ECDH is Nettle's, where Erlang's are the OpenSSL it links.
 *
 * NSS 3.135's selfserv (the CI job nss, row 4.4g.18), Mozilla's TLS code built from its release tarball, serves the TLS
 * demo's ML-DSA chain and signs with its ML-DSA-44 end entity; serverFlight.test.ts completes the handshake with it too.
 * Its ML-KEM and ML-DSA are NSS's freebl, vendored from libcrux.
 */
import { readFileSync } from "node:fs";
import { connect } from "node:net";
import { describe, expect, it } from "vitest";
import { hex } from "../pki/der";
import { clientFinish, clientShare, GROUPS } from "./hybrid";
import { keySchedule } from "./keySchedule";
import {
  clientHelloExtensions, EXTENSION, extension, readServerHello, readServerKeyShare, SIGNATURE_SCHEME, TLS_AES_128_GCM_SHA256,
  writeClientHello,
} from "./messages";
import { hybridsNamed } from "./testRecords";

const PORT = Number(process.env.TLS_INTEROP_PORT ?? 0);
const KEYLOG = process.env.TLS_KEYLOG ?? "";
const PEER = process.env.TLS_PEER ?? "OpenSSL";
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
/** The random of a ServerHello that is a HelloRetryRequest: SHA-256 of "HelloRetryRequest" (RFC 9846 section 4.2.3). */
const HELLO_RETRY = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";
/** RFC 10024's three hybrids, or those TLS_GROUPS names, separated by spaces (MLKEM1024X448 for the CI job mlkem1024x448). */
const HYBRID_GROUPS = hybridsNamed(process.env.TLS_GROUPS);
/** RFC 9846 section 4.3.3's ecdsa_secp256r1_sha256, offered only to a server that cannot sign with ML-DSA. */
const ECDSA_SECP256R1_SHA256 = 0x0403;
const SCHEMES = [SIGNATURE_SCHEME.mldsa44, SIGNATURE_SCHEME.mldsa65, SIGNATURE_SCHEME.mldsa87,
  ...(process.env.TLS_ALSO_OFFER_ECDSA === "1" ? [ECDSA_SECP256R1_SHA256] : [])];

/** Sends the ClientHello in a handshake record and returns the ServerHello from the first record that comes back. */
function exchange(clientHello: Uint8Array): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const socket = connect(PORT, "127.0.0.1");
    let got = Buffer.alloc(0);
    let finished = false;
    const done = (error?: Error, serverHello?: Uint8Array) => {
      if (finished) return;
      finished = true;
      socket.destroy();
      if (error) reject(error);
      else resolve(serverHello!);
    };
    socket.setTimeout(10_000, () => done(new Error("no ServerHello within 10 s")));
    socket.on("error", (e) => done(e));
    socket.on("connect", () => {
      // A handshake record (22), legacy_record_version 0x0301 as a ClientHello's record may carry it.
      socket.write(Buffer.concat([Buffer.from([0x16, 0x03, 0x01, clientHello.length >> 8, clientHello.length & 0xff]), clientHello]));
    });
    socket.on("data", (chunk: Buffer) => {
      got = Buffer.concat([got, chunk]);
      if (got.length < 5 || got.length < 5 + got.readUInt16BE(3)) return;
      const payload = got.subarray(5, 5 + got.readUInt16BE(3));
      if (got[0] === 0x15) return done(new Error(`the server sent an alert, level ${payload[0]}, description ${payload[1]}`));
      if (got[0] !== 0x16 || payload[0] !== 2) return done(new Error(`not a ServerHello: record type ${got[0]}, message type ${payload[0]}`));
      const length = (payload[1] << 16) | (payload[2] << 8) | payload[3];
      done(undefined, Uint8Array.from(payload.subarray(0, 4 + length)));
    });
  });
}

/** The secret of a key log line `label client_random secret` (the SSLKEYLOGFILE format) for one client random. */
function logged(label: string, clientRandom: Uint8Array): string | undefined {
  const line = readFileSync(KEYLOG, "utf8").split("\n").find((l) => l.startsWith(`${label} ${hex(clientRandom)} `));
  return line?.trim().split(" ")[2]?.toLowerCase();
}

describe.skipIf(!PORT || !KEYLOG)(`the page's TLS code and ${PEER} reach the same handshake traffic secrets`, () => {
  it.each(HYBRID_GROUPS)("over %s", async (group) => {
    const keys = clientShare(group, random);
    const clientRandom = random(32);
    const clientHello = writeClientHello({
      random: clientRandom, sessionId: random(32), cipherSuites: [TLS_AES_128_GCM_SHA256],
      extensions: clientHelloExtensions([GROUPS[group]], SCHEMES, [{ group: GROUPS[group], share: keys.share }]),
    });
    const serverHello = await exchange(clientHello);
    const sh = readServerHello(serverHello);
    expect(hex(sh.random)).not.toBe(HELLO_RETRY);
    expect(sh.cipherSuite).toBe(TLS_AES_128_GCM_SHA256);
    const share = readServerKeyShare(extension(sh.extensions, EXTENSION.keyShare)!);
    expect(share.group).toBe(GROUPS[group]);
    const { sharedSecret } = clientFinish(keys, share.share);
    const schedule = keySchedule(sharedSecret, { clientHello, serverHello, serverFlight: [] });
    // The server logs its handshake secrets once it has sent the ServerHello; give the file a moment.
    for (let i = 0; i < 20 && !logged("SERVER_HANDSHAKE_TRAFFIC_SECRET", clientRandom); i++) await new Promise((r) => setTimeout(r, 100));
    expect(logged("CLIENT_HANDSHAKE_TRAFFIC_SECRET", clientRandom)).toBe(hex(schedule.clientHandshakeTrafficSecret));
    expect(logged("SERVER_HANDSHAKE_TRAFFIC_SECRET", clientRandom)).toBe(hex(schedule.serverHandshakeTrafficSecret));
  }, 30_000);
});
