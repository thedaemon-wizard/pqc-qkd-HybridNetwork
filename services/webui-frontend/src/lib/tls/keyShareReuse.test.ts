/**
 * What a TLS 1.3 server does with a ClientHello whose x25519 key share is the X25519 part of its X25519MLKEM768 key
 * share (checklist row 4.4g.24). RFC 9954 allows a client to reuse a component's share within one ClientHello, and
 * s2n-tls 1.7.15 does under some of its policies (row 4.4g.25), as rustls's aws-lc-rs client did by default before
 * 0.23.49 and does with a key-share selector that picks both groups (row 4.4g.22); RFC 9846 section 4.3.8 says each
 * key share MUST be generated independently, and that a server MAY check for violations and abort the handshake with
 * illegal_parameter.
 *
 * The page's TLS code sends two ClientHellos to the server on 127.0.0.1:TLS_INTEROP_PORT, each offering X25519MLKEM768
 * then x25519, with a key share for each: one whose x25519 share is the hybrid's own X25519 part ("reused"), and one
 * whose x25519 share comes from a key of its own ("independent"). It reads the first record back: a ServerHello (and
 * which group it took), a HelloRetryRequest, an alert (and its description), or the connection closing. Taking the
 * hybrid, it also computes the handshake traffic secrets from the ServerHello and, when TLS_KEYLOG is set, checks them
 * against the server's key log, so a server that took the hybrid is known to have used the hybrid's share.
 *
 * A third ClientHello is a control: the reused one with a second x25519 share added, from a key of its own, so the
 * x25519 group is offered twice, which RFC 9846 section 4.3.8 also forbids ("MUST NOT") and lets a server abort for.
 * A server that aborts on it reads the key_share list; if the same server takes the reused one, it checks the list's
 * groups and not whether the shares are independent.
 *
 * Each server's outcome is recorded: TLS_REUSE_EXPECT is the outcome CI expects of the reused ClientHello and
 * TLS_DUPLICATE_EXPECT of the control ("hybrid", "x25519", "retry", "alert:<description>" or "closed"), and the
 * independent one must reach the hybrid. With TLS_REUSE_RECORD set, one JSON line per run is appended to that file,
 * for the table the job prints.
 */
import { appendFileSync, readFileSync } from "node:fs";
import { connect } from "node:net";
import { describe, expect, it } from "vitest";
import { hex } from "../pki/der";
import { clientFinish, clientShare, GROUPS } from "./hybrid";
import { keySchedule } from "./keySchedule";
import {
  clientHelloExtensions, EXTENSION, extension, readServerHello, readServerKeyShare, SIGNATURE_SCHEME, TLS_AES_128_GCM_SHA256,
  writeClientHello,
} from "./messages";

const PORT = Number(process.env.TLS_INTEROP_PORT ?? 0);
const PEER = process.env.TLS_PEER ?? "OpenSSL";
const KEYLOG = process.env.TLS_KEYLOG ?? "";
const EXPECT = process.env.TLS_REUSE_EXPECT ?? "";
const DUPLICATE_EXPECT = process.env.TLS_DUPLICATE_EXPECT ?? "";
const RECORD = process.env.TLS_REUSE_RECORD ?? "";
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
/** The random of a ServerHello that is a HelloRetryRequest: SHA-256 of "HelloRetryRequest" (RFC 9846 section 4.2.3). */
const HELLO_RETRY = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";
/** ecdsa_secp256r1_sha256, offered after the ML-DSA schemes for a server that cannot sign with ML-DSA (as opensslKeylog.test.ts). */
const ECDSA_SECP256R1_SHA256 = 0x0403;
const RSA_PSS_RSAE_SHA256 = 0x0804;
const SCHEMES = [SIGNATURE_SCHEME.mldsa44, SIGNATURE_SCHEME.mldsa65, SIGNATURE_SCHEME.mldsa87, ECDSA_SECP256R1_SHA256, RSA_PSS_RSAE_SHA256];
/** The alert descriptions of RFC 9846 section 6 a server may send here. */
const ALERTS: Record<number, string> = {
  10: "unexpected_message", 40: "handshake_failure", 47: "illegal_parameter", 50: "decode_error", 70: "protocol_version",
  80: "internal_error", 109: "missing_extension",
};

type Outcome = { kind: "hybrid" | "x25519" | "retry" | "closed" } | { kind: "alert"; description: string }
  | { kind: "other"; detail: string };
const said = (o: Outcome) => (o.kind === "alert" ? `alert:${o.description}` : o.kind === "other" ? `other:${o.detail}` : o.kind);

/** Sends the ClientHello in a handshake record and reads the first record back. */
function exchange(clientHello: Uint8Array): Promise<{ outcome: Outcome; serverHello?: Uint8Array }> {
  return new Promise((resolve) => {
    const socket = connect(PORT, "127.0.0.1");
    let got = Buffer.alloc(0);
    let finished = false;
    const done = (outcome: Outcome, serverHello?: Uint8Array) => {
      if (finished) return;
      finished = true;
      socket.destroy();
      resolve({ outcome, serverHello });
    };
    socket.setTimeout(10_000, () => done({ kind: "other", detail: "nothing within 10 s" }));
    socket.on("error", () => done({ kind: "closed" }));
    socket.on("close", () => done({ kind: "closed" }));
    socket.on("connect", () => {
      socket.write(Buffer.concat([Buffer.from([0x16, 0x03, 0x01, clientHello.length >> 8, clientHello.length & 0xff]), clientHello]));
    });
    socket.on("data", (chunk: Buffer) => {
      got = Buffer.concat([got, chunk]);
      if (got.length < 5 || got.length < 5 + got.readUInt16BE(3)) return;
      const payload = got.subarray(5, 5 + got.readUInt16BE(3));
      if (got[0] === 0x15) return done({ kind: "alert", description: ALERTS[payload[1]] ?? `description ${payload[1]}` });
      if (got[0] !== 0x16 || payload[0] !== 2) return done({ kind: "other", detail: `record ${got[0]}, message ${payload[0]}` });
      const length = (payload[1] << 16) | (payload[2] << 8) | payload[3];
      const serverHello = Uint8Array.from(payload.subarray(0, 4 + length));
      const sh = readServerHello(serverHello);
      if (hex(sh.random) === HELLO_RETRY) return done({ kind: "retry" }, serverHello);
      const group = readServerKeyShare(extension(sh.extensions, EXTENSION.keyShare)!).group;
      done(group === GROUPS.X25519MLKEM768 ? { kind: "hybrid" } : group === GROUPS.x25519 ? { kind: "x25519" }
        : { kind: "other", detail: `group 0x${group.toString(16)}` }, serverHello);
    });
  });
}

function logged(label: string, clientRandom: Uint8Array): string | undefined {
  const line = readFileSync(KEYLOG, "utf8").split("\n").find((l) => l.startsWith(`${label} ${hex(clientRandom)} `));
  return line?.trim().split(" ")[2]?.toLowerCase();
}

/** One ClientHello offering X25519MLKEM768 then x25519, the x25519 share reused or from its own key, and what came back. */
async function offer(how: "reused" | "independent" | "duplicate") {
  const hybrid = clientShare("X25519MLKEM768", random);
  const own = clientShare("x25519", random);
  const x25519 = how === "independent" ? own.share : hybrid.share.slice(hybrid.share.length - 32);
  const clientRandom = random(32);
  const shares = [{ group: GROUPS.X25519MLKEM768, share: hybrid.share }, { group: GROUPS.x25519, share: x25519 }];
  if (how === "duplicate") shares.push({ group: GROUPS.x25519, share: own.share });
  const clientHello = writeClientHello({
    random: clientRandom, sessionId: random(32), cipherSuites: [TLS_AES_128_GCM_SHA256],
    extensions: clientHelloExtensions([GROUPS.X25519MLKEM768, GROUPS.x25519], SCHEMES, shares),
  });
  const { outcome, serverHello } = await exchange(clientHello);
  let keylogAgrees: boolean | null = null;
  if (serverHello && (outcome.kind === "hybrid" || outcome.kind === "x25519") && KEYLOG) {
    const keys = outcome.kind === "hybrid" ? hybrid : how === "independent" ? own
      : { ...own, ecdhPrivate: hybrid.ecdhPrivate, ecdhPublic: x25519, share: x25519 };
    const share = readServerKeyShare(extension(readServerHello(serverHello).extensions, EXTENSION.keyShare)!);
    const { sharedSecret } = clientFinish(keys, share.share);
    const schedule = keySchedule(sharedSecret, { clientHello, serverHello, serverFlight: [] });
    for (let i = 0; i < 20 && !logged("SERVER_HANDSHAKE_TRAFFIC_SECRET", clientRandom); i++) await new Promise((r) => setTimeout(r, 100));
    keylogAgrees = logged("CLIENT_HANDSHAKE_TRAFFIC_SECRET", clientRandom) === hex(schedule.clientHandshakeTrafficSecret)
      && logged("SERVER_HANDSHAKE_TRAFFIC_SECRET", clientRandom) === hex(schedule.serverHandshakeTrafficSecret);
  }
  if (RECORD) appendFileSync(RECORD, `${JSON.stringify({ peer: PEER, clientHello: how, outcome: said(outcome), keylogAgrees })}\n`);
  return { outcome, keylogAgrees };
}

describe.skipIf(!PORT || !EXPECT || !DUPLICATE_EXPECT)(`${PEER} and a ClientHello whose x25519 share reuses its X25519MLKEM768 share's X25519 key`, () => {
  it(`with the x25519 share from a key of its own, ${PEER} takes X25519MLKEM768`, async () => {
    const { outcome, keylogAgrees } = await offer("independent");
    expect(said(outcome)).toBe("hybrid");
    if (KEYLOG) expect(keylogAgrees).toBe(true);
  }, 30_000);

  it(`with the x25519 share the hybrid's own X25519 part, ${PEER} answers as CI expects (${EXPECT})`, async () => {
    const { outcome, keylogAgrees } = await offer("reused");
    expect(said(outcome)).toBe(EXPECT);
    if (KEYLOG && (outcome.kind === "hybrid" || outcome.kind === "x25519")) expect(keylogAgrees).toBe(true);
  }, 30_000);

  it(`with x25519 offered twice (the control), ${PEER} answers as CI expects (${DUPLICATE_EXPECT})`, async () => {
    const { outcome } = await offer("duplicate");
    expect(said(outcome)).toBe(DUPLICATE_EXPECT);
  }, 30_000);
});
