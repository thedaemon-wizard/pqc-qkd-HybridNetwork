/**
 * The page's external-PSK handshake against OpenSSL 3.5's s_server (the CI job tls-demo, checklist row 4.4g.28): the
 * server is given the lab PSK with `-psk` and `-psk_identity` (psk.ts), the three hybrids of RFC 10024 with `-groups`,
 * a key log and `-rev`, which answers each line reversed.
 *
 * For each hybrid, a ClientHello pskHandshake.ts makes (psk_dhe_ke alone, pre_shared_key last with the lab PSK's
 * identity and binder) goes to the server over TCP. The ServerHello must take the PSK (identity 0) with a key share of
 * the group; from it the client's side of /tls computes the hybrid secret and, with the PSK, the schedule; the records
 * that follow, opened with the server's handshake traffic key, must hold EncryptedExtensions and the server's Finished
 * and no Certificate, so that a server that had ignored the PSK and fallen back to its certificate would fail here; the
 * Finished must be the client's own HMAC. The client's Finished and one line go back, the line must come back reversed
 * under the server's application traffic key, and every secret the server logged must be the page's. OpenSSL's server
 * took the PSK's binder, so it computed the binder key with "ext binder" as the page does.
 *
 * Then the ways of breaking the run that stop the page's own server (PSK_TAMPERS, stops "server") are sent to OpenSSL,
 * over X25519MLKEM768, and it must answer each with the alert the page's server sends: decrypt_error (51) for a binder
 * changed by one byte, for a client holding another key under the identity and for the binder key's resumption label,
 * and illegal_parameter (47) for a pre_shared_key that is not the last extension.
 *
 * The records are opened and sealed by the few lines below (AES-128-GCM, RFC 9846 sections 5.2 and 5.3), as
 * serverFlight.test.ts does for its servers; the page leaves the record layer out.
 *
 * Runs only with TLS_INTEROP_PORT (the server's port on 127.0.0.1), TLS_KEYLOG (its key log) and TLS_PSK_HEX (the PSK
 * the server was given, in hex) set; TLS_PEER names the server.
 */
import { gcm } from "@noble/ciphers/aes.js";
import { readFileSync } from "node:fs";
import { connect, type Socket } from "node:net";
import { describe, expect, it } from "vitest";
import { concat, hex } from "../pki/der";
import { clientFinish } from "./hybrid";
import { BINDER_LABEL, HANDSHAKE, handshakeMessage, keySchedule, trafficKeys, transcriptHash, verifyData } from "./keySchedule";
import { readFinished } from "./messages";
import { labPsk } from "./psk";
import { checkPskServerHello, PSK_GROUPS, PSK_TAMPERS, pskClientHello } from "./pskHandshake";

const PORT = Number(process.env.TLS_INTEROP_PORT ?? 0);
const KEYLOG = process.env.TLS_KEYLOG ?? "";
const PSK_HEX = (process.env.TLS_PSK_HEX ?? "").toLowerCase();
const PEER = process.env.TLS_PEER ?? "OpenSSL";
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const RECORD = { changeCipherSpec: 20, alert: 21, handshake: 22, applicationData: 23 } as const;
const NEW_SESSION_TICKET = 4;
const LINE = "a line from the page's TLS code over a PSK\n";
/** The TLS alert descriptions (RFC 9846 section 6) the page's server sends for the ways of breaking it. */
const ALERT_CODE = { illegal_parameter: 47, decrypt_error: 51 } as const;
const psk = labPsk();

interface Keys { key: Uint8Array; iv: Uint8Array }
interface TlsRecord { type: number; header: Uint8Array; body: Uint8Array }

/** The per-record nonce: the IV XORed with the 64-bit record sequence number (RFC 9846 section 5.3). */
function nonce(iv: Uint8Array, seq: number): Uint8Array {
  const n = iv.slice();
  for (let i = 0, s = seq; i < 8; i++, s = Math.floor(s / 256)) n[11 - i] ^= s & 0xff;
  return n;
}

function openRecord(keys: Keys, seq: number, r: TlsRecord): { type: number; content: Uint8Array } {
  const inner = gcm(keys.key, nonce(keys.iv, seq), r.header).decrypt(r.body);
  let end = inner.length;
  while (end > 0 && inner[end - 1] === 0) end--;
  if (end === 0) throw new Error("a protected record with no content type");
  return { type: inner[end - 1], content: inner.subarray(0, end - 1) };
}

function sealRecord(keys: Keys, seq: number, type: number, content: Uint8Array): Uint8Array {
  const length = content.length + 1 + 16;
  const header = Uint8Array.of(RECORD.applicationData, 0x03, 0x03, length >> 8, length & 0xff);
  return concat(header, gcm(keys.key, nonce(keys.iv, seq), header).encrypt(concat(content, Uint8Array.of(type))));
}

/** An alert the server sent, by its description. */
class AlertReceived extends Error {
  constructor(readonly description: number) {
    super(`the server sent alert ${description}`);
  }
}

/** Reads whole records from a socket, one at a time; an alert record (in the clear) throws AlertReceived. */
class RecordReader {
  private buffer: Uint8Array = new Uint8Array(0);
  private waiting?: () => void;
  private ended?: Error;

  constructor(socket: Socket) {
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
          if (header[0] === RECORD.alert) throw new AlertReceived(body[1]);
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
    const [label, r, secret] = line.trim().split(" ");
    if (secret && r?.toLowerCase() === hex(clientRandom)) out.set(label, secret.toLowerCase());
  }
  return out;
}

async function opened(): Promise<{ socket: Socket; reader: RecordReader }> {
  const socket = connect(PORT, "127.0.0.1");
  const reader = new RecordReader(socket);
  await new Promise<void>((resolve, reject) => { socket.once("connect", resolve); socket.once("error", reject); });
  return { socket, reader };
}

const handshakeRecord = (message: Uint8Array) =>
  concat(Uint8Array.of(RECORD.handshake, 0x03, 0x01, message.length >> 8, message.length & 0xff), message);

/** The client random of a ClientHello: the 32 bytes after its type, length and legacy_version. */
const clientRandomOf = (clientHello: Uint8Array) => clientHello.subarray(6, 38);

describe.skipIf(!PORT || !KEYLOG || !PSK_HEX)(`the page's external-PSK handshake and ${PEER}`, () => {
  it("are given the same PSK: the lab's, 32 bytes", () => {
    expect(hex(psk.key)).toBe(PSK_HEX);
  });

  it.each(PSK_GROUPS)("over %s: the server takes the PSK, sends no certificate, and every logged secret is the page's", async (group) => {
    const hello = pskClientHello(group, psk, random);
    const { socket, reader } = await opened();
    try {
      socket.write(handshakeRecord(hello.clientHello));

      // The ServerHello, in the clear: it must take the PSK, with a key share of the group (pskHandshake.ts's checks).
      const first = await reader.next();
      expect([first.type, first.body[0]]).toEqual([RECORD.handshake, HANDSHAKE.serverHello]);
      const serverHello = first.body.slice(0, 4 + ((first.body[1] << 16) | (first.body[2] << 8) | first.body[3]));
      const serverShare = checkPskServerHello(serverHello, 1, group);
      const { sharedSecret } = clientFinish(hello.keys, serverShare);
      const pskInput = { key: psk.key, kind: "external" as const };
      const draft0 = keySchedule(sharedSecret, { clientHello: hello.clientHello, serverHello, serverFlight: [] }, pskInput);
      const serverHandshake = trafficKeys(draft0.serverHandshakeTrafficSecret);

      // The protected flight up to the server's Finished: EncryptedExtensions and Finished only, as a PSK handshake has
      // it (RFC 9846 section 2.2). A change_cipher_spec record may come first (middlebox compatibility, Appendix E.4).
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
      expect(flight.map((m) => m[0])).toEqual([HANDSHAKE.encryptedExtensions, HANDSHAKE.finished]);
      const [ee, fin] = flight;
      expect(hex(readFinished(fin))).toBe(hex(verifyData(draft0.serverHandshakeTrafficSecret, transcriptHash(hello.clientHello, serverHello, ee))));

      // The client's Finished under its handshake traffic key, then one line under its application traffic key.
      const draft = keySchedule(sharedSecret, { clientHello: hello.clientHello, serverHello, serverFlight: [ee, fin] }, pskInput);
      const clientFinished = handshakeMessage(HANDSHAKE.finished, verifyData(draft.clientHandshakeTrafficSecret, draft.transcriptHashToServerFinished));
      const schedule = keySchedule(sharedSecret, { clientHello: hello.clientHello, serverHello, serverFlight: [ee, fin], clientFinished }, pskInput);
      socket.write(sealRecord(trafficKeys(schedule.clientHandshakeTrafficSecret), 0, RECORD.handshake, clientFinished));
      socket.write(sealRecord(trafficKeys(schedule.clientApplicationTrafficSecret), 0, RECORD.applicationData, new TextEncoder().encode(LINE)));

      // -rev answers the line with its characters reversed and a newline; a NewSessionTicket may come first.
      const want = `${[...LINE.trimEnd()].reverse().join("")}\n`;
      const serverApplication = trafficKeys(schedule.serverApplicationTrafficSecret);
      let echo = "";
      for (let seq = 0; echo.length < want.length;) {
        const inner = openRecord(serverApplication, seq++, await reader.next());
        if (inner.type === RECORD.handshake && inner.content[0] === NEW_SESSION_TICKET) continue;
        expect(inner.type).toBe(RECORD.applicationData);
        echo += new TextDecoder().decode(inner.content);
      }
      expect(echo).toBe(want);

      // Every secret the server logged for this connection is the page's, the five of a 1-RTT handshake at least.
      const ours: { [label: string]: Uint8Array } = {
        CLIENT_HANDSHAKE_TRAFFIC_SECRET: schedule.clientHandshakeTrafficSecret,
        SERVER_HANDSHAKE_TRAFFIC_SECRET: schedule.serverHandshakeTrafficSecret,
        CLIENT_TRAFFIC_SECRET_0: schedule.clientApplicationTrafficSecret,
        SERVER_TRAFFIC_SECRET_0: schedule.serverApplicationTrafficSecret,
        EXPORTER_SECRET: schedule.exporterSecret,
      };
      let log = logged(clientRandomOf(hello.clientHello));
      for (let i = 0; i < 20 && log.size < Object.keys(ours).length; i++) {
        await new Promise((r) => setTimeout(r, 100));
        log = logged(clientRandomOf(hello.clientHello));
      }
      expect([...log.keys()].sort()).toEqual(Object.keys(ours).sort());
      for (const [label, secret] of log) expect(`${label} ${secret}`).toBe(`${label} ${hex(ours[label])}`);
    } finally {
      socket.destroy();
    }
  }, 30_000);

  const refusals = PSK_TAMPERS.filter((t) => t.stops === "server");
  it.each(refusals.map((t) => [t.label, t.id, t.alert] as const))("refuses as the page's server does: %s", async (_label, id, alert) => {
    // The page's server holds another key in psk-server-key; against OpenSSL the client holds it, which breaks the same check.
    const other = { identity: psk.identity, key: Uint8Array.from(psk.key, (v, i) => (i === psk.key.length - 1 ? v ^ 0x01 : v)) };
    const hello = pskClientHello("X25519MLKEM768", id === "psk-server-key" ? other : psk, random, {
      label: id === "psk-res-binder" ? BINDER_LABEL.resumption : undefined,
      changeBinder: id === "psk-binder", pskNotLast: id === "psk-not-last",
    });
    const { socket, reader } = await opened();
    try {
      socket.write(handshakeRecord(hello.clientHello));
      const answer = await reader.next().then((r) => `record ${r.type}`, (e) => e);
      expect(answer).toBeInstanceOf(AlertReceived);
      expect((answer as AlertReceived).description).toBe(ALERT_CODE[alert]);
    } finally {
      socket.destroy();
    }
  }, 30_000);
});
