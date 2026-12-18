/**
 * Test support only: it needs Node, and no page imports it. The page leaves the TLS record layer out (it shows the
 * handshake messages as they are before encryption); the CI-only tests that meet another TLS 1.3 implementation over
 * TCP need the few lines that open and seal a record with AES-128-GCM, its payload protection and per-record nonce
 * (RFC 9846 sections 5.2 and 5.3), and read whole records and handshake messages: serverFlight.test.ts, where the
 * page's code is the client, and clientFlight.test.ts, where it is the server.
 */
import { gcm } from "@noble/ciphers/aes.js";
import type { Socket } from "node:net";
import { concat } from "../pki/der";
import type { HybridName } from "./hybrid";

/** RFC 10024's three hybrids, which each test that meets another implementation runs unless TLS_GROUPS names others. */
export const RFC10024_HYBRIDS: HybridName[] = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"];
/**
 * The hybrids TLS_GROUPS may name: RFC 10024's, and MLKEM1024X448 (draft-preussmattsson-tls-mlkem1024-x448), which only
 * OpenSSL's and wolfSSL's master branches have, so that it runs only where TLS_GROUPS names it (checklist row 4.4g.45).
 */
const NAMEABLE: HybridName[] = [...RFC10024_HYBRIDS, "MLKEM1024X448"];

/** The hybrids `names` lists (separated by spaces), in its order, or RFC 10024's three where it is not set; a name that is none of them is an error. */
export function hybridsNamed(names: string | undefined): HybridName[] {
  if (names === undefined) return RFC10024_HYBRIDS;
  const listed = names.split(" ").filter((n) => n !== "");
  const unknown = listed.filter((n) => !(NAMEABLE as string[]).includes(n));
  if (unknown.length || !listed.length) throw new Error(`TLS_GROUPS names ${unknown.join(", ") || "no group"}; the hybrids are ${NAMEABLE.join(", ")}`);
  return listed as HybridName[];
}

export const RECORD = { changeCipherSpec: 20, alert: 21, handshake: 22, applicationData: 23 } as const;

export interface Keys { key: Uint8Array; iv: Uint8Array }
export interface TlsRecord { type: number; header: Uint8Array; body: Uint8Array }

/** The per-record nonce: the IV XORed with the 64-bit record sequence number (RFC 9846 section 5.3). */
export function nonce(iv: Uint8Array, seq: number): Uint8Array {
  const n = iv.slice();
  for (let i = 0, s = seq; i < 8; i++, s = Math.floor(s / 256)) n[11 - i] ^= s & 0xff;
  return n;
}

/** Opens a protected record; the record header is the additional data, the inner content type ends the plaintext. */
export function openRecord(keys: Keys, seq: number, r: TlsRecord): { type: number; content: Uint8Array } {
  const inner = gcm(keys.key, nonce(keys.iv, seq), r.header).decrypt(r.body);
  let end = inner.length;
  while (end > 0 && inner[end - 1] === 0) end--;
  if (end === 0) throw new Error("a protected record with no content type");
  return { type: inner[end - 1], content: inner.subarray(0, end - 1) };
}

/** Seals content of a type into an application_data record (no padding). */
export function sealRecord(keys: Keys, seq: number, type: number, content: Uint8Array): Uint8Array {
  const length = content.length + 1 + 16;
  const header = Uint8Array.of(RECORD.applicationData, 0x03, 0x03, length >> 8, length & 0xff);
  return concat(header, gcm(keys.key, nonce(keys.iv, seq), header).encrypt(concat(content, Uint8Array.of(type))));
}

/** A record in the clear: a handshake message or a change_cipher_spec, legacy_record_version 0x0303. */
export function plainRecord(type: number, content: Uint8Array): Uint8Array {
  return concat(Uint8Array.of(type, 0x03, 0x03, content.length >> 8, content.length & 0xff), content);
}

/**
 * Reads whole records from a socket, one at a time; an alert in the clear is thrown, naming who sent it, and kept in
 * `clearAlert` for a test that has to tell an alert in the clear from one under a key.
 */
export class RecordReader {
  /** The level and description of the alert in the clear that next() threw, if it threw one. */
  clearAlert?: { level: number; description: number };
  private buffer: Uint8Array = new Uint8Array(0);
  private waiting?: () => void;
  private ended?: Error;

  constructor(private socket: Socket, private peer = "the server") {
    socket.on("data", (chunk: Buffer) => { this.buffer = concat(this.buffer, Uint8Array.from(chunk)); this.waiting?.(); });
    socket.on("close", () => { this.ended ??= new Error(`${this.peer} closed the connection`); this.waiting?.(); });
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
          if (header[0] === RECORD.alert) {
            this.clearAlert = { level: body[0], description: body[1] };
            throw new Error(`${this.peer} sent an alert, level ${body[0]}, description ${body[1]}`);
          }
          return { type: header[0], header, body };
        }
      }
      if (this.ended) throw this.ended;
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`nothing from ${this.peer} within 10 s`)), 10_000);
        this.waiting = () => { clearTimeout(timer); this.waiting = undefined; resolve(); };
      });
    }
  }
}

/** Splits a handshake byte stream into whole messages; what is left over is returned with them. */
export function splitMessages(stream: Uint8Array): { messages: Uint8Array[]; rest: Uint8Array } {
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

/** close_notify, and the error alerts of RFC 9846 section 6.2 a peer may send in these tests, by number. */
export const ALERT_NAMES: Record<number, string> = {
  0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure", 42: "bad_certificate",
  43: "unsupported_certificate", 44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
  47: "illegal_parameter", 48: "unknown_ca", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
  80: "internal_error", 109: "missing_extension", 116: "certificate_required",
};
