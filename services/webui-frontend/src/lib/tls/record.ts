/**
 * The TLS 1.3 record layer for TLS_AES_128_GCM_SHA256 (RFC 9846 sections 5.1 to 5.3: the record layer, payload protection and the
 * per-record nonce): how a message looks on the wire, and what the other end makes of it. The sender seals with the keys of its own schedule and the receiver opens with those of its own, so a
 * record that opens shows once more that the two schedules agree.
 */
import { gcm } from "@noble/ciphers/aes.js";
import { concat } from "../pki/der";
import type { HandshakeResult } from "./handshake";
import { trafficKeys, type KeySchedule } from "./keySchedule";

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

export interface WireRecord {
  from: "client" | "server";
  /** The handshake message in it, or "Application Data". */
  name: string;
  /** Which of the sender's keys sealed it; none for the two hellos. */
  under: "nothing" | "handshake keys" | "application keys";
  seq: number;
  /** The whole record as it goes over the line. */
  bytes: Uint8Array;
  /** What the receiver reads in it; null when it does not open. */
  read: { type: number; content: Uint8Array } | null;
}

/** The longest content a record may have (RFC 9846 section 5.1). shortcut: a longer message is refused, not split; no message of /tls is near it. */
const MAX_CONTENT = 2 ** 14;
const clear = (name: string) => name === "ClientHello" || name === "ServerHello";

/**
 * Every record of a finished handshake, one for each message, and one line of application data each way. `changed` is a record in
 * which one bit is turned on its way: the receiver cannot open it and sends bad_record_mac, so the list ends there. Empty when
 * the handshake stopped. Left out: the change_cipher_spec records of Appendix D.4, padding and key updates.
 */
export function wireRecords(run: HandshakeResult, lines: Record<"client" | "server", string>, changed?: number): WireRecord[] {
  const [client, server] = [run.client?.schedule, run.server?.schedule];
  if (!client || !server || run.alert) return [];
  const schedule = { client, server };
  const secret = (s: KeySchedule, of: "client" | "server", under: WireRecord["under"]) => (under === "handshake keys"
    ? (of === "client" ? s.clientHandshakeTrafficSecret : s.serverHandshakeTrafficSecret)
    : (of === "client" ? s.clientApplicationTrafficSecret : s.serverApplicationTrafficSecret));
  const next: Record<string, number> = {};
  const out: WireRecord[] = [];
  const send = (from: "client" | "server", name: string, type: number, content: Uint8Array, under: WireRecord["under"]) => {
    if (content.length > MAX_CONTENT) throw new Error(`${name} is ${content.length} bytes: a record holds ${MAX_CONTENT} at most`);
    const seq = next[from + under] ?? 0, sealed = under !== "nothing";
    next[from + under] = seq + 1;
    let bytes = sealed ? sealRecord(trafficKeys(secret(schedule[from], from, under)), seq, type, content) : plainRecord(type, content);
    if (sealed && out.length === changed) bytes = Uint8Array.from(bytes, (b, i) => (i === 5 ? b ^ 1 : b));
    const record: TlsRecord = { type: bytes[0], header: bytes.subarray(0, 5), body: bytes.subarray(5) };
    let read: WireRecord["read"] = { type, content: record.body };
    if (sealed) {
      try {
        read = openRecord(trafficKeys(secret(schedule[from === "client" ? "server" : "client"], from, under)), seq, record);
      } catch {
        read = null;
      }
    }
    out.push({ from, name, under, seq, bytes, read });
    return read !== null;
  };
  for (const m of run.sent) if (!send(m.from, m.name, RECORD.handshake, m.bytes, clear(m.name) ? "nothing" : "handshake keys")) return out;
  for (const from of ["client", "server"] as const) {
    if (!send(from, "Application Data", RECORD.applicationData, new TextEncoder().encode(lines[from]), "application keys")) return out;
  }
  return out;
}
