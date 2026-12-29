/**
 * Test support only: it needs Node, and no page imports it. The CI-only tests that meet another TLS 1.3 implementation over TCP read
 * whole records and handshake messages from a socket with it: serverFlight.test.ts, where the page's code is the client, and
 * clientFlight.test.ts, where it is the server. The records are opened and sealed by record.ts, the page's own code.
 */
import type { Socket } from "node:net";
import { concat } from "../pki/der";
import type { HybridName } from "./hybrid";
import { RECORD, type TlsRecord } from "./record";

export { openRecord, plainRecord, RECORD, sealRecord, type Keys, type TlsRecord } from "./record";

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
