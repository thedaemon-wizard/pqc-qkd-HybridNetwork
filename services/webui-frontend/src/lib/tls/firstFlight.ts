/**
 * How many bytes /tls's server sends before it must wait for the client, ServerHello to Finished, beside the initial
 * window TCP may start with and what QUIC lets a server send to an address it has not validated. The messages are
 * runHandshake's and the certificates /pki's, made for the purpose; only their lengths are used, and nothing is timed
 * (checklist row 4.4g.56).
 */
import { issueNow, KU, makeMlDsaChain, mlDsaParty, type SetName } from "../pki/build";
import { runHandshake } from "./handshake";
import type { GroupName } from "./hybrid";
import { HANDSHAKE } from "./keySchedule";
import { certificateMessage } from "./messages";

/** RFC 6928 section 2's upper bound, min(10*MSS, max(2*MSS, 14600)), for an MSS of 1460 bytes. */
export const INITIAL_WINDOW = 14_600;

/** The least a QUIC client's datagram carries when it has an Initial packet, RFC 9000 section 14.1. */
const INITIAL_DATAGRAM = 1200;

/**
 * What a QUIC server may send before it has validated the client's address: three times the bytes received (RFC 9000
 * section 8.1), where the client sends its ClientHello in as few datagrams of the least size as hold it.
 * shortcut: QUIC's own bytes and transport parameters are not added to the ClientHello, count them if a group's comes within 100 bytes of a multiple of 1200
 */
export const quicLimit = (clientHello: number) => 3 * INITIAL_DATAGRAM * Math.ceil(clientHello / INITIAL_DATAGRAM);

/** A handshake's bytes, both directions, over ML-KEM-512 with two certificates sent: CRYPTREC-EX-3602-2026, Table 11. */
export const REPORTED_BYTES: Record<SetName, number> = { "ML-DSA-44": 12_389, "ML-DSA-65": 16_336, "ML-DSA-87": 21_570 };

/** What a server with OpenSSL 3.6.5 sent over X25519MLKEM768, with its certificate and one intermediate CA's: arXiv:2612.40065v1, Figure 2. */
export const MEASURED_BYTES: Record<SetName, number> = { "ML-DSA-44": 12_027, "ML-DSA-65": 15_974, "ML-DSA-87": 21_208 };

/** The server's messages where every key that signs is of `set`: with its certificate alone, and with one intermediate CA's too; and the ClientHello's length. */
export function serverAnswers(set: SetName, group: GroupName, random: (n: number) => Uint8Array<ArrayBuffer>) {
  const chain = makeMlDsaChain(set, set, new Date(), random);
  // The CA above the end entity, certified by another root: what a server sends as its intermediate.
  const intermediate = issueNow({ subject: chain.root, issuer: mlDsaParty(set, "Lab top root (simulated)", random),
    notBefore: chain.madeAt, notAfter: chain.leaf.cert.notAfter, ca: true, usages: [KU.keyCertSign, KU.cRLSign], random });
  const { sent } = runHandshake(group, chain, random);
  const alone = sent.filter((s) => s.from === "server").map((s) => s.bytes);
  // CertificateVerify and Finished still cover the shorter Certificate: another transcript does not change their lengths.
  const withIntermediate = alone.map((m) => (m[0] === HANDSHAKE.certificate ? certificateMessage([chain.leaf.der, intermediate]) : m));
  return { alone, withIntermediate, clientHello: sent.find((s) => s.from === "client")!.bytes.length };
}

/**
 * The messages' bytes in TLS records, one each: a 5-byte header, and after the ServerHello, which goes in the clear, the
 * content type and the AEAD's 16-byte tag (RFC 9846 section 5.2). None is over a record's 16,384 bytes.
 */
export const recordBytes = (messages: Uint8Array[]) => messages.reduce((n, m, i) => n + 5 + m.length + (i ? 17 : 0), 0);

/** The messages' bytes with no record around them: QUIC carries them in its own packets (RFC 9001 section 3). */
export const messageBytes = (messages: Uint8Array[]) => messages.reduce((n, m) => n + m.length, 0);

export const withCommas = (n: number) => n.toLocaleString("en-US");

export const againstLimit = (bytes: number, limit: number) => (bytes <= limit ? `within ${withCommas(limit)} bytes`
  : `over ${withCommas(limit)} bytes by ${withCommas(bytes - limit)}`);
