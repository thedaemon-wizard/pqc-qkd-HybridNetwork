/**
 * How many bytes /tls's server sends before it must wait for the client, ServerHello to Finished, beside the initial
 * window TCP may start with. The messages are runHandshake's and the certificates /pki's, made for the purpose; only
 * their lengths are used, and nothing is timed (checklist row 4.4g.56).
 */
import { issueNow, KU, makeMlDsaChain, mlDsaParty, type SetName } from "../pki/build";
import { runHandshake } from "./handshake";
import type { GroupName } from "./hybrid";
import { HANDSHAKE } from "./keySchedule";
import { certificateMessage } from "./messages";

/** RFC 6928 section 2's upper bound, min(10*MSS, max(2*MSS, 14600)), for an MSS of 1460 bytes. */
export const INITIAL_WINDOW = 14_600;

/** A handshake's bytes, both directions, over ML-KEM-512 with two certificates sent: CRYPTREC-EX-3602-2026, Table 11. */
export const REPORTED_BYTES: Record<SetName, number> = { "ML-DSA-44": 12_389, "ML-DSA-65": 16_336, "ML-DSA-87": 21_570 };

/** The server's messages where every key that signs is of `set`: with its certificate alone, and with one intermediate CA's too. */
export function serverAnswers(set: SetName, group: GroupName, random: (n: number) => Uint8Array<ArrayBuffer>) {
  const chain = makeMlDsaChain(set, set, new Date(), random);
  // The CA above the end entity, certified by another root: what a server sends as its intermediate.
  const intermediate = issueNow({ subject: chain.root, issuer: mlDsaParty(set, "Lab top root (simulated)", random),
    notBefore: chain.madeAt, notAfter: chain.leaf.cert.notAfter, ca: true, usages: [KU.keyCertSign, KU.cRLSign], random });
  const alone = runHandshake(group, chain, random).sent.filter((s) => s.from === "server").map((s) => s.bytes);
  // CertificateVerify and Finished still cover the shorter Certificate: another transcript does not change their lengths.
  const withIntermediate = alone.map((m) => (m[0] === HANDSHAKE.certificate ? certificateMessage([chain.leaf.der, intermediate]) : m));
  return { alone, withIntermediate };
}

/**
 * The messages' bytes in TLS records, one each: a 5-byte header, and after the ServerHello, which goes in the clear, the
 * content type and the AEAD's 16-byte tag (RFC 9846 section 5.2). None is over a record's 16,384 bytes.
 */
export const recordBytes = (messages: Uint8Array[]) => messages.reduce((n, m, i) => n + 5 + m.length + (i ? 17 : 0), 0);

export const withCommas = (n: number) => n.toLocaleString("en-US");

export const againstWindow = (bytes: number) => (bytes <= INITIAL_WINDOW ? `within ${withCommas(INITIAL_WINDOW)} bytes`
  : `over ${withCommas(INITIAL_WINDOW)} bytes by ${withCommas(bytes - INITIAL_WINDOW)}`);
