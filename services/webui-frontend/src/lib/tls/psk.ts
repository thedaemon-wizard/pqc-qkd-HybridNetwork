/**
 * External pre-shared keys in TLS 1.3: the "psk_key_exchange_modes" extension (RFC 9846 section 4.3.9), the
 * "pre_shared_key" extension and its binder (section 4.3.11 and its PSK Binder subsection), and the binder key of the
 * key schedule (section 7.1).
 *
 * A client offering a PSK lists its identities and, for each, a binder: an HMAC computed as a Finished is (section
 * 4.5.3), with the binder key as BaseKey, over the hash of the ClientHello truncated before the binders. The
 * "pre_shared_key" extension is the last of the ClientHello, so the binders are its last bytes: the ClientHello is
 * written whole with binders of the right length in place, the hash taken of all but those bytes, and the binders then
 * written over them. The lengths in the truncated part are already those of the whole message, as the section asks.
 *
 * The PSK here is the lab's: a fixed configured value that this file derives from a fixed sentence, so that the page
 * and the OpenSSL server CI starts (row 4.4g.28) hold the same bytes and the value is printed, not kept. It is public
 * and protects nothing; a real external PSK is secret, comes from at least 128 bits of entropy and is known to one
 * client and one server (RFC 9257 section 6). Nothing here takes a key from a key manager.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { concat, equalBytes } from "../pki/der";
import { BINDER_LABEL, binderKeyOf, earlySecretOf, transcriptHash, verifyData } from "./keySchedule";
import { EXTENSION, readClientHello, Reader, vec, type Extension } from "./messages";

/** PskKeyExchangeMode: psk_ke, the PSK alone, and psk_dhe_ke, the PSK with a key share (section 4.3.9). */
export const PSK_KE_MODE = { psk_ke: 0, psk_dhe_ke: 1 } as const;

/** An external PSK: the identity it is offered under and its key, used with SHA-256 (the default of section 4.3.11). */
export interface ExternalPsk {
  identity: Uint8Array;
  key: Uint8Array;
}

/** One entry of OfferedPsks.identities: an identity and its obfuscated_ticket_age, 0 for an external PSK. */
export interface PskIdentity {
  identity: Uint8Array;
  obfuscatedTicketAge: number;
}

const utf8 = (s: string) => new TextEncoder().encode(s);
const u16 = (n: number) => Uint8Array.of((n >> 8) & 0xff, n & 0xff);
const u32 = (n: number) => Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);

/** The lab PSK's identity, as both the page and OpenSSL's `-psk_identity` give it. */
export const LAB_PSK_IDENTITY = "pqc-qkd-lab-external-psk";
/** The sentence the lab PSK is the SHA-256 of; CI hands the server the same 32 bytes, worked out the same way. */
export const LAB_PSK_SENTENCE = "PQC-QKD lab external PSK: a published test value, not a secret";

/** The lab PSK: 32 bytes, SHA-256 of LAB_PSK_SENTENCE, under LAB_PSK_IDENTITY. */
export function labPsk(): ExternalPsk {
  return { identity: utf8(LAB_PSK_IDENTITY), key: sha256(utf8(LAB_PSK_SENTENCE)) };
}

/** psk_key_exchange_modes: ke_modes<1..255>. */
export const pskKeyExchangeModes = (modes: number[]): Extension =>
  ({ type: EXTENSION.pskKeyExchangeModes, data: vec(1, Uint8Array.from(modes)) });

export function readPskKeyExchangeModes(data: Uint8Array): number[] {
  const r = new Reader(data);
  const modes = r.vec(1);
  r.done();
  if (modes.length === 0) throw new Error("psk_key_exchange_modes lists no mode");
  return [...modes];
}

/** The ClientHello's pre_shared_key: OfferedPsks { identities<7..2^16-1>; binders<33..2^16-1>; }. */
export function offeredPsks(identities: PskIdentity[], binders: Uint8Array[]): Extension {
  if (identities.length === 0 || identities.length !== binders.length) throw new Error("one binder for each identity, and at least one");
  return {
    type: EXTENSION.preSharedKey,
    data: concat(
      vec(2, concat(...identities.map((i) => concat(vec(2, i.identity), u32(i.obfuscatedTicketAge))))),
      vec(2, concat(...binders.map((b) => vec(1, b)))),
    ),
  };
}

export function readOfferedPsks(data: Uint8Array): { identities: PskIdentity[]; binders: Uint8Array[] } {
  const r = new Reader(data);
  const ids = new Reader(r.vec(2));
  const binds = new Reader(r.vec(2));
  r.done();
  const identities: PskIdentity[] = [];
  while (ids.at < ids.b.length) identities.push({ identity: ids.vec(2), obfuscatedTicketAge: ids.num(2) * 0x10000 + ids.num(2) });
  const binders: Uint8Array[] = [];
  while (binds.at < binds.b.length) binders.push(binds.vec(1));
  if (identities.length === 0 || identities.length !== binders.length) {
    throw new Error(`pre_shared_key offers ${identities.length} identities and ${binders.length} binders`);
  }
  return { identities, binders };
}

/** The ServerHello's pre_shared_key: selected_identity, an index into the client's identities. */
export const selectedPsk = (index: number): Extension => ({ type: EXTENSION.preSharedKey, data: u16(index) });

export function readSelectedPsk(data: Uint8Array): number {
  const r = new Reader(data);
  const index = r.num(2);
  r.done();
  return index;
}

/** The bytes the binders list takes at the end of the ClientHello: its 2-byte length, then each binder's length byte and value. */
export const bindersLength = (binders: Uint8Array[]) => 2 + binders.reduce((n, b) => n + 1 + b.length, 0);

/** Truncate(ClientHello): the ClientHello up to and including the identities, that is all but its binders list. */
export function truncateClientHello(clientHello: Uint8Array, binders: Uint8Array[]): Uint8Array {
  return clientHello.subarray(0, clientHello.length - bindersLength(binders));
}

/** The binder: HMAC(finished_key(binder_key), Transcript-Hash(Truncate(ClientHello))), as a Finished is computed. */
export function binderOf(binderKey: Uint8Array, truncated: Uint8Array): Uint8Array {
  return verifyData(binderKey, transcriptHash(truncated));
}

/** The binder an end computes from a PSK: Early Secret, binder key with the label of its kind, then the HMAC. */
export function binderFor(pskKey: Uint8Array, truncated: Uint8Array, label: string = BINDER_LABEL.external): Uint8Array {
  return binderOf(binderKeyOf(earlySecretOf(pskKey), label), truncated);
}

/**
 * Writes the binders over the placeholders a ClientHello was written with: the truncated part stays as it is, and each
 * binder must be the length of the placeholder it replaces, since the lengths before it already count them.
 */
export function withBinders(clientHello: Uint8Array, binders: Uint8Array[]): Uint8Array {
  const last = readClientHello(clientHello).extensions.at(-1);
  if (last?.type !== EXTENSION.preSharedKey) throw new Error("the ClientHello's last extension is not pre_shared_key");
  const placeholders = readOfferedPsks(last.data).binders;
  if (placeholders.length !== binders.length || placeholders.some((p, i) => p.length !== binders[i].length)) {
    throw new Error(`binders of ${binders.map((b) => b.length).join(", ")} bytes cannot replace placeholders of `
      + `${placeholders.map((p) => p.length).join(", ")}`);
  }
  return concat(truncateClientHello(clientHello, placeholders), vec(2, concat(...binders.map((b) => vec(1, b)))));
}

/** Whether a binder is the one expected, compared in full (a page's model; not a constant-time comparison). */
export const binderMatches = (offered: Uint8Array, expected: Uint8Array) => equalBytes(offered, expected);
