/**
 * The HelloRetryRequest of TLS 1.3 and what each end does about it (RFC 9846 section 4.2.4): the message itself, the
 * client's checks of it, the second ClientHello, a server's check of that second ClientHello, and a cookie as a server
 * that keeps no state would make one.
 *
 * - A HelloRetryRequest has the structure of a ServerHello, with its random set to the SHA-256 of "HelloRetryRequest"
 *   (RFC 9846 section 4.2.3, which says how a ServerHello is told from a HelloRetryRequest). Its extensions here are
 *   supported_versions, key_share with the group the server asks for alone (KeyShareHelloRetryRequest, section 4.3.8)
 *   and, when the server sends one, a cookie (section 4.3.2).
 * - The client checks it before it answers: the session ID echoed, a cipher suite it offered, TLS 1.3, a group it
 *   listed in supported_groups and sent no share for, and that the retry changes something; a second
 *   HelloRetryRequest in one connection is unexpected_message (sections 4.2.4 and 4.3.8).
 * - The second ClientHello is the first without modification, except that key_share holds one share, of the group
 *   asked for, the cookie is copied in, early_data is removed, pre_shared_key may be updated and padding may change
 *   (RFC 9846 section 4.2.2, which lists what a ClientHello sent after a HelloRetryRequest may change).
 * - The MUST of that list is the client's. A server that still has the first ClientHello can compare the two, and
 *   this page's does: RFC 9846 names no alert for a difference, and the page's server sends illegal_parameter, the
 *   alert of section 6.2 for a field that is inconsistent with other fields. That choice is the page's.
 * - The cookie (RFC 9846 section 4.3.2 describes a cookie that carries the hash of the first ClientHello, protected
 *   for integrity, so that the server need keep no state): here Hash(ClientHello1), the group asked for and an
 *   HMAC-SHA-256 over both under a key only the server has. From it the server rebuilds the message_hash that takes
 *   ClientHello1's place in the transcript (keySchedule.ts). The format is this page's; a cookie is opaque to a client.
 *
 * helloRetryKeySchedule.test.ts holds the message, the checks and the second ClientHello to RFC 8448 Section 5.
 */
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concat, equalBytes } from "../pki/der";
import { TlsAlert } from "./hybrid";
import { HASH_LENGTH } from "./keySchedule";
import {
  clientKeyShare, EXTENSION, extension, readClientHello, readClientKeyShare, readServerHello, vec, writeClientHello, writeServerHello,
  type ClientHello, type Extension,
} from "./messages";

const utf8 = (s: string) => new TextEncoder().encode(s);
const u16 = (n: number) => Uint8Array.of((n >> 8) & 0xff, n & 0xff);
const TLS13 = 0x0304;

/** The random of a ServerHello that is a HelloRetryRequest: the SHA-256 of "HelloRetryRequest" (RFC 9846 section 4.2.3). */
export const HELLO_RETRY_RANDOM: Uint8Array = sha256(utf8("HelloRetryRequest"));

/** Whether a message of type server_hello is a HelloRetryRequest: its random is the special value. */
export function isHelloRetryRequest(serverHello: Uint8Array): boolean {
  return equalBytes(readServerHello(serverHello).random, HELLO_RETRY_RANDOM);
}

export interface HelloRetryRequest {
  sessionId: Uint8Array;
  cipherSuite: number;
  /** supported_versions' selected version, when the extension is there. */
  selectedVersion?: number;
  /** key_share's selected_group, when the extension is there. */
  selectedGroup?: number;
  /** The cookie, when the extension is there. */
  cookie?: Uint8Array;
  extensions: Extension[];
}

/** struct { opaque cookie<1..2^16-1>; } Cookie (RFC 9846 section 4.3.2). */
export const cookieExtension = (cookie: Uint8Array): Extension => ({ type: EXTENSION.cookie, data: vec(2, cookie) });

export function readCookie(data: Uint8Array): Uint8Array {
  const length = (data[0] << 8) | data[1];
  if (data.length < 3 || length !== data.length - 2) throw new Error("a cookie extension is a 2-byte length and at least one byte");
  return data.subarray(2);
}

/**
 * A HelloRetryRequest: the ServerHello structure with the special random, the client's session ID echoed, the cipher
 * suite, supported_versions with TLS 1.3, key_share with `selectedGroup` alone and, when given, a cookie.
 */
export function writeHelloRetryRequest(hrr: { sessionId: Uint8Array; cipherSuite: number; selectedGroup?: number; cookie?: Uint8Array }): Uint8Array {
  return writeServerHello({
    random: HELLO_RETRY_RANDOM, sessionId: hrr.sessionId, cipherSuite: hrr.cipherSuite,
    extensions: [
      { type: EXTENSION.supportedVersions, data: u16(TLS13) },
      ...(hrr.selectedGroup === undefined ? [] : [{ type: EXTENSION.keyShare, data: u16(hrr.selectedGroup) }]),
      ...(hrr.cookie ? [cookieExtension(hrr.cookie)] : []),
    ],
  });
}

export function readHelloRetryRequest(message: Uint8Array): HelloRetryRequest {
  const sh = readServerHello(message);
  if (!equalBytes(sh.random, HELLO_RETRY_RANDOM)) throw new Error("not a HelloRetryRequest: its random is not the SHA-256 of \"HelloRetryRequest\"");
  const version = extension(sh.extensions, EXTENSION.supportedVersions);
  const share = extension(sh.extensions, EXTENSION.keyShare);
  const cookie = extension(sh.extensions, EXTENSION.cookie);
  if (version && version.length !== 2) throw new Error("supported_versions in a HelloRetryRequest is one version");
  if (share && share.length !== 2) throw new Error("key_share in a HelloRetryRequest is the selected group alone, two bytes");
  return {
    sessionId: sh.sessionId, cipherSuite: sh.cipherSuite, extensions: sh.extensions,
    ...(version ? { selectedVersion: (version[0] << 8) | version[1] } : {}),
    ...(share ? { selectedGroup: (share[0] << 8) | share[1] } : {}),
    ...(cookie ? { cookie: readCookie(cookie) } : {}),
  };
}

/** The groups of supported_groups, in the client's order. */
export function supportedGroupsOf(ch: ClientHello): number[] {
  const data = extension(ch.extensions, EXTENSION.supportedGroups);
  const out: number[] = [];
  for (let i = 2; data && i + 1 < data.length; i += 2) out.push((data[i] << 8) | data[i + 1]);
  return out;
}

const hex4 = (n: number) => `0x${n.toString(16).padStart(4, "0")}`;

/**
 * The client's checks of a HelloRetryRequest that answers `clientHello1`, each a TlsAlert when it fails, in the order
 * RFC 9846 section 4.2.4 gives them. `alreadyRetried` is whether `clientHello1` was itself sent in answer to a
 * HelloRetryRequest. `name` gives a group's name for the alert's reason.
 */
export function checkHelloRetryRequest(clientHello1: Uint8Array, helloRetryRequest: Uint8Array, alreadyRetried = false,
  name: (group: number) => string = hex4): HelloRetryRequest {
  if (alreadyRetried) {
    throw new TlsAlert("unexpected_message", "a second HelloRetryRequest in the same connection: the ClientHello it answers was itself "
      + "sent in answer to a HelloRetryRequest (RFC 9846 section 4.2.4)");
  }
  const ch = readClientHello(clientHello1);
  const hrr = readHelloRetryRequest(helloRetryRequest);
  if (!equalBytes(hrr.sessionId, ch.sessionId)) {
    throw new TlsAlert("illegal_parameter", "the HelloRetryRequest's legacy_session_id_echo is not the ClientHello's legacy_session_id "
      + "(RFC 9846 section 4.2.3, which a HelloRetryRequest is checked by)");
  }
  if (!ch.cipherSuites.includes(hrr.cipherSuite)) {
    throw new TlsAlert("illegal_parameter", `the HelloRetryRequest names cipher suite ${hex4(hrr.cipherSuite)}, which the ClientHello did `
      + "not offer (RFC 9846 section 4.2.3, which a HelloRetryRequest is checked by)");
  }
  if (hrr.selectedVersion !== TLS13) {
    throw new TlsAlert("illegal_parameter", "the HelloRetryRequest's supported_versions is not TLS 1.3, the one version this client "
      + "offered (RFC 9846 section 4.2.4: a HelloRetryRequest MUST contain supported_versions)");
  }
  if (hrr.selectedGroup === undefined && !hrr.cookie) {
    throw new TlsAlert("illegal_parameter", "the HelloRetryRequest would not change the ClientHello: it has neither a key_share nor a "
      + "cookie (RFC 9846 section 4.2.4)");
  }
  if (hrr.selectedGroup !== undefined) {
    const group = hrr.selectedGroup;
    if (!supportedGroupsOf(ch).includes(group)) {
      throw new TlsAlert("illegal_parameter", `the HelloRetryRequest asks for ${name(group)}, which the ClientHello did not list in `
        + "supported_groups (RFC 9846 section 4.3.8: the key share a HelloRetryRequest asks for)");
    }
    const shares = extension(ch.extensions, EXTENSION.keyShare);
    if (shares && readClientKeyShare(shares).some((e) => e.group === group)) {
      throw new TlsAlert("illegal_parameter", `the HelloRetryRequest asks for ${name(group)}, which the ClientHello already carried a `
        + "key share for (RFC 9846 section 4.3.8: the key share a HelloRetryRequest asks for)");
    }
  }
  return hrr;
}

/**
 * The second ClientHello: `clientHello1` without modification, except that key_share holds `share` alone when the
 * HelloRetryRequest asked for a group, early_data is removed, and the cookie is copied in when one came (before
 * pre_shared_key, which stays last, and otherwise at the end). The list is RFC 9846 section 4.2.2's, for a
 * ClientHello sent after a HelloRetryRequest.
 */
export function secondClientHello(clientHello1: Uint8Array, hrr: HelloRetryRequest, share?: { group: number; share: Uint8Array }): Uint8Array {
  const ch = readClientHello(clientHello1);
  if (hrr.selectedGroup !== undefined && share?.group !== hrr.selectedGroup) throw new Error("the new key share is not of the group the HelloRetryRequest asked for");
  let extensions = ch.extensions.filter((e) => e.type !== EXTENSION.earlyData && e.type !== EXTENSION.cookie)
    .map((e) => (e.type === EXTENSION.keyShare && hrr.selectedGroup !== undefined ? clientKeyShare([share!]) : e));
  if (hrr.cookie) {
    const cookie = cookieExtension(hrr.cookie);
    const last = extensions.at(-1);
    extensions = last?.type === EXTENSION.preSharedKey ? [...extensions.slice(0, -1), cookie, last] : [...extensions, cookie];
  }
  return writeClientHello({ ...ch, extensions });
}

const sameBytes = (a: Uint8Array | undefined, b: Uint8Array | undefined) => (!a || !b ? a === b : equalBytes(a, b));
const EXTENSION_NAME: Record<number, string> = Object.fromEntries(Object.entries(EXTENSION).map(([k, v]) => [v, k]));
const extName = (type: number) => EXTENSION_NAME[type] ?? `extension ${hex4(type)}`;

/**
 * What a second ClientHello changes that RFC 9846 section 4.2.2 does not let a ClientHello sent after a
 * HelloRetryRequest change, or null when it is the first one changed only as that list allows: key_share one share of the group asked for (unchanged
 * if none was asked for), the cookie copied in (and none if none came), early_data gone, pre_shared_key updated or
 * removed, and padding added, removed or resized. Everything else, the order of the other extensions included, must be
 * the first ClientHello's.
 */
export function secondClientHelloFault(clientHello1: Uint8Array, helloRetryRequest: Uint8Array, clientHello2: Uint8Array,
  name: (group: number) => string = hex4): string | null {
  const a = readClientHello(clientHello1);
  const b = readClientHello(clientHello2);
  const hrr = readHelloRetryRequest(helloRetryRequest);
  if (!equalBytes(a.random, b.random)) return "its random is not the first ClientHello's";
  if (!equalBytes(a.sessionId, b.sessionId)) return "its legacy_session_id is not the first ClientHello's";
  if (a.cipherSuites.length !== b.cipherSuites.length || a.cipherSuites.some((s, i) => s !== b.cipherSuites[i])) {
    return "its cipher suites are not the first ClientHello's";
  }
  if (b.extensions.some((e) => e.type === EXTENSION.earlyData)) return "it still carries early_data, which is not permitted after a HelloRetryRequest";

  // key_share: one share of the group asked for; the first ClientHello's if no group was asked for.
  const shares2 = extension(b.extensions, EXTENSION.keyShare);
  if (hrr.selectedGroup !== undefined) {
    const entries = shares2 ? readClientKeyShare(shares2) : [];
    if (entries.length !== 1) return `its key_share carries ${entries.length} shares, not the one share of ${name(hrr.selectedGroup)}`;
    if (entries[0].group !== hrr.selectedGroup) return `its key share is of ${name(entries[0].group)}, not of ${name(hrr.selectedGroup)}, the group asked for`;
  } else if (!sameBytes(extension(a.extensions, EXTENSION.keyShare), shares2)) {
    return "its key_share changed, though the HelloRetryRequest asked for no group";
  }

  // The cookie: copied from the HelloRetryRequest, and none where none came.
  const cookie2 = extension(b.extensions, EXTENSION.cookie);
  if (hrr.cookie) {
    if (!cookie2) return "it carries no cookie, though the HelloRetryRequest provided one";
    if (!equalBytes(readCookie(cookie2), hrr.cookie)) return "its cookie is not the one the HelloRetryRequest provided";
  } else if (cookie2) {
    return "it carries a cookie, though the HelloRetryRequest provided none";
  }

  // pre_shared_key may be updated or dropped, never added; it stays last.
  const psk1 = a.extensions.some((e) => e.type === EXTENSION.preSharedKey);
  const psk2 = b.extensions.findIndex((e) => e.type === EXTENSION.preSharedKey);
  if (psk2 >= 0 && !psk1) return "it adds pre_shared_key, which the first ClientHello did not carry";
  if (psk2 >= 0 && psk2 !== b.extensions.length - 1) return "its pre_shared_key is not the last extension";

  // Every other extension, in the first ClientHello's order, with the first ClientHello's contents.
  const free: number[] = [EXTENSION.keyShare, EXTENSION.cookie, EXTENSION.earlyData, EXTENSION.padding, EXTENSION.preSharedKey];
  const rest = (ch: ClientHello) => ch.extensions.filter((e) => !free.includes(e.type));
  const [r1, r2] = [rest(a), rest(b)];
  const added = r2.find((e) => !r1.some((x) => x.type === e.type));
  if (added) return `it adds ${extName(added.type)}, which the first ClientHello did not carry`;
  const removed = r1.find((e) => !r2.some((x) => x.type === e.type));
  if (removed) return `it leaves out ${extName(removed.type)}, which the first ClientHello carried`;
  const changed = r1.find((e) => !equalBytes(e.data, r2.find((x) => x.type === e.type)!.data));
  if (changed) return `its ${extName(changed.type)} is not the first ClientHello's`;
  if (r1.some((e, i) => e.type !== r2[i].type)) return "its extensions are not in the first ClientHello's order";
  if (a.extensions.some((e) => e.type === EXTENSION.keyShare) !== b.extensions.some((e) => e.type === EXTENSION.keyShare)) {
    return "its key_share is not where the first ClientHello had one";
  }
  return null;
}

// --- a cookie, as a server that keeps no state between the two ClientHellos makes one ---------------------------------

const COOKIE_LABEL = utf8("the /tls lab's HelloRetryRequest cookie");
export const COOKIE_LENGTH = HASH_LENGTH + 2 + 32;

const cookieMac = (key: Uint8Array, hash: Uint8Array, group: number) => hmac(sha256, key, concat(COOKIE_LABEL, hash, u16(group)));

/**
 * The page's cookie: Hash(ClientHello1), the group the HelloRetryRequest asks for, and an HMAC-SHA-256 over both under
 * `key`, which only the server has. The format is this page's own; RFC 9846 section 4.3.2 leaves a cookie's contents to
 * the server and describes this use of it.
 */
export function makeCookie(key: Uint8Array, clientHello1: Uint8Array, selectedGroup: number): Uint8Array {
  const hash = sha256(clientHello1);
  return concat(hash, u16(selectedGroup), cookieMac(key, hash, selectedGroup));
}

/**
 * What the server reads back from the cookie of a second ClientHello: the hash of the first ClientHello and the group
 * it asked for, once the HMAC verifies. A cookie that is not one this server made stops the handshake; RFC 9846 names
 * no alert for that, and the page's server sends illegal_parameter (section 6.2: an incorrect field), as OpenSSL 3.5
 * does for a cookie of its own with a byte changed (checklist row 4.4g.36).
 */
export function openCookie(key: Uint8Array, cookie: Uint8Array): { hashOfClientHello1: Uint8Array; selectedGroup: number } {
  const refuse = (why: string) => new TlsAlert("illegal_parameter", `the cookie of the second ClientHello ${why}: it is not one this server `
    + "made (the cookie of RFC 9846 section 4.3.2; the alert is this page's choice, the RFC names none)");
  if (cookie.length !== COOKIE_LENGTH) throw refuse(`is ${cookie.length} bytes, not ${COOKIE_LENGTH}`);
  const hash = cookie.subarray(0, HASH_LENGTH);
  const group = (cookie[HASH_LENGTH] << 8) | cookie[HASH_LENGTH + 1];
  if (!equalBytes(cookie.subarray(HASH_LENGTH + 2), cookieMac(key, hash, group))) throw refuse("does not carry this server's HMAC");
  return { hashOfClientHello1: hash, selectedGroup: group };
}
