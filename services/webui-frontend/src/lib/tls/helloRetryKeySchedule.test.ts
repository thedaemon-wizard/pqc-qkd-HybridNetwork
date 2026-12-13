/**
 * A handshake through a HelloRetryRequest, held to RFC 8448 Section 5 byte for byte: the client's first ClientHello
 * carries an X25519 share, the server asks for P-256 with a HelloRetryRequest that carries a cookie, and the client
 * retries. The trace's two ClientHellos and its HelloRetryRequest are read and written back unchanged; the second
 * ClientHello is the first changed only as RFC 9846 allows, by the page's own check and by construction; the
 * transcript has the message_hash of the first ClientHello in its place; and every secret, traffic key, IV and
 * Finished value of the trace comes out of the page's key schedule. Without message_hash, none of them does.
 */
import { describe, expect, it } from "vitest";
import { x25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hex } from "../pki/der";
import {
  checkHelloRetryRequest, cookieExtension, HELLO_RETRY_RANDOM, isHelloRetryRequest, readCookie, readHelloRetryRequest,
  secondClientHello, secondClientHelloFault, supportedGroupsOf, writeHelloRetryRequest,
} from "./helloRetry";
import { ecdhShared, HYBRIDS, TlsAlert } from "./hybrid";
import {
  finishedKey, HANDSHAKE, handshakeMessage, hkdfLabel, keySchedule, messageHash, messageHashOf, retryTranscript, trafficKeys,
  transcriptHash, verifyData,
} from "./keySchedule";
import {
  clientKeyShare, EXTENSION, extension, readClientHello, readClientKeyShare, readServerHello, readServerKeyShare, writeClientHello,
  writeServerHello,
} from "./messages";
import { RFC8448_SECTION5 as V } from "./vectors/rfc8448Section5";

const b = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const X25519 = 0x001d;
const SECP256R1 = 0x0017;
const SECP384R1 = 0x0018;
const PADDING_BYTES = 175;
const clientHello1 = b(V.clientHello1);
const helloRetryRequest = b(V.helloRetryRequest);
const clientHello2 = b(V.clientHello2);
const serverHello = b(V.serverHello);
const serverFlight = [V.encryptedExtensions, V.certificate, V.certificateVerify, V.serverFinished].map(b);
const flight = { clientHello: clientHello2, serverHello, before: retryTranscript(clientHello1, helloRetryRequest), serverFlight,
  clientFinished: b(V.clientFinished) };
const P256 = HYBRIDS.SecP256r1MLKEM768.ecdh;
const alertOf = (f: () => unknown) => {
  try {
    f();
  } catch (e) {
    return e instanceof TlsAlert ? e.alert : `not an alert: ${(e as Error).message}`;
  }
  return "no alert";
};

describe("RFC 8448 Section 5: the key shares", () => {
  it("derives the client's X25519 public key, which the first ClientHello carries alone", () => {
    expect(hex(x25519.getPublicKey(b(V.clientX25519PrivateKey)))).toBe(V.clientX25519PublicKey);
    const ch = readClientHello(clientHello1);
    expect(readClientKeyShare(extension(ch.extensions, EXTENSION.keyShare)!)).toEqual([{ group: X25519, share: b(V.clientX25519PublicKey) }]);
    expect(supportedGroupsOf(ch)).toEqual([X25519, SECP256R1, SECP384R1]);
  });

  it("derives both P-256 public keys in uncompressed form, and the same shared secret from either side", () => {
    expect(hex(p256.getPublicKey(b(V.clientP256PrivateKey), false))).toBe(V.clientP256PublicKey);
    expect(hex(p256.getPublicKey(b(V.serverP256PrivateKey), false))).toBe(V.serverP256PublicKey);
    // The shared secret is the x-coordinate of the shared point (RFC 9846 section 7.4.2), with the page's checks of the peer's share.
    expect(hex(ecdhShared(P256, b(V.clientP256PrivateKey), b(V.serverP256PublicKey)))).toBe(V.sharedSecret);
    expect(hex(ecdhShared(P256, b(V.serverP256PrivateKey), b(V.clientP256PublicKey)))).toBe(V.sharedSecret);
  });
});

describe("RFC 8448 Section 5: the HelloRetryRequest", () => {
  it("has the random that marks one, the SHA-256 of \"HelloRetryRequest\", as RFC 9846 section 4.2.3 prints it", () => {
    expect(hex(HELLO_RETRY_RANDOM).toUpperCase()).toBe("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");
    expect(hex(readServerHello(helloRetryRequest).random)).toBe(hex(HELLO_RETRY_RANDOM));
    expect(isHelloRetryRequest(helloRetryRequest)).toBe(true);
    expect(isHelloRetryRequest(serverHello)).toBe(false);
  });

  it("is read and written back byte for byte: P-256 asked for, a 114-byte cookie, TLS 1.3", () => {
    const hrr = readHelloRetryRequest(helloRetryRequest);
    expect(hex(writeServerHello(readServerHello(helloRetryRequest)))).toBe(V.helloRetryRequest);
    expect([hrr.selectedGroup, hrr.selectedVersion, hrr.cipherSuite, hrr.cookie?.length]).toEqual([SECP256R1, 0x0304, 0x1301, 114]);
    expect(hrr.extensions.map((e) => e.type)).toEqual([EXTENSION.keyShare, EXTENSION.cookie, EXTENSION.supportedVersions]);
    expect(() => readHelloRetryRequest(serverHello)).toThrow(/not a HelloRetryRequest/);
  });

  it("passes the client's checks, and the page writes the same fields in its own order", () => {
    const hrr = checkHelloRetryRequest(clientHello1, helloRetryRequest);
    expect(hrr.selectedGroup).toBe(SECP256R1);
    const own = readHelloRetryRequest(writeHelloRetryRequest({ sessionId: hrr.sessionId, cipherSuite: hrr.cipherSuite,
      selectedGroup: hrr.selectedGroup, cookie: hrr.cookie }));
    expect([own.selectedGroup, own.selectedVersion, own.cipherSuite, hex(own.cookie!)]).toEqual(
      [hrr.selectedGroup, hrr.selectedVersion, hrr.cipherSuite, hex(hrr.cookie!)]);
    expect(checkHelloRetryRequest(clientHello1, writeHelloRetryRequest({ sessionId: hrr.sessionId, cipherSuite: hrr.cipherSuite,
      selectedGroup: SECP384R1 })).selectedGroup).toBe(SECP384R1);
  });

  it("is refused where RFC 9846 sections 4.2.4 and 4.3.8 say: a second one, a group already shared, a group not listed, no change", () => {
    const { sessionId, cipherSuite } = readHelloRetryRequest(helloRetryRequest);
    const hrr = (fields: { selectedGroup?: number; cookie?: Uint8Array; sessionId?: Uint8Array; cipherSuite?: number }) =>
      writeHelloRetryRequest({ sessionId, cipherSuite, ...fields });
    expect(alertOf(() => checkHelloRetryRequest(clientHello2, helloRetryRequest, true))).toBe("unexpected_message");
    expect(alertOf(() => checkHelloRetryRequest(clientHello1, hrr({ selectedGroup: X25519 })))).toBe("illegal_parameter");
    expect(alertOf(() => checkHelloRetryRequest(clientHello1, hrr({ selectedGroup: 0x11ec })))).toBe("illegal_parameter");
    expect(alertOf(() => checkHelloRetryRequest(clientHello1, hrr({})))).toBe("illegal_parameter");
    expect(alertOf(() => checkHelloRetryRequest(clientHello1, hrr({ cookie: Uint8Array.of(1) })))).toBe("no alert");
    expect(alertOf(() => checkHelloRetryRequest(clientHello1, hrr({ selectedGroup: SECP256R1, cipherSuite: 0x1304 })))).toBe("illegal_parameter");
    expect(alertOf(() => checkHelloRetryRequest(clientHello1, hrr({ selectedGroup: SECP256R1, sessionId: Uint8Array.of(7) })))).toBe("illegal_parameter");
    // supported_versions with another version than TLS 1.3.
    const sh = readServerHello(helloRetryRequest);
    const tls12 = writeServerHello({ ...sh, extensions: sh.extensions.map((e) => (e.type === EXTENSION.supportedVersions
      ? { type: e.type, data: Uint8Array.of(3, 3) } : e)) });
    expect(alertOf(() => checkHelloRetryRequest(clientHello1, tls12))).toBe("illegal_parameter");
  });
});

describe("RFC 8448 Section 5: the second ClientHello", () => {
  it("is read and written back byte for byte, with the client's P-256 share alone and the HelloRetryRequest's cookie", () => {
    const ch = readClientHello(clientHello2);
    expect(hex(writeClientHello(ch))).toBe(V.clientHello2);
    expect(readClientKeyShare(extension(ch.extensions, EXTENSION.keyShare)!)).toEqual([{ group: SECP256R1, share: b(V.clientP256PublicKey) }]);
    expect(hex(readCookie(extension(ch.extensions, EXTENSION.cookie)!))).toBe(hex(readHelloRetryRequest(helloRetryRequest).cookie!));
  });

  it("is the first ClientHello with three changes and no other: the key share, the cookie, and padding", () => {
    // The trace's client puts the cookie before psk_key_exchange_modes and pads the message to 512 bytes; made that
    // way from the first ClientHello with the page's writers, the bytes are the trace's.
    const one = readClientHello(clientHello1);
    const hrr = readHelloRetryRequest(helloRetryRequest);
    const extensions = one.extensions.flatMap((e) => (e.type === EXTENSION.keyShare
      ? [clientKeyShare([{ group: SECP256R1, share: b(V.clientP256PublicKey) }])]
      : e.type === EXTENSION.pskKeyExchangeModes ? [cookieExtension(hrr.cookie!), e] : [e]));
    extensions.push({ type: EXTENSION.padding, data: new Uint8Array(PADDING_BYTES) });
    expect(hex(writeClientHello({ ...one, extensions }))).toBe(V.clientHello2);
  });

  it("is, by the page's server check, the first ClientHello changed only as RFC 9846 allows", () => {
    expect(secondClientHelloFault(clientHello1, helloRetryRequest, clientHello2)).toBeNull();
  });

  it("is what the page's client sends but for where the cookie goes and the padding, and the server check passes both", () => {
    const hrr = readHelloRetryRequest(helloRetryRequest);
    const own = secondClientHello(clientHello1, hrr, { group: SECP256R1, share: b(V.clientP256PublicKey) });
    expect(secondClientHelloFault(clientHello1, helloRetryRequest, own)).toBeNull();
    const [mine, theirs] = [readClientHello(own), readClientHello(clientHello2)];
    const byType = (list: typeof mine.extensions) => list.filter((e) => e.type !== EXTENSION.padding).map((e) => `${e.type}:${hex(e.data)}`).sort();
    expect(byType(mine.extensions)).toEqual(byType(theirs.extensions));
    expect(mine.extensions.at(-1)!.type).toBe(EXTENSION.cookie);
  });
});

describe("RFC 8448 Section 5: the transcript after a HelloRetryRequest (RFC 9846 section 4.1)", () => {
  const s = keySchedule(b(V.sharedSecret), flight);

  it("puts message_hash, type 254 with the hash of the first ClientHello, where that ClientHello was", () => {
    const m = messageHash(clientHello1);
    expect(hex(m)).toBe(`fe000020${hex(sha256(clientHello1))}`);
    expect(hex(messageHashOf(sha256(clientHello1)))).toBe(hex(m));
    expect(flight.before.map(hex)).toEqual([hex(m), V.helloRetryRequest]);
  });

  it("hashes to the three values the trace's schedule uses", () => {
    expect(hex(transcriptHash())).toBe(V.emptyTranscriptHash);
    expect(hex(s.transcriptHashToServerHello)).toBe(V.transcriptHashToServerHello);
    expect(hex(s.transcriptHashToServerFinished)).toBe(V.transcriptHashToServerFinished);
    expect(hex(s.transcriptHashToClientFinished!)).toBe(V.transcriptHashToClientFinished);
    expect(hex(transcriptHash(messageHash(clientHello1), helloRetryRequest, clientHello2, serverHello))).toBe(V.transcriptHashToServerHello);
  });

  it("does not hash to them with the first ClientHello itself, without it, or started again at the second", () => {
    const wrong = [
      transcriptHash(clientHello1, helloRetryRequest, clientHello2, serverHello),
      transcriptHash(helloRetryRequest, clientHello2, serverHello),
      transcriptHash(clientHello2, serverHello),
    ];
    for (const h of wrong) expect(hex(h)).not.toBe(V.transcriptHashToServerHello);
    expect(new Set(wrong.map(hex)).size).toBe(3);
  });
});

describe("RFC 8448 Section 5: the key schedule of RFC 9846 Figure 5", () => {
  const s = keySchedule(b(V.sharedSecret), flight);

  it("encodes the labels as the trace prints them", () => {
    expect(hex(hkdfLabel("derived", transcriptHash(), 32))).toBe(V.derivedInfo);
    expect(hex(hkdfLabel("c hs traffic", b(V.transcriptHashToServerHello), 32))).toBe(V.clientHandshakeTrafficInfo);
  });

  it.each([
    ["earlySecret", V.earlySecret], ["derivedForHandshake", V.derivedForHandshake], ["handshakeSecret", V.handshakeSecret],
    ["clientHandshakeTrafficSecret", V.clientHandshakeTrafficSecret], ["serverHandshakeTrafficSecret", V.serverHandshakeTrafficSecret],
    ["derivedForMain", V.derivedForMain], ["mainSecret", V.mainSecret],
    ["clientApplicationTrafficSecret", V.clientApplicationTrafficSecret],
    ["serverApplicationTrafficSecret", V.serverApplicationTrafficSecret], ["exporterSecret", V.exporterSecret],
    ["resumptionSecret", V.resumptionSecret],
  ] as const)("%s is the trace's", (name, want) => {
    expect(hex(s[name]!)).toBe(want);
  });

  it("derives the four write keys and IVs", () => {
    for (const [secret, key, iv] of [
      [s.serverHandshakeTrafficSecret, V.serverHandshakeKey, V.serverHandshakeIv],
      [s.clientHandshakeTrafficSecret, V.clientHandshakeKey, V.clientHandshakeIv],
      [s.serverApplicationTrafficSecret, V.serverApplicationKey, V.serverApplicationIv],
      [s.clientApplicationTrafficSecret, V.clientApplicationKey, V.clientApplicationIv],
    ] as const) {
      const k = trafficKeys(secret);
      expect([hex(k.key), hex(k.iv)]).toEqual([key, iv]);
    }
  });

  it("makes the server's Finished over message_hash...CertificateVerify, and the client's over ...server Finished", () => {
    const toCertVerify = transcriptHash(...flight.before, clientHello2, serverHello, ...serverFlight.slice(0, 3));
    expect(hex(finishedKey(s.serverHandshakeTrafficSecret))).toBe(V.serverFinishedKey);
    expect(hex(verifyData(s.serverHandshakeTrafficSecret, toCertVerify))).toBe(V.serverVerifyData);
    expect(hex(handshakeMessage(HANDSHAKE.finished, b(V.serverVerifyData)))).toBe(V.serverFinished);
    expect(hex(finishedKey(s.clientHandshakeTrafficSecret))).toBe(V.clientFinishedKey);
    expect(hex(verifyData(s.clientHandshakeTrafficSecret, s.transcriptHashToServerFinished))).toBe(V.clientVerifyData);
    expect(hex(handshakeMessage(HANDSHAKE.finished, b(V.clientVerifyData)))).toBe(V.clientFinished);
  });

  it("reads the server's P-256 share from the ServerHello, the group the HelloRetryRequest asked for", () => {
    const sh = readServerHello(serverHello);
    expect(readServerKeyShare(extension(sh.extensions, EXTENSION.keyShare)!)).toEqual({ group: SECP256R1, share: b(V.serverP256PublicKey) });
    expect(sh.cipherSuite).toBe(readHelloRetryRequest(helloRetryRequest).cipherSuite);
  });

  it("reaches none of the trace's traffic secrets, keys or Finished values without message_hash", () => {
    for (const before of [[clientHello1, helloRetryRequest], [helloRetryRequest], undefined]) {
      const w = keySchedule(b(V.sharedSecret), { ...flight, before });
      // The secrets that do not depend on the transcript are the trace's still.
      expect([hex(w.earlySecret), hex(w.handshakeSecret), hex(w.mainSecret)]).toEqual([V.earlySecret, V.handshakeSecret, V.mainSecret]);
      expect(hex(w.clientHandshakeTrafficSecret)).not.toBe(V.clientHandshakeTrafficSecret);
      expect(hex(w.serverHandshakeTrafficSecret)).not.toBe(V.serverHandshakeTrafficSecret);
      expect(hex(w.clientApplicationTrafficSecret)).not.toBe(V.clientApplicationTrafficSecret);
      expect(hex(w.serverApplicationTrafficSecret)).not.toBe(V.serverApplicationTrafficSecret);
      expect(hex(w.exporterSecret)).not.toBe(V.exporterSecret);
      expect(hex(w.resumptionSecret!)).not.toBe(V.resumptionSecret);
      const toCertVerify = transcriptHash(...(before ?? []), clientHello2, serverHello, ...serverFlight.slice(0, 3));
      expect(hex(verifyData(w.serverHandshakeTrafficSecret, toCertVerify))).not.toBe(V.serverVerifyData);
      expect(hex(verifyData(w.clientHandshakeTrafficSecret, w.transcriptHashToServerFinished))).not.toBe(V.clientVerifyData);
    }
  });
});

describe("a server's check of a second ClientHello (RFC 9846 section 4.2.2's list of what a retried ClientHello may change)", () => {
  const hrr = readHelloRetryRequest(helloRetryRequest);
  const two = readClientHello(clientHello2);
  const fault = (ch: Partial<typeof two>) => secondClientHelloFault(clientHello1, helloRetryRequest, writeClientHello({ ...two, ...ch }));
  const withExtensions = (f: (list: typeof two.extensions) => typeof two.extensions) => fault({ extensions: f(two.extensions) });
  const share = { group: SECP256R1, share: b(V.clientP256PublicKey) };

  it("names what else changed: the random, the session ID, the cipher suites", () => {
    expect(fault({ random: new Uint8Array(32) })).toMatch(/random/);
    expect(fault({ sessionId: Uint8Array.of(1, 2, 3) })).toMatch(/legacy_session_id/);
    expect(fault({ cipherSuites: [0x1301] })).toMatch(/cipher suites/);
  });

  it("names a key_share that is not one share of the group asked for", () => {
    expect(withExtensions((l) => l.map((e) => (e.type === EXTENSION.keyShare
      ? clientKeyShare([share, { group: X25519, share: b(V.clientX25519PublicKey) }]) : e)))).toMatch(/2 shares/);
    expect(withExtensions((l) => l.map((e) => (e.type === EXTENSION.keyShare
      ? clientKeyShare([{ group: X25519, share: b(V.clientX25519PublicKey) }]) : e)))).toMatch(/not of 0x0017/);
    expect(withExtensions((l) => l.filter((e) => e.type !== EXTENSION.keyShare))).toMatch(/0 shares/);
  });

  it("names a cookie that is missing or not the one provided, and one that came unasked", () => {
    expect(withExtensions((l) => l.filter((e) => e.type !== EXTENSION.cookie))).toMatch(/no cookie/);
    expect(withExtensions((l) => l.map((e) => (e.type === EXTENSION.cookie ? cookieExtension(Uint8Array.of(9)) : e)))).toMatch(/not the one/);
    const noCookie = writeHelloRetryRequest({ sessionId: hrr.sessionId, cipherSuite: hrr.cipherSuite, selectedGroup: SECP256R1 });
    expect(secondClientHelloFault(clientHello1, noCookie, clientHello2)).toMatch(/provided none/);
  });

  it("names an extension added, left out, changed or moved, early_data kept and pre_shared_key added", () => {
    expect(withExtensions((l) => [...l, { type: 0x0010, data: Uint8Array.of(0, 0) }])).toMatch(/adds extension 0x0010/);
    expect(withExtensions((l) => l.filter((e) => e.type !== EXTENSION.signatureAlgorithms))).toMatch(/leaves out signatureAlgorithms/);
    expect(withExtensions((l) => l.map((e) => (e.type === EXTENSION.supportedGroups ? { type: e.type, data: Uint8Array.of(0, 2, 0, 0x17) } : e))))
      .toMatch(/supportedGroups is not the first/);
    expect(withExtensions((l) => [l[1], l[0], ...l.slice(2)])).toMatch(/order/);
    expect(withExtensions((l) => [...l, { type: EXTENSION.earlyData, data: new Uint8Array(0) }])).toMatch(/early_data/);
    expect(withExtensions((l) => [...l, { type: EXTENSION.preSharedKey, data: Uint8Array.of(0) }])).toMatch(/adds pre_shared_key/);
  });

  it("lets padding come, go or change, and a retry without a key_share keep the first key share", () => {
    expect(withExtensions((l) => l.filter((e) => e.type !== EXTENSION.padding))).toBeNull();
    expect(withExtensions((l) => l.map((e) => (e.type === EXTENSION.padding ? { type: e.type, data: new Uint8Array(3) } : e)))).toBeNull();
    const cookieOnly = writeHelloRetryRequest({ sessionId: hrr.sessionId, cipherSuite: hrr.cipherSuite, cookie: Uint8Array.of(4, 5) });
    const kept = secondClientHello(clientHello1, readHelloRetryRequest(cookieOnly));
    expect(secondClientHelloFault(clientHello1, cookieOnly, kept)).toBeNull();
    expect(hex(extension(readClientHello(kept).extensions, EXTENSION.keyShare)!)).toBe(hex(extension(readClientHello(clientHello1).extensions, EXTENSION.keyShare)!));
    expect(secondClientHelloFault(clientHello1, cookieOnly, secondClientHello(clientHello1, hrr, share))).toMatch(/key_share changed/);
  });
});
