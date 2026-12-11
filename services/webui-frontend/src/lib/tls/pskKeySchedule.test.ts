/**
 * The key schedule's PSK branch held to RFC 8448 Section 4, byte for byte: the handshake that resumes Section 3's with
 * the PSK Section 3's NewSessionTicket made, in psk_dhe_ke mode over X25519. From Section 3's resumption secret and the
 * ticket's nonce, the PSK; from it the Early Secret, the binder key ("res binder", a resumption PSK), the binder over the
 * ClientHello truncated before its binders, the early secrets, and with the X25519 secret every later secret and both
 * Finished messages. The ClientHello is read with the page's own readers and written back with its own binder.
 *
 * RFC 8448 has no trace of an external PSK. The external label, "ext binder", differs from this trace's in one word; a
 * test below shows the binder then differs, and OpenSSL holds the external label in CI (row 4.4g.28).
 */
import { describe, expect, it } from "vitest";
import { x25519 } from "@noble/curves/ed25519.js";
import { hex } from "../pki/der";
import {
  BINDER_LABEL, binderKeyOf, deriveSecret, earlySecretOf, earlySecrets, finishedKey, handshakeMessage, HANDSHAKE, hkdfExpandLabel,
  keySchedule, transcriptHash, verifyData,
} from "./keySchedule";
import { EXTENSION, extension, readClientHello, readClientKeyShare, readServerHello, readServerKeyShare, Reader } from "./messages";
import {
  binderFor, binderOf, bindersLength, PSK_KE_MODE, readOfferedPsks, readPskKeyExchangeModes, readSelectedPsk, truncateClientHello,
  withBinders,
} from "./psk";
import { RFC8448_SECTION3 as S3 } from "./vectors/rfc8448Section3";
import { RFC8448_SECTION4 as V } from "./vectors/rfc8448Section4";

const b = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const clientHello = b(V.clientHello);
const serverHello = b(V.serverHello);
const ee = b(V.encryptedExtensions);
const serverFinished = b(V.serverFinished);
const endOfEarlyData = b(V.endOfEarlyData);
const clientFinished = b(V.clientFinished);

/** Section 3's NewSessionTicket (RFC 9846 section 4.7.1): lifetime, age_add, nonce, ticket and extensions. */
function readNewSessionTicket(message: Uint8Array) {
  const r = new Reader(message);
  expect(r.num(1)).toBe(4);
  const body = new Reader(r.vec(3));
  r.done();
  const lifetime = body.num(2) * 0x10000 + body.num(2);
  const ageAdd = body.num(2) * 0x10000 + body.num(2);
  const nonce = body.vec(1);
  const ticket = body.vec(2);
  body.vec(2);
  body.done();
  return { lifetime, ageAdd, nonce, ticket };
}

describe("RFC 8448 Section 4: the PSK", () => {
  it("is HKDF-Expand-Label(Section 3's resumption secret, \"resumption\", the ticket's nonce, 32)", () => {
    const nst = readNewSessionTicket(b(S3.newSessionTicket));
    expect(hex(nst.nonce)).toBe("0000");
    expect(hex(hkdfExpandLabel(b(S3.resumptionSecret), "resumption", nst.nonce, 32))).toBe(V.psk);
  });

  it("is offered under the ticket Section 3's server sent, in the ClientHello's last extension, with psk_dhe_ke", () => {
    const ch = readClientHello(clientHello);
    expect(ch.extensions.at(-1)!.type).toBe(EXTENSION.preSharedKey);
    const offered = readOfferedPsks(ch.extensions.at(-1)!.data);
    expect(offered.identities).toHaveLength(1);
    expect(hex(offered.identities[0].identity)).toBe(hex(readNewSessionTicket(b(S3.newSessionTicket)).ticket));
    expect(offered.binders.map((x) => hex(x))).toEqual([V.binder]);
    expect(readPskKeyExchangeModes(extension(ch.extensions, EXTENSION.pskKeyExchangeModes)!)).toEqual([PSK_KE_MODE.psk_dhe_ke]);
    const shares = readClientKeyShare(extension(ch.extensions, EXTENSION.keyShare)!);
    expect(shares.map((s) => [s.group, hex(s.share)])).toEqual([[0x001d, V.clientPublicKey]]);
  });
});

describe("RFC 8448 Section 4: the binder", () => {
  const binders = [b(V.binder)];

  it("is computed over the ClientHello truncated before its binders list, which takes the last bytes", () => {
    expect(bindersLength(binders)).toBe(35);
    expect(clientHello.length).toBe(512);
    expect(hex(truncateClientHello(clientHello, binders))).toBe(V.clientHelloPrefix);
    expect(hex(transcriptHash(b(V.clientHelloPrefix)))).toBe(V.binderHash);
  });

  it("comes from the PSK through the Early Secret and the binder key, as a Finished is computed", () => {
    const earlySecret = earlySecretOf(b(V.psk));
    expect(hex(earlySecret)).toBe(V.earlySecret);
    const key = binderKeyOf(earlySecret, BINDER_LABEL.resumption);
    expect(hex(key)).toBe(V.binderKey);
    expect(hex(finishedKey(key))).toBe(V.binderFinishedKey);
    expect(hex(binderOf(key, b(V.clientHelloPrefix)))).toBe(V.binder);
    expect(hex(binderFor(b(V.psk), b(V.clientHelloPrefix), BINDER_LABEL.resumption))).toBe(V.binder);
  });

  it("differs under the external label, so a resumption PSK's binder does not pass for an external one (RFC 9846 section 7.1)", () => {
    expect(BINDER_LABEL).toEqual({ external: "ext binder", resumption: "res binder" });
    expect(hex(binderFor(b(V.psk), b(V.clientHelloPrefix), BINDER_LABEL.external))).not.toBe(V.binder);
    expect(hex(binderFor(b(V.psk), b(V.clientHelloPrefix)))).not.toBe(V.binder);
  });

  it("written over a placeholder of its length, gives back the ClientHello the trace sends", () => {
    const placeholder = withBinders(clientHello, [new Uint8Array(32)]);
    expect(hex(placeholder)).not.toBe(V.clientHello);
    expect(hex(withBinders(placeholder, binders))).toBe(V.clientHello);
    expect(() => withBinders(clientHello, [new Uint8Array(48)])).toThrow();
  });
});

describe("RFC 8448 Section 4: the early secrets, which only 0-RTT data uses", () => {
  it("are derived from the Early Secret over the whole ClientHello", () => {
    expect(hex(transcriptHash(clientHello))).toBe(V.transcriptHashToClientHello);
    const e = earlySecrets(b(V.earlySecret), clientHello);
    expect(hex(e.clientEarlyTrafficSecret)).toBe(V.clientEarlyTrafficSecret);
    expect(hex(e.earlyExporterSecret)).toBe(V.earlyExporterSecret);
  });
});

describe("RFC 8448 Section 4: the schedule from the PSK and X25519", () => {
  it("has each side's X25519 key and the same shared secret from either side", () => {
    expect(hex(x25519.getPublicKey(b(V.clientPrivateKey)))).toBe(V.clientPublicKey);
    expect(hex(x25519.getPublicKey(b(V.serverPrivateKey)))).toBe(V.serverPublicKey);
    expect(hex(x25519.getSharedSecret(b(V.clientPrivateKey), b(V.serverPublicKey)))).toBe(V.sharedSecret);
    expect(hex(x25519.getSharedSecret(b(V.serverPrivateKey), b(V.clientPublicKey)))).toBe(V.sharedSecret);
  });

  it("reads the server's choice of the first identity and its X25519 share from the ServerHello", () => {
    const sh = readServerHello(serverHello);
    expect(readSelectedPsk(extension(sh.extensions, EXTENSION.preSharedKey)!)).toBe(0);
    expect(hex(readServerKeyShare(extension(sh.extensions, EXTENSION.keyShare)!).share)).toBe(V.serverPublicKey);
  });

  const s = keySchedule(b(V.sharedSecret), { clientHello, serverHello, serverFlight: [ee, serverFinished] },
    { key: b(V.psk), kind: "resumption" });

  it.each([
    ["earlySecret", V.earlySecret], ["binderKey", V.binderKey], ["derivedForHandshake", V.derivedForHandshake],
    ["handshakeSecret", V.handshakeSecret], ["transcriptHashToServerHello", V.transcriptHashToServerHello],
    ["clientHandshakeTrafficSecret", V.clientHandshakeTrafficSecret], ["serverHandshakeTrafficSecret", V.serverHandshakeTrafficSecret],
    ["derivedForMain", V.derivedForMain], ["mainSecret", V.mainSecret],
    ["transcriptHashToServerFinished", V.transcriptHashToServerFinished],
    ["clientApplicationTrafficSecret", V.clientApplicationTrafficSecret],
    ["serverApplicationTrafficSecret", V.serverApplicationTrafficSecret], ["exporterSecret", V.exporterSecret],
  ] as const)("%s is the trace's", (name, want) => {
    expect(hex(s[name]!)).toBe(want);
  });

  it("lists the binder key after the Early Secret, as Figure 5 of RFC 9846 draws it", () => {
    expect(s.steps.map((x) => x.name).slice(0, 4)).toEqual(["Early Secret", "binder_key", "derived", "Handshake Secret"]);
    expect(s.steps[0].how).toBe("HKDF-Extract(salt = 0, IKM = the 32-byte resumption PSK)");
    expect(s.steps[1].how).toBe('Derive-Secret(Early Secret, "res binder", "")');
  });

  it("gives the server's Finished over ClientHello...EncryptedExtensions, and the client's over ...EndOfEarlyData", () => {
    expect(hex(finishedKey(s.serverHandshakeTrafficSecret))).toBe(V.serverFinishedKey);
    expect(hex(verifyData(s.serverHandshakeTrafficSecret, transcriptHash(clientHello, serverHello, ee)))).toBe(V.serverVerifyData);
    expect(hex(handshakeMessage(HANDSHAKE.finished, b(V.serverVerifyData)))).toBe(V.serverFinished);
    const toEndOfEarlyData = transcriptHash(clientHello, serverHello, ee, serverFinished, endOfEarlyData);
    expect(hex(finishedKey(s.clientHandshakeTrafficSecret))).toBe(V.clientFinishedKey);
    expect(hex(verifyData(s.clientHandshakeTrafficSecret, toEndOfEarlyData))).toBe(V.clientVerifyData);
    expect(hex(handshakeMessage(HANDSHAKE.finished, b(V.clientVerifyData)))).toBe(V.clientFinished);
  });

  it("ends with the resumption secret over ClientHello...client Finished, EndOfEarlyData included", () => {
    const toClientFinished = transcriptHash(clientHello, serverHello, ee, serverFinished, endOfEarlyData, clientFinished);
    expect(hex(toClientFinished)).toBe(V.transcriptHashToClientFinished);
    expect(hex(deriveSecret(s.mainSecret, "res master", toClientFinished))).toBe(V.resumptionSecret);
  });

  it("differs at every secret after the Early Secret when the PSK is left out", () => {
    const without = keySchedule(b(V.sharedSecret), { clientHello, serverHello, serverFlight: [ee, serverFinished] });
    expect(without.binderKey).toBeUndefined();
    const named = ["earlySecret", "derivedForHandshake", "handshakeSecret", "clientHandshakeTrafficSecret", "serverHandshakeTrafficSecret",
      "derivedForMain", "mainSecret", "clientApplicationTrafficSecret", "serverApplicationTrafficSecret", "exporterSecret"] as const;
    for (const name of named) expect(hex(without[name]), name).not.toBe(hex(s[name]));
  });
});
