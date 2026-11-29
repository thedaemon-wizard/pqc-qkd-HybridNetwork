/**
 * The TLS 1.3 key schedule held to RFC 8448 Section 3, byte for byte: the X25519
 * shared secret from either side's keys, every secret of RFC 9846's Figure 5, the
 * traffic keys and IVs, and both Finished messages.
 */
import { describe, expect, it } from "vitest";
import { x25519 } from "@noble/curves/ed25519.js";
import { hex } from "../pki/der";
import {
  finishedKey, handshakeMessage, HANDSHAKE, hkdfLabel, keySchedule, trafficKeys, transcriptHash, verifyData,
} from "./keySchedule";
import { RFC8448_SECTION3 as V } from "./vectors/rfc8448Section3";

const b = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const serverFlight = [V.encryptedExtensions, V.certificate, V.certificateVerify, V.serverFinished].map(b);
const flight = { clientHello: b(V.clientHello), serverHello: b(V.serverHello), serverFlight, clientFinished: b(V.clientFinished) };

describe("RFC 8448 Section 3: X25519", () => {
  it("derives each public key from its private key, and the same shared secret from either side", () => {
    expect(hex(x25519.getPublicKey(b(V.clientPrivateKey)))).toBe(V.clientPublicKey);
    expect(hex(x25519.getPublicKey(b(V.serverPrivateKey)))).toBe(V.serverPublicKey);
    expect(hex(x25519.getSharedSecret(b(V.clientPrivateKey), b(V.serverPublicKey)))).toBe(V.sharedSecret);
    expect(hex(x25519.getSharedSecret(b(V.serverPrivateKey), b(V.clientPublicKey)))).toBe(V.sharedSecret);
  });
});

describe("RFC 8448 Section 3: HkdfLabel and the transcript", () => {
  it("encodes the labels as the trace prints them", () => {
    expect(hex(hkdfLabel("derived", transcriptHash(), 32))).toBe(V.derivedInfo);
    expect(hex(hkdfLabel("c hs traffic", b(V.transcriptHashToServerHello), 32))).toBe(V.clientHandshakeTrafficInfo);
  });

  it("hashes the empty transcript and the three transcripts the schedule uses", () => {
    const s = keySchedule(b(V.sharedSecret), flight);
    expect(hex(transcriptHash())).toBe(V.emptyTranscriptHash);
    expect(hex(s.transcriptHashToServerHello)).toBe(V.transcriptHashToServerHello);
    expect(hex(s.transcriptHashToServerFinished)).toBe(V.transcriptHashToServerFinished);
    expect(hex(s.transcriptHashToClientFinished!)).toBe(V.transcriptHashToClientFinished);
  });
});

describe("RFC 8448 Section 3: the key schedule of RFC 9846 Figure 5", () => {
  const s = keySchedule(b(V.sharedSecret), flight);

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

  it("lists its steps in Figure 5's order, ending with the resumption secret", () => {
    expect(s.steps.map((x) => x.name)).toEqual(["Early Secret", "derived", "Handshake Secret", "client_handshake_traffic_secret",
      "server_handshake_traffic_secret", "derived", "Main Secret", "client_application_traffic_secret_0",
      "server_application_traffic_secret_0", "exporter_secret", "resumption_secret"]);
  });
});

describe("RFC 8448 Section 3: traffic keys and Finished", () => {
  const s = keySchedule(b(V.sharedSecret), flight);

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

  it("makes the server's Finished over ClientHello...CertificateVerify, and the client's over ...server Finished", () => {
    const toCertVerify = transcriptHash(flight.clientHello, flight.serverHello, ...serverFlight.slice(0, 3));
    expect(hex(finishedKey(s.serverHandshakeTrafficSecret))).toBe(V.serverFinishedKey);
    expect(hex(verifyData(s.serverHandshakeTrafficSecret, toCertVerify))).toBe(V.serverVerifyData);
    expect(hex(handshakeMessage(HANDSHAKE.finished, b(V.serverVerifyData)))).toBe(V.serverFinished);
    expect(hex(finishedKey(s.clientHandshakeTrafficSecret))).toBe(V.clientFinishedKey);
    expect(hex(verifyData(s.clientHandshakeTrafficSecret, s.transcriptHashToServerFinished))).toBe(V.clientVerifyData);
    expect(hex(handshakeMessage(HANDSHAKE.finished, b(V.clientVerifyData)))).toBe(V.clientFinished);
  });
});
