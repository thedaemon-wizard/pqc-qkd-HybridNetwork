/**
 * The handshake /tls runs. Its message encoders read and write RFC 8448's own
 * ClientHello and ServerHello back byte for byte; each hybrid of RFC 10024 section 4
 * has its sizes and its order of parts (ML-KEM first in X25519MLKEM768, ECDH first in
 * SecP256r1MLKEM768 and SecP384r1MLKEM1024), as MLKEM1024X448 has draft-preussmattsson-
 * tls-mlkem1024-x448's (ML-KEM first; the page does not offer it), and both ends reach one schedule; the ECDH
 * part refuses what RFC 9846 refuses; and each way of breaking it stops the end RFC 10024
 * or RFC 9846 says, with the alert it names, where the group has the part it breaks.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { p256, p384 } from "@noble/curves/nist.js";
import { ml_kem1024, ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { hex } from "../pki/der";
import { makeMlDsaChain } from "../pki/build";
import {
  clientFinish, clientShare, ecdhShared, encapsulationKeyCheck, GROUP_NAMES, GROUPS, HYBRIDS, partsOf, serverRespond, sizesOf, TlsAlert,
  x25519Shared, x448Shared, type HybridName,
} from "./hybrid";
import { reusedX25519Entries, runHandshake, schedulesAgree, secondShareApplies, tamperApplies, TLS_TAMPERS } from "./handshake";
import { readClientHello, readClientKeyShare, readServerHello, readServerKeyShare, writeClientHello, writeServerHello, EXTENSION, extension } from "./messages";
import { RFC8448_SECTION3 as V } from "./vectors/rfc8448Section3";

const b = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 10, 29, 12));
const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44", AT, seeded("tls chain"));
const alertOf = (f: () => unknown) => {
  try {
    f();
  } catch (e) {
    return e instanceof TlsAlert ? e.alert : `not an alert: ${(e as Error).message}`;
  }
  return "no alert";
};

describe("the messages, held to RFC 8448 Section 3", () => {
  it("reads its ClientHello and writes it back byte for byte, with the client's X25519 share in key_share", () => {
    const ch = readClientHello(b(V.clientHello));
    expect(hex(writeClientHello(ch))).toBe(V.clientHello);
    expect(readClientKeyShare(extension(ch.extensions, EXTENSION.keyShare)!)).toEqual([{ group: 0x001d, share: b(V.clientPublicKey) }]);
  });

  it("reads its ServerHello and writes it back byte for byte, with the server's X25519 share", () => {
    const sh = readServerHello(b(V.serverHello));
    expect(hex(writeServerHello(sh))).toBe(V.serverHello);
    expect(readServerKeyShare(extension(sh.extensions, EXTENSION.keyShare)!)).toEqual({ group: 0x001d, share: b(V.serverPublicKey) });
  });
});

describe("the groups' code points (IANA TLS Supported Groups, RFC 10024 section 7)", () => {
  it("are x25519 0x001d, SecP256r1MLKEM768 0x11eb, X25519MLKEM768 0x11ec, SecP384r1MLKEM1024 0x11ed and MLKEM1024X448 0x11ef", () => {
    // MLKEM1024X448: 4591 in IANA's registry, which cites draft-preussmattsson-tls-mlkem1024-x448-01 (section 5.1 of -04).
    expect(GROUPS).toEqual({ x25519: 0x001d, X25519MLKEM768: 0x11ec, SecP256r1MLKEM768: 0x11eb, SecP384r1MLKEM1024: 0x11ed,
      MLKEM1024X448: 0x11ef });
    expect(GROUPS.MLKEM1024X448).toBe(4591);
  });
});

const HYBRID_CASES: [HybridName, number, number, number, string][] = [
  ["X25519MLKEM768", 1216, 1120, 64, "ML-KEM first"],
  ["SecP256r1MLKEM768", 1249, 1153, 64, "ECDH first"],
  ["SecP384r1MLKEM1024", 1665, 1665, 80, "ECDH first"],
  // draft-preussmattsson-tls-mlkem1024-x448 Table 1 and sections 3.1 and 3.2.
  ["MLKEM1024X448", 1624, 1624, 88, "ML-KEM first"],
];

describe.each(HYBRID_CASES)("%s (RFC 10024 section 4)", (group, clientBytes, serverBytes, secretBytes, order) => {
  const h = HYBRIDS[group];
  const r = seeded(`hybrid ${group}`);
  const keys = clientShare(group, r);
  const server = serverRespond(group, keys.share, r);
  const client = clientFinish(keys, server.share);
  const both = (kem: Uint8Array, ecdh: Uint8Array) => hex(new Uint8Array(h.kemFirst ? [...kem, ...ecdh] : [...ecdh, ...kem]));

  it(`has a ${clientBytes}-byte client share, a ${serverBytes}-byte server share and a ${secretBytes}-byte shared secret, ${order}`, () => {
    expect([keys.share.length, server.share.length, server.sharedSecret.length]).toEqual([clientBytes, serverBytes, secretBytes]);
    expect(sizesOf(group)).toEqual({ clientShare: clientBytes, serverShare: serverBytes, sharedSecret: secretBytes });
    expect(h.kemFirst).toBe(order === "ML-KEM first");
    expect(hex(keys.share)).toBe(both(keys.ek!, keys.ecdhPublic));
    expect(hex(server.share)).toBe(both(server.ciphertext!, server.share.subarray(h.kemFirst ? h.kem.ct : 0, h.kemFirst ? undefined : h.ecdh.share)));
    expect(hex(server.sharedSecret)).toBe(both(server.kemSharedSecret!, server.ecdhSharedSecret));
    expect(partsOf(group, "secret").map((p) => p.length).reduce((a, x) => a + x)).toBe(secretBytes);
  });

  it("gives both ends the same shared secret", () => {
    expect(hex(client.sharedSecret)).toBe(hex(server.sharedSecret));
  });

  it("refuses an encapsulation key with a value of q or more, as @noble/post-quantum does too", () => {
    const bad = keys.ek!.slice();
    bad[0] = 0xff;
    bad[1] |= 0x0f;
    expect(alertOf(() => encapsulationKeyCheck(bad, h.kem))).toBe("illegal_parameter");
    expect(() => (h.kem.k === 3 ? ml_kem768 : ml_kem1024).encapsulate(bad)).toThrow();
    expect(alertOf(() => encapsulationKeyCheck(keys.ek!, h.kem))).toBe("no alert");
    expect(alertOf(() => encapsulationKeyCheck(keys.ek!.subarray(1), h.kem))).toBe("illegal_parameter");
  });

  if (h.ecdh.name === "X25519") {
    it("refuses an all-zero X25519 output", () => {
      expect(alertOf(() => x25519Shared(keys.ecdhPrivate, new Uint8Array(32)))).toBe("illegal_parameter");
    });
  } else if (h.ecdh.name === "X448") {
    it("refuses an all-zero X448 output, and an X448 share of another length", () => {
      expect(alertOf(() => x448Shared(keys.ecdhPrivate, new Uint8Array(56)))).toBe("illegal_parameter");
      // u = p - 1 in RFC 7748's little-endian form, a low-order point (Wycheproof's x448_test.json has it): X448 gives all zero.
      const minusOne = new Uint8Array(56).fill(0xff);
      minusOne[0] = 0xfe;
      minusOne[28] = 0xfe;
      expect(alertOf(() => x448Shared(keys.ecdhPrivate, minusOne))).toBe("illegal_parameter");
      expect(alertOf(() => ecdhShared(h.ecdh, keys.ecdhPrivate, keys.ecdhPublic.subarray(1)))).toBe("illegal_parameter");
      const other = clientShare(group, seeded(`other ${group}`)).ecdhPublic;
      expect(ecdhShared(h.ecdh, keys.ecdhPrivate, other)).toHaveLength(56);
    });
  } else {
    it(`sends its ${h.ecdh.name} share in uncompressed form, and refuses one that is compressed, off the curve or of another length`, () => {
      const curve = h.ecdh.name === "P-256" ? p256 : p384;
      expect([keys.ecdhPublic.length, keys.ecdhPublic[0]]).toEqual([h.ecdh.share, 4]);
      expect(() => curve.Point.fromBytes(keys.ecdhPublic).assertValidity()).not.toThrow();
      const other = clientShare(group, seeded(`other ${group}`)).ecdhPublic;
      expect(ecdhShared(h.ecdh, keys.ecdhPrivate, other)).toHaveLength(h.ecdh.secret);
      const compressed = Uint8Array.from(other, (v, i) => (i === 0 ? 0x02 : v));
      const offCurve = Uint8Array.from(other, (v, i) => (i === other.length - 1 ? v ^ 0x01 : v));
      for (const bad of [compressed, offCurve, other.subarray(1)]) expect(alertOf(() => ecdhShared(h.ecdh, keys.ecdhPrivate, bad))).toBe("illegal_parameter");
    });
  }
});

describe.each(GROUP_NAMES)("a handshake over %s", (group) => {
  const run = runHandshake(group, chain, seeded(`run ${group}`));

  it("completes with no alert, the client's checks of the server all passing", () => {
    expect(run.alert).toBeUndefined();
    expect(run.checks!.every((c) => c.ok)).toBe(true);
    expect(run.sent.map((s) => `${s.from}:${s.name}`)).toEqual(["client:ClientHello", "server:ServerHello", "server:EncryptedExtensions",
      "server:Certificate", "server:CertificateVerify", "server:Finished", "client:Finished"]);
  });

  it("gives both ends one schedule, from a shared secret of the group's size", () => {
    expect(schedulesAgree(run)).toBe(true);
    expect(run.client!.sharedSecret.length).toBe(sizesOf(group).sharedSecret);
    expect(run.client!.schedule!.resumptionSecret).toBeDefined();
  });

  it("puts the key share where it says, of the group's size, its parts in the group's order", () => {
    const [ch, sh] = run.sent;
    expect(ch.share!.length).toBe(sizesOf(group).clientShare);
    expect(sh.share!.length).toBe(sizesOf(group).serverShare);
    expect(ch.share!.parts).toEqual(partsOf(group, "client"));
    for (const s of [ch, sh]) expect(s.share!.offset).toBeGreaterThan(0);
  });

  // The two that break the client's answer to a CertificateRequest are clientAuth.test.ts's.
  it.each(TLS_TAMPERS.filter((t) => t.for !== "client").map((t) => [t.id, t] as const))("broken by %s, stops where it should", (id, t) => {
    if (!tamperApplies(t, group)) {
      expect(() => runHandshake(group, chain, seeded("no"), id)).toThrow(/has no such part/);
      return;
    }
    const broken = runHandshake(group, chain, seeded(`break ${id}`), id);
    expect(broken.alert).toMatchObject({ from: t.stops, alert: t.alert });
    expect(broken.client?.schedule).toBeUndefined();
  });
});

describe("a second x25519 key share beside a hybrid's (RFC 9954 and RFC 9846 section 4.3.8, row 4.4g.23)", () => {
  const offered = (r: ReturnType<typeof runHandshake>) =>
    readClientKeyShare(extension(readClientHello(r.sent[0].bytes).extensions, EXTENSION.keyShare)!);

  it("reused: the x25519 share is the last 32 bytes of the X25519MLKEM768 share, and a server that does not check takes the hybrid", () => {
    const run = runHandshake("X25519MLKEM768", chain, seeded("reused"), undefined, { alsoX25519: "reused" });
    const [hybrid, x] = offered(run);
    expect([hybrid.group, x.group]).toEqual([GROUPS.X25519MLKEM768, GROUPS.x25519]);
    expect(hex(x.share)).toBe(hex(hybrid.share.subarray(hybrid.share.length - 32)));
    expect(reusedX25519Entries([hybrid, x])).toBe(1);
    expect(run.alert).toBeUndefined();
    expect(schedulesAgree(run)).toBe(true);
    expect(run.client!.sharedSecret.length).toBe(sizesOf("X25519MLKEM768").sharedSecret);
  });

  it("reused: a server that checks the shares are independent stops with illegal_parameter", () => {
    const run = runHandshake("X25519MLKEM768", chain, seeded("checked"), undefined, { alsoX25519: "reused", serverChecksIndependence: true });
    expect(run.alert).toMatchObject({ from: "server", alert: "illegal_parameter" });
    expect(run.alert!.why).toMatch(/RFC 9846 section 4\.3\.8/);
    expect(run.sent.map((s) => s.name)).toEqual(["ClientHello"]);
  });

  it.each(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"] as const)(
    "independent beside %s: the shares differ, and a server that checks finishes the handshake", (group) => {
      const run = runHandshake(group, chain, seeded(`independent ${group}`), undefined, { alsoX25519: "independent", serverChecksIndependence: true });
      const entries = offered(run);
      expect(entries.map((e) => e.group)).toEqual([GROUPS[group], GROUPS.x25519]);
      expect(reusedX25519Entries(entries)).toBe(0);
      expect(run.alert).toBeUndefined();
      expect(schedulesAgree(run)).toBe(true);
    });

  it("cannot reuse an X25519 part a group does not have, nor go beside x25519 alone", () => {
    expect(secondShareApplies("SecP256r1MLKEM768", "reused")).toBe(false);
    expect(secondShareApplies("x25519", "independent")).toBe(false);
    expect(() => runHandshake("SecP384r1MLKEM1024", chain, seeded("no"), undefined, { alsoX25519: "reused" })).toThrow(/only X25519MLKEM768/);
    expect(() => runHandshake("x25519", chain, seeded("no"), undefined, { alsoX25519: "independent" })).toThrow(/beside a hybrid/);
  });

  it("reused and broken by x25519-zero: both shares carry the low-order point, and the checking server stops before reading it", () => {
    const run = runHandshake("X25519MLKEM768", chain, seeded("zero"), "x25519-zero", { alsoX25519: "reused", serverChecksIndependence: true });
    const [hybrid, x] = offered(run);
    expect(hex(x.share)).toBe("00".repeat(32));
    expect(hex(hybrid.share.subarray(hybrid.share.length - 32))).toBe("00".repeat(32));
    expect(run.alert).toMatchObject({ from: "server", alert: "illegal_parameter" });
    expect(run.alert!.why).toMatch(/independently/);
  });
});
