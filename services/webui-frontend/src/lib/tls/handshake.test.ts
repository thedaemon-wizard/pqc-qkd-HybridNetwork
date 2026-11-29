/**
 * The handshake /tls runs. Its message encoders read and write RFC 8448's own
 * ClientHello and ServerHello back byte for byte; X25519MLKEM768 has the sizes of
 * RFC 10024 section 4 and both ends reach one schedule; and each way of breaking it
 * stops the end RFC 10024 or RFC 9846 says, with the alert it names.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { hex } from "../pki/der";
import { makeMlDsaChain } from "../pki/build";
import { clientFinish, clientShare, encapsulationKeyCheck, serverRespond, SIZES, TlsAlert, x25519Shared } from "./hybrid";
import { runHandshake, schedulesAgree, TLS_TAMPERS } from "./handshake";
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

describe("X25519MLKEM768 (RFC 10024 section 4)", () => {
  const r = seeded("hybrid");
  const keys = clientShare("X25519MLKEM768", r);
  const server = serverRespond("X25519MLKEM768", keys.share, r);
  const client = clientFinish(keys, server.share);

  it("has a 1216-byte client share, a 1120-byte server share and a 64-byte shared secret, ML-KEM first", () => {
    expect([keys.share.length, server.share.length, server.sharedSecret.length]).toEqual([1216, 1120, 64]);
    expect(hex(keys.share.subarray(0, SIZES.encapsulationKey))).toBe(hex(keys.ek!));
    expect(hex(keys.share.subarray(SIZES.encapsulationKey))).toBe(hex(keys.xPublic));
    expect(hex(server.sharedSecret)).toBe(hex(new Uint8Array([...server.kemSharedSecret!, ...server.x25519SharedSecret])));
  });

  it("gives both ends the same shared secret", () => {
    expect(hex(client.sharedSecret)).toBe(hex(server.sharedSecret));
  });

  it("refuses an encapsulation key with a value of q or more, as @noble/post-quantum does too", () => {
    const bad = keys.ek!.slice();
    bad[0] = 0xff;
    bad[1] |= 0x0f;
    expect(alertOf(() => encapsulationKeyCheck(bad))).toBe("illegal_parameter");
    expect(() => ml_kem768.encapsulate(bad)).toThrow();
    expect(alertOf(() => encapsulationKeyCheck(keys.ek!))).toBe("no alert");
  });

  it("refuses an all-zero X25519 output", () => {
    expect(alertOf(() => x25519Shared(keys.xPrivate, new Uint8Array(32)))).toBe("illegal_parameter");
  });
});

describe.each(["x25519", "X25519MLKEM768"] as const)("a handshake over %s", (group) => {
  const run = runHandshake(group, chain, seeded(`run ${group}`));

  it("completes with no alert, the client's checks of the server all passing", () => {
    expect(run.alert).toBeUndefined();
    expect(run.checks!.every((c) => c.ok)).toBe(true);
    expect(run.sent.map((s) => `${s.from}:${s.name}`)).toEqual(["client:ClientHello", "server:ServerHello", "server:EncryptedExtensions",
      "server:Certificate", "server:CertificateVerify", "server:Finished", "client:Finished"]);
  });

  it("gives both ends one schedule, from a shared secret of the group's size", () => {
    expect(schedulesAgree(run)).toBe(true);
    expect(run.client!.sharedSecret.length).toBe(group === "x25519" ? 32 : 64);
    expect(run.client!.schedule!.resumptionSecret).toBeDefined();
  });

  it("puts the key share where it says, of the group's size", () => {
    const [ch, sh] = run.sent;
    expect(ch.share!.length).toBe(group === "x25519" ? 32 : 1216);
    expect(sh.share!.length).toBe(group === "x25519" ? 32 : 1120);
    for (const s of [ch, sh]) expect(s.share!.offset).toBeGreaterThan(0);
  });

  it.each(TLS_TAMPERS.map((t) => [t.id, t] as const))("broken by %s, stops where it should", (id, t) => {
    if (t.hybridOnly && group === "x25519") {
      expect(() => runHandshake(group, chain, seeded("no"), id)).toThrow(/needs X25519MLKEM768/);
      return;
    }
    const broken = runHandshake(group, chain, seeded(`break ${id}`), id);
    expect(broken.alert).toMatchObject({ from: t.stops, alert: t.alert });
    expect(broken.client?.schedule).toBeUndefined();
  });
});
