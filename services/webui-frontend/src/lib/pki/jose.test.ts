/**
 * JOSE for ML-DSA (RFC 9964, checklist row 4.4h.35): RFC 9964 Appendix A.1's three examples
 * as known answers, each a seed of 32 zero bytes, its AKP JWK and a JWS made with it, with the
 * signing input and signature in hex. From the seed, the page's code makes the
 * JWK's pub byte for byte; the signing input it forms is the RFC's; the JWK's kid is the JWK Thumbprint
 * the page computes (RFC 7638); the JWS verifies, its header naming the key's alg and kid; and
 * a changed signature, payload or header does not. Every check RFC 9964 asks of a key refuses
 * the key it is about, and a JWS the page signs verifies.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { hex } from "./der";
import {
  b64u, fromB64u, JOSE_ALGS, JWK_CHECK, jwkThumbprint, JWS_CHECK, parseCompact, privateJwk, publicJwk, readAkpJwk, signingInput,
  signJws, verifyJws, type FlattenedJws, type JoseAlg,
} from "./jose";
import { RFC9964_JOSE } from "./vectors/rfc9964AppendixA";
import { RFC7515_ES256 } from "./vectors/rfc7515AppendixA3";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  accountThumbprint, EC_CHECK, ecPrivateJwk, ecThumbprint, ES256, readAccountJwk, readEcJwk, signJwsEs256, verifyAccountJws,
} from "./jose";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`jose/${label}/${n++}`), { dkLen: len });
}
const failing = (checks: { name: string; ok: boolean }[]) => checks.filter((c) => !c.ok).map((c) => c.name);
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
/** The text with the lowest bit of its last character flipped: a bit past the last byte, when that character carries some. */
const strayBit = (s: string) => s.slice(0, -1) + ALPHABET[ALPHABET.indexOf(s.at(-1)!) ^ 1];

describe.each(RFC9964_JOSE.map((e) => [e.jwk.alg, e] as const))("RFC 9964 Appendix A.1, %s", (alg, e) => {
  const seed = Uint8Array.from(Buffer.from(e.priv, "hex"));

  it("makes the JWK's pub from the all-zero seed, and its priv is that seed", () => {
    expect(hex(seed)).toBe("00".repeat(32));
    expect(privateJwk(alg as JoseAlg, seed)).toEqual({ kty: "AKP", alg, pub: e.jwk.pub, priv: e.jwk.priv });
  });

  it("computes the JWK Thumbprint the RFC prints as kid, from kty, alg and pub alone", () => {
    expect(jwkThumbprint(e.jwk as Parameters<typeof jwkThumbprint>[0])).toBe(e.jwk.kid);
    expect(jwkThumbprint({ pub: e.jwk.pub, kty: "AKP", alg: alg as JoseAlg })).toBe(e.jwk.kid);
  });

  it("reads the JWK with every check RFC 9964 asks passing, the private one and its public part", () => {
    const priv = readAkpJwk(e.jwk);
    expect([failing(priv.checks), priv.checks.map((c) => c.name)]).toEqual([[], Object.values(JWK_CHECK)]);
    expect(priv.seed && hex(priv.seed)).toBe("00".repeat(32));
    const pub = readAkpJwk(publicJwk(alg as JoseAlg, fromB64u(e.jwk.pub)));
    expect([failing(pub.checks), pub.set?.name]).toEqual([[], alg]);
  });

  it("verifies the JWS, whose header names the key's alg and kid", () => {
    const key = readAkpJwk(e.jwk);
    const read = verifyJws(parseCompact(e.jws), { set: key.set!, publicKey: key.publicKey! });
    expect(failing(read.checks)).toEqual([]);
    expect(read.header).toEqual({ alg, kid: e.jwk.kid });
    expect(fromB64u(parseCompact(e.jws).signature).length).toBe(key.set!.sigBytes);
  });

  it("forms the signing input the RFC prints in hex, and its signature is the RFC's hex", () => {
    const jws = parseCompact(e.jws);
    expect([hex(signingInput(jws)), hex(fromB64u(jws.signature))]).toEqual([e.raw_to_be_signed, e.raw_signature]);
  });

  it("refuses the JWS with its signature, payload or header changed", () => {
    const key = readAkpJwk(e.jwk);
    const k = { set: key.set!, publicKey: key.publicKey! };
    const jws = parseCompact(e.jws);
    const sig = fromB64u(jws.signature);
    sig[100] ^= 0x01;
    expect(failing(verifyJws({ ...jws, signature: b64u(sig) }, k).checks)).toEqual([JWS_CHECK.signature]);
    expect(failing(verifyJws({ ...jws, payload: b64u(new TextEncoder().encode("another payload")) }, k).checks))
      .toEqual([JWS_CHECK.signature]);
    const other = JOSE_ALGS.find((a) => a !== alg)!;
    const header = b64u(new TextEncoder().encode(JSON.stringify({ alg: other, kid: e.jwk.kid })));
    expect(failing(verifyJws({ ...jws, protected: header }, k).checks)).toEqual([JWS_CHECK.alg, JWS_CHECK.signature]);
  });
});

describe("the checks of an AKP key, each refusing the key it is about", () => {
  const e = RFC9964_JOSE[0];
  const other = privateJwk("ML-DSA-44", seeded("other")(32));
  const cases: [string, Record<string, unknown>, string[]][] = [
    ["kty OKP", { ...e.jwk, kty: "OKP" }, [JWK_CHECK.kty]],
    ["no alg", { ...e.jwk, alg: undefined }, [JWK_CHECK.alg, JWK_CHECK.pub]],
    ["alg ML-DSA-99", { ...e.jwk, alg: "ML-DSA-99" }, [JWK_CHECK.alg, JWK_CHECK.pub]],
    ["alg ML-DSA-65 on a 44 key", { ...e.jwk, alg: "ML-DSA-65" }, [JWK_CHECK.pub]],
    ["pub one byte short", { ...e.jwk, pub: b64u(fromB64u(e.jwk.pub).subarray(1)) }, [JWK_CHECK.pub]],
    ["pub with padding", { ...e.jwk, pub: `${e.jwk.pub}=` }, [JWK_CHECK.pub]],
    ["pub with a bit past its last byte", { ...e.jwk, pub: strayBit(e.jwk.pub) }, [JWK_CHECK.pub]],
    ["priv of 31 bytes", { ...e.jwk, priv: b64u(new Uint8Array(31)) }, [JWK_CHECK.priv]],
    ["priv of another key", { ...e.jwk, priv: other.priv }, [JWK_CHECK.pair]],
  ];
  it.each(cases)("%s", (_, jwk, expected) => {
    const read = readAkpJwk(jwk);
    expect(failing(read.checks)).toEqual(expected);
    expect([read.set, read.publicKey]).toEqual([undefined, undefined]);
  });
});

describe("a JWS the page signs, in the flattened JSON serialization ACME uses", () => {
  it.each(JOSE_ALGS.map((a) => [a] as const))("%s: verifies, and its signature is the set's size", (alg) => {
    const seed = seeded(alg)(32);
    const jwk = privateJwk(alg, seed);
    const jws: FlattenedJws = signJws({ nonce: "n", url: "https://acme.example/new-account", jwk: publicJwk(alg, fromB64u(jwk.pub)) },
      new TextEncoder().encode('{"termsOfServiceAgreed":true}'), alg, seed, seeded(`${alg}/sign`));
    const key = readAkpJwk(jwk);
    const read = verifyJws(jws, { set: key.set!, publicKey: key.publicKey! });
    expect(failing(read.checks)).toEqual([]);
    expect(read.header?.alg).toBe(alg);
    expect(fromB64u(jws.signature).length).toBe(key.set!.sigBytes);
    expect(new TextDecoder().decode(read.payload)).toBe('{"termsOfServiceAgreed":true}');
  });

  it("decodes base64url strictly", () => {
    expect(hex(fromB64u("AAEC"))).toBe("000102");
    expect(b64u(Uint8Array.of(0xfb, 0xff))).toBe("-_8");
    for (const bad of ["AA==", "A+", "A/", "A A", "A", "AB"]) expect(() => fromB64u(bad), bad).toThrow();
  });
});

describe("ES256 (RFC 7518 section 3.4), held to RFC 7515 Appendix A.3", () => {
  const e = RFC7515_ES256;

  it("makes x and y from d, and reads the key with every check passing", () => {
    expect(ecPrivateJwk(fromB64u(e.jwk.d))).toEqual(e.jwk);
    const read = readEcJwk(e.jwk);
    expect([failing(read.checks), read.checks.map((c) => c.name)]).toEqual([[], Object.values(EC_CHECK)]);
  });

  it("verifies the RFC's JWS, and refuses it with a byte of its signature changed", () => {
    const { key } = readAccountJwk(e.jwk);
    const jws = parseCompact(e.jws);
    expect([key?.alg, failing(verifyAccountJws(jws, key!).checks)]).toEqual([ES256, []]);
    const sig = fromB64u(jws.signature);
    sig[0] ^= 0x01;
    expect(failing(verifyAccountJws({ ...jws, signature: b64u(sig) }, key!).checks)).toEqual([JWS_CHECK.signature]);
  });

  it("signs a JWS that verifies, its signature R || S of 64 bytes", () => {
    const d = fromB64u(e.jwk.d);
    const jws = signJwsEs256({ nonce: "n", url: "https://acme.example/new-account" }, new TextEncoder().encode("{}"), d);
    const { key } = readAccountJwk(ecPrivateJwk(d));
    expect([failing(verifyAccountJws(jws, key!).checks), fromB64u(jws.signature).length]).toEqual([[], 64]);
  });

  it("computes the JWK Thumbprint over crv, kty, x and y, in that order", () => {
    const canonical = `{"crv":"P-256","kty":"EC","x":"${e.jwk.x}","y":"${e.jwk.y}"}`;
    expect(ecThumbprint(e.jwk)).toBe(b64u(sha256(new TextEncoder().encode(canonical))));
    expect(accountThumbprint(readAccountJwk(e.jwk).key!)).toBe(ecThumbprint(e.jwk));
  });

  it.each([
    ["crv P-384", { ...e.jwk, crv: "P-384" }, [EC_CHECK.crv]],
    ["x a byte short", { ...e.jwk, x: b64u(fromB64u(e.jwk.x).subarray(1)) }, [EC_CHECK.point, EC_CHECK.d]],
    ["a point off the curve", { ...e.jwk, y: b64u(Uint8Array.from(fromB64u(e.jwk.y), (b, i) => (i === 31 ? b ^ 0x01 : b))) }, [EC_CHECK.point, EC_CHECK.d]],
    ["d of another key", { ...e.jwk, d: b64u(sha256(new TextEncoder().encode("another key"))) }, [EC_CHECK.d]],
  ] as const)("refuses the key with %s", (_, jwk, expected) => {
    const read = readEcJwk(jwk);
    expect([failing(read.checks), read.publicKey]).toEqual([expected, undefined]);
  });
});
