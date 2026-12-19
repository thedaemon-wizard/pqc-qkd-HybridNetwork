/**
 * The key-share checks of /tls against Project Wycheproof (C2SP/wycheproof, Apache-2.0), read from the pinned
 * submodule submodules/wycheproof: every case of seven of its files, each run through the function the page runs for
 * that step rather than through the library alone (checklist row 4.4g.10), and of an eighth, x448_test.json, for the
 * X448 part of MLKEM1024X448, a group of an Internet-Draft the page does not offer (row 4.4g.44).
 *
 *   file                               cases  run through
 *   ecdh_secp256r1_ecpoint_test.json     355  nistShared, the P-256 part of SecP256r1MLKEM768
 *   ecdh_secp384r1_ecpoint_test.json     790  nistShared, the P-384 part of SecP384r1MLKEM1024
 *   x25519_test.json                     518  x25519Shared, x25519 alone and the X25519 part of X25519MLKEM768
 *   mlkem_768_encaps_test.json           265  serverRespond, over X25519MLKEM768 and over SecP256r1MLKEM768
 *   mlkem_1024_encaps_test.json          269  serverRespond, over SecP384r1MLKEM1024 (and MLKEM1024X448)
 *   mlkem_768_test.json                  201  clientShare and clientFinish, over the same two groups as above
 *   mlkem_1024_test.json                 202  clientShare and clientFinish, over SecP384r1MLKEM1024 (and MLKEM1024X448)
 *   x448_test.json                       510  x448Shared, the X448 part of MLKEM1024X448
 *
 * Wycheproof's "acceptable" is the latitude a primitive may take; TLS 1.3 takes none in two places, so a result here
 * is what the page must do, not only what the primitive may do:
 *   - P-256 and P-384: a "valid" point gives Wycheproof's shared x-coordinate. Every "invalid" one ends in
 *     illegal_parameter, a point off the curve by the on-curve check and a malformed encoding by the length check.
 *     The one "acceptable" case of each file is a compressed point, which a TLS 1.3 key share may not carry (the
 *     uncompressed form only), so it ends in illegal_parameter too.
 *   - X25519: every "valid" case, and the "acceptable" ones that RFC 7748 computes (twist points, non-canonical u),
 *     give the shared secret. The 31 whose shared secret is all zero end in illegal_parameter: the check TLS 1.3 adds.
 *   - X448: the same, with 11 all-zero shared secrets; its 12 "invalid" cases are 57-byte public keys, which a 56-byte
 *     X448 part cannot be, so they end in illegal_parameter by the length check.
 *   - ML-KEM encapsulation: a "valid" key gives Wycheproof's ciphertext and shared secret for its m, which the page's
 *     random draws. A key with a coefficient not below q ends in the modulus check's illegal_parameter. A key of
 *     another length makes the client share another length, which ends in illegal_parameter first.
 *   - ML-KEM decapsulation: a "valid" case gives Wycheproof's encapsulation key from its seed and its shared secret
 *     from the ciphertext, implicit rejection included. A ciphertext of another length ends in illegal_parameter. A
 *     seed of another length cannot come from the page, which always draws 64 bytes, so those cases check that the
 *     library refuses one.
 *
 * The count of each kind is pinned, so an update of the submodule that adds or drops cases shows here first.
 */
import { describe, expect, it } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { x25519 } from "@noble/curves/ed25519.js";
import { x448 } from "@noble/curves/ed448.js";
import { p256, p384 } from "@noble/curves/nist.js";
import { concat, hex } from "../pki/der";
import { clientFinish, clientShare, HYBRIDS, nistShared, serverRespond, TlsAlert, x25519Shared, x448Shared, type HybridName } from "./hybrid";

const HERE = new URL(".", import.meta.url).pathname;
const FRONTEND = join(HERE, "../../..");
const WYCHEPROOF = join(FRONTEND, "../../submodules/wycheproof");
const VECTORS = join(WYCHEPROOF, "testvectors_v1");
if (!existsSync(join(VECTORS, "x25519_test.json"))) {
  throw new Error(`${WYCHEPROOF} is not checked out: git submodule update --init --depth 1 submodules/wycheproof`);
}

interface Case {
  tcId: number;
  comment: string;
  flags: string[];
  result: "valid" | "invalid" | "acceptable";
  [field: string]: unknown;
}

const cases = (file: string): Case[] =>
  JSON.parse(readFileSync(join(VECTORS, file), "utf8")).testGroups.flatMap((g: { tests: Case[] }) => g.tests);
const field = (c: Case, name: string) => c[name] as string;
const bytes = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
const tally = (all: Case[]) => all.reduce<Record<string, number>>((t, c) => ({ ...t, [c.result]: (t[c.result] ?? 0) + 1 }), {});

/** What `f` threw, or undefined. */
function thrown(f: () => unknown): unknown {
  try {
    f();
  } catch (e) {
    return e;
  }
  return undefined;
}

/** That `f` ends in the alert illegal_parameter, for the reason `why` matches. */
function expectIllegal(f: () => unknown, why: RegExp, label: string): void {
  const e = thrown(f);
  expect(e, label).toBeInstanceOf(TlsAlert);
  expect((e as TlsAlert).alert, label).toBe("illegal_parameter");
  expect((e as TlsAlert).why, label).toMatch(why);
}

/** Wycheproof writes a private key as a big-endian integer, shorter or with a leading zero byte; the page holds it as a scalar of fixed length. */
function scalar(h: string, length: number): Uint8Array {
  const v = BigInt(`0x${h || "0"}`);
  return Uint8Array.from({ length }, (_, i) => Number((v >> BigInt(8 * (length - 1 - i))) & 0xffn));
}

/** A `random` that hands out the given draws in order, each only for a request of its own length. */
function scripted(...draws: Uint8Array[]): (n: number) => Uint8Array {
  return (n) => {
    const next = draws.shift();
    if (!next || next.length !== n) throw new Error(`a draw of ${n} bytes was not scripted`);
    return next;
  };
}

describe.each([
  { file: "ecdh_secp256r1_ecpoint_test.json", group: "SecP256r1MLKEM768" as HybridName, length: 32, counts: { valid: 330, invalid: 24, acceptable: 1 } },
  { file: "ecdh_secp384r1_ecpoint_test.json", group: "SecP384r1MLKEM1024" as HybridName, length: 48, counts: { valid: 771, invalid: 18, acceptable: 1 } },
])("Wycheproof's $file through nistShared", ({ file, group, length, counts }) => {
  const all = cases(file);
  const part = HYBRIDS[group].ecdh;

  it("holds the cases this test was written against", () => {
    expect(tally(all)).toEqual(counts);
    // The one acceptable case is a compressed point: allowed for ECDH in general, not in a TLS 1.3 key share.
    expect(all.filter((c) => c.result === "acceptable").map((c) => c.flags)).toEqual([["CompressedPublic", "CompressedPoint"]]);
  });

  it("gives Wycheproof's shared x-coordinate for every valid point", () => {
    for (const c of all.filter((c) => c.result === "valid")) {
      expect(hex(nistShared(part, scalar(field(c, "private"), length), bytes(field(c, "public")))), `tcId ${c.tcId}`).toBe(field(c, "shared"));
    }
  }, 60_000);

  it("ends every invalid point and the compressed one in illegal_parameter, by the check that applies", () => {
    const rest = all.filter((c) => c.result !== "valid");
    for (const c of rest) {
      // A point off the curve is caught as one; every other case here is the wrong length for the uncompressed form.
      const why = c.flags.includes("InvalidCurveAttack") ? /not a point on the curve/ : /share is \d+ bytes, not \d+/;
      expectIllegal(() => nistShared(part, scalar(field(c, "private"), length), bytes(field(c, "public"))), why, `tcId ${c.tcId} ${c.comment}`);
    }
    expect(rest.filter((c) => c.flags.includes("InvalidCurveAttack")).length).toBe(16);
  }, 60_000);
});

describe("Wycheproof's x25519_test.json through x25519Shared", () => {
  const all = cases("x25519_test.json");
  const allZero = (c: Case) => c.flags.includes("ZeroSharedSecret");

  it("holds the cases this test was written against", () => {
    expect(tally(all)).toEqual({ valid: 264, acceptable: 254 });
    expect(all.filter(allZero).length).toBe(31);
    expect(all.filter(allZero).every((c) => /^(00)+$/.test(field(c, "shared")))).toBe(true);
    expect(all.filter((c) => !allZero(c)).every((c) => !/^(00)+$/.test(field(c, "shared")))).toBe(true);
  });

  it("gives the shared secret for every valid case and every acceptable one RFC 7748 computes", () => {
    const computed = all.filter((c) => !allZero(c));
    for (const c of computed) {
      expect(hex(x25519Shared(bytes(field(c, "private")), bytes(field(c, "public")))), `tcId ${c.tcId} ${c.flags.join(",")}`).toBe(field(c, "shared"));
    }
    expect(computed.length).toBe(487);
  }, 60_000);

  it("ends each of the 31 all-zero shared secrets in illegal_parameter", () => {
    for (const c of all.filter(allZero)) {
      expectIllegal(() => x25519Shared(bytes(field(c, "private")), bytes(field(c, "public"))), /all zero/, `tcId ${c.tcId} ${c.comment}`);
    }
  }, 60_000);
});

describe("Wycheproof's x448_test.json through x448Shared (the X448 part of MLKEM1024X448)", () => {
  const all = cases("x448_test.json");
  const allZero = (c: Case) => c.flags.includes("ZeroSharedSecret");

  it("holds the cases this test was written against", () => {
    expect(tally(all)).toEqual({ valid: 253, acceptable: 245, invalid: 12 });
    expect(all.filter(allZero).length).toBe(11);
    expect(all.filter(allZero).every((c) => /^(00)+$/.test(field(c, "shared")))).toBe(true);
    expect(all.filter((c) => c.result === "invalid")
      .every((c) => c.flags.includes("PublicKeyTooLong") && bytes(field(c, "public")).length === 57)).toBe(true);
  });

  it("gives the shared secret for every valid case and every acceptable one RFC 7748 computes", () => {
    const computed = all.filter((c) => !allZero(c) && c.result !== "invalid");
    for (const c of computed) {
      expect(hex(x448Shared(bytes(field(c, "private")), bytes(field(c, "public")))), `tcId ${c.tcId} ${c.flags.join(",")}`).toBe(field(c, "shared"));
    }
    expect(computed.length).toBe(487);
  }, 60_000);

  it("ends each of the 11 all-zero shared secrets, and each of the 12 57-byte public keys, in illegal_parameter", () => {
    for (const c of all.filter(allZero)) {
      expectIllegal(() => x448Shared(bytes(field(c, "private")), bytes(field(c, "public"))), /all zero/, `tcId ${c.tcId} ${c.comment}`);
    }
    for (const c of all.filter((c) => c.result === "invalid")) {
      expectIllegal(() => x448Shared(bytes(field(c, "private")), bytes(field(c, "public"))), /an X448 share is 56 bytes, not 57/,
        `tcId ${c.tcId} ${c.comment}`);
    }
  }, 60_000);
});

/** The first draw of each group's ECDH key pair: an X25519 or X448 private key, or the seed a NIST curve's scalar is made from. */
const ECDH_DRAW: Record<HybridName, number> = { X25519MLKEM768: 32, SecP256r1MLKEM768: 48, SecP384r1MLKEM1024: 72, MLKEM1024X448: 56 };

/** A valid ECDH share of the group, the peer's half of every hybrid share below. */
function peerShare(group: HybridName, fill: number): Uint8Array {
  const draw = new Uint8Array(ECDH_DRAW[group]).fill(fill);
  if (group === "X25519MLKEM768") return x25519.getPublicKey(draw);
  if (group === "MLKEM1024X448") return x448.getPublicKey(draw);
  const curve = group === "SecP256r1MLKEM768" ? p256 : p384;
  return curve.getPublicKey(curve.utils.randomSecretKey(draw), false);
}

/** The ML-KEM part and the ECDH part, in the group's order (ML-KEM first in X25519MLKEM768 and MLKEM1024X448, not in the NIST-curve hybrids). */
const inOrder = (group: HybridName, kemPart: Uint8Array, ecdhPart: Uint8Array) =>
  HYBRIDS[group].kemFirst ? concat(kemPart, ecdhPart) : concat(ecdhPart, kemPart);

describe.each([
  { file: "mlkem_768_encaps_test.json", groups: ["X25519MLKEM768", "SecP256r1MLKEM768"] as HybridName[], counts: { valid: 133, invalid: 132 }, notReduced: 112 },
  { file: "mlkem_1024_encaps_test.json", groups: ["SecP384r1MLKEM1024", "MLKEM1024X448"] as HybridName[], counts: { valid: 133, invalid: 136 },
    notReduced: 116 },
])("Wycheproof's $file through serverRespond", ({ file, groups, counts, notReduced }) => {
  const all = cases(file);

  it("holds the cases this test was written against", () => {
    expect(tally(all)).toEqual(counts);
    const ek = HYBRIDS[groups[0]].kem.ek;
    expect(all.filter((c) => c.result === "invalid" && bytes(field(c, "ek")).length === ek).length).toBe(notReduced);
    expect(all.every((c) => bytes(field(c, "m")).length === 32)).toBe(true);
  });

  it.each(groups)("over %s, each valid key gives Wycheproof's ciphertext and shared secret for its m", (group) => {
    const peer = peerShare(group, 9);
    for (const c of all.filter((c) => c.result === "valid")) {
      const r = serverRespond(group, inOrder(group, bytes(field(c, "ek")), peer),
        scripted(new Uint8Array(ECDH_DRAW[group]).fill(7), bytes(field(c, "m"))));
      expect(hex(r.ciphertext!), `tcId ${c.tcId}`).toBe(field(c, "c"));
      expect(hex(r.kemSharedSecret!), `tcId ${c.tcId}`).toBe(field(c, "K"));
    }
  }, 120_000);

  it.each(groups)("over %s, each invalid key ends in illegal_parameter: the modulus check, or the client share's length", (group) => {
    const peer = peerShare(group, 9);
    const ek = HYBRIDS[group].kem.ek;
    for (const c of all.filter((c) => c.result === "invalid")) {
      const key = bytes(field(c, "ek"));
      const why = key.length === ek ? /modulus check/ : /client share is \d+ bytes, not \d+/;
      expectIllegal(() => serverRespond(group, inOrder(group, key, peer), scripted(new Uint8Array(ECDH_DRAW[group]).fill(7))), why,
        `tcId ${c.tcId} ${c.comment}`);
    }
  }, 60_000);
});

describe.each([
  { file: "mlkem_768_test.json", groups: ["X25519MLKEM768", "SecP256r1MLKEM768"] as HybridName[], counts: { valid: 161, invalid: 40 } },
  { file: "mlkem_1024_test.json", groups: ["SecP384r1MLKEM1024", "MLKEM1024X448"] as HybridName[], counts: { valid: 162, invalid: 40 } },
])("Wycheproof's $file through clientShare and clientFinish", ({ file, groups, counts }) => {
  const all = cases(file);
  const seed64 = (c: Case) => bytes(field(c, "seed")).length === 64;

  it("holds the cases this test was written against", () => {
    expect(tally(all)).toEqual(counts);
    // Twenty seeds of another length and twenty ciphertexts of another length; nothing else is invalid.
    const invalid = all.filter((c) => c.result === "invalid");
    expect(invalid.filter((c) => !seed64(c)).length).toBe(20);
    const ct = HYBRIDS[groups[0]].kem.ct;
    expect(invalid.filter((c) => seed64(c) && bytes(field(c, "c")).length !== ct).length).toBe(20);
    expect(all.filter((c) => c.result === "valid").every((c) => seed64(c) && bytes(field(c, "c")).length === ct)).toBe(true);
  });

  it.each(groups)("over %s, each valid case gives Wycheproof's key from its seed and its shared secret from the ciphertext", (group) => {
    const server = peerShare(group, 11);
    for (const c of all.filter((c) => c.result === "valid")) {
      const keys = clientShare(group, scripted(new Uint8Array(ECDH_DRAW[group]).fill(5), bytes(field(c, "seed"))));
      expect(hex(keys.ek!), `tcId ${c.tcId}`).toBe(field(c, "ek"));
      const r = clientFinish(keys, inOrder(group, bytes(field(c, "c")), server));
      expect(hex(r.kemSharedSecret!), `tcId ${c.tcId} ${c.flags.join(",")}`).toBe(field(c, "K"));
    }
  }, 120_000);

  it.each(groups)("over %s, a ciphertext of another length ends in illegal_parameter", (group) => {
    const server = peerShare(group, 11);
    for (const c of all.filter((c) => c.result === "invalid" && seed64(c))) {
      const keys = clientShare(group, scripted(new Uint8Array(ECDH_DRAW[group]).fill(5), bytes(field(c, "seed"))));
      expect(hex(keys.ek!), `tcId ${c.tcId}`).toBe(field(c, "ek"));
      expectIllegal(() => clientFinish(keys, inOrder(group, bytes(field(c, "c")), server)), /server share is \d+ bytes, not \d+/,
        `tcId ${c.tcId} ${c.comment}`);
    }
  }, 60_000);

  it("a seed of another length, which the page never draws, is refused by the library", () => {
    const kem = HYBRIDS[groups[0]].kem.impl;
    for (const c of all.filter((c) => !seed64(c))) {
      expect(() => kem.keygen(bytes(field(c, "seed"))), `tcId ${c.tcId} ${c.comment}`).toThrow();
    }
  });
});
