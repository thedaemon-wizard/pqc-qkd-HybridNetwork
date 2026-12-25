/**
 * libsodium 1.0.23 (jedisct1/libsodium, ISC), whose crypto_pqsign_mldsa44_* (ML-DSA-44, FIPS 204) and
 * crypto_pqsign_slhdsa_sha2128s_* (SLH-DSA-SHA2-128s, FIPS 205) are new in that release, held against /pki's verifiers,
 * verifyMlDsa and verifySlhDsa, and the @noble/post-quantum keys and signatures the labs make; checklist row 4.4f.34.
 * tools/libsodium/harness.c answers one line per request, as for /tls's ML-KEM-768 (src/lib/tls/libsodiumMlKem.test.ts).
 *
 * For each algorithm: the same public and private keys from the same seeds; each side verifies the other's signatures,
 * with the empty context and with contexts of 1 to 255 bytes, and refuses a changed bit of the signature or the message,
 * another context and the empty one; both refuse a context of 256 bytes. libsodium signs hedged and offers no
 * deterministic signing, so its signatures are verified, not compared byte for byte. verifySlhDsa takes the empty context
 * alone, as RFC 9814 uses it: with a context the page's side is @noble/post-quantum's verify behind it.
 *
 * Runs only with LIBSODIUM_HARNESS set to the binary tools/libsodium/build.sh makes (the CI job libsodium).
 */
import { execFileSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { hex } from "./der";
import { ML_DSA, verifyMlDsa } from "./mldsaKeys";
import { SLH_DSA_BY_NAME, verifySlhDsa } from "./slhDsa";

const BIN = process.env.LIBSODIUM_HARNESS ?? "";
const DSA = Object.values(ML_DSA).find((s) => s.name === "ML-DSA-44")!;
const SLH = SLH_DSA_BY_NAME["SLH-DSA-SHA2-128s"];
const NONE = new Uint8Array(0);

const ALGS = [
  { name: "ML-DSA-44", set: "mldsa44", impl: DSA.impl, seedBytes: 32, seeds: 20,
    verify: (pk: Uint8Array, m: Uint8Array, sig: Uint8Array, context: Uint8Array) => verifyMlDsa(DSA, pk, m, sig, context) },
  { name: "SLH-DSA-SHA2-128s", set: "slhdsa_sha2128s", impl: SLH.impl, seedBytes: 48, seeds: 3,
    verify: (pk: Uint8Array, m: Uint8Array, sig: Uint8Array, context: Uint8Array) =>
      context.length ? SLH.impl.verify(sig, m, pk, { context }) : verifySlhDsa(SLH, pk, m, sig) },
];

/** `len` bytes, the same in every run. */
const bytesOf = (label: string, len: number) => shake256(new TextEncoder().encode(`libsodium/${label}`), { dkLen: len });
const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
/** The harness writes "-" for an empty message or context. */
const arg = (b: Uint8Array) => (b.length ? hex(b) : "-");
const flip = (b: Uint8Array, i: number) => {
  const o = Uint8Array.from(b);
  o[i % o.length] ^= 1 << (i % 8);
  return o;
};
/** One answer for each request. */
function ask(requests: string[]): string[] {
  const out = execFileSync(BIN, { input: `${requests.join("\n")}\n`, encoding: "utf8", maxBuffer: 1 << 26 }).trimEnd().split("\n");
  expect(out.length).toBe(requests.length);
  return out;
}

/** What each good signature is tried with: itself, then each change, which must be refused. */
function tries(i: number, m: Uint8Array, sig: Uint8Array, context: Uint8Array) {
  const other = context.length ? flip(context, i) : Uint8Array.of(1);
  return [
    { what: "as signed", ok: true, m, sig, context },
    { what: "a bit of the signature changed", ok: false, m, sig: flip(sig, 997 * i + 5), context },
    { what: "a bit of the message changed", ok: false, m: m.length ? flip(m, i) : Uint8Array.of(0), sig, context },
    { what: "another context", ok: false, m, sig, context: other },
    ...(context.length ? [{ what: "the empty context", ok: false, m, sig, context: NONE }] : []),
  ];
}

// SLH-DSA signs slowly in JavaScript: seconds for each of its tests, more on a busy machine.
describe.skipIf(!BIN)("libsodium 1.0.23's signatures against /pki's", { timeout: 60_000 }, () => {
  describe.each(ALGS)("$name", ({ name, set, impl, seedBytes, seeds, verify }) => {
    // The empty context first, then 1 and 255 bytes, the bounds of a context that is not empty; the first message is empty.
    const cases = Array.from({ length: seeds }, (_, i) => ({
      i,
      seed: bytesOf(`${name}/seed/${i}`, seedBytes),
      m: bytesOf(`${name}/message/${i}`, 41 * i),
      context: bytesOf(`${name}/context/${i}`, [0, 1, 255][i] ?? 7 * i),
    }));

    it("the same keys from the same seeds", () => {
      const theirs = ask(cases.map((c) => `skg ${set} ${hex(c.seed)}`));
      cases.forEach((c, i) => {
        const mine = impl.keygen(c.seed);
        expect(theirs[i], `seed ${i}`).toBe(`ok ${hex(mine.publicKey)} ${hex(mine.secretKey)}`);
      });
    });

    it("the page verifies what libsodium signs, and refuses each change", () => {
      const keys = cases.map((c) => impl.keygen(c.seed));
      const signed = ask(cases.map((c, i) => `sig ${set} ${hex(keys[i].secretKey)} ${arg(c.m)} ${arg(c.context)}`));
      cases.forEach((c, i) => {
        expect(signed[i], `signature ${i}`).toMatch(/^ok [0-9a-f]+$/);
        for (const t of tries(i, c.m, bytes(signed[i].slice(3)), c.context)) {
          expect(verify(keys[i].publicKey, t.m, t.sig, t.context), `signature ${i}, ${t.what}`).toBe(t.ok);
        }
      });
    });

    it("libsodium verifies what the page signs, and refuses each change", () => {
      const all = cases.flatMap((c) => {
        const { publicKey, secretKey } = impl.keygen(c.seed);
        const sig = impl.sign(c.m, secretKey, { context: c.context });
        return tries(c.i, c.m, sig, c.context).map((t) => ({ ...t, i: c.i, pk: publicKey }));
      });
      const said = ask(all.map((t) => `vfy ${set} ${hex(t.pk)} ${arg(t.m)} ${arg(t.context)} ${hex(t.sig)}`));
      all.forEach((t, n) => expect(said[n], `signature ${t.i}, ${t.what}`).toBe(t.ok ? "ok" : "err -1"));
    });

    it("both refuse a context of 256 bytes", () => {
      const { publicKey, secretKey } = impl.keygen(cases[0].seed);
      const m = bytesOf("long", 32);
      const long = bytesOf("long", 256);
      const sig = impl.sign(m, secretKey);
      expect(ask([`sig ${set} ${hex(secretKey)} ${hex(m)} ${hex(long)}`, `vfy ${set} ${hex(publicKey)} ${hex(m)} ${hex(long)} ${hex(sig)}`]))
        .toEqual(["err -1", "err -1"]);
      expect(() => impl.sign(m, secretKey, { context: long })).toThrow();
      expect(() => impl.verify(sig, m, publicKey, { context: long })).toThrow();
    });
  });

  it("signs hedged: two signatures of one message with one key differ", () => {
    for (const { set, impl, seedBytes } of ALGS) {
      const line = `sig ${set} ${hex(impl.keygen(bytesOf("hedged", seedBytes)).secretKey)} 00 -`;
      const [a, b] = ask([line, line]);
      expect(a, set).toMatch(/^ok /);
      expect(a, set).not.toBe(b);
    }
  });
});
