/**
 * /bb84's distillation of one block (bb84Distil.ts), held to what was published or computed
 * elsewhere: Cascade's efficiency to Table 3 of arXiv:1407.3257v2, the Toeplitz hash to a
 * matrix product and to the Python service's own, Poly1305 to RFC 8439's example.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { poly1305 } from "@noble/ciphers/_poly1305.js";
import { bytesToHex, hexToBytes } from "@noble/ciphers/utils.js";

import {
  BLOCK_BITS, CASCADE_PASSES, CHECK_BITS, TAG_KEY_BITS, TAGS, cascade, cascadeBlockSizes, distilBlock, finalLength, toeplitzHash,
} from "./bb84Distil";
import type { BlockReply, BlockRequest } from "./bb84Distil.worker";
import { blockRequest, EMPTY_BB84_RUN, takeRound } from "./bb84Run";
import golden from "./bb84ToeplitzGolden.json";
import { mulberry32 } from "./bb84Wasm";
import { BUNDLED_PARAMS, H2 } from "./keyrate";

const bitsOf = (rnd: () => number, n: number) => Uint8Array.from({ length: n }, () => (rnd() < 0.5 ? 0 : 1));
const parse = (text: string) => Uint8Array.from(text, Number);

/** Two strings that differ in each bit with probability q, as the paper draws them (section 4), and in how many. */
function pair(q: number, rnd: () => number, n = BLOCK_BITS) {
  const alice = bitsOf(rnd, n);
  const bob = alice.map((b) => (rnd() < q ? b ^ 1 : b));
  return { alice, bob, errors: alice.reduce((k, b, i) => k + (b ^ bob[i]), 0) };
}

/**
 * Table 3 of arXiv:1407.3257v2: the error rate, the first two block sizes and f_EC. The
 * tolerance was fixed before the comparison was first run.
 */
const TABLE_3: [q: number, k1: number, k2: number, fEC: number][] = [
  [0.01, 128, 512, 1.04219], [0.02, 64, 512, 1.04006], [0.03, 32, 512, 1.03902], [0.05, 16, 256, 1.04313], [0.10, 8, 256, 1.05736],
];
const F_EC_TOLERANCE = 0.01;
/** Blocks per error rate in CI. CASCADE_BLOCKS asks for more, and prints what they give. */
const BLOCKS = Number(process.env.CASCADE_BLOCKS ?? 60);

describe("Cascade", () => {
  it.each(TABLE_3)("at an error rate of %f has the efficiency of the paper's Table 3, within 1 percent", (q, k1, k2, published) => {
    const rnd = mulberry32(20261225);
    const runs = Array.from({ length: BLOCKS }, () => {
      const { alice, bob, errors } = pair(q, rnd);
      const r = cascade(alice, bob, [k1, k2, 4096, ...Array<number>(CASCADE_PASSES - 3).fill(BLOCK_BITS / 2)], rnd);
      return { f: r.aliceSent.length / (BLOCK_BITS * H2(q)), errors, failed: r.corrected.some((b, i) => b !== alice[i]) };
    });
    // A block's f_EC follows the number of errors it drew, whose mean is known, so that part is taken out (a control
    // variate): the mean is the same and 60 blocks give it to about 0.1 percent.
    const mean = (x: number[]) => x.reduce((a, b) => a + b) / x.length;
    const mf = mean(runs.map((r) => r.f)), me = mean(runs.map((r) => r.errors));
    const slope = mean(runs.map((r) => (r.f - mf) * (r.errors - me))) / mean(runs.map((r) => (r.errors - me) ** 2));
    const f = mf - slope * (me - BLOCK_BITS * q);
    const stderr = Math.sqrt(mean(runs.map((r) => (r.f - mf - slope * (r.errors - me)) ** 2)) / (BLOCKS - 2));
    if (process.env.CASCADE_BLOCKS) {
      console.log(`error rate ${q}: ${BLOCKS} blocks, f_EC ${f.toFixed(5)} +/- ${stderr.toFixed(5)}, Table 3 ${published}, `
        + `${(100 * (f / published - 1)).toFixed(3)} %, blocks with errors left ${runs.filter((r) => r.failed).length}`);
    }
    expect(Math.abs(f / published - 1)).toBeLessThanOrEqual(F_EC_TOLERANCE);
    // The comparison means something only if the mean is known better than the tolerance.
    expect(stderr / published).toBeLessThan(F_EC_TOLERANCE / 4);
  }, 60_000);

  it("varies from block to block as the page says: a standard deviation of about 0.05 at an error rate of 1.5 percent", () => {
    const rnd = mulberry32(15);
    const f = Array.from({ length: 150 }, () => {
      const { alice, bob } = pair(0.015, rnd);
      return cascade(alice, bob, cascadeBlockSizes(0.015), rnd).aliceSent.length / (BLOCK_BITS * H2(0.015));
    });
    const mean = f.reduce((a, b) => a + b) / f.length;
    const sd = Math.sqrt(f.reduce((a, b) => a + (b - mean) ** 2, 0) / (f.length - 1));
    expect(sd).toBeGreaterThan(0.04);
    expect(sd).toBeLessThan(0.06);
    expect(Math.min(...f)).toBeLessThan(1);
  });

  it("leaves both ends with the same bits, from a block with none wrong to one at the abort ceiling", () => {
    for (const q of [0, 0.0005, 0.005, 0.015, 0.04, 0.08, 0.11]) {
      const rnd = mulberry32(7);
      const { alice, bob } = pair(q, rnd);
      const before = bob.slice();
      const { corrected } = cascade(alice, bob, cascadeBlockSizes(q), rnd);
      expect(corrected, `error rate ${q}`).toEqual(alice);
      expect(bob, "Bob's own string is not written to").toEqual(before);
    }
  });

  it("sends one parity each way for every block compared, and none for the last block of a pass after the first", () => {
    const { alice } = pair(0, mulberry32(1));
    const r = cascade(alice, alice, [1024, 4096, 8192], mulberry32(2));
    expect(r.aliceSent).toHaveLength(16 + 3 + 1);
    expect(r.bobSent).toEqual(r.aliceSent);
    // One wrong bit: its block of 1024 is found by the first pass and halved ten times.
    const bob = alice.slice(); bob[5000] ^= 1;
    const one = cascade(alice, bob, [1024, 4096, 8192], mulberry32(2));
    expect(one.corrected).toEqual(alice);
    expect(one.aliceSent).toHaveLength(16 + 10 + 3 + 1);
    expect(one.bobSent).toHaveLength(one.aliceSent.length);
  });

  it("takes the block sizes of the paper's section 4.5, which are Table 3's at 2, 3, 5 and 10 percent", () => {
    for (const [q, k1, k2] of TABLE_3.slice(1)) expect(cascadeBlockSizes(q).slice(0, 3)).toEqual([k1, k2, 4096]);
    // At 1 percent the rule gives 1024 for the second size where the table's search found 512.
    expect(cascadeBlockSizes(0.01).slice(0, 3)).toEqual([128, 1024, 4096]);
    for (const q of [0, 1e-9, 0.015, 0.11, 0.5]) {
      const sizes = cascadeBlockSizes(q);
      expect(sizes).toHaveLength(CASCADE_PASSES);
      for (const k of sizes) expect(Number.isInteger(Math.log2(k)) && k >= 1 && k <= BLOCK_BITS / 2, `${q}: ${k}`).toBe(true);
    }
  });
});

describe("the Toeplitz hash", () => {
  it("is the matrix product, bit by bit, across the word boundaries", () => {
    const rnd = mulberry32(3);
    for (const [n, m] of [[1, 1], [5, 3], [31, 32], [32, 33], [33, 31], [64, 64], [100, 70], [200, 129]]) {
      const bits = bitsOf(rnd, n), seed = bitsOf(rnd, n + m - 1);
      const product = Array.from({ length: m }, (_, i) => bits.reduce((sum, b, j) => sum ^ (seed[i + j] & b), 0));
      expect([...toeplitzHash(bits, seed, m)], `${n} to ${m}`).toEqual(product);
    }
    expect(() => toeplitzHash(new Uint8Array(8), new Uint8Array(8), 4)).toThrow(RangeError);
  });

  it("is the Python service's, on the vectors tests/test_bb84_toeplitz_golden.py holds that one to", () => {
    expect(golden.vectors).toHaveLength(3);
    for (const v of golden.vectors) {
      expect([...toeplitzHash(parse(v.bits), parse(v.matrix_bits), v.hash.length)].join("")).toBe(v.hash);
    }
  });
});

describe("the tags", () => {
  it("are Poly1305: RFC 8439 section 2.5.2's example, and another tag for a message with one bit changed", () => {
    const key = hexToBytes("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    const message = new TextEncoder().encode("Cryptographic Forum Research Group");
    expect(bytesToHex(poly1305(message, key))).toBe("a8061dc1305136c6c22b8baf0c0127a9");
    message[0] ^= 1;
    expect(bytesToHex(poly1305(message, key))).not.toBe("a8061dc1305136c6c22b8baf0c0127a9");
  });
});

describe("the length kept", () => {
  it("is Lim et al.'s Eq. (1) with every bit a single photon's and the QBER for the phase error rate", () => {
    const { securityEpsilon: sec, correctnessEpsilon: cor } = BUNDLED_PARAMS;
    expect([sec, cor]).toEqual([1e-10, 1e-15]);
    // By hand: 6 log2(21e10) = 225.67 and log2(2e15) = 50.83.
    const hand = 16384 * (1 - H2(0.015)) - 1900 - 225.67 - 50.83;
    expect(finalLength(16384, 0.015, 1900)).toBeGreaterThanOrEqual(Math.floor(hand) - 1);
    expect(finalLength(16384, 0.015, 1900)).toBeLessThanOrEqual(Math.floor(hand) + 1);
    expect(finalLength(16384, 0.11, 8600)).toBe(0);
    // The hash is the shortest whose collision probability is at most eps_cor.
    expect(CHECK_BITS).toBe(50);
    expect(2 ** -CHECK_BITS).toBeLessThanOrEqual(cor);
    expect(2 ** -(CHECK_BITS - 1)).toBeGreaterThan(cor);
  });
});

describe("the block", () => {
  it("is corrected, verified and hashed to the same bits at both ends, and its numbers add up", () => {
    for (const [q, seed] of [[0, 1], [0.015, 2], [0.05, 3], [0.1, 4]]) {
      const b = distilBlock(q, seed);
      expect(b).toMatchObject({ qber: q, errorsLeft: 0, verified: true, sameFinalBits: true, tagKeyBits: TAGS * TAG_KEY_BITS });
      expect(Math.abs(b.errors - BLOCK_BITS * q)).toBeLessThanOrEqual(5 * Math.sqrt(BLOCK_BITS * q * (1 - q)));
      expect(b.fEC).toBe(q === 0 ? null : b.parities / (BLOCK_BITS * H2(q)));
      expect(b.finalBits).toBe(finalLength(BLOCK_BITS, q, b.parities));
      expect(b.netBits).toBe(b.finalBits - 512);
      expect(b.tags).toHaveLength(TAGS);
      for (const tag of b.tags) expect(tag).toMatch(/^[0-9a-f]{32}$/);
    }
    // Near the ceiling a block gives less key than its two tags take.
    expect(distilBlock(0.1, 4).netBits).toBeLessThan(0);
  });

  it("is discarded when Bob's copy was never corrected: the verification hash catches it", () => {
    for (let seed = 1; seed <= 5; seed++) {
      const b = distilBlock(0.015, seed, []);
      expect(b.errorsLeft).toBe(b.errors);
      expect(b.errors).toBeGreaterThan(0);
      expect(b).toMatchObject({ verified: false, finalBits: 0, parities: 0, netBits: -512 });
    }
  });

  it("is the same block for the same QBER and seed, and another for another seed", () => {
    expect(distilBlock(0.015, 42)).toEqual(distilBlock(0.015, 42));
    expect(distilBlock(0.015, 43).tags).not.toEqual(distilBlock(0.015, 42).tags);
  });
});

describe("which rounds have a block", () => {
  const ABORT = BUNDLED_PARAMS.qberThresholdAbort;
  const after = (qber: number | null) =>
    takeRound(EMPTY_BB84_RUN, { qber, pool_size: 0, frames: [], engine: "Worker (CPU)", pulsesPerSec: 1 }, ABORT, { on: false, prob: 1 }).last;

  it("one at or under the ceiling; none above it, with nothing sifted, or before a round", () => {
    expect(blockRequest(after(0.015), 9)).toEqual({ round: 1, qber: 0.015, seed: 9 });
    expect(blockRequest(after(ABORT), 9)).toEqual({ round: 1, qber: ABORT, seed: 9 });
    expect(blockRequest(after(ABORT + 1e-6), 9)).toBeNull();
    expect(blockRequest(after(0.26), 9)).toBeNull();
    expect(blockRequest(after(null), 9)).toBeNull();
    expect(blockRequest(null, undefined)).toBeNull();
  });
});

describe("the worker", () => {
  const posted: BlockReply[] = [];
  const g = globalThis as unknown as { self?: unknown };
  const saved = g.self;
  beforeAll(async () => {
    g.self = { postMessage: (m: BlockReply) => posted.push(m) };
    await import("./bb84Distil.worker");
  });
  afterAll(() => { g.self = saved; });
  const send = (data: BlockRequest) => {
    (g.self as { onmessage: (e: { data: BlockRequest }) => void }).onmessage({ data });
    return posted[posted.length - 1];
  };

  it("answers with the round and the block the page's thread would compute, and reports an error instead of throwing", () => {
    expect(send({ round: 12, qber: 0.02, seed: 5 })).toEqual({ round: 12, ok: true, block: distilBlock(0.02, 5) });
    expect(send({ round: 13, qber: NaN, seed: 5 })).toMatchObject({ round: 13, ok: false });
  });
});
