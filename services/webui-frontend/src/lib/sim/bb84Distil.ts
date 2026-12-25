/**
 * /bb84's distillation, run on one block: Cascade, a hash comparison, privacy amplification
 * and the tags on the messages, with the key bits each of them costs.
 *
 * A round of the run sifts some thousands of bits, so the block is made for this purpose:
 * BLOCK_BITS random bits for Alice, and Bob's copy with each bit flipped with probability
 * equal to the round's QBER. Everything after that is computed on the two strings: Bob
 * reads Alice's only through the parities, the hash and the seeds she sends.
 *
 * Cascade is the version labelled opt. (8) in Martinez-Mateo, Pacher, Peev, Ciurana and
 * Martin, "Demystifying the Information Reconciliation Protocol Cascade",
 * arXiv:1407.3257v2 (2014), Table 1: a block of 2^14 bits, 14 passes, the block sizes of
 * section 4.5, sub-blocks kept and used again (section 3.3), and the blocks of one pass
 * searched in parallel whatever their size (section 4.4). Written from the paper.
 *
 * It is a simulation: every random choice comes from the page's seeded generator, both
 * parties are in one program, and nothing here is a certified or complete post-processing.
 *
 * No React here and no DOM, so the worker and the tests read it as it is.
 */
import { poly1305 } from "@noble/ciphers/_poly1305.js";
import { bytesToHex } from "@noble/ciphers/utils.js";
import { mulberry32 } from "./bb84Wasm";
import { BUNDLED_PARAMS, H2, LIM_EPS_DIVISOR, LIM_UNION_COEFF } from "./keyrate";
import { roundSeed } from "./runSeed";

/** The block's length: the frame of the paper's Table 3. */
export const BLOCK_BITS = 16_384;
export const CASCADE_PASSES = 14;
/** The verification hash: the fewest bits t with 2^-t at most eps_cor (Lim et al., arXiv:1311.7129, step 4). */
export const CHECK_BITS = Math.ceil(Math.log2(1 / BUNDLED_PARAMS.correctnessEpsilon));
/** A one-time Poly1305 key, r and s (RFC 8439 section 2.5), and the tags: one on what each party sent. */
export const TAG_KEY_BITS = 256;
export const TAGS = 2;

/**
 * The block size of each pass for this error rate, by the rule of section 4.5: with
 * a = log2(1/Q) - 1/2, 2^ceil(a), 2^ceil((a + 12)/2), 4096, and half the block from then on.
 * `a` stops at 13, half the block, so an error rate of 0 has sizes too.
 */
export function cascadeBlockSizes(qber: number): number[] {
  const a = Math.min(13, Math.log2(1 / qber) - 0.5);
  return [2 ** Math.ceil(a), 2 ** Math.ceil((a + 12) / 2), 4096, ...Array<number>(CASCADE_PASSES - 3).fill(BLOCK_BITS / 2)];
}

/** One pass: its order of the bits, and the blocks whose parity is known, which divide that order between them. */
interface Pass {
  order: Uint32Array;
  /** Where each bit is in `order`. */
  place: Uint32Array;
  /** The first place of the known block that holds a place, and the place after a known block's last, by its first. */
  first: Uint32Array;
  end: Uint32Array;
  /** The known blocks, by first place, in which the two parities differ now. */
  odd: Set<number>;
}

/**
 * Cascade over two strings of the same length: Bob's after it, and the parities each sent,
 * in order. The two lists are as long as each other, block for block.
 */
export function cascade(alice: Uint8Array, bob: Uint8Array, sizes: readonly number[], rnd: () => number):
  { corrected: Uint8Array; aliceSent: number[]; bobSent: number[] } {
  const n = alice.length;
  const corrected = bob.slice();
  const aliceSent: number[] = [];
  const bobSent: number[] = [];
  const passes: Pass[] = [];

  /** Both send the parity of the bits from place `from` to `to`; 1 when the two differ. */
  const compare = (order: Uint32Array, from: number, to: number): number => {
    let a = 0, b = 0;
    for (let i = from; i < to; i++) { a ^= alice[order[i]]; b ^= corrected[order[i]]; }
    aliceSent.push(a); bobSent.push(b);
    return a ^ b;
  };
  const toggle = (p: Pass, first: number) => { if (!p.odd.delete(first)) p.odd.add(first); };
  /** Halve a block with an odd number of errors down to one wrong bit, keeping every part it is split into. */
  const search = (p: Pass, first: number): number => {
    while (p.end[first] - first > 1) {
      const end = p.end[first];
      const mid = (first + end + 1) >> 1;
      p.end[first] = mid; p.end[mid] = end; p.first.fill(mid, mid, end);
      if (!compare(p.order, first, mid)) { p.odd.delete(first); p.odd.add(mid); first = mid; }
    }
    return p.order[first];
  };

  for (const size of sizes) {
    const p: Pass = { order: Uint32Array.from({ length: n }, (_, i) => i), place: new Uint32Array(n), first: new Uint32Array(n),
                      end: new Uint32Array(n), odd: new Set() };
    // The first pass takes the bits as they come; the later ones shuffle them (section 3.1).
    if (passes.length > 0) {
      for (let i = n - 1; i > 0; i--) {
        const j = Math.floor(rnd() * (i + 1));
        const t = p.order[i]; p.order[i] = p.order[j]; p.order[j] = t;
      }
    }
    p.order.forEach((bit, i) => { p.place[bit] = i; });
    let differ = 0;
    for (let from = 0; from < n; from += size) {
      const to = Math.min(from + size, n);
      p.end[from] = to; p.first.fill(from, from, to);
      // After the first pass an even number of errors is left, so the last block's parity follows from the others' and
      // is neither sent nor counted (section 3.1).
      const d = to === n && passes.length > 0 ? differ : compare(p.order, from, to);
      differ ^= d;
      if (d) p.odd.add(from);
    }
    passes.push(p);
    // From the earliest pass that has a block with an odd number of errors: all such blocks of it at once, then the
    // bits found are flipped, which changes the parity of every known block that holds one.
    for (let q = passes.find((x) => x.odd.size > 0); q; q = passes.find((x) => x.odd.size > 0)) {
      const pass = q;
      for (const bit of [...pass.odd].map((first) => search(pass, first))) {
        corrected[bit] ^= 1;
        for (const x of passes) toggle(x, x.first[x.place[bit]]);
      }
    }
  }
  return { corrected, aliceSent, bobSent };
}

/** Bits to 32-bit words, the first bit lowest, with one word of zeros after them. */
function words(bits: ArrayLike<number>): Uint32Array {
  const out = new Uint32Array((bits.length >> 5) + 2);
  for (let i = 0; i < bits.length; i++) if (bits[i]) out[i >> 5] |= 1 << (i & 31);
  return out;
}

/**
 * The Toeplitz hash of `bits` to `outBits` bits: bit i of it is the parity of `seed[i + j]`
 * and `bits[j]` over j, so `seed` holds bits.length + outBits - 1 random bits. The matrix is
 * _toeplitz_hash's in services/bb84-kme/app/bb84/reconciliation.py.
 */
export function toeplitzHash(bits: Uint8Array, seed: Uint8Array, outBits: number): Uint8Array {
  if (seed.length !== bits.length + outBits - 1) throw new RangeError(`a seed of ${bits.length + outBits - 1} bits, not ${seed.length}`);
  const s = words(seed);
  const sum = new Uint32Array(Math.ceil(outBits / 32));
  for (let j = 0; j < bits.length; j++) {
    if (!bits[j]) continue;
    const k = j >> 5, shift = j & 31;
    // Two shifts, because a shift by 32 is a shift by 0.
    for (let w = 0; w < sum.length; w++) sum[w] ^= (s[k + w] >>> shift) | ((s[k + w + 1] << (31 - shift)) << 1);
  }
  return Uint8Array.from({ length: outBits }, (_, i) => (sum[i >> 5] >>> (i & 31)) & 1);
}

/**
 * The bits privacy amplification keeps: Lim et al. Eq. (1) as docs/keyrate.md section 5
 * gives it, with the block's own numbers for what a run without decoys can not bound: no
 * vacuum count, every bit a single photon's, and the QBER for the phase error rate.
 *
 *   floor(n [1 - h(Q)] - leak - 6 log2(21/eps_sec) - log2(2/eps_cor))
 *
 * `leak` is the parities Alice sent; the last term pays for the verification hash.
 * Never below 0.
 */
export function finalLength(n: number, qber: number, leak: number,
                            epsSec = BUNDLED_PARAMS.securityEpsilon, epsCor = BUNDLED_PARAMS.correctnessEpsilon): number {
  return Math.max(0, Math.floor(n * (1 - H2(qber)) - leak
    - LIM_UNION_COEFF * Math.log2(LIM_EPS_DIVISOR / epsSec) - Math.log2(2 / epsCor)));
}

const same = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);
const toBytes = (bits: ArrayLike<number>): Uint8Array => new Uint8Array(words(bits).buffer, 0, Math.ceil(bits.length / 8));

export interface DistilledBlock {
  /** The error rate the block was made at: the round's QBER. */
  qber: number;
  /** Bits Bob's copy had wrong before Cascade, and after it. */
  errors: number;
  errorsLeft: number;
  /** Parities Alice sent, and them over n h(Q), which is f_EC of the paper's Eq. (1); null at an error rate of 0. */
  parities: number;
  fEC: number | null;
  /** Whether the two verification hashes agree. When they do not, the block is discarded: nothing is kept of it. */
  verified: boolean;
  /** Bits kept by privacy amplification, and whether the two parties' are the same. */
  finalBits: number;
  sameFinalBits: boolean;
  /** The two tags, Alice's messages' first, the bytes they cover, and the one-time key bits they use. */
  tags: string[];
  taggedBytes: number;
  tagKeyBits: number;
  /** finalBits less tagKeyBits: below 0 when the block costs more key than it gives. */
  netBits: number;
}

/**
 * The block for a round with this QBER and seed: the same block for the same two numbers.
 * `sizes` is Cascade's; with none of them Bob's copy stays as it was, for the test that the
 * verification hash then discards the block.
 */
export function distilBlock(qber: number, seed: number, sizes: readonly number[] = cascadeBlockSizes(qber)): DistilledBlock {
  if (!(qber >= 0 && qber <= 0.5)) throw new RangeError(`an error rate from 0 to 0.5, not ${qber}`);
  // A stream of its own: the round's generator started from the seed itself.
  const rnd = mulberry32(roundSeed(seed, 1));
  const random = (n: number) => Uint8Array.from({ length: n }, () => (rnd() < 0.5 ? 0 : 1));
  const n = BLOCK_BITS;
  const alice = random(n);
  const bob = alice.map((b) => (rnd() < qber ? b ^ 1 : b));
  const wrong = (x: Uint8Array) => x.reduce((k, b, i) => k + (b ^ alice[i]), 0);

  const { corrected, aliceSent, bobSent } = cascade(alice, bob, sizes, rnd);
  const leak = aliceSent.length;

  const checkSeed = random(n + CHECK_BITS - 1);
  const check = toeplitzHash(alice, checkSeed, CHECK_BITS);
  const verified = same(check, toeplitzHash(corrected, checkSeed, CHECK_BITS));

  const finalBits = verified ? finalLength(n, qber, leak) : 0;
  const paSeed = random(finalBits > 0 ? n + finalBits - 1 : 0);
  const kept = (bits: Uint8Array) => (finalBits > 0 ? toeplitzHash(bits, paSeed, finalBits) : new Uint8Array(0));

  // What each party sent, tagged once with a key used once. The order of the shuffles comes from the block's seed.
  const sent = [toBytes([...aliceSent, ...checkSeed, ...check, ...paSeed]), toBytes([...bobSent, verified ? 1 : 0])];
  const tags = sent.map((message) => bytesToHex(poly1305(message, toBytes(random(TAG_KEY_BITS)))));
  const tagKeyBits = tags.length * TAG_KEY_BITS;

  return {
    qber, errors: wrong(bob), errorsLeft: wrong(corrected), parities: leak, fEC: qber > 0 ? leak / (n * H2(qber)) : null,
    verified, finalBits, sameFinalBits: same(kept(alice), kept(corrected)),
    tags, taggedBytes: sent.reduce((k, m) => k + m.length, 0), tagKeyBits, netBits: finalBits - tagKeyBits,
  };
}
