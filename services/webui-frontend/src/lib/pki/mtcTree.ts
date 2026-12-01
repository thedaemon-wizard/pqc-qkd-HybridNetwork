/**
 * The subtree arithmetic of Merkle Tree Certificates, draft-ietf-plants-merkle-tree-certs-08 section 4 (an
 * Internet-Draft of 2 November 2026: work in progress, which may change before it is an RFC).
 *
 * A Merkle Tree certificate is proven by the hash of a subtree [start, end) of a CA's issuance log, an inclusion
 * proof from the certificate's entry to that hash, and cosignatures on the subtree. This file holds the part that
 * is only hashing:
 * - the Merkle Tree Hash of RFC 9162 section 2.1.1, with SHA-256 (`leafHash`, `nodeHash`, `EMPTY_HASH`), and a tree
 *   over a list of entries that a CA, or a test, uses to compute subtree hashes and proofs (`MerkleTree`);
 * - which intervals are subtrees (section 4.1, `isValidSubtree`);
 * - evaluating and verifying a subtree inclusion proof (sections 4.3.2 and 4.3.3), as a relying party does;
 * - generating and verifying a subtree consistency proof (sections 4.4.1 and 4.4.3), which shows a subtree hash and
 *   a tree hash were computed over the same entries;
 * - the two subtrees that cover any interval (section 4.5.1, `findSubtrees`).
 *
 * The functions a relying party runs on what it is sent take indices as bigint (a number is accepted and
 * converted), so that tree sizes up to 2^64 - 1, the vectors of Appendix C.2, are exact. A proof is the hashes
 * concatenated in order, as MTCProof's inclusion_proof carries them (section 6.2); one whose length is not a whole
 * number of hashes fails. Appendix C's vectors are checked in mtcTree.test.ts (checklist row 4.4h.20).
 */
import { sha256 } from "@noble/hashes/sha2.js";

export type Hash = Uint8Array;

/** HASH_SIZE: SHA-256, which the draft recommends for a CA's logs (section 5) and which its test vectors use. */
export const HASH_SIZE = 32;

/** HASH() of the empty string: MTH of an empty list (RFC 9162 section 2.1.1). */
export const EMPTY_HASH: Hash = sha256(new Uint8Array(0));

/** MTH({d}) = HASH(0x00 || d). */
export function leafHash(entry: Uint8Array): Hash {
  const input = new Uint8Array(1 + entry.length);
  input.set(entry, 1);
  return sha256(input);
}

/** HASH(0x01 || left || right). */
export function nodeHash(left: Hash, right: Hash): Hash {
  const input = new Uint8Array(1 + left.length + right.length);
  input[0] = 0x01;
  input.set(left, 1);
  input.set(right, 1 + left.length);
  return sha256(input);
}

export function sameHash(a: Hash, b: Hash): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** The hashes concatenated in order, as MTCProof carries an inclusion proof. */
export function joinHashes(hashes: readonly Hash[]): Uint8Array {
  const out = new Uint8Array(hashes.length * HASH_SIZE);
  hashes.forEach((h, i) => out.set(h, i * HASH_SIZE));
  return out;
}

/** The hashes of a concatenated proof, or null when its length is not a whole number of hashes. */
export function splitHashes(proof: Uint8Array): Hash[] | null {
  if (proof.length % HASH_SIZE !== 0) return null;
  const out: Hash[] = [];
  for (let i = 0; i < proof.length; i += HASH_SIZE) out.push(proof.slice(i, i + HASH_SIZE));
  return out;
}

const big = (x: bigint | number): bigint => (typeof x === "bigint" ? x : BigInt(x));
const bitLength = (x: bigint): number => (x === 0n ? 0 : x.toString(2).length);

/** BIT_CEIL(x): the smallest power of two that is at least x. BIT_CEIL(0) is 1. */
export function bitCeil(x: bigint): bigint {
  return x <= 1n ? 1n : 1n << BigInt(bitLength(x - 1n));
}

/** The largest power of two smaller than n, for n > 1: k of RFC 9162 section 2.1.1. */
function splitPoint(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/**
 * Section 4.1: [start, end) is a subtree when 0 <= start <= end and start is a multiple of BIT_CEIL(end - start).
 * (The draft adds end <= n, the size of the tree, which the callers that know n check.) In bigint there is no
 * overflow, so [0, 2^63 + 1), whose BIT_CEIL is 2^64, needs no special case.
 */
export function isValidSubtree(start: bigint | number, end: bigint | number): boolean {
  const s = big(start);
  const e = big(end);
  if (s < 0n || s > e) return false;
  return s % bitCeil(e - s) === 0n;
}

/**
 * A Merkle Tree over a list of entries (RFC 9162 section 2.1.1), as a CA's issuance log is one. Each subtree's hash
 * is computed once. The proofs it makes are the ones a CA hands out.
 */
export class MerkleTree {
  private readonly memo = new Map<string, Hash>();

  constructor(readonly entries: readonly Uint8Array[]) {}

  get size(): number {
    return this.entries.length;
  }

  /** MTH(D[start:end]): the hash of the subtree [start, end), or of the whole tree. */
  hash(start = 0, end: number = this.size): Hash {
    if (!(0 <= start && start <= end && end <= this.size)) throw new RangeError(`[${start}, ${end}) is not inside a tree of ${this.size}`);
    const key = `${start},${end}`;
    let h = this.memo.get(key);
    if (h) return h;
    const n = end - start;
    if (n === 0) h = EMPTY_HASH;
    else if (n === 1) h = leafHash(this.entries[start]);
    else {
      const k = splitPoint(n);
      h = nodeHash(this.hash(start, start + k), this.hash(start + k, end));
    }
    this.memo.set(key, h);
    return h;
  }

  /**
   * Section 4.3: the inclusion proof for entry `index` of the subtree [start, end), which is RFC 9162's PATH for
   * m = index - start over D[start:end].
   */
  inclusionProof(start: number, end: number, index: number): Hash[] {
    if (!isValidSubtree(start, end) || end > this.size) throw new RangeError(`[${start}, ${end}) is not a subtree of a tree of ${this.size}`);
    if (!(start <= index && index < end)) throw new RangeError(`${index} is not in [${start}, ${end})`);
    return this.path(index, start, end);
  }

  /** RFC 9162's PATH(m - lo, D[lo:hi]) (its section 2.1.3), with indices into the whole list. */
  private path(m: number, lo: number, hi: number): Hash[] {
    if (hi - lo === 1) return [];
    const mid = lo + splitPoint(hi - lo);
    return m < mid ? [...this.path(m, lo, mid), this.hash(mid, hi)] : [...this.path(m, mid, hi), this.hash(lo, mid)];
  }

  /** Section 4.4.1: SUBTREE_PROOF(start, end, D_n), for a tree of n entries (the first n of this one). */
  consistencyProof(start: number, end: number, n: number = this.size): Hash[] {
    if (!isValidSubtree(start, end) || end > n || n > this.size) throw new RangeError(`[${start}, ${end}) is not a subtree of a tree of ${n}`);
    return start === end ? [] : this.subproof(start, end, 0, n, true);
  }

  /** SUBTREE_SUBPROOF(start - lo, end - lo, D[lo:hi], b), with indices into the whole list. */
  private subproof(start: number, end: number, lo: number, hi: number, b: boolean): Hash[] {
    if (start === lo && end === hi) return b ? [] : [this.hash(lo, hi)];
    const mid = lo + splitPoint(hi - lo);
    if (end <= mid) return [...this.subproof(start, end, lo, mid, b), this.hash(mid, hi)];
    if (mid <= start) return [...this.subproof(start, end, mid, hi, b), this.hash(lo, mid)];
    // start < mid < end, which for a subtree means start = lo: the right part is proven, and is not the whole subtree.
    return [...this.subproof(mid, end, mid, hi, false), this.hash(lo, mid)];
  }
}

export type Evaluation = { ok: true; hash: Hash } | { ok: false; reason: string };
export type Verdict = { ok: true } | { ok: false; reason: string };

/** Section 4.3.2: the subtree hash an inclusion proof implies for the entry with hash entryHash, or why it fails. */
export function evaluateInclusionProof(
  start: bigint | number,
  end: bigint | number,
  index: bigint | number,
  entryHash: Hash,
  proof: Uint8Array,
): Evaluation {
  const s = big(start);
  const e = big(end);
  const i = big(index);
  if (!isValidSubtree(s, e)) return { ok: false, reason: `step 1: [${s}, ${e}) is not a valid subtree` };
  if (!(s <= i && i < e)) return { ok: false, reason: `step 1: ${i} is not in [${s}, ${e})` };
  const hashes = splitHashes(proof);
  if (!hashes) return { ok: false, reason: `the proof is ${proof.length} bytes, not a whole number of ${HASH_SIZE}-byte hashes` };
  let fn = i - s;
  let sn = e - s - 1n;
  let r = entryHash;
  for (const p of hashes) {
    if (sn === 0n) return { ok: false, reason: "step 4: the proof has more hashes than the subtree has levels" };
    if ((fn & 1n) === 1n || fn === sn) {
      r = nodeHash(p, r);
      while ((fn & 1n) === 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      r = nodeHash(r, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  if (sn !== 0n) return { ok: false, reason: "step 5: the proof has fewer hashes than the subtree has levels" };
  return { ok: true, hash: r };
}

/** Section 4.3.3: whether the entry is in the subtree whose hash is subtreeHash. */
export function verifyInclusionProof(
  start: bigint | number,
  end: bigint | number,
  index: bigint | number,
  entryHash: Hash,
  proof: Uint8Array,
  subtreeHash: Hash,
): Verdict {
  const evaluated = evaluateInclusionProof(start, end, index, entryHash, proof);
  if (!evaluated.ok) return evaluated;
  return sameHash(evaluated.hash, subtreeHash) ? { ok: true } : { ok: false, reason: "the proof evaluates to another subtree hash" };
}

/**
 * Section 4.4.3: whether a consistency proof shows that the subtree [start, end) with hash subtreeHash and the tree
 * of n entries with hash rootHash were computed over the same entries.
 */
export function verifyConsistencyProof(
  n: bigint | number,
  start: bigint | number,
  end: bigint | number,
  proof: Uint8Array,
  subtreeHash: Hash,
  rootHash: Hash,
): Verdict {
  const size = big(n);
  const s = big(start);
  const e = big(end);
  if (!isValidSubtree(s, e) || e > size) return { ok: false, reason: `step 1: [${s}, ${e}) is not a valid subtree of a tree of ${size}` };
  const hashes = splitHashes(proof);
  if (!hashes) return { ok: false, reason: `the proof is ${proof.length} bytes, not a whole number of ${HASH_SIZE}-byte hashes` };
  if (s === e) {
    if (hashes.length !== 0) return { ok: false, reason: "step 2: the proof for an empty subtree is not empty" };
    if (!sameHash(subtreeHash, EMPTY_HASH)) return { ok: false, reason: "step 2: an empty subtree's hash is not HASH()" };
    return { ok: true };
  }
  let fn = s;
  let sn = e - 1n;
  let tn = size - 1n;
  const shift = () => {
    fn >>= 1n;
    sn >>= 1n;
    tn >>= 1n;
  };
  if (sn === tn) {
    while (fn !== sn) shift();
  } else {
    while (fn !== sn && (sn & 1n) === 1n) shift();
  }
  let fr: Hash;
  let sr: Hash;
  let next = 0;
  if (fn === sn) {
    fr = sr = subtreeHash;
  } else {
    if (hashes.length === 0) return { ok: false, reason: "step 7: the proof is empty" };
    fr = sr = hashes[0];
    next = 1;
  }
  for (const c of hashes.slice(next)) {
    if (tn === 0n) return { ok: false, reason: "step 8: the proof has more hashes than the tree has levels" };
    if ((sn & 1n) === 1n || sn === tn) {
      if (fn < sn) fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      while ((sn & 1n) === 0n) shift();
    } else {
      sr = nodeHash(sr, c);
    }
    shift();
  }
  if (tn !== 0n) return { ok: false, reason: "step 9: the proof has fewer hashes than the tree has levels" };
  if (!sameHash(fr, subtreeHash)) return { ok: false, reason: "step 9: the proof does not rebuild the subtree hash" };
  if (!sameHash(sr, rootHash)) return { ok: false, reason: "step 9: the proof does not rebuild the tree hash" };
  return { ok: true };
}

export type Interval = readonly [start: bigint, end: bigint];

/**
 * Section 4.5.1: the subtrees left and right that cover [start, end): both valid, left.start <= start <=
 * left.end = right.start <= end = right.end, each at most BIT_CEIL(end - start) in size.
 */
export function findSubtrees(start: bigint | number, end: bigint | number): [left: Interval, right: Interval] {
  const s = big(start);
  const e = big(end);
  if (s < 0n || s > e) throw new RangeError(`[${s}, ${e}) is not an interval`);
  if (e - s <= 1n) return [[s, e], [e, e]];
  const last = e - 1n;
  // The height at which the paths of start and last part: the highest bit in which they differ.
  const split = BigInt(bitLength(s ^ last) - 1);
  const low = (1n << split) - 1n;
  // The leftmost leaf of the right branch below that point.
  const mid = last & ~low;
  // The height of the lowest common ancestor of [start, mid): one above start's highest zero bit below split.
  const leftSplit = BigInt(bitLength(~s & low));
  const leftStart = s & ~((1n << leftSplit) - 1n);
  return [[leftStart, mid], [mid, e]];
}
