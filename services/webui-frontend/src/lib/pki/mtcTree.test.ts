/**
 * The subtree arithmetic of Merkle Tree Certificates against Appendix C of draft-ietf-plants-merkle-tree-certs-09,
 * which is line for line -08's (checklist row 4.4h.20). Appendix C.1 gives one SHA-256 per algorithm over every output for trees of up to 130
 * entries; the lines are built here as the appendix describes them, and the checks it asks of a relying party are
 * run on every proof. Appendix C.2.1 and C.2.4 give subtrees of trees of up to 2^64 - 1 entries.
 *
 * The large inclusion and consistency proofs of Appendix C.2.2 and C.2.3 are in files of the working group's
 * repository, which this one does not copy: with MTC_LARGE_VECTORS_DIR naming the demo directory of that repository
 * at a fixed version (the CI job enterprise-pki installs it from the Go module proxy), the last block reads them.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  bitCeil,
  EMPTY_HASH,
  evaluateInclusionProof,
  findSubtrees,
  isValidSubtree,
  joinHashes,
  leafHash,
  MerkleTree,
  nodeHash,
  sameHash,
  verifyConsistencyProof,
  verifyInclusionProof,
  type Hash,
} from "./mtcTree";
import { ACCUMULATED, COVERING_LARGE, INVALID_LARGE, VALID_LARGE } from "./vectors/mtcDraft09AppendixC";

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const enc = new TextEncoder();
const MAX = 130;
/** D with d[i] the single byte i, as Appendix C.1 builds it. */
const tree = new MerkleTree(Array.from({ length: MAX }, (_, i) => Uint8Array.of(i)));

/** Every valid subtree [start, end) with end up to `last`, in the appendix's order (end, then start). */
function* subtrees(last: number): Generator<[number, number]> {
  for (let end = 0; end <= last; end++) for (let start = 0; start <= end; start++) if (isValidSubtree(start, end)) yield [start, end];
}

const flip = (h: Hash) => {
  const out = h.slice();
  out[0] ^= 0x01;
  return out;
};
const ARBITRARY = sha256(enc.encode("an arbitrary hash"));
const longer = (proof: Uint8Array, by: Uint8Array) => {
  const out = new Uint8Array(proof.length + by.length);
  out.set(proof);
  out.set(by, proof.length);
  return out;
};

describe("Merkle Tree Hash, RFC 9162 section 2.1.1", () => {
  it("hashes an empty list, a leaf and a node as the RFC defines them", () => {
    expect(hex(EMPTY_HASH)).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    expect(sameHash(leafHash(Uint8Array.of(0)), sha256(Uint8Array.of(0x00, 0x00)))).toBe(true);
    expect(sameHash(tree.hash(0, 2), nodeHash(leafHash(Uint8Array.of(0)), leafHash(Uint8Array.of(1))))).toBe(true);
    // A tree of 3 splits at 2, the largest power of two smaller than 3.
    expect(sameHash(tree.hash(0, 3), nodeHash(tree.hash(0, 2), leafHash(Uint8Array.of(2))))).toBe(true);
  });
});

describe("subtrees, draft-09 section 4.1", () => {
  it("BIT_CEIL is the smallest power of two at least x, and 1 for 0", () => {
    expect([0n, 1n, 2n, 3n, 4n, 5n, 8n, 9n].map(bitCeil)).toEqual([1n, 1n, 2n, 4n, 4n, 8n, 8n, 16n]);
    expect(bitCeil(2n ** 63n + 1n)).toBe(2n ** 64n);
  });

  it("[0, x) and [x, x) are always subtrees; [start, end) is when start is a multiple of BIT_CEIL(end - start)", () => {
    for (let x = 0; x <= MAX; x++) {
      expect(isValidSubtree(0, x)).toBe(true);
      expect(isValidSubtree(x, x)).toBe(true);
    }
    expect(isValidSubtree(4, 8)).toBe(true);
    expect(isValidSubtree(8, 13)).toBe(true);
    expect(isValidSubtree(5, 13)).toBe(false);
    expect(isValidSubtree(2, 5)).toBe(false);
    expect(isValidSubtree(3, 2)).toBe(false);
    expect(isValidSubtree(-1, 0)).toBe(false);
  });

  it("C.1.1: the accumulated subtree hashes", () => {
    const h = sha256.create();
    for (const [start, end] of subtrees(MAX)) h.update(enc.encode(`[${start}, ${end}) ${hex(tree.hash(start, end))}\n`));
    expect(hex(h.digest())).toBe(ACCUMULATED.subtreeHashes);
  });

  it.each(VALID_LARGE.map((s) => [`[${s[0]}, ${s[1]})`, s] as const))("C.2.1: %s is a subtree", (_, [start, end]) => {
    expect(isValidSubtree(start, end)).toBe(true);
  });

  it.each(INVALID_LARGE.map((s) => [`[${s[0]}, ${s[1]})`, s] as const))("C.2.1: %s is not a subtree", (_, [start, end]) => {
    expect(isValidSubtree(start, end)).toBe(false);
  });
});

describe("subtree inclusion proofs, draft-09 section 4.3", () => {
  it("4.3.1: the proof for entry 10 of [8, 13) is MTH({d[11]}), MTH(D[8:10]) and MTH({d[12]})", () => {
    expect(tree.inclusionProof(8, 13, 10).map(hex)).toEqual([tree.hash(11, 12), tree.hash(8, 10), tree.hash(12, 13)].map(hex));
  });

  it("C.1.2: the accumulated inclusion proofs, each of which evaluates to its subtree's hash, and fails truncated or extended", { timeout: 60_000 }, () => {
    const h = sha256.create();
    let proofs = 0;
    for (const [start, end] of subtrees(MAX)) {
      const subtreeHash = tree.hash(start, end);
      for (let index = start; index < end; index++) {
        const hashes = tree.inclusionProof(start, end, index);
        h.update(enc.encode(`${index} [${start}, ${end})${hashes.map((p) => ` ${hex(p)}`).join("")}\n`));
        const proof = joinHashes(hashes);
        const entryHash = tree.hash(index, index + 1);
        const evaluated = evaluateInclusionProof(start, end, index, entryHash, proof);
        expect(evaluated.ok && sameHash(evaluated.hash, subtreeHash)).toBe(true);
        expect(verifyInclusionProof(start, end, index, entryHash, proof, subtreeHash).ok).toBe(true);
        if (proof.length > 0) {
          expect(evaluateInclusionProof(start, end, index, entryHash, proof.slice(0, -1)).ok).toBe(false);
          expect(evaluateInclusionProof(start, end, index, entryHash, proof.slice(0, -32)).ok).toBe(false);
        }
        expect(evaluateInclusionProof(start, end, index, entryHash, longer(proof, Uint8Array.of(0))).ok).toBe(false);
        expect(evaluateInclusionProof(start, end, index, entryHash, longer(proof, ARBITRARY)).ok).toBe(false);
        proofs++;
      }
    }
    expect(hex(h.digest())).toBe(ACCUMULATED.inclusionProofs);
    expect(proofs).toBeGreaterThan(1000);
  });

  it("refuses an index outside the subtree, an interval that is not a subtree, and a proof of another entry", () => {
    const proof = joinHashes(tree.inclusionProof(8, 13, 10));
    const entryHash = tree.hash(10, 11);
    expect(evaluateInclusionProof(8, 13, 13, entryHash, proof)).toEqual({ ok: false, reason: "step 1: 13 is not in [8, 13)" });
    expect(evaluateInclusionProof(5, 13, 10, entryHash, proof)).toEqual({ ok: false, reason: "step 1: [5, 13) is not a valid subtree" });
    expect(verifyInclusionProof(8, 13, 10, tree.hash(9, 10), proof, tree.hash(8, 13))).toEqual({ ok: false, reason: "the proof evaluates to another subtree hash" });
  });
});

describe("subtree consistency proofs, draft-09 section 4.4", () => {
  it("C.1.3: the accumulated consistency proofs, each of which verifies, and fails truncated, extended or with a hash changed", { timeout: 120_000 }, () => {
    const h = sha256.create();
    let proofs = 0;
    for (let n = 0; n <= MAX; n++) {
      const rootHash = tree.hash(0, n);
      for (const [start, end] of subtrees(n)) {
        const hashes = tree.consistencyProof(start, end, n);
        h.update(enc.encode(`[${start}, ${end}) ${n}${hashes.map((p) => ` ${hex(p)}`).join("")}\n`));
        const proof = joinHashes(hashes);
        const subtreeHash = tree.hash(start, end);
        expect(verifyConsistencyProof(n, start, end, proof, subtreeHash, rootHash)).toEqual({ ok: true });
        if (proof.length > 0) {
          expect(verifyConsistencyProof(n, start, end, proof.slice(0, -1), subtreeHash, rootHash).ok).toBe(false);
          expect(verifyConsistencyProof(n, start, end, proof.slice(0, -32), subtreeHash, rootHash).ok).toBe(false);
        }
        expect(verifyConsistencyProof(n, start, end, longer(proof, Uint8Array.of(0)), subtreeHash, rootHash).ok).toBe(false);
        expect(verifyConsistencyProof(n, start, end, longer(proof, ARBITRARY), subtreeHash, rootHash).ok).toBe(false);
        expect(verifyConsistencyProof(n, start, end, proof, flip(subtreeHash), rootHash).ok).toBe(false);
        if (start < end) expect(verifyConsistencyProof(n, start, end, proof, subtreeHash, flip(rootHash)).ok).toBe(false);
        proofs++;
      }
    }
    expect(hex(h.digest())).toBe(ACCUMULATED.consistencyProofs);
    expect(proofs).toBeGreaterThan(10_000);
  });

  it("is a Merkle consistency proof when start is 0, and an inclusion proof when the subtree is one entry", () => {
    // Section 4.4.1: SUBTREE_PROOF(0, end, D_n) = PROOF(end, D_n); SUBTREE_PROOF(start, start + 1, D_n) = PATH(start, D_n).
    expect(tree.consistencyProof(5, 6, 13).map(hex)).toEqual(tree.inclusionProof(0, 13, 5).map(hex));
    // The example of RFC 9162 section 2.1.4: PROOF(3, D[7]) is [c, d, g, l], the hashes of [2, 3), [3, 4), [0, 2) and [4, 7).
    expect(tree.consistencyProof(0, 3, 7).map(hex)).toEqual([tree.hash(2, 3), tree.hash(3, 4), tree.hash(0, 2), tree.hash(4, 7)].map(hex));
  });

  it("refuses a subtree that is not one, or that ends past the tree", () => {
    const proof = joinHashes(tree.consistencyProof(4, 8, 13));
    expect(verifyConsistencyProof(13, 5, 8, proof, tree.hash(5, 8), tree.hash(0, 13)).ok).toBe(false);
    expect(verifyConsistencyProof(7, 4, 8, proof, tree.hash(4, 8), tree.hash(0, 13)).ok).toBe(false);
    expect(verifyConsistencyProof(13, 4, 4, new Uint8Array(0), EMPTY_HASH, ARBITRARY)).toEqual({ ok: true });
    expect(verifyConsistencyProof(13, 4, 4, ARBITRARY, EMPTY_HASH, ARBITRARY)).toEqual({ ok: false, reason: "step 2: the proof for an empty subtree is not empty" });
  });
});

describe("covering an interval with two subtrees, draft-09 section 4.5.1", () => {
  it("C.1.4: the accumulated covering subtrees", () => {
    const h = sha256.create();
    for (let end = 0; end <= MAX; end++) {
      for (let start = 0; start <= end; start++) {
        const [[ls, le], [rs, re]] = findSubtrees(start, end);
        h.update(enc.encode(`[${ls}, ${le}) [${rs}, ${re})\n`));
      }
    }
    expect(hex(h.digest())).toBe(ACCUMULATED.coveringSubtrees);
  });

  it("gives two valid subtrees that cover the interval, the right one ending at its end, each at most BIT_CEIL(end - start)", () => {
    for (let end = 0n; end <= 300n; end++) {
      for (let start = 0n; start <= end; start++) {
        const [[ls, le], [rs, re]] = findSubtrees(start, end);
        expect(isValidSubtree(ls, le) && isValidSubtree(rs, re)).toBe(true);
        expect(ls <= start && start <= le && le === rs && rs <= end && re === end).toBe(true);
        const cap = bitCeil(end - start);
        expect(le - ls <= cap && re - rs <= cap).toBe(true);
      }
    }
  });

  it("4.5.1's example: [5, 13) is covered by [4, 8) and [8, 13)", () => {
    expect(findSubtrees(5, 13)).toEqual([[4n, 8n], [8n, 13n]]);
  });

  it.each(COVERING_LARGE.map((c) => [`[${c.range[0]}, ${c.range[1]})`, c] as const))("C.2.4: %s", (_, c) => {
    expect(findSubtrees(c.range[0], c.range[1])).toEqual([c.left, c.right]);
  });
});

const LARGE = process.env.MTC_LARGE_VECTORS_DIR;
const large = (name: string): Record<string, string>[] => (LARGE ? JSON.parse(readFileSync(join(LARGE, name), "utf8")) : []);
const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

describe.skipIf(!LARGE)("C.2.2 and C.2.3: the large proofs, from the working group's repository", () => {
  it("evaluates each large inclusion proof to its subtree hash, and refuses each one truncated or extended", () => {
    const cases = large("large_inclusion_proofs.json");
    expect(cases).toHaveLength(24);
    for (const c of cases) {
      const [start, end, index] = [BigInt(c.Start), BigInt(c.End), BigInt(c.Index)];
      const proof = b64(c.Proof);
      const evaluated = evaluateInclusionProof(start, end, index, b64(c.EntryHash), proof);
      expect(evaluated.ok && sameHash(evaluated.hash, b64(c.SubtreeHash)), `${c.Index} in [${c.Start}, ${c.End})`).toBe(true);
      if (proof.length > 0) expect(evaluateInclusionProof(start, end, index, b64(c.EntryHash), proof.slice(0, -32)).ok).toBe(false);
      expect(evaluateInclusionProof(start, end, index, b64(c.EntryHash), longer(proof, ARBITRARY)).ok).toBe(false);
    }
  });

  it("verifies each large consistency proof, and refuses each with a changed subtree or tree hash", () => {
    const cases = large("large_consistency_proofs.json");
    expect(cases).toHaveLength(21);
    for (const c of cases) {
      const [n, start, end] = [BigInt(c.TreeSize), BigInt(c.Start), BigInt(c.End)];
      const proof = b64(c.Proof);
      expect(verifyConsistencyProof(n, start, end, proof, b64(c.SubtreeHash), b64(c.TreeHash)), `[${c.Start}, ${c.End}) of ${c.TreeSize}`).toEqual({ ok: true });
      expect(verifyConsistencyProof(n, start, end, proof, flip(b64(c.SubtreeHash)), b64(c.TreeHash)).ok).toBe(false);
      if (start < end) expect(verifyConsistencyProof(n, start, end, proof, b64(c.SubtreeHash), flip(b64(c.TreeHash))).ok).toBe(false);
    }
  });
});
