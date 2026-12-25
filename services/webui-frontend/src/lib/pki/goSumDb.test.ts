/**
 * The dated copy of sum.golang.org's checkpoint (goSumDb.ts), read with mtcNote.ts: both of Go's keys verify it, each
 * refuses it after one digit of the tree size is changed, and each signature is checked over what the sources say it
 * covers. CI holds the same verdicts to golang.org/x/mod's and torchwood's, and the keys to Go's own source (row 4.4h.126).
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";

import { changeOneDigit, GO_CHECKPOINT, GO_KEYS, readWithGoKeys } from "./goSumDb";
import {
  base64, fromBase64, keyHash, openCheckpointNote, parseVerifierKey, SIG_TYPE_ED25519, SIG_TYPE_MLDSA44, signatureLine,
} from "./mtcNote";

const keys = GO_KEYS.map((k) => parseVerifierKey(k.vkey)!);
const [mldsa, ed] = keys;
const bytes = new TextEncoder().encode(GO_CHECKPOINT);
/** The note with one bit of the signature on the line of `key` flipped. */
const broken = (key: typeof mldsa, at: number) => GO_CHECKPOINT.split("\n").map((l) => {
  const b = l.startsWith("—") ? fromBase64(l.split(" ")[2])! : null;
  if (!b || new DataView(b.buffer).getUint32(0) !== key.keyHash) return l;
  b[at] ^= 1;
  return `— sum.golang.org ${base64(b)}`;
}).join("\n");

describe("the copy", () => {
  it("is the 3452 bytes served, with two keys of the two types", () => {
    expect(bytes.length).toBe(3452);
    expect(Array.from(sha256(bytes), (b) => b.toString(16).padStart(2, "0")).join("")).toBe("9ceddf62f4889e368d98ddaf6e054e0aa13fe6bb044f6fe944e8ed7d7df17b90");
    expect(keys.map((k) => [k.name, k.keyHash.toString(16).padStart(8, "0"), k.sigType])).toEqual([
      ["sum.golang.org", "c987407f", SIG_TYPE_MLDSA44], ["sum.golang.org", "033de0ae", SIG_TYPE_ED25519]]);
  });

  it("verifies with each key on its own, and with both at once", () => {
    for (const { result } of readWithGoKeys(GO_CHECKPOINT)) {
      expect(result.ok && [result.verified.length, result.unverified.length, result.checkpoint.origin, result.checkpoint.treeSize])
        .toEqual([1, 1, "go.sum database tree", 74850207n]);
    }
    const both = openCheckpointNote(GO_CHECKPOINT, keys);
    // Only the ML-DSA-44 signature says when it was made: five seconds before the copy was fetched.
    expect(both.ok && both.verified.map((s) => s.timestamp && new Date(Number(s.timestamp) * 1000).toISOString()))
      .toEqual([undefined, "2026-12-25T13:53:18.000Z"]);
  });
});

describe("the copy, changed", () => {
  it("is refused by each key after one digit of the tree size is changed", () => {
    const changed = changeOneDigit(GO_CHECKPOINT);
    expect([...changed].filter((c, i) => c !== [...GO_CHECKPOINT][i])).toEqual(["8"]);
    expect(readWithGoKeys(changed).map(({ label, result }) => [label, result.ok || result.error])).toEqual([
      ["ML-DSA-44", "invalid signature"], ["Ed25519", "invalid signature"]]);
  });

  it("fails for the key whose signature is broken, and only for it", () => {
    for (const [at, k] of [[600, mldsa], [30, ed]] as const) {
      expect(readWithGoKeys(broken(k, at)).map(({ result }) => result.ok)).toEqual(keys.map((q) => q !== k));
    }
    // The time is under the ML-DSA-44 signature.
    expect(openCheckpointNote(broken(mldsa, 11), [mldsa]).ok).toBe(false);
  });

  it("is refused when a line is added to its text", () => {
    const r = readWithGoKeys(GO_CHECKPOINT.replace("\n\n", "\nan extension line\n\n"));
    expect(r.map(({ result }) => result.ok || result.error)).toEqual(["invalid signature", "invalid signature"]);
  });
});

describe("an Ed25519 note signature over a text that is no checkpoint", () => {
  it("verifies as a signature, and the note is refused as no checkpoint", () => {
    const secret = new Uint8Array(32).fill(7);
    const publicKey = ed25519.getPublicKey(secret);
    const hash = keyHash("example.com/k", SIG_TYPE_ED25519, publicKey);
    const v = parseVerifierKey(`example.com/k+${hash.toString(16).padStart(8, "0")}+${base64(new Uint8Array([SIG_TYPE_ED25519, ...publicKey]))}`)!;
    const line = signatureLine(v.name, hash, ed25519.sign(new TextEncoder().encode("hello\n"), secret));
    const read = (n: string) => { const r = openCheckpointNote(n, [v]); return r.ok || r.detail; };
    expect(read(`hello\n\n${line}`)).toBe("the signed text is not a checkpoint");
    expect(read(`hullo\n\n${line}`)).toMatch(/does not verify$/);
  });
});
