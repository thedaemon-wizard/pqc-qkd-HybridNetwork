/**
 * Landmarks of draft-ietf-plants-merkle-tree-certs-09 section 6.4: the sequence's rules, its subtrees, which are
 * active, the recommended allocation and its bound (section 6.4.2's example: 169 landmarks, 338 subtrees, 10,816
 * bytes), the landmark and subtree a landmark-relative certificate uses (section 6.4.4), and the publishing format
 * -08 section 6.4.3 defined, which -09 leaves to C2SP's mtc-tlog, written and read strictly (checklist row 4.4h.23).
 */
import { describe, expect, it } from "vitest";
import { LandmarkSequence, parseLandmarks } from "./mtcLandmarks";
import { findSubtrees, isValidSubtree } from "./mtcTree";

const HOUR = 3600n;
const WEEK = 168n * HOUR;
const seq = (...l: [number, number][]) => new LandmarkSequence(l.map(([treeSize, expiry]) => ({ treeSize: BigInt(treeSize), expiry: BigInt(expiry) })));

describe("the landmark sequence, section 6.4.1", () => {
  it("starts at landmark 0 with tree size 0 and expiry 0; tree sizes rise strictly and expiries never fall", () => {
    expect(() => seq([1, 0])).toThrow(/landmark 0/);
    expect(() => seq([0, 5])).toThrow(/landmark 0/);
    expect(() => seq([0, 0], [10, 100], [10, 200])).toThrow(/not above/);
    expect(() => seq([0, 0], [10, 100], [20, 99])).toThrow(/before/);
    expect(seq([0, 0], [10, 100], [20, 100]).landmarks).toHaveLength(3);
  });

  it("gives each landmark the two subtrees that cover the entries it added, and landmark 0 two empty ones", () => {
    const s = seq([0, 0], [200, 1000], [300, 1000], [400, 2000], [500, 3000]);
    expect(s.subtrees(0)).toEqual([[0n, 0n], [0n, 0n]]);
    expect(s.subtrees(2)).toEqual(findSubtrees(200, 300));
    for (let l = 1; l < s.landmarks.length; l++) {
      const [[ls, le], [rs, re]] = s.subtrees(l);
      expect(isValidSubtree(ls, le) && isValidSubtree(rs, re) && re === s.landmarks[l].treeSize).toBe(true);
    }
  });

  it("is active until its expiry and never for landmark 0", () => {
    const s = seq([0, 0], [10, 100], [20, 200]);
    expect(s.active(0n).map((l) => l.number)).toEqual([1, 2]);
    expect(s.active(99n).map((l) => l.number)).toEqual([1, 2]);
    expect(s.active(100n).map((l) => l.number)).toEqual([2]);
    expect(s.active(200n)).toEqual([]);
  });

  it("section 6.4.4: a certificate uses the lowest landmark whose tree size is above its index, and the subtree holding it", () => {
    const s = seq([0, 0], [200, 1000], [300, 1000], [400, 2000], [500, 3000]);
    const found = s.subtreeFor(250n)!;
    expect(found.landmark.number).toBe(2);
    const [start, end] = found.subtree;
    expect(start <= 250n && 250n < end && isValidSubtree(start, end)).toBe(true);
    expect(s.subtreeFor(199n)!.landmark.number).toBe(1);
    expect(s.subtreeFor(200n)!.landmark.number).toBe(2);
    expect(s.subtreeFor(500n)).toBeNull();
  });
});

describe("allocating landmarks, section 6.4.2", () => {
  it("adds a landmark only when the tree has grown, expiring the maximum lifetime later", () => {
    const s = seq([0, 0]).allocate(10n, 1000n, WEEK);
    expect(s.latest).toEqual({ number: 1, treeSize: 10n, expiry: 1000n + WEEK });
    expect(s.allocate(10n, 5000n, WEEK)).toBe(s);
  });

  it("keeps at most ceil(lifetime / interval) + 1 active landmarks: 169 for 7 days and an hour, 338 subtrees, 10,816 bytes of SHA-256", () => {
    // One allocation per hour, at a different moment of each hour, the tree growing in between.
    let s = seq([0, 0]);
    let most = 0;
    for (let k = 0n; k < 400n; k++) {
      const offset = (k * 1_237n) % HOUR;
      const now = k * HOUR + offset;
      s = s.allocate(s.latest.treeSize + 1_000n + k, now, WEEK);
      most = Math.max(most, s.active(now).length);
    }
    expect(most).toBeLessThanOrEqual(169);
    // The bound is reached when one landmark comes at the end of an hour and the next 168 at the start of theirs.
    let t = seq([0, 0]).allocate(1n, HOUR - 1n, WEEK);
    for (let k = 1n; k <= 168n; k++) t = t.allocate(1n + k, k * HOUR, WEEK);
    const active = t.active(168n * HOUR);
    expect(active).toHaveLength(169);
    expect(active.length * 2).toBe(338);
    expect(active.length * 2 * 32).toBe(10_816);
  });
});

describe("publishing landmarks in -08 section 6.4.3's format", () => {
  const s = seq([0, 0], [100, 1000], [200, 2000], [300, 3000], [400, 4000]);

  it("lists the latest number, then the active landmarks and the newest expired one, newest first", () => {
    expect(s.format(2500n)).toBe("4\n400 4000\n300 3000\n200 2000\n");
    expect(s.format(0n)).toBe("4\n400 4000\n300 3000\n200 2000\n100 1000\n0 0\n");
    const read = parseLandmarks(s.format(2500n), 2500n);
    expect(read.latest).toBe(4);
    expect(read.landmarks.map((l) => [l.number, l.treeSize, l.expiry])).toEqual([[4, 400n, 4000n], [3, 300n, 3000n], [2, 200n, 2000n]]);
  });

  it.each([
    ["extra whitespace", "4\n400 4000 \n200 2000\n", /not "tree_size expiry"/],
    ["two spaces", "4\n400  4000\n200 2000\n", /not "tree_size expiry"/],
    ["a leading zero", "4\n0400 4000\n200 2000\n", /not "tree_size expiry"/],
    ["no final newline", "4\n400 4000\n200 2000", /newline/],
    ["no expired landmark", "4\n400 4000\n300 3000\n", /no landmark has expired/],
    ["tree sizes not decreasing", "4\n400 4000\n400 2000\n", /strictly decrease/],
    ["expiries increasing", "4\n400 4000\n300 5000\n", /do not increase/],
    ["more than latest + 1 lines", "1\n400 4000\n300 3000\n200 2000\n", /at most latest \+ 1/],
    ["a line after the expired one", "4\n400 4000\n200 2000\n100 1000\n", /lines follow it/],
    ["a header that is not a number", "four\n400 4000\n200 2000\n", /decimal integer/],
    ["a tree size above 2^48 - 1", "4\n281474976710656 4000\n200 2000\n", /2\^48 - 1/],
  ])("refuses %s", (_, text, why) => {
    expect(() => parseLandmarks(text, 2500n)).toThrow(why);
  });
});
