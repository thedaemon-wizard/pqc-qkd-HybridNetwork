/**
 * Landmarks, draft-ietf-plants-merkle-tree-certs-09 section 6.4 (an Internet-Draft of 2 December 2026, work in
 * progress): the points of a log that relying parties trust ahead of time, so that a certificate can prove its entry
 * to one of them with no cosignature at all (a landmark-relative certificate).
 *
 * - A landmark sequence: landmark 0 is tree size 0, expiry 0; then tree sizes rise strictly and expiries never fall
 *   (section 6.4.1). Each landmark has two subtrees, the two that cover the entries it added (section 4.5), and is
 *   active until it expires; landmark 0 never is.
 * - The recommended allocation (section 6.4.2): at most one landmark per interval, expiring the maximum certificate
 *   lifetime later.
 * - A format for publishing the active landmarks, written and read strictly. -08 section 6.4.3 defined it; -09 leaves
 *   the format to serving protocols and points to C2SP's mtc-tlog, which holds the same rules: since 17 November 2026
 *   on its main branch (C2SP commit d35150e), and in the tag mtc-tlog/v0.2.0 of 4 December 2026, the version Chrome's
 *   quantum-resistant root program policy v1.0.0 cites, with an example that the tests read and write back byte for
 *   byte. It is labelled as mtc-tlog v0.2.0's format wherever it is shown.
 * - The landmark a landmark-relative certificate is built from, and its subtree (section 6.4.4).
 *
 * A landmark is active through its expiry and expired once its expiry is before now: mtc-tlog v0.2.0 calls a landmark
 * expired when its expiration time is before the current time, -09 sets a landmark's expiration time at or after the
 * notAfter of every entry it covers, and RFC 5280 (its Validity field, under section 4.1.2) holds a certificate valid through its notAfter,
 * so a landmark-relative certificate stays usable in its last second. (Until 6 December 2026 this model counted a
 * landmark expired from its expiry on.) Times are seconds since the Epoch, as bigint.
 */
import { findSubtrees, type Interval } from "./mtcTree";

export interface Landmark {
  number: number;
  treeSize: bigint;
  /** Seconds since the Epoch. */
  expiry: bigint;
}

/** Tree sizes and the header are at most 2^48 - 1 (-08 section 6.4.3). */
export const MAX_TREE_SIZE = 2n ** 48n - 1n;

export class LandmarkSequence {
  readonly landmarks: readonly Landmark[];

  /** A sequence of landmarks numbered from 0, checked as section 6.4.1 requires. */
  constructor(landmarks: readonly Omit<Landmark, "number">[]) {
    if (landmarks.length === 0 || landmarks[0].treeSize !== 0n || landmarks[0].expiry !== 0n) {
      throw new RangeError("landmark 0 has a tree size of 0 and an expiry of 0");
    }
    landmarks.forEach((l, k) => {
      if (l.treeSize > MAX_TREE_SIZE) throw new RangeError(`landmark ${k}'s tree size is above 2^48 - 1`);
      if (k === 0) return;
      if (l.treeSize <= landmarks[k - 1].treeSize) throw new RangeError(`landmark ${k}'s tree size ${l.treeSize} is not above ${landmarks[k - 1].treeSize}`);
      if (l.expiry < landmarks[k - 1].expiry) throw new RangeError(`landmark ${k}'s expiry ${l.expiry} is before ${landmarks[k - 1].expiry}`);
    });
    this.landmarks = landmarks.map((l, number) => ({ number, treeSize: l.treeSize, expiry: l.expiry }));
  }

  get latest(): Landmark {
    return this.landmarks[this.landmarks.length - 1];
  }

  /** Section 6.4.1: the two subtrees of landmark L, which cover the entries it added. */
  subtrees(number: number): [Interval, Interval] {
    if (number === 0) return [[0n, 0n], [0n, 0n]];
    const l = this.landmarks[number];
    if (!l) throw new RangeError(`no landmark ${number}`);
    return findSubtrees(this.landmarks[number - 1].treeSize, l.treeSize);
  }

  isActive(l: Landmark, now: bigint): boolean {
    return l.number !== 0 && now <= l.expiry;
  }

  /** The active landmarks at `now`, oldest first. */
  active(now: bigint): Landmark[] {
    return this.landmarks.filter((l) => this.isActive(l, now));
  }

  /** Section 6.4.4 step 2: the lowest landmark whose tree size is above the index, or null if none is allocated yet. */
  landmarkFor(index: bigint): Landmark | null {
    return this.landmarks.find((l) => l.treeSize > index) ?? null;
  }

  /** Section 6.4.4 step 3: the landmark subtree that holds the index, with its landmark. */
  subtreeFor(index: bigint): { landmark: Landmark; subtree: Interval } | null {
    const landmark = this.landmarkFor(index);
    if (!landmark) return null;
    const subtree = this.subtrees(landmark.number).find(([s, e]) => s <= index && index < e);
    if (!subtree) throw new Error(`no subtree of landmark ${landmark.number} holds ${index}`);
    return { landmark, subtree };
  }

  /**
   * Section 6.4.2: the sequence with a landmark appended if the tree has grown since the latest one, expiring
   * `maxLifetime` seconds after `now`. Calling it once per interval is the recommended allocation.
   */
  allocate(treeSize: bigint, now: bigint, maxLifetime: bigint): LandmarkSequence {
    if (treeSize === this.latest.treeSize) return this;
    return new LandmarkSequence([...this.landmarks, { treeSize, expiry: now + maxLifetime }]);
  }

  /** mtc-tlog v0.2.0 (as -08 section 6.4.3): the latest landmark's number, then the active landmarks and the newest
   *  expired one, newest first. */
  format(now: bigint): string {
    const lines = [`${this.latest.number}`];
    for (let k = this.landmarks.length - 1; k >= 0; k--) {
      const l = this.landmarks[k];
      lines.push(`${l.treeSize} ${l.expiry}`);
      if (!this.isActive(l, now)) break;
    }
    return lines.map((line) => `${line}\n`).join("");
  }
}

/** A decimal integer as section 2 writes one: no sign, no leading zero. */
const DECIMAL = /^(0|[1-9][0-9]*)$/;

/** What a relying party learns from a published landmark document: the latest number and the landmarks listed. */
export interface PublishedLandmarks {
  latest: number;
  /** Newest first, as listed, each with its number. */
  landmarks: Landmark[];
}

/**
 * mtc-tlog v0.2.0 (as -08 section 6.4.3): reads a published landmark document, rejecting anything that does not strictly
 * conform: a header and lines of "tree_size expiry", each ending in a newline, tree sizes strictly decreasing, expiries
 * never increasing, no more than latest + 1 lines, values up to 2^48 - 1, and at least one expiry before `now`. The format lists the
 * active landmarks and one expired one, so lines after the first expired landmark are refused too (a decoder MAY
 * instead read only up to it; this one reads the whole document).
 */
export function parseLandmarks(text: string, now: bigint): PublishedLandmarks {
  if (!text.endsWith("\n")) throw new RangeError("each line ends with a newline");
  const lines = text.slice(0, -1).split("\n");
  const [header, ...rest] = lines;
  if (!DECIMAL.test(header)) throw new RangeError(`the header is a decimal integer, not "${header}"`);
  const latest = BigInt(header);
  if (latest > MAX_TREE_SIZE) throw new RangeError("the latest landmark is at most 2^48 - 1");
  if (BigInt(rest.length) > latest + 1n) throw new RangeError(`${rest.length} lines for latest landmark ${latest}: at most latest + 1`);
  const landmarks: Landmark[] = [];
  for (const [k, line] of rest.entries()) {
    const parts = line.split(" ");
    if (parts.length !== 2 || !parts.every((p) => DECIMAL.test(p))) throw new RangeError(`line ${k + 2} is not "tree_size expiry": "${line}"`);
    const [treeSize, expiry] = parts.map(BigInt);
    if (treeSize > MAX_TREE_SIZE) throw new RangeError(`line ${k + 2}: a tree size is at most 2^48 - 1`);
    const previous = landmarks[landmarks.length - 1];
    if (previous && treeSize >= previous.treeSize) throw new RangeError(`line ${k + 2}: tree sizes strictly decrease`);
    if (previous && expiry > previous.expiry) throw new RangeError(`line ${k + 2}: expiries do not increase`);
    landmarks.push({ number: Number(latest) - k, treeSize, expiry });
    if (expiry < now) {
      if (k !== rest.length - 1) throw new RangeError(`line ${k + 2} has expired, and lines follow it`);
      return { latest: Number(latest), landmarks };
    }
  }
  throw new RangeError("no landmark has expired: the list of active landmarks has no end");
}
