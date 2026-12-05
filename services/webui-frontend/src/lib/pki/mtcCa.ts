/**
 * A Merkle Tree CA as a model, draft-ietf-plants-merkle-tree-certs-09 sections 5.2, 6.3 and 6.4.4 (an Internet-Draft
 * of 2 December 2026, work in progress): one issuance log, a CA cosigner and external cosigners, each ML-DSA of the set
 * it was made with (44, 65 or 87).
 *
 * It appends log entries, signs checkpoints (with a timestamp, start 0), and issues:
 * - standalone certificates (section 6.3): the entries added since the last checkpoint are covered by two subtrees
 *   (section 4.5), each signed by the CA and the cosigners with a zero timestamp, and each entry's certificate carries
 *   its subtree's inclusion proof and those cosignatures;
 * - landmark-relative certificates (section 6.4.4): the entry's subtree of the lowest landmark above it, and no
 *   cosignature, for a relying party that already trusts that subtree.
 * It also gives what section 7.4 needs to trust landmark subtrees: a consistency proof from each to a checkpoint.
 *
 * Its keys come from the seeds it is given and are not kept anywhere else: this is a simulation in the browser.
 */
import {
  encodeCosignedSubtree,
  encodeLogEntry,
  encodeMtcProof,
  logId,
  mtcCertificate,
  mtcSerial,
  type Cosignature,
  type Cosigner,
  type EntryFields,
  type LogEntryExtension,
} from "./mtcCert";
import type { LandmarkSequence } from "./mtcLandmarks";
import { findSubtrees, joinHashes, MerkleTree, type Interval } from "./mtcTree";
import type { Checkpoint } from "./mtcVerify";

interface Entry {
  fields: EntryFields;
  extensions: LogEntryExtension[];
}

export class MtcIssuer {
  private readonly entries: Entry[] = [];
  private encoded: Uint8Array[] = [];
  private tree = new MerkleTree([]);
  /** The tree size of each checkpoint signed so far; 0 to begin with. */
  readonly checkpoints: bigint[] = [0n];

  constructor(
    readonly caId: Uint8Array,
    readonly logNumber: number,
    readonly ca: Cosigner,
    readonly cosigners: readonly Cosigner[] = [],
  ) {}

  get size(): bigint {
    return BigInt(this.entries.length);
  }

  get logId(): Uint8Array {
    return logId(this.caId, this.logNumber);
  }

  /** Appends a TBSCertificateLogEntry to the log; returns its index. */
  append(fields: EntryFields, extensions: LogEntryExtension[] = []): bigint {
    this.entries.push({ fields, extensions });
    this.encoded = [...this.encoded, encodeLogEntry(extensions, fields)];
    this.tree = new MerkleTree(this.encoded);
    return BigInt(this.entries.length - 1);
  }

  /** MTH(D[start:end]) over the log entries. */
  hash(start: bigint, end: bigint) {
    return this.tree.hash(Number(start), Number(end));
  }

  /** Cosignatures on a subtree with a zero timestamp, from the CA and from `signers` (all the cosigners by default). */
  cosign([start, end]: Interval, signers: readonly Cosigner[] = [this.ca, ...this.cosigners]): Cosignature[] {
    return signers.map((c) => ({
      cosignerId: c.id,
      signature: c.sign(encodeCosignedSubtree({ cosignerId: c.id, logId: this.logId, start, end, subtreeHash: this.hash(start, end) })),
    }));
  }

  /** A checkpoint of the whole log, each signature carrying `timestamp` (section 5.3.1). */
  checkpoint(timestamp: bigint, signers: readonly Cosigner[] = [this.ca, ...this.cosigners]): Checkpoint {
    const treeSize = this.size;
    const rootHash = this.hash(0n, treeSize);
    const signatures = signers.map((c) => ({
      cosignerId: c.id,
      timestamp,
      signature: c.sign(encodeCosignedSubtree({ cosignerId: c.id, logId: this.logId, start: 0n, end: treeSize, subtreeHash: rootHash, timestamp })),
    }));
    return { logNumber: this.logNumber, treeSize, rootHash, signatures };
  }

  /** The certificate of entry `index`, proven in subtree [start, end) with the given cosignatures. */
  certificate(index: bigint, [start, end]: Interval, signatures: Cosignature[]): Uint8Array {
    const e = this.entries[Number(index)];
    const proof = encodeMtcProof({
      extensions: e.extensions,
      start,
      end,
      inclusionProof: joinHashes(this.tree.inclusionProof(Number(start), Number(end), Number(index))),
      signatures,
    });
    return mtcCertificate(e.fields, mtcSerial(this.logNumber, index), proof);
  }

  /**
   * Section 6.3: signs a checkpoint, covers the entries since the previous one with two subtrees, has each cosigned,
   * and returns a standalone certificate for each new entry.
   */
  issueStandalone(timestamp: bigint): { checkpoint: Checkpoint; subtrees: [Interval, Interval]; certificates: Map<bigint, Uint8Array> } {
    const from = this.checkpoints[this.checkpoints.length - 1];
    const checkpoint = this.checkpoint(timestamp);
    this.checkpoints.push(checkpoint.treeSize);
    const subtrees = findSubtrees(from, checkpoint.treeSize);
    const certificates = new Map<bigint, Uint8Array>();
    for (const subtree of subtrees) {
      if (subtree[0] === subtree[1]) continue;
      const signatures = this.cosign(subtree);
      for (let i = subtree[0] < from ? from : subtree[0]; i < subtree[1]; i++) certificates.set(i, this.certificate(i, subtree, signatures));
    }
    return { checkpoint, subtrees, certificates };
  }

  /** Section 6.4.4: the landmark-relative certificate of entry `index`, or null until a landmark covers it. */
  landmarkRelative(index: bigint, landmarks: LandmarkSequence): { certificate: Uint8Array; landmark: number; subtree: Interval } | null {
    const found = landmarks.subtreeFor(index);
    if (!found || found.landmark.treeSize > this.size) return null;
    return { certificate: this.certificate(index, found.subtree, []), landmark: found.landmark.number, subtree: found.subtree };
  }

  /** Section 4.4.1: the consistency proof from subtree [start, end) to the log's first `treeSize` entries, hashes joined. */
  subtreeConsistencyProof(start: bigint, end: bigint, treeSize: bigint): Uint8Array {
    return joinHashes(this.tree.consistencyProof(Number(start), Number(end), Number(treeSize)));
  }

  /** Section 7.4: each active landmark subtree, its hash and its consistency proof to a checkpoint of `treeSize`. */
  landmarkSubtreesFor(landmarks: LandmarkSequence, now: bigint, treeSize: bigint) {
    return landmarks.active(now).flatMap((l) => landmarks.subtrees(l.number))
      .filter(([s, e]) => s < e)
      .map(([start, end]) => ({
        start,
        end,
        hash: this.hash(start, end),
        consistencyProof: joinHashes(this.tree.consistencyProof(Number(start), Number(end), Number(treeSize))),
      }));
  }
}
