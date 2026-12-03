/*
 * Test vectors from Appendix C of draft-ietf-plants-merkle-tree-certs-09, "Merkle Tree Certificates" (an
 * Internet-Draft of 2 December 2026, work in progress): the four accumulated hashes of Appendix C.1, the 12
 * intervals of Appendix C.2.1 and the 15 ranges of C.2.4, copied unchanged from the draft's text. They were first
 * copied from -08, whose Appendix C is line for line the same as -09's. This code was derived from IETF
 * Internet-Draft draft-ietf-plants-merkle-tree-certs-09. Please reproduce this note if possible.
 *
 * Copyright (c) 2026 IETF Trust and the persons identified as authors of the code.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * - Redistributions of source code must retain the above copyright notice, this
 *   list of conditions and the following disclaimer.
 * - Redistributions in binary form must reproduce the above copyright notice,
 *   this list of conditions and the following disclaimer in the documentation
 *   and/or other materials provided with the distribution.
 * - Neither the name of Internet Society, IETF or IETF Trust, nor the names of
 *   specific contributors, may be used to endorse or promote products derived
 *   from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * The licence is the IETF Trust's Revised BSD License of the Trust Legal
 * Provisions 5.0, section 4.c, which section 4.e lets a Code Component carry in
 * full. The draft's own copyright notice reads:
 *
 *   Copyright (c) 2026 IETF Trust and the persons identified as the document
 *   authors. All rights reserved.
 *
 * Only tests import this file; it is not part of the page.
 */

/**
 * Appendix C.1: SHA-256 over lines describing every output of each algorithm for trees of up to 130 entries, with
 * d[i] the single byte i. The lines are built in mtcTree.test.ts as the appendix describes them.
 */
export const ACCUMULATED = {
  /** C.1.1: "[START, END) HASH" for each valid subtree with end from 0 to 130. */
  subtreeHashes: "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81",
  /** C.1.2: "INDEX [START, END)" and the inclusion proof's hashes, for each entry of each such subtree. */
  inclusionProofs: "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f",
  /** C.1.3: "[START, END) N" and the consistency proof's hashes, for each such subtree of each tree of n up to 130. */
  consistencyProofs: "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74",
  /** C.1.4: "[LEFT_START, LEFT_END) [RIGHT_START, RIGHT_END)" covering each [start, end) with end up to 130. */
  coveringSubtrees: "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0",
} as const;

const P = (k: number): bigint => 2n ** BigInt(k);

/** Appendix C.2.1: subtrees of trees bounded by 2^48 - 1, 2^63 - 1 and 2^64 - 1, as [start, end). */
export const VALID_LARGE: readonly (readonly [bigint, bigint])[] = [
  [0n, P(47) + 1n],
  [0n, P(48) - 1n],
  [0n, P(62) + 1n],
  [0n, P(63) - 1n],
  [0n, P(63) + 1n],
  [0n, P(64) - 1n],
];

/** Appendix C.2.1: intervals that are not subtrees. */
export const INVALID_LARGE: readonly (readonly [bigint, bigint])[] = [
  [P(46), P(47) + 1n],
  [P(46), P(48) - 1n],
  [P(61), P(62) + 1n],
  [P(61), P(63) - 1n],
  [P(62), P(63) + 1n],
  [P(62), P(64) - 1n],
];

/**
 * Appendix C.2.4: its 15 ranges, in trees bounded by 2^48 - 1, 2^63 - 1 and 2^64 - 1, each with the two subtrees that
 * cover it. Taken from the draft's text by a script, not typed.
 */
export const COVERING_LARGE: readonly { range: readonly [bigint, bigint]; left: readonly [bigint, bigint]; right: readonly [bigint, bigint] }[] = [
  { range: [0x0n, 0x800000000000n], left: [0x0n, 0x400000000000n], right: [0x400000000000n, 0x800000000000n] },
  { range: [0x500000000000n, 0xd00000000000n], left: [0x400000000000n, 0x800000000000n], right: [0x800000000000n, 0xd00000000000n] },
  { range: [0x7fffffffffffn, 0x800000000001n], left: [0x7fffffffffffn, 0x800000000000n], right: [0x800000000000n, 0x800000000001n] },
  { range: [0xfffffffffffen, 0xffffffffffffn], left: [0xfffffffffffen, 0xffffffffffffn], right: [0xffffffffffffn, 0xffffffffffffn] },
  { range: [0xffffffffffffn, 0xffffffffffffn], left: [0xffffffffffffn, 0xffffffffffffn], right: [0xffffffffffffn, 0xffffffffffffn] },
  { range: [0x0n, 0x4000000000000000n], left: [0x0n, 0x2000000000000000n], right: [0x2000000000000000n, 0x4000000000000000n] },
  { range: [0x2800000000000000n, 0x6800000000000000n], left: [0x2000000000000000n, 0x4000000000000000n], right: [0x4000000000000000n, 0x6800000000000000n] },
  { range: [0x3fffffffffffffffn, 0x4000000000000001n], left: [0x3fffffffffffffffn, 0x4000000000000000n], right: [0x4000000000000000n, 0x4000000000000001n] },
  { range: [0x7ffffffffffffffen, 0x7fffffffffffffffn], left: [0x7ffffffffffffffen, 0x7fffffffffffffffn], right: [0x7fffffffffffffffn, 0x7fffffffffffffffn] },
  { range: [0x7fffffffffffffffn, 0x7fffffffffffffffn], left: [0x7fffffffffffffffn, 0x7fffffffffffffffn], right: [0x7fffffffffffffffn, 0x7fffffffffffffffn] },
  { range: [0x0n, 0x8000000000000000n], left: [0x0n, 0x4000000000000000n], right: [0x4000000000000000n, 0x8000000000000000n] },
  { range: [0x5000000000000000n, 0xd000000000000000n], left: [0x4000000000000000n, 0x8000000000000000n], right: [0x8000000000000000n, 0xd000000000000000n] },
  { range: [0x7fffffffffffffffn, 0x8000000000000001n], left: [0x7fffffffffffffffn, 0x8000000000000000n], right: [0x8000000000000000n, 0x8000000000000001n] },
  { range: [0xfffffffffffffffen, 0xffffffffffffffffn], left: [0xfffffffffffffffen, 0xffffffffffffffffn], right: [0xffffffffffffffffn, 0xffffffffffffffffn] },
  { range: [0xffffffffffffffffn, 0xffffffffffffffffn], left: [0xffffffffffffffffn, 0xffffffffffffffffn], right: [0xffffffffffffffffn, 0xffffffffffffffffn] },
];
