"""Information reconciliation + privacy amplification for sifted BB84 keys.

We estimate the QBER on a sample, assume the errors corrected (no Cascade runs) and use a Toeplitz universal-hash
based privacy amplification (PA). For a research PoC this is enough to illustrate the
post-processing pipeline; a production system would use LDPC reconciliation.

Pipeline:
    sifted_a, sifted_b  -->  sample QBER on a random sub-sample
                       -->  if QBER > threshold: abort the block
                       -->  reconcile (we accept Alice's bits as truth; PA absorbs leak)
                       -->  Toeplitz hash compress to `out_bits` (default 256)
"""
from __future__ import annotations

import os
from dataclasses import dataclass

import numpy as np


@dataclass(slots=True)
class ReconcileResult:
    accepted: bool
    qber: float
    final_key: bytes        # 32 bytes (256 bits) when accepted
    raw_used: int           # number of sifted bits consumed
    leak_estimate: int      # bits of information leaked to Eve (lower bound)


def raw_key_bits(n: int) -> np.ndarray:
    """`n` bits for a key to be made of, from the operating system.

    Never from a round's own generator: `simulator.rng_seed` fixes that one, and
    the shipped configuration publishes the seed. It is there so that a round's
    photons and noise can be repeated, which a key must not be.
    """
    return np.unpackbits(np.frombuffer(os.urandom((n + 7) // 8), dtype=np.uint8))[:n]


def _toeplitz_hash(bits: np.ndarray, out_len: int, seed: int) -> np.ndarray:
    """Universal hash via random Toeplitz matrix (mod 2).

    Args:
        bits:     input bits as np.uint8 array (values 0/1) of length n
        out_len:  number of output bits desired
        seed:     RNG seed used to generate the Toeplitz random vector
                  (publicly chosen, shared between Alice and Bob)
    """
    n = bits.size
    rng = np.random.default_rng(seed)
    rnd = rng.integers(0, 2, size=n + out_len - 1, dtype=np.uint8)
    out = np.empty(out_len, dtype=np.uint8)
    for i in range(out_len):
        col = rnd[i : i + n]
        out[i] = np.bitwise_xor.reduce(col & bits)
    return out


def reconcile(
    sifted_a: np.ndarray,
    sifted_b: np.ndarray,
    *,
    qber_threshold: float,
    out_bits: int = 256,
    pa_seed: int | None = None,
    rng: np.random.Generator | None = None,
) -> ReconcileResult:
    """Run QBER estimation + privacy amplification.

    Both `sifted_a` and `sifted_b` MUST be the same length and indexed identically
    (i.e. already sifted: only positions where bases matched).

    `rng` selects the disclosed QBER sub-sample. It is injectable for the same
    reason every other module in this package injects one: without it a seeded
    round is not reproducible. This function used to construct its own unseeded
    generator, so a caller passing `default_rng(seed)` still got a different
    QBER estimate on every run -- which made seeded tests flaky and defeated
    `simulator.rng_seed` in config/qkd_params.yaml.
    """
    if sifted_a.size != sifted_b.size:
        raise ValueError("sifted arrays must have equal length")
    n = sifted_a.size

    # ------------------------------------------------------------------
    # 1) QBER estimation on a small random sub-sample, then discard those
    # ------------------------------------------------------------------
    sample_size = max(16, n // 10)
    if sample_size >= n:
        return ReconcileResult(False, 1.0, b"", n, 0)

    rng = rng if rng is not None else np.random.default_rng()
    sample_idx = rng.choice(n, size=sample_size, replace=False)
    diff = sifted_a[sample_idx] ^ sifted_b[sample_idx]
    qber = float(diff.mean())

    if qber > qber_threshold:
        return ReconcileResult(False, qber, b"", n, 0)

    # Drop the disclosed sample bits from both arrays
    mask = np.ones(n, dtype=bool)
    mask[sample_idx] = False
    a_remain = sifted_a[mask]
    n_remain = a_remain.size

    # ------------------------------------------------------------------
    # 2) Reconciliation: in this lightweight PoC we accept Alice's bits.
    #    Real Cascade would xor-correct B->A; here we assume the QBER is
    #    low enough that PA over A side gives a secure secret.
    # ------------------------------------------------------------------

    # Estimated leak to Eve (binary entropy times block size)
    if 0 < qber < 1:
        h2 = -qber * np.log2(qber) - (1 - qber) * np.log2(1 - qber)
    else:
        h2 = 0.0
    leak = int(np.ceil(h2 * n_remain))

    # ------------------------------------------------------------------
    # 3) Privacy amplification via Toeplitz hash to `out_bits` bits
    # ------------------------------------------------------------------
    if n_remain < out_bits + leak + 64:
        # Insufficient entropy after leak accounting
        return ReconcileResult(False, qber, b"", n, leak)

    seed = pa_seed if pa_seed is not None else int(rng.integers(0, 2**31 - 1))
    hashed = _toeplitz_hash(a_remain, out_bits, seed)

    # pack to bytes (MSB-first)
    packed = np.packbits(hashed, bitorder="big").tobytes()
    return ReconcileResult(True, qber, packed, n, leak)
