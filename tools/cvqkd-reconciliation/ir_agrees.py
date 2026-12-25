#!/usr/bin/env python3
"""HDirac against a second implementation of the same reconciliation: Cil and Schmalen's information-reconciliation.

information-reconciliation 1.0.0 (PyPI; github.com/erdemeray/IR_for_CVQKD, GPL-3.0-or-later) shares no code with
HDirac. It runs in the CI job cv-reconciliation alone, in a virtual environment of its own; this file calls its
Python functions and copies nothing of it.

exact    What the two compute with no chance in it:
  * the parity-check matrix HDirac's regression decodes is the first 184,800 rows of the package's default matrix,
    edge by edge, and the package's syndromes of random words are those of HDirac's matrix;
  * the multidimensional reconciliation at d = 8, on 4,096 octets drawn from a fixed seed: Bob's message, Alice's
    rotation of it and the log-likelihood ratios. HDirac's octonion product, division and squared norm are its own
    functions (src/Tools/Helper.cpp, built as a library with nothing else: --helper); its formula for the ratios,
    2 SNR |x|^2 / (d V) times the quotient, is written out here from src/Module/LLRs_computer_low_dimensions.cpp,
    whose class needs AFF3CT. The two scale their messages differently, HDirac's by |x| and |y|, the package's to
    unit vectors: the scales are removed before comparing. TOLERANCE holds each;
  * the SNR of a reconciliation efficiency beta, 2^(2R/beta) - 1, HDirac's in single precision.

frames   The frames each fails at one beta, d = 8, same matrix, flooding sum-product with at most 500 iterations:
  HDirac's count from a run of its binary (--hdirac-run, hdirac_parallel.py's output), the package's from its own
  reconcile(), FRAMES frames each. The comparison fails when the two counts are fail_at() or more apart, the smallest
  distance two equal failure rates reach with a chance of at most FALSE_FAILURE, whatever that rate is. The package's
  decoder runs with its look-up tables for tanh and atanh, its default; without them it takes three times as long.

--plant makes an error the comparison must find: `edge` moves one edge of HDirac's matrix, `octonion` gives Alice's
rotation one wrong sign, `iterations` stops the package's decoder after PLANTED_ITERATIONS, where no frame is done,
and `snr` decodes its frames at the SNR of PLANTED_BETA, where nearly all are. CI runs the first three: with `snr` the
counts are closer, and a few runs in ten thousand would miss it.

Exit status: 0 agreed, 1 a comparison failed, 2 the inputs could not be read.
"""
from __future__ import annotations

import argparse
import ctypes
import importlib.util
import math
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from fractions import Fraction
from pathlib import Path

#: The code HDirac's regression decodes: ci/test_matrices/input/<CODE>.bsparse.
CODE = "n204800_r0p09765625_cil_RA_SPPCOM_2"
N, K, D = 204_800, 20_000, 8
RATE = K / N
#: The package's name for its default matrix, of which HDirac's is the first N - K rows.
PCM = "R_0p2_R_0p01_RA_SPPCOM_2"
OCTETS, SEED, WORDS = 4096, 20261225, 4
TOLERANCE = {"Bob's message": 1e-12, "Alice's rotation": 1e-12, "the log-likelihood ratios": 1e-12, "the SNR": 1e-6}

# The rule for the frames, set before the comparison was run (docs/keyrate.md section 10.16).
BETA = 0.95
FRAMES = 120
FALSE_FAILURE = Fraction(1, 10 ** 4)
ITERATIONS, PLANTED_ITERATIONS = 500, 50
PLANTED_BETA = 0.92
BATCH = 10


def chance(frames: int, apart: int) -> Fraction:
    """The most often two counts of failed frames, of `frames` each at one failure rate p, are `apart` or more apart.

    A - B for A, B ~ Binomial(m, p) is a sum of 2m independent trials, m of chance p and m of chance 1 - p, less m.
    By Hoeffding's theorem (Ann. Math. Statist. 27, 713, 1956) no such sum of a given mean has heavier tails than the
    binomial, so for apart >= 1 the chance is at most that of |Binomial(2m, 1/2) - m| >= apart, reached at p = 1/2.
    """
    return Fraction(2 * sum(math.comb(2 * frames, frames + j) for j in range(apart, frames + 1)), 4 ** frames)


def fail_at(frames: int = FRAMES) -> int:
    return next(k for k in range(1, frames + 1) if chance(frames, k) <= FALSE_FAILURE)


def decide(hdirac_failed: int, package_failed: int) -> tuple[bool, str]:
    apart, k = abs(hdirac_failed - package_failed), fail_at()
    return apart < k, (f"HDirac failed {hdirac_failed} of {FRAMES} frames and information-reconciliation "
                       f"{package_failed} of {FRAMES}, {apart} apart: {k} or more fail the comparison, which two equal "
                       f"rates reach with a chance of at most {float(chance(FRAMES, k)):.2e}")


def snr(beta: float) -> float:
    return 2 ** (2 * RATE / beta) - 1


# ---- exact ---------------------------------------------------------------------------------------------------------

def helper(path: Path):
    """HDirac's own octonion product, division, squared norm and SNR, by their C++ names in the library."""
    lib = ctypes.CDLL(str(path.resolve()))
    vec = ctypes.POINTER(ctypes.c_double)
    multiply = lib._ZN5CVQKD5tools23octonion_multiplicationEPKdS2_Pd
    divide = lib._ZN5CVQKD5tools17octonion_divisionEPKdS2_Pd
    norm2 = lib._ZN5CVQKD5tools13compute_norm2EPKdm
    beta_to_snr = lib._ZN5CVQKD5tools11beta_to_snrEff
    multiply.argtypes = divide.argtypes = [vec, vec, vec]
    multiply.restype = divide.restype = None
    norm2.argtypes, norm2.restype = [vec, ctypes.c_size_t], ctypes.c_double
    beta_to_snr.argtypes, beta_to_snr.restype = [ctypes.c_float] * 2, ctypes.c_float
    return multiply, divide, norm2, beta_to_snr


def exact(hdirac: Path, library: Path, plant: str | None) -> list[tuple[bool, str]]:
    import information_reconciliation as ir
    import numpy as np

    said = []

    # The matrix. HDirac's file: pairs of 32-bit integers, the size and then (variable, check) for each edge.
    pairs = np.fromfile(hdirac / "ci" / "test_matrices" / "input" / f"{CODE}.bsparse", dtype="<u4").reshape(-1, 2)
    if tuple(pairs[0]) != (N, N - K):
        raise ValueError(f"{CODE}.bsparse is {tuple(pairs[0])}, not {(N, N - K)}")
    variable, check = pairs[1:].T.astype(np.int64)
    if plant == "edge":
        variable[len(variable) // 2] ^= 1
    # The package's: after a first line, the matrix's width or a row's most edges, the rows' variables from 1, padded
    # with 0. It is read as its decoder reads it, a row to max_degree numbers.
    folder = Path(ir.__file__).parent / "PCM"
    with open(folder / f"CN_degrees_{PCM}.txt", encoding="ascii") as f:
        max_degree = int(f.readline())
    with open(folder / f"VN_connections_{PCM}.txt", encoding="ascii") as f:
        width = int(f.readline())
        rows = np.fromiter(map(int, f.read().split()), dtype=np.int64).reshape(-1, max_degree)
    their_check, column = np.nonzero(rows[:N - K])
    ours, theirs = check * N + variable, their_check * N + rows[their_check, column] - 1
    apart = np.setxor1d(ours, theirs)
    said.append((len(ours) == len(theirs) and len(apart) == 0,
                 f"HDirac's matrix, {len(ours)} edges, is the first {N - K} rows of information-reconciliation's "
                 f"{len(rows)} by {width}, {len(theirs)} edges" + (
                     f": {len(apart)} edges in one alone, the first in row {apart[0] // N}" if len(apart) else "")))

    rng = np.random.default_rng(SEED)
    decoder = ir.Decoder(H_file_name=PCM)
    decoder.set_rate(RATE)
    if (decoder.get_N(), decoder.get_M()) != (N, N - K):
        raise ValueError(f"the package's code at rate {RATE} is {decoder.get_N()}, {decoder.get_M()}")
    wrong = 0
    for _ in range(WORDS):
        word = rng.integers(0, 2, N)
        syndrome = np.bincount(check, weights=word[variable], minlength=N - K).astype(np.int64) % 2
        wrong += int((np.array(decoder.get_syndrome(word)) != syndrome).sum())
    said.append((wrong == 0, f"its syndromes of {WORDS} random words are those of HDirac's matrix: {wrong} of "
                             f"{WORDS * (N - K)} bits differ"))

    # The mapping, at the SNR the frames use, Alice's symbols of variance V = 10 as HDirac draws them.
    multiply, divide, norm2, beta_to_snr = helper(library)
    size, variance = OCTETS * D, 10.0
    at = snr(BETA)
    x = rng.standard_normal(size) * math.sqrt(variance)
    y = x + rng.standard_normal(size) * math.sqrt(variance / at)
    bits = rng.integers(0, 2, size)

    def each(function, a, b):
        out = np.empty(size)
        for i in range(0, size, D):
            function(*(v[i:i + D].ctypes.data_as(ctypes.POINTER(ctypes.c_double)) for v in (a, b, out)))
        return out

    def squared(v):
        return np.array([norm2(v[i:i + D].ctypes.data_as(ctypes.POINTER(ctypes.c_double)), D)
                         for i in range(0, size, D)]).repeat(D)

    product = each(multiply, 1.0 - 2.0 * bits, y)
    quotient = each(divide, product, x)
    x2, y2 = squared(x), squared(y)
    ratios = 2 * at * x2 / (D * variance) * quotient

    mdr = ir.MDR(D)
    x_norm, y_norm = np.array(mdr.normalize(x)), np.array(mdr.normalize(y))
    message = np.array(mdr.multiplication_Bob(y / y_norm, ir.binary_to_bipolar([bits.astype(np.int8)], size, 1, D)))
    unit = x / x_norm
    if plant == "octonion":
        unit[D - 1::D] *= -1
    rotated = np.array(mdr.multiplication_Alice(message, unit))
    theirs_ratios = np.array(ir.get_LLR(rotated, x_norm, y_norm, variance / at, D, 1, size)[0])
    betas = [i / 100 for i in range(80, 101)]
    for what, theirs_values, hdiracs in (
            ("Bob's message", message, product / np.sqrt(D * y2)),
            ("Alice's rotation", rotated, quotient * np.sqrt(x2 / (D * y2))),
            ("the log-likelihood ratios", theirs_ratios, ratios),
            ("the SNR", np.array([10 ** (ir.snr_from_capacity(RATE / b) / 10) for b in betas]),
             np.array([beta_to_snr(b, RATE) for b in betas]))):
        largest = float(np.abs(theirs_values - hdiracs).max())
        where = "beta from 80 % to 100 %" if what == "the SNR" else f"{OCTETS} octets"
        said.append((largest <= TOLERANCE[what], f"{what} ({where}): the largest difference is {largest:.1e}, "
                                                 f"{TOLERANCE[what]:.0e} allowed"))
    return said


# ---- frames --------------------------------------------------------------------------------------------------------

def batch(job: tuple[int, int, float, int]) -> tuple[int, float]:
    """`frames` frames through the package's reconcile(): how many it failed, and its iterations a frame."""
    entropy, frames, beta, iterations = job
    import information_reconciliation as ir
    import numpy as np

    rng = np.random.default_rng(entropy)
    alice = rng.standard_normal(frames * N)
    noise_variance = 1 / snr(beta)
    bob = alice + rng.standard_normal(frames * N) * math.sqrt(noise_variance)
    stats = ir.reconcile(alice, bob, rate=RATE, noise_variance=noise_variance, NoI=iterations, MDR_dim=D,
                         layered_decoding=False, fast_decoding=True, H_file_name=PCM)
    if (stats.get_blocklength(), stats.get_num_of_decoding_frames(), stats.get_rate()) != (N, frames, RATE):
        raise ValueError("reconcile() decoded another code or another number of frames than it was given")
    return stats.get_total_frame_error_count(), stats.get_average_num_of_iterations()


def package_frames(beta: float, iterations: int, jobs: int) -> int:
    # A new seed each run, printed; the bits are the package's own, from the system's random device.
    entropy = int.from_bytes(os.urandom(6), "little")
    work = [(entropy + i, min(BATCH, FRAMES - at), beta, iterations) for i, at in enumerate(range(0, FRAMES, BATCH))]
    started = time.monotonic()
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        done = list(pool.map(batch, work))
    print(f"information-reconciliation: beta {beta * 100:.2f} %, at most {iterations} iterations, failed of each {BATCH} frames "
          f"{' '.join(str(fe) for fe, _ in done)}, {sum(i for _, i in done) / len(done):.0f} a frame, "
          f"seeds {entropy} and the {len(work) - 1} after it, {time.monotonic() - started:.0f} s in {jobs} processes")
    return sum(fe for fe, _ in done)


def hdirac_frames(run: Path) -> int:
    """HDirac's failed frames, from hdirac_parallel.py's output, which must be of FRAMES frames of this code at BETA."""
    spec = importlib.util.spec_from_file_location("hdirac_points", Path(__file__).with_name("hdirac_points.py"))
    points = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(points)
    text = run.read_text(encoding="utf-8")
    header, rows = points.header_of(text), points.rows_of(text, commented=False)
    got = [(r["beta_percent"], r["snr_linear"], r["fra"]) for r in rows]
    if (header["frame_size_n"], header["info_bits_k"], header["dimension_d"]) != (N, K, D) \
            or got != [(f"{BETA * 100:.2f}", f"{snr(BETA):.4f}", FRAMES)]:
        raise ValueError(f"{run} is not {FRAMES} frames at beta {BETA} and d = {D}: {header}, {got}")
    return rows[0]["fe"]


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="part", required=True)
    e = sub.add_parser("exact")
    e.add_argument("--hdirac", required=True, type=Path, help="submodules/HDirac")
    e.add_argument("--helper", required=True, type=Path, help="HDirac's src/Tools/Helper.cpp built as a library")
    e.add_argument("--plant", choices=("edge", "octonion"))
    f = sub.add_parser("frames")
    f.add_argument("--hdirac-run", required=True, type=Path, help="hdirac_parallel.py's output")
    f.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    f.add_argument("--plant", choices=("iterations", "snr"))
    args = p.parse_args(argv)
    os.environ["OMP_NUM_THREADS"] = "1"  # read when the package is first imported; the frames run in processes
    try:
        if args.part == "exact":
            said = exact(args.hdirac, args.helper, args.plant)
        else:
            hdirac = hdirac_frames(args.hdirac_run)
            said = [decide(hdirac, package_frames(PLANTED_BETA if args.plant == "snr" else BETA,
                                                  PLANTED_ITERATIONS if args.plant == "iterations" else ITERATIONS,
                                                  args.jobs))]
    except (OSError, ValueError, ImportError) as error:
        print(f"ir_agrees.py: {error}", file=sys.stderr)
        return 2
    for ok, line in said:
        print(f"{'ok  ' if ok else 'FAIL'} {line}")
    return 0 if all(ok for ok, _ in said) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
