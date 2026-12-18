#!/usr/bin/env python3
"""HDirac's command line, with each beta point run by processes of its own.

HDirac's regression script (`ci/test-regression.py` in submodules/HDirac) runs unmodified, with the arguments its
authors' CI gives it; this program is the binary it is given (`--build-path`, `--binary-path`). It takes the command
the script builds, `HDirac --file ... --beta-max 1.00 --beta-min 0.90 --beta-step 0.09 ...`, and runs it as HDirac
would, with two differences:

  * each beta point of the sweep is run by HDirac processes of its own, at that beta alone. HDirac's loop over beta,
    `for (beta = beta_max; beta > beta_min; beta -= beta_step)`, is reproduced here in single precision, and each
    process is given its point's float exactly. In one process, a point that follows one ended by its frame-error
    limit can stop after its first frame: AFF3CT's Monitor_reduction refreshes at most every 500 ms (HDirac's
    refresh_fcy), HDirac resets the module's monitor between points but not the reduction's copy of it, and a first
    frame faster than that reads the previous point's count (seen on 2026-12-18: at beta 0.91 after beta 1.00, one
    frame on a 5.1 GHz core, every frame on a 3.9 GHz one). A process per point cannot carry a count over;
  * each point's frames, and its frame-error limit, are shared among up to `--shards` processes, which run `--jobs`
    at a time. HDirac seeds its generators from time(NULL), so the processes are started at least a second apart
    and their seeds, which each prints, must all differ.

The processes' frame, bit-error and frame-error counts are added, and each point's line is written as AFF3CT's
Monitor_BFER writes it: FER = FE/FRA, or 1/FRA when no frame failed; BER = BE/(FRA n), or 1/(FRA n) when no bit
did, n being the frame size. The SNR and beta columns are each process's, which must agree. Every process's own
output is kept in `--keep`. The point stops as HDirac stops one, at its frame-error limit or its frame limit, each
shard at its share of both; for a point that fails every frame, or none, that is the same number of frames.

Standard library only. Exit status: HDirac's, or 1 if a process failed or two drew the same seed.
"""
from __future__ import annotations

import argparse
import os
import re
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

#: HDirac's options that take a value (src/HDirac.cpp, main), and the ones this program reads.
VALUED = ("--file", "--channel", "--decoder", "--mode", "--d", "--beta-min", "--beta-max", "--beta-step",
          "--max-error-frame", "--max-frame")

#: A data line of HDirac's final report: SNR (linear), SNR (dB), beta (%), FRA, BE, FE, BER, FER, then the rest.
DATA = re.compile(r"^\s*([0-9.]+)\s*\|\s*(-?[0-9.]+)\s*\|\s*([0-9.]+)\s*\|\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|")
SEED = re.compile(r"^#\s+\*\* Noise seed\s+= (-?\d+)\s*$", re.M)
#: The header lines every process must print alike (src/HDirac.cpp, init_sim_params).
HEADER = ("Info. bits (k)", "Frame size (n)", "Synd. size (r)", "Code rate  (R)", "Reconcil. dim.")


def f32(x: float) -> float:
    """x rounded to single precision, as a C++ float holds it."""
    return struct.unpack("f", struct.pack("f", x))[0]


def betas(beta_max: float, beta_min: float, beta_step: float) -> list[float]:
    """HDirac's beta sweep: for (float beta = beta_max; beta > beta_min; beta -= beta_step), in single precision.

    std::stof gives each bound the float nearest its text, as f32 does to Python's double of it, and one float
    subtraction is the exact difference rounded once, which f32 of the double difference also is.
    """
    hi, lo, step = f32(beta_max), f32(beta_min), f32(beta_step)
    out, beta = [], hi
    while beta > lo:
        out.append(beta)
        beta = f32(beta - step)
    return out


def shares(total: int, parts: int) -> list[int]:
    """total split into parts as evenly as integers allow, the larger shares first."""
    q, r = divmod(total, parts)
    return [q + 1] * r + [q] * (parts - r)


def header_value(text: str, name: str) -> str:
    m = re.search(rf"^#\s+\*\* {re.escape(name)}\s*= (.+?)\s*$", text, re.M)
    if not m:
        raise ValueError(f"no '{name}' line in HDirac's header")
    return m.group(1)


def parse_args(argv: list[str]) -> tuple[argparse.Namespace, list[str], dict[str, str]]:
    ours, sep, theirs = (argv[: argv.index("--")], "--", argv[argv.index("--") + 1:]) if "--" in argv else (argv, "", [])
    if not sep:
        raise SystemExit("usage: hdirac_parallel.py --hdirac BINARY --keep DIR [--jobs N] [--shards N] -- HDIRAC ARGS")
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--hdirac", required=True, type=Path, help="the HDirac binary")
    p.add_argument("--keep", required=True, type=Path, help="directory for each process's own output")
    p.add_argument("--jobs", type=int, default=os.cpu_count() or 1, help="processes at a time")
    p.add_argument("--shards", type=int, default=0, help="processes a point at most (default: --jobs)")
    p.add_argument("--gap", type=float, default=1.1, help="least seconds between two starts")
    args = p.parse_args(ours)
    opts: dict[str, str] = {}
    i = 0
    while i < len(theirs):
        if theirs[i] not in VALUED or i + 1 >= len(theirs):
            raise SystemExit(f"hdirac_parallel.py does not handle HDirac's argument {theirs[i]!r}")
        opts[theirs[i]] = theirs[i + 1]
        i += 2
    return args, theirs, opts


def main(argv: list[str]) -> int:
    args, theirs, opts = parse_args(argv)
    if args.jobs < 1 or args.shards < 0:
        raise SystemExit("--jobs must be at least 1 and --shards at least 0")
    max_fe, max_fra = int(float(opts.get("--max-error-frame", "100"))), int(float(opts.get("--max-frame", "1000")))
    # HDirac's own clamp (src/HDirac.cpp: s.fe = std::min(s.fe, s.max_frames)).
    max_fe = min(max_fe, max_fra)
    points = betas(float(opts.get("--beta-max", "1.0")), float(opts.get("--beta-min", "0.85")),
                   float(opts.get("--beta-step", "0.01")))
    if not points:
        raise SystemExit("the sweep has no beta point")
    per_point = min(args.shards or args.jobs, max_fe, max_fra)
    args.keep.mkdir(parents=True, exist_ok=True)

    # Each process gets the script's arguments but these five, which it gets for its own point and share.
    own = ("--beta-max", "--beta-min", "--beta-step", "--max-error-frame", "--max-frame")
    base = [x for name, value in opts.items() if name not in own for x in (name, value)]
    step = opts.get("--beta-step", "0.01")
    shards = []
    for p_i, beta in enumerate(points):
        # One point: beta > low holds for beta and not for the next value, beta - step (HDirac refuses a negative bound).
        low = max(f32(beta - f32(float(step))), 0.0)
        for s_i, (fra, fe) in enumerate(zip(shares(max_fra, per_point), shares(max_fe, per_point))):
            cmd = [str(args.hdirac), *base, "--beta-max", f"{beta:.9g}", "--beta-min", f"{low:.9g}",
                   "--beta-step", step, "--max-error-frame", str(fe), "--max-frame", str(fra)]
            shards.append((p_i, s_i, cmd))

    lock = threading.Lock()
    last = [0.0]

    def run(shard: tuple[int, int, list[str]]) -> tuple[int, int, int, str]:
        p_i, s_i, cmd = shard
        with lock:
            wait = last[0] + args.gap - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            last[0] = time.monotonic()
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        out, _ = proc.communicate()
        name = args.keep / f"point{p_i + 1}-process{s_i + 1}.txt"
        name.write_text(f"# $ {' '.join(cmd)}\n{out}", encoding="utf-8")
        return p_i, s_i, proc.returncode, out

    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(run, shards))

    failed = [(p, s, rc) for p, s, rc, _ in results if rc != 0]
    if failed:
        print(f"hdirac_parallel.py: HDirac exited non-zero: {failed}", file=sys.stderr)
        return 1
    seeds = [m.group(1) for *_, out in results for m in [SEED.search(out)] if m]
    if len(seeds) != len(results) or len(set(seeds)) != len(seeds):
        print(f"hdirac_parallel.py: the processes' seeds are missing or not all different: {seeds}", file=sys.stderr)
        return 1
    first = results[0][3]
    header = {name: header_value(first, name) for name in HEADER if re.search(re.escape(name), first)}
    for *_, out in results:
        for name, value in header.items():
            if header_value(out, name) != value:
                print(f"hdirac_parallel.py: the processes disagree on '{name}'", file=sys.stderr)
                return 1

    n = int(header["Frame size (n)"])
    print("# * Simulation parameters (tools/cvqkd-reconciliation/hdirac_parallel.py, from each process's own):")
    print(f"#    ** Max. frame errors = {max_fe}")
    print(f"#    ** Max. frame total  = {max_fra}")
    for name, value in header.items():
        print(f"#    ** {name:<17}= {value}")
    print(f"#    ** Processes a point = {per_point}, {args.jobs} at a time, started {args.gap} s apart or more")
    print(f"#    ** Noise seeds       = {' '.join(seeds)}")
    print("#")
    for line in first.splitlines():
        if line.startswith("# ") and ("Eb/N0" in line or "(linear)" in line or set(line[2:]) <= set("-|")):
            print(line)
    for p_i, _ in enumerate(points):
        rows = []
        for q, _s, _rc, out in results:
            if q != p_i:
                continue
            lines = [m for m in (DATA.match(x) for x in out.splitlines()) if m]
            if len(lines) != 1:
                print(f"hdirac_parallel.py: a process of point {p_i + 1} printed {len(lines)} data lines", file=sys.stderr)
                return 1
            rows.append(lines[0].groups())
        if len({r[:3] for r in rows}) != 1:
            print(f"hdirac_parallel.py: the processes of point {p_i + 1} print different SNRs or betas", file=sys.stderr)
            return 1
        fra = sum(int(r[3]) for r in rows)
        be = sum(int(r[4]) for r in rows)
        fe = sum(int(r[5]) for r in rows)
        ber = (be if be else 1) / fra / n
        fer = (fe if fe else 1) / fra
        lin, db, beta = rows[0][:3]
        print(f"{lin:>11} | {db:>8} | {beta:>8} || {fra:>10} | {be:>8} | {fe:>8} | {ber:.2e} | {fer:.2e} "
              f"|| {len(rows)} processes")
    print("#")
    print(f"# hdirac_parallel.py: {len(results)} processes, {time.monotonic() - started:.0f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
