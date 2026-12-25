# CV-QKD reconciliation: HDirac's own regression, in CI

`/cv-qkd` takes its reconciliation efficiency β as a number the reader sets, and decodes nothing. Its
reconciliation table shows what β means for one LDPC code at one reconciliation dimension, as
[HDirac](https://github.com/aff3ct/HDirac) (MIT) simulates it, and this directory is how those numbers
are made and kept honest. Everything here runs in the CI job `cv-reconciliation`
([`.github/workflows/ci-interop.yml`](../../.github/workflows/ci-interop.yml)) and nowhere else: HDirac is built from the
submodule `submodules/HDirac` in that job, nothing of it is in an image or the page's bundle, and the page
reads only the JSON below. [`docs/keyrate.md`](../../docs/keyrate.md) section 10.15 gives the results; the
checklist rows are 4.4l.47 to 4.4l.49. The same job holds HDirac to a second implementation (last section;
keyrate.md section 10.16, row 4.4l.64).

| File | What it is |
|---|---|
| `hdirac_parallel.py` | The binary HDirac's regression script is given: it runs each β point the script asks for by HDirac processes of its own, on their own seeds, and adds their counts as AFF3CT's `Monitor_BFER` does |
| `hdirac_points.py` | Writes `services/webui-frontend/src/lib/sim/cvqkdReconciliation.json` from HDirac's reference file and a run of its regression (`--write`), and holds the JSON to the submodule and every point of the run, of the JSON and of the reference file to the job's thresholds on the frame counts (`--check`) |
| `requirements.txt` | NumPy, which the regression script imports, pinned with its hash |
| `ir_agrees.py` | Compares HDirac with information-reconciliation 1.0.0: `exact` the matrix, the d = 8 mapping, the log-likelihood ratios and the SNR; `frames` the frames each fails at β = 95 % |
| `ir-requirements.txt` | information-reconciliation (GPL-3.0-or-later, CI only) and NumPy, pinned with their hashes |

## What runs

HDirac's regression script, `ci/test-regression.py`, unmodified, from HDirac's root, with the arguments of
its authors' GitLab CI but one: their `--sensibility 1` is the script's own default, 3, here (below). It
runs its one test case, the code in `ci/test_matrices/input/n204800_r0p09765625_cil_RA_SPPCOM_2.bsparse`
(n = 204,800, k = 20,000, rate 0.0977) through HDirac's Householder O(d²) virtual channel at d = 64 and
its coset decoder (flooding sum-product, at most 500 iterations, in AFF3CT's sequence mode), at β = 1.00
and 0.91, each until 100 frames have failed or 1,000 have run, and holds each frame error rate to the two
rows of the reference file `ci/error_rate_references/LDPC/coset/householder_od2/sequence/n204800_r0p09765625_VC64_flooding_SPA.txt`
it reads, within `--sensibility` standard deviations of the reference's binomial estimate (a fixed 0.01 where
the reference's FER is 0.99 or more; the job decides by thresholds on the counts, below). The file has sixteen rows, β from 1.00 to 0.85 in steps of 0.01; its
authors commented the other fourteen out, and they are not run.

HDirac's documentation says the codes of its examples are those of Çil and Schmalen's
[IR_for_CVQKD](https://github.com/erdemeray/IR_for_CVQKD) repository (GPL-3.0), converted to its
`.bsparse` format, which the job checks for this one (below): the matrix is read here only in CI, and no copy of
it is made.

## Three differences from the authors' run, and why

**The binary is `hdirac_parallel.py`.** HDirac, given the script's sweep, runs both points in one process,
one after the other, single-threaded. On 2026-12-18 that took the second point to one frame on a 5.1 GHz
core: AFF3CT's `Monitor_reduction` refreshes at most every 500 ms (HDirac's `refresh_fcy`), HDirac resets
the module's monitor between points but not the reduction's copy, and a first frame at β = 0.91 that takes
less than that reads the previous point's 100 failed frames and stops. The script then skips the point
(fewer than 50 frames). On a 3.9 GHz core the first frame took longer and the point ran its 1,000. A process
per point cannot carry a count over. And the two points are about 19 minutes on one core of the authors'
machine, by their file's own elapsed times; here each point's 1,000 frames and 100 failed frames are shared
among `$(nproc)` processes, each on its own seed (HDirac seeds from `time(NULL)`, so the processes start a
second apart, and their seeds must differ), and their counts are added. For a point that fails every frame,
or none, that is the same number of frames as one process runs.

**The band is 3 standard deviations, the script's default.** The reference row at β = 0.91 has no failed
frame in 1,000, which HDirac prints as FER 1/FRA = 1.00e-03; one standard deviation of that is 9.995e-04, so
the authors' `--sensibility 1` passes 0 or 1 failed frame and fails 2. The first run here had 2 (each a frame
with about 140 bit errors), and of 8,000 more frames at β = 0.91, 5 failed (6.3e-04): two or more in 1,000
come in about 13 % of runs. At 3 standard deviations 3 failed frames pass and 4 fail (0.4 % of runs). The
script's verdict at 3 is printed; the job does not decide by it.

**The job decides by a threshold on each point's frame counts.** The script takes each FER from the three
digits HDirac prints. At β = 1.00, where the reference's FER is 1 and the band a fixed 0.01, one decoded frame in
101 is printed 9.90e-01, and 1 − 0.99 is 0.010000000000000009 in double precision: the script fails the point,
though 100 of 101 is within 0.01 of 1. HDirac decodes about one frame in 440 there (3 of 1,325 here and in the
reference), so the script's own verdict fails about one run in five that way, and the run the page shows is one of
them; by its band, at the rates below, about 2.5 % of runs would fail with nothing changed. The job prints the
script's verdict and requires that it read both points, and `hdirac_points.py --check` decides by thresholds that a
run with nothing changed crosses with a chance of at most 1e-04, half of it at each point, at the rates measured for
them (`MEASURED`): at β = 0.91, 5 of 8,000 frames failed, and X, the failed frames of the point's 1,000, is
Binomial(1000, 5/8000): 6 or more fail it (P(X ≥ 6) = 4.80e-05); at β = 1.00, 2 of 1,024 frames decoded, and D,
the frames decoded before the 100th failure, is NegativeBinomial(100, 2/1024): 5 or more fail it (P(D ≥ 5) =
2.23e-06). A run with nothing changed fails the job with a chance of 5.02e-05 (docs/keyrate.md section 10.15 gives
the formulas, and the chances at the rates' upper 95 % bounds).

## Running it

In an `ubuntu:24.04` container (the build writes into the submodule's tree, so not on a checkout you keep
clean), from the repository's root. `.gitmodules` sets `update = none` for HDirac, so that no recursive
`git submodule update` fetches it: check it out with `--checkout`, and what it is built from as the job's step
"Check out what HDirac is built from" does:

```sh
git submodule update --init --checkout --depth 1 submodules/HDirac
git -C submodules/HDirac submodule update --init --depth 1 lib/eigen lib/aff3ct
git -C submodules/HDirac/lib/aff3ct submodule update --init --depth 1 lib/MIPP lib/cli lib/date lib/streampu
git -C submodules/HDirac/lib/aff3ct/lib/cli submodule update --init --depth 1 lib/rang
git -C submodules/HDirac/lib/aff3ct/lib/streampu submodule update --init --depth 1 lib/cpptrace lib/json lib/rang
cd submodules/HDirac
CC=gcc CXX=g++ CFLAGS="-Wall -funroll-loops -m64 -mavx2 -mfma" \
  LFLAGS="-static -static-libgcc -static-libstdc++ -Wl,--whole-archive -lrt -lpthread -Wl,--no-whole-archive" \
  CMAKE_OPT="-DSPU_TESTS=OFF -DSPU_COMPILE_STATIC_LIB=ON -DSPU_COMPILE_SHARED_LIB=ON -DSPU_STACKTRACE=ON -DSPU_OVERRIDE_VERSION=v0.0.0 -DAFF3CT_OVERRIDE_VERSION=v4.2.1" \
  NAME=build_linux_gcc_x64_avx2 THREADS=$(nproc) ./ci/build-linux-macos.sh
mkdir -p /tmp/shim
printf '#!/bin/sh\nexec python3 -I %s/tools/cvqkd-reconciliation/hdirac_parallel.py --hdirac %s/build_linux_gcc_x64_avx2/bin/HDirac --keep /tmp/processes --jobs %s -- "$@"\n' \
  "$(git rev-parse --show-superproject-working-tree)" "$PWD" "$(nproc)" > /tmp/shim/HDirac && chmod +x /tmp/shim/HDirac
python3 -I ci/test-regression.py --refs-path ci/error_rate_references/LDPC/coset/householder_od2/sequence \
  --results-path /tmp/results --build-path /tmp/shim --binary-path HDirac --sensibility 3 --weak-rate 0.9 --verbose 1 \
  || echo "the script's own verdict is FAILED: hdirac_points.py --check decides"
cd ../..
python3 -I tools/cvqkd-reconciliation/hdirac_points.py --hdirac submodules/HDirac --results /tmp/results \
  --sensibility 3 --weak-rate 0.9 --check services/webui-frontend/src/lib/sim/cvqkdReconciliation.json
```

`--write` instead of `--check`, with `--date`, `--by`, `--verdict` and `--processes`, writes the JSON from
such a run. `tests/test_cvqkd_reconciliation.py` holds the JSON's pins, sweep and counts without a build, and
its reference rows to the submodule where it is checked out.

## A second implementation: information-reconciliation 1.0.0

Çil and Schmalen's [IR_for_CVQKD](https://github.com/erdemeray/IR_for_CVQKD), from PyPI, shares no code with HDirac
and has the same matrix, so the two can be compared at d = 8, the largest dimension it has; HDirac's d = 64, which
the page's table shows, it cannot check. It is GPL-3.0-or-later: CI installs it in an environment of its own, and
nothing of it is copied here. With HDirac built as above, from the repository's root:

```sh
python3 -m venv /tmp/ir-venv
/tmp/ir-venv/bin/pip install --require-hashes --only-binary=:all: -r tools/cvqkd-reconciliation/ir-requirements.txt
g++ -O2 -shared -fPIC -I submodules/HDirac/include submodules/HDirac/src/Tools/Helper.cpp -o /tmp/libhdirac-helper.so
/tmp/ir-venv/bin/python -I tools/cvqkd-reconciliation/ir_agrees.py exact --hdirac submodules/HDirac --helper /tmp/libhdirac-helper.so
python3 -I tools/cvqkd-reconciliation/hdirac_parallel.py --hdirac submodules/HDirac/build_linux_gcc_x64_avx2/bin/HDirac \
  --keep /tmp/octonion-processes --jobs "$(nproc)" -- \
  --file submodules/HDirac/ci/test_matrices/input/n204800_r0p09765625_cil_RA_SPPCOM_2.bsparse \
  --channel octonion --decoder coset --mode sequence --d 8 --beta-max 0.95 --beta-min 0.94 --beta-step 0.05 \
  --max-error-frame 120 --max-frame 120 > /tmp/octonion.txt
/tmp/ir-venv/bin/python -I tools/cvqkd-reconciliation/ir_agrees.py frames --hdirac-run /tmp/octonion.txt
```

`exact` must agree to the last digits of double precision (single for the SNR). `frames` has 120 frames of each at
β = 95 % and fails when the counts of failed frames are 31 or more apart, which two equal rates reach with a chance
of at most 7.56e-05, whatever the rate. `--plant edge`, `--plant octonion` and `--plant iterations` each make an error
that must be found.
