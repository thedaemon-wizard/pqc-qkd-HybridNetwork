# CV-QKD checks against other open-source packages

`/cv-qkd`'s formulas, estimators and moments, held to three packages that were written
without knowledge of this repository. The checks run in the CI job `cvqkd-oss`
([`.github/workflows/ci-interop.yml`](../../.github/workflows/ci-interop.yml)) and nowhere else: nothing
here is installed in an image, bundled into the page or read by the running stack, and the
KME's `cvqkd` backend is not changed by any of it.
[`docs/keyrate.md`](../../docs/keyrate.md) section 10.8 gives the results; the checklist
rows are 4.4l.13 to 4.4l.16.

| Package | Version | Licence | What it is held to |
|---|---|---|---|
| [qosst-skr](https://github.com/qosst/qosst-skr) | 0.10.0 | GPL-3.0-or-later | `gg02Terms`: the asymptotic rate with a trusted receiver, both detections |
| [qosst-sim](https://github.com/qosst/qosst-sim) | 0.10.0 | GPL-3.0-or-later | The run's linear model and estimators, heterodyne; its own asymptotic rate |
| [Piquasso](https://github.com/Budapest-Quantum-Computing-Group/piquasso) | 8.1.0 | Apache-2.0 | The state of one symbol: moments, Wigner function, the rate from the covariance matrix, samples |

QOSST is GPL. It is installed from PyPI into the job's own virtual environment, with its
hashes, and no file of it is copied here: the checkers are this repository's code and call
its public classes.

## Files

| File | What it is |
|---|---|
| `grid.json` | The points every comparison is made at, written on 2026-12-13 before the first one was run |
| `lab.py` | Loads the lab's references (`tools/cvqkd_wdm.py`, `tools/cvqkd_run.py`) and the grid; the rule for a point over the tolerance, with the Holevo bound in 50-digit arithmetic |
| `qosst_skr_agrees.py` | qosst-skr's three calculators against the rate |
| `qosst_sim_agrees.py` | qosst-sim's channel, detectors, `snr()` and asymptotic calculator against the run |
| `piquasso_agrees.py` | Piquasso's Gaussian simulator against the model of a symbol |
| `change_one_value.py` | A control: changes one value of the page's export, which a checker must then find |
| `qosst-requirements.txt`, `piquasso-requirements.txt`, `piquasso-build-requirements.txt` | The packages, pinned with their hashes |
| `reported_data.py` | Writes the rows the page reports from two published data sets (below) |

The page's own TypeScript is part of every comparison:
`services/webui-frontend/src/lib/sim/cvqkdOssExport.test.ts` writes what `gg02Terms`,
`linearModel` and `wignerSurface` compute on the grid, and each checker takes that file
with `--page-export`.

## Running them

Each checker's docstring says what it compares, the thresholds, and what was found and is
pinned. On CPython 3.12 (QOSST asks for a Python below 3.13):

```sh
cd services/webui-frontend
CVQKD_OSS_EXPORT=/tmp/cvqkd-oss/page.json npx vitest run src/lib/sim/cvqkdOssExport.test.ts
cd ../..

python3.12 -m venv /tmp/qosst-venv
/tmp/qosst-venv/bin/pip install --require-hashes --only-binary=:all: --no-deps -r tools/cvqkd-oss/qosst-requirements.txt
/tmp/qosst-venv/bin/python -I tools/cvqkd-oss/qosst_skr_agrees.py --page-export /tmp/cvqkd-oss/page.json
/tmp/qosst-venv/bin/python -I tools/cvqkd-oss/qosst_sim_agrees.py --page-export /tmp/cvqkd-oss/page.json

python3.12 -m venv /tmp/piquasso-venv
/tmp/piquasso-venv/bin/pip install --require-hashes --only-binary=:all: -r tools/cvqkd-oss/piquasso-build-requirements.txt
/tmp/piquasso-venv/bin/pip install --require-hashes --no-build-isolation -r tools/cvqkd-oss/piquasso-requirements.txt
/tmp/piquasso-venv/bin/python -I tools/cvqkd-oss/piquasso_agrees.py --page-export /tmp/cvqkd-oss/page.json
```

`tests/test_cvqkd_oss_packages.py` runs the same checkers as tests, with
`CVQKD_OSS_QOSST_PYTHON` and `CVQKD_OSS_PIQUASSO_PYTHON` naming the two interpreters; it
skips where neither is set and the packages are not installed, and fails instead in the
job, which sets `CVQKD_OSS_REQUIRED`. `tests/test_cvqkd_oss_checks.py` needs no package
and runs with the rest of `tests/`.

## What was written down first, and what changed after

The grid, the links, the seeds' base and every tolerance were written down on 2026-12-13
before a number of the lab's was put beside a number of a package's: 1e-9 bit for the
closed forms, 1e-12 for Piquasso's moments, 1e-8 bit for the rate from its covariance
matrices, 4 standard errors for everything drawn. Reading the packages' source had
already shown three of the differences now pinned, and they were written down as
expected: qosst-skr's untrusted bound without square roots, qosst-sim's `nu = 1`, and
Piquasso's general-dyne samples with twice their covariance. What changed after the first
run:

- **The rule for a point over the tolerance.** qosst-skr and the lab differed by up to
  1.5e-7 bit at T = 1 and xi = 0, and qosst-sim by 3.7e-9 bit at 26 points. The tolerance
  was kept; `lab.py` now judges such a point by 50-digit arithmetic, and its three limits
  (1e-10 for the lab against the 50-digit value, 1e-8 for a package's rounding, 2e-7 for the
  lab at the pure state) were set then, from what was measured.
- **The lab's bound at the pure state** (2026-12-14). The 1.5e-7 was the lab's own: at
  T = 1 and xi = 0 it took the square root of what rounding left of C^2 - 4D = 0 and was
  up to 1.52e-7 bit below the exact 0, at 62 points for heterodyne detection. Near a double
  root the lab now takes that pair from the difference of its eigenvalues
  (`docs/keyrate.md` section 10.1) and is 0 there exactly, and the third limit, the rule's
  exception for it, was taken out: a lab off the 50-digit value there is a disagreement.
- **The links' seeds.** One seed for all four links gave each the same standardised
  deviations (the slope 2.1 standard errors low in every one), so each link has its own
  seed; the thresholds are unchanged.
- **Piquasso's shots.** 200,000 shots for one symbol became 20,000 for each of six states
  and both detections: Piquasso makes a state for every shot, 0.15 ms each.
- **Piquasso's channel.** The channel was to be given both as an `Attenuator` and as a
  `DeterministicGaussianChannel`; the second is refused by Piquasso's validation, so it is
  applied unvalidated, and the refusal is pinned.

## Conventions, in one place

All three packages and the lab use shot-noise units for variances, with the vacuum's
variance 1, except where noted.

| | The lab | qosst-skr | qosst-sim | Piquasso |
|---|---|---|---|---|
| Modulation variance | `v_a`, SNU | `Va`, the same | `va`, the same; its symbols are amplitudes with a mean photon number of `va / 2` | A symbol `(x_A, p_A)` is the amplitude `(x_A + i p_A) / 2` |
| Excess noise | At the channel's input | The same | The same | Given to the channel as a thermal excitation of `T xi / (2 (1 - T))` |
| Electronic noise | Per homodyne arm | The same | The same, in its samples and its I(A:B); left out of its Holevo bound | A thermal excitation of the receiver's attenuator |
| I(A:B) | Without the reconciliation efficiency | Multiplied by it | `log2(1 + snr())` | From its covariance matrix |
| A rate without key | Negative | 0 | Negative | (none) |
| Covariance matrix | The covariance, vacuum 1 | (none) | `V`, `W`, `Z` of the two-mode state, vacuum 1 | Twice the covariance, `hbar` for the vacuum: at `hbar = 2` half of it is the lab's, and its means are the lab's |

## The two data sets

`reported_data.py` writes
`services/webui-frontend/src/lib/sim/cvqkdReportedData.json`, the few numbers `/cv-qkd`
shows from two data sets published under CC BY 4.0: the raw data of Fig. 3 of Jain *et al.*
(2022), [doi:10.11583/DTU.20198891.v1](https://doi.org/10.11583/DTU.20198891.v1), and the
data summary of Hajomer *et al.*'s chip-based system (2025),
[doi:10.5281/zenodo.19698433](https://doi.org/10.5281/zenodo.19698433). The published
files are not in this repository. To write the JSON again, download each record into a
directory of its own and give the script both; it checks each file's SHA-256 and parses
every field as a number, or refuses the file. Its docstring says which columns are taken
and which are not, and why.
