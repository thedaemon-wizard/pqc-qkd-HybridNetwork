# /physics's copies of TNO's key rate

`/physics` shows, beside its closed-form Lo-Ma rate, the asymptotic decoy-state BB84 rate of TNO-Quantum's
[`tno-qkd-key-rate`](https://github.com/TNO-Quantum/communication.qkd_key_rate) v2.0.5 (Apache-2.0, the
`submodules/tno-qkd-key-rate` this repository's `tno` backend runs), computed in the browser from a copy of it. TNO's
rate takes a few milliseconds a point in Python and three linear programs; a copy takes microseconds in JavaScript and
is two files the page fetches from its own origin when the reader asks, checking their SHA-256 first. There is one copy
for each pair of decoys below; the page uses the one made for the decoys it is set to, and computes nothing at others.

## The copies

| Copy | Decoys | Dark counts per second | Spline (TNO's values) | 95th percentile of the error | No-key call right | Chrome |
|---|---|---|---|---|---|---|
| `v3b` | 0.1 and 0.01 | 1 to 1e4 | 121 × 21 × 11 × 11 (307,461), 2.46 MB | 0.084 % | 99.68 % | 7.75 µs |
| `v4b` | 0.1 and 0 (the shipped configuration's) | 1.01 to 1e4 | 121 × 41 × 11 × 11 (600,281), 4.80 MB | 0.048 % | 99.90 % | 7.81 µs |

Both copy `BB84AsymptoticKeyRateEstimate(detector, number_of_decoy=2).compute_rate(mu=[mu, decoy1, decoy2], attenuation)`
with the detector of `config/qkd_params.yaml`, over attenuation 0 to 60 dB, detector efficiency 0.05 to 0.9,
misalignment e_d 0.001 to 0.05 and signal intensity μ 0.3 to 0.95, and the dark counts above. Each is:

- a cubic tensor-product B-spline (not-a-knot) of G = R / Q_μ over (log10 T, log10 p_dc, e_d, μ), where
  T = η 10^(-A/10) is the transmittance, p_dc the dark-count probability per detection window (the rate over 1e7, the
  configured detection frequency) and Q_μ = 1 - (1 - p_dc)² exp(-μ T) TNO's gain of the signal. TNO's rate depends on
  attenuation and efficiency only through T: the build checks this on 20 pairs before computing anything;
- a network (scikit-learn `MLPClassifier`, inputs log10 T, log10 p_dc, e_d, μ and log10(μT/p_dc), hidden layers of 64
  and 64, ReLU) giving the probability that there is no key (TNO's rate at or below 1e-12, usually negative), its
  threshold, 0.5, set on the validation sets so that none with a rate of 1e-6 or more is called no key.

They are models of TNO's model: asymptotic, no finite-key effects, the intensities not optimised, and not a measured
rate. Outside a copy's box the page computes nothing rather than extrapolate.

`v4b` starts at 1.01 dark counts a second because TNO's linear program, solved by SciPy's `linprog` (HiGHS) at its
default tolerance, reports the vacuum-decoy problem infeasible at exactly 1 count a second (a dark-count probability of
1e-7): at 1.0 and 1.000000001 every one of 2,000 failing points failed, from 1.0000001 none did, and with HiGHS's
feasibility tolerances at 1e-10 instead of 1e-7 even 1.0 solves, equal to the nudged value to 7 digits
([TNO-Quantum/communication.qkd_key_rate#10](https://github.com/TNO-Quantum/communication.qkd_key_rate/issues/10)).
A first attempt, `v4`, with the box from 1 a second, stopped on it before choosing anything; its configuration is kept
as it ran.

## How a copy is made and judged

`build_tno_spline.py` runs in three steps, each from a configuration in `configs/` (decoys, dark counts, the grid,
the candidate splines and no-key rules, the seeds of every set, the size cap, the criteria):

1. `tno CONFIG OUT [PROCESSES]`, inside the `bb84-kme` image, which carries TNO: the gates (TNO's version, the
   testbed's pinned rates, the transmittance claim), then TNO's rate on the grid and on the training, validation and
   test sets. With 12 processes, about 20 minutes for a 2,187,801-node grid.
2. `select CONFIG DATA OUT [--torch-python PYTHON]`, with NumPy, SciPy, scikit-learn and threadpoolctl (the testbed's
   `.venv`): every candidate fitted, chosen on the validation sets only, and `selection.json` and the page's two files
   written before the test set is read. The GPU candidate (C3, `train_classifier_torch.py`, a 5-128-128-128-1 network,
   deterministic) needs a Python with PyTorch and CUDA.
3. `judge CONFIG DATA OUT`: the one look at the test set. It bundles the page's evaluator (`src/lib/sim/tnoSpline.ts`)
   with esbuild (`judge/`), runs it in headless Chrome (the testbed's DevTools driver, the files fetched from a
   127.0.0.1 page) and in Node, judges the criteria on its output, and writes `result.json` and `test-5000.f64`.

The criteria, the same for both copies, fixed before each test set was computed: over the test points with a rate of
1e-6 or more, the relative error's 95th percentile at most 1 % and its median at most 0.2 %; the no-key call right for
at least 99 % of the points and wrong for none of those; in Chrome and in Node at least 100 times faster than TNO; and
the evaluator within 1e-12 of SciPy's values from the same files.

| | `v3b` | `v4b` |
|---|---|---|
| Candidates | 2 splines (B1, B2), 2 rules (C1, C2) | 8 splines (B1 to B8, up to 6 MB), 3 rules (C1, C2, C3 on the GPU) |
| Chosen on validation | B2 + C2 | B3 + C2 (validation 95th percentile 0.076 %; C3 99.73 % against C2's 99.85 %) |
| Test points (with a rate ≥ 1e-6) | 5,000 (2,455) | 5,000 (2,487) |
| Error: 95th percentile, median, largest | 0.084 %, 0.0028 %, 2.0 % | 0.048 %, 0.0010 %, 0.75 % |
| No-key call right; rate ≥ 1e-6 called no key | 99.68 %; 0 | 99.90 %; 0 |
| A point in Chrome 157, Node 22 (against TNO) | 7.75 µs (446 ×), 5.9 µs (584 ×) | 7.81 µs (442 ×), 6.1 µs (565 ×) |
| Evaluator against SciPy | 7.7e-13 | 8.3e-13 |

Run again from the start, step 1 for `v3b` gave every one of TNO's values bit for bit and steps 2 and 3 the files byte
for byte; the configurable tool, with `configs/v3b.json`, still does. On another machine TNO's linear programs and the
networks' training can differ in the last bits; `tests/test_tno_spline_matches_tno.py` holds what must stay the same.

## The reader's re-check

The page offers, for a loaded copy, to run its judged test set again in the reader's browser: it fetches the copy's
`test-5000.f64` (checked by SHA-256), and `src/lib/sim/tnoRecheck.ts`, in a Web Worker, recomputes the figures above
with the page's own evaluator and the largest difference from SciPy's values, beside the judged ones. The figures that
depend only on the arithmetic come out as judged; the time is the reader's machine's.

## Files

| File | Bytes | SHA-256 |
|---|---|---|
| `v3b/header.json` | 102,196 | `1ef1f08e5d0f4d16e5308bcef8104e3a7b6b6579a1d623fc634e08ff560fcc9a` |
| `v3b/coef.f64` | 2,459,688 | `cb0735e9a1ee4b3f2e99cef825ce017d32027cae37e174ae7e5c90d5bc29dc86` |
| `v3b/test-5000.f64` | 320,000 | `7075f0c0afc3389a0093bae921a3b8190d84f51c82e3ccc7aa301ceed9130712` |
| `v4b/header.json` | 102,938 | `bad85e7bc40200c56584217f2f00ec66a09dd615ffede09bc451383b1bf23b47` |
| `v4b/coef.f64` | 4,802,248 | `e647f775c910baadb63b487bf8774fabbc4e74691ca8a32c9f58c35563dd599d` |
| `v4b/test-5000.f64` | 320,000 | `80968e624bc97c5ddd9e8debf3abef101f774a220b5b65a9111b469287bd4c31` |

in `services/webui-frontend/src/lib/sim/tno-spline/`. They are values computed with TNO's program, not part of it;
TNO's licence and notice are in [`docs/THIRD_PARTY_NOTICES.md`](../../docs/THIRD_PARTY_NOTICES.md).
