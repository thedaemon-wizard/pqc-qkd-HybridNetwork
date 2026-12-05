# /physics's copy of TNO's key rate

`/physics` shows, beside its closed-form Lo-Ma rate, the asymptotic decoy-state BB84 rate of TNO-Quantum's
[`tno-qkd-key-rate`](https://github.com/TNO-Quantum/communication.qkd_key_rate) v2.0.5 (Apache-2.0, the
`submodules/tno-qkd-key-rate` this repository's `tno` backend runs), computed in the browser from a copy of it. TNO's
rate takes a few milliseconds a point in Python and three linear programs; the copy takes microseconds in JavaScript
and is two files the page fetches from its own origin when the reader asks, checking their SHA-256 first.

`build_tno_spline.py` makes the files: its docstring says what is copied, and how to run its two steps (TNO's rates
inside the `bb84-kme` image, then the fit with NumPy, SciPy and scikit-learn). Run again from the start on
2026-12-05, on the machine and in the image the files were made with, step 1 gave every one of TNO's values bit for
bit (10.5 minutes with 8 processes) and step 2 then wrote the three files below byte for byte.

## What the copy is

`BB84AsymptoticKeyRateEstimate(detector, number_of_decoy=2).compute_rate(mu=[mu, 0.1, 0.01], attenuation)` with the
detector of `config/qkd_params.yaml`, over attenuation 0 to 60 dB, detector efficiency 0.05 to 0.9, dark counts 1 to
1e4 per second, misalignment e_d 0.001 to 0.05 and signal intensity μ 0.3 to 0.95, decoys fixed at 0.1 and 0.01.

- A cubic tensor-product B-spline (not-a-knot) of G = R / Q_μ over (log10 T, log10 p_dc, e_d, μ), where
  T = η 10^(-A/10) is the transmittance, p_dc the dark-count probability per detection window (the rate over 1e7, the
  configured detection frequency) and Q_μ = 1 - (1 - p_dc)² exp(-μ T) TNO's gain of the signal. TNO's rate depends on
  attenuation and efficiency only through T: the build checks this on 20 pairs with equal T before computing anything.
  The grid is 121 × 21 × 11 × 11 nodes, 307,461 of TNO's values; the coefficients are 2,459,688 bytes of float64.
- A network (scikit-learn `MLPClassifier`, inputs log10 T, log10 p_dc, e_d, μ and log10(μT/p_dc), hidden layers of 64
  and 64, ReLU) giving the probability that there is no key (TNO returns a rate at or below 1e-12 there, usually
  negative), trained on 40,000 Latin-hypercube points and 12,000 points just inside the edge of the keyed region. Its
  threshold, 0.5, was set on 5,200 validation points so that none with a rate of 1e-6 or more is called no key.

It is a model of TNO's model: asymptotic, no finite-key effects, the intensities not optimised, and not a measured
rate. Outside the box above, or at other decoys, the page computes nothing rather than extrapolate.

## How it was judged

Before the test set was computed, the criteria were fixed and the spline (of two sizes that fit a page) and the
classifier (of two: a threshold on the spline's rate, and the network) were chosen on validation sets only. The
test set, 5,000 Latin-hypercube points of TNO's rate, was then looked at once, through the page's own evaluator
(`services/webui-frontend/src/lib/sim/tnoSpline.ts`) in headless Chrome 157 and in Node 22, on 2026-12-05:

| Criterion | Required | Measured |
|---|---|---|
| Relative error, 95th percentile, over the 2,455 points with a rate of 1e-6 or more | ≤ 1 % | 0.084 % |
| Relative error, median, same points | ≤ 0.2 % | 0.0028 % |
| No-key call right, all 5,000 points | ≥ 99 % | 99.68 % |
| Points with a rate of 1e-6 or more called no key | 0 | 0 |
| Speed against TNO's 3.46 ms a point (one process), Chrome and Node | ≥ 100 × | 446 × (7.75 µs), 584 × (5.9 µs) |
| The evaluator against SciPy from the same files, rate and probability | ≤ 1e-12 relative | 7.7e-13 (Chrome), 4.4e-13 (Node) |

The largest error over those points is 2.0 %. Over the 2,530 points with a rate of 1e-10 or more, the 95th percentile
is 0.100 % and the largest error 8.7 %.

`src/lib/sim/tnoSpline.test.ts` repeats the last row on whatever CPU runs it (the CI runner is another one) for all
5,000 points, `test-5000.f64` holding each point's inputs, TNO's rate, SciPy's rate and the network's probability,
and recomputes the first four rows from the evaluator's output. `tests/test_tno_spline_matches_tno.py` holds the files
to TNO itself inside the image (checklist rows 1.31 and 4.4d.6).

## Files

| File | Bytes | SHA-256 |
|---|---|---|
| `header.json` | 102,196 | `1ef1f08e5d0f4d16e5308bcef8104e3a7b6b6579a1d623fc634e08ff560fcc9a` |
| `coef.f64` | 2,459,688 | `cb0735e9a1ee4b3f2e99cef825ce017d32027cae37e174ae7e5c90d5bc29dc86` |
| `test-5000.f64` (tests only, not shipped) | 320,000 | `7075f0c0afc3389a0093bae921a3b8190d84f51c82e3ccc7aa301ceed9130712` |

They are values computed with TNO's program, not part of it; TNO's licence and notice are in
[`docs/THIRD_PARTY_NOTICES.md`](../../docs/THIRD_PARTY_NOTICES.md).
