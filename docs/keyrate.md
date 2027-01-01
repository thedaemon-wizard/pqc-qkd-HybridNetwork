# Decoy-state BB84 key rate

The model every simulation page and backend in this project rests on, written
out once. It previously existed only as code in three places, with no
derivation and nothing pinning it to a published value.

Implementations:

| Where | File |
|---|---|
| Backend reference | [`services/bb84-kme/app/backends/_skr.py`](../services/bb84-kme/app/backends/_skr.py) |
| Browser port | [`services/webui-frontend/src/lib/sim/keyrate.ts`](../services/webui-frontend/src/lib/sim/keyrate.ts) |
| Offline table builder | [`tools/precompute_keyrate_table_fallback.py`](../tools/precompute_keyrate_table_fallback.py) |

`tests/test_keyrate_golden_vector.py` pins the model to the published values in
§6, and `tests/test_keyrate_ports_agree.py` checks the browser port still
matches the backend. Both run in CI.

**Math delimiters.** Inline math in this repository's Markdown is written
``$`x`$``, never bare `$x$`. GitHub renders both, but the bare form leaves
LaTeX exposed to the Markdown parser first: an expression containing two
underscores -- ``$\varepsilon_{\text{sec}} = 21\varepsilon$`` is one of many
here -- can be consumed as emphasis before the math renderer ever sees it. The
backtick form is a code span, so it cannot be. This file mixed the two (64
bare against 23 backticked, and `references.md` used both in a single table
row) until 2026-08-29. `tests/test_math_delimiters_are_uniform.py` keeps it
uniform. Display math stays in ```` ```math ```` fences and is unaffected.

---

## 1. Notation

| Symbol | Meaning | Config key |
|---|---|---|
| $`\alpha`$ | Fibre attenuation (dB/km) | `physical.fiber_attenuation_db_per_km` |
| $`L`$ | Link length (km) | `physical.link_length_km` |
| $`\eta_d`$ | Detector efficiency | `physical.detector_efficiency` |
| $`\eta`$ | Total transmittance | derived |
| $`Y_0`$ | Dark-count yield (per pulse) | derived from `physical.dark_count_rate_hz` |
| $`e_d`$ | Detector misalignment error | `physical.misalignment_error_ed` |
| $`e_0`$ | Error rate of background counts, $`=\tfrac12`$ | fixed by theory |
| $`\mu`$ | Signal intensity (mean photon number) | `source.intensity_signal_mu` |
| $`\nu_1,\nu_2`$ | Decoy intensities | `source.intensity_decoy_1_nu1`, `..._2_nu2` |
| $`f_{\mathrm{EC}}`$ | Error-correction efficiency | `protocol.ec_efficiency_f` |
| $`q`$ | Sifting factor in the ASYMPTOTIC rate, $`=\tfrac12`$ for symmetric BB84 | hard-coded `0.5` |
| $`q_x`$ | Probability of choosing the KEY basis, in the finite-key analysis. **Not the same quantity as $`q`$** -- the sifted fraction is $`q_x^2`$. Both readings coincide at the shipped `0.5`, which is why one field served both; they differ by 106x at 0.9. | `source.basis_bias_pz` |
| $`p_{\mu}, p_{\nu_1}, p_{\nu_2}`$ | Intensity-choice probabilities. Load-bearing: $`\tau_n = \sum_k p_k e^{-k} k^n / n!`$ and the Hoeffding deviation is divided by $`p_k`$. Must sum to 1. | `source.prob_signal_mu`, `source.prob_decoy_1_nu1`, `source.prob_decoy_2_nu2` |
| $`\varepsilon_{\text{sec}}`$ | Secrecy parameter. Composed from seven terms; all equal gives $`\varepsilon_{\text{sec}} = 21\varepsilon`$. | `protocol.security_epsilon` |
| $`\varepsilon_{\text{cor}}`$ | Correctness parameter -- the error-verification hash collision probability. A distinct quantity, previously absent entirely. | `protocol.correctness_epsilon` |

---

## 2. Channel model

Transmittance combines fibre loss with detector efficiency (Ma *et al.* 2005, Eq. 5):

```math
\eta \;=\; 10^{-\alpha L / 10}\,\eta_d
```

The dark-count yield is the dark-count rate normalised by the pulse rate:

```math
Y_0 \;=\; \frac{R_{\mathrm{dark}}}{R_{\mathrm{pulse}}}
```

For a weak coherent source, the **gain** — the probability that a pulse of
intensity $`\mu`$ produces a detection — is (Eq. 10):

```math
Q_\mu \;=\; Y_0 + 1 - e^{-\eta\mu}
```

and the **quantum bit error rate** is (Eq. 11):

```math
E_\mu \;=\; \frac{e_0 Y_0 + e_d\left(1 - e^{-\eta\mu}\right)}{Q_\mu}
\qquad e_0 = \tfrac12
```

Background counts are random, hence $`e_0 = 1/2`$: half of them land in the wrong
detector.

`/bb84`'s Monte-Carlo samples this channel in all four of its engines (the Web
Worker, the WASM kernel and the WebGPU and WebGL2 shaders): one uniform draw
per pulse below $`1 - e^{-\eta\mu}`$ is a signal click, carrying Alice's bit
with misalignment $`e_d`$, and one in $`[1 - e^{-\eta\mu}, Q_\mu)`$ a background
click with a random bit, so its expected gain and QBER are $`Q_\mu`$ and
$`E_\mu`$ above. Every pulse there is a signal pulse: it sends no decoys and
estimates nothing. Until 2026-12-12 those engines clicked with $`\eta + Y_0`$,
without $`\mu`$, and gave a background click Alice's bit (checklist row 4.6.29).

> **Note on the approximation.** These use the standard $`Y_i \simeq Y_0 + \eta_i`$
> with $`\eta_i = 1-(1-\eta)^i`$. Carrying the exact $`Y_i = Y_0 + \eta_i - Y_0\eta_i`$
> through the sum gives $`Q_\mu^{\text{exact}} = 1-(1-Y_0)e^{-\eta\mu}`$, which
> differs by $`\mathcal{O}(Y_0)`$ — negligible for $`Y_0 \lesssim 10^{-5}`$, but the
> reason two code paths should not be compared for exact equality.

---

## 3. Asymptotic secret-key rate (GLLP)

With the single-photon contribution separated out
(Gottesman–Lo–Lütkenhaus–Preskill; Lo–Ma–Chen 2005):

```math
R \;\geq\; q\left\{-Q_\mu f_{\mathrm{EC}}\,h_2(E_\mu) \;+\; Q_1\left[1 - h_2(e_1)\right]\right\}
```

where $`h_2`$ is the binary entropy

```math
h_2(x) \;=\; -x\log_2 x - (1-x)\log_2(1-x)
```

Reading the two terms: the first is what error correction *costs* — it leaks
$`f_{\mathrm{EC}}h_2(E_\mu)`$ bits per sifted bit. The second is what the
single-photon pulses *earn*, after privacy amplification removes $`h_2(e_1)`$ bits
to account for what an eavesdropper could know. Multi-photon pulses contribute
nothing: they are assumed fully compromised (the photon-number-splitting attack).

### 3.1 Beside a commercial system's published measurements

Horgan *et al.* published the key rate and the QBER of a commercial decoy-state BB84 system, a
Toshiba production unit, with an attenuator swept from 6 to 30 dB in place of the fibre (Zenodo
21792844, CC BY 4.0). In a preprint, arXiv:2611.26925v1, three of them fit this asymptotic rate
to its key rate, times a factor for the detectors' dead time, $`1/(1 + \eta/\eta_s)`$ for a channel
transmittance $`\eta`$ (their Eqs. (13) and (14)). They set $`\mu = 0.5`$, $`e_d = 2\,\%`$ and
$`f_{\mathrm{EC}} = 1.16`$, and leave three numbers free.
`tests/test_key_rate_against_a_commercial_system.py` makes that fit with this repository's formula
(`bb84_rate` in `tools/protocol_rates.py`):

| | Their fit | Here, on the median at each whole dB |
|---|---|---|
| Key per pulse over $`\eta`$, without noise or dead time | −18.3 dB | −18.3 dB |
| Loss at which dead time halves the count | 4.3 dB | 4.1 dB |
| Loss at which background and signal are equal | 41.4 dB | 41.1 dB |
| Root-mean-square residual | 0.28 dB | 0.22 dB |

What it says about this formula:

- **At low loss it is too high for detectors like these.** Without the dead-time factor the best
  fit gives 1.37 times the measured rate at 6 dB, and a residual of 0.60 dB. Since this comparison
  every decoy-state rate shown in bit/s has the factor (section 3.2).
- **The QBER is close, and too low at high loss.** The fit sees the key rate only. The QBER it
  implies is within 0.2 percentage points of the measured one up to 23 dB and up to 0.5 points
  below it from there to 30 dB, where 5.8 % was measured.

Three free numbers make this a fit and not a prediction: the record does not give the system's
intensities, detector efficiency or block length. Nothing here was measured by this project.

### 3.2 From a rate per pulse to bit/s: the detectors' dead time

After a click a detector is blind for its dead time $`t_d`$ (`detector.dead_time_s`, 45 ns). With
two detectors that share the clicks evenly, the share of the clicks that is registered is

```math
s \;=\; \frac{1}{1 + \tfrac{1}{2}\,f\,t_d \sum_k p_k Q_k}
```

where $`f`$ is the pulse rate and $`p_k`$, $`Q_k`$ are the probability and the gain of each
intensity (Horgan *et al.*, Eq. (13)). A rate $`R`$ per pulse becomes $`s f R`$ in bit/s. The
finite-key rate loses a little more: its block $`N`$ is counted in pulses sent, so every count in it
falls by $`s`$ too, and the rate is $`s f R(sN)`$. At the shipped defaults:

| Length | $`s`$ | Finite-key rate without dead time | With it |
|---|---|---|---|
| 10 km | 0.50 | 3.99 Mbit/s | 1.86 Mbit/s |
| 50 km | 0.86 | 470 kbit/s | 388 kbit/s |
| 90 km | 0.97 | 18.1 kbit/s | 16.6 kbit/s |
| no key from | | 98.5 km | 98.1 km |

`dead_time_share` in `_skr.py` and `deadTimeShare` in `keyrate.ts` compute it, for what the KMEs
report, for `/physics` and for the model's rates on `/protocol-lab`. Until 2026-12-28 no rate had it.

An asymptotic rate counts every pulse as a signal, so its share is taken with $`p_\mu = 1`$: 0.42 at
10 km, where the asymptotic rate is 5.19 Mbit/s, 2.8 times the finite-key one. For one day the page
and the TNO comparison used the share of the mixed pulses, 0.50, which gave 6.15 Mbit/s.

`/physics` shows both rates, and its Optimize button searches $`\mu`$ and $`\nu_1`$ for the best
finite-key rate. Until 2026-12-29 it searched the asymptotic one. There a weaker decoy always gives
tighter bounds, because nothing in it counts how few clicks that decoy leaves, so the search ended
at the lower edge of its grid, $`\nu_1 = 0.02`$. For the finite-key rate that is a bad choice:

| Length | Shipped $`\mu = 0.5`$, $`\nu_1 = 0.1`$ | What the old search chose | The best on the grid |
|---|---|---|---|
| 10 km | 1.86 Mbit/s | 0.87 Mbit/s (0.44, 0.02) | 2.01 Mbit/s (0.38, 0.16) |
| 50 km | 388 kbit/s | no key (0.60, 0.02) | 435 kbit/s (0.48, 0.18) |
| 90 km | 16.6 kbit/s | no key (0.68, 0.02) | 37.6 kbit/s (0.48, 0.20) |

The formula is exact when the clicks are independent and the blind time is a whole number of pulses:
the mean time between two registered clicks of a detector is then the mean wait plus the blind time.
A click in one detector while the other is blind also makes successive bits depend on each other;
that is not modelled.

Outside check: Cvitić, Peraković and Bošnjak published a simulation of BB84 links with SeQUeNCe,
event by event (Zenodo 25695147, 27 December 2026; the article is submitted). It uses the same
factor. With their settings (80 MHz, 20 ns, 1 to 100 km) the sifted rates of the event simulation
are 8 % below to 3 % above this repository's gain times $`s`$; without $`s`$ they are up to 24 %
below it. Their $`s`$ stays between 0.83 and 1, so this says nothing about 0.50
(`tests/test_dead_time_against_an_event_simulation.py`).

---

### 3.3 A finite key with one decoy, beside a deployed network

The commercial systems of the Nicosia network (Minder *et al.*, arXiv:2609.24561v1) use one decoy intensity, where
section 5 has two. `src/lib/sim/oneDecoyFinite.ts` has the rate for that: Rusca *et al.*
(arXiv:1801.03443), Eqs. (A16) to (A25) for the length of the key, and (B2) to (B7) for the
detections, dark counts and dead time. It is used for that network on `/protocol-lab` and nowhere else.

It is held to the eight rates of their Table I. They do not print the error-correction efficiency;
all eight lie between perfect correction and $`f_{EC} = 1.16`$:

| $`n_Z`$ | Loss | Their rate | Here, $`f_{EC} = 1.16`$ | Here, $`f_{EC} = 1`$ |
|---|---|---|---|---|
| $`10^7`$ | 26 dB | 243 kHz | 241 | 250 |
| $`10^7`$ | 46 dB | 2627 Hz | 2528 | 2635 |
| $`10^7`$ | 56 dB | 227 Hz | 215 | 229 |
| $`10^7`$ | 64 dB | 11.3 Hz | 8.6 | 12.5 |
| $`10^9`$ | 26 dB | 357 kHz | 353 | 366 |
| $`10^9`$ | 46 dB | 3970 Hz | 3851 | 4009 |
| $`10^9`$ | 56 dB | 356 Hz | 342 | 362 |
| $`10^9`$ | 64 dB | 25.5 Hz | 21.7 | 27.5 |

The Nicosia paper prints every parameter of its own rate model (Table S4), the measured loss of each
quantum channel (Table S3) and, for four links, the measured rate over the model's. With those
parameters, in kbit/s:

| Link | Loss | Measured, 73 days | Model, here | Model, from their ratio | QBER measured | QBER model, here |
|---|---|---|---|---|---|---|
| N4-N3 | 5.1 dB | 3.9 ± 0.4 | 4.03 | | 0.94 % | 1.04 % |
| N2-N1 | 8.5 dB | 3.1 ± 0.5 | 3.51 | | 0.88 % | 1.06 % |
| N6-N5 | 11.6 dB | 3.0 ± 0.6 | 2.93 | 2.80 | 1.19 % | 1.10 % |
| N7-N6 | 13.0 dB | 3.7 ± 0.5 | 2.65 | 2.62 | 1.31 % | 1.12 % |
| N3-N2 | 16.1 dB | 2.4 ± 0.4 | 1.98 | | 1.12 % | 1.19 % |
| N5-N1 | 17.3 dB | 2.0 ± 0.9 | 1.72 | 1.72 | 1.50 % | 1.23 % |
| N2-N4 | 18.6 dB | 1.9 ± 0.4 | 1.45 | | 1.36 % | 1.29 % |
| N1-N7 | 19.2 dB | 1.7 ± 0.3 | 1.33 | 1.39 | 1.30 % | 1.33 % |

The four model rates agree within 5 %; the ratios are printed to two decimals and the rates to one,
which leaves 2 to 3 %. Nothing was fitted here, but one factor was not calculated by anyone: the
supplier's 0.30 for processing and other overheads, the same for all links. Without it every rate
would be 3.3 times higher. The model rate is 0.71 to 1.13 times the measured one.

## 4. Decoy-state estimation

$`Q_1`$ and $`e_1`$ are not directly observable. Decoy states bound them by
transmitting extra intensities $`\nu_1 > \nu_2 \geq 0`$ and comparing the
resulting gains.

**Equation numbers** in this section, in `_skr.py` and in `keyrate.ts` are
those of arXiv:quant-ph/0503005v5 (Ma, Qi, Zhao and Lo, 10 May 2005), the
version that has the bound on $`Y_0`$ below. Until 2026-12-12 they were cited
by v1's numbers (1 March 2005), in which the validity condition is (13), the
$`Y_1`$ bound (18), the $`e_1`$ bound (22) and the Vacuum+Weak $`e_1`$ (33).
v1's (18) has no $`Y_0`$ term at all, bounding $`Y_0`$ by 0; v4 (24 March
2005) added Eq. (18) below and wrote Eq. (21) with it, and v4 and v5 number
these equations alike.

With $`0 \leq \nu_2 < \nu_1`$ and $`\nu_1 + \nu_2 < \mu`$ (Eq. (15)), the
two decoys bound the background yield from below by Eq. (18), from
$`\nu_1\times`$(16) $`-\ \nu_2\times`$(17):

```math
Y_0 \;\geq\; Y_0^{L} \;=\; \max\left\{\frac{\nu_1 Q_{\nu_2}e^{\nu_2} - \nu_2 Q_{\nu_1}e^{\nu_1}}{\nu_1 - \nu_2},\; 0\right\}
```

the single-photon yield by the general two-decoy form, Eq. (21):

```math
Y_1^{L} \;=\; \frac{\mu}{\mu\nu_1 - \mu\nu_2 - \nu_1^{2} + \nu_2^{2}}
\left(Q_{\nu_1}e^{\nu_1} - Q_{\nu_2}e^{\nu_2}
- \frac{\nu_1^{2}-\nu_2^{2}}{\mu^{2}}\left(Q_\mu e^{\mu} - Y_0^{L}\right)\right)
```

and the single-photon error rate above by Eq. (25):

```math
e_1^{U} \;=\; \frac{E_{\nu_1}Q_{\nu_1}e^{\nu_1} - E_{\nu_2}Q_{\nu_2}e^{\nu_2}}{(\nu_1 - \nu_2)\,Y_1^{L}}
```

The single-photon gain follows from $`Y_1^L`$ (Eq. (22)), and the rate is §3's
with these, Eq. (26):

```math
Q_1 \;=\; \mu e^{-\mu} Y_1^{L}
```

$`Y_0`$ enters Eq. (21) with a net plus sign, so its lower bound is the sound
substitution (the second inequality of Eq. (20)). At $`\nu_2 = 0`$ (the shipped
default) the second decoy is the vacuum: it measures $`Q_{\nu_2} = Y_0`$ and
$`E_{\nu_2} = e_0 = \tfrac12`$ (Eq. (33)), Eq. (18) "is tight", and $`Y_1^L`$
and $`e_1^U`$ reduce to the Vacuum+Weak forms, Eqs. (34) and (37), with
denominator $`\mu\nu_1 - \nu_1^2`$ and
$`e_1^U = (E_{\nu_1}Q_{\nu_1}e^{\nu_1} - e_0 Y_0^L)/(Y_1^L\nu_1)`$. This
section showed only those reduced forms until 2026-09-25, while `_skr.py` and
`keyrate.ts` implement the general ones; the code is what
`tests/test_keyrate_ports_agree.py` checks, including cases with
$`\nu_2 > 0`$.

**The configured dark-count yield only models the gains.**
$`Y_0 = \text{dark\_count\_rate\_hz} / \text{pulse\_rate\_hz}`$ produces the
$`Q_k`$ and $`E_k`$ of §2 that the three intensities would show, and the
bounds read those alone (`two_decoy_bounds` in `_skr.py`, `twoDecoyBounds` in
`keyrate.ts`). Until 2026-12-12 Eq. (21) was given the configured $`Y_0`$
where $`Y_0^L`$ belongs -- a number a real run does not have. That changed
nothing at $`\nu_2 = 0`$, where the vacuum decoy measures $`Y_0`$ exactly (the
rate is bit-identical), and at $`\nu_2 > 0`$ it overstated $`Y_1^L`$ by
Eq. (21)'s coefficient on $`Y_0`$ times $`Y_0 - Y_0^L`$. Eq. (18) is, in the
paper's word, crude: the terms it drops, about $`\nu_1\nu_2\eta`$, outweigh
$`Y_0`$ wherever $`\eta \gg Y_0`$, so on the shipped channel $`Y_0^L = 0`$ out
to about 150 km at $`\nu_2 = 0.01`$, and only near the cut-off, where
$`\eta`$ and $`Y_0`$ are comparable, does the rate move by more than a part
in a thousand:

| Shipped channel, $`\nu_1 = 0.1`$ | $`\nu_2`$ | Rate, configured $`Y_0`$ (before) | Rate, $`Y_0^L`$ (now) | $`Y_0^L / Y_0`$ |
|---|---|---|---|---|
| 100 km | 0.01 | $`1.905062\times10^{-4}`$ | $`1.904978\times10^{-4}`$ | 0 |
| 150 km | 0.05 | $`1.826599\times10^{-5}`$ | $`1.825334\times10^{-5}`$ | 0 |
| 200 km | 0.01 | $`1.704991\times10^{-6}`$ | $`1.703231\times10^{-6}`$ | 0.788 |
| 200 km | 0.05 | $`1.645394\times10^{-6}`$ | $`1.632797\times10^{-6}`$ | 0 |
| 250 km | 0.01 | $`2.307261\times10^{-8}`$ | $`2.289898\times10^{-8}`$ | 0.978 |
| 250 km | 0.05 | $`1.681210\times10^{-8}`$ | $`1.547114\times10^{-8}`$ | 0.890 |

Per pulse; at $`\nu_2 = 0.05`$ the cut-off moves from 252.44 to 252.26 km, and
at $`\nu_2 = 0`$ it stays at 253.51 km (checklist row 4.7.3). Even where
$`Y_0^L = 0`$ the rate falls slightly, by $`(\nu_1^2-\nu_2^2)\,\mu^{-1}Y_0/
(\mu\nu_1 - \mu\nu_2 - \nu_1^2 + \nu_2^2)`$ in $`Y_1^L`$. The "configured
$`Y_0`$" rate is not kept anywhere in the code; the test that pins this table,
`tests/test_asymptotic_bound_estimates_the_vacuum_yield.py`, rebuilds it from
the paper's equations to say how far the number moved.

This asymptotic rate is the one `/physics` and `/verify` display (checklist
row 4.7.3). The finite-key rate of section 5 -- the rate the KME backends and
`/protocol-lab` use -- bounds the same quantities from the decoy counts
($`s_{X,0}`$, $`s_{X,1}`$, and $`v_{Z,1}/s_{Z,1}`$ for $`e_1`$), and on the
same expected counts, as the block grows, it reaches the bounds above: at
$`N = 10^{40}`$ all three agree with $`Y_0^L`$, $`Y_1^L`$ and $`e_1^U`$ to
$`10^{-8}`$ of their value, in both ports (the test above, and
`src/lib/sim/asymptoticBoundEstimatesY0.test.ts`). With the configured
$`Y_0`$ in Eq. (21) they did not -- at 200 km and $`\nu_2 = 0.01`$ that
$`Y_1^L`$ sat $`6.2\times10^{-4}`$ above the finite-key limit. What the
finite-key rate inherits instead is the caveat stated in section 5, that those
counts are expected under the channel model rather than observed. The two
rates are still different numbers -- the finite-key one also pools every
intensity's detections and pays for finite statistics -- and at the shipped
parameters and block size the finite-key one is lower.

Both bounds are clamped to physical ranges ($`Y_1^L \geq 0`$,
$`0 \leq e_1^U \leq \tfrac12`$); the rate is clamped at $`0`$, since a negative
result means no secret key can be distilled.

In the limit of infinitely many decoy states the bounds become exact:

```math
Y_1 = Y_0 + \eta, \qquad e_1 = \frac{e_0 Y_0 + e_d\eta}{Y_1}
```

This is what §6 uses, so the rate expression is tested independently of the
estimator.

---

## 5. Finite-key correction

Real runs are finite. The implementation is Lim, Curty, Walenta, Xu, Zbinden,
*Phys. Rev. A* **89**, 022307 (2014), [arXiv:1311.7129](https://arxiv.org/abs/1311.7129),
main text Eqs. (1)-(5) and supplementary Eqs. (1)-(14). It produces a key
**length in bits**, not a rate:

```math
\ell \;=\; \left\lfloor s_{X,0} + s_{X,1}\left[1 - h(\phi_X)\right] - \text{leak}_{\text{EC}}
        - 6\log_2\frac{21}{\varepsilon_{\text{sec}}} - \log_2\frac{2}{\varepsilon_{\text{cor}}} \right\rfloor
```

and the rate is $`R = \ell / N`$ with $`N`$ the **pulses Alice sent** -- all
bases, all intensities, detected or not (`protocol.block_size_N`). Note $`N`$
appears in *no bound*: the statistics are driven by the detection counts
$`n_X, n_Z, m_Z`$, which are channel-dependent.

The single-photon and vacuum counts $`s_{X,0}, s_{X,1}`$ come from the decoy
inversion with Hoeffding deviations *inside* it
($`\delta(n,\varepsilon) = \sqrt{(n/2)\ln(1/\varepsilon)}`$, natural log), and
$`\phi_X`$ adds a random-sampling-without-replacement term (Fung-Ma-Chau).
Every $`\varepsilon`$ is $`\varepsilon_{\text{sec}}/21`$, which is where the 21
and the coefficient 6 above come from.

### What this replaced, and why

This section previously typeset

```math
R_{\text{finite}} = \max\left(0,\; R - \sqrt{2/N}\,\sqrt{\log_2(2/\varepsilon)}\right)
```

credited to a paper that contains no such expression. Beyond the citation it
was wrong three further ways: it is $`2.402\times`$ a two-sided Hoeffding
deviation with $`\log_2`$ where $`\ln`$ belongs; being channel-independent it
never entered the decoy inversion, where near-cancelling differences over small
denominators amplify the deviation by one to two orders of magnitude -- the
dominant finite-size effect in decoy BB84; and subtracting a constant from a
rate bounds nothing, since a rate is not an empirical mean of $`N`$ bounded
i.i.d. variables.

> **Limitation, stated plainly.** The counts fed to these estimators are
> **expected** values from the channel model, not observed ones. Lim's theorem
> is conditioned on the data of a single run: *given* the observed
> $`(n_{X,k}, m_{Z,k})`$, a key of length $`\ell`$ is
> $`\varepsilon_{\text{sec}}`$-secret. Substituting expectations yields
> $`\ell(\mathbb{E}[\text{data}])`$, which is neither $`\mathbb{E}[\ell]`$ nor
> a bound for any particular run -- a real run lands below it about half the
> time. This is the standard simulation convention (Lim's own Fig. 1 does it),
> but read the output as an **expected key length under a modelled channel**,
> never as an achieved one. The $`\varepsilon_{\text{sec}}`$ guarantee does not
> attach to a simulated number. Hoeffding also assumes independent trials,
> while `dead_time_s` and `after_pulse_prob` in the shipped config correlate
> consecutive ones: the first only lowers the counts here (section 3.2), and the
> second is ignored.

### Against the paper's Fig. 1

The authors' Fig. 1, secret key rate against distance for blocks of $`n_X = 10^4`$ to $`10^9`$ sifted bits, is a vector
drawing in the paper's arXiv source, so its curves can be read exactly. On 2026-12-27 the key length of this section was
computed under the paper's own system model and constants and maximised, as the paper does, over the choice of basis, two
intensities and two probabilities.

| $`n_X`$ | this code over the figure |
|---|---|
| $`10^7`$, $`10^8`$, $`10^9`$ | 0.98 to 1.16 |
| $`10^6`$ | 1.11 at 0 and 47 km, 0.92 at 140 km, 0.72 at 161 km |
| $`10^5`$ | 1.01 at 0 km, 0.70 at 129 km |
| $`10^4`$ | 0.65 at 0 km |

to 5 km before each curve's end. **The figure is not reproduced.** The criterion written before the comparison, 4.7 % at
every point, failed. The asymptotic curve agrees within 3 % to 100 km. Two readings of the formulas were checked. A
second transcription, written from the paper alone, gives this code's length at every point, so it is not a slip in the
code. This code keeps each count between 0 and its total after the fluctuation is added, which is sound, since no true
count lies outside, and which the printed formulas do not do; without it the rate is 17 % lower at $`n_X = 10^5`$ and 0 km
and 7 % at $`10^9`$, and the figure is not reproduced either. The cause is not known.
`tests/test_finite_key_against_lims_figure_1.py` has the second transcription and eleven of the points.

### Against another implementation: SatQuMA

SatQuMA (University of Strathclyde, MIT licence) is another group's code for the same paper.
`tools/satquma/key_lengths.py` ran it at commit `feea3de` on 28 December 2026 on 14 sets of counts,
0 to 140 km and $`10^8`$ to $`10^{12}`$ pulses. It departs from this code in two places:

- it does not hold a count between 0 and its total after the fluctuation is added;
- it takes the single-photon errors as at most all errors of the basis, where this code takes them
  as at most the single-photon events.

With both set as SatQuMA has them, every quantity of Eqs. (1) to (5) agrees to $`10^{-9}`$. As
shipped, this code gives 0.98 to 1.03 times SatQuMA's key up to 60 km with $`10^9`$ pulses or more,
and as little as 0.59 of it far out. Where the shipped configuration stops giving key depends on these choices, with the dead
time of section 3.2 in all three:

| | no key from |
|---|---|
| Eqs. (1) to (5) as printed | 92.5 km |
| this code | 98.1 km |
| SatQuMA's choices | 104.0 km |

All three are sound bounds: the true counts lie in the ranges to which they are held. This code
keeps the middle one. SatQuMA's limit on the errors does not explain the difference from Fig. 1 above
(`tests/test_finite_key_against_satquma.py`).

### The block `/bb84` distils

For each round at or under the abort ceiling `/bb84` runs error correction,
verification and privacy amplification on one block of $`n = 16{,}384`$ bits
(`bb84Distil.ts`). The block is made for this: Alice's bits are random, and
Bob's copy has each bit wrong with probability equal to the round's QBER $`Q`$.
The round's own bits are not used. An engine reports how many bits it sifted
and how many were wrong, not the bits, and at the shipped parameters a round of
$`10^6`$ pulses sifts about 30,600 of them at 10 km but 4,900 at 50 km. Above
the ceiling, or with nothing sifted, there is no block.

**Error correction** is Cascade in the version labelled (8) in Martinez-Mateo,
Pacher, Peev, Ciurana, Martin, [arXiv:1407.3257](https://arxiv.org/abs/1407.3257)
(v2, 2014), Table 1: 14 passes, sub-blocks used again, and first two block sizes
$`2^{\lceil \alpha \rceil}`$ and $`2^{\lceil (\alpha + 12)/2 \rceil}`$ with
$`\alpha = \log_2(1/Q) - \tfrac12`$, then 4,096 and $`n/2`$. Its efficiency
$`f_{\mathrm{EC}} = \text{leak}_{\text{EC}} / (n\,h(Q))`$, with
$`\text{leak}_{\text{EC}}`$ the parities Alice sends, is held to that paper's
Table 3. The mean of 10,000 blocks for each error rate, run on 2026-12-25, with
the number of errors a block drew as a control variate:

| $`Q`$ | block sizes 1 and 2 | Table 3 | here | difference |
|---|---|---|---|---|
| 1 % | 128, 512 | 1.04219 | 1.04214 ± 0.00009 | −0.005 % |
| 2 % | 64, 512 | 1.04006 | 1.04004 ± 0.00007 | −0.002 % |
| 3 % | 32, 512 | 1.03902 | 1.03908 ± 0.00006 | +0.005 % |
| 5 % | 16, 256 | 1.04313 | 1.04318 ± 0.00005 | +0.005 % |
| 10 % | 8, 256 | 1.05736 | 1.05736 ± 0.00004 | 0.000 % |

`bb84Distil.test.ts` runs 60 blocks for each and allows 1 %. Two details move
the figure. The order of the searches: all the blocks of the earliest pass that
has one with an odd number of errors are searched at once, whatever their size;
taking the smallest such block of any pass first gave 0.2 to 0.8 % less, over
600 blocks for each error rate. And the block sizes: at 1 % the paper's
rule gives 1,024 for the second one, which `/bb84` uses, where its Table 3 has
512; over 600 blocks the two gave 1.0429 and 1.0423. In the 50,000 blocks above
Cascade left errors in 3, for which the next step is there.

**Verification** compares a Toeplitz hash of
$`\lceil \log_2(1/\varepsilon_{\text{cor}}) \rceil = 50`$ bits, which is what
the last term of $`\ell`$ above pays for. A block whose hashes differ is
discarded.

**Privacy amplification** keeps

```math
\ell_{\text{block}} \;=\; \left\lfloor n\left[1 - h(Q)\right] - \text{leak}_{\text{EC}}
        - 6\log_2\frac{21}{\varepsilon_{\text{sec}}} - \log_2\frac{2}{\varepsilon_{\text{cor}}} \right\rfloor
```

bits, never below 0: the formula above with $`s_{X,0} = 0`$, $`s_{X,1} = n`$ and
$`\phi_X = Q`$. Those three are assumptions and not bounds. The run sends no
decoys, so nothing there says how many bits came from single photons, and it
sets no sample aside, so nothing bounds the phase error rate. The length shows
what each step costs; it is not a secure length and not a key rate. It also
charges the parities of one side only. Tupkary and Lütkenhaus,
[arXiv:2307.00576](https://arxiv.org/abs/2307.00576), show that this is not
justified in general, because Bob's answers tell where the errors are, and find
the rate unchanged for BB84 whose statistics are coarse-grained to the error
rates.

**Authentication**: one Poly1305 tag (RFC 8439) on what each side sent, each
under a key used once, 512 bits in all whatever the length of the messages. At
an error rate near the ceiling a block gives less than that. The messages of
sifting are not included.

The page's key pool does not use $`\ell_{\text{block}}`$. It is still filled with
$`0.25\,(1 - 2Q)`$ of each round's sifted bits, the illustrative factor it had
before, and the page names the two apart.

---

## 6. Golden vector

The GYS parameter set at $`L=0`$, worked through Ma *et al.* (2005). CI asserts
the implementation reproduces every line.

| Quantity | Value |
|---|---|
| $`\eta`$ | $`0.045`$ |
| $`Y_0`$ | $`1.7\times10^{-6}`$ |
| $`e_d`$ | $`0.033`$ |
| $`\mu`$ | $`0.48`$ |
| $`f_{\mathrm{EC}}`$ | $`1.22`$ |
| $`Q_\mu`$ | $`2.13701\times10^{-2}`$ |
| $`E_\mu`$ | $`3.3037\times10^{-2}`$ |
| $`Q_1`$ | $`1.33670\times10^{-2}`$ |
| $`e_1`$ | $`3.3017\times10^{-2}`$ |
| **$`R`$** | $`\mathbf{2.555\times10^{-3}}`$ bits/pulse |

At a 2 MHz repetition rate that is $`\approx 5.1`$ kbit/s.

**If an implementation does not reproduce $`R = 2.555\times10^{-3}`$ here, the
error is in the asymptotic core, not the decoy estimator** — §6 bypasses the
estimator entirely by using the infinite-decoy values.

The estimator itself is held to Ma *et al.*'s own example (arXiv:quant-ph/0503005v5,
section 3.6 and Figure 2), the Vacuum+Weak protocol on the same GYS set with
$`\alpha = 0.21`$ dB/km, through `two_decoy_bounds`
(`tests/test_keyrate_golden_vector.py`, since 2026-12-12):

| Ma *et al.* report | This implementation |
|---|---|
| deviation of $`Y_1^L`$ "only 3.5%" at $`\nu/\mu = 25\%`$ | 3.51 % at 40 km, 3.46 % at 140 km |
| deviation of $`e_1^U`$ "16.8%" at $`\nu/\mu = 25\%`$ | 16.78 % at 40 km (14.55 % at 140 km) |
| Vacuum+Weak, $`\nu_1 = 0.05`$, reaches 140.55 km | 140.62 km |
| infinitely many decoys reach 142.05 km | 142.02 km |

The two reaches agree to within 0.1 km, and the gap between them (1.4 km
against 1.5) has the paper's sign and size.

---

## 7. What this model does not include

Being explicit, since the WebUI presents these numbers as physics:

- **Afterpulsing** is configured (`physical.after_pulse_prob`) but only enters
  through one backend's noise term, not the closed-form rate.
- **Detector dead time** lowers every decoy-state rate in bit/s (section 3.2), but no rate per
  pulse, so not the curves on `/qkd-protocols`. TNO's package takes the value and does not use it;
  its rate in bit/s is given this project's factor.
- **Temperature drift, chromatic dispersion, and wavelength-dependent detector
  efficiency** are not modelled at all.
- **Error correction is not performed.** `reconciliation.py` hashes Alice's bits
  and applies a heuristic entropy margin; it does not run Cascade or LDPC, and
  no real leakage is measured. $`f_{\mathrm{EC}}`$ is an assumed constant.
  `/bb84` does run Cascade, on one block made for it (section 5), and what that
  measures does not enter this rate.
- **Privacy amplification** uses a Toeplitz hash, but the admission test is a
  fixed margin rather than a leftover-hash-lemma bound.
- **Coherent attacks** are covered by the GLLP bound asymptotically. The
  finite-key half now DOES carry composable accounting -- Lim et al. track
  $`\varepsilon_{\text{sec}}`$ and $`\varepsilon_{\text{cor}}`$ separately and
  the key length subtracts both -- so the blanket "there is no composable
  security accounting" that stood here is no longer true. What remains is that
  the counts are expected rather than observed (section 5), which is a
  different limitation and does not make the accounting absent.

---

## 8. Could an existing OSS package do this instead?

Asked because "we wrote our own" is a claim that needs defending, and because
this project's own history says it should be: the finite-key term shipped here
until 2026-08-28 was wrong four ways, and the asymptotic bound had two
estimator defects. Code that does not exist cannot be wrong; code someone else
maintains is wrong less often.

Surveyed 2026-08-28. Licence and last-push verified through the GitHub API, not
from memory.

### Already in use

`tno-qkd-key-rate` (TNO, **Apache-2.0**, v2.0.5) is the independent cross-check
on `/verify`. It is a genuinely separate implementation, which is what makes
the comparison worth anything -- see section 5 and the `verdict` field.

v2.0.5 (2026-11-18) corrects two errors in TNO's *finite-key* estimator,
`BB84FiniteKeyRateEstimate`: the privacy-amplification term passed the number
of single-photon errors, not their rate, to the binary entropy, which vanished,
and the linear program bounding those errors minimised them where the secure
rate needs the upper bound (Attema et al. 2021, Eq. 33). Finite BB84 rates fall
by about 10-15 % (TNO's changelog). The cross-check here uses only the
asymptotic estimators, whose code changed only in how a one-element array is
converted to a float, and its numbers did not move: at 13 distances from 0 to
300 km on the shipped configuration, v2.0.4 and v2.0.5 give the same rates and
optimal intensities to the last digit (2026-11-25, in the `bb84-kme` image, on
one machine). Across machines TNO's *optimum* is less exact. It is found by
`trust-constr` over finite differences of a linear program, along a direction
that is flat in the decoy intensities, and where it stops depends on the CPU:
the same image on two x86-64 machines gave optima 0.02 % apart at 10 km,
0.05 % at 50 km, 0.9 % at 100 km and 8.9 % at 150 km, while TNO's rate at
fixed intensities agreed to 2e-9. So the TNO number on `/verify` can differ by
that much between hosts; the `verdict`, a ratio test against [0.1, 10], cannot.
`tests/test_tno_asymptotic_rates_are_pinned.py` pins each to what it can hold.

What TNO is given matters as much. Its `polarization_drift` is an angle, and
the error it adds is the square of its sine (`compute_gain_and_error_rate`;
TNO's own default is `arcsin(sqrt(0.015))`, which is this configuration's e_d).
Until 2026-11-25 `_build_detector` passed e_d itself, so TNO computed with
sin²(0.015) = 2.25e-4: its error rate at 10 km was 0.04 % where the
configuration says 1.5 %, and its optimum there 0.0457 per pulse instead of
0.0295. The cross-check's ratio at the default 10 km was 3.7 for that reason
more than any other. With the angle it is 2.4, and the factor of about 2 that
is left at the same intensities is a convention, not a disagreement: TNO's
asymptotic rate, read in its code, is the bound on the vacuum and single-photon
yield less `gain · h(E)`, with neither BB84's sifting factor of 1/2 nor an
error-correction inefficiency, and the closed form here has both
($`\tfrac{1}{2}`$ and $`f_{\mathrm{EC}}`$). With both taken out of the closed
form and TNO given the configured intensities (0.5, 0.1, 0), TNO's rate over ours is
0.998 at 10 km, 0.985 at 50 km and 0.86 at 100 km (2026-12-27).
`tests/test_tno_asymptotic_rates_are_pinned.py` holds the first two.

What is left grows with distance because the two count dark counts differently. TNO
takes them per detection window, at the configured $`10^7`$ windows a second, so
100 counts a second are a probability of $`10^{-5}`$ in each detector; the closed form
divides the same 100 by the pulse rate of $`10^9`$ and has $`10^{-7}`$. With TNO's
value for two detectors ($`2 \times 10^{-5}`$) in the closed form, the ratios are
1.001, 1.003 and 1.04. The configuration is left as it is: the rate copy on `/physics`
was made with the same windows and says so there.

This repository's own finite-key code (`_skr.py`, Lim et al. 2014) has neither
error: `_v1` takes the upper bound of the single-photon bit errors from
`m2+` and `m3-` (Lim Eq. (4)), and the phase-error term passes the rate
`v_Z1 / s_Z1`, plus the sampling term, to the binary entropy.

### Not in use, and worth knowing about

| Package | What it computes | Licence | Last push |
|---|---|---|---|
| [ConicQKD.jl](https://github.com/araujoms/ConicQKD.jl) | Finite-size rates from Renyi entropies via non-symmetric conic optimisation | MIT | 2026-08-24 |
| [Renyi-security-framework](https://github.com/Optical-Quantum-Communication-Theory/Renyi-security-framework) | Decoy BB84, 1- and 2-decoy, against **coherent** attacks | MIT | 2026-08-09 |
| [1-decoy BB84 key-rate simulation](https://github.com/JeromeWiesemann/Quantum-key-distribution-secure-key-rate-simulation-1-decoy-BB84) | Reference implementation for Wiesemann et al., arXiv:2405.16578 | MIT | 2026-01-20 |
| [LDPC4QKD](https://github.com/XQP-Munich/LDPC4QKD) | Rate-adaptive LDPC reconciliation -- would **measure** $`f_{\mathrm{EC}}`$ instead of assuming it | GPL-3.0 | 2026-11-19 |

Several more sit in the same Waterloo group as `openQKDsecurity` (numerical
security proofs, entropy-accumulation finite-size analysis), all MIT, all
MATLAB.

### Why none of them replaced the code here

**Language.** Of the four above, two are Julia or MATLAB, as are the
Waterloo packages, and LDPC4QKD is C++. This is a Python service
with a TypeScript port that runs the same model in the browser, and
`tests/test_keyrate_ports_agree.py` holds the two within a relative $`10^{-9}`$. Adding a third
runtime to a container that currently needs none would cost more than the
~200 lines it would remove.

**The one that is Python** is a *1-decoy* reference implementation. This
project ships three intensities, so the 2-decoy form is the structural match --
which is why Lim et al. was implemented from the paper rather than adapted from
that code, and then cross-checked against an independent transcription to eight
significant figures.

**Not a licence problem.** All four are commercially usable; LDPC4QKD's GPL-3.0
is copyleft but this repository already documents how it handles GPL components
(see `THIRD_PARTY_NOTICES.md`), so that is a distribution question, not a bar.

### The one that would change a real claim

`LDPC4QKD` is the interesting entry. $`f_{\mathrm{EC}}`$ (`protocol.ec_efficiency_f`) is
currently an **assumed constant** -- `docs/roadmap.md` lists "no real error correction" as a known gap,
and the leakage is never measured. A rate-adaptive LDPC reconciliation would
turn $`f_{\mathrm{EC}}`$ from an assumption into a measurement, which is the kind of
change that makes a claim stronger rather than merely different. It is
recorded here rather than scheduled: it is a substantial piece of work, and
GPL-3.0 in the key path is a decision for the maintainer.

Excluded after checking: **NetSquid** (non-commercial licence), **QuNetSim**
(MIT but no decoy maths and no release since 2024-04), and two topical
repositories in the same area that carry **no LICENSE file at all**, which
means all rights reserved rather than permissive.

---

## 9. Other protocol families: the curves on `/qkd-protocols`

`/qkd-protocols` draws the key rate of three protocols against fibre length, in
the browser. It is a teaching model. No backend computes these rates, no key comes
from them, and nothing in the running stack reads them; the rate that does stand
behind this stack's keys is the decoy-state BB84 model above. The decision record
is in [`decisions.md`](decisions.md).

| Where | File |
|---|---|
| Reference, standard library only | [`tools/protocol_rates.py`](../tools/protocol_rates.py) |
| Browser port | [`services/webui-frontend/src/lib/sim/protocolRates.ts`](../services/webui-frontend/src/lib/sim/protocolRates.ts) |
| Golden vectors, written by the reference | [`services/webui-frontend/src/lib/sim/protocolRatesGolden.json`](../services/webui-frontend/src/lib/sim/protocolRatesGolden.json) |

`tests/test_protocol_rates.py` holds the reference to the sources, and
`protocolRates.test.ts` holds the browser port to the golden vectors. Both run in CI.
The dotted curves, for a finite number of signals, are section 9.8's.

Since 2026-12-13 the page has three views. Its discrete-variable view draws this
section's curves, its continuous-variable view section 10.1's rate with no classical
channel in the fibre (section 10.7), and its comparison both on the same axes.
All three call
[`services/webui-frontend/src/lib/sim/qkdFamilies.ts`](../services/webui-frontend/src/lib/sim/qkdFamilies.ts),
which calls the two models and has no formula of its own; `qkdFamilies.test.ts` holds
it to both on a table of inputs and at the two golden files' numbers.

### 9.1 What the three share

Every rate of sections 9.2 to 9.6 is **asymptotic**, with infinitely many decoy states where there
are decoys. The basis factor is $`q = 1`$, the limit of very biased bases, so the
numbers are bits per pulse (per pair of pulses for MDI-QKD) sent in the key basis.
With balanced bases, BB84 and BBM92 halve, and MDI-QKD quarters if only the Z basis
gives key.

All detectors are threshold detectors with one efficiency $`\eta_d`$ and one
background probability $`p_d`$, per detector and per pulse. Two detectors at one end
give the $`Y_0`$ of sections 2 and 4:

```math
Y_0 = 1 - (1 - p_d)^2 \approx 2 p_d
```

Fibre of length $`L`$ and loss $`\alpha`$ dB/km, with a relay or source at a share
$`s`$ of the way from Alice, gives the two arms:

```math
\eta_A = \eta_d\, 10^{-\alpha s L / 10}, \qquad
\eta_B = \eta_d\, 10^{-\alpha (1 - s) L / 10}
```

The parameters on the page start at those behind Lo, Curty and Qi (2012), Fig. 2:
$`\alpha = 0.2`$ dB/km, $`\eta_d = 14.5\%`$, $`e_d = 1.5\%`$, $`f = 1.16`$, with
$`p_d = 3.0 \times 10^{-6}`$ per detector (Ma and Razavi, Table I, half the
two-detector $`6.02 \times 10^{-6}`$ of the experiment they come from).

### 9.2 MDI-QKD

Alice and Bob each send phase-randomised weak coherent pulses to an untrusted relay,
which announces a partial Bell-state measurement. The formulas are Ma and Razavi
(2012), Appendixes A and B, for the original polarisation scheme of Lo, Curty and Qi.
The rate, their Eq. (B27):

```math
R \;\geq\; Q_{11}\left[1 - h_2(e_{11})\right] - Q_{\mathrm{rect}}\, f\, h_2(E_{\mathrm{rect}})
```

The single-photon terms, Eqs. (B1), (A9) and (A11), with $`e_0 = 1/2`$:

```math
Q_{11} = \mu_a \mu_b e^{-\mu_a - \mu_b} Y_{11}
```

```math
Y_{11} = (1 - p_d)^2 \left[\frac{\eta_A \eta_B}{2} + (2\eta_A + 2\eta_B - 3\eta_A\eta_B)\, p_d + 4(1 - \eta_A)(1 - \eta_B)\, p_d^2\right]
```

```math
e_{11} Y_{11} = e_0 Y_{11} - (e_0 - e_d)(1 - p_d)^2 \frac{\eta_A \eta_B}{2}
```

The overall gain and error in the key basis, Eqs. (B28)-(B31), where $`I_0`$ is the
modified Bessel function, $`\mu' = \eta_A\mu_a + \eta_B\mu_b`$ and
$`x = \sqrt{\eta_A\mu_a\,\eta_B\mu_b}/2`$:

```math
Q_C = 2(1 - p_d)^2 e^{-\mu'/2} \left[1 - (1 - p_d) e^{-\eta_A\mu_a/2}\right]\left[1 - (1 - p_d) e^{-\eta_B\mu_b/2}\right]
```

```math
Q_E = 2 p_d (1 - p_d)^2 e^{-\mu'/2} \left[I_0(2x) - (1 - p_d) e^{-\mu'/2}\right]
```

```math
Q_{\mathrm{rect}} = Q_C + Q_E, \qquad E_{\mathrm{rect}} Q_{\mathrm{rect}} = e_d Q_C + (1 - e_d) Q_E
```

$`Q_C`$ is the case of different modes, which gives correct anticorrelated bits, and
$`Q_E`$ the case of one mode, which can only produce the event with a background
count. The intensity is chosen at each length; with the arms unequal, $`\mu_b`$ is
set so that $`\eta_A\mu_a = \eta_B\mu_b`$, which minimises the intrinsic error (Ma and
Razavi, after Eq. (B14)) and is not a joint optimum of the two intensities.

### 9.3 BBM92 from a thermal source

A parametric down-conversion source with half the expected pair number $`\lambda`$,
at the same position. Ma, Fung and Lo (2007), Eqs. (9)-(12), with no decoys:

```math
Q_\lambda = 1 - \frac{1 - Y_0}{(1 + \eta_A\lambda)^2} - \frac{1 - Y_0}{(1 + \eta_B\lambda)^2} + \frac{(1 - Y_0)^2}{(1 + \eta_A\lambda + \eta_B\lambda - \eta_A\eta_B\lambda)^2}
```

```math
E_\lambda Q_\lambda = e_0 Q_\lambda - \frac{2(e_0 - e_d)\,\eta_A\eta_B\,\lambda(1 + \lambda)}{(1 + \eta_A\lambda)(1 + \eta_B\lambda)(1 + \eta_A\lambda + \eta_B\lambda - \eta_A\eta_B\lambda)}
```

```math
R \;\geq\; Q_\lambda\left[1 - f\, h_2(E_\lambda) - h_2(E_\lambda)\right]
```

The curve assumes the best $`\lambda`$ at each length, and a real source's brightness
is limited by technology, as Lo, Curty and Qi say of their own such curve.

### 9.4 Decoy-state BB84, and the bound

BB84 is sections 2 and 3 with infinitely many decoys, $`\eta = \eta_d 10^{-\alpha L/10}`$
and the same $`Y_0`$:

```math
R \;\geq\; Q_1\left[1 - h_2(e_1)\right] - f\, Q_\mu h_2(E_\mu),
\qquad Y_1 = Y_0 + \eta - Y_0\eta, \quad e_1 = \frac{Y_0/2 + e_d\eta}{Y_1}
```

The dashed curve is the repeaterless bound of Pirandola *et al.* (2017), Eq. (19),
bits per channel use over a pure-loss channel of the fibre's transmittance
$`\eta_f = 10^{-\alpha L/10}`$, without the detectors:

```math
K(\eta_f) = -\log_2(1 - \eta_f)
```

### 9.5 Golden vectors and checks

At the parameters of section 9.1, with the intensity chosen at each length:

| $`L`$ (km) | BB84 | BBM92 | MDI-QKD |
|---|---|---|---|
| 0 | $`3.216\times10^{-2}`$ | $`8.783\times10^{-4}`$ | $`5.752\times10^{-4}`$ |
| 50 | $`3.132\times10^{-3}`$ | $`8.009\times10^{-5}`$ | $`5.298\times10^{-5}`$ |
| 100 | $`2.903\times10^{-4}`$ | $`7.741\times10^{-6}`$ | $`4.935\times10^{-6}`$ |
| 150 | $`9.916\times10^{-6}`$ | $`7.531\times10^{-7}`$ | $`4.150\times10^{-7}`$ |
| 200 | no key | $`7.066\times10^{-8}`$ | $`2.151\times10^{-8}`$ |
| Longest fibre with key | 159.6 km | 310.8 km | 232.1 km |

`tests/test_protocol_rates.py` checks the reference without using its closed forms:

- **The single-photon terms against exact optics.** Two photons in the Fock basis of
  the four output modes, with lossy arms and threshold detectors, reproduce $`Y_{11}`$
  and $`e_{11}`$ at $`e_d = 0`$, and the outcome table of the walk-through: equal Z
  inputs bunch, opposite Z inputs give a result every time, X inputs half the time,
  and mismatched bases give $`\psi^+`$ and $`\psi^-`$ a quarter each. A pair in a
  given basis succeeds with probability $`\tfrac{1}{2}\eta_A\eta_B`$ only as an
  average over the bits.
- **The overall gain against a direct count.** The same detectors, counted over a
  numerically integrated relative phase, reproduce $`Q_{\mathrm{rect}}`$ and
  $`E_{\mathrm{rect}}`$ to a part in $`10^{6}`$.
- **The thermal gain against its sum.** $`Q_\lambda`$ against the sum over $`n`$ of
  Ma, Fung and Lo's Eqs. (5) and (7).
- **The published curves, read from the figure.** With $`q = 1/4`$ for balanced bases
  and a Z-only key, the MDI curve of Lo, Curty and Qi's Fig. 2 reads about
  $`1.5\times10^{-4}`$ at 0 km and $`1.2\times10^{-6}`$ at 100 km, and this model gives
  $`1.44\times10^{-4}`$ and $`1.23\times10^{-6}`$. That curve reaches $`10^{-10}`$ at
  about 222 km, and this model at 229.8 km with $`p_d = 3.0\times10^{-6}`$ and at 201 km
  with $`6.02\times10^{-6}`$ per detector: they model misalignment with two rotations,
  this is Ma and Razavi's simpler model, and the end of the curve is where the two part.
  Their entanglement curve reads about $`8\times10^{-4}`$ at 0 km and reaches
  $`10^{-10}`$ at about 300 km, and this model gives $`8.78\times10^{-4}`$ and 303.0 km,
  with $`q = 1`$. These are readings from a logarithmic plot, not digits.
- **Section 6 again.** The BB84 line at $`q = 1/2`$ reproduces $`2.555\times10^{-3}`$.

`tests/test_protocol_rates_against_other_groups.py` sets the formulas beside numbers of others:

- **MDI-QKD, measured gains.** Chan *et al.* (arXiv:1204.0738, Table 2) print the Z-basis gain of
  their system for five fibre links and three intensities. With their detector (14.5 %,
  $`1.83\times10^{-5}`$ background counts) and nothing fitted, half of $`Q_{\mathrm{rect}}`$, because
  their relay announces one of the two Bell states, is within 12 % of the measured gain on 11 of the
  15 lines. The other four leave the rest of the table itself. At 22.7 dB the measured Z gain is 0.68
  to 0.81 of the X gain, on the other links 0.46 to 0.59, and the model gives 0.57 to 0.79 of it. At
  9.0 dB and 0.1 photons the printed gain is a tenth of what its neighbours imply, which looks like
  its exponent. Their error rates are no check: they come from imperfect states, which one $`e_d`$
  does not describe.
- **BBM92, an event-by-event simulation.** Cvitić *et al.* (Zenodo 25695147) draw photon pairs,
  losses, bases and dark counts one event at a time. From 0 to 100 km their coincidence rate and their
  QBER are $`Q_\lambda/2`$ times the clock and $`E_\lambda`$ here within their 95 % intervals, 0.3 % to
  4 % of the rate.
- **BBM92, TNO.** `bbm92.py` of `tno-qkd-key-rate` gives the same gain and error to $`10^{-6}`$, from 0
  to 300 km and with the source at 0.5 and 0.2 of the way
  (`tests/test_tno_asymptotic_rates_are_pinned.py`). It is written from the same paper.
- **BB84, the best intensity.** Ma *et al.* (arXiv:quant-ph/0503005v5) give 0.54 for $`f = 1`$ and 0.48
  for $`f = 1.22`$; the formula here has its best rate at the same two.

### 9.6 A relay that fakes announcements

MDI-QKD's relay is untrusted, and `/qkd-protocols` has one input that is this
project's model rather than a cited result: the relay announces a Bell-state result
that did not happen, with probability $`p_f`$ per pair of pulses (0 by default). The
two bits of such an event agree half the time in either basis, so the decoy estimates
take it as background with error $`1/2`$. Every yield gains $`p_f`$, the single-photon
one with them:

```math
Y_{11}' = Y_{11} + p_f, \qquad e_{11}' = \frac{e_{11} Y_{11} + p_f/2}{Y_{11} + p_f}
```

```math
Q_{\mathrm{rect}}' = Q_{\mathrm{rect}} + p_f, \qquad E_{\mathrm{rect}}' = \frac{E_{\mathrm{rect}} Q_{\mathrm{rect}} + p_f/2}{Q_{\mathrm{rect}} + p_f}
```

```math
R' = \mu_a \mu_b e^{-\mu_a - \mu_b}\, Y_{11}' \left[1 - h_2(e_{11}')\right] - f\, Q_{\mathrm{rect}}'\, h_2(E_{\mathrm{rect}}')
```

**The rate only falls.** Write $`e' = (eY + p/2)/(Y + p)`$, so that
$`\mathrm{d}e'/\mathrm{d}p = (1/2 - e')/(Y + p)`$, and $`g(p) = (Y + p)\left[1 - h_2(e')\right]`$
for the part that is kept. Then

```math
g'(p) = 1 - \left[h_2(e') + h_2'(e')\left(\tfrac{1}{2} - e'\right)\right] \le 0
```

because $`h_2`$ is concave: its tangent at $`e'`$ lies on or above it, so at $`1/2`$
the tangent reaches at least $`h_2(1/2) = 1`$. The leakage $`(Q + p)\,h_2(E')`$ has
the derivative $`h_2(E') + h_2'(E')(1/2 - E')`$, at least 1 by the same step. So
$`\mathrm{d}R'/\mathrm{d}p_f \le -f`$ at any pair of intensities, and between two rates
$`R'(p_2) \le R'(p_1) - f\,(p_2 - p_1)`$; the best rate over the intensities falls at
least as fast. In words: a fake is a coin toss with no secret in it, error correction
still pays at least $`f`$ bits for it, and mixing coin tosses into the honest events
cannot keep more secret bits than the honest events kept alone, by the concavity of
$`h_2`$. So the key at a given length ends at one value of $`p_f`$, below $`R(0)/f`$,
which bisection finds.

ETSI White Paper No. 27 (2018) says this of MDI-QKD in general: an attempt to alter
the relay's operation shows up as a form of ordinary eavesdropping, and the focus
moves to protecting the transmitters. The model covers this one kind of tampering
only. Attacks on the senders and on the classical channel are outside it, and the
page's note "Where monitoring belongs" says where each is handled, with its sources
(section 11).

At the parameters of section 9.1, the relay in the middle, the golden file gives the
$`p_f`$ that ends the key, by bisection in $`\log_{10} p_f`$ to a relative $`10^{-6}`$,
and the longest fibre with key for each choice the page offers:

| $`L`$ (km) | 0 | 50 | 100 | 150 | 200 | 225 |
|---|---|---|---|---|---|---|
| $`p_f`$ that ends the key | $`1.783\times10^{-4}`$ | $`1.643\times10^{-5}`$ | $`1.543\times10^{-6}`$ | $`1.335\times10^{-7}`$ | $`7.566\times10^{-9}`$ | $`6.163\times10^{-10}`$ |

| $`p_f`$ | 0 | $`10^{-7}`$ | $`10^{-6}`$ | $`10^{-5}`$ | $`10^{-4}`$ |
|---|---|---|---|---|---|
| Longest fibre with key | 232.1 km | 155.6 km | 109.1 km | 60.5 km | 12.0 km |

`tests/test_protocol_rates.py` holds the code to the formulas as stated above, to the
tangent step on a grid of $`e`$, to $`R'(p_2) \le R'(p_1) - f\,(p_2 - p_1)`$ at fixed
intensities and the fall of the best rate at six lengths, and to every golden value as
it was at $`p_f = 0`$; `protocolRates.test.ts` holds the browser port to the same file.

### 9.7 What these models do not include

- **A composable finite key for MDI-QKD.** Section 9.8's rate for it treats the counts as
  Gaussian. The proof of Curty *et al.* (arXiv:1307.1081) does not, but its rates are
  published as figures and one round number, too little to hold an implementation to.
- **Finite decoy states** in the asymptotic curves: their single-photon terms are computed,
  not estimated.
- **Mode mismatch, detector imbalance and source flaws.** All sources are taken as
  perfectly characterised, and all detectors as identical. Apart from the relay of
  section 9.6, which can only lower the rate, there is no attack model here: neither
  the detector attacks MDI-QKD removes nor attacks on the senders are modelled, and
  the page draws no comparison of security.
- **A comparison of systems.** A curve's reach is a statement about these formulas at
  these parameters. Fig. 2's own authors warn about the optimal-brightness assumption
  of the entanglement curve, and real records depend on hardware none of this models.

### 9.8 A finite number of signals

The dotted curves are the same three protocols after $`N`$ signals sent: pulses for BB84, pulses
of the pair source for BBM92, pairs of pulses for MDI-QKD. The functions are in
[`finiteProtocolRates.ts`](../services/webui-frontend/src/lib/sim/finiteProtocolRates.ts). As in
the papers' own simulations the counts are the expected ones of the channel model, so section 5's
limitation holds here too: none of these is a bound for one run. At each length a search chooses
the intensities, their probabilities and the choice of basis; 30 random starts found at most
1.4 % more key. With other detectors the MDI-QKD curve can end one step of 5 km early: 25 random starts beside
96 settings of background, misalignment, signals and relay position found that twice. Relay and source position and the fake announcements of section 9.6 enter through
the same gains as in the asymptotic rates.

**BB84** is section 5's key length, Lim *et al.* (2014), with two decoys of which the weaker is the
vacuum, $`\varepsilon_{\text{sec}} = 10^{-10}`$ and $`\varepsilon_{\text{cor}} = 10^{-15}`$. No
formula was added.

**BBM92** is Lim, Xu, Pan and Ekert (arXiv:2009.04882v2), Theorem 1 with the sampling bound of their
Lemma 2. From $`n`$ bits of key and $`k`$ bits compared, $`m = n + k`$, at an error rate $`E`$:

```math
\ell = n\left[1 - h_2(E + \nu) - f\,h_2(E)\right] - \log_2\frac{1}{\varepsilon_{\text{cor}}} + 2\log_2(2\varepsilon_{\text{pa}}),
\qquad \varepsilon_{\text{cor}} + 2\varepsilon_{\text{pe}} + \varepsilon_{\text{pa}} = \varepsilon
```

```math
\varepsilon_{\text{pe}}^2 = \exp\left(-\frac{2mk\xi^2}{n+1}\right) + \exp\left(-2\Gamma\left[n^2(\nu - \xi)^2 - 1\right]\right),
\qquad \Gamma = \frac{1}{m(E+\xi)+1} + \frac{1}{m - m(E+\xi) + 1}
```

with $`\varepsilon = 10^{-10}`$ and $`\varepsilon_{\text{cor}} = \varepsilon/100`$, as they take it.
They draw the sample from both bases. The page takes the key from one basis, chosen with probability
$`p`$ on each side, and compares the other, as Tomamichel *et al.* (arXiv:1103.4130v2) do:
$`n = p^2 N Q_\lambda`$ and $`k = (1-p)^2 N Q_\lambda`$. That is what lets the rate tend to the
asymptotic one, whose basis factor is 1.

**MDI-QKD** is Xu, Xu and Lo (arXiv:1406.0188v1), Eq. (1) with two decoys, $`\nu`$ and the vacuum.
Their Eqs. (A5) and (A6), written for two arms with $`\mu_a/\mu_b = \nu_a/\nu_b`$:

```math
Y_{11} \geq \frac{1}{\mu_a - \nu_a}\left[\frac{\mu_a}{\nu_a\nu_b} M_{\nu\nu} - \frac{\nu_a}{\mu_a\mu_b} M_{\mu\mu}\right],
\qquad M_{ab} = e^{a+b} Q_{ab} - e^{a} Q_{a0} - e^{b} Q_{0b} + Q_{00}
```

```math
e_{11} \leq \frac{e^{\nu_a+\nu_b} E_{\nu\nu}Q_{\nu\nu} - e^{\nu_a} E_{\nu 0}Q_{\nu 0} - e^{\nu_b} E_{0\nu}Q_{0\nu} + E_{00}Q_{00}}{\nu_a\nu_b\,Y_{11}}
```

$`Y_{11}`$ is estimated in the key basis for the gain and in the other for $`e_{11}`$. Every
$`Q`$ and $`EQ`$ is moved against the key by 6.47 standard deviations of its count, the two-sided
Gaussian tail of $`10^{-10}`$. The gains in the second basis are Ma and Razavi's Eqs. (B12) and
(B16). This is the paper's "standard error analysis": it assumes Gaussian counts and has no term for
privacy amplification, so the curve is an estimate, and a weaker statement than the other two.

At the parameters of section 9.1, in bits per signal, with the last whole kilometre that has key:

| $`N`$ | BB84, 0 / 50 / 100 km | ends | BBM92, 0 / 50 / 100 km | ends | MDI-QKD, 0 / 50 / 100 km | ends |
|---|---|---|---|---|---|---|
| $`10^{10}`$ | 1.83e-2 / 1.36e-3 / 6.47e-5 | 136 | 6.34e-4 / 4.31e-5 / 2.29e-6 | 161 | 4.70e-6 / none / none | 22 |
| $`10^{12}`$ | 2.37e-2 / 2.01e-3 / 1.42e-4 | 154 | 7.95e-4 / 6.66e-5 / 5.52e-6 | 251 | 1.35e-4 / 3.94e-6 / 9.78e-9 | 111 |
| $`10^{14}`$ | 2.71e-2 / 2.42e-3 / 1.97e-4 | 159 | 8.51e-4 / 7.57e-5 / 6.98e-6 | 300 | 3.14e-4 / 1.97e-5 / 9.36e-7 | 177 |
| no limit | 3.22e-2 / 3.13e-3 / 2.90e-4 | 159 | 8.78e-4 / 8.01e-5 / 7.74e-6 | 310 | 5.75e-4 / 5.30e-5 / 4.94e-6 | 232 |

`finiteProtocolRates.test.ts` sets each beside numbers of others:

- **BB84.** The same function against SatQuMA's lengths, as in section 5: 0.59 to 1.03 of them.
- **BBM92.** J. S. Sidhu's Mathematica program for the same paper (MIT licence, commit `3a41ce8`)
  keeps its output, the best rate at 49 block lengths from 3,100 to 7,900 bits at
  $`E = 4.55\%`$, $`f = 1.19`$ and $`\varepsilon = 10^{-6}`$;
  [`tools/bbm92-finite/key_rates.py`](../tools/bbm92-finite/key_rates.py) reads it from the notebook. 47 of the 49 agree
  within $`4\times10^{-5}`$. At 3,700 and 3,800 bits theirs is 2.3 and 1.8 % higher; those two also
  leave the smooth line through their other 47, and the cause is not known. The paper prints one rate,
  $`1.962\times10^{-3}`$ at 3,100 bits, which is what both programs give at 4.55 %. Its caption says
  4.51 %, at which this one gives $`3.57\times10^{-3}`$.
- **MDI-QKD.** The six rates of the paper's Table V for its analytical method, at 0, 50 and 100 km with
  $`10^{12}`$ and $`10^{14}`$ signals, agree within 1 %, and within 2 % at 100 km with $`10^{12}`$,
  near the end of that curve; the settings it lists at 50 km agree within 0.02. Two
  things in this were not taken from the page. The gains are those of the authors' own system model
  (arXiv:1305.6965, Appendix B), counted detector by detector in the test, because Ma and Razavi's
  simpler misalignment gives more key. And the deviation is 5 standard deviations, which fits all six;
  the paper names only a failure probability of $`10^{-7}`$, which is 5.3, and with 5.3 the six come
  out at 0.22 to 0.99 of the printed ones.
- **MDI-QKD, another group's run.** Zhou, Yu and Wang (arXiv:1502.01262v4, Table II) computed that
  method for $`10^{10}`$ pairs and 5.3 standard deviations, and print $`5.32\times10^{-9}`$ at 30 km
  and no key at 35 km. Here the key ends at 29 km with the page's gains. They do not write out theirs.
- **The limit.** With every choice of $`N`$ the page offers, each rate is under its asymptotic one at
  every length and rises with $`N`$. At $`10^{20}`$ and up to 100 km BB84 has 94 to 97 %, BBM92 over 99 %
  and MDI-QKD 86 to 94 % of it.

What does not fit, or was not checked:

- BB84's finite rate can pass the asymptotic one of section 9.4 at the end of the curve. Lim *et al.* count the
  vacuum events as key, and section 9.4's rate does not. On the page's 5 km grid this is the last length or two with
  key: from $`10^{12}`$ pulses with a background of $`10^{-3}`$ and a misalignment of 3 %, from $`10^{14}`$ with $`10^{-5}`$
  and 3 %, by up to 5.8 times. At the page's starting parameters it does not happen for its choices of $`N`$; the page says so beside the chart.
- BBM92's proof takes Alice's measurements as ideal measurements of a qubit. The thermal source here emits
  several pairs at times and the detectors only click or do not; whether the proof holds for that was not checked.
- No printed rate was found for MDI-QKD's two unequal arms in this protocol. The nearest is Wang, Xu
  and Lo's (arXiv:1807.03466v3, Table IV), whose signal has an intensity of its own. A calculation
  outside the tests, with the estimates above and their system model, gave 0.82, 0.81 and 0.72 of
  its three rates, equal arms included, and the cause was not found.
- Tomamichel *et al.*'s Table II was not matched either: their Eq. (S3) at the settings
  printed there gives 0.87 to 0.92 of the printed rates. Only the choice of bases is taken from them.
- TNO's `BBM92FiniteKeyRateEstimate` (`tno-qkd-key-rate` v2.0.5) is another formula and is not used as
  a check: its deviation, $`2\sqrt{E(1-E)\ln(1/\varepsilon)/m}`$, divides by all coincidences
  although one basis alone is compared, and it has no term for the failure probabilities of privacy
  amplification and verification. Its rate is highest when nothing at all is measured in the compared basis.

### 9.9 Two experiments over fibre in the field

`/qkd-protocols` redraws two published set-ups and puts their reported numbers beside this project's formulas
(`src/lib/sim/fieldExperiments.ts`, tests beside it). Nothing was measured by this project.

**BB84 with three states and one decoy, arXiv:2611.41427v1.** Alice and Bob stood in one laboratory; a fibre through the
campus joined them in one to four round trips, and 1.33 dB is the set-up without it. The formula is the finite-key rate for one decoy of
arXiv:1801.03443 (`src/lib/sim/oneDecoyFinite.ts`), which the Nicosia network on `/protocol-lab` uses too. The settings are the paper's
Table 1: 15 MHz, 0.264 and 0.096 photons, 28 % signals, 0.49 and 0.5 for the key's basis, 60 dark counts a second in 6 ns on each
detector, blocks of 1e6, epsilon 1e-9 and 1e-15; the error correction's 1.12 is section 4's. Table 1 is for 16.68 dB. The
paper chose Alice's settings anew for each loss and does not print the others, so the same ones are used at every loss.

| Loss (dB) | Reported (kbit/s) | Calculated (kbit/s) | Ratio |
|---|---|---|---|
| 1.33 | 269 ± 2 | 245 | 0.91 |
| 4.76 | 117 ± 1 | 110 | 0.94 |
| 10.21 | 29.1 ± 0.4 | 31.1 | 1.07 |
| 16.68 | 6.91 ± 0.07 | 6.98 | 1.01 |
| 24.82 | 1.09 ± 0.08 | 1.06 | 0.97 |

Nothing is fitted to the rates, but two values are chosen within the paper's ranges: detectors that catch 90 % (it has 85 to 90 %) and
0.4 % of errors without dark counts (it has 0.34 to 0.51 % in all, over most of the losses). With 85 % the ratios are 0.86, 0.89, 1.01, 0.95
and 0.92. The rates agree better than their parts: at 24.82 dB the formula needs 64 s to collect 1e5 bits, and the paper
took 41.5 s. No dead time is included; it would lower the calculated rate at the lowest loss, which is already below the reported one.

**BBM92 beside ordinary traffic, arXiv:2612.12793v1.** From the printed click rates (2.5e6 and 1.3e4 a second) and the window of
0.75 ns, 24.4 pairs a second come by chance; the paper estimates 25 in the same way. From its measured slope, 3.29e3 counts a second for
each mW on a spool of 30 km, 0.19 mW of 1550 nm light adds 625; the paper estimates about 650. It counted 46 chance pairs among 470,
and says that some are real ones, because the peak at times drifts into the window for chance pairs. So chance pairs explain 2.7 to
4.9 % of errors of the reported 6.7 %. With ideal error correction, an endless key and half of the pairs in one basis,
`(470 / 2)(1 - 2 h(0.067))` is 68 bit/s; the paper reports 60. That half is an assumption: the paper does not say whether the 470 are
counted before the bases are compared, and if they are counted after, the rate at most would be twice as high.

For another launch power on Alice's side only the scattered light in Bob's clicks changes; the errors of the other pairs are set so
that 0.19 mW gives the reported 6.7 %. That is an estimate. It is offered up to 5 mW, where the measurement of the slope ends. Light from
Bob's side scatters back less, by the paper, and is left as it was; clicks lost while a detector recovers are not counted.

### 9.10 Twin-field QKD

Alice and Bob each send a weak pulse to a station between them, where one photon from either side is enough. `/qkd-protocols`
calculates the asymptotic key of Protocol 3 of Curty, Azuma and Lo (npj Quantum Information 5, 64, 2019; the equations are
those of arXiv:1807.07667v2) in `src/lib/sim/twinField.ts`:

```math
R \;=\; 2\,p\,\bigl[1 - f\,h(e_X) - h(e_Z)\bigr], \qquad
e_Z \;\le\; \frac{1}{p} \sum_{j=0,1} \Bigl[ \sum_{n,m \equiv j} c_n c_m \sqrt{Y_{nm}} \Bigr]^2, \qquad
c_n = e^{-\alpha^2/2}\,\frac{\alpha^n}{\sqrt{n!}}
```

where $`p`$ is the probability that one given detector clicks alone, $`e_X`$ the bit error and $`Y_{nm}`$ the yield with $`n`$ photons
from Alice and $`m`$ from Bob; the inner sum runs over $`n`$ and $`m`$ that are both even or both odd. Seven yields (00, 02, 20, 22, 11, 13
and 31) are taken as known exactly and every other one as 1, as for the article's Fig. 1. Half of the loss, the detectors' included, is on
each side. The rate is per pair of pulses, one from each side.

- **Against the article's own curves.** Its Fig. 1 has the rate with the best intensity for four dark count rates, 2 % of misalignment
  and $`f = 1.16`$ (the published version prints it; the preprint does not). At twelve points read from the figure's vector file the
  formula here is within 1 %, and the four curves end within 0.5 dB of where they end there: 39.9, 58.7, 76.5 and 93.5 dB.
- **Against an experiment's own analysis.** Zhong *et al.* (arXiv:1902.10209v1) print in their supplement the yields they bound with
  three decoys. From them, `phaseError` gives their phase error for five detector rows within 0.2 %, and the key follows within 0.5 %.
- **Against what the experiment counted.** With its loss, intensity, dark counts (750 a second in 900 ps) and visibility (99.8 %), and
  nothing fitted; the visibility is 99.7 % at 49.4 dB, the one case with 5 km of fibre on each side. Clicks and wrong bits are for one
  detector, the mean of the two:

| Loss (dB) | Clicks: measured | Calculated | Wrong bits: measured | Calculated | Key: reported (least to most) | Calculated |
|---|---|---|---|---|---|---|
| 38.0 | 3.16e-4 | 3.23e-4 | 0.34 % | 0.20 % | 2.65e-4 (1.99e-4 to 3.48e-4) | 3.17e-4 |
| 46.7 | 1.162e-4 | 1.160e-4 | 0.45 % | 0.39 % | 7.84e-5 (6.91e-5 to 8.85e-5) | 9.54e-5 |
| 49.4 | 6.30e-5 | 6.27e-5 | 0.58 % | 0.69 % | 3.63e-5 (2.41e-5 to 5.41e-5) | 5.30e-5 |
| 55.1 | 3.14e-5 | 3.14e-5 | 1.12 % | 1.17 % | 1.75e-5 (1.05e-5 to 2.57e-5) | 1.95e-5 |

The calculated key is 1.1 to 1.5 times the reported one. The experiment has upper bounds on four yields (00, 02, 20 and 11) from three
decoys; the formula takes seven as known. With those four known exactly it gives 1.07, 0.97, 1.25 and 0.84 times the reported key, so the
calculated key is no upper limit, and at three losses the reported range reaches above it. The formula's line for these detectors ends at
64.5 dB; the experiment's own calculated line (its Fig. 3), whose settings are not printed, ends near 68 dB. Where it ends depends
strongly on the dark counts.

**What the comparison with the bound says.** The page compares the rate with the repeaterless bound, section 9.1's, over the same total
loss, as the experiment does. That loss counts detectors that catch 11.7 % of the photons, 9.3 dB, and the measured clicks fit when that is
counted on each side. A perfect receiver would not lose those photons. Over the loss that then remains, 19.4 to 36.5 dB, the bound is 63, 29,
33 and 19 times the reported keys, so none of them beats the bound of the fibre alone. Not included: a finite number of signals, lasers of Alice's and Bob's own and the work of keeping
them in phase, and two sides with different losses.

### 9.11 The key that a turning fibre leaves

`/bb84` asks how much key is left when Bob corrects his polarisers after every $`T`$ seconds of key. Two published records of the light behind 70 and 71 km of laid
fibre give the answer (`tools/polarisation-drift/drift.py`). Bob sets his polarisers by the mean light of the second before, and every single reading until the next
correction, some 4 and 17 a second, is wrong with the chance that the turn since then gives it. This is done for some twenty choices of the first correction, and the
error is averaged over each ten minutes: $`w_k`$. The turn adds to the misalignment error $`e_d`$ that the system has anyway, as two chances to flip a bit do, and each
ten minutes give the key of their own error (`keyLeft` in `src/lib/sim/polarisationDrift.ts`):

```math
e_k = e_d + (1 - 2 e_d)\, w_k(T), \qquad
\text{left}(T) \;=\; \frac{T}{T + \tau}\; \frac{\frac{1}{n}\sum_{k=1}^{n} R(e_k)}{R(e_d)}
```

$`\tau`$ is the time for which a correction stops the key. $`R`$ is the asymptotic decoy-state rate of section 2 over the length of the fibre, or, for ideal single photons,
$`1 - (1 + f)\,h(e)`$ (Shor and Preskill, Phys. Rev. Lett. 85, 441, 2000, with $`f`$ for the correction of errors), and 0 where these are negative. The file has the $`w_k`$ of
one record sorted and in forty equal parts, the mean of each. With the shipped settings, $`e_d = 1.5\,\%`$, decoy states and $`\tau = 0`$:

| Key between two corrections | Wrong on average, to Erfurt | to Nordhausen | Key left, to Erfurt | to Nordhausen |
|---|---|---|---|---|
| 1 s | 0.88 % | 0.54 % | 79 % | 87 % |
| 2 s | 0.94 % | 0.51 % | 78 % | 88 % |
| 5 s | 1.0 % | 0.53 % | 77 % | 88 % |
| 10 s | 1.1 % | 0.58 % | 75 % | 87 % |
| 20 s | 1.3 % | 0.67 % | 71 % | 85 % |
| 30 s | 1.4 % | 0.75 % | 69 % | 83 % |
| 1 min | 1.9 % | 1.1 % | 61 % | 76 % |
| 2 min | 3.0 % | 2.1 % | 51 % | 63 % |
| 3 min | 4.1 % | 3.3 % | 43 % | 52 % |
| 4 min | 5.3 % | 4.5 % | 37 % | 45 % |
| 5 min | 6.5 % | 5.7 % | 32 % | 39 % |
| 10 min | 11.3 % | 10.9 % | 18 % | 24 % |

**What it rests on.** How long a stretch is taken by itself matters where Bob waits long: with ten minutes between two corrections, stretches of one minute would leave
29 % and 36 %, and stretches of an hour 12 % and 16 %; with ten seconds, 75 % and 87 %, and 74 % and 85 %. Only one polarisation was sent, so the error of the other basis is
taken to be the same. A real control goes to the right setting in steps, and here it is there at once. The run is endless. And a real line does worse: the QKD system that ran
over presumably the first of these fibres, with a control, read 13.3 ± 9.6 % of its bits wrong (arXiv:2608.18869v2, Table I), which its authors put down to the speed of that
control together with polarisation mode dispersion.

### 9.12 By how much light to set the polarisers

Section 9.11 lets Bob set his polarisers by the light of one second. `/bb84` also asks for how long he should look. From the same two records, `tools/polarisation-drift/drift.py`
takes the error when he sets them by the mean light of the last $`L`$ seconds, for $`L`$ from 1 to 120 and a correction every 1, 10 or 60 seconds: $`w(L)`$. A bright
laser gives that mean almost exactly. A receiver that has $`N = n L`$ detected photons for it, a third in each of three bases, knows each Stokes parameter $`s_i`$ with a
variance of $`3 (1 - s_i^2)/N`$. Only the part across the light's direction turns the setting, and its mean square is

```math
\theta^2 = \frac{3}{N} \sum_i (1 - s_i^2)^2 , \qquad \langle \theta^2 \rangle = \frac{3}{N}\; 3 \left( 1 - \frac{2}{3} + \frac{1}{5} \right) = \frac{4.8}{N}
```

on average over the sphere. A setting that misses by the angle $`\theta`$ reads $`\sin^2(\theta/2) \approx \theta^2/4`$ of the bits wrong, so chance costs $`1.2/N`$, and the two add as two
chances to flip a bit do: $`w + (1 - 2w)\,1.2/N`$ (`lookError` in `src/lib/sim/polarisationDrift.ts`; a count drawn by lot gives the same within 6 % for 60 and for 300
photons). Dark counts and the key's other errors are left out.

With a laser the least error is at 5 seconds on both lines, 0.79 % and 0.42 % with a correction every second, against 0.88 % and 0.54 % by one second of light: a mean over the sway of
the line, which the spectrum shows. It has peaks near 0.17, 0.45 and 0.95 Hz on the line to Erfurt and near 0.44 and 1.97 Hz on the one to Nordhausen, whatever the wind, and the
strongest wind makes the first of them 4 and 9 times as high as the calm (on the second line all of that wind is of one day, measured some 60 km away). Each reading counts at its own
time in the spectrum: a tone sent through the times of the readings keeps its height. If that is the spans of the line swinging sideways, each is a string under the pull of its own
weight, $`H = m g l^2 / (8 d)`$ for a span $`l`$ that hangs through by $`d`$, and swings at

```math
f = \frac{1}{2l} \sqrt{\frac{H}{m}} = \sqrt{\frac{g}{32\, d}} .
```

That is a reading: the records do not say how the fibre is laid. It also takes the light to turn once with each swing; if it follows the stretch of the cable, twice in each
swing, the span hangs four times as far. `/bb84` draws such a span (`src/lib/three/spanScene.ts`): its $`d`$ belongs to the chosen pace and is to scale with the poles, and it swings with the
part of the measured minute at that pace, found by least squares (`swayAt`). That part is 5 % of the motion of the minute on the line to Erfurt at 0.17 Hz and 19 % on the other line at 0.44 Hz, and less at the faster paces. How long the spans are and how far they swing is not known.

### 9.13 The same setting on five undersea lines

Five lines under the Mediterranean give the other extreme (A. Mecozzi, doi:10.5281/zenodo.21397470, CC BY 4.0). Their transponders carry live traffic, and to read
it they work out how the line turns the polarisation; the record has that for 400 to 485 days. They see the whole turn $`R`$ of the sphere, where the polarimeter of section 9.11 saw one state. Let Bob
take the turn $`R_0`$ back and keep that setting. When the line has come to $`R_t`$, what is left is $`R_0^{-1} R_t`$, a turn by some angle $`A`$, and on average over every state that could be sent he reads

```math
w = \frac{1}{2} \left( 1 - \frac{\operatorname{tr} R_0^{-1} R_t}{3} \right) = \frac{1 - \cos A}{3}
```

of the bits wrong; if the turn has become any whatever, that is a half. `tools/polarisation-drift/undersea.py` averages the turns over each minute and keeps $`w`$ by the age of the setting:

| Setting is this old | Athens to Chania | Marseille to Genoa | Golfo Aranci to Rome | Haifa to Catania | Tel Aviv to Catania | Sundhausen to Erfurt | Sundhausen to Nordhausen |
|---|---|---|---|---|---|---|---|
| 5 minutes | 0.11 % | 0.17 % | 1.5 % | 0.25 % | 0.49 % | 11.7 % | 11.6 % |
| 1 hour | 1.4 % | 0.89 % | 8.2 % | 10.0 % | 13.5 % | 42.4 % | 39.1 % |
| 12 hours | 18.5 % | 7.0 % | 28.5 % | 46.9 % | 48.7 % | | |
| 24 hours | 8.2 % | 9.7 % | 33.0 % | 45.1 % | 48.4 % | | |
| 30 days | 48.2 % | 46.9 % | 50.2 % | 49.9 % | 50.0 % | | |

On average 11 % are passed after 6, 28, 3, 2 and 1 hours on the five. Four things bear on these numbers.

1. **Repeated values.** In places the files go on with the last turn and do not say so, for minutes or hours and at the longest for 13 to 60 days; by the article's account
   the 43 days between Marseille and Genoa were a cut cable. Counted as measured, they would be weeks without an error. Readings that repeat one turn for more than a minute are left out, 38 to 66 days of a file.
2. **Noise.** By single readings 0.025 % to 0.80 % of the bits would be wrong half a second after the setting. The mean of a minute takes most of that out, and with it whatever the line does within a minute.
   How much of it is the receiver's the record does not say.
3. **The whole line.** The turn is that of the fibre on the sea floor, the parts on land, the amplifiers and both ends. No QKD could run through the amplifiers, which keep no state of a single photon.
4. **Jumps.** Between Marseille and Genoa there are 832 minutes after each of which more than 5 % would be read wrong, 815 of them on weekdays, and between Golfo Aranci and Rome 862 and 823. Without the
   hours that have one the error after an hour is 0.39 % and 7.5 %.

On three of the lines the error comes back with time.

- **The sun's.** Within the first day the error between Athens and Chania is greatest after 13 hours, 18.6 %, and lowest again after 24; around the tenth day it is lowest after 240 hours. With the tides of the
  moon it would dip after 12.4 or 24.8 hours, and so after 248. Twelve hours after a setting made in June it is 29.0 %, in January 8.9 %, and then a day does not bring it back. That speaks for the warmth of the day on the parts of the line on land and in
  shallow water, which is a reading and not a measurement. The authors of the record put the daily pulses of this line near 0.5 mHz down to tides of the solid Earth, and its slow changes, which are
  what is counted here, to the local tides (Optica 13, 786 (2026)).
- **That of currents which the Earth turns.** From Haifa the error rises to 48.0 % after 9 hours and dips after 19, 38 and 58, the first time to 30.5 %; from Tel Aviv the return is weaker, to 41.4 % after 19 hours. The article has a period of
  19.8 hours in the spectrum of the line from Haifa and reads it as inertial currents, which the rotation of the Earth turns round in $`T = 2\pi / (2 \Omega \sin\varphi)`$, 19.7 hours at the latitude of Catania. The dips come
  somewhat earlier than its multiples, as the line drifts on meanwhile; from the first to the third it is twice 19.5 hours, counted in whole hours, which does not tell 19.7 from 19.8. They are found here by another way, and on the line from Tel Aviv as well. By the article
  the sediment on the seabed there couples both cables strongly to the ground and makes much noise at very low frequencies.

Between Marseille and Genoa and between Golfo Aranci and Rome the mean shows no return. On the line to Rome the article found swings of 2.03 hours and reads them as the water between Italy and Sardinia going to and fro.

---

## 10. CV-QKD beside classical channels: the curves on `/cv-qkd`

`/cv-qkd` draws the key rate of Gaussian-modulated coherent states, GG02, when classical
channels share the fibre: against length, against the classical channels' power, and step
by step as that power rises, in the browser. It is a teaching model, like section 9's. No
backend computes these rates, no key comes from them, and nothing in the running stack
reads them. The KME's `cvqkd` backend computes the special case of section 10.1 with a
perfect receiver and no classical channels. The decision records are in
[`decisions.md`](decisions.md).

On tab A the page runs the same link block by block (section 10.6): it draws a
block's symbols from a seeded generator, estimates the channel from the symbols the block
discloses, and computes a finite-size rate from the estimates. That is a simulation, not
a model evaluated once, and it has a reference and tests of its own.

| Where | File |
|---|---|
| Reference for the curves, standard library only | [`tools/cvqkd_wdm.py`](../tools/cvqkd_wdm.py) |
| Browser port | [`services/webui-frontend/src/lib/sim/cvqkdWdm.ts`](../services/webui-frontend/src/lib/sim/cvqkdWdm.ts) |
| Golden vectors, written by the reference | [`services/webui-frontend/src/lib/sim/cvqkdWdmGolden.json`](../services/webui-frontend/src/lib/sim/cvqkdWdmGolden.json) |
| Reference for the run (NumPy for its draws only) | [`tools/cvqkd_run.py`](../tools/cvqkd_run.py) |
| Browser port, run in a Web Worker | [`services/webui-frontend/src/lib/sim/cvqkdRun.ts`](../services/webui-frontend/src/lib/sim/cvqkdRun.ts) |
| Golden vectors, written by the reference | [`services/webui-frontend/src/lib/sim/cvqkdRunGolden.json`](../services/webui-frontend/src/lib/sim/cvqkdRunGolden.json) |

`tests/test_cvqkd_wdm.py` holds the reference to the sources and `cvqkdWdm.test.ts` the
browser port to the golden file; `tests/test_cvqkd_run.py` and `cvqkdRun.test.ts` do the
same for the run. All four run in CI.

### 10.1 The rate: reverse reconciliation and a trusted receiver

Alice draws both quadratures from a centred Gaussian of variance $`V_A`$ and Bob measures
one of them (homodyne) or both (heterodyne). In shot-noise units, with $`V = V_A + 1`$,
the channel's transmittance $`T`$ and its excess noise $`\xi`$ referred to its input, a
receiver of efficiency $`\eta`$ and electronic noise $`v_{\text{el}}`$ (per homodyne arm),
both trusted, adds the noise $`\chi_{\text{det}}`$ (Fossier *et al.* 2009, section II A):

```math
\chi_{\text{line}} = \frac{1}{T} - 1 + \xi, \qquad
\chi_{\text{hom}} = \frac{1 - \eta + v_{\text{el}}}{\eta}, \qquad
\chi_{\text{het}} = \frac{1 + (1 - \eta) + 2 v_{\text{el}}}{\eta}, \qquad
\chi_{\text{tot}} = \chi_{\text{line}} + \frac{\chi_{\text{det}}}{T}
```

The 1 in $`\chi_{\text{het}}`$ is the shot noise that measuring the second quadrature costs.
Alice and Bob's information, their Eqs. (1) and (3):

```math
I_{AB}^{\text{hom}} = \frac{1}{2}\log_2\frac{V + \chi_{\text{tot}}}{1 + \chi_{\text{tot}}}, \qquad
I_{AB}^{\text{het}} = \log_2\frac{V + \chi_{\text{tot}}}{1 + \chi_{\text{tot}}}
```

Under collective attacks Eve holds the purification of Alice and Bob's state, but not of
the receiver's noise. Her information on Bob's data is the Holevo bound, Eq. (7), with
$`G(x) = (x + 1)\log_2(x + 1) - x\log_2 x`$:

```math
\chi_{BE} = G\!\left(\tfrac{\lambda_1 - 1}{2}\right) + G\!\left(\tfrac{\lambda_2 - 1}{2}\right)
          - G\!\left(\tfrac{\lambda_3 - 1}{2}\right) - G\!\left(\tfrac{\lambda_4 - 1}{2}\right)
```

The symplectic eigenvalues of Alice and Bob's state are Eq. (9)'s, and those of the rest
once Bob has measured are Eq. (15)'s; the fifth is 1:

```math
\lambda_{1,2}^2 = \tfrac{1}{2}\left[A \pm \sqrt{A^2 - 4B}\right], \qquad
A = V^2(1 - 2T) + 2T + T^2(V + \chi_{\text{line}})^2, \qquad
B = T^2(V\chi_{\text{line}} + 1)^2
```

```math
\lambda_{3,4}^2 = \tfrac{1}{2}\left[C \pm \sqrt{C^2 - 4D}\right]
```

For homodyne detection, Eq. (16):

```math
C = \frac{V\sqrt{B} + T(V + \chi_{\text{line}}) + A\chi_{\text{hom}}}{T(V + \chi_{\text{tot}})}, \qquad
D = \sqrt{B}\,\frac{V + \sqrt{B}\chi_{\text{hom}}}{T(V + \chi_{\text{tot}})}
```

and for heterodyne detection, Eq. (17):

```math
C = \frac{A\chi_{\text{het}}^2 + B + 1 + 2\chi_{\text{het}}\left[V\sqrt{B} + T(V + \chi_{\text{line}})\right] + 2T(V^2 - 1)}{T^2(V + \chi_{\text{tot}})^2}, \qquad
D = \left(\frac{V + \sqrt{B}\chi_{\text{het}}}{T(V + \chi_{\text{tot}})}\right)^2
```

The rate, in bits per symbol, with the reconciliation efficiency $`\beta`$:

```math
K = \beta I_{AB} - \chi_{BE}
```

The homodyne half is also Qi *et al.* (2010), Eqs. (21) to (23), who take it, and their
receiver's values, from a field test by Fossier *et al.* (2009b). The code takes the smaller root of each pair as $`\lambda_2^2 = B/\lambda_1^2`$
and $`\lambda_4^2 = D/\lambda_3^2`$, which keeps its digits when $`A^2 \gg 4B`$.

**Near a double root**, $`C^2 \approx 4D`$, the square root of $`C^2 - 4D`$ keeps about
half the digits $`C`$ and $`D`$ have: their rounding error, a part in $`10^{16}`$, becomes a
part in $`10^8`$ of the roots. For heterodyne detection the difference of the two
eigenvalues has a closed form without that cancellation. With $`\lambda_3\lambda_4 = \sqrt{D}`$,

```math
C - 2\sqrt{D} = (\lambda_3 - \lambda_4)^2 = \left(\frac{\bigl[V - T(V + \chi_{\text{line}})\bigr]\chi_{\text{het}} + \sqrt{B} - 1}{T(V + \chi_{\text{tot}})}\right)^2
```

which follows from Eq. (17)'s $`C`$ and $`D`$ by algebra alone (`tests/test_cvqkd_wdm.py`
checks it in 50-digit arithmetic). Where $`C^2 - 4D`$ is below
$`10^{-8}C^2`$, the code takes $`\lambda_3`$ and $`\lambda_4`$ from that difference and their
product (since 2026-12-14); elsewhere it keeps the form above, so that no other value
changes in its last bit. The pure state, $`T = 1`$ and $`\xi = 0`$, is such a point: there
both eigenvalues are 1 and $`\chi_{BE}`$ is 0 exactly, where the form above put
$`\lambda_3`$ a part in $`10^8`$ above 1 and $`\chi_{BE}`$ up to $`1.52\times10^{-7}`$ bit
below 0 (section 10.8). The homodyne pair and Alice and Bob's pair need no such form there:
their $`C`$ and $`D`$, and $`A`$ and $`B`$, are 2 and 1 to the last bit at the pure state.

**The backend's rate is a special case.** With $`\eta = 1`$ and $`v_{\text{el}} = 0`$,
$`\chi_{\text{hom}} = 0`$, one of $`\lambda_{3,4}`$ is 1 and the other is
$`\sqrt{V(V\chi_{\text{line}} + 1)/(V + \chi_{\text{line}})}`$: this is
`gg02_asymptotic_skr` in `services/bb84-kme/app/backends/cvqkd_backend.py`, which counts
every noise as Eve's. `tests/test_cvqkd_wdm.py` checks that the two agree on a grid.

### 10.2 Raman noise from classical channels in the same fibre

A classical channel scatters light at every wavelength by spontaneous Raman scattering,
and what falls in the quantum channel's band reaches the receiver. The receiver's local
oscillator selects one mode of one polarisation, so only the Raman light in that mode
counts: a spectral density $`p`$ per unit wavelength is $`p\lambda^2/c`$ per hertz, and
over the photon energy $`hc/\lambda`$ that is $`p\lambda^3/(hc^2)`$ photons per second per
hertz, which is photons per mode, both polarisations together. The local oscillator takes
half, and chaotic light of $`\langle n\rangle`$ photons in a mode adds $`2\langle n\rangle`$
to a quadrature's variance (Kumar *et al.* 2015, Eq. (5)), so the excess noise at the
receiver's input is the both-polarisation count itself.

With a Raman coefficient $`\beta_R`$ (per km per nm, the same for every channel), the
fibre's loss $`\alpha`$ (the same at every wavelength) and the summed launch power
$`P_f`$ of the channels that run with the quantum signal and $`P_b`$ of those that run
against it, light scattered at $`z`$ from Alice's end is (Kumar *et al.*, Eq. (6), without
its factor $`\tfrac12`$; Qi *et al.* 2010, Eqs. (5) and (6)):

- forward: scattered from $`P_f e^{-\alpha z}`$, with $`L - z`$ still to go, so
  $`P_f\beta_R e^{-\alpha L}\,\mathrm{d}z`$ arrives from every $`\mathrm{d}z`$ alike;
- backward: scattered from $`P_b e^{-\alpha y}`$ at a distance $`y`$ from Bob, with $`y`$ to
  come back, so $`P_b\beta_R e^{-2\alpha y}\,\mathrm{d}y`$, gathered at Bob's end.

```math
\xi_{\text{rx}}^{\text{fwd}} = \frac{\lambda^3}{hc^2}\,\beta_R\,P_f\,L\,e^{-\alpha L}, \qquad
\xi_{\text{rx}}^{\text{bwd}} = \frac{\lambda^3}{hc^2}\,\beta_R\,P_b\,\frac{1 - e^{-2\alpha L}}{2\alpha}
```

The forward noise at the receiver is largest at $`L = 1/\alpha`$, 21.7 km at 0.2 dB/km, and
the backward noise rises to $`\lambda^3\beta_R P_b/(2\alpha hc^2)`$; the one's peak is
$`2/e`$ of the other's plateau, whatever the coefficient. Referred to the channel input,
over the fibre's transmittance $`T = e^{-\alpha L}`$, the receiver's own efficiency and the
demultiplexer's, which is part of it, cancelling (Kumar *et al.*, Eq. (7); Qi *et al.*,
Eq. (24)):

```math
\xi_R = \frac{\xi_{\text{rx}}^{\text{fwd}} + \xi_{\text{rx}}^{\text{bwd}}}{T}
      = \frac{\lambda^3}{hc^2}\,\beta_R\left[P_f L + P_b\,\frac{\sinh\alpha L}{\alpha}\right], \qquad
\xi = \xi_0 + \xi_R
```

where $`\xi_0`$ is the system's own excess noise. At a fixed launch power the forward term
grows with the length, and the backward one as $`\sinh\alpha L`$, faster. Qi *et al.* set the
classical power at the fibre's far end instead (their point B), so the launch power is that
over $`T`$; the page offers both.

**What is Eve's.** The Raman noise is counted as Eve's, as all the channel's noise is under
the strict assumption of ETSI GR QKD 003 (V2.1.1, section 5.2.5), and as ITU-T X.1711
(section 7.4.2) counts every noise in parameter estimation. The receiver's efficiency and
electronic noise are trusted, which that clause asks a model to state.

**How the noise is counted.** Kumar *et al.* and Qi *et al.* count the Raman light in the
mode the local oscillator selects, and Kawakami *et al.* (2025) the same, from an in-band
power measured in a bandwidth equal to the symbol rate. Laudenbach *et al.* (2018),
Eq. (9.63), count twice as much, for a receiver whose electrical bandwidth doubles (their
note 23), as an RF heterodyne's does by taking in its image band. This page follows the
first, whose numbers section 10.4 reproduces; doubling the coefficient, the control there,
is the same as the second.

### 10.3 What the page computes from them

- **The longest fibre with key**, with and without the classical channels: the first length
  without key on a 1 km grid, then bisection, given to the hundredth of a kilometre below.
- **The excess noise at which the key ends** at the chosen length: the rate falls as
  $`\xi`$ rises (checked on a grid), so bisection to a relative $`10^{-12}`$.
- **The highest power per channel with key** there: $`\xi_R`$ is linear in that power, so it
  is the null-key excess noise less $`\xi_0`$, over the Raman noise of one watt.
- **The what-if powers**: the power per channel from -20 to +10 dBm in 5 dB steps at the chosen
  length, each one's Raman noise, total and rate. The physical layer (section 10.12) draws one of
  them when its own control picks it, a what-if at that length and not a time sequence (the Run bar
  does not drive it), and the logs list them all.

### 10.4 Golden vectors and checks

The page starts at Qi *et al.*'s parameters (Table 2): homodyne, $`V_A = 10`$,
$`\eta = 0.71 \times 0.6`$ (the demultiplexer's transmittance and Bob's),
$`v_{\text{el}} = 0.01`$, $`\xi_0 = 0.01`$, $`\beta = 0.9`$, 0.21 dB/km,
$`\beta_R = 4\times10^{-9}`$ per km per nm, and the quantum channel at 1550 nm, which their
simulation does not state (their experiment's, 1554.94 nm, gives 31.79 and 9.84 km below,
within the same tolerance).

| Source | Quantity | The source | This model | Tolerance |
|---|---|---|---|---|
| Qi *et al.* (2010), Fig. 4 | Longest fibre with key, no classical channel | 50.65 km | 50.67 km | 0.5 km |
| | ... one channel at 0 dBm at the far end | 31.84 km | 31.84 km | 0.5 km |
| | ... 38 channels at 0 dBm each | 9.91 km ("around 10 km") | 9.89 km | 0.5 km |
| | Rate with no channel at 10, 20 and 30 km | 0.1747, 0.05817, 0.01937 | 0.1768, 0.05871, 0.01935 | 5 % |
| Hajomer *et al.* (2025), 120 km (conditions from Table 1, rate from the text) | Rate at 125 MBaud, heterodyne | 48.3 kbit/s | 48.08 kbit/s | 1 % |
| Aldama *et al.* (2025), 11 km, Table 1 | Rate at 8 MBaud, heterodyne | 156 kbit/s | 166 kbit/s | 152 to 180, what the table's rounding leaves |
| Kumar *et al.* (2015), text and Fig. 2b | Where the forward noise peaks | "1/α ∼ 21 km"; fits read at 21.7 and 20.6 km | 21.71 km | 1.5 km |
| | The forward peak over the backward plateau | fits read at 0.706 (8 mW) and 0.714 (5 mW) | $`2/e = 0.736`$ | 5 % |
| | 0 dBm over 25 km, forward and backward | "~1.3e-3" and "~1.6e-3" SNU | 1.43e-3 and 1.77e-3 | 12 % |

Fig. 4 of Qi *et al.* and Fig. 2b of Kumar *et al.* were read from the pixels of their arXiv
HTML renderings: the last pixel of each curve, and its height on the log axis, at 0.11 km a
pixel for Fig. 4. Qi *et al.*'s adjacent-channel curve and their 100 MHz receiver's are not
used: the first needs the amplifier's gain and the second the receiver's values, which the
paper does not give.

**Hajomer *et al.*'s excess noise is at the channel's output.** Their Table 1 gives it at the
channel output after back-propagating with the trusted efficiency, so referred to the input
it is 0.444 mSNU over $`T = 0.0096`$. Read as the input's, the rate would be 285 kbit/s; with
the receiver untrusted, 50.8 kbit/s; both miss the reported 48.3 kbit/s by far more than the
tolerance. The table gives $`T`$ to two digits, which alone moves the rate by 3 %; the model is
within 0.5 %. They saw no effect of their 17 CWDM channels on the excess noise, so this row
checks the heterodyne rate and not the Raman noise.

**Aldama *et al.*'s row is a measured link with every value printed**, in arXiv:2412.03208v2:
$`V_A = 2.778`$, $`\eta = 0.296`$, $`v_{\text{el}} = 0.013`$, $`T = 0.624`$, $`\beta = 0.95`$ and a
total excess noise of 0.027 SNU at Bob, which is $`0.027/(\eta T) = 0.146`$ at the channel's input.
Nothing is fitted. The rate is a small difference of two larger numbers, so half a unit in the last
digit of the five measured values moves it between 152 and 180 kbit/s, and the test asks no more than
that. With the efficiency or the whole receiver untrusted there is no key; with the noise read as the
input's or the channel output's the rate is over twice theirs. Their rate is itself a calculation from
measured parameters: no key was distilled.

**Kumar *et al.*'s section III numbers are to two digits.** With no demultiplexer loss, as that
section assumes, the model is 10 % above both, and their ratio, 0.809, is the paper's 0.81;
with the 0.5 dB loss of their add-drop modules (section IV) both round to the paper's
numbers. Which they used is not stated, hence 12 % and no stronger claim.

**The controls.** A Raman coefficient twice the sources', which is also what counting the noise
as Laudenbach *et al.* do would give, ends Qi *et al.*'s one-channel curve at 27.46 km and the
38-channel curve at 6.83 km, 4.4 and 3.1 km off the figure, and puts Kumar *et al.*'s section III
numbers 2.2 times off; each fails its test.

`tests/test_cvqkd_wdm.py` also holds the reference to what does not use its closed forms:

- **The rate against the state.** The covariance matrices of Fossier *et al.*, Eqs. (8) to
  (14), built and conditioned numerically (the receiver a beam splitter of transmission
  $`\eta`$ mixing in half of an EPR pair whose variance gives $`v_{\text{el}}`$), give
  $`I_{AB}`$ and $`\chi_{BE}`$ to $`10^{-8}`$ for both detections at six sets of parameters.
- **The Raman noise against its integral**, along the fibre by Simpson's rule, to $`10^{-9}`$.
- **The backend's rate**, as section 10.1 says.
- **The double root.** The square that $`C - 2\sqrt{D}`$ is, in 50-digit arithmetic at 500
  points; the pure state's $`\chi_{BE}`$, 0 exactly for both detections at 324 sets of
  $`V_A`$, $`\eta`$ and $`v_{\text{el}}`$ (and in `cvqkdWdm.test.ts`, the port's); and the
  covariance matrices' bound where the heterodyne pair has a double root above 1, at $`T = 1`$
  with $`V = \chi_{\text{het}}`$.

### 10.5 What this model does not include

- **Finite-size effects, in the curves.** Every rate of sections 10.1 to 10.4 is asymptotic;
  the papers' finite-size keys (Kumar *et al.*'s 24.11 kbit/s, Hajomer *et al.*'s at 100 km)
  are reported on the page, not computed. The run of section 10.6 computes a finite-size
  rate of its own, under its own assumptions, and reproduces none of those.
- **Discrete modulation.** QPSK and other constellations need their own proofs, numerical in
  Lin, Upadhyaya and Lütkenhaus (2019); Kawakami *et al.*'s and Eriksson *et al.*'s results
  are reported on the page, not computed.
- **Other noise.** Four-wave mixing, leakage through the demultiplexer, the lasers'
  sidebands, cross-phase modulation and amplifier noise: Kumar *et al.* estimate each below
  the smallest system excess noise they could observe, $`10^{-3}`$ SNU (their Appendix A),
  and Kawakami *et al.* found four-wave mixing negligible from 20 km on. Phase noise and the
  receiver's own noise beyond $`\eta`$ and $`v_{\text{el}}`$ are in $`\xi_0`$.
- **The Raman spectrum.** One coefficient for every channel and one loss for every
  wavelength. In fibre the coefficient depends on the two wavelengths (Kumar *et al.* measured
  $`1.5\times10^{-9}`$ to $`3.1\times10^{-9}`$ per km per nm across the C band for a quantum
  channel at 1531.12 nm), Stokes scattering exceeds anti-Stokes, and the loss differs from
  band to band, which is what Kawakami *et al.*'s S-band channel uses.
- **More than one span.** No amplifiers, no add-drop multiplexers along the way.
- **A channel plan, a power limit or a comparison of systems.** No standard sets the first
  two (ETSI GS QKD 012 V1.1.1, section 5.3.3, describes the fully multiplexed layout without
  numbers, and ETSI's work item on power limits in a shared fibre, GS QKD 006, stopped in
  2013), and a curve's reach is a statement about these formulas at these parameters.

### 10.6 The run: symbols, parameter estimation and a finite-size rate

The run on tab A of `/cv-qkd` takes the link of sections 10.1 and 10.2 at one length and
passes blocks of symbols through it. Everything in it is drawn or computed in the browser:
no light is sent, neither reconciliation nor privacy amplification is run, and its key
store is a count of bits. Its two sources were read in their arXiv versions, whose
equation numbers these are:

- A. Leverrier, F. Grosshans, P. Grangier, Phys. Rev. A **81**, 062343 (2010),
  arXiv:1005.0339v2, "Leverrier *et al.*" below;
- P. Jouguet, S. Kunz-Jacques, E. Diamanti, A. Leverrier, Phys. Rev. A **86**, 032309 (2012),
  arXiv:1206.6357v1, "Jouguet *et al.*" below.

**A symbol.** Alice draws $`x_A`$ and $`p_A`$ from a centred Gaussian of variance $`V_A`$.
For each quadrature Bob measures, his value is the normal linear model of Leverrier
*et al.*, Eq. (17), with a trusted receiver as in Jouguet *et al.*, Eq. (20):

```math
y = t\,x + z, \qquad t = \sqrt{\frac{\eta T}{k}}, \qquad
z \sim \mathcal{N}\!\left(0, \sigma^2\right), \qquad \sigma^2 = 1 + v_{\text{el}} + t^2\xi
```

in shot-noise units, the 1 being the shot noise. With homodyne detection $`k = 1`$: Bob
measures one quadrature of each symbol, chosen at random, and Alice keeps her value of that
quadrature. With heterodyne detection $`k = 2`$: the signal is split in two, each half goes
to a homodyne receiver of efficiency $`\eta`$ and electronic noise $`v_{\text{el}}`$, and a
symbol gives two pairs $`(x, y)`$. The heterodyne form is this document's: an arm's output
has variance $`\tfrac{\eta}{2}(TV_A + 1 + T\xi) + (1 - \tfrac{\eta}{2}) + v_{\text{el}}`$. It is
section 10.1's model, since

```math
\frac{t^2 V_A}{\sigma^2} = \frac{V_A}{1 + \chi_{\text{tot}}}, \qquad
I_{AB} = \frac{k}{2}\log_2\!\left(1 + \frac{t^2 V_A}{\sigma^2}\right)
```

for both detections, which the tests check against `cvqkdWdm.ts` to $`10^{-12}`$.

**A block.** Of the $`N`$ symbols of a block a share is disclosed for parameter estimation
and the others are kept for the key. Below, $`m`$ is the number of pairs the estimation
has, $`k`$ times the disclosed symbols, and $`n`$ the number of raw-key values, $`k`$ times the
kept symbols: the sources count pairs and values too (Leverrier *et al.*: "$`N`$ random
coherent states (or $`N/2`$ for protocols with heterodyne detection)").

**The estimators** are the maximum-likelihood ones of the normal linear model (Leverrier
*et al.*, Eq. (20); Jouguet *et al.*, Eqs. (22) and (23)):

```math
\hat t = \frac{\sum_i x_i y_i}{\sum_i x_i^2}, \qquad
\hat\sigma^2 = \frac{1}{m}\sum_i \left(y_i - \hat t x_i\right)^2
```

They are independent, $`\hat t`$ normal about $`t`$ with variance $`\sigma^2/\sum x_i^2`$ and
$`m\hat\sigma^2/\sigma^2`$ chi-squared with $`m - 1`$ degrees of freedom (Eq. (21); Eqs. (26)
and (27)). So $`\hat\sigma^2`$ is low by $`\sigma^2/m`$ on average, which is under a part in
$`10^6`$ at the block sizes that give key. From them, with the receiver's efficiency, its
electronic noise and the shot noise taken as calibrated:

```math
\hat T = \frac{k\,\hat t^{\,2}}{\eta}, \qquad
\hat\xi = \frac{\hat\sigma^2 - 1 - v_{\text{el}}}{\hat t^{\,2}}
```

Jouguet *et al.* estimate the shot noise too, from a second set of data with the channel
closed (their Eqs. (19), (21) and (24)), and carry the uncertainty of $`\eta`$ and
$`v_{\text{el}}`$; the run does neither.

**The bounds** are the sources' normal approximations for many pairs (Leverrier *et al.*,
Eq. (22); Jouguet *et al.*, Eqs. (28) and (29)), each one-sided at $`\varepsilon_{\text{PE}}/2`$:

```math
t_{\min},\, t_{\max} = \hat t \mp z\sqrt{\frac{\hat\sigma^2}{m V_A}}, \qquad
\sigma^2_{\min},\, \sigma^2_{\max} = \hat\sigma^2 \mp z\,\hat\sigma^2\sqrt{\frac{2}{m}}, \qquad
\tfrac{1}{2}\left[1 - \operatorname{erf}\!\left(z/\sqrt{2}\right)\right] = \frac{\varepsilon_{\text{PE}}}{2}
```

($`z \approx 6.47`$ for $`\varepsilon_{\text{PE}} = 10^{-10}`$; Leverrier *et al.* give 6.5.
As printed in both arXiv versions the definition of $`z`$ has a bracket missing or
misplaced; this is the form that number satisfies.) The transmittance and the excess noise follow:
$`T_{\min} = k\,t_{\min}^2/\eta`$, and $`\xi_{\max} = (\sigma^2_{\max} - 1 - v_{\text{el}})/t_{\min}^2`$,
the largest excess noise in the rectangle. Where $`t_{\min} \le 0`$ nothing bounds the
transmittance above zero, and the block gives no key.

**The rate** is Leverrier *et al.*'s Eq. (10), which Jouguet *et al.* take over as Eq. (33),
in bits per symbol sent:

```math
K_{\text{fin}} = \frac{n}{kN}\left[\beta I_{AB} - S_{\varepsilon_{\text{PE}}} - k\,\Delta(n)\right], \qquad
\Delta(n) = 7\sqrt{\frac{\log_2(2/\bar\varepsilon)}{n}} + \frac{2}{n}\log_2\frac{1}{\varepsilon_{\text{PA}}}
```

$`I_{AB}`$ is taken at the estimates, as what reconciliation works on, and $`\beta`$ is an
input. $`S_{\varepsilon_{\text{PE}}}`$ is the largest Holevo bound $`\chi_{BE}`$ of section 10.1 in
the confidence region. $`\Delta(n)`$ is their Eq. (4), $`(2\dim\mathcal{H}_X + 3)`$ times the
square root, with the dimension of the raw key's variable taken as 2: they take
$`\dim\mathcal{H}_Y = 2`$ for the reverse-reconciled key, "since for all continuous-variable
protocols we consider, the raw key is encoded on bits", which gives the 7 of their Eq. (32). With
heterodyne detection a symbol gives two raw-key values, hence $`k\,\Delta(n)`$ per symbol,
$`I_{AB}`$ and $`\chi_{BE}`$ being per symbol in section 10.1; that reading of their "$`N/2`$" is
this document's. $`n/(kN)`$ is the share of the symbols kept. A block whose bracket is not positive
gives no key: as in their outline of the protocol, Alice and Bob abort before
reconciliation. Otherwise privacy amplification would leave
$`\lfloor K_{\text{fin}} N\rfloor`$ bits, which is what the key store counts.

The failure probabilities are those of their Eq. (5),
$`\varepsilon = \varepsilon_{\text{PE}} + \varepsilon_{\text{EC}} + \bar\varepsilon + \varepsilon_{\text{PA}}`$;
the run has no $`\varepsilon_{\text{EC}}`$, since it reconciles nothing. The page starts at
their Eq. (33): half of the block disclosed and every $`\varepsilon`$ at $`10^{-10}`$, with
$`N = 10^8`$, the shortest block of their figures.

**Where this departs from the source: the worst case.** Leverrier *et al.* evaluate the
Holevo bound at the corner $`(t_{\min}, \sigma^2_{\max})`$ of the confidence region (their
Eq. (19)), on the ground that it falls as $`t`$ rises at a fixed $`\sigma^2`$ and rises with
$`\sigma^2`$ at a fixed $`t`$ (their Eq. (18): "One can in particular check numerically").
For this model the second holds everywhere it was checked (`cvqkdRun.test.ts` and
`tests/test_cvqkd_run.py`, 2,880 points over both detections). The first does not: at a fixed
$`\sigma^2`$ the bound falls as $`t`$ rises only at high transmittance, and rises below it.

| Receiver | The bound falls as $`t`$ rises above |
|---|---|
| Perfect, loss alone ($`\eta = 1`$, $`v_{\text{el}} = 0`$, $`\xi = 0`$), $`V_A`$ from 0.3 to 40 | $`T = 0.56`$ to 0.50 |
| The page's (Qi *et al.*'s), homodyne, its defaults | $`T = 0.63`$, 9.6 km |
| The page's, heterodyne | $`T = 0.70`$, 7.4 km |

It cannot hold at every transmittance: a fibre that passes nothing leaves Bob shot noise
alone, of which an eavesdropper knows nothing, and a fibre without loss or noise leaves no
eavesdropper, so along a channel with loss alone the bound is zero at both ends and must
rise from the first. So the run takes the largest bound across the whole interval
$`[t_{\min}, t_{\max}]`$ at $`\sigma^2_{\max}`$, at 65 equally spaced values of $`t`$ (the
transmittance held to 1 and the excess noise to 0 where a value of $`t`$ would pass them),
which adds $`t_{\max}`$ to the bounds it relies on: three one-sided bounds, which hold
together except with probability $`3\varepsilon_{\text{PE}}/2`$ at most, by the union bound.
The result is never below the corner's bound, so the rate is never above what the source's
recipe gives. At the page's defaults at 20 km the largest bound is at $`t_{\max}`$, and the
rate is 0.01740 bits per symbol against the corner's 0.01778 for $`N = 10^8`$, 2.2 % less;
0.17 % less for $`10^{10}`$ and 0.016 % for $`10^{12}`$. The page shows both bounds for the
latest block.

**How a block is drawn.** A block's symbols come from a mulberry32 generator seeded from
the run's seed and the block's number, so a block is the same on every machine, and
`?seed=` in the address pins the run. The generator has one cycle of $`2^{32}`$ states,
and the seed only says where on it a block starts, so two blocks can read some of the same
draws: about 1,200 homodyne blocks of a million symbols, half of them disclosed, go once
round it. In section 10.9's Kolmogorov-Smirnov test, whose blocks have 100,000 disclosed
symbols, 146 pairs of its 1,000 homodyne blocks overlap, and 162 of its heterodyne ones.
Nor are its draws quite even. Counted once over every state, a pulse of `/bb84`'s default
channel, whose CPU engines use the same generator, clicks 0.10 % more often than
$`Q_\mu`$. The clicks of one round of a million pulses spread by 0.4 %, so that a round
does not show it and the average of hundreds does. The variances of the two normals it
gives at a time are off by 0.007 % and −0.012 %, together by −0.002 %, less than the
average of a thousand blocks shows.
Statistics over thousands of blocks belong in `tools/cvqkd_run.py`, whose generator is
NumPy's. Normals are drawn by Box and Muller's transform from 53-bit uniforms. Up to a
million disclosed symbols, each is drawn: Alice's two quadratures, Bob's choice of
quadrature (homodyne), and the noise. Above that only the block's leading 400 are, for the
phase-space plot, and the sums of the others are drawn at once from their exact
distributions:

```math
\textstyle\sum x^2 = V_A\,\chi^2_m, \qquad
\sum x z = \sigma\sqrt{\textstyle\sum x^2}\;u, \qquad
\sum z^2 = \sigma^2\left(u^2 + \chi^2_{m-1}\right), \qquad u \sim \mathcal{N}(0, 1)
```

with the two chi-squared draws and $`u`$ independent: given the $`x`$, the noise splits into
its part along them and the rest. Then $`\sum xy = t\sum x^2 + \sum xz`$ and
$`\sum y^2 = t^2\sum x^2 + 2t\sum xz + \sum z^2`$. The chi-squared draws are Marsaglia and
Tsang's (2000). This is not a surrogate: the sums have the distribution they would have
had, which the tests below check, and the sums of a block of $`10^{12}`$ symbols cost three draws. The
symbols kept for the key are never drawn, since nothing reconciles them. The estimates
the page plots for all blocks so far together are the same estimators on the pooled sums;
the key of a block is computed from that block alone.

**What the page draws from it.** A figure of the seven stages, of which only those the
latest block computed are lit: all seven for a block with key, the four up to parameter
estimation for one without. The block's leading symbols in phase space, as sent and as
measured, with circles at one standard deviation of Alice's modulation, of Bob's values,
of the shot noise, and of the noise about where one symbol lands. The estimates of $`T`$ and
$`\xi`$ block by block with their bounds. The Wigner function at the fibre's output, in units
where the vacuum's variance is 1, of one symbol's state and of the average over Alice's
modulation,

```math
W(x, p) = \frac{1}{2\pi v}\exp\!\left[-\frac{(x - x_0)^2 + (p - p_0)^2}{2v}\right], \qquad
v = 1 + T\xi \ \text{about}\ \sqrt{T}\,(x_A, p_A), \qquad v = TV_A + 1 + T\xi \ \text{about the origin}
```

which is the model's two Gaussians and not a reconstruction from the symbols. And the
finite-size rate against length with the estimators at their expected values (their
Eq. (30)), beside the asymptotic rate and the kept share of it.

**Checks.** The thresholds were written into the tests before either implementation was
first run against them, from the closed forms and the size of each sample; the tolerance
of the last row was set knowing the closed form's value at the page's defaults.

| What | Threshold | Measured, browser port (seed 20261213) |
|---|---|---|
| The mean of each of $`\hat t`$, $`\hat\sigma^2`$, $`\hat T`$, $`\hat\xi`$ and $`\sum x^2/m`$ over 2,000 blocks of 2,000 disclosed symbols, each drawn, and over 4,000 blocks of 500,000, their sums drawn, both detections | within 4 standard errors of the true value, the standard error from the closed-form variance | between -1.46 and 2.43 standard errors, 20 means |
| The share of 4,000 blocks in which each one-sided bound holds, $`\varepsilon_{\text{PE}} = 0.1`$ and 0.01 | within $`4\sqrt{p(1 - p)/4000}`$ of $`p = 0.95`$ and 0.995 | 0.948 to 0.955 (tolerance 0.014); 0.993 to 0.998 (tolerance 0.0045) |
| The sums drawn at once against every symbol drawn: two-sample Kolmogorov-Smirnov statistic of $`\hat t`$, $`\hat\sigma^2`$ and $`\sum x^2/m`$, 1,000 blocks each | below 0.0872, the 0.1 % critical value | 0.017 to 0.060 |
| The control: the same against a link with 5 % more noise | above 0.3 | 0.73 and 0.89 |
| The finite-size rate with the estimators at their expected values against the kept share of the asymptotic rate, 12,288 links and blocks | never above | never above |
| Drawn blocks of $`10^6`$ to $`10^{12}`$ symbols at the page's defaults against the asymptotic rate | none above | none of 3,060 |
| The rate per kept symbol at $`N = 10^{12}`$ against the asymptotic rate | within 1 %, and rising with $`N`$ | 0.26 % below (homodyne), 0.51 % (heterodyne); drawn blocks 0.19 % to 0.63 % below |
| The browser port against the reference: quantiles, corrections, estimates and rates at 102 links and blocks, 45 sets of sums and the page's curves | relative $`10^{-9}`$ | within it |

`tests/test_cvqkd_run.py` repeats these, but for the last, on the reference with NumPy's
generator, with which the browser's shares nothing, and holds the reference to what the
first source says of its own formulas: that $`\Delta(n)`$ is above 0.01 for raw keys shorter
than $`10^7`$, and its Eq. (27), $`\Delta_m\xi \approx z\sqrt{2}/(T\sqrt{m})`$, to 1 %.

**Against published rates.** Two experiments of one laboratory, both with homodyne detection, print
what their finite-size rate needs and state the formula, which is Leverrier *et al.*'s, with every
symbol used both for the estimation and for the key
(`tests/test_cvqkd_finite_size_against_published_rates.py`, since 2026-12-28, which holds the criteria).

| Source | Quantity | The source | This code |
|---|---|---|---|
| Zhang *et al.* (2020), Table I, six fibres from 27.27 to 202.81 km | Worst-case excess noise, SNU | 0.0016, 0.0037, 0.0058, 0.0085, 0.0219, 0.0383 | the same to the last digit, with the $`10^{12}`$ symbols the paper states for the last and $`10^{11}`$ for the others, whose number it does not state |
| | Finite-size rate, bit/s | 278,000; 62,000; 42,800; 11,800; 318.85; 6.214 | within 1 %, and within the table's rounding, with the Holevo bound at the estimated $`T`$ |
| Zhang *et al.* (2019), 48 blocks over 11.62 dB in Guangzhou | Asymptotic less finite-size rate, kbit/s | 1.658423906 in every row | the same ten digits, from $`\Delta(10^{10})`$ |
| | Asymptotic and finite-size rates, kbit/s | 5.52 to 9.32 and 3.86 to 7.66 | within 0.05 % and 0.1 % |

With the run's own worst case, the largest bound over the interval of $`t`$, the rate is that of the 2020
table to 0.5 % on the four shorter fibres, 5 % below it at 140.52 km and 2.6 % below at 202.81 km: the
price of the departure described above. The two papers differ in what they trust. The 2020 table is met
with the receiver's electronic noise trusted, and missed by 1 to 15 % with it given to Eve. In the 2019
paper the mode that carries that noise is Eve's (its appendix C); its rows are met that way, and missed
by 19 to 41 % with the noise trusted, which is how they were first tried. That paper's other table, 48
blocks over 12.48 dB in Xi'an, is not used: it does not print the modulation variance, which varies from
row to row when it is worked out from the signal-to-noise ratio, and 30 of the 48 rates are then more
than 2 % off, on both sides.

**What that leaves.** For heterodyne detection the only outside statement found is that
$`3.08\times10^6`$ symbols restrict Aldama *et al.*'s link to "a few km": the run's reach there is
4.75 km with half the symbols disclosed and the noise at Bob as measured. That $`k\,\Delta(n)`$ is the
correction per heterodyne symbol, and the share $`n/(kN)`$ of a block that is split, are held to
nothing outside this document.

**A figure that does not agree with its caption.** Jouguet *et al.*'s Fig. 3 draws this rate for blocks of
$`10^6`$ to $`10^{10}`$. Read from the vector drawing in the paper's arXiv source, its asymptotic curve is at
0.6315 bit per pulse at 0 km, above the $`\beta I_{AB} = 0.621`$ of the parameters in its caption, so no
bound on Eve's information gives it; at 120 km this code is 2.5 times above it. None of the single changes
of a parameter that were tried brings the two together, and its finite curves are not used.

**What the run does not include.**

- **Reconciliation.** $`\beta`$ is an input and no code is run. The 7 of $`\Delta(n)`$ is for a raw
  key of one bit per value; where $`\beta I_{AB}`$ per value is above one bit, on short fibres at
  the page's $`V_A`$, the dimension is larger and the correction with it, so the rate there is
  optimistic.
- **Privacy amplification and a key.** The run counts bits. No key is made, held or
  delivered, and no key-delivery interface is modelled: what a key manager and a tunnel do
  with keys is `/e2e`'s simulation.
- **The receiver's signal processing.** No pilot, no phase recovery, no digitiser; a symbol
  is one draw of the linear model. Phase noise is in $`\xi_0`$.
- **Calibration.** The shot noise, $`\eta`$ and $`v_{\text{el}}`$ are known exactly; the
  modulation variance is the one set, and $`\sum x^2/m`$ is shown beside it.
- **A proof beyond collective attacks.** The rate assumes collective attacks and, for the
  estimation, a Gaussian channel, which Jouguet *et al.* call "an assumption justified in
  practice but not by current proof techniques". It is not a composable security proof and
  does not cover general attacks; the later analyses that do have other formulas, and the
  page computes none of them.
- **Few pairs.** The bounds are approximations, Leverrier *et al.*'s "in the limit of large $`m`$". The
  page accepts blocks down to $`10^4`$ symbols, where they are rougher: at 2,000 pairs the
  upper bound on $`\sigma^2`$ holds in 94.1 % of blocks for a nominal 95 %, at 10,000 in
  94.6 %, at 500,000 in 94.9 % (four million draws of the chi-squared distribution each).

### 10.7 The same rate on `/qkd-protocols`

The continuous-variable view of `/qkd-protocols` draws section 10.1's rate with no
classical channel, for a homodyne and a heterodyne receiver at once, from the same
functions and the same starting parameters. At Qi *et al.*'s parameters the homodyne
curve ends at 50.67 km, as on `/cv-qkd`, and the heterodyne curve at 43.21 km. The
comparison view draws the two beside section 9's curves over that section's fibre,
0.2 dB/km in place of 0.21: the rate depends on the fibre through $`T`$ alone, so each
curve's end moves in proportion, to 53.21 and 45.37 km. `tests/test_qkd_protocols_views.py`
takes the four lengths from the reference, `tools/cvqkd_wdm.py`.

**The comparison compares formulas.** Section 9's curves are in bits per pulse (per pair
of pulses for MDI-QKD) with the intensity chosen afresh at each length, and section 10.1's
in bits per symbol at one modulation variance. Neither curve's model has a clock rate, a
finite key or an attack beyond its own (the finite-size rate of section 10.6 belongs to
`/cv-qkd`'s run and is not drawn here), so the chart says nothing of bits per second, of a
block of data or of which family suits a link, and the page says so on the chart.

**The idealised round.** The view also plays one round at a time, as section 9's view
does: a channel with $`T = 1`$ and $`\xi = 0`$ and a receiver with $`\eta = 1`$ and
$`v_{\text{el}} = 0`$, so that only shot noise is left. Referred to the channel input,
section 10.1's $`\chi_{\text{tot}}`$ is then 0 for homodyne detection and 1 for
heterodyne detection, the unit that measuring the second quadrature costs, and Bob reads

```math
q_B = q_A + n, \qquad \operatorname{Var}(n) = 1 + \chi_{\text{tot}} =
\begin{cases} 1 & \text{homodyne, one quadrature} \\ 2 & \text{heterodyne, each of the two} \end{cases}
```

with $`q_A`$ drawn from a Gaussian of variance $`V_A`$. The information of such a round is
section 10.1's at these values,

```math
I_{AB}^{\text{hom}} = \tfrac{1}{2}\log_2(1 + V_A), \qquad
I_{AB}^{\text{het}} = \log_2\!\left(1 + \frac{V_A}{2}\right)
```

1.730 and 2.585 bits per symbol at $`V_A = 10`$, with $`\chi_{BE} = 0`$: a channel without
loss leaves an eavesdropper nothing. `gg02Round.test.ts` holds the round's noise to the
rate model's $`I_{AB}`$, and its samples to these variances. After a homodyne round Bob
says which quadrature he measured and Alice sets her other value aside; after a
heterodyne round nothing is set aside (Fossier *et al.*, introduction and section II A).
The steps that follow, parameter estimation, reverse reconciliation and privacy
amplification (Laudenbach *et al.* 2018, section 3.2), act on many rounds: the view
names them in order and runs none of them, keeps no count of bits, and makes no key.

### 10.8 Held to three other packages, and two published data sets

Sections 10.4 and 10.6 hold the model to its papers and to itself. Since 2026-12-13 the CI
job `cvqkd-oss` also holds it to three packages written elsewhere, which share none of
its code ([`tools/cvqkd-oss`](../tools/cvqkd-oss/README.md)). They run in that job alone:
QOSST is GPL, and nothing of any of them is in an image, in the page or in the KME, whose
`cvqkd` backend is unchanged. The tolerances and the grid were written down before the
first comparison was run; the rule for a point over a tolerance, further down, was made
after it, when such points were found. The grid: 45,360 points for each detection, over $`V_A`$ from
0.5 to 40, 0 to 200 km of fibre at 0.2 dB/km, $`\xi`$ from 0 to 0.5, $`\eta`$ from 0.3 to 1,
$`v_{\text{el}}`$ from 0 to 0.5 and $`\beta`$ from 0.8 to 1. The page's TypeScript is
compared as the Python reference is: a test writes what `gg02Terms`, `linearModel` and
`wignerSurface` compute at the same points, and each checker reads that file.

| Package | What is compared | Agreement |
|---|---|---|
| qosst-skr 0.10.0 (QOSST, GPL-3.0-or-later) | Its trusted homodyne and heterodyne calculators against section 10.1: $`\beta I_{AB}`$, $`\chi_{BE}`$ and the rate, at every point of the grid | To $`10^{-9}`$ bit wherever it returns a number: at most $`1.4\times10^{-12}`$ |
| qosst-sim 0.10.0 (QOSST, GPL-3.0-or-later) | Heterodyne detection, the only one it has. Its channel and detector draw 400 blocks of 50,000 symbols for each of four links, which section 10.6's estimators read; its `snr()` reads symbols of section 10.6's linear model; and its asymptotic calculator, whose Holevo bound is in another algebraic form than Fossier *et al.*'s, at 11,340 points | The four estimators within 4 standard errors (at most 2.3) and spread as their closed forms; `snr()` the estimators' own value to a relative $`10^{-13}`$; $`I_{AB}`$ to $`10^{-15}`$ bit and $`\chi_{BE}`$ to $`10^{-9}`$ bit without electronic noise |
| Piquasso 8.1.0 (Apache-2.0) | The Gaussian state its simulator builds for one symbol, through an attenuator with a thermal environment for the channel and another for the receiver, at six sets of parameters and both detections | Mean, covariance and Wigner function to $`10^{-12}`$; $`I_{AB}`$ and $`\chi_{BE}`$ computed from the entanglement-based state it builds and conditions, to $`10^{-8}`$ bit (at most $`1.4\times10^{-14}`$); 20,000 shots a state and 40 blocks of 2,000 homodyne symbols through the estimators within 4 standard errors (at most 2.5) |

**Piquasso's units.** Its quadratures are $`x = \sqrt{\hbar/2}\,(a + a^\dagger)`$ and its
covariance matrix is $`\sigma_{ij} = \langle R_iR_j + R_jR_i\rangle - 2\langle R_i\rangle\langle R_j\rangle`$,
twice the covariance, $`\hbar`$ for the vacuum. With $`\hbar = 2`$, its default, its means
are those of this section's shot-noise units, half its covariance matrix is this
section's variance, a symbol $`(x_A, p_A)`$ is the coherent state $`\alpha = (x_A + ip_A)/2`$,
and its Wigner function is section 10.6's at the same coordinates.

**What differs, each pinned by its checker so that a later version that changes it fails:**

- **A point over the tolerance is judged, not waved through.** The packages and the lab
  evaluate the same closed form in double precision in different algebraic forms, and
  where a symplectic eigenvalue nears 1 the entropy's slope has no bound, so the form
  decides the last digits. The lab's Holevo bound was therefore evaluated again in
  50-digit decimal arithmetic at every point of the grid: it is the lab's double-precision
  value to $`2.9\times10^{-12}`$ bit, and at $`T = 1`$ and $`\xi = 0`$, where the state is
  pure and $`\chi_{BE} = 0`$, it is 0 exactly. That was not so on 2026-12-13: there
  $`C^2 = 4D`$ in Eq. (17), the lab took the square root of what rounding left of
  $`C^2 - 4D`$ and was up to $`1.52\times10^{-7}`$ bit below 0 at 62 of the 210 such points
  for heterodyne detection (none for homodyne), and the rule for a point over the tolerance
  had an exception for it. On 2026-12-14 the lab took the pair near a double root from the
  difference of its eigenvalues instead (section 10.1), which changed no value away from a
  double root and none of the golden files, and the exception was taken out of the rule.
  qosst-skr returns 0 there, where it returns. qosst-sim forms the smaller eigenvalue by
  subtraction and is $`3.7\times10^{-9}`$ bit off at $`V_A = 40`$, $`T = 1`$,
  $`\xi = 0.001`$, where the lab is the 50-digit value.
- **qosst-skr raises where a symplectic eigenvalue is exactly 1**, or two are equal:
  without excess noise, with a perfect receiver, or without loss when $`V`$ equals the
  receiver's noise. Its entropy function has no branch for an argument a rounding error
  below zero, and it ends in a math domain error or a complex number at about a fifth of
  those points for homodyne detection and three in ten for heterodyne, and at no other
  point of the grid.
- **qosst-skr's untrusted homodyne bound has no square roots.** With every noise the
  eavesdropper's, which for the lab is $`\eta = 1`$ and $`v_{\text{el}} = 0`$, its
  $`I_{AB}`$ is the lab's, and its Holevo bound gives the entropy function the squares of
  the symplectic eigenvalues where its two trusted calculators take the roots. It differs
  from the lab's at 1,420 of the 1,436 points it returns at, by up to 2.2 bit, and its rate
  is the lower wherever the two differ. Which is the entropy is settled without either
  closed form: NumPy's eigenvalues of the covariance matrix of Alice and Bob, and of
  Alice's once Bob's quadrature is measured, give the lab's bound to $`3\times10^{-12}`$
  bit, and leaving the three square roots out of that closed form gives qosst-skr's.
- **qosst-sim's bound leaves the electronic noise out.** Its heterodyne detector computes
  the variance of the receiver's EPR pair, $`1 + 2v_{\text{el}}/(1 - \eta)`$, and then
  sets it to 1. Its bound with $`v_{\text{el}} > 0`$ is the lab's at $`v_{\text{el}} = 0`$,
  to $`10^{-9}`$ bit, and is above the lab's at that $`v_{\text{el}}`$: trusted noise at
  the receiver lowers what the eavesdropper learns of Bob's data. Its $`I_{AB}`$ and its
  samples carry the electronic noise.
- **Piquasso 8.1.0 draws heterodyne outcomes with twice their covariance.** The samples'
  mean is the model's and their variance twice the model's, in every one of the twelve
  quadratures checked. Piquasso's main branch has the correction, made two days after
  8.1.0 (Budapest-Quantum-Computing-Group/piquasso#663); no release has it yet. The state
  a heterodyne measurement leaves is right, which the rate above uses, and the
  estimators are run on homodyne samples only.
- **Piquasso's general channel refuses a loss.** Given as $`X = \sqrt{T}\,I`$ and
  $`Y = (1 - T + T\xi)\,I`$, the channel above is refused by
  `DeterministicGaussianChannel`, whose validation tests another inequality than its
  documentation gives; unvalidated it yields the attenuator's state to $`10^{-12}`$.

**The controls.** Each checker must fail when a convention is misread: qosst-skr given the
excess noise at the channel's output, or $`I_{AB}`$ without $`\beta`$; qosst-sim's
heterodyne draws read with the homodyne slope $`\sqrt{\eta T}`$; Piquasso's numbers read
as if $`\hbar`$ were 1. And one value of the page's export changed by a part in a million
must be found, and nothing else with it.

**What this is not.** Agreement with a package is agreement between two programs on the
same formulas; it says nothing of a system, and the packages' authors have not reviewed
any of it. Three of the differences were reported to them on 14 December 2026: qosst/qosst-skr#1,
qosst/qosst-sim#1 and Budapest-Quantum-Computing-Group/piquasso#665.

**Two published data sets** are shown under the page's reported results, as their authors
report them, and none of it is computed here: five points of the composable key fraction
against the number of symbols of Jain *et al.* (2022), their Fig. 3a, and the key rates of
the 37 measurements of Hajomer *et al.*'s chip-based system (2026), grouped. Both are
licensed CC BY 4.0, and the page names each data set, its creators and its source
([`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)). The second file's excess noise is
not shown: its header says "% SNU" and its values are those the paper's table gives in
mSNU. The run of section 10.6 reproduces neither: its rate is not composable, and it has
no discrete modulation.

**One of the two experiments is also drawn, with its signals computed** (`src/lib/sim/cvExperiment.ts`,
since 2026-12-29): Jain *et al.*, Nat. Commun. **13**, 4740 (2022), Fig. 2, from the numbers of their text and the
recipe of their Supplementary Note 3. In their units a received symbol's signal-to-noise ratio is
$`\eta\tau\mu/(1+u+t)`$, which their printed $`\eta = 0.36`$, $`\tau = 0.69`$, $`\mu = 1.45`$,
$`u = 5.2\times10^{-3}`$ and $`t = 25.71\times10^{-3}`$ make 0.349. The computed runs scatter around that ratio, with a standard deviation of 0.0077 for
the page's 16,000 symbols. The authors estimated 0.335, 4 % less, which the rounding of the printed
numbers does not explain.

The way from those symbols to a key is their Fig. 1 (`src/lib/sim/cvExperimentFlow.ts`), with the reported
numbers. Three of them follow from others. Their code of rate 0.19 has words of 512,000, of which 17,066 are punctured, which
makes the rate $`0.19 \times 512{,}000 / (512{,}000 - 17{,}066) = 0.1966`$; at their signal-to-noise ratio of 0.335 a quadrature can
carry $`\tfrac{1}{2}\log_2 1.335 = 0.2084`$ bits, and the quotient is 94.3 %, the efficiency they give. Without the 12.1 % of the
frames that failed $`8.68\times10^{8}`$ symbols are left, for which they give $`8.69\times10^{8}`$. And their key of 41,378,264 bits is the
worst case at $`N = 10^{9}`$ of the data they published. They reconcile first and estimate from every symbol. The run of the page's tab A discloses symbols for the estimate and takes reconciliation as an
efficiency, without running it.

Until 2026-12-31 both drawings followed the preprint, arXiv:2110.09262v1. Its two figures are other drawings, and its numbers
differ: $`\eta = 0.35`$, $`u = 6.3\times10^{-3}`$, a ratio of 0.323, 0.36 % of the frames and a key of 53,452,436 bits, which is not what
the published data give.

**A third data set is calculated again** (`src/lib/sim/cvHybridChannel.ts`, since 2026-12-30). Derkach, Hajomer and Nguyen
published, for a deployed link of 620 m of free space and up to 2 km of fibre, the noise and the transmittance of 30
clusters of frames with coherent states, and the asymptotic rate they calculated for each (doi:10.5281/zenodo.21933410;
arXiv:2608.20088v2). The transmittance $`\eta`$ fluctuates within a cluster. They bound the key by the mean covariance matrix: the
transmittance is $`\langle\sqrt\eta\rangle^2`$, and the noise at the channel's output grows by
$`\mathrm{Var}(\sqrt\eta)\,V_M`$. With those two, their detector efficiency of 0.68 and $`\beta = 0.95`$, section 10.1's heterodyne
rate, times the cluster's share of the frames, gives 0.986 to 1.017 times the published rate for the 22 clusters treated so,
with a median of 0.991. The 1 % is not explained. Without the fading term the ratios run from 0.99 to 3.4. The other 8
clusters, with 64 % of the published key, were brought to one transmittance that the data do not name. Both sides are calculations from measured noise, so this
holds one formula to another group's code, not to a key.

**And section 10.2's two directions are held to counts** (`src/lib/sim/ramanDirections.ts`). In both formulas the coefficient and the
detectors cancel in the ratio of the noise against the quantum light to the noise with it, which is
$`\sinh(\alpha L)/(\alpha L)`$. Linale *et al.* counted photons in 50.137 km of deployed fibre against the power of seven classical channels in
each direction (doi:10.34810/data3607). The counts with the light lie on a straight line. Those against it do up to 300 µW, then step down by 13 % and rise again,
which the authors do not explain. The ratio of the slopes is 2.87 without the three points after the step and 2.31 with them. The formulas give 2.31 at 0.21 dB/km and 2.87 at 0.24 dB/km, for a
loss that is even along the fibre. So the counts agree with that range and do not choose within it. The authors give 14.7 dB with splices and connectors and not the fibre's own loss; all of it spread along the fibre
would give 4.35.

### 10.9 The run with Bob's receiver outside its linear range

An option of the run at the top of `/cv-qkd`, off by default: **a model of the page's own
simulated receiver, after Qin *et al.* (2018); not a test of any device.** Nothing in it is
measured, it is computed in the reader's browser like the rest of the run, and it says
nothing of how to build, test or drive a real receiver. With it off, the run is the one of
section 10.6, number for number. Its two sources were read in their arXiv versions, whose
equation numbers these are:

- H. Qin, R. Kumar, V. Makarov, R. Alléaume, *Homodyne-detector-blinding attack in
  continuous-variable quantum key distribution*, Phys. Rev. A **98**, 012312 (2018),
  arXiv:1805.01620v2, "Qin *et al.* (2018)" below;
- H. Qin, R. Kumar, R. Alléaume, *Quantum hacking: saturation attack on practical
  continuous-variable quantum key distribution*, Phys. Rev. A **94**, 012325 (2016),
  arXiv:1511.01007v1, the first's reference [29], "Qin *et al.* (2016)" below.

**Why.** The estimators of section 10.6 assume that Bob's receiver answers linearly to what
reaches it and that its shot noise is calibrated. A real receiver is linear only over a
range of its output. Qin *et al.* (2016, Sec. V A, Eq. (8); 2018, Sec. III A, Eq. (9)) model
it as the identity inside $`[-\alpha, \alpha]`$ and the nearest limit outside it, and show
that values pushed against the limit make the variance Bob measures, and with it the
excess noise Alice and Bob estimate, smaller than the channel's (2016, Sec. VII A; 2018,
Sec. V C): with an intercept and resend, which adds at least 2 SNU of excess noise and
leaves no key (2018, Sec. II B and V B), the estimate can be brought below the noise at
which the key ends, and the key Alice and Bob would then count is not secret.

**The model**, per quadrature Bob measures, in the units of section 10.6:

```math
y = t\,x + D + z, \qquad z \sim \mathcal{N}\!\left(0,\ 1 + v_{\text{el}} + t^2(\xi + \xi_E)\right), \qquad
y_c = \min\!\left(\alpha, \max(-\alpha, y)\right)
```

with $`t^2 = \eta T/k`$ as before. $`\alpha`$ is Bob's linear range (2018, Sec. V A: 20
$`\sqrt{N_0}`$, the page's default); $`D`$ an offset of his values before the limit, which in
the 2016 paper is the displacement Eve gives her resent states and in the 2018 paper the
offset her blinding light gives the receiver's output (its Eq. (20)); $`\xi_E`$ excess noise
in the channel that the estimate should show, 2 SNU by default, the least an intercept and
resend adds (2018, Sec. V B). The page's model has no light, no local oscillator and no
electronics: $`D`$, $`\alpha`$ and $`\xi_E`$ are numbers in shot-noise units, set by the reader.
With heterodyne detection each of the two arms is clipped alike, with the same offset and
range: this document's reading, since both papers treat homodyne detection. Alice and Bob
estimate from central moments, the sums centred on their own means, as both papers'
estimators do (2018, Eqs. (1) to (4); 2016, Eqs. (2) to (7)): an offset alone then costs
nothing, and only the limit biases the estimate. Without the option the zero-mean
estimators of section 10.6 are kept as they were.

**The closed form** (this document's derivation). $`x`$ and $`y`$ are jointly normal, so
$`x = \beta(y - D) + r`$ with $`\beta = tV_A/s^2`$, $`s^2 = t^2V_A + \sigma^2`$ the variance of $`y`$,
and $`r \sim \mathcal{N}(0, V_A\sigma^2/s^2)`$ independent of $`y`$. Every moment
$`\mathrm{E}[x^a w^c]`$, $`w = y_c - \mathrm{E}[y_c]`$, is then a sum of integrals of polynomials
in $`u = (y - D)/s`$ against the normal density over the three parts of the line the limit
makes, each a partial moment

```math
M_j(a, b) = \int_a^b u^j \varphi(u)\,du, \qquad
M_j = (j-1)M_{j-2} + a^{j-1}\varphi(a) - b^{j-1}\varphi(b), \qquad a, b = \frac{\mp\alpha - D}{s}
```

with $`M_0 = \Phi(b) - \Phi(a)`$ and $`M_1 = \varphi(a) - \varphi(b)`$. Two results are worth
writing out. By Stein's identity, $`\operatorname{Cov}(x, y_c) = tV_A\,[\Phi(b) - \Phi(a)]`$, so
that

```math
\hat T = T\,[\Phi(b) - \Phi(a)]^2, \qquad
\hat\xi = \frac{\operatorname{Var}(y_c) - 1 - v_{\text{el}}}{\hat t^{\,2}} - V_A
```

at the expected sums; and $`\operatorname{Var}(y_c)`$ is the variance of a normal censored at
both ends. Where the lower limit takes nothing ($`\Phi(a) \to 0`$), these are the 2016 paper's
Eq. (16) and its Eq. (B14) put through its Eq. (7); `tests/test_cvqkd_receiver.py` holds the
two to a relative $`10^{-12}`$ at 24 points. As printed in arXiv:1511.01007v1, its Eq. (17)
has $`\operatorname{Var}(X_{B_{lin}})(1 + A - B^2/\pi)`$ where its own Eq. (B14) and the limit it
states after Eq. (18) need twice that; this document's reading is that the factor 2 was
lost in print, and the test shows the printed form missing that limit. The fourth moments
give the covariance of the five per-pair terms a block sums, $`(x, w, x^2, xw, w^2)`$, and
with it the delta method's spread of every estimator.

**What it does at the page's defaults** (20 km, homodyne, Qi *et al.*'s receiver, the
classical channel counted, so that the link's own excess noise is 0.0232 SNU; $`\alpha = 20`$,
$`\xi_E = 2`$, blocks of $`10^8`$, the estimators at their expected values):

| Offset $`D`$ | Values inside $`\pm\alpha`$ | $`\hat T`$ | $`\hat\xi`$ | $`\xi_{\max}`$ | Rate from the estimates | Share outside $`\pm 17`$ |
|---|---|---|---|---|---|---|
| 0 | 1.0000 | 0.3802 | 2.02 | 2.04 | none | 4.8e-23 |
| 15 | 0.9982 | 0.3788 | 2.01 | 2.02 | none | 0.122 |
| 18 | 0.8776 | 0.2928 | 0.954 | 0.968 | none | 0.720 |
| 18.5 | 0.8085 | 0.2485 | 0.158 | 0.171 | none | 0.808 |
| 18.56 | 0.7988 | 0.2426 | 0.0276 | 0.0403 | 0.00021 | 0.818 |
| **18.57** | 0.7972 | 0.2416 | 0.00485 | 0.0176 | 0.00544 | 0.819 |
| 19 | 0.7196 | 0.1968 | -1.30 | -1.28 | 0.02309 | 0.878 |
| 20.87 | 0.3065 | 0.0357 | -43.6 | -43.4 | 0.06920 | 0.988 |

The channel as simulated has 2.02 SNU of excess noise, at which
$`\beta I_{AB} - \chi_{BE} = -0.439`$ bits per symbol: it allows no key at any block size. From
18.56 on, the estimate says otherwise. The page's default offset, 18.57 (bold), is the least
to a hundredth at which the expected $`\hat\xi`$ is no more than the link's own 0.0232 SNU: the
2 SNU added are hidden, and a block would count 0.00544 bits per symbol, against 0.0174
honestly, with $`\hat T`$ at 0.24 for a true 0.38. The page computes the same offset for any link
on request ("Set the offset that hides the added noise at this link"). As the table shows,
a hundredth of a shot-noise unit of offset moves $`\hat\xi`$ by about 0.02 SNU here, as the
2018 paper says of the precision the attack needs (Sec. V C). Past about 18.58 the estimate of
the noise is below the shot noise, which no physical channel gives; the run has no check for
that, and the largest key the model would count, at 20.87, has $`\hat\xi = -43.6`$ SNU. Such a
check would not catch 18.57, where $`\hat\xi`$ is small and positive.

**The 2018 paper's Fig. 5** is reproduced from that figure's own numbers. Its legends give,
at 25 km, the estimates without a limit (the linear case, $`\hat T_i`$ and $`\hat\xi_i`$) and with
$`\alpha = 20`$ ($`\hat T_r`$ and $`\hat\xi_r`$) for $`R = 0.11`$ and $`0.1274`$, from $`10^7`$ simulated
values; the offset is its Eq. (20), $`D = R\sqrt{\eta I_{lo}}(1 - 2T_{ext})`$ with
$`I_{lo} = 10^8`$ and $`T_{ext} = 0.49`$ (Sec. V A). Its text gives $`\eta = 0.6`$ and its Fig. 7's
caption 0.55; with 0.6 no modulation variance reaches the legend's $`\hat T_r`$ of panel (b),
which would need $`s^2 < 1`$, so the comparison takes 0.55. $`V_A`$ is not stated: it is fitted
so that the closed form's $`\hat T_r`$ is panel (b)'s, which gives $`V_A = 9.40`$. The channel of
each panel is taken as its linear-case legend values. Then, against the paper:

| Fig. 5 | The paper | This model | Standard error | |
|---|---|---|---|---|
| (b) $`\hat\xi_r`$, $`R = 0.1274`$ | 0.036678 | 0.01744 | 0.00757 | +2.54 |
| (a) $`\hat T_r`$, $`R = 0.11`$ | 0.28944 | 0.28939 | 0.00025 | +0.20 (not blind) |
| (a) $`\hat\xi_r`$, $`R = 0.11`$ | 2.5813 | 2.5819 | 0.00607 | -0.10 |

The standard error combines the estimator's own spread at $`10^7`$ values with that of the
legend numbers the prediction is made from, propagated (their correlations ignored); the
threshold, 4, was set before the model was run. The comparison of panel (a)'s $`\hat T_r`$ is not
blind: the fit was first tried by hand on both panels' $`\hat T_r`$ before the threshold was set.
The paper's null-key noise at 25 km, 0.1013, is not reproduced (0.1425 at $`\hat T_r`$ of panel
(a) and the fitted $`V_A`$ with this page's rate): its receiver model for that number is not
stated, and the page sets no threshold on it.

**The check** is the one Qin *et al.* (2016) propose and call radical post-selection
(Sec. VIII b): Bob's linear range is calibrated beforehand, and a block is discarded if any of
his values in it falls outside a confidence interval $`[-(\alpha - \beta), \alpha - \beta]`$ inside
it. The 2018 paper proposes the same test with a tolerated share of values outside, whose
setting it leaves to further work (Sec. VI); the page tolerates none, as the 2016 paper does.
The margin is the page's choice, $`\beta = 3\sqrt{N_0}`$, so that the interval is $`\pm 17`$ at the
default $`\alpha = 20`$. The check reads every value Bob measured in the block, the kept
symbols' included, so a block of $`N`$ symbols is discarded with probability

```math
P_{\text{discard}} = 1 - (1 - q)^{kN}, \qquad q = P(y > \alpha - \beta) + P(y < -(\alpha - \beta))
```

($`\alpha > \alpha - \beta`$, so the limit moves no value across the interval's edge). A block
it discards stops at parameter estimation, before reconciliation, and counts no key; the
page sets beside it what the block would have counted without the check. At the page's
defaults with the option on and no offset or added noise, an honest receiver with a limit,
the chance of discarding a block is $`1.1\times 10^{-21}`$ at $`10^4`$ symbols and
$`1.1\times 10^{-13}`$ at $`10^{12}`$ (homodyne; $`4\times 10^{-24}`$ heterodyne): none of the blocks the
tests draw. It rises fast where Bob's values come near the interval: at 0 km it is
$`1.3\times 10^{-5}`$ at $`10^8`$ symbols and 0.125 at $`10^{12}`$ (homodyne), and with $`\alpha = 11.05`$ at
20 km it is one block in two at $`10^6`$ symbols. The 2016 paper's caveat applies: the check discards blocks
of an honest receiver whose range is too narrow for its values. The others the two papers
discuss are not computed: the shot-noise calibration in real time of Jouguet, Kunz-Jacques
and Diamanti (2013), reference [19] of the 2018 paper, is taken there as untouched by the
attack (Sec. V A), and on the page the shot noise is known exactly, so it would find nothing;
the active test of linearity with a modulator of Kunz-Jacques and Jouguet (2015), its
reference [53], and the light monitors of its Sec. VI need hardware the page does not model;
and the 2016 paper's Gaussian post-selection (Sec. VIII c) is not implemented.

**How a block is drawn.** Up to a million disclosed symbols each is drawn, as in section
10.6, and its value offset and clipped. Above that, the leading 400 are drawn for the
phase-space plot, and the five sums of the others are drawn at once from the normal
distribution the central limit theorem gives them, with the closed form's means and
covariance (five draws, a Cholesky factor whose pivots at or below $`10^{-13}`$ of their diagonal
are left at zero). This is an approximation, unlike section 10.6's exact draw, and at a
million values far inside the estimators' own spread; the tests compare it with drawing every
symbol at $`10^5`$. The check's count of the values not drawn one by one, the kept symbols' and,
above a million, the rest of the disclosed ones', is drawn from a stream of its own seeded
from the block's, Poisson of mean $`-n\log(1-q)`$ (whose chance of none is $`(1-q)^n`$ exactly)
below a mean of 50 and the binomial's normal approximation above; its correlation with the
sums is not kept, which changes neither the share of blocks discarded nor the estimates'
distribution. With the option off nothing of this is drawn and the block's own stream is
untouched.

**Checks.** The thresholds were written into a registration before either implementation of
the model was first run (2026-12-13; its SHA-256 is named in `tests/test_cvqkd_receiver.py`,
the text kept outside the repository), and what had been seen before is said in the rows.

| What | Threshold | Measured |
|---|---|---|
| TS against the reference: $`\Phi`$, erfc, the partial moments, the moments and the five sums' covariance at 42 links and models, the check's share and chance, the spread, the expected estimates and rates at 3 block sizes, 12 sets of centred sums, the hiding offset, the 2018 paper's Eq. (20) | relative $`10^{-9}`$ | within it; the rate's terms also to an absolute $`10^{-12}`$ bits per symbol, set after the first run, at which one Holevo bound of 1.3e-10 (an offset of 26, $`\hat T`$ 4e-11, a difference of entropies of order 1) differed by 4e-15 |
| The closed form against the 2016 paper's Eqs. (16) and (B14) where the lower limit takes nothing | relative $`10^{-12}`$, 20 points or more | 24 points |
| The means of $`\hat T`$, $`\hat\xi`$, $`\operatorname{Var}(y_c)`$ and $`\operatorname{Cov}(x, y_c)`$ over 2,000 blocks of 20,000 disclosed symbols, each drawn, and of 5,000,000, their sums drawn: the 2018 paper's Fig. 5(b) and two offsets at the page's defaults, both detections | within 4 standard errors of the closed form, the delta method's | browser port -2.06 to +0.71 standard errors, reference -2.27 to +1.40, 40 means each |
| Their spread, of $`\hat T`$ and $`\hat\xi`$ | within 10 % of the delta method's | -2.4 % to +2.0 %; reference -2.5 % to +2.5 % |
| The sums drawn at once against every symbol drawn, 100,000 disclosed symbols, 1,000 blocks each, Kolmogorov-Smirnov | below 0.0872 | 0.031 to 0.051; reference 0.027 to 0.047 |
| The control: the option off against on | above 0.9 | 0.938 and 1.0; reference 0.945 and 1.0 |
| The 2018 paper's Fig. 5 | within 4 combined standard errors | +2.54, +0.20, -0.10 (above) |
| With the option off, every field the run returned on `main` at 6395773, 24 blocks of both detections and both paths, recorded before the change | bit for bit | the same |
| The check discards every block at the 2018 paper's Fig. 5(b) and at the page's defaults with its default offset, $`10^4`$ to $`10^{12}`$ symbols | all of 2,000 | all |
| Where the expected estimates would count more key than the channel allows, offsets 0 to 30 by 0.05 at four block sizes | $`P_{\text{discard}} \ge 1 - 10^{-12}`$ | everywhere |
| An honest receiver with a limit, the page's defaults, $`10^4`$ to $`10^{12}`$ symbols | none of 2,000 | none |
| The count's sampler, where $`P_{\text{discard}} = 0.505`$ ($`\alpha = 11.05`$, $`10^6`$ symbols) | within $`4\sqrt{P(1-P)/n}`$ | 0.494 of 4,000 blocks with their sums drawn and 0.528 of 400 drawn symbol by symbol (tolerances 0.032 and 0.100); reference 0.500 and 0.501 of 4,000 each |

`tests/test_cvqkd_receiver.py` draws them with NumPy's generator and binomial, and
`cvqkdReceiver.test.ts` and `cvqkdReceiverDraws.test.ts` with the port's own. Where a block of
a million symbols has each of them drawn, the port draws 200 and 400 blocks rather than the
registered 2,000 and 4,000, for time; the reference draws the registered numbers. The default
offset was registered as the one at which the rate from the expected estimates is largest;
that offset, 20.87, puts $`\hat\xi`$ at -43.6 SNU, so the page's default is the hiding offset
instead, chosen after seeing it (the reference's test checks both).

**What this does not include.**

- **A real receiver.** No photodiodes, amplifiers, digitiser, bandwidth or common-mode
  rejection: the limit is a number in shot-noise units, as in both papers' models.
- **The attack's own light.** The 2018 paper adds the shot noise and the intensity noise of
  the blinding light (its Eqs. (15) to (19)) and technical noise; the page has one input for
  the noise added, which the reader can raise.
- **A finite-size treatment of the check.** The check's interval and its tolerance of none
  are the 2016 paper's; neither paper sets them with finite-size statistics, which the 2018
  paper leaves to further work.
- **A proof.** The check rules out a block taken outside the linear range; it does not make
  the rest of the run a security proof, which section 10.6 says it is not.

---

### 10.10 The run with Bob's local oscillator generated at the receiver

A second option of the run at the top of `/cv-qkd`, after the receiver's and off by default:
**a model of the page's own simulation, after Marie and Alléaume (2017); not a test of any
device.** Nothing in it is measured, the run is the reader's browser's like the rest of it,
and it says nothing of how to build, run or test a real laser or receiver. With it off the
run is the one of section 10.6, number for number (the option-off record of row 4.4l.19
covers it: the new field is left out of the hash). Its two sources were read in their arXiv
versions, whose equation numbers these are:

- A. Marie, R. Alléaume, *Self-coherent phase reference sharing for continuous-variable
  quantum key distribution*, Phys. Rev. A **95**, 012316 (2017), arXiv:1605.03642v2,
  "Marie and Alléaume (2017)" below;
- F. Laudenbach *et al.*, *Continuous-variable quantum key distribution with Gaussian
  modulation -- the theory of practical implementations*, Adv. Quantum Technol. **1**,
  1800011 (2018), arXiv:1703.09278v3, section 9.4, "the survey" below.

**Why.** Section 10.6's run assumes a local oscillator whose phase is known at Bob. With a
*local* local oscillator, generated at the receiver, the emitter's and the receiver's lasers
drift with respect to each other, and a reference (pilot) pulse sent with the signal is used
to estimate that relative phase and correct the signal by it. What remains after the
correction is the residual phase noise: a Gaussian process whose variance grows with the
linewidth and the time between the reference and its signal (Marie and Alléaume (2017),
Eqs. (6) and (18)), plus the estimation error of the reference's own measurement (Eqs. (13)
and (14)). It enters the run as excess noise of the channel, Eq. (8) of that paper.

**The model**, in the units of section 10.6, with $`\Delta\nu = \Delta\nu_A + \Delta\nu_B`$ the
two lasers' combined linewidth, $`S`$ the symbol rate, $`P`$ the symbols between a reference
and the signal it corrects, $`N`$ the references averaged, $`n_P`$ their mean photons each where the
receiver sees them, and
$`\chi`$ the added noise of the receiver referred to the pulse's level:

```math
V_{\text{drift}} = 2\pi\,\Delta\nu\,\frac{P}{S}, \qquad
V_{\text{error}} = \frac{\chi + 1}{4 N\,n_P}, \qquad
V_{\text{est}} = V_{\text{drift}} + V_{\text{error}},
```

$`V_{\text{drift}}`$ is the paper's Eq. (18) with $`|t_R - t_S| = P/S`$; $`V_{\text{error}}`$ is
its Eq. (14), $`(\chi+1)/E_R^2`$, divided by the number of references averaged as the survey's
Eqs. (9.49) to (9.54) put it. $`E_R`$ is an amplitude in shot-noise units, where a pulse of $`n_P`$
photons has $`E_R^2 = 4n_P`$ (section 10.8: $`\alpha = (x_A + ip_A)/2`$); until 2026-12-28 the code
had $`n_P`$ in its place (below). The $`1`$ is the shot noise of the
reference's measurement, and $`\chi`$ is Eq. (2) of the paper read for a reference pulse that
meets the receiver with its own efficiency: $`G = \eta`$, $`\xi = \delta_{\text{det}}v_{\text{el}}/\eta`$, so

```math
\chi = \frac{\delta_{\text{det}} - \eta}{\eta} + \frac{\delta_{\text{det}}\,v_{\text{el}}}{\eta},
```

with $`\delta_{\text{det}} = 1`$ for homodyne and $`2`$ for heterodyne detection, as in Eq. (2); the
latter's two arms each add $`v_{\text{el}}`$, as in section 10.1 and in the paper's Eq. (19).
This is this repository's reading, and what it leaves out matters: the fibre's attenuation of
the reference pulse is **not** modelled (the reader sets $`n_P`$ where the receiver sees it),
and $`v_{\text{el}}`$ is taken at the pulse's level rather than referred to Alice's input
through Eq. (19), which also carries the calibration's $`E_{LO}^2`$; a sequential design sends
the reference through the same fibre, which divides its photons by the fibre's transmittance.
The paper's $`V_{\text{channel}}`$ (Eq. (17), the difference of optical path lengths) is left
out as well. The residual phase's excess noise at the channel's input is Eq. (8) of that paper
(its Eq. (23) restates it),

```math
\xi_{\text{phase}} = 2 V_A\,\bigl(1 - e^{-V_{\text{est}}/2}\bigr),
```

which for small $`V_{\text{est}}`$ is $`V_A V_{\text{est}}`$. The option adds $`\xi_{\text{phase}}`$ to the
link's excess noise before its split and estimation: the block draws from the channel with it,
the estimators see it, and the rate is the one of section 10.6 at that noise. Added this way
it is exactly the rate at $`\xi + \xi_{\text{phase}}`$ (row 4.4l.22).

**The defaults**, chosen for a visible but not dominating effect on this page's own link and
nothing a device states: $`\Delta\nu = 10`$ kHz, $`S = 1`$ GBd, a reference every 10 symbols,
1,000 photons per reference, 10 of them averaged. At 20 km, $`\eta`$ gives $`\chi = 1.371`$,
$`V_{\text{drift}} = 6.283\times 10^{-4}`$, $`V_{\text{error}} = 5.927\times 10^{-5}`$ and
$`V_{\text{est}} = 6.876\times 10^{-4}`$ rad², so $`\xi_{\text{phase}} = 6.875\times 10^{-3}`$ SNU on
a link whose own excess noise is 0.02316 SNU; the run's expected rate falls from 0.01740 to
0.01483 bits per symbol. A 1 kHz linewidth gives 0.001221 SNU and 0.01693 bits per symbol;
100 kHz gives 0.06332 SNU and no key, and 1 MHz 0.6191 SNU and no key at the page's $`V_A`$ of 10. (The
paper's figure of the sequential design still has key at $`V_{\text{drift}} = 0.2`$, with $`V_A`$ chosen
for the highest rate at each length.)

**Checks.** The thresholds were written into a registration before either implementation of
the model was first run (2026-12-14; its SHA-256 is named in `tests/test_cvqkd_phase.py`, the
text kept outside the repository).

| What | Threshold | Measured |
|---|---|---|
| TS against the reference: the variances, the drift, the estimation, the excess noise, at 80 links and models (both detections, 0 to 50 km, five sets of inputs and the same halved) | relative $`10^{-9}`$ | within it, in `cvqkdPhaseGolden.json` |
| The small-V limit: the closed form against $`V_A V_{\text{est}}`$ | relative difference $`\le V_{\text{est}}/4`$ | 2.4999996e-7, 2.499996e-6, 2.499958e-5 and 2.499958e-4 at $`10^{-6}`$ to $`10^{-3}`$, each below the bound evaluated without the cancellation of $`1 - e^{-V/2}`$; at $`10^{-6}`$ the double's own resolution is 0.04 % of the bound, and the implementation, whose $`1 - e^{-V/2}`$ does cancel, is held to the bound plus its resolution, as both tests say |
| The paper's null-key remark: $`V_{\text{drift}}`$ at $`0.1/V_A`$, $`\xi_{\text{phase}}`$ against $`0.1(1 - 0.025/V_A)`$ | within 1 % | 4.2e-4, 2.6e-5, 4.2e-6, 2.6e-7 at $`V_A = 1, 4, 10, 40`$ |
| The mean of $`\hat\xi`$ over 20 drawn blocks of $`10^6`$ symbols at the page's defaults against $`\xi + \xi_{\text{phase}}`$ | within 4 standard errors | +0.13 (0.030392 against 0.030033 SNU), the browser's port |
| The expected finite rate with the option on against off | lower, strictly so where a key remains | 0.01740 to 0.01483 at 10 kHz; 0.06332 and 0.6191 SNU end the key, where the registered strict form cannot hold and both tests say so |
| The rate against the rate at $`\xi + \xi_{\text{phase}}`$ | relative $`10^{-12}`$ | the same |
| $`\xi_{\text{phase}}`$ in each input: linewidth, the interval, photons per reference, references averaged | strictly monotone | up, up, down, down |
| The control: the option off, absent or off | bit for bit | the record of row 4.4l.19, the added field left out |

**Against photon counts and published values**
(`tests/test_cvqkd_phase_against_published_values.py`, since 2026-12-28). The checks above hold the
model to its own closed forms, and they passed while $`V_{\text{error}}`$ was wrong. The page's input is a
number of photons, and the code put it where Eq. (14) has a squared amplitude in shot-noise units, four
times that number; and it counted $`v_{\text{el}}`$ once for a heterodyne receiver's two arms. At the
defaults the excess noise was 0.00865 SNU in place of 0.00688.

| Held to | It gives | $`V_{\text{error}}`$ now | Before |
|---|---|---|---|
| The phase read from photon counts drawn at each detector, for 1,000 photons, both detections, $`v_{\text{el}}`$ 0 and 0.5 | the variance of 400,000 readings | within 4 standard errors | 4 times too high; 3.3 times for heterodyne detection with $`v_{\text{el}} = 0.5`$ |
| Qi *et al.* (2015), 1,000 photons at a heterodyne detector of 50 % efficiency | "about 0.001" rad² | 0.001 | 0.004 |
| The same paper's measurement: the corrected phase's variance with references of 10,000 and of 100 photons | 0.039 and 0.054 rad², each to 0.001: a rise of 0.015 | 0.005 to 0.027, by whether the signal pulses were weakened too and how much electronic noise there was, which it does not say | 0.020 or more |
| The survey's phase-recovery noise, for a pilot read by heterodyne detection | $`V_A/(2Nn_P)`$ SNU | the same | 4 times it |

Marie and Alléaume's figure of the sequential design's key rate was read from its vector drawing. With the
formulas as the text prints them the rate is 1.8 times the drawn one at 0 km, and all seven curves miss the
criterion (5 % at each point, ends within 1 km). Two readings, found by changing one definition at a time,
bring three of them inside it: the rate counted per pulse sent, half of which are references, and the
electronic noise $`v_{\text{el}}/G`$ in place of Eq. (19)'s $`2v_{\text{el}}/G`$. Those are the curves at
$`V_{\text{drift}} = 0.001`$ with 80, 60 and 45 dB of modulator dynamics: 109 points within 2.7 %, ends
within 0.8 km. The curve at 30 dB is still missed by up to 16 %, and the three at
$`V_{\text{drift}} = 0.2`$ by 8 % to a factor of 2.3; the cause was not found. So the figure supports
Eqs. (8) and (14) where the phase noise is small, and supports nothing where it is large.

**What this does not include.**

- **A real laser.** The drift is the paper's Gaussian process of Eq. (6), not a measured
  linewidth; the survey's other pilot-tone noises (modulation, Raman, detection, ADC;
  Eqs. (9.40) to (9.48)) are not modelled, and phase noise is not the only one.
- **The reference's own path.** Its fibre loss and the path-length difference of Eq. (17) are
  left to the reader, as above; $`n_P`$ sets what the receiver measures.
- **A finite-size treatment of the phase estimate.** $`N`$ references are averaged as Eq.
  (9.52) puts the mean of their variances; the design choices of the paper's sections of
  LLO-delayline and LLO-displacement are not modelled.
- **A proof.** As section 10.6: a model of a simulation, with the estimators' own
  assumptions.

---

### 10.11 The keys the run can hand out: a simulated key manager

Below the run, `/cv-qkd` has a **Key Lab**, off nothing and a simulation like the rest of the page:
**the run counts bits and makes no key material; the Key Lab derives simulated keys from the run's
own seed** and lets the reader change how they are made, named and taken, so that `/tls`'s external
PSK can take one by its ID instead of a fixed test value. No key is sent anywhere and no live KME is
read. Its shapes are the published ones, read in their sources:

- **ETSI GS QKD 014's Get Key** returns a Key Container, `{"keys": [{"key_ID", "key"}]}`, the key
  Base64 and its length in bits (A. C. H. Chen, arXiv:2611.38056v1, section IV and Figs. 10 to 12, a
  QKD-256 case: a 256-bit shared secret and a UUID Key ID written as a 36-character string);
- **a QKD key handed to TLS is a small fixed-size key**: the KME of T. Prévost, B. Martin and
  O. Alibart, arXiv:2506.19409v1, "cuts them into sections of 32 bytes" (section 3.1), and their
  TLS-QKD's key size is "fixed to 256 bits" (section 3.2.8). Theirs is a custom TLS 1.3 extension, not
  RFC 9257's external PSK ("we do not rely on this standard", section 1); RFC 9257 section 6 is the
  external-PSK guidance `/tls` follows: at least 128 bits, from at least 128 bits of entropy, known
  to one client and one server;
- the QKD shared secrets compared in the first source are **128, 192 and 256 bits** (section IV A).

**The model.** A key is a pure function of the run's seed, the block and a key index, under a label
that names the template, so the same inputs give the same key, and a different template gives a
different one:

```math
k = \mathrm{KDF}_{T}\bigl(\text{seed} \,\|\, \text{block} \,\|\, \text{index}\bigr), \qquad
\mathrm{KDF}_{T} = \mathrm{SHA256}\ \text{or}\ \mathrm{HKDF}\text{-}\mathrm{SHA256/384}
```

cut to the key's length, with the template's id and KDF in the domain label. A plain SHA-256 cannot
make more than 256 bits, so a longer key needs HKDF. Since 2026-12-31 the page takes HKDF-SHA256 when
such a length is chosen, and 256 bits when SHA-256 is chosen again; until then it offered both and
could not draw the keys. The ID is the first bytes of a separate hash of the same inputs, written as a UUID-like 36
characters, a short sequence number or 16 hex digits.

**What the reader sets.** The template (`etsi014-256`, `rfc9257-psk-256`, `raw-128`, `hkdf-384`),
the key length (128 to 1024 bits), the KDF, the ID's form, one use or reuse, an expiry in blocks, and
how a block fills the pool: `floor(counted bits / key length)` or a fixed number per block, at most
4,096 keys a block (the page's limit), into a pool of at most 256 keys by default (4,096 at most).
When a block's count would add more than 4,096 keys, the line above the settings says so with both
numbers (2026-12-17: a long block counts millions of bits, and the cap was silent before). A reader-made template keeps these settings under a name. A key
carries the template and KDF it was made under, so changing the settings afterwards does not change
keys already in the pool.

**Consumption.** `/tls`'s External PSK tab (`/tls?tab=psk`) offers "the lab's fixed test value" or "one key from
the Key Lab", the latter taking the first live key (or a named one) under the single-use or reuse
setting; the identity offered is `keylab:<Key ID>` and the schedule uses the key's bytes. The page
says it is a simulated key and that nothing is sent. When the pool is empty the choice is disabled
and says why.

**Checks.** `src/lib/sim/keyLab.test.ts`: the derivation's determinism and length per
template, a plain SHA-256 refusing more than 256 bits and no choice that asks it to, the three ID forms, keys per block by
count and by fixed number with the cap, a block counted once, the pool cap and expiry, single use
leaving the pool and reuse counting, expiry refusing a key, the container's shape with each key's
bytes the deriver's, and the PSK's identity and 128-bit floor. `src/components/cvQkdKeyLabSection.test.ts`
renders the section: its title and the simulation note, the four templates, an empty pool before a
block, and the container area. `src/components/externalPskPanelIsModelled.test.ts` holds the PSK
panel's note to the new wording (the fixed value is public; a Key Lab key is simulated). The
every-tab gate's `controls` phase switches the template and the one-use setting; its `run` phase
checks that a block with key fills the pool and that `/tls`'s choice appears only when it can.

**What this does not include.** A real key manager (no storage, no authentication, no KME API call;
the Key Container is a display), real entropy (the keys are derived from the run's seed and are public
here), key delivery to a live TLS stack (nothing on the page reaches the running stack), and any
statement of conformance to ETSI GS QKD 014 or RFC 9257 — the shapes are followed, and the page says
"a simulated key manager".

**Key-ID delivery between two security endpoints, added 2026-12-22.** Under the Key Lab, tab A has a
panel that models the key-ID flow of a strongSwan `key_exchange` plugin adding QKD as one round of an
IKEv2 RFC 9370 additional key exchange: the README of `jhhdez/qkdPlugin` and J. C. Hernandez-Hernandez
*et al.*, arXiv:2609.01121v1. The initiator asks its own simulated ETSI GS QKD 014 KME with
`GET_KEY` and sends the Key ID in-band; the responder asks its own KME by that ID with
`GET_KEY_WITH_IDS` and must get exactly that Key ID and a 256-bit key. The reader picks what the two KMEs do
(both hold the key; the initiator cannot deliver; the responder does not hold the Key ID; the responder
returns a different key for the same ID) and what happens when the leg fails:

- **sentinel degradation**, the plugin's behaviour: the failing side sends 16 zero bytes instead of a
  real Key ID, the peer contributes a zero secret, and the IKE_SA still completes on the proposal's
  other key exchanges (for example X25519 + ML-KEM-768), with `[SECURITY DEGRADED]`; every IKE_SA
  setup, rekey and CHILD_SA rekey is a fresh exchange, so the QKD leg retries at the next one;
- **stop this exchange**, this page's alternative, not the plugin's.

Only a live 256-bit key is offered (the round requires 256 bits); a delivery where the initiator got
the key consumes it once from the pool. The keys are the Key Lab's simulated bytes and no API call, no
live KME and no strongSwan process is involved. The plugin calls its sentinel an out-of-spec extension
of its own wire format. The repository has no license file, so its code is not copied here, only the
flow its README describes is modelled. `src/lib/sim/keyDelivery.test.ts` (6 tests) holds the four
steps' outcomes, the sentinel's 16 bytes and zero secret, the 404 and different-key cases, the stop
alternative, and a non-256-bit key being refused; `src/components/cvQkdKeyDeliverySection.test.ts`
renders the panel's title, note, scenarios, policies and an empty pool before a block. The every-tab
gate's `run` phase presses the delivery button after a block fills the pool.

**Checked again on 2026-12-22** (arXiv abstracts and HTML, GitHub REST API). Recorded, not modelled:
T. Liege *et al.*, arXiv:2612.34449v1 (2026-12-21), a self-monitoring CV-QKD transceiver with
integrated QRNG, which estimates transmitter hardware imperfections (15.2 % of measured excess noise)
in real time from EVM and, in its trusted-transmitter-noise model, raises the key rate by 28 %; 20 km,
1.98 Mbit/s average secret key rate, QRNG 32.74 Gbit/s. A. Leverrier, arXiv:2612.19372v1
(2026-12-11), composable finite-key security for Gaussian-modulated heterodyne CV-QKD against general
coherent attacks without active symmetrisation, formalised in Lean 4 (`aleverrier/cvqkd`, Apache-2.0,
v0.36; the paper is CC BY 4.0) — ideal preparation, heterodyne and authenticated classical channel,
measurable deterministic decoders, and not the page's Leverrier 2010 / Jouguet 2012 finite-size
formulas. E. X. Huber *et al.*, arXiv:2612.30233v1 (2026-12-18), an evaluation-ready key-rate whitepaper
and the open prototype CERTIQS-KEY (`fraunhofersg/certiqs-key`, AGPL-3.0, DV protocols only, AI-drafted
with limited human review, no formal verification; not used here). Integration works also read:
2607.06602v1 (a VPN carrying ETSI 014 Key IDs in-band while both ends fetch their own KME's key),
2607.11252v1 (a financial QKD deployment feeding a KMS for a VPN tunnel), 2604.05599v1 (hop-wise
WireGuard PSKs from ETSI 014 keys plus end-to-end Rosenpass) and 2609.01121v1 above. The `qursa`
plugin remains the architecture considered and not adopted in `docs/references.md`.

**Qursa provider and wrapper, source facts only (2026-12-24).** The pinned submodules
`qursa-uc3m/qkd-kem-provider` tag **0.3.0** (`b49d9c23`, 2026-12-23) and
`qursa-uc3m/qkd-etsi-api-c-wrapper` commit `666ecd47` (2026-12-08, 16 commits past the tag 0.1.1)
are read as source, not built or executed; `tests/test_qursa_source_facts.py` holds these facts. The
provider's README pairs 0.3.0 with wrapper revision `666ecd4`, needs OpenSSL 3.x or 4.x and the
wrapper, and declares no liboqs build dependency: it delegates the PQ half to another active OpenSSL
provider through EVP and implements the QKD half itself. With OpenSSL 3.5+ and the default provider it advertises
`qkd_mlkem512`, `qkd_mlkem768` and `qkd_mlkem1024`; its `qkdkem/algorithms.h` gives their
code points as 0x304a, 0x3768 and 0x3024, each overridable by environment variable. The wire format
is direct concatenation (0.2.0 deliberately keeps it): `key_share = pq_public || qkd_key_id`,
`ciphertext = pq_ciphertext || qkd_key_id`, `secret = pq_secret || qkd_key`, with `qkd_key_id`
always 16 bytes and `qkd_key` 32 bytes; for `qkd_mlkem768` 0.3.0's protocol notes give a 1200-byte
share, a 1104-byte ciphertext and a 64-byte secret. Of the code points, 0.3.0 changes only the
eFrodoKEM groups' (0xfe00 to 0xfe05 before, 0x3006 to 0x300b now). `QKD_KEY_ID_CH=OFF` (the
default) carries the identifier in the ciphertext; `=ON` carries it in the key share and reserves a
key during key generation, and ETSI 004 requires ON. Failures are fail-closed; identifiers in ClientHello are
unauthenticated, and an abandoned HelloRetryRequest share cannot be returned through ETSI 014.
The wrapper's `LICENSE.txt` is MIT while GitHub's detector reports NOASSERTION for it; its
`include/qkd_etsi_api.h` defines `QKD_KEY_SIZE 32` and `QKD_KSID_SIZE 16`, and its simulated
backend holds 16 keys in process-local memory (random 32-byte keys encoded base64 with UUID
strings), not shared by separate client and server processes; ETSI 014 sizes are in bits, and
multi-process tests need a shared KME backend. Compared with this repository's pages: `/tls`
offers RFC 10024 hybrids (ML-KEM + ECDH) and no `qkd_` group; `/cv-qkd`'s Key-ID delivery models a
strongSwan plugin's string Key ID in-band and its 16-zero-byte sentinel, while the provider appends
a 16-byte binary ID to the share/ciphertext and is fail-closed; both require a 256-bit QKD key.
The plugin repository remains unadopted and is not a submodule.

---

### 10.12 The block in both directions, the keys it hands out, and the four tabs

`/cv-qkd` puts its views in a tab bar (2026-12-16; the fourth since 2026-12-26): **A, Single-direction CV-QKD + two-way classical communication** (the
seven-stage run, section 10.6, the E2E figure, the Key Lab of section 10.11 and the classical network's
key assignment), **B, Single-direction CV-QKD x 2 links (opposite directions)** (two independent unidirectional runs, Alice to
Bob on fibre 1 and Bob to Alice on fibre 2), **C, Two-way CV-QKD (two-way quantum layer)** (the improved
two-way protocol in continuous-mode form, section 10.13), and **D, Key rate and reported results** (the curves of
sections 10.1 to 10.5, what they leave out, and the results others report). The Key Lab is no longer a tab of its own: it sits
inside tab A, with the classical network's send and receive lanes.

Each tab draws its link by the layers of ITU-T Y.3800 (10/2019, with Corrigendum 1 of 04/2020), Fig. 3, with
the line names of ITU-T Y.3802 (`src/components/QkdnLayersFigure.tsx`, filled by `src/lib/sim/layersContent.ts`);
nothing here claims conformance to either. Four bands, top to bottom, in Fig. 3's order (until 2026-12-25 the
page drew key management above control); Fig. 3's two managers, the user network's and the QKDN's, stand beside them on wide screens since 2026-12-29:

- the **service layer**: the applications at each end and the application link **Ax** (IPsec, TLS);
- the **QKDN control layer**: a controller joined by **Ck** and **Cq**, which never handles a key (Y.3804, 04/2025,
  section 8);
- the **key management layer**: a key manager at each node (Y.3803's key management agent and key supply agent),
  the KM link **Kx-1** between them, and **Ak** up to the applications. The dashed line under the service layer is
  the security boundary, where Y.3803 section 7.4 places it: keys leave the network only at Ak;
- the **quantum layer**: the QKD modules and the QKD link's channels, **Qqc** (the quantum channel) and the
  classical channel's **Qsync** (synchronisation, here the phase reference) and **Qdist** (distillation), with
  **Kq-1** up to the key managers.

Lines that carry keys (Kq-1, Kx-1, Ak, the reference points Q.4160 Table 1 gives keys to) are solid; lines that
carry synchronisation or control only are dotted, as Y.3803 Fig. 4 draws them; the quantum channel is in the
accent colour and application data thin. On tab A the quantum signal goes one way, Alice to Bob (Qqc), and the
classical messages come back, Bob to Alice (Qdist: the disclosed symbols of parameter estimation and the
reconciliation messages of reverse reconciliation); the page says this is not a two-way quantum channel. Tab A's
figure carries the latest block (its counted bits), the Key Lab's live keys, and the key flow of the SD-KMS
testbed (N. Makris et al., arXiv:2611.15374v1, Fig. 1) on the block's clock, one block being six minutes of the
SD-KMS run (`src/lib/sim/keyFlowClock.ts`): the QKD provider's buffer at Bob's QKD module, the KMS agents' store at
his key manager, the keys the encryptors have taken among his applications; this figure replaces the separate E2E
and key-flow figures. Tab B's figure has two QKD links in opposite directions, one per fibre, and both links' bits
going up Kq-1; tab C's has the two-way link (Qqc forward, Bob to Alice, and back on the same fibre), and its key
management and service layers are drawn dimmed, because the tab computes its paper's rate and makes no key. Boxes,
words and lines are SVG; the moving symbols (along Qqc) and keys (up Kq-1 and Ak, tab A only, at the SD-KMS rates)
are drawn on a Canvas laid over it, hidden from assistive technology, while the run runs and for one step's time
after a Step; Pause holds them where they are, Reset clears them, and off screen or with "reduce motion" asked for,
nothing moves (until 2026-12-18 they moved for 2.5 s after every block and after the tab was opened, and those on
their rails ran on after Pause). The classical channel moves too (since 2026-12-18; before, nothing moved on it in
any tab): on tab A, Qsync's phase reference goes out with the symbols; Qdist carries the protocol's messages, each
way its arrow points, only in the part of a step that uses it: in each block of tabs A and B from parameter
estimation to the end of reconciliation, at the shares of the block's motion the run figure lights those stages
(`LIGHTS_AT` in `src/lib/sim/cvqkdRunView.ts`; a block without key stops at parameter estimation), and on tab C in
stages 7 and 8 (parameter estimation and the key rate, `CLASSICAL_STAGE_IDS` in
`src/lib/sim/cvqkdTwoWayStages.ts`) and no other, the messages still on it ending when the cycle starts over. Under
Qdist the figure writes what it carries in numbers the page already computes: the symbols a block discloses
(`blockSplit`) and β on tabs A and B, m of N and β_R on tab C, with reconciliation "not run", as the run figure says.
The particles stand for messages, not a count of them, and no message length is computed. On a phone each
band stacks Alice's box above Bob's and lists its lines under them. Precedents for a logical stack beside the
physical link are the Tokyo QKD Network (Sasaki et al., Opt. Express 19, 10387 (2011), Figs. 2 and 3), SECOQC (Peev
et al., New J. Phys. 11, 075001 (2009)) and MadQCI (npj Quantum Inf. 10, 80 (2024), Fig. 1).

**The physical layer.** Under each tab's layers, `src/components/FibreLayerSvg.tsx` draws each fibre (one on tab A,
two on tab B, one there and back on tab C, built by `src/lib/sim/fibreRows.ts`): the classical WDM channels in it
by direction (Alice to Bob above the fibre, Bob to Alice below), the quantum leg or legs in it, the Raman noise each
leg takes from the channels running with it (spread along the fibre) and against it (gathered at that leg's
receiver), and a gauge per leg of the excess noise at its input against where its key ends, with a marker at the
latest block's estimate (tabs A and B). Y.3800 Appendix II says the QKD link's channels need not share one physical
link: the logical lanes above (Qdist among them) may run elsewhere, and the physical layer draws only what shares
this fibre. Each row says how ETSI GS QKD 012 (V1.1.1, 2019) reads its power: below 0 dBm per channel, a QKD
operator's own distillation channel (section 5.3.2, QKD-only multiplexed); at 0 dBm or more, external WDM traffic
(section 5.3.3, fully multiplexed); the standard sorts its layouts by who runs the channels and prescribes no
direction. The row's own controls (`src/components/FibreLayerPanel.tsx`) are a what-if power, which redraws the
fibre at another power per channel without changing the run, and three presets of the channels' directions: Qi et
al. (2010)'s Fig. 4, one channel with the signal, the page's default; Kumar, Qin and Alléaume (2015)'s backward case,
one against it; and one each way. The same direction is what the ITU-T Focus Group QIT4N's technical report D2.4
(2021, a report, not a Recommendation) prefers. On tab B the shared section's channels are read relative to each
fibre's own quantum signal, as a duplex fibre pair carries them. The Run, Pause, Step, Reset buttons and the speed
select sit in one bar above the tab bar and drive the page's three runs together: tab A's, tab B's second, and tab
C's stages (section 10.13); Run starts them, Pause holds them, Step adds one block to each block run and one stage to
tab C's, Reset takes them back to before their first step. None of them drives the physical layer's what-if, which
was a replay stepped by the same bar until 2026-12-17. Until 2026-12-18 Run set tab C's figure to "block 1" and
only Step added to it, so under Run it stepped once and stayed.

**One status, and what moves.** `src/lib/runMotion.ts` gives the page one status, running while any of the three
runs runs, paused once one has gone a step, stopped before the first and after Reset, and from it, the last button
and the reader's reduced-motion setting what the figures may do: move ("run"), play one step's motion and stop
("step", after a Step), or nothing ("still"). Every figure on every tab reads it: the run figures, the two-link and
two-way figures and the physical layer change by CSS transitions only while they may move (a transition under way is
cancelled at Pause, and a value then changes at once); the layered figure's Canvas and the 3D sketch draw through
one loop, `GatedLoop`, which asks for a frame only while they may move and they are on screen, and counts the frames
it draws (`data-particle-frames`, `data-frames`). Pause drops a block still being computed, so none arrives after
it, and the next Step computes that same block, which the seed and its index make the same. Each tab has a status
line (`role="status"`, read out when the run starts, pauses or stops, not on every block): "Running — block 12",
"Paused at block 12", "Stopped. Press Run or Step.", on tab B with both directions and on tab C with the cycle and
stage. And each has a "Run log (last 10)" table under its figure, newest first, as `/e2e`'s step history
(`src/lib/sim/cvqkdRunLog.ts`, `src/components/RunLogTable.tsx`): tab A a row per block with the numbers the Log
download writes for it (its estimates and their bounds, β·I(A:B), the worst-case Holevo bound, Δ(n), the rate, the
bits) and the estimates of all its blocks together, which the JSON's history carries; tab B a row per block number
with both directions, "not computed yet" where one has not answered; tab C a row per stage with its tick, cycle and
values, which the Log and the JSON now carry too.

The power curve below the tabs shades the two ETSI layouts and marks the power set with a dotted line.
Latest research checked on 2026-12-17 by arXiv abstracts: the layered QKD+PQC architecture of arXiv:2604.05599
supports the Key Lab/consumers split; multimode CV-QKD (arXiv:2610.35410), calibrated coherent-state
characterization (arXiv:2612.26589), 1D CV-QKD (arXiv:2611.17250), MIMO CV-QKD (arXiv:2611.26066), CV-TF-QKD
(arXiv:2611.14044, arXiv:2611.17970) and the SPOQC transmitter (arXiv:2611.07861) are not modelled here.
`/e2e`'s QKD layer can take its key from the Key
Lab too: the page's "QKD source" choice is the simulation's own pool by default, or one simulated key from
the Key Lab, whose key_id is the Key Lab's ID and whose detail carries the run's counted bits as provenance;
the choice is refused mid-cycle, as the mode is, so one cycle never mixes two sources. Nothing reaches the
running stack.

**Tab A's classical network key assignment.** The keys the run counts into the Key Lab's pool are assigned
to the classical network's send and receive lanes: IPsec send key, IPsec receive key, WireGuard send key and
WireGuard receive key. The reader presses "Assign one key to each lane"; each lane takes one key from the
pool in lane order, and a lane with no key left is left unassigned. Beside it, the key flow one published
implementation reports, the SD-KMS testbed of N. Makris *et al.*, arXiv:2611.15374v1 (pp. 2-3): each QKD
link generates keys at 4,060 to 7,081 bit/s while it is active (the six links' means, Table 1); the keys,
256 bits each, fill each user's QKD provider buffer of 10,000 keys; the KMS agents fetch 1 key per second
from that buffer, even while the link is idle; and the IPsec encryptors request 0.5 key per minute per node.
Consumption stayed below generation, so every buffer "accumulated a surplus" toward its capacity during the
one-hour run. Only two of the six links were active at a time, so the share of time a link generates is an
input; a third is this page's reading of that schedule, not a number the paper gives. All four users'
detectors sat in one cryostat on one time tagger, so the users were separated logically, at the protocol
level. The page computes, at the
rates set, whether the provider's buffer fills (and in how many minutes from empty) or empties (from full),
and the encryptors' consumption against generation: at the defaults the buffer fills in about 39 minutes
and generation is about 160 times what the four encryptors request. DemoQuanDT's trusted nodes (UKMS, AKMS,
CKMS) over Berlin-Bonn, 923 km, are the other published shape (P. Horoschenkoff *et al.*, arXiv:2503.21186v1).
This is a simulation: no key is sent and no live KME is read. (Before 2026-12-17 the panel read SD-KMS's
0.5 key per minute per node as the supply and its 1 key per second as the consumers' fetch, so its buffer
always drained; the paper says the opposite, and the panel now follows the paper.)

**Tab B's two independent links.** Each lane is one direction only: Alice sends to Bob on fibre 1 (WDM band
1), Bob sends to Alice on fibre 2 (WDM band 2). The two runs are independent: their own seeds, their own
fibre lengths and their own counted bits; no quantum state goes round a fibre (this is not the round-trip
protocol of tab C). The figure draws Alice on the left and Bob on the right on both lanes, as tab C's figure
does: fibre 1 runs left to right and fibre 2 right to left, and the second lane's sender is labelled V_B.
The two runs' figures have their own ids (`cvqkd-run-svg-ab`, `cvqkd-run-svg-ba`; tab A's keeps
`cvqkd-run-svg`), so no id is used twice on the page, and fibre 2's run figure names Bob as its sender and
Alice as its receiver. Tab D (the curves and the Raman table)
is the single-direction GG02 model of tab A's run, at tab A's fibre; a select on it gives it fibre 2's length
instead, and tab A's run keeps its own Raman terms either way. Tab D says that this model is not the two-way
protocol's, and tab C that its paper gives no model of Raman noise from classical channels. The fibre's inputs stand
on every tab, since they set the runs' Raman noise too, and tabs A to C carry with them what that noise assumes and
leaves out. The reported results are the authors' published
numbers, not computed here, and neither experiment is this page's two-link set-up: the polychromatic CV-QKD
network of Y. Xu *et al.* (arXiv:2503.04399v2) reports a network capacity of 19 users and the total secret
key rate of the whole network, not per user: 8.75 Gbps at 5 km asymptotic, 0.82 Mbps at 120 km finite-size,
89.10 Mbps at 40 km composable and 13.66 Mbps at 40 km composable finite-size; the round-trip multi-band
quantum access network of Y. Xu, T. Wang, H. Zhao, P. Huang and G. Zeng (arXiv:2305.05919v1) sends light
that carries no data, each user modulating it so the quantum signal crosses the fibre once, on the way back,
on 10, 20 and 30 MHz radio-frequency subcarriers, and reports 825.82, 674.46 and 635.95 bit/s for its three
users over 30 km of fibre spool, asymptotic (its abstract rounds them to 600 bps), with excess noise 0.0054,
0.0040 and 0.0059 SNU.

**Checks.** `src/lib/sim/e2eQkdSource.test.ts` (4 tests): the own-pool default draws a UUID key_id and 32
bytes with no counted bits; a Key Lab key gives its key_id and the counted bits in the detail in modes A and
C, and mode B draws none; the key bytes change the derived secret; the source is refused mid-cycle.
`src/lib/sim/classicalKeyAssignment.test.ts` (8 tests) holds SD-KMS's rates as the defaults, the buffer
filling at them as the paper says it did, its filling faster at the highest link's rate and emptying when the
agents out-fetch the link, the lane assignment and the pool fill. `src/components/cvQkdThreeTabs.test.ts`
(24 tests) holds the tab labels, the order a, b, c, d, the Key Lab inside tab A, the shared bar's handlers, the
panels' honest limits, the curves and the reported results on tab D alone, and one id per element on each tab.
`src/components/cvQkdKeyLabSection.test.ts` holds the line that says how a block's count becomes keys and
says the per-block limit when it bites. The
every-tab gate's `run` phase, on `/cv-qkd`, after one Step clicks tab A and reads the E2E figure (block 1,
its lanes lit, the Key Lab's keys), clicks tab B and reads the two-link figure (block 1, both lanes lit,
moving dots, arrows clear of text), clicks tab C and reads the two-way figure, sends ArrowRight from tab A
to tab B and again to tab C, then reads the Key Lab and presses the lane-assignment button. Its `figures`
phase measures each tab's figures; `tabs` checks the four views and their addresses `?tab=b`, `?tab=c` and `?tab=d`;
`exports` checks Logs, JSON, CSV and PNG on each tab (tab B's PNG is the two-link figure, tab C's the
two-way figure, tab D's its panel). On a 320 px screen the figures draw their narrow layout and the tables scroll in their own
boxes; the smallest text and contrast are measured by the layout sweep and the figure's phone check, not by
a new rule.

---

### 10.13 The improved two-way CV-QKD protocol in continuous-mode form (tab C)

Tab C models the improved two-way CV-QKD protocol in its continuous-mode form, after Y. Sun, J. Ma, X. Wang,
S. Yu, Z. Chen and H. Guo, "Continuous-Mode Analysis of Improved Two-Way CV-QKD", Symmetry 18, 382 (2026), with
its equation numbers. Both parties prepare continuous-mode coherent states; Bob
sends his state (ξ_B) to Alice; Alice interferes it with her own state (ξ_A) through a beam splitter of
transmittance T_A; Alice measures one output with homodyne detection and sends the other back to Bob, who
measures it with heterodyne detection (T_B = 1/2). The quantum layer is two-way: states go Bob to Alice and
back Alice to Bob. The residual continuous-mode mismatch is modelled by the four mode-matching coefficients
ηm_AA, ηm_AB, ηm_BA and ηm_BB (Table 1, Eq. (15)); σ_SNU (Eq. (8)) normalizes the receiver's shot noise.

**What the page computes.** `src/lib/sim/cvqkdTwoWay.ts`: the channel transmittance T = 10^(-α L / 10),
χ = (1 − T)/T + ε (Eq. (28)), the mode-matching coefficients, σ_SNU, the finite-size bounds t_min and
σ_max² = σ̂² + z σ̂² √(2/m) (Eqs. (22)-(23), z from Eqs. (24)-(25)), the ideal covariance matrix (Eqs.
(26)-(27)), the finite-size covariance matrix (Eqs. (29) and (39)), the mutual information I_AB (Eq. (41)), Δ(n)
(Eq. (17)) and the Holevo bounds of Eqs. (42)-(49): Bob's data processing as the symplectic map γ_k with
k = T √T_A √ηm_BB √((V_B − 1)/(V_B + 1)) (Eqs. (45)-(47)), S(E) over the seven-mode matrix after it and
S(E|x_B, p_B) over the conditional matrix of Eq. (48). Each matrix is checked to be a state (its symplectic
eigenvalues, by Jacobi rotations of S Ωᵀ γ Ω S with S = γ^½, all at least 1) before its entropy is taken.
The **ideal scenario** is the paper's (section 4): mode matching 1, asymptotic, K = β_R I_AB(ηm = 1) −
S_BE. The **practical scenario** is Eq. (16): K_finite = (n/N) [β_R I_AB − (S_BE)_εPE − Δ(n)] with the four
coefficients and the finite size. The defaults are the paper's section 4 parameters: α = 0.2 dB/km,
V_A = V_B = 20, T_A = 0.8, ε = 0.1, β_R = 0.95, the coefficients of the two paths over the fibre (ηm_AB, ηm_BA)
set to 0.97 and of the two within a station (ηm_AA, ηm_BB) to 0.995 (as the paper sets them, after a calibration
experiment it cites; the page can instead compute them from Gaussian envelopes, Eq. (15)), N = 1e8. The paper gives neither m nor
ε_PE; m = N/2 and ε_PE = 1e-10 are this page's choices.

At the defaults and 20 km: T = 0.3981, β_R I_AB(ηm = 1) = 0.7568 and the ideal Holevo bound 0.6469 bits
per symbol, so the ideal rate is 0.1099; β_R I_AB = 0.7393, the finite-size Holevo bound 0.6467 and
Δ(n) = 0.0058, so the practical rate is (1/2)(0.7393 − 0.6467 − 0.0058) = 0.0434 bits per symbol.

**Against the reported points.** Under its parameters the page computes, by bisection on the length and on
ε, the quantities the paper reports, and sets them beside the reported ones (section 4, Figs. 3 to 5). The
bisections (about 0.3 s) run in a Web Worker (`src/lib/sim/cvqkdTwoWay.worker.ts`), and the table says "computing
in a Web Worker" until the reply:

| | reported | this model (paper's parameters, m = N/2, ε_PE = 1e-10) |
|---|---|---|
| longest fibre with key, ideal (ηm = 1, asymptotic) | 48.27 km | 48.59 km (+0.7 %) |
| longest fibre with key, practical (ηm = 0.97 over the fibre, 0.995 within a station, N = 1e8) | 38.04 km | 38.17 km (+0.3 %) |
| most tolerable excess noise at 30 km, practical, all four ηm = 0.97 | above 0.1 SNU | 0.1045 SNU |
| most tolerable excess noise at 50 km, practical, all four ηm = 0.97 | above 0.05 SNU | 0.0556 SNU (3.05 times the reported one-way 0.0182) |
| one-way protocol: 25.27 km; 0.08 and 0.0182 SNU | reported | not computed |

The one-way coherent-state heterodyne protocol the paper compares with is not modelled on this tab, so its
25.27 km (the paper calls the two-way protocol's reach about 50 % longer) and its tolerance at 50 km, about three
times lower, are shown only as reported. The paper's Fig. 5 keeps 0.97 for all four coefficients, to compare the two protocols fairly, and so do the
two rows on the noise. The paper's own curves are not reproduced point by point. It does not give m: with a fifth of N
the practical distance is 37.45 km and with four fifths 36.85 km. Nothing is measured, no light is sent, and no key is made.

**The published version and its preprint.** Until 2026-12-31 this section followed the preprint, arXiv:2601.19348v1.
It has the same equations under other numbers, but it set all four coefficients to 0.97 and reported 31.38 km for
the practical scenario, about 24 % more than the one-way protocol. With those settings the formula here gives 31.49 km. So
one formula, with nothing fitted, is within 1 % of both versions, and a test holds it to both.

**Corrections of 2026-12-17.** Before this date the page and its reference read Eq. (23) as
σ_max² = σ̂² + z √(2σ̂²/m) (it is z σ̂² √(2/m)), left √ηm_BB out of Eq. (47)'s k, and computed its "ideal"
rate with I_AB at ηm_AB = 0.97 instead of 1; the port's symplectic eigenvalues came from a QR iteration
accurate to about 1e-6. The reported points were shown, not computed. The reference is now held to a
first-principles construction (below), the port to the reference to 1e-9, and the computed points sit
within 1 % of the reported ones.

**Reference and golden.** `tools/cvqkd_two_way.py` is the reference; it writes
`services/webui-frontend/src/lib/sim/cvqkdTwoWayGolden.json` (60 parameter cases and the reproduced points).
`tests/test_cvqkd_two_way.py` builds the entanglement-based scheme of the paper's section 2.2 a second way,
with none of the paper's closed forms (two-mode squeezed vacua, the two passes through the channel as
entangling-cloner attacks, Alice's beam splitter, the heterodynes as 50:50 beam splitters, Bob's processing
as two QND gates), and checks that Eq. (27) is that construction's covariance matrix element by element
(reading C_B2A2 as √(T(1 − T_A)T_A) (V_A − T(V_B + χ))), that the ideal Holevo bound and I_AB(ηm = 1) are
its bound and mutual information, the forms of Eqs. (23) and (47), the golden file (to a relative 1e-9: numpy's last digits depend on the CPU), the longest fibre and the
most tolerable excess noise against the reported points, and that the finite-size matrix is a state at the
paper's parameters. The port's test `src/lib/sim/cvqkdTwoWay.test.ts` (20 tests) holds every golden case to
a relative 1e-12 for the closed-form fields and 1e-9 for the symplectic eigenvalues, the Holevo bounds and
the rates, the reproduced points to 1e-9, the reported points within 1 %, and the closed forms. The
reference's z uses `math.erfc` directly, not `1 − math.erf`, because the subtraction loses the tail's digits
at ε_PE = 1e-10; the port computes erfc by Simpson's rule over the tail integral.

**Figure.** `src/components/CvQkdTwoWaySvg.tsx` draws the protocol as the paper's Fig. 1 lays it out, Alice on
the left and Bob on the right: on the upper lane Bob prepares ξ_B and sends it right to left on the fibre to
Alice's beam splitter T_A; on the lower lane Alice's homodyne takes one output and the other returns left to
right on the same fibre to Bob's heterodyne. Bob's heterodyne is drawn as the paper draws it, a T_B = 1/2 splitter feeding two
detectors (the `heterodyne` icon). Under them a third row, what Alice and Bob do over the classical
channel after the exchange: parameter estimation (m of N signals disclosed) and the key rate (the ideal and the
finite-size rates). Each box carries a small architecture icon (laser, fibre, beam
splitter, detector, message or key) at its left, clear of the text; arrows sit in the gaps between boxes, never over
a box or its text.

**The stage run (2026-12-18).** The page's Run, Pause, Step and Reset drive a stage run here
(`src/lib/sim/stageRunner.ts`): each tick at the run's speed lights the next stage, in the order of the protocol,
and the cycle starts over after the last. `src/lib/sim/cvqkdTwoWayStages.ts` lists the stages and gives each the
values the model above computes for it at the parameters set, the same numbers the panel's table, its KPIs and the
fibre's row show: 1, Bob prepares ξ_B (V_B; ηm_BA and ηm_BB, Table 1); 2, the forward leg (L; T = 10^(−αL/10); χ,
Eq. (28); the leg's Raman noise, this page's assumption, section 10.14); 3, Alice's beam splitter (V_A; T_A; ηm_AA
and ηm_AB); 4, her homodyne on one output (the ideal V_A2, Eq. (27), the output that stays with her: no return-leg
factor); 5, the return leg (T; its Raman noise; the ideal V_B2, Eq. (27), the output that returns to Bob, with T and
the return leg's χ); 6, Bob's heterodyne (σ_SNU, Eq. (8)); 7, parameter estimation (m of N; z, t_min and σ_max²,
Eqs. (24), (22) and (23); Eq. (39)'s V_B2, V_A2 and C_B2A2, which take t_min and σ_max²); 8, the key rate (I_AB at
ηm = 1 and with the coefficients, Eq. (41); the ideal and the finite-size Holevo bounds, Eqs. (42)-(49); Δ(n),
Eq. (17); the ideal rate; the finite-size rate, Eq. (16); and the ideal rate with the classical channels, this page's
assumption). At the defaults: T = 0.3981, χ = 1.61 SNU, the legs' Raman noise 0.0144 and 0.0126 SNU, the ideal rate
0.1099, the finite-size rate 0.0434, Δ(n) = 0.0058 and the rate with the classical channels 0.0936 bits per symbol.
The lit stage's box is outlined, the boxes before it in the cycle keep their icons lit, and the readout under the
figure gives the stage's values with their sources; its height is the longest stage's, so the figure keeps its
size. A dot crosses the fibre in the two legs' stages and runs to the key rate in the last, by CSS transitions,
only while the run runs and once after a Step (section 10.12, "One status, and what moves"). **The stages draw no
symbols:** each is the closed-form model's value, the same at every cycle until a parameter changes, and a change
of a parameter starts the stage run over. A per-block Monte Carlo of the two-way scheme, symbols drawn and estimated
block by block as tab A's run does, is not part of this tab; it is planned as separate work, registered before it is
run, and the tab says so in one line. The figure's text alternative names T, ηm_AB, σ_SNU and I_AB. Under the figure, "Show the layout in 3D (simple shapes)" loads
`src/components/TwoWay3dView.tsx` and three.js 0.187.0 (MIT) only when pressed: `src/lib/three/twoWayScene.ts` builds
the same layout from boxes, cylinders and a tube (Alice, Bob, Bob's laser, the splitters, three detectors, the fibre
with a spool, a forward and a return pulse), a sketch and not a model of any device, with a legend under it naming
each shape. It asks for a WebGL 2 context before three.js does, so a browser without one gets a line on the page
and no errors in its console (three.js logs two when it cannot make a context), and the SVG stays the figure. The
camera sways ±0.3 rad about the front view, so Alice stays on the left and Bob on the right as in the SVG, and every
part stays inside the frame (a test projects the corners of every part at every quarter second of a minute). Since
2026-12-18 the pulses follow the stage run (`pulsesAtStage`): the forward pulse waits at Bob while he prepares,
crosses in the forward leg and waits at Alice's splitter, the return pulse waits at her output, crosses in the return
leg and waits at Bob's receiver, and neither is in the fibre in the last two stages; the camera sways and the pulses
move only while the run runs and for one stage after a Step, and paused, stopped or with "reduce motion" the sketch
draws one still frame and no more (before, it moved whenever it was on screen); off screen nothing is drawn, and
leaving the view frees its GPU resources. In headless Chrome 157 with SwiftShader, under the site's enforced CSP (local build, 2026-12-17), the view
drew 40 frames on an 880 × 370 canvas within 10 s of the press, with no CSP violation, and its chunk was fetched only
on the press. No licence-compatible 3D models of the optical parts were found on 2026-12-17 (only paid libraries
and models with no stated licence), so the shapes are drawn in code.

**Checks.** `src/components/cvQkdThreeTabs.test.ts` holds tab C's honest limits: what is computed, that each
matrix is checked to be a state, Eq. (16)'s n/N, that m and ε_PE are the page's choices, the four reproduced
rows and the one-way row not computed. `src/lib/sim/cvqkdTwoWayStages.test.ts` holds the stage run: its clock (one interval,
exactly one stage a Step, Pause holding, Reset to before the first, new parameters starting it over), the stages'
order, every value to the summary's, `legRaman`'s and `idealRateWithLegs`'s number and the fibre's row, the page's
writing of them at the defaults, the figure lighting each stage's box and moving its dot only while it may, its size
the same at every stage, and the run log. The every-tab gate's `run` phase clicks tab C after one Step and reads
the figure (stage 1, Bob's box alone lit, three lanes, five arrows and eight icons clear of text); its `motion`
phase runs, pauses, steps and resets it (section 10.12); its `exports`
phase exports tab C's PNG (the two-way figure) and CSV (the summary rows). The layout sweep measures tab C at
320 px.

---


### 10.14 Tab C beside classical channels: this page's assumption, not the paper's

Sun *et al.* give no model of classical channels sharing the fibre. Tab C's physical layer (section 10.12) uses this
page's assumption: each leg's Raman noise is added to that leg's excess noise referred to its input,
$`\epsilon_f = \epsilon + \xi_f`$ for the forward leg (Bob to Alice) and $`\epsilon_r = \epsilon + \xi_r`$ for the
return leg (Alice to Bob). Each $`\xi`$ is the one-way model's (section 10.2, Kumar *et al.*, Eqs. (6) and (7)) at
tab C's length and loss, with the shared section's channels: those running Alice to Bob run with the return leg and
against the forward leg, and those running Bob to Alice the other way round (`legRaman` in
`src/lib/sim/cvqkdTwoWay.ts`, `leg_raman` in `tools/cvqkd_two_way.py`).

With $`\chi_f = (1 - T)/T + \epsilon_f`$ and $`\chi_r = (1 - T)/T + \epsilon_r`$, Eq. (18)'s elements become

```math
V_{B2} = T\left[(1 - T_A) V_A + \chi_r + T T_A (V_B + \chi_f)\right],\quad
V_{A2} = T_A V_A + T (1 - T_A)(V_B + \chi_f),\quad
C_{B2A2} = \sqrt{T (1 - T_A) T_A}\,\left(V_A - T (V_B + \chi_f)\right),
```

and the other elements do not involve $`\chi`$. In Eq. (23) the forward leg's $`\chi`$ is in
$`T^2 T_A (\chi + 1)`$ and the return leg's in $`T\chi`$. The forward leg's noise reaches every term the mode
Bob sent carries through Alice's beam splitter; the return leg's is added on the way back only. The Holevo bound
follows from these elements as before (Eve purifies both legs' noise). The rate shown is the ideal scenario's
(perfect mode matching, asymptotic); the paper's finite-size estimator, Eqs. (13) and (14), assumes one
$`\epsilon`$ for both legs, so no finite-size rate is given with the classical channels.

Checks. `tests/test_cvqkd_two_way.py` builds the entanglement-based scheme mode by mode, with an entangling cloner of
its own per leg, and holds the covariance matrix, the Holevo bound and $`I_{AB}`$ to it for five pairs
$`(\epsilon_f, \epsilon_r)`$, three lengths and two parameter sets (30 cases, relative $`10^{-12}`$ and
$`10^{-9}`$); with $`\epsilon_f = \epsilon_r = \epsilon`$ the elements and the ideal rate are the paper's to the last
bit; swapping the legs changes $`V_{A2}`$ and the rate; each leg's Raman noise is the one-way model's with the
directions swapped; more classical power never raises the rate. The golden file's `legs` section (12 cases) holds
the browser port (`src/lib/sim/cvqkdTwoWay.test.ts`) at $`10^{-9}`$. At the defaults (20 km, 0.2 dB/km, one channel
Alice to Bob at 0 dBm at its far end) $`\xi_f = 0.0144`$ SNU and $`\xi_r = 0.0126`$ SNU, and the ideal rate falls
from 0.110 to 0.0936 bits per symbol.

### 10.15 Reconciliation efficiency against SNR: one LDPC code, simulated by HDirac in CI

The run of section 10.6 takes the reconciliation efficiency $`\beta`$ as an input and runs no reconciliation: no
code is decoded and no syndrome is sent. Since 2026-12-18 a table under the run, on tab A, shows what $`\beta`$
means for one LDPC code at one reconciliation dimension, as [HDirac](https://github.com/aff3ct/HDirac) (MIT)
simulates it. The page decodes nothing, and nothing on it reads the table: the run still uses the $`\beta`$ the
reader sets. HDirac is the simulator of L. Martial, A. Rosio, E. Diamanti, A. Cassagne and B. Gouraud
(arXiv:2606.02323), on AFF3CT (MIT) and Eigen (MPL-2.0). It is a CI-only submodule, built and run by the job
`cv-reconciliation` and nowhere else ([`tools/cvqkd-reconciliation`](../tools/cvqkd-reconciliation/README.md)):
`.gitmodules` sets `update = none` for it, so that the jobs and scripts that update every submodule recursively do
not clone it, or AFF3CT's submodules and Eigen through it.

**What HDirac simulates**, by its source and documentation at the pin, `8e3b2148`: Alice's Gaussian symbols
through an additive Gaussian channel; Bob's frame cut into sub-vectors of dimension $`d`$, each mapped onto his
random binary key vector by an orthogonal transform made of Householder reflections (for $`d = 64`$ the
construction of cost $`O(d^2)`$, `src/Module/Rotation_vectors_computer.cpp`: a reflection for each dimension from
$`d`$ down to 1, each drawn from a random Gaussian vector); the log-likelihood ratios of the virtual channel this makes, which
approaches a binary-input Gaussian channel as $`d`$ grows; and the LDPC code decoded towards Bob's syndrome
(the coset decoder: belief propagation, flooding schedule, sum-product, at most 500 iterations, set in
`src/HDirac.cpp`). Each $`\beta`$ sets the SNR (`beta_to_snr` in `src/Tools/Helper.cpp`):

```math
\mathrm{SNR} = 2^{2R/\beta} - 1, \qquad\text{that is}\qquad R = \beta \cdot \tfrac{1}{2}\log_2(1 + \mathrm{SNR}),
```

$`\beta`$ being the code's rate over the capacity of a real Gaussian channel, which is how the rate of
section 10.1 uses it for homodyne detection, where $`I_{AB} = \tfrac{1}{2}\log_2(1 + \mathrm{SNR})`$ per symbol.
HDirac's report heads this SNR "Eb/N0". The table is one code at one SNR for each $`\beta`$; the run applies its
$`\beta`$ at whatever SNR its link gives, where a code of another rate would be needed, which the page does not
model.

**The code and the reference file.** The regression's one test case decodes the code in
`ci/test_matrices/input/n204800_r0p09765625_cil_RA_SPPCOM_2.bsparse`, which is in HDirac's repository:
$`n = 204{,}800`$, $`k = 20{,}000`$, a syndrome of 184,800 bits, $`R = 0.09765625`$ (HDirac prints 0.0976562).
HDirac's documentation says the codes of its examples are those of Çil and Schmalen's IR_for_CVQKD (GPL-3.0),
converted to its format, and for this one CI checks it edge for edge (section 10.16); the matrix is read in CI only and
no copy of it is made. The reference file,
`ci/error_rate_references/LDPC/coset/householder_od2/sequence/n204800_r0p09765625_VC64_flooding_SPA.txt`, has a
header for a sweep of $`\beta`$ from 100 % down to 85 % in steps of 1 %, each point run until 100 frames have
failed or 1,000 have run, and sixteen rows, whose elapsed times add up to about 3 h 5 min. Its first line gives the
regression's own command, $`\beta`$ from 1.0 to 0.90 in steps of 0.09, and its authors commented out fourteen of
its rows: the regression reads two, $`\beta`$ = 100 % and 91 %, which took 19 minutes on their machine. The code
the regression runs has not changed since the file was added on 2026-06-15 but for a declaration (`643b41d`) and
the sign correction of the $`O(d^3)`$ construction's random matrix (`8e3b214`), which the regression does not use;
HDirac's pins of AFF3CT (v4.2.1) and Eigen (5.0.1) are those of its tag v1.0.0.

| $`\beta`$ | SNR (dB) | Reference file: frames failed | This repository's run, 2026-12-18 |
|---|---|---|---|
| 100 % | -8.39 | 100 of 100 | 100 of 101 (one decoded) |
| 91 % | -7.95 | none of 1,000 | none of 1,000 |

**How the regression is run here.** `ci/test-regression.py`, unmodified, from HDirac's root, with the arguments
of its authors' GitLab CI but one (below), and HDirac built with their build script and the flags of their CI's
build job. The binary the script is given, `tools/cvqkd-reconciliation/hdirac_parallel.py`, runs each $`\beta`$
point the script asks for by HDirac processes of its own, at that $`\beta`$ alone, with the point's 1,000 frames
and 100 failed frames shared among them, and adds their counts as AFF3CT's `Monitor_BFER` does (FER =
FE/FRA, or 1/FRA where no frame failed). One process per point because in one process a point that follows one
ended by its frame-error limit can stop after its first frame: AFF3CT's `Monitor_reduction` refreshes at most every
500 ms (HDirac's `refresh_fcy`), HDirac resets the module's monitor between points but not the reduction's copy of
it, and a first frame faster than that reads the previous point's count. On 2026-12-18 the point at 91 % stopped
after one frame on a 5.1 GHz core and ran all its frames on a 3.9 GHz one; the script skips a point of fewer than
50 frames, so on a fast machine it would check $`\beta`$ = 100 % alone. Several processes a point because the
two points are 19 minutes on one core of the authors' machine. HDirac seeds its generators from `time(NULL)`, so
the processes start at least a second apart, and their seeds, which each prints, must all differ.

**The band.** The script holds each point to the reference row of the same SNR: it passes when

```math
|\mathrm{FER} - \mathrm{FER}_{\text{ref}}| \le s\,\sigma, \qquad
\sigma = \sqrt{\mathrm{FER}_{\text{ref}}\,(1 - \mathrm{FER}_{\text{ref}})/\mathrm{FRA}_{\text{ref}}},
```

and where $`\mathrm{FER}_{\text{ref}} \ge 0.99`$ when the two differ by 0.01 at most. The reference row at 91 % has
no failed frame, which HDirac prints as 1/FRA = $`10^{-3}`$, so $`\sigma = 9.995\times10^{-4}`$: with the authors'
$`s = 1`$ a run passes with no failed frame or one, and fails with two. The first run here had two, each with about
140 bit errors of 204,800, and failed the regression. At 91 % 8,000 more frames, in 16 processes of 500, had 5
failed, a FER of $`6.3\times10^{-4}`$ (a 95 % Poisson interval of $`2.0\times10^{-4}`$ to $`1.5\times10^{-3}`$); at
that FER, two or more failed frames in 1,000 come in 13 % of runs (from 1.8 % to 43 % over the interval). So the job
runs the script at $`s = 3`$, its own default, which passes up to three failed frames and fails four (0.4 % of runs
at that FER); its verdict is printed, and the job does not decide by it (below).

**The script's verdict.** The script takes each FER from the three significant digits HDirac prints. At 100 %,
where the reference's FER is 1 and the rule the fixed 0.01, one decoded frame in 101 is printed 9.90e-01, and
$`1 - 0.99`$ is $`0.010000000000000009`$ in double precision: the script fails the point, though 100 failed frames of
101 are within 0.01 of 1. HDirac decodes about one frame in 440 there (below), so the script's own verdict fails
about one run in five that way, and the run this repository's table shows is one of them. The job therefore prints
the script's verdict, requires that it read both points (50 frames or more each, as the script does before it
compares), and decides with `hdirac_points.py --check`, by a threshold on each point's frame counts.

**The thresholds.** At 91 % the count is $`X`$, the frames of the point's 1,000 that fail; at 100 % it is $`D`$, the
frames that decode before the point's 100th failure, which is where the point stops. With $`p`$ the rate at which a
frame fails at 91 % and $`q`$ the rate at which one decodes at 100 %, $`X`$ is binomial and $`D`$ negative binomial,
$`P(D = d) = \binom{d+99}{d} q^d (1-q)^{100}`$, and $`D \ge k`$ exactly when at least $`k`$ of the first $`k + 99`$
frames decode, so

```math
P(X \ge k) = \sum_{j \ge k} \binom{1000}{j} p^j (1-p)^{1000-j}, \qquad
P(D \ge k) = \sum_{j \ge k} \binom{k+99}{j} q^j (1-q)^{k+99-j}.
```

The rates are those of runs made here to set the thresholds, apart from the regression: at 91 %, 16 processes of
500 frames had 5 failed of 8,000, $`p = 5/8000`$; at 100 %, 16 processes of 64 frames had 2 decoded of 1,024,
$`q = 2/1024`$ (from $`2.4\times10^{-4}`$ to $`7.0\times10^{-3}`$ at 95 %; with the authors' 100 and the 201 of this
repository's two runs, 3 decoded of 1,325). The job may fail a run with nothing changed with a chance of at most
1e-04, half of it at each point, and each point fails at the smallest count whose chance is within its half:

| Point | Count | Fails at | Chance with nothing changed | One count lower |
|---|---|---|---|---|
| 91 % | $`X`$ of 1,000 failed | 6 | 4.80e-05 | 4.70e-04 |
| 100 % | $`D`$ decoded before the 100th failure | 5 | 2.23e-06 | 5.51e-05 |

so a run with nothing changed fails the job with a chance of $`1 - (1 - 4.80\times10^{-5})(1 - 2.23\times10^{-6})`$
= 5.02e-05. A threshold of 4 at 100 % would be 5.51e-05 there, over its half, and 1.03e-04 for the run.
`tools/cvqkd-reconciliation/hdirac_points.py` (`MEASURED`, `thresholds()`) computes them, the JSON carries them, and
`tests/test_cvqkd_reconciliation.py` recomputes them exactly, in rational arithmetic, from the negative binomial's
own sum rather than the identity above. They hold at the measured rates: at the upper 95 % bounds of the two
(Clopper-Pearson, 1.46e-03 for $`p`$ and 7.04e-03 for $`q`$) the chances would be 3.86e-03 at 91 % and 8.91e-04 at
100 %. What they catch is coarse: a change that made frames fail five times as often at 91 % would fail a run with a
chance of about 10 %, ten times as often about 59 %. The job's log names a point that crosses its threshold and gives
every process's counts.

**Time.** In an ubuntu:24.04 container, the job's checkout of HDirac and of what it is built from took 28 s
(143 MB), its build 217 s with 20 threads and 480 s with 4, and the regression 300 s on 4 CPUs (two cores and their
second threads), on a machine other work was running on. On the runner the build is cached by HDirac's commit, its
flags and the runner's system, and saved as soon as it is built; with it cached, the job's own time is mostly the
regression's, and its timeout allows for a build from a cold cache.

**What this is not.** A simulation, by HDirac, of one code at one dimension and two SNRs (and the authors' sixteen),
not of a device or a link, and not a statement about any product. It replaces nothing on the page: the run's
$`\beta`$ is still a number the reader sets, and no number the page computes reads the table.

**A defect at the pin.** At $`d = 64`$ HDirac's transform does not take every sub-vector of Bob's symbols onto his key
vector: 6,729 of 192,000 were off by more than $`10^{-6}`$ on 2026-12-27, because rounding in the last of its reflections
can change a sign. One changed line leaves 3 of them. It is reported as
[aff3ct/HDirac#3](https://github.com/aff3ct/HDirac/issues/3). The table's rows are of the code as it is at the pin, and
no effect on a frame error rate has been shown.

**Checks.** The job `cv-reconciliation` fails if HDirac does not build, if its regression does not read both
points, if `tools/cvqkd-reconciliation/hdirac_points.py --check` finds that
`src/lib/sim/cvqkdReconciliation.json`'s reference rows, pins, code and thresholds are not the submodule's and the
measured rates', or that a point of the run, of the JSON's run or of the reference file crosses its threshold, or if
any of three controls does not fail as it must, on that one thing alone (the JSON's point at 100 % given half its
failed frames; one reference row changed; the run's point at 91 % given 6 failed frames, the smallest count its
threshold fails). `tests/test_cvqkd_reconciliation.py` holds the JSON's pin, its sweep
(HDirac's single-precision loop), its counts (AFF3CT's formulas) and its SNRs without a build, and the wrapper with
a stand-in for HDirac; `src/components/cvQkdReconciliationTable.test.ts` holds the table to the JSON and its
wording; `scripts/spa_tabs_smoke.py`'s run phase finds the table in the built page with its two columns apart.

### 10.16 A second implementation of the reconciliation, in CI only

Section 10.15 holds HDirac to its own reference file. Since 2026-12-25 the job `cv-reconciliation` also holds it to
an implementation that shares no code with it: E. E. Çil and L. Schmalen's *information-reconciliation* 1.0.0
(their repository IR_for_CVQKD, GPL-3.0-or-later; arXiv:2408.00569). The job installs its wheel, pinned by hash, in
an environment of its own and drops it; `tools/cvqkd-reconciliation/ir_agrees.py`, this repository's code, calls it.
Nothing on the page changes: it shows section 10.15's table and decodes nothing.

**What can be compared.** The matrix HDirac's regression decodes is the package's own. The package's default matrix
has 1,980,000 rows and 2,000,000 columns and is cut to a rate; its first 184,800 rows are HDirac's
`n204800_r0p09765625_cil_RA_SPPCOM_2.bsparse` edge for edge, 802,351 of them. So the code, its rate and its block
length are the same, and at one dimension, one $`\beta`$ and one iteration limit so must be the rate at which frames
fail. The dimension is $`d = 8`$, by octonions, the largest the package has. The points the page shows are at
$`d = 64`$, by Householder reflections, and the package cannot check those.

**With no chance in it.** On 4,096 octets from a fixed seed, at the SNR of $`\beta`$ = 95 %, with $`x`$ Alice's
octet and $`y`$ Bob's as octonions, $`u`$ Bob's bits as signs and $`V`$ the variance of Alice's symbols:

| Quantity | HDirac | The package | Largest difference | Allowed |
|---|---|---|---|---|
| Bob's message | $`uy`$ | $`uy/(\sqrt{8}\,\lVert y\rVert)`$ | 3.3e-16 | 1e-12 |
| Alice's rotation | $`(uy)x^{-1}`$ | the message times $`\bar{x}/\lVert x\rVert`$ | 4.4e-16 | 1e-12 |
| The log-likelihood ratios | $`2\,\mathrm{SNR}\,\lVert x\rVert^2/(dV)`$ times the quotient | from its own scaling | 1.3e-15 | 1e-12 |
| The SNR of $`\beta`$, 80 % to 100 % | `beta_to_snr`, single precision | `snr_from_capacity` | 1.3e-08 | 1e-06 |

the first two after the scales are removed. The package's syndromes of four random words are those of HDirac's
matrix, all 739,200 bits. HDirac's product, division, norm and SNR are its own functions, compiled from its
`src/Tools/Helper.cpp`; its formula for the ratios is written out in the comparison, because the class that has it
needs AFF3CT.

**With chance: the frames that fail.** Each decodes 120 frames of its own at $`\beta`$ = 95 % (SNR −8.15 dB) by
flooding sum-product with at most 500 iterations, HDirac in single precision and the package with its look-up tables
for tanh and atanh, its default. The rule was fixed, and committed, before the package's frames were run. Let
$`A`$ and $`B`$ be the two counts of failed frames of $`m = 120`$ and $`p`$ the common rate. $`A - B + m`$ is a sum of
$`2m`$ independent trials, $`m`$ of chance $`p`$ and $`m`$ of chance $`1-p`$, whose mean is $`m`$ whatever $`p`$ is,
and by Hoeffding's theorem (Ann. Math. Statist. **27**, 713, 1956) no such sum has heavier tails than the binomial
of the same mean, so

```math
P(|A - B| \ge k) \;\le\; P\left(\left|\mathrm{Bin}(2m, \tfrac{1}{2}) - m\right| \ge k\right)
 = 2 \sum_{j \ge k} \binom{2m}{m+j}\, 4^{-m},
```

with equality at $`p = \tfrac{1}{2}`$. It is 7.56e-05 at $`k = 31`$ and 1.30e-04 at 30, and the budget is 1e-04, so
the comparison fails when the counts are **31 or more** apart. No rate has to be estimated for it. The budget is
apart from section 10.15's: a run of the job with nothing changed fails on one of the two with a chance of at most
5.02e-05 + 7.56e-05 = 1.26e-04.

On 2026-12-25 HDirac failed 46 of 120 and the package 52 of 120, 6 apart; in two more runs, 49 and 47, and 54 and 53.
Neither program's frames can be replayed from outside, so each run is of new ones.

**What it would miss.** $`\beta`$ = 95 % is where a small shift changes the count most: in runs of HDirac made to
choose the point, with the same matrix at $`d = 8`$, 2 frames of 80 failed at 93 %, 14 at 94 %, 39 at 95 %, 57 at
96 % and 70 at 97 %. (While the decoder's settings were chosen the package also decoded 12 frames at 95 %, of which 8
failed; they are in no count here.) At those rates, and 85 of 200 for HDirac at 95 %, a package that failed as HDirac
does at 93 % or 97 %, 0.10 dB away, would be caught in 99.9 % of runs or more, but one that failed as at 94 % or 96 %,
0.05 dB away, in 47 % and 71 %. A difference of less than about 1 % in $`\beta`$ is not seen.

**Planted errors.** With one edge of HDirac's matrix moved, the matrix and the syndromes fail and nothing else does.
With one sign of Alice's rotation wrong, the rotation and the ratios fail and nothing else does. With the package's
decoder stopped after 50 iterations, 120 of its 120 frames fail against HDirac's 46, 74 apart. The job runs these
three. A fourth, run by hand, decodes the package's frames at the SNR of $`\beta`$ = 92 %, 0.15 dB higher: 2 of 120
failed, 44 apart, which the rule catches; it is not in the job because, at 85 of 200, about 4 runs in 10,000 would
miss it.

**Not compared.** The two decoders frame by frame: HDirac's binary takes no frames from outside, so the counts are of
different frames. HDirac's $`d = 64`$, as above. The package's layered schedule. And as in section 10.15 these are two
simulations of one code, not a device or a link.

**Time.** In an ubuntu:24.04 container on 4 CPUs (two cores and their second threads), on a machine other work was
running on: the wheel and its environment 5 s, the exact comparisons and their two planted errors 5 s, HDirac's frames
86 s, the package's 163 s and the planted error on frames 31 s; 290 s in all.

### 10.17 One sender, many users

In a passive optical network a splitter gives each of $`N`$ users an equal share of every pulse. `/qkd-protocols?view=cv` calculates the key
of each user for the two protocols of Hajomer *et al.* (Light: Science & Applications **13**, 291, 2024, with its numbers of figures and tables) in `src/lib/sim/cvManyUsers.ts`: Gaussian modulation, heterodyne
detection, reverse reconciliation, a trusted detector, collective attacks, an endless run.

- **All others untrusted.** A user behind a fibre of transmittance $`\eta`$ has the rate of section 10.1 at the transmittance $`\eta/N`$: the
  splitter is a loss like any other. All $`N`$ users make a key from the same pulses, so together they get $`N`$ times that.
- **Trusted in turn.** User $`i`$ believes that the $`i - 1`$ users before took and measured their shares. Those modes are then not the
  eavesdropper's: they join the purified state of Alice and user $`i`$ in both entropies of the Holevo bound. The modes are alike, so all of
  their correlation is in one sum mode, and the matrices stay at three and four modes for any $`N`$.

The settings are those the article prints for its Fig. 3: modulation 4, excess noise 0.005 at the fibre's output, detectors of 86 % with
noise 0.02, all in shot-noise units, and a reconciliation efficiency of 95 %. At 23 points read from the vector file of the preprint's figure, for 2, 4, 8 and
16 users, up to 8 dB and both protocols, the formula is within 0.5 %; the article's own figure repeats those points within 0.7 %. For one user it agrees with `gg02Rate` of section 10.1 to 1e-6.

**Beside the article's experiment**, whose set-up the page draws after its Fig. 4 and plays in six steps (`src/lib/figures/eightUsersFigure.ts`). Eight users behind one splitter, modulation 1.26, detectors of 68.5 %, $`10^8`$ pulses a second. `keyWith`
writes out the modes of users who differ. With the transmittance, noise, efficiency and share of failed blocks that Table 1 prints for
each user, it gives all sixteen of its key rates within 1 %, with nothing fitted: together 1,510 kbit/s with nobody trusted (reported 1,513)
and 2,104 with trust in turn (reported 2,109). Two readings are this project's. The table calls its excess noise that at the channel's
output, but its values are those of Fig. 5a times 0.685, so it is taken as what the detectors see and divided by 0.685 here; without that every rate
comes out too high, by 0.0012 to 0.0022 bits per pulse. And the order of trust is that of the rates at an efficiency of 95 %. The reported rates
are calculated by the authors from what they measured, so this compares two calculations.

**What trust means.** The key of a user who trusts others is secret from the eavesdropper and from the users who come later, not from those
trusted. The detectors' own loss and noise are trusted throughout: counted to the eavesdropper, they would leave 4 or more users who trust nobody
without a key at any loss. A switch that gave all the light to one user at a time would give more in total, at each number of users and loss
that the page offers.

**A run that ends.** `keyAfter` takes section 10.6's rate for a user who trusts nobody, at the transmittance $`\eta/N`$: half of the pulses
estimate the line, the noise is the largest its interval allows, and each failure probability is $`10^{-10}`$. The interval of the noise is as
wide for a weak share as for a strong one, so a run must be longer the more users there are: at 2 dB, two users have a key from about
$`1.8\times10^{6}`$ pulses, four from $`1.6\times10^{7}`$ and eight from $`4.5\times10^{8}`$. `shortestRun` finds that length by halving the interval of its logarithm.

Not included: the shortest run of users who trust each other, and a search for the best order of trust.

---

## 11. References

Full citations in [`references.md`](references.md).

- X. Ma, B. Qi, Y. Zhao, H.-K. Lo, *Practical decoy state for quantum key
  distribution*, Phys. Rev. A **72**, 012326 (2005),
  [arXiv:quant-ph/0503005v5](https://arxiv.org/abs/quant-ph/0503005v5) — the
  channel model, Eqs. 5/10/11, and the decoy bounds, Eqs. (15) to (26) and
  (33) to (37) in v5's numbering (section 4).
- H.-K. Lo, X. Ma, K. Chen, *Decoy state quantum key distribution*,
  Phys. Rev. Lett. **94**, 230504 (2005),
  [arXiv:quant-ph/0411004](https://arxiv.org/abs/quant-ph/0411004) — the rate,
  Eq. (11), and the Vacuum+Weak protocol, with $`e_0 = 1/2`$ for the vacuum.
- D. Gottesman, H.-K. Lo, N. Lütkenhaus, J. Preskill, QIC **4**, 325 (2004) —
  the GLLP rate.
- C. C. W. Lim *et al.*, Phys. Rev. A **89**, 022307 (2014) — the finite-key
  treatment this project approximates.
- J. Martinez-Mateo, C. Pacher, M. Peev, A. Ciurana, V. Martin, *Demystifying the
  Information Reconciliation Protocol Cascade*,
  [arXiv:1407.3257v2](https://arxiv.org/abs/1407.3257v2) (2014) — the Cascade of the
  block `/bb84` distils, and its Table 3 (section 5).
- D. Tupkary, N. Lütkenhaus, *Using Cascade in Quantum Key Distribution*,
  [arXiv:2307.00576v2](https://arxiv.org/abs/2307.00576v2) (2023) — what counting one
  side's parities leaves out (section 5).
- H.-K. Lo, M. Curty, B. Qi, Phys. Rev. Lett. **108**, 130503 (2012) — MDI-QKD, its
  rate and Fig. 2.
- X. Ma, M. Razavi, Phys. Rev. A **86**, 062319 (2012) — the closed forms of section 9.2.
- F. Xu, M. Curty, B. Qi, H.-K. Lo, New J. Phys. **15**, 113007 (2013), arXiv:1305.6965 — a system
  model of MDI-QKD, which section 9.8's test counts.
- F. Xu, H. Xu, H.-K. Lo, Phys. Rev. A **89**, 052333 (2014), arXiv:1406.0188v1 — section 9.8: MDI-QKD
  with two decoys and a finite number of signals.
- C. C.-W. Lim, F. Xu, J.-W. Pan, A. Ekert, Phys. Rev. Lett. **126**, 100501 (2021), arXiv:2009.04882v2 —
  section 9.8: BBM92's key length.
- M. Tomamichel, C. C. W. Lim, N. Gisin, R. Renner, Nat. Commun. **3**, 634 (2012), arXiv:1103.4130v2 —
  section 9.8: the key from one basis and the errors from the other.
- X. Ma, C.-H. F. Fung, H.-K. Lo, Phys. Rev. A **76**, 012307 (2007) — section 9.3.
- S. Pirandola, R. Laurenza, C. Ottaviani, L. Banchi, Nat. Commun. **8**, 15043 (2017) —
  the repeaterless bound.
- M. Lucamarini *et al.*, *Implementation Security of Quantum Cryptography*, ETSI White
  Paper No. 27, first edition (July 2018) — section 9.6, and the note on `/qkd-protocols`
  about denial of service and the authenticated classical channel.
- A. Huang *et al.*, Phys. Rev. Applied **12**, 064043 (2019), arXiv:1902.09792; M.
  Lucamarini *et al.*, Phys. Rev. X **5**, 031030 (2015), arXiv:1506.01989; G. Zhang
  *et al.*, PRX Quantum **2**, 030304 (2021), arXiv:2012.08702 — the senders' side, in
  the same note.
- S. Fossier, E. Diamanti, T. Debuisschert, R. Tualle-Brouri, P. Grangier, J. Phys. B
  **42**, 114014 (2009), arXiv:0812.4314 — section 10.1's rate with a trusted homodyne or
  heterodyne receiver, and the covariance matrices the tests build.
- S. Fossier *et al.*, New J. Phys. **11**, 045023 (2009) (2009b) — the field test whose
  receiver Qi *et al.* use.
- B. Qi, W. Zhu, L. Qian, H.-K. Lo, New J. Phys. **12**, 103042 (2010), arXiv:1006.0726 —
  GMCS QKD beside DWDM channels: the parameters `/cv-qkd` starts at, and its Fig. 4.
- R. Kumar, H. Qin, R. Alléaume, New J. Phys. **17**, 043027 (2015), arXiv:1412.1403 — the
  Raman noise of section 10.2, their section III and Fig. 2b.
- A. A. E. Hajomer, I. Derkach, R. Filip, U. L. Andersen, V. C. Usenko, T. Gehring, Light Sci. Appl. **13**,
  291 (2024), arXiv:2402.16044 — section 10.17: one sender and many users.
- A. A. E. Hajomer, I. Derkach, V. C. Usenko, U. L. Andersen, T. Gehring, Phys. Rev. Lett.
  **135**, 170804 (2025), arXiv:2502.17388 — the heterodyne check of section 10.4.
- A. Leverrier, F. Grosshans, P. Grangier, Phys. Rev. A **81**, 062343 (2010),
  arXiv:1005.0339 — section 10.6: the finite-size rate, its correction and its estimators,
  Eqs. (4), (10), (17) to (22), (24), (30) and (33) of the arXiv version.
- P. Jouguet, S. Kunz-Jacques, E. Diamanti, A. Leverrier, Phys. Rev. A **86**, 032309 (2012),
  arXiv:1206.6357 — section 10.6 with a trusted receiver, Eqs. (20), (22), (23), (26) to (29)
  and (33) of the arXiv version.
- M. J. Wichura, Appl. Stat. **37**, 477 (1988), Algorithm AS 241 — the normal quantile of
  section 10.6. G. Marsaglia, W. W. Tsang, ACM Trans. Math. Softw. **26**, 363 (2000) — its
  chi-squared draws.
- H. Qin, R. Kumar, V. Makarov, R. Alléaume, Phys. Rev. A **98**, 012312 (2018),
  arXiv:1805.01620v2 — section 10.9: the receiver's linear range (Eq. (9)), the estimators
  (Eqs. (1) to (4)), the offset (Eq. (20)), the excess noise of an intercept and resend
  (Sec. V B), Fig. 5's numbers and the check of Sec. VI.
- H. Qin, R. Kumar, R. Alléaume, Phys. Rev. A **94**, 012325 (2016), arXiv:1511.01007v1 —
  section 10.9: the saturation model (Eq. (8)), the closed forms of Eqs. (16), (17), (A5) and
  (B14), and the radical post-selection of Sec. VIII b, the page's check.
- F. Laudenbach *et al.*, Adv. Quantum Technol. **1**, 1800011 (2018), arXiv:1703.09278 —
  their Eq. (9.63), which counts twice section 10.2's Raman noise.
- T. Kawakami, H. Kawahara, T. Okamura, W. Maeda, Entropy **27**, 45 (2025) — an S-band
  channel beside C- and L-band channels, and the in-band noise counted as section 10.2 does.
- J. Lin, T. Upadhyaya, N. Lütkenhaus, Phys. Rev. X **9**, 041064 (2019) — the numerical
  proof behind discrete-modulated results, which section 10 does not compute.
- F. Grosshans, P. Grangier, Phys. Rev. Lett. **88**, 057902 (2002), arXiv:quant-ph/0109084;
  F. Grosshans *et al.*, Nature **421**, 238 (2003), arXiv:quant-ph/0312016; C. Weedbrook
  *et al.*, Phys. Rev. Lett. **93**, 170504 (2004), arXiv:quant-ph/0405105 — the 2002
  proposal and its analysis, reverse reconciliation, and the measurement of both
  quadratures, in the table of section 10.7's view.
- S. Pirandola *et al.*, Nat. Photon. **9**, 397 (2015), arXiv:1312.4104 — CV-MDI, which
  that table lists as not modelled.
- ETSI GR QKD 003 V2.1.1 (2018), section 5.2.5, and ETSI GS QKD 012 V1.1.1 (2019), section
  5.3.3; ITU-T X.1711 (03/2026), section 7.4.2 — what is counted as Eve's, and the shared
  fibre without numbers.
- N. Jain *et al.*, Nat. Commun. **13**, 4740 (2022), arXiv:2110.09262, with its Fig. 3 data,
  doi:10.11583/DTU.20198891.v1; A. A. E. Hajomer *et al.*, Optica **13**, 1035 (2026), arXiv:2504.09308, with its
  data summary, doi:10.5281/zenodo.19698433 — the two data sets of section 10.8, reported
  and not reproduced.

- Y. Sun, J. Ma, X. Wang, S. Yu, Z. Chen, H. Guo, *Continuous-Mode Analysis of Improved Two-Way CV-QKD*, Symmetry **18**, 382 (2026), [doi:10.3390/sym18020382](https://doi.org/10.3390/sym18020382), preprint arXiv:2601.19348v1 — section 10.13: the improved two-way protocol, Eqs. (8), (15), (17), (22)-(23), (24)-(25), (26)-(27), (29) and (39), (41), the ideal and finite-size Holevo bounds (Eqs. (42)-(49)) with Eq. (39)'s bracket and T_min = (t_min)^2 making the finite-size covariance positive semidefinite and Eq. (16)'s n/N bracket, and the reported points of section 4 (48.27 km ideal, 38.04 km practical, 25.27 km one-way, about 50 %, about 3 times the excess-noise tolerance at 50 km, mode matching 0.97 and 0.995, N = 1e8).
- Y. Xu, T. Wang, H. Zhao, P. Huang, G. Zeng, *Round-trip multi-band quantum access network*, Photonics Research **11**, 1449 (2023), arXiv:2305.05919v1 — section 10.12: 825.82, 674.46 and 635.95 bit/s for three users over 30 km, asymptotic (the abstract's 600 bps).
- Y. Xu *et al.*, *A polychromatic continuous-variable quantum communication network enabled by optical frequency combs*, arXiv:2503.04399v2 (2025-06-11) — section 10.12: a network capacity of 19 users and whole-network totals, 8.75 Gbps at 5 km asymptotic, 0.82 Mbps at 120 km finite-size, 89.10 Mbps at 40 km composable, 13.66 Mbps at 40 km composable finite-size.
- N. Makris *et al.*, *Full Mesh Dynamic Four-User Entanglement-based Switched QKD Network Integrated with SD-KMS*, arXiv:2611.15374v1 (2026-11-11) — section 10.12: links generating 4,060 to 7,081 bit/s, 10,000-key buffers of 256-bit keys, a 1 key/s agent fetch, 0.5 key/min per node for the IPsec encryptors.
- P. Horoschenkoff *et al.*, *DemoQuanDT: A Carrier-Grade QKD Network*, arXiv:2503.21186v1 (2025-03-27) — section 10.12: UKMS/AKMS/CKMS trusted nodes over Berlin-Bonn, 923 km.
- L. Martial, A. Rosio, E. Diamanti, A. Cassagne, B. Gouraud, *Multidimensional Reconciliation in Continuous-Variable QKD: Review, Coding Schemes, and Open-Source Simulation*, arXiv:2606.02323 (v1 2026-06-01; v3 2026-12-18) — section 10.15: the paper HDirac's README names; HDirac (github.com/aff3ct/HDirac, MIT) at `8e3b2148`, its regression's code and reference file.
- A. Cassagne *et al.*, *AFF3CT: A Fast Forward Error Correction Toolbox!*, SoftwareX **10**, 100345 (2019) — section 10.15: the framework HDirac is built on (v4.2.1), and its `Monitor_BFER`'s FER and BER.
