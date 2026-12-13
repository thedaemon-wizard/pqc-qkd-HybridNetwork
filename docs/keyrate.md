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

---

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
> consecutive ones and this channel model ignores both.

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
- **Temperature drift, chromatic dispersion, and wavelength-dependent detector
  efficiency** are not modelled at all.
- **Error correction is not performed.** `reconciliation.py` hashes Alice's bits
  and applies a heuristic entropy margin; it does not run Cascade or LDPC, and
  no real leakage is measured. $`f_{\mathrm{EC}}`$ is an assumed constant.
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
($`\tfrac{1}{2}`$ and $`f_{\mathrm{EC}}`$).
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
| [LDPC4QKD](https://github.com/XQP-Munich/LDPC4QKD) | Rate-adaptive LDPC reconciliation -- would **measure** $`f_{\mathrm{EC}}`$ instead of assuming it | GPL-3.0 | 2026-08-22 |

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
is in [`roadmap.md`](roadmap.md).

| Where | File |
|---|---|
| Reference, standard library only | [`tools/protocol_rates.py`](../tools/protocol_rates.py) |
| Browser port | [`services/webui-frontend/src/lib/sim/protocolRates.ts`](../services/webui-frontend/src/lib/sim/protocolRates.ts) |
| Golden vectors, written by the reference | [`services/webui-frontend/src/lib/sim/protocolRatesGolden.json`](../services/webui-frontend/src/lib/sim/protocolRatesGolden.json) |

`tests/test_protocol_rates.py` holds the reference to the sources, and
`protocolRates.test.ts` holds the browser port to the golden vectors. Both run in CI.

Since 2026-12-13 the page has three views. Its discrete-variable view draws this
section's curves, its continuous-variable view section 10.1's rate with no classical
channel in the fibre (section 10.6), and its comparison both on the same axes.
All three call
[`services/webui-frontend/src/lib/sim/qkdFamilies.ts`](../services/webui-frontend/src/lib/sim/qkdFamilies.ts),
which calls the two models and has no formula of its own; `qkdFamilies.test.ts` holds
it to both on a table of inputs and at the two golden files' numbers.

### 9.1 What the three share

Every rate here is **asymptotic**, with infinitely many decoy states where there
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

- **Finite-key effects.** MDI-QKD's finite-size analysis is a separate piece of work
  (Xu *et al.* 2013 and later), and two-photon components make it harder than BB84's.
  Nothing here is a statement about a block of data.
- **Finite decoy states.** The single-photon terms are computed, not estimated.
- **Mode mismatch, detector imbalance and source flaws.** All sources are taken as
  perfectly characterised, and all detectors as identical. Apart from the relay of
  section 9.6, which can only lower the rate, there is no attack model here: neither
  the detector attacks MDI-QKD removes nor attacks on the senders are modelled, and
  the page draws no comparison of security.
- **A comparison of systems.** A curve's reach is a statement about these formulas at
  these parameters. Fig. 2's own authors warn about the optimal-brightness assumption
  of the entanglement curve, and real records depend on hardware none of this models.

---

## 10. CV-QKD beside classical channels: the curves on `/cv-qkd`

`/cv-qkd` draws the key rate of Gaussian-modulated coherent states, GG02, when classical
channels share the fibre: against length, against the classical channels' power, and step
by step as that power rises, in the browser. It is a teaching model, like section 9's. No
backend computes these rates, no key comes from them, and nothing in the running stack
reads them. The KME's `cvqkd` backend computes the special case of section 10.1 with a
perfect receiver and no classical channels. The decision record is in
[`roadmap.md`](roadmap.md).

| Where | File |
|---|---|
| Reference, standard library only | [`tools/cvqkd_wdm.py`](../tools/cvqkd_wdm.py) |
| Browser port | [`services/webui-frontend/src/lib/sim/cvqkdWdm.ts`](../services/webui-frontend/src/lib/sim/cvqkdWdm.ts) |
| Golden vectors, written by the reference | [`services/webui-frontend/src/lib/sim/cvqkdWdmGolden.json`](../services/webui-frontend/src/lib/sim/cvqkdWdmGolden.json) |

`tests/test_cvqkd_wdm.py` holds the reference to the sources and `cvqkdWdm.test.ts` the
browser port to the golden file. Both run in CI.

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
- **The replay**: the power per channel from -20 to +10 dBm in 5 dB steps at the chosen
  length, each step's Raman noise, total and rate.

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

### 10.5 What this model does not include

- **Finite-size effects.** Every rate here is asymptotic; the papers' finite-size keys
  (Kumar *et al.*'s 24.11 kbit/s, Hajomer *et al.*'s at 100 km) are reported on the page, not
  computed. Nothing here is a statement about a block of data.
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

### 10.6 The same rate on `/qkd-protocols`

The continuous-variable view of `/qkd-protocols` draws section 10.1's rate with no
classical channel, for a homodyne and a heterodyne receiver at once, from the same
functions and the same starting parameters. At Qi *et al.*'s parameters the homodyne
curve ends at 50.67 km, as on `/cv-qkd`, and the heterodyne curve at 43.21 km. The
comparison view draws the two beside section 9's curves over that section's fibre,
0.2 dB/km in place of 0.21: the rate depends on the fibre through $`T`$ alone, so each
curve's end moves in proportion, to 53.21 and 45.37 km. `tests/test_qkd_protocols_views.py`
takes the four lengths from the reference, `tools/cvqkd_wdm.py`.

**The comparison compares formulas.** Section 9's curves are in bits per pulse (per pair
of pulses for MDI-QKD) with the intensity chosen afresh at each length, and this section's
in bits per symbol at one modulation variance. Neither model has a clock rate, a finite
key or an attack beyond its own, so the chart says nothing of bits per second, of a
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
- H.-K. Lo, M. Curty, B. Qi, Phys. Rev. Lett. **108**, 130503 (2012) — MDI-QKD, its
  rate and Fig. 2.
- X. Ma, M. Razavi, Phys. Rev. A **86**, 062319 (2012) — the closed forms of section 9.2.
- F. Xu, H. Xu, H.-K. Lo, New J. Phys. **15**, 113007 (2013) — a system model and the
  finite-decoy analysis of MDI-QKD.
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
- A. A. E. Hajomer, I. Derkach, V. C. Usenko, U. L. Andersen, T. Gehring, Phys. Rev. Lett.
  **135**, 170804 (2025), arXiv:2502.17388 — the heterodyne check of section 10.4.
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
  quadratures, in the table of section 10.6's view.
- S. Pirandola *et al.*, Nat. Photon. **9**, 397 (2015), arXiv:1312.4104 — CV-MDI, which
  that table lists as not modelled.
- ETSI GR QKD 003 V2.1.1 (2018), section 5.2.5, and ETSI GS QKD 012 V1.1.1 (2019), section
  5.3.3; ITU-T X.1711 (03/2026), section 7.4.2 — what is counted as Eve's, and the shared
  fibre without numbers.
