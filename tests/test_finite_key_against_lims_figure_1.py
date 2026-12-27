"""The finite-key length against a second transcription of its source, and against that source's Fig. 1.

Lim, Curty, Walenta, Xu, Zbinden, PRA 89, 022307 (2014), arXiv:1311.7129. The points are the authors' own: Fig. 1 is a
vector drawing in the paper's arXiv source, read there on 2026-12-27 (its axes: 59.8 units a kilometre, 1476.2 a decade).

The two transcriptions agree. The figure is not reproduced. A criterion written before the first comparison, 4.7 % at
every point to 5 km before a curve's end, failed; docs/keyrate.md section 5 has the differences and what was tried. What
this file holds is those differences, so that a change of the code that moves them is seen.
"""
from __future__ import annotations

import math
import pathlib
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "services" / "bb84-kme"))

from app.backends import _skr  # noqa: E402

# The paper's "Evaluation": two detectors, dark counts, after-pulses, optical error, and its constants.
P_DC, P_AP, E_MIS, F_EC, KAPPA, EPS_COR, MU3 = 6e-7, 4e-2, 5e-3, 1.16, 1e-15, 1e-15, 2e-4

# log10 of the block n_X, km, the figure's rate, ours over the figure's, and the (q_x, p_mu1, p_mu2, mu1, mu2) that
# maximise ours there: the paper maximises over the same five.
FIGURE_1 = [
    (4, 0.0, 4.466e-04, 0.65, (0.5632, 0.0165, 0.5699, 0.5988, 0.0831)),
    (5, 0.0, 1.572e-03, 1.01, (0.6855, 0.1000, 0.6250, 0.4947, 0.1595)),
    (5, 129.3, 2.078e-06, 0.70, (0.5590, 0.1094, 0.5729, 0.4694, 0.1682)),
    (6, 46.5, 3.721e-04, 1.11, (0.8002, 0.2105, 0.5972, 0.4450, 0.1935)),
    (6, 139.6, 2.865e-06, 0.92, (0.7224, 0.1955, 0.5374, 0.4256, 0.1957)),
    (7, 56.9, 3.612e-04, 1.15, (0.8713, 0.4158, 0.4507, 0.4266, 0.2037)),
    (7, 151.8, 2.257e-06, 1.01, (0.7962, 0.4018, 0.4101, 0.3997, 0.2023)),
    (8, 67.2, 3.105e-04, 1.12, (0.9123, 0.6340, 0.2776, 0.4333, 0.1861)),
    (8, 166.2, 9.645e-07, 1.03, (0.8110, 0.6389, 0.2358, 0.3816, 0.1732)),
    (9, 0.0, 8.841e-03, 1.12, (0.9384, 0.7774, 0.1658, 0.4736, 0.1566)),
    (9, 144.8, 7.726e-06, 1.06, (0.9114, 0.7582, 0.1514, 0.4319, 0.1607)),
]


def _h(x: float) -> float:
    return -x * math.log2(x) - (1 - x) * math.log2(1 - x)


def _second(nX_k, nZ_k, mX_k, mZ_k, mus, ps, eps_sec) -> float:
    """Eqs. (1) to (5) written again from the paper, not from _skr.py, with counts kept between 0 and their total."""
    ln = math.log(21 / eps_sec)
    tau = [sum(p * math.exp(-m) * m**i for p, m in zip(ps, mus, strict=True)) for i in (0, 1)]

    def shifted(counts, sign):
        total = sum(counts)
        return [math.exp(m) / p * min(max(c + sign * math.sqrt(total / 2 * ln), 0), total)
                for c, p, m in zip(counts, ps, mus, strict=True)]

    def vacuum_and_single(counts):
        up, down, (a, b, c) = shifted(counts, 1), shifted(counts, -1), mus
        s0 = max(tau[0] * (b * down[2] - c * up[1]) / (b - c), 0)
        return s0, tau[1] * a * (down[1] - up[2] - (b * b - c * c) / a**2 * (up[0] - s0 / tau[0])) / (a * (b - c) - b * b + c * c)

    s0, s1 = vacuum_and_single(nX_k)
    z1 = vacuum_and_single(nZ_k)[1]
    x = tau[1] * (shifted(mZ_k, 1)[1] - shifted(mZ_k, -1)[2]) / (mus[1] - mus[2]) / z1
    both = (z1 + s1) / (z1 * s1 * (1 - x) * x)
    phi = x + math.sqrt((z1 + s1) * (1 - x) * x / (z1 * s1 * math.log(2)) * math.log2(both * 21**2 / eps_sec**2))
    n = sum(nX_k)
    return s0 + s1 * (1 - _h(phi)) - F_EC * _h(sum(mX_k) / n) * n - 6 * math.log2(21 / eps_sec) - math.log2(2 / EPS_COR)


def _block(log_n: int, km: float, free) -> tuple[dict, float]:
    """The counts the paper's channel model expects of a block, and the pulses sent for it."""
    qx, p1, p2, mu1, mu2 = free
    ps, mus = (p1, p2, 1 - p1 - p2), (mu1, mu2, MU3)
    eta = 10 ** (-0.2 * km / 10) * 0.1
    click = [1 - (1 - 2 * P_DC) * math.exp(-eta * m) for m in mus]
    rate = [d * (1 + P_AP) for d in click]
    # The text prints the optical error with the channel's transmittance; with it the rates fall ten times short of the
    # figure, or to zero, so it is read as the whole system's, detectors included.
    error = [P_DC + E_MIS * (1 - math.exp(-eta * m)) + P_AP * d / 2 for m, d in zip(mus, click, strict=True)]
    sent = 10.0**log_n / (qx**2 * sum(p * r for p, r in zip(ps, rate, strict=True)))
    counts = {name: [sent * q * p * v for p, v in zip(ps, values, strict=True)] for name, q, values in (
        ("nX_k", qx**2, rate), ("nZ_k", (1 - qx) ** 2, rate), ("mX_k", qx**2, error), ("mZ_k", (1 - qx) ** 2, error))}
    return {**counts, "mus": mus, "ps": ps}, sent


@pytest.mark.parametrize("log_n, km, drawn, ratio, free", FIGURE_1)
def test_the_key_length_and_its_distance_from_the_figure(log_n, km, drawn, ratio, free):
    block, sent = _block(log_n, km, free)
    length = 10.0**log_n / 3
    for _ in range(60):  # the paper's secrecy is proportional to the length: eps_sec = kappa * ell
        length = _skr.lim_key_length(**block, eps_sec=KAPPA * length, eps_cor=EPS_COR, f_EC=F_EC)["ell"]
    assert _second(**block, eps_sec=KAPPA * length) == pytest.approx(length, rel=1e-6)
    assert length / sent / drawn == pytest.approx(ratio, abs=0.015)
