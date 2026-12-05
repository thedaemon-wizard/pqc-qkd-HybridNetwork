"""Rebuilds the files of /physics's copy of TNO's key rate (services/webui-frontend/src/lib/sim/tno-spline/).

What is copied: TNO-Quantum's tno-qkd-key-rate v2.0.5 (Apache-2.0), `BB84AsymptoticKeyRateEstimate(detector,
number_of_decoy=2).compute_rate(mu=[mu, 0.1, 0.01], attenuation)`, the asymptotic decoy-state BB84 rate whose
single-photon terms are linear-programming bounds, with the other detector values of config/qkd_params.yaml (as
tests/test_tno_asymptotic_rates_are_pinned.py states them), over attenuation 0 to 60 dB, detector efficiency 0.05 to
0.9, dark counts 1 to 1e4 per second, misalignment error e_d 0.001 to 0.05 and signal intensity 0.3 to 0.95.

TNO's rate depends on attenuation A and efficiency eta only through the transmittance T = eta 10^(-A/10) (checked
below on 20 pairs), and on the dark-count rate only through the probability per detection window p_dc = rate / 1e7.
The copy is two parts:

  * a cubic tensor-product B-spline interpolating G = R / Q_mu, TNO's rate over the signal's gain
    Q_mu = 1 - (1 - p_dc)^2 exp(-mu T), on a 121 x 21 x 11 x 11 grid of (log10 T, log10 p_dc, e_d, mu): 307,461 of
    TNO's values, 2,459,688 bytes of coefficients;
  * a network (scikit-learn's MLPClassifier, two hidden layers of 64) saying where there is no key (TNO's rate is at or
    below 1e-12 there), trained on 40,000 Latin-hypercube points and 12,000 points next to the edge of the keyed
    region, its threshold set on 5,200 validation points so that no point with a rate of 1e-6 or more is called no key.

Two steps, in two environments:

  1. `tno OUT [PROCESSES]`, inside the bb84-kme image, which carries TNO. With 8 processes it took 10.5 minutes:
       docker run --rm --network none -u "$(id -u):$(id -g)" -e HOME=/tmp -e MPLCONFIGDIR=/tmp \\
         -v "$PWD:/repo" -w /repo pqcqkd/bb84-kme:local \\
         python3 tools/tno-spline/build_tno_spline.py tno /repo/tno-spline-data 8
     It first checks TNO's version, the testbed's pinned rates and the transmittance claim, and computes nothing if
     one fails. Then TNO's rate on the grid, on the classifier's training and validation sets and on a test set.
  2. `fit DATA OUT`, with NumPy, SciPy, scikit-learn and threadpoolctl (the testbed's .venv):
       .venv/bin/python tools/tno-spline/build_tno_spline.py fit tno-spline-data tno-spline-out
     It writes header.json and coef.f64 (the page's files), test-5000.f64 (what tnoSpline.test.ts compares the
     page's evaluator with) and summary.json.

The files in the repository were made this way on 2026-12-05: step 1 in the bb84-kme image (Python 3.12.16, NumPy
2.5.3, SciPy 1.18.1, tno-qkd-key-rate 2.0.5), step 2 with Python 3.12.15, NumPy 2.5.3, SciPy 1.18.1, scikit-learn
1.9.0 and threadpoolctl 3.6.0. tools/tno-spline/README.md has their SHA-256 and what was measured. On another machine
TNO's linear programs and the network's training can differ in the last bits, so the files may not be byte-identical;
tests/test_tno_spline_matches_tno.py holds what must stay the same.
"""
from __future__ import annotations

import os

for _k in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(_k, "1")

import json  # noqa: E402
import math  # noqa: E402
import platform  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

import numpy as np  # noqa: E402

NO_KEY = 1e-12
BIG = 1e-6
DECOYS = (0.1, 0.01)
#: config/qkd_params.yaml's other detector values (tests/test_tno_asymptotic_rates_are_pinned.py's CONFIG).
FIXED = {"efficiency_system": 1.0, "jitter_source": 0.0, "jitter_detector": 5e-11, "dead_time": 4.5e-08,
         "detection_frequency": 1.0e7, "detection_window": 5}
LOG_INTERVAL = -7.0  # log10 of one detection window, 1 / 1e7 s
#: (low, high, log-uniform?) for the columns A_dB, eta, log10 dark counts per second, e_d, mu.
RANGES = {"A_dB": (0.0, 60.0, False), "eta": (0.05, 0.9, False), "dcr": (1.0, 1.0e4, True),
          "e_d": (0.001, 0.05, False), "mu": (0.3, 0.95, False)}
#: name -> (points, seed). The test set is the one the copy was judged on, once.
UNIFORM = {"train": (40000, 821), "val": (4000, 832), "test": (5000, 833)}
CLIFF = {"train": (12000, 8211), "val": (1200, 8321)}
CLIFF_SCAN = [2.0 * i for i in range(31)]  # 0, 2, ..., 60 dB
BISECT = 20
#: The grid: every other node of a 121 x 41 x 21 x 21 grid on the last three axes, taken as slices so that the nodes
#: are the same floats as that grid's.
ETA_GRID = 0.9  # a node's T is made with eta = 0.9 and A = 10 log10(0.9 / T)
LOG_T = np.linspace(math.log10(0.05) - 6.0, math.log10(0.9), 121)
LOG_P = np.linspace(-7.0, -3.0, 41)[::2]
E_D = np.linspace(0.001, 0.05, 21)[::2]
MU = np.linspace(0.3, 0.95, 21)[::2]
#: The testbed's pinned rates (tests/test_tno_asymptotic_rates_are_pinned.py's AT_FIXED), at 0.2 dB/km.
PINS = {10.0: ([0.9, 0.1, 0.01], 0.025673707996832516), 50.0: ([0.9, 0.1, 0.01], 0.00385820921314073),
        100.0: ([0.9, 0.1, 0.01], 0.0003248509679873259), 150.0: ([0.45, 0.05, 0.005], 1.4484154955986172e-06)}


# ---- step 1: TNO's rates (inside the bb84-kme image) ----

def _detector(eta: float, dcr: float, e_d: float):
    from tno.quantum.communication.qkd_key_rate.quantum import Detector

    # polarization_drift is an angle; the error it adds is its sine squared (see the pinned test).
    return Detector(name="tno-spline", efficiency_detector=eta, dark_count_frequency=dcr,
                    polarization_drift=math.asin(math.sqrt(e_d)), error_detector=0.0, **FIXED)


def rate(row) -> float:
    """TNO's rate per pulse at (A_dB, eta, log10 dcr, e_d, mu), decoys 0.1 and 0.01; NaN if TNO raises."""
    from tno.quantum.communication.qkd_key_rate.quantum.bb84 import BB84AsymptoticKeyRateEstimate

    a_db, eta, log_dcr, e_d, mu = (float(v) for v in row)
    est = BB84AsymptoticKeyRateEstimate(detector=_detector(eta, 10.0 ** log_dcr, e_d), number_of_decoy=2)
    try:
        return float(est.compute_rate(mu=[mu, *DECOYS], attenuation=a_db))
    except Exception:  # counted in the step's output
        return float("nan")


def lhs(n: int, seed: int) -> np.ndarray:
    """A Latin hypercube in the five inputs; columns A_dB, eta, log10 dcr, e_d, mu."""
    rng = np.random.default_rng(seed)
    cols = []
    for lo, hi, log in RANGES.values():
        u = (rng.permutation(n) + rng.random(n)) / n
        cols.append(np.log10(lo) + u * (np.log10(hi) - np.log10(lo)) if log else lo + u * (hi - lo))
    return np.stack(cols, axis=1)


def _keyed_at_least(r: float, log_tau: float) -> bool:
    return math.isfinite(r) and r > NO_KEY and math.log10(r) >= log_tau


def cliff_point(args):
    """The attenuation at which the rate first falls below tau: a 2 dB scan to bracket it, then 20 bisections."""
    eta, log_dcr, e_d, mu, log_tau = args

    def r_at(a: float) -> float:
        return rate([a, eta, log_dcr, e_d, mu])

    vals = [r_at(a) for a in CLIFF_SCAN]
    if not _keyed_at_least(vals[0], log_tau) or _keyed_at_least(vals[-1], log_tau):
        return None
    k = next(i for i in range(len(CLIFF_SCAN) - 1) if _keyed_at_least(vals[i], log_tau)
             and not _keyed_at_least(vals[i + 1], log_tau))
    lo, hi = CLIFF_SCAN[k], CLIFF_SCAN[k + 1]
    for _ in range(BISECT):
        mid = 0.5 * (lo + hi)
        if _keyed_at_least(r_at(mid), log_tau):
            lo = mid
        else:
            hi = mid
    return [lo, eta, log_dcr, e_d, mu], r_at(lo), log_tau


def cliff_set(n: int, seed: int, procs: int):
    """Points just inside the keyed region, at rates tau drawn log-uniformly from 1e-9 to 1e-5."""
    from multiprocessing import Pool

    rng = np.random.default_rng(seed)
    xs, rs, taus, drawn, dropped = [], [], [], 0, 0
    while len(xs) < n:
        batch = 2000
        draws = np.stack([rng.uniform(0.05, 0.9, batch), rng.uniform(0.0, 4.0, batch),
                          rng.uniform(0.001, 0.05, batch), rng.uniform(0.3, 0.95, batch),
                          rng.uniform(-9.0, -5.0, batch)], axis=1)
        drawn += batch
        with Pool(procs) as pool:
            got = pool.map(cliff_point, list(draws), chunksize=8)
        for g in got:
            if g is None:
                dropped += 1
                continue
            if len(xs) < n:
                xs.append(g[0])
                rs.append(g[1])
                taus.append(g[2])
    return np.array(xs, dtype=np.float64), np.array(rs, dtype=np.float64), np.array(taus), drawn, dropped


def _node_row(ij):
    i, j = ij
    a_db = 10.0 * (math.log10(ETA_GRID) - LOG_T[i])
    log_dcr = LOG_P[j] + 7.0  # p_dc = rate x 1e-7 s
    out = np.empty((len(E_D), len(MU)))
    for k, e_d in enumerate(E_D):
        for m, mu in enumerate(MU):
            out[k, m] = rate([a_db, ETA_GRID, log_dcr, e_d, mu])
    return i, j, out


def _gates() -> dict:
    import importlib.metadata as md

    import scipy
    from tno.quantum.communication.qkd_key_rate.quantum.bb84 import BB84AsymptoticKeyRateEstimate

    tno = {d.metadata["Name"]: d.version for d in md.distributions() if "qkd" in (d.metadata["Name"] or "").lower()}
    g = {"versions": {"python": platform.python_version(), "numpy": np.__version__, "scipy": scipy.__version__,
                      "tno": tno}}
    g["tno_is_2.0.5"] = list(tno.values()) == ["2.0.5"]
    est = BB84AsymptoticKeyRateEstimate(detector=_detector(0.2, 100.0, 0.015), number_of_decoy=2)
    pins = {}
    for km, (mu, want) in PINS.items():
        got = float(est.compute_rate(mu=mu, attenuation=0.2 * km))
        pins[str(km)] = {"want": want, "got": got, "rel": abs(got - want) / want}
    g["pins"] = pins
    g["pins_hold"] = all(v["rel"] <= 1e-6 for v in pins.values())
    # The rate is the same for two (A, eta) pairs with the same transmittance.
    rng = np.random.default_rng(8300)
    pairs = []
    while len(pairs) < 20:
        eta1, eta2 = rng.uniform(0.05, 0.9, 2)
        a1 = rng.uniform(0.0, 60.0)
        a2 = a1 + 10.0 * math.log10(eta2 / eta1)
        if not 0.0 <= a2 <= 60.0:
            continue
        log_dcr, e_d, mu = rng.uniform(0.0, 4.0), rng.uniform(0.001, 0.05), rng.uniform(0.3, 0.95)
        r1, r2 = rate([a1, eta1, log_dcr, e_d, mu]), rate([a2, eta2, log_dcr, e_d, mu])
        nk1, nk2 = not math.isfinite(r1) or r1 <= NO_KEY, not math.isfinite(r2) or r2 <= NO_KEY
        same = (nk1 and nk2) or (not nk1 and not nk2 and abs(r1 - r2) <= 1e-6 * max(abs(r1), abs(r2)) + 1e-15)
        pairs.append({"a1": a1, "eta1": eta1, "a2": a2, "eta2": eta2, "r1": r1, "r2": r2, "same": bool(same)})
    g["transmittance_pairs"] = pairs
    g["transmittance_holds"] = all(p["same"] for p in pairs)
    t0 = time.perf_counter()
    for row in lhs(300, 1):
        rate(row)
    g["tno_seconds_per_point_one_process"] = (time.perf_counter() - t0) / 300
    return g


def step_tno(out: Path, procs: int) -> None:
    from multiprocessing import Pool

    out.mkdir(parents=True, exist_ok=True)
    gates = _gates()
    json.dump(gates, open(out / "gates.json", "w"), indent=1)
    print("gates", {k: gates[k] for k in ("tno_is_2.0.5", "pins_hold", "transmittance_holds",
                                         "tno_seconds_per_point_one_process")}, flush=True)
    if not (gates["tno_is_2.0.5"] and gates["pins_hold"] and gates["transmittance_holds"]):
        sys.exit("a gate failed: nothing computed")
    t0 = time.perf_counter()
    grid = np.empty((len(LOG_T), len(LOG_P), len(E_D), len(MU)))
    with Pool(procs) as pool:
        for i, j, block in pool.imap_unordered(_node_row, [(i, j) for i in range(len(LOG_T)) for j in range(len(LOG_P))],
                                               chunksize=4):
            grid[i, j] = block
    np.savez(out / "grid.npz", log_t=LOG_T, log_p=LOG_P, e_d=E_D, mu=MU, R=grid)
    print("grid", grid.shape, "nonfinite", int((~np.isfinite(grid)).sum()), "seconds",
          round(time.perf_counter() - t0), flush=True)
    for name, (n, seed) in UNIFORM.items():
        x = lhs(n, seed)
        with Pool(procs) as pool:
            r = np.array(pool.map(rate, list(x), chunksize=64))
        np.savez(out / f"{name}_uniform.npz", X=x, R=r)
        print(name, "uniform", n, "nonfinite", int((~np.isfinite(r)).sum()), "no key",
              int((~np.isfinite(r) | (r <= NO_KEY)).sum()), flush=True)
    for name, (n, seed) in CLIFF.items():
        x, r, taus, drawn, dropped = cliff_set(n, seed, procs)
        np.savez(out / f"{name}_cliff.npz", X=x, R=r, log_tau=taus)
        print(name, "cliff", n, "drawn", drawn, "dropped", dropped, flush=True)


# ---- step 2: the spline, the classifier and the files ----

def features(x: np.ndarray) -> np.ndarray:
    """log10 T, log10 p_dc, e_d, mu and log10(mu T / p_dc), from rows (A_dB, eta, log10 dcr, e_d, mu)."""
    a, eta, ldcr, e_d, mu = (x[:, i] for i in range(5))
    log_t = np.log10(eta) - a / 10.0
    log_p = ldcr + LOG_INTERVAL
    return np.stack([log_t, log_p, e_d, mu, np.log10(mu) + log_t - log_p], axis=1)


def gain(x: np.ndarray) -> np.ndarray:
    """TNO's gain of the signal intensity, 1 - (1 - p_dc)^2 exp(-mu T)."""
    a, eta, ldcr, _, mu = (x[:, i] for i in range(5))
    t = eta * 10.0 ** (-a / 10.0)
    p = 10.0 ** (ldcr + LOG_INTERVAL)
    return 1.0 - (1.0 - p) ** 2 * np.exp(-mu * t)


def load(d: Path, *names: str):
    xs, rs = [], []
    for n in names:
        z = np.load(d / f"{n}.npz")
        xs.append(z["X"].astype(np.float64))
        rs.append(z["R"].astype(np.float64))
    x, r = np.concatenate(xs), np.concatenate(rs)
    return x, r, ~np.isfinite(r) | (r <= NO_KEY)


def fit_spline(axes, values):
    """Interpolates the grid axis by axis (not-a-knot cubic); returns the knots and the C-order coefficients."""
    from scipy.interpolate import make_interp_spline

    c, ts = values, []
    for ax, xs in enumerate(axes):
        b = make_interp_spline(xs, c, k=3, axis=ax)
        c = np.moveaxis(b.c, 0, ax)  # BSpline keeps its coefficient axis first
        ts.append(np.asarray(b.t))
    return ts, np.ascontiguousarray(c, dtype=np.float64)


def fit_classifier(x: np.ndarray, nokey: np.ndarray):
    """MLPClassifier (64, 64), ReLU, Adam at learning rate 1e-3 until it stops improving, then at 1e-4."""
    from sklearn.neural_network import MLPClassifier
    from threadpoolctl import threadpool_limits

    f = features(x)
    mean, std = f.mean(axis=0), f.std(axis=0)
    est = MLPClassifier(hidden_layer_sizes=(64, 64), activation="relu", solver="adam", alpha=1e-6,
                        learning_rate_init=1e-3, max_iter=2000, tol=1e-9, n_iter_no_change=50, random_state=0)
    with threadpool_limits(limits=1):
        est.fit((f - mean) / std, nokey.astype(int))
        n1 = int(est.n_iter_)
        est.set_params(warm_start=True, learning_rate_init=1e-4)
        est._no_improvement_count = 0
        est.fit((f - mean) / std, nokey.astype(int))
    return {"mean": mean, "std": std, "w": [c.copy() for c in est.coefs_], "b": [i.copy() for i in est.intercepts_],
            "epochs": [n1, int(est.n_iter_)]}


def p_nokey(clf: dict, x: np.ndarray) -> np.ndarray:
    h = (features(x) - clf["mean"]) / clf["std"]
    for i, (w, b) in enumerate(zip(clf["w"], clf["b"])):
        h = h @ w + b
        if i < len(clf["w"]) - 1:
            h = np.maximum(h, 0.0)
    return 1.0 / (1.0 + np.exp(-h.ravel()))


def read_model(d: Path):
    """The page's two files, back as a SciPy spline and the classifier (what the fixture is computed from)."""
    from scipy.interpolate import NdBSpline

    h = json.loads((d / "header.json").read_text())
    coef = np.fromfile(d / "coef.f64", dtype="<f8").reshape(h["shape"])
    spl = NdBSpline(tuple(np.array(t) for t in h["knots"]), coef, 3)
    c = h["classifier"]
    clf = {"mean": np.array(c["mean"]), "std": np.array(c["std"]),
           "w": [np.array(layer["w"]).reshape(layer["nIn"], layer["nOut"]) for layer in c["layers"]],
           "b": [np.array(layer["b"]) for layer in c["layers"]]}
    return spl, clf, float(c["threshold"])


def step_fit(data: Path, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    z = np.load(data / "grid.npz")
    axes = [z["log_t"], z["log_p"], z["e_d"], z["mu"]]
    for got, want in zip(axes, (LOG_T, LOG_P, E_D, MU)):
        assert np.array_equal(got, want), "the grid's axes are not this script's"
    lt, lp, ed, mu = np.meshgrid(*axes, indexing="ij")
    xg = np.stack([10.0 * (math.log10(ETA_GRID) - lt.ravel()), np.full(lt.size, ETA_GRID), lp.ravel() + 7.0,
                   ed.ravel(), mu.ravel()], axis=1)
    assert np.isfinite(z["R"]).all(), "TNO raised at a grid node"
    g = (z["R"].ravel() / gain(xg)).reshape(z["R"].shape)
    knots, coef = fit_spline(axes, g)

    xtr, _, ntr = load(data, "train_uniform", "train_cliff")
    clf = fit_classifier(xtr, ntr)
    # The threshold: 0.5, raised just above the highest probability the network gives a validation point with a
    # rate of 1e-6 or more, so that none of them is called no key (capped at 0.999).
    xva, rva, nva = load(data, "val_uniform", "val_cliff")
    p_star = float(p_nokey(clf, xva)[(rva >= BIG) & ~nva].max())
    threshold = min(max(0.5, p_star + 1e-6), 0.999)

    header = {"shape": [int(n) for n in coef.shape], "knots": [list(map(float, t)) for t in knots],
              "classifier": {"kind": "C2", "mean": clf["mean"].tolist(), "std": clf["std"].tolist(),
                             "threshold": threshold,
                             "layers": [{"nIn": w.shape[0], "nOut": w.shape[1], "w": w.ravel().tolist(),
                                         "b": b.tolist()} for w, b in zip(clf["w"], clf["b"])]}}
    (out / "header.json").write_text(json.dumps(header))
    coef.astype("<f8").tofile(out / "coef.f64")

    # The test set, through the files as written: what the page's evaluator must reproduce.
    spl, clf2, t2 = read_model(out)
    xte, rte, nte = load(data, "test_uniform")
    fte = features(xte)
    r_py = spl(fte[:, :4]) * gain(xte)
    p_py = p_nokey(clf2, xte)
    np.ascontiguousarray(np.column_stack([xte, rte, r_py, p_py]), dtype="<f8").tofile(out / "test-5000.f64")

    big = (rte >= BIG) & ~nte
    err = np.abs(r_py[big] - rte[big]) / rte[big]
    call = p_py > t2
    summary = {
        "versions": _fit_versions(), "classifier_epochs": clf["epochs"], "p_star": p_star, "threshold": threshold,
        "test_python": {"n": int(len(xte)), "no_key": int(nte.sum()), "R_ge_1e-6": int(big.sum()),
                        "rel_err_p95": float(np.percentile(err, 95)), "rel_err_median": float(np.median(err)),
                        "rel_err_max": float(err.max()), "no_key_accuracy": float((call == nte).mean()),
                        "R_ge_1e-6_called_no_key": int((call & big).sum())},
    }
    json.dump(summary, open(out / "summary.json", "w"), indent=1)
    print(json.dumps(summary["test_python"]), flush=True)


def _fit_versions() -> dict:
    import scipy
    import sklearn
    import threadpoolctl

    return {"python": platform.python_version(), "numpy": np.__version__, "scipy": scipy.__version__,
            "scikit-learn": sklearn.__version__, "threadpoolctl": threadpoolctl.__version__}


def main() -> None:
    if len(sys.argv) >= 3 and sys.argv[1] == "tno":
        step_tno(Path(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 8)
    elif len(sys.argv) == 4 and sys.argv[1] == "fit":
        step_fit(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
