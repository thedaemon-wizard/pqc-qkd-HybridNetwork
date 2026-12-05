"""Makes and judges /physics's copies of TNO's key rate (services/webui-frontend/src/lib/sim/tno-spline/).

What is copied: TNO-Quantum's tno-qkd-key-rate v2.0.5 (Apache-2.0), `BB84AsymptoticKeyRateEstimate(detector,
number_of_decoy=2).compute_rate(mu=[mu, decoy1, decoy2], attenuation)`, the asymptotic decoy-state BB84 rate whose
single-photon terms are linear-programming bounds, with the other detector values of config/qkd_params.yaml (as
tests/test_tno_asymptotic_rates_are_pinned.py states them), over attenuation 0 to 60 dB, detector efficiency 0.05 to
0.9, dark counts 1 to 1e4 per second, misalignment error e_d 0.001 to 0.05 and signal intensity 0.3 to 0.95. The
decoys, the candidate models, the seeds and the criteria come from a configuration file (configs/*.json); each copy
the page ships was made by one, under criteria fixed before its test set was computed.

TNO's rate depends on attenuation A and efficiency eta only through the transmittance T = eta 10^(-A/10) (checked on
20 pairs before anything is computed), and on the dark-count rate only through the probability per detection window
p_dc = rate / 1e7. A copy is two parts:

  * a cubic tensor-product B-spline (not-a-knot) interpolating G = R / Q_mu, TNO's rate over the signal's gain
    Q_mu = 1 - (1 - p_dc)^2 exp(-mu T), on a grid of (log10 T, log10 p_dc, e_d, mu): every s-th node of a
    121 x 41 x 21 x 21 grid, the strides s being a candidate's;
  * a rule for where there is no key (TNO's rate at or below 1e-12): C1, a threshold on the spline's rate; C2, a
    network (scikit-learn's MLPClassifier, two hidden layers of 64); C3, a larger network (three hidden layers of 128)
    trained on the GPU with PyTorch. The networks' threshold is set on the validation set so that no point with a rate
    of 1e-6 or more is called no key.

Three steps, in three environments:

  1. `tno CONFIG OUT [PROCESSES]`, inside the bb84-kme image, which carries TNO:
       docker run --rm --network none -u "$(id -u):$(id -g)" -e HOME=/tmp -e MPLCONFIGDIR=/tmp \\
         -v "$PWD:/repo" -w /repo pqcqkd/bb84-kme:local \\
         python3 tools/tno-spline/build_tno_spline.py tno tools/tno-spline/configs/v4.json /repo/tno-data 12
     It checks TNO's version, the testbed's pinned rates and the transmittance claim, and computes nothing if one
     fails; then TNO's rate on the grid and on the training, validation and test sets.
  2. `select CONFIG DATA OUT [--torch-python PYTHON]`, with NumPy, SciPy, scikit-learn and threadpoolctl (the
     testbed's .venv); C3 runs in PYTHON, which must have PyTorch with CUDA. It fits every candidate, chooses on the
     validation sets only, and writes selection.json and the page's two files (OUT/model/) before the test set is read.
  3. `judge CONFIG DATA OUT`, with the same Python, Node and Chrome: the one look at the test set. It bundles the
     page's evaluator (src/lib/sim/tnoSpline.ts) with esbuild, runs it in headless Chrome (the testbed's DevTools
     driver, the files fetched from a 127.0.0.1 page) and in Node, judges the criteria on its output, and writes
     result.json and test-5000.f64 (each test point's inputs, TNO's rate, SciPy's rate and the network's probability:
     what tnoSpline.test.ts holds the evaluator to on any CPU).

configs/v3b.json remakes the copy /physics shipped first: on 2026-12-05 step 1 gave every one of TNO's values bit for
bit and step 2 the two files byte for byte (tools/tno-spline/README.md). On another machine TNO's linear programs and
the networks' training can differ in the last bits; tests/test_tno_spline_matches_tno.py holds what must stay the same.
"""
from __future__ import annotations

import os

for _k in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(_k, "1")

import json  # noqa: E402
import math  # noqa: E402
import platform  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

import numpy as np  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
NO_KEY = 1e-12
BIG = 1e-6
#: config/qkd_params.yaml's other detector values (tests/test_tno_asymptotic_rates_are_pinned.py's CONFIG).
FIXED = {"efficiency_system": 1.0, "jitter_source": 0.0, "jitter_detector": 5e-11, "dead_time": 4.5e-08,
         "detection_frequency": 1.0e7, "detection_window": 5}
LOG_INTERVAL = -7.0  # log10 of one detection window, 1 / 1e7 s
#: (low, high, log-uniform?) for the columns A_dB, eta, log10 dark counts per second, e_d, mu. A configuration may
#: narrow the dark counts ("dark_counts_per_second"); the rest is the same for every copy.
RANGES = {"A_dB": (0.0, 60.0, False), "eta": (0.05, 0.9, False), "dcr": (1.0, 1.0e4, True),
          "e_d": (0.001, 0.05, False), "mu": (0.3, 0.95, False)}


def dark_counts(config: dict | None) -> tuple[float, float]:
    """The configuration's range of dark counts per second, or the default 1 to 1e4."""
    lo, hi = (config or {}).get("dark_counts_per_second", [RANGES["dcr"][0], RANGES["dcr"][1]])
    return float(lo), float(hi)
CLIFF_SCAN = [2.0 * i for i in range(31)]  # 0, 2, ..., 60 dB
BISECT = 20
ETA_GRID = 0.9  # a node's T is made with eta = 0.9 and A = 10 log10(0.9 / T)
#: The testbed's pinned rates (tests/test_tno_asymptotic_rates_are_pinned.py's AT_FIXED), at 0.2 dB/km.
PINS = {10.0: ([0.9, 0.1, 0.01], 0.025673707996832516), 50.0: ([0.9, 0.1, 0.01], 0.00385820921314073),
        100.0: ([0.9, 0.1, 0.01], 0.0003248509679873259), 150.0: ([0.45, 0.05, 0.005], 1.4484154955986172e-06)}
#: The decoys TNO is asked for; step 1 sets them from the configuration, in every worker process too.
DECOYS = (0.1, 0.01)


def set_decoys(decoys) -> None:
    global DECOYS
    DECOYS = tuple(float(d) for d in decoys)


def load_config(path) -> dict:
    c = json.loads(Path(path).read_text())
    for key in ("name", "decoys", "grid_nodes", "computed_strides", "splines", "classifiers", "sets",
                "transmittance_seed", "size_cap_bytes", "python_speed_factor", "criteria", "judge"):
        if key not in c:
            raise ValueError(f"{path}: no {key!r}")
    if len(c["decoys"]) != 2 or not 0 <= c["decoys"][1] < c["decoys"][0]:
        raise ValueError(f"{path}: decoys must be two, the second below the first")
    for name, strides in c["splines"].items():
        if any(s % cs for s, cs in zip(strides, c["computed_strides"])):
            raise ValueError(f"{path}: {name}'s strides are not multiples of the computed strides")
    if not set(c["classifiers"]) <= {"C1", "C2", "C3"}:
        raise ValueError(f"{path}: unknown classifier")
    return c


def grid_axes(nodes, dcr: tuple[float, float] = (1.0, 1.0e4)) -> list[np.ndarray]:
    """The full grid's axes: log10 T, log10 p_dc (over the dark counts given), e_d and mu, evenly spaced with both ends."""
    return [np.linspace(math.log10(0.05) - 6.0, math.log10(0.9), nodes[0]),
            np.linspace(math.log10(dcr[0]) + LOG_INTERVAL, math.log10(dcr[1]) + LOG_INTERVAL, nodes[1]),
            np.linspace(0.001, 0.05, nodes[2]), np.linspace(0.3, 0.95, nodes[3])]


def axes_at(config: dict, strides) -> list[np.ndarray]:
    """A candidate's nodes, as slices of the full grid's axes (so the same floats as the full grid's)."""
    return [a[::s] for a, s in zip(grid_axes(config["grid_nodes"], dark_counts(config)), strides)]


# ---- step 1: TNO's rates (inside the bb84-kme image) ----

def _detector(eta: float, dcr: float, e_d: float):
    from tno.quantum.communication.qkd_key_rate.quantum import Detector

    # polarization_drift is an angle; the error it adds is its sine squared (see the pinned test).
    return Detector(name="tno-spline", efficiency_detector=eta, dark_count_frequency=dcr,
                    polarization_drift=math.asin(math.sqrt(e_d)), error_detector=0.0, **FIXED)


def rate(row, decoys=None) -> float:
    """TNO's rate per pulse at (A_dB, eta, log10 dcr, e_d, mu); NaN if TNO raises."""
    from tno.quantum.communication.qkd_key_rate.quantum.bb84 import BB84AsymptoticKeyRateEstimate

    a_db, eta, log_dcr, e_d, mu = (float(v) for v in row)
    d = DECOYS if decoys is None else tuple(decoys)
    est = BB84AsymptoticKeyRateEstimate(detector=_detector(eta, 10.0 ** log_dcr, e_d), number_of_decoy=2)
    try:
        return float(est.compute_rate(mu=[mu, *d], attenuation=a_db))
    except Exception:  # counted in the step's output
        return float("nan")


def lhs(n: int, seed: int, dcr: tuple[float, float] = (1.0, 1.0e4)) -> np.ndarray:
    """A Latin hypercube in the five inputs, over the dark counts given; columns A_dB, eta, log10 dcr, e_d, mu."""
    rng = np.random.default_rng(seed)
    cols = []
    for key, (lo, hi, log) in RANGES.items():
        if key == "dcr":
            lo, hi = dcr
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


def cliff_set(n: int, seed: int, procs: int, dcr: tuple[float, float] = (1.0, 1.0e4)):
    """Points just inside the keyed region, at rates tau drawn log-uniformly from 1e-9 to 1e-5."""
    from multiprocessing import Pool

    rng = np.random.default_rng(seed)
    ldcr = (math.log10(dcr[0]), math.log10(dcr[1]))
    xs, rs, taus, drawn, dropped = [], [], [], 0, 0
    while len(xs) < n:
        batch = 2000
        draws = np.stack([rng.uniform(0.05, 0.9, batch), rng.uniform(ldcr[0], ldcr[1], batch),
                          rng.uniform(0.001, 0.05, batch), rng.uniform(0.3, 0.95, batch),
                          rng.uniform(-9.0, -5.0, batch)], axis=1)
        drawn += batch
        with Pool(procs, initializer=set_decoys, initargs=(DECOYS,)) as pool:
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


_AXES: list[np.ndarray] = []


def _node_row(ij):
    i, j = ij
    log_t, log_p, e_ds, mus = _AXES
    a_db = 10.0 * (math.log10(ETA_GRID) - log_t[i])
    log_dcr = log_p[j] + 7.0  # p_dc = rate x 1e-7 s
    out = np.empty((len(e_ds), len(mus)))
    for k, e_d in enumerate(e_ds):
        for m, mu in enumerate(mus):
            out[k, m] = rate([a_db, ETA_GRID, log_dcr, e_d, mu])
    return i, j, out


def _init_worker(decoys, axes) -> None:
    global _AXES
    set_decoys(decoys)
    _AXES = axes


def _gates(config: dict) -> dict:
    import importlib.metadata as md

    import scipy
    from tno.quantum.communication.qkd_key_rate.quantum.bb84 import BB84AsymptoticKeyRateEstimate

    tno = {d.metadata["Name"]: d.version for d in md.distributions() if "qkd" in (d.metadata["Name"] or "").lower()}
    g = {"versions": {"python": platform.python_version(), "numpy": np.__version__, "scipy": scipy.__version__,
                      "tno": tno}, "decoys": list(DECOYS)}
    g["tno_is_2.0.5"] = list(tno.values()) == ["2.0.5"]
    est = BB84AsymptoticKeyRateEstimate(detector=_detector(0.2, 100.0, 0.015), number_of_decoy=2)
    pins = {}
    for km, (mu, want) in PINS.items():
        got = float(est.compute_rate(mu=mu, attenuation=0.2 * km))
        pins[str(km)] = {"want": want, "got": got, "rel": abs(got - want) / want}
    g["pins"] = pins
    g["pins_hold"] = all(v["rel"] <= 1e-6 for v in pins.values())
    # The rate, at this configuration's decoys, is the same for two (A, eta) pairs with the same transmittance.
    rng = np.random.default_rng(config["transmittance_seed"])
    ldcr = tuple(math.log10(v) for v in dark_counts(config))
    pairs = []
    while len(pairs) < 20:
        eta1, eta2 = rng.uniform(0.05, 0.9, 2)
        a1 = rng.uniform(0.0, 60.0)
        a2 = a1 + 10.0 * math.log10(eta2 / eta1)
        if not 0.0 <= a2 <= 60.0:
            continue
        log_dcr, e_d, mu = rng.uniform(ldcr[0], ldcr[1]), rng.uniform(0.001, 0.05), rng.uniform(0.3, 0.95)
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


def step_tno(config: dict, out: Path, procs: int) -> None:
    from multiprocessing import Pool

    set_decoys(config["decoys"])
    out.mkdir(parents=True, exist_ok=True)
    gates = _gates(config)
    json.dump(gates, open(out / "gates.json", "w"), indent=1)
    print("gates", {k: gates[k] for k in ("decoys", "tno_is_2.0.5", "pins_hold", "transmittance_holds",
                                         "tno_seconds_per_point_one_process")}, flush=True)
    if not (gates["tno_is_2.0.5"] and gates["pins_hold"] and gates["transmittance_holds"]):
        sys.exit("a gate failed: nothing computed")
    axes = axes_at(config, config["computed_strides"])
    t0 = time.perf_counter()
    grid = np.empty(tuple(len(a) for a in axes))
    with Pool(procs, initializer=_init_worker, initargs=(DECOYS, axes)) as pool:
        for i, j, block in pool.imap_unordered(_node_row, [(i, j) for i in range(len(axes[0])) for j in range(len(axes[1]))],
                                               chunksize=4):
            grid[i, j] = block
    np.savez(out / "grid.npz", log_t=axes[0], log_p=axes[1], e_d=axes[2], mu=axes[3], R=grid)
    print("grid", grid.shape, "nonfinite", int((~np.isfinite(grid)).sum()), "seconds",
          round(time.perf_counter() - t0), flush=True)
    for name, (n, seed) in config["sets"].items():
        if name.endswith("_uniform"):
            x = lhs(n, seed, dark_counts(config))
            with Pool(procs, initializer=set_decoys, initargs=(DECOYS,)) as pool:
                r = np.array(pool.map(rate, list(x), chunksize=64))
            np.savez(out / f"{name}.npz", X=x, R=r)
            print(name, n, "nonfinite", int((~np.isfinite(r)).sum()), "no key",
                  int((~np.isfinite(r) | (r <= NO_KEY)).sum()), flush=True)
        elif name.endswith("_cliff"):
            x, r, taus, drawn, dropped = cliff_set(n, seed, procs, dark_counts(config))
            np.savez(out / f"{name}.npz", X=x, R=r, log_tau=taus)
            print(name, n, "drawn", drawn, "dropped", dropped, flush=True)


# ---- step 2: the candidates, chosen on validation only, and the page's files ----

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


def spline_g(knots, coef, x: np.ndarray) -> np.ndarray:
    from scipy.interpolate import NdBSpline

    return NdBSpline(tuple(knots), coef, 3)(features(x)[:, :4])


def fit_classifier(x: np.ndarray, nokey: np.ndarray):
    """C2: MLPClassifier (64, 64), ReLU, Adam at learning rate 1e-3 until it stops improving, then at 1e-4."""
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


def fit_classifier_gpu(x: np.ndarray, nokey: np.ndarray, torch_python: str, work: Path):
    """C3: a 5-128-128-128-1 ReLU network trained on the GPU by train_classifier_torch.py, read back as float64."""
    f = features(x)
    mean, std = f.mean(axis=0), f.std(axis=0)
    np.savez(work / "c3_in.npz", f=(f - mean) / std, y=nokey.astype(np.int8))
    subprocess.run([torch_python, str(Path(__file__).with_name("train_classifier_torch.py")), str(work / "c3_in.npz"),
                    str(work / "c3_out.npz")], check=True, timeout=3600)
    z = np.load(work / "c3_out.npz")
    n = len([k for k in z.files if k.startswith("w")])
    return {"mean": mean, "std": std, "w": [z[f"w{i}"].astype(np.float64) for i in range(n)],
            "b": [z[f"b{i}"].astype(np.float64) for i in range(n)], "info": json.loads(str(z["info"]))}


def p_nokey(clf: dict, x: np.ndarray) -> np.ndarray:
    h = (features(x) - clf["mean"]) / clf["std"]
    for i, (w, b) in enumerate(zip(clf["w"], clf["b"])):
        h = h @ w + b
        if i < len(clf["w"]) - 1:
            h = np.maximum(h, 0.0)
    return 1.0 / (1.0 + np.exp(-h.ravel()))


def per_point_seconds(fn, x_raw: np.ndarray, runs: int = 5) -> float:
    from threadpoolctl import threadpool_limits

    xs = x_raw[np.arange(10000) % len(x_raw)]
    ts = []
    with threadpool_limits(limits=1):
        for _ in range(runs):
            t0 = time.perf_counter()
            fn(xs)
            ts.append(time.perf_counter() - t0)
    return float(np.median(ts)) / 10000


def write_model(out: Path, knots, coef: np.ndarray, classifier: dict) -> None:
    """The page's two files: a JSON header (shape, knots, the no-key rule) and the coefficients as float64."""
    out.mkdir(parents=True, exist_ok=True)
    header = {"shape": [int(n) for n in coef.shape], "knots": [list(map(float, t)) for t in knots],
              "classifier": classifier}
    (out / "header.json").write_text(json.dumps(header))
    np.ascontiguousarray(coef, dtype="<f8").tofile(out / "coef.f64")


def read_model(d: Path):
    """The page's two files, back as a SciPy spline and the no-key rule (what the fixture is computed from)."""
    from scipy.interpolate import NdBSpline

    h = json.loads((d / "header.json").read_text())
    coef = np.fromfile(d / "coef.f64", dtype="<f8").reshape(h["shape"])
    spl = NdBSpline(tuple(np.array(t) for t in h["knots"]), coef, 3)
    c = h["classifier"]
    if c["kind"] == "C1":
        return spl, None, float(c["theta"])
    clf = {"mean": np.array(c["mean"]), "std": np.array(c["std"]),
           "w": [np.array(layer["w"]).reshape(layer["nIn"], layer["nOut"]) for layer in c["layers"]],
           "b": [np.array(layer["b"]) for layer in c["layers"]]}
    return spl, clf, float(c["threshold"])


def _network_header(clf: dict, threshold: float) -> dict:
    # "C2" is the file format of any ReLU network with a logistic output (tnoSpline.ts), C3's too.
    return {"kind": "C2", "mean": clf["mean"].tolist(), "std": clf["std"].tolist(), "threshold": threshold,
            "layers": [{"nIn": w.shape[0], "nOut": w.shape[1], "w": w.ravel().tolist(), "b": b.tolist()}
                       for w, b in zip(clf["w"], clf["b"])]}


def step_select(config: dict, data: Path, out: Path, torch_python: str | None) -> None:
    out.mkdir(parents=True, exist_ok=True)
    tno = json.load(open(data / "gates.json"))["tno_seconds_per_point_one_process"]
    z = np.load(data / "grid.npz")
    computed = [z["log_t"], z["log_p"], z["e_d"], z["mu"]]
    for got, want in zip(computed, axes_at(config, config["computed_strides"])):
        assert np.array_equal(got, want), "the grid's axes are not the configuration's"
    assert np.isfinite(z["R"]).all(), "TNO raised at a grid node"
    lt, lp, ed, mu = np.meshgrid(*computed, indexing="ij")
    xg = np.stack([10.0 * (math.log10(ETA_GRID) - lt.ravel()), np.full(lt.size, ETA_GRID), lp.ravel() + 7.0,
                   ed.ravel(), mu.ravel()], axis=1)
    g = (z["R"].ravel() / gain(xg)).reshape(z["R"].shape)

    xva, rva, nva = load(data, *[n for n in config["sets"] if n.startswith("val_")])
    big_va = (rva >= BIG) & ~nva
    qva = gain(xva)
    budget = tno / config["python_speed_factor"]
    record = {"config": config["name"], "tno_seconds_per_point_one_process": tno, "budget_seconds_per_point": budget,
              "val": {"n": int(len(xva)), "no_key": int(nva.sum()), "R_ge_1e-6": int(big_va.sum())}, "candidates": []}
    splines = {}
    for name, strides in config["splines"].items():
        rel = tuple(s // cs for s, cs in zip(strides, config["computed_strides"]))
        axes = [a[::r] for a, r in zip(computed, rel)]
        knots, coef = fit_spline(axes, g[::rel[0], ::rel[1], ::rel[2], ::rel[3]])
        splines[name] = (knots, coef)
        e = np.abs(spline_g(knots, coef, xva[big_va]) * qva[big_va] - rva[big_va]) / rva[big_va]
        c = {"kind": "regressor", "model": name, "strides": list(strides), "shape": list(coef.shape),
             "bytes": int(coef.size * 8), "val_p95": float(np.percentile(e, 95)), "val_median": float(np.median(e)),
             "val_max": float(e.max()),
             "seconds_per_point_python": per_point_seconds(lambda x, k=knots, cf=coef: spline_g(k, cf, x) * gain(x), xva)}
        c["within_budget"] = c["seconds_per_point_python"] <= budget and c["bytes"] <= config["size_cap_bytes"]
        record["candidates"].append(c)
        print("regressor", json.dumps(c), flush=True)
    ok = [c for c in record["candidates"] if c["within_budget"]]
    if not ok:
        record["stopped"] = "no spline within the size cap and the speed budget"
        json.dump(record, open(out / "selection.json", "w"), indent=1)
        sys.exit(3)
    reg_c = min(ok, key=lambda c: (c["val_p95"], c["val_median"]))
    knots, coef = splines[reg_c["model"]]

    rhat_va = spline_g(knots, coef, xva) * qva
    xtr, _, ntr = load(data, *[n for n in config["sets"] if n.startswith("train_")])
    rules, clfs = [], {}
    if "C1" in config["classifiers"]:
        theta = min(1e-12, float(rhat_va[big_va].min())) - 1e-15
        call = rhat_va <= theta
        rules.append({"kind": "rule", "model": "C1", "theta": theta,
                      "val_called_no_key_R_ge_1e-6": int((call & big_va).sum()), "val_accuracy": float((call == nva).mean())})
    for name in ("C2", "C3"):
        if name not in config["classifiers"]:
            continue
        if name == "C2":
            clf = fit_classifier(xtr, ntr)
            info = {"epochs": clf["epochs"]}
        else:
            if not torch_python:
                sys.exit("C3 needs --torch-python (a Python with PyTorch and CUDA)")
            with tempfile.TemporaryDirectory() as tmp:
                clf = fit_classifier_gpu(xtr, ntr, torch_python, Path(tmp))
            info = clf["info"]
        p_va = p_nokey(clf, xva)
        p_star = float(p_va[big_va].max())
        t = min(max(0.5, p_star + 1e-6), 0.999)
        call = p_va > t
        clfs[name] = (clf, t)
        rules.append({"kind": "rule", "model": name, **info, "p_star": p_star, "threshold": t,
                      "layers": [int(w.shape[1]) for w in clf["w"]],
                      "val_called_no_key_R_ge_1e-6": int((call & big_va).sum()), "val_accuracy": float((call == nva).mean())})
    record["candidates"] += rules
    for r in rules:
        print("rule", json.dumps({k: v for k, v in r.items() if k != "kind"}), flush=True)
    rule_c = min(rules, key=lambda c: (c["val_called_no_key_R_ge_1e-6"], -c["val_accuracy"]))
    record["chosen"] = {"regressor": reg_c["model"], "rule": rule_c["model"]}
    json.dump(record, open(out / "selection.json", "w"), indent=1)
    print("chosen", json.dumps(record["chosen"]), flush=True)
    classifier = ({"kind": "C1", "theta": rule_c["theta"]} if rule_c["model"] == "C1"
                  else _network_header(*clfs[rule_c["model"]]))
    write_model(out / "model", knots, coef, classifier)


# ---- step 3: the one look at the test set, through the page's evaluator ----

def _bundle(out: Path) -> None:
    esbuild = ROOT / "services" / "webui-frontend" / "node_modules" / ".bin" / "esbuild"
    judge = Path(__file__).with_name("judge")
    subprocess.run([str(esbuild), str(judge / "harness.ts"), "--bundle", "--format=iife", "--global-name=TnoHarness",
                    f"--outfile={out / 'harness.js'}", "--log-level=warning"], check=True)
    subprocess.run([str(esbuild), str(judge / "node_main.ts"), "--bundle", "--platform=node", "--format=esm",
                    f"--outfile={out / 'node.mjs'}", "--log-level=warning"], check=True)


def _run_node(bundle: Path, model: Path, rows: Path, points: int, runs: int) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        o = Path(tmp) / "out.json"
        subprocess.run(["node", str(bundle / "node.mjs"), str(model / "header.json"), str(model / "coef.f64"), str(rows),
                        str(o), str(points), str(runs)], check=True, timeout=900)
        return json.loads(o.read_text())


def _run_chrome(bundle: Path, model: Path, rows: Path, points: int, runs: int) -> dict:
    import functools
    import http.server
    import threading

    sys.path.insert(0, str(ROOT / "scripts"))
    import csp_smoke  # noqa: E402  (the testbed's Chrome lookup)
    import protocol_lab_smoke as plab  # noqa: E402  (the testbed's DevTools-pipe driver)

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args) -> None:
            pass

    with tempfile.TemporaryDirectory() as tmp:
        site = Path(tmp) / "site"
        site.mkdir()
        for src, name in ((bundle / "harness.js", "harness.js"), (model / "header.json", "header.json"),
                          (model / "coef.f64", "coef.f64"), (rows, "rows.f64")):
            (site / name).write_bytes(src.read_bytes())
        (site / "index.html").write_text('<!doctype html><meta charset="utf-8"><script src="harness.js"></script>\n')
        cdp = plab.Chrome(csp_smoke.find_chrome(None), Path(tmp) / "profile", no_sandbox=False)  # before any thread
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(site)))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            t = cdp.send("Target.createTarget", {"url": "about:blank"})
            s = cdp.send("Target.attachToTarget", {"targetId": t["targetId"], "flatten": True})["sessionId"]
            cdp.send("Runtime.enable", session=s)
            cdp.send("Page.enable", session=s)
            cdp.send("Page.navigate", {"url": f"http://127.0.0.1:{server.server_port}/index.html"}, session=s)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                r = cdp.send("Runtime.evaluate", {"expression": "typeof TnoHarness", "returnByValue": True}, session=s)
                if (r.get("result") or {}).get("value") == "object":
                    break
                time.sleep(0.1)
            expr = f"TnoHarness.runUrls('header.json', 'coef.f64', 'rows.f64', {points}, {runs})"
            r = cdp.send("Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True},
                         session=s, timeout=900)
            if "exceptionDetails" in r:
                d = r["exceptionDetails"]
                raise RuntimeError((d.get("exception") or {}).get("description") or d.get("text", "evaluation failed"))
            return r["result"]["value"]
        finally:
            server.shutdown()
            cdp.close()


def step_judge(config: dict, data: Path, out: Path) -> None:
    sel = json.load(open(out / "selection.json"))
    model = out / "model"
    spl, clf, _ = read_model(model)
    xte, rte, nte = load(data, *[n for n in config["sets"] if n.startswith("test_")])  # the one look
    rows = out / "test_rows.f64"
    np.ascontiguousarray(xte, dtype="<f8").tofile(rows)
    r_py = spl(features(xte)[:, :4]) * gain(xte)
    p_py = p_nokey(clf, xte) if clf is not None else np.full(len(xte), np.nan)
    np.ascontiguousarray(np.column_stack([xte, rte, r_py, p_py]), dtype="<f8").tofile(out / "test-5000.f64")
    bundle = out / "bundle"
    bundle.mkdir(exist_ok=True)
    _bundle(bundle)
    pts, runs = config["judge"]["points"], config["judge"]["runs"]
    res = {"chrome": _run_chrome(bundle, model, rows, pts, runs), "node": _run_node(bundle, model, rows, pts, runs)}
    arr = lambda v: np.array([np.nan if a is None else a for a in v], dtype=float)  # noqa: E731
    diffs = {}
    for name, r in res.items():
        d = {"outside": len(r["outside"]),
             "max_rel_diff_R": float(np.max(np.abs(arr(r["R"]) - r_py) / np.maximum(np.abs(r_py), 1e-300)))}
        if clf is not None:
            d["max_rel_diff_P"] = float(np.max(np.abs(arr(r["P"]) - p_py) / np.maximum(np.abs(p_py), 1e-300)))
        diffs[name] = d
    chrome = res["chrome"]
    r_js = arr(chrome["R"])
    call = np.array(chrome["noKey"], dtype=bool)
    big = (rte >= BIG) & ~nte
    keep10 = (rte >= 1e-10) & ~nte
    e = np.abs(r_js[big] - rte[big]) / rte[big]
    e10 = np.abs(r_js[keep10] - rte[keep10]) / rte[keep10]
    tno = sel["tno_seconds_per_point_one_process"]
    test = {"n": int(len(xte)), "no_key": int(nte.sum()), "R_ge_1e-6": int(big.sum()),
            "rel_err_p95": float(np.percentile(e, 95)), "rel_err_median": float(np.median(e)),
            "rel_err_max": float(e.max()), "no_key_accuracy": float((call == nte).mean()),
            "R_ge_1e-6_called_no_key": int((call & big).sum()),
            "chrome_seconds_per_point": chrome["secondsPerPoint"], "node_seconds_per_point": res["node"]["secondsPerPoint"],
            "chrome_speedup": tno / chrome["secondsPerPoint"], "node_speedup": tno / res["node"]["secondsPerPoint"],
            "chrome_load_seconds": chrome["loadSeconds"], "coef_bytes": chrome["coefBytes"],
            "chrome_user_agent": chrome.get("userAgent", ""), "node_version": res["node"].get("node", ""),
            "ts_vs_python": diffs,
            "reference_R_ge_1e-10": {"n": int(keep10.sum()), "rel_err_p95": float(np.percentile(e10, 95)),
                                     "rel_err_median": float(np.median(e10)), "rel_err_max": float(e10.max())}}
    k = config["criteria"]
    worst = max(max(d["max_rel_diff_R"], d.get("max_rel_diff_P", 0.0)) for d in diffs.values())
    criteria = {
        "1_accuracy": test["rel_err_p95"] <= k["p95"] and test["rel_err_median"] <= k["median"],
        "2_no_key": test["no_key_accuracy"] >= k["no_key_accuracy"] and test["R_ge_1e-6_called_no_key"] <= k["missed"],
        "3_speed_in_the_browser": test["chrome_speedup"] >= k["speedup"] and test["node_speedup"] >= k["speedup"],
        "4_typescript_equals_python": worst <= k["ts_vs_python"] and all(d["outside"] == 0 for d in diffs.values()),
    }
    result = {"config": config["name"], "chosen": sel["chosen"], "test": test, "criteria": criteria,
              "passed": all(criteria.values()), "versions": _fit_versions()}
    json.dump(result, open(out / "result.json", "w"), indent=1)
    print("result", json.dumps({"criteria": criteria, "passed": result["passed"]}), json.dumps(test), flush=True)


def _fit_versions() -> dict:
    import scipy
    import sklearn
    import threadpoolctl

    return {"python": platform.python_version(), "numpy": np.__version__, "scipy": scipy.__version__,
            "scikit-learn": sklearn.__version__, "threadpoolctl": threadpoolctl.__version__}


def main() -> None:
    a = sys.argv[1:]
    torch_python = None
    if "--torch-python" in a:
        i = a.index("--torch-python")
        torch_python = a[i + 1]
        a = a[:i] + a[i + 2:]
    if len(a) >= 3 and a[0] == "tno":
        step_tno(load_config(a[1]), Path(a[2]), int(a[3]) if len(a) > 3 else 8)
    elif len(a) == 4 and a[0] == "select":
        step_select(load_config(a[1]), Path(a[2]), Path(a[3]), torch_python)
    elif len(a) == 4 and a[0] == "judge":
        step_judge(load_config(a[1]), Path(a[2]), Path(a[3]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
