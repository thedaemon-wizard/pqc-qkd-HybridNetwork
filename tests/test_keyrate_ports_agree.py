"""Cross-implementation check: the Python and TypeScript key-rate models agree.

The closed-form decoy-state model exists three times in this repository -- the
backend reference (`_skr.py`), the browser port (`keyrate.ts`) and the offline
table builder. The browser port is what the public demo actually shows, so a
divergence between it and the backend would mean the demo displays numbers the
project cannot reproduce.

This drives the TypeScript through node and compares it against the Python over
a parameter sweep. It is skipped when node is unavailable.
"""

from __future__ import annotations

import importlib
import json
import shutil
import subprocess
import tempfile
import textwrap
from pathlib import Path

import pytest
from conftest import REPO_ROOT, load_service_app

load_service_app("bb84-kme", "bb84_kme_app")
_skr = importlib.import_module("bb84_kme_app.backends._skr")

KEYRATE_TS = REPO_ROOT / "services" / "webui-frontend" / "src" / "lib" / "sim" / "keyrate.ts"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None or not KEYRATE_TS.exists(),
    reason="node or keyrate.ts unavailable",
)

# (eta_total, Y0, e_d, mu, nu1, nu2, f_EC)
CASES = [
    (0.045, 1.7e-6, 0.033, 0.48, 0.05, 0.0, 1.22),   # GYS at L = 0
    (0.020, 1.0e-6, 0.015, 0.50, 0.10, 0.0, 1.16),   # repo defaults
    (0.002, 1.0e-5, 0.030, 0.60, 0.10, 0.0, 1.20),   # long link
    (0.200, 1.0e-7, 0.005, 0.40, 0.08, 0.0, 1.10),   # short, low-noise link
    # Dark channel: no transmittance, no dark counts, so Q_mu = Y0 + 1 -
    # exp(0) = 0 and the QBER is undefined. Both ports guard this with
    # `if q <= 0: return 0.5` -- maximally uncertain rather than a division by
    # zero -- and until this fixture existed neither guard was ever executed by
    # the parity test. Every other case has Y0 > 0 and eta > 0, which makes
    # Q_mu strictly positive.
    (0.000, 0.0,    0.015, 0.50, 0.10, 0.0, 1.16),   # dark channel, q == 0
    # nu2 > 0. Every case above pinned nu2 = 0.0, and so did every other test
    # in the suite -- which is why 301 of them passed over a Y1 denominator
    # that was the nu2 = 0 special case of Ma Eq. (21) while the numerator kept
    # its (nu1^2 - nu2^2) term. Correct at the default, wrong above it.
    #
    # Not a hypothetical input: config/qkd_params.yaml gives the optimiser the
    # grid nu2: [0.00, 0.01], and /physics exposes nu2 as an editable field.
    (0.020, 1.0e-6, 0.015, 0.50, 0.10, 0.01, 1.16),  # optimiser grid point
    (0.020, 1.0e-6, 0.015, 0.50, 0.10, 0.05, 1.16),  # nu1 + nu2 still < mu
    (0.045, 1.7e-6, 0.033, 0.48, 0.05, 0.02, 1.22),  # GYS with a second decoy
    # Every nu2 > 0 case above has Y0^L = 0 (Ma et al. Eq. (18) is crude: its
    # neglected multi-photon terms outweigh Y0 wherever eta >> Y0). Here, at
    # about 200 km of the shipped channel, Y0^L lies strictly between 0 and Y0,
    # the case where using the configured Y0 instead mattered.
    (2.0e-5, 1.0e-7, 0.015, 0.50, 0.10, 0.01, 1.16),
]


def _run_driver(driver_js: str):
    """Transpile keyrate.ts with the real tsc and run `driver_js` against it.

    Using the actual compiler rather than stripping types with string
    substitution: the module uses inline object type annotations, which no
    naive shim survives, and a shim that quietly mis-parses would compare the
    wrong thing.
    """
    tsc = REPO_ROOT / "services" / "webui-frontend" / "node_modules" / "typescript" / "bin" / "tsc"
    if not tsc.exists():
        pytest.skip("typescript not installed (run npm ci in services/webui-frontend)")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        shutil.copy(KEYRATE_TS, tmp_path / "keyrate.ts")
        build = subprocess.run(
            ["node", str(tsc), "keyrate.ts", "--target", "ES2022",
             "--module", "ESNext", "--outDir", str(tmp_path)],
            cwd=tmp_path, capture_output=True, text=True, timeout=120,
        )
        assert build.returncode == 0, f"tsc failed:\n{build.stdout}{build.stderr}"

        driver = tmp_path / "driver.mjs"
        driver.write_text(textwrap.dedent(driver_js))
        res = subprocess.run(
            ["node", str(driver)], cwd=tmp_path,
            capture_output=True, text=True, timeout=30,
        )
        # Deliberately a failure, not a skip: if this stops evaluating, the
        # comparison silently stops happening and the ports can drift again.
        assert res.returncode == 0, f"could not run keyrate.js:\n{res.stderr}"
        return json.loads(res.stdout)


def _run_ts(cases) -> list[dict]:
    return _run_driver(f"""
        import {{ gainQmu, qberEmu, asymptoticSkrPerPulse, skrFinite, twoDecoyBounds }}
          from "./keyrate.js";
        const cases = {json.dumps(cases)};
        // The FINITE cases too. Until this was added the guard compared
        // only the asymptotic rate, so when the Python side moved to Lim
        // et al. and the TypeScript side still carried sqrt(2/N), the two
        // ports disagreed by 3.5x on the number /physics actually shows --
        // and this file passed.
        const out = cases.map(([etaTotal, Y0, eD, mu, nu1, nu2, fEC]) => ({{
          gain: gainQmu(Y0, etaTotal, mu),
          qber: qberEmu(Y0, etaTotal, eD, mu),
          rate: asymptoticSkrPerPulse({{ Y0, etaTotal, eD, mu, nu1, nu2, fEC }}),
          bounds: twoDecoyBounds({{ Y0, etaTotal, eD, mu, nu1, nu2 }}),
          finite: [1e7, 1e9, 1e12].map((N) => skrFinite({{
            Y0, etaTotal, eD, mu, nu1, nu2, fEC, N, eps: 1e-10,
            qx: 0.5, pMu: 0.70, pNu1: 0.15, pNu2: 0.15, epsCor: 1e-15,
          }})),
        }}));
        console.log(JSON.stringify(out));
    """)


def test_typescript_port_matches_python_reference():
    ts = _run_ts(CASES)
    for (eta, Y0, e_d, mu, nu1, nu2, f_EC), got in zip(CASES, ts):
        py_gain = _skr.gain_Qmu(Y0, eta, mu)
        py_qber = _skr.qber_Emu(Y0, eta, e_d, mu)
        py_rate = _skr.asymptotic_skr_per_pulse(
            Y0=Y0, eta_total=eta, e_d=e_d, mu=mu, nu1=nu1, nu2=nu2, f_EC=f_EC,
        )
        label = f"eta={eta} Y0={Y0} e_d={e_d} mu={mu}"
        assert got["gain"] == pytest.approx(py_gain, rel=1e-12), f"Q_mu drift @ {label}"
        assert got["qber"] == pytest.approx(py_qber, rel=1e-12), f"E_mu drift @ {label}"
        assert got["rate"] == pytest.approx(py_rate, rel=1e-9), f"rate drift @ {label}"
        # The decoy bounds themselves, Y0^L included, so a port that kept the
        # configured Y0 in Y1^L cannot hide behind a rate that rounds alike.
        py_b = _skr.two_decoy_bounds(Y0=Y0, eta_total=eta, e_d=e_d, mu=mu, nu1=nu1, nu2=nu2)
        if py_b is None:
            assert got["bounds"] is None, f"bounds drift @ {label}: ts {got['bounds']}"
        else:
            ts_b = (got["bounds"]["Y0_L"], got["bounds"]["Y1_L"], got["bounds"]["e1_U"])
            assert ts_b == pytest.approx(py_b, rel=1e-9, abs=1e-300), f"bounds drift @ {label}"

        # Lim et al. finite-key, across three block sizes. This is the number
        # /physics renders, so a drift here is visible to every visitor.
        for N, ts_val in zip((1e7, 1e9, 1e12), got["finite"], strict=True):
            py_val = _skr.skr_finite(
                Y0=Y0, eta_total=eta, e_d=e_d, mu=mu, nu1=nu1, nu2=nu2,
                f_EC=f_EC, N=N, eps=1e-10, qx=0.5,
                p_mu=0.70, p_nu1=0.15, p_nu2=0.15, eps_cor=1e-15,
            )
            assert ts_val == pytest.approx(py_val, rel=1e-9, abs=1e-18), (
                f"finite-key drift @ {label} N={N:.0e}: "
                f"ts={ts_val!r} py={py_val!r}")


def test_the_finite_comparison_is_not_vacuous():
    """At least one case must produce a non-zero finite rate.

    If every case sat at zero the loop above would compare 0 to 0 and pass
    while checking nothing -- which is how the asymptotic-only version of this
    guard let a 3.5x port divergence through.
    """
    ts = _run_ts(CASES)
    nonzero = [v for row in ts for v in row["finite"] if v > 0.0]
    assert len(nonzero) >= 3, (
        f"only {len(nonzero)} non-zero finite rates across "
        f"{len(CASES)} cases x 3 block sizes")


# Inputs `skr_finite` refuses with 0.0. Every case above passes the same valid
# qx, eps_cor and intensity probabilities, so the parity check never reached the
# reference's input checks -- and the browser port did not have three of them.
# For each row it returned a rate the reference does not: a basis bias above 1
# (a percentage typed as a number on /physics) scales the detection counts by
# qx^2, and probabilities that do not sum to 1, or a zero one, divide by p_k.
_GOOD_INPUTS = {"qx": 0.5, "p_mu": 0.70, "p_nu1": 0.15, "p_nu2": 0.15, "eps_cor": 1e-15}
_REFUSED_INPUTS = [
    {"qx": 0.0}, {"qx": 1.0}, {"qx": 2.0}, {"qx": 50.0},
    {"eps_cor": 0.0}, {"eps_cor": 1.0}, {"eps_cor": 1.5},
    {"p_nu2": 0.20},                       # sums to 1.05
    {"p_nu1": 0.30, "p_nu2": 0.0},         # sums to 1, with a zero p_k
    {"p_mu": 0.80},                        # sums to 1.10
]


def test_both_ports_refuse_the_same_inputs():
    eta, Y0, e_d, mu, nu1, nu2, f_EC = CASES[1]          # repo defaults
    rows = [_GOOD_INPUTS] + [{**_GOOD_INPUTS, **bad} for bad in _REFUSED_INPUTS]
    ts = _run_driver(f"""
        import {{ skrFinite }} from "./keyrate.js";
        const rows = {json.dumps(rows)};
        console.log(JSON.stringify(rows.map((r) => skrFinite({{
          Y0: {Y0!r}, etaTotal: {eta!r}, eD: {e_d!r}, mu: {mu!r}, nu1: {nu1!r},
          nu2: {nu2!r}, fEC: {f_EC!r}, N: 1e9, eps: 1e-10, qx: r.qx,
          pMu: r.p_mu, pNu1: r.p_nu1, pNu2: r.p_nu2, epsCor: r.eps_cor,
        }}))));
    """)
    py = [_skr.skr_finite(Y0=Y0, eta_total=eta, e_d=e_d, mu=mu, nu1=nu1, nu2=nu2,
                          f_EC=f_EC, N=1e9, eps=1e-10, **row) for row in rows]

    # The control row is what makes the zeros below mean something.
    assert py[0] > 0.0 and ts[0] == pytest.approx(py[0], rel=1e-9)
    disagree = [(bad, t) for bad, t, p in zip(_REFUSED_INPUTS, ts[1:], py[1:], strict=True)
                if not (p == 0.0 and t == 0.0)]
    assert all(p == 0.0 for p in py[1:]), "the reference stopped refusing one of these"
    assert not disagree, f"the browser port returns a rate the reference refuses: {disagree}"


# ---- the per-link helper /protocol-lab uses ---------------------------------
# Lengths straddling the finite-key zero, which the shipped configuration puts
# between 98.1 and 98.2 km (19.62 dB at 0.2 dB/km).
LINK_KM = [0.5, 5.0, 10.6, 25.0, 50.0, 80.0, 98.0, 99.0, 120.0]


@pytest.fixture
def repo_cfg():
    """The shipped YAML as a BackendConfig, built the way the backend builds it.

    config_loader captures CONFIG_PATH at import time; pointing it at the
    repository file and restoring it afterwards keeps this test from depending
    on import order (see tests/test_a_modelled_rate_is_named_as_one.py).
    """
    cl = importlib.import_module("bb84_kme_app.config_loader")
    base = importlib.import_module("bb84_kme_app.backends.base")
    saved = cl.CONFIG_PATH
    cl.CONFIG_PATH = REPO_ROOT / "config" / "qkd_params.yaml"
    cl.reload()
    try:
        yield base.cfg_from_yaml()
    finally:
        cl.CONFIG_PATH = saved
        cl.reload()


def _params_from_cfg(cfg) -> dict:
    return {
        "detectorEfficiency": cfg.detector_efficiency,
        "fiberAttenuationDbPerKm": cfg.fiber_attenuation_db_per_km,
        "darkCountRateHz": cfg.dark_count_rate_hz,
        "pulseRateHz": cfg.pulse_rate_hz,
        "misalignmentErrorEd": cfg.misalignment_error_ed,
        "intensitySignalMu": cfg.intensity_signal_mu,
        "intensityDecoy1Nu1": cfg.intensity_decoy_1_nu1,
        "intensityDecoy2Nu2": cfg.intensity_decoy_2_nu2,
        "basisBiasPz": cfg.basis_bias_pz,
        "probSignalMu": cfg.prob_signal_mu,
        "probDecoy1Nu1": cfg.prob_decoy_1_nu1,
        "probDecoy2Nu2": cfg.prob_decoy_2_nu2,
        "ecEfficiencyF": cfg.ec_efficiency_f,
        "blockSizeN": cfg.block_size_N,
        "securityEpsilon": cfg.security_epsilon,
        "correctnessEpsilon": cfg.correctness_epsilon,
        "deadTimeS": cfg.dead_time_s,
    }


def _link_rates(params_js: str, alpha_js: str) -> dict:
    return _run_driver(f"""
        import {{ skrBpsForLink, BUNDLED_PARAMS }} from "./keyrate.js";
        const p = {params_js};
        const alpha = {alpha_js};
        const kms = {json.dumps(LINK_KM)};
        console.log(JSON.stringify({{
          byKm: kms.map((km) => skrBpsForLink(p, {{ km }})),
          byLoss: kms.map((km) => skrBpsForLink(p, {{ lossDb: alpha * km }})),
        }}));
    """)


def test_link_rate_helper_matches_the_backend_rate(repo_cfg):
    """skrBpsForLink(config, span) == skr_bps_from_config(config at that length).

    Both span forms: by length, and by the equivalent stated loss. The second is
    the one /protocol-lab uses on published links, and it goes through a
    different transmittance expression, so agreement by length alone would not
    cover it.
    """
    from dataclasses import replace
    p = _params_from_cfg(repo_cfg)
    got = _link_rates(json.dumps(p), json.dumps(repo_cfg.fiber_attenuation_db_per_km))
    for km, ts_km, ts_loss in zip(LINK_KM, got["byKm"], got["byLoss"], strict=True):
        py = _skr.skr_bps_from_config(replace(repo_cfg, link_length_km=km))
        assert ts_km == pytest.approx(py, rel=1e-9, abs=1e-9), f"by length @ {km} km"
        assert ts_loss == pytest.approx(py, rel=1e-9, abs=1e-9), f"by loss @ {km} km"


def test_bundled_params_give_the_backend_rate(repo_cfg):
    """The same comparison with BUNDLED_PARAMS as the browser passes it.

    The mapping test checks each bundled value against the YAML; this checks
    that the helper reads the right field for each of them.
    """
    from dataclasses import replace
    got = _link_rates("BUNDLED_PARAMS", "BUNDLED_PARAMS.fiberAttenuationDbPerKm")
    for km, ts in zip(LINK_KM, got["byKm"], strict=True):
        py = _skr.skr_bps_from_config(replace(repo_cfg, link_length_km=km))
        assert ts == pytest.approx(py, rel=1e-9, abs=1e-9), f"bundled @ {km} km"


def test_the_link_rate_comparison_is_not_vacuous(repo_cfg):
    """Non-zero where the model has key, zero past the finite-key cut-off.

    Comparing zeros to zeros would pass while checking nothing.
    """
    got = _link_rates("BUNDLED_PARAMS", "BUNDLED_PARAMS.fiberAttenuationDbPerKm")
    nonzero = [v for v in got["byKm"] if v > 0.0]
    assert len(nonzero) >= 5, got["byKm"]
    assert got["byKm"][LINK_KM.index(99.0)] == 0.0
    assert got["byKm"][LINK_KM.index(98.0)] > 0.0
