"""A configured value that is read and has no effect looks like one that has.

`detector.dead_time_s` was read (by TNO's package, which does not use it), so test_every_config_key_is_read_by_something.py
passed while every rate in bit/s left dead time out (docs/keyrate.md section 3.2). Here each numeric field of BackendConfig
is changed by 10 % and the rate must move, or the field is listed with what it acts on instead.
"""
from __future__ import annotations

import importlib
from dataclasses import fields, replace
from pathlib import Path

from conftest import load_service_app

NOT_IN_THE_RATE = {
    "after_pulse_prob": "one backend's noise term; docs/keyrate.md section 7 says the rate leaves it out",
    "qber_threshold_abort": "accepts_round",
    "out_bits_per_key": "the length of a delivered key",
    "bb84_batch_size": "the pulses a simulated round draws",
    "rng_seed": "the simulated round's random numbers",
    "simqn_max_pulses": "the longest round the simqn backend simulates",
    "cvqkd_V_A": "the cvqkd backend's own rate",
    "cvqkd_xi": "the cvqkd backend's own rate",
    "cvqkd_phi_deg": "the cvqkd backend's own rate",
    "cvqkd_beta": "the cvqkd backend's own rate",
    "eve_intercept_prob": "the simulated eavesdropper",
}
SHARES = ("prob_signal_mu", "prob_decoy_1_nu1", "prob_decoy_2_nu2")


def test_every_numeric_parameter_moves_the_rate_or_is_listed(monkeypatch):
    load_service_app("bb84-kme", "bb84_kme_app")
    loader = importlib.import_module("bb84_kme_app.config_loader")
    monkeypatch.setattr(loader, "CONFIG_PATH", Path(__file__).resolve().parent.parent / "config" / "qkd_params.yaml")
    loader.reload()
    base = importlib.import_module("bb84_kme_app.backends.base")
    skr = importlib.import_module("bb84_kme_app.backends._skr").skr_bps_from_config
    cfg = base.cfg_from_yaml()
    before = skr(cfg)
    assert before > 0
    inert = set()
    for f in fields(cfg):
        value = getattr(cfg, f.name)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            continue
        changed = {f.name: value * 1.1 or 0.01}
        if f.name in SHARES:                       # the three must go on summing to 1
            other = SHARES[SHARES.index(f.name) - 1]
            changed[other] = getattr(cfg, other) - value * 0.1
        if skr(replace(cfg, **changed)) == before:
            inert.add(f.name)
    assert inert == set(NOT_IN_THE_RATE)
