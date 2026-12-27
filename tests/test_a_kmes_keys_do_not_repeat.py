"""A KME's keys are new ones, although the seed of its simulation is in the public configuration.

`simulator.rng_seed: 42` lets a round's photons and noise be repeated. Until 2026-12-27 it fixed the key bits too: the
`sequence` backend gave the same key every round, `qutip` the same series after every restart, and a synthesised `simqn`
round hashed the same bits each time. No statistical test shows any of this, because each key looks random on its own.
"""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "bb84-kme"))
os.environ.setdefault("QKD_PARAMS_FILE", str(ROOT / "config" / "qkd_params.yaml"))


def _started(name: str):
    """A backend as a KME that has just started makes it, on the shipped configuration."""
    from app import config_loader
    config_loader.reload()
    from app.backends import make_backend
    from app.backends.base import cfg_from_yaml

    cfg = cfg_from_yaml()
    assert cfg.rng_seed is not None, "the shipped seed is gone, and with it what this file is about"
    try:
        return make_backend(name, cfg)
    except RuntimeError as e:
        pytest.skip(f"{name} not available: {e}")


@pytest.mark.parametrize("name", ["qutip", "simqn", "sequence", "cvqkd"])
def test_no_key_comes_twice_in_a_run_or_after_a_restart(name):
    keys = []
    for start in (1, 2):
        backend = _started(name)
        for _ in range(30):  # a round may give no key: about half of cvqkd's do not
            r = asyncio.run(backend.run_round())
            keys += [r.key_bytes] * r.accepted
            if len(keys) == 2 * start:
                break
    assert len(keys) == 4, f"{name}: 30 rounds after a start gave fewer than two keys"
    assert len(set(keys)) == len(keys), f"{name} gave a key twice"


@pytest.mark.parametrize("name", ["qutip", "simqn"])
def test_the_bits_that_are_hashed_into_a_key_are_new_each_round(name, monkeypatch):
    """The hash and the disclosed sample are new each round, and in BB84 public: they may not be all that is."""
    from app.bb84 import reconciliation

    seen, reconcile = [], reconciliation.reconcile
    monkeypatch.setattr(reconciliation, "reconcile", lambda a, b, **kw: seen.append(np.array(a)) or reconcile(a, b, **kw))
    for _ in range(2):
        asyncio.run(_started(name).run_round())
    first, second = seen
    n = min(first.size, second.size)
    assert 0.4 < float(np.mean(first[:n] == second[:n])) < 0.6, f"{name} starts two rounds from the same bits"
