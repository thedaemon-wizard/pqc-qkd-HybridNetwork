"""The finite-key length against SatQuMA, another group's implementation of the same paper (docs/keyrate.md section 5).

tools/satquma/key_lengths.py ran SatQuMA's own code (University of Strathclyde, MIT) on the counts in key_lengths.json and
wrote its results there. Two choices tell the implementations apart, and with both set as SatQuMA has them every quantity
agrees to rounding:

* a count moved by the deviation stays between 0 and the total here, and may leave that range there;
* the single-photon errors are at most the single-photon events here, and at most all errors of the basis there.
"""
from __future__ import annotations

import json
import math
from pathlib import Path

import pytest
from conftest import load_service_app

ROOT = Path(__file__).resolve().parents[1]
DATA = json.loads((ROOT / "tools" / "satquma" / "key_lengths.json").read_text(encoding="utf-8"))
SAME = {"ell": "ell", "phi_X": "phi_X", "n_X": "n_X", "n_Z": "n_Z", "m_X": "m_X", "leak_EC": "leak_EC", "s_X0": "s_X0",
        "s_X1": "s_X1", "v_Z1": "v_Z1", "s_Z1": "s_Z1"}


@pytest.fixture
def skr():
    import importlib
    load_service_app("bb84-kme", "bb84_kme_app")
    return importlib.import_module("bb84_kme_app.backends._skr")


def _length(skr, row):
    return skr.lim_key_length(**row["counts"], mus=row["mus"], ps=row["ps"], f_EC=DATA["f_EC"],
                              eps_sec=DATA["eps_sec"], eps_cor=DATA["eps_cor"])


def _id(row):
    return f"{row['km']}km-N{row['pulses']:.0e}-qx{row['qx']}"


@pytest.mark.parametrize("row", DATA["rows"], ids=_id)
def test_with_satqumas_two_choices_every_quantity_is_satqumas(skr, monkeypatch, row):
    errors = skr._v1
    monkeypatch.setattr(skr, "_bracketed", lambda n, total, k, p, dev: (math.exp(k) / p * (n + dev), math.exp(k) / p * (n - dev)))
    monkeypatch.setattr(skr, "_v1", lambda m, *rest: min(errors(m, *rest), sum(m)))
    ours = _length(skr, row)
    for theirs, name in SAME.items():
        assert ours[name] == pytest.approx(row["satquma"][theirs], rel=1e-9, abs=1e-3), theirs


@pytest.mark.parametrize("row", DATA["rows"], ids=_id)
def test_as_shipped_the_length_is_near_satqumas_and_lower_far_out(skr, row):
    ratio = _length(skr, row)["ell"] / row["satquma"]["ell"]
    assert 0.58 < ratio < 1.032, ratio
