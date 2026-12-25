"""/bb84's Toeplitz hash in the browser and this repository's Python one are the same matrix.

`_toeplitz_hash` in services/bb84-kme/app/bb84/reconciliation.py is the privacy amplification
behind the stack's keys; `toeplitzHash` in services/webui-frontend/src/lib/sim/bb84Distil.ts
is the one /bb84 runs. Both are held to the vectors in bb84ToeplitzGolden.json beside the
latter: here, and in bb84Distil.test.ts.

The Python function draws the matrix's bits from NumPy's generator for a seed, a stream NumPy
does not promise to keep between versions, so the vectors carry the bits themselves and the
generator is replaced by one that returns them. Run as a script, this file writes the vectors.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "bb84-kme"))

from app.bb84 import reconciliation  # noqa: E402

GOLDEN = ROOT / "services" / "webui-frontend" / "src" / "lib" / "sim" / "bb84ToeplitzGolden.json"


def _bits(text: str) -> np.ndarray:
    return np.array([int(c) for c in text], dtype=np.uint8)


def _text(bits: np.ndarray) -> str:
    return "".join(str(int(b)) for b in bits)


@pytest.mark.parametrize("vector", json.loads(GOLDEN.read_text())["vectors"] if GOLDEN.exists() else [],
                         ids=lambda v: f"{len(v['bits'])}-to-{len(v['hash'])}")
def test_the_python_hash_gives_the_shared_vectors(vector, monkeypatch):
    drawn = _bits(vector["matrix_bits"])

    def integers(low, high, size, dtype):
        assert (low, high, size) == (0, 2, len(vector["bits"]) + len(vector["hash"]) - 1)
        return drawn

    monkeypatch.setattr(reconciliation.np.random, "default_rng", lambda seed: SimpleNamespace(integers=integers))
    out = reconciliation._toeplitz_hash(_bits(vector["bits"]), len(vector["hash"]), seed=0)
    assert _text(out) == vector["hash"]


def test_there_are_vectors_longer_than_a_word_and_not_a_multiple_of_one():
    sizes = {(len(v["bits"]), len(v["hash"])) for v in json.loads(GOLDEN.read_text())["vectors"]}
    assert sizes == {(40, 17), (512, 256), (1000, 301)}


if __name__ == "__main__":
    vectors = []
    for seed, (n, out_len) in enumerate([(40, 17), (512, 256), (1000, 301)], start=1):
        bits = np.random.default_rng(1000 + seed).integers(0, 2, size=n, dtype=np.uint8)
        matrix = np.random.default_rng(seed).integers(0, 2, size=n + out_len - 1, dtype=np.uint8)
        vectors.append({"bits": _text(bits), "matrix_bits": _text(matrix),
                        "hash": _text(reconciliation._toeplitz_hash(bits, out_len, seed))})
    GOLDEN.write_text(json.dumps({
        "written_by": "tests/test_bb84_toeplitz_golden.py, with _toeplitz_hash of services/bb84-kme/app/bb84/reconciliation.py",
        "vectors": vectors}, indent=2) + "\n")
