"""The four files that hold other groups' measurements (checklist rows 4.3.32, 4.4g.59, 4.4l.68, 4.4l.69): each is what its script writes from the published one."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "services/webui-frontend/src/lib"
#: script, its function, the published file, and the file that the page reads
MADE = {
    "setups": ("tools/published-measurements/sessions.py", "sessions", "pqc-vpn-measurements-v1.1.0.zip", "costs/publishedSessions.json"),
    "flights": ("tools/published-measurements/first_flight.py", "flights", "e1_runs.csv", "tls/publishedFlights.json"),
    "clusters": ("tools/published-measurements/hybrid_channel.py", "clusters", "HBMsummary.xlsx", "sim/cvHybridChannel.json"),
    "counts": ("tools/published-measurements/raman_directions.py", "counts", "Load_and_Plot.ipynb", "sim/ramanDirections.json"),
}


def _made(which: str):
    script, function, published, out = MADE[which]
    spec = importlib.util.spec_from_file_location(f"published_{which}", ROOT / script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return getattr(module, function), published, LIB / out, module


@pytest.mark.parametrize("which", MADE)
def test_the_file_names_its_source_and_its_licence(which: str):
    _, _, out, module = _made(which)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["doi"].startswith("10.") and data["licence"] == "CC BY 4.0" and data["creators"]
    assert module.OUT == out
    notices = (ROOT / "docs/THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert data["doi"] in notices, f"docs/THIRD_PARTY_NOTICES.md does not name doi:{data['doi']}"
    assert data["doi"] in (ROOT / "docs/references.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("which", MADE)
def test_another_file_is_refused(which: str, tmp_path: Path):
    make, published, _, _ = _made(which)
    (tmp_path / published).write_bytes(b"not the published file")
    with pytest.raises(SystemExit, match="not the pinned"):
        make(tmp_path / published)


@pytest.mark.skipif("PUBLISHED_MEASUREMENTS" not in os.environ, reason="PUBLISHED_MEASUREMENTS does not name the directory of the published files")
@pytest.mark.parametrize("which", MADE)
def test_the_file_is_what_the_script_makes_of_the_published_one(which: str):
    make, published, out, _ = _made(which)
    assert make(Path(os.environ["PUBLISHED_MEASUREMENTS"]) / published) == json.loads(out.read_text(encoding="utf-8"))
