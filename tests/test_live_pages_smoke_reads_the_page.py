"""scripts/live_pages_smoke.py, which CI runs against both lanes, still finds what it reads: in the every-tab gate it borrows
from, in the compose files and on the pages. A name that moved fails here, not after ten minutes of building images."""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml
from conftest import ci_jobs

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "services/webui-frontend/src"


def _smoke():
    sys.path.insert(0, str(ROOT / "scripts"))
    import live_pages_smoke
    return live_pages_smoke


def test_its_one_exception_to_the_gate_against_writes_fits_that_gate():
    m = _smoke()
    assert m.spa.HELPER.count(m.GUARD) == 1
    let_through = re.search(r"!/(\S+)/\.test", m.ASKS)[1].replace(r"\/", "/")
    source = (ROOT / "services/webui-backend/app/main.py").read_text(encoding="utf-8")
    posts = re.findall(r'@app\.post\("([^"]+)"', source)
    assert sorted(p for p in posts if re.search(let_through, p)) == ["/api/pqc/agility", "/api/pqc/interop", "/api/pqc/roundtrip"]


def test_its_containers_are_those_of_both_lanes():
    names = set()
    for f in ("docker-compose.yml", "docker-compose.strongswan.yml"):
        for key, s in yaml.safe_load((ROOT / f).read_text(encoding="utf-8"))["services"].items():
            if s.get("profiles", ["ipsec"]) == ["ipsec"]:
                names.add(s.get("container_name", key))
    assert set(_smoke().SERVICES) == names


def test_every_label_it_looks_for_is_in_the_frontend():
    text = (ROOT / "scripts/live_pages_smoke.py").read_text(encoding="utf-8")
    pages = "\n".join(p.read_text(encoding="utf-8") for p in SRC.rglob("*.ts*") if ".test." not in p.name)
    pages = pages.replace("&apos;", "'")
    for label in ("Rounds accepted", "Rounds aborted", "Ours (bits/pulse)", "TNO (bits/pulse)", "YES (rates within 10x)", "Phase budgets add up", "Run round-trips",
                  "Our SHA-256 (@noble)", "Their SHA-256 (liboqs)", "the running stack's latest rotation", "rotation-lane", "its latest one, of", "PSK writer (configured)",
                  "SKR (bits/pulse), asymptotic", "SKR (bps), finite key, as the KMEs report it", "PPK required, both ends", "SPIs pair across ends", "— not observed —"):
        assert label in text, f"{label!r} is no longer looked for"
        assert label in pages, f"{label!r} is on no page"


def test_ci_runs_it_whole_and_shows_that_it_can_fail():
    runs = [s.get("run", "") for s in ci_jobs()["live-pages"]["steps"]]
    assert "python3 scripts/live_pages_smoke.py --no-sandbox" in runs
    assert any("--stopped bob-ipsec" in r and "a stopped node passed" in r for r in runs)
