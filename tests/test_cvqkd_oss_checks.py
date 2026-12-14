"""What the CV-QKD checks against outside packages rest on, held without the packages.

tools/cvqkd-oss/ compares /cv-qkd's formulas, estimators and moments with qosst-skr, qosst-sim and Piquasso in the
CI job cvqkd-oss (tests/test_cvqkd_oss_packages.py runs them where the packages are). This file needs none of
them, so it runs with the rest of tests/:

  * the grid is the one written down before the first comparison, and the page's export loops as it does;
  * the lab's closed form for the Holevo bound, in double precision, is the same closed form in 50-digit decimal
    arithmetic to 1e-10 bit, and at T = 1 and xi = 0, where the bound is 0, it is 0 exactly (lab.py's rule for a
    point over the tolerance rests on this; until 2026-12-14 the lab was up to 1.52e-7 below 0 there, heterodyne);
  * with a perfect receiver the lab's bound is the covariance matrix's, by a closed form and by NumPy's eigenvalues;
  * the packages are pinned with hashes, named with one version everywhere, and reach no image, no service's
    requirements and nothing the page is built from: QOSST is GPL, and stays in CI;
  * the rows the page reports from two published data sets are what tools/cvqkd-oss/reported_data.py writes, with
    the attribution CC BY 4.0 asks for, and NOTICE and docs/THIRD_PARTY_NOTICES.md name them.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools" / "cvqkd-oss"
FRONTEND = ROOT / "services" / "webui-frontend"


def _load(name: str):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name.removeprefix('cvqkd_oss_')}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


lab = _load("cvqkd_oss_lab")
skr = _load("cvqkd_oss_qosst_skr_agrees")
reported = _load("cvqkd_oss_reported_data")

CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
NOTICES = (ROOT / "docs" / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
MATRIX = json.loads((FRONTEND / "src" / "lib" / "interop" / "interopMatrix.json").read_text(encoding="utf-8"))


# ---- the grid ------------------------------------------------------------------------------------------------------

def test_the_grid_is_the_one_written_down_before_the_first_comparison():
    g = lab.GRID["rates"]
    assert [len(g[k]) for k in lab.RATE_KEYS] == [7, 9, 6, 6, 5, 4]
    assert len(lab.rate_points()) == 45360 and len(lab.untrusted_points()) == 1512
    assert lab.rate_points()[0] == (0.5, 1.0, 0.0, 0.3, 0.0, 0.8)
    assert lab.rate_points()[-1] == (40.0, lab.wdm.fibre_transmittance(0.2, 200.0), 0.5, 1.0, 0.5, 1.0)
    assert sorted(lab.GRID["links"]) == ["A", "B", "C", "D"] and len(lab.GRID["states"]) == 6
    # The six states are those of the lab's own matrix test, each with a receiver that loses something.
    own = (ROOT / "tests" / "test_cvqkd_wdm.py").read_text(encoding="utf-8")
    for s in lab.GRID["states"]:
        assert s["eta"] < 1
        assert re.search(rf"\({float(s['v_a'])!r}, {s['transmittance']!r}, {float(s['xi'])!r}, {s['eta']!r}, {s['v_el']!r}\)", own), s


def test_the_pages_export_reads_the_same_grid_in_the_same_order():
    export = (FRONTEND / "src" / "lib" / "sim" / "cvqkdOssExport.test.ts").read_text(encoding="utf-8")
    assert '"tools/cvqkd-oss/grid.json"' in export
    assert 'expect(Object.keys(g)).toEqual(["v_a", "length_km", "xi", "eta", "v_el", "beta"]);' in export
    loops = re.search(r"for \(const vA of g\.v_a\) for \(const t of transmittance\) for \(const xi of g\.xi\) "
                      r"for \(const eta of g\.eta\)\s+for \(const vEl of g\.v_el\) for \(const beta of g\.beta\)", export)
    assert loops, "the export no longer loops v_a outermost and beta innermost"
    assert "describe.skipIf(!OUT)" in export and "process.env.CVQKD_OSS_EXPORT" in export


# ---- the rule for a point over the tolerance -----------------------------------------------------------------------

def test_the_closed_form_in_doubles_is_the_closed_form_at_fifty_digits():
    """And at the pure state, T = 1 and xi = 0, the bound is 0 exactly, heterodyne as well: until 2026-12-14 the lab
    took the square root of what rounding left of C^2 - 4D = 0 there and was up to 1.52e-7 bit below 0 at 62 points."""
    assert (lab.TOLERANCE, lab.EXACT_TOLERANCE, lab.ROUNDING_LIMIT) == (1e-9, 1e-10, 1e-8)
    assert not hasattr(lab, "PURE_STATE_LIMIT"), "the rule's exception for the lab's rounding at the pure state is gone"
    worst = worst_pure = 0.0
    pure_over = dict.fromkeys(lab.DETECTIONS, 0)
    points = sorted({p[:5] for p in lab.rate_points()})
    assert len(points) == 11340
    for detection in lab.DETECTIONS:
        for v_a, t, xi, eta, v_el in points:
            ours = lab.wdm.gg02_terms(v_a, t, xi, eta, v_el, 1.0, detection)["chi_be"]
            exact = lab.holevo_exact(v_a, t, xi, eta, v_el, detection)
            if t == 1.0 and xi == 0.0:
                assert abs(exact) < 1e-20, "at T = 1 and xi = 0 the bound is 0"
                worst_pure = max(worst_pure, abs(ours))
                pure_over[detection] += abs(ours) > lab.TOLERANCE
            else:
                worst = max(worst, abs(ours - exact))
    assert worst <= lab.EXACT_TOLERANCE, worst  # measured 2.9e-12
    assert worst_pure == 0.0, worst_pure         # 1.52e-7 before 2026-12-14
    assert pure_over == {"homodyne": 0, "heterodyne": 0}, pure_over  # 62 heterodyne points before 2026-12-14


def test_agreement_judges_a_point_over_the_tolerance_by_fifty_digit_arithmetic():
    at = (10.0, 0.5, 0.01, 0.6, 0.01)
    ours = lab.wdm.gg02_terms(*at, 1.0, "heterodyne")
    exact = (ours["i_ab"], ours["chi_be"])

    def judged(theirs_chi: float, ours_chi: float = ours["chi_be"], point: tuple = at) -> lab.Agreement:
        a = lab.Agreement("a test")
        a.add((ours["i_ab"], ours_chi), (ours["i_ab"], theirs_chi), point, "heterodyne")
        return a

    assert judged(exact[1] + 5e-10).worst == pytest.approx(5e-10, rel=1e-3)
    rounding = judged(exact[1] + 5e-9)
    assert (rounding.their_rounding, rounding.failures) == (1, [])
    assert judged(exact[1] + 5e-8).failures, "a package 5e-8 off is not rounding"
    assert judged(exact[1], ours_chi=exact[1] + 5e-9).failures, "the lab 5e-9 off the 50-digit value is a disagreement"
    pure = (10.0, 1.0, 0.0, 0.6, 0.01)
    assert lab.wdm.gg02_terms(*pure, 1.0, "heterodyne")["chi_be"] == 0.0
    assert judged(0.0, ours_chi=0.0, point=pure).failures == []
    # The lab off 0 at the pure state is a disagreement, as anywhere else: the rule had an exception for it until
    # 2026-12-14, when the lab's form was fixed.
    assert judged(0.0, ours_chi=-1.5e-7, point=pure).failures
    a = lab.Agreement("a test")
    a.add((1.0, 0.5), (1.0 + 2e-9, 0.5), at, "heterodyne")
    assert a.failures and "I(A:B)" in a.failures[0]


def test_with_a_perfect_receiver_the_bound_is_the_covariance_matrixs():
    np = pytest.importorskip("numpy")
    assert np is not None
    worst_closed = worst_matrix = 0.0
    differs = 0
    for v_a, t, xi, _beta in lab.untrusted_points()[::4]:
        ours = lab.wdm.gg02_terms(v_a, t, xi, 1.0, 0.0, 1.0, "homodyne")["chi_be"]
        worst_closed = max(worst_closed, abs(ours - skr.holevo_untrusted(v_a, t, xi, roots=True)))
        worst_matrix = max(worst_matrix, abs(ours - skr.holevo_untrusted_by_matrices(v_a, t, xi)))
        differs += abs(ours - skr.holevo_untrusted(v_a, t, xi, roots=False)) > 1e-6
    assert worst_closed <= lab.TOLERANCE and worst_matrix <= skr.MATRIX_TOLERANCE, (worst_closed, worst_matrix)
    # Without the square roots, which is what qosst-skr 0.10.0 computes, it is another number almost everywhere.
    assert differs > 300, differs


# ---- the packages are pinned, named once, and stay in CI -----------------------------------------------------------

PINS = {
    "qosst-requirements.txt": {"qosst-skr": "0.10.0", "qosst-sim": "0.10.0", "qosst-core": "0.10.1", "numpy": "1.26.4",
                               "scipy": "1.17.1"},
    "piquasso-requirements.txt": {"piquasso": "8.1.0", "numpy": "2.5.5", "scipy": "1.18.1", "numba": "0.68.1",
                                  "llvmlite": "0.50.0", "quantum-blackbird": "0.5.0", "sympy": "1.14.0", "mpmath": "1.3.0",
                                  "networkx": "3.7", "antlr4-python3-runtime": "4.9.2"},
    "piquasso-build-requirements.txt": {"setuptools": "84.2.1"},
}


@pytest.mark.parametrize("name", sorted(PINS))
def test_every_package_is_pinned_to_a_version_and_a_hash(name):
    text = (TOOLS / name).read_text(encoding="utf-8")
    body = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
    pins = dict(re.findall(r"^([A-Za-z0-9_.-]+)==([0-9][0-9A-Za-z.]*) \\$", body, re.M))
    assert pins == PINS[name]
    assert len(re.findall(r"^    --hash=sha256:[0-9a-f]{64}$", body, re.M)) == len(pins), "one hash a package"
    options = [line for line in body.splitlines() if line.startswith("--")]
    assert options == (["--only-binary :all:", "--no-binary antlr4-python3-runtime"] if name == "piquasso-requirements.txt" else [])


def test_the_versions_are_the_same_wherever_they_are_named():
    job = re.search(r"\n  cvqkd-oss:\n    name: (.*)\n", CI)
    assert job, "no cvqkd-oss job"
    assert "qosst-skr 0.10.0, qosst-sim 0.10.0 and Piquasso 8.1.0" in job.group(1)
    rows = {e["id"]: e for e in MATRIX if e["lab"] == "/cv-qkd"}
    assert set(rows) == {"cvqkd-qosst-skr", "cvqkd-qosst-sim", "cvqkd-piquasso"}
    assert rows["cvqkd-qosst-skr"]["version"].startswith("0.10.0 ")
    assert rows["cvqkd-qosst-sim"]["version"].startswith("0.10.0 ")
    assert rows["cvqkd-piquasso"]["version"].startswith("8.1.0 ")
    for row in rows.values():
        assert row["ci_job"] == "cvqkd-oss"
    for paragraph in ("qosst-skr 0.10.0 and qosst-sim 0.10.0 (", "Piquasso 8.1.0 ("):
        assert re.search(rf"^{re.escape(paragraph)}.* installed only by the CI job `cvqkd-oss`", NOTICES, re.M), paragraph
    assert "with the qosst-core 0.10.1 they import" in NOTICES and "**GPL-3.0-or-later**" in NOTICES
    for script, version in (("qosst_skr_agrees.py", "qosst-skr 0.10.0"), ("qosst_sim_agrees.py", "qosst-sim 0.10.0"),
                            ("piquasso_agrees.py", "Piquasso 8.1.0")):
        assert version in (TOOLS / script).read_text(encoding="utf-8")


def test_nothing_of_qosst_or_piquasso_reaches_an_image_a_service_or_the_page():
    """GPL code runs in CI and nowhere else, and the KME's cvqkd backend is not changed by the Piquasso check."""
    tracked = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split("\0")
    carriers = [p for p in tracked if p and not p.startswith("submodules/") and (
        Path(p).name.startswith("Dockerfile") or Path(p).name.startswith("docker-compose")
        or Path(p).name in {"requirements.txt", "constraints.txt", "package.json", "package-lock.json", "pyproject.toml"}
        or p.startswith("deploy/") or p.startswith("nodes/"))]
    assert len(carriers) > 20
    named = [p for p in carriers if p != "tools/cvqkd-oss/requirements.txt"
             and re.search(r"qosst|piquasso|cvqkd-oss", (ROOT / p).read_text(encoding="utf-8", errors="replace"), re.I)]
    assert not named, f"named where an image or a service is built: {named}"
    # The page is built from src/: only the export test, which no page imports, names a package; the reported
    # data's component and its test name the script that writes their JSON, and nothing else of the directory.
    src = FRONTEND / "src"

    def naming(pattern: str) -> list[str]:
        return sorted(str(p.relative_to(src)) for p in src.rglob("*.ts*")
                      if re.search(pattern, p.read_text(encoding="utf-8", errors="replace"), re.I))

    assert naming(r"qosst|piquasso") == ["lib/sim/cvqkdOssExport.test.ts"]
    assert naming(r"cvqkd-oss/(?!reported_data\.py)") == ["lib/sim/cvqkdOssExport.test.ts"]
    assert naming(r"cvqkd-oss") == ["components/CvQkdReportedData.tsx", "components/cvQkdReportedData.test.ts",
                                    "lib/sim/cvqkdOssExport.test.ts"]
    backend = (ROOT / "services" / "bb84-kme" / "app" / "backends" / "cvqkd_backend.py").read_text(encoding="utf-8")
    assert "strawberryfields" in backend and "piquasso" not in backend.lower()


def test_the_checkers_are_run_in_isolated_mode_and_can_fail():
    job = CI[CI.index("\n  cvqkd-oss:\n") + 1:]
    job = job[:re.search(r"^  [a-z0-9-]+:\n", job[4:], re.M).start() + 4]
    assert job.startswith("  cvqkd-oss:") and "\n  go:" not in job
    for script in ("qosst_skr_agrees.py", "qosst_sim_agrees.py", "piquasso_agrees.py"):
        runs = re.findall(rf'bin/python" -I tools/cvqkd-oss/{script}([^\n]*)', job)
        assert runs, f"{script} is not run with -I by the job"
        assert any("--misread" in r for r in runs), f"{script} has no control in the job"
    assert job.count("--require-hashes") == 3
    assert "change_one_value.py" in job


# ---- the two published data sets -----------------------------------------------------------------------------------

DATA = json.loads(reported.OUT.read_text(encoding="utf-8"))


def test_the_reported_rows_carry_what_cc_by_asks_for():
    assert DATA["retrieved"] == "2026-12-13"
    for key, files in (("jain2022", reported.DTU_FILES), ("hajomer2025", reported.ZENODO_FILES)):
        d = DATA[key]
        assert d["licence"] == "CC BY 4.0" and d["licence_url"] == "https://creativecommons.org/licenses/by/4.0/"
        assert d["url"] == f"https://doi.org/{d['doi']}" and d["title"] and d["creators"] and d["changes"]
        assert d["files_sha256"] == files
        for where in ("NOTICE", "docs/THIRD_PARTY_NOTICES.md"):
            text = re.sub(r"\s+", " ", (ROOT / where).read_text(encoding="utf-8"))
            assert d["doi"] in text and d["title"].replace('"', "'") in text.replace('"', "'"), f"{where} does not name {key}"
            assert "CC BY 4.0" in text
    assert [p["symbols"] for p in DATA["jain2022"]["fig3a"]] == list(reported.JAIN_SYMBOLS)
    assert len(DATA["hajomer2025"]["rows"]) == 37
    number = re.compile(r"[0-9]+(\.[0-9]+)?")
    for p in DATA["jain2022"]["fig3a"]:
        assert all(number.fullmatch(v) for v in p.values())
    for row in DATA["hajomer2025"]["rows"]:
        assert all(number.fullmatch(v) for v in row.values())
        # A rate per use times the symbol rate is the rate per second, which is what the column names say.
        assert float(row["finite_bits_per_use"]) * float(row["symbol_rate_gbaud"]) == pytest.approx(
            float(row["finite_gbit_per_s"]), abs=2e-5)
    # The one number the article gives of this data in words: more than 41 Mbit of key from 1e9 symbols, worst case.
    last = DATA["jain2022"]["fig3a"][-1]
    assert round(float(last["worst_case"]) * float(last["symbols"])) == 41378263


def test_the_json_is_what_the_script_writes_from_the_published_files():
    """Runs where the two records' files are: CVQKD_REPORTED_DTU and CVQKD_REPORTED_ZENODO name their directories.
    They are not in the repository and CI does not download them; the SHA-256 of each is pinned in the script."""
    dtu, zenodo = os.environ.get("CVQKD_REPORTED_DTU"), os.environ.get("CVQKD_REPORTED_ZENODO")
    if not (dtu and zenodo):
        pytest.skip("the published files are not here: set CVQKD_REPORTED_DTU and CVQKD_REPORTED_ZENODO")
    assert json.loads(json.dumps(reported.build(Path(dtu), Path(zenodo)))) == DATA


def test_the_script_refuses_a_file_that_is_not_the_published_one(tmp_path):
    (tmp_path / "data-summary.csv").write_text(reported.ZENODO_HEADER + "\n16;0.2;8;10*km;1;0.5;0.44;0.08;0.004;2000000;0.07;0.05;0.4\n")
    with pytest.raises(SystemExit, match="SHA-256"):
        reported.hajomer2025(tmp_path)
    with pytest.raises(SystemExit, match="not a number"):
        reported._number("__import__('os')", "a field")
    assert reported._number("0.0140337767079473", "a field") == "0.0140337767079473"
