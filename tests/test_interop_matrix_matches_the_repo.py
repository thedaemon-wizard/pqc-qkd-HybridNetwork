"""The interop matrix (/interop) says only what the repository says.

services/webui-frontend/src/lib/interop/interopMatrix.json lists the comparisons CI makes between the labs'
code and other implementations. This holds each row to the repository: its checklist rows exist, its CI job
and steps exist in one of the CI workflow files (.github/workflows/ci.yml and ci-interop.yml, split because GitHub
does not start a run for a workflow file over 500 KB), a workflow file it names beside a job is the one that
defines that job, every upstream report it names is named elsewhere in the repository, every commit it names is
in the repository's text or is the submodule's gitlink, and no string in it is shaped like an IPv4 address
(VERIFICATION_CHECKLIST row 7.30).
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest
from conftest import CI_WORKFLOWS, ci_jobs, ci_workflow_of

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "services" / "webui-frontend" / "src" / "lib" / "interop" / "interopMatrix.json"
LABS = {"/pki", "/ca", "/tls", "/pgp", "/dnssec", "/cv-qkd", "CBOM"}
DIRECTIONS = {"both", "they read ours", "we read theirs"}
REF = re.compile(r"\b[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#\d+")

entries = json.loads(DATA.read_text(encoding="utf-8"))
checklist = (ROOT / "VERIFICATION_CHECKLIST.md").read_text(encoding="utf-8")
ROW_IDS = set(re.findall(r"^\| (\d+\.\d+[a-z]?\.\d+|\d+\.\d+) \|", checklist, re.M))
JOBS = ci_jobs()
JOB_STEPS = {j: {s.get("name") for s in v.get("steps", []) if s.get("name")} for j, v in JOBS.items()}
# "ci.yml job tls-demo", "ci-interop.yml job wolfssl": a workflow file named beside a job, as version_source does.
WORKFLOW_JOB = re.compile(r"(?<![\w./-])(ci(?:-interop)?\.yml) job ([a-z0-9][a-z0-9-]*)")


def _corpus() -> str:
    """The repository's own text, without the matrix itself."""
    parts = []
    for p in ["VERIFICATION_CHECKLIST.md", *(str(w.relative_to(ROOT)) for w in CI_WORKFLOWS), "docs", "tools",
              "services/webui-frontend/src", "services/pqc-tls-demo", "NOTICE", "README.md", "CHANGELOG.md"]:
        path = ROOT / p
        files = [path] if path.is_file() else [f for f in path.rglob("*") if f.is_file() and f.stat().st_size < 3_000_000]
        for f in files:
            if f.resolve() == DATA.resolve():
                continue
            parts.append(f.read_text(encoding="utf-8", errors="ignore"))
    return "\n".join(parts)


CORPUS = _corpus()


def _gitlinks() -> dict[str, str]:
    out = subprocess.run(["git", "--no-optional-locks", "-C", str(ROOT), "ls-tree", "HEAD", "submodules/"],
                         capture_output=True, text=True, check=True).stdout
    return {path: sha for _mode, _typ, sha, path in (line.split(None, 3) for line in out.splitlines())}


GITLINKS = _gitlinks()


def test_there_is_a_matrix():
    assert len(entries) >= 50, f"{len(entries)} entries"
    assert len({e["id"] for e in entries}) == len(entries), "ids repeat"


@pytest.mark.parametrize("e", entries, ids=lambda e: e["id"])
def test_each_row_is_held_to_the_repository(e):
    assert e["lab"] in LABS and e["direction"] in DIRECTIONS
    missing = [r for r in e["checklist_rows"] if r not in ROW_IDS]
    assert e["checklist_rows"] and not missing, f"checklist rows not found: {missing}"
    assert e["ci_job"] in JOB_STEPS, f"{e['ci_job']} is not a CI job"
    assert e["ci_job"] in {s["job"] for s in e["ci_steps"]}, "the CI job has no step listed"
    for s in e["ci_steps"]:
        assert s["step"] in JOB_STEPS.get(s["job"], set()), f"no step {s['step']!r} in {s['job']}"
    text = json.dumps(e, ensure_ascii=False)
    for workflow, job in WORKFLOW_JOB.findall(text):
        assert job in JOB_STEPS, f"{workflow} job {job}: no such CI job"
        assert ci_workflow_of(job).name == workflow, f"{workflow} job {job}: the job is in {ci_workflow_of(job).name}"
    for ref in set(REF.findall(text)):
        assert ref in CORPUS, f"{ref} is not named elsewhere in the repository"
    for row in re.findall(r"rows? (\d+\.\d+[a-z]\.\d+)", text):
        assert row in ROW_IDS, f"the text cites row {row}, which does not exist"
    for sha in re.findall(r"\b[0-9a-f]{40}\b", e["version"] + " " + e.get("version_source", "")):
        assert sha in CORPUS or sha in GITLINKS.values(), f"commit {sha} is neither in the repository nor a gitlink"
    for sub in re.findall(r"submodules/([\w.-]+)", e.get("version_source", "")):
        shas = re.findall(r"\b[0-9a-f]{40}\b", e["version"])
        if shas and f"submodules/{sub}" in GITLINKS:
            assert GITLINKS[f"submodules/{sub}"] in shas, f"submodules/{sub} is at {GITLINKS[f'submodules/{sub}']}, the row says {shas}"
    assert not re.search(r"\b(?<!\d\.)\d{1,3}(\.\d{1,3}){3}\b(?!\.\d)", text), "an IPv4-shaped string"
    assert not re.search(r"\b(validated|certified|compliant|approved)\b", text, re.I), "a word the labs do not use of themselves"


def test_the_cbom_count_is_the_one_the_ci_step_requires():
    """The CycloneDX CLI's row gives a number of CBOMs, and so does the step it names (`test "$n" -eq N`).

    The row said 48 after the step had gone to 51 (2026-12-13): the count is in the row's prose, which the
    checks above do not read as a number.
    """
    row = next(e for e in entries if e["id"] == "cbom-cyclonedx-cli")
    step = next(s for s in JOBS["frontend"]["steps"] if s.get("name") == row["ci_steps"][0]["step"])
    required = re.findall(r'test "\$n" -eq (\d+)', step["run"])
    assert len(required) == 1, required
    said = set(re.findall(r"(\d+) CBOMs", json.dumps(row)))
    assert said == set(required), f"the row says {sorted(said)} CBOMs, the step requires {required[0]}"
