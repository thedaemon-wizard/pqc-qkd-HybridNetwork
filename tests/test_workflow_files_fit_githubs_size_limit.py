"""Every workflow file is small enough for GitHub to start a run from it.

GitHub's limits for Actions (https://docs.github.com/en/actions/reference/limits,
section "Workflow file size") say that each workflow file in .github/workflows
must be 500 KB or smaller to trigger a run. A file over it fails without
running a job: on 2026-12-19 a push made .github/workflows/ci.yml 524,002
bytes, and GitHub created a run with no jobs ("This run likely failed because
of a workflow file issue") while actionlint found nothing wrong with the file.

CI's jobs are now split over ci.yml and ci-interop.yml. This holds every
workflow file below 500,000 bytes, the smaller reading of "500 KB", so the
next job added to either file fails here, in the python job, rather than as
an empty run. It also holds the two CI workflows to the same triggers and
permissions, so that a pull request runs both, and to concurrency groups of
their own, so that neither cancels the other's run.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from conftest import CI_WORKFLOWS, ci_jobs

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
LIMIT = 500_000


def test_there_are_workflow_files():
    # A floor, so a moved directory cannot turn the next test into a loop over nothing.
    assert {p.name for p in WORKFLOWS} >= {p.name for p in CI_WORKFLOWS}


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_the_workflow_file_is_below_githubs_limit(path):
    size = path.stat().st_size
    assert size < LIMIT, (
        f"{path.name} is {size:,} bytes; GitHub does not start a run for a workflow file over 500 KB. "
        "Move whole jobs to the other CI workflow file (tests/conftest.py's CI_WORKFLOWS lists them).")


def test_the_ci_workflows_run_on_the_same_events_and_do_not_cancel_each_other():
    yaml = pytest.importorskip(
        "yaml",
        reason="pyyaml absent; it ships in services/bb84-kme/requirements.txt, "
               "which the CI python job installs, so this runs there",
    )
    docs = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in CI_WORKFLOWS]
    # PyYAML reads the key `on` as True.
    assert all(d[True] == docs[0][True] for d in docs), "the CI workflows have different triggers"
    assert all(d["permissions"] == docs[0]["permissions"] for d in docs), "the CI workflows have different permissions"
    assert len({d["name"] for d in docs}) == len(docs), "two CI workflows have one name"
    groups = [d["concurrency"]["group"] for d in docs]
    assert len(set(groups)) == len(groups), f"the CI workflows share a concurrency group: {groups}"
    assert all(d["concurrency"]["cancel-in-progress"] is True for d in docs)
    assert ci_jobs(), "no CI jobs"  # and no job id is in two files: ci_jobs() raises on one
