"""A CI step that pipes pytest into another command reports that command's status.

The live-stack job's physics step ran `python -m pytest ... 2>&1 | tee /tmp/out`
inside `sh -c`, then grepped the output for skips. Without pipefail a pipeline's
status is its last command's, so it was tee's: a failing assertion passed the
step whenever nothing skipped, and only a skip could fail it. The contract step
of the same job had the opposite gap -- no pipe, but no skip check either -- so
KMEs that never answered would have turned all sixteen contract tests into
skips and the step green.

Both steps now keep pytest's status (`... > out 2>&1 || rc=$?`, then
`exit "$rc"`) and fail on a skip. This file keeps the first shape out of every
workflow and pins the second on the contract step.

The vitest steps had a third shape until 2026-12-25: `[ "$rc" -eq 0 ] && sed ...
| grep -q "Tests +8 passed"` before the step's last line. `bash -e` does not stop
at a command of an `&&` list other than its last, so a failed comparison, rc not
0, went on to the lines after it, and twelve steps could end green. Each check
is now a line of its own.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from conftest import ci_jobs

yaml = pytest.importorskip(
    "yaml",
    reason="pyyaml absent; it ships in services/bb84-kme/requirements.txt, "
           "which the CI python job installs, so this runs there",
)

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))

# pytest, then a single `|` later on the same logical line. `||` is not a pipe.
_PIPED_PYTEST = re.compile(r"\bpytest\b.*?(?<!\|)\|(?!\|)")
_SKIP_CHECK = re.compile(r'grep -qE "\^SKIPPED\|\[0-9\]\+ skipped"')


def _logical_lines(run: str) -> list[str]:
    """`run:` text with backslash continuations joined and comment lines dropped."""
    joined = re.sub(r"\\\n\s*", " ", run)
    return [line for line in joined.splitlines() if not line.lstrip().startswith("#")]


def _steps():
    for wf in WORKFLOWS:
        jobs = yaml.safe_load(wf.read_text(encoding="utf-8")).get("jobs") or {}
        for job_name, job in jobs.items():
            for step in job.get("steps") or []:
                if isinstance(step, dict) and isinstance(step.get("run"), str):
                    yield wf.name, job_name, step


def test_there_are_steps_that_run_pytest():
    # Without this floor the next test passes on a parser that finds nothing.
    running = [s for _, _, s in _steps() if "pytest" in s["run"]]
    assert len(running) >= 4, f"only {len(running)} steps run pytest"


def test_no_step_pipes_pytest_away_from_its_status():
    offenders = []
    for wf, job, step in _steps():
        if "pipefail" in step["run"]:
            continue
        for line in _logical_lines(step["run"]):
            if _PIPED_PYTEST.search(line):
                offenders.append(f"{wf} {job} / {step.get('name', '?')}: {line.strip()[:100]}")
    assert not offenders, (
        "these steps pipe pytest into another command, so the step reports that "
        "command's status, not pytest's:\n  " + "\n  ".join(offenders))


@pytest.mark.parametrize("line, hit", [
    ("cd /repo && python -m pytest tests/a.py -v -p no:cacheprovider 2>&1 | tee /tmp/out", True),
    ("pytest tests/test_x.py -v | tail -n 20", True),
    ("pytest tests/a.py tests/b.py -v -rs > /tmp/contract.out 2>&1 || rc=$?", False),
    ("pip install --quiet --no-cache-dir pytest pytest-asyncio || exit 1", False),
    ("pip install pytest pytest-asyncio numpy pyyaml", False),
])
def test_the_pipe_pattern_matches_what_it_promises(line, hit):
    assert bool(_PIPED_PYTEST.search(line)) is hit


# A line that is a condition, then `&&`: when the condition fails, `bash -e` goes on to the next line. `||` answers it.
_CONDITION_AND = re.compile(r"(\[ .*? \]|test [^&|]*?) && ")


def _unanswered(run: str) -> list[str]:
    """The step's own lines, but its last, of that shape: not a branch's or a loop's, which are indented."""
    lines = [line for line in _logical_lines(run) if line.strip()]
    return [line for line in lines[:-1] if _CONDITION_AND.match(line) and "||" not in line]


def test_no_step_goes_on_after_a_condition_that_failed():
    offenders = [f"{wf} {job} / {step.get('name', '?')}: {line[:100]}"
                 for wf, job, step in _steps() for line in _unanswered(step["run"])]
    assert not offenders, (
        "bash -e does not stop at these conditions; give each a line of its own:\n  " + "\n  ".join(offenders))


@pytest.mark.parametrize("run, hits", [
    ('[ "$rc" -eq 0 ] && grep -q "8 passed" out.txt\necho next', 1),
    ('test -n "$a" && test -n "$b"\ncurl x', 1),
    ('[ "$rc" -eq 0 ] && grep -q "8 passed" out.txt', 0),
    ('[ "$rc" -eq 0 ]\ngrep -q "8 passed" out.txt\necho next', 0),
    ('for i in 1 2; do\n  [ "$a" = healthy ] && exit 0\ndone', 0),
    ('[ -f x ] && cat x || true\necho next', 0),
])
def test_the_condition_pattern_matches_what_it_promises(run, hits):
    assert len(_unanswered(run)) == hits


def test_the_contract_step_fails_when_its_tests_skip():
    jobs = ci_jobs()
    steps = [s for s in jobs["live-stack"]["steps"]
             if isinstance(s, dict) and "test_etsi014_contract.py" in s.get("run", "")]
    assert len(steps) == 1, f"{len(steps)} live-stack steps run the 014 contract"
    run = steps[0]["run"]
    assert _SKIP_CHECK.search(run), "the contract step no longer fails on a skip"
    assert 'exit "$rc"' in run, "the contract step no longer exits with pytest's status"
