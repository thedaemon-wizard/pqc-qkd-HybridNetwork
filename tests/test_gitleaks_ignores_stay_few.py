"""`.gitleaksignore` excuses single findings, each argued for, and only in RFC vectors.

gitleaks (CI's `secrets` job) reads the git history. A finding it reports in a
published RFC test vector -- random-looking base64 that happens to have the shape
of some vendor's token -- is not a secret, but excusing it must not become a way
to stop scanning a file. So every entry has to be a full commit fingerprint
(`commit:file:rule:line`, which gitleaks matches to that one finding only), must
point into the RFC test vectors that NOTICE lists, must have a comment above it,
and there may be only a few.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IGNORE = ROOT / ".gitleaksignore"
VECTORS = "services/webui-frontend/src/lib/pki/vectors/"
FINGERPRINT = re.compile(r"^(?P<commit>[0-9a-f]{40}):(?P<file>[^:]+):(?P<rule>[a-z0-9-]+):(?P<line>\d+)$")


def _entries() -> list[tuple[int, str]]:
    return [(n, line.strip()) for n, line in enumerate(IGNORE.read_text(encoding="utf-8").splitlines(), 1)
            if line.strip() and not line.strip().startswith("#")]


def test_every_entry_is_one_finding_in_an_rfc_vector():
    entries = _entries()
    assert entries, "the file excuses nothing; delete it rather than leave it empty"
    for n, entry in entries:
        m = FINGERPRINT.match(entry)
        assert m, (f".gitleaksignore:{n} is not a full commit fingerprint (commit:file:rule:line); "
                   "a shorter entry excuses the finding in every commit")
        assert m["file"].startswith(VECTORS), (
            f".gitleaksignore:{n} excuses a finding in {m['file']}, which is not an RFC test vector")
        assert m["file"] in (ROOT / "NOTICE").read_text(encoding="utf-8"), (
            f"{m['file']} is not listed in NOTICE as copied from an RFC")


def test_every_entry_is_argued_for():
    lines = IGNORE.read_text(encoding="utf-8").splitlines()
    for n, _ in _entries():
        above = lines[n - 2].strip() if n >= 2 else ""
        assert above.startswith("#") or FINGERPRINT.match(above), (
            f".gitleaksignore:{n} has no comment above it saying why it is not a secret")


def test_there_are_few():
    assert len(_entries()) <= 5, "more than five excused findings: look for a pattern, not more entries"
