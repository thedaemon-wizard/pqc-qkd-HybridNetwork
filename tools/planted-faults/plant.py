#!/usr/bin/env python3
"""Does a test fail when the code is wrong? Puts each fault of faults.json into the code, one at a time, and runs the tests that should see it.

    python3 -I tools/planted-faults/plant.py            # in a checkout without changes: each file is put back after its fault
    python3 -I tools/planted-faults/plant.py --list     # only whether every line that a fault replaces is still there, once

A fault that no test sees makes it fail, and so does a test that fails without any fault. Needs the packages of both test suites: run it with the
interpreter that has pytest (VERIFICATION_CHECKLIST.md, row 5.5).
"""
from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FAULTS = json.loads((Path(__file__).parent / "faults.json").read_text(encoding="utf-8"))


def misplaced() -> list[str]:
    """The faults whose line is not in its file exactly once."""
    return [f"{x['file']}: {(ROOT / x['file']).read_text(encoding='utf-8').count(x['find'])} times {x['find']!r}" for x in FAULTS if (ROOT / x["file"]).read_text(encoding="utf-8").count(x["find"]) != 1]


def fails(tests: list[str]) -> bool:
    what, *files = tests
    command, where = (["npx", "vitest", "run", *files], ROOT / "services/webui-frontend") if what == "vitest" else ([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *files], ROOT)
    # no bytecode: a fault of the same length in the same second would meet the compiled file of the code before it
    r = subprocess.run(command, cwd=where, capture_output=True, text=True, timeout=600, env=os.environ | {"NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1"})
    # 1 is a failed test for both, and for vitest also a file that cannot be read, which is no answer
    if r.returncode not in (0, 1) or (r.returncode and what == "vitest" and not re.search(r"^ *Tests +\d+ failed", r.stdout, re.M)):
        raise SystemExit(f"{' '.join(command)} ended with {r.returncode}\n{(r.stdout + r.stderr)[-1500:]}")
    return bool(r.returncode)


def main() -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # so that the file is put back then too
    if bad := misplaced():
        print("\n".join(bad))
        return 1
    if "--list" in sys.argv:
        print(f"{len(FAULTS)} faults, each in its place")
        return 0
    bad = [f"fails without a fault: {' '.join(t)}" for t in sorted({tuple(x["tests"]) for x in FAULTS}) if fails(list(t))]
    for n, x in enumerate(FAULTS, 1):
        file = ROOT / x["file"]
        whole = file.read_bytes()
        try:
            file.write_text(whole.decode().replace(x["find"], x["put"]), encoding="utf-8")
            seen = fails(x["tests"])
        finally:
            file.write_bytes(whole)
        print(f"{n}/{len(FAULTS)} {'seen' if seen else 'NOT SEEN'}: {x['file']}: {x['find'].strip()[:70]}", flush=True)
        bad += [] if seen else [f"no test sees it: {x['file']}: {x['find'].strip()}"]
    print("\n".join(bad) or f"all {len(FAULTS)} faults were seen")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
