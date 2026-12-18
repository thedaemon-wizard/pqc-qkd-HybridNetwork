"""A browser gate reaches only the browser it started.

A fixed --remote-debugging-port can reach another browser already listening on that port, another
session's or one left over, and drive it instead: the gate then measures, and changes, a page it did
not open. The gates use --remote-debugging-pipe, or port 0 and the port Chrome writes to
DevToolsActivePort in the gate's own profile.
"""
from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
SUFFIXES = {".py", ".mjs", ".js", ".sh", ".ts"}


def test_no_browser_script_names_a_fixed_debugging_port() -> None:
    found = []
    for path in sorted((ROOT / "scripts").iterdir()):
        if path.suffix not in SUFFIXES:
            continue
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            for match in re.finditer(r"remote-debugging-port=(\$\{[^}]*\}|\S+)", line):
                if match.group(1).strip("\"'`,)") != "0":
                    found.append(f"{path.name}:{number}: {line.strip()}")
    assert not found, found


def test_the_layout_sweep_reads_its_port_from_its_own_profile() -> None:
    text = (ROOT / "scripts" / "webui_layout_sweep.mjs").read_text()
    assert '"--remote-debugging-port=0"' in text
    assert 'join(profile, "DevToolsActivePort")' in text
