"""arnika's NOTICE travels with what this repository builds from arnika.

arnika added a NOTICE file on 2026-12-05 (upstream f42318c), and v2.0.0, the
pin since 2026-12-11, carries it. Apache-2.0 section 4(d) asks that a
redistribution include a readable copy of the attribution notices in it, and
section 4(a) a copy of the licence. NOTICE here still named only the 2024-2025
copyright for two weeks, and the two images that carry the arnika binary
carried neither file. These tests fail if the pinned NOTICE changes and NOTICE
here is not brought along, or if an image stops copying the two files.
"""
from __future__ import annotations

from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
UPSTREAM = REPO / "submodules" / "arnika" / "NOTICE"
IMAGES = ("nodes/alice/Dockerfile", "nodes/strongswan/Dockerfile")
COPY = "COPY submodules/arnika/LICENSE submodules/arnika/NOTICE /usr/share/licenses/arnika/"


@pytest.fixture(scope="module")
def upstream_lines() -> list[str]:
    if not UPSTREAM.is_file():
        pytest.fail("submodules/arnika is not checked out; CI checks it out for this test")
    return [line.strip() for line in UPSTREAM.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_notice_reproduces_every_line_of_arnikas_notice(upstream_lines):
    ours = {line.strip() for line in (REPO / "NOTICE").read_text(encoding="utf-8").splitlines()}
    missing = [line for line in upstream_lines if line not in ours]
    assert not missing, f"NOTICE lacks these lines of arnika's NOTICE: {missing}"


@pytest.mark.parametrize("dockerfile", IMAGES)
def test_the_image_with_the_arnika_binary_carries_its_licence_and_notice(dockerfile):
    text = (REPO / dockerfile).read_text(encoding="utf-8")
    assert "/usr/local/bin/arnika" in text
    assert COPY in text, f"{dockerfile} ships arnika without its LICENSE and NOTICE"
