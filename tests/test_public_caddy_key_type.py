"""Every certificate the public Caddy obtains gets an ECDSA P-384 key (deploy/Caddyfile, checklist row 4.8.28).

The key type is a global option, so it covers the testbed's site and any site a host imports from
/etc/caddy/conf.d. Chrome intends to stop trusting CA keys on ECDSA P-256 from 2027-03-15 and strongly
encourages site operators to move their own server keys off P-256 too (Chrome Security Team, 2026-12-03).
A per-site `tls` block would also set it, but would fail the plain-HTTP ":80" smoke test this file must
keep passing; so no site block carries one.
"""
from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LINES = (REPO / "deploy/Caddyfile").read_text().splitlines()


def _directives(lines: list[str]) -> list[str]:
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


def _global_block() -> list[str]:
    start = LINES.index("{")
    end = LINES.index("}", start)
    return _directives(LINES[start + 1:end])


def test_the_global_options_set_a_p384_key_and_keep_the_contact():
    block = _global_block()
    assert "key_type p384" in block
    assert any(d.startswith("email ") for d in block)


def test_the_global_options_come_first_and_before_the_imported_sites():
    first = _directives(LINES)[0]
    assert first == "{", "Caddy requires the global options block to be the first thing in the file"
    assert LINES.index("{") < next(i for i, ln in enumerate(LINES) if ln.startswith("import "))


def test_no_site_block_sets_its_own_tls_or_key_type():
    body = _directives(LINES[LINES.index("}", LINES.index("{")) + 1:])
    assert not any(d.startswith("tls") or d.startswith("key_type") for d in body)
