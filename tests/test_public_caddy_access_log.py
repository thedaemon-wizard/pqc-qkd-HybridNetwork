"""The public site's access log in deploy/Caddyfile holds no visitor data.

The site writes an access log so that page loads can be counted by route (deploy/README.md, "Counting page loads
by route"). Its filter must delete the client's address and port, every request header (the User-Agent and
cookies included), the TLS details, the user ID and the response headers before a line is written -- checked
with Caddy itself on 2026-12-01: a line then keeps only the time, method, host, path, status, size and duration.
The log goes to a file in the caddy-data volume, rolled at 10 MiB with two kept, and never to stdout or stderr,
where `docker logs caddy` would carry it. Requests that carry the probe mark (X-Pqcqkd-Probe) are not logged:
the browser gates send it, so that their own loads of every route are not counted as page loads.
"""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CADDYFILE = (REPO / "deploy" / "Caddyfile").read_text(encoding="utf-8")
DELETED = ("request>remote_ip", "request>remote_port", "request>client_ip", "request>headers", "request>tls",
           "user_id", "resp_headers")


def _block(text: str, opener: str) -> str:
    """The braces-balanced block that starts at `opener`."""
    start = text.index(opener)
    depth = 0
    # The brace that opens the block is the opener's last character ("{$PUBLIC_HOST} {" has braces of its own).
    for i in range(start + len(opener) - 1, len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return text[start:i + 1]
    raise AssertionError(f"unbalanced block after {opener!r}")


def _code(text: str) -> str:
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


SITE = _block(_code(CADDYFILE), "{$PUBLIC_HOST} {")


def test_the_public_site_has_one_access_log():
    assert len(re.findall(r"^\s*log\b", SITE, re.M)) == 1
    assert len(re.findall(r"^\s*log\b", _code(CADDYFILE), re.M)) == 1, "no log outside the public site"


def test_its_filter_deletes_every_field_that_could_name_a_visitor():
    log = _block(SITE, "log access {")
    flt = _block(log, "format filter {")
    for field in DELETED:
        assert re.search(rf"^\s*{re.escape(field)}\s+delete\s*$", flt, re.M), field


def test_it_goes_to_a_rolled_file_in_the_volume_never_to_stdout():
    log = _block(SITE, "log access {")
    assert re.search(r"output file /data/access/pqcqkd\.log \{", log)
    assert re.search(r"^\s*roll_size 10MiB\s*$", log, re.M) and re.search(r"^\s*roll_keep 2\s*$", log, re.M)
    assert not re.search(r"output\s+(stdout|stderr|net)\b", log)


def test_probe_marked_requests_are_not_logged():
    assert re.search(r"^\s*@probe header X-Pqcqkd-Probe \*\s*$", SITE, re.M)
    assert re.search(r"^\s*log_skip @probe\s*$", SITE, re.M)


def test_every_browser_gate_sends_the_probe_mark():
    for gate in ("scripts/spa_tabs_smoke.py", "scripts/protocol_lab_smoke.py", "scripts/webui_layout_sweep.mjs"):
        text = (REPO / gate).read_text(encoding="utf-8")
        assert "Network.setExtraHTTPHeaders" in text and '"X-Pqcqkd-Probe": "gate"' in text, gate
