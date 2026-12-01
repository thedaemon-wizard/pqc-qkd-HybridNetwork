"""scripts/count_route_visits.py counts page loads by route, and refuses a log that was not filtered.

The public site's access log (deploy/Caddyfile) keeps only the time, method, host, path, status, size and
duration of each request. The counter keeps only how many GET requests for each route of the single-page app
were answered 200 or 304 within the window, and stops on any line that still carries a client address, a header
or TLS details.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "count_route_visits.py"
NOW = 1_800_000_000.0


def line(uri: str, status: int = 200, method: str = "GET", age_days: float = 1.0, **extra) -> str:
    entry = {"level": "info", "ts": NOW - age_days * 86400, "logger": "http.log.access.access", "msg": "handled request",
             "request": {"proto": "HTTP/2.0", "method": method, "host": "demo.example.test", "uri": uri},
             "bytes_read": 0, "duration": 0.01, "size": 1234, "status": status}
    for key, value in extra.items():
        if key.startswith("request_"):
            entry["request"][key[len("request_"):]] = value
        else:
            entry[key] = value
    return json.dumps(entry)


def run(lines: list[str], *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", str(SCRIPT), "--now", str(NOW), *args], input="\n".join(lines) + "\n",
                          capture_output=True, text=True)


def test_counts_page_loads_by_route_only():
    lines = [
        line("/"), line("/pki"), line("/pki"), line("/tls?group=x25519"), line("/ca/"),
        line("/assets/index-abc.js"), line("/api/health"), line("/favicon.ico"),   # not pages
        line("/pki", status=404), line("/pki", method="HEAD"), line("/pki", method="POST"),   # not a load
        line("/tls", status=304),                                                  # counted, as a load
        line("/pki", age_days=8),                                                  # outside the window
    ]
    r = run(lines)
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines() == ["/pki\t2", "/tls\t2", "/\t1", "/ca\t1"]


def test_prints_counts_only():
    r = run([line("/pki"), line("/ca")])
    for out_line in r.stdout.splitlines():
        route, n = out_line.split("\t")
        assert route.startswith("/") and n.isdigit()


def test_refuses_a_line_that_was_not_filtered():
    for leaked in ({"request_remote_ip": "an-address-placeholder"}, {"request_client_ip": "an-address-placeholder"},
                   {"request_headers": {"User-Agent": ["x"]}}, {"request_tls": {"version": 772}},
                   {"resp_headers": {"Server": ["x"]}}, {"user_id": ""}, {"request_remote_port": "443"}):
        r = run([line("/pki"), line("/ca", **leaked)])
        assert r.returncode == 2, leaked
        assert r.stdout == "", "nothing is counted when one line was not filtered"
        assert "an-address-placeholder" not in r.stderr, "the refusal does not repeat what it refused"


def test_the_window():
    r = run([line("/pki", age_days=2), line("/pki", age_days=6.9), line("/pki", age_days=7.1)], "--since-days", "7")
    assert r.stdout.splitlines() == ["/pki\t2"]
