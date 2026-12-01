"""Count page loads by route from the public site's filtered access log.

deploy/Caddyfile writes an access log for the public site with the client's address and port, every request
header, the TLS details, the user ID and the response headers deleted before a line is written
(deploy/README.md, "Counting page loads by route"). This reads those JSON lines from the files given, or from
stdin, and prints one line per route: the route and how many GET requests for it were answered 200 or 304
within the window.

A route is a path with no file extension outside /assets/ and /api/: the pages of the single-page app. So a
count is a page load that arrived at that route. Moving between tabs inside the page does not reach the server,
and nothing tells two loads by the same person, or a crawler, apart: these are loads, not visitors.

Only counts are printed. A line that still carries a client address, a header or TLS details -- a log written
without the filter -- stops the script with exit status 2 rather than being counted.

Usage: python3 -I count_route_visits.py [--since-days 7] [--now EPOCH] [FILE ...]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import PurePosixPath

# What the filter in deploy/Caddyfile deletes; any of them in a line means the filter was not applied.
FORBIDDEN_REQUEST_FIELDS = ("remote_ip", "remote_port", "client_ip", "headers", "tls")
FORBIDDEN_TOP_FIELDS = ("user_id", "resp_headers")
COUNTED_STATUS = (200, 304)


def route_of(uri: str) -> str | None:
    """The route a request's URI names, or None for an asset, an API call or a file."""
    path = uri.split("?", 1)[0].split("#", 1)[0] or "/"
    if path.startswith(("/assets/", "/api/")) or path in ("/assets", "/api"):
        return None
    if PurePosixPath(path).suffix:
        return None
    return path.rstrip("/") or "/"


def count(lines, since: float) -> Counter:
    counts: Counter = Counter()
    for n, line in enumerate(lines, 1):
        line = line.strip()
        if not line:
            continue
        entry = json.loads(line)
        request = entry.get("request", {})
        leaked = [f for f in FORBIDDEN_REQUEST_FIELDS if f in request] + [f for f in FORBIDDEN_TOP_FIELDS if f in entry]
        if leaked:
            print(f"line {n} carries {', '.join(leaked)}: the log was written without the filter; nothing counted",
                  file=sys.stderr)
            sys.exit(2)
        if entry.get("ts", 0) < since or request.get("method") != "GET" or entry.get("status") not in COUNTED_STATUS:
            continue
        route = route_of(request.get("uri", ""))
        if route is not None:
            counts[route] += 1
    return counts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--since-days", type=float, default=7.0)
    ap.add_argument("--now", type=float, default=None, help="the window's end, as a Unix time (for tests)")
    ap.add_argument("files", nargs="*")
    args = ap.parse_args(argv)
    now = time.time() if args.now is None else args.now
    since = now - args.since_days * 86400
    if args.files:
        lines = (line for name in args.files for line in open(name, encoding="utf-8"))
    else:
        lines = sys.stdin
    counts = count(lines, since)
    for route, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"{route}\t{n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
