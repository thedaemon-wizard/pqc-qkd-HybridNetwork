#!/usr/bin/env python3
"""Is there a newer revision, or an RFC, of an Internet-Draft the pages follow?

    python3 scripts/check_followed_drafts.py

The drafts are those services/webui-frontend/src/lib/pki/drafts.ts names. Each one's status is read from the IETF
Datatracker, one request a draft, and printed with the time it was read; exit 1 if one has moved on. The workflow
"Followed drafts" runs this once a week, apart from the CI of a change: the page itself asks no other site, and
the expiry gate (checklist row 7.29) alone could leave a new revision unseen for up to 185 days.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import sys
import urllib.request
from pathlib import Path

DRAFTS = Path(__file__).resolve().parents[1] / "services" / "webui-frontend" / "src" / "lib" / "pki" / "drafts.ts"


def followed(text: str) -> list[tuple[str, str]]:
    return re.findall(r'"(draft-[a-z0-9-]+)-(\d\d)"', text)


def news(revision: str, doc: dict) -> str:
    """What changed since `revision`, or "" when nothing did."""
    if doc["state"] == "RFC":
        return f"published as {doc['rev_history'][-1]['rev'].upper()}"
    if doc["rev"] != revision:
        return f"now at revision {doc['rev']}, of {doc['rev_history'][-1]['published'][:10]}"
    return "" if doc["state"] == "Active" else f"its state is {doc['state']}"


def main() -> int:
    moved = 0
    for name, revision in followed(DRAFTS.read_text(encoding="utf-8")):
        with urllib.request.urlopen(f"https://datatracker.ietf.org/doc/{name}/doc.json", timeout=30) as r:
            doc = json.load(r)
        change = news(revision, doc)
        moved += bool(change)
        print(f"{'CHANGED' if change else 'same   '} {name}-{revision}: {change or doc['iesg_state']}")
    print(f"read from datatracker.ietf.org at {dt.datetime.now(dt.UTC):%Y-%m-%d %H:%M} UTC")
    return 1 if moved else 0


if __name__ == "__main__":
    sys.exit(main())
