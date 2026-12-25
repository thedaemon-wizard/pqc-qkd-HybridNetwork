#!/usr/bin/env python3
"""Is there a newer revision, or an RFC, of an Internet-Draft the pages follow, or a newer CRYPTREC Ciphers List?

    python3 scripts/check_followed_drafts.py

The drafts are those services/webui-frontend/src/lib/pki/drafts.ts names. Each one's status is read from the IETF
Datatracker, one request a draft, and printed with the time it was read; exit 1 if one has moved on. The workflow
"Followed drafts" runs this once a week, apart from the CI of a change: the page itself asks no other site, and
the expiry gate (checklist row 7.29) alone could leave a new revision unseen for up to 185 days.

The list is the one services/webui-frontend/src/lib/pki/cryptrecTable2.json holds a table of. CRYPTREC's page of it names
the current document number and date; another number or date than the page's exits 1 too. If that page cannot be
reached, the run says so, in a warning, and that alone does not fail it: nothing is then known of the list.
"""
from __future__ import annotations

import datetime as dt
import http.client
import json
import re
import sys
import urllib.request
from pathlib import Path

PKI = Path(__file__).resolve().parents[1] / "services" / "webui-frontend" / "src" / "lib" / "pki"
DRAFTS = PKI / "drafts.ts"
CRYPTREC = PKI / "cryptrecTable2.json"
CRYPTREC_LIST = "https://www.cryptrec.go.jp/list.html"
# That page, in Japanese, gives on one line the date, as the year, the year of the era, the month and the day, each number
# followed by its unit, and on the next the document number.
NAMED = re.compile(r"(\d{4})[^\d<]+\d+[^\d<]+(\d+)[^\d<](\d+)[^\d<]<br />\s*[^\s<]+\s+(CRYPTREC LS-0001-\w+)")


def followed(text: str) -> list[tuple[str, str]]:
    return re.findall(r'"(draft-[a-z0-9-]+)-(\d\d)"', text)


def news(revision: str, doc: dict) -> str:
    """What changed since `revision`, or "" when nothing did."""
    if doc["state"] == "RFC":
        return f"published as {doc['rev_history'][-1]['rev'].upper()}"
    if doc["rev"] != revision:
        return f"now at revision {doc['rev']}, of {doc['rev_history'][-1]['published'][:10]}"
    return "" if doc["state"] == "Active" else f"its state is {doc['state']}"


def cryptrec_news(html: str, ours: dict) -> str:
    """What CRYPTREC's page of its list says that differs from `ours`, or "" when nothing does."""
    named = NAMED.search(html)
    if not named:
        return f"{CRYPTREC_LIST} no longer gives a date and a document number where this script reads them: look at it"
    date = "{}-{:0>2}-{:0>2}".format(*named.groups())
    return "" if (named[4], date) == (ours["document"], ours["date"]) else f"the list is now {named[4]}, of {date}"


def check_cryptrec() -> bool:
    """Print whether the list has changed; True if it has. Not reaching the site is not a change."""
    ours = json.loads(CRYPTREC.read_text(encoding="utf-8"))
    try:
        with urllib.request.urlopen(CRYPTREC_LIST, timeout=30) as r:
            html = r.read().decode("utf-8", errors="replace")
    except (OSError, http.client.HTTPException) as e:
        print(f"::warning::{CRYPTREC_LIST} could not be read ({e}): not known whether {ours['document']} is still the current list")
        return False
    change = cryptrec_news(html, ours)
    print(f"{'CHANGED' if change else 'same   '} {ours['document']}, of {ours['date']}{': ' + change if change else ''}")
    return bool(change)


def main() -> int:
    moved = 0
    for name, revision in followed(DRAFTS.read_text(encoding="utf-8")):
        with urllib.request.urlopen(f"https://datatracker.ietf.org/doc/{name}/doc.json", timeout=30) as r:
            doc = json.load(r)
        change = news(revision, doc)
        moved += bool(change)
        print(f"{'CHANGED' if change else 'same   '} {name}-{revision}: {change or doc['iesg_state']}")
    moved += check_cryptrec()
    print(f"asked datatracker.ietf.org and www.cryptrec.go.jp at {dt.datetime.now(dt.UTC):%Y-%m-%d %H:%M} UTC")
    return 1 if moved else 0


if __name__ == "__main__":
    sys.exit(main())
