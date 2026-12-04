"""
The two Internet-Drafts that /ca's Merkle Tree Certificates section follows expire on the day
services/webui-frontend/src/lib/pki/drafts.ts names as DRAFTS_EXPIRE (VERIFICATION_CHECKLIST row 7.29): both headers
read "Expires: 5 June 2027". An Internet-Draft is valid for six months at most, so by that day a newer revision may
have been published, or the draft may have become an RFC or been dropped. From that day on this test fails, and keeps
failing until someone has looked: the newer revisions are taken up as row 7.28 describes (the names in drafts.ts and
every file that names them), and DRAFTS_EXPIRE is moved to the day the new revisions expire.
"""

import datetime as dt
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DRAFTS = ROOT / "services" / "webui-frontend" / "src" / "lib" / "pki" / "drafts.ts"
MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
          "November", "December"]


def _text() -> str:
    return DRAFTS.read_text(encoding="utf-8")


def expiry() -> dt.date:
    m = re.search(r'export const DRAFTS_EXPIRE = "(\d{4})-(\d{2})-(\d{2})";', _text())
    assert m, "drafts.ts does not declare DRAFTS_EXPIRE as a YYYY-MM-DD date"
    return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))


def published() -> dt.date:
    m = re.search(r'export const DRAFTS_DATE = "(\d{1,2}) (\w+) (\d{4})";', _text())
    assert m, "drafts.ts does not declare DRAFTS_DATE as a day, a month and a year"
    return dt.date(int(m.group(3)), MONTHS.index(m.group(2)) + 1, int(m.group(1)))


def followed() -> list[str]:
    return re.findall(r'export const (?:MTC|TAI)_DRAFT = "([a-z0-9-]+)";', _text())


def expired(today: dt.date, expires: dt.date) -> bool:
    """The gate: an Internet-Draft has expired on the day its header names, and every day after."""
    return today >= expires


def test_drafts_ts_names_a_day_at_most_six_months_after_publication():
    # The drafts' boilerplate: "valid for a maximum of six months". These two expire 185 days after their date.
    days = (expiry() - published()).days
    assert 0 < days <= 186, f"DRAFTS_EXPIRE is {days} days after DRAFTS_DATE"


def test_the_gate_fails_on_the_day_and_after_and_not_before():
    expires = expiry()
    assert not expired(expires - dt.timedelta(days=1), expires)
    assert expired(expires, expires)
    assert expired(expires + dt.timedelta(days=1), expires)


def test_the_drafts_followed_have_not_expired():
    today = dt.datetime.now(dt.UTC).date()
    expires = expiry()
    assert not expired(today, expires), (
        f"{' and '.join(followed())}, which /ca's Merkle Tree Certificates section follows, expired on {expires}. "
        "Check the IETF datatracker for newer revisions (or an RFC), take them up as checklist row 7.28 describes, "
        "and move DRAFTS_EXPIRE in services/webui-frontend/src/lib/pki/drafts.ts to the day the new revisions expire.")
