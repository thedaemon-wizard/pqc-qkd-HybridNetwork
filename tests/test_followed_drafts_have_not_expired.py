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


def ldp_dates() -> tuple[str, dt.date, dt.date]:
    """The Landmark Distribution Point draft /ca models (mtcLdp.ts): its name, date and expiry, from drafts.ts."""
    t = _text()
    name = re.search(r'export const LDP_DRAFT = "([a-z0-9-]+)";', t)
    date = re.search(r'export const LDP_DRAFT_DATE = "(\d{1,2}) (\w+) (\d{4})";', t)
    exp = re.search(r'export const LDP_DRAFT_EXPIRE = "(\d{4})-(\d{2})-(\d{2})";', t)
    assert name and date and exp, "drafts.ts does not declare LDP_DRAFT, LDP_DRAFT_DATE and LDP_DRAFT_EXPIRE"
    return (name.group(1), dt.date(int(date.group(3)), MONTHS.index(date.group(2)) + 1, int(date.group(1))),
            dt.date(int(exp.group(1)), int(exp.group(2)), int(exp.group(3))))


def test_the_ldp_draft_expires_at_most_six_months_after_its_date_and_has_not_yet():
    name, published_on, expires = ldp_dates()
    assert 0 < (expires - published_on).days <= 186, f"LDP_DRAFT_EXPIRE is {(expires - published_on).days} days after LDP_DRAFT_DATE"
    today = dt.datetime.now(dt.UTC).date()
    assert not expired(today, expires), (
        f"{name}, which /ca's Landmark Distribution Point section follows, expired on {expires}. Check the IETF "
        "datatracker for a newer revision, take it up as checklist row 7.28 describes, and move LDP_DRAFT_DATE and "
        "LDP_DRAFT_EXPIRE in services/webui-frontend/src/lib/pki/drafts.ts.")
