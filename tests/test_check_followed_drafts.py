"""scripts/check_followed_drafts.py finds every draft the pages follow and says what moved, and whether CRYPTREC's page
names another list than the one /ca has a table of (checklist row 7.31)."""
import importlib.util
import io
import json
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("check_followed_drafts", ROOT / "scripts" / "check_followed_drafts.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def doc(rev, state="Active", last=None):
    return {"rev": rev, "state": state, "rev_history": [{"rev": last or rev, "published": "2026-12-09T21:28:04+00:00"}]}


def test_it_reads_every_draft_constant():
    text = check.DRAFTS.read_text(encoding="utf-8")
    assert len(check.followed(text)) == text.count("_DRAFT = ") >= 4


def test_what_counts_as_news():
    assert check.news("03", doc("03")) == ""
    assert check.news("03", doc("04")) == "now at revision 04, of 2026-12-09"
    assert check.news("13", doc("13", "RFC", "rfc9881")) == "published as RFC9881"
    assert check.news("03", doc("03", "Expired")) == "its state is Expired"


LIST = json.loads(check.CRYPTREC.read_text(encoding="utf-8"))
# The two lines of https://www.cryptrec.go.jp/list.html the check reads, as they stood on 25 December 2026, with Latin
# letters for the Japanese ones.
SITE = """<p>Updated: 2026(R8y)12m25d<br />
            Number: CRYPTREC LS-0001-2026<br /></p>"""


def test_the_list_the_page_uses_is_the_one_its_site_named():
    assert check.cryptrec_news(SITE, LIST) == ""


def test_another_number_another_date_or_neither_is_news():
    assert check.cryptrec_news(SITE.replace("LS-0001-2026", "LS-0001-2026R1"), LIST) == \
        "the list is now CRYPTREC LS-0001-2026R1, of 2026-12-25"
    assert check.cryptrec_news(SITE.replace("2026(R8y)12m25d", "2027y(R9y)3m5d"), LIST) == \
        "the list is now CRYPTREC LS-0001-2026, of 2027-03-05"
    assert "no longer gives" in check.cryptrec_news("<p>another page</p>", LIST)


def test_a_site_that_cannot_be_reached_is_said_and_is_not_a_change(monkeypatch, capsys):
    def unreachable(*_args, **_kwargs):
        raise urllib.error.URLError("timed out")
    monkeypatch.setattr(check.urllib.request, "urlopen", unreachable)
    assert check.check_cryptrec() is False
    said = capsys.readouterr().out
    assert said.startswith("::warning::") and "could not be read" in said and "CHANGED" not in said

    monkeypatch.setattr(check.urllib.request, "urlopen", lambda *_a, **_k: io.BytesIO(SITE.replace("-2026<", "-2027<").encode()))
    assert check.check_cryptrec() is True
    assert "CHANGED" in capsys.readouterr().out
