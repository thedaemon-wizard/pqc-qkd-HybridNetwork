"""scripts/check_followed_drafts.py finds every draft the pages follow and says what moved (checklist row 7.31)."""
import importlib.util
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
