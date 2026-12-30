"""What the repository may hold, read from git's own list: checklist rows 6.2, 6.3, 7.3 and 7.5."""
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TRACKED = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines()


def test_references_holds_the_one_paper_that_may_be_redistributed():
    # CC BY 4.0 on its arXiv abstract page. A second paper needs its licence read there first.
    assert [f for f in TRACKED if f.startswith("references/")] == ["references/PQC-Enhanced_QKD_Networks_A_Layered_Approach.pdf"]


def test_no_compiled_library_is_tracked():
    assert not [f for f in TRACKED if re.search(r"\.(so|dll|dylib|a|jar|whl)(\.\d+)*$", f, re.I)]


def test_the_readme_stays_an_entry_point_and_its_files_exist():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert len(text.splitlines()) < 330
    links = {m.split("#")[0] for m in re.findall(r"\]\((?!https?:|mailto:|#)([^)\s]+)\)", text)}
    assert len(links) > 10 and not [f for f in links if not (ROOT / f).exists()]
