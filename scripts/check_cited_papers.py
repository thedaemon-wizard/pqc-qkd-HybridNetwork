#!/usr/bin/env python3
"""Are the papers of docs/references.md named as arXiv or their journal names them? Each table row and paragraph with one title in italics and one arXiv
number: the title, which may also be the one Crossref has for a DOI beside it, the first author, the initials of every author it names, and that the version
it cites exists. One with a DOI and no arXiv number: the title, where Crossref has the DOI. Weekly (.github/workflows/drafts.yml, checklist row 4.4l.37).

    python3 -I scripts/check_cited_papers.py [--selftest]      exit 1: a paper is named otherwise; 2: arXiv could not be read
"""
from __future__ import annotations

import html
import json
import re
import sys
import time
import unicodedata
import urllib.parse
import urllib.request
from pathlib import Path

#: Rows on a data set, with the paper on it beside them.
DATA_SETS = ("10.5281/zenodo", "10.34810/data")
REFERENCES = Path(__file__).resolve().parents[1] / "docs/references.md"
NUMBER = re.compile(r"(?:arXiv:|arxiv\.org/(?:abs|pdf)/)(\d{4}\.\d{4,5}|[a-z-]+/\d{7})(?:v(\d+))?", re.I)
DOI = re.compile(r"\b(10\.\d{4,9}/[^\s|)\]>\"'`,;*]+)")
#: "A. B. Family"; of a surname of two words, the first.
AUTHOR = re.compile(r"((?:[A-ZÀ-Ž]\.[- ]?)+)\s?((?:(?:de|da|van|von|der|le|la|di|dos)\s)*[A-ZÀ-Ž][\w'’À-ž-]+)")


def plain(text: str) -> str:
    """Letters and digits alone, without accents, TeX and case."""
    text = re.sub(r"\\[a-zA-Z]+|[$\\{}^_]", " ", text)
    return re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower())


def cited(text: str) -> list[dict]:
    """What the document says of a paper: rows and paragraphs that have one title in italics and arXiv's number of one paper."""
    found = []
    for block in re.split(r"\n(?=\|)|\n\s*\n", text):
        titles, numbers = re.findall(r"(?<!\*)\*([^*\n]{12,}(?:\n[^*\n]+)?)\*(?!\*)", block), {m[1].lower(): int(m[2] or 0) for m in NUMBER.finditer(block)}
        titles = [t for t in titles if len(t.split()) > 1]  # and not a word that is stressed
        dois = sorted({d.rstrip(".") for d in DOI.findall(block)})
        if len(titles) == 1 and (len(numbers) == 1 or (dois and not numbers)) and not any(d in block for d in DATA_SETS):
            before = block[:block.index(titles[0])]
            number, version = next(iter(numbers.items()), ("", 0))
            found.append({"number": number, "version": version, "title": " ".join(titles[0].split()), "dois": dois, "names": before, "authors": [(re.sub(r"[^A-Za-zÀ-ž]", "", a), b) for a, b in AUTHOR.findall(before)]})
    return found


def differs(paper: dict, title: str, authors: list[str], newest: int) -> list[str]:
    out = []
    if plain(paper["title"]) != plain(title):
        out.append(f"the title is {title!r}, not {paper['title']!r}")
    if plain(paper["names"]) and plain(authors[0].split()[-1]) not in plain(paper["names"]):
        out.append(f"the first author, {authors[0]}, is not named")
    for initials, family in paper["authors"]:
        same = [a for a in authors if any(plain(a).endswith(plain(w)) or plain(f" {w} ") in [plain(x) for x in a.split()] for w in (family, family.split()[-1]))]
        if not same:
            out.append(f"no author {family} among {', '.join(authors[:6])}")
        elif not any(plain(initials)[:1] in {plain(w)[:1] for w in re.split(r"[ .-]+", a) if w} for a in same):
            out.append(f"{same[0]} is named {'. '.join(initials)}. {family}")
    if paper["version"] > newest:
        out.append(f"there is no version {paper['version']}, the newest is {newest}")
    return out


def read(numbers: list[str]) -> dict[str, tuple[str, list[str], int]]:
    """arXiv's own title, authors and newest version of each number."""
    known = {}
    for i in range(0, len(numbers), 80):
        url = "https://export.arxiv.org/api/query?" + urllib.parse.urlencode({"id_list": ",".join(numbers[i:i + 80]), "max_results": 80})
        for wait in (3, 20, 60):
            time.sleep(wait)
            try:
                text = urllib.request.urlopen(url, timeout=90).read().decode()
            except OSError:
                continue
            if "<entry>" in text:
                break
        else:
            print("arXiv could not be read")
            raise SystemExit(2)
        for entry in re.findall(r"<entry>(.*?)</entry>", text, re.S):
            m = re.search(r"<id>https?://arxiv\.org/abs/(.+?)v(\d+)</id>", entry)
            if m:
                known[m[1].lower()] = (" ".join(html.unescape(re.search(r"<title>(.*?)</title>", entry, re.S)[1]).split()), [html.unescape(n) for n in re.findall(r"<name>(.*?)</name>", entry)], int(m[2]))
    return known


def journal_title(doi: str) -> str:
    try:
        time.sleep(1)
        return " ".join(html.unescape(re.sub(r"<[^>]+>", "", json.load(urllib.request.urlopen(f"https://api.crossref.org/works/{urllib.parse.quote(doi)}", timeout=60))["message"]["title"][0])).split())
    except (OSError, KeyError, IndexError, ValueError):
        return ""


def main() -> int:
    if "--selftest" in sys.argv:
        paper, = cited("| A. Körner, B.-C. de Vries, *A Title of Some\nLength* | [arXiv:2501.01234v2](https://arxiv.org/abs/2501.01234v2) |")
        assert "Körner" in paper["names"] and {k: v for k, v in paper.items() if k != "names"} == {"number": "2501.01234", "version": 2, "title": "A Title of Some Length", "dois": [], "authors": [("A", "Körner"), ("BC", "de Vries")]}
        true = ("A title of some length", ["Anna Korner", "Bea-Carla de Vries"], 3)
        assert differs(paper, *true) == []
        for wrong in (("Another title", *true[1:]), (true[0], ["Cyd Smith", "Anna Korner", "Bea-Carla de Vries"], 3), (true[0], ["Zoe Korner", "Bea-Carla de Vries"], 3), (true[0], ["Anna Korner"], 3), (*true[:2], 1)):
            assert len(differs(paper, *wrong)) == 1, wrong
        print("selftest ok")
        return 0
    papers = cited(REFERENCES.read_text(encoding="utf-8"))
    known, bad = read(sorted({p["number"] for p in papers if p["number"]})), 0
    for p in papers:
        if p["number"]:
            found = differs(p, *known[p["number"]]) if p["number"] in known else ["arXiv does not have it"]
            if found and found[0].startswith("the title is") and any(plain(journal_title(d)) == plain(p["title"]) for d in p["dois"]):
                found = found[1:]
        else:
            titles = [t for d in p["dois"] if (t := journal_title(d))]
            found = [f"the title is {titles[0]!r}, not {p['title']!r}"] if titles and plain(p["title"]) not in map(plain, titles) else []
        bad += bool(found)
        for x in found:
            print(f"{'arXiv:' + p['number'] if p['number'] else p['dois'][0]}: {x}")
    print(f"{len(papers)} papers, {sum(1 for p in papers if p['number'])} of them on arXiv; {bad} named otherwise than arXiv or their journal names them")
    return min(bad, 1)


if __name__ == "__main__":
    sys.exit(main())
