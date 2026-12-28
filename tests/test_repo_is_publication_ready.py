"""Publication constraints, as executable checks rather than recurring manual sweeps.

Five properties of this repository have to hold before it is published, and the
first four had been verified by hand more than once. A property checked by hand
is a property that gets re-checked by hand forever, and the answer is only as
good as the last person's grep. These are the same checks, written down.

  1. No Japanese text in a tracked file -- with two deliberate exceptions.
  2. No emoji in documentation files (research and industry material).
  3. No AI-tooling attribution anywhere in tracked content.
  4. No host names, addresses or credentials for the public demo.
  5. No internal round labels ("Round <n>") in tracked content.

The Japanese exception is the interesting one, and it is why this is a test
rather than a `grep | wc -l` in a checklist row. `VERIFICATION_CHECKLIST.md`
row 4.2.2 documents the browser check for Japanese text, and to do that it
quotes the Unicode ranges:

    document.documentElement.innerText.match(/[<hiragana-katakana>...]/g)

The row cannot state the check without containing the characters it looks for.
A naive "zero Japanese characters" rule fails on it, and the obvious fix --
deleting the row -- removes the check. So the rule is "exactly one, and it is
that line", which is precise and stays honest if the row ever moves.

This file is the second exception, for the same reason: it defines the regex.
It found that out the hard way -- the first CI run failed on line 41, its own
`JAPANESE` pattern, while the local run had been green because `git ls-files`
did not yet list an uncommitted file. Worth remembering when writing any guard
that scans tracked content: verify it AFTER `git add`, or the subject is
invisible to it.

Formula rendering is deliberately NOT checked here: it needs GitHub's own
Markdown renderer and lives in `services/webui-frontend/src/lib/docsLatex.test.ts`,
where the KaTeX dependency already is.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# `gz` is the measurement reports' `--json` output under docs/measurements/;
# tests/test_measurement_reports_are_clean.py decompresses and checks those.
# `f64` is /physics's copy of TNO's key rate, little-endian float64 arrays read as
# text into thousands of "lines" of arbitrary code points; tests/test_tno_spline_matches_tno.py
# and tnoSpline.test.ts pin them by SHA-256 instead.
# `req` and `resp` are DER OCSP requests and responses that Dogtag PKI 11.10.1
# wrote in CI (services/webui-frontend/src/lib/pki/fixtures/dogtag-11.10.1/);
# dogtagInterop.test.ts parses them as DER, and their only readable strings are
# the EXAMPLE subject names, pki-tomcat and http://localhost:8080/ca/ocsp.
BINARY = re.compile(r"\.(pdf|png|jpg|jpeg|gif|webm|mp4|ico|woff2?|zip|whl|so|gz|f64|req|resp)$", re.I)

JAPANESE = re.compile(r"[぀-ヿ一-鿿]")
# Every endpoint as an escape, not a literal. The previous form spelled three
# of its six endpoints as pasted characters (U+2700, U+27BF, U+2B00, U+2BFF),
# which is unreviewable in a diff -- the reader has to trust that the glyph on
# screen is the codepoint intended, in a file whose entire job is to police
# glyphs. The gap this had left:
#
#   U+2600-U+26FF  Miscellaneous Symbols. WARNING SIGN, HIGH VOLTAGE, NO ENTRY.
#                  The class started at U+2700, one past the end of the block.
#   U+FE0F         VARIATION SELECTOR-16, the character that turns a text
#                  symbol into a colour emoji. Invisible, and it survived.
#   U+1F1E6-1F1FF  Regional indicators (flags). Below U+1F300, so also missed.
#   U+20E3         COMBINING ENCLOSING KEYCAP, as in the 1..9 keycap emoji.
#
# Measured when the range was widened: exactly one tracked .md file was hiding
# in the gap -- VERIFICATION_CHECKLIST.md row 4.4b.4, quoting a UI banner.
EMOJI = re.compile(
    "["
    "\U00002600-\U000027BF"      # Misc Symbols + Dingbats (was U+2700 up)
    "\U00002B00-\U00002BFF"      # Misc Symbols and Arrows
    "\U0001F1E6-\U0001F1FF"      # Regional indicators
    "\U0001F300-\U0001FAFF"      # Pictographs, emoticons, transport, symbols
    "\U0000FE0F"                  # Variation Selector-16
    "\U000020E3"                  # Combining Enclosing Keycap
    "]"
)
# `claude` is on this list because it is the name that actually gets written:
# the default attribution is "Generated with Claude Code", which contains no
# vendor word at all, so a list of vendors alone cannot fail on it. The CI
# commit-message job has always grepped for it; this pattern had not, and this
# is the only check that reads file CONTENT rather than commit messages.
# Naming it makes this file match its own pattern -- which is what SELF below
# is for. The exemption is one named file, not a blanket skip.
TOOLING = re.compile(r"\b(anthropic|claude|copilot|chatgpt|openai)\b", re.I)

# Files that must contain a forbidden pattern in order to detect it. There are
# exactly two kinds and both are unavoidable: the checklist row that documents
# the browser check FOR Japanese (it cannot state the check without quoting the
# ranges), and this file, which defines the matching regexes.
#
# This test failed on itself the first time it ran in CI, and passed locally --
# because `git ls-files` did not yet list the file. A green local run on an
# uncommitted guard proves nothing about the guard.
SELF = f"tests/{Path(__file__).name}"
JAPANESE_EXEMPTION = ("VERIFICATION_CHECKLIST.md", "4.2.2")


def _tracked() -> list[str]:
    """`-z`, because `stdout.split()` shreds a path containing a space.

    The fragments are not files, so `_lines()` returns [] for each and they are
    scanned as empty -- while `len(TRACKED)` goes UP, so the coverage floor in
    test_there_are_tracked_files_to_scan reads healthier as coverage drops. No
    tracked path has a space today; this stops that being load-bearing.
    """
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT,
                         capture_output=True, text=True, check=False)
    return [f for f in out.stdout.split("\0") if f and not BINARY.search(f)]


def _lines(rel: str) -> list[tuple[int, str]]:
    p = ROOT / rel
    if not p.is_file():
        return []
    try:
        return list(enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1))
    except OSError:
        return []


TRACKED = _tracked()


def test_there_are_tracked_files_to_scan():
    """Guard the guard: an empty file list would make every check below pass."""
    assert len(TRACKED) > 100, f"only {len(TRACKED)} tracked text files found"


def test_the_only_japanese_is_the_row_that_documents_the_japanese_check():
    offenders = [
        (f, n, line.strip()[:80])
        for f in TRACKED
        if f != SELF
        for n, line in _lines(f)
        if JAPANESE.search(line)
    ]
    # Exactly one, and it must be the row we expect -- not merely "one somewhere".
    assert len(offenders) == 1, (
        "expected exactly one Japanese-bearing line (the checklist row that "
        f"quotes the detection ranges), found {len(offenders)}: "
        f"{[(f, n) for f, n, _ in offenders]}"
    )
    f, _, text = offenders[0]
    exempt_file, exempt_row = JAPANESE_EXEMPTION
    assert f == exempt_file and exempt_row in text, (
        f"the one Japanese-bearing line moved: it is now {f} -- {text!r}. If row "
        f"{exempt_row} was renumbered, update JAPANESE_EXEMPTION; if this is new "
        "prose, translate it."
    )


@pytest.mark.parametrize("ch,name", [
    ("\u26A0", "WARNING SIGN"),
    ("\u26A1", "HIGH VOLTAGE"),
    ("\u26D4", "NO ENTRY"),
    ("\u2600", "BLACK SUN WITH RAYS -- first codepoint of the missed block"),
    ("\u26FF", "WHITE FLAG -- last codepoint of the missed block"),
    ("\uFE0F", "VARIATION SELECTOR-16 -- invisible, and it made the difference"),
    ("\U0001F1EF", "REGIONAL INDICATOR J -- flags live below U+1F300"),
    ("\u20E3", "COMBINING ENCLOSING KEYCAP"),
    ("\u2705", "WHITE HEAVY CHECK MARK -- was already caught, must stay caught"),
    ("\U0001F512", "LOCK -- was already caught, must stay caught"),
])
def test_the_guard_catches_what_it_used_to_miss(ch, name):
    """Pins the gap shut.

    The class ran `[\\U0001F300-\\U0001FAFF✀-➿⬀-⯿]`, starting at U+2700 -- one
    past the end of Miscellaneous Symbols. Everything in U+2600-U+26FF passed
    through, as did the variation selector that turns a text symbol into a
    colour emoji. A guard that cannot fail on WARNING SIGN is not checking the
    thing its name claims.
    """
    assert EMOJI.search(ch), f"U+{ord(ch):04X} {name} is invisible to the guard"


@pytest.mark.parametrize("ch,name", [
    ("\u2014", "EM DASH"),
    ("\u2192", "RIGHTWARDS ARROW -- used in prose throughout docs/"),
    ("\u00B5", "MICRO SIGN -- mu, in every key-rate formula"),
    ("\u03BC", "GREEK SMALL LETTER MU"),
    ("\u2264", "LESS-THAN OR EQUAL TO"),
    ("\u00B1", "PLUS-MINUS SIGN"),
    ("\u2011", "NON-BREAKING HYPHEN"),
    ("\u201C", "LEFT DOUBLE QUOTATION MARK"),
])
def test_the_guard_does_not_catch_ordinary_typography(ch, name):
    """The widening must not start failing on mathematics and punctuation.

    These are all in use in tracked documents right now, so a range that
    swallowed them would make the guard unsatisfiable rather than strict.
    """
    assert not EMOJI.search(ch), f"U+{ord(ch):04X} {name} is not an emoji"


@pytest.mark.parametrize("doc", sorted(f for f in _tracked() if f.endswith(".md")))
def test_documentation_carries_no_emoji(doc):
    """Research and industry material. The UI is exempt; these are documents."""
    found = {m.group() for _, line in _lines(doc) for m in EMOJI.finditer(line)}
    assert not found, f"{doc} contains emoji: {sorted(found)}"


# Internal round labels. Comments used to date changes by an internal round
# number ("removed in Round 5", "Layout v3 (Round 3)"), which tells a reader of
# this repository nothing; what changed, or when, says the same thing.
# Case-sensitive on purpose: a lower-case "round 11" of a benchmark history is
# data, not a label.
PLAN_LABEL = re.compile(r"\bRound [0-9]+[a-z]?\b")


def test_no_internal_plan_labels_in_tracked_content():
    offenders = [(f, n, line.strip()[:80]) for f in TRACKED if f != SELF
                 for n, line in _lines(f) if PLAN_LABEL.search(line)]
    assert not offenders, f"internal plan labels in tracked content: {offenders}"


@pytest.mark.parametrize("text, hit", [
    ("were removed in Round 5 -- the BB84 page", True),
    ("BB84 Monte-Carlo on WebGL2 (Round 5b), a GPU-compute tier", True),
    ("Layout v3 (Round 3): geometry-driven", True),
    ("Here round 11 has no latency.", False),
    ("Status Report on the Fourth Round of the NIST process", False),
    ("Round-trip time", False),
])
def test_the_plan_label_pattern_matches_what_it_promises(text, hit):
    assert bool(PLAN_LABEL.search(text)) is hit


def test_no_ai_tooling_attribution_in_tracked_content():
    """The scan pattern itself is the only legitimate mention."""
    offenders = []
    for f in TRACKED:
        for n, line in _lines(f):
            if not TOOLING.search(line):
                continue
            # A scanner must name what it forbids. Exactly four files may:
            # the CI job, the two audit scripts, and the checklist row that
            # documents them -- plus this test, via SELF.
            if f in (".github/workflows/ci.yml", "VERIFICATION_CHECKLIST.md",
                     "scripts/secret_scan.sh", "scripts/audit_github_surface.sh",
                     SELF):
                continue
            offenders.append((f, n, line.strip()[:80]))
    assert not offenders, f"AI-tooling references in tracked content: {offenders}"


# A tool configuration file whose conventional NAME carries no vendor word, so
# TOOLING cannot see it in a path. Anchored to a path component.
TOOLING_PATHS = re.compile(r"(^|/)\.mcp\.json$")


def test_no_tracked_path_names_ai_tooling():
    """The content scan above never looks at paths, and a path is enough.

    A browser-preview configuration directory was committed once, and nothing
    would have caught it again: a launch configuration need not mention the
    tool anywhere in its body, and the content scan reads only bodies. The
    .gitignore does not list these directories (so that it does not enumerate
    them), which makes this check the only thing that stops one being staged.

    Every tracked path counts here, binaries included -- a path discloses
    regardless of what the file contains.
    """
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT,
                         capture_output=True, text=True, check=False).stdout
    paths = [p for p in out.split("\0") if p]
    assert len(paths) > 100, f"only {len(paths)} tracked paths found"
    offenders = [p for p in paths
                 if (TOOLING.search(p) or TOOLING_PATHS.search(p))
                 and p != SELF]
    assert not offenders, f"tracked paths name AI tooling: {offenders}"


def test_the_path_check_matches_the_shapes_it_exists_for():
    """Positive control, so a regex edit cannot quietly widen the hole.

    The tool names are taken from TOOLING itself rather than written out again,
    so this control adds no new mention of them to the tree.
    """
    names = re.search(r"\(([^()]*)\)", TOOLING.pattern).group(1).split("|")
    assert names, "could not read the names back out of TOOLING"
    for n in names:
        for sample in (f".{n}/launch.json", f"services/webui-frontend/.{n}/x.json",
                       f"{n.upper()}.md"):
            assert TOOLING.search(sample), sample
    for sample in (".mcp.json", "tools/.mcp.json"):
        assert TOOLING_PATHS.search(sample), sample
    for benign in ("docs/mcp.md", "services/webui-frontend/src/main.tsx",
                   "tools/rules.json"):
        assert not (TOOLING.search(benign) or TOOLING_PATHS.search(benign)), benign


# SHA-256 of the operator's registered domain, its last two labels, lowercased.
# A digest, because a pattern that spells the domain publishes what it forbids.
# Any host name under the domain disqualifies, and so does the domain alone.
_DEMO_DOMAIN_DIGESTS = frozenset({
    "b3149c99c49a0ed9a6fde5467bd86bb1dbf7232a1e1da9f8eb8d8aa9c0895896",
})
_HOSTNAME = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b", re.I)


def _names_the_demo_host(text: str,
                         digests: frozenset[str] = _DEMO_DOMAIN_DIGESTS) -> bool:
    for run in _HOSTNAME.findall(text):
        labels = run.lower().split(".")
        for pair in zip(labels, labels[1:]):
            if hashlib.sha256(".".join(pair).encode()).hexdigest() in digests:
                return True
    return False

_CREDENTIALS = (
    # Assembled from fragments so no line here spells the PEM header that
    # scripts/secret_scan.sh greps for -- writing it out, even to explain the
    # split, is what tripped that scanner the first two times. The compiled
    # pattern is identical; only the source spelling differs.
    ("private key PEM", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE" + r" KEY-----")),
    ("bearer token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}")),
    ("aws access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("ssh public key body", re.compile(r"\bssh-rsa\s+AAAA[0-9A-Za-z+/]{60,}")),
    ("url with inline password", re.compile(r"://[^\s/@:]+:[^\s/@]{6,}@")),
)

# An address, not four numbers inside a longer dotted run. An object identifier
# such as id-ml-dsa-44, 2.16.840.1.101.3.4.3.17, holds four-number runs that are
# not addresses, and every OID of the PKI lab is one. `(?<!\d\.)` and
# `(?!\.\d)` refuse a run that goes on past four numbers on either side; a
# hostname that embeds an address (x.<address>.sslip.io) still matches, because
# the character before its dot is a letter. A number over 255 is not an octet
# (`_octets`).
_IPV4 = re.compile(r"\b(?<!\d\.)\d{1,3}(\.\d{1,3}){3}\b(?!\.\d)")
_IPV4_PRIVATE = re.compile(
    r"^(10\.|127\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|0\.|255\.|169\.254\.)")
_IPV6 = re.compile(r"\b(?:[0-9a-f]{1,4}:){4,7}[0-9a-f]{1,4}\b", re.I)
# ::1 loopback, fe80 link-local, fc00::/7 ULA, 2001:db8::/32 documentation.
_IPV6_LOCAL = re.compile(r"^(::1$|fe80:|f[cd][0-9a-f]{2}:|2001:0?db8:)", re.I)


def _octets(dotted: str) -> bool:
    return all(int(p) <= 255 for p in dotted.split("."))


# A line carrying this marker is exempt from the scan above. Split so that the
# marker's own definition does not match itself.
_ALLOW = "PUBGUARD" + "-ALLOW"


def test_no_demo_host_identifiers_in_tracked_files():
    """Host names, addresses and credentials must not be committed.

    **This was an IPv4 regex and nothing else**, while its own docstring and
    the module docstring both promised "host names, addresses or credentials".
    A staged file carrying the demo FQDN, a bearer token and a private-key PEM
    header passed every assertion in this file; only a public IPv4 literal
    failed. The constraint held because the FQDN happened to have zero hits --
    an accident of history, not a property the build enforced.

    `gitleaks` covers part of the credential half in CI. The hostname half had
    no coverage anywhere, and the demo's identifier is a hostname.
    """
    offenders = []
    for f in TRACKED:
        for n, line in _lines(f):
            # Line-level exemption, deliberately NOT a file-level one. A guard
            # that names what it forbids is unavoidable -- the scanner needs
            # the PEM header, this file needs its positive-control samples --
            # but exempting whole files to cope with three lines is the
            # mistake VERIFICATION_CHECKLIST row 6.9 records for the secret
            # scanner. Each exemption is visible at the point of use and shows
            # up in a diff.
            if _ALLOW in line:
                continue
            for m in _IPV4.finditer(line):
                ip = m.group()
                if not _octets(ip):
                    continue
                # Documentation and compose legitimately carry RFC 1918 and
                # loopback addresses for the local lab topology.
                if _IPV4_PRIVATE.match(ip) or ip.startswith("0.0.0.0"):
                    continue
                offenders.append((f, n, "public IPv4", ip))
            for m in _IPV6.finditer(line):
                if _IPV6_LOCAL.match(m.group()):
                    continue
                offenders.append((f, n, "global IPv6", m.group()))
            if _names_the_demo_host(line):
                offenders.append((f, n, "demo hostname", "<redacted>"))
            for label, pat in _CREDENTIALS:
                if pat.search(line):
                    offenders.append((f, n, label, "<redacted>"))
    assert not offenders, (
        f"host identifiers or credentials in tracked files: {offenders}. "
        "Matches are redacted in this message so the failure does not "
        "republish what the rule exists to withhold."
    )


def test_the_host_identifier_patterns_match_what_they_promise():
    """Positive control, in the style of the tooling one below.

    A blocklist is only as good as its patterns, and this one shipped matching
    one of the three categories its docstring named. Each pattern is exercised
    against a synthetic sample, so a pattern that stops matching fails loudly
    rather than quietly widening the hole.

    Every sample below is invented for this test. None is a real credential,
    and the host name is under example.org, whose digest stands in for the real one.
    """
    probe = frozenset({hashlib.sha256(b"example.org").hexdigest()})
    for text in ("see https://demo.example.org/api/config", "A.B.Example.ORG:443",
                 "write to ops@example.org.", "example.org", "x.example.org.uk"):
        assert _names_the_demo_host(text, probe), f"missed: {text!r}"
    for text in ("see https://example.com/", "notexample.org", "example.organic", "1.25"):
        assert not _names_the_demo_host(text, probe), f"false positive on {text!r}"
    assert _DEMO_DOMAIN_DIGESTS, "no demo domain is registered"
    assert all(re.fullmatch(r"[0-9a-f]{64}", d) for d in _DEMO_DOMAIN_DIGESTS)
    assert _IPV4.search("connect to 203.0.113.7")  # PUBGUARD-ALLOW
    assert _IPV4.search("dial x.203.0.113.7.sslip.io")  # PUBGUARD-ALLOW
    assert not _IPV4.search("id-ml-dsa-44 is 2.16.840.1.101.3.4.3.17")
    assert not _octets("2.16.840.1")
    assert _IPV6.search("at 2606:4700:4700:0000:0000:0000:0000:1111")  # PUBGUARD-ALLOW

    for label, pat in _CREDENTIALS:
        sample = {
            "private key PEM": "-----BEGIN " + "OPENSSH " + "PRIVATE" + " KEY-----",
            "bearer token": "Authorization: Bearer " + "A" * 32,
            "aws access key": "AKIA" + "A" * 16,
            "ssh public key body": "ssh-rsa AAAA" + "B" * 70,
            "url with inline password": "postgres://user:hunter2xyz@db/x",  # PUBGUARD-ALLOW
        }[label]
        assert pat.search(sample), f"{label}: pattern no longer matches its sample"

    # The negative direction, so these are not simply "match everything".
    # Every string here appears in, or resembles, real repository content.
    for benign in ("connect to 192.168.1.10 on the lab bridge",
                   "the loopback is 127.0.0.1",
                   "documentation addresses use 2001:db8::1",
                   "link-local fe80::1 is fine",
                   "Authorization is handled by the reverse proxy",
                   "see https://www.wireguard.com/ for details"):
        hits = [lbl for lbl, p in _CREDENTIALS if p.search(benign)]
        assert not hits, f"{benign!r} wrongly flagged as {hits}"
        assert not _names_the_demo_host(benign), f"{benign!r} wrongly flagged as a host"


def test_the_tooling_pattern_matches_what_the_tools_actually_emit():
    """Positive control: a blocklist is only as good as the names on it.

    The scan above can only fail on a string `TOOLING` matches, so a missing
    name is a silent hole -- every tracked file passes and the guard looks
    green. `claude` was that hole: the four vendor words were all present
    while the one product name the tooling signs with was not.

    These literals can live in this file and nowhere else. It is the only
    file exempt from the scan via SELF, so moving the control into a fixture
    or a data file would make it trip the very guard it is testing.
    """
    for sample in (
        "Generated with Claude Code",
        "Co-Authored-By: Claude <noreply@example.invalid>",
        "assisted by Copilot",
        "drafted with ChatGPT",
        "an Anthropic model",
    ):
        assert TOOLING.search(sample), f"TOOLING does not match {sample!r}"
    # And it stays word-bounded, so ordinary prose is not collateral.
    for benign in ("claudette", "openairport"):
        assert not TOOLING.search(benign), f"TOOLING over-matches {benign!r}"


def test_the_scan_exemptions_stay_few_and_line_level():
    """A blanket exemption is how a guard stops guarding without saying so.

    The AI-tooling scan skips five whole files -- about 1,400 lines -- to cope
    with roughly three lines that genuinely must name the forbidden strings.
    That is the pattern VERIFICATION_CHECKLIST row 6.9 rejects for the secret
    scanner, and it means a real reference added anywhere in those files is
    invisible.

    The host-identifier scan uses a line marker instead. This pins that choice
    and caps it: every exemption has to be argued for individually, and a diff
    shows each one.
    """
    marked = [(f, n) for f in TRACKED for n, line in _lines(f) if _ALLOW in line]
    assert marked, (
        "no line carries the exemption marker, so either the marker was "
        "renamed or the scan no longer needs one -- if the latter, delete the "
        "mechanism rather than leaving it inert")
    assert len(marked) <= 12, (
        f"{len(marked)} exempted lines is too many to review individually: "
        f"{marked}. If a whole file now needs exempting, that is a signal the "
        f"pattern is wrong, not that the allowlist should grow.")
    # Every exemption must sit in a file whose job is to define or test the
    # patterns. An exemption in ordinary content is a defect being waved past.
    for f, n in marked:
        assert f.startswith("tests/") or f.startswith("scripts/"), (
            f"{f}:{n} exempts itself from the host-identifier scan, but it is "
            f"not a guard or a scanner -- it is content")
