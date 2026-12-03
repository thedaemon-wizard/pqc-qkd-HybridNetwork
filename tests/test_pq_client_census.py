"""tools/pq-client-census/census.py counts, from nginx's own access log, the handshakes that offered or used a
post-quantum group and that offered ML-DSA, and prints totals only (checklist row 1.30).

The three `REAL` lines are what nginx 1.31.10 (OpenSSL 3.5.9) logged on 2026-12-03 for Chrome 157, for OpenSSL 3.5's
s_client with its defaults and for an s_client told to offer classical groups and schemes only: the totals for them are
the known answers CI's run of tools/pq-client-census/ci.sh must also give. The rest are made up to hold each rule:
names and code points counted alike, GREASE skipped, a connection counted once, a resumed handshake's missing schemes
counted as missing, and nothing of any one line in the output.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

CENSUS = Path(__file__).resolve().parents[1] / "tools" / "pq-client-census" / "census.py"
_spec = importlib.util.spec_from_file_location("census", CENSUS)
census = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(census)

REAL = [
    # Chrome 157, headless: GREASE first in both lists, X25519MLKEM768 used, mldsa44, -65 and -87 offered.
    '{"proto":"TLSv1.3","groups":"0xdada:X25519MLKEM768:X25519:prime256v1:secp384r1","group":"X25519MLKEM768",'
    '"sigalgs":"0x2a2a:0x0904:0x0905:0x0906:0x0403:0x0804:0x0401:0x0503:0x0805:0x0501:0x0806:0x0601",'
    '"reused":".","req":"1"}',
    # Its favicon, on the same connection.
    '{"proto":"TLSv1.3","groups":"0xdada:X25519MLKEM768:X25519:prime256v1:secp384r1","group":"X25519MLKEM768",'
    '"sigalgs":"0x2a2a:0x0904:0x0905:0x0906:0x0403:0x0804:0x0401:0x0503:0x0805:0x0501:0x0806:0x0601",'
    '"reused":".","req":"2"}',
    # OpenSSL 3.5's defaults: all three hybrids and ML-DSA offered.
    '{"proto":"TLSv1.3","groups":"X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:prime256v1:X448:'
    'secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192","group":"X25519MLKEM768",'
    '"sigalgs":"0x0904:0x0905:0x0906:0x0403:0x0503:0x0603:0x0807:0x0808:0x0809:0x080a:0x080b:0x0804:0x0805:0x0806:'
    '0x0401:0x0501:0x0601:0x0303:0x0301","reused":".","req":"1"}',
    # Classical only.
    '{"proto":"TLSv1.3","groups":"X25519:prime256v1","group":"X25519","sigalgs":"0x0403:0x0804:0x0807",'
    '"reused":".","req":"1"}',
]

TOTAL_KEYS = {"handshakes", "resumed", "offered_pq_group", "used_pq_group", "offered_mldsa", "schemes_not_logged",
              "not_tls", "unreadable_lines", "groups_used"}


def line(**fields: str) -> str:
    entry = {"proto": "TLSv1.3", "groups": "", "group": "", "sigalgs": "", "reused": ".", "req": "1"}
    entry.update(fields)
    return json.dumps(entry)


def test_the_real_lines_give_the_known_answers():
    assert census.census(REAL) == {
        "handshakes": 3, "resumed": 0, "offered_pq_group": 2, "used_pq_group": 2, "offered_mldsa": 2,
        "schemes_not_logged": 0, "not_tls": 0, "unreadable_lines": 0,
        "groups_used": {"X25519": 1, "X25519MLKEM768": 2},
    }


def test_code_points_count_as_their_names():
    by_code = line(groups="0x11ed:0x0018", group="0x11ed", sigalgs="0x0906:0x0503")
    by_name = line(groups="SecP384r1MLKEM1024:secp384r1", group="SecP384r1MLKEM1024", sigalgs="mldsa87:ecdsa_secp384r1_sha384")
    for entry in (by_code, by_name):
        t = census.census([entry])
        assert (t["offered_pq_group"], t["used_pq_group"], t["offered_mldsa"]) == (1, 1, 1)
        assert t["groups_used"] == {"SecP384r1MLKEM1024": 1}


@pytest.mark.parametrize("group", ["MLKEM512", "MLKEM768", "MLKEM1024", "0x0200", "0x0201", "0x0202", "SecP256r1MLKEM768", "0x11eb"])
def test_every_post_quantum_group_counts(group):
    assert census.census([line(groups=f"X25519:{group}", group="X25519")])["offered_pq_group"] == 1


def test_grease_is_skipped_and_only_grease():
    greases = [int(f"0x{n:x}a{n:x}a", 16) for n in range(16)]
    assert all(census.is_grease(g) for g in greases)
    assert not any(census.is_grease(c) for c in (0x0a0b, 0x1a2a, 0x11ec, 0x0904, 0x001d))
    t = census.census([line(groups="0x2a2a:0x7a7a:X25519", group="X25519", sigalgs="0xcaca:0x0403")])
    assert (t["offered_pq_group"], t["offered_mldsa"]) == (0, 0)


def test_a_connection_counts_once_and_a_resumed_handshake_has_no_schemes():
    t = census.census([line(req="1", groups="X25519MLKEM768", group="X25519MLKEM768", sigalgs="0x0905"),
                       line(req="2", groups="X25519MLKEM768", group="X25519MLKEM768", sigalgs="0x0905"),
                       line(req="1", reused="r", groups="X25519MLKEM768", group="X25519MLKEM768", sigalgs="")])
    assert (t["handshakes"], t["resumed"], t["offered_mldsa"], t["schemes_not_logged"]) == (2, 1, 1, 1)


def test_lines_that_are_not_tls_or_not_json_are_counted_apart():
    t = census.census([line(proto=""), "not json", "", line(groups="X25519", group="X25519")])
    assert (t["handshakes"], t["not_tls"], t["unreadable_lines"]) == (1, 1, 1)


def test_the_output_is_totals_only():
    t = census.census(REAL)
    assert set(t) == TOTAL_KEYS
    assert all(isinstance(v, int) for k, v in t.items() if k != "groups_used")
    # Nothing of a line comes out: none of its lists, and no code point.
    text = json.dumps(t)
    assert "0x" not in text and "sigalgs" not in text and ":" not in text.replace('": ', "")


def test_the_command_line_reads_files_and_prints_the_same_totals(tmp_path, capsys):
    log = tmp_path / "access.jsonl"
    log.write_text("\n".join(REAL) + "\n", encoding="utf-8")
    assert census.main([str(log)]) == 0
    assert json.loads(capsys.readouterr().out) == census.census(REAL)
    assert census.main([]) == 2
