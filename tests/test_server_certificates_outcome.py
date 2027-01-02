"""The weekly run of tools/shipped-pairs/certificates.py compares a new record with the old one by `outcome` (checklist rows 4.4m.8 and 4.4m.9): every changed answer must show there, and a new
version, other words of an error or a few bytes must not."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RECORD = json.loads((ROOT / "services/webui-frontend/src/lib/tls/serverCertificates.json").read_text(encoding="utf-8"))
spec = importlib.util.spec_from_file_location("certificates", ROOT / "tools/shipped-pairs/certificates.py")
certificates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(certificates)


def leaves(node, at=()):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from leaves(v, (*at, k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from leaves(v, (*at, i))
    else:
        yield at


def test_every_changed_answer_is_seen_and_a_new_version_is_not():
    was, seen, not_seen = certificates.outcome(RECORD), 0, set()
    for way in leaves(RECORD):
        record = copy.deepcopy(RECORD)
        node = record
        for k in way[:-1]:
            node = node[k]
        # Where the record has nothing, something is there now.
        node[way[-1]] = {"takes": True, "answers": {}} if node[way[-1]] is None and way[-1] not in ("needs", "library") else "another"
        if certificates.outcome(record) != was:
            seen += 1
        else:
            not_seen.add("bytes" if way[-1] == 3 else way[-1])
    assert not_seen == {"measured", "delay_ms", "version", "library", "bytes"}, not_seen
    assert seen > 400


def test_a_server_that_is_gone_is_a_change():
    for way in (("servers", "nginx"), ("mail", "Debian 13"), ("openvpn", "Debian 13"), ("runtimes", "Go 1.27"), ("systems", "Debian 13")):
        record = copy.deepcopy(RECORD)
        del record[way[0]][way[1]]
        assert certificates.outcome(record) != certificates.outcome(RECORD)


def test_every_server_of_the_other_tool_is_given_a_certificate():
    assert list(RECORD["servers"]) == list(certificates.shipped.SERVERS) and list(RECORD["mail"]) == list(certificates.shipped.SYSTEMS)
    assert list(RECORD["runtimes"]) == list(certificates.shipped.PROGRAMS) and list(RECORD["systems"]) == list(certificates.shipped.SYSTEMS)
    assert set(certificates.CLIENTS) | set(certificates.CURL) | {"RabbitMQ", "NATS", "Kafka"} == set(certificates.shipped.SERVERS)
    assert set(certificates.NEEDS) <= set(certificates.shipped.SERVERS)


def test_a_client_that_takes_anything_is_not_recorded(monkeypatch):
    """A client counts only if it takes ECDSA's certificate, and refuses that one when it was given another authority."""
    def docker(*cmd, **_):
        env = dict(x.split("=", 1) for x in cmd if "=" in x and not x.startswith("timeout"))
        return "done" if "exec" in cmd and "LAB_CA" in env and answers(env["AT"], env["LAB_CA"].split("/")[3]) else ""

    monkeypatch.setattr(certificates, "sh", docker)
    right = lambda at, ca: certificates.SHOWS[int(at)] == ca  # noqa: E731
    answers = right
    assert certificates.checks("x", "run") == {"from_mldsa": True, "from_ecdsa": True}
    for alone, want in (("5002", {"from_mldsa": True, "from_ecdsa": False}), ("5003", {"from_mldsa": False, "from_ecdsa": True})):
        answers = lambda at, ca: right(at, ca) and at in ("5001", alone)  # noqa: B023, E731
        assert certificates.checks("x", "run") == want
    for answers in (lambda at, ca: True, lambda at, ca: False, lambda at, ca: at != "5001"):  # noqa: B007
        with pytest.raises(SystemExit):
            certificates.checks("x", "run")
