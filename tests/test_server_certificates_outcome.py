"""The weekly run of tools/shipped-pairs/certificates.py compares a new record with the old one by `outcome` (checklist row 4.4m.8): every changed answer must show there, and a new
version, other words of an error or a few bytes must not."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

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
    for way in (("servers", "nginx"), ("mail", "Debian 13"), ("openvpn", "Debian 13")):
        record = copy.deepcopy(RECORD)
        del record[way[0]][way[1]]
        assert certificates.outcome(record) != certificates.outcome(RECORD)


def test_every_server_of_the_other_tool_is_given_a_certificate():
    assert list(RECORD["servers"]) == list(certificates.shipped.SERVERS) and list(RECORD["mail"]) == list(certificates.shipped.SYSTEMS)
    assert set(certificates.CLIENTS) | set(certificates.CURL) | {"RabbitMQ", "NATS", "Kafka"} == set(certificates.shipped.SERVERS)
    assert set(certificates.NEEDS) <= set(certificates.shipped.SERVERS)
