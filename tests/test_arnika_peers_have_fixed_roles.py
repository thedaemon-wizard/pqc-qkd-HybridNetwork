"""Every pair of peered arnika instances has one PRIMARY and one BACKUP, fixed by configuration.

Since arnika #60 the role is not elected per interval: an instance given SERVER_ADDRESS (the peer's
host:port) is the PRIMARY and sends every exchange, an instance given LISTEN_ADDRESS is the BACKUP and
only answers, and arnika refuses both or neither. ARNIKA_ID is no longer read. So each pair must have
exactly one of each, the PRIMARY must point at the BACKUP's service and listening port, and no compose
file may still set ARNIKA_ID.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# (primary service, backup service, compose file); alice's second instance for the charlie leg is
# started by nodes/alice/entrypoint.sh as the PRIMARY, from ARNIKA_EXTRA_PEERS.
PAIRS = [
    ("alice", "bob", "docker-compose.yml"),
    ("alice-ipsec", "bob-ipsec", "docker-compose.strongswan.yml"),
]


def _service(compose: str, name: str) -> str:
    text = (ROOT / compose).read_text(encoding="utf-8")
    m = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z0-9][a-z0-9-]*:\n|\Z)", text, re.S | re.M)
    assert m, f"{compose} has no service {name}"
    return m.group(1)


def _addr(body: str, key: str) -> str | None:
    m = re.search(rf"^\s+{key}:\s*(\S+)\s*$", body, re.M)
    return m.group(1) if m else None


def test_each_pair_has_one_primary_pointing_at_one_backup():
    for primary, backup, compose in PAIRS:
        p, b = _service(compose, primary), _service(compose, backup)
        assert _addr(p, "SERVER_ADDRESS") and not _addr(p, "LISTEN_ADDRESS"), f"{primary} in {compose} is not a PRIMARY"
        assert _addr(b, "LISTEN_ADDRESS") and not _addr(b, "SERVER_ADDRESS"), f"{backup} in {compose} is not a BACKUP"
        host, port = _addr(p, "SERVER_ADDRESS").rsplit(":", 1)
        assert host == backup, f"{primary} sends to {host}, not to its BACKUP {backup}"
        assert _addr(b, "LISTEN_ADDRESS").rsplit(":", 1)[1] == port, f"{backup} does not listen on the port {primary} sends to"


def test_charlie_is_the_backup_of_alices_second_instance():
    charlie = _service("docker-compose.multihop.yml", "charlie")
    assert _addr(charlie, "LISTEN_ADDRESS") and not _addr(charlie, "SERVER_ADDRESS")
    peers = re.search(r'ARNIKA_EXTRA_PEERS:\s*"([^"]+)"', (ROOT / "docker-compose.multihop.yml").read_text(encoding="utf-8")).group(1)
    assert peers == f"charlie@charlie:{_addr(charlie, 'LISTEN_ADDRESS').rsplit(':', 1)[1]}"


def test_no_compose_file_or_example_still_sets_arnika_id():
    for f in [*ROOT.glob("docker-compose*.yml"), ROOT / ".env.example", ROOT / "deploy" / ".env.example"]:
        assert not re.search(r"^\s*ARNIKA_ID\w*\s*[:=]", f.read_text(encoding="utf-8"), re.M), f"{f.name} still sets ARNIKA_ID"
