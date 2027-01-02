"""scripts/multihop_smoke.py tells a leg that arnika has keyed from one that only answers a ping (VERIFICATION_CHECKLIST.md, row 3.5)."""
import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("multihop_smoke", Path(__file__).resolve().parents[1] / "scripts/multihop_smoke.py")
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)

BOB, CHARLIE, FIRST = "B" * 43 + "=", "C" * 43 + "=", 1798870000
LOG = "\n".join(["2027-01-02T07:06:00.100000001Z [alice] starting arnika at the next 30s wall-clock boundary", "2027-01-02T07:06:01.1Z starting arnika (for bob)", "2027-01-02T07:06:01.2Z starting arnika for charlie",
                 *(f'2027-01-02T07:06:40.123456789Z level=INFO msg="PSK configured on WireGuard interface" peer={p}' for p in (BOB, CHARLIE))])
WRITE = smoke.dt.datetime(2027, 1, 2, 7, 6, 40, 123456, tzinfo=smoke.dt.timezone.utc).timestamp()
GOOD = {"peers": [BOB, CHARLIE], "log": LOG, "handshakes": {BOB: WRITE + 2, CHARLIE: WRITE + 3}, "now": WRITE + 60}


def test_a_chain_whose_legs_are_keyed_passes():
    assert smoke.wrong("alice", **GOOD) == []
    # wg gives whole seconds: a handshake within the second of the write is not before it
    assert smoke.wrong("alice", **GOOD | {"handshakes": {BOB: int(WRITE), CHARLIE: int(WRITE)}}) == []


@pytest.mark.parametrize(("change", "says"), [
    ({"peers": [BOB]}, "1 peers on wg0, not 2"),
    ({"log": LOG.replace(f"peer={CHARLIE}", f"peer={BOB}")}, "arnika wrote no key for the peer CCCCCCCC"),
    ({"handshakes": {BOB: WRITE + 2, CHARLIE: WRITE - 1}}, "no handshake with the peer CCCCCCCC"),
    ({"handshakes": {BOB: WRITE + 2, CHARLIE: 0}}, "no handshake with the peer CCCCCCCC"),
    ({"now": WRITE + 200, "log": LOG + "\n" + LOG.replace("07:06:40", "07:09:50")}, "the last handshake with the peer BBBBBBBB... is 198 s old"),
    ({"now": WRITE + 86400, "handshakes": {BOB: WRITE + 86399, CHARLIE: WRITE + 86399}}, "arnika's last key for the peer BBBBBBBB... is 86400 s old"),
    ({"log": LOG.replace("starting arnika for charlie", "")}, "1 arnika instances started, not 2"),
    ({"log": LOG + "\npeer not found on interface"}, "a peer that wg0 does not have"),
])
def test_each_thing_that_can_be_wrong_is_said(change, says):
    assert any(says in x for x in smoke.wrong("alice", **GOOD | change))
