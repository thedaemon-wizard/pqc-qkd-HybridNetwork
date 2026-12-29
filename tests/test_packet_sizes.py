"""tools/packet_sizes.py picks the tunnel's data packets out of what leaves a node, and CI holds /vpn's record to a running stack."""
import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("packet_sizes", ROOT / "tools" / "packet_sizes.py")
ps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ps)

ESP, WG = "c8b4fbd3000000010000000000000001", "04000000a1b2c3d40100000000000000"


def test_keepalives_ike_and_handshakes_are_not_data():
    ike, handshake = "00000000" + ESP[8:], "01000000" + WG[8:]
    assert ps.is_data("ipsec", ESP) and not ps.is_data("ipsec", ike) and not ps.is_data("ipsec", "ff")
    assert ps.is_data("wireguard", WG) and not ps.is_data("wireguard", handshake) and not ps.is_data("wireguard", "")


def test_the_size_is_the_one_that_every_ping_had():
    seen = [("eth0", 220, WG)] * 3 + [("wg0", 156, WG)] * 3 + [("eth0", 60, WG), ("eth0", 176, "01000000" + WG[8:])]
    assert ps.sizes("wireguard", seen) == {"eth0": 220, "wg0": 156}
    assert ps.sizes("wireguard", seen[:2]) == {}, "two of three pings do not make a size"
    assert ps.sizes("wireguard", seen + [("eth0", 236, WG)] * 3) == {"wg0": 156}, "two sizes are none"


def test_a_size_that_differs_or_never_came_is_reported():
    record = json.loads(ps.RECORD.read_text())
    assert ps.differences({"ipsec": record["ipsec"]}, record) == []
    for wrong in (152, None):
        made = {"ipsec": [{"inner": 84, "wire": wrong}, *record["ipsec"][1:]]}
        assert len(ps.differences(made, record)) == 1


def test_the_record_has_the_sizes_that_the_tool_sends():
    record = json.loads(ps.RECORD.read_text())
    assert {lane: tuple(r["inner"] for r in record[lane]) for lane in ps.LANES} == {lane: sizes for lane, (_, _, sizes) in ps.LANES.items()}


def test_ci_compares_both_lanes_with_the_record():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert sorted(set(re.findall(r"tools/packet_sizes\.py --lane (\w+) --check", ci))) == ["ipsec", "wireguard"]
