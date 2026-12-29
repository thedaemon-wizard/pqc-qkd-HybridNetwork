"""tools/rotation_timeline.py finds the steps of a rotation in made-up logs, and refuses another order.

CI runs the same program on the logs of both running lanes (jobs `wireguard` and `ipsec`); this file is about the reading.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import rotation_timeline as rt  # noqa: E402

LIB = ROOT / "services/webui-frontend/src/lib/rotation"
STEPS = json.loads((LIB / "rotationSteps.json").read_text())
TIMES = json.loads((LIB / "rotationTimes.json").read_text())


def _line(step: dict) -> str:
    """A log line that the step's expression matches."""
    text = re.sub(r"\\\\d\\+", "7", step["log"]) if "\\\\" in step["log"] else step["log"]
    text = re.sub(r"\\d\+", "7", text)
    text = re.sub(r"\\(.)", r"\1", text)
    assert re.search(step["log"], text), step["id"]
    return text


def raw_logs(lane: str, times: dict[str, float], start: str = "2026-12-29T03:00:30") -> dict[str, str]:
    """What `docker logs --timestamps` would give of nodes a and b."""
    out = {"a": [], "b": []}
    for s in STEPS[lane]:
        ms = 1000 + times[s["id"]]
        stamp = f"{start[:-2]}{int(start[-2:]) + int(ms // 1000):02d}.{int(ms % 1000 * 1e6):09d}Z "
        out[s["node"]].append(stamp + ("09[ENC] " if "IKE" in s["log"] else "") + _line(s))
        if "generating IKE" in s["log"]:
            out[s["node"]].append(stamp + "09[NET] sending packet: from x[4500] to y[4500] (300 bytes)")
    return {n: "\n".join(lines) for n, lines in out.items()}


def _logs(lane: str, times: dict[str, float]) -> dict[str, list[tuple[float, str]]]:
    return {n: rt.parse(text) for n, text in raw_logs(lane, times).items()}


def recorded(lane: str) -> dict[str, float]:
    return {k: v["ms"] for k, v in TIMES[lane]["steps"].items()}


def test_it_reads_the_recorded_times_back():
    for lane in rt.NODES:
        found = rt.rotations(STEPS[lane], _logs(lane, recorded(lane)))
        assert len(found) == 1, lane
        assert found[0][0] == 1_798_513_231_000.0  # 03:00:31 UTC on 2026-12-29, when the made-up key_ID was sent
        made = rt.summary(STEPS[lane], found)
        for step, ms in recorded(lane).items():
            assert abs(made["steps"][step]["ms"] - ms) < 0.02, (lane, step)
        assert rt.out_of_order(STEPS[lane], made) == []
    assert made["steps"]["kem-1"]["bytes"] == 300


def test_a_missing_step_is_not_a_rotation():
    logs = _logs("ipsec", recorded("ipsec"))
    logs["b"] = [x for x in logs["b"] if "IKE_AUTH response" not in x[1]]
    assert rt.rotations(STEPS["ipsec"], logs) == []


def test_another_order_is_refused():
    late = {**recorded("wireguard"), "mix-b": 2.9, "set-b": 2.8}
    # Within a node the steps are looked for in order, so a swapped pair leaves the rotation incomplete.
    assert rt.rotations(STEPS["wireguard"], _logs("wireguard", late)) == []
    # Between nodes the medians say it: Alice sets her key long before Bob has set his.
    early = rt.summary(STEPS["wireguard"], rt.rotations(STEPS["wireguard"], _logs("wireguard", {**recorded("wireguard"), "mix-a": 0.5, "set-a": 0.6})))
    assert rt.out_of_order(STEPS["wireguard"], early) == ["set-b (2.98 ms) comes after mix-a (0.5 ms)"]


def test_the_record_has_every_step_of_the_list_in_its_order():
    for lane in rt.NODES:
        assert list(TIMES[lane]["steps"]) == [s["id"] for s in STEPS[lane]]
        assert TIMES[lane]["rotations"] >= 100
        assert rt.out_of_order(STEPS[lane], TIMES[lane]) == []


def test_the_payloads_of_the_ike_messages_are_compared_with_the_list_the_page_shows():
    messages = json.loads((LIB / "ikeMessages.json").read_text())["messages"]
    assert [m["id"] for m in messages] == [s["id"] for s in STEPS["ipsec"] if s["wire"].startswith("IKE_")]
    logs = {n: [(0.0, f"09[ENC] generating {m['exchange']} {'request' if n == 'a' else 'response'} 1 [ {' '.join(m['payloads'])} ]") for m in messages if m["from"] == n]
            for n in "ab"}
    more = [(0.0, "09[ENC] generating IKE_INTERMEDIATE request 1 [ EF(1/2) ]"), (0.0, "09[ENC] generating IKE_AUTH response 2 [ N(AUTH_FAILED) ]")]
    assert rt.other_payloads(messages, {n: lines + more for n, lines in logs.items()}) == []
    # The first SA after a start says that there is no other, and Bob refuses while his configuration is not loaded.
    first = {"a": [(t, line.replace("IDi IDr", "IDi N(INIT_CONTACT) IDr")) for t, line in logs["a"]], "b": [*logs["b"], (0.0, "09[ENC] generating IKE_SA_INIT response 0 [ N(NO_PROP) ]")]}
    assert rt.other_payloads(messages, first) == []
    # A host with one address says so with another notification; a peer that offers no PPK is another configuration.
    one = {n: [(t, line.replace("N(ADD_4_ADDR)", "N(NO_ADD_ADDR)")) for t, line in lines] for n, lines in logs.items()}
    assert rt.other_payloads(messages, one) == []
    without = {**logs, "a": [(t, line.replace(" N(USE_PPK)", "")) for t, line in logs["a"]]}
    assert [x[:26] for x in rt.other_payloads(messages, without)] == ["a sends IKE_SA_INIT with S"]
