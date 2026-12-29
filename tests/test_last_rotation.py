"""/api/vpn/last-rotation gives the times of the latest key rotation, from both nodes' logs, and no word of them.

From the public route through stack-status's own handler to a fake Docker client whose containers logged a made-up rotation.
"""
from __future__ import annotations

import importlib
import json

import pytest
from conftest import load_service_app, load_stack_status_main, stack_status_client
from fastapi.testclient import TestClient
from test_rotation_timeline import raw_logs, recorded

pytest.importorskip("docker")
contract = load_stack_status_main().contract
load_service_app("webui-backend", "webui_backend_app")
_main = importlib.import_module("webui_backend_app.main")

SECRET = "2026-12-29T03:00:30.500000000Z Arnika PSK:   PSKpskKEYplaceholder00000000000000000000000="


class _Docker:
    """`logs` by container name; every read is recorded."""

    def __init__(self, logs: dict[str, str]):
        self.reads: list[tuple[str, dict]] = []
        outer = self

        class _Containers:
            def get(self, name: str):
                if name not in logs:
                    raise RuntimeError(f"No such container: {name}")

                class _C:
                    def logs(self, **kw):
                        outer.reads.append((name, kw))
                        return logs[name].encode()
                return _C()

        self.containers = _Containers()


def _get(logs: dict[str, str], lane: str):
    fake = _Docker(logs)
    _main._pure_cache.clear()
    had = getattr(_main.app.state, "stack_status", None)
    _main.app.state.stack_status = stack_status_client(fake)
    try:
        return TestClient(_main.app).get(f"/api/vpn/last-rotation?lane={lane}"), fake
    finally:
        _main.app.state.stack_status = had


def _two(lane: str) -> dict[str, str]:
    """Two rotations, the second slower, and a line that must not leave."""
    first, second = raw_logs(lane, recorded(lane)), raw_logs(lane, {k: v * 2 if v > 0 else v for k, v in recorded(lane).items()}, "2026-12-29T03:01:00")
    return {name: "\n".join([first[n], SECRET, second[n]]) for n, name in zip("ab", contract.LANES[lane], strict=True)}


@pytest.mark.parametrize("lane", contract.LANES)
def test_the_latest_of_two_rotations_with_its_times(lane):
    r, fake = _get(_two(lane), lane)
    body = r.json()
    assert r.status_code == 200 and body["error"] is None and body["lane"] == lane
    assert body["at_ms"] == 1_798_513_261_000  # 03:01:01 UTC, the second key_ID
    times = recorded(lane)
    assert list(body["steps"]) == list(times)
    for step, ms in times.items():
        assert abs(body["steps"][step]["ms"] - (ms * 2 if ms > 0 else ms)) < 0.02, step
    assert [n for n, _ in fake.reads] == list(contract.LANES[lane])
    assert all(kw["tail"] == contract.ROTATION_MAX_LINES and "since" in kw for _, kw in fake.reads)


@pytest.mark.parametrize("lane", contract.LANES)
def test_only_names_of_steps_and_numbers_leave(lane):
    r, _ = _get(_two(lane), lane)
    steps = r.json()["steps"]
    assert set(steps) == set(recorded(lane))
    assert all(set(v) <= {"ms", "bytes"} and all(isinstance(x, (int, float)) for x in v.values()) for v in steps.values())
    assert "PSK" not in r.text and "key_id" not in r.text and "packet" not in r.text


def test_a_rotation_that_is_not_complete_is_not_given():
    logs = _two("ipsec")
    logs["bob-ipsec"] = "\n".join(x for x in logs["bob-ipsec"].splitlines() if "IKE_AUTH response" not in x)
    body = _get(logs, "ipsec")[0].json()
    assert body["steps"] is None and body["at_ms"] is None
    assert body["error"] == f"no complete key rotation in the last {contract.ROTATION_LOOK_BACK_S} s"


def test_a_missing_node_and_an_unknown_lane_say_so():
    body = _get({"alice": ""}, "wireguard")[0].json()
    assert body["steps"] is None and "No such container: bob" in body["error"]
    r, fake = _get(_two("ipsec"), "caddy")
    assert r.status_code == 404 and "unknown lane" in json.dumps(r.json()) and fake.reads == []
