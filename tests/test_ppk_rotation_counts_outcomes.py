"""`/api/vpn/ppk-rotations` counts outcomes, and says when it shortened the window.

Measured on the live demo 2026-09-25 (strongSwan 6.1.0, 8.8 days): 25,249
rotations on each node and 16 failed reauthentications. The endpoint reported
the rotations and nothing else, because arnika-vici logs "PPK rotated" when it
queues the reauthentication, before IKE_AUTH runs. And `?window_s=86400`
answered with `window_s: 3600` and no sign that it had been cut.
"""
from __future__ import annotations

import importlib

import pytest
from conftest import load_service_app, stack_status_client
from fastapi.testclient import TestClient

load_service_app("webui-backend", "webui_backend_app")
_main = importlib.import_module("webui_backend_app.main")

LOG = b"""\
2026-09-24T15:15:05Z PPK rotated (id=qkd-bob-23383 len=32)
2026-09-24T15:15:05Z parsed IKE_AUTH response 2 [ N(AUTH_FAILED) ]
2026-09-24T15:15:35Z PPK rotated (id=qkd-bob-23384 len=32)
2026-09-24T15:15:35Z using PPK for PPK_ID 'qkd-bob'
2026-09-24T15:16:05Z PPK rotated (id=qkd-bob-23385 len=32)
2026-09-24T15:16:05Z using PPK for PPK_ID 'qkd-bob'
"""


class _C:
    def logs(self, **_):
        return LOG


class _Docker:
    class containers:
        @staticmethod
        def get(_name):
            return _C()


def _use(docker_client) -> None:
    """Serve the routes from stack-status's own handler, reading `docker_client`."""
    _main.app.state.stack_status = stack_status_client(docker_client)


@pytest.fixture
def client(monkeypatch):
    # The counts come from stack-status's /v1/log-window, which imports the
    # Docker SDK; the CI python job installs it.
    pytest.importorskip("docker")
    monkeypatch.setattr(_main, "_rotation_sample", {})
    with TestClient(_main.app) as c:
        prev = _main.app.state.stack_status
        _use(_Docker())
        try:
            yield c
        finally:
            _main.app.state.stack_status = prev


def test_counts_failures_and_applications_not_only_attempts(client):
    body = client.get("/api/vpn/ppk-rotations?window_s=600").json()
    for node in ("alice-ipsec", "bob-ipsec"):
        n = body["nodes"][node]
        assert n["count"] == 3
        assert n["auth_failed"] == 1
        assert n["ppk_applied"] == 2
        # attempts = applied + failed, as on the live demo (25,249 = 25,234 + 16 - 1)
        assert n["count"] == n["ppk_applied"] + n["auth_failed"]
    assert set(body["counts"]) == {"count", "auth_failed", "ppk_applied"}


# The same three rotations as arnika writes them at f4cf9ba and 0bb8401; from
# #60 on, at the pin (6210bd8, v2.0.0) too, each record ends with role= instead
# of arnika_id=, which the counters do not read, and on an IPsec node a charon
# thread prefix can stand before a record (SLOG_LOG_AT_THE_PIN below). It logs through log/slog, and the VICI adapter's log.Printf
# reaches the slog handler through the standard library's bridge, so each
# adapter line arrives as the msg="..." value of a key=value record. The
# counters must not depend on which arnika wrote the log: the before/after
# comparison of 3a8cc13 and f4cf9ba reads both.
SLOG_LOG = b"""\
2026-09-26T12:00:05.001Z time=2026-09-26T12:00:05.001Z level=INFO msg="[INFO] [VICI] PPK rotated (id=qkd-bob-23383 ppk_id=ppk-qkd@pqcqkd.local bytes=32)" arnika_id=11
2026-09-26T12:00:05.003Z 07[ENC] parsed IKE_AUTH response 2 [ N(AUTH_FAILED) ]
2026-09-26T12:00:35.001Z time=2026-09-26T12:00:35.001Z level=INFO msg="[INFO] [VICI] PPK rotated (id=qkd-bob-23384 ppk_id=ppk-qkd@pqcqkd.local bytes=32)" arnika_id=11
2026-09-26T12:00:35.002Z 12[CFG] using PPK for PPK_ID 'ppk-qkd@pqcqkd.local'
2026-09-26T12:01:05.001Z time=2026-09-26T12:01:05.001Z level=INFO msg="[INFO] [VICI] PPK rotated (id=qkd-bob-23385 ppk_id=ppk-qkd@pqcqkd.local bytes=32)" arnika_id=11
2026-09-26T12:01:05.002Z 12[CFG] using PPK for PPK_ID 'ppk-qkd@pqcqkd.local'
"""
# The same rotations in the pin's form: each record ends with the node's fixed
# role, and the second follows a charon thread prefix on its line, as
# alice-ipsec wrote some of its records at 6210bd8 on 2026-12-11.
SLOG_LOG_AT_THE_PIN = (SLOG_LOG.replace(b" arnika_id=11\n", b" role=primary\n")
                       .replace(b"12:00:35.001Z time=", b"12:00:35.001Z 13[IKE] time="))


@pytest.mark.parametrize("log", [SLOG_LOG, SLOG_LOG_AT_THE_PIN], ids=["arnika_id", "role"])
def test_the_pinned_arnikas_slog_records_count_the_same(client, monkeypatch, log):
    assert log.count(b"PPK rotated") == 3

    class Slog:
        def logs(self, **_):
            return log

    class Docker:
        class containers:
            @staticmethod
            def get(_name):
                return Slog()

    _use(Docker())
    body = client.get("/api/vpn/ppk-rotations?window_s=600").json()
    for node in ("alice-ipsec", "bob-ipsec"):
        n = body["nodes"][node]
        assert (n["count"], n["distinct_ids"], n["auth_failed"], n["ppk_applied"]) == (3, 3, 1, 2)


def test_a_clamped_window_says_so(client):
    body = client.get("/api/vpn/ppk-rotations?window_s=86400").json()
    assert body["window_s"] == _main.ROTATION_WINDOW_MAX_S
    assert body["requested_window_s"] == 86400
    assert body["capped"] is True
    # And the cached answer for the same window still reports its own request.
    again = client.get("/api/vpn/ppk-rotations?window_s=600").json()
    assert again["requested_window_s"] == 600 and again["capped"] is False


def test_could_not_look_is_not_zero(monkeypatch, client):
    class Broken:
        class containers:
            @staticmethod
            def get(_name):
                raise RuntimeError("no such container")
    _use(Broken())
    body = client.get("/api/vpn/ppk-rotations?window_s=60").json()
    n = body["nodes"]["alice-ipsec"]
    assert n["auth_failed"] is None and n["ppk_applied"] is None and n["count"] is None
    assert n["error"]


def test_the_window_asked_of_stack_status_is_the_one_reported(client):
    """The backend clamps, reports the clamp, and asks stack-status for exactly
    that window -- which stack-status bounds by the same contract constant."""
    seen: list[dict] = []

    class Recording:
        class containers:
            @staticmethod
            def get(_name):
                class _Log:
                    def logs(self, **kw):
                        seen.append(kw)
                        return LOG
                return _Log()

    _use(Recording())
    body = client.get("/api/vpn/ppk-rotations?window_s=86400").json()
    assert body["window_s"] == _main.ROTATION_WINDOW_MAX_S == _main.stack_contract.LOG_WINDOW_MAX_S
    # One windowed read per IPsec node, both streams. Its `tail` only keeps Docker
    # from reading the log from its start: a window that reaches it is an error.
    assert len(seen) == 2
    assert all(set(kw) == {"since", "stdout", "stderr", "tail"} for kw in seen), seen
    assert {kw["tail"] for kw in seen} == {_main.stack_contract.LOG_WINDOW_MAX_LINES}


def test_without_stack_status_each_node_says_it_is_not_available_here(client):
    _main.app.state.stack_status = None
    body = client.get("/api/vpn/ppk-rotations?window_s=120").json()
    for node in ("alice-ipsec", "bob-ipsec"):
        n = body["nodes"][node]
        assert n["count"] is None
        assert n["error"].startswith("container logs are not available on this deployment"), n
