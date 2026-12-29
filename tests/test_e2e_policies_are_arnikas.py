"""/e2e says what arnika does without a key; the rule must be the pinned arnika's.

`KEY_POLICIES` in `services/webui-frontend/src/lib/sim/e2eSim.ts` lists arnika's MODE values that mix both keys, each with the
keys it cannot go without. Here they are set beside `IsQKDRequired` and `IsPQCRequired` of the pinned `config/config.go`, and
the page's words "the running stack uses the first" beside the default of the compose files.

Self-skips without the arnika submodule; the CI `go` job checks it out.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SIM = ROOT / "services/webui-frontend/src/lib/sim/e2eSim.ts"
ARNIKA = ROOT / "submodules/arnika"


def _policies() -> dict[str, set[str]]:
    block = re.search(r"export const KEY_POLICIES = \{\n(.*?)\n\} as const", SIM.read_text(encoding="utf-8"), re.DOTALL).group(1)
    return {name: set(re.findall(r'"(\w+)"', needs)) for name, needs in re.findall(r"(\w+): \[(.*?)\]", block)}


def _go(path: str) -> str:
    if not (ARNIKA / path).is_file():
        pytest.skip("the arnika submodule is not checked out (git submodule update --init submodules/arnika)")
    return (ARNIKA / path).read_text(encoding="utf-8")


def test_each_policy_needs_the_keys_that_arnika_requires():
    config = _go("config/config.go")
    named = {key: set(re.findall(r'"(\w+)"', re.search(rf"func \(c \*Config\) {fn}\(\) bool \{{\n(.*?)\n\}}", config, re.DOTALL).group(1)))
             for key, fn in (("qkd", "IsQKDRequired"), ("pqc", "IsPQCRequired"))}
    modes = set(re.findall(r'config\.Mode != "(\w+)"', config))
    # PqcOnly reads no QKD key at all: it is mode B on the page.
    assert set(_policies()) == modes - {"PqcOnly"}
    for mode, needs in _policies().items():
        assert needs == {key for key, modes_ in named.items() if mode in modes_}, mode


def test_arnika_closes_the_tunnel_when_a_required_key_is_missing():
    build = re.search(r"func buildPSK\(.*?\n\}\n", _go("main.go"), re.DOTALL).group(0)
    assert re.search(r"if len\(qkd\) == 0 \{\s*if cfg\.IsQKDRequired\(\) \{\s*failure, ", build)
    assert re.search(r"if cfg\.IsPQCRequired\(\) \{\s*failure, ", build)
    assert "invalidate(keyWriter, logger, failure" in build
    # The page: "Without QKD, arnika waits two intervals".
    assert "time.Since(time.Unix(0, lastQKDPSKAt.Load())) < 2*cfg.Interval" in _go("main.go")


def test_the_running_stack_uses_the_first():
    first = next(iter(_policies()))
    defaults = [d for f in ("docker-compose.yml", "docker-compose.strongswan.yml")
                for d in re.findall(r"ARNIKA_MODE: \$\{ARNIKA_MODE:-(\w+)\}", (ROOT / f).read_text(encoding="utf-8"))]
    assert len(defaults) >= 3 and set(defaults) == {first}
