"""`PQC_PROVIDER` selects one of the two TLS lanes, and is refused otherwise.

`PQC_PROVIDER` was once a claim with nothing behind it: the docs said it
selected which TLS image ran, cited RFC 7696 for it, and no compose file ran
either image. It was withdrawn on 2026-08-21, and since 2026-12-12 it is real:
`docker-compose.tls.yml` has one service, `pqc-tls`, which extends the entry of
`services/pqc-tls-demo/pqc-providers.yml` that the variable names. These are the
properties of that shape a later edit could quietly break:

  * the variable is the whole of the entry's name, so a value can match only
    an entry spelled exactly that way, and `:?` refuses it unset or empty;
  * the lanes file has the two entries and nothing else, each built from a
    Dockerfile that exists and tagged as `make pqc-tls-demo-both` tags it;
  * the lane is behind a profile, publishes no port, and sits on an internal
    network of its own;
  * nothing the public demo runs loads either file;
  * CI runs the end-to-end check (scripts/check_pqc_provider_switch.sh) and
    `make up-tls` loads the file it checks.

Where Docker Compose is installed, `docker compose config` is also asked what
it makes of each value. The end-to-end check, which starts both lanes and tells
them apart over a handshake, is CI's `tls-demo` job (row 4.4g.33).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from test_compose_env_is_read_by_something import _ComposeLoader

REPO = Path(__file__).resolve().parents[1]
OVERLAY = REPO / "docker-compose.tls.yml"
LANES = REPO / "services" / "pqc-tls-demo" / "pqc-providers.yml"
LANES_REL = "services/pqc-tls-demo/pqc-providers.yml"
SELECTOR = "${PQC_PROVIDER:?set PQC_PROVIDER to oqs or native}"


def _load(p: Path) -> dict:
    return yaml.load(p.read_text(encoding="utf-8"), Loader=_ComposeLoader) or {}


def _service() -> dict:
    services = _load(OVERLAY).get("services") or {}
    assert list(services) == ["pqc-tls"], f"{OVERLAY.name} defines {list(services)}"
    return services["pqc-tls"]


def test_the_variable_is_the_whole_name_of_the_lane():
    ext = _service().get("extends") or {}
    assert ext.get("file") == LANES_REL
    # No prefix or suffix around the variable: with one, a value could be
    # completed into a lane name it does not spell.
    assert ext.get("service") == SELECTOR


def test_there_are_two_lanes_and_each_builds_what_make_builds():
    lanes = _load(LANES).get("services") or {}
    assert sorted(lanes) == ["native", "oqs"]
    makefile = (REPO / "Makefile").read_text(encoding="utf-8")
    for name, dockerfile in (("oqs", "Dockerfile.oqs-provider"), ("native", "Dockerfile.openssl35-native")):
        lane = lanes[name]
        build = lane["build"]
        assert (LANES.parent / build["context"]).resolve() == REPO, name
        assert build["dockerfile"] == f"services/pqc-tls-demo/{dockerfile}", name
        assert (REPO / build["dockerfile"]).is_file(), name
        assert lane["image"] == f"pqcqkd/pqc-tls-demo-{name}:local", name
        assert f"docker build -t {lane['image']} -f {build['dockerfile']} ." in makefile, (
            f"make pqc-tls-demo-both no longer builds {lane['image']} from {build['dockerfile']}; "
            "make up-tls would then build a different image from the one it says it runs")
        # The lanes file only defines; where the lane runs and as what is the
        # overlay's alone.
        assert set(lane) == {"build", "image"}, f"{name} sets {sorted(set(lane) - {'build', 'image'})}"


def test_the_lane_starts_only_when_asked_and_publishes_nothing():
    svc = _service()
    assert svc.get("profiles") == ["tls"]
    assert svc.get("container_name") == "pqc-tls"
    assert not svc.get("ports") and not svc.get("expose")
    assert list(svc.get("networks") or {}) == ["tls-net"]
    assert svc.get("read_only") is True and svc.get("cap_drop") == ["ALL"]
    nets = _load(OVERLAY).get("networks") or {}
    assert list(nets) == ["tls-net"] and nets["tls-net"].get("internal") is True


def test_nothing_the_public_demo_runs_loads_it():
    for p in sorted((REPO / "deploy").rglob("*")):
        if p.is_file() and p.suffix != ".md":
            text = p.read_text(encoding="utf-8", errors="ignore")
            assert "docker-compose.tls.yml" not in text and "pqc-providers.yml" not in text, p


def test_ci_runs_the_check_and_make_loads_the_file():
    ci = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "sh scripts/check_pqc_provider_switch.sh" in ci
    assert (REPO / "scripts" / "check_pqc_provider_switch.sh").is_file()
    makefile = (REPO / "Makefile").read_text(encoding="utf-8")
    recipe = re.search(r"^up-tls:.*\n\t(.+)$", makefile, re.M)
    assert recipe, "make up-tls is gone"
    assert "-f docker-compose.tls.yml --profile tls up" in recipe.group(1)
    assert "PQC_PROVIDER='$(PQC_PROVIDER)'" in recipe.group(1), (
        "make up-tls must hand PQC_PROVIDER to compose as given: compose is what refuses a wrong value, "
        "and a default here would turn a missing choice into a silent one")




def _config(value: str | None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "PQC_PROVIDER"}
    if value is not None:
        env["PQC_PROVIDER"] = value
    return subprocess.run(
        ["docker", "compose", "--env-file", "/dev/null", "-f", str(OVERLAY), "--profile", "tls",
         "config", "--format", "json"],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=60)


def _has_compose() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "compose", "version"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


needs_compose = pytest.mark.skipif(not _has_compose(), reason="Docker Compose is not installed")


@needs_compose
@pytest.mark.parametrize("value", ["oqs", "native"])
def test_compose_resolves_each_lane_to_its_image(value):
    r = _config(value)
    assert r.returncode == 0, r.stderr
    services = json.loads(r.stdout)["services"]
    assert list(services) == ["pqc-tls"]
    assert services["pqc-tls"]["image"] == f"pqcqkd/pqc-tls-demo-{value}:local"


@needs_compose
@pytest.mark.parametrize("value, message", [
    (None, "required variable PQC_PROVIDER is missing a value: set PQC_PROVIDER to oqs or native"),
    ("", "required variable PQC_PROVIDER is missing a value: set PQC_PROVIDER to oqs or native"),
    ("wolfssl", f'service "wolfssl" not found in {LANES_REL}'),
    ("Native", f'service "Native" not found in {LANES_REL}'),
])
def test_compose_refuses_any_other_value(value, message):
    r = _config(value)
    assert r.returncode != 0, f"PQC_PROVIDER={value!r} was accepted:\n{r.stdout}"
    assert message in r.stderr, r.stderr
