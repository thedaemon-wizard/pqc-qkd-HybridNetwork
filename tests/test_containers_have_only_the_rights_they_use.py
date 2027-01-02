"""Every container of the stack drops all capabilities and takes back only those named here, each with its reason.

Until 2027-01-02 the VPN nodes had SYS_MODULE. It lets a container load code into the kernel of its host, and nothing in them called it: the kernel
loads its own WireGuard and ESP modules when a tunnel is set up. The services behind the pages had Docker's default set, and used none of it. What is
left was found by taking the rights away one at a time, on Docker Engine 29: ports below 1024 and ping need none there.
"""
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
#: capability -> why a container has it
REASONS = {
    "NET_ADMIN": "sets up its tunnels",
    "CHOWN": "nginx gives its folders to the user of its workers",
    "SETGID": "nginx's workers run as a user of their own",
    "SETUID": "nginx's workers run as a user of their own",
}
ALLOWED = {**dict.fromkeys(("alice", "bob", "charlie", "alice-ipsec", "bob-ipsec"), {"NET_ADMIN"}), "webui-frontend": {"CHOWN", "SETGID", "SETUID"}}
#: They write nowhere but into their volumes.
READ_ONLY = {"bb84-kme-a", "bb84-kme-b", "webui-backend", "webui-frontend", "pqc-validator", "stack-status", "qkdnetsim-kme", "kme-relay"}


class _Loader(yaml.SafeLoader):
    """Compose's own tags (`!override`) are read as what stands behind them."""


_Loader.add_multi_constructor("!", lambda loader, _, node: loader.construct_mapping(node) if isinstance(node, yaml.MappingNode)
                              else loader.construct_sequence(node) if isinstance(node, yaml.SequenceNode) else loader.construct_scalar(node))


def services() -> dict[str, dict]:
    """The services that a file of the stack defines by an image or a build; what only changes another is left out."""
    out: dict[str, dict] = {}
    for f in ("docker-compose.yml", "docker-compose.strongswan.yml", "docker-compose.multihop.yml", "docker-compose.qkdnetsim.yml", "deploy/docker-compose.cloud.yml"):
        for name, s in yaml.load((ROOT / f).read_text(encoding="utf-8"), Loader=_Loader)["services"].items():  # noqa: S506 - a SafeLoader
            if ("image" in s or "build" in s) and name != "caddy":  # the public proxy, which an operator may share with other sites
                out[name] = s
    return out


@pytest.mark.parametrize("name", sorted(services()))
def test_a_container_drops_every_right_it_does_not_use(name):
    s = services()[name]
    assert s.get("cap_drop") == ["ALL"], f"{name} keeps Docker's default capabilities"
    assert set(s.get("cap_add", [])) == ALLOWED.get(name, set()), f"{name}: a capability more or less than it has a reason for"
    assert s.get("security_opt") == ["no-new-privileges:true"], f"{name} may gain rights through a setuid file"
    assert not s.get("privileged"), name
    assert bool(s.get("read_only")) == (name in READ_ONLY), name


def test_each_capability_has_its_reason_and_none_reaches_the_kernel():
    assert set().union(*ALLOWED.values()) == set(REASONS)
    for f in ROOT.glob("**/docker-compose*.yml"):
        if "submodules" not in f.parts:
            lines = [x for x in f.read_text(encoding="utf-8").splitlines() if not x.lstrip().startswith("#")]
            assert not any("SYS_MODULE" in x or "SYS_ADMIN" in x or "privileged: true" in x for x in lines), f.name
