"""Every container of the stack drops all capabilities and takes back only those named here, each with its reason.

Until 2027-01-02 the VPN nodes had SYS_MODULE. It lets a container load code into the kernel of its host, and nothing in them called it: the kernel
loads its own WireGuard and ESP modules when a tunnel is set up. The services behind the pages had Docker's default set, and used none of it. What is
left was found by taking the rights away one at a time, on Docker Engine 29: ports below 1024 and ping need none there. Since the same week the services
are not root either.
"""
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
#: The VPN nodes set up their tunnels; nothing else has a capability.
ALLOWED = dict.fromkeys(("alice", "bob", "charlie", "alice-ipsec", "bob-ipsec"), {"NET_ADMIN"})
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


#: Images whose containers start as root, and why.
AS_ROOT = {"nodes/alice": "sets up tunnels", "nodes/strongswan": "sets up tunnels", "services/stack-status": "the Docker socket belongs to root on the host"}


def test_the_services_are_not_root():
    """The last USER of an image is the one its container starts as. The two TLS demo images are no part of the stack's own services."""
    for f in sorted([*ROOT.glob("nodes/*/Dockerfile"), *ROOT.glob("services/*/Dockerfile")]):
        users = [x.split()[1] for x in f.read_text(encoding="utf-8").splitlines() if x.startswith("USER ")]
        name = str(f.parent.relative_to(ROOT))
        assert bool(users and users[-1].split(":")[0] not in ("0", "root")) != (name in AS_ROOT), f"{name}: USER {users[-1:]}"
    assert services()["kme-relay"]["user"] == "10001:10001"


def test_no_container_can_reach_the_kernel():
    for f in ROOT.glob("**/docker-compose*.yml"):
        if "submodules" not in f.parts:
            lines = [x for x in f.read_text(encoding="utf-8").splitlines() if not x.lstrip().startswith("#")]
            assert not any("SYS_MODULE" in x or "SYS_ADMIN" in x or "privileged: true" in x for x in lines), f.name
