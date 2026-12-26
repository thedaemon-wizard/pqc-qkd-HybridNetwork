"""What the all-tabs gate sets to enable a tab's other controls is on that tab.

`scripts/spa_tabs_smoke.py` uses every control a reader can, but a control that
starts disabled until a select has some value would never be pressed: on /pki,
the three ways of breaking a chain that only a composite root has, and the CMS
section's three breaks that only a composite end entity's SignerInfo has. ENABLE_WITH
names, per tab and view, the select and the value that enable them; this holds each to
the page: the route is registered, the view is one the gate walks, the select is labelled so in the page's
source or in a component the page imports, and the value is one its options
carry. Otherwise the table would silently stop pressing what it was written for.
"""
from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
SRC = ROOT / "services" / "webui-frontend" / "src"
APP = (SRC / "App.tsx").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def gate():
    sys.path.insert(0, str(SCRIPTS))  # it imports csp_smoke and protocol_lab_smoke beside it
    try:
        spec = importlib.util.spec_from_file_location("spa_tabs_smoke_under_test", SCRIPTS / "spa_tabs_smoke.py")
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        yield mod
    finally:
        sys.modules.pop("spa_tabs_smoke_under_test", None)
        sys.path.remove(str(SCRIPTS))


def _page_source(route: str) -> str:
    m = re.search(rf'<Route path="{re.escape(route)}" element=\{{<(\w+) />\}} />', APP)
    assert m, f"{route} is not a registered route"
    return (SRC / "pages" / f"{m.group(1)}.tsx").read_text(encoding="utf-8")


def _page_and_its_components(route: str) -> str:
    """The page's source and that of each component it imports: a select may be a component's."""
    page = _page_source(route)
    parts = [page]
    for name in re.findall(r'from "\.\./components/(\w+)";', page):
        parts.append((SRC / "components" / f"{name}.tsx").read_text(encoding="utf-8"))
    return "\n".join(parts)


def test_there_is_something_to_enable(gate):
    assert gate.ENABLE_WITH, "ENABLE_WITH is empty: /pki's composite-only controls would never be pressed"


def test_each_select_and_value_is_on_its_page(gate):
    lib = "\n".join(p.read_text(encoding="utf-8") for p in SRC.rglob("*.ts") if ".test." not in p.name)
    named = {gate.label_of(route, view): route for route, views in gate.VIEWS.items() for view, _ in views}
    for where, settings in gate.ENABLE_WITH.items():
        # A page with views is named with one of them: the gate looks a view up by that label, and would skip any other.
        route = named.get(where, where)
        assert (route in gate.VIEWS) == (where in named), f"{where} names no view the gate walks"
        page = _page_and_its_components(route)
        for label, value in settings:
            assert f'"{label}"' in page, f"{route} labels no select {label!r}"
            assert f'"{value}"' in page or f'"{value}"' in lib, f"no option of {route} is {value!r}"


def test_the_pki_values_are_composites_and_enable_the_composite_only_controls(gate):
    settings = dict(gate.ENABLE_WITH["/pki"])
    assert list(settings) == ["Root algorithm", "End-entity algorithm"]
    composite = (SRC / "lib" / "pki" / "composite.ts").read_text(encoding="utf-8")
    for value in settings.values():
        assert re.search(rf'row\(\d+, "{re.escape(value)}"', composite), f"{value} is not one of RFC 10073's composites"
    # the root: the three ways of breaking a chain that only a composite root has
    build = (SRC / "lib" / "pki" / "build.ts").read_text(encoding="utf-8")
    assert len(re.findall(r"compositeRoot: true", build)) == 3
    assert "disabled={t.compositeRoot && !compositeRoot}" in _page_source("/pki")
    # the end entity: the CMS section's three breaks of a composite SignerInfo
    panel = (SRC / "components" / "CmsSignedPanel.tsx").read_text(encoding="utf-8")
    assert len(re.findall(r'for: "composite"', panel)) == 3
    assert '(b.for === "composite" && !composite)' in panel


def test_the_tls_values_enable_the_share_and_client_breaks_and_the_group_choices_retry_button(gate):
    assert gate.ENABLE_WITH["/tls [Handshake]"] == (("Group", "SecP256r1MLKEM768"), ("Client certificate", "client-auth"))
    assert gate.ENABLE_WITH["/tls [Group choice and retry]"] == (("Server's groups", "p256"),)
    # The two breaks of the client's answer are off until it sends a certificate the server accepts.
    handshake = (SRC / "lib" / "tls" / "handshake.ts").read_text(encoding="utf-8")
    assert len(re.findall(r'for: "client", stops', handshake)) == 2
    assert 't.for === "client" && (clientSends === "client-auth"' in handshake
    assert "disabled={!tamperApplies(t, group, sends)}" in _page_source("/tls")
    panel = (SRC / "components" / "GroupChoicePanel.tsx").read_text(encoding="utf-8")
    # The select and its option are the group choice's, and the page hands the panel somewhere to send a retry.
    assert 'aria-label="Server\'s groups"' in panel
    assert '{ id: "p256", label: "P-256 only", groups: ["secp256r1"] }' in panel
    assert "<GroupChoicePanel onRetry={" in _page_source("/tls")
    # The button is off unless the outcome is a HelloRetryRequest the page can run; the panel starts on a server that
    # answers the default client at once, so only the setting above turns it on (held on the TypeScript side by
    # helloRetryPanelShowsTheRetry.test.ts).
    assert "<Button disabled={!!unavailable}" in panel
    assert 'useState("p384-x25519")' in panel and 'useState<ServerPolicy>("client-order")' in panel
