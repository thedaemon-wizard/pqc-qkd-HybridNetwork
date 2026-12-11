"""What the all-tabs gate sets to enable a tab's other controls is on that tab.

`scripts/spa_tabs_smoke.py` uses every control a reader can, but a control that
starts disabled until a select has some value would never be pressed: on /pki,
the three ways of breaking a chain that only a composite root has, and the CMS
section's three breaks that only a composite end entity's SignerInfo has. ENABLE_WITH
names, per tab, the select and the value that enable them; this holds each to
the page: the route is registered, the select is labelled so in the page's
source, and the value is one its options carry. Otherwise the table would
silently stop pressing what it was written for.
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


def test_there_is_something_to_enable(gate):
    assert gate.ENABLE_WITH, "ENABLE_WITH is empty: /pki's composite-only controls would never be pressed"


def test_each_select_and_value_is_on_its_page(gate):
    lib = "\n".join(p.read_text(encoding="utf-8") for p in SRC.rglob("*.ts") if ".test." not in p.name)
    for route, settings in gate.ENABLE_WITH.items():
        page = _page_source(route)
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
