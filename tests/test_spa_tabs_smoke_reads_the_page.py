"""What scripts/spa_tabs_smoke.py reads from the frontend's source is still there.

The every-tab check in CI's frontend-tabs job leaves the shared-gallery checkbox
alone by its label, knows the server-log export by its tooltip and an empty
CSV by what the exporter writes, and measures what a tab left behind on a tab
that runs nothing. If one of those moves, the check either stops running
("could not run", after a build and minutes of Chrome) or, worse for the
gallery, stops leaving it alone. This fails in the Python job instead and
names what moved. It also holds the CI steps that run the check and show that
it can fail.
"""
from __future__ import annotations

import importlib
import importlib.util
import re
import sys
from pathlib import Path

from conftest import ci_jobs, ci_text

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "spa_tabs_smoke.py"
SRC = ROOT / "services/webui-frontend/src"


def _smoke():
    sys.path.insert(0, str(SCRIPT.parent))  # it imports csp_smoke and protocol_lab_smoke beside it
    spec = importlib.util.spec_from_file_location("spa_tabs_smoke", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_literals_it_reads_are_in_the_source():
    lit = _smoke().page_literals()
    assert lit["crash"] == "This page failed to render"
    assert lit["gallery"] == "Also save a copy to the shared gallery"
    assert lit["exportFailed"] == "export failed:"
    assert lit["serverLog"] == "Download rotating server log"
    assert lit["emptyCsv"] == "# empty"
    assert lit["beforeFirst"] == "Before the first step: press Play or Step."


def test_the_toolbar_has_the_three_recording_selects_it_sets_once():
    assert _smoke().toolbar_selects() == [
        "Animation duration (seconds)", "WebM frame rate (fps)", "GIF frame rate (fps)"]


def test_the_quiet_tab_is_a_route_that_starts_nothing():
    """`leave` measures what a left tab still runs on QUIET, against zero."""
    smoke = _smoke()
    app = (SRC / "App.tsx").read_text(encoding="utf-8")
    assert f'<Route path="{smoke.QUIET}" element={{<HIL />}} />' in app
    hil = (SRC / "pages" / "HIL.tsx").read_text(encoding="utf-8")
    for starts in ("setInterval", "setTimeout", "requestAnimationFrame", "WebSocket", "usePoll", "fetch("):
        assert starts not in hil, f"{smoke.QUIET} now uses {starts}: pick another quiet tab"


def test_every_export_button_it_presses_is_one_the_toolbar_draws():
    toolbar = (SRC / "components" / "ExportToolbar.tsx").read_text(encoding="utf-8")
    for label in _smoke().EXPORTS:
        assert re.search(rf">\s*{re.escape(label)}\s*<", toolbar), f"no {label} button in ExportToolbar.tsx"


def test_what_it_never_presses_matches_the_labels_it_must_not():
    smoke = _smoke()
    never = re.compile(smoke.NOT_PRESSED)
    writes = re.compile(smoke.WRITES, re.I)
    for label in ("Logs", "PNG", "JSON", "CSV", "WebM (HQ)", "GIF", "Download plot as a PNG"):
        assert never.match(label), label
    for label in ("restart", "Start", "stop", "Delete", "Remove this export"):
        assert writes.search(label), label
    for label in ("Run", "Step", "Reset", "Restart the round", "Optimize μ / ν (client-side)"):
        assert not never.match(label) and (not writes.search(label) or label.startswith("Restart ")), label


def test_the_replays_it_steps_have_the_buttons_it_looks_for():
    """`figures` finds a replay's Step and Reset by their titles. Reset's goes on after the replay's name, and was
    looked for exactly until 2026-12-04, so no Reset was ever pressed: the titles are read here from the controls."""
    smoke = _smoke()
    controls = (SRC / "components" / "replay" / "ReplayControls.tsx").read_text(encoding="utf-8")
    assert f"title={{`{smoke.REPLAY_STEP_TITLE}${{what}}`}}" in controls
    assert f"title={{`{smoke.REPLAY_RESET_TITLE}${{what}} to before its first step`}}" in controls


def test_the_figures_it_holds_to_their_step_are_drawn_and_move():
    """`figures` holds each figure of SAYS_ITS_STEP to naming its step and fitting a phone, and every figure with
    [data-moves] parts to stopping them under reduced motion. An id no page draws would hold nothing."""
    smoke = _smoke()
    pages = "\n".join(p.read_text(encoding="utf-8") for p in (SRC / "pages").glob("*.tsx"))
    assert smoke.SAYS_ITS_STEP
    for figure in smoke.SAYS_ITS_STEP:
        assert f'id="{figure}"' in pages, f"no page draws the figure {figure}"
    chain = (SRC / "components" / "replay" / "ChainSvg.tsx").read_text(encoding="utf-8")
    assert 'data-moves="pointer"' in chain and 'data-moves="outline"' in chain
    assert "data-layout=" in chain


def test_the_views_it_walks_are_the_ones_the_page_draws():
    """`tabs` holds each tab of VIEWS to its views, and `controls`, `leave`, `exports`, `figures` and `scroll` work in
    each view in turn. The names are the tabs' text and the queries the page's own (src/lib/sim/qkdFamilies.ts): a
    renamed tab would be a finding in CI's frontend-tabs job after a build and minutes of Chrome, and is one here first."""
    smoke = _smoke()
    app = (SRC / "App.tsx").read_text(encoding="utf-8")
    families = (SRC / "lib" / "sim" / "qkdFamilies.ts").read_text(encoding="utf-8")
    page = (SRC / "pages" / "QkdProtocols.tsx").read_text(encoding="utf-8")
    assert set(smoke.VIEWS) == {"/", "/ca", "/tls", "/qkd-protocols", "/protocol-lab", "/cv-qkd"}
    # The two state-only tab pages: their tabs' labels are the source's own.
    assert [n for n, _ in smoke.VIEWS["/protocol-lab"]] == ["Topology: the key relay (simulation)", "Routing on levels (this project's model)"]
    assert smoke.VIEWS["/cv-qkd"] == (("Single-direction CV-QKD + two-way classical communication", ""), ("Single-direction CV-QKD x 2 links (opposite directions)", "?tab=b"),
                                      ("Two-way CV-QKD (two-way quantum layer)", "?tab=c"), ("Key rate and reported results", "?tab=d"))
    for route in smoke.VIEWS:
        assert f'<Route path="{route}"' in app, f"{route} is no longer a route"
    views = smoke.VIEWS["/qkd-protocols"]
    order = re.search(r'export const QKD_VIEWS: readonly QkdView\[\] = \[([^\]]+)\];', families)
    assert order, "QKD_VIEWS moved"
    ids = re.findall(r'"(\w+)"', order.group(1))
    names = dict(re.findall(r'^  (\w+): "([^"]+)",$', families[families.index("export const VIEW_TABS"):], re.M)[:len(ids)])
    param = re.search(r'export const VIEW_PARAM = "(\w+)";', families)
    assert param, "VIEW_PARAM moved"
    # The first view is the one a bare address shows, so it needs no query; the others are named in it.
    assert [name for name, _ in views] == [names[i] for i in ids]
    assert [query for _, query in views] == [""] + [f"?{param.group(1)}={i}" for i in ids[1:]]
    # The page draws them as a tab list with a tab each, which is what the helper in the page looks for.
    assert 'role="tablist"' in page and 'role="tab"' in page and 'role="tabpanel"' in page
    # No other page has a tab list: `tabs` reports one that VIEWS does not name, and so would this.
    tab_pages = {"RunningStack.tsx", "CaLab.tsx", "TlsLab.tsx", "QkdProtocols.tsx", "ProtocolLab.tsx", "CvQkdLab.tsx"}
    drawing = {f.name for f in (SRC / "pages").glob("*.tsx") if re.search(r'role="tablist"|<TabList\b', f.read_text(encoding="utf-8"))}
    assert drawing == tab_pages, "a page has views VIEWS does not name, or one it names has none"
    # One component draws a tab list, for the pages that name it; none draws one inside a page unseen.
    lists = {f.name for f in (SRC / "components").glob("*.tsx") if re.search(r'role="tablist"|<TabList\b', f.read_text(encoding="utf-8"))}
    assert lists == {"TabList.tsx"}, f"{lists} draw a tab list"


def test_the_tabs_of_the_first_page_are_the_ones_it_walks_and_the_old_addresses_open():
    """The tabs of `/`, the four addresses that were pages, and csp_smoke's loads of those tabs, against STACK_TABS."""
    smoke = _smoke()
    lab_map = (SRC / "lib" / "labMap.ts").read_text(encoding="utf-8")
    table = lab_map[lab_map.index("export const STACK_TABS"):]
    drawn = re.findall(r'\{ id: "(\w+)", title: "([^"]+)", kind: "([^"]+)"(?:, was: "([^"]+)")? \}', table[:table.index("];")])
    assert [i for i, *_ in drawn] == ["status", "topology", "keys", "rounds", "rotation", "costs", "logs"]
    # A tab that is not live says so on the tab, and the gate reads the tab's text.
    names = {i: title if kind == "running stack" else f"{title} {kind}" for i, title, kind, _ in drawn}
    assert smoke.VIEWS["/"] == tuple((names[i], f"?tab={i}" if n else "") for n, (i, *_) in enumerate(drawn))
    assert {old: name for old, (name, _) in smoke.MOVED.items()} == {was: names[i] for i, _, _, was in drawn if was}
    csp = importlib.import_module("csp_smoke")
    assert csp.tabs(SRC / "App.tsx") == [f"/{query}" for _, query in smoke.VIEWS["/"] if query]


def test_the_tabs_of_ca_and_tls_are_the_ones_it_walks():
    """/ca's and /tls's tabs against CA_TABS and TLS_TABS: the first needs no query, and each other one is named by its id.
    Both pages keep every tab mounted, and `tabs` holds each to keeping what a reader made there."""
    smoke = _smoke()
    lab_map = (SRC / "lib" / "labMap.ts").read_text(encoding="utf-8")
    for route, name in (("/ca", "CA_TABS"), ("/tls", "TLS_TABS")):
        table = lab_map[lab_map.index(f"export const {name}"):]
        drawn = re.findall(r'\{ id: "(\w+)", title: "([^"]+)" \}', table[:table.index("];")])
        assert len(drawn) > 1, name
        assert smoke.VIEWS[route] == tuple((title, f"?tab={i}" if n else "") for n, (i, title) in enumerate(drawn))
    assert smoke.KEPT == ("/ca", "/tls")


def test_the_view_that_compares_with_the_browser_is_the_one_that_draws_the_button():
    """`crypto` presses the ML-KEM comparison on /tls: its button must be in the tab the table opens."""
    smoke = _smoke()
    page = (SRC / "pages" / "TlsLab.tsx").read_text(encoding="utf-8")
    query = dict(smoke.VIEWS["/tls"])[smoke.BROWSER_CRYPTO["/tls"][0]]
    panel = page[page.index(f'<TabPanel name="tls" id="{query.removeprefix("?tab=")}"'):]
    assert '<BrowserCryptoPanel kind="ml-kem" />' in panel[:panel.index("</TabPanel>")]


def test_it_reads_the_menu_wherever_its_links_are():
    """The menu's links sit under headings since 2026-12-13. The gate reads every link of the navigation by its
    address, in the page's order, so a heading, a group or a badge beside a link changes nothing it does."""
    script = SCRIPT.read_text(encoding="utf-8")
    assert script.count('document.querySelectorAll("#site-nav a")') == 2
    assert """document.querySelectorAll('#site-nav a[aria-current="page"]')""" in script
    assert 'menu = [m["href"] for m in t.call("menu")]' in script
    app = (SRC / "App.tsx").read_text(encoding="utf-8")
    assert 'const NAV_ID = "site-nav";' in app
    assert app.count("{navContents}") == 2


def test_ci_runs_it_and_shows_that_it_can_fail():
    """Three jobs share the phases, `controls` and `choices` in one each of their own, and `random` runs once a week; a phase in none, or in two, fails here."""
    text = ci_text()
    runs = {job: re.findall(r"spa_tabs_smoke\.py --no-sandbox --only (\S+)$", step["run"], re.M)
            for job, spec in ci_jobs().items() for step in spec["steps"] if "spa_tabs_smoke.py" in step.get("run", "") and not {"--policy", "--base"} & set(step["run"].split())}
    assert set(runs) == {"frontend-tabs", "frontend-controls", "frontend-choices"}
    assert (runs["frontend-controls"], runs["frontend-choices"]) == (["controls"], ["choices"])
    phases = [p for only in runs.values() for one in only for p in one.split(",")]
    weekly = (ROOT / ".github/workflows/random-use.yml").read_text(encoding="utf-8")
    phases += re.findall(r"spa_tabs_smoke\.py --no-sandbox --only (\S+) --seed \$\{\{ github\.run_number \}\} --seconds \d+$", weekly, re.M)
    assert re.search(r"^  schedule:\n    - cron: \"\d+ \d+ \* \* \d\"$", weekly, re.M), "the random order no longer runs once a week"
    assert sorted(phases) == sorted(_smoke().PHASES), "a phase of the every-tab check runs in no CI job, or in two"
    assert re.search(r"spa_tabs_smoke\.py --no-sandbox --only tabs --tabs /vpn --policy \"default-src 'self'\"\n"
                     r"\s+rc=\$\?\n\s+test \"\$rc\" -eq 1 ", text)


def test_the_receiver_model_it_ticks_on_the_run_is_the_one_the_page_draws():
    """The `run` phase ticks /cv-qkd's receiver model by the label it reads from the source, and reads what the page's
    line says of a block the linear-range check discards and what the check says with the model off (row 4.4l.20)."""
    smoke = _smoke()
    rcv = smoke.RUNS["/cv-qkd"]["receiver"]
    path, pattern = rcv["option"]
    label = re.search(pattern, (SRC / path).read_text(encoding="utf-8"))
    assert label and label.group(1).startswith("Drive Bob's simulated receiver outside its linear range")
    part = (SRC / path).read_text(encoding="utf-8")
    assert 'type="checkbox" aria-label={RECEIVER_LABEL}' in part
    for marker in ("data-receiver-readout", "data-check-flagged", "data-check-line", "data-receiver-sentence"):
        assert marker in part and marker in smoke.RECEIVER_JS, marker
    view = (SRC / "lib" / "sim" / "cvqkdRunView.ts").read_text(encoding="utf-8")
    for say in (*rcv["discarded_says"], rcv["off_says"]):
        assert say in view, say


def test_the_reconciliation_table_it_reads_is_the_one_the_page_draws():
    """The `run` phase finds /cv-qkd's reconciliation table by the column labels it reads from the component, and by
    markers the component and its probe share; its rows are counted against the JSON the page reads (row 4.4l.49)."""
    smoke = _smoke()
    rc = smoke.RUNS["/cv-qkd"]["reconciliation"]
    found = {key: re.search(rc[key][1], (SRC / rc[key][0]).read_text(encoding="utf-8")) for key in
             ("reference", "run", "not_run")}
    assert all(found.values()), found
    assert found["reference"].group(1) == "HDirac's reference file (its authors' run)"
    assert found["run"].group(1) == "This repository's run ("
    part = (SRC / "components" / "CvQkdReconciliationTable.tsx").read_text(encoding="utf-8")
    for marker in ("data-reconciliation-table", "data-reconciliation-row", 'data-column="reference"', 'data-column="run"'):
        assert marker in part, marker
    for marker in ("table[data-reconciliation-table]", "tr[data-reconciliation-row]", "td[data-column="):
        assert marker in smoke.RECONCILIATION_JS, marker
    assert (SRC / rc["json"]).is_file()


def test_the_key_id_delivery_it_presses_is_the_one_the_page_draws():
    """The `run` phase presses "Deliver one key" and reads its outcome, four step rows and log line by markers the
    component draws (rows 4.4l.56 to 4.4l.58)."""
    smoke = _smoke()
    script = SCRIPT.read_text(encoding="utf-8")
    part = (SRC / "components" / "KeyDeliverySection.tsx").read_text(encoding="utf-8")
    lib = (SRC / "lib" / "sim" / "keyDelivery.ts").read_text(encoding="utf-8")
    for marker in ("data-key-delivery-outcome", "data-key-delivery-steps", "data-key-delivery-log"):
        assert marker in part and marker in smoke.KEYDELIVERY_JS, marker
    assert "data-key-delivery-note" in part
    assert 'export const DELIVER_LABEL = "Deliver one key";' in part
    assert "textContent.trim() === 'Deliver one key'" in script
    assert 'useState<DeliveryScenario>("both")' in part and 'useState<DeliveryPolicy>("sentinel")' in part
    for said in ("[SECURITY DEGRADED]", "QKD: shared secret from key_ID"):
        assert said in lib, said
    assert "16-zero-byte sentinel" in part
    page = (SRC / "pages" / "CvQkdLab.tsx").read_text(encoding="utf-8")
    assert "<KeyDeliverySection block={run.state.blocks} />" in page


def test_the_recordings_phase_reads_the_animation_exports_it_records():
    """`recordings` presses GIF and WebM on each /cv-qkd saved target and checks their frames (rows 4.4l.59 to
    4.4l.62). It relies on the exporters copying each element's live transform/opacity into the serialised frame and
    drawing the WebM's first frame before opening captureStream; losing either brings back the 2026-12-22 bug."""
    smoke = _smoke()
    assert "recordings" in smoke.PHASES and smoke.PHASES["recordings"] is smoke.check_recordings
    exp = (SRC / "lib" / "exporters.ts").read_text(encoding="utf-8")
    assert "function copySvgMotion(src: Element, dst: Element)" in exp
    assert "copySvgMotion(svg, clone);" in exp and exp.index("copySvgMotion(svg, clone);") < exp.index("new XMLSerializer().serializeToString(clone)")
    assert "await drawFrame();\n  const stream = captureStream.call(canvas, fps)" in exp
    page = (SRC / "pages" / "CvQkdLab.tsx").read_text(encoding="utf-8")
    assert 'const SAVED_LABEL = "What PNG, the recordings and CSV save";' in page
    assert 'type Saved = "run" | "coexistence";' in page
    names = re.search(r'Record<Saved, string> = \{([^}]+)\}', page).group(1)
    assert 'run:' in names and 'coexistence:' in names
    assert '(Object.keys(SAVED_NAMES) as Saved[])' in page
    toolbar = (SRC / "components" / "ExportToolbar.tsx").read_text(encoding="utf-8")
    assert re.search(r">\s*WebM \(HQ\)\s*<", toolbar) and re.search(r">\s*GIF\s*<", toolbar)
    script = SCRIPT.read_text(encoding="utf-8")
    assert 'press_export(t, "GIF", bad, 25)' in script and 'press_export(t, "WebM (HQ)", bad, 25)' in script
    assert "const analyzeGif = async (b) =>" in smoke.HELPER and 'analyze_webm(t.cdp, f["webmB64"])' in script


def test_the_motion_phase_reads_what_cv_qkd_draws():
    """`motion` reads each /cv-qkd tab's status line, run log, step counters and frame counters by markers the page and
    its figures draw, presses the run bar's four buttons by label, and saves screenshots CI uploads; a renamed marker
    would leave a phase that measures nothing."""
    smoke = _smoke()
    assert "motion" in smoke.PHASES and smoke.PHASES["motion"] is smoke.check_motion
    assert set(smoke.MOTION_TABS) == {"a", "b", "c"}
    page = (SRC / "pages" / "CvQkdLab.tsx").read_text(encoding="utf-8")
    log = (SRC / "components" / "RunLogTable.tsx").read_text(encoding="utf-8")
    layers = (SRC / "components" / "QkdnLayersFigure.tsx").read_text(encoding="utf-8")
    three = (SRC / "components" / "Scene3dView.tsx").read_text(encoding="utf-8")
    two_way = (SRC / "components" / "CvQkdTwoWaySvg.tsx").read_text(encoding="utf-8")
    run_svg = (SRC / "components" / "CvQkdRunSvg.tsx").read_text(encoding="utf-8")
    motion = (SRC / "lib" / "runMotion.ts").read_text(encoding="utf-8")
    js = smoke.CVQKD_MOTION_JS
    assert "data-run-status={t}" in page and "[data-run-status=" in js
    assert 'role="status"' in page and "data-status={status}" in page
    assert all(f'id="cvqkd-panel-{t}"' in page for t in smoke.MOTION_TABS) and "cvqkd-panel-${tab}" in js
    assert "data-run-log={tab}" in log and "data-run-log-row={r.key}" in log
    assert "data-particle-frames" in layers and "data-frames" in three and "data-motion={motion}" in layers
    for counter in ("data-classical-frames", "data-qdist-frames"):
        assert f'{counter}="0"' in layers and f'w.setAttribute("{counter}"' in layers and f"'{counter}'" in js, counter
    # Tab C's stages that use the classical channel, as the gate holds Qdist to them and the page computes them.
    stages_ts = (SRC / "lib" / "sim" / "cvqkdTwoWayStages.ts").read_text(encoding="utf-8")
    ids = lambda name: re.findall(r'"([a-z-]+)"', re.search(rf"export const {name}[^=]*= \[([^\]]*)\]", stages_ts, re.S).group(1))
    order, classical = ids("TWO_WAY_STAGE_IDS"), ids("CLASSICAL_STAGE_IDS")
    assert classical and all(c in order for c in classical)
    assert tuple(order.index(c) + 1 for c in classical) == smoke.MOTION_TABS["c"]["qdist_stages"] == (7, 8)
    assert "qdist" in smoke.MOTION_TABS["a"]["frames"] and "qdist" in smoke.MOTION_TABS["b"]["frames"]
    assert "qdist" not in smoke.MOTION_TABS["c"]["frames"]  # held to its stages by motion_qdist_stages instead
    assert "data-ticks={ticks}" in two_way and "data-stage={at.stage}" in two_way
    assert "data-block={last ? last.index + 1 : 0}" in run_svg
    assert 'aria-label="Run speed"' in page and 'select[aria-label="Run speed"]' in js
    for said in ('`Running — ${at}`', '`Paused at ${at}`', '"Stopped. Press Run or Step."'):
        assert said in motion, said
    for label in ("▶ Run", "⏸ Pause", "⏭ Step", "⏹ Reset"):
        assert f">{label}</Button>" in page, label
    ci = ci_text()
    assert f"{smoke.SHOTS_ENV}: ${{{{ runner.temp }}}}/cvqkd-motion-screenshots" in ci
    assert "uses: actions/upload-artifact@v7" in ci and "name: cvqkd-motion-screenshots" in ci


def test_the_files_phase_uses_and_reads_what_the_pages_draw():
    """`files` finds a page's controls by their labels, waits for the page's own words and compares columns by name
    (row 4.5.17). One that moved would fail in Chrome after a build; it is named here first."""
    smoke = _smoke()
    assert smoke.PHASES["files"] is smoke.check_files and len(smoke.FILE_CASES) == 13
    source = {f.name: f.read_text(encoding="utf-8") for d in ("pages", "components", "lib") for f in (SRC / d).rglob("*.ts*") if ".test." not in f.name}
    drawn = re.sub(r"\s+", " ", " ".join(source.values())).replace("&apos;", "'")
    for says in ("Enable Eve (intercept-resend)", "the running stack's latest rotation", "New symbols", "compiled into this bundle",
                 "the last ones the running stack answered", "Backend selector", "Run round-trips", "was refused", "Counters for",
                 "Cross-check against @noble", "Round-trip passes in BOTH", "Re-run all checks", "The last request for",
                 "nothing saved: the figure being recorded was closed", "Published network", "Eve on ", "no eavesdropper"):
        assert says in drawn, says
    for href, view, label, _value, stem, column, _want in smoke.CHOICES:
        assert label in drawn and stem in drawn and column in drawn, (href, label, stem, column)
        assert not view or view in [name for name, _ in smoke.VIEWS[href]], view
    for marker in ('data-stage={s.id}', "data-run-line", 'id="protocol-lab-panel-levels"', "data-row={rowKey(c)}"):
        assert marker in drawn, marker
    assert smoke.page_kinds()["/bb84"] == "simulation" and set(smoke.page_kinds()) == set(re.findall(r'<Route path="(/[\w-]*)"', source_app()))


def source_app() -> str:
    return (SRC / "App.tsx").read_text(encoding="utf-8")


def test_the_form_of_a_csv_is_checked():
    problems = _smoke().csv_problems
    assert problems('a,b\n1,"x, ""y"""\n-2.5,+1e-3\n') == []
    assert any("cells" in p for p in problems("a,b\n1\n"))
    assert any("column" in p for p in problems("a,a\n1,2\n"))
    assert any("formula" in p for p in problems("a\n=1+1\n"))
    assert any("undefined" in p for p in problems("a\nundefined\n"))
