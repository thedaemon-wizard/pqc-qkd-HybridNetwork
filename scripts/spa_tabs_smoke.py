#!/usr/bin/env python3
"""Walk every tab of the SPA in headless Chrome and use every control on it.

scripts/csp_smoke.py opens each route once; scripts/protocol_lab_smoke.py plays
the Protocol Lab in depth. This is the breadth between them. It reaches each tab
by its link in the site's menu, as a reader does, on the same build and under the
same enforced Content-Security-Policy (deploy/Caddyfile):

  tabs      the menu walked forward, backward, and at speed (each link pressed
            40 ms after the last, before that tab has settled), then every link
            inside a page that leads to another tab. Each arrival must be the
            tab asked for, marked current in the menu, with its own heading
            drawn (VERIFICATION_CHECKLIST row 4.3.8)
  controls  on every tab, each control a reader can use: every button pressed,
            every select set to each of its options, every number and range
            set to its limits, a value between them, a value past each limit
            and nothing at all, every checkbox ticked and cleared. A control
            that is disabled when it is reached is tried again after the others
            -- Pause once Run has been pressed -- and must look disabled while it
            is: an opacity below 1 and the not-allowed cursor (4.3.9). A control
            that only a select's value enables (ENABLE_WITH: on /pki, the three
            ways of breaking a chain that only a composite root has, and the
            CMS section's three that only a composite end entity has; on /tls,
            the two ways of breaking a P-256 or P-384 share, the two of the
            client's answer to a CertificateRequest, and the group choice's
            button that runs a retry it found; on /dnssec,
            NSEC3's iterations, salt and Opt-Out flag) is used
            after the rest, with that select set to that value and then back
  leave     each tab, its simulation started where it has a Run button, left for
            /hil, a page that animates and polls nothing: nothing the tab
            started may still run there -- no interval, animation frame, timer
            or open socket beyond /hil's own (4.3.10)
  exports   Logs, JSON, CSV and PNG on every tab that offers them, after three
            Steps where the tab has a Step button: each press must produce one
            file of its kind -- text with a line in it, JSON that parses, CSV
            with a header and a row, a PNG that decodes -- and no
            "export failed" (4.3.11). A "Save ... as a CycloneDX CBOM" button
            (/pki, /tls) is an export too: one .cdx.json file of CycloneDX's
            media type, a 1.7 BOM with algorithms in it, every reference it
            makes to a bom-ref in it, and no related material but public keys,
            none with a value (4.3.12). A CSV has as many cells in every row as
            names in its header and no text that a spreadsheet would run as a
            formula; a JSON of a page that computes what it shows says that it
            is a simulation or a model, and the picture of a figure says what
            the figure is, in the figure (4.5.18)
  figures   on every tab, every drawn figure (an svg with role img) has a
            name and a size, and each replay steps: three Steps change the
            line that says where it is each time and redraw its figure, and
            Reset takes it back to before its first step (4.3.14). A figure
            whose parts move ([data-moves]) must move with motion allowed and
            not at all with "reduce motion" emulated, its replay still
            stepping. A figure in SAYS_ITS_STEP (/pki's chain) must name in
            its text alternative the step its line says, at every Step, and
            on a 320 px screen (emulated) fit without scrolling sideways, its
            own box included, no text drawn under 8 px
  scroll    every tab scrolled from its top to its end a screen at a time and
            back: the end is reached, the height stays put once it is, and
            nothing goes wrong on the way (4.3.15)
  inputs    what a reader brings: RFC 9881's ML-DSA-44 certificate opened as a
            file on /pki (the file input is given the file through DevTools,
            no chooser opens) must pass every check, and RFC 9980's A.3
            certificate and detached signature pasted on /pgp must verify,
            both halves (4.3.16); the fixtures are the vectors files the unit
            tests read
  crypto    on /pki and /tls, the button that compares the page's ML-DSA or
            ML-KEM with the browser's own (the Web Cryptography API's
            post-quantum algorithms, Chrome 155 and later): every check must
            pass in this Chrome, which then has the algorithms, so a browser
            without them fails the phase rather than skipping it (4.4f.16,
            4.4g.12)
  run       on /cv-qkd, the run from symbols to key (RUNS): Step computes one
            block in the page's Web Worker and the figure lights all seven
            stages; Reset takes it back to before any block; a block too
            short for a key lights the four stages up to parameter estimation
            and no more, and the page says why; Run goes on computing blocks
            and Pause stops it; after a Step the figure's parts move (on
            /cv-qkd they move only while the run runs or for a Step's motion)
            and not at all with "reduce motion" emulated, a Step still giving
            a block; and on a 320 px screen (emulated) the figure draws its
            narrow layout without scrolling sideways (4.4l.11). With the
            receiver model ticked (its checkbox read from the source), a Step
            draws a block the linear-range check discards at parameter
            estimation, the page says so, and it sets the block's estimates
            beside the channel as simulated; cleared, a block has key again
            and the check passes (4.4l.20). With the phase model ticked (its
            checkbox read from the source too), a Step's block carries the
            excess noise the residual phase adds and the readout sets V_est
            and it beside the estimate; cleared, the readout is gone (4.4l.24).
            On /bb84, the run from pulses to
            a count of key bits, the same with rounds: no round before Run or
            Step is pressed; a Step is one round from the CPU worker and
            lights all eight stages; with Eve switched on a round is aborted
            at parameter estimation, the fifth, and the page says why; and
            left for /hil while it runs, the tab leaves nothing running there
            (4.6.33). And /bb84?seed=7 replays: two Steps give a line and a
            photon table, a reload and two Steps the same line and table, from
            the same engine, and the page says the seed is pinned; then Run
            until the accelerators are tried, Pause, Reset and two Steps on the
            engine Run kept, on two visits, give the same when both visits keep
            the same engine (4.6.37)
  motion    on /cv-qkd, each of its three tabs with a run as a reader watches it, in a
            viewport as tall as the tab so every figure is on screen: Run moves
            the tab's steps on (tab A's blocks, both of tab B's runs' blocks, tab
            C's stages), its frame-by-frame figures draw frames (the layered
            figure's Canvas; tab C's 3D sketch), CSS transitions run in its other
            figures, its "Run log (last 10)" fills and its status line says
            "Running"; Pause holds every step counter, frame counter and log row,
            with no transition running, for two of the run's periods and a
            margin, and says "Paused at"; Step adds exactly one block (one each
            way on tab B) or one stage, plays that step's motion and then draws
            nothing more; Reset goes back to before the first step (4.4l.50 to
            4.4l.53). With SPA_SMOKE_SCREENSHOTS set it saves each tab running
            and paused there (CDP Page.captureScreenshot), which CI uploads

A tab that draws one of several views behind a tab list of its own (VIEWS: `/`
has the running stack's, /ca its, /tls its, /qkd-protocols a discrete-variable view, a
continuous-variable view and the two compared) is used view by view: `tabs`
chooses each view by its tab and by the arrow keys and holds the address, the
menu and the panels to it, and `controls`, `leave`, `exports`, `figures` and
`scroll` do their work in each view in turn (4.4e.11). Four of `/`'s were
pages of their own until 2026-12-26 (MOVED): `tabs` also opens each at its old
address and goes back and forward through its tabs, and `leave` holds that a
tab of `/` left for another asks the backend for nothing more (4.3.18). `tabs`
also holds that what a reader chose or made in a tab of /ca or /tls is there after the
others were open, and that Back goes to the tab before (4.3.19). The
menu's links are read wherever they are in the menu, under whatever heading:
its order is the page's, not this script's.

  files     the page used, its files saved, and their text compared with the page's
            (FILE_CASES): on /bb84, the Eve setting of each round, after her box
            was ticked for the next one; on /?tab=rotation, one rotation as one
            time a step; on /cv-qkd, spectra that say they are computed, and a
            recording whose figure another tab takes away; on /physics, whether
            the parameters are the stack's or the bundle's; on /pqc, why there is
            no check against liboqs; on /protocol-lab's second tab, a picture on
            every network and the tab's own numbers; on Status, KME rounds and
            /verify, that what is saved is from before an outage; on /ca, the
            check that a broken certificate fails; and a sample of the choices a
            file depends on (CHOICES), which it must name in every row. Where a
            case needs a backend the answers are given in the page (4.5.17)
  bars      the run bars of /e2e and /paper-flow: Run, Pause, six Steps,
            Resume, Abort where there is one and Reset, with the buttons that
            are off, the count and the run's timer read after each; then each
            layer taken down, on /e2e in each mode, and what the page says of
            it (4.4.30)
  opening   what each tab shows before anything is pressed: its note, its
            first state and its own checks passing; and in every view, the
            document's language, no Japanese text and a name on every input
            and select (4.1.2 to 4.1.22, 4.2.2 to 4.2.4, 4.3.31)
  values    what a page prints when a choice or an input changes: the reach
            of each protocol on /qkd-protocols, and on /protocol-lab the
            outages a pinned seed draws, what each network says it does not
            know, and no key in a saved file (4.4c.8 to 4.4c.16, 4.4e.4, 4.4e.9);
            on /pqc a changed message refused and no result under another
            algorithm's name (4.6.8, 4.6.9, 4.8.11), and on /paper-flow each
            number of trusted nodes (4.4b.7) and the frame rates offered (4.5.5, 4.5.6)
            On /bb84 the mean error rate of thirty rounds against the formula
            (4.6.22), and what the pictures and files of /protocol-lab and
            /qkd-protocols hold (4.4c.2, 4.4c.11, 4.4c.21, 4.4e.5)
  choices   every option of every choice, set in turn: the page must look
            different with each, at once or after what LATER says the choice
            waits for. Options that are numbers may round to the same result,
            and must give two (4.3.4)
  breaks    each of the 113 buttons on /pki, /dnssec and /ca that break something
            is pressed: the page says that it was refused, and where it names
            what it expected, that is what happened (4.4f.23, 4.4h.72 to 4.4h.81, 4.4j.15)
  random    each tab used for --seconds in an order and at moments drawn from
            --seed: presses 0 to 900 ms apart, values between their limits,
            often what runs or steps something and then the button
            beside it. A break is printed
            with the twelve uses before it (4.3.33)

Every check fails on the page's error boundary, an uncaught exception, a console
error or warning, a CSP violation, or text a reader should never be shown: NaN, undefined,
Infinity or [object ...], outside a log or a code block. Each run first plants
one of each, a timer left running and a write, and exits 2 unless it sees them
all, so a run that could not see a failure cannot pass.

What it never presses: an export button outside the exports phase, the
recordings (WebM and GIF, rows 4.5.x), the plot library's own download button,
the "shared gallery" checkbox (its label is read from ExportToolbar.tsx), a file
input (outside the inputs phase), or a button whose label restarts, starts, stops, deletes or removes. And
no request other than GET or HEAD leaves the page: the helper answers each one
403 itself, as the hardened demo answers the writes it refuses, and counts it.
So the check never restarts a container, saves to the shared gallery or deletes
from it, on the local build or with --base. An export is read in the page, from
the Blob it made, and never saved.

    npx vite build                      # in services/webui-frontend
    python3 scripts/spa_tabs_smoke.py
    python3 scripts/spa_tabs_smoke.py --base https://<the demo's host>

--base drives the deployed page instead (after a deploy): nothing is served from
here, the policy is whatever the host sends, and the pages read the running stack.

Exit status: 0 every check passed, 1 a check failed, 2 the check could not run.
Standard library only, like csp_smoke.py and protocol_lab_smoke.py, whose static
server, Chrome lookup and DevTools pipe it uses.
"""
from __future__ import annotations

import argparse
import base64
import collections
import csv
import functools
import http.server
import importlib.util
import io
import json
import math
import os
import re
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import csp_smoke  # the static server, the enforced policy, the routes and the Chrome lookup
import protocol_lab_smoke as plab  # the DevTools pipe, the literal reader and the report

ROOT = csp_smoke.ROOT
SRC = ROOT / "services/webui-frontend/src"
#: A tab that animates and polls nothing (measured 2026-11-25: no interval, frame,
#: timer or socket), so what a tab left for it still runs shows up against zero.
QUIET = "/hil"
SETTLE_S = 0.12
ARRIVE_S = 15       # a tab's heading must be drawn this soon after its menu link is pressed
QUIET_S = 1.0       # after a press, wait at most this long for the page's text to stop changing
VIEW_S = 10.0       # ... and this long for a tab that was pressed to be the chosen one
BUSY_S = 25.0       # ... and this long for its own requests to finish
HANG_S = 30.0       # a page that does not answer a call this long has stopped answering
RUN_S = 1.2         # how long a simulation runs before its tab is left
WINDOW_S = 1.0      # the window measured on QUIET after leaving
SPEED_GAP_S = 0.04
#: Controls that disable one another as a simulation runs: that is the run state, not a busy page.
RUN_CONTROLS = {"Run", "Pause", "Resume", "Abort", "Step", "Reset", "Inject failure"}
#: Selects whose value enables controls that start disabled, per tab and view (`label_of`): on /pki the three ways of
#: breaking a chain that only a composite root has. After a tab's rounds, each select named here is
#: set to its value, the controls that enabled are used as any other, and it is set back.
ENABLE_WITH: dict[str, tuple[tuple[str, str], ...]] = {
    # The three ways of breaking a chain that only a composite root has, then the CMS section's three breaks that only a
    # composite end entity's SignerInfo has.
    "/pki": (("Root algorithm", "id-MLDSA65-ECDSA-P256-SHA512"), ("End-entity algorithm", "id-MLDSA65-ECDSA-P256-SHA512")),
    # The two ways of breaking a P-256 or P-384 share that only the NIST-curve hybrids have; the two that break what a
    # client sends with a certificate the server accepts; then the group choice's button that runs a HelloRetryRequest
    # with the lab's own keys, which is on only where the outcome is one: a server with P-256 alone asks the default
    # client, which sends no P-256 share, to retry.
    "/tls [Handshake]": (("Group", "SecP256r1MLKEM768"), ("Client certificate", "client-auth")),
    "/tls [Group choice and retry]": (("Server's groups", "p256"),),
    # NSEC3's iterations, salt and Opt-Out flag, which the page shows only once the zone denies existence with NSEC3.
    "/dnssec": (("Denial of existence", "nsec3"),),
}
#: Tabs that draw one of several views, chosen by a tab list of the page's own (role tablist) and named in the
#: address, with each view's tab as its text names it (src/lib/sim/qkdFamilies.ts, VIEW_TABS) and the query that
#: links it. The first is the view a menu link shows. A tab named here whose views are not these is a finding,
#: and so is a tab not named here that has a tab list: the checks would otherwise stop reaching a view.
VIEWS: dict[str, tuple[tuple[str, str], ...]] = {
    # The running stack's tabs (src/lib/labMap.ts, STACK_TABS); those that are not live say what kind they are.
    "/": (("Status", ""), ("Topology", "?tab=topology"), ("Key flow diagram", "?tab=keys"), ("KME rounds", "?tab=rounds"),
          ("Key rotation record", "?tab=rotation"), ("What it costs record", "?tab=costs"), ("Logs", "?tab=logs")),
    # /ca's tabs (CA_TABS in the same file), all of them mounted and one shown.
    "/ca": (("Hierarchy and checks", ""), ("CMP", "?tab=cmp"), ("ACME", "?tab=acme"), ("Key in a token", "?tab=token"),
            ("Merkle trees", "?tab=mtc"), ("Lists and CBOM", "?tab=lists")),
    # /tls's tabs (TLS_TABS in the same file), mounted in the same way.
    "/tls": (("Handshake", ""), ("Group choice and retry", "?tab=retry"), ("Linux as shipped", "?tab=shipped"), ("External PSK", "?tab=psk"), ("CBOM and ML-KEM check", "?tab=cbom")),
    "/qkd-protocols": (("Discrete variable (DV)", ""), ("Continuous variable (CV)", "?view=cv"), ("Compare DV and CV", "?view=compare")),
    # The tab pages whose views the address names (src/pages/ProtocolLab.tsx: ?figure=levels; src/pages/CvQkdLab.tsx:
    # ?tab=b, ?tab=c, ?tab=d); the first view is the bare address.
    "/protocol-lab": (("Topology: the key relay (simulation)", ""), ("Routing on levels (this project's model)", "?figure=levels")),
    "/cv-qkd": (("Single-direction CV-QKD + two-way classical communication", ""), ("Single-direction CV-QKD x 2 links (opposite directions)", "?tab=b"), ("Two-way CV-QKD (two-way quantum layer)", "?tab=c"), ("Key rate and reported results", "?tab=d")),
}
#: The addresses that were pages until 2026-12-26, with the tab of `/` each must open and what that tab asks the
#: backend for. Written out, not read from the source: a table with two of them swapped must fail here.
MOVED: dict[str, tuple[str, str]] = {
    "/topology": ("Topology", "/api/topology"), "/keyflow": ("Key flow diagram", ""),
    "/benchmarks": ("KME rounds", "/api/stats"), "/console": ("Logs", "/api/logs/"),
}
#: What Status asks for, and how long the page is watched once the tabs that ask are left: longer than Logs' 1.5 s
#: between polls. The other polls are intervals, which are counted.
STATUS_ASKS = "/api/stack"
ASKS_S = 2.0
EXPORTS = ("Logs", "JSON", "CSV", "PNG")
#: The CBOM buttons of /pki and /tls (src/components/CbomPanel.tsx), pressed in the exports phase only.
CBOM_BUTTON = r"^Save .+ as a CycloneDX CBOM$"
CBOM_MEDIA_TYPE = "application/vnd.cyclonedx+json"
NOT_PRESSED = r"^(?:Logs|PNG|JSON|CSV|WebM \(HQ\)|GIF|Download plot as a PNG|Save .+ as a CycloneDX CBOM)$"
WRITES = r"^(?:re)?start$|^stop$|\b(?:delete|remove)\b"
ODD = r"\bNaN\b|\bundefined\b|\[object [A-Za-z]+\]|(?<![\w.])-?Infinity\b"


def page_literals() -> dict[str, str]:
    """What the checks compare against, read from the source so a rename cannot drift past them."""
    toolbar = SRC / "components/ExportToolbar.tsx"
    return {
        "crash": plab.literal(SRC / "components/ErrorBoundary.tsx", r"<h2[^>]*>([^<{]+)</h2>"),
        "gallery": plab.literal(toolbar, r'aria-label="([^"]*shared gallery[^"]*)"'),
        "exportFailed": plab.literal(toolbar, r'role="alert">([^{<]+)\{error\}'),
        # The Logs button's tooltip when the tab has no log of its own: it downloads the server's.
        "serverLog": plab.literal(toolbar, r':\s*"(Download rotating server log)"'),
        # What downloadCSV writes for a table with no rows yet.
        "emptyCsv": plab.literal(SRC / "lib/exporters.ts", r'new Blob\(\["([^"\\]+)\\n"\]'),
        # The line a replay says once Reset has taken it to before its first step.
        "beforeFirst": plab.literal(SRC / "lib/replay/replay.ts", r'if \(at < 0\) return "([^"]+)";'),
    }


@functools.cache
def page_kinds() -> dict[str, str]:
    """Each route's kind, as the navigation shows it (src/lib/labMap.ts, PAGES)."""
    return dict(re.findall(r'^  "(/[\w-]*)": \{ title: "[^"]+", kind: "([^"]+)"', (SRC / "lib/labMap.ts").read_text(encoding="utf-8"), re.M))


def toolbar_selects() -> list[str]:
    """The export toolbar's recording selects (duration, WebM and GIF frame rates), from its source.

    The toolbar is one component on every tab, so `controls` sets these on the
    first tab that shows them and leaves them alone after that: some 160 changes
    fewer, the same code.
    """
    found = re.findall(r'aria-label="([^"]+\((?:seconds|fps)\))"', (SRC / "components/ExportToolbar.tsx").read_text())
    if len(found) != 3:
        raise plab.CannotRun(f"ExportToolbar.tsx: expected 3 recording selects, found {found}")
    return found


# Installed before the page's own scripts on every load, in the page's world. It
# counts what the page keeps running, holds back every request but GET and HEAD,
# reads exports instead of saving them, and dispatches the events a reader's input
# would. It waits with the browser's own timers, so it never counts itself.
HELPER = r"""
(() => {
  const CRASH = __CRASH__, GALLERY = __GALLERY__;
  const NOT_PRESSED = new RegExp(__NOT_PRESSED__), WRITES = new RegExp(__WRITES__, "i"), ODD = new RegExp(__ODD__);
  const orig = {
    setInterval: window.setInterval.bind(window), clearInterval: window.clearInterval.bind(window),
    setTimeout: window.setTimeout.bind(window), clearTimeout: window.clearTimeout.bind(window),
    raf: window.requestAnimationFrame.bind(window), fetch: window.fetch.bind(window),
    anchorClick: HTMLAnchorElement.prototype.click, objectURL: URL.createObjectURL.bind(URL),
    xhrOpen: XMLHttpRequest.prototype.open,
  };
  const live = { intervals: new Set(), frames: 0, timers: 0, sockets: new Set(), working: new Set(), inflight: 0 };
  window.setInterval = function (...a) { const id = orig.setInterval(...a); live.intervals.add(id); return id; };
  window.clearInterval = function (id) { live.intervals.delete(id); return orig.clearInterval(id); };
  // clearTimeout clears an interval as well: the two share one list of ids.
  window.clearTimeout = function (id) { live.intervals.delete(id); return orig.clearTimeout(id); };
  window.setTimeout = function (...a) { live.timers++; return orig.setTimeout(...a); };
  window.requestAnimationFrame = function (cb) { live.frames++; return orig.raf(cb); };
  if (window.WebSocket) {
    const WS = window.WebSocket;
    window.WebSocket = class extends WS {
      constructor(...a) { super(...a); live.sockets.add(this); this.addEventListener("close", () => live.sockets.delete(this)); }
    };
  }

  // A Worker that was asked something and has not answered yet: the page shows its old numbers until then.
  if (window.Worker) {
    const W = window.Worker;
    window.Worker = class extends W {
      constructor(...a) { super(...a); for (const e of ["message", "error"]) this.addEventListener(e, () => live.working.delete(this)); }
      postMessage(...a) { live.working.add(this); return super.postMessage(...a); }
      terminate() { live.working.delete(this); return super.terminate(); }
    };
  }

  const writes = [], asked = [], answers = new Map();
  const NOT_SENT = { detail: "not sent: scripts/spa_tabs_smoke.py lets no request but GET or HEAD leave the page" };
  window.fetch = function (input, init) {
    const req = input instanceof Request ? input : null;
    const method = String((init && init.method) || (req && req.method) || "GET").toUpperCase();
    // An answer the `files` phase gives in the backend's place: nothing leaves the page.
    const given = answers.get(new URL(req ? req.url : String(input), location.href).pathname);
    if (given) return Promise.resolve(new Response(JSON.stringify(given.body), { status: given.status, headers: { "Content-Type": "application/json" } }));
    if (method !== "GET" && method !== "HEAD") {
      writes.push(`${method} ${req ? req.url : String(input)}`);
      return Promise.resolve(new Response(JSON.stringify(NOT_SENT),
        { status: 403, headers: { "Content-Type": "application/json" } }));
    }
    live.inflight++;
    asked.push(new URL(req ? req.url : String(input), location.href).pathname);
    return orig.fetch(input, init).finally(() => { live.inflight--; });
  };
  // The app sends no XMLHttpRequest and no beacon (2026-11-25), so a write by
  // either is refused loudly: the exception is reported, and someone looks at it.
  XMLHttpRequest.prototype.open = function (method, ...rest) {
    if (!/^(GET|HEAD)$/i.test(String(method))) {
      writes.push(`${method} ${rest[0]} (XMLHttpRequest)`);
      throw new Error("spa_tabs_smoke: an XMLHttpRequest write was refused");
    }
    return orig.xhrOpen.call(this, method, ...rest);
  };
  if (navigator.sendBeacon) navigator.sendBeacon = (url) => { writes.push(`BEACON ${url}`); return false; };

  // Exports: exporters.ts makes a Blob, an object URL and an <a download> it clicks.
  // The Blob is kept and the click read here, so nothing is saved.
  const blobs = new Map(), downloads = [];
  let drawn = null;  // the last figure an export drew as a picture: exporters.ts makes an SVG file of it first
  URL.createObjectURL = function (obj) {
    const u = orig.objectURL(obj);
    if (obj instanceof Blob) { blobs.set(u, obj); if (/^image\/svg/.test(obj.type)) drawn = obj; }
    return u;
  };
  HTMLAnchorElement.prototype.click = function () {
    if (this.hasAttribute("download")) {
      downloads.push({ name: this.getAttribute("download") || "", blob: blobs.get(this.href) || null,
                       dataUrl: (this.getAttribute("href") || "").startsWith("data:") });
      return;
    }
    return orig.anchorClick.call(this);
  };

  const csp = [];
  document.addEventListener("securitypolicyviolation", (e) =>
    csp.push(`${e.effectiveDirective} refused ${e.blockedURI || "inline"} (${e.sourceFile || "?"}:${e.lineNumber || 0})`));

  const frame = () => new Promise((r) => orig.raf(() => r()));
  const sleep = (ms) => new Promise((r) => orig.setTimeout(r, ms));
  const word = (s) => (s || "").trim().replace(/\s+/g, " ").replace(/^[^\p{L}\p{N}(]+/u, "");
  // The accessible name, then the visible text, then a tooltip: an export button
  // reads "PNG" and carries its description as a title.
  const labelOf = (el) => word(el.getAttribute("aria-label")
    || (el.labels && el.labels.length ? el.labels[0].textContent : "")
    || el.textContent || el.getAttribute("data-title") || el.getAttribute("title") || el.getAttribute("name") || "");
  const kindOf = (el) => {
    const t = el.tagName;
    if (t === "SELECT") return "select";
    if (t === "TEXTAREA") return "text";
    if (t === "INPUT") {
      if (/^(button|submit|reset)$/i.test(el.type)) return "button";
      return { number: "number", range: "range", checkbox: "checkbox", radio: "checkbox", file: "file", hidden: "hidden" }[el.type] || "text";
    }
    return "button";
  };
  const SELECTOR = "button, select, textarea, input, summary, [role=button]:not(button), [role=tab], [role=switch]";
  const opacity = (el) => { let o = 1; for (let e = el; e && e.tagName !== "MAIN"; e = e.parentElement) o *= Number(getComputedStyle(e).opacity); return o; };
  const enumerate = () => {
    const main = document.querySelector("main");
    if (!main) return [];
    const seen = new Map();
    return [...main.querySelectorAll(SELECTOR)].filter((el) => el.getClientRects().length).map((el) => {
      const kind = kindOf(el), label = labelOf(el);
      // A label that carries a value ("P(intercept) 1.00") keeps its key as the value moves.
      const stem = `${kind}:${label.replace(/[-+]?\d[\d.,]*/g, "#")}`;
      const n = (seen.get(stem) || 0) + 1;
      seen.set(stem, n);
      return { el, key: `${stem}#${n}`, kind, label, text: word(el.textContent) };
    });
  };
  const skipOf = (kind, label, text) => kind === "hidden" ? "a hidden input" : kind === "file" ? "a file chooser"
    : label === GALLERY ? "the shared gallery"
    : kind === "button" && (NOT_PRESSED.test(label) || NOT_PRESSED.test(text)) ? "an export"
    : kind === "button" && (WRITES.test(label) || WRITES.test(text)) ? "a write" : "";
  const find = (key) => { const c = enumerate().find((x) => x.key === key); return c ? c.el : null; };
  const textOf = () => {
    const main = document.querySelector("main");
    if (!main) return "";
    const out = [], w = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
    for (let t = w.nextNode(); t; t = w.nextNode()) if (t.parentElement && !t.parentElement.closest("select")) out.push(t.textContent);
    return out.join(" ").replace(/\s+/g, " ");
  };

  // Animation recordings (check_recordings): a GIF decodes here with ImageDecoder; a WebM is handed to a blank
  // tab without the site's CSP, because the site's policy has no media-src for a blob: video URL.
  const hashPixels = (d) => { let h = 2166136261 >>> 0; for (let i = 0; i < d.length; i += 4) {
    h = Math.imul(h ^ d[i], 16777619) ^ (d[i + 1] << 8) ^ (d[i + 2] << 16) ^ (d[i + 3] << 24); } return h >>> 0; };
  const grabCanvas = (img, w, h) => { const c = document.createElement("canvas"); c.width = w; c.height = h;
    const x = c.getContext("2d"); if (!x) throw new Error("no 2D context"); x.drawImage(img, 0, 0, w, h);
    return x.getImageData(0, 0, w, h).data; };
  const diffCount = (a, b, thr) => { let n = 0; for (let i = 0; i < a.length; i += 4)
    if (Math.max(Math.abs(a[i] - b[i]), Math.abs(a[i + 1] - b[i + 1]), Math.abs(a[i + 2] - b[i + 2])) > thr) n++; return n; };
  const analyzeGif = async (b) => {
    if (typeof ImageDecoder === "undefined") return { error: "ImageDecoder unavailable" };
    const dec = new ImageDecoder({ data: await b.arrayBuffer(), type: "image/gif" });
    await dec.tracks.ready;
    const track = dec.tracks.selectedTrack;
    const n = track ? track.frameCount : 0;
    const uniq = new Set(); let prev = null, changed = 0, firstMax = 0, w = 0, h = 0, seconds = 0;
    for (let i = 0; i < n; i++) {
      const r = await dec.decode({ frameIndex: i }); const img = r.image; seconds += (img.duration || 0) / 1e6;
      w = img.displayWidth || img.codedWidth; h = img.displayHeight || img.codedHeight;
      const d = grabCanvas(img, w, h); img.close();
      if (i === 0) for (let k = 0; k < d.length; k += 4) firstMax = Math.max(firstMax, d[k], d[k + 1], d[k + 2]);
      uniq.add(hashPixels(d));
      if (prev && diffCount(prev, d, 12) > 300) changed++;
      prev = d;
    }
    dec.close();
    return { seconds, frames: n, unique: uniq.size, changed, firstMax, w, h };
  };

  const tabs = {
    takeCsp() { return csp.splice(0); },
    working() { return live.working.size; },
    takeWrites() { return writes.splice(0); },
    writes() { return writes.length; },
    answer(path, status, body) { answers.set(path, { status, body }); },
    unanswer() { answers.clear(); },
    /** The paths of the GET and HEAD requests the page made since the last call. */
    takeAsked() { return asked.splice(0); },
    crashed() {
      const h = [...document.querySelectorAll('[role="alert"] h2')].find((x) => x.textContent.trim() === CRASH);
      if (!h) return null;
      const p = h.parentElement.querySelector("p");
      return p ? p.textContent.trim() : "(no message)";
    },
    menu() {
      return [...document.querySelectorAll("#site-nav a")].map((a) => ({
        href: a.getAttribute("href"), label: word(a.textContent), current: a.getAttribute("aria-current") === "page" }));
    },
    go(href) {
      const a = [...document.querySelectorAll("#site-nav a")].find((x) => x.getAttribute("href") === href);
      if (!a) throw new Error(`no menu link to ${href}`);
      a.click();
    },
    at() {
      const h = document.querySelector("main h2");
      const cur = [...document.querySelectorAll('#site-nav a[aria-current="page"]')].map((a) => a.getAttribute("href"));
      return { path: location.pathname, heading: h ? word(h.textContent) : null, current: cur, crashed: tabs.crashed() };
    },
    /** The page's own view switch: its tab list's name, each tab, the panel the chosen tab names, and what is drawn. */
    views() {
      const main = document.querySelector("main");
      const list = main ? main.querySelector('[role="tablist"]') : null;
      if (!list) return null;
      const all = [...list.querySelectorAll('[role="tab"]')];
      const chosen = all.filter((x) => x.getAttribute("aria-selected") === "true");
      const panelId = chosen.length === 1 ? chosen[0].getAttribute("aria-controls") : null;
      const panel = panelId ? document.getElementById(panelId) : null;
      return {
        name: list.getAttribute("aria-label") || "",
        tabs: all.map((x) => ({ label: word(x.textContent), selected: x.getAttribute("aria-selected") === "true",
                                stop: x.tabIndex, controls: x.getAttribute("aria-controls") || "", id: x.id })),
        panels: [...main.querySelectorAll('[role="tabpanel"]')].filter((p) => p.getClientRects().length).length,
        panel: panel ? { role: panel.getAttribute("role"), labelledBy: panel.getAttribute("aria-labelledby") || "" } : null,
        search: location.search, hash: location.hash, title: document.title, focus: document.activeElement ? word(document.activeElement.textContent).slice(0, 60) : "",
        headings: panel ? [...panel.querySelectorAll("h2, h3")].map((x) => word(x.textContent)) : [],
      };
    },
    /** Press a key on the chosen tab, as a reader moving through a tab list does. */
    viewKey(key) {
      const tab = document.querySelector('main [role="tablist"] [role="tab"][aria-selected="true"]');
      if (!tab) return "gone";
      tab.focus();
      tab.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
      return "ok";
    },
    links() {
      const main = document.querySelector("main");
      return main ? [...main.querySelectorAll("a[href]")].map((a) => [a.getAttribute("href"), a.target])
        .filter(([h, t]) => h.startsWith("/") && !h.startsWith("//") && !/^\/(api|ws)(\/|$)/.test(h) && t !== "_blank")
        .map(([h]) => h) : [];
    },
    follow(href) {
      const a = [...document.querySelectorAll("main a[href]")].find((x) => x.getAttribute("href") === href);
      if (!a) throw new Error(`no link to ${href} in the page`);
      a.click();
    },
    controls() {
      return enumerate().map(({ el, key, kind, label, text }) => ({
        key, kind, label, text, title: el.getAttribute("title") || "",
        skip: el.getAttribute("role") === "tab" ? "" : skipOf(kind, label, text),  // `/` has a tab named Logs, as an export is
        role: el.getAttribute("role") || "", selected: el.getAttribute("aria-selected") === "true",
        disabled: Boolean(el.disabled) || el.getAttribute("aria-disabled") === "true",
        opacity: opacity(el), cursor: getComputedStyle(el).cursor,
        value: kind === "checkbox" ? el.checked : (el.value === undefined ? null : el.value),
        min: el.getAttribute("min"), max: el.getAttribute("max"),
        options: kind === "select" ? [...el.options].filter((o) => !o.disabled).map((o) => o.value) : null,
      }));
    },
    enabled(key) { const el = find(key); return el ? !(el.disabled || el.getAttribute("aria-disabled") === "true") : null; },
    press(key) {
      const el = find(key);
      if (!el) return "gone";
      if (el.disabled) return "disabled";
      el.click();
      return "ok";
    },
    control(key) { return tabs.controls().find((c) => c.key === key) || null; },
    choose(key, value) {
      const el = find(key);
      if (!el) return "gone";
      if (![...el.options].some((o) => o.value === value && !o.disabled)) return "absent";
      el.value = value;
      el.dispatchEvent(new Event("change", { bubbles: true }));
      return "ok";
    },
    type(key, value) {
      const el = find(key);
      if (!el) return "gone";
      const proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      Object.getOwnPropertyDescriptor(proto, "value").set.call(el, String(value));
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      return "ok";
    },
    oddText() {
      const main = document.querySelector("main");
      if (!main) return [];
      const out = [], w = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
      for (let t = w.nextNode(); t && out.length < 5; t = w.nextNode()) {
        const el = t.parentElement;
        if (!el || el.closest("pre, code, textarea, select, script, style") || !el.getClientRects().length) continue;
        const s = t.textContent, m = ODD.exec(s);
        if (m) out.push(`${el.tagName.toLowerCase()} "${s.slice(Math.max(0, m.index - 40), m.index + 40).trim()}"`);
      }
      return out;
    },
    alerts() {
      const main = document.querySelector("main");
      return main ? [...main.querySelectorAll('[role="alert"]')].map((a) => a.textContent.trim()).filter(Boolean) : [];
    },
    live() {
      return { intervals: live.intervals.size, frames: live.frames, timers: live.timers, inflight: live.inflight,
               sockets: [...live.sockets].filter((s) => s.readyState < 2).length };
    },
    /** Wait until the page's text stops changing (or `capMs`) and its requests finish (or `busyMs`). */
    async quiet(capMs, busyMs) {
      const t0 = performance.now();
      let last = textOf(), since = performance.now();
      while (performance.now() - t0 < capMs) {
        await sleep(100);
        const now = textOf();
        if (now !== last) { last = now; since = performance.now(); }
        else if (performance.now() - since >= 300 && live.inflight === 0) break;
      }
      while (live.inflight > 0 && performance.now() - t0 < busyMs) await sleep(100);
      return { ms: Math.round(performance.now() - t0), inflight: live.inflight };
    },
    async settle(n = 2) { for (let i = 0; i < n; i++) await frame(); },
    downloads() { return downloads.length; },
    async takeDownloads() {
      const out = [];
      for (const d of downloads.splice(0)) {
        if (!d.blob) { out.push({ name: d.name, size: 0, unread: d.dataUrl ? "a data: URL" : "no Blob behind it" }); continue; }
        const b = d.blob, head = new Uint8Array(await b.slice(0, 8).arrayBuffer());
        const r = { name: d.name, size: b.size, type: b.type, head: [...head].map((x) => x.toString(16).padStart(2, "0")).join("") };
        if (/^(text\/|application\/json)/.test(b.type) || /\.(json|csv|log|txt)$/i.test(d.name)) {
          const text = await b.text(), lines = text.split(/\r?\n/).filter((l) => l.trim());
          r.text = text;
          r.lines = lines.length;
          r.fields = lines.length ? lines[0].split(",").length : 0;
          r.first = lines.length ? lines[0].slice(0, 120) : "";
          if (/\.json$/i.test(d.name) || b.type === "application/json") {
            try {
              const v = JSON.parse(text);
              r.json = Array.isArray(v) ? `an array of ${v.length}` : v && typeof v === "object" ? `an object of ${Object.keys(v).length} keys` : typeof v;
              if (v && v.bomFormat === "CycloneDX") {
                const comps = [v.metadata && v.metadata.component, ...(v.components || [])].filter(Boolean);
                const known = new Set(comps.map((c) => c["bom-ref"]));
                const refs = [];
                for (const c of v.components || []) {
                  const cp = c.cryptoProperties || {};
                  for (const k of ["certificateProperties", "relatedCryptoMaterialProperties", "protocolProperties"]) {
                    for (const x of (cp[k] && cp[k].relatedCryptographicAssets) || []) refs.push(x.ref);
                  }
                  for (const st of (cp.protocolProperties && cp.protocolProperties.cipherSuites) || []) refs.push(...(st.algorithms || []));
                }
                for (const d of v.dependencies || []) refs.push(d.ref, ...(d.dependsOn || []), ...(d.provides || []));
                const kind = (t) => (v.components || []).filter((c) => c.cryptoProperties && c.cryptoProperties.assetType === t).length;
                const material = (v.components || []).map((c) => c.cryptoProperties && c.cryptoProperties.relatedCryptoMaterialProperties).filter(Boolean);
                r.cbom = { spec: v.specVersion, components: (v.components || []).length, algorithms: kind("algorithm"),
                           certificates: kind("certificate"), protocols: kind("protocol"),
                           unresolved: refs.filter((x) => !known.has(x)).length,
                           secrets: material.filter((m) => m.type !== "public-key" || "value" in m).length };
              }
            } catch (e) { r.jsonError = String(e).slice(0, 120); }
          }
        }
        if (r.head.startsWith("89504e47")) {
          try {
            const bmp = await createImageBitmap(b); r.png = [bmp.width, bmp.height];
            // How much of it is not the commonest colour, drawn small: a picture that came out empty is all of one.
            const c = new OffscreenCanvas(200, Math.max(1, Math.round((200 * bmp.height) / bmp.width))), g = c.getContext("2d");
            g.drawImage(bmp, 0, 0, c.width, c.height); bmp.close();
            const px = g.getImageData(0, 0, c.width, c.height).data, seen = new Map();
            for (let i = 0; i < px.length; i += 4) { const k = `${px[i] >> 4},${px[i + 1] >> 4},${px[i + 2] >> 4},${px[i + 3] >> 6}`; seen.set(k, (seen.get(k) || 0) + 1); }
            r.ink = 1 - Math.max(...seen.values()) / (px.length / 4);
          }
          catch (e) { r.pngError = String(e).slice(0, 120); }
          if (drawn) r.says = [...new DOMParser().parseFromString(await drawn.text(), "image/svg+xml").querySelectorAll("text")].map((e) => e.textContent).join(" ");
          drawn = null;
        }
        if (/\.gif$/i.test(d.name) || b.type === "image/gif") {
          try { r.gif = await analyzeGif(b); } catch (e) { r.gifError = String(e).slice(0, 120); }
        }
        if (/\.webm$/i.test(d.name) || /^video\/webm/.test(b.type)) {
          try {
            const bytes = new Uint8Array(await b.arrayBuffer()); let bin = "";
            for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
            r.webmBytes = bytes.length; r.webmB64 = btoa(bin);
          } catch (e) { r.webmError = String(e).slice(0, 120); }
        }
        out.push(r);
      }
      blobs.clear();
      return out;
    },
    // For the self-check: one of each thing the checks look for.
    plantText() {
      const s = document.createElement("span");
      s.id = "spa-tabs-smoke-planted";
      s.textContent = "planted NaN";
      document.querySelector("main").appendChild(s);
    },
    unplantText() { const s = document.getElementById("spa-tabs-smoke-planted"); if (s) s.remove(); },
    plantTimer() { tabs.planted = window.setInterval(() => {}, 250); },
    unplantTimer() { window.clearInterval(tabs.planted); },
    async plantWrite() { return (await window.fetch("/api/spa-tabs-smoke-planted", { method: "POST" })).status; },
  };
  window.__tabs = tabs;
})();
"""


class Hung(Exception):
    """The page stopped answering: its main thread went into something and did not come back."""


class Tabs:
    """The one browser tab the checks drive, and what it reported since the last look."""

    def __init__(self, cdp: plab.Chrome, base: str, lit: dict[str, str], served_here: bool):
        self.cdp, self.base, self.lit, self.served_here = cdp, base, lit, served_here
        self.plant_note = ""  # what a missed self-check planting said (plab.plant_and_read)
        self.source = HELPER
        for k, v in (("__CRASH__", lit["crash"]), ("__GALLERY__", lit["gallery"]), ("__NOT_PRESSED__", NOT_PRESSED),
                     ("__WRITES__", WRITES), ("__ODD__", ODD)):
            self.source = self.source.replace(k, json.dumps(v))
        self._open()

    def _open(self) -> None:
        t = self.cdp.send("Target.createTarget", {"url": "about:blank"})
        self.target = t["targetId"]
        self.s = self.cdp.send("Target.attachToTarget", {"targetId": self.target, "flatten": True})["sessionId"]
        for m in ("Page.enable", "Runtime.enable", "Log.enable"):
            self.cdp.send(m, session=self.s)
        # The gate's own requests carry the probe mark, which the public site leaves out of its access log
        # (deploy/Caddyfile, log_skip; deploy/README.md, "Counting page loads by route").
        self.cdp.send("Network.enable", session=self.s)
        self.cdp.send("Network.setExtraHTTPHeaders", {"headers": {"X-Pqcqkd-Probe": "gate"}}, session=self.s)
        self.cdp.send("Page.addScriptToEvaluateOnNewDocument", {"source": self.source}, session=self.s)

    def reopen(self, path: str) -> None:
        """Close a tab that stopped answering and open `path` in a new one."""
        try:
            self.cdp.send("Target.closeTarget", {"targetId": self.target}, timeout=15)
        except plab.CannotRun:
            pass
        time.sleep(1.0)
        self.cdp.take()
        self._open()
        self.load(path)

    def js(self, expression: str, timeout: float = HANG_S):
        try:
            r = self.cdp.send("Runtime.evaluate", {"expression": expression, "awaitPromise": True,
                                                   "returnByValue": True}, session=self.s, timeout=timeout)
        except plab.CannotRun as e:
            if "no reply" in str(e):
                raise Hung(f"no answer in {timeout:.0f} s") from e
            raise
        if "exceptionDetails" in r:
            d = r["exceptionDetails"]
            raise RuntimeError((d.get("exception") or {}).get("description") or d.get("text", "evaluation failed"))
        return (r.get("result") or {}).get("value")

    def call(self, fn: str, *args, timeout: float = HANG_S):
        return self.js(f"window.__tabs.{fn}({', '.join(json.dumps(a) for a in args)})", timeout)

    def load(self, path: str) -> None:
        self.cdp.send("Page.navigate", {"url": self.base + path}, session=self.s)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                if self.js("Boolean(window.__tabs && window.__tabs.menu().length && window.__tabs.at().heading)"):
                    self.call("settle")
                    return
            except RuntimeError:
                pass
            time.sleep(0.1)
        raise plab.CannotRun(f"{path} did not draw the menu and a heading in 30 s")

    def arrive(self, href: str, before: str | None) -> dict:
        """Wait for `href` to be the path and its heading to be drawn (a new one, if `before` is given)."""
        deadline = time.monotonic() + ARRIVE_S
        at = self.call("at")
        while time.monotonic() < deadline:
            if at["path"] == href and (at["heading"] and at["heading"] != before or at["crashed"]):
                break
            time.sleep(0.05)
            at = self.call("at")
        self.call("settle")
        time.sleep(SETTLE_S)
        return self.call("at")

    def go(self, href: str) -> dict:
        before = self.call("at")
        if before["path"] == href:
            return before
        self.call("go", href)
        return self.arrive(href, before["heading"])

    def window(self) -> dict:
        """What ran on the page during WINDOW_S: intervals and sockets at its end, frames and timers in it."""
        a = self.call("live")
        time.sleep(WINDOW_S)
        b = self.call("live")
        return {"intervals": b["intervals"], "sockets": b["sockets"],
                "frames": b["frames"] - a["frames"], "timers": b["timers"] - a["timers"]}

    def problems(self) -> list[str]:
        """Exceptions, console errors, error-level log entries, CSP violations, the error boundary and odd text since the last call."""
        csp = self.call("takeCsp")
        crash = self.call("crashed")
        odd = self.call("oddText")
        out = []
        for ev in self.cdp.take():
            if ev.get("sessionId") != self.s:
                continue
            p = ev.get("params", {})
            if ev["method"] == "Runtime.exceptionThrown":
                d = p.get("exceptionDetails", {})
                text = (d.get("exception") or {}).get("description") or d.get("text", "")
                out.append(f"exception: {text.splitlines()[0] if text else '?'}")
            elif ev["method"] == "Runtime.consoleAPICalled" and p.get("type") in ("error", "assert", "warning"):
                args = " ".join(str(a.get("value", a.get("description", ""))) for a in p.get("args", []))
                out.append(f"console.{'warn' if p['type'] == 'warning' else 'error'}: {args.splitlines()[0] if args else ''}")
            elif ev["method"] == "Log.entryAdded" and p.get("entry", {}).get("level") == "error":
                e = p["entry"]
                if "Content Security Policy" in e.get("text", ""):
                    continue  # counted once, by the securitypolicyviolation listener
                if self.served_here and e.get("source") == "network" and re.search(r"/(api|ws)(/|$)", e.get("url", "")):
                    continue  # no backend in this check (csp_smoke.py): /api and /ws answer 404
                url = e.get("url", "")
                out.append(f"log ({e.get('source')}): {e.get('text', '')[:140]}{' ' + url[-80:] if url else ''}")
        out += [f"csp: {v}" for v in csp]
        if crash:
            out.append(f"error boundary: {crash}")
        out += [f"text a reader should not see: {o}" for o in odd]
        return out

    def self_check(self) -> list[str]:
        """Plant one of each failure the checks look for; all must be seen. Returns what else was reported."""
        self.go(QUIET)
        time.sleep(0.5)
        base = self.window()
        need = {"exception": "planted exception", "console error": "planted console error", "console warning": "console.warn: spa-tabs-smoke planted console warning",
                "CSP violation": "spa-tabs-smoke.invalid", "text a reader should not see": "planted NaN"}

        def plant() -> None:
            self.call("unplantText")
            self.js(plab.planted_timer_js("spa-tabs-smoke")
                    + "console.error('spa-tabs-smoke planted console error');console.warn('spa-tabs-smoke planted console warning');"
                    "new Image().src = 'https://spa-tabs-smoke.invalid/planted.png'; 0")
            self.call("plantText")

        # Read until each has come in, for up to plab.PLANT_WAIT_S: a slow runner
        # can take longer than a fixed wait to report the exception, and a miss is
        # planted once more (plab.plant_and_read).
        found, missing, self.plant_note = plab.plant_and_read(self, plant, need)
        self.call("unplantText")
        status = self.call("plantWrite")
        held = self.call("takeWrites")
        self.call("plantTimer")
        timed = self.window()
        self.call("unplantTimer")
        if status != 403 or not any("spa-tabs-smoke-planted" in w for w in held):
            missing.append(f"held-back write (status {status}, held {held})")
        if timed["intervals"] != base["intervals"] + 1:
            missing.append(f"interval left running ({base['intervals']} -> {timed['intervals']})")
        if missing:
            raise plab.CannotRun(f"a planted {', '.join(missing)} was not seen, so a real one would not be"
                                 + (f": {self.plant_note}" if self.plant_note else ""))
        return [f for f in found if not any(v in f for v in need.values())]


def number(v) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def show(v: float) -> str:
    return str(int(v)) if float(v).is_integer() else f"{v:g}"


def values_for(c: dict) -> list[str]:
    """For a number or a range: its limits, a value between, past each limit, nothing; then back."""
    lo, hi, v0 = number(c["min"]), number(c["max"]), number(c["value"])
    out: list[str] = []
    if lo is not None:
        out.append(show(lo))
    if hi is not None:
        out.append(show(hi))
    if lo is not None and hi is not None:
        out.append(show((lo + hi) / 2))
    elif v0 is not None:
        out.append(show(v0 * 2 if v0 else 1))
    if c["kind"] == "number":
        out.append("")
        if lo is not None:
            out.append(show(lo - 1))
        if hi is not None:
            out.append(show(hi + 1))
    out.append(c["value"] if c["value"] is not None else "")
    return out


def recover(t: Tabs, href: str) -> None:
    """After the error boundary, leave and come back: the boundary is keyed on the path."""
    t.go(QUIET if href != QUIET else "/")
    t.go(href)


def exercise(t: Tabs, href: str, c: dict) -> tuple[int, list[str]]:
    """Use one control the ways a reader can. Returns (actions, problems, each prefixed with what was done).

    A page that stops answering is the finding, not a reason to stop: it is
    reported with what was done last, and the tab is opened afresh.
    """
    doing = {"what": "reached"}
    try:
        return _exercise(t, href, c, doing)
    except Hung as e:
        t.reopen(href)
        return 1, [f"{c['label']!r} {doing['what']}: the page stopped answering ({e})"]


def _exercise(t: Tabs, href: str, c: dict, doing: dict) -> tuple[int, list[str]]:
    key, kind = c["key"], c["kind"]
    bad: list[str] = []

    def after(what: str, wait: bool = False) -> None:
        doing["what"] = what
        if wait:
            t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
        else:
            t.call("settle")
            time.sleep(SETTLE_S)
        found = t.problems()
        bad.extend(f"{c['label']!r} {what}: {p}" for p in found)
        if any(p.startswith("error boundary") for p in found):
            recover(t, href)

    if kind == "button":
        doing["what"] = "pressed"
        r = t.call("press", key)
        if r != "ok":
            return 0, []
        after("pressed", wait=c["label"] not in RUN_CONTROLS)
        return 1, bad
    if kind == "select":
        values = [v for v in c["options"] if v != c["value"]] + [c["value"]]
        for v in values:
            doing["what"] = f"set to {v!r}"
            if t.call("choose", key, v) != "ok":
                break
            after(f"set to {v!r}", wait=True)
        return len(values), bad
    if kind in ("number", "range"):
        values = values_for(c)
        for v in values:
            doing["what"] = f"set to {v!r}"
            if t.call("type", key, v) != "ok":
                break
            after(f"set to {v!r}", wait=True)
        return len(values), bad
    if kind == "checkbox":
        for what in ("ticked", "cleared"):
            if t.call("press", key) != "ok":
                break
            after(what, wait=True)
        return 2, bad
    if kind == "text":
        for v in ("spa-tabs-smoke", c["value"] or ""):
            if t.call("type", key, v) != "ok":
                break
            after(f"set to {v!r}", wait=True)
        return 2, bad
    return 0, []


def arrival_problems(href: str, at: dict, before: str | None, crash: str) -> list[str]:
    bad = []
    if at["path"] != href:
        bad.append(f"the path is {at['path']}, not {href}")
    if at["current"] != [href]:
        bad.append(f"the menu marks {at['current']} as current, not [{href!r}]")
    if not at["heading"] or at["heading"] == crash:
        bad.append(f"no heading drawn: {at['heading']!r}")
    elif before is not None and at["heading"] == before:
        bad.append(f"the heading is still the last tab's: {before!r}")
    return bad


# --- tabs (4.3.8) -------------------------------------------------------------------------------------

def check_tabs(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    print("tabs: the menu forward, backward and at speed, then the links inside pages")
    for walk, seq in (("forward", menu), ("backward", menu[::-1])):
        t.go(seq[-1])
        failed = 0
        prev = seq[-1]
        for href in seq:
            # A walk of one tab (--tabs with one path) goes from the tab to itself: its heading cannot change.
            before = t.call("at")["heading"] if href != prev else None
            prev = href
            t.call("go", href)
            at = t.arrive(href, before)
            ok = rep.check(f"{walk}: {href}", t.problems() + arrival_problems(href, at, before, t.lit["crash"]), quiet=True)
            failed += not ok
        print(f"  {walk + ':':<48} {'ok  ' if not failed else 'FAIL'} {len(seq)} tabs, {failed} failed")
    for walk, seq in (("at speed, forward", menu), ("at speed, backward", menu[::-1])):
        t.go(seq[0])
        for href in seq[1:]:
            t.call("go", href)
            time.sleep(SPEED_GAP_S)
        at = t.arrive(seq[-1], None)
        time.sleep(0.5)
        rep.check(walk, t.problems() + arrival_problems(seq[-1], at, None, t.lit["crash"]),
                  f"{len(seq)} links, {SPEED_GAP_S * 1000:.0f} ms apart, ending on {seq[-1]}")
    followed = 0
    for href in menu:
        t.go(href)
        for link in dict.fromkeys(t.call("links")):
            try:
                t.go(href)
                before = t.call("at")["heading"]
                t.call("follow", link)
                path = link.split("?")[0].split("#")[0]
                at = t.arrive(path, before if path != href else None)
                bad = t.problems() + arrival_problems(path, at, None, t.lit["crash"])
                # A link to a view (/e2e's to /?tab=keys) must open that view, not only its page; a bare address the first.
                view = next((n for n, q in VIEWS.get(path, ()) if link.split("#")[0] == path + q), None)
                if view and chosen_views(t) != [view]:
                    bad.append(f"it opens {chosen_views(t)}, not [{view!r}]")
                rep.check(f"{href}: its link to {link}", bad, quiet=True)
                followed += 1
            except Hung as e:
                rep.check(f"{href}: its link to {link}", [f"the page stopped answering ({e})"])
                t.reopen(href)
    print(f"  {'links inside pages to other tabs:':<48} ok   {followed} followed")
    check_views(t, rep, menu)
    if "/" in menu:
        check_moved(t, rep)
    for href in KEPT:
        if href in menu:
            check_kept(t, rep, href)


# --- views (4.4e.11) ----------------------------------------------------------------------------------

def chosen_views(t: Tabs) -> list[str]:
    """The names of the chosen tabs of the page's own view switch: one, on a page that has views."""
    now = t.call("views")
    return [x["label"] for x in now["tabs"] if x["selected"]] if now else []


def view_tabs(t: Tabs) -> list[dict]:
    """The tabs of the page's own view switch, as controls; none on a page with one view."""
    return [c for c in t.call("controls") if c["role"] == "tab"]


def each_view(t: Tabs, href: str, bad: list[str]):
    """Go to `href` and yield each of its views' names, the view chosen; one "" for a tab with one view.

    A view is chosen by its tab, as a reader chooses it; what the page reports on the way is added to `bad`.
    After the last view the first is chosen again, so the tab is left as its menu link shows it.
    """
    t.go(href)
    names = [c["label"] for c in view_tabs(t)]
    if not names:
        yield ""
        return
    for name in names:
        bad += [f"view {name!r}: {p}" for p in choose_view(t, name)]
        yield name
    choose_view(t, names[0])


def choose_view(t: Tabs, name: str) -> list[str]:
    """Press the tab named `name` and wait for its view; what the page reported, and the tab not taking."""
    tab = next((c for c in view_tabs(t) if c["label"] == name), None)
    if tab is None:
        return [f"no tab named {name!r}"]
    if not tab["selected"]:
        t.call("press", tab["key"])
        t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
    found = t.problems()
    # On a machine with every core busy the view can take longer to come than the text above needs to be still.
    deadline = time.monotonic() + VIEW_S
    while not (now := next((c for c in view_tabs(t) if c["label"] == name), None)) or not now["selected"]:
        if time.monotonic() > deadline:
            break
        time.sleep(0.1)
    if not now or not now["selected"]:
        found.append("its tab was pressed and is not the chosen one")
    return found


def label_of(href: str, view: str) -> str:
    return f"{href} [{view}]" if view else href


def check_views(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    """Each tab of VIEWS shows the views the table names, one at a time, and no other tab has a tab list."""
    for href in menu:
        t.go(href)
        v = t.call("views")
        if href not in VIEWS:
            if v is not None:
                rep.check(f"{href}: views", [f"it has a tab list ({[x['label'] for x in v['tabs']]}) that VIEWS does not name: "
                                             "its other views would go unused"])
            continue
        want = VIEWS[href]
        bad: list[str] = []
        if v is None:
            rep.check(f"{href}: views", ["no tab list in the page: the views VIEWS names cannot be reached"])
            continue
        if [x["label"] for x in v["tabs"]] != [name for name, _ in want]:
            bad.append(f"its tabs are {[x['label'] for x in v['tabs']]}, not {[name for name, _ in want]}")
        if not v["name"]:
            bad.append("its tab list has no accessible name")
        seen: dict[str, list[str]] = {}
        for name, search in want:
            bad += [f"view {name!r}: {p}" for p in choose_view(t, name)]
            now = t.call("views")
            at = t.call("at")
            if not now:
                bad.append(f"view {name!r}: the tab list went away")
                break
            chosen = [x for x in now["tabs"] if x["selected"]]
            if [x["label"] for x in chosen] != [name]:
                bad.append(f"view {name!r}: the chosen tabs are {[x['label'] for x in chosen]}")
            if [x["label"] for x in now["tabs"] if x["stop"] == 0] != [name]:
                bad.append(f"view {name!r}: the tabs that take a Tab stop are {[x['label'] for x in now['tabs'] if x['stop'] == 0]}")
            if now["panels"] != 1 or not now["panel"] or now["panel"]["role"] != "tabpanel":
                bad.append(f"view {name!r}: {now['panels']} panels drawn, and the chosen tab names {now['panel']}")
            elif chosen and now["panel"]["labelledBy"] != chosen[0]["id"]:
                bad.append(f"view {name!r}: its panel is labelled by {now['panel']['labelledBy']!r}, not by its tab")
            if now["search"] != search:
                bad.append(f"view {name!r}: the address reads {now['search']!r}, not {search!r}")
            if at["path"] != href or at["current"] != [href]:
                bad.append(f"view {name!r}: the path is {at['path']} and the menu marks {at['current']}")
            if not now["headings"]:
                bad.append(f"view {name!r}: no panel heading is drawn")
            seen[name] = now["headings"]
        # No panel of one view is drawn in another.
        for a, ha in seen.items():
            for b, hb in seen.items():
                if a < b and set(ha) & set(hb):
                    bad.append(f"views {a!r} and {b!r} both draw {sorted(set(ha) & set(hb))}")
        # The arrow keys walk the tab list from the first view round to it again, focus going with the choice;
        # Home and End go to its ends.
        bad += [f"back to {want[0][0]!r}: {p}" for p in choose_view(t, want[0][0])]
        order = [name for name, _ in want]
        walk = [("ArrowRight", order[(i + 1) % len(order)]) for i in range(len(order))]
        walk += [("ArrowLeft", order[-1]), ("Home", order[0]), ("End", order[-1]), ("Home", order[0])]
        for key, expect in walk:
            t.call("viewKey", key)
            t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
            deadline = time.monotonic() + VIEW_S  # as in choose_view: a busy machine shows a view later
            while (chosen := chosen_views(t)) != [expect] and time.monotonic() < deadline:
                time.sleep(0.1)
            now = t.call("views")
            if chosen != [expect]:
                bad.append(f"{key}: the chosen tabs are {chosen}, not [{expect!r}]")
            elif now["focus"] != expect:
                bad.append(f"{key}: focus is on {now['focus']!r}, not on the tab {expect!r}")
        bad += t.problems()
        # A link to a view opens it: the address alone chooses the view. check_moved opens the tabs of MOVED.
        moved = [name for name, _ in MOVED.values()] if href == "/" else []
        for name, search in want:
            if name in moved:
                continue
            t.load(href + search)
            now = t.call("views")
            chosen = [x["label"] for x in (now["tabs"] if now else []) if x["selected"]]
            if chosen != [name]:
                bad.append(f"{href}{search} opens with {chosen} chosen, not [{name!r}]")
            bad += [f"{href}{search}: {p}" for p in t.problems()]
        t.go(QUIET)
        rep.check(f"{href}: its {len(want)} views, by tab, by key and by address", bad,
                  "; ".join(f"{name}: {len(h)} panels" for name, h in seen.items()))


# --- the pages that became tabs of `/` (4.3.18) -----------------------------------------------------------

def check_moved(t: Tabs, rep: plab.Report) -> None:
    """Each address of MOVED opens its tab of `/`, a query and a hash kept; Back and Forward go through the tabs."""
    queries = dict(VIEWS["/"])
    for old, (name, _) in MOVED.items():
        t.load(old + "?seed=7#here")
        now, at = t.call("views"), t.call("at")
        bad = [] if chosen_views(t) == [name] else [f"it opens {chosen_views(t)}"]
        expected = f"/?seed=7&{queries[name][1:]}#here"
        address = at["path"] + (now["search"] + now["hash"] if now else "")
        if address != expected:
            bad.append(f"the address becomes {address}, not {expected}")
        title = now["title"].split(" \u2014 ")[0] if now else ""
        if not title or not name.startswith(title):
            bad.append(f"the document's title is {title!r}, not the tab's")
        rep.check(f"{old}?seed=7#here opens / [{name}]", bad + t.problems(), expected)

    old, (first, _) = next(iter(MOVED.items()))
    visited = [first, "Logs", "Status"]
    t.load(QUIET)
    t.load(old)  # an old address takes one entry of the history, not two
    bad = [p for name in visited[1:] for p in choose_view(t, name)]
    for how, expected in (("back", visited[-2::-1]), ("forward", visited[1:])):
        for name in expected:
            t.js(f"history.{how}()")
            t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
            if chosen_views(t) != [name]:
                bad.append(f"{how}: {chosen_views(t)} is chosen, not [{name!r}]")
    bad += t.problems()
    t.js(f"history.go({-len(visited)})")
    at = t.arrive(QUIET, None)
    if at["path"] != QUIET:
        bad.append(f"back past the first tab leads to {at['path']}, not to the page before it, {QUIET}")
    rep.check("/: Back and Forward go through its tabs", bad, " > ".join(visited))
    t.problems()


#: The pages that keep every tab mounted: what a reader made in one must outlast a look at another.
KEPT = ("/ca", "/tls")


def check_kept(t: Tabs, rep: plab.Report, href: str) -> None:
    """What a reader chose or made in a tab of `href` is there after the others were open, and Back goes to the tab before."""
    names = [name for name, _ in VIEWS[href]]
    t.load(QUIET)
    t.go(href)
    bad: list[str] = []
    for name in names:  # another value in the first select of each tab that has one: a new hierarchy or handshake, on the first tab
        bad += choose_view(t, name)
        c = next((c for c in t.call("controls") if c["kind"] == "select" and not c["disabled"] and len(c["options"]) > 1), None)
        if c:
            t.call("choose", c["key"], next(o for o in c["options"] if o != c["value"]))
            t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
    walks: list[dict[str, tuple]] = []
    for _ in range(2):
        walk = {}
        for name in names:
            bad += choose_view(t, name)
            walk[name] = (t.js("document.querySelector('main').innerText"), [(c["key"], c["value"]) for c in t.call("controls")])
        walks.append(walk)
    bad += [f"[{name}] is not as it was left, once the other tabs were open" for name in names if walks[0][name] != walks[1][name]]
    chosen = sum(kind.startswith("select:") for _, controls in walks[0].values() for kind, _ in controls)
    for name in names[-2::-1]:
        t.js("history.back()")
        t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
        if chosen_views(t) != [name]:
            bad.append(f"back: {chosen_views(t)} is chosen, not [{name!r}]")
    rep.check(f"{href}: its tabs keep what was chosen and made", bad + t.problems(), f"{len(names)} tabs, {chosen} selects, then Back through them")


def check_asks(t: Tabs, rep: plab.Report) -> None:
    """A tab of `/` asks the backend for its own data alone, and for nothing once another tab is chosen."""
    still = next(name for name, api in MOVED.values() if not api)  # the tab that asks for nothing
    asks = {"Status": STATUS_ASKS, **{name: api for name, api in MOVED.values() if api}}
    t.go(QUIET)
    t.call("takeAsked")
    t.go("/")
    bad: list[str] = []
    for name, api in asks.items():
        bad += choose_view(t, name)
        asked = {a for a in t.call("takeAsked") if a.startswith("/api/")}
        if not any(a.startswith(api) for a in asked):
            bad.append(f"[{name}] did not ask for {api} when it was opened")
        # The configuration is every page's: without a backend it has no answer yet, so each tab that opens asks once more.
        bad += [f"{a} was asked for while [{name}] was open" for a in sorted(asked) if not a.startswith(api) and a != "/api/config"]
    bad += choose_view(t, still)
    t.call("takeAsked")
    time.sleep(ASKS_S)
    after = collections.Counter(a for a in t.call("takeAsked") if a.startswith("/api/"))
    if after:
        bad.append(f"with [{still}] open the page still asked for {dict(after)} in {ASKS_S:g} s")
    if left := t.call("live")["intervals"]:
        bad.append(f"with [{still}] open {left} intervals are still set")
    rep.check("/: only the open tab asks the backend", bad, f"{', '.join(asks)} one after another, then [{still}] without a request or an interval")


# --- controls (4.3.9) ---------------------------------------------------------------------------------

def check_controls(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    print("controls: every control on every tab")
    total = 0
    shared = dict.fromkeys(toolbar_selects(), "")  # label -> the tab, and its view, they were set on
    for href in menu:
        opening: list[str] = []
        for view in each_view(t, href, opening):
            total += controls_in_view(t, rep, href, view, shared, opening)
            opening.clear()
    print(f"  {total} actions in all")


def controls_in_view(t: Tabs, rep: plab.Report, href: str, view: str, shared: dict[str, str], opening: list[str]) -> int:
    """Use every control of the view shown (the tab's only view when `view` is ""); returns the number of actions.

    `opening` is what the page reported while the view was chosen, and `shared` which tab the toolbar's
    recording selects were set on.
    """
    # The view's own tab list is not one of its controls: pressing a tab here would change the view
    # under the rounds below. each_view presses every tab, and `tabs` holds the switch to its contract.
    done: set[str] = {c["key"] for c in view_tabs(t)}
    switch = len(done)
    once: set[str] = set()
    bad: list[str] = list(opening)
    looks: dict[str, str] = {}
    actions = 0
    for _ in range(4):  # a later round for what an earlier one enabled or revealed
        progressed = False
        for key in [c["key"] for c in t.call("controls")]:
            # Read it again: an earlier control may have changed it (a network
            # changes which nodes a demand can name) or removed it.
            c = None if key in done else t.call("control", key)
            if not c or c["skip"]:
                continue
            if c["kind"] == "select" and shared.get(c["label"], "") not in ("", label_of(href, view)):
                once.add(c["label"])
                continue
            if c["disabled"]:
                if not (c["opacity"] < 1 and c["cursor"] == "not-allowed"):
                    looks[c["key"]] = f"opacity {c['opacity']:.2f}, cursor {c['cursor']}"
                continue
            n, found = exercise(t, href, c)
            if c["kind"] == "select" and c["label"] in shared:
                shared[c["label"]] = label_of(href, view)
            done.add(c["key"])
            actions += n
            bad += found
            progressed = True
        if not progressed:
            break
    enabled_by = enable_the_rest(t, href, view, done, bad)
    actions += sum(enabled_by.values())
    t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
    time.sleep(1.0)
    bad += [f"after its controls: {p}" for p in t.problems()]
    bad += [f"{k} is disabled but does not look it ({v})" for k, v in looks.items()]
    last = t.call("controls")
    skipped = collections.Counter(c["skip"] for c in last if c["skip"])
    never = sorted({c["label"] for c in last if not c["skip"] and c["key"] not in done and c["label"] not in once})
    detail = f"{len(done) - switch} controls, {actions} actions"
    if once:
        skipped[f"of the toolbar's recording selects (set on {shared[next(iter(once))]})"] = len(once)
    if skipped:
        detail += "; left alone: " + ", ".join(f"{n} {why}" for why, n in sorted(skipped.items()))
    for what, n in enabled_by.items():
        detail += f"; with {what}: {n} more actions"
    if never:
        detail += f"; never enabled: {', '.join(never)}"
    rep.check(label_of(href, view), bad, detail)
    return actions


def enable_the_rest(t: Tabs, href: str, view: str, done: set[str], bad: list[str]) -> dict[str, int]:
    """Set each select ENABLE_WITH names for this view of `href`, use the controls that enabled, and set it back.

    Returns the number of actions per setting, as "<select> = <value>". A select or an option that
    is not there is a finding: the table would otherwise stop pressing what it was written for.
    """
    out: dict[str, int] = {}
    for label, value in ENABLE_WITH.get(label_of(href, view), ()):
        sel = next((c for c in t.call("controls") if c["kind"] == "select" and c["label"] == label), None)
        if sel is None:
            bad.append(f"{label!r}, which enables the rest of this tab's controls, is not on the page")
            continue
        if t.call("choose", sel["key"], value) != "ok":
            bad.append(f"{label!r} has no option {value!r}")
            continue
        t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
        bad += [f"{label!r} set to {value!r}: {p}" for p in t.problems()]
        n = 0
        for key in [c["key"] for c in t.call("controls")]:
            c = None if key in done else t.call("control", key)
            if not c or c["skip"] or c["disabled"] or c["kind"] == "select":
                continue
            k, found = exercise(t, href, c)
            done.add(c["key"])
            n += k
            bad += [f"with {label!r} = {value!r}, {f}" for f in found]
        out[f"{label} = {value}"] = n
        t.call("choose", sel["key"], sel["value"])
        t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
    return out


# --- leave (4.3.10) -----------------------------------------------------------------------------------

def check_leave(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    t.go(QUIET)
    time.sleep(0.8)
    base = t.window()
    print(f"leave: each tab, running where it can, left for {QUIET}, which runs "
          f"{base['intervals']} intervals, {base['frames']} frames and {base['timers']} timers in {WINDOW_S:g} s, "
          f"{base['sockets']} sockets")
    for href in menu:
        if href == QUIET:
            continue
        t.go(href)
        # Each view is left on its own, from a fresh arrival: what one view started must not be laid at another's door.
        for view in [c["label"] for c in view_tabs(t)] or [""]:
            try:
                leave_one(t, rep, href, base, view)
            except Hung as e:
                rep.check(f"{label_of(href, view)}, left for {QUIET}", [f"the page stopped answering ({e})"])
                t.reopen(QUIET)
    if "/" in menu:
        check_asks(t, rep)


def leave_one(t: Tabs, rep: plab.Report, href: str, base: dict, view: str = "") -> None:
    t.go(href)
    opening = choose_view(t, view) if view else []
    run = next((c for c in t.call("controls") if c["kind"] == "button" and c["label"] == "Run" and not c["disabled"]), None)
    if run:
        t.call("takeAsked")
        t.call("press", run["key"])
    time.sleep(RUN_S)
    there = t.window()
    # A run in the browser asks the stack for nothing (4.4c.12, 4.4e.6, 4.5.13).
    asked = sorted({a for a in t.call("takeAsked") if a.startswith("/api/")} - {"/api/config"}) if run else []
    t.go(QUIET)
    time.sleep(0.8)
    left = t.window()
    bad = [f"view {view!r}: {p}" for p in opening] + t.problems() + [f"its run asked for {a}" for a in asked]
    if left["intervals"] > base["intervals"]:
        bad.append(f"{left['intervals'] - base['intervals']} interval(s) still set on {QUIET}")
    if left["sockets"] > base["sockets"]:
        bad.append(f"{left['sockets'] - base['sockets']} socket(s) still open on {QUIET}")
    if left["frames"] > base["frames"] + 1:
        bad.append(f"{left['frames']} animation frames in {WINDOW_S:g} s on {QUIET}, which draws {base['frames']}")
    if left["timers"] > base["timers"] + 1:
        bad.append(f"{left['timers']} timers set in {WINDOW_S:g} s on {QUIET}, which sets {base['timers']}")
    rep.check(f"{label_of(href, view)}{' running' if run else ''}, left for {QUIET}", bad,
              f"there {there['frames']} frames, {there['timers']} timers, {there['intervals']} intervals, "
              f"{there['sockets']} sockets; after: {left['frames']}, {left['timers']}, {left['intervals']}, {left['sockets']}")


# --- exports (4.3.11) ---------------------------------------------------------------------------------

#: What a saved picture of a figure says of itself, in the figure. The architecture drawing of `/` is none of these things.
PICTURE_SAYS = re.compile(r"simulation|not a measurement|model|idealised|in this tab|not on this run|not observed|computed here|computed from"
                          r"|medians? |calculated|the running stack|no query|illustrat", re.I)
PLAIN_DRAWINGS = ("overview",)
#: The share of a saved picture that must not be its commonest colour. The barest of 60 had 6 % on 2026-12-31.
PICTURE_INK_MIN = 0.02
#: ... and a JSON file of a page that computes what it shows (src/lib/labMap.ts, its kind): a key that says so.
JSON_SAYS = re.compile(r'"(?:simulation|model)":')
STEM = re.compile(r"-\d{8}-\d{6}Z\.\w+$")


def csv_problems(text: str) -> list[str]:
    """A header with a name for each column, as many cells in every row, and no text cell a spreadsheet would run."""
    rows = list(csv.reader(io.StringIO(text), strict=True))
    head = rows[0]
    bad = [f"row {i} has {len(r)} cells, the header {len(head)}" for i, r in enumerate(rows, 1) if len(r) != len(head)][:2]
    if "" in head or len(set(head)) != len(head):
        bad.append(f"a column has no name, or two have one: {head}")
    cells = [(head[k], c) for r in rows[1:] for k, c in enumerate(r[:len(head)])]
    bad += [f"{name} holds {c[:60]!r}" for name, c in cells if re.search(ODD, c)][:2]
    bad += [f"{name} starts as a formula: {c[:60]!r}" for name, c in cells if re.match(r"[=+\-@\t\r]", c) and number(c) is None][:2]
    return bad


def file_problems(label: str, f: dict, empty_csv: str) -> list[str]:
    if f.get("unread"):
        return [f"{f['name']}: {f['unread']}"]
    if f["size"] <= 0:
        return [f"{f['name']} is empty"]
    if label == "Logs" and not f.get("lines"):
        return [f"{f['name']} has no line of text"]
    if label == "JSON" and "json" not in f:
        return [f"{f['name']} does not parse: {f.get('jsonError', 'not read as text')}"]
    if label == "CSV" and f.get("lines") == 1 and f.get("first") == empty_csv:
        return []  # a table with no rows yet, said in the file
    if label == "CSV" and (f.get("lines", 0) < 2 or f.get("fields", 0) < 2):
        return [f"{f['name']}: {f.get('lines', 0)} lines, {f.get('fields', 0)} fields in the first: {f.get('first', '')!r}"]
    if label == "CSV":
        return [f"{f['name']}: {p}" for p in csv_problems(f["text"])]
    if label == "PNG" and not (f.get("png") and f["png"][0] > 0 and f["png"][1] > 0):
        return [f"{f['name']} is not a PNG that decodes: head {f.get('head')} {f.get('pngError', '')}"]
    if label == "PNG" and f["ink"] < PICTURE_INK_MIN:
        return [f"{f['name']} is all but one colour: {100 * f['ink']:.2f} % of it is anything else"]
    if label == "PNG" and "says" in f and STEM.sub("", f["name"]) not in PLAIN_DRAWINGS and not PICTURE_SAYS.search(f["says"]):
        return [f"{f['name']} does not say what it is: {f['says'][:160]!r}"]
    if label == "CBOM":
        b = f.get("cbom")
        if not b:
            return [f"{f['name']} is not a CycloneDX BOM: {f.get('jsonError') or f.get('json') or 'not read as JSON'}"]
        bad = [] if f["name"].endswith(".cdx.json") else [f"{f['name']} is not named .cdx.json"]
        bad += [] if f.get("type") == CBOM_MEDIA_TYPE else [f"{f['name']} is {f.get('type')!r}, not {CBOM_MEDIA_TYPE}"]
        bad += [] if b["spec"] == "1.7" else [f"specVersion {b['spec']!r}, not 1.7"]
        bad += [] if b["algorithms"] > 0 else ["no algorithm in it"]
        bad += [] if b["unresolved"] == 0 else [f"{b['unresolved']} references to no bom-ref in it"]
        bad += [] if b["secrets"] == 0 else [f"{b['secrets']} related materials not a public key, or with a value"]
        return bad
    return []


def describe(label: str, f: dict, empty_csv: str) -> str:
    if label == "CBOM" and f.get("cbom"):
        b = f["cbom"]
        return (f"CBOM {b['spec']}: {b['components']} components, {b['algorithms']} algorithms, "
                f"{b['certificates']} certificates, {b['protocols']} protocols")
    if label == "PNG" and f.get("png"):
        return f"PNG {f['png'][0]}x{f['png'][1]}"
    if label == "JSON" and f.get("json"):
        return f"JSON {f['json']}"
    if label == "CSV" and f.get("first") == empty_csv and f.get("lines") == 1:
        return f"CSV {empty_csv!r} (no rows yet)"
    if label == "CSV":
        return f"CSV {f.get('lines')} lines x {f.get('fields')}"
    return f"{label} {f['size']} B"


def check_exports(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    print("exports: Logs, JSON, CSV and PNG on every tab that offers them")
    tabs_with = 0
    for href in menu:
        try:
            opening: list[str] = []
            for view in each_view(t, href, opening):
                tabs_with += export_one(t, rep, href, view, opening)
                opening.clear()
        except Hung as e:
            rep.check(f"{href}: exports", [f"the page stopped answering ({e})"])
            tabs_with += 1
            t.reopen(href)
    if not tabs_with:
        rep.check("exports: some tab offers them", ["no tab has an export button: the labels moved"])
    if "/bb84" in menu:
        gallery_copies(t, rep)


def gallery_copies(t: Tabs, rep: plab.Report) -> None:
    """With "copy to shared gallery" ticked a saved JSON, CSV and PNG go to the gallery as well, once each, and the log does not (row 4.4b.12)."""
    bad: list[str] = []
    t.go("/bb84")
    use(t, "button", "Step", bad)
    until(t, RUN_LINE_JS, lambda v: "1" in str(v))
    use(t, "checkbox", t.lit["gallery"], bad)
    sent = {}
    for label in ("JSON", "CSV", "PNG", "Logs"):
        before = t.call("writes")
        saved(t, label, bad, 1)
        time.sleep(0.5)
        sent[label] = t.call("writes") - before
    if sent != {"JSON": 1, "CSV": 1, "PNG": 1, "Logs": 0}:
        bad.append(f"copies sent to the gallery: {sent}")
    use(t, "checkbox", t.lit["gallery"], bad)
    t.problems()  # the held-back copies are refused here, and the toolbar says so
    rep.check("/bb84: copies to the gallery, when they are asked for", bad, f"{sent}")


#: The export buttons that a tab does without: `/` has other ones in each view, and /hil makes nothing to save (row 4.6.17).
LACKS = {"/": {"Logs", "CSV"}, "/interop": {"Logs"}, "/vpn": {"Logs"}, "/hil": set(EXPORTS),
         "/ [Topology]": set(EXPORTS)}  # that view draws, and saves, what the running stack answers


def export_one(t: Tabs, rep: plab.Report, href: str, view: str = "", opening: list[str] | None = None) -> int:
    """The exports of one tab, in the view it shows (each_view chose it); 1 if it has any, else 0."""
    where = label_of(href, view)
    cs = t.call("controls")
    present = [c for c in cs if c["kind"] == "button" and c["role"] != "tab"
               and (c["text"] in EXPORTS or re.match(CBOM_BUTTON, c["text"]))]
    lacking = sorted(set(EXPORTS) - {c["text"] for c in present} - LACKS.get("/ [Topology]" if t.served_here and where == "/ [Topology]" else href, set()))
    if not present and not lacking:
        return 0
    bad: list[str] = list(opening or []) + [f"no {b} button" for b in lacking]
    gallery = next((c for c in cs if c["label"] == t.lit["gallery"]), None)
    if gallery and gallery["value"]:
        rep.check(f"{where}: exports", [f"{t.lit['gallery']!r} is ticked when the tab opens"])
        return 1
    # Something to export: three Steps where the tab steps, else one press of
    # its own "Run ..." button (/pqc's "Run round-trips"), as a reader would.
    step = next((c for c in cs if c["kind"] == "button" and c["label"] == "Step" and not c["disabled"]), None)
    runs = None if step else next((c for c in cs if c["kind"] == "button" and not c["disabled"] and not c["skip"]
                                   and c["label"].startswith("Run ")), None)
    if step:
        for _ in range(3):
            t.call("press", step["key"])
            t.call("settle")
            time.sleep(0.4)
    elif runs:
        t.call("press", runs["key"])
        t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
    t.call("takeDownloads")
    made = []
    for c in present:
        if t.served_here and c["text"] == "Logs" and c["title"] == t.lit["serverLog"]:
            made.append("Logs is the server's log here: not without a backend (--base reads it)")
            continue
        if not t.call("enabled", c["key"]):
            made.append(f"{c['text']} disabled")
            continue
        sent = t.call("writes")
        t.call("press", c["key"])
        deadline = time.monotonic() + 20
        while t.call("downloads") == 0 and time.monotonic() < deadline:
            time.sleep(0.1)
        time.sleep(0.2)
        files = t.call("takeDownloads")
        if t.call("writes") != sent:
            bad.append(f"{c['text']} sent something to the server, though no copy to the gallery was asked for")
        label = "CBOM" if re.match(CBOM_BUTTON, c["text"]) else c["text"]
        if len(files) != 1:
            bad.append(f"{c['text']} made {len(files)} files, not 1: {[f['name'] for f in files]}")
        for f in files:
            bad += [f"{c['text']}: {p}" for p in file_problems(label, f, t.lit["emptyCsv"])]
            if label == "JSON" and page_kinds().get(href) in ("simulation", "model") and not JSON_SAYS.search(f.get("text", "")):
                bad.append(f"{f['name']} does not say that it is a {page_kinds()[href]}")
        if files:
            made.append(describe(label, files[0], t.lit["emptyCsv"]))
    failed = [a for a in t.call("alerts") if a.startswith(t.lit["exportFailed"].rstrip())]
    bad += [f"the toolbar reads {a!r}" for a in failed] + t.problems()
    first = " after 3 Steps" if step else f" after {runs['label']!r}" if runs else ""
    rep.check(f"{where}: exports{first}", bad, "; ".join(made))
    return 1


FRONTEND = Path(__file__).resolve().parents[1] / "services" / "webui-frontend"
REPLAY_STEP_TITLE = "Show the next step of "
REPLAY_RESET_TITLE = "Reset the replay of "
FIGURE_STEPS = 3
SCROLL_STEPS_MAX = 60
#: Figures (svg ids) whose text alternative names the step shown and that are drawn to fit a phone, without a box
#: of their own to scroll in (row 4.3.14): /pki's chain (src/components/replay/ChainSvg.tsx, row 4.4f.19).
SAYS_ITS_STEP = ("pki-flow",)
PHONE_PX = 320
PHONE_HEIGHT_PX = 812
#: The smallest text a figure that fits a phone may draw there, in CSS px.
PHONE_TEXT_MIN_PX = 8
#: What moves in a figure, and how much: elements marked [data-moves], and how many have a transition that takes time.
FIGURE_MOTION_JS = """(() => { const svg = document.getElementById(__ID__); if (!svg) return null;
  const els = [...svg.querySelectorAll('[data-moves]')];
  const takes = (el) => getComputedStyle(el).transitionDuration.split(',').some((d) => parseFloat(d) > 0);
  return { parts: els.length, moving: els.filter(takes).length }; })()"""
#: How a figure lies on the screen: the page's and its boxes' sideways scroll, where it is drawn, its smallest text.
PHONE_JS = """(() => { const svg = document.getElementById(__ID__); if (!svg) return null;
  const r = svg.getBoundingClientRect(), vb = svg.viewBox && svg.viewBox.baseVal;
  const scale = vb && vb.width ? r.width / vb.width : 1;
  const sizes = [...svg.querySelectorAll('text')].filter((t) => t.textContent.trim())
    .map((t) => parseFloat(getComputedStyle(t).fontSize) * scale);
  const boxes = [];
  for (let e = svg.parentElement; e && e.tagName !== 'BODY'; e = e.parentElement) {
    if (e.scrollWidth - e.clientWidth > 1) boxes.push(`${e.tagName.toLowerCase()}${e.id ? '#' + e.id : ''} by ${e.scrollWidth - e.clientWidth}px`);
  }
  return { layout: svg.getAttribute('data-layout') || '', page: document.scrollingElement.scrollWidth, left: r.left, right: r.right,
           width: Math.round(r.width), smallest: sizes.length ? Math.min(...sizes) : 0, boxes }; })()"""


def check_figures(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    print("figures: every drawn figure on every tab, and each replay stepped")
    for href in menu:
        try:
            opening: list[str] = []
            for view in each_view(t, href, opening):
                figures_one(t, rep, href, view, opening)
                opening.clear()
        except Hung as e:
            rep.check(f"{href}: figures", [f"the page stopped answering ({e})"])
            t.reopen(href)


def figures_one(t: Tabs, rep: plab.Report, href: str, view: str, opening: list[str]) -> None:
    """The figures and replays of one tab, in the view it shows (each_view chose it)."""
    figs = t.js("""(() => [...document.querySelectorAll('main svg[role="img"]')]
        .filter((s) => s.getClientRects().length)
        .map((s) => { const r = s.getBoundingClientRect();
                      return { id: s.id || '', label: (s.getAttribute('aria-label') || '').trim(),
                               w: Math.round(r.width), h: Math.round(r.height) }; }))()""")
    bad = list(opening) + [f"a figure {f['id'] or '(no id)'} has no accessible name" for f in figs if not f["label"]]
    bad += [f"the figure {f['id'] or f['label'][:40]} is drawn {f['w']}x{f['h']}" for f in figs if f["w"] < 40 or f["h"] < 10]
    steps = [c for c in t.call("controls") if c["kind"] == "button" and c["title"].startswith(REPLAY_STEP_TITLE)]
    replays = []
    for step in steps:
        what = step["title"][len(REPLAY_STEP_TITLE):]
        # The replay's controls (components/replay/ReplayControls.tsx) sit above its figure in the same panel:
        # the line is their live region, the figure the next drawn svg after them.
        line = (f"(() => {{ const what = {json.dumps(what)}; const b = [...document.querySelectorAll('main button')].find((x) => x.title === {json.dumps(step['title'])});"
                " if (!b) return null; const box = b.closest('div').parentElement;"
                " const p = document.querySelector('main p[data-replay-line=\"' + what + '\"]') || box.querySelector('p[aria-live]');"
                " let svg = document.querySelector('main svg[data-replay-what=\"' + what + '\"]');"
                " if (!svg) { let n = box.nextElementSibling;"
                "   while (n && !svg) { svg = n.matches('svg[role=\"img\"]') ? n : n.querySelector('svg[role=\"img\"]'); n = n.nextElementSibling; } }"
                " return [p ? p.textContent.trim() : '', svg ? svg.innerHTML.length + ':' + svg.innerHTML.slice(-300) : '',"
                " svg ? svg.id : '', svg ? (svg.getAttribute('aria-label') || '') : ''];})()")
        first = t.js(line)
        if not first:
            bad.append(f"{what}: its Step button went away")
            continue
        says = first[2] in SAYS_ITS_STEP
        named = True
        seen_lines, seen_figs, seen_names = [first[0]], {first[1]}, [first[3]]
        for _ in range(FIGURE_STEPS):
            t.call("press", step["key"])
            t.call("settle")
            time.sleep(0.15)
            now = t.js(line)
            if not now:
                bad.append(f"{what}: its Step button went away after a step")
                break
            if now[0] == seen_lines[-1]:
                bad.append(f"{what}: Step left the line as it was ({now[0][:60]!r})")
            if says and (now[3] == seen_names[-1] or now[0] not in now[3]):
                named = False
                bad.append(f"{what}: the figure's text alternative does not say the step its line says ({now[3][:80]!r})")
            seen_lines.append(now[0])
            seen_figs.add(now[1])
            seen_names.append(now[3])
        if first[1] and len(seen_figs) < 2:
            bad.append(f"{what}: {FIGURE_STEPS} Steps did not change its figure")
        notes = ["names its step"] if says and named else []
        if first[2]:
            bad += figure_motion(t, first[2], step, line, what, notes)
        if says:
            bad += figure_on_a_phone(t, first[2], what, notes)
        # Its title goes on ("... to before its first step"): until 2026-12-04 this looked for the title
        # exactly, found no button, and so never pressed one.
        reset = next((c for c in t.call("controls") if c["kind"] == "button"
                      and c["title"].startswith(f"{REPLAY_RESET_TITLE}{what} ")), None)
        if not reset:
            bad.append(f"{what}: no Reset button")
        elif t.call("enabled", reset["key"]):
            t.call("press", reset["key"])
            t.call("settle")
            back = t.js(line)
            if back and back[0] != t.lit["beforeFirst"]:
                bad.append(f"{what}: Reset did not take it back to before its first step ({back[0][:60]!r})")
        replays.append(what + (f" ({'; '.join(notes)})" if notes else ""))
    bad += t.problems()
    if figs or steps or bad:
        rep.check(f"{label_of(href, view)}: figures", bad, f"{len(figs)} drawn" + (f"; replays of {', '.join(replays)}" if replays else ""))

    # A page whose figures sit in tabs (src/pages/ProtocolLab.tsx): the second tab's figure and replay are measured
    # too, and the tab bar's arrow keys move the selection. The first tab is restored afterwards.
    if href == "/protocol-lab":
        clicked = t.js("(() => { const b = document.querySelector('main [role=\"tab\"][aria-controls=\"protocol-lab-panel-levels\"]');"
                       " if (!b) return false; b.click(); return true; })()")
        t.call("settle")
        if not clicked:
            bad2 = ["the levels tab is not there"]
        else:
            figs2 = t.js("""(() => [...document.querySelectorAll('main [role="tabpanel"] svg[role="img"]')]
                .filter((s) => s.getClientRects().length)
                .map((s) => ({ id: s.id || '', label: (s.getAttribute('aria-label') || '').trim(),
                               w: Math.round(s.getBoundingClientRect().width), h: Math.round(s.getBoundingClientRect().height) })))()""")
            bad2 = [f"a figure {f['id'] or '(no id)'} in the levels tab has no accessible name" for f in figs2 if not f["label"]]
            bad2 += [f"the levels tab's figure {f['id'] or f['label'][:40]} is drawn {f['w']}x{f['h']}" for f in figs2 if f["w"] < 40 or f["h"] < 10]
            steps2 = [c for c in t.call("controls") if c["kind"] == "button" and c["title"].startswith(REPLAY_STEP_TITLE)]
            if not steps2:
                bad2.append("no replay Step in the levels tab")
            else:
                step2 = steps2[0]
                what2 = step2["title"][len(REPLAY_STEP_TITLE):]
                line2 = (f"(() => {{ const what = {json.dumps(what2)}; const b = [...document.querySelectorAll('main button')].find((x) => x.title === {json.dumps(step2['title'])});"
                         " if (!b) return null; const box = b.closest('div').parentElement;"
                         " const p = document.querySelector('main p[data-replay-line=\"' + what + '\"]') || box.querySelector('p[aria-live]');"
                         " let svg = document.querySelector('main svg[data-replay-what=\"' + what + '\"]');"
                         " if (!svg) { let n = box.nextElementSibling;"
                         "   while (n && !svg) { svg = n.matches('svg[role=\"img\"]') ? n : n.querySelector('svg[role=\"img\"]'); n = n.nextElementSibling; } }"
                         " return [p ? p.textContent.trim() : '', svg ? svg.innerHTML.length + ':' + svg.innerHTML.slice(-300) : '',"
                         " svg ? svg.id : '', svg ? (svg.getAttribute('aria-label') || '') : ''];})()")
                first2 = t.js(line2)
                if not first2:
                    bad2.append("the levels replay's Step went away")
                else:
                    seen = [first2[0]]; seen_figs = {first2[1]}
                    for _ in range(FIGURE_STEPS):
                        t.call("press", step2["key"])
                        t.call("settle")
                        time.sleep(0.15)
                        now = t.js(line2)
                        if not now:
                            bad2.append("the levels replay's Step went away after a step"); break
                        if now[0] == seen[-1]:
                            bad2.append(f"the levels replay's Step left its line as it was ({now[0][:60]!r})")
                        seen.append(now[0]); seen_figs.add(now[1])
                    if first2[1] and len(seen_figs) < 2:
                        bad2.append(f"the levels replay: {FIGURE_STEPS} Steps did not change its figure")
            # The arrow keys move the selection: focus the levels tab and send ArrowLeft; the relay tab must be selected.
            sent = t.js("(() => { const a = document.querySelector('main [role=\"tab\"][aria-controls=\"protocol-lab-panel-levels\"]');"
                        " const b = document.querySelector('main [role=\"tab\"][aria-controls=\"protocol-lab-panel-relay\"]');"
                        " if (!a || !b) return false; a.focus(); a.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));"
                        " return true; })()")
            t.call("settle")
            moved = t.js("(() => { const b = document.querySelector('main [role=\"tab\"][aria-controls=\"protocol-lab-panel-relay\"]');"
                         " return b ? b.getAttribute('aria-selected') : null; })()") if sent else None
            if moved != "true":
                bad2.append(f"the tab bar's arrow keys did not move the selection: {moved}")
            # restore the first tab
            t.js("(() => { const b = document.querySelector('main [role=\"tab\"][aria-controls=\"protocol-lab-panel-relay\"]'); if (b) b.click(); return !!b; })()")
            t.call("settle")
        bad2 += t.problems()
        rep.check(f"{label_of(href, view)}: figures (levels tab)", bad2, f"{len(figs2) if clicked else 0} drawn; the tab bar's arrow keys")


def figure_motion(t: Tabs, svg_id: str, step: dict, line: str, what: str, notes: list[str]) -> list[str]:
    """A figure whose parts move must move with motion allowed, and with "reduce motion" emulated move nothing while
    its replay still steps. A figure with no such part has nothing to check."""
    probe = FIGURE_MOTION_JS.replace("__ID__", json.dumps(svg_id))
    allowed = t.js(probe)
    if not allowed or not allowed["parts"]:
        return []
    bad = []
    if not allowed["moving"]:
        bad.append(f"{what}: none of its {allowed['parts']} moving parts moves with motion allowed")
    t.cdp.send("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-reduced-motion", "value": "reduce"}]}, session=t.s)
    try:
        t.call("settle", 4)
        before = t.js(line)
        t.call("press", step["key"])
        t.call("settle")
        time.sleep(0.15)
        after = t.js(line)
        reduced = t.js(probe)
        if not after or not before or after[0] == before[0]:
            bad.append(f"{what}: with reduce motion asked for, Step did not move the replay on")
        if not reduced or reduced["moving"]:
            bad.append(f"{what}: with reduce motion asked for, {reduced['moving'] if reduced else '?'} of its parts still move")
        notes.append(f"{allowed['moving']} of {allowed['parts']} parts move, "
                     + (f"{reduced['moving']}" if reduced and reduced["moving"] else "none") + " with reduce motion")
    finally:
        t.cdp.send("Emulation.setEmulatedMedia", {"features": []}, session=t.s)
        t.call("settle", 4)
    return bad


def figure_on_a_phone(t: Tabs, svg_id: str, what: str, notes: list[str]) -> list[str]:
    """On a 320 px screen (emulated), the figure draws its narrow layout, fits without the page or any box around it
    scrolling sideways, and draws no text under PHONE_TEXT_MIN_PX."""
    probe = PHONE_JS.replace("__ID__", json.dumps(svg_id))
    t.cdp.send("Emulation.setDeviceMetricsOverride", {"width": PHONE_PX, "height": PHONE_HEIGHT_PX, "deviceScaleFactor": 1,
                                                       "mobile": True}, session=t.s)
    bad = []
    try:
        deadline = time.monotonic() + 5
        at = t.js(probe)
        # On a busy machine a chart beside the figure may still have its old width: wait for it too.
        while at and (at["layout"] != "narrow" or at["page"] > PHONE_PX) and time.monotonic() < deadline:
            time.sleep(0.1)
            at = t.js(probe)
        t.call("settle", 4)
        at = t.js(probe)
        if not at:
            return [f"{what}: its figure went away on a {PHONE_PX} px screen"]
        if at["layout"] != "narrow":
            bad.append(f"{what}: on a {PHONE_PX} px screen the figure keeps its {at['layout'] or 'only'} layout")
        if at["page"] > PHONE_PX:
            bad.append(f"{what}: on a {PHONE_PX} px screen the page scrolls sideways by {at['page'] - PHONE_PX}px")
        if at["left"] < -0.5 or at["right"] > PHONE_PX + 0.5:
            bad.append(f"{what}: on a {PHONE_PX} px screen the figure is drawn from {at['left']:.0f} to {at['right']:.0f} px")
        bad += [f"{what}: on a {PHONE_PX} px screen {b} scrolls sideways" for b in at["boxes"]]
        if at["smallest"] < PHONE_TEXT_MIN_PX:
            bad.append(f"{what}: on a {PHONE_PX} px screen its smallest text is {at['smallest']:.1f} px")
        notes.append(f"at {PHONE_PX} px, {at['layout'] or 'one'} layout {at['width']} px wide, smallest text {at['smallest']:.1f} px")
    finally:
        t.cdp.send("Emulation.clearDeviceMetricsOverride", {}, session=t.s)
        t.call("settle", 4)
    return bad


def check_scroll(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    print("scroll: every tab from its top to its end and back")
    for href in menu:
        try:
            opening: list[str] = []
            for view in each_view(t, href, opening):
                scroll_one(t, rep, href, view, opening)
                opening.clear()
        except Hung as e:
            rep.check(f"{href}: scroll", [f"the page stopped answering ({e})"])
            t.reopen(href)


def scroll_one(t: Tabs, rep: plab.Report, href: str, view: str, opening: list[str]) -> None:
    """One tab, in the view it shows, scrolled from its top to its end and back."""
    bad: list[str] = list(opening)
    # The tab counts as open once its heading is drawn, but its own first requests may still be on their way
    # (on /physics the /api/stack answer rewords a line, one line longer). Wait for them, as `choose_view`
    # does after a press: a height that changes while the page loads is not a page that keeps growing.
    t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
    info = t.js("(() => ({ h: document.scrollingElement.scrollHeight, v: innerHeight }))()")
    steps = 0
    while steps < SCROLL_STEPS_MAX:
        at = t.js("(() => { window.scrollBy(0, Math.round(innerHeight * 0.9));"
                  " return [Math.round(scrollY + innerHeight), document.scrollingElement.scrollHeight]; })()")
        t.call("settle")
        steps += 1
        if at[0] >= at[1] - 2:
            break
    end = t.js("(() => [document.scrollingElement.scrollHeight, Math.round(scrollY + innerHeight)])()")
    if steps >= SCROLL_STEPS_MAX:
        bad.append(f"the page kept growing: {SCROLL_STEPS_MAX} screens and no end ({info['h']} -> {end[0]} px)")
    t.call("settle", 4)
    again = t.js("document.scrollingElement.scrollHeight")
    if abs(again - end[0]) > 4:
        bad.append(f"its height moved after the end was reached: {end[0]} -> {again} px")
    t.js("window.scrollTo(0, 0)")
    t.call("settle")
    if t.js("Math.round(scrollY)") != 0:
        bad.append("it did not return to the top")
    bad += t.problems()
    rep.check(f"{label_of(href, view)}: scroll", bad, f"{steps} screens, {end[0]} px", quiet=not bad)


def _armor(kind: str, b64: str) -> str:
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {kind}-----\n" + ("\n" if kind.startswith("PGP") else "") + "\n".join(lines) + f"\n-----END {kind}-----\n"


def fixtures() -> dict[str, str]:
    """RFC 9881's ML-DSA-44 certificate (C.3) and RFC 9980's A.3 certificate and detached signature, from the
    vectors files the unit tests use, in the forms a reader would have them: a PEM file and pasted armor."""
    c = (FRONTEND / "src/lib/pki/vectors/rfc9881AppendixC.ts").read_text(encoding="utf-8")
    m = re.search(r'export const CERTIFICATES[^{]*\{\s*"ML-DSA-44": `([^`]+)`', c)
    p = (FRONTEND / "src/lib/pgp/vectors/rfc9980AppendixA.ts").read_text(encoding="utf-8")
    a3 = p[p.index('"A.3": {'):p.index('"A.4": {')]
    cert = re.search(r"cert: wrap\(`([^`]+)`\)", a3)
    sig = re.search(r"signature: wrap\(`([^`]+)`\)", a3)
    if not (m and cert and sig):
        raise plab.CannotRun("the inputs phase could not read its fixtures from the vectors files")
    squash = lambda s: "".join(s.split())  # noqa: E731
    return {
        "pem": _armor("CERTIFICATE", squash(m.group(1))),
        "pgpCert": _armor("PGP PUBLIC KEY BLOCK", squash(cert.group(1))),
        "pgpSig": _armor("PGP SIGNATURE", squash(sig.group(1))),
    }


def check_inputs(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    print("inputs: a certificate file opened on /pki, and another tool's armor pasted on /pgp")
    fx = fixtures()
    if "/pki" in menu:
        try:
            t.go("/pki")
            with tempfile.TemporaryDirectory(prefix="spa-tabs-inputs-") as tmp:
                path = Path(tmp) / "rfc9881-ml-dsa-44.pem"
                path.write_text(fx["pem"], encoding="ascii")
                # The page makes its first chain as it opens; give the file to the input once it has settled,
                # through the element itself (an object id), which a later render cannot leave stale.
                t.call("quiet", 3000, 10000, timeout=40)
                found = t.cdp.send("Runtime.evaluate", {
                    "expression": 'document.querySelector(\'input[type=file][aria-label="Certificate file"]\')'}, session=t.s)
                obj = (found.get("result") or {}).get("objectId")
                bad: list[str] = []
                if not obj:
                    bad.append("no file input labelled 'Certificate file'")
                else:
                    t.cdp.send("DOM.setFileInputFiles", {"files": [str(path)], "objectId": obj}, session=t.s)
                    deadline, rows = time.monotonic() + 20, None
                    while time.monotonic() < deadline:
                        # The table names the file in its caption. (Its ScrollRegion is a named region only when it
                        # overflows, so the caption, not the region's label, is what finds it at every width.)
                        rows = t.js("""(() => { const cap = [...document.querySelectorAll('main table caption')]
                                .find((c) => c.textContent.trim().startsWith('rfc9881-ml-dsa-44.pem'));
                            if (!cap) return null;
                            return { caption: cap.textContent.trim(),
                                     results: [...cap.closest('table').querySelectorAll('tr td:nth-child(2)')].map((d) => d.textContent.trim()) }; })()""")
                        if rows:
                            break
                        time.sleep(0.2)
                    if not rows:
                        seen = t.js("""(() => { const i = document.querySelector('input[type=file][aria-label="Certificate file"]');
                            const t = i && i.parentElement ? i.parentElement.innerText : '';
                            const p = t.slice(t.indexOf('goes nowhere.') + 13).trim().slice(0, 300);
                            return { files: i && i.files ? i.files.length : -1, near: p }; })()""")
                        bad.append(f"the opened file shows no checks after 20 s (the input holds {seen['files']} file(s); "
                                   f"the panel says {seen['near']!r})")
                    else:
                        if not rows["caption"].startswith("rfc9881-ml-dsa-44.pem"):
                            bad.append(f"the checks name another file: {rows['caption'][:80]!r}")
                        if not rows["results"] or any(r != "passes" for r in rows["results"]):
                            bad.append(f"RFC 9881's own certificate does not pass every check: {rows['results']}")
                bad += t.problems()
                rep.check("/pki: a certificate file", bad, f"{len(rows['results']) if rows else 0} checks pass on RFC 9881's ML-DSA-44 example")
        except Hung as e:
            rep.check("/pki: a certificate file", [f"the page stopped answering ({e})"])
            t.reopen("/pki")
    if "/pgp" in menu:
        try:
            t.go("/pgp")
            cs = {c["label"]: c for c in t.call("controls") if c["kind"] == "text"}
            bad = [f"no text box {n!r}" for n in ("Certificate to read", "Signature to check", "Signed text") if n not in cs]
            if not bad:
                t.call("type", cs["Certificate to read"]["key"], fx["pgpCert"])
                t.call("type", cs["Signature to check"]["key"], fx["pgpSig"])
                t.call("type", cs["Signed text"]["key"], "Testing\n")
                read = next((c for c in t.call("controls") if c["kind"] == "button" and c["text"] == "Read and check"), None)
                if not read:
                    bad.append("no button 'Read and check'")
                else:
                    t.call("press", read["key"])
                    t.call("quiet", 3000, 10000, timeout=40)
                    text = t.js("document.querySelector('main').innerText")
                    if "the EdDSA half passes, the ML-DSA half passes" not in text:
                        bad.append("RFC 9980's detached signature over \"Testing\\n\" is not shown verifying, both halves")
                    if "the EdDSA half fails" in text or "the ML-DSA half fails" in text:
                        bad.append("a half fails on RFC 9980's own sample")
            bad += t.problems()
            rep.check("/pgp: another tool's armor", bad, "RFC 9980 A.3's certificate and detached signature pasted")
        except Hung as e:
            rep.check("/pgp: another tool's armor", [f"the page stopped answering ({e})"])
            t.reopen("/pgp")


# The tabs whose page compares its post-quantum code with the browser's own, the view that does, and that button's
# label (src/components/BrowserCryptoPanel.tsx, BROWSER_CRYPTO_BUTTON).
BROWSER_CRYPTO = {"/pki": ("", "Compare with this browser's own ML-DSA"),
                  "/tls": ("CBOM and ML-KEM check", "Compare with this browser's own ML-KEM")}
BROWSER_CRYPTO_S = 90


def check_crypto(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    print("crypto: the page's ML-DSA and ML-KEM against this browser's own")
    for href, (view, label) in BROWSER_CRYPTO.items():
        if href not in menu:
            continue
        try:
            t.go(href)
            opening = choose_view(t, view) if view else []
            button = next((c for c in t.call("controls") if c["kind"] == "button" and c["text"] == label), None)
            if not button:
                rep.check(f"{href}: against the browser's own", [f"no button {label!r}: the label moved"])
                continue
            t.call("press", button["key"])
            deadline = time.monotonic() + BROWSER_CRYPTO_S
            result = None
            while time.monotonic() < deadline:
                result = t.js("(() => { const e = document.querySelector('[data-browser-crypto]');"
                              " return e ? [e.getAttribute('data-browser-crypto'), e.textContent] : null; })()")
                if result:
                    break
                time.sleep(0.25)
            problems = opening + t.problems()
            if not result:
                problems.append(f"no result after {BROWSER_CRYPTO_S} s")
            elif result[0] != "pass":
                problems.append(f"{result[0]}: {result[1]}")
            rep.check(f"{href}: against the browser's own", problems, result[1] if result else "")
        except Hung as e:
            rep.check(f"{href}: against the browser's own", [f"the page stopped answering ({e})"])
            t.reopen(href)


#: Tabs whose run is drawn step by step in a figure, a block at a time on /cv-qkd and a round at a time on /bb84:
#: the figure's id, the attribute that counts its steps and the word the page's line begins with, where the line
#: that waits for the first step is written, the stages the figure lights in order, how many of them a step without
#: key lights, the control that makes a step give no key (and, set back, a key again), whether a change of that
#: control starts the run over, what the line then says, and what the page says of where a step is computed.
#: /cv-qkd: a number input, the block's size, and a size whose worst case leaves no key at the tab's defaults
#: (src/components/CvQkdRunSvg.tsx, src/lib/sim/cvqkdRunView.ts, and cvqkdRun.test.ts's gate iv for the size).
#: /bb84: a checkbox, Eve's intercept-resend, which at its starting probability of 1 puts a round's QBER near 0.26,
#: above the abort ceiling (src/components/Bb84RunSvg.tsx, src/lib/sim/bb84RunView.ts; checklist row 4.6.28); the
#: engine before any tier is tried is the CPU worker, which the page's badge names.
RUNS = {
    "/cv-qkd": {
        "svg": "cvqkd-run-svg",
        "counter": "data-block",
        "unit": "Block",
        "waiting": ("lib/sim/cvqkdRunView.ts", r'"(No block yet: [^"]+)"'),
        "stages": ["alice", "channel", "bob", "estimation", "reconciliation", "amplification", "store"],
        "without_key": 4,
        "no_key_with": ("number", "Symbols in a block (N)", "1000000"),
        "restarts": True,
        "no_key_says": ("No key from this block", "stop before reconciliation"),
        "engine": "Blocks are computed in a Web Worker.",
        # The receiver model (src/components/CvQkdReceiverPart.tsx and src/lib/sim/cvqkdRunView.ts): the checkbox, what
        # the page's line says of a block the check discards, and what the check's line says with the model off.
        "receiver": {
            "option": ("components/CvQkdReceiverPart.tsx", r'export const RECEIVER_LABEL = "([^"]+)"'),
            "discarded_says": ("the linear-range check's interval", "Alice and Bob discard it before reconciliation"),
            "off_says": "with the receiver model off",
        },
        # The Key Lab (src/components/KeyLabSection.tsx): a block with key fills its pool and the ETSI 014 container holds
        # the keys by their IDs.
        "keylab": True,
        # The reconciliation table (src/components/CvQkdReconciliationTable.tsx) on tab A: its two columns, labelled
        # apart, and a row per row of the JSON it reads, this repository's run in a cell only where the run measured.
        "reconciliation": {
            "reference": ("components/CvQkdReconciliationTable.tsx", r'export const REFERENCE_COLUMN = "([^"]+)"'),
            "run": ("components/CvQkdReconciliationTable.tsx", r'export const RUN_COLUMN = `(This repository\'s run \()'),
            "not_run": ("components/CvQkdReconciliationTable.tsx", r'export const NOT_RUN = "([^"]+)"'),
            "json": "lib/sim/cvqkdReconciliation.json",
        },
        # The phase model (src/components/CvQkdPhasePart.tsx and src/lib/sim/cvqkdRunView.ts): the checkbox and what its
        # readout's line says of the latest block.
        "phase": {
            "option": ("components/CvQkdPhasePart.tsx", r'export const PHASE_LABEL = "([^"]+)"'),
            "says": "The residual phase noise adds",
        },
    },
    "/bb84": {
        "svg": "bb84-run-svg",
        "counter": "data-round",
        "unit": "Round",
        "waiting": ("lib/sim/bb84RunView.ts", r'"(No round yet: [^"]+)"'),
        "stages": ["source", "fibre", "detectors", "sifting", "estimation", "correction", "amplification", "store"],
        "without_key": 5,
        "no_key_with": ("checkbox", "Enable Eve (intercept-resend)", True),
        "restarts": False,
        "no_key_says": ("No key from this round", "aborted at parameter estimation"),
        "engine": "Worker (CPU)",
        # The seed the address pins, and what the page then says of it (src/lib/sim/bb84RunView.ts, seedLine).
        "seeded": ("7", ("lib/sim/bb84RunView.ts", r'`(Seed \$\{seed\}, pinned by \?seed= in the address:[^`]+)`')),
    },
}
#: /cv-qkd's reconciliation table (src/components/CvQkdReconciliationTable.tsx): its headers, and each row's beta and
#: its two columns' cells, each kept to the column its data-column names.
RECONCILIATION_JS = """(() => { const t = document.querySelector('main table[data-reconciliation-table]'); if (!t) return null;
  const cell = (r, c) => { const td = r.querySelector(`td[data-column="${c}"]`); return td ? td.textContent.trim() : null; };
  return { headers: [...t.querySelectorAll('thead th')].map((h) => h.textContent.trim()),
           rows: [...t.querySelectorAll('tbody tr[data-reconciliation-row]')].map((r) => ({
             beta: r.getAttribute('data-reconciliation-row'), reference: cell(r, 'reference'), run: cell(r, 'run') })) }; })()"""
#: /bb84's distilled block (src/components/Bb84BlockTable.tsx; checklist row 4.6.40): which block it is, and its cells.
DISTILLED_JS = """(() => { const t = document.querySelector('main table[data-block-table]'); if (!t) return null;
  return { line: t.querySelector('caption').textContent.trim(), cells: [...t.querySelectorAll('tbody td')].map((c) => c.textContent.trim()) }; })()"""


#: The published flow chart under it (src/components/Bb84FlowPanel.tsx; checklist row 4.4d.13): the parts its last step lights, and their words.
FLOW_JS = """(() => [...document.querySelectorAll('#bb84-flow-svg [data-part][data-lit]')].map((p) => [p.getAttribute('data-part'), p.textContent]))()"""


def distilled(t: Tabs, says: str) -> dict | None:
    """The block's table once its caption says `says`: its worker answers after the round is drawn."""
    end = time.monotonic() + 10
    while time.monotonic() < end:
        made = t.js(DISTILLED_JS)
        if made and says in made["line"]:
            return made
        time.sleep(0.1)
    return None


#: What the receiver model's part of the run says of the latest block: whether the check discarded it, its line, the
#: sentence beside the table, and the table's rows.
RECEIVER_JS = """(() => { const el = document.querySelector('main [data-receiver-readout]'); if (!el) return null;
  const text = (q) => { const n = el.querySelector(q); return n ? n.textContent.trim() : ''; };
  return { flagged: el.getAttribute('data-check-flagged'), check: text('[data-check-line]'), sentence: text('[data-receiver-sentence]'),
           rows: el.querySelectorAll('tbody tr').length }; })()"""
#: Each CV-QKD tab's layered figure (src/components/QkdnLayersFigure.tsx), after ITU-T Y.3800 Fig. 3: its bands, boxes,
#: the Y.3802 names of its lines, whether any text overlaps a line or an icon, and the frames its Canvas has drawn.
LAYERS_JS = """((tab) => { const w = document.querySelector(`[data-qkdn-layers][data-tab="${tab}"]`); if (!w) return null;
  const svg = w.querySelector('svg'); const arrows = [...svg.querySelectorAll('[data-arrow]')], texts = [...svg.querySelectorAll('text')];
  const icons = [...svg.querySelectorAll('[data-icon]')];
  let overlaps = 0, iconTextOverlaps = 0;
  for (const t of texts) for (const l of arrows) { const a = t.getBoundingClientRect(), b = l.getBoundingClientRect();
    const lx0 = Math.min(b.x, b.x + b.width), lx1 = Math.max(b.x, b.x + b.width), ly0 = Math.min(b.y, b.y + b.height), ly1 = Math.max(b.y, b.y + b.height);
    if (a.x < lx1 && a.x + a.width > lx0 && a.y < ly1 && a.y + a.height > ly0) overlaps++; }
  for (const t of texts) for (const ic of icons) { const a = t.getBoundingClientRect(), b = ic.getBoundingClientRect();
    if (a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y) iconTextOverlaps++; }
  const dim = [...svg.querySelectorAll('[data-box]')].filter((g) => g.getAttribute('opacity') === '0.45').length;
  return { bands: svg.querySelectorAll('[data-band]').length, boxes: svg.querySelectorAll('[data-box]').length, dim,
           links: [...svg.querySelectorAll('[data-link]')].map((g) => g.getAttribute('data-link')), overlaps, iconTextOverlaps,
           canvas: !!w.querySelector('canvas[data-qkdn-particles][aria-hidden="true"]'), frames: Number(w.getAttribute('data-particle-frames') || 0),
           label: (svg.getAttribute('aria-label') || '').trim() }; })"""
#: Each CV-QKD tab's physical layer (src/components/FibreLayerSvg.tsx): its fibres, their legs and gauges, the block's
#: estimate, whether any text overlaps a line, the what-if power it draws, and its readouts.
FIBRE_JS = """((tab) => { const svg = document.getElementById(`cvqkd-fibre-layer-svg-${tab}`); if (!svg) return null;
  const arrows = [...svg.querySelectorAll('[data-arrow]')], texts = [...svg.querySelectorAll('text')];
  let overlaps = 0;
  for (const t of texts) for (const l of arrows) { const a = t.getBoundingClientRect(), b = l.getBoundingClientRect();
    const lx0 = Math.min(b.x, b.x + b.width), lx1 = Math.max(b.x, b.x + b.width), ly0 = Math.min(b.y, b.y + b.height), ly1 = Math.max(b.y, b.y + b.height);
    if (a.x < lx1 && a.x + a.width > lx0 && a.y < ly1 && a.y + a.height > ly0) overlaps++; }
  return { rows: [...svg.querySelectorAll('[data-fibre-row]')].map((g) => `${g.getAttribute('data-fibre-row')}:${g.getAttribute('data-legs')}`),
           gauges: svg.querySelectorAll('[data-gauge]').length, estimates: svg.querySelectorAll('[data-estimate]').length, overlaps,
           whatIf: svg.getAttribute('data-what-if'), text: [...svg.querySelectorAll('[data-row-text] text')].map((t) => t.textContent).join(' '),
           channels: [...svg.querySelectorAll('[data-direction] text')].map((t) => t.textContent), label: (svg.getAttribute('aria-label') || '').trim() }; })"""
#: Tab B's figure: two independent unidirectional links, their lanes, dots and arrows clear of text.
CVQKD_TWO_LINK_JS = """(() => { const svg = document.getElementById('cvqkd-two-link-svg'); if (!svg) return null;
  const dots = [...svg.querySelectorAll('[data-dot]')];
  const on = dots.filter((d) => Number(getComputedStyle(d).opacity) > 0.5).length;
  const arrows = [...svg.querySelectorAll('[data-arrow]')];
  const icons = [...svg.querySelectorAll('[data-icon]')];
  const texts = [...svg.querySelectorAll('text')];
  let overlaps = 0, iconTextOverlaps = 0;
  for (const t of texts) for (const l of arrows) { const a = t.getBoundingClientRect(), b = l.getBoundingClientRect();
    const lx0 = Math.min(b.x, b.x + b.width), lx1 = Math.max(b.x, b.x + b.width), ly0 = Math.min(b.y, b.y + b.height), ly1 = Math.max(b.y, b.y + b.height);
    if (a.x < lx1 && a.x + a.width > lx0 && a.y < ly1 && a.y + a.height > ly0) overlaps++; }
  for (const t of texts) for (const ic of icons) { const a = t.getBoundingClientRect(), b = ic.getBoundingClientRect();
    if (a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y) iconTextOverlaps++; }
  return { block: svg.getAttribute('data-block'), lit: svg.getAttribute('data-lit'),
           lanes: svg.querySelectorAll('[data-lane]').length, dots: dots.length, dotsOn: on, arrows: arrows.length, overlaps,
           icons: icons.length, iconTextOverlaps, label: (svg.getAttribute('aria-label') || '').trim() }; })()"""
#: Tab C's figure: the two-way protocol stage by stage, its lanes, dots and arrows clear of text, and the box lit.
CVQKD_TWO_WAY_JS = """(() => { const svg = document.getElementById('cvqkd-two-way-svg'); if (!svg) return null;
  const dots = [...svg.querySelectorAll('[data-dot]')];
  const on = dots.filter((d) => Number(getComputedStyle(d).opacity) > 0.5).length;
  const arrows = [...svg.querySelectorAll('[data-arrow]')];
  const icons = [...svg.querySelectorAll('[data-icon]')];
  const texts = [...svg.querySelectorAll('text')];
  let overlaps = 0, iconTextOverlaps = 0;
  for (const t of texts) for (const l of arrows) { const a = t.getBoundingClientRect(), b = l.getBoundingClientRect();
    const lx0 = Math.min(b.x, b.x + b.width), lx1 = Math.max(b.x, b.x + b.width), ly0 = Math.min(b.y, b.y + b.height), ly1 = Math.max(b.y, b.y + b.height);
    if (a.x < lx1 && a.x + a.width > lx0 && a.y < ly1 && a.y + a.height > ly0) overlaps++; }
  for (const t of texts) for (const ic of icons) { const a = t.getBoundingClientRect(), b = ic.getBoundingClientRect();
    if (a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y) iconTextOverlaps++; }
  return { stage: svg.getAttribute('data-stage'), ticks: svg.getAttribute('data-ticks'), lit: svg.getAttribute('data-lit'),
           litBoxes: [...svg.querySelectorAll('[data-box][data-lit="true"]')].map((g) => g.getAttribute('data-box')),
           lanes: svg.querySelectorAll('[data-lane]').length, dots: dots.length, dotsOn: on, arrows: arrows.length, overlaps,
           icons: icons.length, iconTextOverlaps, label: (svg.getAttribute('aria-label') || '').trim() }; })()"""
#: Tab A's classical network lanes: the four lanes and their assigned keys.
CLASSICAL_JS = """(() => { const t = document.querySelector('main [data-classical-lanes]'); if (!t) return null;
  const rows = [...t.querySelectorAll('tbody tr')];
  const ids = rows.map((r) => { const c = r.querySelector('code'); return c ? c.textContent.trim() : ''; });
  const status = rows.map((r) => r.lastElementChild ? r.lastElementChild.textContent.trim() : '');
  return { rows: rows.length, ids, assigned: ids.filter((x) => x && x !== '—').length, status }; })()"""
#: The Key Lab's pool and its Key Container: the live keys' IDs and whether the container parses.
KEYLAB_JS = """(() => { const t = document.querySelector('main [data-keylab-pool]'); if (!t) return null;
  const c = document.querySelector('main [data-keylab-container]');
  let keys = null; try { keys = JSON.parse((c ? c.textContent : '') || '{}').keys; } catch (e) {}
  return { rows: t.querySelectorAll('tbody tr').length, containerKeys: Array.isArray(keys) ? keys.length : null,
           hasKeyId: !!(keys && keys[0] && typeof keys[0].key_ID === 'string' && typeof keys[0].key === 'string') }; })()"""
#: The key-ID delivery's outcome, its four steps and its log line.
KEYDELIVERY_JS = """(() => { const o = document.querySelector('main [data-key-delivery-outcome]'); if (!o) return null;
  const t = document.querySelector('main [data-key-delivery-steps]'); const log = document.querySelector('main [data-key-delivery-log]');
  return { outcome: o.getAttribute('data-key-delivery-outcome') || '', steps: t ? t.querySelectorAll('tbody tr').length : 0,
           log: log ? log.textContent.trim() : '' }; })()"""
#: What the phase model's readout says of the latest block: its line and the rows of its table.
PHASE_JS = """(() => { const el = document.querySelector('main [data-phase-readout]'); if (!el) return null;
  const n = el.querySelector('[data-phase-line]'); return { line: n ? n.textContent.trim() : '',
           rows: el.querySelectorAll('tbody tr').length }; })()"""
RUN_BLOCK_S = 15
RUN_STATE_JS = """(() => { const svg = document.getElementById(__ID__); const line = document.querySelector('main [data-run-line]');
  if (!svg || !line) return null;
  return { line: line.textContent.trim(), block: Number(svg.getAttribute(__COUNTER__)), reached: Number(svg.getAttribute('data-reached')),
           lit: [...svg.querySelectorAll('g[data-stage]')].filter((g) => g.getAttribute('data-lit') === 'true').map((g) => g.getAttribute('data-stage')),
           name: svg.getAttribute('aria-label') || '', engine: document.querySelector('main').innerText.includes(__ENGINE__) }; })()"""


def layers_and_fibre(t: Tabs, tab: str, notes: list[str], links: list[str], rows: list[str], estimates: int,
                     particles: bool, dim: int = 0, readout: str | None = None) -> list[str]:
    """The tab's layered figure (its 4 bands, its boxes, the named lines, no text over a line or an icon, and, with
    `particles`, frames drawn once in view; paused, it draws none, and the `motion` phase measures it running) and its
    physical layer (its fibres and legs, a gauge per leg, the block's estimate)."""
    bad = []
    t.js(f"(() => {{ const w = document.querySelector('[data-qkdn-layers][data-tab=\"{tab}\"]'); if (w) w.scrollIntoView({{ block: 'center' }}); return !!w; }})()")
    info = None
    for _ in range(15):
        info = t.js(f"({LAYERS_JS})({json.dumps(tab)})")
        if not info or not particles or info["frames"] > 0:
            break
        time.sleep(0.2)
    if not info:
        return [f"tab {tab.upper()}'s layered figure is not there"]
    missing = [n for n in links if n not in info["links"]]
    if info["bands"] != 4 or info["boxes"] != 6 or missing or info["overlaps"] or info["iconTextOverlaps"] or not info["canvas"] \
            or (particles and info["frames"] <= 0) or info["dim"] != dim or "after ITU-T Y.3800 Fig. 3" not in info["label"]:
        bad.append(f"tab {tab.upper()}'s layered figure does not show its 4 bands, 6 boxes and named lines clear of text"
                   f"{' and moving particles' if particles else ''}: missing {missing}, {info}")
    else:
        notes.append(f"tab {tab.upper()}'s layers: {info['bands']} bands, {info['boxes']} boxes ({info['dim']} dimmed), "
                     f"{len(info['links'])} named lines clear of text, particles in {info['frames']} frames")
    f = t.js(f"({FIBRE_JS})({json.dumps(tab)})")
    if not f or f["rows"] != rows or f["gauges"] != sum(int(r.split(":")[1]) for r in rows) or f["estimates"] != estimates \
            or f["overlaps"] or f["whatIf"] != "" or "ETSI GS QKD 012" not in f["text"] or (readout and readout not in f["text"]):
        bad.append(f"tab {tab.upper()}'s physical layer does not show its fibres {rows}, a gauge per leg and {estimates} estimate(s), clear of text: {f}")
    else:
        notes.append(f"tab {tab.upper()}'s fibres: {', '.join(f['rows'])}, {f['gauges']} gauge(s), {f['estimates']} estimate(s)")
    return bad


def what_if_and_presets(t: Tabs, tab: str, notes: list[str], restep) -> list[str]:
    """The physical layer's own controls: the what-if power redraws the fibre at +10 dBm and back, and a direction
    preset sets one channel each way and the default back; neither is the Run bar. A preset changes the links, which
    starts both runs over, so `restep` (Reset and one Step) brings back block 1 for the checks that follow."""
    bad = []
    sel = f"[data-fibre-layer-panel=\"{tab}\"] select"
    t.js(f"(() => {{ const s = document.querySelector('{sel}'); if (!s) return false; const set = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set; set.call(s, '10'); s.dispatchEvent(new Event('change', {{ bubbles: true }})); return true; }})()")
    t.call("settle")
    f = t.js(f"({FIBRE_JS})({json.dumps(tab)})")
    if not f or f["whatIf"] != "10" or "What if each classical channel were at +10 dBm" not in f["label"]:
        bad.append(f"tab {tab.upper()}'s what-if power does not redraw the fibre at +10 dBm: {f}")
    t.js(f"(() => {{ const s = document.querySelector('{sel}'); if (!s) return false; const set = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set; set.call(s, ''); s.dispatchEvent(new Event('change', {{ bubbles: true }})); return true; }})()")
    t.call("settle")
    back = t.js(f"({FIBRE_JS})({json.dumps(tab)})")
    if not back or back["whatIf"] != "":
        bad.append(f"tab {tab.upper()}'s what-if power does not go back to the power set: {back}")
    press = lambda preset: t.js(f"(() => {{ const b = document.querySelector('[data-fibre-layer-panel=\"{tab}\"] [data-preset=\"{preset}\"]'); if (!b) return false; b.click(); return true; }})()")
    press("both"); t.call("settle")
    both = t.js(f"({FIBRE_JS})({json.dumps(tab)})")
    press("qi2010"); t.call("settle")
    dflt = t.js(f"({FIBRE_JS})({json.dumps(tab)})")
    if not both or not any(c.startswith("1 classical channel Bob to Alice") for c in both["channels"]) \
            or not dflt or not any(c.startswith("no classical channel Bob to Alice") for c in dflt["channels"]):
        bad.append(f"tab {tab.upper()}'s direction presets do not set one channel each way and the default back: {both} {dflt}")
    if not restep():
        bad.append(f"after tab {tab.upper()}'s presets, Reset and Step do not bring back block 1")
    if not bad:
        notes.append(f"tab {tab.upper()}'s what-if power +10 dBm and back, and the presets each way and back")
    return bad


def check_run(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    print("run: each run a step at a time, from before its first")
    # What QUIET runs by itself, against which a run left running is measured (as `leave` measures every tab).
    t.go(QUIET)
    time.sleep(0.8)
    base = t.window()
    for href, run in RUNS.items():
        if href not in menu:
            continue
        waiting = plab.literal(SRC / run["waiting"][0], run["waiting"][1])
        try:
            run_one(t, rep, href, run, waiting, base)
        except Hung as e:
            rep.check(f"{href}: the run", [f"the page stopped answering ({e})"])
            t.reopen(href)
        if run.get("seeded"):
            try:
                seed_replays(t, rep, href, run)
            except Hung as e:
                rep.check(f"{href}?seed=: the same rounds again", [f"the page stopped answering ({e})"])
                t.reopen(href)


#: What the page shows of where its run stands: the run's line, its seed's line, the round its figure shows, the
#: engine its badge names, the rows of its photon table, whether its stats call the run reproducible, and whether the
#: accelerators were tried. The line gives the QBER to two decimals and the pool's count, which a round fills: two
#: different rounds can share it, and they do not share their table's 14 rows of bits and bases.
SEEDED_JS = """(() => { const svg = document.getElementById(__ID__); const line = document.querySelector('main [data-run-line]');
  const seed = document.querySelector('main [data-run-seed]');
  const badge = [...document.querySelectorAll('main span')].find((e) => e.textContent.trim().startsWith('\\u26a1'));
  const stats = [...document.querySelectorAll('main pre')].map((e) => e.textContent).find((x) => x.includes('"reproducible"')) || '';
  if (!svg || !line || !seed || !badge) return null;
  return { line: line.textContent.trim(), seed: seed.textContent.trim(), block: Number(svg.getAttribute(__COUNTER__)),
           engine: badge.textContent.trim().replace(/^\\u26a1\\s*/, '').split(' \\u00b7 ')[0],
           frames: [...document.querySelectorAll('main table')].filter((t) => t.innerText.includes('A basis'))
             .flatMap((t) => [...t.querySelectorAll('tbody tr')].map((r) => r.innerText.replace(/\\s+/g, ' ').trim())),
           reproducible: /"reproducible": true/.test(stats),
           tried: document.querySelector('main').innerText.includes('Accelerator selection') }; })()"""
#: How long Run is given for the accelerators to be tried: the trial starts 1.3 s after Run (src/lib/sim/bb84Sim.ts).
SEEDED_TRIAL_S = 20
#: The engines that draw a round as the CPU worker does, generator and all, and so give its rounds for a seed.
SAME_ROUNDS_AS_THE_WORKER = ("Worker (CPU)", "WASM (Rust, ")


def seed_replays(t: Tabs, rep: plab.Report, href: str, run: dict) -> None:
    """`href?seed=7` gives the same rounds on a second visit (checklist row 4.6.37). Until 2026-12-14 /bb84 did on the
    WASM kernel alone: the CPU worker seeded itself from the clock and both GPU tiers from Math.random(), so the same
    address gave another QBER on every visit while the page said `reproducible: true`."""
    seed, (src, pattern) = run["seeded"]
    says = plab.literal(SRC / src, pattern).replace("${seed}", seed)
    probe = SEEDED_JS.replace("__ID__", json.dumps(run["svg"])).replace("__COUNTER__", json.dumps(run["counter"]))
    unit = run["unit"]
    bad: list[str] = []
    notes: list[str] = []

    def press(label: str) -> bool:
        b = next((c for c in t.call("controls") if c["kind"] == "button" and c["label"] == label
                  and not c["title"].startswith((REPLAY_STEP_TITLE, REPLAY_RESET_TITLE))), None)
        if not b or t.call("press", b["key"]) != "ok":
            bad.append(f"no {label} button of the run's that can be pressed")
            return False
        return True

    def at(n: int) -> dict | None:
        deadline = time.monotonic() + RUN_BLOCK_S
        now = t.js(probe)
        while now and now["block"] != n and time.monotonic() < deadline:
            time.sleep(0.05)
            now = t.js(probe)
        if not now or now["block"] != n:
            bad.append(f"{unit.lower()} {n} was not drawn in {RUN_BLOCK_S} s")
            return None
        return now

    def two_steps() -> dict | None:
        got = None
        for n in (1, 2):
            if not press("Step") or not (got := at(n)):
                return None
        return got

    def visit(what: str) -> dict | None:
        """A visit: the page loaded anew at ?seed=, and two Steps."""
        t.load(f"{href}?seed={seed}")
        got = two_steps()
        if got:
            if not got["frames"]:
                bad.append(f"{what}: the photon table lists no row after two Steps")
            if got["seed"] != says:
                bad.append(f"{what}: the page says {got['seed']!r} of its seed, not {says!r}")
            if not got["reproducible"]:
                bad.append(f"{what}: the stats do not call a run the address pinned reproducible")
        return got

    first = visit("the first visit")
    again = visit("a second visit")
    if first and again:
        if (again["line"], again["engine"]) != (first["line"], first["engine"]):
            bad.append(f"two visits to {href}?seed={seed}, two Steps each, gave {first['engine']}: {first['line'][:90]!r} and "
                       f"{again['engine']}: {again['line'][:90]!r}")
        elif again["frames"] != first["frames"]:
            bad.append(f"two visits to {href}?seed={seed}, two Steps each, gave the same line and other photon frames: "
                       f"{first['frames'][:2]} and {again['frames'][:2]}")
        else:
            notes.append(f"two Steps on {first['engine']}, on two visits: {first['line'][:60]}; the same "
                         f"{len(first['frames'])} photon frames")

    def on_the_engine_in_use(what: str) -> dict | None:
        """A visit: Run until the accelerators are tried, Pause, Reset, and two Steps on the engine Run kept."""
        t.load(f"{href}?seed={seed}")
        if not press("Run"):
            return None
        deadline = time.monotonic() + SEEDED_TRIAL_S
        while time.monotonic() < deadline and not (t.js(probe) or {}).get("tried"):
            time.sleep(0.2)
        time.sleep(0.6)  # an adopted tier's first round
        press("Pause")
        t.call("settle")
        now = t.js(probe)
        if not now or not now["tried"]:
            bad.append(f"{what}: the accelerators were not tried in {SEEDED_TRIAL_S} s of Run")
            return None
        if press("Reset"):
            t.call("settle")
        return two_steps()

    a = on_the_engine_in_use("Run, a first visit")
    b = on_the_engine_in_use("Run, a second visit")
    if a and b:
        if a["engine"] != b["engine"]:
            notes.append(f"Run kept {a['engine']} on one visit and {b['engine']} on the other (measured): not compared")
        elif (a["line"], a["frames"]) != (b["line"], b["frames"]):
            bad.append(f"on {a['engine']}, Reset and two Steps gave {a['line'][:90]!r} and {b['line'][:90]!r}"
                       + ("" if a["line"] != b["line"] else ", with other photon frames"))
        else:
            notes.append(f"after Run, Reset and two Steps on {a['engine']}, on two visits: the same line")
        # On the engine the opening's Steps ran, Reset gives the opening's rounds again; and so does the WASM kernel,
        # which runs the worker's generator (src/lib/sim/bb84Wasm.ts). A GPU shader's rounds are other samples.
        same_generator = all(e.startswith(SAME_ROUNDS_AS_THE_WORKER) for e in (a["engine"], first["engine"] if first else ""))
        if first and (a["engine"] == first["engine"] or same_generator):
            if (a["line"], a["frames"]) != (first["line"], first["frames"]):
                bad.append(f"on {a['engine']}, Reset and two Steps gave {a['line'][:90]!r}, not the opening's on "
                           f"{first['engine']}, {first['line'][:90]!r}"
                           + ("" if a["line"] != first["line"] else ", or not its photon frames"))
            elif a["engine"] != first["engine"]:
                notes.append(f"{a['engine']} gave the rounds {first['engine']} gave")
    bad += t.problems()
    t.go(QUIET)
    rep.check(f"{href}?seed={seed}: the same rounds again", bad, "; ".join(notes))


def run_one(t: Tabs, rep: plab.Report, href: str, run: dict, waiting: str, base: dict | None = None) -> None:
    """One tab's run. `base` is what QUIET runs by itself: given, the tab is left for QUIET at the end with its run
    running, and nothing of the run may still run there."""
    # The run is checked from before its first block, so its tab is reached anew. Checked alone (--tabs), the tab is
    # still open from the phases before this one, with the blocks `exports` stepped: it is left for QUIET first.
    if t.call("at")["path"] == href:
        t.go(QUIET)
    t.go(href)
    probe = (RUN_STATE_JS.replace("__ID__", json.dumps(run["svg"])).replace("__COUNTER__", json.dumps(run["counter"]))
             .replace("__ENGINE__", json.dumps(run["engine"])))
    unit = run["unit"]
    bad: list[str] = []
    notes: list[str] = []

    def button(label: str) -> dict | None:
        """The run's own button of this name: the replay under it has a Step and a Reset too, with its own titles."""
        return next((c for c in t.call("controls") if c["kind"] == "button" and c["label"] == label
                     and not c["title"].startswith((REPLAY_STEP_TITLE, REPLAY_RESET_TITLE))), None)

    def press(label: str) -> bool:
        b = button(label)
        if not b or t.call("press", b["key"]) != "ok":
            bad.append(f"no {label} button of the run's that can be pressed")
            return False
        return True

    def reset() -> bool:
        """Reset, where there is something to reset: on /cv-qkd a change of an input starts every run over before its
        first step, and Reset is then disabled, as there is nothing to take back (src/lib/runMotion.ts, "stopped")."""
        b = button("Reset")
        if not b:
            bad.append("no Reset button of the run's")
            return False
        if t.call("enabled", b["key"]) and t.call("press", b["key"]) != "ok":
            bad.append("the run's Reset could not be pressed")
            return False
        return True

    def block(n: int, at_least: bool = False) -> dict | None:
        """The run's state once its figure shows block `n` (or a later one)."""
        deadline = time.monotonic() + RUN_BLOCK_S
        at = t.js(probe)
        while at and not (at["block"] >= n if at_least else at["block"] == n) and time.monotonic() < deadline:
            time.sleep(0.05)
            at = t.js(probe)
        if not at or (at["block"] < n if at_least else at["block"] != n):
            bad.append(f"block {n} was not drawn in {RUN_BLOCK_S} s (the figure shows block {at['block'] if at else '?'})")
            return None
        return at

    def lights(at: dict, count: int, what: str) -> None:
        if at["reached"] != count or at["lit"] != run["stages"][:count]:
            bad.append(f"{what}: the figure lights {at['lit']}, not the {count} stages {run['stages'][:count]}")
        if f"{unit} {at['block']}:" not in at["line"] or f"{unit} {at['block']}:" not in at["name"]:
            bad.append(f"{what}: the page's line or the figure's name does not say {unit.lower()} {at['block']}")

    start = t.js(probe)
    if not start:
        rep.check(f"{href}: the run", ["no run figure or no line that says where the run is"])
        return
    if start["block"] != 0 or start["lit"] or start["line"] != waiting:
        bad.append(f"before any block the figure shows block {start['block']}, lit {start['lit']}, and the line {start['line'][:60]!r}")

    # Step, Step, Reset: two blocks with key, then back to before any.
    for n in (1, 2):
        if press("Step") and (at := block(n)):
            lights(at, len(run["stages"]), f"block {n}")
            if not at["engine"]:
                bad.append(f"the page does not say {run['engine']!r}")
    if press("Reset"):
        t.call("settle")
        back = t.js(probe)
        if back["block"] != 0 or back["lit"] or back["line"] != waiting:
            bad.append(f"Reset left block {back['block']}, lit {back['lit']}, and the line {back['line'][:60]!r}")

    # A step without key stops short, and the page says why: on /cv-qkd a block too short for one, at parameter
    # estimation; on /bb84 a round with Eve intercepting, aborted there. The control set back, a step has key again.
    kind, label, value = run["no_key_with"]
    control = next((c for c in t.call("controls") if c["kind"] == kind and c["label"] == label), None)
    if not control:
        bad.append(f"no {kind} {label!r}")
    else:
        def set_to(v) -> None:
            if kind == "checkbox":
                if t.call("control", control["key"])["value"] != v:
                    t.call("press", control["key"])
            else:
                t.call("type", control["key"], v)
            t.call("settle")

        # A change of the control starts /cv-qkd's run over at block 1; /bb84's goes on from where it is.
        after = (lambda: 1) if run["restarts"] else (lambda: t.js(probe)["block"] + 1)
        set_to(value)
        n = after()
        if press("Step") and (at := block(n)):
            lights(at, run["without_key"], f"{label!r} set to {value!r}")
            bad += [f"a step without key: the line does not say {say!r}: {at['line'][:80]!r}" for say in run["no_key_says"]
                    if say not in at["line"]]
            if href == "/bb84":
                made = distilled(t, "is above the ceiling")
                if not made or set(made["cells"]) != {"\u2014"}:
                    bad.append(f"an aborted round's block: {made or t.js(DISTILLED_JS)}")
                if [name for name, _ in t.js(FLOW_JS)] != ["Abort"]:
                    bad.append(f"an aborted round on the flow chart: {t.js(FLOW_JS)}")
        set_to(control["value"])
        n = after()
        if press("Step") and (at := block(n)):
            lights(at, len(run["stages"]), f"{label!r} set back")
            if href == "/bb84":
                made = distilled(t, f"at round {n}'s QBER")
                wrong, _, fec, hashes, *bits = made["cells"] if made else [""] * 7
                kept, spent, gained = (int(re.match(r"-?[\d,]*", b)[0].rstrip(",").replace(",", "") or 0) for b in bits)
                if not wrong.endswith(", then 0") or hashes != "the two agree" or not kept or kept - spent != gained:
                    bad.append(f"round {n}'s distilled block: {made or t.js(DISTILLED_JS)}")
                else:
                    notes.append(f"a block distilled: f_EC {fec}, {kept} bits kept less {spent} for the tags")
                    pool = dict(t.js(FLOW_JS)).get("Key pool", "")
                    if f"{abs(gained):,} bits" not in pool:
                        bad.append(f"the flow chart's key pool has {pool!r}, the table a gain of {gained}")

    # The receiver model: ticked, a Step draws a block the linear-range check discards before key is counted; cleared,
    # a block has key again. A change of the model starts the run over, so each Step draws block 1.
    if rcv := run.get("receiver"):
        option = plab.literal(SRC / rcv["option"][0], rcv["option"][1])
        box = next((c for c in t.call("controls") if c["kind"] == "checkbox" and c["label"] == option), None)
        if not box:
            bad.append(f"no checkbox {option!r}")
        else:
            t.call("press", box["key"])
            t.call("settle")
            if press("Step") and (at := block(1)):
                lights(at, run["without_key"], "a block with the receiver outside its linear range")
                bad += [f"a block the check discards: the line does not say {say!r}: {at['line'][:80]!r}"
                        for say in rcv["discarded_says"] if say not in at["line"]]
                info = t.js(RECEIVER_JS)
                if not info or info["flagged"] != "true":
                    bad.append(f"the receiver model's readout does not say the check discarded the block: {info}")
                elif info["rows"] != 4 or "biased" not in info["sentence"] or "would not be secret" not in info["sentence"]:
                    bad.append(f"the estimates are not set beside the channel as simulated, with what that means: {info}")
                else:
                    notes.append(f"the check discarded a block: {info['check'][:90]}")
            t.call("press", box["key"])
            t.call("settle")
            if press("Step") and (at := block(1)):
                lights(at, len(run["stages"]), "the receiver model off again")
                info = t.js(RECEIVER_JS)
                if not info or info["flagged"] != "false" or rcv["off_says"] not in info["check"] or info["rows"] != 0:
                    bad.append(f"with the receiver model off the check does not say it passes: {info}")

    # The CV-QKD page's three tabs with a run (src/pages/CvQkdLab.tsx): after a Step tab A's E2E figure shows block 1 with its
    # lanes lit (quantum Alice to Bob, classical Bob to Alice, the Key Lab's keys); tab B's figure shows the two
    # independent links; tab C's figure shows the two-way protocol; and the arrow keys move the selection.
    if href == "/cv-qkd":
        reset(); t.call("settle")
        if press("Step") and (at := block(1)):
            clicked = t.js("(() => { const b = document.querySelector('main [role=\"tab\"][aria-controls=\"cvqkd-panel-a\"]'); if (!b) return false; b.click(); return true; })()")
            t.call("settle")
            bad.extend(layers_and_fibre(t, "a", notes, ["Qqc", "Qsync", "Qdist", "Kq-1-a", "Kq-1-b", "Kx-1", "Ak-a", "Ak-b", "Ax", "Ck", "Cq"],
                                        ["a:1"], estimates=1, particles=False) if clicked else ["tab A or its layered figure is not there"])
            def restep() -> bool:
                ok = reset()
                t.call("settle")
                return bool(ok and press("Step") and block(1))
            bad.extend(what_if_and_presets(t, "a", notes, restep))
            # Tab B: two independent unidirectional links, block 1, both lanes lit, dots moving, arrows clear of text.
            clicked_b = t.js("(() => { const b = document.querySelector('main [role=\"tab\"][aria-controls=\"cvqkd-panel-b\"]'); if (!b) return false; b.click(); return true; })()")
            t.call("settle")
            info_b = t.js(CVQKD_TWO_LINK_JS) if clicked_b else None
            if not info_b:
                bad.append("tab B or its two-link figure is not there")
            elif info_b["block"] != "1" or info_b["lit"] != "true" or info_b["lanes"] != 2 or info_b["dots"] != 4 \
                    or info_b["dotsOn"] < 2 or info_b["arrows"] != 4 or info_b["overlaps"] != 0 \
                    or info_b["icons"] != 6 or info_b["iconTextOverlaps"] != 0 \
                    or "Two independent unidirectional CV-QKD links" not in info_b["label"]:
                bad.append(f"tab B's figure does not show block 1 with both lanes lit, moving dots and arrows clear of text: {info_b}")
            else:
                notes.append(f"tab B's figure: block {info_b['block']}, {info_b['lanes']} lanes, {info_b['dotsOn']} of {info_b['dots']} dots moving, {info_b['arrows']} arrows clear of text, {info_b['icons']} icons clear of text")
            bad.extend(layers_and_fibre(t, "b", notes, ["Qqc-1", "Qqc-2", "Qdist", "Kq-1-a", "Kq-1-b", "Kx-1", "Ak-a", "Ak-b", "Ax", "Ck", "Cq"],
                                        ["ab:1", "ba:1"], estimates=2, particles=False))
            # Tab C: the improved two-way protocol at its first stage (the Step stepped tab C's stage run once): Bob
            # prepares his state, that box alone lit, three lanes and eight boxes, arrows and icons clear of text.
            clicked_c = t.js("(() => { const b = document.querySelector('main [role=\"tab\"][aria-controls=\"cvqkd-panel-c\"]'); if (!b) return false; b.click(); return true; })()")
            t.call("settle")
            info_c = t.js(CVQKD_TWO_WAY_JS) if clicked_c else None
            if not info_c:
                bad.append("tab C or its two-way figure is not there")
            elif info_c["stage"] != "1" or info_c["ticks"] != "1" or info_c["litBoxes"] != ["bob-prepare"] \
                    or info_c["lit"] != "true" or info_c["lanes"] != 3 or info_c["dots"] != 3 \
                    or info_c["arrows"] != 5 or info_c["overlaps"] != 0 \
                    or info_c["icons"] != 8 or info_c["iconTextOverlaps"] != 0 \
                    or "improved two-way CV-QKD protocol" not in info_c["label"] or "Stage 1 of 8: Bob prepares" not in info_c["label"]:
                bad.append(f"tab C's figure does not show stage 1 lit, its lanes, and arrows and icons clear of text: {info_c}")
            else:
                notes.append(f"tab C's figure: stage {info_c['stage']} ({info_c['litBoxes'][0]} lit), {info_c['lanes']} lanes, {info_c['arrows']} arrows clear of text, {info_c['icons']} icons clear of text")
            bad.extend(layers_and_fibre(t, "c", notes, ["Qqc-f", "Qqc-r", "Qdist", "Kq-1-a", "Kq-1-b", "Kx-1", "Ak-a", "Ak-b", "Ax", "Ck", "Cq"],
                                        ["c:2"], estimates=0, particles=False, dim=4, readout="This page's assumption, not the paper's"))
            # Tab C's reproduction runs in a Web Worker (src/lib/sim/cvqkdTwoWay.worker.ts): within 5 s its table
            # must leave "computing" and show four numbers, the longest fibre with key (ideal, practical) and the
            # most tolerable excess noise at 30 and 50 km, which the page sets beside the paper's reported points.
            repro = None
            if info_c:
                for _ in range(25):
                    repro = t.js("(() => { const t = document.querySelector('[data-two-way-reproduction]'); if (!t) return null;"
                                 " return { state: t.getAttribute('data-reproduction-state'), cells: [...t.querySelectorAll('[data-reproduced]')]"
                                 ".map((r) => (r.querySelectorAll('td')[2] || {}).textContent || '') }; })()")
                    if repro and repro.get("state") == "done":
                        break
                    time.sleep(0.2)
            if not repro or repro.get("state") != "done" or len(repro.get("cells", [])) != 4 \
                    or not all(re.match(r"^[0-9.]+ (km|SNU)$", c.strip()) for c in repro["cells"]):
                bad.append(f"tab C's reproduction did not come back from its Web Worker with four numbers: {repro}")
            else:
                notes.append("tab C's reproduction from its Web Worker: " + ", ".join(c.strip() for c in repro["cells"]))
            # Tab C's 3D sketch (src/components/TwoWay3dView.tsx) loads three.js only when its button is pressed: within
            # 10 s it either draws a frame on a WebGL canvas or says that WebGL 2 could not start (Chrome runs here with
            # --disable-gpu, which some builds answer with a software WebGL and some with none); pressing the button again
            # removes the view and its canvas. The run is paused here, so it draws one still frame and no more (the
            # `motion` phase measures it running).
            if info_c:
                toggle = "(() => { const b = [...document.querySelectorAll('main button')].find((x) => /^(Show the layout in 3D|Hide the 3D sketch)/.test(x.textContent || '')); if (!b) return null; b.click(); return b.textContent; })()"
                three_d = None
                if t.js(toggle) is None:
                    bad.append("tab C has no button for its 3D sketch")
                else:
                    for _ in range(50):
                        t.js("(() => { const v = document.querySelector('[data-two-way-3d], [data-two-way-3d-failed]'); if (v) v.scrollIntoView({ block: 'center' }); return !!v; })()")
                        three_d = t.js("(() => { const v = document.querySelector('[data-two-way-3d]'); const f = document.querySelector('[data-two-way-3d-failed]');"
                                       " const c = document.querySelector('canvas[data-two-way-3d-canvas]');"
                                       " return { frames: v ? Number(v.getAttribute('data-frames') || 0) : null, failed: f ? (f.textContent || '').slice(0, 80) : null,"
                                       " canvas: c ? [c.width, c.height] : null, label: v ? (v.getAttribute('aria-label') || '').slice(0, 40) : null }; })()")
                        if three_d and ((three_d["frames"] or 0) >= 1 or three_d["failed"]):
                            break
                        time.sleep(0.2)
                    drew = bool(three_d and (three_d["frames"] or 0) >= 1 and three_d["canvas"] and min(three_d["canvas"]) > 0)
                    if drew:
                        time.sleep(1.2)
                        held = t.js("(() => { const v = document.querySelector('[data-two-way-3d]'); return v ? Number(v.getAttribute('data-frames') || 0) : null; })()")
                        if held != three_d["frames"]:
                            bad.append(f"tab C's 3D sketch drew frames while the run is paused: {three_d['frames']} -> {held}")
                    fell_back = bool(three_d and three_d["failed"] and "could not start WebGL" in three_d["failed"])
                    if not (drew or fell_back):
                        why = t.js("(() => { const v = document.querySelector('[data-two-way-3d]'); const r = v ? v.getBoundingClientRect() : null;"
                                   " return { top: r ? Math.round(r.top) : null, bottom: r ? Math.round(r.bottom) : null, innerHeight, hidden: document.visibilityState,"
                                   " reduce: matchMedia('(prefers-reduced-motion: reduce)').matches }; })()")
                        bad.append(f"tab C's 3D sketch neither drew frames nor said WebGL could not start: {three_d} {why}")
                    else:
                        t.js(toggle)
                        t.call("settle")
                        gone = t.js("!document.querySelector('[data-two-way-3d], [data-two-way-3d-failed], canvas[data-two-way-3d-canvas]')")
                        if not gone:
                            bad.append("tab C's 3D sketch is still there after its button is pressed again")
                        elif drew:
                            notes.append(f"tab C's 3D sketch: {three_d['frames']} still frame(s) on a {three_d['canvas'][0]}x{three_d['canvas'][1]} WebGL canvas while paused, removed on Hide")
                        else:
                            notes.append("tab C's 3D sketch: no WebGL in this Chrome, so it says so and the SVG stays the figure; removed on Hide")
            # Arrow keys move the selection from tab A to tab B, and from tab B to tab C.
            sent = t.js("(() => { const a = document.querySelector('main [role=\"tab\"][aria-controls=\"cvqkd-panel-a\"]');"
                        " if (!a) return false; a.click(); a.focus(); a.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true })); return true; })()")
            t.call("settle")
            sel_b = t.js("(() => { const b = document.querySelector('main [role=\"tab\"][aria-controls=\"cvqkd-panel-b\"]'); return b ? b.getAttribute('aria-selected') : null; })()") if sent else None
            if sel_b != "true":
                bad.append(f"the CV-QKD tab bar's arrow keys did not move the selection to tab B: {sel_b}")
            sent2 = t.js("(() => { const b = document.querySelector('main [role=\"tab\"][aria-controls=\"cvqkd-panel-b\"]');"
                         " if (!b) return false; b.focus(); b.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true })); return true; })()")
            t.call("settle")
            sel_c = t.js("(() => { const c = document.querySelector('main [role=\"tab\"][aria-controls=\"cvqkd-panel-c\"]'); return c ? c.getAttribute('aria-selected') : null; })()") if sent2 else None
            if sel_c != "true":
                bad.append(f"the CV-QKD tab bar's arrow keys did not move the selection to tab C: {sel_c}")
            t.js("(() => { const b = document.querySelector('main [role=\"tab\"][aria-controls=\"cvqkd-panel-a\"]'); if (b) b.click(); return !!b; })()")
            t.call("settle")
    # The reconciliation table on tab A: drawn from the JSON in the bundle, its two columns headed apart, a row for each
    # row of HDirac's reference file, and this repository's run in its own column only at the points the run measured.
    if rc := run.get("reconciliation"):
        t.js("(() => { const b = document.querySelector('main [role=\"tab\"][aria-controls=\"cvqkd-panel-a\"]'); if (b) b.click(); return !!b; })()")
        t.call("settle")
        data = json.loads((SRC / rc["json"]).read_text(encoding="utf-8"))
        ref_label, run_label, not_run = (plab.literal(SRC / rc[k][0], rc[k][1]) for k in ("reference", "run", "not_run"))
        info = t.js(RECONCILIATION_JS)
        measured = [p["beta_percent"] for p in data["run"]["points"]]
        if not info:
            bad.append("tab A has no reconciliation table")
        elif len(info["headers"]) != 5 or info["headers"][3] != ref_label or not info["headers"][4].startswith(run_label):
            bad.append(f"the reconciliation table's columns are not the reference file's and this repository's run, apart: {info['headers']}")
        elif [r["beta"] for r in info["rows"]] != [r["beta_percent"] for r in data["reference"]["rows"]] \
                or any(not r["reference"] for r in info["rows"]) \
                or [r["beta"] for r in info["rows"] if r["run"] != not_run] != measured:
            bad.append(f"the reconciliation table's rows are not the JSON's, or the run's cells are not where it measured: {info['rows']}")
        else:
            notes.append(f"the reconciliation table: {len(info['rows'])} rows of the reference file, the run's at beta "
                         + ", ".join(f"{b} %" for b in measured) + f", under '{info['headers'][3]}' and '{info['headers'][4]}'")
    # The Key Lab (src/components/KeyLabSection.tsx): a block with key fills the pool, and its Key Container holds the
    # keys by their IDs, ETSI GS QKD 014's shape. It sits inside tab A (no tab of its own), counted from the run's
    # own block, so a Step is enough. Tab A's classical network lanes take keys from the same pool.
    if run.get("keylab"):
        reset()
        t.call("settle")
        if press("Step") and (at := block(1)):
            t.js("(() => { const b = document.querySelector('main [role=\"tab\"][aria-controls=\"cvqkd-panel-a\"]'); if (b) b.click(); return !!b; })()")
            t.call("settle")
            info = t.js(KEYLAB_JS)
            if not info or info["rows"] < 1 or info["containerKeys"] < 1 or not info["hasKeyId"]:
                bad.append(f"the Key Lab's pool or its Key Container is not filled by a block with key: {info}")
            else:
                notes.append(f"the Key Lab holds {info['rows']} key(s) in ETSI 014's container")
            # Key-ID delivery (src/components/KeyDeliverySection.tsx): the default scenario has both simulated
            # KMEs hold the key, so the round completes with the simulated QKD key.
            deliver = t.js("(() => { const b = [...document.querySelectorAll('main button')].find((x) => x.textContent.trim() === 'Deliver one key'); if (!b || b.disabled) return false; b.click(); return true; })()")
            t.call("settle")
            delivery = t.js(KEYDELIVERY_JS) if deliver else None
            if not delivery or delivery["outcome"] != "qkd" or delivery["steps"] != 4 or "QKD: shared secret from key_ID" not in delivery["log"]:
                bad.append(f"tab A's key-ID delivery did not complete with the simulated QKD key: {delivery}")
            else:
                notes.append("tab A's key-ID delivery: both simulated KMEs held the key, 4 steps, the QKD key is the secret")
            assign = t.js("(() => { const b = [...document.querySelectorAll('main button')].find((x) => x.textContent.trim() === 'Assign one key to each lane'); if (!b || b.disabled) return false; b.click(); return true; })()")
            t.call("settle")
            lanes = t.js(CLASSICAL_JS) if assign else None
            if not lanes or lanes["rows"] != 4 or lanes["assigned"] != 4 or lanes["status"] != ["assigned", "assigned", "assigned", "assigned"]:
                bad.append(f"tab A's classical network lanes did not take one key each from the Key Lab's pool: {lanes}")
            else:
                notes.append(f"tab A's classical network lanes: {lanes['assigned']} of {lanes['rows']} lanes assigned a key")
            t.call("settle")
    # The phase model: ticked, a Step's block carries the excess noise the residual phase adds and the readout sets
    # V_est and it beside the estimate; cleared, the readout is gone. A change of the model starts the run over.
    if ph := run.get("phase"):
        option = plab.literal(SRC / ph["option"][0], ph["option"][1])
        box = next((c for c in t.call("controls") if c["kind"] == "checkbox" and c["label"] == option), None)
        if not box:
            bad.append(f"no checkbox {option!r}")
        else:
            t.call("press", box["key"])
            t.call("settle")
            if press("Step") and (at := block(1)):
                lights(at, len(run["stages"]), "a block with the phase model on")
                info = t.js(PHASE_JS)
                if not info:
                    bad.append("the phase model's readout is missing with the model on")
                elif info["rows"] != 4 or ph["says"] not in info["line"]:
                    bad.append(f"the phase model's readout does not set V_est and its excess noise beside the estimate: {info}")
                else:
                    notes.append(f"the phase model: {info['line'][:90]}")
            t.call("press", box["key"])
            t.call("settle")
            if press("Step") and (at := block(1)):
                lights(at, len(run["stages"]), "the phase model off again")
                if t.js(PHASE_JS) is not None:
                    bad.append("the phase model's readout is still there with the model off")

    # Run goes on, Pause stops it.
    if press("Run") and (at := block(t.js(probe)["block"] + 3, at_least=True)):
        press("Pause")
        time.sleep(0.6)
        held = t.js(probe)["block"]
        time.sleep(1.5)
        later = t.js(probe)["block"]
        if later != held:
            bad.append(f"paused at {unit.lower()} {held}, the run went on to {unit.lower()} {later}")
        notes.append(f"ran to {unit.lower()} {held} and paused")

    # Its parts move with motion allowed, and not at all with reduce motion asked for, a Step still giving a block. On
    # /cv-qkd they move only while the run runs or for a Step's motion, so the figure is read after a Step.
    motion = FIGURE_MOTION_JS.replace("__ID__", json.dumps(run["svg"]))
    stepped_from = t.js(probe)["block"]
    if press("Step"):
        block(stepped_from + 1)
        time.sleep(0.1)
    allowed = t.js(motion)
    if not allowed or not allowed["parts"] or not allowed["moving"]:
        bad.append(f"with motion allowed none of the figure's {allowed['parts'] if allowed else 0} moving parts moves")
    t.cdp.send("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-reduced-motion", "value": "reduce"}]}, session=t.s)
    try:
        t.call("settle", 4)
        before = t.js(probe)["block"]
        if press("Step") and block(before + 1):
            reduced = t.js(motion)
            if not reduced or reduced["moving"]:
                bad.append(f"with reduce motion asked for, {reduced['moving'] if reduced else '?'} of its parts still move")
            elif allowed:
                notes.append(f"{allowed['moving']} of {allowed['parts']} parts move, none with reduce motion")
    finally:
        t.cdp.send("Emulation.setEmulatedMedia", {"features": []}, session=t.s)
        t.call("settle", 4)

    bad += figure_on_a_phone(t, run["svg"], "the run", notes)
    reset()
    bad += t.problems()
    # Left while it runs: nothing of the run may still run on QUIET, which runs nothing (as `leave`, for this tab alone).
    if base is not None and press("Run") and block(1, at_least=True):
        time.sleep(RUN_S)
        t.go(QUIET)
        time.sleep(0.8)
        left = t.window()
        if left["intervals"] > base["intervals"]:
            bad.append(f"left running: {left['intervals'] - base['intervals']} interval(s) still set on {QUIET}")
        if left["sockets"] > base["sockets"]:
            bad.append(f"left running: {left['sockets'] - base['sockets']} socket(s) still open on {QUIET}")
        if left["frames"] > base["frames"] + 1:
            bad.append(f"left running: {left['frames']} animation frames in {WINDOW_S:g} s on {QUIET}, which draws {base['frames']}")
        if left["timers"] > base["timers"] + 1:
            bad.append(f"left running: {left['timers']} timers set in {WINDOW_S:g} s on {QUIET}, which sets {base['timers']}")
        bad += t.problems()
        notes.append(f"left for {QUIET} while running: nothing of it runs there")
    rep.check(f"{href}: the run", bad, "; ".join(notes))


#: /cv-qkd's run, tab by tab (src/pages/CvQkdLab.tsx, src/lib/runMotion.ts): what counts each tab's steps (the run
#: figure's blocks, tab B's two runs' blocks, tab C's stages lit) and the frame counters of its frame-by-frame figures.
#: On tabs A and B the layered figure's classical channel moves in every block (Qsync with the symbols, and Qdist from
#: parameter estimation to the end of reconciliation), so its counters are held to Run, Pause and Step as the others
#: are; on tab C Qdist moves only in the stages that use it (`qdist_stages`: src/lib/sim/cvqkdTwoWayStages.ts,
#: CLASSICAL_STAGE_IDS), which `motion_qdist_stages` measures on its own.
MOTION_TABS = {
    "a": {"query": "", "steps": ("block",), "frames": ("particles", "classical", "qdist")},
    "b": {"query": "?tab=b", "steps": ("ab", "ba"), "frames": ("particles", "qdist")},
    "c": {"query": "?tab=c", "steps": ("ticks",), "frames": ("particles", "three"), "qdist_stages": (7, 8)},
}
#: The viewport the phase draws in: as tall as a tab, so every figure of it is on screen at once and its frames are
#: drawn (a figure off screen draws none: GatedLoop's IntersectionObserver).
MOTION_VIEW = {"width": 1280, "height": 9000}
MOTION_RUN_S = 3.0      # how long the run runs before it is read
MOTION_SAMPLE_S = 0.2   # how often the running CSS transitions are counted
MOTION_MARGIN_S = 0.6   # after Pause, before the window is read; and the window's margin past two periods
#: Where the phase saves its screenshots (CDP Page.captureScreenshot): unset, it saves none. CI uploads them.
SHOTS_ENV = "SPA_SMOKE_SCREENSHOTS"
#: What a tab's panel shows of its run: its status line, its run log, each step counter, each frame counter (the
#: layered figure's: every frame, those that moved a particle of the classical channel, and those that moved one on
#: Qdist), the figures' motion, and the CSS transitions running in the panel now.
CVQKD_MOTION_JS = """((tab) => { const panel = document.getElementById(`cvqkd-panel-${tab}`); if (!panel) return null;
  const status = panel.querySelector(`[data-run-status="${tab}"]`), log = panel.querySelector(`[data-run-log="${tab}"]`);
  const attr = (el, a) => (el ? Number(el.getAttribute(a) || 0) : null);
  const rows = log ? [...log.querySelectorAll('tbody tr[data-run-log-row]')] : [];
  const v3 = panel.querySelector('[data-two-way-3d]');
  return { status: status ? status.textContent.trim() : null, state: status ? status.getAttribute('data-status') : null,
           log: log ? rows.length : null, top: rows.length ? rows[0].getAttribute('data-run-log-row') : null,
           block: attr(document.getElementById('cvqkd-run-svg'), 'data-block'),
           ab: attr(document.getElementById('cvqkd-run-svg-ab'), 'data-block'),
           ba: attr(document.getElementById('cvqkd-run-svg-ba'), 'data-block'),
           ticks: attr(document.getElementById('cvqkd-two-way-svg'), 'data-ticks'),
           stage: attr(document.getElementById('cvqkd-two-way-svg'), 'data-stage'),
           particles: attr(panel.querySelector(`[data-qkdn-layers][data-tab="${tab}"]`), 'data-particle-frames'),
           classical: attr(panel.querySelector(`[data-qkdn-layers][data-tab="${tab}"]`), 'data-classical-frames'),
           qdist: attr(panel.querySelector(`[data-qkdn-layers][data-tab="${tab}"]`), 'data-qdist-frames'),
           three: v3 ? attr(v3, 'data-frames') : null, threeFailed: !!panel.querySelector('[data-two-way-3d-failed]'),
           motion: [...new Set([...panel.querySelectorAll('[data-motion]')].map((e) => e.getAttribute('data-motion')))],
           transitions: panel.getAnimations({ subtree: true }).filter((a) => a.playState === 'running').length,
           speed: Number((document.querySelector('main select[aria-label="Run speed"]') || {}).value || 1000) }; })"""


def shot(t: Tabs, tab: str, name: str, saved: list[str]) -> None:
    """The tab's panel as it is drawn now, saved to $SPA_SMOKE_SCREENSHOTS as cvqkd-tab-<tab>-<name>.png."""
    folder = os.environ.get(SHOTS_ENV)
    if not folder:
        return
    # Within the tall viewport only: capturing beyond it resizes the page's window for a moment (to 1 x 1 px in Chrome
    # 157), which a page that lays out by width answers by drawing its narrow layout and back.
    r = t.js(f"(() => {{ const p = document.getElementById('cvqkd-panel-{tab}'); if (!p) return null; const b = p.getBoundingClientRect();"
             " return [b.left + scrollX, b.top + scrollY, b.width, Math.min(b.height, innerHeight - b.top)]; })()")
    if not r:
        return
    x, y, w, h = r
    out = t.cdp.send("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": False,
                                                "clip": {"x": x, "y": y, "width": w, "height": h, "scale": 1}},
                     session=t.s, timeout=60)
    path = Path(folder) / f"cvqkd-tab-{tab}-{name}.png"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(base64.b64decode(out["data"]))
    saved.append(path.name)


def check_motion(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    """On /cv-qkd, each tab's run as a reader watches it (VERIFICATION_CHECKLIST rows 4.4l.50 to 4.4l.53): Run moves
    the tab's steps on, its frame-by-frame figures draw frames, its CSS figures move and its run log fills; Pause holds
    every counter, every frame and every transition still for two of the run's periods and a margin; Step adds exactly
    one block (both directions on tab B) or one stage, plays that step's motion and stops; Reset goes back to before
    the first step. Each tab's status line says which. Screenshots of each tab running and paused go to
    $SPA_SMOKE_SCREENSHOTS when it is set."""
    href = "/cv-qkd"
    if href not in menu:
        return
    print("motion: /cv-qkd's three tabs with a run, Run, Pause, Step and Reset, and what moves")
    saved: list[str] = []
    t.cdp.send("Emulation.setDeviceMetricsOverride", {**MOTION_VIEW, "deviceScaleFactor": 1, "mobile": False}, session=t.s)
    try:
        for tab, spec in MOTION_TABS.items():
            try:
                motion_one(t, rep, href, tab, spec, saved)
            except Hung as e:
                rep.check(f"{href}{spec['query']}: what moves when", [f"the page stopped answering ({e})"])
                t.reopen(href)
            if spec.get("qdist_stages"):
                try:
                    motion_qdist_stages(t, rep, href, tab, spec, saved)
                except Hung as e:
                    rep.check(f"{href}{spec['query']}: Qdist only at its stages", [f"the page stopped answering ({e})"])
                    t.reopen(href)
    finally:
        t.cdp.send("Emulation.clearDeviceMetricsOverride", {}, session=t.s)
        t.call("settle", 4)
    if saved:
        print(f"  screenshots in ${SHOTS_ENV}: {', '.join(saved)}")


def open_motion_tab(t: Tabs, href: str, tab: str) -> None:
    """/cv-qkd afresh, on `tab`: from another tab if it is open already, so every run starts before its first step."""
    if t.call("at")["path"] == href:
        t.go(QUIET)
    t.go(href)
    t.js(f"(() => {{ const b = document.querySelector('main [role=\"tab\"][aria-controls=\"cvqkd-panel-{tab}\"]'); if (b) b.click(); return !!b; }})()")
    t.call("settle")


def press_run_bar(t: Tabs, label: str, bad: list[str]) -> bool:
    """Presses the run bar's button `label` (not a replay's Step or Reset); says so in `bad` if there is none to press."""
    b = next((c for c in t.call("controls") if c["kind"] == "button" and c["label"] == label
              and not c["title"].startswith((REPLAY_STEP_TITLE, REPLAY_RESET_TITLE))), None)
    if not b or t.call("press", b["key"]) != "ok":
        bad.append(f"no {label} button of the run's that can be pressed")
        return False
    return True


def motion_one(t: Tabs, rep: plab.Report, href: str, tab: str, spec: dict, saved: list[str]) -> None:
    bad: list[str] = []
    notes: list[str] = []
    open_motion_tab(t, href, tab)
    probe = lambda: t.js(f"({CVQKD_MOTION_JS})({json.dumps(tab)})")
    press = lambda label: press_run_bar(t, label, bad)

    steps = lambda m: tuple(m[k] for k in spec["steps"])
    frames = lambda m: {k: m[k] for k in spec["frames"] if m[k] is not None}

    if tab == "c":
        # The 3D sketch counts its frames too; it loads three.js when its button is pressed.
        t.js("(() => { const b = [...document.querySelectorAll('main button')].find((x) => /^Show the layout in 3D/.test(x.textContent || ''));"
             " if (b) b.click(); return !!b; })()")
        for _ in range(50):
            m = probe()
            if m and (m["three"] or m["threeFailed"]):
                break
            time.sleep(0.2)
    start = probe()
    if not start:
        rep.check(f"{href}{spec['query']}: what moves when", [f"tab {tab.upper()}'s panel is not there"])
        return
    if start["state"] != "stopped" or not (start["status"] or "").startswith("Stopped") or start["log"] != 0 \
            or any(steps(start)) or start["motion"] != ["still"]:
        bad.append(f"before Run tab {tab.upper()} is not stopped with an empty log and still figures: {start}")
    if tab == "c" and start["threeFailed"]:
        notes.append("no WebGL in this Chrome: the 3D sketch says so, and its frames are not counted")

    # Run: the steps go on, the frame-by-frame figures draw, the CSS figures move, the log fills.
    if press("Run"):
        seen = 0
        deadline = time.monotonic() + MOTION_RUN_S
        while time.monotonic() < deadline:
            seen = max(seen, (probe() or {}).get("transitions", 0))
            time.sleep(MOTION_SAMPLE_S)
        ran = probe()
        shot(t, tab, "running", saved)
        if not all(b - a >= 2 for a, b in zip(steps(start), steps(ran))):
            bad.append(f"running for {MOTION_RUN_S:g} s tab {tab.upper()} went from {steps(start)} to {steps(ran)}, not two steps on")
        for k, n in frames(ran).items():
            if n <= frames(start).get(k, 0):
                bad.append(f"running, tab {tab.upper()}'s {k} figure drew no frame ({frames(start).get(k)} -> {n})")
        if not seen:
            bad.append(f"running, no CSS transition ran in tab {tab.upper()}'s figures in {MOTION_RUN_S:g} s")
        if not ran["log"] or ran["log"] < 2 or ran["log"] > 10:
            bad.append(f"running, tab {tab.upper()}'s run log shows {ran['log']} rows")
        if ran["state"] != "running" or not ran["status"].startswith("Running — ") or ran["motion"] != ["run"]:
            bad.append(f"running, tab {tab.upper()}'s status line or figures do not say so: {ran['status']!r}, {ran['motion']}")
        notes.append(f"Run {MOTION_RUN_S:g} s: steps {steps(start)} -> {steps(ran)}, frames {frames(start)} -> {frames(ran)}, "
                     f"up to {seen} CSS transitions at once, {ran['log']} log rows, {ran['status']!r}")

    # Pause: nothing changes for two of the run's periods and a margin, and no transition runs.
    if press("Pause"):
        time.sleep(MOTION_MARGIN_S)
        held = probe()
        window = 2 * held["speed"] / 1000 + MOTION_MARGIN_S
        moving = 0
        deadline = time.monotonic() + window
        while time.monotonic() < deadline:
            moving = max(moving, (probe() or {}).get("transitions", 0))
            time.sleep(MOTION_SAMPLE_S)
        later = probe()
        shot(t, tab, "paused", saved)
        if steps(later) != steps(held) or frames(later) != frames(held) or later["log"] != held["log"]:
            bad.append(f"paused, tab {tab.upper()} still changed over {window:.1f} s: steps {steps(held)} -> {steps(later)}, "
                       f"frames {frames(held)} -> {frames(later)}, log {held['log']} -> {later['log']}")
        if moving:
            bad.append(f"paused, {moving} CSS transition(s) still ran in tab {tab.upper()}'s figures")
        if later["state"] != "paused" or not later["status"].startswith("Paused at ") or later["motion"] != ["still"]:
            bad.append(f"paused, tab {tab.upper()}'s status line or figures do not say so: {later['status']!r}, {later['motion']}")
        notes.append(f"Pause {window:.1f} s: steps held at {steps(later)}, frames at {frames(later)}, no transition, {later['status']!r}")

        # Step: exactly one more, its motion played, and then nothing.
        if press("Step"):
            want = tuple(n + 1 for n in steps(later))
            deadline = time.monotonic() + RUN_BLOCK_S
            m = probe()
            while steps(m) != want and time.monotonic() < deadline:
                time.sleep(0.05)
                m = probe()
            time.sleep(later["speed"] / 1000 + MOTION_MARGIN_S)
            one = probe()
            time.sleep(later["speed"] / 1000 + MOTION_MARGIN_S)
            after = probe()
            if steps(one) != want or steps(after) != want:
                bad.append(f"Step took tab {tab.upper()} from {steps(later)} to {steps(one)}, then {steps(after)}, not to {want}")
            if one["log"] != min(10, later["log"] + 1) or one["top"] != str(want[0]):
                bad.append(f"Step added no row to tab {tab.upper()}'s run log, or not the step's: {later['log']} -> {one['log']}, top {one['top']}")
            for k, n in frames(one).items():
                if n <= frames(later).get(k, 0):
                    bad.append(f"Step played no motion in tab {tab.upper()}'s {k} figure ({frames(later).get(k)} -> {n})")
            if frames(after) != frames(one):
                bad.append(f"after Step's motion tab {tab.upper()}'s figures still drew frames: {frames(one)} -> {frames(after)}")
            if not one["status"].startswith("Paused at "):
                bad.append(f"after Step tab {tab.upper()}'s status line says {one['status']!r}")
            notes.append(f"Step: {steps(later)} -> {steps(after)}, frames {frames(later)} -> {frames(one)} and then held")

    # Reset: back to before the first step.
    if press("Reset"):
        t.call("settle")
        back = probe()
        if any(steps(back)) or back["log"] != 0 or back["state"] != "stopped" or not back["status"].startswith("Stopped") \
                or back["motion"] != ["still"] or (tab == "c" and back["stage"] != 0):
            bad.append(f"Reset did not take tab {tab.upper()} back to before its first step: {back}")
        else:
            notes.append("Reset: back to before the first step")
    bad += t.problems()
    rep.check(f"{href}{spec['query']}: what moves when", bad, "; ".join(notes))


def motion_qdist_stages(t: Tabs, rep: plab.Report, href: str, tab: str, spec: dict, saved: list[str]) -> None:
    """Tab C's classical channel, stage by stage (VERIFICATION_CHECKLIST row 4.4l.55): from the tab opened afresh, Run;
    before the stages that use it (`qdist_stages`) no frame moves a particle on Qdist (`data-qdist-frames` holds) while
    the quantum layer's particles move; in them Qdist's do; Pause holds them for two of the run's periods and a margin;
    Run again, and once the next cycle's first stage is lit no frame moves one again, the cycle's messages having ended
    with its last stage. A screenshot of the tab half a second into the classical stage that follows the Pause (the
    reconciliation's, when the Pause came in parameter estimation's) goes to $SPA_SMOKE_SCREENSHOTS when it is set."""
    stages = tuple(spec["qdist_stages"])
    first, last = min(stages), max(stages)
    bad: list[str] = []
    notes: list[str] = []
    open_motion_tab(t, href, tab)
    probe = lambda: t.js(f"({CVQKD_MOTION_JS})({json.dumps(tab)})") or {}
    start = probe()
    if start.get("ticks") != 0 or start.get("qdist") is None:
        rep.check(f"{href}{spec['query']}: Qdist only at stages {first} and {last}",
                  [f"tab {tab.upper()} is not before its first stage with a Qdist frame counter: {start}"])
        return
    speed = start["speed"] / 1000
    base = start["qdist"]
    if not press_run_bar(t, "Run", bad):
        rep.check(f"{href}{spec['query']}: Qdist only at stages {first} and {last}", bad)
        return

    # Before the classical stages: the quantum layer moves, Qdist does not.
    m = probe()
    before = m
    seen: list[int] = []
    deadline = time.monotonic() + first * speed + RUN_BLOCK_S
    while m.get("stage", 0) not in stages and time.monotonic() < deadline:
        if m.get("stage") and m["stage"] not in seen:
            seen.append(m["stage"])
        if m.get("qdist", base) != base:
            bad.append(f"running, Qdist moved at stage {m.get('stage')}, before stage {first}: {base} -> {m['qdist']} frames")
            base = m["qdist"]
        before = m
        time.sleep(0.1)
        m = probe()
    if m.get("stage", 0) not in stages:
        bad.append(f"running for {first * speed + RUN_BLOCK_S:g} s tab {tab.upper()} did not reach stage {first}: {m}")
    elif (before.get("particles") or 0) <= (start.get("particles") or 0):
        bad.append(f"running through stages {seen}, the quantum layer's particles drew no frame: {start.get('particles')} -> {before.get('particles')}")

    # In them: Qdist's particles move.
    carried = None
    deadline = time.monotonic() + (last - first + 1) * speed + MOTION_MARGIN_S
    while time.monotonic() < deadline:
        m = probe()
        if m.get("qdist", base) > base:
            carried = m
            break
        time.sleep(0.05)
    if carried is None:
        bad.append(f"running at stages {first} to {last}, Qdist moved in no frame ({base} -> {m.get('qdist')})")

    # Pause holds them.
    if press_run_bar(t, "Pause", bad):
        time.sleep(MOTION_MARGIN_S)
        held = probe()
        time.sleep(2 * speed + MOTION_MARGIN_S)
        later = probe()
        if (later.get("qdist"), later.get("particles")) != (held.get("qdist"), held.get("particles")):
            bad.append(f"paused at stage {held.get('stage')}, Qdist or the particles still moved over {2 * speed + MOTION_MARGIN_S:.1f} s: "
                       f"qdist {held.get('qdist')} -> {later.get('qdist')}, particles {held.get('particles')} -> {later.get('particles')}")

        # Run again (its first stage at once): half a second into a classical stage, the screenshot; then past the last
        # classical stage, into the next cycle, Qdist moves in no frame.
        if press_run_bar(t, "Run", bad):
            time.sleep(0.5)
            m = probe()
            if m.get("stage", 0) in stages:
                shot(t, tab, f"qdist-stage-{m['stage']}-running", saved)
            deadline = time.monotonic() + 3 * speed + RUN_BLOCK_S
            m = probe()
            while not (m.get("ticks", 0) > held.get("ticks", 0) and m.get("stage", 0) not in stages) and time.monotonic() < deadline:
                time.sleep(0.05)
                m = probe()
            if m.get("stage", 0) in stages or m.get("ticks", 0) <= held.get("ticks", 0):
                bad.append(f"running again, tab {tab.upper()} did not leave stage {last}: {m}")
            else:
                time.sleep(0.4)  # the counters are written every ten frames: let the last stage's last count be written
                q1 = probe()
                time.sleep(0.6 * speed)
                q2 = probe()
                if q2.get("qdist") != q1.get("qdist"):
                    bad.append(f"running at stage {q1.get('stage')} of cycle 2, Qdist moved: {q1.get('qdist')} -> {q2.get('qdist')} frames")
                elif (q2.get("particles") or 0) <= (q1.get("particles") or 0):
                    bad.append(f"running at stage {q1.get('stage')} of cycle 2, the particles drew no frame")
                else:
                    notes.append(f"from stage {last} to stage {q2.get('stage')} of the next cycle, Qdist held at {q2.get('qdist')} frames "
                                 f"while the particles drew {q2['particles'] - q1['particles']}")
    if carried is not None and not bad:
        notes.insert(0, f"Run: through stages {seen} Qdist held at {before.get('qdist')} frames while the particles drew {before.get('particles')}; "
                        f"at stage {carried['stage']} Qdist at {carried['qdist']}; Pause held it")
    if press_run_bar(t, "Reset", bad):
        t.call("settle")
    bad += t.problems()
    rep.check(f"{href}{spec['query']}: Qdist only at stages {first} and {last}", bad, "; ".join(notes))


#: A WebM recording is decoded in a blank tab (no CSP media-src for a blob: video); the first frame must be drawn
#: (not the canvas background) and the samples must move. Found 2026-12-22: the CSS transitions were frozen to their
#: destinations in the GIF/WebM frame and the WebM's first frame was the undrawn canvas.
WEBM_ANALYSIS_JS = """(async () => {
  const bin = atob(__B64__); const bytes = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const blob = new Blob([bytes], {type: 'video/webm'}); const url = URL.createObjectURL(blob);
  const v = document.createElement('video'); v.muted = true; v.playsInline = true; v.preload = 'auto';
  document.body.appendChild(v); v.src = url;
  await new Promise((res, rej) => { v.onloadedmetadata = () => { setTimeout(res, 500); };
    v.onerror = () => rej(new Error('video error ' + (v.error ? v.error.code + ' ' + v.error.message : '?')));
    setTimeout(() => rej(new Error('metadata timeout')), 10000); });
  const seek = (t) => new Promise((res, rej) => {
    const tm = setTimeout(() => rej(new Error('seek timeout')), 5000);
    const on = () => { clearTimeout(tm); v.removeEventListener('seeked', on); setTimeout(res, 100); };
    v.addEventListener('seeked', on); v.currentTime = t; });
  let prev = null, firstMax = 0, changed = 0, count = 0; const out = [];
  for (const t of __SAMPLES__) {
    await seek(t);
    const c = document.createElement('canvas'); c.width = v.videoWidth; c.height = v.videoHeight;
    const x = c.getContext('2d'); if (!x) throw new Error('no 2D context');
    x.drawImage(v, 0, 0, c.width, c.height);
    const d = x.getImageData(0, 0, c.width, c.height).data;
    let mx = 0; for (let i = 0; i < d.length; i += 4) mx = Math.max(mx, d[i], d[i + 1], d[i + 2]);
    if (!prev) firstMax = mx;
    let n = 0; if (prev) { for (let i = 0; i < d.length; i += 4)
      if (Math.max(Math.abs(d[i] - prev[i]), Math.abs(d[i + 1] - prev[i + 1]), Math.abs(d[i + 2] - prev[i + 2])) > 60) n++;
      if (n > 500) { changed++; count++; } }
    out.push({t, mx, n}); prev = d;
  }
  await seek(1e6);  // past the end: a recorder writes no length, and the player stops at the last frame
  const seconds = v.currentTime; URL.revokeObjectURL(url);
  return {seconds, vw: v.videoWidth, vh: v.videoHeight, rs: v.readyState, changed, samples: out};
})()"""


#: How long a recording of 3 s may be: the last frame is late on a busy runner, and never early by more than two frames.
SECONDS = (2.6, 4.5)


def analyze_webm(cdp: plab.Chrome, b64: str) -> dict:
    """Decodes six frames of a WebM in a fresh about:blank tab; returns first-frame brightness and movement."""
    js = (WEBM_ANALYSIS_JS.replace("__B64__", json.dumps(b64))
          .replace("__SAMPLES__", json.dumps([0, 0.3, 0.8, 1.5, 2.2, 2.8])))
    tgt = cdp.send("Target.createTarget", {"url": "about:blank"})
    sid = cdp.send("Target.attachToTarget", {"targetId": tgt["targetId"], "flatten": True})["sessionId"]
    try:
        cdp.send("Runtime.enable", session=sid)
        r = cdp.send("Runtime.evaluate", {"expression": js, "awaitPromise": True, "returnByValue": True},
                     session=sid, timeout=60)
        if "exceptionDetails" in r:
            d = r["exceptionDetails"]
            desc = (d.get("exception") or {}).get("description") or d.get("text", "evaluation failed")
            return {"error": str(desc).splitlines()[0]}
        return (r.get("result") or {}).get("value") or {}
    except plab.CannotRun as e:
        return {"error": str(e)}
    finally:
        try:
            cdp.send("Target.closeTarget", {"targetId": tgt["targetId"]}, timeout=15)
        except Exception:
            pass


def pick_select(t: Tabs, prefix: str, value: str, bad: list[str], what: str):
    c = next((c for c in t.call("controls") if c["kind"] == "select" and c["label"].startswith(prefix)), None)
    if not c:
        bad.append(f"no select labelled {prefix!r} ({what})")
        return
    if t.call("choose", c["key"], value) != "ok":
        bad.append(f"could not choose {value!r} in {prefix!r}")


def press_export(t: Tabs, label: str, bad: list[str], timeout_s: float) -> list[dict]:
    b = next((c for c in t.call("controls") if c["kind"] == "button" and c["text"] == label), None)
    if not b:
        bad.append(f"no {label} button")
        return []
    deadline = time.monotonic() + 10
    while b["disabled"] and time.monotonic() < deadline:
        time.sleep(0.1)
        b = next((c for c in t.call("controls") if c["kind"] == "button" and c["text"] == label), b)
    if b["disabled"] or t.call("press", b["key"]) != "ok":
        bad.append(f"the {label} button is disabled or would not press")
        return []
    deadline = time.monotonic() + timeout_s
    while t.call("downloads") == 0 and time.monotonic() < deadline:
        time.sleep(0.1)
    time.sleep(0.2)
    return t.call("takeDownloads")


def check_recordings(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    """On /cv-qkd, GIF and WebM recordings of each saved target (tab A run and coexistence, tabs B and C; rows
    4.4l.59 to 4.4l.62): the files carry their magic, the GIF frames change (the CSS transitions are not frozen at
    their destinations), and the WebM's first frame is drawn (not the canvas background) and later frames move."""
    href = "/cv-qkd"
    if href not in menu:
        return
    print("recordings: /cv-qkd GIF and WebM for each of its saved targets")
    # (tab, saved option, name, GIF unique/changed minimum, WebM moving-pair minimum). The physical layer
    # (coexistence) only moves its block estimate and gauge per block; the run and two-link/two-way figures
    # move continuously (dots, pulses, lit stages). The frozen-transition bug gave the latter 4 or fewer unique GIF frames.
    cases = (("a", "run", "tab A saved Run", 6, 4, 2), ("a", "coexistence", "tab A saved Coexistence", 2, 1, 1),
             ("b", None, "tab B", 6, 4, 2), ("c", None, "tab C", 6, 4, 2))
    t.cdp.send("Emulation.setDeviceMetricsOverride", {**MOTION_VIEW, "deviceScaleFactor": 1, "mobile": False}, session=t.s)
    try:
        for tab, saved, what, gif_min_unique, gif_min_changed, webm_min_changed in cases:
            bad: list[str] = []
            notes: list[str] = []
            try:
                open_motion_tab(t, href, tab)
                if saved:
                    pick_select(t, "What PNG, the recordings", saved, bad, "tabs A's saved selector")
                for prefix, val in (("Animation duration", "3"), ("GIF frame rate", "8"), ("WebM frame rate", "12")):
                    pick_select(t, prefix, val, bad, what)
                t.call("takeDownloads")
                if press_run_bar(t, "Run", bad):
                    time.sleep(2.5)
                    gifs = press_export(t, "GIF", bad, 25)
                    if len(gifs) != 1:
                        bad.append(f"GIF made {len(gifs)} files, not 1: {[f['name'] for f in gifs]}")
                    for f in gifs:
                        if not f["name"].endswith(".gif") or f["size"] <= 0:
                            bad.append(f"GIF file is not a GIF: {f['name']} ({f['size']} bytes)")
                        elif not f["head"].startswith(("474946383761", "474946383961")):
                            bad.append(f"GIF file's magic is {f['head']}")
                        g = f.get("gif") or {}
                        if g.get("error"):
                            bad.append(f"GIF decode: {g['error']}")
                        else:
                            if not SECONDS[0] < g.get("seconds", 0) < SECONDS[1]:
                                bad.append(f"the GIF lasts {g.get('seconds')} s, not the 3 s chosen")
                            notes.append(f"GIF {g.get('seconds', 0):.1f} s, frames {g.get('frames')}, unique {g.get('unique')}, changed pairs {g.get('changed')} ({g.get('w')}x{g.get('h')})")
                            if not g.get("frames") or g.get("unique", 0) < gif_min_unique or g.get("changed", 0) < gif_min_changed:
                                bad.append(f"GIF frames are too static (need {gif_min_unique} unique, {gif_min_changed} changed): {g}")
                    webms = press_export(t, "WebM (HQ)", bad, 25)
                    if len(webms) != 1:
                        bad.append(f"WebM made {len(webms)} files, not 1: {[f['name'] for f in webms]}")
                    for f in webms:
                        if not f["name"].endswith(".webm") or f["size"] <= 0:
                            bad.append(f"WebM file is not a WebM: {f['name']} ({f['size']} bytes)")
                        elif not f["head"].startswith("1a45dfa3"):
                            bad.append(f"WebM file's magic is {f['head']}")
                        if f.get("webmError") or not f.get("webmB64"):
                            bad.append(f"WebM read: {f.get('webmError') or 'no bytes'}")
                        else:
                            w = analyze_webm(t.cdp, f["webmB64"])
                            if w.get("error"):
                                bad.append(f"WebM decode: {w['error']}")
                            else:
                                if not SECONDS[0] < w.get("seconds", 0) < SECONDS[1]:
                                    bad.append(f"the WebM lasts {w.get('seconds')} s, not the 3 s chosen")
                                notes.append(f"WebM {w.get('seconds', 0):.1f} s, {w.get('vw')}x{w.get('vh')}, first-frame max {w.get('samples', [{}])[0].get('mx')}, "
                                             f"moving pairs {w.get('changed')}")
                                if (w.get("samples") or [{}])[0].get("mx", 0) < 128:
                                    bad.append(f"WebM first frame is blank: max channel {w.get('samples', [{}])[0].get('mx')}")
                                if w.get("changed", 0) < webm_min_changed:
                                    bad.append(f"WebM frames are too static (need {webm_min_changed} moving pairs): {w.get('changed')}")
                    press_run_bar(t, "Pause", bad)
                    t.call("settle")
                    press_run_bar(t, "Reset", bad)
                    t.call("settle")
                bad += t.problems()
            except Hung as e:
                bad.append(f"the page stopped answering ({e})")
                t.reopen(href)
            rep.check(f"{href}: recordings, {what}", bad, "; ".join(notes))
    finally:
        t.cdp.send("Emulation.clearDeviceMetricsOverride", {}, session=t.s)
        t.call("settle", 4)


# --- files: what a saved file says beside what the page shows ---------------------------------------------

#: A choice a file depends on, which it must name in every row: the page, its view, the control, its new value, the
#: file and the column. A sample, one of each kind of control: `controls` sets every option, and saves nothing.
CHOICES: tuple[tuple[str, str, str, str, str, str, str], ...] = (
    ("/vpn", "", "Lane", "wireguard", "vpn-packet", "lane", "wireguard"),
    ("/vpn", "", "A listener on the wire knows", "wg0", "vpn-packet", "listener_knows", "wg0"),
    ("/", "Key rotation record", "A listener kept every packet and later learns", "both", "ike-messages", "listener_learns", "ECP-256 + ML-KEM-768"),
    ("/protocol-lab", "", "Rule for many demands", "widest", "protocol-lab-demands", "rule", "widest"),
    ("/protocol-lab", "", "Network for many demands", "tokyo-2010", "protocol-lab-demands", "network", "tokyo-2010"),
    ("/tls", "", "Group", "SecP256r1MLKEM768", "tls", "group", "SecP256r1MLKEM768"),
    ("/qkd-protocols", "Compare DV and CV", "Fibre loss, the same for every curve (dB/km)", "0.25", "qkd-protocols-compare", "fibre_loss_db_per_km", "0.25"),
    ("/qkd-protocols", "Discrete variable (DV)", "Which experiment", "campus", "qkd-field-experiment-campus", "experiment", "campus"),
)
#: The text of the page, a table's cells as they are drawn, and a figure's stage, for comparing with a file.
MAIN_SAYS_JS = "(document.querySelector('main') || {}).innerText || ''"
CELLS_JS = """((first) => { for (const tab of document.querySelectorAll('main table')) { if (!tab.getClientRects().length) continue;
  const rows = [...tab.rows].map((r) => [...r.cells].map((c) => c.innerText.trim()));
  if (rows.length && first.every((h) => rows[0].includes(h))) return rows; } return []; })(__HEAD__)"""
EVE_JS = "((document.querySelector('#bb84-run-svg [data-stage=\"fibre\"]') || {}).textContent || '')"
RUN_LINE_JS = "((document.querySelector('[data-run-line]') || {}).textContent || '')"
FILES_S = 12


def until(t: Tabs, js: str, ok, timeout_s: float = FILES_S):
    """The value of `js` once `ok` holds of it, or the last one read."""
    deadline = time.monotonic() + timeout_s
    v = t.js(js)
    while not ok(v) and time.monotonic() < deadline:
        time.sleep(0.1)
        v = t.js(js)
    return v


def control(t: Tabs, kind: str, label: str) -> dict | None:
    return next((c for c in t.call("controls") if c["kind"] == kind and c["label"].startswith(label)), None)


def use(t: Tabs, kind: str, label: str, bad: list[str], value: str | None = None) -> bool:
    """Press a button or a checkbox, choose a select's option or type a number, and let the page take it."""
    c = control(t, kind, label)
    if c is None:
        bad.append(f"no {kind} labelled {label!r}")
        return False
    done = t.call("press", c["key"]) if value is None else t.call("choose" if kind == "select" else "type", c["key"], value)
    if done != "ok":
        bad.append(f"{kind} {label!r}: {done}")
    t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
    return done == "ok"


def saved(t: Tabs, label: str, bad: list[str], only: int | None = None) -> dict[str, dict]:
    """Press the buttons named `label` (the page's own is the first; a section can have one too): each file by its stem."""
    out: dict[str, dict] = {}
    t.call("takeDownloads")
    for c in [c for c in t.call("controls") if c["kind"] == "button" and c["text"] == label][:only]:
        t.call("press", c["key"])
        deadline = time.monotonic() + 20
        while t.call("downloads") == 0 and time.monotonic() < deadline and not refused(t):
            time.sleep(0.05)
        out.update({STEM.sub("", f["name"]): f for f in t.call("takeDownloads")})
        bad += [f"{label}: the toolbar reads {a!r}" for a in refused(t)]
    return out


def refused(t: Tabs) -> list[str]:
    return [a for a in t.call("alerts") if a.startswith(t.lit["exportFailed"].rstrip())]


def rows_of(files: dict[str, dict], stem: str, bad: list[str]) -> list[dict[str, str]]:
    if stem not in files:
        bad.append(f"no CSV named {stem}: {sorted(files)}")
        return []
    return list(csv.DictReader(io.StringIO(files[stem]["text"])))


def json_of(files: dict[str, dict], stem: str, bad: list[str]) -> dict:
    if stem not in files:
        bad.append(f"no JSON named {stem}: {sorted(files)}")
        return {}
    return json.loads(files[stem]["text"])


def files_bb84(t: Tabs, bad: list[str]) -> str:
    """Three rounds without Eve, then her box ticked: the file must say what the figure says of the rounds it holds."""
    t.go("/bb84")
    for _ in range(3):
        before = t.js(RUN_LINE_JS)
        use(t, "button", "Step", bad)
        until(t, RUN_LINE_JS, lambda v, b=before: v != b)
    use(t, "checkbox", "Enable Eve", bad)
    shown = t.js(EVE_JS)
    rows = rows_of(saved(t, "CSV", bad), "bb84", bad)
    j = json_of(saved(t, "JSON", bad), "bb84", bad)
    if "no eavesdropper" not in shown:
        bad.append(f"the figure does not say that the round had none: {shown!r}")
    if [r.get("eve_intercept_probability") for r in rows] != ["0"] * 3 or j.get("eve_history") != [0, 0, 0]:
        bad.append(f"three rounds without Eve, saved with {[r.get('eve_intercept_probability') for r in rows]} and {j.get('eve_history', j.get('eve'))}")
    if not isinstance((j.get("channel") or {}).get("linkLengthKm"), (int, float)) or "channel_from" not in j:
        bad.append("the JSON does not have the channel the rounds were run over")
    use(t, "button", "Step", bad)
    shown = until(t, EVE_JS, lambda v: "Eve on" in v)
    last = [r.get("eve_intercept_probability") for r in rows_of(saved(t, "CSV", bad), "bb84", bad)]
    if "Eve on 1.00" not in shown or last != ["0", "0", "0", "1"]:
        bad.append(f"after a round with Eve the figure says {shown!r} and the file {last}")
    return f"Eve in the four rounds: {last}"


def files_rotation(t: Tabs, bad: list[str]) -> str:
    """One rotation of the running stack, answered here with times of its own: one time a step, as the table has it."""
    ids = [s["id"] for s in json.loads((SRC / "lib/rotation/rotationSteps.json").read_text(encoding="utf-8"))["ipsec"]]
    t.call("answer", "/api/vpn/last-rotation", 200, {"lane": "ipsec", "at_ms": 1_798_513_231_000, "error": None,
                                                    "steps": {s: {"ms": round(1.25 * i, 2)} for i, s in enumerate(ids)}})
    t.go("/")
    bad += choose_view(t, "Key rotation record")
    use(t, "checkbox", "the running stack's latest rotation", bad)
    cells = until(t, CELLS_JS.replace("__HEAD__", '["Step", "Who", "Time"]'), bool)
    rows = rows_of(saved(t, "CSV", bad), "key-rotation-ipsec-latest", bad)
    if rows and [c for c in rows[0] if re.search("median|p05|p95", c)]:
        bad.append(f"one rotation is saved under {[c for c in rows[0] if re.search('median|p05|p95', c)]}")
    if any(r.get("rotation_at") != "2026-12-29T03:00:31.000Z" for r in rows):
        bad.append("the CSV does not say when the rotation was")
    drawn = [number(re.sub(r"[^\d.]", "", r[3])) for r in cells[1:]]
    if [number(r.get("ms")) is not None and abs(number(r["ms"]) - d) <= 0.051 for r, d in zip(rows, drawn)] != [True] * len(ids):
        bad.append(f"the times saved are not the table's: {[r.get('ms') for r in rows][:4]} beside {drawn[:4]}")
    use(t, "checkbox", "the running stack's latest rotation", bad)
    return f"{len(rows)} steps, each time as in the table"


def files_experiment(t: Tabs, bad: list[str]) -> str:
    """/cv-qkd's experiment computes its spectra: the file must say so, and which draw it is."""
    t.go("/cv-qkd")
    bad += choose_view(t, "Key rate and reported results")
    draws = []
    for again in (False, True):
        if again:
            use(t, "button", "New symbols", bad)
        j = json_of(saved(t, "JSON", bad), "cv-experiment", bad)
        rows = rows_of(saved(t, "CSV", bad), "cv-experiment", bad)
        if "computed" not in str(j.get("simulation")) or "source" in j:
            bad.append(f"the JSON names {j.get('source')!r} as its source and does not say that it is computed")
        draws.append(({r.get("seed") for r in rows}, [r["awg_dB"] for r in rows[:50]]))
    if [d[0] for d in draws] != [{"1"}, {"2"}] or draws[0][1] == draws[1][1]:
        bad.append(f"two draws are saved with the seeds {[d[0] for d in draws]}")
    return "two draws, seeds 1 and 2"


def files_physics(t: Tabs, bad: list[str]) -> str:
    """The parameters are the bundle's while no backend answers, the stack's once one has, and still the stack's when it stops."""
    path, seen = "/api/sim/params/editable", []
    t.call("answer", path, 503, {"detail": "no backend"})
    t.go("/physics")
    rows: list[dict[str, str]] = []
    for says, stack, lost in (("compiled into this bundle", False, True), (None, True, False), ("the last ones the running stack answered", True, True)):
        if says is None:
            value = lambda r: r["effective"] == "true" if r["type"] == "bool" else number(r["effective"])
            t.call("answer", path, 200, {"fields": [{"path": r["path"], "type": r["type"], "value": value(r), "overridden": False} for r in rows]})
        elif stack:
            t.call("answer", path, 503, {"detail": "no backend"})
        text = until(t, MAIN_SAYS_JS, lambda v, s=says: "Backend selector" in v and (s in " ".join(v.split()) if s else "Not observed" not in v))
        j = json_of(saved(t, "JSON", bad), "physics-params", bad)
        rows = rows_of(saved(t, "CSV", bad), "physics-params", bad)
        for what, frm in (("JSON", j.get("parameters_from")), ("CSV", rows[0].get("parameters_from") if rows else None)):
            if frm is None or frm.startswith("the running stack") != stack:
                bad.append(f"the page says {says or 'nothing is amiss'!r} and the {what} that the parameters are from {frm!r}")
        if j.get("request_failed") is not lost or (says or "Backend selector") not in " ".join(text.split()):
            bad.append(f"at {says!r} the JSON has request_failed {j.get('request_failed')!r}")
        seen.append(str(j.get("parameters_from")))
    return "; ".join(seen)


def files_pqc(t: Tabs, bad: list[str]) -> str:
    """liboqs's round-trip refused: the log must give the reason on screen, not that there is no backend."""
    t.call("answer", "/api/pqc/algorithms", 200, {})
    t.call("answer", "/api/pqc/roundtrip", 429, {"detail": "too many requests"})
    t.go("/pqc")
    use(t, "button", "Run round-trips", bad)
    text = until(t, MAIN_SAYS_JS, lambda v: "was refused" in v)
    log = next(iter(saved(t, "Logs", bad).values()), {}).get("text", "")
    line = next((x for x in log.splitlines() if x.startswith("INTEROP")), "")
    if "HTTP 429" not in text or "HTTP 429" not in line or "needs the backend" in line:
        bad.append(f"the page says why, the log says {line!r}")
    if "HTTP 429" not in str(json_of(saved(t, "JSON", bad), "pqc-validator", bad).get("server_refused")):
        bad.append("the JSON does not say that the round-trip was refused")
    return line


def files_levels(t: Tabs, bad: list[str]) -> str:
    """/protocol-lab's second tab: a picture on every network, one without a choice of routes too, and the tab's own numbers."""
    t.go("/protocol-lab")
    bad += choose_view(t, "Routing on levels (this project's model)")
    nets = (control(t, "select", "Published network") or {"options": []})["options"]
    for net in nets:
        use(t, "select", "Published network", bad, net)
        got = saved(t, "PNG", bad, only=1)
        if list(got) != ["protocol-lab-levels"]:
            bad.append(f"{net}: the picture is {sorted(got) or 'not made'}")
    use(t, "select", "Published network", bad, "tokyo-2010")
    shown = t.js("[...document.querySelectorAll('#protocol-lab-panel-levels tr[data-row]')].map((r) => r.cells[2].innerText.split(' (')[0].replace(/,/g, ''))")
    rows = rows_of(saved(t, "CSV", bad), "protocol-lab-levels", bad)
    if not shown or [r.get("routes_differ") for r in rows] != shown:
        bad.append(f"the table says {shown}, the file {[r.get('routes_differ') for r in rows]}")
    j = json_of(saved(t, "JSON", bad), "protocol-lab-levels", bad)
    if [str(c.get("routes_differ")) for c in j.get("comparisons", [])] != shown:
        bad.append("the JSON does not have the table's comparisons")
    return f"{len(nets)} networks; routes that differ {shown}"


def files_outage(t: Tabs, bad: list[str]) -> str:
    """A backend that answered and stopped: the page says that what it shows is old, and so must the file."""
    matrix = [{"algo": "ML-KEM-768", "family": "KEM", "enabled": True, "ok": True, "pk_len": 1184, "ct_len": 1088, "ss_len": 32}]
    alice = {"rounds_total": 1, "rounds_accepted": 1, "rounds_aborted": 0, "last_round_ms": 5, "last_qber": 0.01}
    for href, view, path, answer, there, stem in (
            ("/", "Status", "/api/stack", [{"name": "planted-row", "status": "running"}], "planted-row", "overview"),
            ("/", "KME rounds", "/api/stats", {"alice": alice, "bob": {}}, "Counters for", "kme-rounds"),
            ("/verify", "", "/api/pqc/agility", {"matrix": matrix, "summary": {"total": 1, "passed": 1, "all_pass": True}}, "ML-KEM-768", "verification")):
        t.go(QUIET)
        t.call("answer", path, 200, answer)
        t.go(href)
        if view:
            bad += choose_view(t, view)
        until(t, MAIN_SAYS_JS, lambda v, s=there: s in v)
        if stem == "verification":
            use(t, "button", "Cross-check against @noble", bad)
            until(t, MAIN_SAYS_JS, lambda v: "Round-trip passes in BOTH" in v, 60)
        else:
            time.sleep(1.2)  # one more poll: both ask every 1 to 3 s
        fresh = json_of(saved(t, "JSON", bad), stem, bad)
        t.call("answer", path, 503, {"detail": "stopped"})
        if stem == "verification":
            use(t, "button", "Re-run all checks", bad)
        text = until(t, MAIN_SAYS_JS, lambda v: re.search(r"Not observed.*failed: |The last request for the matrix failed", v))
        stale = json_of(saved(t, "JSON", bad), stem, bad)
        said = stale.get("request_failed") or (stale.get("requests_failed") or {}).get("agility")
        when = fresh.get("observed_at")
        when = when.get("agility") if isinstance(when, dict) else when
        if not re.search(r"Not observed.*failed: |The last request for the matrix failed", text):
            bad.append(f"{href} {view}: the page does not say that the request failed")
        if not said or fresh.get("request_failed") or not isinstance(when, (int, float)):
            bad.append(f"{stem}: the file of an outage says {said!r}, and that it was read at {when!r}")
        if stem == "verification" and [c.get("algo") for c in (stale.get("browser_cross_check") or {}).get("compared", [])] != ["ML-KEM-768"]:
            bad.append("verification: the comparison with @noble on the page is not in the JSON")
    return "Status, KME rounds and /verify"


def files_recording(t: Tabs, bad: list[str]) -> str:
    """A GIF started on one of /cv-qkd's tabs, whose figure another tab takes away: nothing is saved, and the toolbar says so."""
    t.go("/cv-qkd")
    pick_select(t, "Animation duration", "3", bad, "the toolbar")
    gif = control(t, "button", "GIF")
    t.call("takeDownloads")
    t.call("press", gif["key"] if gif else "")
    time.sleep(0.8)
    bad += choose_view(t, "Single-direction CV-QKD x 2 links (opposite directions)")
    time.sleep(6)
    made = t.call("takeDownloads")
    said = "nothing saved: the figure being recorded was closed" in t.js(MAIN_SAYS_JS)
    if made or not said:
        bad.append(f"{[f['name'] for f in made] or 'no file'}; the toolbar says that nothing was saved: {said}")
    return "no file, and the toolbar says so"


def files_merkle(t: Tabs, bad: list[str]) -> str:
    """/ca's Merkle tree certificate, broken: the check that fails on the page fails in the file."""
    label = plab.literal(SRC / "lib/pki/mtcScenario.ts", r'export const MTC_TAMPERS = \[\n  \{ id: "\w+", label: "([^"]+)"')
    t.go("/ca")
    bad += choose_view(t, "Merkle trees")
    use(t, "button", label, bad)
    fails = [r for r in t.js(CELLS_JS.replace("__HEAD__", '["Step", "Result", "Detail"]')) if r[1:2] == ["fails"]]
    rows = rows_of(saved(t, "CSV", bad), "ca", bad)
    mine = [(r["name"], r["detail"]) for r in rows if r["tab"] == "Merkle trees" and r["ok"] == "false"]
    if not fails or [(f[0], " ".join(f[2].split())) for f in fails] != [(n, " ".join(d.split())) for n, d in mine]:
        bad.append(f"the page fails {[f[0] for f in fails]}, the file {[n for n, _ in mine]}")
    if not any(r["tab"] == "Key in a token" for r in rows):
        bad.append("the token's checks are not in the file")
    return f"{label!r}: {mine}"


def files_choices(t: Tabs, bad: list[str]) -> str:
    for href, view, label, value, stem, column, want in CHOICES:
        t.go(href)
        if view:
            bad += choose_view(t, view)
        use(t, "select" if control(t, "select", label) else "number", label, bad, value)
        got = {r.get(column) for r in rows_of(saved(t, "CSV", bad), stem, bad)}
        if got != {want}:
            bad.append(f"{href}: {label!r} is {value!r}, and {stem}'s rows have {column} {sorted(map(str, got))}")
    return f"{len(CHOICES)} choices, each named in every row"


CARD_JS = """((label) => { const c = [...document.querySelectorAll('main div')].find((d) => !d.children.length && d.textContent.trim() === label);
  return c && c.nextElementSibling ? c.nextElementSibling.textContent.trim() : null; })(__LABEL__)"""
RATE_CARD_JS = """(() => { const c = [...document.querySelectorAll('main div')].find((d) => !d.children.length && d.textContent.trim().startsWith('Animation-paced byte rate'));
  return c && c.nextElementSibling ? [c.textContent.trim(), c.nextElementSibling.textContent.trim()] : null; })()"""
#: The columns of /e2e's CSV after a run with nothing down, and what one cycle of 64 packets weighs: `PING {i} Alice->Bob over
#: Quantum-Secure VPN` is 41 octets for i < 10 and 42 after, with a tag of 16 and a nonce of 12 each.
E2E_COLUMNS = ("step,name,started_at,completed_at,ui_dwell_ms,nominal_dwell_ms,alice_pool,key_id,qkd_key_len,cv_counted_bits,psk_prefix,qkd_bytes,"
               "pqc_bytes,packets,bytes,animation_paced_mbps").split(",")
E2E_CYCLE_BYTES = 10 * (41 + 28) + 54 * (42 + 28)
#: Table 1 of arXiv:2604.05599 by the page's phases: packets and bytes. The fifth is the page's own record.
PAPER_PHASES = {1: (0, 0), 2: (2, 78), 3: (3, 398), 4: (4, 4772)}


def own_log(t: Tabs, stem: str, bad: list[str]) -> str:
    """The run's own log: made in the page, by a button that says so, and holding no line of a server's."""
    logs = control(t, "button", "Logs")
    if logs and "client-side" not in logs["title"]:
        bad.append(f"the Logs button says {logs['title']!r}")
    text = saved(t, "Logs", bad).get(stem, {}).get("text", "")
    if not text or re.search(r"HTTP/1\.\d|GET /", text):
        bad.append(f"no log of the run, or a server's: {text[:80]!r}")
    return text


def files_e2e(t: Tabs, bad: list[str]) -> str:
    """Two cycles of /e2e, a step at a time: the files hold these cycles, whole, with counts that come out again by hand."""
    t.go("/e2e")
    use(t, "button", "Reset", bad)
    for _ in range(9):
        use(t, "button", "Step", bad)
    j, log = json_of(saved(t, "JSON", bad), "e2e-architecture", bad), own_log(t, "e2e-architecture-log", bad)
    rows = rows_of(saved(t, "CSV", bad), "e2e-architecture", bad)
    want = {"completed_cycles": 2, "total_packets": 128, "total_bytes_encrypted": 2 * E2E_CYCLE_BYTES, "failure_is_fatal": False, "schema_version": 4}
    bad += [f"the JSON has {k} = {j.get(k)!r}, not {v!r}" for k, v in want.items() if j.get(k) != v]
    if "Hybrid" not in str(j.get("mode_label")):
        bad.append(f"mode_label is {j.get('mode_label')!r}")
    for label, value in (("Completed cycles", "2"), ("Packets encrypted", "128")):
        shown = t.js(CARD_JS.replace("__LABEL__", json.dumps(label)))
        if shown != value:
            bad.append(f"the card {label!r} reads {shown!r}, the file {value}")
    if not rows or list(rows[0]) != E2E_COLUMNS:
        bad.append(f"the columns are {list(rows[0]) if rows else None}")
    if [r["step"] for r in rows[:8]] != list("12341234"):
        bad.append(f"the steps are {[r['step'] for r in rows]}")
    for cycle in (rows[:4], rows[4:8]):
        if len(cycle) == 4 and not (re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", cycle[1]["key_id"]) and re.fullmatch(r"[0-9a-f]{16}", cycle[2]["psk_prefix"])
                                    and (cycle[3]["packets"], cycle[3]["bytes"]) == ("64", str(E2E_CYCLE_BYTES)) and cycle[1]["key_id"] in log and cycle[2]["psk_prefix"] in log):
            bad.append(f"a cycle without its key_ID, its PSK prefix or its {E2E_CYCLE_BYTES} bytes, in the CSV or the log: {cycle}")
    if any(re.search(r"\b[0-9a-f]{64}\b", x) for x in (json.dumps(j), json.dumps(rows), log)):
        bad.append("a file holds 32 bytes in hex, which could be a key")
    if t.js(CARD_JS.replace("__LABEL__", json.dumps("Bytes on the wire (ct + tag + nonce)"))) != str(j.get("total_bytes_encrypted")):
        bad.append(f"the card of the bytes does not read the file's {j.get('total_bytes_encrypted')}")
    # Cycles by hand have no pace. One that runs has: the card, the JSON and the newest row must give the same rate, each in its unit.
    card = t.js(RATE_CARD_JS)
    if card != ["Animation-paced byte rate (not reported)", "\u2014"] or j.get("rate_bps") is not None:
        bad.append(f"two cycles by hand have a rate: {card}, {j.get('rate_bps')}")
    use(t, "button", "Run", bad)
    until(t, RATE_CARD_JS, lambda v: v and "not reported" not in v[0], 20)
    use(t, "button", "Pause", bad)
    unit, shown = t.js(RATE_CARD_JS)
    rate = json_of(saved(t, "JSON", bad), "e2e-architecture", bad).get("rate_bps")
    paced = [float(r["animation_paced_mbps"]) * 1e6 for r in rows_of(saved(t, "CSV", bad), "e2e-architecture", bad) if r["animation_paced_mbps"]]
    scale = {"(bit/s)": 1, "(kbit/s)": 1e3, "(Mbit/s)": 1e6}.get(unit.split()[-1])
    if not (rate and paced and scale and abs(float(shown) * scale / rate - 1) < 0.01 and abs(paced[-1] / rate - 1) < 1e-6):
        bad.append(f"the card reads {shown} {unit}, the JSON {rate} bit/s and the newest row {paced[-1:]}")
    return f"2 cycles of {E2E_CYCLE_BYTES} bytes; {shown} {unit.split()[-1]} once it runs"


def files_paper(t: Tabs, bad: list[str]) -> str:
    """Two cycles of /paper-flow: the phases carry the paper's packets and bytes, in the JSON and in the log, and the payload is sealed."""
    t.go("/paper-flow")
    use(t, "button", "Reset", bad)
    for _ in range(12):
        use(t, "button", "Step", bad)
    j, log = json_of(saved(t, "JSON", bad), "paper-data-exchange", bad), own_log(t, "paper-data-exchange-log", bad)
    first = {h["phase"]: (h["packets"], h["bytes"]) for h in j.get("history", [])[:5]}
    if {k: first.get(k) for k in PAPER_PHASES} != PAPER_PHASES or sum(b for _, b in PAPER_PHASES.values()) != 5248:
        bad.append(f"the first cycle's phases have {first}")
    in_log = {int(a): (int(b), int(c)) for a, b, c in re.findall(r"phase (\d)  .*?pkts=(\d+) bytes=(\d+)", log)[:5]}
    if in_log != first:
        bad.append(f"the log has {in_log}, the JSON {first}")
    done = [h for h in j.get("history", []) if h.get("completed_at")]
    for key, field in (("packets_total", "packets"), ("bytes_total", "bytes")):
        if j.get(key) != sum(h[field] for h in done):
            bad.append(f"{key} is {j.get(key)}, the phases add up to {sum(h[field] for h in done)}")
    if (j.get("cycles_succeeded"), j.get("hop_count")) != (2, 4):
        bad.append(f"cycles_succeeded and hop_count are {j.get('cycles_succeeded')} and {j.get('hop_count')}")
    sealed = len(base64.b64decode(j.get("last_data_payload_b64") or ""))
    # The record on the wire is the nonce, the text and Poly1305's tag of 16; the payload shown leaves the nonce out.
    if sealed != first.get(5, (0, 0))[1] - 12 or sealed <= 16:
        bad.append(f"the payload has {sealed} bytes, and the fifth phase counts {first.get(5)}")
    return f"phases {first}, a payload of {sealed} bytes"


#: /physics: what each edit does to the derived values. Direction of the QBER, or None where nothing on the panel may move (rows 4.7.2, 4.8.13).
PHYSICS_MOVES = {"Link length (km)": ("50", 1), "Misalignment e_d": ("0.03", 1), "Dark count rate (Hz)": ("5000", 1),
                 "QBER abort threshold": ("0.08", None), "BB84 batch size": ("4096", None), "Eve intercept probability": ("0.4", None)}
PHYSICS_REFUSED = {"Link length (km)": "-50", "Detector efficiency η_d": "2", "EC efficiency f": "0.9"}


def files_physics_edits(t: Tabs, bad: list[str]) -> str:
    """/physics with typed values, read back from its JSON: nonsense is refused, the channel's values move the QBER, and the others move nothing."""
    def now() -> tuple[dict, dict]:
        j = json_of(saved(t, "JSON", bad), "physics-params", bad)
        return j.get("parameters", {}), j.get("derived", {})
    t.go("/physics")
    first, derived = now()
    for label, value in PHYSICS_REFUSED.items():
        use(t, "number", label, bad, value)
        after, moved = now()
        if (after, moved) != (first, derived):
            bad.append(f"{label} took {value}: {[(k, after[k]) for k in after if after[k] != first.get(k)]}")
    for label, (value, way) in PHYSICS_MOVES.items():
        old = (control(t, "number", label) or {"value": ""})["value"]
        use(t, "number", label, bad, value)
        after, moved = now()
        if after == first:
            bad.append(f"{label} did not take {value}")
        elif way is None and moved != derived:
            bad.append(f"{label} moved the panel: {[k for k in moved if moved[k] != derived.get(k)]}")
        elif way and not (moved["qber"] > derived["qber"] and moved["finite_key_skr_bps"] < derived["finite_key_skr_bps"]):
            bad.append(f"{label} at {value}: QBER {derived['qber']:.4g} to {moved['qber']:.4g}, finite key {derived['finite_key_skr_bps']:.4g} to {moved['finite_key_skr_bps']:.4g}")
        use(t, "number", label, bad, str(old))
        if now() != (first, derived):
            bad.append(f"{label} set back to {old} does not give the first values again")
    return f"{len(PHYSICS_REFUSED)} values refused, {len(PHYSICS_MOVES)} taken"


FILE_CASES = {"/physics: typed values": files_physics_edits, "/e2e: two cycles": files_e2e, "/paper-flow: two cycles": files_paper, "/bb84: Eve of each round": files_bb84, "/?tab=rotation: one rotation": files_rotation, "/cv-qkd: the experiment": files_experiment,
              "/physics: whose parameters": files_physics, "/pqc: a refused check": files_pqc, "/protocol-lab: the levels tab": files_levels,
              "after an outage": files_outage, "/cv-qkd: a closed recording": files_recording, "/ca: a refused certificate": files_merkle,
              "choices named in the rows": files_choices}


def check_files(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    """Each case uses a page as a reader does, saves, and compares the file's text with the page's. The backend's answers
    are given in the page (`answer`), so the check is the same with and without one (row 4.5.17)."""
    if len(menu) < len(page_kinds()):
        print("files: skipped, --tabs leaves pages out of the menu")
        return
    print("files: what a saved file says beside what the page shows")
    for name, case in FILE_CASES.items():
        bad: list[str] = []
        note = ""
        t.problems()
        try:
            note = case(t, bad)
            bad += t.problems()
        except Hung as e:
            bad.append(f"the page stopped answering ({e})")
            t.reopen("/")
        t.call("unanswer")
        t.go(QUIET)
        rep.check(f"files, {name}", bad, "" if bad else note)


# --- bars: Run, Pause, Resume, Step, Abort, Reset and the injected failures (4.4.1 to 4.4.19, 4.4b.1 to 4.4b.6) -----------

#: The two simulators with a run bar and failures to inject: the card that counts, and what each failure's banner must hold.
#: On /e2e the words are the simulator's verdict for each mode (src/lib/sim/e2eSim.ts); the other page's run ends its cycle.
BAR_CARDS = {"/e2e": "Completed cycles", "/paper-flow": "Sim cycles started (accepted)"}
E2E_VERDICTS = {
    ("A", "qkd"): "fatal in mode A", ("A", "pqc"): "never used this layer", ("A", "data"): "AEAD has no fallback",
    ("B", "qkd"): "never used this layer", ("B", "pqc"): "fatal in mode B", ("B", "data"): "AEAD has no fallback",
    ("C", "qkd"): "fatal: QkdAndPqcRequired", ("C", "pqc"): "fatal: QkdAndPqcRequired", ("C", "data"): "AEAD has no fallback",
}
#: /paper-flow: how many stages the cascade has below each layer (VERIFICATION_CHECKLIST.md, row 4.4b.3).
CASCADES = {"qkd": 9, "arnika": 8, "wireguard": 7, "rosenpass": 5, "data": 3}
BAR_JS = """((label) => { const main = document.querySelector('main'); const text = main.innerText;
  const card = [...main.querySelectorAll('div')].find((d) => !d.children.length && d.textContent.trim() === label);
  return { status: (/status:\\s*(\\w+)/.exec(text) || [])[1] || '', count: parseInt((card && card.nextElementSibling || {}).textContent, 10),
           off: [...main.querySelectorAll('button')].filter((b) => b.disabled).map((b) => b.textContent.replace(/^[^A-Za-z]+/, '').trim()),
           marked: [...main.querySelectorAll('button')].map((b) => b.textContent.trim()).filter((x) => x.startsWith('\u25cf')).map((x) => x.slice(1).trim()),
           text }; })(__CARD__)"""
#: Which of the bar's buttons are off in each state.
BAR_OFF = {"idle": {"Pause", "Resume"}, "running": {"Run", "Resume", "Step"}, "paused": {"Pause"}}
BAR_BUTTONS = ("Run", "Pause", "Resume", "Step", "Abort", "Reset")
#: How long a count must stand still, and how long one may take to move: a cycle is paced at two to four seconds.
STILL_S, MOVES_S = 4.5, 15


def bar_of(t: Tabs, href: str, rep: plab.Report) -> None:
    look = BAR_JS.replace("__CARD__", json.dumps(BAR_CARDS[href]))
    bad: list[str] = []

    def press(name: str) -> None:
        b = next((c for c in t.call("controls") if c["kind"] == "button" and re.sub(r"^[^A-Za-z]+", "", c["text"]).strip() == name
                  and not c["title"].startswith((REPLAY_STEP_TITLE, REPLAY_RESET_TITLE))), None)
        done = t.call("press", b["key"]) if b else "absent"
        if done != "ok":
            bad.append(f"{name}: {done}")
        time.sleep(0.15)

    def state(want: str, when: str, extra: frozenset[str] = frozenset()) -> dict:
        now = until(t, look, lambda v: v["status"] == want, 3)
        if now["status"] != want:
            bad.append(f"{when}: the status is {now['status']!r}, not {want!r}")
        off, wanted = set(now["off"]) & set(BAR_BUTTONS), BAR_OFF[want] | extra
        if off != wanted:
            bad.append(f"{when}: off are {sorted(off)}, not {sorted(wanted)}")
        # A run has one timer, and only a run going on has it: a stopped one that kept its timer would wake the page for
        # nothing, and the next Run would find it and not start its steps anew.
        ticking = t.call("live")["intervals"] - rest
        if ticking != (want == "running"):
            bad.append(f"{when}: {ticking} timers of the run's are set")
        return now

    def injected(layer: str | None, when: str) -> None:
        now = t.js(look)
        if now["marked"] != ([layer] if layer else []) or ("clear" in now["off"]) != (layer is None):
            bad.append(f"{when}: marked are {now['marked']}, and clear is {'off' if 'clear' in now['off'] else 'on'}")

    def stands(when: str) -> int:
        a = t.js(look)["count"]
        time.sleep(STILL_S)
        b = t.js(look)["count"]
        if a != b:
            bad.append(f"{when}: the count went from {a} to {b}")
        return b

    def climbs(above: int, when: str) -> int:
        n = until(t, look, lambda v: v["count"] > above, MOVES_S)["count"]
        if not n > above:
            bad.append(f"{when}: the count stayed at {n} for {MOVES_S} s")
        return n

    idle = frozenset({"Abort"}) if href == "/e2e" else frozenset()
    t.go(href)
    rest = t.call("live")["intervals"]
    state("idle", "before Run", idle)
    press("Run")
    state("running", "after Run")
    climbs(1, "running")
    press("Pause")
    state("paused", "after Pause")
    n = stands("paused")
    for _ in range(6):
        press("Step")
        time.sleep(0.35)
    state("paused", "after six Steps")
    if not t.js(look)["count"] > n:
        bad.append(f"six Steps completed no cycle: {n}")
    n = stands("stepped, then left alone")
    press("Resume")
    state("running", "after Resume")
    n = climbs(n, "resumed")
    if href == "/e2e":
        press("Abort")
        kept = state("idle", "after Abort", idle)["count"]
        if kept < n:
            bad.append(f"Abort lowered the count from {n} to {kept}")
        press("Run")
        state("running", "Run after Abort")
    press("Reset")
    if (left := state("idle", "after Reset", idle)["count"]) != 0:
        bad.append(f"Reset left the count at {left}")
    press("Run")
    climbs(0, "Run after Reset")
    press("Reset")
    rep.check(f"{href}: its run bar", bad + t.problems(), "Run, Pause, Step, Resume and Reset do what they say")

    bad = []
    injected(None, "before any failure")
    if href == "/e2e":
        for mode in "ABC":
            for layer in ("qkd", "pqc", "data"):
                want = E2E_VERDICTS[mode, layer]
                press("Reset")
                use(t, "button", f"{mode} · ", bad)
                press("Run")
                climbs(0, f"mode {mode}")
                press(layer)
                lives = "never used" in want
                now = until(t, look, lambda v, w=want, on=lives: w in v["text"] and (on or v["status"] == "paused"), MOVES_S)
                if want not in now["text"]:
                    bad.append(f"mode {mode}, {layer} down: the page does not say {want!r}")
                if lives:
                    climbs(now["count"], f"mode {mode} without {layer}, which it never used")
                elif now["status"] != "paused":
                    bad.append(f"mode {mode}, {layer} down: the run is {now['status']}, not paused")
                injected(layer, f"mode {mode}, {layer} down")
                press("clear")
                injected(None, f"mode {mode}, {layer} cleared")
                if "layer down" in t.js(look)["text"]:
                    bad.append(f"mode {mode}, {layer}: clear left the banner")
        rep.check(f"{href}: a layer down, in each mode", bad + t.problems(), "9 cases")
        return
    for layer, stages in CASCADES.items():
        press("Reset")
        press(layer)
        now = t.js(look)["text"]
        if f"{layer} failure — {stages}-stage cascade" not in now or "(armed; press Run)" not in now:
            bad.append(f"{layer} before Run: the figure does not say its {stages} stages, or that Run is needed")
        press("Run")
        time.sleep(0.4)
        if "(armed; press Run)" in t.js(look)["text"]:
            bad.append(f"{layer}: still armed while it runs")
        injected(layer, f"{layer} down")
        press("clear")
        injected(None, f"{layer} cleared")
        now = t.js(look)["text"]
        if "-stage cascade" in now or "No layer failure injected" not in now:
            bad.append(f"{layer}: clear left the banner or the timeline")
    rep.check(f"{href}: each layer's cascade", bad + t.problems(), "5 layers")


def check_bars(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    print("bars: the run bar and the injected failures of the two simulators that have both")
    for href in BAR_CARDS:
        if href in menu:
            try:
                bar_of(t, href, rep)
            except Hung as e:
                rep.check(f"{href}: its run bar", [f"the page stopped answering ({e})"])
                t.reopen(href)


# --- opening: what a page shows before anything is pressed (4.3.31) ------------------------------

#: Tab -> the words it shows when it opens, how many checks of its own must read "passes" (and none "fails"), and what is drawn.
OPENS = {
    "/e2e": (("4-step Data Exchange", "status: idle"), 0, "svg[role=img]"),
    "/paper-flow": (("status: idle", "No layer failure injected"), 0, "svg[role=img]"),
    "/bb84": (("Simulation, not measurement.", "No round yet: press Run or Step.", "QBER"), 0, ".js-plotly-plot"),
    "/?tab=keys": (("Hybrid Key Derivation Flow",), 0, ".js-plotly-plot"),
    "/physics": (("Longest fibre with a key", "Link length"), 0, "input[type=number]"),
    "/pqc": (("FIPS 203 (ML-KEM)", "round-trips in your browser", "Run round-trips"), 0, "select"),
    "/protocol-lab": (("Simulation.", "Route: TREL > CAPE", "status: idle"), 0, "#protocol-lab-topology-svg"),
    "/qkd-protocols": (("Model, not measurement.", "Press Run or Step to send a round."), 0, ".js-plotly-plot"),
    "/pki": (("Simulation, not the running stack.",), 20, "svg[role=img]"),
    "/tls": (("Simulation, not the running stack.", "X25519MLKEM768", "both schedules agree"), 3, "svg[role=img]"),
    "/ca": (("Simulation, not the running stack.", "Issuing CA"), 40, "svg[role=img]"),
    "/pgp": (("Simulation, not the running stack.", "no secret key is shown", "both halves pass"), 6, "svg[role=img]"),
    "/dnssec": (("Model, not a resolver.", "Signed, and found secure"), 3, "svg[role=img]"),
    "/interop": (("The comparisons", "Both ways"), 0, "tbody tr:nth-child(60)"),
    "/cv-qkd": (("Simulation, not measurement.", "No block yet: press Run or Step."), 0, "svg[role=img]"),
}
OPENING_JS = """((want) => { const main = document.querySelector('main') || document.body, text = main.innerText;
  const cells = [...main.querySelectorAll('td')].map((c) => c.innerText.trim());
  const named = (x) => x.getAttribute('aria-label') || x.getAttribute('aria-labelledby') || (x.labels && x.labels.length) || x.type === 'hidden';
  return { lang: document.documentElement.lang, foreign: (text.match(/[\\u3040-\\u30ff\\u3400-\\u9fff]+/g) || []).slice(0, 3),
           unnamed: [...main.querySelectorAll('input,select,textarea')].filter((x) => !named(x)).map((x) => x.outerHTML.slice(0, 90)),
           missing: want.words.filter((w) => !text.includes(w)), drawn: want.drawn ? main.querySelectorAll(want.drawn).length : 1,
           passes: cells.filter((c) => /^passes\\b/.test(c)).length, fails: cells.filter((c) => /^fails(?!, as it must)/.test(c)).slice(0, 3) }; })(__WANT__)"""
OPENS_S = 15


def page_table() -> dict[str, tuple[list[str], list[str]]]:
    """Address -> the GETs docs/deployment-economics.md says a page sends as it opens, and those it sends "only" in some case."""
    text = (ROOT / "docs/deployment-economics.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| `(/[^`]*)` \| (.+?) \| (?:\*\*|Degrades)", text, re.M)
    gets = functools.partial(re.findall, r"`GET (/api/[^`?<]+)")
    return {href: (gets(";".join(c for c in calls.split(";") if "only" not in c)), gets(";".join(c for c in calls.split(";") if "only" in c)))
            for href, calls in rows}


def check_requests(t: Tabs, rep: plab.Report) -> None:
    """Every row of the page table asks for what it says, and for nothing else."""
    table = page_table()
    bad = [f"no row for {h}" for h in [*csp_smoke.routes(SRC / "App.tsx"), *csp_smoke.tabs(SRC / "App.tsx")] if h not in table]
    named = lambda a, ws: any(a == w or (w.endswith("/") and a.startswith(w)) for w in ws)  # noqa: E731  "/api/logs/<name>"
    # A document keeps the configuration once it has it (`useConfig.ts`): where a server answers, only the first page to need it asks.
    config, had_config = "/api/config", False
    answers = t.js("fetch('/api/config').then((r) => r.ok, () => false)")
    t.load(QUIET)
    for href, (always, sometimes) in table.items():
        path, _, query = href.partition("?")
        t.go(QUIET)
        had_config |= config in t.call("takeAsked")
        always = [w for w in always if w != config or not (answers and had_config)]
        t.go(path)
        if query:
            if path == "/":
                t.call("takeAsked")  # Status, which a bare / opens first, has its own row
            bad += choose_view(t, next(n for n, q in VIEWS[path] if q == f"?{query}"))
        asked: set[str] = set()
        missing, end = always, time.monotonic() + OPENS_S
        while missing and time.monotonic() < end:
            time.sleep(0.1)
            asked |= set(t.call("takeAsked"))
            missing = [w for w in always if not any(named(a, [w]) for a in asked)]
        time.sleep(ASKS_S / 4)  # a request the table does not name would come with the others
        asked |= set(t.call("takeAsked"))
        had_config |= config in asked
        bad += [f"{href} did not ask for {w}" for w in missing]
        # The configuration is every page's (see `check_asks`).
        bad += [f"{href} asked for {a}, which its row does not name" for a in sorted(asked)
                if a.startswith("/api/") and a != "/api/config" and not named(a, always + sometimes)]
    rep.check("the page table of docs/deployment-economics.md", bad + t.problems(),
              f"{len(table)} rows, {sum(len(a) for a, _ in table.values())} requests as the pages open")


def check_opening(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    print("opening: what each tab shows before anything is pressed, its language and the names of its controls")
    for href in [h for h in OPENS if h.split("?")[0] in menu] + [h for h in menu if h not in OPENS]:
        words, least, drawn = OPENS.get(href, ((), 0, ""))
        look = OPENING_JS.replace("__WANT__", json.dumps({"words": words, "drawn": drawn}))
        bad: list[str] = []
        try:
            path, _, query = href.partition("?")
            t.go(path)
            if query:
                bad += choose_view(t, next(n for n, q in VIEWS[path] if q == f"?{query}"))
            now = until(t, look, lambda v, n=least: v and not v["missing"] and v["drawn"] and v["passes"] >= n, OPENS_S)
            bad += [f"it does not say {w!r}" for w in now["missing"]]
            if not now["drawn"]:
                bad.append(f"nothing is drawn: {drawn}")
            if now["passes"] < least:
                bad.append(f"{now['passes']} of its checks pass, not {least}")
            bad += [f"a check fails: {f[:80]}" for f in now["fails"]]
            views = 0
            for name in [""] if query else each_view(t, href, bad):
                views += 1
                seen = t.js(look)
                where = f" [{name}]" if name else ""
                if seen["lang"] != "en":
                    bad.append(f"the document's language is {seen['lang']!r}")
                bad += [f"{w!r} is not English{where}" for w in seen["foreign"]] + [f"a control without a name{where}: {c}" for c in seen["unnamed"]]
            rep.check(f"{href}: as it opens", bad + t.problems(), f"{len(words)} statements, {now['passes']} checks, {views} views")
        except Hung as e:
            rep.check(f"{href}: as it opens", [f"the page stopped answering ({e})"])
            t.reopen(path)
    if set(menu) == set(csp_smoke.routes(SRC / "App.tsx")):
        check_requests(t, rep)


# --- values: what a page prints when a choice or an input changes (4.4c.8 to 4.4c.16, 4.4e.4, 4.4e.9) ----

#: The three cards of /qkd-protocols: the longest fibre with a key, in km, by the first word of its label.
REACH_JS = """(() => Object.fromEntries([...document.querySelectorAll('main div')].filter((d) => !d.children.length && /longest fibre with key/.test(d.textContent) && d.nextElementSibling)
  .map((d) => [d.textContent.trim().split(/[ ,]/)[0], d.nextElementSibling.textContent.trim()])))()"""
PUBLISHED_KM = {"BB84": "159.6", "BBM92": "310.8", "MDI-QKD": "232.1"}
#: MDI-QKD's reach for each share of announcements that its relay fakes.
FAKED_KM = {"0": "232.1", "1e-7": "155.6", "1e-6": "109.1", "1e-5": "60.5", "1e-4": "12"}


def drawn_in_3d(t: Tabs, bad: list[str], name: str, choice: str, turn_it: str, steps: int, files: tuple[str, ...], stem_of: str = "") -> bool:
    """A figure of a panel with a replay: in 3D where the browser has WebGL, and flat where it has none or the reader asks for it. `stem_of`: how its saved files begin."""
    stem_of = stem_of or f"qkd-{name}"
    in_3d, flat = f"document.querySelector('[data-{name}-3d]')", f"document.querySelector('#{name}-svg')"
    view = f"(() => {{ const v = {in_3d}; return v ? Number(v.dataset.frames) : {flat} ? -1 : null; }})()"
    can = t.js("!!document.createElement('canvas').getContext('webgl2')")
    t.js(f"({in_3d} ?? {flat}).scrollIntoView({{ block: 'center' }})")
    before = until(t, view, lambda v: v is not None and (v > 0 if can else v == -1), BUSY_S)
    if (control(t, "select", choice) is not None) != can:
        bad.append(f"{name}: WebGL is {can}, and the choice between 3D and flat is {'not ' if can else ''}there")
    above = lambda figure, button: f"[...document.querySelectorAll('main button')].filter((b) => {figure}.compareDocumentPosition(b) & 2 && /{button}$/.test(b.textContent.trim())).at(-1).click()"  # noqa: E731

    def picture() -> str:
        """What the view shows once it draws no more: no new frame for a second and a half, however busy the machine is."""
        t.js(f"{in_3d}.scrollIntoView({{ block: 'center' }})")
        drawn, since, end = t.js(view), time.time(), time.time() + BUSY_S
        while time.time() - since < 1.5 and time.time() < end:
            time.sleep(0.1)
            if (now := t.js(view)) != drawn:
                drawn, since = now, time.time()
        box = t.js(f"(() => {{ {in_3d}.scrollIntoView({{ block: 'center' }}); const r = {in_3d}.getBoundingClientRect(); return {{ x: r.x + scrollX, y: r.y + scrollY, width: r.width, height: r.height, scale: 1 }}; }})()")
        return t.cdp.send("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": False, "clip": box}, session=t.s, timeout=60)["data"]
    if before is not None and before > 0:
        # It opens on the last step, and shows it as going through all of them does: at the end of its motion.
        opened = picture()
        for _ in range(steps):
            t.js(above(in_3d, "Step"))
            time.sleep(0.2)
        if picture() != opened:
            bad.append(f"{name} in 3D: it opens on another picture than its last step leaves")
        before = t.js(view)
        use(t, "range", turn_it, bad, "35")
        if picture() == opened:
            bad.append(f"{name} in 3D: turned, it looks the same")
    turned, after = t.js(f"(document.querySelector('[data-testid=\"{name}-turn\"]') || {{}}).innerText || ''"), t.js(view)
    if before is None or (before > 0 and (turned != "seen from 35\u00b0 further right" or not after > before)) or (before == -1 and turned):
        bad.append(f"{name} in 3D: it says {turned!r}, and has drawn {before} and then {after} frames")
    if before is None or before < 0:
        return False

    def after_a_step(place: str, slow: bool = False) -> str:
        """A Step seen, one seen on a slow machine and one taken while the view is off screen must leave the same picture: where the step's motion ends."""
        for button in ("Reset", "Step"):
            t.js(place)
            time.sleep(0.4)
            if slow:  # every frame takes a quarter of a second
                t.js("window.__slow = 1; (function wait() { const end = performance.now() + 250; while (performance.now() < end); if (window.__slow) requestAnimationFrame(wait); })()")
            t.js(above(in_3d, button))
        time.sleep(3 if slow else 0)
        t.js("window.__slow = 0")
        return picture()
    in_view = f"{in_3d}.scrollIntoView({{ block: 'center' }})"
    first = after_a_step(in_view)
    for how, other in (("while it is off screen", after_a_step("window.scrollTo(0, 0)")), ("on a slow machine", after_a_step(in_view, slow=True))):
        if other != first:
            bad.append(f"{name} in 3D: a step taken {how} leaves another picture than one taken in view")
    t.js(above(in_3d, "Step"))
    if picture() == first:
        bad.append(f"{name} in 3D: a Step does not change it")
    if not t.js(f"(() => {{ const c = document.querySelector('#{name}-3d-figure canvas'), b = document.createElement('canvas'); b.width = c.width; b.height = c.height; return c.toDataURL() !== b.toDataURL(); }})()"):
        bad.append(f"{name} in 3D: its drawing cannot be read back, so PNG, WebM and GIF would save an empty picture")
    kept: dict[str, dict[str, str]] = {}
    for how, wanted in (("flat", lambda v: v == -1), ("3d", lambda v: v is not None and v > 0)):
        use(t, "select", choice, bad, how)
        if not wanted(until(t, view, wanted, BUSY_S)):
            bad.append(f"{name}, drawn {how}: {t.js(view)}")
        if how == "flat":
            was = t.js(f"{flat}.outerHTML")
            t.js(above(flat, "Step"))
            time.sleep(0.4)
            if t.js(f"{flat}.outerHTML") == was:
                bad.append(f"{name}, drawn flat: a Step does not change the figure")
        # The files that hold no picture say the same in both views, but for the line that names the view.
        kept[how] = {f"{stem} ({label})": f["text"] for label in files for stem, f in saved(t, label, bad).items() if stem.startswith(stem_of)}
        if len(kept[how]) != len(files):
            bad.append(f"{name}, drawn {how}: it saves {sorted(kept[how])}, not one file by each of {', '.join(files)}")
    log = f"{stem_of}-log (Logs)"
    line = {how: re.search(r"^The figure is drawn (.+)$", kept[how].get(log, ""), re.M) for how in kept}
    if not all(line.values()) or (line["flat"][1], line["3d"][1]) != ("flat", "in three dimensions") or "\nStep 1: " not in kept["3d"][log]:
        bad.append(f"{name}: its log does not say how it is drawn and which steps were shown: {kept['3d'].get(log, '')[:160]!r}")
    elif {k: v.replace(line["flat"][0], line["3d"][0]) for k, v in kept["flat"].items()} != kept["3d"]:
        bad.append(f"{name}: {', '.join(k for k in kept['3d'] if kept['3d'][k] != kept['flat'].get(k, '').replace(line['flat'][0], line['3d'][0]))} saved from the flat figure says something else than from the one in 3D")
    return True


def values_protocols(t: Tabs, bad: list[str]) -> str:
    """/qkd-protocols: each input moves the reach the way the physics has it, the relay's control moves MDI-QKD alone, and one button restores the paper's values."""
    def reach(what: str, want: dict[str, str] | None = None) -> dict[str, float]:
        now = t.js(REACH_JS)
        if want is not None and now != want:
            bad.append(f"{what}: the cards read {now}, not {want}")
        return {k: float(v) for k, v in now.items() if number(v) is not None}
    t.go("/qkd-protocols")
    first = reach("as it opens", PUBLISHED_KM)
    # What it saves: the CSV has a row every 5 km and the JSON the values used and the rounds sent; the picture says what it is.
    for _ in range(3):
        use(t, "button", "Step", bad)
    rows, record = rows_of(saved(t, "CSV", bad, 1), "qkd-protocols", bad), json_of(saved(t, "JSON", bad, 1), "qkd-protocols", bad)
    loss = record.get("params", {}).get("alphaDbPerKm", 0)
    if [r["length_km"] for r in rows] != [str(5 * i) for i in range(81)] or {len(record.get(k) or ()) for k in ("rounds", "reach_km")} != {3} or not loss:
        bad.append(f"{len(rows)} rows, {len(record.get('rounds') or ())} rounds after three, parameters {record.get('params')}, reach {record.get('reach_km')}")
    for name, card in (("bb84", "BB84"), ("bbm92", "BBM92"), ("mdi", "MDI-QKD")):
        rate = {int(r["length_km"]): number(r[f"{name}_rate_bits_per_pulse"]) or 0 for r in rows}
        last = max((km for km in rate if rate[km] > 0), default=-1)
        if not last <= record.get("reach_km", {}).get(name, -9) < last + 5 or f"{record['reach_km'][name]:g}" != PUBLISHED_KM[card]:
            bad.append(f"{card}: the last row with a key is at {last} km, the JSON's reach {record.get('reach_km')}, the card's {PUBLISHED_KM[card]}")
        bad += [f"{card} at {r['length_km']} km: a key without an intensity" for r in rows if rate[int(r["length_km"])] > 0 and not number(r[f"{name}_intensity"])]
        # No point-to-point key passes the bound -log2(1 - eta), which is worked out here again.
        for km in list(rate)[1:]:
            eta, says = 10 ** (-loss * km / 10), number(rows[km // 5]["plob_bound_bits_per_use"])
            if says is None or abs(says / (-math.log1p(-eta) / math.log(2)) - 1) > 1e-6 or not rate[km] < says:
                bad.append(f"{card} at {km} km: rate {rate[km]}, bound {says}")
    if "Idealised round" not in (says := next(iter(saved(t, "PNG", bad, 1).values()), {}).get("says", "")):
        bad.append(f"the picture says {says[:120]!r}")
    fake = "Fake announcements by the MDI relay, per pulse pair (p_f)"
    options = [float(o) for o in (control(t, "select", fake) or {}).get("options") or []]
    if options != [float(k) for k in FAKED_KM]:
        bad.append(f"the relay's choices are {options}")
    for value, km in FAKED_KM.items():
        use(t, "select", fake, bad, next((o for o in control(t, "select", fake)["options"] if float(o) == float(value)), value))
        reach(f"p_f = {value}", {**PUBLISHED_KM, "MDI-QKD": km})
    for label, value, moved in (("Detector efficiency", "0.05", PUBLISHED_KM), ("Background per detector, per pulse", "0.00005", PUBLISHED_KM), ("Fibre loss (dB/km)", "0.3", PUBLISHED_KM),
                                ("Misalignment error", "0.04", PUBLISHED_KM), ("Relay or source position", "0.25", ("BBM92", "MDI-QKD"))):
        use(t, "button", "Back to the published parameters", bad)
        reach(f"back, before {label}", PUBLISHED_KM)
        kind = "range" if label.startswith("Relay") else "number"
        use(t, kind, label, bad, value)
        now = reach(label)
        bad += [f"{label} at {value}: {k} reaches {now.get(k)} km, no less than {first[k]}" for k in moved if not now.get(k, 0) < first[k]]
        bad += [f"{label} at {value} moved {k} to {now.get(k)} km" for k in first if k not in moved and now.get(k) != first[k]]
    use(t, "button", "Back to the published parameters", bad)
    reach("back at the end", PUBLISHED_KM)
    lit = "[...document.querySelectorAll('#twin-field-svg [data-node=\"Charlie\"][data-lit]')].map((e) => e.dataset.part)"
    for alice, bob, clicks in (("1", "1", "D0"), ("0", "1", "D1")):
        use(t, "select", "Alice's bit", bad, alice)
        use(t, "select", "Bob's bit", bad, bob)
        # Three replays on the page have a Step of the same name: this section's comes after its own choice of bits.
        names = [c["key"] for c in t.call("controls")]
        step = next((k for k in names[names.index("select:Bob's bit#1"):] if k.startswith("button:Step")), "") if "select:Bob's bit#1" in names else ""
        for _ in range(6):
            if (done := t.call("press", step)) != "ok":
                bad.append(f"twin-field, Step: {done}")
        if clicks not in (on := t.js(lit)) or ({"D0": "D1", "D1": "D0"}[clicks]) in on:
            bad.append(f"twin-field, bits {alice} and {bob}: lit are {on}, not {clicks} alone of the two detectors")
    for loss, words in (("46.7", "With 46.7 dB of loss the formula gives"), ("65", "With 65 dB of loss the formula gives no key")):
        use(t, "select", "Loss between Alice and Bob", bad, loss)
        if words not in t.js(MAIN_SAYS_JS):
            bad.append(f"twin-field at {loss} dB: it does not say {words!r}")
    # One sender, many users, in the continuous-variable view: the key of each falls with the loss, 16 users get none where 8 do, and trust gives more to all together.
    bad += choose_view(t, "Continuous variable (CV)")
    def shared(users: str, loss: str, how: str) -> list[float]:
        for label, value in (("Number of users", users), ("Loss of the fibre, without the splitter", loss), ("How each user treats the others", how)):
            use(t, "select", label, bad, value)
        said = next((x for x in t.js(LINES_JS) if x.startswith(f"With {users} users behind {loss} dB of fibre")), "")
        return [] if "nobody gets a key" in said else [float(x) for x in re.findall(r"\d\.\d+(?= bits)|(?<=all together )\d\.\d+", said)] or [-1.0]
    run = "(document.querySelector('[data-run]')||{}).innerText||''"
    pulses = lambda: float(m[1]) * 10 ** int(m[2]) if (m := re.search(r"about (\d\.\d) × 10(\d+) pulses", t.js(run))) else 0.0
    eight, near, sixteen, none = shared("8", "1", "alone"), pulses(), shared("16", "1", "alone"), t.js(run)
    far, longer, trusted = shared("8", "2", "alone"), pulses(), shared("8", "2", "trust")
    if not 0 < near < longer or none or "only for users who trust nobody" not in t.js(run):
        bad.append(f"many users: the shortest run is {near:g} pulses at 1 dB and {longer:g} at 2 dB; where nobody has a key it says {none[:60]!r}, with trust {t.js(run)[:60]!r}")
    if len(eight) != 2 or len(far) != 2 or not eight[0] > far[0] > 0 or sixteen or not trusted[0] > far[1]:
        bad.append(f"many users: 8 at 1 dB {eight}, 16 at 1 dB {sixteen}, 8 at 2 dB {far}, with trust {trusted}")
    # The two figures that their article draws in perspective.
    views = [drawn_in_3d(t, bad, *figure) for figure in (("many-users", "The network, drawn", "Turn the network", 5, ("Logs", "JSON", "CSV")), ("eight-users", "Drawn", "Turn it", 6, ("Logs",)))]
    return f"{len(FAKED_KM)} relays, 5 inputs, back each time; twin-field: 2 pairs of bits, 2 losses; 8 and 16 users; {'both 3D views turned' if all(views) else 'no WebGL here'}"


def values_vpn(t: Tabs, bad: list[str]) -> str:
    """/vpn: for each pair of settings the page says what the record has, and frames that cell of the table."""
    record = json.loads((SRC / "lib" / "vpn" / "settingsPairs.json").read_text(encoding="utf-8"))
    t.go("/vpn")
    for p in record["pairs"]:
        for label, value in (("Alice, who starts:", p["starts"]), ("Bob, who answers:", p["answers"])):
            use(t, "select", label, bad, value)
        ike, later = p["ike"], (p["renewed"] or [None])[0]
        want = f"IKE: {ike or 'refused'}." + (f" New keys for the tunnel: {'without an exchange' if later == 'none' else later}." if later else "")
        said, cells = t.js("(document.querySelector('[data-testid=\"settings-pair\"]') || {}).innerText || ''"), t.js("[...document.querySelectorAll('main td[aria-current]')].map((c) => c.innerText.trim())")
        word = "refused" if not ike else "ends" if later == "refused" else ike if "ML-KEM" not in ike else "ML-KEM" if "ML-KEM" in later else f"ML-KEM, then {later}"
        if not said.startswith(want) or cells != [word]:
            bad.append(f"{p['starts']} and {p['answers']}: it says {said[:80]!r} and frames {cells}, not {want!r} and {word!r}")
    return f"{len(record['pairs'])} pairs of settings"


def values_shipped(t: Tabs, bad: list[str]) -> str:
    """/tls, "Linux as shipped": for each pair of systems the page says what the record has, and frames that cell of both tables; and its tables of programs and of servers are the record's."""
    record = json.loads((SRC / "lib" / "tls" / "shippedPairs.json").read_text(encoding="utf-8"))
    t.go("/tls")
    bad += choose_view(t, "Linux as shipped")
    quantum = lambda method: re.search("mlkem|sntrup", method, re.I) is not None  # noqa: E731
    client = None
    for p in record["pairs"]:
        if client != (client := p["client"]):
            use(t, "select", "The client runs", bad, client)
        use(t, "select", "The server runs", bad, p["server"])
        said = t.js("[...document.querySelectorAll('[data-testid=\"shipped-pair\"] b')].map((b) => b.innerText)")
        want = [f"{name}: {p[key]}, {'' if quantum(p[key]) else 'not '}post-quantum." for name, key in (("TLS 1.3", "tls"), ("SSH", "ssh"))]
        cells = t.js("[...document.querySelectorAll('#tls-panel-shipped td[aria-current]')].map((c) => c.innerText.trim())")
        words = ["ML-KEM" if "mlkem" in p[key].lower() else "NTRU Prime" if "sntrup" in p[key] else "classical" for key in ("tls", "ssh")]
        if said != want or cells != words:
            bad.append(f"{p['client']} to {p['server']}: it says {said} and frames {cells}, not {want} and {words}")
    given = json.loads((SRC / "lib" / "tls" / "serverCertificates.json").read_text(encoding="utf-8"))
    ready = lambda s: "no" if not s["takes"] else "with a setting" if s.get("needs") or (s.get("client") or {}).get("needs") else "yes"  # noqa: E731
    last = t.js("['Runtime', 'Server', 'System', 'Reader\\'s system'].map((first) => [...document.querySelectorAll('#tls-panel-shipped table')].filter((x) => x.rows[0].cells[0].innerText === first).flatMap((x) => [...x.tBodies[0].rows].map((r) => [...r.children].map((c) => c.innerText.trim()))))")
    programs = [[f"{n}: {p['version']}", *("ML-KEM" if quantum(p[role]) else "classical" for role in ("client", "server"))] for n, p in record["programs"].items()]
    servers = [[f"{n}: {s['version']}, {s['library']}" + (f" through {s['through']}" if s["through"] else ""), "ML-KEM" if quantum(s["tls"]) else f"classical, {s['tls']}", ready(given["servers"][n])] for n, s in record["servers"].items()]
    word = lambda group: "not measured" if group is None else "ML-KEM" if quantum(group) else "classical"  # noqa: E731
    cell = lambda m, what, key: word((m[what] or {}).get(key))  # noqa: E731
    mail = [[n, cell(m, "Postfix", "sends"), cell(m, "Postfix", "receives"), word(m["Postfix"]["added"]["receives"]) if m["Postfix"]["added"] else "needs 3.10", cell(m, "Exim", "sends"), cell(m, "Exim", "receives"), cell(m, "Dovecot", "receives")] for n, m in record["mail"].items()]
    readers = [[n, *(word(r and r["tls"]) for r in of.values())] for n, of in record["readers"].items()]
    for what, rows, want in zip(("programs", "servers", "mail servers", "mail readers"), last, (programs, servers, mail, readers), strict=True):
        if rows != want:
            bad.append(f"the table of {what}: {rows}, not {want}")
    # The way of a mail, for every sender and every receiver, from what the record has of the two.
    ends = [(n, what, m[what]) for n, m in record["mail"].items() for what in ("Postfix", "Exim") if m[what]]
    for system, what, sender in ends:
        use(t, "select", "The sender's server", bad, f"{system}, {what}")
        for system2, what2, receiver in ends:
            use(t, "select", "The receiver's server", bad, f"{system2}, {what2}")
            kem = quantum(sender["sends"]) and quantum(receiver["receives" if any(map(quantum, sender["shares"])) else "receives_named"])
            box, by = record["mail"][system2]["Dovecot"], t.js("document.querySelector('select[aria-label=\"The reader\\'s program\"]').value").rsplit(", ", 1)
            read = box and ("ML-KEM" if quantum(box["receives"]) and quantum(record["readers"][by[0]][by[1]]["tls"]) else "classical")
            said = t.js("document.querySelector('[data-testid=\"shipped-mail\"] b').innerText")
            drawn = t.js("[...document.querySelectorAll('#tls-shipped-mail [data-link]')].filter((g) => g.querySelector('text')).map((g) => [g.dataset.link, g.querySelector('text').textContent])")
            if said != f"From server to server: {'ML-KEM, post-quantum' if kem else 'classical, not post-quantum'}." or drawn != [["hop", "ML-KEM" if kem else "classical"], ["read", read or "not measured"]]:
                bad.append(f"mail from {system}, {what} to {system2}, {what2}: it says {said!r} and draws {drawn}")
    # And its last part, for every program that reads mail, from a mailbox whose server has ML-KEM and from one whose server has not.
    fetched = [(n, p, r) for n, of in record["readers"].items() for p, r in of.items() if r]
    for system, box in (("Debian 13", True), ("Debian 12", False)):
        use(t, "select", "The receiver's server", bad, f"{system}, Postfix")
        for n, p, r in fetched:
            use(t, "select", "The reader's program", bad, f"{n}, {p}")
            kem = box and quantum(r["tls"])
            said = t.js("[...document.querySelectorAll('[data-testid=\"shipped-mail\"] b')].at(-1).innerText")
            names = t.js("[...document.querySelectorAll('#tls-shipped-mail text')].map((x) => x.textContent)")
            if said != f"To the reader: {'ML-KEM, post-quantum' if kem else 'classical, not post-quantum'}." or f"{p} {r['version']}" not in names:
                bad.append(f"{n}, {p} reads from {system}: it says {said!r}")
    # A certificate with ML-DSA, for every server and every signature: the tables, the sentence, and a line for every packet that was counted.
    marks = ("ECDSA P-256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
    trips = lambda s: [f"{s['answers'][m][0]} round trip{'s' if s['answers'][m][0] > 1 else ''}" if m in s["answers"] else "–" for m in marks]  # noqa: E731
    asked = lambda c: "not tried" if not c else c["name"] + (f": {c['needs']}" if c["needs"] else "")  # noqa: E731
    mailers = {f"{n}, {what}": m for n, of in given["mail"].items() for what, m in of.items() if m}
    want = [[[f"{n}: {s['version']}", ready(s), asked(s["client"]), *trips(s)] for n, s in given["servers"].items()], [[f"{n}: {s['version']}", ready(s), *trips(s)] for n, s in mailers.items()],
            [[f"{n}: {v['version']}", *(f"{v['trips'][m]} round trips" for m in marks)] for n, v in given["openvpn"].items()],
            [[n, *("yes" if c[by] else "no" for by in ("from_mldsa", "from_ecdsa"))] for n, c in [*((f"{n}: {c['version']}", c) for n, c in given["runtimes"].items()), *((f"{n}: curl and Python", of["curl"]) for n, of in given["systems"].items())]]]
    got = t.js("['Server given the certificate', 'Mail server given the certificate', 'OpenVPN on', 'Client that checks the certificate'].map((first) => [...document.querySelectorAll('#tls-panel-shipped table')].filter((x) => x.rows[0].cells[0].innerText === first).flatMap((x) => [...x.tBodies[0].rows].map((r) => [...r.children].map((c) => c.innerText.trim()))))")
    bad += [f"a table of certificates: {a}, not {b}" for g, w in zip(got, want, strict=True) for a, b in zip(g + [None] * len(w), w, strict=False) if a != b]
    trust = json.loads((SRC / "lib" / "tls" / "trustStores.json").read_text(encoding="utf-8"))
    kinds = (("ECDSA P-256",), ("ECDSA P-384", "ECDSA P-521"), ("RSA 2048", "RSA 3072", "RSA 4096"))
    want = [[f"{n}: {s['version']}" if s["version"] else n, *(str(sum(s["keys"].get(k, 0) for k in of)) for of in kinds), "0"] for n, s in trust["stores"].items()]
    got = t.js("[...document.querySelectorAll('#tls-panel-shipped table')].filter((x) => x.rows[0].cells[0].innerText === 'List, and its version').flatMap((x) => [...x.tBodies[0].rows].map((r) => [...r.children].map((c) => c.innerText.trim())))")
    bad += [f"the lists of authorities: {a}, not {b}" for a, b in zip(got + [None] * len(want), want, strict=False) if a != b]
    drawn = t.js("[...document.querySelectorAll('#tls-trust-stores [data-authority]')].map((g) => [g.dataset.authority, Math.round(g.lastElementChild.getBoundingClientRect().right)])")
    if [n for n, _ in drawn] != list(dict.fromkeys(x["name"] for x in trust["p256"].values())) or sorted(drawn, key=lambda x: x[1]) != sorted(drawn, key=lambda x: (next(w["until"] for w in trust["p256"].values() if w["name"] == x[0]), x[1])):
        bad.append(f"the authorities with P-256 are drawn as {drawn}")
    wrote = json.loads((SRC / "lib" / "tls" / "opensslWords.json").read_text(encoding="utf-8"))["systems"]
    got = t.js("[...document.querySelectorAll('[data-testid=\"openssl-words\"] tbody tr')].map((r) => [...r.cells].slice(0, 3).map((c) => c.innerText.trim()))")
    want = [[n, s["openssl"], next((x for x in s["writes"] if not x.startswith("New, ")), "none")] for n, s in wrote.items()]
    bad += [f"what openssl writes: {a}, not {b}" for a, b in zip(got + [None] * len(want), want, strict=False) if a != b]
    # A reader's own chain: the example is read as soon as it stands in the box, and the box can be emptied.
    own = "(() => { const p = document.querySelector('[data-testid=\"own-chain\"]'); return [p.innerText.replace(/^Certificates\\s*/, ''), [...document.querySelectorAll('[data-testid=\"own-links\"] tbody tr')].map((r) => [...r.cells].map((c) => c.innerText.trim()))]; })()"
    press = "(name) => { [...document.querySelectorAll('#tls-panel-shipped button')].find((b) => b.textContent === name).click(); }"
    t.js(f"({press})('Fill in an example')")
    said, rows = until(t, own, lambda x: x[1])
    if not said.startswith("Example Issuing CA 1 has a key of ECDSA P-256.") or [r[1:4] for r in rows] != [["shop.example (a server)", "Example Issuing CA 1", "ECDSA P-256"], ["Example Issuing CA 1 (an authority)", "Example Root", "ECDSA P-256, of an authority"]]:
        bad.append(f"the example chain reads {said!r}, {rows}")
    if (kex := t.js("document.querySelector('[data-testid=\"own-exchange\"]').innerText")) != "Key exchange\nThe key exchange was X25519MLKEM768, which is post-quantum.":
        bad.append(f"the example's key exchange reads {kex!r}")
    t.js(f"({press})('Clear')")
    if (after := until(t, own, lambda x: not x[1])) != ["Nothing pasted yet.", []]:
        bad.append(f"after Clear the chain's part says {after}")
    # ... and a private key does not stay in it, nor anything that came with it.
    typed = "(text) => { const b = document.querySelector('[aria-label=\"Certificates of your site\"]'); Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(b, text); b.dispatchEvent(new Event('input', {bubbles: true})); }"
    t.js(f"({typed})({json.dumps('-----BEGIN CERTIFICATE-----  PuTTY-User-Key-File-3: AAAA')})")
    said, left = until(t, "[document.querySelector('[data-testid=\"own-chain\"]').innerText, document.querySelector('[aria-label=\"Certificates of your site\"]').value]", lambda x: "private key" in x[0])
    if "Nothing was read" not in said or left:
        bad.append(f"with a private key the chain's part says {said!r}, and {len(left)} characters stay in the box")
    t.js(f"({press})('Fill in an example')")
    for n, s in {**given["servers"], **mailers}.items():
        use(t, "select", "Server that is given the certificate", bad, n)
        for m in marks if s["takes"] else marks[-1:]:
            use(t, "select", "Certificate signed with", bad, m)
            said = t.js("document.querySelector('[data-testid=\"server-certificate\"]').innerText")
            drawn = t.js("document.querySelectorAll('#tls-server-certificates [data-burst^=\"server:\"] [data-packet]').length")
            n_trips, packets = s["answers"].get(m, (0, 0))[:2]
            if drawn != packets or (f"after {'one round trip' if n_trips == 1 else f'{n_trips} round trips'}." not in said if packets else not said.startswith("Not taken: ")):
                bad.append(f"{n} with {m}: {drawn} packets drawn of {packets}, and it says {said!r}")
    return f"{len(record['pairs'])} pairs of systems, {len(programs)} programs, {len(servers)} servers, {len(ends) ** 2} ways of a mail, {len(fetched)} programs that read it, certificates for {len(given['servers']) + len(mailers)} servers, {len(given['runtimes']) + len(given['systems'])} clients that check one, and {len(trust['stores'])} lists of authorities"


#: What /protocol-lab has for a run (row 4.4c.2), in free play and, below it, in a cited scenario.
LAB_CONTROLS = {
    "button": ("Run", "Pause", "Resume", "Step", "Reset", "Inject failure", "Random link outage", "Clear failures"),
    "select": ("Simulation speed", "Replay speed", "Failure target", "Published network", "Cited scenario", "Demand from", "Demand to"),
    "number": ("Key requests per second",)}
SCENARIO_BUTTONS = {"cambridge-2019": ("CAPE-TREL outage", "Restore CAPE-TREL"), "tokyo-2010": ("Attack the 90 km link (QBER alarm)", "Clear the alarm")}
#: What /protocol-lab has to print of a network, once its cited scenario has taken a step.
LAB_SAYS = {
    "secoqc-vienna-2008": ("not counted (stores accounting)", "701.51 kbit/s at 7.5 dB", "also 83 km"),
    "tokyo-2010": ("not counted (route-only accounting)", "rate sufficiency is not evaluated"),
    "thuringia-2026": ("keystore (not live QKD)", "keystore hop (not live QKD): no key-rate model applies"),
}


#: What the drawing of /protocol-lab marks: lines that are down, the route just left and the one in use, captions with a cross, the key.
MAP_JS = r"""(() => {
  const svg = document.querySelector('#protocol-lab-topology-svg'), lines = [...svg.querySelectorAll(':scope > line')], n = (dash, stroke) => lines.filter((l) => l.getAttribute('stroke-dasharray') === dash && l.getAttribute('stroke') === stroke).length;
  const bar = [...document.querySelectorAll('main svg[role=img]')].find((x) => /route change\(s\)/.test(x.getAttribute('aria-label') || '')), key = svg.querySelector(':scope > g[visibility]');
  return { down: n('3 5', '#e25555'), left: n('10 6', '#f5a623'), used: lines.filter((l) => l.getAttribute('stroke') === '#3ddc84').length,
    crossed: [...svg.querySelectorAll('text')].map((x) => x.textContent).filter((x) => x.startsWith('\u2715 ')), none: [...svg.querySelectorAll('text')].some((x) => x.textContent === 'NO ROUTE'),
    says: [...document.querySelectorAll('main [role=status]')].map((x) => x.textContent).find((x) => /^Run /.test(x)) || '', changes: bar ? Number(/with (\d+) route/.exec(bar.getAttribute('aria-label'))[1]) : 0,
    marks: bar ? bar.querySelectorAll('rect[fill="#d8e1ff"]').length : 0, last: bar ? [...bar.querySelectorAll('rect')].filter((r) => r.getAttribute('fill') !== '#d8e1ff').at(-1)?.getAttribute('fill') : null,
    key: !!key && key.getAttribute('visibility') !== 'hidden' }; })()"""


def state_changes(t: Tabs, bad: list[str]) -> str:
    """What a failed link looks like on /protocol-lab while the run goes on, what no route looks like, and that with reduced motion nothing moves (row 4.4c.20)."""
    route = lambda m: re.search(r"Route: ([^;(]+)", m["says"])[1].strip().split(" > ")  # noqa: E731

    def pressed(name: str) -> None:  # and looked at right away, unlike `use`, which lets the page come to rest
        t.call("press", control(t, "button", name)["key"])

    def fail(a: str, b: str) -> None:
        was = route(t.js(MAP_JS))
        ids = control(t, "select", "Failure target")["options"]
        use(t, "select", "Failure target", bad, next(x for x in ids if a in x and b in x and "-" in x))
        pressed("Inject failure")
        until(t, MAP_JS, lambda m: route(m) != was, 5)
    t.go("/protocol-lab")
    use(t, "select", "Published network", bad, "secoqc-vienna-2008")  # its first route has more than one link: what is left of it can be seen
    pressed("Run")
    before = until(t, MAP_JS, lambda m: m["key"], 10)
    if not before["key"] or before["down"] or before["left"] or before["changes"]:
        bad.append(f"a run without a failure: {before}")
    pairs = lambda r: {frozenset(x) for x in zip(r, r[1:])}  # noqa: E731
    routes, most_left = [route(before)], 0
    while routes[-1] != ["none"] and len(routes) < 9:
        old = routes[-1]
        fail(old[-2], old[-1])
        # The rest of the route just left stays for two and a half seconds, but for what the new one uses too.
        now = t.js(MAP_JS)
        rest = len(pairs(old) - pairs(route(now)) - {frozenset(old[-2:])})
        now = until(t, MAP_JS, lambda m, rest=rest: m["left"] == rest, 2)
        routes.append(route(now))
        most_left = max(most_left, rest)
        want = {"down": len(routes) - 1, "left": rest, "changes": len(routes) - 1, "marks": len(routes) - 1, "none": routes[-1] == ["none"], "used": len(pairs(routes[-1]))}
        now = until(t, MAP_JS, lambda m, want=want: all(m[k] == v for k, v in want.items()), 3)
        if any(now[k] != v for k, v in want.items()) or len(now["crossed"]) != now["down"] or "last change at t = " not in now["says"] or routes[-1] == old:
            bad.append(f"{old[-2]}-{old[-1]} failed while the run went on: {now}, not {want}")
        if (gone := until(t, MAP_JS, lambda m: not m["left"], 5))["left"]:
            bad.append(f"some seconds after {old[-2]}-{old[-1]} failed: {gone}")
    end = until(t, MAP_JS, lambda m: m["last"] == "#e25555", 5)
    if routes[-1] != ["none"] or end["last"] != "#e25555" or not most_left:
        bad.append(f"routes {routes}, at most {most_left} links left behind: {end}")
    # With reduced motion the key is never drawn, and a step's parts have their outcome at once.
    parts = "[...document.querySelectorAll('main ol li')].filter((x) => /^\\d\\./.test(x.innerText.trim())).map((x) => getComputedStyle(x.children[2]).visibility)"
    seen = {}
    for asked in ("reduce", ""):
        t.cdp.send("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-reduced-motion", "value": asked}] if asked else []}, session=t.s)
        t.load("/protocol-lab")
        pressed("Step")
        until(t, parts, lambda v: v and "visible" in v, 3)
        looks = [(t.js(parts).count("hidden"), t.js(MAP_JS)["key"]) for _ in range(12) if time.sleep(0.05) is None]
        seen[asked] = (max(n for n, _ in looks), any(k for _, k in looks))
    if seen["reduce"] != (0, False) or not all(seen[""]):
        bad.append(f"after a Step, parts still without an outcome and whether the key was drawn: with reduced motion {seen['reduce']}, without {seen['']}")
    return f"{len(routes) - 1} failures until there is none"


def values_both_ends(t: Tabs, bad: list[str]) -> str:
    """/tls, "A certificate from both ends": for every certificate, line and way of writing it draws the packets that the kernel counted, and says the times of the record beside calculated ones that differ by the ends' own work."""
    record = json.loads((SRC / "lib" / "tls" / "measuredBothEnds.json").read_text(encoding="utf-8"))
    t.go("/tls")
    bad += choose_view(t, "Handshake")
    tried, ms = 0, lambda x: float(x.split()[0]) * (1000 if x.endswith(" s") else 1)
    say = lambda x: f"{int(x + 0.5)} ms" if x < 1000 else f"{x / 1000:.2f} s"  # noqa: E731, half a millisecond up, as JavaScript rounds
    near = lambda calculated, measured, line: (measured - 20 < calculated <= measured and calculated % line["rtt_ms"] == 0) if not line["rate_kbit"] else 0.9 * measured < calculated <= measured + 10  # noqa: E731
    for i, line in enumerate(record["lines"]):
        use(t, "select", "The slow line", bad, str(i))
        for pieces in (True, False):
            use(t, "select", "How a flight goes to TCP", bad, str(pieces).lower())
            cases = [c for c in line["cases"] if c["pieces"] == pieces]
            rows = t.js("[...document.querySelectorAll('#tls-both-ends-table tbody tr')].map((r) => [...r.cells].map((c) => c.innerText.trim()))")
            for c, row in zip(cases, rows, strict=True):
                name = f"{c['signed']}, {'its root' + chr(39) + 's too' if c['root'] else 'its certificate alone'}"
                if [row[0], row[3], row[5]] != [name, say(c["setup_ms"]), say(c["command_ms"])] or not near(ms(row[2]), c["setup_ms"], line) or not near(ms(row[4]), c["command_ms"], line):
                    bad.append(f"line {i}: the table has {row} for {name}, {c['setup_ms']} and {c['command_ms']} ms")
            for c in cases:
                use(t, "select", "Signed with, at both ends", bad, c["signed"])
                use(t, "select", "Certificates that each end sends", bad, str(c["root"]).lower())
                said = t.js("document.querySelector('[data-testid=both-ends-says]').innerText")
                drawn = t.js("['client', 'server'].map((e) => document.querySelectorAll(`#tls-both-ends-svg [data-burst^=\"${e}:\"]:not([data-burst*=\":tcp:\"]) [data-packet]`).length)")
                command = t.js("((a) => a.length === 1 && a[0].getAttribute('stroke') !== document.querySelector('#tls-both-ends-svg [data-packet=client]').getAttribute('stroke') && a[0].hasAttribute('stroke-dasharray'))([...document.querySelectorAll('#tls-both-ends-svg [data-command]')])")
                if not command:
                    bad.append(f"line {i}, {c['signed']}, root {c['root']}, pieces {pieces}: the packet with the command is not drawn apart, once")
                if f"Measured, {say(c['setup_ms'])} and {say(c['command_ms'])}." not in said or drawn != [c["client"]["packets"], c["server"]["packets"]]:
                    bad.append(f"line {i}, {c['signed']}, root {c['root']}, pieces {pieces}: it draws {drawn} packets and says {said!r}")
                tried += 1
    return f"{tried} connections with certificates at both ends"


def values_lab(t: Tabs, bad: list[str]) -> str:
    """/protocol-lab: a pinned seed draws the same outages again, each network says what it does not know, and no file of it holds a key."""
    def outages() -> list[str]:
        """The links that three presses take down, in their order, on a network with eight: two seeds agree on them by chance once in 336 times."""
        t.load("/protocol-lab?seed=42")
        t.call("settle")
        use(t, "select", "Published network", bad, "secoqc-vienna-2008")
        order: list[str] = []
        for _ in range(3):
            use(t, "button", "Random link outage", bad)
            order += [x["id"] for x in json_of(saved(t, "JSON", bad, 1), "protocol-lab", bad).get("links", []) if x.get("down") and x["id"] not in order]
        return order
    drawn = [outages() for _ in range(2)]
    if drawn[0] != drawn[1] or len(drawn[0]) != 3:
        bad.append(f"?seed=42 twice, three outages each: {drawn}")
    for network, says in LAB_SAYS.items():
        t.go("/protocol-lab")
        use(t, "select", "Published network", bad, network)
        scenario = [o for o in (control(t, "select", "Cited scenario") or {}).get("options") or [] if o]
        if scenario:
            use(t, "select", "Cited scenario", bad, scenario[0])
        use(t, "button", "Step", bad)
        text = t.js("document.querySelector('main').textContent.replace(/\\s+/g, ' ')")
        bad += [f"{network}: it does not say {w!r}" for w in says if w not in text]
        files = {name: saved(t, name, bad, 1) for name in ("JSON", "CSV", "Logs")}
        for name, got in files.items():
            for file in got.values():
                if found := re.search(r"[0-9a-f]{64}", file["text"]):
                    bad.append(f"{network}: the {name} holds {found[0][:16]}..., 32 bytes or more in hex")
        picture = next(iter(saved(t, "PNG", bad, 1).values()), {}).get("says", "")
        # The time, the run's state and the service's, then the route.
        band = [r"Simulation, not the running stack", r"t = [\d.]+ s; stepped; [A-Za-z]", r"Route: \w+ >|NO ROUTE"]
        if network == "thuringia-2026":
            band.append(note := "In the paper's text no key is forwarded")
            if text.count(note) < 2:
                bad.append(f"{network}: {note!r} stands {text.count(note)} times on the page, not in the drawing and under it")
        bad += [f"{network}: the picture does not say {w!r}: {picture[-200:]!r}" for w in band if not re.search(w, picture)]
        head = next(iter(rows_of(files["CSV"], "protocol-lab", bad)), {})
        stores, links = [k for k in head if k.startswith("buf_")], json_of(files["JSON"], "protocol-lab", bad).get("links", [])
        # A run that only chooses routes counts no store, so that its columns have no unit.
        if head.get("nominal_dwell_ms") != "1200" or "ui_dwell_ms" not in head or not stores or (head["accounting"] != "route-only" and any(not k.endswith(("_keys", "_bits")) for k in stores)):
            bad.append(f"{network}: the CSV's row has {head}")
        if len(stores) != len(links):
            bad.append(f"{network}: {len(stores)} columns for the stores of {len(links)} links")
    # The speed that was chosen when a tick ran stands in its row.
    t.go("/protocol-lab")
    paces = control(t, "select", "Simulation speed")["options"]
    for pace in paces:
        use(t, "select", "Simulation speed", bad, pace)
        use(t, "button", "Step", bad)
    if (ran := [r["nominal_dwell_ms"] for r in rows_of(saved(t, "CSV", bad, 1), "protocol-lab", bad)][-3:]) != paces or len(paces) != 3:
        bad.append(f"three ticks at {paces} ms: the CSV has {ran}")
    t.go("/protocol-lab")
    have = collections.defaultdict(set)
    for c in t.call("controls"):
        have[c["kind"]].add(c["label"])
    bad += [f"no {kind} {label!r}" for kind, labels in LAB_CONTROLS.items() for label in labels if label not in have[kind]]
    for network, labels in SCENARIO_BUTTONS.items():
        use(t, "select", "Published network", bad, network)
        use(t, "select", "Cited scenario", bad, next(o for o in control(t, "select", "Cited scenario")["options"] if o))
        bad += [f"{network}: no button {label!r}" for label in labels if not control(t, "button", label)]
    # The network in 3D follows the map's run: a Step moves it for a moment and no longer. Without WebGL it says so and has nothing to turn.
    t.go("/protocol-lab")
    use(t, "select", "Published network", bad, "secoqc-vienna-2008")
    view = "(() => { const v = document.querySelector('[data-layered-network-3d]'); return v ? Number(v.dataset.frames) : document.querySelector('[data-layered-network-3d-failed]') ? -1 : null; })()"
    use(t, "button", "Show the network in 3D, layer by layer", bad)
    first = until(t, view, lambda v: v is not None and v != 0, BUSY_S)
    if first is not None and first > 0:
        t.js("document.querySelector('[data-layered-network-3d]').scrollIntoView({ block: 'center' })")
        time.sleep(0.6)
        first = t.js(view)
        t.js("[...document.querySelectorAll('main button')].find((b) => /Step$/.test(b.textContent.trim())).click()")
        time.sleep(3)
        moved = t.js(view)
        time.sleep(1)
        if not moved > first + 5 or t.js(view) != moved:
            bad.append(f"3D: a Step took it from {first} frames to {moved}, and a second later to {t.js(view)}")
        use(t, "range", "Turn it", bad, "-30")
        if (says := t.js("document.querySelector('[data-testid=\"layered-network-turn\"]').innerText")) != "turned by 30\u00b0 to the left":
            bad.append(f"3D: turned, it says {says!r}")
        if not t.js("(() => { const c = document.querySelector('[data-layered-network-3d] canvas'), b = document.createElement('canvas'); b.width = c.width; b.height = c.height; return c.toDataURL() !== b.toDataURL(); })()"):
            bad.append("3D: its drawing cannot be read back, so PNG, WebM and GIF would save an empty picture")
    elif first is None:
        bad.append("3D: neither a view nor a line that says why there is none")
    use(t, "button", "Hide the layers in 3D", bad)
    if t.js(view) is not None:
        bad.append("3D: it is still there after it was hidden")
    routes = state_changes(t, bad)
    return f"outages {drawn[0]}; {len(LAB_SAYS)} networks; routes {routes}; {'no WebGL here' if first == -1 else 'the layers in 3D'}"


def values_pqc(t: Tabs, bad: list[str]) -> str:
    """/pqc: two families of signatures to choose from, a changed message refused, and a panel that never stands under another algorithm's name."""
    def main() -> str:
        return re.sub(r"\s*\n\s*", " / ", t.js("document.querySelector('main').innerText"))
    t.go("/pqc")
    offered = t.js("(() => { const s = [...document.querySelectorAll('main select')].find((x) => /signature/i.test(x.getAttribute('aria-label') || '')); return s ? [...s.options].map((o) => o.text) : []; })()")
    for family in (r"ML-DSA-\d+ . module-lattice", r"SLH-DSA-SHA2-\w+ . hash-based"):
        if not any(re.fullmatch(family, o) for o in offered):
            bad.append(f"no signature like {family!r} among {offered}")
    use(t, "button", "Run round-trips", bad)
    text = until(t, "document.querySelector('main').innerText.replace(/\\s*\\n\\s*/g, ' / ')", lambda v: v and "Rejects tampered message" in v, 30) or main()
    for words in ("KEM \u2014 ML-KEM-768 (FIPS 203) / Shared secrets agree / \u2713 pass", "Public key / 1184 B", "Rejects tampered message / \u2713 pass", "Signature verifies / \u2713 pass"):
        if words not in text:
            bad.append(f"after the run it does not say {words!r}")
    use(t, "select", "KEM algorithm", bad, "ML-KEM-512")
    text = main()
    if "KEM \u2014 ML-KEM-512" not in text or "1184 B" in text:
        bad.append("with ML-KEM-512 chosen and not run, the panel keeps ML-KEM-768's 1184 bytes, or its name")
    if "Rejects tampered message / \u2713 pass" not in text:
        bad.append("the other panel lost its result, though its own choice did not change")
    return f"{len(offered)} signatures"


def values_hops(t: Tabs, bad: list[str]) -> str:
    """/paper-flow: one and two trusted nodes are drawn whole, from three on one is drawn and the rest are counted; the JSON has the number chosen."""
    t.go("/paper-flow")
    selects = {c["label"]: (c["options"], c["value"]) for c in t.call("controls") if c["kind"] == "select"}
    for label, options, chosen in (("Animation duration (seconds)", "3 5 10 15 20 30 60", "10"), ("WebM frame rate (fps)", "12 15 24 25 30 60", "25"), ("GIF frame rate (fps)", "2 4 8 10 15", "4")):
        if selects.get(label) != (options.split(), chosen):
            bad.append(f"{label}: {selects.get(label)}, not {options} with {chosen} chosen")
    drawn = {}
    for n in range(1, 9):
        use(t, "range", "Trusted node hop count", bad, str(n))
        drawn[n], said = t.js("(() => { const f = document.querySelector('#paper-flow-topology-svg'); return [f.querySelectorAll('*').length, f.textContent]; })()")
        rest = re.search(r"(\d+) more trusted nodes", said)
        if (int(rest[1]) if rest else 0) != (n - 1 if n > 2 else 0):
            bad.append(f"{n} trusted nodes chosen, the figure says {rest[0] if rest else 'nothing of more'}")
        if (got := json_of(saved(t, "JSON", bad), "paper-data-exchange", bad).get("hop_count")) != n:
            bad.append(f"{n} trusted nodes chosen, hop_count is {got}")
    if not drawn[1] < drawn[2]:
        bad.append(f"two trusted nodes are drawn with {drawn[2]} parts, one with {drawn[1]}")
    return f"{drawn[1]} and {drawn[2]} parts for one and two, {drawn[8]} for eight"


def says(t: Tabs, bad: list[str], what: str, *words: str, timeout_s: float = 30) -> list[str]:
    """The page's lines once each of `words` stands in one of them; the words that never come are reported."""
    lines = until(t, LINES_JS, lambda ls: all(any(w in x for x in ls) for w in words), timeout_s)
    bad += [f"{what}: the page does not say {w!r}" for w in words if not any(w in x for x in lines)]
    return lines


def values_physics(t: Tabs, bad: list[str]) -> str:
    """/physics: TNO's two copies come from the site itself, give TNO's own value and pass their judged test again in a worker; for other decoys nothing is computed."""
    t.go("/physics")
    cell, worst = "SKR (bits/pulse) \u00b7 TNO copy", 0.0
    for nu2, km, mu, rate in (("0", "10", "0.5", "2.571e-2"), ("0.01", "50", "0.9", "3.858e-3")):
        for label, value in (("\u03bd\u2082 (decoy 2)", nu2), ("Link length (km)", km), ("\u03bc (signal)", mu)):
            use(t, "number", label, bad, value)
        use(t, "button", "Load TNO's model for", bad)
        lines = says(t, bad, f"the copy for a second decoy of {nu2}", "both files matching their SHA-256")
        got = lines[lines.index(cell) + 1] if cell in lines else None
        if got != rate:
            bad.append(f"at {km} km, {mu} and {nu2} the copy gives {got}, TNO's package {rate}")
        use(t, "button", "Re-run its judged test in this browser", bad)
        table = until(t, CELLS_JS.replace("__HEAD__", '["Judged", "This browser"]'), bool, 40)
        bad += [f"the judged test, run again: {r}" for r in table[1:-1] if r[0] != "Time a point" and r[1] != r[2]]
        off = [float(x) for x in re.findall(r"\d\.\de-\d+", table[-1][0])] if table else []
        worst = max([worst, *off])
        if not off or worst > 1e-11:
            bad.append(f"the judged test, run again, is {worst} from SciPy's values: {table[-1:]}")
    use(t, "number", "\u03bd\u2082 (decoy 2)", bad, "0.02")
    says(t, bad, "a second decoy of 0.02", "Not computed: the copies were made for the decoys")
    return f"both copies give TNO's rate, and SciPy's within {worst:.0e}"


def values_ca(t: Tabs, bad: list[str]) -> str:
    """/ca: Go's checkpoint passes under both keys and not with one digit changed; ACME renews by RFC 9773, at the time picked or at once, and a CAA record can forbid the certificate."""
    t.go("/ca")
    bad += choose_view(t, "Merkle trees")
    use(t, "button", "Load the copy of", bad)
    says(t, bad, "Go's checkpoint", "74850207", "ML-DSA-44: verifies, signed at 2026-12-25 13:53:18 UTC", "Ed25519: verifies", "Both keys pass, as the go command requires.")
    use(t, "button", "Change one digit of the tree size", bad)
    says(t, bad, "one digit changed", "74850208", "ML-DSA-44: refused, invalid signature", "Ed25519: refused, invalid signature", "this checkpoint is refused")
    use(t, "button", "Put the digit back", bad)
    says(t, bad, "the digit put back", "74850207", "Both keys pass, as the go command requires.")
    bad += choose_view(t, "ACME")
    use(t, "select", "After the ACME certificate", bad, "renew")
    says(t, bad, "a renewal", "The server suggested renewing it from", "Time the client picked", "The new certificate's identifier", "certificate replaced")
    use(t, "select", "After the ACME certificate", bad, "revoke-renew")
    lines = says(t, bad, "a renewal after a revocation", "Window after the revocation", "explanationURL", "renews at once", "certificate replaced")
    window = next((re.findall(r"20\d\d-\d\d-\d\dT[\d:.]+Z", x) for x in lines if x.startswith("Window after the revocation")), [])
    if len(window) != 3 or not window[0] < window[1] < window[2]:
        bad.append(f"after the revocation the window does not end before it was asked for: {window}")
    use(t, "select", "After the ACME certificate", bad, "none")
    got = "The client got the certificate for lab.example"
    says(t, bad, "without a renewal", got)
    for kind, label, value, back in (("select", "CAA accounturi", "other", "this"), ("select", "CAA validationmethods", "dns-01", "http-01"), ("select", "CAA issue names", "other", "this"),
                                     ("checkbox", "and a critical property this CA does not know", None, None)):
        use(t, kind, label, bad, value)
        says(t, bad, f"{label} {value or 'ticked'}", "The server refused the finalize request: caa", "No certificate reached the client.")
        use(t, kind, label, bad, back)
        says(t, bad, f"{label} set back", got)
    return "Go's two keys, two renewals, four CAA records that forbid"


def values_interop(t: Tabs, bad: list[str]) -> str:
    """/interop: each choice shows as many rows as it says, the choices of a filter share the comparisons out among them, and every upstream report opens on GitHub in a tab of its own."""
    t.go("/interop")
    said = re.compile(r"(\d+) comparisons with \d+ implementations and test suites; \d+ known differences, (\d+) of them linked .* Showing (\d+)\.")
    count = "document.querySelectorAll('main table tbody tr').length"
    def now() -> tuple[int, int, int]:
        m = next((m for x in t.js(LINES_JS) if (m := said.match(x))), None)
        return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)
    total, linked, shown = now()
    links = t.js("[...document.querySelectorAll('main table a')].filter((a) => a.target === '_blank' && /noreferrer/.test(a.rel) && /^https:\\/\\/github\\.com\\/[^/]+\\/[^/]+\\/(issues|pull|discussions)\\/\\d+/.test(a.href)).length")
    if not total or total != shown or total != t.js(count) or links != linked:
        bad.append(f"it says {total} comparisons, {shown} shown and {linked} with a report; the table has {t.js(count)} rows and {links} links to reports")
    for label in ("Lab", "Who reads whom"):
        rows = {}
        for option in (control(t, "select", label) or {"options": []})["options"]:
            use(t, "select", label, bad, option)
            rows[option] = t.js(count)
            if rows[option] != now()[2] or not rows[option]:
                bad.append(f"{label} at {option}: {rows[option]} rows, and it says {now()[2]}")
        use(t, "select", label, bad, "all")
        if sum(n for option, n in rows.items() if option != "all") != total:
            bad.append(f"{label}: the choices have {rows} rows, together not {total}")
    return f"{total} comparisons, {links} reports"


def values_receiver(t: Tabs, bad: list[str]) -> str:
    """/cv-qkd: a receiver driven outside its range hides the noise and the check discards the block; with no offset the estimate is the channel's and the check passes; off, the run is the one it was."""
    t.load("/cv-qkd?seed=7")  # the same draws each time: the noise that is left is so small that another seed can put it below zero
    t.call("settle")
    label = "Drive Bob's simulated receiver outside its linear range"
    def block() -> dict[str, list[float]]:
        use(t, "button", "Step", bad)
        says(t, bad, "one block", "Block 1:")
        rows = [x.split("\t") for x in t.js(LINES_JS) if re.match(r"(Transmittance T|Excess noise \u03be \(SNU at the channel input\)|Bits this block)\t", x)]
        return {name.split(" \u03be")[0]: [float(m[0].replace(",", "")) for c in cells if (m := re.match(r"-?\d[\d.,]*", c))] for name, *cells in rows}
    plain = "Block 1: T estimated"
    use(t, "button", "Step", bad)
    before = next((x for x in says(t, bad, "a run without the model", plain) if x.startswith(plain)), "")
    use(t, "checkbox", label, bad)
    driven = block()
    lines = says(t, bad, "driven outside its range", "the check discards the block", "not reached in this block")
    out = next((m for x in lines if (m := re.search(r"([\d,]+) of Bob's ([\d,]+) values are outside", x))), None)
    if not out or not 0.5 < int(out[1].replace(",", "")) / int(out[2].replace(",", "")) < 1:
        bad.append(f"driven outside its range, most values are outside the check's interval, and it says {out and out[0]!r}")
    (seen, real), (noise, true_noise), (bits, true_bits) = (driven.get(k, [0, 0]) for k in ("Transmittance T", "Excess noise", "Bits this block"))
    if not (0 < seen < 0.8 * real and abs(noise) < 0.05 * true_noise and bits > 0 and true_bits == 0):
        bad.append(f"driven outside its range the estimates do not hide the channel: {driven}")
    use(t, "number", "Offset pushing his values", bad, "0")
    level = block()
    says(t, bad, "no offset", "the check passes", "no key")
    if abs(level.get("Transmittance T", [0, 1])[0] - real) > 0.005 or abs(level.get("Excess noise", [0])[0] - true_noise) > 0.05:
        bad.append(f"with no offset the estimates are not the channel's: {level}")
    use(t, "checkbox", label, bad)
    use(t, "button", "Step", bad)
    after = next((x for x in says(t, bad, "the model off again", plain) if x.startswith(plain)), "")
    if after != before:
        bad.append(f"with the model off again block 1 is another: {before[:90]!r}, {after[:90]!r}")
    return f"T {seen} for {real}, noise {noise} for {true_noise}"


#: Put a text into the file chooser whose label begins so, as a reader's file.
FILE_JS = """((label, name, text) => { const i = [...document.querySelectorAll('main input[type=file]')].find((x) => (x.closest('label')?.innerText || x.getAttribute('aria-label') || '').trim().startsWith(label));
  if (!i) return 'no file chooser'; const d = new DataTransfer(); d.items.add(new File([text], name)); i.files = d.files; i.dispatchEvent(new Event('change', { bubbles: true })); return 'ok'; })(__ARGS__)"""


def values_cms(t: Tabs, bad: list[str]) -> str:
    """/pki: one message signed by five keys, detached, bound and time-stamped: each SignerInfo has its result, one unsupported key is not a failure, and the file read back needs its content."""
    t.go("/pki")
    for label in ("ML-DSA-65", "SLH-DSA-SHA2-128f", "ECDSA P-256", "Ed25519", "Detached", "Bind", "Time-stamp"):
        use(t, "checkbox", label, bad)
    use(t, "button", "Sign with", bad)
    unsupported = "Nothing fails, but a SignerInfo cannot be checked here (unsupported), so it does not verify."
    lines = says(t, bad, "five signers", "5 SignerInfos", unsupported, "content given beside it (detached)")
    each = [x for x in lines if re.match(r"SignerInfo \d: ", x)]
    if len(each) != 5 or sum(x.endswith(": verified") for x in each) != 4 or not any("Ed25519" in x and ": unsupported" in x for x in each):
        bad.append(f"five signers: {[x[:80] for x in each]}")
    tokens = [x.split("\t")[1] for x in lines if x.startswith("time-stamp token 1 verifies\t")]
    if tokens != ["passes"] * 5:
        bad.append(f"the time stamps: {tokens}")
    pem = next((f["text"] for f in saved(t, "Download the SignedData (PEM)", bad).values()), "")
    if (done := t.js(FILE_JS.replace("__ARGS__", ", ".join(json.dumps(x) for x in ("SignedData", "signed.pem", pem))))) != "ok":
        bad.append(f"the SignedData cannot be given back: {done}")
    says(t, bad, "the file without its content", "neither carried nor given")
    use(t, "checkbox", "Ed25519", bad)
    use(t, "button", "Sign with", bad)
    says(t, bad, "without the unsupported key", "4 SignerInfos", "It verifies: every SignerInfo does.")
    return f"{len(each)} signers, {len(pem)} characters read back"


def values_seed(t: Tabs, bad: list[str]) -> str:
    """/bb84 names the seed it drew: at the address it gives, the first round is the same one again."""
    def first(href: str) -> tuple[str, str]:
        t.load(href)
        t.call("settle")
        use(t, "button", "Step", bad)
        line = until(t, RUN_LINE_JS, lambda v: re.match(r"Round \d+:", v), 20)
        return line, next((x for x in t.js(LINES_JS) if x.startswith("Seed ")), "")
    line, seed = first("/bb84")
    given = re.search(r"add (\?seed=\d+) to the address", seed)
    if not given:
        bad.append(f"the page does not name its seed: {seed!r}")
        return ""
    again, pinned = first("/bb84" + given[1])
    if again != line or "pinned by ?seed= in the address" not in pinned:
        bad.append(f"at {given[1]} the first round is {again[:70]!r}, and it was {line[:70]!r}; {pinned[:60]!r}")
    engine = next((x for x in t.js(LINES_JS) if "pulses/s" in x), "")
    if not re.search(r"(Worker \(CPU\)|WASM \(Rust, \d+ B\)|WebGL2 \(GPGPU\)|WebGPU \(compute shader\)) \u00b7 [\d.]+[kMG]? pulses/s", engine):
        bad.append(f"the badge does not name the engine: {engine!r}")
    t.load("/bb84?seed=7")
    for _ in range(30):
        before = t.js(RUN_LINE_JS)
        use(t, "button", "Step", bad)
        until(t, RUN_LINE_JS, lambda v, b=before: v != b)
    j = json_of(saved(t, "JSON", bad), "bb84", bad)
    c, qber = j["channel"], j["qber_history"]
    clicks = 1 - math.exp(-c["mu"] * c["detectorEfficiency"] * 10 ** (-c["fiberAttenuationDbPerKm"] * c["linkLengthKm"] / 10))
    want = (c["Y0"] / 2 + c["eD"] * clicks) / (c["Y0"] + clicks)  # docs/keyrate.md section 2's E_mu
    mean, spread = statistics.mean(qber), statistics.stdev(qber)
    if len(set(qber)) != 30 or abs(mean - want) > 4 * spread / 30 ** 0.5:
        bad.append(f"thirty rounds: {len(set(qber))} different error rates, on average {mean:.6f}, where the channel gives {want:.6f}, spread {spread:.6f}")
    if wrong := [f["i"] for f in j["frames"] if f["basis_match"] != (f["alice_basis"] == f["bob_basis"])]:
        bad.append(f"frames {wrong} say the bases match where they do not, or the other way round")
    return f"{given[1]}, {engine.strip()}; thirty rounds {mean:.6f}, the formula {want:.6f}; {sphere(t, bad)}"


def sphere(t: Tabs, bad: list[str]) -> str:
    """/bb84's four polarisations on the sphere (row 4.4d.14): the review's numbers, and the places of the drawing calculated here once more."""
    t.go("/bb84")
    says = lambda: next((x for x in t.js(LINES_JS) if x.startswith("Over the four states ")), "")  # noqa: E731
    point = "(() => { const c = document.querySelector('#bb84-sphere-svg [data-point]'); return c ? [Number(c.getAttribute('cx')), Number(c.getAttribute('cy'))] : null; })()"
    press = "[...document.querySelectorAll('main button')].filter((b) => b.title === '__TITLE__')[0].click()"
    step, reset = (press.replace("__TITLE__", x) for x in ("Show the next step of one polarisation", "Reset the replay of one polarisation to before its first step"))

    def places(where: str, turn: float, states: dict[str, tuple[float, float, float]]) -> None:
        """Each mark stands where the sphere, turned by `turn` degrees and seen from 19.5 above, has it."""
        cx, cy, r = t.js("(() => { const c = document.querySelector('#bb84-sphere-svg > circle'); return ['cx', 'cy', 'r'].map((k) => Number(c.getAttribute(k))); })()")
        a, up = math.radians(turn), math.radians(19.5)
        for name, (x, y, z) in states.items():
            want = (cx + r * (math.cos(a) * x + math.sin(a) * y), cy - r * (z * math.cos(up) + (math.cos(a) * y - math.sin(a) * x) * math.sin(up)))
            got = t.js(point) if name == "point" else t.js(f"(() => {{ const g = document.querySelector('#bb84-sphere-svg [data-state=\"{name}\"]'), b = g.querySelector('line, path').getBBox(); return [b.x + b.width / 2, b.y + b.height / 2]; }})()")
            if not got or math.dist(got, want) > (0.2 if name == "point" else 3):
                bad.append(f"{where}: {name} stands at {got}, and belongs at {[round(v, 1) for v in want]}")

    marks = {"horizontal": (1.19, 0, 0), "vertical": (-1.19, 0, 0), "diagonal": (0, 1.19, 0), "antidiagonal": (0, -1.19, 0), "right circular": (0, 0, 1.13), "left circular": (0, 0, -1.13)}
    c40, s40 = math.cos(math.radians(40)), math.sin(math.radians(40))
    places("as it opens", 15, {**marks, "point": (-s40, c40, 0)})
    row = t.js("[...document.querySelectorAll('main tr')].filter((r) => r.cells[0].innerText === 'horizontal' && r.cells.length === 5).map((r) => [...r.cells].map((c) => c.innerText))[0]")
    if row != ["horizontal", f"{c40:.3f}", f"{s40:.3f}", "0.000", "11.7 %"]:
        bad.append(f"turned by 40 degrees, horizontal light arrives as {row}")
    use(t, "range", "Turn the view", bad, "90")
    places("turned by the reader", 105, {**marks, "point": (-s40, c40, 0)})
    if t.js("(document.querySelector('[data-testid=sphere-turn]') || {}).innerText") != "turned by 90\u00b0 to the right":
        bad.append("it does not say how the sphere is seen")
    use(t, "range", "Turn the view", bad, "0")
    for way, want in (("nothing", ("states 0.0 %",)), ("resend", ("states 25.0 %", "Eve can name 75.0 %", "is 0.500 bit")), ("between", ("states 25.0 %", "Eve can name 85.4 %", "is 0.399 bit")), ("shrink", ("states 11.0 %",))):
        use(t, "select", "On the way", bad, way)
        bad += [f"on the way {way!r}: it says {says()!r}, without {w!r}" for w in want if w not in says()]
        places(f"on the way {way!r}", 15, {"point": {"nothing": (0, 1, 0), "resend": (0, 0.5, 0), "between": (0.5, 0.5, 0), "shrink": (0, 0.78, 0)}[way]})
        chances = sorted(t.js("[...document.querySelectorAll('#bb84-sphere-svg [data-jump] text')].map((x) => x.textContent)"))
        if chances != {"resend": ["25 %", "25 %", "50 %"], "between": ["15 %", "85 %"]}.get(way, []):
            bad.append(f"on the way {way!r}, Eve's photons go to {chances}")
    use(t, "range", "Error the probe leaves", bad, "20")
    if "states 20.0 %" not in says():
        bad.append(f"a probe that leaves 20 %: it says {says()!r}")
    use(t, "select", "On the way", bad, "turn")
    for axis, degrees, want, at in (("circular", "180", "states 100.0 %", (0, -1, 0)), ("HV", "180", "states 50.0 %", (0, -1, 0)), ("HV", "90", "states 25.0 %", (0, 0, 1)), ("circular", "90", "states 50.0 %", (-1, 0, 0))):
        use(t, "select", "How", bad, axis)
        use(t, "range", "Angle on the sphere", bad, degrees)
        if want not in says():
            bad.append(f"turned by {degrees} degrees ({axis}): it says {says()!r}, without {want!r}")
        places(f"turned by {degrees} degrees ({axis})", 15, {"point": at})
    ways = {}
    for asked in ("", "reduce"):
        t.cdp.send("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-reduced-motion", "value": asked}] if asked else []}, session=t.s)
        t.load("/bb84")
        end = t.js(point)
        t.js(reset)
        gone = t.js(point)
        t.js(step)
        time.sleep(0.2)
        start = t.js(point)
        t.js(step)
        seen = [t.js(point) for _ in range(30) if time.sleep(0.04) is None]
        ways[asked] = len({tuple(x) for x in seen})
        if gone is not None or start == end or until(t, point, lambda v, end=end: v == end, 5) != end:
            bad.append(f"motion {asked or 'as usual'}: before the first step the point is at {gone}, sent at {start}, and at the end at {t.js(point)}, not {end}")
    t.cdp.send("Emulation.setEmulatedMedia", {"features": []}, session=t.s)
    if ways[""] < 5 or ways["reduce"] != 1:
        bad.append(f"after the Step that moves it the point was at {ways['']} places, and with reduced motion at {ways['reduce']}")
    # The measured drift below it (row 4.4d.15), against the file's own points.
    data = json.loads((ROOT / "services/webui-frontend/src/lib/sim/polarisationDrift.json").read_text(encoding="utf-8"))
    drift = lambda: t.js("(document.querySelector('[data-testid=drift-says]') || {}).innerText") or ""  # noqa: E731
    for fibre, line in data["lines"].items():
        use(t, "select", "Fibre", bad, fibre)
        for hour, h in line["hours"].items():
            use(t, "select", "The hour", bad, hour)
            for minutes in ("0", "5"):
                use(t, "select", "Bob sets his polarisers", bad, minutes)
                p, each = h["points"], 6 * int(minutes) or len(h["points"])
                wrong = [100 * (1 - min(1, sum(a * b for a, b in zip(p[i - i % each], v)))) / 2 for i, v in enumerate(p)]
                got = [float(x) for x in re.findall(r"([\d.]+) %", drift())]
                want = (sum(wrong) / len(wrong), max(wrong))
                if len(got) != 2 or any(abs(a - b) > (0.0051 if b < 1 else 0.051) for a, b in zip(got, want)) or h["began"] not in drift():
                    bad.append(f"{fibre}, {hour}, set every {minutes} minutes: it says {drift()!r}, and the points give {want[0]:.2f} % and {want[1]:.2f} %")
        drawn = t.js("[...document.querySelectorAll('#bb84-drift-chart-svg [data-curve]')].map((c) => c.getAttribute('d').split('L').length)")
        use(t, "select", "Lines of the chart", bad, "gusts")
        by_gust = t.js("[...document.querySelectorAll('#bb84-drift-chart-svg [data-curve]')].map((c) => c.getAttribute('d').split('L').length)")
        use(t, "select", "Lines of the chart", bad, "day")
        by_day = t.js("[...document.querySelectorAll('#bb84-drift-chart-svg [data-curve]')].map((c) => c.getAttribute('d').split('L').length)")
        use(t, "select", "Lines of the chart", bad, "lines")
        if (drawn, by_gust, by_day) != ([13] * len(data["lines"]), [13] * len(line["gusts"]["by"]), [13, 13]):
            bad.append(f"{fibre}: the chart has lines of {drawn} points, by the gusts {by_gust}, and by the hour of the day {by_day}")
    tracking(t, bad, data)
    swaying(t, bad, data)
    in_3d = drawn_in_3d(t, bad, "span", "The span, drawn", "Turn the span", 61, ("Logs", "JSON", "CSV"), "bb84-sway")
    undersea(t, bad)
    return f"the sphere's marks in their places; the measured hours as in the file; the key left by the interval as the Python rate has it; five undersea lines; the span drawn {'in 3D' if in_3d else 'flat'}"


def tracking(t: Tabs, bad: list[str], data: dict) -> None:
    """/bb84, how often Bob must correct (row 4.4d.16): the table and the sentence, calculated once more with the KME's own rate."""
    spec = importlib.util.spec_from_file_location("skr", ROOT / "services/bb84-kme/app/backends/_skr.py")
    skr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(skr)
    names = {1: "second", 60: "minute"}

    def rate(e: float, km: int) -> float:  # config/qkd_params.yaml's settings, and the dead time as asymptoticBpsForLink takes it
        eta, y0 = 0.2 * 10 ** (-0.02 * km), 100 / 1e9
        return skr.asymptotic_skr_per_pulse(Y0=y0, eta_total=eta, e_d=e, mu=0.5, nu1=0.1, nu2=0.0, f_EC=1.16) / (1 + skr.gain_Qmu(y0, eta, 0.5) * 1e9 * 4.5e-8 / 2)

    fibres = [(data["lines"][line]["tracked"]["by"], km) for line, km in (("sundhausen-erfurt", 70), ("sundhausen-nordhausen", 71))]
    waits = [every for every, _, _ in fibres[0][0]]
    single = lambda e, _: max(0.0, 1 - 2.16 * skr.H2(min(e, 0.5)))  # noqa: E731
    for lost in (0, 1, 10, 180):
        use(t, "select", "A correction stops the key for", bad, str(lost))
        decoy, ideal = ([[100 * sum(r(0.015 + 0.97 * w / 100, km) for w in parts) / len(parts) / r(0.015, km) * every / (every + lost) for every, _, parts in by] for by, km in fibres] for r in (rate, single))
        rows = t.js("[...document.querySelectorAll('main table')].filter((x) => x.rows[0].cells[0].innerText === 'Key between two corrections').flatMap((x) => [...x.tBodies[0].rows]).map((r) => [...r.cells].map((c) => parseFloat(c.innerText)))")
        want = [[*(by[i][1] for by, _ in fibres), *(d[i] for d in decoy)] for i in range(len(waits))]
        if len(rows) != len(want) or any(abs(a - b) > (0.51 if k > 1 else 0.0051 if b < 1 else 0.051) for row, w in zip(rows, want) for k, (a, b) in enumerate(zip(row[1:], w))):
            bad.append(f"a correction that takes {lost} s: the table has {rows}, and the file and the Python rate give {[[round(v, 2) for v in w] for w in want]}")
        for kind, shares in (("curve", decoy), ("single", ideal)):  # drawn as shares: the line of 0 at the bottom of the chart and that of 100 at its top
            drawn = t.js(f"""(() => {{ const s = document.querySelector('#bb84-tracking-chart-svg'), y = (v) => Number([...s.querySelectorAll('g > text')].find((x) => x.textContent === v).previousSibling.getAttribute('y1')), zero = y('0'), all = y('100');
              return [...s.querySelectorAll('[data-{kind}]')].map((c) => c.getAttribute('d').slice(1).split('L').map((p) => 100 * (zero - Number(p.split(' ')[1])) / (zero - all))); }})()""")
            if len(drawn) != 2 or any(len(a) != len(b) or max(abs(x - y) for x, y in zip(a, b)) > 0.1 for a, b in zip(drawn, shares)):
                bad.append(f"a correction that takes {lost} s: the lines of {kind} stand at {drawn}, not at {[[round(v, 1) for v in x] for x in shares]}")
        said = t.js("(document.querySelector('[data-testid=tracking-says]') || {}).innerText") or ""
        for values in decoy:
            e = waits[values.index(max(values))]
            unit = names.get(e) or (f"{e} seconds" if e < 60 else f"{e // 60} minutes")
            if f"after every {unit} of key on the line" not in said:
                bad.append(f"a correction that takes {lost} s: it says {said!r}, and the most is left after every {unit}")
    use(t, "select", "A correction stops the key for", bad, "0")


def undersea(t: Tabs, bad: list[str]) -> None:
    """/bb84, the same setting on five undersea lines (row 4.4d.18): the table of all lines, each replay's last step, the sentence and the curves, calculated once more from the two files."""
    sea, land = (json.loads((ROOT / f"services/webui-frontend/src/lib/sim/{n}.json").read_text(encoding="utf-8"))["lines"] for n in ("polarisationSea", "polarisationDrift"))
    percent = lambda v: f"{v:.3f} %" if v < 0.1 else f"{v:.2f} %" if v < 1 else f"{v:.1f} %"  # noqa: E731
    after = lambda v, age: next((percent(r[1]) for r in v["error"] if r[0] == age), "not measured")  # noqa: E731
    past = [next(h for h, e in enumerate(v["by_hour"], 1) if e > 11) for v in sea.values()]
    at = [[after(v, m) for m in (5, 60, 720, 1440, 43200)] + [f"{h} hour{'s' * (h > 1)}"] for v, h in zip(sea.values(), past)] + [[after(v, 60 * m) for m in (5, 60, 720, 1440, 43200)] + ["5 minutes"] for v in land.values()]
    rows = t.js("[...document.querySelectorAll('main table')].filter((x) => x.rows[0].cells[0].innerText === 'Wrong on average after').flatMap((x) => [...x.tBodies[0].rows]).map((r) => [...r.cells].slice(1).map((c) => c.innerText))")
    if rows != at:
        bad.append(f"the table of the lines has {rows}, and the files give {at}")
    said, first = t.js("(document.querySelector('[data-testid=sea-says]') || {}).innerText") or "", sorted(next(r[1] for r in v["error"] if r[0] == 5) for v in sea.values())
    for want in (f"{percent(first[0])} to {percent(first[-1])}", *(after(v, 300) for v in land.values()), f"within {min(past)} hour", f"to {max(past)} hours"):
        if want not in said:
            bad.append(f"the sentence on the undersea lines does not have {want}: {said!r}")
    for line, v in sea.items():
        use(t, "select", "Undersea line", bad, line)
        w, x, y, z = v["replay"]["turns"][-1]
        step = f"{100 * (y * y + z * z):.1f} % of the bits wrong in H/V and {100 * (x * x + z * z):.1f} % in the diagonal basis"
        if step not in t.js("document.querySelector('main').innerText"):
            bad.append(f"{line}: its replay does not end with {step!r}")
        # The chosen line is the one in colour, the last of the grey ones drawn before it, and the period of the turning Earth is marked for the two lines to Catania.
        drawn = t.js("['hours', 'ages'].map((k) => { const c = [...document.querySelectorAll(`#bb84-sea-${k}-svg [data-curve]`)], n = {}; c.forEach((e) => { n[e.getAttribute('stroke')] = (n[e.getAttribute('stroke')] ?? 0) + 1; }); "
                     f"const own = c.find((e) => e.dataset.curve === {json.dumps(line)}); return [c.length, n[own.getAttribute('stroke')], Math.max(...Object.values(n)), own.getAttribute('stroke')]; }})")
        marks = t.js("document.querySelectorAll('#bb84-sea-hours-svg [data-earth]').length")
        if [d[:3] for d in drawn] != [[5, 1, 4], [7, 1, 4]] or drawn[0][3] != drawn[1][3] or marks != 3 * line.endswith("catania"):
            bad.append(f"{line}: curves {drawn} (all, in the colour of the chosen one, grey, and that colour) and {marks} marks of the period")


def swaying(t: Tabs, bad: list[str], data: dict) -> None:
    """/bb84, how the light sways and for how long Bob should look (row 4.4d.17): the marks and the sentences, calculated once more from the file."""
    for line, sway in ((n, v["sway"]) for n, v in data["lines"].items()):
        use(t, "select", "The swaying fibre", bad, line)
        marks, curves = t.js("[...document.querySelectorAll('#bb84-sway-chart-svg [data-peak]')].map((g) => Number(g.dataset.peak))"), t.js("document.querySelectorAll('#bb84-sway-chart-svg [data-curve]').length")
        said, first = t.js("(document.querySelector('[data-testid=sway-says]') || {}).innerText") or "", min(range(len(sway["hz"])), key=lambda i: (sway["hz"][i] < sway["peaks"][0], sway["hz"][i]))
        grown = sway["by"][-1]["deg_per_root_hz"][first] / sway["by"][0]["deg_per_root_hz"][first]
        if marks != sway["peaks"] or curves != len(sway["by"]) or any(f"{p:.2f} times a second (once in {1 / p:.1f} s)" not in said for p in sway["peaks"]) or f"is {grown:.0f} times as high" not in said:
            bad.append(f"{line}: {marks} are marked over {curves} curves, and it says {said!r}; the file has {sway['peaks']}, and {grown:.1f}")
    looks = next(iter(data["lines"].values()))["looked"]["look"]
    says = lambda s: f"{s} second{'s' if s > 1 else ''}" if s < 60 else f"{s // 60} minute{'s' if s > 60 else ''}"  # noqa: E731
    for k, every in enumerate((1, 10, 60)):
        use(t, "select", "Bob corrects", bad, str(every))
        for light in (0, 1000, 100, 10):
            use(t, "select", "The light for it", bad, str(light))
            want = []
            for v in data["lines"].values():
                w = [e / 100 for e in v["looked"]["by"][k][1]]
                miss = [1.2 / (light * s) if light else 0.0 for s in looks]
                want.append([None if m > 0.1 else 100 * (a + (1 - 2 * a) * m) for a, m in zip(w, miss)])
            rows = t.js("[...document.querySelectorAll('main table')].filter((x) => x.rows[0].cells[0].innerText === 'Bob looks for').flatMap((x) => [...x.tBodies[0].rows]).map((r) => [...r.cells].slice(1).map((c) => c.innerText))")
            shown = [["too few photons" if v[i] is None else v[i] for v in want] for i in range(len(looks))]
            same = len(rows) == len(shown) and all(a == b if isinstance(b, str) else abs(float(a.split()[0]) - b) < 0.0051 for row, w in zip(rows, shown) for a, b in zip(row, w))
            said = t.js("(document.querySelector('[data-testid=look-says]') || {}).innerText") or ""
            best = [says(min((e, s) for e, s in zip(v, looks) if e is not None)[1]) for v in want]
            if not same or f"looks for {best[0]} on the line to Erfurt" not in said or f"for {best[1]} on the line to Nordhausen" not in said:
                bad.append(f"every {every} s, {light or 'a laser'}: the table has {rows}, not {shown}, and it says {said!r}, not {best}")


VALUE_CASES = {"/qkd-protocols": values_protocols, "/protocol-lab": values_lab, "/pqc": values_pqc, "/paper-flow": values_hops, "/physics": values_physics, "/ca": values_ca, "/interop": values_interop, "/vpn": values_vpn, "/tls": lambda t, bad: f"{values_shipped(t, bad)}; {values_both_ends(t, bad)}",
               "/cv-qkd": values_receiver, "/pki": values_cms, "/bb84": values_seed}


def check_values(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    print("values: what a page prints when a choice or an input changes")
    for href, case in VALUE_CASES.items():
        if href not in menu:
            continue
        bad: list[str] = []
        try:
            note = case(t, bad)
            rep.check(f"values, {href}", bad + t.problems(), note)
        except Hung as e:
            rep.check(f"values, {href}", [*bad, f"the page stopped answering ({e})"])
            t.reopen(href)


# --- breaks: every button that breaks something in a lab -------------------------------------------------------------

#: The labs' sections with such buttons: the page, its tab, how the section's heading begins, what to do first (a button, or a select and its value),
#: the buttons in it that break nothing, and how many are left. The verdict of each is held by the lab's own unit tests; here a browser presses it.
COMPOSITE_END = ("End-entity algorithm", "id-MLDSA44-ECDSA-P256-SHA256")
BREAKS: tuple[tuple[str, str, str, tuple[tuple[str, ...], ...], str, int], ...] = (
    ("/pki", "", "Break it", (("Root algorithm", COMPOSITE_END[1]),), "", 10),
    ("/pki", "", "Sign a message as CMS", (COMPOSITE_END, ("Sign with",)), "Sign with|Download", 11),
    ("/dnssec", "", "Break it", (), "", 11),
    ("/dnssec", "", "SSH host keys in the zone", (), "Offer the host's own key", 1),
    ("/ca", "Hierarchy and checks", "Break the OCSP exchange", (), "", 7),
    ("/ca", "Hierarchy and checks", "Break it", (), "", 10),
    ("/ca", "CMP", "Break the exchange", (), "", 7),
    ("/ca", "CMP", "Break the PBMAC1 exchange", (), "", 10),
    ("/ca", "ACME", "Break the ACME exchange", (), "", 15),
    ("/ca", "Key in a token", "Ask the token for what it must refuse", (), "", 6),
    ("/ca", "Merkle trees", "Break the site's certificate", (), "", 5),
    ("/ca", "Merkle trees", "The log's checkpoint as a signed note", (), "Save|Load", 8),
    ("/ca", "Merkle trees", "Break the exchange with the LDP", (), "", 12),
)
#: What the page says when something was refused, and the two buttons after which it rightly takes what it got, with what it says then.
REFUSED = re.compile(r"\bfails?\b|\bfailing\b|\brefuse[sd]?\b|\bstopped at\b|\bnot the host's\b|\bdo(?:es)? not (?:match|verify)\b", re.I)
TAKEN = {"Send a new order with a nonce already used": "2 failing", "The same, and the LDP rewrites the list to make it a landmark": "The draft leaves this open"}
LINES_JS = "((document.querySelector('main') || {}).innerText || '').split('\\n').map((l) => l.trim()).filter(Boolean)"
SECTION_JS = """((head) => { const h = [...document.querySelectorAll('main h2, main h3, main h4')].find((x) => x.getClientRects().length && x.innerText.trim().startsWith(head));
  const p = h && (h.closest('section') || h.parentElement); return p ? [...p.querySelectorAll('button')].filter((b) => b.getClientRects().length && !b.disabled).map((b) => b.innerText.trim()) : null; })(__HEAD__)"""


def check_breaks(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    """Each button that breaks something is pressed: the page then says that it was refused, and where it names what it expected, that is what happened; put back, nothing is refused."""
    print("breaks: every button of the labs that breaks something")
    for href, tab, head, first, others, count in BREAKS:
        if href not in menu:
            continue
        bad: list[str] = []
        pressed = 0
        try:
            t.load(href)  # a document of its own: what one section broke must not reach the next
            t.call("settle")
            bad += choose_view(t, tab) if tab else []
            for label, *value in first:
                use(t, "select" if value else "button", label, bad, *value)
            until(t, SECTION_JS.replace("__HEAD__", json.dumps(head)), bool, BUSY_S)  # some are made ready by work that goes on after the page has settled
            base = t.js(LINES_JS)
            names = [b for b in t.js(SECTION_JS.replace("__HEAD__", json.dumps(head))) or [] if not (others and re.match(others, b))]
            back = [b for b in names if re.fullmatch(r"Put (?:it|the .+) back", b)]
            # Whole again before the next: two buttons can lead to the same words, and what stands on the page must be this one's doing.
            again = back[0] if back else next((label for label, *value in reversed(first) if not value), None)
            for name in [b for b in names if b not in back]:
                key = next((c["key"] for c in reversed(t.call("controls")) if c["kind"] == "button" and c["text"].strip() == name), None)
                if key is None or (done := t.call("press", key)) != "ok":
                    bad.append(f"{name!r} cannot be pressed: {'no such control' if key is None else done}")
                    continue
                t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
                pressed += 1
                new = [x for x in t.js(LINES_JS) if x not in base]
                taken = next((says for start, says in TAKEN.items() if name.startswith(start)), None)
                if not any(taken in x if taken else REFUSED.search(x) for x in new):
                    bad.append(f"{name!r}: the page does not say {taken or 'that anything was refused'!r}, new lines: {new[:2]}")
                for said, expected in (m.groups() for x in new if (m := re.match(r"(.*?) ?\(expected: (.+?)\)\.?$", x))):
                    want = re.sub(r".*(?=failinfo)", "", expected.lower().rstrip(".").replace("stops at", "stopped at"))  # the line says it itself (CMP: its failInfo), or the row of that check fails
                    if (want not in said.lower() and not any(x.lower().startswith(want) and "\tfails" in x for x in new)
                            and not (want.startswith("accepted") and "accepts it" in said)):
                        bad.append(f"{name!r}: expected {expected!r}, and it says {said[:90]!r}")
                if again:
                    use(t, "button", again, bad)
                    bad += [f"{again!r} after {name!r}: it still says {x[:90]!r}" for x in t.js(LINES_JS) if x not in base and re.search(r"\tfails|refuses the|refused the|Refused at|stopped at the|It fails", x)]
        except Hung as e:
            bad.append(f"the page stopped answering ({e})")
            t.reopen(href)
        if pressed != count:
            bad.append(f"{pressed} buttons were pressed, and {count} are known: a new one belongs in BREAKS")
        rep.check(f"{href}{f' [{tab}]' if tab else ''}: {head}", bad + t.problems(), f"{pressed} broken, each refused")


# --- choices: every option of every choice shows (row 4.3.4) ---------------------------------------------------------

#: The look below once the page has come to rest: three times the same, the page idle in between and no Worker of its own at work.
SETTLED_JS = r"""(async (look) => {
  const idle = () => new Promise((r) => requestIdleCallback(r, { timeout: 5000 })), started = performance.now();
  let was = look(), same = 0;
  while (same < 2 && performance.now() - started < 25000) {
    await idle(); await new Promise((r) => setTimeout(r, 80)); await idle();
    const now = look();
    same = now === was && !(window.__tabs.working() && performance.now() - started < 10000) ? same + 1 : 0;
    was = now;
  }
  return was; })(() => __LOOK__)"""
#: What a page looks like: its elements with their attributes and style in one order, whatever order they were set in, and its
#: text; without its choices' own text and the names Plotly gives its clipping paths. Unless a seed makes them the same again,
#: also without what is drawn anew each time: keys, hashes, key tags, times.
LOOKS_JS = r"""((seeded) => {
  const own = /clip|defs-|legend|modebar-|trace[0-9a-f]{6}/, inOrder = (style) => style.split(';').map((d) => d.trim()).filter((d) => d && d !== 'opacity: 1').sort().join(';');  // Plotly writes that one at a second drawing
  const say = (n) => {
    if (n.nodeType === 3) return n.data;
    if (n.nodeType !== 1 || n.tagName === 'SELECT') return '';
    const its = [...n.attributes].filter((a) => !(['id', 'class', 'clip-path', 'style'].includes(a.name) && own.test(a.value)))
      .map((a) => `${a.name}=${a.name === 'style' ? inOrder(a.value) : a.value}`).filter((a) => a !== 'style=').sort().join(' ');
    return `<${n.tagName} ${its}>${[...n.childNodes].map(say).join('')}`;
  };
  const boxes = [...document.querySelectorAll('main input, main button')].map((e) => `${e.checked}|${e.type === 'file' ? '' : e.value}|${e.min}|${e.max}|${e.disabled}`).join(';');
  const all = say(document.querySelector('main')) + boxes;
  return seeded ? all : all.replace(/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{8,}|[A-Za-z0-9+/]{32,}|\d\d:\d\d(:\d\d)?|\btag \d+/g, '#'); })(__SEEDED__)"""
#: Choices that show nothing at the moment they are made on a page as it opens, by view: what is done first, once, and what is
#: pressed after each option, so that it shows. One that is not here must show at once, and one that is here must not.
#: A "visit" is work on another page that this browser tab keeps: a key made on /cv-qkd. Both empty: it shows nothing here, for the reason beside it.
#: Where a press uses something up, a key of the pool, every option gets the page afresh, with the same seed, and the page is
#: read after the last press; elsewhere it is read after the first, and the others undo it.
Doing = tuple[str, str, "str | None"]
AFRESH = "seed=7"
POOL: Doing = ("visit", "/cv-qkd?seed=7", "Step")
LATER: dict[str, dict[str, tuple[tuple[Doing, ...], tuple[str, ...]]]] = {
    "/e2e": {"If a key is missing": ((), ("qkd", "clear")),
             "QKD source": ((POOL,), ())},
    "/tls [External PSK]": {"PSK source": ((POOL,), ())},
    "/cv-qkd [Single-direction CV-QKD + two-way classical communication]": {
        "What PNG, the recordings and CSV save": ((), ()),  # it names the files: `exports` and `recordings` save each
        "Key length (bits)": ((), ("Step", "Take a key from the pool", AFRESH)),
        "How the key is derived": ((), ("Step", "Take a key from the pool", AFRESH)),
        "How the key is named": ((), ("Step", "Take a key from the pool", AFRESH)),
        "The 256-bit key to deliver": ((("button", "Step", None),), ("Deliver one key", AFRESH)),
        "What the two simulated KMEs do": ((("button", "Step", None),), ("Deliver one key", AFRESH)),
        "If a KME cannot deliver": ((("button", "Step", None), ("select", "What the two simulated KMEs do", "initiator-missing")), ("Deliver one key", AFRESH))},
    "/cv-qkd [Key rate and reported results]": {
        # The two fibres are as long as each other until one is changed on the tab of the two links.
        "The classical-channel curves and the table below use": ((), ())},
    "/protocol-lab [Topology: the key relay (simulation)]": {"Failure target": ((), ("Inject failure", "Clear failures"))},
    "/protocol-lab": {
        "How the key is relayed": ((("select", "Published network", "tokyo-2010"), ("checkbox", "K1", None)), ()),
        "Demand 1 priority": ((("select", "Rule for many demands", "priority"),), ()),
        # As it opens, the second demand shares no link with the others: it is given the third one's ends.
        "Demand 2 priority": ((("select", "Rule for many demands", "priority"), ("select", "Demand 2 from", "BRT"), ("select", "Demand 2 to", "SIE"), ("number", "Demand 2 amount in kbit/s", "9")), ()),
        "Demand 3 priority": ((("select", "Rule for many demands", "priority"),), ()),
        "Two nodes that need a relay": ((("select", "Published network", "secoqc-vienna-2008"),), ()),
        "Relay to revoke": ((("select", "Published network", "secoqc-vienna-2008"),), ())},
    "/ca [Merkle trees]": {
        # The CA makes a landmark as the clock moves, the relying party takes it, and a day later its state is a day old.
        "Landmark state too old when": ((("button", "Move the clock an hour", None), ("button", "Update the relying party's landmarks", None), ("button", "Move the clock a day", None)), ()),
        "When nothing matches, the server": ((("select", "The relying party asks for", "empty"),), ()),
        "Maximum age of its state": ((("select", "When it cannot fetch", "closed"),), ()),
        "Cosigner policy of the LDP's relying party": ((), ("Verify the site's certificate", "Forget the cached subtree")),
        "The LDP answers with": ((), ("Verify the site's certificate", "Forget the cached subtree")),
        "Oldest checkpoint taken": ((), ("Verify the site's certificate", "Forget the cached subtree"))},
}


MANY = 40
#: Choices that make new keys, of which the page prints lengths and tags as plain numbers: no option of these looks the same twice,
#: so that the check sees that something moved, and not that it was the choice. The unit tests of the two pages hold what they give.
MADE_ANEW = {("/dnssec", "DNSSEC algorithm"), ("/ca", None)}
#: Pages that count seconds and rotations by themselves where a backend answers: there no option looks the same twice either.
MOVES_BY_ITSELF = ("/", "/vpn")
SHOW_JS = "(() => { const name = %s, e = [...document.querySelectorAll('main select')].find((x) => (x.getAttribute('aria-label') || x.closest('label')?.innerText || '').startsWith(name.slice(0, 12))); e?.scrollIntoView({ block: 'center' }); })()"
NAMED_JS = "(() => { const name = %s; return [...document.querySelectorAll('main select')].some((e) => (e.getAttribute('aria-label') || '') === name); })()"


def choices_of(t: Tabs) -> list[dict]:
    """The choices of the view shown, but for the speeds, which are for the eye, and the toolbar's recording settings."""
    return [c for c in t.call("controls") if c["kind"] == "select" and not c["skip"]
            and not c["label"].endswith("speed") and c["label"] not in toolbar_selects()]


def settled(seeded: bool) -> str:
    return SETTLED_JS.replace("__LOOK__", LOOKS_JS.replace("__SEEDED__", "true" if seeded else "false"))


def first_difference(a: str, b: str) -> str:
    """Where two looks of a page part, with a little of what stands there."""
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return f"{a[max(0, i - 80):i + 60]!r} was {b[max(0, i - 20):i + 60]!r}"


def check_choices(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    print("choices: every option of every choice shows on the page")
    for href in menu:
        opening: list[str] = []
        for view in each_view(t, href, opening):
            choices_in_view(t, rep, href, view, list(opening))
            opening.clear()


def choices_in_view(t: Tabs, rep: plab.Report, href: str, view: str, bad: list[str]) -> None:
    where = label_of(href, view)
    later = {**LATER.get(href, {}), **LATER.get(where, {})}
    found, told = {c["label"] for c in choices_of(t)}, []
    bad += [f"no choice {label!r}: take it out of LATER" for label, (first, after) in LATER.get(where, {}).items() if not (first or after) and label not in found]

    def rested(*what) -> None:
        """Do one thing, and let the page's own work that it starts end before the next."""
        use(t, *what)
        t.js(settled(False), 60)

    def opened(first: tuple[Doing, ...], query: str = "") -> None:
        t.js("sessionStorage.clear()")  # /cv-qkd's pool of keys outlives the page
        for kind, name, value in first:
            if kind == "visit":
                t.load(name)
                rested("button", value, bad)
        t.load(href + query)
        if view:
            bad.extend(choose_view(t, view))
        for kind, name, value in first:
            if kind != "visit":
                rested(kind, name, bad, value)

    def looks(c: dict, after: tuple[str, ...], first: tuple[Doing, ...] = ()) -> dict[str, str]:
        """What the page looks like with each option, the one it opened with last. Of many of the same kind, the keys of a pool, three are enough."""
        out, now = {}, settled(AFRESH in after)
        others = [x for x in c["options"] if x != c["value"]]
        for v in [*(others if len(others) < MANY else others[:2]), c["value"]]:
            if AFRESH in after:
                opened(first, f"?{AFRESH}")
                until(t, NAMED_JS % json.dumps(c["label"]), bool, 10)  # one that a computed block brings
            rested("select", c["label"], bad, v)
            presses = [x for x in after if x != AFRESH]
            for i, label in enumerate(presses):
                if (button := control(t, "button", label)) and not button["disabled"]:
                    rested("button", label, bad)
                elif (i == 0 or AFRESH in after) and v:
                    bad.append(f"{c['label']!r} set to {v!r}: {label!r} cannot be pressed")
                if i == (len(presses) - 1 if AFRESH in after else 0):
                    out[v] = t.js(now, 60)
            if not after:
                out[v] = t.js(now, 60)
        return out

    def judged(c: dict, out: dict[str, str], some: bool = False) -> str:
        """Why the options do not show, or "". Each word must look different at once; two different looks do for numbers, which round, and in a case made for the choice."""
        if len(set(out.values())) == len(out) or (len(set(out.values())) > 1 and (some or all(number(v) is not None for v in out if v))):
            return ""
        same = [v for v in out if list(out.values()).count(out[v]) > 1]
        return f"{c['label']!r}: {', '.join(repr(v) for v in same)} look the same"

    opened(())  # as a reader finds it, whatever an earlier phase left there
    for label in [c["label"] for c in choices_of(t)]:
        t.js(SHOW_JS % json.dumps(label))  # a drawing in 3D is fetched when it comes near the screen
        t.call("quiet", int(QUIET_S * 1000), int(BUSY_S * 1000), timeout=BUSY_S + 30)
        c = control(t, "select", label)
        if c is None or c["disabled"]:
            told.append(label)  # one that an earlier choice took away, or that waits for something: its line in LATER opens it
            continue
        line = later.get(label)
        if len(c["options"]) < 2:
            if line is None:
                bad.append(f"{label!r} has one option to choose, and LATER does not say when it has more")
            continue
        before, set_so = t.js(settled(False), 60), [x["value"] for x in choices_of(t)]
        out = looks(c, ())
        # The control: an option must look like itself. Not where going through the others changed another choice, two ends that may not be the same.
        still = t.served_here or href not in MOVES_BY_ITSELF
        if line is None and still and not {(href, label), (href, None)} & MADE_ANEW and [x["value"] for x in choices_of(t)] == set_so and out[c["value"]] != before:
            bad.append(f"{label!r}: back at {c['value']!r} the page does not look as before, so that nothing can be compared: {first_difference(before, out[c['value']])}")
        if line is None:
            bad += filter(None, [judged(c, out)])
        elif not judged(c, out):
            bad.append(f"{label!r} shows at once: take it out of LATER")
    for label, (first, after) in later.items():
        if not (first or after):
            continue
        opened(first, f"?{AFRESH}" if AFRESH in after else "")
        if AFRESH in after:
            until(t, NAMED_JS % json.dumps(label), bool, 10)
        if (c := control(t, "select", label)) is None:
            bad.append(f"no choice {label!r} after {first}: take it out of LATER")
            continue
        out = looks(c, after, first)
        if after and (again := looks({**c, "options": [c["value"]]}, after, first)[c["value"]]) != out[c["value"]]:
            bad.append(f"{label!r}: the same option does not look the same twice, so that nothing can be compared: {first_difference(out[c['value']], again)}")
        bad += filter(None, [judged(c, out, some=True)])
    if any(first or after for first, after in later.values()):
        opened(())
    bad += t.problems()
    rep.check(where, bad, f"{len(found)} choices" + (f", {len(later)} of them once something else was done" if later else "") + (f"; waiting: {', '.join(told)}" if told else ""))

# What `random` does in the page: for some milliseconds, one control after another, drawn from a generator with a seed, as the value or the press of a reader.
# Files, recordings and writes are left alone. Often it takes a button that runs or steps something, and then one beside it, as that is when things are on their way.
RANDOM_JS = """(async (seed, ms) => {
  const m = window.__random ??= { a: seed, done: [], n: 0 };
  const draw = () => { m.a = (m.a + 0x6D2B79F5) | 0; let x = Math.imul(m.a ^ (m.a >>> 15), 1 | m.a); x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x; return ((x ^ (x >>> 14)) >>> 0) / 4294967296; };
  const one = (list) => list[Math.floor(draw() * list.length)];
  const name = (e) => (e.getAttribute('aria-label') || e.labels?.[0]?.innerText || e.textContent || '').trim().replace(/\\s+/g, ' ').slice(0, 50);
  const left = [new RegExp(NOT_PRESSED), new RegExp(WRITES, 'i')], until = performance.now() + ms;
  const set = (e, kind, v) => {
    Object.getOwnPropertyDescriptor(kind.prototype, 'value').set.call(e, v);
    for (const type of ['input', 'change']) e.dispatchEvent(new Event(type, { bubbles: true }));
  };
  while (performance.now() < until) {
    if (!document.querySelector('main')) return { broke: 'the page has no main part', last: m.done.slice(-12), n: m.n };
    const all = [...document.querySelectorAll('main button, main select, main input, main [role=tab], main summary')].filter((e) => !e.disabled && e.offsetParent && e.type !== 'file' && !left.some((x) => x.test(name(e))));
    if (!all.length) return { n: m.n, last: m.done.slice(-12), none: true };
    const moving = all.filter((e) => /(Run|Play|Step|Reset|Pause|Stop)$/.test((e.textContent || '').trim()));
    // The buttons beside the one that set something going: a reader presses these next, and the two then meet.
    let box = m.went?.isConnected ? m.went : null, beside = [];
    while (box && beside.length < 2) { box = box.parentElement; beside = box ? moving.filter((e) => box.contains(e)) : []; }
    const e = beside.length && draw() < 0.6 ? one(beside) : one(moving.length && draw() < 0.5 ? moving : all);
    m.went = moving.includes(e) ? e : null;
    let to = '';
    if (e.tagName === 'SELECT') {
      const o = one([...e.options].filter((x) => !x.disabled));
      if (!o) continue;
      to = o.text.slice(0, 30); set(e, HTMLSelectElement, o.value);
    } else if (e.type === 'range' || e.type === 'number') {
      const lo = Number(e.min || 0), hi = Number(e.max || 100), step = Number(e.step) || 1;
      to = String(Math.min(hi, lo + Math.round(draw() * (hi - lo) / step) * step)); set(e, HTMLInputElement, to);
    } else e.click();
    const wait = one([0, 0, 20, 60, 150, 300, 500, 900]);
    m.n++; m.done.push(`${name(e)}${to ? ' = ' + to : ''} (then ${wait} ms)`);
    if (m.done.length > 40) m.done.splice(0, 20);
    await new Promise((r) => setTimeout(r, wait));
    if (window.__tabs.crashed()) return { broke: 'the page shows its error box', last: m.done.slice(-12), n: m.n };
  }
  return { n: m.n, last: m.done.slice(-12) };
})""".replace("NOT_PRESSED", json.dumps(NOT_PRESSED + "|^(?:Save|Download|Copy|Record|Stop recording)")).replace("WRITES", json.dumps(WRITES))
RANDOM_PLANT_JS = """(() => { const b = document.createElement('button'); b.textContent = 'Run'; b.id = 'planted';
  b.onclick = () => { throw new Error('planted for the random order'); }; document.querySelector('main').prepend(b); })()"""


def used_at_random(t: Tabs, seed: int, seconds: float) -> tuple[int, list[str]]:
    """Uses the open page's controls for so long; how many were used, and what broke with what was done before it."""
    n, left = 0, seconds
    while left > 0:
        r = t.js(f"{RANDOM_JS}({seed}, {int(min(left, 5) * 1000)})", HANG_S + 60)
        n, left = r["n"], left - 5
        found = [*([r["broke"]] if r.get("broke") else []), *t.problems()[:4]]
        if found:
            return n, [*found, "after: " + " | ".join(r["last"])]
        if r.get("none"):
            break
    return n, []


def check_random(t: Tabs, rep: plab.Report, menu: list[str]) -> None:
    """Every tab used in a random order and at random moments. The other phases press a control and wait for the page: /bb84 broke when Run came 300 ms after
    a Step, while the photon of the step was on its way, and none of them did that. The same seed gives the same order as long as the page has the same controls."""
    seed, seconds = t.random
    t.go(menu[0])
    t.js(RANDOM_PLANT_JS)
    if not any("planted for the random order" in b for b in used_at_random(t, seed, 20)[1]):
        raise plab.CannotRun("the random order went past a planted button that fails")
    total = 0
    for href in menu:
        bad: list[str] = []
        n = 0
        t.load(href)
        try:
            n, bad = used_at_random(t, seed, seconds)
        except Hung as e:
            bad = [str(e)]
            t.reopen(href)
        total += n
        rep.check(f"random {href}", [*bad, *([f"again: --only random --seed {seed} --seconds {seconds:g} --tabs {href}"] if bad else [])], f"{n} uses")
    print(f"random: seed {seed}, {total} uses in all")


PHASES = {"tabs": check_tabs, "controls": check_controls, "leave": check_leave, "exports": check_exports, "crypto": check_crypto,
          "figures": check_figures, "scroll": check_scroll, "inputs": check_inputs, "run": check_run, "motion": check_motion,
          "recordings": check_recordings, "files": check_files, "bars": check_bars, "opening": check_opening, "values": check_values, "breaks": check_breaks, "choices": check_choices, "random": check_random}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dist", type=Path, default=ROOT / "services/webui-frontend/dist")
    ap.add_argument("--caddyfile", type=Path, default=ROOT / "deploy/Caddyfile")
    ap.add_argument("--app", type=Path, default=SRC / "App.tsx")
    ap.add_argument("--policy", help="serve this policy instead of the Caddyfile's (to show the gate fails)")
    ap.add_argument("--base", help="drive this deployed origin (https://...) instead of serving --dist")
    ap.add_argument("--chrome", help="path to Chrome or Chromium (default: first one on PATH)")
    ap.add_argument("--no-sandbox", action="store_true", help="pass --no-sandbox to Chrome (CI runners)")
    ap.add_argument("--only", default=",".join(PHASES), help=f"comma-separated subset of {','.join(PHASES)}")
    ap.add_argument("--tabs", help="comma-separated paths: check only these tabs (all by default)")
    ap.add_argument("--seed", type=int, default=1, help="of the random phase (default 1)")
    ap.add_argument("--seconds", type=float, default=5, help="that the random phase uses each tab (default 5)")
    a = ap.parse_args()
    sys.stdout.reconfigure(line_buffering=True)  # a CI log shows each line as it is checked
    phases = [p.strip() for p in a.only.split(",") if p.strip()]
    if not phases or any(p not in PHASES for p in phases):
        print(f"error: --only takes {','.join(PHASES)}", file=sys.stderr)
        return 2

    try:
        lit = page_literals()
        routes = csp_smoke.routes(a.app)
        if QUIET not in routes:
            raise plab.CannotRun(f"{QUIET}, the tab `leave` measures on, is no longer a route in {a.app.name}")
        chrome = csp_smoke.find_chrome(a.chrome)
        if not chrome:
            raise plab.CannotRun("no Chrome or Chromium found")
        policy = None
        if not a.base:
            if not (a.dist.resolve() / "index.html").is_file():
                raise plab.CannotRun(f"no build at {a.dist} (run `npx vite build` in services/webui-frontend)")
            policy = a.policy or csp_smoke.enforced_policy(a.caddyfile)
            if not policy:
                raise plab.CannotRun(f"{a.caddyfile} has no single enforced Content-Security-Policy line")
        version = subprocess.run([chrome, "--version"], capture_output=True, text=True).stdout.strip()
    except plab.CannotRun as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    rep = plab.Report()
    server = None
    with tempfile.TemporaryDirectory(prefix="spa-tabs-smoke-") as tmp:
        cdp = plab.Chrome(chrome, Path(tmp) / "profile", a.no_sandbox)  # before the server's thread
        try:
            if a.base:
                base = a.base.rstrip("/")
            else:
                server = http.server.ThreadingHTTPServer(
                    ("127.0.0.1", 0), functools.partial(csp_smoke.Handler, policy=policy, dist=a.dist.resolve()))
                threading.Thread(target=server.serve_forever, daemon=True).start()
                base = f"http://127.0.0.1:{server.server_address[1]}"
            t = Tabs(cdp, base, lit, served_here=not a.base)
            t.random = (a.seed, a.seconds)
            t.load("/")
            menu = [m["href"] for m in t.call("menu")]
            where = "the deployed page" if a.base else f"policy {'from --policy' if a.policy else 'from Caddyfile'}"
            print(f"{version}; {len(menu)} tabs; {where}")
            loaded = t.problems()
            rep.check("the menu links every route, once", [
                *(f"no menu link to {r}" for r in routes if r not in menu),
                *(f"a menu link to {m}, which is no route" for m in menu if m not in routes),
                *(f"{m} is linked {n} times" for m, n in collections.Counter(menu).items() if n > 1)])
            if a.tabs:
                wanted = [x.strip() for x in a.tabs.split(",") if x.strip()]
                unknown = [x for x in wanted if x not in menu]
                if unknown:
                    raise plab.CannotRun(f"--tabs names no menu link: {unknown}")
                menu = [m for m in menu if m in wanted]
            loaded += t.self_check()
            print("planted exception, console error and warning, CSP violation, odd text, held-back write and timer: all seen")
            if t.plant_note:
                print(f"  planted once more after a miss: {t.plant_note}")
            rep.check("/ loads", loaded)
            started = time.monotonic()
            for p in phases:
                PHASES[p](t, rep, menu)
            held = collections.Counter(re.sub(r"https?://[^/]+", "", w) for w in t.call("takeWrites"))
            if held:
                print(f"held back in the page, never sent: {'; '.join(f'{w} x{n}' for w, n in sorted(held.items()))}")
            print(f"{rep.passed + len(rep.failed)} checks, {len(rep.failed)} failed, "
                  f"{time.monotonic() - started:.0f} s")
        except plab.CannotRun as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        finally:
            cdp.close()
            if server:
                server.shutdown()
    return 1 if rep.failed else 0


if __name__ == "__main__":
    sys.exit(main())
