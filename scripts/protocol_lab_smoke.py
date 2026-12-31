#!/usr/bin/env python3
"""Drive the Protocol Lab in headless Chrome and fail on what a reader would hit.

scripts/csp_smoke.py opens every route once. This one plays /protocol-lab the
way a reader does -- Step, Run, Pause, the speed, failures, the network and
scenario selects -- through the DevTools protocol on a pipe, on the same build
and under the same enforced Content-Security-Policy (deploy/Caddyfile):

  networks  every published network in free play and every cited scenario,
            stepped, then read back: the band, the counters and the supply
            line must agree with each other and with the rate the page cites
            (VERIFICATION_CHECKLIST row 4.4c.25)
  controls  Run, Pause, Step while paused, Resume, a change of speed while
            running, Reset; a failure injected on the route and cleared, a
            random outage, another demand; each scenario's own events (4.4c.26)
  switches  the network or the scenario changed with one select while a tick
            plays -- at every part of a Step's playback, and at the last part
            of a Run's -- for every change one select can make, and no tick
            after it (4.4c.27). Until PR #152 such a change could leave the
            page on its error boundary.
  levels    the section "Routing on levels instead of numbers" on every
            network: its three rows, or that it has no choice; for each table,
            Reset, then Step, which must trace both routes, hop by hop, until
            every hop is drawn whole, the band naming as many hops as are drawn;
            and the network changed while its replay plays, which must stop the
            replay (4.4c.31).
  relays    the section "Who can read a relayed key?" on every pair of every network (4.4c.34).
  demands   the section "Many demands at once" on the networks that have a choice: the rate every pair can have, by each rule
            and at best, is the one pinned here, and at every step of every rule what the demands get, what each
            link is left with and which run dry add up (4.4c.40).
  settings  what the controller writes to each node, in the section on the control layer's certificates: for every pair
            that needs a relay, the hops are the route's, and each of the three faults is found by its own check (4.4c.42).

Every check fails on the page's error boundary, an uncaught exception, a
console error, a CSP violation, or a band that does not begin with the
simulation notice. Those literals are read from the source, and each run first
plants an exception, a console error and a CSP violation and requires all
three to be seen, so a run that could not see a failure cannot pass.

    npx vite build                      # in services/webui-frontend
    python3 scripts/protocol_lab_smoke.py
    python3 scripts/protocol_lab_smoke.py --base https://<the demo's host>

--base drives the deployed page instead (after a deploy): nothing is served
from here and the policy is whatever the host sends. The check never exports,
so it never reaches the shared-gallery upload.

Exit status: 0 every check passed, 1 a check failed, 2 the check could not run.
Standard library only, like csp_smoke.py, whose server and Chrome lookup it uses.
"""
from __future__ import annotations

import argparse
import fcntl
import functools
import http.server
import itertools
import json
import math
import os
import re
import select
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import csp_smoke  # the static server, the enforced policy and the Chrome lookup

ROOT = csp_smoke.ROOT
SRC = ROOT / "services/webui-frontend/src"
PAGE = "/protocol-lab"
# A Step plays for at least STEP_MIN_PLAY_MS (playback.ts, 1200 ms); a Run's
# first tick comes one dwell after Run at most (1.2 s at the Normal speed).
STEP_PLAY_WAIT_MS = 1600
RUN_PLAY_WAIT_MS = 4000
PART_TRIES = 3
SETTLE_S = 0.12
PLANT_WAIT_S = 15.0  # how long the self-check waits, at most, for what it planted
PLANT_TRIES = 2  # a planting the self-check misses is made once more before the run gives up
# What a cited replay must show once stepped past its end, from its source.
REPLAYS = {
    # Peev et al. 2009, section 5.1.2: the three published routes in turn, then none.
    "secoqc-reroute-2008": {"route": "Route: none", "changes": "3"},
    # Dynes et al. 2019, Fig. 3: no key request fails, the outage included.
    "cambridge-otp-reroute-2019": {"failed": 0},
}
# "Supply: this route's slowest hop, SND-ERF, reports average 12.7 ± 10.3 bps; at that
# rate it makes one 256-bit key about every 20 s (derived, at 256 bits per key ...)."
# The reported value keeps the source's wording ("about 2.1 kbps", "almost equal to
# the SECOQC criterion of 1 kbit/s"); its first number with a unit is the rate.
SUPPLY_RE = re.compile(r"slowest hop, (\S+), reports [^;]*?([\d.]+)\s*(?:±\s*[\d.]+\s*)?([kMG]?)(?:bps|bit/s)"
                       r"; at that rate it makes (?:about ([\d.]+) keys/s|one \d+-bit key about every ([\d.]+) s)"
                       r".*?at (\d+) bits per key")
PREFIX = {"": 1, "k": 1e3, "M": 1e6, "G": 1e9}


def supply_of(text: str | None) -> tuple[str, float, int, float] | None:
    """(slowest hop, its reported bps, bits per key, the keys/s the page derives) from the supply line."""
    m = SUPPLY_RE.search(text or "")
    if not m:
        return None
    derived = float(m.group(4)) if m.group(4) else 1 / float(m.group(5))
    return m.group(1), float(m.group(2)) * PREFIX[m.group(3)], int(m.group(6)), derived


class CannotRun(Exception):
    """The check could not run (exit 2), as opposed to a check that failed."""


def planted_timer_js(tag: str) -> str:
    """A 0 ms timer that throws `<tag> planted exception` and counts, in the page, that it ran.

    The count lets a miss say which side failed: a page too busy to run the timer, or a
    timer that ran and threw while no exception event came in.
    """
    return ("window.__plantedTimerRan = 0;"
            f"setTimeout(() => {{ window.__plantedTimerRan += 1; throw new Error('{tag} planted exception'); }}, 0);")


def why_unseen(page) -> str:
    """Whether the page has run its planted timer, and how long it takes to answer an evaluation."""
    started = time.monotonic()
    try:
        ran = page.js("window.__plantedTimerRan || 0")
    except (CannotRun, RuntimeError) as e:
        return f"the page did not answer an evaluation: {e}"
    took = f"the page answered an evaluation in {time.monotonic() - started:.1f} s"
    if not ran:
        return f"its 0 ms timer had not run; {took}"
    return f"its 0 ms timer had run and thrown, but no exception event came in; {took}"


def plant_and_read(page, plant, need: dict[str, str]) -> tuple[list[str], list[str], str]:
    """Plant, then read the page until each needle of `need` is in, for up to PLANT_WAIT_S.

    A planting that is missed is made once more, PLANT_TRIES in all. On 2026-11-29 a run
    against the deployed page did not see the planted exception for 15 s while the console
    error and the CSP violation came in, and the next run saw all three. Each needle must
    still be seen at least once, so a detector that never reports still stops the run.
    Returns what was read, the needles never seen, and what each missed planting said.
    """
    found: list[str] = []
    notes: list[str] = []
    missing = list(need)
    for _ in range(PLANT_TRIES):
        plant()
        deadline = time.monotonic() + PLANT_WAIT_S
        while True:
            time.sleep(0.2)
            found += page.problems()
            missing = [k for k, v in need.items() if not any(v in f for f in found)]
            if not missing or time.monotonic() > deadline:
                break
        if not missing:
            break
        notes.append(f"{', '.join(missing)} not seen in {PLANT_WAIT_S:.0f} s ({why_unseen(page)})")
    return found, missing, "; ".join(notes)


def literal(path: Path, pattern: str) -> str:
    m = re.search(pattern, path.read_text())
    if not m:
        raise CannotRun(f"{path.relative_to(ROOT)}: no match for {pattern!r}")
    return m.group(1).strip()


def page_literals() -> dict[str, str]:
    """What the page renders that the checks compare against, read from its source."""
    topo = SRC / "components/LiveTopology.tsx"
    levels = SRC / "components/LevelRoutingSection.tsx"
    return {
        "crash": literal(SRC / "components/ErrorBoundary.tsx", r"<h2[^>]*>([^<{]+)</h2>"),
        "band": literal(topo, r"`([^`$]*running stack[^`$]*)\$\{notes\}`"),
        "routeOnly": literal(topo, r'export const ROUTE_ONLY_NOTE = "([^"]+)"'),
        "levels_title": literal(levels, r'<Panel title="(Routing on levels instead of numbers)'),
        "levels_figure": literal(levels, r'<LevelRoutingSvg id="([^"]+)"'),
        "levels_none": literal(levels, r"(have more than one route between them)"),
        "levels_select": literal(levels, r'<select aria-label="([^"]+)" value=\{tableId\}'),
        "levels_hop_ms": literal(SRC / "lib/sim/protocolLab/levelRoutingView.ts", r"export const HOP_DRAW_MS = (\d+);"),
    }


class Chrome:
    """Headless Chrome on --remote-debugging-pipe: it reads commands on fd 3, writes on fd 4.

    Started before any thread exists: the child moves the two pipe ends to 3
    and 4 between fork and exec, which is only safe in a single-threaded parent.
    """

    def __init__(self, exe: str, profile: Path, no_sandbox: bool):
        cmd_r, self._w = os.pipe()
        self._r, evt_w = os.pipe()
        keep = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 10) for fd in (cmd_r, evt_w)]
        os.close(cmd_r)
        os.close(evt_w)

        def wire() -> None:
            os.dup2(keep[0], 3)
            os.dup2(keep[1], 4)

        args = [exe, "--headless=new", "--remote-debugging-pipe", "--disable-gpu", "--no-first-run",
                "--no-default-browser-check", "--disable-extensions", "--mute-audio",
                "--window-size=1280,1000", f"--user-data-dir={profile}", "about:blank"]
        if no_sandbox:
            args.insert(1, "--no-sandbox")
        # close_fds=False: every other descriptor here is close-on-exec (PEP 446),
        # and pass_fds would require 3 and 4 to be open in this process.
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, close_fds=False, preexec_fn=wire)
        for fd in keep:
            os.close(fd)
        self._buf = b""
        self._id = 0
        self.events: list[dict] = []

    def _read(self, deadline: float) -> list[dict]:
        out = []
        while not out:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([self._r], [], [], left)[0]:
                return out
            chunk = os.read(self._r, 1 << 20)
            if not chunk:
                raise CannotRun("Chrome closed the DevTools pipe")
            self._buf += chunk
            *whole, self._buf = self._buf.split(b"\0")
            out = [json.loads(m) for m in whole if m]
        return out

    def send(self, method: str, params: dict | None = None, session: str | None = None,
             timeout: float = 30) -> dict:
        self._id += 1
        msg: dict = {"id": self._id, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = session
        data = json.dumps(msg).encode() + b"\0"
        while data:
            data = data[os.write(self._w, data):]
        deadline = time.monotonic() + timeout
        reply = None
        while reply is None and time.monotonic() < deadline:
            # To the end of what one read gave: until 2026-12-29 this returned at the reply, and an event that had come in
            # behind it in the same read was lost, an exception among them.
            for m in self._read(deadline):
                if m.get("id") == self._id:
                    reply = m
                elif "method" in m:
                    self.events.append(m)
        if reply is None:
            raise CannotRun(f"{method}: no reply in {timeout:.0f} s")
        if "error" in reply:
            raise CannotRun(f"{method}: {reply['error'].get('message')}")
        return reply.get("result", {})

    def take(self) -> list[dict]:
        """The events that came in with the replies so far; clears the list."""
        out, self.events = self.events, []
        return out

    def close(self) -> None:
        try:
            self.send("Browser.close", timeout=5)
        except (CannotRun, OSError):
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        for fd in (self._r, self._w):
            os.close(fd)


# Installed before the page's own scripts on every load, in the page's world:
# it only reads the DOM and dispatches the events a reader's input would.
HELPER = r"""
(() => {
  const CRASH = __CRASH__, BAND = __BAND__, LEVELS = __LEVELS__;
  const csp = [];
  document.addEventListener("securitypolicyviolation", (e) =>
    csp.push(`${e.effectiveDirective} refused ${e.blockedURI || "inline"} (${e.sourceFile || "?"}:${e.lineNumber || 0})`));
  const sel = (aria) => document.querySelector(`select[aria-label="${aria}"]`);
  const word = (b) => (b.textContent || "").trim().replace(/^[^\p{L}\p{N}]+/u, "");
  const frame = () => new Promise((r) => requestAnimationFrame(() => r()));
  const lab = {
    takeCsp() { return csp.splice(0); },
    ready() { return Boolean(sel("Published network") && document.querySelector("#protocol-lab-topology-svg")); },
    button(label) { return [...document.querySelectorAll("button")].find((b) => word(b) === label) || null; },
    click(label) {
      const b = lab.button(label);
      if (!b) throw new Error(`no "${label}" button`);
      if (b.disabled) throw new Error(`"${label}" is disabled`);
      b.click();
    },
    choose(aria, value) {
      const s = sel(aria);
      if (!s) throw new Error(`no "${aria}" select`);
      if (![...s.options].some((o) => o.value === value)) throw new Error(`"${aria}" offers no "${value}"`);
      s.value = value;
      s.dispatchEvent(new Event("change", { bubbles: true }));
    },
    options(aria) { const s = sel(aria); return s ? [...s.options].map((o) => [o.value, o.textContent]) : []; },
    typeNumber(aria, value) {
      const i = document.querySelector(`input[aria-label="${aria}"]`);
      if (!i) throw new Error(`no "${aria}" input`);
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(i, String(value));
      i.dispatchEvent(new Event("input", { bubbles: true }));
    },
    band() {
      const svg = document.querySelector("#protocol-lab-topology-svg");
      return svg ? [...svg.querySelectorAll("text")].map((t) => t.textContent || "")
        .filter((t) => t.startsWith(BAND) || t.startsWith("t = ") || t.startsWith("Route: ")) : [];
    },
    crashed() {
      const h = document.querySelector('[role="alert"] h2');
      if (!h || h.textContent.trim() !== CRASH) return null;
      const p = h.parentElement.querySelector("p");
      return p ? p.textContent.trim() : "(no message)";
    },
    kpi(label) {
      const el = [...document.querySelectorAll("div")]
        .find((d) => d.children.length === 0 && (d.textContent || "").trim() === label);
      return el && el.nextElementSibling ? el.nextElementSibling.textContent.trim() : null;
    },
    eventButtons() {
      const row = sel("Failure target")?.parentElement;
      const all = row ? [...row.querySelectorAll("button")].map(word) : [];
      const i = all.indexOf("Clear failures");
      return i < 0 ? [] : all.slice(i + 1);
    },
    read() {
      const strip = [...document.querySelectorAll("span")]
        .find((s) => (s.textContent || "").startsWith("status: "));
      const m = strip ? /^status: (\w+); tick (\d+) = ([\d.]+) s each/.exec(strip.textContent) : null;
      const supply = [...document.querySelectorAll("div")]
        .find((d) => (d.textContent || "").startsWith("Supply: "));
      const text = document.body.textContent || "";
      return {
        band: lab.band(), crashed: lab.crashed(),
        status: m ? m[1] : null, tick: m ? Number(m[2]) : null,
        network: sel("Published network")?.value ?? null, scenario: sel("Cited scenario")?.value ?? null,
        requests: lab.kpi("Requests ok / failed"), routeChanges: lab.kpi("Route changes"),
        supply: supply ? supply.textContent.trim() : null,
        routeOnlyNote: text.includes("Nothing is generated or relayed here"),
        keyLegend: text.includes("key crossing a link under that hop's pad"),
      };
    },
    levelsPanel() {
      const h = [...document.querySelectorAll("h3")].find((x) => (x.textContent || "").startsWith(LEVELS.title));
      return h ? h.parentElement : null;
    },
    /** The level-routing section as a reader sees it: its rows, its figure's step and the hops drawn and traced. */
    levels() {
      const panel = lab.levelsPanel();
      const fig = document.getElementById(LEVELS.figure);
      const lines = fig ? [...fig.querySelectorAll("line[data-hop]")] : [];
      const of = (route) => lines.filter((l) => l.closest("g")?.dataset.route === route).length;
      const numbers = (dash) => String((dash ?? "").match(/[\d.]+/g) ?? "");
      return {
        panel: Boolean(panel),
        noChoice: Boolean(panel && (panel.textContent || "").includes(LEVELS.none)),
        rows: panel ? [...panel.querySelectorAll("tr[data-row]")].map((r) => r.dataset.row) : [],
        cursor: fig ? Number(fig.getAttribute("data-cursor")) : null,
        numbers: of("numbers"), levels: of("levels"),
        running: lines.reduce((n, l) => n + l.getAnimations().filter((a) => a.playState === "running").length, 0),
        // A hop being traced has the trace's dash; one drawn whole has its own, which the levels route's hops have.
        dashed: lines.filter((l) => numbers(getComputedStyle(l).strokeDasharray) !== numbers(l.getAttribute("stroke-dasharray"))).length,
        band: fig ? [...fig.querySelectorAll("text[data-band]")].map((t) => [t.dataset.band, t.textContent || ""]) : [],
        playing: Boolean(fig && fig.getAttribute("data-playing") === "true"),
      };
    },
    levelsClick(label) {
      // The page's one bar drives both simulations (src/pages/ProtocolLab.tsx): Play is its Run, and Step, Reset and
      // Pause are the same buttons.
      const name = label === "Play" ? "Run" : label;
      const bar = document.querySelector("[data-unified-controls]");
      const b = [...(bar?.querySelectorAll("button") ?? [])].find((x) => word(x) === name);
      if (!b) throw new Error(`no "${label}" button in the page's one bar`);
      if (b.disabled) throw new Error(`"${label}" is disabled`);
      b.click();
    },
    async settle(n = 3) { for (let i = 0; i < n; i++) await frame(); },
    async steps(n) { for (let i = 0; i < n; i++) lab.click("Step"); await lab.settle(); },
    /**
     * Start a tick with `drive` ("Step", "Run", or "" to wait on one already
     * playing) and change the select in the frame whose band shows `part`.
     */
    switchAt(part, drive, aria, value, waitMs) {
      return new Promise((resolve) => {
        const t0 = performance.now();
        const seen = new Set();
        const look = () => {
          const m = /; now (\d+) of (\d+), /.exec(lab.band()[1] || "");
          if (m) seen.add(Number(m[1]));
          if (m && Number(m[1]) === part) {
            try { lab.choose(aria, value); resolve({ done: true, seen: [...seen] }); }
            catch (e) { resolve({ done: false, error: String(e), seen: [...seen] }); }
          } else if (performance.now() - t0 > waitMs) {
            resolve({ done: false, seen: [...seen] });
          } else {
            requestAnimationFrame(look);
          }
        };
        try { if (drive) lab.click(drive); } catch (e) { resolve({ done: false, error: String(e), seen: [] }); return; }
        requestAnimationFrame(look);
      });
    },
  };
  window.__plab = lab;
})();
"""


class Page:
    """The one tab the checks drive, and what it reported since the last look."""

    def __init__(self, cdp: Chrome, url: str, lit: dict[str, str], served_here: bool):
        self.cdp, self.url, self.lit, self.served_here = cdp, url, lit, served_here
        self.plant_note = ""  # what a missed self-check planting said (plant_and_read)
        t = cdp.send("Target.createTarget", {"url": "about:blank"})
        self.s = cdp.send("Target.attachToTarget", {"targetId": t["targetId"], "flatten": True})["sessionId"]
        for m in ("Page.enable", "Runtime.enable", "Log.enable"):
            cdp.send(m, session=self.s)
        # The gate's own requests carry the probe mark, which the public site leaves out of its access log
        # (deploy/Caddyfile, log_skip; deploy/README.md, "Counting page loads by route").
        cdp.send("Network.enable", session=self.s)
        cdp.send("Network.setExtraHTTPHeaders", {"headers": {"X-Pqcqkd-Probe": "gate"}}, session=self.s)
        source = (HELPER.replace("__CRASH__", json.dumps(lit["crash"])).replace("__BAND__", json.dumps(lit["band"]))
                  .replace("__LEVELS__", json.dumps({k: lit[f"levels_{k}"] for k in ("title", "figure", "none")})))
        cdp.send("Page.addScriptToEvaluateOnNewDocument", {"source": source}, session=self.s)

    def js(self, expression: str, timeout: float = 30):
        r = self.cdp.send("Runtime.evaluate", {"expression": expression, "awaitPromise": True,
                                               "returnByValue": True}, session=self.s, timeout=timeout)
        if "exceptionDetails" in r:
            d = r["exceptionDetails"]
            raise RuntimeError((d.get("exception") or {}).get("description") or d.get("text", "evaluation failed"))
        return (r.get("result") or {}).get("value")

    def call(self, fn: str, *args, timeout: float = 30):
        return self.js(f"window.__plab.{fn}({', '.join(json.dumps(a) for a in args)})", timeout)

    def load(self) -> None:
        self.cdp.send("Page.navigate", {"url": self.url}, session=self.s)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                if self.js("Boolean(window.__plab && window.__plab.ready())"):
                    self.call("settle")
                    return
            except RuntimeError:
                pass
            time.sleep(0.1)
        raise CannotRun(f"{PAGE} did not render its network select and drawing in 30 s")

    def problems(self) -> list[str]:
        """Exceptions, console errors, error-level log entries and CSP violations since the last call."""
        # These two round trips also carry in every event the page sent before them.
        csp = self.call("takeCsp")
        crash = self.call("crashed")
        out = []
        for ev in self.cdp.take():
            if ev.get("sessionId") != self.s:
                continue
            p = ev.get("params", {})
            if ev["method"] == "Runtime.exceptionThrown":
                d = p.get("exceptionDetails", {})
                text = (d.get("exception") or {}).get("description") or d.get("text", "")
                out.append(f"exception: {text.splitlines()[0] if text else '?'}")
            elif ev["method"] == "Runtime.consoleAPICalled" and p.get("type") in ("error", "assert"):
                args = " ".join(str(a.get("value", a.get("description", ""))) for a in p.get("args", []))
                out.append(f"console.error: {args.splitlines()[0] if args else ''}")
            elif ev["method"] == "Log.entryAdded" and p.get("entry", {}).get("level") == "error":
                e = p["entry"]
                if "Content Security Policy" in e.get("text", ""):
                    continue  # counted once, by the securitypolicyviolation listener
                if self.served_here and e.get("source") == "network" and re.search(r"/(api|ws)(/|$)", e.get("url", "")):
                    continue  # no backend in this check (csp_smoke.py): /api and /ws answer 404
                out.append(f"log ({e.get('source')}): {e.get('text', '')[:160]}")
        out += [f"csp: {v}" for v in csp]
        if crash:
            out.append(f"error boundary: {crash}")
        return out

    def self_check(self) -> list[str]:
        """Plant one of each failure the checks look for; all three must be seen.

        Returns what else the page reported meanwhile, for the caller to fail on, and keeps
        in `plant_note` what a missed planting said.
        """
        need = {"exception": "planted exception", "console error": "planted console error",
                "CSP violation": "protocol-lab-smoke.invalid"}
        # Read until all three have come in, for up to PLANT_WAIT_S. A fixed 0.4 s
        # was too short on a slow CI runner: on main on 2026-11-25 the planted
        # exception had not arrived by then, and the run that was meant to show the
        # gate failing (exit 1) said it could not run (exit 2). The exception comes
        # from a timer, which waits for the page's main thread: the same day a run
        # against the deployed page, on a machine busy with other work, missed it
        # after 5 s. The loop leaves as soon as all three are in, and a miss is
        # planted once more (plant_and_read).
        found, missing, self.plant_note = plant_and_read(self, lambda: self.js(
            planted_timer_js("protocol-lab-smoke")
            + "console.error('protocol-lab-smoke planted console error');"
            "new Image().src = 'https://protocol-lab-smoke.invalid/planted.png'; 0"), need)
        if missing:
            raise CannotRun(f"a planted {', '.join(missing)} was not seen, so a real one would not be: "
                            f"{self.plant_note}")
        return [f for f in found if not any(v in f for v in need.values())]


class Report:
    def __init__(self) -> None:
        self.passed = 0
        self.failed: list[str] = []

    def check(self, name: str, problems: list[str], detail: str = "", quiet: bool = False) -> bool:
        if problems:
            self.failed.append(name)
            print(f"  {name:<48} FAIL {detail}")
            for p in problems[:6]:
                print(f"      {p}")
            return False
        self.passed += 1
        if not quiet:
            print(f"  {name:<48} ok   {detail}")
        return True


def requests_pair(v: str | None) -> tuple[int, int] | None:
    m = re.fullmatch(r"(\d+) / (\d+)", v or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def configs(page: Page) -> list[tuple[str, str]]:
    """Every network in free play and every cited scenario, as (network, scenario or "")."""
    out = []
    for net, _ in page.call("options", "Published network"):
        page.call("choose", "Published network", net)
        page.call("settle")
        out.append((net, ""))
        out += [(net, sc) for sc, _ in page.call("options", "Cited scenario") if sc]
    return out


def go(page: Page, cfg: tuple[str, str]) -> None:
    """Load a network (and scenario) with the selects, as a reader would."""
    net, sc = cfg
    now = page.call("read")
    if now["network"] != net:
        page.call("choose", "Published network", net)
        page.call("settle")
    if sc and page.call("read")["scenario"] != sc:
        page.call("choose", "Cited scenario", sc)
    elif not sc and page.call("read")["scenario"]:
        page.call("choose", "Cited scenario", "")
    page.call("settle")


def speed(page: Page, prefix: str) -> None:
    value = next((v for v, label in page.call("options", "Simulation speed") if label.startswith(prefix)), None)
    if value is None:
        raise CannotRun(f'the speed select offers no "{prefix}..." option')
    page.call("choose", "Simulation speed", value)
    page.call("settle")


def name(cfg: tuple[str, str]) -> str:
    return f"{cfg[0]} {cfg[1] or 'free play'}"


def band_problems(page: Page, r: dict) -> list[str]:
    head = page.lit["band"]
    return [] if r["band"] and r["band"][0].startswith(head) else [f'band does not begin "{head}": {r["band"][:1]}']


# --- networks (4.4c.25) -------------------------------------------------------------------------------

def check_networks(page: Page, rep: Report, cfgs: list[tuple[str, str]]) -> None:
    print("networks: stepped, then the band, counters and supply read back")
    for cfg in cfgs:
        go(page, cfg)
        page.call("click", "Reset")
        n = 160 if cfg[1] else 22  # the SECOQC replay re-routes at ticks 60, 128 and 158
        page.call("steps", n)
        r = page.call("read")
        bad = page.problems() + band_problems(page, r)
        line2 = r["band"][1] if len(r["band"]) > 1 else ""
        if r["tick"] != n:
            bad.append(f"tick {r['tick']} after {n} Steps")
        pair = requests_pair(r["requests"])
        detail = f"{n} ticks; requests {r['requests']}"
        if (r["requests"] or "").startswith("not counted (route-only"):
            if page.lit["routeOnly"] not in r["band"][0]:
                bad.append("route-only, but the band lacks the route-only note")
            if not r["routeOnlyNote"]:
                bad.append("route-only, but the note under the drawing is missing")
            if r["keyLegend"]:
                bad.append("route-only, but the legend offers a key crossing a link")
            if "waiting for key" in line2:
                bad.append("route-only, but the band says it waits for key")
        elif cfg[1]:
            want = REPLAYS.get(cfg[1], {})
            route = r["band"][2] if len(r["band"]) > 2 else None
            if "route" in want and route != want["route"]:
                bad.append(f"ends on {route}, the source ends on {want['route']}")
            if "changes" in want and r["routeChanges"] != want["changes"]:
                bad.append(f"{r['routeChanges']} route changes, the source has {want['changes']}")
            if "failed" in want and (pair is None or pair[1] != want["failed"]):
                bad.append(f"requests {r['requests']}: the source reports none failing")
            detail += f"; {r['routeChanges']} route changes; {route}"
        elif pair is None:
            bad.append(f"free play counts no requests: {r['requests']}")
        else:
            ok, failed = pair
            if ok + failed != n:
                bad.append(f"{ok} ok + {failed} failed is not one request per tick over {n}")
            sup = supply_of(r["supply"])
            if not sup:
                bad.append(f"no supply line to compare with: {r['supply']}")
            else:
                hop, bps, key_bits, derived = sup
                per_s = bps / key_bits
                # The page rounds what it derives for display; a few per cent is rounding.
                if abs(derived - per_s) > 0.05 * per_s:
                    bad.append(f"the supply line derives {derived:g} keys/s from {bps:g} bps; "
                               f"{bps:g} / {key_bits} is {per_s:.4g}")
                detail += f"; {hop} {bps:g} bps = {per_s:.3g} keys/s"
                if per_s >= 1:
                    if failed:
                        bad.append(f"{hop} makes {per_s:.3g} keys/s, yet {failed} requests failed")
                    if "waiting for key" in line2:
                        bad.append("enough supply, but the band says it waits for key")
                else:
                    # One request a second against a hop that completes a key every
                    # 1/per_s s: only whole keys are relayed (one tick is one second).
                    want_ok = math.floor(n * per_s + 1e-9)
                    if ok != want_ok:
                        bad.append(f"{ok} delivered in {n} s; {hop}'s {bps:g} bps makes {want_ok} keys")
                    if f"waiting for key on {hop}" not in line2:
                        bad.append(f'band line "{line2}" does not name {hop} as the hop it waits on')
                    detail += f", so {want_ok} in {n} s"
        rep.check(name(cfg), bad, detail)
        sup = supply_of(r["supply"])
        if not cfg[1] and sup and sup[1] / sup[2] < 1:
            check_waiting_fraction(page, rep, cfg, sup[:3])
        page.call("click", "Reset")


def check_waiting_fraction(page: Page, rep: Report, cfg: tuple[str, str], sup: tuple[str, float, int]) -> None:
    """A slow hop: the band names it and how much of the next key it has made."""
    hop, bps, bits = sup
    page.call("click", "Reset")
    page.call("steps", 7)
    r = page.call("read")
    want = f"waiting for key on {hop} (next key {math.floor(7 * bps / bits * 100)} %)"
    bad = page.problems() + ([] if want in r["band"][1] else [f'band line "{r["band"][1]}" lacks "{want}"'])
    rep.check(f"{name(cfg)}: next key after 7 Steps", bad, want)


# --- controls (4.4c.26) -------------------------------------------------------------------------------

def wait_tick(page: Page, at_least: int, timeout: float) -> dict:
    deadline = time.monotonic() + timeout
    r = page.call("read")
    while (r["tick"] or 0) < at_least and time.monotonic() < deadline:
        time.sleep(0.1)
        r = page.call("read")
    return r


def check_controls(page: Page, rep: Report, cfgs: list[tuple[str, str]]) -> None:
    print("controls")
    keys = [c for c in cfgs if not c[1] and c[0].startswith("secoqc")] or [cfgs[0]]
    cfg = keys[0]
    go(page, cfg)
    page.call("click", "Reset")
    speed(page, "Fast")
    bad = []
    page.call("click", "Run")
    r = wait_tick(page, 3, 10)
    if r["status"] != "running" or r["tick"] < 3:
        bad.append(f"Run: status {r['status']}, tick {r['tick']} after up to 10 s")
    page.call("click", "Pause")
    page.call("settle")
    p1 = page.call("read")
    page.call("steps", 1)
    p2 = page.call("read")
    if p1["status"] != "paused" or p2["status"] != "paused" or p2["tick"] != p1["tick"] + 1:
        bad.append(f"Pause then Step: {p1['status']} t{p1['tick']} -> {p2['status']} t{p2['tick']}")
    page.call("click", "Resume")
    speed(page, "Slow")
    speed(page, "Fast")
    r = wait_tick(page, p2["tick"] + 2, 10)
    if r["status"] != "running" or r["tick"] < p2["tick"] + 2:
        bad.append(f"Resume after two speed changes: status {r['status']}, tick {r['tick']}")
    page.call("click", "Reset")
    page.call("settle")
    r = page.call("read")
    if r["status"] != "idle" or r["tick"] != 0:
        bad.append(f"Reset while running: status {r['status']}, tick {r['tick']}")
    rep.check(f"{name(cfg)}: Run, Pause, Step, Resume, speed, Reset", page.problems() + bad)

    # A failure on the first hop of the route moves the route off that hop.
    page.call("steps", 1)
    r = page.call("read")
    nodes = r["band"][2].removeprefix("Route: ").split(" > ") if len(r["band"]) > 2 else []
    links = [v for v, _ in page.call("options", "Failure target") if v.startswith("link:")]
    hop = next((v for v in links if len(nodes) > 1 and v[5:] in (f"{nodes[0]}-{nodes[1]}", f"{nodes[1]}-{nodes[0]}")), None)
    bad = []
    if not hop:
        bad.append(f"no failure target for the route's first hop ({nodes[:2]})")
    else:
        page.call("choose", "Failure target", hop)
        page.call("click", "Inject failure")
        page.call("steps", 1)
        after = page.call("read")
        moved = after["band"][2] if len(after["band"]) > 2 else ""
        if moved == r["band"][2] or f"{nodes[0]} > {nodes[1]}" in moved:
            bad.append(f"after failing {hop[5:]} the route still reads {moved}")
        if (after["routeChanges"] or "0") == "0":
            bad.append("no route change counted after the failure")
        page.call("click", "Clear failures")
        page.call("steps", 2)
    rep.check(f"{name(cfg)}: inject a failure on the route, clear it", page.problems() + bad,
              f"{hop[5:] if hop else '?'}")

    page.call("click", "Random link outage")
    page.call("steps", 3)
    page.call("click", "Clear failures")
    page.call("steps", 1)
    rep.check(f"{name(cfg)}: random link outage, cleared", page.problems() + band_problems(page, page.call("read")))

    nodes_all = [v for v, _ in page.call("options", "Demand to")]
    source = page.js('document.querySelector(\'select[aria-label="Demand from"]\')?.value ?? null')
    other = [v for v in nodes_all if v != source]
    if other:
        page.call("choose", "Demand to", other[-1])
        page.call("typeNumber", "Key requests per second", 2)
        page.call("settle")
        page.call("steps", 4)
        r = page.call("read")
        pair = requests_pair(r["requests"])
        bad = [] if pair and pair[0] + pair[1] == 8 else [f"2 requests/s over 4 ticks reads {r['requests']}"]
        rep.check(f"{name(cfg)}: another demand, 2 requests/s", page.problems() + bad, r["requests"] or "")
        page.call("typeNumber", "Key requests per second", 1)
    page.call("click", "Reset")

    for sc in [c for c in cfgs if c[1]]:
        go(page, sc)
        page.call("click", "Reset")
        page.call("steps", 1)
        events = page.call("eventButtons")
        if not events:
            continue
        before = page.call("read")["band"][2]
        bad, seen = [], [before]
        for label in events:
            page.call("click", label)
            page.call("steps", 1)
            seen.append(page.call("read")["band"][2])
        if len(seen) > 2 and (seen[1] == seen[0] or seen[-1] != seen[0]):
            bad.append(f"routes after {events}: {seen}")
        rep.check(f"{name(sc)}: its events", page.problems() + bad, " -> ".join(s.removeprefix("Route: ") for s in seen))
        page.call("click", "Reset")


# --- switches (4.4c.27) -------------------------------------------------------------------------------

def targets(cfg: tuple[str, str], cfgs: list[tuple[str, str]]) -> list[tuple[str, tuple[str, str]]]:
    """Every config one select reaches from cfg, with the select that does it."""
    nets = list(dict.fromkeys(c[0] for c in cfgs))
    out = [("Published network", (n, "")) for n in nets if n != cfg[0]]
    out += [("Cited scenario", c) for c in cfgs if c[0] == cfg[0] and c != cfg]
    return out


def parts_of(page: Page, cfg: tuple[str, str]) -> int:
    """How many parts this config's tick has, from the band during a Step."""
    go(page, cfg)
    page.call("click", "Reset")
    r = page.js("""new Promise((resolve) => {
        const t0 = performance.now(); let n = 0;
        window.__plab.click("Step");
        const look = () => {
          const m = /; now \\d+ of (\\d+), /.exec(window.__plab.band()[1] || "");
          if (m) n = Number(m[1]);
          if (n || performance.now() - t0 > 2500) resolve(n); else requestAnimationFrame(look);
        };
        requestAnimationFrame(look);
      })""")
    page.call("click", "Reset")
    return int(r or 0)


def switch_once(page: Page, rep: Report, src: tuple[str, str], part: int, drive: str,
                via: str, dst: tuple[str, str], leak_check: bool) -> bool | None:
    """True passed, False failed, None the part was never drawn in PART_TRIES ticks."""
    go(page, src)
    page.call("click", "Reset")
    page.call("settle", 2)
    wait = STEP_PLAY_WAIT_MS if drive == "Step" else RUN_PLAY_WAIT_MS
    res = {"done": False}
    for i in range(PART_TRIES):
        res = page.call("switchAt", part, drive if (drive == "Step" or i == 0) else "", via,
                        dst[1] if via == "Cited scenario" else dst[0], wait, timeout=wait / 1000 + 15)
        if res.get("done") or res.get("error"):
            break
    label = f"{drive} {name(src)} part {part} -> {name(dst)}"
    if not res.get("done") and not res.get("error"):
        print(f"  {label:<48} MISS parts drawn {res.get('seen')}")
        page.call("click", "Reset")
        return None
    time.sleep(SETTLE_S)
    page.call("settle")
    r = page.call("read")
    bad = page.problems() + band_problems(page, r)
    if res.get("error"):
        bad.append(res["error"])
    if (r["network"], r["scenario"] or "") != dst:
        bad.append(f"the selects read {r['network']} / {r['scenario']!r}, not {name(dst)}")
    if r["status"] != "idle" or r["tick"] != 0:
        bad.append(f"after the change: status {r['status']}, tick {r['tick']}")
    if leak_check and not bad:
        time.sleep(1.5)
        r2 = page.call("read")
        if r2["tick"] != 0:
            bad.append(f"{name(src)}'s run kept ticking after the change: tick {r2['tick']} 1.5 s later")
    ok = rep.check(label, bad, quiet=True)
    if r["crashed"]:
        page.load()
        speed(page, "Normal")
    return ok


def check_switches(page: Page, rep: Report, cfgs: list[tuple[str, str]]) -> None:
    speed(page, "Normal")  # the parts play at Normal; at Fast a Run lights none of them
    parts = {c: parts_of(page, c) for c in cfgs}
    if not all(parts.values()):
        rep.check("switches: every config draws its parts", [f"no parts drawn for {name(c)}" for c, n in parts.items() if not n])
        return
    print("switches: " + "; ".join(f"{name(c)} {n}" for c, n in parts.items()) + " parts")
    tally = {True: 0, False: 0, None: 0}
    for src in cfgs:
        first = True
        for via, dst in targets(src, cfgs):
            for part in range(1, parts[src] + 1):
                tally[switch_once(page, rep, src, part, "Step", via, dst, False)] += 1
            tally[switch_once(page, rep, src, parts[src], "Run", via, dst, first)] += 1
            first = False
    total = sum(tally.values())
    print(f"  {total} changes while a tick played: {tally[True]} clean, {tally[False]} failed, "
          f"{tally[None]} not tried (the part was not drawn in {PART_TRIES} ticks)")
    rep.check("switches: the part was drawn for every change", [f"{tally[None]} of {total} not tried"] if tally[None] else [])


# --- levels (4.4c.31) --------------------------------------------------------------------------------

def band_route_hops(band: list[list[str]], tone: str) -> int | None:
    """Hops in the route a band names: "Numbers: K3 > K2 > O2: ...", wrapped over lines."""
    text = " ".join(t for k, t in band if k == tone)
    m = re.match(r"^\w+: (.+?): ", text)
    return len(m.group(1).split(" > ")) - 1 if m else None


def check_levels(page: Page, rep: Report, cfgs: list[tuple[str, str]]) -> None:
    print("levels: the level-routing section, stepped and traced on every network")
    hop_s = int(page.lit["levels_hop_ms"]) / 1000
    select = page.lit["levels_select"]
    for cfg in [c for c in cfgs if not c[1]]:
        go(page, cfg)
        # The level-routing section sits in its own tab of the page (src/pages/ProtocolLab.tsx): choose it first.
        page.js("(() => { const b = [...document.querySelectorAll('[role=\"tab\"]')].find((x) => (x.textContent || '').trim() === \"Routing on levels (this project's model)\"); if (b) b.click(); return !!b; })()")
        page.call("settle")
        lv = page.call("levels")
        bad: list[str] = []
        detail = ""
        if not lv["panel"]:
            bad.append("no level-routing section")
        elif lv["noChoice"]:
            if lv["rows"] or lv["cursor"] is not None:
                bad.append(f"says it has no choice, yet shows rows {lv['rows']} or a figure")
            detail = "no pair with a choice"
        else:
            if lv["rows"] != ["three", "supply", "check"]:
                bad.append(f"rows {lv['rows']}, not three, supply and check")
            tables = [v for v, _ in page.call("options", select)]
            if len(tables) != 2:
                bad.append(f'"{select}" offers {tables}')
            for table in tables:
                page.call("choose", select, table)
                page.call("levelsClick", "Reset")
                page.call("settle")
                r0 = page.call("levels")
                if r0["cursor"] != -1 or r0["numbers"] or r0["levels"]:
                    bad.append(f"{table}: Reset left step {r0['cursor']} and {r0['numbers'] + r0['levels']} hops drawn")
                page.call("levelsClick", "Step")
                page.call("settle")
                r1 = page.call("levels")
                if r1["cursor"] != 0:
                    bad.append(f"{table}: Step from Reset shows step {r1['cursor']}")
                if not r1["numbers"] or not r1["levels"]:
                    bad.append(f"{table}: {r1['numbers']} numbers and {r1['levels']} levels hops drawn")
                if not r1["running"]:
                    bad.append(f"{table}: Step traced nothing")
                for tone, drawn in (("numbers", r1["numbers"]), ("levels", r1["levels"])):
                    named = band_route_hops(r1["band"], tone)
                    if named != drawn:
                        bad.append(f"{table}: the band names {named} {tone} hops, the figure draws {drawn}")
                deadline = time.monotonic() + hop_s * max(r1["numbers"], r1["levels"], 1) + 3
                r2 = r1
                while (r2["running"] or r2["dashed"]) and time.monotonic() < deadline:
                    time.sleep(0.1)
                    r2 = page.call("levels")
                if r2["running"] or r2["dashed"]:
                    bad.append(f"{table}: {r2['running']} hops still tracing and {r2['dashed']} not drawn whole after the trace")
                detail += f"{table}: {r1['numbers']} and {r1['levels']} hops; "
        rep.check(f"{cfg[0]}: routing on levels", page.problems() + bad, detail.rstrip("; "))
        page.js("(() => { const b = [...document.querySelectorAll('[role=\"tab\"]')].find((x) => (x.textContent || '').trim() === \"Topology: the key relay (simulation)\"); if (b) b.click(); return !!b; })()")
        page.call("settle")

    # The network changed while the section's replay plays: the replay of the new network is shown whole and stops.
    with_choice = []
    for c in [c for c in cfgs if not c[1]]:
        go(page, c)
        page.js("(() => { const b = [...document.querySelectorAll('[role=\"tab\"]')].find((x) => (x.textContent || '').trim() === \"Routing on levels (this project's model)\"); if (b) b.click(); return !!b; })()")
        page.call("settle")
        if not page.call("levels")["noChoice"]:
            with_choice.append(c)
    if len(with_choice) >= 2:
        a, b = with_choice[0], with_choice[1]
        go(page, a)
        page.js("(() => { const b = [...document.querySelectorAll('[role=\"tab\"]')].find((x) => (x.textContent || '').trim() === \"Routing on levels (this project's model)\"); if (b) b.click(); return !!b; })()")
        page.call("settle")
        page.call("levelsClick", "Reset")
        page.call("levelsClick", "Play")
        time.sleep(1.0)
        before = page.call("levels")
        page.call("choose", "Published network", b[0])
        page.call("settle")
        after = page.call("levels")
        time.sleep(2.0)
        later = page.call("levels")
        bad = []
        if not before["playing"]:
            bad.append("Play did not start the replay")
        if after["playing"] or later["cursor"] != after["cursor"]:
            bad.append(f"after the change the replay still plays: step {after['cursor']}, then {later['cursor']}")
        rep.check(f"{a[0]} to {b[0]} while the levels replay plays", page.problems() + bad,
                  f"step {before['cursor']} -> {after['cursor']}")


# --- relays (4.4c.34) --------------------------------------------------------------------------------

#: What the "Who can read a relayed key?" section shows: the pairs offered, the routes listed, the table's rows and the
#: answer for what is ticked.
RELAYS_JS = """(() => { const out = document.querySelector('main [data-relay-answer]'); if (!out) return null;
  const table = document.querySelector('main table[data-relay-trust]');
  let box = table; while (!box.querySelector('ul')) box = box.parentElement;
  return { routes: [...box.querySelector('ul').querySelectorAll('li')].map((l) => l.textContent.split(' \u2013 ')),
           rows: Object.fromEntries([...table.querySelectorAll('tbody tr')].map((r) => [r.dataset.row, [...r.cells].slice(1, -1).map((c) => c.textContent.trim())])),
           ticks: [...box.querySelectorAll('fieldset label')].map((l) => l.textContent.trim()),
           answer: out.dataset.relayAnswer, text: out.textContent.trim() }; })()"""


#: The two ticks of the attacker's list that are not nodes.
OVERHEARD, BROKEN = "the ciphertexts between key managers", "ML-KEM is broken later"


def check_relays(page: Page, rep: Report, cfgs: list[tuple[str, str]]) -> None:
    print("relays: who can read a relayed key, on every pair of every network")
    pair_select, scheme_select = "Two nodes that need a relay", "How the key is relayed"
    tick = ("(() => {{ const b = [...document.querySelectorAll('main fieldset label')].find((l) => l.textContent.trim() === {name});"
            " b.querySelector('input').click(); return true; }})()")
    chains = True  # the chains at the end of the list are the same on every network
    for cfg in [c for c in cfgs if not c[1]]:
        go(page, cfg)
        bad: list[str] = []
        if page.js(RELAYS_JS) is None:
            if not page.js("document.querySelector('main').textContent.includes('Every two nodes of this network have a link of their own')"):
                bad.append("no answer, and no sentence saying why")
            rep.check(f"{cfg[0]}: who can read a relayed key", page.problems() + bad, "no pair needs a relay")
            continue
        pairs = [v for v, name in page.call("options", pair_select) if chains or "a chain of" not in name]
        chains, asked = False, 0
        for v in pairs:
            page.call("choose", pair_select, v)
            page.call("settle")
            r = page.js(RELAYS_JS)
            relays, two = r["routes"][0][1:-1], len(r["routes"]) > 1
            # Worked out here from the routes alone: who can read the key alone, and the fewest who can with the
            # ciphertexts: every relay, the first, one on each of two routes, two relays an odd number of places apart, or nobody.
            every, nobody = [[n] for n in relays], []
            sides = [[a, b] for a in relays for b in r["routes"][1][1:-1]] if two else []
            want = {"key-hop": [relays, every], "random-hop": [relays, every], "destination": [relays[:1], every], "central": [relays[:1], every],
                    "split": [nobody, sides] if two else None, "pqc-layer": [nobody, nobody],
                    "skip": [nobody, [[a, b] for i, a in enumerate(relays) for b in relays[i + 1::2]]]}

            def differs(rows: dict[str, list[str]], want: dict) -> str | None:
                """The first row that is not what `want` says, whatever the order it names nodes in."""
                if list(rows) != list(want):
                    return f"rows {list(rows)}"
                for k, cells in rows.items():
                    if want[k] is None:
                        if cells != ["not possible: these two nodes have no second separate route"]:
                            return f"{k}: {cells}"
                        continue
                    alone = [] if cells[0] == "none" else cells[0].split(", ")
                    sets = [] if cells[1] == "none, even all together" else [sorted(s.split(" + ")) for s in cells[1].split(" or ")]
                    if sorted(alone) != sorted(want[k][0]) or sorted(sets) != sorted(sorted(s) for s in want[k][1]):
                        return f"{k}: {cells}, not {want[k]}"
                return None

            if found := differs(r["rows"], want):
                bad.append(f"{r['routes']}: the table says {found}")
            # With ML-KEM broken, the post-quantum layer is gone, and nothing else changes.
            page.js(tick.format(name=json.dumps(BROKEN)))
            page.call("settle")
            if found := differs(page.js(RELAYS_JS)["rows"], want | {"pqc-layer": [relays, every]}):
                bad.append(f"{r['routes']}, ML-KEM broken: the table says {found}")
            page.js(tick.format(name=json.dumps(BROKEN)))
            for scheme in want:
                if scheme == "split" and not two:
                    continue
                page.call("choose", scheme_select, scheme)
                page.call("settle")
                shown = page.js(RELAYS_JS)
                for name in [t for t in shown["ticks"] if t not in (OVERHEARD, BROKEN)]:
                    page.js(tick.format(name=json.dumps(name)))
                    page.call("settle")
                    one = page.js(RELAYS_JS)
                    alone = name in want[scheme][0]
                    if (one["answer"] == "readable") != alone or not one["text"].startswith(name):
                        bad.append(f"{r['routes'][0]}, {scheme}, {name} ticked: {one['text'][:80]!r}")
                    page.js(tick.format(name=json.dumps(name)))
                    asked += 1
        rep.check(f"{cfg[0]}: who can read a relayed key", page.problems() + bad, f"{len(pairs)} pairs, {asked} answers")


#: What the controller writes to each node: the table's cells by node, this page's check and the who-may-write table.
SETTINGS_JS = """(() => { const t = document.querySelector('main table[data-node-settings]'); if (!t) return null;
  const check = document.querySelector('main [data-settings-check]');
  return { rows: [...t.querySelectorAll('tbody tr')].map((r) => [...r.cells].map((c) => c.textContent.trim())), check: check.dataset.settingsCheck,
           says: check.textContent, route: document.querySelector('main [data-control-route]').textContent,
           pressed: [...document.querySelectorAll('[aria-label="Break one of the settings"] button[aria-pressed="true"]')].map((b) => b.textContent),
           may: [...document.querySelectorAll('main table[data-may-write] tbody tr')].map((r) => [...r.cells].slice(0, 3).map((c) => c.textContent)) }; })()"""


def check_settings(page: Page, rep: Report, cfgs: list[tuple[str, str]]) -> None:
    print("settings: what the controller writes to each node, for every pair of every network that needs a relay")
    network, first, second = "Network to certify", "First end node", "Second end node"
    faults = {"A route that does not connect": "gap", "A loop": "loop", "An interface that does not exist": "interface"}
    press = "[...document.querySelectorAll('[aria-label=\"Break one of the settings\"] button')].find((b) => b.textContent === {name}).click()"
    for net in [v for v, _ in page.call("options", network)]:
        page.call("choose", network, net)
        page.call("settle")
        bad: list[str] = []
        relayed = 0
        nodes = dict(page.call("options", first)) | dict(page.call("options", second))
        for a, b in itertools.combinations(sorted(nodes), 2):
            # Each select leaves out the other's node, so the second end moves out of the first's way.
            spare = next(n for n in nodes if n not in (a, b))
            for end, node in ((second, spare), (first, a), (second, b)):
                if node in dict(page.call("options", end)):
                    page.call("choose", end, node)
                    page.call("settle")
            s = page.js(SETTINGS_JS)
            if s is None:
                continue
            relayed += 1
            route = s["route"].removeprefix("Route before the revocation: ").rstrip(".").split(" > ")
            if [r[0] for r in s["rows"]] != route or [r[3] for r in s["rows"]] != ["none", *route[:-1]] or [r[4] for r in s["rows"]] != [*route[1:], "none"]:
                bad.append(f"{route}: the hops read {[(r[0], r[3], r[4]) for r in s['rows']]}")
            if s["check"] != "passes" or s["pressed"]:
                bad.append(f"{route}: {s['says']}")
            for name, fault in faults.items():
                page.js(press.format(name=json.dumps(name)))
                page.call("settle")
                broken = page.js(SETTINGS_JS)
                if broken["check"] != fault or broken["pressed"] != [name] or broken["rows"] == s["rows"]:
                    bad.append(f"{route}, {name}: {broken['says']}")
            page.js(press.format(name=json.dumps(name)))
            page.call("settle")
            if page.js(SETTINGS_JS) != s:
                bad.append(f"{route}: the last fault, pressed again, is not taken back")
            if s["may"] != [["The controller", "yes", "yes"], ["The operator", "yes", "no"], ["Anyone else (an outsider)", "no", "no"]]:
                bad.append(f"who may write reads {s['may']}")
        rep.check(f"{net}: what the controller writes to each node", page.problems() + bad, f"{relayed} routes, {3 * relayed} faults")


#: What "Many demands at once" shows: its replay's line, and its three tables' cells by row.
DEMANDS_JS = """(() => { const rows = (name, key) => { const t = document.querySelector(`main table[data-demands-${name}]`);
    return t && Object.fromEntries([...t.querySelectorAll('tbody tr')].map((r) => [r.dataset[key], [...r.cells].map((c) => c.textContent.trim())])); };
  const svg = document.getElementById('protocol-lab-demands-svg');
  return { line: document.querySelector('main p[data-replay-line="the demands as they are routed"]').textContent, result: rows('result', 'row'),
           links: rows('links', 'link'), rules: rows('rules', 'rule'), routes: svg.querySelectorAll('[data-route]').length,
           dry: [...svg.querySelectorAll('line[data-marked="true"]')].map((l) => l.dataset.link), says: svg.getAttribute('aria-label') }; })()"""
#: The same rate for every pair of nodes, in bit/s: fewest hops, widest, max-min and the best possible.
SAME_RATE = {"cambridge-2019": [2.22e6, 1.2e6, 1.2e6, 2.31e6], "secoqc-vienna-2008": [333.3, 416.7, 500, 583.3], "tokyo-2010": [700, 525, 1000, 1025],
             "nicosia-2026-n1": [240, 166.7, 240, 240]}


def bps(text: str) -> float:
    """"333.3 bit/s" -> 333.3, "2.22 Mbit/s" -> 2220000.0."""
    number, unit = text.split()
    return float(number) * {"bit/s": 1, "kbit/s": 1e3, "Mbit/s": 1e6}[unit]


def check_demands(page: Page, rep: Report, cfgs: list[tuple[str, str]]) -> None:
    print("demands: many demands at once, by every rule on the networks that have a choice")
    network, who, rule_select = "Network for many demands", "Who asks for key", "Rule for many demands"
    press = "(() => {{ const b = [...document.querySelectorAll('main button')].find((x) => x.title.startsWith({title})); if (b.disabled) return false; b.click(); return true; }})()"

    def click(title: str) -> bool:
        done = page.js(press.format(title=json.dumps(title)))
        page.call("settle")
        return done

    step, reset = "Show the next step of the demands", "Reset the replay of the demands"
    offered = [v for v, _ in page.call("options", network)]
    rep.check("the networks offered", [] if offered == list(SAME_RATE) else [f"{offered}"])
    for net in offered:
        page.call("choose", network, net)
        page.call("choose", who, "pairs")
        page.call("settle")
        shown = page.js(DEMANDS_JS)
        got = [bps(shown["rules"][r][1]) for r in ("hops", "widest", "max-min", "best")]
        bad = [] if got == SAME_RATE[net] else [f"{got}, not {SAME_RATE[net]}"]
        page.call("choose", who, "demands")
        page.call("settle")
        asked = 0
        for rule in ("hops", "widest", "max-min", "priority"):
            page.call("choose", rule_select, rule)
            page.call("settle")
            click(reset)
            demands = len(page.js(DEMANDS_JS)["result"]) - 1
            for k in range(demands):
                click(step)
                r = page.js(DEMANDS_JS)
                where = f"{rule}, step {k + 1}"
                if not r["line"].startswith(f"Step {k + 1} of {demands}: ") or r["line"] not in r["says"]:
                    bad.append(f"{where}: the line reads {r['line'][:60]!r}, the figure {r['says'][-60:]!r}")
                # Added up here from the results alone: what each link carries, is left with, and which are dry.
                spent = {cells[0]: 0.0 for cells in r["links"].values()}
                placed = [r["result"][str(i + 1)] for i in range(k + 1)]
                for _, route, wants, gets, _ in placed:
                    nodes = route.split(" > ") if " > " in route else []
                    for a, b in zip(nodes, nodes[1:]):
                        spent[f"{a}-{b}" if f"{a}-{b}" in spent else f"{b}-{a}"] += bps(gets)
                    if bps(gets) > bps(wants):
                        bad.append(f"{where}: {gets} for {wants}")
                for link, rate, _, left in r["links"].values():
                    if abs(bps(rate) - spent[link] - (0 if left == "dry" else bps(left))) > 0.012 * bps(rate):
                        bad.append(f"{where}: {link} has {rate}, spends {spent[link]:.0f} and is left with {left}")
                if sorted(r["dry"]) != sorted(x for x, c in r["links"].items() if c[3] == "dry"):
                    bad.append(f"{where}: the figure marks {r['dry']}")
                if r["routes"] != sum(" > " in row[1] for row in placed):
                    bad.append(f"{where}: {r['routes']} routes drawn")
                if bps(r["result"]["total"][2]) > bps(r["result"]["total"][3]) * 1.005:
                    bad.append(f"{where}: more than the best possible, {r['result']['total']}")
                asked += 1
        rep.check(f"{net}: the same rate for every pair as published here, and each rule's shares add up", page.problems() + bad, f"{asked} steps")
    added = [click("Add a demand") for _ in range(3)]
    removed = [click("Remove demand 1") for _ in range(4)]
    left = len(page.js(DEMANDS_JS)["result"]) - 1
    rep.check("two to five demands", page.problems() + ([] if (added, removed, left) == ([True, True, False], [True] * 3 + [False], 2) else [f"{added} {removed} {left}"]))


PHASES = {"networks": check_networks, "controls": check_controls, "switches": check_switches,
          "levels": check_levels, "relays": check_relays, "demands": check_demands, "settings": check_settings}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dist", type=Path, default=ROOT / "services/webui-frontend/dist")
    ap.add_argument("--caddyfile", type=Path, default=ROOT / "deploy/Caddyfile")
    ap.add_argument("--policy", help="serve this policy instead of the Caddyfile's (to show the gate fails)")
    ap.add_argument("--base", help="drive this deployed origin (https://...) instead of serving --dist")
    ap.add_argument("--chrome", help="path to Chrome or Chromium (default: first one on PATH)")
    ap.add_argument("--no-sandbox", action="store_true", help="pass --no-sandbox to Chrome (CI runners)")
    ap.add_argument("--only", default=",".join(PHASES), help=f"comma-separated subset of {','.join(PHASES)}")
    a = ap.parse_args()
    sys.stdout.reconfigure(line_buffering=True)  # a CI log shows each line as it is checked
    phases = [p.strip() for p in a.only.split(",") if p.strip()]
    if not phases or any(p not in PHASES for p in phases):
        print(f"error: --only takes {','.join(PHASES)}", file=sys.stderr)
        return 2

    try:
        lit = page_literals()
        chrome = csp_smoke.find_chrome(a.chrome)
        if not chrome:
            raise CannotRun("no Chrome or Chromium found")
        policy = None
        if not a.base:
            if not (a.dist.resolve() / "index.html").is_file():
                raise CannotRun(f"no build at {a.dist} (run `npx vite build` in services/webui-frontend)")
            policy = a.policy or csp_smoke.enforced_policy(a.caddyfile)
            if not policy:
                raise CannotRun(f"{a.caddyfile} has no single enforced Content-Security-Policy line")
        version = subprocess.run([chrome, "--version"], capture_output=True, text=True).stdout.strip()
    except CannotRun as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    rep = Report()
    server = None
    with tempfile.TemporaryDirectory(prefix="protocol-lab-smoke-") as tmp:
        cdp = Chrome(chrome, Path(tmp) / "profile", a.no_sandbox)  # before the server's thread
        try:
            if a.base:
                base = a.base.rstrip("/")
            else:
                server = http.server.ThreadingHTTPServer(
                    ("127.0.0.1", 0), functools.partial(csp_smoke.Handler, policy=policy, dist=a.dist.resolve()))
                threading.Thread(target=server.serve_forever, daemon=True).start()
                base = f"http://127.0.0.1:{server.server_address[1]}"
            where = "the deployed page" if a.base else f"policy {'from --policy' if a.policy else 'from Caddyfile'}"
            print(f"{version}; {PAGE}; {where}")
            page = Page(cdp, base + PAGE, lit, served_here=not a.base)
            page.load()
            loaded = page.problems()
            loaded += page.self_check()
            print("planted exception, console error and CSP violation: all seen")
            if page.plant_note:
                print(f"  planted once more after a miss: {page.plant_note}")
            rep.check(f"{PAGE} loads and renders", loaded + band_problems(page, page.call("read")))
            cfgs = configs(page)
            page.call("choose", "Published network", cfgs[0][0])
            started = time.monotonic()
            for p in phases:
                PHASES[p](page, rep, cfgs)
            print(f"{rep.passed + len(rep.failed)} checks, {len(rep.failed)} failed, "
                  f"{time.monotonic() - started:.0f} s")
        except CannotRun as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        finally:
            cdp.close()
            if server:
                server.shutdown()
    return 1 if rep.failed else 0


if __name__ == "__main__":
    sys.exit(main())
