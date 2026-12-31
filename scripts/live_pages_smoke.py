#!/usr/bin/env python3
"""The pages that read the running stack, in a real Chrome against a stack on this machine: does each show what the stack answers?

    python3 scripts/live_pages_smoke.py --base http://127.0.0.1:5173                        # both lanes up
    python3 scripts/live_pages_smoke.py --base http://127.0.0.1:5173 --stopped bob-ipsec    # ... and after `docker stop bob-ipsec`

scripts/spa_tabs_smoke.py checks every page of a build that no backend answers. Here each value on a page is compared with the
backend's own answer, asked for by this script just before and just after. Three requests that change nothing on the stack leave a
page besides GET: liboqs's agility matrix, its round trips and what it encapsulates to the browser's key. So it takes a stack on this machine only. Exit 1 when a check failed, 2
when none could be made.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import csp_smoke
import protocol_lab_smoke as plab
import spa_tabs_smoke as spa
from spa_tabs_smoke import LINES_JS, MAIN_SAYS_JS, choose_view, until, use

#: Both lanes as README.md starts them, by container name.
SERVICES = ("alice", "bob", "bb84-kme-a", "bb84-kme-b", "webui-backend", "stack-status", "webui-frontend", "pqc-validator", "alice-ipsec", "bob-ipsec")
NOT_SEEN = "— not observed —"
GUARD = 'if (method !== "GET" && method !== "HEAD") {'
ASKS = 'if (method !== "GET" && method !== "HEAD" && !/^\\/api\\/pqc\\/(agility|roundtrip|interop)$/.test(new URL(req ? req.url : String(input), location.href).pathname)) {'


class Stack:
    def __init__(self, base: str, stopped: str | None):
        self.base, self.stopped = base, stopped

    def ask(self, path: str, method: str = "GET") -> tuple[int, dict | list]:
        try:
            with urllib.request.urlopen(urllib.request.Request(self.base + path, method=method), timeout=60) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def get(self, path: str) -> dict:
        return self.ask(path)[1]


def after(lines: list[str], label: str, nth: int = 0) -> str | None:
    """The line under the nth line that is `label`: how a label and its value come out of the page's text."""
    at = [i for i, x in enumerate(lines) if x == label]
    return lines[at[nth] + 1] if len(at) > nth and at[nth] + 1 < len(lines) else None


def containers(t: spa.Tabs, s: Stack, bad: list[str]) -> str:
    t.go("/")
    bad += choose_view(t, "Status")
    rows = "Object.fromEntries([...document.querySelectorAll('main table tr')].map((r) => [...r.cells].map((c) => c.innerText.trim())).filter((c) => c.length > 1).map((c) => [c[0], c[1]]))"
    want = {n: "exited" if n == s.stopped else "running" for n in SERVICES}
    said = until(t, rows, lambda v: all((v or {}).get(n, "").startswith(w) for n, w in want.items()), 20)
    bad += [f"{n}: it says {said.get(n)!r}, not {w!r}" for n, w in want.items() if not said.get(n, "").startswith(w)]
    told = {x["name"]: x["status"] for x in s.get("/api/stack")}
    bad += [f"{n}: the backend says {told.get(n)!r}, not {w!r}" for n, w in want.items() if told.get(n) != w]
    return f"{len(want)} containers"


def rounds(t: spa.Tabs, s: Stack, bad: list[str]) -> str:
    t.go("/")
    bad += choose_view(t, "KME rounds")
    count = lambda: int(after(t.js(LINES_JS), "Rounds accepted") or -1)  # noqa: E731
    until(t, MAIN_SAYS_JS, lambda v: "Rounds accepted" in v, 20)
    low = s.get("/api/stats")["alice"]
    first = count()
    deadline = time.monotonic() + 60
    while (now := count()) <= first and time.monotonic() < deadline:
        time.sleep(0.5)
    lines, high = t.js(LINES_JS), s.get("/api/stats")["alice"]
    # The page asks every second or so, and both lanes ask one KME: what it shows may be two rounds behind.
    if not low["rounds_accepted"] - 2 <= first < now <= high["rounds_accepted"]:
        bad.append(f"accepted rounds: the page says {first} and then {now}, the KME {low['rounds_accepted']} and then {high['rounds_accepted']}")
    if after(lines, "Rounds aborted") != str(high["rounds_aborted"]):
        bad.append(f"aborted rounds: {after(lines, 'Rounds aborted')}, not {high['rounds_aborted']}")
    if not any(f"{high['modelled_skr_bps']:.3e}".replace("e+0", "e+") in x for x in lines):
        bad.append(f"the modelled rate {high['modelled_skr_bps']:.4g} bit/s is not on the page")
    points = t.js("[...document.querySelectorAll('main .js-plotly-plot')].map((p) => p.data[0].x.length)")
    if len(points) != 2 or min(points) < 2:
        bad.append(f"the two charts have {points} points")
    return f"{first} accepted, then {now}"


def logs(t: spa.Tabs, s: Stack, bad: list[str]) -> str:
    t.go("/")
    bad += choose_view(t, "Logs")
    names = [n for n in SERVICES if n.split("-")[0] in ("alice", "bob", "bb84")]
    for n in names:
        use(t, "button", n, bad)
        sent = {x.strip() for x in s.get(f"/api/logs/{n}")["log"].splitlines() if len(x.strip()) > 30}
        most = 0.9 * len(sent)  # the page's tail may be a little younger: its oldest lines are then gone
        shown = until(t, LINES_JS, lambda v, sent=sent, most=most: len(sent & set(v)) >= most, 20)
        if not sent or len(sent & set(shown)) < most:
            bad.append(f"{n}: {len(sent & set(shown))} of the {len(sent)} lines the backend sends are on the page")
    return f"{len(names)} logs"


def verification(t: spa.Tabs, s: Stack, bad: list[str]) -> str:
    source = (spa.ROOT / "services/pqc-validator/app/main.py").read_text(encoding="utf-8")
    names = [n for k in ("KEM", "SIG") for n in re.findall(r'"([^"]+)"', re.search(rf"^DEFAULT_{k}_ALGOS\b.*?\]", source, re.S | re.M)[0])]
    t.go("/verify")
    said = until(t, MAIN_SAYS_JS, lambda v: all(n in v for n in names) and "TNO optimal" in v, 90)
    table = t.js("[...document.querySelectorAll('main table')].map((x) => [...x.rows].map((r) => [...r.cells].map((c) => c.innerText.trim())))")
    matrix = [r for rows in table for r in rows if r and r[0] in names]
    if sorted(r[0] for r in matrix) != sorted(names):
        bad.append(f"the agility matrix has {[r[0] for r in matrix]}, and the backend runs {names}")
    bad += [f"{r[0]}: {r}" for r in matrix if not r[3].startswith("PASS ✓")]
    if len(families := {tuple(r[1:3]) for r in matrix}) != 4:
        bad.append(f"families: {sorted(families)}, not two of KEMs and two of signatures")
    title = next((x for x in said.splitlines() if "Crypto-Agility Matrix" in x), "")
    bad += [f"the matrix's title {title!r} does not name {n}" for n in sorted({re.match(r"ML-KEM|HQC|ML-DSA|SLH.DSA", n)[0].replace("_", "-") for n in names}) if n not in title]
    rows = spa.rows_of(spa.saved(t, "CSV", bad, only=1), "verification", bad)
    if not set(names) <= {v for r in rows for v in r.values()}:
        bad.append(f"the saved CSV has {len(rows)} rows, not all {len(names)} algorithms")
    k, lines = s.get("/api/verify/keyrate"), [x.strip() for x in said.splitlines() if x.strip()]
    for label, v in (("Ours (bits/pulse)", k["ours_closed_form"]["rate_per_pulse"]), ("TNO (bits/pulse)", k["tno"]["rate_per_pulse"])):
        if float(after(lines, label) or 0) != float(f"{v:.3e}"):
            bad.append(f"{label}: {after(lines, label)}, not {v:.3e}")
    if k["distance_km"] != 10 or k["verdict"] != "agree" or "YES (rates within 10x)" not in said:
        bad.append(f"at {k['distance_km']} km the verdict is {k['verdict']!r}")
    bad += [f"{r[0]}: {r[1]}" for rows in table for r in rows if r[0].startswith("Phase budgets add up") and r[1] != "YES ✓"]
    return f"{len(matrix)} algorithms; {k['tno']['rate_per_pulse'] / k['ours_closed_form']['rate_per_pulse']:.2f} times the closed form"


def key_rate(t: spa.Tabs, s: Stack, bad: list[str]) -> str:
    """/physics computes its rates in the browser: per pulse as the backend's own implementation has it, and for a finite key as the KMEs report."""
    k, kmes = s.get("/api/verify/keyrate")["ours_closed_form"], {n: x["modelled_skr_bps"] for n, x in s.get("/api/stats").items()}
    if len(kmes) != 2 or len(set(kmes.values())) != 1:
        bad.append(f"the KMEs report {kmes}")
    kme = kmes["alice"]
    t.go("/physics")
    lines = until(t, LINES_JS, lambda v: "SKR (bps), finite key, as the KMEs report it" in v, 30)
    for label, want in (("SKR (bits/pulse), asymptotic", k["rate_per_pulse"]), ("SKR (bps), asymptotic", k["skr_bps"]), ("SKR (bps), finite key, as the KMEs report it", kme)):
        if float(after(lines, label) or 0) != float(f"{want:.3e}"):
            bad.append(f"{label}: {after(lines, label)}, not {want:.3e}")
    return f"{k['rate_per_pulse']:.3e} bits a pulse, {kme:.3e} bit/s for a finite key"


def round_trips(t: spa.Tabs, s: Stack, bad: list[str]) -> str:
    """The browser's ML-KEM against liboqs in the stack: the server encapsulates to the browser's key, and both print the secret's digest."""
    t.go("/pqc")
    kems, digests = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"), []
    for kem in kems:
        use(t, "select", "KEM", bad, kem)
        use(t, "button", "Run round-trips", bad)
        lines = until(t, LINES_JS, lambda v, kem=kem: f'"algo": "{kem}",' in v and "Their SHA-256 (liboqs)" in v, 60)
        ours, theirs = after(lines, "Our SHA-256 (@noble)"), after(lines, "Their SHA-256 (liboqs)")
        if not re.fullmatch(r"[0-9a-f]{32}…", ours or "") or ours != theirs or '"ss_match": true,' not in lines:
            bad.append(f"{kem}: the browser's secret has the digest {ours}, liboqs's {theirs}")
        digests.append(ours)
    if len(set(digests)) != len(kems):
        bad.append(f"the digests of {len(kems)} runs are {digests}")
    return f"{', '.join(kems)} agree with liboqs"


def lanes(t: spa.Tabs, s: Stack, bad: list[str]) -> str:
    """Both lanes, and what is said of both ends: four times yes, and with one end stopped not `no` but that it was not observed."""
    want = NOT_SEEN if s.stopped == "bob-ipsec" else "yes"
    ends = ("PPK required, both ends", "PPK in use, both ends", "ML-KEM, both ends", "SPIs pair across ends")
    t.go("/vpn")
    both = lambda v: all((after([x.strip() for x in v.splitlines() if x.strip()], e) or "").startswith(want) for e in ends)  # noqa: E731
    lines = [x.strip() for x in until(t, MAIN_SAYS_JS, both, 90).splitlines() if x.strip()]
    bad += [f"{e}: {after(lines, e)!r}, not {want!r}" for e in ends if not (after(lines, e) or "").startswith(want)]
    if s.stopped:
        return f"four times {want!r}"
    got = s.get("/api/vpn/protocols")
    for nth, lane in enumerate((got["wireguard"], got["wireguard"]["data_tunnel"], got["ipsec"])):
        if lane["status"] != "established" or after(lines, "Status", nth) != "established":
            bad.append(f"{lane.get('interface', 'IPsec')}: the page says {after(lines, 'Status', nth)!r}, the backend {lane['status']!r}")
    if got["ipsec"]["proposal"] not in lines or "/KE1_ML_KEM_768/PPK" not in got["ipsec"]["proposal"]:
        bad.append(f"the negotiated proposal {got['ipsec']['proposal']!r} is not on the page, or has no ML-KEM and PPK")
    for nth, kind in enumerate(("arnika: HKDF-SHA3-256(QKD || PQC-HPKE)", "rosenpass")):
        if after(lines, "PSK writer (configured)", nth) != kind:
            bad.append(f"wg{nth}'s key comes from {after(lines, 'PSK writer (configured)', nth)!r}, not {kind!r}")
    return got["ipsec"]["proposal"]


def rotation(t: spa.Tabs, s: Stack, bad: list[str]) -> str:
    t.go("/")
    bad += choose_view(t, "Key rotation record")
    use(t, "checkbox", "the running stack's latest rotation", bad)
    lane = "[...document.querySelectorAll('main input[name=\"rotation-lane\"]')]"
    seen = t.js(f"{lane}.map((r) => r.closest('label').innerText.trim())")
    for i, name in enumerate(seen):
        t.js(f"{lane}[{i}].click()")
        said = until(t, MAIN_SAYS_JS, lambda v: "its latest one, of" in v, 60)
        if "its latest one, of" not in said:
            bad.append(f"{name}: {next((x for x in said.splitlines() if 'Not observed' in x or 'Asking' in x), 'no latest rotation')[:160]!r}")
    if len(seen) != 2:
        bad.append(f"{len(seen)} lanes to choose, not 2")
    return " and ".join(seen)


def refusals(t: spa.Tabs, s: Stack, bad: list[str]) -> str:
    """What the backend must not do for a visitor."""
    code, body = s.ask("/api/stack/stop/alice", "POST")
    if code != 403 or "container control is disabled" not in str(body):
        bad.append(f"POST /api/stack/stop/alice: {code} {body}")
    if (code := s.ask("/api/sim/optimize", "POST")[0]) != 404:
        bad.append(f"POST /api/sim/optimize: {code}")
    config = s.get("/api/config")
    if config["container_control"] or config["live_param_overrides"]:
        bad.append(f"/api/config: {config}")
    return "container control, the removed optimiser"


def shared_samples(t: spa.Tabs, s: Stack, bad: list[str]) -> str:
    """A reading of the lanes costs commands in the containers: however many pages ask, one is made per five seconds."""
    first = s.get("/api/vpn/protocols")
    ten = {first["observed_at"], *(s.get("/api/vpn/protocols")["observed_at"] for _ in range(9))}
    if len(ten) > 2 or first["cache_ttl_s"] < 5:
        bad.append(f"ten requests in a row took {len(ten)} samples; a sample is kept {first['cache_ttl_s']} s")
    return f"ten requests, {len(ten)} sample{'s' if len(ten) > 1 else ''}"


CASES = {"/ [Status]: the containers": containers, "/ [KME rounds]: the KMEs' counts": rounds, "/ [Logs]: the containers' logs": logs,
         "/ [Key rotation record]: the latest one": rotation, "/verify": verification, "/physics: its rates": key_rate, "/pqc": round_trips, "/vpn: both lanes, both ends": lanes,
         "what the backend refuses": refusals, "one reading for many": shared_samples}
WHEN_STOPPED = ("/ [Status]: the containers", "/vpn: both lanes, both ends")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base", default="http://127.0.0.1:5173", help="where the stack's page answers, on this machine")
    ap.add_argument("--stopped", choices=("bob-ipsec",), help="this container was stopped: the pages must say so, and what they cannot see")
    ap.add_argument("--only", default="", help="only the checks whose name begins so")
    ap.add_argument("--chrome", help="path to Chrome or Chromium (default: first one on PATH)")
    ap.add_argument("--no-sandbox", action="store_true", help="pass --no-sandbox to Chrome (CI runners)")
    a = ap.parse_args()
    sys.stdout.reconfigure(line_buffering=True)
    base = a.base.rstrip("/")
    if urllib.parse.urlsplit(base).hostname not in ("127.0.0.1", "localhost", "::1"):
        print("error: --base must be a stack on this machine", file=sys.stderr)
        return 2
    chrome = csp_smoke.find_chrome(a.chrome)
    if not chrome:
        print("error: no Chrome or Chromium found", file=sys.stderr)
        return 2
    assert spa.HELPER.count(GUARD) == 1, "spa_tabs_smoke.py's guard against writes has another form"
    spa.HELPER = spa.HELPER.replace(GUARD, ASKS)
    print(subprocess.run([chrome, "--version"], capture_output=True, text=True).stdout.strip())
    rep, s = plab.Report(), Stack(base, a.stopped)
    with tempfile.TemporaryDirectory(prefix="live-pages-smoke-") as tmp:
        cdp = plab.Chrome(chrome, Path(tmp) / "profile", a.no_sandbox)
        try:
            t = spa.Tabs(cdp, base, spa.page_literals(), served_here=False)
            t.load("/")
            for name, case in CASES.items():
                if (a.stopped and name not in WHEN_STOPPED) or not name.startswith(a.only):
                    continue
                bad: list[str] = []
                try:
                    note = case(t, s, bad)
                except (spa.Hung, OSError, KeyError, TypeError, ValueError) as e:
                    note = ""
                    bad.append(f"{type(e).__name__}: {e}")
                rep.check(name, bad + t.problems(), note)
        except plab.CannotRun as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        finally:
            cdp.close()
    made = rep.passed + len(rep.failed)
    print(f"{made} checks, {len(rep.failed)} failed")
    return 1 if rep.failed else 0 if made else 2


if __name__ == "__main__":
    sys.exit(main())
