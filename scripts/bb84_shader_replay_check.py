#!/usr/bin/env python3
"""Run /bb84's WGSL and GLSL shaders in headless Chrome and compare them with the replay.

The WebGPU and WebGL2 tiers return summed counters, and the page's photon table
is rebuilt by replaying the shaders' PRNG on the CPU (`bb84Channel.ts`). The
replay is only worth showing if it IS the shader, which no test without a GPU
can confirm. This bundles the shipped shader text (`BB84_WGSL` in `bb84Gpu.ts`,
`BB84_GLSL_VS` and `BB84_GLSL_FS` in `bb84Gl.ts`) and the shipped engine classes
with esbuild, runs them in Chrome on SwiftShader -- Chrome's own software
implementation of WebGPU and WebGL, which compiles and runs the shader as
written -- and requires, for every case:

  webgpu   a dispatch of `Bb84Gpu.countsForSeed` (16,384 invocations) returns
           exactly the (sifted, errors) that `countsFromGpuRound` replays;
  webgl2   a draw of `Bb84Gl.countsForSeed` returns exactly what
           `countsFromGlRound` replays, for whole rounds and for each of the
           first vertices drawn one at a time.

And for each API, a round as the page's engine asks for one: `runRound`
given round 0 of `?seed=7` (`roundSeed(7, 0)` in `runSeed.ts`) twice gives
the same QBER and the same photon frames both times, those of the replay of
that seed, and given round 1 another round. Until 2026-12-14 `runRound`
drew its own seed from Math.random(), so the page's `?seed=` did not reach
either GPU tier.

The cases cover the click model's three branches (no click, a signal click
carrying Alice's bit, a background click with Bob's own bit), Eve on and off,
and the bundled channel. The golden counts and frames in
`src/lib/sim/bb84Channel.test.ts` are the ones this check confirmed.

    cd services/webui-frontend && npm ci      # esbuild is a dev dependency
    python3 scripts/bb84_shader_replay_check.py [--chrome PATH] [--json]

Nothing is fetched from the network: the bundle is served from 127.0.0.1.
Exit status: 0 the shaders and the replay agree on every case, 1 they differ,
2 the check could not run (no Chrome, no esbuild, or a GPU API named by
--require, by default both, did not initialise).
Standard library only.
"""
from __future__ import annotations

import argparse
import fcntl
import functools
import http.server
import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "services" / "webui-frontend"
SIM = FRONTEND / "src" / "lib" / "sim"

# The cases. Each names its channel the way the engines receive it.
CASES = [
    # About a third of the clicks are background clicks: every branch is hit.
    {"name": "background-heavy, no Eve", "seed": 0x1234ABCD,
     "cfg": {"etaTotal": 0.02, "mu": 0.5, "eD": 0.015, "Y0": 5e-3, "eveOn": False, "eveProb": 1.0}},
    {"name": "Eve intercept-resend at p = 1", "seed": 999,
     "cfg": {"etaTotal": 0.05, "mu": 0.5, "eD": 0.03, "Y0": 1e-3, "eveOn": True, "eveProb": 1.0}},
    {"name": "Eve at p = 0.5, no misalignment", "seed": 7,
     "cfg": {"etaTotal": 0.5, "mu": 0.8, "eD": 0.0, "Y0": 0.02, "eveOn": True, "eveProb": 0.5}},
    # BUNDLED_PARAMS: 10 km, mu 0.5, 100 Hz dark counts at 1 GHz.
    {"name": "the bundled channel", "seed": 12345, "bundled": True},
]
PULSES_PER_THREAD = 64      # x 16,384 invocations = 1,048,576 pulses per WebGPU case
GL_VERTICES = 1 << 20       # pulses per WebGL2 case
GL_ONE_BY_ONE = 256         # the first vertices, each drawn alone

ENTRY = r"""
import { Bb84Gpu, BB84_GPU_THREADS } from "__SIM__/bb84Gpu";
import { Bb84Gl } from "__SIM__/bb84Gl";
import { countsFromGpuRound, countsFromGlRound, f32Thresholds, framesFromGpuRound, framesFromGlRound, roundQber } from "__SIM__/bb84Channel";
import { bundledChannel, BUNDLED_PARAMS } from "__SIM__/keyrate";
import { roundSeed } from "__SIM__/runSeed";

const CASES = __CASES__;
const PPT = __PPT__, GLN = __GLN__, ONE = __ONE__;

async function adapters() {
  const a = { gpu: null, gl: null };
  try {
    const ad = navigator.gpu && await navigator.gpu.requestAdapter();
    const i = ad && ad.info;
    if (i) a.gpu = [i.vendor, i.architecture, i.description].filter(Boolean).join(" / ");
  } catch (e) { a.gpu = "unreadable"; }
  try {
    const g = document.createElement("canvas").getContext("webgl2");
    const ext = g && g.getExtension("WEBGL_debug_renderer_info");
    a.gl = g ? String(g.getParameter(ext ? ext.UNMASKED_RENDERER_WEBGL : g.RENDERER)) : null;
  } catch (e) { a.gl = "unreadable"; }
  return a;
}

async function run() {
  const out = { webgpu: null, webgl2: null, cases: [], adapters: await adapters() };
  const gpu = new Bb84Gpu();
  let gpuOk = false;
  try { gpuOk = await gpu.init(); out.webgpu = gpuOk ? "available" : "not available"; }
  catch (e) { out.webgpu = "init threw: " + String(e); }
  const gl = new Bb84Gl();
  let glOk = false;
  try { glOk = gl.init(); out.webgl2 = glOk ? "available" : "not available"; }
  catch (e) { out.webgl2 = "init threw: " + String(e); }
  for (const c of CASES) {
    const cfg = c.bundled
      ? { ...bundledChannel(), eveOn: false, eveProb: 1.0 }
      : c.cfg;
    const full = { ...cfg, pulsesPerRound: GLN, qberAbort: BUNDLED_PARAMS.qberThresholdAbort };
    const r = { name: c.name, seed: c.seed, cfg, thresholds: f32Thresholds(cfg) };
    if (gpuOk) {
      r.webgpu = { shader: await gpu.countsForSeed(full, c.seed, PPT),
                   replay: countsFromGpuRound(cfg, c.seed, PPT, BB84_GPU_THREADS),
                   pulses: PPT * BB84_GPU_THREADS };
    }
    if (glOk) {
      const one = [];
      for (let v = 0; v < ONE; v++) {
        const s = gl.countsForSeed(full, c.seed, v, 1);
        const p = countsFromGlRound(cfg, c.seed, 1, v);
        if (s.sifted !== p.sifted || s.errors !== p.errors) one.push({ vertex: v, shader: s, replay: p });
      }
      r.webgl2 = { shader: gl.countsForSeed(full, c.seed, 0, GLN),
                   replay: countsFromGlRound(cfg, c.seed, GLN), pulses: GLN,
                   oneByOne: ONE, oneByOneDiffer: one };
    }
    out.cases.push(r);
  }
  // A round as the engine asks for one: the bundled channel, round 0 of ?seed=7 twice, then round 1.
  const run = { ...bundledChannel(), eveOn: false, eveProb: 1.0, pulsesPerRound: GLN,
                qberAbort: BUNDLED_PARAMS.qberThresholdAbort };
  const s0 = roundSeed(7, 0), s1 = roundSeed(7, 1);
  const pick = (x) => ({ qber: x.qber, frames: x.frames });
  out.runRound = { seeds: [s0, s1] };
  if (gpuOk) {
    const ppt = Math.max(1, Math.floor(GLN / BB84_GPU_THREADS));
    const c = countsFromGpuRound(run, s0, ppt, BB84_GPU_THREADS);
    out.runRound.webgpu = { first: pick(await gpu.runRound(run, s0)), again: pick(await gpu.runRound(run, s0)),
                            next: pick(await gpu.runRound(run, s1)),
                            replay: { qber: roundQber(c.sifted, c.errors), frames: framesFromGpuRound(run, s0, ppt, 16) } };
  }
  if (glOk) {
    const c = countsFromGlRound(run, s0, GLN);
    out.runRound.webgl2 = { first: pick(gl.runRound(run, s0)), again: pick(gl.runRound(run, s0)),
                            next: pick(gl.runRound(run, s1)),
                            replay: { qber: roundQber(c.sifted, c.errors), frames: framesFromGlRound(run, s0, GLN, 16) } };
  }
  gpu.dispose(); gl.dispose();
  return out;
}
window.__bb84check = { done: false };
run().then((v) => { window.__bb84check = { done: true, value: v }; },
           (e) => { window.__bb84check = { done: true, error: String(e && e.stack || e) }; });
"""


class CannotRun(Exception):
    pass


def find_esbuild() -> Path | None:
    for p in (FRONTEND / "node_modules" / ".bin" / "esbuild",
              FRONTEND / "node_modules" / "esbuild" / "bin" / "esbuild"):
        if p.is_file():
            return p
    return None


def find_chrome(explicit: str | None) -> str | None:
    if explicit:
        return explicit if shutil.which(explicit) or Path(explicit).is_file() else None
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        if shutil.which(name):
            return shutil.which(name)
    return None


def bundle(esbuild: Path, work: Path) -> None:
    entry = work / "entry.ts"
    entry.write_text(ENTRY.replace("__SIM__", str(SIM)).replace("__CASES__", json.dumps(CASES))
                     .replace("__PPT__", str(PULSES_PER_THREAD)).replace("__GLN__", str(GL_VERTICES))
                     .replace("__ONE__", str(GL_ONE_BY_ONE)), encoding="utf-8")
    r = subprocess.run([str(esbuild), str(entry), "--bundle", "--format=esm", "--platform=browser",
                        "--target=es2022", f"--outfile={work / 'check.js'}", "--log-level=warning"],
                       capture_output=True, text=True, timeout=120, check=False)
    if r.returncode != 0:
        raise CannotRun(f"esbuild failed: {r.stderr.strip()[:400]}")
    (work / "index.html").write_text(
        '<!doctype html><meta charset="utf-8"><title>bb84 shader check</title>'
        '<script type="module" src="check.js"></script>', encoding="utf-8")


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args) -> None:  # the bundle and one favicon miss; nothing to report
        pass


class Chrome:
    """Headless Chrome on --remote-debugging-pipe (fd 3 in, fd 4 out), with SwiftShader for both GPU APIs."""

    def __init__(self, exe: str, profile: Path, no_sandbox: bool):
        cmd_r, self._w = os.pipe()
        self._r, evt_w = os.pipe()
        keep = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 10) for fd in (cmd_r, evt_w)]
        os.close(cmd_r)
        os.close(evt_w)

        def wire() -> None:
            os.dup2(keep[0], 3)
            os.dup2(keep[1], 4)

        args = [exe, "--headless=new", "--remote-debugging-pipe", "--no-first-run",
                "--no-default-browser-check", "--disable-extensions", "--mute-audio",
                "--enable-unsafe-webgpu", "--use-webgpu-adapter=swiftshader",
                "--use-angle=swiftshader", "--enable-unsafe-swiftshader",
                f"--user-data-dir={profile}", "about:blank"]
        if no_sandbox:
            args.insert(1, "--no-sandbox")
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, close_fds=False, preexec_fn=wire)
        for fd in keep:
            os.close(fd)
        self._buf = b""
        self._id = 0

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
        while time.monotonic() < deadline:
            left = deadline - time.monotonic()
            if not select.select([self._r], [], [], max(left, 0))[0]:
                break
            chunk = os.read(self._r, 1 << 20)
            if not chunk:
                raise CannotRun("Chrome closed the DevTools pipe")
            self._buf += chunk
            *whole, self._buf = self._buf.split(b"\0")
            for m in (json.loads(w) for w in whole if w):
                if m.get("id") == self._id:
                    if "error" in m:
                        raise CannotRun(f"{method}: {m['error'].get('message')}")
                    return m.get("result", {})
        raise CannotRun(f"{method}: no reply in {timeout:.0f} s")

    def close(self) -> None:
        try:
            self.send("Browser.close", timeout=5)
        except (CannotRun, OSError):
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=10)


def run_in_chrome(chrome: str, url: str, no_sandbox: bool, timeout_s: float) -> dict:
    with tempfile.TemporaryDirectory(prefix="bb84-shader-profile-") as profile:
        cdp = Chrome(chrome, Path(profile), no_sandbox)
        try:
            t = cdp.send("Target.createTarget", {"url": "about:blank"})
            s = cdp.send("Target.attachToTarget", {"targetId": t["targetId"], "flatten": True})["sessionId"]
            cdp.send("Runtime.enable", session=s)
            cdp.send("Page.enable", session=s)
            cdp.send("Page.navigate", {"url": url}, session=s)
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                r = cdp.send("Runtime.evaluate", {"expression": "JSON.stringify(window.__bb84check || null)",
                                                  "returnByValue": True}, session=s)
                v = json.loads((r.get("result") or {}).get("value") or "null")
                if v and v.get("done"):
                    if "error" in v:
                        raise CannotRun(f"the check threw in the page: {v['error'][:600]}")
                    return v["value"]
                time.sleep(0.5)
            raise CannotRun(f"no result in {timeout_s:.0f} s")
        finally:
            cdp.close()


def judge(result: dict) -> tuple[list[str], list[str]]:
    lines, failures = [], []
    ad = result.get("adapters") or {}
    lines.append(f"WebGPU: {result['webgpu']} ({ad.get('gpu') or 'adapter not named'}); "
                 f"WebGL2: {result['webgl2']} ({ad.get('gl') or 'renderer not named'})")
    for c in result["cases"]:
        for api in ("webgpu", "webgl2"):
            r = c.get(api)
            if r is None:
                continue
            same = r["shader"] == r["replay"]
            lines.append(f"{api:7s} {c['name']}: shader {r['shader']} replay {r['replay']} over "
                         f"{r['pulses']:,} pulses -- {'agree' if same else 'DIFFER'}")
            if not same:
                failures.append(f"{api} {c['name']}: shader {r['shader']} != replay {r['replay']}")
            if api == "webgl2":
                d = r["oneByOneDiffer"]
                lines.append(f"{'':7s}   the first {r['oneByOne']} vertices one at a time: "
                             f"{'all agree' if not d else f'{len(d)} DIFFER, first {d[0]}'}")
                if d:
                    failures.append(f"webgl2 {c['name']}: {len(d)} single vertices differ")
    rr = result.get("runRound") or {}
    for api in ("webgpu", "webgl2"):
        r = rr.get(api)
        if r is None:
            continue
        s0, s1 = rr["seeds"]
        same = r["first"] == r["again"]
        replayed = r["first"] == r["replay"]
        other = r["next"] != r["first"]
        lines.append(f"{api:7s} runRound, round 0 of ?seed=7 (seed {s0}): QBER {r['first']['qber']} twice -- "
                     f"{'the same' if same else 'DIFFERENT'}, {'the replay' if replayed else 'NOT THE REPLAY'}; "
                     f"round 1 (seed {s1}): QBER {r['next']['qber']} -- {'another round' if other else 'THE SAME ROUND'}")
        if not same:
            failures.append(f"{api} runRound: the same seed gave two rounds: {r['first']['qber']} and {r['again']['qber']}")
        if not replayed:
            failures.append(f"{api} runRound: the round is not the replay of its seed: {r['first']['qber']} != {r['replay']['qber']}")
        if not other:
            failures.append(f"{api} runRound: rounds 0 and 1 of the seed gave the same round")
    return lines, failures


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--chrome", help="the Chrome or Chromium binary (default: found on PATH)")
    ap.add_argument("--no-sandbox", action="store_true", help="pass --no-sandbox (for a root CI container)")
    ap.add_argument("--json", action="store_true", help="print the raw result as JSON as well")
    ap.add_argument("--timeout", type=float, default=600.0, help="seconds to wait for the page")
    ap.add_argument("--require", default="webgpu,webgl2",
                    help="APIs that must initialise, comma-separated (default: both)")
    a = ap.parse_args()
    required = {x.strip() for x in a.require.split(",") if x.strip()}
    if not required <= {"webgpu", "webgl2"}:
        print(f"--require takes webgpu and webgl2, not {sorted(required - {'webgpu', 'webgl2'})}",
              file=sys.stderr)
        return 2

    chrome = find_chrome(a.chrome)
    esbuild = find_esbuild()
    if not chrome:
        print("cannot run: no Chrome found", file=sys.stderr)
        return 2
    if not esbuild:
        print("cannot run: no esbuild under services/webui-frontend/node_modules (run npm ci)", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="bb84-shader-check-") as tmp:
        work = Path(tmp)
        try:
            bundle(esbuild, work)
            handler = functools.partial(Quiet, directory=str(work))
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                result = run_in_chrome(chrome, f"http://127.0.0.1:{server.server_address[1]}/index.html",
                                       a.no_sandbox, a.timeout)
            finally:
                server.shutdown()
                server.server_close()
        except CannotRun as e:
            print(f"cannot run: {e}", file=sys.stderr)
            return 2
    if a.json:
        print(json.dumps(result, indent=2))
    lines, failures = judge(result)
    print("\n".join(lines))
    ran = sum(1 for c in result["cases"] for api in ("webgpu", "webgl2") if c.get(api) is not None) \
        + sum(1 for api in ("webgpu", "webgl2") if (result.get("runRound") or {}).get(api) is not None)
    missing = sorted(api for api in required if result[api] != "available")
    if missing or ran == 0:
        print(f"cannot run: {', '.join(missing) or 'neither API'} did not initialise "
              f"(WebGPU: {result['webgpu']}; WebGL2: {result['webgl2']})", file=sys.stderr)
        return 2
    if failures:
        print("\nFAIL:\n  " + "\n  ".join(failures))
        return 1
    print(f"\nok: the shaders and the replay agree on {ran} case runs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
