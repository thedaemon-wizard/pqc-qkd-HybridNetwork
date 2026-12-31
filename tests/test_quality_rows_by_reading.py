"""Rows 4.6.5, 5.3, 5.6, 5.11, 6.5 and 7.2 of `VERIFICATION_CHECKLIST.md`, read from the tree.

Each was a command for a person to run and judge. None of them needs a build or
a running stack, so the judgement is written down here instead.
"""
from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# A command that builds, installs, lints or tests. Its failure is the answer, so nothing may swallow it.
GATE = re.compile(
    r"\b(pytest|vitest|ruff|eslint|tsc|golangci-lint|shellcheck|hadolint|gitleaks|govulncheck"
    r"|npm (ci|install|run|test)|npx |pip3? install|apt-get install|apk add|dnf install"
    r"|docker (compose |buildx )?build|go (build|test|vet|install)|cargo |make )")
SWALLOWED = re.compile(r"\|\|\s*(true|:|exit 0|echo)(?![\w-])")


def _tracked(*patterns: str) -> list[Path]:
    out = subprocess.run(["git", "ls-files", "-z", "--", *patterns], cwd=ROOT, check=True, capture_output=True)
    return [ROOT / p for p in out.stdout.decode().split("\0") if p and not p.startswith("submodules/")]


def _swallowed_gates(text: str) -> list[str]:
    """The commands of a shell or workflow text whose failure is thrown away though they are gates."""
    found = []
    for line in re.sub(r"\\\n\s*", " ", text).splitlines():
        code = re.sub(r"(^|\s)#.*", "", line)
        for m in SWALLOWED.finditer(code):
            # Only the command the `||` belongs to: what stands before it, back to the last separator.
            command = re.split(r"&&|\|\||;|\{ |\bthen |\bdo ", code[:m.start()])[-1]
            if GATE.search(command):
                found.append(line.strip())
    return found


def test_no_build_lint_or_test_step_swallows_its_failure():
    files = _tracked("*.sh", "*.yml", "*.yaml", "Makefile", "*Dockerfile")
    assert len(files) > 50, f"only {len(files)} files were read"
    bad = [f"{p.relative_to(ROOT)}: {c[:160]}" for p in files for c in _swallowed_gates(p.read_text(encoding="utf-8"))]
    assert not bad, "a gate that cannot fail:\n  " + "\n  ".join(bad)
    # The one step that may crash without failing its job prints a report; the gates of that job stand beside it.
    may_fail = [m.group(1) for p in files for m in re.finditer(
        r"^ *- name: ([^\n]+)\n(?:(?! *- )[^\n]*\n)*? +continue-on-error: ", p.read_text(encoding="utf-8"), re.M)]
    assert may_fail == ["PPK outcomes by alice's role"], may_fail


def test_the_search_for_swallowed_gates_finds_one():
    assert _swallowed_gates("npm ci \\\n  --ignore-scripts || true\n")
    assert _swallowed_gates("cd web && npx vitest run || echo skipped")
    assert _swallowed_gates("RUN pip install ./tno || echo failed; true")
    assert not _swallowed_gates('trap \'kill "$pid" 2> /dev/null || true\' EXIT; make smoke')
    assert not _swallowed_gates("# no `|| true` after make lint")


def _uninjectable(source: str) -> list[int]:
    """Lines that make a generator with a fresh seed where no caller can hand one in."""
    tree = ast.parse(source)
    optional = set()
    for node in ast.walk(tree):
        # `rng or default_rng()`, and `default_rng(seed) if seed is not None else default_rng()`
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            optional.update(map(id, node.values[1:]))
        elif isinstance(node, ast.IfExp):
            optional.update((id(node.body), id(node.orelse)))
    return [n.lineno for n in ast.walk(tree)
            if isinstance(n, ast.Call) and not n.args and not n.keywords and id(n) not in optional
            and getattr(n.func, "attr", getattr(n.func, "id", "")) in ("default_rng", "RandomState", "Random")]


def test_every_random_generator_of_a_service_can_be_handed_in():
    files = [p for p in _tracked("services/*.py") if "tests" not in p.parts]
    seen = sum(p.read_text(encoding="utf-8").count("default_rng(") for p in files)
    assert seen >= 7, f"only {seen} generators were found"
    bad = [f"{p.relative_to(ROOT)}:{n}" for p in files for n in _uninjectable(p.read_text(encoding="utf-8"))]
    assert not bad, "a generator that no caller can replace:\n  " + "\n  ".join(bad)
    # numpy's and Python's own global generators cannot be handed in at all.
    draws = re.compile(r"\b(?:np|numpy)\.random\.(?!default_rng|Generator|SeedSequence|BitGenerator|PCG64)\w+\(|"
                       r"(?<![\w.])random\.(?:random|choice|choices|randint|randrange|shuffle|gauss|seed)\(")
    loose = [f"{p.relative_to(ROOT)}: {m.group(0)}" for p in files for m in draws.finditer(p.read_text(encoding="utf-8"))]
    assert not loose, "a draw from a global generator:\n  " + "\n  ".join(loose)


def test_the_search_for_generators_finds_one():
    assert _uninjectable("import numpy as np\nrng = np.random.default_rng()\n") == [2]
    assert not _uninjectable("def f(rng=None):\n    rng = rng or np.random.default_rng()\n")
    assert not _uninjectable("r = default_rng(s) if s is not None else default_rng()\n")


def test_the_pages_load_no_ml_runtime():
    """Row 4.6.5. The WebAssembly the pages do load is the BB84 kernel, which `bb84Kernel.wasm.test.ts` holds to its source."""
    front = ROOT / "services/webui-frontend"
    runtime = re.compile(r"webnn|webllm|web-llm|onnx|pyodide|tensorflow|transformers\.js|navigator\.ml\b", re.I)
    files = [front / "package.json", front / "package-lock.json", *_tracked("services/webui-frontend/src/*")]
    assert len(files) > 400, f"only {len(files)} files were read"
    assert runtime.search('import * as ort from "onnxruntime-web";')
    bad = [f"{p.relative_to(ROOT)}: {m.group(0)}" for p in files for m in runtime.finditer(p.read_text(encoding="utf-8", errors="ignore"))]
    assert not bad, "\n  ".join(bad)


def test_the_userspace_wireguard_fallback_is_wired():
    """CI job `images` runs it; here, that the entrypoint reaches it and that nothing names another binary."""
    entry = (ROOT / "nodes/alice/entrypoint.sh").read_text(encoding="utf-8")
    body = re.search(r"^create_wg_iface\(\) \{.*?^\}", entry, re.M | re.S)
    assert body, "create_wg_iface is gone from nodes/alice/entrypoint.sh"
    assert re.search(r'if ! ip link add dev "\$iface" type wireguard.*?; then\s*\n'
                     r'\s*userspace="\$\{WG_QUICK_USERSPACE_IMPLEMENTATION:-wireguard-go\}".*?'
                     r'^\s*"\$userspace" "\$iface"$', body.group(0), re.M | re.S), "the guard no longer starts the fallback"
    outside = re.sub(r"^\s*#.*$", "", entry.replace(body.group(0), ""), flags=re.M)
    assert not re.search(r"ip link add[^\n]*type wireguard", outside), "an interface is made without the fallback"
    assert outside.count("create_wg_iface ") >= 2, "wg0 and wg1 are no longer both made by create_wg_iface"
    assert re.search(r"^\s+wireguard-go \\$", (ROOT / "nodes/alice/Dockerfile").read_text(encoding="utf-8"), re.M)
    other = [f"{p.relative_to(ROOT)}: {m.group(1)}" for p in _tracked("docker-compose*.yml", "deploy/*", ".env.example")
             for m in re.finditer(r"^[^#\n]*WG_QUICK_USERSPACE_IMPLEMENTATION\s*[:=]\s*(\S+)", p.read_text(encoding="utf-8"), re.M)
             if m.group(1).strip("\"'") != "wireguard-go"]
    assert not other, "the image ships only wireguard-go:\n  " + "\n  ".join(other)


def test_every_submodule_is_pinned_and_every_pin_is_a_submodule():
    """A path in .gitmodules without a commit, or a commit without a URL, breaks every fresh clone."""
    index = subprocess.run(["git", "ls-files", "-s", "-z"], cwd=ROOT, check=True, capture_output=True).stdout.decode()
    pins = {e.split("\t", 1)[1]: e.split()[1] for e in index.split("\0") if e.startswith("160000 ")}
    declared = re.findall(r"^\s*path\s*=\s*(\S+)\s*$", (ROOT / ".gitmodules").read_text(encoding="utf-8"), re.M)
    assert len(declared) == len(set(declared)) >= 40
    assert set(declared) == set(pins), f"only on one side: {sorted(set(declared) ^ set(pins))}"
    assert all(re.fullmatch(r"[0-9a-f]{40}", c) for c in pins.values())


#: Address -> where its poll interval is written, for the rows of the page table that state one.
POLLS = {
    "/": ("pages/Overview.tsx", r"STACK_POLL_MS = ([\d_]+);"),
    "/?tab=rounds": ("pages/Benchmarks.tsx", r"^  \}, ([\d_]+)\);$"),
    "/?tab=logs": ("pages/Console.tsx", r"setTimeout\(r, ([\d_]+)\)"),
    "/?tab=rotation": ("lib/rotation/useLatestRotation.ts", r"LATEST_POLL_MS = ([\d_]+);"),
    "/physics": ("pages/PhysicsParams.tsx", r"usePoll\(\w+, ([\d_]+)\);"),
    "/vpn": ("pages/VpnProtocols.tsx", r"_POLL_MS = ([\d_]+);"),
}


def test_the_page_table_counts_its_own_rows_and_states_the_pages_polls():
    """What each page asks for as it opens is held to this table in a browser: CI job `frontend-tabs`, phase `opening`."""
    text = (ROOT / "docs/deployment-economics.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| `(/[^`]*)` \| (.+?) \| (\*\*Fully works|\*\*Works|Degrades)", text, re.M)
    kinds = [kind for _, _, kind in rows]
    words = ["none", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
             "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty"]
    said = re.search(r"\*\*Of these (\d+) rows, a route each or a tab of `/` \((\d+) routes since 2026-12-26\),\s+"
                     r"(\w+) need no backend call .+?\. (\w+) more\s+work without one, .+?\. (\w+)\s+need the backend", text, re.S)
    assert said, "the sentence under the table is gone or reworded"
    routes = [r for r, _, _ in rows if not r.startswith("/?")]
    assert [int(said[1]), int(said[2]), *(words.index(w.lower()) for w in said.groups()[2:])] == [
        len(rows), len(routes), kinds.count("**Fully works"), kinds.count("**Works"), kinds.count("Degrades")]

    stated = {route: {float(s) for s in re.findall(r"\(([\d.]+) s poll", calls)} for route, calls, _ in rows}
    stated = {route: polls for route, polls in stated.items() if polls}
    src = ROOT / "services/webui-frontend/src"
    coded = {route: {int(ms.replace("_", "")) / 1000 for ms in re.findall(rule, (src / f).read_text(encoding="utf-8"), re.M)}
             for route, (f, rule) in POLLS.items()}
    assert stated == coded
