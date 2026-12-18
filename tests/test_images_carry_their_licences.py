"""Every image carries the licence files of the third-party code it contains.

An image here contains third-party code in five ways, and for each the
Dockerfile has to put that code's licence files under /usr/share/licenses/ in
the image's final stage:

  * a submodule copied in, as source for a build or for an editable install:
    the licence files SUBMODULE_LICENCES names for it, copied from the
    submodule (or, for liboqs, the set tools/licences/liboqs_licences.sh
    gathers: LICENSE.txt, each third-party subfolder's licence, the README's
    list of file-level terms and the files whose headers state their own);
  * a Go binary (`go build`, or services/arnika-vici/build.sh): the modules and
    the standard library linked into it, which
    tools/licences/go_module_licences.sh reads from the module list the binary
    embeds;
  * a Rust binary (`cargo build`): the crates compiled into it, the liboqs that
    oqs-sys vendors and the Rust standard library
    (tools/licences/cargo_crate_licences.sh);
  * a tree cloned or a release archive unpacked at build time (ns-3, ldns,
    Knot DNS): its licence files;
  * the WebUI's bundle (`npm run build`): the npm packages whose code is in it,
    which services/webui-frontend/thirdPartyLicences.ts writes beside dist/.

Packages apt installs carry /usr/share/doc/<package>/copyright and packages pip
installs carry their own in their .dist-info; the one pip package published
without one (antlr4-python3-runtime 4.9.2, in bb84-kme) is shipped from
licenses/, and that image's build fails if any distribution it installs has a
licence file neither in its metadata nor under /usr/share/licenses/.

The checks here read the Dockerfiles. That the files exist is checked where
they are copied: a COPY of a missing file fails the image build, and the three
scripts fail when they find no licence file (CI's `images` job builds the
images). The arnika NOTICE check is here too: NOTICE must reproduce the pinned
arnika NOTICE line for line (Apache-2.0 section 4(d)).
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
LICENSES = "/usr/share/licenses/"

# For each submodule a Dockerfile copies, where its licence files go and which
# they are (copied from submodules/<name>/), or the script that gathers them.
SUBMODULE_LICENCES: dict[str, tuple[str, tuple[str, ...]]] = {
    "arnika": ("arnika", ("LICENSE", "NOTICE")),
    "rosenpass": ("rosenpass", ("LICENSE-MIT", "LICENSE-APACHE")),
    "strongswan": ("strongswan", ("LICENSE", "COPYING")),
    "oqs-provider": ("oqs-provider", ("LICENSE.txt",)),
    "SimQN": ("simqn", ("LICENSE",)),
    "SeQUeNCe": ("sequence", ("LICENSE",)),
    "strawberryfields": ("strawberryfields", ("LICENSE",)),
    "tno-qkd-key-rate": ("tno-qkd-key-rate", ("LICENSE",)),
    "qkdnetsim": ("qkdnetsim", ("LICENSE",)),
}
# Gathered by a script in a build stage and copied to /usr/share/licenses/<dir>/.
SUBMODULE_SCRIPTS: dict[str, tuple[str, str]] = {
    "liboqs": ("liboqs_licences.sh", "liboqs"),
}

# The images, so that a glob that stops matching does not pass on nothing.
KNOWN = {
    "nodes/alice/Dockerfile", "nodes/strongswan/Dockerfile",
    "services/bb84-kme/Dockerfile", "services/pqc-validator/Dockerfile",
    "services/pqc-tls-demo/Dockerfile.oqs-provider",
    "services/pqc-tls-demo/Dockerfile.openssl35-native",
    "services/qkdnetsim-kme/Dockerfile", "services/stack-status/Dockerfile",
    "services/webui-backend/Dockerfile", "services/webui-frontend/Dockerfile",
    "tools/dnssec/Dockerfile", "tools/dnssec/knot/Dockerfile",
}


@dataclass
class Instruction:
    stage: int
    keyword: str
    args: str


@dataclass
class Dockerfile:
    path: str
    instructions: list[Instruction] = field(default_factory=list)

    @property
    def final(self) -> int:
        return max(i.stage for i in self.instructions)

    def runs(self) -> list[str]:
        return [i.args for i in self.instructions if i.keyword == "RUN"]

    def copies(self) -> list[tuple[int, list[str]]]:
        """(stage, words) of each COPY: its sources, then its destination, --from and other flags kept."""
        return [(i.stage, i.args.split()) for i in self.instructions if i.keyword == "COPY"]

    def licence_copies(self) -> list[list[str]]:
        """The COPY instructions of the final stage whose destination is under /usr/share/licenses/."""
        return [words for stage, words in self.copies()
                if stage == self.final and words[-1].startswith(LICENSES)]


def parse(path: str) -> Dockerfile:
    """Instructions with continuation lines joined, comments and heredoc bodies dropped."""
    df = Dockerfile(path)
    stage = -1
    lines = (REPO / path).read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#"):
            continue
        while line.endswith("\\") and i < len(lines):
            nxt = lines[i].strip()
            i += 1
            if nxt.startswith("#"):
                continue  # Docker drops a comment line inside a continued instruction
            line = line[:-1] + " " + nxt
        heredoc = re.search(r"<<-?'?\"?(\w+)'?\"?\s*$", line)
        if heredoc:
            end = heredoc.group(1)
            while i < len(lines) and lines[i].strip() != end:
                i += 1
            i += 1
        keyword, _, args = line.partition(" ")
        keyword = keyword.upper()
        if keyword == "FROM":
            stage += 1
        df.instructions.append(Instruction(stage, keyword, args.strip()))
    return df


def dockerfiles() -> list[str]:
    files = subprocess.run(["git", "ls-files", "*Dockerfile*"], cwd=REPO,
                           capture_output=True, text=True, check=True).stdout.split()
    return sorted(f for f in files if not f.startswith("submodules/"))


def shipped(df: Dockerfile, source: str) -> str | None:
    """The /usr/share/licenses/ destination a final-stage COPY gives `source` (a path or a stage's output)."""
    for words in df.licence_copies():
        sources = [w for w in words[:-1] if not w.startswith("--")]
        if source in sources:
            return words[-1]
    return None


def script_output(df: Dockerfile, script: str, first_arg: str | None = None) -> str:
    """The destination argument of the RUN that calls tools/licences/<script> (on `first_arg`, if given)."""
    for run in df.runs():
        m = re.search(rf"/tools/licences/{re.escape(script)}\s+(.*)$", run)
        if not m:
            continue
        args = m.group(1).split("&&")[0].split()
        if first_arg is None or args[0] == first_arg:
            return args[-1]
    pytest.fail(f"{df.path} runs no tools/licences/{script}" + (f" on {first_arg}" if first_arg else ""))


def assert_shipped(df: Dockerfile, source: str, under: str, what: str) -> None:
    dest = shipped(df, source)
    assert dest is not None, f"{df.path}: {what} ({source}) is not copied to {LICENSES} in the final stage"
    assert dest.rstrip("/") == (LICENSES + under).rstrip("/"), \
        f"{df.path}: {what} goes to {dest}, expected {LICENSES}{under}/"


def test_every_image_is_seen():
    assert KNOWN <= set(dockerfiles()), f"not found: {sorted(KNOWN - set(dockerfiles()))}"


@pytest.mark.parametrize("path", dockerfiles())
def test_each_copied_submodule_brings_its_licence_files(path):
    df = parse(path)
    copied = set()
    for _stage, words in df.copies():
        if words[-1].startswith(LICENSES):
            continue
        for word in words[:-1]:
            m = re.match(r"submodules/([^/]+)", word)
            if m:
                copied.add(m.group(1))
    for name in sorted(copied):
        if name in SUBMODULE_SCRIPTS:
            script, under = SUBMODULE_SCRIPTS[name]
            out = script_output(df, script)
            assert_shipped(df, out, under, f"{name}'s licence files")
            continue
        assert name in SUBMODULE_LICENCES, (
            f"{path} copies submodules/{name}: name its licence files in SUBMODULE_LICENCES "
            "and copy them to /usr/share/licenses/ in the image")
        under, files = SUBMODULE_LICENCES[name]
        for f in files:
            assert_shipped(df, f"submodules/{name}/{f}", under, f"{name}'s {f}")


@pytest.mark.parametrize("path", dockerfiles())
def test_each_go_binary_brings_the_licences_of_what_it_links(path):
    df = parse(path)
    binaries = []
    for run in df.runs():
        binaries += re.findall(r"\bgo build\b[^&;|]*?-o\s+(\S+)", run)
        binaries += [m.split()[-1] for m in re.findall(r"arnika-vici/build\.sh(?:\s+\S+){3}", run)]
    for binary in binaries:
        if binary == "/dev/null":
            continue
        out = script_output(df, "go_module_licences.sh", binary)
        dest = shipped(df, out)
        assert dest and dest.startswith(LICENSES), \
            f"{path}: the licences of the Go modules in {binary} ({out}) are not copied to {LICENSES}"


@pytest.mark.parametrize("path", dockerfiles())
def test_each_rust_binary_brings_the_licences_of_what_it_links(path):
    df = parse(path)
    for run in df.runs():
        for package in re.findall(r"\bcargo build\b.*?--bin\s+(\S+)", run):
            out = None
            for r in df.runs():
                m = re.search(r"/tools/licences/cargo_crate_licences\.sh\s+(\S+)\s+(\S+)\s+(\S+)", r)
                if m and m.group(2) == package:
                    out = m.group(3)
            assert out, f"{path} builds {package} with cargo but runs no cargo_crate_licences.sh for it"
            dest = shipped(df, out)
            assert dest and dest.startswith(LICENSES), \
                f"{path}: the licences of the crates in {package} ({out}) are not copied to {LICENSES}"


@pytest.mark.parametrize("path", dockerfiles())
def test_each_tree_fetched_at_build_time_brings_its_licence_files(path):
    df = parse(path)
    for run in df.runs():
        for repo_dir in re.findall(r"\bgit clone\b.*?\s(\S+)\s*$", run):
            out = None
            for r in df.runs():
                m = re.search(r"/tools/licences/copy_licence_files\.sh\s+(\S+)\s+(\S+)", r)
                if m and m.group(1).rstrip("/").endswith("/" + repo_dir.rstrip("/").split("/")[-1]):
                    out = m.group(2)
            assert out, f"{path} clones {repo_dir} but copies none of its licence files"
            dest = shipped(df, out)
            assert dest and dest.startswith(LICENSES), f"{path}: {repo_dir}'s licence files are not in the image"
        for stem in re.findall(r"\btar\s+-?x\w*\s+(?:\S*/)?([^/\s]+?)\.tar\.\w+", run):
            sources = [w for words in df.licence_copies() for w in words[:-1]]
            assert any(f"/{stem}/" in s for s in sources), \
                f"{path} unpacks {stem} but copies none of its licence files to {LICENSES}"


@pytest.mark.parametrize("path", dockerfiles())
def test_the_bundle_brings_its_npm_licences(path):
    df = parse(path)
    if not any(re.search(r"\bnpm run build\b", run) for run in df.runs()):
        return
    assert_shipped(df, "/app/dist-licences", "npm", "the bundle's npm licence files")
    config = (REPO / Path(path).parent / "vite.config.ts").read_text(encoding="utf-8")
    assert "licences.main" in config and "licences.worker()" in config, \
        "vite.config.ts must register thirdPartyLicences for the main build and the workers' builds"


def test_bb84_kme_checks_every_python_distribution_for_a_licence():
    text = (REPO / "services/bb84-kme/Dockerfile").read_text(encoding="utf-8")
    df = parse("services/bb84-kme/Dockerfile")
    body = text.split("<<'LICENCECHECK'", 1)[1].split("\nLICENCECHECK\n", 1)[0]
    dirs = re.findall(r'"[^"]+":\s*"([^"]+)"', body.split("SHIPPED = {", 1)[1].split("}", 1)[0])
    shipped_dirs = {words[-1].rstrip("/").rsplit("/", 1)[-1] for words in df.licence_copies()}
    assert set(dirs) <= shipped_dirs, f"SHIPPED names {sorted(set(dirs) - shipped_dirs)}, which nothing copies"
    assert "raise SystemExit" in body
    # The check runs after every COPY it relies on, and after the last pip install.
    order = [i.args for i in df.instructions]
    check = next(n for n, a in enumerate(order) if "<<'LICENCECHECK'" in a)
    copies = [n for n, a in enumerate(order) if LICENSES in a]
    installs = [n for n, a in enumerate(order) if "pip install" in a]
    assert max(copies) < check and max(installs) < check


def test_the_licence_files_kept_here_are_the_ones_the_image_copies():
    for words in parse("services/bb84-kme/Dockerfile").licence_copies():
        for source in words[:-1]:
            if source.startswith("licenses/"):
                assert (REPO / source).is_file(), f"{source} is copied but not in the repository"
                assert Path(source).parts[1] in (REPO / "licenses/README.md").read_text(encoding="utf-8")


def _sh(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["sh", str(REPO / "tools/licences/copy_licence_files.sh"), *args],
                          capture_output=True, text=True)


def test_copy_licence_files_keeps_paths_and_leaves_source_out(tmp_path):
    src = tmp_path / "src"
    (src / "vendor/lib").mkdir(parents=True)
    (src / "LICENSE").write_text("top")
    (src / "vendor/lib/COPYING.txt").write_text("nested")
    (src / "LICENSES").mkdir()
    (src / "LICENSES/BSD-3-Clause.txt").write_text("reuse")
    (src / "license.go").write_text("package x")
    (src / "testdata").mkdir()
    (src / "testdata/LICENSE").write_text("fixture")
    (src / ".git").mkdir()
    (src / ".git/NOTICE").write_text("git")
    result = _sh(str(src), str(tmp_path / "out"))
    assert result.returncode == 0, result.stderr
    got = sorted(str(p.relative_to(tmp_path / "out")) for p in (tmp_path / "out").rglob("*") if p.is_file())
    assert got == ["LICENSE", "LICENSES/BSD-3-Clause.txt", "vendor/lib/COPYING.txt"]


def test_copy_licence_files_fails_on_a_tree_without_one(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/README").write_text("no licence here")
    result = _sh(str(tmp_path / "src"), str(tmp_path / "out"))
    assert result.returncode != 0 and "no licence file" in result.stderr


@pytest.fixture(scope="module")
def arnika_notice_lines() -> list[str]:
    notice = REPO / "submodules" / "arnika" / "NOTICE"
    if not notice.is_file():
        pytest.fail("submodules/arnika is not checked out; CI checks it out for this test")
    return [line.strip() for line in notice.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_notice_reproduces_every_line_of_arnikas_notice(arnika_notice_lines):
    ours = {line.strip() for line in (REPO / "NOTICE").read_text(encoding="utf-8").splitlines()}
    missing = [line for line in arnika_notice_lines if line not in ours]
    assert not missing, f"NOTICE lacks these lines of arnika's NOTICE: {missing}"
