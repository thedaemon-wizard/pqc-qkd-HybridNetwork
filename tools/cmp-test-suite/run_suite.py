#!/usr/bin/env python3
"""Run Siemens' CMP test suite against /ca's issuing CA, and write what each test did (checklist row 4.4h.108).

Usage: run_suite.py --suite DIR --url URL --secret TEXT --out OUT (--selection FILE | --files F ... [--test NAME ...])
                    [--version cmp2021|cmp2000] [--pbmac1 sha256|suite] [--sender-kid name|suite]
                    [--first-confirm mac|suite]

DIR is github.com/siemens/cmp-test-suite at the commit the CI job cmp-test-suite fetches and checks against its
SHA-256, never copied here; this runs in the virtual environment tools/cmp-test-suite/requirements.txt pins with
hashes. URL is /ca's issuing CA as src/lib/pki/cmpSiemens.test.ts serves it on the runner's loopback address, TEXT
the lab's shared secret, a published value (cmpMac.ts, labCmpSecret). FILE is tools/cmp-test-suite/selection.json,
whose run list names the tests that apply to what /ca's CA implements; --files and --test run others.

Beside this file, and copied into DIR before the run, where the suite's own paths find them:
  pqcqkd_lab.resource   the suite's environment for /ca's CA, into DIR/config; the address and the secret come from
                        the command line, so the file holds neither;
  lab_ml_kem_cr.robot   the testbed's scenario for /ca's ML-KEM exchange, which no test of the suite sends, written
                        with the suite's keywords, into DIR/tests_pqcqkd_lab.
The suite runs from DIR, as its Makefile runs it.

The suite has no setting for four things /ca's CA asks of a client. This tells it each, where the suite leaves it to
its own default, and each can be given back to the suite to see what the CA then answers (selection.json, probes):

  --version        cmp2021 (the default here): a message the suite builds without naming pvno is cmp2021(3), where
                   the suite's default is cmp2000(2). /ca's CA supports cmp2021 alone and answers another version
                   with unsupportedVersion, as RFC 9810 section 7 has a server do; a client that knows the server's
                   versions out of band MUST send the highest version both support (same section).
  --pbmac1         sha256: a PBMAC1 the suite builds without naming a hash uses HMAC-SHA-256, the PBMAC1 RFC 9481
                   section 7.1 makes mandatory, where the suite's default is HMAC-SHA-512 with a 32-octet PBKDF2 key:
                   shorter than the hash's output, which RFC 2104 section 3 strongly discourages and /ca's CA refuses.
  --sender-kid     name: the senderKID of a MAC-protected message is the value of the sender's commonName, as RFC
                   9483 section 4.1.5 has it, where the suite writes "CN=" before the value.
  --first-confirm  mac: the certConf that confirms the suite's own first certificate is MAC-protected, as the ir it
                   answers (this file as robot's variable file, get_variables). The CA grants no implicit
                   confirmation, and the suite's setup otherwise asks that certConf for a signature with a key it
                   does not yet hold.

A setting a test gives the suite explicitly (a pvno, a hash, a senderKID) is kept as the test gives it.

It writes OUT/results.json: the dialect applied, each test run (its robot file, name, PASS, FAIL or SKIP, message),
and every test of the suite's tests and tests_pq_and_hybrid directories by file; and exits with robot's return code.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ENVIRONMENT = "pqcqkd_lab"
OWN_TESTS = ("lab_ml_kem_cr.robot", "tests_pqcqkd_lab")
CONSIDERED = ("tests", "tests_pqcqkd_lab", "tests_pq_and_hybrid")
SENDER = "CN=pqcqkd-lab-device-0001"
RECIPIENT = "CN=Lab issuing CA (simulated)"


class Dialect:
    """A robot listener that sets the defaults above in the suite's modules, each copy of them, as they are imported."""

    ROBOT_LISTENER_API_VERSION = 3

    def __init__(self, version: str, pbmac1: str, sender_kid: str) -> None:
        self.version, self.pbmac1, self.sender_kid = version, pbmac1, sender_kid
        self.done: set[int] = set()
        self.applied: list[str] = []

    def _patch(self) -> None:
        for mod in list(sys.modules.values()):
            path = getattr(mod, "__file__", None) or ""
            if id(mod) in self.done:
                continue
            if path.endswith(os.path.join("resources", "cmputils.py")):
                self.done.add(id(mod))
                if self.version == "cmp2021":
                    # Both helpers take the default as their last argument; a caller that passes a pvno keeps it.
                    prepare, parse = mod._prepare_pvno, mod._parse_pvno
                    mod._prepare_pvno = lambda pvno, for_kga, default=3, _f=prepare: _f(pvno, for_kga, 3)
                    mod._parse_pvno = lambda pvno, for_kga, default=3, _f=parse: _f(pvno, for_kga, 3)
                    self.applied.append(f"{mod.__name__}: cmp2021 where the suite names no pvno")
                if self.sender_kid == "name":
                    made = mod._patch_senderkid_for_mac
                    mod._patch_senderkid_for_mac = lambda sender, negative, _f=made: _f(sender, negative).removeprefix(b"CN=")
                    self.applied.append(f"{mod.__name__}: a MAC-protected message's senderKID is its sender's commonName")
            elif path.endswith(os.path.join("resources", "protectionutils.py")):
                self.done.add(id(mod))
                if self.pbmac1 == "sha256":
                    for name in ("_prepare_mac_alg_id", "_prepare_prot_alg_id"):
                        original = getattr(mod, name)

                        def chosen(protection, *args, _f=original, _m=mod, **params):
                            if _m.ProtectionAlgorithm.get(protection) == _m.ProtectionAlgorithm.PBMAC1 and params.get("hash_alg") is None:
                                params["hash_alg"] = "sha256"
                            return _f(protection, *args, **params)

                        setattr(mod, name, chosen)
                    self.applied.append(f"{mod.__name__}: PBMAC1 with HMAC-SHA-256 where the suite names no hash")

    def library_import(self, library, importer) -> None:  # noqa: ARG002 (robot's signature)
        self._patch()

    def start_suite(self, data, result) -> None:  # noqa: ARG002 (robot's signature)
        self._patch()


def get_variables(secret: str) -> dict:
    """robot's variable file (--first-confirm mac): MAC-based protection for the certConf of the setup's first certificate.

    The setup asks for that certificate with MAC-based protection and, when the CA grants no implicit confirmation,
    confirms it with CERT_CONF_DEF_VALS and DEFAULT_PROTECTION_VALS before it holds a certificate: as its keywords file
    defines the first (a signature, with no key yet) and leaves the second undefined, the certConf cannot be built.
    These make it MAC-based, as the ir it answers (RFC 9483 section 4.1.1: certConf "MUST use the same credentials as
    in the first request message"); the setup replaces both with its new certificate once the certConf is answered. A
    variable file, because the keywords file's own CERT_CONF_DEF_VALS wins over an environment's.
    """
    mac = {"protection": "mac", "password": secret}
    return {"CERT_CONF_DEF_VALS": {"sender": SENDER, "recipient": RECIPIENT, **mac}, "DEFAULT_PROTECTION_VALS": dict(mac)}


def considered(suite: Path) -> dict[str, list[str]]:
    """Every test of the directories the selection classifies, by robot file, as robot parses them."""
    from robot.running.builder import TestSuiteBuilder

    out: dict[str, list[str]] = {}
    for directory in CONSIDERED:
        for f in sorted((suite / directory).glob("*.robot")):
            parsed = TestSuiteBuilder(allow_empty_suite=True).build(str(f))
            out[f"{directory}/{f.name}"] = [t.name for t in parsed.tests]
    return out


def results(output_xml: Path) -> list[dict]:
    from robot.api import ExecutionResult

    out: list[dict] = []

    def walk(suite) -> None:
        for test in suite.tests:
            source = Path(test.source) if test.source else None
            out.append({"file": f"{source.parent.name}/{source.name}" if source else "", "name": test.name,
                        "status": test.status, "message": test.message})
        for child in suite.suites:
            walk(child)

    walk(ExecutionResult(str(output_xml)).suite)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--suite", required=True)
    ap.add_argument("--url", required=True)
    ap.add_argument("--secret", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--selection")
    ap.add_argument("--files", nargs="*", default=[])
    ap.add_argument("--test", action="append", default=[])
    ap.add_argument("--version", choices=["cmp2021", "cmp2000"], default="cmp2021")
    ap.add_argument("--pbmac1", choices=["sha256", "suite"], default="sha256")
    ap.add_argument("--sender-kid", choices=["name", "suite"], default="name")
    ap.add_argument("--first-confirm", choices=["mac", "suite"], default="mac")
    args = ap.parse_args(argv)

    suite = Path(args.suite).resolve()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(HERE / f"{ENVIRONMENT}.resource", suite / "config" / f"{ENVIRONMENT}.resource")
    (suite / OWN_TESTS[1]).mkdir(exist_ok=True)
    shutil.copyfile(HERE / OWN_TESTS[0], suite / OWN_TESTS[1] / OWN_TESTS[0])
    files, tests = list(args.files), list(args.test)
    if args.selection:
        selected = json.loads(Path(args.selection).read_text())["run"]
        files = sorted({t["file"] for t in selected})
        tests = [t["name"] for t in selected]
    if not files:
        print("nothing to run", file=sys.stderr)
        return 2

    os.chdir(suite)
    sys.path.insert(0, str(suite))
    import robot

    url = args.url.rstrip("/")
    dialect = Dialect(args.version, args.pbmac1, args.sender_kid)
    variable_files = [f"{Path(__file__).resolve()}:{args.secret}"] if args.first_confirm == "mac" else []
    rc = robot.run(*files, outputdir=str(out), pythonpath=[str(suite)], listener=[dialect], console="dotted",
                   variable=[f"environment:{ENVIRONMENT}", f"CA_BASE_URL:{url}/", f"CA_CMP_URL:{url}/pkix",
                             f"PRESHARED_SECRET:{args.secret}"],
                   variablefile=variable_files, **({"test": tests} if tests else {}))
    report = {"dialect": dialect.applied + (["robot's variable file: the first certConf MAC-protected"] if variable_files else []),
              "tests": results(out / "output.xml"), "considered": considered(suite)}
    (out / "results.json").write_text(json.dumps(report, indent=1) + "\n")
    return rc


if __name__ == "__main__":
    sys.exit(main())
