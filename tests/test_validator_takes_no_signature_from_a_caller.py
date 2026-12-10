"""No signature a caller sends reaches the pinned liboqs's verification code.

Two advisories against the liboqs pin before 2026-12-10, 0.16.0, are about
verification reading a signature shorter than its algorithm's past its end, and
both families are compiled here (`OQS_ENABLE_SIG_SLH_DSA` and
`OQS_ENABLE_SIG_CROSS` default to ON):

  * GHSA-4v62-6gqr-8xw7 -- SLH-DSA verification reads the randomizer before it
    checks the signature's length;
  * GHSA-454p-339c-wp9p -- CROSS verification does not check the length at all.

Both are fixed in 0.17.0, the pin since 2026-12-10. Before that,
`docs/THIRD_PARTY_NOTICES.md` read them as not reached: `pqc-validator` verifies
only a signature it has just made with the set that made it, CROSS is not on its
signature allow-list, and no endpoint takes a signature from the caller. That is
a reading of the code, so this checks the code it rests on, without liboqs:

  1. the validator serves exactly the six routes the reading went through;
  2. no request model has a field a signature could arrive in -- the fields are
     algorithm names, an ML-KEM public key, and a hex seed of which only the
     length is used;
  3. the signature allow-list names no CROSS set, so CROSS is compiled and
     never run.

A new route or a new field fails this until the notes are read again. The fixed
release being pinned does not retire it: the next advisory of this shape would
rest on the same reading.
"""
from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / "services" / "pqc-validator" / "app" / "main.py"
NOTICES = ROOT / "docs" / "THIRD_PARTY_NOTICES.md"
TREE = ast.parse(MAIN.read_text(encoding="utf-8"))

ROUTES = {
    ("get", "/health"),
    ("get", "/api/algorithms"),
    ("post", "/api/roundtrip"),
    ("post", "/api/agility"),
    ("post", "/api/interop/mlkem"),
    ("post", "/api/kat"),
}
FIELDS = {
    "RoundtripRequest": {"algo"},
    "AgilityRequest": {"kems", "sigs"},
    "InteropRequest": {"algo", "public_key_b64"},
    "KATRequest": {"algo", "seed_hex"},
}


def routes() -> set[tuple[str, str]]:
    found = set()
    for node in ast.walk(TREE):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for d in node.decorator_list:
            if (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
                    and isinstance(d.func.value, ast.Name) and d.func.value.id == "app"):
                found.add((d.func.attr, ast.literal_eval(d.args[0])))
    return found


def request_models() -> dict[str, set[str]]:
    return {
        node.name: {f.target.id for f in node.body if isinstance(f, ast.AnnAssign) and isinstance(f.target, ast.Name)}
        for node in TREE.body
        if isinstance(node, ast.ClassDef) and any(getattr(b, "id", None) == "BaseModel" for b in node.bases)
    }


def default_signature_algorithms() -> list[str]:
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "DEFAULT_SIG_ALGOS" for t in node.targets):
            return list(ast.literal_eval(node.value))
    raise AssertionError("DEFAULT_SIG_ALGOS is gone from the validator; read the notes on GHSA-454p-339c-wp9p again")


def test_the_validator_serves_the_routes_the_reading_went_through():
    assert routes() == ROUTES


def test_no_request_model_has_a_field_a_signature_could_arrive_in():
    assert request_models() == FIELDS


def test_no_cross_set_is_on_the_signature_allow_list():
    sigs = default_signature_algorithms()
    assert sigs, "an empty allow-list would make this test vacuous"
    assert [s for s in sigs if "cross" in s.lower()] == []


def test_the_notes_name_both_advisories_and_this_check():
    notes = NOTICES.read_text(encoding="utf-8")
    for advisory in ("GHSA-4v62-6gqr-8xw7", "GHSA-454p-339c-wp9p"):
        assert advisory in notes
    assert "tests/test_validator_takes_no_signature_from_a_caller.py" in notes
