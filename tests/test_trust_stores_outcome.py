"""The weekly run of tools/shipped-pairs/trust.py fails where an authority with ECDSA P-256 comes to a list or leaves it, and not at every update (checklist row 4.4m.10)."""
import copy
import datetime
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RECORD = json.loads((ROOT / "services/webui-frontend/src/lib/tls/trustStores.json").read_text(encoding="utf-8"))
sys.path.insert(0, str(ROOT / "tools/shipped-pairs"))
spec = importlib.util.spec_from_file_location("trust_stores_tool", ROOT / "tools/shipped-pairs/trust.py")
trust = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trust)


def root(key: str, until: str = "2040-01-01") -> dict:
    return {"sha256": f"{key} {until}", "name": f"Authority {key}", "key": key, "until": until}


def sorted_as_the_tool_does(record: dict) -> dict:
    return record | {"p256": dict(sorted(record["p256"].items(), key=lambda x: (-len(x[1]["in"]), x[1]["name"])))}


def test_an_authority_that_goes_or_is_renewed_is_seen_on_its_list_alone():
    then = trust.outcome(RECORD)
    assert list(then) == [*trust.STORES, "Microsoft's list"] and all(len(x) >= 3 for x in then.values())
    for digest, x in RECORD["p256"].items():
        for n in x["in"]:
            new = copy.deepcopy(RECORD)
            new["p256"][digest]["in"].remove(n)
            assert [k for k in then if trust.outcome(sorted_as_the_tool_does(new))[k] != then[k]] == [n]
        new = copy.deepcopy(RECORD)
        new["p256"]["f" * 64] = new["p256"].pop(digest)
        assert [k for k in then if trust.outcome(new)[k] != then[k]] == [n for n in then if n in x["in"]]


def test_an_update_of_the_others_is_not_seen_and_a_new_kind_of_key_is():
    then, new = trust.outcome(RECORD), copy.deepcopy(RECORD)
    new["stores"]["Debian 13"]["keys"] |= {"RSA 4096": 1, "ECDSA P-384": 99}
    assert trust.outcome(new) == then
    new["stores"]["Debian 13"]["keys"]["ML-DSA-65"] = 1
    assert [k for k in then if trust.outcome(new)[k] != then[k]] == ["Debian 13"]


def test_microsofts_table_is_read_for_servers_and_names_the_owner():
    head = "Microsoft Status,CA Owner,CA Common Name or Certificate Name,Subject,SHA-256 Fingerprint,Microsoft EKUs,Valid To [GMT],Public Key Algorithm\n"
    rows = ["Included,Google,GlobalSign,CN=GlobalSign; OU=GlobalSign ECC Root CA - R4; O=GlobalSign,AB12,Server Authentication;Secure Email,2038 Jan 19,EC secp256r1",
            "NotBefore,B,B Root,CN=B Root,CD34,Client Authentication;Server Authentication,2030 Dec 01,RSA 4096 bits", "Disabled,C,C,CN=C,EF,Server Authentication,2030 Dec 01,RSA 2048 bits", "Included,D,D,CN=D,0A,Secure Email,2030 Dec 01,EC secp256r1"]
    assert trust.microsoft("\ufeff" + head + "\n".join(rows)) == [{"sha256": "ab12", "name": "GlobalSign ECC Root CA - R4", "owner": "Google", "key": "ECDSA P-256", "until": "2038-01-19"},
                                                               {"sha256": "cd34", "name": "B Root", "owner": "B", "key": "RSA 4096", "until": "2030-12-01"}]


def test_a_list_that_cannot_be_read_is_not_a_change(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(trust.time, "sleep", lambda _: None)
    monkeypatch.setattr(trust, "sh", lambda *_, **__: (_ for _ in ()).throw(SystemExit("no network")))
    monkeypatch.setattr(sys, "argv", ["trust.py", "--no-pull"])
    monkeypatch.setattr(trust.urllib.request, "urlopen", lambda *_, **__: (_ for _ in ()).throw(OSError("no network")))
    assert trust.main() == 2 and "says nothing about a change" in capsys.readouterr().err


def test_the_summary_counts_each_kind_and_refuses_what_is_no_list():
    many = [root("RSA 4096")] * 60
    got = trust.summary({"A": ("1", [*many, root("ECDSA P-256")]), "B": ("2", [*many, root("ECDSA P-256") | {"owner": "Maker"}])})
    assert got["stores"]["A"] == {"version": "1", "keys": {"ECDSA P-256": 1, "RSA 4096": 60}}
    assert list(got["p256"].values()) == [{"name": "Authority ECDSA P-256", "owner": "Maker", "until": "2040-01-01", "in": ["A", "B"]}]
    with pytest.raises(SystemExit):
        trust.summary({"A": ("1", many[:5])})


@pytest.mark.parametrize(("new", "key"), [("ec -pkeyopt ec_paramgen_curve:P-256", "ECDSA P-256"), ("ec -pkeyopt ec_paramgen_curve:P-384", "ECDSA P-384"), ("rsa:2048", "RSA 2048"), ("ed25519", "ED25519")])
def test_the_kind_of_key_and_the_name_are_read_from_a_certificate(tmp_path, new, key):
    subject = "/C=XX/O=Maker, of certificates/CN=Root – 1"
    subprocess.run(["openssl", "req", "-x509", "-newkey", *new.split(), "-nodes", "-utf8", "-keyout", tmp_path / "k", "-out", tmp_path / "c", "-days", "1", "-subj", subject], check=True, capture_output=True)
    got = trust.read((tmp_path / "c").read_text())
    assert (got["key"], got["name"]) == (key, "Root – 1") and len(got["sha256"]) == 64
    assert abs((datetime.date.fromisoformat(got["until"]) - datetime.date.today()).days) <= 2
