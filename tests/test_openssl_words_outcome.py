"""The weekly run of tools/shipped-pairs/words.py fails where a system's openssl writes something else, and not at a new version (checklist row 4.4m.13)."""
import copy
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECORD = json.loads((ROOT / "services/webui-frontend/src/lib/tls/opensslWords.json").read_text(encoding="utf-8"))
sys.path.insert(0, str(ROOT / "tools/shipped-pairs"))
spec = importlib.util.spec_from_file_location("openssl_words_tool", ROOT / "tools/shipped-pairs/words.py")
words = importlib.util.module_from_spec(spec)
spec.loader.exec_module(words)


def test_another_line_is_seen_on_its_system_alone_and_a_new_version_is_not():
    then = words.outcome(RECORD)
    assert list(then) == list(words.SYSTEMS) and all(then.values())
    for n in then:
        new = copy.deepcopy(RECORD)
        new["systems"][n]["openssl"] = "OpenSSL 9.9.9"
        assert words.outcome(new) == then
        new["systems"][n]["writes"] = ["Negotiated TLS1.3 group: SecP384r1MLKEM1024", *new["systems"][n]["writes"][1:]]
        assert [k for k in then if words.outcome(new)[k] != then[k]] == [n]


def test_only_the_lines_of_the_key_exchange_are_kept():
    said = "OpenSSL 3.5.10\ndepth=0 CN=shop.example\nPeer Temp Key: X25519, 253 bits\nServer public key is 384 bit\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
    assert words.words(said) == ["Peer Temp Key: X25519, 253 bits", "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384"]


def test_a_system_that_cannot_be_asked_is_not_a_change(monkeypatch, capsys):
    monkeypatch.setattr(words, "sh", lambda *_, **__: (_ for _ in ()).throw(SystemExit("no network")))
    monkeypatch.setattr(sys, "argv", ["words.py", "--no-pull"])
    assert words.main() == 2 and "says nothing about a change" in capsys.readouterr().err
