"""The weekly run of tools/shipped-pairs/measure.py compares a new record with the old one by `outcome` (checklist rows 4.4m.3 to 4.4m.7): a changed key exchange anywhere in the
record must show there, and a new version alone must not."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RECORD = json.loads((ROOT / "services/webui-frontend/src/lib/tls/shippedPairs.json").read_text(encoding="utf-8"))
spec = importlib.util.spec_from_file_location("shipped_pairs", ROOT / "tools/shipped-pairs/measure.py")
measure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(measure)


def places(node, at=()):
    """Every key exchange in the record, and every version of a program, by the way to it."""
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, str) and k in ("tls", "ssh", "client", "server", "receives", "receives_named", "sends", "version"):
                yield (*at, k)
            else:
                yield from places(v, (*at, k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from places(v, (*at, i))


def test_a_changed_key_exchange_anywhere_is_seen_and_a_new_version_is_not():
    was, tried = measure.outcome(RECORD), {"version": 0, "group": 0}
    for way in places(RECORD):
        record = copy.deepcopy(RECORD)
        node = record
        for k in way[:-1]:
            node = node[k]
        node[way[-1]] = "another"
        version = way[-1] == "version"
        assert (measure.outcome(record) == was) is version, way
        tried["version" if version else "group"] += 1
    assert tried["version"] > 100 and tried["group"] > 400 and {w[0] for w in places(RECORD)} >= {"systems", "pairs", "programs", "servers", "mail", "readers"}
    # A reader or a mail server that is not there any more is a change too.
    for kind, system, what in (("readers", "Debian 13", "Thunderbird"), ("mail", "Debian 13", "Postfix")):
        record = copy.deepcopy(RECORD)
        record[kind][system][what] = None
        assert measure.outcome(record) != was


def test_a_system_without_its_packages_is_left_out_and_named_and_a_change_beside_it_is_still_seen():
    """A distributor's server that does not answer says nothing about the key exchange of its system (2027-01-01: openSUSE's gave 503, a mirror of Fedora's stood still)."""
    def start(name):
        if name in down:
            raise measure.Unreachable("503")
        return {"system": name}

    names, missing, down = list(measure.SYSTEMS), {}, {"openSUSE Leap 16.0"}
    with measure.cf.ThreadPoolExecutor(4) as ex:
        assert list(measure.each(ex, start, names, missing, 1)) == [n for n in names if n not in down] and missing == {"openSUSE Leap 16.0": "503"}
        for down, most in ({"openSUSE Leap 16.0"}, 0), ({"openSUSE Leap 16.0", "Fedora 45"}, 1), ({measure.REFERENCE}, 3):  # noqa: B007 -- read by start
            with pytest.raises(SystemExit, match="does not say that anything has changed"):
                measure.each(ex, start, names, {}, most)

    got = {**copy.deepcopy(RECORD), "missing": missing}
    for kind in ("systems", "mail", "readers"):
        del got[kind]["openSUSE Leap 16.0"]
    got["pairs"] = [p for p in got["pairs"] if "openSUSE Leap 16.0" not in (p["client"], p["server"])]
    was = measure.outcome(RECORD)
    assert measure.without(was, got) == measure.outcome(got) and len(got["pairs"]) == len(RECORD["pairs"]) - 2 * len(names) + 1
    # Missing and not named, it differs; and so does a change in a pair that was measured.
    assert measure.without(was, {**got, "missing": {}}) != measure.outcome(got)
    got["pairs"][0]["tls"] = "another"
    assert measure.without(was, got) != measure.outcome(got)
    # Fedora's packages can be had at first and not later, for the mail readers alone.
    late = {**copy.deepcopy(RECORD), "missing": {"Fedora 45": "slow"}}
    del late["readers"]["Fedora 45"]
    assert measure.without(was, late) == measure.outcome(late) and "Fedora 45" in measure.without(was, late)["systems"]
