#!/usr/bin/env python3
"""Writes generatedNetworks.json: 188 networks and the most key every pair of their nodes can have at once, as published.

    python3 -I tools/qkdn-routing/published_capacities.py DIR [--write]

DIR holds statistics_single_topologies.zip and MMCF_results.zip of M. Alvarez Roa, S. Verschoor, S. Rommel, "Generated
Network Topologies for QKD Key Relaying Strategies Evaluation", Zenodo (2026), doi:10.5281/zenodo.24504271, CC BY 4.0.
Every link there makes 8000 bit/s. The authors solve the maximum multi-commodity flow with CVXPY and HiGHS over the flow
on each link, where /protocol-lab's `bestSameRate` solves over whole routes with a simplex method of its own. They count
each direction of a pair as a demand, so the page's rate for a pair is twice their `max_common_demand`.
Only the networks of at most 12 nodes are kept: larger ones have too many routes to list in a unit test.
"""
from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "services/webui-frontend/src/lib/sim/protocolLab/generatedNetworks.json"
SHA256 = (
    ("7f90925b97d1d135b4bf4e9084ef577be5a99ce0ac753ec6d38ce82afbe96db6", "statistics_single_topologies.zip"),
    ("a570348364bf053a0d86eda4be8123e58382646aab39e3e366bd44484660bb6e", "MMCF_results.zip"),
)
MAX_NODES = 12


def main() -> int:
    folder = Path(sys.argv[1])
    for digest, name in SHA256:
        if hashlib.sha256((folder / name).read_bytes()).hexdigest() != digest:
            raise SystemExit(f"{name} is not the published file")
    networks = zipfile.ZipFile(folder / SHA256[0][1])
    answers = zipfile.ZipFile(folder / SHA256[1][1])
    rows = []
    for path in networks.namelist():
        if not path.endswith(".json"):
            continue
        name = Path(path).stem
        net = json.loads(networks.read(path))
        if net["N"] > MAX_NODES:
            continue
        links = sorted({tuple(sorted((a["number"], b["node_id"]))) for a in net["topology_data"]["nodes"] for b in a["neighbors"]})
        answer = json.loads(answers.read(f"MMCF_results/results_highs-ds_{name}.json"))
        assert answer["status"] == "optimal" and {e["capacity"] for e in answer["edge_traffic"]} == {8000.0}, name
        rows.append((net["N"], len(links), name, " ".join(f"{a}-{b}" for a, b in links), answer["max_common_demand"]))
    text = "[\n" + ",\n".join(json.dumps(list(r[2:])) for r in sorted(rows)) + "\n]\n"
    if "--write" in sys.argv:
        OUT.write_text(text)
    same = OUT.read_text() == text
    print(f"{len(rows)} networks; {OUT.name} {'is' if same else 'IS NOT'} what the archives give")
    return 0 if same else 1


if __name__ == "__main__":
    raise SystemExit(main())
