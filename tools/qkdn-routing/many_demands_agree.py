"""Hold "Many demands at once" on /protocol-lab to code that is not this repository's (checklist row 4.4c.41).

    python3 -I tools/qkdn-routing/many_demands_agree.py --page-export FILE --sdn-dir DIR [--change route|rate]

FILE is what services/webui-frontend/src/lib/sim/protocolLab/manyDemandsExport.test.ts wrote; DIR a checkout of
https://github.com/ait-crypto/sdn-path-finding-simulation, the code the authors of arXiv:2608.17539 released.

1. Max-min routing. The authors' max_min_algorithm takes the page's requests again, a request at a time with the usage
   counted between them: 16 for each ordered pair of nodes of the authors' five-node example graph, whose key the page
   must have as the file in DIR has it, and one for each pair of nodes of the three published networks. Every route must
   be the page's, node for node; from node 4 to node 0 the hops must be the sequence of the paper's Fig. 2.
2. The best possible. SciPy's linprog (HiGHS) solves the same two linear programmes from the exported links and demands,
   each route enumerated by networkx: the largest rate every pair of nodes can have at once, and the most key three
   demands can get together. Both must be the page's within a part in a million.

--change alters one value of the page's first: the control that shows this can fail. Needs networkx and SciPy.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

import networkx as nx
import scipy
from scipy.optimize import linprog

HOPS = [2, 2, 2, 2, 3, 2, 1, 3, 2, 1, 3, 2, 1, 3, 2, 1]
TOLERANCE = 1e-6


def authors_max_min(sdn_dir: Path):
    spec = importlib.util.spec_from_file_location("algorithms", sdn_dir / "algorithms.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.PathfindingAlgorithms.max_min_algorithm


def take(max_min, graph: nx.Graph, requests: list, routes: list) -> list[str]:
    """The requests whose route is not the page's; the authors' route is what counts as used."""
    bad = []
    for n, ((a, b), page) in enumerate(zip(requests, routes, strict=True), 1):
        theirs = max_min(graph, a, b)
        if theirs != page:
            bad.append(f"request {n}, {a} to {b}: {'-'.join(theirs)}, the page {'-'.join(page)}")
        for u, v in zip(theirs, theirs[1:]):
            graph[u][v]["mm_usage"] += 1
    return bad


def optimum(links: list[dict], pairs: list, asks: list[float] | None) -> float:
    """The largest common rate of `pairs`, or with `asks` the most they can get together."""
    graph = nx.Graph([(x["a"], x["b"]) for x in links])
    columns = [(i, {frozenset(hop) for hop in zip(p, p[1:])}) for i, (a, b) in enumerate(pairs) for p in nx.all_simple_paths(graph, a, b)]
    over = [[float(frozenset((x["a"], x["b"])) in used) for _, used in columns] for x in links]
    of = [[float(i == k) for i, _ in columns] for k in range(len(pairs))]
    caps = [x["bps"] for x in links]
    if asks is None:
        r = linprog([0.0] * len(columns) + [-1.0], A_ub=[row + [0.0] for row in over], b_ub=caps,
                    A_eq=[row + [-1.0] for row in of], b_eq=[0.0] * len(pairs), method="highs")
    else:
        r = linprog([-1.0] * len(columns), A_ub=over + of, b_ub=caps + asks, method="highs")
    if r.status != 0:
        raise SystemExit(f"linprog: {r.message}")
    return -r.fun


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page-export", type=Path, required=True)
    ap.add_argument("--sdn-dir", type=Path, required=True)
    ap.add_argument("--change", choices=["route", "rate"])
    a = ap.parse_args()
    page = json.loads(a.page_export.read_text(encoding="utf-8"))
    if a.change == "route":
        routes = next(s for s in page["sequences"] if (s["from"], s["to"]) == ("4", "0"))["routes"]
        routes[4] = ["4", "1", "0"]
    if a.change == "rate":
        page["networks"]["tokyo-2010"]["best_bps"] *= 1.00001
    max_min = authors_max_min(a.sdn_dir)
    bad, requests = [], 0

    saved = nx.read_graphml(a.sdn_dir / "saved_graphs" / "example_graph.graphml")
    kav = {frozenset((u, v)): d["kav"] for u, v, d in saved.edges(data=True)}
    if kav != {frozenset(k.split("-")): v for k, v in page["example"].items()}:
        bad.append(f"the example graph has {kav}")
    for s in page["sequences"]:
        graph = saved.copy()
        nx.set_edge_attributes(graph, 0, "mm_usage")
        bad += [f"example: {x}" for x in take(max_min, graph, [(s["from"], s["to"])] * len(s["routes"]), s["routes"])]
        requests += len(s["routes"])
        if (s["from"], s["to"]) == ("4", "0") and [len(r) - 1 for r in s["routes"]] != HOPS:
            bad.append(f"4 to 0: hops {[len(r) - 1 for r in s['routes']]}, not the paper's")
    for name, net in page["networks"].items():
        graph = nx.Graph()
        for x in net["links"]:
            graph.add_edge(x["a"], x["b"], kav=net["kav"][x["id"]], mm_usage=0)
        bad += [f"{name}: {x}" for x in take(max_min, graph, net["pairs"], net["max_min_routes"])]
        requests += len(net["pairs"])
        demands = net["demands"]
        for what, mine, theirs in (
                ("the rate every pair can have", net["best_bps"], optimum(net["links"], net["pairs"], None)),
                ("the most three demands get", net["most_together_bps"],
                 optimum(net["links"], [(d["from"], d["to"]) for d in demands], [d["bps"] for d in demands]))):
            if abs(mine - theirs) > TOLERANCE * theirs:
                bad.append(f"{name}: {what} is {theirs:.6f} bit/s, the page {mine:.6f}")
        print(f"{name}: every pair {net['best_bps']:.6g} bit/s at best; by one route each "
              + ", ".join(f"{k} {v:.6g}" for k, v in net["same_rate_bps"].items()))
    for x in bad:
        print("FAIL " + x)
    if bad:
        return 1
    print(f"max-min: the authors' released code takes the page's route at each of {requests} requests; "
          f"SciPy {scipy.__version__}'s linprog finds the page's optimum in {2 * len(page['networks'])} linear programmes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
