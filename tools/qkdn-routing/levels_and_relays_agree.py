"""Hold /protocol-lab's routing on levels and its relay-knowledge section to a second implementation (row 4.4c.45).

    python3 -I tools/qkdn-routing/levels_and_relays_agree.py --page-export FILE [--change route|share|reader]

FILE is what services/webui-frontend/src/lib/sim/protocolLab/routingExport.test.ts wrote: the page's networks
(1,000 draws each) and 240 random connected graphs of 3 to 7 nodes (20 draws each). No code is shared with the
TypeScript, though whoever wrote this had read it. The criterion was written before the first run: every item below the
same, reals within a part in 10^12.

1. Routes. Every simple route of every pair, found by trying every ordering of every set of the other nodes.
2. Readings and levels. The generator, the ranges from their sources, and a level as the fifth of the range a value
   lies in, computed on the logarithm (or the QBER) and not from four stored edges.
3. Decisions. Each controller's route: the strongest weakest link, then fewer hops, then the next weakest link (Laschet
   et al., arXiv:2608.17539v1, section "Maximum-Minimum Capacity path finding", steps 3 and 4, with this project's
   preference for fewer hops between them), then the names. The weakest link and the hops are found a second time with
   no list of routes: links are added from the strongest down until the two nodes are joined.
4. The counts, the shares, their mean, lowest and median, and the weakest links named for each differing decision.
5. Who can compute a relayed key. Each scheme is run as its source describes it, node by node, on bits: ITU-T Y.3803
   (12/2020) clause 9, Figures 5 to 8; a key split over disjoint routes (arXiv:0904.4072); a layer of the two ends'
   own; and the key-forwarding steps 1 to 7 of arXiv:2411.17547v4. Both ends must come out with the same key. A set of
   nodes can compute the key when no change of the secrets leaves all they see alone and changes the key.
6. The disjoint routes: a largest set, the first in order of length and name, by trying every set. The page's section
   takes up a pair when the first of them has at most three relays.

What this does not show: that the levels are a good table, that an operator routes like this, or that a relay leaks
nothing else. The rule and the readings' ranges are this project's; two programs agree on what follows from them.
"""
from __future__ import annotations

import argparse
import itertools
import json
import math
import random
import re
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG = (ROOT / "config" / "qkd_params.yaml").read_text(encoding="utf-8")


def configured(key: str) -> int:
    return int(re.search(rf"^\s*{key}:\s*(\d+)", CONFIG, re.M)[1])


# Bit/s: Thuringia's SND-ERF (arXiv:2608.18869, Table I) and Cambridge's CAPE-TREL (Dynes et al. 2019).
RATE = (12.7, 2.58e6)
# Bits: this project's key pool when full, and SECOQC's largest store, 12 MiB (Peev et al. 2009, section 5.1.2).
STORE = (configured("pool_low_watermark") * configured("out_bits_per_key"), 12 * 2**20 * 8)
QBER_END = 0.11  # Shor and Preskill, PRL 85, 441 (2000)
MINUTE = 60      # s, the resolution of SECOQC's prototype (Peev et al. 2009, section 5.1.1)
MAX_RELAYS = 3  # what the page takes up (relayKnowledge.ts)
SUPPLY = tuple(s + MINUTE * r for s, r in zip(STORE, RATE, strict=True))


def mulberry32(seed: int):
    word = 2**32 - 1

    def draw() -> float:
        nonlocal seed
        seed = (seed + 0x6D2B79F5) & word
        t = (seed ^ seed >> 15) * (seed | 1) & word
        t ^= t + ((t ^ t >> 7) * (t | 61) & word) & word
        return (t ^ t >> 14) / 2**32
    return draw


def log_fifth(x: float, ends: tuple[float, float]) -> int:
    return 1 + min(4, max(0, math.floor(5 * math.log(x / ends[0]) / math.log(ends[1] / ends[0]))))


def reading(draw) -> list[float]:
    rate, qber, store = RATE[0] * (RATE[1] / RATE[0]) ** draw(), QBER_END * draw(), STORE[0] * (STORE[1] / STORE[0]) ** draw()
    return [rate, qber, store, store + MINUTE * rate]


def levels_of(r: list[float]) -> list[int]:
    return [log_fifth(r[0], RATE), 5 - min(4, math.floor(5 * r[1] / QBER_END)), log_fifth(r[2], STORE), log_fifth(r[3], SUPPLY)]


def all_routes(nodes: list[str], hops: dict, a: str, b: str) -> list[tuple[str, ...]]:
    rest = [n for n in nodes if n not in (a, b)]
    tried = ((a, *mid, b) for k in range(len(rest) + 1) for mid in itertools.permutations(rest, k))
    return [r for r in tried if all(h in hops for h in zip(r, r[1:]))]


def pick(routes: list, value: list[float]) -> tuple:
    """The route (nodes, link indices) one controller takes."""
    def order(route):
        weakest = sorted(value[k] for k in route[1])
        return -weakest[0], len(route[1]), [-v for v in weakest], "-".join(route[0])
    return min(routes, key=order)


def widest(links: list[tuple[str, str]], value: list[float], a: str, b: str) -> tuple[float, int]:
    """The best weakest link between a and b, and the fewest hops over links at least that strong."""
    near: dict = {}
    for v in sorted(set(value), reverse=True):
        for (x, y), w in zip(links, value, strict=True):
            if w == v:
                near.setdefault(x, set()).add(y)
                near.setdefault(y, set()).add(x)
        seen, edge, hops = {a}, {a}, 0
        while edge and b not in seen:
            edge = {n for m in edge for n in near.get(m, ())} - seen
            seen |= edge
            hops += 1
        if b in seen:
            return v, hops
    raise ValueError("the two nodes are not joined")


def told(route: tuple, level: list[float], supply: list[float], ids: list[str]) -> list:
    """A route as the page reports it: its nodes, then its first weakest link by level and by supply."""
    low, least = min(route[1], key=level.__getitem__), min(route[1], key=supply.__getitem__)
    return [list(route[0]), level[low], ids[low], supply[least], ids[least]]


def close(x, y) -> bool:
    if isinstance(x, (list, tuple)):
        return len(x) == len(y) and all(map(close, x, y))
    if isinstance(x, float) or isinstance(y, float):
        return x is not None and y is not None and math.isclose(x, y, rel_tol=1e-12)
    return x == y


def check_levels(net: dict, count: dict) -> list[str]:
    bad = []
    links = [(x["a"], x["b"]) for x in net["links"]]
    hops = {h: k for k, (a, b) in enumerate(links) for h in ((a, b), (b, a))}
    ids = [x["id"] for x in net["links"]]
    found = {p: all_routes(net["nodes"], hops, *p) for p in itertools.combinations(net["nodes"], 2)}
    pairs = {p: [(r, [hops[h] for h in zip(r, r[1:])]) for r in rs] for p, rs in found.items() if len(rs) > 1}
    if {(p["from"], p["to"]): {tuple(r) for r in p["routes"]} for p in net["pairs"]} != {p: set(rs) for p, rs in found.items() if len(rs) > 1}:
        return [f"{net['id']}: the pairs with a choice, or their routes, differ"]
    draw = mulberry32(net["seed"])
    tally: list[list] = [[], [], []]
    differing: list[list] = [[], [], []]
    for trial, page in enumerate(net["draws"]):
        mine = [reading(draw) for _ in links]
        level = [levels_of(r) for r in mine]
        if not close(mine, page["readings"]) or level != page["levels"]:
            bad.append(f"{net['id']} draw {trial}: the readings or their levels differ")
            break
        three = [min(v[:3]) for v in level]
        views = [[r[3] for r in mine], three, [v[3] for v in level], [min(6 - x for x in v[:3]) for v in level]]
        for (pair, routes), theirs in zip(pairs.items(), page["taken"], strict=True):
            taken = [pick(routes, v) for v in views]
            for v, t, name in zip(views, taken, theirs, strict=True):
                if "-".join(t[0]) != name:
                    bad.append(f"{net['id']} draw {trial}, {pair[0]} to {pair[1]}: {'-'.join(t[0])}, the page {name}")
                if widest(links, v, *pair) != (min(v[k] for k in t[1]), len(t[1])):
                    bad.append(f"{net['id']} draw {trial}, {pair[0]} to {pair[1]}: a stronger or shorter route exists")
                count["decisions"] += 1
            supply = views[0]
            for n, view in enumerate(views[1:]):
                a, b = (told(t, view, supply, ids) for t in (taken[0], taken[n + 1]))
                tally[n].append(b[3] / a[3])
                if a[0] != b[0]:
                    differing[n].append([trial, *pair, a, b, b[3] / a[3]])
    for n, page in enumerate(net["tables"]):
        shares = tally[n]
        where = [d[-1] for d in differing[n]]
        mine = [len(shares), len(where), math.fsum(shares) / len(shares) if shares else None, min(shares, default=None),
                statistics.median(where) if where else None]
        if not close(mine, [page[k] for k in ("decisions", "differ", "mean", "lowest", "median")]):
            bad.append(f"{net['id']} table {n}: {mine}, the page {[page[k] for k in ('decisions', 'differ', 'mean', 'lowest', 'median')]}")
        if not close(differing[n], page["differing"]):
            bad.append(f"{net['id']} table {n}: a differing decision's weakest links or share differ")
        count["differing"] += len(where)
    return bad


# ---- the relay schemes, run as their sources describe them ----

class Run:
    """One run on bits: `coin` gives each secret's bit; what each node holds, receives, works out or sends is noted."""

    def __init__(self, coin, nodes):
        self.coin, self.sees, self.wire, self.broken = coin, {n: [] for n in nodes}, [], []

    def qkd(self, a, b):
        bit = self.coin(("K", *sorted((a, b))))
        self.sees[a].append(bit)
        self.sees[b].append(bit)
        return bit

    def send(self, a, b, bit):
        self.sees.setdefault(b, [])
        self.wire.append(bit)
        self.sees[a].append(bit)
        self.sees[b].append(bit)
        return bit


def hop_by_hop(run: Run, route: list[str], payload: int, first: int = 0) -> int:
    """One-time pad on every hop from hop `first` on, decrypted and encrypted again at each relay; what the last node reads."""
    keys = [run.qkd(a, b) for a, b in zip(route, route[1:])]
    held = payload
    run.sees[route[first]].append(held)
    for i in range(first, len(keys)):
        held = run.send(route[i], route[i + 1], held ^ keys[i]) ^ keys[i]
        run.sees[route[i + 1]].append(held)
    return held


def relay(scheme: str, routes: list[list[str]], coin) -> tuple[Run, int, int]:
    """The run, the key at the source and the key at the destination."""
    route = routes[0]
    a, b, relays = route[0], route[-1], route[1:-1]
    run = Run(coin, [n for r in (routes if scheme == "split" else [route]) for n in r])
    if scheme == "key-hop":                       # Figure 5: Key_AB goes on from the first relay
        return run, coin(("K", *sorted(route[:2]))), hop_by_hop(run, route, coin(("K", *sorted(route[:2]))), 1)
    if scheme == "random-hop":                    # Figure 6: a random string drawn at the source
        return run, coin("RN"), hop_by_hop(run, route, coin("RN"))
    if scheme in ("destination", "central"):      # Figures 7 and 8: each relay sends the XOR of its two keys on
        keys = [run.qkd(x, y) for x, y in zip(route, route[1:])]
        to = b if scheme == "destination" else "the central key manager"
        total = 0
        for i, n in enumerate(relays):
            total ^= run.send(n, to, keys[i] ^ keys[i + 1])
        if scheme == "central":
            total = run.send(to, b, total)
        return run, keys[0], total ^ keys[-1]
    if scheme == "split":                         # a random share on each route, the key their XOR
        shares = [coin(("share", j)) for j in range(len(routes))]
        got = [hop_by_hop(run, r, s) for r, s in zip(routes, shares, strict=True)]
        return run, sum(shares) % 2, sum(got) % 2
    if scheme == "pqc-layer":                     # the ends' own key under the relay's, from an ML-KEM exchange
        run.broken.append(coin("ML-KEM"))
        return run, coin("RN"), hop_by_hop(run, route, coin("RN") ^ coin("ML-KEM")) ^ coin("ML-KEM")
    # arXiv:2411.17547v4: P(0,1) and P(m,m+1) from QKD, K(i,i+2) past each relay; steps 3 to 7
    first, last = run.qkd(a, route[1]), run.qkd(route[-2], b)
    past = [run.qkd(x, y) for x, y in zip(route, route[2:])]
    message = coin("X") ^ first ^ past[0]
    run.sees[a].append(coin("X"))
    for i, n in enumerate(relays):
        run.send(route[i], n, message)
        opens = first if i == 0 else past[i - 1]
        closes = last if i == len(relays) - 1 else past[i + 1]
        message ^= opens ^ closes
    run.send(relays[-1], b, message)
    return run, coin("X"), message ^ past[-1] ^ last


def in_span(vectors: list[int], target: int) -> bool:
    by_top: dict[int, int] = {}

    def left(v: int) -> int:
        while v and v.bit_length() in by_top:
            v ^= by_top[v.bit_length()]
        return v
    for v in vectors:
        if v := left(v):
            by_top[v.bit_length()] = v
    return left(target) == 0


def readers(scheme: str, routes: list[list[str]]) -> tuple[list[dict], bool]:
    """Who can compute the key, before and after ML-KEM is broken; and whether both ends always had the same key."""
    names: list = []

    def noting(name):
        if name not in names:
            names.append(name)
        return 0
    relay(scheme, routes, noting)
    # Every step is an XOR, so a run with one secret set to 1 at a time gives what each value is made of.
    runs = [relay(scheme, routes, lambda name, one=one: int(name == one)) for one in names]
    dice = random.Random(1)
    same = all(k == got for _, k, got in runs)
    for _ in range(4):
        bits = {n: dice.getrandbits(1) for n in names}
        _, key, got = relay(scheme, routes, bits.__getitem__)
        same &= key == got

    def made_of(value) -> list[int]:
        return [sum(bit << i for i, bit in enumerate(column)) for column in zip(*(value(r) for r, _, _ in runs), strict=True)]
    key = sum(k << i for i, (_, k, _) in enumerate(runs))
    ends = (routes[0][0], routes[0][-1])
    others = [n for n in runs[0][0].sees if n not in ends]
    sees = {n: made_of(lambda r, n=n: r.sees[n]) for n in others}
    wire, mlkem = made_of(lambda r: r.wire), made_of(lambda r: r.broken)
    out = []
    for extra in ([], mlkem):
        def can(group, ciphertexts, extra=extra):
            return in_span([v for n in group for v in sees[n]] + (wire if ciphertexts else []) + extra, key)
        by_size = ([sorted(g) for g in itertools.combinations(others, k) if can(g, True)] for k in range(len(others) + 1))
        out.append({"alone": sorted(n for n in others if can([n], False)), "with_ciphertexts": sorted(n for n in others if can([n], True)),
                    "fewest": sorted(next((s for s in by_size if s), []))})
    return out, same


def disjoint(nodes: list[str], hops: set, a: str, b: str) -> list[tuple[str, ...]]:
    """The largest set of routes that share no relay, the first in order of length and name; empty without a route."""
    routes = sorted(all_routes(nodes, hops, a, b), key=lambda r: (len(r), ",".join(r)))
    return next((list(s) for k in range(len(routes), 0, -1) if k <= len(nodes) - 2
                 for s in itertools.combinations(routes, k) if len({n for r in s for n in r[1:-1]}) == sum(len(r) - 2 for r in s)), [])


def check_relays(net: dict, count: dict) -> list[str]:
    bad = []
    hops = {h for x in net["links"] for h in ((x["a"], x["b"]), (x["b"], x["a"]))}
    need = [p for p in itertools.combinations(net["nodes"], 2) if p not in hops]
    apart_of = {p: disjoint(net["nodes"], hops, *p) for p in need}
    if [(p["from"], p["to"]) for p in net["relayed"]] != [p for p in need if apart_of[p] and len(apart_of[p][0]) - 2 <= MAX_RELAYS]:
        return [f"{net['id']}: the pairs that need a relay differ"]
    for page in net["relayed"]:
        what = f"{net['id']}, {page['from']} to {page['to']}"
        apart = apart_of[page["from"], page["to"]]
        if [list(r) for r in apart] != page["routes"]:
            bad.append(f"{what}: disjoint routes {apart}, the page {page['routes']}")
            continue
        for scheme, theirs in page["readers"].items():
            mine, same = readers(scheme, page["routes"])
            page_says = [{"alone": sorted(t["alone"]), "with_ciphertexts": sorted(t["with_ciphertexts"]),
                          "fewest": sorted(sorted(s) for s in t["fewest"])} for t in theirs]
            if not same:
                bad.append(f"{what}, {scheme}: the two ends hold different keys")
            if mine != page_says:
                bad.append(f"{what}, {scheme}: readers {mine}, the page {page_says}")
            count["relays"] += 1
    return bad


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page-export", type=Path, required=True)
    ap.add_argument("--change", choices=["route", "share", "reader"])
    a = ap.parse_args()
    networks = json.loads(a.page_export.read_text(encoding="utf-8"))
    tokyo = next(n for n in networks if n["id"] == "tokyo-2010")
    if a.change == "route":
        names = ["-".join(r) for r in tokyo["pairs"][0]["routes"]]
        tokyo["draws"][7]["taken"][0][1] = next(n for n in names if n != tokyo["draws"][7]["taken"][0][1])
    if a.change == "share":
        tokyo["tables"][0]["mean"] *= 1 + 1e-9
    if a.change == "reader":
        tokyo["relayed"][0]["readers"]["skip"][0]["fewest"] = [[tokyo["relayed"][0]["routes"][0][1]]]
    count = {"decisions": 0, "differing": 0, "relays": 0}
    bad = [x for net in networks for check in (check_levels, check_relays) for x in check(net, count)]
    for x in bad:
        print("FAIL " + x)
    if bad:
        return 1
    print(f"{len(networks)} networks: the page's route at each of {count['decisions']} choices, the weakest links and share of "
          f"{count['differing']} differing decisions, and the readers of {count['relays']} relayed keys, are the second implementation's")
    return 0


if __name__ == "__main__":
    sys.exit(main())
