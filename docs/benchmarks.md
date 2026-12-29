# Benchmarks

What the benchmark scripts measure, how to run them, and what has actually
been measured so far.

## Status: two sets of results are committed

`src/lib/costs/measured.json` of the web UI, drawn on `/?tab=costs`: what the
hybrid costs the IPsec lane in bytes, time and speed, written by
`benchmarks/hybrid_costs.py` on one desktop machine. And the times of one key
rotation of each lane, `src/lib/rotation/rotationTimes.json`, drawn on
`/?tab=rotation` and read from the stack's logs by `tools/rotation_timeline.py`.
Both say when and on what they were measured. They are the costs of this
software on that machine, not of a network or a product.

`benchmarks/results/`, where the other scripts write, is gitignored, and the
paper's numbers below are **targets quoted from the paper**, not results
reproduced here.

## Running them

Against a running stack (`make up`):

```bash
make bench
.venv/bin/python benchmarks/plot_results.py
```

`make bench` runs three programs:

| Script | Measures | Output (under `benchmarks/results/`) |
|---|---|---|
| `benchmarks/handshake_timer.py` | WireGuard handshake age over time. The age resets when WireGuard itself rehandshakes (`REKEY_AFTER_TIME`, 120 s while traffic flows), not when arnika installs a PSK: arnika triggers no handshake, so a new PSK takes effect at the next one, and with `ARNIKA_INTERVAL=30s` most PSKs are replaced before any handshake uses them | `handshake_age.csv` |
| `benchmarks/ping_loop.sh` | RTT and jitter over `wg0`, `alice` to `10.0.0.2`, 60 s by default (`DURATION`) | `ping_<epoch>.log` |
| `benchmarks/hybrid_costs.py` | On two containers of its own, from the IPsec lane's image: the bytes and the time of an IKEv2 handshake with and without ML-KEM and a PPK, also on a line that loses packets, and the speed of one TCP stream through ESP and WireGuard. The whole run takes about an hour, most of it on the lines that lose packets; `--only handshake` takes two minutes | `hybrid_costs.json` |

`plot_results.py` renders `plots/handshake_age.png` from the CSV.

## What to compare against

Spooren et al., *PQC-Enhanced QKD Networks: A Layered Approach*,
[arXiv:2604.05599](https://arxiv.org/abs/2604.05599), Evaluation:

- Mean end-to-end setup time over 100 runs: 10.27 s with 10 intermediate
  (trusted) nodes and 10.62 s with 100 (Test 2, Long Distance).
- Handshake traffic per key negotiation (Table 1): WireGuard 3 packets /
  398 bytes, arnika key_ID exchange 2 packets / 78 bytes, Rosenpass 4 packets /
  4772 bytes.

`tests/test_paper_budgets.py` checks the Table 1 figures against the
redistributed PDF, and `/paper-flow` and `/verify` display them. They are the
paper's measurements on its own testbed; a run here would be a separate
measurement on different hardware.
