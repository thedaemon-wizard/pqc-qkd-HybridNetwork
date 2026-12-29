#!/usr/bin/env python3
"""How large an application's packet is on the wire in each VPN lane, read from a running stack.

Pings of fixed sizes go through the tunnels while a socket in Alice's network namespace reads the lengths of the packets that leave her:
ESP in UDP on the IPsec lane; on the WireGuard lane, wg1's packets as they enter wg0 and wg0's as they leave. /vpn draws the packets from the
standards and holds its sizes to this record (checklist row 2.21).

  python3 tools/packet_sizes.py                    # both lanes, prints the record
  python3 tools/packet_sizes.py --lane ipsec --check   # fails where the running stack and the record differ
"""
import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

RECORD = Path(__file__).resolve().parents[1] / "services/webui-frontend/src/lib/vpn/packetSizes.json"
#: The lane's node, the peer's address in the tunnel, and the sizes of the inner IPv4 packet; the last is the largest that fits.
LANES = {
    "ipsec": ("alice-ipsec", "10.30.0.21", (84, 576, 1360, 1438)),
    "wireguard": ("alice", "10.0.1.2", (84, 576, 1360)),
}
PINGS = 3
# Reads what leaves the namespace, as (interface, IPv4 total length, first UDP payload bytes in hex), until it is told to stop.
READER = """
import socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)); s.settimeout(0.2)
print("ready", flush=True); end = time.time() + float(sys.argv[1])
while time.time() < end:
    try: p, a = s.recvfrom(65535)
    except TimeoutError: continue
    if a[2] == 4 and p[0] >> 4 == 4 and p[9] == 17:
        h = (p[0] & 15) * 4; print(a[0], int.from_bytes(p[2:4], "big"), p[h + 8:h + 24].hex(), flush=True)
"""


def is_data(lane: str, start: str) -> bool:
    """ESP in UDP starts with a non-zero SPI (RFC 3948, section 2.1); WireGuard's data messages with 4 and three zero bytes."""
    return len(start) == 32 and (start[:8] != "00000000" if lane == "ipsec" else start[:8] == "04000000")


def sizes(lane: str, seen: list[tuple[str, int, str]]) -> dict[str, int]:
    """For each interface, the one length that `PINGS` data packets had; keepalives and handshakes are rarer or of other kinds."""
    out = {}
    for dev in {d for d, _, _ in seen}:
        lengths = [n for d, n, start in seen if d == dev and is_data(lane, start)]
        often = {n for n in lengths if lengths.count(n) >= PINGS}
        if len(often) == 1:
            out[dev] = often.pop()
    return out


def measure(lane: str, inner: int, image: str) -> dict[str, int]:
    """Again if a key change came between the pings; a size that never came is None."""
    for _ in range(3):
        got = once(lane, inner, image)
        if None not in got.values():
            break
    return got


def once(lane: str, inner: int, image: str) -> dict[str, int]:
    node, peer, _ = LANES[lane]
    reader = subprocess.Popen(["docker", "run", "--rm", "--network", f"container:{node}", "--cap-add", "NET_RAW", "--user", "0", "--entrypoint", "python3",
                               image, "-c", READER, "3"], stdout=subprocess.PIPE, text=True)
    reader.stdout.readline()
    ping = subprocess.run(["docker", "exec", node, "ping", "-M", "do", "-c", str(PINGS), "-i", "0.3", "-W", "2", "-s", str(inner - 28), peer], capture_output=True, text=True)
    seen = [(d, int(n), start) for d, n, *rest in (line.split() for line in reader.communicate()[0].splitlines()) for start in (rest or [""])]
    got = {} if ping.returncode else sizes(lane, seen)
    return {"inner": inner, **({"wg1": got.get("wg0")} if lane == "wireguard" else {}), "wire": next((n for d, n in got.items() if d.startswith("eth")), None)}


def differences(made: dict[str, list[dict]], want: dict[str, list[dict]]) -> list[str]:
    return [f"{lane}: {got}, the record says {rec}" for lane, rows in made.items() for got, rec in zip(rows, want[lane], strict=True) if got != rec]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--lane", choices=sorted(LANES), action="append", help="only this lane (default both)")
    p.add_argument("--image", default="pqcqkd/bb84-kme:local", help="an image with python3, for the reader")
    p.add_argument("--check", action="store_true", help="compare with the record instead of printing")
    p.add_argument("--record", type=Path, default=RECORD)
    a = p.parse_args()
    made = {lane: [measure(lane, n, a.image) for n in LANES[lane][2]] for lane in a.lane or sorted(LANES)}
    if not a.check:
        print(json.dumps({"measured": datetime.now(UTC).date().isoformat(), **made}, indent=1))
        return 0
    bad = differences(made, json.loads(a.record.read_text()))
    print("\n".join(f"FAIL {b}" for b in bad) or f"the packets are as recorded: {', '.join(made)}", file=sys.stderr if bad else sys.stdout)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
