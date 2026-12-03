#!/usr/bin/env python3
"""Count, from a TLS server's own access log, how many of its clients' handshakes offered or used post-quantum key
exchange and ML-DSA signatures. It reads what nginx logs with tools/pq-client-census/nginx.conf's `pqcensus` format
and prints totals only: no address, no user agent and no line of any one client leaves it.

nginx's variables (https://nginx.org/en/docs/http/ngx_http_ssl_module.html):

- `$ssl_curves`, the groups the client offers (1.11.7). Known ones by name, others in hexadecimal.
- `$ssl_curve`, the group the handshake used (1.21.5, OpenSSL 3.0 or later).
- `$ssl_sigalgs`, the signature schemes the client offers (1.31.2). By name with OpenSSL 4.0 or later, in hexadecimal
  before it; empty for a resumed session.

The code points are the IANA TLS registries': the hybrids of RFC 10024 (X25519MLKEM768 0x11ec, SecP256r1MLKEM768
0x11eb, SecP384r1MLKEM1024 0x11ed), the pure ML-KEM groups of draft-ietf-tls-mlkem (0x0200 to 0x0202), and the ML-DSA
schemes of draft-ietf-tls-mldsa (0x0904 to 0x0906). GREASE values (RFC 8701: 0x0a0a, 0x1a1a, ... 0xfafa) are skipped.

A connection is counted once, at its first request ($connection_requests is 1), so a page and its favicon fetched over
one connection are one handshake. Checklist row 1.30.

    python3 tools/pq-client-census/census.py access.jsonl [more.jsonl ...]
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from collections.abc import Iterable

#: Post-quantum groups, by the names nginx prints and by code point.
PQ_GROUPS = {
    "X25519MLKEM768": 0x11EC,
    "SecP256r1MLKEM768": 0x11EB,
    "SecP384r1MLKEM1024": 0x11ED,
    "MLKEM512": 0x0200,
    "MLKEM768": 0x0201,
    "MLKEM1024": 0x0202,
}
#: The classical groups' names, so that a group logged by name or by code point is counted under one name.
CLASSICAL_GROUPS = {
    "X25519": 0x001D, "X448": 0x001E, "prime256v1": 0x0017, "secp384r1": 0x0018, "secp521r1": 0x0019,
    "ffdhe2048": 0x0100, "ffdhe3072": 0x0101, "ffdhe4096": 0x0102, "ffdhe6144": 0x0103, "ffdhe8192": 0x0104,
}
#: ML-DSA signature schemes, by the names OpenSSL 4.0 prints and by code point.
MLDSA_SCHEMES = {"mldsa44": 0x0904, "mldsa65": 0x0905, "mldsa87": 0x0906}

GROUP_NAME = {code: name for name, code in {**PQ_GROUPS, **CLASSICAL_GROUPS}.items()}
SCHEME_NAME = {code: name for name, code in MLDSA_SCHEMES.items()}


def is_grease(code: int) -> bool:
    """RFC 8701: 0x?A?A with both bytes the same."""
    return (code >> 8) == (code & 0xFF) and (code & 0x0F) == 0x0A


def _code(token: str, by_name: dict[str, int]) -> int | None:
    if token in by_name:
        return by_name[token]
    if token.lower().startswith("0x"):
        try:
            return int(token, 16)
        except ValueError:
            return None
    return None


def parse_list(value: str, by_name: dict[str, int]) -> tuple[list[int], list[str]]:
    """A colon-separated list as nginx logs it: the code points it knows, GREASE left out, and the names it does not."""
    codes: list[int] = []
    unknown: list[str] = []
    for token in filter(None, value.split(":")):
        code = _code(token, by_name)
        if code is None:
            unknown.append(token)
        elif not is_grease(code):
            codes.append(code)
    return codes, unknown


def census(lines: Iterable[str]) -> dict:
    """The totals of the TLS handshakes in `lines`, one JSON object per line in the `pqcensus` format."""
    groups_by_name = {**PQ_GROUPS, **CLASSICAL_GROUPS}
    totals: Counter[str] = Counter()
    negotiated: Counter[str] = Counter()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            totals["unreadable_lines"] += 1
            continue
        if not entry.get("proto"):
            totals["not_tls"] += 1
            continue
        if str(entry.get("req", "1")) != "1":
            continue  # a later request on a connection already counted
        totals["handshakes"] += 1
        if entry.get("reused") == "r":
            totals["resumed"] += 1
        offered, _ = parse_list(entry.get("groups", ""), groups_by_name)
        if any(c in PQ_GROUPS.values() for c in offered):
            totals["offered_pq_group"] += 1
        group = entry.get("group") or ""
        used = _code(group, groups_by_name)
        negotiated[GROUP_NAME.get(used, group) if used is not None else (group or "none")] += 1
        if used in PQ_GROUPS.values():
            totals["used_pq_group"] += 1
        schemes, _ = parse_list(entry.get("sigalgs", ""), MLDSA_SCHEMES)
        if not entry.get("sigalgs"):
            totals["schemes_not_logged"] += 1
        elif any(c in SCHEME_NAME for c in schemes):
            totals["offered_mldsa"] += 1
    keys = ("handshakes", "resumed", "offered_pq_group", "used_pq_group", "offered_mldsa", "schemes_not_logged",
            "not_tls", "unreadable_lines")
    return {**{k: totals[k] for k in keys}, "groups_used": dict(sorted(negotiated.items()))}


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__.strip().splitlines()[-1].strip(), file=sys.stderr)
        return 2
    lines: list[str] = []
    for path in argv:
        with open(path, encoding="utf-8") as f:
            lines.extend(f)
    print(json.dumps(census(lines), indent=2, sort_keys=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
