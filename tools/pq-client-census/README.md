# pq-client-census

Totals, from a TLS server's own access log, of how many of its clients' handshakes offered or used post-quantum key
exchange, and how many offered ML-DSA signatures. It reads the server's log and nothing else: it connects to no one,
and its output is counts only, with no address, user agent or line of any one client.

## What it reads

nginx 1.31.2 or later, with the `log_format pqcensus` and `access_log` lines of [`nginx.conf`](nginx.conf):

| Field | nginx variable | What it is |
|---|---|---|
| `groups` | `$ssl_curves` | the groups the client offers (names, or code points in hexadecimal) |
| `group` | `$ssl_curve` | the group the handshake used |
| `sigalgs` | `$ssl_sigalgs` | the signature schemes the client offers: names with OpenSSL 4.0 or later, code points before it; empty for a resumed session |
| `reused` | `$ssl_session_reused` | `r` for a resumed session |
| `req` | `$connection_requests` | the request's number on its connection: a connection is counted once, at its first |

## What it counts

```
python3 tools/pq-client-census/census.py access.jsonl [more.jsonl ...]
```

- `handshakes`: connections with TLS, each once; `resumed` of them resumed.
- `offered_pq_group` and `used_pq_group`: the hybrids of RFC 10024 (X25519MLKEM768, SecP256r1MLKEM768,
  SecP384r1MLKEM1024) and the ML-KEM groups of draft-ietf-tls-mlkem.
- `offered_mldsa`: the ML-DSA schemes of draft-ietf-tls-mldsa (mldsa44, mldsa65, mldsa87); `schemes_not_logged` the
  handshakes whose schemes nginx did not log (resumed ones).
- `groups_used`: how many handshakes used each group.

GREASE values (RFC 8701) are skipped.

## What CI checks

[`ci.sh`](ci.sh) starts nginx 1.31.10 with this configuration three times and sends one kind of client each time: the
runner's Google Chrome, the OpenSSL 3.5 in the nginx image with its defaults, and an OpenSSL told to offer classical
groups and schemes only. It requires the known totals for each: the first two offer a post-quantum group and ML-DSA and
use X25519MLKEM768; the third offers neither and uses X25519. `tests/test_pq_client_census.py` holds the counting rules,
on lines nginx logged for the same three clients. VERIFICATION_CHECKLIST row 1.30.
