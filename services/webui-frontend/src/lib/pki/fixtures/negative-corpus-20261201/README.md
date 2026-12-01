# A negative corpus of post-quantum certificates, CRLs and requests (2026-12-01)

72 artifacts in PEM. 12 are good: 9 certificates, 1 CRL and 2 certification requests. 60 are negatives: 46 certificates, 7 CRLs and 7 requests. Each negative is a good artifact with one field changed and re-signed with the same key, so only that field differs, apart from the signature value.

They cover four areas:
- ML-DSA (RFC 9881).
- ML-KEM (RFC 9935).
- Composite ML-DSA (RFC 10073), with ECDSA, EdDSA and RSA components.
- The PKIX rules on CRLs (RFC 5280) and on requests (RFC 2986, RFC 2985).

They are test data: made in a test run, with keys that were not kept. Do not trust them for anything.

- `manifest.json` lists each artifact: its id, kind (`cert`, `crl` or `csr`), role (`good` or `neg`), the good artifact it was made from (`baseline`), its issuer, the field changed, the change, and the rule the change breaks.
- `lab-verdicts.json` lists, for each artifact, the checks of this repository's PKI lab (`/ca` and `/pki`, `src/lib/pki/`) that fail. An artifact the lab's reader cannot parse at all is listed as `reader: ...`.
- `../../negativeCorpus.test.ts` holds the lab to that file: every good artifact passes every check, and every negative fails the checks listed for it (checklist row 4.4h.19).

## How it was made

`tools/negative-corpus/gen.ts` built the corpus on 2026-12-01 (`madeAt` in the manifest) with the lab's own builders.

- Roots: an ML-DSA-65 root and an id-MLDSA65-ECDSA-P256-SHA512 root.
- End entities: ML-DSA-44, four composites and ML-KEM-768.
- Other baselines: a CRL of the ML-DSA root, and two requests.

Each negative was made from its baseline: the to-be-signed part was decoded, one field was changed, and the result was re-signed by the same signer. A new run makes new keys and dates, so its bytes differ from these, but its manifest is the same.

The subject names say T3: the name of the test while it ran.

## How tools read it on 2026-12-01

Each tool ran on the same files, with no network. A negative counts as caught when the tool refused it or reported a finding about it. Each cell gives negatives caught out of those the tool can read, then, in brackets, how many of them it caught with a finding that names the fault (rather than "cannot parse").

| Tool | Composite (24) | ML-DSA (13) | ML-KEM (9) | CRL (7) | Request (7) | All (named) |
|---|---|---|---|---|---|---|
| pkilint 0.13.5 | 0 | 12 | 8 | 6 | — | 26/53 (26) |
| OpenSSL 3.5.9, Debian 13 package | 0 | 5 | 5 | 1 | 2 | 13/60 (2) |
| pkimetal dev image `v1.54.0-163-g3351536`, default linters | 0 | 12 | 9 | 7 | — | 28/53 (23) |
| Bouncy Castle 1.87, a library (parse, verify, path validation) | 9 | 4 | 4 | 1 | 1 | 19/60 (14) |
| jzlint 2.0.1, run without the issuer | 0 | 9 | 5 | 5 | — | 19/53 (19) |
| pkilint with digicert/pkilint#225, an unmerged pull request at `9e94365` | 23 | 12 | 8 | 6 | — | 49/53 (49) |
| This lab, with checklist row 4.4h.18 | 24 | 13 | 9 | 7 | 7 | 60/60 (59) |

Notes on the tools:
- The tools differ in what they are for, so the counts are not a ranking.
- pkilint and pkimetal have no endpoint for requests.
- jzlint 2.0.1 could not read the composite certificates, good or broken: it ships Bouncy Castle 1.81. It also stops when given an issuer certificate, which is why it ran without one.
- OpenSSL rejected most negatives only by failing to parse or verify them, without naming the fault.

Every published tool version above (all but #225 and the lab) missed 19 negatives:
- **Composite (15):**
  - c05: a compressed EC point.
  - c09, c10, c11: RSA moduli of the wrong size.
  - c13 to c23: NULL parameters and key usages the composite may not have.
- **Requests (4):** s02, s04, s05, s07.

Five of the 19 rest on something weaker than a sentence with MUST:
- c09, c10 and c11 on the RSA size RFC 10073 section 6 gives each algorithm.
- s04 on extensionRequest being SINGLE VALUE. No rule forbids two such attributes in so many words.
- s05 on applying RFC 9881's key usages to a request.

With #225 counted too, 4 are missed, all requests: s02, s04, s05 and s07. Before row 4.4h.18 the lab missed 15 of the 60. It now catches all 60.

## Licence

Apache-2.0, as the rest of this repository. The artifacts contain no third-party material.
