# Breaking our own lab: what the checks found

*Written on 2026-12-10. Every number below comes from a row of
[`VERIFICATION_CHECKLIST.md`](../VERIFICATION_CHECKLIST.md), which says how
to re-run it.*

We test the lab's PKI, OpenPGP and DNSSEC code in two ways: by breaking its
own output, and by running public test suites through it. Nothing here is
aimed at anyone else's system. Each broken artifact is one of the lab's own,
with one field changed and signed again; no step describes a new attack.

- **Negative corpus (row 4.4h.19).** 72 PEM files from 2026-12-01: 12 good,
  and 60 that each change one field of a good one and sign it again. Before
  row 4.4h.18 the lab missed 15 of the 60; it now catches all 60. Every
  published tool version we ran missed the same 19 (15 composite, 4
  requests), and five of those 19 rest on rules weaker than a MUST. The
  counts are not a ranking: the tools are made for different jobs. The
  [corpus README](../services/webui-frontend/src/lib/pki/fixtures/negative-corpus-20261201/README.md)
  names each tool and version.
- **Project Wycheproof.** ML-DSA verification: 631 cases over ML-DSA-44, -65
  and -87 (row 4.4f.13). ML-DSA signing keys: 507 cases, 287 with the seed and 220 in the
  expanded form (row 4.4f.14). The
  traditional halves of the composites: 3,962 cases (row 4.4f.15). Also the
  TLS key shares (row 4.4g.10), and ML-KEM keys and CMS (row 4.4h.29). The
  first run found one fault in the lab. noble's Ed25519 follows ZIP 215 by
  default, so it accepted tcId 151, which RFC 8032's decoding refuses. The
  lab now verifies with `zip215: false`.
- **x509-limbo (row 4.4h.30).** The lab's path checks decide 81 of its 9,807
  testcases. 77 agree, and the 4 that differ are each named with the reason.
  The first run found 13 more differences, all fixed in the lab.
- **OpenPGP (rows 4.4i.6, 4.4i.9, 4.4i.10 and 4.4i.11).** Bouncy Castle 1.87,
  rPGP 0.22.1, go-crypto 1.5.2 and sq 1.5.1 read what the lab makes and refuse
  what it breaks: 71, 51, 52 and 70 checks, none failed.
- **DNSSEC (rows 4.4j.5 and 4.4j.6).** dnspython 2.9.2 checks the lab's 84
  zones. BIND 9.21.28, ldns 1.9.2 and jdnssec-tools 0.22.2 check the same
  zones with no network. 189 of their results match the lab's, 42 are known
  differences pinned by the test, and 21 are not run because ldns has no
  algorithm 18. One run found a crash in jdnssec-tools 0.22.1 on a zone
  without NSEC; it was reported and fixed upstream
  ([dblacka/jdnssec-tools#25](https://github.com/dblacka/jdnssec-tools/issues/25)),
  and 0.22.2 refuses that zone as the lab does.
