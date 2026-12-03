# PQCMM 1.1.0: where this repository's records are

The PKI Consortium's PQC Maturity Model ([PQCMM](https://pkic.org/wg/pqc/pqcmm/), version 1.1.0, released
30 November 2026 under the MIT licence) asks a set of questions about a product, each with the evidence it
expects. For a reader who uses that model, this page lists which of this repository's checks are the kind of
evidence five of its questions name, each by its row in [`VERIFICATION_CHECKLIST.md`](../VERIFICATION_CHECKLIST.md).

It is not an assessment under PQCMM, states no level, and has not been reviewed by the PKI Consortium. PQCMM
evaluates products and services; this repository is a testbed, and the browser labs named below are
demonstrations.

The model is pinned: [`pqcmm/pqcmm-model-1.1.0.yaml`](pqcmm/pqcmm-model-1.1.0.yaml) is copied unchanged from
the release `v1.1.0` of [pkic/pqcmm](https://github.com/pkic/pqcmm), SHA-256
`c1fa85dd27b50a4a069da67bdfac2681a296d62c315f4aca62de6282284ed8c9` as the release's `SHA256SUMS` gives it, with
its licence in [`pqcmm/LICENSE`](pqcmm/LICENSE). `tests/test_pqcmm_evidence_map.py` holds this page to it: each
question named below is in the pinned model, each checklist row named below exists, and the file's hash is the one
above.

| Question | What it asks for | This repository's records | What they are not |
|---|---|---|---|
| 1.5.1 | The library, and its exact version, that implements each quantum-safe algorithm and role | The lab pages (`/pki`, `/tls`, `/ca`, `/pgp`) use @noble/post-quantum 0.7.1 for ML-KEM and ML-DSA, with @noble/curves 2.4.0, @noble/hashes 2.4.0 and @noble/ciphers 2.4.0 (`services/webui-frontend/package.json`). The CBOM that `/pki`, `/tls`, `/ca` and `/pgp` each save names the provider and version of each algorithm: rows 4.4f.12, 4.4g.6, 4.4h.46, 4.4i.8. The combiners (RFC 10073's composites, RFC 9980's multiKeyCombine), AES-OCB and the PKCS#11 token model are this repository's own code, held to the rows under 1.5.2. | There is no CMVP certificate for any of these libraries. |
| 1.5.2 | An artefact confirming the implementation: test vectors, known-answer tests, an interoperability report or a lab result | Known answers reproduced: RFC 9881 Appendix C (rows 4.4f.2, 4.4f.3, 4.4f.4), RFC 10073's examples (4.4f.9), RFC 8448 Section 3 (4.4g.1), RFC 9935's and RFC 9936's examples (4.4h.8, 4.4h.9), the test vectors of the Merkle Tree Certificates and trust anchor ID drafts (4.4h.20, 4.4h.21), RFC 9964's examples (4.4h.35), RFC 9580 Appendix A.10 (4.4i.1), RFC 9980 Appendix A (4.4i.2). Every case of the Project Wycheproof files that apply (4.4f.13, 4.4f.14, 4.4f.15, 4.4g.10, 4.4h.29), and x509-limbo's path testcases (4.4h.30). Interoperability: under 2.3.3. | No CAVP or ACVTS result. |
| 2.3.1 | The standards the implementation follows, by document and edition | [`references.md`](references.md), and each row names its RFC or draft with the section it checks. ML-KEM and ML-DSA are FIPS 203 and FIPS 204 (August 2024). The Merkle Tree Certificates and trust anchor ID work follows Internet-Drafts, named by revision. | A row is the check's own statement of what it holds the code to, not a claim of conformance. |
| 2.3.2 | Proof of standards conformance: a CMVP listing, conformance test results, or an interoperability test report | The CI results of the rows under 1.5.2 and 2.3.3, which run on every pull request. | No CMVP listing. |
| 2.3.3 | Interoperability with another implementation: which one, which version, which protocol | TLS 1.3 over RFC 10024's hybrids, the same handshake secrets: OpenSSL 3.5 (4.4g.9), Go's crypto/tls (4.4g.11) and Botan 3.14.1 (4.4g.14, with an ECDSA certificate: its TLS does not sign with ML-DSA). X.509 hierarchies and CRLs: OpenSSL 3.5 (4.4h.4), Bouncy Castle 1.87 (4.4h.6), pkilint 0.13.5 (4.4h.15), cfssl 1.7.2 (4.4h.16), the LAMPS working group's reference code for composite ML-DSA (4.4h.31), Go's crypto/x509 (4.4h.33), pyca/cryptography 50.0.2, both ways (4.4h.49). CMP and CMS with ML-KEM: Bouncy Castle 1.87 (4.4h.13, 4.4h.17), OpenSSL 3.5 (4.4h.14), OpenSSL 4.1.1's cms (4.4h.32) and cmp client (4.4h.34). Merkle Tree Certificates: Bouncy Castle 1.87 (4.4h.27) and the PLANTS working group's demo (4.4h.28). ACME: Pebble 2.10.3 (4.4h.39) and lego 5.8.2 (4.4h.40); its JOSE with ML-DSA also panva/jose 6.2.19 on the runtime's WebCrypto (4.4h.48). PKCS#11 3.2: Kryoptic 1.5.5 (4.4h.42, 4.4h.45) and SoftHSMv2's main (4.4h.50), each a software token for /ca's steps alone, which does not back a key up. OpenPGP with RFC 9980's composites: Bouncy Castle 1.87's bcpg, rPGP 0.21.1 and go-crypto 1.5.2, each both ways (4.4i.6, 4.4i.9, 4.4i.10). ML-DSA and ML-KEM themselves: the browser's own Web Cryptography API, in Chrome 157 (4.4f.16, 4.4g.12); ML-KEM and ML-DSA also mlkem-native and mldsa-native 2.1.0, in C (4.4g.13, 4.4f.17). | Each of these is independent of the pages' noble libraries, as the model's guidance asks of a pair; Kryoptic and SoftHSMv2 are built on OpenSSL 4.1.1 here, so neither is independent of OpenSSL; pyca/cryptography's ML-DSA is the OpenSSL 4.0.3 its wheel carries, so on signatures it is not independent of OpenSSL either, though its path validation is its own. |

The other questions of the model are not mapped here.
