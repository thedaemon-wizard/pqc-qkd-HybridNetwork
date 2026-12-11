# Changelog

All notable changes to this repository, one section per release. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and release
numbers follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html);
while the major version is 0, any release may change configuration or
interfaces. Each release is a git tag, `v` plus the number.

This file is the summary. The build-by-build record, with how each change was
verified at the time, is [`docs/phases.md`](docs/phases.md).

## [Unreleased]

### Added

- `docs/faq.md`: short answers to the questions people ask about the project, its cryptography, key rotation, timelines, testing and reuse, each linking to the document that says it in full and adding nothing beyond it; linked from the README's documentation table.
- `docs/breaking-our-own-lab.md`: one page on what breaking the lab's own PKI, OpenPGP and DNSSEC output, and running Project Wycheproof, x509-limbo and other implementations through it, found; every number is taken from a row of the checklist, and nothing in it is aimed at another system.
- `/qkd-protocols`: an MDI relay that fakes announcements, the page's own model and labelled so in its banner (`docs/keyrate.md` section 9.6; checklist rows 4.4e.8 to 4.4e.10). With probability p_f per pair of pulses the relay announces a result that did not happen; each fake is background with a 50 % error, so Y11, e11, Q_rect and E_rect take it in and the rate can only fall, by at least f times p_f, which the reference proves in a comment and the page says in plain words. `tools/protocol_rates.py` takes p_f as an optional argument (0 leaves every golden value as it was, to the bit), and the golden file gains p_f cases, curves, reaches (232.1 km falls to 155.6, 109.1, 60.5 and 12.0 km over the page's choices 1e-7 to 1e-4) and the p_f that ends the key at six lengths, from 1.783e-4 at 0 km to 6.163e-10 at 225 km, by bisection to a relative 1e-6; `protocolRates.ts` takes the same argument. A note "Where monitoring belongs" says, each line with its sources, that at the relay the protocol's own estimates do the work (ETSI White Paper No. 27, 2018), that the senders need guarding against light sent in (Huang et al. 2019, arXiv:1902.09792; Lucamarini et al. 2015, arXiv:1506.01989; Zhang et al. 2021, arXiv:2012.08702), and that denial of service and the classical channel's authentication are not a monitor's to fix (ETSI White Paper No. 27).
- XiPKI 6.7.1, an open-source CA, from its release tarball (SHA-256 pinned), in the CI job `enterprise-pki`: its CA engine makes seven hierarchies of `/ca`'s shape (ML-DSA, and RFC 10073's composites, 15 of 18), CRLs with a cRLNumber, 18 end entities and two ML-KEM-768 ones, and `/ca`'s checks and Bouncy Castle 1.87 read them (`tools/enterprise-pki/xipki/`, `src/lib/pki/xipkiInterop.test.ts`, checklist row 4.4h.88). Its shipped tls profile gives an ML-KEM key dataEncipherment too, which `/ca` refuses (RFC 9935 section 5).
- CI sends each TLS 1.3 server it runs (OpenSSL 3.5, Go 1.27, Botan 3.14.1 and its master, Erlang/OTP 29, GnuTLS 3.8.14, NSS 3.134, rustls 0.23.48 and s2n-tls 1.7.15) a ClientHello whose x25519 share is the X25519 part of its X25519MLKEM768 share, and one that offers x25519 twice, and prints what each did: all nine take the hybrid from the reused one, its key log agreeing, and Botan, Erlang and rustls abort the duplicate with illegal_parameter (`src/lib/tls/keyShareReuse.test.ts`, `tools/tls/key_share_reuse.sh`, checklist row 4.4g.24). rustls's server is a second binary of `tools/rustls-hello`.
- s2n-tls 1.7.15 (`submodules/s2n-tls`, Apache-2.0) linked to AWS-LC 5.15.0, fetched by its commit id, both built only by the CI job `tls-demo` (`tools/s2n-tls/build.sh`): `/tls`'s group choice gains its two clients (CloudFront-TLS-1-2-2019-no-sha1, which reuses the hybrid's X25519 key, and default_pq), checked against s2nc's own ClientHellos (row 4.4g.25), and the page's TLS code completes handshakes authenticated with ML-DSA-65 with s2nd over each hybrid (row 4.4g.26).
- `/tls` can offer a second x25519 key share beside a hybrid's, from a key of its own or, beside X25519MLKEM768, reusing the hybrid's X25519 key as rustls's aws-lc-rs client does, and its server can check that the key shares are independent and stop a reused one with illegal_parameter (RFC 9846 section 4.3.8); `HandshakeOptions` in `src/lib/tls/handshake.ts`, checklist row 4.4g.23.
- `/tls`'s group choice says, for rustls 0.23.48's aws-lc-rs client, that its x25519 key share reuses the X25519 key of its X25519MLKEM768 share, which RFC 9954 allows within one ClientHello while RFC 9846 section 4.3.8 still says each key share MUST be generated independently and lets a server check and abort; CI's rustls ClientHello pins the reuse, with a control that changes one byte of the share (checklist row 4.4g.22).
- lego 5.9.0 → 5.10.0 (`submodules/lego`, 2026-12-10; commands to unregister an account and to validate, a stateless http-01 provider and fixes to the CLI and its resolver, none of which the CI uses): the four runs against `/ca`'s ACME server model, with ML-DSA-44, -65, -87 and ES256 account keys, the key rollover and the revocation, pass as before (rows 4.4h.40 and 4.4h.77).
- lego 5.8.2 → 5.9.0 (`submodules/lego`, 2026-12-04; DNS providers and an EC384 default key type for its CLI, which the CI never uses, passing `--key-type` each time): the four runs against `/ca`'s ACME server model pass as before (rows 4.4h.40 and 4.4h.77).
- go-jose v4.1.9 (Apache-2.0), the Go JOSE library of Let's Encrypt's Boulder, which added ML-DSA (RFC 9964) in v4.1.8 through Go 1.27's crypto/mldsa, joins panva/jose as a second JOSE implementation of `/ca`'s ACME account keys and JWS (`tools/go-jose`, CI job `enterprise-pki`, row 4.4h.89): each reads the other's AKP keys and JWS, both refuse a changed signature byte and a header naming another algorithm, and go-jose verifies RFC 9964 Appendix A.1's examples and makes their public keys from their seeds (20 tests).
- panva/jose 6.2.19 → 6.3.0 (npm dev dependency, 2026-12-05): its new importRawSeed and importRawPublic are held to RFC 9964 Appendix A.1, each example's seed making the example's key and its raw public key verifying the example's JWS; the CI step now counts 20 tests (row 4.4h.48).
- eggsampler/acme v3.9.0, whose release added ML-DSA account keys, joins the page's client and lego as a third ACME client of `/ca`'s server model (`tools/eggsampler-acme`, `src/lib/pki/acmeEggsampler.test.ts`, checklist row 4.4h.87): with ML-DSA-44, -65, -87 and ES256 account keys it gets ML-DSA certificates, every check of the server's passing, then changes its account key and revokes, a second revocation refused with alreadyRevoked. `/interop` lists it.
- CI lints what `/ca` makes with zlint 3.7.4-rc1 (`submodules/zlint`, the first zlint with RFC 9881's ML-DSA lints), its RFC 5280 and RFC 9881 lints, built with Go 1.27 in the job `enterprise-pki` (`tools/enterprise-pki/zlint_agrees.py`, checklist row 4.4h.86): 148 certificates and 31 CRLs report nothing but the composite roots it cannot take as self-signed (zmap/zlint#1132) and the two broken certificates it names as `/ca` does, and RFC 9881's three lints apply and pass on every ML-DSA key and signature. Built by a Go whose FIPS 140-3 module has no ML-DSA, zlint reads no ML-DSA certificate, and the build step refuses such a binary. `/interop` lists it.
- `/pki`'s CMS checks take more than one composite signer (`src/lib/pki/cmsSigned.ts`, checklist row 4.4f.24): a detached signature, its content checked beside it (RFC 5652 section 5.2); several SignerInfos, each checked and reported on its own as verified, failing, or unsupported where the page cannot check it (an algorithm it does not take, no certificate for it, no content for a detached one), the SignedData verifying only if every SignerInfo does; ML-DSA alone as RFC 9882 has it, SLH-DSA as RFC 9814 has it (`src/lib/pki/slhDsa.ts`, the twelve sets of @noble/post-quantum) and ECDSA on the curve of the signer's certificate (RFC 5753); RFC 5752's multiple-signatures attribute, each value checked against the signer's other SignerInfos, so that one stripped or altered fails the rest (`src/lib/pki/multipleSignatures.ts`); and RFC 3161 time-stamp tokens in id-aa-timeStampToken, their TSTInfo read, their messageImprint the hash of the SignerInfo's signature value, their signature checked with the TSA's certificate, which must carry id-kp-timeStamping alone in a critical extKeyUsage (`src/lib/pki/tsp.ts`). The section signs with other signers beside the end entity, each with a key and a certificate the root issues in the tab (`src/lib/pki/cmsLab.ts`), detached, bound or time-stamped by a TSA made there, with five more ways of breaking it, and checks a SignedData file with its content and certificates.
- `/pki` signs a message as a CMS SignedData with a composite end entity's key, as RFC 10082 profiles Composite ML-DSA in the CMS, and checks it against the certificate, check by check, with seven ways of breaking it (`src/lib/pki/cmsSigned.ts`, `src/components/CmsSignedPanel.tsx`). The same code verifies RFC 10082's own example (Appendix B) with RFC 10073's certificate for it and signs and verifies with each of the 18 composites' example keys (row 4.4f.21). In CI, Bouncy Castle 1.87 agrees with the page on 93 SignedData, an algorithm substituted in CMSAlgorithmProtection (RFC 6211) refused by both, and signs with all 18 composites, and the page checks Bouncy Castle's, in DER; Bouncy Castle's default BER encoding, which the page refuses, is a known difference the test pins (row 4.4f.22). `/interop` lists the comparison with the other Bouncy Castle ones.
- CI runs, beside the IPsec lane and in its image, a PPK-less pair shaped after ANSSI-PA-120 where strongSwan 6.1.0 can be (`tools/ipsec-pa120/`): every IKE and Child SA rekey carries the hybrid exchange, group 28 with ML-KEM-1024 is accepted, and a responder without ML-KEM leaves no IKE SA. With the same lifetimes at both ends nearly every rekey collided, so the pair lets only the initiator rekey within its run (row 2.18). A comparison, not a claim of conformance.
- `/interop`, the Interop Matrix: the 64 comparisons CI makes between the labs' code and 43 other implementations, at their pinned versions, with which side reads which, what is checked, the known differences and the upstream reports the repository names, filterable by lab and direction. The data is `src/lib/interop/interopMatrix.json`; `tests/test_interop_matrix_matches_the_repo.py` holds every row to its checklist rows, CI job and steps, commits and references (checklist rows 7.30, 4.4k.1 and 4.4k.2). The checklist rows of eight known differences now name their upstream reports.
- `/tls`'s group choice models OpenSSL 3.5's group tuples as its manual documents them (the server's first tuple the client supports; in it, a key share the client sent, else a HelloRetryRequest), checked against the seven examples the manual works, and offers NCSC's OpenSSL server list from "Using TLS to protect data" as a server, read by `parseOpenSslGroupList`. The model names MLKEM768 and MLKEM1024 (draft-ietf-tls-mlkem) for that list; the handshake does not run them (checklist row 4.4g.21).
- `/ca`'s Merkle Tree certificates section sets the run beside Chrome's Quantum-resistant Root Program Policy v1.0.0 (2026-12-04, section 2.4.3), row by row: the cosigner key and its exact AlgorithmIdentifier bytes, the cosigner certificate's key usage, the Subscriber key, HashML-DSA, keyUsage, extKeyUsage, certificatePolicies and the SCT List, each "meets" or "differs" with how, and no claim of conformance (`src/lib/pki/mtcCqrp.ts`, checklist row 4.4h.85).
- `docs/threat-model.md` sets the IPsec lane beside ANSSI-PA-120 (2026-11-17), ANSSI's guide to post-quantum IPsec for Diffusion Restreinte data: its rule 25 forbids a pre-shared key for the confidentiality of IKEv2 exchanges, so the lane, built on an RFC 8784 PPK, is not a DR configuration in ANSSI's sense. A table reads rules 20 to 35 against the lane's configuration, without a claim of conformance; `docs/references.md` lists the guide.
- `/ca` refuses a composite key whose ECDSA part has a private scalar below 256, in requests and certificates alike: the check a CA/B Forum draft (cabforum/servercert#683, an open pull request) would have CAs make from 2027-03-15, after eight subordinate CA keys whose scalars each fit in a byte were compromised; the page calls it a draft's. A CA tier pairing ML-DSA with ECDSA P-256 carries a note that Chrome intends to stop trusting CA keys using ECDSA P-256 as of 2027-03-15 (checklist row 4.4h.84).
- `/ca`'s landmarks follow C2SP's mtc-tlog v0.2.0 (the tag of 2026-12-04 that Chrome's quantum-resistant root program policy v1.0.0 cites), the same format as MTC -08 section 6.4.3's: its example document is read and written back byte for byte (`src/lib/pki/vectors/c2spMtcTlogV020.ts`, CC BY 4.0; checklist row 4.4h.23), and the page and documents name that version.
- Bouncy Castle 1.87 and `/ca`'s OCSP check each other both ways in the CI job `enterprise-pki` (`tools/enterprise-pki/OcspAgrees.java`, checklist row 4.4h.82), on an ML-DSA hierarchy and on the page's default one, whose issuing CA signs with the composite id-MLDSA65-ECDSA-P384-SHA512, which OpenSSL 4.1.1 does not have: a byte changed in either part of the composite signature is refused. `/ca`'s CBOM includes the OCSP exchange, the delegated responder's certificate with its extendedKeyUsage and id-pkix-ocsp-nocheck (row 4.4h.83).
- `/ca` asks the issuing CA's OCSP responder about the end entity (RFC 6960), in RFC 9919's profile (one certificate, a SHA-256 CertID, ResponderID byKey, nextUpdate required) with RFC 9654's nonce (32 octets; 0 or over 128 refused with malformedRequest): the answer, signed by the CA itself with its own key (by default the composite ML-DSA of RFC 10073, or ML-DSA alone) or by an ML-DSA-65 delegated responder it certified with id-kp-OCSPSigning and id-pkix-ocsp-nocheck, carries the status the CRL gives, and the client holds it to RFC 6960 section 3.2 and its rule for authorized responders (under section 4.2.2). Seven ways of breaking it are each caught by the check that names it (checklist rows 4.4h.79 and 4.4h.81). In CI, OpenSSL 4.1.1's ocsp and the page's OCSP check each other both ways on an ML-DSA hierarchy, OpenSSL answering as the CA's delegate; where its defaults differ from RFC 9919 and RFC 9654 (byName, no nextUpdate, a nonce of 0 or 129 octets answered, a SHA-1 CertID and a 16-octet nonce in its own requests) is pinned (row 4.4h.80).
- `/ca`'s ACME client rolls its account over to a new key (RFC 8555 section 7.3.5) and revokes the certificate (section 7.6), with the account key or the certificate's own ML-DSA key, and the model of the ACME server checks both, answers `onlyReturnExisting` (section 7.3.1), and lists what it revoked on the issuing CA's CRL (checklist rows 4.4h.75 to 4.4h.78). Six further breakages, after the certificate, are each refused with their problem. In CI, Pebble 2.10.3 rolls the client's account over and revokes its certificates, by the account and by the certificate's key, and lego 5.8.2 (`lego accounts keyrollover`, `lego certificates revoke`) does both at the server model. Pebble answers a key change to a key another account holds with 200 and keeps the old key, where section 7.3.5 says the server SHOULD answer 409: pinned as a finding. The CBOM marks a revoked certificate with CycloneDX 1.7's `certificateState`.
- `/ca` shows its issuance log's checkpoint as a C2SP signed note, the form c2sp.org/mtc-tlog asks an issuance log to serve (checklist rows 4.4h.73 and 4.4h.74): the checkpoint text of c2sp.org/tlog-checkpoint, the CA's and both witnesses' ML-DSA-44 checkpoint cosignatures (signature type 0x06, c2sp.org/tlog-cosignature: the timestamp and a signature over the same CosignedSubtree MTC's cosigners sign), their verifier keys, and the verdict of a reader with golang.org/x/mod/sumdb/note's rules, with eight buttons that break the note. CI's `enterprise-pki` builds `tools/c2sp-note` against golang.org/x/mod at dd05bf97a6a5 and filippo.io/torchwood v0.10.0: both give each note the page's verdict but for one named difference (a signature line in non-canonical base64, which the page refuses as c2sp.org/signed-note asks and x/mod reads), torchwood verifies the subtree cosignatures the site's standalone certificates carry, and the page verifies a note each of them signs.
- The liboqs notes record GHSA-454p-339c-wp9p (2026-11-25, high): CROSS verification does not check the signature's length. CROSS is compiled but not on `pqc-validator`'s allow-list, and no endpoint takes a signature from the caller; `tests/test_validator_takes_no_signature_from_a_caller.py` checks the routes, request fields and allow-list that reading, and the one for GHSA-4v62-6gqr-8xw7, rest on (checklist row 1.32).
- `/physics`'s TNO copy now covers the shipped configuration's decoys: a second copy, `v4b`, for 0.1 and a vacuum decoy (0), judged once like the first (within 0.048 % of TNO for 95 % of the test points with a rate of 1e-6 or more, the no-key call right at 99.90 %, 8 µs a point in Chrome), and the panel uses the copy made for the decoys it is set to. The reader can re-run a copy's judged test set in the browser, in a Web Worker, beside the judged figures. `tools/tno-spline` is now a configurable build-and-judge tool (`configs/v3b.json` remakes the first copy byte for byte; candidates up to 6 MB and a no-key network trained on the GPU). The second copy starts at 1.01 dark counts a second: at exactly 1, TNO's linear program, solved at SciPy's default tolerance, is infeasible with a vacuum decoy (reported as TNO-Quantum/communication.qkd_key_rate#10). Checklist rows 1.31, 4.4d.6 to 4.4d.9.
- `/ca` models Landmark Distribution Points for Merkle Tree certificates (`draft-ietf-plants-mtc-ldp-00`, 27 November 2026; checklist rows 4.4h.71 and 4.4h.72): a relying party that trusts no landmark subtree verifies the site's landmark-relative certificate by asking the LDP its ldpBaseURIs extension names for the active landmarks, a cosigned checkpoint and consistency proofs, in the draft's nine steps, then verifies the next one from its cache. The LDP is a function of the page (nothing is fetched), and twelve buttons break the exchange, including the draft's open points from its issue tracker: an unsigned landmark list (issue 4), one timestamp for every cosignature (issue 5), URIs followed before authentication (issues 6 and 7). `lib/pki/mtcLdp.ts`, `lib/pki/mtcLdpScenario.ts`, `components/LdpSection.tsx`; drafts.ts names the revision and its expiry, held by rows 7.28 and 7.29.
- `/physics` shows TNO's asymptotic decoy-state rate beside its closed form, computed in the browser from a copy of `tno-qkd-key-rate` v2.0.5 the reader loads (2.6 MB, checked by SHA-256): a cubic spline of TNO's rate and a small network for where there is no key, within 0.084 % of TNO for 95 % of the test points with a rate of 1e-6 or more and right about whether there is a key at 99.68 % of all 5,000, 8 µs a point in Chrome. It answers only at decoys 0.1 and 0.01 and inside the box it was made for, and computes nothing elsewhere (checklist rows 1.31, 4.4d.6 and 4.4d.7; `tools/tno-spline`, `src/lib/sim/tnoSpline.ts`, `src/components/TnoCopyPanel.tsx`).
- The code of Let's Encrypt's Merkle Tree certificate CA checks `/ca`'s Merkle Tree certificates in the CI job `enterprise-pki` (checklist row 4.4h.70): `tools/boulder-mtc` calls Boulder's `trees/mtx509.VerifyStandalone` (release v0.20261201.0, MPL-2.0, CI only) on each, and it verifies the 13 standalone certificates `/ca` accepts and refuses the 14 `/ca` refuses, the two broken ones Bouncy Castle accepts among them. The one named difference: it verifies standalone certificates only, so it refuses the 7 landmark-relative certificates `/ca` accepts by a trusted landmark subtree. Two relabelled certificates make it fail.
- CI checks `/tls`'s group choice against rustls itself: rustls 0.23.48 writes a ClientHello with each crypto provider's default groups (`tools/rustls-hello`, CI only), and the page's own ClientHello reader finds the supported_groups and key shares `src/lib/tls/groupChoice.ts` gives its two rustls clients, with the share lengths RFC 10024 and RFC 8446 give; swapping the two providers makes both comparisons fail (checklist row 4.4g.20, job `tls-demo`). The group choice and the `/tls` footnote say so.
- BoringSSL's own verifier checks `/ca`'s Merkle Tree certificates in the CI job `enterprise-pki` (checklist row 4.4h.69), the other way round from row 4.4h.68: `tools/boringssl-mtc/verify_mtc.c`, linked against BoringSSL's crypto library built at the same commit (`tools/boringssl-mtc/build.sh`, only its `crypto` target, fetched by that commit and never committed, cached by the runner's system, the commit and the two files), verifies each certificate with `X509_verify_cert` as BoringSSL's X509VerifyMTCTest does, and `tools/boringssl-mtc/verify_agrees.py` compares each verdict with `/ca`'s relying party's: 13 verified, 14 refused where `/ca` refuses them, and one named difference for 7 landmark-relative certificates, which `/ca` accepts by a trusted landmark subtree and BoringSSL refuses, since its X509 API has no trusted subtrees. BoringSSL refuses the two certificates Bouncy Castle 1.87 accepts (row 4.4h.27), each refusal with a reason that fits the step at which `/ca` stops. The checker refuses two mislabelled certificates, and `tests/test_boringssl_mtc_verify_agrees.py` holds the comparison with a stand-in verifier.
- `/tls` shows which group a TLS 1.3 server takes from a ClientHello and whether it has to send a HelloRetryRequest (checklist row 4.4g.19; `src/lib/tls/groupChoice.ts`, `src/components/GroupChoicePanel.tsx`), by RFC 9846's rules: no group in common aborts with `handshake_failure`, a group without a share costs a retry, and the client refuses a retry for a group it already sent a share for or did not list. The clients are rustls 0.23.48's two default lists as its source gives them (2026-12-03: X25519MLKEM768, then P-384 ahead of X25519 and P-256), and one with an empty key_share; the three server policies are readings of RFC 9846 section 4.3.8, not products. Firefox, whose new key shares Mozilla's post of 2026-12-03 does not list, is not modelled.

### Changed

- `/pki`'s CMS section signs with an ML-DSA end entity too, as RFC 9882 has ML-DSA alone in the CMS (SHA-512, signed attributes with CMSAlgorithmProtection, the empty context), where it offered nothing; its verdict is now per SignerInfo, and a SignerInfo the page cannot check (RFC 10082's example given another tcId's certificate, or one the end entity signed given the root's) is unsupported, no longer failing. The all-tabs gate sets `/pki`'s end entity to a composite as well (`ENABLE_WITH` in `scripts/spa_tabs_smoke.py`, rows 4.3.9 and 4.4f.8), so that the CMS section's three composite-only breaks are pressed.
- arnika is pinned to `6210bd8`, its release tag v2.0.0 (2026-12-07), where it was `0bb8401`, `main` after #51 and #54 to #57. v2.0.0 carries upstream PR #60 (merged on 2026-12-01 as `cd11bea`), which makes the PRIMARY a fixed role chosen by the configuration instead of an election per interval: alice, alice-ipsec and alice's instance on the charlie leg are given `SERVER_ADDRESS` and are the PRIMARY; bob, bob-ipsec and charlie are given `LISTEN_ADDRESS` and are the BACKUP; `ARNIKA_ID` is gone from the compose and example env files, and `tests/test_arnika_peers_have_fixed_roles.py` replaces the parity test. #60 also changes the HMAC direction labels and the ACK payload, so both nodes of a pair move together, and the ACK names the PQC-HPKE round the BACKUP derived its key from, which the PRIMARY then uses. The WireGuard entrypoint waits for the interval boundary on a PRIMARY only and starts a BACKUP at once, because the PRIMARY now initiates every PQC-HPKE round, in the round timeout before the round's boundary. After #60, v2.0.0 asks for Go 1.27.4 or later, so the arnika stage of both node images moves from `golang:1.26-bookworm` to `golang:1.27-bookworm` (Go 1.27.5 on 2026-12-11) and the CI job `go` to Go 1.27; its optional FIPS 140-3 build is not used here (`GOFIPS140` stays off, Go's default), and its key_id exchange, roles and log messages are those of #60's merge. The line citations into arnika (`main.go`'s numbers from line 193 on are one higher than at #60's merge, and `config/config.go`'s from line 5 on higher by 1, 2 or 15), the notices, the statements of the pin and `scripts/ppk_race_report.py`'s notes follow the new pin. The report's parser already reads the `role=` every record now carries in place of `arnika_id=`, and also a record that follows a charon thread prefix on its line, as the IPsec nodes write some; tests now hold both. The CI job `ipsec`'s grep for authentication failures in context also matches `KMS request failed` (one line per KMS retry), and `tests/test_ppk_race_report.py` holds that grep to its three vocabularies and the pinned arnika's strings. Run locally on 2026-12-11 for 32 minutes, both lanes started cold from images built from this branch: the WireGuard pair sent, received and installed 65 key_ids, agreed 65 PQC-HPKE rounds (alice `as=initiator`, bob `as=responder`) and configured 65 PSKs on each end, and its `wg0` and `wg1` handshakes stayed current; the IPsec pair held one IKE_SA per node, `AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_256/KE1_ML_KEM_768/PPK`, through 65 key-driven PPK rotations on each node with 65 `using PPK for PPK_ID` and no `AUTH_FAILED` or `MAC mismatched`, and `scripts/ppk_race_report.py` counted the 65 rotations, no failure and no interval-number mismatch over 66 paired ticks, 15 of alice-ipsec's 66 rotation lines among them behind a charon thread prefix. The only ERROR lines were the start's: each BACKUP's first, partial interval without a key_id, and alice-ipsec's first rotation before any PQC-HPKE round had completed, each followed by one invalidation write; none after the first minute (checklist row 3.2b).
- jdnssec-tools 0.22.1 → 0.22.2 (its release jar, released 2026-12-07; the CI job `dnssec` only, in the image `tools/dnssec/Dockerfile` builds for it), which fixes the NullPointerException its verifyzone stopped with on the zone whose apex NSEC `/dnssec` leaves out (dblacka/jdnssec-tools#25, reported from this repository). 0.22.2 says "Missing NSEC for lab.example." and does not verify that zone, which is `/dnssec`'s refusal, so its four runs (one per algorithm) are held to the page's result instead of pinned as a known difference: 189 results as `/dnssec`'s and 42 known differences, where 0.22.1 gave 185 and 46 (checklist row 4.4j.6). Its bundled Bouncy Castle 1.86, dnsjava 3.7.1, Commons CLI 1.11.0 and SLF4J 1.7.36 are unchanged.
- `docs/roadmap.md` section C: the testbed no longer plans the QLSTM intrusion detector for its BB84 link. The section now says why, each claim with its source: a detector trained on a generator learns the generator (QF-LOG, arXiv:2610.25203: macro F1 0.82 falls to 0.56 on shifted operating parameters without retraining); a monitor is only as good as its reference (Q-TRACE, arXiv:2611.28945: a reference from other operating conditions made every monitor flag honest links, on BB84 run on superconducting qubits, not fibre); on network-intrusion data tuned classical models match or beat the quantum ones, with narrow exceptions (arXiv:2608.18155, arXiv:2611.32314, arXiv:2611.12219); and the one quantum processor among them saw a 100-sample subset of the test set (arXiv:2609.32911). The sibling public project the section links to already holds a synthetic eight-class QKD-attack detector, and a study of false alarms on honest operation belongs there. The Al-kuwari et al. figures stay, for the record, beside their own random forest's; C leaves the implementation order, and the compute decision record no longer expects an ML runtime from it.
- strongSwan 6.1.0 → 6.2.0 (`submodules/strongswan`, released 2026-12-07; `.github` CI and the `alice-ipsec` / `bob-ipsec` image only): its release notes fix CVE-2026-132811 to CVE-2026-132821, keep 6.1.0's `ppk_required`-on-initiator fix, and add ML-DSA and RFC 10073 composites, which this lane does not propose. Run locally on 2026-12-08: the lane came up with `AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_256/KE1_ML_KEM_768/PPK` on both ends, 140 PPK writes with one auth failure (0.7 %, the documented rotation race), one IKE_SA per node and 3 of 3 pings through the Child SA; the ANSSI-PA-120 pair was 3 of 3 (checklist rows 2.15 and 2.18).
- `/physics`: the TNO-copy panel says it copies TNO v2.0.5 as it is, where v2.0.5's own linear programs are solved only to tolerances near the gains at low gains, which can move its rate (TNO-Quantum/communication.qkd_key_rate#10; checklist row 4.4d.6).
- `/ca`'s default issuing CA is a composite of ML-DSA-65 with ECDSA P-384 (`id-MLDSA65-ECDSA-P384-SHA512`), where it was ML-DSA-65 with P-256, so that no CA key in the default hierarchy has a P-256 part: Chrome intends to stop trusting CA keys on ECDSA P-256 in the Web PKI from 2027-03-15 (Chrome Security Team, 2026-12-03). Composites are not in the Web PKI; the end entity keeps ML-DSA-44 with P-256, and all 18 composites can still be chosen at every tier.
- The public Caddy gives every certificate it obtains an ECDSA P-384 key (`key_type p384` in the global options of `deploy/Caddyfile`, checklist row 4.8.28), for this site and any site a host imports. Chrome intends to stop trusting CA keys on ECDSA P-256 from 2027-03-15 and strongly encourages operators to move their own server keys off P-256 too (Chrome Security Team, 2026-12-03). The CAs above this site's certificate were already P-384; its own key was P-256, and changes at Caddy's next renewal.
- oqs-provider 0.12.0 → `main` at `976b509` (`submodules/oqs-provider`, 2026-12-08), because 0.12.0 does not compile against liboqs 0.17.0 (which renamed SNOVA's parameter sets and replaced MQOM v2 with v3) and no later release exists. The 0.12.0 release branch changed no provider code, so the pin holds all of 0.12.0's, its four memory-safety fixes among it, and the 26 commits `main` gained after it, among them private key copies cleared before they are freed (open-quantum-safe/oqs-provider#861) and HQC v5.1 with new TLS code points, so `hqc1` in the `make pqc-tls-demo-both` lane no longer negotiates with a 0.12.0 peer. Built on 2026-12-10 against liboqs 0.17.0 on OpenSSL 3.5.10: the provider's 12 tests pass, it lists 75 TLS groups, and the image negotiates all six of `TLS_GROUPS`. The notices list it among the pins not on a tag, until a release builds against liboqs 0.17.0.

### Fixed

- Checklist row 4.4f.21 counted 31 tests in `src/lib/pki/cmsSigned.test.ts`, where there have been 32 since the one for a SignedData with no SignerInfo was added.
- The labs' certificate check now processes extKeyUsage, so a certificate that marks it critical, as RFC 3161 section 2.3 requires of a time-stamping authority and RFC 5280 section 4.2.1 (extended key usage) allows any issuer, is no longer refused as carrying a critical extension the lab cannot process; `/ca`'s OCSP check takes a delegated responder whose id-kp-OCSPSigning is in a critical extKeyUsage (a new test; without the change it fails).
- `/pki`'s check of a certificate file gives an ECDSA issuer's curve to the signature check, as the path check does, so a plain ECDSA P-384 root no longer fails with a message that its key is not ECDSA.
- A CMS SignedData with no SignerInfo and no eContent is no longer described as a detached signature.
- `/pki`'s CMS section cited RFC 10082 section 3.4 for CMSAlgorithmProtection, in the note it shows when the attribute is missing, its comments, its test and checklist row 4.4f.21. The published RFC says it SHOULD be included in section 5, Security Considerations; section 3.4 is about the SignerInfo's fields. The citations now say section 5.
- `/interop`: the s2n-tls row's known difference was a bare string where every other row holds a summary and its upstream report, so the page showed an empty bullet for it. It is now an object like the others, and `interopMatrix.test.ts` holds every known difference to that form.
- `/tls` no longer scrolls sideways at 320 and 375 px: the "Also offer x25519" select, whose longest option set its width, may now shrink to the panel, and that option is shorter.
- Checklist rows 4.4f.12 and 4.4h.46 counted 40 CBOMs where CI now requires 48 (and 4.4h.46's "the other 35" did not add up); two comments in `ci.yml` named fewer labs and Wycheproof files than the steps after them cover.
- CI installs GnuTLS 3.8.14 from Fedora 44's updates, which it reached on 2026-12-06, instead of updates-testing, which dropped it the same day and left the step with nothing to install; dnf is asked again up to three times, since a mirror can lag the push (row 4.4g.16).
- `/ca`'s landmarks counted as expired from their expiry on, so a landmark whose expiry equals its certificates' notAfter (which MTC -09 allows) stopped covering them in their last valid second, and a landmarks document written at that second named no landmark expired before the current time, which mtc-tlog v0.2.0 requires. A landmark is now active through its expiry and expired once its expiry is before now; the relying party's "no landmark it trusts is active" clause follows (checklist rows 4.4h.23 and 4.4h.56).
- `docs/webui-pages.md`: two sentences added to `/ca`'s paragraph (Landmark Distribution Points, then the log's checkpoint as a signed note) had been put inside "the trust anchor IDs draft's section 5.6", splitting it; each now follows the part of the page it describes.
- `/ca`'s OCSP requests wrote the CertID's SHA-256 identifier with NULL parameters, where RFC 5754 section 2, to which RFC 9919 refers, says implementations MUST generate them absent; Bouncy Castle, which compares CertIDs whole, did not take them. They are absent now, and the responder answers a CertID in the request's own encoding (checklist rows 4.4h.79 and 4.4h.82).
- `/ca`'s ACME server model no longer writes reasonCode 0 (unspecified) on the CRL for a revocation that gives it, as RFC 5280 section 5.3.1 says the extension SHOULD then be absent: found when lego 5.8.2 revoked with its default reason (checklist row 4.4h.77).
- `/ca`'s ACME status line counted every check as passing whenever the server refused nothing; it now counts the client's and the server's failing checks, naming the one the client asks to see fail after a key change.
- `/ca`'s Landmark Distribution Point section scrolled the page sideways at 320 px wide, before anything was pressed (the public layout sweep after its deploy, checklist row 4.4h.72): its widest select, about 380 px for its longest option, kept its label from shrinking and widened the page to 408 px. Each label now wraps and may shrink, and each select shrinks to it, as `/ca`'s tier selects do (`ldpSectionShowsEachStep.test.ts` pins it).
- The rPGP note named only the timing advisory on the `ml-dsa` 0.0.4 it pins; two on its verification apply as well, GHSA-5x2r-hc65-25f9 (CVE-2026-24850) and GHSA-h37v-hp6w-2pp8, and `docs/THIRD_PARTY_NOTICES.md` now says what each can and cannot do to the CI-only check (checklist row 4.4i.9).
- `/tls`'s group choice panel scrolled the page sideways by 30 px at 320 px wide (the public layout sweep after its deploy, checklist row 4.4g.19): its retry options are shorter and each select's label may shrink.

### Security

- `webui-backend`, `bb84-kme` and `stack-status` take the OpenSSL packages already in their base image up to trixie-security at build time (`apt-get install --only-upgrade openssl libssl3t64 openssl-provider-legacy`). The official `python:3.12-slim` image was still its 2026-11-24 build with OpenSSL 3.5.9 on 2026-12-10, four days after DSA-6682-1 moved trixie to 3.5.10, so the weekly rebuild had left these three on 3.5.9 while `pqc-validator` and the IPsec nodes, which install their OpenSSL packages from apt, ran 3.5.10.
- liboqs 0.16.0 → 0.17.0 (`submodules/liboqs`, released 2026-12-09), built into `pqc-validator` and the oqs-provider lane of `pqc-tls-demo`. It fixes the four advisories the liboqs notes read against 0.16.0, none of them reached here: GHSA-wh5q-mpc8-67wf and GHSA-xv6c-h66p-6mfq (LMS, which no build here compiles), GHSA-4v62-6gqr-8xw7 (SLH-DSA verification reading a short signature past its end) and GHSA-454p-339c-wp9p (CROSS verification without a length check), the last two compiled but given no signature from a caller. Its release notes list six more security fixes. Classic McEliece is now off by default, so `/api/algorithms` lists 31 KEMs where it listed 41 (none was on the agility matrix), and 293 signatures where it listed 221 (SQIsign, SDitH, QR-UOV and FAEST added, MQOM v3 for v2, round-3 SNOVA, UOV and MAYO, and ML-DSA External-μ); the agility matrix's 13 rows pass with the same sizes, and so do CI's three in-image tests. `liboqs-python` keeps its pin on the 0.16.0 line, since no release of the bindings is built for 0.17.0 yet; with 0.17.0 it passes the image's build-time check and the in-image tests, and warns that the minor versions differ (the notices say how the pair was checked). The checks that keep LMS out of every build, and caller signatures away from the validator, stay (checklist rows 1.29 and 1.32).

- liboqs-python 0.16.0.1 → 0.16.0.2 (`services/pqc-validator/requirements.txt`, released 2026-10-28, still on the 0.16.0 line), which fixes GHSA-w696-4vrr-x6x3: the bindings zero-padded a short public key, ciphertext or secret key to the algorithm's length, so an empty ML-KEM public key encapsulated to the all-zero key and a short ML-DSA public key let anyone forge signatures. `pqc-validator` does not reach it, since its one route that takes a client key (`POST /api/interop/mlkem`) checks the key's length first and every other call uses keys it made itself; the wheel's only code change is `oqs/oqs.py`, whose loading and version-warning code is unchanged.

Tools that only CI runs move to the releases that fix their advisories. None of them is in an image the stack runs or in the page's bundle.

- rPGP 0.21.1 → 0.22.0 (`submodules/rpgp` at its v0.22.0 commit, released 2026-12-07; built only for the checker `tools/rpgp` in the CI job `enterprise-pki`), which fixes seven advisories of 2026-12-07: GHSA-26rx-488v-vr84, GHSA-4xfx-g5j7-c4cg and GHSA-cr9q-g3mm-67hg (high), GHSA-gqv3-xq4q-w7c6 and GHSA-gh7h-8wvp-9px8 (medium), GHSA-238f-627f-qcw9 and GHSA-9v57-3fq5-48cg (low). The last is in `verify_bindings`, which the checker calls after counting each certificate's direct key and binding signatures. The checker builds unchanged; its `Cargo.lock` is taken again from rPGP's own, pruned to the 164 crates it uses, and it still reports 51 checks, none failed, while the lab reads what it makes (checklist row 4.4i.9). rPGP still pins `ml-dsa` 0.0.4 (rpgp/rpgp#916, open).
- Erlang/OTP 29.1.3 → 29.2 (the `erlang:29-slim` image by its new digest, released 2026-12-09: ssl 11.8, public_key 1.21.10, and the image's OpenSSL 3.5.10; run only in the CI job `enterprise-pki`), which fixes eight advisories of 2026-12-09: GHSA-c27v-55x7-wfvf (CVE-2026-129343, critical: the intersection of permitted name constraint subtrees) and GHSA-89j7-9chq-5cc9 (CVE-2026-130425: an X.509 signature algorithm taken from an unchecked label), both in public_key; in ssl, GHSA-2h93-86rm-vw2c (CVE-2026-123639); in erts, GHSA-jg9p-6p65-g6mj (CVE-2026-133565), GHSA-2vvw-vjfq-f59r (CVE-2026-128875) and GHSA-w529-g9cj-9xcv (CVE-2026-125415); in ssh, GHSA-3mmc-xjxm-qx9w (CVE-2026-116963); and in the compiler, GHSA-75q3-ppwc-2ghp (CVE-2026-133560). public_key still says of `/ca`'s eleven ML-DSA hierarchies what is pinned, and ssl's handshakes with the page's TLS code pass as before (checklist rows 4.4g.15, 4.4g.24 and 4.4h.53).
- .NET 11.0.0 → 11.0.1 (the `mcr.microsoft.com/dotnet/sdk:11.0` container by its new digest, SDK 11.0.101, released 2026-12-08; run only in the CI job `enterprise-pki`), whose release fixes 24 CVEs. Those in .NET itself on Linux are CVE-2026-133284 and CVE-2026-133301 (TLS authentication), CVE-2026-133285 (ZIP archives), CVE-2026-128145 (JSON and CBOR), CVE-2026-133286 (COSE) and CVE-2026-136570 (System.Text.Json); the others are in ASP.NET Core or on Windows only. System.Security.Cryptography.Pkcs stays 11.0.0 (no advisory names it), so EnvelopedCms is the same code; the four pinned lines now name .NET 11.0.1 (checklist row 4.4h.51).

## [0.3.0] - 2026-12-05

Two months of work since 0.2.0, merged as pull requests #135 to #255. The research proof of concept gains browser labs that show, step by step and without making a request of their own, how post-quantum certificates, TLS 1.3 handshakes and the parts of an enterprise PKI are built and checked: `/pki` (ML-DSA certificates of RFC 9881 and the composite ML-DSA of RFC 10073), `/tls` (the TLS 1.3 key schedule of RFC 9846 and the hybrid groups of RFC 10024), `/ca` (a hierarchy with requests and CRLs, CMP issuing ML-KEM certificates, ACME, a PKCS#11 3.2 token model and Merkle Tree Certificates), `/pgp` (OpenPGP of RFC 9980) and `/dnssec`. Every lab is labelled a simulation, and each run describes its cryptography as a CycloneDX 1.7 CBOM. CI checks the labs against independent implementations and test suites (OpenSSL, Bouncy Castle, Go, NSS, Botan, Erlang/OTP, GnuTLS, pyca/cryptography, .NET, OpenBao, two PKCS#11 tokens, pkilint, cfssl, Pebble and lego, rPGP and go-crypto, BIND, ldns and other DNSSEC tools, Wycheproof, x509-limbo, the LAMPS and PLANTS working groups' code and BoringSSL's Merkle Tree certificate data); each difference found is named in the checklist row that pins it. The WireGuard lane follows arnika at `0bb8401`, its `main` after the merge of arnika#51, and the public demo enforces a Content-Security-Policy and HSTS. The sections below list each change.

### Changed

- `/ca`'s Merkle Tree Certificates section certifies the hierarchy's end entity (checklist row 4.4h.59): the site's certificates carry the end entity's key, whichever of the 21 algorithms it is, where the section had made an ML-DSA-44 key of its own. A renewal keeps it, a new hierarchy starts the section again with its end entity's key (the reader's choices kept), and the section says which key it is and how many bytes of each size below are its SubjectPublicKeyInfo. `newWorld` in `src/lib/pki/mtcScenario.ts` takes that SubjectPublicKeyInfo (`siteKeyOf` encodes the end entity's); without one, as in CI's fixed worlds, the site gets a fresh ML-DSA-44 key. `/ca`'s CBOM names one public key for the end entity's certificate and its Merkle tree certificate, and leaves out a Merkle tree certificate made for another key.
- `/ca`'s Merkle Tree Certificates section counts the relying party's landmark state as too old, by default, once no landmark it trusts is active or a week after its last update (checklist row 4.4h.56; `idsToRequest` takes a rule with `orNoActiveLandmark`); it was a day after the update. The hour, the day and the week remain as choices, the draft giving no measure.
- react-router-dom 7.18.4 → 7.18.7 (with react-router, and set-cookie-parser 2.7.2 → 2.7.3 under it): 7.18.4 is in the range of GHSA-2rq8-3rm6-2w8f (a denial of service in server-side rendering) and GHSA-qhgm-jj2j-75wj (prototype pollution in the vendored turbo-stream deserializer), both fixed in 7.18.5. The pages render in the browser and use neither server-side rendering nor framework-mode data loading, so neither reached them; `npm audit` now reports none.
- `/ca`'s Merkle Tree Certificates follow draft-ietf-plants-merkle-tree-certs-09 and draft-ietf-tls-trust-anchor-ids-08 (both of 2 December 2026), named once in `services/webui-frontend/src/lib/pki/drafts.ts` and held there by `tests/test_draft_revisions_are_named_once.py` (checklist row 7.28). MTC -09 changes none of the encodings: its Appendix C is line for line -08's (compared on 2026-12-03), so the vectors and the checks by Bouncy Castle 1.87 and the PLANTS demo stand. It adds a PEM label for a TBSCertificateLogEntry (section 5.2.2), which `/ca` now saves for the site's entry (row 4.4h.22), and leaves the landmark publishing format -08 section 6.4.3 defined to C2SP's mtc-tlog, which holds the same rules (the format here is labelled -08's, row 4.4h.23). TAI -08 reserves type 2 of the CertificatePropertyList, -07's trust_anchor_negotiation: `tai.ts` keeps it aside and acts on nothing in it, as section 7 says of an unrecognized type (row 4.4h.21), and the landmark-relative certificate is kept out of the fallback by configuration instead (section 5.4.1, row 4.4h.25); the PLANTS demo, written for TAI -07, still writes that type beside landmark-relative certificates, and the check of its properties now reads them as -08 does (row 4.4h.28). The section 7.3 example's new value and the empty list `AAA=` are the known answers.
- `/ca`'s intermediate issued without cA, one of its ways of breaking the hierarchy, fails two checks, "keyCertSign is asserted only with cA" and "is a CA", since it still asserts keyCertSign (checklist row 4.4h.2).
- `/ca` makes a composite of RFC 10073 at every tier by default, ECDSA ones (`COMPOSITE_DEFAULT` in `src/lib/pki/hierarchy.ts`), once its first hierarchy, ML-DSA alone and made before the page draws, is on screen. The tests hold the default to every check passing and to each way of breaking it failing the one check it names. The design records the order in which independent tools are to check composites. Checklist rows 4.4h.2 and 4.4h.3.

### Added

- BoringSSL's own Merkle Tree certificate test data runs through `/ca`'s relying party in the CI job `frontend` (`src/lib/pki/mtcFromBoringssl.test.ts`, checklist row 4.4h.68): `crypto/x509/test/mtc` of google/boringssl at a fixed commit, fetched file by file by `tools/boringssl-mtc/fetch.sh` and checked against the SHA-256 of each in `tools/boringssl-mtc/files.sha256`, never committed (the demo configurations, which carry test-only private keys, are not fetched). Of its 37 certificate cases, 35 get BoringSSL's verdict and two differ, each with its reason (a CA certificate without key usage, which section 5.5 says MUST be present and BoringSSL checks only if present; an ECDSA-with-SHA1 CA cosigner, which `/ca`, ML-DSA only, refuses). Its two large-tree proof files evaluate as BoringSSL's tests have them, and `/ca`'s CA certificate encoder gives the demo's fields, differing only where section 5.5 leaves a choice.
- The `/tls` and `/ca` footnotes name NSS 3.134's checks (rows 4.4g.18 and 4.4h.67), which CI ran from #250 but the pages did not yet mention: selfserv completes the TLS 1.3 handshake with the page's code under the TLS demo's ML-DSA-44 end entity and its ML-DSA-65 root, and NSS's three verifiers, mozilla::pkix among them, read `/ca`'s ML-DSA hierarchies.
- A pre-release check of Botan's TLS with ML-DSA against the page's TLS code (checklist row 4.4g.17), to be moved to Botan's 3.15.0 tag once that is released: the CI job `enterprise-pki` fetches the commit of Botan's master that merged randombit/botan#4723 (`db695112`, 2026-12-04, ML-DSA in its TLS 1.3) by its id, apart from `submodules/botan`, which stays on 3.14.1 for row 4.4g.14, and builds it as 3.14.1 is built, with ML-DSA added. `tools/tls/botan_keylog_server.cpp`, still linked to 3.14.1 as before, now also takes a certificate and a key, and sends back a line it is sent. Served an ML-DSA-65 certificate the job's OpenSSL 4.1.1 makes, Botan's master reaches the page's handshake traffic secrets for each hybrid of RFC 10024 with the ML-DSA schemes alone offered, and the page's code completes the handshake with it as with Erlang and GnuTLS: its ML-DSA-65 CertificateVerify and Finished verified with the page's functions, a client Finished it accepts, a line sent and echoed under the application traffic keys, and the five secrets it has logged before the client's Finished all the page's. Told another certificate, the check fails at the certificate and nowhere else.
- OpenBao 2.7.3 (MPL-2.0) checks `/ca`'s ML-DSA both ways, in a CI job of its own, `openbao` (checklist rows 4.4h.65 and 4.4h.66), from its own image `ghcr.io/openbao/openbao:2.7.3` pinned by digest and run as `bao server -dev` on the runner's loopback address. `tools/enterprise-pki/openbao_hierarchy.py` has its PKI engine make an ML-DSA hierarchy of `/ca`'s shape, the requests of its two CAs below the root and two CRLs of its issuing CA, which pass every check `/ca` makes (`src/lib/pki/openbaoInterop.test.ts`; `fixtures/openbao-2.7.3/` keeps one set), and an end entity of a role left with OpenBao's default key usage, which writes KeyAgreement and KeyEncipherment into an ML-DSA certificate and so fails RFC 9881 section 5's key usage rule alone, pinned. `src/lib/pki/openbaoTransit.test.ts` has its Transit engine and the page's ML-DSA verify each other's ML-DSA-65 signatures, Transit importing the page's public key alone and its private key, wrapped as Transit asks, in RFC 9881's seed form; the expandedKey and both forms Transit refuses with HTTP 500 and Go 1.27's crypto/x509 messages, pinned.
- NSS 3.134 (MPL-2.0, with NSPR 4.41) in a new CI job, `nss`, built by NSS's legacy make build from the release tarball `nss-3.134-with-nspr-4.41.tar.gz`, which must be the one the release's `SHA256SUMS` names and have the SHA-256 pinned in the job, and cached by that hash; nothing of it goes into an image or the bundle. As a sixth TLS 1.3 server for the page's TLS code (checklist row 4.4g.18): selfserv, TLS 1.3 only with RFC 10024's three hybrids and the ML-DSA schemes, serves the TLS demo's chain (the ML-DSA-44 server certificate and the ML-DSA-65 root, imported with `pk12util` from a PKCS#12 file the demo image's OpenSSL makes), its key log written through `SSLKEYLOGFILE`; the page's code reaches the handshake traffic secrets NSS logs for each hybrid and completes a handshake with it, verifying NSS's mldsa44 CertificateVerify and Finished and opening selfserv's reply. `serverFlight.test.ts` now takes the certificates the server sends, in order (`TLS_SERVER_CERT`), the end entity's set (`TLS_SERVER_SET`, ML-DSA-65 unless set) and selfserv's way of answering a line (`TLS_ECHO=selfserv`). On `/ca`'s eleven ML-DSA hierarchies (row 4.4h.67), `tools/enterprise-pki/nss_x509_agrees.py` asks NSS's three verifiers for the path, the classic one and libpkix by `vfychain` and mozilla::pkix, which verifies ML-DSA from 3.134 on and which no NSS tool runs, by `tools/enterprise-pki/nss_x509_reads.cpp`, linked to it; that program also checks each request as certutil does and the CRL as crlutil does before it imports one, at the hierarchy's time. All three refuse each breakage of the path, the request and CRL checks refuse the broken request, the CRL under another key and the CRL of a CA without cRLSign, and the classic verifier and libpkix refuse the revoked end entity with the CRL stored.
- `/pki` replays its chain as a figure, as `/tls`, `/ca`, `/pgp` and `/dnssec` replay theirs (`src/lib/replay/pkiSteps.ts`, `src/components/replay/ChainSvg.tsx`, checklist rows 4.4f.18 to 4.4f.20): the root's key and self-signed certificate, then the end entity's key and the certificate the root issues it, each certificate field by field in RFC 5280's order, a composite's key and signature in their two parts and M' where a composite signs; then every check the page's tables list, in their order and under their names, each outlining the parts of the chain it reads and filling its tick. A way of breaking the chain is marked in amber where it changed it, and the replay stops at the first check it fails, the one `expectedToFail` names first, in red, naming the others the tables show failing. The figure's text alternative is its name and the step shown; below the shell's breakpoint it is drawn in one column, 340 units wide, so that a 320 px screen draws it without scrolling sideways and no text under 8 px; its pointer glides and its outlines fade by CSS transitions, and with reduced motion asked for nothing in it moves. It is the page's PNG, and `/pki` offers WebM and GIF again.
- NSEC3 in `/dnssec` (RFC 5155; checklist rows 4.4j.8 and 4.4j.9): the zone can deny existence with NSEC3 instead of NSEC, its names hashed with SHA-1 and the iterations, salt and Opt-Out flag the reader sets, at RFC 9276 section 3.1's defaults (0 iterations, no salt, no Opt-Out), with an NSEC3PARAM at the apex (`nsec3Chain` and `withDenial` in `src/lib/dnssec/zone.ts`; base32hex and the hash of section 5 in `wire.ts`). The server the page models answers from the chain its NSEC3PARAM names, and the validator checks the NXDOMAIN's closest encloser proof and wildcard and the no-data answer as RFC 5155 section 8 does, using an NSEC3 only once its RRSIG holds and refusing more than 0 iterations, as RFC 9276 section 3.2 lets a validator (bogus, Extended DNS Error 27); an Opt-Out NSEC3 covering the next closer name leaves the NXDOMAIN insecure (section 9.2), which the page, its figure and its CBOM say. Four more buttons break NSEC3 and sign the zone with it: www.lab.example.'s NSEC3 at a hash one bit off, a gap in the chain where missing.lab.example. hashes, the chain signed with 501 iterations and an NSEC3PARAM whose salt no NSEC3 has, each refused at its step of RFC 5155 section 8. The CBOM of an NSEC3 zone names SHA-1 in its one role, NSEC3's hash of owner names. The export the CI job `dnssec` reads now has 84 zones, 52 with NSEC3: dnspython 2.9.2 takes each through the same steps to the same verdicts and answer sizes, and BIND 9.21.28, ldns 1.9.2 and jdnssec-tools 0.22.1 hold the NSEC3 zones as pinned (only BIND's dnssec-verify refuses the 501 iterations; ldns-verify-zone accepts the NSEC3PARAM no chain matches). And miekg/dns v0.6.153 (`codeberg.org/miekg/dns`, BSD-3-Clause, the library's maintained version 2, whose Go code has algorithm 18) is a fifth implementation in that job: `tools/dnssec/miekg`, pinned by its `go.mod` and `go.sum` and built with Go 1.27, verifies every RRSIG and checks each NSEC and NSEC3 chain of the 84 zones, with no network, to `/dnssec`'s verdict for each and the reason pinned for each break; it, too, is shown to fail on mislabelled zones. The all-tabs gate sets `/dnssec`'s denial to NSEC3 to use the inputs it shows only then (`ENABLE_WITH`), and the CycloneDX CLI step validates 48 CBOMs.
- `/dnssec`, the DNSSEC lab, the twentieth route (`src/pages/DnssecLab.tsx`, `src/lib/dnssec/`, checklist rows 4.4j.1 to 4.4j.7): the zone lab.example. (a name RFC 2606 reserves) signed in the browser with DNSSEC algorithm 8 (RSASHA256, WebCrypto), 13 (ECDSAP256SHA256), 15 (ED25519) or 18 (MLDSA44, pure ML-DSA-44 with an empty context, which IANA registered on 2026-08-10 from draft-westerbaan-dnssec-mldsa, an Internet-Draft), with a KSK over the DNSKEY RRset, a ZSK over the rest and an NSEC chain, and validated from the KSK's DS as RFC 4035 section 5 validates: the DS against the DNSKEY RRset, that key's RRSIG, an A answer, an NXDOMAIN with its two NSEC proofs and a no-data answer, step by step and as a replayed figure. Seven buttons break one thing each (the A RRset's RRSIG changed, expired, not yet valid or naming a key tag no DNSKEY has; the DS's digest, or the DS of a key of another algorithm; the NSEC that proves the NXDOMAIN left out), each refused at the step RFC 4035 names. The page says it is a model, not a resolver: the validator is its own code over the records it made, and it sends no DNS query. It sets the four algorithms' record and answer sizes side by side, computed from the records against the 1232 octets of DNS Flag Day 2020 (ML-DSA-44's are all over), gives the zone file and the DS as text, and saves a CycloneDX 1.7 CBOM (`dnssecCbom`). Its code reproduces RFC 5702 section 6.1, RFC 6605 section 6.1, RFC 8080 section 6.1 as its Verified Erratum 4935 corrects it, and draft-westerbaan-dnssec-mldsa-04 section 6 byte for byte where the algorithm is deterministic (the vector files in `src/lib/dnssec/vectors/`, with the IETF Trust's notice, listed in NOTICE and docs/THIRD_PARTY_NOTICES.md). A new CI job, `dnssec`, has four other implementations read the 32 zones the code makes, with no network: dnspython 2.9.2 (`tools/dnssec/dnspython_agrees.py`, its wheels pinned with their hashes) agrees on every step and every answer's octets, and BIND 9.21.28's dnssec-verify, ldns 1.9.2's ldns-verify-zone and jdnssec-tools 0.22.1's verifyzone (`tools/dnssec/Dockerfile`, run with `--network none`) refuse each break or differ as pinned with their own words; each checker is shown to fail on mislabelled zones. The CycloneDX CLI step validates 44 CBOMs, the four of `/dnssec` with them.
- OpenSSL 4.1.1 as a PKCS#11 consumer of `/ca`'s token, through pkcs11-provider 1.3.0 (Apache-2.0) as a CI-only submodule, `submodules/pkcs11-provider`, built with meson against the job's OpenSSL 4.1.1 (checklist rows 4.4h.62 to 4.4h.64): in `src/lib/pki/pkcs11Provider.test.ts`, `tools/enterprise-pki/pkcs11_token.py` makes Kryoptic's token as `/ca`'s model makes its own and keeps it (`--dir`), and OpenSSL reaches its keys by pkcs11: URIs alone. OpenSSL signs inside the token the issuing CA's request, the end entity's certificate and two CRLs of a hierarchy of `/ca`'s shape, which `/ca`'s checks pass, and refuse once a signature byte is changed; its cms opens the envelope of `/ca`'s CMP exchange with the end entity's ML-KEM key there (ML-KEM-512, -768 and -1024) to the certificate the page's token path recovered, and refuses the two envelopes `/ca` breaks; and `/ca`'s refusals asked through OpenSSL get the text's answers from the token, read from pkcs11-provider's debug log, with what OpenSSL reports pinned beside them (it names one of the four). One difference from the model is pinned: pkcs11-provider asks the token to copy the key into a session object (C_CopyObject) and signs and decapsulates with the copy, which PKCS#11 3.2 section 4.1.3 allows for a key whose CKA_COPYABLE is TRUE, the default. A control step gives OpenSSL a second key of each token: `openssl x509 -req` refuses it against the issuing CA's certificate, and no envelope opens. `Pkcs11ProcessDriver` takes the token's directory, gains `finish()`, and answers a request with the tool's exit once the tool has gone rather than waiting for a line; `cmpWithTokenKey` takes `/ca`'s breakages.
- Bouncy Castle 1.87's two other differences on Merkle Tree certificates, read in its source, are pinned in the CI job `enterprise-pki` (checklist row 4.4h.60; `src/lib/pki/mtcExport.test.ts`, `tools/enterprise-pki/MtcAgrees.java`): its `extractCaIdFromIssuer` takes a CA ID from any ASN.1 string or an OCTET STRING as well as the RELATIVE-OID of TAI -08 section 4.1, so it accepts an issuer naming the CA ID in a UTF8String, which `/ca` refuses at section 7.2 step 6; and its step 3 refuses a serial number of 0, which the draft's step 3 lets through (`/ca`'s relying party stops it at step 4, the range below the CA certificate's minSerial being revoked). Each record fails the step if it goes away, and the checker's summary now ends "3 known differences". The PLANTS demo refuses both, as `/ca` does (row 4.4h.28: 14 refused).
- GnuTLS 3.8.14 as a fifth TLS 1.3 server for the page's TLS code, the only one here whose ML-KEM and ML-DSA are leancrypto's (checklist row 4.4g.16): Fedora's own build, `gnutls-3.8.14-1.fc44` (the library LGPL-2.1-or-later, its tools GPL-3.0-or-later), carries leancrypto 1.6.0 inside libgnutls, takes its ECDH from Nettle and links no OpenSSL library. The CI job `enterprise-pki` installs exactly that build with dnf into the `fedora:44` image pinned by digest (from Fedora 44's updates-testing, enabled for the three gnutls packages alone), and `tools/tls/gnutls_keylog_server.sh` checks the version, the bundled leancrypto and the names its priority string selects before it runs `gnutls-serv` in its echo mode with an ML-DSA-65 certificate the job's OpenSSL 4.1.1 makes for the run, its key log written through `SSLKEYLOGFILE`. `opensslKeylog.test.ts` reaches the handshake traffic secrets it logs for each hybrid, and `serverFlight.test.ts` completes the handshake with it as with Erlang, so the page's code now completes one against post-quantum arithmetic that is not OpenSSL's. The test takes the echo's prefix from `TLS_ECHO_PREFIX` (gnutls-serv adds none) and pins, where `TLS_LOGGED_BEFORE_CLIENT_FINISHED` and `TLS_LOGGED_AT_END` name them, which secrets a server has logged before the client's Finished and by the end: GnuTLS all five, the exporter secret among them, before the client's Finished; Erlang the two handshake traffic secrets, and its application traffic secrets only once it has that Finished, which Erlang's run now pins as well. Told another certificate, the GnuTLS check fails at the certificate and nowhere else, which CI pins.
- `/ca`'s Merkle Tree Certificates section lets the reader choose the cosigners' algorithm, ML-DSA-44 (the default), -65 or -87 (checklist row 4.4h.55): `mlDsaCosigner` in `src/lib/pki/mtcCert.ts` signs with the set it is given, the CA certificate names the set in its key and in the Merkle Tree CA extension's sigAlg, and the relying party holds each cosigner with its set (section 5.3.3), so step 12 no longer asks for 2420-byte signatures. The size table, the CBOM's id-alg-mtcProof and the freshness model's cost of a standalone certificate (`standaloneCost` in `src/lib/pki/trustFreshness.ts`, which had ML-DSA-44's 2,420 bytes written in) follow the choice; changing it begins again with a new CA. The CI cross-checks with Bouncy Castle 1.87 and the PLANTS demo stay on ML-DSA-44.
- The recovery of draft-ietf-tls-trust-anchor-ids-08 section 5.6 in `/ca`'s Merkle Tree Certificates section (checklist row 4.4h.57): `availableTrustAnchors` and `recover` in `src/lib/pki/mtcSelect.ts`. For a ClientHello with trust_anchors the server lists the trust anchor IDs of its candidates in EncryptedExtensions, in its order of preference; after a connection error or an untrusted certificate the relying party asks once more, on a new connection, for the first of them it trusts, not one whose path it rejected for another reason, and otherwise the error goes to the application. The relying party can ask for the CA's newest landmark group without having taken it, or for an empty list, and the server can end the handshake when nothing matches; the section shows the recovery as a step.
- A renewal's overlap in `/ca`'s Merkle Tree Certificates section, section 10.4 of the draft (checklist row 4.4h.58): "Renew the site's certificate" logs a new entry for the same key and issues it standalone at once (`renewSite`); the server keeps the old certificate until it expires (`held`) and chooses landmark-relative before standalone and, of one kind, the newer (`preferenceOrder` in `src/lib/pki/mtcSelect.ts`), with only the newest standalone certificate as the fallback. A table shows the site's certificates and how much of each lifetime has gone, against the 75 % the draft recommends renewing at.
- `DRAFTS_EXPIRE` in `services/webui-frontend/src/lib/pki/drafts.ts`, 5 June 2027, the day both followed revisions expire, and `tests/test_followed_drafts_have_not_expired.py` (checklist row 7.30), which fails from that day until newer revisions are looked for and taken up.
- `/ca` has a relying-party freshness model under its Merkle Tree Certificates section (checklist row 4.4h.54): `src/lib/pki/trustFreshness.ts` and `src/components/TrustFreshnessPanel.tsx`. With the numbers the reader picks (how often relying parties fetch, a share offline for a while, the publishing channel down for a while, fail-open or fail-closed, a maximum age), 10,000 relying parties from a seeded generator give the spread of the time to reflect a change, its tail included (median, 95th and 99th percentiles, the share still stale after a day, a week and two weeks), and a two-week figure of what verifications give meanwhile. A CA distrusted: wrong verdicts under fail-open; under fail-closed, wrong verdicts only until the maximum age and refusals after it. A new landmark: no wrong verdict and no refusal, only the standalone certificate's larger handshake (section 8.2.1). It is a model, not measurements, and says so.
- Erlang/OTP 29's public_key (1.21.9) checks `/ca`'s eleven ML-DSA hierarchies (checklist row 4.4h.53): `tools/enterprise-pki/erlang_x509_agrees.escript`, run in the same pinned `erlang:29-slim` image in the CI job `enterprise-pki`, validates each path with `pkix_path_validation` (validity judged at the hierarchy's minute, as Go's check does, since the function takes no time), checks each signature, request and CRL, and pins what it says: every breakage of the path is refused, the revoked end entity is on its CRL and the stale CRL is not current. Like Go, Bouncy Castle and OpenSSL it passes the end entity that outlives its issuer and the CRL number that does not increase; unlike them it passes the CRL of an issuer without cRLSign, since `pkix_crl_verify` checks the signature alone. A copy with another hierarchy's CAs gives exactly the one disagreement.
- Erlang/OTP 29 (Apache-2.0; OTP 29.1.3, ssl 11.7.9) as a fourth TLS 1.3 server for the page's TLS code, in the official `erlang:29-slim` image pinned by digest in the CI job `enterprise-pki` (checklist row 4.4g.15): `tools/tls/erlang_keylog_server.escript` accepts RFC 10024's three hybrids only, serves an ML-DSA-65 certificate the job's OpenSSL 4.1.1 makes for the run and writes its key log, and `opensslKeylog.test.ts` reaches the handshake traffic secrets it logs for each. The new `src/lib/tls/serverFlight.test.ts` goes past the ServerHello: it opens Erlang's protected flight, verifies its ML-DSA-65 CertificateVerify and its Finished with the page's own functions, sends a Finished Erlang accepts and a line of application data, opens Erlang's echo, and holds the four traffic secrets Erlang logs to the page's key schedule. Told another certificate, it fails at the certificate and nowhere else, which CI pins.
- `/ca` reads and makes KEMRecipientInfos with HKDF with SHA-384 and SHA-512 (RFC 8619) and AES key wrap with padding (RFC 5649), which RFC 9936 section 2.1 lets an implementation support beside the mandatory HKDF with SHA-256 and AES key wrap (checklist row 4.4h.52): what .NET 11 seals now opens, and so does the CNSA 2.0 S/MIME profile's choice (draft-becker-cnsa2-smime-profile-06: ML-KEM-1024, HKDF-SHA384, AES-256 key wrap with padding). What `/ca` sends keeps the mandatory algorithms. The page's AES key wrap with padding gives RFC 5649 section 6's two examples, and OpenSSL 4.1.1's cms opens three envelopes `/ca` makes with these algorithms (row 4.4h.32).
- .NET 11 checks `/ca` (checklist row 4.4h.51): `tools/dotnet-cms`, built and run in the `dotnet/sdk:11.0` container pinned by digest with System.Security.Cryptography.Pkcs 11.0.0 restored in locked mode, opens `/ca`'s ML-KEM envelopes as OpenSSL 4.1.1's cms does (13, 2 and 2 refused), verifies RFC 10073 Appendix E's three ML-DSA samples and 13 of its 18 composites (CompositeMLDsa on Linux has none with Ed25519, Ed448 or brainpool), and seals a message to `/ca`'s three ML-KEM certificates; `src/lib/pki/cmsFromDotnet.test.ts` opens those with `/ca`'s own code. .NET seals with HKDF with SHA-384 and AES-256 key wrap, fixed in its code, and does not read AES key wrap with padding.
- SoftHSMv2 (BSD-2-Clause) as a CI-only submodule, `submodules/softhsmv2`, at its `main` (8791ac1c; its latest release, 2.7.0, has no PKCS#11 3.2 ML-DSA or ML-KEM), and the second software token `/ca`'s model of an issuing CA's key is held to (checklist row 4.4h.50): built with CMake against the job's OpenSSL 4.1.1, `src/lib/pki/pkcs11SoftHsm.test.ts` runs the same ML-DSA and ML-KEM steps as `pkcs11Kryoptic.test.ts`, through a driver the two now share (`src/lib/pki/pkcs11ProcessDriver.ts`): three differences from PKCS#11 3.2's text are pinned (CKR_OBJECT_HANDLE_INVALID for a handle after C_Logout, twice, and CKR_GENERAL_ERROR for a short ciphertext), and `/ca`'s hierarchy and CMP exchange pass every check with its keys inside it. `tests/test_the_hsm_use_case_is_not_claimed.py` now lets four files of the CA-key model name SoftHSM, and no other source; `docs/threat-model.md` section 7 says why it does not implement the HSM backup use case.
- pyca/cryptography 50.0.2 (Apache-2.0 OR BSD-3-Clause), the wheel the LAMPS step already pins with its hash, checks `/ca` both ways (checklist row 4.4h.49): `tools/enterprise-pki/pyca_x509_agrees.py` validates `/ca`'s eleven ML-DSA hierarchies with pyca's X.509 verifier and reads their CRLs with its CRL API (good, beyond-issuer and crl-number valid, the seven other breakages refused for the reason `/ca` names, the end entity's broken request refused), and `tools/enterprise-pki/pyca_hierarchy.py` makes an ML-DSA hierarchy of `/ca`'s shape, its requests and two v2 CRLs that `src/lib/pki/pycaInterop.test.ts` reads with `/ca`'s checks, on the set `fixtures/pyca-50.0.2/` keeps and, in CI, a fresh one. pyca has no composite ML-DSA, so the composite hierarchies stay with Bouncy Castle and the LAMPS reference code.
- panva/jose 6.2.19 (MIT) as an exactly pinned npm dev dependency and a check of `/ca`'s ACME JOSE against it (checklist row 4.4h.48): `src/lib/pki/joseFromPanva.test.ts`, run last in the CI job enterprise-pki on Node 24, whose WebCrypto signs with ML-DSA where Node 22's does not. jose and the page read each other's AKP keys (public and private, the seed as priv), JWS with ACME's protected header and JWK thumbprints for ML-DSA-44, -65 and -87, both refuse a changed signature and a header naming another algorithm, and jose verifies RFC 9964 Appendix A.1. No page imports jose.
- go-crypto 1.5.2 (Proton's Go OpenPGP library, BSD-3-Clause; its post-quantum support is marked experimental) as a CI-only submodule, `submodules/go-crypto`, and a third implementation of RFC 9980 checked against `/pgp` both ways (checklist row 4.4i.10): `tools/go-crypto`, built through a `replace` to the submodule with its dependencies pinned by `go.sum`, reads what the lab writes (52 checks; a wrong session key fails exactly the two session key checks) and makes a key, a message to the page's Bob and a detached text signature, which `src/lib/pgp/pgpFromGoCrypto.test.ts` reads. go-crypto signs the message with SHA2-256, the first hash of its own key's preferences, rather than its configured SHA3-256.
- Botan 3.14.1 (a C++ cryptography library, BSD-2-Clause) as a CI-only submodule, `submodules/botan`, and a third TLS 1.3 server for the page's TLS code (checklist row 4.4g.14): `tools/tls/botan_keylog_server.cpp`, linked to a minimized static Botan with its post-quantum hybrids, accepts RFC 10024's three hybrids only and writes its key log, and `opensslKeylog.test.ts` reaches the handshake traffic secrets it logs for each. Botan's TLS does not sign with ML-DSA (randombit/botan#4723 is open), so it authenticates with an ECDSA P-256 certificate and the test's ClientHello also offers `ecdsa_secp256r1_sha256` (`TLS_ALSO_OFFER_ECDSA=1`). Offered ML-DSA's schemes only, Botan sends its ServerHello and logs the handshake secrets, then ends each connection with "Failed to agree on any signature algorithm"; a CI step pins that, and fails once Botan's TLS gains ML-DSA.
- rPGP 0.21.1 (an OpenPGP implementation in Rust, MIT OR Apache-2.0) as a CI-only submodule, `submodules/rpgp`, and a second implementation of RFC 9980 checked against `/pgp` both ways (checklist row 4.4i.9): `tools/rpgp`, a checker built `--locked` against rPGP's own `Cargo.lock` pruned to its crates, reads the certificates, secret keys, message, detached signature and seven broken files the lab writes for Bouncy Castle (51 checks: the session key Bob's subkey unwraps is the page's, three broken key shares fail AES key wrap, the broken data fails OCB), and makes a key, a message to the page's Bob signed with SHA3-256 and a detached text signature, which `src/lib/pgp/pgpFromRpgp.test.ts` reads. A wrong session key fails exactly its two session key checks. rPGP pins `ml-dsa` 0.0.4 (RUSTSEC-2025-0144, in signing); the checker signs only with a key it makes for the run.
- mldsa-native v2.1.0 (the same project's ML-DSA in C, Apache-2.0 OR ISC OR MIT) as a CI-only submodule, `submodules/mldsa-native`, and a check of the pages' ML-DSA against it (checklist row 4.4f.17): `tools/mldsa-native/build.sh` builds `tools/mldsa-native/harness.c` with its randomized API compiled out, and `src/lib/pki/mldsaNative.test.ts` holds @noble/post-quantum, through `src/lib/pki/mldsaKeys.ts`, and the pages' own FIPS 204 arithmetic to it for ML-DSA-44, -65 and -87: the same keys from the same seed, the same signature from the same message, context and rnd, the same signature over an external mu, each side verifying the other's and refusing a changed signature or context, the same public key from the expanded secret key, and a key whose tr is not H(pk) refused by both. The CI job `enterprise-pki` runs it.
- `tools/pq-client-census`: totals, from a TLS server's own nginx access log, of how many handshakes offered or used a post-quantum group (RFC 10024's hybrids, draft-ietf-tls-mlkem's groups) and how many offered ML-DSA (draft-ietf-tls-mldsa), through nginx 1.31.2's `$ssl_sigalgs`; GREASE skipped, a connection counted once, nothing of any one client in the output (checklist row 1.30). CI's `tls-demo` job runs it against the official nginx 1.31.10 image with three kinds of client, and `tests/test_pq_client_census.py` holds its rules on lines nginx logged for Chrome 157, OpenSSL 3.5 and a classical-only client.
- mlkem-native v2.1.0 (the PQ Code Package's ML-KEM in C, Apache-2.0 OR ISC OR MIT) as a CI-only submodule, `submodules/mlkem-native`, and a third check of the pages' ML-KEM beside Wycheproof's files and the browser's own (checklist row 4.4g.13): `tools/mlkem-native/build.sh` builds `tools/mlkem-native/harness.c` against it with its randomized API compiled out, and `src/lib/pki/mlkemNative.test.ts` holds @noble/post-quantum, through `src/lib/pki/mlkemKeys.ts`, to it for ML-KEM-512, -768 and -1024: the same keys from the same d and z, the same ciphertext and secret from the same m, each side decapsulating the other's, the same implicit-rejection value J(z‖c) for a changed ciphertext, and both, with the pages' own checks, refusing an encapsulation key with a coefficient of q or more and an expanded key whose H(ek) is not its ek's. The CI job `enterprise-pki` runs it.
- `/pgp` draws its run as a sequence between Alice and Bob that replays step by step (`src/lib/replay/pgpSteps.ts`, checklist row 4.4i.7): the certificates, what Alice computes, the message, each row of Bob's read under the name the page's table gives it, and the detached signature with its two halves. Each end's session key, message key and signature light only where that end holds them; a broken message stops at the encrypted message, a broken detached signature at the detached signature, with the halves that failed. The figure is the page's PNG, and the page now offers WebM and GIF.
- `/pgp` saves the keys, the message and the signatures as a CycloneDX 1.7 CBOM (`pgpCbom` in `src/lib/cbom/cbom.ts`, checklist row 4.4i.8): RFC 9980's ML-DSA-65+Ed25519 and ML-KEM-768+X25519 as combiners of their parts (with SHA-256 for the data digest and SHA3-256 for multiKeyCombine), AES-256-OCB (mode other, which CycloneDX 1.7's list does not name), AES-256-KW and HKDF-SHA-256, and Alice's and Bob's four keys by key ID and version 6 fingerprint, in an OpenPGP protocol of type other. A broken run has none. The CycloneDX CLI step in CI validates 40 CBOMs. The CBOM panel says "as a protocol" for one, and explains a certificate's missing fingerprint only where the CBOM has certificates.
- `scripts/spa_tabs_smoke.py` does three more things a reader does (rows 4.3.14 to 4.3.16): phase `figures` checks that every drawn figure has a name and a size and steps each replay three times (its line must change at each Step, its figure be redrawn, and Reset bring the first line back); phase `scroll` scrolls every tab to its end and back and requires the height to stay put once there; phase `inputs` opens RFC 9881's ML-DSA-44 certificate as a file on `/pki` (through DevTools, with no chooser) and pastes RFC 9980's A.3 certificate and detached signature on `/pgp`, and requires every check to pass. CI runs every phase; on the built page in Chrome 157, 153 checks, none failing.
- `/pki` and `/tls` compare the page's ML-DSA (44, 65, 87) and ML-KEM (768, 1024) with the browser's own, through the Web Cryptography API's post-quantum algorithms (WICG's "Modern Algorithms in the Web Cryptography API"; Chrome from version 155): `src/lib/pki/browserCrypto.ts` and `src/components/BrowserCryptoPanel.tsx`. The same seed gives the same public key in both; each side's signature verifies on the other, under a context too, and each side decapsulates what the other encapsulated; a changed ciphertext gives both FIPS 203's implicit-rejection value. `scripts/spa_tabs_smoke.py` has a crypto phase that presses both buttons in the CI's Chrome and requires every check to pass (rows 4.4f.16 and 4.4g.12); in Chrome 157 all 15 and all 10 do.
- Bouncy Castle 1.87's OpenPGP checks what the OpenPGP lab's code makes, and the code reads what Bouncy Castle makes, in the CI job `enterprise-pki` (`tools/enterprise-pki/PgpAgrees.java`, `src/lib/pgp/pgpExport.test.ts` and `pgpFromBouncyCastle.test.ts`, checklist row 4.4i.6): the page's certificates, secret keys, message and detached signature read with its Bc and JCA operators, the session key the page used unwrapped, every broken file refused for its own reason (AES key wrap's check, or OCB's), and a wrong session key failing exactly its two checks; Bouncy Castle's own key, message to the page's Bob and detached signature read back by the page's code. The CI job builds Bouncy Castle's OpenPGP jar too. `/pgp`'s reader checks a pasted signature with the key its issuer names, a signing subkey as well as the primary key, as Bouncy Castle's keys sign.
- `/pgp`, the OpenPGP lab, the nineteenth route (`src/pages/PgpLab.tsx`, `src/lib/pgp/lab.ts` and `paste.ts`, checklist rows 4.4i.4 and 4.4i.5): Alice's, Bob's and Carol's RFC 9980 keys made in the browser, Alice's text encrypted to Bob's ML-KEM-768+X25519 subkey and signed with her ML-DSA-65+Ed25519 key, and the message read back as Bob reads it, step by step (the PKESK, both key shares, the KEK, the session key, the message key and IV, the OCB chunks and both halves of the signature), with ten ways of breaking it, five on the message and five on a detached signature. The certificate, the message and the signature are shown as armor; no secret key is shown. A box reads another tool's certificate and signature: RFC 9980's own samples verify, and it refuses secret keys and decrypts nothing pasted. `/e2e` lists it under step 4. `seipdV2Keys` (`src/lib/pgp/rfc9980.ts`) gives the SEIPD's message key and IV for the page to show; `decryptSeipdV2` uses it and reads as before.
- `docs/pqcmm-evidence-map.md`: which of this repository's checks are the kind of evidence five questions of the PKI Consortium's PQC Maturity Model 1.1.0 name (1.5.1, 1.5.2, 2.3.1, 2.3.2 and 2.3.3), each by its checklist row, and what they are not (no CMVP certificate, no CAVP result). It is not an assessment and states no level. The model is copied unchanged into `docs/pqcmm/` with its MIT licence, and `tests/test_pqcmm_evidence_map.py` holds the map to it: the file's SHA-256 is the release's, every question and checklist row cited exists (checklist row 7.27).
- The OpenPGP lab's producing side (`src/lib/pgp/write.ts`, checklist row 4.4i.3): an RFC 9980 key (ML-DSA-65+Ed25519 with an ML-KEM-768+X25519 subkey), its certificate and secret key with both self-signatures, a message encrypted to the subkey and signed (v6 PKESK, v2 SEIPD with OCB, one-pass signature), a detached signature, and armor with no CRC24 footer. The reading side held to RFC 9980's samples reads each back. No page uses it yet.
- The OpenPGP lab reads RFC 9980's post-quantum samples (`src/lib/pgp/packets.ts` and `rfc9980.ts`, checklist row 4.4i.2): armor and packets, v6 keys and fingerprints, the composite KEMs ML-KEM-768+X25519 and ML-KEM-1024+X448 (multiKeyCombine, AES key wrap), the composite signatures ML-DSA-65+Ed25519 and ML-DSA-87+Ed448, and the v2 SEIPD with OCB. Appendices A.3 and A.4 are reproduced with the page's libraries alone: the fingerprints, the key shares, KEK and session key the appendix prints, the decrypted one-pass signed message and the detached signature. The samples are a vector file with the IETF Trust's notice (`src/lib/pgp/vectors/rfc9980AppendixA.ts`). No page uses it yet.
- OCB with AES (RFC 7253) for the OpenPGP lab (`src/lib/pgp/ocb.ts`, checklist row 4.4i.1): the AEAD mode RFC 9580 makes mandatory, which @noble/ciphers does not have, built on its AES block. It reproduces RFC 9580 Appendix A.10's AEAD-OCB sample (the v6 SKESK's session key, the v2 SEIPD's chunk and final tag) and agrees with OpenSSL's OCB in 384 cases. The sample's values are a vector file with the IETF Trust's notice (`src/lib/pgp/vectors/rfc9580AppendixA10.ts`), listed in NOTICE and docs/THIRD_PARTY_NOTICES.md. No page uses it yet.
- `/ca`'s CBOM also describes the token section's hierarchy, whose issuing CA's key the model token holds, and the Merkle tree certificate section's two certificates: the CA's, unsigned (RFC 9925), and the site's, signed with id-alg-mtcProof as a combiner of SHA-256 and ML-DSA-44 (checklist row 4.4h.47). The two sections pass what they made up to the page (`onMade`); the CBOM's description names a section that finished nothing. The CBOM panel moved after both sections, its button now "Save what this page made as a CycloneDX CBOM".
- `/ca` saves the CBOM of its hierarchy and its exchanges (`caCbom` in `src/lib/cbom/cbom.ts`, checklist row 4.4h.46): the four tiers' algorithms, public keys and certificates, the issuing CA's CRL signature among its functions, CMP as a protocol with ML-KEM, HKDF-SHA-256, the AES key wrap and AES-CBC of its EnvelopedData and the certConf hash, and ACME as a protocol with the account key's algorithm and the CSR's ML-DSA-44 key, each only for a run that ended with a certificate under this hierarchy's issuing CA. @noble/ciphers is named as the library behind the key wrap and AES-CBC. The PKCS#11 token and Merkle tree certificate sections are not in it, and its description says so.
- The model PKCS#11 3.2 token holds ML-KEM keys too (`src/lib/pki/pkcs11Model.ts`, checklist row 4.4h.44): CKM_ML_KEM_KEY_PAIR_GEN, and C_EncapsulateKey and C_DecapsulateKey with CKM_ML_KEM, the shared secret a generic secret the application reads; 13 ML-KEM steps each get the standard's answer. `/ca`'s CMP exchange takes an end entity's ML-KEM key held in a token (`runCmp`'s `kemKey`, `KemKeyHolder.decapsulate` in `src/lib/pki/cms.ts`): the token decapsulates the certificate's envelope. Kryoptic 1.5.5 answers the same 13 steps alike and decapsulates the envelope of a CMP exchange in CI (row 4.4h.45); `tools/enterprise-pki/pkcs11_token.py` uses the version 3.2 function list from C_GetInterface.
- `/ca` has a section for the issuing CA's key in a PKCS#11 3.2 token, a model (`src/components/TokenCaSection.tsx`, checklist row 4.4h.43): the key pair made inside the model token, the token signing the CA's request, the end entity's certificate and the CRL, and the hierarchy passing every check. A sequence figure draws each call with its return value (`src/lib/replay/tokenSteps.ts`), two tables show how the private key is kept and every call, and six buttons each ask the token for something PKCS#11 3.2 says it must refuse, answered with the standard's return value.
- `/ca`'s model of an issuing CA whose ML-DSA key is in a PKCS#11 3.2 token (`src/lib/pki/pkcs11Model.ts` and `pkcs11Script.ts`, checklist row 4.4h.41): C_GenerateKeyPair, C_SignInit, C_Sign, C_GetAttributeValue, C_SetAttributeValue and C_FindObjects answering as the standard's text does, the private key sensitive and not extractable, and a hierarchy whose issuing CA signs through the token passing every check. Kryoptic 1.5.5, a PKCS#11 3.2 software token (`submodules/kryoptic`, Apache-2.0), holds it to the same 19 steps in the CI job `enterprise-pki` (`src/lib/pki/pkcs11Kryoptic.test.ts`, `tools/enterprise-pki/pkcs11_token.py`, row 4.4h.42), two differences from the standard's text pinned: after C_Logout Kryoptic answers a signature with the private key's old handle with CKR_GENERAL_ERROR, and signs with it again once the user logs back in. `hierarchyOf` builds `/ca`'s hierarchy over key holders made elsewhere. The page does not use the model yet. The scope statement (threat model, section 7) and its guard name these files as the only first-party code that speaks PKCS#11.
- lego 5.8.2, an ACME client (`submodules/lego`, MIT), built with Go 1.27 in the CI job `enterprise-pki`, gets certificates from `/ca`'s ACME server model behind a Node HTTPS server (`src/lib/pki/acmeLego.test.ts`, checklist row 4.4h.40): ML-DSA-44, -65, -87 and ES256 accounts each get an ML-DSA certificate for lab.example, the model's http-01 validation fetching the key authorization from lego's own challenge server. The model's `fetchHttp01` may now answer asynchronously.
- Pebble 2.10.3, Let's Encrypt's ACME test server (`submodules/pebble`, MPL-2.0), built with Go 1.27 in the CI job `enterprise-pki` with an ML-DSA CA, serves `/ca`'s ACME client (`src/lib/pki/acmePebble.test.ts`, checklist row 4.4h.39): ML-DSA-44, -65, -87 and ES256 accounts each get an ML-DSA-44 certificate. Of its answers to the client's six breakages, two differ from the problem RFC 8555 names: a url that is not the request's is malformed, not unauthorized (section 6.4), and a CSR missing the order's identifier is unauthorized, not badCSR (section 7.4). Running against it made the client check at the time it checks and skip an authorization already valid, and the lab process subjectAltName.
- `/ca` gets an ML-DSA certificate by ACME (RFC 8555), both parties in the tab (`src/lib/pki/acme.ts`, checklist rows 4.4h.37 and 4.4h.38): an ACME client with an ML-DSA (RFC 9964) or ES256 account key, and a model of a CA's ACME server in front of the issuing CA. The client orders lab.example, proves control with http-01, finalizes with an ML-DSA-44 CSR naming it and checks the chain; the server checks each request as RFC 8555 sections 6.2 to 6.5 have it. Six ways of breaking the exchange are each refused with the problem RFC 8555 names; the replay draws each HTTP exchange and the server's steps.
- ES256 account keys (RFC 7518) beside ML-DSA's in `src/lib/pki/jose.ts`, as RFC 8555 asks every ACME server to implement them: P-256 JWKs and their checks, their JWK Thumbprints (RFC 7638 section 3.2) and JWS whose signature is R || S, held to RFC 7515 Appendix A.3 (checklist row 4.4h.36).
- Certificate requests ask for a subjectAltName of DNS names in their extensionRequest, and the issuer carries it (`subjectAltNameExt`, `requestedExtensions`, `subjectAltNames`), as ACME's CSR names the order's identifiers.
- JOSE for ML-DSA (RFC 9964), for `/ca`'s coming ACME section (`src/lib/pki/jose.ts`, checklist row 4.4h.35): AKP keys as JWKs, checked as RFC 9964 asks (the alg, pub's size, a 32-byte seed as priv that makes pub), their JWK Thumbprints (RFC 7638) and JWS in the flattened and compact serializations, ML-DSA signing with the empty context. RFC 9964 Appendix A.1's three examples are its known answers. The page does not use it yet.
- `/ca`'s issuing CA answers a CMP request in a version it does not support with the error message RFC 9810 section 7 asks for: unsupportedVersion, in cmp2021, the version the encrypted certificate needs, protected with its signature (`unsupportedVersionError` in `src/lib/pki/cmp.ts`). A seventh way of breaking the exchange sends the request in cmp2000; the replay draws the error, and Bouncy Castle 1.87 reads it (checklist rows 4.4h.11 to 4.4h.13).
- OpenSSL 4.1.1's cmp client asks `/ca`'s issuing CA, served on 127.0.0.1, for an ML-KEM certificate by the indirect method, in the CI job `enterprise-pki` (`src/lib/pki/cmpOpenssl.test.ts`, checklist row 4.4h.34). OpenSSL sends the request in cmp2000, though the certificate comes back in an EnvelopedData (RFC 9483 section 3.1 asks for cmp2021 then); the CA answers unsupportedVersion; OpenSSL verifies the error's protection, reports it and does not ask again.
- The page's TLS code and Go 1.27's crypto/tls reach the same handshake traffic secrets for each hybrid of RFC 10024, in the CI job `enterprise-pki` (`tools/tls/go_keylog_server.go`, checklist row 4.4g.11): Go serves TLS 1.3 with an ML-DSA-65 certificate it makes for itself and writes its key log, which the test that reads OpenSSL's (row 4.4g.9) reads.
- Go 1.27's crypto/x509 reads `/ca`'s ML-DSA hierarchies in the CI job `enterprise-pki` (`tools/enterprise-pki/go_x509_agrees.go`, checklist row 4.4h.33): what it says of the path, each signature and request, and the CRL of each of the eleven is pinned. It refuses each of `/ca`'s breakages where Go looks, and passes the two that RFC 5280 does not make rules, as Bouncy Castle and OpenSSL do.
- OpenSSL 4.1.1, built in the CI job `enterprise-pki` from its release tarball (hash-checked, cached), opens with its cms the certificates `/ca` encrypts to an ML-KEM key in a KEMRecipientInfo, refuses the two envelopes `/ca` breaks, and opens RFC 9936's example (`tools/enterprise-pki/openssl41_cms_agrees.py`, checklist row 4.4h.32); the export writes each exchange's envelope as a CMS ContentInfo for it.
- The LAMPS working group's reference code for composite ML-DSA checks `/ca` in the CI job `enterprise-pki` (`tools/enterprise-pki/lamps_composite_agrees.py`, checklist row 4.4h.31): fetched at a fixed commit and checked against its SHA-256, never copied, with its packages pinned by hash (`tools/enterprise-pki/lamps-requirements.txt`). It verifies every signature of `/ca`'s 31 hierarchies with dilithium-py and pyca/cryptography, RFC 10073's 21 samples, and says of the negative corpus's composite certificates what the script pins.
- `/ca`'s path checks run x509-limbo's testcases in the CI job `frontend` (`src/lib/pki/limbo.test.ts`, checklist row 4.4h.30): its `limbo.json` at a fixed commit, fetched and checked against its SHA-256, never committed. The 81 cases whose result rests on what the lab checks agree but four, each named with its reason, and the other 9726 are skipped with theirs. The path check is now one function for any path, `checkCertificatePath`, which `/ca`'s hierarchy uses; it reads an ECDSA issuer's curve from its key (`ecdsaKey`), so a plain ECDSA chain and its CRLs verify.
- `/pki`'s and `/ca`'s checks run every case of 34 Project Wycheproof files (`src/lib/pki/wycheproof.test.ts`, checklist rows 4.4f.13 to 4.4f.15 and 4.4h.29), from the same submodule as `/tls`'s, each through the function the page runs: ML-DSA verification, with every ML-DSA verification of the lab now going through one function, `verifyMlDsa`; ML-DSA private keys in RFC 9881's seed and expanded forms, the expanded ones by the lab's own FIPS 204 arithmetic; ML-KEM key generation, encapsulation and decapsulation for all three sets, through the key checks and the CMS `/ca` encrypts certificates with; and the traditional half of each of the 18 composites (Ed25519, Ed448, five ECDSA curves, RSASSA-PSS and RSASSA-PKCS1-v1_5).
- The PLANTS working group's demo checks /ca's Merkle Tree certificates in the CI job `enterprise-pki` (`tools/enterprise-pki/mtc_demo_agrees.py`, checklist row 4.4h.28): installed at a fixed version from the Go module proxy and not copied here, it verifies the 20 certificates /ca's relying party accepts (7 by a trusted subtree) and refuses the 12 it refuses, with the same policy; the other way, it issues 16 certificates from a configuration of /ca's CA ID and cosigners, which /ca's relying party verifies, their certificate properties byte for byte /ca's; and /ca's tree code evaluates the 24 large inclusion proofs and verifies the 21 large consistency proofs that draft-08's Appendix C.2.2 and C.2.3 point to, read from the demo's module.
- Bouncy Castle 1.87 checks /ca's Merkle Tree certificates in the CI job `enterprise-pki` (`tools/enterprise-pki/MtcAgrees.java`, `src/lib/pki/mtcExport.test.ts`, checklist row 4.4h.27): the CA certificate, the IDs, the landmarks, every MTCProof, entry hash and cosigned subtree are the same as /ca's, and its validator accepts the 20 certificates /ca's relying party accepts (7 by a trusted landmark subtree) and refuses the 11 it refuses, and accepts one /ca refuses at step 1 (a TBSCertificate whose signature field names another algorithm: it reads only the outer one), recorded as a known difference; a step relabels two of them and the checker must report exactly those.
- `/ca` shows Merkle Tree Certificates, a model (`src/components/MtcSection.tsx`, `src/lib/pki/mtcScenario.ts`, checklist row 4.4h.26): a CA that issues by having its log's subtrees cosigned, a site's certificate standalone and landmark-relative, a relying party that trusts landmarks only once it updates, and the certificate the server picks for the trust anchor IDs it is sent, through a clock the reader moves; the relying party's twelve steps of section 7.2 for what it was sent, its validity apart, and five ways of breaking the standalone certificate, each stopped at its step. It follows draft-ietf-plants-merkle-tree-certs-08 and draft-ietf-tls-trust-anchor-ids-07, and says they may change.
- A Merkle Tree CA and a relying party, with no page yet (checklist rows 4.4h.23 to 4.4h.25): landmarks as draft-ietf-plants-merkle-tree-certs-08 section 6.4 defines them, with the recommended allocation and the publishing format read strictly (`src/lib/pki/mtcLandmarks.ts`); a CA that issues standalone and landmark-relative certificates with ML-DSA-44 cosigners (`src/lib/pki/mtcCa.ts`); the twelve steps of section 7.2, the cosigner policy and the trusted subtrees of section 7.4 (`src/lib/pki/mtcVerify.ts`); and which certificate a TLS server sends for the trust anchor IDs it is given, as section 8 recommends (`src/lib/pki/mtcSelect.ts`).
- Trust anchor IDs and the encodings of Merkle Tree Certificates, with no page yet. `services/webui-frontend/src/lib/pki/tai.ts` (checklist row 4.4h.21) holds draft-ietf-tls-trust-anchor-ids-07: IDs in binary, DER and dotted decimal, the distinguished name of a CA ID, patterns in bytes and text and the byte procedure that decides whether one contains an ID, matching a candidate path, the RequestedTrustAnchorList and the CertificatePropertyList with its PEM block; it reproduces the draft's examples and the test vectors of its Appendix B and B.1 (`src/lib/pki/vectors/taiDraft07.ts`, copied with the IETF Trust's notice). `src/lib/pki/mtcCert.ts` (row 4.4h.22) holds draft-ietf-plants-merkle-tree-certs-08 sections 5 and 6: the IDs a CA ID reserves, the CosignedSubtree and its ML-DSA-44 cosignature, the TBSCertificateLogEntry and MTCLogEntry, the entry hash both ways section 7.2 gives, the MTCProof read strictly, the serial number, the certificate, and the CA certificate, unsigned as RFC 9925 defines one.
- The subtree arithmetic of Merkle Tree Certificates, draft-ietf-plants-merkle-tree-certs-08 section 4 (`services/webui-frontend/src/lib/pki/mtcTree.ts`, checklist row 4.4h.20), with no page yet: subtree hashes over RFC 9162's Merkle Tree Hash with SHA-256, inclusion and consistency proofs as a CA makes them, their evaluation and verification as a relying party runs them (indices as bigint, up to 2^64 - 1), and the two subtrees that cover an interval. It reproduces the four accumulated hashes of the draft's Appendix C.1 the 12 intervals of C.2.1 and the 15 ranges of C.2.4 (`src/lib/pki/vectors/mtcDraft08AppendixC.ts`, copied with the IETF Trust's notice), and refuses every proof truncated, extended or paired with a changed hash, as C.1.2 and C.1.3 ask.
- A negative corpus of post-quantum certificates, CRLs and requests (`services/webui-frontend/src/lib/pki/fixtures/negative-corpus-20261201/`, its README, checklist row 4.4h.19): 12 good artifacts and 60 negatives, each one field of a good one changed and re-signed with the same key, made with the lab's builders by `tools/negative-corpus/gen.ts`; `manifest.json` names the field and the rule for each, and `negativeCorpus.test.ts` holds the lab's checks to `lab-verdicts.json` (every good artifact passes, every negative fails what is listed). The README records what six tools made of it on 2026-12-01, with their versions: the published versions together missed 19 of the 60, and the lab, since row 4.4h.18, none.
- `/ca`'s and `/pki`'s checks catch what a test of 60 broken artifacts showed they passed (`src/lib/pki/negativeArtifacts.test.ts`, checklist row 4.4h.18): a composite key's traditional part is checked against RFC 10073 section 4's encodings (RSAPublicKey in DER, an uncompressed point, an RFC 8032 key of its length) and as a key of the algorithm the composite names (`checkTraditionalKey` in `src/lib/pki/composite.ts`: the RSA size section 6 gives it and an exponent RFC 8017 allows, a point on the named curve, an EdDSA point that decodes); a CRL fails if its cRLNumber or authorityKeyIdentifier is marked critical (RFC 5280 sections 5.2.3 and 5.2.1); and a request's attributes must be well formed (RFC 2986 section 4.1, an extensionRequest single-valued and there once), with any key usage its extensionRequest asks for allowed for its key (`src/lib/pki/csr.ts`). Before, the lab's checks caught 45 of the 60; they now catch all 60, and the 12 good baselines still pass.
- `/ca`'s checks read the CMP exchanges Bouncy Castle 1.87 makes, in the CI job `enterprise-pki` (`tools/enterprise-pki/CmpMakes.java`, `src/lib/pki/cmpFromBouncyCastle.test.ts`, checklist row 4.4h.17): Bouncy Castle plays both parties for ML-KEM-512, -768 and -1024 under an ML-DSA-65 issuing CA and ML-KEM-768 under three composite ones, and breaks three exchanges itself, and `checkCmpExchange` (`src/lib/pki/cmp.ts`) checks each message with the functions `runCmp`'s parties use, which it now shares with them. Every message passes but one kind: Bouncy Castle's `CertificateConfirmationContentBuilder` writes no hashAlg, so its certConf for an ML-DSA certificate carries SHA-512 of it unnamed, and the CA, which has no hash for ML-DSA without hashAlg (RFC 9810 section 5.3.18), does not publish; the same certConf with SHA-512 named in hashAlg passes. Each recipient now also checks that a message's body is the one it expects ("the body is the message expected"), one more passing check per message on `/ca`.
- The public site counts page loads by route, with no visitor data kept (`deploy/README.md`, "Counting page loads by route"; checklist row 4.8.27): an access log in `deploy/Caddyfile` whose filter deletes the client's address and port, every request header, the TLS details, the user ID and the response headers before a line is written, to a rolled file in the `caddy-data` volume rather than stdout; `scripts/count_route_visits.py` counts it by route and refuses a line that was not filtered; `deploy/visits_weekly.sh` keeps the weekly counts only, on the host. Requests carrying `X-Pqcqkd-Probe` are not logged; the browser gates send it, so their loads of every route are not counted.
- cfssl 1.7.2 makes an ML-DSA hierarchy of `/ca`'s shape and two CRLs of its issuing CA, and `/ca`'s checks read them (`src/lib/pki/cfsslInterop.test.ts`, checklist row 4.4h.16): a set made on 2026-12-01 in `fixtures/cfssl-1.7.2/`, and in the CI job `enterprise-pki` a fresh set from cfssl built from a new submodule at its latest release (`submodules/cfssl`, tag v1.7.2, BSD-2-Clause, the nineteenth) with Go 1.27 (`tools/enterprise-pki/cfssl_hierarchy.sh`). The path passes every check `/ca` makes of its own; each CRL fails one, the cRLNumber cfssl does not write (it uses Go's deprecated `Certificate.CreateCRL`), and the one listing the end entity also fails "not revoked".
- pkilint 0.13.5 lints what `/ca` makes, in the CI job `enterprise-pki` (`tools/enterprise-pki/pkilint_agrees.py`, checklist row 4.4h.15), installed from a new submodule at its latest release (`submodules/pkilint`, tag v0.13.5, MIT, the eighteenth): every certificate of the 31 hierarchies and the 13 ML-KEM certificates of the CMP exchanges, the 31 CRLs and the 104 issuer and subject pairs. It reports nothing above INFO but what it does not support (79 composite keys, and every post-quantum signature), and the two faults a single certificate shows, keyCertSign without cA and a CA without keyCertSign, as errors that name them as `/ca` does. Two mislabelled cases make the checker fail.
- OpenSSL 3.5 reads the ML-KEM certificates `/ca` issues by CMP, in the CI job `tls-demo` (`services/pqc-tls-demo/openssl-reads-ca-mlkem.sh`, checklist row 4.4h.14): for ML-KEM-512, -768 and -1024 it verifies each certificate's path to its ML-DSA root, reads the key as the set's with keyEncipherment alone, reads the end entity's key in the seed, expanded and both forms of RFC 9935 as the certificate's key and refuses a both form whose halves disagree, and encapsulates to each key; the page opens OpenSSL's ciphertexts with its own key to OpenSSL's shared secrets.
- `/tls`'s checks on a peer's key share run every case of seven Project Wycheproof files (`src/lib/tls/wycheproof.test.ts`, checklist row 4.4g.10), from a new submodule pinned at the head of its `main` (`submodules/wycheproof`, `c0cfeee0`, Apache-2.0, the seventeenth; read by the unit tests only): P-256 and P-384 points in TLS's encoding (355 and 790 cases) through `nistShared`, X25519 (518) through `x25519Shared`, ML-KEM-768 and -1024 encapsulation (265 and 269) through `serverRespond` over each hybrid that uses them, and decapsulation (201 and 202) through `clientShare` and `clientFinish`. Where Wycheproof's "acceptable" leaves a primitive latitude, the test holds the page to TLS 1.3: a compressed point and an all-zero X25519 output end in illegal_parameter. Breaking any one of the four checks makes it fail.
- `/tls` runs RFC 10024's two NIST-curve hybrids beside X25519MLKEM768: SecP256r1MLKEM768 (a 65-byte P-256 share and ML-KEM-768; 1249, 1153 and 64 bytes) and SecP384r1MLKEM1024 (a 97-byte P-384 share and ML-KEM-1024; 1665, 1665 and 80 bytes). Each puts the ECDH part first in both shares and in the shared secret, as RFC 10024 has it. `src/lib/tls/hybrid.ts` holds the three hybrids in one table: group, ML-KEM set, ECDH part, sizes and order. A P-256 or P-384 share must be in uncompressed form and on the curve (RFC 9846 section 4.3.8, ECDHE parameters). Two new ways of breaking the handshake, a share not in uncompressed form and one off the curve, stop the server with `illegal_parameter`. Every way of breaking it applies only to the groups that have the part it breaks. The CBOM names ECDHE-P-256 and ECDHE-P-384 (curves `nist/P-256` and `nist/P-384`) and ML-KEM-1024, each the part of its combiner in the group's order. In the CI job `tls-demo`, the page's TLS code sends a ClientHello to the image's OpenSSL 3.5 over each hybrid, and the handshake traffic secrets it computes from the ServerHello must be the ones the server writes to its key log (`src/lib/tls/opensslKeylog.test.ts`). Checklist row 4.4g.9; rows 4.4g.2, 4.4g.6 and 4.4g.7 cover the new groups.
- Bouncy Castle 1.87 reads the CMP messages `/ca` makes, in the CI job `enterprise-pki` (`tools/enterprise-pki/CmpAgrees.java`): 18 exchanges, ML-KEM-512, -768 and -1024 with four issuing CAs, and six broken ones. It verifies each protection, decrypts the certificate with the ML-KEM key (its `CertificateResponse` and `JceKEMEnvelopedRecipient`), checks certConf's hash, and refuses each broken exchange where `/ca` stops it; a copy with two cases mislabelled must give those two disagreements. certConf's hash now follows RFC 9810 section 5.3.18: the pre-hash a composite names, without hashAlg, and SHA-512 named in hashAlg only for ML-DSA, which names none. It had been SHA-512 in hashAlg for every certificate, which Bouncy Castle, reading no hashAlg, would not have verified for the four composites whose pre-hash is SHA-256 or SHAKE256. Checklist row 4.4h.13.
- `/ca` runs the CMP exchange of an ML-KEM certificate on its hierarchy, for ML-KEM-512, -768 or -1024: the end entity asks, the issuing CA returns the certificate encrypted to the new key, the end entity proves it holds the key with the certificate's hash, and the CA publishes it only then. A figure replays it with the replay parts of `/tls` (`src/lib/replay/cmpSteps.ts`): the two parties, the four messages and each recipient's checks, and beside them the private key (at the end entity alone), the certificate, proof of possession and publication (at the CA alone), each lit only where the run reached it. Six ways of breaking the exchange each stop where they must, the certificate unpublished. A table lists every check with the party that made it and the message it was on. The dashed box says that no other implementation reads the CMP messages yet. Checklist row 4.4h.12.
- The CMP exchange of `/ca`'s third step, an ML-KEM certificate by the indirect method of RFC 9810 (`src/lib/pki/cmp.ts`): the end entity's cr asks for a certificate for its new ML-KEM key with proof of possession by encrCert, the issuing CA's cp returns the certificate inside an EnvelopedData whose one KEMRecipientInfo is for that key, the end entity's certConf returns the certificate's hash, and the CA's pkiconf ends it; each message is cmp2021 and protected with its sender's signature, and the CA publishes the certificate only after a good certConf. `runCmp` records every check with the party that made it and the message it was on, and six ways of breaking the exchange each stop the party that must stop. `cms.ts` gains the bare EnvelopedData CMP carries and opening it without the rid, as RFC 9810 section 5.2.8.3.2 allows; `build.ts` issues a certificate for any subject key, an ML-KEM one included. Nothing on the page uses it yet. Checklist row 4.4h.11.
- `/ca` replays its hierarchy as a figure, step 3 of `docs/lab-diagrams-design.md`, with the parts `/tls`'s uses and a flow diagram (`src/components/replay/FlowSvg.tsx`, its layout types in `src/lib/replay/flow.ts`): the four tiers in a column, each request going up and each certificate coming down (a refused request issues none), the issuing CA's CRL, and the relying party's result for each tier from the root down, a tier in red with the first check it fails. The steps come from the hierarchy's record and its path checks (`src/lib/replay/caSteps.ts`). What the tab made is drawn solid; a dashed box says what CI checks of the same code, on hierarchies made from fixed seeds, not on this run. The figure is `/ca`'s PNG export, and `/ca` offers WebM and GIF again. Checklist row 4.4h.10.
- `/tls` replays its handshake as a figure, step 2 of `docs/lab-diagrams-design.md`: the client and server lanes with each message the run sent (the key shares split into their ML-KEM and X25519 parts), the key schedule's cells at each end lit only where the run derived them, and a broken run stopped at the message whose check failed, with the side that stopped and its alert. Play, Pause, Step, Reset and a speed drive it, a line says the step reached, and the finished run is shown whole before anyone presses Play. What the tab computed is drawn solid; a dashed box says what CI checks of the same code, on inputs fixed in its tests, not on this run. The parts are shared for the next figures: the replay's reducer and steps (`src/lib/replay/`) and its hook, controls and sequence diagram (`src/components/replay/`). The figure is `/tls`'s PNG export. Checklist row 4.4g.7.

- `docs/lab-diagrams-design.md`, a design that is not built yet: a figure for `/pki`, `/tls` and `/ca` that replays what the page computed, part by part, as `/e2e`'s does -- the TLS handshake as a sequence beside its key schedule, the CA's tiers with their requests, certificates, CRL and path validation, the CMP exchange of the ML-KEM certificate, and the chain with a composite's two halves -- with what runs in the page drawn solid and what CI checks drawn dashed, labelled as checking objects the same code makes from fixed seeds. It also notes that these three pages offer WebM and GIF although nothing on them moves yet. `docs/roadmap.md` now says what of `/ca` is built, lists what remains of the three labs, and names the candidates after `/ratchet` (OpenPGP with RFC 9980, the post-quantum cipher suites of MLS, and SSH with RFC 10042).
- The parts of `/ca`'s third step, an ML-KEM certificate delivered by CMP (`docs/lab-enterprise-pki-design.md` section 5), checked against the examples of RFC 9935 and RFC 9936 before any page uses them. `src/lib/pki/mlkemKeys.ts` reads and writes ML-KEM keys as RFC 9935 encodes them -- the raw encapsulation key in the SubjectPublicKeyInfo with no parameters, the private key as the seed, the expanded key or both, told apart by their tags -- and checks them: the type and modulus checks of FIPS 203 section 7.2, the hash check of section 7.3, the seed consistency check of RFC 9935 section 8 and a pairwise check; on Appendix C.4.1's four bad keys each fails exactly the checks the RFC says find it. `x509.ts` checks an ML-KEM subject key and its key usage (keyEncipherment alone, section 5), and RFC 9935's three certificates pass with RFC 9881's ML-DSA keys. `src/lib/pki/cms.ts` makes and opens a KEMRecipientInfo (RFC 9629) in an EnvelopedData with AES-CBC, the form CMP uses, or an AuthEnvelopedData with AES-GCM, with HKDF-SHA256 and the key wrap RFC 9936 makes mandatory for each set; it rebuilds RFC 9936's example byte for byte and opens it to "Hello, world!", and names the step each changed message fails. The examples are copied, with their IETF Trust notice, to `src/lib/pki/vectors/rfc9935AppendixC.ts` and `rfc9936AppendixC.ts`; only tests import them. Nothing on the page changes yet; the CMP messages and the page are the next step. Checklist rows 4.4h.8 and 4.4h.9.
- `/ca` publishes the issuing CA's CRL and checks the end entity's revocation from it, the second step of `docs/lab-enterprise-pki-design.md`: a v2 CRL (RFC 5280 section 5) with thisUpdate, nextUpdate, cRLNumber, the issuer's key identifier and an earlier end entity revoked as superseded, signed with the issuing CA's key, ML-DSA or a composite (`src/lib/pki/crl.ts`). The end entity's checks gain those section 6.3.3 makes of a complete CRL (its issuer, cRLSign, its signature, current) and whether its number increases on the last one seen, the page's own check from section 5.2.3, then whether the end entity is on it. Five new ways of breaking it each fail only the checks they name: the end entity revoked, the CRL past its nextUpdate, signed with another key (both halves for a composite), a number that does not increase, an issuing CA without cRLSign. OpenSSL 3.5 agrees on ML-DSA CRLs in a new step of `tls-demo`; Bouncy Castle 1.87 on ML-DSA and composite ones in `enterprise-pki`, whose control now changes four signature bytes (`tools/enterprise-pki/change_signature_bytes.py`). A CRL OpenSSL 3.5.8 made reads back and passes every check but the revocation it records (`src/lib/pki/fixtures/`). Checklist row 4.4h.7.
- Bouncy Castle 1.87 checks what `/ca` makes, in a new CI job, `enterprise-pki`: built from its own source at the 1.87 tag (`submodules/bc-java`, the sixteenth submodule) with JDK 25, it agrees with `/ca` on 21 hierarchies, ML-DSA alone, the page's default of composites and nine that rotate the 18 composites of RFC 10073 through the tiers: every request verifies but the broken one, every good path is valid under its PKIX `CertPathValidator`, and the three breakages RFC 5280 forbids are refused at the tier `/ca` names. It also verifies the 21 samples of RFC 10073 Appendix E, with and without their context. `src/lib/pki/enterprisePkiExport.test.ts` writes what it reads, `tools/enterprise-pki/CaAgrees.java` checks it, and a copy with three signature bytes changed must give exactly three disagreements. Checklist row 4.4h.6. ARCHITECTURE now lists `cyclonedx-specification` too.
- `/ca`, route 18 and the last in the sidebar: a three-tier CA as an organisation runs one, labelled a simulation
  before anything is shown, the first step of `docs/lab-enterprise-pki-design.md`. A self-signed root, an intermediate
  CA with pathLenConstraint 1, an issuing CA with pathLenConstraint 0 and an end entity, each tier's algorithm any of
  the 21 of `/pki`. Each subject below the root sends its issuer a PKCS#10 request (RFC 2986, `src/lib/pki/csr.ts`)
  signed with its own key, which the issuer checks before it issues (`src/lib/pki/hierarchy.ts`); the path is then
  checked as RFC 5280 section 6.1 processes one, steps (k) to (n) for each CA, and five ways of breaking it each fail
  the one check they name. OpenSSL 3.5 in the TLS demo's image agrees, in a new step of the CI job `tls-demo`: it
  accepts the good hierarchy and verifies its requests, refuses the three broken ones RFC 5280 forbids for the reason
  `/ca` names, and accepts the end entity that outlives its issuer, which `/ca` shows as a CA practice, not an RFC 5280
  rule. `x509.ts` gains `checkSignature` and `checkSubjectKey` for anything signed the way a certificate is. The
  documents now count eighteen routes. Checklist rows 4.1.18 and 4.4h.1-4.4h.5.

- Two designs that are not built yet, each for a browser-only page.
  `docs/lab-enterprise-pki-design.md`: `/ca`, three tiers of CA with PKCS #10 requests and
  path validation, revocation lists signed with ML-DSA, an ML-KEM certificate (RFC 9935)
  issued by CMP with an encrypted certificate as proof of possession (RFC 9810, with
  KEMRecipientInfo of RFC 9629 and the algorithms RFC 9936 requires), and a model of Merkle
  Tree Certificates (draft-ietf-plants-merkle-tree-certs-08); checked against RFC 9935's and
  RFC 9936's examples and against Bouncy Castle 1.87, OpenSSL 3.5, cfssl 1.7.2 and pkilint
  0.13.4 built from source; EJBCA Community Edition left for a later step, with the reasons.
  `docs/lab-triple-ratchet-design.md`: `/ratchet`, PQXDH, the Double Ratchet and the Sparse
  Post-Quantum Ratchet with the ML-KEM Braid, combined as the Triple Ratchet, computed and
  animated from Signal's public-domain specifications, with what they leave open or state
  two ways and the choice the page makes; not wire-compatible with any client and not
  affiliated with Signal. `docs/roadmap.md` points to both.

- `/pki` and `/tls` each offer what they made as a CycloneDX 1.7 CBOM: the algorithms, the root and end-entity
  certificates with their public keys, and for `/tls` the TLS 1.3 protocol with its cipher suite, group and
  signature scheme; and the libraries that implement each algorithm in the tab, at their installed versions, as
  the `provides` of their dependency entries. A table on each page lists the algorithms as an inventory reads them
  (primitive, NIST category, what was done with it, what did it), and "Save ... as a CycloneDX CBOM" saves the BOM as
  a `.cdx.json` file of CycloneDX's media type. No private key, seed or secret is in it, and it names no date by
  which anything is to be replaced. Names follow the specification's Cryptography Registry (RSA-PSS-SHA-256-MGF1-32-2048,
  ECDSA-P-256-SHA-256, ML-DSA-65); RFC 10073's composites and RFC 10024's X25519MLKEM768, which it has no family for,
  are combiners that depend on what they combine. The specification itself is a new submodule,
  `submodules/cyclonedx-specification` at tag 1.7.2, and `src/lib/cbom/cbom.test.ts` validates every CBOM the pages
  make against its JSON schema with ajv, as the specification's own tests do, after showing the validator accepts its
  valid 1.7 examples and refuses its invalid ones; the CI `frontend` job checks the submodule out, and validates the same CBOMs again with the official CycloneDX CLI (v0.33.1, its binary's SHA-256 checked). A certificate carries no fingerprint: CycloneDX 1.7 defines one over the certificate without its signature, which no common tool computes, and the bytes it covers are still open for 2.0, so a certificate is identified by its issuer and serial number. The all-tabs gate
  reads each saved CBOM back. Checklist rows 4.3.12, 4.4f.12 and 4.4g.6.

- `/tls`, route 17 and the last in the sidebar: one TLS 1.3 handshake with both ends in the browser, labelled a
  simulation before anything is shown. Over X25519MLKEM768 (RFC 10024: a 1216-byte client share, a 1120-byte server
  share, a 64-byte shared secret, ML-KEM first) or x25519 alone, the server authenticated with an ML-DSA certificate
  made as `/pki` makes them, its CertificateVerify under draft-ietf-tls-mldsa's SignatureScheme. Each end computes the
  key schedule of RFC 9846 section 7.1 on its own, and the page shows them agreeing at every step, with the traffic
  keys. Six ways of breaking it each stop the end RFC 10024 or RFC 9846 names, with its alert. `src/lib/tls/` is held
  to RFC 8448 Section 3 byte for byte, its values copied with their IETF Trust notice into `vectors/`, which only the
  tests import. The OpenSSL 3.5 TLS demo now serves an ML-DSA chain it makes itself instead of a self-signed RSA
  certificate, and a new CI job, `tls-demo`, runs a handshake against it and checks its chain with /pki and /pki's
  chains with its OpenSSL. /pki now compares an authority key identifier with the root's own subject key identifier
  when checked with the root's key, so OpenSSL's SHA-1 identifiers pass as well as its own SHA-256 ones. The page and
  the documents now count seventeen routes. Checklist rows 4.1.17 and 4.4g.1-4.4g.5.

- `/e2e` ends with a guide to the pages that go deeper into each of its four steps, and into authentication beside
  them: `/bb84`, `/qkd-protocols` and `/physics` for the quantum plane; `/protocol-lab`, `/keyflow` and `/hil` for
  the ETSI 014 key IDs; `/pqc`, `/vpn` and `/verify` for the PQC handshake; `/vpn` and `/paper-flow` for the data
  exchange; `/pki` for certificates, which the lanes here do not use. Each link carries the kind of page it leads
  to (running stack, simulation, model, in the browser, diagram or checklist) from one table, `src/lib/labMap.ts`,
  and `src/pages/labGuide.test.ts` holds the kinds to the pages: only a page that asks the backend is called the
  running stack, and a page's banner and its label agree. `/protocol-lab`, `/qkd-protocols` and `/pki` link back
  to their step, and their subtitles link the pages they name. The all-tabs gate now sets `/pki`'s root to a
  composite, after its other controls, and presses the three ways of breaking a chain that only a composite root
  has (`ENABLE_WITH` in `scripts/spa_tabs_smoke.py`). Checklist rows 4.3.9 and 4.4.27.

- `/pki` signs with composite ML-DSA too (RFC 10073): each of the 18 composites, an ML-DSA and a
  traditional signature over one message representative that must both verify, can be the root or the
  end entity, beside ML-DSA alone. `src/lib/pki/composite.ts` builds M', splits keys and signatures into
  their two parts, and verifies, signs and makes keys: ECDSA and EdDSA with `@noble/curves` 2.4.0, now a
  direct dependency, and RSA verified by this project's own RFC 8017 arithmetic and signed and made through
  WebCrypto, so a chain with a composite is made asynchronously. It is held to RFC 10073's examples: the two
  message representatives of Appendix D byte for byte, and for each of the 18 the two signatures, the
  self-signed certificate and a new signature with the private key of Appendix E, each half failing on its
  own when it is changed. The checks report the two halves apart. The page breaks a chain ten ways, three of
  them only a composite has: a changed traditional signature, and the signature stripped to either part and
  checked as a plain signature, which RFC 10073 section 9.2.3 makes fail. For the last, `traditional.ts`
  reads and checks the 13 traditional parts as plain RSA, ECDSA and EdDSA certificate signatures, with the
  parameters RFC 4055, RFC 5758 and RFC 8410 give. A chain the page has just made that fails its own checks
  is reported on the console, which the all-tabs gate counts as a failure. The examples are copied with
  their IETF Trust notice into `vectors/rfc10073Appendices.ts`, which `NOTICE` lists and only the tests
  import. Checklist rows 4.4f.7 and 4.4f.9-4.4f.11.

- `/pki`, route 16 and the last in the sidebar: a PKI lab with ML-DSA alone, computed in the browser and
  labelled a simulation before anything is shown. It makes a self-signed root and an end-entity certificate
  the root signs, each with ML-DSA-44, -65 or -87 (RFC 9881), from fresh random seeds that are kept nowhere.
  It shows each certificate as a table and as an ASN.1 tree. It checks the root with its own key and the end
  entity with the root's, one named check at a time, including RFC 7093 key identifiers and basicConstraints.
  It breaks the end entity six ways, each failing only the checks it names, and checks a DER or PEM
  certificate opened from disk in the tab. It makes no request of its own and saves certificates, never a key.
  `src/lib/pki/build.ts` makes and breaks the chain. The page and the documents now count sixteen routes.
  Checklist rows 4.1.16 and 4.4f.6-4.4f.8.

- `services/webui-frontend/src/lib/pki/`, the first step of the PKI lab, with no page yet. It has a
  strict DER reader and writer (`der.ts`), and ML-DSA private keys in the seed, expanded and both
  forms of RFC 9881 section 6 (`mldsaKeys.ts`). Each key is checked: the seed must regenerate the
  expanded key, tr must be H(pk), and t0 must be the low bits of A*s1 + s2, the last two by this
  project's own FIPS 204 arithmetic. `x509.ts` checks ML-DSA certificates. All of it is held to the
  18 examples of RFC 9881 Appendix C: the three bad keys of C.4 each fail exactly the check the RFC
  says finds them. The examples are copied with their IETF Trust notice into
  `vectors/rfc9881AppendixC.ts`, which `NOTICE` lists and only the tests import. In one of them
  gitleaks found base64 of the shape of a Square access token; `.gitleaksignore` excuses that one
  finding by its full fingerprint, and `tests/test_gitleaks_ignores_stay_few.py` keeps such entries
  single, argued for and few. Checklist rows 4.4f.1-4.4f.5.

- `docs/lab-pki-tls-design.md`, a design that is not built yet, for two browser-only pages:
  `/pki`, certificates signed with ML-DSA (RFC 9881) and composite ML-DSA (RFC 10073), and
  `/tls`, the TLS 1.3 key schedule (RFC 9846) with `X25519MLKEM768` (RFC 10024). It names the
  RFCs' known answers each would be checked against, what neither would claim, and the order
  of work; `docs/roadmap.md` points to it.

- `scripts/spa_tabs_smoke.py`, run by CI's frontend job: headless Chrome reaches every
  tab by its menu link under the enforced Content-Security-Policy. The menu is walked
  forward, backward and at speed; every control on every tab is used (each option of
  each select, each number at, between and past its limits, each button and
  checkbox); each tab is left for `/hil` while its simulation runs, and nothing it
  started may still run there; and the Logs, JSON, CSV and PNG exports are read back
  as files of their kind. It sends no request but GET or HEAD and saves nothing.
  `--base` runs it against the deployed page. Checklist rows 4.3.8-4.3.11;
  `tests/test_spa_tabs_smoke_reads_the_page.py` holds the labels and literals it reads.

- `tests/test_tno_asymptotic_rates_are_pinned.py`, run inside the bb84-kme image by the
  `live-stack` job: TNO's asymptotic decoy rate at fixed intensities at 10, 50, 100 and
  150 km, to 1e-6, and the optimum it reports there, to the spread its optimiser shows
  between CPUs (1 % up to 100 km, 10 % at 150 km), and no key at 300 km. A bump of
  tno-qkd-key-rate, or of NumPy or SciPy under it, now says whether the numbers on
  `/verify` moved.
- `tests/test_lms_stays_out_of_every_liboqs_build.py`: every build of
  `submodules/liboqs` passes no option that turns a stateful signature on, and reads
  the installed `oqsconfig.h` after the install, so a default flipped upstream fails
  the build (CI's `images` job builds the validator from the pin, which is where the
  default itself is read). The Makefile's `build-liboqs` target now fails if LMS was
  compiled, as the two Dockerfiles already did.
- `deploy/README.md` says what to do on a host without UFW (firewalld) and how to
  keep sshd to keys only with root and X11 forwarding refused (checklist row 6.16).
- `scripts/protocol_lab_smoke.py`, run by CI's frontend job: headless Chrome plays
  `/protocol-lab` under the enforced Content-Security-Policy. Every network and cited
  scenario is stepped and read back against the rate it cites, the run and failure
  controls are pressed, and the network or scenario is changed at every part of a
  tick, for every change one select can make: 177 changes. On the build before the
  fix below for changing the network while a tick plays, 37 of them end on `This page
  failed to render`. After a deploy, `--base` runs it against the deployed page.
- `/protocol-lab` shows what a slow route is waiting for. The hop whose empty store
  holds the relay up is outlined amber, its bar fills as that hop makes its next key
  at the reported rate, and the band under the drawing says it: `waiting for key on
  SND-ERF (next key 34 %)`. In free play a supply line names the route's slowest hop,
  its rate as printed and how often that rate makes one 256-bit key: on Thuringia,
  one about every 20 s, against the page's default of one request a second, so 115
  of the first 120 ticks wait.
- Under route-only accounting (MadQCI) the band and a note under the drawing say that
  no rate is bound to a span, so no key is drawn, and that a failure shows the route
  change. The legend lists only what the accounting draws.
- `VICI_REAUTH_RETRY_AFTER`, off unless set: the IPsec initiator's VICI writer
  confirms after each rotation that a newer IKE_SA reached ESTABLISHED within that
  time, and reauthenticates once more if none did. It targets the remaining
  rotation race, where the initiator is arnika's BACKUP and its IKE_AUTH reaches the
  responder before the responder's key is installed. The check runs after `SetPSK`
  returns, because arnika's ACK, which that install waits for, is sent only then. It
  retries once, leaves an exchange still in progress alone, and stands down for a
  newer rotation; a failed first initiation is retried once too. No compose file
  sets it.

- `/qkd-protocols`, route 15: one idealised round of BB84, BBM92 or MDI-QKD at a
  time; asymptotic key-rate curves for the same three with a two-arm channel and
  the repeaterless bound, derived in `docs/keyrate.md` section 9 and checked against
  exact optics, a direct detector count and the published curves; and the families
  compared with the conditions of each result. A model, labelled as one, computed in
  the browser. No backend and no key come with it, and the decision is recorded in
  `docs/roadmap.md`.
- `/protocol-lab` plays each tick back from what the engine recorded for it: its
  parts light in order with their outcomes, the key crosses the route hop by hop
  and shows where it is in the clear, a re-route leaves the old route drawn for a
  moment, and one bar holds the latest ticks. A speed select (Slow, Normal, Fast)
  changes how fast it is drawn and nothing that is computed. Pause freezes the
  picture. With the browser's reduced-motion setting on, nothing moves and each
  outcome shows at once.
- An exported `/protocol-lab` frame now says inside itself that it is a simulation,
  and what the run is doing. Thuringia, whose paper relays no key, says so under
  the drawing and in the export.
- The README has the architecture and one rotation as diagrams, and a screenshot of
  every route.
- `stack-status` (`services/stack-status/`), the one container that mounts
  the Docker socket. It serves `webui-backend` a fixed, GET-only API on
  `status-net`, an internal network that only the backend also joins, and
  publishes no port: the status of the stack's containers, bounded log tails
  and log windows of named containers, and the fixed `wg show` and `swanctl`
  commands in the lane nodes. Every other method, path, container name,
  parameter and command is refused before Docker is asked. Its tables,
  commands and bounds are `services/webui-backend/app/stack_contract.py`,
  which its image copies in, so the two services read one file. It runs with
  a read-only root filesystem, every capability dropped and no privilege
  gain. The sim-only demo overlay does not start it.
- `ENABLE_SHARED_EXPORT_DELETE` (default `false`), reported by `/api/config`
  as `shared_export_delete`.

### Fixed

- `/ca`'s Merkle Tree relying party compares a certificate's signatureAlgorithm with its TBSCertificate's signature at section 7.2's step 1 (RFC 5280 section 4.1.1): a certificate naming ML-DSA-44 outside and id-alg-mtcProof inside verified by its cosignatures until BoringSSL's `cert_33_8.pem` showed it (checklist row 4.4h.68).
- `/ca`'s reader of a Merkle Tree CA certificate refuses what section 5.5 rules out (row 4.4h.68): a minSerial or maxSerial outside 2^48 to 2^64 - 1, no basic constraints or cA FALSE, and no key usage or one without keyCertSign. It had read the serial range and the cosigner's key alone.
- The DER time reader reads a GeneralizedTime of year 0000 to 0099 as that year (row 4.4h.68): `Date.UTC` had turned years 0 to 99 into 1900 to 1999, so the widest validity a certificate can name, from 00000101000000Z, was read as starting in 1900.
- The every-tab gate's figures phase presses each replay's Reset (checklist row 4.3.14): it looked for the button by a title the button does not have, "Reset the replay of ..." without the " to before its first step" that follows, so it never pressed one, while the row said it did. Reset must now take the replay back to before its first step, the line read from `src/lib/replay/replay.ts`. The phase also holds a figure whose parts move to moving only while motion is allowed, emulating "reduce motion", and `/pki`'s figure to naming the step its line says and to fitting a 320 px screen (emulated) with no text under 8 px.
- `/ca`'s Merkle Tree Certificates section could log a move of the clock's batch twice in development (checklist row 4.4h.61): it ran `advance`, which adds to the CA's log, inside a state updater, and React's StrictMode replays a queued update in its second render, calling the updater again; in a Vite dev build two clicks in one task moved the clock two hours and logged nine entries, not six (a lone press, whose update React computes once and early, logged three). The move now runs once, in the click handler, as a renewal does; production builds call an updater once, so the deployed page was not affected. `src/components/mtcSectionUnderStrictMode.test.ts` runs the section's own handlers with every updater called twice, and fails on the old code (10 entries where 7 are due).
- `scripts/spa_tabs_smoke.py --tabs` with one path no longer fails its own tabs phase: the forward and backward walks went from that tab to itself and required its heading to change.
- `/ca`'s ACME client sends a broken new order again still broken after a badNonce answer, and sends a request again up to three times (`NONCE_RETRIES` in `src/lib/pki/acme.ts`): Pebble refuses some good nonces at random before it reads the url, and the client had sent the url breakage again unbroken, so Pebble issued and the CI job `enterprise-pki` failed on main twice on 2026-12-02 (checklist rows 4.4h.37 to 4.4h.39). `/ca`'s replay marks each refused nonce that the client sent again, not only the first.
- `/ca`'s ACME server model marks the subjectAltName critical in a certificate whose subject is empty, as RFC 5280 section 4.2.1 (subject alternative name) requires of the issuing CA, and every certificate's marking check requires it (`PROFILE_CHECK.marking`): lego's requests leave the subject empty, and the first run against lego showed the model issuing it not critical, unchecked.
- `/ca`'s issuing CA asserts digitalSignature as well as keyCertSign and cRLSign: it signs its CMP messages with its own key, and OpenSSL's cmp client refused their protection without it, as RFC 9483 sections 1.2 and 3.5 ask. Each party of the exchange now checks that the sender's certificate allows digitalSignature (checklist rows 4.4h.2, 4.4h.11 and 4.4h.34).
- Every certificate's checks include the rules of RFC 5280's profile that the first x509-limbo run found missing (`PROFILE_CHECK` in `src/lib/pki/x509.ts`): each extension once, and none critical that the lab cannot process (section 4.2); the key identifiers not critical, and a CA's basicConstraints critical (section 4.2.1: the authority and subject key identifiers, basic constraints); keyCertSign only with cA (section 4.2.1, key usage); and a positive serial number of at most 20 octets (section 4.1.2, serial number). A CRL with a critical extension, in the list or an entry, that the lab cannot process is not used (sections 5.2 and 5.3). Path validation follows section 6.1.4 (n), so a CA without a keyUsage extension may sign certificates, and step (l), so a self-issued CA does not count against the path length; a validity is compared to the second, as it is encoded.
- Ed25519 signatures, the traditional half of two composites and a plain signature on `/pki` and `/ca`, are verified with RFC 8032 section 5.1.3's decoding (`verifyTraditional`, `zip215: false`). noble's default, ZIP 215, accepted an R with y = 1 and the sign bit of x set, which Wycheproof's `ed25519_test.json` has as invalid (tcId 151; checklist row 4.4f.15).
- `/tls` cites RFC 9846, which obsoletes RFC 8446 and renumbers its section 4, by RFC 9846's own section numbers: the transcript hash 4.1, supported_versions 4.3.1, Certificate 4.5.1, CertificateVerify 4.5.2 and Finished 4.5.3. It had cited RFC 8446's numbers (4.4.1, 4.2.1, 4.4.2, 4.4.3 and 4.4.4), two of them in alerts the page shows. A test holds every section the page code cites of RFC 9846 and RFC 10024 to one that exists and is about what it is cited for. Checklist row 4.4g.8.
- `/pki` no longer offers WebM and GIF: nothing on it moves yet, so a capture was ten seconds of a still page. A test holds the three labs to offering them only where the figure replays. Checklist row 4.3.13.

### Changed

- The publication guard's address pattern (`tests/test_repo_is_publication_ready.py`) no longer
  takes four numbers inside a longer dotted run for an IPv4 address (an object identifier such as
  id-ml-dsa-44, `2.16.840.1.101.3.4.3.17`, holds several), nor a number over 255 for an octet. An
  address standing alone, or inside a hostname such as `x.<address>.sslip.io`, is still caught,
  and the test's own controls say both.

- `tno-qkd-key-rate` is pinned to v2.0.5 (`7266c35e`, 2026-11-18). That release fixes
  two errors in TNO's finite-key estimator that overestimated finite BB84 rates; the
  cross-check and the `tno` backend use only the asymptotic estimators, and on the
  shipped configuration they give the same rates and optimal intensities as under
  v2.0.4 at 13 distances from 0 to 300 km.
- The comments that named the arnika pin as `f4cf9ba`, "the head of the open, unmerged
  upstream PR #51", in the headers of `docker-compose.yml` and
  `docker-compose.strongswan.yml` and in section 7 of `docs/threat-model.md`, now name
  `0bb8401`. `tests/test_the_pin_is_named_as_it_is.py` fails when a statement of the pin
  names an earlier one.
- The LMS notes in the two images that build liboqs, and in the notices, name the second
  advisory too: GHSA-xv6c-h66p-6mfq (an LM-OTS key reused when the signing lock fails),
  like GHSA-wh5q-mpc8-67wf fixed only in the unreleased liboqs 0.17.0. LMS is still not
  compiled, and both builds still fail if it ever is.
- arnika is pinned to `0bb8401`, its `main` after upstream PR #51 (PQC-HPKE) merged on
  2026-11-20 as `c850db6` and the four pull requests #54 to #57 that harden its key_id
  exchange merged after it. The pin was `f4cf9ba`, #51's head of 2026-09-24, at which
  the before/after measurement was made. Since then arnika has a `PqcOnly` mode and
  numbers its QKD intervals by the system clock instead of per-process tickers, so the
  WireGuard entrypoint's wait for an interval boundary no longer decides where the
  intervals fall. The KDF, the key-writer port, the environment variables arnika
  reads, its log format and every message this repository reads are unchanged, and
  the VICI adapter builds and passes its tests against the new tree. New are a PQC-only
  PSK when QKD is not required and a PRIMARY that skips an interval in which its KMS
  answered too late (#57); `scripts/ppk_race_report.py` now places a PRIMARY's
  boundary at the first of its KMS requests, because 0bb8401 retries a failed request
  inside the same interval. The line citations into arnika, the `/keyflow` quote of
  its KDF and the notes on `/` and `/vpn` follow the new pin.

- Upstream facts brought up to date (read 2026-11-10). NIST IR 8547 is final
  (October 2026), with its 2030 deprecation and 2035 disallowance of
  quantum-vulnerable public-key schemes; the documents no longer call it a draft.
  arnika PR #51 has moved on past the pin to `e37d043`, and two of its later
  commits change behaviour (a `PqcOnly` mode, QKD intervals aligned to the system
  clock); `/` and `/vpn` say so, and that the before/after measurement the pin
  waited for was reported on 2026-10-12. SeQUeNCe v1.3.1 and ns-3.49 are noted
  as available, the transitive certifi and fqdn versions are the ones the images
  carry, and the development host is AlmaLinux 9.8 with CUDA 13.5.
- Upstream facts brought up to date again (read 2026-11-29). Composite ML-DSA for X.509
  is RFC 10073, published on 2026-11-06, no longer a draft in the RFC Editor queue.
  draft-ietf-tls-mlkem's hold in that queue was lifted on 2026-10-05; it,
  draft-ietf-ipsecme-ikev2-mlkem and draft-ietf-ipsecme-ikev2-pqc-auth are all
  "Awaiting First editor", with no RFC number. strongSwan merged its `ml-dsa` branch
  (#2626) into master on 2026-11-10; no release carries it yet. qkdnetsim v3.1.5 is
  noted beside v3.1.4 in `docs/roadmap.md`.
- The liboqs notes record GHSA-4v62-6gqr-8xw7 (2026-11-25): SLH-DSA verification reads
  past the end of a signature shorter than its randomizer, fixed only in 0.17.0. Unlike
  LMS the code is compiled here, in `pqc-validator`, which verifies only signatures it
  has just made, so the short read is not reached; the bump to 0.17.0 closes it.
- `docs/roadmap.md` no longer gives constant time as a reason for using `@noble`:
  `@noble/post-quantum` does not claim it. It records two more open items, the
  IKE_AUTH PSK derived from `ARNIKA_PSK` and the VICI writer not confirming the
  new IKE SA, and the frontend and backend framework versions against the latest.
- Comments no longer date changes by internal round numbers, and a test keeps
  them out.
- `/protocol-lab`'s link captions no longer overlap: each is placed clear of
  the nodes, the other captions and the other links, on a plate that stops its
  own line striking through it (it was at a bare midpoint). Links now end on the
  border of a node's box. Below 768 px the captions make way for a larger drawing;
  the figures stay in the links table.
- `/protocol-lab`'s default pace is 1.2 s per tick instead of 0.3 s, and the
  CSV's `nominal_dwell_ms` is now per tick, because the speed can change during
  a run.
- `webui-backend` no longer mounts `/var/run/docker.sock` and no longer
  installs the Docker SDK. `/api/stack`, `/api/logs/{name}`, `/api/wg/{node}`,
  `/api/vpn/protocols` and `/api/vpn/ppk-rotations` get their data from
  `stack-status` (`STACK_STATUS_URL`), in the response shapes they had.
  Without it, they say the data is not available on this deployment: rows
  `unknown` with an `error`, a 503, or a per-node `error`. In that case
  `/api/vpn/protocols` answers 503 instead of reporting both lanes `absent`,
  which said "looked, and not there" when nobody had looked.
- `DELETE /api/exports/{filename}` answers 403 unless
  `ENABLE_SHARED_EXPORT_DELETE` is set: the gallery is shared by every
  visitor, so any visitor could delete anyone's export. The saved-exports
  picker then offers no Delete button and says why, and a delete the backend
  refused or failed is shown instead of leaving the file listed with no
  explanation.
- `/` says why a row reads `unknown`.

### Removed

- Container control. `POST /api/stack/{action}/{name}` answers 403 whatever
  the environment says, and `/api/config` reports `container_control: false`.
  `ENABLE_CONTAINER_CONTROL` has no effect; a backend started with it set logs
  so.

### Security

- The public site no longer sends `Via: 1.1 Caddy`. Caddy's `reverse_proxy` adds it to
  forwarded responses from v2.10.0 on, so the proxy was still named after the `Server`
  deletion; RFC 9110 section 7.6.3 lets a gateway leave Via off responses. The same
  deferred `header` block deletes it, and `scripts/check-public-headers.sh` fails if it
  comes back.
- The public site sends `Strict-Transport-Security` (one year, this host only),
  `X-Content-Type-Options: nosniff` and an enforced `Content-Security-Policy`,
  next to the `Server` deletion, in one deferred `header` block of the
  `Caddyfile`, so proxied responses carry them too. The policy allows only this
  origin, plus `'wasm-unsafe-eval'` for the BB84 kernel, the hash of the one
  inline `<style>` in `index.html`, and `data:`/`blob:` images for the exporters;
  no `'unsafe-inline'`, no `'unsafe-eval'`. It ran report-only first: the only
  reports, on every route, were the two `<style>`s the bundled plotly.js inserts,
  which two markers in `index.html` now stop (`plotly.css` is imported as a file
  instead; no chart here is a map). `scripts/csp_smoke.py` loads every route of
  the build under the policy in headless Chrome and fails on a violation or an
  empty page, and CI runs it and shows it failing on a policy without the style
  hash; `scripts/check-public-headers.sh`, check 11 of
  `scripts/verify-demo-hardening.sh`, compares what a deployment sends with the
  `Caddyfile`. Both deploy scripts now recreate caddy after `up`, because a
  running container keeps reading a replaced single-file bind mount.

- On the public host nothing that answers the internet shares a network with the
  KMEs, whose key API, `/internal/sync` and simulator controls have no
  authentication. The KMEs and `pqc-validator` are off `mgmt-net`, the network
  Caddy, the frontend and `webui-backend` sit on, and that other sites served by
  the same Caddy join; `webui-backend` is off `qkd-net`, where the nodes reach the
  KMEs. The backend reads KME status through `kme-relay`
  (`deploy/kme-relay.Caddyfile`), which passes only the GET routes it reads and
  answers anything else with 403, and reaches `pqc-validator` on the internal
  `backend-net`. Tests keep the overlay and the relay's route list that way.
  Mutually authenticated TLS between the nodes and the KMEs, which ETSI GS QKD 014
  specifies, is still open (roadmap).
- oqs-provider moves to the 0.12.0 release (`7e9d095`), from a `main` commit that
  lacked four memory-safety fixes: a heap overflow in RSA-hybrid public-key
  reconstruction (#810, GHSA-2g5g-3c4v-v8pw), a double free (#816), a use-after-free
  in hybrid KEM decapsulation (#829, GHSA-g63q-c378-wphj) and missing length checks
  on hybrid KEM public keys (#814). It reaches only the `make pqc-tls-demo-both`
  lane, which no compose file runs. HQC groups are back, and `hqc1` joins
  `TLS_GROUPS`.
- The process that answers the internet holds no Docker socket. A read-only
  mount of the socket file never made the Docker API read-only, so code
  execution in the backend or any of its dependencies was root on the host.
  What remains is code execution in `stack-status` itself
  ([`docs/LIMITATIONS.md`](docs/LIMITATIONS.md)).

### Fixed

- `/qkd-protocols` said `/physics` shows the finite-key BB84 model. It shows the asymptotic Lo-Ma two-decoy
  rate; the KMEs and `/protocol-lab` use the finite-key rate. The subtitle now says so.

- The browser gates' self-check plants a missed set once more before it gives up. On 2026-11-29
  a run against the deployed page did not see the planted exception for 15 s while the console
  error and the CSP violation came in, and exited 2; the next run saw all three. A miss now
  prints whether the page had run the planted 0 ms timer and how long it took to answer, and
  the run exits 2 only if something it planted is never seen across both plantings
  (`plant_and_read` in `scripts/protocol_lab_smoke.py`, used by both gates;
  `tests/test_browser_gates_plant_again_once.py`).

- The TNO cross-check on `/verify` computes the channel the configuration describes.
  `_build_detector` passed the misalignment e_d = 0.015 as TNO's `polarization_drift`,
  which is an angle whose sine squared is the error, so TNO worked with 2.25e-4: its
  error rate at 10 km was 0.04 % against the configuration's 1.5 %, and its rate 55 %
  higher than with the right channel. The drift is now `asin(sqrt(e_d))`, TNO's own
  default for 0.015, and the detector error 0, TNO's default, not e_d a second time.
  At the default 10 km TNO now gives 29.5 Mbps against the closed form's 12.3 Mbps
  (ratio 2.4, was 3.7); the factor of about 2 that remains at the same intensities is
  TNO's rate having neither the sifting factor of 1/2 nor an error-correction
  inefficiency. The pinned rates in `tests/test_tno_asymptotic_rates_are_pinned.py`
  were recomputed, and it now holds the mapping.

- `tests/test_tno_asymptotic_rates_are_pinned.py` no longer fails on a CI runner with a
  different CPU. Its first version held TNO's optimum to 1e-4; the optimiser lands on
  different points of a flat optimum on different vector units (5.6 % apart at 150 km
  on two machines), and the test failed at three distances on `main`. It now pins the
  rate at fixed intensities, which agreed to 4e-10, and gives the optimum the spread.

- The browser gates' self-check waited a fixed 0.4 s for the exception it planted. On
  a slow runner it came later, and on `main` the step meant to show the Protocol Lab
  gate failing (exit 1) reported that it could not run (exit 2). Both gates now read
  for up to 15 s until everything they planted has come in, and stop as soon as it has
  (the planted exception comes from a timer, which waits for a busy page).

- `/qkd-protocols` no longer freezes on a detector efficiency of 0, which its field
  allows, or on a fibre long and lossy enough that one arm transmits nothing. MDI's
  arm balance was then 0 / 0, and the power series of `besselI0` never ends on NaN
  (nor on Infinity, nor past about 713, where I0 overflows). `besselI0` now returns a
  sum that is no longer finite, and an arm that transmits nothing gives no key. Found
  by `scripts/spa_tabs_smoke.py` on its first run, on the deployed page as well.

- PNG exports work again on every tab. Since the Content-Security-Policy was enforced
  on 2026-11-20, each one drew its image and then failed with "Failed to fetch":
  `downloadPNG` turned the canvas's data: URL into a Blob with `fetch`, and
  `connect-src 'self'` does not match data:. The URL is now decoded in the page
  (`dataUrlToBlob`); the policy is unchanged.

- The WireGuard nodes no longer exit when both are recreated together. Each looked its
  peer up by container name once, in `wg set`, which fails until the peer has started;
  when the previous run's key files were still in the shared volume neither node
  waited for the other, and on the demo on 2026-11-21 both restarted in step for about
  six minutes. `add_wg_peer` now waits for the endpoint to resolve, as the entrypoint
  already waits for the peer's keys, and a numeric endpoint answers at once.

- `/protocol-lab` no longer fails to render when the network is changed while a tick
  is playing. The band looked up the new network's tick by the part the old one had
  reached, and MadQCI's tick has one part: switching from Cambridge at `now 2 of 5`
  showed "This page failed to render" (reproduced on the deployed build,
  2026-11-20). A part past the new tick's end is now left out of the band.
- `/protocol-lab`'s subtitle sent the reader to `/e2e` for "the running stack", but
  `/e2e` also runs in the browser, on stand-in keys, and says so. It now names
  `/vpn` and `/topology`, which read the stack, and a test holds the subtitle to the
  pages that do.
- The IPsec lane no longer loses its first intervals when alice starts as arnika's
  BACKUP. With no IKE_SA yet, the VICI writer initiated inside `SetPSK` and waited
  for IKE_AUTH, which in a BACKUP interval always failed: bob installs his key only
  on the ACK that `SetPSK`'s return releases. Every BACKUP interval failed until
  alice's first PRIMARY one, and a CI run that started with three of them went over
  the IPsec job's 20 % auth-failure ceiling. The writer now initiates after `SetPSK`
  returns.
- The browser's finite-key rate (`skrFinite` in `keyrate.ts`) now refuses what the
  reference `skr_finite` refuses: a basis bias or a correctness epsilon outside
  (0, 1), and intensity probabilities that are not all positive or do not sum to 1.
  It returned a rate for them -- 7.2 bits per pulse at a basis bias of 50, NaN for a
  zero probability -- and the parity test now drives each case through both ports.
- Two `live-stack` CI steps could pass without checking anything. The physics step
  piped pytest into `tee`, so its status was tee's and a failing assertion passed it
  whenever nothing skipped; the contract step had no skip check, so KMEs that never
  answered would have passed it with all sixteen tests skipped. Both now keep
  pytest's status and fail on a skip, and a test keeps a piped pytest out of the
  workflows.
- The screenshot check looked only in `docs/images/screenshots/` and asked for one
  cited capture, so the sixteen README captures in `docs/images/webui/` went
  unchecked. It now covers both folders and requires every capture to be cited.
- The IPsec nodes came back up after a host reboot only once they were recreated: a
  container restarted in place kept the previous charon's VICI socket, the entrypoint
  took it for the new one, the first `swanctl` call was refused, and both nodes exited
  111 in a loop. The entrypoint now removes the socket and pid file before it starts
  charon, and the IPsec CI job restarts both nodes in place and waits for the SA again.

## [0.2.0] - 2026-10-03

The arnika pin moves to `f4cf9ba`, the head of arnika PR #51 as of 2026-09-24,
which replaces the file handover of the PQC key with a key agreement between
the arnika peers, and the WireGuard lane takes the layering of the reference
paper (arXiv:2604.05599, 4.2). Detail:
[`docs/phases.md`](docs/phases.md#2026-09-26--arnika-51-adopted-and-the-wireguard-lane-layered-as-in-the-paper-release-020).

### Changed

- `submodules/arnika` is pinned to `f4cf9ba`, the head of the **open,
  unmerged** arnika PR #51 as of 2026-09-24, instead of `3a8cc13` on upstream
  `main`. The PR's later head, `da00e6d` (2026-09-30), is one commit on top
  of it that removes comments, refactors some non-test code, updates
  documentation and tests and adds Makefile `lint` and `fmt` targets; it is
  behaviour-identical by our reading of its diff. The pin is not moved during the
  168 h after-arm of the before/after measurement (checklist row 2.17), even
  if #51 merges in that week; it is re-pinned to the merge commit only after
  the after-arm has been reported.
- arnika's PQC half is PQC-HPKE on every instance: HPKE in Base mode
  (RFC 9180) with the KEM MLKEM1024-P384 (a hybrid of ML-KEM-1024 and P-384
  ECDH, codepoint 0x0051 of draft-ietf-hpke-pq, not yet an RFC), HKDF-SHA384
  and an export-only AEAD, agreed over the UDP socket the peers already share.
  Every instance runs `PQC_ENABLED=true` with `QkdAndPqcRequired` and the
  30 s interval; charlie's instance moves from `AtLeastQkdRequired` to match
  its peer.
- WireGuard lane: `wg0` is the hop tunnel, keyed by arnika with
  HKDF-SHA3-256 over the QKD key and the PQC-HPKE key; the new `wg1` is the
  end-to-end data tunnel, keyed by Rosenpass (Classic McEliece 460896 +
  Kyber512) and carried inside `wg0`. The Rosenpass exchange itself runs
  between the two `wg0` addresses: the node with the lower `wg0` address
  initiates it and the other only answers, since two initiators left the ends
  on different `wg1` keys after a cold start. In the multi-hop overlay the
  charlie leg gets the same two layers, so the relay also holds that leg's
  `wg1` key.
- The WireGuard entrypoint starts arnika at the next wall-clock multiple of
  `ARNIKA_INTERVAL`, which it now parses, so that the two processes of a pair
  start counting their intervals in step, as they did while arnika waited
  for the first Rosenpass key: the pinned arnika fails closed at the end of a
  BACKUP interval that received no `key_id`, and a `key_id` that reaches the
  BACKUP before its own boundary is counted in its previous interval. The
  IPsec entrypoint deliberately starts arnika as at 0.1.0, so that both arms
  of the before/after measurement run the same entrypoint start behaviour;
  the start offset itself is measured in each arm. Neither is a mitigation of
  the IPsec lane's PPK ordering race. The two nodes of a pair are recreated
  together
  ([`docs/BUILD.md`](docs/BUILD.md#73-starting-arnika-on-the-interval-boundary)).
- IPsec lane: IKEv2 with ML-KEM-768 (RFC 9370) plus an RFC 8784 PPK that is
  arnika's HKDF-SHA3-256 over the QKD key and the PQC-HPKE key. Rosenpass no
  longer takes part in it.
- The strongSwan VICI key writer implements upstream's one-method port,
  `SetPSK(psk []byte) error`, as the package `repositories/swanvici`, wired by
  `wire_strongswan_vici.go` under the `strongswan_vici` build tag.
  Invalidation moved into arnika's `KeyWriterService`. The text of the
  adapter's log lines is unchanged.
- `GET /api/wg/{node}` reports `wg1` under `data_tunnel`, next to the existing
  `wg0` fields, and a `psk_source` for each. Each node's sample is cached for
  `WG_SHOW_TTL_S` (5 s by default), since it now costs two `docker exec`s.
- The documentation describes the new lanes throughout, re-analyses the
  SP 800-227 position of the new PQC input (not called approved), records what
  commit `3e02741` is expected to do to the IPsec lane's rotation race (move
  the exposed intervals, not remove them; not yet measured), records
  strongSwan 6.1.0 as the IPsec lane's security floor (CVE-2026-78133), and
  adds ANSSI's IPsec technical sheet (ANSSI-FT-117) to the threat model.
- The WebUI frontend package reports version 0.2.0.

### Added

- `WG1_ALICE_IP`, `WG1_BOB_IP`, `WG1_LISTEN_PORT_ALICE` and
  `WG1_LISTEN_PORT_BOB` for the `wg1` interface, and `WG1_CHARLIE_IP` and
  `WG1_LISTEN_PORT_CHARLIE` (defaults `10.0.1.3` and `51832`, in
  `docker-compose.multihop.yml`) for the charlie leg's
  ([`docs/BUILD.md`](docs/BUILD.md#72-arnika-and-the-two-wireguard-interfaces)).
- `scripts/ppk_race_report.py`, which applies the counting rules of the
  planned before/after measurement to the IPsec nodes' logs at either pin:
  it counts PPK rotations and authentication failures, gives each failure one
  class, breaks the invalidation writes down by the arnika message that
  triggered them, prints the offset between the two nodes' interval
  boundaries over time, each PRIMARY's KMS fetch time, the `key_id`s that
  arrived before the receiver's own boundary and any tick whose interval
  numbers differ or whose two ends hold the same role, keeps a per-tick
  series of these in its JSON output, and compares two arms with an exact
  binomial test
  ([`docs/vici-ppk.md`](docs/vici-ppk.md#2026-09-26-arnika-51-head-what-changes-for-the-rotation-race)).
- The `/vpn` page counts the WireGuard peers with a recent handshake beside
  those that ever completed one, and its WireGuard status badge follows the
  recent handshakes, since a set PSK is not evidence that a daemon keyed the
  tunnel and a handshake record stays after the two ends diverge onto
  different keys.
- The node entrypoints check their input before arnika sees it: `PQC_ENABLED`
  must be exactly `true` or `false`, and the WireGuard entrypoint accepts
  `ARNIKA_INTERVAL` only in whole hours, minutes and seconds. Host tests run
  these checks under bash rather than matching their spelling, and a host
  test ties the one-initiator Rosenpass behaviour to the pinned rosenpass
  commit.
- `CITATION.cff` and this changelog.

### Removed

- `PQC_PSK_FILE` and the `pqc-psk-*` volumes: the pinned arnika no longer
  reads a PQC key from a file.

### Fixed

- The WebUI no longer scrolls sideways on a phone. At a 375 px viewport the
  220 px sidebar had left `<main>` 155 px wide, and 13 of the 14 routes
  scrolled sideways, by 48 to 394 px. Below 768 px (`NARROW_LAYOUT_MAX_PX` in
  `services/webui-frontend/src/lib/layout.ts`) the sidebar now collapses behind
  a labelled **Menu** button, panel grids go to one column, key/value rows may
  wrap, and wide tables and the Key Flow chart scroll in their own box. At any
  width, a box whose content is wider than it is a named region that Tab
  reaches, so the arrow keys scroll it, and a box whose content fits adds no
  Tab stop. All 14 routes measured 0 px of sideways scroll at nine widths from
  320 to 1280 px; after the scrolling box's last change, the seven routes that
  use it measured 0 px again at 320, 375, 768 and 1280 px. From 768 px up the
  layout is unchanged except for two fixes: the saved-exports list is kept on
  screen at 768 px, and the `/e2e` controls row wraps at 768 px, which removes
  a 46 px sideways scroll while a run is going
  ([`docs/phases.md`](docs/phases.md#2026-09-26--responsive-shell-the-webui-on-a-phone-release-020),
  [`docs/webui-pages.md`](docs/webui-pages.md#layout); checklist row 4.2.8b).

### Security

- The node entrypoints refuse an `ARNIKA_PSK` shorter than 32 bytes or equal
  to the placeholder in `.env.example`.
- Every `wg0` and `wg1` peer is created with a random placeholder PSK that
  only its own node knows, so neither tunnel completes a handshake until
  arnika or Rosenpass has installed the same key on both ends. A `preshared
  key` line on a peer is therefore no longer evidence that either daemon wrote
  it; a completed handshake is.
- When Rosenpass exits, its sidecar installs a random PSK on every `wg1` peer
  and starts it again, so `wg1` fails closed instead of keeping its last key.
- Not a fix, but disclosed: arnika runs without `CAP_IPC_LOCK`, so its key
  material may reach swap ([`docs/LIMITATIONS.md`](docs/LIMITATIONS.md)).

## [0.1.0] - 2026-09-26

The repository as it stood at `94eb164`, tagged afterwards so that the change
above has a baseline. It collects the work recorded in
[`docs/phases.md`](docs/phases.md) from the first phases to the public-demo
hardening of 2026-09-26.

### Added

- A BB84 key-management entity behind the ETSI GS QKD 014 REST API, with seven
  selectable simulator backends (QuTiP, SimQN, SeQUeNCe, CV-QKD, TNO,
  composite and a QKDNetSim proxy), a decoy-state key-rate model with the
  Lim et al. finite-key analysis, and all tunables in
  `config/qkd_params.yaml` (Phase 8).
- The WireGuard lane: arnika, pinned to `3a8cc13` on upstream `main`, fusing
  the QKD key with Rosenpass's output file through HKDF-SHA3-256 into the
  `wg0` preshared key.
- The IPsec lane: strongSwan 6.1.0 with IKEv2, ECP-256 plus ML-KEM-768
  (RFC 9370), and the fused key delivered as an RFC 8784 PPK by a Go VICI key
  writer for arnika (Phase 9).
- The multi-hop trusted-node overlay with a relay node, `charlie`.
- The WebUI: fourteen routes, among them the client-side `/e2e` (Phase 10),
  `/paper-flow` (Phase 14), `/bb84` with Worker, WASM, WebGL2 and WebGPU tiers,
  and `/protocol-lab`, with per-page exports (Phase 12).
- An ETSI GS QKD 004 V2.1.1 endpoint in the KME over this project's own HTTP
  binding, off by default (2026-09-25).
- A crypto-agility matrix over ML-KEM and HQC, and ML-DSA and SLH-DSA.
- Public-demo hardening (2026-09-25 and 2026-09-26): redacted container logs,
  live simulator overrides made opt-in, allow-lists on the Docker-backed
  routes, a rate limit on mutating requests and bounded exports.

[Unreleased]: https://github.com/thedaemon-wizard/pqc-qkd-HybridNetwork/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/thedaemon-wizard/pqc-qkd-HybridNetwork/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/thedaemon-wizard/pqc-qkd-HybridNetwork/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/thedaemon-wizard/pqc-qkd-HybridNetwork/tree/v0.1.0
