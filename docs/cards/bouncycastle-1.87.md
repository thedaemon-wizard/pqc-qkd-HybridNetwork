# Verification card: Bouncy Castle 1.87 (Java)

How Bouncy Castle 1.87 agreed with the post-quantum code of `/pki`, `/ca` and `/pgp` in this repository's CI, and
where it differed. [What a card is](README.md): the repository's record of its own tests, not a certification, a
rating or a recommendation, and it ranks nothing.

| | |
|---|---|
| Implementation | Bouncy Castle for Java 1.87: the submodule `submodules/bc-java` at its tag `r1rv87`, commit `dd1e61c26066d0793d3f348bf6b4d9b73b701e77`; MIT (its `LICENSE.md`). CI builds its provider, utility, PKIX and OpenPGP jars from that source with Temurin 25 and the Gradle its wrapper fetches (`:prov:jar :util:jar :pkix:jar :pg:jar`, its own tests not run). |
| Checked | 2026-12-19: the CI job `enterprise-pki` of [`ci.yml`](../../.github/workflows/ci.yml) passed on `main` at `0502e2b` (run 50500480726). The last row, on XiPKI's signatures, moved from XiPKI 6.7.1 to 6.7.2 in the commit before this card's; its step was run locally on 2026-12-19 with the same Bouncy Castle 1.87 jars on Temurin 25 and printed the lines below. |
| CI job | `enterprise-pki` (`runs-on: ubuntu-24.04`), every row. Bouncy Castle's main, in no release, is checked in the job `pki-upstream` (row 4.4h.110); that is not this card's release. |
| Lab code | `services/webui-frontend/src/lib/pki/` and `src/lib/pgp/`, this repository's own, Apache-2.0 |

## What CI checks

The rows are [`VERIFICATION_CHECKLIST.md`](../../VERIFICATION_CHECKLIST.md)'s, which give each step, its command and
the line it must print. "Both" means each side reads what the other makes.

| Area | Standards | Who reads whom | Rows | What CI requires |
|---|---|---|---|---|
| CMS SignedData with composite ML-DSA | RFC 10082, RFC 6211, RFC 10073 | both | 4.4f.22 | Bouncy Castle reaches `/pki`'s verdict on 93 SignedData for the 18 composites: 38 verified (RFC 10082's example and one naming its signer by subjectKeyIdentifier among them) and 55 refused (a bit changed in the content or either half of the signature, or an algorithm substituted in CMSAlgorithmProtection). It signs with all 18 composites' RFC 10073 Appendix E keys, and each of its 18 SignedData, in DER, passes every check of `/pki`'s (19 tests passed). |
| CMS SignedData beyond one composite signer | RFC 9882, RFC 9814, RFC 5753, RFC 5752, RFC 3161 | both | 4.4f.25 | 52 cases in 18 SignedData agree: 34 SignerInfos verify and 1 with a changed signature is refused; 3 time-stamp tokens verify and 6 are refused (an imprint over another value, a TSA whose extKeyUsage is not critical); 5 multiple-signatures attributes account for every other SignerInfo and 3 do not (one stripped, one altered). Its 9 own SignedData (detached, without signed attributes, several signers, ML-DSA, SLH-DSA, ECDSA, time-stamped), in DER, pass every check of `/pki`'s (10 tests passed). |
| Certificate hierarchies, requests and CRLs | RFC 5280, RFC 9881, RFC 10073 | Bouncy Castle reads `/ca`'s | 4.4h.6, 4.4h.7, 4.4h.110 | Its PKIX CertPathValidator, revocation checker and PKCS#10 code reach `/ca`'s verdicts on 31 hierarchies (ML-DSA alone and the composite default, each good and broken ten ways, and nine that rotate the 18 composites through the tiers): 91 requests verify, 16 broken ones are refused for the reason `/ca` names, 23 CRLs read. RFC 10073 Appendix E's 21 samples verify. |
| CMP: an ML-KEM certificate by the indirect method | RFC 9810 | both | 4.4h.13, 4.4h.17 | Bouncy Castle reads `/ca`'s 19 exchanges: 12 complete, 60 protections verify, 13 certificates decrypt with the ML-KEM key, 12 certHashes verify (3 named in hashAlg, 9 by the signature algorithm), and 7 broken ones are refused where `/ca` stops them. Playing both parties, it makes 12 exchanges (9 to pkiconf, 3 broken before the sender signed), which `/ca`'s checks read (28 tests passed). |
| CMP protected with PBMAC1 | RFC 9810, RFC 9481, RFC 8018 | both | 4.4h.102 | With the lab's published secret, 17 exchanges agree: 7 complete, 33 MACs, 8 proofs of possession, 7 paths to the root in caPubs and 7 certHashes verify; 8 broken ones are refused where `/ca` stops them, and 8 signed errors and 1 rejecting ip are read as `/ca` answers. Playing both parties, it makes 10 exchanges (9 to pkiconf, 1 refused by its own CA at the ir), which `/ca`'s checks read (14 tests passed). |
| Merkle Tree certificates | The PLANTS working group's Merkle Tree certificates draft and the TLS trust anchor IDs draft (its `org.bouncycastle.cert.plants` package tracks the first's -08) | Bouncy Castle reads `/ca`'s | 4.4h.27, 4.4h.60 | Its MerkleTreeCertificateValidator, with the policy "the CA and one of the two witnesses", accepts what `/ca`'s relying party accepts: 20 verified (7 by a trusted landmark subtree) and 11 refused; the CA certificate, IDs, landmarks, MTCProofs, entry hashes and cosigned subtrees are `/ca`'s. The three known differences are pinned: each fails the step if it goes away. |
| OCSP | RFC 6960, RFC 9919, RFC 9654, RFC 10073 | both | 4.4h.82 | Bouncy Castle reads `/ca`'s request (a SHA-256 CertID, a 32-octet nonce) and agrees with `/ca` on 3 ML-DSA answers and 3 composite ones (id-MLDSA65-ECDSA-P384-SHA512, a byte changed in either part refused); as the CA's delegate it answers `/ca`'s 2 requests, and both answers pass every check of `/ca`'s client (2 tests passed). |
| OpenPGP with post-quantum keys | RFC 9980 | both | 4.4i.6 | With its Bc and JCA operators, Bouncy Castle's OpenPGP reads the lab's certificates, secret keys, message and detached signature and refuses each of the seven broken files (71 checks, 0 failed); the lab's code reads the key, the message to Bob and the detached signature Bouncy Castle makes (3 tests passed). |
| Signatures another CA engine made | RFC 9881, RFC 10073 | Bouncy Castle reads XiPKI's | 4.4h.88 | Bouncy Castle verifies all 62 signatures XiPKI 6.7.2 makes: seven hierarchies of `/ca`'s shape with their CRLs, an 18-key sweep and two ML-KEM-768 end entities ("BC 1.87: 62 valid, 0 invalid"), and with one byte changed in two issuing CA signatures refuses those two ("30 valid, 2 invalid"). |

Each area has a step that gives its checker mislabelled or changed input and must fail. The one exception is the
read of composite key forms (the second difference under Hierarchies below), whose control runs against Bouncy
Castle's main in the job `pki-upstream` (row 4.4h.110).

## Known differences

| Area | Difference | Upstream |
|---|---|---|
| CMS, composite | `CMSSignedData.getEncoded()` writes BER with indefinite lengths, which the CMS allows outside the signed attributes and `/pki`, reading DER only, refuses; the checker writes DER, and a test pins the refusal. | none named |
| CMS (both areas) | `SignerInformation.verify` refuses a SignerInfo whose signing time falls outside its signer's certificate's validity; `/pki`'s CMS checks, which do not look at validity periods, verify it. Tried on 2026-12-11, not in CI. | none named |
| CMS, beyond one signer | `TimeStampToken.validate` refuses a token whose genTime falls outside its TSA's certificate's validity; `/pki`'s token checks do not look at it. Tried on 2026-12-11, not in CI. | none named |
| CMS, beyond one signer | Bouncy Castle has no class for RFC 5752's multiple-signatures attribute and makes none: the checker reads it with Bouncy Castle's ASN.1 classes and recomputes each hash as section 4.4.1 builds it, so only `/pki` makes the attribute. | none named |
| Hierarchies | It finds a CRL whose number does not increase valid; only a relying party that remembers the last number can tell, and `/ca` refuses it once it has seen one. | none named |
| Hierarchies | Its composite KeyFactory also reads a composite public key as a SEQUENCE of its two halves, as OCTET STRINGs and as BIT STRINGs (each for all 18 keys of Appendix E), where RFC 10073 section 5.1 defines the concatenation alone and `/ca` reads only that. | Bouncy Castle's main reads only the concatenation from commit 7b6d1e7783 (row 4.4h.110) |
| CMP | `CertificateConfirmationContentBuilder` writes no hashAlg: for an ML-DSA certificate, whose signature algorithm names no hash, its certConf carries SHA-512 without hashAlg, and `/ca`'s CA stops at certConf (RFC 9810 section 5.3.18); the same certConf with SHA-512 named in hashAlg passes. | none named |
| CMP | `CertificateStatus.isVerified` does not read hashAlg: a certHash made with SHA-256 and named so in hashAlg, for an ML-DSA certificate, is not verified. The checker prints this without failing on it. | none named |
| CMP, PBMAC1 | It verifies a PBMAC1 of 100 PBKDF2 iterations and one with a 4-octet salt, and completes exchanges of its own with 100 iterations; `/ca`'s CA refuses both as under what RFC 8018 sections 4.1 and 4.2 recommend. RFC 9481 sets no minimum for either. | none named |
| CMP, PBMAC1 | It completes an exchange whose PBMAC1 key is 20 octets for HMAC-SHA-256 and one whose PBKDF2 PRF is HMAC-SHA-1; `/ca`'s parties ask for a key as long as the MAC's output and a SHA-2 PRF, limits of this lab's own. | none named |
| Merkle Tree certificates | Its validator reads only the outer signatureAlgorithm, so it accepts a TBSCertificate whose signature field names ML-DSA-44, which `/ca` refuses at section 7.2 step 1. | [bcgit/bc-java#2589](https://github.com/bcgit/bc-java/issues/2589): fixed on Bouncy Castle's main, the issue open (row 4.4h.27) |
| Merkle Tree certificates | It accepts an issuer naming the CA ID in a UTF8String, where TAI -08 section 4.1 makes the value a RELATIVE-OID; `/ca` refuses it at step 6. | none named |
| Merkle Tree certificates | It refuses a serial number of 0 at its own step 3 ("Serial number must be positive"), where -09's section 7.2 step 3 refuses only one below zero or above 2^64 - 1; `/ca` refuses it at step 4. | none named |

"None named" means the repository names no upstream report for it. Two kinds are not held by CI: the two tried on
2026-12-11 (recorded in their checklist rows, run by no step) and the one of `CertificateStatus.isVerified`, which the
checker prints without failing on; RFC 5752's attribute is read by the checker itself. Every other difference is
pinned in CI by a step or a test, and each of the three on Merkle Tree certificates fails its step if it goes away.

## Reproduce

Check out this repository at the commit that adds this card, with `submodules/bc-java`
(`git submodule update --init --depth 1 submodules/bc-java`), and run the job `enterprise-pki` of
[`ci.yml`](../../.github/workflows/ci.yml); each row above names the checklist rows that give its steps and the lines
they must print. The same comparisons are rows of the `/interop` page
([`interopMatrix.json`](../../services/webui-frontend/src/lib/interop/interopMatrix.json):
`pki-bouncy-castle-cms-composite`, `pki-bouncy-castle-cms-parallel`, `ca-bouncy-castle-hierarchies`,
`ca-bouncy-castle-cmp`, `ca-bouncy-castle-cmp-pbmac1`, `ca-bouncy-castle-mtc`, `ca-bouncy-castle-ocsp`,
`pgp-bouncy-castle` and `ca-xipki`).

## Licence

This card is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/); see [the cards' README](README.md#licence).
