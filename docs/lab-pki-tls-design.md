# Design: a PKI lab and a TLS 1.3 lab

**Status: written 2026-11-29.** Built the same day: the library of the first step of
section 7 (`services/webui-frontend/src/lib/pki/`, held to RFC 9881 Appendix C, checklist
rows 4.4f.1-4.4f.5), `/pki` with ML-DSA alone (rows 4.4f.6-4.4f.8), and then with the
composites, held to RFC 10073 Appendices D and E (rows 4.4f.9-4.4f.11), and `/tls` (rows
4.4g.1-4.4g.5). As built, `/tls` also authenticates the server with an ML-DSA certificate
(draft-ietf-tls-mldsa), runs the RFC 8448 check in its tests rather than on the page (the
page loads no vectors, as `/pki` does not), and the OpenSSL 3.5 demo of section 4.2 now
serves an ML-DSA chain that CI checks against /pki both ways. Both pages then offered what
they make as a CycloneDX 1.7 CBOM, held to the specification's schema and registry (step 5
of section 7; rows 4.3.12, 4.4f.12 and 4.4g.6). On 2026-12-13 `/tls` gained a handshake
through a HelloRetryRequest, held to RFC 8448 section 5 (section 4.1, item 7; rows 4.4g.34
to 4.4g.38). On 2026-12-25 its server could ask for a client certificate, checked for its
chain and its purpose, both ways with OpenSSL 3.5 and Go 1.27.5 (rows 4.4g.54 and 4.4g.55).
Since 2026-12-26 `/tls` is tabs of one route (row 4.3.20): four then, five since "Linux as shipped" (row 4.4m.3).
It proposes two pages for the web UI, `/pki` and `/tls`, and says what each would
compute, what it would be checked against, and what it would not claim. The order
of work is in section 7 and the questions still open are in section 8.

## 1. Why these two

Both VPN lanes here use post-quantum *key exchange*: ML-KEM-768 as an additional key
exchange in IKEv2 (RFC 9370) plus a PPK (RFC 8784) on the IPsec lane, and pre-shared
keys from arnika and from Rosenpass on the WireGuard lane.
Neither uses post-quantum *authentication* (see the
draft-ietf-ipsecme-ikev2-pqc-auth row of [`references.md`](references.md)). Two
pieces of the wider picture are not shown anywhere on the site:

- **Certificates.** ML-DSA in X.509 is RFC 9881 (October 2025), and composite ML-DSA,
  which pairs ML-DSA with a traditional signature in one certificate, is RFC 10073
  (published 2026-11-06).
- **TLS.** The hybrid groups of RFC 10024 (August 2026), `X25519MLKEM768` first among
  them, are how post-quantum key exchange is deployed on the web. This site's own TLS
  front end negotiates `X25519MLKEM768` with a client that offers it (checked from the
  development host with OpenSSL 3.5.8 on 2026-11-29; `SecP256r1MLKEM768` was refused).

Both can run entirely in the visitor's browser with libraries the page already
ships: `@noble/post-quantum` 0.7.1 (ML-KEM, and ML-DSA with a context string),
`@noble/curves` 2.4.0 (installed today as that package's dependency: X25519, P-256,
P-384, P-521, brainpoolP256r1, brainpoolP384r1, Ed25519, Ed448), `@noble/hashes`
(SHA-2, SHAKE, HKDF, HMAC), and the browser's WebCrypto for RSA (RSASSA-PKCS1-v1_5
and RSA-PSS).

## 2. Rules both pages follow

- **A simulation in the visitor's browser, labelled as one**, the way `/protocol-lab`
  carries "Simulation, not the running stack.". No backend endpoint, and no request
  but the page's own assets, which the enforced Content-Security-Policy already
  requires. Nothing is uploaded or saved; a file the visitor opens stays in the tab.
- **Every result says what it was checked against**: a known answer from an RFC, an
  independent implementation, or self-consistency only.
- Work that would hold the page for more than about 100 ms (RSA-4096 key generation,
  for one) runs in a Web Worker.
- Tests (vitest) hold the RFCs' known answers; both routes join the browser gates
  (`scripts/spa_tabs_smoke.py` reaches every menu link, `scripts/csp_smoke.py` every
  route) and get rows in `VERIFICATION_CHECKLIST.md`.

## 3. `/pki`: certificates signed with ML-DSA and composite ML-DSA

### 3.1 What the page does

1. **Builds a two-certificate chain in the tab**: a self-signed root and an end-entity
   certificate it signs, each with a chosen algorithm: ML-DSA-44, -65 or -87 (FIPS 204,
   with the identifiers and encodings of RFC 9881), or one of the 18 composite ML-DSA
   algorithms of RFC 10073 section 6.
2. **Shows each certificate as an ASN.1 tree** with byte sizes (TBSCertificate,
   subjectPublicKeyInfo, signatureAlgorithm, signatureValue), and a composite
   signature split into its ML-DSA part and its traditional part.
3. **Verifies the chain one check at a time**: the signature over the TBSCertificate,
   the issuer name against the issuer's subject, the validity period, and the issuer's
   basicConstraints and keyUsage; a composite subject key's traditional part against
   RFC 10073 section 4's encodings and as a key of its algorithm (since 2026-12-01). This is a minimal path validation, not the algorithm
   of RFC 5280 section 6, and the page says so.
4. **Breaks it on request**: flip a bit in the ML-DSA part or in the traditional part,
   swap in a part from another signature, or present the traditional part alone. Each
   must be rejected, and the page names the check that rejected it. The last case is
   the non-separability RFC 10073 section 9 describes: the traditional component signs
   a message representative that carries the composite's prefix and label, so it does
   not verify as a plain traditional signature over the certificate. As built, the page
   also presents the ML-DSA part alone (section 9.2.3: it was made with the Label as its
   context), and breaks either kind of chain the ways it breaks an ML-DSA one: a changed
   TBSCertificate, another root's key, a day after expiry, a swapped outer algorithm
   (for a composite, another composite with the same ML-DSA set, whose Label differs),
   and keyEncipherment.
5. **Opens a certificate file from the visitor's disk** (DER or PEM) and runs the same
   checks on it, in the tab.

### 3.2 How a composite signature is made (RFC 10073 sections 3.2 and 3.3)

The message representative is `M' = Prefix || Label || len(ctx) || ctx || PH(M)`,
where `Prefix` is the ASCII string `CompositeAlgorithmSignatures2025`, `Label` is the
algorithm's signature label (section 6), `len(ctx)` is one byte and `PH` is the
algorithm's pre-hash. ML-DSA signs `M'` with its own context set to `Label`; the
traditional algorithm signs `M'`; the signature value is the two concatenated, ML-DSA
first, at its fixed length (2420, 3309 or 4627 bytes for ML-DSA-44, -65 or -87;
section 4). Verification needs both.

### 3.3 Known answers

- **RFC 10073 Appendix E**: for each composite algorithm, and each ML-DSA parameter
  set alone, a public key `pk`, a self-signed certificate `x5c`, a private key `sk`
  (raw and PKCS #8), and two signatures over the message `The quick brown fox jumps
  over the lazy dog.`, one with an empty context and one with the context the appendix
  gives. The page must verify both, validate `x5c`, and make a new signature with `sk`
  that verifies.
- **RFC 10073 Appendix D**: examples of the message representative `M'`.
- **RFC 9881 Appendix C**: example private keys (seed, expanded and both), public keys
  and certificates for ML-DSA-44, -65 and -87. The page makes the seed consistency check
  of RFC 9881 section 8.2, so the inconsistent seed and expanded keys of C.4 must be
  refused as malformed. It uses pure ML-DSA only: section 8.3 rules HashML-DSA out of
  X.509.
- **Project Wycheproof** (`submodules/wycheproof`, rows 4.4f.13 and 4.4f.14): every case of
  its ML-DSA `verify`, `sign_seed` and `sign_noseed` files for the three sets, each run
  through the page's own functions. Every ML-DSA verification of the lab goes through one
  function, `verifyMlDsa`, so these cases hold all of them.

### 3.4 Coverage

The traditional components come from `@noble/curves` (ECDSA over P-256, P-384, P-521,
brainpoolP256r1 and brainpoolP384r1; Ed25519 and Ed448) and from WebCrypto (RSA-2048,
-3072 and -4096 with PKCS #1 v1.5 or PSS). Between them they cover the traditional
parts of all 18 algorithms of RFC 10073 section 6; each is confirmed against its
Appendix E vector (checklist row 4.4f.9) and to every case of its Project Wycheproof file
(row 4.4f.15). That run found noble's Ed25519 verification accepting, by ZIP 215, an
encoding RFC 8032 section 5.1.3 refuses; the lab passes `zip215: false`. RSA is verified by
the library's own RFC 8017 arithmetic, which is synchronous, and signed and made through
WebCrypto, which is not. Composite ML-KEM
(draft-ietf-lamps-pq-composite-kem, in the RFC Editor queue on 2026-11-29) waits for
its RFC.

### 3.5 Not in scope

Revocation (CRLs, OCSP), name constraints, certificate policies, cross-certification
and the running of a CA. The page does not advise which algorithm to use. `/ca` now
runs a CA of three tiers and publishes a CRL
([`lab-enterprise-pki-design.md`](lab-enterprise-pki-design.md)); the rest are candidates
there.

## 4. `/tls`: the TLS 1.3 key schedule with `X25519MLKEM768`

### 4.1 What the page does

1. **Runs the TLS 1.3 key schedule** (RFC 9846 section 7.1; RFC 9846 obsoletes RFC 8446)
   one step at a time: the early secret, `Derive-Secret(., "derived", "")`, the handshake
   secret as `HKDF-Extract` of the shared secret, the client and server handshake traffic
   secrets over the transcript hash, the master secret, the application traffic secrets
   and the Finished keys.
2. **First with X25519, reproducing RFC 8448 section 3** (the simple 1-RTT handshake)
   byte for byte: its private keys, ClientHello and ServerHello are the inputs, and each
   secret it prints is a known answer. RFC 8448's traces were made for RFC 8446;
   reproducing them with RFC 9846's schedule checks that the schedule did not change.
3. **Then with `X25519MLKEM768`** (RFC 10024 section 4): the client share is the
   ML-KEM-768 encapsulation key (1184 bytes) followed by the X25519 share (32), 1216
   bytes; the server share is the ML-KEM-768 ciphertext (1088) followed by its X25519
   share (32), 1120 bytes; and the shared secret is the ML-KEM shared secret followed by
   the X25519 one, 64 bytes, which takes the place of X25519's 32 bytes as the input to
   `HKDF-Extract`. The page shows where each byte goes.
4. **Shows the aborts**, each with a crafted share: the server's encapsulation key check
   (FIPS 203 section 7.2) and a ciphertext of the wrong length, both `illegal_parameter`
   (RFC 10024 section 4.2), and an all-zero X25519 output (RFC 9846 section 7.4.2, after
   RFC 7748 section 6).
5. **Says what it cannot show**: which group the visitor's own connection to this page
   used. Browsers expose no API for it, and the TLS front end (Caddy) offers no
   placeholder or log field for it. The page can give only the dated check of section 1.
6. **Runs a handshake authenticated by an external PSK** in psk_dhe_ke mode over each of
   the three hybrids (`src/lib/tls/psk.ts`, `src/lib/tls/pskHandshake.ts`, the section
   "An external PSK with a hybrid group", `/tls?tab=psk`): the key schedule's first input is
   the PSK, which gives the Early Secret and the binder key ("ext binder"), and its second
   the hybrid secret (RFC 9846 section 7.1, drawn for a hybrid in RFC 9954 section 3.3);
   the binder is an HMAC over the ClientHello truncated before its binders (RFC 9846
   section 4.3.11 and its PSK Binder subsection); the server sends no certificate. The
   PSK is a fixed configured value, the SHA-256 of a published sentence, printed on the
   page as public; nothing takes a key from a key manager. The section says what each
   secret depends on and who could compute the client's application key with some of the
   PSK, the ML-KEM secret and the ECDH secret, and breaks the run six ways (checklist rows
   4.4g.27 to 4.4g.29).
7. **Runs a handshake through a HelloRetryRequest** (`src/lib/tls/helloRetry.ts`,
   `src/lib/tls/helloRetryHandshake.ts`, the section "A handshake through a
   HelloRetryRequest", `/tls?tab=retry`): the client's first ClientHello carries no share for the
   group the server takes; the server answers with a HelloRetryRequest, a ServerHello whose
   random is the SHA-256 of "HelloRetryRequest", that names the group (RFC 9846 sections
   4.2.3 and 4.2.4); the client checks it and sends its ClientHello again, changed only as
   RFC 9846 section 4.2.2 lists for a ClientHello sent after a HelloRetryRequest. The
   transcript is not started again: the first ClientHello stays in it as message_hash, a
   synthetic message of type 254 that carries its hash (RFC 9846 section 4.1). The page's
   server keeps that hash in a cookie with the group and an HMAC (RFC 9846 section 4.3.2
   describes such a cookie; the format is the page's own) and rebuilds message_hash from
   it. The groups are the four of the main handshake and P-256
   and P-384 alone. Where the group choice's outcome is a HelloRetryRequest, a button runs
   that retry here. Seven ways of breaking it: three are RFC 9846's with their alerts (a
   second HelloRetryRequest, unexpected_message; a retry for a group already shared or not
   listed, illegal_parameter); three stop the page's server at the second ClientHello with
   illegal_parameter, the page's choice where RFC 9846 names no alert; and a server that
   hashes the first ClientHello itself is stopped by the client at the CertificateVerify
   (checklist rows 4.4g.34 to 4.4g.37).

### 4.2 Known answers, and their limit

- The X25519 run is checked against RFC 8448 section 3, and X25519 itself against
  RFC 7748 section 5.2.
- **RFC 10024 has no test vectors.** The hybrid run is checked by self-consistency (the
  client's and the server's sides, computed separately, reach the same secrets), by the
  sizes and order of RFC 10024 section 4, and by its components: ML-KEM-768 is already
  cross-checked against liboqs on `/pqc`. It is also checked against OpenSSL 3.5
  (`services/pqc-tls-demo/Dockerfile.openssl35-native`, checklist row 4.4g.9) and against
  Go 1.27's crypto/tls (`tools/tls/go_keylog_server.go`, row 4.4g.11), Botan 3.14.1
  (`tools/tls/botan_keylog_server.cpp`, row 4.4g.14), Erlang/OTP 29's ssl
  (`tools/tls/erlang_keylog_server.escript`, row 4.4g.15), GnuTLS 3.8.14's gnutls-serv
  (`tools/tls/gnutls_keylog_server.sh`, row 4.4g.16), NSS 3.135's selfserv (CI job `nss`,
  row 4.4g.18), a wolfSSL 5.9.6 server (`tools/tls/wolfssl_keylog.c`, CI job `wolfssl`,
  row 4.4g.30) and, ahead of Botan 3.15.0, the commit of Botan's master that adds ML-DSA
  to its TLS (the same server, row 4.4g.17, a pre-release check to be moved to the 3.15.0
  tag once that is released). The page's
  code sends a ClientHello to the server and reads its ServerHello. The handshake
  traffic secrets it computes from that ServerHello must be the ones the server writes to
  its key log. A key log gives traffic secrets, not the shared secret, but those secrets
  depend on every byte of it: a part out of order, or of the wrong length, would show.
  With Erlang, GnuTLS, NSS, wolfSSL and Botan's master the test goes on past the
  ServerHello (`serverFlight.test.ts`): it opens the server's protected flight, checks its
  ML-DSA CertificateVerify and Finished with the page's functions, sends a Finished the
  server accepts and one line of application data, and opens the server's answer, so both
  application traffic keys are used as the server derived them. The few lines of record
  protection this needs are in `src/lib/tls/record.ts`, which since 2026-12-29 the page
  uses too: its first tab seals the messages and a line of data and opens them (row 4.4g.58).
  Erlang's ML-KEM and ML-DSA are the OpenSSL it links; GnuTLS's are leancrypto's, built
  into Fedora's libgnutls, and its ECDH is Nettle's; NSS's are libcrux's, in its freebl;
  wolfSSL's, its ECDH and its TLS are wolfCrypt's own; Botan links no other cryptography
  library, its primitives and its TLS being its own. So the handshake is completed against
  post-quantum arithmetic that is not OpenSSL's from leancrypto, libcrux and wolfCrypt, and
  from Botan in a pre-release build. The servers also log differently, which the runs pin:
  GnuTLS, NSS, wolfSSL and Botan log the exporter secret as well, and have logged all their
  secrets before the client's Finished (wolfSSL derives the exporter secret only in a build
  with its keying material exporter, which the job's build has); Erlang logs its
  application traffic secrets only once it has that Finished. NSS's selfserv serves the TLS
  demo's chain, so the test also checks a CertificateVerify with mldsa44 and a Certificate
  message of two certificates, the end entity and the root; wolfSSL serves `/pki`'s
  ML-DSA-87 end entity and its root, so mldsa87 is checked too.
- The page's server side meets a client too: wolfSSL 5.9.6's (`clientFlight.test.ts`,
  row 4.4g.31). For each hybrid the client offers that group alone and trusts only the root
  of a chain `/pki` makes for the run, its end entity ML-DSA-44, -65 or -87; the page's
  server functions, as `runHandshake`'s server uses them, read its ClientHello and answer
  it, and the test seals that flight and checks the client's Finished and line. wolfSSL
  verifies the chain and the CertificateVerify, and every secret it logs is the page's;
  given another root it refuses with unknown_ca, and given a changed CertificateVerify with
  decrypt_error, which RFC 9846 section 4.5.2 requires.
- The handshake through a HelloRetryRequest is checked against RFC 8448 section 5, byte for
  byte: its HelloRetryRequest and both ClientHellos, read and written back; the second
  ClientHello made from the first by the three changes the trace's client made; the
  transcript with message_hash; and every secret, key, IV and Finished value (row 4.4g.34).
  Its retry is to P-256 alone, with a cookie the page copies and does not read. The page's
  own cookie, the hybrids and each end's refusals are held by OpenSSL 3.5 in the CI job
  `tls-demo`, both ways: its s_server, keeping state and with `-stateless`, retries the
  page's client to each of five groups and logs the page's secrets, and its s_client is
  retried by the page's server, verifies the page's flight and logs the page's secrets;
  what the page's ends refuse, OpenSSL's refuse with the same alerts, but for a second
  ClientHello with a new random, which OpenSSL's server takes, and a server without
  message_hash, which its client answers with bad_record_mac where the page, having no
  record layer on that tab, stops at the CertificateVerify (row 4.4g.36). Go's crypto/tls reaches the
  same handshake secrets through a retry (row 4.4g.38).
- The PSK branch of the schedule is checked against RFC 8448 section 4, the resumed
  handshake in psk_dhe_ke mode over X25519, byte for byte: the PSK from section 3's
  resumption secret and its ticket's nonce, the Early Secret, the binder key, the binder,
  the ClientHello with its binder and every later secret (row 4.4g.27). Its PSK is a
  resumption PSK ("res binder"); no RFC has a trace of an external one, so the external
  label is held by OpenSSL 3.5 in the CI job `tls-demo`: given the same PSK, its
  s_server takes the page's binder over each hybrid, completes the handshake with the
  page's code, logs the page's secrets, and refuses the four broken ClientHellos the
  page's own server refuses with the same alerts (row 4.4g.28).
- Each check on a peer's share is held to Project Wycheproof (`submodules/wycheproof`,
  checklist row 4.4g.10): every case of its P-256 and P-384 files with points in TLS's
  encoding, its X25519 file and its ML-KEM-768 and ML-KEM-1024 encapsulation and
  decapsulation files, each run through the function the page runs for that step. Where
  Wycheproof leaves a primitive latitude ("acceptable"), the page is held to TLS 1.3: a
  compressed point and an all-zero X25519 output end the handshake.

### 4.3 Not in scope

Certificates inside the handshake (`/pki` covers certificates),
resumption PSKs and their tickets, 0-RTT, RFC 9973's certificate together with an external
PSK (OpenSSL 3.5 does not implement it, so CI could not check it), RFC 9258's imported PSKs,
and a HelloRetryRequest in a handshake with a PSK, whose binder covers the retried
transcript.
`SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, which have the same structure with the ECDHE
share first, were added after the first steps, with the P-256 and P-384 checks of RFC 9846
section 4.3.8 (ECDHE parameters). The handshake does not run the pure ML-KEM groups of
draft-ietf-tls-mlkem until it is an RFC; the group choice names MLKEM768 and MLKEM1024 with their
code points because NCSC's server list has them, and models OpenSSL 3.5's group tuples as its
manual documents them (row 4.4g.21).

## 5. Key management

Key delivery and key management between nodes (ETSI GS QKD 014 and 020) is not designed
here. It gets its own design.

## 6. Licensing of the known answers

The RFCs are IETF Documents under the IETF Trust's Legal Provisions (TLP 5.0, effective
2015-03-25, corrected 2021-09-21). Section 4 of the TLP licenses their Code Components
under the Revised BSD License, whose text an extracted component must carry, and the
Trust's list of Code Components (version 3.0) names JSON, ASN.1 structures and tables
of values among them. RFC 10073's Appendix E is JSON; RFC 9881's examples are encoded
ASN.1 structures; RFC 8448's traces are values in hexadecimal. RFC 8448 calls the
licence the "Simplified BSD License", the name the Trust's 2021 correction says was
wrong: the text was always the Revised BSD License. A vector copied into this
repository therefore keeps its RFC's copyright notice and the Revised BSD text, and
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) lists it. That is a reading of the
TLP, to be confirmed before the first vector is copied.

Certificates from the IETF Hackathon's `pqc-certificates` repository are not copied.
They come from many contributors under that repository's IETF Trust notice, and the
RFCs' own vectors are enough for the tests. A visitor can open one from disk instead
(section 3.1).

## 7. Order of work

1. A DER encoder and decoder for the part of X.509 the page needs, in TypeScript, tested
   against the RFC 9881 examples. No new dependency. **Done 2026-11-29**, with the ML-DSA
   key and certificate checks of step 2's library (`src/lib/pki/`).
2. `/pki` with ML-DSA alone (RFC 9881 Appendix C), then the composites (RFC 10073
   Appendices D and E), then the tamper checks and opening a file. **Done (2026-11-29)**:
   first ML-DSA alone with its tamper checks and opening a file, then the composites.
3. `/tls` with X25519 (RFC 8448 section 3), then `X25519MLKEM768`, then the aborts.
   **Done (2026-11-29).**
4. The browser gates, the checklist rows, [`webui-pages.md`](webui-pages.md) and the
   changelog. **Done**, with each page's pull request.
5. A CycloneDX 1.7 CBOM of what each page makes (`src/lib/cbom/cbom.ts`): the algorithms,
   named by the specification's Cryptography Registry, the certificates and their public
   keys, the TLS protocol for `/tls`, and the libraries that implement each algorithm; no
   private key or secret, and no date by which anything is to be replaced. Validated in the
   tests against the specification's JSON schema, from a submodule pinned to tag 1.7.2.
   **Done (2026-11-29).**

Each step is its own pull request, with its tests.

## 8. Open questions

- Copy the RFC vectors into the repository with their notices (section 6), or fetch them
  when the tests run? **Copied** (RFC 9881's and RFC 10073's, each with its notice).
- Make `@noble/curves` a direct dependency, pinned to the 2.4.0 already installed
  through `@noble/post-quantum`? **Done**, pinned to 2.4.0.
- How long RSA-4096 key generation takes in a tab (to be measured), and whether the page
  offers it or starts from a key it makes once. **The page offers it**, and makes a new
  key each time; the time is measured in checklist row 4.4f.11.
- Whether an interoperability check against OpenSSL 3.5 for the hybrid schedule is
  feasible (section 4.2). **Done**: the handshake traffic secrets against the server's key
  log, for each of the three hybrids (checklist row 4.4g.9).
