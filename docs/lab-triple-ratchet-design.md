# Design: a Triple Ratchet lab (PQXDH, the Double Ratchet and SPQR)

**Status: written 2026-11-29, not built.** It proposes one page for the web UI, `/ratchet`,
which animates an end-to-end architecture of another party, Alice to Bob, and computes
every step of it in the browser: Signal's public-domain specifications of PQXDH, the
Double Ratchet, the Sparse Post-Quantum Ratchet (SPQR) and the ML-KEM Braid, combined as
the Triple Ratchet. It says what the page would compute, what it would be checked against,
and what it would not claim. The order of work is in section 8 and the questions still
open are in section 9.

## 1. Why this one

The site's pages show this testbed's own architecture: QKD and post-quantum key exchange
feeding VPN tunnels (`/e2e`, `/vpn`), and published QKD networks (`/protocol-lab`). None
shows the other common shape of end-to-end protection, two people's devices ratcheting
keys for every message with no shared infrastructure but a server that stores messages.

The Triple Ratchet is the most dynamic of the candidates looked at on 2026-11-29, and the
least shown elsewhere:

- **Public specifications**, each "hereby placed in the public domain": PQXDH (revision 3,
  2023-05-24, last updated 2024-01-23), the Double Ratchet (revision 4, 2025-11-04, whose
  section 5 is SPQR and section 6 the Triple Ratchet), the ML-KEM Braid (revision 1,
  2025-02-21, last updated 2025-09-26) and XEdDSA (revision 1, 2016-10-20).
- **Peer-reviewed analysis**: PQXDH in ProVerif and CryptoVerif (Bhargavan, Jacomme,
  Kiefer and Schmidt, USENIX Security 2024); the Triple Ratchet itself (Dodis, Jost,
  Katsumata, Prest and Schmidt, "Triple Ratchet: A Bandwidth Efficient Hybrid-Secure Signal
  Protocol", Eurocrypt 2025, IACR ePrint 2025/078); and Auerbach et al., USENIX Security
  2025.
- **Deployed**: Signal announced SPQR, on an incremental ML-KEM-768, on 2025-10-02.
- **Not shown computed elsewhere**: the interactive pages found on 2026-11-29 animate the
  Double Ratchet alone or PQXDH alone, or draw SPQR without computing it. None computed
  the Braid's chunks or the two ratchets side by side.

The other candidates, kept for later pages: OpenPGP's post-quantum keys (RFC 9980, whose
Appendix A gives intermediate values), MLS with post-quantum cipher suites
(draft-ietf-mls-pq-ciphersuites-08, in IETF Last Call until 2026-12-03), and SSH's
`mlkem768x25519-sha256` (RFC 10042), which is close to what `/tls` already shows. Apple's
iMessage PQ3 is not among them: we found no byte-level specification of it.

## 2. Rules the page follows

Those of [`lab-pki-tls-design.md`](lab-pki-tls-design.md) section 2: a simulation, labelled
as one before anything is shown; both people's devices in the one tab; no request but the
page's own assets; keys made from fresh random bytes and kept nowhere; every result says
what it was checked against; long work in a Web Worker; tests hold the known answers, the
route joins the browser gates and gets rows in `VERIFICATION_CHECKLIST.md`.

And four of its own, stated on the page:

- **An instance of the specifications, not of Signal.** PQXDH names its KEM as a
  parameter, with CRYSTALS-Kyber-1024 as the example; the page uses ML-KEM-1024 (FIPS 203),
  so it does not claim that any deployed client would accept its messages. The page is not
  affiliated with or endorsed by Signal, and shows no Signal logo.
- **Where the specifications leave a value open, the page names the value it chose**:
  `SPQR_PROTOCOL_INFO`, `TR_PROTOCOL_INFO` and `MAX_SKIP` are referenced but not given.
- **Where they disagree, the page says which reading it takes** (section 5).
- **No code of the reference implementations is read or copied.** libsignal and the SPQR
  repository are AGPL-3.0; the page is written from the specifications and FIPS 203.

## 3. What the page shows

- **Bob publishes a prekey bundle**: his identity key (X25519), a signed prekey and a
  signed post-quantum prekey (ML-KEM-1024), signed with XEdDSA under the identity key,
  and optionally a one-time prekey.
- **Alice runs PQXDH**: three or four X25519 agreements and one ML-KEM encapsulation,
  ML-KEM-1024 (the strength of the specification's example) or ML-KEM-768 (the strength
  SPQR uses), as the reader picks; `SK = KDF(DH1 || DH2 || DH3 [|| DH4] || SS)`, the KDF being HKDF with the
  32-byte prefix F of 0xFF bytes, a zero salt and the info string the specification
  builds from its parameters; the associated data is the two identity keys.
- **Two lanes from SK, side by side**:
  - the Double Ratchet: an X25519 ratchet step whenever the direction changes, chain keys
    advanced per message (KDF_RK and KDF_CK);
  - SPQR: epochs of the ML-KEM Braid on ML-KEM-768, whose header (the 32-byte seed and the
    hash of the encapsulation key, 64 bytes), encapsulation-key vector (1,152 bytes) and
    two ciphertext parts (960 and 128 bytes) travel as 32-byte erasure-coded chunks, one
    per message, each epoch's key folded into the SPQR root key.
- **Each message's key** combines the two lanes' message keys (the Triple Ratchet's
  hybrid KDF), and the message is encrypted with the specification's recommended
  construction.
- **The animation**: messages crossing between Alice and Bob, each carrying a Double
  Ratchet header and one Braid chunk; per lane, the epoch and the chains advancing; which
  keys are current. Run, Pause and Step, at the pacing the other simulators use.
- **The cost**: the bytes each message carries for its chunk and the number of messages
  an epoch takes, at each chunk size the reader picks, beside what an unchunked exchange of
  the whole key and ciphertext would add to one message.
- **What a reader can change**:
  - drop a message: the erasure code still completes the epoch from the chunks that
    arrive, and the Double Ratchet keeps the skipped message keys up to `MAX_SKIP`;
  - deliver out of order;
  - expose a device's state at a chosen message: the page marks which earlier and later
    messages that state decrypts, and from which message on the conversation is safe
    again (post-compromise security), for the Double Ratchet alone and for the Triple
    Ratchet;
  - record the traffic and later break X25519 (a quantum attacker who stores now and
    decrypts later): the page marks what the Double Ratchet alone loses and what the post-
    quantum epochs keep.

## 4. Computed with what

All of it with libraries the page already ships: `@noble/post-quantum` 0.7.1 (ML-KEM-768
and ML-KEM-1024, with deterministic encapsulation from a given message), `@noble/curves`
2.4.0 (X25519 and Ed25519 points), `@noble/hashes` 2.4.0 (SHA-2, SHA-3, HKDF, HMAC) and
`@noble/ciphers` 2.4.0 (AES-CBC). Three parts are written here:

- **XEdDSA** (the specification's revision 1), on `@noble/curves`' point arithmetic. Checked
  by its defining property: an XEdDSA signature verifies as an Ed25519 signature under the
  Edwards form of the Montgomery public key.
- **The incremental ML-KEM encapsulation** the Braid needs (its first part from the header
  alone, the second once the vector arrives), from FIPS 203's arithmetic. Checked against
  `@noble/post-quantum`: for the same 32-byte message, the two parts joined are byte for
  byte the ciphertext of a whole encapsulation, and the shared secrets are equal; and
  against NIST's ACVP vectors for ML-KEM-768 encapsulation.
- **A Reed-Solomon erasure code over GF(2^16)**, the code the Braid recommends: any k of
  its n chunks rebuild the message; the field's arithmetic checked exhaustively where it
  can be.

The specifications publish no test vectors, and none is taken from the AGPL code. What is
held to known answers is each component: X25519 (RFC 7748), HKDF (RFC 5869), HMAC-SHA-256
(RFC 4231), AES-CBC (NIST SP 800-38A) and ML-KEM (NIST ACVP). The protocol itself is held
to its own agreement: both ends derive the same keys at every step, every message decrypts
on the receiving side and on no other key, and the scenarios of section 3 give the sets of
decryptable messages the specifications' security properties predict.

## 5. Where the specifications are silent or disagree

Found on reading them on 2026-11-29; each is stated on the page with the choice made.

- **`SPQR_PROTOCOL_INFO`, `TR_PROTOCOL_INFO` and `MAX_SKIP`** have no values. The page uses
  its own labelled strings and a skip limit of its own, shown beside the keys they produce.
- **The chain-key KDF of SPQR**, as we read the Double Ratchet specification, is described
  in two places with different inputs (its recommended instantiations and its SPQR
  section).
  The page follows the SPQR section and names the other.
- **The Braid's hash of the encapsulation key** is written as SHA3-256 over the seed then
  the vector, the reverse of FIPS 203's H(ek) over the vector then the seed. A standard
  decapsulation agrees with the incremental encapsulation only if the latter uses FIPS
  203's order, so the page uses FIPS 203's and says so.
- **The KEM of PQXDH** is a parameter whose example is the pre-standard Kyber; the page
  uses ML-KEM-1024 and builds the info string with that name.

## 6. Not in scope

Multi-device sessions (Sesame), sealed sender, groups, prekey distribution by a server,
any network, and other messengers' protocols. No claim that the page's messages would be
accepted by any deployed client, and no comparison of products.

## 7. Gates and checklist

- Unit tests (vitest): each component's known answers; both ends agreeing at every step;
  the incremental encapsulation equal to the whole one; the erasure code's any-k-of-n; the
  scenarios' sets of decryptable messages.
- Page tests: the banner and its four statements of section 2 before any control; no
  request; no "validated", "certified", "compliant" or "approved"; registration in the
  sidebar and the router.
- The browser gates: every control of the page in the all-tabs gate, nothing left running
  when it is left, the exports read back; the Content-Security-Policy gate; the layout
  sweep at four widths.
- Rows in `VERIFICATION_CHECKLIST.md`, and a CBOM of the session's algorithms as `/pki` and
  `/tls` offer theirs.

## 8. Order of work

1. The components: XEdDSA, the incremental ML-KEM encapsulation, the erasure code, each
   with its checks.
2. PQXDH and the Double Ratchet, with both ends agreeing.
3. SPQR and the Braid, then the Triple Ratchet's combination.
4. `/ratchet` with the animation and the controls of section 3.
5. The gates, the checklist rows, [`webui-pages.md`](webui-pages.md) and the changelog,
   and a new group in the `/e2e` guide for other parties' end-to-end architectures, which
   later pages (OpenPGP, MLS) would join.

Each step is its own pull request, with its tests.

## 9. Open questions

- `MAX_SKIP`'s value, and the strings chosen for the two undefined protocol constants
  (section 5).
- Which chunk sizes the cost of section 3 offers besides the 32 bytes of Signal's
  example.

## Sources (read 2026-11-29)

- PQXDH: <https://signal.org/docs/specifications/pqxdh/>
- The Double Ratchet: <https://signal.org/docs/specifications/doubleratchet/>
- The ML-KEM Braid: <https://signal.org/docs/specifications/mlkembraid/>
- XEdDSA: <https://signal.org/docs/specifications/xeddsa/>
- Signal's announcement of SPQR (2025-10-02): <https://signal.org/blog/spqr/>
- Bhargavan, Jacomme, Kiefer and Schmidt, USENIX Security 2024:
  <https://www.usenix.org/conference/usenixsecurity24/presentation/bhargavan>
- The Triple Ratchet, Eurocrypt 2025: <https://eprint.iacr.org/2025/078>
- Auerbach et al., USENIX Security 2025:
  <https://www.usenix.org/conference/usenixsecurity25/presentation/auerbach>
- FIPS 203; RFC 7748; RFC 5869; RFC 4231; NIST SP 800-38A; RFC 9980; RFC 10042;
  draft-ietf-mls-pq-ciphersuites-08.
