# Design: diagrams that replay what `/pki`, `/tls` and `/ca` compute

**Status: written 2026-11-30.** Steps 2 to 4 of section 8 are built: `/tls` replays its handshake with the parts
of section 7 (checklist rows 4.3.13 and 4.4g.7), `/ca` its hierarchy (row 4.4h.10) and its CMP exchange (row
4.4h.12), and `/pki` offers no WebM or GIF until its figure replays. `/pgp` (RFC 9980), built after this
design, replays its exchange between Alice and Bob with the same parts (row 4.4i.7), and `/dnssec` (RFC 4035,
and RFC 5155 for a zone signed with NSEC3) replays its validation of a zone from the DS the same way (rows 4.4j.3 and 4.4j.8).
It proposes one kind of figure for three pages
that are built, [`/pki`, `/tls`](lab-pki-tls-design.md) and [`/ca`](lab-enterprise-pki-design.md),
and for step 3 of the enterprise design, the ML-KEM certificate by CMP, which is being
built: a diagram of the parts each page computes with, lit step by step as the page replays
what it computed. It says what each figure would draw, the rules every figure follows, the
parts they share, and how they would be checked. The order of work is in section 8.

## 1. Why

- `/e2e` draws its architecture (the key managers, arnika, Rosenpass, WireGuard and the
  tunnel) and lights each part as its simulator runs the step. Its figure follows what the
  run did, not the step number alone: in a mode without QKD, the QKD path stays dark. That
  figure is the page's PNG and GIF export target.
- `/pki`, `/tls` and `/ca` show their results as tables and panels only; their designs
  asked for no figure. A reader sees the checks, but not which party computed what, in
  which order, and where a broken run stopped.
- Their export toolbars offer WebM and GIF, because `animated` defaults to true, but
  nothing on these pages moves: a capture of one is a still picture.

## 2. Rules every figure follows

1. **The page computes first, the figure replays.** Each step lights only what the run
   computed in that step, the rule `/e2e`'s figure follows. A broken run stops at the step
   whose check failed, marked with that check's name, the name the page's table shows.
2. **What runs in the page is drawn solid**: the libraries the page calls, by name.
   `@noble/post-quantum` (ML-KEM, ML-DSA), `@noble/curves` (X25519, ECDSA, EdDSA),
   `@noble/hashes` (SHA-2, SHA-3, HKDF), `@noble/ciphers` (AES) and the browser's
   WebCrypto (RSA).
3. **What checks the same code in CI is drawn dashed, in a lane of its own**, labelled as
   what it is: CI checks objects this code makes from fixed seeds, not the run on the
   screen. The lane holds OpenSSL 3.5 in the TLS demo's image (CI job `tls-demo`) and
   Bouncy Castle 1.87 built from `submodules/bc-java` (CI job `enterprise-pki`), and
   later pkilint, cfssl and strongSwan's `pki` when they join. Each names its CI job and
   its checklist row.
4. **Nothing is drawn as connected to the running stack.** These pages compute in the
   browser. The IPsec and WireGuard lanes authenticate with pre-shared keys, as the guide
   on `/e2e` says. No figure here draws a QKD key or a key manager.
5. **Controls**: Play, Pause, Step, Reset and a speed. The replay's timer stops when the
   tab is left. Every control is reachable from the keyboard. The current step is also
   one line of text, read out as it changes, so the figure is not the only place it is
   said.
6. **Exports**: the figure is the page's PNG target. WebM and GIF are offered only on a
   page that has a replay; a page without one passes `animated={false}` to the toolbar,
   and a test holds it there.

## 3. `/tls`: the handshake as a sequence

- Two lanes, the client and the server, both in this tab. The messages come in the order
  the run records them:
  - ClientHello, whose key share is 1,216 bytes, ML-KEM-768's encapsulation key of 1,184
    then X25519's 32, the order of RFC 10024 section 4;
  - ServerHello, whose share is 1,120 bytes, the ML-KEM ciphertext of 1,088 then X25519's
    32;
  - EncryptedExtensions, Certificate (the ML-DSA chain), CertificateVerify and the
    server's Finished;
  - the client's Finished.
- Beside the lanes, the key schedule of RFC 9846 section 7.1: the early secret, the
  handshake secret, the main secret and the traffic keys. Each lights when the message
  that lets it be derived is replayed.
- Each of the page's six ways of breaking the handshake stops the replay at the message
  where the check fails, with the alert and the side that sent it.
- The run with X25519 alone, which reproduces RFC 8448 section 3, replays the same way.

## 4. `/ca`: the hierarchy as an architecture

- The root CA, the intermediate CA, the issuing CA and the end entity in a column, each
  box with its algorithm.
- Requests (PKCS #10, RFC 2986) go up, and certificates come down. The issuing CA
  publishes its CRL to a box for the relying party.
- Path validation then lights from the root down, tier by tier, as RFC 5280 section 6.1
  processes each CA. The end entity's revocation check, as section 6.3.3 checks a complete
  CRL, comes last.
- Each of the page's ways of breaking the hierarchy turns the tier it fails red, with the
  failing check's name.

## 5. CMP, for the ML-KEM certificate

Step 3 of the enterprise design is drawn with the same parts from the start:

- **The four messages.** A sequence between the end entity and the issuing CA:
  - `cr`, with proof of possession by `subsequentMessage` `encrCert`, protected with the
    end entity's ML-DSA signature;
  - `cp`, the certificate inside an EnvelopedData with one KEMRecipientInfo;
  - `certConf`, its certHash computed with the pre-hash the certificate's signature algorithm names, or, for ML-DSA, which names none, with SHA-512 named in `hashAlg` (RFC 9810 section 5.3.18);
  - `pkiconf`.
- **Inside `cp`, and back on the end entity's side**, the steps
  `src/lib/pki/cms.ts` names: ML-KEM encapsulation, HKDF with SHA-256 over
  CMSORIforKEMOtherInfo, AES key wrap and AES-CBC. The end entity runs them in reverse.
- **The three strengths.** ML-KEM-512, -768 and -1024, each in the tests and the gates.

## 6. `/pki`: the chain as a flow

- The root's key and its self-signature, then the end entity's key and the certificate
  the root issues it, then the checks in the order the page runs them.
- A composite runs in two lanes, the ML-DSA part and the traditional part. The signature
  passes only if both pass, over RFC 10073's message representative M'.

## 7. The parts, and how they are checked

- **The components** (`src/components`):
  - a replay hook (the steps, a cursor, a timer and a speed, cleared when the page
    unmounts);
  - a sequence diagram (lanes, messages, the cursor and the failure mark);
  - a flow diagram (boxes, edges, the cursor and the failure mark).
- **The steps.** One module of pure functions turns each page's result into steps. Unit
  tests hold it to the page's own results: every step of a good run is lit in order, and
  a broken run ends at the failing check.
- **The gates.**
  - The every-tab gate presses Play, Step and Reset, and checks that leaving the tab
    stops the timer.
  - The layout sweep runs at 320, 375, 768 and 1280 px.
  - The CSP gate runs every route.
  - The exports give a PNG of the figure, and WebM and GIF only where the page replays.
- **The checklist rows** come with each step's pull request.

## 8. Order of work

1. This design, with the roadmap's corrections.
2. `/tls` with the parts of section 7, and `animated={false}` on `/pki` and `/ca` until
   they replay.
3. `/ca`'s hierarchy.
4. Step 3 of the enterprise design (CMP), drawn with the same parts from the start.
5. `/pki`'s chain.

Each step is its own pull request, with its tests, its gates and its checklist rows.

## 9. Not in scope

- No capture of real traffic. `/tls` cannot see the group of the visitor's own connection
  to this page, as it already says.
- No figure of the QKD lanes on these pages: `/e2e` and `/protocol-lab` draw those.
- No claim that a library on the dashed lane checked the run on the screen.
