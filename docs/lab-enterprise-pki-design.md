# Design: an enterprise PKI lab

**Status: written 2026-11-29; steps 1 and 2 of section 8 built 2026-11-29, and step 3's parts,
with their known answers, 2026-11-30; step 3's exchange, its page and Bouncy Castle's check of
it are built, and, 2026-12-01, the page's check of the exchanges Bouncy Castle makes. A CMP
exchange protected with PBMAC1, for an end entity without a certificate, was built 2026-12-13
(section 14).** It proposes one page for the web UI, `/ca`,
which takes the certificates of [`/pki`](lab-pki-tls-design.md) from a root and one end
entity to the shape an organisation runs: three tiers of CA, certification requests,
revocation lists, an encryption certificate for an ML-KEM key, and a model of Merkle Tree
Certificates. It says what the page would compute, what each result would be checked
against, and what it would not claim. The order of work is in section 8 and the questions
still open are in section 9.

## 1. Why

`/pki` makes a self-signed root and one end entity, signed with ML-DSA (RFC 9881) or
composite ML-DSA (RFC 10073), and checks them one rule at a time. An organisation's PKI
differs in five ways that the site does not show:

- **Tiers.** A root kept offline, an intermediate (policy) CA and an issuing CA, each
  constrained by basicConstraints, keyUsage and pathLenConstraint (RFC 5280).
- **Requests.** Subjects send PKCS #10 certification requests (RFC 2986), signed with the
  key they ask a certificate for, which is how a signature key proves possession.
- **Revocation.** CAs publish certificate revocation lists (RFC 5280 section 5); with
  ML-DSA the list's signatureAlgorithm is the explicit ML-DSA identifier with its
  parameters absent and an empty context (RFC 9881 section 3), and HashML-DSA is not to be
  used in certificates that sign CRLs (RFC 9881 section 8.3).
- **Encryption certificates.** A certificate for an ML-KEM public key is RFC 9935 (keyUsage,
  if present, keyEncipherment alone). A KEM key cannot sign a request, so RFC 9935 leaves
  proof of possession to the enrolment protocol.
- **Merkle Tree Certificates.** The PLANTS working group's draft replaces the CA's
  signature on each certificate with an inclusion proof into a signed, cosigned issuance
  log, which keeps large post-quantum signatures out of the TLS handshake
  (draft-ietf-plants-merkle-tree-certs-09, 2026-12-02).

## 2. Rules the page follows

The rules of [`lab-pki-tls-design.md`](lab-pki-tls-design.md) section 2: a simulation in
the visitor's browser, labelled as one before anything is shown; no backend endpoint and
no request but the page's own assets; keys made in the tab and kept nowhere; every result
says what it was checked against (a known answer from an RFC, an independent
implementation, or self-consistency only); long work in a Web Worker; tests hold the
known answers, the route joins the browser gates and gets rows in
`VERIFICATION_CHECKLIST.md`. And, as on `/pki`: no statement that anything is compliant
with a policy or a regulation, no date by which an algorithm is to be replaced, and no
advice on which algorithm to choose.

## 3. Three tiers, requests and path validation

- **The hierarchy.** A root (ML-DSA-87 or a composite of ML-DSA-87), an intermediate CA
  with pathLenConstraint 1, an issuing CA with pathLenConstraint 0, and end entities; each
  tier's algorithm chosen on the page from the 21 that `/pki` offers. Validity periods
  nest (each certificate inside its issuer's).
- **Requests.** Each subject makes its key and a PKCS #10 request signed with it: ML-DSA
  with an empty context, as in certificates, or a composite over its message
  representative M' (RFC 10073). The issuing CA checks the request's signature, copies
  the requested subject and key, and adds what it decides itself (serial, validity,
  keyUsage, basicConstraints, the key identifiers of RFC 7093).
  Since 2026-12-01 it also checks the request's attributes (well formed, an extensionRequest
  single-valued and there once, any key usage it asks for allowed for the key), and a
  composite key's traditional part against RFC 10073 section 4's encodings and as a key of
  the algorithm the composite names, in requests and certificates alike (row 4.4h.18).
  Since 2026-12-06 an ECDSA part is also refused when its private scalar is below 256
  (k·G for k from 1 to 255, on each curve RFC 10073 pairs with ML-DSA), the check the CA/B
  Forum's draft cabforum/servercert#683 would have CAs make of Subscriber and CA keys from
  2027-03-15; the draft is an open pull request, and the page says so (row 4.4h.84). A CA tier
  pairing ML-DSA with ECDSA P-256 carries a note, not a check: from 2027-03-15 Chrome intends to
  block TLS server certificates that chain to a root in the Chrome Root Store when any CA
  certificate in the chain has an ECDSA P-256 key (Google, 2026-12-03; Chrome Root Program,
  2026-12-04). Google's post, updated on 2026-12-11, says the change will not block P-256 root
  or intermediate CAs in locally trusted private PKIs. `/ca`'s hierarchies are private, and
  that root program takes no composite keys.
- **Path validation.** The checks of `/pki` along a chain of four: signature, name
  chaining, key identifiers, validity, basicConstraints with pathLenConstraint, the
  key usages RFC 9881 and RFC 10073 allow, and RFC 5280's profile rules (each extension
  once and none critical that the lab cannot process, the criticality of the key
  identifiers and of a CA's basicConstraints, keyCertSign only with cA, the serial
  number's form), each reported per certificate. Still not the whole algorithm of RFC
  5280 section 6: no policies and no name constraints. The same function checks any
  path (`checkCertificatePath`), and x509-limbo's testcases that rest on these checks
  run through it in CI (row 4.4h.30).
- **Break it.** A request whose signature does not verify; an intermediate without cA; a
  pathLenConstraint the chain exceeds; an end entity valid beyond its issuer; an issuing
  CA without keyCertSign. Each must fail only the checks that name it: one, but two for
  the intermediate without cA, which still asserts keyCertSign (RFC 5280 section 4.2.1, key usage).

## 4. Revocation lists

- The issuing CA keeps a list of revoked serial numbers with dates and reason codes, and
  publishes a v2 CRL signed with its key: thisUpdate, nextUpdate, the CRL number and
  authority key identifier extensions.
- The path check gains a revocation step: the end entity's serial looked up in a CRL
  whose signature verifies with the issuing CA's key, whose issuer is that CA and which is
  current.
- **Break it.** A revoked end entity; a CRL past its nextUpdate; a CRL signed by another
  key; a CRL number that does not increase; a CRL from a CA without cRLSign.
- OCSP was not in this step; section 13 adds it (2026-12-06).
- Since 2026-12-01 a CRL also fails if its CRL number or authority key identifier is
  marked critical (RFC 5280 sections 5.2.3 and 5.2.1, row 4.4h.18).
- **In the lab since 2026-11-29** (`src/lib/pki/crl.ts`, checklist row 4.4h.7): checked by
  OpenSSL 3.5 for ML-DSA CRLs (CI `tls-demo`) and Bouncy Castle 1.87 for ML-DSA and
  composite ones (CI `enterprise-pki`).

## 5. An ML-KEM certificate, by CMP with an encrypted certificate

RFC 9810 (CMP, July 2025) gives a KEM key three ways to prove possession and "encourages
use of the indirect method because it requires no extra messages to be sent" (its section
on KEM keys). The page runs that method end to end, both parties in the tab:

1. **The request.** An end entity that already holds a signature certificate from section 3
   makes an ML-KEM key of the strength the reader picks, ML-KEM-512, -768 or -1024, and
   sends a certification request (`cr`) of protocol version
   cmp2021(3): a CRMF CertReqMsg (RFC 4211) whose proof of possession is POPOPrivKey with
   subsequentMessage encrCert, the message protected with its ML-DSA key (signature-based
   protection). A request in another version the CA answers with an error message,
   unsupportedVersion, in cmp2021 (RFC 9810 section 7): the EnvelopedData of the response
   and the hashAlg of the confirmation are cmp2021 syntax, and RFC 9483 section 3.1 asks for
   cmp2021 whenever an EnvelopedData is expected.
2. **The response.** The issuing CA makes the certificate (the ML-KEM key, keyUsage
   keyEncipherment alone, RFC 9935) and returns it only encrypted: an EnvelopedData with
   one KEMRecipientInfo (RFC 9629), its KEK derived by HKDF-SHA256 from the ML-KEM shared
   secret over the DER of CMSORIforKEMOtherInfo, and used with the key wrap RFC 9936
   requires of each strength: AES-128 key wrap for ML-KEM-512, AES-256 key wrap for
   ML-KEM-768 and ML-KEM-1024. The content is encrypted with AES-CBC of the same key size,
   since RFC 9481 requires the key wrap and the content encryption to share one.
3. **The confirmation.** The end entity decapsulates, derives the KEK, unwraps the
   content-encryption key, decrypts the certificate and sends certConf with its certHash.
   No rule names the hash for a certificate signed with ML-DSA (RFC 9481 names one for
   Ed25519 and Ed448 only), so the page states it in the hashAlg field that RFC 9810
   provides for this case: SHA-512.
4. **The acknowledgement.** The CA compares the hash, and only then is the certificate
   released (RFC 9810: the CA "MUST NOT publish the certificate until the certConf message
   arrives").

The issuing CA signs its CMP messages with its own key, so its certificate asserts
digitalSignature as well as keyCertSign and cRLSign, as RFC 9483 asks of the certificate
that protects a CMP message (sections 1.2 and 3.5), and each party checks it of the other.

**Break it.** A certConf with a wrong hash; a key that is not the requested one
(decapsulation gives another secret and the unwrap fails); a changed byte in the wrapped
key or in the ciphertext; a request whose protection does not verify; a request in cmp2000,
which the CA answers with unsupportedVersion. Each must stop the exchange where RFC 9810 or
RFC 9629 says.

## 6. Merkle Tree Certificates (a model)

Following draft-ietf-plants-merkle-tree-certs-09, labelled with its version (it was built on -08; -09 changes none of the encodings below, drops the landmark publishing format to C2SP's mtc-tlog and adds a PEM label for a log entry, both taken up):

- The CA appends entries to an issuance log (`MTCLogEntry`, carrying a TBSCertificateLogEntry with
  the hash of the subject's public key), hashes the log as a Merkle tree (SHA-256), and
  signs checkpoints; cosigners sign subtrees (`CosignedSubtree`), here with ML-DSA-44, -65 or -87.
- A certificate is X.509 with the signature algorithm `id-alg-mtcProof`, whose signature
  value is an `MTCProof`: an inclusion proof, and for a standalone certificate the
  cosignatures, while a landmark-relative certificate carries only the proof to a landmark
  subtree the relying party already trusts.
- The relying party's configuration: the CA's identifier, the log's hash, the cosigners
  and their keys, the cosigner policy, the trusted subtrees and the revoked ranges.
- The page shows the sizes side by side: an ML-DSA-signed chain against a
  landmark-relative certificate, in bytes the handshake would carry.

The draft's own vectors cover the tree arithmetic only (subtree hashes, inclusion,
consistency and covering proofs, its Appendix C); there are no certificate-level vectors.
The model is a moving target: Bouncy Castle 1.87 notes that its implementation tracks -08
with changes incompatible with its previous release, so every value the page shows carries
the draft's version.

The tree arithmetic came first, on 2026-12-01, without a page (row 4.4h.20):
`src/lib/pki/mtcTree.ts` computes subtree hashes, inclusion and consistency proofs and the
two subtrees that cover an interval, and evaluates and verifies proofs as a relying party
does, with indices as bigint so that trees of up to 2^64 - 1 entries are exact. It
reproduces the four accumulated hashes of Appendix C.1, rejects every proof truncated,
extended or paired with a changed hash, as C.1.2 and C.1.3 ask, and gives the subtrees of
C.2.1 and C.2.4. The large proofs of C.2.2 and C.2.3 are in separate files of the working
group's repository; CI reads them from the Go module cache, where the demo's install puts
them, and the tree code evaluates every one (row 4.4h.28).

The encodings followed (rows 4.4h.21 and 4.4h.22): `src/lib/pki/tai.ts` holds the trust anchor
IDs of draft-ietf-tls-trust-anchor-ids-08, their patterns and the CertificatePropertyList,
held to that draft's examples and Appendix B; `src/lib/pki/mtcCert.ts` holds the IDs a CA ID
reserves, the CosignedSubtree and its ML-DSA-44 cosignature, the log entry, the entry hash both
ways section 7.2 gives, the MTCProof, the serial number, the certificate, and the CA
certificate, unsigned as RFC 9925 defines one. The draft has no known answers for these
encodings; Bouncy Castle 1.87 and the working group's demo are to check them, in CI.

Then the parties (rows 4.4h.23 to 4.4h.25): the landmark sequence and its publishing format
(`mtcLandmarks.ts`), a CA that issues both kinds of certificate (`mtcCa.ts`), a relying party
that runs section 7.2's twelve steps and accepts landmark subtrees as section 7.4 asks
(`mtcVerify.ts`), and the server's choice between the two certificates for the IDs a relying
party sends (`mtcSelect.ts`). How stale a relying party's landmark state may get before it
sends the CA ID alone is the caller's value: the draft gives none.

The page's section (row 4.4h.26) runs it through a clock the reader moves: each move is a
batch and a landmark, the relying party updates only when asked, and the section shows which
certificate the server picks and the relying party's twelve steps for it. The sizes the
plan called for are there as each certificate's size beside the other; the comparison with a
signed chain is left to `/pki`, which shows those.

Four choices complete the section (rows 4.4h.55 to 4.4h.58):

- The cosigners' algorithm is the reader's: ML-DSA-44 (the default), -65 or -87, for the CA
  cosigner and both witnesses. The CA certificate names it in its key and in the Merkle Tree CA
  extension's sigAlg, the relying party holds each cosigner with its set (section 5.3.3), and
  the size table, the CBOM's id-alg-mtcProof and the freshness model's cost of a standalone
  certificate follow. Changing it begins again with a new CA: section 5.3.3 makes a cosigner
  that changes its algorithm a new cosigner. CI's second opinions stay on ML-DSA-44.
- The point at which the relying party's landmark state is too old is a variable of the page,
  as the draft gives no measure: by default, once no landmark it trusts is active, or a week
  after its last update.
- Beside Chrome's Quantum-resistant Root Program Policy v1.0.0 (2026-12-04, the owner's choice
  of 6 December 2026): its section 2.4.3's cosigner and Subscriber certificate profiles, row by
  row, as "meets" or "differs" with how. The model keeps its own certificates: the cosigner
  certificate asserts keyCertSign alone, as MTC -09 section 5.5 asks (the policy adds cRLSign),
  and the log entries carry keyUsage alone (the policy asks for extKeyUsage with
  id-kp-serverAuth and for certificatePolicies); changing them would change the bytes BC,
  BoringSSL and PLANTS's demo read in CI. The page makes no claim of conformance (row 4.4h.85).
- Recovery as draft-ietf-tls-trust-anchor-ids-08 section 5.6 writes it: the server lists the
  trust anchor IDs it has in EncryptedExtensions when the ClientHello carries trust_anchors,
  and after a connection error or an untrusted certificate the relying party asks, once, for
  the first of them it trusts, not one whose path it rejected for another reason. To show it,
  the relying party can ask for the CA's newest landmark group without having taken it, or for
  an empty list, and the server can end the handshake when nothing matches.
- A renewal's overlap, section 10.4: the site renews for the same key, the server keeps the old
  certificate beside the new one until the old expires, and chooses landmark-relative before
  standalone (section 8.2) and, of one kind, the newer, so that relying parties move to the new
  certificate as they take its landmark.

The site is the hierarchy's end entity (row 4.4h.59), as the owner chose on 2026-12-01: its
certificates carry the end entity's key, whichever of the 21 algorithms it is, since a Merkle
Tree certificate's subject key is only encoded, hashed into its log entry and shown. A renewal
keeps that key; a new hierarchy, with a new end entity, starts the section again with its key,
the reader's choices kept; and the CBOM names one public key for the end entity's two
certificates. The table of sizes counts the key in every certificate, so the landmark-relative
form saves the same bytes whatever it is, from ML-DSA-44's 1,334-byte SubjectPublicKeyInfo to the
largest composite's (ML-DSA-87 with RSA-4096). The CI cross-checks keep their fixed ML-DSA-44
site key: their worlds come from fixed seeds without a hierarchy.

Each move of the clock adds one batch (row 4.4h.61). The section ran the move inside a React state
updater, and the move adds to the CA's log, which the old and the new world share. StrictMode, in
development, renders a component twice and replays its queued updates in the second render, so
a press whose update was replayed logged its batch twice: in a Vite dev build, two clicks in one
task moved the clock two hours and logged nine entries, not six (a lone press, whose update React
computes once and early, logged three). It now runs in the click handler, once a press, as a
renewal does; production builds call an updater once, and were not affected.

The drafts' revisions are named once (row 7.28), and their expiry with them: from
5 June 2027, the day both expire, a test fails until newer revisions are looked for and taken
up (row 7.29).

**Landmark Distribution Points** (rows 4.4h.71 and 4.4h.72, the owner's choice of 5 December
2026: build it before 8 December, on -00). The LDP draft that `LDP_DRAFT` in drafts.ts names
(27 November 2026, Informational) lets a relying party with no landmark updates verify a
landmark-relative certificate: the certificate lists LDP base URIs in a non-critical
extension, the relying party asks one with the certificate's subtree (`?st=&ed=`), and checks
the answer, the active landmarks, a checkpoint cosigned at one timestamp and a chain of subtree
consistency proofs, in section 6's nine steps, then caches the subtree (section 7).
`lib/pki/mtcLdp.ts` has the extension, the request, the response in the TLS presentation
language read strictly, and the verifier, around MTC's own verification (mtcVerify.ts, which
now returns the subtree its inclusion proof gives); `lib/pki/mtcLdpScenario.ts` has the scene:
the section's CA and witnesses, a site certificate naming `https://ldp.example/mtc`, the LDP as
a function of the CA's log (nothing is fetched), and twelve ways to break the exchange, each
refused at the step it names, or accepted where -00 leaves the point open.

What the model decides because -00 does not: the extension's OID is "TBD", so the model uses
`1.3.6.1.4.1.32473.68.1`, under the arc RFC 5612 reserves for documentation; -00 cites MTC -08,
and the model follows the MTC revision drafts.ts names with -08's landmark list format, which
-00 relies on; the server ignores query parameters other than `st` and `ed`, on which -00 is
silent; and step 1 includes the certificate's validity period (RFC 5280 section 4.1.2), which
step 9's "all ... certificate path ... checks" takes in. What it shows of -00's open points, from
its issue tracker of 29 and 30 November 2026: the landmark list is not covered by the
checkpoint's cosignatures, so an LDP that rewrites it decides step 5 (issue 4: the entry proven
alone, a subtree no landmark has, is refused with the real list and accepted with a rewritten
one); one timestamp for all of a checkpoint's cosignatures (issue 5: a witness that signed one
second later does not count, so a policy needing it refuses); a URI read from a certificate
nothing has authenticated yet (issue 6: a relying party may fetch only from locations it is
configured with); and step 1, which can only check MTC fields before the proofs arrive (issue 7:
a rewritten URI is followed, and only step 7 refuses it, since MTC's step 10 evaluates the
inclusion proof without anything to compare it with).

Nothing implements -00 yet that it could be checked against: its repository holds the text only
(checked 5 December 2026), so the model is held by its own tests and by the MTC code it reuses,
which rows 4.4h.27 to 4.4h.70 check against BC, PLANTS's demo, BoringSSL and Boulder.

**The checkpoint as a C2SP signed note** (rows 4.4h.73 and 4.4h.74, the owner's choice of 6 December
2026). c2sp.org/mtc-tlog (v0.1.0, and v0.2.0 of 4 December 2026, which changed only its landmarks
section), the profile MTC -09 points to for serving a log, asks each issuance
log to serve its checkpoint as a signed note carrying its CA cosigner's signature: the text of
c2sp.org/tlog-checkpoint (the log origin, `oid/1.3.6.1.4.1.` and the log ID, the tree size, the root
hash), a blank line, and one line per cosigner of c2sp.org/signed-note, whose ML-DSA-44 checkpoint
cosignature (type 0x06, c2sp.org/tlog-cosignature) is the timestamp and an ML-DSA-44 signature over
the same CosignedSubtree MTC's cosigners sign. `lib/pki/mtcNote.ts` writes that note from the
section's world and reads one with the rules of golang.org/x/mod/sumdb/note, the reader Go 1.27's go
command checks sum.golang.org with; the panel shows the note, the three verifier keys and the verdict,
and eight buttons break it. Only ML-DSA-44 has a note signature type, so cosigners on ML-DSA-65 or -87
have no note. CI holds the reader to x/mod's and torchwood's own verifiers on every note, has
torchwood verify the subtree cosignatures the site's standalone certificates carry, and has the page
verify notes each of them signs. One difference is recorded rather than hidden: x/mod reads a signature
line whose base64 is not canonical, which signed-note asks a decoder to refuse, and the page refuses it.

**A real one beside it** (rows 4.4h.126 and 4.4h.127). `lib/pki/goSumDb.ts` holds what
https://sum.golang.org/latest served on 25 December 2026, the checkpoint of Go's checksum database,
with its Ed25519 and its ML-DSA-44 signature, and the two keys of Go's own source (`key.go` at
go1.27.5). A constant and not a request: the page's policy lets it ask no other site, and the text
says when the copy was made. The reader takes signed-note's Ed25519 type (0x01) for it, opens the
note once with each key, as the go command does, and refuses it with both after one digit of the tree
size is changed. The ML-DSA-44 signature covers the tree head (the log's name, size and root hash,
the key's name and the time), and the page claims no more: no module's checksum, no inclusion proof.
CI holds the keys to `key.go` and the verdicts to x/mod's and torchwood's.

## 7. Checked against what

| What | Known answers | Independent implementation |
|---|---|---|
| ML-KEM keys and certificates | RFC 9935 Appendix C (keys in three forms, certificates, inconsistent keys); every case of Project Wycheproof's ML-KEM key generation, encapsulation and decapsulation files for the three sets, through the key checks and the CMS (row 4.4h.29) | Bouncy Castle 1.87; OpenSSL 3.5.9 verifies the paths of the certificates `/ca` issues by CMP, reads their keys in each form and refuses an inconsistent one, and encapsulates to them for the page to open (row 4.4h.14) |
| KEMRecipientInfo, HKDF and the key wrap | RFC 9936 Appendix C, value by value for ML-KEM-512: decapsulation, CMSORIforKEMOtherInfo, the KEK and the wrapped key, then its AuthEnvelopedData (AES-128-GCM) rebuilt byte for byte and opened by the page's own path (CMP itself uses an EnvelopedData, which the same path opens) | Bouncy Castle 1.87 (`BcKEMRecipientInfoGenerator`, RFC 9629), for each of the three strengths ; and OpenSSL 4.1.1's cms opens the envelopes of `/ca`'s CMP exchanges and RFC 9936's example, and refuses the two `/ca` breaks (row 4.4h.32) |
| CMP and CRMF messages | none published | Bouncy Castle 1.87 reads the page's messages (row 4.4h.13), and the page's checks read the exchanges Bouncy Castle makes playing both parties (row 4.4h.17): all pass but a certConf for an ML-DSA certificate from Bouncy Castle's builder, which names no hash (RFC 9810 section 5.3.18). OpenSSL 4.1.1's cmp client asks the issuing CA, served on 127.0.0.1, for a certificate by the indirect method (row 4.4h.34): it asks in cmp2000, and stops at the CA's error, unsupportedVersion |
| JOSE for ML-DSA and ES256 (the ACME section, section 11) | RFC 9964 Appendix A.1: for ML-DSA-44, -65 and -87, the key from its seed, the JWK Thumbprint, and a JWS verified, its signing input and signature byte for byte (row 4.4h.35); RFC 7515 Appendix A.3: the ES256 key and JWS (row 4.4h.36) | Pebble 2.10.3 (go-jose 4.1.8) verifies what the page's client signs with each of the four account keys (row 4.4h.39), and the page's server model what lego 5.10.3 signs with each (row 4.4h.40); smallstep's step-ca v0.31.0 (go-jose 4.1.9, through its go.step.sm/crypto) verifies the same four and computes each account key's JWK Thumbprint as the client does, its http-01 validation taking the client's key authorization (row 4.4h.106) |
| ACME (RFC 8555) | none published with ML-DSA | Pebble 2.10.3 serves the page's client (row 4.4h.39), rolls its account over and revokes its certificates (row 4.4h.76), three of its answers to the breakages differing from what RFC 8555 asks; lego 5.10.3 gets certificates from the page's server model (row 4.4h.40), then rolls its account over and revokes there (row 4.4h.77); Pebble, lego and Boulder renew by RFC 9773 with them (rows 4.4h.117 to 4.4h.119), and Boulder's CAA check judges the same record sets as the server model's (row 4.4h.120); eggsampler/acme v3.9.0, a library with ML-DSA account keys since that release, does the same in a third client (row 4.4h.87); the page's client and server model read each other (rows 4.4h.37, 4.4h.38 and 4.4h.75); Let's Encrypt's Boulder v0.20261214.0, run in CI with its test/config-next configuration, which is not what Let's Encrypt runs in production, serves the page's client a Merkle Tree certificate under its profile mtcshortlived (row 4.4h.92); smallstep's step-ca v0.31.0, its CA an ML-DSA-65 root and intermediate that its own initializer made, serves the page's client after a real http-01 validation and revokes onto its ML-DSA-65 CRL, each place where it differs pinned (rows 4.4h.106 and 4.4h.107) |
| OCSP (RFC 6960) with ML-DSA (section 13) | RFC 9654 section 2.1: the encoded Nonce extension of a 32-octet nonce, byte for byte (row 4.4h.79) | OpenSSL 4.1.1's ocsp verifies the page's answers (the CA's and its delegate's) and refuses one changed; as the CA's delegate it answers the page's requests, which the page checks; and it verifies the page's answer to its own request; where its defaults differ from RFC 9919 and RFC 9654 is pinned (row 4.4h.80). Bouncy Castle 1.87 does the same both ways, and verifies the composite answers of the page's default hierarchy (row 4.4h.82) |
| The issuing CA's key in a PKCS#11 3.2 token (section 12) | none published: the standard's text, step by step (row 4.4h.41) | Kryoptic 1.5.5 answers the same 19 steps, two answers after C_Logout pinned where it differs from the text, and `/ca`'s hierarchy signed inside it passes every check (row 4.4h.42); OpenSSL 4.1.1, through pkcs11-provider 1.3.0, uses the same token: a hierarchy of `/ca`'s shape that OpenSSL signs inside it passes `/ca`'s checks, its cms opens `/ca`'s CMP envelope with the end entity's key there, and `/ca`'s refusals asked through it get the text's answers (rows 4.4h.62 to 4.4h.64); wolfPKCS11 2.2.0 refuses the steps' key pairs for CKA_ALLOWED_MECHANISMS, which it does not take, and with keys made without that attribute answers all but six of the 32 steps as the text does, those pinned, `/ca`'s hierarchy and CMP exchange passing every check with its keys inside it (row 4.4h.94) |
| Chains, requests and CRLs signed with ML-DSA | RFC 9881 Appendix C (as on `/pki`) | OpenSSL 3.5.8 verifies the chains and CRLs (`openssl verify -crl_check`); cfssl 1.7.2 makes an ML-DSA hierarchy of `/ca`'s shape and two CRLs, which `/ca`'s checks read (row 4.4h.16): the path passes every check, and its CRLs fail one, the cRLNumber they lack ; Go 1.27's crypto/x509 reads the eleven ML-DSA hierarchies and refuses each breakage where Go looks (row 4.4h.33); NSS 3.135's three verifiers, its classic one, libpkix and mozilla::pkix, read the same eleven and refuse each breakage of the path, and its request and CRL checks the broken request and two of the broken CRLs (row 4.4h.67); wolfSSL 5.9.6 signs two CRLs of `/ca`'s issuing CA with its ML-DSA-65 key (`wc_MakeCRL_ex` and `wc_SignCRL_ex2`), which `/ca`'s checks verify and fail on one thing alone, the authority key identifier they lack (row 4.4h.93) |
| Composite chains and requests | RFC 10073 Appendices D and E (as on `/pki`) | Bouncy Castle 1.87, and the LAMPS working group's reference code, whose ML-DSA is dilithium-py's and its traditional halves pyca/cryptography's (row 4.4h.31): the two tools here with all 18 composites |
| Path validation and CRL processing (RFC 5280 sections 6.1 and 6.3) | x509-limbo's testcases at `b1242378`: the 84 that rest on what `/ca` and `/tls` check agree but four, each named with its reason, and the rest are skipped with theirs (row 4.4h.30) | OpenSSL 3.5 and Bouncy Castle 1.87 on `/ca`'s own hierarchies (rows 4.4h.4 and 4.4h.6) |
| Certificate and CRL structure | none | pkilint 0.13.5 (row 4.4h.15): every certificate, CRL and issuer-subject pair `/ca` makes, the ML-KEM certificates of CMP included; it names the two faults of a single certificate (keyCertSign without cA, a CA without keyCertSign) as `/ca` does. zlint 3.7.4 (row 4.4h.86): its RFC 5280 and RFC 9881 lints over every certificate and CRL `/ca` makes, RFC 9881's three ML-DSA lints applying and passing on each ML-DSA key and signature; it names the same two faults, the second as a pathLenConstraint without keyCertSign |
| Merkle Tree Certificates | the draft's Appendix C (tree arithmetic only), and draft-ietf-tls-trust-anchor-ids-08's Appendix B (trust anchor ID patterns) | Bouncy Castle 1.87 (`org.bouncycastle.cert.plants`, row 4.4h.27), with ML-DSA-44 cosigners (its package names -65 and -87 too, not exercised here): the CA certificate, IDs, landmarks, MTCProofs, entry hashes and cosigned subtrees the same, and its validator accepting and refusing what the page's relying party does. It does not check the TBSCertificate's signature field or the issuer against the CA it is given, reads a CA ID from a UTF8String as well as a RELATIVE-OID, refuses a serial number of 0 at its own step 3 (rows 4.4h.27 and 4.4h.60, below), and has no trust anchor ID patterns; and the PLANTS working group's demo (plants-07, installed at a fixed version from the Go module proxy, not copied, row 4.4h.28): its verifier accepting and refusing the same certificates with the same policy, the TBSCertificate's signature field and the issuer included, and the page's relying party verifying the certificates it issues, with the same certificate properties; and BoringSSL's own test data (row 4.4h.68): 37 certificate cases made by the same demo, each verdict BoringSSL's tests give but two named (a CA certificate without key usage, which section 5.5 rules out and BoringSSL takes; an ECDSA-with-SHA1 CA cosigner, outside the page's ML-DSA), three gaps of the page's it found fixed (the outer signature algorithm, section 5.5's CA certificate rules, the year 0000), and its large-tree proof files; and BoringSSL's own verifier, built at the same commit (row 4.4h.69): its X509_verify_cert verifies the page's standalone certificates and refuses those the page refuses, and refuses the landmark-relative ones the page accepts, since its X509 API has no trusted subtrees; and the code of Let's Encrypt's Merkle Tree certificate CA, Boulder's trees/mtx509 at its release v0.20261214.0 (row 4.4h.70): its VerifyStandalone verifies the page's standalone certificates against the CA certificate and refuses those the page refuses, and refuses the landmark-relative ones, since it verifies standalone certificates only |

What each tool cannot do is part of the record:

- pkilint does not verify post-quantum signatures (it reports them as an unsupported
  algorithm) and has no composite support.
- zlint verifies no composite signature, so it does not take a root with a composite key as
  self-signed and asks it for an authority key identifier (zmap/zlint#1132), and v3.7.4
  does not let its OCSP lints be chosen by source (zmap/zlint#1138, merged after it). Built by
  a Go whose FIPS 140-3 module has no ML-DSA (Red Hat's Go 1.27 by default), it reads no ML-DSA
  certificate.
- cfssl signs ML-DSA certificates and CRLs, but not composites or ML-KEM certificates,
  and makes its CRLs through Go's deprecated `CreateCRL`, which Go documents as not
  producing an RFC 5280 conformant v2 CRL. Its 1.7.2 CRLs are v2 and carry the authority
  key identifier, but no cRLNumber, which RFC 5280 section 5.2.3 says a conforming CRL
  issuer MUST include; `/ca`'s form check names that (row 4.4h.16).
- OpenSSL 3.5 has no composite signatures, and we found no upstream test that signs a CRL
  with ML-DSA (its CRL signing takes the same path as its certificate signing); the CI job
  is where that is tried.
- wolfSSL 5.9.6 signs a CRL with an ML-DSA key (`wc_SignCRL_ex2`, new in 5.9.4), but the
  TBSCertList its `wc_MakeCRL_ex` writes carries the cRLNumber and no other extension: no
  authority key identifier, which RFC 5280 section 5.2.1 says a conforming CRL issuer MUST
  include, and no reasonCode in an entry, though its RevokedCert has a field for one (RFC 5280
  section 5.3.1 leaves that to the issuer). `/ca`'s form and issuer checks name the first
  (row 4.4h.93). Its certificate parser keeps a Name's contents without the SEQUENCE header
  (`subjectRaw`), so the CI tool puts the header back before handing the issuing CA's name to
  `wc_MakeCRL_ex`.
- Bouncy Castle 1.87's Merkle Tree validator (`MerkleTreeCertificateValidator` in
  `org.bouncycastle.cert.plants`) differs from the draft in three ways, each first read in its
  source and then pinned by its verdicts in CI, the check failing if one goes away (rows 4.4h.27
  and 4.4h.60). It reads only the outer signatureAlgorithm, so it accepts a TBSCertificate whose
  signature field names another algorithm, which section 7.2 step 1 refuses. Its
  `extractCaIdFromIssuer` takes the CA ID from any ASN.1 string, read as dotted decimal, and from
  an OCTET STRING, read as the binary ID, besides the RELATIVE-OID that draft-ietf-tls-trust-anchor-ids-08
  section 4.1 makes the attribute; so it accepts an issuer naming the CA ID in a UTF8String,
  which the page refuses at step 6 (it reads the issuer only at its step 12, to build the log
  ID). And its step 3 asks for a positive serial number, where the draft's step 3 refuses only
  a negative one or one above 2^64 - 1: a serial of 0 stops there, where the page's relying
  party stops it at step 4, [0, minSerial) being revoked for a relying party configured from a
  CA certificate (section 7.1), or, with no revoked range, at step 5, its log number being zero.
  The PLANTS demo refuses all three as the page does.
- pkcs11-provider 1.3.0 signs ML-DSA with CKM_ML_DSA alone (no HashML-DSA), and by default
  signs and decapsulates with a session copy of the key that it asks the token to make
  (C_CopyObject). Of the token's refusals, OpenSSL's messages name one, a decapsulation the key
  does not permit, give one by its number alone, a ciphertext of the wrong length, and do not
  name two, a wrong PIN and a signature the key does not permit (rows 4.4h.62 and 4.4h.64).

### The tools, as submodules built from source

| Tool | Pin | Licence | Build |
|---|---|---|---|
| Bouncy Castle (bc-java) | tag `r1rv87`, release 1.87 (its release notes: 2026-11-11; the tagged commit `dd1e61c2`: 2026-11-12) | MIT | Gradle wrapper 9.1 on JDK 25; only the provider, PKIX and utility jars, without the separate test-data repository; the first build fetches its plugins and dependencies. **In the job since 2026-11-29** (`submodules/bc-java`, checklist row 4.4h.6) |
| pkilint | tag `v0.13.5`, its latest release (2026-11-30; the tagged commit `1e057c22`) | MIT | Python 3.10 or later, installed from the submodule into a virtual environment, its dependencies from PyPI. **In the job since 2026-12-01** (`submodules/pkilint`, checklist row 4.4h.15) |
| cfssl | tag `v1.7.2`, its latest release (2026-11-19; the tagged commit `e67926cc`, 2026-11-18) | BSD-2-Clause | Go 1.27, which it needs for ML-DSA (`crypto/mldsa`); only `cfssl` and `cfssljson`. **In the job since 2026-12-01** (`submodules/cfssl`, checklist row 4.4h.16) |
| zlint | tag `v3.7.4` (2026-12-13; the tagged commit `8ee844c3`, that of its release candidate v3.7.4-rc1 of 2026-12-05), the first with RFC 9881's lints | Apache-2.0 | Go 1.27, whose `crypto/mldsa` its x509 parser (zcrypto) reads ML-DSA keys with; only `cmd/zlint`, its Go modules from the module proxy. **In the job since 2026-12-06** (`submodules/zlint`, checklist row 4.4h.86) |

They run in a CI job of their own, `enterprise-pki`, beside `tls-demo`, which already
builds OpenSSL 3.5. Its time is to be measured on the first pull request; dependencies are
cached between runs.

**EJBCA Community Edition is left for a later step.** Its release r9.6.3 (2026-09-15)
supports ML-DSA and composite signatures, but its tree carries 167 prebuilt jars (139.5 MB
of 189 MB, two of them Keyfactor libraries without a public source), its build needs JDK
21, Ant, WildFly 39 and a database, and it documents neither a build time nor a container
build from source. Its composites follow the draft (version 13) whose identifiers, labels
and message representative are those of RFC 10073, but its interface offers 15 of the 18
combinations, and it lists ML-KEM-512 and ML-KEM-1024, not ML-KEM-768. How it joins, built
from source in a job of its own or otherwise, is decided when that step starts.

## 8. Order of work

1. `/ca` with the three tiers, requests and path validation (section 3).
2. Revocation lists (section 4). Done 2026-11-29.
3. The ML-KEM certificate by CMP (section 5), with RFC 9935's and RFC 9936's known answers.
   Its parts first, 2026-11-30: ML-KEM keys and certificates (`src/lib/pki/mlkemKeys.ts`)
   and the KEMRecipientInfo with its two containers (`src/lib/pki/cms.ts`), each held to
   the RFCs' examples (checklist rows 4.4h.8 and 4.4h.9); then the CMP exchange
   (`src/lib/pki/cmp.ts`, row 4.4h.11); then the page (row 4.4h.12); then Bouncy Castle's check of
   the messages (row 4.4h.13). That check made certConf's hash follow RFC 9810 section 5.3.18: the
   pre-hash a composite names, without hashAlg, and SHA-512 named in hashAlg only for ML-DSA, which
   names none. Bouncy Castle's `CertificateStatus.isVerified` reads no hashAlg, so a certHash made
   otherwise would disagree with it. Then, 2026-12-01, the other direction (row 4.4h.17): Bouncy
   Castle plays both parties (`tools/enterprise-pki/CmpMakes.java`) and the page's checks read
   each message, through the same functions its own parties use (`checkCmpExchange`). Every
   message passes but one kind: Bouncy Castle's `CertificateConfirmationContentBuilder` writes no
   hashAlg, so its certConf for an ML-DSA certificate carries SHA-512 of it unnamed, and the CA,
   which has no hash for ML-DSA without hashAlg, does not publish; with SHA-512 named in hashAlg,
   built from Bouncy Castle's ASN.1 classes, it passes. Each of the three ML-KEM strengths is in the
   tests, the all-tabs gate and the checklist rows of step 3, not one of them standing for
   the others.
4. The model of Merkle Tree Certificates (section 6). Its tree arithmetic is in (row 4.4h.20),
   its encodings (rows 4.4h.21 and 4.4h.22), and the CA, the relying party and the server's
   choice (rows 4.4h.23 to 4.4h.25), and the page's section (row 4.4h.26).
5. The submodules and the `enterprise-pki` job (section 7), grown with each step rather
   than at the end. It started on 2026-11-29 with Bouncy Castle 1.87 checking step 1's
   hierarchies and requests, and the samples of RFC 10073 Appendix E, and then step 3's CMP
   messages (row 4.4h.13). OpenSSL 3.5, in `tls-demo`, reads step 3's ML-KEM certificates and keys
   (row 4.4h.14). pkilint 0.13.5 joined on 2026-12-01 (row 4.4h.15): it lints the ML-DSA and
   ML-KEM structures and reports the composites as unsupported, until a release of it carries
   them (proposed upstream as digicert/pkilint#224). cfssl 1.7.2 joined the same day (row 4.4h.16),
   and Bouncy Castle 1.87 began making CMP exchanges for the page's checks to read (row 4.4h.17).
   zlint 3.7.4-rc1 joined on 2026-12-06 (row 4.4h.86), the first zlint with RFC 9881's lints; its release v3.7.4 (2026-12-13) tags the same commit.
   A [negative corpus](../services/webui-frontend/src/lib/pki/fixtures/negative-corpus-20261201/README.md)
   followed the same day (row 4.4h.19): 60 artifacts each with one field broken, published with
   what six tools and the lab's checks made of them.
6. The CBOM of what the page makes, as `/pki` and `/tls` offer theirs: done for the hierarchy and its CMP and ACME
   exchanges (row 4.4h.46), and for the PKCS#11 token section's hierarchy and the Merkle tree certificates (row 4.4h.47).

Each step is its own pull request, with its tests and its checklist rows.

## 9. Open questions

- ~~The default algorithm of each tier.~~ **Decided (2026-11-29): a composite at every tier**,
  ECDSA ones (ML-DSA-87 with P-384 at the root, ML-DSA-65 with P-384 for the two CAs, ML-DSA-44
  with P-256 for the end entity), which every second opinion below covers. Until 2026-12-05 the
  issuing CA's was ML-DSA-65 with P-256; it moved to P-384 so that no default CA key has a P-256
  part, as Chrome intends for the Web PKI's CA keys from 2027-03-15 (Chrome Security Team,
  2026-12-03), though composites are not in the Web PKI.
  Checked against, in this order as each becomes available: Bouncy Castle 1.87 built from
  source (all 18 composites, chains, requests and CRLs; in the `enterprise-pki` job since
  2026-11-29 for chains and requests, CRLs with step 2); strongSwan's composite plugin
  (`compsigs`, on its master branch since 2026-11-26, all 18) once a release carries it;
  certval and its tool pittv3 built from source (15 of the 18, no brainpool or Ed448, no
  requests), once released; and the LAMPS working group's reference implementation, at a
  fixed commit and not copied, for its strict encodings, since Bouncy Castle and certval
  accept non-canonical ones.
- ~~Whether the request in section 5 may instead be protected with a shared secret
  (PBMAC1, the MAC RFC 9481 makes mandatory), for an end entity without a signature
  certificate.~~ **Built (2026-12-13)**, as an exchange of its own beside section 5's, for
  an end entity that holds no certificate at all: section 14.
- ~~Whether OCSP follows revocation lists in a later step.~~ **Built (2026-12-06)**: section 13.
- Name constraints, certificate policies and cross-certification, which an organisation's
  CA uses, are not designed yet.
- How each step is drawn: [`lab-diagrams-design.md`](lab-diagrams-design.md) replays the
  hierarchy and the CMP exchange part by part.

## 10. Licensing of the known answers

As in [`lab-pki-tls-design.md`](lab-pki-tls-design.md) section 6: RFC 9935's and RFC
9936's examples, and the tree vectors of the Internet-Draft, are Code Components under
the IETF Trust's Legal Provisions; a copied vector keeps its document's copyright notice
and the Revised BSD License text, only tests import it, and
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) lists it.

## 11. An ML-DSA certificate, by ACME

RFC 8555 (ACME) is how most web certificates are issued. The page runs it end to end in the
tab, an ACME client and a model of a CA's ACME server in front of the issuing CA of section 3:

1. **The account.** The client's account key is ML-DSA-44, -65 or -87, an AKP key (RFC 9964:
   priv the 32-byte seed, signing with the empty context), or ES256 (RFC 7518), which RFC 8555
   section 6.2 asks every server to implement. Every POST is a JWS in the flattened JSON
   serialization whose protected header carries alg, nonce, url, and jwk for a new account or
   kid otherwise; every answer carries a fresh Replay-Nonce.
2. **The order and http-01.** The client orders a certificate for lab.example. The
   authorization holds an http-01 challenge: the client puts the key authorization, the
   challenge's token and its account key's JWK Thumbprint (RFC 7638; RFC 9964 section 6), at
   its well-known path, here a map in the tab, and the server reads it there.
3. **Finalize.** The client sends a CSR for a new ML-DSA-44 key whose extensionRequest asks for
   subjectAltName lab.example, since the CSR names exactly the order's identifiers (RFC 8555
   section 7.4). The issuing CA signs the certificate, keyUsage digitalSignature, the name
   carried; the client gets the chain and checks it under the CA.
4. **Then, the key change and the revocation.** The client can roll its account over to a new
   key of its algorithm (RFC 8555 section 7.3.5): the outer JWS is the account's usual request,
   its payload an inner JWS signed with the new key that carries it in jwk, the same url and no
   nonce, and names the account and its old key; the server checks the section's steps in order,
   no other account holding the new key, and the client checks that the account answers a request
   signed with the new key and refuses one signed with the old. It can revoke the certificate
   (section 7.6) with the account key, or with the certificate's own ML-DSA key in jwk, with a
   reason; the server allows the account that ordered it, an account holding valid authorizations
   for all its names, and the certificate's key, and the reasons 0, 1, 3, 4 and 5 (Let's
   Encrypt's). The issuing CA's CRL then lists it, with no reasonCode for 0 (RFC 5280 section
   5.3.1), and the CBOM marks it revoked (CycloneDX 1.7's certificateState).
5. **When to renew.** The client can ask when to renew the certificate (ACME Renewal Information,
   RFC 9773), with an unauthenticated GET that names it by its authority key identifier and its
   serial number (section 4.1). The server suggests a window, computed as Boulder computes its
   own: a hundredth of the validity period to each side of the time a third of it before the end,
   half for one under ten days, and from an hour to half an hour ago once the certificate is
   revoked, with an explanationURL. The client picks a uniform random time in it (section 4.2),
   waits for it on the page's clock, or for nothing if it is past, and orders again, the new
   order's replaces naming the certificate. The server checks that the certificate is one this
   account ordered, shares an identifier with the order and is replaced by no other order that is
   not invalid (section 5). The page's Merkle Tree certificates have no such identifier: section
   4.1 builds it from the authority key identifier, which they do not carry, and the RFC has no
   other form.

**CAA.** Before it issues, the server reads the CAA records of the name (RFC 8659), here one
the reader sets for lab.example, with RFC 8657's accounturi and validationmethods: it issues
to the account and by the method the record names, and otherwise answers finalize with the
problem type caa. Boulder checks them when it validates; this model checks them at finalize.
The records come from the tab: no DNS query is made, and DNSSEC, without which a CA cannot
tell that the records are the domain's own (RFC 8657 section 5.6), is not part of the model.

**Break it.** A used nonce, another URL in the header, a changed signature, both jwk and kid,
another account key's thumbprint at the well-known path, a CSR naming another identifier. The
server answers each with the problem RFC 8555 names; the used nonce the client sends again
with the fresh one, as RFC 8555 section 6.5 asks. After the certificate: a second revocation
(alreadyRevoked), reason 7 (badRevocationReason), another account's revocation (unauthorized),
a key another account holds (409 and that account's URL in Location, as section 7.3.5 says the
server SHOULD, with Boulder's problem type, conflict, which RFC 8555 does not define), another
url in the inner JWS, and another key as oldKey (both malformed). Of the renewal: the identifier
of a serial number never issued and a new order for another name than the certificate's (both
malformed, as Boulder answers them; RFC 9773 names no type for either), and a second order that
replaces the same certificate (alreadyReplaced, RFC 9773 section 7.4). Each brings its step with
it.

**A model, not a server.** It validates at once, where a server validates later, holds
everything in memory, and is on no network. In CI, Pebble 2.10.3, Let's Encrypt's test server,
built with Go 1.27 for its ML-DSA account keys and an ML-DSA-65 CA, serves the page's client
(row 4.4h.39): each account key gets a certificate, and of its answers to the six breakages two
differ from the problems RFC 8555 names (a url mismatch is malformed where section 6.4 says
unauthorized; a CSR missing the order's identifier is unauthorized where section 7.4 says
badCSR). lego 5.10.3, an ACME client with ML-DSA keys, reads the server model in turn, behind
a Node HTTPS server (row 4.4h.40): each account key registers and gets an ML-DSA certificate,
the model's http-01 validation fetching the key authorization from lego's own challenge server.
lego's requests leave the subject empty, which showed the model issuing the subjectAltName not
critical, where RFC 5280 section 4.2.1 (subject alternative name) requires it, and the checks
not asking; both now do. Pebble also rolls the page's client's account over and revokes its
certificates, by the account and by the certificate's own key, its management endpoint
reporting each revoked with the reason given (row 4.4h.76); but a key another account holds it
answers 200 with an empty body and keeps the old key, where section 7.3.5 says 409, its store
returning the error as a value that the handler's errors.As, asking for a pointer, does not
match. lego rolls its account over at the server model and revokes with the new key (row
4.4h.77); its default reason, 0, first showed the model writing reasonCode 0 in the CRL, which
RFC 5280 section 5.3.1 says SHOULD be absent; it now is.

Both take part in the renewal too. Pebble suggests a window to the page's client, one in the past
after the revocation, and takes the order that replaces the certificate, but answers an order that
shares no name with it 500 serverInternal (row 4.4h.117). lego, run again before the revocation,
asks the model for the window and orders nothing, and run again after it orders at once with
replaces (row 4.4h.118).

smallstep's step-ca v0.31.0, in CI too, serves the page's client from a CA whose root and
intermediate its own initializer made ML-DSA-65 (rows 4.4h.106 and 4.4h.107), and validates
http-01 for real: its validation reads the key authorization from the test's own server,
reached through the test's own resolver for lab.example. Each account key gets a certificate
whose path passes `/ca`'s checks, and both revocations reach its CRL, which it signs with
ML-DSA-65. Pinned where it differs: a url mismatch is malformed, as with Pebble; another key's
thumbprint leaves the authorization pending, its challenge invalid, where section 7.1.6 says
the authorization becomes invalid; the key change is answered 501, not implemented, with the
problem type rejectedIdentifier; and the CRL marks the issuing distribution point critical, an
extension `/ca`'s checks do not process.

**Profiles, and a Merkle Tree certificate.** The client can also ask for a certificate profile
(draft-ietf-acme-profiles-03), but only one the directory's `meta.profiles` names (section 3;
section 4 says a client SHOULD NOT ask for another), and it checks that the order names the
profile back. Nothing in the directory says which profile issues Merkle Tree certificates
(section 6), so the caller says so and gives the Merkle Tree CA's certificate: the client then
takes a single certificate and no chain, which section 6's relying party must verify by section
7.2 of the MTC draft and which must be current; under any other profile it refuses a single
certificate. On the page the client asks for no profile, and without one it sends the same
new order and makes the same checks as before. In CI, Boulder v0.20261214.0, Let's Encrypt's
CA software run with its test/config-next configuration, which is not what Let's Encrypt runs
in production, serves the client under its profile mtcshortlived with ML-DSA-44 and ES256
accounts, and the client refuses those certificates under an MTCA key with one byte changed
(row 4.4h.92). The same Boulder suggests the windows the page's model computes, counted from the
moment it issues rather than from notBefore, and refuses the renewal's breakages as the model does;
for its Merkle Tree certificates, which carry the CA's trust anchor ID as authority key identifier,
it has no window (letsencrypt/boulder#9226; row 4.4h.119). Its CAA check and the lab's agree on
nine of eleven record sets (row 4.4h.120): Boulder refuses its own name in capitals, and takes a
list of methods whose malformed label follows the one it looks for.

## 12. The issuing CA's key in a token (PKCS#11 3.2)

**What it shows.** `/ca`'s issuing CA keeps its ML-DSA key in the tab. A CA's key is usually kept
behind an interface that makes and uses it without ever handing it out, and PKCS#11 3.2 (OASIS
Standard, 3 June 2026) is that interface with ML-DSA in it (section 6.67). `src/lib/pki/pkcs11Model.ts`
is a model of such a token, one slot and one session: the key pair is made inside it with
CKM_ML_DSA_KEY_PAIR_GEN, the private key sensitive and not extractable with CKM_ML_DSA its one
allowed mechanism, and every signature of the issuing CA's, on its own request, on the end entity's
certificate and on the CRL, is a C_SignInit and a C_Sign. Each request gets the answer the
standard's text gives, by name, and each call is recorded (row 4.4h.41).

**Held to a real token.** Kryoptic 1.5.5, a PKCS#11 3.2 software token, is built in CI and asked
the same 19 steps through its C interface (`tools/enterprise-pki/pkcs11_token.py`, standard library
only). It agrees with the model at 17; at two, both about the private key's handle after C_Logout,
it differs from the standard's text and the difference is pinned: logged out, it answers a
signature with the old handle with CKR_GENERAL_ERROR (the handle is invalid, section 5.6.10, and
C_SignInit lists CKR_KEY_HANDLE_INVALID); logged in again, it signs with it, where the standard
says the handle stays invalid. On the second, Kryoptic's maintainers answered on latchset/kryoptic#618 (2026-12-02/03): one reads section 5.6.10 as advice to applications not to rely on a handle across a logout, so a token that keeps it does not really break the standard, and another doubts that invalidating the handles would be useful; better return values would be worth having, at a low priority. The hierarchy whose issuing CA signs inside Kryoptic passes every
check `/ca` makes (row 4.4h.42).

**ML-KEM in the token.** The model token also makes ML-KEM key pairs and answers C_EncapsulateKey
and C_DecapsulateKey (sections 5.18.8, 5.18.9 and 6.68), the shared secret a generic secret the
application reads. `/ca`'s CMP exchange by the indirect method then works with the end entity's
ML-KEM key in the token: the token gives the encapsulation key for the request and decapsulates
the certificate's envelope, and only the shared secret leaves it (row 4.4h.44). Kryoptic answers
the 13 ML-KEM steps as the text does and decapsulates a real exchange's envelope (row 4.4h.45);
steps whose answer the text leaves open, such as a public key given to C_DecapsulateKey, whose
list of return values names an unwrapping key's, are left out of both.

**A third token, and a template it refuses.** wolfPKCS11 2.2.0, wolfSSL Inc.'s PKCS#11 3.2 module on
wolfCrypt (GPL-3.0-or-later, so built and loaded in the CI job `wolfssl` alone, from its release
archive pinned by SHA-256), is asked the same steps (row 4.4h.94). Its source at that tag has
CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA and CKM_HASH_ML_DSA (sections 6.67.4 to 6.67.6) but none of the
HashML-DSA mechanisms with a fixed hash, and CKM_ML_KEM_KEY_PAIR_GEN and CKM_ML_KEM with
C_EncapsulateKey and C_DecapsulateKey. It takes no CKA_ALLOWED_MECHANISMS, which section 4.8.2
gives every key: its WP11_Object_SetAttr has no case for the attribute, so a template naming it,
as the model's and the other tokens' do, is refused with CKR_ATTRIBUTE_VALUE_INVALID (section
4.1.1 keeps that for an invalid value of a valid attribute), and nothing after the key pairs can
be asked. That run is pinned whole; the same steps are then asked of keys made without the
attribute. It answers 16 of the 19 ML-DSA steps and 10 of the 13 ML-KEM steps as the text does;
the six others are pinned: a key it generates has no CKA_SEED, which the key pair mechanisms
contribute (sections 6.67.4 and 6.68.4), so reading it gives CKR_ATTRIBUTE_TYPE_INVALID rather than
CKR_ATTRIBUTE_SENSITIVE (section 5.7.5); logged out, the private key's handle gets
CKR_OBJECT_HANDLE_INVALID rather than C_SignInit's CKR_KEY_HANDLE_INVALID (section 5.13.1); logged
in again, it signs with that handle, as Kryoptic does; a ciphertext one byte short gets
CKR_FUNCTION_FAILED rather than CKR_WRAPPED_KEY_LEN_RANGE (section 5.18.9); and with an ML-KEM key
that allows any mechanism, a signature under CKM_ML_DSA gets CKR_KEY_FUNCTION_NOT_PERMITTED, where
section 5.1 ranks CKR_KEY_TYPE_INCONSISTENT higher. The hierarchy and the CMP exchange pass every
check with its keys inside it.

**OpenSSL as a consumer of the token.** pkcs11-provider 1.3.0, the provider through which OpenSSL
uses a PKCS#11 token, built in CI against the job's OpenSSL 4.1.1, lets OpenSSL use the same
Kryoptic token by pkcs11: URIs (RFC 7512), the token made by the tool the model's steps use
(`pkcs11_token.py --dir`) and kept once that tool has finished. `openssl req`, `openssl x509 -req`
and `openssl ca -gencrl` sign inside it the issuing CA's request, the end entity's certificate and
two CRLs of a hierarchy of `/ca`'s shape, which `/ca`'s checks pass (row 4.4h.62); `openssl cms
-decrypt` opens `/ca`'s CMP envelope with the end entity's ML-KEM key there, to the certificate the
page's token path recovered (row 4.4h.63); and `/ca`'s refusals asked through OpenSSL get the
text's answers from the token (row 4.4h.64). Unlike the model, pkcs11-provider asks the token to
copy the key into a session object (C_CopyObject) and uses the copy; PKCS#11 3.2 section 4.1.3
allows that for any key whose CKA_COPYABLE is TRUE, the default the model keeps, and the
difference is pinned.

**What it is not.** A model of where a CA's key is used from, not of how any key is stored: the
model's keys are in the tab's memory, and each CI token's in a file in the CI runner. Nothing is backed
up, no partition is cloned, and no QKD key and no ETSI GS QKD interface is involved.

**On the page.** A tab of `/ca` (`/ca?tab=token`) makes the model token and the hierarchy, and draws every
call to the token as a sequence (`src/lib/replay/tokenSteps.ts`): the private key lit at the
token alone, the signatures at the CA's software. Six buttons each ask the token for one thing
the standard says it must refuse, and the run ends on that call with its return value (row
4.4h.43).

## 13. Certificate status by OCSP (RFC 6960), signed with ML-DSA

**What it shows.** A CRL (section 4) lists every revoked serial; OCSP answers about one
certificate. The page's client asks the issuing CA's responder about the end entity's
certificate, and the answer carries the status the issuing CA's CRL gives: revoked, with its
date and reason, when the CRL lists the end entity, good otherwise, and unknown for a serial the
CA has no record of (`src/lib/pki/ocsp.ts`, `src/lib/pki/ocspScenario.ts`).

- **The request** follows RFC 9919 (July 2026, which obsoletes RFC 5019): one certificate, its
  CertID the SHA-256 of the issuer's name and key, and a nonce of 32 octets, the least RFC 9654
  (August 2024, which obsoletes RFC 8954) lets a requester use.
- **The answer** is a BasicOCSPResponse signed by the CA itself with its own key (on the page's
  default hierarchy the composite id-MLDSA65-ECDSA-P384-SHA512 of RFC 10073, or ML-DSA alone,
  RFC 9881, whose section 8.3 rules HashML-DSA out of OCSP too), or by a delegated responder with
  ML-DSA-65, whose certificate the CA issued with id-kp-OCSPSigning and id-pkix-ocsp-nocheck and
  which the answer carries in certs.
  Its ResponderID is byKey, as RFC 9919 asks of a newer responder; thisUpdate, nextUpdate (a day
  later; RFC 9919 makes it required) and producedAt are GeneralizedTime in Zulu with seconds.
- **The responder refuses** a nonce of 0 or over 128 octets with malformedRequest (RFC 9654) and a
  CertID whose hashes are not its CA's with unauthorized (RFC 9919 section 3.2.3); it echoes a
  nonce of 16 to 32 octets and answers others without one, as RFC 9654 allows.
- **The client checks** RFC 6960 section 3.2's six requirements in order, the signer's authority
  of the Authorized Responders section, under 4.2.2 (the CA, or a certificate the CA issued with id-kp-OCSPSigning, verifying
  under its key and valid now), and the nonce.

**Break it.** A byte of the answer's signature; another request's nonce; a delegate without
id-kp-OCSPSigning; a delegate the intermediate CA issued; an answer read after its nextUpdate; a
129-octet nonce; a CertID of the intermediate's key. Each fails first the check it names.

**Checked against OpenSSL 4.1.1** (row 4.4h.80), on an ML-DSA hierarchy, since OpenSSL 4.1.1 has
no composite ML-DSA. OpenSSL verifies the page's answers and
refuses one changed; as the CA's delegate, with the key the page made from a seed and wrote in
RFC 9881's seed form (the CA's own key never leaves the page), it answers the page's requests;
and it verifies the page's answer to its own request. Its defaults differ from the profile, and
the CI records how: its answers name the responder byName and leave out nextUpdate unless asked
(`-resp_key_id`, `-ndays`), it answers a nonce of 0 or 129 octets that a responder must refuse,
and its own request hashes the CertID with SHA-1 and carries a 16-octet nonce (the two nonce points
are openssl/openssl#33181, open since 2026-10-10).

**Checked against Bouncy Castle 1.87** (row 4.4h.82), on the ML-DSA hierarchy and on the page's
default composite one, which OpenSSL cannot read: Bouncy Castle reads the page's request,
verifies the page's answers (the composite one too, refusing a byte changed in either part of its
signature) and answers the page's requests as the CA's delegate. Its first run refused the page's
CertID: it compares CertIDs whole, and the page wrote the hash identifier with NULL parameters,
where RFC 5754 section 2, to which RFC 9919 refers for SHA-256, says implementations MUST generate
them absent. The page now does, and answers a CertID in the request's own encoding, OpenSSL's
NULL parameters included.

**In the CBOM** (row 4.4h.83). An unbroken run the client took adds the protocol, its signature
algorithm, SHA-256 (the CertID) and SHA-1 (the ResponderID's KeyHash), and, when a delegate signed,
the delegate's key and certificate, its extendedKeyUsage and id-pkix-ocsp-nocheck listed.

**What it is not.** A model of a responder, in the tab: it signs at once, keeps nothing and is on
no network. The page asks only about the hierarchy's end entity.

## 14. A first certificate by CMP, protected with PBMAC1 from a shared secret

**What it shows.** Section 5's end entity already holds a signature certificate and signs its
request. An end entity that holds none cannot. CMP's answer is secret information the end entity
and the CA share, established out of band with a reference number, and a MAC from it on every
message (RFC 9810 section 5.1.3 on shared secret information). The page runs the exchange end to end, both parties in the tab
(`src/lib/pki/cmpMac.ts`, `src/components/CmpMacSection.tsx`): the four messages of RFC 9810
Appendix C.4, the basic authenticated scheme.

1. **ir.** One CertReqMsg (RFC 4211) with the end entity's name and a new ML-DSA key, ML-DSA-44,
   -65 or -87, and proof of possession by a signature of that key over the DER of the certReq
   (POPOSigningKey without poposkInput, RFC 9810 section 5.2.8 on POPOSigningKey).
2. **ip.** The issuing CA of section 3 issues the certificate (digitalSignature alone) and returns
   it in the clear, with the root in caPubs and the intermediate and issuing CA certificates in
   extraCerts.
3. **certConf** with the certificate's hash, as section 5 computes it, and 4. **pkiconf.**

**The MAC is PBMAC1** (RFC 8018 section 7.1), the password-based MAC RFC 9481 section 6.1.2 gives
CMP; its section 7.1 lists PBMAC1 as mandatory, with PBKDF2 and HMAC-SHA-256, lists the older
PasswordBasedMac as optional, and recommends PBMAC1. The MAC key is PBKDF2 of the secret with a
salt, an iteration count, a key length and a PRF, all carried in the message's protectionAlg (RFC
8018 Appendices A.2 and A.5), and the MAC is an HMAC over the DER of the message's header and
body. The reader picks HMAC-SHA-256, -384 or -512, for the PRF and the MAC alike, and 1,000,
10,000 or 100,000 iterations; the salt is 16 new octets for each exchange. As RFC 9483 section
4.1.5 has it for MAC-based protection, the end entity's sender name carries the reference number
in a commonName alone, senderKID is the same reference, no message carries a protection
certificate, and the CA answers with the request's parameters.

**Where it leaves the RFCs' profiles**, and says so on the page:

- Appendix C.4 assumes the end entity can authenticate the CA's signature by out-of-band means.
  This one holds the secret and nothing else. It takes the root from caPubs, which RFC 9810
  section 5.3.2 says may be directly trusted when the message is protected with shared secret
  information, builds the path from the new certificate to that root through extraCerts, which no
  protection covers, and checks it as section 3 checks one.
- Every message is cmp2021, the one version the lab's CA supports (section 5), where RFC 9483
  section 3.1 sends cmp2000 unless cmp2021 syntax is needed. Under an ML-DSA issuing CA the
  certConf names SHA-512 in hashAlg, which is such syntax.

**The parameters a party takes.** RFC 9481 sets no minimum for PBMAC1's parameters. The lab's
parties take PBKDF2, the one key derivation function RFC 8018 section 7.1 allows, with
HMAC-SHA-256, -384 or -512, a salt of at least eight octets and at least 1,000 iterations. The
last two RFC 8018 sections 4.1 and 4.2 recommend and do not require, and the page says which.
Two more limits are the lab's own: at most 1,000,000 iterations, so that a message nobody has
authenticated yet cannot keep a party computing, and a key length that is given and is the MAC's
output length.

**The shared secret is a lab value**: the SHA-256 of a published sentence, written as 64
hexadecimal characters, under the reference number `pqcqkd-lab-device-0001`. The page prints both
and says it protects nothing. A real one comes from a random number generator, its entropy at
least the security strength of the key material the operation manages, here the new key and the
root (RFC 9810 section 8.7).

**Break it.** Ten ways, each with what the page does and why:

- another secret; the salt, or the iteration count, changed after the request was protected; the
  MAC cut to half its length: the MAC does not verify, and the CA answers badMessageCheck, RFC
  9810's failInfo for an integrity check that failed. The CA cannot tell these apart;
- a reference number the CA does not know: badMessageCheck too (RFC 9483 section 3.5, a senderKID
  that identifies no key material), and no MAC is computed;
- the request protected with PasswordBasedMac (RFC 9810 section 5.1.3 on shared secret information), the older algorithm,
  with a correct MAC for the same secret: the CA takes PBMAC1 alone, which RFC 9481 recommends
  over it, and answers badAlg without computing it;
- 100 iterations, or a 4-octet salt, each a correct PBMAC1: under what RFC 8018 recommends, and
  the CA answers badAlg. Neither is a rule of RFC 9481;
- a changed byte of the proof of possession: the request's MAC verified, so the CA answers with
  an ip whose status is rejection, badPOP, still MAC-protected (RFC 9483 section 3.6.2), and the
  end entity sends no certConf (section 4.1.1);
- a changed byte of the ip's MAC: the end entity stops before it reads the certificate.

The first eight the CA answers with an error message. RFC 9810 section 5.3.21 has a CA always sign
one. The end entity, holding no trust anchor yet, cannot tell whose signature it is, and stops
either way; the page says so in the check's detail.

**Checked against** (rows 4.4h.100 to 4.4h.104). PBMAC1 against Node's own PBKDF2 and HMAC. Both
ways with Bouncy Castle 1.87 in the CI job `enterprise-pki`: it verifies every MAC, proof of
possession, path and certHash of seventeen exchanges the page makes, with the lab's secret, and
refuses the broken ones where the page stops them; and the page's checks read ten exchanges Bouncy
Castle makes as both parties. Two differences are recorded, and are differences of policy, not
faults: Bouncy Castle verifies a PBMAC1 of 100 iterations, one with a 4-octet salt, one with a
20-octet key for HMAC-SHA-256 and one whose PRF is HMAC-SHA-1, all of which the page's CA
refuses. OpenSSL 4.1.1's cmp client, given the reference and the secret, has no PBMAC1 for CMP: it
sends PasswordBasedMac in cmp2000, a correct one, which the test computes itself, and the page's
CA answers badAlg and unsupportedVersion.

**In the CBOM** (row 4.4h.104). A published run adds the protocol, PBMAC1 with the PBKDF2 and the
HMAC it is made of, named by the CycloneDX registry's patterns with the hash, the iteration count
and the key length the request chose, the new key's set, and the new certificate. The secret is
not in it.

**What it is not.** Not RFC 9483's Lightweight CMP Profile whole, and no claim of conformance to
any profile. No central key generation, no polling, no implicit confirmation, no registration
authority between the parties, and nothing on a network.

## Sources (read 2026-11-29)

- RFC 5280; RFC 2986; RFC 4211; RFC 9810 (July 2025), its sections on KEM keys, on POP
  structures and on certificate confirmation; RFC 9481; RFC 9629; RFC 9881; RFC 9935;
  RFC 9936 (March 2026); RFC 10073: <https://www.rfc-editor.org/>.
- For section 13 (read 2026-12-06): RFC 6960; RFC 9654 (August 2024, obsoletes RFC 8954); RFC
  9919 (July 2026, obsoletes RFC 5019): <https://www.rfc-editor.org/>.
- For section 14 (read 2026-12-13): RFC 9810 sections 5.1.1, 5.1.3 (its part on shared secret
  information), 5.2.3, 5.2.8 (POPOSigningKey), 5.3.2, 5.3.18, 5.3.21, 7 and 8.7 and Appendix
  C.4; RFC 9481 sections 4.4.1, 6.1, 6.2.1 and 7.1; RFC 9483 sections 3.1, 3.2, 3.5, 3.6 and
  4.1.5; RFC 8018 sections 4.1, 4.2, 5.2 and 7.1 and Appendices A.2 and A.5; RFC 4211 section
  4.4 and RFC 9045 for PasswordBasedMac: <https://www.rfc-editor.org/>.
- draft-ietf-plants-merkle-tree-certs-09 (2026-12-02):
  <https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/>.
- draft-ietf-tls-trust-anchor-ids-08 (2026-12-02):
  <https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/>.
- C2SP, "Merkle Tree Certificates With Tiled Transparency Logs" (mtc-tlog; its landmarks section,
  commit d35150e of 2026-11-17, holds the landmark format -08 section 6.4.3 defined, and the tag
  mtc-tlog/v0.2.0 of 2026-12-04, which Chrome's quantum-resistant root program policy v1.0.0 cites,
  writes it out with an example, read and written back by the tests; CC BY 4.0):
  <https://c2sp.org/mtc-tlog>.
- Bouncy Castle 1.87 release notes and README (tag `r1rv87`):
  <https://github.com/bcgit/bc-java>.
- pkilint v0.13.5: <https://github.com/digicert/pkilint>.
- cfssl v1.7.2: <https://github.com/cloudflare/cfssl>.
- zlint v3.7.4: <https://github.com/zmap/zlint>.
- EJBCA CE r9.6.3 and the EJBCA 9.6 documentation (installation prerequisites, post-quantum
  keys and signatures): <https://github.com/Keyfactor/ejbca-ce>,
  <https://docs.keyfactor.com/ejbca/9.6/post-quantum-cryptography-keys-and-signatures>.
