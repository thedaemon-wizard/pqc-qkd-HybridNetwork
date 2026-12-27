# Questions people ask

Short answers in plain words, each pointing to the document that says it in full.
Nothing here goes beyond those documents; where they disagree with this page, they
are right and this page is out of date.

## About the project

### Is this a product we can deploy to protect our network?

No. It is a research proof of concept. It has no FIPS or Common Criteria
certification and is not for production deployment. See
[`LIMITATIONS.md`, residual limitations](LIMITATIONS.md#3-residual-limitations).

### Is the quantum key distribution real hardware?

No. The QKD link is simulated: there are no fibres, photons or detectors. A BB84
simulator with seven selectable backends sits behind the ETSI GS QKD 014 REST
interface, and the rest of the stack takes keys from it as it would from a device.
See [the architecture](../README.md#2-architecture) and
[`LIMITATIONS.md`, QKD physical simulation](LIMITATIONS.md#1-qkd-physical-simulation).

### Could we connect our vendor's QKD equipment instead of the simulator?

Not by changing one setting. The stack reads keys over the ETSI GS QKD 014
interface, and the key server it uses is chosen by the `KMS_URL` environment
variable, but ETSI 014 runs over mutually authenticated TLS, which this repository
does not wire: it passes no certificates. A real device also needs the vendor's SAE
IDs. Vendor-specific drivers and HSM-backed key-management APIs are out of scope.
See [`LIMITATIONS.md`, hardware connectivity](LIMITATIONS.md#2-hardware-connectivity).

### Which research papers is the design based on?

*PQC-Enhanced QKD Networks: A Layered Approach* (Spooren et al.,
[arXiv:2604.05599](https://arxiv.org/abs/2604.05599), CC BY 4.0, with a copy under
`references/`) and *QuLore* (Sanz et al.,
[arXiv:2511.22416](https://arxiv.org/abs/2511.22416), cited only). How each of the
paper's claims maps to this implementation is in
[`paper_mapping.md`](paper_mapping.md).

## Cryptography

### Which algorithms protect the two VPN tunnels?

- **IPsec lane:** IKEv2 with ECP-256 plus ML-KEM-768 as an additional key exchange
  (RFC 9370), and a post-quantum preshared key (RFC 8784) derived as
  HKDF-SHA3-256 over the QKD key and a PQC key, installed into strongSwan over VICI.
- **WireGuard lane:** the `wg0` hop tunnel's preshared key is the same kind of
  HKDF-SHA3-256 combination. The PQC half comes from arnika's PQC-HPKE, whose KEM
  is MLKEM1024-P384. The `wg1` data tunnel inside it is keyed by Rosenpass
  (Classic McEliece 460896 with Kyber512).
- WireGuard's own handshake still uses Curve25519 and ChaCha20-Poly1305; the
  preshared keys are layered on top of it.

See [the architecture](../README.md#2-architecture),
[`threat-model.md`, why hybrid](threat-model.md#4-why-hybrid-specifically) and
[`vici-ppk.md`](vici-ppk.md).

### Why combine different key agreement methods instead of trusting one?

Each part rests on a different hardness assumption, and they are combined so that
breaking one alone is not enough. arnika derives each key from both the QKD key and
the PQC key, so an attacker needs both halves; its PQC-HPKE pairs ML-KEM-1024 with
P-384. See [`threat-model.md`, why hybrid](threat-model.md#4-why-hybrid-specifically).

### Is the setup approved for US national security systems (CNSA 2.0)?

No. The IPsec lane negotiates ML-KEM-768, and CNSA 2.0 approves only ML-KEM-1024
for key establishment. The project does not claim CNSA 2.0 conformance. See
[`threat-model.md`, migration mandates](threat-model.md#5-migration-mandates-in-force)
and [what it does not claim](threat-model.md#6-what-this-project-does-not-claim).

### Has Classic McEliece been broken?

Not in practice. Preprints since August 2026 give conditional, heuristic cost
estimates below the claimed security level, and one of their authors writes that
none of it is close to practical. On 2026-09-29 BSI advised that Classic McEliece
should currently no longer be used in new development. In this stack it protects
only the key of the `wg1` data tunnel. See
[`threat-model.md`, section 4.1](threat-model.md#41-the-code-based-half-is-under-active-analysis-as-of-december-2026).

### Is the key combiner NIST-approved?

No, and the project does not claim it is. See
[what it does not claim](threat-model.md#6-what-this-project-does-not-claim) and
[`vici-ppk.md`](vici-ppk.md).

### Are the keys kept in a hardware security module?

No. The project implements no HSM. PKCS#11 appears only in the model, on `/ca?tab=token`,
of an issuing CA whose keys sit in a token; CI runs that model against software tokens
(Kryoptic and SoftHSMv2). HSM-backed key-management APIs are out of scope. See
[`threat-model.md`, section 7](threat-model.md#7-relationship-to-qci-cat-and-what-this-repository-does-not-implement)
and [`LIMITATIONS.md`, hardware connectivity](LIMITATIONS.md#2-hardware-connectivity).

## Keys and rotation

### How often are the tunnel keys replaced?

On a configurable interval: every 30 seconds in the demo; the paper uses 120
seconds. On the IPsec lane every rotation re-authenticates the IKE SA, so each
rotation starts a new key epoch. On the WireGuard lane a new preshared key takes
effect at WireGuard's next handshake, about every 120 seconds while traffic flows.
See [the README](../README.md), [`threat-model.md`, section 2.1](threat-model.md#21-why-rotation-cadence-is-a-defence-at-all)
and [`LIMITATIONS.md`, residual limitations](LIMITATIONS.md#3-residual-limitations).

### What happens if a key server or the other end fails during a rotation?

The stack runs arnika's `QkdAndPqcRequired` mode: a missing acknowledgement,
`key_ID` or PQC key installs a random key, so a failed rotation invalidates the
tunnel instead of extending the previous key. See
[the architecture](../README.md#2-architecture).

### Why replace keys often at all?

Against an adversary who records traffic now to decrypt it later, frequent rekeying
multiplies the work needed to recover plaintext: each recovery is worth only one
epoch of traffic. On the WireGuard lane the epoch is set by WireGuard's own
handshakes, not by the rotation interval. See
[`threat-model.md`, section 2.1](threat-model.md#21-why-rotation-cadence-is-a-defence-at-all).

## Threat and timelines

### If quantum computers that break today's encryption are years away, why act now?

Ciphertext recorded today can be decrypted once such a computer exists ("harvest
now, decrypt later"), and migration has to start before the threat arrives, by as
long as the data must stay confidential (Mosca's inequality). See
[`threat-model.md`, sections 1 and 2](threat-model.md#1-the-adversary).

### When will a quantum computer break RSA or elliptic-curve cryptography?

No date is defensible, and the threat model gives none. What exists are expert
probabilities and resource estimates, both moving one way. For example, a 2025
survey puts a cryptographically relevant quantum computer within 10 years at 28–49
%, and one 2025 estimate breaks RSA-2048 in under a week with fewer than a million
noisy qubits. See
[`threat-model.md`, section 3](threat-model.md#3-what-the-estimates-actually-say--and-what-they-do-not).

### Which government deadlines does the project track?

The threat model lists the mandates in force, with their sources. For example:
- the UK NCSC asks for discovery and an initial plan by 2028, the highest-priority
  migrations by 2031, and completion by 2035;
- NSA's CNSA 2.0 has new acquisitions supporting it from 2027-01-01, VPNs and
  routers exclusive by 2030, and all national security systems by 2035;
- the EU NIS Cooperation Group's roadmap has national roadmaps by end-2026,
  high-risk uses by end-2030 and medium-risk by end-2035;
- Japan's government agencies are to migrate "in principle" by 2035, and on
  2026-12-25 the Prime Minister asked for high-priority systems to be migrated
  by 2031.

See [`threat-model.md`, section 5](threat-model.md#5-migration-mandates-in-force).

## Using and testing it

### How can I run it on my own machine?

```bash
git clone --recurse-submodules https://github.com/thedaemon-wizard/pqc-qkd-HybridNetwork.git
cd pqc-qkd-HybridNetwork
make init
make build
make up
```

The first build takes about 3–5 minutes. Then open <http://localhost:5173>. The
configuration variables are in [`BUILD.md`](BUILD.md). See
[the quickstart](../README.md#3-quickstart).

### Which pages run entirely in my browser?

The PKI, TLS, CA, OpenPGP and CV-QKD labs (`/pki`, `/tls`, `/ca`, `/pgp`, `/cv-qkd`) and the Protocol
Lab are client-side simulations, labelled as such before anything is shown or runs.
`/qkd-protocols` and `/dnssec` are models, labelled the same way. `/interop` is the
repository's record of its own tests. What each of the other pages computes in the
browser, and what it needs the backend for, is in [`webui-pages.md`](webui-pages.md).

### Can visitors to a public deployment change the simulator for everyone?

Not by default. With `ENABLE_LIVE_PARAM_OVERRIDES` off, the routes that change the
simulator's parameters or backend answer 403, and `/physics` changes only the model
in your own browser. See
[`webui-pages.md`, server-side switches](webui-pages.md#server-side-switches).

### How is a change tested before it goes live?

`make test` runs the host test suite and `make smoke` a live end-to-end subset. The
release gates, checked in CI and by hand, including a browser pass over every page,
are in [`VERIFICATION_CHECKLIST.md`](../VERIFICATION_CHECKLIST.md). See
[the verification section](../README.md#4-verification).

### Which public test suites and other implementations is the code checked against?

Among others, Wycheproof, x509-limbo and the IETF LAMPS reference implementation,
plus a corpus of the lab's own broken output; see
[`breaking-our-own-lab.md`](breaking-our-own-lab.md). The comparisons with other
implementations are listed on the `/interop` page, which says it is the repository's
record of its own tests, not a certification.

### Do you probe or scan other organisations' systems?

No. Each broken artifact the checks use is one of the lab's own, and nothing is aimed
at anyone else's system. See [`breaking-our-own-lab.md`](breaking-our-own-lab.md).

## Reuse

### Can we reuse the code in a commercial product?

The repository's own code is under Apache-2.0, a permissive licence that allows
commercial use on its conditions. [`NOTICE`](../NOTICE) lists the submodules and
their terms, including the copyleft ones a redistributor must know about. The
verification cards in [`cards/`](cards/README.md) are under CC BY 4.0.
Redistributing cryptographic software may also fall under export controls such as
ECCN 5D002, so check your jurisdiction. See [the licence section](../README.md#6-license)
and [`LIMITATIONS.md`](LIMITATIONS.md#3-residual-limitations).

### How should we cite this project?

[`CITATION.cff`](../CITATION.cff) carries the citation metadata, which GitHub offers
as "Cite this repository". Releases are git tags numbered by Semantic Versioning;
while the major version is 0, any release may change configuration or interfaces.
See [releases and citation](../README.md#releases-and-citation).
