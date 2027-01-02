# References

Every external work this project relies on, with a stable identifier and — for
anything redistributed in this repository — its licence.

Every arXiv number and DOI below was looked up on 2026-12-28: each leads to a
work its row names, and none is marked as withdrawn. The tables of section 2,
the developments of 2026-06 to 2026-09 and the regulators' pages that could be
read were checked on 2026-12-27. What a row says about a work's content dates
from the day the row or its section gives or, where none is given, from
2026-09-25 or the day the row was added.

---

## 1. Papers

### Redistributed here

| Work | Identifier | Licence | File |
|---|---|---|---|
| P. Spooren, A. Neuhold, S. Ramacher, T. Hühn, *PQC-Enhanced QKD Networks: A Layered Approach* | [arXiv:2604.05599](https://arxiv.org/abs/2604.05599) | **CC BY 4.0** — redistribution permitted with attribution | [`references/PQC-Enhanced_QKD_Networks_A_Layered_Approach.pdf`](../references/PQC-Enhanced_QKD_Networks_A_Layered_Approach.pdf) |

This is the paper the PoC reproduces: the layered model in
[`ARCHITECTURE.md`](../ARCHITECTURE.md), the `/paper-flow` page's Table 1
packet budgets, and the multi-hop trusted-node figure all come from it.

Page 1 of the redistributed file reads "This is the full version of a paper
which appears in the IEEE International Conference ... (C) IEEE, 2026", which
looks at first glance to contradict the licence column. It does not: that line
covers the *conference* version (DOI
[10.1109/QCNC69040.2026.00060](https://doi.org/10.1109/QCNC69040.2026.00060)),
while the arXiv full version this file came from is posted by the authors under
CC BY 4.0 -- confirmed on the arXiv abstract page, which is what governs the
copy shipped here. Recorded because the apparent conflict is on the first page
a reviewer opens, and "why are you redistributing an IEEE PDF" is a reasonable
question to be able to answer without re-deriving the checks.

Andreas Neuhold, a co-author of this paper, is also an author of QCI-CAT
deliverable D6.1 and one of [arnika](https://github.com/arnika-project/arnika)'s
original developers at CANCOM (section 3); arnika is this project's
key-management layer.

### Directly comparable work on hybrid QKD/PQC for IPsec

| Work | Identifier | Why it matters here |
|---|---|---|
| Blanco-Romero, Otero García, Sobral-Blanco, Almenares Mendoza, Fernández Vilas, Fernández-Veiga, *Hybrid Quantum Security for IPsec* | [arXiv:2507.09288](https://arxiv.org/abs/2507.09288) | The first systematic comparison of **sequential vs parallel** hybrid QKD-PQC key establishment for IPsec, by the UC3M / UVigo group behind QURSA. It supports one layer of this design and criticises another. Supported: arnika's `HKDF(QKD ‖ PQC)` is a *parallel* combination -- both secrets are obtained independently and combined once -- and the paper finds parallel schemes avoid the multiplicative latency of sequential ones. But its own parallel implementation is two strongSwan `key_exchange_t` plugins inside IKEv2, released as the QURSA plugin considered and not adopted below (the paper's reference [55]); and its latency critique names the *"sequential methods mandated by RFC 9370"*, which is what this project's IPsec lane uses (ECP-256, then ML-KEM-768). |
| *Quantum-safe IPsec in the banking industry* | [arXiv:2604.12985](https://arxiv.org/html/2604.12985v1) | 2026 deployment case study in a regulated sector — useful as a reality check on rotation cadence and operational constraints. |
| *Practical hybrid PQC-QKD protocols with enhanced security and performance* | [arXiv:2411.01086](https://arxiv.org/abs/2411.01086) | Security and performance analysis of the hybrid construction itself. |

### A different architecture, considered and not adopted

[`qursa-uc3m/qkd-plugins-strongswan`](https://github.com/qursa-uc3m/qkd-plugins-strongswan)
integrates QKD into strongSwan as an IKEv2 **key-exchange method** (proposals
of the form `aes128-sha256-qkd`), supporting both ETSI GS QKD 014 and 004. It
is the implementation behind arXiv:2507.09288's parallel construction (above).

That is a genuinely stronger claim than what this project does: a KE method
feeds the QKD secret into `SKEYSEED` directly, whereas RFC 8784 mixes the PPK in
via `prf+` afterwards. It was not adopted for two reasons, in order of weight:

1. **It does not interoperate.** A custom KE method requires the same plugin on
   both peers. RFC 8784 is a standard that any conforming implementation
   already speaks.
2. **Maintenance**, a weaker reason since 2026-12-23. When this was decided the
   repository had nine commits by one author and defaulted to strongSwan
   6.0.0beta6. Its release 1.1.0 (2026-12-23; 31 commits, two authors) builds
   against 6.2.0, the version this project pins, by default and in its CI, and
   its README lists 6.2.0 in both of its tested profiles. The first reason stands:
   its README asks for the same build options and provider version on both peers.

Licensing is **not** a reason, although an earlier version of this list said it
was "unclear from the repository". The repository ships an MIT `LICENSE.txt`,
added on 2025-05-19; GitHub's detector reports NOASSERTION only because of the
contributor lines in its header. As a charon plugin it links against
GPL-2.0-or-later strongSwan, as any charon plugin does.

The same group's `qkd-kem-provider` (tag 0.3.0) and its required
`qkd-etsi-api-c-wrapper` (commit `666ecd47`) are pinned as source-only submodules
and compared by source facts, not built or run, in `docs/keyrate.md` section 10.11.
The plugin above remains unadopted and is not a submodule.

Worth revisiting if it matures, because the security argument is better.

### Referenced but **not** redistributed

| Work | Identifier | Licence | Why not included |
|---|---|---|---|
| A. Sanz, E. Salegi, A. Atutxa, D. Franco, J. Astorga, E. Jacob, *QuLore: An Adaptive Security Framework to Extend Quantum-Safe Communications to Real-World Networks* | [arXiv:2511.22416](https://arxiv.org/abs/2511.22416) | **CC BY-NC-ND 4.0** | NonCommercial **and** NoDerivatives. Redistributing it from a repository whose own licence permits commercial use is not clearly permitted, so only the citation is kept. Read it at the arXiv link. |

### Developments after this project's design freeze (2026-06 → 2026-09)

Re-checked 2026-12-27. These postdate the design and are recorded for the next
revision rather than being implemented here.

| Work | Identifier | Why it matters here |
|---|---|---|
| Dosan, **Spooren**, … **Hühn**, de Vries, *Secure Medical Data Transmission Using Quantum Key Distribution and Post-Quantum Cryptography in Real-World Fiber Networks* | [arXiv:2608.18869](https://arxiv.org/abs/2608.18869) (v1 2026-08-19, v2 2026-09-11, **CC BY 4.0**) | The field-deployment sequel to the paper this PoC reproduces, by overlapping authors. Entanglement-based BBM92 over about 140 km of mixed aerial and buried fibre in Thuringia, trusted nodes at Erfurt and Jena, with **arnika** delivering ETSI GS QKD 014 keys to hop-by-hop WireGuard tunnels. It layers post-quantum protection differently from this repository (below the table). Its measured link values (further below) are restated on `/physics` and `/protocol-lab`. |
| Paixão, Tomkelski, Freire *et al.*, *Real-Time VPN Traffic over ETSI GS QKD 014 Key Delivery with a LuxQuanta NOVA QKD Platform* | [arXiv:2607.06602](https://arxiv.org/abs/2607.06602) (2026-07-07) | Binds the ETSI `key_ID` into the AES-GCM **AAD**, cryptographically tying the key identifier to the ciphertext. A concrete hardening this project does not yet do. |
| Malik, Anwar, Raza, *Beyond the Quantum Promise: A Security Analysis of Classical Control in Quantum Key Distribution* | [arXiv:2608.07626](https://arxiv.org/abs/2608.07626) (2026-08-07) | Tamarin analysis of 23 ETSI/ITU-T QKD documents. Its finding **V3 (message reflection: MAC inputs lack role binding)** is worth checking against any shared-PSK control channel — see the open question in [`vici-ppk.md`](vici-ppk.md). |
| Blanco-Romero, Almenares Mendoza, García Rubio, Campo, Díaz Sánchez, *On the Practical Feasibility of Harvest-Now, Decrypt-Later Attacks* | [arXiv:2603.01091](https://arxiv.org/abs/2603.01091) (2026-03-01, **CC BY 4.0**) | Recasts HNDL as adversary economics rather than a date, with a testbed over TLS 1.2/1.3, QUIC and SSH. Because "retaining intercepted traffic is economically trivial", the levers that act on the adversary alone are **rekeying frequency and key size** — the argument for this project's rotation cadence, which shortens key epochs on the IPsec lane and not on the WireGuard lane ([`threat-model.md` §2.1](threat-model.md)). Names the absence of in-band ephemeral rekeying in TLS 1.3 and QUIC as a critical protocol gap (§1). **It does not discuss IPsec, IKEv2 or WireGuard**, so applying it to these lanes is this project's inference, marked as such in [`threat-model.md` §2.1](threat-model.md). |
| Grover, Haile, Pedersen, Uner, Erickson, *A Scenario-Based Evaluation of CRQC+AI Vulnerability Spectrum for TLS 1.3 Cryptographic Dependencies* | [arXiv:2608.23785](https://arxiv.org/abs/2608.23785) (2026-08-24, v3 2026-11-28, **CC BY 4.0**) | v3 puts RSA risk crossing **50% between 2029 and 2032**, and PQC risk above zero only after 2031 to 2034 and only under an unproven assumption (its PDF; the abstract on the arXiv page still gives the earlier 2030-2032 and 2032-2035). It argues that crypto-agility and hybrid deployment are necessary complements to migration. The closest thing published in 2026-07/08 to a revised timeline, and it supports the hybrid thesis directly rather than by analogy. **No revised expert-elicitation survey was found for that window** (on 2026-12-27 its publishers still listed the report of March 2026 as the latest), and the canonical RSA-2048 resource estimate (arXiv:2505.15917, Gidney) is **still unrevised at v1**. The physical-qubit counts have moved in preprints, though -- see the rows below and [`threat-model.md` §3](threat-model.md). |
| Webster, Peham, Cohen, RSA-2048 on fixed degree-8 connectivity | [arXiv:2609.21249](https://arxiv.org/abs/2609.21249) (2026-09-18, preprint, arXiv non-exclusive licence) | *"a 2048-bit RSA integer can be factored in one month with approximately 120 000 physical qubits"* at a physical error rate of $`10^{-3}`$, 1 µs code cycle and 10 µs reaction time. Builds on the QLDPC-based estimate that first went below $`10^{5}`$ physical qubits (arXiv:2602.11457, "Pinnacle"). Both are preprints under stated hardware assumptions, not demonstrations; they lower the count Gidney's 2025 estimate gave, which is unrevised. |
| Babbush, Zalcman, Gidney et al. (Google Quantum AI and co-authors), ECDLP-256; ECDSA.Fail point-addition circuits | [arXiv:2603.28846](https://arxiv.org/abs/2603.28846) (2026-03-30; v2 of 2026-04-15 fixed a bug that allowed an exploit against the zero-knowledge proof validating its circuits), published as PRX Quantum **7**, 031001 (2026-08-21), [doi:10.1103/j3xf-bw18](https://doi.org/10.1103/j3xf-bw18); [arXiv:2609.09582](https://arxiv.org/abs/2609.09582) v2 (2026-09-19) and its companion [arXiv:2609.28882](https://arxiv.org/abs/2609.28882) (2026-09-24), all **CC BY 4.0** | Computed for **secp256k1**, so for the classical halves here -- the IPsec lane's ECP-256 (P-256) and WireGuard's X25519 -- a same-order proxy, not an estimate. Babbush et al.: 256-bit ECDLP with at most 1200 logical qubits and 90 million Toffoli gates, under half a million physical qubits. ECDSA.Fail reports point-addition circuits below those thresholds under different accounting; the companion arXiv:2609.28882 says itself that its results *"concern individual window-selected additions, not complete Shor computations"*. |
| Cain, Xu, King, Picard, Levine, Endres, Preskill, Huang, Bluvstein, *Shor's algorithm is possible with as few as 10,000 reconfigurable atomic qubits* | [arXiv:2603.28627](https://arxiv.org/abs/2603.28627) (2026-03-30, preprint, arXiv non-exclusive licence) | The one 2026 estimate computed for **P-256** itself: discrete logarithms on P-256 *"could be just a few days for a system with 26,000 physical qubits"*, and Shor with *"as few as 10,000 reconfigurable atomic qubits"* -- the lowest physical count in this table, for neutral atoms under the paper's stated assumptions. |
| Häner, Tripier, Young, Naehrig et al., *Computing 256-bit elliptic curve discrete logarithms in 26 days on a fault-tolerant trapped-ion quantum computer with 20,000 qubits* | [arXiv:2609.05625](https://arxiv.org/abs/2609.05625) (2026-09-04, CC BY-NC-ND 4.0, cited only) | secp256k1 ECDLP with about 1450 logical qubits and 40 million Toffoli gates, compiled to a trapped-ion architecture. A preprint under stated hardware assumptions, not a demonstration. |
| Karagiannis, *Quantum Attacks on P-256 and secp256k1: An Apples-to-Apples Fault-Tolerant Cost Audit Through 2026* | [arXiv:2612.44965](https://arxiv.org/abs/2612.44965) (2026-12-28, preprint) | Costs 20 circuits of 11 studies under one surface-code model. Its two matched pairs say how good secp256k1 is as a stand-in for P-256: P-256 needs the same physical qubits to within 4 %, and 1.45 to 1.93 times the expected runtime. It gives no date, and leaves out neutral atoms, trapped ions and cat qubits. |
| Wang, Saxena, *Pre-Q-Day Watch: A Daily Web Tracker for the Post-Quantum Transition After Early AI-Driven Cryptographic Warnings* | [arXiv:2612.25886](https://arxiv.org/abs/2612.25886) (2026-12-16, preprint) | Builds the certificate chain of 15,103 sites each day as a browser does. On 14 December 2026 13,116 sites answered, and 3,307 of them (25.2 %) had an authority with P-256 in the chain, www.google.com and www.cloudflare.com among them, which then had such an intermediate. `/tls` cites it beside its own count of the roots on the shipped lists |
| Karagiannis, *Harvest-Now, Forge-Later: Classical Trust Ends at Removal, Not Adoption* | [arXiv:2612.11354](https://arxiv.org/abs/2612.11354) (v2 of 2026-12-08, preprint) | Argues that a migration of signatures is measured by the removal of the old trust anchors, and finds that where a list of authorities is renewed only with the operating system a large share of devices stays behind. The reason for which `/tls` counts what the shipped lists still have (row 4.4m.10) |
| Chailloux, Goudarzi, Joux, de La Vieuville, Pappalardo, *Shor Cuts: Factoring RSA-2048 with Fewer Logical Qubits and Fewer Shots* | [arXiv:2612.28634](https://arxiv.org/abs/2612.28634) (2026-12-17, preprint) | RSA-2048 with about 1200 logical qubits, against around 1400 before, for slightly fewer than four times as many Toffoli gates. A count of logical qubits only: the audit in the row above finds, for elliptic curves, that fewer of these need not mean fewer physical ones. |
| Wickramasinghe, Li, Jha, Shaghaghi, *Mind the Gap: Policy vs Reality in Post-Quantum TLS Deployment* | [arXiv:2607.29005](https://arxiv.org/abs/2607.29005) (2026-07-31, **CC BY 4.0**), published in the Proceedings of the 2026 ACM Internet Measurement Conference, pp. 256-275 (2026-10-12), [doi:10.1145/3777912.3839797](https://doi.org/10.1145/3777912.3839797) | 2 billion handshakes over 1M domains from 11 vantage points. Finds **"National timelines and sectoral priorities show limited correspondence with observed deployment patterns"** and no meaningful PQ-TLS latency penalty. Useful as feasibility evidence: the gap this project works in is measured, not asserted. |
| Raubitzek, Strasser, Ramacher, Lebeth, **Neuhold**, Pacher, on national-scale QKD network planning | [arXiv:2604.06764](https://arxiv.org/abs/2604.06764) (2026-04-08, **CC BY 4.0**) | Monte-Carlo planning method giving **per-hop lengths and trusted-repeater counts** for a country-scale network: for Austria, a mean hop of 22.9 km and a maximum of 52.3 km after route adjustment (15.3 and 34.9 km raw). Shares an author with the paper this PoC reproduces. It gives **no distribution of hops per end-to-end path**, so it does not by itself justify `/paper-flow`'s 1-8 hop range; an earlier version of this row said it did. |

**How arXiv:2608.18869 layers PQC, and how this repository differs.** In the
paper, arnika injects QKD-only keys into each hop's WireGuard tunnel, and
post-quantum protection is a separate end-to-end tunnel between the two end
nodes, which the trusted nodes forward without holding its key. Since
2026-09-26 the two-node WireGuard lane here has the same shape -- a `wg1` data
tunnel keyed by Rosenpass, carried inside the `wg0` hop tunnel -- with one
difference: arnika's hop key is not QKD-only, because the pinned arnika
(`6210bd8`, its release tag v2.0.0, which carries PR #60, merged on
2026-12-01; PQC-HPKE came with PR #51, merged on 2026-11-20) also HKDF-mixes
in a PQC-HPKE key it agrees with its peer. In the multi-hop compose the relay holds
both legs' hop keys, as a trusted node does, and it also terminates each leg's
`wg1`, so it holds each leg's Rosenpass key too: unlike the paper's, this
end-to-end layer ends at the trusted node. Before release 0.2.0 the post-quantum
half was Rosenpass's key mixed into each hop's PSK, and a separate end-to-end
layer existed only in the `/paper-flow` simulation. The paper's PQC tool is **QuantShake**
([github.com/aparcar/quantshake](https://github.com/aparcar/quantshake), MIT, by
an author of the paper, marked unaudited in its own README), run with sntrup761
and, separately, ML-KEM-768 to show agility, renegotiating every 120 s, which is
QuantShake's shipped default.

### European regulator position, and why it cuts both ways

**BSI TR-02102-1** (Federal Office for Information Security, Germany),
[primary PDF](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile).
Read directly, last on 2026-12-28; both quotations are verbatim from the PDF text.

**On QKD, BSI is against**, jointly with European partner authorities:

> "the practical restrictions of QKD, such as limited transmission distances and
> the need to use specialised hardware, are severely limiting compared to the use
> of PQC mechanisms. Therefore, QKD is only suitable for specific use cases.
> Furthermore, in the opinion of the BSI, **QKD is currently not ready for use
> from a security point of view. For these reasons, the BSI does not recommend
> QKD protocols at this time.**"

**On the KEM this project actually ships, the guideline's current text is for it,
while BSI's note of 2026-09-29 (below) advises against it in new developments:**

> "Classic McEliece with the following parameters is considered to be
> cryptographically suitable for **the long-term protection of confidential
> information** at the security level targeted in this Technical Guideline:
> **mceliece460896**, mceliece6688128 and mceliece8192128"

`mceliece460896` is the exact parameter set in the pinned Rosenpass v0.2.3, which
`tests/test_rosenpass_kem_names_match_the_submodule.py` derives from the
submodule's own domain-separation label. Since release 0.2.0 it keys the `wg1`
data tunnel only; arnika's key combiner no longer takes it.

**Read that endorsement with its date attached.** The current TR-02102-1 is
dated **2026-01-23** (still Version 2026-01 on 2026-12-28, when BSI's page gave early 2027 for the next regular update), and a line of
cryptanalysis preprints on Classic McEliece began in **August 2026** — seven
months later. BSI has not revisited the Technical Guideline since, so the recommendation above is not a response to that
work; it predates it. The estimates, their explicit "not close to practical"
qualifiers, the objection to part of the line, and the designers' posting record
are set out in [`threat-model.md`](threat-model.md) section 4.1 rather than
summarised here, because the numbers are easy to quote without the conditions
they depend on.

| Source | Date | What it is |
|---|---|---|
| [ePrint 2026/1630](https://eprint.iacr.org/2026/1630) | recv. 2026-08-07, last of 2 revisions 2026-12-16 | Ghoshal, Ishai, Jain, Sun — the hold-out distinguisher the line starts from, and since its revisions a heuristic key recovery of their own |
| [ePrint 2026/1747](https://eprint.iacr.org/2026/1747) | recv. 2026-08-20, last of 10 revisions 2026-11-13 | Vedenev — turns the relations into key recovery, since the revision of 2026-10-07 from essentially one run of the distinguisher |
| [ePrint 2026/1786](https://eprint.iacr.org/2026/1786) | recv. 2026-08-24, rev. 7 on 2026-09-15 | Saarinen — per-parameter-set conditional arithmetic estimates, incl. `mceliece460896` |
| [ePrint 2026/1810](https://eprint.iacr.org/2026/1810) | 2026-08-26 | Apon — algebraic-geometry lower bound **against** the Vedenev route as it stood in August 2026 |
| [ePrint 2026/1984](https://eprint.iacr.org/2026/1984) | 2026-09-11, last of 5 revisions 2026-10-06 (version 0.5, with new cost figures and a rewritten abstract) | Weis — key recovery from the distinguisher, with the "not close to practical" qualifier |
| [ePrint 2026/1986](https://eprint.iacr.org/2026/1986) | 2026-09-11, last of 2 revisions 2026-12-11 (marked for Financial Cryptography 2027) | Saarinen — solves the TII-254 **toy challenge**; makes no claim about any NIST parameter set |

All six are Creative Commons Attribution. IACR ePrint has had no default licence
since 2022, so each was checked on its own page rather than assumed.

**What this changes, and what it does not.** Before release 0.2.0,
[`vici-ppk.md`](vici-ppk.md) recorded that arnika's PQC half, then Rosenpass's
key, is not an approved KEM under **NIST SP 800-227**. That was a statement
about SP 800-227, not about every authority: BSI's TR-02102-1 recommends the
same parameter set, in hybrid use only, and BSI's
[note of 2026-09-29](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf?__blob=publicationFile&v=2)
advises against Classic McEliece in new developments pending a revision of
TR-02102-1 expected in early 2027. Both framings are correct about different
standards and neither should be quoted as the other. Since release 0.2.0 the
Classic McEliece judgement applies to the `wg1` data tunnel only; arnika's PQC half is now an HPKE export over ML-KEM-1024 with P-384,
and whether that counts as approved-KEM-derived is open, as the appendix of
[`vici-ppk.md`](vici-ppk.md) sets out.

**Do not read BSI's McEliece recommendation as European support for QKD.** BSI is on
record against QKD protocols in the same document. A project that mixes QKD with
PQC has to say which half each authority is endorsing.

**Nor is it the EU-level position on the KEM.** The approved-mechanism list for
EU-certified products, ECCG *Agreed Cryptographic Mechanisms* v3 (the applicable
version on ENISA's page from 2026-12-03), recommends ML-KEM and FrodoKEM for
post-quantum key establishment and does not list Classic McEliece, as v2 (April
2025) and the v3.0 draft (April 2026) did not. Classic McEliece is a national (BSI)
recommendation, not an EU-agreed mechanism. The companion ENISA report
*Hybridization of traditional cryptographic mechanisms with PQC --
Standardisation Status* (2026-04-30) covers the RFC 9370 / ML-KEM IKEv2 route
this project's IPsec lane uses, and states that it does not itself establish a
recommendation. All three are linked from ENISA's
[EUCC cryptography guidelines page](https://certification.enisa.europa.eu/publications/eucc-guidelines-cryptography_en).

---

**Measured field values from arXiv:2608.18869** (Table I, v2). They are shown
beside this project's model on `/physics` and used as the Thuringia preset on
`/protocol-lab`, but never fitted into the model. Fed these campaign-mean
losses and QBERs, this project's weak-coherent decoy-BB84 model gives
**0 bit/s on both links**, for reasons that differ by link:

- **Sundhausen–Erfurt** (17 dB, mean QBER 13.3 %) is past the model's error
  threshold: about 6 % in the infinite-block limit, and about 2.4 % with the
  shipped block of $`10^{9}`$ pulses. The paper says the same of its own link.
  The campaign-mean QBER was above the key-generation threshold, key came only
  from intervals in which the instantaneous QBER stayed low, and the reported
  average rate *"cannot be inferred directly from the average QBER"* (v2,
  section IV.A; the sentence is absent from v1). So the model's zero beside a
  measured 12.7 bit/s is not a model-versus-link gap: a campaign mean is the
  wrong input for either.
- **Jena–Erfurt** (21 dB, 6.1 %) gives no key at the shipped block size: it is
  past the finite-key loss cut-off of about 19.6 dB that the shipped block size
  and misalignment give, and its QBER is far above what the model tolerates at
  that block size. With a large enough block the question stays open: 6.1 %, as
  printed, stands for 6.05 to 6.15 %, which is level with the model's
  large-block tolerance at this loss (6.06 %), so the model does not settle it,
  and `/physics` says so. The averaging caveat above does not apply here: this
  link's QBER varied little (6.1 ± 0.8 %).

Both are set against 12.7 and 22.2 bit/s measured by an entanglement-based
BBM92 system the model does not describe. The two campaigns ran separately, for
22 and 2 days:

| Link | Length | Loss | Secret key rate | QBER | Coincidences |
|---|---|---|---|---|---|
| Sundhausen–Erfurt (51 km aerial, 19 km buried) | 70 km | > 17 dB | $`12.7 \pm 10.3`$ bit/s | $`13.3 \pm 9.6\,\%`$ | $`311.9 \pm 15.7`$ Hz |
| Jena–Erfurt (4 km aerial, 65 km buried) | 69 km | > 21 dB | $`22.2 \pm 4.7`$ bit/s | $`6.1 \pm 0.8\,\%`$ | $`398.6 \pm 14.3`$ Hz |

The coincidence rates were taken with different coincidence windows and are not
comparable across the two links: the paper attributes their difference mainly
to the windows, not to fibre attenuation (v2, section IV.A).

Two things follow. The mostly aerial link shows **about twice the QBER of the
mostly buried one despite lower attenuation**, measured in separate campaigns
that the paper notes also differ in fibre type, season and equipment, and its
QBER correlates with the 10 m gust peak (r = 0.78 at 15-minute resolution,
section IV.B) -- so loss alone is a poor predictor and this project's static
channel model is optimistic. And at
12-22 bit/s a single 256-bit key takes **12-20 seconds** to accumulate, so on
links like these a rotation interval is bounded by the secret key rate, not
chosen by policy; this project's 30 s default would sit just above that floor.
The paper's **120 s is its PQC renegotiation interval** (QuantShake's shipped
default, section IV.B), not a QKD key rotation; it does not say how often
arnika rotated the WireGuard PSK. arnika v1.x's recommended interval was also
120 s (D6.1, section 3 below) -- a separate source for the same number, and one
that describes v1.x, not the pinned code.

### QKD physics and key-rate theory

| Work | Identifier |
|---|---|
| X. Ma, B. Qi, Y. Zhao, H.-K. Lo, *Practical decoy state for quantum key distribution*, Phys. Rev. A **72**, 012326 (2005) | [doi:10.1103/PhysRevA.72.012326](https://doi.org/10.1103/PhysRevA.72.012326) · [quant-ph/0503005](https://arxiv.org/abs/quant-ph/0503005) (equation numbers cited from v5; see [`keyrate.md`](keyrate.md) section 4) |
| H.-K. Lo, X. Ma, K. Chen, *Decoy state quantum key distribution*, Phys. Rev. Lett. **94**, 230504 (2005) | [doi:10.1103/PhysRevLett.94.230504](https://doi.org/10.1103/PhysRevLett.94.230504) · [quant-ph/0411004](https://arxiv.org/abs/quant-ph/0411004) |
| J. Aldama *et al.*, *Integrated InP-based transmitter for continuous-variable quantum key distribution*, Opt. Express **33**, 8139 (2025): 156 kbit/s, asymptotic, over 11 km from the measured parameters of its Table 1, a check of `/cv-qkd`'s rate (`docs/keyrate.md` section 10.4); read 2026-12-28 | [arXiv:2412.03208v2](https://arxiv.org/abs/2412.03208v2) |
| J. Horgan, I. Dey, H. Bennouri, D. C. Kilper, *Benchmarking Quantum Key Distribution Hardware Across Operating Conditions* (2026), a preprint: the fit that `docs/keyrate.md` section 3.1 repeats, of J. Horgan *et al.*'s measurements of commercial systems | [arXiv:2611.26925v1](https://arxiv.org/abs/2611.26925v1) · data: [doi:10.5281/zenodo.21792844](https://doi.org/10.5281/zenodo.21792844), CC BY 4.0 |
| D. Rusca, A. Boaron, F. Grünenfelder, A. Martin, H. Zbinden, *Finite-key analysis for the 1-decoy state QKD protocol*, Appl. Phys. Lett. **112**, 171104 (2018): the finite-key rate with one decoy (`docs/keyrate.md` section 3.3); read 2026-12-29 | [arXiv:1801.03443](https://arxiv.org/abs/1801.03443) · [doi:10.1063/1.5023340](https://doi.org/10.1063/1.5023340) |
| Rahul, M. K. Hanawal, S. G. Kulkarni, T. Reddy K, *PQC Migration of IPsec: Reliable Composite Key Sharing Mechanisms in IKEv2* (2026), a preprint: the handshake times of its Table 1, over UDP with ECP-256, ML-KEM-768 and ML-DSA-44, beside `/?tab=rotation`'s; read 2026-12-29 | [arXiv:2610.25799v1](https://arxiv.org/abs/2610.25799v1), CC BY 4.0 |
| D. Barral *et al.*, *Interconnecting Regional QKD Networks: Hybrid Key Delivery Across Quantum Domains*, IEEE Trans. Quantum Eng. (2026): how long a key request takes at eight nodes with real devices (Table IV), beside the KME's here on `/?tab=rotation`; read 2026-12-29 | [arXiv:2604.20376v2](https://arxiv.org/abs/2604.20376v2) · [doi:10.1109/TQE.2026.3728800](https://doi.org/10.1109/TQE.2026.3728800) |
| D. Herzinger, M. Thomas, T. Handirk, S.-L. Gazdag, D. Loebenberger, M. Margraf, *Embedding Large PQC KEMs in IKEv2* (2026), a preprint: the mean handshake times of openiked with ML-KEM-1024, 50 ms each way and 0 to 10 % of the packets lost (Figure 15, "ADDKE", read from its vector drawing), beside strongSwan's on `/?tab=costs`; read 2026-12-29 | [arXiv:2610.32356v1](https://arxiv.org/abs/2610.32356v1), arXiv's non-exclusive licence: nothing of it is copied here but these numbers |
| O. Alia, A. Huang, H. Luo, O. Amer, M. Pistoia, C. Lim, *100 Gbps Quantum-safe IPsec VPN Tunnels over 46 km Deployed Fiber* (2024), a preprint: the key rate, the refresh and the traffic of a field trial, on `/?tab=costs`; read 2026-12-29 | [arXiv:2405.04415v1](https://arxiv.org/abs/2405.04415v1), CC BY 4.0 |
| K. Krilakis, A. Tsili, A. Mandilara, D. Syvridis, *A Scalable Cloud-Orchestrated and Service-Oriented Multi-Domain QKD Network with PQC Integration* (2026), a preprint: the same on a network with devices of three vendors (section 6); read 2026-12-29 | [arXiv:2607.12765v1](https://arxiv.org/abs/2607.12765v1) |
| C. C. W. Lim, M. Curty, N. Walenta, F. Xu, H. Zbinden, *Concise security bounds for practical decoy-state quantum key distribution*, Phys. Rev. A **89**, 022307 (2014) | [doi:10.1103/PhysRevA.89.022307](https://doi.org/10.1103/PhysRevA.89.022307) |
| C.-H. F. Fung, X. Ma, H. F. Chau, *Practical issues in quantum-key-distribution post-processing*, Phys. Rev. A **81**, 012318 (2010): `/bb84` shows a round and its block on the flow chart of its Fig. 1 | [arXiv:0910.0312](https://arxiv.org/abs/0910.0312) · [doi:10.1103/physreva.81.012318](https://doi.org/10.1103/physreva.81.012318) |
| J. Martinez-Mateo, C. Pacher, M. Peev, A. Ciurana, V. Martin, *Demystifying the Information Reconciliation Protocol Cascade* (v2, 2014-12-22): the Cascade `/bb84` runs on its block is version (8) of Table 1, written from the paper; f_EC is held to Table 3 | [arXiv:1407.3257](https://arxiv.org/abs/1407.3257) · [doi:10.26421/qic15.5-6-6](https://doi.org/10.26421/qic15.5-6-6) |
| D. Tupkary, N. Lütkenhaus, *Using Cascade in Quantum Key Distribution* (v2, 2023-12-25): charging only Alice's parities is not justified in general; the rate is unchanged for BB84 with coarse-grained statistics (`keyrate.md` section 5) | [arXiv:2307.00576](https://arxiv.org/abs/2307.00576) · [doi:10.1103/physrevapplied.20.064040](https://doi.org/10.1103/physrevapplied.20.064040) |
| P. W. Shor, J. Preskill, *Simple proof of security of the BB84 quantum key distribution protocol*, Phys. Rev. Lett. **85**, 441 (2000): the rate of ideal single photons on `/bb84` (`docs/keyrate.md` section 9.11) | [quant-ph/0003004](https://arxiv.org/abs/quant-ph/0003004), [doi](https://doi.org/10.1103/PhysRevLett.85.441) |
| D. Gottesman, H.-K. Lo, N. Lütkenhaus, J. Preskill, *Security of quantum key distribution with imperfect devices* (GLLP), Quantum Inf. Comput. **4**, 325 (2004) | [quant-ph/0212066](https://arxiv.org/abs/quant-ph/0212066) |
| I. Devetak, A. Winter, *Distillation of secret key and entanglement from quantum states*, Proc. R. Soc. A **461**, 207 (2005) | [doi:10.1098/rspa.2004.1372](https://doi.org/10.1098/rspa.2004.1372) |
| F. Grosshans, P. Grangier, *Continuous variable quantum cryptography using coherent states* (GG02), Phys. Rev. Lett. **88**, 057902 (2002): its own analysis covers individual attacks at a line transmission above 50 %, which `/qkd-protocols` gives as the 2002 paper's and not as the rate it draws | [doi:10.1103/PhysRevLett.88.057902](https://doi.org/10.1103/PhysRevLett.88.057902) · [arXiv:quant-ph/0109084](https://arxiv.org/abs/quant-ph/0109084) |
| F. Xu, X. Ma, Q. Zhang, H.-K. Lo, J.-W. Pan, *Secure quantum key distribution with realistic devices*, arXiv:1903.09051v3 (2020): `/qkd-protocols` draws BB84's optics after its Fig. 5a | [arXiv:1903.09051](https://arxiv.org/abs/1903.09051) |
| H.-K. Lo, M. Curty, B. Qi, *Measurement-device-independent quantum key distribution*, Phys. Rev. Lett. **108**, 130503 (2012), arXiv:1109.1473: `/qkd-protocols` draws MDI-QKD's optics after its Fig. 1 | [doi:10.1103/PhysRevLett.108.130503](https://doi.org/10.1103/PhysRevLett.108.130503) |
| X. Ma, M. Razavi, *Alternative schemes for measurement-device-independent quantum key distribution*, Phys. Rev. A **86**, 062319 (2012) | [arXiv:1204.4856](https://arxiv.org/abs/1204.4856) · [doi:10.1103/physreva.86.062319](https://doi.org/10.1103/physreva.86.062319) |
| P. Chan, J. A. Slater, I. Lucio-Martinez, A. Rubenok, W. Tittel, *Modeling a measurement-device-independent quantum key distribution system*, arXiv:1204.0738: measured gains and error rates of an MDI-QKD system over five fibre links; `docs/keyrate.md` section 9.5 compares the gains | [arXiv:1204.0738](https://arxiv.org/abs/1204.0738) · [doi:10.1364/oe.22.012716](https://doi.org/10.1364/oe.22.012716) |
| F. Xu, H. Xu, H.-K. Lo, *Protocol choice and parameter optimization in decoy-state measurement-device-independent quantum key distribution*, Phys. Rev. A **89**, 052333 (2014); see also F. Xu *et al.*, New J. Phys. **15**, 113007 (2013) | [arXiv:1406.0188](https://arxiv.org/abs/1406.0188) · [doi:10.1103/physreva.89.052333](https://doi.org/10.1103/physreva.89.052333) · [arXiv:1305.6965](https://arxiv.org/abs/1305.6965) · [doi:10.1088/1367-2630/15/11/113007](https://doi.org/10.1088/1367-2630/15/11/113007) |
| Y.-H. Zhou, Z.-W. Yu, X.-B. Wang, *Making the decoy-state measurement-device-independent quantum key distribution practically useful* (v4, 2016-03-09): its Table II has another group's run of Xu, Xu and Lo's method, which `docs/keyrate.md` section 9.8 compares | [arXiv:1502.01262](https://arxiv.org/abs/1502.01262) · [doi:10.1103/physreva.93.042324](https://doi.org/10.1103/physreva.93.042324) |
| W. Wang, F. Xu, H.-K. Lo, *Asymmetric Protocols for Scalable High-Rate Measurement-Device-Independent Quantum Key Distribution Networks* (v3, 2019-02-26): three rates for a protocol near the one `/qkd-protocols` draws, not matched (`docs/keyrate.md` section 9.8) | [arXiv:1807.03466](https://arxiv.org/abs/1807.03466) · [doi:10.1103/physrevx.9.041012](https://doi.org/10.1103/physrevx.9.041012) |
| M. Curty, F. Xu, W. Cui, C. C. W. Lim, K. Tamaki, H.-K. Lo, *Finite-key analysis for measurement-device-independent quantum key distribution* (v2, 2015-05-20): a composable proof, which this project does not compute | [arXiv:1307.1081](https://arxiv.org/abs/1307.1081) · [doi:10.1038/ncomms4732](https://doi.org/10.1038/ncomms4732) |
| S. L. Braunstein, S. Pirandola, *Side-channel-free quantum key distribution*, Phys. Rev. Lett. **108**, 130502 (2012), an independent entanglement-swapping scheme ("side-channel-free" is its title and model) | [doi:10.1103/PhysRevLett.108.130502](https://doi.org/10.1103/PhysRevLett.108.130502) |
| X. Ma, C.-H. F. Fung, H.-K. Lo, *Quantum key distribution with entangled photon sources*, Phys. Rev. A **76**, 012307 (2007): `/qkd-protocols` draws BBM92's optics after its Fig. 1 | [arXiv:quant-ph/0703122](https://arxiv.org/abs/quant-ph/0703122) · [doi:10.1103/physreva.76.012307](https://doi.org/10.1103/physreva.76.012307) |
| N. Gisin, G. Ribordy, W. Tittel, H. Zbinden, *Quantum cryptography*, Rev. Mod. Phys. **74**, 145 (2002): `/bb84` puts the four polarisations on the sphere of its Fig. 2, and its section “Simple individual attacks” has what Eve learns by measuring them in the two bases or half way between | [arXiv:quant-ph/0101098](https://arxiv.org/abs/quant-ph/0101098) · [doi:10.1103/revmodphys.74.145](https://doi.org/10.1103/revmodphys.74.145) |
| C. B. Czegledi, M. Karlsson, E. Agrell, P. Johannisson, *Polarization Drift Channel Model for Coherent Fibre-Optic Systems*, Sci. Rep. **6**, 21217 (2016): its eq. 23, the random walk of the polarisation, is fitted to two measured records on `/bb84` | [doi:10.1038/srep21217](https://doi.org/10.1038/srep21217) |
| C. Agnesi *et al.*, *Simple quantum key distribution with qubit-based synchronization and a self-compensating polarization encoder*, arXiv:1909.12703v2; Optica **7**, 284 (2020), not read: its polarisation control has a cycle of 1 second, marked on `/bb84` | [arXiv](https://arxiv.org/abs/1909.12703v2), [doi](https://doi.org/10.1364/OPTICA.381013) |
| A. Mecozzi *et al.*, *Earth-scale precursors of the Kamchatka earthquake revealed via polarization monitoring in undersea Mediterranean optical fiber links*, Optica **13**, 786 (2026), read in the authors' revised manuscript, doi:10.5281/zenodo.18924367: the lines, their transponders and when the cable from Marseille was cut. Its claims about earthquakes are not used | [doi](https://doi.org/10.1364/OPTICA.586317) |
| M. M. Hosseini *et al.*, *Impact of Terminal Noise on Polarization Rotation Vector for Sensing Applications*, arXiv:2608.09384v1: that such a transponder has a noise of its own, with a line and without one (its Table I) | [arXiv](https://arxiv.org/abs/2608.09384v1) |
| Y.-Y. Ding *et al.*, *Polarization basis tracking scheme for quantum key distribution with revealed sifted key bits*, arXiv:1608.00366; Opt. Lett. **42**, 1023 (2017), not read: a cycle of 12 seconds | [arXiv](https://arxiv.org/abs/1608.00366), [doi](https://doi.org/10.1364/OL.42.001023) |
| O. Bedroya, C. Li, W. Wang, J. Hu, H.-K. Lo, L. Qian, *Resource-Efficient Real-Time Polarization Compensation for MDI-QKD with Rejected Data*, Quantum **8**, 1435 (2024): it changes between the two bases every 15 seconds | [doi:10.22331/q-2024-08-08-1435](https://doi.org/10.22331/q-2024-08-08-1435) |
| C.-Z. Peng *et al.*, *Experimental Long-Distance Decoy-State Quantum Key Distribution Based On Polarization Encoding*, arXiv:quant-ph/0607129v3; Phys. Rev. Lett. **98**, 010505 (2007), not read: it stops the key to correct, for about 3 minutes on average | [arXiv](https://arxiv.org/abs/quant-ph/0607129v3), [doi](https://doi.org/10.1103/PhysRevLett.98.010505) |
| R. Guan *et al.*, *Field-Trial Quantum Key Distribution with Qubit-Based Frame Synchronization*, arXiv:2510.17659v3; Opt. Express **34**, 16677 (2026), not read: twelve hours over a city fibre with and without polarisation control (its Fig. 3) | [arXiv](https://arxiv.org/abs/2510.17659v3), [doi](https://doi.org/10.1364/OE.593410) |
| C. C.-W. Lim, F. Xu, J.-W. Pan, A. Ekert, *Security analysis of quantum key distribution with small block length and its application to quantum space communications*, Phys. Rev. Lett. **126**, 100501 (2021): BBM92's finite key on `/qkd-protocols` (`docs/keyrate.md` section 9.8) | [arXiv:2009.04882](https://arxiv.org/abs/2009.04882) · [doi:10.1103/physrevlett.126.100501](https://doi.org/10.1103/physrevlett.126.100501) |
| M. Tomamichel, C. C. W. Lim, N. Gisin, R. Renner, *Tight finite-key analysis for quantum cryptography*, Nat. Commun. **3**, 634 (2012): the key from one basis and the errors from the other | [arXiv:1103.4130](https://arxiv.org/abs/1103.4130) · [doi:10.1038/ncomms1631](https://doi.org/10.1038/ncomms1631) |
| C. H. Bennett, G. Brassard, *Quantum cryptography: public key distribution and coin tossing*, Proc. IEEE ICCSSP (1984) 175; reprint Theor. Comput. Sci. **560**, 7 (2014) | [arXiv:2003.06557](https://arxiv.org/abs/2003.06557) · [doi:10.1016/j.tcs.2014.05.025](https://doi.org/10.1016/j.tcs.2014.05.025) |
| A. K. Ekert, *Quantum cryptography based on Bell's theorem*, Phys. Rev. Lett. **67**, 661 (1991) | [doi:10.1103/PhysRevLett.67.661](https://doi.org/10.1103/PhysRevLett.67.661) |
| C. H. Bennett, G. Brassard, N. D. Mermin, *Quantum cryptography without Bell's theorem*, Phys. Rev. Lett. **68**, 557 (1992) | [doi:10.1103/PhysRevLett.68.557](https://doi.org/10.1103/PhysRevLett.68.557) |
| W.-Y. Hwang, *Quantum key distribution with high loss: toward global secure communication*, Phys. Rev. Lett. **91**, 057901 (2003) | [doi:10.1103/PhysRevLett.91.057901](https://doi.org/10.1103/PhysRevLett.91.057901) |
| X.-B. Wang, *Beating the photon-number-splitting attack in practical quantum cryptography*, Phys. Rev. Lett. **94**, 230503 (2005) | [doi:10.1103/PhysRevLett.94.230503](https://doi.org/10.1103/PhysRevLett.94.230503) |
| S. Pirandola, R. Laurenza, C. Ottaviani, L. Banchi, *Fundamental limits of repeaterless quantum communications*, Nat. Commun. **8**, 15043 (2017) | [doi:10.1038/ncomms15043](https://doi.org/10.1038/ncomms15043) |
| M. Lucamarini, Z. L. Yuan, J. F. Dynes, A. J. Shields, *Overcoming the rate–distance limit of quantum key distribution without quantum repeaters*, Nature **557**, 400 (2018) | [doi:10.1038/s41586-018-0066-6](https://doi.org/10.1038/s41586-018-0066-6) |
| A. Acín *et al.*, *Device-independent security of quantum cryptography against collective attacks*, Phys. Rev. Lett. **98**, 230501 (2007) | [arXiv:quant-ph/0702152](https://arxiv.org/abs/quant-ph/0702152) · [doi:10.1103/physrevlett.98.230501](https://doi.org/10.1103/physrevlett.98.230501) |
| S. Pirandola *et al.*, *Advances in quantum cryptography*, Adv. Opt. Photon. **12**, 1012 (2020) | [doi:10.1364/AOP.361502](https://doi.org/10.1364/AOP.361502) |
| S. Fossier, E. Diamanti, T. Debuisschert, R. Tualle-Brouri, P. Grangier, *Improvement of continuous-variable quantum key distribution systems by using optical preamplifiers*, J. Phys. B **42**, 114014 (2009): GG02's rate with a trusted homodyne or heterodyne receiver, section II, which `/cv-qkd` computes | [doi:10.1088/0953-4075/42/11/114014](https://doi.org/10.1088/0953-4075/42/11/114014) · [arXiv:0812.4314](https://arxiv.org/abs/0812.4314) |
| S. Fossier *et al.*, *Field test of a continuous-variable quantum key distribution prototype*, New J. Phys. **11**, 045023 (2009): the receiver Qi *et al.* (below) take their values from | [doi:10.1088/1367-2630/11/4/045023](https://doi.org/10.1088/1367-2630/11/4/045023) |
| B. Qi, W. Zhu, L. Qian, H.-K. Lo, *Feasibility of quantum key distribution through a dense wavelength division multiplexing network*, New J. Phys. **12**, 103042 (2010): the parameters `/cv-qkd` starts at, and its Fig. 4, which the page's golden vectors reproduce | [doi:10.1088/1367-2630/12/10/103042](https://doi.org/10.1088/1367-2630/12/10/103042) · [arXiv:1006.0726](https://arxiv.org/abs/1006.0726) |
| R. Kumar, H. Qin, R. Alléaume, *Coexistence of continuous variable QKD with intense DWDM classical channels*, New J. Phys. **17**, 043027 (2015): the Raman noise of [`keyrate.md`](keyrate.md) section 10.2 (Eqs. (5) to (7)) | [doi:10.1088/1367-2630/17/4/043027](https://doi.org/10.1088/1367-2630/17/4/043027) · [arXiv:1412.1403](https://arxiv.org/abs/1412.1403) |
| M. Wiśniewski, A. Czerwinski, *Spectral and temporal optimization of quantum key distribution in optical fibers with bidirectional classical traffic*, arXiv:2612.29498v1 (2026-12-17, a preprint): the model of `/physics`'s section on data light in the same fibre, at the settings of its section 4. Its Tables IV and V are held in CI: with Eq. (26) as printed, 89 of the 90 distances come out the same, rounded down, and the other, 1548 nm at 200 GHz and 0.5 mW, is 146.9985 km here and 147 there. An observation of this project's: the integral of Eq. (22) over the filter of Eq. (20) is $`\sqrt{\pi}\,\lambda_q^2 \sigma_f / (2\pi c)`$, and Eq. (26) has no $`\sqrt{\pi}`$; the page computes with the integral, which makes the 45 distances at 1548 nm 7.5 to 14.7 km shorter and changes none at 1310 nm, where the model takes the Raman noise as zero | [arXiv:2612.29498](https://arxiv.org/abs/2612.29498) |
| J. Y. X. Peh *et al.*, *Deployment of O-band Polarization-Entanglement Quantum Key Distribution with Co-Propagating Classical Channel*, arXiv:2612.12793v1 (2026-12-08, a preprint): the measured link beside that model (section II, section III and appendix A 2), and the Raman noise at 1310 nm the model leaves out: 3.29e3 counts/s per mW, forward, after 30 km, behind a 100 GHz filter (Fig. 3), taken here with the paper's 10 % detectors and 3.4 dB of filter loss and with the same coefficient backward, which is this project's reading | [arXiv:2612.12793](https://arxiv.org/abs/2612.12793) |
| F. Laudenbach *et al.*, *Continuous-variable quantum key distribution with Gaussian modulation -- the theory of practical implementations*, Adv. Quantum Technol. **1**, 1800011 (2018): the optics of GG02 on `/qkd-protocols` and `/cv-qkd` are drawn after its Fig. 5.1 (arXiv:1703.09278); its Eq. (9.63) counts twice the Raman noise `/cv-qkd` counts, for a receiver that also takes in its image band; its sections 3.1 and 3.2 name the steps of a round that `/qkd-protocols`' continuous-variable view lists, and its section 9.4 (Eqs. (9.40) to (9.54)) gives the pilot-tone phase noise and the averaging over $`N`$ references that section 10.10 uses | [doi:10.1002/qute.201800011](https://doi.org/10.1002/qute.201800011) · [arXiv:1703.09278](https://arxiv.org/abs/1703.09278) |
| A. Marie, R. Alléaume, *Self-coherent phase reference sharing for continuous-variable quantum key distribution*, Phys. Rev. A **95**, 012316 (2017): the local local oscillator and its residual phase noise that `/cv-qkd`'s run models when the reader asks it to, a model of the page's own simulation and not a test of any device ([`keyrate.md`](keyrate.md) section 10.10; its Eqs. (2), (6), (8), (14), (15), (17) and (18), equation numbers as in arXiv:1605.03642v2) | [doi:10.1103/PhysRevA.95.012316](https://doi.org/10.1103/PhysRevA.95.012316) · [arXiv:1605.03642](https://arxiv.org/abs/1605.03642) |
| A. C. H. Chen, *Implementation of a Hybrid Scheme Combining Post-Quantum Cryptography and Quantum Key Distribution: A Case Study of ETSI Specifications*, arXiv:2611.38056v1 (2026-11-26): ETSI GS QKD 014's Get Key returns a Key Container (`key_ID`, a UUID written as a 36-character string, and the shared secret), the shared secrets compared are 128, 192 and 256 bits, and the container's message size does not depend on the key's; the shape `/cv-qkd`'s Key Lab prints ([`keyrate.md`](keyrate.md) section 10.11) | [arXiv:2611.38056](https://arxiv.org/abs/2611.38056) |
| T. Prévost, B. Martin, O. Alibart, *An ETSI GS QKD compliant TLS implementation*, arXiv:2506.19409v1 (2025-06-24): a KME cuts privacy-amplified key material into 32-byte sections and the TLS-QKD key size is fixed at 256 bits; the protocol is a custom TLS 1.3 extension, not RFC 9257's external PSK ("we do not rely on this standard"); between two sites 25 km apart, 10 handshakes took 38.2 ms on average against TLS 1.3's 21.5 ms, with keys never regenerated; the sizes the Key Lab's templates follow (section 10.11) | [arXiv:2506.19409](https://arxiv.org/abs/2506.19409) · [doi:10.5220/0013564700003979](https://doi.org/10.5220/0013564700003979) |
| J. Blanco-Romero *et al.*, *QKD-KEM: Hybrid QKD Integration into TLS with OpenSSL Providers*, arXiv:2503.07196v1 (2025-03-10): QKD keys folded into a hybrid KEM at the TLS 1.3 provider level; its Table I gives the mean and standard deviation of 20 TLS handshakes, about 13 to 18 ms with the OQS provider against about 300 to 311 ms with the QKD-KEM provider's ETSI key calls; the page takes its key sizes from this line of work and models no timing | [arXiv:2503.07196](https://arxiv.org/abs/2503.07196) · [doi:10.1109/iscc65549.2025.11325973](https://doi.org/10.1109/iscc65549.2025.11325973) |
| RFC 9257, *Guidance for External PSK Usage in TLS* (2022-06): an external PSK is at least 128 bits, from at least 128 bits of entropy, restricted to one client and one server (section 6); PSK identities are 1 to 65535 bytes (section 6.1.1); the Key Lab's PSK carries the Key ID as its identity and a 128-to-1024-bit key, and `/tls`'s panel quotes it (section 10.11) | [RFC 9257](https://www.rfc-editor.org/rfc/rfc9257) |
| J. Lin, T. Upadhyaya, N. Lütkenhaus, *Asymptotic security analysis of discrete-modulated continuous-variable quantum key distribution*, Phys. Rev. X **9**, 041064 (2019): the numerical proof behind the QPSK results `/cv-qkd` reports and does not compute; `/qkd-protocols` lists discrete modulation as not modelled | [doi:10.1103/PhysRevX.9.041064](https://doi.org/10.1103/PhysRevX.9.041064) |
| F. Grosshans, G. Van Assche, J. Wenger, R. Brouri, N. J. Cerf, P. Grangier, *Quantum key distribution using gaussian-modulated coherent states*, Nature **421**, 238 (2003): reverse reconciliation, shown there against Gaussian individual attacks, in the table of `/qkd-protocols`' continuous-variable view | [doi:10.1038/nature01289](https://doi.org/10.1038/nature01289) · [arXiv:quant-ph/0312016](https://arxiv.org/abs/quant-ph/0312016) |
| C. Weedbrook, A. M. Lance, W. P. Bowen, T. Symul, T. C. Ralph, P. K. Lam, *Quantum cryptography without switching*, Phys. Rev. Lett. **93**, 170504 (2004): both quadratures measured, so no choice between them, in the same table | [doi:10.1103/PhysRevLett.93.170504](https://doi.org/10.1103/PhysRevLett.93.170504) · [arXiv:quant-ph/0405105](https://arxiv.org/abs/quant-ph/0405105) |
| S. Pirandola *et al.*, *High-rate quantum cryptography in untrusted networks* (the preprint's title), Nat. Photon. **9**, 397 (2015): CV-MDI, which the same table lists as not modelled | [doi:10.1038/nphoton.2015.83](https://doi.org/10.1038/nphoton.2015.83) · [arXiv:1312.4104](https://arxiv.org/abs/1312.4104) |
| A. Leverrier, F. Grosshans, P. Grangier, *Finite-size analysis of a continuous-variable quantum key distribution*, Phys. Rev. A **81**, 062343 (2010): the finite-size rate under collective attacks that `/cv-qkd`'s run computes, its correction term and its estimators ([`keyrate.md`](keyrate.md) section 10.6, which says where the run departs from it) | [doi:10.1103/PhysRevA.81.062343](https://doi.org/10.1103/PhysRevA.81.062343) · [arXiv:1005.0339](https://arxiv.org/abs/1005.0339) |
| P. Jouguet, S. Kunz-Jacques, E. Diamanti, A. Leverrier, *Analysis of imperfections in practical continuous-variable quantum key distribution*, Phys. Rev. A **86**, 032309 (2012): the same estimators and rate with a trusted receiver, section III | [doi:10.1103/PhysRevA.86.032309](https://doi.org/10.1103/PhysRevA.86.032309) · [arXiv:1206.6357](https://arxiv.org/abs/1206.6357) |
| Y. Zhang *et al.*, *Long-Distance Continuous-Variable Quantum Key Distribution over 202.81 km of Fiber*, Phys. Rev. Lett. **125**, 010502 (2020): Table I, the worst-case excess noise and finite-size rate of six fibres, which `/cv-qkd`'s run is held to ([`keyrate.md`](keyrate.md) section 10.6) | [doi:10.1103/PhysRevLett.125.010502](https://doi.org/10.1103/PhysRevLett.125.010502) · [arXiv:2001.02555](https://arxiv.org/abs/2001.02555) |
| Y. Zhang *et al.*, *Continuous-variable QKD over 50 km commercial fiber*, Quantum Sci. Technol. **4**, 035006 (2019): appendices C and E, the security model and the 48 blocks over the Guangzhou fibre, for the same check | [doi:10.1088/2058-9565/ab19d1](https://doi.org/10.1088/2058-9565/ab19d1) · [arXiv:1709.04618](https://arxiv.org/abs/1709.04618) |
| B. Qi, P. Lougovski, R. Pooser, W. Grice, M. Bobrek, *Generating the Local Oscillator "Locally" in Continuous-Variable Quantum Key Distribution Based on Coherent Detection*, Phys. Rev. X **5**, 041009 (2015): the phase variance of a reference pulse of 1,000 photons and the measured variances, which the phase model of section 10.10 is held to | [doi:10.1103/PhysRevX.5.041009](https://doi.org/10.1103/PhysRevX.5.041009) · [arXiv:1503.00662](https://arxiv.org/abs/1503.00662) |
| D. B. S. Soh *et al.*, *Self-Referenced Continuous-Variable Quantum Key Distribution Protocol*, Phys. Rev. X **5**, 041010 (2015): the reference pulse's amplitude in units of the shot noise's square root, which Marie and Alléaume's Eq. (14) follows | [doi:10.1103/PhysRevX.5.041010](https://doi.org/10.1103/PhysRevX.5.041010) · [arXiv:1503.04763](https://arxiv.org/abs/1503.04763) |
| M. J. Wichura, *Algorithm AS 241: The percentage points of the normal distribution*, Appl. Stat. **37**, 477 (1988): the normal quantile of `/cv-qkd`'s confidence bounds | [doi:10.2307/2347330](https://doi.org/10.2307/2347330) |
| G. Marsaglia, W. W. Tsang, *A simple method for generating gamma variables*, ACM Trans. Math. Softw. **26**, 363 (2000): the chi-squared draws of `/cv-qkd`'s block sums | [doi:10.1145/358407.358414](https://doi.org/10.1145/358407.358414) |
| H. Qin, R. Kumar, V. Makarov, R. Alléaume, *Homodyne-detector-blinding attack in continuous-variable quantum key distribution*, Phys. Rev. A **98**, 012312 (2018): the receiver driven outside its linear range that `/cv-qkd`'s run models when the reader asks it to, a model of the page's own simulated receiver and not a test of any device ([`keyrate.md`](keyrate.md) section 10.9; equation numbers as in arXiv:1805.01620v2) | [doi:10.1103/PhysRevA.98.012312](https://doi.org/10.1103/PhysRevA.98.012312) · [arXiv:1805.01620](https://arxiv.org/abs/1805.01620) |
| H. Qin, R. Kumar, R. Alléaume, *Quantum hacking: saturation attack on practical continuous-variable quantum key distribution*, Phys. Rev. A **94**, 012325 (2016): the saturation model and its closed forms, and the "radical post-selection" (Sec. VIII b) that is the run's linear-range check (section 10.9, which says where its printed Eq. (17) and its Eq. (B14) differ; arXiv:1511.01007v1) | [doi:10.1103/PhysRevA.94.012325](https://doi.org/10.1103/PhysRevA.94.012325) · [arXiv:1511.01007](https://arxiv.org/abs/1511.01007) |
| L. Martial, A. Rosio, E. Diamanti, A. Cassagne, B. Gouraud, *Multidimensional Reconciliation in Continuous-Variable QKD: Review, Coding Schemes, and Open-Source Simulation*, arXiv:2606.02323 (v1 2026-06-01; v3 2026-12-18): the paper HDirac's README names as the one presenting it, on reconciliation in dimensions beyond 1, 2, 4 and 8; `/cv-qkd`'s reconciliation table shows the frames HDirac's own regression simulates for one code at d = 64, and the page decodes nothing ([`keyrate.md`](keyrate.md) section 10.15) | [arXiv:2606.02323](https://arxiv.org/abs/2606.02323) |
| Y. Sun, J. Ma, X. Wang, S. Yu, Z. Chen, H. Guo, *Continuous-Mode Analysis of Improved Two-Way CV-QKD*, Symmetry 18, 382 (2026-02-20), CC BY 4.0; preprint arXiv:2601.19348v1: the improved two-way protocol in continuous-mode form that `/cv-qkd`'s tab C models — Eqs. (8), (15), (17), (22)-(23), (24)-(25), (26)-(27), (29) and (39), (41) and the ideal and finite-size Holevo bounds (Eqs. (42)-(49)) are computed, the ideal scenario being the paper's (mode matching 1, asymptotic); at its section 4 parameters (and this repository's m = N/2, ε_PE = 1e-10) the longest fibre with key is 48.59 km ideal and 38.17 km practical against the reported 48.27 and 38.04 km (the preprint had other mode-matching coefficients and 31.38 km, for which the page's model gives 31.49), and the most tolerable excess noise 0.1045 SNU at 30 km and 0.0556 SNU at 50 km against the reported "above 0.1" and "above 0.05"; the one-way protocol's 25.27 km, 0.08 and 0.0182 SNU are shown as reported ([`keyrate.md`](keyrate.md) section 10.13) | [doi:10.3390/sym18020382](https://doi.org/10.3390/sym18020382) |
| Y. Xu *et al.*, *A polychromatic continuous-variable quantum communication network enabled by optical frequency combs*, arXiv:2503.04399v2 (2025-06-11), since published as npj Quantum Inf. **12**, 68 (2026), [doi:10.1038/s41534-026-01211-4](https://doi.org/10.1038/s41534-026-01211-4), which was not compared with the preprint: the reported network capacity of 19 users and total secret key rates of the whole network, not per user: 8.75 Gbps at 5 km asymptotic, 0.82 Mbps at 120 km finite-size, 89.10 Mbps at 40 km composable and 13.66 Mbps at 40 km composable finite-size; shown as the authors' reported results on `/cv-qkd`'s tab B ([`keyrate.md`](keyrate.md) section 10.12) | [arXiv:2503.04399](https://arxiv.org/abs/2503.04399) |
| Y. Xu, T. Wang, H. Zhao, P. Huang, G. Zeng, *A round-trip multi-band quantum access network*, arXiv:2305.05919v1 (2023-05-10): the outgoing light carries no data and each user modulates it, so the quantum signal crosses the fibre once; 10, 20 and 30 MHz radio-frequency subcarriers; the reported 825.82, 674.46 and 635.95 bit/s for three users over 30 km, asymptotic (the abstract rounds them to 600 bps), with excess noise 0.0054, 0.0040 and 0.0059 SNU; shown as the authors' reported results on `/cv-qkd`'s tab B ([`keyrate.md`](keyrate.md) section 10.12) | [arXiv:2305.05919](https://arxiv.org/abs/2305.05919) · [doi:10.1364/prj.492448](https://doi.org/10.1364/prj.492448) |
| N. Makris *et al.*, *Full Mesh Dynamic Four-User Entanglement-based Switched QKD Network Integrated with SD-KMS*, arXiv:2611.15374v1 (2026-11-11): links generating 4,060 to 7,081 bit/s while active (Table 1), each user's QKD provider buffer of 10,000 256-bit keys, the KMS agents fetching 1 key/s from it and the IPsec encryptors requesting 0.5 key/min per node, consumption below generation so the buffers filled, two links active at a time, and all detectors in one cryostat on one time tagger (the users separated logically); the defaults of `/cv-qkd`'s tab A key flow ([`keyrate.md`](keyrate.md) section 10.12) | [arXiv:2611.15374](https://arxiv.org/abs/2611.15374) |
| P. Horoschenkoff *et al.*, *DemoQuanDT: A Carrier-Grade QKD Network*, arXiv:2503.21186v1 (2025-03-27): UKMS/AKMS/CKMS trusted nodes over Berlin-Bonn, 923 km; the other published shape cited on `/cv-qkd`'s tab A ([`keyrate.md`](keyrate.md) section 10.12) | [arXiv:2503.21186](https://arxiv.org/abs/2503.21186) · [doi:10.1364/jocn.563470](https://doi.org/10.1364/jocn.563470) |
| Y. Meng *et al.*, *Traceable Calibration and Phase-Space Characterization of IQ-Modulated Coherent States*, arXiv:2612.26589v1 (2026-12-16): calibrated balanced heterodyne detection and optical radiometry for QPSK coherent states, shot-noise-referenced phase-space reconstruction, excess noise and phase jitter; checked on 2026-12-17 by abstract, not modelled on `/cv-qkd` | [arXiv:2612.26589](https://arxiv.org/abs/2612.26589) |
| C. M. S. Nascimento *et al.*, *Implementation of a 1D Gaussian-modulated CV-QKD under finite-size parameter estimation*, arXiv:2611.17250v1 (2026-11-12): a 12 km 1D Gaussian-modulated CV-QKD experiment with local local oscillator, coherent detection, reconciliation, parameter estimation, physicality-constrained security analysis and privacy amplification; checked on 2026-12-17 by abstract, not modelled on `/cv-qkd` | [arXiv:2611.17250](https://arxiv.org/abs/2611.17250) |
| M. Ghalaii, A. Q. Lawey, M. Razavi, *Finite-Key Analysis for Multiple-Antenna Quantum Key Distribution with Continuous Variables*, arXiv:2611.26066v1 (2026-11-19): MIMO CV-QKD finite-key analysis for satellite overpasses; checked on 2026-12-17 by abstract, not modelled on `/cv-qkd` | [arXiv:2611.26066](https://arxiv.org/abs/2611.26066) · [doi:10.1109/jsac.2026.3757095](https://doi.org/10.1109/jsac.2026.3757095) |
| M. Ishihara *et al.*, *Digital Coherent Twin-Field Quantum Key Distribution with Gaussian-Modulated Coherent States*, arXiv:2611.17970v2 (2026-11-26): a TF-QKD-inspired long-distance CV-QKD protocol with Gaussian-modulated coherent states and digital signal processing; checked on 2026-12-17 by abstract, not modelled on `/cv-qkd` | [arXiv:2611.17970](https://arxiv.org/abs/2611.17970) |
| S. Pirandola, *CV-TF-QKD*, arXiv:2611.14044v1 (2026-11-10): continuous-variable twin-field QKD with an untrusted single-photon relay, full-record reconciliation and phase disclosure; checked on 2026-12-17 by abstract, not modelled on `/cv-qkd` | [arXiv:2611.14044](https://arxiv.org/abs/2611.14044) |
| V. N. Rao *et al.*, *Continuous variable payload transmitter for the SPOQC mission*, arXiv:2611.07861v1 (2026-11-05): a CubeSat CV-QKD payload transmitter for downlink QKD; checked on 2026-12-17 by abstract, not modelled on `/cv-qkd` | [arXiv:2611.07861](https://arxiv.org/abs/2611.07861) |
| J. Y. X. Peh *et al.*, *Deployment of O-band Polarization-Entanglement Quantum Key Distribution with Co-Propagating Classical Channel*, arXiv:2612.12793v1 (2026-12-08): BBM92 for nine days over 29.5 km shared with 1550 nm traffic. `/qkd-protocols` draws its set-up after Fig. 1 and uses the numbers of its sections II and III, read in the original on 2026-12-30. No licence for reuse, so no picture of it is here | [arXiv:2612.12793](https://arxiv.org/abs/2612.12793) |
| G. Lobato Teixeira, M. Goulão, E. Zambrini Cruzeiro, P. Yadav, *Lisbon university deployed fiber Quantum Key Distribution with Post-Quantum bootstrapping*, arXiv:2611.41427v1 (2026-11-30): three-state BB84 with one decoy, without a campus fibre and through one to four round trips of it. `/qkd-protocols` draws its set-up after Figure 3 and calculates its key rates from Table 1. No licence for reuse, so no picture of it is here | [arXiv:2611.41427](https://arxiv.org/abs/2611.41427) |
| M. Curty, K. Azuma, H.-K. Lo, *Simple security proof of twin-field type quantum key distribution protocol*, npj Quantum Information 5, 64 (2019), CC BY 4.0; arXiv:1807.07667v2: Protocol 3 and the appendix's channel model. `/qkd-protocols` calculates with them, and a test holds the result to twelve points of its Fig. 1 | [doi:10.1038/s41534-019-0175-6](https://doi.org/10.1038/s41534-019-0175-6) |
| X. Zhong, J. Hu, M. Curty, L. Qian, H.-K. Lo, *Proof-of-principle experimental demonstration of twin-field type quantum key distribution*, arXiv:1902.10209v1 (2019-02-26); Phys. Rev. Lett. 123, 100506: `/qkd-protocols` draws its set-up after Fig. 1 and sets its Tables I and II, and the clicks and yields of its supplement, beside the formula above. No licence for reuse: numbers and names only | [arXiv:1902.10209](https://arxiv.org/abs/1902.10209v1) · [doi:10.1103/physrevlett.123.100506](https://doi.org/10.1103/physrevlett.123.100506) |
| A. A. E. Hajomer, I. Derkach, R. Filip, U. L. Andersen, V. C. Usenko, T. Gehring, *Continuous-variable quantum passive optical network*, Light: Science & Applications 13, 291 (2024), CC BY 4.0; preprint arXiv:2402.16044v1: two protocols for one sender and many users, and an experiment with eight. `/qkd-protocols` draws the network after Fig. 1a and the experiment after Fig. 4, calculates the curves of Fig. 3a with the printed settings, and sets the key rates of Table 1 beside its own | [doi:10.1038/s41377-024-01633-9](https://doi.org/10.1038/s41377-024-01633-9) |
| M. Alotaibi, N. Fetais, S. Al-Kuwari, *Correlated Failures in Hybrid Post-Quantum and Quantum Key Distribution: A Formal Security Model*, arXiv:2611.39984v1 (2026-11-29), a preprint: Proposition 6, on a hybrid that falls back to the PQC key, is cited on `/e2e`; its other results are not used | [arXiv:2611.39984](https://arxiv.org/abs/2611.39984) |
| *PQC-Enhanced QKD Networks: A Layered Approach*, arXiv:2604.05599v1 (2026-04-07): a layered QKD+PQC network architecture with hop-wise WireGuard tunnels using ETSI GS QKD 014 keys and Rosenpass for an end-to-end PQC channel; checked on 2026-12-17 by abstract, cited for the E2E architecture comparison, not modelled on `/cv-qkd` | [arXiv:2604.05599](https://arxiv.org/abs/2604.05599) |
| *Multimode continuous-variable quantum key distribution with CMOS-compatible photonic-electronic integration*, arXiv:2610.35410v1 (2026-10-26): polarization-multiplexed multimode CV-QKD transmitter/receiver chips with pilot-assisted digital recovery and a multimode security analysis; checked on 2026-12-17 by abstract, not modelled on `/cv-qkd` | [arXiv:2610.35410](https://arxiv.org/abs/2610.35410) |
| T. Liege, T. Bertapelle, A. Rosio, G. Vallone, E. Diamanti, P. Villoresi, M. Avesani, Y. Piétri, *A self-monitoring CV-QKD transceiver architecture with integrated quantum random number generation*, arXiv:2612.34449v1 (2026-12-21): coherent detection estimates modulation variance in real time; transmitter hardware imperfections 15.2 % of measured excess noise, real-time preparation excess noise from EVM, trusted-transmitter-noise model raises the key rate 28 %; 20 km, 1.98 Mbit/s average secret key rate, QRNG 32.74 Gbit/s; checked on 2026-12-22, recorded only, not modelled on `/cv-qkd` ([`keyrate.md`](keyrate.md) section 10.11) | [arXiv:2612.34449](https://arxiv.org/abs/2612.34449) |
| A. Leverrier, *Finite-key security of Gaussian-modulated CVQKD without active symmetrisation*, arXiv:2612.19372v1 (2026-12-11): composable finite-key security for Gaussian-modulated heterodyne CV-QKD against general coherent attacks, without active symmetrisation; formalised in Lean 4 (`aleverrier/cvqkd`, Apache-2.0, v0.36; paper CC BY 4.0), ideal preparation, heterodyne and authenticated classical channel, measurable deterministic decoders; checked on 2026-12-22, a different theorem from the page's Leverrier 2010 / Jouguet 2012 formulas, not modelled ([`keyrate.md`](keyrate.md) section 10.11) | [arXiv:2612.19372](https://arxiv.org/abs/2612.19372) |
| E. X. Huber, B. Verghese, M. Croci, M. Kasper, M. Tomamichel, E. Y.-Z. Tan, *Towards evaluation-ready QKD key rates: Lessons and open questions from an AI-developed QKD security proof and numerical key rate engine*, arXiv:2612.30233v1 (2026-12-18): evaluation-ready key rates whitepaper and the open prototype CERTIQS-KEY (`fraunhofersg/certiqs-key`, AGPL-3.0, v0.2.0), DV protocols only (BB84, decoy-state, BBM92), AI-drafted with limited human review and no formal verification; checked on 2026-12-22, not used on `/cv-qkd` ([`keyrate.md`](keyrate.md) section 10.11) | [arXiv:2612.30233](https://arxiv.org/abs/2612.30233) |
| J. C. Hernandez-Hernandez, F. Vista, H. G. Abreha, I. Bedhief, S. Koudia, S. Chatzinotas, *Sentinel-Based Failover for QKD-Augmented IPsec Tunnels*, arXiv:2609.01121v1 (2026-09-01): a strongSwan `key_exchange` plugin adds QKD as one RFC 9370 additional key-exchange round over ETSI GS QKD 014; a failed KME fetch sends a 16-zero-byte sentinel, the peer contributes a zero secret, and the IKE_SA completes on the other key exchanges with a degraded log, resuming at the next setup, rekey or CHILD_SA rekey; the flow modelled by `/cv-qkd` tab A's key-ID delivery panel, whose README is `jhhdez/qkdPlugin` (no license file, cited not copied) ([`keyrate.md`](keyrate.md) section 10.11) | [arXiv:2609.01121](https://arxiv.org/abs/2609.01121) · [doi:10.1109/icnp70509.2026.11782969](https://doi.org/10.1109/icnp70509.2026.11782969) |
| F. Paixão et al., *Real-Time VPN Traffic over ETSI GS QKD 014 Key Delivery with a LuxQuanta NOVA QKD Platform*, arXiv:2607.06602v1 (2026-07-07): Key IDs carried in-band with both ends fetching the same key from their own KMEs, AES-256-GCM, a KME simulator then LuxQuanta NOVA on two Jetson Xavier NX, 8 hours of bidirectional audio and video; checked on 2026-12-22, cited as the same key-ID pattern, not modelled as a VPN ([`keyrate.md`](keyrate.md) section 10.11) | [arXiv:2607.06602](https://arxiv.org/abs/2607.06602) |
| M. Selimović, R. Solar, J. Gruner, S. Mair, M. Wenzl, T. Heine, *Deployment of Entanglement-Based QKD in Financial Infrastructure*, arXiv:2607.11252v1 (2026-07-13): 22 km, 8 dB, four months, average 63.8 kb/s keys into a KMS consumed by a VPN tunnel, 93.7 % uptime; checked on 2026-12-22, cited as a KMS-supplied key deployment, not modelled ([`keyrate.md`](keyrate.md) section 10.11) | [arXiv:2607.11252](https://arxiv.org/abs/2607.11252) |

The formulas actually implemented, and where, are set out in
[`keyrate.md`](keyrate.md).

### QKD implementation security: where monitoring belongs on `/qkd-protocols`

Each was read at the source on 2026-12-10; the page restates what each says in a
line, beside its reference. The relay that fakes announcements, which the same page
models, is [`keyrate.md`](keyrate.md) section 9.6.

| Work | Identifier |
|---|---|
| M. Lucamarini, A. Shields, R. Alléaume *et al.*, *Implementation Security of Quantum Cryptography: Introduction, challenges, solutions*, ETSI White Paper No. 27, first edition (July 2018), ISBN 979-10-92620-21-4. With MDI-QKD an attempt to alter the relay shows up as a form of ordinary eavesdropping and the focus shifts to the transmitters; privacy amplification cannot prevent a denial of service; the classical channel must be authentic | [PDF](https://www.etsi.org/images/files/ETSIWhitePapers/etsi_wp27_qkd_imp_sec_FINAL.pdf) |
| A. Huang, Á. Navarrete, S.-H. Sun, P. Chaiwongkhot, M. Curty, V. Makarov, *Laser seeding attack in quantum key distribution*, Phys. Rev. Applied **12**, 064043 (2019) | [arXiv:1902.09792](https://arxiv.org/abs/1902.09792) · [doi:10.1103/physrevapplied.12.064043](https://doi.org/10.1103/physrevapplied.12.064043) |
| M. Lucamarini, I. Choi, M. B. Ward, J. F. Dynes, Z. L. Yuan, A. J. Shields, *Practical security bounds against the Trojan-horse attack in quantum key distribution*, Phys. Rev. X **5**, 031030 (2015) | [arXiv:1506.01989](https://arxiv.org/abs/1506.01989) · [doi:10.1103/physrevx.5.031030](https://doi.org/10.1103/physrevx.5.031030) |
| G. Zhang, I. W. Primaatmaja, J. Y. Haw, X. Gong, C. Wang, C. C. W. Lim, *Securing practical quantum communication systems with optical power limiters*, PRX Quantum **2**, 030304 (2021) | [arXiv:2012.08702](https://arxiv.org/abs/2012.08702) · [doi:10.1103/prxquantum.2.030304](https://doi.org/10.1103/prxquantum.2.030304) |

### CV-QKD beside classical channels, reported on `/cv-qkd`

Read at the source on 2026-12-11. The page sets each beside its conditions, in a table
apart from its own curves, and ranks none; only the first is computed by the page
([`keyrate.md`](keyrate.md) section 10.4).

| Result | Work |
|---|---|
| GG02, heterodyne, a local oscillator at the receiver, 125 MBaud, 17 CWDM channels of about 1 mW each: 48.3 kbit/s (asymptotic) over 120 km of ultralow-loss fibre (20.17 dB), a finite-size key at 100 km; no effect of the classical channels on the excess noise. Table 1's 120 km row is a golden vector of `/cv-qkd` | A. A. E. Hajomer, I. Derkach, V. C. Usenko, U. L. Andersen, T. Gehring, Phys. Rev. Lett. **135**, 170804 (2025), [doi:10.1103/zy2d-m3ch](https://doi.org/10.1103/zy2d-m3ch), [arXiv:2502.17388](https://arxiv.org/abs/2502.17388) |
| QPSK at 800 MBaud beside 124 channels of 75 GHz in the C and L bands, +19 dBm in all, 20 km of G.654.E fibre: 107 kbit/s in the C band and 986 kbit/s in the S band (1480 nm), the Raman noise dominant | T. Kawakami, H. Kawahara, T. Okamura, W. Maeda (NEC), Entropy **27**, 45 (2025), [doi:10.3390/e27010045](https://doi.org/10.3390/e27010045) |
| Four-state discrete modulation, 10 km, 100 channels of 24.5 GBaud PM-16QAM (18.3 Tbit/s), 12.9 dBm in all: 27.2 and 28.9 kbit/s without and with them, 24-hour means, once in-band amplifier noise was filtered | T. A. Eriksson *et al.*, Commun. Phys. **2**, 9 (2019), [doi:10.1038/s42005-018-0105-5](https://doi.org/10.1038/s42005-018-0105-5) |
| A C+L-band ROADM system at NICT, 25 km: NEC's CV-QKD and Toshiba's BB84 beside +17 dBm of dummy channels and real 400G and 800G channels, keys from both at once for 8 hours; no key rate given | NEC press release, 2025-07-28 (Japanese), [jpn.nec.com](https://jpn.nec.com/press/202507/20250728_02.html) |

### Experimental benchmarks cited for context

| Result | Work |
|---|---|
| 1002 km twin-field QKD — longest fibre QKD distance to date, on **spooled laboratory fibre** (<0.157 dB/km, 156.5 dB total), **not** deployed fibre. At that distance the rate is $`9.53 \times 10^{-12}`$ per pulse (~0.0034 bit/s) and **asymptotic only**; the longest finite-size distance in the PRL is 952 km. Finite-key security at the full 1002 km ($`3.11 \times 10^{-12}`$ per pulse) is shown in the companion paper. | Y. Liu *et al.*, Phys. Rev. Lett. **130**, 210801 (2023), [doi:10.1103/PhysRevLett.130.210801](https://doi.org/10.1103/PhysRevLett.130.210801); finite-key: Y. Liu *et al.*, Quantum Front. **2**, 16 (2023), [doi:10.1007/s44214-023-00039-9](https://doi.org/10.1007/s44214-023-00039-9) |
| 254 km twin-field QKD over a **installed fibre of a commercial telecom network** (Frankfurt-Kehl), 110 bit/s, non-cryogenic detectors — the figure that matters for real-world deployment. Longer *installed-fibre* spans exist: a 428 km field test (Phys. Rev. Lett. **126**, 250502 (2021), [arXiv:2101.00276](https://arxiv.org/abs/2101.00276), [doi:10.1103/physrevlett.126.250502](https://doi.org/10.1103/physrevlett.126.250502)), and a 511 km Qingdao-Jinan link that is 430 km deployed trunk plus 81 km of added spool. | M. Pittaluga *et al.*, Nature **640**, 911 (2025), [doi:10.1038/s41586-025-08801-w](https://doi.org/10.1038/s41586-025-08801-w); J.-P. Chen *et al.*, Nat. Photon. **15**, 570 (2021), [doi:10.1038/s41566-021-00828-5](https://doi.org/10.1038/s41566-021-00828-5) |
| 115.8 Mbit/s at 10 km, discrete-variable QKD with single-photon detectors (decoy-state BB84, 2.5 GHz clock, standard G.652 spooled fibre, composable finite-size security); the same system reaches 328 km of ultralow-loss fibre. On 2026-12-27 a search of arXiv abstracts that name QKD (since 2017), Crossref titles and OpenAlex abstracts (since 2026-08-15) found no peer-reviewed paper that measured more with this kind of system; it is not exhaustive. Floodlight QKD, which sends many photons per encoding, is another kind: 1.3 Gbit/s over a channel with 10 dB of loss, against collective attacks ([doi:10.1088/2058-9565/aab623](https://doi.org/10.1088/2058-9565/aab623), 2018) | W. Li, L. Zhang, F. Xu, J.-W. Pan *et al.*, Nat. Photon. **17**, 416 (2023), [doi:10.1038/s41566-023-01166-4](https://doi.org/10.1038/s41566-023-01166-4) |
| 64 Mbit/s at 10.0 km and 3.0 Mbit/s at 102.4 km (2.5 GHz time-bin QKD with real-time key distillation) — the companion paper in the same issue, pp. 422-426. This table previously labelled it "highest secret-key rate"; it was not the highest even in its own issue. | F. Grünenfelder, A. Boaron *et al.*, Nat. Photon. **17**, 422 (2023), [doi:10.1038/s41566-023-01168-2](https://doi.org/10.1038/s41566-023-01168-2) |
| 442 km two-photon MDI-QKD over ultralow-loss fibre, positive key (read from the abstract); not the longest asynchronous MDI result below | Phys. Rev. A **108**, 022605 (2023), [doi:10.1103/PhysRevA.108.022605](https://doi.org/10.1103/PhysRevA.108.022605) |
| 404 km two-photon MDI-QKD over ultralow-loss fibre, 0.16 dB/km: $`3.2\times10^{-4}`$ bit/s, 2,584 bits in three months, finite key; 311 km over standard fibre, 3,135 bits in 336.6 h | H.-L. Yin *et al.*, Phys. Rev. Lett. **117**, 190501 (2016), [arXiv:1606.06821](https://arxiv.org/abs/1606.06821) · [doi:10.1103/physrevlett.117.190501](https://doi.org/10.1103/physrevlett.117.190501) |
| 30 km MDI-QKD over **deployed** fibre in Hefei, 9.2 dB: 16.9 bit/s over 18.2 h, finite key | Y.-L. Tang *et al.*, IEEE J. Sel. Top. Quantum Electron. **21**(3) (2015), [arXiv:1408.2330](https://arxiv.org/abs/1408.2330) · [doi:10.1109/jstqe.2014.2361796](https://doi.org/10.1109/jstqe.2014.2361796) |
| 508.16 km asynchronous MDI-QKD over ultralow-loss **spools**: 42.64 bit/s, finite key | L. Zhou *et al.*, Phys. Rev. Lett. **130**, 250801 (2023), [arXiv:2212.14190](https://arxiv.org/abs/2212.14190) · [doi:10.1103/physrevlett.130.250801](https://doi.org/10.1103/physrevlett.130.250801) |
| 421.1 km prepare-and-measure over ultralow-loss fibre, 71.9 dB: 0.25 bit/s, finite key at $`10^{-9}`$, three-state one-decoy protocol | A. Boaron *et al.*, Phys. Rev. Lett. **121**, 190502 (2018), [arXiv:1807.03222](https://arxiv.org/abs/1807.03222) · [doi:10.1103/physrevlett.121.190502](https://doi.org/10.1103/physrevlett.121.190502) |
| Device-independent QKD: trapped ions about 2 m apart, 95,884 bits extracted, finite key at $`10^{-10}`$, general attacks | D. P. Nadlinger *et al.*, Nature **607**, 682 (2022), [arXiv:2109.14600](https://arxiv.org/abs/2109.14600) · [doi:10.1038/s41586-022-04941-5](https://doi.org/10.1038/s41586-022-04941-5) |
| Device-independent QKD: atoms 400 m apart, 0.07 bit per event, asymptotic | W. Zhang *et al.*, Nature **607**, 687 (2022), [arXiv:2110.00575](https://arxiv.org/abs/2110.00575) · [doi:10.1038/s41586-022-04891-y](https://doi.org/10.1038/s41586-022-04891-y) |
| Device-independent QKD: 11 km on **spools**, all nodes in one lab, locality loophole open, an estimated 0.112 bit per event, finite key at $`10^{-5}`$; 100 km asymptotic only | Science **391**, 592 (2026), [arXiv:2602.09596](https://arxiv.org/abs/2602.09596), [doi:10.1126/science.aec6243](https://doi.org/10.1126/science.aec6243). An erratum of 2026-12-24 ([doi:10.1126/science.aeo9981](https://doi.org/10.1126/science.aeo9981)) leaves the 0.112 bit per event as it is; it withdraws the statement that the original entropy-accumulation theorem also gives a positive finite key at 11 km |
| TLS 1.3 handshakes with ML-DSA certificates over ML-KEM-512 (rustls with liboqs, emulated networks, one intermediate CA certificate sent): 12,389, 16,336 and 21,570 bytes in both directions with ML-DSA-44, -65 and -87, and a handshake time that rises between ML-DSA-44 and ML-DSA-65, put down to TCP's initial congestion window (section 8.3.3, Tables 10 and 11). `/tls` gives the totals as reported and reproduces none of the times (checklist row 4.4g.56) | T. Espitau *et al.* (PQShield), *CRYPTREC: ML-DSA Evaluation Report*, [CRYPTREC-EX-3602-2026](https://www.cryptrec.go.jp/exreport/cryptrec-ex-3602-2026.pdf), an external report that CRYPTREC published on 2026-12-25 |
| TLS 1.3 handshakes in memory between two OpenSSL 3.6.5 ends, over X25519MLKEM768 with one intermediate CA certificate sent: the server sends 12,027, 15,974 and 21,208 bytes with ML-DSA-44, -65 and -87 (Figure 2). `/tls` sets them beside its own sizes, which are 67 bytes smaller for each set, and uses none of the times (checklist row 4.4g.56) | N. Fujie and S. Suzuki, *Post-Quantum OpenID Connect: Measuring the Performance Overhead of ML-DSA Token Signatures and Hybrid TLS in Authorization Code Flows*, [arXiv:2612.40065v1](https://arxiv.org/abs/2612.40065v1), 23 December 2026, a preprint |
| TLS 1.3 in QUIC with post-quantum certificates (aioquic, four emulated networks): the round trips of a handshake follow from the server's bytes beside the three times it may send before the client's address is validated; a three-certificate ML-DSA-44 chain, 12,307 bytes, takes one round trip more than ECDSA. `/tls` sets its own sizes beside the same limit and reproduces none of the measurements (checklist row 4.4g.56) | Rahul, M. K. Hanawal, S. G. Kulkarni, K. T. Reddy, *PQC Migration: End-to-End Performance Profiling of Quantum Cryptographic Algorithms in QUIC*, [arXiv:2612.10400v1](https://arxiv.org/abs/2612.10400v1), 2026-12-07, a preprint |
| 12 900 km satellite QKD, portable ground station | Y. Li *et al.*, Nature **640** (2025), [doi:10.1038/s41586-025-08739-z](https://doi.org/10.1038/s41586-025-08739-z) |

> **Records are scope-dependent.** The rate figure above is discrete-variable on spooled
> fibre with finite-size security. Peer-reviewed *continuous-variable* rates are higher,
> under their own assumptions: 1779.45, 1025.49 and 370.50 Mbit/s over 5, 10 and 25 km,
> composable and finite-size against collective attacks (H. Wang *et al.*, Optica **12**,
> 1657 (2025), [doi:10.1364/optica.566359](https://doi.org/10.1364/optica.566359)), and
> 1.213 Gbit/s over 10 km with integrated photonic chips, composable and finite-size
> (S. Q. Ng *et al.*, Optica **13**, 1043 (2026),
> [doi:10.1364/optica.585571](https://doi.org/10.1364/optica.585571)). Until 2026-12-27
> this note named 18.93 Mbit/s over 25 km (M. Wu *et al.*, Phys. Rev. X **16**, 021039
> (2026), [doi:10.1103/882y-w4zy](https://doi.org/10.1103/882y-w4zy)) as the highest
> peer-reviewed rate; that was wrong, since both papers above came out before the note's
> last check. 153.22 Mbit/s asymptotic / 149.99 Mbit/s finite-size over 24.3 km of
> anti-resonant hollow-core fibre was still a preprint (arXiv:2607.14704, 2026-07). Read
> from the abstracts on Crossref and arXiv on 2026-12-27.

### Topology presets for `/protocol-lab`

Numbers restated with references in
`services/webui-frontend/src/lib/sim/protocolLab/publishedNetworks.ts`; licences
and what is and is not reused are in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). A "Czech National 13-node"
network, named in an early plan, was not used: no source for one was found.

| Network | Source |
|---|---|
| Cambridge quantum network (3 nodes, 2019) | Dynes et al., npj Quantum Inf. 5, 101 (2019), [doi:10.1038/s41534-019-0221-4](https://doi.org/10.1038/s41534-019-0221-4) |
| SECOQC, Vienna (6 nodes, 2008) | Peev et al., New J. Phys. 11, 075001 (2009), [doi:10.1088/1367-2630/11/7/075001](https://doi.org/10.1088/1367-2630/11/7/075001) |
| Tokyo QKD Network (6 nodes, 2010) | Sasaki et al., Opt. Express 19, 10387 (2011), [doi:10.1364/OE.19.010387](https://doi.org/10.1364/OE.19.010387) |
| MadQCI, Madrid (9 nodes, 2024) | Martin et al., npj Quantum Inf. 10, 80 (2024), [doi:10.1038/s41534-024-00873-2](https://doi.org/10.1038/s41534-024-00873-2) |
| Thuringia medical-data chain (4 nodes, 2026) | Dosan et al., [arXiv:2608.18869](https://arxiv.org/abs/2608.18869) (above) |
| Nicosia, Cyprus (7 nodes, 2026) | [arXiv:2609.24561v1](https://arxiv.org/abs/2609.24561v1), CC BY 4.0: M. Minder *et al.*, *A Reconfigurable Multilayer Quantum Key Distribution Network over Existing Metropolitan Fibre*. Rates, QBERs and availability from Table I, lengths and losses from Table S3, the rate model from Supplementary Note 2 and Table S4; read 2026-12-29 |

"What deployed links give" on `/protocol-lab` sets those networks' links beside these, each read in the source on 2027-01-02, the works
with a published form in their arXiv version. They were found with QRO-Route, *Public dataset of European QKD network deployments* (I. Cvitić,
version 0.8.1, [doi:10.5281/zenodo.25732176](https://doi.org/10.5281/zenodo.25732176), CC BY 4.0), whose lengths and losses
for Cambridge and Vienna and the spans of Madrid are those of this page; it gives Madrid's two wavelengths as one average.

| Link | Source |
|---|---|
| UK Quantum Network, Cambridge to Bradley Stoke | National Dark Fibre Facility, [case-study-uk-quantum-network](https://www.ndff.ac.uk/news/case-study-uk-quantum-network) (7 June 2024), Table 1 |
| Padua, 3.4 km | M. Avesani *et al.*, Opt. Lett. 46, 2848 (2021), [arXiv:2012.08457](https://arxiv.org/abs/2012.08457) |
| Padua, 13 km | M. Avesani *et al.*, J. Lightwave Technol. 40, 1658 (2022), [arXiv:2109.13558](https://arxiv.org/abs/2109.13558) |
| Florence, a loop of 40 km | D. Bacco *et al.*, EPJ Quantum Technol. 6, 5 (2019), [doi:10.1140/epjqt/s40507-019-0075-x](https://doi.org/10.1140/epjqt/s40507-019-0075-x) |
| Trieste to Postojna and to Rijeka, Ljubljana to Postojna | D. Ribezzo *et al.*, Adv. Quantum Technol. 6, 2200061 (2023), [arXiv:2203.11359](https://arxiv.org/abs/2203.11359), Table I |
| Hannover to Braunschweig, 79 km | J. Yang *et al.*, Light Sci. Appl. 13, 150 (2024), [doi:10.1038/s41377-024-01488-0](https://doi.org/10.1038/s41377-024-01488-0) |
| Barcelona, 25 km | OPENQKD deliverable [D8.7](https://openqkd.eu/wp-content/uploads/2024/05/D8-7.pdf), section 3.17 |
| Trnava to Trenčín and Bratislava to Nitra | G. Borges *et al.*, [arXiv:2611.17265](https://arxiv.org/abs/2611.17265)v1, Fig. 1 and section 3.2 |
| Linköping to Nyköping, and on to Stockholm | M. Clason *et al.*, *Deployed trusted-node quantum key distribution over 300 km with a multi-core fiber access link*, [arXiv:2606.06107](https://arxiv.org/abs/2606.06107) |
| Madrid, the systems with continuous variables | the same deliverable, section 3.18: the loss of each channel and its rate as the devices measured them; the lengths from Fig. 2 of the work above |
| Beyond the figure: Frankfurt to Kehl, and Bratislava to St. Pölten | M. Pittaluga *et al.*, [arXiv:2405.11990](https://arxiv.org/abs/2405.11990); S. P. Neumann *et al.*, Nat. Commun. 13, 6134 (2022), [doi:10.1038/s41467-022-33919-0](https://doi.org/10.1038/s41467-022-33919-0) |

"One key through the layers of a QKD network" on `/protocol-lab` is drawn after ITU-T Y.3800 (10/2019), *Overview on networks supporting
quantum key distribution*, Figure 3; its relay is case 2 of the note in clause 8.2.2. Read 2026-12-29.

"What protects users outside the QKD network?" on `/e2e` takes its three ways from ITU-T Y Suppl. 79 (11/2023), *ITU-T Y.3800
series - Quantum key distribution networks - Role in end-to-end cryptographic services with non-quantum cryptography*, clause 8
(use cases 1 to 3, whose Figs. 4 to 6 the page redraws; post-quantum cryptography is out of its scope, clause 6), and their use with post-quantum cryptography from
ITU-T Technical Report XSTR.hyb-qsafe (06/2026), clauses 7.1 and 8.3. Both are informative. Read 2026-12-29.

"Who can read a relayed key?" on the same page takes its relay schemes from ITU-T Y.3803 (12/2020), *Quantum key
distribution networks – Key management*, clause 9 (Figures 5 to 8), and the key split over node-disjoint routes from
L. Salvail, M. Peev, E. Diamanti, R. Alléaume, N. Lütkenhaus, T. Länger, *Security of Trusted Repeater Quantum Key
Distribution Networks*, [arXiv:0904.4072](https://arxiv.org/abs/0904.4072), [doi:10.3233/jcs-2010-0373](https://doi.org/10.3233/jcs-2010-0373) (2009). The post-quantum layer the two ends
add is that of ITU-T Technical Report XSTR.hyb-qsafe (06/2026), clauses 7.2 and 8.3, which is informative; the keys shared
past the neighbouring relay are the first scheme (t = 2) of S. Chaudhary et al., [arXiv:2411.17547](https://arxiv.org/abs/2411.17547)v4
(27 March 2026), also published in IEEE Internet Computing **30**(2), 16-25 (2026),
[doi:10.1109/MIC.2026.3678029](https://doi.org/10.1109/MIC.2026.3678029), which was not compared with the preprint. The paper
calls that scheme secure unless two adjacent nodes collaborate; the page's calculation finds two more distant relays that can
read the key together, those an odd number of places apart, from four relays on. The section's remark on a TLS 1.3 external PSK
is RFC 9257, section 4 (above); why trusted relays matter is the joint position paper of section 4.

| Work | Identifier | What is used here |
|---|---|---|
| ITU-T Recommendation X.1716, *Authentication and authorization in quantum key distribution network* | [X.1716](https://www.itu.int/rec/T-REC-X.1716/en) (10/2024) | Clause 8 (where certification authorities can sit), clause 9.2 with Table 1 (the reference points and who verifies whom), clause 9.2.1 and Appendix II (explicit and implicit schemes), clause 9.2.7 (what is recommended between key managers), for `/protocol-lab`'s section on certificates. It names no algorithm and no certificate profile. |
| ITU-T Recommendation Y.3804, *Quantum key distribution networks – Control and management* | [Y.3804](https://www.itu.int/rec/T-REC-Y.3804/en) (04/2025; replaces the edition of 09/2020) | Clause 8.4 (the controller registers and deletes components, issues certificates and authenticates by them) and clause 9.1 (the manager's root CA issues to the controller), for the same section. Clause 8.1 (the key managers at the two ends tell the controller the amount of key they need, and it provisions a route) for the section on many demands. |
| ITU-T Recommendation Y.3805, *Quantum key distribution networks – Software-defined networking control* | [Y.3805](https://www.itu.int/rec/T-REC-Y.3805/en) (12/2021; Amendment 1 of 11/2023 leaves clause 11.3.2 as it was) | Clause 11.3.2, the example of a key relay re-routing procedure: the order and numbers of the steps shown. It gives no step for finding no route, and a revoked certificate is not among its examples of an alarm; the page says both. |
| ITU-T Recommendation Y.3806, *Quantum key distribution networks – Requirements for quality of service assurance* | [Y.3806](https://www.itu.int/rec/T-REC-Y.3806/en) (09/2021) | Clause 8.4 (routing based on quality of service is asked for), for the section on many demands. It sets no routing metric and no rule for sharing. |
| ETSI GS QKD 015, *Quantum Key Distribution (QKD); Control Interface for Software Defined Networks* | V2.1.1 (2022-04) (section 4) | Clause 4.6 (an application has a priority), for the same section. It gives no rule for sharing by it. Clause 5.4 (what the controller sends each node for a virtual link), with the parameter names of clauses 4.4 to 4.6 and Annex A, for the section on certificates; it does not say who may write them. CI checks the page's settings against its YANG module, [`gs015-ctrl-int-sdn`](https://forge.etsi.org/rep/qkd/gs015-ctrl-int-sdn) at `f6abcfd5` (BSD-3-Clause) |
| A. Bierman, M. Bjorklund, *Network Configuration Access Control Model* | [RFC 8341](https://www.rfc-editor.org/rfc/rfc8341) (03/2018) | Section 3.3.4 (by default reading is permitted and writing denied), for who may write a node's settings, which is the page's choice. |
| S. Laschet, G. Lendvay, T. Lorünser, P. James, L. Torresetti, A. Colombo, *Software Defined Networks Key Relay for Large-Scale Quantum Key Distribution Networks* | [arXiv:2608.17539](https://arxiv.org/abs/2608.17539)v1, [doi:10.1109/qcnc69040.2026.00115](https://doi.org/10.1109/qcnc69040.2026.00115) (2026) | Eq. (3), the max-min rule; section V-A, key available counted from 1 to 10; the five-node example and its sequence of routes, for the same section. CI compares the page's routes with the code its authors released, `ait-crypto/sdn-path-finding-simulation` (MIT) |
| J. F. Dynes *et al.*, *Data relating to Cambridge Quantum Network*, University of Cambridge (2023), CC BY 4.0 | [doi:10.17863/CAM.44524](https://doi.org/10.17863/CAM.44524) | The numbers behind the figures of the network's paper, read on 2026-12-30. Of its ten files, the four behind Fig. 3(b), a day of the shared key store and of the traffic in three one-time-pad tunnels, are set beside the replay on `/protocol-lab`. A fifth has 575 daily key rates and error rates of one link; it does not say which, and its mean fits none of the three averages that the paper prints, so it is not used |
| A. Ramaswamy, N. S. V. Rao, J. C. Chapman, M. Alshowkan, *Analysis of polarization drift of optical signals over deployed aerial-inground fiber connections* (v3, 2026-11-20) | [arXiv:2607.07629v3](https://arxiv.org/abs/2607.07629v3) | Eleven months over 15 km, partly in the air: most of the motion is between 0.0003 and 0.01 Hz (section 3). `/bb84` names it beside the spectra of its two records. Read 2027-01-01 |
| M. Mazur *et al.*, *Real-Time Monitoring of Cable Break in a Live Fiber Network using a Coherent Transceiver Prototype* | [arXiv:2307.01291v1](https://arxiv.org/abs/2307.01291v1) | Aerial fibre along the Swedish power grid: larger changes of the polarisation at some tenths of a hertz to hertz, put down to wind and temperature, and more of it from 0.1 to 1 Hz in the three hours before an excavator broke a buried part (Fig. 2). Read 2027-01-01 |
| E. W. Steele *et al.*, *Machine-learning-enabled predictive polarization channel stabilization in fiber-optic quantum networks* (v2) | [arXiv:2612.14286v2](https://arxiv.org/abs/2612.14286v2) | Trained networks forecast the polarisation half a second ahead on two city links and two spools; with the control a fidelity of about 0.99 in windows of 75 to 224 ms, compared with no control (sections 3.3 and 4). Read 2027-01-01 |
| T. Hühn, *Polarisation Drift Measurement on Darfiber Link Q-net-Q Testbed 4 Sundhausen-Erfurt 70km* and *… Sundhausen-Nordhausen 71km*, Zenodo (2025), CC BY 4.0 | [doi:10.5281/zenodo.17078970](https://doi.org/10.5281/zenodo.17078970) · [doi:10.5281/zenodo.15183223](https://doi.org/10.5281/zenodo.15183223) | What a polarimeter read of a laser's light after the fibre, several times a second, for seven days in February 2025, and from 29 November to 3 December 2024 (the second file's name says ten days); read on 2026-12-31. `/bb84` shows the way of the light on the sphere and the error of a setting by its age, and what key a correction every so many seconds leaves, and since 2027-01-01 how the light sways within seconds. The first is presumably the line of arXiv:2608.18869: the same ends and length, and a common author |
| A. Mecozzi, *Data to reproduce the figures in the Optica paper "Earth-Scale Precursors of the Kamchatka Earthquake Revealed via Polarization Monitoring in Undersea Mediterranean Optical Fiber Links"*, version 2, Zenodo (2026), CC BY 4.0 | [doi:10.5281/zenodo.21397470](https://doi.org/10.5281/zenodo.21397470) | How five undersea lines turn the polarisation, for more than a year, from the transponders that carry their traffic. All five are used on `/bb84`. The description speaks of Jones matrices; the files hold the vector of the turn that the record's `Jones.m` makes of them, and in places repeat its last value for hours or weeks |
| S. Kırmızı, T. Köroğlu, Y. Cığır, T. Demirdelen, *pqc-vpn-measurements: WireGuard and IPsec with ML-KEM-768*, version 1.1.0, Zenodo (2026), data CC BY 4.0 | [doi:10.5281/zenodo.25503812](https://doi.org/10.5281/zenodo.25503812) | Set-up times of strongSwan 6.1.0 between two servers, with and without ML-KEM-768 and on a line that loses 1 % of the client's packets, for `/?tab=costs`. Their article is submitted, not yet published. Its WireGuard with ML-KEM is the authors' own construction; neither WireGuard series is used. |
| A. Tabrani, H. Ab Ghani, F. Nugroho, J. Saputro, *Post-quantum and classical TLS 1.3 handshakes over TCP and QUIC*, Zenodo (2026), data CC BY 4.0 | [doi:10.5281/zenodo.24851873](https://doi.org/10.5281/zenodo.24851873) | Sizes and times of handshakes with ECDSA and ML-DSA certificates on one laptop, for `/tls`; read from `e1_runs.csv` in the authors' repository, ahmadtabrani-uin/pq-quic-tls-handshake at `47e9332c`. Their article is submitted, not yet published. |
| F. Bohigas-Daranas, H. Latif-Martínez, O. Gomis-Bellmunt, E. Prieto-Araujo, P. Barlet-Ros, *Post-Quantum TLS 1.3 for IEC 60870-5-104 Telecontrol: Wire-Level Overhead, TCP Congestion Window Stalls, and Mitigation Analysis* (30 December 2026), submitted, not peer-reviewed; CC BY-NC-SA 4.0 | [arXiv:2612.48965v1](https://arxiv.org/abs/2612.48965v1) | Tables IV to VI: packets, bytes and times of TLS 1.3 with certificates at both ends over emulated slow lines, to compare `/tls` with (row 4.4g.61). Only numbers are used, typed in. Read on 2027-01-01. |
| OpenSSL 3.5.10, [`crypto/bio/bf_buff.c`](https://github.com/openssl/openssl/blob/openssl-3.5.10/crypto/bio/bf_buff.c); nginx, [`ngx_event_openssl.c`](https://github.com/nginx/nginx/blob/master/src/event/ngx_event_openssl.c); HAProxy, [`ssl_sock.c`](https://github.com/haproxy/haproxy/blob/master/src/ssl_sock.c) | source files | The handshake's buffer of 4,096 bytes and how it is written, and the code with which the two servers set it to 16,384. Since OpenSSL 1.1.0 `SSL_get_wbio` gives back what lies behind the buffer, so that this code is never reached ([nginx, 29 May 2017](https://github.com/nginx/nginx/commit/2db69fed2)). Tried on 2027-01-02 with the images of nginx 1.31.11 and HAProxy 3.5.2, OpenSSL 3.5.10 and an ML-DSA-87 certificate: both wrote 4,096 bytes first, and sent eleven packets. Read on 2027-01-02. |
| I. Derkach, A. A. E. Hajomer, H. Q. Nguyen, *Squeezed- and coherent-state CV-QKD over a deployed hybrid fibre-free-space channel*, Zenodo (2026), CC BY 4.0; the article is a preprint | [doi:10.5281/zenodo.21933410](https://doi.org/10.5281/zenodo.21933410), [arXiv:2608.20088v2](https://arxiv.org/abs/2608.20088) | Noise, transmittance and key rate of 22 of 30 clusters with coherent states, for `/cv-qkd`, tab D, and `docs/keyrate.md` section 10.8. Section 4 of the article has the noise that fading adds. |
| N. Linale, A. Sansa Perna, M. J. López Grande, L. Castelvero, V. Pruneri, *Replication Data for: Coexistence of classical and polarization-encoded QKD signals over deployed fiber*, CORA.RDR (2026), CC BY 4.0; Opt. Express **34**, 7566 (2026) | [doi:10.34810/data3607](https://doi.org/10.34810/data3607), [doi:10.1364/OE.583877](https://doi.org/10.1364/OE.583877) | Counts against the power of classical light with and against the quantum light in 50 km of deployed fibre (Fig. 9), for the same tab and section. |
| J. Weiss, *Performance Assessment of Fiber-Optic Railway Infrastructure QKD Testbed by Upper Bounded Deviation Method*, Zenodo (2025), CC BY 4.0 | [doi:10.5281/zenodo.15873852](https://doi.org/10.5281/zenodo.15873852) | The relative key rates of two QKD systems over three weeks, for the section on the key store. Its two files are named T12, the efficient decoy-state BB84 of M. Lucamarini *et al.*, [arXiv:1310.0240](https://arxiv.org/abs/1310.0240), [doi:10.1364/oe.21.024550](https://doi.org/10.1364/oe.21.024550), and COW, coherent one-way, as in D. Stucki *et al.*, [arXiv:0809.5264](https://arxiv.org/abs/0809.5264), [doi:10.1364/oe.17.013326](https://doi.org/10.1364/oe.17.013326). The article of the same title, by J. Weiss *et al.*, Quantum Inf. Process. 25, 187 (2026), CC BY 4.0, [doi:10.1007/s11128-026-05215-z](https://doi.org/10.1007/s11128-026-05215-z), read 2026-12-30: both systems on the same 45.696 km of fibre along the railway, 9.23 dB at 1550 nm (Table 1). The published readings give what section 4.1 says of them: the mean rate from 10 am to 4 pm is lower than the rest of the day's by 1.26 % (T12) and 0.13 % (COW), and the relative standard deviations, 6.06 % and 10.65 %, are within the article's (5.26 ± 1.06) % and (10.11 ± 2.09) %. The first agrees with the record's clock taken as local time, though it is marked as UTC. The page has the article's own rule for a store (Eq. 9) beside its own answer. On COW: J. González-Payo *et al.*, *Upper security bounds for coherent-one-way quantum key distribution*, Phys. Rev. Lett. 125, 260510 (2020), [arXiv:2006.16891](https://arxiv.org/abs/2006.16891), [doi:10.1103/physrevlett.125.260510](https://doi.org/10.1103/physrevlett.125.260510), abstract read |
| G. Foletto *et al.*, *Deploying QKD on the fiber links of the National Quantum Communication Infrastructure in Sweden*, preprint (9 November 2026); data on Zenodo, CC BY 4.0 | [arXiv:2611.12279v1](https://arxiv.org/abs/2611.12279), [doi:10.5281/zenodo.24080253](https://doi.org/10.5281/zenodo.24080253) | Section 4: a commercial system on one link for a month, its key rate per pulse published as a running mean. The rate falls after about eight days with a rise of the QBER, which the authors suspect to be a realignment. `/protocol-lab`'s section on the key store works out what a steady demand would have needed there. The text gives 2.4e-6 bits per pulse as the mean where the file's readings average 2.7e-6; the store does not depend on it, being relative to the mean |
| J. López, C. Chatzinakis, M. Cartigny, *Route Planning and Online Routing for Quantum Key Distribution Networks* | [arXiv:2508.09735](https://arxiv.org/abs/2508.09735)v2, [doi:10.1109/netsoft70012.2026.11603447](https://doi.org/10.1109/netsoft70012.2026.11603447) | Eq. (1), one route a demand and the least sum of priority times the square of what is missing, and its worked example, for the same section. The paper gives out whole keys; the page lets a share be any amount |

Read 2026-12-25, the key rates 2026-12-28.

### Simulators

| Work | Identifier |
|---|---|
| D. Soler *et al.*, *QKDNetSim+: Improvement of the quantum network simulator for NS-3*, SoftwareX **26** (2024). Earlier versions of this row credited M. Mehic, who wrote the original QKDNetSim; Crossref lists Soler, Cillero, Dafonte, Fernández-Veiga, Fernández Vilas and Nóvoa (checked 2026-12-28) | [doi:10.1016/j.softx.2024.101685](https://doi.org/10.1016/j.softx.2024.101685) |
| X. Wu *et al.*, *SeQUeNCe: a customizable discrete-event simulator of quantum networks*, Quantum Sci. Technol. **6**, 045027 (2021) | [doi:10.1088/2058-9565/ac22f6](https://doi.org/10.1088/2058-9565/ac22f6) |
| SatQuMA, *Satellite Quantum Modelling & Analysis*, University of Strathclyde, commit `feea3de` (2026-10-14): a second implementation of Lim *et al.*'s finite-key length, run outside this repository; `docs/keyrate.md` section 5 has the comparison | [github.com/cnqo-qcomms/SatQuMA](https://github.com/cnqo-qcomms/SatQuMA), MIT |
| J. S. Sidhu, *BBM92 Finite Key*, commit `3a41ce8` (2025-10-02), Mathematica: a second implementation of Lim, Xu, Pan and Ekert's key length; `docs/keyrate.md` section 9.8 compares the 49 rates its notebook keeps, and none of its code is in this repository | [github.com/JSS-root/BBM92_Finite_Key](https://github.com/JSS-root/BBM92_Finite_Key), MIT |
| I. Cvitić, D. Peraković, J. Bošnjak, *Containerized multi-layer QKD network simulation: trusted-node BB84 versus one shared entangled-photon source*, code and data (2026-12-27), for an article submitted to Quantum Reports: SeQUeNCe, QuNetSim and SimQN in containers with a key store in the style of ETSI GS QKD 014, for a star of dark fibre in an unnamed city. `docs/keyrate.md` compares its sifted rates (section 3.2) and its entanglement-based ones (section 9.5) | [doi:10.5281/zenodo.25695147](https://doi.org/10.5281/zenodo.25695147), code MIT, data CC BY 4.0 |
| M. Alvarez Roa, S. Verschoor, S. Rommel, *Generated Network Topologies for QKD Key Relaying Strategies Evaluation*, Zenodo (2026-11-24), doi:10.5281/zenodo.24504271, CC BY 4.0: 439 networks and the maximum multi-commodity flow of each | the published capacities `/protocol-lab`'s best possible rate is held to (checklist row 4.4c.44) |
| K. Thareja, *QFabric: Quantum Network Emulation Platform on FABRIC*, v1.0.0.2 (2026-11-24), Apache-2.0: BB84/E91/BBM92 and entanglement-swapping repeater chains on a FABRIC slice, no photons or quantum states on the wire (a statistical model), slices single-site by default, cross-validated against SeQUeNCe and NetSquid; kept as a CI-only submodule for reference and not run ([`keyrate.md`](keyrate.md) section 10.12) | [github.com/kthare10/qfabric](https://github.com/kthare10/qfabric) |
| *HDirac*, "a High Dimensional Information Reconciliation Application for CV-QKD" (its README), Exail and Sorbonne Université (its licence), at `8e3b2148` (2026-11-06), MIT: CV-QKD's multidimensional reconciliation simulated, a virtual channel (real, complex, quaternion, octonion, or Householder for any dimension) and LDPC coset decoding by belief propagation; a CI-only submodule, built and run by the job `cv-reconciliation` for its own regression ([`keyrate.md`](keyrate.md) section 10.15) | [github.com/aff3ct/HDirac](https://github.com/aff3ct/HDirac) |
| E. E. Çil, L. Schmalen, *An Open-Source Library for Information Reconciliation in Continuous-Variable QKD*, arXiv:2408.00569v1 (2024-08-01), and its library, IR_for_CVQKD, as the PyPI package information-reconciliation 1.0.0 (2026-06-18), GPL-3.0-or-later: multidimensional reconciliation up to d = 8 and LDPC decoding; the source of the matrix HDirac's regression decodes, installed by the job `cv-reconciliation` alone and compared there with HDirac ([`keyrate.md`](keyrate.md) section 10.16) | [arXiv:2408.00569](https://arxiv.org/abs/2408.00569) · [github.com/erdemeray/IR_for_CVQKD](https://github.com/erdemeray/IR_for_CVQKD) |
| A. Cassagne *et al.*, *AFF3CT: A Fast Forward Error Correction Toolbox!*, SoftwareX **10**, 100345 (2019): the channel-coding framework HDirac is built on, at its tag v4.2.1 (MIT), in the same job only | [doi:10.1016/j.softx.2019.100345](https://doi.org/10.1016/j.softx.2019.100345) · [github.com/aff3ct/aff3ct](https://github.com/aff3ct/aff3ct) |

---

## 2. Standards

### ETSI — QKD

| Standard | Version | Status (re-checked 2026-12-27) |
|---|---|---|
| **GS QKD 014** — Protocol and data format of REST-based key delivery API | V1.1.1 (2019-02) | Current. Implemented by [`services/bb84-kme/app/etsi014.py`](../services/bb84-kme/app/etsi014.py). [PDF](https://www.etsi.org/deliver/etsi_gs/QKD/001_099/014/01.01.01_60/gs_qkd014v010101p.pdf) |
| GS QKD 014 **Edition 2** | draft (`RGS/QKD-014ed2_KeyDeliv`) | Stable draft since 2025-06-02 (ETSI work item 69542, v1.3.1), unpublished as of 2026-12-27, approval targeted for 2027-06-30. Breaking: paths move to `/kdapi/v2/`, GET is removed, SAE IDs move into the body, master/slave → initiator/target. **Not implemented here.** [forge](https://forge.etsi.org/rep/qkd/gs014-key-deliv) |
| GS QKD 004 — Application interface | V2.1.1 (2020-08) | Current. Edition 3 (`RGS/QKD-004ed3_AppIntf`) was a stable draft, V3.1.1 dated 2026-05-23, incompatible (it renumbers the status codes), not published on 2026-12-27, when its work item gave 2027-06-30 as the target for approval (2026-12-02 until then). V2.1.1 is simulated on `/protocol-lab` and implemented in `bb84-kme` over this project's own HTTP/JSON binding, off by default -- see [`etsi004-binding.md`](etsi004-binding.md). The specification defines no wire format. [PDF](https://www.etsi.org/deliver/etsi_gs/QKD/001_099/004/02.01.01_60/gs_qkd004v020101p.pdf) |
| GS QKD 015 — Control interface for SDN | V2.1.1 (2022-04) | Current. Edition 3 (`RGS/QKD-015ed3_ContIntSDN`) is a stable draft of 2026-05-27, with 2027-06-30 as the target for approval |
| GS QKD 016 — Common Criteria Protection Profile | V2.1.1 (2024-01) | BSI-certified (PP-0120) |
| GS QKD 012 — Device and communication channel parameters for QKD deployment | V1.1.1 (2019-02) | Current. Section 5.3.3: in a fully multiplexed layout QKD must cope with the Raman noise of external classical channels at about 0 dBm or more; no numbers. Cited on `/cv-qkd`. [PDF](https://www.etsi.org/deliver/etsi_gs/QKD/001_099/012/01.01.01_60/gs_qkd012v010101p.pdf) |
| GR QKD 003 — Components and internal interfaces (report) | V2.1.1 (2018-03) | Section 5.2.5: channel noise, Raman scattering among it, is Eve's under the strict assumption; a looser one must be stated. `/cv-qkd` counts the Raman noise as Eve's and states that its receiver is trusted. [PDF](https://www.etsi.org/deliver/etsi_gr/QKD/001_099/003/02.01.01_60/gr_qkd003v020101p.pdf) |
| GS QKD 018 — Orchestration interface for SDN | V1.1.1 (2022-04) | Published |
| **GS QKD 020** — Interoperable KMS API | **V1.1.1 (2026-06-29)** | **Published** — inter-KME key transfer |

### IETF — IPsec / IKEv2

| RFC | Title | Relevance |
|---|---|---|
| **RFC 8784** | Mixing Preshared Keys in IKEv2 for Post-quantum Security | The mechanism this project uses to deliver QKD material. See [`vici-ppk.md`](vici-ppk.md). |
| RFC 6928 | Increasing TCP's Initial Window (Experimental, 2013-04) | Section 2's upper bound, min(10\*MSS, max(2\*MSS, 14600)), which `/tls` sets the size of a server's answer beside: 14,600 bytes for an MSS of 1,460. Optional, and a host's own setting. |
| RFC 9000 | QUIC: A UDP-Based Multiplexed and Secure Transport (Proposed Standard, 2021-05) | Section 8.1: before it has validated the client's address, a server MUST NOT send more than three times the bytes it has received; section 14.1: a datagram with an Initial packet has at least 1,200. `/tls` sets the size of a server's answer beside the limit that follows for its ClientHello. |
| RFC 9954 | Hybrid Key Exchange in TLS 1.3 (Informational, 2026-07) | The framework; defines no named groups. Allows a component's share to be reused within one ClientHello, which `/tls` notes for rustls's aws-lc-rs client and s2n-tls 1.7.17's CloudFront-TLS-1-2-2019-no-sha1 against RFC 9846 section 4.3.8 (rows 4.4g.22 and 4.4g.25); none of the ten TLS 1.3 servers CI runs checks it (row 4.4g.24). |
| **RFC 10024** | PQ/T Hybrid Key Agreement for TLS 1.3 (**Proposed Standard**, 2026-08) | Standardises `X25519MLKEM768` (0x11EC), `SecP256r1MLKEM768` (0x11EB) and `SecP384r1MLKEM1024` (0x11ED), and marks the Kyber draft groups 25497/25498 **obsolete**. Hybrid ML-KEM in TLS is settled standards-track work; calling it a draft is out of date. |
| draft-ietf-tls-mlkem-11 | ML-KEM Post-Quantum Key Agreement for TLS 1.3 (intended Informational) | ML-KEM alone as TLS named groups, with no traditional component. In the RFC Editor queue since 2026-09-08. -11 was posted on 2026-09-17 UTC, the date the draft itself carries; the datatracker history, which shows US Pacific time, lists it on 2026-09-16. It was **held in the queue** from 2026-09-24 to 2026-10-05 (RFC Editor status "blocked: Stream Hold", while complaints and appeals about its processing were reviewed), and again from 2026-11-30 to 2026-12-01, for which the history gives no reason. It has been "Awaiting First editor" since 2026-12-01, still with no RFC number on 2026-12-27 (the draft's datatracker history and the RFC Editor queue). It bears only on the `pqc-tls-demo` images, not on either VPN lane. |
| **RFC 9370** | Multiple Key Exchanges in IKEv2 | ECP-256 + ML-KEM-768 hybrid (`ke1_mlkem768`) |
| **RFC 9242** | Intermediate Exchange in IKEv2 | Carries the ML-KEM payloads encrypted, so they can be fragmented |
| RFC 9867 | Mixing PSKs in `IKE_INTERMEDIATE` and `CREATE_CHILD_SA` (Nov 2025) | Would let a PPK be refreshed on rekey without a full reauthentication. **strongSwan 6.1.0 does not send it, and 6.2.0 neither** (checked in its source at `c9ee45a6` on 2026-12-08: 16445 and 16446 appear nowhere under `src/`); libreswan implements the `IKE_INTERMEDIATE` part (section 3.1) since v5.2 and uses the RFC's codepoints since v5.4, but its `CREATE_CHILD_SA` part (section 3.2), the one that refreshes a PPK on rekey, was found neither in the source of v5.4.2, its latest release (2026-11-16), nor in its `main` of 2026-12-21 (checked 2026-12-27). See [RFC 9867 implementations](#rfc-9867-implementations) below. |
| RFC 7296 | IKEv2 | §2.15 defines the AUTH payload, i.e. the only place a plain PSK is used |
| RFC 7383 | IKEv2 Fragmentation | Required for ML-KEM-sized payloads |
| RFC 4303 | IP Encapsulating Security Payload (ESP) | Section 3.1.2's figure of tunnel mode, after which `/vpn` draws a packet of the IPsec lane |
| RFC 4106 | The Use of Galois/Counter Mode (GCM) in IPsec ESP | The 8-octet IV in front of the ciphertext and the 16-octet ICV of the same figure |
| RFC 3948 | UDP Encapsulation of IPsec ESP Packets | Section 3.4's figure: the lane's `encap = yes` puts ESP into UDP |
| J. A. Donenfeld, *WireGuard: Next Generation Kernel Network Tunnel* | The draft revision of 2020-06-01 at wireguard.com, of the NDSS 2017 paper | Section 5.4.6: the transport data message and its padding, after which `/vpn` draws a packet of wg1 inside one of wg0 |
| RFC 7696 | Guidelines for Cryptographic Algorithm Agility | Crypto-agility framing |
| draft-ietf-ipsecme-ikev2-mlkem-09 | ML-KEM in IKEv2 | IESG-approved 2026-07-07 and in the RFC Editor queue from that day; "Awaiting First editor" from 2026-08-13; the RFC Editor's status has been "In Progress (First Edit)" since 2026-12-02, still with no RFC number (Datatracker, checked 2026-12-27). Assigns transform IDs 35/36/37 to ML-KEM-512/768/1024 — the values this project's proposals already rely on. |
| draft-ietf-ipsecme-ikev2-pqc-auth-12 | PQC signature authentication in IKEv2 | **IESG-approved 2026-08-24**, after the only DISCUSS (entered 2026-08-18) was cleared on -12 on 2026-08-21. In the RFC Editor queue since 2026-08-25 and "Awaiting First editor" since 2026-11-03, still with no RFC number (Datatracker, checked 2026-12-27). strongSwan 6.1.0 ships no ML-DSA (nothing under `src/` at `b43f6bfe`); 6.2.0, released 2026-12-07, adds it for X.509 and IKEv2 through its `botan`, `ml`, `openssl` and `wolfssl` plugins (#2626) and through PKCS#11 (#3123), and adds RFC 10073 composites through the `compsigs` plugin. The `ml-dsa` branch (strongswan/strongswan#2626) was merged into master on 2026-11-10 (`2a5bfc3`, which adds the `rw-ml-kem-dsa` test scenarios) and is in 6.2.0, released 2026-12-07, which this project's two IPsec nodes have run since 2026-12-08. strongSwan's standards table nonetheless leaves this draft and the ML-DSA certificate draft (draft-ietf-lamps-dilithium-certificates, published as RFC 9881 in October 2025) blank, which by its own legend means supported: the table is not release-scoped (see below). An earlier version of this row said strongSwan "gates its ML-DSA release on this draft"; no source for that was found. This lane does not use PQ *authentication*: its two peers authenticate with a PSK (`auth = psk`); it uses PQ *key exchange* plus PPK, which do not depend on it. |
| RFC 10073 | Composite ML-DSA for X.509 (Proposed Standard, 2026-11) | Published on 2026-11-06 from draft-ietf-lamps-pq-composite-sigs-19, which had been in the RFC Editor queue since 2026-04-23. Composite ML-DSA plus traditional signatures in certificates: the certificate side of PQ authentication, which this lane does not have. |
| RFC 10082 | Composite ML-DSA in the CMS (Proposed Standard, 2026-11) | The SignedData conventions for the 18 composites of RFC 10073: the CMS digest is the composite's own pre-hash (Table 1), parameters absent, the context string empty. `/pki` makes and checks such a SignedData, verifies the RFC's example (Appendix B) and agrees with Bouncy Castle 1.87 both ways in CI (checklist rows 4.4f.21 and 4.4f.22). ML-DSA alone in the CMS is RFC 9882, and SLH-DSA RFC 9814; `/pki` makes and checks both too, with ECDSA, detached signatures, several SignerInfos, RFC 5752's multiple-signatures attribute and RFC 3161 time-stamp tokens (rows 4.4f.24 and 4.4f.25) |
| RFC 9794 | Terminology for Post-Quantum Traditional Hybrid Schemes | Vocabulary |

#### RFC 9867 implementations

**strongSwan 6.1.0 does not send RFC 9867, and neither does 6.2.0**, stated as two reproducible
observations rather than a flat claim, and re-checked against 6.1.0 on
2026-09-16 when the pin moved up from 6.0.7: `USE_PPK_INT` (16445) and
`PPK_IDENTITY_KEY` (16446) appear nowhere under `src/`, just above the top of
the Status Type range; and the `IKE_SA_INIT` response on this lane carries
`N(USE_PPK)`, and RFC 9867 section 3.1 has a responder return that or
`N(USE_PPK_INT)`, never both, so the notify settles which specification is
running. Both are set out, with the notify values around them, in
[`vici-ppk.md`](vici-ppk.md) section 2, which is where this analysis lives.

strongSwan's own standards table agrees, and is corroboration rather than
proof. It lives in the separate
[`strongswan/strongswan-docs`](https://github.com/strongswan/strongswan-docs/blob/master/docs/modules/ROOT/pages/features/ietf.adoc)
repository, rendered at
[docs.strongswan.org/docs/latest/features/ietf.html](https://docs.strongswan.org/docs/latest/features/ietf.html),
and not in `submodules/strongswan` (the pinned 6.2.0 tree has no `docs/`
directory), so it cannot be checked against the submodule. Its legend reads
`S = Status: x = not supported, d = under development`, with blank meaning at
least partially implemented. RFC 9867 carries `x`; RFC 8784, RFC 9242 and
RFC 9370 are blank. **The table is not release-scoped**: it also leaves
draft-ietf-ipsecme-ikev2-pqc-auth and draft-ietf-lamps-dilithium-certificates
blank, as it did while the latest release was 6.1.0, which contains no ML-DSA
code; 6.2.0 (2026-12-07) added it. The second has been RFC 9881
since October 2025; the table, last changed on 2025-11-11, still lists it
under its draft name (checked 2026-12-28). So its `x` for RFC 9867 agrees
with the source-level observations but could not stand in for them.

**libreswan implements the `IKE_INTERMEDIATE` part, and the version history matters.**
libreswan added PPK in the `IKE_INTERMEDIATE` exchange in **v5.2**
(2025-02-26), as draft-ietf-ipsecme-ikev2-qr-alt-04, on private-use notify
values 50208 and 50209. **v5.4** (2026-08-13) is the first tag to use the IANA
allocations 16445 and 16446 (`include/ietf_constants.h`, commented
`RFC-ietf-ipsecme-ikev2-qr-alt`), which makes it wire-compatible with RFC 9867's
codepoints. `USE_PPK_INT` is handled in `programs/pluto/ikev2_ike_sa_init.c`;
`ikev2_ppk.c` and `ikev2_ike_intermediate.c` carry `PPK_IDENTITY_KEY`. The
release notes of v5.4 to v5.4.2 do not mention PPK or RFC 9867, and the code
comments still cite draft -04, while the RFC was published from -10; `main`
now names RFC 9867 beside the two codepoints. **Conformance with the final
RFC is not verified here**; only the codepoints are. The `CREATE_CHILD_SA` part
(RFC 9867 section 3.2), which would mix a new PPK into a rekey, has no PPK code
in v5.4.2, the latest release (2026-11-16):
`programs/pluto/ikev2_create_child_sa.c`, `ikev2_child.c` and
`ikev2_crypto.c` do not mention a PPK, and `PPK_IDENTITY_KEY` is sent and read
only in `ikev2_ike_intermediate.c`, through `ikev2_ppk.c` (source search of the
v5.4 and v5.4.2 tags and of `main` of 2026-12-21, on 2026-12-27).

An earlier version of this entry said "No open-source IKEv2 implementation
exists", and the correction that replaced it overshot to "libreswan v5.4
implements RFC 9867". libreswan is not vendored here, so neither statement was
checkable against this repository, and the second credited v5.4 with work that
landed in v5.2. What it means for the project: mixing a PPK into `IKE_INTERMEDIATE` is
available today with libreswan, but refreshing a PPK on rekey without a new IKE
SA (section 3.2) was found in neither libreswan v5.4.2 nor strongSwan 6.2.0, nor in either project's development branch (checked 2026-12-27). Use v5.4.2 or
later: v5.4 and v5.4.1 let a peer skip the `IKE_INTERMEDIATE` exchange that a
configured hybrid key exchange (`addke=`) needs, which left only the classical
algorithm
([CVE-2026-115846](https://libreswan.org/security/CVE-2026-115846/), severity Low
by the project, 2026-11-16).

### IETF and IRTF — HPKE (arnika's PQC half)

| Document | Title | Relevance |
|---|---|---|
| **RFC 9180** | Hybrid Public Key Encryption (Informational, IRTF CFRG, 2022-02) | The pinned arnika agrees its PQC key with its peer in HPKE Base mode, with HKDF-SHA384 as the KDF and the export-only AEAD, taking 32 bytes from the `Export` interface. |
| draft-ietf-hpke-pq-05 | Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE (HPKE working group, 2026-07-06) | Defines the KEM arnika uses, **MLKEM1024-P384**, codepoint **0x0051**: ML-KEM-1024 and P-384 ECDH combined into one KEM. An active working-group draft, not yet submitted to the IESG ("I-D Exists"); its header says Standards Track, and the datatracker records no intended status. IANA's HPKE registry has had the codepoint since 2026-04-16, with the draft's -04 as its reference, so it is registered but not yet an RFC's; upstream arnika's own documentation says to pin the Go version and re-verify interoperability on upgrade for that reason. Checked 2026-12-27, when -05 was still the latest revision (it expires on 2027-01-07). |

### IETF — SSH with ML-KEM and ML-DSA (CI job `ssh-mldsa` only)

| Document | Title | Relevance |
|---|---|---|
| **RFC 10042** | Post-Quantum/Traditional Hybrid Key Exchange with the Module-Lattice-Based Key-Encapsulation Mechanism for Use in SSH (Informational, 2026-08) | Defines `mlkem768x25519-sha256` (sections 2.1 to 2.3: the hybrid INIT and REPLY messages 30 and 31, SHA-256 as the exchange hash), the only key exchange of the job's handshakes, in all four implementations. |
| draft-sfluhrer-ssh-mldsa-08 | SSH Support of ML-DSA (individual draft, 2026-08-28) | `ssh-mldsa-44`, `-65` and `-87`, pure ML-DSA with the empty context (sections 6 and 8), registered by IANA on 2026-08-31 from this revision; x/crypto and wolfSSH have them, OpenSSH 10.7p2 and russh 0.67.1 have none. |
| draft-ietf-sshm-composite-sigs-01 | Post-Quantum Composite Signatures in SSH (SSHM working group, 2026-11-17) | `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384`, RFC 10073's composites with the empty context (section 4.2), registered by IANA on 2026-09-08 from -00. x/crypto has `ssh-mldsa44-ed25519`, OpenSSH 10.7 and russh 0.67.1 with ssh-key 0.7.0 both. `ssh-mldsa87-p384`'s point Q is an SSH string and its r and s are mpints (the ssh-mldsa87-p384 parts of sections 4.1.2 and 4.2.2), where RFC 10073 section 4 has the bare point and an Ecdsa-Sig-Value (checklist row 4.4m.2). |
| draft-ietf-sshm-composite-sigs-04 | The same draft, 2026-12-23 (expires 2027-06-26) | Section 6 gives the SSHFP records of its two example keys and section 8.2 asks for the numbers 7 and 8 `/dnssec` publishes (`src/lib/dnssec/sshfp.ts`); its example keys and signatures are the known answers of checklist row 4.4j.12. The SSH comparisons of rows 4.4m.1 and 4.4m.2 were made with -01. |
| **RFC 4255**, **RFC 6594** | Using DNS to Securely Publish Secure Shell (SSH) Key Fingerprints (2006-01); Use of the SHA-256 Algorithm with RSA, DSA, and ECDSA in SSHFP Resource Records (2012-04) | The SSHFP record, how a client matches it (section 2.3) and that it must not be trusted unless DNSSEC authenticates it (section 2.4), and fingerprint type 2, SHA-256: `/dnssec`'s two records and the four steps that follow them. |
| [IANA, DNS SSHFP Resource Record Parameters](https://www.iana.org/assignments/dns-sshfp-rr-parameters/) | The registry, read 2026-12-25 | 7 MLDSA44-Ed25519 and 8 MLDSA87-P384, each "TEMPORARY - registered 2026-12-23, expires 2027-12-23", naming revision -03 of the draft. OpenSSH has both from 10.7 (2026-12-28, `dns.h`); 10.6p2 has neither. |
| draft-miller-sshm-mldsa44-ed25519-composite-sigs-00 | ML-DSA 44/Ed25519 composite signatures in SSH (individual draft, 2026-06-02; replaced, through draft-miller-sshm-composite-sigs, by the working-group draft) | Named the composite `ssh-mldsa44-ed25519@openssh.com`, OpenSSH 10.4's experimental name, which 10.6 dropped and wolfSSH 1.6.0 still uses (checklist row 4.4m.1). |

### Key exchange of Linux systems as shipped (`/tls`, tab "Linux as shipped")

The outcomes are this project's own measurements (`tools/shipped-pairs/measure.py`). What the page says of them rests on
RFC 4253 (T. Ylonen, C. Lonvick, *The Secure Shell (SSH) Transport Layer Protocol*, January 2006), section 7.1: the
method taken is the first one on the client's list that the server also has. OpenSSL's changes for 3.5.0 name ML-KEM among
its new features, and X25519MLKEM768 and X25519 as the new default key shares ([NEWS](https://github.com/openssl/openssl/blob/openssl-3.5.0/NEWS.md)). That
TLS 1.3 derives later keys without a new key exchange is RFC 9846, sections 4.7.3 and 7.2. The policy module is `PQ` of
the crypto-policies package that RHEL 9 and Amazon Linux 2023 ship; Red Hat's
[release notes for 9.7](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.7_release_notes/new-features)
give the command, and [its article on RHEL 10](https://www.redhat.com/en/blog/post-quantum-cryptography-red-hat-enterprise-linux-10)
says that ML-KEM was a technology preview in 10.0 and is in the default policy from 10.1. Read or run 2026-12-31.
PostgreSQL's own list is the default of `ssl_groups`, X25519 and P-256, in
[its manual](https://www.postgresql.org/docs/current/runtime-config-connection.html), and the setting of 17 is `ssl_ecdh_curve`,
one curve ([the manual of 17](https://www.postgresql.org/docs/17/runtime-config-connection.html)). Read 2027-01-01.

The mail servers: Postfix's own list is `tls_eecdh_auto_curves`, whose names can be KEMs from 3.10 on
([postconf(5)](https://www.postfix.org/postconf.5.html)); 3.11 puts ML-KEM first and sends no share for it at first, to avoid trouble with networks that
mishandle longer first messages ([announcement of 3.11.0](https://www.postfix.org/announcements/postfix-3.11.0.html)). Md. S. Arifin and T. Chung,
*Who Chooses Post-Quantum? Hybrid Key Exchange on Inbound SMTP*, [arXiv:2612.10319v1](https://arxiv.org/abs/2612.10319v1) (7 December 2026), offered the
hybrid first to the mail servers of the internet: 8.93 % of those with TLS 1.3 chose it on 1 November 2026, and none of 204 that named themselves Ubuntu's Exim 4.99.1; what it has of the offers
of Postfix 3.10 and 3.11 and of Exim with GnuTLS is what was measured here (`shippedMail.test.ts`). Read 2027-01-01. J. Park, S. Park, K. Nam and D. Kim,
*They Will See Johnny's Message: A Measurement Study of Post-Quantum Cryptography Across Email Delivery Paths*,
[arXiv:2610.36145v2](https://arxiv.org/abs/2610.36145v2) (13 November 2026), tried Exim 4.100.1 and Postfix 3.11.7 with OpenSSL 3.5.5 (section 5.3 and Table 9):
what they say of Postfix's first share is what its announcement says and what was measured here. Read 2027-01-01. Of the programs that read mail only the
measurement is used.

Certificates with ML-DSA: TLS 1.3 names the three signatures 0x0904 to 0x0906
([draft-ietf-tls-mldsa-06](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mldsa-06), 11 September 2026). Which servers take one, what they need and how the first
answer travels is measured here (`tools/shipped-pairs/certificates.py`). What the page says of the reasons rests on these. Go's `crypto/x509` refuses a key file with both
the seed and the expanded key, and its error names the command that the page gives ([`pkcs8.go` of Go 1.27](https://github.com/golang/go/blob/go1.27.0/src/crypto/x509/pkcs8.go)).
Go 1.27.4 took ML-DSA out of `signature_algorithms_cert`, as some middleboxes reject it there ([issue 82536](https://go.dev/issue/82536)), and its developers plan to put it back in 1.27.6
([issue 84037](https://go.dev/issue/84037), read 2 January 2027); OpenSSL's server holds a certificate to it (`check_cert_usable` in [`t1_lib.c`](https://github.com/openssl/openssl/blob/openssl-3.5.10/ssl/t1_lib.c)). libpq takes the
hash for `tls-server-end-point` (RFC 5929, section 4.1) from the certificate's signature; the RFC leaves the binding undefined for a signature that uses no hash function or several, and ML-DSA names none. PostgreSQL's developers discussed it from 20 October to
2 November 2025 ([thread](https://www.postgresql.org/message-id/flat/aPXtdOc0b7QWBVRZ%40paquier.xyz)), and `fe-secure-openssl.c` of their development branch still has no case for it. MySQL has its own list of signatures, to which `use_pqc_sign` adds the
three ([manual of 26.10](https://dev.mysql.com/doc/refman/26.10/en/post-quantum-crytpography-ssl.html)). Postfix makes its buffers larger than some segments instead of setting TCP_NODELAY
([`vstream_tweak.c`](https://github.com/vdukhovni/postfix/blob/master/postfix/src/util/vstream_tweak.c)), and Mosquitto has an option for it, off by default ([mosquitto.conf(5)](https://mosquitto.org/man/mosquitto-conf-5.html)).
The CA/Browser Forum's Baseline Requirements for TLS server certificates, version 2.3.2 (3 December 2026), allow RSA and ECDSA keys and "no other algorithms" (section 6.1.5)
([text](https://cabforum.org/working-groups/server/baseline-requirements/requirements/)). Read or run 2027-01-02.

When Java's older releases get the hybrid key exchange of JEP 527 is Oracle's plan for its own JDK: JDK 25 in October
2026, 21 and 17 in the first half of 2027, 11 and 8 in the second (A. Garcia-Ribeyro,
[*Post-Quantum Cryptography in Long-Term Support JDK Releases*](https://blogs.oracle.com/java/post-quantum-cryptography-in-long-term-support-jdk-releases),
6 August 2026). Azul added it to its builds of 25, 21 and 17 in an update of 8 December 2026
([release notes](https://docs.azul.com/core/release-notes)). Both read 2026-12-31. The measured builds are Eclipse
Temurin's.

An outside check: the Post-Quantum Index (M. Fakiolas, HelloWorld PC, [postquantumindex.org](https://postquantumindex.org/),
CC BY 4.0) measures one product at a time, 57 of them on 30 December 2026. Its results of that day, commit `34b51b1` of
[pq-doctor](https://github.com/fakiolinho/pq-doctor), say of these ten releases, of RHEL 9's policy module and of the thirteen
runtimes as clients what this record says; for RHEL it has its rebuild Rocky Linux. Of the servers it has twenty-one, on the
same group each; its report of 26 December, that PostgreSQL 19 and Kafka 4.4 are classical as they come, was there first. `shippedPairs.test.ts` holds the two together.

### IETF — one certificate for two kinds of client (`src/lib/pki/alternateCerts.ts`)

| Document | Title | Relevance |
|---|---|---|
| draft-davidben-lamps-turducken-certs-03 | Fitting Other Witnesses in Legacy Certificates (individual draft, 2026-12-09; call for adoption open since 14 December 2026) | An outer certificate from one CA carries what differs in the certificate another CA issued for the same key, as an entry of its embedded SCT list (sections 4.2 and 4.2.1); a client that knows the draft rebuilds that one (sections 5 to 5.2), and other clients skip it (section 6.2 calls that "believed to be the behavior of all existing parsers"). Built with an ECDSA and an ML-DSA CA, without a page section; checked against the draft's test vectors and five verifiers (checklist rows 4.4h.122 and 4.4h.123). Read 2026-12-25. |
| **RFC 6962** | Certificate Transparency (Experimental, 2013-06; obsoleted by RFC 9162) | Section 3.3's embedded SCT list, the extension the entry travels in. Nothing here asks or reads a CT log. |

### NIST

| Publication | Title | Status |
|---|---|---|
| FIPS 203 | ML-KEM | Final, 2024-08-13. Planning note of 2025-11-17: an issue will be corrected in a future update; see the "Errata (potential updates)" spreadsheet on the [FIPS 203 page](https://csrc.nist.gov/pubs/fips/203/final). |
| FIPS 204 | ML-DSA | Final, 2024-08-13. Planning note of 2026-07-31: several minor issues will be corrected in a future update; see the "Errata (potential updates)" spreadsheet on the [FIPS 204 page](https://csrc.nist.gov/pubs/fips/204/final). |
| FIPS 205 | SLH-DSA | Final, 2024-08-13 |
| FIPS 206 | FN-DSA (Falcon) | **No public draft as of 2026-12-27** (`/pubs/fips/206/ipd` and `/pubs/fips/206/final` -> 404; the FIPS index stops at 205; NIST's standardization page, updated 2026-12-14, says "in development"; the Federal Register has no document that names FN-DSA). Do not plan around it. |
| **SP 800-227** | Recommendations for Key-Encapsulation Mechanisms | **Final, Sept 2025.** §4.6.1 acknowledges that a multi-algorithm scheme may include a secret established via QKD, and requires ("shall") an approved key combiner of the kinds §4.6.2 describes, from SP 800-56C or SP 800-133. See the appendix of [`vici-ppk.md`](vici-ppk.md) for how far this project meets that. [doi:10.6028/NIST.SP.800-227](https://doi.org/10.6028/NIST.SP.800-227) |
| SP 800-56C Rev. 2 | Key-Derivation Methods in Key-Establishment Schemes | Defines the hybrid shared secret $`Z' = Z \parallel T`$. **Revision announced 2026-01-06** ([planning note](https://csrc.nist.gov/pubs/sp/800/56/c/r2/final)), with the stated goals of letting $`Z`$ incorporate a shared secret from an approved KEM and allowing more flexible formatting of hybrid shared secrets -- both bear on the combiner analysis in `vici-ppk.md`. No draft yet: `/pubs/sp/800/56/c/r3/ipd` returned 404 on 2026-12-27. |
| SP 800-133 Rev. 2 | Recommendation for Cryptographic Key Generation | The other source of approved combiners that SP 800-227 §4.6.2 draws on (key combining in §6.3). **Rev. 3 initial public draft, 2026-04-17** ([page](https://csrc.nist.gov/pubs/sp/800/133/r3/ipd); comments closed 2026-06-16): renumbers key combining to §5.3 and asks for comments on hybrid implementations. Rev. 2 remains current. |
| SP 800-131A Rev. 3 | Transitioning the Use of Cryptographic Algorithms | **Initial public draft, 2024-10-21; still not final.** `/r3/final` returns 404, so **Rev. 2 (2019-03-21) remains the effective version**. |
| SP 800-208 | Stateful Hash-Based Signatures | LMS/XMSS |
| SP 800-230 | Additional SLH-DSA Parameter Sets for Limited Signature Use Cases | **Initial public draft, 2026-04-13** ([page](https://csrc.nist.gov/pubs/sp/800/230/ipd); comments closed 2026-06-12). New SLH-DSA parameter sets for use cases that need only a limited number of signatures; not in FIPS 205 and not among the sets the WebUI's agility matrix covers. |
| CSWP 39 | Considerations for Achieving Crypto Agility: Strategies and Practices | **Final, 2025-12-19, with the updates of 2026-06-29** (CSWP 39upd1, [page](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final)); the edition without the updates was withdrawn on 2026-06-29. NIST's own crypto-agility paper; this project's agility framing otherwise rests on RFC 7696. |
| IR 8547 | Transition to Post-Quantum Cryptography Standards | **Final, October 2026** ([page](https://csrc.nist.gov/pubs/ir/8547/final); document history: draft 2024-11-12, final 2026-10-27; read 2026-11-10). NIST will deprecate the quantum-vulnerable signature and key-establishment schemes after 2030 and disallow them under NIST standards and guidelines after 2035 (its Tables 2 and 4), and will revise SP 800-131A for the transition; SP 800-131A Rev. 3 is still an initial public draft. The report says this window does not alter the earlier dates EO 14412 and OMB M-26-15 set for federal HVAs and high-impact systems: PQC key establishment by 2030-12-31 and PQC signatures by 2031-12-31 ([`threat-model.md` §5](threat-model.md)). Until 2026-10-27 the 2030 / 2035 dates were a draft's, though often quoted as settled. NIST's statement of 2026-12-03 ([page](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security), read 2026-12-06) says NIST "will soon release a revised and more aggressive deprecation timeline"; it names no report or date, so the dates here are IR 8547's as published until a revision appears. |
| IR 8545 | Status Report on the Fourth Round | HQC selected 2025-03-11 as backup KEM. No draft FIPS for it yet: `/pubs/fips/207/ipd` returned 404 on 2026-12-27. |
| IR 8610 | Status report advancing nine candidates to the third round of the additional digital signature process | **Published 2026-05-14** ([page](https://csrc.nist.gov/pubs/ir/8610/final)). The pinned liboqs 0.17.0 includes several additional-signature candidates (CROSS, FAEST, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign, UOV); none is standardised, and which of them advanced is recorded in the report itself. |

### Cryptographic combiners

| Work | Identifier |
|---|---|
| F. Giacon, F. Heuer, B. Poettering, *KEM Combiners*, PKC 2018 | [ePrint 2018/024](https://eprint.iacr.org/2018/024) |
| N. Bindel, J. Brendel, M. Fischlin, B. Goncalves, D. Stebila, *Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange*, PQCrypto 2019 | [ePrint 2018/903](https://eprint.iacr.org/2018/903) |
| M. Barbosa *et al.*, *X-Wing: The Hybrid KEM You've Been Looking For* | [IACR CiC 1(1) (2024)](https://cic.iacr.org/) · [draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem) (despite the name, in the Independent Submission stream, not a CFRG document; -11 posted 2026-09-23) |

---

## 3. Software

Licences for everything vendored under `submodules/` are recorded in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). Key upstreams:

| Project | Role | Licence |
|---|---|---|
| [arnika](https://github.com/arnika-project/arnika) | QKD/PQC key management, including the PQC-HPKE key agreement of its PR #51, merged on 2026-11-20, and the fixed PRIMARY and BACKUP roles of its PR #60, merged on 2026-12-01 (the pin, `6210bd8`, is its release tag v2.0.0, which carries both); the key-writer port this project extends | Apache-2.0 |
| [strongSwan](https://github.com/strongswan/strongswan) | IKEv2 daemon (pinned 6.2.0) | GPL-2.0 + OpenSSL exception |
| [govici](https://github.com/strongswan/govici) | Official VICI client (pinned v0.8.2) | MIT |
| [Rosenpass](https://github.com/rosenpass/rosenpass) | Post-quantum key exchange for WireGuard; keys the `wg1` data tunnel here | MIT / Apache-2.0 |
| [liboqs](https://github.com/open-quantum-safe/liboqs) | PQC reference implementations | MIT |
| [TNO-Quantum `qkd_key_rate`](https://github.com/TNO-Quantum/communication.qkd_key_rate) | Independent key-rate cross-check | Apache-2.0 |
| [NSS](https://hg.mozilla.org/projects/nss) | Mozilla's TLS and certificate code, [3.135](https://firefox-source-docs.mozilla.org/security/nss/releases/nss_3_135.html) with NSPR 4.41, built only in CI (job `nss`): its selfserv is a TLS 1.3 server for `/tls`'s code over RFC 10024's hybrids with ML-DSA (checklist row 4.4g.18), and its classic verifier, libpkix and mozilla::pkix, which reads ML-DSA from 3.134 on, read `/ca`'s ML-DSA hierarchies (row 4.4h.67) | MPL-2.0 |
| [wolfSSL](https://github.com/wolfSSL/wolfssl) | wolfSSL Inc.'s TLS and cryptography library, 5.9.6, built from its release archive only in CI (job `wolfssl`): its TLS 1.3 server, with an ML-DSA-87 end entity `/pki` made, and its TLS 1.3 client both complete handshakes with `/tls`'s code over RFC 10024's hybrids (checklist rows 4.4g.30 and 4.4g.31), its PKCS #7 and `/pki`'s CMS verify each other's SignedData with ML-DSA alone (row 4.4f.27), and `/ca`'s checks read the CRLs it signs with the issuing CA's ML-DSA-65 key (row 4.4h.93); its ML-KEM and ML-DSA are wolfCrypt's own | GPL-3.0-or-later (or a commercial licence); CI only |
| [wolfPKCS11](https://github.com/wolfSSL/wolfPKCS11) | wolfSSL Inc.'s PKCS#11 3.2 module on wolfCrypt, 2.2.0, built from its release archive with wolfSSL 5.9.6 only in CI (job `wolfssl`): the third software token `/ca`'s model of an issuing CA's key is held to (checklist row 4.4h.94); it takes no CKA_ALLOWED_MECHANISMS, and its other differences from PKCS#11 3.2's text are pinned | GPL-3.0-or-later (or a commercial licence); CI only |
| [OpenJDK](https://github.com/openjdk/jdk27u) | The JDK, 27.0.1 with its first emergency patch, as Eclipse Temurin builds it, run only in CI (jobs `jdk` and `conscrypt`) in the official `eclipse-temurin` image pinned by digest: SunJSSE, with RFC 10024's hybrids (JEP 527) and an ECDSA P-256 certificate (it has no ML-DSA in TLS), completes TLS 1.3 handshakes with `/tls`'s code, checked through the records and an exporter since it writes no key log (checklist row 4.4g.32); its CertPathValidator, with ML-DSA (JEP 497), reads `/ca`'s ML-DSA hierarchies, and keytool makes one `/ca`'s checks read (row 4.4h.97) | GPL-2.0 with the Classpath Exception; CI only |
| [Conscrypt](https://github.com/google/conscrypt) | Google's Java security provider over BoringSSL, 2.10.0, the jar Maven Central publishes, pinned by its SHA-256 and run only in CI (job `conscrypt`) on the JDK above: its KeyFactory, KeyPairGenerator, Signature and CertificateFactory and `/pki` check each other's ML-DSA and composite keys, signatures and certificates both ways, for the three ML-DSA sets and the fifteen of RFC 10073's composites it has (checklist row 4.4f.29), and the page's TLS code completes TLS 1.3 handshakes over X25519MLKEM768 with its SSLEngine and its SSLServerSocket under /pki's ML-DSA end entities, checked through the records and an exporter since it writes no key log (row 4.4g.39) | Apache-2.0; CI only |
| [pyHanko](https://github.com/MatthiasValvekens/pyHanko) | A Python library that signs and validates PDFs, 0.38.2, installed from PyPI with what it requires, each pinned with its hashes, only in CI (job `pyhanko`): it signs a PDF with ML-DSA-65 as `/ca`'s end entity, the page reads the SignedData out of the PDF and checks it, and it embeds and validates the SignedData the page makes over a PDF's byte range; a changed byte, the wrong certificate and another root are refused by both (rows 4.4f.31 and 4.4f.32) | MIT; CI only |
| [OpenSSH](https://www.openssh.com/) | OpenSSH 10.7p2, built from its release tarball only in CI (job `ssh-mldsa`): its `ssh` and `sshd` meet x/crypto's, wolfSSH's and russh's on 127.0.0.1 with the ML-DSA host key algorithms, and the page's composite verifier checks its host key signatures (row 4.4m.1) | BSD |
| [Go x/crypto/ssh](https://github.com/golang/crypto) | golang.org/x/crypto v0.62.0's SSH, with Go 1.27's crypto/mldsa, as this repository's own peer, only in CI (job `ssh-mldsa`): client and server of the job's handshakes, and the checker of the page's signatures (row 4.4m.1) | BSD-3-Clause |
| [wolfSSH](https://github.com/wolfSSL/wolfssh) | wolfSSL Inc.'s SSH library, 1.6.0, built from its release archive on a wolfSSL 5.9.6 of its own only in CI (job `ssh-mldsa`), and once more with its ML-DSA-44 and Ed25519 composite's name changed to `ssh-mldsa44-ed25519` as an experiment (row 4.4m.1) | GPL-3.0 (or a commercial licence) |
| [russh](https://github.com/warp-tech/russh) and [ssh-key](https://github.com/RustCrypto/SSH) | russh 0.67.1, an SSH library in Rust, with RustCrypto's ssh-key 0.7.0, whose ML-DSA composites are RustCrypto's ml-dsa, ed25519-dalek and p384, from crates.io as this repository's own peer, only in CI (job `ssh-mldsa`): client and server of the job's handshakes, the only implementation of the four with `ssh-mldsa87-p384`, and a checker of the page's composite signatures (rows 4.4m.1 and 4.4m.2) | Apache-2.0 (russh); Apache-2.0 OR MIT (ssh-key) |
| [SPIRE](https://github.com/spiffe/spire) | The SPIFFE runtime, 1.16.1, from its release archive, its SHA-256 pinned, only in CI (job `spire`): its server and agent, with ML-DSA-44, -65 and -87 keys for its CA, its JWT key and its X509-SVIDs (new in 1.16.1), issue a workload's X509-SVID, whose path `/ca`'s path checks take, and a JWT-SVID, which the page's JOSE code verifies with the bundle's AKP JWK (RFC 9964) (checklist row 4.4h.114); its ML-DSA is Go 1.27's crypto/mldsa | Apache-2.0; CI only |

Rosenpass was funded by NLnet **NGI Assure** (grant agreement No. 957073); that
grant period **ended in 2024**. arnika v1.x is a result of the EU **EUROQCI /
QCI-CAT** project (DIGITAL-2021-QCI-01, No. 101091642), co-funded by Austria's
National Foundation for Research, Technology and Development. QCI-CAT started
on 2023-01-01, and the end date on its deliverable covers moved in stages --
2025-06-30 on D6.1, 2025-12-31 on D8.3, 2026-03-31 on D4.2 v1.1 and D8.2 v1.3 --
so the project has ended. The initial prototype and earlier versions were
developed at CANCOM Converged Services GmbH; since **Q2 2026** the people behind
arnika have maintained it at **XBC Digital GmbH**, and the pin is that later
work rather than the QCI-CAT v1.x line: `6210bd8`, arnika's release tag
v2.0.0 (2026-12-07), which carries PR #60, merged on 2026-12-01. The Credits
section of `submodules/arnika/README.md` records both.

### Run in CI only, from a pinned image

Checked 2026-12-04.

| Project | Role | Licence |
|---|---|---|
| [OpenBao](https://github.com/openbao/openbao) | Its PKI and Transit secrets engines, whose ML-DSA came in its 2.7.0 (its [changelog at v2.7.4](https://github.com/openbao/openbao/blob/v2.7.4/CHANGELOG.md): openbao/openbao#3903 and openbao/openbao#3909; the [PKI](https://github.com/openbao/openbao/blob/v2.7.4/website/content/docs/api/secret/pki.mdx) and [Transit](https://github.com/openbao/openbao/blob/v2.7.4/website/content/docs/api/secret/transit.mdx) API pages at the same tag), checked against `/ca`'s ML-DSA by the CI job `openbao` (checklist rows 4.4h.65 and 4.4h.66), in its own image of 2.7.4 pinned by digest, as [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) records | MPL-2.0 |

### arnika v1.x's design document, and what it settles

[**QCI-CAT D6.1**](https://qci-cat.at/wp-content/uploads/2026/03/QCICAT-D6.1-Report-on-HSM-key-wrapping-via-QKD-based-VPN_v1.0-2025-02-27.pdf)
(v1.0, dated 2025-02-17 in its revision history and 2025-02-27 in its file
name; 42 pp) is the deliverable arnika v1.x was built for. Its document owner is
CANCOM / A. Neuhold, and its authors are A. Neuhold and G. Swoboda of CANCOM,
arnika's original developers.

**Their use case is not this one**, and the distinction matters before anything
below is quoted: their subject is key-wrapping between a pair of hardware
security modules, and this repository implements no HSM and no partition
cloning; its only PKCS#11 code is `/ca`'s model of a CA key in a token, for
signing (threat model, section 7). The deliverable is cited here for what it
records about arnika, which this project does use.

The **project web page** for that use case is three paragraphs of summary and
names none of the terms below. The site's news posts mention arnika, WireGuard
and Rosenpass at summary level -- a Grazer Linuxtage 2025 talk and the IDSF
2025 demonstration -- and none of them mentions strongSwan, IPsec, rekeying or
rotation (the site's own search, 2026-12-27). Read the PDF, not the pages.

D6.1 describes **arnika v1.x**, and three things in it bear on this
repository, each with that scope:

1. **Rotation cadence.** D6.1 recommends an interval of *"120 seconds (default
   value)"*, to align with WireGuard, which rekeys *"after 120 seconds or after
   $`2^{60}`$ messages"*. The exponent is a superscript in the PDF, and
   plain-text extraction flattens it to "260"; an earlier version of this entry
   quoted the flattened form. The "default value" is v1.x's: the pinned
   `config/config.go` defaults `INTERVAL` to 10 s (unchanged by #51), and upstream's README
   examples use 120 s. This deployment runs `ARNIKA_INTERVAL=30s`, a deviation
   recorded at the setting itself in `docker-compose.strongswan.yml`; on the
   WireGuard lane it means the key epoch is WireGuard's rekey interval, not the
   rotation interval ([`threat-model.md` §2.1](threat-model.md)).
2. **A failed rule yields a mismatched key, by design.** D6.1 describes v1.x's
   peer synchronisation as a few simple rules -- the peer that receives a
   `key_id` first becomes the passive backup for the interval -- and says that
   any event that breaks one of them produces a different pre-shared key and so
   a non-working tunnel. The pinned code no longer uses that election. From
   upstream commit `acc2387` (2026-03-10) to `0bb8401` the role was drawn
   afresh every interval from an HMAC-SHA256 of the interval number, keyed
   with `ARNIKA_PSK` and XORed with `ARNIKA_ID`, which is why the peers' IDs
   had to differ in parity. Since PR #60, merged on 2026-12-01, the role is
   fixed by configuration (`IsPrimary` in `config/config.go`): the node given
   `SERVER_ADDRESS` is the PRIMARY, the node given `LISTEN_ADDRESS` the
   BACKUP. What survives is the exchange itself: PRIMARY sends the `key_id`
   and BACKUP resolves it, and that handover is where this project's
   intermittent PPK mismatch was investigated ([`vici-ppk.md`](vici-ppk.md),
   "Known limitation"). At the pin (`6210bd8`, v2.0.0, as at `f4cf9ba` and
   `0bb8401` before it) the BACKUP installs its key before it acknowledges the
   `key_id`, and the PRIMARY installs only after the acknowledgement; from
   `0bb8401` on the interval number comes from the system clock rather than
   from a count each process keeps from its own start. D6.1's statement is
   v1.x design intent, not evidence about the current code path.
3. **IPsec was evaluated and not chosen, partly over patents.** D6.1 says the
   use case *"favored WireGuard over IPSEC"* for its simplicity, efficiency and
   modern design, and records that several methods for post-quantum IPsec have
   been patented, naming US7602919B2 and CN101142779A. Two consequences,
   opposite in sign: the IPsec/VICI lane here is **not** duplicated work
   relative to QCI-CAT, and a patent landscape flagged by a partner in that
   consortium is a risk item any QKD-over-IPsec plan should read before relying
   on it. Google Patents lists US7602919B2 as active with an anticipated expiry
   of 2027-06-20 (read 2026-12-27); this is not legal advice.

**Licence position.** D6.1 says arnika was published on GitHub *"under
open-source license Apache 2.0"*, while its own copyright statement makes the
document the property of the QCI-CAT Consortium and grants no right or licence
in it. **The code is Apache-2.0 and unencumbered; the deliverable is not.** So
it is cited and linked, facts are drawn from it, and quotations from it are
kept to a few words each; its figures and longer passages are paraphrased or
left out. That matches the position [`threat-model.md`](threat-model.md)
section 7 takes for qci-cat.at itself: the site's legal notice leads to AIT's
imprint, whose terms have not been reviewed here, so nothing relies on a
licence from either.

**A related deliverable.**
[QCI-CAT D8.3, *PQC-hardened Key Management Systems for QKD*](https://qci-cat.at/wp-content/uploads/2026/03/QCI-CAT-D8.3-PQC-Hardened-KMS-V1.1-2025-05-21.pdf)
(AIT, v1.1, 2025-05-31) extends AIT's KMS with post-quantum key exchange,
including on the ETSI 014 interface between a security application and its KMS.
It is the reference design for a post-quantum transport on that link, which
this repository runs as plain HTTP between arnika and the KMEs.

---

## 4. Positions worth reading against this work

QKD is not universally endorsed, and this project should not be read as
claiming otherwise:

- **NSA**, [Quantum Key Distribution (QKD) and Quantum Cryptography (QC)](https://www.nsa.gov/Cybersecurity/Quantum-Key-Distribution-QKD-and-Quantum-Cryptography-QC/) — does not support QKD for national-security systems, and recommends post-quantum cryptography instead.
- **UK NCSC**, [Quantum networking technologies](https://www.ncsc.gov.uk/paper/quantum-networking-technologies) (2025-08-05) — "The NCSC will not support the use of QKD for government or military applications. PQC is the best mitigation to the threat to cryptography from quantum computers." For other sectors, QKD "should not be solely relied upon", and QKD "should not constitute evidence towards assessments of security of data-in-transit under the NCSC's Cyber Assessment Framework". This calls itself "an updated analysis" of the 2020 white paper [Quantum security technologies](https://www.ncsc.gov.uk/paper/quantum-security-technologies), which **remains published**; the legacy `/whitepaper/` alias has redirected here since around August 2025. The change between them is the verb, not the scope: 2020 already read "does not endorse the use of QKD for **any government or military applications**". Quoting the 2020 line without that scope invents a broadening that did not happen.
- **NSM (Norway)**, [*Posisjonsnotat om kvantenøkkeldistribusjon*](https://nsm.no/regelverk-og-hjelp/rapporter/posisjonsnotat-om-kvantenokkeldistribusjon), document U-26-35 (2026-06, in Norwegian; read 2026-12-27) — in this project's translation, "owing to several technical and fundamental limitations, NSM advises against the use of quantum key distribution": it needs authentication from elsewhere and special hardware, its standards are unfinished, its reach is about a hundred kilometres in commercial systems, and trusted nodes in between lower its security value. The note calls quantum communication an interesting field of research.
- **ANSSI / BSI / NLNCSA / Swedish Armed Forces**, [Position Paper on Quantum Key Distribution](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Quantum_Positionspapier.pdf) (2024-01-26) — QKD "can however currently only be used in practice in some niche use cases" and is "not yet sufficiently mature from a security perspective"; migration to PQC is "the clear priority". The fourth signatory is the **Swedish** authority, not the UK NCSC, which this list previously named by mistake. The Czech NÚKIB issued a Letter of Support (2024-09-19) but is not a signatory.
- **ANSSI**, [*Transition post-quantique d'IPsec*](https://messervices.cyber.gouv.fr/documents-guides/transition_post_quantique_ipsec.pdf), technical sheet ANSSI-FT-117, version 1.0 (2026-02-02; in French; Licence Ouverte v2.0, reuse with attribution) — one of two ANSSI documents surveyed that address this project's delivery mechanism, an IKEv2 PPK, by RFC number (the other is the next entry). It accepts a pre-shared key for post-quantum confidentiality as possibly "a temporary measure" in the transition, provided its classical and post-quantum confidentiality and integrity are assured, and prefers hybridisation; it states RFC 8784's limitation and cites RFC 9867; and it warns that a compromised pre-shared key exposes every session that used it to store-now-decrypt-later. It does not mention QKD. Read again 2026-12-28, still version 1.0; how it sits beside the other instruments is in [`threat-model.md` §5](threat-model.md).
- **ANSSI**, [*Guide d'implémentation d'IPsec intégrant la cryptographie post-quantique pour la protection de données Diffusion Restreinte*](https://messervices.cyber.gouv.fr/guides/implementation-ipsec-pqc-dr), guide ANSSI-PA-120, version 1.0 (2026-11-17; in French; Licence Ouverte v2.0, reuse with attribution; read 2026-12-06) — for Diffusion Restreinte data: rule 25 forbids a pre-shared key for the confidentiality of IKEv2 exchanges (RFC 8784, RFC 9867), and its strongSwan annex says not to configure `secrets.ppk`. This lane requires a PPK, so it is not a DR configuration in ANSSI's sense; [`threat-model.md`](threat-model.md) sets it beside the guide's rules 20 to 35.
- **US Department of War**, [Post Quantum Cryptography Strategy](https://dowcio.war.gov/Portals/0/Documents/Library/DoW-PQC-Strategy.pdf) (signed 2026-04-01) — the most direct objection to what this project builds, and therefore the one most worth stating here. Under "Do Not Introduce New Security Risks" it names, verbatim, "quantum key distribution (QKD) and quantum networking, **solutions combining QKD with other cryptographic key establishment**, or non-local quantum randomness generation" as technologies that "will not be used as a means for achieving security for confidentiality, data or entity authentication, key distribution, or non-local randomness generation". The companion CIO memo [Preparing for Migration to Post Quantum Cryptography](https://dowcio.war.gov/Portals/0/Documents/Library/PreparingForMigrationPQC.pdf) (2025-11-18) says Components "will not test, evaluate, pilot, use, or procure" them (item 2.a, *"Quantum Confidentiality or Keying Technologies"*), and goes further, into the mechanism this project uses to deliver the key. Item 3.a phases out *"Use of cryptographic pre-shared keys (PSK) for providing quantum resistance in solutions where the PSK is not provisioned through NSA KMI for Type 1 devices"*, to be replaced by NIST-approved (for NSS, CNSA 2.0-listed) asymmetric PQC key establishment *"no later than December 31, 2030, unless otherwise directed or provided exception by the point of contact above"*, and adds that Components *"will not test, pilot, use, or procure commercial PSK-based solutions for quantum resistance effective immediately."* Item 3.b does the same for *"Symmetric key establishment protocols, symmetric key agreement protocols, and symmetric key distribution protocols"*, by 2030-12-31 or 2031-12-31 for solutions registered with NSA CSfC, with the same waiver wording and an exemption for use cases in place before 2010.

  Qualifications, so this is neither overstated nor waved away. The two items are **scoped differently**. Item 2 bars testing, evaluating, piloting, using or procuring the technologies it lists "for the purposes of providing confidentiality, authenticity, or integrity in DoW networks and communications". Item 3 carries no such phrase: it binds DoW Components directly (*"will phase out and replace all of the following types of cryptographic solutions"*), and its only qualifier of purpose is quantum resistance, in 3.a and in both no-procurement sentences. Items 2.a, 3.a and 3.b each name a **waiver path** ("provided exception by the point of contact above"); the two no-procurement sentences, effective immediately, carry none of their own. It is a procurement and accreditation rule for one national-security enterprise, not a claim that the construction is cryptographically unsound. The memo names no protocol, so reading item 3.a as covering an RFC 8784 / RFC 9867 PPK used for quantum resistance is this project's inference -- a direct one, set out in [`threat-model.md` §5](threat-model.md). By that reading both the QKD half and the PPK delivery are disallowed by default in that setting, and no amount of favourable NIST language changes that.

- **EU NIS Cooperation Group**, [*EU Roadmap on PQC -- Frequently Asked Questions*](https://ec.europa.eu/newsroom/dae/redirection/document/132120) (2026-04-15) — where the roadmap itself is silent on QKD (below), its FAQ is explicit: *"QKD is currently not considered a viable quantum-safe alternative"* (section 5.6), and *"The EU Roadmap on PQC does not consider hybrids mechanisms using quantum key distribution (QKD) or using more than one PQC mechanism"* (section 3.1). Under that definition neither arnika's QKD ‖ PQC combination nor Rosenpass's McEliece + Kyber pairing is a "hybrid"; the MLKEM1024-P384 KEM inside arnika's PQC half, which pairs a post-quantum with a traditional algorithm, is one. The FAQ also asks Member States for initial national roadmaps by the end of 2026.
- **Japan**, inter-ministerial liaison council on PQC use in government agencies, [interim summary](https://www.cas.go.jp/jp/seisaku/pqc/pdf/report_202511.pdf) (2025-11, in Japanese) — besides Singapore's handbook ([`threat-model.md` §5](threat-model.md)), the one national instrument surveyed that treats QKD as an option. In this project's translation, it says that "depending on the usage environment" one could consider combined use of PQC with current cryptography, or "introducing quantum key distribution (QKD)"; the original says such options "could be considered", which is weaker than an endorsement, and it does not describe the composite built here. It targets migration of government systems by 2035, with a roadmap to follow in fiscal 2026. On 2026-12-25 the Prime Minister asked, in a [statement](https://www.kantei.go.jp/jp/105/actions/202612/25security.html) at the Cybersecurity Strategy Headquarters, for that roadmap within the fiscal year (by 2027-03-31) and for high-priority systems to be migrated by 2031; no roadmap had been published on 2026-12-27. Japan's cipher list for government procurement, [CRYPTREC LS-0001-2026](https://www.cryptrec.go.jp/list/cryptrec-ls-0001-2026.pdf) (2026-12-25, in Japanese), has ML-KEM-768 and ML-KEM-1024 as its only post-quantum key-establishment entries, no Classic McEliece and no ML-KEM-512, and for the first time post-quantum signatures: ML-DSA-44, -65 and -87, with -65 or -87 recommended wherever possible, and SLH-DSA's 192 and 256 sets. `/ca` shows its Table 2, which CI compares with the PDF (checklist row 4.4h.125).
- **BSI**, [TR-02102-1 v2026-01](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf) (2026-01-23) — Germany's operative crypto guideline now states plainly that "**the BSI does not recommend QKD protocols at this time**". This is a harder line than the 2022 BSI brochure, which recommended QKD "only as an add-on in hybrid mode"; that brochure has not been revised since and should not be cited as the current position.

Worth recording because it is easy to miss: in the European and G7 policy
documents QKD is mostly written out rather than argued down. It appears **zero
times** in the EU NIS Cooperation Group's [Coordinated Implementation Roadmap for the
Transition to Post-Quantum Cryptography](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)
(2025-06), zero times in the [G7 Cybersecurity Working Group statement](https://www.cyber.gc.ca/en/news-events/g7-cybersecurity-working-group-statement-preparing-post-quantum-cryptography-migration)
(2026-06) and in the G7 group's follow-up
[*Preparing for the Post-Quantum Era: A Call to Action*](https://www.cyber.gc.ca/en/news-events/g7-cybersecurity-working-group-call-action-preparing-post-quantum-era)
(2026-09-03), and zero times in the ECCG *Agreed Cryptographic Mechanisms* v2.0
(2025-04), its v3.0 draft (2026-04) and v3.0 itself (December 2026), the
approved-mechanism list for EU-certified products. The one place it is argued is the NIS Cooperation
Group's FAQ, above, and there the verdict is "not viable". Those documents set
the deadlines the field is now working to: initial national roadmaps by
**end-2026**, high-risk use cases off quantum-vulnerable public key by
**end-2030**, medium-risk by **end-2035**.

The counter-argument this project embodies is narrower than "QKD is good", and
worth stating plainly: QKD material is used here **in addition to**
post-quantum cryptography, never instead of it. Nothing above contradicts that
composition -- the agencies' objection is to QKD as a *replacement* for PQC,
which is not what is built here. Note also that Germany is simultaneously
building QKD assurance: BSI certified the ETSI Common Criteria Protection
Profile for prepare-and-measure QKD in January 2024. The European position is
"not yet, and not instead", not "never".

NIST SP 800-227 accommodates that composition, on a condition. Its only
mention of QKD is in §4.6.1, which acknowledges that a multi-algorithm scheme
may include a secret established via QKD and requires ("shall") that the
secrets then be combined with an approved key combiner of the kinds §4.6.2
describes. SP 800-227 does not *permit* the construction so much as set a bar
for it -- one this project does not currently clear in full. The sentence, the
section numbering and the analysis are in the appendix of
[`vici-ppk.md`](vici-ppk.md).
