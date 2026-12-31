# The figures of the WebUI and what they are drawn after

Every drawing on the pages is listed here, with the published figure it follows or, where none was found, what it is drawn
from instead. `src/lib/figures/everyFigureIsListed.test.ts` (in `services/webui-frontend`) fails when a drawing, a
published figure or a test is missing from this list.

**How a figure is held to its source.** The parts of the published figure, the links between them, the arrowheads and
the marks are typed in by eye, with the place of each part (`src/lib/figures/sourceFigures.ts`). A test then asks for
the same parts, no more and no fewer, the same links between the same parts with the same arrowheads, and for the parts
to stand in the same order from left to right and from top to bottom in more than 98 of 100 pairs. That says that the
drawing shows what the source shows. It does not say that they look alike: colours, icons and proportions are this
project's, and the pages use no image of a published figure.

Where a paper has appeared in a journal and that version is free to read, the figure follows it, and not the preprint: a figure
can change between the two, as both of Jain *et al.* did. The other figures name the preprint's
version they were read from.

The curves and histograms drawn with Plotly are not listed: they are charts of the page's own numbers. Nor are icons.

## Drawn after a published figure, and compared with it

| Drawing (`src/`) | Where | Published figure | Test (`src/`) |
|---|---|---|---|
| `components/SiteFigure.tsx` | `/`, tab Topology | ETSI GS QKD 014 V1.1.1 (2019-02), Fig. 2 | `lib/figures/figuresAreLikeTheirSources.test.ts` |
| `pages/HIL.tsx` | `/hil` | ETSI GS QKD 014 V1.1.1 (2019-02), Fig. 1 | the same |
| `components/E2eArchSvg.tsx` | `/e2e` | arnika README, Figure 3 (img/QKD-PQC-functions_post-quantum-secure-VPN.png at v2.0.0) | the same |
| `components/UsersOutsidePanel.tsx` | `/e2e`, users outside the QKD network | ITU-T Y Suppl. 79 (11/2023), Fig. 4; ITU-T Y Suppl. 79 (11/2023), Fig. 5; ITU-T Y Suppl. 79 (11/2023), Fig. 6 | the same |
| `components/MultiHopTopologySvg.tsx` | `/paper-flow` | Spooren et al., arXiv:2604.05599, Fig. 3 | the same |
| `components/Bb84FlowPanel.tsx` | `/bb84`, from clicks to key | Fung, Ma and Chau, arXiv:0910.0312, Fig. 1 | the same |
| `components/QkdRoundSvg.tsx` | `/bb84` and `/qkd-protocols` | BB84: Xu et al., arXiv:1903.09051, Fig. 5a. BBM92: Ma, Fung and Lo, arXiv:quant-ph/0703122, Fig. 1. MDI-QKD: Lo, Curty and Qi, arXiv:1109.1473, Fig. 1 | the same |
| `components/Gg02RoundSvg.tsx` | `/qkd-protocols`, continuous variables | Laudenbach et al., arXiv:1703.09278, Fig. 5.1(a); Laudenbach et al., arXiv:1703.09278, Fig. 5.1(b) | the same |
| `components/CvQkdOpticsSvg.tsx` | `/cv-qkd`, tab A | the two figures of the row above, with the run's parameters | the same |
| `components/TwoWayOpticsSvg.tsx` | `/cv-qkd`, tab C | Sun et al., Symmetry 18, 382 (2026), Figure 1 | the same |
| `components/CvExperimentSvg.tsx` | `/cv-qkd`, tab D | Jain et al., Nat. Commun. 13, 4740 (2022), Fig. 2 | the same |
| `components/CvFlowPanel.tsx` | `/cv-qkd`, tab D, from symbols to a key | Jain et al., Nat. Commun. 13, 4740 (2022), Fig. 1 | the same |
| `components/TwinFieldPanel.tsx` | `/qkd-protocols`, twin-field QKD | arXiv:1902.10209v1, Fig. 1 | the same |
| `components/ManyUsersPanel.tsx` | `/qkd-protocols`, continuous variables, one sender and many users | Hajomer et al., Light: Science & Applications 13, 291 (2024), Fig. 1a, flat instead of in perspective | the same |
| `components/EightUsersReplay.tsx` | the same section, the experiment with eight users | Hajomer et al., Light: Science & Applications 13, 291 (2024), Fig. 4, flat and without its fibre connectors | the same |
| `components/EightUsers3dView.tsx` | the same experiment in three dimensions, on request | the same Fig. 4, which is an isometric drawing: the parts stand on the floor it was drawn from, so the view from its corner is the figure, and the reader can turn it. Without the figure's four fibre connectors and its dots for users 2 to 7 | `lib/three/eightUsersScene.test.ts` |
| `components/FieldExperimentsPanel.tsx` | `/qkd-protocols`, two experiments in the field | arXiv:2612.12793v1, Fig. 1; arXiv:2611.41427v1, Figure 3, without its legend | the same |
| `components/QkdnRelaySection.tsx` | `/protocol-lab`, one key through the layers | ITU-T Y.3800 (10/2019), Figure 3 | the same |
| `components/QkdnLayersFigure.tsx` | `/cv-qkd`, the layers under each tab | ITU-T Y.3800 (10/2019), Figure 3: its four layers in their order and its two managers, with fewer boxes | `components/qkdnLayersFigure.test.ts` |
| `components/TopologyPresetSvg.tsx` | `/protocol-lab` | the figures of the six networks' papers, named in the test: the nodes, the links and their places, MadQCI's optical switches and the link that Nicosia's switch leaves dark | `lib/figures/networksStandAsInTheirSources.test.ts` |
| `components/LevelRoutingSvg.tsx`, `components/ManyDemandsSection.tsx` | `/protocol-lab` | the same layouts, the second on the four networks with a rate for each link and a choice of routes, with this project's routes on them | the same |

## Drawn after the messages of a standard, and compared with them

| Drawing (`src/`) | Where | Standard | Test (`src/`) |
|---|---|---|---|
| `components/replay/SequenceSvg.tsx` | `/tls`; `/ca` for ACME, CMP and a PKCS#11 token; `/pgp`; `/dnssec` | TLS: RFC 9846, Figures 1 to 3. ACME: the table of RFC 8555, section 7.1. CMP: the tables of RFC 9810. For the token, `/pgp` and `/dnssec` it plays the page's own steps, which are compared with no figure | `lib/figures/sequencesAreLikeTheirStandards.test.ts` |
| `components/RotationSvg.tsx` | `/`, tab Key rotation | the order of the exchanges in RFC 9242, and the running stack's own log | the same, and `lib/rotation/rotation.test.ts` |
| `components/IkeMessagesPanel.tsx` | `/`, tab Key rotation | the payloads of RFC 7296, RFC 9242, RFC 9370 and RFC 8784, and strongSwan's log | `lib/rotation/ikeMessages.test.ts` |
| `components/VpnPacketPanel.tsx` | `/vpn` | the packet formats of RFC 4303, RFC 4106 and RFC 3948 and of the WireGuard paper; sizes from a running stack | `lib/vpn/packets.test.ts` |
| `components/DnssecChainFigure.tsx` | `/dnssec` | the definition of an authentication chain in RFC 4033, section 2, in words: no RFC draws one | `lib/dnssec/chain.test.ts` |

## This project's own drawings

They show the state of a run, or they are charts of the page's numbers. Where the numbers
can be compared with published ones, [`keyrate.md`](keyrate.md) does it.

| Drawing (`src/`) | Where | What it shows |
|---|---|---|
| `components/Bb84RunSvg.tsx` | `/bb84` | the stages of the simulation, lit as they run; the flow chart after Fung, Ma and Chau is beside it |
| `components/CvQkdRunSvg.tsx` | `/cv-qkd`, tabs A and B | the stages of the simulation, lit as they run |
| `components/CvQkdTwoLinkSvg.tsx` | `/cv-qkd`, tab B | two one-way links in opposite directions. A search on 2026-12-29 found no published figure of this arrangement |
| `components/CvQkdTwoWaySvg.tsx`, `components/TwoWay3dView.tsx`, `components/Scene3dView.tsx` | `/cv-qkd`, tab C | the stages of the two-way protocol, flat and in three dimensions (the last file draws any such scene); the optical layout after Sun et al. is beside them |
| `components/FibreLayerSvg.tsx` | `/cv-qkd` | the fibre, the channels in it by direction and the Raman noise they make, below the layers of ITU-T Y.3800 as its Appendix II puts the fibre; the layouts of ETSI GS QKD 012 are named in words |
| `components/TrustFreshnessPanel.tsx` | `/ca` | how long relying parties take to learn of a change |
| `components/replay/ChainSvg.tsx` | `/pki` | a certificate chain and its checks |
| `components/replay/FlowSvg.tsx` | `/ca` | how a hierarchy is made and checked |
| `components/FailureCascadeTimeline.tsx` | `/paper-flow` | the times after which each layer stops, from the text of arXiv:2604.05599 on its fail-safe mechanism |
| `components/PhaseSequenceSvg.tsx` | `/paper-flow` | the phases on a time axis, with the budgets of arXiv:2604.05599, Table 1 |
| `components/CambridgeDaySection.tsx` | `/protocol-lab`, the measured day | the shared key store of the Cambridge network and the way of each refill, measured and replayed; the measured half is the data behind Dynes et al., Fig. 3(b) |
| `components/KeyStoreSection.tsx` | `/protocol-lab`, the key store | the measured key rate of two links over three weeks, a demand, and when the store is emptiest |
| `components/RunStatusStrip.tsx` | `/protocol-lab` | the history of the run |
| `components/SettingsPairsPanel.tsx` | `/vpn`, what two gateways agree on | the proposals of two gateways and the comparisons that strongSwan makes between them, up to the outcome measured for the pair, which CI measures again (`lib/vpn/settingsPairs.test.ts`) |
| `components/TunnelEndPanel.tsx` | `/vpn`, when a tunnel cannot be renewed | two gateways, and the way their packets took at each step: counts measured on two nodes of the lane's image, which CI measures again (`lib/vpn/tunnelEnd.test.ts`) |
| `components/RateAgainstLength.tsx`, `components/RateAgainstLoss.tsx` | `/physics`, `/protocol-lab` | charts of key rates; the second has published measurements beside the source's own model |
| `pages/Overview.tsx` | `/`, tab Status | which key protects which tunnel in the two lanes; the layering of arXiv:2604.05599 with what this project adds |
| `pages/HybridCosts.tsx` | `/`, tab What it costs | charts of recorded sizes and times, with another group's beside them |
| `components/PublishedSessionsPanel.tsx` | `/`, tab What it costs | another group's set-up times of strongSwan, each a dot, on the waits this project counts with |
| `components/PublishedFlights.tsx` | `/tls`, the server's first answer | its size here and as another group measured it, against what TCP and QUIC let a server send first |
| `components/CvHybridChannel.tsx` | `/cv-qkd`, tab D | key rates another group calculated for a link that fades, against the ones calculated here |
| `components/RamanDirections.tsx` | `/cv-qkd`, tab D | another group's counts with classical light in both directions; the data are those of the article's Fig. 9 |
| `pages/KeyFlow.tsx` | `/`, tab Key flow | how many bits of key go where |
