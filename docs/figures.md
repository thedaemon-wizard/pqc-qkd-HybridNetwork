# The figures of the WebUI and what they are drawn after

Every drawing on the pages is listed here, with the published figure it follows or, where none was found, what it is drawn
from instead. `src/lib/figures/everyFigureIsListed.test.ts` (in `services/webui-frontend`) fails when a drawing, a
published figure or a test is missing from this list.

**How a figure is held to its source.** The parts of the published figure, the links between them, the arrowheads and
the marks are typed in by eye, with the place of each part (`src/lib/figures/sourceFigures.ts`). A test then asks for
the same parts, no more and no fewer, the same links between the same parts with the same arrowheads, and for the parts
to stand in the same order from left to right and from top to bottom in more than 98 of 100 pairs. That says that the
drawing shows what the source shows; how near its parts are to their places is in the table further down. Colours, icons
and proportions are this project's, and the pages use no image of a published figure.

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
| `components/PolarisationSphere.tsx` | `/bb84`, the four polarisations on the sphere | Gisin et al., Rev. Mod. Phys. 74, 145 (2002), Fig. 2 (read in arXiv:quant-ph/0101098v2): its sphere, its equator and its six states, each within 6 % of the sphere's width of its place. The figure is not an exact projection, and this one is, so that the reader can turn it. What is drawn on it for Eve is after Figs. 27 and 29. The figure's two loops for circular light have no names there: which is right and which is left is this page's convention | `lib/sim/polarisation.test.ts` |
| `components/QkdRoundSvg.tsx` | `/bb84` and `/qkd-protocols` | BB84: Xu et al., arXiv:1903.09051, Fig. 5a, its encoder and its decoder on one line instead of one above the other. BBM92: Ma, Fung and Lo, arXiv:quant-ph/0703122, Fig. 1. MDI-QKD: Lo, Curty and Qi, arXiv:1109.1473, Fig. 1 | the same |
| `components/Gg02RoundSvg.tsx` | `/qkd-protocols`, continuous variables | Laudenbach et al., arXiv:1703.09278, Fig. 5.1(a); Laudenbach et al., arXiv:1703.09278, Fig. 5.1(b) | the same |
| `components/CvQkdOpticsSvg.tsx` | `/cv-qkd`, tab A | the two figures of the row above, with the run's parameters | the same |
| `components/TwoWayOpticsSvg.tsx` | `/cv-qkd`, tab C | Sun et al., Symmetry 18, 382 (2026), Figure 1 | the same |
| `components/CvExperimentSvg.tsx` | `/cv-qkd`, tab D | Jain et al., Nat. Commun. 13, 4740 (2022), Fig. 2 | the same |
| `components/CvFlowPanel.tsx` | `/cv-qkd`, tab D, from symbols to a key | Jain et al., Nat. Commun. 13, 4740 (2022), Fig. 1 | the same |
| `components/TwinFieldPanel.tsx` | `/qkd-protocols`, twin-field QKD | arXiv:1902.10209v1, Fig. 1 | the same |
| `components/ManyUsersPanel.tsx` | `/qkd-protocols`, continuous variables, one sender and many users, by choice and where the browser has no WebGL 2 | Hajomer et al., Light: Science & Applications 13, 291 (2024), Fig. 1a, flat instead of in perspective | the same |
| `components/ManyUsers3dView.tsx` | the same network in three dimensions, shown first | the same Fig. 1a, an isometric drawing like Fig. 4 below: its parts, lines and floors stand where the figure has them, so the view from its corner is the figure, and the reader can turn it. The figure's formulas on the lines are left out | `lib/three/manyUsersScene.test.ts` |
| `components/EightUsersReplay.tsx` | the same section, the experiment with eight users, by choice and where the browser has no WebGL 2 | Hajomer et al., Light: Science & Applications 13, 291 (2024), Fig. 4, flat and without its fibre connectors | the same |
| `components/EightUsers3dView.tsx` | the same experiment in three dimensions, shown first | the same Fig. 4, which is an isometric drawing, and this view is nearer to it than the flat one (the table below): the parts stand on the floor it was drawn from, so the view from its corner is the figure, and the reader can turn it. Without the figure's four fibre connectors and its dots for users 2 to 7 | `lib/three/eightUsersScene.test.ts` |
| `components/FieldExperimentsPanel.tsx` | `/qkd-protocols`, two experiments in the field | arXiv:2612.12793v1, Fig. 1; arXiv:2611.41427v1, Figure 3, without its legend | the same |
| `components/QkdnRelaySection.tsx` | `/protocol-lab`, one key through the layers | ITU-T Y.3800 (10/2019), Figure 3 | the same |
| `components/QkdnLayersFigure.tsx` | `/cv-qkd`, the layers under each tab | ITU-T Y.3800 (10/2019), Figure 3: its four layers in their order and its two managers, with fewer boxes | `components/qkdnLayersFigure.test.ts` |
| `components/TopologyPresetSvg.tsx` | `/protocol-lab` | the figures of the six networks' papers, named in the test: the nodes, the links and their places, MadQCI's optical switches and the link that Nicosia's switch leaves dark | `lib/figures/networksStandAsInTheirSources.test.ts` |
| `components/LayeredNetwork3dView.tsx` | `/protocol-lab`, the network in three dimensions, on request | Sasaki et al., arXiv:1103.3566, Fig. 2, which draws the Tokyo network's three layers in perspective: its layers, its six key managers and its six systems between the same nodes. The places are those of this page's map, the other networks are drawn in the same way, and the server, the pictures and the devices of nodes that do not use the key are left out | `lib/three/layeredNetworkScene.test.ts` |
| `components/LevelRoutingSvg.tsx`, `components/ManyDemandsSection.tsx` | `/protocol-lab` | the same layouts, the second on the four networks with a rate for each link and a choice of routes, with this project's routes on them | the same |

### How near the parts are to their places

Each drawing is moved, and stretched by one factor for its width and one for its height, until its parts fit their places
in the published figure best. The table gives what is then left, as a share of the longer side that the parts take up in
the figure: the middle value, and the largest with its part. The test that compares the figures holds this table to the drawings, and none
may be 12 % off. A small value says that the drawing has the published arrangement, and a large one where it departs from it: the drawing of BB84 has the
decoder beside the encoder, where the figure has it below, so its decoder is measured by itself.

| Drawing | Middle | Largest, and the part |
|---|---|---|
| /paper-flow with one trusted node | 1.4 % | 2.2 %, Arnika in Trusted Node 1 |
| /e2e | 1.3 % | 2.0 %, KEY-CONTROL in b |
| /cv-qkd, two ways | 0.5 % | 0.7 %, detector B2 in Bob |
| /protocol-lab, the layers | 1.9 % | 2.3 %, KM in C |
| /qkd-protocols, BB84, the decoder | 0.6 % | 0.7 %, SPD0 in Bob |
| /qkd-protocols, BBM92 | 1.1 % | 3.7 %, DB1 in Bob |
| /qkd-protocols, MDI-QKD | 2.9 % | 5.7 %, BS in middle |
| /qkd-protocols, GG02, homodyne | 0.5 % | 1.7 %, Balanced detector in Receiver |
| /qkd-protocols, GG02, heterodyne | 0.5 % | 1.6 %, Post-processing in Receiver |
| /cv-qkd, tab A, homodyne | 0.5 % | 1.7 %, Balanced detector in Receiver |
| /cv-qkd, tab A, heterodyne | 0.5 % | 1.6 %, Post-processing in Receiver |
| /cv-qkd, a published experiment | 0.5 % | 2.0 %, PD in QRNG |
| /cv-qkd, from its symbols to a key | 1.2 % | 2.6 %, State measurement in Bob |
| /bb84, from clicks to key | 2.5 % | 4.4 %, No in main |
| /, tab Topology | 0.0 % | 0.0 %, KME B in Site B |
| /hil, the wiring | 0.8 % | 1.2 %, Key management Entity (KME) in Site B |
| /e2e, a key to both users | 1.0 % | 4.6 %, QKD node in QKD network |
| /e2e, a key to the gateways | 2.8 % | 3.7 %, IKE responder in User A |
| /e2e, a key passed on | 2.1 % | 3.6 %, person in User B |
| /qkd-protocols, entangled photons beside traffic | 0.2 % | 1.3 %, transceiver in Bob |
| /qkd-protocols, BB84 on a campus | 1.3 % | 4.2 %, delay in Alice |
| /qkd-protocols, twin-field | 3.3 % | 5.8 %, laser in Charlie |
| /qkd-protocols, one sender and many users | 4.8 % | 7.9 %, computer in user N |
| /qkd-protocols, the experiment with eight users | 2.4 % | 10.7 %, computer in User 1 |

In the two views in three dimensions, which are not stretched to fit, no part is more than 0.5 % from its place. In the
flat drawings of the same two figures one is 7.9 % off and one 10.7 %.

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
| `components/PolarisationDrift.tsx`, `components/sphereDrawing.tsx` | `/bb84`, the sphere measured in laid fibre | the way of the light over an hour on the sphere of the figure after Gisin *et al.*, and the error of a receiver's setting against its age: both from T. Hühn's two published records, with a random walk (Czegledi *et al.*, eq. 23) fitted to them |
| `components/PolarisationTracking.tsx` | `/bb84`, how often Bob must correct | the key left by the time between two corrections, calculated from the same two records, with the cycle of three published controls marked |
| `components/PolarisationSway.tsx`, `components/sphereDrawing.tsx` | `/bb84`, the line sways | a measured minute of the light on the sphere and as a line, and the spectrum of the whole record by the wind, from the same two records |
| `components/Span3dView.tsx`, `lib/three/spanScene.ts` | `/bb84`, a span that swings | no published figure: a model of this project's reading of the sway. How far the span hangs through belongs to its pace and is to scale with the poles; its length and its swing are drawn to be seen. Where there is no WebGL 2, or by choice, it is drawn flat, seen along the line (`components/PolarisationSway.tsx`) |
| `components/PolarisationSea.tsx`, `components/sphereDrawing.tsx` | `/bb84`, the same setting on five undersea lines | two measured days of a line on the sphere of the figure after Gisin *et al.*, and the error by the age of the setting beside that of the two lines on land, from A. Mecozzi's published record |
| `components/PolarisationLook.tsx` | `/bb84`, by how much light Bob sets his polarisers | the error by how long he looks, calculated from the same two records and the photons that he has |
| `components/CambridgeDaySection.tsx` | `/protocol-lab`, the measured day | the shared key store of the Cambridge network and the way of each refill, measured and replayed; the measured half is the data behind Dynes et al., Fig. 3(b) |
| `components/KeyStoreSection.tsx` | `/protocol-lab`, the key store | the measured key rate of two links over three weeks, a demand, and when the store is emptiest |
| `components/RunStatusStrip.tsx` | `/protocol-lab` | the history of the run |
| `components/SettingsPairsPanel.tsx` | `/vpn`, what two gateways agree on | the proposals of two gateways and the comparisons that strongSwan makes between them, up to the outcome measured for the pair, which CI measures again (`lib/vpn/settingsPairs.test.ts`) |
| `components/ShippedPairsPanel.tsx` | `/tls`, Linux as shipped | the lists of key exchange methods of two Linux systems and how the first shared one is found, up to the outcome measured for the pair, which a job measures again each week, as it does the tables of programs and servers below (`lib/tls/shippedPairs.test.ts`) |
| `components/ShippedMailPanel.tsx` | `/tls`, mail servers as shipped | the way of a mail from the sender's server to the receiver's and to its reader, with the key exchange of each part, from what was measured of the servers (`lib/tls/shippedMail.test.ts`) |
| `components/ServerCertificatesPanel.tsx` | `/tls`, a certificate with ML-DSA | the packets of a server's first answer over a line of 100 ms, as many as were counted, and when the last one came; a job counts them again each week (`lib/tls/serverCertificates.test.ts`). Drawn by the same `components/PacketLanes.tsx` as the connection with a certificate from both ends |
| `components/TrustStoresPanel.tsx` | `/tls`, whom the shipped lists trust | each authority with a key of ECDSA P-256, the day on which it ends, and the day from which the browsers are to take such keys no more; a job reads the lists again each week (`lib/tls/trustStores.test.ts`) |
| `components/TunnelEndPanel.tsx` | `/vpn`, when a tunnel cannot be renewed | two gateways, and the way their packets took at each step: counts measured on two nodes of the lane's image, which CI measures again (`lib/vpn/tunnelEnd.test.ts`) |
| `components/RateAgainstLength.tsx`, `components/RateAgainstLoss.tsx` | `/physics`, `/protocol-lab` | charts of key rates; the second has published measurements beside the source's own model |
| `components/DeployedLinksPanel.tsx` | `/protocol-lab`, deployed links | key rates that deployed links report, against the loss of each, and this project's model as two lines |
| `pages/Overview.tsx` | `/`, tab Status | which key protects which tunnel in the two lanes; the layering of arXiv:2604.05599 with what this project adds |
| `pages/HybridCosts.tsx` | `/`, tab What it costs | charts of recorded sizes and times, with another group's beside them |
| `components/PublishedSessionsPanel.tsx` | `/`, tab What it costs | another group's set-up times of strongSwan, each a dot, on the waits this project counts with |
| `components/PublishedFlights.tsx` | `/tls`, the server's first answer | its size here and as another group measured it, against what TCP and QUIC let a server send first |
| `components/BothEndsPanel.tsx` | `/tls`, a certificate from both ends | the packets of a connection over a slow line between the two ends, time running down, calculated; the times measured with OpenSSL stand beside it. the two ends and the order of the messages are those of Fig. 1 of arXiv:2612.48965, the packets those of its Figs. 2 and 3b (row 4.4g.61); the drawing is the project's own |
| `components/CvHybridChannel.tsx` | `/cv-qkd`, tab D | key rates another group calculated for a link that fades, against the ones calculated here |
| `components/RamanDirections.tsx` | `/cv-qkd`, tab D | another group's counts with classical light in both directions; the data are those of the article's Fig. 9 |
| `pages/KeyFlow.tsx` | `/`, tab Key flow | how many bits of key go where |
