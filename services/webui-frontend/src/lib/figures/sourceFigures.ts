import type { SourceFigure } from "./likeness";

/** Middles in pixels of a print of the page at 300 dpi, read by eye on 2026-12-29. */
export const SPOOREN_FIG3: SourceFigure = {
  source: "Spooren et al., arXiv:2604.05599, Fig. 3",
  parts: [
    ["QKD Device", "Alice", 352, 115], ["KMS Keystore", "Alice", 352, 185], ["Arnika", "Alice", 352, 330], ["VPN WireGuard", "Alice", 352, 469],
    ["PQC Rosenpass", "Alice", 188, 583], ["Final VPN WireGuard", "Alice", 352, 722], ["DATA", "Alice", 188, 832],
    ["QKD Device", "Trusted Node 1", 719, 115], ["QKD Device", "Trusted Node 1", 919, 115],
    ["KMS Keystore", "Trusted Node 1", 719, 185], ["KMS Keystore", "Trusted Node 1", 919, 185],
    ["Arnika", "Trusted Node 1", 719, 330], ["Arnika", "Trusted Node 1", 918, 330],
    ["VPN WireGuard", "Trusted Node 1", 719, 469], ["VPN WireGuard", "Trusted Node 1", 918, 469],
    ["QKD Device", "Bob", 1211, 115], ["KMS Keystore", "Bob", 1211, 185], ["Arnika", "Bob", 1211, 330], ["VPN WireGuard", "Bob", 1212, 469],
    ["PQC Rosenpass", "Bob", 1376, 583], ["Final VPN WireGuard", "Bob", 1212, 722], ["DATA", "Bob", 1376, 832],
  ],
  links: {
    "QKD Device>QKD Device": [2, "both"], "Arnika>Arnika": [2, "both"], "VPN WireGuard>VPN WireGuard": [2, "none"], "PQC Rosenpass>PQC Rosenpass": [1, "both"],
    "KMS Keystore>Arnika": [4, "end"], "Arnika>VPN WireGuard": [4, "end"], "PQC Rosenpass>Final VPN WireGuard": [2, "end"],
    "Final VPN WireGuard>Final VPN WireGuard": [1, "none"], "DATA>DATA": [1, "both"],
  },
  marks: { key: 10, lock: 3, "stage 1": 1, "stage 2": 1, "stage 3": 1, "stage 4": 1 },
};

/** Middles in the README's picture at 1,400 pixels across, read by eye on 2026-12-29. */
export const ARNIKA_FIG3: SourceFigure = {
  source: "arnika README, Figure 3 (img/QKD-PQC-functions_post-quantum-secure-VPN.png at v2.0.0)",
  parts: [
    ["KMS Keystore", "a", 93, 307], ["QKD", "a", 93, 356], ["KEY-CONTROL", "a", 331, 280], ["HKDF", "a", 331, 295], ["PQC function", "a", 465, 307], ["VPN function", "a", 593, 307],
    ["VPN function", "b", 793, 307], ["PQC function", "b", 915, 307], ["KEY-CONTROL", "b", 1051, 280], ["HKDF", "b", 1051, 295], ["KMS Keystore", "b", 1299, 307], ["QKD", "b", 1299, 356],
  ],
  // The exchanges and the channel end at the divider between the sites. Not the source's way: there A and B leave before the HKDF.
  links: {
    "QKD key": [2, "end", "KMS Keystore", "HKDF"], "key_ID": [2, "end", "KEY-CONTROL", "KMS Keystore"], "PQC key": [2, "end", "PQC function", "HKDF"],
    "way A": [2, "end", "KEY-CONTROL", "VPN function"], "way B": [2, "end", "KEY-CONTROL", "VPN function"], "way C": [2, "end", "HKDF", "VPN function"],
    "PQC key exchange": [2, "both", "PQC function"], "key_ID exchange": [2, "both", "KEY-CONTROL"], "quantum channel": [2, "both", "QKD"],
    "VPN tunnel": [2, "none", "VPN function"],
  },
  marks: { pipe: 1, key: 10, "key_ID": 4, polarizations: 2, A: 2, B: 2, C: 2, E: 2 },
};

/** Middles in pixels of a print of page 2 at 130 dpi, read by eye on 2026-12-29. */
export const SUN_FIG1: SourceFigure = {
  source: "Sun et al., Symmetry 18, 382 (2026), Figure 1",
  parts: [
    ["laser A", "Alice", 344, 1198], ["mode A", "Alice", 445, 1198], ["splitter A", "Alice", 577, 1198], ["mirror 1", "Alice", 577, 1132],
    ["mirror 2", "Alice", 577, 1271], ["detector A", "Alice", 658, 1198],
    ["mode B", "Bob", 852, 1133], ["laser B", "Bob", 952, 1133], ["splitter B", "Bob", 938, 1265], ["detector B1", "Bob", 989, 1265], ["detector B2", "Bob", 938, 1316],
  ],
  links: {
    "laser B>mode B": [1, "none"], "mode B>mirror 1": [1, "none"], "mirror 1>splitter A": [1, "end"], "laser A>mode A": [1, "none"], "mode A>splitter A": [1, "none"],
    "splitter A>detector A": [1, "end"], "splitter A>mirror 2": [1, "end"], "mirror 2>splitter B": [1, "none"], "splitter B>detector B1": [1, "end"], "splitter B>detector B2": [1, "end"],
  },
  marks: { "ξ_A": 1, "ξ_B": 1, "ξ_A on the beam": 2, "ξ_B on the beam": 2 },
};

/** Middles in pixels of a print of page 8 at 90 dpi, read by eye on 2026-12-29. */
export const Y3800_FIG3: SourceFigure = {
  source: "ITU-T Y.3800 (10/2019), Figure 3",
  parts: [
    ["Application", "A", 140, 575], ["Application", "C", 473, 575], ["Network manager", "user network", 583, 575],
    ["QKDN controller", "A", 172, 667], ["QKDN controller", "B", 306, 667], ["QKDN controller", "C", 441, 667],
    ["KM", "A", 140, 745], ["KM", "B", 306, 745], ["KM", "C", 473, 745], ["QKDN manager", "QKDN", 583, 745],
    ["QKD module", "A", 140, 823], ["QKD module", "B", 271, 823], ["QKD module", "B", 342, 823], ["QKD module", "C", 473, 823],
  ],
  links: {
    "Application link": [1, "both", "Application", "Application"], "KM link A-B": [1, "both", "KM", "KM"], "KM link B-C": [1, "both", "KM", "KM"],
    "QKD link": [2, "both", "QKD module", "QKD module"], "QKD module>KM": [4, "end"], "KM>Application": [2, "end"], "QKDN controller>KM": [1, "both"],
    // From and to a layer's frame, not a part in it.
    "KM>quantum layer": [1, "both", "KM", null], "layer>manager": [4, "both", null, null], "Network manager>QKDN manager": [1, "both"],
  },
  marks: { "K_AB": 2, "K_BC": 2, "K_1": 2, "security demarcation": 1 },
};

/**
 * Encoding above, decoding below, middles in a print of page 21, read by eye on 2026-12-29. The page has both on one line, so `channel`
 * stands for the arrow that leaves the upper row and the one that enters the lower one; the figure writes SPD once for its two detectors,
 * numbered here; it has no coil, and the page says so.
 */
export const XU_FIG5A: SourceFigure = {
  source: "Xu et al., arXiv:1903.09051, Fig. 5a",
  parts: [["Source", "Alice", 1045, 136], ["PolM", "Alice", 1106, 136], ["PolM", "Bob", 1108, 242], ["PBS", "Bob", 1166, 242], ["SPD0", "Bob", 1220, 242], ["SPD1", "Bob", 1166, 289]],
  links: { "Source>PolM": [1, "none"], channel: [1, "end", "PolM", "PolM"], "PolM>PBS": [1, "none"], "PBS>SPD0": [1, "none"], "PBS>SPD1": [1, "none"] },
  marks: {},
};

/** Middles in a print of page 5, read by eye on 2026-12-29. */
export const MA_FIG1: SourceFigure = {
  source: "Ma, Fung and Lo, arXiv:quant-ph/0703122, Fig. 1",
  parts: [["DA1", "Alice", 1076, 1345], ["PBS", "Alice", 1126, 1345], ["PC", "Alice", 1171, 1345], ["DA0", "Alice", 1126, 1380], ["PDC", "middle", 1270, 1347],
    ["PC", "Bob", 1366, 1345], ["PBS", "Bob", 1415, 1345], ["DB1", "Bob", 1468, 1345], ["DB0", "Bob", 1415, 1380]],
  links: { "PDC>PC": [2, "none"], "PC>PBS": [2, "none"], "PBS>DA1": [1, "none"], "PBS>DA0": [1, "none"], "PBS>DB1": [1, "none"], "PBS>DB0": [1, "none"] },
  marks: { fibre: 2 },
};

/** Middles in a print of page 2, read by eye on 2026-12-29. */
export const LO_FIG1: SourceFigure = {
  source: "Lo, Curty and Qi, arXiv:1109.1473, Fig. 1",
  parts: [["WCP", "Alice", 196, 1330], ["Pol-M", "Alice", 196, 1308], ["Decoy-IM", "Alice", 196, 1286], ["WCP", "Bob", 289, 1330], ["Pol-M", "Bob", 289, 1308], ["Decoy-IM", "Bob", 289, 1286],
    ["BS", "middle", 241, 1232], ["PBS", "middle", 221, 1211], ["PBS", "middle", 262, 1211], ["D1H", "middle", 202, 1192], ["D1V", "middle", 202, 1229], ["D2H", "middle", 285, 1192], ["D2V", "middle", 287, 1229]],
  links: { "WCP>Pol-M": [2, "end"], "Pol-M>Decoy-IM": [2, "end"], "Decoy-IM>BS": [2, "end"], "BS>PBS1": [1, "end", "BS", "PBS"], "BS>PBS2": [1, "end", "BS", "PBS"],
    "PBS1>D1H": [1, "end", "PBS", "D1H"], "PBS1>D1V": [1, "end", "PBS", "D1V"], "PBS2>D2H": [1, "end", "PBS", "D2H"], "PBS2>D2V": [1, "end", "PBS", "D2V"] },
  marks: {},
};

/** Middles in a print of page 16, read by eye on 2026-12-29. The crossings and forks of the fibres have no name there; they are called couplers and splitters here. */
const LAU_TRANSMITTER = [["Signal laser", "Transmitter", 115, 207], ["I/Q modulation", "Transmitter", 362, 204], ["Gaussian random variables", "Transmitter", 335, 320]] as const;
const LAU_LINKS = { "Signal laser>I/Q modulation": [1, "none"], "Gaussian random variables>I/Q modulation": [1, "none"], "ADC>Post-processing": [1, "none"] } as const;
export const LAU_FIG51A: SourceFigure = {
  source: "Laudenbach et al., arXiv:1703.09278, Fig. 5.1(a)",
  parts: [...LAU_TRANSMITTER, ["Local oscillator", "Receiver", 742, 293], ["\u03b8", "Receiver", 900, 289], ["RNG", "Receiver", 1075, 320], ["coupler", "Receiver", 1142, 227],
    ["Balanced detector", "Receiver", 1275, 225], ["ADC", "Receiver", 1460, 224], ["Post-processing", "Receiver", 1635, 146]],
  links: { ...LAU_LINKS, channel: [1, "none", "I/Q modulation", "coupler"], "Local oscillator>\u03b8": [1, "none"], "\u03b8>coupler": [1, "none"], "RNG>\u03b8": [1, "none"],
    "coupler>Balanced detector": [2, "none"], "Balanced detector>ADC": [1, "none"] },
  marks: { fibre: 1 },
};
export const LAU_FIG51B: SourceFigure = {
  source: "Laudenbach et al., arXiv:1703.09278, Fig. 5.1(b)",
  parts: [...LAU_TRANSMITTER.map(([n, k, x, y]) => [n, k, x, y + 442] as const), ["Local oscillator", "Receiver", 742, 735], ["\u03c6", "Receiver", 900, 732], ["signal splitter", "Receiver", 980, 648],
    ["oscillator splitter", "Receiver", 977, 693], ["\u03c0/2", "Receiver", 1063, 761], ["coupler", "Receiver", 1142, 592], ["coupler", "Receiver", 1142, 737],
    ["Balanced detector", "Receiver", 1275, 592], ["Balanced detector", "Receiver", 1275, 736], ["ADC", "Receiver", 1460, 667], ["Post-processing", "Receiver", 1635, 588]],
  links: { ...LAU_LINKS, channel: [1, "none", "I/Q modulation", "signal splitter"], "Local oscillator>\u03c6": [1, "none"], "\u03c6>oscillator splitter": [1, "none"],
    "signal splitter>coupler": [2, "none"], "oscillator splitter>coupler": [1, "none"], "oscillator splitter>\u03c0/2": [1, "none"], "\u03c0/2>coupler": [1, "none"],
    "coupler>Balanced detector": [4, "none"], "Balanced detector>ADC": [2, "none"] },
  marks: { fibre: 1 },
};

const FUNG = "Device characterization, quantum state transmission and measurement", FUNG_CLICKS = "Discard no clicks, randomly assign double clicks";
/** Middles in pixels of page 5 printed at 130 dpi, read by eye on 2026-12-29. */
export const FUNG_FIG1: SourceFigure = {
  source: "Fung, Ma and Chau, arXiv:0910.0312, Fig. 1",
  parts: [[FUNG, "main", 320, 131], [FUNG_CLICKS, "main", 169, 212], ["Abort", "main", 421, 200], ["Key sift", "main", 326, 240], ["Basis sift", "main", 169, 275], ["Failed", "main", 402, 294], ["Error correction", "main", 325, 328],
    ["No", "main", 448, 405], ["Error verification", "main", 326, 436], ["Yes", "main", 326, 473], ["Privacy amplification", "main", 326, 524], ["Authentication", "main", 168, 587], ["Key pool", "main", 326, 587], ["Encryption", "main", 482, 587]],
  links: { [`${FUNG}>Key sift`]: [1, "end"], [`${FUNG_CLICKS}>Key sift`]: [1, "none"], "Basis sift>Key sift": [1, "none"], "Key sift>Error correction": [1, "end"], "Error correction>Error verification": [1, "end"], "Error verification>Privacy amplification": [1, "end"],
    "Privacy amplification>Key pool": [1, "end"], "Error correction>Abort": [1, "end"], "Error verification>Abort": [1, "end"], "No>Error correction": [1, "end"], "Key pool>Authentication": [1, "end"], "Key pool>Encryption": [1, "end"],
    "Authentication>Basis sift": [1, "end"], "Authentication>Error verification": [1, "end"], "Authentication>Privacy amplification": [1, "end"], "Encryption>Error correction": [1, "end"] },
  marks: {},
};

/** Middles in pixels of page 10 printed at 90 dpi, read by eye on 2026-12-30. */
export const ETSI014_FIG2: SourceFigure = {
  source: "ETSI GS QKD 014 V1.1.1 (2019-02), Fig. 2",
  parts: [["SAE A", "Site A", 156, 148], ["KME A", "Site A", 156, 281], ["SAE B", "Site B", 510, 148], ["KME B", "Site B", 510, 281]],
  links: { "SAE A>KME A": [1, "none"], "SAE B>KME B": [1, "none"], "SAE A>SAE B": [1, "none"], "KME A>KME B": [1, "none"], "Get key": [1, "end", "SAE A", "KME A"], "KME A>SAE A": [1, "end"],
    "Key ID notification": [1, "end", null, null], "Get key with key IDs": [1, "end", "SAE B", "KME B"], "KME B>SAE B": [1, "end"] },
  marks: { network: 2, "key store": 2, key: 4 },
};

/** Middles in pixels of page 2 of the article printed at 130 dpi, read by eye on 2026-12-31. The preprint's Fig. 1 is another drawing. */
export const JAIN_FIG1: SourceFigure = {
  source: "Jain et al., Nat. Commun. 13, 4740 (2022), Fig. 1",
  parts: [["State preparation", "Alice", 224, 134], ["Information reconciliation", "Alice", 272, 208], ["Parameter estimation", "Alice", 272, 283], ["Privacy amplification", "Alice", 272, 358], ["Secure data application", "Alice", 253, 446],
    ["State measurement", "Bob", 867, 134], ["Information reconciliation", "Bob", 823, 208], ["Parameter estimation", "Bob", 823, 283], ["Privacy amplification", "Bob", 823, 358], ["Secure data application", "Bob", 829, 446]],
  // The quantum channel is a band there, from box to box.
  links: { "State preparation>State measurement": [1, "none"], "State preparation>Information reconciliation": [1, "end"], "State measurement>Information reconciliation": [1, "end"],
    "Information reconciliation>Parameter estimation": [2, "end"], "Parameter estimation>Privacy amplification": [2, "end"], "Privacy amplification>Secure data application": [2, "end"],
    "mapping, syndromes, hash": [1, "end", "Information reconciliation", "Information reconciliation"], "correctness check": [1, "end", "Information reconciliation", "Information reconciliation"],
    "erroneous frames, calibration data": [1, "end", "Parameter estimation", "Parameter estimation"], "seed, secret key length": [1, "end", "Privacy amplification", "Privacy amplification"],
    "ciphertext A to B": [1, "end", "Secure data application", "Secure data application"], "ciphertext B to A": [1, "end", "Secure data application", "Secure data application"] },
  // The inner frame on each side holds the four steps; the application is outside it.
  marks: { "QKD system of Alice": 1, "QKD system of Bob": 1, MOD: 1, HD: 1, a_sig: 1, b_sig: 1, beta_LO: 1, Eve: 1, "quantum channel": 1, "authenticated channel": 1, "communication channel": 1, s_A: 1, s_B: 1,
    decode: 1, encode: 1, "estimate covariance matrix": 1, "apply hash function": 2, "encrypt, decrypt": 2 },
};

/** Middles in pixels of page 4 of the article printed at 130 dpi, read by eye on 2026-12-31. The two insets are parts here. The preprint's Fig. 2 has no clock and no trigger. */
export const JAIN_FIG2: SourceFigure = {
  source: "Jain et al., Nat. Commun. 13, 4740 (2022), Fig. 2",
  parts: [
    ["Tx laser", "Tx", 146, 163], ["IQmod", "Tx", 218, 163], ["ABC", "Tx", 247, 121], ["1:99 BS", "Tx", 274, 163], ["PD", "Tx", 297, 137], ["VATT", "Tx", 335, 163], ["FI", "Tx", 389, 163], ["AWG", "Tx", 262, 312],
    ["clock", "between", 541, 110], ["fibre", "channel", 546, 170], ["computer", "between", 548, 255],
    ["Rx laser", "Rx", 742, 126], ["PC", "Rx", 702, 170], ["50:50 BS", "Rx", 808, 177], ["PD", "Rx", 873, 152], ["PD", "Rx", 873, 203], ["minus", "Rx", 917, 177], ["ADC", "Rx", 822, 312],
    ["BS", "QRNG", 506, 336], ["PD", "QRNG", 561, 316], ["PD", "QRNG", 561, 355], ["minus", "QRNG", 581, 336], ["FPGA", "QRNG", 620, 336],
  ],
  // The arrows of the computer, the clock and the trigger end at the dotted frames there; the computer's do here at the insets, which have no frame of their own there.
  links: {
    "Tx laser>IQmod": [1, "none"], "IQmod>1:99 BS": [1, "none"], "1:99 BS>PD": [1, "none"], "PD>ABC": [1, "none"], "ABC>IQmod": [1, "end"], "1:99 BS>VATT": [1, "none"], "VATT>FI": [1, "none"],
    "AWG>IQmod": [2, "end"], "computer>AWG": [1, "end"], "FI>fibre": [1, "none"], "fibre>PC": [1, "none"], "PC>50:50 BS": [1, "none"], "Rx laser>50:50 BS": [1, "none"], "50:50 BS>PD": [2, "none"],
    "PD>minus": [4, "none"], "minus>ADC": [1, "end"], "ADC>computer": [1, "end"], "FPGA>computer": [1, "end"], "LO>BS": [1, "none", null, "BS"], "vacuum>BS": [1, "none", null, "BS"], "BS>PD": [2, "none"], "minus>FPGA": [1, "none"],
    "clock>Tx": [1, "end", "clock", null], "clock>Rx": [1, "end", "clock", null], trigger: [1, "end", null, null],
  },
  marks: { LO: 1, vacuum: 1, "Clk in": 2, "Trig out": 1, "Trig in": 1 },
};

/** Middles in pixels of page 9 printed at 80 dpi, read by eye on 2026-12-30. */
export const ETSI014_FIG1: SourceFigure = {
  source: "ETSI GS QKD 014 V1.1.1 (2019-02), Fig. 1",
  parts: (["Site A", "Site B", "Site C"] as const).flatMap((s, i) => { const x = [149, 327, 504][i]; return [["Secure Application Entity (SAE)", s, x, 398], ["Key management Entity (KME)", s, x, 483], ...(s === "Site C" ? [] : [["QKDE #1", s, x, 508]]), ...(s === "Site A" ? [] : [["QKDE #n", s, x, 549]])] as [string, string, number, number][]; }),
  links: { "Secure Application Entity (SAE)>Secure Application Entity (SAE)": [2, "both"], "Secure Application Entity (SAE)>Key management Entity (KME)": [3, "both"], "Key management Entity (KME)>Key management Entity (KME)": [2, "both"],
    "QKDE #1>QKDE #1": [1, "both"], "QKDE #n>QKDE #n": [1, "both"] },
  marks: { "Trusted Node (TN)": 3, more: 3 },
};

/** The network in its cloud, which the supplement draws the same in the three figures: three nodes, their links and the ends of five more. */
const Y79_LINKS = { "QKD link": [3, "none", "QKD node", "QKD node"], "QKD link onward": [5, "none", "QKD node", null] } as const;
const y79Nodes = (...at: [number, number][]): [string, string, number, number][] => at.map(([x, y]) => ["QKD node", "QKD network", x, y]);
/** Middles in pixels of a print of the four figures of pages 4 to 6 side by side, read by eye on 2026-12-30. The first figure prints "TLS clients". */
export const Y79_FIG4: SourceFigure = {
  source: "ITU-T Y Suppl. 79 (11/2023), Fig. 4",
  parts: [["TLS client", "User A", 1738, 102], ["TLS server", "User B", 1953, 102], ...y79Nodes([1738, 264], [1859, 291], [1913, 237])],
  links: { ...Y79_LINKS, "data in": [1, "end", null, "TLS client"], "TLS client>TLS server": [1, "none"], "data out": [1, "end", "TLS server", null], "KSA-key": [2, "end", null, null] },
  marks: { network: 1, key: 2 },
};
export const Y79_FIG5: SourceFigure = {
  source: "ITU-T Y Suppl. 79 (11/2023), Fig. 5",
  parts: [["car", "User A", 93, 632], ["IKE responder", "User A", 172, 598], ["IKE initiator", "Gateway A", 430, 634], ["antenna", "Gateway A", 523, 690], ["antenna", "Gateway B", 732, 690], ["IKE initiator", "Gateway B", 824, 634], ["IKE responder", "User B", 1072, 598],
    ["person", "User B", 1157, 620], ...y79Nodes([520, 870], [639, 896], [692, 843])],
  links: { ...Y79_LINKS, "IKE responder>IKE initiator": [1, "none"], "IKE initiator>antenna": [1, "none"], "antenna>IKE initiator": [1, "none"], "IKE initiator>IKE responder": [1, "none"], "antenna>antenna": [1, "none"], "KSA-key": [2, "end", null, "antenna"] },
  marks: { network: 1, key: 2 },
};
export const Y79_FIG6: SourceFigure = {
  source: "ITU-T Y Suppl. 79 (11/2023), Fig. 6",
  parts: [["car", "User A", 1326, 640], ["originator", "User A", 1385, 650], ["antenna", "Gateway A", 1758, 690], ["recipient", "Gateway A", 1758, 739], ["antenna", "Gateway B", 1973, 690], ["recipient", "Gateway B", 1973, 739], ["originator", "User B", 2370, 652], ["person", "User B", 2378, 602],
    ...y79Nodes([1758, 883], [1879, 910], [1932, 856])],
  links: { ...Y79_LINKS, "car>antenna": [1, "none"], "antenna>antenna": [1, "none"], "antenna>person": [1, "none"], "recipient>originator": [2, "end"], "KSA-key": [2, "end", null, "recipient"] },
  marks: { network: 1, key: 4 },
};

/** Middles in pixels of a print of the figure enlarged to 2,600 across, read by eye on 2026-12-30. Alice's 1550 nm link to the WDM has two arrowheads there, Bob's none. */
export const SINGAPORE_FIG1: SourceFigure = {
  source: "arXiv:2612.12793v1, Fig. 1",
  parts: [
    ["source", "Alice", 200, 170], ["polarization analyzer", "Alice", 778, 153], ["time tagger", "Alice", 1124, 153], ["MPC", "Alice", 1040, 335], ["WDM", "Alice", 1206, 372], ["transceiver", "Alice", 340, 473], ["VOA", "Alice", 553, 430], ["CIR", "Alice", 713, 430],
    ["WDM", "Bob", 1860, 372], ["time tagger", "Bob", 1945, 153], ["polarization analyzer", "Bob", 2287, 153], ["filters", "Bob", 2098, 320], ["CIR", "Bob", 2003, 430], ["VOA", "Bob", 2159, 430], ["transceiver", "Bob", 2335, 473],
  ],
  links: {
    "586 nm": [1, "end", "source", "polarization analyzer"], "1310 nm": [1, "end", "source", "MPC"], "MPC>WDM": [1, "none"], "polarization analyzer>time tagger": [8, "end"],
    "transceiver>VOA": [2, "end"], "VOA>CIR": [2, "none"], "CIR>transceiver": [2, "end"], "CIR>WDM": [1, "both"], "WDM>CIR": [1, "none"], Ethernet: [2, "end", "transceiver", null],
    "WDM>WDM": [1, "none"], "WDM>filters": [1, "end"], "filters>polarization analyzer": [1, "end"],
  },
  marks: {},
};

/**
 * Middles in pixels of a print of the page at 300 dpi, read by eye on 2026-12-30, without the legend. The figure calls both computers PC;
 * they are "computer" here, since it calls the polarization controllers PC too. No link in it has an arrowhead. The line to the first SFP branches off the laser's, at a dot.
 */
export const LISBON_FIG3: SourceFigure = {
  source: "arXiv:2611.41427v1, Figure 3",
  parts: [
    ["laser", "Alice", 146, 194], ["Intensity modulator", "Alice", 320, 194], ["Circ", "Alice", 507, 194], ["VOA", "Alice", 625, 194], ["PC", "Alice", 515, 283], ["PBS", "Alice", 507, 378], ["Phase modulator", "Alice", 431, 569], ["delay", "Alice", 572, 577],
    ["computer", "Alice", 165, 627], ["Function Generator", "Alice", 317, 825], ["SFP", "Alice", 572, 758], ["fibre", "fibre", 859, 194],
    ["BS", "Bob", 1101, 194], ["PC", "Bob", 1307, 133], ["PC", "Bob", 1309, 230], ["PBS", "Bob", 1386, 145], ["PBS", "Bob", 1387, 241], ["PC", "Bob", 1613, 88], ["PC", "Bob", 1613, 172], ["PC", "Bob", 1613, 264],
    ["detector", "Bob", 1720, 99], ["detector", "Bob", 1720, 183], ["detector", "Bob", 1720, 274], ["Time Tagger", "Bob", 1205, 520], ["SFP", "Bob", 1166, 758], ["computer", "Bob", 1166, 862],
  ],
  links: {
    "laser>Intensity modulator": [1, "none"], "Intensity modulator>Circ": [1, "none"], "Circ>VOA": [1, "none"], "VOA>fibre": [1, "none"], "Circ>PC": [1, "none"], "into the loop": [1, "none", "PC", "PBS"],
    "PBS>Phase modulator": [1, "none"], "PBS>delay": [1, "none"], "Phase modulator>delay": [1, "none"], "Function Generator>laser": [1, "none"], "Function Generator>Intensity modulator": [1, "none"], "Function Generator>Phase modulator": [1, "none"],
    "trigger>SFP": [1, "none", null, "SFP"], "computer>Function Generator": [1, "none"], "SFP>SFP": [2, "none"], "fibre>BS": [1, "none"], "BS>PC": [2, "none"], "PC>PBS": [2, "none"], "PBS>PC": [3, "none"], "unused output": [1, "none", "PBS", null],
    "PC>detector": [3, "none"], "detector>Time Tagger": [3, "none"], "SFP>Time Tagger": [1, "none"], "Time Tagger>computer": [1, "none"],
  },
  marks: {},
};

/**
 * Middles in pixels of a print of the page at 170 dpi, read by eye on 2026-12-30. Its fibre comes in at the left of Bob's first controller and at the
 * right of Alice's; no link has an arrowhead. The figure's names carry their owner as an index: IM_A is "IM" of Alice here, F_A-B the "fibre" between.
 */
export const TORONTO_FIG1: SourceFigure = {
  source: "arXiv:1902.10209v1, Fig. 1",
  parts: [
    ["laser", "Charlie", 270, 395], ["IM", "Charlie", 392, 397], ["Att", "Charlie", 476, 392], ["C", "Charlie", 557, 390], ["BS", "Charlie", 622, 390], ["D0", "Charlie", 527, 337], ["D1", "Charlie", 592, 337],
    ["Att", "Bob side", 707, 348], ["fibre", "Bob side", 784, 330], ["PC1", "Bob", 950, 319], ["IM", "Bob", 953, 348], ["PM", "Bob", 957, 387], ["PC2", "Bob", 963, 422], ["fibre", "between", 933, 511],
    ["PC2", "Alice", 444, 537], ["PM", "Alice", 318, 533], ["IM", "Alice", 321, 490], ["PC1", "Alice", 446, 494], ["fibre", "Alice side", 600, 480], ["Att", "Alice side", 707, 449],
  ],
  links: {
    "laser>IM": [1, "none"], "IM>Att": [1, "none"], "Att>C": [1, "none"], "C>BS": [1, "none"], "C>D0": [1, "none"], "BS>D1": [1, "none"],
    "BS>Att, Bob side": [1, "none", "BS", "Att"], "Att>fibre, Bob side": [1, "none", "Att", "fibre"], "fibre>Bob": [1, "none", "fibre", "PC1"], "PC1>IM, Bob": [1, "none", "PC1", "IM"], "IM>PM, Bob": [1, "none", "IM", "PM"], "PM>PC2, Bob": [1, "none", "PM", "PC2"],
    "Bob>fibre": [1, "none", "PC2", "fibre"], "fibre>Alice": [1, "none", "fibre", "PC2"], "PC2>PM, Alice": [1, "none", "PC2", "PM"], "PM>IM, Alice": [1, "none", "PM", "IM"], "IM>PC1, Alice": [1, "none", "IM", "PC1"],
    "Alice>fibre": [1, "none", "PC1", "fibre"], "fibre>Att, Alice side": [1, "none", "fibre", "Att"], "Att>BS, Alice side": [1, "none", "Att", "BS"],
  },
  marks: {},
};

/**
 * Middles in pixels of a print of the figure's part (a) enlarged to 1,800 across, read by eye on 2026-12-30. It is drawn in perspective, with three users for N. The marks on its
 * light are pulses, not arrowheads. The dashed channel branches off to each computer; the eavesdropper's second line does to each user's fibre.
 */
export const QPON_FIG1A: SourceFigure = {
  source: "Hajomer et al., Light: Science & Applications 13, 291 (2024), Fig. 1a",
  parts: [
    ["computer", "Provider", 200, 510], ["laser", "Provider", 314, 745], ["Modulation", "Provider", 557, 605], ["Splitter 1:N", "between", 797, 465], ["Eavesdropper", "Eve", 430, 164],
    ["Heterodyne", "user 1", 848, 212], ["computer", "user 1", 1030, 65], ["Heterodyne", "user 2", 1042, 325], ["computer", "user 2", 1228, 180], ["Heterodyne", "user N", 1382, 520], ["computer", "user N", 1550, 378],
  ],
  links: {
    "computer>laser": [1, "end"], "computer>Modulation": [1, "end"], "laser>Modulation": [1, "none"], "Modulation>Splitter": [1, "none", "Modulation", "Splitter 1:N"],
    "Splitter>user 1": [1, "none", "Splitter 1:N", "Heterodyne"], "Splitter>user 2": [1, "none", "Splitter 1:N", "Heterodyne"], "Splitter>user N": [1, "none", "Splitter 1:N", "Heterodyne"],
    "Heterodyne>computer": [3, "end"], "authenticated channel": [3, "none", null, "computer"], "Eve>fibre to the splitter": [1, "none", "Eavesdropper", null], "Eve>fibre to a user": [3, "none", null, null],
  },
  marks: {},
};

/**
 * Middles in pixels of a print at 330 dpi of the figure on page 6 of the article, read by eye on 2026-12-31. The four unnamed fibre connectors are left out.
 * The figure is in perspective; that turns no link round. The second fibre behind the splitter has no length in the figure.
 */
export const QPON_FIG4: SourceFigure = {
  source: "Hajomer et al., Light: Science & Applications 13, 291 (2024), Fig. 4",
  parts: [
    ["CW laser", "Provider", 346, 522], ["IQ Modulator", "Provider", 620, 532], ["ABC", "Provider", 565, 396], ["VOA", "Provider", 682, 316], ["FI", "Provider", 791, 254], ["CLK", "Provider", 910, 301], ["DAC", "Provider", 855, 480], ["computer", "Provider", 996, 380],
    ["fibre", "line", 1314, 105], ["Splitter 1:8", "signal", 1474, 145], ["fibre", "user 1", 1516, 220], ["fibre", "user 8", 1660, 140], ["User 8", "User 8", 1828, 240],
    ["PC", "User 1", 1508, 400], ["coupler", "User 1", 1460, 565], ["BD", "User 1", 1290, 670], ["ADC", "User 1", 1182, 563], ["computer", "User 1", 998, 638],
    ["Splitter 1:8", "local oscillator", 2000, 468], ["CW laser", "local oscillator", 1910, 670],
  ],
  links: {
    "CW laser>IQ Modulator": [1, "none"], "IQ Modulator>ABC": [1, "none"], "ABC>IQ Modulator": [1, "none"], "ABC>VOA": [1, "none"], "VOA>FI": [1, "none"], "FI>fibre": [1, "none"], "fibre>Splitter 1:8": [1, "none"], "Splitter 1:8>fibre": [2, "none"],
    "fibre>PC": [1, "none"], "fibre>User 8": [1, "end"], "PC>coupler": [1, "none"], "CW laser>Splitter 1:8": [1, "none"], "Splitter 1:8>coupler": [1, "none"], "Splitter 1:8>User 8": [1, "end"], "coupler>BD": [2, "none"],
    "BD>ADC": [1, "none"], "ADC>computer": [1, "none"], "CLK>ADC": [1, "none"], "CLK>DAC": [1, "none"], "computer>DAC": [1, "none"], "DAC>IQ Modulator": [2, "none"],
  },
  marks: { "10 km": 1, "1 km": 1, "six more outputs": 2 },
};

/** Middles in a print of page 51 at 110 dpi, read by eye on 2026-12-31. Its two circular states are on the figure for a protocol of six. */
export const GISIN_FIG2: SourceFigure = {
  source: "Gisin et al., Rev. Mod. Phys. 74, 145 (2002), Fig. 2 (read in arXiv:quant-ph/0101098v2)",
  parts: [["middle", "", 666, 696], ["V", "", 546, 696], ["H", "", 787, 696], ["D", "", 709, 660], ["A", "", 621, 734], ["R", "", 666, 577], ["L", "", 666, 816]],
  links: {}, marks: { polarizations: 4, circles: 2 },
};
