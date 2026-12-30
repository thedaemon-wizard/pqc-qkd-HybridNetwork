import type { Heads, P } from "../../components/archParts";
import type { SetupPart } from "../sim/cvExperimentLayout";

/** The two published flow charts from light to key that /bb84 and /cv-qkd replay, arranged as printed, for drawings 900 wide. */
/** Drawn as a small picture (components/FlowFigureSvg.tsx). */
export type GlyphKind = "car" | "person" | "antenna" | "node" | "originator" | "recipient" | "joins" | "parts" | "circulator" | "circulatorBack" | "attenuator" | "controller" | "filters" | "spool" | "delay";
export interface FlowPart { name: string; node: string; kind: "box" | "oval" | "rack" | GlyphKind | SetupPart["kind"]; x: number; y: number; w: number; h: number; /** The source has it and this page's run does not do it. */ unused?: boolean }
export interface FlowLink { name: string; heads: Heads; ps: readonly P[]; kind: "step" | "light" | "message" | "key"; unused?: boolean; /** Whether what goes over it can be read, where the figure is about that. */ state?: "open" | "closed"; label?: { text: string; x: number; y: number } }
/** A dashed loop beside a part: something done there, without a message. */
export interface FlowLoop { name: string; part: string; node: string; side: "left" | "right"; lines: readonly string[] }
export interface FlowFigure { W: number; H: number; parts: readonly FlowPart[]; links: readonly FlowLink[]; loops: readonly FlowLoop[]; /** `quiet`: a frame without a name in the source. */ frames: readonly { label: string; quiet?: boolean; x: number; y: number; w: number; h: number }[] }

const part = (name: string, node: string, kind: FlowPart["kind"], x: number, y: number, w: number, h: number, unused?: boolean): FlowPart => ({ name, node, kind, x, y, w, h, unused });
const step = (name: string, ...ps: P[]): FlowLink => ({ name, heads: "end", ps, kind: "step" });
const key = (name: string, unused: boolean, ...ps: P[]): FlowLink => ({ name, heads: "end", ps, kind: "key", unused });

/** Fung, Ma and Chau, "Practical issues in quantum-key-distribution post-processing", arXiv:0910.0312, Fig. 1. */
export const BB84_FLOW: FlowFigure = {
  W: 900, H: 570, loops: [], frames: [],
  parts: [
    part("Device characterization, quantum state transmission and measurement", "main", "box", 450, 38, 420, 52),
    part("Discard no clicks, randomly assign double clicks", "main", "box", 158, 108, 292, 48), part("Basis sift", "main", "box", 158, 176, 292, 48), part("Key sift", "main", "box", 450, 142, 200, 48),
    part("Abort", "main", "box", 690, 96, 200, 48), part("Failed", "main", "oval", 640, 182, 64, 26, true), part("Error correction", "main", "box", 450, 242, 400, 48), part("No", "main", "oval", 730, 302, 52, 26),
    part("Error verification", "main", "box", 450, 346, 400, 48), part("Yes", "main", "oval", 450, 392, 52, 26), part("Privacy amplification", "main", "box", 450, 440, 400, 48),
    part("Authentication", "main", "box", 158, 532, 292, 50), part("Key pool", "main", "box", 450, 532, 240, 50), part("Encryption", "main", "box", 742, 532, 292, 50, true),
  ],
  links: [
    step("Device characterization, quantum state transmission and measurement>Key sift", [450, 64], [450, 118]), step("Key sift>Error correction", [450, 166], [450, 218]),
    step("Error correction>Error verification", [450, 266], [450, 322]), step("Error verification>Privacy amplification", [450, 370], [450, 416]), step("Privacy amplification>Key pool", [450, 464], [450, 507]),
    { name: "Discard no clicks, randomly assign double clicks>Key sift", heads: "none", kind: "step", ps: [[304, 108], [350, 136]] }, { name: "Basis sift>Key sift", heads: "none", kind: "step", ps: [[304, 176], [350, 148]] },
    { ...step("Error correction>Abort", [640, 218], [640, 120]), unused: true }, step("Error verification>Abort", [650, 346], [730, 346], [730, 120]), { ...step("No>Error correction", [704, 302], [600, 302], [600, 266]), unused: true },
    key("Key pool>Authentication", false, [330, 532], [304, 532]), key("Key pool>Encryption", true, [570, 532], [596, 532]),
    key("Authentication>Basis sift", true, [30, 507], [30, 200]), key("Authentication>Error verification", false, [80, 507], [80, 346], [250, 346]), key("Authentication>Privacy amplification", false, [140, 507], [140, 440], [250, 440]),
    key("Encryption>Error correction", true, [820, 507], [820, 242], [650, 242]),
  ],
};

const light = (name: string, ...ps: P[]): FlowLink => ({ name, heads: "none", ps, kind: "light" });
const message = (name: string, y: number, from: number, to: number): FlowLink => ({ name, heads: "end", ps: [[from, y], [to, y]], kind: "message", label: { text: name, x: 450, y: y - 5 } });
const NAMES = ["State preparation", "Information reconciliation", "Parameter estimation", "Privacy amplification"] as const;
const rows = [252, 318, 384, 450], alice = rows.map((_, i) => 206 + 10 * i), bob = rows.map((_, i) => 664 + 7 * i), BOX = { w: 200, h: 44 };
const half = BOX.w / 2;
/** Jain et al., arXiv:2110.09262, Fig. 1. The transmitter and the receiver stand in it as small drawings of Fig. 2's. */
export const CV_FLOW: FlowFigure = {
  W: 900, H: 590,
  frames: [{ label: "Alice", x: 4, y: 24, w: 338, h: 562 }, { label: "Bob", x: 558, y: 24, w: 338, h: 562 },
    { label: "QKD system of Alice", quiet: true, x: 9, y: 30, w: 328, h: 456 }, { label: "QKD system of Bob", quiet: true, x: 563, y: 30, w: 328, h: 456 },
    { label: "CV-QKD transmitter", x: 108, y: 100, w: 218, h: 106 }, { label: "CV-QKD receiver", x: 570, y: 100, w: 214, h: 108 }],
  parts: [
    part("computer", "Alice", "computer", 62, 82, 92, 74), part("Bias control and RF modulation", "Alice", "box", 216, 122, 150, 36), part("laser", "Alice", "laser", 150, 180, 52, 34), part("IQmod", "Alice", "box", 222, 180, 52, 28), part("VATT", "Alice", "box", 294, 180, 48, 26),
    ...NAMES.map((n, i) => part(n, "Alice", "box", alice[i], rows[i], BOX.w, BOX.h)), part("Application", "Alice", "rack", 172, 552, 300, 40),
    part("computer", "Bob", "computer", 838, 76, 92, 74), part("laser", "Bob", "laser", 604, 122, 52, 34), part("PC", "Bob", "polarization", 604, 186, 40, 14), part("50/50 BS", "Bob", "splitter", 674, 154, 18, 9),
    part("PD", "Bob", "detector", 724, 128, 26, 26), part("PD", "Bob", "detector", 724, 180, 26, 26), part("minus", "Bob", "minus", 764, 154, 20, 20),
    ...NAMES.map((n, i) => part(i ? n : "State measurement", "Bob", "box", bob[i], rows[i], BOX.w, BOX.h)), part("Application", "Bob", "rack", 726, 552, 300, 40),
  ],
  links: [
    { name: "computer>transmitter", heads: "none", kind: "step", ps: [[62, 116], [62, 160], [108, 160]] }, step("Bias control and RF modulation>IQmod", [222, 140], [222, 166]), light("laser>IQmod", [176, 180], [196, 180]), light("IQmod>VATT", [248, 180], [270, 180]),
    light("VATT>quantum channel", [318, 180], [342, 180]), light("quantum channel>PC", [558, 186], [584, 186]), light("PC>50/50 BS", [624, 186], [642, 186], [656, 158], [665, 154]), light("laser>50/50 BS", [630, 122], [642, 122], [656, 150], [665, 154]),
    light("50/50 BS>PD", [683, 154], [698, 128], [712, 128]), light("50/50 BS>PD", [683, 154], [698, 180], [712, 180]), { name: "PD>minus", heads: "none", kind: "step", ps: [[738, 128], [764, 128], [764, 144]] }, { name: "PD>minus", heads: "none", kind: "step", ps: [[738, 180], [764, 180], [764, 164]] },
    { name: "computer>receiver", heads: "none", kind: "step", ps: [[838, 110], [838, 154], [784, 154]] },
    ...["State preparation", "State measurement"].map((n, i) => step(`${n}>${NAMES[1]}`, [[alice, bob][i][0] + 60, rows[0] + 22], [[alice, bob][i][0] + 60, rows[1] - 22])),
    ...[1, 2].flatMap((k) => [alice, bob].map((xs) => step(`${NAMES[k]}>${NAMES[k + 1]}`, [xs[k] + 60, rows[k] + 22], [xs[k] + 60, rows[k + 1] - 22]))),
    message("mapping, syndromes, hash", rows[1] - 10, bob[1] - half, alice[1] + half), message("correctness check", rows[1] + 14, alice[1] + half, bob[1] - half),
    message("erroneous frames", rows[2], bob[2] - half, alice[2] + half), message("seed, secret key length", rows[3], alice[3] + half, bob[3] - half),
    ...[alice, bob].map((xs) => step(`${NAMES[3]}>Application`, [xs[3], rows[3] + 22], [xs[3], 532])),
  ],
  loops: [
    { name: "decode", part: NAMES[1], node: "Alice", side: "left", lines: ["decode"] }, { name: "estimate covariance matrix", part: NAMES[2], node: "Alice", side: "left", lines: ["estimate", "covariance", "matrix"] },
    { name: "apply random hash function", part: NAMES[3], node: "Alice", side: "left", lines: ["apply random", "hash function"] }, { name: "encode", part: NAMES[1], node: "Bob", side: "right", lines: ["encode"] },
    { name: "apply hash function", part: NAMES[3], node: "Bob", side: "right", lines: ["apply hash", "function"] },
  ],
};

const call = (name: string, ...ps: P[]): FlowLink => ({ name, heads: "end", ps, kind: "message" });
const site = (x: number, s: "A" | "B") => ({ sae: part(`SAE ${s}`, `Site ${s}`, "box", x, 118, 264, 60), kme: part(`KME ${s}`, `Site ${s}`, "box", x, 352, 264, 60) });
const A = site(158, "A"), B = site(742, "B");
/** ETSI GS QKD 014 V1.1.1, Fig. 2. A site's application (SAE) is above its key management entity (KME). */
export const SITE_FLOW: FlowFigure = {
  W: 900, H: 430, loops: [],
  frames: [{ label: "Site A", x: 10, y: 50, w: 296, h: 366 }, { label: "Site B", x: 594, y: 50, w: 296, h: 366 }],
  parts: [A.sae, A.kme, B.sae, B.kme],
  links: [
    ...([["SAE A>KME A", 158], ["SAE B>KME B", 742]] as const).map(([name, x]): FlowLink => ({ name, heads: "none", kind: "step", ps: [[x, 148], [x, 322]] })),
    { name: "SAE A>SAE B", heads: "none", kind: "step", ps: [[290, 118], [610, 118]] }, { name: "KME A>KME B", heads: "none", kind: "step", ps: [[290, 352], [610, 352]] },
    call("Get key", [186, 154], [186, 316]), call("KME A>SAE A", [130, 316], [130, 154]), call("Key ID notification", [330, 72], [570, 72]),
    call("Get key with key IDs", [770, 154], [770, 316]), call("KME B>SAE B", [714, 316], [714, 154]),
  ],
};

const HIL_X = { "Site A": 135, "Site B": 470, "Site C": 805 } as const;
type HilSite = keyof typeof HIL_X;
const across = (name: string, from: HilSite, to: HilSite, y: number, unused: boolean, label?: string): FlowLink => ({ name, heads: "both", kind: name.startsWith("QKDE") ? "light" : "step", unused, ps: [[HIL_X[from] + 118, y], [HIL_X[to] - 118, y]],
  label: label ? { text: label, x: (HIL_X[from] + HIL_X[to]) / 2, y: y + 18 } : undefined });
/** ETSI GS QKD 014 V1.1.1, Fig. 1, with what this stack does not have marked as such: it has two sites and, as it ships, no devices. */
export function hilFlow(devices: boolean): FlowFigure {
  const [SAE, KME] = ["Secure Application Entity (SAE)", "Key management Entity (KME)"], sites = Object.keys(HIL_X) as HilSite[], none = (s: HilSite) => s === "Site C";
  return {
    W: 940, H: 440, loops: [],
    frames: sites.flatMap((s) => [{ label: s, x: HIL_X[s] - 130, y: 36, w: 260, h: 398 }]),
    parts: sites.flatMap((s) => [part(SAE, s, "box", HIL_X[s], 74, 236, 46, none(s)), part(KME, s, "box", HIL_X[s], 226, 236, 46, none(s)),
      ...(s === "Site C" ? [] : [part("QKDE #1", s, "box", HIL_X[s], 288, 236, 40, !devices)]), ...(s === "Site A" ? [] : [part("QKDE #n", s, "box", HIL_X[s], 364, 236, 40, true)])]),
    links: [
      across(`${SAE}>${SAE}`, "Site A", "Site B", 74, false), across(`${SAE}>${SAE}`, "Site B", "Site C", 74, true),
      ...sites.map((s): FlowLink => ({ name: `${SAE}>${KME}`, heads: "both", kind: "key", unused: none(s), ps: [[HIL_X[s], 97], [HIL_X[s], 203]] })),
      across(`${KME}>${KME}`, "Site A", "Site B", 226, false), across(`${KME}>${KME}`, "Site B", "Site C", 226, true),
      across("QKDE #1>QKDE #1", "Site A", "Site B", 288, !devices, "QKD Link #1"), across("QKDE #n>QKDE #n", "Site B", "Site C", 364, true, "QKD Link #n"),
    ],
  };
}
