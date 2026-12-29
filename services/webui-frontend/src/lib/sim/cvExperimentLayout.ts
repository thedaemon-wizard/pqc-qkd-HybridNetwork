import type { Heads, P } from "../../components/archParts";

/** The experiment's parts and what joins them, arranged as in Jain et al., arXiv:2110.09262, Fig. 2, for a drawing 900 wide. */
export interface SetupPart { name: string; node: "Tx" | "channel" | "Rx" | "QRNG" | "between"; kind: "box" | "laser" | "splitter" | "detector" | "minus" | "fibre" | "polarization" | "computer" | "plot"; x: number; y: number; w: number; h: number }
export interface SetupLink { name: string; heads: Heads; electrical?: boolean; ps: readonly P[] }
const part = (name: string, node: SetupPart["node"], kind: SetupPart["kind"], x: number, y: number, w: number, h: number): SetupPart => ({ name, node, kind, x, y, w, h });
export const PLOT = { w: 272, h: 170 } as const;
export const SETUP_FRAMES = [{ label: "Transmitter (Tx)", x: 4, y: 24, w: 316, h: 358 }, { label: "Receiver (Rx)", x: 584, y: 24, w: 312, h: 358 }, { label: "QRNG", x: 334, y: 296, w: 236, h: 86 }] as const;
export const SETUP_PARTS: readonly SetupPart[] = [
  part("Tx laser", "Tx", "laser", 40, 104, 60, 36), part("IQmod", "Tx", "box", 114, 104, 50, 32), part("ABC", "Tx", "box", 143, 56, 44, 24), part("1:99 BS", "Tx", "splitter", 176, 104, 18, 9),
  part("PD", "Tx", "detector", 198, 72, 26, 26), part("VATT", "Tx", "box", 236, 104, 44, 24), part("FI", "Tx", "box", 292, 104, 34, 24), part("AWG", "Tx", "plot", 162, 288, PLOT.w, PLOT.h),
  part("fibre", "channel", "fibre", 454, 104, 60, 44), part("computer", "between", "computer", 454, 212, 92, 74),
  part("Rx laser", "Rx", "laser", 660, 62, 60, 36), part("PC", "Rx", "polarization", 622, 118, 40, 14), part("50:50 BS", "Rx", "splitter", 727, 118, 18, 9),
  part("PD", "Rx", "detector", 795, 90, 26, 26), part("PD", "Rx", "detector", 795, 146, 26, 26), part("minus", "Rx", "minus", 843, 118, 20, 20), part("ADC", "Rx", "plot", 740, 288, PLOT.w, PLOT.h),
  part("BS", "QRNG", "splitter", 410, 340, 18, 9), part("PD", "QRNG", "detector", 456, 320, 26, 26), part("PD", "QRNG", "detector", 456, 360, 26, 26), part("minus", "QRNG", "minus", 492, 340, 20, 20), part("FPGA", "QRNG", "box", 538, 340, 48, 28),
];
const light = (name: string, ...ps: P[]): SetupLink => ({ name, heads: "none", ps });
const wire = (name: string, heads: Heads, ...ps: P[]): SetupLink => ({ name, heads, electrical: true, ps });
export const SETUP_LINKS: readonly SetupLink[] = [
  light("Tx laser>IQmod", [70, 104], [89, 104]), light("IQmod>1:99 BS", [139, 104], [167, 104]), light("1:99 BS>PD", [185, 104], [198, 98], [198, 86]), wire("PD>ABC", "none", [198, 58], [198, 50], [165, 50]),
  wire("ABC>IQmod", "end", [121, 56], [104, 56], [104, 88]), light("1:99 BS>VATT", [185, 104], [214, 104]), light("VATT>FI", [258, 104], [275, 104]),
  wire("AWG>IQmod", "end", [108, 203], [108, 120]), wire("AWG>IQmod", "end", [122, 203], [122, 120]), wire("computer>AWG", "end", [408, 226], [298, 226]),
  light("FI>fibre", [309, 104], [424, 104]), light("fibre>PC", [484, 118], [602, 118]), light("PC>50:50 BS", [642, 118], [718, 118]), light("Rx laser>50:50 BS", [690, 62], [700, 62], [708, 110], [718, 118]),
  light("50:50 BS>PD", [736, 118], [760, 90], [783, 90]), light("50:50 BS>PD", [736, 118], [760, 146], [783, 146]), wire("PD>minus", "none", [809, 90], [843, 90], [843, 108]), wire("PD>minus", "none", [809, 146], [843, 146], [843, 128]),
  wire("minus>ADC", "end", [853, 118], [866, 118], [866, 203]), wire("ADC>computer", "end", [604, 226], [500, 226]), wire("FPGA>computer", "end", [538, 326], [538, 238], [500, 238]),
  light("LO>BS", [368, 322], [384, 322], [401, 340]), light("vacuum>BS", [368, 358], [384, 358], [401, 340]), light("BS>PD", [419, 340], [434, 320], [444, 320]), light("BS>PD", [419, 340], [434, 360], [444, 360]),
  wire("PD>minus", "none", [470, 320], [492, 320], [492, 330]), wire("PD>minus", "none", [470, 360], [492, 360], [492, 350]), wire("minus>FPGA", "none", [502, 340], [514, 340]),
];
/** The steps in which two links of one name are lit apart: the QRNG's detectors and the receiver's. */
export const linkIsLit = (l: SetupLink, lights: readonly string[]): boolean => {
  if (!lights.includes(l.name)) return false;
  return l.name !== "PD>minus" || (l.ps[0][0] < 600) === lights.includes("minus>FPGA");
};
