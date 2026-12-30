import type { FlowFigure, FlowLink, FlowPart } from "./flowFigures";
import type { P } from "../../components/archParts";
import type { ReplayStep } from "../replay/replay";

/** The loop of arXiv:1902.10209v1, Fig. 1, arranged as printed: Charlie's laser feeds it, and each half of a pulse runs through both stations before it is back. */
const at = (name: string, node: string, kind: FlowPart["kind"], x: number, y: number, w: number, h: number): FlowPart => ({ name, node, kind, x, y, w, h });
const light = (name: string, ...ps: P[]): FlowLink => ({ name, heads: "none", kind: "light", ps });
export const TWIN_FIGURE: FlowFigure = {
  W: 1000, H: 384, loops: [],
  frames: [{ label: "Charlie, between them", x: 10, y: 46, w: 424, h: 160 }, { label: "Bob", x: 740, y: 26, w: 250, h: 226 }, { label: "Alice", x: 10, y: 240, w: 270, h: 134 }],
  parts: [
    at("laser", "Charlie", "laser", 56, 166, 62, 34), at("IM", "Charlie", "box", 156, 166, 56, 30), at("Att", "Charlie", "attenuator", 238, 166, 30, 30), at("C", "Charlie", "circulatorBack", 312, 166, 28, 28), at("BS", "Charlie", "box", 396, 166, 40, 26),
    at("D0", "Charlie", "detector", 280, 100, 28, 28), at("D1", "Charlie", "detector", 354, 100, 28, 28),
    at("Att", "Bob side", "attenuator", 500, 112, 30, 30), at("fibre", "Bob side", "spool", 600, 86, 58, 44),
    at("PC1", "Bob", "controller", 840, 64, 56, 26), at("IM", "Bob", "box", 843, 112, 72, 34), at("PM", "Bob", "box", 846, 166, 72, 40), at("PC2", "Bob", "controller", 850, 220, 56, 26),
    at("fibre", "between", "spool", 780, 318, 58, 44),
    at("PC2", "Alice", "controller", 224, 350, 56, 26), at("PM", "Alice", "box", 108, 344, 72, 40), at("IM", "Alice", "box", 112, 288, 72, 34), at("PC1", "Alice", "controller", 226, 292, 56, 26),
    at("fibre", "Alice side", "spool", 364, 278, 58, 44), at("Att", "Alice side", "attenuator", 500, 244, 30, 30),
  ],
  links: [
    light("laser>IM", [87, 166], [128, 166]), light("IM>Att", [184, 166], [223, 166]), light("Att>C", [253, 166], [298, 166]), light("C>BS", [326, 166], [376, 166]),
    light("C>D0", [308, 153], [284, 114]), light("BS>D1", [380, 153], [358, 114]),
    light("BS>Att, Bob side", [416, 160], [446, 112], [485, 112]), light("Att>fibre, Bob side", [515, 112], [571, 90]), light("fibre>Bob", [629, 86], [700, 64], [812, 64]),
    light("PC1>IM, Bob", [868, 64], [902, 64], [902, 112], [879, 112]), light("IM>PM, Bob", [807, 112], [782, 112], [782, 166], [810, 166]), light("PM>PC2, Bob", [882, 166], [908, 166], [908, 220], [878, 220]),
    light("Bob>fibre", [822, 220], [780, 220], [780, 296]), light("fibre>Alice", [751, 318], [640, 350], [252, 350]),
    light("PC2>PM, Alice", [196, 350], [144, 346]), light("PM>IM, Alice", [72, 346], [46, 346], [46, 288], [76, 288]), light("IM>PC1, Alice", [148, 288], [198, 292]),
    light("Alice>fibre", [254, 292], [335, 280]), light("fibre>Att, Alice side", [393, 278], [556, 278], [556, 244], [515, 244]), light("Att>BS, Alice side", [485, 244], [446, 244], [440, 190], [414, 179]),
  ],
};
const OUT = ["BS>Att, Bob side", "Att>fibre, Bob side", "fibre>Bob"], IN_BOB = ["PC1>IM, Bob", "IM>PM, Bob", "PM>PC2, Bob"], BETWEEN = ["Bob>fibre", "fibre>Alice"], IN_ALICE = ["PC2>PM, Alice", "PM>IM, Alice", "IM>PC1, Alice"], HOME = ["Alice>fibre", "fibre>Att, Alice side", "Att>BS, Alice side"];

export interface TwinStep extends ReplayStep { /** Links along which the light goes against the way they are drawn. */ against: readonly string[] }
const step = (label: string, text: string, lights: readonly string[], against: readonly string[] = []): TwinStep => ({ label, text, lights: [...lights], against });
/** One pulse, from Charlie's laser to a click, where Alice and Bob chose the same bit or not. */
const steps = (same: boolean): readonly TwinStep[] => [
  step("A pulse from the middle", "Charlie's laser makes a pulse, and an attenuator (Att) dims it. It passes a circulator (C), and a splitter (BS) sends half of it each way round one loop of fibre. Alice and Bob thus use light of the same laser. In a real network each would have a laser of their own, kept in step with the other's.", ["laser>IM", "IM>Att", "Att>C", "C>BS"]),
  step("One half to Alice", "It goes through Bob's station, where nothing is done to it, and on over 7 km of fibre to Alice.", [...OUT, ...IN_BOB, ...BETWEEN]),
  step("The other half to Bob", "It takes the same way in the other direction, through Alice's station, where nothing is done to it. Whatever the fibre does to one half it does to the other too: that keeps the two in step.", [...HOME, ...IN_ALICE, ...BETWEEN], [...HOME, ...IN_ALICE, ...BETWEEN]),
  step("Each writes a bit", "Alice's phase modulator (PM) turns the phase of the half that came to her by 0 or by π, Bob's that of the other half. Their intensity modulators (IM) dim each half to about 0.02 photons on average: a signal. For decoys the phase is random and the intensity one of three.", ["Alice:PM", "Alice:IM", "Bob:PM", "Bob:IM"]),
  step("Back to the middle", "Both halves return to Charlie. Together they rarely have a photon. Where one arrives, nobody can tell from whom it came: it tells whether the two phases agree, and for that one photon over half of the way is enough.", [...HOME, ...OUT], OUT),
  step("One of two detectors", same ? "The two phases are the same, so the light leaves the splitter on the side of the circulator. Mostly no detector clicks; when one does, it is D0, but for at most about one in a hundred. Charlie says so in public. He learns that the bits are most likely the same, not what they are."
    : "The two phases are opposite, so the light leaves the splitter on its other side. Mostly no detector clicks; when one does, it is D1, but for at most about one in a hundred. Charlie says so in public, and Bob turns his bit over. Charlie learns that the bits most likely differ, not what they are.", same ? ["C>BS", "C>D0"] : ["BS>D1"], same ? ["C>BS"] : []),
];
const SAME = steps(true), DIFFERENT = steps(false);
export const twinSteps = (same: boolean): readonly TwinStep[] => (same ? SAME : DIFFERENT);
/** The figure with the light of one step going the right way along each link. */
export const twinFigure = (against: readonly string[]): FlowFigure => ({ ...TWIN_FIGURE, links: TWIN_FIGURE.links.map((l) => (against.includes(l.name) ? { ...l, ps: [...l.ps].reverse() } : l)) });
