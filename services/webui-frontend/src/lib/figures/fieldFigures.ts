import type { FlowFigure, FlowLink, FlowPart } from "./flowFigures";
import type { P } from "../../components/archParts";
import type { ReplayStep } from "../replay/replay";

/** The set-ups of two published experiments over fibre in the field, arranged as printed; the numbers are in lib/sim/fieldExperiments.ts. */
export type Field = "shared" | "campus";
const at = (name: string, node: string, kind: FlowPart["kind"], x: number, y: number, w: number, h: number): FlowPart => ({ name, node, kind, x, y, w, h });
const link = (name: string, heads: FlowLink["heads"], kind: FlowLink["kind"], ...ps: P[]): FlowLink => ({ name, heads, kind, ps });

const taggers = (from: number, to: number) => [62, 72, 82, 92].map((y) => link("polarization analyzer>time tagger", "end", "step", [from, y], [to, y]));
/** arXiv:2612.12793v1, Fig. 1. */
const shared: FlowFigure = {
  W: 1000, H: 306, loops: [], frames: [{ label: "Alice", x: 10, y: 26, w: 489, h: 272 }, { label: "Bob", x: 685, y: 26, w: 305, h: 272 }],
  parts: [
    at("source", "Alice", "box", 80, 85, 74, 42), at("polarization analyzer", "Alice", "box", 300, 77, 110, 56), at("time tagger", "Alice", "box", 440, 77, 70, 56),
    at("MPC", "Alice", "controller", 400, 160, 56, 26), at("WDM", "Alice", "joins", 468, 186, 20, 92), at("transceiver", "Alice", "box", 131, 236, 92, 84), at("VOA", "Alice", "attenuator", 213, 215, 30, 30), at("CIR", "Alice", "circulator", 275, 215, 28, 28),
    at("WDM", "Bob", "parts", 716, 186, 20, 92), at("time tagger", "Bob", "box", 740, 77, 70, 56), at("polarization analyzer", "Bob", "box", 880, 77, 110, 56),
    at("filters", "Bob", "filters", 808, 160, 40, 44), at("CIR", "Bob", "circulatorBack", 771, 215, 28, 28), at("VOA", "Bob", "attenuator", 827, 215, 30, 30), at("transceiver", "Bob", "box", 910, 236, 92, 84),
  ],
  links: [
    link("586 nm", "end", "light", [117, 80], [244, 80]), link("1310 nm", "end", "light", [80, 106], [80, 134], [318, 134], [326, 160], [372, 160]), link("MPC>WDM", "none", "light", [428, 160], [458, 160]),
    ...taggers(355, 404), ...taggers(825, 776),
    link("transceiver>VOA", "end", "key", [177, 215], [198, 215]), link("VOA>CIR", "none", "key", [228, 215], [261, 215]), link("CIR>transceiver", "end", "key", [275, 229], [262, 260], [178, 260]), link("CIR>WDM", "both", "key", [289, 215], [458, 215]),
    link("transceiver>VOA", "end", "key", [864, 215], [842, 215]), link("VOA>CIR", "none", "key", [812, 215], [785, 215]), link("CIR>transceiver", "end", "key", [771, 229], [784, 260], [863, 260]), link("WDM>CIR", "none", "key", [726, 215], [757, 215]),
    link("Ethernet", "end", "step", [85, 236], [34, 236]), link("Ethernet", "end", "step", [956, 236], [984, 236]),
    link("WDM>WDM", "none", "light", [478, 186], [706, 186]),
    link("WDM>filters", "end", "light", [726, 160], [788, 160]), link("filters>polarization analyzer", "end", "light", [828, 160], [964, 160], [974, 150], [974, 77], [936, 77]),
  ],
};

const bobArm = (y: number, at: number): FlowLink[] => [link("BS>PC", "none", "light", [600, 104], [622, y], [661, y]), link("PC>PBS", "none", "light", [717, y], [at - 22, y])];
const CLICKS = [[56, 1], [104, 2], [156, 3]] as const;
/** arXiv:2611.41427v1, Fig. 3, without its legend. Both computers are called PC there, as is each polarization controller. */
const campus: FlowFigure = {
  W: 1000, H: 500, loops: [], frames: [{ label: "Alice", x: 10, y: 24, w: 372, h: 470 }, { label: "Bob", x: 538, y: 24, w: 452, h: 470 }],
  parts: [
    at("laser", "Alice", "laser", 74, 104, 62, 34), at("Intensity modulator", "Alice", "box", 184, 104, 90, 40), at("Circ", "Alice", "circulatorBack", 282, 104, 28, 28), at("VOA", "Alice", "attenuator", 344, 104, 30, 30),
    at("PC", "Alice", "controller", 282, 152, 56, 26), at("PBS", "Alice", "box", 282, 200, 44, 24), at("Phase modulator", "Alice", "box", 218, 286, 90, 40), at("delay", "Alice", "delay", 340, 286, 26, 34),
    at("computer", "Alice", "computer", 72, 330, 92, 74), at("Function Generator", "Alice", "box", 184, 436, 90, 40), at("SFP", "Alice", "box", 326, 388, 50, 24),
    at("fibre", "fibre", "spool", 460, 104, 58, 44),
    at("BS", "Bob", "box", 580, 104, 40, 24), at("PC", "Bob", "controller", 689, 80, 56, 26), at("PBS", "Bob", "box", 754, 80, 44, 24), at("PC", "Bob", "controller", 689, 142, 56, 26), at("PBS", "Bob", "box", 754, 142, 44, 24),
    ...CLICKS.flatMap(([y]) => [at("PC", "Bob", "controller", 844, y, 56, 26), at("detector", "Bob", "detector", 916, y, 28, 28)]),
    at("Time Tagger", "Bob", "box", 634, 268, 98, 30), at("SFP", "Bob", "box", 612, 388, 50, 24), at("computer", "Bob", "computer", 618, 452, 92, 74),
  ],
  links: [
    link("laser>Intensity modulator", "none", "light", [105, 104], [139, 104]), link("Intensity modulator>Circ", "none", "light", [229, 104], [268, 104]), link("Circ>VOA", "none", "light", [296, 104], [329, 104]), link("VOA>fibre", "none", "light", [359, 104], [431, 104]),
    link("Circ>PC", "none", "light", [282, 118], [282, 139]), link("into the loop", "none", "light", [282, 165], [282, 188]),
    link("PBS>Phase modulator", "none", "key", [274, 212], [218, 240], [218, 266]), link("PBS>delay", "none", "key", [290, 212], [346, 240], [346, 270]), link("Phase modulator>delay", "none", "key", [218, 306], [218, 334], [250, 352], [314, 352], [346, 334], [346, 302]),
    link("Function Generator>laser", "none", "step", [148, 416], [148, 216], [24, 216], [24, 104], [43, 104]), link("Function Generator>Intensity modulator", "none", "step", [160, 416], [160, 124]), link("Function Generator>Phase modulator", "none", "step", [196, 416], [196, 306]),
    link("trigger>SFP", "none", "step", [148, 388], [301, 388]), link("computer>Function Generator", "none", "step", [72, 368], [72, 436], [139, 436]),
    link("SFP>SFP", "none", "message", [351, 384], [587, 384]), link("SFP>SFP", "none", "message", [587, 392], [351, 392]),
    link("fibre>BS", "none", "light", [489, 104], [560, 104]), ...bobArm(80, 754), ...bobArm(142, 754),
    link("PBS>PC", "none", "light", [776, 80], [794, 56], [816, 56]), link("PBS>PC", "none", "light", [776, 80], [794, 104], [816, 104]), link("PBS>PC", "none", "light", [776, 142], [794, 156], [816, 156]), link("unused output", "none", "light", [776, 142], [792, 126]),
    ...CLICKS.flatMap(([y, i]) => [link("PC>detector", "none", "light", [872, y], [902, y]), link("detector>Time Tagger", "none", "step", [930, y], [980 - 12 * i, y], [980 - 12 * i, 226 - 12 * i], [668 - 16 * i, 226 - 12 * i], [668 - 16 * i, 253])]),
    link("SFP>Time Tagger", "none", "step", [628, 376], [628, 283]), link("Time Tagger>computer", "none", "step", [683, 268], [786, 268], [786, 452], [664, 452]),
  ],
};
export const FIELD_FIGURES: Record<Field, FlowFigure> = { shared, campus };

const step = (label: string, text: string, ...lights: string[]): ReplayStep => ({ label, text, lights });
export const FIELD_STEPS: Record<Field, readonly ReplayStep[]> = {
  shared: [
    step("Two photons at once", "The source makes a pair in the state |Φ⁺⟩ = (|HH⟩ + |VV⟩)/√2: neither photon has a polarization of its own, and the two are found alike whenever both are measured in the same one of the two bases. The one at 586 nm stays with Alice, the one at 1310 nm is for Bob.", "586 nm", "1310 nm"),
    step("Into one fibre", "A motorized controller (MPC) undoes what the fibre does to the polarization. A multiplexer (WDM) then joins the photon with the 1550 nm light of an ordinary optical link, Alice sending hers about as weak as that link allows.", "MPC>WDM", "transceiver>VOA", "VOA>CIR", "CIR>WDM"),
    step("29.5 km together", "The photon goes one way and the ordinary light both ways. A little of the 1550 nm light scatters in the glass and comes out at 1310 nm (Raman scattering). It has the photon's colour, so not all of it can be filtered out.", "WDM>WDM"),
    step("Apart again", "The second multiplexer sends the two colours their own ways. Filters keep only a narrow band around the photon's colour.", "WDM>filters", "filters>polarization analyzer", "WDM>CIR", "CIR>transceiver"),
    step("A click, with its time", "Each side picks one of two bases by chance, splits by polarization onto four detectors, and writes down when each of them clicked.", "polarization analyzer>time tagger"),
    step("Which clicks belong together", "Times and bases go over the ordinary link in the same fibre. Two clicks within 0.75 ns count as a pair. Dark counts and scattered light make some pairs by chance, and half of those are errors.", "Ethernet"),
  ],
  campus: [
    step("A weak pulse", "15 million times a second the laser makes a pulse. The intensity modulator makes it brighter, a signal, or dimmer, a decoy.", "laser>Intensity modulator", "Function Generator>laser", "Function Generator>Intensity modulator", "computer>Function Generator"),
    step("Into the loop", "The circulator sends it down. A controller (PC) turns its polarization halfway between horizontal and vertical, so that the splitter (PBS) sends half of it each way round the loop.", "Intensity modulator>Circ", "Circ>PC", "into the loop"),
    step("A polarization by two phases", "The halves pass the phase modulator at different times and get different phases. Joined again they are one pulse, polarized |D⟩, |A⟩ or |R⟩ by the difference.", "PBS>Phase modulator", "PBS>delay", "Phase modulator>delay", "Function Generator>Phase modulator"),
    step("Out to the campus", "The pulse goes back up, and the circulator sends it on through an attenuator (VOA). Behind it a signal has 0.264 photons on average, a decoy 0.096. The fibre goes to another building of the campus and back, once to four times: Alice and Bob stand in the same laboratory.", "Circ>VOA", "VOA>fibre", "fibre>BS"),
    step("A basis by chance", "A splitter (BS) sends each photon to one of two analyzers: the upper one for the key, the lower one to look for an eavesdropper.", "BS>PC", "PC>PBS"),
    step("A click", "Behind the PBS the photon takes one of two fibres, by its polarization, and one of three detectors clicks. The fourth fibre has no detector: three are enough for this protocol.", "PBS>PC", "unused output", "PC>detector", "detector>Time Tagger"),
    step("The clock and the talk", "A separate pair of fibres carries the clock and the public discussion. With the discussion both computers turn their records into the same key.", "trigger>SFP", "SFP>SFP", "SFP>Time Tagger", "Time Tagger>computer"),
  ],
};
