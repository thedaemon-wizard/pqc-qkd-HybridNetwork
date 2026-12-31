import type { FlowFigure, FlowLink, FlowPart } from "./flowFigures";
import type { P } from "../../components/archParts";
import type { ReplayStep } from "../replay/replay";

/** The experiment with eight users: Hajomer et al., Light: Science & Applications 13, 291 (2024), Fig. 4, flat instead of in perspective, without its four fibre connectors. */
const at = (name: string, node: string, kind: FlowPart["kind"], x: number, y: number, w: number, h: number): FlowPart => ({ name, node, kind, x, y, w, h });
const light = (name: string, ...ps: P[]): FlowLink => ({ name, heads: "none", kind: "light", ps });
const wire = (name: string, ...ps: P[]): FlowLink => ({ name, heads: "none", kind: "step", ps });
export const EIGHT_USERS_FIGURE: FlowFigure = {
  W: 960, H: 480, loops: [],
  frames: [{ label: "Provider", x: 8, y: 118, w: 430, h: 240 }, { label: "User 1", x: 454, y: 204, w: 264, h: 262 }],
  parts: [
    at("CW laser", "Provider", "laser", 54, 318, 74, 36), at("IQ Modulator", "Provider", "box", 180, 318, 100, 34), at("ABC", "Provider", "box", 164, 236, 46, 28), at("VOA", "Provider", "box", 236, 188, 46, 28), at("FI", "Provider", "box", 300, 150, 36, 28),
    at("CLK", "Provider", "box", 358, 176, 46, 28), at("DAC", "Provider", "box", 318, 296, 46, 28), at("computer", "Provider", "computer", 386, 246, 92, 74),
    at("fibre", "line", "spool", 560, 60, 58, 44), at("Splitter 1:8", "signal", "box", 660, 86, 92, 30), at("fibre", "user 1", "spool", 692, 144, 58, 44), at("fibre", "user 8", "spool", 786, 86, 58, 44), at("User 8", "User 8", "box", 884, 152, 80, 34),
    at("PC", "User 1", "controller", 668, 238, 56, 26), at("coupler", "User 1", "splitter", 660, 336, 18, 9), at("BD", "User 1", "box", 612, 420, 56, 34), at("ADC", "User 1", "box", 566, 328, 46, 28), at("computer", "User 1", "computer", 506, 414, 92, 74),
    at("Splitter 1:8", "local oscillator", "box", 896, 292, 92, 30), at("CW laser", "local oscillator", "laser", 880, 420, 74, 36),
  ],
  links: [
    light("CW laser>IQ Modulator", [91, 318], [130, 318]), light("IQ Modulator>ABC", [212, 301], [212, 236], [187, 236]), wire("ABC>IQ Modulator", [152, 250], [152, 301]), light("ABC>VOA", [164, 222], [164, 188], [213, 188]), light("VOA>FI", [259, 188], [270, 188], [270, 150], [282, 150]),
    light("FI>fibre", [318, 150], [420, 60], [529, 60]), light("fibre>Splitter 1:8", [589, 60], [600, 60], [600, 86], [614, 86]), light("Splitter 1:8>fibre", [644, 101], [644, 144], [661, 144]), light("Splitter 1:8>fibre", [706, 86], [755, 86]),
    light("fibre>PC", [721, 144], [738, 144], [738, 238], [696, 238]), { ...light("fibre>User 8", [815, 86], [884, 86], [884, 134]), heads: "end" }, light("PC>coupler", [668, 251], [668, 331]),
    light("CW laser>Splitter 1:8", [896, 402], [896, 307]), light("Splitter 1:8>coupler", [850, 292], [700, 292], [700, 340], [669, 340]), { ...light("Splitter 1:8>User 8", [896, 277], [896, 170]), heads: "end" },
    light("coupler>BD", [651, 334], [622, 334], [622, 403]), light("coupler>BD", [651, 340], [634, 340], [634, 403]), wire("BD>ADC", [596, 403], [596, 366], [566, 366], [566, 342]), wire("ADC>computer", [543, 328], [506, 328], [506, 377]),
    wire("CLK>ADC", [381, 176], [446, 176], [446, 296], [566, 296], [566, 314]), wire("CLK>DAC", [335, 176], [326, 176], [326, 282]), wire("computer>DAC", [386, 280], [386, 296], [341, 296]),
    wire("DAC>IQ Modulator", [295, 291], [256, 291], [256, 312], [230, 312]), wire("DAC>IQ Modulator", [295, 301], [264, 301], [264, 324], [230, 324]),
  ],
};

const step = (label: string, text: string, ...lights: string[]): ReplayStep => ({ label, text, lights });
/** The light and the signals in the order in which the paper's "Materials and methods" tells them; each link is lit once. */
export const EIGHT_USERS_STEPS: readonly ReplayStep[] = [
  step("Random numbers become a waveform", "The provider's computer turns pairs of random numbers into pulses, 100 million a second. The converter (DAC) makes the electrical signal of them, around 170 MHz, with a pilot tone at 270 MHz.", "computer>DAC", "DAC>IQ Modulator"),
  step("Onto the light", "The modulator writes the signal beside the frequency of the laser, on one side of it. ABC holds the modulator's bias, VOA sets how strong the pulses are, and the isolator FI lets no light back.", "CW laser>IQ Modulator", "IQ Modulator>ABC", "ABC>IQ Modulator", "ABC>VOA", "VOA>FI"),
  step("Ten kilometres, a splitter, one kilometre", "After 10 km of fibre the splitter divides every pulse among the eight, and each share crosses 1 km more. On average 13.8 dB are lost on the way to one user: of 100 photons about 4 arrive.", "FI>fibre", "fibre>Splitter 1:8", "Splitter 1:8>fibre", "fibre>PC", "fibre>User 8"),
  step("A second laser for all eight", "A laser of its own, about 300 MHz away from the first, is the reference that the users measure against. A second splitter shares it among them: the authors had no eight lasers. In a network each user would have one.", "CW laser>Splitter 1:8", "Splitter 1:8>coupler", "Splitter 1:8>User 8"),
  step("The beat of the two", "The polarization controller (PC) turns the arriving light to match the second laser. The two are mixed half and half, and the balanced detector (BD) reads the difference of the two outputs.", "PC>coupler", "coupler>BD"),
  step("Back to numbers", "The converter (ADC) takes a billion samples a second, in step with the provider's by a 10 MHz clock. With the pilot tone's phase the user's computer finds the symbols again. All eight do this at the same time.", "BD>ADC", "ADC>computer", "CLK>ADC", "CLK>DAC"),
];
