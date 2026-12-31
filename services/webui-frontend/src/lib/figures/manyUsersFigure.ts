import type { FlowFigure, FlowLink, FlowPart } from "./flowFigures";
import type { P } from "../../components/archParts";
import type { ReplayStep } from "../replay/replay";

/** One provider, a passive splitter and its users: Hajomer et al., Light: Science & Applications 13, 291 (2024), Fig. 1a, flat instead of in perspective, its parts in the same order across and down. */
const at = (name: string, node: string, kind: FlowPart["kind"], x: number, y: number, w: number, h: number): FlowPart => ({ name, node, kind, x, y, w, h });
const link = (name: string, heads: FlowLink["heads"], kind: FlowLink["kind"], ...ps: P[]): FlowLink => ({ name, heads, kind, ps });
export const MANY_USERS_FIGURE: FlowFigure = {
  W: 1000, H: 436, loops: [], frames: [],
  parts: [
    at("computer", "Provider", "computer", 76, 312, 92, 74), at("laser", "Provider", "laser", 170, 402, 62, 34), at("Modulation", "Provider", "box", 330, 360, 100, 40),
    at("Splitter 1:N", "between", "box", 474, 296, 104, 40), at("Eavesdropper", "Eve", "oval", 250, 104, 124, 38),
    at("Heterodyne", "user 1", "box", 560, 160, 96, 36), at("computer", "user 1", "computer", 700, 66, 92, 74),
    at("Heterodyne", "user 2", "box", 716, 226, 96, 36), at("computer", "user 2", "computer", 838, 146, 92, 74),
    at("Heterodyne", "user N", "box", 850, 340, 96, 36), at("computer", "user N", "computer", 946, 268, 92, 74),
  ],
  links: [
    link("computer>laser", "end", "step", [76, 349], [76, 402], [139, 402]), link("computer>Modulation", "end", "step", [122, 312], [330, 312], [330, 340]),
    link("laser>Modulation", "none", "light", [201, 402], [240, 402], [240, 360], [280, 360]), link("Modulation>Splitter", "none", "light", [380, 360], [401, 360], [401, 296], [422, 296]),
    link("Splitter>user 1", "none", "light", [474, 276], [474, 160], [512, 160]), link("Splitter>user 2", "none", "light", [526, 290], [600, 290], [600, 226], [668, 226]), link("Splitter>user N", "none", "light", [526, 304], [660, 304], [660, 340], [802, 340]),
    link("Heterodyne>computer", "end", "step", [608, 152], [654, 92]), link("Heterodyne>computer", "end", "step", [764, 218], [792, 176]), link("Heterodyne>computer", "end", "step", [898, 330], [912, 305]),
    link("authenticated channel", "none", "message", [50, 275], [50, 14], [700, 14], [700, 29]), link("authenticated channel", "none", "message", [700, 14], [838, 14], [838, 109]), link("authenticated channel", "none", "message", [838, 14], [946, 14], [946, 231]),
    link("Eve>fibre to the splitter", "none", "key", [250, 123], [250, 250], [396, 250], [396, 328]), link("Eve>fibre to a user", "none", "key", [312, 104], [430, 104], [430, 212], [468, 212]),
    link("Eve>fibre to a user", "none", "key", [430, 212], [430, 238], [594, 238]), link("Eve>fibre to a user", "none", "key", [430, 238], [430, 262], [654, 262], [654, 318]),
  ],
};

const step = (label: string, text: string, ...lights: string[]): ReplayStep => ({ label, text, lights });
const END = "After error correction and privacy amplification every user for whom key is left has one of their own, all from the same pulses. ";
/** One pulse, from the laser to the keys. `trust`: whether users trust those before them. */
const steps = (trust: boolean): readonly ReplayStep[] => [
  step("One pulse, two random numbers", "The provider's computer draws two random numbers, and the modulator writes them on a weak pulse of the laser. Together they set how strong it is and at what phase.", "computer>laser", "computer>Modulation", "laser>Modulation"),
  step("The same pulse to everybody", "A passive splitter, which needs no electricity, divides the light: every user gets an equal share of every pulse. Nothing is switched and nobody waits for a turn.", "Modulation>Splitter", "Splitter>user 1", "Splitter>user 2", "Splitter>user N"),
  step("Everybody measures", "Each user measures both numbers of the share that arrives. What they read differs from user to user, because each measurement has quantum noise of its own.", "Heterodyne>computer"),
  step("What Eve may hold", trust ? "All light lost in the fibre and all noise added there count as the eavesdropper's. What the detectors themselves lose and add does not: they are trusted. The first user also counts the shares of all other users to her; the second trusts the first, the third trusts the first two, and so on."
    : "All light lost in the fibre and all noise added there count as the eavesdropper's. What the detectors themselves lose and add does not: they are trusted. Each user also counts the shares of all other users to her, as if they worked with her.", "Eve>fibre to the splitter", "Eve>fibre to a user"),
  step("One key for each user", `Every user talks with the provider over the ordinary, authenticated channel. ${END}${trust ? "Neither the eavesdropper nor the users who come later know it. Against the users before them it rests on trust." : "Neither the eavesdropper nor any other user knows it."}`, "authenticated channel"),
];
const TRUST = steps(true), ALONE = steps(false);
export const manyUsersSteps = (trust: boolean): readonly ReplayStep[] => (trust ? TRUST : ALONE);
/** What each step lights: the same with and without trust. */
export const MANY_USERS_LIGHTS: readonly (readonly string[])[] = ALONE.map((s) => s.lights);
