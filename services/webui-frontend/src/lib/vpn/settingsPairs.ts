import type { FlowFigure, FlowPart } from "../figures/flowFigures";
import type { ReplayStep } from "../replay/replay";
import record from "./settingsPairs.json";

/**
 * What two strongSwan gateways agree on, for seven ways to write their proposals. The record is measured by
 * tools/tunnel-end/settings_pairs.py; `agree` chooses as strongSwan 6.2.0 does (proposal_select and select_algo in
 * src/libstrongswan/crypto/proposal/proposal.c) and must give the record for all 49 pairs (checklist row 4.7.16).
 */
export const SETTINGS_RECORD = record;
export type Setting = keyof typeof record.settings;
export const SETTINGS = Object.keys(record.settings) as Setting[];
/** Which key exchange IKE took; which one new keys came from, for the tunnel and for IKE itself, when the end that started asked for them and when the other did. */
export interface Outcome { ike: string | null; renewed: string[] | null; ike_renewed: string[] | null }
export const measured = (starts: Setting, answers: Setting): Outcome => {
  const { ike, renewed, ike_renewed } = record.pairs.find((p) => p.starts === starts && p.answers === answers)!;
  return { ike, renewed, ike_renewed };
};

/** From strongSwan's default to ML-KEM required on both ends, one gateway at a time. In the record every step has a tunnel that gets new keys, whoever starts and whoever asks. */
export const UPGRADE: readonly (readonly [Setting, Setting])[] = [
  ["strongSwan's default", "strongSwan's default"], ["ML-KEM, then the default", "strongSwan's default"], ["ML-KEM, then the default", "ML-KEM, then the default"],
  ["ML-KEM required", "ML-KEM, then the default"], ["ML-KEM required", "ML-KEM required"],
];

export type Stage = "IKE" | "tunnel";
const STAGES: Stage[] = ["IKE", "tunnel"];
/** One proposal: the first key exchanges it allows, in its order, and the additional ones after it (RFC 9370); `more` is null where it has none. */
export interface Offer { name: string; ke: readonly string[]; more: readonly string[] | null }
const NAMES: Record<string, string> = { x25519: "X25519", ke1_mlkem768: "ML-KEM-768", ke1_none: "none" };
export function offers(setting: Setting, stage: Stage): Offer[] {
  const { proposals, esp_proposals } = record.settings[setting], line = stage === "IKE" ? proposals : esp_proposals;
  return (line ?? "default").split(", ").map((p) => {
    // For the tunnel the default also allows no exchange at all. It has no additional exchange, so no ML-KEM.
    if (p === "default") return { name: "strongSwan's default", ke: [...record.default_order, ...(stage === "tunnel" ? ["none"] : [])], more: null };
    const named = (first: boolean) => p.split("-").filter((t) => t in NAMES && t.startsWith("ke1_") !== first).map((t) => NAMES[t]), ke = named(true), more = named(false);
    return { name: !ke.length ? "no key exchange" : more.length ? `${ke.join(" or ")}, then ${more.join(" or ")}` : ke.join(" or "), ke: ke.length ? ke : ["none"], more: more.length ? more : null };
  });
}

/** One comparison: which of the answerer's proposals with which of the starter's, and what fits or why nothing does. */
export interface Tried { own: number; theirs: number; chosen: string | null; why: string }
/**
 * The one that answers goes through its own proposals in order, and for each through the other's. The first that fits is taken.
 * shortcut: compares key exchanges alone, since all seven settings have a cipher in common; lines with other ciphers need the rest of select_algos.
 */
export function agree(starts: readonly Offer[], answers: readonly Offer[]): Tried[] {
  const tried: Tried[] = [];
  for (const [own, a] of answers.entries()) for (const [theirs, b] of starts.entries()) {
    const ke = a.ke.find((x) => b.ke.includes(x)), alone = a.more && b.more ? null : a.more ?? b.more ?? ["none"];
    // An additional exchange that one end alone lists fits only where that end also allows none.
    const more = alone ? alone.find((x) => x === "none") : a.more!.find((x) => b.more!.includes(x));
    const chosen = ke && more ? (more === "none" ? ke : `${ke} + ${more}`) : null;
    tried.push({ own, theirs, chosen, why: chosen ? "" : !ke ? `only ${a.ke.includes("none") ? "hers" : "his"} asks for an exchange at all` : `only ${a.more ? "his" : "hers"} asks for ML-KEM-768` });
    if (chosen) return tried;
  }
  return tried;
}
const compared = (stage: Stage, starts: Setting, answers: Setting) => agree(offers(starts, stage), offers(answers, stage));
/** Whoever asks for new keys starts that exchange, and the other chooses. */
export function modelled(starts: Setting, answers: Setting): Outcome {
  const taken = (stage: Stage, a: Setting, b: Setting) => compared(stage, a, b).at(-1)!.chosen, ike = taken("IKE", starts, answers);
  const both = (stage: Stage) => (ike ? [taken(stage, starts, answers) ?? "refused", taken(stage, answers, starts) ?? "refused"] : null);
  return { ike, renewed: both("tunnel"), ike_renewed: both("IKE") };
}

/** An outcome in a word for the table, and in a sentence. Alice asks for the new keys, unless it says that Bob does. */
export function meaning({ ike, renewed }: Outcome): { word: string; tone: "good" | "weak" | "bad"; text: string } {
  if (!ike || !renewed) return { word: "refused", tone: "bad", text: "They do not connect: no proposal fits. What becomes of the traffic without a tunnel is the next section." };
  const [later, ifBob] = renewed;
  const turned = ifBob === later ? "" : ` If Bob asks for the new keys, Alice chooses, and they come from ${ifBob}${ike.includes("ML-KEM") ? " and from IKE's own secret, so the first ML-KEM exchange still protects them" : ""}.`;
  const weak = !ike.includes("ML-KEM"), how = weak ? `They connect by ${ike}, without ML-KEM` : "They connect with ML-KEM";
  if (later === "refused") return { word: "ends", tone: "bad", text: `${how}, and the tunnel works. Its first new keys are refused, about an hour later, and when the old ones expire it is gone. What becomes of the traffic then is the next section.` };
  if (weak) return { word: ike, tone: "weak", text: `${how}, and swanctl reports success. Whoever records what is sent under those keys can read it once that exchange is broken.${turned}` };
  if (!later.includes("ML-KEM")) return { word: `ML-KEM, then ${later}`, tone: "good", text: `${how}. New keys for the tunnel come from ${later} and from IKE's own secret (RFC 7296, section 2.17), so the ML-KEM exchange protects them as well.` };
  return { word: "ML-KEM", tone: "good", text: `${how}, and new keys for the tunnel come from an ML-KEM exchange of their own.${turned}` };
}

/** `tried`: the comparisons made up to this step, the last of which is the step's own when `lights` names it. */
export interface PairStep extends ReplayStep { tried: Record<Stage, Tried[]> }
const link = (stage: Stage, t: Tried) => `${stage} ${t.theirs}-${t.own}`;
export function pairSteps(starts: Setting, answers: Setting): PairStep[] {
  const all = { IKE: compared("IKE", starts, answers), tunnel: compared("tunnel", starts, answers) }, { ike, renewed } = modelled(starts, answers);
  const which = (i: number, of: number) => (of < 2 ? "" : i ? "second " : "first ");
  const steps = (stage: Stage): PairStep[] => all[stage].map((t, k) => {
    const pair = `his ${which(t.own, offers(answers, stage).length)}proposal with her ${which(t.theirs, offers(starts, stage).length)}${offers(starts, stage).length < 2 ? "only " : ""}one`;
    return { label: t.chosen ? "It fits" : "It does not fit", text: `Bob compares ${pair}: ${t.chosen ? `both allow ${t.chosen === "none" ? "new keys without an exchange" : t.chosen}, and he takes it` : t.why}.`, lights: [link(stage, t)], tried: { IKE: stage === "IKE" ? all.IKE.slice(0, k + 1) : all.IKE, tunnel: stage === "IKE" ? [] : all.tunnel.slice(0, k + 1) } };
  });
  const told = (label: string, text: string, tunnel: Tried[], IKE = all.IKE): PairStep => ({ label, text, lights: [], tried: { IKE, tunnel } });
  return [
    told("Alice offers", "Alice starts, and sends her proposals for IKE in her order. Bob goes through his own in his order, and takes the first that fits one of hers.", [], []), ...steps("IKE"),
    ...(!ike ? [told("Refused", "Bob answers NO_PROPOSAL_CHOSEN, and there is no tunnel.", [])] : [
      told("The tunnel is new", `IKE has used ${ike}, and the tunnel's first keys come from it. The key exchanges in the tunnel's own proposals are compared when new keys are due, by default after about an hour; for a second tunnel of the same connection, at once. Here Alice asks for them.`, []),
      ...steps("tunnel"), ...(renewed![0] === "refused" ? [told("Refused", "Bob answers NO_PROPOSAL_CHOSEN. Alice asks again until the old keys expire, and then the tunnel is gone.", all.tunnel)] : [])]),
  ];
}

const X = { Alice: 180, Bob: 680 } as const, HALF = 156, Y: Record<Stage, number> = { IKE: 24, tunnel: 172 };
const at = (stage: Stage, i: number, of: number) => Y[stage] + (of < 2 ? 58 : 32 + i * 52);
/** The proposals of both ends, IKE's above and the tunnel's below, and the comparisons made so far. */
export function pairsFigure(starts: Setting, answers: Setting, step: PairStep | null): FlowFigure {
  const ends = [["Alice", starts], ["Bob", answers]] as const;
  return {
    W: 860, H: 300, loops: [],
    frames: STAGES.flatMap((stage) => ends.map(([who]) => ({ label: `${who}'s ${stage === "IKE" ? "proposals" : "esp_proposals"}`, x: X[who] - 166, y: Y[stage], w: 332, h: 116 }))),
    parts: STAGES.flatMap((stage) => ends.flatMap(([who, setting]) => offers(setting, stage).map((o, i, a): FlowPart => ({ node: `${who}, ${stage}`, name: o.name, kind: "box", x: X[who], y: at(stage, i, a.length), w: 2 * HALF, h: 42 })))),
    links: STAGES.flatMap((stage) => (step?.tried[stage] ?? []).map((t, k, all) => {
      const from = at(stage, t.theirs, offers(starts, stage).length), to = at(stage, t.own, offers(answers, stage).length);
      return { name: link(stage, t), kind: "step", heads: "none", ps: [[X.Alice + HALF, from], [X.Bob - HALF, to]], state: t.chosen ? "closed" : "open", label: k === all.length - 1 ? { x: 430, y: from === to ? from - 10 : Y[stage] + 4, text: t.chosen ? `fits: ${t.chosen === "none" ? "no exchange" : t.chosen}` : "does not fit" } : undefined };
    })),
  };
}
