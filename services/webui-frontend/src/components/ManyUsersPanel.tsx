import { useMemo, useState } from "react";
import { Link } from "react-router";
import { T } from "./archParts";
import EightUsersReplay from "./EightUsersReplay";
import ExportToolbar from "./ExportToolbar";
import { Chart } from "./FieldExperimentsPanel";
import FlowFigureSvg from "./FlowFigureSvg";
import Panel from "./Panel";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { replayLog } from "../lib/replay/replay";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { MANY_USERS_FIGURE, manyUsersSteps } from "../lib/figures/manyUsersFigure";
import { FIGURE_MIN_PX, usePrefersReducedMotion } from "../lib/layout";
import { useDrawn3d } from "../lib/useDrawn3d";
import { DENMARK, DENMARK_REPORTED, denmark, FIG3, keyAfter, manyUsers, shortestRun } from "../lib/sim/cvManyUsers";

/**
 * /qkd-protocols' "One sender, many users" in the continuous-variable view: a passive optical network, redrawn and played step by step, and
 * the key its users get together, by the formula of its authors (lib/sim/cvManyUsers.ts). Checklist row 4.4e.23.
 */
export const MANY_USERS_SVG_ID = "many-users-svg", MANY_USERS_3D_ID = "many-users-3d-figure";
const PAPER = "Hajomer et al., Light: Science & Applications 13, 291 (2024)", URL = "https://doi.org/10.1038/s41377-024-01633-9", PREPRINT = "https://arxiv.org/abs/2402.16044";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 };
const USERS = [2, 4, 8, 16] as const, LOSSES = [0, 1, 2, 3, 4, 5, 6, 8, 10] as const;
const NAMES = [["Provider", 76, 262], ["user 1", 768, 60], ["user 2", 906, 140], ["user N", 946, 324], ["ordinary, authenticated channel", 372, 30]] as const;
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const power = (v: number) => { const e = Math.floor(Math.log10(v)); return <>{(v / 10 ** e).toFixed(1)} × 10<sup>{e}</sup></>; };
const kbit = (v: number): string => v.toFixed(v < 100 ? 1 : 0);
const bits = (v: number): string => (v >= 0.0995 ? v.toFixed(2) : v >= 0.00995 ? v.toFixed(3) : v.toFixed(4));

export const MANY_USERS_CAPTION = "The network of Hajomer et al., Light: Sci. Appl. 13, 291 (2024); an illustration, nothing is measured here";
export const MANY_USERS_LABEL = `One provider and many users behind a passive splitter: the network of ${PAPER}`;
const in3d = () => import("./ManyUsers3dView").then((m) => m.default);
/** The network with the links of one step lit. */
export function ManyUsersFigure({ lights, playing }: { lights: readonly string[]; playing: boolean }) {
  return <FlowFigureSvg id={MANY_USERS_SVG_ID} figure={MANY_USERS_FIGURE} lights={lights} playing={playing} lines={{}} caption={MANY_USERS_CAPTION}
                        label={MANY_USERS_LABEL} over={<>{NAMES.map(([name, x, y]) => <T key={name} x={x} y={y} size={12.5}>{name}</T>)}<T x={904} y={222} size={18}>…</T></>} />;
}

export default function ManyUsersPanel() {
  const [users, setUsers] = useState<number>(8), [loss, setLoss] = useState<number>(2), [trust, setTrust] = useState(false);
  const steps = manyUsersSteps(trust), { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const { host, View, fail, choice } = useDrawn3d(in3d, "The network, drawn"), reduced = usePrefersReducedMotion();
  const at = manyUsers(loss, users, trust), eight = useMemo(denmark, []), other = manyUsers(loss, users, !trust), split = 10 * Math.log10(users);
  const curves = useMemo(() => [false, true].map((t) => { const seen = new Map<number, number>(); return (l: number) => { if (!seen.has(l)) seen.set(l, manyUsers(l, users, t).total); return seen.get(l)!; }; }), [users]);
  const share = 10 ** (-loss / 10) / users, fewest = useMemo(() => shortestRun(share, FIG3), [share]);
  const some = at.each.filter((k) => k > 0), all = `${users} users behind ${loss} dB of fibre`;
  const answer = at.total === 0 ? `With ${all} and the settings below nobody gets a key${trust ? "" : `; ${other.total > 0 ? `if each trusted those before them, all together would get ${bits(other.total)} bits per pulse` : "nor would they if each trusted those before them"}`}.`
    : trust ? `With ${all} all together get ${bits(at.total)} bits per pulse. ${some.length < users ? `${users - some.length} of them get none, and` : `The first gets ${bits(at.each[0])}, and`} the last, who trusts all others, gets ${bits(at.each[users - 1])}.`
      : `With ${all} each user gets ${bits(at.each[0])} bits per pulse and all together ${bits(at.total)}, ${users} times what they would get by taking turns behind the same splitter.`;
  return (
    <Panel title="One sender, many users: a key for each from the same light (model)" style={{ marginBottom: 12 }}>
      <p style={{ ...text, marginTop: 0 }}>
        A fibre network to homes and offices often has one line that a passive splitter divides among many. With continuous variables every user can make a key from every pulse, since each gets a share of the
        light and measures it at once. The price is the splitter&apos;s loss: 3 dB for two users, 12 dB for sixteen.
      </p>
      {choice}
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="one pulse" />
      <div ref={host}>
        {View ? <View motion={reduced ? "still" : state.playing ? "run" : "step"} periodMs={stepMs} stageId={state.cursor < 0 ? null : String(state.cursor)} ticks={state.cursor + 1} onFail={fail} />
          : <ScrollRegion aria-label="The network of one provider and many users, drawn">
            <div style={{ minWidth: FIGURE_MIN_PX, maxWidth: 1000 }}><ManyUsersFigure lights={steps[state.cursor]?.lights ?? []} playing={state.playing} /></div>
          </ScrollRegion>}
      </div>
      <div style={{ display: "flex", gap: 14, flexWrap: "wrap", marginTop: 10 }}>
        <label style={{ ...text, display: "inline-flex", gap: 6, alignItems: "center" }}>Users
          <select aria-label="Number of users" value={users} onChange={(e) => setUsers(Number(e.target.value))}>{USERS.map((n) => <option key={n} value={n}>{n}</option>)}</select></label>
        <label style={{ ...text, display: "inline-flex", gap: 6, alignItems: "center" }}>Loss of the fibre
          <select aria-label="Loss of the fibre, without the splitter" value={loss} onChange={(e) => setLoss(Number(e.target.value))}>{LOSSES.map((l) => <option key={l} value={l}>{l} dB</option>)}</select></label>
        <label style={{ ...text, display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap", maxWidth: "100%" }}>Each user treats the others
          <select aria-label="How each user treats the others" style={{ maxWidth: "100%", minWidth: 0 }} value={trust ? "trust" : "alone"} onChange={(e) => setTrust(e.target.value === "trust")}>
            <option value="alone">as helpers of the eavesdropper</option><option value="trust">as trusted, if they come earlier in the order</option></select></label>
      </div>
      <p role="status" style={{ fontSize: 14, color: colors.textPri, lineHeight: 1.5, margin: "8px 0" }}>{answer}</p>
      {at.total > 0 && <p data-run="" style={{ ...text, margin: "0 0 8px" }}>
        {trust ? "How long a run must be is calculated here only for users who trust nobody."
          : fewest ? <>That is for an endless run. A real one must first bound the noise: with half of its pulses spent on that, a key is left from about {power(fewest)} pulses, {(fewest / DENMARK.pulsesPerS).toPrecision(2)} s at 100 million a
            second. After 10<sup>12</sup> pulses each user has {bits(keyAfter(share, 1e12, FIG3))} bits per pulse.</>
            : <>That is for an endless run. With half of its pulses spent on bounding the noise, not even a run of 10<sup>12</sup> pulses leaves a key.</>}
      </p>}
      <Chart title={`Key per pulse of all ${users} users (bits)`} across={`Loss of the fibre (dB), without the splitter's ${split.toFixed(0)} dB`} log from={0} to={12} ticks={[0, 2, 4, 6, 8, 10, 12]} rows={[1e-4, 1e-3, 1e-2, 1e-1, 1]}
             curve={curves[trust ? 1 : 0]} dashed={curves[trust ? 0 : 1]} chosen={loss} points={[]} />
      <p style={{ ...text, margin: "2px 0 0" }}>
        <span style={{ color: colors.success }}>Line</span>: your choice, with an open circle at your loss if there is a key. <span style={{ color: colors.accent }}>Dashes</span>: {trust ? "every user treats all others as helpers of the eavesdropper" : "each user trusts those before them"}.
      </p>
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>This is a model, calculated with the settings the paper prints for its Fig. 3: modulation {FIG3.modulation}, noise added in the fibre {FIG3.excess} at its far end, detectors that catch {FIG3.detectors * 100} % and add noise of {FIG3.electronic}, all
          in units of the shot noise, and error correction that reaches {FIG3.beta * 100} % of the ideal. It gives that figure&apos;s curves for 2, 4, 8 and 16 users.</li>
        <li>The detectors are trusted: what they lose and add is not counted to the eavesdropper. If it were, 4 or more users who trust nobody would have no key at any loss.</li>
        <li>To trust another user means to believe that they measured their share and do not help the eavesdropper. If that is wrong, the key may not be secret from them.</li>
        <li>A switch that sent all the light to one user at a time would give more in total. A passive splitter needs no power, no control and no waiting.</li>
        <li>All users have fibres of the same loss. The shortest run is calculated as on <Link to="/cv-qkd" style={{ color: colors.accent }}>/cv-qkd</Link>: every bound may fail once in 10<sup>10</sup> runs, and the eavesdropper attacks each pulse in the same way.</li>
      </ul>
      <h4 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 4px" }}>The paper&apos;s experiment: eight users at once</h4>
      <p style={{ ...text, margin: 0 }}>
        Eight users behind one splitter, {(DENMARK.pulsesPerS / 1e6).toFixed(0)} million pulses a second. The loss to each was 13 to 15 dB, the splitter&apos;s 9 dB included. That is more than the settings above allow; here the noise was lower and the
        modulation weaker. The formula, given what the paper prints for each user, gives its key rates within 1 %; nothing is fitted.
      </p>
      <EightUsersReplay />
      <ScrollRegion aria-label="Reported and calculated key rates of the eight users">
        <table style={{ borderCollapse: "collapse", fontSize: 12, marginTop: 6, minWidth: 620 }}>
          <thead><tr>{["User", "Gets of the light", "Nobody trusted (kbit/s): reported", "calculated", "Trusted in turn (kbit/s): reported", "calculated"].map((h, i) => <th key={i} scope="col" style={head}>{h}</th>)}</tr></thead>
          <tbody>{eight.map((u, i) => <tr key={u.user}><th scope="row" style={{ ...head, fontWeight: 400 }}>{u.user}</th><td style={cell}>{(DENMARK_REPORTED[i][0] * 100).toFixed(2)} %</td>
            <td style={cell}>{kbit(u.reported.alone)}</td><td style={cell}>{kbit(u.calculated.alone)}</td><td style={cell}>{kbit(u.reported.trusted)}</td><td style={cell}>{kbit(u.calculated.trusted)}</td></tr>)}</tbody>
        </table>
      </ScrollRegion>
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>The paper calculates its key rates from what it measured, and so does this page. The agreement says that the two calculations are the same, not that a key was checked.</li>
        <li>The table of the paper gives the noise as its detectors see it. The formula takes it at the end of the fibre, so it is divided by the {DENMARK.detectors * 100} % that the detectors catch, as the paper&apos;s Fig. 5a has it. That is this page&apos;s reading.</li>
        <li>The error correction was run on the data, and the share of blocks that failed is taken off. The rates are for an endless run. For the 100 million pulses that were sent, the paper finds a key for four of the eight, if they trust each other in turn and the error correction reached 96 %.</li>
      </ul>
      <ExportToolbar name="qkd-many-users" logProvider={() => replayLog("one pulse", steps, state, View ? "in three dimensions" : "flat")} animated={false} pngTargetSelector={`#${View ? MANY_USERS_3D_ID : MANY_USERS_SVG_ID}`}
                     jsonProvider={() => ({ source: `${PAPER}, ${URL}`, model: "asymptotic, collective attacks, heterodyne detection, trusted detector", settings: FIG3, users, fibre_loss_db: loss, splitter_loss_db: split, others: trust ? "those before are trusted" : "treated as helpers of the eavesdropper", bits_per_pulse_each: at.each, bits_per_pulse_all: at.total, shortest_run_pulses: trust || at.total === 0 ? null : fewest, experiment: { settings: DENMARK, unit: "kbit/s", users: eight } })}
                     csvProvider={() => Array.from({ length: 13 }, (_, l) => ({ users, fibre_loss_db: l, chosen: l === loss ? "yes" : "", all_untrusted_bits_per_pulse: manyUsers(l, users, false).total.toPrecision(5), all_trusted_in_turn_bits_per_pulse: manyUsers(l, users, true).total.toPrecision(5) }))} />
      <div style={{ ...text, color: colors.textMute, marginTop: 8 }}>
        Source: <a href={URL} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>{PAPER}</a> (CC BY 4.0), Figs. 1, 3, 4 and 5 and Table 1; as a preprint, with other numbers for the figures, <a href={PREPRINT} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:2402.16044</a>. The drawings follow its Figs. 1a and 4; the paper&apos;s pictures are not used.
      </div>
    </Panel>
  );
}
