import { useState } from "react";
import { Link } from "react-router";
import { PolarizationIcon, T } from "./archParts";
import ExportToolbar from "./ExportToolbar";
import FlowFigureSvg from "./FlowFigureSvg";
import Panel from "./Panel";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { replayLog } from "../lib/replay/replay";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { FIELD_FIGURES, FIELD_STEPS, type Field } from "../lib/figures/fieldFigures";
import { FIGURE_MIN_PX } from "../lib/layout";
import { CAMPUS_REPORTED, CAMPUS_SETTINGS, CAMPUS_SYSTEM, SHARED, byChance, campusKbps, sharedFibre } from "../lib/sim/fieldExperiments";

/**
 * /qkd-protocols' "Two experiments over fibre in the field": their published set-ups, redrawn and played step by step, and their
 * reported numbers beside what the formulas of this project give (lib/sim/fieldExperiments.ts). Checklist row 4.4e.21.
 */
export const FIELD_SVG_ID = "field-experiment-svg";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const FIELDS: Record<Field, { name: string; paper: string; url: string; file: string }> = {
  shared: { name: "Entangled photons beside ordinary traffic, 29.5 km (BBM92)", paper: "arXiv:2612.12793v1", url: "https://arxiv.org/abs/2612.12793v1", file: "qkd-field-experiment-shared" },
  campus: { name: "Three polarizations through the fibre of a campus (BB84)", paper: "arXiv:2611.41427v1", url: "https://arxiv.org/abs/2611.41427v1", file: "qkd-field-experiment-campus" },
};
const NAMES: Record<Field, readonly (readonly [string, number, number])[]> = {
  shared: [["586 nm", 170, 70], ["1310 nm", 190, 126], ["MPC", 400, 192], ["WDM", 468, 250], ["VOA", 213, 192], ["CIR", 275, 192], ["1550 nm", 372, 236], ["Ethernet", 50, 258],
    ["WDM", 716, 250], ["filters", 808, 130], ["CIR", 771, 192], ["VOA", 827, 246], ["29.5 km in the ground", 592, 170], ["1310 nm one way,", 592, 214], ["1550 nm both ways", 592, 231]],
  campus: [["Circ", 282, 82], ["VOA", 344, 82], ["PC", 326, 156], ["delay", 316, 290], ["fibre of the campus", 460, 70], ["clock and public discussion", 460, 374],
    ["PC", 689, 61], ["PC", 689, 171], ["PC", 844, 38], ["PC", 844, 86], ["PC", 844, 138], ["|D⟩", 946, 46], ["|A⟩", 942, 94], ["|L⟩", 942, 146], ["no detector", 768, 118], ["SNSPD", 914, 183], ["1550 nm", 74, 80], ["1", 262, 97], ["2", 292, 131], ["3", 302, 97]],
};

/** One of the two set-ups, with the links of one step lit. */
export function FieldFigure({ field, lights, playing }: { field: Field; lights: readonly string[]; playing: boolean }) {
  const pair = field === "shared" && lights.some((l) => ["586 nm", "MPC>WDM", "WDM>WDM"].includes(l));
  return (
    <FlowFigureSvg id={FIELD_SVG_ID} figure={FIELD_FIGURES[field]} lights={lights} playing={playing} lines={field === "shared" ? { "Alice:source": "|Φ⁺⟩" } : {}}
                   caption={`The set-up of ${FIELDS[field].paper}, an illustration; nothing is measured here`} label={`${FIELDS[field].name}: the set-up of ${FIELDS[field].paper}`}
                   over={<>
                     {NAMES[field].map(([name, x, y]) => <T key={`${name}${x}${y}`} x={x} y={y} size={12}>{name}</T>)}
                     {pair && <T x={592} y={60} size={12} colour={colors.qkd}>one entangled pair</T>}{pair && <path d="M530 68Q592 92 654 68" fill="none" stroke={colors.qkd} strokeWidth={1.6} strokeDasharray="3 4" />}
                     {field === "campus" && <circle cx={148} cy={388} r={3.5} fill={colors.vpn} />}
                     {field === "campus" && lights.includes("PBS>delay") && <PolarizationIcon x={250} y={226} colour={colors.qkd} />}
                   </>} />
  );
}

/** A curve of this project's formula with the reported points on it. `log`: powers of ten up the side; a curve below the lowest row ends there. */
export function Chart({ title, across, ticks, rows, rowName, log, from, to, curve, dashed, chosen, points }: {
  title: string; across: string; ticks: readonly number[]; rows: readonly number[]; log?: boolean; from: number; to: number; curve: (x: number) => number; /** Where on the line the reader is. */ chosen?: number; points: readonly { x: number; y: number; /** The least and the most that were reported. */ least?: number; most?: number }[];
  /** A second curve, in dashes. */ dashed?: (x: number) => number; rowName?: (v: number) => string;
}) {
  const W = 420, H = 230, L = 46, R = 12, TOP = 26, B = 40, f = log ? Math.log10 : (v: number) => v, low = f(rows[0]), high = f(rows[rows.length - 1]);
  const x = (v: number) => L + ((v - from) / (to - from)) * (W - L - R), y = (v: number) => TOP + ((high - f(v)) / (high - low)) * (H - TOP - B);
  const line = (c: (v: number) => number) => Array.from({ length: 61 }, (_, i) => from + (i / 60) * (to - from)).map((v) => [v, c(v)] as const)
    .filter(([, r]) => r >= rows[0] && r <= rows[rows.length - 1]).map(([v, r]) => `${x(v).toFixed(1)},${y(r).toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" style={{ display: "block", maxWidth: 520 }} aria-label={`${title} against ${across}: calculated${points.length ? `, with ${points.length} reported ${points.length > 1 ? "points" : "point"}` : ""}`}>
      <text x={L} y={15} fontSize={12.5} fill={colors.textPri}>{title}</text>
      {rows.map((v) => <g key={v}><path d={`M${L} ${y(v)}H${W - R}`} stroke={colors.border} /><text x={L - 6} y={y(v) + 4} fontSize={12} fill={colors.textMute} textAnchor="end">{rowName?.(v) ?? v}</text></g>)}
      {ticks.map((v) => <text key={v} x={x(v)} y={H - B + 17} fontSize={12} fill={colors.textMute} textAnchor="middle">{v}</text>)}
      <text x={(L + W - R) / 2} y={H - 5} fontSize={12} fill={colors.textSec} textAnchor="middle">{across}</text>
      <polyline fill="none" stroke={colors.success} strokeWidth={2} points={line(curve)} />
      {dashed && <polyline fill="none" stroke={colors.accent} strokeWidth={2} strokeDasharray="6 4" points={line(dashed)} />}
      {points.map((p) => p.least !== undefined && p.most !== undefined && <path key={p.x} d={`M${x(p.x)} ${y(p.least)}V${y(p.most)}M${x(p.x) - 5} ${y(p.least)}h10M${x(p.x) - 5} ${y(p.most)}h10`} stroke={colors.warn} strokeWidth={1.6} />)}
      {chosen !== undefined && curve(chosen) >= rows[0] && <circle cx={x(chosen)} cy={y(curve(chosen))} r={6} fill="none" stroke={colors.textPri} strokeWidth={2} />}
      {points.map((p) => <circle key={p.x} cx={x(p.x)} cy={y(p.y)} r={p.least === undefined ? 4 : 2.6} fill={colors.warn} />)}
    </svg>
  );
}

const percent = (v: number) => `${(v * 100).toFixed(1)} %`;
const LAUNCH = [0, 0.19, 0.5, 1, 2, 5] as const;
const campusRows = CAMPUS_REPORTED.map((p) => ({ ...p, calculated: campusKbps(p.lossDb) }));
const legend = (line: string) => <p style={{ ...text, margin: "2px 0 0" }}><span style={{ color: colors.warn }}>Filled circles</span>: reported. <span style={{ color: colors.success }}>Line</span>: {line}.</p>;

export default function FieldExperimentsPanel() {
  const [field, setField] = useState<Field>("shared");
  const [launch, setLaunch] = useState<number>(SHARED.launchMw);
  const steps = FIELD_STEPS[field], { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const at = sharedFibre(launch), { name, paper, url, file } = FIELDS[field];
  const answer = `With ${launch} mW of ordinary light from Alice, about ${Math.round(at.raman)} of the clicks per second at Bob's side come from that light, ${percent(at.qber)} of the pairs are errors, and at most ${Math.round(at.keyAtMost)} bit/s of key are left.`;
  return (
    <Panel title="Two experiments over fibre in the field (published), beside this page's formulas" style={{ marginBottom: 12 }}>
      <label style={{ ...text, display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap", maxWidth: "100%", marginBottom: 8 }}>
        Experiment
        <select aria-label="Which experiment" value={field} style={{ maxWidth: "100%", minWidth: 0 }} onChange={(e) => setField(e.target.value as Field)}>
          {(Object.keys(FIELDS) as Field[]).map((k) => <option key={k} value={k}>{FIELDS[k].name}</option>)}
        </select>
      </label>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the way of the light" />
      <ScrollRegion aria-label="The set-up of the experiment, drawn">
        <div style={{ minWidth: FIGURE_MIN_PX, maxWidth: 1000 }}><FieldFigure field={field} lights={steps[state.cursor]?.lights ?? []} playing={state.playing} /></div>
      </ScrollRegion>
      {field === "shared" ? <>
        <p style={text}>
          The experiment ran for {SHARED.days} days over {SHARED.km} km of telecom fibre with {SHARED.lossDb} dB of loss. The ordinary light
          carries the talk between the two sides, and it costs key: some of it scatters into the photon&apos;s colour. Choose how much of it Alice sends. The
          paper measured the scattered light up to {SHARED.measuredToMw} mW, on 30 km of such fibre in the laboratory, and ran at {SHARED.launchMw} mW.
        </p>
        <label style={{ ...text, display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
          Ordinary light from Alice
          <select aria-label="Launch power on Alice's side" value={launch} onChange={(e) => setLaunch(Number(e.target.value))}>
            {LAUNCH.map((p) => <option key={p} value={p}>{p === 0 ? "none" : `${p} mW${p === SHARED.launchMw ? " (the experiment)" : ""}`}</option>)}
          </select>
        </label>
        <p role="status" style={{ fontSize: 14, color: colors.textPri, lineHeight: 1.5, margin: "8px 0" }}>{answer}</p>
        <Chart title="Key rate (bit/s)" across="1550 nm light from Alice into the fibre (mW)" from={0} to={5} ticks={[0, 1, 2, 3, 4, 5]} rows={[0, 20, 40, 60, 80]} curve={(p) => sharedFibre(p).keyAtMost} chosen={launch} points={[{ x: SHARED.launchMw, y: SHARED.keyBps }]} />
        {legend("calculated here, at most; the open circle is your choice")}
        <ScrollRegion aria-label="Reported and calculated numbers of the experiment">
          <table style={{ borderCollapse: "collapse", fontSize: 12, marginTop: 8 }}>
            <thead><tr>{["At 0.19 mW", "Reported", "Calculated here"].map((h) => <th key={h} scope="col" style={head}>{h}</th>)}</tr></thead>
            <tbody>
              {[["Scattered light in Bob's clicks (per second)", "about 650, estimated in the paper the same way", sharedFibre(SHARED.launchMw).raman.toFixed(0)],
                ["Pairs by chance (per second), from the click rates", "25, estimated in the paper the same way", byChance(SHARED.bobClicks).toFixed(1)],
                ["Pairs by chance (per second), measured", String(SHARED.accidentals), "taken from the paper"],
                ["Error rate", `${percent(SHARED.qber)} ± ${percent(SHARED.qberSd)}`, `${percent(SHARED.accidentalsExpected / 2 / SHARED.coincidences)} to ${percent(SHARED.accidentals / 2 / SHARED.coincidences)} from pairs by chance; the rest is not split up in the paper`],
                ["Key rate (bit/s)", String(SHARED.keyBps), `at most ${sharedFibre(SHARED.launchMw).keyAtMost.toFixed(0)}`]].map(([what, said, got]) => (
                <tr key={what}><th scope="row" style={{ ...head, fontWeight: 400 }}>{what}</th><td style={cell}>{said}</td><td style={cell}>{got}</td></tr>))}
            </tbody>
          </table>
        </ScrollRegion>
        <ul style={{ ...text, paddingLeft: 18 }}>
          <li>Half of the chance pairs are errors. The paper expects 25 such pairs a second and counts 46: the peak of the real pairs at times drifts into
            the window where chance pairs are counted, so some of the 46 are not by chance.</li>
          <li>At most, because it is the rate for an endless key and ideal error correction, from the half of the pairs that both sides
            measured in the same basis. That half is this page&apos;s assumption: if the {SHARED.coincidences} were counted after the bases were compared, it would be twice as much.</li>
          <li>The error rate at {SHARED.launchMw} mW is the reported one: the errors of the other pairs are set so that it comes out. Other powers are an
            estimate, in which only the light scattered from Alice&apos;s side changes. Light from Bob&apos;s side, {SHARED.bobLaunchMw} mW, scatters
            back less and is left as it was. Lost clicks while a detector recovers are not counted.</li>
          <li>The experiment handed its keys over through an interface that follows ETSI GS QKD 014, with mutual authentication by TLS 1.3. The
            page <Link to="/hil">Hardware-In-Loop</Link> shows where that interface is in this project.</li>
        </ul>
      </> : <>
        <p style={text}>
          Alice and Bob stood in one laboratory in Lisbon, and a fibre through the campus led from one to the other in one to four round trips. The
          first point, 1.33 dB, is the set-up without that fibre. The key rate is calculated with the finite-key formula of the one-decoy
          protocol (arXiv:1801.03443), which this project also uses for another group&apos;s network on{" "}
          <Link to="/protocol-lab">Protocol Lab</Link>. Nothing is fitted to the rates.
        </p>
        <Chart title="Key rate (kbit/s)" across="Loss between Alice and Bob (dB)" log from={0} to={26} ticks={[0, 5, 10, 15, 20, 25]} rows={[0.1, 1, 10, 100, 1000]} curve={campusKbps} points={campusRows.map((p) => ({ x: p.lossDb, y: p.kbps }))} />
        {legend("calculated here")}
        <ScrollRegion aria-label="Reported and calculated key rates at five losses">
          <table style={{ borderCollapse: "collapse", fontSize: 12, marginTop: 8 }}>
            <thead><tr>{["Loss (dB)", "Reported (kbit/s)", "Calculated here (kbit/s)", "Calculated over reported"].map((h) => <th key={h} scope="col" style={head}>{h}</th>)}</tr></thead>
            <tbody>{campusRows.map((p) => <tr key={p.lossDb}><th scope="row" style={{ ...head, fontWeight: 400 }}>{p.lossDb}</th><td style={cell}>{p.kbps} ± {p.sd}</td><td style={cell}>{p.calculated.toPrecision(3)}</td><td style={cell}>{(p.calculated / p.kbps).toFixed(2)}</td></tr>)}</tbody>
          </table>
        </ScrollRegion>
        <ul style={{ ...text, paddingLeft: 18 }}>
          <li>The settings are the paper&apos;s Table 1, which is for 16.68 dB. The paper chose Alice&apos;s settings anew for each loss and does not print the others, so the other four rows use the same ones.</li>
          <li>Two values are chosen within the paper&apos;s ranges: detectors that catch 90 % of the photons (it has 85 to 90 %) and 0.4 % of errors
            without dark counts (it has 0.34 to 0.51 % in all, over most of the losses). With 85 % the last column runs from {(campusKbps(1.33, 0.85) / 269).toFixed(2)} to {(campusKbps(10.21, 0.85) / 29.1).toFixed(2)}.</li>
          <li>The rates agree better than their parts: at 24.82 dB the formula needs 64 s to collect a block of 100,000 bits, and the paper took 41.5 s.</li>
          <li>The authentication key of its first round came from a post-quantum key exchange. That is not part of this calculation.</li>
        </ul>
      </>}
      <ExportToolbar name={file} logProvider={() => replayLog("the way of the light", steps, state)} animated={false} pngTargetSelector={`#${FIELD_SVG_ID}`}
                     jsonProvider={() => ({ source: `${paper}, ${url}`, experiment: name, model: "this project's calculation beside the paper's reported numbers",
                       ...(field === "shared" ? { reported: SHARED, launch_mw: launch, calculated: at } : { settings: { ...CAMPUS_SYSTEM, ...CAMPUS_SETTINGS }, rows: campusRows }) })}
                     csvProvider={() => field === "shared"
                       ? LAUNCH.map((p) => { const r = sharedFibre(p); return { experiment: field, launch_mw: p, chosen: p === launch ? "yes" : "", raman_per_s: r.raman.toFixed(0), pairs_by_chance_per_s: r.accidentals.toFixed(1), error_rate: r.qber.toFixed(4), key_at_most_bit_s: r.keyAtMost.toFixed(1), reported_key_bit_s: p === SHARED.launchMw ? SHARED.keyBps : "" }; })
                       : campusRows.map((p) => ({ experiment: field, loss_db: p.lossDb, reported_kbit_s: p.kbps, reported_sd: p.sd, calculated_kbit_s: p.calculated.toFixed(3) }))} />
      <div style={{ ...text, color: colors.textMute, marginTop: 8 }}>Source: <a href={url} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>{paper}</a>. The drawing follows its figure; the paper&apos;s picture is not used.</div>
    </Panel>
  );
}
