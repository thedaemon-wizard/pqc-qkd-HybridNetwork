import { useState } from "react";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import type { LinkRateParams } from "../lib/sim/keyrate";
import data, { ageSays, bestInterval, decoyRate, INTERVALS, keyLeft, KM, LINES, singlePhotonRate, type LineId } from "../lib/sim/polarisationDrift";

/** `/bb84`: how much key two measured fibres leave, by how long Bob waits between two corrections and what a correction costs (checklist row 4.4d.16). */
const CHART_ID = "bb84-tracking-chart-svg";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const, link = { color: colors.accent } as const;
const TO: Record<LineId, string> = { "sundhausen-erfurt": "to Erfurt", "sundhausen-nordhausen": "to Nordhausen" };
const COLOURS: Record<LineId, string> = { "sundhausen-erfurt": colors.warn, "sundhausen-nordhausen": colors.accent };
const LOST = { 0: "no time: the light of the key is used", 1: "1 second", 10: "10 seconds", 180: "3 minutes" } as const;
/** One cycle of three published controls (seconds): Agnesi et al., Ding et al., Bedroya et al. */
export const CYCLES = [["a", 1], ["b", 12], ["c", 15]] as const;
const everySays = (s: number) => `every ${ageSays(s).replace(/^1 /, "")}`;
const percent = (v: number | null) => (v === null ? "none" : `${(100 * v).toFixed(0)} %`), small = (v: number) => `${v < 1 ? v.toFixed(2) : v.toFixed(1)} %`;

const W = 460, H = 290, L = 42, R = 14, T = 48, B = 48, X_TICKS = [[1, "1 s"], [10, "10 s"], [60, "1 min"], [600, "10 min"]] as const;
const x = (s: number) => L + (Math.log10(s) / Math.log10(600)) * (W - L - R), y = (v: number) => T + (1 - v) * (H - T - B);
interface Curve { line: LineId; decoy: (number | null)[]; single: (number | null)[]; best: number }

function Chart({ curves, lost }: { curves: Curve[]; lost: number }) {
  const path = (v: readonly (number | null)[]) => `M${v.map((k, i) => `${x(INTERVALS[i]).toFixed(1)} ${y(k ?? 0).toFixed(1)}`).join("L")}`;
  return (
    <svg id={CHART_ID} viewBox={`0 0 ${W} ${H}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}
         aria-label={`The share of the key that is left against the time that the key runs between two corrections, on a scale by the power of ten. ${curves.map((c) => `${TO[c.line]}: ${INTERVALS.map((s, i) => [s, c.decoy[i]] as const).filter(([s]) => [1, 10, 60, 600].includes(s)).map(([s, v]) => `${percent(v)} after ${everySays(s)}`).join(", ")}`).join(". ")}.`}>
      <text x={L} y={18} fontSize={13} fontWeight={600} fill={colors.textPri}>Key left (%), calculated from the measured light</text>
      {[0, 0.25, 0.5, 0.75, 1].map((v) => <g key={v}><line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke={colors.border} /><text x={L - 7} y={y(v) + 4} textAnchor="end" fontSize={13} fill={colors.textSec}>{100 * v}</text></g>)}
      {X_TICKS.map(([s, says]) => <g key={s}><line x1={x(s)} x2={x(s)} y1={T} y2={H - B} stroke={colors.border} /><text x={x(s)} y={H - B + 18} textAnchor={s === 600 ? "end" : "middle"} fontSize={13} fill={colors.textSec}>{says}</text></g>)}
      {CYCLES.map(([name, s]) => <g key={name}><line x1={x(s)} x2={x(s)} y1={T - 8} y2={H - B} stroke={colors.textSec} strokeDasharray="2 4" /><text x={x(s)} y={T - 12} textAnchor="middle" fontSize={13} fill={colors.textPri}>{name}</text></g>)}
      <text x={(L + W - R) / 2} y={H - 8} textAnchor="middle" fontSize={13} fill={colors.textSec}>of key between two corrections</text>
      {curves.map((c) => <g key={c.line}>
        <path data-single={c.line} d={path(c.single)} fill="none" stroke={COLOURS[c.line]} strokeWidth={1.4} strokeDasharray="5 4" />
        <path data-curve={c.line} d={path(c.decoy)} fill="none" stroke={COLOURS[c.line]} strokeWidth={2.4} />
        {c.decoy.map((v, i) => <circle key={i} cx={x(INTERVALS[i])} cy={y(v ?? 0)} r={i === c.best ? 6 : 2.8} fill={i === c.best ? colors.panelDark : COLOURS[c.line]} stroke={COLOURS[c.line]} strokeWidth={i === c.best ? 2.4 : 0} />)}
      </g>)}
    </svg>
  );
}

export default function PolarisationTracking({ params }: { params: LinkRateParams }) {
  const [lost, setLost] = useState(0), own = params.misalignmentErrorEd;
  const curves = LINES.map((line): Curve => {
    const by = (rate: (e: number) => number) => INTERVALS.map((_, i) => keyLeft(line, i, rate, own, lost)), decoy = by(decoyRate(params, line));
    return { line, decoy, single: by(singlePhotonRate(params.ecEfficiencyF)), best: bestInterval(decoy) };
  });
  const head = { ...cell, textAlign: "left" as const, color: colors.textPri }, gusts = data.lines["sundhausen-erfurt"].gusts.by, wild = gusts[gusts.length - 1], far = (age: number) => data.lines["sundhausen-nordhausen"].error.find(([a]) => a === age)![1];
  return (
    <Panel title="How often must Bob correct?" style={{ marginTop: 16 }}>
      <p style={{ ...text, marginTop: 0 }}>
        Now Bob sets his polarisers anew every so often, by the light of the second before. Beyond a few seconds, the longer he waits, the more of his bits are wrong; and if the key stops while he corrects, the shorter he waits, the more time is lost.
        From the same two records, and not from a QKD system: how much of the key is left, against a fibre that does not move.
      </p>
      <label style={{ ...text, display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap", maxWidth: "100%", marginBottom: 8 }}>A correction stops the key for
        <select aria-label="A correction stops the key for" value={lost} onChange={(e) => setLost(Number(e.target.value))} style={{ minWidth: 0, maxWidth: "100%" }}>{Object.entries(LOST).map(([k, says]) => <option key={k} value={k}>{says}</option>)}</select></label>
      <div style={{ maxWidth: 640 }}><Chart curves={curves} lost={lost} /></div>
      <p style={{ ...text, margin: "6px 0 0" }}>
        {curves.map((c) => <span key={c.line} style={{ marginRight: 14, display: "inline-block" }}><span aria-hidden style={{ display: "inline-block", width: 14, height: 3, background: COLOURS[c.line], verticalAlign: "middle", marginRight: 6 }} />Sundhausen {TO[c.line]}, {KM[c.line]} km</span>)}
        <span>Full: weak pulses with decoy states, by the settings of the run above. Dashed: ideal single photons. The ring marks the most key; a, b and c are explained below.</span>
      </p>
      <p role="status" data-testid="tracking-says" style={{ fontSize: 14, color: colors.textPri, lineHeight: 1.5, margin: "8px 0" }}>
        {curves.some((c) => c.decoy[c.best] === null) ? "With the settings of the run above even a fibre that does not move gives no key over this length."
          : <>Where a correction {lost ? `stops the key for ${ageSays(lost)}` : "does not stop the key"}, the most is left when Bob corrects {curves.map((c, i) => `${i ? ", and " : ""}after ${everySays(INTERVALS[c.best])} of key on the line ${TO[c.line]} (${percent(c.decoy[c.best])})`).join("")}.</>}
      </p>
      <ScrollRegion aria-label="The key left by the time that it runs between two corrections">
        <table style={{ borderCollapse: "collapse", fontSize: 12, minWidth: 520 }}>
          <thead><tr>{["Key between two corrections", ...LINES.map((l) => `Wrong on average, ${TO[l]}`), ...LINES.map((l) => `Key left, ${TO[l]}`)].map((t) => <th key={t} scope="col" style={head}>{t}</th>)}</tr></thead>
          <tbody>{INTERVALS.map((s, i) => <tr key={s}><th scope="row" style={{ ...head, fontWeight: 400 }}>{ageSays(s)}</th>{LINES.map((l) => <td key={l} style={cell}>{small(data.lines[l].tracked.by[i][1])}</td>)}{curves.map((c) => <td key={c.line} style={cell}>{percent(c.decoy[i])}</td>)}</tr>)}</tbody>
        </table>
      </ScrollRegion>
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>
          Published controls, tried in the laboratory, look at the light again after a: 1 second (Agnesi <i>et al.</i>, 2020, <a href="https://arxiv.org/abs/1909.12703v2" target="_blank" rel="noreferrer" style={link}>arXiv:1909.12703v2</a>), b: 12 seconds
          (Ding <i>et al.</i>, 2017, <a href="https://arxiv.org/abs/1608.00366" target="_blank" rel="noreferrer" style={link}>arXiv:1608.00366</a>) and c: 15 seconds (Bedroya <i>et al.</i>, <a href="https://doi.org/10.22331/q-2024-08-08-1435" target="_blank" rel="noreferrer" style={link}>Quantum 8, 1435 (2024)</a>, for a protocol with a station in the middle, and one basis at a time).
          They need no other light than the key&apos;s: known states sent among it, bits opened after sifting, and detections that would be thrown away. One such look gives one step towards the right setting; here a correction is
          complete at once, so a control has to look more often than this chart says.
        </li>
        <li>An experiment of 2007 stopped the key to correct, for some 3 minutes on average, and then sent for several minutes (Peng <i>et al.</i>, <a href="https://arxiv.org/abs/quant-ph/0607129v3" target="_blank" rel="noreferrer" style={link}>arXiv:quant-ph/0607129v3</a>).</li>
        <li>Strong wind turns the light within a second, and correcting every second does not take that out. On the line to Erfurt, a setting that is one second old reads {small(wild.error[0])} of the bits wrong where the gusts reach {wild.from} m/s, and {small(gusts[0].error[0])} where they stay below {gusts[0].to} m/s.
          The light also swings back: on the line to Nordhausen it stands nearer to an earlier point after two seconds ({small(far(2))} wrong) than after one ({small(far(1))}).</li>
        <li>
          Every ten minutes are taken by themselves: they give the key of their own error, and none if it is too high. The key is the one of an endless run, over the length of the fibre and with a misalignment error of {small(100 * own)} before
          the fibre adds its own (<a href="https://github.com/thedaemon-wizard/pqc-qkd-HybridNetwork/blob/main/docs/keyrate.md" target="_blank" rel="noreferrer" style={link}>docs/keyrate.md</a>, section 9.11).
        </li>
        <li>
          Every single reading of the polarimeter counts here, {(data.lines["sundhausen-erfurt"].readings / data.lines["sundhausen-erfurt"].seconds).toFixed(0)} and {(data.lines["sundhausen-nordhausen"].readings / data.lines["sundhausen-nordhausen"].seconds).toFixed(0)} a second,
          so the errors are higher than in the table above, which takes the mean of each second.
        </li>
        <li>
          The shares are a rough guide. Only one polarisation was sent, and the other basis is taken to be as wrong. The QKD system named above, presumably on the line to Erfurt, corrected as it ran and still read 13.3 ± 9.6 % of its bits wrong,
          about what is calculated here for one correction every ten minutes. And fibres differ: on one city line, without control, the error began to move after an hour, and from the fifth hour on it reached nearly 20 %
          (<a href="https://arxiv.org/abs/2510.17659v3" target="_blank" rel="noreferrer" style={link}>arXiv:2510.17659v3</a>, Fig. 3).
        </li>
      </ul>
      <ExportToolbar name="bb84-tracking" pngTargetSelector={`#${CHART_ID}`}
                     jsonProvider={() => ({ source: LINES.map((l) => `${data.lines[l].creator}, ${data.lines[l].title}, https://doi.org/${data.lines[l].doi}`), model: "the turn of the light is measured; the errors and the key are calculated from it, and no bits were sent", licence: data.licence, changes: data.changes, correction_stops_the_key_for_s: lost, misalignment_error: own, key_runs_between_corrections_s: INTERVALS, lines: Object.fromEntries(curves.map((c) => [c.line, { wrong_on_average_percent: data.lines[c.line].tracked.by.map(([, mean]) => mean), key_left_decoy: c.decoy, key_left_single_photons: c.single }])) })}
                     csvProvider={() => curves.flatMap((c) => INTERVALS.map((s, i) => ({ fibre: `Sundhausen ${TO[c.line]}`, key_runs_between_corrections_s: s, wrong_on_average_percent: data.lines[c.line].tracked.by[i][1], key_left_decoy_calculated: c.decoy[i]?.toFixed(4) ?? "", key_left_single_photons_calculated: c.single[i]?.toFixed(4) ?? "" })))} />
    </Panel>
  );
}
