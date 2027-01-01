import { useState } from "react";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import data, { ageSays, bestLook, LINES, LOOK_EVERY, lookError, LOOKS, type LineId } from "../lib/sim/polarisationDrift";

/** `/bb84`: by how many seconds of light Bob should set his polarisers, from two measured fibres and the photons that he has for it (checklist row 4.4d.17). */
const CHART_ID = "bb84-look-chart-svg";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const, link = { color: colors.accent } as const;
const TO: Record<LineId, string> = { "sundhausen-erfurt": "to Erfurt", "sundhausen-nordhausen": "to Nordhausen" };
const COLOURS: Record<LineId, string> = { "sundhausen-erfurt": colors.warn, "sundhausen-nordhausen": colors.accent };
const LIGHT = { 0: "a laser, as measured", 1000: "1,000 detected photons a second", 100: "100 detected photons a second", 10: "10 detected photons a second" } as const;
const W = 460, H = 290, L = 42, R = 14, T = 30, B = 48, X_TICKS = [[1, "1 s"], [5, "5 s"], [20, "20 s"], [120, "2 min"]] as const, Y_TICKS = [0.5, 1, 2, 5, 10];
const x = (s: number) => L + (Math.log10(s) / Math.log10(120)) * (W - L - R), y = (e: number) => T + (1 - Math.log10(Math.max(e, 0.35) / 0.35) / Math.log10(14 / 0.35)) * (H - T - B);
const percent = (v: number | null) => (v === null ? "too few photons" : `${v.toFixed(2)} %`);

export default function PolarisationLook() {
  const [every, setEvery] = useState(1), [light, setLight] = useState(0);
  const curves = LINES.map((line) => { const at = LOOKS.map((s) => lookError(line, every, s, light || Infinity)); return { line, at, best: bestLook(at) }; });
  const head = { ...cell, textAlign: "left" as const, color: colors.textPri }, field = { ...text, display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap", maxWidth: "100%" } as const;
  const one = (l: LineId) => data.lines[l].looked.by[0][1][0];
  return (
    <Panel title="By how much light should Bob set his polarisers?" style={{ marginTop: 16 }}>
      <p style={{ ...text, marginTop: 0 }}>
        Above, Bob sets them by the light of one second. If he looks for a shorter time than the line sways, he sets them by one moment of the sway; if he looks too long, by light that has turned since. And if he has only few photons for it, chance
        adds an error of its own. Calculated from the same two records: what he then reads wrong on average.
      </p>
      <div style={{ display: "flex", gap: 14, flexWrap: "wrap", marginBottom: 8 }}>
        <label style={field}>Bob corrects<select aria-label="Bob corrects" value={every} onChange={(e) => setEvery(Number(e.target.value))} style={{ minWidth: 0, maxWidth: "100%" }}>{LOOK_EVERY.map((s) => <option key={s} value={s}>every {ageSays(s).replace(/^1 /, "")}</option>)}</select></label>
        <label style={field}>The light for it<select aria-label="The light for it" value={light} onChange={(e) => setLight(Number(e.target.value))} style={{ minWidth: 0, maxWidth: "100%" }}>{Object.entries(LIGHT).map(([k, says]) => <option key={k} value={k}>{says}</option>)}</select></label>
      </div>
      <div style={{ maxWidth: 640 }}>
        <svg id={CHART_ID} viewBox={`0 0 ${W} ${H}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}
             aria-label={`Bits read wrong on average against the time for which Bob looks at the light, both on scales by the power of ten. ${curves.map((c) => `${TO[c.line]}: ${LOOKS.map((s, i) => `${percent(c.at[i])} with ${ageSays(s)}`).join(", ")}`).join(". ")}.`}>
          <text x={L} y={18} fontSize={13} fontWeight={600} fill={colors.textPri}>Bits read wrong on average (%), calculated</text>
          {Y_TICKS.map((v) => <g key={v}><line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke={colors.border} /><text x={L - 7} y={y(v) + 4} textAnchor="end" fontSize={13} fill={colors.textSec}>{v}</text></g>)}
          {X_TICKS.map(([s, says]) => <g key={s}><line x1={x(s)} x2={x(s)} y1={T} y2={H - B} stroke={colors.border} /><text x={x(s)} y={H - B + 18} textAnchor={s === 120 ? "end" : "middle"} fontSize={13} fill={colors.textSec}>{says}</text></g>)}
          <text x={(L + W - R) / 2} y={H - 8} textAnchor="middle" fontSize={13} fill={colors.textSec}>of light before each correction</text>
          {curves.map((c) => { const seen = LOOKS.map((s, i) => [s, c.at[i], i] as const).filter((p): p is readonly [number, number, number] => p[1] !== null); return <g key={c.line}>
            <path data-curve={c.line} d={`M${seen.map(([s, e]) => `${x(s).toFixed(1)} ${y(e).toFixed(1)}`).join("L")}`} fill="none" stroke={COLOURS[c.line]} strokeWidth={2.4} />
            {seen.map(([s, e, i]) => <circle key={s} cx={x(s)} cy={y(e)} r={i === c.best ? 6 : 2.8} fill={i === c.best ? colors.panelDark : COLOURS[c.line]} stroke={COLOURS[c.line]} strokeWidth={i === c.best ? 2.4 : 0} />)}
          </g>; })}
        </svg>
      </div>
      <p style={{ ...text, margin: "6px 0 0" }}>{curves.map((c) => <span key={c.line} style={{ marginRight: 14, display: "inline-block" }}><span aria-hidden style={{ display: "inline-block", width: 14, height: 3, background: COLOURS[c.line], verticalAlign: "middle", marginRight: 6 }} />Sundhausen {TO[c.line]}</span>)}<span>The ring marks the least error.</span></p>
      <p role="status" data-testid="look-says" style={{ fontSize: 14, color: colors.textPri, lineHeight: 1.5, margin: "8px 0" }}>
        Bob reads the fewest bits wrong if he looks for {curves.map((c, i) => `${i ? ", and for " : ""}${ageSays(LOOKS[c.best])} on the line ${TO[c.line]} (${percent(c.at[c.best])})`).join("")}.
      </p>
      <ScrollRegion aria-label="The error by how long Bob looks">
        <table style={{ borderCollapse: "collapse", fontSize: 12, minWidth: 360 }}>
          <thead><tr>{["Bob looks for", ...LINES.map((l) => `Wrong on average, ${TO[l]}`)].map((t) => <th key={t} scope="col" style={head}>{t}</th>)}</tr></thead>
          <tbody>{LOOKS.map((s, i) => <tr key={s}><th scope="row" style={{ ...head, fontWeight: 400 }}>{ageSays(s)}</th>{curves.map((c) => <td key={c.line} style={cell}>{percent(c.at[i])}</td>)}</tr>)}</tbody>
        </table>
      </ScrollRegion>
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>With a laser three to five seconds are best on both lines, whether Bob corrects every second or every minute: about one turn of the slow sway to Erfurt, and one or two of the faster one to Nordhausen. By a minute of light he does worse than by one second.</li>
        <li>With few photons he has to look for longer, until he loses more to the turn of the fibre than he gains from more photons. Try {LIGHT[10]}.</li>
        <li>Going on as the light went in the last second does not help: set so, he would read {percent(data.lines["sundhausen-erfurt"].looked.ahead)} and {percent(data.lines["sundhausen-nordhausen"].looked.ahead)} wrong, against {percent(one("sundhausen-erfurt"))} and {percent(one("sundhausen-nordhausen"))} by the last second itself.
          Trained networks forecast half a second on two city links and two spools, and with the control a fidelity of about 0.99 was held for the 75 to 224 ms that its own delay left
          (<a href="https://arxiv.org/abs/2612.14286v2" target="_blank" rel="noreferrer" style={link}>arXiv:2612.14286v2</a>); that was compared with no control, and not with a setting by the last light.</li>
        <li>The photons are shared equally among three bases, and each is counted without noise of the detectors; then chance adds 1.2 over their number on average (<a href="https://github.com/thedaemon-wizard/pqc-qkd-HybridNetwork/blob/main/docs/keyrate.md" target="_blank" rel="noreferrer" style={link}>docs/keyrate.md</a>, section 9.12).
          The laser&apos;s own readings have a little scatter too, which a longer look evens out.</li>
      </ul>
      <ExportToolbar name="bb84-look" pngTargetSelector={`#${CHART_ID}`}
                     jsonProvider={() => ({ source: LINES.map((l) => `${data.lines[l].creator}, ${data.lines[l].title}, https://doi.org/${data.lines[l].doi}`), model: "the turn of the light is measured; the errors are calculated from it, and no bits were sent", licence: data.licence, changes: data.changes, corrects_every_s: every, detected_photons_per_second: light || null, looks_for_s: LOOKS, wrong_on_average_percent: Object.fromEntries(curves.map((c) => [c.line, c.at])) })}
                     csvProvider={() => curves.flatMap((c) => LOOKS.map((s, i) => ({ fibre: `Sundhausen ${TO[c.line]}`, corrects_every_s: every, detected_photons_per_second: light || "", looks_for_s: s, wrong_on_average_percent: c.at[i]?.toFixed(4) ?? "" })))} />
    </Panel>
  );
}
