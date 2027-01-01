import { useMemo, useState } from "react";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import ScrollRegion from "./ScrollRegion";
import { sphereDrawing } from "./sphereDrawing";
import { cell, colors } from "../lib/commonStyles";
import { replayLog } from "../lib/replay/replay";
import { VIEW, type V3 } from "../lib/sim/polarisation";
import data, { ageFor, ageSays, driftSteps, errorsOf, EVERY, LINES, meanOf, pointsOf, randomWalk, setBy, type HourId, type LineId } from "../lib/sim/polarisationDrift";

/** `/bb84`: the polarisation after laid fibre, measured, on the sphere and against the age of the receiver's setting (checklist row 4.4d.15). */
const SPHERE_ID = "bb84-drift-sphere-svg", CHART_ID = "bb84-drift-chart-svg";
const W = 360, H = 336, C = 178, R = 138;
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const;
export const NAMES: Record<LineId, string> = { "sundhausen-erfurt": "Sundhausen to Erfurt, 70 km", "sundhausen-nordhausen": "Sundhausen to Nordhausen, 71 km" };
const LINE_COLOURS: Record<LineId, string> = { "sundhausen-erfurt": colors.warn, "sundhausen-nordhausen": colors.accent };
export const GUST_COLOURS = [colors.success, colors.accent, colors.warn, colors.danger];
const HOURS: Record<HourId, string> = { calm: "with the weakest gusts of the record", windy: "with the strongest gusts of the record" };
const EVERY_MINUTES = { 0: "once, at the start", 1: "every minute", 5: "every 5 minutes", 10: "every 10 minutes" } as const;
type Shown = "lines" | "gusts" | "day";
const percent = (v: number) => `${v < 1 ? v.toFixed(2) : v.toFixed(1)} %`;

/** The way of the light on the sphere up to the point `now`, and the basis that Bob set at the point `from`. */
export function Walk({ id = SPHERE_ID, points, now, from, turn, above, title = `Measured, one point every ${EVERY} seconds`, says = `up to minute ${(now * EVERY) / 60}: from where Bob last set his polarisers` }: { id?: string; points: readonly V3[]; now: number; from: number; turn: number; above?: number; title?: string; says?: string }) {
  const { xy, curve, line, ball } = sphereDrawing(W / 2, C, R, turn, above), start = points[from], end = points[now], foot = start[0] * end[0] + start[1] * end[1] + start[2] * end[2];
  const minus: V3 = [-start[0], -start[1], -start[2]], [sx, sy] = xy(start), [x, y] = xy(end);
  return (
    <svg id={id} viewBox={`0 0 ${W} ${H}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}
         aria-label={`The Poincaré sphere with the way of the measured polarisation ${says} it is ${((Math.acos(Math.min(1, foot)) * 180) / Math.PI).toFixed(0)} degrees away.`}>
      <text x={W / 2} y={18} textAnchor="middle" fontSize={13} fontWeight={600} fill={colors.textPri}>{title}</text>
      {ball}
      {from > 0 && curve(points.slice(0, from + 1), colors.textMute, 1, "before")}
      {line(start, minus, colors.success, 2.4, "basis")}{line(end, [start[0] * foot, start[1] * foot, start[2] * foot], colors.success, 1.4, "foot", "3 3")}
      {now > from && curve(points.slice(from, now + 1), colors.warn, 1.8, "way")}
      <circle cx={sx} cy={sy} r={6} fill="none" stroke={colors.success} strokeWidth={2.4} />
      <circle data-drift-point cx={x} cy={y} r={6} fill={colors.qkd} stroke={colors.textPri} strokeWidth={1.4} />
    </svg>
  );
}

const CW = 440, CH = 336, L = 46, RR = 14, T = 30, B = 48, AGE_TICKS = [[1, "1 s"], [10, "10 s"], [60, "1 min"], [600, "10 min"], [3600, "1 h"]] as const, ERROR_TICKS = [0.1, 1, 10, 50];
const cx = (s: number) => L + (Math.log10(s) / Math.log10(3600)) * (CW - L - RR), cy = (e: number) => T + (1 - Math.log10(Math.max(e, 0.1) / 0.1) / Math.log10(600)) * (CH - T - B);
function Chart({ curves }: { curves: { name: string; colour: string; at: readonly number[]; model?: number }[] }) {
  const path = (v: readonly (readonly [number, number])[]) => `M${v.map(([s, e]) => `${cx(s).toFixed(1)} ${cy(e).toFixed(1)}`).join("L")}`;
  return (
    <svg id={CHART_ID} viewBox={`0 0 ${CW} ${CH}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}
         aria-label={`Mean calculated error against the age of the receiver's setting, both on scales by the power of ten. ${curves.map((c) => `${c.name}: ${data.ages.map((a, i) => [a, c.at[i]] as const).filter(([a]) => a === 10 || a === 60 || a === 600).map(([a, e]) => `${percent(e)} after ${ageSays(a)}`).join(", ")}`).join(". ")}.`}>
      <text x={L} y={18} fontSize={13} fontWeight={600} fill={colors.textPri}>Bits read wrong on average (%), calculated</text>
      {ERROR_TICKS.map((e) => <g key={e}><line x1={L} x2={CW - RR} y1={cy(e)} y2={cy(e)} stroke={colors.border} /><text x={L - 7} y={cy(e) + 4} textAnchor="end" fontSize={13} fill={colors.textSec}>{e}</text></g>)}
      {AGE_TICKS.map(([s, says]) => <g key={s}><line x1={cx(s)} x2={cx(s)} y1={T} y2={CH - B} stroke={colors.border} /><text x={cx(s)} y={CH - B + 18} textAnchor={s === 3600 ? "end" : "middle"} fontSize={13} fill={colors.textSec}>{says}</text></g>)}
      <text x={(L + CW - RR) / 2} y={CH - 8} textAnchor="middle" fontSize={13} fill={colors.textSec}>since Bob set his polarisers</text>
      <line x1={L} x2={CW - RR} y1={cy(11)} y2={cy(11)} stroke={colors.textSec} strokeDasharray="2 4" /><text x={L + 6} y={cy(11) - 5} fontSize={13} fill={colors.textSec}>11 %: the usual limit of BB84</text>
      {curves.map((c) => <g key={c.name}>
        {c.model !== undefined && <path d={path(Array.from({ length: 60 }, (_, i) => { const s = 10 ** ((i / 59) * Math.log10(3600)); return [s, 100 * randomWalk(c.model!, s)] as const; }).filter(([, e]) => e >= 0.1))} fill="none" stroke={c.colour} strokeWidth={1.4} strokeDasharray="5 4" />}
        <path data-curve={c.name} d={path(data.ages.map((a, i) => [a, c.at[i]] as const))} fill="none" stroke={c.colour} strokeWidth={2.4} />
        {data.ages.map((a, i) => <circle key={a} cx={cx(a)} cy={cy(c.at[i])} r={2.8} fill={c.colour} />)}
      </g>)}
    </svg>
  );
}

export default function PolarisationDrift({ channelError }: { /** The page's own misalignment error e_d. */ channelError: number }) {
  const [id, setId] = useState<LineId>("sundhausen-erfurt"), [hour, setHour] = useState<HourId>("windy"), [minutes, setMinutes] = useState(0), [turn, setTurn] = useState(0), [shown, setShown] = useState<Shown>("lines");
  const steps = useMemo(() => driftSteps(id, hour, minutes), [id, hour, minutes]), { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const line = data.lines[id], points = pointsOf(id, hour), wrong = useMemo(() => errorsOf(points, minutes), [points, minutes]);
  const now = (Math.max(0, state.cursor) * 60) / EVERY, field = { ...text, display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap", maxWidth: "100%" } as const, choose = { minWidth: 0, maxWidth: "100%" } as const;
  const at = (l: LineId, age: number) => data.lines[l].error.find(([a]) => a === age)![1], gusts = line.gusts.by, tenth = data.ages.indexOf(10), fifth = data.ages.indexOf(300);
  const curves = shown === "lines" ? LINES.map((l) => ({ name: NAMES[l], colour: LINE_COLOURS[l], at: data.lines[l].error.map(([, mean]) => mean), model: data.lines[l].linewidth_hz }))
    : shown === "day" ? [{ name: "9 to 16 h", colour: colors.warn, at: line.day.day.error }, { name: "20 to 6 h", colour: colors.accent, at: line.day.night.error }]
    : gusts.map((g, i) => ({ name: g.to > 90 ? `gusts of ${g.from} m/s and more` : `gusts of ${g.from} to ${g.to} m/s`, colour: GUST_COLOURS[i], at: g.error }));
  const head = { ...cell, textAlign: "left" as const, color: colors.textPri }, age = ageFor(id, channelError);
  return (
    <Panel title="The same sphere, measured in laid fibre" style={{ marginTop: 16 }}>
      <p style={{ ...text, marginTop: 0 }}>
        A fibre in the ground or on poles turns the light, and the turn changes. In two published records a polarimeter read the light of a laser after some 70 km of fibre in Thuringia, for days. Here
        Bob sets his polarisers by that light and leaves them so. No bits were sent: what he would read wrong is calculated from the turn of the light.
      </p>
      <div style={{ display: "flex", gap: 14, flexWrap: "wrap", marginBottom: 8 }}>
        <label style={field}>Fibre<select aria-label="Fibre" value={id} onChange={(e) => setId(e.target.value as LineId)} style={choose}>{LINES.map((l) => <option key={l} value={l}>{NAMES[l]}</option>)}</select></label>
        <label style={field}>The hour<select aria-label="The hour" value={hour} onChange={(e) => setHour(e.target.value as HourId)} style={choose}>{Object.entries(HOURS).map(([k, says]) => <option key={k} value={k}>{says}</option>)}</select></label>
        <label style={field}>Bob sets his polarisers<select aria-label="Bob sets his polarisers" value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} style={choose}>{Object.entries(EVERY_MINUTES).map(([k, says]) => <option key={k} value={k}>{says}</option>)}</select></label>
        <label style={field}>Lines of the chart<select aria-label="Lines of the chart" value={shown} onChange={(e) => setShown(e.target.value as Shown)} style={choose}><option value="lines">both fibres</option><option value="gusts">this fibre, by the gusts</option><option value="day">this fibre, by day and by night</option></select></label>
      </div>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the measured hour" />
      <div style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "flex-start", maxWidth: 1000 }}>
        <div style={{ flex: "2 1 280px", minWidth: 0, maxWidth: 420 }}><Walk points={points} now={now} from={setBy(now, minutes)} turn={VIEW.turn + turn} /></div>
        <div style={{ flex: "3 1 290px", minWidth: 0 }}><Chart curves={curves} /></div>
      </div>
      <p style={{ ...text, margin: "6px 0 0" }}>
        {curves.map((c) => <span key={c.name} style={{ marginRight: 14, display: "inline-block" }}><span aria-hidden style={{ display: "inline-block", width: 14, height: 3, background: c.colour, verticalAlign: "middle", marginRight: 6 }} />{c.name}</span>)}
        {shown === "lines" && <span>Dashed: a random walk on the sphere, fitted to each.</span>}
      </p>
      <label style={{ ...field, marginTop: 6 }}>Turn this view<input type="range" min={-180} max={180} step={5} value={turn} onChange={(e) => setTurn(Number(e.target.value))} style={{ flex: "0 1 260px", minWidth: 0 }} /></label>
      <p role="status" data-testid="drift-says" style={{ fontSize: 14, color: colors.textPri, lineHeight: 1.5, margin: "8px 0" }}>
        In this hour, from {line.hours[hour].began} on, {percent(100 * meanOf(wrong))} of the bits would be wrong on average, and {percent(100 * Math.max(...wrong))} at worst. The strongest gust in ten minutes was {line.hours[hour].gust.toFixed(1)} m/s on average.
      </p>
      <ScrollRegion aria-label="The error by the age of the setting">
        <table style={{ borderCollapse: "collapse", fontSize: 12, minWidth: 420 }}>
          <thead><tr>{["Setting is this old", "Would be wrong on average", "Half the time below", "Nine times in ten below"].map((t) => <th key={t} scope="col" style={head}>{t}</th>)}</tr></thead>
          <tbody>{line.error.filter(([a]) => [1, 10, 60, 300, 600, 3600].includes(a)).map(([a, mean, median, ninety]) => <tr key={a}><th scope="row" style={{ ...head, fontWeight: 400 }}>{ageSays(a)}</th>{[mean, median, ninety].map((v, i) => <td key={i} style={cell}>{percent(v)}</td>)}</tr>)}</tbody>
        </table>
      </ScrollRegion>
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>The table is over the whole record of this fibre, {(line.seconds / 86400).toFixed(1)} days. {age ? `The run above has a misalignment error of ${percent(100 * channelError)}: here a setting has reached that on average when it is ${ageSays(age)} old.` : ""}</li>
        <li>
          Gusts raise the error of a setting that is seconds old: ten seconds after the setting it is {percent(gusts[0].error[tenth])} where they stay below {gusts[0].to} m/s, and {percent(gusts[gusts.length - 1].error[tenth])} where
          they reach {gusts[gusts.length - 1].from} m/s. After some minutes the hour of the day matters more: when the setting is five minutes old the error is {percent(line.day.day.error[fifth])} from 9 to 16 h and {percent(line.day.night.error[fifth])} from 20 to 6 h.
          The gusts are those of one weather station near Erfurt, some 60 km from Nordhausen{gusts[gusts.length - 1].days === 1 ? "; here the strongest are all of one day" : ""}. The polarimeter&apos;s clock is taken as German winter time.
        </li>
        <li>
          Presumably on the line to Erfurt, with 51 of its 70 km on poles, a QKD system ran for 22 days of another month and corrected the polarisation as it went. Of its sifted bits 13.3 ± 9.6 % were wrong, more of them when
          the wind blew, and it made key while the error was low (<a href="https://arxiv.org/abs/2608.18869v2" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:2608.18869v2</a>, Table I and Fig. 3). Its authors find this
          consistent with the finite speed of that control together with polarisation mode dispersion.
        </li>
        <li>An average above 11 % does not mean that there is no key: for a part of the time the error is lower. And 11 % is the limit of an ideal BB84 that corrects its errors one way and has this error in both of its bases, whereas here only one polarisation was sent, and a turn about this very state does not show.</li>
        <li>
          Each point is the mean of a second, so faster shaking is averaged out. Judged by every single reading, the error one second after the setting is {percent(line.single[1])} and not {percent(at(id, 1))}.
          {line.readings_without_light > 0 && " Twice, for some five minutes together, no light came through this fibre; that time is left out."}
        </li>
        <li>The dashed random walk is that of Czegledi <i>et al.</i>, <a href="https://doi.org/10.1038/srep21217" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Sci. Rep. 6, 21217 (2016)</a>, eq. 23, with one number fitted: {(1e6 * line.linewidth_hz).toFixed(0)} µHz here. It is near the measurement from about a minute on, and far too low in the first seconds. They found 0.06 µHz on 127 km of buried fibre.</li>
      </ul>
      <ExportToolbar name="bb84-drift" logProvider={() => replayLog("the measured hour", steps, state)} pngTargetSelector={`#${CHART_ID}`}
                     jsonProvider={() => ({ source: LINES.map((l) => `${data.lines[l].creator}, ${data.lines[l].title}, https://doi.org/${data.lines[l].doi}`), model: "the turn of the light is measured; no bits were sent, and what a receiver would read wrong is calculated from it", wind: data.wind, licence: data.licence, changes: data.changes, fibre: NAMES[id], hour: line.hours[hour], bob_sets_every_minutes: minutes, wrong_on_average: meanOf(wrong), error_by_age: line.error, by_gusts: line.gusts, by_day: line.day, at_each_single_reading: line.single, linewidth_hz: line.linewidth_hz })}
                     csvProvider={() => points.map((p, i) => ({ second: i * EVERY, s1: p[0], s2: p[1], s3: p[2], wrong: wrong[i].toFixed(6) }))} />
      <div style={{ ...text, color: colors.textMute, marginTop: 8 }}>
        Data: {LINES.map((l, i) => <span key={l}>{i > 0 && "; "}{data.lines[l].creator}, <a href={`https://doi.org/${data.lines[l].doi}`} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>{NAMES[l]}</a>, {data.lines[l].publisher} ({data.lines[l].year})</span>)}. Gusts: <a href={data.wind.url} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Deutscher Wetterdienst</a>, station Erfurt-Weimar. All <a href={data.licence_url} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>{data.licence}</a>; changed: {data.changes}
      </div>
    </Panel>
  );
}
