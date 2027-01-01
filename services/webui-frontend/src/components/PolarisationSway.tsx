import { useMemo, useState } from "react";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import { GUST_COLOURS, NAMES, Walk } from "./PolarisationDrift";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { FIGURE_MIN_PX, usePrefersReducedMotion } from "../lib/layout";
import { replayLog } from "../lib/replay/replay";
import data, { facing, LINES, minuteOf, sagOf, swayAt, swaySteps, swayTrace, type LineId } from "../lib/sim/polarisationDrift";
import { useDrawn3d } from "../lib/useDrawn3d";

/** `/bb84`: what the light does within seconds, measured: a minute of it on the sphere, and its spectrum by the wind (checklist row 4.4d.17). */
const SPHERE_ID = "bb84-sway-sphere-svg", CHART_ID = "bb84-sway-chart-svg", TRACE_ID = "bb84-sway-trace-svg";
/** Seconds of the way that are drawn bright. */
const BRIGHT = 10;
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const, link = { color: colors.accent } as const;
const W = 460, H = 336, L = 46, R = 14, T = 48, B = 48, X_TICKS = [0.01, 0.1, 1, 10], Y_TICKS = [1, 10, 100], Y0 = 0.4, Y1 = 400;
const x = (hz: number) => L + ((Math.log10(hz) + 2) / 3) * (W - L - R), y = (v: number) => T + (1 - Math.log10(Math.min(Y1, Math.max(Y0, v)) / Y0) / Math.log10(Y1 / Y0)) * (H - T - B);
const gustSays = (g: { from: number; to: number }) => (g.to > 90 ? `gusts of ${g.from} m/s and more` : `gusts of ${g.from} to ${g.to} m/s`);
const variance = (v: readonly number[]) => { const m = v.reduce((a, b) => a + b, 0) / v.length; return v.reduce((a, b) => a + (b - m) ** 2, 0) / v.length; };
const names = (v: readonly string[]) => (v.length < 2 ? v.join() : `${v.slice(0, -1).join(", ")} and ${v.at(-1)}`);

function Spectrum({ line }: { line: LineId }) {
  const { hz, by, peaks } = data.lines[line].sway;
  return (
    <svg id={CHART_ID} viewBox={`0 0 ${W} ${H}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}
         aria-label={`How strongly the light moves on the sphere against how many times a second, on the line ${NAMES[line]}. Whatever the wind, there are peaks at ${names(peaks.map((p) => `${p.toFixed(2)} hertz`))}. ${by.map((b) => `With ${gustSays(b)} it is ${b.deg_per_root_hz[hz.findIndex((f) => f >= peaks[0])].toFixed(0)} degrees per root hertz at the first of them`).join("; ")}.`}>
      <text x={L} y={18} fontSize={13} fontWeight={600} fill={colors.textPri}>Motion (degrees per √Hz), computed from the readings</text>
      {Y_TICKS.map((v) => <g key={v}><line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke={colors.border} /><text x={L - 7} y={y(v) + 4} textAnchor="end" fontSize={13} fill={colors.textSec}>{v}</text></g>)}
      {X_TICKS.map((f) => <g key={f}><line x1={x(f)} x2={x(f)} y1={T} y2={H - B} stroke={colors.border} /><text x={x(f)} y={H - B + 18} textAnchor={f === 10 ? "end" : "middle"} fontSize={13} fill={colors.textSec}>{f}</text></g>)}
      <text x={(L + W - R) / 2} y={H - 8} textAnchor="middle" fontSize={13} fill={colors.textSec}>times a second (Hz)</text>
      {peaks.map((p) => <g key={p} data-peak={p}><line x1={x(p)} x2={x(p)} y1={T - 6} y2={H - B} stroke={colors.textSec} strokeDasharray="2 4" /><text x={x(p)} y={T - 10} textAnchor="middle" fontSize={13} fill={colors.textPri}>{p.toFixed(2)}</text></g>)}
      {by.map((b, i) => <path key={b.from} data-curve={b.from} d={`M${b.deg_per_root_hz.map((v, k) => `${x(hz[k]).toFixed(1)} ${y(v).toFixed(1)}`).join("L")}`} fill="none" stroke={GUST_COLOURS[i]} strokeWidth={1.8} />)}
    </svg>
  );
}

const TW = 900, TH = 200, TL = 46, TT = 30, TB = 44;
/** The same minute as a line: what the sphere shows up to the step, and the rest of it faint. */
function Trace({ line, now, hz }: { line: LineId; now: number; hz: number }) {
  const at = useMemo(() => swayTrace(line), [line]), n = data.lines[line].sway.minute.points_per_second, most = Math.ceil(Math.max(...at.map(Math.abs)) / 10) * 10, part = useMemo(() => swayAt(line, hz), [line, hz]);
  const tx = (i: number) => TL + (i / (at.length - 1)) * (TW - TL - R), ty = (v: number) => TT + ((most - v) / (2 * most)) * (TH - TT - TB), path = (v: number[]) => `M${v.map((d, i) => `${tx(i).toFixed(1)} ${ty(d).toFixed(1)}`).join("L")}`;
  return (
    <svg id={TRACE_ID} viewBox={`0 0 ${TW} ${TH}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8, minWidth: 560 }}
         aria-label={`The measured minute along its main direction on the sphere: it swings up to ${Math.max(...at.map(Math.abs)).toFixed(0)} degrees from its mean. Shown up to second ${now / n}. The part of it that swings ${hz.toFixed(2)} times a second goes ${part.size.toFixed(0)} degrees to either side.`}>
      <text x={TL} y={18} fontSize={13} fontWeight={600} fill={colors.textPri}>The same minute along its main direction (degrees)</text>
      {[-most, 0, most].map((v) => <g key={v}><line x1={TL} x2={TW - R} y1={ty(v)} y2={ty(v)} stroke={colors.border} /><text x={TL - 7} y={ty(v) + 4} textAnchor="end" fontSize={13} fill={colors.textSec}>{v}</text></g>)}
      {[0, 10, 20, 30, 40, 50, 60].map((s) => <g key={s}><line x1={tx(s * n)} x2={tx(s * n)} y1={TT} y2={TH - TB} stroke={colors.border} /><text x={tx(s * n)} y={TH - TB + 17} textAnchor={s === 60 ? "end" : "middle"} fontSize={13} fill={colors.textSec}>{s}</text></g>)}
      <text x={(TL + TW - R) / 2} y={TH - 7} textAnchor="middle" fontSize={13} fill={colors.textSec}>seconds</text>
      <path d={path(at)} fill="none" stroke={colors.textMute} strokeWidth={1.2} />
      <path data-part={hz} d={`M${Array.from({ length: 1201 }, (_, i) => `${tx((i / 20) * n).toFixed(1)} ${ty(part.size * part.at(i / 20)).toFixed(1)}`).join("L")}`} fill="none" stroke={colors.accent} strokeWidth={1.3} />
      {now > 0 && <path data-shown d={path(at.slice(0, now + 1))} fill="none" stroke={colors.warn} strokeWidth={2} />}
      <circle cx={tx(now)} cy={ty(at[now])} r={5} fill={colors.qkd} stroke={colors.textPri} strokeWidth={1.4} />
    </svg>
  );
}

const span3d = () => import("./Span3dView").then((m) => m.default);
/** The span seen along the line, where there is no 3D: it hangs from its holder and swings. */
function SpanEndOn({ sag, state, label, caption }: { sag: number; state: number; label: string; caption: string }) {
  const long = Math.max(4, sag * 9), angle = (state * 32 * Math.PI) / 180;
  return (
    <svg id="span-svg" viewBox="0 0 880 300" width="100%" role="img" aria-label={`${label}. Seen along the line, in a plane.`} style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}>
      <text x={440} y={20} textAnchor="middle" fontSize={14} fontWeight={600} fill={colors.warn}>{caption}</text>
      <line x1={470} x2={470} y1={40} y2={284} stroke={colors.textMute} strokeWidth={5} /><line x1={425} x2={485} y1={50} y2={50} stroke={colors.textMute} strokeWidth={5} />
      <path d={`M${440 - Math.sin(0.56) * long} ${50 + Math.cos(0.56) * long}A${long} ${long} 0 0 0 ${440 + Math.sin(0.56) * long} ${50 + Math.cos(0.56) * long}`} fill="none" stroke={colors.textSec} strokeDasharray="3 4" />
      <line x1={440} y1={50} x2={440 + Math.sin(angle) * long} y2={50 + Math.cos(angle) * long} stroke={colors.warn} strokeWidth={2} />
      <circle data-span-point cx={440 + Math.sin(angle) * long} cy={50 + Math.cos(angle) * long} r={6} fill={colors.qkd} stroke={colors.textPri} strokeWidth={1.4} />
    </svg>
  );
}

export default function PolarisationSway() {
  const [id, setId] = useState<LineId>("sundhausen-erfurt"), [turn, setTurn] = useState(0), [pace, setPace] = useState(0);
  const { host, View, fail, choice } = useDrawn3d(span3d, "The span, drawn", ""), reduced = usePrefersReducedMotion();
  const steps = useMemo(() => swaySteps(id), [id]), { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const [slow, both] = data.lines["sundhausen-erfurt"].sway.peaks, { sway } = data.lines[id], points = minuteOf(id), face = facing(id), now = Math.max(0, state.cursor) * sway.minute.points_per_second;
  const hertz = sway.peaks[pace], sag = sagOf(hertz), part = useMemo(() => swayAt(id, hertz), [id, hertz]), share = (100 * part.size ** 2) / 2 / variance(swayTrace(id)), metres = sag < 1 ? `${(100 * sag).toFixed(0)} cm` : `${sag.toFixed(1)} m`;
  const spanLabel = `A span of an aerial line that swings from side to side ${hertz.toFixed(2)} times a second and hangs through by ${metres}`, spanCaption = `A span that swings ${hertz.toFixed(2)} times a second hangs through by ${metres} (a model)`;
  const grown = (l: LineId) => { const s = data.lines[l].sway, k = s.hz.findIndex((f) => f >= s.peaks[0]); return s.by.at(-1)!.deg_per_root_hz[k] / s.by[0].deg_per_root_hz[k]; };
  const field = { ...text, display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap", maxWidth: "100%" } as const, hz = (l: LineId) => names(data.lines[l].sway.peaks.map((p) => p.toFixed(2)));
  return (
    <Panel title="What the light does within seconds: the line sways" style={{ marginTop: 16 }}>
      <p style={{ ...text, marginTop: 0 }}>The same two records, read as fast as the polarimeter gave them, some 4 and 17 times a second. On the left is a minute of the ten with the strongest gust. On the right the motion of the whole record is taken apart by how fast it is, in calm air and in wind.</p>
      <label style={{ ...field, marginBottom: 8 }}>The swaying fibre<select aria-label="The swaying fibre" value={id} onChange={(e) => { setId(e.target.value as LineId); setPace(0); }} style={{ minWidth: 0, maxWidth: "100%" }}>{LINES.map((l) => <option key={l} value={l}>{NAMES[l]}</option>)}</select></label>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the measured minute" />
      <div style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "flex-start", maxWidth: 1000 }}>
        <div style={{ flex: "2 1 280px", minWidth: 0, maxWidth: 420 }}><Walk id={SPHERE_ID} points={points} now={now} from={Math.max(0, now - BRIGHT * sway.minute.points_per_second)} turn={face.turn + turn} above={face.above} title={`Measured, ${sway.minute.points_per_second} points a second, the last ${BRIGHT} s bright`} says={`in the first ${now / sway.minute.points_per_second} seconds of the minute: from where it was ${BRIGHT} seconds before, or at the start,`} /></div>
        <div style={{ flex: "3 1 290px", minWidth: 0 }}><Spectrum line={id} /></div>
      </div>
      <ScrollRegion aria-label="The measured minute as a line" style={{ marginTop: 12, maxWidth: 1000 }}><Trace line={id} now={now} hz={hertz} /></ScrollRegion>
      <p style={{ ...text, margin: "6px 0 0" }}>{sway.by.map((b, i) => <span key={b.from} style={{ marginRight: 14, display: "inline-block" }}><span aria-hidden style={{ display: "inline-block", width: 14, height: 3, background: GUST_COLOURS[i], verticalAlign: "middle", marginRight: 6 }} />{gustSays(b)}</span>)}</p>
      <div style={{ display: "flex", gap: 14, flexWrap: "wrap", margin: "12px 0 0", alignItems: "center" }}>
        <label style={{ ...field, marginBottom: 8 }}>The span swings<select aria-label="The span swings" value={pace} onChange={(e) => setPace(Number(e.target.value))} style={{ minWidth: 0, maxWidth: "100%" }}>{sway.peaks.map((p, i) => <option key={p} value={i}>{p.toFixed(2)} times a second</option>)}</select></label>{choice}
      </div>
      <div ref={host}>
        {View ? <View key={`${id} ${pace}`} sag={sag} hz={hertz} state={part.at} turned={part.size} label={spanLabel} caption={spanCaption} motion={reduced ? "still" : state.playing ? "run" : "step"} periodMs={stepMs} stageId={state.cursor < 0 ? null : String(state.cursor)} ticks={state.cursor + 1} onFail={fail} />
          : <ScrollRegion aria-label="The swinging span, drawn"><div style={{ minWidth: FIGURE_MIN_PX, maxWidth: 880 }}><SpanEndOn sag={sag} state={part.at(Math.max(0, state.cursor))} label={spanLabel} caption={spanCaption} /></div></ScrollRegion>}
      </div>
      <p style={{ ...text, margin: "6px 0 0" }} data-testid="span-says">
        If the light turns with the swing of a span, it is a span like this. It swings with the blue line of the minute above: the part of the minute at {hertz.toFixed(2)} Hz, {part.size.toFixed(0)}° to either side and {share < 1 ? "less than 1" : share.toFixed(0)} % of that minute&apos;s motion. How far the span hangs through is to scale with its holders, 26 m high as on a power line. How
        long it is and how far it swings are not known: it is drawn with 32° to either side.{View && " Linear light would leave it turned by half the angle on the sphere, as the arrow that arrives."}{sag < 0.5 && " A span that hangs through so little is hardly slack at all: this pace is more likely a shorter wave on the spans."}
      </p>
      <label style={{ ...field, marginTop: 6 }}>Turn this sphere<input type="range" min={-180} max={180} step={5} value={turn} onChange={(e) => setTurn(Number(e.target.value))} style={{ flex: "0 1 260px", minWidth: 0 }} /></label>
      <p role="status" data-testid="sway-says" style={{ fontSize: 14, color: colors.textPri, lineHeight: 1.5, margin: "8px 0" }}>
        On this line the light sways about {names(sway.peaks.map((p) => `${p.toFixed(2)} times a second (once in ${(1 / p).toFixed(1)} s)`))}, in calm air and in wind. In the strongest wind the first of these peaks is {grown(id).toFixed(0)} times as high as in the calm{data.lines[id].gusts.by.at(-1)!.days === 1 ? ", and all of that wind is of one day" : ""}.
      </p>
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>The peaks stay where they are when the wind rises, and grow. So does a thing that swings at its own pace and is pushed. They are at {hz("sundhausen-erfurt")} Hz on the line to Erfurt, and at {hz("sundhausen-nordhausen")} Hz on the one to Nordhausen. The gusts are those of a weather station near Erfurt, some 60 km from Nordhausen.</li>
        <li>My reading, which the records do not settle: it is the spans of the line that sway from side to side. Presumably 51 of the 70 km to Erfurt are on poles (<a href="https://arxiv.org/abs/2608.18869v2" target="_blank" rel="noreferrer" style={link}>arXiv:2608.18869v2</a>).
          A span swings like a string under its own weight, and one that swings f times a second hangs through by g/(32 f²), if the light turns once with each swing: {sagOf(slow).toFixed(1)} m for {slow.toFixed(2)} Hz, and {sagOf(both).toFixed(1)} m for {both.toFixed(2)} Hz, near which the other line has a peak too.
          For the faster peaks it would hardly hang at all; they may be shorter waves on the same spans.</li>
        <li>Others saw the same range: on aerial fibre along a power line in Sweden the polarisation moved more between 0.1 and 1 Hz in the three hours before an excavator broke a buried part of the cable (Mazur <i>et al.</i>, <a href="https://arxiv.org/abs/2307.01291v1" target="_blank" rel="noreferrer" style={link}>arXiv:2307.01291v1</a>, Fig. 2).
          And over 15 km partly in the air and partly in the ground most of the motion was slower than 0.01 Hz (Ramaswamy <i>et al.</i>, <a href="https://arxiv.org/abs/2607.07629v3" target="_blank" rel="noreferrer" style={link}>arXiv:2607.07629v3</a>); here too the slowest motion is the strongest.</li>
        <li>That is why the light on the line to Nordhausen stands nearer to an earlier point after two seconds than after one. A control that looks once a second sees the sway at some moment of it, and cannot follow it.</li>
        <li>Each curve is the median over stretches of ten minutes ({sway.by.map((b) => b.stretches).join(", ")} of them on this line), less their mean and slope. What is faster than {sway.hz.at(-1)!.toFixed(1)} Hz is not shown: the polarimeter read too seldom. The peaks are not its own doing: each record has stretches read at different rates, and they stay where they are.</li>
      </ul>
      <ExportToolbar name="bb84-sway" pngTargetSelector={`#${CHART_ID}`}
                     logProvider={() => replayLog("the measured minute", steps, state, View ? "in three dimensions" : "flat")}
                     jsonProvider={() => ({ source: `${data.lines[id].creator}, ${data.lines[id].title}, https://doi.org/${data.lines[id].doi}`, model: "the turn of the light is measured, and its spectrum is computed from the readings; no bits were sent", licence: data.licence, changes: data.changes, wind: data.wind.source, fibre: NAMES[id], spectrum_hz: sway.hz, peaks_hz: sway.peaks, by_gust: sway.by, minute: sway.minute })}
                     csvProvider={() => sway.hz.map((f, k) => ({ fibre: NAMES[id], hz: f, ...Object.fromEntries(sway.by.map((b) => [`deg_per_root_hz_gusts_from_${b.from}`, b.deg_per_root_hz[k]])) }))} />
    </Panel>
  );
}
