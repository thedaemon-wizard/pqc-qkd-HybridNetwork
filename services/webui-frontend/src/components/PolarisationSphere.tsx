import { useLayoutEffect, useMemo, useRef, useState } from "react";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import ScrollRegion from "./ScrollRegion";
import { sphereDrawing } from "./sphereDrawing";
import { cell, colors } from "../lib/commonStyles";
import { usePrefersReducedMotion } from "../lib/layout";
import { replayLog } from "../lib/replay/replay";
import { arrives, AXES, chance, EVE_AXES, eveKnows, qber, resent, sphereSteps, STATE_IDS, STATES, turned, turnForError, VIEW, wrong, type AxisId, type StateId, type V3, type Way } from "../lib/sim/polarisation";

/** `/bb84`: the four polarisations on the Poincaré sphere, and what the way or an eavesdropper does to them (lib/sim/polarisation.ts; checklist row 4.4d.14). */
export const SPHERE_SVG_ID = "bb84-sphere-svg";
const PAPER = "Gisin et al., Rev. Mod. Phys. 74, 145 (2002)", URL = "https://arxiv.org/abs/quant-ph/0101098";
const W = 480, H = 474, CX = 240, CY = 258, R = 156;
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const;
const WAYS = { nothing: "nothing", turn: "the fibre turns the light", resend: "Eve measures in the two bases and sends on", between: "Eve measures half way between the bases and sends on", shrink: "Eve lets a probe touch the light, the same way for every state" } as const;
const AXIS_SAYS: Record<AxisId, string> = { circular: "as when Bob's device is rotated against Alice's", HV: "as when horizontal is delayed against vertical", DA: "as when one diagonal is delayed against the other" };
/** What an angle on the sphere is in the laboratory: half of it where devices are rotated, a delay of the same angle in a waveplate. */
const inLab = (axis: AxisId, degrees: number) => (axis === "circular" ? `${degrees / 2}° between the devices` : `a delay of ${degrees}°`);

/** The sphere with one step's marks. `moved` is how far along its way the point has come, 0 to 1. */
function Sphere({ id, way, turn, lights, moved }: { id: StateId; way: Way; turn: number; lights: readonly string[]; moved: number }) {
  const { xy, curve, line, ball } = sphereDrawing(CX, CY, R, turn);
  const on = (part: string) => lights.includes(part), sent = STATES[id].at, end = arrives(sent, way), minus = (v: V3): V3 => [-v[0], -v[1], -v[2]];
  const jumps = way.kind === "resend" || way.kind === "between" ? resent(sent, way.kind) : [];
  const now: V3 = way.kind === "turn" ? turned(sent, AXES[way.axis], way.degrees * moved) : [0, 1, 2].map((i) => sent[i] + (end[i] - sent[i]) * moved) as unknown as V3;
  const [nx, ny] = xy(now), foot = chance(end, sent) * 2 - 1;
  const label = (v: V3, name: string, lab: number | null) => {
    const [x, y] = xy([v[0] * 1.19, v[1] * 1.19, v[2] * 1.13]), a = lab === null ? 0 : (lab * Math.PI) / 180, dx = 11 * Math.cos(a), dy = -11 * Math.sin(a);
    return (
      <g key={name} data-state={name}>
        {lab === null ? <path d={`M${x + (v[2] > 0 ? 4 : -4)} ${y - 5}A6.5 6.5 0 1 ${v[2] > 0 ? 1 : 0} ${x + (v[2] > 0 ? -4 : 4)} ${y - 5}`} fill="none" stroke={colors.textSec} strokeWidth={1.8} markerEnd="url(#sphere-loop)" /> : <line x1={x - dx} y1={y - dy} x2={x + dx} y2={y + dy} stroke={colors.textPri} strokeWidth={2.2} markerStart="url(#sphere-tip)" markerEnd="url(#sphere-tip)" />}
        <text x={x} y={y + (y > CY ? 28 : -16)} textAnchor="middle" fontSize={14} fill={lab === null ? colors.textSec : colors.textPri}>{name}</text>
      </g>);
  };
  return (
    <svg id={SPHERE_SVG_ID} viewBox={`0 0 ${W} ${H}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}
         aria-label={`The Poincaré sphere with BB84's four polarisations on its equator. Alice sends ${STATES[id].name} light. ${on("way") ? `On the way: ${WAYS[way.kind]}${way.kind === "turn" ? `, by ${way.degrees} degrees, ${AXIS_SAYS[way.axis]}` : ""}.` : ""} ${on("basis") ? `Bob reads her bit wrong with ${(100 * wrong(id, way)).toFixed(1)} percent.` : ""}`}>
      <defs><marker id="sphere-tip" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill={colors.textPri} /></marker><marker id="sphere-loop" viewBox="0 0 10 10" refX="5" refY="5" markerWidth="4.5" markerHeight="4.5" orient="auto"><path d="M0 0L10 5L0 10z" fill={colors.textSec} /></marker></defs>
      <text x={W / 2} y={20} textAnchor="middle" fontSize={13} fontWeight={600} fill={colors.warn}>A model, not a measurement; drawn after Fig. 2 of<tspan x={W / 2} dy={17}>{PAPER}</tspan></text>
      {ball}
      {on("way") && way.kind === "turn" && line(times(AXES[way.axis], 1.08), times(AXES[way.axis], -1.08), colors.vpn, 2.4, "axis", "8 4")}
      {on("way") && jumps.length > 0 && EVE_AXES[way.kind as "resend" | "between"].map((m, i) => line(m, minus(m), colors.danger, 2, `eve${i}`, "8 4"))}
      {on("way") && way.kind === "turn" && curve(Array.from({ length: 49 }, (_, i) => turned(sent, AXES[way.axis], (way.degrees * moved * i) / 48)), colors.warn, 3, "arc")}
      {on("way") && jumps.filter((j) => j.chance > 0.001).map((j, i) => { const [x, y] = xy(j.at); return <g key={i} data-jump>{line(sent, j.at, colors.danger, 1.2, `jump${i}`, "2 3")}<circle cx={x} cy={y} r={3 + 9 * Math.sqrt(j.chance)} fill={colors.danger} fillOpacity={0.35} stroke={colors.danger} />
        <text x={x + (Math.abs(CX - x) < 70 ? 26 : (CX - x) * 0.17)} y={y + (y > CY ? -12 : 24)} textAnchor="middle" fontSize={14} fill={colors.textPri} stroke={colors.panelBg} strokeWidth={3} paintOrder="stroke">{Math.round(100 * j.chance)} %</text></g>; })}
      {on("way") && way.kind !== "turn" && line(sent, now, colors.warn, 3, "straight")}
      {on("basis") && <g data-basis>{line(sent, minus(sent), colors.success, 3, "basis")}{line(end, times(sent, foot), colors.success, 1.6, "foot", "3 3")}</g>}
      {on("others") && STATE_IDS.filter((s) => s !== id).map((s) => { const [x, y] = xy(arrives(STATES[s].at, way)); return <circle key={s} data-other={s} cx={x} cy={y} r={5} fill="none" stroke={colors.qkd} strokeWidth={2} />; })}
      {STATE_IDS.map((s) => { const [x, y] = xy(STATES[s].at); return <circle key={s} cx={x} cy={y} r={4.5} fill={s === id && on("sent") ? colors.textPri : colors.textMute} />; })}
      {STATE_IDS.map((s) => label(STATES[s].at, STATES[s].name, STATES[s].lab))}{label([0, 0, 1], "right circular", null)}{label([0, 0, -1], "left circular", null)}
      {on("sent") && <circle data-point cx={nx} cy={ny} r={7} fill={colors.qkd} stroke={colors.textPri} strokeWidth={1.5} />}
    </svg>
  );
}
const times = (v: V3, k: number): V3 => [v[0] * k, v[1] * k, v[2] * k];

export default function PolarisationSphere({ channelError }: { /** The page's own misalignment error e_d. */ channelError: number }) {
  const [id, setId] = useState<StateId>("D"), [kind, setKind] = useState<Way["kind"]>("turn"), [axis, setAxis] = useState<AxisId>("circular");
  const [degrees, setDegrees] = useState(40), [taken, setTaken] = useState(0.11), [turn, setTurn] = useState(0);
  const way = useMemo<Way>(() => (kind === "turn" ? { kind, axis, degrees } : kind === "shrink" ? { kind, qber: taken } : { kind }), [kind, axis, degrees, taken]);
  const steps = useMemo(() => sphereSteps(id, way), [id, way]), { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const reduced = usePrefersReducedMotion(), [moved, setMoved] = useState(1), before = useRef(state.cursor), own = turnForError(channelError);
  // The step "The way" moves the point along; every other step, and reduced motion, shows it where it arrives.
  useLayoutEffect(() => {
    const came = before.current === 0 && state.cursor === 1;
    before.current = state.cursor;
    if (state.cursor === 0) { setMoved(0); return undefined; }
    if (!came || reduced) { setMoved(1); return undefined; }
    const started = performance.now();
    let frame = requestAnimationFrame(function step(t: number) {
      const p = Math.min(1, Math.max(0, (t - started) / (0.8 * stepMs)));
      setMoved(p);
      if (p < 1) frame = requestAnimationFrame(step);
    });
    setMoved(0);
    return () => { cancelAnimationFrame(frame); setMoved(1); };
  }, [state.cursor, reduced]); // eslint-disable-line react-hooks/exhaustive-deps
  const rows = STATE_IDS.map((s) => { const at = arrives(STATES[s].at, way); return { sent: STATES[s].name, s1: at[0], s2: at[1], s3: at[2], wrong: wrong(s, way) }; });
  const knows = kind === "resend" || kind === "between" ? eveKnows(kind) : null;
  const field = { ...text, display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap", maxWidth: "100%" } as const, head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const seenFrom = turn ? `turned by ${Math.abs(turn)}° to the ${turn < 0 ? "left" : "right"}` : "seen as in the review's figure";
  return (
    <Panel title="The four polarisations on the sphere (a model)" style={{ marginTop: 16 }}>
      <p style={{ ...text, marginTop: 0 }}>
        Every polarisation is a point on this sphere, and light that is partly unpolarised is a point inside it. BB84&apos;s four states stand on the equator, a quarter turn apart. A measurement
        is a line through the middle: the further along this line the point stands towards one end, the surer is that result. Rotating a polariser by some angle moves its own point by twice as much.
      </p>
      <div style={{ display: "flex", gap: 14, flexWrap: "wrap", marginBottom: 8 }}>
        <label style={field}>Alice sends<select aria-label="Alice sends" value={id} onChange={(e) => setId(e.target.value as StateId)}>{STATE_IDS.map((s) => <option key={s} value={s}>{STATES[s].name}</option>)}</select></label>
        <label style={field}>On the way<select aria-label="On the way" value={kind} onChange={(e) => setKind(e.target.value as Way["kind"])} style={{ minWidth: 0, maxWidth: "100%" }}>{Object.entries(WAYS).map(([k, says]) => <option key={k} value={k}>{says}</option>)}</select></label>
        {kind === "turn" && <label style={field}>How<select aria-label="How" value={axis} onChange={(e) => setAxis(e.target.value as AxisId)} style={{ minWidth: 0, maxWidth: "100%" }}>{Object.entries(AXIS_SAYS).map(([k, says]) => <option key={k} value={k}>{says}</option>)}</select></label>}
        {kind === "turn" && <label style={field}>Angle on the sphere<input type="range" aria-label="Angle on the sphere (degrees)" min={0} max={180} step={1} value={degrees} onChange={(e) => setDegrees(Number(e.target.value))} /><span>{degrees}°: {inLab(axis, degrees)}</span></label>}
        {kind === "shrink" && <label style={field}>Error the probe leaves<input type="range" aria-label="Error the probe leaves (percent)" min={0} max={50} step={1} value={Math.round(taken * 100)} onChange={(e) => setTaken(Number(e.target.value) / 100)} /><span>{Math.round(taken * 100)} %</span></label>}
      </div>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="one polarisation" />
      <ScrollRegion aria-label="The sphere of polarisations, drawn">
        <div style={{ minWidth: 300, maxWidth: 560, margin: "0 auto" }}><Sphere id={id} way={way} turn={VIEW.turn + turn} lights={steps[state.cursor]?.lights ?? []} moved={moved} /></div>
      </ScrollRegion>
      <p style={{ ...text, margin: "6px 0 0" }}>
        Yellow: the light that Alice sent, and as rings the other three states. Green: the line of Bob&apos;s measurement, with a dotted line to where the point stands along it.
        {kind === "turn" ? " Violet: the line that the fibre turns the light about." : kind === "resend" || kind === "between" ? " Red: the lines that Eve measures along, and where her photons go." : ""}
      </p>
      <label style={{ ...field, marginTop: 6 }}>Turn the view<input type="range" min={-180} max={180} step={5} value={turn} onChange={(e) => setTurn(Number(e.target.value))} style={{ flex: "0 1 260px", minWidth: 0 }} /><span data-testid="sphere-turn">{seenFrom}</span></label>
      <p role="status" style={{ fontSize: 14, color: colors.textPri, lineHeight: 1.5, margin: "8px 0" }}>
        Over the four states {(100 * qber(way)).toFixed(1)} % of Bob&apos;s bits are wrong.{knows && ` Once the bases are announced, Eve can name ${(100 * knows.names).toFixed(1)} % of Alice's bits. That is ${knows.bits.toFixed(3)} bit of information for each, on average.`}
      </p>
      <ScrollRegion aria-label="Where each of the four states arrives">
        <table style={{ borderCollapse: "collapse", fontSize: 12, minWidth: 520 }}>
          <thead><tr>{["Sent", "Arrives: S1", "S2", "S3", "Bob reads it wrong"].map((t) => <th key={t} scope="col" style={head}>{t}</th>)}</tr></thead>
          <tbody>{rows.map((r) => <tr key={r.sent}><th scope="row" style={{ ...head, fontWeight: 400 }}>{r.sent}</th>{[r.s1, r.s2, r.s3].map((v, i) => <td key={i} style={cell}>{(Math.abs(v) < 5e-4 ? 0 : v).toFixed(3)}</td>)}<td style={cell}>{(100 * r.wrong).toFixed(1)} %</td></tr>)}</tbody>
        </table>
      </ScrollRegion>
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>S1 is horizontal against vertical, S2 diagonal against antidiagonal, S3 right against left circular. Right is clockwise as seen by the one who receives the light; the review does not name the two.</li>
        <li>The run above does not turn anything: it changes a bit with the chance e<sub>d</sub>. Its present {(100 * channelError).toFixed(2)} % is what devices rotated against each other by {(own / 2).toFixed(1)}° would give, {own.toFixed(1)}° on the sphere.</li>
        <li>A turn about the line through two states leaves these two as they are and changes the other two, so that one basis has errors and the other none.</li>
        <li>Eve&apos;s two ways of measuring both leave a quarter of the bits wrong. In the two bases she is sure of every second bit and knows nothing of the others. Half way between them she names more bits, and yet knows less: she is never sure of one (the review&apos;s section on simple individual attacks).</li>
        <li>Not shown: how the polarisation drifts in a laid fibre. No public record of it was found that this page could be set beside (2026-12-31).</li>
      </ul>
      <ExportToolbar name="bb84-sphere" logProvider={() => replayLog("one polarisation", steps, state)} pngTargetSelector={`#${SPHERE_SVG_ID}`}
                     jsonProvider={() => ({ source: `${PAPER}, ${URL}`, model: "polarisations as points on the Poincaré sphere; nothing is measured", alice_sends: STATES[id].name, on_the_way: way, states: rows, qber: qber(way), eve: knows })}
                     csvProvider={() => rows.map((r) => ({ sent: r.sent, s1: r.s1.toFixed(6), s2: r.s2.toFixed(6), s3: r.s3.toFixed(6), wrong: r.wrong.toFixed(6), on_the_way: way.kind }))} />
      <div style={{ ...text, color: colors.textMute, marginTop: 8 }}>Source: <a href={URL} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>{PAPER}</a>, Figs. 1, 2, 27 and 29.</div>
    </Panel>
  );
}
