import { useMemo, useState } from "react";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import { NAMES } from "./PolarisationDrift";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import ScrollRegion from "./ScrollRegion";
import { sphereDrawing } from "./sphereDrawing";
import { cell, colors } from "../lib/commonStyles";
import { replayLog } from "../lib/replay/replay";
import { VIEW, type V3 } from "../lib/sim/polarisation";
import drift, { LINES, type LineId } from "../lib/sim/polarisationDrift";
import data, { ageInWords, D, dips, errorAt, H, pastLimit, PER_HOUR, SEA_LINES, seaSteps, turned, wrongOf, wrongOverAll, type SeaLineId } from "../lib/sim/polarisationSea";

/** `/bb84`: how long a setting lasts on five cables on the sea floor, beside the two lines on land (checklist row 4.4d.18). */
const SPHERE_ID = "bb84-sea-sphere-svg", HOURS_ID = "bb84-sea-hours-svg", AGES_ID = "bb84-sea-ages-svg";
const SHORT: Record<SeaLineId, string> = { "athens-chania": "Athens to Chania", "marseille-genoa": "Marseille to Genoa", "golfo-aranci-rome": "Golfo Aranci to Rome", "haifa-catania": "Haifa to Catania", "tel-aviv-catania": "Tel Aviv to Catania" };
const SEA_NAMES = Object.fromEntries(SEA_LINES.map((l) => [l, `${SHORT[l]}, undersea`])) as Record<SeaLineId, string>;
/** The line that is chosen has the colour, the other four are grey: five hues would not be told apart by every eye. */
const CHOSEN = colors.success, OTHERS = colors.textMute, LAND: Record<LineId, string> = { "sundhausen-erfurt": colors.warn, "sundhausen-nordhausen": colors.accent };
const chosenLast = (id: SeaLineId) => [...SEA_LINES.filter((l) => l !== id), id];
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const, link = { color: colors.accent } as const;
const percent = (v: number) => `${v < 0.1 ? v.toFixed(3) : v < 1 ? v.toFixed(2) : v.toFixed(1)} %`;

const W = 360, SH = 336, C = 178, R = 138;
/** Where light sent as H and as 45° arrives in Bob's setting, on its way up to the turn `now`. */
function Frame({ line, now, turn }: { line: SeaLineId; now: number; turn: number }) {
  const { xy, curve, line: straight, ball } = sphereDrawing(W / 2, C, R, VIEW.turn + turn), { turns } = data.lines[line].replay, minus = (v: V3): V3 => [-v[0], -v[1], -v[2]];
  const sent = [["H", H, colors.warn], ["45°", D, colors.accent]] as const, off = (v: V3) => ((2 * Math.asin(Math.sqrt(wrongOf(turns[now], v))) * 180) / Math.PI).toFixed(0);
  return (
    <svg id={SPHERE_ID} viewBox={`0 0 ${W} ${SH}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}
         aria-label={`The Poincaré sphere with the two bases of Bob's setting, and the way of the light sent as H and as 45 degrees in ${now / PER_HOUR} hours. They are ${off(H)} and ${off(D)} degrees away from where he looks for them.`}>
      <text x={W / 2} y={18} textAnchor="middle" fontSize={13} fontWeight={600} fill={colors.textPri}>Measured, one point every 10 minutes</text>
      {ball}
      {sent.map(([name, v, colour]) => {
        const [sx, sy] = xy(v), way = turns.slice(0, now + 1).map((t) => turned(t, v)), [x, y] = xy(way[way.length - 1]);
        return (
          <g key={name}>
            {straight(v, minus(v), colour, 2.2, "basis")}
            {way.length > 1 && curve(way, colour, 1.5, "way")}
            <circle cx={sx} cy={sy} r={6} fill="none" stroke={colour} strokeWidth={2.4} />
            <circle data-sea-point={name} cx={x} cy={y} r={6} fill={colour} stroke={colors.textPri} strokeWidth={1.4} />
            <text x={sx + 10} y={sy + 16} fontSize={13} fontWeight={600} fill={colors.textPri} stroke={colors.panelDark} strokeWidth={3} paintOrder="stroke">{name}</text>
          </g>);
      })}
    </svg>
  );
}

const CW = 460, CH = 336, L = 46, RR = 14, T = 30, B = 48;
/** How long the rotation of the Earth takes to turn a current in the open sea once round, at the latitude of Catania, 37.5 degrees: half a sidereal day over its sine. */
const EARTH_H = 23.9345 / 2 / Math.sin((37.5 * Math.PI) / 180);
/** The mean error by the hour for three days: on three of the lines it comes back. */
function Hours({ line, now }: { line: SeaLineId; now: number }) {
  const most = Math.ceil(Math.max(...SEA_LINES.flatMap((l) => data.lines[l].by_hour)) / 10) * 10, x = (h: number) => L + (h / 72) * (CW - L - RR), y = (e: number) => T + (1 - e / most) * (CH - T - B);
  return (
    <svg id={HOURS_ID} viewBox={`0 0 ${CW} ${CH}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}
         aria-label={`The mean error by how many hours ago Bob set his receiver, over the whole records. ${SEA_LINES.map((l) => `${SEA_NAMES[l]}: ${[6, 12, 24, 36, 48].map((h) => `${percent(data.lines[l].by_hour[h - 1])} after ${h} hours`).join(", ")}`).join(". ")}.`}>
      <text x={L} y={18} fontSize={13} fontWeight={600} fill={colors.textPri}>Bits read wrong on average (%), calculated</text>
      {Array.from({ length: most / 10 + 1 }, (_, i) => i * 10).map((e) => <g key={e}><line x1={L} x2={CW - RR} y1={y(e)} y2={y(e)} stroke={colors.border} /><text x={L - 7} y={y(e) + 4} textAnchor="end" fontSize={13} fill={colors.textSec}>{e}</text></g>)}
      {[0, 12, 24, 36, 48, 60, 72].map((h) => <g key={h}><line x1={x(h)} x2={x(h)} y1={T} y2={CH - B} stroke={h % 24 ? colors.border : colors.textMute} strokeDasharray={h % 24 ? undefined : "2 4"} /><text x={x(h)} y={CH - B + 18} textAnchor={h === 72 ? "end" : "middle"} fontSize={13} fill={colors.textSec}>{h}</text></g>)}
      <text x={(L + CW - RR) / 2} y={CH - 8} textAnchor="middle" fontSize={13} fill={colors.textSec}>hours since Bob set his receiver</text>
      {chosenLast(line).map((l) => <path key={l} data-curve={l} d={`M${[0, ...data.lines[l].by_hour].map((e, h) => `${x(h).toFixed(1)} ${y(e).toFixed(1)}`).join("L")}`} fill="none" stroke={l === line ? CHOSEN : OTHERS} strokeWidth={l === line ? 2.8 : 1.6} />)}
      {line.endsWith("catania") && [1, 2, 3].map((n) => <line key={n} data-earth x1={x(n * EARTH_H)} x2={x(n * EARTH_H)} y1={T} y2={CH - B} stroke={colors.warn} strokeDasharray="6 4" />)}
      {now > 0 && <line data-now x1={x(now)} x2={x(now)} y1={T} y2={CH - B} stroke={colors.textPri} strokeWidth={1.4} />}
    </svg>
  );
}

const MONTH = 30 * 86400, AGE_TICKS = [[1, "1 s"], [60, "1 min"], [3600, "1 h"], [86400, "1 day"], [MONTH, "30 days"]] as const, ERROR_TICKS = [0.1, 1, 10, 50];
const SEA_AT = Object.fromEntries(SEA_LINES.map((l) => { const { error, by_hour } = data.lines[l], of = (keep: (m: number) => boolean) => error.filter(([m]) => keep(m)).map(([m, e]) => [60 * m, e] as const);
  return [l, [...of((m) => m < 60), ...by_hour.map((e, h) => [3600 * (h + 1), e] as const), ...of((m) => m > 72 * 60)]]; })) as unknown as Record<SeaLineId, readonly (readonly [number, number])[]>;
const landAt = (l: LineId) => drift.lines[l].error.map(([a, e]) => [a, e] as const);
/** Every line: its error 5 minutes, an hour, 12 hours, a day and 30 days after the setting, and the first hour past 11 %. */
const COLUMNS = [300, 3600, 43200, 86400, MONTH] as const;
const ROWS = [...SEA_LINES.map((l) => ({ id: l as string, name: SHORT[l], at: data.lines[l].error.map(([m, e]) => [60 * m, e] as const), past: `${pastLimit(l)} hour${pastLimit(l) === 1 ? "" : "s"}` })), ...LINES.map((l) => ({ id: l as string, name: `${NAMES[l]}, on land`, at: landAt(l), past: ageInWords(landAt(l).find(([, e]) => e > 11)![0] / 60) }))];
/** The seven lines by the age of the setting, from a second to a month. */
function Ages({ line }: { line: SeaLineId }) {
  const drawn = [...chosenLast(line).map((l) => ({ id: l as string, at: SEA_AT[l], stroke: l === line ? CHOSEN : OTHERS, width: l === line ? 2.8 : 1.6 })), ...LINES.map((l) => ({ id: l as string, at: landAt(l), stroke: LAND[l], width: 2.2 }))];
  const x = (s: number) => L + (Math.log10(s) / Math.log10(MONTH)) * (CW - L - RR), y = (e: number) => T + (1 - Math.log10(Math.max(e, 0.03) / 0.03) / Math.log10(60 / 0.03)) * (CH - T - B);
  return (
    <svg id={AGES_ID} viewBox={`0 0 ${CW} ${CH}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}
         aria-label={`Mean calculated error against the age of the setting, both on scales by the power of ten. ${ROWS.map((c) => `${c.name}: ${c.at.filter(([s]) => s === 300 || s === 3600 || s === 86400).map(([s, e]) => `${percent(e)} after ${ageInWords(s / 60)}`).join(", ")}`).join(". ")}.`}>
      <text x={L} y={18} fontSize={13} fontWeight={600} fill={colors.textPri}>Bits read wrong on average (%), calculated</text>
      {ERROR_TICKS.map((e) => <g key={e}><line x1={L} x2={CW - RR} y1={y(e)} y2={y(e)} stroke={colors.border} /><text x={L - 7} y={y(e) + 4} textAnchor="end" fontSize={13} fill={colors.textSec}>{e}</text></g>)}
      {AGE_TICKS.map(([s, says]) => <g key={s}><line x1={x(s)} x2={x(s)} y1={T} y2={CH - B} stroke={colors.border} /><text x={x(s)} y={CH - B + 18} textAnchor={s === MONTH ? "end" : "middle"} fontSize={13} fill={colors.textSec}>{says}</text></g>)}
      <text x={(L + CW - RR) / 2} y={CH - 8} textAnchor="middle" fontSize={13} fill={colors.textSec}>since Bob set his receiver</text>
      <line x1={L} x2={CW - RR} y1={y(11)} y2={y(11)} stroke={colors.textSec} strokeDasharray="2 4" /><text x={L + 6} y={y(11) - 5} fontSize={13} fill={colors.textSec}>11 %</text>
      {drawn.map((c) => <g key={c.id}><path data-curve={c.id} d={`M${c.at.map(([a, e]) => `${x(a).toFixed(1)} ${y(e).toFixed(1)}`).join("L")}`} fill="none" stroke={c.stroke} strokeWidth={c.width} />{c.stroke !== OTHERS && c.at.filter(([a]) => a <= 3600 || a >= 7 * 86400).map(([a, e]) => <circle key={a} cx={x(a)} cy={y(e)} r={2.6} fill={c.stroke} />)}</g>)}
    </svg>
  );
}

const Key = ({ of }: { of: readonly (readonly [string, string])[] }) => <p style={{ ...text, margin: "6px 0 0" }}>{of.map(([name, colour]) => <span key={name} style={{ marginRight: 14, display: "inline-block" }}><span aria-hidden style={{ display: "inline-block", width: 14, height: 3, background: colour, verticalAlign: "middle", marginRight: 6 }} />{name}</span>)}</p>;

export default function PolarisationSea() {
  const [id, setId] = useState<SeaLineId>("athens-chania"), [turn, setTurn] = useState(0);
  const steps = useMemo(() => seaSteps(id), [id]), { state, dispatch, stepMs, setStepMs } = useReplay(steps), line = data.lines[id], hour = Math.max(0, state.cursor);
  const field = { ...text, display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap", maxWidth: "100%" } as const, head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const sea = [[SEA_NAMES[id], CHOSEN], ["the four other undersea lines", OTHERS]] as const;
  const land = (s: number) => LINES.map((l) => drift.lines[l].error.find(([a]) => a === s)![1]);
  const athens = data.lines["athens-chania"], [marseille, rome, haifa, tel] = (["marseille-genoa", "golfo-aranci-rome", "haifa-catania", "tel-aviv-catania"] as const).map((l) => data.lines[l]), first = athens.by_hour.slice(0, 24), worst = first.indexOf(Math.max(...first)) + 1, [january, , , , , june] = athens.by_month.map((m) => m?.[0] ?? NaN);
  const [soonest, ...others] = [...SEA_LINES].sort((a, b) => pastLimit(a) - pastLimit(b)), latest = others[others.length - 1], each = (f: (l: SeaLineId) => number) => SEA_LINES.map(f);
  const longest = each((l) => data.lines[l].longest_without_days), without = each((l) => data.lines[l].days_without_readings), noise = each((l) => data.lines[l].single[0][1]);
  return (
    <Panel title="On undersea lines the same setting lasts from an hour to a day" style={{ marginTop: 16 }}>
      <p style={{ ...text, marginTop: 0 }}>
        Five lines under the Mediterranean carry live traffic, and to read it their receivers work out how the line turns the light. For more than a year that was written down. Here Bob takes the whole turn back once and then leaves
        his setting alone, as in the sections above. On the left are two days of it: where light sent as H and as 45° arrives, and the two bases in which he looks for it.
      </p>
      <label style={{ ...field, marginBottom: 8 }}>Undersea line<select aria-label="Undersea line" value={id} onChange={(e) => setId(e.target.value as SeaLineId)} style={{ minWidth: 0, maxWidth: "100%" }}>{SEA_LINES.map((l) => <option key={l} value={l}>{SEA_NAMES[l]}</option>)}</select></label>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="two measured days" />
      <div style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "flex-start", maxWidth: 1000 }}>
        <div style={{ flex: "2 1 280px", minWidth: 0, maxWidth: 420 }}><Frame line={id} now={hour * PER_HOUR} turn={turn} /></div>
        <div style={{ flex: "3 1 290px", minWidth: 0 }}><Hours line={id} now={hour} /></div>
      </div>
      <Key of={id.endsWith("catania") ? [...sea, [`${EARTH_H.toFixed(1)} hours and its multiples`, colors.warn]] : sea} />
      <p style={{ ...text, margin: "6px 0 0" }}>The two days on the sphere began at midnight (UTC) on {new Date(line.replay.began).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" })}. Of all starts at midnight, half had a greater error after 24 hours and half a smaller one.</p>
      <label style={{ ...field, marginTop: 6 }}>Turn the sphere of the undersea line<input type="range" min={-180} max={180} step={5} value={turn} onChange={(e) => setTurn(Number(e.target.value))} style={{ flex: "0 1 260px", minWidth: 0 }} /></label>
      <p role="status" data-testid="sea-says" style={{ fontSize: 14, color: colors.textPri, lineHeight: 1.5, margin: "8px 0" }}>
        Five minutes after the setting {percent(Math.min(...SEA_LINES.map((l) => errorAt(l, 5))))} to {percent(Math.max(...SEA_LINES.map((l) => errorAt(l, 5))))} of the bits would be wrong on average on the five undersea lines, against {land(300).map(percent).join(" and ")} on the two on land. They pass 11 %, the usual limit of BB84, within {pastLimit(soonest)} hour{pastLimit(soonest) === 1 ? "" : "s"} ({SHORT[soonest]}) to {pastLimit(latest)} hours ({SHORT[latest]}).
      </p>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "flex-start", maxWidth: 1000 }}>
        <div style={{ flex: "3 1 290px", minWidth: 0, maxWidth: 560 }}><Ages line={id} /><Key of={[...sea, ...LINES.map((l) => [`${NAMES[l]}, on land`, LAND[l]] as const)]} /></div>
      </div>
      <ScrollRegion aria-label="The error on every line by the age of the setting">
        <table style={{ borderCollapse: "collapse", fontSize: 12, minWidth: 620, marginTop: 10 }}>
      <thead><tr>{["Wrong on average after", "5 min", "1 hour", "12 hours", "1 day", "30 days", "Over 11 % within"].map((t) => <th key={t} scope="col" style={head}>{t}</th>)}</tr></thead>
      <tbody>{ROWS.map((r) => <tr key={r.id} style={r.id === id ? { background: colors.active } : undefined}><th scope="row" style={{ ...head, fontWeight: r.id === id ? 600 : 400 }}>{r.name}</th>{COLUMNS.map((a) => { const at = r.at.find(([x]) => x === a); return <td key={a} style={at ? { ...cell, whiteSpace: "nowrap" } : cell}>{at ? percent(at[1]) : "not measured"}</td>; })}<td style={cell}>{r.past}</td></tr>)}</tbody>
        </table>
      </ScrollRegion>
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>What is compared is how a whole line turns the light: here its fibre on the sea floor, its parts on land, its amplifiers and both ends together. No QKD could run through them, as no single photon keeps its state in an amplifier.</li>
        <li>
          On three of the lines the error comes back with time. Between Athens and Chania it is with that of the sun: within the first day the error is greatest {worst} hours after the setting, {percent(athens.by_hour[worst - 1])}, after 24 hours it has fallen to {percent(athens.by_hour[23])}, and around the tenth day it is least after {228 + athens.ten_days_on.indexOf(Math.min(...athens.ten_days_on))} hours. With the
          tides of the moon it would dip after 12.4 or 24.8 hours, and so after 248. Twelve hours after a setting made in June {percent(june)} would be read wrong, the most of the months measured, and after one made in January {percent(january)}; then a day does not bring it back. I read that as warmth on the parts on land and in shallow
          water. The authors of the record put slow changes of this line down to the local tides.
        </li>
        <li>
          On the two lines to Catania it is with some nineteen and a half hours. From Haifa the error rises to {percent(haifa.by_hour[8])} within nine hours and dips after {dips(haifa.by_hour).join(", ").replace(/, (\d+)$/, " and $1")} hours, the first time to {percent(haifa.by_hour[18])}; from Tel Aviv the return is weaker, to {percent(tel.by_hour[18])} after 19 hours. A dip comes somewhat before the period is over, as the line drifts on
          meanwhile. The authors found a period of 19.8 hours on the line from Haifa. They read it as currents in the open sea, which the rotation of the Earth turns round in 19.7 hours at the latitude of Catania. They also write that the sediment on the seabed there couples these two cables strongly to the ground and makes much noise at very low frequencies.
        </li>
        <li>
          Between Marseille and Genoa and between Golfo Aranci and Rome the mean shows no return. These lines jump: in {marseille.jumps.number} and {rome.jumps.number} minutes they turned so far that more than 5 % would be read wrong, {marseille.jumps.on_weekdays} and {rome.jumps.on_weekdays} of them on a weekday, which I read as people at work on the parts on land. Without the hours that have such a
          minute the error after an hour is {percent(marseille.jumps.hour_without)} to Genoa, and not {percent(errorAt("marseille-genoa", 60))}. To Rome it makes little difference, {percent(rome.jumps.hour_without)} and not {percent(errorAt("golfo-aranci-rome", 60))}; there the authors found swings of about two hours, and read them as the water between Italy and Sardinia going to and fro.
        </li>
        <li>In places the published files repeat one turn, for minutes or hours at a time and at the longest for {Math.min(...longest).toFixed(0)} to {Math.max(...longest).toFixed(0)} days, presumably because nothing was measured. These stretches are left out, {Math.min(...without).toFixed(0)} to {Math.max(...without).toFixed(0)} days of a file.</li>
        <li>Each turn is the mean of a minute. Single readings have a noise in them: by these {percent(Math.min(...noise))} to {percent(Math.max(...noise))} of the bits would be wrong half a second after the setting. A receiver of this kind makes such a noise even without a line
          (Hosseini <i>et al.</i>, <a href="https://arxiv.org/abs/2608.09384v1" target="_blank" rel="noreferrer" style={link}>arXiv:2608.09384v1</a>, Table I); how much of it is the receiver&apos;s here, the record does not say.</li>
        <li>The error is the mean over every polarisation that could be sent, (1 − cos A)/3 for a turn by the angle A. On land only one polarisation was sent, so a turn about that one does not show there.</li>
        <li>The record was made to study earthquakes (Mecozzi <i>et al.</i>, <a href="https://doi.org/10.1364/OPTICA.586317" target="_blank" rel="noreferrer" style={link}>Optica 13, 786 (2026)</a>). What the article says of them is not used here.</li>
      </ul>
      <ExportToolbar name="bb84-sea" pngTargetSelector={`#${AGES_ID}`} logProvider={() => replayLog("two measured days", steps, state)}
                     jsonProvider={() => ({ source: `${data.creator}, ${data.title}, https://doi.org/${data.doi}`, model: "the turn of the light is measured; no bits were sent, and what a receiver would read wrong is calculated from it", licence: data.licence, changes: data.changes, line: SEA_NAMES[id], ...line, over_land: Object.fromEntries(LINES.map((l) => [NAMES[l], drift.lines[l].error])) })}
                     csvProvider={() => line.replay.turns.map((t, i) => { const h = turned(t, H), d = turned(t, D); return { minute: 10 * i, h_s1: h[0], h_s2: h[1], h_s3: h[2], d_s1: d[0], d_s2: d[1], d_s3: d[2], wrong_h_v: wrongOf(t, H), wrong_diagonal: wrongOf(t, D), wrong_over_all: wrongOverAll(t) }; })} />
      <div style={{ ...text, color: colors.textMute, marginTop: 8 }}>
        Data: {data.creator}, <a href={`https://doi.org/${data.doi}`} target="_blank" rel="noreferrer" style={link}>{data.title}</a>, {data.publisher} ({data.year}). <a href={data.licence_url} target="_blank" rel="noreferrer" style={link}>{data.licence}</a>; changed: {data.changes}
      </div>
    </Panel>
  );
}
