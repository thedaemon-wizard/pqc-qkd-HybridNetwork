import { useMemo, useState } from "react";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { FIGURE_MIN_PX } from "../lib/layout";
import data, { BEGAN, BYTES_PER_KEY, KEYS_PER_S, OUTAGE, REFILLS, replayDay, type Refill, type Way } from "../lib/sim/protocolLab/cambridgeDay";
import { quantityValue, scenarioById } from "../lib/sim/protocolLab/publishedNetworks";

/**
 * /protocol-lab's "A day of the Cambridge network, measured and replayed": the store of keys in the network's key delivery layer
 * as its authors recorded it for 24 hours, beside this page's replay of the same day (lib/sim/protocolLab/cambridgeDay.ts;
 * checklist row 4.4c.50). Nothing is fetched, and nothing here was measured by this project.
 */
const FIGURE_ID = "protocol-lab-cambridge-day-svg";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.5 };
const link = { color: colors.accent };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const H = 3600;
const VIEWS = {
  start: { name: "the first three hours", from: 0, to: 3 * H }, day: { name: "the whole day", from: 0, to: data.seconds },
  back: { name: "the link comes back", from: 18 * H, to: 21 * H },
} as const;
type View = keyof typeof VIEWS;
const LANES: Record<Way, string> = { direct: "over CAPE-TREL", ring: "round by ENGI" };
const REPLAYED_KEYS_PER_S = quantityValue(scenarioById("cambridge-otp-reroute-2019")!.demand.rate);
const LINK_BPS = 2.58e6; // CAPE-TREL's average over 580 days, outages included (the article's Results)

/** Refills over the link, round the ring, and over the link again; and the mean time between two of them. */
export function counted(refills: readonly Refill[]) {
  const first = refills.findIndex((r) => r.way === "ring"), back = refills.findIndex((r, i) => i > first && r.way === "direct");
  return { all: refills.length, before: first, ring: back - first, after: refills.length - back,
    everyS: (refills[refills.length - 1].t - refills[0].t) / (refills.length - 1) };
}
const lowest = (store: readonly (readonly number[])[]) => Math.min(...store.filter(([t]) => t > BEGAN).map(([, v]) => v));

export default function CambridgeDaySection({ narrow }: { narrow: boolean }) {
  const [view, setView] = useState<View>("start");
  const replay = useMemo(() => replayDay(), []);
  const was = counted(REFILLS), is = counted(replay.refills), low = { was: lowest(data.store), is: lowest(replay.store) };
  const answer = `Measured: ${was.all} refills, ${was.before} over the link, ${was.ring} round by ENGI while it was out, and ${was.after} over the link again. In the replay: ${is.all}, that is ${is.before}, ${is.ring} and ${is.after}. The store never ran below ${low.was} keys in the measurement or ${low.is} in the replay.`;
  const rows: [string, string, string][] = [
    ["Refills after the first filling", String(was.all), String(is.all)],
    ["Seconds between two refills, on average", was.everyS.toFixed(0), is.everyS.toFixed(0)],
    ["Refills over CAPE-TREL before the outage", String(was.before), String(is.before)],
    ["Refills round by ENGI during it", String(was.ring), String(is.ring)],
    ["Refills over CAPE-TREL after it", String(was.after), String(is.after)],
    ["Fewest keys in the store", String(low.was), String(low.is)],
    ["Key requests that failed", "not in the data; the article says that requests went on succeeding", String(replay.failed)],
  ];
  return (
    <Panel title="A day of the Cambridge network, measured and replayed (published measurements beside this page's replay)" style={{ marginBottom: 12 }}>
      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark, color: colors.textPri,
                                 borderRadius: 8, padding: "10px 12px", fontSize: 13, marginBottom: 10, lineHeight: 1.5 }}>
        <b>Published measurements, not this project&apos;s.</b> Two sites, TREL and CAPE, share a store of 1000 keys. Encryptors for a 100G link
        take keys from it, and each time it is down to 800 it is filled up over tunnels that QKD key protects. On 28 March 2018 the authors
        disconnected the CAPE-TREL tunnel for most of a day, and the network sent the new keys round by its third site. The hours below count from 13:47 by the data's clock.
      </div>
      <label style={{ ...text, display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
        Show
        <select aria-label="Which part of the day" value={view} onChange={(e) => setView(e.target.value as View)}>
          {(Object.keys(VIEWS) as View[]).map((v) => <option key={v} value={v}>{VIEWS[v].name}</option>)}
        </select>
      </label>
      <p role="status" style={{ fontSize: 14, color: colors.textPri, lineHeight: 1.5, margin: "10px 0" }}>{answer}</p>
      <Chart view={view} replayed={replay} narrow={narrow} />
      <ScrollRegion aria-label="The measured day and the replayed one, in numbers">
        <table style={{ borderCollapse: "collapse", fontSize: 12, marginTop: 8 }}>
          <thead><tr>{["", "Measured", "Replayed"].map((h) => <th key={h} scope="col" style={head}>{h}</th>)}</tr></thead>
          <tbody>{rows.map(([what, a, b]) => <tr key={what}><th scope="row" style={{ ...head, fontWeight: 400 }}>{what}</th><td style={cell}>{a}</td><td style={cell}>{b}</td></tr>)}</tbody>
        </table>
      </ScrollRegion>
      <ul style={{ ...text, margin: "8px 0", paddingLeft: 16 }}>
        <li>The replay starts when the encryptors began to take keys, from a full store. It is given how fast they took them, {KEYS_PER_S.toFixed(2)} a second,
          and when the link was out, so the number of refills nearly follows. What this checks is that it refills at the right level, and that it changes the way
          when the link goes and when it returns.</li>
        <li>The data have no times for the outage, and the article&apos;s figure marks them near 1.3 and 19.6 hours. Here each is set halfway between
          the last refill on one way and the first on the other. Another choice between those two moves the counts of the replay by one.</li>
        <li>It moves in steps of ten seconds, and refills at the end of a step. So its refills are a little further apart, and there are fewer of them.</li>
        <li>The article&apos;s text gives the pace as a key every 2 seconds on average; the record has one every {(1 / KEYS_PER_S).toFixed(1)}. The text can
          also be read as a refill after 800 keys are used; the record shows it at 800 keys left, as the figure&apos;s caption says.</li>
        <li>Each new key took about {BYTES_PER_KEY.toFixed(0)} bytes through a tunnel, on both links when it went round by ENGI. At this pace that is{" "}
          {Math.round((BYTES_PER_KEY * 8 * KEYS_PER_S) / 10) * 10} bit/s of QKD key. CAPE-TREL made {LINK_BPS / 1e6} Mbit/s on average over 580 days, some{" "}
          {Math.round(LINK_BPS / (BYTES_PER_KEY * 8 * KEYS_PER_S) / 100) * 100} times as much.</li>
      </ul>
      <ExportToolbar name="protocol-lab-cambridge-day" animated={false} pngTargetSelector={`#${FIGURE_ID}`}
                     jsonProvider={() => ({ source: `${data.creators}, ${data.title}, ${data.publisher} (${data.year}), doi:${data.doi}, ${data.licence}`, changes: data.changes,
                       model: "published measurements beside this page's replay, a simulation", shown: VIEWS[view].name, outage_s: OUTAGE,
                       whole_day: { measured: { ...was, fewest_keys: low.was, keys_per_s: KEYS_PER_S }, replayed: { ...is, fewest_keys: low.is, keys_per_s: REPLAYED_KEYS_PER_S, failed: replay.failed } } })}
                     csvProvider={() => (["measured", "replayed"] as const).flatMap((kind) => (kind === "measured" ? REFILLS : replay.refills)
                       .filter((r) => r.t >= VIEWS[view].from && r.t <= VIEWS[view].to).map((r) => ({ shown: VIEWS[view].name, kind, second: r.t, way: LANES[r.way], source: kind === "measured" ? `doi:${data.doi}, ${data.licence}` : "this page's simulation" })))} />
      <div style={{ ...text, color: colors.textMute, marginTop: 8, overflowWrap: "anywhere" }}>
        Data: {data.creators}, <a href={data.url} target="_blank" rel="noreferrer" style={link}>{data.title}</a>, {data.publisher} ({data.year}), doi:{data.doi},
        licensed <a href={data.licence_url} target="_blank" rel="noreferrer" style={link}>{data.licence}</a>. Changed: {data.changes} The article is{" "}
        <a href={`https://doi.org/${data.article.doi}`} target="_blank" rel="noreferrer" style={link}>{data.article.reference}</a>.
      </div>
    </Panel>
  );
}

/** The store over time, measured and replayed, and below it over which way each refill came. */
function Chart({ view, replayed, narrow }: { view: View; replayed: ReturnType<typeof replayDay>; narrow: boolean }) {
  const { from, to, name } = VIEWS[view], W = narrow ? 360 : 760, L = narrow ? 44 : 104, R = 12, T = 22, B = 190, font = narrow ? 12 : 11;
  const x = (t: number) => L + ((t - from) / (to - from)) * (W - L - R), y = (v: number) => T + ((1000 - v) / 220) * (B - T);
  const line = (store: readonly (readonly number[])[]) => {
    const at = (t: number): readonly number[] => { // the level where the drawing begins or ends, between two points
      const i = store.findIndex((p) => p[0] >= t), [b, a] = [store[i] ?? store[store.length - 1], store[Math.max(0, i - 1)]];
      return [t, b[0] > a[0] ? a[1] + ((b[1] - a[1]) * (t - a[0])) / (b[0] - a[0]) : b[1]];
    };
    const inside = store.filter(([t]) => t > from && t < to), ends = [Math.max(from, store[0][0]), Math.min(to, store[store.length - 1][0])].map(at);
    return [ends[0], ...inside, ends[1]].map(([t, v]) => `${x(t).toFixed(1)},${y(Math.max(780, v)).toFixed(1)}`).join(" ");
  };
  const lane = { direct: 214, ring: 246 }, hours = view === "day" ? [0, 6, 12, 18, 24] : [0, 1, 2, 3].map((h) => h + from / H);
  const marks = (refills: readonly Refill[], dy: number, measured: boolean) => refills.filter((r) => r.t >= from && r.t <= to).map((r) => (
    <line key={r.t} data-refill={measured ? "measured" : "replayed"} x1={x(r.t)} x2={x(r.t)} y1={lane[r.way] + dy} y2={lane[r.way] + dy + 10}
          stroke={measured ? colors.accent : colors.warn} strokeWidth={view === "day" ? 1.5 : 3} />));
  const out = [Math.max(from, OUTAGE.from), Math.min(to, OUTAGE.to)];
  return (
    <figure style={{ margin: 0 }}>
      <ScrollRegion aria-label="The store of keys over the day, drawn"><div style={{ minWidth: narrow ? undefined : FIGURE_MIN_PX }}>
        <svg id={FIGURE_ID} viewBox={`0 -20 ${W} 316`} width="100%" role="img" aria-label={`Keys in the store of TREL and CAPE, ${name}, ${view === "day" ? "measured" : "measured and replayed"}, with the way of each refill, measured and replayed`}
             style={{ maxWidth: W, display: "block", background: colors.panelDark, borderRadius: 8 }}>
          <text x={W / 2} y={-5} textAnchor="middle" fontSize={12} fontWeight={600} fill={colors.warn}>{narrow ? "Dynes et al. (CC BY 4.0), and this page's simulation" : "Published measurement (Dynes et al., CC BY 4.0) and this page's replay, a simulation"}</text>
          {out[0] < out[1] && <rect x={x(out[0])} y={T - 6} width={x(out[1]) - x(out[0])} height={278 - T} fill={colors.danger} opacity={0.12} />}
          {out[0] < out[1] && <text x={(x(out[0]) + x(out[1])) / 2} y={204} fontSize={font} fill={colors.textPri} textAnchor="middle">CAPE-TREL out</text>}
          {[800, 900, 1000].map((v) => <g key={v}><line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke={colors.border} /><text x={L - 6} y={y(v) + 4} fontSize={font} fill={colors.textSec} textAnchor="end">{v}{narrow ? "" : " keys"}</text></g>)}
          {view === "day" ? <>{/* 186 falls and rises in this width would only shimmer. */}
            <rect x={x(BEGAN)} y={y(1000)} width={x(to) - x(BEGAN)} height={y(lowest(data.store)) - y(1000)} fill={colors.accent} opacity={0.25} />
            <text x={(L + W - R) / 2} y={y(900) - 8} fontSize={font} fill={colors.textPri} textAnchor="middle">down and up again {REFILLS.length} times, between {lowest(data.store)} and 1000</text>
          </> : <>
            <polyline fill="none" stroke={colors.accent} strokeWidth={2} points={line(data.store)} />
            <polyline fill="none" stroke={colors.warn} strokeWidth={1.6} strokeDasharray="3 3" points={line(replayed.store)} />
          </>}
          {(Object.keys(LANES) as Way[]).map((w) => <text key={w} x={L - 6} y={lane[w] + 14} fontSize={font} fill={colors.textSec} textAnchor="end">{narrow ? (w === "ring" ? "ENGI" : "link") : LANES[w]}</text>)}
          {marks(REFILLS, 0, true)}{marks(replayed.refills, 12, false)}
          {hours.map((h) => <text key={h} x={x(h * H)} y={288} fontSize={font} fill={colors.textSec} textAnchor={h * H === from ? "start" : h * H === to ? "end" : "middle"}>{h} h</text>)}
        </svg>
      </div></ScrollRegion>
      <figcaption style={{ ...text, display: "flex", flexWrap: "wrap", gap: "4px 14px", marginTop: 4 }}>
        <span><span aria-hidden="true" style={{ color: colors.accent }}>■</span> measured ({view === "day" ? "block" : "solid line"}; upper marks)</span>
        <span><span aria-hidden="true" style={{ color: colors.warn }}>■</span> replayed ({view === "day" ? "" : "dashes; "}lower marks)</span>
        <span>a mark is one refill, on the row of the way it took</span>
      </figcaption>
    </figure>
  );
}
