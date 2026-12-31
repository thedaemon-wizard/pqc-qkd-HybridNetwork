import { useMemo, useState, type CSSProperties } from "react";
import Button from "./Button";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { cell, colors } from "../lib/commonStyles";
import { formatShare, routeText } from "../lib/replay/levelRoutingSteps";
import { replayLog, replayLine, shownUpTo, type ReplayStep } from "../lib/replay/replay";
import { CAPTION_TEMPLATE, DEMAND_NUMBER_R, demandNumberAt, hopSegments } from "../lib/sim/protocolLab/levelRoutingView";
import {
  MAX_DEMANDS, MIN_DEMANDS, ROUTE_RULES, bestSameRate, bestTotal, cannotUse, isDry, place, rateNetwork, sameRate,
  type Demand, type PerLink, type Placement, type RouteRule, type Rule,
} from "../lib/sim/protocolLab/manyDemands";
import { PRESETS, presetById, type TopologyPreset } from "../lib/sim/protocolLab/publishedNetworks";
import type { RouteChoice } from "../lib/sim/protocolLab/routing";
import {
  BAND_LINE_PX, COMPACT_BAND_LINE_PX, COMPACT_LABEL_FONT_PX, EDGE_FONT_PX, LABEL_FONT_PX, bandHeight, linkEnds, nodeBox,
  placeEdgeLabels,
} from "../lib/sim/protocolLab/view";

/**
 * /protocol-lab's "Many demands at once": two to five demands for relayed key, or one for every pair of nodes, on a
 * published network, routed by one of four rules and stepped through, beside the best the network could give. The rules
 * and the optima are lib/sim/protocolLab/manyDemands.ts's; checklist rows 4.4c.38 to 4.4c.41. Nothing is fetched.
 */
const FIGURE_ID = "protocol-lab-demands-svg";
const WHAT = "the demands as they are routed";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.5 };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const field: CSSProperties = { ...text, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap", minWidth: 0, maxWidth: "100%" };
const select = { minWidth: 0, maxWidth: "100%" };
/** One colour a demand, in the figure and beside its row; the table gives each route in words too. */
const DEMAND_COLORS = [colors.accent, colors.success, colors.warn, colors.vpn, colors.textPri];

const RULES: Record<Rule, { name: string; says: string }> = {
  hops: { name: "Fewest hops, ties to the widest", says: "The route with the fewest hops, and between equals the one with the most key at its weakest link: the rule of the relay at the top of this page, which is this project's." },
  widest: { name: "Widest route", says: "The route with the most key at its weakest link, however long it is." },
  "max-min": { name: "Max-min (arXiv:2608.17539, Eq. 3)", says: "Every hop scores 3 times its key, counted from 1 to 10, less 2 for each earlier demand on it and 1 for each hop of the route; the route whose worst hop scores highest is taken." },
  priority: { name: "Shares by priority (arXiv:2508.09735, Eq. 1)", says: "One route for each demand, and shares that make the sum of priority times the square of what is missing as small as it can be. Every new demand shares all the key out again. The paper gives out whole keys; here a share may be any amount." },
};
type RuleRows = { rule: Rule; result: number; note: string }[];

/** What each network starts with: demands on which the rules come apart. Amounts in the network's unit. */
const START: Record<string, { from: string; to: string; amount: string; priority: number }[]> = {
  "cambridge-2019": [
    { from: "TREL", to: "ENGI", amount: "1.5", priority: 1 }, { from: "CAPE", to: "TREL", amount: "1.5", priority: 10 },
    { from: "TREL", to: "ENGI", amount: "2", priority: 100 }],
  "secoqc-vienna-2008": [
    { from: "BRT", to: "FRM", amount: "2", priority: 1 }, { from: "SIE", to: "ERD", amount: "1", priority: 10 },
    { from: "BRT", to: "SIE", amount: "2", priority: 100 }],
  "tokyo-2010": [
    { from: "O2", to: "K1", amount: "1", priority: 1 }, { from: "K2", to: "K1", amount: "1", priority: 10 },
    { from: "O2", to: "O1", amount: "3", priority: 100 }],
  "nicosia-2026-n1": [
    { from: "N2", to: "N4", amount: "2", priority: 1 }, { from: "N6", to: "N4", amount: "2", priority: 10 },
    { from: "N5", to: "N2", amount: "2", priority: 100 }],
};
const USABLE = PRESETS.filter((p) => !cannotUse(p));
const UNUSABLE = PRESETS.filter((p) => cannotUse(p));
const MAX_AMOUNT = 100;

/** A rate to four digits, where formatBitRate's three would write 1025 bit/s as 1.03 kbit/s. */
export function rateText(bps: number): string {
  const [n, unit] = bps >= 1e6 ? [bps / 1e6, "Mbit/s"] : bps >= 1e3 ? [bps / 1e3, "kbit/s"] : [bps, "bit/s"];
  return `${Number(n.toPrecision(4))} ${unit}`;
}

export default function ManyDemandsSection({ narrow }: { narrow: boolean }) {
  const [presetId, setPresetId] = useState("secoqc-vienna-2008");
  const [everyPair, setEveryPair] = useState(false);
  const [rule, setRule] = useState<Rule>("hops");
  const [rows, setRows] = useState(START[presetId]);
  const preset = presetById(presetId);
  const net = useMemo(() => rateNetwork(preset), [preset]);
  const unit = Math.max(...net.links.map((l) => l.bps)) >= 1e6 ? { bps: 1e6, name: "Mbit/s" } : { bps: 1e3, name: "kbit/s" };
  const demands = useMemo(() => rows.map((r): Demand => {
    const n = Number(r.amount);
    return { from: r.from, to: r.to, priority: r.priority, bps: n > 0 && n <= MAX_AMOUNT ? Math.round(n * unit.bps) : 0 };
  }), [rows, unit.bps]);
  const run = useMemo(() => (everyPair ? pairsRun(preset, rule as RouteRule) : demandsRun(preset, demands, rule)),
    [everyPair, preset, demands, rule]);
  const replay = useReplay(run.steps);
  const cursor = shownUpTo(run.steps, replay.state.cursor);
  const frame = run.frames[cursor];
  const saved = () => (frame?.csv ?? []).map((r) => ({ network: presetId, rule, step_shown: `${cursor + 1} of ${run.steps.length}`, ...r }));

  const setRow = (i: number, change: Partial<(typeof rows)[number]>) => setRows((all) => all.map((r, k) => {
    if (k !== i) return r;
    const next = { ...r, ...change };
    // The two ends stay different: choosing the other end's node swaps them.
    return next.from !== next.to ? next : { ...next, from: change.to ? r.to : next.from, to: change.from ? r.from : next.to };
  }));
  const table = (min: number) => ({ borderCollapse: "collapse" as const, ...text, width: "100%", minWidth: narrow ? min : undefined });
  const node = (id: string) => <option key={id} value={id}>{routeText(preset, [id])}</option>;
  const swatch = (i: number) => <span aria-hidden="true" style={{ display: "inline-block", width: 14, height: 4, borderRadius: 2, marginRight: 6, verticalAlign: "middle", background: DEMAND_COLORS[i] }} />;

  return (
    <Panel title="Many demands at once: who gets the key, and by which route (a simulation in your browser)" style={{ marginBottom: 12 }}>
      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark, color: colors.textPri,
                                 borderRadius: 8, padding: "10px 12px", fontSize: 13, marginBottom: 10, lineHeight: 1.5 }}>
        <b>Simulation in your browser.</b> A relayed key is spent on every link of its route, so pairs of nodes that
        ask at the same moment compete for it; the relay at the top of the page runs one demand at a time. Place the
        demands, choose a rule and step through them: the page shows each route, the links that run dry and what each
        demand gets, beside the best this network could give. The average rates the sources published are taken as
        constant capacities, which the real links did not have. It says nothing about how the networks shared their
        key.
      </div>
      <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
        <label style={field}>Network
          <select aria-label="Network for many demands" value={presetId} style={select}
                  onChange={(e) => { setPresetId(e.target.value); setRows(START[e.target.value]); }}>
            {USABLE.map((p) => <option key={p.meta.id} value={p.meta.id}>{p.meta.title}</option>)}
          </select>
        </label>
        <label style={field}>Who asks
          <select aria-label="Who asks for key" value={everyPair ? "pairs" : "demands"} style={select}
                  onChange={(e) => { setEveryPair(e.target.value === "pairs"); if (rule === "priority") setRule("hops"); }}>
            <option value="demands">the demands below</option>
            <option value="pairs">every pair of nodes, for the same rate</option>
          </select>
        </label>
        <label style={field}>Rule
          <select aria-label="Rule for many demands" value={rule} style={select} onChange={(e) => setRule(e.target.value as Rule)}>
            {(Object.keys(RULES) as Rule[]).map((r) => <option key={r} value={r} disabled={everyPair && r === "priority"}>{RULES[r].name}</option>)}
          </select>
        </label>
      </div>
      <p style={{ ...text, margin: "8px 0" }}>
        {RULES[rule].says}{" "}
        {everyPair
          ? "Each pair gets one route, chosen from the published rates, in the order the nodes are listed; then all pairs get the largest rate that fits. The shares by priority are left out: every pair counts the same."
          : rule !== "priority" && "The demands are routed in the order below, and each gets what is left on its route, up to what it asks."}
      </p>
      <ul style={{ ...text, margin: "0 0 8px 0", paddingLeft: 16 }}>
        {UNUSABLE.map((p) => (
          <li key={p.meta.id}>{p.meta.title} cannot be used here: {cannotUse(p) === "no rate"
            ? "its source gives a rate for each system, often several to a link, and none for a link as a whole." : cannotUse(p) === "no route"
            ? "in this position of its switch some pairs of nodes have no route."
            : "its links with a rate form a chain, so every pair of nodes has one route and no rule has a choice."}</li>
        ))}
      </ul>

      {!everyPair && (
        <fieldset style={{ border: `1px solid ${colors.border}`, borderRadius: 6, padding: "6px 10px", minWidth: 0, margin: "0 0 8px 0" }}>
          <legend style={{ ...text, color: colors.textPri }}>The demands, in the order they arrive</legend>
          {rows.map((r, i) => (
            <div key={i} data-demand={i + 1} style={{ ...field, gap: 8, padding: "4px 0" }}>
              <span style={{ color: colors.textPri }}>{swatch(i)}{i + 1}</span>
              <label style={field}>from
                <select aria-label={`Demand ${i + 1} from`} value={r.from} style={select} onChange={(e) => setRow(i, { from: e.target.value })}>{net.nodes.map(node)}</select>
              </label>
              <label style={field}>to
                <select aria-label={`Demand ${i + 1} to`} value={r.to} style={select} onChange={(e) => setRow(i, { to: e.target.value })}>{net.nodes.map(node)}</select>
              </label>
              <label style={field}>asks
                <input aria-label={`Demand ${i + 1} amount in ${unit.name}`} type="number" min={0} max={MAX_AMOUNT} step={0.1} value={r.amount}
                       aria-invalid={demands[i].bps === 0} style={{ width: 70 }} onChange={(e) => setRow(i, { amount: e.target.value })} />
                {unit.name}
              </label>
              <label style={field}>priority
                <select aria-label={`Demand ${i + 1} priority`} value={r.priority} style={select} onChange={(e) => setRow(i, { priority: Number(e.target.value) })}>
                  {[1, 10, 100].map((p) => <option key={p} value={p}>{p}</option>)}
                </select>
              </label>
              <Button size="sm" variant="ghost" disabled={rows.length <= MIN_DEMANDS} title={`Remove demand ${i + 1}`}
                      onClick={() => setRows((all) => all.filter((_, k) => k !== i))}>Remove</Button>
              {demands[i].bps === 0 && <span role="alert" style={{ color: colors.danger }}>asks for nothing: enter an amount above 0, up to {MAX_AMOUNT}</span>}
            </div>
          ))}
          <div style={{ ...field, gap: 8 }}>
            <Button size="sm" variant="secondary" disabled={rows.length >= MAX_DEMANDS} title="Add a demand, up to five"
                    onClick={() => setRows((all) => [...all, { ...all[all.length - 1], priority: 1 }])}>Add a demand</Button>
            <span>A higher priority counts for more, and only the shares by priority use it.</span>
          </div>
        </fieldset>
      )}

      <ReplayControls steps={run.steps} {...replay} what={WHAT} />
      <ScrollRegion aria-label="The demands, drawn">
        <div style={{ minWidth: narrow ? undefined : 0.85 * preset.viewBox[0] }}>
          <Figure preset={preset} run={run} cursor={cursor} compact={narrow} playing={replay.state.playing}
                  title={`${preset.meta.title}: ${everyPair ? "one route for every pair of nodes" : "the demands and their routes"}, ${RULES[rule].name}`}
                  line={replayLine(run.steps, { ...replay.state, playing: false })} />
        </div>
      </ScrollRegion>
      <div style={{ display: "flex", gap: 12, flexWrap: "wrap", fontSize: 11, color: colors.textMute, margin: "4px 0 8px" }}>
        {everyPair
          ? <><span>line: the route of the pair just routed</span>{!narrow && <span>caption: the link&apos;s published rate, shared by the pairs routed over it so far</span>}</>
          : <><span>coloured lines with numbers: the demands&apos; routes, the thick one the latest</span>{!narrow && <span>caption: key left / published rate</span>}</>}
        <span style={{ color: colors.danger }}>red dashes: {everyPair ? "the link that sets the rate" : "a link that has run dry"}</span>
        {preset.links.length > net.links.length && <span>grey dashes: a link for which the source gives no one rate, not used</span>}
      </div>

      {everyPair ? null : (
        <ScrollRegion aria-label="What each demand asked and got">
          <table data-demands-result style={table(560)}>
            <thead><tr>{["Demand", "Route", "Asked", "Got", "In one best split"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
            <tbody>
              {demands.map((d, i) => {
                const g = frame?.placed?.grants[i];
                return (
                  <tr key={i} data-row={i + 1}>
                    <td style={{ ...cell, whiteSpace: "nowrap" }}>{swatch(i)}{i + 1}: {routeText(preset, [d.from])} to {routeText(preset, [d.to])}</td>
                    <td style={cell}>{!g ? "not placed yet" : g.route ? routeText(preset, g.route.nodes) : d.bps ? "none with key left" : "asks for nothing"}</td>
                    <td style={cell}>{rateText(d.bps)}</td>
                    <td style={{ ...cell, color: g && g.bps < d.bps - 1 ? colors.warn : undefined }}>{g ? rateText(g.bps) : "--"}</td>
                    <td style={cell}>{frame?.best && g ? rateText(frame.best.got[i]) : "--"}</td>
                  </tr>
                );
              })}
              <tr data-row="total" style={{ color: colors.textPri }}>
                <td style={cell} colSpan={2}>Together{frame ? `, ${cursor + 1} of ${demands.length} placed` : ""}</td>
                <td style={cell}>{rateText(demands.slice(0, cursor + 1).reduce((s, d) => s + d.bps, 0))}</td>
                <td style={cell}>{rateText(total(frame?.placed))}</td>
                <td style={cell}>{rateText(frame?.best?.total ?? 0)}</td>
              </tr>
            </tbody>
          </table>
        </ScrollRegion>
      )}
      <ScrollRegion aria-label="The links after this step">
        <table data-demands-links style={{ ...table(460), marginTop: 8 }}>
          <thead><tr>{["Link", "Published rate", everyPair ? "Pairs routed over it" : "Demands routed over it", everyPair ? "What each pair can have" : "Key left"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            {net.links.map((l) => (
              <tr key={l.id} data-link={l.id} style={frame?.marked.has(l.id) ? { color: colors.danger } : undefined}>
                <td style={{ ...cell, whiteSpace: "nowrap" }}>{linkName(preset, l.id)}</td>
                <td style={cell}>{rateText(l.bps)}</td>
                <td style={cell}>{frame?.usage[l.id] ?? 0}</td>
                <td style={cell}>{everyPair
                  ? (frame?.usage[l.id] ? `${rateText(l.bps / frame.usage[l.id])}${frame.marked.has(l.id) ? ": sets the rate" : ""}` : "--")
                  : frame?.marked.has(l.id) ? "dry" : rateText(frame?.placed?.left[l.id] ?? l.bps)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>

      <h4 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 6px" }}>
        {everyPair ? "The rate every pair can have at once, by each rule" : "All the demands together, by each rule"}
      </h4>
      <ScrollRegion aria-label="The rules side by side">
        <table data-demands-rules style={table(520)}>
          <thead><tr>{["Rule", everyPair ? "Each pair gets" : "Delivered", "Of the best possible", everyPair ? "Set by" : "Each demand gets"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            {run.rules.map((r) => (
              <tr key={r.rule} data-rule={r.rule} style={r.rule === rule ? { color: colors.textPri, fontWeight: 600 } : undefined}>
                <td style={cell}>{RULES[r.rule].name}</td><td style={cell}>{rateText(r.result)}</td>
                <td style={cell}>{run.best > 0 ? formatShare(r.result / run.best) : "--"}</td><td style={cell}>{r.note}</td>
              </tr>
            ))}
            <tr data-rule="best" style={{ color: colors.success }}>
              <td style={cell}>Best possible</td><td style={cell}>{rateText(run.best)}</td><td style={cell}>100 %</td>
              <td style={cell}>{everyPair ? "each pair may split its key over all its routes" : "each demand may split its key over all its routes"}</td>
            </tr>
          </tbody>
        </table>
      </ScrollRegion>
      <ul style={{ ...text, margin: "8px 0", paddingLeft: 16 }}>
        <li>The best possible is the solution of a small linear programme, worked out in this tab.
          {everyPair ? "" : " It counts the key delivered and nothing else, not who gets it, and other splits can deliver as much."}</li>
        {everyPair
          ? <li>Max-min counts the pairs already routed over a link, so its result can depend on the order of the pairs.</li>
          : <li>A demand that comes later can find less: put the same demands in another order and the first three rules can give another result.</li>}
        <li>Which rule comes closest differs from one of these three small networks to another. Nothing here says which is
          better in general.</li>
      </ul>
      <ExportToolbar name="protocol-lab-demands" logProvider={() => replayLog(WHAT, run.steps, replay.state)} animated={false} pngTargetSelector={`#${FIGURE_ID}`}
                     jsonProvider={() => ({ simulation: "computed in the browser; published average rates taken as constant capacities",
                       network: preset.meta.title, citation: preset.meta.citation, rule, demands: everyPair ? "every pair of nodes, the same rate" : demands,
                       links_bps: Object.fromEntries(net.links.map((l) => [l.id, l.bps])), step_shown: cursor + 1, steps: run.steps.length, rows: saved(),
                       rules: run.rules.map(({ rule: id, result }) => ({ rule: id, bps: result })), best_possible_bps: run.best })}
                     csvProvider={saved} />
      <div style={{ ...text, color: colors.textMute, marginTop: 8 }}>
        Sources: ITU-T Y.3804 (04/2025) clause 8.1, for key managers that tell the controller the amount of key they need
        and a controller that provisions the route; ITU-T Y.3806 (09/2021) clause 8.4, for routing based on quality of
        service; ETSI GS QKD 015 V2.1.1 clause 4.6, for an application&apos;s priority; Laschet et al., arXiv:2608.17539,
        Eq. (3), for max-min; L{"\u00f3"}pez et al., arXiv:2508.09735, Eq. (1), for the shares by priority. No ITU-T or ETSI
        document we read sets a routing metric or a rule for sharing, so the rules are the papers&apos; or this
        project&apos;s, as each says. The rates are those of the network&apos;s own publication, listed under
        &quot;Links as published&quot; when it is chosen at the top. Nothing here claims to follow a Recommendation.
      </div>
    </Panel>
  );
}

/** A link by the labels of its two nodes, as the figure writes them. */
const linkName = (preset: TopologyPreset, id: string) => {
  const l = preset.links.find((x) => x.id === id)!;
  return `${routeText(preset, [l.a])}-${routeText(preset, [l.b])}`;
};
const total = (p?: Placement) => p?.grants.reduce((s, g) => s + g.bps, 0) ?? 0;

/** What one step shows: the routes drawn, the pairs or demands on each link, the captions and the links marked. */
interface Frame {
  routes: { route: RouteChoice; color: string; latest: boolean; demand?: number }[];
  ends: string[];
  usage: PerLink;
  captions: Record<string, string>;
  marked: ReadonlySet<string>;
  placed?: Placement;
  best?: { total: number; got: number[] };
  /** The step's table as rows for a file: what is not placed yet has no numbers. */
  csv: Record<string, string | number>[];
}
interface Run { steps: ReplayStep[]; frames: Frame[]; rules: RuleRows; best: number }

function countUse(routes: readonly { linkIds: string[] }[]): PerLink {
  const usage: PerLink = {};
  for (const r of routes) for (const id of r.linkIds) usage[id] = (usage[id] ?? 0) + 1;
  return usage;
}

/** The placed demands, one step each. */
export function demandsRun(preset: TopologyPreset, demands: readonly Demand[], rule: Rule): Run {
  const net = rateNetwork(preset);
  const states = place(rule, net, demands);
  const best = demands.map((_, k) => bestTotal(net, demands.slice(0, k + 1)));
  const names = (ids: string[]) => routeText(preset, ids);
  const frames = states.map((placed, k): Frame => ({
    routes: placed.grants.flatMap((g, i) => (g.route ? [{ route: g.route, color: DEMAND_COLORS[i], latest: i === k, demand: i + 1 }] : [])),
    ends: [demands[k].from, demands[k].to],
    usage: countUse(placed.grants.flatMap((g) => g.route ?? [])),
    captions: Object.fromEntries(net.links.map((l) => {
      const [rate, unit] = rateText(l.bps).split(" "), left = placed.left[l.id];
      return [l.id, `${isDry(left) ? 0 : Number(((left / l.bps) * Number(rate)).toPrecision(3))} / ${rate} ${unit}`];
    })),
    marked: new Set(net.links.filter((l) => isDry(placed.left[l.id])).map((l) => l.id)),
    placed, best: best[k],
    csv: demands.map((d, i) => ({
      demand: i + 1, from: d.from, to: d.to, priority: d.priority, asked_bps: d.bps, got_bps: placed.grants[i]?.bps ?? "",
      route: placed.grants[i]?.route?.nodes.join(">") ?? "", one_best_split_bps: best[k].got[i] ?? "",
    })),
  }));
  const steps = states.map((s, k): ReplayStep => {
    const d = demands[k], g = s.grants[k], who = `demand ${k + 1}, ${names([d.from])} to ${names([d.to])}`;
    const says = !d.bps ? `${who}, asks for nothing.`
      : rule === "priority" ? `${who}, joins and the key is shared out again: ${s.grants.map((x, i) => `${i + 1} gets ${rateText(x.bps)}`).join(", ")}.`
        : g.route ? `${who}, gets ${rateText(g.bps)} of ${rateText(d.bps)} over ${names(g.route.nodes)}.` : `${who}, gets nothing: no route has key left.`;
    const dry = [...frames[k].marked].map((id) => linkName(preset, id));
    return { label: `Demand ${k + 1}`, text: `${says} ${dry.length ? `Dry: ${dry.join(", ")}.` : "No link is dry."}`, lights: [] };
  });
  const rules = (Object.keys(RULES) as Rule[]).map((r) => {
    const end = r === rule ? states.at(-1) : place(r, net, demands).at(-1);
    return { rule: r, result: total(end), note: end!.grants.map((g) => rateText(g.bps)).join(", ") };
  });
  return { steps, frames, rules, best: best.at(-1)!.total };
}

/** Every pair of nodes, one route a step, and the rate that fits them all. */
export function pairsRun(preset: TopologyPreset, rule: RouteRule): Run {
  const net = rateNetwork(preset);
  const { routes } = sameRate(rule, net);
  const frames = routes.map(({ from, to, route }, k): Frame => {
    const usage = countUse(routes.slice(0, k + 1).map((r) => r.route));
    const share = (l: { id: string; bps: number }) => l.bps / (usage[l.id] ?? 0);
    const least = Math.min(...net.links.map(share));
    return {
      routes: [{ route, color: colors.accent, latest: true }], ends: [from, to], usage,
      captions: Object.fromEntries(net.links.map((l) => [l.id, usage[l.id] ? `${rateText(l.bps)} \u00f7 ${usage[l.id]}` : rateText(l.bps)])),
      marked: new Set(net.links.filter((l) => share(l) === least).map((l) => l.id)),
      csv: routes.slice(0, k + 1).map((r, i) => ({ pair: i + 1, from: r.from, to: r.to, route: r.route.nodes.join(">"), got_bps: least })),
    };
  });
  const rateAt = (f: Frame) => Math.min(...net.links.map((l) => l.bps / (f.usage[l.id] ?? 0)));
  const steps = routes.map(({ from, to, route }, k): ReplayStep => ({
    label: `Pair ${k + 1}`, lights: [],
    text: `${routeText(preset, [from])} to ${routeText(preset, [to])} takes ${routeText(preset, route.nodes)}. ${k + 1 === routes.length ? "All" : "The first"} ${k + 1} pair${k ? "s" : ""} can have ${rateText(rateAt(frames[k]))}${k ? " each" : ""}, set by ${[...frames[k].marked].map((id) => linkName(preset, id)).join(", ")}.`,
  }));
  const rules = ROUTE_RULES.map((r) => { const s = sameRate(r, net); return { rule: r, result: s.bps, note: s.tight.map((id) => linkName(preset, id)).join(", ") }; });
  return { steps, frames, rules, best: bestSameRate(net) };
}

/** The network's layout with the routes of the step shown. Its text alternative is its title and the replay's line. */
function Figure({ preset, run, cursor, compact, playing, title, line }: {
  preset: TopologyPreset; run: Run; cursor: number; compact: boolean; playing: boolean; title: string; line: string;
}) {
  const f = run.frames[cursor] as Frame | undefined;
  const [W, H] = preset.viewBox;
  const nodeFont = compact ? COMPACT_LABEL_FONT_PX : LABEL_FONT_PX;
  const places = useMemo(() => placeEdgeLabels(preset, () => CAPTION_TEMPLATE), [preset]);
  const rated = new Set(rateNetwork(preset).links.map((l) => l.id));
  const gap = compact ? 9 : 6, count = f?.routes.length ?? 0, routeOffset = (i: number) => (i - (count - 1) / 2) * gap + (count % 2 ? gap / 2 : 0);
  return (
    <svg id={FIGURE_ID} viewBox={`0 0 ${W} ${H + bandHeight(1, compact)}`} role="img" aria-label={`${title}. ${line}`} data-cursor={cursor}
         data-replay-what={WHAT} data-playing={playing ? "true" : "false"}
         style={{ width: "100%", height: "auto", display: "block", background: colors.panelDark, borderRadius: 8 }}>
      {preset.links.map((l) => {
        const e = linkEnds(preset, l, nodeFont), marked = f?.marked.has(l.id);
        return <line key={l.id} data-link={l.id} data-marked={marked ? "true" : "false"} x1={e.x1} y1={e.y1} x2={e.x2} y2={e.y2}
                     stroke={marked ? colors.danger : colors.borderLt} strokeWidth={(compact ? 3 : 2) + (marked ? 1 : 0)}
                     strokeDasharray={marked ? "3 5" : rated.has(l.id) ? undefined : "6 4"} />;
      })}
      {f?.routes.map((r, i) => (
        <g key={i} data-route={i + 1}>
          {hopSegments(preset, r.route, 1, routeOffset(i)).map((s) => (
            <line key={s.hop} x1={s.x1} y1={s.y1} x2={s.x2} y2={s.y2} stroke={r.color}
                  strokeWidth={(compact ? 4 : 2.5) + (r.latest ? 2 : 0)} strokeLinecap="round" />
          ))}
        </g>
      ))}
      {!compact && preset.links.map((l) => {
        const p = places.get(l.id)!;
        return (
          <g key={l.id} data-caption={l.id}>
            <rect x={p.x} y={p.y} width={p.w} height={p.h} rx={3} fill={colors.panelDark} stroke={f?.marked.has(l.id) ? colors.danger : colors.border} strokeWidth={f?.marked.has(l.id) ? 1.5 : 0.75} />
            <text x={p.cx} y={p.cy + EDGE_FONT_PX / 3} textAnchor="middle" fontSize={EDGE_FONT_PX} fill={rated.has(l.id) ? colors.textSec : colors.textMute}>
              {f ? f.captions[l.id] ?? "no one rate" : rated.has(l.id) ? "" : "no one rate"}
            </text>
          </g>
        );
      })}
      {/* Each demand's number on every hop of its route: the colours alone cannot be told apart by everybody. */}
      {f?.routes.map((r, i) => r.demand && r.route.linkIds.map((id) => {
        const at = demandNumberAt(preset, id, r.demand!, routeOffset(i), compact);
        return (
          <g key={`${i}-${id}`} data-demand={r.demand} transform={`translate(${at.x} ${at.y})`}>
            <circle r={DEMAND_NUMBER_R[compact ? "compact" : "wide"]} fill={colors.panelDark} stroke={r.color} strokeWidth={1.5} />
            <text y={compact ? 5.5 : 4} textAnchor="middle" fontSize={compact ? 16 : 11} fontWeight={700} fill={colors.textPri}>{r.demand}</text>
          </g>
        );
      }))}
      {preset.nodes.map((n) => {
        const b = nodeBox(n, nodeFont), end = f?.ends.includes(n.id);
        return (
          <g key={n.id}>
            <rect x={b.x} y={b.y} width={b.w} height={b.h} rx={5} fill={colors.panelBg} stroke={end ? colors.success : colors.accent} strokeWidth={end ? 2.5 : 1.5} />
            <text x={n.x} y={n.y + nodeFont / 3} textAnchor="middle" fontSize={nodeFont} fill={colors.textPri}>{n.label}</text>
          </g>
        );
      })}
      <text x={W / 2} y={H + (compact ? COMPACT_BAND_LINE_PX : BAND_LINE_PX)} textAnchor="middle" fontSize={compact ? 18 : EDGE_FONT_PX} fontWeight={600} fill={colors.textPri}>
        {compact ? "Simulation in your browser" : "Simulation in your browser: published average rates taken as constant capacities"}
      </text>
    </svg>
  );
}
