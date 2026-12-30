import { useEffect, useMemo, useState, type MutableRefObject } from "react";
import LevelRoutingSvg from "./LevelRoutingSvg";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { cell, colors } from "../lib/commonStyles";
import { usePrefersReducedMotion } from "../lib/layout";
import { formatBitRate, formatBits, formatShare, levelRoutingSteps } from "../lib/replay/levelRoutingSteps";
import { replayLine, shownUpTo, type ReplayAction, type ReplayState } from "../lib/replay/replay";
import {
  HORIZON_S, LEVEL_ROUTING_SEED, LEVEL_ROUTING_TRIALS, LEVEL_TABLES, PAGE_TABLES, QBER_RANGE, RATE_RANGE, STORE_RANGE,
  SUPPLY_RANGE, compareTables, levelEdges, type Comparison, type LevelTable, type ReadingRange,
} from "../lib/sim/protocolLab/levelRouting";
import { LEVEL_ROUTING_BAND, levelsCsvRows } from "../lib/sim/protocolLab/levelRoutingView";
import type { TopologyPreset } from "../lib/sim/protocolLab/publishedNetworks";

/**
 * /protocol-lab's "Routing on levels instead of numbers": what a route chosen from levels 1 to 5 gives up against one
 * chosen from the numbers, on the network shown above, with the decisions whose routes differ replayed on its layout.
 * The model is lib/sim/protocolLab/levelRouting.ts, which says where every range and rule comes from; checklist rows
 * 4.4c.28 to 4.4c.31. Everything is computed in this tab from drawn readings; nothing is fetched.
 */

/**
 * Below the breakpoint the tables keep this width in their own scrolling boxes, as the page's links table does. The
 * figure fits the width instead, in its compact form, as the page's topology does.
 */
const NARROW_TABLE_MIN_PX = 640;
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.5 };

const ROW_NAME: Record<string, string> = {
  three: "Three levels per link: key rate, QBER and stored key; the weakest counts",
  supply: "One level per link: the key it can relay in the next minute",
  check: "Check: the three levels upside down (a level l read as 6 - l)",
};
const rowKey = (c: Comparison) => (c.upsideDown ? "check" : c.table);

const pct = (n: number, d: number) => (d ? formatShare(n / d) : "--");
/** The least share one level of the next minute's key can lose to: one fifth of its log range (levelRouting.test.ts). */
const oneLevelFloor = 10 ** (-(Math.log10(SUPPLY_RANGE.hi) - Math.log10(SUPPLY_RANGE.lo)) / 5);

/** A range's five levels, as the page writes them: each level's span, from level 1 to level 5. */
function levelSpans(range: ReadingRange, fmt: (x: number) => string): string[] {
  const cuts = [range.lo, ...levelEdges(range), range.hi];
  const spans = [0, 1, 2, 3, 4].map((k) => `${fmt(cuts[k])} to ${fmt(cuts[k + 1])}`);
  return range.better === "higher" ? spans : spans.reverse();
}

/** A reading's QBER to two decimals, so one just under 11 % does not read as 11 %. */
const qber = (x: number) => `${(x * 100).toFixed(2)} %`;
/** A level's edge, to two significant figures: 2.2 %, 11 %. */
const qberEdge = (x: number) => `${Number((x * 100).toPrecision(2))} %`;

/** What the page's one control bar drives in this section: the replay's actions and its state; and what its toolbar saves of it. */
export interface LevelsReplayHandle {
  json(): unknown; csv(): Record<string, unknown>[]; log(): string;
  play(): void; pause(): void; step(): void; reset(): void; setSpeed(ms: number): void;
  state(): ReplayState; line(): string;
}

export default function LevelRoutingSection({ preset, narrow, sharedControls, replayRef, onReplay }: {
  preset: TopologyPreset; narrow: boolean;
  /** The page's one bar drives this replay too; the section then draws no controls of its own. */
  sharedControls?: boolean;
  replayRef?: MutableRefObject<LevelsReplayHandle | null>;
  onReplay?: (info: { state: ReplayState; line: string; cursor: number; playing: boolean; stepMs: number;
    /** Whether the figure is drawn: a network with one route between every two nodes has none. */ drawn: boolean }) => void;
}) {
  const reduced = usePrefersReducedMotion();
  const [tableId, setTableId] = useState<LevelTable>("three");
  // Every table on the same draws, once per network: about 20 ms for SECOQC's 13 pairs of five routes each.
  const comparisons = useMemo(() => compareTables(preset, PAGE_TABLES), [preset]);
  const shown = comparisons.find((c) => c.table === tableId && !c.upsideDown)!;
  const steps = useMemo(() => levelRoutingSteps(preset, shown), [preset, shown]);
  const replay = useReplay(steps);
  const line = replayLine(steps, replay.state);
  useEffect(() => {
    if (!replayRef) return;
    replayRef.current = {
      play: () => { if (!replay.state.playing) replay.dispatch({ type: "play" }); },
      pause: () => replay.dispatch({ type: "pause" }),
      step: () => replay.dispatch({ type: "step" }),
      reset: () => replay.dispatch({ type: "reset" }),
      setSpeed: (ms: number) => replay.setStepMs(ms),
      state: () => replay.state,
      line: () => replayLine(steps, replay.state),
      json: () => ({ simulation: LEVEL_ROUTING_BAND, network: preset.meta, comparisons: levelsCsvRows(comparisons), levels_shown: tableId,
        step_shown: replay.state.cursor + 1, draw_shown: shown.examples[replay.state.cursor] ?? null }),
      csv: () => levelsCsvRows(comparisons),
      log: () => [`# Protocol Lab, routing on levels. ${LEVEL_ROUTING_BAND}`, `# generated: ${new Date().toISOString()}`,
        `# network:   ${preset.meta.citation} (the layout only)`, `# levels:    ${ROW_NAME[tableId]}`,
        `# draws:     ${LEVEL_ROUTING_TRIALS}, seed ${LEVEL_ROUTING_SEED}`, "", ...steps.map((s) => `${s.label}: ${s.text}`), ""].join("\n"),
    };
  }, [replayRef, replay, steps, preset, comparisons, shown, tableId]);
  useEffect(() => {
    onReplay?.({ state: replay.state, line, cursor: replay.state.cursor, playing: replay.state.playing, stepMs: replay.stepMs, drawn: shown.pairs.length > 0 });
  }, [onReplay, replay.state, line, replay.stepMs, shown]);
  const at = shownUpTo(steps, replay.state.cursor);
  const ex = at >= 0 ? shown.examples[at] : undefined;
  const byKey = Object.fromEntries(comparisons.map((c) => [rowKey(c), c])) as Record<string, Comparison>;
  const pairs = shown.pairs.length;
  const table = { borderCollapse: "collapse" as const, ...text, width: "100%", minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined };

  const LEVELS: { name: string; spans: string[] }[] = [
    { name: "Key rate", spans: levelSpans(RATE_RANGE, formatBitRate) },
    { name: "QBER", spans: levelSpans(QBER_RANGE, qberEdge) },
    { name: "Stored key", spans: levelSpans(STORE_RANGE, formatBits) },
    { name: "Key in the next minute", spans: levelSpans(SUPPLY_RANGE, formatBits) },
  ];

  return (
    <Panel title="Routing on levels instead of numbers (a simulation in your browser)" style={{ marginBottom: 12 }}>
      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark, color: colors.textPri,
                                 borderRadius: 8, padding: "10px 12px", fontSize: 13, marginBottom: 10, lineHeight: 1.5 }}>
        <b>Simulation in your browser.</b> The operators of different QKD networks may not show each other their
        links&apos; numbers: ITU-T Y.3810 (clause 6) says a network&apos;s topology and technology are confidential and not
        usually disclosed to another provider, even where the two interwork. Here every link reports only levels from 1 to 5,
        from one table all networks share, and one controller takes the route whose weakest link has the highest level;
        another sees the numbers. How often do they choose differently, and how much key can the level route relay in its
        place? The readings are drawn at random, from the ranges below, on this network&apos;s published layout: they are
        not its data or any operator&apos;s, and the table and the rules are this project&apos;s model, not any vendor&apos;s
        or operator&apos;s scheme.
      </div>

      {pairs === 0 ? (
        <p style={text}>
          No two of this network&apos;s nodes have more than one route between them (a keystore hop is never routed), so
          there is no choice to compare here. Choose another network above.
        </p>
      ) : (
        <>
          <ScrollRegion aria-label="What routing on levels gives up on this network">
            <table style={table}>
              <thead>
                <tr>{["Levels each link reports", "Decisions with a choice", "Routes differ",
                      "Key the level route can relay, as a share of the numbers route's: mean", "Where they differ: median",
                      "Lowest"].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
              </thead>
              <tbody>
                {comparisons.map((c) => (
                  <tr key={rowKey(c)} data-row={rowKey(c)}>
                    <td style={cell}>{ROW_NAME[rowKey(c)]}</td>
                    <td style={cell}>{c.decisions.toLocaleString("en")}</td>
                    <td style={cell}>{c.differ.toLocaleString("en")} ({pct(c.differ, c.decisions)})</td>
                    <td style={cell}>{c.meanShare === null ? "--" : formatShare(c.meanShare)}</td>
                    <td style={cell}>{c.medianShareWhereDiffer === null ? "--" : formatShare(c.medianShareWhereDiffer)}</td>
                    <td style={cell}>{c.lowestShare === null ? "--" : formatShare(c.lowestShare)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
          <p style={text}>
            {pairs} pairs of this network&apos;s nodes have more than one route: {byKey.three.decisions.toLocaleString("en")} decisions
            over {LEVEL_ROUTING_TRIALS.toLocaleString("en")} draws (seed {LEVEL_ROUTING_SEED}, the same on every load). With three
            levels per link whose weakest counts, the two controllers choose differently in {pct(byKey.three.differ, byKey.three.decisions)} of
            them; with one level, for what a link can relay in the next minute, in {pct(byKey.supply.differ, byKey.supply.decisions)}.
            A link&apos;s key in the next minute is its store plus a minute at its rate. The weakest of its three levels marks it weak
            when either part is small, or when its QBER is high, which changes no key here below 11 %; but the key it can relay is
            large when either part is large. One level of that key gives up only the rounding: the two routes&apos; weakest links
            then share a level, so the level route always relays at least {formatShare(oneLevelFloor)} of the numbers
            route&apos;s key, the span of one level, and here at the lowest {byKey.supply.lowestShare === null ? "--" : formatShare(byKey.supply.lowestShare)}.
            The check, the three levels turned upside down so that weak links look strong, must do worse, and does: its routes
            differ in {pct(byKey.check.differ, byKey.check.decisions)} of the decisions, and its routes relay on average
            {" "}{byKey.check.meanShare === null ? "--" : formatShare(byKey.check.meanShare)} of the numbers routes&apos; key,
            against {byKey.three.meanShare === null ? "--" : formatShare(byKey.three.meanShare)}.
          </p>

          <label style={{ ...text, display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap", marginBottom: 8 }}>
            Levels each link reports
            <select aria-label="Levels each link reports" value={tableId} onChange={(e) => setTableId(e.target.value as LevelTable)}
                    style={narrow ? { width: "100%", minWidth: 0 } : undefined}
                    title={narrow ? LEVEL_TABLES.find((t) => t.id === tableId)?.label : undefined}>
              {LEVEL_TABLES.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
            </select>
          </label>
          <p style={{ ...text, marginTop: 0 }}>
            The replay shows the first {shown.examples.length} decisions, in the order they were drawn, where the two controllers
            chose differently with the levels chosen above.
          </p>
          {sharedControls ? null : <ReplayControls steps={steps} {...replay} what="the decisions whose routes differ" />}
          <ScrollRegion aria-label="The two routes, drawn"><div style={{ minWidth: narrow ? undefined : 0.85 * preset.viewBox[0] }}>
          <LevelRoutingSvg id="protocol-lab-level-routing-svg" title={`${preset.meta.title}: a route by the numbers and a route by the levels`}
                           preset={preset} steps={steps} examples={shown.examples} cursor={replay.state.cursor}
                           compact={narrow} reducedMotion={reduced} playing={replay.state.playing} />
          </div></ScrollRegion>
          <div style={{ display: "flex", gap: 12, flexWrap: "wrap", fontSize: 11, color: colors.textMute, marginTop: 4 }}>
            <span style={{ color: colors.success }}>solid green: the route the numbers controller takes</span>
            <span style={{ color: colors.warn }}>dashed amber: the route the levels controller takes</span>
            <span>each caption: the level the levels controller reads, and what the link can relay in the next minute</span>
            <span>thick green boxes: the two ends of the decision</span>
            <span>Drawn readings, not this network&apos;s data.</span>
          </div>

          <ScrollRegion aria-label="The draw shown, link by link">
            <table style={{ ...table, marginTop: 8 }}>
              <thead>
                <tr>{["Link", "Key rate", "QBER", "Stored key", "In the next minute", "Levels: rate, QBER, stored",
                      "Level: next minute", "Taken by"].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
              </thead>
              <tbody>
                {!ex ? (
                  <tr><td style={cell} colSpan={8}>Before the first decision: press Play or Step.</td></tr>
                ) : Object.entries(ex.links).map(([id, d]) => {
                  const byN = ex.decision.byNumbers.linkIds.includes(id);
                  const byL = ex.decision.byLevels.linkIds.includes(id);
                  return (
                    <tr key={id}>
                      <td style={cell}><code>{id}</code></td>
                      <td style={cell}>{formatBitRate(d.reading.rateBps)}</td>
                      <td style={cell}>{qber(d.reading.qber)}</td>
                      <td style={cell}>{formatBits(d.reading.storedBits)}</td>
                      <td style={cell}>{formatBits(d.supplyBits)}</td>
                      <td style={cell}>{d.reported.rate}, {d.reported.qber}, {d.reported.store}{tableId === "three" ? ` (read as ${d.level})` : ""}</td>
                      <td style={cell}>{d.reported.supply}{tableId === "supply" ? " (read)" : ""}</td>
                      <td style={cell}>{byN && byL ? "both" : byN ? "numbers" : byL ? "levels" : "--"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </ScrollRegion>
        </>
      )}

      <section aria-label="How the levels routing is computed" style={{ ...text, marginTop: 10 }}>
        <b style={{ color: colors.textPri }}>How it is computed</b>
        <ul style={{ margin: "4px 0 0 0", paddingLeft: 16 }}>
          <li>Each live-QKD link of the network gets a reading per draw: a secret-key rate, a QBER and the key in its store,
            drawn independently from the ranges in the table below (rate and store evenly on a log scale, QBER evenly). What a
            link can relay in the next minute is its store plus {HORIZON_S} s at its rate; the rate is a secret-key rate, so a
            QBER below 11 % changes no key here.</li>
          <li>Relay spends the same key on every hop, so a route can relay what its weakest link can. The numbers controller
            takes the route whose weakest link can relay the most in the next minute. The levels controller takes the route
            whose weakest link has the highest level.</li>
          <li>Ties, for both: fewer hops, then the next-weakest link, then the route&apos;s node names. Each pair of nodes is
            decided once per draw, and every table is compared on the same draws.</li>
          <li>A level is the fifth of its range a value falls in, on the scale it is drawn on; 5 is the best. With three levels a
            link counts as its weakest; with one, it reports the level of the key it can relay in the next minute.</li>
        </ul>
        <ScrollRegion aria-label="The table of levels every network shares">
          <table style={{ ...table, marginTop: 8 }}>
            <thead>
              <tr>{["Reading", "Level 1", "Level 2", "Level 3", "Level 4", "Level 5"].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {LEVELS.map((r) => (
                <tr key={r.name}><td style={cell}>{r.name}</td>{r.spans.map((s, k) => <td key={k} style={cell}>{s}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
        <ul style={{ color: colors.textMute, margin: "6px 0 0 0", paddingLeft: 16 }}>
          {[RATE_RANGE, QBER_RANGE, STORE_RANGE, SUPPLY_RANGE].map((r) => <li key={r.source}>{r.source}</li>)}
        </ul>
        <div style={{ color: colors.textMute, marginTop: 6 }}>
          Sources: ITU-T Y.3810 (09/2024) clauses 6 and 7.1, on what interworking QKD networks do not disclose and the
          gateway that filters it; ITU-T Y.3813 (09/2024) Req_C 4 and Req_M 6, and ITU-T Y.3804 (04/2025) clause 8.1, on
          the key rates, residual keys and QBER that routing uses; ETSI GS QKD 018 V1.1.1 clauses 4.1 and 5.1, on an
          orchestrator&apos;s abstracted view of a network; RFC 7926 section 3.2, on why less information can mean a less
          optimal path; Laschet et al., arXiv:2608.17539v1 sections V-A, V-C and VII, for key availability scaled to whole
          numbers, the weakest-edge rule with its tie-break, and inter-domain routing without disclosure; Shor and Preskill,
          PRL 85, 441 (2000), for the 11 %; Peev et al., New J. Phys. 11, 075001 (2009), sections 5.1.1 and 5.1.2, for the
          minute and the largest store. None of them defines levels like these; nothing here claims to follow any of them.
        </div>
      </section>
    </Panel>
  );
}
