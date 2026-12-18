import type { ChangeEvent, ReactNode } from "react";
import CvQkdRunSvg from "./CvQkdRunSvg";

/** Tab B's two run figures' ids (tab A's run figure keeps cvqkd-run-svg). */
export const CVQKD_RUN_SVG_ID_AB = "cvqkd-run-svg-ab";
export const CVQKD_RUN_SVG_ID_BA = "cvqkd-run-svg-ba";
import CvQkdTwoLinkSvg, { CVQKD_TWO_LINK_SVG_ID } from "./CvQkdTwoLinkSvg";
import KPI from "./KPI";
import Panel from "./Panel";
import RunLogTable from "./RunLogTable";
import ScrollRegion from "./ScrollRegion";
import type { CvRun } from "./useCvRun";
import { colors } from "../lib/commonStyles";
import { narrowColumns, useNarrowLayout } from "../lib/layout";
import type { FigureMotion } from "../lib/runMotion";
import { TAB_B_COLUMNS, tabBLogRows } from "../lib/sim/cvqkdRunLog";
import type { RunLink, RunSettings } from "../lib/sim/cvqkdRun";
import { BOB_TO_ALICE, fmtBits, fmtCount, fmtShort, figureLine, runLine, stageTexts } from "../lib/sim/cvqkdRunView";
import type { CvParams } from "../lib/sim/cvqkdWdm";

export const TWO_LINK_TITLE = "Two independent unidirectional links: Alice to Bob on fibre 1, Bob to Alice on fibre 2 (simulation)";
const LENGTH_AB_LABEL = "Fibre 1 length, Alice to Bob (km)";
const LENGTH_BA_LABEL = "Fibre 2 length, Bob to Alice (km)";
const LENGTH_MAX_KM = 200;

/** Reported results for two-direction CV-QKD networks, as the authors report them; none is computed by this page. */
const TWO_LINK_REPORTED: { who: string; what: string; result: string; ref: string; url: string }[] = [
  {
    who: "Xu et al., a polychromatic CV-QKD network (arXiv:2503.04399v2)",
    what: "Frequency-comb modes as separate channels from a central node to users in a star; a network capacity of 19 users",
    result: "Total secret key rate of the whole network, not per user: 8.75 Gbps at 5 km (asymptotic), 0.82 Mbps at 120 km "
      + "(finite size), 89.10 Mbps at 40 km (composable), 13.66 Mbps at 40 km (composable, finite size)",
    ref: "arXiv:2503.04399", url: "https://arxiv.org/abs/2503.04399",
  },
  {
    who: "Xu, Wang, Zhao, Huang and Zeng, a round-trip multi-band quantum access network (arXiv:2305.05919v1)",
    what: "The outgoing light carries no data; each user modulates it, so the quantum signal crosses the fibre once, on the way "
      + "back. The bands are 10, 20 and 30 MHz radio-frequency subcarriers on one optical carrier; three users at a time, in a lab",
    result: "825.82, 674.46 and 635.95 bit/s for the three users over 30 km of fibre spool, asymptotic (the abstract rounds them "
      + "to 600 bps); excess noise 0.0054, 0.0040 and 0.0059 SNU",
    ref: "arXiv:2305.05919", url: "https://arxiv.org/abs/2305.05919",
  },
];

const fieldStyle = { fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column" as const, gap: 2, minWidth: 0 };
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };

/**
 * Tab B: two independent unidirectional CV-QKD runs, Alice to Bob on fibre 1 and Bob to Alice on fibre 2. Each run
 * has its own seed, its own fibre length and its own counted bits; neither quantum state goes round a fibre. The
 * page's shared Run/Pause/Step/Reset bar drives both runs together; the figures move only while it runs, and once
 * after a Step (`motion`: one for each run's figure and one for the two-link figure, lib/runMotion.ts), and the run
 * log under them lists the latest blocks of both directions.
 */
export default function CvQkdTwoLinkPanel({
  params, lengthAB, lengthBA, onLengthAB, onLengthBA, linkAB, linkBA, runAB, runBA, settings, seedAB, seedBA,
  speedMs, narrow, motion, controls,
}: {
  params: CvParams;
  lengthAB: number;
  lengthBA: number;
  onLengthAB: (km: number) => void;
  onLengthBA: (km: number) => void;
  linkAB: RunLink;
  linkBA: RunLink;
  runAB: CvRun;
  runBA: CvRun;
  settings: RunSettings;
  seedAB: number;
  seedBA: number;
  speedMs: number;
  narrow: boolean;
  /** Whether each figure may move: Alice to Bob's run, Bob to Alice's, and the figure of both links. */
  motion: { ab: FigureMotion; ba: FigureMotion; both: FigureMotion };
  controls?: ReactNode;
}) {
  const take = (on: (km: number) => void) => (e: ChangeEvent<HTMLInputElement>) => {
    const v = Number(e.target.value);
    if (e.target.value !== "" && Number.isFinite(v) && v >= 0 && v <= LENGTH_MAX_KM) on(v);
  };
  const stagesAB = stageTexts(linkAB, settings, lengthAB, 0, params.forwardChannels + params.backwardChannels, runAB.state);
  const stagesBA = stageTexts(linkBA, settings, lengthBA, 0, params.forwardChannels + params.backwardChannels, runBA.state,
                              BOB_TO_ALICE);
  const lastAB = runAB.state.last, lastBA = runBA.state.last;
  const blocks = Math.max(runAB.state.blocks, runBA.state.blocks);
  const period = speedMs;

  return (
    <Panel title={TWO_LINK_TITLE} style={{ marginBottom: 12 }}>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
        {controls}
      </div>
      <div style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.5, marginBottom: 8 }}>
        Each lane is one direction only: Alice sends to Bob on fibre 1 (WDM band 1), Bob sends to Alice on fibre 2 (WDM
        band 2). The two runs are independent: their own seeds ({fmtShort(seedAB)} and {fmtShort(seedBA)}), their own
        fibre lengths and their own counted bits. No quantum state goes round a fibre: this is not the round-trip
        protocol of tab C. Nothing is measured and nothing is sent.
      </div>
      <ScrollRegion aria-label="The two independent links">
        <div style={{ minWidth: narrow ? 360 : undefined }}>
          <CvQkdTwoLinkSvg ab={lastAB} ba={lastBA} linkAB={linkAB} linkBA={linkBA} blocks={blocks} periodMs={period}
                          motion={motion.both} narrow={narrow} />
        </div>
      </ScrollRegion>
      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(2, minmax(0, 1fr))"), gap: 12, margin: "12px 0" }}>
        <label style={fieldStyle}>
          {LENGTH_AB_LABEL}
          <input aria-label={LENGTH_AB_LABEL} type="number" min={0} max={LENGTH_MAX_KM} step={0.1} value={lengthAB}
                 onChange={take(onLengthAB)} />
        </label>
        <label style={fieldStyle}>
          {LENGTH_BA_LABEL}
          <input aria-label={LENGTH_BA_LABEL} type="number" min={0} max={LENGTH_MAX_KM} step={0.1} value={lengthBA}
                 onChange={take(onLengthBA)} />
        </label>
      </div>
      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(4, minmax(0, 1fr))"), gap: 12, marginBottom: 12 }}>
        <KPI value={fmtCount(runAB.state.blocks)} label="Blocks run, Alice to Bob (fibre 1)" />
        <KPI value={lastAB ? (lastAB.rate.rate > 0 ? fmtBits(lastAB.rate.rate) : "no key") : "no block yet"}
             label="Key rate, Alice to Bob, latest block (bits per symbol)" />
        <KPI value={fmtCount(runBA.state.blocks)} label="Blocks run, Bob to Alice (fibre 2)" />
        <KPI value={lastBA ? (lastBA.rate.rate > 0 ? fmtBits(lastBA.rate.rate) : "no key") : "no block yet"}
             label="Key rate, Bob to Alice, latest block (bits per symbol)" />
      </div>
      <p data-two-link-line-ab aria-live={runAB.state.running ? "off" : "polite"} style={{ fontSize: 12, color: colors.textSec, margin: "0 0 6px", lineHeight: 1.5 }}>
        Fibre 1, Alice to Bob: {runLine(runAB.state, linkAB)}
      </p>
      <p data-two-link-line-ba aria-live={runBA.state.running ? "off" : "polite"} style={{ fontSize: 12, color: colors.textSec, margin: "0 0 8px", lineHeight: 1.5 }}>
        Fibre 2, Bob to Alice: {runLine(runBA.state, linkBA)}
      </p>
      <ScrollRegion aria-label="The two runs' figures">
        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(2, minmax(0, 1fr))"), gap: 12 }}>
          <div style={{ minWidth: 0 }}>
            <p style={{ margin: "0 0 4px", fontSize: 13, color: colors.textPri }}>Fibre 1: Alice to Bob</p>
            <CvQkdRunSvg stages={stagesAB} blocks={runAB.state.blocks}
                         last={lastAB ? { index: lastAB.index, finalBits: lastAB.finalBits } : null}
                         readout={figureLine(runAB.state)} periodMs={period} motion={motion.ab} narrow={narrow}
                         svgId={CVQKD_RUN_SVG_ID_AB} />
          </div>
          <div style={{ minWidth: 0 }}>
            <p style={{ margin: "0 0 4px", fontSize: 13, color: colors.textPri }}>Fibre 2: Bob to Alice</p>
            <CvQkdRunSvg stages={stagesBA} blocks={runBA.state.blocks}
                         last={lastBA ? { index: lastBA.index, finalBits: lastBA.finalBits } : null}
                         readout={figureLine(runBA.state)} periodMs={period} motion={motion.ba} narrow={narrow}
                         svgId={CVQKD_RUN_SVG_ID_BA} sender={BOB_TO_ALICE.sender} />
          </div>
        </div>
      </ScrollRegion>
      <RunLogTable tab="b" columns={TAB_B_COLUMNS} rows={tabBLogRows(runAB.state.history, runBA.state.history)} narrow={narrow}
                   minWidthNarrow={900} empty="No block yet: press Run or Step."
                   note="A row per block, both directions: each run's estimates with their bounds, its key rate and its bits. The two runs are computed apart, so a direction may answer a moment after the other." />
      <div style={{ fontSize: 12, color: colors.textSec, marginTop: 8, lineHeight: 1.6 }}>
        <b>What this models.</b> Two independent GG02 runs, each with its own fibre length and seed, on two fibres or two
        wavelength bands. The key rate of each block is the finite-size GG02 rate under collective attacks, as tab A's
        run computes it; the two runs do not share a quantum channel and their keys are counted separately. The
        reported results below are the authors' published numbers, not computed here; both are experiments, and
        neither is this page's two-link set-up: one is a network rate summed over its users, the other a round trip
        whose quantum signal goes one way.
      </div>
      <ScrollRegion aria-label="Reported two-direction CV-QKD network results" style={{ marginTop: 8 }}>
        <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                        minWidth: narrow ? 760 : undefined }}>
          <thead><tr>{["Who", "What", "Result, as reported", "Source"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            {TWO_LINK_REPORTED.map((r) => (
              <tr key={r.url}>
                <td style={{ ...cell, color: colors.textPri }}>{r.who}</td>
                <td style={cell}>{r.what}</td>
                <td style={cell}>{r.result}</td>
                <td style={cell}><a href={r.url} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>{r.ref}</a></td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      <div style={{ fontSize: 11, color: colors.textMute, marginTop: 6 }}>
        Selected on 2026-12-16 and checked against the papers' text on 2026-12-17, and not a ranking: protocols,
        receivers, fibres and key lengths differ. Check the source before repeating a number.
      </div>
    </Panel>
  );
}
