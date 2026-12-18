import { useEffect, useMemo, useState, type ChangeEvent, type ReactNode } from "react";
import { Link } from "react-router-dom";
import Plot from "react-plotly.js";
import CvQkdRunSvg from "./CvQkdRunSvg";
import { ReceiverControls, ReceiverReadout } from "./CvQkdReceiverPart";
import { PhaseControls, PhaseReadout } from "./CvQkdPhasePart";
import KPI from "./KPI";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import type { CvRun } from "./useCvRun";
import { colors } from "../lib/commonStyles";
import { narrowColumns } from "../lib/layout";
import { PLOT_CONFIG } from "../lib/plotConfig";
import {
  BLOCK_SYMBOLS_MAX, BLOCK_SYMBOLS_MIN, DISCLOSED_FRACTION_MAX, DISCLOSED_FRACTION_MIN, EPSILONS, KEY_BITS,
  WORST_CASE_STEPS, blockSplit, expectedFiniteRate, linearModel, type RunLink, type RunSettings,
} from "../lib/sim/cvqkdRun";
import { receiverOf } from "../lib/sim/cvqkdReceiver";
import { bobPoints, circle, phaseSpaceRadii, rateCurves, wignerSurface } from "../lib/sim/cvqkdRunFigures";
import {
  drawPathText, figureLine, fmtBits, fmtCount, fmtShort, fmtSnu, fmtT, runLine, stageTexts,
} from "../lib/sim/cvqkdRunView";
import { CURVE_MAX_KM, type CvParams } from "../lib/sim/cvqkdWdm";

/** How often a block is run, and how long the figure takes over one. */
export const RUN_SPEEDS = [
  { label: "Slow: a block every 2 s", ms: 2000 },
  { label: "Normal: a block a second", ms: 1000 },
  { label: "Fast: four blocks a second", ms: 250 },
] as const;
export const DEFAULT_RUN_SPEED_MS = 1000;
/** Blocks the table lists, latest on top. */
const TABLE_BLOCKS = 8;
const NARROW_TABLE_MIN_PX = 760;
/** The least width the wide figure is drawn at: its smallest text is then 8.8 px, the narrow figure's at 320 px. */
const FIGURE_MIN_PX = 704;

const BLOCK_LABEL = "Symbols in a block (N)";
const FRACTION_LABEL = "Share of a block disclosed for parameter estimation";
const EPSILON_FIELDS: { key: "epsPe" | "epsSmooth" | "epsPa"; label: string }[] = [
  { key: "epsPe", label: "Failure probability of parameter estimation (ε_PE)" },
  { key: "epsSmooth", label: "Smoothing parameter of the correction (ε̄)" },
  { key: "epsPa", label: "Failure probability of privacy amplification (ε_PA)" },
];
const RAMAN_LABEL = "Count the Raman noise of the classical channels set below";

const LEVERRIER = "https://arxiv.org/abs/1005.0339";
const JOUGUET = "https://arxiv.org/abs/1206.6357";

/**
 * Whether this browser gives the page WebGL, which the Wigner surface is drawn with. Asked once, after the page is
 * shown, on a canvas of its own whose context is given back at once: a browser keeps only so many.
 */
function useWebGl(): boolean | null {
  const [has, setHas] = useState<boolean | null>(null);
  useEffect(() => {
    try {
      const canvas = document.createElement("canvas");
      const gl = canvas.getContext("webgl2") ?? canvas.getContext("webgl");
      setHas(Boolean(gl));
      gl?.getExtension("WEBGL_lose_context")?.loseContext();
    } catch {
      setHas(false);
    }
  }, []);
  return has;
}

/**
 * /cv-qkd's run: its controls, its figure, what the latest block gave, its four plots and
 * its latest blocks. The run itself is the page's (useCvRun), so that the page's exports
 * carry it; everything drawn here is read from its state.
 *
 * Every plot and the figure say they are simulated; the Wigner function is drawn from the
 * model's Gaussian parameters and says so.
 */
export default function CvQkdRunPanel({
  params, lengthKm, link, raman, settings, onSettings, withClassical, onWithClassical, speedMs, onSpeed, seed, pinned,
  run, controls, linkInputs, narrow, reducedMotion, showSpeed,
}: {
  params: CvParams;
  lengthKm: number;
  /** The link the run is drawn through: the page's parameters at its length. */
  link: RunLink;
  /** The Raman part of the link's excess noise (SNU at the channel input); 0 when it is not counted. */
  raman: number;
  settings: RunSettings;
  onSettings: (s: RunSettings) => void;
  withClassical: boolean;
  onWithClassical: (on: boolean) => void;
  speedMs: number;
  onSpeed: (ms: number) => void;
  seed: number;
  pinned: boolean;
  run: CvRun;
  /** The page's Run, Pause, Step and Reset buttons: the page has them, as every page with a Run button does. */
  controls?: ReactNode;
  /** Whether the panel draws the speed select; the page's shared bar draws it when this is false. */
  showSpeed?: boolean;
  /** The page's inputs for the receiver and the length, which the curves below share. */
  linkInputs: ReactNode;
  narrow: boolean;
  reducedMotion: boolean;
}) {
  const { state } = run;
  const last = state.last;
  // The receiver model (cvqkdReceiver.ts): off unless the reader turns it on, and then the channel the figures call the
  // truth carries the added noise, and Bob's values are offset and cut at his linear range.
  const receiver = receiverOf(settings.receiver);
  const trueXi = receiver.on ? link.xi + receiver.addedNoise : link.xi;
  const webgl = useWebGl();
  const split = blockSplit(settings, link.detection);
  const model = linearModel(link);
  const channels = params.forwardChannels + params.backwardChannels;
  const stages = stageTexts(link, settings, lengthKm, raman, channels, state);
  const expected = useMemo(() => expectedFiniteRate(link, settings), [link, settings]);
  const curves = useMemo(() => rateCurves(params, settings, withClassical), [params, settings, withClassical]);
  const radii = phaseSpaceRadii(link);
  const example: [number, number] = last && last.sample.xA.length > 0
    ? [last.sample.xA[0], last.sample.pA[0]] : [Math.sqrt(link.vA), 0];
  const wigner = useMemo(() => wignerSurface(link, example), [link, example[0], example[1]]); // eslint-disable-line react-hooks/exhaustive-deps

  const peak = 1 / (2 * Math.PI * wigner.symbolVar);
  const peakOnly = wigner.symbol.map((row) => row.map((w) => (w >= peak / 50 ? w : null)));

  const takeBlock = (e: ChangeEvent<HTMLInputElement>) => {
    const v = Number(e.target.value);
    if (e.target.value === "" || !Number.isInteger(v) || v < BLOCK_SYMBOLS_MIN || v > BLOCK_SYMBOLS_MAX) return;
    onSettings({ ...settings, blockSymbols: v });
  };
  const takeFraction = (e: ChangeEvent<HTMLInputElement>) => {
    const v = Number(e.target.value);
    if (e.target.value === "" || !Number.isFinite(v) || v < DISCLOSED_FRACTION_MIN || v > DISCLOSED_FRACTION_MAX) return;
    onSettings({ ...settings, disclosedFraction: v });
  };

  const fieldStyle = { fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column" as const, gap: 2, minWidth: 0 };
  const grid = { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 8, marginBottom: 8 };
  const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const note = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 };
  const figure = { minWidth: 0 };
  const figureTitle = { margin: "0 0 4px", fontSize: 13, color: colors.textPri };
  const height = narrow ? 320 : 380;
  // On a phone a legend would take the plot's room, so the caption under each plot names what is drawn instead.
  const base = {
    autosize: true, height, paper_bgcolor: "rgba(0,0,0,0)", plot_bgcolor: "rgba(0,0,0,0)",
    font: { color: colors.textSec, size: 12 }, legend: { orientation: "h" as const, y: -0.22 }, showlegend: !narrow,
  };
  const axis = { gridcolor: colors.border, zerolinecolor: colors.borderLt };

  // (a) Phase space: the latest block's leading symbols, as Alice sent them and as Bob measured them.
  const bob = last ? bobPoints(last.sample) : null;
  const reach = Math.max(4, 3.2 * radii.alice, receiver.on ? Math.min(receiver.linearRange, 200) + 2 : 0);
  // With the receiver model on, Bob's values are not the linear model's about where a symbol lands: that circle is not drawn.
  const landing = last && !receiver.on ? [model.slope * example[0], model.slope * example[1]] as const : null;
  const limit = receiver.on ? Math.min(receiver.linearRange, 200) : null;
  const ring = (r: number, cx = 0, cy = 0) => circle(r, cx, cy);
  // The circles are named in the caption under the plot, not in its legend, which would be longer than the plot.
  const line = (r: { x: number[]; y: number[] }, name: string, colour: string, dash: "dash" | "dot" | "solid") => ({
    ...r, type: "scatter" as const, mode: "lines" as const, name, line: { color: colour, width: 1.5, dash },
    hoverinfo: "skip" as const, showlegend: false,
  });
  const phaseData = [
    ...(last ? [{
      x: last.sample.xA, y: last.sample.pA, type: "scatter" as const, mode: "markers" as const,
      name: "Alice's symbols, as sent", marker: { color: colors.accent, size: 4, opacity: 0.55 },
      hovertemplate: "sent: x %{x:.2f}, p %{y:.2f}<extra></extra>",
    }] : []),
    ...(bob ? [{
      x: bob.x, y: bob.y, type: "scatter" as const, mode: "markers" as const,
      name: "Bob's values, as measured",
      marker: { color: colors.warn, size: 4, opacity: 0.7 },
      hovertemplate: "measured: x %{x:.2f}, p %{y:.2f}<extra></extra>",
    }] : []),
    line(ring(radii.alice), "One standard deviation of Alice's modulation", colors.accent, "dash"),
    ...(receiver.on ? [] : [line(ring(radii.bob), "One standard deviation of Bob's values", colors.warn, "dash")]),
    line(ring(radii.shot), "The shot noise, 1 SNU", colors.textMute, "dot"),
    ...(limit !== null ? [line({ x: [-limit, limit, limit, -limit, -limit], y: [-limit, -limit, limit, limit, -limit] },
                               "Bob's linear range, ±α", colors.danger, "solid")] : []),
    ...(landing ? [
      line(ring(radii.noise, landing[0], landing[1]), "The noise about where one symbol lands", colors.textPri, "solid"),
      {
        x: [example[0], landing[0]], y: [example[1], landing[1]], type: "scatter" as const, mode: "lines+markers" as const,
        name: "That symbol: sent, and where it lands", line: { color: colors.textPri, width: 1 }, showlegend: false,
        marker: { color: colors.textPri, size: 7, symbol: ["diamond", "x"] },
        hovertemplate: "x %{x:.2f}, p %{y:.2f}<extra></extra>",
      },
    ] : []),
  ];

  // (b) The estimates block by block, and from all blocks' disclosed pairs together.
  const rows = state.history;
  const ns = rows.map((r) => r.n);
  const span = ns.length ? [ns[0], ns[ns.length - 1]] : [1, 2];
  const bars = (value: number[], low: (number | null)[], high: (number | null)[]) => ({
    type: "data" as const, symmetric: false, color: colors.borderLt, thickness: 1, width: 0,
    array: value.map((v, i) => (high[i] === null ? 0 : (high[i] as number) - v)),
    arrayminus: value.map((v, i) => (low[i] === null ? 0 : v - (low[i] as number))),
  });
  const convergence = (axisName: "y" | "y2", value: number[], low: (number | null)[], high: (number | null)[],
                       pooled: number[], pooledLow: (number | null)[], pooledHigh: (number | null)[], truth: number,
                       first: boolean) => [
    {
      x: ns, y: value, yaxis: axisName, type: "scatter" as const, mode: "markers" as const, name: "Each block, with its bounds",
      marker: { color: colors.accent, size: 5 }, error_y: bars(value, low, high), showlegend: first, legendgroup: "block",
      hovertemplate: "block %{x}: %{y:.4g}<extra></extra>",
    },
    {
      x: ns, y: pooled, yaxis: axisName, type: "scatter" as const, mode: "lines" as const, name: "All blocks so far, together",
      line: { color: colors.warn, width: 2 }, showlegend: first, legendgroup: "pooled",
      hovertemplate: "blocks 1 to %{x}: %{y:.5g}<extra></extra>",
    },
    {
      x: ns, y: pooledLow, yaxis: axisName, type: "scatter" as const, mode: "lines" as const, name: "Their bounds",
      line: { color: colors.warn, width: 1, dash: "dot" as const }, showlegend: first, legendgroup: "band", hoverinfo: "skip" as const,
    },
    {
      x: ns, y: pooledHigh, yaxis: axisName, type: "scatter" as const, mode: "lines" as const, name: "Their bounds",
      line: { color: colors.warn, width: 1, dash: "dot" as const }, showlegend: false, legendgroup: "band", hoverinfo: "skip" as const,
    },
    {
      x: span, y: [truth, truth], yaxis: axisName, type: "scatter" as const, mode: "lines" as const, name: "What the model was run with",
      line: { color: colors.success, width: 1.5, dash: "dash" as const }, showlegend: first, legendgroup: "truth", hoverinfo: "skip" as const,
    },
  ];
  const convergenceData = [
    ...convergence("y", rows.map((r) => r.transmittance), rows.map((r) => r.transmittanceMin), rows.map((r) => r.transmittanceMax),
      rows.map((r) => r.pooledTransmittance), rows.map((r) => r.pooledTransmittanceMin), rows.map((r) => r.pooledTransmittanceMax),
      link.transmittance, true),
    ...convergence("y2", rows.map((r) => r.xi), rows.map((r) => r.xiMin), rows.map((r) => r.xiMax),
      rows.map((r) => r.pooledXi), rows.map((r) => r.pooledXiMin), rows.map((r) => r.pooledXiMax), trueXi, false),
  ];

  // (d) The rate against length, and where the run is on it.
  const positive = (r: number) => (r > 0 ? r : null);
  const onCurve = lengthKm <= CURVE_MAX_KM;
  const rateData = [
    {
      x: curves.lengths, y: curves.asymptotic.map(positive), type: "scatter" as const, mode: "lines" as const,
      name: "Asymptotic", line: { color: colors.accent, width: 2 },
      hovertemplate: "%{x} km: %{y:.3e} bits per symbol<extra>%{fullData.name}</extra>",
    },
    {
      x: curves.lengths, y: curves.keptShareOfAsymptotic.map(positive), type: "scatter" as const, mode: "lines" as const,
      name: "Its kept share", line: { color: colors.textMute, width: 1.5, dash: "dash" as const },
      hovertemplate: "%{x} km: %{y:.3e} bits per symbol<extra>%{fullData.name}</extra>",
    },
    {
      x: curves.lengths, y: curves.finite.map(positive), type: "scatter" as const, mode: "lines" as const,
      name: `Finite size, ${fmtShort(split.symbols)} symbols`, line: { color: colors.warn, width: 2 },
      hovertemplate: "%{x} km: %{y:.3e} bits per symbol<extra>%{fullData.name}</extra>",
    },
    ...(onCurve && expected.rate > 0 ? [{
      x: [lengthKm], y: [expected.rate], type: "scatter" as const, mode: "markers" as const,
      name: "This length, expected", marker: { color: colors.warn, size: 11, symbol: "circle-open" as const },
      hovertemplate: "%{x} km: %{y:.3e} bits per symbol<extra>%{fullData.name}</extra>",
    }] : []),
    ...(onCurve && last && last.rate.rate > 0 ? [{
      x: [lengthKm], y: [last.rate.rate], type: "scatter" as const, mode: "markers" as const,
      name: `Block ${last.index + 1} of the run`, marker: { color: colors.textPri, size: 7, symbol: "diamond" as const },
      hovertemplate: "%{x} km: %{y:.3e} bits per symbol<extra>%{fullData.name}</extra>",
    }] : []),
  ];

  const shownRows = [...rows].reverse().slice(0, TABLE_BLOCKS);
  const worstEnd = last?.rate.worstAt === null || last?.rate.worstAt === undefined ? null
    : last.rate.worstAt === 0 ? "its lower end" : last.rate.worstAt === 1 ? "its upper end"
      : `${Math.round(last.rate.worstAt * WORST_CASE_STEPS)} of ${WORST_CASE_STEPS} steps along it`;

  return (
    <Panel title="The run: symbols to key, block by block (simulated)" style={{ marginBottom: 12 }}>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
        {controls}
        {showSpeed !== false && (
        <label style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 4, alignItems: "center", minWidth: 0 }}>
          Speed
          <select aria-label="Run speed" value={speedMs} onChange={(e) => onSpeed(Number(e.target.value))}
                  style={{ maxWidth: "100%", minWidth: 0 }}>
            {RUN_SPEEDS.map((s) => <option key={s.ms} value={s.ms}>{s.label}</option>)}
          </select>
        </label>
        )}
      </div>
      {/* Read out when a block is stepped or the run stops, not four times a second while it runs. */}
      <p aria-live={state.running ? "off" : "polite"} data-run-line style={{ fontSize: 12, color: last && last.finalBits === 0 ? colors.danger : colors.textSec,
                                                  margin: "0 0 8px", lineHeight: 1.5 }}>
        {runLine(state, link)}
      </p>

      {/* The wide figure is not drawn under FIGURE_MIN_PX, where its text would be too small to read: on a tablet
          it scrolls in its own box, as /tls's sequence figure does. A phone gets the narrow figure, which fits. */}
      <ScrollRegion aria-label="The run's figure">
        <div style={{ minWidth: narrow ? undefined : FIGURE_MIN_PX }}>
          <CvQkdRunSvg stages={stages} blocks={state.blocks} last={last ? { index: last.index, finalBits: last.finalBits } : null}
                       readout={figureLine(state)} periodMs={state.running ? speedMs : DEFAULT_RUN_SPEED_MS}
                       reducedMotion={reducedMotion} narrow={narrow} />
        </div>
      </ScrollRegion>

      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(4, minmax(0, 1fr))"), gap: 12, margin: "12px 0" }}>
        <KPI value={fmtCount(state.blocks)} label={`Blocks run, ${fmtCount(state.keyed)} of them with key`} />
        <KPI value={last ? (last.rate.rate > 0 ? fmtBits(last.rate.rate) : "no key") : "no block yet"}
             label="Key rate of the latest block, simulated (bits per symbol)" />
        <KPI value={fmtShort(state.storeBits)} label="Bits the key store counts (a count: no key is made)" />
        <KPI value={fmtShort(state.keys)} label={`Keys of ${KEY_BITS} bits that count would fill`} />
      </div>

      <ReceiverReadout last={last} link={link} narrow={narrow} />

      <PhaseReadout last={last} link={link} narrow={narrow} />

      <div style={{ ...note, marginBottom: 6 }}>
        <b>The link and the receiver.</b> They start at those behind{" "}
        <a href="https://arxiv.org/abs/1006.0726" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Qi et al.
        (2010)</a>, Fig. 4: Table 2's receiver, whose efficiency is the demultiplexer's transmittance times Bob's,
        0.71 × 0.6. The curves further down use the same ones. A change of any input starts the run over at block 1.
      </div>
      <div style={grid}>{linkInputs}</div>
      <div style={{ ...note, marginBottom: 6 }}>
        <b>The block.</b> They start at the choice of{" "}
        <a href={LEVERRIER} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Leverrier, Grosshans and
        Grangier (2010)</a> for their figures: half of the block disclosed and every failure probability 1e-10.
      </div>
      <div style={grid}>
        <label style={fieldStyle}>
          {BLOCK_LABEL}
          <input aria-label={BLOCK_LABEL} type="number" min={BLOCK_SYMBOLS_MIN} max={BLOCK_SYMBOLS_MAX} step={1}
                 value={settings.blockSymbols} onChange={takeBlock} />
        </label>
        <label style={fieldStyle}>
          {FRACTION_LABEL}
          <input aria-label={FRACTION_LABEL} type="number" min={DISCLOSED_FRACTION_MIN} max={DISCLOSED_FRACTION_MAX} step={0.01}
                 value={settings.disclosedFraction} onChange={takeFraction} />
        </label>
        {EPSILON_FIELDS.map((f) => (
          <label key={f.key} style={fieldStyle}>
            {f.label}
            <select aria-label={f.label} value={String(settings[f.key])} style={{ maxWidth: "100%", minWidth: 0 }}
                    onChange={(e) => onSettings({ ...settings, [f.key]: Number(e.target.value) })}>
              {EPSILONS.map((x) => <option key={x} value={String(Number(x))}>{x}</option>)}
            </select>
          </label>
        ))}
        <label style={{ ...fieldStyle, flexDirection: "row", alignItems: "center", gap: 6 }}>
          <input type="checkbox" aria-label={RAMAN_LABEL} checked={withClassical}
                 onChange={(e) => onWithClassical(e.target.checked)} />
          {RAMAN_LABEL}
        </label>
      </div>
      <ReceiverControls link={link} settings={settings} onSettings={onSettings} />
      <PhaseControls link={link} settings={settings} onSettings={onSettings} />
      <div style={{ ...note, marginBottom: 12 }}>
        A block of {fmtCount(split.symbols)} symbols discloses {fmtCount(split.disclosed)} and keeps {fmtCount(split.kept)},
        which with {link.detection} detection is {fmtCount(split.disclosedPairs)} pairs for the estimation.{" "}
        {drawPathText(settings, link)} Seed {seed}
        {pinned ? ", pinned by ?seed= in the address: the same blocks on every visit."
          : `, drawn for this visit: add ?seed=${seed} to the address to run the same blocks again.`}
        {run.engine ? ` Blocks are computed in ${run.engine}.` : ""}
      </div>

      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(2, minmax(0, 1fr))"), gap: 16 }}>
        <div style={figure}>
          <h4 style={figureTitle}>Phase space: sent and measured, the latest block (simulated)</h4>
          <Plot
            config={PLOT_CONFIG}
            data={phaseData}
            layout={{
              ...base, margin: { l: 50, r: 16, t: 10, b: 44 },
              xaxis: { ...axis, title: { text: "x (square root of SNU)" }, range: [-reach, reach] },
              yaxis: { ...axis, title: { text: "p" }, range: [-reach, reach], scaleanchor: "x" as const, scaleratio: 1 },
            }}
            style={{ width: "100%" }}
            useResizeHandler
          />
          <div style={note}>
            {last
              ? <>Blue: the leading {last.sample.xA.length} symbols of block {last.index + 1} as Alice sent them. Orange: what
                Bob measured of them, each value Alice's times t = {model.slope.toPrecision(3)} plus noise of
                variance {fmtSnu(model.noiseVar)} SNU{link.detection === "homodyne"
                  ? "; he measures one quadrature of each symbol, chosen at random, so each value is drawn on the axis he measured"
                  : "; he measures both quadratures of each symbol, each on half of the light"}. </>
              : <>No block yet: the circles are the model's. </>}
            {receiver.on
              ? <>Dashed circle: one standard deviation of Alice's modulation; dotted: the shot noise; red square: Bob's
                linear range, ±{limit}, against which the receiver model's offset of {receiver.offset} pushes his values, and
                at which they are cut ({`after Qin et al. (2018), Eq. (9)`}).</>
              : <>Dashed circles: one standard deviation of Alice's modulation and of Bob's values; dotted: the shot noise.
                {last ? " The solid circle is the noise about where one symbol, the diamond, lands, the cross." : ""}</>}
          </div>
        </div>

        <div style={figure}>
          <h4 style={figureTitle}>The estimates, block by block (simulated)</h4>
          <Plot
            config={PLOT_CONFIG}
            data={convergenceData}
            layout={{
              ...base, margin: { l: 64, r: 16, t: 10, b: 44 },
              xaxis: { ...axis, title: { text: "Block" }, dtick: ns.length > 12 ? undefined : 1, anchor: "y2" as const },
              yaxis: { ...axis, title: { text: narrow ? "T" : "Transmittance T" }, domain: [0.56, 1], exponentformat: "e" as const },
              yaxis2: { ...axis, title: { text: narrow ? "ξ (SNU)" : "Excess noise ξ (SNU)" }, domain: [0, 0.44],
                        exponentformat: "e" as const },
            }}
            style={{ width: "100%" }}
            useResizeHandler
          />
          <div style={note}>
            Points: each block's estimate of the transmittance (top) and of the excess noise at the channel input (bottom),
            with the bounds its {fmtShort(split.disclosed)} disclosed symbols give at ε_PE = {settings.epsPe}. Orange line: the
            same from the disclosed symbols of all blocks so far taken together, and dotted its bounds, which narrow as the
            square root of their number; the key of a block is computed from that block alone. Green, dashed: the values the
            model is run with, T = {fmtT(link.transmittance)} and ξ = {fmtSnu(trueXi)} SNU
            {receiver.on ? `, the ${fmtSnu(receiver.addedNoise)} SNU the receiver model adds included: the estimates fall below it` : ""}.
            The latest {rows.length} of{" "}{state.blocks} blocks are drawn.
          </div>
        </div>

        <div style={figure}>
          <h4 style={figureTitle}>The state that reaches Bob: its Wigner function (the model's, not a measurement)</h4>
          {webgl === true && (
            <Plot
              config={PLOT_CONFIG}
              data={[
                {
                  type: "surface" as const, x: wigner.axis, y: wigner.axis, z: wigner.average, name: "Averaged over Alice's modulation",
                  showscale: false, opacity: 0.8, colorscale: [[0, colors.borderLt], [1, colors.accent]] as [number, string][],
                  hovertemplate: "x %{x:.2f}, p %{y:.2f}: W %{z:.4f}<extra>averaged</extra>",
                },
                {
                  // Drawn where it rises above a fiftieth of its peak, so that its foot does not cover the average.
                  type: "surface" as const, x: wigner.axis, y: wigner.axis, z: peakOnly, name: "One symbol",
                  showscale: false, opacity: 0.95, colorscale: [[0, colors.qkd], [1, colors.warn]] as [number, string][],
                  hovertemplate: "x %{x:.2f}, p %{y:.2f}: W %{z:.4f}<extra>one symbol</extra>",
                },
              ]}
              layout={{
                ...base, margin: { l: 0, r: 0, t: 0, b: 0 }, uirevision: "wigner",
                scene: {
                  xaxis: { title: { text: "x" }, gridcolor: colors.borderLt, color: colors.textSec },
                  yaxis: { title: { text: "p" }, gridcolor: colors.borderLt, color: colors.textSec },
                  zaxis: { title: { text: "W(x, p)" }, gridcolor: colors.borderLt, color: colors.textSec },
                  camera: { eye: { x: 1.5, y: -1.5, z: 0.9 } },
                },
              }}
              style={{ width: "100%" }}
              useResizeHandler
            />
          )}
          {webgl === false && (
            <Plot
              config={PLOT_CONFIG}
              data={[
                {
                  type: "contour" as const, x: wigner.axis, y: wigner.axis, z: wigner.symbol, name: "One symbol",
                  showscale: false, colorscale: [[0, colors.panelBg], [1, colors.warn]] as [number, string][],
                  hovertemplate: "x %{x:.2f}, p %{y:.2f}: W %{z:.4f}<extra>one symbol</extra>",
                },
                line(ring(Math.sqrt(wigner.averageVar)), "One standard deviation of the average over Alice's modulation", colors.accent, "dash"),
              ]}
              layout={{
                ...base, margin: { l: 50, r: 16, t: 10, b: 44 },
                xaxis: { ...axis, title: { text: "x (square root of SNU)" } },
                yaxis: { ...axis, title: { text: "p" }, scaleanchor: "x" as const, scaleratio: 1 },
              }}
              style={{ width: "100%" }}
              useResizeHandler
            />
          )}
          <div style={note}>
            {webgl === false && <>This browser gives the page no WebGL, so the surface is drawn as a map. </>}
            {webgl === true && <>Drag to turn it. </>}
            An illustration computed from the model's Gaussian parameters, not a measurement and not a reconstruction
            from the symbols: at the fibre's output, before Bob's receiver, one symbol is a Gaussian of
            variance 1 + Tξ = {fmtSnu(wigner.symbolVar)} SNU about ({wigner.centre[0].toFixed(2)}, {wigner.centre[1].toFixed(2)}),
            where the symbol {last ? `that leads block ${last.index + 1}` : "one standard deviation out on x"} lands, and the
            average over Alice's modulation a Gaussian of variance T·V_A + 1 + Tξ = {fmtSnu(wigner.averageVar)} SNU about the
            origin. The vacuum's variance is 1.{receiver.on
              ? " With the receiver model on it is drawn for the link as set, without the noise the model adds or its offset." : ""}
          </div>
        </div>

        <div style={figure}>
          <h4 style={figureTitle}>Key rate against fibre length: finite size and asymptotic (model)</h4>
          <Plot
            config={PLOT_CONFIG}
            data={rateData}
            layout={{
              ...base, margin: { l: 64, r: 16, t: 10, b: 44 },
              xaxis: { ...axis, title: { text: "Fibre length (km)" }, range: [0, CURVE_MAX_KM] },
              yaxis: { ...axis, title: { text: narrow ? "Bits per symbol" : "Secret-key rate (bits per symbol)" },
                       type: "log" as const, range: [-6, 1], exponentformat: "e" as const },
            }}
            style={{ width: "100%" }}
            useResizeHandler
          />
          <div style={note}>
            Blue: the asymptotic rate. Orange: the finite-size rate of a block of {fmtShort(split.symbols)} symbols whose
            estimators take their expected values{withClassical && channels > 0 ? ", with the classical channels' Raman noise"
              : ", without Raman noise"}: it {curves.finiteReachKm === null ? "gives no key at any length"
              : `gives key up to ${curves.finiteReachKm} km on this 1 km grid`}. Dashed: the kept share of the asymptotic
            rate, which the finite-size rate tends to as the block grows. At {lengthKm} km
            {expected.rate > 0 ? ` the finite-size rate is ${fmtBits(expected.rate)} bits per symbol, the open circle` : " it gives no key"}
            {onCurve ? "" : ", beyond the figure's 120 km"}; a drawn block falls about it, as the diamond does.
          </div>
        </div>
      </div>

      <div style={{ ...note, margin: "12px 0 4px" }}>
        <b>The latest blocks.</b>{" "}
        {last && last.rate.chiWorst !== null
          ? <>In block {last.index + 1} the largest Holevo bound in the confidence region, {fmtBits(last.rate.chiWorst)} bits
            per symbol, is at {worstEnd} of the interval of t; at its lower end, where Leverrier et al. evaluate it, it
            is {fmtBits(last.rate.chiCorner)}.</>
          : <>Each row is one block: what its disclosed symbols gave, and the key computed from them.</>}
      </div>
      <ScrollRegion aria-label="The run's latest blocks">
        <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                        minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined }}>
          <thead>
            <tr>{["Block", "T, estimate (bounds)", "ξ in SNU, estimate (bounds)", "β·I(A:B)", "Holevo bound, worst case",
                  "Finite-size term", "Key rate (bits per symbol)", "Bits"].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
          </thead>
          <tbody>
            {shownRows.length === 0 ? (
              <tr><td style={cell} colSpan={8}>No block yet: press Run or Step.</td></tr>
            ) : shownRows.map((r) => (
              <tr key={r.n}>
                <td style={cell}>{r.n}</td>
                <td style={cell}>{fmtT(r.transmittance)} ({fmtT(r.transmittanceMin)} to {fmtT(r.transmittanceMax)})</td>
                <td style={cell}>{fmtSnu(r.xi)} ({fmtSnu(r.xiMin)} to {fmtSnu(r.xiMax)})</td>
                <td style={cell}>{fmtBits(r.betaIAb)}</td>
                <td style={cell}>{r.chiWorst === null ? "not computed" : fmtBits(r.chiWorst)}</td>
                <td style={cell}>{fmtBits(r.delta)}</td>
                <td style={{ ...cell, color: r.rate > 0 ? colors.success : colors.danger }}>
                  {r.rate > 0 ? fmtBits(r.rate) : r.reason === "slope" ? "no key: T not bounded above zero"
                    : r.reason === "check" ? "no key: discarded by the check" : "no key: worst case not positive"}
                </td>
                <td style={cell}>{fmtCount(r.finalBits)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>

      <div style={{ ...note, marginTop: 12 }}>
        <div><b>A block.</b> Alice draws both quadratures of each symbol from a Gaussian of variance V_A. What Bob
          measures of a quadrature is y = t·x + z: t² is ηT with homodyne detection, where he measures one quadrature
          chosen at random and Alice keeps hers of that one, and ηT/2 with heterodyne detection, where he measures both,
          and z has variance 1 + v_el + t²ξ, the 1 being the shot noise. Nothing else happens to a symbol here: no
          pilot, no phase recovery, no digitiser.</div>
        <div><b>Parameter estimation.</b> From the disclosed pairs, t̂ = Σxy/Σx² and σ̂² = Σ(y − t̂x)²/m, the estimators
          of <a href={LEVERRIER} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Leverrier et al.</a> (Eq. (20))
          and of <a href={JOUGUET} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Jouguet et al. (2012)</a>
          {" "}(Eqs. (22) and (23)), and their bounds t̂ ∓ z·√(σ̂²/(m·V_A)) and σ̂²·(1 ± z·√(2/m)), each holding except with
          probability ε_PE/2 for many pairs. With the receiver's efficiency, its electronic noise and the shot noise
          taken as calibrated, T = t²/η (twice that with heterodyne detection) and ξ = (σ² − 1 − v_el)/t².</div>
        <div><b>The rate.</b> (n/N)·[β·I(A:B) − S − Δ(n)] bits per symbol sent (their Eq. (10) and Eq. (33)): n of the N
          symbols are kept, I(A:B) is taken at the estimates, S is the largest Holevo bound in the confidence region, and
          Δ(n) = 7·√(log₂(2/ε̄)/n) + (2/n)·log₂(1/ε_PA) (Leverrier et al., Eq. (4), with a raw key encoded on bits).
          With heterodyne detection a kept symbol gives two raw-key values and the term is 2·Δ(2n) per symbol, which is
          this page's reading of how the source counts them. A block whose rate is not positive gives no key, and stops
          before reconciliation. Under collective attacks and a Gaussian channel, as the sources assume; not a
          composable proof, and not one against general attacks.</div>
        <div><b>Where the page departs from its source.</b> Leverrier et al. evaluate the Holevo bound at the lowest t
          of the confidence region, on the ground that it falls as t rises (their Eqs. (18) and (19)). For Gaussian
          modulation it does so only at high transmittance: below, it rises with t, as it must from a fibre that passes
          nothing, where an eavesdropper learns nothing of Bob's shot noise. So this page takes the largest value across
          the whole interval of t, at {WORST_CASE_STEPS + 1} points, which is never below the source's, and adds the
          interval's upper end to its bounds: three bounds, which hold together except with probability 3·ε_PE/2 at
          most.</div>
        <div><b>What is not run.</b> Reconciliation: β is an input (the table under the run gives, for one simulated
          code, the frames that fail at a few values of it), and the 7 of Δ(n) is for one bit per raw-key value,
          so where β·I(A:B) is above that, on short fibres at this V_A, the 7 does not apply as it stands: the
          dimension is larger, and the correction with it. Privacy amplification: the page counts ⌊rate × N⌋ bits per
          block and makes none. The key store is that count and how many keys of {KEY_BITS} bits it would fill: no key
          is made, held or delivered. What a key manager and a tunnel do with keys is simulated
          on <Link to="/e2e">/e2e</Link>.</div>
        <div style={{ color: colors.textMute }}>
          Sources: Leverrier, Grosshans and Grangier, Phys. Rev. A 81, 062343 (2010), arXiv:1005.0339; Jouguet,
          Kunz-Jacques, Diamanti and Leverrier, Phys. Rev. A 86, 032309 (2012), arXiv:1206.6357 (equation numbers as in
          the arXiv versions); the rate's two halves as below. Derivation and checks: docs/keyrate.md, section 10.6. The
          receiver model: Qin, Kumar, Makarov and Alléaume, Phys. Rev. A 98, 012312 (2018), arXiv:1805.01620, and Qin,
          Kumar and Alléaume, Phys. Rev. A 94, 012325 (2016), arXiv:1511.01007; docs/keyrate.md, section 10.9.
        </div>
      </div>
    </Panel>
  );
}
