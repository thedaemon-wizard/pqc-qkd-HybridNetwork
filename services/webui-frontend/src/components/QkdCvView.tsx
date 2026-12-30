import { useEffect, useMemo, useRef, useState, type ChangeEvent, type MutableRefObject } from "react";
import { Link } from "react-router";
import Plot from "react-plotly.js";
import Button from "./Button";
import Gg02RoundSvg, { placePulses } from "./Gg02RoundSvg";
import KPI from "./KPI";
import { reachText } from "../lib/sim/protocolRates";
import ManyUsersPanel from "./ManyUsersPanel";
import Panel from "./Panel";
import { PART_EDGES } from "./RunStatusStrip";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { narrowColumns, useNarrowLayout, usePrefersReducedMotion, FIGURE_MIN_PX } from "../lib/layout";
import { PLOT_CONFIG } from "../lib/plotConfig";
import { CURVE_MAX_KM, fibreTransmittance, gg02Terms, plobBound, type CvParams, type Detection } from "../lib/sim/cvqkdWdm";
import {
  GG02_BLOCK_PARTS_FROM, GG02_DETECTION_NAMES, GG02_PARTS, gg02PartAt, playGg02Round, quadratureText,
  type Gg02Round,
} from "../lib/sim/gg02Round";
import { CV_OPTICS, GG02_OPTICS_SOURCE, pulsesAt } from "../lib/sim/gg02Optics";
import { curveMarks, CV_CURVE_SYMBOLS, CV_CURVE_COLOURS, CV_CURVE_NAMES, CV_VIEW_DEFAULTS, DEFAULT_ROUND_SPEED_MS, DETECTIONS, ROUND_PLAY_SHARE, ROUND_SPEEDS,
  cvCurve, cvLengths, cvReach, cvReceiver, type ViewExports,
} from "../lib/sim/qkdFamilies";
import { seededDraw } from "../lib/sim/qkdRounds";

/**
 * The continuous-variable view of /qkd-protocols: one idealised round of GG02 at a
 * time, its asymptotic key rate against fibre length for a homodyne and a heterodyne
 * receiver, and what the analysis behind that rate covers.
 *
 * The rate is /cv-qkd's, with no classical channel in the fibre: the functions of
 * lib/sim/cvqkdWdm.ts, called through lib/sim/qkdFamilies.ts, and its conventions
 * (shot-noise units, the excess noise referred to the channel input, reverse
 * reconciliation, collective attacks, a trusted receiver). Nothing is derived here.
 * The page's banner, above this view, says what it is before anything runs.
 */

/** Rounds kept in the table. No total is kept: this is not a key generator. */
const CV_ROUNDS_SHOWN = 10;
const NARROW_ROUNDS_TABLE_MIN_PX = 560;
const NARROW_ANALYSES_TABLE_MIN_PX = 720;

/** A number input: its key, label, limits and step, as /cv-qkd has them. A value outside the limits, or none, is not taken. */
interface Field {
  key: "vA" | "eta" | "vEl" | "xi0" | "beta" | "alphaDbPerKm";
  label: string;
  min: number;
  max: number;
  step: number;
}

export const CV_FIELDS: Field[] = [
  { key: "vA", label: "Modulation variance V_A (SNU)", min: 0.1, max: 100, step: 0.1 },
  { key: "eta", label: "Receiver efficiency, trusted", min: 0.01, max: 1, step: 0.001 },
  { key: "vEl", label: "Electronic noise, trusted (SNU)", min: 0, max: 1, step: 0.001 },
  { key: "xi0", label: "The system's own excess noise, at the input (SNU)", min: 0, max: 1, step: 0.001 },
  { key: "beta", label: "Reconciliation efficiency", min: 0.5, max: 1, step: 0.001 },
  { key: "alphaDbPerKm", label: "Fibre loss (dB/km)", min: 0.1, max: 1, step: 0.001 },
];

const ARXIV = "https://arxiv.org/abs/";

/**
 * What each analysis of GG02 covers, each line read at its source on 2026-12-13:
 * the abstracts of the 2002, 2003, 2004, 2015 and 2019 papers, and Fossier et al.'s
 * introduction and section II. The reach in the first line is this model's, which
 * qkdFamilies.test.ts holds to cvqkdWdm.ts.
 */
const ANALYSES: { what: string; covers: string; ref: string; url: string }[] = [
  {
    what: "GG02 as drawn here: Gaussian-modulated coherent states, a homodyne or a heterodyne receiver",
    covers: "Reverse reconciliation, collective attacks, the asymptotic limit, and a receiver whose efficiency and "
      + "electronic noise are trusted, so that only the channel's loss and excess noise count as the eavesdropper's. "
      + "At high loss this model's rate follows the channel's transmittance while there is no excess noise and "
      + "reconciliation is perfect; at the published parameters, with 0.01 SNU of excess noise and an efficiency of "
      + "0.9, the key ends at 50.67 km (homodyne) and 43.21 km (heterodyne) of 0.21 dB/km fibre",
    ref: "Fossier et al., J. Phys. B 42, 114014 (2009), section II", url: `${ARXIV}0812.4314`,
  },
  {
    what: "GG02 as proposed in 2002",
    covers: "Individual attacks, with direct reconciliation, at a line transmission above 50 %",
    ref: "Grosshans and Grangier, PRL 88, 057902 (2002)", url: `${ARXIV}quant-ph/0109084`,
  },
  {
    what: "Reverse reconciliation",
    covers: "Bob's data are the reference instead of Alice's, which lifts the 50 % limit: in principle any line "
      + "transmission, shown at the time against Gaussian individual attacks",
    ref: "Grosshans et al., Nature 421, 238 (2003)", url: `${ARXIV}quant-ph/0312016`,
  },
  {
    what: "No switching: both quadratures measured",
    covers: "Bob measures both quadratures of every pulse, so he makes no random choice between them; drawn here as "
      + "the heterodyne curve",
    ref: "Weedbrook et al., PRL 93, 170504 (2004)", url: `${ARXIV}quant-ph/0405105`,
  },
  {
    what: "Not modelled here: discrete modulation",
    covers: "The modulation takes one of a few values instead of a Gaussian spread of them, which needs a security "
      + "analysis of its own. The one cited is numerical, against collective attacks in the asymptotic limit, for a "
      + "modulation with four values",
    ref: "Lin, Upadhyaya and Lütkenhaus, Phys. Rev. X 9, 041064 (2019)", url: `${ARXIV}1905.10896`,
  },
  {
    what: "Not modelled here: CV-MDI",
    covers: "Two senders send coherent states to a relay that need not be trusted, which makes a continuous-variable "
      + "Bell detection and broadcasts the outcome",
    ref: "Pirandola et al., Nat. Photon. 9, 397 (2015)", url: `${ARXIV}1312.4104`,
  },
];

const drawOf = (seed: number | null): (() => number) => (seed === null ? Math.random : seededDraw(seed));

export default function QkdCvView({ params, setParams, seed, exports }: {
  params: CvParams;
  setParams: (next: CvParams) => void;
  /** `?seed=`, so a reader can replay the same rounds; null draws afresh. */
  seed: number | null;
  /** Where this view leaves its log, JSON and CSV for the page's export toolbar. */
  exports: MutableRefObject<ViewExports | null>;
}) {
  const narrow = useNarrowLayout();
  const reduced = usePrefersReducedMotion();
  const [detection, setDetection] = useState<Detection>("homodyne");
  const [speedMs, setSpeedMs] = useState<number>(DEFAULT_ROUND_SPEED_MS);
  const [running, setRunning] = useState(false);
  const [round, setRound] = useState<Gg02Round | null>(null);
  const [rounds, setRounds] = useState<{ n: number; r: Gg02Round }[]>([]);
  const [partIndex, setPartIndex] = useState<number | null>(null);

  const draw = useRef(drawOf(seed));
  const counter = useRef(0);
  const pulses = useRef<SVGGElement>(null);
  const frame = useRef(0);
  const nextRound = useRef(0);

  const hidePulse = () => placePulses(pulses.current, []);
  const stopPlay = () => {
    cancelAnimationFrame(frame.current);
    window.clearTimeout(nextRound.current);
    hidePulse();
    setPartIndex(null);
  };
  const sendRound = () => {
    const r = playGg02Round(detection, params.vA, draw.current);
    counter.current += 1;
    const n = counter.current;
    setRound(r);
    setRounds((old) => [{ n, r }, ...old].slice(0, CV_ROUNDS_SHOWN));
  };

  // Each new round plays once. With reduced motion asked for no frame loop runs,
  // and the outcome shows at once.
  useEffect(() => {
    if (!round) return undefined;
    cancelAnimationFrame(frame.current);
    window.clearTimeout(nextRound.current);
    const finish = () => {
      hidePulse();
      setPartIndex(null);
      if (running) nextRound.current = window.setTimeout(sendRound, reduced ? speedMs : speedMs * (1 - ROUND_PLAY_SHARE));
    };
    if (reduced) { finish(); return () => window.clearTimeout(nextRound.current); }
    const playMs = speedMs * ROUND_PLAY_SHARE;
    const started = performance.now();
    const step = (t: number) => {
      const p = Math.min(1, (t - started) / playMs);
      if (p >= 1) { finish(); return; }
      setPartIndex(gg02PartAt(round.detection, p));
      placePulses(pulses.current, pulsesAt(round, p));
      frame.current = requestAnimationFrame(step);
    };
    frame.current = requestAnimationFrame(step);
    return () => { cancelAnimationFrame(frame.current); window.clearTimeout(nextRound.current); };
    // A new round object restarts the play; the rest is read when it starts.
  }, [round, reduced]); // eslint-disable-line react-hooks/exhaustive-deps

  function run() { setRunning(true); sendRound(); }
  function pause() { setRunning(false); stopPlay(); }
  function step() { setRunning(false); sendRound(); }
  function reset() {
    setRunning(false);
    stopPlay();
    setRound(null);
    setRounds([]);
    counter.current = 0;
    draw.current = drawOf(seed);
  }
  function pickDetection(d: Detection) {
    reset();
    setDetection(d);
  }

  const take = (f: Field) => (e: ChangeEvent<HTMLInputElement>) => {
    const raw = e.target.value;
    const v = Number(raw);
    if (raw === "" || !Number.isFinite(v) || v < f.min || v > f.max) return;
    setParams({ ...params, [f.key]: v });
  };

  const lengths = useMemo(() => cvLengths(), []);
  const curves = useMemo(() => Object.fromEntries(DETECTIONS.map((d) => [d, cvCurve(d, lengths, params)])) as Record<Detection, number[]>,
    [lengths, params]);
  const reach = useMemo(() => cvReach(params), [params]);
  const shownReach = Object.fromEntries(Object.entries(reach).map(([d, km]) => [d, reachText(km)]));
  // The idealised round's own numbers, from the rate formula at T = 1 with no excess noise and a perfect receiver.
  const ideal = useMemo(() => gg02Terms(params.vA, 1, 0, 1, 0, params.beta, detection), [params.vA, params.beta, detection]);

  function csvRows() {
    return lengths.map((l, i) => ({
      length_km: l,
      plob_bound_bits_per_use: l === 0 ? "" : plobBound(fibreTransmittance(params.alphaDbPerKm, l)),
      ...Object.fromEntries(DETECTIONS.map((d) => [`gg02_${d}_rate_bits_per_symbol`, curves[d][i]])),
      ...cvReceiver(params),
    }));
  }
  function runLog(): string {
    const head = [
      "# QKD Protocols, continuous-variable view: idealised GG02 rounds and asymptotic key rates (model; nothing here is measured)",
      `# generated: ${new Date().toISOString()}`,
      `# detection of the rounds: ${detection}`,
      `# seed:      ${seed === null ? "unpinned" : seed}`,
      `# rates at:  ${JSON.stringify(cvReceiver(params))}, no classical channel in the fibre`,
      `# longest fibre with key in this model, km: ${JSON.stringify(shownReach)}`,
      "",
    ];
    const body = [...rounds].reverse().map(({ n, r }) =>
      `round ${n}: Alice x ${quadratureText(r.alice.x)} p ${quadratureText(r.alice.p)}; Bob `
      + `${r.bob.x === null ? "" : `x ${quadratureText(r.bob.x)}`}${r.bob.x !== null && r.bob.p !== null ? " " : ""}`
      + `${r.bob.p === null ? "" : `p ${quadratureText(r.bob.p)}`}; kept ${r.kept.join(" and ")} (${r.why})`);
    return [...head, ...body, ""].join("\n");
  }
  // The toolbar is the page's, above the views; it asks for these when a button is pressed.
  useEffect(() => {
    exports.current = {
      log: runLog,
      json: () => ({ model: "idealised rounds and an asymptotic rate formula, computed in the browser: nothing is measured", view: "cv", params: cvReceiver(params), reach_km: shownReach, detection, seed, rounds: rounds.map(({ n, r }) => ({ n, ...r })) }),
      csv: csvRows,
    };
  });
  useEffect(() => () => { exports.current = null; }, [exports]);

  const parts = GG02_PARTS[detection];
  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const link = { color: colors.accent };
  const bobRead = (r: Gg02Round) => (r.chosen
    ? `${r.chosen} = ${quadratureText(r.bob[r.chosen]!)}`
    : `x = ${quadratureText(r.bob.x!)}, p = ${quadratureText(r.bob.p!)}`);

  return (
    <>
      <Panel title="One GG02 round at a time" style={{ marginBottom: 12 }}>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
          <label style={{ fontSize: 12, color: colors.textSec, minWidth: 0 }}>Detection{" "}
            <select aria-label="Detection" value={detection} style={{ maxWidth: "100%", minWidth: 0 }}
                    onChange={(e) => pickDetection(e.target.value as Detection)}>
              {DETECTIONS.map((d) => <option key={d} value={d}>{GG02_DETECTION_NAMES[d]}</option>)}
            </select>
          </label>
          <Button onClick={run} disabled={running}>▶ Run</Button>
          <Button variant="secondary" onClick={pause} disabled={!running}>⏸ Pause</Button>
          <Button variant="secondary" onClick={step} disabled={running}>⏭ Step</Button>
          <Button variant="ghost" onClick={reset}>⏹ Reset</Button>
          <label style={{ fontSize: 12, color: colors.textSec }}>Speed{" "}
            <select aria-label="Round speed" value={speedMs} onChange={(e) => setSpeedMs(Number(e.target.value))}>
              {ROUND_SPEEDS.map((s) => <option key={s.id} value={s.ms}>{s.label}</option>)}
            </select>
          </label>
        </div>
        <ScrollRegion aria-label="The round, drawn">
          <div style={{ maxWidth: 900, minWidth: FIGURE_MIN_PX, margin: "0 auto" }}>
            <Gg02RoundSvg detection={detection} round={round} partIndex={partIndex} pulsesRef={pulses} compact={narrow} />
          </div>
        </ScrollRegion>
        <p style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "6px 0 0" }}>
          The optics are those of {GG02_OPTICS_SOURCE}({CV_OPTICS[detection].fig}), redrawn, light solid and electrical signals dashed; the figure writes q for x. Each wave has the strength,
          against the spread of Alice&apos;s values, and the phase of its light: Alice&apos;s pulse those of her x and p, the local oscillator&apos;s the phase{" "}
          {detection === "homodyne" ? "\u03b8, 0 to measure x and \u03c0/2 to measure p" : "0 at the upper detector, which measures x, and \u03c0/2 at the lower one, which measures p"}.
          A balanced detector takes the difference of its two diodes. The oscillator is drawn far too weak, the strongest waves are cut, and the waves are means: the shot noise is on
          Bob&apos;s result alone.
        </p>
        <ol style={{ listStyle: "none", margin: "8px 0 0 0", padding: 0, display: "grid", gap: 6,
                     gridTemplateColumns: "repeat(auto-fit, minmax(120px, 1fr))" }}>
          {parts.map((label, i) => {
            const lit = partIndex === i;
            const reached = round !== null && (partIndex === null || i <= partIndex);
            return (
              <li key={label} aria-current={lit ? "step" : undefined}
                  style={{ fontSize: 11, padding: "4px 6px", borderRadius: 4, minWidth: 0,
                           ...PART_EDGES(lit ? colors.accent : colors.border),
                           borderLeft: `4px solid ${reached ? colors.success : colors.border}`,
                           background: lit ? colors.active : "transparent",
                           color: reached ? colors.textPri : colors.textMute,
                           transition: "background 0.12s, border-color 0.12s" }}>
                {i + 1}. {label}
                {i >= GG02_BLOCK_PARTS_FROM && <div style={{ color: colors.textMute }}>over many rounds; not run here</div>}
              </li>
            );
          })}
        </ol>
        <div style={{ fontSize: 12, color: colors.textSec, marginTop: 8, lineHeight: 1.6 }}>
          <div><b>One round.</b> Alice draws x and p from a Gaussian of variance V_A, set below, and sends the coherent
            state centred there. In the square, the dot is that centre and the dashed circle is one shot-noise unit
            around it. Homodyne detection gives Bob one quadrature, chosen at random, with the state's own unit of
            shot noise on it, drawn as a line; heterodyne detection gives him both, each with one more unit, which is
            what measuring the second quadrature costs, drawn as a cross (Fossier et al. 2009, section II A). After a
            homodyne round Bob says which quadrature he measured and Alice sets her other value aside; after a
            heterodyne round nothing is set aside. The values are in units in which the shot noise has variance 1.</div>
          <div><b>Over many rounds, and not run here.</b> Parameter estimation: Alice and Bob reveal and compare a
            random part of their data and estimate the channel's transmittance and excess noise, which give the rate
            below; if that leaves no key, they stop. Reverse reconciliation: Bob's values are the reference, he sends
            correction data over the authenticated classical channel, and Alice corrects hers to his. Privacy
            amplification: both hash the corrected string down, to shorten what an eavesdropper could know. Between
            the last two a confirmation step compares hashes of the two strings; the list above leaves it out
            (Laudenbach et al. 2018, sections 3.1 and 3.2).</div>
          <div>With no loss and no excess noise, the rate formula below gives Alice and Bob I(A:B) = {ideal.iAb.toFixed(3)} bits
            per symbol at V_A = {params.vA} with {detection} detection, and the eavesdropper χ(B:E) = {ideal.chiBe.toFixed(3)}:
            what a channel without loss leaves her.</div>
        </div>
        <ScrollRegion aria-label="Latest GG02 rounds table" style={{ marginTop: 8 }}>
          <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                          minWidth: narrow ? NARROW_ROUNDS_TABLE_MIN_PX : undefined }}>
            <thead>
              <tr>{["Round", "Alice sends", "Bob reads", "Outcome"].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {rounds.length === 0 ? (
                <tr><td style={cell} colSpan={4}>Press Run or Step to send a round.</td></tr>
              ) : rounds.map(({ n, r }) => (
                <tr key={n}>
                  <td style={cell}>{n}</td>
                  <td style={cell}>x = {quadratureText(r.alice.x)}, p = {quadratureText(r.alice.p)}</td>
                  <td style={cell}>{bobRead(r)}</td>
                  <td style={{ ...cell, color: colors.success }}>kept {r.kept.join(" and ")}: {r.why}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      </Panel>

      <Panel title="GG02 key rate against fibre length (asymptotic model)" style={{ marginBottom: 12 }}>
        <div style={{ fontSize: 12, color: colors.textSec, marginBottom: 8, lineHeight: 1.5 }}>
          The parameters start where <Link to="/cv-qkd" style={link}>/cv-qkd</Link>'s do, at the receiver and fibre of
          Qi et al. (2010), Table 2, and here no classical channel shares the fibre.
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 8, marginBottom: 8 }}>
          {CV_FIELDS.map((f) => (
            <label key={f.key} style={{ fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
              {f.label}
              <input aria-label={f.label} type="number" min={f.min} max={f.max} step={f.step} value={params[f.key]} onChange={take(f)} />
            </label>
          ))}
        </div>
        <div style={{ marginBottom: 8 }}>
          <Button variant="ghost" size="sm" onClick={() => setParams({ ...CV_VIEW_DEFAULTS })}>
            Back to the published parameters
          </Button>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(2, minmax(0, 1fr))"), gap: 12, marginBottom: 8 }}>
          {DETECTIONS.map((d) => (
            <KPI key={d} value={reachText(reach[d])} label={`${CV_CURVE_NAMES[d]}: longest fibre with key, this model (km)`} />
          ))}
        </div>
        <Plot
          data={[
            ...DETECTIONS.map((d) => ({
              x: lengths, y: curves[d].map((r) => (r > 0 ? r : null)),
              type: "scatter" as const, mode: "lines+markers" as const, marker: curveMarks(CV_CURVE_SYMBOLS[d]), name: CV_CURVE_NAMES[d],
              line: { color: CV_CURVE_COLOURS[d], width: 2 },
              hovertemplate: "%{x} km: %{y:.3e} bits per symbol<extra>%{fullData.name}</extra>",
            })),
            {
              x: lengths.slice(1), y: lengths.slice(1).map((l) => plobBound(fibreTransmittance(params.alphaDbPerKm, l))),
              type: "scatter" as const, mode: "lines" as const, name: "Repeaterless bound, fibre only",
              line: { color: colors.textMute, width: 2, dash: "dash" as const },
              hovertemplate: "%{x} km: %{y:.3e} bits per channel use<extra>%{fullData.name}</extra>",
            },
          ]}
          layout={{
            autosize: true, height: narrow ? 320 : 400, margin: { l: 70, r: 20, t: 16, b: 50 },
            paper_bgcolor: "rgba(0,0,0,0)", plot_bgcolor: "rgba(0,0,0,0)", font: { color: colors.textSec, size: 12 },
            xaxis: { title: { text: "Fibre length (km)" }, gridcolor: colors.border, range: [0, CURVE_MAX_KM] },
            yaxis: { title: { text: "Secret-key rate (bits per symbol)" }, type: "log", gridcolor: colors.border, range: [-6, 1], exponentformat: "e" },
            legend: { orientation: "h", y: narrow ? -0.5 : -0.22 },
          }}
          config={PLOT_CONFIG}
          style={{ width: "100%" }}
          useResizeHandler
        />
        <div style={{ fontSize: 12, color: colors.textSec, marginTop: 8, lineHeight: 1.6 }}>
          <div><b>Read these together.</b> Both curves are the rate that <Link to="/cv-qkd?tab=d" style={link}>/cv-qkd</Link> draws
            without classical channels: asymptotic, under collective attacks, with reverse reconciliation at the
            efficiency set above, the receiver's efficiency and electronic noise trusted, and the channel's excess
            noise counted as the eavesdropper's. /cv-qkd then adds classical channels to the fibre, and the Raman
            noise they scatter, and on its first tab runs the link block by block, with a finite-size rate.</div>
          <div>Variances are in shot-noise units (SNU), the excess noise is referred to the channel input, and a rate
            is in bits per symbol. The modulation variance is an input and the same at every length; it is not chosen
            afresh at each length, as the intensities of the discrete-variable view are.</div>
          <div>The dashed bound (Pirandola et al., 2017) is per channel use over the fibre alone, without the
            receiver. A longer reach on this chart is a statement about these formulas at these parameters, not a
            ranking of receivers or of any product.</div>
          <div style={{ color: colors.textMute }}>
            Sources: Fossier et al., J. Phys. B 42, 114014 (2009), for the rate; Qi et al., New J. Phys. 12, 103042
            (2010), for the parameters; Laudenbach et al., Adv. Quantum Technol. 1, 1800011 (2018), for the steps of a
            round; Pirandola et al., Nat. Commun. 8, 15043 (2017), for the bound. Derivation and checks:
            docs/keyrate.md, section 10.
          </div>
        </div>
      </Panel>

      <ManyUsersPanel />

      <Panel title="What the analysis of GG02 covers, and what is not modelled here" style={{ marginBottom: 12 }}>
        <ScrollRegion aria-label="GG02 analyses table">
          <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                          minWidth: narrow ? NARROW_ANALYSES_TABLE_MIN_PX : undefined }}>
            <thead>
              <tr>{["Protocol or step", "What its analysis covers", "Source"].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {ANALYSES.map((a) => (
                <tr key={a.url}>
                  <td style={{ ...cell, color: colors.textPri }}>{a.what}</td>
                  <td style={cell}>{a.covers}</td>
                  <td style={cell}><a href={a.url} target="_blank" rel="noreferrer" style={link}>{a.ref}</a></td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
        <div style={{ fontSize: 11, color: colors.textMute, marginTop: 6 }}>
          Read at the sources on 2026-12-13, and not a ranking. Finite-size keys, phase noise and classical channels in
          the same fibre are not in this view either: /cv-qkd has the classical channels and, in its run, a finite-size
          rate, and its list and docs/keyrate.md, section 10.5, say what its curves leave out. Check the source before
          repeating a statement.
        </div>
      </Panel>
    </>
  );
}
