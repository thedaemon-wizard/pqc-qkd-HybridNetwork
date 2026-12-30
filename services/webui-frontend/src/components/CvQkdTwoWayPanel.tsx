import { Suspense, lazy, useMemo, useState, type ChangeEvent } from "react";
import CvQkdTwoWaySvg from "./CvQkdTwoWaySvg";
import ExportToolbar from "./ExportToolbar";
import TwoWayOpticsSvg, { TWO_WAY_OPTICS_SVG_ID } from "./TwoWayOpticsSvg";
import { useTwoWayReproduction } from "./useTwoWayReproduction";

// three.js is loaded only when the reader asks for the 3D sketch.
const TwoWay3dView = lazy(() => import("./TwoWay3dView"));
export const SHOW_3D_LABEL = "Show the layout in 3D (simple shapes)";
export const HIDE_3D_LABEL = "Hide the 3D sketch";
import KPI from "./KPI";
import Panel from "./Panel";
import RunLogTable from "./RunLogTable";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import type { FigureMotion } from "../lib/runMotion";
import { TAB_C_COLUMNS, tabCLogRows } from "../lib/sim/cvqkdRunLog";
import { stageAt, type TwoWayStage } from "../lib/sim/cvqkdTwoWayStages";
import { FIGURE_MIN_PX, narrowColumns, useNarrowLayout } from "../lib/layout";
import {
  TWO_WAY_DEFAULTS, TWO_WAY_LIMITS, TWO_WAY_REPORTED, twoWaySummary, type TwoWayParams,
} from "../lib/sim/cvqkdTwoWay";
import { fmtSnu, fmtT } from "../lib/sim/cvqkdRunView";

export const TWO_WAY_TITLE = "Two-way CV-QKD in continuous-mode form: Bob sends to Alice, Alice interferes and returns the other output to Bob (simulation)";
export const TWO_WAY_NOTE = "a simulation of the continuous-mode model: no light is sent and nothing here is measured";
export const ETA_SOURCE_LABEL = "Mode-matching coefficients (Table 1)";
export const ETA_LONG_LABEL = "ηm of the two paths over the fibre (AB, BA), when set";
export const ETA_LOCAL_LABEL = "ηm of the two paths within a station (AA, BB), when set";
export const REPRODUCTION_LABEL = "This model against its source";
/** What tab C's run is, and is not: the closed-form model stepped through, not a Monte Carlo of the scheme. */
export const NO_MONTE_CARLO_NOTE = "The run steps through the protocol and shows each stage's values from the closed-form model above; it draws no symbols, so every cycle shows the same numbers. A per-block Monte Carlo of the two-way scheme is not part of this tab yet: it is planned as separate, pre-registered work.";
const SUN_2026 = "https://doi.org/10.3390/sym18020382";

type NumKey = Exclude<keyof TwoWayParams, "etaSource">;
interface Field { key: NumKey; label: string; step: number; integer?: boolean }
const FIELDS: Field[] = [
  { key: "etaLong", label: ETA_LONG_LABEL, step: 0.001 },
  { key: "etaLocal", label: ETA_LOCAL_LABEL, step: 0.001 },
  { key: "VA", label: "Alice's modulation variance V_A (SNU)", step: 0.1 },
  { key: "VB", label: "Bob's modulation variance V_B (SNU)", step: 0.1 },
  { key: "TA", label: "Alice's beam-splitter transmittance T_A", step: 0.001 },
  { key: "eps", label: "The system's excess noise ε (SNU)", step: 0.001 },
  { key: "beta", label: "Reconciliation efficiency β_R", step: 0.001 },
  { key: "lengthKm", label: "Fibre length L (km)", step: 0.1 },
  { key: "alphaDbPerKm", label: "Fibre loss α (dB/km)", step: 0.001 },
  { key: "N", label: "Signals exchanged N", step: 1, integer: true },
  { key: "m", label: "Signals disclosed for parameter estimation m (the paper gives none; N/2 here)", step: 1, integer: true },
  { key: "epsPe", label: "Failure probability of parameter estimation ε_PE (the paper gives none)", step: 1e-12 },
  { key: "sigmaA", label: "Alice's envelope width σ_A (model time units; used when the coefficients come from the envelopes)", step: 0.01 },
  { key: "sigmaB", label: "Bob's envelope width σ_B (model time units; used when the coefficients come from the envelopes)", step: 0.01 },
  { key: "sigmaDsp", label: "Detectors' effective envelope width σ_DSP (used when the coefficients come from the envelopes)", step: 0.01 },
  { key: "muLo", label: "Mean photons per pulsed LO μ_LO (enters σ_SNU only, not the key rate)", step: 1 },
  { key: "dtS", label: "Sampling interval Δt_s (s; enters σ_SNU only)", step: 1e-12 },
  { key: "gDsp", label: "DSP gain g_DSP (enters σ_SNU only)", step: 0.01 },
];

const fieldStyle = { fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column" as const, gap: 2, minWidth: 0 };
const grid = { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 8, marginBottom: 8 };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };

const km = (v: number | null) => (v === null ? "no key in 0 to 200 km" : `${v.toFixed(2)} km`);
const snu = (v: number | null) => (v === null ? "no key at any ε" : `${v.toFixed(4)} SNU`);
const diff = (model: number | null, reported: number, unit: string) =>
  model === null ? "" : `${model - reported >= 0 ? "+" : ""}${(model - reported).toFixed(2)} ${unit} (${(((model - reported) / reported) * 100).toFixed(1)} %)`;

/**
 * Tab C: the improved two-way CV-QKD protocol in its continuous-mode form (Sun et al., Symmetry 18, 382, 2026). Both
 * parties prepare continuous-mode coherent states; Bob sends his to Alice, Alice interferes it with her own state
 * through a beam splitter T_A, measures one output with homodyne detection and sends the other back to Bob, who
 * measures it with heterodyne detection. The ideal scenario is perfect mode matching (ηm = 1) in the asymptotic
 * regime; the practical one has Table 1's four coefficients and the finite size of Eqs. (16)-(25), (29) and (39).
 * Under the parameters the page sets what the paper reports beside the same quantities computed here.
 *
 * The page's run bar drives a stage run here (lib/sim/stageRunner.ts): each tick at the run's speed lights the next
 * stage of the protocol in the figure, with its values (lib/sim/cvqkdTwoWayStages.ts), and the run log under the
 * figure lists the latest stages. The figure and the 3D sketch move only while the run runs, and once after a Step.
 */
export default function CvQkdTwoWayPanel({ params, onParams, stages, ticks, periodMs, motion, narrow }: {
  params: TwoWayParams;
  onParams: (p: TwoWayParams) => void;
  /** The protocol's stages and their values at these parameters and the page's classical channels. */
  stages: readonly TwoWayStage[];
  /** Stages lit since the stage run was last set or reset. */
  ticks: number;
  /** The run's speed (ms). */
  periodMs: number;
  /** Whether the figures may move: the page's one status (lib/runMotion.ts). */
  motion: FigureMotion;
  narrow: boolean;
}) {
  const [show3d, setShow3d] = useState(false);
  const summary = useMemo(() => twoWaySummary(params), [params]);
  const at = stageAt(ticks, stages.length);
  const litStage = at.index >= 0 ? stages[at.index] : null;
  // The searches run on a deferred copy of the parameters, so typing stays responsive (about 0.3 s each time).
  const reproduction = useTwoWayReproduction(params);
  const NONE = { idealMaxKm: null, practicalMaxKm: null, tolerableEpsAt30Km: null, tolerableEpsAt50Km: null };
  const repro = reproduction.result ?? NONE;
  const show = (v: number | null, format: (x: number | null) => string) => reproduction.computing ? "computing in a Web Worker…"
    : reproduction.error ? `not computed: ${reproduction.error}` : format(v);
  const take = (f: Field) => (e: ChangeEvent<HTMLInputElement>) => {
    const raw = e.target.value;
    const v = Number(raw);
    const lim = TWO_WAY_LIMITS[f.key];
    if (raw === "" || !Number.isFinite(v) || v < lim.min || v > lim.max || (f.integer && !Number.isInteger(v))) return;
    onParams({ ...params, [f.key]: v });
  };
  const e = summary.ideal, f = summary.fan;
  const atPaper = (Object.keys(TWO_WAY_DEFAULTS) as (keyof TwoWayParams)[])
    .filter((k) => k !== "lengthKm" && k !== "sigmaA" && k !== "sigmaB" && k !== "sigmaDsp" && k !== "muLo" && k !== "dtS" && k !== "gDsp")
    .every((k) => params[k] === TWO_WAY_DEFAULTS[k]);
  return (
    <Panel title={TWO_WAY_TITLE} style={{ marginBottom: 12 }}>
      <div style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.5, marginBottom: 8 }} data-two-way-note>
        <b>{TWO_WAY_NOTE}.</b> Both parties prepare continuous-mode coherent states; Bob sends his state (ξ_B) to Alice;
        Alice interferes it with her own state (ξ_A) through a beam splitter of transmittance T_A; Alice measures one
        output with homodyne detection and sends the other back to Bob, who measures it with heterodyne detection
        (T_B = 1/2). The quantum layer is two-way: states go Bob to Alice and back Alice to Bob. The residual
        continuous-mode mismatch is modelled by the four mode-matching coefficients ηm (Table 1, Eq. (15)), and σ_SNU
        (Eq. (8)) normalizes the receiver's shot noise. The page computes Eqs. (8), (15), (17), (22)-(23), (24)-(25),
        (26)-(27), (29) and (39), (41) and the Holevo bound Eqs. (42)-(49) of <a href={SUN_2026} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Sun
        et al., Symmetry 18, 382 (2026)</a>, on the ideal scenario (perfect mode matching, asymptotic) and on the practical one
        (the four coefficients and the finite size). Each covariance matrix is checked to be physical, its symplectic
        eigenvalues all at least 1, before its entropy is taken. Eq. (16) multiplies all three terms by n/N:
        K_finite = (n/N) [β_R I_AB − (S_BE)_εPE − Δ(n)]. The paper gives neither m nor ε_PE; m = N/2 and ε_PE = 1e-10
        are this page's choices. Under the parameters, the page sets the longest fibre with key and the most tolerable
        excess noise it computes beside what the paper reports. Nothing is measured, no light is sent, and no key is made.
      </div>

      <ScrollRegion aria-label="The optical layout after the paper's Fig. 1">
        <div style={{ minWidth: 640 }}>
          <TwoWayOpticsSvg params={params} transmittance={summary.T} stage={litStage} motion={motion} />
        </div>
      </ScrollRegion>
      <p style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "4px 0 8px" }}>
        The parts and the arrowheads are those of the paper&apos;s Fig. 1. The numbers and the words fibre, homodyne and heterodyne are this
        page&apos;s: V_A and V_B are the variances of the states that Alice and Bob prepare, in shot-noise units.
      </p>
      <ExportToolbar name="cv-qkd-optics" pngTargetSelector={`#${TWO_WAY_OPTICS_SVG_ID}`} />
      <ScrollRegion aria-label="The two-way CV-QKD protocol's figure">
        <div style={{ minWidth: narrow ? 360 : FIGURE_MIN_PX }}>
          <CvQkdTwoWaySvg summary={summary} params={params} stages={stages} ticks={ticks} periodMs={periodMs}
                         motion={motion} narrow={narrow} />
        </div>
      </ScrollRegion>
      <div style={{ fontSize: 12, color: colors.warn, lineHeight: 1.5, margin: "6px 0 0" }} data-two-way-no-monte-carlo>
        {NO_MONTE_CARLO_NOTE}
      </div>
      <RunLogTable tab="c" columns={TAB_C_COLUMNS} rows={tabCLogRows(ticks, stages)} narrow={narrow} minWidthNarrow={640}
                   empty="No stage yet: press Run or Step." />
      <div style={{ margin: "6px 0 10px" }}>
        <button type="button" onClick={() => setShow3d((v) => !v)} aria-pressed={show3d}
                style={{ background: "transparent", color: colors.accent, border: `1px solid ${colors.border}`, borderRadius: 4,
                         padding: "4px 10px", fontSize: 12, cursor: "pointer" }}>
          {show3d ? HIDE_3D_LABEL : SHOW_3D_LABEL}
        </button>
        {show3d && (
          <Suspense fallback={<div style={{ fontSize: 12, color: colors.textSec }}>Loading three.js…</div>}>
            <div style={{ marginTop: 6 }}>
              <TwoWay3dView motion={motion} periodMs={periodMs} stageId={litStage ? litStage.id : null} ticks={ticks} />
            </div>
            <div style={{ fontSize: 11, color: colors.textMute, marginTop: 4 }}>
              A sketch in simple shapes, drawn with three.js in WebGL: the same layout as the figure above, not a model of
              any device. Left, Alice: her beam splitter T_A (blue cube) and homodyne detector (grey). Right, Bob: his laser
              (orange, the long cylinder above), his T_B = 1/2 splitter (blue cube) and two detectors (grey). The orange pulse goes from Bob to Alice;
              the blue one returns from Alice to Bob on the same fibre, drawn with a spool. The pulses follow the stage
              run: the orange one crosses in the forward leg, the blue one in the return leg. The camera sways slowly and
              the pulses move only while the run runs, and for one stage after a Step; paused, stopped, or with reduced
              motion asked for, the sketch stands still.
            </div>
          </Suspense>
        )}
      </div>

      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(5, minmax(0, 1fr))"), gap: 12, margin: "12px 0" }}>
        <KPI value={fmtT(summary.T)} label="Channel transmittance T" />
        <KPI value={params.etaSource === "set" ? `${fmtT(summary.eta.ab)}; ${fmtT(summary.eta.aa)}` : fmtT(summary.eta.ab)}
             label={params.etaSource === "set" ? "Mode matching ηm: over the fibre; within a station (set)" : "Mode matching ηm_AB (from the envelopes)"} />
        <KPI value={fmtSnu(summary.sigmaSnu)} label="Receiver shot-noise normalization σ_SNU" />
        <KPI value={fmtT(summary.iab)} label="I_AB with the coefficients set (bits per symbol)" />
        <KPI value={fmtT(summary.iabIdeal)} label="I_AB with perfect mode matching, the ideal scenario" />
      </div>

      <div style={grid}>
        <label style={fieldStyle}>
          {ETA_SOURCE_LABEL}
          <select aria-label={ETA_SOURCE_LABEL} value={params.etaSource}
                  onChange={(ev) => onParams({ ...params, etaSource: ev.target.value === "envelopes" ? "envelopes" : "set" })}>
            <option value="set">Set as the paper sets them: one value over the fibre, one within a station</option>
            <option value="envelopes">From the Gaussian envelope widths below (Eq. (15))</option>
          </select>
        </label>
        {FIELDS.map((fld) => (
          <label key={fld.key} style={fieldStyle}>
            {fld.label}
            <input aria-label={fld.label} type="number" min={TWO_WAY_LIMITS[fld.key].min} max={TWO_WAY_LIMITS[fld.key].max}
                   step={fld.step} value={params[fld.key]} onChange={take(fld)} />
          </label>
        ))}
      </div>

      <p style={{ fontSize: 12, color: colors.textPri, lineHeight: 1.6, margin: "0 0 6px" }}>
        At these parameters the key rate is {summary.idealRate === null ? "not physical" : `${fmtT(summary.idealRate)} bits per symbol`} in
        the ideal scenario (perfect mode matching, asymptotic) and {summary.finiteRate === null ? "not physical"
          : `${fmtT(summary.finiteRate)} bits per symbol`} with the coefficients set and the finite size. A rate that is not positive gives no key.
      </p>
      <details>
        <summary style={{ fontSize: 12, color: colors.textSec, cursor: "pointer" }}>The bounds, covariance elements and entropies behind the two rates</summary>
      <ScrollRegion aria-label="The finite-size bounds and covariance elements">
        <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                        minWidth: narrow ? 420 : undefined }} data-two-way-values>
          <thead><tr>{["Quantity", "Value"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            <tr><td style={cell}>χ = (1 − T)/T + ε (Eq. (28))</td><td style={cell}>{fmtSnu(summary.chi)}</td></tr>
            <tr><td style={cell}>{"z_{ε_PE/2}"} (Eq. (24))</td><td style={cell}>{fmtT(summary.bounds.z)}</td></tr>
            <tr><td style={cell}>t_min (Eq. (22))</td><td style={cell}>{fmtT(summary.bounds.tMin)}</td></tr>
            <tr><td style={cell}>σ_max² = σ² + z σ² √(2/m) (Eq. (23))</td><td style={cell}>{summary.bounds.sigmaMax2.toFixed(6)}</td></tr>
            <tr><td style={cell}>Δ(n) (Eq. (17))</td><td style={cell}>{fmtT(summary.delta)}</td></tr>
            <tr><td style={cell}>ηm_AA, ηm_AB, ηm_BA, ηm_BB (Table 1)</td>
              <td style={cell}>{fmtT(summary.eta.aa)}; {fmtT(summary.eta.ab)}; {fmtT(summary.eta.ba)}; {fmtT(summary.eta.bb)}</td></tr>
            <tr><td style={cell}>Ideal covariance: V_B2 (Eq. (27))</td><td style={cell}>{fmtSnu(e.VB2)}</td></tr>
            <tr><td style={cell}>Ideal covariance: V_A2 (Eq. (27))</td><td style={cell}>{fmtSnu(e.VA2)}</td></tr>
            <tr><td style={cell}>Finite-size covariance: V_B2 (Eq. (39))</td><td style={cell}>{fmtSnu(f.VB2)}</td></tr>
            <tr><td style={cell}>Finite-size covariance: V_A2 (Eq. (39))</td><td style={cell}>{fmtSnu(f.VA2)}</td></tr>
            <tr><td style={cell}>Finite-size covariance: C_B2A2 (Eq. (39))</td><td style={cell}>{fmtSnu(f.CB2A2)}</td></tr>
            <tr><td style={cell}>Ideal S(E) (Eq. (43))</td><td style={cell}>{summary.holevoIdeal ? fmtT(summary.holevoIdeal.entropyE) : "not physical"}</td></tr>
            <tr><td style={cell}>Ideal S(E|xB,pB) (Eq. (49))</td><td style={cell}>{summary.holevoIdeal ? fmtT(summary.holevoIdeal.entropyCond) : "not physical"}</td></tr>
            <tr><td style={cell}>Ideal Holevo bound S(E) − S(E|xB,pB) (Eq. (42))</td><td style={cell}>{summary.holevoIdeal ? fmtT(summary.holevoIdeal.holevo) : "not physical"}</td></tr>
            <tr><td style={cell}>Ideal asymptotic rate β_R I_AB(ηm = 1) − Holevo</td><td style={cell}>{summary.idealRate === null ? "not physical" : fmtT(summary.idealRate)}</td></tr>
            <tr><td style={cell}>Finite-size S(E) (Eq. (43))</td><td style={cell}>{summary.holevoFan ? fmtT(summary.holevoFan.entropyE) : "not physical at these parameters"}</td></tr>
            <tr><td style={cell}>Finite-size S(E|xB,pB) (Eq. (49))</td><td style={cell}>{summary.holevoFan ? fmtT(summary.holevoFan.entropyCond) : "not physical at these parameters"}</td></tr>
            <tr><td style={cell}>Finite-size Holevo bound S(E) − S(E|xB,pB) (Eq. (42))</td><td style={cell}>{summary.holevoFan ? fmtT(summary.holevoFan.holevo) : "not physical at these parameters"}</td></tr>
            <tr><td style={cell}>Finite-size key rate (n/N) [β_R I_AB − Holevo − Δ(n)] (Eq. (16))</td><td style={cell}>{summary.finiteRate === null ? "not physical at these parameters" : fmtT(summary.finiteRate)}</td></tr>
          </tbody>
        </table>
      </ScrollRegion>
      </details>

      <div style={{ fontSize: 13, color: colors.textPri, fontWeight: 600, margin: "12px 0 4px" }}>{REPRODUCTION_LABEL}</div>
      <ScrollRegion aria-label="The two-way protocol's reported points against this model">
        <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                        minWidth: narrow ? 640 : undefined }} data-two-way-reproduction data-reproduction-state={reproduction.computing ? "computing" : reproduction.error ? "error" : "done"}>
          <thead><tr>{["What the paper reports (section 4)", "Reported", "This model, at the parameters above", "This model minus reported"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            <tr data-reproduced="idealMaxKm"><td style={cell}>Longest fibre with key, ideal scenario (ηm = 1, asymptotic; Fig. 3)</td>
              <td style={cell}>{TWO_WAY_REPORTED.idealMaxKm} km</td><td style={cell}>{show(repro.idealMaxKm, km)}</td>
              <td style={cell}>{diff(repro.idealMaxKm, TWO_WAY_REPORTED.idealMaxKm, "km")}</td></tr>
            <tr data-reproduced="practicalMaxKm"><td style={cell}>Longest fibre with key, practical scenario (ηm = {TWO_WAY_REPORTED.etaLong} over the fibre and {TWO_WAY_REPORTED.etaLocal} within a station, N = 1e8; Figs. 3 and 4)</td>
              <td style={cell}>{TWO_WAY_REPORTED.practicalMaxKm} km</td><td style={cell}>{show(repro.practicalMaxKm, km)}</td>
              <td style={cell}>{diff(repro.practicalMaxKm, TWO_WAY_REPORTED.practicalMaxKm, "km")}</td></tr>
            <tr data-reproduced="tolerableEpsAt30Km"><td style={cell}>Most tolerable excess noise at 30 km, practical scenario (all four ηm as over the fibre, as in Fig. 5)</td>
              <td style={cell}>above {TWO_WAY_REPORTED.tolerableEpsAt30KmAbove} SNU</td><td style={cell}>{show(repro.tolerableEpsAt30Km, snu)}</td>
              <td style={cell}>{repro.tolerableEpsAt30Km === null ? "" : repro.tolerableEpsAt30Km > TWO_WAY_REPORTED.tolerableEpsAt30KmAbove ? "above, as reported" : "not above"}</td></tr>
            <tr data-reproduced="tolerableEpsAt50Km"><td style={cell}>Most tolerable excess noise at 50 km, practical scenario (all four ηm as over the fibre, as in Fig. 5)</td>
              <td style={cell}>above {TWO_WAY_REPORTED.tolerableEpsAt50KmAbove} SNU</td><td style={cell}>{show(repro.tolerableEpsAt50Km, snu)}</td>
              <td style={cell}>{repro.tolerableEpsAt50Km === null ? "" : repro.tolerableEpsAt50Km > TWO_WAY_REPORTED.tolerableEpsAt50KmAbove ? "above, as reported" : "not above"}</td></tr>
            <tr><td style={cell}>The one-way coherent-state heterodyne protocol, practical scenario: longest fibre; tolerable noise at 30 and 50 km</td>
              <td style={cell}>{TWO_WAY_REPORTED.oneWayMaxKm} km; {TWO_WAY_REPORTED.oneWayTolerableEpsAt30Km} and {TWO_WAY_REPORTED.oneWayTolerableEpsAt50Km} SNU</td>
              <td style={cell} colSpan={2}>not computed here: the one-way coherent-state heterodyne protocol the paper compares with is not modelled on this tab, so neither the about {TWO_WAY_REPORTED.advantagePct} % longer reach nor the about {TWO_WAY_REPORTED.excessNoiseRatioAt50Km} times the tolerable noise at 50 km is computed here</td></tr>
          </tbody>
        </table>
      </ScrollRegion>
      <div style={{ fontSize: 11, color: colors.textMute, marginTop: 6 }} data-two-way-reproduction-note>
        {atPaper
          ? "At the paper's section 4 parameters (V_A = V_B = 20, T_A = 0.8, ε = 0.1, β_R = 0.95, α = 0.2 dB/km, ηm = 0.97 and 0.995, N = 1e8) and this page's m = N/2 and ε_PE = 1e-10. "
          : "The parameters above differ from the paper's section 4 parameters, so the reported column is not what they would give. "}
        Read from the published version on 2026-12-31. Its preprint (arXiv:2601.19348v1) set all four ηm to 0.97 and reported 31.38 km for the practical
        scenario; with those settings this model gives 31.49 km. The reported points are the authors' simulation
        results, read from their text; this model's are computed in this browser, in a Web Worker, by bisection on the length and on ε.
        The paper's own curves are not reproduced point by point. Check the source before repeating a number.
      </div>
    </Panel>
  );
}

