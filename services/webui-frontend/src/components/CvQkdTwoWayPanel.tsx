import { useMemo, type ChangeEvent } from "react";
import CvQkdTwoWaySvg, { CVQKD_TWO_WAY_SVG_ID } from "./CvQkdTwoWaySvg";
import KPI from "./KPI";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { narrowColumns, useNarrowLayout } from "../lib/layout";
import {
  TWO_WAY_DEFAULTS, TWO_WAY_LIMITS, TWO_WAY_REPORTED, twoWaySummary, type TwoWayParams,
} from "../lib/sim/cvqkdTwoWay";
import { fmtSnu, fmtT } from "../lib/sim/cvqkdRunView";

export const TWO_WAY_TITLE = "Two-way CV-QKD in continuous-mode form: Bob sends to Alice, Alice interferes and returns the other output to Bob (simulation)";
export const TWO_WAY_NOTE = "a simulation of the continuous-mode model: no light is sent and nothing here is measured";
const SUN_2601 = "https://arxiv.org/abs/2601.19348";

interface Field { key: keyof TwoWayParams; label: string; step: number; integer?: boolean }
const FIELDS: Field[] = [
  { key: "VA", label: "Alice's modulation variance V_A (SNU)", step: 0.1 },
  { key: "VB", label: "Bob's modulation variance V_B (SNU)", step: 0.1 },
  { key: "TA", label: "Alice's beam-splitter transmittance T_A", step: 0.001 },
  { key: "eps", label: "The system's excess noise ε (SNU)", step: 0.001 },
  { key: "beta", label: "Reconciliation efficiency β_R", step: 0.001 },
  { key: "lengthKm", label: "Fibre length L (km)", step: 0.1 },
  { key: "alphaDbPerKm", label: "Fibre loss α (dB/km)", step: 0.001 },
  { key: "N", label: "Signals exchanged N", step: 1, integer: true },
  { key: "m", label: "Signals disclosed for parameter estimation m", step: 1, integer: true },
  { key: "epsPe", label: "Failure probability of parameter estimation ε_PE", step: 1e-12 },
  { key: "sigmaA", label: "Alice's envelope width σ_A (model time units)", step: 0.01 },
  { key: "sigmaB", label: "Bob's envelope width σ_B (model time units)", step: 0.01 },
  { key: "sigmaDsp", label: "Detectors' effective envelope width σ_DSP", step: 0.01 },
  { key: "muLo", label: "Mean photons per pulsed LO μ_LO", step: 1 },
  { key: "dtS", label: "Sampling interval Δt_s (s)", step: 1e-12 },
  { key: "gDsp", label: "DSP gain g_DSP", step: 0.01 },
];

const REPORTED: { who: string; what: string; result: string; ref: string; url: string }[] = [
  {
    who: "Sun, Ma, Wang, Yu, Chen and Guo (arXiv:2601.19348v1)",
    what: "The improved two-way CV-QKD protocol in continuous-mode form; simulation parameters of section 4",
    result: `Ideal scenario reaches ${TWO_WAY_REPORTED.idealMaxKm} km; practical scenario ${TWO_WAY_REPORTED.practicalMaxKm} km; `
      + `one-way protocol ${TWO_WAY_REPORTED.oneWayMaxKm} km; about ${TWO_WAY_REPORTED.advantagePct} % higher; `
      + `about ${TWO_WAY_REPORTED.excessNoiseRatioAt50Km} times the excess-noise tolerance at 50 km; `
      + `mode matching ${TWO_WAY_REPORTED.modeMatching}; N = ${TWO_WAY_REPORTED.N}`,
    ref: "arXiv:2601.19348v1", url: SUN_2601,
  },
];

const fieldStyle = { fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column" as const, gap: 2, minWidth: 0 };
const grid = { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 8, marginBottom: 8 };
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };

/**
 * Tab C: the improved two-way CV-QKD protocol in its continuous-mode form. Both parties prepare continuous-mode
 * coherent states; Bob sends his to Alice, Alice interferes it with her own state through a beam splitter T_A,
 * measures one output with homodyne detection and sends the other back to Bob, who measures it with heterodyne
 * detection. The model computes Eqs. (2), (6), (8), (13)-(14), (15)-(16), (17)-(18), (20)-(21), (23) and the
 * Holevo bound Eqs. (24)-(31) of Sun et al., arXiv:2601.19348v1: mode-matching coefficients ηm, σ_SNU, finite-size
 * bounds, the ideal and finite-size covariance elements, I_AB, Δ(n), and the Holevo bound from the symplectic
 * eigenvalues of Eqs. (27)-(29) and the conditional matrix of Eq. (30), conditioned on xB (B4) and pB (B6) with
 * Eq. (27)'s output order B4,B3,B5,B6,A2,A1X,A1P. Eq. (21)'s bracket and T_min = (t_min)^2 make the finite-size
 * covariance matrix positive semidefinite, so the practical Holevo bound is evaluated too. Eq. (7) multiplies all
 * three terms by n/N: K_finite = (n/N) [β_R I_AB − (S_BE)_εPE − Δ(n)]. At the defaults the ideal Holevo bound is
 * 0.6469 bits/symbol, below β_R I_AB = 0.7392, and the ideal asymptotic rate is +0.0923; the finite-size Holevo
 * bound is 0.6778 bits/symbol and the finite-size rate is +0.0278 bits/symbol. The reported points are shown as
 * the authors report them. tools/cvqkd_two_way.py is the reference and cvqkdTwoWayGolden.json holds the port
 * (Holevo fields to 1e-6).
 */
export default function CvQkdTwoWayPanel({ params, onParams, blocks, periodMs, narrow, reducedMotion }: {
  params: TwoWayParams;
  onParams: (p: TwoWayParams) => void;
  blocks: number;
  periodMs: number;
  narrow: boolean;
  reducedMotion: boolean;
}) {
  const summary = useMemo(() => twoWaySummary(params), [params]);
  const take = (f: Field) => (e: ChangeEvent<HTMLInputElement>) => {
    const raw = e.target.value;
    const v = Number(raw);
    const lim = TWO_WAY_LIMITS[f.key];
    if (raw === "" || !Number.isFinite(v) || v < lim.min || v > lim.max || (f.integer && !Number.isInteger(v))) return;
    onParams({ ...params, [f.key]: v });
  };
  const e = summary.ideal, f = summary.fan;
  return (
    <Panel title={TWO_WAY_TITLE} style={{ marginBottom: 12 }}>
      <div style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.5, marginBottom: 8 }} data-two-way-note>
        <b>{TWO_WAY_NOTE}.</b> Both parties prepare continuous-mode coherent states; Bob sends his state (ξ_B) to Alice;
        Alice interferes it with her own state (ξ_A) through a beam splitter of transmittance T_A; Alice measures one
        output with homodyne detection and sends the other back to Bob, who measures it with heterodyne detection
        (T_B = 1/2). The quantum layer is two-way: states go Bob to Alice and back Alice to Bob. The residual
        continuous-mode mismatch is modelled by the four mode-matching coefficients ηm (Table 1, Eq. (6)), and σ_SNU
        (Eq. (2)) normalizes the receiver's shot noise. The page computes Eqs. (2), (6), (8), (13)-(14), (15)-(16),
        (17)-(18), (20)-(21), (23) and the Holevo bound Eqs. (24)-(31) of <a href={SUN_2601} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Sun
        et al., arXiv:2601.19348v1</a>. Eq. (21)'s bracket and T_min = (t_min)^2 make the finite-size covariance matrix
        positive semidefinite, so the practical Holevo bound is evaluated too. Eq. (7) multiplies all three terms by
        n/N: K_finite = (n/N) [β_R I_AB − (S_BE)_εPE − Δ(n)]. At the defaults the ideal Holevo bound is below
        β_R I_AB, so the ideal asymptotic rate is positive; the finite-size Holevo bound and finite-size rate are
        also positive. The reported points below are shown as the authors report them, not computed. Nothing is
        measured, no light is sent, and no key is made.
      </div>

      <ScrollRegion aria-label="The two-way CV-QKD protocol's figure">
        <div style={{ minWidth: narrow ? 360 : undefined }}>
          <CvQkdTwoWaySvg summary={summary} params={params} blocks={blocks} periodMs={periodMs}
                         reducedMotion={reducedMotion} narrow={narrow} />
        </div>
      </ScrollRegion>

      <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(4, minmax(0, 1fr))"), gap: 12, margin: "12px 0" }}>
        <KPI value={fmtT(summary.T)} label="Channel transmittance T" />
        <KPI value={fmtT(summary.eta.ab)} label="Mode-matching coefficient ηm_AB" />
        <KPI value={fmtSnu(summary.sigmaSnu)} label="Receiver shot-noise normalization σ_SNU" />
        <KPI value={fmtT(summary.iab)} label="Mutual information I_AB (bits per symbol)" />
      </div>

      <div style={grid}>
        {FIELDS.map((fld) => (
          <label key={fld.key} style={fieldStyle}>
            {fld.label}
            <input aria-label={fld.label} type="number" min={TWO_WAY_LIMITS[fld.key].min} max={TWO_WAY_LIMITS[fld.key].max}
                   step={fld.step} value={params[fld.key]} onChange={take(fld)} />
          </label>
        ))}
      </div>

      <ScrollRegion aria-label="The finite-size bounds and covariance elements">
        <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                        minWidth: narrow ? 420 : undefined }} data-two-way-values>
          <thead><tr>{["Quantity", "Value"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            <tr><td style={cell}>χ = (1 − T)/T + ε (Eq. (19))</td><td style={cell}>{fmtSnu(summary.chi)}</td></tr>
            <tr><td style={cell}>{"z_{ε_PE/2}"} (Eq. (15))</td><td style={cell}>{fmtT(summary.bounds.z)}</td></tr>
            <tr><td style={cell}>t_min (Eq. (13))</td><td style={cell}>{fmtT(summary.bounds.tMin)}</td></tr>
            <tr><td style={cell}>σ_max² (Eq. (14))</td><td style={cell}>{fmtSnu(summary.bounds.sigmaMax2)}</td></tr>
            <tr><td style={cell}>Δ(n) (Eq. (8))</td><td style={cell}>{fmtT(summary.delta)}</td></tr>
            <tr><td style={cell}>ηm_AA, ηm_AB, ηm_BA, ηm_BB (Table 1)</td>
              <td style={cell}>{fmtT(summary.eta.aa)}; {fmtT(summary.eta.ab)}; {fmtT(summary.eta.ba)}; {fmtT(summary.eta.bb)}</td></tr>
            <tr><td style={cell}>Ideal covariance: V_B2 (Eq. (18))</td><td style={cell}>{fmtSnu(e.VB2)}</td></tr>
            <tr><td style={cell}>Ideal covariance: V_A2 (Eq. (18))</td><td style={cell}>{fmtSnu(e.VA2)}</td></tr>
            <tr><td style={cell}>Finite-size covariance: V_B2 (Eq. (21))</td><td style={cell}>{fmtSnu(f.VB2)}</td></tr>
            <tr><td style={cell}>Finite-size covariance: V_A2 (Eq. (21))</td><td style={cell}>{fmtSnu(f.VA2)}</td></tr>
            <tr><td style={cell}>Finite-size covariance: C_B2A2 (Eq. (21))</td><td style={cell}>{fmtSnu(f.CB2A2)}</td></tr>
            <tr><td style={cell}>Ideal S(E) (Eq. (25))</td><td style={cell}>{summary.holevoIdeal ? fmtT(summary.holevoIdeal.entropyE) : "not physical"}</td></tr>
            <tr><td style={cell}>Ideal S(E|xB,pB) (Eq. (31))</td><td style={cell}>{summary.holevoIdeal ? fmtT(summary.holevoIdeal.entropyCond) : "not physical"}</td></tr>
            <tr><td style={cell}>Ideal Holevo bound S(E) − S(E|xB,pB) (Eq. (24))</td><td style={cell}>{summary.holevoIdeal ? fmtT(summary.holevoIdeal.holevo) : "not physical"}</td></tr>
            <tr><td style={cell}>Ideal asymptotic rate β_R I_AB − Holevo</td><td style={cell}>{summary.idealRate === null ? "not physical" : fmtT(summary.idealRate)}</td></tr>
            <tr><td style={cell}>Finite-size S(E) (Eq. (25))</td><td style={cell}>{summary.holevoFan ? fmtT(summary.holevoFan.entropyE) : "not physical at these parameters"}</td></tr>
            <tr><td style={cell}>Finite-size S(E|xB,pB) (Eq. (31))</td><td style={cell}>{summary.holevoFan ? fmtT(summary.holevoFan.entropyCond) : "not physical at these parameters"}</td></tr>
            <tr><td style={cell}>Finite-size Holevo bound S(E) − S(E|xB,pB) (Eq. (24))</td><td style={cell}>{summary.holevoFan ? fmtT(summary.holevoFan.holevo) : "not physical at these parameters"}</td></tr>
            <tr><td style={cell}>Finite-size key rate (n/N) [β_R I_AB − Holevo − Δ(n)] (Eq. (7))</td><td style={cell}>{summary.finiteRate === null ? "not physical at these parameters" : fmtT(summary.finiteRate)}</td></tr>
          </tbody>
        </table>
      </ScrollRegion>

      <ScrollRegion aria-label="Reported two-way CV-QKD results" style={{ marginTop: 8 }}>
        <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                        minWidth: narrow ? 760 : undefined }}>
          <thead><tr>{["Who", "What", "Result, as reported", "Source"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            {REPORTED.map((r) => (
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
        Reported on 2026-12-16 from the paper's arXiv version; the numerical points are the authors' reported results
        and are not computed by this page. The ideal and finite-size Holevo bounds are computed from Eqs. (24)-(31),
        with Eq. (21)'s bracket and T_min = (t_min)^2 making the finite-size covariance positive semidefinite; Eq. (7)
        multiplies all three terms by n/N. Check the source before repeating a number.
      </div>
    </Panel>
  );
}
