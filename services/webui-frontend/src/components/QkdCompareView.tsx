import { useEffect, useMemo, type MutableRefObject, type ReactNode } from "react";
import { Link } from "react-router";
import Plot from "react-plotly.js";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { useNarrowLayout } from "../lib/layout";
import { PLOT_CONFIG } from "../lib/plotConfig";
import type { CvParams, Detection } from "../lib/sim/cvqkdWdm";
import { PUBLISHED_RATE_PARAMS, fibreTransmittance, plobBound, type RateParams, type RateProtocol } from "../lib/sim/protocolRates";
import { curveMarks, DV_CURVE_SYMBOLS, CV_CURVE_SYMBOLS, CV_CURVE_COLOURS, CV_CURVE_NAMES, DETECTIONS, DV_CURVE_COLOURS, DV_CURVE_MAX_KM, DV_CURVE_NAMES, RATE_PROTOCOLS,
  cvCurve, cvLengths, cvReach, cvReceiver, dvCurves, dvLengths, dvReach, onFibre, type ViewExports,
} from "../lib/sim/qkdFamilies";

/**
 * The comparison view of /qkd-protocols: the discrete-variable curves and GG02's two
 * curves on the same axes, with the repeaterless bound, and under them what each
 * curve assumes and what differs between the two families.
 *
 * It computes nothing of its own. Every series is the function the family's own
 * view draws (lib/sim/qkdFamilies.ts), at the parameters set in that view, and over
 * one fibre: the discrete-variable view's. It ranks nothing and advises nothing;
 * the page's banner, above this view, says it is a model.
 */

/** The element the page's PNG export takes in this view: the statement of what the chart is, and the chart. */
export const COMPARE_FIGURE_ID = "qkd-compare-figure";
export const COMPARE_FIBRE_LABEL = "Fibre loss, the same for every curve (dB/km)";
const NARROW_ASSUMPTIONS_TABLE_MIN_PX = 860;
const NARROW_DIFFERENCES_TABLE_MIN_PX = 640;

/** The formula behind each curve and its source, as the two other views give them. */
const DV_FORMULA: Record<RateProtocol, string> = {
  bb84: "Asymptotic, infinitely many decoy states, the basis factor at 1 (Lo, Ma and Chen, 2005)",
  bbm92: "Asymptotic, no decoy states, the basis factor at 1 (Ma, Fung and Lo, 2007)",
  mdi: "Asymptotic, infinitely many decoy states, the basis factor at 1 (Lo, Curty and Qi, 2012; Ma and Razavi, 2012)",
};
const CV_FORMULA = "Asymptotic, collective attacks, reverse reconciliation, the receiver's efficiency and electronic "
  + "noise trusted (Fossier et al., 2009)";

/**
 * What differs between the two families as this page draws them, one line each and
 * in the same order for both. No line says which is preferable: the curves answer
 * different questions, and docs/keyrate.md sections 9.7 and 10.5 say what each leaves out.
 */
const DIFFERENCES: { what: string; dv: ReactNode; cv: ReactNode }[] = [
  {
    what: "What carries the key",
    dv: "Light detected one photon at a time: weak laser pulses with decoy states (BB84, MDI-QKD) or photon pairs "
      + "from a down-conversion source (BBM92). A bit is one of two states in one of two bases.",
    cv: "The two quadratures of a coherent state of light. A symbol is a pair of real numbers, each drawn from a Gaussian.",
  },
  {
    what: "Detectors",
    dv: "Single-photon detectors, which click or do not: one efficiency and one background probability per detector "
      + "and pulse in this model.",
    cv: "A coherent receiver, a local oscillator and photodiodes, that measures one quadrature (homodyne) or both "
      + "(heterodyne): an efficiency and an electronic noise, both trusted in this model.",
  },
  {
    what: "What Alice and Bob estimate",
    dv: "The gain and the error rate of the detected pulses and, from decoy states, the yield and error rate of "
      + "single photons. This model computes the single-photon terms instead of estimating them.",
    cv: "The channel's transmittance and its excess noise, in shot-noise units. This model takes both as inputs.",
  },
  {
    what: "Sifting",
    dv: "A round measured in another basis than it was prepared in is discarded. The curves take the limit of very "
      + "biased bases, in which that share goes to nothing.",
    cv: "Homodyne: Alice keeps her value for the quadrature Bob measured and sets the other aside. Heterodyne: "
      + "nothing is set aside.",
  },
  {
    what: "Reconciliation",
    dv: "Error correction on the sifted bits, charged at f times the Shannon limit h(E) for each of them.",
    cv: "Reverse reconciliation: Bob's values are the reference, and its efficiency β scales the information Alice "
      + "and Bob share.",
  },
  {
    what: "What the analysis behind the curve covers",
    dv: "The asymptotic rate formulas of the papers cited. Finite keys, a finite number of decoy states and flaws "
      + "of the devices are outside them (docs/keyrate.md, sections 9.7 and 9.8).",
    cv: "The asymptotic rate under collective attacks, for a Gaussian modulation and a trusted receiver. Finite size "
      + "and discrete modulation are outside it, and phase noise is not modelled apart from the excess noise "
      + "(docs/keyrate.md, section 10.5). /cv-qkd's run computes a finite-size rate, which is not drawn here.",
  },
  {
    what: "Unit of the curve",
    dv: "Bits per pulse sent in the key basis; per pair of pulses for MDI-QKD.",
    cv: "Bits per symbol.",
  },
  {
    what: "Elsewhere on this site",
    dv: <><Link to="/bb84" style={{ color: colors.accent }}>/bb84</Link>, a Monte-Carlo run of BB84 pulses;{" "}
      <Link to="/physics" style={{ color: colors.accent }}>/physics</Link>, the decoy-state BB84 rate at the running stack's
      parameters.</>,
    cv: <><Link to="/cv-qkd" style={{ color: colors.accent }}>/cv-qkd</Link>, the same GG02 rate beside classical
      channels in the fibre, with the Raman noise they scatter, and a run of that link block by block, from drawn
      symbols to a finite-size rate (simulated: no key is made).</>,
  },
];

/** A number as the tables print it: up to six significant digits, with no trailing zeros. */
const shown = (v: number): string => String(Number(v.toPrecision(6)));

export default function QkdCompareView({ dvParams, setDvParams, relayShare, fakeRate, cvParams, exports }: {
  /** The discrete-variable view's parameters; its fibre loss is the one every curve here runs over. */
  dvParams: RateParams;
  setDvParams: (next: RateParams) => void;
  relayShare: number;
  /** The MDI relay's fake announcements per pulse pair, as the discrete-variable view's select holds it. */
  fakeRate: string;
  /** The continuous-variable view's parameters; its own fibre loss is not used here. */
  cvParams: CvParams;
  /** Where this view leaves its log, JSON and CSV for the page's export toolbar. */
  exports: MutableRefObject<ViewExports | null>;
}) {
  const narrow = useNarrowLayout();
  const pF = Number(fakeRate);
  const alpha = dvParams.alphaDbPerKm;
  const cvHere = useMemo(() => onFibre(cvParams, alpha), [cvParams, alpha]);

  const dvKm = useMemo(() => dvLengths(), []);
  const cvKm = useMemo(() => cvLengths(), []);
  const dv = useMemo(() => dvCurves(dvKm, dvParams, relayShare, pF), [dvKm, dvParams, relayShare, pF]);
  const cv = useMemo(() => Object.fromEntries(DETECTIONS.map((d) => [d, cvCurve(d, cvKm, cvHere)])) as Record<Detection, number[]>,
    [cvKm, cvHere]);
  const dvKmReach = useMemo(() => dvReach(dvParams, relayShare, pF), [dvParams, relayShare, pF]);
  const cvKmReach = useMemo(() => cvReach(cvHere), [cvHere]);
  const cvOwnReach = useMemo(() => cvReach(cvParams), [cvParams]);

  const dvName = (name: RateProtocol) => (name === "mdi" && pF > 0 ? `${DV_CURVE_NAMES.mdi}, p_f = ${fakeRate}` : DV_CURVE_NAMES[name]);
  const dvSet = `detector efficiency ${shown(dvParams.etaD)}, background ${shown(dvParams.pd)} per detector and pulse, `
    + `misalignment ${shown(dvParams.eD)}, error-correction inefficiency f = ${shown(dvParams.f)}`;
  const dvParameters: Record<RateProtocol, string> = {
    bb84: `${dvSet}; the intensity chosen afresh at each length`,
    bbm92: `${dvSet}; the source at a share ${relayShare.toFixed(2)} of the fibre from Alice, its brightness chosen afresh at each length`,
    mdi: `${dvSet}; the relay at a share ${relayShare.toFixed(2)} of the fibre from Alice, the intensities chosen afresh at `
      + `each length; fake announcements by the relay p_f = ${fakeRate}`,
  };
  const cvParameters = `V_A = ${shown(cvParams.vA)} SNU, receiver efficiency ${shown(cvParams.eta)} and electronic noise `
    + `${shown(cvParams.vEl)} SNU, excess noise ${shown(cvParams.xi0)} SNU at the channel input, β = ${shown(cvParams.beta)}; `
    + "V_A the same at every length, no classical channel in the fibre";

  function csvRows() {
    return [
      ...RATE_PROTOCOLS.flatMap((name) => dvKm.map((l, i) => ({
        series: dvName(name), family: "DV", unit: "bits per pulse", length_km: l, rate: dv[name][i].rate, fibre_loss_db_per_km: alpha, parameters: dvParameters[name],
      }))),
      ...DETECTIONS.flatMap((d) => cvKm.map((l, i) => ({
        series: CV_CURVE_NAMES[d], family: "CV", unit: "bits per symbol", length_km: l, rate: cv[d][i], fibre_loss_db_per_km: alpha, parameters: cvParameters,
      }))),
      ...dvKm.slice(1).map((l) => ({
        series: "Repeaterless bound, fibre only", family: "bound", unit: "bits per channel use", length_km: l,
        rate: plobBound(fibreTransmittance(alpha, l)), fibre_loss_db_per_km: alpha, parameters: "",
      })),
    ];
  }
  function runLog(): string {
    return [
      "# QKD Protocols, comparison view: DV and CV asymptotic key rates on the same axes (model; nothing here is measured)",
      `# generated: ${new Date().toISOString()}`,
      `# fibre loss, every curve: ${alpha} dB/km`,
      "# units: DV curves in bits per pulse, CV curves in bits per symbol; clock rates are not compared",
      ...RATE_PROTOCOLS.map((name) => `# ${dvName(name)}: ${DV_FORMULA[name]}; ${dvParameters[name]}; longest fibre with key ${dvKmReach[name]} km`),
      ...DETECTIONS.map((d) => `# ${CV_CURVE_NAMES[d]}: ${CV_FORMULA}; ${cvParameters}; longest fibre with key ${cvKmReach[d]} km`),
      "",
    ].join("\n");
  }
  // The toolbar is the page's, above the views; it asks for these when a button is pressed.
  useEffect(() => {
    exports.current = {
      log: runLog,
      json: () => ({
        model: "asymptotic formulas computed in the browser at these parameters: nothing is measured, and it is not a ranking",
        view: "compare", fibre_loss_db_per_km: alpha,
        dv: { params: dvParams, relay_share: relayShare, mdi_fake_announcements_per_pulse_pair: pF, reach_km: dvKmReach },
        cv: { params: cvReceiver(cvHere), reach_km: cvKmReach },
      }),
      csv: csvRows,
    };
  });
  useEffect(() => () => { exports.current = null; }, [exports]);

  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };

  return (
    <>
      <Panel title="Key rate against fibre length: DV and CV on the same axes (asymptotic models)" style={{ marginBottom: 12 }}>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "flex-end", marginBottom: 8 }}>
          <label style={{ fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
            {COMPARE_FIBRE_LABEL}
            <input aria-label={COMPARE_FIBRE_LABEL} type="number" min={0} step={0.01} value={alpha}
                   onChange={(e) => {
                     const v = Number(e.target.value);
                     if (e.target.value !== "" && Number.isFinite(v) && v >= 0) setDvParams({ ...dvParams, alphaDbPerKm: v });
                   }} />
          </label>
          <Button variant="ghost" size="sm" onClick={() => setDvParams({ ...dvParams, alphaDbPerKm: PUBLISHED_RATE_PARAMS.alphaDbPerKm })}>
            Back to {PUBLISHED_RATE_PARAMS.alphaDbPerKm} dB/km
          </Button>
        </div>
        <div id={COMPARE_FIGURE_ID}>
          <div style={{ fontSize: 12, color: colors.textSec, marginBottom: 8, lineHeight: 1.6 }}>
            <div><b style={{ color: colors.textPri }}>A model, and not a ranking.</b> Every curve is an asymptotic
              formula at the parameters listed under the chart, over one fibre of {shown(alpha)} dB/km. Nothing here is
              measured, and a longer or a higher curve is a statement about these formulas at these parameters, not
              about protocols, families or products.</div>
            <div><b style={{ color: colors.textPri }}>Units.</b> The discrete-variable (DV) curves are in bits per
              pulse, the continuous-variable (CV) curves in bits per symbol, and the dashed bound in bits per use of
              the channel. Clock rates, in pulses or symbols per second, differ from system to system and are not
              compared: no curve here is a rate per second.</div>
          </div>
          <Plot
            data={[
              ...RATE_PROTOCOLS.map((name) => ({
                x: dvKm, y: dv[name].map((c) => (c.rate > 0 ? c.rate : null)),
                type: "scatter" as const, mode: "lines+markers" as const, marker: curveMarks(DV_CURVE_SYMBOLS[name]), name: `DV: ${dvName(name)}`,
                line: { color: DV_CURVE_COLOURS[name], width: 2 },
                hovertemplate: "%{x} km: %{y:.3e} bits per pulse<extra>%{fullData.name}</extra>",
              })),
              ...DETECTIONS.map((d) => ({
                x: cvKm, y: cv[d].map((r) => (r > 0 ? r : null)),
                type: "scatter" as const, mode: "lines+markers" as const, marker: curveMarks(CV_CURVE_SYMBOLS[d]), name: `CV: ${CV_CURVE_NAMES[d]}`,
                line: { color: CV_CURVE_COLOURS[d], width: 2, dash: "dashdot" as const },
                hovertemplate: "%{x} km: %{y:.3e} bits per symbol<extra>%{fullData.name}</extra>",
              })),
              {
                x: dvKm.slice(1), y: dvKm.slice(1).map((l) => plobBound(fibreTransmittance(alpha, l))),
                type: "scatter" as const, mode: "lines" as const, name: "Repeaterless bound, fibre only",
                line: { color: colors.textMute, width: 2, dash: "dash" as const },
                hovertemplate: "%{x} km: %{y:.3e} bits per channel use<extra>%{fullData.name}</extra>",
              },
            ]}
            layout={{
              // Six legend entries stack under the chart on a phone, so it is given the height for them.
              autosize: true, height: narrow ? 540 : 440, margin: { l: 70, r: 20, t: 16, b: 50 },
              paper_bgcolor: "rgba(0,0,0,0)", plot_bgcolor: "rgba(0,0,0,0)", font: { color: colors.textSec, size: 12 },
              xaxis: { title: { text: "Fibre length (km)" }, gridcolor: colors.border, range: [0, DV_CURVE_MAX_KM] },
              yaxis: { title: { text: narrow ? "Key rate (bits per pulse or symbol)" : "Secret-key rate (bits per pulse, DV; per symbol, CV)" },
                       type: "log", gridcolor: colors.border, range: [-10, 1], exponentformat: "e" },
              legend: { orientation: "h", y: narrow ? -0.3 : -0.2 },
            }}
            config={PLOT_CONFIG}
            style={{ width: "100%" }}
            useResizeHandler
          />
        </div>
        <div style={{ fontSize: 12, color: colors.textSec, marginTop: 8, lineHeight: 1.6 }}>
          <div>The solid curves are the DV view's and the dash-dotted ones the CV view's, each computed by the functions
            its own view draws, at the parameters set there. The fibre is the DV view's. The CV view keeps a fibre of
            its own, {shown(cvParams.alphaDbPerKm)} dB/km, over which its curves end at {cvOwnReach.homodyne} km
            (homodyne) and {cvOwnReach.heterodyne} km (heterodyne); over the {shown(alpha)} dB/km of this chart they
            end at {cvKmReach.homodyne} and {cvKmReach.heterodyne} km.</div>
          <div>The dashed bound (Pirandola et al., 2017) is over the fibre alone, without detectors or receiver, so it
            sits above every curve here. The DV curves choose their intensity afresh at each length; GG02's modulation
            variance is an input and the same at every length.</div>
        </div>
        <ScrollRegion aria-label="What each curve assumes" style={{ marginTop: 8 }}>
          <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                          minWidth: narrow ? NARROW_ASSUMPTIONS_TABLE_MIN_PX : undefined }}>
            <caption style={{ textAlign: "left", color: colors.textPri, padding: "4px 0" }}>What each curve assumes</caption>
            <thead>
              <tr>{["Curve", "Unit", "The formula", "Parameters", "Longest fibre with key, this model (km)"].map((h) =>
                <th key={h} style={head}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {RATE_PROTOCOLS.map((name) => (
                <tr key={name}>
                  <td style={{ ...cell, color: colors.textPri }}>DV: {dvName(name)}</td>
                  <td style={cell}>bits per pulse</td>
                  <td style={cell}>{DV_FORMULA[name]}</td>
                  <td style={cell}>{dvParameters[name]}</td>
                  <td style={cell}>{dvKmReach[name]}</td>
                </tr>
              ))}
              {DETECTIONS.map((d) => (
                <tr key={d}>
                  <td style={{ ...cell, color: colors.textPri }}>CV: {CV_CURVE_NAMES[d]}</td>
                  <td style={cell}>bits per symbol</td>
                  <td style={cell}>{CV_FORMULA}</td>
                  <td style={cell}>{cvParameters}</td>
                  <td style={cell}>{cvKmReach[d]}</td>
                </tr>
              ))}
              <tr>
                <td style={{ ...cell, color: colors.textPri }}>Repeaterless bound, fibre only</td>
                <td style={cell}>bits per channel use</td>
                <td style={cell}>The most a point-to-point protocol can reach without a repeater, over a channel with loss alone (Pirandola et al., 2017)</td>
                <td style={cell}>the fibre's transmittance alone</td>
                <td style={cell}>no end</td>
              </tr>
            </tbody>
          </table>
        </ScrollRegion>
      </Panel>

      <Panel title="What differs between the two families, as drawn here" style={{ marginBottom: 12 }}>
        <ScrollRegion aria-label="What differs between DV and CV">
          <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                          minWidth: narrow ? NARROW_DIFFERENCES_TABLE_MIN_PX : undefined }}>
            <thead>
              <tr>{["What", "Discrete variable (DV)", "Continuous variable (CV): GG02"].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {DIFFERENCES.map((d) => (
                <tr key={d.what}>
                  <th scope="row" style={{ ...head, fontWeight: 600 }}>{d.what}</th>
                  <td style={cell}>{d.dv}</td>
                  <td style={cell}>{d.cv}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
        <div style={{ fontSize: 11, color: colors.textMute, marginTop: 6 }}>
          What differs, and not which to choose: the table describes the two models on this page, line by line, and
          takes no side. Sources: Lo, Ma and Chen, PRL 94, 230504 (2005); Ma, Fung and Lo, PRA 76, 012307 (2007);
          Lo, Curty and Qi, PRL 108, 130503 (2012); Ma and Razavi, PRA 86, 062319 (2012); Fossier et al., J. Phys. B 42,
          114014 (2009); Laudenbach et al., Adv. Quantum Technol. 1, 1800011 (2018); Pirandola et al., Nat. Commun. 8,
          15043 (2017). Derivation and checks: docs/keyrate.md, sections 9 and 10.
        </div>
      </Panel>
    </>
  );
}
