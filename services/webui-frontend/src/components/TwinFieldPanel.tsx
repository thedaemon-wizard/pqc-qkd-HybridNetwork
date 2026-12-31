import { useMemo, useState } from "react";
import { T } from "./archParts";
import ExportToolbar from "./ExportToolbar";
import { Chart } from "./FieldExperimentsPanel";
import FlowFigureSvg from "./FlowFigureSvg";
import Panel from "./Panel";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { replayLog } from "../lib/replay/replay";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { twinFigure, twinSteps } from "../lib/figures/twinFieldFigure";
import { FIGURE_MIN_PX } from "../lib/layout";
import { bestTwinPoint, KNOWN_YIELDS, TORONTO, TORONTO_REPORTED, torontoAt, twinPoint, withoutMiddle } from "../lib/sim/twinField";

/**
 * /qkd-protocols' "Twin-field QKD": the set-up of a published experiment, redrawn and played step by step, and its four reported key rates
 * beside the protocol's own formula (lib/sim/twinField.ts). Checklist row 4.4e.22.
 */
export const TWIN_SVG_ID = "twin-field-svg";
const PAPER = "arXiv:1902.10209v1", URL = "https://arxiv.org/abs/1902.10209v1", PROOF = "https://doi.org/10.1038/s41534-019-0175-6";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const NAMES = [["Att", 238, 198], ["C", 312, 196], ["Att", 500, 144], ["5 km, in one case", 600, 54], ["PC", 840, 44], ["PC", 850, 246], ["7 km of fibre", 780, 356], ["PC", 224, 330], ["PC", 226, 272], ["5 km, in one case", 364, 316], ["Att", 500, 222], ["D0", 256, 88], ["D1", 382, 88]] as const;
const LOSSES = [20, 30, 38, 46.7, 49.4, 55.1, 60, 65] as const;
const power = (v: number): string => { const e = Math.floor(Math.log10(v) + 1e-9), m = v / 10 ** e, up = String(e).replace(/[-\d]/g, (c) => (c === "-" ? "⁻" : "⁰¹²³⁴⁵⁶⁷⁸⁹"[Number(c)])); return Math.abs(m - 1) < 1e-6 ? `10${up}` : `${m.toFixed(1)} × 10${up}`; };

/** The loop with the light of one step on it. */
export function TwinFieldFigure({ bits, step, playing }: { bits: readonly [number, number]; step: number | null; playing: boolean }) {
  const at = step === null ? undefined : twinSteps(bits[0] === bits[1])[step], phase = (b: number) => (b ? "phase π" : "phase 0"), written = step !== null && step >= 3;
  return <FlowFigureSvg id={TWIN_SVG_ID} figure={twinFigure(at?.against ?? [])} lights={at?.lights ?? []} playing={playing} lines={written ? { "Alice:PM": phase(bits[0]), "Bob:PM": phase(bits[1]) } : {}}
                        caption={`The set-up of ${PAPER}, an illustration; nothing is measured here`} label={`Twin-field QKD in a loop: the set-up of ${PAPER}`} over={NAMES.map(([name, x, y]) => <T key={`${x}${y}`} x={x} y={y} size={12}>{name}</T>)} />;
}

export default function TwinFieldPanel() {
  const [bits, setBits] = useState<readonly [number, number]>([0, 1]), [loss, setLoss] = useState(46.7);
  const steps = twinSteps(bits[0] === bits[1]), { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const rows = useMemo(() => TORONTO_REPORTED.map((r) => ({ ...r, model: twinPoint(r.lossDb, r.intensity, torontoAt(r)) })), []);
  const curve = useMemo(() => { const seen = new Map<number, number>(); return (l: number) => { if (!seen.has(l)) seen.set(l, bestTwinPoint(l, TORONTO).rate); return seen.get(l)!; }; }, []);
  const at = bestTwinPoint(loss, TORONTO), bound = withoutMiddle(loss), times = at.rate / bound;
  const against = (t: number) => (t >= 1 ? `${t.toFixed(1)} times` : `${(t * 100).toFixed(0)} % of`), here = TORONTO_REPORTED.find((r) => r.lossDb === loss);
  const answer = at.rate === 0 ? `With ${loss} dB of loss the formula gives no key: the detectors' dark counts are too many beside the light that arrives.`
    : `With ${loss} dB of loss the formula gives at best ${power(at.rate)} bits of key per pair of pulses, ${against(times)} the most that any scheme with nothing in the middle could give over the same loss, detectors included.${here ? ` The experiment reported ${power(here.rate)}, ${against(here.rate / bound)} that bound.` : ""}`;
  const choice = (who: 0 | 1, name: string) => (
    <label style={{ ...text, display: "inline-flex", gap: 6, alignItems: "center" }}>{name}
      <select aria-label={name} value={bits[who]} onChange={(e) => { const b = Number(e.target.value); setBits(who ? [bits[0], b] : [b, bits[1]]); }}><option value={0}>0</option><option value={1}>1</option></select>
    </label>
  );
  return (
    <Panel title="Twin-field QKD: two lights that meet in the middle (a published experiment, beside the protocol's formula)" style={{ marginBottom: 12 }}>
      <p style={{ ...text, marginTop: 0 }}>
        In the protocols above a photon must survive the whole way, or two photons half of it each. Here Alice and Bob both send light to a station in the middle,
        and one photon that survives one half is enough. So the key falls with the square root of what gets through, until the detectors&apos; dark counts take over.
        The station need not be trusted: what it can learn is bounded with the help of decoys. In this experiment it also supplies the light, and that needs a proof of its own.
      </p>
      <div style={{ display: "flex", gap: 16, flexWrap: "wrap", marginBottom: 8 }}>{choice(0, "Alice's bit")}{choice(1, "Bob's bit")}</div>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="one pulse" />
      <ScrollRegion aria-label="The loop of the twin-field experiment, drawn">
        <div style={{ minWidth: FIGURE_MIN_PX, maxWidth: 1000 }}><TwinFieldFigure bits={bits} step={state.cursor} playing={state.playing} /></div>
      </ScrollRegion>
      <p style={{ ...text, margin: "6px 0 0" }}>IM and PM: intensity and phase modulator. Att: attenuator. C: circulator. BS: splitter. PC: polarization controller. D0 and D1: detectors.</p>
      <label style={{ ...text, display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap", marginTop: 10 }}>
        Loss between Alice and Bob, the detectors&apos; included
        <select aria-label="Loss between Alice and Bob" value={loss} onChange={(e) => setLoss(Number(e.target.value))}>
          {LOSSES.map((l) => <option key={l} value={l}>{l} dB{TORONTO_REPORTED.some((r) => r.lossDb === l) ? " (in the experiment)" : ""}</option>)}
        </select>
      </label>
      <p role="status" style={{ fontSize: 14, color: colors.textPri, lineHeight: 1.5, margin: "8px 0" }}>{answer}</p>
      <Chart title="Key per pair of pulses (bits)" across="Loss between Alice and Bob (dB)" log from={0} to={70} ticks={[0, 10, 20, 30, 40, 50, 60, 70]} rows={[1e-7, 1e-6, 1e-5, 1e-4, 1e-3, 1e-2, 1e-1, 1]} rowName={power}
             curve={curve} dashed={withoutMiddle} chosen={loss} points={rows.map((r) => ({ x: r.lossDb, y: r.rate, least: r.least, most: r.most }))} />
      <p style={{ ...text, margin: "2px 0 0" }}>
        <span style={{ color: colors.warn }}>Filled circles</span>: reported, each with the range that fluctuations of the intensity allow. <span style={{ color: colors.success }}>Line</span>: the formula, with the best intensity for each loss; the open circle is your choice. <span style={{ color: colors.accent }}>Dashes</span>: the bound for schemes with nothing in the middle, over the same loss.
      </p>
      <ScrollRegion aria-label="Reported and calculated numbers of the twin-field experiment">
        <table style={{ borderCollapse: "collapse", fontSize: 12, marginTop: 8, minWidth: 860 }}>
          <thead><tr>{["Loss (dB)", "Clicks per pair of pulses: measured", "calculated", "Wrong bits: measured", "calculated", "Key per pair of pulses: reported", "least to most", "calculated"].map((h, i) => <th key={i} scope="col" style={head}>{h}</th>)}</tr></thead>
          <tbody>{rows.map((r) => <tr key={r.lossDb}><th scope="row" style={{ ...head, fontWeight: 400 }}>{r.lossDb}{r.fibre ? ", with 5 km of fibre on each side" : ""}</th>
            <td style={cell}>{r.clicks.toExponential(2)}</td><td style={cell}>{r.model.clicks.toExponential(2)}</td><td style={cell}>{(r.qber * 100).toFixed(2)} %</td><td style={cell}>{(r.model.qber * 100).toFixed(2)} %</td><td style={cell}>{r.rate.toExponential(2)}</td><td style={cell}>{r.least.toExponential(2)} to {r.most.toExponential(2)}</td><td style={cell}>{r.model.rate.toExponential(2)}</td></tr>)}</tbody>
        </table>
      </ScrollRegion>
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>Nothing is fitted: the loss, the intensity of the light, the dark counts and the visibility are the paper&apos;s. Clicks and wrong bits are for one detector, the mean of the two. The clicks agree within 2.5 %, the wrong bits less well: 0.20 % against 0.34 % at 38 dB.</li>
        <li>The calculated key is 1.1 to 1.5 times the reported one, in part because it takes seven yields as known exactly, where the experiment had bounds on four from three decoys. It is not an upper limit: at three of the four losses the reported range reaches above it.</li>
        <li>The loss counts the detectors, which catch 11.7 % of the photons, as the paper does. The dashes take the bound over that whole loss. A perfect receiver would not lose those photons: over the loss that then remains, the bound is about 20 to 60 times above the reported keys.</li>
        <li>The formula&apos;s line ends at 64.5 dB. The paper&apos;s own calculated line, whose settings it does not print, ends near 68 dB.</li>
        <li>This was a proof of principle in a laboratory, with attenuators in place of long fibre and 7 to 17 km of real fibre in the loop. The rates assume an endless run.</li>
      </ul>
      <ExportToolbar name="qkd-twin-field" logProvider={() => replayLog("one pulse", steps, state)} animated={false} pngTargetSelector={`#${TWIN_SVG_ID}`}
                     jsonProvider={() => ({ source: `${PAPER}, ${URL}`, formula: `Curty, Azuma and Lo, ${PROOF}`, model: "asymptotic; the yields listed are known exactly and every other is taken as 1", yields_known: KNOWN_YIELDS, settings: TORONTO, bits: { alice: bits[0], bob: bits[1] }, loss_db: loss, calculated: at, bound_without_a_middle: bound, rows })}
                     csvProvider={() => rows.map((r) => ({ loss_db: r.lossDb, fibre_added: r.fibre ? "yes" : "no", intensity: r.intensity, clicks_measured: r.clicks, clicks_calculated: r.model.clicks.toExponential(4), qber_measured: r.qber, qber_calculated: r.model.qber.toFixed(5),
                       key_reported: r.rate, key_least: r.least, key_most: r.most, key_calculated: r.model.rate.toExponential(4), bound_without_a_middle: withoutMiddle(r.lossDb).toExponential(4) }))} />
      <div style={{ ...text, color: colors.textMute, marginTop: 8 }}>
        Sources: the experiment, <a href={URL} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>{PAPER}</a>; the protocol and its formula, <a href={PROOF} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>npj Quantum Information 5, 64</a>. The drawing follows the experiment&apos;s Fig. 1; the paper&apos;s picture is not used.
      </div>
    </Panel>
  );
}
