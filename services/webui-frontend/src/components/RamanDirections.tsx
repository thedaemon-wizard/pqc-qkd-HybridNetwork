import { colors } from "../lib/commonStyles";
import { BEFORE_STEP, calculatedRatio, line, lossForRatio, measuredRatio, RAMAN_DIRECTIONS as D, type Way } from "../lib/sim/ramanDirections";
import ScrollRegion from "./ScrollRegion";

const W = 460, H = 300, L = 58, R = 12, T = 12, B = 46, MAX = 720;
const x = (uw: number) => L + (uw / MAX) * (W - L - R), y = (kcps: number) => H - B - (kcps / 3000) * (H - T - B);
const LOOK: Record<Way, { colour: string; mark: string; dash?: string; name: string }> = {
  with: { colour: colors.accent, mark: "M-3.8 0A3.8 3.8 0 1 0 3.8 0A3.8 3.8 0 1 0 -3.8 0Z", name: "with the quantum light" },
  against: { colour: colors.warn, mark: "M0 -4.8L4.6 3.6H-4.6Z", dash: "6 4", name: "against it" },
};
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6, maxWidth: 860 };

function Counts() {
  return (
    <svg id="raman-directions" viewBox={`0 0 ${W} ${H}`} width="100%" style={{ maxWidth: 560, display: "block" }} role="img"
         aria-label={`Published counts in thousands a second against the classical power in microwatts. ${(["with", "against"] as const).map((k) => `Classical light ${LOOK[k].name}: ${D[k].kcps[0].toFixed(0)} at 0 to ${D[k].kcps[D[k].kcps.length - 1].toFixed(0)} at ${D[k].uw[D[k].uw.length - 1]}`).join("; ")}.`}>
      {[0, 1000, 2000, 3000].map((v) => <g key={v}><line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke={colors.border} /><text x={L - 6} y={y(v) + 4} fontSize={12} fill={colors.textMute} textAnchor="end">{v.toLocaleString("en")}</text></g>)}
      {[0, 200, 400, 600].map((v) => <text key={v} x={x(v)} y={H - B + 16} fontSize={12} fill={colors.textMute} textAnchor="middle">{v}</text>)}
      <text x={(L + W - R) / 2} y={H - 8} fontSize={12} fill={colors.textSec} textAnchor="middle">Classical power (µW); thousands of counts a second</text>
      {(["with", "against"] as const).map((k) => { const { atZero, perUw } = line(k), end = D[k].uw[BEFORE_STEP[k] - 1]; return (
        <g key={k}>
          <line x1={x(0)} y1={y(atZero)} x2={x(end)} y2={y(atZero + perUw * end)} stroke={LOOK[k].colour} strokeWidth={1.6} strokeDasharray={LOOK[k].dash} />
          {D[k].uw.map((p, i) => <path key={p} d={LOOK[k].mark} transform={`translate(${x(p).toFixed(1)} ${y(D[k].kcps[i]).toFixed(1)})`} stroke={LOOK[k].colour} strokeWidth={1.4} fill={i < BEFORE_STEP[k] ? LOOK[k].colour : colors.panelBg} />)}
        </g>); })}
      <text x={x(205)} y={y(2350)} fontSize={12} fill={colors.textPri} textAnchor="end">against</text>
      <text x={x(560)} y={y(1560)} fontSize={12} fill={colors.textPri}>with</text>
    </svg>
  );
}

/** /cv-qkd, reported results: the two Raman formulas of the coexistence curves, held to counts from a deployed fibre. */
export default function RamanDirections() {
  const ratio = measuredRatio(), whole = D.loss_db / D.km, a = line("with");
  return (
    <div style={{ marginTop: 16 }}>
      <h4 style={{ margin: "0 0 6px", color: colors.textPri, fontSize: 14 }}>Raman noise with and against the quantum light, in {D.km.toFixed(0)} km of deployed fibre</h4>
      <ScrollRegion aria-label="Published counts against the classical power"><div style={{ minWidth: 380 }}><Counts /></div></ScrollRegion>
      <p style={text}>
        Another group&apos;s counts at single-photon detectors, with seven classical channels in the C band. Some {(Math.round(a.atZero / 10) * 10).toFixed(0)} thousand a second are the quantum signal; only the rise is Raman noise. With the
        quantum light it rises in a straight line, by {a.perUw.toFixed(2)} thousand a second for each µW. Against it, it rises faster, but how much faster hangs on three points: after 300 µW the counts step down (hollow), and
        the authors do not explain it. Without those three the noise rises {ratio.toFixed(2)} times as fast, with them {measuredRatio(true).toFixed(2)} times.
      </p>
      <p style={text}>
        In this page&apos;s formulas that ratio depends only on the length and the loss of the fibre, if the loss is even along it. It is {calculatedRatio(0.21).toFixed(2)} at the {0.21} dB/km that this page starts with
        and {ratio.toFixed(2)} at {lossForRatio(ratio).toFixed(2)} dB/km. So the counts agree with a loss in that range and do not choose within it. The authors give {D.loss_db} dB for the link with its splices and connectors, not the fibre&apos;s own;
        all of it spread along the fibre would give {calculatedRatio(whole).toFixed(2)}. This checks the shape of the two formulas, and not the coefficient of the noise.
      </p>
      <p style={text}>
        Data: {D.creators}, <a href={`https://doi.org/${D.doi}`} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>doi:{D.doi}</a> (2026), {D.licence}, the arrays of the article&apos;s Fig. 9 ({D.article}). The lines are drawn here, the dashed one through the points before the step.
      </p>
    </div>
  );
}
