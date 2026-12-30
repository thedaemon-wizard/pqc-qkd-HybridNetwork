import { colors } from "../lib/commonStyles";
import { HYBRID_CHANNEL, medianOf, rateHere, ratios } from "../lib/sim/cvHybridChannel";
import ScrollRegion from "./ScrollRegion";

const W = 460, H = 330, L = 58, R = 12, T = 12, B = 46, FROM = Math.log10(2e-5), TO = Math.log10(5e-3);
const x = (v: number) => L + ((Math.log10(v) - FROM) / (TO - FROM)) * (W - L - R), y = (v: number) => H - B - ((Math.log10(v) - FROM) / (TO - FROM)) * (H - T - B);
const TICKS = [1e-4, 1e-3];
const DOT = "M-3.6 0A3.6 3.6 0 1 0 3.6 0A3.6 3.6 0 1 0 -3.6 0Z", TRIANGLE = "M0 -4.8L4.6 3.6H-4.6Z", CROSS = "M-3.4 -3.4L3.4 3.4M-3.4 3.4L3.4 -3.4";

function Rates() {
  const c = HYBRID_CHANNEL.clusters, r = ratios();
  return (
    <svg id="cv-hybrid-channel" viewBox={`0 0 ${W} ${H}`} width="100%" style={{ maxWidth: 560, display: "block" }} role="img"
         aria-label={`Key rate in bits per symbol calculated here against the published one, for ${c.length} clusters, both on logarithmic scales. With the fading noise the points lie on the line of equal rates: ${r[0].toFixed(3)} to ${r[r.length - 1].toFixed(3)} times the published rate. Without it they lie on it or above.`}>
      {TICKS.map((v) => (
        <g key={v}>
          <line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke={colors.border} /><line x1={x(v)} x2={x(v)} y1={T} y2={H - B} stroke={colors.border} />
          <text x={L - 6} y={y(v) + 4} fontSize={12} fill={colors.textMute} textAnchor="end">{v.toExponential(0)}</text>
          <text x={x(v)} y={H - B + 16} fontSize={12} fill={colors.textMute} textAnchor="middle">{v.toExponential(0)}</text>
        </g>
      ))}
      <rect x={L} y={T} width={W - L - R} height={H - T - B} fill="none" stroke={colors.border} />
      <line x1={L} y1={H - B} x2={W - R} y2={T} stroke={colors.textSec} strokeDasharray="5 4" />
      <text x={(L + W - R) / 2} y={H - 8} fontSize={12} fill={colors.textSec} textAnchor="middle">Published rate (bits per symbol, times the share)</text>
      <text transform={`translate(13 ${(T + H - B) / 2}) rotate(-90)`} fontSize={12} fill={colors.textSec} textAnchor="middle">Calculated here</text>
      {c.map((k) => <path key={k.run + k.cluster + "n"} d={CROSS} transform={`translate(${x(k.rate).toFixed(1)} ${y(rateHere(k, false)).toFixed(1)})`} stroke={colors.warn} strokeWidth={1.4} />)}
      {c.map((k) => <path key={k.run + k.cluster} d={k.path === "long" ? DOT : TRIANGLE} transform={`translate(${x(k.rate).toFixed(1)} ${y(rateHere(k)).toFixed(1)})`} fill={colors.accent} stroke={colors.panelBg} strokeWidth={0.8} />)}
    </svg>
  );
}

/** /cv-qkd, reported results: the page's rate held to the ones that another group calculated for a deployed link that fades. */
export default function CvHybridChannel() {
  const r = ratios(), bare = ratios(false), long = HYBRID_CHANNEL.clusters.filter((c) => c.path === "long").length;
  return (
    <div style={{ marginTop: 16 }}>
      <h4 style={{ margin: "0 0 6px", color: colors.textPri, fontSize: 14 }}>A deployed link of fibre and free space: their noise, this page&apos;s formula</h4>
      <ScrollRegion aria-label="Published key rates and the ones calculated here"><div style={{ minWidth: 380 }}><Rates /></div></ScrollRegion>
      <p style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.6, maxWidth: 860 }}>
        Each point is a cluster of frames with a similar transmittance: {long} dots over 620 m of free space and 2 km of fibre, {HYBRID_CHANNEL.clusters.length - long} triangles over the same free space and less fibre. The rates are in bits per symbol, times the cluster&apos;s share of all frames. The rate of
        section 10.1 of <a href="https://github.com/thedaemon-wizard/pqc-qkd-HybridNetwork/blob/main/docs/keyrate.md" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>docs/keyrate.md</a>, heterodyne
        with a trusted receiver, gives {r[0].toFixed(3)} to {r[r.length - 1].toFixed(3)} times the published rate, {medianOf(r).toFixed(3)} in the middle. Why it is 1 % low is not known. Crosses take the link as steady, without the noise that
        fading adds, Var(√η)·V<sub>M</sub>: up to {bare[bare.length - 1].toFixed(1)} times too high.
      </p>
      <p style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.6, maxWidth: 860 }}>
        Both sides are calculated: asymptotic rates from measured noise, not keys that were distilled. So this holds one formula to another group&apos;s code. The detector efficiency of {HYBRID_CHANNEL.detector_efficiency}, the
        reconciliation efficiency of {HYBRID_CHANNEL.beta * 100} % and where the noise is counted are from the article, <a href={`https://arxiv.org/abs/${HYBRID_CHANNEL.arxiv}`} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:{HYBRID_CHANNEL.arxiv}</a>, not from
        the data. Left out are {HYBRID_CHANNEL.left_out} clusters that were brought to one transmittance, because the data do not say to which; they hold {HYBRID_CHANNEL.left_out_share_percent} % of the published key. Data: {HYBRID_CHANNEL.creators},{" "}
        <a href={`https://doi.org/${HYBRID_CHANNEL.doi}`} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>doi:{HYBRID_CHANNEL.doi}</a> (2026), {HYBRID_CHANNEL.licence}; {HYBRID_CHANNEL.changes.toLowerCase()}
      </p>
    </div>
  );
}
