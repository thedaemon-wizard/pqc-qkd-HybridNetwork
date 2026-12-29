import { colors } from "../lib/commonStyles";
import { nicosiaRate } from "../lib/sim/protocolLab/nicosiaModel";
import { quantityValue, type PresetLink, type Quantity } from "../lib/sim/protocolLab/publishedNetworks";

const MAX_DB = 24;
/** The model at every half decibel: rate in kbit/s and error rate in per cent. */
const CURVE = Array.from({ length: MAX_DB * 2 + 1 }, (_, i) => ({ db: i / 2, ...nicosiaRate(i / 2) }));

/** Measured links with their spread over the campaign, and the source's own model, against the channel's loss: the rate, and the error rate beside it. */
export default function RateAgainstLoss({ links, narrow }: { links: readonly PresetLink[]; narrow: boolean }) {
  const W = 360, H = 230, L = 40, B = 38, T = 24, R = 10;
  const charts = [
    { name: "Key rate (kbit/s)", top: 6, ticks: [0, 2, 4, 6], colour: colors.success, curve: CURVE.map((c) => c.bps / 1e3), of: (l: PresetLink) => l.rate },
    { name: "Error rate (%)", top: 3, ticks: [0, 1, 2, 3], colour: colors.accent, curve: CURVE.map((c) => c.qber * 100), of: (l: PresetLink) => l.qber },
  ];
  const x = (db: number) => L + (db / MAX_DB) * (W - L - R);
  return (
    <figure style={{ margin: "12px 0 0", display: "grid", gridTemplateColumns: narrow ? "1fr" : "1fr 1fr", gap: 12, maxWidth: 820 }}>
      {charts.map((c) => {
        const y = (v: number) => T + (1 - v / c.top) * (H - T - B);
        const value = (q: Quantity) => Number(q.printed), spread = (q: Quantity) => Number(q.sd ?? 0);
        const shown = links.flatMap((l) => { const q = c.of(l); return q && l.loss ? [{ id: l.id, db: quantityValue(l.loss), q }] : []; });
        return (
          <svg key={c.name} viewBox={`0 0 ${W} ${H}`} width="100%" role="img"
               aria-label={`${c.name} against the loss of the quantum channel in dB, measured on ${shown.length} links and by the source's model. ${shown.map((s) => `${s.id}: ${s.q.printed} at ${s.db} dB`).join(", ")}`}>
            <text x={L} y={14} fontSize={12} fill={colors.textPri}>{c.name}</text>
            {c.ticks.map((v) => (
              <g key={v}>
                <line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke={colors.border} />
                <text x={L - 6} y={y(v) + 4} fontSize={11} fill={colors.textMute} textAnchor="end">{v}</text>
              </g>
            ))}
            {[0, 5, 10, 15, 20].map((v) => <text key={v} x={x(v)} y={H - B + 16} fontSize={11} fill={colors.textMute} textAnchor="middle">{v}</text>)}
            <text x={(L + W - R) / 2} y={H - 5} fontSize={11} fill={colors.textSec} textAnchor="middle">Loss of the quantum channel (dB)</text>
            <polyline fill="none" stroke={c.colour} strokeWidth={2} points={CURVE.map((p, i) => `${x(p.db).toFixed(1)},${y(Math.min(c.top, c.curve[i])).toFixed(1)}`).join(" ")} />
            {shown.map((s) => (
              <g key={s.id} stroke={colors.warn} fill={colors.warn}>
                <title>{`${s.id}: ${s.q.printed} ± ${s.q.sd} at ${s.db} dB`}</title>
                <line x1={x(s.db)} x2={x(s.db)} y1={y(value(s.q) + spread(s.q))} y2={y(value(s.q) - spread(s.q))} strokeWidth={1.5} />
                <circle cx={x(s.db)} cy={y(value(s.q))} r={3.5} stroke="none" />
              </g>
            ))}
          </svg>
        );
      })}
      <figcaption style={{ gridColumn: "1 / -1", fontSize: 12, color: colors.textSec, lineHeight: 1.6 }}>
        <span style={{ color: colors.warn }}>Points</span>: the measured means of the {links.length} links, with their standard deviations over 73 days.{" "}
        <span style={{ color: charts[0].colour }}>Lines</span>: the source&apos;s model, computed here. No value was fitted here: the
        parameters are the ones the source prints, and its factor of 0.30 is the supplier&apos;s.
      </figcaption>
    </figure>
  );
}
