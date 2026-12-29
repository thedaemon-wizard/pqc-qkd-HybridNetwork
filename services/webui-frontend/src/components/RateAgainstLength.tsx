import { colors } from "../lib/commonStyles";
import { asymptoticBpsForLink, skrBpsForLink, type LinkRateParams } from "../lib/sim/keyrate";
import { useNarrowLayout } from "../lib/layout";
import Panel from "./Panel";

const STEP_KM = 2;
const MAX_KM = 300;
const LENGTHS = Array.from({ length: MAX_KM / STEP_KM + 1 }, (_, i) => i * STEP_KM);

/** The longest fibre with a key, to 0.1 km; null where the key ends beyond MAX_KM or there is none at 0 km. */
export function keyEndsAtKm(rate: (km: number) => number): number | null {
  if (rate(0) <= 0 || rate(MAX_KM) > 0) return null;
  let [lo, hi] = [0, MAX_KM];
  while (hi - lo > 0.01) {
    const mid = (lo + hi) / 2;
    if (rate(mid) > 0) lo = mid; else hi = mid;
  }
  return Math.round(lo * 10) / 10;
}

/** The three curves, as they are drawn and exported. The third is there only where a value differs from the shipped one. */
export function rateCurves(link: LinkRateParams, shipped: LinkRateParams) {
  const differs = (Object.keys(shipped) as (keyof LinkRateParams)[]).some((k) => link[k] !== shipped[k]);
  const curves = [
    { name: "Finite key, these values", colour: colors.success, dash: undefined, rate: (km: number) => skrBpsForLink(link, { km }) },
    { name: "Asymptotic, these values", colour: colors.accent, dash: "10 3 2 3", rate: (km: number) => asymptoticBpsForLink(link, km) },
    ...(differs ? [{ name: "Finite key, the values as shipped", colour: colors.textMute, dash: "6 4", rate: (km: number) => skrBpsForLink(shipped, { km }) }] : []),
  ];
  return curves.map((c) => ({ ...c, bps: LENGTHS.map(c.rate), endsAtKm: keyEndsAtKm(c.rate) }));
}

/** /physics: both rates against the length of the fibre, with the length set above marked. Drawn here: a plotting library would weigh ten times the page. */
export default function RateAgainstLength({ link, km, shipped }: { link: LinkRateParams; km: number; shipped: LinkRateParams }) {
  const narrow = useNarrowLayout();
  const curves = rateCurves(link, shipped);
  const W = narrow ? 360 : 760, H = narrow ? 260 : 300, L = 46, R = 12, T = 10, B = 44;
  const decades = Math.max(1, Math.ceil(Math.log10(Math.max(1, ...curves.map((c) => c.bps[0])))));
  const x = (l: number) => L + (l / MAX_KM) * (W - L - R);
  const y = (bps: number) => T + (1 - Math.max(0, Math.log10(bps)) / decades) * (H - T - B);
  const ends = (c: (typeof curves)[number]) => c.endsAtKm !== null ? `a key to ${c.endsAtKm} km`
    : c.bps[0] > 0 ? `a key beyond ${MAX_KM} km` : "no key at any length";
  const font = narrow ? 11 : 14;
  return (
    <Panel title="Key-rate against length (client-side)" style={{ marginTop: 16 }}>
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" style={{ maxWidth: W, display: "block" }}
           aria-label={`Key rate in bit/s on a logarithmic scale against fibre length. ${curves.map((c) => `${c.name}: ${ends(c)}`).join(". ")}.`}>
        {Array.from({ length: decades + 1 }, (_, d) => (
          <g key={d}>
            <line x1={L} x2={W - R} y1={y(10 ** d)} y2={y(10 ** d)} stroke={colors.border} />
            <text x={L - 6} y={y(10 ** d) + 4} fontSize={font} fill={colors.textMute} textAnchor="end">1e{d}</text>
          </g>
        ))}
        {[0, 50, 100, 150, 200, 250, 300].map((l) => (
          <text key={l} x={x(l)} y={H - B + 16} fontSize={font} fill={colors.textMute} textAnchor="middle">{l}</text>
        ))}
        <text x={(L + W - R) / 2} y={H - 6} fontSize={font} fill={colors.textSec} textAnchor="middle">Fibre length (km); key rate in bit/s</text>
        {curves.map((c) => (
          <polyline key={c.name} fill="none" stroke={c.colour} strokeWidth={2} strokeDasharray={c.dash}
                    points={LENGTHS.filter((_, i) => c.bps[i] > 0).map((l) => `${x(l).toFixed(1)},${y(c.rate(l)).toFixed(1)}`).join(" ")} />
        ))}
        {km <= MAX_KM && <line x1={x(km)} x2={x(km)} y1={T} y2={H - B} stroke={colors.warn} strokeDasharray="2 3" />}
        {km <= MAX_KM && curves.filter((c) => c.rate(km) > 0).map((c) => <circle key={c.name} cx={x(km)} cy={y(c.rate(km))} r={4} fill={colors.warn} />)}
      </svg>
      <ul style={{ listStyle: "none", padding: 0, margin: "8px 0 0", fontSize: 12, color: colors.textSec, lineHeight: 1.7 }}>
        {curves.map((c) => (
          <li key={c.name}>
            <svg width="24" height="8" aria-hidden="true" style={{ marginRight: 6 }}>
              <line x1="0" x2="24" y1="4" y2="4" stroke={c.colour} strokeWidth={2} strokeDasharray={c.dash} />
            </svg>
            {c.name}: {c.rate(km).toExponential(3)} bit/s at {km} km, {ends(c)}.
          </li>
        ))}
      </ul>
      <p style={{ fontSize: 12, color: colors.textMute, margin: "6px 0 0", lineHeight: 1.6 }}>
        This page&apos;s formulas, not a measurement. The best μ and ν₁ at one length are not the best ones at another: press
        Optimize below at 10 km and again at 90 km to see it.
      </p>
    </Panel>
  );
}
