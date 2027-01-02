import { useState } from "react";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { FIGURE_MIN_PX } from "../lib/layout";
import { formatRate } from "../lib/formatRate";
import { DEPLOYED, furthestApart, KINDS, SOURCES, type DeployedLink, type Kind } from "../lib/sim/protocolLab/deployedLinks";
import { BLOCK_S, projectRateAtLoss } from "../lib/sim/protocolLab/rates";

export const DEPLOYED_SVG_ID = "protocol-lab-deployed-links-svg";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px" } as const;
const W = 700, H = 420, L = 74, R = 22, T = 36, B = 46, MOST_DB = 40, LOW = -3, HIGH = 4; // the decades of kbit/s
const x = (db: number) => L + (db / MOST_DB) * (W - L - R), y = (kbps: number) => T + ((HIGH - Math.log10(kbps)) / (HIGH - LOW)) * (H - T - B);
const COLOUR: Record<Kind, string> = { "weak pulses": colors.accent, "single photons": colors.warn, "entangled photons": colors.vpn, "continuous variables": colors.success };
const apart = furthestApart(DEPLOYED, 1), name = (l: DeployedLink) => `${l.network}: ${l.link}`, short = (l: DeployedLink) => l.link.split(",")[0], lost = (l: DeployedLink) => `${l.loss}${l.lossOf ? ` (${l.lossOf})` : ""}`;
/** The same network at a loss of 13 dB. */
const FARTHER = DEPLOYED.find((l) => l.network === apart.slow.network && l.link.startsWith("N7 to N6"))!;
/** One link, one sender, two detectors. */
const DETECTORS = DEPLOYED.filter((l) => l.link.startsWith("Linköping to Nyköping"));
/** The model with a key from each second of pulses, as the running stack makes them, and from each ten minutes'. */
const BLOCKS = [{ s: BLOCK_S, name: BLOCK_S === 1 ? "second" : `${BLOCK_S} seconds`, dash: "6 4" }, { s: 600, name: "ten minutes", dash: "2 4" }] as const;
const ours = (db: number) => BLOCKS.map((b) => { const bps = projectRateAtLoss(db, b.s), r = formatRate(bps); return `${bps > 0 ? `${r.value} ${r.unit}` : "no key"} from each ${b.name} of pulses`; }).join(" and ");

/** A kind has its own shape as well as its colour: a dot, a diamond, a triangle and a square. */
function Mark({ kind, at: [cx, cy], r = 5 }: { kind: Kind; at: readonly [number, number]; r?: number }) {
  const fill = COLOUR[kind];
  if (kind === "weak pulses") return <circle cx={cx} cy={cy} r={r} fill={fill} />;
  if (kind === "single photons") return <path d={`M${cx} ${cy - r * 1.3}L${cx + r * 1.3} ${cy}L${cx} ${cy + r * 1.3}L${cx - r * 1.3} ${cy}Z`} fill={fill} />;
  if (kind === "entangled photons") return <path d={`M${cx} ${cy - r * 1.2}L${cx + r * 1.2} ${cy + r}L${cx - r * 1.2} ${cy + r}Z`} fill={fill} />;
  return <rect x={cx - r * 0.9} y={cy - r * 0.9} width={r * 1.8} height={r * 1.8} fill={fill} />;
}

/** /protocol-lab: what deployed links give, as their sources report it, against what they lose (lib/sim/protocolLab/deployedLinks.ts; checklist row 4.4c.52). */
export default function DeployedLinksPanel() {
  const [chosen, setChosen] = useState(DEPLOYED.indexOf(apart.slow)), l = DEPLOYED[chosen];
  const line = (s: number) => Array.from({ length: 161 }, (_, i) => (i / 160) * MOST_DB).map((db) => [db, projectRateAtLoss(db, s) / 1000] as const).filter(([, k]) => k >= 10 ** LOW);
  const rows = DEPLOYED.map(({ network, link, year, kind, loss, lossOf, lossDb, rate, kbps, how, source, url }) => ({ network, link, year, kind, loss_printed: loss, loss_of: lossOf ?? "", loss_db: lossDb, rate_printed: rate, rate_kbit_s: kbps, how_the_rate_was_obtained: how, source, url }));
  return (
    <Panel title="What deployed links give: reported key rates against loss" style={{ marginBottom: 12 }}>
      <p style={text}>
        {DEPLOYED.length} reported rates from {SOURCES} sources, for deployed fibre in Europe and Japan. The loss alone does not say what a link gives: {short(apart.fast)} in {apart.fast.network} ({apart.fast.year}) reports {apart.fast.rate} at {lost(apart.fast)},
        and {short(apart.slow)} in {apart.slow.network} ({apart.slow.year}) {apart.slow.rate} at {lost(apart.slow)}, both with {apart.slow.kind}. {short(FARTHER)} there loses {FARTHER.loss} and gives nearly as much, {FARTHER.rate}: in its authors&apos; model a detector rests for 40 µs after each click, and so counts 25,000 a second at most.
        Over the 110 km from Linköping to Nyköping one system gives {DETECTORS[0].rate} with superconducting detectors and {DETECTORS[1].rate} with its own of InGaAs.
      </p>
      <p style={text}>
        The two lines are one simulated link, the running stack&apos;s, with a pulse rate of 1 GHz and values typical of superconducting detectors. It stops short of 20 dB because it makes a key from each second of pulses; with ten minutes&apos; it would go past 40 dB. At such a loss a short block holds too few clicks to bound what an eavesdropper knows.
      </p>
      <p style={text}>
        The sources do not count alike: a key of finite length or not, an hour or a year, a fibre alone or beside data, and proofs of security that differ. Some losses are the fibre&apos;s alone and others the whole channel&apos;s, with its filters, and not every source says which. Some sources are preprints, reports of a project or a web page.
      </p>
      <ExportToolbar name="qkd-deployed-links" animated={false} pngTargetSelector={`#${DEPLOYED_SVG_ID}`} csvProvider={() => rows}
                     jsonProvider={() => ({ simulation: "no: reported by the sources; the two lines in the figure are this project's model", links: rows })} />
      <ScrollRegion aria-label="Reported key rates against loss, drawn">
        <svg id={DEPLOYED_SVG_ID} viewBox={`0 0 ${W} ${H}`} role="img" style={{ display: "block", width: "100%", maxWidth: 900, minWidth: FIGURE_MIN_PX, margin: "8px 0", background: colors.panelDark }}
             aria-label={`Secret-key rate on a logarithmic scale against loss, ${DEPLOYED.length} reported. Chosen: ${name(l)}, ${l.loss}, ${l.rate}.`}>
          <text x={W / 2} y={18} fontSize={12.5} textAnchor="middle" fill={colors.warn}>Reported by the sources, not measured here; the two lines are this project&apos;s model</text>
          {Array.from({ length: HIGH - LOW + 1 }, (_, i) => 10 ** (LOW + i)).map((k) => (
            <g key={k}><line x1={L} x2={W - R} y1={y(k)} y2={y(k)} stroke={colors.border} /><text x={L - 6} y={y(k) + 4} fontSize={12} textAnchor="end" fill={colors.textSec}>{k >= 1000 ? `${k / 1000} Mbit/s` : k >= 1 ? `${k} kbit/s` : `${Math.round(k * 1000)} bit/s`}</text></g>))}
          {[0, 10, 20, 30, 40].map((db) => <text key={db} x={x(db)} y={H - B + 17} fontSize={12} textAnchor="middle" fill={colors.textSec}>{db}</text>)}
          <text x={(L + W - R) / 2} y={H - 8} fontSize={12} textAnchor="middle" fill={colors.textSec}>Loss of the link (dB)</text>
          {BLOCKS.map((b) => <path key={b.s} data-line={b.s} d={`M${line(b.s).map(([db, k]) => `${x(db).toFixed(1)} ${y(k).toFixed(1)}`).join("L")}`} fill="none" stroke={colors.textSec} strokeWidth={1.5} strokeDasharray={b.dash} />)}
          {DEPLOYED.map((d, i) => <g key={name(d)} data-link={name(d)} onClick={() => setChosen(i)} style={{ cursor: "pointer" }}><title>{`${name(d)}: ${d.rate} at ${d.loss}`}</title><Mark kind={d.kind} at={[x(d.lossDb), y(d.kbps)]} /></g>)}
          <circle cx={x(l.lossDb)} cy={y(l.kbps)} r={11} fill="none" stroke={colors.textPri} strokeWidth={2} pointerEvents="none" />
        </svg>
      </ScrollRegion>
      <div style={{ ...text, display: "flex", flexWrap: "wrap", gap: "4px 18px" }}>
        {KINDS.map((k) => <span key={k}><svg width={14} height={14} aria-hidden="true" style={{ verticalAlign: "middle", marginRight: 5 }}><Mark kind={k} at={[7, 7]} /></svg>{k}</span>)}
        {BLOCKS.map((b) => <span key={b.s}><svg width={26} height={10} aria-hidden="true" style={{ verticalAlign: "middle", marginRight: 5 }}><path d="M0 5H26" stroke={colors.textSec} strokeWidth={1.5} strokeDasharray={b.dash} /></svg>this test bed&apos;s simulated link (a model), a key from each {b.name} of pulses</span>)}
      </div>
      <div style={{ ...text, display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}><span aria-hidden="true">Link</span>
        <select aria-label="Deployed link" value={chosen} onChange={(e) => setChosen(Number(e.target.value))} style={{ minWidth: 0, maxWidth: "100%" }}>{DEPLOYED.map((d, i) => <option key={name(d)} value={i}>{name(d)}</option>)}</select></div>
      <p aria-live="polite" data-testid="deployed-link" style={{ ...text, color: colors.textPri }}>
        <b>{l.rate} at {l.loss}</b>{l.lossOf && ` (${l.lossOf})`}, with {l.kind} ({l.year}). How the rate was obtained: {l.how}. This test bed&apos;s simulated link gives {ours(l.lossDb)}. <a href={l.url} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>{l.source}</a>.
      </p>
      <details style={text}><summary style={{ cursor: "pointer" }}>All of them as a table</summary>
        <ScrollRegion aria-label="Reported key rates against loss, as a table">
          <table data-testid="deployed-links" style={{ borderCollapse: "collapse", fontSize: 12, margin: "8px 0" }}>
            <thead><tr>{["Network", "Link", "Year", "With", "Loss", "Reported rate", "How it was obtained"].map((h) => <th key={h} scope="col" style={{ ...cell, textAlign: "left", color: colors.textPri }}>{h}</th>)}</tr></thead>
            <tbody>{DEPLOYED.map((d) => <tr key={name(d)}><td style={cell}>{d.network}</td><td style={cell}>{d.link}</td><td style={cell}>{d.year}</td><td style={cell}>{d.kind}</td><td style={cell}>{lost(d)}</td><td style={{ ...cell, whiteSpace: "nowrap" }}>{d.rate}</td><td style={cell}>{d.how}</td></tr>)}</tbody>
          </table>
        </ScrollRegion>
      </details>
      <p style={{ ...text, color: colors.textMute, marginBottom: 0 }}>
        Reported, not measured here, and read in each source. Many links were found with the data set QRO-Route (I. Cvitić, <a href="https://doi.org/10.5281/zenodo.25732176" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Zenodo 25732176</a>, CC BY 4.0). It is no ranking of makers or networks, and not every link. Two lie beyond
        the figure: Frankfurt to Kehl, with 110 bit/s at 56.0 dB by twin-field QKD (<a href="https://arxiv.org/abs/2405.11990" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:2405.11990</a>), and Bratislava to St. Pölten, with 1.4 bit/s at 79 dB without the limit of a finite key
        (<a href="https://doi.org/10.1038/s41467-022-33919-0" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Neumann et al., 2022</a>). Madrid&apos;s systems are left out where its sources give only the loss of the span or of another band, and its fastest, with 2.9 Mbit/s over 1.9 km, is one of them.
      </p>
    </Panel>
  );
}
