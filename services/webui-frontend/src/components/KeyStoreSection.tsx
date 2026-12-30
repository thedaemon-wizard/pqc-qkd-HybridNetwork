import { useMemo, useState } from "react";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { FIGURE_MIN_PX } from "../lib/layout";
import data, { dateOf, hourly, storeByRule, storeNeeded, type LinkId, type Store } from "../lib/sim/protocolLab/keyStore";

/**
 * /protocol-lab's "How much key must a store hold on a real link?": the published key rates of two QKD systems over three
 * weeks, a steady demand the reader sets, and the store that demand needs. The calculation is
 * lib/sim/protocolLab/keyStore.ts's; checklist row 4.4c.49. Nothing is fetched, and nothing here was measured by this
 * project.
 */
const FIGURE_ID = "protocol-lab-key-store-svg";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.5 };
const link = { color: colors.accent };
const button = (on: boolean) => ({
  background: on ? colors.active : "transparent", color: on ? colors.textPri : colors.accent,
  border: `1px solid ${on ? colors.accent : colors.border}`, borderRadius: 4, padding: "4px 10px", fontSize: 12, cursor: "pointer",
});
const LINKS: Record<LinkId, { name: string; says: string }> = {
  t12: { name: "T12", says: "an efficient decoy-state BB84" },
  cow: { name: "COW", says: "coherent one-way" },
};
const DEMANDS = data.demands_percent;

export const minutes = (m: number) => (m < 0.05 ? "less than 0.1 minutes" : `${m.toFixed(m < 100 ? 1 : 0)} minutes`);
/** The same for a store that can last days. */
const span = (m: number) => (m >= 2880 ? `${(m / 1440).toFixed(1)} days` : m >= 120 ? `${(m / 60).toFixed(1)} hours` : minutes(m));
const { month } = data;
const when = (d: Date, time = true) => d.toLocaleString("en-GB", {
  timeZone: "UTC", day: "numeric", month: "long", ...(time ? { hour: "2-digit", minute: "2-digit" } : {}),
});

/** The store for one demand, in percent of the mean rate, with the gaps counted either way. */
const stores = (id: LinkId, percent: number): Record<"kept" | "none", Store> => {
  const { t_s, made_s } = data.links[id];
  return { kept: storeNeeded(t_s, made_s.kept, percent / 100), none: storeNeeded(t_s, made_s.none, percent / 100) };
};

export default function KeyStoreSection({ narrow }: { narrow: boolean }) {
  const [id, setId] = useState<LinkId>("t12");
  const [percent, setPercent] = useState(95);
  const { kept, none } = useMemo(() => stores(id, percent), [id, percent]);
  const hours = useMemo(() => hourly(id), [id]);
  const byTheHour = storeNeeded(hours.t, hours.made, percent / 100).minutes;
  const { gaps, one_reading_missing, usual_interval_s, made_s, relative_sd_percent } = data.links[id];
  const lost = 1 - made_s.none[made_s.none.length - 1] / made_s.kept[made_s.kept.length - 1];
  const { name, says } = LINKS[id], { article } = data, sd = article.relative_sd_percent[id];
  const answer = `A steady demand of ${percent} % of the mean rate of ${name} needs a store of ${minutes(kept.minutes)} of that demand if the link kept its rate through the gaps in the record, and ${minutes(none.minutes)} if it made no key in them.`;

  return (
    <Panel title="How much key must a store hold on a real link? (published measurements, worked out in your browser)" style={{ marginBottom: 12 }}>
      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark, color: colors.textPri,
                                 borderRadius: 8, padding: "10px 12px", fontSize: 13, marginBottom: 10, lineHeight: 1.5 }}>
        <b>Published measurements, not this project&apos;s.</b> The key rate of a real QKD link goes up and down. An
        application that takes key at a steady rate lives on the key store whenever the link makes less than that. This
        section takes the key rates that two systems made over fibre along railway tracks in the Central Bohemian Region,
        from 24 January to 13 February 2023, and works out how large the store has to be so that it never runs empty.
      </div>
      <div style={{ display: "flex", gap: "8px 16px", flexWrap: "wrap", alignItems: "center" }}>
        <div role="group" aria-label="Which system's key rate" style={{ ...text, display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
          Protocol
          {(Object.keys(LINKS) as LinkId[]).map((k) => (
            <button key={k} type="button" aria-pressed={k === id} style={button(k === id)} onClick={() => setId(k)}>{LINKS[k].name}</button>
          ))}
          <span>{says}</span>
        </div>
        <label style={{ ...text, display: "flex", flexDirection: "column", gap: 2, flex: "1 1 220px", maxWidth: 420, minWidth: 0 }}>
          Demand: {percent} % of the link&apos;s mean rate
          <input type="range" min={DEMANDS[0]} max={DEMANDS[DEMANDS.length - 1]} step={1} value={percent}
                 aria-valuetext={`${percent} % of the mean rate`} onChange={(e) => setPercent(Number(e.target.value))} />
        </label>
      </div>
      <p role="status" data-key-store={id} style={{ fontSize: 14, color: colors.textPri, lineHeight: 1.5, margin: "10px 0" }}>{answer}</p>
      <Chart id={id} hours={hours} percent={percent} kept={kept} none={none} narrow={narrow} summary={`Hourly key rate of ${name} over the three weeks. ${answer}`} />
      <ul style={{ ...text, margin: "8px 0", paddingLeft: 16 }}>
        <li>The hourly means drawn here hide the short dips: from them alone the store would come out at {minutes(byTheHour)}{" "}
          with the gaps counted as kept. The answer above is over every reading.</li>
        <li>The record has {gaps} gaps, intervals longer than 1.5 times the usual {usual_interval_s} seconds; in{" "}
          {one_reading_missing} of them one reading is missing. It does not say what the link did in them, so both answers
          are given; counted as no key, they take {(lost * 100).toFixed(1)} % off the total, and off the mean rate that the
          demand is a share of.</li>
        <li>The published rates are relative to their mean, so the store is in minutes of the demand. For bits, multiply by 60
          and by the demand in bit/s.</li>
        <li>A link can also become slower and stay so. In 32 days on a link of Sweden&apos;s national network
          (<a href={month.url} target="_blank" rel="noreferrer" style={link}>data</a> of {month.article}), the rate fell after
          about eight days and did not come back. There, {percent} % of the mean rate would have needed a store of{" "}
          {span(month.store_min[percent - DEMANDS[0]])} of that demand. A store bridges dips; it does not replace key that a
          slower link no longer makes.</li>
        <li>Both systems were on the same route: {article.fibre_km.toFixed(1)} km of fibre, {article.loss_db_1550nm.toFixed(1)} dB at 1550 nm. The article
          gives the relative standard deviation of the key rate of {name} as ({sd[0]} ± {sd[1]}) %; over all readings published it is{" "}
          {relative_sd_percent} %. Its own rule for a store (Eq. 9) takes a fall to last the whole period. With its 24 hours and 95 %
          confidence, a demand of {percent} % would need {span(storeByRule(sd[0] / 100, percent / 100))} of that demand.</li>
        <li>The rates are what the two systems reported. For COW, <a href="https://arxiv.org/abs/2006.16891" target="_blank" rel="noreferrer" style={link}>arXiv:2006.16891</a>{" "}
          (2020) derived upper bounds and concluded that the implementations until then were not secure, so its rate here says how a
          link varies, not how much secure key it made.</li>
        <li>The store starts full, and key that does not fit is lost. Each rate is taken to hold since the reading before it.
          What happens between two readings is not in the data, and a real store also bridges the wait for the next key.</li>
      </ul>
      <ExportToolbar name="protocol-lab-key-store" animated={false} pngTargetSelector={`#${FIGURE_ID}`}
                     jsonProvider={() => ({ source: `${data.creators.join(", ")}, ${data.title}, ${data.publisher} (${data.year}), doi:${data.doi}, ${data.licence}`,
                       changes: data.changes, model: "this project's calculation on published measurements", protocol: name, demand_percent_of_mean: percent,
                       store_minutes_of_demand: { gaps_kept: kept.minutes, gaps_no_key: none.minutes } })}
                     csvProvider={() => DEMANDS.map((d) => {
                       const s = stores(id, d);
                       return { protocol: name, demand_percent_of_mean: d, store_min_gaps_kept: s.kept.minutes.toFixed(2), store_min_gaps_no_key: s.none.minutes.toFixed(2) };
                     })} />
      <div style={{ ...text, color: colors.textMute, marginTop: 8, overflowWrap: "anywhere" }}>
        Data: {data.creators.join(", ")}, <a href={data.url} target="_blank" rel="noreferrer" style={link}>{data.title}</a>,{" "}
        {data.publisher} ({data.year}), doi:{data.doi}, licensed{" "}
        <a href={data.licence_url} target="_blank" rel="noreferrer" style={link}>{data.licence}</a>. Changed: {data.changes}{" "}
        The article of the same name, with the fibre and the rule above, is {data.article.authors},{" "}
        <a href={`https://doi.org/${data.article.doi}`} target="_blank" rel="noreferrer" style={link}>{data.article.reference}</a>.
        The 32 days: {month.creators.join(", ")}, {month.title}, {month.publisher} ({month.year}), doi:{month.doi},{" "}
        {month.licence}; of it only the sums by the day and the stores are here. How a gap counts, and the store, are this project&apos;s
        calculation, not the authors&apos;.
      </div>
    </Panel>
  );
}

/** The hourly mean rate, the demand, and when the store is emptiest for each way of counting a gap. */
function Chart({ id, hours, percent, kept, none, narrow, summary }: {
  id: LinkId; hours: { t: number[]; made: number[] }; percent: number; kept: Store; none: Store; narrow: boolean; summary: string;
}) {
  // A narrower drawing on a phone, so that its text stays legible once scaled to the screen.
  const W = narrow ? 360 : 760, H = narrow ? 210 : 230, L = 46, R = 12, T = 10, B = 28;
  const font = narrow ? 12 : 11;
  const [low, top] = [0.4, 1.2];
  const end = hours.t[hours.t.length - 1];
  const x = (t: number) => L + (t / end) * (W - L - R);
  const y = (v: number) => T + ((top - v) / (top - low)) * (H - T - B);
  const points = hours.t.slice(1).map((t, i) =>
    `${x((t + hours.t[i]) / 2).toFixed(1)},${y((hours.made[i + 1] - hours.made[i]) / (t - hours.t[i])).toFixed(1)}`);
  const marks = [{ way: "kept", at: kept.to, color: colors.danger, dash: undefined }, { way: "none", at: none.to, color: colors.vpn, dash: "3 3" }];
  return (
    <figure style={{ margin: 0 }}>
      <ScrollRegion aria-label="The key rate over the three weeks, drawn"><div style={{ minWidth: narrow ? undefined : FIGURE_MIN_PX }}>
      <svg id={FIGURE_ID} viewBox={`0 -18 ${W} ${H + 18}`} width="100%" role="img" aria-label={summary}
           style={{ maxWidth: W, display: "block", background: colors.panelDark, borderRadius: 8 }}>
        <text x={W / 2} y={-3} textAnchor="middle" fontSize={12} fontWeight={600} fill={colors.warn}>{narrow ? "Published key rates; hourly means computed here" : "Published key rates of a real link (J. Weiss, CC BY 4.0); the hourly means are computed here"}</text>
        {[0.4, 0.6, 0.8, 1, 1.2].map((v) => (
          <g key={v}>
            <line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke={colors.border} />
            <text x={L - 6} y={y(v) + 4} fontSize={font} fill={colors.textSec} textAnchor="end">{`${Math.round(v * 100)} %`}</text>
          </g>
        ))}
        {[0, 7, 14, 20].map((d) => (
          <text key={d} x={x(d * 86400)} y={H - 9} fontSize={font} fill={colors.textSec} textAnchor={d ? "middle" : "start"}>
            {when(dateOf(id, d * 86400), false).replace(/(\w{3})\w*$/, "$1")}
          </text>
        ))}
        {/* From the floor up to 60 % only: a full line would cover the dip it marks. */}
        {marks.map((m) => <line key={m.way} data-emptiest={m.way} x1={x(m.at)} x2={x(m.at)} y1={y(0.6)} y2={H - B} stroke={m.color} strokeWidth={2} strokeDasharray={m.dash} />)}
        <polyline fill="none" stroke={colors.accent} strokeWidth={1.2} points={points.join(" ")} />
        <line data-demand x1={L} x2={W - R} y1={y(percent / 100)} y2={y(percent / 100)} stroke={colors.warn} strokeWidth={2} strokeDasharray="6 4" />
      </svg>
      </div></ScrollRegion>
      <figcaption style={{ ...text, display: "flex", flexWrap: "wrap", gap: "4px 14px", marginTop: 4 }}>
        <span><span aria-hidden="true" style={{ color: colors.accent }}>■</span> key rate, hourly mean, relative to the mean of the three weeks</span>
        <span><span aria-hidden="true" style={{ color: colors.warn }}>■</span> the demand (dashes)</span>
        <span><span aria-hidden="true" style={{ color: colors.danger }}>■</span> store emptiest, gaps kept: {when(dateOf(id, kept.to))} by the record&apos;s clock</span>
        <span><span aria-hidden="true" style={{ color: colors.vpn }}>■</span> store emptiest, no key in gaps (dots): {when(dateOf(id, none.to))}</span>
      </figcaption>
    </figure>
  );
}
