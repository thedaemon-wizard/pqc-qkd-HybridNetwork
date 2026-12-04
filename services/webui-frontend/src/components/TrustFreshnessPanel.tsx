import { useMemo, useState } from "react";
import Panel from "./Panel";
import { colors } from "../lib/commonStyles";
import { MTC_DRAFT } from "../lib/pki/drafts";
import { type CosignerSetName } from "../lib/pki/mtcCert";
import { WITNESS_IDS } from "../lib/pki/mtcScenario";
import {
  BEHAVIOURS, DAY, DEFAULT_CHOICE, FETCH_PERIODS, FRESH_EVENTS, HORIZON, HOUR, MAX_AGES, OFFLINE_LENGTHS, OFFLINE_SHARES,
  OUTAGES, RELYING_PARTIES, simulateFreshness, standaloneCost, STEP,
  type FreshnessChoice, type FreshnessPoint,
} from "../lib/pki/trustFreshness";

/**
 * /ca's relying-party freshness dial, under the Merkle Tree Certificates section: how long a population of relying
 * parties takes to reflect a change at the source, and what that does to verifications under fail-open and
 * fail-closed. A model with the numbers the reader picks (lib/pki/trustFreshness.ts, checklist row 4.4h.54): nothing
 * is measured, nothing runs on a timer and nothing is fetched. What a standalone certificate costs is said in the
 * cosigners' ML-DSA set the section above uses, which the page passes down (checklist row 4.4h.55).
 */

/** The section's standalone certificate carries a cosignature from the CA cosigner and from each witness. */
const COSIGNATURES = 1 + WITNESS_IDS.length;
const text = { fontSize: 12, color: colors.textSec };
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };

/** A duration for people: minutes, hours or days. */
function duration(seconds: number | null): string {
  if (seconds === null) return "after the two weeks shown";
  if (seconds < HOUR) return `${Math.round(seconds / 60)} min`;
  if (seconds < 2 * DAY) return `${(seconds / HOUR).toFixed(1)} h`;
  return `${(seconds / DAY).toFixed(1)} days`;
}

const percent = (share: number) => `${(share * 100).toFixed(1)} %`;

type Line = { key: keyof Omit<FreshnessPoint, "t">; label: string; color: string; dash?: string };

function linesFor(choice: FreshnessChoice): Line[] {
  if (choice.event === "landmark") {
    return [{ key: "standalone", label: "needs the standalone certificate (larger handshake)", color: colors.vpn }];
  }
  const lines: Line[] = [{ key: "stale", label: "still stale", color: colors.accent, dash: "4 3" },
    { key: "wrong", label: "wrong verdict: the distrusted CA's certificate still verifies", color: colors.danger }];
  if (choice.behaviour === "closed") lines.push({ key: "unable", label: "cannot verify: state older than its maximum age", color: colors.warn });
  return lines;
}

function Chart({ series, lines, summary, narrow, note }: { series: FreshnessPoint[]; lines: Line[]; summary: string; narrow: boolean; note?: string }) {
  // A narrower drawing on a phone, so that its text stays legible once scaled to the screen.
  const W = narrow ? 360 : 640, H = narrow ? 200 : 220, L = 44, R = 12, T = 10, B = 30;
  const font = narrow ? 12 : 11;
  const days = narrow ? [0, 7, 14] : [0, 2, 4, 6, 8, 10, 12, 14];
  const x = (t: number) => L + (t / HORIZON) * (W - L - R);
  const y = (v: number) => T + (1 - v) * (H - T - B);
  // One point an hour is enough for the drawing; the table above uses every step.
  const every = HOUR / STEP;
  const points = series.filter((_, i) => i % every === 0);
  return (
    <figure style={{ margin: "8px 0 0" }}>
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label={summary} style={{ maxWidth: W, display: "block" }}>
        {[0, 0.25, 0.5, 0.75, 1].map((v) => (
          <g key={v}>
            <line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke={colors.border} />
            <text x={L - 6} y={y(v) + 4} fontSize={font} fill={colors.textMute} textAnchor="end">{`${v * 100} %`}</text>
          </g>
        ))}
        {days.map((d, i) => (
          <text key={d} x={x(d * DAY)} y={H - 10} fontSize={font} fill={colors.textMute}
            textAnchor={i === 0 ? "start" : i === days.length - 1 ? "end" : "middle"}>{`day ${d}`}</text>
        ))}
        {lines.map((l) => (
          <polyline key={l.key} fill="none" stroke={l.color} strokeWidth={2} strokeDasharray={l.dash}
            points={points.map((p) => `${x(p.t).toFixed(1)},${y(p[l.key]).toFixed(1)}`).join(" ")} />
        ))}
      </svg>
      <figcaption style={{ ...text, display: "flex", flexWrap: "wrap", gap: "4px 14px", marginTop: 4 }}>
        {lines.map((l) => (
          <span key={l.key}><span aria-hidden="true" style={{ color: l.color }}>■</span> {l.label}</span>
        ))}
        {note && <span>{note}</span>}
      </figcaption>
    </figure>
  );
}

export default function TrustFreshnessPanel({ narrow, cosigners = "ML-DSA-44" }: {
  narrow: boolean;
  /** The ML-DSA set the Merkle Tree Certificates section's cosigners sign with. */
  cosigners?: CosignerSetName;
}) {
  const [choice, setChoice] = useState<FreshnessChoice>(DEFAULT_CHOICE);
  const result = useMemo(() => simulateFreshness(choice), [choice]);
  const set = <K extends keyof FreshnessChoice>(k: K) => (e: { target: { value: string } }) =>
    setChoice((c) => ({ ...c, [k]: e.target.value as FreshnessChoice[K] }));
  const lines = linesFor(choice);
  const day1 = result.series[DAY / STEP];
  const summary = choice.event === "distrust"
    ? `After a day ${percent(day1.stale)} of the relying parties are still stale: ${percent(day1.wrong)} would still accept the distrusted CA's certificate` +
      (choice.behaviour === "closed" ? ` and ${percent(day1.unable)} cannot verify anything that depends on it.` : ".")
    : `After a day ${percent(day1.standalone)} of handshakes still need the standalone certificate.`;
  const select = (label: string, value: string, onChange: (e: { target: { value: string } }) => void, options: Record<string, { label: string }>) => (
    <label style={{ ...text, display: "flex", flexDirection: "column", gap: 2, minWidth: narrow ? "100%" : 200 }}>
      {label}
      <select aria-label={label} value={value} onChange={onChange} style={{ maxWidth: "100%" }}>
        {Object.entries(options).map(([k, o]) => <option key={k} value={k}>{o.label}</option>)}
      </select>
    </label>
  );
  return (
    <Panel title="How stale relying parties get: a population model" style={{ marginBottom: 12 }}>
      <p style={{ ...text, marginTop: 0 }}>
        A model, not measurements: {RELYING_PARTIES.toLocaleString("en")} relying parties with the numbers chosen here. At
        time 0 the change happens at the source, and each relying party reflects it at its first fetch that succeeds. The
        table gives the spread of those times, the tail included, since a mean would hide the devices that stay stale
        for days; the figure follows two weeks.
      </p>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10, marginBottom: 8 }}>
        {select("The change", choice.event, set("event"), FRESH_EVENTS)}
        {select("Each relying party fetches", choice.period, set("period"), FETCH_PERIODS)}
        {select("Offline around the change", choice.offlineShare, set("offlineShare"), OFFLINE_SHARES)}
        {select("Offline for", choice.offlineLength, set("offlineLength"), OFFLINE_LENGTHS)}
        {select("The publishing channel is down for", choice.outage, set("outage"), OUTAGES)}
        {select("When it cannot fetch", choice.behaviour, set("behaviour"), BEHAVIOURS)}
        {select("Maximum age of its state", choice.maxAge, set("maxAge"), MAX_AGES)}
      </div>
      <p style={text}>
        {choice.event === "distrust"
          ? "Until a relying party fetches the change, a certificate from the distrusted CA still verifies there. Fail-closed ends that once the relying party's state is older than its maximum age, and from then until a fetch succeeds it cannot verify anything that depends on that state: the outage becomes unavailability."
          : `A relying party that has not fetched the new landmark sends the IDs of an older one, or once its state is past its maximum age the CA ID alone (${MTC_DRAFT} section 8.2.1, as the model above does), and the server sends the standalone certificate it keeps as the fallback. With the cosigners chosen above, that certificate carries ${standaloneCost(cosigners, COSIGNATURES).words}, which a landmark-relative one does not. The handshake still completes, so here neither behaviour gives a wrong verdict or a refusal: staleness costs bytes.`}
      </p>
      <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, marginTop: 4 }}>
        <tbody>
          {([
            ["Median time to reflect the change", duration(result.median)],
            ["95th percentile", duration(result.p95)],
            ["99th percentile", duration(result.p99)],
            ["Still stale after a day", percent(result.staleAfterDay)],
            ["Still stale after a week", percent(result.staleAfterWeek)],
            ["Still stale at the end of the two weeks", percent(result.staleAtHorizon)],
          ] as const).map(([k, v]) => (
            <tr key={k}><td style={{ ...cell, color: colors.textPri }}>{k}</td><td style={{ ...cell, whiteSpace: "nowrap" }}>{v}</td></tr>
          ))}
        </tbody>
      </table>
      <Chart series={result.series} lines={lines} summary={summary} narrow={narrow}
        note={choice.event === "distrust" && choice.behaviour === "open" ? "Under fail-open every stale relying party gives the wrong verdict, so the two lines coincide." : undefined} />
      <p style={{ ...text, marginBottom: 0 }}>{summary}</p>
    </Panel>
  );
}
