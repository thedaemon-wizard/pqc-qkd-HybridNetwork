import { useMemo, useState } from "react";
import ExportToolbar from "./ExportToolbar";
import FlowFigureSvg from "./FlowFigureSvg";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { colors } from "../lib/commonStyles";
import { FIGURE_MIN_PX } from "../lib/layout";
import { meaning, measured, offers, pairsFigure, pairSteps, SETTINGS, SETTINGS_RECORD, UPGRADE, type PairStep, type Setting, type Stage } from "../lib/vpn/settingsPairs";

export const SETTINGS_PAIRS_SVG_ID = "settings-pairs-svg";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px" } as const;
const link = { color: colors.accent } as const, code = { overflowWrap: "anywhere" } as const;
const TONE = { good: colors.success, weak: colors.warn, bad: colors.danger } as const;
const { settings, default_order: order, running } = SETTINGS_RECORD;

/** What stands under a proposal's name: the end of its line as written, or what the default holds. */
const written = (setting: Setting, stage: Stage, i: number) => {
  const p = (settings[setting][stage === "IKE" ? "proposals" : "esp_proposals"] ?? "default").split(", ")[i];
  return p === "default" ? `two, both ${order[0]} first of ${order.length}${stage === "tunnel" ? " or none" : ""}; no ML-KEM` : p.replace(/^aes256gcm16-(prfsha384-)?/, "\u2026-");
};

export function SettingsPairsFigure({ starts, answers, step, playing }: { starts: Setting; answers: Setting; step: PairStep | null; playing: boolean }) {
  const lines = Object.fromEntries((["IKE", "tunnel"] as const).flatMap((stage) => ([["Alice", starts], ["Bob", answers]] as const).flatMap(([who, s]) => offers(s, stage).map((o, i) => [`${who}, ${stage}:${o.name}`, written(s, stage, i)]))));
  return <FlowFigureSvg id={SETTINGS_PAIRS_SVG_ID} figure={pairsFigure(starts, answers, step)} lights={step?.lights ?? []} playing={playing} lines={lines}
                        caption="What two gateways agreed on, as recorded; not the running stack" label={`Alice's proposals on the left and Bob's on the right, for IKE above and for the tunnel below. ${step ? `${step.label}. ${step.text}` : "Nothing has been sent yet."}`} />;
}

/** `/vpn`: what two gateways agree on, for every pair of seven ways to write their proposals (checklist row 4.7.16). */
export default function SettingsPairsPanel() {
  const [starts, setStarts] = useState<Setting>("ML-KEM, then the default"), [answers, setAnswers] = useState<Setting>("the default, then ML-KEM");
  const steps = useMemo(() => pairSteps(starts, answers), [starts, answers]);
  const { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const outcome = measured(starts, answers), says = meaning(outcome);
  const kem = (s: string) => !!settings[s as Setting].proposals?.includes("mlkem"), both = SETTINGS_RECORD.pairs.filter((p) => kem(p.starts) && kem(p.answers)), used = both.filter((p) => p.ike?.includes("ML-KEM"));
  const cell = { padding: "4px 8px", border: `1px solid ${colors.border}`, textAlign: "left", verticalAlign: "top" } as const;
  const choose = (who: string, value: Setting, set: (s: Setting) => void) => (
    <div style={{ flex: "1 1 300px", minWidth: 0 }}>
      <label style={{ ...text, display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", margin: "0 0 4px" }}>{who}
        <select value={value} onChange={(e) => set(e.target.value as Setting)} style={{ minWidth: 0, maxWidth: "100%" }}>{SETTINGS.map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
      <div style={{ ...text, ...code }}>{(["proposals", "esp_proposals"] as const).map((k) => <div key={k}>{settings[value][k] ? <code>{k} = {settings[value][k]}</code> : <>no line <code>{k}</code></>}</div>)}</div>
    </div>);
  return (
    <Panel title="What two gateways agree on" style={{ marginTop: 16 }}>
      <p style={text}>
        A gateway is moved to ML-KEM by two lines of <code>swanctl.conf</code>: <code>proposals</code> for IKE, and <code>esp_proposals</code> for the tunnel&apos;s later keys. Here are seven ways to write them, and what two strongSwan {SETTINGS_RECORD.strongswan} gateways
        of the IPsec lane&apos;s image did with every pair, measured on {SETTINGS_RECORD.measured}. Of the {both.length} pairs in which both ends have ML-KEM for IKE, {used.length} use it.
      </p>
      <div style={{ display: "flex", gap: "0 24px", flexWrap: "wrap" }}>{choose("Alice, who starts:", starts, setStarts)}{choose("Bob, who answers:", answers, setAnswers)}</div>
      <p aria-live="polite" data-testid="settings-pair" style={{ ...text, fontSize: 13, color: colors.textPri, borderLeft: `4px solid ${TONE[says.tone]}`, paddingLeft: 10 }}>
        <b>IKE: {outcome.ike ?? "refused"}.{outcome.renewed && ` New keys for the tunnel: ${outcome.renewed[0] === "none" ? "without an exchange" : outcome.renewed[0]}.`}</b> {says.text}</p>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the choice" />
      <ScrollRegion aria-label="The two gateways' proposals, drawn">
        <div style={{ minWidth: FIGURE_MIN_PX }}><SettingsPairsFigure starts={starts} answers={answers} step={state.cursor < 0 ? null : steps[state.cursor]} playing={state.playing} /></div>
      </ScrollRegion>
      <ScrollRegion aria-label="What every pair agreed on">
        <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textPri, margin: "10px 0" }}>
          <caption style={{ ...text, textAlign: "left", margin: 0 }}>What every pair agreed on: Alice, who starts, by row, and Bob, who answers, by column. The pair chosen above is framed.</caption>
          <thead><tr><th scope="col" style={cell}>Alice starts with</th>{SETTINGS.map((s) => <th key={s} scope="col" style={{ ...cell, minWidth: 90, fontWeight: 400 }}>{s}</th>)}</tr></thead>
          <tbody>{SETTINGS.map((a) => (
            <tr key={a}><th scope="row" style={{ ...cell, fontWeight: 400 }}>{a}</th>{SETTINGS.map((b) => { const m = meaning(measured(a, b)), here = a === starts && b === answers; return (
              <td key={b} aria-current={here || undefined} style={{ ...cell, whiteSpace: "nowrap", color: TONE[m.tone], outline: here ? `2px solid ${colors.textPri}` : undefined, outlineOffset: -2 }}>{m.word}</td>); })}</tr>))}</tbody>
        </table>
      </ScrollRegion>
      <p style={{ ...text, margin: "8px 0 2px" }}>One way through the table from the default to ML-KEM required, one gateway at a time. Every step has a tunnel that gets new keys, whoever starts, once the tunnel has been ended and started again:</p>
      <ol style={{ ...text, paddingLeft: 22 }}>{UPGRADE.slice(1).map(([a, b], i) => <li key={i}>{a === UPGRADE[i][0] ? `Bob: ${b}` : `Alice: ${a}`}. Between the two then: {meaning(measured(a, b)).word}.</li>)}</ol>
      <p style={text}>A tunnel that is up keeps the lines it was made with. One made with {running.made_with} stayed on it after both ends had loaded &ldquo;ML-KEM required&rdquo;: its new keys came from {running.tunnel}, and IKE&apos;s too. Ended and started again (<code>swanctl --terminate</code>, then <code>--initiate</code>) it had {running.made_again}.{" "}
        <code>swanctl --load-all</code> does so by itself only on a gateway whose own lines have changed, and only with <code>start</code> in its own <code>start_action</code>.</p>
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>&ldquo;Refused&rdquo;: no tunnel. &ldquo;Ends&rdquo;: a tunnel whose first new keys are refused. &ldquo;ML-KEM, then P-256&rdquo;: IKE uses ML-KEM, and the tunnel&apos;s new keys P-256.</li>
        <li>&ldquo;X25519 in IKE alone&rdquo; stands for a gateway set up before ML-KEM, with no exchange for the tunnel&apos;s new keys. &ldquo;ML-KEM, then the default&rdquo; goes with it, because the default also allows new keys without an exchange, as long as the default covers its ciphers and groups: SHA-2, and MODP-2048 or better. &ldquo;ML-KEM or without it&rdquo; does not:
          its line for the tunnel still asks for X25519, so the two connect, and the tunnel ends at its first new keys.</li>
        <li>Bob goes through his own proposals in his order (<code>charon.prefer_configured_proposals</code>, on by default) and takes the first that fits one of hers. Her order counts where one of his fits several of hers: &ldquo;ML-KEM or without it&rdquo; takes the first of them.
          In each of the {both.length - used.length} pairs that have ML-KEM on both ends and do not use it, an end lists the default before it.</li>
        <li>New keys are negotiated by the same rule, for the tunnel and, by default after about four hours, for IKE itself, and whoever asks for them is then the one who starts. Every pair was measured with either end asking. It matters for one: between &ldquo;ML-KEM, then the default&rdquo;
          and &ldquo;the default, then ML-KEM&rdquo; a connection can go from P-256 to ML-KEM and back. What follows an ML-KEM exchange stays protected by it, because new keys also take in the old secret; what was sent before is not.</li>
        <li>What a connection uses is in <code>swanctl --list-sas</code>: <code>KE1_ML_KEM_768</code> on IKE&apos;s line, and after the first new keys on the tunnel&apos;s. IKE&apos;s line shows its latest exchange, not its first.</li>
        <li>The default is two proposals, one of them for combined-mode ciphers. Both have the same key exchanges, so they are drawn as one here; charon&apos;s log lists more comparisons and can name the cipher.</li>
        <li>Both ends must also share the cipher and the first exchange. The lane above requires ML-KEM-768 after P-256, so it and &ldquo;ML-KEM required&rdquo; as written here would refuse each other. These connections have a pre-shared key and no PPK, which the lane has.</li>
        <li>Twenty-three of the pairs are in the tables of the <a href="https://github.com/pkic/cbom/tree/main/drafts/strongswan-lifecycle" target="_blank" rel="noreferrer" style={link}>strongSwan example of the PKI Consortium&apos;s CBOM working group</a> (a working draft), with the same results.
          strongSwan&apos;s manual describes both lines under <a href="https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html" target="_blank" rel="noreferrer" style={link}>swanctl.conf</a>.</li>
      </ul>
      <ExportToolbar name="vpn-settings-pairs" pngTargetSelector={`#${SETTINGS_PAIRS_SVG_ID}`} csvProvider={() => SETTINGS_RECORD.pairs.map((p) => ({ alice_starts: p.starts, bob_answers: p.answers, ike: p.ike ?? "refused", new_keys_alice_asks: p.renewed?.[0] ?? "", new_keys_bob_asks: p.renewed?.[1] ?? "", new_ike_keys_alice_asks: p.ike_renewed?.[0] ?? "", new_ike_keys_bob_asks: p.ike_renewed?.[1] ?? "" }))}
                     jsonProvider={() => ({ shown: { starts, answers }, ...SETTINGS_RECORD })} />
    </Panel>
  );
}
