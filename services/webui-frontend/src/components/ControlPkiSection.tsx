import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import Button from "./Button";
import NodeSettingsPart from "./NodeSettingsPart";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import {
  accepted, CONTROL_PKI_ALG, controlRoute, REFERENCE_POINTS, relaysOf, reroutable, rerouteSteps, runControlPki,
  type ControlElement, type ControlPkiRun,
} from "../lib/sim/protocolLab/controlPki";
import { PRESETS, presetById } from "../lib/sim/protocolLab/publishedNetworks";

/**
 * /protocol-lab's "The certificates under a QKD network's control layer", after ITU-T X.1716: its reference points, a
 * hierarchy made in the tab, one relay's certificate revoked, and the controller's re-route; then what the controller
 * writes to each node of the route (NodeSettingsPart). The model, and which of it is this page's choice, is
 * lib/sim/protocolLab/controlPki.ts. Nothing is fetched.
 */

const NARROW_TABLE_MIN_PX = 640;
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.5 };
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
/** The one network of the five where a revoked relay can leave another route (controlPki.test.ts). */
const START = "tokyo-2010";

const SCHEME = { cryptographic: "cryptographic", either: "cryptographic, or implicit" } as const;
/** The first check a path fails, in words, or null when it passes them all. */
export function refusal(checks: ControlPkiRun["before"]): string | null {
  const c = checks.flat().find((x) => !x.ok);
  return c ? `the check "${c.name}" fails: ${c.detail}` : null;
}

export default function ControlPkiSection({ narrow }: { narrow: boolean }) {
  const [presetId, setPresetId] = useState(START);
  const preset = presetById(presetId);
  const [ends, setEnds] = useState(preset.defaultDemand);
  const [picked, setPicked] = useState("");
  const [run, setRun] = useState<{ key: string; made?: ControlPkiRun; error?: string } | null>(null);
  const counts = useMemo(() => PRESETS.map((p) => ({ title: p.meta.title, ...reroutable(p) })), []);

  const { from, to } = ends;
  const label = (id: string) => preset.nodes.find((n) => n.id === id)!.label;
  const names = (ids: readonly string[]) => ids.map(label).join(" > ");
  const route = controlRoute(preset, from, to);
  const relays = relaysOf(route);
  const relay = relays.includes(picked) ? picked : relays[0];
  // A run belongs to the choice it was made for: another choice shows none.
  const key = [presetId, from, to, relay].join("/");
  const current = run?.key === key ? run : null;
  const made = current?.made;

  const start = async () => {
    setRun({ key });
    await new Promise((r) => setTimeout(r)); // let "Working" paint: making the keys holds the tab for a moment
    const done = await runControlPki(preset, relay).then((m) => ({ key, made: m }), (e) => ({ key, error: (e as Error).message }));
    setRun((r) => (r?.key === key ? done : r));
  };

  const table = { borderCollapse: "collapse" as const, ...text, width: "100%", minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined };
  const field = { ...text, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap" as const, minWidth: 0, maxWidth: "100%" };
  const select = { minWidth: 0, maxWidth: "100%" };
  const node = (n: { id: string; label: string }) => <option key={n.id} value={n.id}>{n.label}</option>;
  const verdict = (ok: boolean, words: string) => <span style={{ color: ok ? colors.success : colors.danger }}>{words}</span>;
  const modules = (es: ControlElement[]) => {
    const n = es.filter((e) => accepted(e.checks)).length;
    return verdict(n === es.length, `${n} of ${es.length} pass`);
  };

  return (
    <Panel title="The certificates under a QKD network's control layer (a simulation in your browser)" style={{ marginBottom: 12 }}>
      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark, color: colors.textPri,
                                 borderRadius: 8, padding: "10px 12px", fontSize: 13, marginBottom: 10, lineHeight: 1.5 }}>
        <b>Simulation in your browser.</b> The parts of a QKD network also have to know whom they talk to: whoever could pose
        as the controller would choose which nodes see the key. ITU-T X.1716 (10/2024) lists the connections and what
        each side checks. Below, this page makes real certificates and a real revocation list for one of its published networks,
        and shows what happens when a relay&apos;s certificate is revoked. X.1716 names no algorithm and no certificate
        profile: the roles as assigned here, and {CONTROL_PKI_ALG}, are this page&apos;s choice.
      </div>

      <details style={text}>
        <summary>The connections of X.1716 Table 1: which two parts each joins, and who checks whom</summary>
        <ScrollRegion aria-label="The reference points of X.1716 Table 1">
          <table style={table}>
            <thead>
              <tr>{["Reference point", "Joins", "Who checks whom", "How", "Clause"].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {REFERENCE_POINTS.map((r) => (
                <tr key={r.points[0]} data-point={r.points[0]}>
                  <td style={{ ...cell, whiteSpace: "nowrap" }}>{r.points.join(", ")}</td>
                  <td style={cell}>{r.joins[0] === r.joins[1] ? `two ${r.joins[0]}s` : r.joins.join(" and ")}</td>
                  <td style={cell}>{r.checks ?? "--"}</td>
                  <td style={cell}>{[r.scheme && SCHEME[r.scheme], r.note].filter(Boolean).join("; ")}</td>
                  <td style={cell}>{r.clause}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
        <p style={text}>
          A KM is a node&apos;s key manager; inside it a KMA relays and stores key and a KSA supplies it. Where the check is
          cryptographic, X.1716 names TLS (with certificates, a pre-shared key or both) and SSH among the candidates. Implicit
          means that no protocol runs because the two parts are, for example, one program or sit in one protected node (clause
          9.2.1 and Appendix II). The table is in this page&apos;s words, not the Recommendation&apos;s.
        </p>
      </details>

      <h4 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 6px" }}>Revoke a relay&apos;s certificate</h4>
      <p style={{ ...text, marginTop: 0 }}>
        Here the QKDN manager is the root CA, the QKDN controller the one CA below it, and each node&apos;s KM and QKD modules
        the end entities the controller certifies. X.1716 (clause 8) also allows CAs in the KMs and the modules; the
        controller issues here because ITU-T Y.3804 (04/2025) clause 8.4 gives it that function. The certificates, the
        revocation list (CRL) and the checks are the code of <Link to="/ca">/ca</Link>, and the route is this page&apos;s own
        rule: fewest hops, then the best reported rate.
      </p>
      <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
        <label style={field}>Network
          <select aria-label="Network to certify" value={presetId} style={select}
                  onChange={(e) => { setPresetId(e.target.value); setEnds(presetById(e.target.value).defaultDemand); }}>
            {PRESETS.map((p) => <option key={p.meta.id} value={p.meta.id}>{p.meta.title}</option>)}
          </select>
        </label>
        <label style={field}>Between
          <select aria-label="First end node" value={from} style={select} onChange={(e) => setEnds({ from: e.target.value, to })}>
            {preset.nodes.filter((n) => n.id !== to).map(node)}
          </select>
        </label>
        <label style={field}>and
          <select aria-label="Second end node" value={to} style={select} onChange={(e) => setEnds({ from, to: e.target.value })}>
            {preset.nodes.filter((n) => n.id !== from).map(node)}
          </select>
        </label>
        {relay && (
          <label style={field}>Relay to revoke
            <select aria-label="Relay to revoke" value={relay} style={select} onChange={(e) => setPicked(e.target.value)}>
              {relays.map((id) => node({ id, label: label(id) }))}
            </select>
          </label>
        )}
        <Button onClick={start} disabled={!relay || (!!current && !made && !current.error)}>Issue the certificates, then revoke the relay&apos;s</Button>
      </div>
      <p style={text} data-control-route>
        {!route.chosen ? `No route of QKD links joins ${label(from)} and ${label(to)} on this network, so there is no relay to revoke.`
          : !relay ? `${label(from)} and ${label(to)} share a QKD link, so no node relays a key between them and there is no relay to revoke.`
            : `Route before the revocation: ${names(route.chosen.nodes)}.`}
      </p>
      <p aria-live="polite" data-control-pki-outcome style={{ ...text, overflowWrap: "anywhere",
                                                              color: made ? colors.danger : colors.textMute }}>
        {!relay ? "" : !current ? "Press the button to make the certificates."
          : current.error ? `The certificates could not be made: ${current.error}.`
            : !made ? "Working: making the keys, certificates and revocation lists."
              : `With the controller's CRL number ${made.crls[0].number}, ${label(relay)}'s KM certificate `
                + `${accepted(made.before) ? "passes every check" : `is refused: ${refusal(made.before)}`}. With CRL number ${made.crls[1].number} the controller refuses it on Ck: ${refusal(made.relay.checks)}.`}
      </p>

      {made && (
        <>
          <ScrollRegion aria-label="The certificates made for this network">
            <table style={{ ...table, minWidth: undefined }}>
              <thead>
                <tr>{["Held by", "Certificate", `Checked with CRL number ${made.crls[1].number}`].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
              </thead>
              <tbody>
                <tr><td style={cell}>QKDN manager</td><td style={cell}>root CA, signed by itself</td>
                  <td style={cell}>{verdict(accepted([made.relay.checks[0]]), "passes")}</td></tr>
                <tr><td style={cell}>QKDN controller</td><td style={cell}>issuing CA, signed by the manager</td>
                  <td style={cell}>{verdict(accepted([made.relay.checks[1]]), "passes")}</td></tr>
                {preset.nodes.map((n) => {
                  const mine = made.elements.filter((e) => e.node === n.id);
                  const km = mine.find((e) => e.kind === "KM")!;
                  const rest = mine.filter((e) => e.kind === "QKD module");
                  const ok = accepted(km.checks);
                  return (
                    <tr key={n.id} data-node={n.id} data-km={ok ? "accepted" : "refused"}>
                      <td style={cell}>{n.label}</td>
                      <td style={cell}>{["KM", rest.length ? `${rest.length} QKD module${rest.length === 1 ? "" : "s"}` : ""].filter(Boolean).join(", ")}, signed by the controller</td>
                      <td style={cell}>KM: {verdict(ok, ok ? "passes" : "revoked, refused")}{rest.length ? <>; modules: {modules(rest)}</> : null}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </ScrollRegion>
          <details style={{ ...text, margin: "8px 0" }}>
            <summary>Every check of {label(relay)}&apos;s KM certificate with CRL number {String(made.crls[1].number)}</summary>
            <ScrollRegion aria-label="The checks of the revoked certificate">
              <table style={table}>
                <thead><tr>{["Check", "Result", "Detail"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
                <tbody>
                  {made.relay.checks[2].map((c) => (
                    <tr key={c.name}>
                      <td style={cell}>{c.name}</td>
                      <td style={cell}>{verdict(c.ok, c.ok ? "passes" : "fails")}</td>
                      <td style={{ ...cell, overflowWrap: "anywhere" }}>{c.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollRegion>
          </details>
          <p style={{ ...text, marginBottom: 4 }}>
            What the controller does next, in the order and with the step numbers of the example in ITU-T Y.3805 (12/2021)
            clause 11.3.2:
          </p>
          <ul data-reroute style={{ ...text, margin: 0, paddingLeft: 16 }}>
            {rerouteSteps(preset, from, to, relay).map((s) => <li key={s.step}><b>Step {s.step}.</b> {s.text}</li>)}
          </ul>
          <p style={text}>
            Y.3805&apos;s examples of an alarm are a failed channel and a key rate under a threshold; counting a revoked
            certificate as one is this page&apos;s reading. The revoked relay&apos;s QKD modules keep valid certificates here, but
            its KM is what relays, so no route passes through the node.
          </p>
        </>
      )}

      <p style={text}>
        Another route is the exception. Over every pair of nodes and every relay on the pair&apos;s route, revoking the relay
        leaves another route in: {counts.map((c) => `${c.title}, ${c.relays ? `${c.another} of ${c.relays}` : "no pair needs a relay"}`).join("; ")}.
      </p>

      {route.chosen && relay && (
        <NodeSettingsPart key={route.chosen.nodes.join()} preset={preset} route={route.chosen} label={label} narrow={narrow} />
      )}

      <p style={{ ...text, marginBottom: 0 }}>
        What this does not show: a deployed network&apos;s practice, since this is a simulation in the browser and no published
        certificate profile of a QKD network was found. Nothing here claims to follow X.1716, Y.3804, Y.3805 or GS QKD 015.
      </p>
    </Panel>
  );
}
