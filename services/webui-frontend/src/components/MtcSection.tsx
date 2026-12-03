import { useEffect, useMemo, useRef, useState } from "react";
import type { MtcMade } from "../lib/cbom/cbom";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { downloadText } from "../lib/exporters";
import { decode, toPem } from "../lib/pki/der";
import { DRAFTS_DATE, MTC_DRAFT, TAI_DRAFT } from "../lib/pki/drafts";
import { readTbsCertificate, tbsLogEntryPem } from "../lib/pki/mtcCert";
import {
  advance, MTC_TAMPERS, newWorld, POLICIES, STALENESS, updateRelyingParty, view, withPolicy,
  type MtcTamperId, type PolicyId, type StalenessId, type World,
} from "../lib/pki/mtcScenario";
import { certificateWithProperties } from "../lib/pki/mtcSelect";
import { decodePattern, patternToText, taiToDotted } from "../lib/pki/tai";

/**
 * /ca's Merkle Tree Certificates section: a CA that certifies by signing subtrees of its issuance log, a site's
 * certificate in its two forms, a relying party that trusts landmarks only once it has updated, and the server's choice
 * between the two for the trust anchor IDs it is sent (the drafts lib/pki/drafts.ts names). The clock moves only when
 * the reader moves it: nothing here runs on a timer.
 * The model's code and its checks are lib/pki/mtc*.ts, held by checklist rows 4.4h.20 to 4.4h.26.
 */

const NARROW_TABLE_MIN_PX = 560;
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const MOVES = [
  { label: "Move the clock an hour", hours: 1 },
  { label: "Move the clock a day", hours: 24 },
  { label: "Move the clock a week", hours: 24 * 7 },
] as const;

const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const text = { fontSize: 12, color: colors.textSec };

export default function MtcSection({ narrow, onLog, onMade }: {
  narrow: boolean; onLog: (line: string) => void;
  /** The CA's certificate and the certificate the relying party accepted, for the page's CBOM; null while none is accepted. */
  onMade?: (made: MtcMade | null) => void;
}) {
  const [policy, setPolicy] = useState<PolicyId>("caAndOne");
  const [staleness, setStaleness] = useState<StalenessId>("day");
  const [tamper, setTamper] = useState<MtcTamperId | null>(null);
  const [world, setWorld] = useState<World>(() => newWorld("caAndOne", random));
  const [said, setSaid] = useState("The CA has issued the site's certificate and a first batch, standalone. No landmark yet.");
  const v = useMemo(() => view(world, staleness, tamper ?? undefined), [world, staleness, tamper]);
  const made = useRef(onMade);
  made.current = onMade;
  useEffect(() => {
    made.current?.(v.sent && v.verification?.ok ? { caCertificate: world.caCertificate, certificate: v.sent } : null);
  }, [v, world.caCertificate]);
  const say = (line: string) => {
    setSaid(line);
    onLog(`Merkle Tree Certificates: ${line}`);
  };
  const sizes = v.candidates.map((c) => ({ kind: c.kind, bytes: v.certificates.get(c)!.length }));
  const table = { borderCollapse: "collapse" as const, ...text, width: "100%", minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined };

  return (
    <>
      <Panel title="Merkle Tree Certificates, a model" style={{ marginBottom: 12 }}>
        <p style={{ ...text, marginTop: 0 }}>
          A Merkle Tree CA does not sign certificates one by one: it appends each to an issuance log, and it and other
          cosigners sign subtrees of the log. A standalone certificate carries its entry&apos;s inclusion proof and those
          cosignatures (three ML-DSA-44 signatures here). A landmark-relative certificate carries the proof alone, to a
          landmark subtree the relying party already trusts, and is sent only when the relying party says it trusts that
          landmark. This follows {MTC_DRAFT} and {TAI_DRAFT}, Internet-Drafts of {DRAFTS_DATE} that may still change;
          the clock starts at 2026-12-01 and moves only when you move it, and the keys are made in this tab and kept
          nowhere.
        </p>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
          <label style={{ ...text, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap" }}>
            Cosigner policy
            <select aria-label="Cosigner policy" value={policy} style={{ maxWidth: "100%" }} onChange={(e) => {
              const p = e.target.value as PolicyId;
              setPolicy(p);
              setWorld((w) => withPolicy(w, p));
              say(`the relying party now asks for ${POLICIES[p].label.toLowerCase()}.`);
            }}>
              {(Object.keys(POLICIES) as PolicyId[]).map((p) => <option key={p} value={p}>{POLICIES[p].label}</option>)}
            </select>
          </label>
          <label style={{ ...text, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap" }}>
            The relying party sends the CA ID alone after
            <select aria-label="Landmark state too old after" value={staleness} style={{ maxWidth: "100%" }} onChange={(e) => setStaleness(e.target.value as StalenessId)}>
              {(Object.keys(STALENESS) as StalenessId[]).map((s) => <option key={s} value={s}>{STALENESS[s].label}</option>)}
            </select>
            without an update
          </label>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
          {MOVES.map((m) => (
            <Button key={m.label} variant="secondary" onClick={() => {
              setWorld((w) => advance(w, m.hours));
              say(`the clock moved ${m.hours === 1 ? "an hour" : m.hours === 24 ? "a day" : "a week"}; the CA issued a batch and allocated a landmark.`);
            }}>{m.label}</Button>
          ))}
          <Button onClick={() => {
            const { world: w, note } = updateRelyingParty(world);
            setWorld(w);
            say(note);
          }}>Update the relying party&apos;s landmarks</Button>
          <Button variant="ghost" onClick={() => {
            setWorld(newWorld(policy, random));
            setTamper(null);
            say("a new CA, with new keys, has issued the site's certificate and a first batch, standalone.");
          }}>Begin again with a new CA</Button>
        </div>
        <p aria-live="polite" style={{ fontSize: 12, color: colors.textMute }}>
          {v.now.toISOString().slice(0, 16).replace("T", " ")} UTC, {v.treeSize.toString()} entries in the log: {said}
        </p>

        <ScrollRegion aria-label="Landmarks">
          <table style={table}>
            <thead><tr>{["Landmark", "Tree size", "Expires", "Active"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
            <tbody>
              {v.landmarks.length === 0 && <tr><td style={cell} colSpan={4}>None yet: the CA allocates one when the clock moves.</td></tr>}
              {v.landmarks.map((l) => (
                <tr key={l.number}>
                  <td style={cell}>{l.number}</td>
                  <td style={cell}>{l.treeSize.toString()}</td>
                  <td style={cell}>{l.expiry.toISOString().slice(0, 16).replace("T", " ")}</td>
                  <td style={{ ...cell, color: l.active ? colors.success : colors.textMute }}>{l.active ? "yes" : "no"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>

        <h4 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 4px" }}>What the relying party sends, and what the server picks</h4>
        <p style={{ ...text, margin: "0 0 4px" }}>
          It sends {v.requested.ids.join(", ")}: {v.requested.why}. {v.choice.reason.charAt(0).toUpperCase() + v.choice.reason.slice(1)}.
        </p>
        <ScrollRegion aria-label="The server's candidates">
          <table style={table}>
            <thead><tr>{["Certificate", "Trust anchor ID", "Group pattern", "Size", "Matches"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
            <tbody>
              {v.choice.trace.map(({ candidate, matched }) => (
                <tr key={candidate.kind}>
                  <td style={cell}>{candidate.kind}{candidate === v.choice.chosen ? " (sent)" : ""}</td>
                  <td style={cell}>{candidate.properties.id ? taiToDotted(candidate.properties.id) : ""}</td>
                  <td style={cell}>{(candidate.properties.groups ?? []).map((g) => patternToText(decodePattern(g) as never)).join(", ")}</td>
                  <td style={cell}>{sizes.find((s) => s.kind === candidate.kind)!.bytes} bytes</td>
                  <td style={{ ...cell, color: matched ? colors.success : colors.textMute }}>{matched ? `yes, by ${matched}` : "no"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>

        <h4 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 4px" }}>The relying party&apos;s checks of what it was sent (section 7.2)</h4>
        <ScrollRegion aria-label="Checks of the certificate sent">
          <table style={table}>
            <thead><tr>{["Step", "Result", "Detail"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
            <tbody>
              {(v.verification?.steps ?? []).map((s) => (
                <tr key={s.step}>
                  <td style={cell}>{s.step}</td>
                  <td style={{ ...cell, color: s.ok ? colors.success : colors.danger, whiteSpace: "nowrap" }}>{s.ok ? "passes" : "fails"}</td>
                  <td style={{ ...cell, wordBreak: "break-word" }}>{s.detail}</td>
                </tr>
              ))}
              {v.validNow !== null && (
                <tr>
                  <td style={cell}>and, apart from section 7.2, now is inside its validity</td>
                  <td style={{ ...cell, color: v.validNow ? colors.success : colors.danger }}>{v.validNow ? "passes" : "fails"}</td>
                  <td style={cell}>{v.validNow ? "within notBefore and notAfter" : "outside notBefore and notAfter: the site needs a new certificate"}</td>
                </tr>
              )}
            </tbody>
          </table>
        </ScrollRegion>

        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
          {v.sent && v.choice.chosen && (
            <Button variant="ghost" onClick={() => downloadText("ca-mtc-certificate", "pem", certificateWithProperties(v.choice.chosen!.properties, v.sent!))}>
              Save the certificate sent, with its properties, as PEM
            </Button>
          )}
          <Button variant="ghost" onClick={() => downloadText("ca-mtc-ca-certificate", "pem", toPem("CERTIFICATE", world.caCertificate))}>
            Save the CA certificate as PEM
          </Button>
          {v.sent && (
            <Button variant="ghost" onClick={() => downloadText("ca-mtc-log-entry", "pem", tbsLogEntryPem(readTbsCertificate(decode(v.sent!).children[0].raw).fields))}>
              Save the site&apos;s log entry as PEM
            </Button>
          )}
          <Button variant="ghost" onClick={() => downloadText("ca-mtc-landmarks", "txt", world.landmarks.format(world.now))}>
            Save the landmarks as text, in the format -08 defined
          </Button>
        </div>
      </Panel>

      <Panel title="Break the site's certificate" style={{ marginBottom: 12 }}>
        <p style={{ ...text, marginTop: 0 }}>
          Each button breaks the site&apos;s standalone certificate one way, and the relying party must stop at the step of
          section 7.2 that finds it. While it is broken the server holds only that certificate.
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {MTC_TAMPERS.map((t) => (
            <Button key={t.id} variant={tamper === t.id ? "primary" : "secondary"} onClick={() => {
              setTamper(t.id);
              say(`broke the standalone certificate: ${t.label.toLowerCase()}; expected to stop at step ${t.step.replace(".", "")}.`);
            }}>{t.label}</Button>
          ))}
          <Button variant="ghost" onClick={() => setTamper(null)} disabled={!tamper}>Put the certificate back</Button>
        </div>
      </Panel>
    </>
  );
}
