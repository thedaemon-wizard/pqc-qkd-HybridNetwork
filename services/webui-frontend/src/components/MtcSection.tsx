import { useEffect, useMemo, useRef, useState } from "react";
import type { MtcMade } from "../lib/cbom/cbom";
import Button from "./Button";
import { CryptrecLine } from "./CryptrecTable2";
import MtcNotePanel from "./MtcNotePanel";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { downloadText } from "../lib/exporters";
import { setByName } from "../lib/pki/build";
import { decode, hex, toPem } from "../lib/pki/der";
import { DRAFTS_DATE, MTC_DRAFT, TAI_DRAFT } from "../lib/pki/drafts";
import { COSIGNER_SETS, readTbsCertificate, tbsLogEntryPem, type CosignerSetName } from "../lib/pki/mtcCert";
import {
  advance, DEFAULT_COSIGNERS, DEFAULT_SETUP, DEFAULT_STALENESS, MTC_TAMPERS, newWorld, NO_MATCH, POLICIES, RENEW_AT, renewSite, REQUESTS,
  STALENESS, updateRelyingParty, view, withPolicy,
  type Attempt, type MtcTamperId, type NoMatchId, type PolicyId, type RequestId, type SiteKey, type StalenessId, type World,
} from "../lib/pki/mtcScenario";
import { cqrpProfile } from "../lib/pki/mtcCqrp";
import { certificateWithProperties } from "../lib/pki/mtcSelect";
import { decodePattern, patternToText, taiToDotted } from "../lib/pki/tai";

/**
 * /ca's Merkle Tree Certificates section: a CA that certifies by signing subtrees of its issuance log, a site's
 * certificate in its two forms, a relying party that trusts landmarks only once it has updated, and the server's choice
 * between the two for the trust anchor IDs it is sent (the drafts lib/pki/drafts.ts names). The site is the end entity of
 * /ca's hierarchy: its certificates carry that end entity's key, whichever of the 21 algorithms it is, and a new end
 * entity (the hierarchy made again) starts the section again with its key. The reader picks the
 * cosigners' ML-DSA set, when the relying party's landmark state is too old, what it asks for and what the server does
 * when nothing matches; a failed connection is followed by TAI -08 section 5.6's recovery, and the site may renew its
 * certificate, the old one held beside the new (section 10.4). The clock moves only when the reader moves it: nothing
 * here runs on a timer.
 * The model's code and its checks are lib/pki/mtc*.ts, held by checklist rows 4.4h.20 to 4.4h.26, 4.4h.55 to 4.4h.59,
 * 4.4h.61, and, for the checkpoint as a signed note (MtcNotePanel), 4.4h.73, 4.4h.74, 4.4h.126 and
 * 4.4h.127.
 */

const NARROW_TABLE_MIN_PX = 560;
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const MOVES = [
  { label: "Move the clock an hour", hours: 1 },
  { label: "Move the clock a day", hours: 24 },
  { label: "Move the clock a week", hours: 24 * 7 },
] as const;

const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const text = { fontSize: 12, color: colors.textSec };
const minute = (d: Date) => d.toISOString().slice(0, 16).replace("T", " ");
const bytes = (n: number) => n.toLocaleString("en");

/** A connection's end, in the words of TAI -08 section 5.6. */
function outcomeText(a: Attempt): string {
  const o = a.outcome;
  switch (o.kind) {
    case "accepted": return `the relying party accepts the ${a.choice.chosen!.kind} certificate`;
    case "connection error": return `a connection error: ${o.why}`;
    case "untrusted certificate": return `an untrusted certificate: checking the ${a.choice.chosen!.kind} one, ${o.why.replace(/^it /, "the relying party ")}`;
    case "rejected": return `the ${a.choice.chosen!.kind} certificate chains to ${taiToDotted(o.anchor)}, which the relying party trusts, but ${o.why}: rejected`;
  }
}
/** A share of a lifetime as a whole percentage, the sign kept on the number's line. */
const percent = (share: number) => `${Math.round(share * 100)} %`;

export default function MtcSection({ narrow, endEntity, onLog, onMade, onChecked, onCosigners }: {
  narrow: boolean;
  /** The key of the hierarchy's end entity, which the site's certificates carry, and its algorithm's name. */
  endEntity: SiteKey;
  onLog: (line: string) => void;
  /** The CA's certificate and the certificate the relying party accepted, for the page's CBOM; null while none is accepted. */
  onMade?: (made: MtcMade | null) => void;
  /** What the relying party's checks gave, a refused certificate's too, and how it was broken if it was: for the page's files. */
  onChecked?: (r: { broken: string | null; checks: { name: string; ok: boolean; detail: string }[] }) => void;
  /** The cosigners' ML-DSA set, for the freshness model under the section. */
  onCosigners?: (set: CosignerSetName) => void;
}) {
  const [policy, setPolicy] = useState<PolicyId>("caAndOne");
  const [staleness, setStaleness] = useState<StalenessId>(DEFAULT_STALENESS);
  const [request, setRequest] = useState<RequestId>(DEFAULT_SETUP.request);
  const [noMatch, setNoMatch] = useState<NoMatchId>(DEFAULT_SETUP.noMatch);
  const [tamper, setTamper] = useState<MtcTamperId | null>(null);
  const [world, setWorld] = useState<World>(() => newWorld("caAndOne", random, DEFAULT_COSIGNERS, endEntity.spki));
  const [said, setSaid] = useState("The CA has issued the site's certificate and a first batch, standalone. No landmark yet.");
  const v = useMemo(() => view(world, staleness, tamper ?? undefined, { request, noMatch }), [world, staleness, tamper, request, noMatch]);
  const made = useRef(onMade);
  made.current = onMade;
  const cosigners = useRef(onCosigners);
  cosigners.current = onCosigners;
  useEffect(() => {
    made.current?.(v.sent && v.verification?.ok ? { caCertificate: world.caCertificate, certificate: v.sent } : null);
  }, [v, world.caCertificate]);
  const checked = useRef(onChecked);
  checked.current = onChecked;
  useEffect(() => {
    checked.current?.({ broken: tamper ? MTC_TAMPERS.find((t) => t.id === tamper)!.label : null,
      checks: [...(v.verification?.steps ?? []).map((s) => ({ name: s.step, ok: s.ok, detail: s.detail })),
        ...(v.validNow === null ? [] : [{ name: "now is inside its validity", ok: v.validNow, detail: "" }])] });
  }, [v, tamper]);
  useEffect(() => {
    cosigners.current?.(world.cosigners);
  }, [world.cosigners]);
  const say = (line: string) => {
    setSaid(line);
    onLog(`Merkle Tree Certificates: ${line}`);
  };
  // A new end entity, the hierarchy made again, starts the section again for its key, with the reader's choices kept. The
  // key the world was made for is kept beside it, so that the effect StrictMode runs twice on mount does nothing.
  const key = useMemo(() => hex(endEntity.spki), [endEntity.spki]);
  const madeFor = useRef(key);
  useEffect(() => {
    if (madeFor.current === key) return;
    madeFor.current = key;
    setWorld(newWorld(policy, random, world.cosigners, endEntity.spki));
    setTamper(null);
    say(`the hierarchy has a new end entity: a new CA has issued the site's certificate for its ${endEntity.algorithm} key, and a first batch, standalone.`);
  }, [key]); // eslint-disable-line react-hooks/exhaustive-deps
  const signature = setByName(world.cosigners).sigBytes;
  const several = v.site.filter((c) => c.held).length > 1;
  const newest = v.site[v.site.length - 1];
  const cqrp = useMemo(() => cqrpProfile(world.caCertificate, world.site[world.site.length - 1].standalone), [world]);
  const table = { borderCollapse: "collapse" as const, ...text, width: "100%", minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined };
  const field = { ...text, display: "flex", flexDirection: "column" as const, gap: 2, minWidth: narrow ? "100%" : 220, maxWidth: "100%" };
  const [first, retry] = v.attempts;

  return (
    <>
      <Panel title="Merkle Tree Certificates, a model" style={{ marginBottom: 12 }}>
        <p style={{ ...text, marginTop: 0 }}>
          A Merkle Tree CA does not sign certificates one by one: it appends each to an issuance log, and it and other
          cosigners sign subtrees of the log. A standalone certificate carries its entry&apos;s inclusion proof and those
          cosignatures (three {world.cosigners} signatures here, {bytes(signature)} bytes each). A landmark-relative
          certificate carries the proof alone, to a landmark subtree the relying party already trusts, and is sent only when
          the relying party says it trusts that landmark. The site is the hierarchy&apos;s end entity: its certificates carry
          the end entity&apos;s {endEntity.algorithm} key, {bytes(endEntity.spki.length)} bytes of SubjectPublicKeyInfo in
          every size below, and a new hierarchy starts this section again with its end entity&apos;s key.
          This follows {MTC_DRAFT} and {TAI_DRAFT}, Internet-Drafts of {DRAFTS_DATE} that may still change;
          the clock starts at 2026-12-01 and moves only when you move it, and the keys are made in this tab and kept
          nowhere.
        </p>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "flex-start" }}>
          <label style={field}>
            The cosigners sign with
            <select aria-label="Cosigner algorithm" value={world.cosigners} style={{ maxWidth: "100%" }} onChange={(e) => {
              const set = e.target.value as CosignerSetName;
              setWorld(newWorld(policy, random, set, endEntity.spki));
              setTamper(null);
              say(`a new CA whose cosigners sign with ${set} (a cosigner that changes its algorithm is a new cosigner, section 5.3.3) has issued the site's certificate and a first batch, standalone.`);
            }}>
              {COSIGNER_SETS.map((s) => <option key={s} value={s}>{s} ({bytes(setByName(s).sigBytes)}-byte signatures)</option>)}
            </select>
          </label>
          <label style={field}>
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
          <label style={field}>
            The relying party&apos;s landmark state is too old, and it sends the CA ID alone, once
            <select aria-label="Landmark state too old when" value={staleness} style={{ maxWidth: "100%" }} onChange={(e) => setStaleness(e.target.value as StalenessId)}>
              {(Object.keys(STALENESS) as StalenessId[]).map((s) => <option key={s} value={s}>{STALENESS[s].label}</option>)}
            </select>
          </label>
          <label style={field}>
            The relying party asks for
            <select aria-label="The relying party asks for" value={request} style={{ maxWidth: "100%" }} onChange={(e) => setRequest(e.target.value as RequestId)}>
              {(Object.keys(REQUESTS) as RequestId[]).map((r) => <option key={r} value={r}>{REQUESTS[r].label}</option>)}
            </select>
          </label>
          <label style={field}>
            When none of its certificates matches, the server
            <select aria-label="When nothing matches, the server" value={noMatch} style={{ maxWidth: "100%" }} onChange={(e) => setNoMatch(e.target.value as NoMatchId)}>
              {(Object.keys(NO_MATCH) as NoMatchId[]).map((n) => <option key={n} value={n}>{NO_MATCH[n].label}</option>)}
            </select>
          </label>
        </div>
        <CryptrecLine names={[world.cosigners]} />
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
          {MOVES.map((m) => (
            <Button key={m.label} variant="secondary" onClick={() => {
              // advance adds a batch to the CA's log, so it runs here, once a press, as renewSite does below: not in a state
              // updater, which StrictMode calls again in development when it replays the update in its second render (a
              // press queued behind another logged its batch twice there until 2026-12-04).
              setWorld(advance(world, m.hours));
              say(`the clock moved ${m.hours === 1 ? "an hour" : m.hours === 24 ? "a day" : "a week"}; the CA issued a batch and allocated a landmark.`);
            }}>{m.label}</Button>
          ))}
          <Button onClick={() => {
            const { world: w, note } = updateRelyingParty(world);
            setWorld(w);
            say(note);
          }}>Update the relying party&apos;s landmarks</Button>
          <Button variant="secondary" onClick={() => {
            setWorld(renewSite(world));
            setTamper(null);
            say(`the site renewed its certificate ${percent(newest.lifetimeUsed)} of the way through the last one's lifetime: the CA logged a new entry for the same key, the end entity's, and issued it standalone; the server keeps the old certificate until it expires (section 10.4).`);
          }}>Renew the site&apos;s certificate</Button>
          <Button variant="ghost" onClick={() => {
            setWorld(newWorld(policy, random, world.cosigners, endEntity.spki));
            setTamper(null);
            say("a new CA, with new keys, has issued the site's certificate and a first batch, standalone.");
          }}>Begin again with a new CA</Button>
        </div>
        <p aria-live="polite" style={{ fontSize: 12, color: colors.textMute }}>
          {minute(v.now)} UTC, {v.treeSize.toString()} entries in the log: {said}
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
                  <td style={cell}>{minute(l.expiry)}</td>
                  <td style={{ ...cell, color: l.active ? colors.success : colors.textMute }}>{l.active ? "yes" : "no"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>

        <h4 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 4px" }}>The site&apos;s certificates (section 10.4)</h4>
        <p style={{ ...text, margin: "0 0 4px" }}>
          The site renews for the same key: the CA logs a new entry and issues it standalone at once, and its landmark-relative
          form waits for the next landmark. The draft recommends renewing around {percent(RENEW_AT)} of the way through the
          previous certificate&apos;s lifetime, and keeping the old certificate until it expires; the newest is
          now {percent(newest.lifetimeUsed)} through.
        </p>
        <ScrollRegion aria-label="The site's certificates">
          <table style={table}>
            <thead><tr>{["Certificate", "Log entry", "Valid from", "Valid until", "Lifetime gone", "Held by the server"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
            <tbody>
              {v.site.map((c) => (
                <tr key={c.number}>
                  <td style={cell}>{c.number}</td>
                  <td style={cell}>{c.index.toString()}</td>
                  <td style={cell}>{minute(c.notBefore)}</td>
                  <td style={cell}>{minute(c.notAfter)}</td>
                  <td style={cell}>{percent(c.lifetimeUsed)}</td>
                  <td style={{ ...cell, color: c.held ? colors.success : colors.textMute }}>{c.held ? "yes" : "no: it has expired"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>

        <h4 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 4px" }}>Beside Chrome&apos;s Quantum-resistant Root Program Policy v1.0.0</h4>
        <p style={{ ...text, margin: "0 0 4px" }}>
          The policy of 4 December 2026 says what Chrome asks of an MTC CA trusted by default: in its section 2.4.3, the cosigner
          certificate&apos;s key and key usage, and a Subscriber TLS server certificate&apos;s key and extensions. This CA is a model in
          no root program, so each row says where this run meets the policy and where the model differs, not whether it
          conforms. The policy also asks CAs to take up new MTC lint rules within 60 days of their release.
        </p>
        <ScrollRegion aria-label="Beside Chrome's quantum-resistant root program policy">
          <table style={table}>
            <thead><tr>{["Certificate", "The policy asks for", "This run", ""].map((x, k) => <th key={k} style={head}>{x}</th>)}</tr></thead>
            <tbody>
              {cqrp.map((r) => (
                <tr key={r.rule}>
                  <td style={cell}>{r.of}</td>
                  <td style={cell}>{r.rule}</td>
                  <td style={cell}>{r.detail}</td>
                  <td style={{ ...cell, color: r.ok ? colors.success : colors.warn }}>{r.ok ? "meets" : "differs"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>

        <h4 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 4px" }}>What the relying party sends, and what the server picks</h4>
        <p style={{ ...text, margin: "0 0 4px" }}>
          It sends {v.requested.ids.length ? v.requested.ids.join(", ") : "no ID"}: {v.requested.why}. {v.choice.reason.charAt(0).toUpperCase() + v.choice.reason.slice(1)}.
        </p>
        <ScrollRegion aria-label="The server's candidates">
          <table style={table}>
            <thead><tr>{["Certificate", "Trust anchor ID", "Group pattern", "Size", "Cosignatures", "Matches"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
            <tbody>
              {v.rows.map(({ candidate, certificate, bytes: size, cosignatures }) => {
                const matched = v.choice.trace.find((t) => t.candidate === candidate)!.matched;
                return (
                  <tr key={`${candidate.kind}-${certificate}`}>
                    <td style={cell}>{candidate.kind}{several ? ` of certificate ${certificate}` : ""}{candidate === v.choice.chosen ? " (sent)" : ""}</td>
                    <td style={cell}>{candidate.properties.id ? taiToDotted(candidate.properties.id) : ""}</td>
                    <td style={cell}>{(candidate.properties.groups ?? []).map((g) => patternToText(decodePattern(g) as never)).join(", ")}</td>
                    <td style={cell}>{bytes(size)} bytes</td>
                    <td style={cell}>{!cosignatures ? "its MTCProof does not decode"
                      : cosignatures.count === 0 ? "none" : `${cosignatures.count}, ${bytes(cosignatures.bytes)} bytes`}</td>
                    <td style={{ ...cell, color: matched ? colors.success : colors.textMute }}>{matched ? `yes, by ${matched}` : "no"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </ScrollRegion>

        <h4 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 4px" }}>Recovery ({TAI_DRAFT} section 5.6)</h4>
        <p style={{ ...text, margin: "0 0 4px" }}>
          When the ClientHello carries trust_anchors, the server lists in its EncryptedExtensions the trust anchor IDs it has
          certificates for, in its order. After a connection error or a certificate it does not accept, the relying party
          looks there for an ID it trusts, and makes one new connection asking for that ID alone.
        </p>
        {/* Two columns of prose: they wrap at any width, so this table takes no minimum width of its own. */}
        <ScrollRegion aria-label="Recovery">
          <table style={{ ...table, minWidth: undefined }}>
            <thead><tr>{["Step", "What happened"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
            <tbody>
              <tr>
                <td style={cell}>The server&apos;s EncryptedExtensions</td>
                <td style={{ ...cell, wordBreak: "break-word" }}>{first.available ? `trust_anchors: ${first.available.join(", ")}, in the server's order` : "no trust_anchors"}</td>
              </tr>
              <tr>
                <td style={cell}>The first connection</td>
                <td style={{ ...cell, wordBreak: "break-word", color: first.outcome.kind === "accepted" ? colors.success : colors.danger }}>{outcomeText(first)}</td>
              </tr>
              <tr>
                <td style={cell}>The relying party</td>
                <td style={{ ...cell, wordBreak: "break-word" }}>{v.recovery
                  ? `It trusts ${v.trusted.join(", ")}; ${v.recovery.why}.`
                  : "It needs no recovery: the first connection succeeded."}</td>
              </tr>
              {retry && (
                <tr>
                  <td style={{ ...cell, wordBreak: "break-word" }}>A new connection, asking for {retry.requested.ids.join(", ")} alone</td>
                  <td style={{ ...cell, wordBreak: "break-word", color: retry.outcome.kind === "accepted" ? colors.success : colors.danger }}>
                    {retry.choice.reason.charAt(0).toUpperCase() + retry.choice.reason.slice(1)}; {outcomeText(retry)}
                    {retry.outcome.kind === "accepted" ? "." : ". A client retries at most once, so the error goes to the application."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </ScrollRegion>

        <h4 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 4px" }}>
          The relying party&apos;s checks of what it was sent (section 7.2){retry ? ", on the new connection" : ""}
        </h4>
        <ScrollRegion aria-label="Checks of the certificate sent">
          <table style={table}>
            <thead><tr>{["Step", "Result", "Detail"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
            <tbody>
              {!v.sent && <tr><td style={cell} colSpan={3}>No certificate was sent: the server ended the handshake.</td></tr>}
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
          {v.sent && v.last.choice.chosen && (
            <Button variant="ghost" onClick={() => downloadText("ca-mtc-certificate", "pem", certificateWithProperties(v.last.choice.chosen!.properties, v.sent!))}>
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
            Save the landmarks as text, in mtc-tlog v0.2.0&apos;s format (-08&apos;s)
          </Button>
        </div>
      </Panel>

      <Panel title="Break the site's certificate" style={{ marginBottom: 12 }}>
        <p style={{ ...text, marginTop: 0 }}>
          Each button breaks the site&apos;s newest standalone certificate one way, and the relying party must stop at the step
          of section 7.2 that finds it. While it is broken the server holds only that certificate.
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {MTC_TAMPERS.map((t) => (
            <Button key={t.id} variant={tamper === t.id ? "primary" : "secondary"} pressed={tamper === t.id} onClick={() => {
              setTamper(t.id);
              say(`broke the standalone certificate: ${t.label.toLowerCase()}; expected to stop at step ${t.step.replace(".", "")}.`);
            }}>{t.label}</Button>
          ))}
          <Button variant="ghost" onClick={() => { setTamper(null); say("put the standalone certificate back."); }} disabled={!tamper}>Put the certificate back</Button>
        </div>
      </Panel>

      <MtcNotePanel world={world} />
    </>
  );
}
