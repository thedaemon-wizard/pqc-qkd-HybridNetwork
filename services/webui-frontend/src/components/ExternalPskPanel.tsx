import { useEffect, useMemo, useState } from "react";
import { cell, colors } from "../lib/commonStyles";
import { useNarrowLayout } from "../lib/layout";
import { equalBytes, hex } from "../lib/pki/der";
import { PSK_LANES, PSK_SCHEDULE_ROWS, pskSteps } from "../lib/replay/pskSteps";
import { HYBRIDS, sizesOf, type HybridName } from "../lib/tls/hybrid";
import { LAB_PSK_SENTENCE, labPsk } from "../lib/tls/psk";
import { consumeKey, liveKeys, pskOf, type PoolKey } from "../lib/sim/keyLab";
import { getKeyLabState, subscribeKeyLab, updateKeyLab } from "../lib/sim/keyLabStore";
import {
  eavesdropperLabel, eavesdroppers, ecdhNameOf, PSK_GROUPS, PSK_TAMPERS, pskSchedulesAgree, runPskHandshake, type PskHandshakeResult,
  type PskTamperId,
} from "../lib/tls/pskHandshake";
import Button from "./Button";
import Panel from "./Panel";
import ReplayControls from "./replay/ReplayControls";
import SequenceSvg from "./replay/SequenceSvg";
import { useReplay } from "./replay/useReplay";
import ScrollRegion from "./ScrollRegion";

/**
 * /tls: a TLS 1.3 handshake authenticated by an external PSK in psk_dhe_ke mode over a hybrid group of RFC 10024, both
 * ends in this tab (src/lib/tls/pskHandshake.ts). It shows where the PSK enters the key schedule (the Early Secret and
 * the binder), that every later secret depends on the PSK and on both halves of the hybrid secret, and who could compute
 * the client's application key with some of the three inputs and a guess for the rest. The PSK is the lab's fixed
 * configured value (src/lib/tls/psk.ts), printed here: nothing comes from a key manager and nothing is sent.
 */

const NARROW_TABLE_MIN_PX = 560;
const FIGURE_MIN_PX = 600;
/** The dashed box of the figure: what CI checks of this code, and on what (docs/lab-diagrams-design.md section 2). */
const PSK_CI = {
  title: "Checked in CI, not on this run",
  lines: ["Unit tests: RFC 8448 section 4's PSK,", "binder and schedule, byte for byte", "(4.4g.27). OpenSSL 3.5 (job tls-demo)",
    "takes the lab PSK over each hybrid,", "logs the same secrets and refuses", "the four broken ClientHellos (4.4g.28)"],
} as const;
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const short = (b: Uint8Array | undefined, n = 16) => (b ? `${hex(b.subarray(0, n))}${b.length > n ? "…" : ""}` : "—");

/**
 * What each secret of the schedule depends on, by its name and whether the Handshake Secret, where the hybrid secret
 * comes in, is before it in the schedule.
 */
function dependsOn(name: string, afterHybrid: boolean): string {
  if (!afterHybrid) return "the PSK";
  if (name === "Handshake Secret" || name === "derived" || name === "Main Secret") return "the PSK and the hybrid secret";
  if (name.includes("handshake_traffic")) return "the PSK, the hybrid secret, ClientHello...ServerHello";
  if (name === "resumption_secret") return "the PSK, the hybrid secret, ClientHello...client Finished";
  return "the PSK, the hybrid secret, ClientHello...server Finished";
}

/** The Key Lab's pool for this tab, read live: its keys are what /cv-qkd's run made. */
function useSyncKeyLab() {
  const [state, setState] = useState(getKeyLabState());
  useEffect(() => subscribeKeyLab(() => setState(getKeyLabState())), []);
  return state;
}

export default function ExternalPskPanel({ onRun }: {
  /** Told of each run, and of how it was broken: the page logs and exports it. The same function for the page's life. */
  onRun?: (run: PskHandshakeResult, broken: PskTamperId | null) => void;
}) {
  const narrow = useNarrowLayout();
  const [source, setSource] = useState<"lab" | "keylab">("lab");
  const [fromLab, setFromLab] = useState<PoolKey | null>(null);
  const [psk, setPsk] = useState(() => labPsk());
  const keylab = useSyncKeyLab();
  const [group, setGroup] = useState<HybridName>("X25519MLKEM768");
  const [broken, setBroken] = useState<PskTamperId | null>(null);
  const [run, setRun] = useState(() => runPskHandshake("X25519MLKEM768", psk, random));

  useEffect(() => onRun?.(run, broken), [run]);

  function again(g = group, t: PskTamperId | null = broken) {
    setRun(runPskHandshake(g, psk, random, t ?? undefined));
  }

  /** Switch the PSK's source: the lab's fixed test value, or one key taken from /cv-qkd's Key Lab. */
  function chooseSource(next: "lab" | "keylab") {
    if (next === "lab") {
      const p = labPsk();
      setSource("lab"); setFromLab(null); setPsk(p);
      setRun(runPskHandshake(group, p, random, broken ?? undefined));
      return;
    }
    const st = getKeyLabState();
    const got = consumeKey(st, st.last?.block ?? 0);
    if (!got.key) return;
    updateKeyLab(() => got.state);
    const p = pskOf(got.state, got.key);
    const taken = { identity: p.identity, key: p.key };
    setSource("keylab"); setFromLab(got.key); setPsk(taken);
    setRun(runPskHandshake(group, taken, random, broken ?? undefined));
  }

  const steps = useMemo(() => pskSteps(run), [run]);
  const replay = useReplay(steps);
  const agree = pskSchedulesAgree(run);
  const schedule = run.client?.schedule;
  const cases = useMemo(() => eavesdroppers(run, psk, random), [run, psk]);
  const ecdh = ecdhNameOf(run.group);
  const kem = HYBRIDS[run.group].kem.name;

  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const table = { borderCollapse: "collapse" as const, fontSize: 12, color: colors.textSec, width: "100%",
    minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined };
  const yes = (b: boolean) => <span style={{ color: b ? colors.danger : colors.success }}>{b ? "has it" : "guesses"}</span>;

  return (
    <Panel title="An external PSK with a hybrid group (psk_dhe_ke), modelled in your browser" style={{ marginBottom: 12 }}>
      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark, color: colors.textPri,
                                 borderRadius: 8, padding: "10px 12px", fontSize: 13, marginBottom: 12, lineHeight: 1.5 }}>
        <b>Modelled in your browser.</b> Both ends of this handshake run in this tab and nothing is sent. The PSK is
        either the lab&apos;s fixed configured value, printed below, which is public and protects nothing here, or one
        simulated key taken from /cv-qkd&apos;s Key Lab in this tab: derived from the run&apos;s seed, not a real key
        manager and not sent anywhere. A real external PSK is secret, made from at least 128 bits of entropy and known
        to one client and one server (RFC 9257 section 6).
      </div>

      <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
        <label style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap" }}>
          PSK source
          <select aria-label="PSK source" value={source}
                  onChange={(e) => chooseSource(e.target.value as "lab" | "keylab")}>
            <option value="lab">the lab&apos;s fixed test value</option>
            <option value="keylab" disabled={liveKeys(keylab, keylab.last?.block ?? 0).length === 0}>
              Key Lab: one key from /cv-qkd&apos;s run{fromLab ? ` (${fromLab.keyId})` : ""}
            </option>
          </select>
        </label>
        {source === "keylab" && fromLab && (
          <span style={{ fontSize: 12, color: colors.textSec }} data-psk-keylab={fromLab.keyId}>
            taken {fromLab.keyId} ({fromLab.bits} bits) from the Key Lab; the key itself is derived from the run&apos;s seed
          </span>
        )}
        {liveKeys(keylab, keylab.last?.block ?? 0).length === 0 && (
          <span style={{ fontSize: 12, color: colors.textMute }}>no Key Lab keys in this tab: run a block on /cv-qkd first</span>
        )}
      </div>

      <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
        TLS 1.3&apos;s key schedule has two inputs: a PSK, from which the Early Secret is extracted, and the asymmetric
        shared secret, here a hybrid&apos;s (the key schedule of RFC 9846 section 7.1; RFC 9954 section 3.3 draws the two
        together). In
        psk_dhe_ke mode both are used: the PSK authenticates the two ends, through the binder and the Finished messages, and
        the hybrid secret keeps the session keys secret if the PSK leaks later, as long as the hybrid secret itself is not
        broken (RFC 9846 Appendix F.1). The server sends no Certificate: without
        another specification an external PSK is not combined with certificates (RFC 9846 Appendix F.1; RFC 9973 is that
        specification, and is not modelled here).
      </p>
      <p style={{ fontSize: 12, color: colors.textSec, wordBreak: "break-word" }}>
        The PSK: identity <code>{new TextDecoder().decode(psk.identity)}</code>, key <code style={{ overflowWrap: "anywhere" }}>{hex(psk.key)}</code>,
        {" "}{source === "lab" ? <>the SHA-256 of &quot;{LAB_PSK_SENTENCE}&quot;</> : "taken from the Key Lab"}, used with SHA-256 and TLS_AES_128_GCM_SHA256.
      </p>

      <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
        <label style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap" }}>
          Group
          <select aria-label="PSK handshake group" value={group}
                  onChange={(e) => { const g = e.target.value as HybridName; setGroup(g); again(g); }}>
            {PSK_GROUPS.map((g) => <option key={g} value={g}>{g}</option>)}
          </select>
        </label>
        <Button onClick={() => again()}>Run the PSK handshake again</Button>
      </div>

      <ReplayControls steps={steps} {...replay} what="the PSK handshake" />
      <ScrollRegion aria-label="The PSK handshake, drawn">
        <div style={{ minWidth: narrow ? FIGURE_MIN_PX : undefined }}>
          <SequenceSvg id="tls-psk-sequence" title={`The PSK handshake over ${run.group}, step by step`} lanes={PSK_LANES}
                       steps={steps} cursor={replay.state.cursor} sideTitle="Key schedule, at each end"
                       sideRows={PSK_SCHEDULE_ROWS} ci={PSK_CI} />
        </div>
      </ScrollRegion>
      <p style={{ fontSize: 12, color: colors.textMute }}>
        Solid: what this tab computed on this run. Dashed: what CI checks of the same code, on inputs fixed in its tests,
        not on this run. A green cell is a secret that end has derived by the step shown.
      </p>
      {run.alert && (
        <div role="alert" style={{ border: `1px solid ${colors.danger}`, borderRadius: 8, padding: "8px 12px",
                                   marginBottom: 12, fontSize: 13, color: colors.textPri }}>
          The PSK handshake stopped: the {run.alert.from} sent <b>{run.alert.alert}</b>. {run.alert.why}.
        </div>
      )}

      <p style={{ fontSize: 12, color: colors.textSec }}>
        The binder: {run.binder.value.length} bytes, an HMAC with the binder key (label &quot;{run.binder.label}&quot;) over the
        first {run.binder.truncatedLength} bytes of the {run.sent[0].bytes.length}-byte ClientHello, everything before the
        binders (RFC 9846 section 4.3.11 and its PSK Binder subsection).
        {run.client ? <> The hybrid secret: {run.client.sharedSecret.length} bytes, the same on both ends
          ({sizesOf(run.group).sharedSecret} for {run.group}).</> : null}
      </p>

      <ScrollRegion aria-label="The PSK handshake's key schedule">
        <table style={{ ...table, fontFamily: "monospace" }}>
          <thead><tr>{["Secret", "How", "Depends on", "Value (first 16 bytes)", "Server's"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            {(schedule?.steps ?? []).map((s, i) => {
              const same = !!run.server?.schedule && equalBytes(s.value, run.server.schedule.steps[i].value);
              return (
                <tr key={`${s.name}-${i}`}>
                  <td style={{ ...cell, whiteSpace: "nowrap" }}>{s.name}</td>
                  <td style={{ ...cell, wordBreak: "break-word" }}>{s.how}</td>
                  <td style={{ ...cell, wordBreak: "break-word" }}>
                    {dependsOn(s.name, schedule!.steps.slice(0, i + 1).some((x) => x.name === "Handshake Secret"))}
                  </td>
                  <td style={{ ...cell, overflowWrap: "anywhere" }}>{short(s.value)}</td>
                  <td style={{ ...cell, color: same ? colors.success : colors.danger }}>{same ? "same" : "different"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </ScrollRegion>
      {!schedule && <p style={{ fontSize: 12, color: colors.textMute }}>The schedule was not reached.</p>}
      {schedule && <p style={{ fontSize: 12, color: colors.textMute }}>{agree ? "Both ends reached the same value at every step."
        : "The two ends disagree."}</p>}

      <h3 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 6px" }}>Who could compute the client&apos;s application key</h3>
      <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
        Each row recomputes the client&apos;s application traffic key from the inputs that party has, a guess for each it
        lacks, and this run&apos;s messages, all of them given in the clear. Only the row with all three reaches the key: a
        leaked PSK alone, or a broken ML-KEM alone, does not. This shows that each input changes the key; that a guess cannot
        do better rests on HKDF with HMAC-SHA-256 (RFC 9973 section 7 for the PSK, RFC 9954 section 6 for the hybrid secret),
        not on anything a page can run.
      </p>
      <ScrollRegion aria-label="Who could compute the client's application key">
        <table style={table}>
          <thead><tr>{["Who", "PSK", kem, ecdh, "Key they reach (first 8 bytes)", "The run's key?"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody>
            {cases.map((c) => (
              <tr key={c.id}>
                <td style={cell}>{eavesdropperLabel(c.id, ecdh)}</td>
                <td style={cell}>{yes(c.knows.psk)}</td>
                <td style={cell}>{yes(c.knows.kem)}</td>
                <td style={cell}>{yes(c.knows.ecdh)}</td>
                <td style={{ ...cell, fontFamily: "monospace", overflowWrap: "anywhere" }}>{short(c.key, 8)}</td>
                <td style={{ ...cell, color: c.same ? colors.danger : colors.success }}>{c.same ? "yes" : "no"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      {cases.length === 0 && <p style={{ fontSize: 12, color: colors.textMute }}>None: the handshake stopped before the client had a key.</p>}
      <p style={{ fontSize: 12, color: colors.textMute }}>
        What a PSK does not give: one PSK used for many connections links them all, so anyone who later has it and can
        break the hybrid secret can read every one of them (RFC 9973 section 7); and either holder of a PSK can pose as the
        other, which is why each PSK is for one client and one server (RFC 9257 section 4.1).
      </p>

      <h3 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 6px" }}>Break the PSK handshake</h3>
      <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
        Each button runs it again with one thing wrong; it must stop at the end, and with the alert, that RFC 9846 sections
        4.3.9 and 4.3.11 (psk_key_exchange_modes and pre_shared_key) name. The first four stop the server, as OpenSSL 3.5 stops in CI (row 4.4g.28); the last two are a
        server misbehaving, which the client must catch.
      </p>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
        {PSK_TAMPERS.map((t) => (
          <Button key={t.id} variant={broken === t.id ? "primary" : "secondary"} pressed={broken === t.id} onClick={() => { setBroken(t.id); again(group, t.id); }}>
            {t.label}
          </Button>
        ))}
        <Button variant="ghost" onClick={() => { setBroken(null); again(group, null); }} disabled={!broken}>Put the PSK handshake back</Button>
      </div>
      <p style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
        Not modelled: RFC 9973&apos;s certificate together with an external PSK (OpenSSL 3.5 does not implement it, so CI
        could not check it), RFC 9258&apos;s imported PSKs, resumption tickets and 0-RTT data.
      </p>
    </Panel>
  );
}
