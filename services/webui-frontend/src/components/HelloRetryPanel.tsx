import { useEffect, useMemo, useRef, useState } from "react";
import { cell, colors } from "../lib/commonStyles";
import { useNarrowLayout } from "../lib/layout";
import { makeMlDsaChain } from "../lib/pki/build";
import { equalBytes, hex } from "../lib/pki/der";
import { RETRY_LANES, RETRY_ROWS, retrySteps } from "../lib/replay/retrySteps";
import {
  RETRY_GROUP_NAMES, RETRY_TAMPERS, retryCannotRun, retrySchedulesAgree, retryTamperApplies, runRetryHandshake, type ListedGroupName,
  type RetryGroupName, type RetryOffer, type RetryResult, type RetryTamperId,
} from "../lib/tls/helloRetryHandshake";
import Button from "./Button";
import Panel from "./Panel";
import ReplayControls from "./replay/ReplayControls";
import SequenceSvg from "./replay/SequenceSvg";
import { useReplay } from "./replay/useReplay";
import ScrollRegion from "./ScrollRegion";

/**
 * /tls: a TLS 1.3 handshake through a HelloRetryRequest, both ends in this tab (src/lib/tls/helloRetryHandshake.ts).
 * The client's first ClientHello carries no share for the group the server takes, the server asks for it, and the client
 * retries; the section shows the two ClientHellos, what the HelloRetryRequest is, and what changes in the transcript:
 * message_hash where the first ClientHello was, which the server here rebuilds from its cookie. The group choice above
 * it on the page can send a retry it found here (`request`), to be run with the lab's own keys. Nothing is sent.
 */

const NARROW_TABLE_MIN_PX = 560;
const FIGURE_MIN_PX = 600;
/** The dashed box of the figure: what CI checks of this code, and on what (docs/lab-diagrams-design.md section 2). */
const RETRY_CI = {
  title: "Checked in CI, not on this run",
  lines: ["Unit tests: RFC 8448 section 5, its", "transcript and every secret, byte for", "byte (4.4g.34). OpenSSL 3.5 (job",
    "tls-demo) retries with this code both", "ways, logs the same secrets and sends", "the same alerts (4.4g.36)"],
} as const;
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const short = (b: Uint8Array | undefined, n = 16) => (b ? `${hex(b.subarray(0, n))}${b.length > n ? "…" : ""}` : "—");
type FirstShare = RetryGroupName | "none";
const FIRST_SHARE_LABEL = (g: FirstShare) => (g === "none" ? "none (an empty key_share)" : g);
/** This section's own client: it lists every group the page runs, most preferred first, and sends one share or none. */
const ownOffer = (first: FirstShare): RetryOffer => ({ supportedGroups: RETRY_GROUP_NAMES, keyShares: first === "none" ? [] : [first] });

/** A retry the group choice found, to be run here with the lab's own keys. `n` changes with each press. */
export interface RetryRequest {
  offer: RetryOffer;
  group: ListedGroupName;
  /** The client and the server as the group choice names them. */
  label: string;
  n: number;
}

/** What a message carries, for the table: its key share, or what makes a HelloRetryRequest one. */
function carries(run: RetryResult, i: number): string {
  const s = run.sent[i];
  if (s.name === "HelloRetryRequest") {
    return i === 1 ? `the random that marks a HelloRetryRequest, key_share naming ${run.askedFor} alone, a ${run.cookie.length}-byte cookie`
      : "a second HelloRetryRequest, where a ServerHello belongs";
  }
  if (s.name === "ClientHello1" && !run.offer.keyShares.length) return "an empty key_share";
  const share = s.share ? `${s.share.length} bytes from byte ${s.share.offset}: ${s.share.parts.map((p) => `${p.length} of ${p.name}`).join(", then ")}` : "";
  if (s.name === "ClientHello1") return `key shares for ${run.offer.keyShares.join(", ")}; the first, ${share}`;
  if (s.name === "ClientHello2") return `one key share, ${share}; the cookie, copied`;
  return share;
}

export default function HelloRetryPanel({ request, onRun }: {
  request?: RetryRequest | null;
  /** Told of each run, and of how it was broken: the page logs and exports it. The same function for the page's life. */
  onRun?: (run: RetryResult, broken: RetryTamperId | null) => void;
}) {
  const narrow = useNarrowLayout();
  const chain = useMemo(() => makeMlDsaChain("ML-DSA-65", "ML-DSA-44"), []);
  const [first, setFirst] = useState<FirstShare>("x25519");
  const [askFor, setAskFor] = useState<RetryGroupName>("X25519MLKEM768");
  const [from, setFrom] = useState<RetryRequest | null>(null);
  const [broken, setBroken] = useState<RetryTamperId | null>(null);
  const [run, setRun] = useState(() => runRetryHandshake(ownOffer("x25519"), "X25519MLKEM768", chain, random));
  const section = useRef<HTMLDivElement>(null);
  useEffect(() => onRun?.(run, broken), [run]);

  function again(offer: RetryOffer, group: ListedGroupName, t: RetryTamperId | null) {
    const tamper = t && retryTamperApplies(RETRY_TAMPERS.find((x) => x.id === t)!, offer) ? t : null;
    setBroken(tamper);
    setRun(runRetryHandshake(offer, group, chain, random, tamper ?? undefined));
  }

  // A retry sent from the group choice: run it, and bring this section into view.
  useEffect(() => {
    if (!request || retryCannotRun(request.offer, request.group)) return;
    setFrom(request);
    again(request.offer, request.group, null);
    section.current?.scrollIntoView({ block: "start" });
    // `again` reads only what it is given and the chain, which does not change.
  }, [request?.n]);

  function chooseFirst(g: FirstShare) {
    const ask = g === askFor ? RETRY_GROUP_NAMES.find((x) => x !== g)! : askFor;
    setFirst(g);
    setAskFor(ask);
    setFrom(null);
    again(ownOffer(g), ask, broken);
  }

  function chooseAskFor(g: RetryGroupName) {
    // After a retry from the group choice every group is on offer here, the one of this client's first share too: move that share.
    const share = g === first ? RETRY_GROUP_NAMES.find((x) => x !== g)! : first;
    setFirst(share);
    setAskFor(g);
    setFrom(null);
    again(ownOffer(share), g, broken);
  }

  const offer = from ? from.offer : ownOffer(first);
  const group: ListedGroupName = from ? from.group : askFor;
  const steps = useMemo(() => retrySteps(run), [run]);
  const replay = useReplay(steps);
  const agree = retrySchedulesAgree(run);
  const schedule = run.client?.schedule;
  const failing = run.checks.filter((c) => !c.ok);
  const sameStart = !!run.transcriptToServerHello.client && !!run.transcriptToServerHello.server
    && equalBytes(run.transcriptToServerHello.client, run.transcriptToServerHello.server);

  const text = { fontSize: 12, color: colors.textSec };
  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const table = { borderCollapse: "collapse" as const, fontSize: 12, color: colors.textSec, width: "100%",
    minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined };
  const label = { ...text, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap" as const, minWidth: 0, maxWidth: "100%" };

  return (
    <div id="tls-retry" ref={section}>
      <Panel title="A handshake through a HelloRetryRequest, modelled in your browser" style={{ marginBottom: 12 }}>
        <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark, color: colors.textPri,
                                   borderRadius: 8, padding: "10px 12px", fontSize: 13, marginBottom: 12, lineHeight: 1.5 }}>
          <b>Modelled in your browser.</b> Both ends of this handshake run in this tab, with keys made here from fresh random
          bytes and kept nowhere; nothing is sent. The cookie&apos;s format is this page&apos;s own, and so is the alert its
          server sends where RFC 9846 names none. The record layer is left out here; the first tab has it.
        </div>

        <p style={{ ...text, marginTop: 0 }}>
          A server that takes a group the client sent no key share for answers with a HelloRetryRequest that names it, and
          the client sends its ClientHello again with one share, of that group (the message flow of RFC 9846 section 2.1,
          and the HelloRetryRequest of section 4.2.4). The transcript is not started again: the first ClientHello stays in
          it as message_hash, a synthetic message that carries its hash, followed by the HelloRetryRequest (the transcript
          hash of RFC 9846 section 4.1), so every secret and both Finished values still depend on the first ClientHello.
          That lets a server keep nothing between the two ClientHellos but a cookie holding that hash (RFC 9846 section
          4.3.2 describes such a cookie), which the server here does.
        </p>

        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
          <label style={label}>
            The client&apos;s first key share
            <select aria-label="The client's first key share" value={from ? "" : first} style={{ minWidth: 0, maxWidth: "100%" }}
                    onChange={(e) => chooseFirst(e.target.value as FirstShare)}>
              {from && <option value="" disabled>as the group choice has it</option>}
              {([...RETRY_GROUP_NAMES, "none"] as FirstShare[]).map((g) => <option key={g} value={g}>{FIRST_SHARE_LABEL(g)}</option>)}
            </select>
          </label>
          <label style={label}>
            The server asks for
            <select aria-label="The server asks for" value={from ? "" : askFor} style={{ minWidth: 0, maxWidth: "100%" }}
                    onChange={(e) => chooseAskFor(e.target.value as RetryGroupName)}>
              {from && <option value="" disabled>{from.group}</option>}
              {RETRY_GROUP_NAMES.map((g) => <option key={g} value={g} disabled={!from && g === first}>{g}</option>)}
            </select>
          </label>
          <Button onClick={() => again(offer, group, broken)}>Run the retried handshake again</Button>
        </div>
        <p style={{ ...text, color: colors.textMute, wordBreak: "break-word" }}>
          {from ? <>From the group choice above: {from.label}. </> : null}
          supported_groups: {run.offer.supportedGroups.join(", ")}; key_share: {run.offer.keyShares.length ? run.offer.keyShares.join(", ") : "empty"};
          the server takes {run.group}.{from ? " Either select here goes back to this section's own client." : ""}
        </p>

        <ReplayControls steps={steps} {...replay} what="the retried handshake" />
        <ScrollRegion aria-label="The retried handshake, drawn">
          <div style={{ minWidth: narrow ? FIGURE_MIN_PX : undefined }}>
            <SequenceSvg id="tls-retry-sequence" title={`The handshake retried to ${run.group}, step by step`} lanes={RETRY_LANES}
                         steps={steps} cursor={replay.state.cursor} sideTitle="At each end" sideRows={RETRY_ROWS} ci={RETRY_CI} />
          </div>
        </ScrollRegion>
        <p style={{ ...text, color: colors.textMute }}>
          Solid: what this tab computed on this run. Dashed: what CI checks of the same code, on inputs fixed in its tests,
          not on this run. A green cell is what that end has by the step shown.
        </p>
        {run.alert && (
          <div role="alert" style={{ border: `1px solid ${colors.danger}`, borderRadius: 8, padding: "8px 12px",
                                     marginBottom: 12, fontSize: 13, color: colors.textPri }}>
            The retried handshake stopped: the {run.alert.from} sent <b>{run.alert.alert}</b>. {run.alert.why}.
          </div>
        )}

        <ScrollRegion aria-label="The retried handshake's messages">
          <table style={table}>
            <thead><tr>{["From", "Message", "Bytes", "What it carries"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
            <tbody>
              {run.sent.map((s, i) => (
                <tr key={`${s.name}-${i}`}>
                  <td style={cell}>{s.from}</td>
                  <td style={cell}>{s.name}</td>
                  <td style={cell}>{s.bytes.length}</td>
                  <td style={{ ...cell, wordBreak: "break-word" }}>{carries(run, i)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>

        <h3 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 6px" }}>What the retry changes in the transcript</h3>
        <ScrollRegion aria-label="The start of each end's transcript">
          <table style={{ ...table, fontFamily: "monospace" }}>
            <thead><tr>{["", "Client", "Server"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
            <tbody>
              <tr>
                <td style={cell}>Hash(ClientHello1)</td>
                <td style={{ ...cell, overflowWrap: "anywhere" }}>{short(run.hashOfClientHello1)}, of the ClientHello it sent</td>
                <td style={{ ...cell, overflowWrap: "anywhere" }}>{short(run.cookie.subarray(0, 32))}, kept in its cookie</td>
              </tr>
              <tr>
                <td style={cell}>message_hash</td>
                <td style={{ ...cell, overflowWrap: "anywhere" }} colSpan={2}>
                  {hex(run.messageHash.subarray(0, 4))} then the hash: type 254, a length of 32, {run.messageHash.length} bytes in all
                </td>
              </tr>
              <tr>
                <td style={cell}>Where ClientHello1 was</td>
                <td style={cell}>{run.transcriptStart.client ?? "not reached"}</td>
                <td style={{ ...cell, color: run.transcriptStart.server === "ClientHello1 itself" ? colors.danger : undefined }}>
                  {run.transcriptStart.server ?? "not reached"}
                </td>
              </tr>
              <tr>
                <td style={cell}>Transcript hash to the ServerHello</td>
                <td style={{ ...cell, overflowWrap: "anywhere" }}>{short(run.transcriptToServerHello.client)}</td>
                <td style={{ ...cell, overflowWrap: "anywhere", color: run.transcriptToServerHello.server
                  ? (sameStart || !run.transcriptToServerHello.client ? colors.success : colors.danger) : undefined }}>
                  {short(run.transcriptToServerHello.server)}{run.transcriptToServerHello.server && run.transcriptToServerHello.client
                    ? (sameStart ? ", the client's" : ", not the client's") : ""}
                </td>
              </tr>
            </tbody>
          </table>
        </ScrollRegion>
        <p style={{ ...text, color: colors.textMute }}>
          The second ClientHello is the first without modification, except what RFC 9846 section 4.2.2 lists for a
          ClientHello sent after a HelloRetryRequest: the key share, the cookie, early_data removed, pre_shared_key updated,
          padding. That MUST is the client&apos;s. A server that still has the first ClientHello can compare the two, as
          this one does; one that keeps only a cookie cannot.
        </p>

        <p style={{ ...text, color: failing.length ? colors.danger : colors.success, overflowWrap: "anywhere" }}>
          {failing.length ? `${failing.length} of ${run.checks.length} checks fail: ${failing.map((c) => `${c.by}, ${c.name} (${c.detail})`).join("; ")}.`
            : `All ${run.checks.length} checks made pass, the client's and the server's.`}
        </p>
        <details>
          <summary style={{ fontSize: 12, color: colors.textSec, cursor: "pointer" }}>The {run.checks.length} checks, one by one</summary>
        <ScrollRegion aria-label="The checks of the retried handshake">
          <table style={table}>
            <thead><tr>{["By", "Check", "Result", "Detail"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
            <tbody>
              {run.checks.map((c, i) => (
                <tr key={`${i}/${c.name}`}>
                  <td style={cell}>{c.by}</td>
                  <td style={cell}>{c.name}</td>
                  <td style={{ ...cell, color: c.ok ? colors.success : colors.danger, whiteSpace: "nowrap" }}>{c.ok ? "passes" : "fails"}</td>
                  <td style={{ ...cell, wordBreak: "break-word" }}>{c.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
        </details>

        <h3 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 6px" }}>
          The key schedule after the retry{schedule ? (agree ? ", the same on both ends" : ", the ends disagree") : ""}
        </h3>
        {schedule && (
        <details>
          <summary style={{ fontSize: 12, color: colors.textSec, cursor: "pointer" }}>Its {schedule.steps.length} secrets, one by one</summary>
        <ScrollRegion aria-label="The retried handshake's key schedule">
          <table style={{ ...table, fontFamily: "monospace" }}>
            <thead><tr>{["Secret", "How", "Value (first 16 bytes)", "Server's"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
            <tbody>
              {schedule.steps.map((s, i) => {
                const theirs = run.server?.schedule?.steps[i];
                const same = !!theirs && equalBytes(s.value, theirs.value);
                return (
                  <tr key={`${s.name}-${i}`}>
                    <td style={{ ...cell, whiteSpace: "nowrap" }}>{s.name}</td>
                    <td style={{ ...cell, wordBreak: "break-word" }}>{s.how}</td>
                    <td style={{ ...cell, overflowWrap: "anywhere" }}>{short(s.value)}</td>
                    <td style={{ ...cell, color: same ? colors.success : colors.danger }}>{same ? "same" : "different"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </ScrollRegion>
        </details>
        )}
        {!schedule && <p style={{ ...text, color: colors.textMute }}>The schedule was not reached.</p>}
        {schedule && (
          <p style={{ ...text, color: colors.textMute }}>
            &quot;ClientHello...&quot; in each line is the transcript from its start: message_hash, the HelloRetryRequest and the
            second ClientHello. {agree ? "Both ends reached the same value at every step."
              : "The ends agree up to the Handshake Secret, which the transcript does not enter, and on nothing that it does."}
          </p>
        )}

        <h3 style={{ fontSize: 13, color: colors.textPri, margin: "12px 0 6px" }}>Break the retried handshake</h3>
        <p style={{ ...text, marginTop: 0 }}>
          Each button runs it again with one thing wrong. A second HelloRetryRequest stops the client with
          unexpected_message, and a retry for a group it already sent a key share for, or did not list, with illegal_parameter:
          RFC 9846 sections 4.2.4 and 4.3.8 name those alerts. A second ClientHello with a new random or two key shares, and a
          cookie the server did not make, stop the server; RFC 9846 names no alert there, and the page&apos;s server sends
          illegal_parameter, as OpenSSL 3.5 does in CI for the two key shares and the cookie (it takes the new random; row
          4.4g.36). A server that hashes the first ClientHello itself, where message_hash belongs, reaches other secrets: the
          client&apos;s check of the CertificateVerify is the first to stop it here, and its check of the Finished would too.
          Two buttons are off when the first ClientHello carries no key share.
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {RETRY_TAMPERS.map((t) => (
            <Button key={t.id} variant={broken === t.id ? "primary" : "secondary"} pressed={broken === t.id} onClick={() => again(offer, group, t.id)}
                    disabled={!retryTamperApplies(t, offer)}
                    title={retryTamperApplies(t, offer) ? undefined : "The first ClientHello carries no key share"}>
              {t.label}
            </Button>
          ))}
          <Button variant="ghost" onClick={() => again(offer, group, null)} disabled={!broken}>Put the retried handshake back</Button>
        </div>
        <p style={{ ...text, color: colors.textMute, marginBottom: 0 }}>
          The code behind this section reproduces RFC 8448 Section 5 byte for byte: its HelloRetryRequest and both
          ClientHellos, its transcript with message_hash, and every secret, key, IV and Finished value of the trace: row
          4.4g.34. OpenSSL 3.5 retries with it both ways in CI, as the server and as the client, with and without a cookie,
          and logs the secrets this code computes: row 4.4g.36. Not modelled: a HelloRetryRequest in a handshake with a PSK,
          whose binder covers the same transcript, and early data, which a retry ends.
        </p>
      </Panel>
    </div>
  );
}
