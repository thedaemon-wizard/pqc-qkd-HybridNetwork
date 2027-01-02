import { useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import Button from "../components/Button";
import BrowserCryptoPanel from "../components/BrowserCryptoPanel";
import CbomPanel from "../components/CbomPanel";
import { CryptrecLine } from "../components/CryptrecTable2";
import E2eStepLink from "../components/E2eStepLink";
import ExportToolbar from "../components/ExportToolbar";
import ExternalPskPanel from "../components/ExternalPskPanel";
import BothEndsPanel from "../components/BothEndsPanel";
import FirstFlightPanel from "../components/FirstFlightPanel";
import GroupChoicePanel from "../components/GroupChoicePanel";
import HelloRetryPanel, { type RetryRequest } from "../components/HelloRetryPanel";
import ServerCertificatesPanel from "../components/ServerCertificatesPanel";
import ShippedMailPanel from "../components/ShippedMailPanel";
import ShippedPairsPanel from "../components/ShippedPairsPanel";
import TrustStoresPanel from "../components/TrustStoresPanel";
import OwnChainPanel from "../components/OwnChainPanel";
import PageHeader from "../components/PageHeader";
import Panel from "../components/Panel";
import ReplayControls from "../components/replay/ReplayControls";
import SequenceSvg from "../components/replay/SequenceSvg";
import TlsRecordPanel from "../components/TlsRecordPanel";
import { useReplay } from "../components/replay/useReplay";
import ScrollRegion from "../components/ScrollRegion";
import TabList, { TabPanel } from "../components/TabList";
import { tlsCbom } from "../lib/cbom/cbom";
import { cell, colors } from "../lib/commonStyles";
import { TLS_TABS, tabOf } from "../lib/labMap";
import { SHIPPED } from "../lib/tls/shippedPairs";
import { narrowColumns, useNarrowLayout, FIGURE_MIN_PX } from "../lib/layout";
import { makeMlDsaChain } from "../lib/pki/build";
import { equalBytes, hex } from "../lib/pki/der";
import { commonName, extendedKeyUsage, purposeName, readCertificate } from "../lib/pki/x509";
import { CLIENT_CERTIFICATES, makeClientPki, type ClientCertificateId } from "../lib/tls/clientAuth";
import {
  runHandshake, schedulesAgree, secondShareApplies, secondShareText, TAMPER_FOR, tamperApplies, TLS_TAMPERS, type HandshakeOptions, type HandshakeResult,
  type Sent, type TlsTamperId,
} from "../lib/tls/handshake";
import {
  RETRY_TAMPERS, retrySchedulesAgree, type RetryResult, type RetryTamperId,
} from "../lib/tls/helloRetryHandshake";
import { partsOf, type GroupName } from "../lib/tls/hybrid";
import { trafficKeys } from "../lib/tls/keySchedule";
import { readCertificateMessage, readCertificateRequest, SCHEME_OF } from "../lib/tls/messages";
import { PSK_TAMPERS, pskSchedulesAgree, type PskHandshakeResult, type PskTamperId } from "../lib/tls/pskHandshake";
import { TLS_LANES, TLS_SCHEDULE_ROWS, tlsSteps } from "../lib/replay/tlsSteps";

/**
 * TLS Lab: one TLS 1.3 handshake with both ends in this tab, over x25519 or one of
 * the three hybrids of RFC 10024, the server authenticated with an ML-DSA certificate
 * from /pki's library, the client too if the reader has the server ask for one, and the
 * key schedule of RFC 9846 section 7.1 computed by each end separately. The code behind it reproduces RFC 8448 Section 3 byte for
 * byte; the page does not load those vectors, it runs fresh keys. Its sections are in
 * tabs (TLS_TABS), all of them mounted: a retry, a PSK and every choice wait in a closed one.
 */

const NARROW_TABLE_MIN_PX = 560;
/** The figure keeps its text legible on a phone by scrolling inside its own box. */
/** The dashed box of the figure: what CI checks of this code, and on what (docs/lab-diagrams-design.md section 2). */
const TLS_CI = {
  title: "Checked in CI, not on this run",
  lines: ["Unit tests: RFC 8448 section 3,", "byte for byte (4.4g.1, 4.4g.58)", "OpenSSL 3.5 (job tls-demo): the same",
    "handshake secrets for each hybrid", "(4.4g.9), and the ML-DSA chains", "this code makes (4.4g.5)"],
} as const;
/** The figure of each tab that draws one: what the PNG, WebM and GIF show there. */
const FIGURES: Record<string, string | undefined> = { handshake: "#tls-sequence", retry: "#tls-retry-sequence", shipped: "#tls-shipped-lists", psk: "#tls-psk-sequence" };
const GROUP_NAMES: GroupName[] = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x25519"];
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
type SecondShare = "none" | NonNullable<HandshakeOptions["alsoX25519"]>;
/** The second key share the client may offer beside a hybrid's (row 4.4g.23). */
const SECOND_SHARE: Record<SecondShare, string> = {
  none: "no", independent: "from a key of its own", reused: "the hybrid's X25519 key, reused",
};
/** What a message carries besides its fields: a key share, the signature schemes asked for, or whose certificate for what purpose. */
function carries(s: Sent): string {
  if (s.share) {
    return `key share, ${s.share.length} bytes from byte ${s.share.offset}: ${s.share.parts.map((p) => `${p.length} of ${p.name}`).join(", then ")}${secondShareText(s)}`;
  }
  if (s.name === "CertificateRequest") {
    return `signature_algorithms: ${readCertificateRequest(s.bytes).map((x) => Object.keys(SCHEME_OF).find((n) => SCHEME_OF[n] === x)).join(", ")}`;
  }
  if (s.name !== "Certificate") return "";
  const [der] = readCertificateMessage(s.bytes);
  if (!der) return "no certificate";
  const cert = readCertificate(der);
  return `${commonName(cert.subject)}, issued by ${commonName(cert.issuer)}, ${extendedKeyUsage(cert)?.map(purposeName).join(", ") ?? "no extKeyUsage"}`;
}
const short = (b: Uint8Array | undefined, n = 16) => (b ? `${hex(b.subarray(0, n))}${b.length > n ? "…" : ""}` : "—");

export default function TlsLab() {
  const narrow = useNarrowLayout();
  const open = tabOf(TLS_TABS, useSearchParams()[0]);
  const shows = FIGURES[open.id];
  const chain = useMemo(() => makeMlDsaChain("ML-DSA-65", "ML-DSA-44"), []);
  const pki = useMemo(() => makeClientPki(new Date(), random), []);
  const [group, setGroup] = useState<GroupName>("X25519MLKEM768");
  const [broken, setBroken] = useState<TlsTamperId | null>(null);
  const [second, setSecond] = useState<SecondShare>("none");
  const [checks, setChecks] = useState(false);
  // What the client answers a CertificateRequest with; null where the server sends none.
  const [sends, setSends] = useState<ClientCertificateId | null>(null);
  const [run, setRun] = useState<HandshakeResult>(() => runHandshake("X25519MLKEM768", chain, random));
  const [log, setLog] = useState<string[]>(() => [`${new Date().toISOString()} ran a handshake over X25519MLKEM768`]);
  // A retry the group choice found, handed to the HelloRetryRequest section, which runs it with the lab's own keys.
  const [retry, setRetry] = useState<RetryRequest | null>(null);
  // The last run of each of the other two tabs, as the tab reports it, for the log and the JSON.
  const [retried, setRetried] = useState<{ run: RetryResult; broken: RetryTamperId | null } | null>(null);
  const [withPsk, setWithPsk] = useState<{ run: PskHandshakeResult; broken: PskTamperId | null } | null>(null);
  const note = (line: string) => setLog((l) => [...l, `${new Date().toISOString()} ${line}`]);

  function again(g = group, t: TlsTamperId | null = broken, sec: SecondShare = second, chk = checks, cert = sends) {
    const options: HandshakeOptions = { serverChecksIndependence: chk, ...(sec === "none" ? {} : { alsoX25519: sec }),
      ...(cert ? { clientAuth: { pki, sends: cert } } : {}) };
    const r = runHandshake(g, chain, random, t ?? undefined, options);
    setRun(r);
    note(`ran a handshake over ${g}${t ? `, broken: ${TLS_TAMPERS.find((x) => x.id === t)!.label}` : ""}`
      + (sec === "none" ? "" : `, also offering x25519 (${SECOND_SHARE[sec]})`) + (chk ? ", the server checking the shares are independent" : "")
      + (cert ? `, the server asking for the client's certificate (${CLIENT_CERTIFICATES.find((c) => c.id === cert)!.label})` : "")
      + ended(r.alert));
  }

  const ended = (alert?: { from: string; alert: string }) => (alert ? `; the ${alert.from} sent ${alert.alert}` : "; both ends finished");
  function retryRan(r: RetryResult, t: RetryTamperId | null) {
    setRetried({ run: r, broken: t });
    note(`ran a retried handshake, the server asking for ${r.askedFor}${t ? `, broken: ${RETRY_TAMPERS.find((x) => x.id === t)!.label}` : ""}${ended(r.alert)}`);
  }
  function pskRan(r: PskHandshakeResult, t: PskTamperId | null) {
    setWithPsk({ run: r, broken: t });
    note(`ran a handshake with the PSK ${r.identity} over ${r.group}${t ? `, broken: ${PSK_TAMPERS.find((x) => x.id === t)!.label}` : ""}${ended(r.alert)}`);
  }

  function choose(g: GroupName) {
    const t = broken && !tamperApplies(TLS_TAMPERS.find((x) => x.id === broken)!, g, sends) ? null : broken;
    const sec = second !== "none" && !secondShareApplies(g, second) ? "none" : second;
    setGroup(g);
    setBroken(t);
    setSecond(sec);
    again(g, t, sec);
  }

  function breakIt(t: TlsTamperId | null) {
    setBroken(t);
    again(group, t);
  }

  function offerSecond(sec: SecondShare) {
    setSecond(sec);
    again(group, broken, sec);
  }

  function serverChecks(chk: boolean) {
    setChecks(chk);
    again(group, broken, second, chk);
  }

  function clientSends(cert: ClientCertificateId | null) {
    const t = broken && !tamperApplies(TLS_TAMPERS.find((x) => x.id === broken)!, group, cert) ? null : broken;
    setSends(cert);
    setBroken(t);
    again(group, t, second, checks, cert);
  }

  const steps = useMemo(() => tlsSteps(run), [run]);
  const replay = useReplay(steps);
  const agree = schedulesAgree(run);
  // A CBOM describes a handshake that finished; one that stopped has none to describe.
  const cbom = useMemo(() => (run.alert ? undefined : tlsCbom(run, chain)), [run, chain]);
  const sameSecret = !!run.client && !!run.server && equalBytes(run.client.sharedSecret, run.server.sharedSecret);
  const schedule = run.client?.schedule;

  const sizes = (sent: Sent[]) => sent.map((s) => ({ from: s.from, message: s.name, bytes: s.bytes.length, key_share: s.share ?? null }));

  function json() {
    return {
      simulation: true, group, broken, also_x25519: second === "none" ? null : second, server_checks_independence: checks,
      client_certificate: sends, alert: run.alert ?? null,
      messages: sizes(run.sent),
      shared_secret: run.client ? { bytes: run.client.sharedSecret.length, same_on_both_ends: sameSecret,
        order: partsOf(run.group, "secret").map((p) => p.name), ml_kem: run.client.kem ? hex(run.client.kem) : null,
        ecdh: hex(run.client.ecdh) } : null,
      schedule: schedule?.steps.map((s) => ({ name: s.name, how: s.how, value: hex(s.value) })) ?? null,
      both_ends_agree: agree, client_checks: run.checks ?? null, server_checks: run.clientAuth?.checks ?? null,
      retried_handshake: retried && { supported_groups: retried.run.offer.supportedGroups, key_shares: retried.run.offer.keyShares,
        asked_for: retried.run.askedFor, broken: retried.broken, alert: retried.run.alert ?? null, messages: sizes(retried.run.sent),
        both_ends_agree: retrySchedulesAgree(retried.run), checks: retried.run.checks },
      psk_handshake: withPsk && { identity: withPsk.run.identity, group: withPsk.run.group, broken: withPsk.broken,
        alert: withPsk.run.alert ?? null, binder: hex(withPsk.run.binder.value), messages: sizes(withPsk.run.sent),
        both_ends_agree: pskSchedulesAgree(withPsk.run), checks: withPsk.run.checks },
    };
  }

  function csvRows() {
    return (schedule?.steps ?? []).map((s, i) => ({ group, broken: broken ?? "", step: i + 1, name: s.name, how: s.how, value: hex(s.value),
      server_agrees: !!run.server?.schedule && equalBytes(s.value, run.server.schedule.steps[i].value) }));
  }

  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const table = { borderCollapse: "collapse" as const, fontSize: 12, color: colors.textSec, width: "100%",
    minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined };
  const keyRows: [string, Uint8Array | undefined][] = schedule ? [
    ["server handshake", schedule.serverHandshakeTrafficSecret], ["client handshake", schedule.clientHandshakeTrafficSecret],
    ["server application", schedule.serverApplicationTrafficSecret], ["client application", schedule.clientApplicationTrafficSecret],
  ] : [];

  return (
    <div>
      <PageHeader
        title="TLS Lab (the TLS 1.3 key schedule with ML-KEM hybrids)"
        subtitle={<>One TLS 1.3 handshake, both ends in this browser: one of the three hybrids of RFC 10024 (X25519MLKEM768,
          SecP256r1MLKEM768, SecP384r1MLKEM1024), or x25519 alone, the
          server authenticated with an ML-DSA certificate made as /pki makes them, the client too if you have the server
          ask for one, and the key schedule of RFC 9846
          section 7.1 computed by each end on its own. In the other tabs, a handshake that goes through a HelloRetryRequest, and one
          that puts an external PSK and a hybrid in the same schedule. <E2eStepLink route="/tls" /></>}
      />

      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark,
                                 color: colors.textPri, borderRadius: 8, padding: "10px 12px",
                                 fontSize: 13, marginBottom: 12, lineHeight: 1.5 }}>
        <b>Simulation, not the running stack.</b> Both ends of the handshake run in this tab, with keys made here from
        fresh random bytes and kept nowhere; nothing is sent. The first tab also seals the messages and a line of data in
        TLS records and opens them at the other end; the other tabs show the messages before encryption, and &ldquo;Linux as shipped&rdquo; is a record of measurements. This page cannot tell which group your own
        connection to this site used: a browser gives a page no way to read it.
      </div>

      <div style={{ marginBottom: 12 }}>
        <ExportToolbar name="tls" figureName={`tls-${open.id}`} pngTargetSelector={shows ?? `#tls-panel-${open.id}`} animated={!!shows}
                       logProvider={() => log.join("\n")} jsonProvider={open.id === "shipped" ? () => ({ simulation: "no: measured in the container images of the systems and the runtimes", ...SHIPPED }) : json} csvProvider={open.id === "shipped" ? () => SHIPPED.pairs : csvRows} />
        <p style={{ fontSize: 12, color: colors.textMute, margin: "6px 0 0" }}>
          PNG, WebM and GIF save what the open tab draws; JSON saves the last handshake of each of the three tabs, and CSV the first
          tab&apos;s key schedule. On &ldquo;Linux as shipped&rdquo; JSON saves the whole record, and CSV its pairs.
        </p>
      </div>

      <TabList name="tls" label="TLS Lab" tabs={TLS_TABS} />

      <TabPanel name="tls" id="handshake" open={open}>
      <Panel title="Run a handshake" style={{ marginBottom: 12 }}>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
          <label style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap" }}>
            Group
            <select aria-label="Group" value={group} onChange={(e) => choose(e.target.value as GroupName)}>
              {GROUP_NAMES.map((g) => <option key={g} value={g}>{g}</option>)}
            </select>
          </label>
          <label style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap",
                          minWidth: 0, maxWidth: "100%" }}>
            Also offer x25519
            {/* Its longest option set its width and pushed /tls sideways at 320 and 375 px: it may now shrink to the panel. */}
            <select aria-label="Also offer x25519" value={second} onChange={(e) => offerSecond(e.target.value as SecondShare)}
                    style={{ maxWidth: "100%", minWidth: 0 }}>
              {(Object.keys(SECOND_SHARE) as SecondShare[]).map((k) => (
                <option key={k} value={k} disabled={k !== "none" && !secondShareApplies(group, k)}>{SECOND_SHARE[k]}</option>
              ))}
            </select>
          </label>
          <label style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 4, alignItems: "center" }}>
            <input type="checkbox" checked={checks} onChange={(e) => serverChecks(e.target.checked)} />
            The server checks the key shares are independent
          </label>
          <label style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap",
                          minWidth: 0, maxWidth: "100%" }}>
            Client certificate
            <select aria-label="Client certificate" value={sends ?? ""} style={{ maxWidth: "100%", minWidth: 0 }}
                    onChange={(e) => clientSends((e.target.value || null) as ClientCertificateId | null)}>
              <option value="">not asked for</option>
              {CLIENT_CERTIFICATES.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
            </select>
          </label>
          <Button onClick={() => again()}>Run it again</Button>
        </div>
        <CryptrecLine names={[group]} />
        <p style={{ fontSize: 12, color: colors.textMute }}>
          A second x25519 share beside a hybrid&apos;s: RFC 9954 allows a client to reuse a component&apos;s share within one
          ClientHello. s2n-tls 1.7.17 sends the X25519 part of its X25519MLKEM768 share as its x25519 share under some of
          its policies (row 4.4g.25), and rustls did with its aws-lc-rs provider&apos;s defaults before 0.23.49, which sends
          a P-384 share beside the hybrid instead; it still does with a key-share selector that picks the two (row 4.4g.22).
          RFC 9846 section 4.3.8 says each key share MUST be generated independently, and lets a server check that and
          abort with illegal_parameter. The page&apos;s server takes the hybrid; with the check on, it stops instead.
        </p>
        <p style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
          The server&apos;s certificate: a {chain.leaf.alg.name} end entity under a {chain.root.alg.name} root the client
          trusts. Its CertificateVerify uses the ML-DSA SignatureScheme of draft-ietf-tls-mldsa.
        </p>
      </Panel>

      <div id="tls-run">
        <Panel title="The handshake, step by step" style={{ marginBottom: 12 }}>
          <ReplayControls steps={steps} {...replay} what="the handshake" />
          <ScrollRegion aria-label="The handshake, drawn">
            <div style={{ minWidth: FIGURE_MIN_PX }}>
              <SequenceSvg id="tls-sequence" title={`The handshake over ${run.group}, step by step`} lanes={TLS_LANES}
                           steps={steps} cursor={replay.state.cursor} sideTitle="Key schedule, at each end"
                           sideRows={TLS_SCHEDULE_ROWS} ci={TLS_CI} />
            </div>
          </ScrollRegion>
          <p style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
            Solid: what this tab computed on this run, with @noble/post-quantum (ML-KEM-768, ML-DSA), @noble/curves
            (X25519) and @noble/hashes (HKDF, SHA-256). Dashed: what CI checks of the same code, on inputs fixed in its
            tests, not on this run. A filled, green cell is a secret that end has derived by the step shown.
          </p>
        </Panel>
        {run.alert && (
          <div role="alert" style={{ border: `1px solid ${colors.danger}`, borderRadius: 8, padding: "8px 12px",
                                     marginBottom: 12, fontSize: 13, color: colors.textPri }}>
            The handshake stopped: the {run.alert.from} sent <b>{run.alert.alert}</b>. {run.alert.why}.
          </div>
        )}

        <Panel title="The messages" style={{ marginBottom: 12 }}>
          <ScrollRegion aria-label="The handshake messages">
            <table style={table}>
              <thead><tr>{["From", "Message", "Bytes", "Carries"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
              <tbody>
                {run.sent.map((s, i) => (
                  <tr key={`${s.name}-${i}`}>
                    <td style={cell}>{s.from}</td>
                    <td style={cell}>{s.name}</td>
                    <td style={cell}>{s.bytes.length}</td>
                    <td style={{ ...cell, wordBreak: "break-word" }}>{carries(s)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
        </Panel>

        <TlsRecordPanel run={run} />

        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "1fr 1fr"), gap: 12, marginBottom: 12 }}>
          <Panel title="The shared secret">
            {run.client ? (
              <p style={{ fontSize: 12, color: colors.textSec, margin: 0, overflowWrap: "anywhere" }}>
                {run.client.sharedSecret.length} bytes, {sameSecret ? "the same on both ends" : "different on the two ends"}
                {run.client.kem ? <>: {partsOf(run.group, "secret").map((p, i) => (
                  <span key={p.name}>{i ? ", then " : ""}the {p.name} <code>{short(p.name.startsWith("ML-KEM") ? run.client!.kem : run.client!.ecdh, 8)}</code> ({p.length} bytes)</span>
                ))}, as RFC 10024 section 4.3 orders the parts of the shared secret for {run.group}</>
                  : <>: the X25519 output <code>{short(run.client.ecdh, 8)}</code></>}. It is the IKM of the
                Handshake Secret&apos;s HKDF-Extract.
              </p>
            ) : <p style={{ fontSize: 12, color: colors.textMute, margin: 0 }}>None: the handshake stopped before both ends had one.</p>}
          </Panel>
          <Panel title="The client's checks of the server">
            <ul style={{ fontSize: 12, color: colors.textSec, margin: 0, paddingLeft: 18 }}>
              {(run.checks ?? []).map((c) => (
                <li key={c.name}><span style={{ color: c.ok ? colors.success : colors.danger }}>{c.ok ? "passes" : "fails"}</span>{" "}
                  {c.name}: {c.detail}</li>
              ))}
              {!run.checks && <li>Not reached.</li>}
            </ul>
          </Panel>
        </div>

        <Panel title="The client's certificate and its purpose" style={{ marginBottom: 12 }}>
          {run.clientAuth ? (
            <>
              <p style={{ fontSize: 12, color: colors.textSec, margin: 0 }}>The server&apos;s checks of the client:</p>
              <ul style={{ fontSize: 12, color: colors.textSec, margin: "4px 0 0", paddingLeft: 18 }}>
                {run.clientAuth.checks.map((c) => (
                  <li key={c.name}><span style={{ color: c.ok ? colors.success : colors.danger }}>{c.ok ? "passes" : "fails"}</span>{" "}
                    {c.name}: {c.detail}</li>
                ))}
              </ul>
            </>
          ) : (
            <p style={{ fontSize: 12, color: colors.textSec, margin: 0 }}>
              {sends ? "Not reached: the handshake stopped before the client answered."
                : "On this run the server did not ask for one. Choose a client certificate above to have it ask."}
            </p>
          )}
          <p style={{ fontSize: 12, color: colors.textMute }}>
            A server asks with a CertificateRequest (RFC 9846 section 4.4.2). The client answers after the server&apos;s
            Finished with its Certificate, a CertificateVerify, signed under a context string of its own (section 4.5.2), and
            its Finished. Here the client&apos;s key is {pki.client.alg.name}, and its certificates come from a private CA
            of {pki.ca.party.alg.name} that this page made and its server trusts for clients. With no certificate, the client sends an
            empty Certificate; the server may go on without client authentication or stop with certificate_required, and it has
            the same choice with a certificate it does not accept (section 4.5.1). This page&apos;s server stops there. The client
            has sent its Finished by then, so the alert goes under the server&apos;s application traffic key (section 4.5.3).
          </p>
          <p style={{ fontSize: 12, color: colors.textMute }}>
            The purpose is the certificate&apos;s extended key usage. If a certificate has the extension, it MUST only be used
            for a purpose it lists (RFC 5280 section 4.2.1, extended key usage): one for serverAuth alone is refused here with
            unsupported_certificate, RFC 9846&apos;s default alert for a certificate not accepted. One without the extension has
            no such limit, and this server takes it; RFC 5280 lets an application require the extension instead. OpenSSL 3.5
            and Go 1.27.5 do the same with both, but Go&apos;s alert for serverAuth alone is bad_certificate: row 4.4g.55.
          </p>
          <p style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
            Public TLS certificates are losing the client&apos;s purpose. The Chrome Root Program Policy (version 1.8, section
            1.3.2) requires every subscriber certificate issued on or after 15 March 2027 under a root in Chrome&apos;s store to
            assert serverAuth alone, and Let&apos;s Encrypt set 8 July 2026 as the day after which it issues none for
            clientAuth (its post of 14 May 2025, updated on 16 March 2026). A TLS client that has to show a certificate then needs one from another
            CA than a web server&apos;s, such as a private one, as on this page.
          </p>
        </Panel>

        <Panel title={`The key schedule (RFC 9846 section 7.1)${schedule ? (agree ? ", the same on both ends" : ", the ends disagree") : ""}`}
               style={{ marginBottom: 12 }}>
          <ScrollRegion aria-label="The key schedule">
            <table style={{ ...table, fontFamily: "monospace" }}>
              <thead><tr>{["Secret", "How", "Value (first 16 bytes)", "Server's"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
              <tbody>
                {(schedule?.steps ?? []).map((s, i) => (
                  <tr key={`${s.name}-${i}`}>
                    <td style={{ ...cell, whiteSpace: "nowrap" }}>{s.name}</td>
                    <td style={{ ...cell, wordBreak: "break-word" }}>{s.how}</td>
                    <td style={{ ...cell, overflowWrap: "anywhere" }}>{short(s.value)}</td>
                    {(() => {
                      const same = !!run.server?.schedule && equalBytes(s.value, run.server.schedule.steps[i].value);
                      return <td style={{ ...cell, color: same ? colors.success : colors.danger }}>{same ? "same" : "different"}</td>;
                    })()}
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
          {!schedule && <p style={{ fontSize: 12, color: colors.textMute }}>Not reached.</p>}
        </Panel>

        <Panel title="Traffic keys (RFC 9846 section 7.3, TLS_AES_128_GCM_SHA256)" style={{ marginBottom: 12 }}>
          <ScrollRegion aria-label="The traffic keys">
            <table style={{ ...table, fontFamily: "monospace" }}>
              <thead><tr>{["Writer", "Key (16 bytes)", "IV (12 bytes)"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
              <tbody>
                {keyRows.map(([who, secret]) => {
                  const k = trafficKeys(secret!);
                  return (
                    <tr key={who}>
                      <td style={cell}>{who}</td>
                      <td style={{ ...cell, overflowWrap: "anywhere" }}>{hex(k.key)}</td>
                      <td style={{ ...cell, overflowWrap: "anywhere" }}>{hex(k.iv)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </ScrollRegion>
        </Panel>
      </div>

      <Panel title="Break it" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
          Each button runs the handshake again with one thing wrong; it must stop at the end and with the alert RFC 10024
          or RFC 9846 names. A button is off where the group has no such part: the first three need a hybrid, the X25519 one
          x25519 or X25519MLKEM768, the next two SecP256r1MLKEM768 or SecP384r1MLKEM1024, and the last two a client that
          sends a certificate the server accepts.
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {TLS_TAMPERS.map((t) => (
            <Button key={t.id} variant={broken === t.id ? "primary" : "secondary"} pressed={broken === t.id} onClick={() => breakIt(t.id)}
                    disabled={!tamperApplies(t, group, sends)}
                    title={tamperApplies(t, group, sends) ? undefined : TAMPER_FOR[t.for]}>
              {t.label}
            </Button>
          ))}
          <Button variant="ghost" onClick={() => breakIt(null)} disabled={!broken}>Put it back</Button>
        </div>
      </Panel>

      <FirstFlightPanel key={group} group={group} />
      <BothEndsPanel />
      </TabPanel>

      <TabPanel name="tls" id="retry" open={open}>
      <GroupChoicePanel onRetry={(r) => {
        setRetry((old) => ({ ...r, n: (old?.n ?? 0) + 1 }));
        note(`ran the retry the group choice found: ${r.label}, a HelloRetryRequest for ${r.group}`);
      }} />

      <HelloRetryPanel request={retry} onRun={retryRan} />
      </TabPanel>

      <TabPanel name="tls" id="shipped" open={open}>
      <ShippedPairsPanel />
      <ShippedMailPanel />
      <ServerCertificatesPanel />
      <TrustStoresPanel />
      <OwnChainPanel />
      </TabPanel>

      <TabPanel name="tls" id="psk" open={open}>
      <ExternalPskPanel onRun={pskRan} />
      </TabPanel>

      <TabPanel name="tls" id="cbom" open={open}>
      <CbomPanel what="the handshake" file="tls-handshake-cbom" bom={cbom}
                 why="The handshake stopped, so there is no finished handshake to describe: on the first tab, put it back, or run it again." />

      <BrowserCryptoPanel kind="ml-kem" />
      </TabPanel>

      <details style={{ fontSize: 12, color: colors.textMute }}>
      <summary style={{ cursor: "pointer" }}>What holds the code behind this page: its tests and CI</summary>
      <p>
        The code behind this page reproduces RFC 8448 Section 3 byte for byte, the X25519 secret, every secret of the
        schedule, the four keys and IVs and both Finished messages, and reads and writes its ClientHello and ServerHello
        back unchanged: checklist rows 4.4g.1 to 4.4g.3. RFC 10024 has no test vectors; the hybrid run is held to its sizes,
        its order and the agreement of the two ends. Its checks on a peer&apos;s key share pass every case of seven Project
        Wycheproof files: row 4.4g.10. OpenSSL 3.5, Go&apos;s crypto/tls and Botan 3.14.1 reach the same handshake secrets
        for each hybrid: rows 4.4g.9, 4.4g.11 and 4.4g.14 (Botan 3.14.1&apos;s TLS does not sign with ML-DSA, so its
        certificate is ECDSA; the handshake secrets do not depend on it). With Erlang/OTP 29 the code goes further: it
        completes the handshake, verifying Erlang&apos;s ML-DSA-65 CertificateVerify and Finished and opening its reply
        under the application keys: row 4.4g.15. It does the same with GnuTLS 3.8.14, whose ML-KEM and ML-DSA are
        leancrypto&apos;s rather than OpenSSL&apos;s: row 4.4g.16, and with the commit of Botan&apos;s master that adds
        ML-DSA to its TLS, ahead of Botan 3.15.0: row 4.4g.17, a pre-release check, to be moved to the 3.15.0 tag once
        that is released. NSS 3.135&apos;s selfserv, Mozilla&apos;s TLS code, completes it too, serving the TLS demo&apos;s
        ML-DSA-44 end entity and the ML-DSA-65 root that signed it: row 4.4g.18. A wolfSSL 5.9.6 server completes it with
        an ML-DSA-87 end entity this lab&apos;s code made, and wolfSSL&apos;s client completes it the other way, with the
        page&apos;s code as the server, checking an end entity of each ML-DSA set: rows 4.4g.30 and 4.4g.31. An OpenSSL 3.5
        server whose every algorithm is SymCrypt&apos;s, through SymCrypt&apos;s provider, completes it too, signing with
        ML-DSA-65: row 4.4g.41; and given NCSC&apos;s list, it answers each ClientHello as this page&apos;s group choice says
        OpenSSL 3.5&apos;s tuples do: row 4.4g.42. The
        comparison with the browser&apos;s own
        ML-KEM runs
        in Chrome in CI: row 4.4g.12. mlkem-native, an ML-KEM written in C, gives the same keys, ciphertexts and secrets
        as the pages&apos; in CI: row 4.4g.13. So does libsodium 1.0.23, and it is
        the other side&apos;s ML-KEM-768 in X25519MLKEM768 through this page&apos;s code; its decapsulation makes no hash check
        of FIPS 203 section 7.3, which the page&apos;s does: row 4.4g.40. The three rustls clients of the group choice are what rustls 0.23.49
        writes: in CI it writes a ClientHello with each provider&apos;s default groups and key-share selector, and one with
        a selector for X25519MLKEM768 and X25519, and the page&apos;s own reader reads them back: rows 4.4g.20 and
        4.4g.22. The handshake through a HelloRetryRequest reproduces RFC 8448 Section 5 byte for byte, its transcript with
        message_hash and every secret, key, IV and Finished value: row 4.4g.34; OpenSSL 3.5 retries with the page&apos;s code
        both ways, as the server and as the client, logs the same secrets and sends the alerts the page&apos;s ends send: row
        4.4g.36. The external-PSK handshake reproduces RFC 8448 Section 4&apos;s PSK, binder and
        schedule byte for byte: row 4.4g.27; OpenSSL 3.5, given the same PSK, completes it with the page&apos;s code over
        each hybrid, logs the same secrets and refuses the same four broken ClientHellos with the same alerts: row 4.4g.28.
        OpenSSL 3.5 and Go 1.27.5 ask the page&apos;s client for its certificate, and their clients answer the page&apos;s
        CertificateRequest: row 4.4g.55.
      </p>
      </details>
    </div>
  );
}
