import { useMemo, useState } from "react";
import Button from "../components/Button";
import CbomPanel from "../components/CbomPanel";
import E2eStepLink from "../components/E2eStepLink";
import ExportToolbar from "../components/ExportToolbar";
import PageHeader from "../components/PageHeader";
import Panel from "../components/Panel";
import ReplayControls from "../components/replay/ReplayControls";
import SequenceSvg from "../components/replay/SequenceSvg";
import { useReplay } from "../components/replay/useReplay";
import ScrollRegion from "../components/ScrollRegion";
import { pgpCbom } from "../lib/cbom/cbom";
import { cell, colors } from "../lib/commonStyles";
import { narrowColumns, useNarrowLayout } from "../lib/layout";
import { hex } from "../lib/pki/der";
import { PGP_TAMPERS, runPgp, type PgpTamperId } from "../lib/pgp/lab";
import { readPastedCertificate, verifyPastedSignature, type PastedCertificate, type PastedSignatureCheck } from "../lib/pgp/paste";
import { armor, makeCompositeKey } from "../lib/pgp/write";
import type { CompositeVerification } from "../lib/pgp/rfc9980";
import { PGP_LANES, PGP_ROWS, pgpSteps } from "../lib/replay/pgpSteps";

/**
 * OpenPGP Lab: Alice's text encrypted to Bob's ML-KEM-768+X25519 subkey and signed with her ML-DSA-65+Ed25519
 * key, as RFC 9980 defines them for OpenPGP's version 6 keys (RFC 9580), then read back as Bob reads it, one step at
 * a time, with ways to break each part. Beside it, a box that reads another tool's certificate and signature. The
 * code behind it reproduces RFC 9980's Appendices A.3 and A.4; the page does not load them, it makes fresh keys.
 */

const NARROW_TABLE_MIN_PX = 560;
/** The figure keeps its text legible on a phone by scrolling inside its own box. */
const FIGURE_MIN_PX = 600;
/** The dashed box of the figure: what CI checks of this code, and on what (docs/lab-diagrams-design.md section 2). */
const PGP_CI = {
  title: "Checked in CI, not on this run",
  lines: ["Unit tests: RFC 9980 A.3 and A.4,", "reproduced from the RFC (4.4i.2);", "AES-OCB: RFC 9580 A.10 and",
    "OpenSSL (4.4i.1); Bouncy Castle", "1.87 and rPGP 0.23.1 read what", "this code makes (4.4i.6, 4.4i.9)"],
} as const;
const DEFAULT_TEXT = "Testing\n";
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const nowSeconds = () => Math.floor(Date.now() / 1000);
const short = (b: Uint8Array | undefined, n = 16) => (b ? `${hex(b.subarray(0, n))}${b.length > n ? "…" : ""}` : "—");
const makeKeys = (created: number) => ({ alice: makeCompositeKey(random, created), bob: makeCompositeKey(random, created),
  carol: makeCompositeKey(random, created) });

/** The rows of a composite signature's check, in the order RFC 9980 section 5.2.3 reads them. */
function checkRows(c: CompositeVerification, algorithm = "ML-DSA-65+Ed25519"): [string, boolean][] {
  const [dsa, ed] = algorithm.split("+");
  return [["The digest's left 16 bits, as the packet carries them", c.left16], [`The ${ed} half`, c.eddsa], [`The ${dsa} half`, c.mldsa],
    ["The signature: both halves", c.valid]];
}

export default function PgpLab() {
  const narrow = useNarrowLayout();
  const [first] = useState(() => {
    const c = nowSeconds();
    return { created: c, keys: makeKeys(c) };
  });
  const [created, setCreated] = useState(first.created);
  const [keys, setKeys] = useState(first.keys);
  const [text, setText] = useState(DEFAULT_TEXT);
  const [broken, setBroken] = useState<PgpTamperId | null>(null);
  const [run, setRun] = useState(() => runPgp(random, DEFAULT_TEXT, first.created, null, first.keys));
  const [log, setLog] = useState<string[]>(() => [`${new Date().toISOString()} made Alice's, Bob's and Carol's keys and sent a message`]);
  const note = (line: string) => setLog((l) => [...l, `${new Date().toISOString()} ${line}`]);

  const [certText, setCertText] = useState("");
  const [sigText, setSigText] = useState("");
  const [signedText, setSignedText] = useState("");
  const [pasted, setPasted] = useState<{ cert: PastedCertificate; sig?: PastedSignatureCheck } | null>(null);

  const steps = useMemo(() => pgpSteps(run), [run]);
  const replay = useReplay(steps);
  // A CBOM describes a run that finished: one some way of breaking it changed has none to describe.
  const cbom = useMemo(() => (run.tamper || run.stopped || !run.inner?.valid || !run.detachedCheck.valid ? undefined : pgpCbom(run)), [run]);
  const aliceArmor = useMemo(() => armor("PUBLIC KEY BLOCK", run.aliceCertificate), [run]);
  const messageArmor = useMemo(() => armor("MESSAGE", run.message), [run]);
  const signatureArmor = useMemo(() => armor("SIGNATURE", run.detached), [run]);

  function redo(k = keys, c = created, t = broken) {
    const r = runPgp(random, text, c, t, k);
    setRun(r);
    return r;
  }

  function newKeys() {
    const c = nowSeconds();
    const k = makeKeys(c);
    setCreated(c);
    setKeys(k);
    const r = redo(k, c);
    note(`made new keys for Alice, Bob and Carol and sent the text again${r.stopped ? `; the read stopped at ${r.stopped}` : ""}`);
  }

  function again() {
    const r = redo();
    note(`encrypted and signed the text again${broken ? `, broken: ${PGP_TAMPERS.find((t) => t.id === broken)!.label}` : ""}`
      + (r.stopped ? `; the read stopped at ${r.stopped}` : "; Bob read it to its end"));
  }

  function breakIt(t: PgpTamperId | null) {
    setBroken(t);
    const r = redo(keys, created, t);
    note((t ? `broke it: ${PGP_TAMPERS.find((x) => x.id === t)!.label}` : "put it back")
      + (r.stopped ? `; the read stopped at ${r.stopped}` : "") + `; the detached signature ${r.detachedCheck.valid ? "verifies" : "does not verify"}`);
  }

  function readPasted() {
    const cert = readPastedCertificate(certText);
    const sig = sigText.trim() ? verifyPastedSignature(cert, sigText, signedText) : undefined;
    setPasted({ cert, sig });
    note(`read a pasted certificate${sig ? " and signature" : ""}: ${cert.refused ?? `${cert.keys.length} key packets`}`
      + (sig ? `; ${sig.refused ?? (sig.result?.valid ? "the signature verifies" : "the signature does not verify")}` : ""));
  }

  function fillWithOwn() {
    setCertText(aliceArmor);
    setSigText(signatureArmor);
    setSignedText(run.text);
    setPasted(null);
    note("filled the boxes with this page's own certificate, detached signature and text");
  }

  function json() {
    return {
      simulation: true, broken, text: run.text,
      keys: { alice: { primary: hex(run.alice.primary.fingerprint), subkey: hex(run.alice.sub.fingerprint) },
        bob: { primary: hex(run.bob.primary.fingerprint), subkey: hex(run.bob.sub.fingerprint) } },
      message_octets: run.message.length,
      read: run.read.map((s) => ({ step: s.name, how: s.how, value: s.value ? hex(s.value) : null, ok: s.ok, note: s.note ?? null })),
      stopped: run.stopped ?? null, plaintext: run.plaintext ?? null, signature_in_message: run.inner ?? null,
      detached_signature: run.detachedCheck,
    };
  }

  function csvRows() {
    return run.read.map((s, i) => ({ step: i + 1, name: s.name, how: s.how, value: s.value ? hex(s.value) : "", ok: s.ok, note: s.note ?? "" }));
  }

  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const table = { borderCollapse: "collapse" as const, fontSize: 12, color: colors.textSec, width: "100%",
    minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined };
  const box = { width: "100%", boxSizing: "border-box" as const, fontFamily: "monospace", fontSize: 11, background: colors.panelDark,
    color: colors.textSec, border: `1px solid ${colors.border}`, borderRadius: 6, padding: 6 };
  const result = (ok: boolean) => <span style={{ color: ok ? colors.success : colors.danger }}>{ok ? "passes" : "fails"}</span>;
  const keyRows: [string, string, Uint8Array, number][] = [
    ["Alice's primary key", "ML-DSA-65+Ed25519 (30)", run.alice.primary.fingerprint, run.alice.primary.material.length],
    ["Alice's subkey", "ML-KEM-768+X25519 (35)", run.alice.sub.fingerprint, run.alice.sub.material.length],
    ["Bob's primary key", "ML-DSA-65+Ed25519 (30)", run.bob.primary.fingerprint, run.bob.primary.material.length],
    ["Bob's subkey", "ML-KEM-768+X25519 (35)", run.bob.sub.fingerprint, run.bob.sub.material.length],
  ];

  return (
    <div>
      <PageHeader
        title="OpenPGP Lab (RFC 9980's ML-KEM and ML-DSA composites)"
        subtitle={<>Alice&apos;s text encrypted to Bob&apos;s ML-KEM-768+X25519 subkey and signed with her ML-DSA-65+Ed25519 key, as
          RFC 9980 defines them for OpenPGP&apos;s version 6 keys (RFC 9580), then read back as Bob reads it, one step at a time.
          A box below reads another tool&apos;s certificate and signature. <E2eStepLink route="/pgp" /></>}
      />

      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark,
                                 color: colors.textPri, borderRadius: 8, padding: "10px 12px",
                                 fontSize: 13, marginBottom: 12, lineHeight: 1.5 }}>
        <b>Simulation, not the running stack.</b> Alice&apos;s, Bob&apos;s and Carol&apos;s keys are made in this tab from fresh random
        bytes and kept nowhere; nothing is sent, and no secret key is shown. What you paste below is read in this tab only: the page
        reads certificates and signatures, refuses secret keys, and decrypts nothing you paste.
      </div>

      <div style={{ marginBottom: 12 }}>
        <ExportToolbar name="pgp" pngTargetSelector="#pgp-sequence" logProvider={() => log.join("\n")}
                       jsonProvider={json} csvProvider={csvRows} />
      </div>

      <Panel title="The keys and the message" style={{ marginBottom: 12 }}>
        <label style={{ fontSize: 12, color: colors.textSec, display: "block", marginBottom: 8 }}>
          Alice&apos;s text
          <textarea aria-label="Alice's text" value={text} rows={2} style={{ ...box, display: "block", marginTop: 4 }}
                    onChange={(e) => setText(e.target.value)} />
        </label>
        {text !== run.text && (
          <p style={{ fontSize: 12, color: colors.textMute, marginTop: 0 }}>The text has changed: press Encrypt and sign again to send it.</p>
        )}
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
          <Button onClick={again}>Encrypt and sign again</Button>
          <Button variant="secondary" onClick={newKeys}>Make new keys</Button>
        </div>
        <ScrollRegion aria-label="The keys">
          <table style={table}>
            <thead><tr>{["Key", "Algorithm", "Fingerprint (first 16 octets)", "Public key octets"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
            <tbody>
              {keyRows.map(([who, alg, fp, n]) => (
                <tr key={who}>
                  <td style={cell}>{who}</td>
                  <td style={cell}>{alg}</td>
                  <td style={{ ...cell, fontFamily: "monospace", overflowWrap: "anywhere" }}>{short(fp)}</td>
                  <td style={cell}>{n}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
        <p style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
          The message is {run.message.length} octets: a version 6 PKESK to Bob&apos;s subkey (an X25519 ephemeral key, an ML-KEM-768
          ciphertext and the wrapped session key) and a version 2 SEIPD (AES-256, OCB) holding a one-pass signature, the literal data and
          Alice&apos;s signature. Carol&apos;s key is only there to check a signature with the wrong key.
        </p>
      </Panel>

      <Panel title="The exchange, step by step" style={{ marginBottom: 12 }}>
        <ReplayControls steps={steps} {...replay} what="the exchange" />
        <ScrollRegion aria-label="The exchange, drawn">
          <div style={{ minWidth: narrow ? FIGURE_MIN_PX : undefined }}>
            <SequenceSvg id="pgp-sequence" title="Alice's message to Bob and her detached signature, step by step" lanes={PGP_LANES}
                         steps={steps} cursor={replay.state.cursor} sideTitle="What each end holds"
                         sideRows={PGP_ROWS} ci={PGP_CI} />
          </div>
        </ScrollRegion>
        <p style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
          Solid: what this tab computed on this run, with @noble/post-quantum (ML-KEM-768, ML-DSA-65), @noble/curves (X25519,
          Ed25519), @noble/hashes (SHA-256, SHA3-256, HKDF) and @noble/ciphers (AES key wrap, and the AES block cipher under the
          page&apos;s own OCB). Dashed: what CI checks of the same code, on inputs fixed in its tests, not on this run. A green
          cell is a key or a signature that end holds by the step shown: Bob&apos;s cells light only where his read got them.
        </p>
      </Panel>

      <div id="pgp-read">
        <Panel title="Bob reads the message, step by step" style={{ marginBottom: 12 }}>
          <ScrollRegion aria-label="Bob's read of the message">
            <table style={table}>
              <thead><tr>{["Step", "How", "Value (first 16 octets)", "Result"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
              <tbody>
                {run.read.map((s) => (
                  <tr key={s.name}>
                    <td style={{ ...cell, whiteSpace: "nowrap" }}>{s.name}</td>
                    <td style={{ ...cell, wordBreak: "break-word" }}>{s.how}</td>
                    <td style={{ ...cell, fontFamily: "monospace", overflowWrap: "anywhere" }}>{short(s.value)}</td>
                    <td style={cell}>{result(s.ok)}{s.note ? `: ${s.note}` : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
          {run.stopped ? (
            <div role="alert" style={{ border: `1px solid ${colors.danger}`, borderRadius: 8, padding: "8px 12px", marginTop: 8,
                                       fontSize: 13, color: colors.textPri }}>
              The read stopped at <b>{run.stopped}</b>: Bob has no text to show.
            </div>
          ) : (
            <p style={{ fontSize: 12, color: colors.textSec, marginBottom: 0 }}>
              The text Bob read: <code>{JSON.stringify(run.plaintext)}</code>{run.plaintext === run.text ? ", the same as Alice's" : ""}.
            </p>
          )}
        </Panel>

        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "1fr 1fr"), gap: 12, marginBottom: 12 }}>
          <Panel title="The detached signature">
            <ScrollRegion aria-label="The detached signature's check">
              <table style={{ ...table, minWidth: undefined }}>
                <tbody>
                  {checkRows(run.detachedCheck).map(([what, ok]) => (
                    <tr key={what}><td style={cell}>{what}</td><td style={cell}>{result(ok)}</td></tr>
                  ))}
                </tbody>
              </table>
            </ScrollRegion>
            <p style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
              A text signature (0x01) over Alice&apos;s text with CR LF line ends, checked with
              {" "}{broken === "signer" ? "Carol's" : "Alice's"} key{broken === "text" ? ", against the text with an exclamation mark added" : ""}.
            </p>
          </Panel>
          <Panel title="Break it">
            <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
              Each button changes one thing. The first five change the message, and Bob&apos;s read must stop where RFC 9980 says:
              a changed key share gives another KEK, so AES key wrap refuses the wrapped key; a changed octet of the encrypted data
              is refused by OCB. The other five change the detached signature, which is valid only if both its halves are.
            </p>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              {PGP_TAMPERS.map((t) => (
                <Button key={t.id} variant={broken === t.id ? "primary" : "secondary"} pressed={broken === t.id} onClick={() => breakIt(t.id)}>{t.label}</Button>
              ))}
              <Button variant="ghost" onClick={() => breakIt(null)} disabled={!broken}>Put it back</Button>
            </div>
          </Panel>
        </div>
      </div>

      <CbomPanel what="the keys, the message and the signatures" file="pgp-message-cbom" bom={cbom}
                 why="A way of breaking the run is on, so there is no finished exchange to describe: put it back." />

      <Panel title="The armor, for another tool to read" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textMute, marginTop: 0 }}>
          RFC 9580 section 6 armor, with no CRC24 line (section 6.1: none for version 6 keys and signatures or a version 2 SEIPD).
          Bob&apos;s secret key is not shown, so no other tool can open this message; the certificate and the detached signature can
          be checked anywhere RFC 9980 is.
        </p>
        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "1fr 1fr 1fr"), gap: 8 }}>
          {([["Alice's certificate", aliceArmor], ["The message to Bob", messageArmor], ["Alice's detached signature", signatureArmor]] as const)
            .map(([label, value]) => (
              <label key={label} style={{ fontSize: 12, color: colors.textSec }}>
                {label}
                <textarea aria-label={label} readOnly value={value} rows={6} style={{ ...box, display: "block", marginTop: 4 }} />
              </label>
            ))}
        </div>
      </Panel>

      <Panel title="Read what another tool made" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
          Paste a certificate, and a detached signature or a one-pass signed message, as ASCII armor. The page lists the packets, gives
          each version 6 key&apos;s fingerprint, and checks RFC 9980&apos;s composite signatures (algorithms 30 and 31); it says so of
          anything else rather than guess. It refuses a secret key and decrypts nothing. A binary signature (0x00) is checked over the
          text box&apos;s exact characters, and a browser text box keeps LF line ends only.
        </p>
        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "1fr 1fr 1fr"), gap: 8, marginBottom: 8 }}>
          <label style={{ fontSize: 12, color: colors.textSec }}>
            Certificate (PUBLIC KEY BLOCK)
            <textarea aria-label="Certificate to read" value={certText} rows={6} style={{ ...box, display: "block", marginTop: 4 }}
                      onChange={(e) => { setCertText(e.target.value); setPasted(null); }} />
          </label>
          <label style={{ fontSize: 12, color: colors.textSec }}>
            Signature or signed message
            <textarea aria-label="Signature to check" value={sigText} rows={6} style={{ ...box, display: "block", marginTop: 4 }}
                      onChange={(e) => { setSigText(e.target.value); setPasted(null); }} />
          </label>
          <label style={{ fontSize: 12, color: colors.textSec }}>
            The signed text (for a detached signature)
            <textarea aria-label="Signed text" value={signedText} rows={6} style={{ ...box, display: "block", marginTop: 4 }}
                      onChange={(e) => { setSignedText(e.target.value); setPasted(null); }} />
          </label>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Button onClick={readPasted} disabled={!certText.trim()}>Read and check</Button>
          <Button variant="secondary" onClick={fillWithOwn}>Fill in this page&apos;s own</Button>
        </div>
        {pasted && (
          <div style={{ marginTop: 10 }}>
            {pasted.cert.refused && (
              <div role="alert" style={{ border: `1px solid ${colors.danger}`, borderRadius: 8, padding: "8px 12px", marginBottom: 8,
                                         fontSize: 13, color: colors.textPri }}>{pasted.cert.refused}</div>
            )}
            <ScrollRegion aria-label="The pasted certificate's packets">
              <table style={table}>
                <thead><tr>{["#", "Packet", "Octets"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
                <tbody>
                  {pasted.cert.packets.map((p, i) => (
                    <tr key={i}><td style={cell}>{i + 1}</td><td style={cell}>{p.name} ({p.tag})</td><td style={cell}>{p.octets}</td></tr>
                  ))}
                </tbody>
              </table>
            </ScrollRegion>
            <ScrollRegion aria-label="The pasted certificate's keys">
              <table style={table}>
                <thead><tr>{["Key", "Version", "Algorithm", "Fingerprint"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
                <tbody>
                  {pasted.cert.keys.map((k, i) => (
                    <tr key={i}>
                      <td style={cell}>{k.role}</td><td style={cell}>{k.version}</td><td style={cell}>{k.algorithmName}</td>
                      <td style={{ ...cell, fontFamily: "monospace", overflowWrap: "anywhere" }}>{k.fingerprint ?? "not read (version 6 keys only)"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollRegion>
            <ul style={{ fontSize: 12, color: colors.textSec, paddingLeft: 18 }}>
              {pasted.cert.selfSignatures.map((s, i) => (
                <li key={i}>Self-signature {s.type}: {typeof s.result === "string" ? s.result : <>{result(s.result.valid)} (the EdDSA half
                  {" "}{s.result.eddsa ? "passes" : "fails"}, the ML-DSA half {s.result.mldsa ? "passes" : "fails"})</>}</li>
              ))}
            </ul>
            {pasted.sig && (
              <div style={{ fontSize: 12, color: colors.textSec }}>
                <b>The signature</b>{pasted.sig.kind ? ` (${pasted.sig.kind}${pasted.sig.signatureType ? `, type ${pasted.sig.signatureType}` : ""})` : ""}:
                {" "}{pasted.sig.refused ?? (pasted.sig.result ? <>{result(pasted.sig.result.valid)} (the EdDSA half
                  {" "}{pasted.sig.result.eddsa ? "passes" : "fails"}, the ML-DSA half {pasted.sig.result.mldsa ? "passes" : "fails"})</> : "")}
                {pasted.sig.issuerKey && <> The issuer it names is {pasted.sig.issuerKey === "primary" ? "the certificate's primary key"
                  : pasted.sig.issuerKey === "subkey" ? "a subkey of the certificate" : "not a key of the certificate"}.</>}
              </div>
            )}
          </div>
        )}
      </Panel>

      <p style={{ fontSize: 12, color: colors.textMute }}>
        The code behind this page reproduces RFC 9980&apos;s Appendices A.3 and A.4 with no OpenPGP library (the fingerprints, both key
        shares, the KEK, the session key, the decrypted message and both halves of each signature): checklist row 4.4i.2. Its AES-OCB
        matches RFC 9580 Appendix A.10 and OpenSSL: row 4.4i.1. It reads back everything it writes: row 4.4i.3. This page&apos;s run,
        its ways of breaking it and the reading of pasted armor: rows 4.4i.4 and 4.4i.5. In CI, Bouncy Castle 1.87 reads the keys, the
        message and the signatures this code makes and refuses what it breaks, and the code reads a key, a message and a signature
        Bouncy Castle makes: row 4.4i.6. rPGP 0.23.1, an OpenPGP implementation in Rust, does the same both ways, and its own
        message to Bob is signed with SHA3-256 and its detached signature is a text signature: row 4.4i.9. go-crypto 1.5.2, an
        OpenPGP library in Go whose post-quantum support is marked experimental, does the same: row 4.4i.10. sq 1.5.1, Sequoia
        PGP&apos;s command-line tool, does the same, and its own keys of RFC 9980&apos;s two composite pairs and of SLH-DSA, which
        this page names and does not verify, are read here too: row 4.4i.11. The figure replays this
        run from its own record: row 4.4i.7. The CBOM of the keys, the
        message and the signatures passes the CycloneDX 1.7.2 schema and its registry, and the official CycloneDX CLI in CI: row
        4.4i.8.
      </p>
    </div>
  );
}
