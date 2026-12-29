import { useEffect, useMemo, useRef, useState } from "react";
import Button from "./Button";
import { CryptrecLine } from "./CryptrecTable2";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import SequenceSvg from "./replay/SequenceSvg";
import { useReplay } from "./replay/useReplay";
import { cell, colors } from "../lib/commonStyles";
import { SET_NAMES, type SetName } from "../lib/pki/build";
import { FAIL_INFO, readError, readPkiMessage } from "../lib/pki/cmp";
import {
  CMP_MAC_TAMPERS, DEFAULT_ITERATIONS, describeProtectionAlg, LAB_CMP_SECRET_SENTENCE, labCmpSecret, MAC_HASH_NAMES, PBMAC1_POLICY, readIp,
  readProtectionAlg, runCmpMac, type CmpMacRun, type CmpMacTamperId, type MacHashName,
} from "../lib/pki/cmpMac";
import { hex } from "../lib/pki/der";
import { whenIdle } from "../lib/whenIdle";
import type { Hierarchy } from "../lib/pki/hierarchy";
import { CMP_MAC_CI, CMP_MAC_LANES, CMP_MAC_ROWS, cmpMacSteps } from "../lib/replay/cmpMacSteps";
import { commonName } from "../lib/pki/x509";

/**
 * /ca's section for an end entity that holds no certificate yet: it asks the issuing CA for its first one by CMP (RFC
 * 9810 Appendix C.4), every message protected with PBMAC1 (RFC 9481 section 6.1.2) from a shared secret, which here is
 * a published lab value the section prints. Both parties are functions of this page (lib/pki/cmpMac.ts): nothing is
 * sent. Checklist rows 4.4h.100 (the model), 4.4h.101 (the section), 4.4h.102 (Bouncy Castle 1.87 in CI), 4.4h.103
 * (OpenSSL 4.1.1 in CI) and 4.4h.104 (the CBOM).
 */

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const text = { fontSize: 12, color: colors.textSec };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const NARROW_TABLE_MIN_PX = 560;
const FIGURE_MIN_PX = 640;
/** The iteration counts the section offers: the least this lab's parties take, its default, and ten times that. */
export const ITERATION_CHOICES = [PBMAC1_POLICY.minIterations, DEFAULT_ITERATIONS, 100_000] as const;

/** The failInfo names of the last message, when it is the CA's error or an ip that rejects. */
function refusal(run: CmpMacRun): string[] {
  const last = run.messages.at(-1);
  if (!last || last.from !== "issuing CA") return [];
  const body = readPkiMessage(last.der).body;
  const bits = last.name === "error" ? readError(body).failInfo : last.name === "ip" ? readIp(body).failInfo : [];
  return bits.map((b) => FAIL_INFO[b] ?? `bit ${b}`);
}

/** What became of the exchange, in one sentence (exported for its test). */
export function cmpMacOutcome(run: CmpMacRun): { ok: boolean; text: string } {
  const t = run.tamper ? CMP_MAC_TAMPERS.find((x) => x.id === run.tamper)! : undefined;
  const expected = !t ? "" : t.failInfo ? ` (expected: the issuing CA stops at the ir, failInfo ${t.failInfo})` : ` (expected: the ${t.stops} stops at the ${t.on})`;
  if (!run.stop) {
    return { ok: true, text: `The CA published the ${run.set} certificate after a good certConf: ${run.messages.length} messages, each protected `
      + `with PBMAC1, ${run.checks.length} checks, all passing. The end entity, which held no certificate, now holds one, and trusts the `
      + "root it received in caPubs, which the MAC covered." };
  }
  const named = refusal(run).join(", ");
  const last = run.messages.at(-1)!;
  if (run.stop.by === "issuing CA" && last.name === "error") {
    return { ok: false, text: `The issuing CA stopped at the ${run.stop.on}: ${run.stop.why}. It answered with an error message it signed, `
      + `failInfo ${named}; the end entity, which holds no trust anchor to check that signature with, stopped there. The CA issued nothing.${expected}` };
  }
  if (run.stop.by === "issuing CA" && last.name === "ip") {
    return { ok: false, text: `The issuing CA refused the request: ${run.stop.why}. It answered with an ip that rejects, failInfo ${named}, `
      + `protected with PBMAC1, and issued nothing; the end entity sent no certConf.${expected}` };
  }
  return { ok: false, text: `The ${run.stop.by} stopped at the ${run.stop.on}: ${run.stop.why}. `
    + `${run.stop.by === "end entity" ? "It took no certificate, and the CA did not publish the one it issued." : "The CA did not publish the certificate."}${expected}` };
}

/** The lines the section shows of the request's protection, as the ir carries it. */
export function cmpMacFacts(run: CmpMacRun): [string, string][] {
  const ir = readPkiMessage(run.messages[0].der);
  const alg = readProtectionAlg(ir.protectionAlg!);
  const rows: [string, string][] = [
    ["sender", `${commonName(ir.sender) ?? "no commonName"}, a commonName alone (RFC 9483 section 4.1.5)`],
    ["senderKID", `${new TextDecoder().decode(ir.senderKID ?? new Uint8Array(0))}, the reference number (${ir.senderKID?.length ?? 0} octets)`],
    ["protectionAlg", describeProtectionAlg(alg)],
  ];
  if (alg.kind === "pbmac1") rows.push(["salt", alg.salt ? `${hex(alg.salt)} (${alg.salt.length} octets, new for each exchange)` : "not an octet string"]);
  if (alg.kind === "passwordBasedMac") rows.push(["salt", `${hex(alg.salt)} (${alg.salt.length} octets)`]);
  rows.push(
    ["protection", `${ir.protection?.length ?? 0} octets, over the ${ir.protectedPart.length}-byte DER of header and body`],
    ["extraCerts", ir.extraCerts.length ? `${ir.extraCerts.length} certificates` : "none: the end entity has no certificate to send"],
  );
  return rows;
}

export default function CmpMacSection({ h, narrow, onLog, onMade }: {
  h: Hierarchy; narrow: boolean; onLog: (line: string) => void;
  /** The run as it ends, for the page's CBOM (null while there is none). */
  onMade?: (r: CmpMacRun | null) => void;
}) {
  const [set, setSet] = useState<SetName>("ML-DSA-65");
  const [hash, setHash] = useState<MacHashName>("SHA-256");
  const [iterations, setIterations] = useState<number>(DEFAULT_ITERATIONS);
  const [tamper, setTamper] = useState<CmpMacTamperId | null>(null);
  const [runs, setRuns] = useState(0);
  const [run, setRun] = useState<CmpMacRun | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [working, setWorking] = useState(true);
  const job = useRef(0);
  const ready = !h.broken && h.tiers.slice(0, 3).every((t) => !!t.cert);
  const lab = useMemo(() => labCmpSecret(), []);

  useEffect(() => {
    const n = ++job.current;
    if (!ready) {
      setRun(null);
      onMade?.(null);
      setWorking(false);
      return;
    }
    setWorking(true);
    setError(null);
    // PBKDF2 takes a tenth of a second here: after the page has been drawn, not before.
    new Promise<void>((go) => { whenIdle(go); })
      .then(() => runCmpMac(h, random, new Date(h.madeAt.getTime() + 60_000), tamper ?? undefined, { set, hash, iterations }))
      .then((r) => {
        if (n !== job.current) return;
        setRun(r);
        onMade?.(r);
        onLog(`ran CMP protected with PBMAC1 for an ${set} certificate${tamper ? `, broken: ${CMP_MAC_TAMPERS.find((t) => t.id === tamper)!.label}` : ""}: `
          + cmpMacOutcome(r).text);
      })
      .catch((e) => {
        if (n !== job.current) return;
        setRun(null);
        onMade?.(null);
        setError((e as Error).message);
      })
      .finally(() => { if (n === job.current) setWorking(false); });
    // onLog and onMade are the page's, the same functions for the page's life, and so not dependencies.
  }, [h, set, hash, iterations, tamper, runs, ready]);

  const steps = useMemo(() => (run ? cmpMacSteps(run) : []), [run]);
  const replay = useReplay(steps);
  const outcome = run ? cmpMacOutcome(run) : null;
  const select = { minWidth: 0, maxWidth: "100%" };
  const label = { ...text, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap" as const, minWidth: 0, maxWidth: "100%" };

  return (
    <>
      <Panel title="A first certificate by CMP, the request protected with PBMAC1" style={{ marginBottom: 12 }}>
        <p style={{ ...text, marginTop: 0 }}>
          An end entity that holds no certificate cannot sign its request. It shares a secret with the CA instead, given to it
          out of band with a reference number, and protects its messages with a MAC from that secret: PBMAC1 (RFC 8018 section
          7.1), the password-based MAC RFC 9481 section 6.1.2 gives CMP and section 7.1 makes mandatory, which derives a key
          with PBKDF2 and computes an HMAC over the DER of the message&apos;s header and body. The four messages are those of RFC
          9810 Appendix C.4, the basic authenticated scheme: the end entity sends ir for a new ML-DSA key, proving it holds the
          key with a signature over the request (section 5.2.8 on POPOSigningKey); the hierarchy&apos;s issuing CA answers with ip, the certificate in the
          clear; certConf returns the certificate&apos;s hash, and pkiconf acknowledges it. All four carry PBMAC1 with the
          request&apos;s parameters, the reference number as senderKID, and no certificate of the sender (RFC 9483 section 4.1.5).
          Appendix C.4 assumes the end entity can authenticate the CA&apos;s signature by other means. This one cannot: it takes
          the root from caPubs, which it may trust because the MAC covers it (section 5.3.2).
        </p>
        <div role="note" style={{ ...text, border: `1px solid ${colors.border}`, borderRadius: 4, padding: "6px 10px", marginBottom: 8, overflowWrap: "anywhere" }}>
          <b>Modelled in your browser.</b> Both parties run in this tab and nothing is sent. The shared secret is a lab value,
          published here and so no secret: reference number <code>{lab.reference}</code>, secret <code>{lab.text}</code>, the 64
          characters of the SHA-256 of the sentence &quot;{LAB_CMP_SECRET_SENTENCE}&quot;. It protects nothing. A real one comes
          from a random number generator, its entropy at least the security strength of the key material the exchange manages,
          here the new key and the root (RFC 9810 section 8.7), and reaches the end entity by another channel.
        </div>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
          <label style={label}>
            New key
            <select aria-label="PBMAC1 exchange: the new key" value={set} disabled={!ready} style={select} onChange={(e) => setSet(e.target.value as SetName)}>
              {SET_NAMES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </label>
          <label style={label}>
            PRF and MAC
            <select aria-label="PBMAC1 hash" value={hash} disabled={!ready} style={select} onChange={(e) => setHash(e.target.value as MacHashName)}>
              {MAC_HASH_NAMES.map((n) => <option key={n} value={n}>HMAC-{n}</option>)}
            </select>
          </label>
          <label style={label}>
            PBKDF2 iterations
            <select aria-label="PBKDF2 iterations" value={iterations} disabled={!ready} style={select} onChange={(e) => setIterations(Number(e.target.value))}>
              {ITERATION_CHOICES.map((c) => <option key={c} value={c}>{c.toLocaleString("en-US")}</option>)}
            </select>
          </label>
          <Button onClick={() => setRuns((x) => x + 1)} disabled={!ready}>Run the PBMAC1 exchange again</Button>
        </div>
        <CryptrecLine names={[set]} />
        <p aria-live="polite" data-cmp-mac-outcome style={{ ...text, color: !outcome ? colors.textMute : outcome.ok ? colors.success : colors.danger }}>
          {!ready ? "Put the hierarchy back, on the first tab, to run the PBMAC1 exchange: it needs the root's, the intermediate CA's and the issuing CA's certificates, unbroken."
            : working ? "Working: running the PBMAC1 exchange." : error ? `The PBMAC1 exchange could not run: ${error}.` : outcome?.text}
        </p>
        {run && (
          <>
            <ReplayControls steps={steps} {...replay} what="the PBMAC1 exchange" />
            <ScrollRegion aria-label="The PBMAC1 exchange, drawn">
              <div style={{ minWidth: narrow ? FIGURE_MIN_PX : undefined }}>
                <SequenceSvg id="ca-cmp-mac" title={`The CMP exchange protected with PBMAC1, for an ${run.set} certificate, step by step`}
                             lanes={CMP_MAC_LANES} steps={steps} cursor={replay.state.cursor} sideTitle="At each party" sideRows={CMP_MAC_ROWS}
                             ci={CMP_MAC_CI} />
              </div>
            </ScrollRegion>
            <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%", marginTop: 8 }}>
              <caption style={{ ...text, textAlign: "left", color: colors.textPri, paddingBottom: 4 }}>The request&apos;s protection, as the ir carries it</caption>
              <tbody>
                {cmpMacFacts(run).map(([k, v]) => (
                  <tr key={k}><th style={{ ...head, width: "30%" }}>{k}</th><td style={{ ...cell, overflowWrap: "anywhere" }}>{v}</td></tr>
                ))}
              </tbody>
            </table>
            <details>
              <summary style={{ fontSize: 12, color: colors.textSec, cursor: "pointer" }}>The {run.checks.length} checks, one by one</summary>
            <ScrollRegion aria-label="Checks of the PBMAC1 exchange">
              <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                              minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined, marginTop: 8 }}>
                <thead><tr>{["By", "On", "Check", "Result", "Detail"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
                <tbody>
                  {run.checks.map((c, i) => (
                    <tr key={`${i}/${c.by}/${c.on}/${c.name}`}>
                      <td style={{ ...cell, whiteSpace: "nowrap" }}>{c.by}</td>
                      <td style={cell}>{c.on}</td>
                      <td style={cell}>{c.name}</td>
                      <td style={{ ...cell, color: c.ok ? colors.success : colors.danger, whiteSpace: "nowrap" }}>{c.ok ? "passes" : "fails"}</td>
                      <td style={{ ...cell, wordBreak: "break-word" }}>{c.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollRegion>
            </details>
          </>
        )}
        <p style={{ ...text, marginBottom: 0 }}>
          RFC 9481 sets no minimum for PBMAC1&apos;s parameters. These parties take PBKDF2 with HMAC-SHA-256, -384 or -512, a salt
          of at least {PBMAC1_POLICY.minSaltBytes} octets and at least {PBMAC1_POLICY.minIterations.toLocaleString("en-US")} iterations,
          which RFC 8018 sections 4.1 and 4.2 recommend and do not require; at most {PBMAC1_POLICY.maxIterations.toLocaleString("en-US")} iterations,
          so that a message nobody has authenticated cannot keep a party computing; and a key length that is given and is the
          MAC&apos;s output length. The last two are this lab&apos;s own. In CI, Bouncy Castle 1.87 verifies the PBMAC1 of every
          message this code makes, with the same secret, and refuses the ones broken here, and this code&apos;s checks read
          exchanges Bouncy Castle makes; it takes 100 iterations and a 4-octet salt, which these parties refuse (row 4.4h.102).
          OpenSSL 4.1.1&apos;s cmp client, given the secret, protects its request with PasswordBasedMac, the older algorithm, in
          cmp2000: this CA answers badAlg and unsupportedVersion (row 4.4h.103).
        </p>
      </Panel>

      <Panel title="Break the PBMAC1 exchange" style={{ marginBottom: 12 }}>
        <p style={{ ...text, marginTop: 0 }}>
          Each button runs the exchange again with one thing wrong. A request protected with another secret, one whose salt or
          iteration count was changed after it was protected and one whose MAC is cut short all fail the same way, at the MAC:
          the CA cannot tell them apart, and answers badMessageCheck, RFC 9810&apos;s failInfo for an integrity check that
          failed. A reference number the CA does not know gets the same answer (RFC 9483 section 3.5), and no MAC is computed
          for it. A request protected with PasswordBasedMac (RFC 9810 section 5.1.3 on shared secret information) carries a correct MAC of the older kind;
          this CA takes PBMAC1 alone, which RFC 9481 section 7.1 recommends over it, and answers badAlg without computing it. A
          request with 100 iterations or a 4-octet salt is under what RFC 8018 recommends, and this CA answers badAlg; neither
          is a rule of RFC 9481. Each of these the CA answers with an error message, which RFC 9810 section 5.3.21 has a CA
          sign; the end entity, holding no trust anchor yet, cannot check whose signature it is, and stops either way. A broken
          proof of possession is answered with an ip that rejects, badPOP, still MAC-protected (RFC 9483 section 3.6.2); and a
          response whose MAC has a changed byte stops the end entity before it reads the certificate.
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {CMP_MAC_TAMPERS.map((t) => (
            <Button key={t.id} variant={tamper === t.id ? "primary" : "secondary"} pressed={tamper === t.id} onClick={() => setTamper(t.id)} disabled={!ready}>{t.label}</Button>
          ))}
          <Button variant="ghost" onClick={() => setTamper(null)} disabled={!tamper}>Put the PBMAC1 exchange back</Button>
        </div>
      </Panel>
    </>
  );
}
