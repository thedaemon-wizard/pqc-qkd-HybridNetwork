import { useEffect, useMemo, useRef, useState } from "react";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import SequenceSvg from "./replay/SequenceSvg";
import { useReplay } from "./replay/useReplay";
import { colors } from "../lib/commonStyles";
import { checkPath, type Hierarchy } from "../lib/pki/hierarchy";
import { KEPT_ATTRIBUTES, Pkcs11Token, type AttributeName, type Pkcs11Call } from "../lib/pki/pkcs11Model";
import { breakToken, ModelDriver, tokenCa, TOKEN_BREAKS, type TokenBreakId } from "../lib/pki/pkcs11Script";
import { TOKEN_CI, TOKEN_LANES, TOKEN_ROWS, tokenSteps } from "../lib/replay/tokenSteps";

/**
 * /ca's issuing CA with its key in a model of a PKCS#11 3.2 token (OASIS Standard, 3 June 2026): the token makes the
 * ML-DSA-65 key pair inside it, the private key sensitive and not extractable, and signs the issuing CA's request, the
 * end entity's certificate and the CRL; the hierarchy then gets every check /ca makes. Each way of asking the token for
 * what it must refuse runs one more request. The model's code is lib/pki/pkcs11Model.ts and pkcs11Script.ts, held by
 * checklist rows 4.4h.41 (the standard's answers) and 4.4h.42 (the same requests asked of Kryoptic 1.5.5 in CI); this
 * section is row 4.4h.43.
 */

const NARROW_TABLE_MIN_PX = 560;
const FIGURE_MIN_PX = 600;
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const text = { fontSize: 12, color: colors.textSec };

interface Run {
  /** The hierarchy the token's key signed in. */
  hierarchy: Hierarchy;
  calls: Pkcs11Call[];
  kept: Partial<Record<AttributeName, boolean>>;
  checks: number;
  failing: string[];
  refused?: { label: string; rv: string; expect: string; why: string };
}

export default function TokenCaSection({ narrow, onLog, onMade }: {
  narrow: boolean; onLog: (line: string) => void;
  /** The hierarchy whose issuing CA's key the token holds, for the page's CBOM; null when it could not be made. */
  onMade?: (h: Hierarchy | null) => void;
}) {
  const [runs, setRuns] = useState(0);
  const [asked, setAsked] = useState<TokenBreakId | null>(null);
  const [run, setRun] = useState<Run | null>(null);
  const [working, setWorking] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const job = useRef(0);
  const log = useRef(onLog);
  log.current = onLog;
  const made = useRef(onMade);
  made.current = onMade;

  useEffect(() => {
    const n = ++job.current;
    setWorking(true);
    setError(null);
    const token = new Pkcs11Token(random);
    const d = new ModelDriver(token);
    (async (): Promise<Run> => {
      const ca = await tokenCa(d, new Date(), random);
      const reports = checkPath(ca.hierarchy, new Date(ca.hierarchy.madeAt.getTime() + 60_000));
      const all = reports.flatMap((r) => [...r.request, ...r.checks]);
      let refused: Run["refused"];
      if (asked) {
        const b = TOKEN_BREAKS.find((x) => x.id === asked)!;
        refused = { label: b.label, rv: await breakToken(d, ca.handle, asked), expect: b.expect, why: b.why };
      }
      return { hierarchy: ca.hierarchy, calls: [...token.calls], kept: ca.kept, checks: all.length, failing: all.filter((c) => !c.ok).map((c) => c.name),
        ...(refused ? { refused } : {}) };
    })()
      .then((r) => {
        if (n !== job.current) return;
        setRun(r);
        made.current?.(r.hierarchy);
        log.current(`the issuing CA's key in a PKCS#11 token (model): ${r.calls.length} calls to the token, `
          + `${r.failing.length ? `${r.failing.length} checks failing` : `all ${r.checks} checks of the hierarchy passing`}`
          + (r.refused ? `; then "${r.refused.label}": the token answered ${r.refused.rv}` : ""));
      })
      .catch((e: unknown) => {
        if (n !== job.current) return;
        setRun(null);
        made.current?.(null);
        setError((e as Error).message);
        log.current(`could not make the issuing CA's key in the token: ${(e as Error).message}`);
      })
      .finally(() => { if (n === job.current) setWorking(false); });
  }, [runs, asked]);

  const steps = useMemo(() => (run ? tokenSteps(run.calls, run.refused?.why) : []), [run]);
  const replay = useReplay(steps);
  const table = { borderCollapse: "collapse" as const, ...text, width: "100%", minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined };

  return (
    <>
      <Panel title="The issuing CA's key in a PKCS#11 token, a model" style={{ marginBottom: 12 }}>
        <p style={{ ...text, marginTop: 0 }}>
          A CA usually keeps its key behind an interface that makes the key and signs with it without ever handing it out.
          PKCS#11 3.2 (OASIS Standard, 3 June 2026) is such an interface, with ML-DSA in it. Here a model of a PKCS#11 3.2
          token makes the issuing CA&apos;s ML-DSA-65 key pair inside it, the private key sensitive and not extractable, and
          signs the issuing CA&apos;s request, the end entity&apos;s certificate and the CRL; the CA&apos;s software holds only
          handles. Every call and the token&apos;s answer is drawn below. The token is a model in this tab, not a device, and its
          keys are kept nowhere; the same requests are asked of a real software token, Kryoptic 1.5.5, in CI.
        </p>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
          <Button onClick={() => setRuns((x) => x + 1)}>Make the token and the hierarchy again</Button>
        </div>
        <p aria-live="polite" style={{ ...text, color: colors.textMute }}>
          {working ? "Working: making the key pair in the token and the hierarchy."
            : error ? `The token could not be used: ${error}.`
              : run ? (run.failing.length ? `The hierarchy fails ${run.failing.length} checks: ${run.failing.join("; ")}.`
                : `The token made the key pair and signed the issuing CA's request, the end entity's certificate and the CRL: `
                  + `${run.calls.length} calls to the token, and the hierarchy passes all ${run.checks} checks.`)
                + (run.refused ? ` Then the page asked: "${run.refused.label}". The token answered ${run.refused.rv}`
                  + `${run.refused.rv === run.refused.expect ? `, as PKCS#11 3.2 says: ${run.refused.why}.` : `, where PKCS#11 3.2 gives ${run.refused.expect}.`}` : "")
                : ""}
        </p>
        {run && (
          <>
            <ReplayControls steps={steps} {...replay} what="the calls to the token" />
            <ScrollRegion aria-label="The calls to the token, drawn">
              <div style={{ minWidth: narrow ? FIGURE_MIN_PX : undefined }}>
                <SequenceSvg id="ca-token" title="The issuing CA's software and a PKCS#11 3.2 token, call by call" lanes={TOKEN_LANES}
                             steps={steps} cursor={replay.state.cursor} sideTitle="Where it is" sideRows={TOKEN_ROWS} ci={TOKEN_CI} />
              </div>
            </ScrollRegion>
            <ScrollRegion aria-label="How the token keeps the issuing CA's private key">
              <table style={{ ...table, marginTop: 8 }}>
                <thead><tr>{["The private key's attribute", "Value"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
                <tbody>
                  {KEPT_ATTRIBUTES.map((a) => (
                    <tr key={a}><td style={cell}>{a}</td><td style={cell}>{run.kept[a] === undefined ? "not read" : run.kept[a] ? "TRUE" : "FALSE"}</td></tr>
                  ))}
                </tbody>
              </table>
            </ScrollRegion>
            <ScrollRegion aria-label="Calls to the token">
              <table style={{ ...table, marginTop: 8 }}>
                <thead><tr>{["#", "Function", "Asked", "Answer"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
                <tbody>
                  {run.calls.map((c, i) => (
                    <tr key={`${i}/${c.fn}`}>
                      <td style={cell}>{i + 1}</td>
                      <td style={{ ...cell, whiteSpace: "nowrap" }}>{c.fn}</td>
                      <td style={{ ...cell, wordBreak: "break-word" }}>{c.args}</td>
                      <td style={{ ...cell, color: c.rv === "CKR_OK" ? colors.success : colors.danger, whiteSpace: "nowrap" }}>{c.rv}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollRegion>
          </>
        )}
      </Panel>

      <Panel title="Ask the token for what it must refuse" style={{ marginBottom: 12 }}>
        <p style={{ ...text, marginTop: 0 }}>
          Each button makes the token and the hierarchy again and then asks the token for one thing PKCS#11 3.2 says it must
          refuse. The token answers with the return value the standard gives, and the private key stays where it is.
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {TOKEN_BREAKS.map((b) => (
            <Button key={b.id} variant={asked === b.id ? "primary" : "secondary"} onClick={() => setAsked(b.id)}>{b.label}</Button>
          ))}
          <Button variant="ghost" onClick={() => setAsked(null)} disabled={!asked}>Put the token back</Button>
        </div>
      </Panel>
    </>
  );
}
