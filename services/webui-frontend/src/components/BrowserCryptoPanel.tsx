import { useState } from "react";
import { useNarrowLayout } from "../lib/layout";
import { colors } from "../lib/commonStyles";
import {
  browserName, browserSubtle, compareMlDsa, compareMlKem, ML_DSA_SETS, ML_KEM_SETS, type BrowserRun,
} from "../lib/pki/browserCrypto";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";

/**
 * A lab's ML-DSA or ML-KEM compared with the browser's own (src/lib/pki/browserCrypto.ts): a button that runs the
 * comparison in this tab, and the result of each check. The result element carries data-browser-crypto ("pass",
 * "fail" or "unavailable") for scripts/spa_tabs_smoke.py, which presses the button in Chrome (rows 4.4f.16, 4.4g.12).
 */
export interface BrowserCryptoPanelProps {
  kind: "ml-dsa" | "ml-kem";
}

const NARROW_TABLE_MIN_PX = 560;
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

export const BROWSER_CRYPTO_BUTTON = { "ml-dsa": "Compare with this browser's own ML-DSA", "ml-kem": "Compare with this browser's own ML-KEM" } as const;

export default function BrowserCryptoPanel({ kind }: BrowserCryptoPanelProps) {
  const narrow = useNarrowLayout();
  const [run, setRun] = useState<BrowserRun | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const name = kind === "ml-dsa" ? "ML-DSA" : "ML-KEM";
  const sets = kind === "ml-dsa" ? ML_DSA_SETS : ML_KEM_SETS;
  const browser = typeof navigator === "undefined" ? null : browserName(navigator.userAgent);
  const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };

  const compare = async () => {
    setBusy(true);
    setError(null);
    try {
      setRun(kind === "ml-dsa" ? await compareMlDsa(browserSubtle(), random) : await compareMlKem(browserSubtle(), random));
    } catch (e) {
      setRun(null);
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const failed = run?.available ? run.checks.filter((c) => !c.pass).length : 0;
  const state = error ? "fail" : !run ? null : !run.available ? "unavailable" : failed ? "fail" : "pass";
  const summary = error
    ? `The comparison stopped: ${error}.`
    : !run ? null
    : !run.available ? `This browser's Web Cryptography API has no ${run.missing} (${run.why}); nothing was compared. Chrome has ML-DSA and ML-KEM from version 155.`
    : `${run.checks.length - failed} of ${run.checks.length} checks pass with ${browser ? `${browser}'s` : "this browser's"} own ${name}${failed ? `; ${failed} fail` : ""}.`;

  return (
    <Panel title={`The page's ${name} against this browser's own`} style={{ marginBottom: 12 }}>
      <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
        This page computes {name} with @noble/post-quantum. Browsers have begun to carry their own: the Web Cryptography
        API&apos;s post-quantum algorithms (WICG&apos;s &quot;Modern Algorithms in the Web Cryptography API&quot;, a draft
        community group report; Chrome from version 155). The button compares the two in this tab, for{" "}
        {sets.join(", ")}: the same public key from the same seed, {kind === "ml-dsa"
          ? "each side's signature verifying on the other, under a context too, and a changed message failing in both"
          : "each side decapsulating what the other encapsulated to the same shared secret, and a changed ciphertext giving both the same implicit-rejection value"}.
        The keys are made in this tab and kept nowhere; nothing is sent.
      </p>
      <Button variant="secondary" onClick={() => void compare()} disabled={busy}>
        {BROWSER_CRYPTO_BUTTON[kind]}
      </Button>
      {busy && <p aria-live="polite" style={{ fontSize: 12, color: colors.textMute }}>Comparing…</p>}
      {summary && (
        <p data-browser-crypto={state ?? undefined} aria-live="polite"
           style={{ fontSize: 12, color: state === "pass" ? colors.success : state === "unavailable" ? colors.warn : colors.danger }}>
          {summary}
        </p>
      )}
      {run?.available && (
        <ScrollRegion aria-label="The checks against this browser's own" style={{ marginTop: 8 }}>
          <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                          minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined }}>
            <tbody>
              {run.checks.map((c) => (
                <tr key={`${c.set} ${c.name}`}>
                  <td style={cell}>{c.set}</td>
                  <td style={cell}>{c.name}</td>
                  <td style={{ ...cell, color: c.pass ? colors.success : colors.danger }}>{c.pass ? "passes" : "fails"}</td>
                  <td style={cell}>{c.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      )}
    </Panel>
  );
}
