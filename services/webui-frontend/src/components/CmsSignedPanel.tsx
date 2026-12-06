import { useState } from "react";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { downloadText } from "../lib/exporters";
import {
  cmsDigestOf, compositeSignedData, verifyCompositeSignedData, withContentChanged, withSignatureHalfChanged,
  type CompositeSigner, type SignedDataOptions, type SignedDataReport,
} from "../lib/pki/cmsSigned";
import { COMPOSITES } from "../lib/pki/composite";
import { toPem } from "../lib/pki/der";
import { traditionalName } from "../lib/pki/traditional";
import type { Certificate } from "../lib/pki/x509";

/**
 * The /pki section that signs a message as a CMS SignedData with the end entity's composite key, as RFC 10082 profiles
 * it, and checks it against the end entity's certificate (src/lib/pki/cmsSigned.ts). Each break button makes the
 * SignedData differently from RFC 10082, or changes one bit of it, and the table shows which check stops it.
 * Nothing leaves the tab but the PEM the download button writes. Checklist rows 4.4f.21 and 4.4f.23.
 */

type BreakId = "digest" | "params" | "no-md" | "protection" | "content" | "mldsa" | "traditional";

const BREAKS: { id: BreakId; label: string }[] = [
  { id: "digest", label: "Another digest in SignerInfo" },
  { id: "params", label: "NULL parameters" },
  { id: "no-md", label: "No message-digest attribute" },
  { id: "protection", label: "Algorithm protection names another composite" },
  { id: "content", label: "One changed bit of the content" },
  { id: "mldsa", label: "One changed bit of the ML-DSA half" },
  { id: "traditional", label: "One changed bit of the traditional half" },
];

interface Signed {
  der: Uint8Array;
  report: SignedDataReport;
  broken: BreakId | null;
}

interface Props {
  /** The end entity's composite and its signing function, or null when its key is ML-DSA alone. */
  signer: CompositeSigner | null;
  cert: Certificate;
  narrow: boolean;
  note: (line: string) => void;
}

const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const text = { fontSize: 12, color: colors.textSec };

export default function CmsSignedPanel({ signer, cert, narrow, note }: Props) {
  const [message, setMessage] = useState("A message signed with the end entity's composite key");
  const [signed, setSigned] = useState<Signed | null>(null);
  const [working, setWorking] = useState(false);

  const make = async (broken: BreakId | null) => {
    if (!signer) return;
    setWorking(true);
    try {
      const content = new TextEncoder().encode(message);
      const own = cmsDigestOf(signer.alg);
      const other = cmsDigestOf(COMPOSITES.find((a) => cmsDigestOf(a).oid !== own.oid && a.ph !== "SHAKE256/64")!);
      const opts: SignedDataOptions = { signedAttributes: { signingTime: new Date() }, includeCertificate: true };
      if (broken === "digest") opts.digestAlgorithm = other;
      if (broken === "params") opts.nullParameters = true;
      if (broken === "no-md") opts.omitMessageDigest = true;
      if (broken === "protection") opts.protectionSignatureAlgorithm = COMPOSITES.find((a) => a.oid !== signer.alg.oid)!.oid;
      let der = await compositeSignedData(signer, cert, content, opts);
      if (broken === "content") der = withContentChanged(der);
      if (broken === "mldsa" || broken === "traditional") der = withSignatureHalfChanged(der, signer.alg, broken);
      const report = verifyCompositeSignedData(der, cert);
      setSigned({ der, report, broken });
      note(`signed a ${der.length}-byte CMS SignedData with ${signer.alg.name}${broken ? `, broken: ${BREAKS.find((b) => b.id === broken)!.label}` : ""}; ` +
        `${report.ok ? "it verifies" : `it fails: ${report.checks.filter((c) => !c.ok).map((c) => c.name).join("; ")}`}`);
    } finally {
      setWorking(false);
    }
  };

  return (
    <Panel title="Sign a message as CMS (RFC 10082)" style={{ marginBottom: 12 }}>
      <p style={{ ...text, marginTop: 0 }}>
        A SignedData (RFC 5652) with the end entity as its one signer, as RFC 10082 profiles Composite ML-DSA in the CMS:
        the digest is the composite&apos;s own pre-hash (Table 1), the AlgorithmIdentifiers have no parameters, the
        signed attributes carry the content type, the signing time, the message digest and CMSAlgorithmProtection (RFC
        6211, which names the two algorithms against their substitution), and the signature covers them with the empty
        context string. It is checked here against the end entity&apos;s certificate, which the
        SignedData also carries. The same code verifies RFC 10082&apos;s own example (Appendix B) with RFC 10073&apos;s
        certificate for it, in the tests: checklist row 4.4f.21.
      </p>
      {!signer ? (
        <p style={{ ...text, color: colors.textMute }}>
          This section needs a composite end entity: choose one of the Composite ML-DSA algorithms for it above. (ML-DSA
          alone in the CMS is RFC 9882&apos;s, which this page does not make.)
        </p>
      ) : (
        <>
          <label style={{ ...text, display: "block", marginBottom: 8 }}>Message
            <textarea aria-label="Message to sign" value={message} onChange={(e) => setMessage(e.target.value)} rows={2}
                      style={{ display: "block", width: "100%", boxSizing: "border-box", marginTop: 4 }} />
          </label>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
            <Button variant={signed && !signed.broken ? "primary" : "secondary"} onClick={() => void make(null)} disabled={working}>
              Sign with {signer.alg.name.replace(/^id-/, "")}
            </Button>
            {BREAKS.map((b) => (
              <Button key={b.id} variant={signed?.broken === b.id ? "primary" : "secondary"} onClick={() => void make(b.id)}
                      disabled={working}>
                {b.label}
              </Button>
            ))}
            {signed && (
              <Button variant="ghost" onClick={() => downloadText("pki-signed-data", "pem", toPem("CMS", signed.der))}>
                Download the SignedData (PEM)
              </Button>
            )}
          </div>
          {working && <p aria-live="polite" style={{ ...text, color: colors.textMute }}>Signing.</p>}
          {signed && (
            <>
              <p aria-live="polite" style={text}>
                {signed.der.length} bytes; {signer.alg.name}, digest {cmsDigestOf(signer.alg).name}, a signature of the
                {" "}{signer.alg.mldsa.name} half and the {traditionalName(signer.alg.trad)} half.
                {" "}{signed.report.ok ? "It verifies." : "It fails."}
              </p>
              <ScrollRegion aria-label="Checks of the SignedData">
                <table style={{ borderCollapse: "collapse", ...text, width: "100%", minWidth: narrow ? 560 : undefined }}>
                  <caption style={{ textAlign: "left", color: colors.textPri, padding: "4px 8px" }}>
                    {signed.broken ? `Broken: ${BREAKS.find((b) => b.id === signed.broken)!.label}` : "As RFC 10082 has it"}
                  </caption>
                  <tbody>
                    {signed.report.checks.map((c) => (
                      <tr key={c.name}>
                        <td style={cell}>{c.name}</td>
                        <td style={{ ...cell, color: c.ok ? colors.success : colors.danger }}>{c.ok ? "passes" : "fails"}</td>
                        <td style={{ ...cell, wordBreak: "break-word" }}>{c.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </ScrollRegion>
              {signed.report.notes.map((n) => <p key={n} style={{ ...text, color: colors.textMute }}>Note: {n}.</p>)}
            </>
          )}
        </>
      )}
    </Panel>
  );
}
