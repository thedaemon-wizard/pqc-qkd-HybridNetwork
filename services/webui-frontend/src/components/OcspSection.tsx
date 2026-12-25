import { useEffect, useRef, useState } from "react";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { downloadBytes } from "../lib/exporters";
import { REASON } from "../lib/pki/crl";
import { ALGORITHM_BY_OID } from "../lib/pki/build";
import { hex, readOid } from "../lib/pki/der";
import type { Hierarchy } from "../lib/pki/hierarchy";
import { OCSP_LIFETIME_MS, RESPONSE_STATUS, type CertStatus } from "../lib/pki/ocsp";
import { OCSP_SIGNERS, OCSP_TAMPERS, runOcsp, type OcspRun, type OcspSignerId, type OcspTamperId } from "../lib/pki/ocspScenario";
import { commonName, readCertificate } from "../lib/pki/x509";

/**
 * /ca's OCSP section: the client asks the issuing CA's responder about the end entity's certificate (RFC 6960), in the
 * profile of RFC 9919 with the nonce of RFC 9654; the answer, signed with ML-DSA by the CA itself or by a delegate it
 * issued, carries the status the issuing CA's CRL above gives; the client checks it. The responder is a function of
 * this page (lib/pki/ocspScenario.ts): nothing is fetched. Checklist rows 4.4h.79 (the model), 4.4h.80 (OpenSSL 4.1.1
 * in CI), 4.4h.81 (on the demo), 4.4h.82 (Bouncy Castle 1.87 in CI) and 4.4h.83 (the CBOM).
 */

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const text = { fontSize: 12, color: colors.textSec };
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const NARROW_TABLE_MIN_PX = 560;

export const statusText = (s: CertStatus) => (s.kind === "revoked"
  ? `revoked at ${s.at.toISOString()}${s.reason === undefined ? "" : `, reason ${REASON[s.reason] ?? s.reason}`}` : s.kind);

/** What the client made of the answer, in one sentence (exported for its test). */
export function ocspOutcome(r: OcspRun): { accepted: boolean; text: string } {
  const failed = r.checks.filter((c) => !c.ok);
  const expected = r.tamper ? OCSP_TAMPERS.find((t) => t.id === r.tamper)!.check : undefined;
  const tail = expected ? ` (expected: ${expected})` : "";
  if (r.readResponse.status !== 0) {
    return { accepted: false, text: `The responder answers ${RESPONSE_STATUS[r.readResponse.status]}, nothing signed: the client has no status.${tail}` };
  }
  if (failed.length) return { accepted: false, text: `The client refuses the answer: ${failed[0].name}: ${failed[0].detail}.${tail}` };
  return { accepted: true, text: `The client takes the answer: the end entity's certificate is ${statusText(r.status!)}, `
    + `signed by ${r.delegate ? "a delegate the issuing CA certified" : "the issuing CA itself"}, ${r.checks.length} checks passing.` };
}

/** The lines the page shows of the request and the answer. */
export function ocspFacts(r: OcspRun): [string, string][] {
  const q = r.readRequest;
  const b = r.readResponse.basic;
  const rows: [string, string][] = [
    ["Request", `${r.request.length} bytes, unsigned, ${q.certIds.length} certificate`],
    ["CertID", `${q.certIds[0].hashOid === "2.16.840.1.101.3.4.2.1" ? "SHA-256" : q.certIds[0].hashOid} of the issuer's name and key, serial ${q.certIds[0].serial.toString(16)}`],
    ["Nonce", q.nonce ? `${q.nonce.length} octets` : "none"],
    ["responseStatus", `${RESPONSE_STATUS[r.readResponse.status]} (${r.readResponse.status})`],
  ];
  if (!b) return rows;
  const single = b.responses[0];
  rows.push(
    ["Answer", `${r.response.length} bytes, a BasicOCSPResponse`],
    ["ResponderID", b.responderId.byKey ? `byKey ${hex(b.responderId.byKey)} (SHA-1 of the signer's key)` : "byName"],
    ["Signed by", r.delegate ? `a delegate, ${commonName(readCertificate(r.delegate).subject) ?? "unnamed"}, its certificate in certs` : "the issuing CA"],
    ["Signature", `${ALGORITHM_BY_OID[readOid(b.outerAlgorithm.children[0])]?.name ?? readOid(b.outerAlgorithm.children[0])}, ${b.signature.length} bytes`],
    ["producedAt", b.producedAt.toISOString()],
    ["certStatus", single ? statusText(single.status) : "none"],
    ["thisUpdate", single ? single.thisUpdate.toISOString() : "none"],
    ["nextUpdate", single?.nextUpdate ? single.nextUpdate.toISOString() : "none"],
    ["Nonce echoed", b.nonce ? `${b.nonce.length} octets` : "none"],
  );
  return rows;
}

export default function OcspSection({ h, narrow, onLog, onMade }: {
  h: Hierarchy; narrow: boolean; onLog: (line: string) => void;
  /** The run as it ends, for the page's CBOM (null while there is none). */
  onMade?: (r: OcspRun | null) => void;
}) {
  const [signer, setSigner] = useState<OcspSignerId>("ca");
  const [tamper, setTamper] = useState<OcspTamperId | null>(null);
  const [runs, setRuns] = useState(0);
  const [run, setRun] = useState<OcspRun | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [working, setWorking] = useState(true);
  const job = useRef(0);
  const ready = !!h.tiers[2].cert && !!h.tiers[3].cert;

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
    runOcsp(h, signer, random, new Date(h.madeAt.getTime() + 60_000), tamper ?? undefined)
      .then((r) => {
        if (n !== job.current) return;
        setRun(r);
        onMade?.(r);
        const o = ocspOutcome(r);
        onLog(`asked the OCSP responder about the end entity${tamper ? `, broken: ${OCSP_TAMPERS.find((t) => t.id === tamper)!.label}` : ""}: ${o.text}`);
      })
      .catch((e) => {
        if (n !== job.current) return;
        setRun(null);
        onMade?.(null);
        setError((e as Error).message);
      })
      .finally(() => { if (n === job.current) setWorking(false); });
    // onLog and onMade are the page's, the same functions for the page's life, and so not dependencies.
  }, [h, signer, tamper, runs, ready]);

  const outcome = run ? ocspOutcome(run) : null;
  return (
    <>
      <Panel title="Certificate status by OCSP, signed with ML-DSA" style={{ marginBottom: 12 }}>
        <p style={{ ...text, marginTop: 0 }}>
          The client asks the issuing CA&apos;s OCSP responder about the end entity&apos;s certificate (RFC 6960), as the profile of
          RFC 9919 asks: one certificate, its CertID the SHA-256 of the issuer&apos;s name and key, and a 32-octet nonce (RFC 9654).
          The answer carries the status the issuing CA&apos;s CRL above gives, revoked if it lists the end entity and good
          otherwise. The CA signs it itself with its own algorithm above, by default the composite id-MLDSA65-ECDSA-P384-SHA512
          (RFC 10073) or ML-DSA alone (RFC 9881), or a delegated responder signs it with ML-DSA-65, its certificate issued by the
          CA with id-kp-OCSPSigning and id-pkix-ocsp-nocheck; the answer names its signer byKey. The client checks it as RFC 6960
          section 3.2 asks, and that only the CA or such a delegate signed it (Authorized Responders, under section 4.2.2). The responder is a model in
          this tab, and its answers hold {OCSP_LIFETIME_MS / 3_600_000} hours.
        </p>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
          <label style={{ ...text, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap", minWidth: 0, maxWidth: "100%" }}>
            Signed by
            <select aria-label="OCSP answer signed by" value={signer} disabled={!ready} style={{ minWidth: 0, maxWidth: "100%" }}
                    onChange={(e) => setSigner(e.target.value as OcspSignerId)}>
              {OCSP_SIGNERS.map((s) => <option key={s.id} value={s.id}>{s.label}</option>)}
            </select>
          </label>
          <Button onClick={() => setRuns((x) => x + 1)} disabled={!ready}>Ask the OCSP responder again</Button>
        </div>
        <p aria-live="polite" data-ocsp-outcome style={{ ...text, color: !outcome ? colors.textMute : outcome.accepted ? colors.success : colors.danger }}>
          {!ready ? "Put the hierarchy back to ask about the end entity: the issuing CA and the end entity must be certified."
            : working ? "Working: asking the OCSP responder." : error ? `The OCSP exchange could not run: ${error}.` : outcome?.text}
        </p>
        {run && (
          <>
            <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%" }}>
              <tbody>
                {ocspFacts(run).map(([k, v]) => (
                  <tr key={k}><th style={{ ...head, width: "30%" }}>{k}</th><td style={{ ...cell, overflowWrap: "anywhere" }}>{v}</td></tr>
                ))}
              </tbody>
            </table>
            <ScrollRegion aria-label="The client's checks of the OCSP answer">
              <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                              minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined, marginTop: 8 }}>
                <thead><tr>{["Check", "Result", "Detail"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
                <tbody>
                  {run.checks.map((c) => (
                    <tr key={c.name}>
                      <td style={cell}>{c.name}</td>
                      <td style={{ ...cell, color: c.ok ? colors.success : colors.danger, whiteSpace: "nowrap" }}>{c.ok ? "passes" : "fails"}</td>
                      <td style={{ ...cell, wordBreak: "break-word" }}>{c.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollRegion>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
              <Button variant="ghost" onClick={() => downloadBytes("ca-ocsp-request", "der", run.request, "application/ocsp-request")}>Save the request (DER)</Button>
              <Button variant="ghost" onClick={() => downloadBytes("ca-ocsp-response", "der", run.response, "application/ocsp-response")}>Save the answer (DER)</Button>
            </div>
          </>
        )}
        <p style={{ ...text, marginBottom: 0 }}>
          In CI, on an ML-DSA hierarchy (OpenSSL 4.1.1 has no composite ML-DSA), OpenSSL 4.1.1&apos;s ocsp verifies this code&apos;s
          answers, the CA&apos;s own and its delegate&apos;s, and refuses one
          with a byte of its signature changed; as the CA&apos;s delegate it answers this code&apos;s requests, which this code
          checks; and it verifies this code&apos;s answer to its own request (row 4.4h.80). Bouncy Castle 1.87 does the same both
          ways, and verifies the composite answers of the default hierarchy, which OpenSSL cannot read (row 4.4h.82).
          OpenSSL&apos;s defaults differ from
          RFC 9919 and RFC 9654, recorded there: its answers name the responder byName and leave out nextUpdate unless asked
          (-resp_key_id, -ndays), it answers a nonce of 0 or 129 octets, which a responder must refuse, and its own requests hash
          the CertID with SHA-1 and carry a 16-octet nonce.
        </p>
      </Panel>

      <Panel title="Break the OCSP exchange" style={{ marginBottom: 12 }}>
        <p style={{ ...text, marginTop: 0 }}>
          Each button asks again with one thing wrong. The client must refuse the answer at the check that names it, or the
          responder must refuse the request: a nonce over 128 octets is malformedRequest (RFC 9654), and a CertID of another
          CA&apos;s key is unauthorized, the responder holding no records for it (RFC 9919 section 3.2.3).
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {OCSP_TAMPERS.map((t) => (
            <Button key={t.id} variant={tamper === t.id ? "primary" : "secondary"} onClick={() => setTamper(t.id)} disabled={!ready}>{t.label}</Button>
          ))}
          <Button variant="ghost" onClick={() => setTamper(null)} disabled={!tamper}>Put the OCSP exchange back</Button>
        </div>
      </Panel>
    </>
  );
}
