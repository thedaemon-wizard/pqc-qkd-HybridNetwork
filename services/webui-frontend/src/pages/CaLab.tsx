import { useEffect, useMemo, useRef, useState } from "react";
import Button from "../components/Button";
import E2eStepLink from "../components/E2eStepLink";
import MtcSection from "../components/MtcSection";
import ExportToolbar from "../components/ExportToolbar";
import PageHeader from "../components/PageHeader";
import Panel from "../components/Panel";
import FlowSvg from "../components/replay/FlowSvg";
import ReplayControls from "../components/replay/ReplayControls";
import SequenceSvg from "../components/replay/SequenceSvg";
import { useReplay } from "../components/replay/useReplay";
import ScrollRegion from "../components/ScrollRegion";
import { colors } from "../lib/commonStyles";
import { downloadText } from "../lib/exporters";
import { narrowColumns, useNarrowLayout } from "../lib/layout";
import { ALGORITHMS, ALGORITHM_BY_OID, authorityKeyId, subjectKeyId, type SetName } from "../lib/pki/build";
import { CMP_TAMPERS, runCmp, type CmpRun, type CmpTamperId } from "../lib/pki/cmp";
import { CRL_CHECK, describeCrl } from "../lib/pki/crl";
import { hex, readOid, toPem } from "../lib/pki/der";
import {
  checkPath, COMPOSITE_DEFAULT, expectedHierarchyFailure, HIERARCHY_TAMPERS, makeHierarchy, makeMlDsaHierarchy, TIERS,
  type Hierarchy, type HierarchyTamperId, type Tier, type TierReport,
} from "../lib/pki/hierarchy";
import { ML_KEM_BY_NAME, ML_KEM_SETS, type MlKemSetName } from "../lib/pki/mlkemKeys";
import { basicConstraints, keyUsage, nameText, type Certificate } from "../lib/pki/x509";
import { CMP_CI, CMP_LANES, CMP_ROWS, cmpSteps } from "../lib/replay/cmpSteps";
import { CA_CI, CA_FIGURE, CA_HEADER, caEdges, caNodes, caSlots, caSteps } from "../lib/replay/caSteps";

/**
 * CA Lab: a three-tier CA as an organisation runs one, made and checked in the
 * browser. Each subject below the root sends its issuer a PKCS#10 request signed with
 * its own key; the issuer checks it and issues; the path is then checked as RFC 5280
 * section 6.1 processes one, one rule at a time. The issuing CA publishes a CRL, and the
 * end entity's revocation is checked from it as section 6.3.3 checks a complete CRL. Ten
 * ways of breaking the hierarchy or its CRL each fail only the checks they name.
 *
 * The page makes no request of its own (exports excepted, as on every page). The
 * banner says what it is before anything is shown. The first hierarchy is ML-DSA alone,
 * made before the first render; choosing an algorithm makes a new one, which for RSA
 * waits on the browser's WebCrypto. A hierarchy the page has just made that fails any
 * of its own checks is a fault of this page, and is reported on the console.
 */

const NARROW_TABLE_MIN_PX = 560;
/** The figure keeps its text legible on a phone by scrolling inside its own box. */
const FIGURE_MIN_PX = 600;
/** Made before the first render, at once: ML-DSA alone needs no WebCrypto. */
const FIRST: readonly SetName[] = ["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"];

const TIER_LABEL: Record<Tier, string> = {
  root: "Root algorithm", intermediate: "Intermediate CA algorithm", issuing: "Issuing CA algorithm",
  "end entity": "End-entity algorithm",
};
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

/** Which object a check is of: the CRL's checks carry "CRL: ", and "not revoked" is the end entity's status from it. */
const of = (name: string) => (name.startsWith("CRL: ") ? "CRL" : name === CRL_CHECK.notRevoked ? "revocation" : "certificate");

function algName(cert: Certificate, which: "signature" | "key"): string {
  try {
    const o = which === "key" ? cert.spkiOid : readOid(cert.outerAlgorithm.children[0]);
    return ALGORITHM_BY_OID[o]?.name ?? o;
  } catch {
    return "unreadable";
  }
}

function short(b: Uint8Array | undefined, n = 8): string {
  return b ? (b.length > n ? `${hex(b.subarray(0, n))}… (${b.length} bytes)` : hex(b)) : "none";
}

function describe(c: Certificate): [string, string][] {
  const bc = basicConstraints(c);
  const serial = c.serial.toString(16);
  return [
    ["Subject", nameText(c.subject)],
    ["Issuer", nameText(c.issuer)],
    ["Serial", `0x${serial.length > 20 ? `${serial.slice(0, 20)}…` : serial}`],
    ["Valid", `${c.notBefore.toISOString()} to ${c.notAfter.toISOString()}`],
    ["Signed with", algName(c, "signature")],
    ["Subject key", `${algName(c, "key")}, ${c.publicKey.length} bytes`],
    ["basicConstraints", bc ? `cA ${bc.cA ? "TRUE" : "FALSE"}${bc.pathLen !== undefined ? `, pathLenConstraint ${bc.pathLen}` : ""}` : "none"],
    ["keyUsage", keyUsage(c)?.join(", ") ?? "none"],
    ["Subject key identifier", short(subjectKeyId(c))],
    ["Authority key identifier", short(authorityKeyId(c))],
    ["Sizes", `certificate ${c.raw.length} B, TBSCertificate ${c.tbs.length} B`],
  ];
}

export default function CaLab() {
  const narrow = useNarrowLayout();
  const [algs, setAlgs] = useState<string[]>([...FIRST]);
  const [h, setH] = useState<Hierarchy>(() => makeMlDsaHierarchy(FIRST, new Date(), random));
  const [working, setWorking] = useState<string | null>(null);
  const [log, setLog] = useState<string[]>(() => [`${new Date().toISOString()} made a hierarchy of ${FIRST.join(", ")}`]);
  const job = useRef(0);
  const note = (line: string) => setLog((l) => [...l, `${new Date().toISOString()} ${line}`]);
  // The composite default, once the ML-DSA hierarchy is on screen.
  useEffect(() => {
    setAlgs([...COMPOSITE_DEFAULT]);
    void remake([...COMPOSITE_DEFAULT]);
  }, []);
  const reports: TierReport[] = useMemo(() => checkPath(h, new Date(h.madeAt.getTime() + 60_000)), [h]);
  // The CMP exchange of an ML-KEM certificate, run on the hierarchy as it stands.
  const [kemSet, setKemSet] = useState<MlKemSetName>("ML-KEM-768");
  const [cmpTamper, setCmpTamper] = useState<CmpTamperId | null>(null);
  const [cmpRuns, setCmpRuns] = useState(0);
  const [cmp, setCmp] = useState<CmpRun | null>(null);
  const [cmpWorking, setCmpWorking] = useState(true);
  const [cmpError, setCmpError] = useState<string | null>(null);
  const cmpJob = useRef(0);
  useEffect(() => {
    const n = ++cmpJob.current;
    if (h.broken || !h.tiers[3].cert) {
      setCmp(null);
      setCmpWorking(false);
      return;
    }
    setCmpWorking(true);
    setCmpError(null);
    runCmp(h, ML_KEM_BY_NAME[kemSet], random, new Date(h.madeAt.getTime() + 60_000), cmpTamper ?? undefined)
      .then((r) => {
        if (n !== cmpJob.current) return;
        setCmp(r);
        note(`ran CMP for an ${kemSet} certificate${cmpTamper ? `, broken: ${CMP_TAMPERS.find((t) => t.id === cmpTamper)!.label}` : ""}`
          + (r.stop ? `; the ${r.stop.by} stopped at the ${r.stop.on}` : "; the CA published the certificate"));
      })
      .catch((e) => {
        if (n !== cmpJob.current) return;
        // Not the last run's result: nothing of this exchange is shown but why it did not run.
        setCmp(null);
        setCmpError((e as Error).message);
        note(`could not run CMP: ${(e as Error).message}`);
      })
      .finally(() => { if (n === cmpJob.current) setCmpWorking(false); });
  }, [h, kemSet, cmpTamper, cmpRuns]);
  const cmpReplaySteps = useMemo(() => (cmp ? cmpSteps(cmp) : []), [cmp]);
  const cmpReplay = useReplay(cmpReplaySteps);
  const steps = useMemo(() => caSteps(h, reports), [h, reports]);
  const replay = useReplay(steps);
  const figure = useMemo(() => ({ nodes: caNodes(h), edges: caEdges(h), slots: caSlots(h) }), [h]);
  const expected = h.broken ? expectedHierarchyFailure(h, h.broken) : null;
  const expectedTier = h.broken ? HIERARCHY_TAMPERS.find((t) => t.id === h.broken)!.tier : null;

  /** Makes a hierarchy; a later request supersedes one still being made. */
  async function remake(next: string[], t?: HierarchyTamperId) {
    const n = ++job.current;
    const what = t ? `breaking it: ${HIERARCHY_TAMPERS.find((x) => x.id === t)!.label}` : `making a hierarchy of ${next.join(", ")}`;
    setWorking(what);
    try {
      const made = await makeHierarchy(next, new Date(), random, t);
      if (n !== job.current) return;
      setH(made);
      note(t ? `made it again, broken: ${HIERARCHY_TAMPERS.find((x) => x.id === t)!.label}` : `made a hierarchy of ${next.join(", ")}`);
      if (!t) {
        const failing = checkPath(made, new Date(made.madeAt.getTime() + 60_000))
          .flatMap((r) => [...r.request, ...r.checks].filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}`));
        if (failing.length) console.error(`CA Lab: a hierarchy it has just made fails its own checks: ${failing.join("; ")}`);
      }
    } catch (e) {
      if (n === job.current) note(`could not make the hierarchy: ${(e as Error).message}`);
    } finally {
      if (n === job.current) setWorking(null);
    }
  }

  function choose(i: number, name: string) {
    const next = algs.map((a, k) => (k === i ? name : a));
    setAlgs(next);
    void remake(next);
  }

  function rows() {
    return reports.flatMap((r) => [...r.request.map((c) => ({ tier: r.tier, of: "request", ...c })),
      ...r.checks.map((c) => ({ tier: r.tier, of: of(c.name), ...c }))]);
  }

  function json() {
    return {
      simulation: true, made_at: h.madeAt.toISOString(), broken: h.broken ?? null, expected_to_fail: expected,
      tiers: h.tiers.map((t) => ({
        tier: t.tier, algorithm: t.party.alg.name, issued: !!t.cert,
        subject: t.cert ? nameText(t.cert.subject) : null, issuer: t.cert ? nameText(t.cert.issuer) : null,
        serial: t.cert?.serial.toString(16) ?? null,
        not_before: t.cert?.notBefore.toISOString() ?? null, not_after: t.cert?.notAfter.toISOString() ?? null,
        certificate_pem: t.der ? toPem("CERTIFICATE", t.der) : null,
        request_pem: t.request ? toPem("CERTIFICATE REQUEST", t.request) : null,
      })),
      crl: h.crl ? {
        issuer: nameText(h.crl.list.issuer), number: h.crl.list.number?.toString() ?? null, last_number_seen: h.crl.lastSeen.toString(),
        this_update: h.crl.list.thisUpdate.toISOString(), next_update: h.crl.list.nextUpdate?.toISOString() ?? null,
        revoked: h.crl.list.revoked.map((r) => ({ serial: r.serial.toString(16), date: r.revocationDate.toISOString(), reason: r.reason ?? null })),
        crl_pem: toPem("X509 CRL", h.crl.der),
      } : null,
      checks: reports,
      cmp: cmp ? {
        parameter_set: cmp.set.name, broken: cmp.tamper ?? null, published: cmp.published, stopped: cmp.stop ?? null,
        messages: cmp.messages.map((m) => ({ name: m.name, from: m.from, bytes: m.der.length })), checks: cmp.checks,
      } : null,
    };
  }

  const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const select = (i: number) => (
    <label key={i} style={{ fontSize: 12, color: colors.textSec, display: "flex", flexWrap: "wrap", alignItems: "center", gap: 4,
                            minWidth: 0, maxWidth: "100%" }}>{TIER_LABEL[TIERS[i]]}
      <select aria-label={TIER_LABEL[TIERS[i]]} value={algs[i]} style={{ minWidth: 0, maxWidth: "100%" }}
              onChange={(e) => choose(i, e.target.value)}>
        <optgroup label="ML-DSA alone (RFC 9881)">
          {ALGORITHMS.filter((a) => a.kind === "ml-dsa").map((a) => <option key={a.name} value={a.name}>{a.name}</option>)}
        </optgroup>
        <optgroup label="Composite ML-DSA (RFC 10073)">
          {ALGORITHMS.filter((a) => a.kind === "composite").map((a) => (
            <option key={a.name} value={a.name}>{a.name.replace(/^id-/, "")}</option>
          ))}
        </optgroup>
      </select>
    </label>
  );

  return (
    <div>
      <PageHeader
        title="CA Lab (a three-tier CA with certification requests)"
        subtitle={<>A root, an intermediate CA and an issuing CA, each signing the next, and an end entity: every subject
          below the root asks its issuer with a PKCS#10 request (RFC 2986) signed with its own key, ML-DSA (RFC 9881) or
          composite ML-DSA (RFC 10073), and the path is checked as RFC 5280 section 6.1 processes one, the end entity's
          revocation from the issuing CA's CRL as section 6.3.3 checks one. Composites are
          the default at every tier; the first hierarchy, ML-DSA alone, is shown while they are made. The design is{" "}
          <code>docs/lab-enterprise-pki-design.md</code>. <E2eStepLink route="/ca" /></>}
      />

      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark,
                                 color: colors.textPri, borderRadius: 8, padding: "10px 12px",
                                 fontSize: 13, marginBottom: 12, lineHeight: 1.5 }}>
        <b>Simulation, not the running stack.</b> The keys, requests and certificates are made in your browser, RSA keys by
        its WebCrypto and the others from fresh random seeds, and are not kept, sent or used by the testbed. The checks
        follow RFC 5280 section 6.1 for the signatures, names, key identifiers, validity, basicConstraints, path length and
        keyUsage, without policies or name constraints; validity inside the issuer&apos;s is a CA practice, not an RFC 5280
        rule, and is named as one. The issuing CA&apos;s CRL is checked as RFC 5280 section 6.3.3 checks a complete CRL,
        without OCSP, delta CRLs or distribution points; whether a CRL number increases on the last one seen is this
        page&apos;s own check, from section 5.2.3.
      </div>

      <div style={{ marginBottom: 12 }}>
        <ExportToolbar name="ca" pngTargetSelector="#ca-flow" logProvider={() => log.join("\n")}
                       jsonProvider={json} csvProvider={rows} />
      </div>

      <Panel title="Make a hierarchy" style={{ marginBottom: 12 }}>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
          {TIERS.map((_, i) => select(i))}
          <Button onClick={() => void remake(algs)}>Make a new hierarchy</Button>
        </div>
        <p aria-live="polite" style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
          {working ? `Working: ${working}.` : `This hierarchy: ${h.tiers.map((t) => `${t.tier} ${t.party.alg.name}`).join(", ")}, `
            + `made ${h.madeAt.toISOString()}${h.broken ? `, broken: ${HIERARCHY_TAMPERS.find((x) => x.id === h.broken)!.label}` : ""}.`}
        </p>
      </Panel>

      <Panel title="The hierarchy, step by step" style={{ marginBottom: 12 }}>
        <ReplayControls steps={steps} {...replay} what="the hierarchy" />
        <ScrollRegion aria-label="The hierarchy, drawn">
          <div style={{ minWidth: narrow ? FIGURE_MIN_PX : undefined }}>
            <FlowSvg id="ca-flow" title={`The hierarchy${h.broken ? ", broken," : ""} step by step`} width={CA_FIGURE.width}
                     height={CA_FIGURE.height} nodes={figure.nodes} edges={figure.edges} slots={figure.slots} header={CA_HEADER}
                     steps={steps} cursor={replay.state.cursor} ci={CA_CI} />
          </div>
        </ScrollRegion>
        <p style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
          Solid: what this tab made and checked on this run, with @noble/post-quantum (ML-DSA), @noble/curves (ECDSA, EdDSA),
          the browser&apos;s WebCrypto (RSA) and @noble/hashes. Dashed: what CI checks of the same code, on hierarchies it
          makes from fixed seeds, not on this run. A tier in red failed the check named beside it.
        </p>
      </Panel>

      <div id="ca-hierarchy">
        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "1fr 1fr"), gap: 12, marginBottom: 12 }}>
          {h.tiers.map((t) => (
            <Panel key={t.tier} title={t.tier === "root" ? "Root CA (self-signed)" : t.tier === "end entity" ? "End entity"
              : `${t.tier[0].toUpperCase()}${t.tier.slice(1)} CA`}>
              {t.cert ? (
                <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%" }}>
                  <tbody>
                    {describe(t.cert).map(([k, v]) => (
                      <tr key={k}><th style={{ ...head, width: "40%" }}>{k}</th><td style={{ ...cell, wordBreak: "break-all" }}>{v}</td></tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <p style={{ fontSize: 12, color: colors.danger, margin: 0 }}>
                  Not issued: its issuer refused the request, whose checks are below.
                </p>
              )}
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
                {t.der && (
                  <Button variant="ghost" onClick={() => downloadText(`ca-${t.tier.replace(" ", "-")}`, "pem", toPem("CERTIFICATE", t.der!))}>
                    Save the {t.tier} certificate as PEM
                  </Button>
                )}
                {t.request && (
                  <Button variant="ghost" onClick={() => downloadText(`ca-${t.tier.replace(" ", "-")}-request`, "pem",
                    toPem("CERTIFICATE REQUEST", t.request!))}>
                    Save the {t.tier}&apos;s request as PEM
                  </Button>
                )}
              </div>
            </Panel>
          ))}
        </div>

        {h.crl && (
          <Panel title="The issuing CA's CRL" style={{ marginBottom: 12 }}>
            <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%" }}>
              <tbody>
                {[...describeCrl(h.crl.list), ["last CRL number seen", h.crl.lastSeen.toString()] as [string, string]].map(([k, v]) => (
                  <tr key={k}><th style={{ ...head, width: "40%" }}>{k}</th><td style={{ ...cell, wordBreak: "break-all" }}>{v}</td></tr>
                ))}
              </tbody>
            </table>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
              <Button variant="ghost" onClick={() => downloadText("ca-issuing-crl", "pem", toPem("X509 CRL", h.crl!.der))}>
                Save the issuing CA&apos;s CRL as PEM
              </Button>
            </div>
          </Panel>
        )}

        <Panel title={h.broken ? "The path, checked from the root down, with the hierarchy broken" : "The path, checked from the root down"}
               style={{ marginBottom: 12 }}>
          {h.broken && (
            <p style={{ fontSize: 12, color: colors.warn, marginTop: 0 }}>
              Broken: {HIERARCHY_TAMPERS.find((x) => x.id === h.broken)!.label}. Expected to fail: {expected?.join(" and ")}, at the {expectedTier}.
            </p>
          )}
          <ScrollRegion aria-label="Checks of the path">
            <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                            minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined }}>
              <thead><tr>{["Tier", "Of", "Check", "Result", "Detail"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
              <tbody>
                {reports.flatMap((r) => [
                  ...r.request.map((c) => ({ of: "request", c })), ...r.checks.map((c) => ({ of: of(c.name), c })),
                ].map(({ of, c }) => (
                  <tr key={`${r.tier}/${of}/${c.name}`}>
                    <td style={{ ...cell, whiteSpace: "nowrap" }}>{r.tier}</td>
                    <td style={cell}>{of}</td>
                    <td style={cell}>{c.name}</td>
                    <td style={{ ...cell, color: c.ok ? colors.success : colors.danger, whiteSpace: "nowrap" }}>{c.ok ? "passes" : "fails"}</td>
                    <td style={{ ...cell, wordBreak: "break-word" }}>{c.detail}</td>
                  </tr>
                )))}
              </tbody>
            </table>
          </ScrollRegion>
        </Panel>
      </div>

      <Panel title="Break it" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
          Each button makes the hierarchy again, with the same algorithms and one thing wrong; the checks above then show
          the check that catches it, at its tier (both halves of a composite signature, when the CRL is signed with another
          key). A request whose signature does not verify is refused, and nothing is issued to it. The last five break the
          issuing CA&apos;s CRL or what it says of the end entity.
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {HIERARCHY_TAMPERS.map((t) => (
            <Button key={t.id} variant={h.broken === t.id ? "primary" : "secondary"} onClick={() => void remake(algs, t.id)}>
              {t.label}
            </Button>
          ))}
          <Button variant="ghost" onClick={() => void remake(algs)} disabled={!h.broken}>Put it back</Button>
        </div>
      </Panel>

      <Panel title="An ML-KEM certificate, by CMP" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
          The end entity above asks its issuing CA for a certificate for a new ML-KEM key (RFC 9935), by the indirect method of
          RFC 9810: the CA returns the certificate encrypted to that key, in a KEMRecipientInfo (RFC 9629, RFC 9936), and the
          end entity proves it holds the key by sending back the certificate&apos;s hash. The CA publishes the certificate only
          then. Both parties run in this tab, each message protected with its sender&apos;s signature.
        </p>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
          <label style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap" }}>
            ML-KEM parameter set
            <select aria-label="ML-KEM parameter set" value={kemSet} disabled={!!h.broken}
                    onChange={(e) => setKemSet(e.target.value as MlKemSetName)}>
              {ML_KEM_SETS.map((k) => <option key={k.name} value={k.name}>{k.name}</option>)}
            </select>
          </label>
          <Button onClick={() => setCmpRuns((n) => n + 1)} disabled={!!h.broken}>Run the exchange again</Button>
        </div>
        <p aria-live="polite" style={{ fontSize: 12, color: colors.textMute }}>
          {h.broken ? "Put the hierarchy back to run CMP: the exchange needs the end entity's and the issuing CA's certificates, unbroken."
            : cmpWorking ? "Working: running the exchange."
              : cmpError ? `The exchange could not run: ${cmpError}.`
              : cmp ? (cmp.stop ? `The ${cmp.stop.by} stopped at the ${cmp.stop.on}: ${cmp.stop.why}.`
                + `${cmp.messages.at(-1)?.name === "error" ? " It answered with an error message, unsupportedVersion (RFC 9810 section 7)." : ""}`
                + " The CA did not publish the certificate."
                : `The CA published the ${cmp.set.name} certificate after a good certConf: ${cmp.messages.length} messages, `
                  + `${cmp.checks.length} checks, all passing.`) : ""}
        </p>
        {cmp && (
          <>
            <ReplayControls steps={cmpReplaySteps} {...cmpReplay} what="the exchange" />
            <ScrollRegion aria-label="The exchange, drawn">
              <div style={{ minWidth: narrow ? FIGURE_MIN_PX : undefined }}>
                <SequenceSvg id="ca-cmp" title={`The CMP exchange for an ${cmp.set.name} certificate, step by step`} lanes={CMP_LANES}
                             steps={cmpReplaySteps} cursor={cmpReplay.state.cursor} sideTitle="At each party" sideRows={CMP_ROWS}
                             ci={CMP_CI} />
              </div>
            </ScrollRegion>
            <ScrollRegion aria-label="Checks of the exchange">
              <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                              minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined, marginTop: 8 }}>
                <thead><tr>{["By", "On", "Check", "Result", "Detail"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
                <tbody>
                  {cmp.checks.map((c, i) => (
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
          </>
        )}
      </Panel>

      <Panel title="Break the exchange" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
          Each button runs the exchange again with one thing wrong. It must stop the party that cannot go on, at the message
          it breaks, and the CA must not publish the certificate. A changed KEM ciphertext, a changed wrapped key and another
          ML-KEM key all show as a key that does not unwrap: ML-KEM rejects implicitly, and decapsulation returns a secret either way, the wrong one when anything is wrong.
          A request in cmp2000 gets an error message back, unsupportedVersion: the CA supports cmp2021 alone, the version
          the encrypted certificate needs (RFC 9810 section 7).
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {CMP_TAMPERS.map((t) => (
            <Button key={t.id} variant={cmpTamper === t.id ? "primary" : "secondary"} onClick={() => setCmpTamper(t.id)} disabled={!!h.broken}>
              {t.label}
            </Button>
          ))}
          <Button variant="ghost" onClick={() => setCmpTamper(null)} disabled={!cmpTamper}>Put the exchange back</Button>
        </div>
      </Panel>

      <MtcSection narrow={narrow} onLog={note} />

      <p style={{ fontSize: 12, color: colors.textMute }}>
        The code behind this page is held by its tests to every check passing for ML-DSA alone and for each of the 18
        composites at every tier, the same certificates made at once and asynchronously from the same random bytes, and
        each way of breaking it failing only the checks it names: checklist rows 4.4h.1 to 4.4h.3 and 4.4h.7. The Merkle
        Tree Certificates model is held to its drafts&apos; examples and test vectors, and each way of breaking it to the step
        that must stop it: rows 4.4h.20 to 4.4h.26. Its ML-KEM keys, certificate keys and encryption pass every case of
        Project Wycheproof&apos;s ML-KEM files for the three sets: row 4.4h.29. Its path checks agree with x509-limbo on the
        81 testcases they decide but four, each named with its reason: row 4.4h.30. The LAMPS working group&apos;s reference
        code for composites verifies every signature of its hierarchies, and RFC 10073&apos;s samples: row 4.4h.31. OpenSSL
        4.1.1 opens the certificates it encrypts to ML-KEM keys: row 4.4h.32. Go&apos;s crypto/x509 reads its ML-DSA
        hierarchies: row 4.4h.33. OpenSSL 4.1.1&apos;s cmp client asks its issuing CA in cmp2000 and gets the error RFC 9810
        section 7 asks for: row 4.4h.34.
      </p>
    </div>
  );
}
