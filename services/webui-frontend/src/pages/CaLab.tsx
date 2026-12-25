import { useEffect, useMemo, useRef, useState } from "react";
import Button from "../components/Button";
import CbomPanel from "../components/CbomPanel";
import E2eStepLink from "../components/E2eStepLink";
import MtcSection from "../components/MtcSection";
import CmpMacSection from "../components/CmpMacSection";
import OcspSection from "../components/OcspSection";
import type { OcspRun } from "../lib/pki/ocspScenario";
import LdpSection from "../components/LdpSection";
import TokenCaSection from "../components/TokenCaSection";
import TrustFreshnessPanel from "../components/TrustFreshnessPanel";
import ExportToolbar from "../components/ExportToolbar";
import PageHeader from "../components/PageHeader";
import Panel from "../components/Panel";
import FlowSvg from "../components/replay/FlowSvg";
import ReplayControls from "../components/replay/ReplayControls";
import SequenceSvg from "../components/replay/SequenceSvg";
import { useReplay } from "../components/replay/useReplay";
import ScrollRegion from "../components/ScrollRegion";
import { caCbom, type MtcMade } from "../lib/cbom/cbom";
import { colors } from "../lib/commonStyles";
import { downloadText } from "../lib/exporters";
import { narrowColumns, useNarrowLayout } from "../lib/layout";
import { ACME_TAMPERS, AcmeServerModel, runAcme, type AcmeClientOptions, type AcmeRun, type AcmeTamperId } from "../lib/pki/acme";
import { ALGORITHMS, ALGORITHM_BY_OID, authorityKeyId, mlDsaParty, pairsWithP256, subjectKeyId, type SetName } from "../lib/pki/build";
import { CMP_TAMPERS, runCmp, type CmpRun, type CmpTamperId } from "../lib/pki/cmp";
import type { CmpMacRun } from "../lib/pki/cmpMac";
import { checkRevocation, CRL_CHECK, describeCrl, KEY_COMPROMISE, readCrl, SUPERSEDED, type CertList } from "../lib/pki/crl";
import { hex, readOid, toPem } from "../lib/pki/der";
import {
  checkPath, COMPOSITE_DEFAULT, expectedHierarchyFailure, HIERARCHY_TAMPERS, makeHierarchy, makeMlDsaHierarchy, TIERS,
  type Hierarchy, type HierarchyTamperId, type Tier, type TierReport,
} from "../lib/pki/hierarchy";
import { ML_KEM_BY_NAME, ML_KEM_SETS, type MlKemSetName } from "../lib/pki/mlkemKeys";
import { type CosignerSetName } from "../lib/pki/mtcCert";
import { DEFAULT_COSIGNERS, siteKeyOf } from "../lib/pki/mtcScenario";
import { basicConstraints, keyUsage, nameText, readCertificate, type CertCheck, type Certificate } from "../lib/pki/x509";
import { ACCOUNT_ALGS, ES256, type AccountAlg } from "../lib/pki/jose";
import { ACME_CI, ACME_LANES, ACME_ROWS, acmeOutcome, acmeSteps } from "../lib/replay/acmeSteps";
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

/** What the ACME client does once it has its certificate (RFC 8555 sections 7.3.5 and 7.6). */
const ACME_AFTER = [
  { id: "rollover-revoke", label: "Roll the account key over, then revoke with the account key (superseded)" },
  { id: "revoke-by-key", label: "Revoke with the certificate's own key (keyCompromise)" },
  { id: "none", label: "Stop at the certificate" },
] as const;
type AcmeAfter = (typeof ACME_AFTER)[number]["id"];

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
  // The ACME exchange of an ML-DSA certificate, the issuing CA behind a model of an ACME server.
  const [acmeAlg, setAcmeAlg] = useState<AccountAlg>("ML-DSA-65");
  const [acmeTamper, setAcmeTamper] = useState<AcmeTamperId | null>(null);
  const [acmeRuns, setAcmeRuns] = useState(0);
  const [acmeAfter, setAcmeAfter] = useState<AcmeAfter>("rollover-revoke");
  const [acme, setAcme] = useState<{ run: AcmeRun; alg: AccountAlg; after: AcmeAfter;
    crl?: { der: Uint8Array; list: CertList; checks: CertCheck[] } } | null>(null);
  const [acmeWorking, setAcmeWorking] = useState(true);
  const [acmeError, setAcmeError] = useState<string | null>(null);
  const acmeJob = useRef(0);
  useEffect(() => {
    const n = ++acmeJob.current;
    const ca = h.tiers[2];
    if (h.broken || !ca.der) {
      setAcme(null);
      setAcmeWorking(false);
      return;
    }
    setAcmeWorking(true);
    setAcmeError(null);
    const at = new Date(h.madeAt.getTime() + 60_000);
    const wellKnown = new Map<string, string>();
    const server = new AcmeServerModel({ base: "https://acme.lab.example", ca: { party: ca.party, der: ca.der }, random, at,
      fetchHttp01: (id, token) => wellKnown.get(`${id}/${token}`) });
    const alg = acmeAlg;
    const after = acmeAfter;
    const key = (): AcmeClientOptions["account"] => (alg === ES256 ? { alg: ES256, d: random(32) } : { alg, seed: random(32) });
    const account = key();
    const then: AcmeClientOptions["then"] = after === "rollover-revoke" ? { rollover: key(), revoke: { with: "account", reason: SUPERSEDED } }
      : after === "revoke-by-key" ? { revoke: { with: "certificate", reason: KEY_COMPROMISE } } : undefined;
    runAcme({ transport: (r) => server.handle(r), directoryUrl: server.directoryUrl, account, random, at,
      serveHttp01: (id, token, ka) => wellKnown.set(`${id}/${token}`, ka), serverChecks: () => server.checks,
      ...(acmeTamper ? { tamper: acmeTamper } : {}), ...(then ? { then } : {}) }, "lab.example", mlDsaParty("ML-DSA-44", "lab.example", random))
      .then(async (r) => {
        // After a revocation, the issuing CA's CRL of what the server revoked, checked as a relying party would.
        let crl: { der: Uint8Array; list: CertList; checks: CertCheck[] } | undefined;
        if (r.revoked && r.chain) {
          const der = await server.crl(at);
          const list = readCrl(der);
          crl = { der, list, checks: checkRevocation(list, readCertificate(r.chain[0]), readCertificate(ca.der!), at) };
        }
        if (n !== acmeJob.current) return;
        setAcme({ run: r, alg, after, ...(crl ? { crl } : {}) });
        note(`ran ACME with an ${alg} account${acmeTamper ? `, broken: ${ACME_TAMPERS.find((t) => t.id === acmeTamper)!.label}` : ""}`
          + (r.stop ? `; the server refused ${r.stop.resource}: ${r.stop.problem}` : "; the client got the certificate")
          + (r.rolledOver ? "; the account key changed" : "") + (r.revoked ? "; the certificate was revoked" : ""));
      })
      .catch((e) => {
        if (n !== acmeJob.current) return;
        setAcme(null);
        setAcmeError((e as Error).message);
        note(`could not run ACME: ${(e as Error).message}`);
      })
      .finally(() => { if (n === acmeJob.current) setAcmeWorking(false); });
  }, [h, acmeAlg, acmeAfter, acmeTamper, acmeRuns]);
  const acmeReplaySteps = useMemo(() => (acme ? acmeSteps(acme.run, acme.alg) : []), [acme]);

  // What the token and Merkle tree certificate sections made, as they report it, and the Merkle tree CA's cosigners'
  // ML-DSA set, which the freshness model under that section counts its standalone certificate's bytes in.
  const [tokenH, setTokenH] = useState<Hierarchy | null>(null);
  const [mtcMade, setMtcMade] = useState<MtcMade | null>(null);
  // The OCSP section's last run, for the CBOM: included when it ran unbroken and the client took the answer.
  const [ocspMade, setOcspMade] = useState<OcspRun | null>(null);
  // The PBMAC1 section's last run, for the CBOM: included when it ran unbroken and the CA published the certificate.
  const [cmpMacMade, setCmpMacMade] = useState<CmpMacRun | null>(null);
  const [mtcCosigners, setMtcCosigners] = useState<CosignerSetName>(DEFAULT_COSIGNERS);
  // The Merkle tree certificate section's site is the end entity: its certificates carry the end entity's key, and a new
  // hierarchy, with a new end entity, starts that section again (row 4.4h.59).
  const endEntity = useMemo(() => siteKeyOf(h.tiers[3].party), [h]);
  // The CBOM of the hierarchy, of the CMP and ACME runs that ended with a certificate under it, and of the two sections;
  // a broken hierarchy has none.
  const cbom = useMemo(() => (h.broken || !h.crl || h.tiers.some((t) => !t.cert) ? undefined
    : caCbom(h, { cmp, cmpMac: cmpMacMade, acme, token: tokenH, mtc: mtcMade, ocsp: ocspMade })), [h, cmp, cmpMacMade, acme, tokenH, mtcMade, ocspMade]);
  const acmeReplay = useReplay(acmeReplaySteps);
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
      cmp_pbmac1: cmpMacMade ? {
        parameter_set: cmpMacMade.set, reference: cmpMacMade.reference, hash: cmpMacMade.choice.hash, iterations: cmpMacMade.choice.iterations,
        broken: cmpMacMade.tamper ?? null, published: cmpMacMade.published, stopped: cmpMacMade.stop ?? null,
        messages: cmpMacMade.messages.map((m) => ({ name: m.name, from: m.from, bytes: m.der.length })), checks: cmpMacMade.checks,
      } : null,
      acme: acme ? {
        account_alg: acme.alg, after_the_certificate: acme.after, broken: acme.run.tamper ?? null, stopped: acme.run.stop ?? null,
        nonce_retries: acme.run.nonceRetries, rolled_over_to: acme.run.rolledOver ?? null, revoked_by: acme.run.revoked ?? null,
        revoked_reason: acme.run.revokedReason ?? null,
        crl: acme.crl ? { number: acme.crl.list.number?.toString() ?? null, this_update: acme.crl.list.thisUpdate.toISOString(),
          revoked: acme.crl.list.revoked.map((r) => ({ serial: r.serial.toString(16), date: r.revocationDate.toISOString(), reason: r.reason ?? null })),
          checks: acme.crl.checks, crl_pem: toPem("X509 CRL", acme.crl.der) } : null,
        exchanges: acme.run.steps.map((x) => ({ resource: x.resource, method: x.method, status: x.status, sent: x.sent, received: x.received,
          problem: x.problem ?? null })),
        server_checks: acme.run.checks, client_checks: acme.run.clientChecks,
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
        {algs.slice(0, 3).some(pairsWithP256) && (
          <p style={{ fontSize: 12, color: colors.textSec, marginBottom: 0 }}>
            A CA tier here pairs ML-DSA with ECDSA P-256 ({TIERS.slice(0, 3).filter((_, i) => pairsWithP256(algs[i])).join(", ")}).
            Four root programs have dated this, each for the CA certificates in its own program. From 15 March 2027, Chrome
            intends to block TLS server certificates that chain to a root in the Chrome Root Store when any CA certificate in the
            chain has an ECDSA P-256 key (Google, 3 December 2026; Chrome Root Program, 4 December 2026). Under Apple&apos;s Root
            Program Policy 2.1 (effective 10 December 2026), a CA must not sign a subscriber certificate with an ECDSA P-256 key
            from 15 January 2027, and on 15 March 2027 Apple will block every CA certificate in its program that has one.
            Microsoft plans to remove trust in the ECDSA P-256 root certificates of its Trusted Root Program, in Windows on
            23 February 2027 and in Microsoft Edge on 15 March 2027 (Microsoft, 4 December 2026). On 15 March 2027 Firefox will
            stop accepting publicly trusted certificate chains that include a P-256 signature, and will no longer trust
            intermediate or root certificates with a P-256 key; leaf certificates with P-256 keys are not affected (Mozilla,
            11 December 2026). Google&apos;s post, updated on 11 December 2026, says Chrome&apos;s change will not block P-256 root
            or intermediate CAs in locally trusted private PKIs; Apple&apos;s and Microsoft&apos;s statements name the certificates
            in their own programs only, and Mozilla&apos;s publicly trusted chains only. The hierarchies /ca makes are private,
            and none of those root programs takes composite keys, so this is a note, not a check. The default hierarchy&apos;s
            CAs use P-384.
          </p>
        )}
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

        <OcspSection h={h} narrow={narrow} onLog={note} onMade={setOcspMade} />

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

      <CmpMacSection h={h} narrow={narrow} onLog={note} onMade={setCmpMacMade} />

      <Panel title="An ML-DSA certificate, by ACME" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
          An ACME client (RFC 8555) asks a model of a CA&apos;s ACME server, in front of the issuing CA above, for a certificate for
          lab.example and a new ML-DSA-44 key. Its account key is ML-DSA, an AKP key (RFC 9964), or ES256, which RFC 8555 asks every
          server to implement. The client proves it controls the name with http-01: the server reads the key authorization, the
          challenge&apos;s token and the account key&apos;s thumbprint, at the client&apos;s well-known path. Once it has the certificate,
          the client can roll its account over to a new key (RFC 8555 section 7.3.5), the new key signing an inner JWS that names the
          account and its old key, and revoke the certificate (section 7.6) with the account key or with the certificate&apos;s own
          key; the issuing CA&apos;s CRL then lists it. Both run in this tab, and the server is a model, not a server.
        </p>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
          <label style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap" }}>
            Account key
            <select aria-label="ACME account key" value={acmeAlg} disabled={!!h.broken} onChange={(e) => setAcmeAlg(e.target.value as AccountAlg)}>
              {ACCOUNT_ALGS.map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          </label>
          <label style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap", minWidth: 0, maxWidth: "100%" }}>
            After the certificate
            <select aria-label="After the ACME certificate" value={acmeAfter} disabled={!!h.broken} style={{ minWidth: 0, maxWidth: "100%" }}
                    onChange={(e) => setAcmeAfter(e.target.value as AcmeAfter)}>
              {ACME_AFTER.map((a) => <option key={a.id} value={a.id}>{a.label}</option>)}
            </select>
          </label>
          <Button onClick={() => setAcmeRuns((n) => n + 1)} disabled={!!h.broken}>Run the ACME exchange again</Button>
        </div>
        <p aria-live="polite" style={{ fontSize: 12, color: colors.textMute }}>
          {h.broken ? "Put the hierarchy back to run ACME: the server needs the issuing CA's certificate, unbroken."
            : acmeWorking ? "Working: running the ACME exchange."
              : acmeError ? `The ACME exchange could not run: ${acmeError}.`
              : acme ? acmeOutcome(acme.run) : ""}
        </p>
        {acme && (
          <>
            <ReplayControls steps={acmeReplaySteps} {...acmeReplay} what="the ACME exchange" />
            <ScrollRegion aria-label="The ACME exchange, drawn">
              <div style={{ minWidth: narrow ? FIGURE_MIN_PX : undefined }}>
                <SequenceSvg id="ca-acme" title={`The ACME exchange with an ${acme.alg} account, step by step`} lanes={ACME_LANES}
                             steps={acmeReplaySteps} cursor={acmeReplay.state.cursor} sideTitle="At each party" sideRows={ACME_ROWS} ci={ACME_CI} />
              </div>
            </ScrollRegion>
            <ScrollRegion aria-label="Checks of the ACME exchange">
              <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                              minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined, marginTop: 8 }}>
                <thead><tr>{["By", "On", "Check", "Result", "Detail"].map((x) => <th key={x} style={head}>{x}</th>)}</tr></thead>
                <tbody>
                  {[...acme.run.checks.map((c) => ({ by: "ACME server", ...c })), ...acme.run.clientChecks.map((c) => ({ by: "ACME client", on: "cert", ...c }))]
                    .map((c, i) => (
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
            {acme.crl && (
              <div data-acme-crl style={{ marginTop: 8 }}>
                <p style={{ fontSize: 12, color: colors.textSec, marginBottom: 4 }}>
                  The issuing CA&apos;s CRL of what the ACME server revoked, read back and checked for the certificate as a relying
                  party would (RFC 5280 section 6.3.3): {acme.crl.checks.filter((c) => c.ok).length} of {acme.crl.checks.length} checks
                  pass, and the one that fails is {acme.crl.checks.filter((c) => !c.ok).map((c) => `"${c.name}"`).join(", ") || "none"}:
                  {" "}{acme.crl.checks.find((c) => c.name === CRL_CHECK.notRevoked)?.detail}.
                </p>
                <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%" }}>
                  <tbody>
                    {describeCrl(acme.crl.list).map(([k, v]) => (
                      <tr key={k}><th style={{ ...head, width: "40%" }}>{k}</th><td style={{ ...cell, wordBreak: "break-all" }}>{v}</td></tr>
                    ))}
                  </tbody>
                </table>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
                  <Button variant="ghost" onClick={() => downloadText("ca-acme-crl", "pem", toPem("X509 CRL", acme.crl!.der))}>
                    Save the ACME server&apos;s CRL as PEM
                  </Button>
                </div>
              </div>
            )}
          </>
        )}
      </Panel>

      <Panel title="Break the ACME exchange" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
          Each button runs the exchange again with one thing wrong. The server must refuse it with the problem RFC 8555 names, and
          what it refuses must not happen. A nonce already used is refused, and the client sends the request again with the fresh
          nonce the answer carried, as RFC 8555 asks of it. The last six break the key change or the revocation, after the client
          has its certificate, and bring that step with them whatever is chosen above. A key another account holds is refused with
          409 and that account&apos;s URL, as RFC 8555 section 7.3.5 says the server SHOULD, and the problem type Boulder uses,
          conflict, which RFC 8555 does not define.
        </p>
        {([["Before the certificate", (t: (typeof ACME_TAMPERS)[number]) => t.at !== "revoke-cert" && t.at !== "key-change"],
          ["After it: the key change and the revocation", (t: (typeof ACME_TAMPERS)[number]) => t.at === "revoke-cert" || t.at === "key-change"]] as const)
          .map(([title, keep]) => (
            <div key={title} style={{ marginBottom: 8 }}>
              <p style={{ fontSize: 12, color: colors.textMute, margin: "0 0 4px" }}>{title}</p>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                {ACME_TAMPERS.filter(keep).map((t) => (
                  <Button key={t.id} variant={acmeTamper === t.id ? "primary" : "secondary"} onClick={() => setAcmeTamper(t.id)} disabled={!!h.broken}>
                    {t.label}
                  </Button>
                ))}
              </div>
            </div>
          ))}
        <Button variant="ghost" onClick={() => setAcmeTamper(null)} disabled={!acmeTamper}>Put the ACME exchange back</Button>
      </Panel>

      <TokenCaSection narrow={narrow} onLog={note} onMade={setTokenH} />

      <MtcSection narrow={narrow} endEntity={endEntity} onLog={note} onMade={setMtcMade} onCosigners={setMtcCosigners} />

      <TrustFreshnessPanel narrow={narrow} cosigners={mtcCosigners} />

      <LdpSection narrow={narrow} cosigners={mtcCosigners} />

      <CbomPanel what="what this page made" file="ca-cbom" bom={cbom}
                 why="The hierarchy is broken, so there is no hierarchy to describe: put it back, or make a new one." />

      <p style={{ fontSize: 12, color: colors.textMute }}>
        The code behind this page is held by its tests to every check passing for ML-DSA alone and for each of the 18
        composites at every tier, the same certificates made at once and asynchronously from the same random bytes, and
        each way of breaking it failing only the checks it names: checklist rows 4.4h.1 to 4.4h.3 and 4.4h.7. The Merkle
        Tree Certificates model is held to its drafts&apos; examples and test vectors, and each way of breaking it to the step
        that must stop it: rows 4.4h.20 to 4.4h.26. Its cosigners&apos; three ML-DSA sets, the relying party&apos;s default for a
        landmark state too old, the recovery of the trust anchor IDs draft&apos;s section 5.6 and a renewal&apos;s overlap (section
        10.4) are held by rows 4.4h.55 to 4.4h.58; its site&apos;s key being the end entity&apos;s, of any of the 21 algorithms,
        by row 4.4h.59, and each move of its clock adding exactly one batch, by row 4.4h.61. Bouncy Castle 1.87 reads its
        certificates, with three differences pinned: rows 4.4h.27 and 4.4h.60. The relying-party freshness model below it is held to the properties
        its tests name (uniform spread over one fetch period, the outage and the offline tail, no wrong verdict under
        fail-closed past the maximum age, none at all for a landmark): row 4.4h.54. Its ML-KEM keys, certificate keys and encryption pass every case of
        Project Wycheproof&apos;s ML-KEM files for the three sets: row 4.4h.29. Its path checks agree with x509-limbo on the
        81 testcases they decide but four, each named with its reason: row 4.4h.30. The LAMPS working group&apos;s reference
        code for composites verifies every signature of its hierarchies, and RFC 10073&apos;s samples: row 4.4h.31. OpenSSL
        4.1.1 opens the certificates it encrypts to ML-KEM keys: row 4.4h.32. .NET 11 opens them too, and this page opens what
        .NET seals to its ML-KEM certificates with HKDF with SHA-384: row 4.4h.51. Beside RFC 9936&apos;s mandatory HKDF with
        SHA-256 and AES key wrap, it reads HKDF with SHA-384 and SHA-512 and AES key wrap with padding: row 4.4h.52. Go&apos;s crypto/x509 reads its ML-DSA
        hierarchies: row 4.4h.33, and so does Erlang/OTP 29&apos;s public_key: row 4.4h.53. pyca/cryptography 51.0.1&apos;s X.509 verifier validates its ML-DSA hierarchies and refuses each
        breakage of the path, and this page&apos;s checks read the hierarchy, requests and CRLs pyca makes: row 4.4h.49. OpenBao
        2.7.4&apos;s PKI engine makes an ML-DSA hierarchy whose path, requests and CRLs pass this page&apos;s checks, but for an end
        entity of a role left with its default key usage, which RFC 9881 section 5 does not allow; its Transit engine and this
        code verify each other&apos;s ML-DSA-65 signatures, and Transit takes this code&apos;s key in the seed form alone: rows
        4.4h.65 and 4.4h.66. cert-manager v1.22.0, whose ML-DSA keys are alpha, makes ML-DSA CAs, end
        entities and a hierarchy of this page&apos;s shape as its SelfSigned and CA issuers do, whose paths, requests and keys
        pass this page&apos;s checks but for an end entity it lets outlive its CA, a CA practice and not an RFC 5280 rule; and
        it reads this page&apos;s requests and hierarchies, its CA issuer signing this page&apos;s request: row 4.4h.90. NSS
        3.135&apos;s three verifiers, mozilla::pkix among them, read this page&apos;s ML-DSA
        hierarchies and refuse each breakage of the path, and NSS&apos;s request and CRL checks refuse the broken request,
        the CRL signed with another key and the CRL of a CA without cRLSign: row 4.4h.67. wolfSSL 5.9.6 signs CRLs of the
        issuing CA with its ML-DSA-65 key; this page&apos;s checks verify them and name the one thing they lack, the authority
        key identifier RFC 5280 asks of every CRL: row 4.4h.93. OpenSSL 4.1.1&apos;s cmp client asks its issuing CA in cmp2000 and gets the error RFC 9810
        section 7 asks for: row 4.4h.34. The exchange protected with PBMAC1 is held to Node&apos;s own PBKDF2 and HMAC, to
        the parameters its parties take and to each breakage; Bouncy Castle 1.87 verifies its messages and makes its own for
        these checks to read; and OpenSSL 4.1.1&apos;s cmp client, given the secret, sends PasswordBasedMac, which this CA
        refuses: rows 4.4h.100 to 4.4h.103. The ACME client and the model of an ACME server, with ML-DSA and ES256 account keys, are
        held to RFC 9964&apos;s and RFC 7515&apos;s examples and to each breakage; Pebble 2.10.3 serves the client, and lego
        5.10.3 gets certificates from the server: rows 4.4h.35 to 4.4h.40. The key change and the revocation are held to each
        of their breakages; Pebble 2.10.3 rolls the client&apos;s account over and revokes its certificates, answering a key
        another account holds with 200 and the old key kept, which RFC 8555 says it SHOULD answer with 409; and lego 5.10.3
        rolls its account over at the server and revokes, the CRL leaving out the reasonCode of its default reason, 0, as RFC
        5280 section 5.3.1 asks: rows 4.4h.75 to 4.4h.77. Let&apos;s Encrypt&apos;s Boulder v0.20261214.0, run in CI from its
        own compose file with its test/config-next configuration, which is not what Let&apos;s Encrypt runs in production,
        takes an ML-DSA-44 account key and refuses ML-DSA-65 and -87, refuses an ML-DSA certificate key under its default
        profile, and under its mtcshortlived profile issues a Merkle Tree certificate that this page&apos;s relying party
        verifies: row 4.4h.91. In CI it also serves the ACME client, which asks for that profile only because Boulder&apos;s
        directory names it, and takes the single Merkle Tree certificate it gets once this page&apos;s relying party verifies
        it; on this page the client asks for no profile: row 4.4h.92. panva/jose 6.3.1, a JavaScript JOSE library
        whose ML-DSA is the runtime&apos;s own Web Cryptography API, reads the account keys and JWS and makes its own for this
        code to read: row 4.4h.48. go-jose v4.1.9, the Go JOSE library of Let&apos;s Encrypt&apos;s Boulder, does the same
        with Go 1.27&apos;s own ML-DSA: row 4.4h.89. The model of a PKCS#11 3.2 token holding the
        issuing CA&apos;s key gives the standard&apos;s answer to each request, and Kryoptic 1.5.5 the same at 17 of 19, its
        two differences pinned: rows 4.4h.41 to 4.4h.43. SoftHSMv2, built from its main branch, is a second token held to the
        same steps, and gives the standard&apos;s answer to each; it backs no key up: row 4.4h.50. wolfPKCS11 2.2.0 is a third: it refuses
        the key pairs as the others are asked for them, as it takes no CKA_ALLOWED_MECHANISMS, and with keys made without
        that attribute it answers all but six of the 32 steps as the standard does, those six pinned: row 4.4h.94. The CBOM of what this page made, its hierarchy and exchanges, the
        token section&apos;s hierarchy and the Merkle tree certificates, passes the CycloneDX 1.7.2 schema and registry and
        carries no key but public ones: rows 4.4h.46 and 4.4h.47; with the exchange protected with PBMAC1 it names PBMAC1, PBKDF2
        and the HMAC with the parameters the request chose, and not the secret: row 4.4h.104.
      </p>
    </div>
  );
}
