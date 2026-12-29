import { useMemo, useRef, useState, type ChangeEvent } from "react";
import Button from "../components/Button";
import BrowserCryptoPanel from "../components/BrowserCryptoPanel";
import CbomPanel from "../components/CbomPanel";
import CmsSignedPanel from "../components/CmsSignedPanel";
import { CryptrecLine } from "../components/CryptrecTable2";
import ExportToolbar from "../components/ExportToolbar";
import E2eStepLink from "../components/E2eStepLink";
import PageHeader from "../components/PageHeader";
import Panel from "../components/Panel";
import ChainSvg from "../components/replay/ChainSvg";
import ReplayControls from "../components/replay/ReplayControls";
import { useReplay } from "../components/replay/useReplay";
import ScrollRegion from "../components/ScrollRegion";
import { pkiCbom } from "../lib/cbom/cbom";
import { cell, colors } from "../lib/commonStyles";
import { downloadText } from "../lib/exporters";
import { FIGURE_MIN_PX, narrowColumns, useNarrowLayout, usePrefersReducedMotion } from "../lib/layout";
import {
  ALGORITHMS, ALGORITHM_BY_OID, asn1Rows, authorityKeyId, checkBroken, checkChain, expectedToFail, makeChain, makeMlDsaChain,
  OID_NAMES, subjectKeyId, TAMPERS, tamper, type Chain, type CertReport, type TamperId, type Tampered,
} from "../lib/pki/build";
import { equalBytes, hex, pemBlocks, readOid, toPem } from "../lib/pki/der";
import { ecdsaKey, traditionalName } from "../lib/pki/traditional";
import { pkiFigure, pkiSteps } from "../lib/replay/pkiSteps";
import {
  basicConstraints, checkCertificate, keyUsage, nameText, readCertificate, type Certificate, type CertCheck,
} from "../lib/pki/x509";

/**
 * PKI Lab: a root and an end-entity certificate signed with ML-DSA (FIPS 204, in
 * X.509 as RFC 9881 has it) or with composite ML-DSA (RFC 10073: ML-DSA and a
 * traditional signature that must both verify), made and checked in the browser.
 *
 * The page makes no request of its own (exports excepted, as on every page). The
 * banner says what it is before anything is shown. The first chain is ML-DSA alone,
 * made before the first render; choosing an algorithm makes a new one, which for
 * RSA waits on the browser's WebCrypto. A chain the page has just made that fails
 * any of its own checks is a fault of this page, and is reported on the console.
 *
 * A figure replays the chain (docs/lab-diagrams-design.md section 6): the keys and the
 * certificates made, then each check the tables list, outlining the parts it reads, and
 * a broken end entity stopping at the first check it fails. It is the page's PNG, and the
 * toolbar offers WebM and GIF of it.
 *
 * A section signs a message as a CMS SignedData with the end entity's key (RFC 10082 for a composite, RFC 9882 for
 * ML-DSA alone), with other signers beside it if asked (ML-DSA, SLH-DSA, ECDSA), detached, bound by RFC 5752 or
 * time-stamped (RFC 3161), and checks each SignerInfo on its own; a SignedData file gets the same checks
 * (CmsSignedPanel).
 */

const NARROW_TABLE_MIN_PX = 560;
const FIRST = { root: "ML-DSA-65", leaf: "ML-DSA-44" } as const;

type Opened =
  | { file: string; cert: Certificate; withKey: "its own key" | "the root above"; checks: CertCheck[] }
  | { file: string; error: string };

function short(b: Uint8Array | undefined, n = 8): string {
  if (!b) return "none";
  return b.length > n ? `${hex(b.subarray(0, n))}… (${b.length} bytes)` : hex(b);
}

function oidName(o: string): string {
  return ALGORITHM_BY_OID[o]?.name ?? OID_NAMES[o] ?? o;
}

function algorithmName(algId: Certificate["outerAlgorithm"]): string {
  try {
    return oidName(readOid(algId.children[0]));
  } catch {
    return "unreadable";
  }
}

/** A composite's key or signature as its two parts, ML-DSA first (RFC 10073 section 4). */
function parts(oid: string, bytes: Uint8Array, mlBytes: (s: { pkBytes: number; sigBytes: number }) => number): string {
  const a = ALGORITHM_BY_OID[oid];
  if (a?.kind !== "composite") return `${bytes.length} bytes`;
  const ml = mlBytes(a.set);
  return bytes.length > ml ? `${bytes.length} bytes: ${ml} of ${a.set.name}, ${bytes.length - ml} of ${traditionalName(a.composite.trad)}`
    : `${bytes.length} bytes, too few for its ${a.set.name} part`;
}

function describeCert(c: Certificate): [string, string][] {
  const bc = basicConstraints(c);
  const serial = c.serial.toString(16);
  let signedWith = "";
  try {
    signedWith = readOid(c.outerAlgorithm.children[0]);
  } catch {
    signedWith = "";
  }
  return [
    ["Subject", nameText(c.subject)],
    ["Issuer", nameText(c.issuer)],
    ["Serial", `0x${serial.length > 20 ? `${serial.slice(0, 20)}…` : serial}`],
    ["Valid", `${c.notBefore.toISOString()} to ${c.notAfter.toISOString()}`],
    ["Signed with", algorithmName(c.outerAlgorithm)],
    ["Subject key", `${oidName(c.spkiOid)}, ${parts(c.spkiOid, c.publicKey, (s) => s.pkBytes)}`],
    ["Signature", parts(signedWith, c.signature, (s) => s.sigBytes)],
    ["Sizes", `certificate ${c.raw.length} B, TBSCertificate ${c.tbs.length} B`],
    ["keyUsage", keyUsage(c)?.join(", ") ?? "none"],
    ["basicConstraints", bc ? `cA ${bc.cA ? "TRUE" : "FALSE"}` : "none"],
    ["Subject key identifier", short(subjectKeyId(c))],
    ["Authority key identifier", short(authorityKeyId(c))],
  ];
}

export default function PkiLab() {
  const narrow = useNarrowLayout();
  const reduced = usePrefersReducedMotion();
  const [rootAlg, setRootAlg] = useState<string>(FIRST.root);
  const [leafAlg, setLeafAlg] = useState<string>(FIRST.leaf);
  const [chain, setChain] = useState<Chain>(() => makeMlDsaChain(FIRST.root, FIRST.leaf));
  const [making, setMaking] = useState<string | null>(null);
  const [breaking, setBreaking] = useState<string | null>(null);
  const [failed, setFailed] = useState<{ on: "making" | "breaking"; why: string } | null>(null);
  const [broken, setBroken] = useState<{ id: TamperId; of: Chain; t: Tampered } | null>(null);
  const [tree, setTree] = useState<"root" | "end entity" | null>(null);
  const [opened, setOpened] = useState<Opened | null>(null);
  const [log, setLog] = useState<string[]>(() => [`${new Date().toISOString()} made the root ${FIRST.root} and the end entity ${FIRST.leaf}`]);
  const makeJob = useRef(0);
  const breakJob = useRef(0);
  const note = (line: string) => setLog((l) => [...l, `${new Date().toISOString()} ${line}`]);

  // A breakage belongs to the chain it was made from; a newer chain shows unbroken.
  const tampered = broken && broken.of === chain ? broken.t : null;
  const brokenId = tampered ? broken!.id : null;
  // The end entity as the page shows it: what it saves is the same certificate.
  const leaf = tampered ? { ...chain.leaf, cert: tampered.leaf, der: tampered.leaf.raw, publicKey: tampered.leaf.publicKey } : chain.leaf;
  const reports: CertReport[] = useMemo(() => tampered
    ? checkBroken(chain, tampered)
    : checkChain(chain.root.cert, chain.leaf.cert, chain.madeAt), [chain, tampered]);
  const expected = brokenId ? expectedToFail(chain, brokenId) ?? [] : [];
  // The chain as made: a breakage changes what is checked, not what the page made.
  const cbom = useMemo(() => pkiCbom(chain, chain.madeAt), [chain]);
  // The figure replays what the tables show: the same chain, the same end entity as broken, the same checks.
  const run = useMemo(() => ({ chain, reports, broken: tampered && brokenId ? { id: brokenId, t: tampered } : null }),
    [chain, reports, tampered, brokenId]);
  const steps = useMemo(() => pkiSteps(run), [run]);
  const replay = useReplay(steps);
  const figure = useMemo(() => pkiFigure(run, narrow), [run, narrow]);

  /** Makes a chain; a later request supersedes one still being made. */
  async function remake(root: string, leaf: string) {
    const n = ++makeJob.current;
    setMaking(`making the root ${root} and the end entity ${leaf}`);
    setFailed(null);
    try {
      const c = await makeChain(root, leaf);
      if (n !== makeJob.current) return;
      setChain(c);
      setBroken(null);
      setTree(null);
      // A file checked with the root this one replaces.
      setOpened((o) => (o && "withKey" in o && o.withKey === "the root above" ? null : o));
      note(`made the root ${root} and the end entity ${leaf}`);
      const failing = checkChain(c.root.cert, c.leaf.cert, c.madeAt)
        .flatMap((r) => r.checks.filter((x) => !x.ok).map((x) => `${r.which}: ${x.name}`));
      if (failing.length) console.error(`PKI Lab: a chain it has just made fails its own checks: ${failing.join("; ")}`);
    } catch (e) {
      if (n !== makeJob.current) return;
      setFailed({ on: "making", why: `The root ${root} and the end entity ${leaf} could not be made: ${(e as Error).message}.` });
      note(`could not make the root ${root} and the end entity ${leaf}: ${(e as Error).message}`);
    } finally {
      if (n === makeJob.current) setMaking(null);
    }
  }

  function choose(which: "root" | "leaf", name: string) {
    if (which === "root") setRootAlg(name);
    else setLeafAlg(name);
    void remake(which === "root" ? name : rootAlg, which === "leaf" ? name : leafAlg);
  }

  async function breakIt(id: TamperId) {
    const n = ++breakJob.current;
    const of = chain;
    const label = TAMPERS.find((t) => t.id === id)!.label;
    setBreaking(label);
    setFailed(null);
    try {
      const t = await tamper(of, id);
      if (n !== breakJob.current) return;
      setBroken({ id, of, t });
      note(`broke it: ${label}`);
    } catch (e) {
      if (n !== breakJob.current) return;
      setFailed({ on: "breaking", why: `"${label}" could not be done: ${(e as Error).message}.` });
      note(`could not break it (${label}): ${(e as Error).message}`);
    } finally {
      if (n === breakJob.current) setBreaking(null);
    }
  }

  async function openFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
      const ders = text.includes("-----BEGIN CERTIFICATE-----") ? pemBlocks(text, "CERTIFICATE") : [bytes];
      const [der] = ders;
      const cert = readCertificate(der);
      const self = equalBytes(cert.issuer.raw, cert.subject.raw);
      const key = self ? cert.publicKey : chain.root.publicKey;
      const checks = checkCertificate(cert, key, new Date(), ecdsaKey(self ? cert.spkiAlgorithm : chain.root.cert.spkiAlgorithm));
      if (!self) {
        const aki = authorityKeyId(cert);
        const linked = !!aki && equalBytes(aki, chain.root.keyId);
        checks.push({ name: "authority key identifier is the root above's", ok: linked,
          detail: linked ? "issued by the root above" : "not issued by the root above, so its signature is not expected to verify with that key" });
      }
      setOpened({ file: `${file.name}${ders.length > 1 ? `, the first of its ${ders.length} certificates` : ""}`, cert, withKey: self ? "its own key" : "the root above", checks });
      note(`checked the file ${file.name}`);
    } catch (err) {
      setOpened({ file: file.name, error: (err as Error).message });
      note(`could not read the file ${file.name}`);
    }
  }

  function csvRows() {
    return reports.flatMap((r) => r.checks.map((c) => ({ certificate: r.which, check: c.name, ok: c.ok, detail: c.detail })));
  }

  function json() {
    const card = (p: Chain["root"]) => ({
      algorithm: p.alg.name, algorithm_oid: p.alg.oid, composite: p.alg.kind === "composite",
      subject: nameText(p.cert.subject), issuer: nameText(p.cert.issuer),
      serial: p.cert.serial.toString(16), not_before: p.cert.notBefore.toISOString(), not_after: p.cert.notAfter.toISOString(),
      certificate_bytes: p.der.length, public_key_bytes: p.publicKey.length, signature_bytes: p.cert.signature.length,
      subject_key_identifier: hex(subjectKeyId(p.cert) ?? new Uint8Array()),
      authority_key_identifier: hex(authorityKeyId(p.cert) ?? new Uint8Array()),
      pem: toPem("CERTIFICATE", p.der),
    });
    return { simulation: true, made_at: chain.madeAt.toISOString(), root: card(chain.root), end_entity: card(leaf),
      broken: tampered ? { id: brokenId, what: tampered.what, expected_to_fail: expected } : null, checks: reports };
  }

  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const checksTable = (r: CertReport, caption: string) => (
    <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                    minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined }}>
      <caption style={{ textAlign: "left", color: colors.textPri, padding: "4px 8px" }}>{caption}</caption>
      <thead><tr>{["Check", "Result", "Detail"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
      <tbody>
        {r.checks.map((c) => (
          <tr key={c.name}>
            <td style={cell}>{c.name}</td>
            <td style={{ ...cell, color: c.ok ? colors.success : colors.danger, whiteSpace: "nowrap" }}>{c.ok ? "passes" : "fails"}</td>
            <td style={{ ...cell, wordBreak: "break-word" }}>{c.detail}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
  const select = (label: string, value: string, which: "root" | "leaf") => (
    // A composite's name is long: the label and its select may shrink below their content, so a 320px screen
    // clips the shown name instead of scrolling sideways.
    <label style={{ fontSize: 12, color: colors.textSec, display: "flex", flexWrap: "wrap", alignItems: "center", gap: 4,
                    minWidth: 0, maxWidth: "100%" }}>{label}
      <select aria-label={label} value={value} style={{ minWidth: 0, maxWidth: "100%" }}
              onChange={(e) => choose(which, e.target.value)}>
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
  const compositeRoot = chain.root.alg.kind === "composite";

  return (
    <div>
      <PageHeader
        title="PKI Lab (ML-DSA and composite certificates)"
        subtitle={<>A root and an end-entity certificate signed with ML-DSA (FIPS 204) in X.509 as RFC 9881 puts it, or
          with composite ML-DSA, an ML-DSA and a traditional signature that must both verify (RFC 10073), made and
          checked in this browser one check at a time. The design is <code>docs/lab-pki-tls-design.md</code>.
          {" "}<E2eStepLink route="/pki" /></>}
      />

      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark,
                                 color: colors.textPri, borderRadius: 8, padding: "10px 12px",
                                 fontSize: 13, marginBottom: 12, lineHeight: 1.5 }}>
        <b>Simulation, not the running stack.</b> The keys and certificates are made in your browser, RSA keys by its
        WebCrypto and the others from fresh random seeds, and are not kept, sent or used by the testbed: its VPN lanes
        authenticate with pre-shared keys. The checks are a minimal path validation (signature, names, key identifiers,
        validity, basicConstraints, keyUsage), not the algorithm of RFC 5280 section 6: no revocation, no policies and no
        name constraints. A file you open stays in this tab.
      </div>

      <div style={{ marginBottom: 12 }}>
        <ExportToolbar name="pki" pngTargetSelector="#pki-flow" logProvider={() => log.join("\n")}
                       jsonProvider={json} csvProvider={csvRows} />
      </div>

      <Panel title="Make a chain" style={{ marginBottom: 12 }}>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
          {select("Root algorithm", rootAlg, "root")}
          {select("End-entity algorithm", leafAlg, "leaf")}
          <Button onClick={() => void remake(rootAlg, leafAlg)}>Make a new chain</Button>
        </div>
        <CryptrecLine names={[rootAlg, leafAlg]} />
        <p aria-live="polite" style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
          {making ? `Working: ${making}.` : `${failed?.on === "making" ? `${failed.why} ` : ""}This chain: the root ${chain.root.alg.name} over the end entity ${chain.leaf.alg.name}, made ${chain.madeAt.toISOString()}.`}
        </p>
      </Panel>

      <Panel title="The chain, step by step" style={{ marginBottom: 12 }}>
        <ReplayControls steps={steps} {...replay} what="the chain" />
        <ScrollRegion aria-label="The chain, drawn">
          <div style={{ minWidth: narrow ? undefined : FIGURE_MIN_PX }}>
            <ChainSvg id="pki-flow" title={`The chain${tampered ? ", broken," : ""} step by step`} figure={figure} steps={steps}
                      cursor={replay.state.cursor} reducedMotion={reduced} />
          </div>
        </ScrollRegion>
        <p style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
          Solid: what this tab made and checked on this run, with @noble/post-quantum (ML-DSA), @noble/curves (ECDSA,
          EdDSA), the browser&apos;s WebCrypto (RSA) and @noble/hashes. Dashed: what CI checks of the same code, on the
          RFCs&apos; examples and on chains it makes from fixed seeds, not on this run. An outline marks what the step shown
          reads, red, with a cross on its tick, where its check does not pass and amber where a way of breaking the chain changed it. A broken chain
          stops at its first check that does not pass; the tables below list every check.
        </p>
      </Panel>

      <div id="pki-chain">
        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "1fr 1fr"), gap: 12, marginBottom: 12 }}>
          {([["root", chain.root], ["end entity", leaf]] as const).map(([which, p]) => (
            <Panel key={which} title={which === "root" ? "Root (self-signed)" : "End entity (signed by the root)"}>
              <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%" }}>
                <tbody>
                  {describeCert(p.cert).map(([k, v]) => (
                    <tr key={k}><th style={{ ...head, width: "40%" }}>{k}</th><td style={{ ...cell, overflowWrap: "anywhere" }}>{v}</td></tr>
                  ))}
                </tbody>
              </table>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
                <Button variant="secondary" onClick={() => setTree(tree === which ? null : which)}>
                  {tree === which ? "Hide" : "Show"} the {which}'s ASN.1
                </Button>
                <Button variant="ghost" onClick={() => downloadText(`pki-${which.replace(" ", "-")}`, "pem", toPem("CERTIFICATE", p.der))}>
                  Save the {which} as PEM
                </Button>
              </div>
            </Panel>
          ))}
        </div>

        {tree && (
          <Panel title={`The ${tree}'s certificate, element by element`} style={{ marginBottom: 12 }}>
            <ScrollRegion aria-label="ASN.1 of the certificate shown">
              <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                              minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined, fontFamily: "monospace" }}>
                <thead><tr>{["Offset", "Element", "Length", "Value"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
                <tbody>
                  {asn1Rows((tree === "root" ? chain.root : leaf).der).map((r) => (
                    <tr key={r.offset}>
                      <td style={cell}>{r.offset}</td>
                      <td style={{ ...cell, paddingLeft: 8 + 12 * r.depth, whiteSpace: "nowrap" }}>{r.tag}</td>
                      <td style={cell}>{r.length}</td>
                      <td style={{ ...cell, overflowWrap: "anywhere" }}>{r.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollRegion>
          </Panel>
        )}

        <Panel title={brokenId ? "Checks, with the end entity broken" : "Checks"} style={{ marginBottom: 12 }}>
          {tampered && (
            <p style={{ fontSize: 12, color: colors.warn, marginTop: 0 }}>
              Broken: {tampered.what}. Expected to fail: {expected.join("; ")}.
            </p>
          )}
          <ScrollRegion aria-label="Checks of the root" style={{ marginBottom: 8 }}>
            {checksTable(reports[0], "Root, with its own key")}
          </ScrollRegion>
          <ScrollRegion aria-label="Checks of the end entity" style={{ marginBottom: 8 }}>
            {checksTable(reports[1], "End entity, with the root's key")}
          </ScrollRegion>
        </Panel>
      </div>

      <Panel title="Break it" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
          Each button changes the end entity, or what it is checked with, one way. The checks above then show which
          check catches it; the root is left alone. Three apply only to a composite root: a changed traditional
          signature, and the signature stripped to either of its parts and checked as a plain signature, which RFC
          10073 section 9.2.3 makes fail: each part was made over M&apos;, not over the TBSCertificate, the ML-DSA part
          with the composite&apos;s Label as its context.
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {TAMPERS.map((t) => (
            <Button key={t.id} variant={brokenId === t.id ? "primary" : "secondary"} pressed={brokenId === t.id} onClick={() => void breakIt(t.id)}
                    disabled={t.compositeRoot && !compositeRoot}
                    title={t.compositeRoot && !compositeRoot ? "Only a composite root's signature has this part" : undefined}>
              {t.label}
            </Button>
          ))}
          <Button variant="ghost" onClick={() => { breakJob.current++; setBreaking(null); setBroken(null); note("put it back"); }} disabled={!brokenId}>Put it back</Button>
        </div>
        <p aria-live="polite" style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
          {breaking ? `Working: ${breaking}.` : failed?.on === "breaking" ? failed.why : ""}
        </p>
      </Panel>

      <CbomPanel what="the chain" file="pki-chain-cbom" bom={cbom} />

      <CmsSignedPanel chain={chain} narrow={narrow} note={note} />

      <Panel title="Check a certificate file" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
          A DER or PEM certificate signed with ML-DSA or with composite ML-DSA, such as the examples of RFC 9881 or
          RFC 10073. A self-signed one is checked with its own key, any other with the root above. The file is read in
          this tab and goes nowhere.
        </p>
        <input type="file" aria-label="Certificate file" accept=".pem,.crt,.cer,.der" onChange={openFile} />
        {opened && ("error" in opened ? (
          <p style={{ fontSize: 12, color: colors.danger }}>{opened.file}: {opened.error}</p>
        ) : (
          <ScrollRegion aria-label="Checks of the opened certificate" style={{ marginTop: 8 }}>
            <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                            minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined }}>
              <caption style={{ textAlign: "left", color: colors.textPri, padding: "4px 8px" }}>
                {opened.file}: {nameText(opened.cert.subject)}, checked with {opened.withKey}
              </caption>
              <tbody>
                {opened.checks.map((c) => (
                  <tr key={c.name}>
                    <td style={cell}>{c.name}</td>
                    <td style={{ ...cell, color: c.ok ? colors.success : colors.danger }}>{c.ok ? "passes" : "fails"}</td>
                    <td style={{ ...cell, wordBreak: "break-word" }}>{c.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
        ))}
      </Panel>

      <BrowserCryptoPanel kind="ml-dsa" />

      <p style={{ fontSize: 12, color: colors.textMute }}>
        The code behind these checks reads RFC 9881&apos;s own examples (Appendix C) exactly, and refuses its three
        deliberately inconsistent keys, each with the check the RFC names; it rebuilds RFC 10073&apos;s message
        representatives (Appendix D) byte for byte, and verifies its examples (Appendix E) for each of the 18
        composites, each half on its own: checklist rows 4.4f.1 to 4.4f.5 and 4.4f.9. Every ML-DSA verification, the
        private keys in both forms and the traditional half of each composite also pass every case of Project
        Wycheproof&apos;s files for them: rows 4.4f.13 to 4.4f.15. The comparison with the browser&apos;s own ML-DSA
        runs in Chrome in CI: row 4.4f.16. mldsa-native, an ML-DSA written in C, gives the same keys and signatures as the
        pages&apos; in CI: row 4.4f.17. The CMS signing section verifies RFC 10082&apos;s example (Appendix B) with RFC
        10073&apos;s certificate for it, and signs and verifies with each of the 18 composites&apos; example keys: row 4.4f.21; Bouncy Castle 1.87 verifies
        the page&apos;s and makes its own with the same keys, which the page checks, in CI: row 4.4f.22. Its checks of a detached
        signature, of several SignerInfos each on its own, of ML-DSA alone (RFC 9882), SLH-DSA (RFC 9814) and ECDSA (RFC
        5753), of RFC 5752&apos;s multiple-signatures attribute and of RFC 3161 time-stamp tokens, each with a control that
        does not pass: row 4.4f.24; Bouncy Castle 1.87 checks the page&apos;s of each kind and makes its own, which the page checks, in
        CI: row 4.4f.25. wolfSSL 5.9.6 verifies the page&apos;s SignedData with ML-DSA alone, for each set, and makes its own,
        which the page checks, in CI: row 4.4f.27. SymCrypt, Microsoft&apos;s library, through its provider for OpenSSL 3.5,
        verifies RFC 10073&apos;s examples for its three ML-DSA sets and four composites with ECDSA, the page&apos;s
        signatures for those seven and the page&apos;s chains; its keys from the page&apos;s seeds are the page&apos;s, and its
        signatures, composite private keys and chain pass the page&apos;s checks, in CI: row 4.4f.30.
      </p>
    </div>
  );
}
