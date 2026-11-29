import { useMemo, useState, type ChangeEvent } from "react";
import Button from "../components/Button";
import ExportToolbar from "../components/ExportToolbar";
import PageHeader from "../components/PageHeader";
import Panel from "../components/Panel";
import ScrollRegion from "../components/ScrollRegion";
import { colors } from "../lib/commonStyles";
import { downloadText } from "../lib/exporters";
import { narrowColumns, useNarrowLayout } from "../lib/layout";
import {
  asn1Rows, authorityKeyId, checkChain, makeChain, OID_NAMES, SET_NAMES, subjectKeyId, TAMPERS, tamper,
  type Chain, type CertReport, type SetName, type TamperId,
} from "../lib/pki/build";
import { equalBytes, hex, pemBlocks, readOid, toPem } from "../lib/pki/der";
import { ML_DSA } from "../lib/pki/mldsaKeys";
import {
  basicConstraints, checkMlDsaCertificate, keyUsage, nameText, readCertificate, type Certificate, type CertCheck,
} from "../lib/pki/x509";

/**
 * PKI Lab: a root and an end-entity certificate signed with ML-DSA (FIPS 204, in
 * X.509 as RFC 9881 has it), made and checked in the browser.
 *
 * The page makes no request of its own (exports excepted, as on every page). The
 * banner says what it is before anything is shown. Composite ML-DSA (RFC 10073) is
 * the next step of docs/lab-pki-tls-design.md; this page has ML-DSA alone.
 */

const NARROW_TABLE_MIN_PX = 560;

type Opened =
  | { file: string; cert: Certificate; withKey: "its own key" | "the root above"; checks: CertCheck[] }
  | { file: string; error: string };

function short(b: Uint8Array | undefined, n = 8): string {
  if (!b) return "none";
  return b.length > n ? `${hex(b.subarray(0, n))}… (${b.length} bytes)` : hex(b);
}

function algorithmName(algId: Certificate["outerAlgorithm"]): string {
  try {
    const o = readOid(algId.children[0]);
    return ML_DSA[o]?.name ?? OID_NAMES[o] ?? o;
  } catch {
    return "unreadable";
  }
}

function describeCert(c: Certificate): [string, string][] {
  const bc = basicConstraints(c);
  const serial = c.serial.toString(16);
  return [
    ["Subject", nameText(c.subject)],
    ["Issuer", nameText(c.issuer)],
    ["Serial", `0x${serial.length > 20 ? `${serial.slice(0, 20)}…` : serial}`],
    ["Valid", `${c.notBefore.toISOString()} to ${c.notAfter.toISOString()}`],
    ["Signed with", algorithmName(c.outerAlgorithm)],
    ["Subject key", `${ML_DSA[c.spkiOid]?.name ?? c.spkiOid}, ${c.publicKey.length} bytes`],
    ["Sizes", `certificate ${c.raw.length} B, TBSCertificate ${c.tbs.length} B, signature ${c.signature.length} B`],
    ["keyUsage", keyUsage(c)?.join(", ") ?? "none"],
    ["basicConstraints", bc ? `cA ${bc.cA ? "TRUE" : "FALSE"}` : "none"],
    ["Subject key identifier", short(subjectKeyId(c))],
    ["Authority key identifier", short(authorityKeyId(c))],
  ];
}

export default function PkiLab() {
  const narrow = useNarrowLayout();
  const [rootSet, setRootSet] = useState<SetName>("ML-DSA-65");
  const [leafSet, setLeafSet] = useState<SetName>("ML-DSA-44");
  const [chain, setChain] = useState<Chain>(() => makeChain("ML-DSA-65", "ML-DSA-44"));
  const [broken, setBroken] = useState<TamperId | null>(null);
  const [tree, setTree] = useState<"root" | "end entity" | null>(null);
  const [opened, setOpened] = useState<Opened | null>(null);
  const [log, setLog] = useState<string[]>(() => [`${new Date().toISOString()} made a ML-DSA-65 root and a ML-DSA-44 end entity`]);
  const note = (line: string) => setLog((l) => [...l, `${new Date().toISOString()} ${line}`]);

  const tampered = useMemo(() => (broken ? tamper(chain, broken) : null), [chain, broken]);
  const reports: CertReport[] = useMemo(() => tampered
    ? checkChain(chain.root.cert, tampered.leaf, tampered.at, tampered.issuerKey)
    : checkChain(chain.root.cert, chain.leaf.cert, chain.madeAt), [chain, tampered]);
  const expected = broken ? TAMPERS.find((t) => t.id === broken)!.expect as readonly string[] : [];

  function remake() {
    setChain(makeChain(rootSet, leafSet));
    setBroken(null);
    setTree(null);
    note(`made a ${rootSet} root and a ${leafSet} end entity`);
  }

  function breakIt(id: TamperId) {
    setBroken(id);
    note(`broke it: ${TAMPERS.find((t) => t.id === id)!.label}`);
  }

  async function openFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
      const der = text.includes("-----BEGIN CERTIFICATE-----") ? pemBlocks(text, "CERTIFICATE")[0] : bytes;
      const cert = readCertificate(der);
      const self = equalBytes(cert.issuer.raw, cert.subject.raw);
      const key = self ? cert.publicKey : chain.root.publicKey;
      const checks = checkMlDsaCertificate(cert, key, new Date());
      if (!self) {
        const aki = authorityKeyId(cert);
        const linked = !!aki && equalBytes(aki, chain.root.keyId);
        checks.push({ name: "authority key identifier is the root above's", ok: linked,
          detail: linked ? "issued by the root above" : "not issued by the root above, so its signature is not expected to verify with that key" });
      }
      setOpened({ file: file.name, cert, withKey: self ? "its own key" : "the root above", checks });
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
      parameter_set: p.set.name, subject: nameText(p.cert.subject), issuer: nameText(p.cert.issuer),
      serial: p.cert.serial.toString(16), not_before: p.cert.notBefore.toISOString(), not_after: p.cert.notAfter.toISOString(),
      certificate_bytes: p.der.length, signature_bytes: p.cert.signature.length,
      subject_key_identifier: hex(subjectKeyId(p.cert) ?? new Uint8Array()),
      authority_key_identifier: hex(authorityKeyId(p.cert) ?? new Uint8Array()),
      pem: toPem("CERTIFICATE", p.der),
    });
    return { simulation: true, made_at: chain.madeAt.toISOString(), root: card(chain.root), end_entity: card(chain.leaf),
      broken: broken ? { id: broken, what: tampered!.what, expected_to_fail: expected } : null, checks: reports };
  }

  const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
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
  const select = (label: string, value: SetName, set: (s: SetName) => void) => (
    <label style={{ fontSize: 12, color: colors.textSec }}>{label}{" "}
      <select aria-label={label} value={value} onChange={(e) => set(e.target.value as SetName)}>
        {SET_NAMES.map((s) => <option key={s} value={s}>{s}</option>)}
      </select>
    </label>
  );

  return (
    <div>
      <PageHeader
        title="PKI Lab (ML-DSA certificates)"
        subtitle={<>A root and an end-entity certificate signed with ML-DSA (FIPS 204), in X.509 as RFC 9881
          puts it, made and checked in this browser one check at a time. Composite ML-DSA (RFC 10073) is the next
          step; the design is <code>docs/lab-pki-tls-design.md</code>.</>}
      />

      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark,
                                 color: colors.textPri, borderRadius: 8, padding: "10px 12px",
                                 fontSize: 13, marginBottom: 12, lineHeight: 1.5 }}>
        <b>Simulation, not the running stack.</b> The keys and certificates are made in your browser from fresh
        random seeds, and are not kept, sent or used by the testbed: its VPN lanes authenticate with pre-shared
        keys. The checks are a minimal path validation (signature, names, key identifiers, validity,
        basicConstraints, keyUsage), not the algorithm of RFC 5280 section 6: no revocation, no policies and no
        name constraints. A file you open stays in this tab.
      </div>

      <div style={{ marginBottom: 12 }}>
        <ExportToolbar name="pki" pngTargetSelector="#pki-chain" logProvider={() => log.join("\n")}
                       jsonProvider={json} csvProvider={csvRows} />
      </div>

      <Panel title="Make a chain" style={{ marginBottom: 12 }}>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
          {select("Root algorithm", rootSet, setRootSet)}
          {select("End-entity algorithm", leafSet, setLeafSet)}
          <Button onClick={remake}>Make a new chain</Button>
          <span style={{ fontSize: 12, color: colors.textMute }}>
            This chain: a {chain.root.set.name} root over a {chain.leaf.set.name} end entity, made {chain.madeAt.toISOString()}.
          </span>
        </div>
      </Panel>

      <div id="pki-chain">
        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "1fr 1fr"), gap: 12, marginBottom: 12 }}>
          {([["root", chain.root], ["end entity", chain.leaf]] as const).map(([which, p]) => (
            <Panel key={which} title={which === "root" ? "Root (self-signed)" : "End entity (signed by the root)"}>
              <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%" }}>
                <tbody>
                  {describeCert(which === "end entity" && tampered ? tampered.leaf : p.cert).map(([k, v]) => (
                    <tr key={k}><th style={{ ...head, width: "40%" }}>{k}</th><td style={{ ...cell, wordBreak: "break-all" }}>{v}</td></tr>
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
                  {asn1Rows((tree === "root" ? chain.root : chain.leaf).der).map((r) => (
                    <tr key={r.offset}>
                      <td style={cell}>{r.offset}</td>
                      <td style={{ ...cell, paddingLeft: 8 + 12 * r.depth, whiteSpace: "nowrap" }}>{r.tag}</td>
                      <td style={cell}>{r.length}</td>
                      <td style={{ ...cell, wordBreak: "break-all" }}>{r.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollRegion>
          </Panel>
        )}

        <Panel title={broken ? "Checks, with the end entity broken" : "Checks"} style={{ marginBottom: 12 }}>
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
          check catches it; the root is left alone.
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {TAMPERS.map((t) => (
            <Button key={t.id} variant={broken === t.id ? "primary" : "secondary"} onClick={() => breakIt(t.id)}>{t.label}</Button>
          ))}
          <Button variant="ghost" onClick={() => { setBroken(null); note("put it back"); }} disabled={!broken}>Put it back</Button>
        </div>
      </Panel>

      <Panel title="Check a certificate file" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
          A DER or PEM certificate signed with ML-DSA. A self-signed one is checked with its own key, any other with the
          root above. The file is read in this tab and goes nowhere.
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

      <p style={{ fontSize: 12, color: colors.textMute }}>
        The code behind these checks reads RFC 9881&apos;s own examples (Appendix C) exactly, and refuses its three
        deliberately inconsistent keys, each with the check the RFC names: checklist rows 4.4f.1 to 4.4f.5.
      </p>
    </div>
  );
}
