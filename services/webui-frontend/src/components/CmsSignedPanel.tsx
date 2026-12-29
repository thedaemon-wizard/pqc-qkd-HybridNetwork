import { useEffect, useMemo, useRef, useState, type ChangeEvent } from "react";
import Button from "./Button";
import { CryptrecLine } from "./CryptrecTable2";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { downloadText } from "../lib/exporters";
import type { Chain } from "../lib/pki/build";
import { issueSigner, issueTsa, partySigner, type IssuedSigner, type LabSignerKind } from "../lib/pki/cmsLab";
import {
  cmsDigestOf, makeSignedData, timeStampToken, verifySignedData, withContentChanged, withSignatureChanged, withSignatureHalfChanged,
  withSignerRemoved, type SignedDataVerdict, type SignerInfoOptions, type SignerStatus,
} from "../lib/pki/cmsSigned";
import { COMPOSITES } from "../lib/pki/composite";
import { pemBlocks, toPem } from "../lib/pki/der";
import { ML_DSA } from "../lib/pki/mldsaKeys";
import { commonName, readCertificate, type Certificate } from "../lib/pki/x509";

/**
 * The /pki section that signs a message as a CMS SignedData and checks it signer by signer (src/lib/pki/cmsSigned.ts):
 * the end entity signs with its own key, Composite ML-DSA as RFC 10082 profiles it or ML-DSA alone as RFC 9882 does,
 * and other signers may sign the same content beside it, each with a key and a certificate the root issues here:
 * ML-DSA-65, SLH-DSA (RFC 9814), ECDSA (RFC 5753), and Ed25519, which the checks do not take. The SignedData may be
 * detached, its SignerInfos bound by RFC 5752's multiple-signatures attribute, and each signature time-stamped (RFC
 * 3161) by a TSA made here. Each break button makes it differently from its RFC, or changes one bit of it, and the tables
 * show, for each SignerInfo, which check stops it, or why it cannot be checked here. A SignedData file read from disk,
 * with its content and certificates, gets the same checks. Nothing leaves the tab but the PEM the download button
 * writes. Checklist rows 4.4f.21, 4.4f.23, 4.4f.24 and 4.4f.26.
 */

type BreakId = "digest" | "params" | "no-md" | "protection" | "content" | "mldsa" | "traditional" | "signature" | "strip" | "alter"
  | "imprint" | "tsa-eku";

/**
 * The ways of breaking it. Those that need a second signer, RFC 5752 or time stamps turn them on for that run (an
 * ML-DSA-65 signer when none is ticked; RFC 5752 for a stripped SignerInfo, which only it can show); three are a
 * composite end entity's, one an ML-DSA end entity's.
 */
const BREAKS: { id: BreakId; label: string; for?: "composite" | "ml-dsa" }[] = [
  { id: "digest", label: "Another digest in SignerInfo", for: "composite" },
  { id: "params", label: "NULL parameters" },
  { id: "no-md", label: "No message-digest attribute" },
  { id: "protection", label: "Algorithm protection names another algorithm" },
  { id: "content", label: "One changed bit of the content" },
  { id: "mldsa", label: "One changed bit of the ML-DSA half", for: "composite" },
  { id: "traditional", label: "One changed bit of the traditional half", for: "composite" },
  { id: "signature", label: "One changed bit of the end entity's signature", for: "ml-dsa" },
  { id: "strip", label: "Strip a SignerInfo after signing" },
  { id: "alter", label: "Alter one multiple-signatures hash" },
  { id: "imprint", label: "Time-stamp another value" },
  { id: "tsa-eku", label: "A TSA whose extKeyUsage is not critical" },
];

const PARALLEL: { kind: LabSignerKind; label: string }[] = [
  { kind: "ML-DSA-65", label: "ML-DSA-65 (RFC 9882)" },
  { kind: "SLH-DSA-SHA2-128f", label: "SLH-DSA-SHA2-128f (RFC 9814)" },
  { kind: "ECDSA P-256", label: "ECDSA P-256 with SHA-256 (RFC 5753)" },
  { kind: "ECDSA P-384", label: "ECDSA P-384 with SHA-384 (RFC 5753)" },
  { kind: "Ed25519", label: "Ed25519, which these checks do not take" },
];

interface Signed {
  der: Uint8Array;
  verdict: SignedDataVerdict;
  broken: BreakId | null;
}

interface Props {
  chain: Chain;
  narrow: boolean;
  note: (line: string) => void;
}

/** A file input under its label, no wider than the panel on a 320 px screen. */
const fileLabel = { display: "flex", flexDirection: "column" as const, gap: 2, maxWidth: "100%" };
const fileInput = { maxWidth: "100%" };
const text = { fontSize: 12, color: colors.textSec };
const STATUS_COLOR: Record<SignerStatus | "unsigned", string> = {
  verified: colors.success, fails: colors.danger, unsupported: colors.warn, unsigned: colors.textMute,
};
const STATUS_WORD: Record<SignedDataVerdict["status"], string> = {
  verified: "It verifies: every SignerInfo does.",
  fails: "It fails: a check below fails.",
  unsupported: "Nothing fails, but a SignerInfo cannot be checked here (unsupported), so it does not verify.",
  unsigned: "It has no SignerInfo: nothing is signed.",
};

/** The verdict as tables: the SignedData's own checks, then each SignerInfo's, with its time stamps and notes. */
export function VerdictTables({ verdict, narrow }: { verdict: SignedDataVerdict; narrow: boolean }) {
  return (
    <>
      <p aria-live="polite" style={{ ...text, color: STATUS_COLOR[verdict.status] }}>{STATUS_WORD[verdict.status]}</p>
      {verdict.checks.length > 0 && (
        <ScrollRegion aria-label="Checks of the SignedData itself">
          <table style={{ borderCollapse: "collapse", ...text, width: "100%", minWidth: narrow ? 560 : undefined }}>
            <caption style={{ textAlign: "left", color: colors.textPri, padding: "4px 8px" }}>
              The SignedData: content {verdict.contentSource === "eContent" ? "carried" : verdict.contentSource === "given" ? "given beside it (detached)" : "neither carried nor given"}
            </caption>
            <tbody>
              {verdict.checks.map((c, i) => (
                <tr key={i}>
                  <td style={cell}>{c.name}</td>
                  <td style={{ ...cell, color: c.ok ? colors.success : colors.danger }}>{c.ok ? "passes" : "fails"}</td>
                  <td style={{ ...cell, wordBreak: "break-word" }}>{c.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      )}
      {verdict.notes.map((n) => <p key={n} style={{ ...text, color: colors.textMute }}>Note: {n}.</p>)}
      {verdict.signers.map((s) => (
        <div key={s.index} style={{ marginTop: 8 }}>
          <ScrollRegion aria-label="Checks of one SignerInfo">
            <table style={{ borderCollapse: "collapse", ...text, width: "100%", minWidth: narrow ? 560 : undefined }}>
              <caption style={{ textAlign: "left", color: colors.textPri, padding: "4px 8px" }}>
                SignerInfo {s.index + 1}: {s.signatureAlgorithm}, digest {s.digestAlgorithm}
                {s.certificate ? `, ${commonName(s.certificate.subject) ?? "a certificate"}` : ""}:{" "}
                <span style={{ color: STATUS_COLOR[s.status] }}>{s.status}</span>
                {s.status === "unsupported" && s.unsupported ? ` (${s.unsupported})` : ""}
              </caption>
              <tbody>
                {s.checks.map((c, i) => (
                  <tr key={`c${i}`}>
                    <td style={cell}>{c.name}</td>
                    <td style={{ ...cell, color: c.ok ? colors.success : colors.danger }}>{c.ok ? "passes" : "fails"}</td>
                    <td style={{ ...cell, wordBreak: "break-word" }}>{c.detail}</td>
                  </tr>
                ))}
                {s.timeStamps.flatMap((t, k) => t.checks.map((c, i) => (
                  <tr key={`t${k}-${i}`}>
                    <td style={cell}>Time-stamp token {k + 1}: {c.name}</td>
                    <td style={{ ...cell, color: c.ok ? colors.success : colors.danger }}>{c.ok ? "passes" : "fails"}</td>
                    <td style={{ ...cell, wordBreak: "break-word" }}>{c.detail}</td>
                  </tr>
                )))}
              </tbody>
            </table>
          </ScrollRegion>
          {s.notes.map((n) => <p key={n} style={{ ...text, color: colors.textMute, margin: "4px 0" }}>Note: {n}.</p>)}
        </div>
      ))}
    </>
  );
}

const toggle = <T,>(list: T[], item: T) => (list.includes(item) ? list.filter((x) => x !== item) : [...list, item]);

export default function CmsSignedPanel({ chain, narrow, note }: Props) {
  const [message, setMessage] = useState("A message the end entity signs");
  const [parallel, setParallel] = useState<LabSignerKind[]>([]);
  const [detached, setDetached] = useState(false);
  const [bind, setBind] = useState(false);
  const [stamp, setStamp] = useState(false);
  const [signed, setSigned] = useState<Signed | null>(null);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const job = useRef(0);
  // What was signed is of the chain, the message and the options it was made with: another of them, and it goes.
  useEffect(() => {
    job.current++;
    setSigned(null);
    setError(null);
  }, [chain, message, parallel, detached, bind, stamp]);
  const [fileSd, setFileSd] = useState<{ name: string; der: Uint8Array } | null>(null);
  const [fileContent, setFileContent] = useState<{ name: string; bytes: Uint8Array } | null>(null);
  const [fileCerts, setFileCerts] = useState<{ names: string[]; certs: Certificate[]; errors: string[] }>({ names: [], certs: [], errors: [] });
  const [fileError, setFileError] = useState<string | null>(null);
  /** Keys and certificates made for this chain: a newer chain makes them afresh. */
  const made = useRef<{ of: Chain; signers: Map<string, IssuedSigner> } | null>(null);
  const composite = chain.leaf.alg.kind === "composite";

  const issued = async (key: string, make: () => Promise<IssuedSigner>) => {
    if (made.current?.of !== chain) made.current = { of: chain, signers: new Map() };
    const cache = made.current.signers;
    if (!cache.has(key)) cache.set(key, await make());
    return cache.get(key)!;
  };

  const make = async (broken: BreakId | null) => {
    const n = ++job.current;
    setWorking(true);
    setError(null);
    try {
      const content = new TextEncoder().encode(message);
      if (broken === "content" && !content.length) throw new Error("the message is empty, so it has no bit to change");
      const leaf = partySigner(chain.leaf);
      const kinds: LabSignerKind[] = parallel.length || (broken !== "strip" && broken !== "alter") ? parallel : ["ML-DSA-65"];
      const bound = bind || broken === "alter" || broken === "strip";
      const stamped = stamp || broken === "imprint" || broken === "tsa-eku";
      // The other signers share the end entity's subject, so that RFC 5752 counts them as one signer.
      const extras = [];
      for (const kind of kinds) extras.push((await issued(kind, () => issueSigner(kind, chain.root, { subject: chain.leaf.cert.subject.raw }))).signer);
      const tsa = stamped ? (await issued(broken === "tsa-eku" ? "tsa-not-critical" : "tsa", () =>
        issueTsa("ML-DSA-65", chain.root, { ekuCritical: broken !== "tsa-eku" }))).signer : null;
      const leafOpts: SignerInfoOptions = {};
      if (broken === "digest" && chain.leaf.alg.kind === "composite") {
        const own = cmsDigestOf(chain.leaf.alg.composite);
        leafOpts.digest = cmsDigestOf(COMPOSITES.find((a) => cmsDigestOf(a).oid !== own.oid && a.ph !== "SHAKE256/64")!);
      }
      if (broken === "params") leafOpts.nullParameters = true;
      if (broken === "no-md") leafOpts.omitMessageDigest = true;
      if (broken === "protection") {
        leafOpts.protectionSignatureAlgorithm = chain.leaf.alg.kind === "composite"
          ? COMPOSITES.find((a) => a.oid !== chain.leaf.alg.oid)!.oid
          : Object.values(ML_DSA).find((s) => s.oid !== chain.leaf.alg.oid)!.oid;
      }
      const timeStamp = tsa
        // The token carries the TSA's certificate (RFC 3161 section 2.4.1, as asked with certReq), so that the
        // SignedData downloaded here is checked the same way when it is opened as a file.
        ? (sig: Uint8Array) => timeStampToken(tsa, sig, { includeCertificate: true,
          imprintOf: broken === "imprint" ? new TextEncoder().encode("another value") : undefined })
        : undefined;
      const signers = [leaf, ...extras].map((signer) => ({ signer,
        options: { signedAttributes: { signingTime: new Date() }, timeStamp, ...(signer === leaf ? leafOpts : {}) } }));
      let der = await makeSignedData({ content, detached, includeCertificates: true, multipleSignatures: bound,
        alterMultipleSignatures: broken === "alter" ? 0 : undefined, signers });
      let checkedContent = detached ? content : undefined;
      const order = verifySignedData(der, { content: checkedContent }).signers;
      const leafAt = Math.max(0, order.findIndex((s) => s.certificate && s.certificate.raw.length === leaf.cert.raw.length
        && s.certificate.raw.every((b, i) => b === leaf.cert.raw[i])));
      if (broken === "content") {
        if (detached) checkedContent = Uint8Array.from(content, (b, i) => (i === 0 ? b ^ 0x01 : b));
        else der = withContentChanged(der);
      }
      if ((broken === "mldsa" || broken === "traditional") && chain.leaf.alg.kind === "composite") {
        der = withSignatureHalfChanged(der, chain.leaf.alg.composite, broken, leafAt);
      }
      if (broken === "signature") der = withSignatureChanged(der, leafAt);
      if (broken === "strip") der = withSignerRemoved(der, leafAt === order.length - 1 ? 0 : order.length - 1);
      // Checked with what it carries alone, as a file opened below would be.
      const verdict = verifySignedData(der, { content: checkedContent });
      if (n !== job.current) return;
      setSigned({ der, verdict, broken });
      note(`signed a ${der.length}-byte CMS SignedData with ${[leaf.name, ...extras.map((e) => e.name)].join(", ")}` +
        `${detached ? ", detached" : ""}${bound ? ", bound by RFC 5752" : ""}${stamped ? ", time-stamped" : ""}` +
        `${broken ? `, broken: ${BREAKS.find((b) => b.id === broken)!.label}` : ""}; ${verdict.status}: ${verdict.summary.replace(/\n/g, "; ")}`);
    } catch (e) {
      note(`could not sign: ${(e as Error).message}`);
      if (n !== job.current) return;
      setSigned(null);
      setError((e as Error).message);
    } finally {
      setWorking(false);
    }
  };

  const fileVerdict = useMemo(() => {
    if (!fileSd) return null;
    return verifySignedData(fileSd.der, { content: fileContent?.bytes, certificates: fileCerts.certs });
  }, [fileSd, fileContent, fileCerts]);

  const read = async (e: ChangeEvent<HTMLInputElement>) => {
    const files = [...(e.target.files ?? [])];
    e.target.value = "";
    return Promise.all(files.map(async (f) => ({ name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) })));
  };
  const openSignedData = async (e: ChangeEvent<HTMLInputElement>) => {
    const [f] = await read(e);
    if (!f) return;
    const text = new TextDecoder("utf-8", { fatal: false }).decode(f.bytes);
    try {
      const der = text.includes("-----BEGIN CMS-----") ? pemBlocks(text, "CMS")[0]
        : text.includes("-----BEGIN PKCS7-----") ? pemBlocks(text, "PKCS7")[0] : f.bytes;
      setFileSd({ name: f.name, der });
      setFileError(null);
      note(`checked the SignedData file ${f.name}`);
    } catch (err) {
      setFileSd(null);
      setFileError(`${f.name}: ${(err as Error).message}`);
    }
  };
  const openContent = async (e: ChangeEvent<HTMLInputElement>) => {
    const [f] = await read(e);
    if (f) setFileContent(f);
  };
  const openCerts = async (e: ChangeEvent<HTMLInputElement>) => {
    const files = await read(e);
    const certs: Certificate[] = [];
    const errors: string[] = [];
    for (const f of files) {
      const text = new TextDecoder("utf-8", { fatal: false }).decode(f.bytes);
      try {
        const ders = text.includes("-----BEGIN CERTIFICATE-----") ? pemBlocks(text, "CERTIFICATE") : [f.bytes];
        for (const d of ders) certs.push(readCertificate(d));
      } catch (err) {
        errors.push(`${f.name}: ${(err as Error).message}`);
      }
    }
    setFileCerts({ names: files.map((f) => f.name), certs, errors });
  };

  return (
    <Panel title="Sign a message as CMS, one signer or several" style={{ marginBottom: 12 }}>
      <p style={{ ...text, marginTop: 0 }}>
        A SignedData (RFC 5652) checked one SignerInfo at a time: each verifies, does not, or cannot be checked here
        (unsupported), and the SignedData verifies only if every SignerInfo does. The end entity signs with its own key:
        Composite ML-DSA as RFC 10082 profiles it (the composite&apos;s own pre-hash as the digest, Table 1) or ML-DSA alone
        as RFC 9882 does. Other signers may sign the same content beside it, each with a key and a certificate the root
        above issues here, held to their own RFCs: ML-DSA-65 (RFC 9882), SLH-DSA (RFC 9814, a digest at least twice the
        tree&apos;s hash) and ECDSA (RFC 5753, the curve from the certificate). The signed attributes carry the content type,
        the signing time, the message digest and CMSAlgorithmProtection (RFC 6211). Detached, the content stays out of the
        SignedData (RFC 5652 section 5.2) and is checked beside it. RFC 5752&apos;s multiple-signatures attribute binds the
        signers&apos; SignerInfos, so that one stripped or altered leaves the others short; a TSA made here can time-stamp each
        signature (RFC 3161), its token checked for its imprint, its signature and its TSA&apos;s critical extKeyUsage. The
        same code verifies RFC 10082&apos;s own example (Appendix B) and every RFC 10073 composite, in the tests: checklist
        rows 4.4f.21 and 4.4f.24.
      </p>
      <label style={{ ...text, display: "block", marginBottom: 8 }}>Message
        <textarea aria-label="Message to sign" value={message} onChange={(e) => setMessage(e.target.value)} rows={2}
                  style={{ display: "block", width: "100%", boxSizing: "border-box", marginTop: 4 }} />
      </label>
      <fieldset style={{ ...text, border: `1px solid ${colors.border}`, marginBottom: 8 }}>
        <legend>Also sign beside the end entity ({composite ? chain.leaf.alg.name.replace(/^id-/, "") : chain.leaf.alg.name})</legend>
        {PARALLEL.map((p) => (
          <label key={p.kind} style={{ display: "inline-block", marginRight: 12 }}>
            <input type="checkbox" checked={parallel.includes(p.kind)} onChange={() => setParallel((l) => toggle(l, p.kind))} /> {p.label}
          </label>
        ))}
        {parallel.length > 0 && <CryptrecLine names={parallel} />}
      </fieldset>
      <div style={{ ...text, display: "flex", gap: 12, flexWrap: "wrap", marginBottom: 8 }}>
        <label><input type="checkbox" checked={detached} onChange={() => setDetached((v) => !v)} /> Detached: the content checked beside the SignedData</label>
        <label><input type="checkbox" checked={bind} onChange={() => setBind((v) => !v)} /> Bind the SignerInfos (RFC 5752)</label>
        <label><input type="checkbox" checked={stamp} onChange={() => setStamp((v) => !v)} /> Time-stamp each signature (RFC 3161)</label>
      </div>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
        <Button variant={signed && !signed.broken ? "primary" : "secondary"} onClick={() => void make(null)} disabled={working}>
          Sign with {[composite ? chain.leaf.alg.name.replace(/^id-/, "") : chain.leaf.alg.name, ...parallel].join(" + ")}
        </Button>
        {BREAKS.map((b) => {
          const off = (b.for === "composite" && !composite) || (b.for === "ml-dsa" && composite);
          return (
            <Button key={b.id} variant={signed?.broken === b.id ? "primary" : "secondary"} pressed={signed?.broken === b.id} onClick={() => void make(b.id)}
                    disabled={working || off} title={off ? `This one is for ${b.for === "composite" ? "a composite" : "an ML-DSA"} end entity.` : undefined}>
              {b.label}
            </Button>
          );
        })}
        {signed && (
          <Button variant="ghost" onClick={() => downloadText("pki-signed-data", "pem", toPem("CMS", signed.der))}>
            Download the SignedData (PEM)
          </Button>
        )}
      </div>
      <p aria-live="polite" style={{ ...text, color: error ? colors.danger : colors.textMute }}>
        {working ? "Signing." : error ? `Not signed: ${error}.` : ""}
      </p>
      {signed && (
        <>
          <p style={text}>
            {signed.der.length} bytes, {signed.verdict.signers.length} SignerInfo{signed.verdict.signers.length === 1 ? "" : "s"}
            {signed.broken ? `; broken: ${BREAKS.find((b) => b.id === signed.broken)!.label}` : ""}.
          </p>
          <VerdictTables verdict={signed.verdict} narrow={narrow} />
        </>
      )}

      <h3 style={{ fontSize: 13, color: colors.textPri, marginBottom: 4 }}>Check a SignedData file</h3>
      <p style={{ ...text, marginTop: 0 }}>
        A CMS SignedData in DER, or PEM labelled CMS or PKCS7; its content, if the signature is detached; and the
        certificates of its signers and time-stamping authorities, if it does not carry them (PEM, several to a file).
        The same checks run on it, signer by signer. The files are read in this tab and go nowhere.
      </p>
      <div style={{ ...text, display: "flex", gap: 12, flexWrap: "wrap", marginBottom: 8 }}>
        <label style={fileLabel}>SignedData
          <input type="file" aria-label="SignedData file" accept=".p7s,.p7m,.p7b,.der,.pem" style={fileInput} onChange={(e) => void openSignedData(e)} />
        </label>
        <label style={fileLabel}>Detached content
          <input type="file" aria-label="Detached content file" style={fileInput} onChange={(e) => void openContent(e)} />
        </label>
        <label style={fileLabel}>Certificates
          <input type="file" aria-label="Certificate files for the SignedData" accept=".pem,.crt,.cer,.der" multiple style={fileInput}
                 onChange={(e) => void openCerts(e)} />
        </label>
      </div>
      {(fileContent || fileCerts.names.length > 0) && (
        <p style={{ ...text, color: colors.textMute }}>
          {fileContent ? `Content: ${fileContent.name}, ${fileContent.bytes.length} bytes. ` : ""}
          {fileCerts.names.length ? `Certificates: ${fileCerts.certs.length} from ${fileCerts.names.join(", ")}.` : ""}
          {fileCerts.errors.map((x) => ` Not read: ${x}.`).join("")}
        </p>
      )}
      {fileError && <p style={{ ...text, color: colors.danger }}>{fileError}</p>}
      {fileSd && fileVerdict && (
        <>
          <p style={text}>{fileSd.name}, {fileSd.der.length} bytes.</p>
          <VerdictTables verdict={fileVerdict} narrow={narrow} />
        </>
      )}
    </Panel>
  );
}
