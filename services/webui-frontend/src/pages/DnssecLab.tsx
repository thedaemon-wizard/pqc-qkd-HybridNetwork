import { useMemo, useRef, useState } from "react";
import Button from "../components/Button";
import CbomPanel from "../components/CbomPanel";
import E2eStepLink from "../components/E2eStepLink";
import ExportToolbar from "../components/ExportToolbar";
import PageHeader from "../components/PageHeader";
import Panel from "../components/Panel";
import ReplayControls from "../components/replay/ReplayControls";
import SequenceSvg from "../components/replay/SequenceSvg";
import { useReplay } from "../components/replay/useReplay";
import ScrollRegion from "../components/ScrollRegion";
import { dnssecCbom } from "../lib/cbom/cbom";
import { colors } from "../lib/commonStyles";
import { ALGORITHM_NUMBERS, ALGORITHMS, atOnce, isAlgorithmNumber, type AlgorithmNumber } from "../lib/dnssec/algorithms";
import { DNSSEC_TAMPERS, OLD_ALGORITHM, runDnssec, SIZE_TABLE, type DnssecRun, type DnssecTamperId } from "../lib/dnssec/lab";
import { EDNS_PAYLOAD, RFC9715_MAXIMUM } from "../lib/dnssec/message";
import { QUESTIONS, type ResponseId } from "../lib/dnssec/validate";
import { dsLine, makeKeys, zoneFile, type ZoneKeys } from "../lib/dnssec/zone";
import { rdataWire, toHex } from "../lib/dnssec/wire";
import { narrowColumns, useNarrowLayout } from "../lib/layout";
import { DNSSEC_LANES, DNSSEC_ROWS, dnssecSteps } from "../lib/replay/dnssecSteps";

/**
 * DNSSEC Lab: a small zone, lab.example., signed in this tab with DNSSEC algorithm 8 (RSASHA256), 13
 * (ECDSAP256SHA256), 15 (ED25519) or 18 (MLDSA44, from an Internet-Draft), and validated from its DS as a
 * validating resolver checks an answer (RFC 4035 section 5), one step at a time, with ways to break each part.
 * The validator is the page's own code over the records the page made: no query is sent, to this zone or any
 * other. The code behind it reproduces the examples of RFC 5702, RFC 6605, RFC 8080 (as its erratum 4935
 * corrects it) and draft-westerbaan-dnssec-mldsa-04; the page does not load them, it makes fresh keys.
 */

const NARROW_TABLE_MIN_PX = 560;
/** The figure keeps its text legible on a phone by scrolling inside its own box. */
const FIGURE_MIN_PX = 600;
/** The algorithm the page opens with: the one this lab adds to the others', whose keys and signatures are made at once. */
const FIRST: AlgorithmNumber = 18;
/** The dashed box of the figure: what CI checks of this code, and on what (docs/lab-diagrams-design.md section 2). */
const DNSSEC_CI = {
  title: "Checked in CI, not on this run",
  lines: ["Unit tests: RFC 5702, 6605 and 8080", "(erratum 4935) and the ML-DSA", "draft's examples (4.4j.1); dnspython",
    "2.9.2, BIND 9.21.28, ldns 1.9.2", "and jdnssec-tools 0.22.1 check the", "zones this code makes (4.4j.5, 4.4j.6)"],
} as const;
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const nowSeconds = () => Math.floor(Date.now() / 1000);
const short = (b: Uint8Array, n = 16) => `${toHex(b.subarray(0, n))}${b.length > n ? "…" : ""}`;
const QUESTION_OF: Record<ResponseId, string> = {
  dnskeys: "lab.example. DNSKEY", answer: `${QUESTIONS.answer.qname} ${QUESTIONS.answer.qtype}`,
  nxdomain: `${QUESTIONS.nxdomain.qname} ${QUESTIONS.nxdomain.qtype}`, nodata: `${QUESTIONS.nodata.qname} ${QUESTIONS.nodata.qtype}`,
};
const RESPONSE_IDS: ResponseId[] = ["dnskeys", "answer", "nxdomain", "nodata"];

export default function DnssecLab() {
  const narrow = useNarrowLayout();
  const [first] = useState(() => {
    const keys = atOnce(makeKeys(FIRST, random));
    return { keys, run: atOnce(runDnssec({ keys, now: nowSeconds(), random })) };
  });
  const [algorithm, setAlgorithm] = useState<AlgorithmNumber>(FIRST);
  const [keys, setKeys] = useState<ZoneKeys>(first.keys);
  const [broken, setBroken] = useState<DnssecTamperId | null>(null);
  const [run, setRun] = useState<DnssecRun>(first.run);
  const [working, setWorking] = useState<string | null>(null);
  const [log, setLog] = useState<string[]>(() => [`${new Date().toISOString()} made a KSK and a ZSK of algorithm ${FIRST}, `
    + "signed lab.example. and validated it from its DS"]);
  const job = useRef(0);
  const note = (line: string) => setLog((l) => [...l, `${new Date().toISOString()} ${line}`]);

  const steps = useMemo(() => dnssecSteps(run), [run]);
  const replay = useReplay(steps);
  // A CBOM describes a zone the validator found secure throughout: a broken one has none to describe.
  const cbom = useMemo(() => (run.tamper || run.validation.firstFailure ? undefined : dnssecCbom(run)), [run]);
  const zoneText = useMemo(() => zoneFile(run.published, `${run.origin} as the DNSSEC lab signed it in this tab, with algorithm `
    + `${run.algorithm} (${ALGORITHMS[run.algorithm].mnemonic})${run.tamper ? `, broken: ${DNSSEC_TAMPERS.find((t) => t.id === run.tamper)!.label}` : ""}`
    + "\nA model zone: no server serves it."), [run]);
  const dsText = useMemo(() => dsLine(run.origin, run.anchor), [run]);

  /** Signs and validates again; a later request supersedes one still waiting on WebCrypto. */
  async function redo(what: string, next: { algorithm?: AlgorithmNumber; newKeys?: boolean; tamper?: DnssecTamperId | null }) {
    const n = ++job.current;
    const alg = next.algorithm ?? algorithm;
    const t = next.tamper === undefined ? broken : next.tamper;
    // RSA keys and signatures come from WebCrypto, later; the others' at once, with nothing to say while they are made.
    if (alg === 8 || (t === "ds-algorithm" && OLD_ALGORITHM[alg] === 8)) setWorking(`${what}: WebCrypto is making RSA keys or signatures`);
    try {
      const k = next.newKeys || alg !== keys.ksk.algorithm ? await makeKeys(alg, random) : keys;
      const r = await runDnssec({ keys: k, now: nowSeconds(), tamper: t, random });
      if (n !== job.current) return;
      setAlgorithm(alg);
      setKeys(k);
      setBroken(t);
      setRun(r);
      const v = r.validation;
      note(`${what}${t ? `, broken: ${DNSSEC_TAMPERS.find((x) => x.id === t)!.label}` : ""}; `
        + (v.firstFailure ? `the validator refused it at ${v.firstFailure}` : "the validator found every answer secure"));
    } catch (e) {
      if (n === job.current) note(`could not ${what.toLowerCase()}: ${(e as Error).message}`);
    } finally {
      if (n === job.current) setWorking(null);
    }
  }

  function json() {
    const v = run.validation;
    return {
      model: true, algorithm: run.algorithm, mnemonic: ALGORITHMS[run.algorithm].mnemonic, broken: run.tamper,
      validator_time: new Date(run.now * 1000).toISOString(),
      keys: { ksk: { key_tag: run.zone.kskTag, flags: run.zone.ksk.flags }, zsk: { key_tag: run.zone.zskTag, flags: run.zone.zsk.flags } },
      trust_anchor: dsText,
      steps: v.steps.map((s) => ({ step: s.name, how: s.how, ok: s.ok, note: s.note })),
      first_failure: v.firstFailure ?? null, stopped: v.stopped ?? null, verdicts: v.verdicts,
      response_octets: v.sizes, edns_payload: EDNS_PAYLOAD,
      sizes_by_algorithm: SIZE_TABLE,
      zone_file: zoneText,
    };
  }

  function csvRows() {
    return run.validation.steps.map((s, i) => ({ step: i + 1, name: s.name, how: s.how, ok: s.ok, note: s.note }));
  }

  const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const table = { borderCollapse: "collapse" as const, fontSize: 12, color: colors.textSec, width: "100%",
    minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined };
  const box = { width: "100%", boxSizing: "border-box" as const, fontFamily: "monospace", fontSize: 11, background: colors.panelDark,
    color: colors.textSec, border: `1px solid ${colors.border}`, borderRadius: 6, padding: 6 };
  const result = (ok: boolean) => <span style={{ color: ok ? colors.success : colors.danger }}>{ok ? "passes" : "fails"}</span>;
  const verdict = (v: string) => <span style={{ color: v === "secure" ? colors.success : colors.danger }}>{v}</span>;
  const over = (n: number) => (n > EDNS_PAYLOAD ? <span style={{ color: colors.warn }}>{n.toLocaleString("en-US")} (over {EDNS_PAYLOAD})</span>
    : <>{n.toLocaleString("en-US")}</>);
  const z = run.zone;
  const v = run.validation;
  const a = ALGORITHMS[run.algorithm];
  const keyRows: [string, string, string, string, string][] = [
    ["KSK", `${z.ksk.flags} (Zone Key, SEP)`, `${z.kskTag}`, `${z.ksk.publicKey.length}`, `${rdataWire(z.ksk).length}`],
    ["ZSK", `${z.zsk.flags} (Zone Key)`, `${z.zskTag}`, `${z.zsk.publicKey.length}`, `${rdataWire(z.zsk).length}`],
  ];

  return (
    <div>
      <PageHeader
        title="DNSSEC Lab (RSA, ECDSA, Ed25519 and ML-DSA-44)"
        subtitle={<>A small zone, lab.example., signed in this tab with DNSSEC algorithm 8, 13, 15 or 18, and validated from its DS
          as a validating resolver checks an answer (RFC 4035 section 5), one step at a time. Algorithm 18 is ML-DSA-44, which IANA
          registered from an Internet-Draft. <E2eStepLink route="/dnssec" /></>}
      />

      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark,
                                 color: colors.textPri, borderRadius: 8, padding: "10px 12px",
                                 fontSize: 13, marginBottom: 12, lineHeight: 1.5 }}>
        <b>Model, not a resolver.</b> The zone lab.example. (a name RFC 2606 reserves), its keys and its signatures are made in this
        tab from fresh random bytes and kept nowhere; no private key is shown. The validator is this page&apos;s own code reading those
        records: it sends no DNS query, to this zone or to any other. The sizes are computed from the records, not measured on a network.
      </div>

      <div style={{ marginBottom: 12 }}>
        <ExportToolbar name="dnssec" pngTargetSelector="#dnssec-sequence" logProvider={() => log.join("\n")}
                       jsonProvider={json} csvProvider={csvRows} />
      </div>

      <Panel title="The zone and its keys" style={{ marginBottom: 12 }}>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
          <label style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 6, alignItems: "center" }}>
            Algorithm
            <select aria-label="DNSSEC algorithm" value={algorithm}
                    onChange={(e) => {
                      const n = Number(e.target.value);
                      if (isAlgorithmNumber(n)) void redo(`made a KSK and a ZSK of algorithm ${n} and signed the zone`, { algorithm: n, newKeys: true });
                    }}>
              {ALGORITHM_NUMBERS.map((n) => <option key={n} value={n}>{n} · {ALGORITHMS[n].mnemonic}</option>)}
            </select>
          </label>
          <Button onClick={() => void redo("signed the zone again and validated it", {})}>Sign and validate again</Button>
          <Button variant="secondary" onClick={() => void redo("made new keys and signed the zone", { newKeys: true })}>Make new keys</Button>
        </div>
        <p aria-live="polite" style={{ fontSize: 12, color: working ? colors.warn : colors.textMute, marginTop: 0 }}>
          {working ? `Working: ${working}.` : `This zone: algorithm ${a.number} (${a.mnemonic}, ${a.description}; ${a.specification}), its `
            + `signatures valid from ${new Date(z.inception * 1000).toISOString().slice(0, 16)}Z for 30 days, checked at the validator's time `
            + `${new Date(run.now * 1000).toISOString().slice(0, 16)}Z. IANA's registry, in the columns RFC 9904 gave it: use for signing `
            + `${a.iana[0]}, use for validation ${a.iana[1]}, implement for signing ${a.iana[2]}, implement for validation ${a.iana[3]}.`}
        </p>
        <ScrollRegion aria-label="The zone's keys">
          <table style={table}>
            <thead><tr>{["Key", "Flags", "Key tag", "Public key octets", "DNSKEY RDATA octets"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
            <tbody>
              {keyRows.map(([k, flags, tag, pk, rd]) => (
                <tr key={k}>
                  <td style={cell}>{k}</td><td style={cell}>{flags}</td><td style={cell}>{tag}</td><td style={cell}>{pk}</td><td style={cell}>{rd}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
        <p style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
          The trust anchor the validator is given: the DS of key tag {run.anchor.keyTag}, algorithm {run.anchor.algorithm}, digest type
          {" "}{run.anchor.digestType} (SHA-256, RFC 4509), digest <code>{short(run.anchor.digest)}</code>
          {run.anchor.keyTag === z.kskTag && toHex(run.anchor.digest) === toHex(z.ds.digest) ? ", the KSK's" : ", which is not the KSK's"}.
          The zone holds an SOA, NS and TXT at its apex, an A record for ns1 and an A and an AAAA record for www (documentation addresses,
          RFC 5737 and RFC 3849), the DNSKEY RRset, {run.published.filter((r) => r.rdata.type === "NSEC").length} NSEC records and
          {" "}{run.published.filter((r) => r.rdata.type === "RRSIG").length} RRSIGs. The KSK signs the DNSKEY RRset; the ZSK signs the rest.
        </p>
      </Panel>

      <div id="dnssec-validation">
        <Panel title="The validator, step by step" style={{ marginBottom: 12 }}>
          <ScrollRegion aria-label="The validator's steps">
            <table style={table}>
              <thead><tr>{["Step", "What it checks", "Result"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
              <tbody>
                {v.steps.map((s) => (
                  <tr key={s.name}>
                    <td style={{ ...cell, whiteSpace: "nowrap" }}>{s.name}</td>
                    <td style={{ ...cell, wordBreak: "break-word" }}>{s.how}</td>
                    <td style={{ ...cell, wordBreak: "break-word" }}>{result(s.ok)}: {s.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
          {v.stopped ? (
            <div role="alert" style={{ border: `1px solid ${colors.danger}`, borderRadius: 8, padding: "8px 12px", marginTop: 8,
                                       fontSize: 13, color: colors.textPri }}>
              The chain of trust stopped at <b>{v.stopped}</b>: with no DNSKEY it trusts, the validator finds every answer bogus.
            </div>
          ) : (
            <p style={{ fontSize: 12, color: colors.textSec, marginBottom: 0 }}>
              {RESPONSE_IDS.map((id, i) => <span key={id}>{i ? "; " : ""}{QUESTION_OF[id]}: {verdict(v.verdicts[id])}</span>)}.
            </p>
          )}
        </Panel>
      </div>

      <Panel title="The validation, drawn" style={{ marginBottom: 12 }}>
        <ReplayControls steps={steps} {...replay} what="the validation" />
        <ScrollRegion aria-label="The validation, drawn">
          <div style={{ minWidth: narrow ? FIGURE_MIN_PX : undefined }}>
            <SequenceSvg id="dnssec-sequence" title="The zone signed and its answers validated from its DS, step by step"
                         lanes={DNSSEC_LANES} steps={steps} cursor={replay.state.cursor} sideTitle="Signed, and found secure"
                         sideRows={DNSSEC_ROWS} ci={DNSSEC_CI} />
          </div>
        </ScrollRegion>
        <p style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
          Solid: what this tab computed on this run, with @noble/post-quantum (ML-DSA-44), @noble/curves (P-256, Ed25519),
          @noble/hashes (SHA-256) and the browser&apos;s WebCrypto (RSA), the records and the checks being this page&apos;s own code.
          Dashed: what CI checks of the same code, not on this run. A green cell is an RRset the zone has signed, or that the validator
          found secure by the step shown.
        </p>
      </Panel>

      {/* One above the other, not side by side: the sizes table's seven columns, in half of the 548px
          <main> a 768px viewport leaves, widened its grid track and scrolled the page sideways. */}
      <Panel title="Sizes, computed from the records" style={{ marginBottom: 12 }}>
        <ScrollRegion aria-label="The sizes of each algorithm's records and answers">
          <table style={{ ...table, minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined }}>
            <thead>
              <tr>{["Algorithm", "DNSKEY", "RRSIG", "Keys answer", "www A", "NXDOMAIN", "No data"].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {SIZE_TABLE.map((s) => (
                <tr key={s.algorithm} style={{ background: s.algorithm === run.algorithm ? colors.active : undefined }}>
                  <td style={cell}>{s.algorithm} {ALGORITHMS[s.algorithm].mnemonic}{s.algorithm === run.algorithm ? " (this zone)" : ""}</td>
                  <td style={cell}>{s.dnskey}</td>
                  <td style={cell}>{s.rrsig}</td>
                  {RESPONSE_IDS.map((id) => <td key={id} style={cell}>{over(s.responses[id])}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
        <p style={{ fontSize: 12, color: colors.textMute, marginBottom: 0 }}>
          Octets. DNSKEY and RRSIG are each record&apos;s RDATA (an RRSIG signed by lab.example.); the four answers are the minimal ones an
          authoritative server gives with the DO bit (the RRset and its RRSIGs, or the SOA and the NSEC records that prove a denial, with
          theirs, and an OPT record), names compressed as RFC 1035 section 4.1.4 allows. {EDNS_PAYLOAD} is the UDP payload DNS Flag Day 2020
          proposed, the default of BIND 9, Knot and Unbound (RFC 9715 Appendices A and C; RFC 9715 recommends at most {RFC9715_MAXIMUM}).
          An answer over it does not fit one UDP response of that size: the server sets TC and the validator asks again over TCP. The
          other algorithms&apos; rows are the same records with their keys&apos; and signatures&apos; lengths (RSA: a 2048-bit modulus,
          exponent 65537). Not measured on a network.
        </p>
      </Panel>
      <Panel title="Break it" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textSec, marginTop: 0 }}>
          Each button changes one thing, and the validator must refuse at the step RFC 4035 names: the A RRset&apos;s RRSIG with a byte
          changed, expired, not yet valid, or naming a key tag no DNSKEY has (its signature good); the DS the validator trusts, its
          digest changed or kept for a key of another algorithm (refused where the DS must match a DNSKEY, with nothing checked below);
          or the NSEC that proves missing.lab.example. does not exist left out.
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {DNSSEC_TAMPERS.map((t) => (
            <Button key={t.id} variant={broken === t.id ? "primary" : "secondary"}
                    onClick={() => void redo("signed the zone and validated it", { tamper: t.id })}>{t.label}</Button>
          ))}
          <Button variant="ghost" onClick={() => void redo("put it back", { tamper: null })} disabled={!broken}>Put it back</Button>
        </div>
      </Panel>

      <CbomPanel what="the signed zone" file="dnssec-zone-cbom" bom={cbom}
                 why="A way of breaking the zone is on, so there is no zone the validator found secure to describe: put it back." />

      <Panel title="The zone file and the DS, for another tool to read" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textMute, marginTop: 0 }}>
          The zone as the validator reads it, in presentation format (RFC 1035 section 5), every name fully qualified, and the DS it trusts.
          No private key is in either. A zone checker can read them, for instance BIND&apos;s <code>dnssec-verify -x -o lab.example.</code>{" "}
          or ldns&apos;s <code>ldns-verify-zone -k</code> with the DS in a file; CI runs both, and more, on zones this code makes.
        </p>
        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "3fr 1fr"), gap: 8 }}>
          {([["The zone file", zoneText, 10], ["The DS (trust anchor)", dsText, 3]] as const).map(([label, value, rows]) => (
            <label key={label} style={{ fontSize: 12, color: colors.textSec }}>
              {label}
              <textarea aria-label={label} readOnly value={value} rows={rows} wrap="off" style={{ ...box, display: "block", marginTop: 4 }} />
            </label>
          ))}
        </div>
      </Panel>

      <p style={{ fontSize: 12, color: colors.textMute }}>
        The code behind this page reproduces the examples of RFC 5702 section 6.1 (RSASHA256: the key tag, and the signature made again
        with WebCrypto), RFC 6605 section 6.1 (ECDSAP256SHA256: the key, the DS and the signature checked), RFC 8080 section 6.1 as its
        Verified Erratum 4935 corrects it (ED25519: both signatures made again; the RFC&apos;s own were made over a Labels field of 3) and
        draft-westerbaan-dnssec-mldsa-04 section 6 (MLDSA44: the key from its seed, the key tag 59829, the DS and the deterministic
        signature, byte for byte): checklist row 4.4j.1. Its wire forms, canonical order, key tags, DS digests and response sizes: row
        4.4j.2. This page&apos;s run and its ways of breaking it: rows 4.4j.3 and 4.4j.4. In CI, dnspython 2.9.2 validates the zones this
        code makes, for all four algorithms, step by step as this page does, and builds the same answers to the octet: row 4.4j.5.
        BIND 9.21.28&apos;s dnssec-verify, ldns 1.9.2&apos;s ldns-verify-zone (not algorithm 18, which it does not have) and jdnssec-tools
        0.22.1&apos;s verifyzone check the same zones with no network, each break refused or its difference pinned: row 4.4j.6. The CBOM
        of the signed zone passes the CycloneDX 1.7.2 schema and its registry, and the official CycloneDX CLI in CI: row 4.4j.7.
      </p>
    </div>
  );
}
