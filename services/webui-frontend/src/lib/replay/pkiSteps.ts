/**
 * The steps of one `/pki` chain and where its figure puts them (docs/lab-diagrams-design.md section 6).
 *
 * The figure draws the root's key and the certificate it signs for itself, then the end entity's key and the
 * certificate the root issues it, each certificate field by field in RFC 5280's order: the TBSCertificate's fields,
 * then the signature algorithm and the signature outside it. A composite key or signature is drawn in its two parts
 * (RFC 10073 section 4), and a certificate a composite signs shows M', the message representative both parts are
 * made over (section 3.2).
 *
 * Only the page's own record decides what is drawn: the chain it made, the end entity as a way of breaking it left
 * it, and the checks the page ran, in the order its tables list them (`checkChain`, `checkBroken`). Each check
 * outlines the parts of the chain it reads. A run whose check fails stops there, as a validator stops at the first
 * check that fails, and says which other checks the page's table shows failing. The checks themselves are the
 * page's: the replay names each as its table does and changes none.
 */
import {
  ALGORITHM_BY_OID, authorityKeyId, subjectKeyId, type CertReport, type Chain, type LabAlg, type TamperId, type Tampered,
} from "../pki/build";
import type { Trad } from "../pki/composite";
import { equalBytes, readOid } from "../pki/der";
import { OID } from "../pki/oids";
import { readTraditionalAlgorithm, traditionalName } from "../pki/traditional";
import {
  basicConstraints, commonName, COMPOSITE_KEY_CHECK, keyUsage, PROFILE_CHECK, type Certificate,
} from "../pki/x509";
import type { ReplayStep } from "./replay";

export type Who = "root" | "end entity";
/** Where a certificate's parts are named: `root.serial`, `leaf.sig.ml`. */
type Side = "root" | "leaf";
const SIDE: Record<Who, Side> = { root: "root", "end entity": "leaf" };

/** What the page made and checked: its chain, its reports, and the end entity as broken, if it is. */
export interface PkiRun {
  chain: Chain;
  /** The root's checks, then the end entity's, as the page's tables list them. */
  reports: readonly CertReport[];
  broken?: { id: TamperId; t: Tampered } | null;
}

/** One step of the chain's replay. */
export interface ChainStep extends ReplayStep {
  /** The parts this step reads (a check) or makes, outlined while it is the step shown. */
  reads: string[];
  /** The parts a way of breaking the chain changed: outlined in their own colour, and marked from then on. */
  changes?: string[];
  /** A check's place in its certificate's list. */
  tick?: { who: Who; index: number; of: number };
  /** What the figure itself writes for the step: where the run is, and the step. */
  slot: { context: string; label: string };
}

const shown = (name: string) => name.replace(/^id-/, "");
const bytes = (n: number) => `${n.toLocaleString("en-US")} B`;
const day = (d: Date) => d.toISOString().slice(0, 10);
const second = (d: Date) => `${d.toISOString().slice(0, 19)}Z`;

function oidOf(algorithm: Certificate["outerAlgorithm"]): string | undefined {
  try {
    return readOid(algorithm.children[0]);
  } catch {
    return undefined;
  }
}

/** A signature algorithm as the figure names it: ML-DSA or a composite by its name, a traditional one by its RFC's. */
function algorithmName(algorithm: Certificate["outerAlgorithm"], issuerTrad?: Trad): string {
  const o = oidOf(algorithm);
  const lab = o ? ALGORITHM_BY_OID[o] : undefined;
  if (lab) return shown(lab.name);
  try {
    return traditionalName(readTraditionalAlgorithm(algorithm, issuerTrad));
  } catch {
    return o ?? "unreadable";
  }
}

/** The key pair a party makes, as the steps say it. */
function keyText(alg: LabAlg): string {
  if (alg.kind === "ml-dsa") return `${alg.name}, from a fresh random seed in this tab`;
  const trad = alg.composite.trad;
  const rsa = trad.kind === "rsa-pss" || trad.kind === "rsa-pkcs1";
  return `${shown(alg.name)}, an ${alg.set.name} part and an ${traditionalName(trad)} part, `
    + (rsa ? `the first from a fresh random seed and the second by the browser's WebCrypto` : "from fresh random seeds in this tab");
}

// --- What is drawn ---------------------------------------------------------------------------

/** A field of a certificate, or a step between fields (M'): its name and its value as the figure writes them. */
export interface RowSpec { id: string; label: string; value: string; halves?: [string, string] }
/** A key pair, or the time the checks are asked at. */
export interface KeySpec { id: string; title: string; value: string; halves?: [string, string] }
export interface CertSpec { id: string; title: string; who: Who; tbs: RowSpec[]; after: RowSpec[] }

/** Everything the figure draws of a run, before it is placed. */
export interface RunSpec {
  rootKey: KeySpec;
  leafKey: KeySpec;
  /** Another key of the root's algorithm, which one way of breaking the chain checks the end entity with. */
  otherKey?: KeySpec;
  clock: KeySpec;
  root: CertSpec;
  leaf: CertSpec;
  /** The key the end entity is checked with, as a part of the figure, and how the steps say it. */
  issuer: { id: string; halves: boolean; with: string };
}

const halvesOf = (alg: LabAlg): [string, string] | undefined =>
  alg.kind === "composite" ? [`${alg.set.name} part`, "traditional part"] : undefined;

function keySpec(id: string, title: string, alg: LabAlg): KeySpec {
  return { id, title, value: shown(alg.name), halves: halvesOf(alg) };
}

/** The rows of a certificate as it is checked: a broken end entity's, not the one the root made. */
function certSpec(side: Side, who: Who, cert: Certificate, issuerTrad?: Trad): CertSpec {
  const p = (field: string) => `${side}.${field}`;
  const octets = cert.serial > 0n ? Math.floor(cert.serial.toString(2).length / 8) + 1 : 0;
  const subjectAlg = ALGORITHM_BY_OID[cert.spkiOid];
  const outer = oidOf(cert.outerAlgorithm);
  const signer = outer ? ALGORITHM_BY_OID[outer] : undefined;
  const critical = (oid: string) => cert.extensions.find((e) => e.oid === oid)?.critical;
  const bc = basicConstraints(cert);
  const ku = keyUsage(cert);
  const ski = subjectKeyId(cert);
  const aki = authorityKeyId(cert);
  const hexStart = (b: Uint8Array) => `${Array.from(b.subarray(0, 4), (x) => x.toString(16).padStart(2, "0")).join("")}…`;
  const split = (total: number, first: number) => `${first.toLocaleString("en-US")} + ${(total - first).toLocaleString("en-US")} B`;

  const tbs: RowSpec[] = [
    { id: p("serial"), label: "serial number", value: `${octets} octets` },
    { id: p("inner"), label: "algorithm, inside", value: algorithmName(cert.innerAlgorithm, issuerTrad) },
    { id: p("issuer"), label: "issuer", value: commonName(cert.issuer) ?? "no commonName" },
    { id: p("validity"), label: "validity", value: `${day(cert.notBefore)} to ${day(cert.notAfter)}` },
    { id: p("subject"), label: "subject", value: commonName(cert.subject) ?? "no commonName" },
    subjectAlg?.kind === "composite"
      ? { id: p("spki"), label: "subject key", value: split(cert.publicKey.length, subjectAlg.set.pkBytes), halves: halvesOf(subjectAlg) }
      : { id: p("spki"), label: "subject key", value: `${subjectAlg ? shown(subjectAlg.name) : cert.spkiOid}, ${bytes(cert.publicKey.length)}` },
    { id: p("bc"), label: "basicConstraints", value: bc ? `cA ${bc.cA ? "TRUE" : "FALSE"}${critical(OID.basicConstraints) ? ", critical" : ""}` : "none" },
    { id: p("ku"), label: "keyUsage", value: ku ? (ku.join(", ") || "no bit set") : "none" },
  ];
  if (ski) tbs.push({ id: p("ski"), label: "subject key ID", value: hexStart(ski) });
  if (aki) tbs.push({ id: p("aki"), label: "authority key ID", value: hexStart(aki) });

  const after: RowSpec[] = [];
  if (signer?.kind === "composite") {
    after.push({ id: p("mprime"), label: "M'", value: `Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ ${signer.composite.ph}(TBS)` });
  }
  after.push({ id: p("outer"), label: "algorithm, outside", value: algorithmName(cert.outerAlgorithm, issuerTrad) });
  after.push(signer?.kind === "composite"
    ? { id: p("sig"), label: "signature", value: split(cert.signature.length, signer.set.sigBytes), halves: halvesOf(signer) }
    : { id: p("sig"), label: "signature", value: bytes(cert.signature.length) });
  return { id: p("cert"), who, title: who === "root" ? "Root certificate (self-signed)" : "End-entity certificate (signed by the root)", tbs, after };
}

/** The key the end entity is checked with: the root's, one part of it, or another key of the root's algorithm. */
function issuerOf(run: PkiRun): RunSpec["issuer"] {
  const root = run.chain.root;
  const key = run.broken ? run.broken.t.issuerKey : root.publicKey;
  const a = root.alg;
  if (equalBytes(key, root.publicKey)) return { id: "root.key", halves: a.kind === "composite", with: "the root's key" };
  if (a.kind === "composite") {
    if (equalBytes(key, root.publicKey.subarray(0, a.set.pkBytes))) {
      return { id: "root.key.ml", halves: false, with: `the root's ${a.set.name} key alone` };
    }
    if (equalBytes(key, root.publicKey.subarray(a.set.pkBytes))) {
      return { id: "root.key.trad", halves: false, with: `the root's ${traditionalName(a.composite.trad)} key alone` };
    }
  }
  return { id: "other.key", halves: a.kind === "composite", with: `another key of the root's algorithm, ${shown(a.name)}` };
}

/** The time the checks are asked at: when the chain was made, or what a way of breaking it says. */
const timeAsked = (run: PkiRun) => (run.broken ? run.broken.t.at : run.chain.madeAt);

export function describeRun(run: PkiRun): RunSpec {
  const { chain } = run;
  const t = run.broken?.t;
  const issuer = issuerOf(run);
  return {
    rootKey: keySpec("root.key", "Root key", chain.root.alg),
    leafKey: keySpec("leaf.key", "End-entity key", chain.leaf.alg),
    otherKey: issuer.id === "other.key" ? keySpec("other.key", "Another root key", chain.root.alg) : undefined,
    clock: { id: "clock", title: "Time asked", value: second(timeAsked(run)) },
    root: certSpec("root", "root", chain.root.cert),
    leaf: certSpec("leaf", "end entity", t ? t.leaf : chain.leaf.cert, t?.issuerTrad),
    issuer,
  };
}

/** Every part id the figure draws for a run: keys, their parts, the certificates, their rows and their parts. */
export function partIds(spec: RunSpec): string[] {
  const key = (k: KeySpec | undefined) => (k ? [k.id, ...(k.halves ? [`${k.id}.ml`, `${k.id}.trad`] : [])] : []);
  const cert = (c: CertSpec) => [c.id, c.id.replace(/cert$/, "tbs"),
    ...[...c.tbs, ...c.after].flatMap((r) => [r.id, ...(r.halves ? [`${r.id}.ml`, `${r.id}.trad`] : [])])];
  return [...key(spec.rootKey), ...key(spec.otherKey), ...key(spec.leafKey), spec.clock.id, ...cert(spec.root), ...cert(spec.leaf)];
}

export const EDGE_IDS = ["edge.self", "edge.issue", "edge.pub"] as const;

// --- Which parts each check reads ----------------------------------------------------------

/** What a check of one certificate is read against: its own rows, and the key it is checked with. */
export interface ReadContext {
  side: Side;
  /** The key the certificate is checked with, as a part id, and whether that part is a whole composite key. */
  key: string;
  keyHalves: boolean;
  /** Whether the certificate has an authorityKeyIdentifier row. */
  aki: boolean;
  /** Whether it is checked with the root's own key, whose subjectKeyIdentifier the authority key ID must then be. */
  ownKey: boolean;
}

/**
 * The parts of the chain a check reads, its most specific part first (where the figure's pointer stands), or null
 * for a check this figure does not know. Every check `/pki` runs is known (pkiSteps.test.ts holds them all).
 */
export function readsOf(name: string, ctx: ReadContext): string[] | null {
  const c = ctx.side;
  const half = (part: "ml" | "trad") => (ctx.keyHalves ? `${ctx.key}.${part}` : ctx.key);
  const extensions = [`${c}.bc`, `${c}.ku`, `${c}.ski`, ...(ctx.aki ? [`${c}.aki`] : [])];
  switch (name) {
    case "signature algorithm is the same inside and outside": return [`${c}.outer`, `${c}.inner`];
    case "signature algorithm is ML-DSA, without parameters":
    case "signature algorithm is composite ML-DSA, without parameters":
    case "signature algorithm is a traditional one this page checks": return [`${c}.outer`];
    case "signature has its parameter set's length": return [`${c}.sig`, `${c}.outer`];
    case "signature verifies over the TBSCertificate": return [`${c}.sig`, ctx.key, `${c}.tbs`];
    case "signature splits into its ML-DSA and traditional parts": return [`${c}.sig`];
    case "ML-DSA part verifies over M'": return [`${c}.sig.ml`, half("ml"), `${c}.mprime`, `${c}.tbs`];
    case "traditional part verifies over M'": return [`${c}.sig.trad`, half("trad"), `${c}.mprime`, `${c}.tbs`];
    case "valid at the time asked": return [`${c}.validity`, "clock"];
    case PROFILE_CHECK.extensions:
    case PROFILE_CHECK.marking: return extensions;
    case PROFILE_CHECK.keyCertSign: return [`${c}.ku`, `${c}.bc`];
    case PROFILE_CHECK.serial: return [`${c}.serial`];
    case "subject key is a well-formed ML-DSA key":
    case "subject key splits into its ML-DSA and traditional parts": return [`${c}.spki`];
    case COMPOSITE_KEY_CHECK.encoding:
    case COMPOSITE_KEY_CHECK.key:
    case COMPOSITE_KEY_CHECK.smallScalar: return [`${c}.spki.trad`];
    case "key usage allowed for an ML-DSA key":
    case "key usage allowed for a composite ML-DSA key": return [`${c}.ku`, `${c}.spki`];
    case "issuer is its own subject": return ["root.issuer", "root.subject"];
    case "is a CA": return ["root.bc"];
    case "may sign certificates": return ["root.ku"];
    case "issuer is the root's subject": return ["leaf.issuer", "root.subject"];
    case "authority key identifier is the issuer key's": return ctx.ownKey ? ["leaf.aki", "root.ski"] : ["leaf.aki", ctx.key];
    case "is not a CA": return ["leaf.bc"];
  }
  return null;
}

// --- The steps -----------------------------------------------------------------------------

/** What one way of breaking the chain changed, as parts of the figure. */
function changedBy(id: TamperId, spec: RunSpec): string[] {
  const signedByComposite = spec.leaf.after.some((r) => r.id === "leaf.mprime");
  switch (id) {
    case "tbs": return ["leaf.subject"];
    case "signature": case "mix": return [signedByComposite ? "leaf.sig.ml" : "leaf.sig"];
    case "traditional": return ["leaf.sig.trad"];
    case "strip-ml-dsa": case "strip-traditional": return ["leaf.outer", "leaf.sig", spec.issuer.id];
    case "other-key": return ["other.key"];
    case "expired": return ["clock"];
    case "algorithm": return ["leaf.outer"];
    case "usage": return ["leaf.ku"];
  }
}

export function pkiSteps(run: PkiRun): ChainStep[] {
  const { chain } = run;
  const spec = describeRun(run);
  const ids = partIds(spec);
  const of = (prefix: string) => ids.filter((x) => x === prefix || x.startsWith(`${prefix}.`));
  const steps: ChainStep[] = [];
  const making = (n: number) => `Making the chain, ${n} of 4`;

  steps.push({ label: "root key", actor: "root", lights: of("root.key"), reads: ["root.key"],
    slot: { context: making(1), label: `The root's key: ${shown(chain.root.alg.name)}` },
    text: `The root makes its key pair: ${keyText(chain.root.alg)}.` });
  steps.push({ label: "root certificate", actor: "root",
    lights: [...of("root").filter((x) => !x.startsWith("root.key")), "edge.self"], reads: ["root.cert"],
    slot: { context: making(2), label: "The root signs its own TBSCertificate" },
    text: "The root signs its own TBSCertificate with that key: the root certificate, self-signed, its issuer and its "
      + "subject the same name and its subject key the root's public key." });
  steps.push({ label: "end-entity key", actor: "end entity", lights: of("leaf.key"), reads: ["leaf.key"],
    slot: { context: making(3), label: `The end entity's key: ${shown(chain.leaf.alg.name)}` },
    text: `The end entity makes its key pair: ${keyText(chain.leaf.alg)}.` });
  steps.push({ label: "end-entity certificate", actor: "end entity",
    lights: [...of("leaf").filter((x) => !x.startsWith("leaf.key")), "edge.issue", "edge.pub"], reads: ["leaf.cert"],
    slot: { context: making(4), label: "The root signs the end entity's TBSCertificate" },
    text: "The root signs the end entity's TBSCertificate, which carries the end entity's public key: the end-entity "
      + "certificate." });

  const broken = run.broken;
  if (broken) {
    const changes = changedBy(broken.id, spec);
    // Another root key, or the time a day after expiry, is drawn from this step on.
    steps.push({ label: "broken", actor: "end entity", lights: [...of("other.key"), ...(broken.id === "expired" ? ["clock"] : [])],
      reads: [], changes,
      slot: { context: "Broken, one way", label: broken.t.what },
      text: `The chain is broken one way, in the end entity or in what it is checked with: ${broken.t.what}. The checks `
        + "that follow are of the chain as broken." });
  }

  const reports = (["root", "end entity"] as const).map((who) => run.reports.find((r) => r.which === who)!);
  const failing = reports.flatMap((r) => r.checks.filter((c) => !c.ok).map((c) => ({ who: r.which, name: c.name })));
  let clockShown = broken?.id === "expired";
  for (const r of reports) {
    const side = SIDE[r.which];
    const cert = side === "root" ? spec.root : spec.leaf;
    const ctx: ReadContext = side === "root"
      ? { side, key: "root.key", keyHalves: chain.root.alg.kind === "composite", aki: cert.tbs.some((x) => x.id === "root.aki"), ownKey: true }
      : { side, key: spec.issuer.id, keyHalves: spec.issuer.halves, aki: cert.tbs.some((x) => x.id === "leaf.aki"),
        ownKey: spec.issuer.id === "root.key" };
    const withText = side === "root" ? "its own key" : spec.issuer.with;
    const whose = side === "root" ? "The root's certificate" : "The end entity's certificate";
    for (let i = 0; i < r.checks.length; i++) {
      const c = r.checks[i];
      const reads = readsOf(c.name, ctx) ?? [cert.id];
      const lights = !clockShown && reads.includes("clock") ? ["clock"] : [];
      if (lights.length) clockShown = true;
      const step: ChainStep = {
        label: `${c.ok ? "✓" : "✗"} ${c.name}`, actor: r.which, lights, reads, check: { name: c.name, ok: c.ok },
        tick: { who: r.which, index: i, of: r.checks.length },
        slot: { context: `${side === "root" ? "Root" : "End entity"} · check ${i + 1} of ${r.checks.length} · with ${withText}`,
          label: `${c.ok ? "✓" : "✗"} ${c.name}` },
        text: `${whose}, checked with ${withText}: ${c.name}. It ${c.ok ? "passes" : "fails"}: ${c.detail.replace(/\.$/, "")}.`,
      };
      if (!c.ok) {
        const others = failing.filter((f) => !(f.who === r.which && f.name === c.name))
          .map((f) => (f.who === r.which ? f.name : `${f.name} (${f.who})`));
        step.failure = { message: c.name, from: r.which, by: "the checks", alert: "fails", why: c.detail };
        step.slot = { ...step.slot, label: `✗ ${c.name}: the checks stop here` };
        step.text += ` The checks stop here; the table below runs every check, and ${others.length
          ? `${others.length} more ${others.length === 1 ? "fails" : "fail"}: ${others.join("; ")}.`
          : "this is the only one that fails."}`;
        steps.push(step);
        return steps;
      }
      steps.push(step);
    }
  }
  return steps;
}

// --- Where the figure puts it --------------------------------------------------------------

/** One drawn part: a key, the time, a certificate, its TBSCertificate, a field, or a part of a key or a field. */
export interface ChainBox {
  id: string;
  kind: "key" | "cert" | "tbs" | "row" | "half";
  x: number; y: number; w: number; h: number;
  /** The lines written in it, each placed: a key's title and value, a row's name and value, a part's name. */
  texts: { x: number; y: number; text: string; anchor: "start" | "middle" | "end"; size: number; weight?: number; muted?: boolean }[];
  /** Where the replay's pointer stands when this part is read: to its left, level with its first line. */
  pointer: [number, number];
}
export interface ChainEdge { id: string; points: [number, number][]; label?: { x: number; y: number; text: string; anchor: "start" | "middle" | "end" } }
export interface ChainTicks { who: Who; x: number; y: number; size: number; pitch: number; count: number; caption: { x: number; y: number; text: string } }
export interface ChainFigure {
  narrow: boolean;
  width: number;
  height: number;
  font: { title: number; label: number; value: number };
  header: { x: number; y: number; text: string };
  boxes: ChainBox[];
  edges: ChainEdge[];
  ticks: ChainTicks[];
  /** The box that says the step shown: up to `lines` lines, each no wider than `textW`. */
  slot: { x: number; y: number; w: number; h: number; lines: number; textW: number; lineH: number };
  ci: { x: number; y: number; w: number; h: number; title: string; lines: string[]; lineH: number };
}

/** The dashed box: what CI checks of this code, and on what (docs/lab-diagrams-design.md section 2, rule 3). */
export const PKI_CI = {
  title: "Checked in CI, not on this run",
  text: "Job frontend: RFC 9881's certificates (Appendix C) and RFC 10073's (Appendix E) through these checks (4.4f.4, "
    + "4.4f.9), and Wycheproof's files (4.4f.13 to 4.4f.15). Job tls-demo: OpenSSL 3.5 verifies the ML-DSA chains this "
    + "code makes (4.4g.5). Job enterprise-pki: mldsa-native gives the same keys and signatures (4.4f.17).",
} as const;

/**
 * The two layouts. Wide: the root's column beside the end entity's, as the page's cards are. Narrow, below the
 * shell's breakpoint (lib/layout.ts): the end entity's column under the root's, 340 wide, so that on a 320 px screen
 * the figure is drawn at about three quarters of its size, no text under 8 px, with nothing to scroll sideways.
 */
const LAYOUT = {
  wide: { width: 760, margin: 18, col: 350, font: { title: 12, label: 10.5, value: 10 }, line: 15, row: 17 },
  narrow: { width: 340, margin: 12, col: 316, font: { title: 12.5, label: 11, value: 11 }, line: 16, row: 19 },
} as const;
type Layout = (typeof LAYOUT)[keyof typeof LAYOUT];

/**
 * Advance widths, in ems, of DejaVu Sans, the widest of the fonts the page's sans-serif falls back to on the systems
 * it was measured on (Noto Sans, Segoe UI and SF are narrower): what is placed by them fits in any of those, so no two
 * texts touch (the layout sweep measures text over text) and none leaves its box.
 */
const EM: Record<string, number> = {};
for (const [chars, w] of [
  ["0123456789", 0.636], [" .,", 0.318], [":;", 0.337], ["-", 0.361], ["()[]", 0.39], ["'", 0.275], ["/", 0.337],
  ["ijl", 0.278], ["f", 0.352], ["t", 0.392], ["r", 0.411], ["s", 0.521], ["z", 0.525], ["c", 0.55], ["k", 0.579],
  ["vxy", 0.592], ["abdeghnopqu", 0.635], ["w", 0.818], ["m", 0.974], ["IJ", 0.295], ["L", 0.557], ["F", 0.575],
  ["PTY", 0.611], ["E", 0.632], ["S", 0.635], ["K", 0.656], ["AVXZ", 0.685], ["BR", 0.695], ["C", 0.698], ["HN", 0.752],
  ["DU", 0.77], ["GOQ", 0.787], ["M", 0.863], ["W", 0.989], ["‖", 0.5], ["…", 1], ["✓✗", 0.84], ["·", 0.318],
  ["+#", 0.838], ["_", 0.5],
] as const) for (const ch of chars) EM[ch] = w;

/** The width a text of `size` takes, a little more than DejaVu Sans gives it, bold a tenth wider. */
export function textWidth(s: string, size: number, bold = false): number {
  let em = 0;
  for (const ch of s) em += EM[ch] ?? 0.75;
  return em * size * (bold ? 1.1 : 1) * 1.03;
}

/** Words to lines no wider than `width`; a word wider than a line is cut. */
export function wrap(text: string, width: number, size: number, bold = false): string[] {
  const fits = (t: string) => textWidth(t, size, bold) <= width;
  const lines: string[] = [];
  let line = "";
  for (const word of text.split(/\s+/).filter(Boolean)) {
    let w = word;
    while (!fits(w)) {
      let n = w.length - 1;
      while (n > 1 && !fits(w.slice(0, n))) n -= 1;
      if (line) { lines.push(line); line = ""; }
      lines.push(w.slice(0, n));
      w = w.slice(n);
    }
    if (!line) line = w;
    else if (fits(`${line} ${w}`)) line += ` ${w}`;
    else { lines.push(line); line = w; }
  }
  if (line) lines.push(line);
  return lines;
}

/** At most `n` lines of `wrap`, the last ending in "…" if the text went on. */
export function clip(text: string, width: number, size: number, n: number, bold = false): string[] {
  const lines = wrap(text, width, size, bold);
  if (lines.length <= n) return lines;
  const kept = lines.slice(0, n);
  let last = `${kept[n - 1]}…`;
  while (last.length > 1 && textWidth(last, size, bold) > width) last = `${last.slice(0, -2)}…`;
  kept[n - 1] = last;
  return kept;
}

/** An algorithm's name, broken after its hyphens into lines no wider than `width`. */
function nameLines(name: string, width: number, size: number): string[] {
  if (textWidth(name, size) <= width) return [name];
  const lines: string[] = [];
  let line = "";
  for (const piece of name.split(/(?<=-)/)) {
    if (line && textWidth(line + piece, size) > width) { lines.push(line); line = ""; }
    line += piece;
  }
  if (line) lines.push(line);
  return lines.flatMap((l) => wrap(l, width, size));
}

function keyBox(k: KeySpec, x: number, y: number, w: number, g: Layout): { boxes: ChainBox[]; h: number } {
  const value = nameLines(k.value, w - 16, g.font.value);
  const halvesY = y + 22 + value.length * g.line;
  const h = (halvesY - y) + (k.halves ? g.row + 4 : 0);
  const boxes: ChainBox[] = [{
    id: k.id, kind: "key", x, y, w, h, pointer: [x - 10, y + 13],
    texts: [{ x: x + w / 2, y: y + 16, text: k.title, anchor: "middle", size: g.font.title, weight: 700 },
      ...value.map((v, i) => ({ x: x + w / 2, y: y + 16 + (i + 1) * g.line, text: v, anchor: "middle" as const, size: g.font.value, muted: true }))],
  }];
  if (k.halves) boxes.push(...halves(k.id, k.halves, x + 6, halvesY, w - 12, g.row, g, [x - 10, halvesY + g.row / 2]));
  return { boxes, h };
}

function halves(id: string, names: [string, string], x: number, y: number, w: number, h: number, g: Layout, pointer: [number, number]): ChainBox[] {
  const each = (w - 4) / 2;
  return names.map((name, i): ChainBox => {
    const hx = x + i * (each + 4);
    const text = clip(name, each - 8, g.font.value, 1)[0];
    return { id: `${id}.${i === 0 ? "ml" : "trad"}`, kind: "half", x: hx, y, w: each, h: h - 2, pointer,
      texts: [{ x: hx + each / 2, y: y + h / 2 + 2.5, text, anchor: "middle", size: g.font.value }] };
  });
}

/** A field: its name and value on one line where both fit, else the value under the name; its parts under that. */
function rowBox(r: RowSpec, x: number, y: number, w: number, g: Layout): { boxes: ChainBox[]; h: number } {
  const labelW = textWidth(r.label, g.font.label);
  const oneLine = labelW + 12 + textWidth(r.value, g.font.value) <= w - 12;
  const valueLines = oneLine ? [] : clip(r.value, w - 18, g.font.value, 2);
  const textH = g.row + valueLines.length * (g.line - 2);
  const h = textH + (r.halves ? g.row + 2 : 0);
  const base = y + g.row / 2 + 4;
  const boxes: ChainBox[] = [{
    id: r.id, kind: "row", x, y, w, h, pointer: [x - 10, y + g.row / 2],
    texts: [{ x: x + 6, y: base, text: r.label, anchor: "start", size: g.font.label },
      ...(oneLine ? [{ x: x + w - 6, y: base, text: r.value, anchor: "end" as const, size: g.font.value, muted: true }]
        : valueLines.map((v, i) => ({ x: x + 12, y: base + (i + 1) * (g.line - 2), text: v, anchor: "start" as const, size: g.font.value, muted: true })))],
  }];
  if (r.halves) boxes.push(...halves(r.id, r.halves, x + 6, y + textH, w - 12, g.row, g, [x - 10, y + textH + g.row / 2]));
  return { boxes, h };
}

/** A certificate: its title, its TBSCertificate's fields in a frame, then the fields outside it. */
function certBox(c: CertSpec, x: number, y: number, w: number, g: Layout): { boxes: ChainBox[]; h: number } {
  const rowX = x + 22;
  const rowW = w - 22 - 12;
  const out: ChainBox[] = [];
  const title = clip(c.title, w - 28, g.font.title, 2, true);
  const tbsTop = y + 11 + title.length * g.line;
  let at = tbsTop + 18;
  for (const r of c.tbs) {
    const b = rowBox(r, rowX, at, rowW, g);
    out.push(...b.boxes);
    at += b.h + 2;
  }
  const tbsH = at + 4 - tbsTop;
  at = tbsTop + tbsH + 6;
  for (const r of c.after) {
    const b = rowBox(r, rowX, at, rowW, g);
    out.push(...b.boxes);
    at += b.h + 2;
  }
  const h = at + 6 - y;
  const side = c.id.replace(/\.cert$/, "");
  return {
    h,
    boxes: [
      { id: c.id, kind: "cert", x, y, w, h, pointer: [x + 12, y + 13],
        texts: title.map((t, i) => ({ x: x + 20, y: y + 17 + i * g.line, text: t, anchor: "start" as const, size: g.font.title, weight: 700 })) },
      { id: `${side}.tbs`, kind: "tbs", x: x + 8, y: tbsTop, w: w - 16, h: tbsH, pointer: [x + 12, tbsTop + 9],
        texts: [{ x: rowX, y: tbsTop + 12, text: "TBSCertificate", anchor: "start", size: g.font.value, muted: true }] },
      ...out,
    ],
  };
}

/** The lines the figure writes for the step shown, or for none yet: where the run is, muted, then the step. */
export function slotLines(f: ChainFigure, step: ChainStep | undefined): { text: string; muted: boolean }[] {
  const s = f.slot;
  if (!step) return [{ text: "Before the first step", muted: true }, { text: "Press Play or Step", muted: false }];
  const context = clip(step.slot.context, s.textW, f.font.value, f.narrow ? 2 : 1).map((text) => ({ text, muted: true }));
  return [...context, ...clip(step.slot.label, s.textW, f.font.title, s.lines - context.length, true).map((text) => ({ text, muted: false }))];
}

/** Places a run's parts in the wide or the narrow layout. */
export function pkiFigure(run: PkiRun, narrow: boolean): ChainFigure {
  const spec = describeRun(run);
  const g = narrow ? LAYOUT.narrow : LAYOUT.wide;
  const m = g.margin;
  const boxes: ChainBox[] = [];
  const edges: ChainEdge[] = [];
  const ticks: ChainTicks[] = [];
  const counts = { root: 0, "end entity": 0 } as Record<Who, number>;
  for (const r of run.reports) counts[r.which] = r.checks.length;
  const header = { x: m, y: 20, text: narrow ? "Made, then checked one check at a time" : "Made in this tab, then checked one check at a time, in the page's order" };
  const tickSize = 9;
  const pitch = 12;
  const tickRow = (who: Who, x: number, y: number) => {
    ticks.push({ who, x, y, size: tickSize, pitch, count: counts[who],
      caption: { x: x + counts[who] * pitch + 6, y: y + tickSize - 0.5, text: `${counts[who]} checks` } });
    return y + tickSize + 10;
  };

  let bottom: number;
  if (!narrow) {
    // The two key rows side by side, each key with the box beside it (another root key, the time asked).
    const leftX = m;
    const rightX = m + g.col + (g.width - 2 * m - 2 * g.col);
    const keyW = 196;
    const sideX = (x: number) => x + keyW + 14;
    const sideW = g.col - keyW - 14;
    const top = 34;
    const placed = [keyBox(spec.rootKey, leftX, top, keyW, g), keyBox(spec.leafKey, rightX, top, keyW, g)];
    const sides = [spec.otherKey ? keyBox(spec.otherKey, sideX(leftX), top, sideW, g) : null, keyBox(spec.clock, sideX(rightX), top, sideW, g)];
    const keyH = Math.max(...placed.map((p) => p.h), ...sides.map((s) => s?.h ?? 0));
    for (const p of [...placed, ...sides]) if (p) boxes.push(...p.boxes.map((b) => (b.kind === "key" ? { ...b, h: keyH } : b)));
    const certY = top + keyH + 30;
    const rootCert = certBox(spec.root, leftX, certY, g.col, g);
    const leafCert = certBox(spec.leaf, rightX, certY, g.col, g);
    boxes.push(...rootCert.boxes, ...leafCert.boxes);
    const rootKeyX = leftX + keyW * 0.35;
    const issueX = leftX + keyW * 0.75;
    const gapX = leftX + g.col + (rightX - leftX - g.col) / 2;
    const turnY = top + keyH + 14;
    edges.push({ id: "edge.self", points: [[rootKeyX, top + keyH], [rootKeyX, certY]] });
    edges.push({ id: "edge.issue", points: [[issueX, top + keyH], [issueX, turnY], [gapX, turnY], [gapX, certY + 13], [rightX, certY + 13]],
      label: { x: (issueX + gapX) / 2, y: turnY - 4, text: "signs", anchor: "middle" } });
    const pubX = rightX + keyW * 0.5;
    edges.push({ id: "edge.pub", points: [[pubX, top + keyH], [pubX, certY]], label: { x: pubX + 6, y: top + keyH + 18, text: "public key", anchor: "start" } });
    const ticksY = certY + Math.max(rootCert.h, leafCert.h) + 8;
    tickRow("root", leftX, ticksY);
    bottom = tickRow("end entity", rightX, ticksY);
  } else {
    // One column: the root's key, its certificate and its checks; the time asked and, if there is one, another root
    // key; then the end entity's key, its certificate and its checks. Each key sits right above the certificate it
    // goes into, so that no arrow crosses a box.
    const x = m;
    const w = g.col;
    let y = 34;
    const rootKey = keyBox(spec.rootKey, x, y, w, g);
    boxes.push(...rootKey.boxes);
    const rootKeyY = y;
    y += rootKey.h + 24;
    const rootCert = certBox(spec.root, x, y, w, g);
    boxes.push(...rootCert.boxes);
    const selfX = x + w * 0.5;
    edges.push({ id: "edge.self", points: [[selfX, rootKeyY + rootKey.h], [selfX, y]] });
    y = tickRow("root", x, y + rootCert.h + 8) + 14;
    for (const k of [spec.clock, spec.otherKey]) {
      if (!k) continue;
      const b = keyBox(k, x, y, w, g);
      boxes.push(...b.boxes);
      y += b.h + 8;
    }
    y += 6;
    const leafKey = keyBox(spec.leafKey, x, y, w, g);
    boxes.push(...leafKey.boxes);
    const leafKeyY = y;
    y += leafKey.h + 24;
    const leafCert = certBox(spec.leaf, x, y, w, g);
    boxes.push(...leafCert.boxes);
    // The root's key to the end entity's certificate, down the left margin, past the root's certificate.
    edges.push({ id: "edge.issue", points: [[x, rootKeyY + rootKey.h / 2], [x - 7, rootKeyY + rootKey.h / 2], [x - 7, y + 13], [x, y + 13]] });
    const pubX = x + w * 0.75;
    edges.push({ id: "edge.pub", points: [[pubX, leafKeyY + leafKey.h], [pubX, y]],
      label: { x: pubX - 6, y: y - 8, text: "public key", anchor: "end" } });
    bottom = tickRow("end entity", x, y + leafCert.h + 8);
  }

  const full = g.width - 2 * m;
  const lineH = g.line;
  const slotLines = narrow ? 4 : 2;
  const slot = { x: m, y: bottom + 4, w: full, h: 12 + slotLines * lineH, lines: slotLines, lineH, textW: full - 20 };
  const ciLines = wrap(PKI_CI.text, full - 20, g.font.value);
  const ciY = slot.y + slot.h + 12;
  const ci = { x: m, y: ciY, w: full, h: 26 + ciLines.length * lineH, title: PKI_CI.title, lines: ciLines, lineH };
  return { narrow, width: g.width, height: Math.ceil(ci.y + ci.h + 10), font: g.font, header, boxes, edges, ticks, slot, ci };
}
