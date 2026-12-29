/**
 * The CBOMs /pki, /tls, /ca, /pgp and /dnssec save, held to the CycloneDX 1.7 specification itself, from
 * the pinned submodule submodules/cyclonedx-specification (tag 1.7.2):
 *
 * - its JSON schema, bom-1.7.schema.json with the three schemas it refers to,
 *   validated as the specification's own functional tests validate their examples
 *   (tools/src/test/js/json-schema-functional-tests.js), and that validator first
 *   shown to accept each of the specification's valid 1.7 examples and to refuse each
 *   of its invalid ones, so a pass here is not a validator that passes everything;
 * - its Cryptography Registry, cryptography-defs.json: each algorithm's name matches
 *   a pattern of its family whose primitive is the algorithm's;
 * - and what a schema cannot check: every reference resolves and every component is
 *   in the dependency graph once, no property 1.7 deprecates is used, no secret is in
 *   it, the libraries named are the installed ones, the fingerprints are what the
 *   module says they are, and the categories are FIPS 203's and FIPS 204's.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import Ajv from "ajv";
import addFormats from "ajv-formats";
import { fullFormats } from "ajv-formats/dist/formats";
import { shake256 } from "@noble/hashes/sha3.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ALGORITHMS, makeChain, makeMlDsaChain, SET_NAMES, type Chain } from "../pki/build";
import { decode, hex } from "../pki/der";
import { makeClientPki, type ClientCertificateId } from "../tls/clientAuth";
import { runHandshake } from "../tls/handshake";
import { inventoryRows, pkiCbom, stamped, tlsCbom, uuidUrn, type Cbom, type CdxComponent } from "./cbom";
import { caCbom } from "./cbom";
import { AcmeServerModel, runAcme, type AcmeClientOptions, type AcmeRun } from "../pki/acme";
import { runOcsp } from "../pki/ocspScenario";
import { runCmp, type CmpRun } from "../pki/cmp";
import { labCmpSecret, MAC_HASH_NAMES, runCmpMac } from "../pki/cmpMac";
import { MAC_OID } from "../pki/oids";
import { COMPOSITE_DEFAULT, makeHierarchy, makeMlDsaHierarchy, type Hierarchy } from "../pki/hierarchy";
import { ES256, type AccountAlg } from "../pki/jose";
import { mlDsaParty } from "../pki/build";
import { ML_KEM_BY_NAME, type MlKemSetName } from "../pki/mlkemKeys";
import { MTC_DRAFT } from "../pki/drafts";
import { newWorld, siteKeyOf, view } from "../pki/mtcScenario";
import { Pkcs11Token } from "../pki/pkcs11Model";
import { ModelDriver, tokenCa } from "../pki/pkcs11Script";
import { PGP_TAMPERS, runPgp } from "../pgp/lab";
import { makeCompositeKey } from "../pgp/write";
import { pgpCbom } from "./cbom";
import { dnssecCbom } from "./cbom";
import { ALGORITHM_NUMBERS, ALGORITHMS as DNSSEC_ALGORITHMS, type AlgorithmNumber } from "../dnssec/algorithms";
import { DNSSEC_TAMPERS, runDnssec, type DnssecRun } from "../dnssec/lab";
import { dsDigest, rdataWire } from "../dnssec/wire";
import { makeKeys as makeZoneKeys, NSEC3_DEFAULT, type Denial } from "../dnssec/zone";

const HERE = new URL(".", import.meta.url).pathname;
const FRONTEND = join(HERE, "../../..");
const SPEC = join(FRONTEND, "../../submodules/cyclonedx-specification");
const SCHEMAS = join(SPEC, "schema");
if (!existsSync(join(SCHEMAS, "bom-1.7.schema.json"))) {
  throw new Error(`${SPEC} is not checked out: git submodule update --init submodules/cyclonedx-specification`);
}
const schema = (f: string) => JSON.parse(readFileSync(join(SCHEMAS, f), "utf8"));
const BOM_SCHEMA = schema("bom-1.7.schema.json");
const DEFS = JSON.parse(readFileSync(join(SCHEMAS, "cryptography-defs.json"), "utf8"));

// The specification's own configuration: not strict (its lint test is), formats checked, no remote schema.
const ajv = new Ajv({
  strict: false, validateFormats: true, addUsedSchema: false, allErrors: true,
  schemas: {
    "http://cyclonedx.org/schema/spdx.schema.json": schema("spdx.schema.json"),
    "http://cyclonedx.org/schema/jsf-0.82.schema.json": schema("jsf-0.82.schema.json"),
    "http://cyclonedx.org/schema/cryptography-defs.schema.json": schema("cryptography-defs.schema.json"),
  },
});
addFormats(ajv);
// Where the specification's tests use ajv-formats-draft2019 for idn-email, this uses ajv-formats' email, which
// is stricter (ASCII only; these BOMs carry no address); iri-reference is accepted as the specification's
// tests accept it, there being "no working implementation" of it (ajv-formats-draft2019 issue 22).
ajv.addFormat("idn-email", fullFormats.email);
ajv.addFormat("iri-reference", true);
const validate = ajv.compile(BOM_SCHEMA);
const schemaErrors = (bom: unknown) => (validate(bom) ? [] : (validate.errors ?? []).map((e) => `${e.instancePath} ${e.message}`));

function seeded(label: string, seen?: Uint8Array[]) {
  let n = 0;
  return (len: number) => {
    const out = shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
    seen?.push(out);
    return out;
  };
}
const AT = new Date(Date.UTC(2026, 10, 29, 12));

/**
 * With CBOM_EXPORT_DIR set, each CBOM checked here is also written there, for the
 * official CycloneDX CLI to validate in CI as a second, independent implementation
 * of the schema (the `frontend` job's CBOM step).
 */
function exportBom(label: string, bom: Cbom) {
  const out = process.env.CBOM_EXPORT_DIR;
  if (!out) return;
  if (!existsSync(out)) mkdirSync(out, { recursive: true });
  writeFileSync(join(out, `${label.replace(/[^A-Za-z0-9.-]+/g, "_")}.cdx.json`), `${JSON.stringify(bom, null, 2)}\n`);
}

// -- Everything a schema cannot check, as a list of what is wrong ---------------------------------

function deprecatedPaths(): Map<string, Set<string>> {
  // Each definition's deprecated property names: "#/definitions/cryptoProperties/.../certificateProperties" -> {...}
  const out = new Map<string, Set<string>>();
  const walk = (node: unknown, path: string) => {
    if (!node || typeof node !== "object") return;
    const o = node as Record<string, unknown>;
    for (const [k, v] of Object.entries((o.properties ?? {}) as Record<string, { deprecated?: boolean }>)) {
      if (v?.deprecated) out.set(path, new Set([...(out.get(path) ?? []), k]));
    }
    for (const [k, v] of Object.entries(o)) walk(v, `${path}/${k}`);
  };
  walk(BOM_SCHEMA, "#");
  return out;
}
const DEPRECATED = deprecatedPaths();
const DEPRECATED_IN = (what: string) => [...DEPRECATED].filter(([p]) => p.endsWith(what)).flatMap(([, names]) => [...names]);

function problems(bom: Cbom): string[] {
  const bad: string[] = [];
  const all = [bom.metadata.component, ...bom.components];
  const refs = all.map((c) => c["bom-ref"]);
  if (new Set(refs).size !== refs.length) bad.push("a bom-ref is used twice");
  const known = new Set(refs);
  const used: [string, string][] = [];
  for (const c of bom.components) {
    const cp = c.cryptoProperties;
    // A certificate's names are RFC 4514 strings: a value that is not text (a trust anchor ID's RELATIVE-OID) is "#"
    // and hex, never its octets decoded as UTF-8, which left U+FFFD and control characters in the MTC CA's name.
    for (const [field, v] of [["subjectName", cp?.certificateProperties?.subjectName], ["issuerName", cp?.certificateProperties?.issuerName]]) {
      if (v !== undefined && /[�\u0000-\u001F\u007F]/.test(v)) bad.push(`${c["bom-ref"]}'s ${field} is not an RFC 4514 string: ${JSON.stringify(v)}`);
    }
    for (const r of cp?.certificateProperties?.relatedCryptographicAssets ?? []) used.push([c.name, r.ref]);
    for (const r of cp?.relatedCryptoMaterialProperties?.relatedCryptographicAssets ?? []) used.push([c.name, r.ref]);
    for (const r of cp?.protocolProperties?.relatedCryptographicAssets ?? []) used.push([c.name, r.ref]);
    for (const s of cp?.protocolProperties?.cipherSuites ?? []) for (const a of s.algorithms) used.push([c.name, a]);
  }
  for (const d of bom.dependencies) for (const r of [d.ref, ...(d.dependsOn ?? []), ...(d.provides ?? [])]) used.push(["dependencies", r]);
  for (const k of bom.compositions) for (const r of k.dependencies) used.push(["compositions", r]);
  for (const [from, r] of used) if (!known.has(r)) bad.push(`${from} refers to ${r}, which is not in the BOM`);
  const inGraph = bom.dependencies.map((d) => d.ref);
  for (const r of refs) if (inGraph.filter((x) => x === r).length !== 1) bad.push(`${r} is in the dependency graph ${inGraph.filter((x) => x === r).length} times`);
  // Deprecated properties, where this BOM could have used them.
  for (const c of bom.components) {
    const cp = c.cryptoProperties ?? {};
    for (const [key, list] of [["algorithmProperties", "algorithmProperties"], ["certificateProperties", "certificateProperties"],
      ["relatedCryptoMaterialProperties", "relatedCryptoMaterialProperties"], ["protocolProperties", "protocolProperties"]] as const) {
      const props = (cp as Record<string, object | undefined>)[key];
      for (const name of DEPRECATED_IN(list)) if (props && name in props) bad.push(`${c.name} uses ${key}.${name}, which 1.7 deprecates`);
    }
    for (const name of DEPRECATED_IN("definitions/component")) if (name in c) bad.push(`${c.name} uses ${name}, which 1.7 deprecates`);
  }
  for (const name of DEPRECATED_IN("definitions/metadata")) if (name in bom.metadata) bad.push(`metadata uses ${name}`);
  // Identity evidence (CycloneDX 1.7 evidence.identity): an algorithm the lab performed in this tab, and only it, says
  // it was found by instrumentation, the writer named in metadata.tools being the tool; everything else has none.
  const tools = new Set(bom.metadata.tools.components.map((t) => t["bom-ref"]));
  for (const c of bom.components) {
    const performed = c.cryptoProperties?.algorithmProperties?.executionEnvironment !== undefined;
    const ids = c.evidence?.identity ?? [];
    if (!performed && c.evidence) bad.push(`${c.name} has evidence, but the lab did not perform it here`);
    if (performed && ids.length !== 1) bad.push(`${c.name} was performed here, with ${ids.length} identity evidence entries`);
    for (const id of ids) {
      if (id.field !== "name" || id.concludedValue !== c.name) bad.push(`${c.name}'s identity evidence concludes ${id.field}=${id.concludedValue}`);
      if (id.methods.length !== 1 || id.methods[0].technique !== "instrumentation") bad.push(`${c.name}'s identity evidence is not by instrumentation`);
      for (const t of id.tools) if (!tools.has(t)) bad.push(`${c.name}'s identity evidence names the tool ${t}, which metadata.tools does not list`);
    }
  }
  // No secret, and no value of any material.
  for (const c of bom.components) {
    const m = c.cryptoProperties?.relatedCryptoMaterialProperties;
    if (m && m.type !== "public-key") bad.push(`${c.name} is related material of type ${m.type}`);
    if (m && "value" in m) bad.push(`${c.name} carries a value`);
  }
  return bad;
}

/** The secrets of a run, and every random output long enough to be a key, must not be in the BOM, as hex or base64. */
function secretsIn(bom: Cbom, secrets: Uint8Array[]): string[] {
  const text = JSON.stringify(bom).toLowerCase();
  const b64 = JSON.stringify(bom);
  return secrets.filter((s) => s.length >= 32).flatMap((s) => {
    const h = hex(s);
    const b = Buffer.from(s).toString("base64");
    return text.includes(h) || b64.includes(b) ? [`${h.slice(0, 16)}… (${s.length} bytes) is in it`] : [];
  });
}

// -- The registry's patterns as regular expressions -------------------------------------------------

const CURVE_NAMES: string[] = DEFS.ellipticCurves.flatMap((f: { curves: { name: string; aliases?: { name: string }[] }[] }) =>
  f.curves.flatMap((c) => [c.name, ...(c.aliases ?? []).map((a) => a.name)]));
type Variant = { pattern: string; primitive: string };
const HASH_PATTERNS: string[] = DEFS.algorithms.flatMap((a: { variant: Variant[] }) =>
  a.variant.filter((v) => v.primitive === "hash" || v.primitive === "xof").map((v) => v.pattern));
const MAC_PATTERNS: string[] = DEFS.algorithms.filter((a: { family: string }) => a.family === "HMAC")
  .flatMap((a: { variant: Variant[] }) => a.variant.filter((v) => v.primitive === "mac").map((v) => v.pattern));
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** Past this depth a hash is not opened again: a hash's own pattern, or one inside a MAC that is itself inside a pattern. */
const HASH_DEPTH = 2;

/**
 * "[...]" optional, "(a|b)" a choice, "{x}" a placeholder: curves and hashes from the registry, lengths, iteration
 * counts and derived-key lengths as digits, and a MAC as one of the registry's HMAC patterns, whose hash is opened once.
 */
function patternRe(pattern: string, depth = 0): string {
  let out = "";
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "[") out += "(?:";
    else if (ch === "]") out += ")?";
    else if (ch === "(") out += "(?:";
    else if (ch === ")" || ch === "|") out += ch;
    else if (ch === "{") {
      const end = pattern.indexOf("}", i);
      const name = pattern.slice(i + 1, end);
      i = end;
      if (name === "ellipticCurve") out += `(?:${CURVE_NAMES.map(escapeRe).join("|")})`;
      else if (name === "hashAlgorithm") out += depth >= HASH_DEPTH ? "(?!)" : `(?:${HASH_PATTERNS.map((p) => patternRe(p, HASH_DEPTH)).join("|")})`;
      else if (name === "macAlgorithm") out += depth ? "(?!)" : `(?:${MAC_PATTERNS.map((p) => patternRe(p, 1)).join("|")})`;
      else if (/Length$|^ivlen$|^iterations$|^dkLen$/.test(name)) out += "\\d+";
      else if (name === "maskGenAlgorithm") out += "MGF1";
      else out += "(?!)"; // a placeholder this does not know matches nothing, so a name that needs it fails
    } else out += escapeRe(ch);
  }
  return out;
}

function namingProblems(bom: Cbom): string[] {
  const bad: string[] = [];
  for (const c of bom.components.filter((x) => x.cryptoProperties?.assetType === "algorithm")) {
    const a = c.cryptoProperties!.algorithmProperties!;
    if (!a.algorithmFamily) {
      if (a.primitive !== "combiner") bad.push(`${c.name} has no family and is not a combiner`);
      continue;
    }
    if (a.primitive === "combiner") bad.push(`${c.name} is a combiner with a family`);
    const family = DEFS.algorithms.find((f: { family: string }) => f.family === a.algorithmFamily);
    if (!family) {
      bad.push(`${c.name}: no family ${a.algorithmFamily} in the registry`);
      continue;
    }
    const ok = (family.variant as Variant[]).some((v) => v.primitive === a.primitive && new RegExp(`^(?:${patternRe(v.pattern)})$`).test(c.name));
    if (!ok) bad.push(`${c.name} matches no ${a.primitive} pattern of ${a.algorithmFamily}: ${family.variant.map((v: Variant) => v.pattern).join(", ")}`);
  }
  return bad;
}

// -- The validator itself ---------------------------------------------------------------------------

describe("the validator, on the specification's own 1.7 examples", () => {
  const dir = join(SPEC, "tools/src/test/resources/1.7");
  const files = readdirSync(dir).filter((f) => f.endsWith(".json"));
  const valid = files.filter((f) => f.startsWith("valid-"));
  const invalid = files.filter((f) => f.startsWith("invalid-"));
  const read = (f: string) => JSON.parse(readFileSync(join(dir, f), "utf8"));

  it("has examples of both kinds to read", () => {
    expect(valid.length).toBeGreaterThan(50);
    expect(invalid.length).toBeGreaterThan(20);
  });

  it.each(valid)("accepts %s", (f) => expect(schemaErrors(read(f))).toEqual([]));
  it.each(invalid)("refuses %s", (f) => expect(schemaErrors(read(f)).length).toBeGreaterThan(0));
});

describe("the registry patterns, read as regular expressions", () => {
  const re = (p: string) => new RegExp(`^(?:${patternRe(p)})$`);
  it("take the registry page's own example names, and refuse others", () => {
    expect(re("RSA-PKCS1-1.5[-{hashAlgorithm}][-{keyLength}]").test("RSA-PKCS1-1.5-SHA-256-2048")).toBe(true);
    expect(re("RSA-PKCS1-1.5[-{hashAlgorithm}][-{keyLength}]").test("RSA-PKCS1-1.5")).toBe(true);
    expect(re("Ed(25519|448)[(ph|ctx)]").test("Ed448ctx")).toBe(true);
    expect(re("RSA-PKCS1-1.5[-{hashAlgorithm}][-{keyLength}]").test("RSA-PKCS1-1.5-SHA256-2048")).toBe(false);
    expect(re("ECDSA[-{ellipticCurve}][-{hashAlgorithm}]").test("ECDSA-P-256-SHA-256")).toBe(true);
    expect(re("ECDSA[-{ellipticCurve}][-{hashAlgorithm}]").test("ECDSA-P-257-SHA-256")).toBe(false);
    expect(re("ML-DSA-(44|65|87)").test("ML-DSA-66")).toBe(false);
  });

  it("take a MAC, an iteration count and a derived-key length where PBKDF2's and PBMAC1's patterns have them, and refuse others", () => {
    const pbkdf2 = DEFS.algorithms.find((a: { family: string }) => a.family === "PBKDF2").variant[0].pattern;
    const pbmac1 = DEFS.algorithms.find((a: { family: string }) => a.family === "PBMAC1").variant[0].pattern;
    expect([pbkdf2, pbmac1]).toEqual(["PBKDF2[-{hashAlgorithm}][-{iterations}][-{dkLen}]", "PBMAC1[-{macAlgorithm}][-{hashAlgorithm}][-{iterations}][-{dkLen}]"]);
    expect(MAC_PATTERNS).toEqual(["HMAC[-{hashAlgorithm}][-{tagLength}]"]);
    for (const n of ["PBKDF2", "PBKDF2-SHA-256-10000-32", "PBKDF2-SHA-512-100000-64"]) expect(re(pbkdf2).test(n), n).toBe(true);
    for (const n of ["PBKDF2-SHA256-10000-32", "PBKDF2-HMAC-SHA-256-10000-32", "PBKDF2-SHA-256-many-32"]) expect(re(pbkdf2).test(n), n).toBe(false);
    for (const n of ["PBMAC1", "PBMAC1-HMAC-SHA-256-SHA-256-10000-32", "PBMAC1-HMAC-SHA-512-SHA-512-1000-64"]) expect(re(pbmac1).test(n), n).toBe(true);
    for (const n of ["PBMAC1-CBC-MAC-SHA-256-10000-32", "PBMAC1-HMAC-SHA256-SHA-256-10000-32", "PBMAC2-HMAC-SHA-256"]) expect(re(pbmac1).test(n), n).toBe(false);
    // The widening took nothing else in: a hash's own pattern still opens no hash inside it.
    expect(re("RSA-PKCS1-1.5[-{hashAlgorithm}][-{keyLength}]").test("RSA-PKCS1-1.5-HMAC-SHA-256-2048")).toBe(false);
  });
});

// -- The BOMs ---------------------------------------------------------------------------------------

describe("the CBOM of a chain /pki made", () => {
  const chains: { label: string; chain: Chain; seen: Uint8Array[] }[] = [];

  beforeAll(async () => {
    for (const r of SET_NAMES) {
      for (const l of SET_NAMES) {
        const seen: Uint8Array[] = [];
        chains.push({ label: `${r} over ${l}`, chain: makeMlDsaChain(r, l, AT, seeded(`${r}/${l}`, seen)), seen });
      }
    }
    // Each composite once as the root (it signs) and, to cover a key made and never used, three as the end entity.
    const composites = ALGORITHMS.filter((a) => a.kind === "composite").map((a) => a.name);
    const pairs: [string, string][] = [...composites.map((c): [string, string] => [c, "ML-DSA-44"]),
      ["ML-DSA-65", "id-MLDSA44-RSA2048-PSS-SHA256"], ["ML-DSA-65", "id-MLDSA87-Ed448-SHAKE256"], ["ML-DSA-87", "id-MLDSA65-ECDSA-P384-SHA512"]];
    for (const [r, l] of pairs) {
      const seen: Uint8Array[] = [];
      chains.push({ label: `${r} over ${l}`, chain: await makeChain(r, l, AT, seeded(`${r}/${l}`, seen)), seen });
    }
  }, 180_000);

  it("covers every algorithm /pki offers", () => {
    const covered = new Set(chains.flatMap((c) => [c.chain.root.alg.name, c.chain.leaf.alg.name]));
    expect([...covered].sort()).toEqual(ALGORITHMS.map((a) => a.name).sort());
  });

  it("passes the CycloneDX 1.7.2 schema, for every chain", () => {
    for (const c of chains) {
      const bom = pkiCbom(c.chain, AT, seeded("serial"));
      expect(schemaErrors(bom), c.label).toEqual([]);
      exportBom(`pki ${c.label}`, bom);
    }
  });

  it("resolves every reference, puts every component in the graph once, uses nothing 1.7 deprecates, and carries no secret", () => {
    for (const c of chains) {
      const bom = pkiCbom(c.chain, AT, seeded("serial"));
      expect([...problems(bom), ...secretsIn(bom, c.seen)], c.label).toEqual([]);
    }
  });

  it("names each algorithm by its registry family's pattern, and only the combiners have none", () => {
    for (const c of chains) expect(namingProblems(pkiCbom(c.chain, AT, seeded("serial"))), c.label).toEqual([]);
  });

  it("gives identity evidence, by instrumentation, to each algorithm performed here and to nothing else, and problems() sees a wrong one", () => {
    for (const c of chains) {
      const bom = pkiCbom(c.chain, AT, seeded("serial"));
      const performed = bom.components.filter((x) => x.cryptoProperties?.algorithmProperties?.executionEnvironment);
      expect(performed.length, c.label).toBeGreaterThan(0);
      expect(performed.every((x) => x.evidence?.identity[0].methods[0].technique === "instrumentation"), c.label).toBe(true);
      expect(bom.components.filter((x) => x.evidence).length, c.label).toBe(performed.length);
    }
    // A named, unperformed algorithm given evidence, and a tool not in metadata.tools, are each refused.
    const bom = pkiCbom(chains[0].chain, AT, seeded("serial"));
    const named = bom.components.find((x) => x.cryptoProperties?.assetType === "algorithm" && !x.cryptoProperties.algorithmProperties?.executionEnvironment);
    const done = bom.components.find((x) => x.evidence)!;
    const wrongTool = structuredClone(bom);
    wrongTool.components.find((x) => x["bom-ref"] === done["bom-ref"])!.evidence!.identity[0].tools = ["tool/other"];
    expect(problems(wrongTool).some((p) => p.includes("which metadata.tools does not list"))).toBe(true);
    if (named) {
      const extra = structuredClone(bom);
      extra.components.find((x) => x["bom-ref"] === named["bom-ref"])!.evidence = structuredClone(done.evidence);
      expect(problems(extra).some((p) => p.includes("the lab did not perform it here"))).toBe(true);
    }
  });

  it("gives the NIST categories of FIPS 204 to ML-DSA, 0 to the traditional signatures, and none to the rest", () => {
    const levels = new Map<string, number | undefined>();
    for (const c of chains) for (const r of inventoryRows(pkiCbom(c.chain, AT, seeded("serial")))) levels.set(r.name, r.category);
    expect(levels.get("ML-DSA-44")).toBe(2);
    expect(levels.get("ML-DSA-65")).toBe(3);
    expect(levels.get("ML-DSA-87")).toBe(5);
    for (const [name, level] of levels) {
      if (/^(RSA-|ECDSA-|Ed)/.test(name)) expect(level, name).toBe(0);
      if (/^(SHA|id-)/.test(name)) expect(level, name).toBeUndefined();
    }
    expect([...levels.keys()].filter((n) => n.startsWith("id-")).length).toBe(18);
  });

  it("spells out the names of RFC 10073's traditional halves as the registry does", () => {
    const names = new Set(chains.flatMap((c) => inventoryRows(pkiCbom(c.chain, AT, seeded("serial"))).map((r) => r.name)));
    for (const n of ["RSA-PSS-SHA-256-MGF1-32-2048", "RSA-PSS-SHA-256-MGF1-32-3072", "RSA-PSS-SHA-384-MGF1-48-4096",
      "RSA-PKCS1-1.5-SHA-256-2048", "RSA-PKCS1-1.5-SHA-256-3072", "RSA-PKCS1-1.5-SHA-384-4096",
      "ECDSA-P-256-SHA-256", "ECDSA-P-384-SHA-384", "ECDSA-P-521-SHA-512", "ECDSA-brainpoolP256r1-SHA-256",
      "ECDSA-brainpoolP384r1-SHA-384", "Ed25519", "Ed448", "SHA-256", "SHA-384", "SHA-512", "SHAKE256"]) {
      expect(names.has(n), n).toBe(true);
    }
  });

  it("says what each composite is made of, and who does what", () => {
    const c = chains.find((x) => x.label === "id-MLDSA65-ECDSA-P256-SHA512 over ML-DSA-44")!;
    const bom = pkiCbom(c.chain, AT, seeded("serial"));
    const dep = (name: string) => bom.dependencies.find((d) => d.ref === `algorithm/${name}`)!;
    expect(dep("id-MLDSA65-ECDSA-P256-SHA512").dependsOn)
      .toEqual(["algorithm/ML-DSA-65", "algorithm/ECDSA-P-256-SHA-256", "algorithm/SHA-512"]);
    const rows = Object.fromEntries(inventoryRows(bom).map((r) => [r.name, r]));
    expect(rows["id-MLDSA65-ECDSA-P256-SHA512"].implementedBy).toEqual(["this page's own code"]);
    expect(rows["ECDSA-P-256-SHA-256"].implementedBy).toEqual([`@noble/curves ${__NOBLE_VERSIONS__["@noble/curves"]}`]);
    expect(rows["ML-DSA-65"].functions).toEqual(["keygen", "sign", "verify"]);
    expect(rows["ML-DSA-44"].functions).toEqual(["keygen"]);
    const rsa = chains.find((x) => x.label === "id-MLDSA44-RSA2048-PSS-SHA256 over ML-DSA-44")!;
    const rsaRows = Object.fromEntries(inventoryRows(pkiCbom(rsa.chain, AT, seeded("serial"))).map((r) => [r.name, r]));
    expect(rsaRows["RSA-PSS-SHA-256-MGF1-32-2048"].implementedBy).toEqual(["this page's own code", "Web Crypto API"]);
  });

  it("describes the certificates as they are: names, dates, serials and extensions, with no fingerprint, and a key's fingerprint", () => {
    const c = chains.find((x) => x.label === "ML-DSA-65 over ML-DSA-44")!.chain;
    const bom = pkiCbom(c, AT, seeded("serial"));
    const cert = (ref: string) => bom.components.find((x) => x["bom-ref"] === ref)!.cryptoProperties!.certificateProperties!;
    const root = cert("certificate/root");
    const leaf = cert("certificate/end-entity");
    expect(root.subjectName).toBe("CN=Lab root (simulated),O=PQC-QKD Hybrid PoC lab");
    expect(leaf.issuerName).toBe(root.subjectName);
    expect(leaf.subjectName).toBe("CN=Lab end entity (simulated),O=PQC-QKD Hybrid PoC lab");
    expect(root.notValidBefore).toBe(c.root.cert.notBefore.toISOString().replace(".000", ""));
    expect(BigInt(`0x${leaf.serialNumber}`)).toBe(c.leaf.cert.serial);
    // No certificate fingerprint: which bytes CycloneDX's covers is unsettled (1.7 says without the signature,
    // common tools hash the whole DER), so a certificate is identified by its issuer and serial number.
    for (const x of [root, leaf]) expect("fingerprint" in x).toBe(false);
    const json = JSON.stringify(bom);
    expect(json).not.toContain(hex(sha256(c.root.cert.tbs)));
    expect(json).not.toContain(hex(sha256(c.root.der)));
    const spki = decode(c.leaf.der).children[0].children[6].raw;
    const leafKey = bom.components.find((x) => x["bom-ref"] === "public-key/end-entity")!.cryptoProperties!;
    expect(leafKey.relatedCryptoMaterialProperties!.fingerprint.content).toBe(hex(sha256(spki)));
    expect(leafKey.relatedCryptoMaterialProperties!.relatedCryptographicAssets).toEqual([{ type: "algorithm", ref: "algorithm/ML-DSA-44" }]);
    expect(root.certificateExtensions.map((e) => `${e.commonExtensionName}: ${e.commonExtensionValue}`)).toEqual([
      "basicConstraints: critical, CA:TRUE", "keyUsage: critical, Certificate Sign, CRL Sign",
      `subjectKeyIdentifier: ${hex(c.root.keyId).toUpperCase().match(/../g)!.join(":")}`]);
    expect(leaf.certificateExtensions.map((e) => e.commonExtensionName))
      .toEqual(["basicConstraints", "keyUsage", "subjectKeyIdentifier", "authorityKeyIdentifier"]);
    expect(leaf.relatedCryptographicAssets).toEqual([{ type: "algorithm", ref: "algorithm/ML-DSA-65" }, { type: "publicKey", ref: "public-key/end-entity" }]);
    expect(bom.dependencies.find((d) => d.ref === "certificate/end-entity")!.dependsOn).toEqual(["certificate/root"]);
  });

  it("names the installed libraries, at the versions installed", () => {
    const c = chains.find((x) => x.label === "id-MLDSA44-RSA2048-PKCS15-SHA256 over ML-DSA-44")!;
    const libs = pkiCbom(c.chain, AT, seeded("serial")).components.filter((x) => x.type === "library" || x.type === "platform");
    const installed = (pkg: string) => JSON.parse(readFileSync(join(FRONTEND, "node_modules", pkg, "package.json"), "utf8")).version;
    expect(libs.map((l) => l.purl ?? l.name)).toEqual([
      `pkg:npm/%40noble/post-quantum@${installed("@noble/post-quantum")}`, `pkg:npm/%40noble/hashes@${installed("@noble/hashes")}`,
      "Web Crypto API"]);
    for (const l of libs.filter((x) => x.type === "library")) expect(l.licenses).toEqual([{ license: { id: "MIT" } }]);
  });

  it("is the same twice from the same chain, time and randomness, and a new serial when stamped", () => {
    const a = pkiCbom(chains[4].chain, AT, seeded("serial"));
    expect(JSON.stringify(pkiCbom(chains[4].chain, AT, seeded("serial")))).toBe(JSON.stringify(a));
    const b = stamped(a, new Date(Date.UTC(2026, 11, 1)), seeded("other"));
    expect(b.serialNumber).not.toBe(a.serialNumber);
    expect(b.metadata.timestamp).toBe("2026-12-01T00:00:00Z");
    expect(b.components).toBe(a.components);
  });
});

describe("the CBOM of a handshake /tls finished", () => {
  const seen: Uint8Array[] = [];
  const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44", AT, seeded("tls chain", seen));
  const runs = (["X25519MLKEM768", "x25519", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"] as const)
    .map((g) => ({ g, run: runHandshake(g, chain, seeded(`run ${g}`, seen)) }));

  it.each(runs.map((r) => [r.g, r] as const))("over %s passes the schema, and the checks a schema cannot make", (_, { run }) => {
    const bom = tlsCbom(run, chain, AT, seeded("serial"));
    exportBom(`tls ${run.group}`, bom);
    const schedule = run.client!.schedule!;
    const secrets = [run.client!.sharedSecret, run.client!.ecdh, ...(run.client!.kem ? [run.client!.kem] : []),
      ...schedule.steps.map((s) => s.value), ...seen];
    expect([...schemaErrors(bom), ...problems(bom), ...namingProblems(bom), ...secretsIn(bom, secrets)]).toEqual([]);
  });

  it("describes the protocol, its cipher suite, group and signature scheme, and links them", () => {
    const bom = tlsCbom(runs[0].run, chain, AT, seeded("serial"));
    const tls = bom.components.find((c) => c["bom-ref"] === "protocol/tls-1.3")!.cryptoProperties!.protocolProperties!;
    expect(tls.version).toBe("1.3");
    expect(tls.cipherSuites).toEqual([{ name: "TLS_AES_128_GCM_SHA256", algorithms: ["algorithm/AES-128-GCM", "algorithm/SHA-256"],
      identifiers: ["0x1301"], tlsGroups: ["X25519MLKEM768"], tlsSignatureSchemes: ["mldsa44"] }]);
    const dep = (ref: string) => bom.dependencies.find((d) => d.ref === ref)!;
    expect(dep("algorithm/X25519MLKEM768").dependsOn).toEqual(["algorithm/ML-KEM-768", "algorithm/x25519"]);
    expect(dep("algorithm/HKDF-SHA-256").dependsOn).toEqual(["algorithm/HMAC-SHA-256"]);
    const rows = Object.fromEntries(inventoryRows(bom).map((r) => [r.name, r]));
    expect(rows["ML-KEM-768"].category).toBe(3);
    expect(rows["x25519"].category).toBe(0);
    expect(rows["X25519MLKEM768"].category).toBeUndefined();
    expect(rows["ML-DSA-44"].functions).toEqual(["keygen", "sign", "verify"]);
    // Run by the record layer (record.ts) for every finished handshake.
    expect(rows["AES-128-GCM"]).toMatchObject({ functions: ["encrypt", "decrypt"], implementedBy: [expect.stringMatching(/^@noble\/ciphers/)] });
    const x = tlsCbom(runs[1].run, chain, AT, seeded("serial"));
    expect(x.components.some((c) => c.name === "ML-KEM-768")).toBe(false);
  });

  it.each([
    [2, "SecP256r1MLKEM768", ["algorithm/ECDHE-P-256", "algorithm/ML-KEM-768"], "ECDHE-P-256", "nist/P-256", "ML-KEM-768", 3],
    [3, "SecP384r1MLKEM1024", ["algorithm/ECDHE-P-384", "algorithm/ML-KEM-1024"], "ECDHE-P-384", "nist/P-384", "ML-KEM-1024", 5],
  ] as const)("names a NIST-curve hybrid by its parts, ECDH first: %s", (i, group, parts, ecdh, curve, kem, category) => {
    const bom = tlsCbom(runs[i].run, chain, AT, seeded("serial"));
    expect(bom.components.find((c) => c["bom-ref"] === "protocol/tls-1.3")!.cryptoProperties!.protocolProperties!.cipherSuites![0].tlsGroups)
      .toEqual([group]);
    expect(bom.dependencies.find((d) => d.ref === `algorithm/${group}`)!.dependsOn).toEqual(parts);
    const rows = Object.fromEntries(inventoryRows(bom).map((r) => [r.name, r]));
    expect([rows[ecdh].category, rows[kem].category, rows[group].category]).toEqual([0, category, undefined]);
    const props = bom.components.find((c) => c.name === ecdh)!.cryptoProperties!.algorithmProperties!;
    expect([props.primitive, props.ellipticCurve]).toEqual(["key-agree", curve]);
  });

  it("names the client's certificate and its CA where the server accepted one, and neither otherwise", () => {
    const pki = makeClientPki(AT, seeded("client pki", seen));
    const bomOf = (sends: ClientCertificateId) => {
      const run = runHandshake("X25519MLKEM768", chain, seeded(`client ${sends}`, seen), undefined, { clientAuth: { pki, sends } });
      const bom = tlsCbom(run, chain, AT, seeded("serial"));
      expect([...schemaErrors(bom), ...problems(bom), ...namingProblems(bom), ...secretsIn(bom, [run.client!.sharedSecret, ...seen])]).toEqual([]);
      return bom;
    };
    const bom = bomOf("client-auth");
    const part = (ref: string) => bom.components.find((c) => c["bom-ref"] === ref);
    expect(part("certificate/client")!.cryptoProperties!.certificateProperties!.certificateExtensions)
      .toContainEqual({ commonExtensionName: "extendedKeyUsage", commonExtensionValue: "TLS Web Client Authentication" });
    expect(bom.dependencies.find((d) => d.ref === "certificate/client")!.dependsOn).toEqual(["certificate/client-ca"]);
    expect(part("protocol/tls-1.3")!.cryptoProperties!.protocolProperties!.relatedCryptographicAssets)
      .toContainEqual({ type: "certificate", ref: "certificate/client" });
    expect(bomOf("none").components.some((c) => c["bom-ref"].startsWith("certificate/client"))).toBe(false);
  });

  it("is refused for a handshake that stopped", () => {
    const broken = runHandshake("X25519MLKEM768", chain, seeded("broken"), "finished");
    expect(() => tlsCbom(broken, chain, AT)).toThrow(/did not finish/);
  });
});

describe("the CBOM of what /ca made", () => {
  interface CaCase { label: string; h: Hierarchy; cmp: CmpRun; acme: { run: AcmeRun; alg: AccountAlg }; seen: Uint8Array[] }
  const cases: CaCase[] = [];
  const at = (h: Hierarchy) => new Date(h.madeAt.getTime() + 60_000);

  async function acmeRun(h: Hierarchy, alg: AccountAlg, random: (n: number) => Uint8Array, then?: AcmeClientOptions["then"]) {
    const ca = h.tiers[2];
    const wellKnown = new Map<string, string>();
    const server = new AcmeServerModel({ base: "https://acme.lab.example", ca: { party: ca.party, der: ca.der! }, random, at: at(h),
      fetchHttp01: (id, token) => wellKnown.get(`${id}/${token}`) });
    const account = alg === ES256 ? { alg: ES256, d: random(32) } as const : { alg, seed: random(32) };
    const run = await runAcme({ transport: (r) => server.handle(r), directoryUrl: server.directoryUrl, account, random, at: at(h),
      serveHttp01: (id, token, ka) => wellKnown.set(`${id}/${token}`, ka), ...(then ? { then } : {}) }, "lab.example", mlDsaParty("ML-DSA-44", "lab.example", random));
    return { run, alg };
  }

  beforeAll(async () => {
    const runs: [string, () => Promise<Hierarchy>, MlKemSetName, AccountAlg][] = [
      ["ML-DSA", async () => makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("ca ml-dsa")), "ML-KEM-768", "ML-DSA-65"],
      ["ML-DSA, ML-KEM-512", async () => makeMlDsaHierarchy(["ML-DSA-65", "ML-DSA-65", "ML-DSA-44", "ML-DSA-44"], AT, seeded("ca 512")), "ML-KEM-512", ES256],
      ["composite", async () => makeHierarchy(COMPOSITE_DEFAULT, AT, seeded("ca composite")), "ML-KEM-1024", "ML-DSA-87"],
      ["composite, an issuing CA with SHA-256", async () => makeHierarchy(["id-MLDSA87-ECDSA-P384-SHA512", "id-MLDSA65-ECDSA-P384-SHA512",
        "id-MLDSA44-ECDSA-P256-SHA256", "id-MLDSA44-ECDSA-P256-SHA256"], AT, seeded("ca composite 256")), "ML-KEM-768", ES256],
    ];
    for (const [label, make, set, alg] of runs) {
      const seen: Uint8Array[] = [];
      const random = seeded(`ca ${label}`, seen);
      const h = await make();
      const cmp = await runCmp(h, ML_KEM_BY_NAME[set], random, at(h));
      seen.push(cmp.keySeed);
      cases.push({ label, h, cmp, acme: await acmeRun(h, alg, random), seen });
    }
  }, 180_000);

  it("ran both exchanges to their certificates, as the cases need", () => {
    for (const c of cases) expect([c.cmp.published, c.cmp.stop, !!c.acme.run.chain, c.acme.run.stop], c.label).toEqual([true, undefined, true, undefined]);
  });

  it("passes the CycloneDX 1.7.2 schema, resolves every reference, names by the registry and carries no secret", () => {
    for (const c of cases) {
      const bom = caCbom(c.h, { cmp: c.cmp, acme: c.acme }, AT, seeded("serial"));
      expect(schemaErrors(bom), c.label).toEqual([]);
      expect([...problems(bom), ...namingProblems(bom), ...secretsIn(bom, c.seen)], c.label).toEqual([]);
      exportBom(`ca ${c.label}`, bom);
    }
  });

  it("describes the four tiers' certificates, each resting on its issuer's, and the two exchanges' certificates under the issuing CA", () => {
    const bom = caCbom(cases[0].h, { cmp: cases[0].cmp, acme: cases[0].acme }, AT, seeded("serial"));
    const certs = bom.components.filter((x) => x.cryptoProperties?.assetType === "certificate").map((x) => x["bom-ref"]);
    expect(certs).toEqual(["certificate/root", "certificate/intermediate", "certificate/issuing-ca", "certificate/end-entity",
      "certificate/cmp-end-entity", "certificate/acme-end-entity"]);
    const on = (ref: string) => bom.dependencies.find((d) => d.ref === ref)!.dependsOn ?? [];
    expect(certs.map(on)).toEqual([[], ["certificate/root"], ["certificate/intermediate"], ["certificate/issuing-ca"],
      ["certificate/issuing-ca"], ["certificate/issuing-ca"]]);
    const keyOf = (ref: string) => bom.components.find((x) => x["bom-ref"] === ref)!.cryptoProperties!.certificateProperties!
      .relatedCryptographicAssets.find((r) => r.type === "publicKey")!.ref;
    expect(bom.components.find((x) => x["bom-ref"] === keyOf("certificate/cmp-end-entity"))!.name).toBe("ML-KEM-768 public key of the end entity, by CMP");
    expect(bom.components.find((x) => x["bom-ref"] === "certificate/cmp-end-entity")!.cryptoProperties!.certificateProperties!
      .certificateExtensions.find((e) => e.commonExtensionName === "keyUsage")!.commonExtensionValue).toContain("Key Encipherment");
  });

  it("gives CMP its KEM, KDF, key wrap and content cipher, the sizes RFC 9936 section 2.1 asks of each set, and the certConf hash", () => {
    // The certConf hash: SHA-512 for an ML-DSA issuing CA, and for a composite the pre-hash its name ends with (RFC 10073).
    const want: Record<string, string[]> = {
      "ML-DSA": ["ML-KEM-768", "HKDF-SHA-256", "AES-256-KW", "AES-256-CBC", "SHA-512"],
      "ML-DSA, ML-KEM-512": ["ML-KEM-512", "HKDF-SHA-256", "AES-128-KW", "AES-128-CBC", "SHA-512"],
      composite: ["ML-KEM-1024", "HKDF-SHA-256", "AES-256-KW", "AES-256-CBC", "SHA-512"],
      "composite, an issuing CA with SHA-256": ["ML-KEM-768", "HKDF-SHA-256", "AES-256-KW", "AES-256-CBC", "SHA-256"],
    };
    for (const c of cases) {
      const bom = caCbom(c.h, { cmp: c.cmp }, AT, seeded("serial"));
      const cmp = bom.components.find((x) => x["bom-ref"] === "protocol/cmp")!;
      expect(cmp.cryptoProperties!.protocolProperties).toMatchObject({ type: "other", version: "cmp2021" });
      // Less the signature algorithms of the end entity and the issuing CA, which protect the messages.
      const signing = new Set([c.h.tiers[2].party.alg.name, c.h.tiers[3].party.alg.name]);
      const names = cmp.cryptoProperties!.protocolProperties!.relatedCryptographicAssets.filter((r) => r.type === "algorithm")
        .map((r) => bom.components.find((x) => x["bom-ref"] === r.ref)!.name).filter((n) => !signing.has(n));
      expect(names, c.label).toEqual(want[c.label]);
      const kem = bom.components.find((x) => x.name === want[c.label][0])!.cryptoProperties!.algorithmProperties!;
      expect([kem.cryptoFunctions, kem.nistQuantumSecurityLevel]).toEqual([["keygen", "encapsulate", "decapsulate"],
        { "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5 }[want[c.label][0]]]);
    }
  });

  it("gives ACME the account key's algorithm, ES256 named as the registry names ECDSA, and the ML-DSA-44 key the CSR asked for", () => {
    const bom = caCbom(cases[1].h, { acme: cases[1].acme }, AT, seeded("serial"));
    const acme = bom.components.find((x) => x["bom-ref"] === "protocol/acme")!;
    const names = acme.cryptoProperties!.protocolProperties!.relatedCryptographicAssets
      .map((r) => bom.components.find((x) => x["bom-ref"] === r.ref)!.name);
    expect(names.slice(0, 2)).toEqual(["ECDSA-P-256-SHA-256", "ML-DSA-44"]);
    expect(bom.components.find((x) => x["bom-ref"] === "protocol/cmp")).toBeUndefined();
  });

  it("marks the ACME certificate revoked, CycloneDX 1.7's certificateState, when the run rolled the account over and revoked it", async () => {
    const h = cases[0].h;
    const seen: Uint8Array[] = [];
    const random = seeded("ca revoked", seen);
    const acme = await acmeRun(h, "ML-DSA-65", random, { rollover: { alg: "ML-DSA-65", seed: random(32) }, revoke: { with: "account", reason: 4 } });
    expect([acme.run.stop, acme.run.revoked, !!acme.run.rolledOver]).toEqual([undefined, "account", true]);
    const bom = caCbom(h, { acme }, AT, seeded("serial"));
    expect(schemaErrors(bom)).toEqual([]);
    expect([...problems(bom), ...namingProblems(bom), ...secretsIn(bom, seen)]).toEqual([]);
    const cert = bom.components.find((x) => x["bom-ref"] === "certificate/acme-end-entity")!.cryptoProperties!.certificateProperties!;
    expect(cert.certificateState).toEqual([{ state: "revoked",
      reason: "revoked by ACME (RFC 8555 section 7.6), the request signed with the account key, reason superseded (RFC 5280 section 5.3.1)" }]);
    expect(bom.components.find((x) => x["bom-ref"] === "protocol/acme")!.description)
      .toContain("; then the account key changed to another of its algorithm (section 7.3.5); then the certificate revoked (section 7.6); the server is a model");
    // A run that only got its certificate leaves the state out.
    const plain = caCbom(h, { acme: cases[0].acme }, AT, seeded("serial"));
    expect(plain.components.find((x) => x["bom-ref"] === "certificate/acme-end-entity")!.cryptoProperties!.certificateProperties!.certificateState).toBeUndefined();
  });

  it("names the certificate of a renewal beside the revoked one it replaces, with its own key (RFC 9773)", async () => {
    const h = cases[0].h;
    const seen: Uint8Array[] = [];
    const random = seeded("ca renewed", seen);
    const acme = await acmeRun(h, "ML-DSA-65", random, { revoke: { with: "account", reason: 4 }, renew: { key: mlDsaParty("ML-DSA-44", "lab.example", random) } });
    const bom = caCbom(h, { acme }, AT, seeded("serial"));
    expect(schemaErrors(bom)).toEqual([]);
    expect([...problems(bom), ...namingProblems(bom), ...secretsIn(bom, seen)]).toEqual([]);
    const part = (ref: string) => bom.components.find((x) => x["bom-ref"] === ref)!.cryptoProperties!;
    expect([part("certificate/acme-end-entity"), part("certificate/acme-renewed")].map((c) => !!c.certificateProperties!.certificateState)).toEqual([true, false]);
    expect(part("protocol/acme").protocolProperties!.relatedCryptographicAssets!.filter((x) => x.type === "certificate").map((x) => x.ref))
      .toEqual(["certificate/acme-end-entity", "certificate/acme-renewed"]);
  });

  it("adds the OCSP exchange, a delegate's certificate with id-kp-OCSPSigning and nocheck, and leaves out a broken one", async () => {
    const h = cases[0].h;
    const seen: Uint8Array[] = [];
    const random = seeded("ca ocsp", seen);
    const when = new Date(h.madeAt.getTime() + 60_000);
    const ocsp = await runOcsp(h, "delegate", random, when);
    expect(ocsp.checks.filter((c) => !c.ok)).toEqual([]);
    const bom = caCbom(h, { ocsp }, AT, seeded("serial"));
    expect(schemaErrors(bom)).toEqual([]);
    expect([...problems(bom), ...namingProblems(bom), ...secretsIn(bom, seen)]).toEqual([]);
    const proto = bom.components.find((x) => x["bom-ref"] === "protocol/ocsp")!;
    expect(proto.cryptoProperties!.protocolProperties!.relatedCryptographicAssets
      .map((r) => bom.components.find((x) => x["bom-ref"] === r.ref)!.name)).toEqual(["ML-DSA-65", "SHA-256", "SHA-1", "Lab OCSP responder (simulated)"]);
    const ext = bom.components.find((x) => x["bom-ref"] === "certificate/ocsp-responder")!.cryptoProperties!.certificateProperties!.certificateExtensions;
    expect(ext).toEqual(expect.arrayContaining([{ commonExtensionName: "extendedKeyUsage", commonExtensionValue: "OCSP Signing" },
      { customExtensionName: "id-pkix-ocsp-nocheck", customExtensionValue: "NULL" }]));
    const byCa = caCbom(h, { ocsp: await runOcsp(h, "ca", random, when) }, AT, seeded("serial"));
    expect(byCa.components.find((x) => x["bom-ref"] === "certificate/ocsp-responder")).toBeUndefined();
    expect(byCa.components.find((x) => x["bom-ref"] === "protocol/ocsp")!.description).toContain("the answer signed by the issuing CA");
    const broken = caCbom(h, { ocsp: await runOcsp(h, "delegate", random, when, "signature") }, AT, seeded("serial"));
    expect(broken.components.find((x) => x["bom-ref"] === "protocol/ocsp")).toBeUndefined();
  });

  it("describes the CMP exchange protected with PBMAC1: PBMAC1, its PBKDF2 and its HMAC by the registry with the parameters the request chose, and not the secret", async () => {
    const seen: Uint8Array[] = [];
    const random = seeded("ca pbmac1", seen);
    const lab = labCmpSecret();
    const lengths = { "SHA-256": 32, "SHA-384": 48, "SHA-512": 64 } as const;
    // Each hash once: under ML-DSA, under the composite default, and under an issuing CA whose pre-hash is SHA-256.
    const picks = [[cases[0], "ML-DSA-65", 10_000], [cases[2], "ML-DSA-87", 1_000], [cases[3], "ML-DSA-44", 100_000]] as const;
    for (const [i, hash] of MAC_HASH_NAMES.entries()) {
      const [c, set, iterations] = picks[i];
      const run = await runCmpMac(c.h, random, at(c.h), undefined, { set, hash, iterations });
      seen.push(run.keySeed);
      expect([run.published, run.stop], c.label).toEqual([true, undefined]);
      const bom = caCbom(c.h, { cmpMac: run }, AT, seeded("serial"));
      expect(schemaErrors(bom), c.label).toEqual([]);
      expect([...problems(bom), ...namingProblems(bom), ...secretsIn(bom, [...seen, lab.secret])], c.label).toEqual([]);
      // Not the secret, as octets or as its text. The reference number is in it: it is the new certificate's subject.
      expect(JSON.stringify(bom)).not.toContain(lab.text);
      exportBom(`ca with the PBMAC1 exchange ${hash}`, bom);

      const n = `${hash}-${iterations}-${lengths[hash]}`;
      const proto = bom.components.find((x) => x["bom-ref"] === "protocol/cmp-pbmac1")!;
      expect(proto.cryptoProperties!.protocolProperties).toMatchObject({ type: "other", version: "cmp2021" });
      const related = proto.cryptoProperties!.protocolProperties!.relatedCryptographicAssets.map((r) => bom.components.find((x) => x["bom-ref"] === r.ref)!.name);
      expect(related.slice(0, 4), c.label).toEqual([`PBMAC1-HMAC-${hash}-${n}`, `PBKDF2-${n}`, `HMAC-${hash}`, set]);
      expect(related.at(-1)).toBe("pqcqkd-lab-device-0001");
      const of = (name: string) => bom.components.find((x) => x.name === name)!;
      const props = (name: string) => of(name).cryptoProperties!;
      expect([props(`PBMAC1-HMAC-${hash}-${n}`).algorithmProperties!.primitive, props(`PBMAC1-HMAC-${hash}-${n}`).algorithmProperties!.algorithmFamily,
        props(`PBMAC1-HMAC-${hash}-${n}`).oid, props(`PBMAC1-HMAC-${hash}-${n}`).algorithmProperties!.cryptoFunctions]).toEqual(["mac", "PBMAC1", MAC_OID.pbmac1, ["tag"]]);
      expect([props(`PBKDF2-${n}`).algorithmProperties!.primitive, props(`PBKDF2-${n}`).algorithmProperties!.algorithmFamily, props(`PBKDF2-${n}`).oid,
        props(`PBKDF2-${n}`).algorithmProperties!.cryptoFunctions]).toEqual(["kdf", "PBKDF2", MAC_OID.pbkdf2, ["keyderive"]]);
      expect([props(`HMAC-${hash}`).algorithmProperties!.primitive, props(`HMAC-${hash}`).algorithmProperties!.cryptoFunctions]).toEqual(["mac", ["tag"]]);
      const dep = (ref: string) => bom.dependencies.find((d) => d.ref === ref)!.dependsOn;
      expect(dep(`algorithm/PBMAC1-HMAC-${hash}-${n}`)).toEqual([`algorithm/PBKDF2-${n}`, `algorithm/HMAC-${hash}`]);
      expect(dep(`algorithm/PBKDF2-${n}`)).toEqual([`algorithm/HMAC-${hash}`]);
      expect(dep(`algorithm/HMAC-${hash}`)).toEqual([`algorithm/${hash}`]);
      // PBMAC1 is the page's own putting together; PBKDF2 and the HMAC are the library's.
      const hashes = bom.dependencies.find((d) => d.ref.startsWith("pkg:npm/%40noble/hashes@"))!.provides!;
      expect(hashes).toEqual(expect.arrayContaining([`algorithm/PBKDF2-${n}`, `algorithm/HMAC-${hash}`]));
      expect(bom.dependencies.find((d) => d.ref === "application/ca-lab")!.provides).toContain(`algorithm/PBMAC1-HMAC-${hash}-${n}`);
      expect(bom.components.find((x) => x["bom-ref"] === "certificate/cmp-mac-end-entity")!.cryptoProperties!.certificateProperties!
        .certificateExtensions.find((e) => e.commonExtensionName === "keyUsage")!.commonExtensionValue).toBe("critical, Digital Signature");
      expect(of(`${set} public key of the end entity without a certificate, by CMP`)).toBeDefined();
      expect(bom.metadata.component.description).toContain(`an ${set} certificate by CMP for an end entity that held none, its messages protected with PBMAC1`);
    }
  }, 120_000);

  it("leaves out a PBMAC1 exchange that was broken or stopped, and one another issuing CA answered", async () => {
    const c = cases[0];
    const random = seeded("ca pbmac1 left out");
    for (const id of ["wrong-secret", "pop", "ip-mac"] as const) {
      const bom = caCbom(c.h, { cmpMac: await runCmpMac(c.h, random, at(c.h), id) }, AT, seeded("serial"));
      expect(bom.components.find((x) => x["bom-ref"] === "protocol/cmp-pbmac1"), id).toBeUndefined();
      expect(bom.components.some((x) => x.name.startsWith("PBMAC1") || x.name.startsWith("PBKDF2")), id).toBe(false);
    }
    const other = caCbom(cases[1].h, { cmpMac: await runCmpMac(c.h, random, at(c.h)) }, AT, seeded("serial"));
    expect(other.components.find((x) => x["bom-ref"] === "protocol/cmp-pbmac1")).toBeUndefined();
    expect(other.components.filter((x) => x.cryptoProperties?.assetType === "certificate")).toHaveLength(4);
  });

  it("names the installed libraries, @noble/ciphers among them for the key wrap and AES-CBC", () => {
    const bom = caCbom(cases[0].h, { cmp: cases[0].cmp }, AT, seeded("serial"));
    const installed = (pkg: string) => JSON.parse(readFileSync(join(FRONTEND, "node_modules", pkg, "package.json"), "utf8")).version;
    const ciphers = `pkg:npm/%40noble/ciphers@${installed("@noble/ciphers")}`;
    expect(bom.components.filter((x) => x.type === "library").map((x) => x.purl)).toContain(ciphers);
    expect(bom.dependencies.find((d) => d.ref === ciphers)!.provides!.sort()).toEqual(["algorithm/AES-256-CBC", "algorithm/AES-256-KW"]);
  });

  it("leaves out an exchange that did not end with a certificate, and says what it left out", () => {
    const c = cases[0];
    const stopped: CmpRun = { ...c.cmp, published: false, stop: { by: "issuing CA", on: "certConf", why: "a broken hash" } };
    const bom = caCbom(c.h, { cmp: stopped, acme: { ...c.acme, run: { ...c.acme.run, chain: undefined } } }, AT, seeded("serial"));
    expect(bom.components.filter((x) => x.cryptoProperties?.assetType === "protocol")).toEqual([]);
    expect(bom.metadata.component.description).toContain("Not in it: the token section and the Merkle tree certificate section");
    expect(bom.metadata.component.description).not.toContain("by CMP");
  });

  it("leaves out a run another issuing CA signed: the last run, made under a hierarchy since replaced", () => {
    const [a, b] = cases;
    const bom = caCbom(b.h, { cmp: a.cmp, acme: a.acme }, AT, seeded("serial"));
    expect(bom.components.filter((x) => x.cryptoProperties?.assetType === "protocol")).toEqual([]);
    expect(bom.components.filter((x) => x.cryptoProperties?.assetType === "certificate")).toHaveLength(4);
    expect(schemaErrors(bom)).toEqual([]);
  });

  it("describes the token section's hierarchy and the Merkle tree certificates, and the sections it leaves out", async () => {
    const seen: Uint8Array[] = [];
    const random = seeded("ca token and mtc", seen);
    const token = (await tokenCa(new ModelDriver(new Pkcs11Token(random)), AT, random)).hierarchy;
    const c = cases[0];
    // The section's site is the end entity, as the page passes it down (row 4.4h.59).
    const world = newWorld("caAndOne", random, undefined, siteKeyOf(c.h.tiers[3].party).spki);
    const v = view(world, "day");
    expect([!!v.sent, v.verification?.ok]).toEqual([true, true]);
    const mtc = { caCertificate: world.caCertificate, certificate: v.sent! };
    const bom = caCbom(c.h, { cmp: c.cmp, acme: c.acme, token, mtc }, AT, seeded("serial"));
    expect(schemaErrors(bom)).toEqual([]);
    expect([...problems(bom), ...namingProblems(bom), ...secretsIn(bom, [...seen, ...c.seen])]).toEqual([]);
    exportBom("ca with the token section and MTC", bom);
    const byRef = (ref: string) => bom.components.find((x) => x["bom-ref"] === ref)!;
    // The CA's name is its trust anchor ID's (draft-ietf-tls-trust-anchor-ids section 4.1), written as RFC 4514
    // section 2.4 writes a value that is not text; the site's certificate names it as its issuer, and the CA's own
    // issuer is RFC 9925's placeholder, an empty UTF8String under id-rdna-unsigned.
    const names = (ref: string) => byRef(ref).cryptoProperties!.certificateProperties!;
    expect(names("certificate/mtc-ca").subjectName).toMatch(/^1\.3\.6\.1\.5\.5\.7\.25\.3=#0d[0-9a-f]+$/);
    expect(names("certificate/mtc-site").issuerName).toBe(names("certificate/mtc-ca").subjectName);
    expect(names("certificate/mtc-ca").issuerName).toBe("1.3.6.1.5.5.7.25.1=#0c00");
    expect(bom.components.filter((x) => x.cryptoProperties?.assetType === "certificate").map((x) => x["bom-ref"]).slice(6)).toEqual([
      "certificate/token-root", "certificate/token-intermediate", "certificate/token-issuing-ca", "certificate/token-end-entity",
      "certificate/mtc-ca", "certificate/mtc-site"]);
    expect(byRef("public-key/token-issuing-ca").name).toBe("ML-DSA-65 public key of the issuing CA, its private key in the model token");
    // The CA's certificate is unsigned (RFC 9925): it names its key and no signature algorithm.
    expect(byRef("certificate/mtc-ca").cryptoProperties!.certificateProperties!.relatedCryptographicAssets.map((r) => r.type)).toEqual(["publicKey"]);
    // The site's certificate is signed with the MTC proof, a combiner of SHA-256 and ML-DSA-44, rests on the CA's, and
    // names the end entity's public key: one key, two certificates.
    expect(byRef("certificate/mtc-site").cryptoProperties!.certificateProperties!.relatedCryptographicAssets).toEqual([
      { type: "algorithm", ref: "algorithm/id-alg-mtcProof" }, { type: "publicKey", ref: "public-key/end-entity" }]);
    expect(bom.components.filter((x) => x["bom-ref"].startsWith("public-key/mtc-")).map((x) => x["bom-ref"])).toEqual(["public-key/mtc-ca"]);
    const on = (ref: string) => bom.dependencies.find((d) => d.ref === ref)!.dependsOn ?? [];
    expect([on("algorithm/id-alg-mtcProof"), on("certificate/mtc-site")]).toEqual([["algorithm/SHA-256", "algorithm/ML-DSA-44"], ["certificate/mtc-ca"]]);
    expect(bom.metadata.component.description).not.toContain("Not in it");
    // A section that finished nothing is named as left out.
    expect(caCbom(c.h, { token }, AT, seeded("serial")).metadata.component.description).toContain("Not in it: the Merkle tree certificate section");
  });

  it.each(["ML-DSA-65", "ML-DSA-87"] as const)("follows the Merkle tree certificate section's cosigners when they sign with %s (row 4.4h.55)", (set) => {
    const seen: Uint8Array[] = [];
    const c = cases[0];
    const world = newWorld("caAndOne", seeded(`mtc ${set}`, seen), set, siteKeyOf(c.h.tiers[3].party).spki);
    const v = view(world, "day");
    expect([!!v.sent, v.verification?.ok]).toEqual([true, true]);
    const bom = caCbom(c.h, { mtc: { caCertificate: world.caCertificate, certificate: v.sent! } }, AT, seeded("serial"));
    expect(schemaErrors(bom)).toEqual([]);
    expect([...problems(bom), ...namingProblems(bom), ...secretsIn(bom, [...seen, ...c.seen])]).toEqual([]);
    const byRef = (ref: string) => bom.components.find((x) => x["bom-ref"] === ref)!;
    const on = (ref: string) => bom.dependencies.find((d) => d.ref === ref)!.dependsOn ?? [];
    expect(on("algorithm/id-alg-mtcProof")).toEqual(["algorithm/SHA-256", `algorithm/${set}`]);
    expect(byRef("algorithm/id-alg-mtcProof").description).toContain(`each ${set}`);
    expect(byRef("public-key/mtc-ca").name).toContain(set);
  });

  it("names the end entity's composite key as the Merkle tree certificate's subject key, and leaves out one for another key (row 4.4h.59)", () => {
    // The composite default: an id-MLDSA44-ECDSA-P256-SHA256 end entity.
    const c = cases[2];
    const ee = c.h.tiers[3].party;
    expect(ee.alg.name).toBe("id-MLDSA44-ECDSA-P256-SHA256");
    const seen: Uint8Array[] = [];
    const world = newWorld("caAndOne", seeded("mtc composite", seen), undefined, siteKeyOf(ee).spki);
    const v = view(world, "day");
    expect([!!v.sent, v.verification?.ok]).toEqual([true, true]);
    const mtc = { caCertificate: world.caCertificate, certificate: v.sent! };
    const bom = caCbom(c.h, { mtc }, AT, seeded("serial"));
    expect(schemaErrors(bom)).toEqual([]);
    expect([...problems(bom), ...namingProblems(bom), ...secretsIn(bom, [...seen, ...c.seen])]).toEqual([]);
    const byRef = (ref: string) => bom.components.find((x) => x["bom-ref"] === ref)!;
    const keyOf = (ref: string) => byRef(ref).cryptoProperties!.certificateProperties!.relatedCryptographicAssets.find((r) => r.type === "publicKey")!.ref;
    expect([keyOf("certificate/end-entity"), keyOf("certificate/mtc-site")]).toEqual(["public-key/end-entity", "public-key/end-entity"]);
    expect(byRef("public-key/end-entity").name).toBe("id-MLDSA44-ECDSA-P256-SHA256 public key of the end entity");
    expect(byRef("public-key/end-entity").cryptoProperties!.relatedCryptoMaterialProperties!.relatedCryptographicAssets)
      .toEqual([{ type: "algorithm", ref: "algorithm/id-MLDSA44-ECDSA-P256-SHA256" }]);
    expect(bom.metadata.component.description).toContain(`a Merkle tree certificate (${MTC_DRAFT}) for the end entity's key`);
    // A certificate for another key, the section's before a new hierarchy started it again, is left out and named.
    const other = newWorld("caAndOne", seeded("mtc another key"), undefined, siteKeyOf(cases[0].h.tiers[3].party).spki);
    const stale = caCbom(c.h, { mtc: { caCertificate: other.caCertificate, certificate: view(other, "day").sent! } }, AT, seeded("serial"));
    expect(stale.components.filter((x) => x["bom-ref"].includes("mtc"))).toEqual([]);
    expect(stale.metadata.component.description).toContain("Not in it: the token section and the Merkle tree certificate section");
    expect(schemaErrors(stale)).toEqual([]);
  });

  it("is refused for a broken hierarchy", async () => {
    const h = await makeHierarchy(["ML-DSA-65", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("ca broken"), "intermediate-not-ca");
    expect(() => caCbom(h)).toThrow("the hierarchy was broken");
  });
});

describe("the CBOM of what /pgp made", () => {
  const seen: Uint8Array[] = [];
  const created = Date.UTC(2026, 11, 3, 12) / 1000;
  const keyRandom = seeded("pgp keys", seen);
  const keys = { alice: makeCompositeKey(keyRandom, created), bob: makeCompositeKey(keyRandom, created), carol: makeCompositeKey(keyRandom, created) };
  const run = runPgp(seeded("pgp run", seen), "Testing\n", created, null, keys);
  const bom = pgpCbom(run, AT, seeded("serial"));
  const rows = Object.fromEntries(inventoryRows(bom).map((r) => [r.name, r]));
  const dep = (ref: string) => bom.dependencies.find((d) => d.ref === ref)!;

  it("passes the CycloneDX 1.7.2 schema and the checks a schema cannot make, and carries no secret of the run", () => {
    exportBom("pgp", bom);
    const secrets = [...Object.values(run.sent).filter((v) => v.length !== run.sent.message.length), ...seen,
      ...[keys.alice, keys.bob, keys.carol].flatMap((k) => [k.primary.secret, k.sub.secret])];
    expect([...schemaErrors(bom), ...problems(bom), ...namingProblems(bom), ...secretsIn(bom, secrets)]).toEqual([]);
  });

  it("names RFC 9980's two composites as combiners of their parts, and each other algorithm by the registry", () => {
    expect(Object.keys(rows).sort()).toEqual(["AES-256-KW", "AES-256-OCB", "Ed25519", "HKDF-SHA-256", "HMAC-SHA-256", "ML-DSA-65",
      "ML-DSA-65+Ed25519", "ML-KEM-768", "ML-KEM-768+X25519", "SHA-256", "SHA3-256", "x25519"]);
    expect(dep("algorithm/ML-DSA-65+Ed25519").dependsOn).toEqual(["algorithm/ML-DSA-65", "algorithm/Ed25519", "algorithm/SHA-256"]);
    expect(dep("algorithm/ML-KEM-768+X25519").dependsOn).toEqual(["algorithm/ML-KEM-768", "algorithm/x25519", "algorithm/SHA3-256"]);
    expect(dep("algorithm/HKDF-SHA-256").dependsOn).toEqual(["algorithm/HMAC-SHA-256"]);
    const ocb = bom.components.find((c) => c["bom-ref"] === "algorithm/AES-256-OCB")!.cryptoProperties!.algorithmProperties!;
    expect(ocb).toMatchObject({ primitive: "ae", algorithmFamily: "AES", parameterSetIdentifier: "256", mode: "other" });
  });

  it("gives ML-DSA-65 and ML-KEM-768 category 3, Ed25519 and X25519 0, and says what was done in this tab and by whom", () => {
    expect([rows["ML-DSA-65"].category, rows["ML-KEM-768"].category, rows["Ed25519"].category, rows["x25519"].category]).toEqual([3, 3, 0, 0]);
    for (const n of ["ML-DSA-65+Ed25519", "ML-KEM-768+X25519", "SHA3-256", "AES-256-OCB", "AES-256-KW"]) expect(rows[n].category, n).toBeUndefined();
    expect(rows["ML-DSA-65+Ed25519"].functions).toEqual(["keygen", "sign", "verify"]);
    expect(rows["ML-KEM-768+X25519"].functions).toEqual(["keygen", "encapsulate", "decapsulate"]);
    expect(rows["SHA3-256"].functions).toEqual(["digest"]);
    expect(rows["AES-256-OCB"].functions).toEqual(["encrypt", "decrypt"]);
    expect(rows["ML-DSA-65+Ed25519"].implementedBy).toEqual(["this page's own code"]);
    const ciphers = `@noble/ciphers ${__NOBLE_VERSIONS__["@noble/ciphers"]}`;
    expect(rows["AES-256-OCB"].implementedBy).toEqual(["this page's own code", ciphers]);
    expect(rows["AES-256-KW"].implementedBy).toEqual([ciphers]);
    expect(bom.components.filter((c) => c.type === "library").map((l) => l.name)).toEqual(["post-quantum", "curves", "hashes", "ciphers"]);
  });

  it("gives each of the four keys its key ID and its version 6 fingerprint, and puts them in the OpenPGP protocol", () => {
    const material = bom.components.filter((c) => c.cryptoProperties?.assetType === "related-crypto-material");
    expect(material.map((c) => c.name)).toEqual(["ML-DSA-65+Ed25519 public key of Alice's primary key", "ML-KEM-768+X25519 public key of Alice's subkey",
      "ML-DSA-65+Ed25519 public key of Bob's primary key", "ML-KEM-768+X25519 public key of Bob's subkey"]);
    const fingerprints = [run.alice.primary, run.alice.sub, run.bob.primary, run.bob.sub].map((h) => h.fingerprint);
    material.forEach((c, i) => {
      const m = c.cryptoProperties!.relatedCryptoMaterialProperties!;
      // RFC 9580 section 5.5.4: a v6 fingerprint is SHA-256 of 0x9B, the four-octet length and the key packet's body.
      expect(m.fingerprint).toEqual({ alg: "SHA-256", content: hex(fingerprints[i]) });
      expect(m.id).toBe(hex(fingerprints[i].subarray(0, 8)));
    });
    expect(JSON.stringify(bom)).not.toContain(hex(keys.carol.primary.fingerprint));
    const openpgp = bom.components.find((c) => c["bom-ref"] === "protocol/openpgp")!.cryptoProperties!.protocolProperties!;
    expect(openpgp.type).toBe("other");
    expect(openpgp.relatedCryptographicAssets.filter((r) => r.type === "publicKey").map((r) => r.ref))
      .toEqual(["public-key/alice-primary", "public-key/alice-subkey", "public-key/bob-primary", "public-key/bob-subkey"]);
    expect(bom.metadata.component.description).toContain("Not in it: Carol's key");
  });

  it.each(PGP_TAMPERS.map((t) => [t.id] as const))("is refused for a run broken by %s", (tamper) => {
    expect(() => pgpCbom(runPgp(seeded(`pgp ${tamper}`), "Testing\n", created, tamper, keys), AT, seeded("serial")))
      .toThrow("the run was broken");
  });
});

describe("the CBOM of what /dnssec made", () => {
  const NOW = Date.UTC(2026, 11, 4, 12) / 1000;
  const runs = new Map<AlgorithmNumber, { run: DnssecRun; seen: Uint8Array[] }>();
  const NAME: Record<AlgorithmNumber, string> = { 8: "RSA-PKCS1-1.5-SHA-256-2048", 13: "ECDSA-P-256-SHA-256", 15: "Ed25519", 18: "ML-DSA-44" };

  beforeAll(async () => {
    for (const a of ALGORITHM_NUMBERS) {
      const seen: Uint8Array[] = [];
      const keys = await makeZoneKeys(a, seeded(`dnssec keys ${a}`, seen));
      runs.set(a, { run: await runDnssec({ keys, now: NOW, random: seeded(`dnssec run ${a}`, seen) }), seen });
    }
  });

  it.each(ALGORITHM_NUMBERS.map((a) => [a] as const))(
    "algorithm %i: passes the CycloneDX 1.7.2 schema and the checks a schema cannot make, and carries no secret of the run", (a) => {
      const { run, seen } = runs.get(a)!;
      const bom = dnssecCbom(run, AT, seeded("serial"));
      exportBom(`dnssec_${a}`, bom);
      expect([...schemaErrors(bom), ...problems(bom), ...namingProblems(bom), ...secretsIn(bom, seen)]).toEqual([]);
    });

  it.each(ALGORITHM_NUMBERS.map((a) => [a] as const))(
    "algorithm %i: names the signing algorithm by the registry, with its category, and SHA-256 as the DS's digest", (a) => {
      const bom = dnssecCbom(runs.get(a)!.run, AT, seeded("serial"));
      const rows = Object.fromEntries(inventoryRows(bom).map((r) => [r.name, r]));
      expect(Object.keys(rows).sort()).toEqual([NAME[a], "SHA-256"].sort());
      expect(rows[NAME[a]].category).toBe(a === 18 ? 2 : 0);
      expect(rows[NAME[a]].functions).toEqual(["keygen", "sign", "verify"]);
      expect(rows["SHA-256"].functions).toEqual(["digest"]);
      const signing = bom.components.find((c) => c.name === NAME[a])!;
      expect(signing.description).toContain(`DNSSEC algorithm ${a}, ${DNSSEC_ALGORITHMS[a].mnemonic}`);
      expect(bom.components.find((c) => c.name === "SHA-256")!.description).toContain("the DS digest of the key-signing key");
      expect(rows[NAME[a]].implementedBy).toEqual(a === 8 ? ["this page's own code", "Web Crypto API"]
        : [a === 18 ? `@noble/post-quantum ${__NOBLE_VERSIONS__["@noble/post-quantum"]}` : `@noble/curves ${__NOBLE_VERSIONS__["@noble/curves"]}`]);
    });

  it("gives the KSK and the ZSK their key tags and SHA-256 DS digests, the KSK's the DS the validator trusts, in the DNSSEC protocol", () => {
    const run = runs.get(18)!.run;
    const bom = dnssecCbom(run, AT, seeded("serial"));
    const material = bom.components.filter((c) => c.cryptoProperties?.assetType === "related-crypto-material");
    expect(material.map((c) => c.name)).toEqual(["ML-DSA-44 public key of the key-signing key (flags 257) of lab.example.",
      "ML-DSA-44 public key of the zone-signing key (flags 256) of lab.example."]);
    const [ksk, zsk] = material.map((c) => c.cryptoProperties!.relatedCryptoMaterialProperties!);
    expect([ksk.id, zsk.id]).toEqual([`${run.zone.kskTag}`, `${run.zone.zskTag}`]);
    expect(ksk.fingerprint).toEqual({ alg: "SHA-256", content: hex(run.anchor.digest) });
    expect(zsk.fingerprint.content).toBe(hex(dsDigest(run.origin, rdataWire(run.zone.zsk))));
    const dnssec = bom.components.find((c) => c["bom-ref"] === "protocol/dnssec")!.cryptoProperties!.protocolProperties!;
    expect(dnssec.type).toBe("other");
    expect(dnssec.relatedCryptographicAssets.map((r) => r.ref)).toEqual(["algorithm/ML-DSA-44", "algorithm/SHA-256", "public-key/ksk",
      "public-key/zsk"]);
    expect(bom.metadata.component.description).toContain("a model, not a resolver");
  });

  it.each(DNSSEC_TAMPERS.map((t) => [t.id] as const))("is refused for a zone broken by %s", async (tamper) => {
    const run = await runDnssec({ keys: runs.get(13)!.run.zone.keys, now: NOW, tamper, random: seeded(`dnssec ${tamper}`) });
    expect(() => dnssecCbom(run, AT, seeded("serial"))).toThrow("the run was broken");
  });

  it.each(ALGORITHM_NUMBERS.map((a) => [a] as const))(
    "algorithm %i with NSEC3: passes the schema and the checks, and names SHA-1 in its one role, NSEC3's hash of owner names", async (a) => {
      const { run: nsec } = runs.get(a)!;
      const seen: Uint8Array[] = [];
      const run = await runDnssec({ keys: nsec.zone.keys, now: NOW, random: seeded(`dnssec nsec3 ${a}`, seen), denial: NSEC3_DEFAULT });
      const bom = dnssecCbom(run, AT, seeded("serial"));
      exportBom(`dnssec_nsec3_${a}`, bom);
      expect([...schemaErrors(bom), ...problems(bom), ...namingProblems(bom), ...secretsIn(bom, [...runs.get(a)!.seen, ...seen])]).toEqual([]);
      const rows = Object.fromEntries(inventoryRows(bom).map((r) => [r.name, r]));
      expect(Object.keys(rows).sort()).toEqual([NAME[a], "SHA-1", "SHA-256"].sort());
      expect(rows["SHA-1"]).toMatchObject({ primitive: "hash", category: undefined, functions: ["digest"],
        implementedBy: [`@noble/hashes ${__NOBLE_VERSIONS__["@noble/hashes"]}`] });
      const sha1 = bom.components.find((c) => c.name === "SHA-1")!;
      expect(sha1.cryptoProperties!.algorithmProperties!.algorithmFamily).toBe("SHA-1");
      expect(sha1.cryptoProperties!.oid).toBe("1.3.14.3.2.26");
      expect(sha1.description).toBe("SHA-1 as NSEC3's hash of owner names, NSEC3 hash algorithm 1 (RFC 5155 section 5): each name of the "
        + "zone hashed with a salt of 0 octets and 0 extra iterations, the hashes the NSEC3 chain's owner names; not a signature and not "
        + "the DS's digest");
      // SHA-256 keeps its role as the DS's digest.
      expect(bom.components.find((c) => c.name === "SHA-256")!.description).toContain("the DS digest of the key-signing key");
      const dnssec = bom.components.find((c) => c["bom-ref"] === "protocol/dnssec")!;
      expect(dnssec.cryptoProperties!.protocolProperties!.relatedCryptographicAssets.map((r) => r.ref)).toEqual([`algorithm/${NAME[a]}`,
        "algorithm/SHA-256", "algorithm/SHA-1", "public-key/ksk", "public-key/zsk"]);
      expect(dnssec.description).toContain("RFC 5155: an NSEC3PARAM at the apex and NSEC3 records through the names' SHA-1 hashes (salt empty, "
        + "0 iterations)");
      expect(bom.metadata.component.description).toContain(`with algorithm ${a} and NSEC3, and validated it from its DS`);
    });

  it("with NSEC3's Opt-Out flag, says the NXDOMAIN is insecure, and a salt's octets in SHA-1's role", async () => {
    const denial: Denial = { kind: "nsec3", iterations: 0, salt: Uint8Array.of(0xaa, 0xbb, 0xcc, 0xdd), optOut: true };
    const run = await runDnssec({ keys: runs.get(15)!.run.zone.keys, now: NOW, random: seeded("dnssec opt-out"), denial });
    expect(run.validation.verdicts.nxdomain).toBe("insecure");
    const bom = dnssecCbom(run, AT, seeded("serial"));
    expect([...schemaErrors(bom), ...problems(bom), ...namingProblems(bom)]).toEqual([]);
    expect(bom.components.find((c) => c["bom-ref"] === "protocol/dnssec")!.description).toContain("(salt of 4 octets, 0 iterations, the "
      + "Opt-Out flag set, so the NXDOMAIN is insecure (RFC 5155 section 9.2))");
    expect(bom.components.find((c) => c.name === "SHA-1")!.description).toContain("with a salt of 4 octets and 0 extra iterations");
  });
});

describe("the serial number", () => {
  it("is a version 4 UUID as an urn:uuid:", () => {
    for (let i = 0; i < 20; i++) expect(uuidUrn(seeded(`u${i}`))).toMatch(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  });
});

describe("a BOM the schema must refuse", () => {
  const bom = () => JSON.parse(JSON.stringify(tlsCbom(runHandshake("x25519", makeMlDsaChain("ML-DSA-44", "ML-DSA-44", AT, seeded("m")),
    seeded("r")), makeMlDsaChain("ML-DSA-44", "ML-DSA-44", AT, seeded("m")), AT, seeded("s")))) as Cbom;
  const alg = (b: Cbom) => b.components.find((c) => c.cryptoProperties?.assetType === "algorithm") as CdxComponent;

  it("is refused for an asset type, a category, a curve or a serial number that is not the specification's", () => {
    const a = bom();
    (alg(a).cryptoProperties as { assetType: string }).assetType = "algorithms";
    expect(schemaErrors(a).length).toBeGreaterThan(0);
    const b = bom();
    (alg(b).cryptoProperties!.algorithmProperties as { nistQuantumSecurityLevel: unknown }).nistQuantumSecurityLevel = "3";
    expect(schemaErrors(b).length).toBeGreaterThan(0);
    const c = bom();
    alg(c).cryptoProperties!.algorithmProperties!.ellipticCurve = "other/Curve25520";
    expect(schemaErrors(c).length).toBeGreaterThan(0);
    const d = bom();
    d.serialNumber = "urn:uuid:not-a-uuid";
    expect(schemaErrors(d).length).toBeGreaterThan(0);
    expect(schemaErrors(bom())).toEqual([]);
  });

  it("and the checks beyond the schema see a dangling reference and a secret", () => {
    const a = bom();
    a.dependencies[1].dependsOn = ["algorithm/nothing"];
    expect(problems(a)).toContain("dependencies refers to algorithm/nothing, which is not in the BOM");
    const b = bom();
    const s = new Uint8Array(32).fill(7);
    b.metadata.component.description = `leaked ${hex(s)}`;
    expect(secretsIn(b, [s]).length).toBe(1);
  });
});
