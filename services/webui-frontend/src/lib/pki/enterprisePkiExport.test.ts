/**
 * What /ca makes, and RFC 10073's own samples, written out for the tools of the CI job
 * `enterprise-pki`, Bouncy Castle 1.87 so far.
 *
 * With PKI_EXPORT_DIR set, this writes under enterprise-pki/ what tools/enterprise-pki/CaAgrees.java
 * reads:
 * - hierarchies/<case>-<i>-<tier>.pem and -request.pem, <case>-crl.pem (the issuing CA's CRL),
 *   and cases.tsv naming each case, how
 *   it was broken (if it was), the tier /ca names for that, when it was made, and the
 *   algorithm of each tier from the root down:
 *   - ML-DSA alone (ML-DSA-87, -65, -65, -44), good and broken in each of the ten ways /ca
 *     breaks a hierarchy or its CRL;
 *   - the page's default, a composite at every tier, the same eleven ways;
 *   - nine hierarchies that rotate the eighteen composites through the tiers, so that every
 *     composite signs at least one certificate and one request;
 * - appendix-e/: the 21 samples of RFC 10073 Appendix E, each a self-signed certificate with
 *   a signature over the appendix's message without a context and one with its context, and
 *   samples.tsv naming them;
 * - cmp/: CMP exchanges of an ML-KEM certificate, as /ca runs them, for tools/enterprise-pki/CmpAgrees.java:
 *   <case>-cr.der, -cp.der, -certConf.der and -pkiconf.der (the messages the exchange got to),
 *   -ee-kem.der (the end entity's ML-KEM private key, its seed, RFC 9935), -certificate.pem (the
 *   certificate the end entity recovered), -ee.pem and -ca.pem (the two parties' signature
 *   certificates), and cases.tsv naming each case, how it was broken, its ML-KEM set, the issuing
 *   CA's algorithm, where it stopped and its messages; and -envelope.der, the certificate's EnvelopedData of the cp
 *   as a CMS ContentInfo, for OpenSSL 4.1.1's cms (tools/enterprise-pki/openssl41_cms_agrees.py):
 *   - each ML-KEM set with four issuing CAs: ML-DSA-65, which names no hash (certConf's hash is
 *     SHA-512, named in hashAlg), and composites whose pre-hash is SHA-512 (the page's default),
 *     SHA-256 and SHAKE256 (Ed448), certConf's hash with no hashAlg;
 *   - ML-DSA alone, ML-KEM-768, broken in each of the seven ways /ca breaks the exchange.
 * - rfc9936/: RFC 9936 Appendix C's AuthEnvelopedData (cms.der), Bob's private key (bob-key.der) and what he reads
 *   (plaintext.txt), for OpenSSL 4.1.1's cms.
 * - rfc9881/: RFC 9881 Appendix C's ML-DSA examples, for rcgen and rustls-webpki (tools/webpki-rcgen): each set's
 *   private key in the seed, expanded and both forms (<set>-<form>.der, C.1), its public key (<set>-public.der, C.2)
 *   and its self-signed certificate (<set>-certificate.der, C.3), and the three keys of C.4 that are wrong on purpose
 *   (inconsistent-1.der to -3.der).
 * - may/: three EnvelopedData /ca makes with the KDFs and key wraps RFC 9936 section 2.1 lets an implementation support
 *   beside the mandatory ones -- ML-KEM-1024 with HKDF-SHA384 and AES-256 key wrap with padding (the CNSA 2.0 S/MIME
 *   profile's choice), ML-KEM-768 with HKDF-SHA512 and AES-256 key wrap, ML-KEM-512 with HKDF-SHA384 and AES-128 key
 *   wrap with padding -- each with its recipient's key (<set>-key.der, the seed form) and content (<set>.txt), and
 *   cases.tsv naming the set, the KDF and the wrap, for OpenSSL 4.1.1's cms and .NET 11.
 * Each case is first checked by /ca itself, as hierarchy.test.ts does. Without PKI_EXPORT_DIR
 * the file is skipped: hierarchy.test.ts already makes and checks these hierarchies.
 */
import { appendFileSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ALGORITHMS } from "./build";
import { CMP_TAMPERS, readCp, readPkiMessage, runCmp, type CmpRun } from "./cmp";
import { context, fromBase64, oid, seq, toPem } from "./der";
import {
  checkPath, COMPOSITE_DEFAULT, expectedHierarchyFailure, HIERARCHY_TAMPERS, makeHierarchy, makeMlDsaHierarchy, TIERS,
  type Hierarchy, type HierarchyTamperId,
} from "./hierarchy";
import { ML_KEM_SETS, ML_KEM_BY_NAME, mlKemPrivateKeyInfo, type MlKemSetName } from "./mlkemKeys";
import { CMS_OID } from "./oids";
import { envelopedData, kemRecipientInfo, type KdfHash } from "./cms";
import { sha1 } from "@noble/hashes/legacy.js";
import { APPENDIX_E } from "./vectors/rfc10073Appendices";
import { EXAMPLE as RFC9936_EXAMPLE } from "./vectors/rfc9936AppendixC";
import { CERTIFICATES as RFC9881_CERTIFICATES, INCONSISTENT as RFC9881_INCONSISTENT, PRIVATE_KEYS as RFC9881_KEYS,
  PUBLIC_KEYS as RFC9881_PUBLIC_KEYS, type MlDsaSetName } from "./vectors/rfc9881AppendixC";

const OUT = process.env.PKI_EXPORT_DIR;
const DIR = OUT ? join(OUT, "enterprise-pki") : "";
const AT = new Date(Date.UTC(2026, 10, 29, 12));
const LATER = new Date(AT.getTime() + 86_400_000);
const ML_DSA = ["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"] as const;
const CASES = [["good", undefined], ...HIERARCHY_TAMPERS.map((t) => [t.id, t.id])] as [string, HierarchyTamperId | undefined][];
const fileTier = (tier: string) => tier.replace(" ", "-");

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`enterprise-pki/${label}/${n++}`), { dkLen: len });
}

/** The issuing CA of each CMP case, at tier 2 of a hierarchy whose other tiers are the page's default composites. */
const CMP_ISSUERS: [string, string][] = [
  ["ml-dsa", "ML-DSA-65"],
  ["default", COMPOSITE_DEFAULT[2]],
  ["sha256", "id-MLDSA44-ECDSA-P256-SHA256"],
  ["ed448", "id-MLDSA87-Ed448-SHAKE256"],
];

async function cmpHierarchy(issuer: string): Promise<Hierarchy> {
  if (issuer === "ML-DSA-65") return makeMlDsaHierarchy(ML_DSA, AT, seeded("cmp hierarchy ml-dsa"));
  const algs = [...COMPOSITE_DEFAULT];
  algs[2] = issuer;
  return makeHierarchy(algs, AT, seeded(`cmp hierarchy ${issuer}`));
}

function writeCmp(label: string, h: Hierarchy, run: CmpRun) {
  const d = join(DIR, "cmp");
  for (const m of run.messages) writeFileSync(join(d, `${label}-${m.name}.der`), m.der);
  writeFileSync(join(d, `${label}-ee-kem.der`), mlKemPrivateKeyInfo(run.set, "seed", run.keySeed));
  if (run.certificate) writeFileSync(join(d, `${label}-certificate.pem`), toPem("CERTIFICATE", run.certificate));
  writeFileSync(join(d, `${label}-ee.pem`), toPem("CERTIFICATE", h.tiers[3].der!));
  writeFileSync(join(d, `${label}-ca.pem`), toPem("CERTIFICATE", h.tiers[2].der!));
  // The certificate's EnvelopedData, as the cp carries it, in a CMS ContentInfo for tools that read CMS (row 4.4h.32).
  const cp = run.messages.find((m) => m.name === "cp");
  const envelope = cp && readCp(readPkiMessage(cp.der).body).envelopedData;
  if (envelope) writeFileSync(join(d, `${label}-envelope.der`), seq(oid(CMS_OID.envelopedData), context(0, envelope)));
  appendFileSync(join(d, "cases.tsv"), [label, run.tamper ?? "-", run.set.name, h.tiers[2].party.alg.name,
    run.stop ? `${run.stop.by}/${run.stop.on}` : "-", run.messages.map((m) => m.name).join(",")].join("\t") + "\n");
}

const failing = (h: Hierarchy) => checkPath(h, LATER).flatMap((r) =>
  [...r.request, ...r.checks].filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}`));

/** /ca's own verdict first: nothing fails a good one, and a broken one fails the one check it names. */
function expectOwnVerdict(h: Hierarchy, t?: HierarchyTamperId) {
  const tamper = HIERARCHY_TAMPERS.find((x) => x.id === t);
  expect(failing(h)).toEqual(tamper ? expectedHierarchyFailure(h, tamper.id).map((n) => `${tamper.tier}: ${n}`) : []);
}

function write(label: string, h: Hierarchy, algs: readonly string[]) {
  h.tiers.forEach((tier, i) => {
    const stem = join(DIR, "hierarchies", `${label}-${i}-${fileTier(TIERS[i])}`);
    if (tier.der) writeFileSync(`${stem}.pem`, toPem("CERTIFICATE", tier.der));
    if (tier.request) writeFileSync(`${stem}-request.pem`, toPem("CERTIFICATE REQUEST", tier.request));
  });
  if (h.crl) writeFileSync(join(DIR, "hierarchies", `${label}-crl.pem`), toPem("X509 CRL", h.crl.der));
  const tamper = HIERARCHY_TAMPERS.find((x) => x.id === h.broken);
  appendFileSync(join(DIR, "cases.tsv"),
    [label, h.broken ?? "-", tamper ? fileTier(tamper.tier) : "-", h.madeAt.getTime(), algs.join(",")].join("\t") + "\n");
}

describe.skipIf(!OUT)("what /ca makes, and RFC 10073's samples, written out for the enterprise-pki job", () => {
  beforeAll(() => {
    rmSync(DIR, { recursive: true, force: true });
    mkdirSync(join(DIR, "hierarchies"), { recursive: true });
    mkdirSync(join(DIR, "appendix-e"), { recursive: true });
    mkdirSync(join(DIR, "cmp"), { recursive: true });
  });

  it.each(CASES)("ML-DSA alone, %s", (label, t) => {
    const h = makeMlDsaHierarchy(ML_DSA, AT, seeded(`ml-dsa ${label}`), t);
    expectOwnVerdict(h, t);
    write(`ml-dsa-${label}`, h, ML_DSA);
  });

  it.each(CASES)("the page's default, composites, %s", async (label, t) => {
    const h = await makeHierarchy(COMPOSITE_DEFAULT, AT, seeded(`default ${label}`), t);
    expectOwnVerdict(h, t);
    write(`default-${label}`, h, COMPOSITE_DEFAULT);
  }, 60_000);

  it("nine hierarchies rotate the eighteen composites through the tiers, each signing a certificate and a request", async () => {
    const composites = ALGORITHMS.filter((a) => a.kind === "composite").map((a) => a.name);
    expect(composites).toHaveLength(18);
    const signsACertificate = new Set<string>();
    const signsARequest = new Set<string>();
    for (let k = 0; k < composites.length; k += 2) {
      const algs = TIERS.map((_, i) => composites[(k + i * 5) % composites.length]);
      const h = await makeHierarchy(algs, AT, seeded(`rotation ${k}`));
      expectOwnVerdict(h);
      algs.slice(0, 3).forEach((a) => signsACertificate.add(a));
      algs.slice(1).forEach((a) => signsARequest.add(a));
      write(`rotation-${k}`, h, algs);
    }
    expect([signsACertificate.size, signsARequest.size]).toEqual([18, 18]);
  }, 300_000);

  it("the 21 samples of RFC 10073 Appendix E, with the message and the context", () => {
    expect(APPENDIX_E.tests).toHaveLength(21);
    const e = join(DIR, "appendix-e");
    writeFileSync(join(e, "m.bin"), fromBase64(APPENDIX_E.m));
    writeFileSync(join(e, "ctx.bin"), fromBase64(APPENDIX_E.ctx));
    for (const t of APPENDIX_E.tests) {
      writeFileSync(join(e, `${t.tcId}.pem`), toPem("CERTIFICATE", fromBase64(t.x5c)));
      writeFileSync(join(e, `${t.tcId}.s`), fromBase64(t.s));
      writeFileSync(join(e, `${t.tcId}.s-ctx`), fromBase64(t.sWithContext));
    }
    writeFileSync(join(e, "samples.tsv"), APPENDIX_E.tests.map((t) => t.tcId).join("\n") + "\n");
  });

  it("three envelopes with the KDFs and key wraps RFC 9936 lets an implementation support, their keys and contents", () => {
    const m = join(DIR, "may");
    mkdirSync(m, { recursive: true });
    const cases: [MlKemSetName, KdfHash, string][] = [
      ["ML-KEM-1024", "SHA-384", CMS_OID.aes256WrapPad], ["ML-KEM-768", "SHA-512", CMS_OID.aes256Wrap], ["ML-KEM-512", "SHA-384", CMS_OID.aes128WrapPad],
    ];
    for (const [name, kdf, wrapOid] of cases) {
      const set = ML_KEM_BY_NAME[name];
      const random = seeded(`may ${name}`);
      const seed = random(64);
      const { publicKey } = set.impl.keygen(seed);
      const cek = random(32);
      const content = new TextEncoder().encode(`made by /ca for ${name} with HKDF-${kdf}`);
      const { recipientInfo } = kemRecipientInfo({ set, publicKey, keyId: sha1(publicKey) }, cek, { kdf, wrapOid, message: random(32) });
      writeFileSync(join(m, `${name}.der`), envelopedData([recipientInfo], CMS_OID.data, content, cek, random(16)));
      writeFileSync(join(m, `${name}-key.der`), mlKemPrivateKeyInfo(set, "seed", seed));
      writeFileSync(join(m, `${name}.txt`), content);
      appendFileSync(join(m, "cases.tsv"), [name, kdf, wrapOid].join("\t") + "\n");
    }
  });

  it("RFC 9881 Appendix C's ML-DSA keys in their three forms, public keys and certificates, and C.4's three wrong keys", () => {
    const r = join(DIR, "rfc9881");
    mkdirSync(r, { recursive: true });
    for (const set of Object.keys(RFC9881_KEYS) as MlDsaSetName[]) {
      for (const form of ["seed", "expanded", "both"] as const) writeFileSync(join(r, `${set}-${form}.der`), fromBase64(RFC9881_KEYS[set][form]));
      writeFileSync(join(r, `${set}-public.der`), fromBase64(RFC9881_PUBLIC_KEYS[set]));
      writeFileSync(join(r, `${set}-certificate.der`), fromBase64(RFC9881_CERTIFICATES[set]));
    }
    RFC9881_INCONSISTENT.forEach((k, i) => writeFileSync(join(r, `inconsistent-${i + 1}.der`), fromBase64(k)));
  });

  it("RFC 9936 Appendix C's example, Bob's key and what he reads", () => {
    const r = join(DIR, "rfc9936");
    mkdirSync(r, { recursive: true });
    writeFileSync(join(r, "cms.der"), fromBase64(RFC9936_EXAMPLE.cms));
    writeFileSync(join(r, "bob-key.der"), fromBase64(RFC9936_EXAMPLE.privateKey));
    writeFileSync(join(r, "plaintext.txt"), RFC9936_EXAMPLE.plaintext);
  });

  it.each(CMP_ISSUERS)("CMP, issued by %s, each ML-KEM set: every check passes and the CA publishes", async (label, issuer) => {
    const h = await cmpHierarchy(issuer);
    expectOwnVerdict(h);
    for (const set of ML_KEM_SETS) {
      const run = await runCmp(h, set, seeded(`cmp ${label} ${set.name}`), new Date(h.madeAt.getTime() + 60_000));
      expect([run.checks.filter((c) => !c.ok).map((c) => c.name), run.published]).toEqual([[], true]);
      writeCmp(`${label}-${set.name}`, h, run);
    }
  }, 120_000);

  it.each(CMP_TAMPERS.map((t) => [t.id, t] as const))("CMP broken: %s stops the party and message it names", async (id, t) => {
    const h = await cmpHierarchy("ML-DSA-65");
    const run = await runCmp(h, ML_KEM_BY_NAME["ML-KEM-768"], seeded(`cmp broken ${id}`), new Date(h.madeAt.getTime() + 60_000), id);
    expect([run.stop?.by, run.stop?.on, run.published]).toEqual([t.stops, t.on, false]);
    writeCmp(`broken-${id}`, h, run);
  }, 60_000);
});
