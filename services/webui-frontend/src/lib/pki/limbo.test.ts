/**
 * x509-limbo (C2SP/x509-limbo, Apache-2.0) through /ca's path checks (checklist row 4.4h.30): the testcases of its
 * limbo.json at a fixed commit, each case whose result rests on what the lab checks run through checkCertificatePath,
 * the function /ca checks its own hierarchy with. limbo.json is 41.8 MB and is not committed: the CI job `frontend`
 * fetches it from that commit, this file checks its SHA-256, and LIMBO_JSON names it. Without LIMBO_JSON the file is
 * skipped. With LIMBO_RESULT set, the results are written there in limbo's own result format.
 *
 * A case is run when its result rests on what the lab checks: signatures, names chaining, key identifiers, validity,
 * basic constraints, path length, key usage, extended key usage, and revocation from a CRL. It is skipped, with the
 * reason, when it rests on what the lab does not process (name constraints, certificate policies, the subject
 * alternative names a peer name is matched against, a limit on the chain's depth), on the Web PKI's profile rather
 * than RFC 5280's, on a real site's chain, or on building a path among several candidate issuers.
 *
 * The harness builds the one path it can: from the peer certificate up, each issuer the one certificate, trusted or
 * not, whose subject is the issuer name (and whose subjectKeyIdentifier is the authorityKeyIdentifier, where both are
 * present), until a trusted one; a case where a step has several candidates is skipped. The path, root first, goes to
 * checkCertificatePath with every CRL the case holds, and the peer certificate's extended key usage to allowsPurpose,
 * the check /tls's server makes of a client's, with the purpose of the case's kind: serverAuth to validate a server,
 * clientAuth a client. The lab's result is SUCCESS when every check passes but the CA
 * practice of a validity inside the issuer's, which is not a rule of RFC 5280 and is not counted here; FAILURE
 * otherwise, and when a certificate cannot be read. A case with no validation time is validated at the commit's time,
 * so the result does not move with the clock.
 *
 * Where the lab's result is not limbo's, the case is in DIFFERENCES with the reason. The count of each kind is
 * pinned, so a change in the lab's checks, or of the pinned file, shows here first.
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { authorityKeyId, subjectKeyId } from "./build";
import { readCrl, type CertList } from "./crl";
import { equalBytes, pemBlocks } from "./der";
import { CHECK, checkCertificatePath } from "./hierarchy";
import { ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH } from "./oids";
import { allowsPurpose, nameText, readCertificate, type Certificate } from "./x509";

/** The commit of C2SP/x509-limbo whose limbo.json is read: the head of its main from 2026-11-17 to 2026-12-02 at least. */
export const LIMBO_COMMIT = "b12423782a88abead01141fa6582254e3eb49e74";
export const LIMBO_SHA256 = "56799cefd65fc9e0bdb9cb0f97fce6734533b45df3de4fc17fdc7b7b79654fca";
const COMMIT_TIME = new Date("2026-11-17T15:57:29Z");

const LIMBO = process.env.LIMBO_JSON;

interface Testcase {
  id: string;
  features: string[] | null;
  description: string;
  validation_kind: "SERVER" | "CLIENT";
  trusted_certs: string[];
  untrusted_intermediates: string[];
  peer_certificate: string;
  validation_time: string | null;
  crls: string[] | null;
  expected_result: "SUCCESS" | "FAILURE";
}

type Actual = "SUCCESS" | "FAILURE" | "SKIPPED";
interface Verdict {
  actual: Actual;
  context: string;
  /** The short name of the reason a skipped case is skipped. */
  skip?: string;
}

const has = (t: Testcase, feature: string) => (t.features ?? []).includes(feature);
const tally_ = (xs: string[]) => xs.reduce<Record<string, number>>((t, x) => ({ ...t, [x]: (t[x] ?? 0) + 1 }), {});

/** Each kind of case the lab does not decide, a short name for it, and why; the first that applies is the reason given. */
const OUT_OF_SCOPE: [string, (t: Testcase) => boolean, string][] = [
  ["BetterTLS", (t) => t.id.startsWith("bettertls::"), "BetterTLS: name constraints and the names a peer is matched against, which the lab does not process"],
  ["a real site", (t) => t.id.startsWith("online::"), "a real site's chain, which rests on the Web PKI's rules"],
  ["Web PKI", (t) => t.id.startsWith("webpki::"), "the Web PKI's profile (the CA/Browser Forum's requirements and its relying parties' rules), not RFC 5280's"],
  ["name constraints", (t) => t.id.includes("::nc::") || has(t, "name-constraint-dn") || t.id.startsWith("cve::cve-2025-61727"),
    "name constraints, which the lab does not process"],
  ["policies", (t) => t.id.includes("::pc::") || has(t, "has-policy-constraints"), "certificate policies, which the lab does not process"],
  ["peer names", (t) => t.id.includes("::san::") || t.id.endsWith("-wrong-san"),
    "the subject alternative names a peer name is matched against, which the lab does not process"],
  ["chain depth", (t) => has(t, "max-chain-depth"), "a limit on the chain's depth, which the lab does not take"],
  ["path building", (t) => t.id.startsWith("pathological::") || has(t, "denial-of-service") || t.id === "cve::cve-2024-0567",
    "building a path among several candidate issuers, which the lab does not do"],
  ["trusted peer", (t) => t.trusted_certs.includes(t.peer_certificate), "the peer certificate is itself trusted, and the lab's path is a root above an end entity"],
];

const describeCert = (c: Certificate) => nameText(c.subject) || "an empty subject";

/** The one path from `peer` up to a trusted certificate, root first; or why there is none, or several. */
function buildPath(peer: Certificate, trusted: Certificate[], intermediates: Certificate[]):
  { path: Certificate[] } | { none: string } | { several: string } {
  const pool: Certificate[] = [];
  for (const c of [...trusted, ...intermediates]) if (!pool.some((p) => equalBytes(p.raw, c.raw))) pool.push(c);
  const isTrusted = (c: Certificate) => trusted.some((x) => equalBytes(x.raw, c.raw));
  const path = [peer];
  for (let cur = peer; path.length <= 16;) {
    let candidates = pool.filter((c) => !equalBytes(c.raw, cur.raw) && equalBytes(c.subject.raw, cur.issuer.raw));
    const aki = authorityKeyId(cur);
    if (aki) {
      const keyed = candidates.filter((c) => {
        const ski = subjectKeyId(c);
        return !!ski && equalBytes(ski, aki);
      });
      if (keyed.length) candidates = keyed;
    }
    if (!candidates.length) return { none: `no trusted or untrusted certificate is the issuer of ${describeCert(cur)}` };
    if (candidates.length > 1) return { several: `${candidates.length} certificates could be the issuer of ${describeCert(cur)}` };
    cur = candidates[0];
    path.push(cur);
    if (isTrusted(cur)) return { path: path.reverse() };
  }
  return { several: "no trusted certificate within 16 steps" };
}

/** The lab's result for `t`. */
function decide(t: Testcase): Verdict {
  const out = OUT_OF_SCOPE.find(([, applies]) => applies(t));
  if (out) return { actual: "SKIPPED", context: out[2], skip: out[0] };
  let peer: Certificate, trusted: Certificate[], intermediates: Certificate[], crls: CertList[];
  try {
    const read = (pem: string) => readCertificate(pemBlocks(pem, "CERTIFICATE")[0]);
    peer = read(t.peer_certificate);
    trusted = t.trusted_certs.map(read);
    intermediates = t.untrusted_intermediates.map(read);
  } catch (e) {
    return { actual: "FAILURE", context: `a certificate the lab cannot read: ${(e as Error).message}` };
  }
  try {
    crls = (t.crls ?? []).map((pem) => readCrl(pemBlocks(pem, "X509 CRL")[0]));
  } catch (e) {
    return { actual: "FAILURE", context: `a CRL the lab cannot read: ${(e as Error).message}` };
  }
  let built;
  try {
    built = buildPath(peer, trusted, intermediates);
  } catch (e) {
    return { actual: "FAILURE", context: `a key identifier the lab cannot read: ${(e as Error).message}` };
  }
  if ("several" in built) {
    return { actual: "SKIPPED", context: `building a path among several candidate issuers, which the lab does not do: ${built.several}`, skip: "path building" };
  }
  if ("none" in built) return { actual: "FAILURE", context: built.none };
  const at = t.validation_time ? new Date(t.validation_time) : COMMIT_TIME;
  let reports;
  try {
    reports = checkCertificatePath(built.path, at, { crls: crls.map((list) => ({ list })) });
  } catch (e) {
    return { actual: "FAILURE", context: `the checks stop: ${(e as Error).message}` };
  }
  const failed = reports.flatMap((checks, i) => checks.filter((c) => !c.ok && c.name !== CHECK.within)
    .map((c) => `${i === 0 ? "root" : i === reports.length - 1 ? "end entity" : `CA ${i}`}: ${c.name} (${c.detail})`));
  const purpose = allowsPurpose(peer, t.validation_kind === "SERVER" ? ID_KP_SERVER_AUTH : ID_KP_CLIENT_AUTH);
  if (!purpose.ok) failed.push(`end entity: ${purpose.detail}`);
  return failed.length ? { actual: "FAILURE", context: failed.join("; ") } : { actual: "SUCCESS", context: `${built.path.length} certificates, every check passed` };
}

/**
 * Where the lab's result is not limbo's, and why: a rule of RFC 5280 the lab does not check yet, or one it checks more
 * strictly than limbo, for what the lab is (a CA of its own, whose trust anchor is a self-signed root).
 */
const DIFFERENCES: Record<string, string> = {
  "crl::structure::crl-duplicate-revoked-serial": "a CRL that lists one serial twice: RFC 5280 does not forbid it (the case cites the CA/Browser "
    + "Forum's servercert issue 589), and the lab's CRL checks are RFC 5280's",
  "pathlen::validation-ignores-pathlen-in-leaf": "a leaf with cA TRUE: the lab holds the last certificate of its path to not being a CA, as its "
    + "end entity, which RFC 5280 does not require of the target certificate",
  "rfc5280::ca-as-leaf": "a leaf with cA TRUE: the lab holds the last certificate of its path to not being a CA, as its end entity, which "
    + "RFC 5280 does not require of the target certificate",
  "rfc5280::root-and-intermediate-swapped": "a trusted intermediate: the lab's trust anchor is a self-signed root, checked as a certificate, "
    + "while RFC 5280 section 6.1.1 (d) takes only a trust anchor's name and key",
};

describe.skipIf(!LIMBO)("x509-limbo through /ca's path checks", () => {
  const bytes = LIMBO ? readFileSync(LIMBO) : new Uint8Array();
  const cases: Testcase[] = LIMBO ? JSON.parse(new TextDecoder().decode(bytes)).testcases : [];
  const verdicts = new Map(cases.map((t) => [t.id, decide(t)]));

  it("reads the limbo.json of the pinned commit", () => {
    expect(createHash("sha256").update(bytes).digest("hex")).toBe(LIMBO_SHA256);
    expect(cases.length).toBe(9807);
  });

  it("writes the results in limbo's result format, if asked", () => {
    const out = process.env.LIMBO_RESULT;
    if (!out) return;
    writeFileSync(out, JSON.stringify({
      version: 1,
      harness: `pqc-qkd-HybridNetwork /ca path checks (checkCertificatePath), limbo ${LIMBO_COMMIT.slice(0, 8)}`,
      results: cases.map((t) => ({ id: t.id, actual_result: verdicts.get(t.id)!.actual, context: verdicts.get(t.id)!.context })),
    }, null, 1));
  });

  it("runs 84 cases and skips the rest, each for its reason", () => {
    const tally: Record<string, number> = {};
    for (const v of verdicts.values()) {
      const key = v.actual === "SKIPPED" ? v.skip! : "run";
      tally[key] = (tally[key] ?? 0) + 1;
    }
    expect(tally).toEqual({
      run: 84, BetterTLS: 9572, "a real site": 14, "Web PKI": 56, "name constraints": 57, policies: 1,
      "peer names": 5, "chain depth": 5, "path building": 12, "trusted peer": 1,
    });
    const run = cases.filter((t) => verdicts.get(t.id)!.actual !== "SKIPPED");
    expect(tally_(run.map((t) => verdicts.get(t.id)!.actual))).toEqual({ SUCCESS: 26, FAILURE: 58 });
    expect(tally_(run.map((t) => t.expected_result))).toEqual({ SUCCESS: 28, FAILURE: 56 });
  });

  it("agrees with limbo on every case it runs, but the ones in DIFFERENCES, each for its reason", () => {
    const disagree = cases.filter((t) => verdicts.get(t.id)!.actual !== "SKIPPED" && verdicts.get(t.id)!.actual !== t.expected_result)
      .map((t) => t.id);
    expect(disagree.sort()).toEqual(Object.keys(DIFFERENCES).sort());
  });
});
