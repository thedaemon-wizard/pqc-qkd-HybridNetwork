/**
 * Certification Authority Authorization (CAA, RFC 8659) with the two parameters of RFC 8657, accounturi and
 * validationmethods, which tie a domain's permission to one account of the CA and to the ways it may prove control. The
 * model of the ACME server (`acme.ts`) checks the records before it issues.
 *
 * It covers the property tags a request for a name that is no wildcard needs: issue; issuewild, which RFC 8659 section 4.3
 * has such a request ignore; and iodef, which restricts no issuance. The records come from whoever calls: nothing here
 * makes a DNS query, so nothing is authenticated by DNSSEC, without which RFC 8657 section 5.6 has the two parameters add no
 * security against an attacker in the middle of all of the CA's validation attempts.
 */

/** One CAA resource record's data (RFC 8659 section 4.1). */
export interface CaaRecord { flags: number; tag: string; value: string }

/** What a CA knows of a request when it checks the records: its own issuer domain name, the account's URL, the method. */
export interface CaaRequest { issuer: string; accountUri: string; method: string }

export interface CaaVerdict { ok: boolean; detail: string }

/** Bit 0 of the flags, the most significant: the issuer critical flag (RFC 8659 section 4.1). */
const CRITICAL = 0x80;
const KNOWN_TAGS: readonly string[] = ["issue", "issuewild", "iodef"];

/** A record in the presentation form of RFC 8659 section 4.1.1, its value a quoted character-string (RFC 1035 section 5.1). */
export function presentCaa(owner: string, r: CaaRecord): string {
  return `${owner}. IN CAA ${r.flags} ${r.tag} "${r.value.replace(/["\\]/g, "\\$&")}"`;
}

/** The relevant record set (RFC 8659 section 3): the first one found climbing from the name towards the root. */
export function relevantCaa(name: string, records: (name: string) => readonly CaaRecord[]): readonly CaaRecord[] {
  const labels = name.split(".");
  for (let i = 0; i < labels.length; i++) {
    const found = records(labels.slice(i).join("."));
    if (found.length) return found;
  }
  return [];
}

const LABEL = "[a-z0-9]([a-z0-9-]*[a-z0-9])?";
const ISSUER = new RegExp(`^(${LABEL}(\\.${LABEL})*)?$`, "i");
const PARAMETER = new RegExp(`^(${LABEL})[ \\t]*=[ \\t]*([\\x21-\\x3a\\x3c-\\x7e]*)$`, "i");
const trim = (s: string) => s.replace(/^[ \t]+|[ \t]+$/g, "");

/** An issue property's value by the grammar of RFC 8659 section 4.2, or undefined for one that does not follow it. */
export function readIssueValue(value: string): { issuer: string; parameters: [string, string][] } | undefined {
  const [issuer, ...rest] = value.split(";").map(trim);
  if (!ISSUER.test(issuer)) return undefined;
  if (rest.length === 1 && rest[0] === "") return { issuer, parameters: [] };
  const parameters = rest.map((p) => PARAMETER.exec(p));
  return parameters.every((m) => m) ? { issuer, parameters: parameters.map((m) => [m![1], m![3]]) } : undefined;
}

/** Why an issue property does not authorize the request, or undefined when it does. */
function refusal(value: string, req: CaaRequest): string | undefined {
  const v = readIssueValue(value);
  // Section 4.2: a value that does not follow the grammar is treated as one with an empty issuer domain name.
  if (!v) return "a value that does not follow the grammar, which names no CA";
  if (v.issuer.toLowerCase() !== req.issuer.toLowerCase()) return v.issuer ? `it names ${v.issuer}, not ${req.issuer}` : "it names no CA";
  // Neither RFC says how a parameter's tag compares. Ignoring "AccountURI" would drop the restriction its writer meant, so
  // it refuses, as Boulder's maintainers mean to (letsencrypt/boulder#8614).
  const miswritten = v.parameters.find(([t]) => t !== t.toLowerCase() && ["accounturi", "validationmethods"].includes(t.toLowerCase()));
  if (miswritten) return `${miswritten[0]} is not in lower case, as RFC 8657 writes it`;
  const all = (tag: string) => v.parameters.filter(([t]) => t === tag).map(([, x]) => x);
  // RFC 8657 section 3: more than one accounturi, or one the CA does not recognize, cannot be satisfied.
  const accounts = all("accounturi");
  if (accounts.length > 1) return "more than one accounturi";
  if (accounts.length && accounts[0] !== req.accountUri) return `accounturi is ${accounts[0]}, not this account`;
  // Section 4: a comma-separated list of labels. RFC 8657 leaves more than one validationmethods open; Boulder refuses it.
  const methods = all("validationmethods");
  if (methods.length > 1) return "more than one validationmethods";
  if (methods.length && !(/^[a-z0-9-]+(,[a-z0-9-]+)*$/i.test(methods[0]) && methods[0].split(",").includes(req.method))) {
    return `validationmethods is ${methods[0] || "empty"}, without ${req.method}`;
  }
  return undefined;
}

/**
 * Whether the relevant record set lets the CA issue for a name that is no wildcard: not when a property the CA does not
 * know is marked critical (RFC 8659 section 4.1); otherwise when no issue property is there, or when one authorizes it.
 */
export function checkCaa(relevant: readonly CaaRecord[], req: CaaRequest): CaaVerdict {
  const unknown = relevant.find((r) => r.flags & CRITICAL && !KNOWN_TAGS.includes(r.tag.toLowerCase()));
  if (unknown) return { ok: false, detail: `the property ${unknown.tag} is critical and this CA does not know it` };
  const issue = relevant.filter((r) => r.tag.toLowerCase() === "issue");
  if (!issue.length) return { ok: true, detail: relevant.length ? "no issue property" : "no CAA record" };
  const why = issue.map((r) => refusal(r.value, req));
  return why.includes(undefined) ? { ok: true, detail: `issue names ${req.issuer}, and its parameters hold for this account and ${req.method}` }
    : { ok: false, detail: why.join("; ") };
}

/** The issuer domain name of /ca's CA, which its ACME directory gives in caaIdentities (RFC 8555 section 7.1.1). */
export const CAA_ISSUER = "ca.lab.example";

/** The record a reader of /ca sets for lab.example: which CA, account and methods it names, and an unknown critical property beside it. */
export interface CaaChoice {
  issuer: "this" | "other";
  account: "this" | "other" | "any";
  methods: "http-01" | "dns-01" | "any";
  critical: boolean;
}

/** The choice as records, for the account at `accountUrl`. The critical property is RFC 8659 section 4.5's example, tbs. */
export function labCaa(c: CaaChoice, accountUrl: string): CaaRecord[] {
  const value = [c.issuer === "this" ? CAA_ISSUER : "other-ca.example",
    ...(c.account === "any" ? [] : [`accounturi=${c.account === "this" ? accountUrl : "https://acme.lab.example/acct/another"}`]),
    ...(c.methods === "any" ? [] : [`validationmethods=${c.methods}`])].join("; ");
  return [{ flags: 0, tag: "issue", value }, ...(c.critical ? [{ flags: CRITICAL, tag: "tbs", value: "Unknown" }] : [])];
}
