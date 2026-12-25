/**
 * The steps of one ACME exchange on `/ca`, from the run's own record (`runAcme`): the client
 * holds its account key; each HTTP exchange is one arrow from the client to the ACME server,
 * labelled with the resource and the status that came back; the server's own steps follow the
 * exchanges that change its state (the account registered, http-01 checked, the certificate
 * issued, the account key changed, the certificate revoked); the client's checks of the chain
 * follow the certificate, and its checks of the key change follow its request with the old key,
 * which the server must refuse. A refused request ends the run there, but a badNonce answer,
 * after which the client sends the same request again with the fresh nonce (RFC 8555 section
 * 6.5), and the request the client sent to see refused. A renewal (RFC 9773) adds the window the server
 * suggests, the time the client picks in it, and a second order, which names the certificate it replaces.
 *
 * The side panel lights a cell only where the run reached it: the account key at the client
 * alone (the server holds its public half in the account), the account and the authorization
 * at the server, the certificate at the server once issued and at the client once its checks
 * pass, the revocation at the server, and the new certificate of a renewal as the first one.
 */
import { ACME_CHECK, ACME_CLIENT_CHECK, PROBLEM, type AcmeRun, type AcmeStep } from "../pki/acme";
import { REASON } from "../pki/crl";
import type { JoseCheck } from "../pki/jose";
import type { ReplayStep } from "./replay";

export const ACME_LANES = [
  { id: "client", label: "ACME client" },
  { id: "server", label: "ACME server" },
] as const;

/** The dashed box: what checks the same code elsewhere. */
export const ACME_CI = {
  title: "Checked in CI, not on this run",
  lines: ["RFC 9964's ML-DSA JOSE examples,", "byte for byte (unit tests, 4.4h.35)", "RFC 7515's ES256 example (4.4h.36)",
    "Pebble 2.10.3 serves this client", "(job enterprise-pki, 4.4h.39)",
    "lego 5.10.3 is served by this server", "(job enterprise-pki, 4.4h.40)",
    "Pebble and lego: key change and", "revocation (4.4h.76, 4.4h.77),", "renewal (4.4h.117, 4.4h.118)"],
} as const;

export const ACME_ROWS = [
  { id: "key", label: "Account key" },
  { id: "account", label: "Account" },
  { id: "authz", label: "Authorization" },
  { id: "certificate", label: "The certificate" },
  { id: "revocation", label: "Revocation" },
  { id: "renewal", label: "The renewal" },
] as const;

const SAYS: Record<string, string> = {
  directory: "GET the directory: the URLs of new-nonce, new-account and new-order",
  "new-nonce": "HEAD new-nonce: a fresh nonce comes back in Replay-Nonce",
  "new-account": "POST new-account, signed with the account key, the public key itself in jwk",
  "new-order": "POST new-order for the identifier, signed with the account key that kid names",
  authz: "POST-as-GET the authorization: its http-01 challenge and the challenge's token",
  chall: "POST the challenge: the key authorization waits at the client's well-known path",
  order: "POST-as-GET the order, for its status",
  finalize: "POST finalize with the CSR, its subjectAltName the identifier, signed with the certificate key",
  cert: "POST-as-GET the certificate chain, the end entity's certificate and the issuing CA's",
  "key-change": "POST key-change, signed with the account key: its payload an inner JWS signed with the new key, the new key in jwk, naming the account and its old key",
  acct: "POST-as-GET the account, signed with the account key that kid names",
  "renewal-info": "GET renewalInfo with the certificate's identifier, its authority key identifier and serial number (RFC 9773 section 4.1), unsigned",
  "revoke-cert": "POST revoke-cert with the certificate and a reason, signed with the account key (kid) or the certificate's own key (jwk)",
};

const CHAIN_CHECKS: readonly string[] = [ACME_CLIENT_CHECK.chain, ACME_CLIENT_CHECK.key, ACME_CLIENT_CHECK.names];

/** The client's checks as one step: passing, or the first that fails, ending the replay. */
function clientStep(checks: JoseCheck[], what: string, lights: string[], about: string): ReplayStep {
  const failed = checks.filter((c) => !c.ok);
  return { label: failed.length ? `✕ ${failed[0].name}` : `✓ ${checks.length} checks`, actor: "client",
    lights: failed.length ? [] : lights, check: { name: what, ok: !failed.length },
    text: failed.length ? `The client's check fails: ${failed.map((c) => c.name).join("; ")}.` : `The client checks ${about}: ${checks.map((c) => c.name).join("; ")}.`,
    ...(failed.length ? { failure: { message: what, from: "server", by: "client", alert: failed[0].name, why: failed[0].detail } } : {}) };
}

const label = (s: AcmeStep) => `${s.method === "POST" ? "" : `${s.method} `}${s.resource}`;

export function acmeSteps(run: AcmeRun, accountAlg: string): ReplayStep[] {
  const steps: ReplayStep[] = [{ label: `${accountAlg} account key`, actor: "client", lights: ["key:client"],
    text: `The client holds its account key, ${accountAlg === "ES256" ? "an ES256 key (P-256, RFC 7518)" : `an ${accountAlg} key (an AKP key, RFC 9964)`}; it never leaves the client.` }];

  const utc = (d: Date) => `${d.toISOString().slice(0, 19)}Z`;
  /** How many certificates the client has fetched, and windows it has read, by this step. */
  let certs = 0;
  let windows = 0;
  for (const [i, s] of run.steps.entries()) {
    const renews = s.resource === "new-order" && certs > 0;
    const says = renews ? "POST new-order again, its replaces the identifier of the certificate it replaces (RFC 9773 section 5)"
      : s.refusalExpected ? "POST-as-GET the account again, signed with the old key, to see it refused" : SAYS[s.resource] ?? s.resource;
    steps.push({ label: label(s), lights: [], message: { from: "client", to: "server", name: label(s), detail: `${s.sent ? `${s.sent} B, ` : ""}${s.status}` },
      text: `${says}; the server answers ${s.status}.` });
    if (s.problem && s.refusalExpected) {
      const type = s.problem.type.replace(PROBLEM, "");
      steps.push({ label: "old key refused", actor: "server", lights: [], check: { name: type, ok: true },
        text: `The server refuses the old key: ${type}, ${s.problem.detail}. This is the answer the client asked for.` });
      const rolled = run.clientChecks.filter((c) => c.name === ACME_CLIENT_CHECK.newKey || c.name === ACME_CLIENT_CHECK.oldKey);
      const step = clientStep(rolled, "key change checks", [], "the key change");
      steps.push(step);
      if (step.failure) return steps;
      continue;
    }
    if (s.problem) {
      const type = s.problem.type.replace(PROBLEM, "");
      // Sent again when the next exchange is the same request: the client's answer to badNonce.
      const retried = type === "badNonce" && run.steps[i + 1]?.resource === s.resource;
      steps.push({ label: `✕ ${type}`, actor: "server", lights: [], check: { name: type, ok: false },
        text: `The server refuses it: ${type}, ${s.problem.detail}.${retried ? " The client sends it again with the nonce the answer carried." : ""}`,
        ...(retried ? {} : { failure: { message: label(s), from: "client", by: "server", alert: type, why: s.problem.detail } }) });
      if (!retried) return steps;
      continue;
    }
    if (s.resource === "renewal-info") {
      const w = run.windows[windows++];
      if (!w) {
        steps.push(clientStep(run.clientChecks.filter((c) => c.on === s.resource && !c.ok), "renewal window", [], "the window"));
        return steps;
      }
      steps.push({ label: w.revoked ? "a window in the past" : "a window to renew in", actor: "server", lights: [],
        text: `The server suggests renewing from ${utc(w.start)} to ${utc(w.end)}${w.revoked ? ", in the past: the certificate is revoked" : ""}`
          + `${w.retryAfter ? `, and asks to be asked again in ${w.retryAfter} seconds` : ""}.` });
      if (windows === run.windows.length && run.renewal) {
        const { picked, orderedAt } = run.renewal;
        steps.push({ label: orderedAt ? picked < w.askedAt ? "renews at once" : "waits until then" : "a time to come", actor: "client", lights: [],
          text: `The client picks ${utc(picked)}, a uniform random time in the window${!orderedAt ? ", and has not reached it"
            : picked < w.askedAt ? ": it is past, so the client renews at once" : ", and orders then"} (RFC 9773 section 4.2).` });
      }
    }
    if (renews) {
      steps.push({ label: "certificate replaced", actor: "server", lights: [], check: { name: "replaces", ok: true },
        text: "The server finds the certificate among those it issued, to this account, for a name of this order and replaced by no other order, and names it in the order." });
    }
    if (s.resource === "new-account") {
      steps.push({ label: "account registered", actor: "server", lights: ["account:server"],
        text: "The server keeps the account under its URL, with the account key's public half; later requests name it in kid." });
    }
    if (s.resource === "chall") {
      if (run.stop?.resource === "chall") {
        steps.push({ label: `✕ ${run.stop.problem}`, actor: "server", lights: [], check: { name: run.stop.problem, ok: false },
          text: `The server reads the well-known path and finds another key authorization: ${run.stop.problem}. The order is invalid.`,
          failure: { message: label(s), from: "client", by: "server", alert: run.stop.problem, why: run.stop.detail } });
        return steps;
      }
      steps.push({ label: "http-01 checked", actor: "server", lights: ["authz:server"], check: { name: "http-01", ok: true },
        text: "The server reads http://<identifier>/.well-known/acme-challenge/<token>: the token and the account key's thumbprint. The authorization is valid." });
    }
    if (s.resource === "finalize") {
      steps.push({ label: "certificate issued", actor: "server", lights: [certs ? "renewal:server" : "certificate:server"],
        text: `${run.checks.some((c) => c.name === ACME_CHECK.caa) ? "The CAA records allow it (RFC 8659). " : ""}The issuing CA signs the certificate: the CSR's ML-DSA key, keyUsage digitalSignature, its subjectAltName the identifier.` });
    }
    if (s.resource === "cert") {
      const nth = CHAIN_CHECKS.length * certs++;
      const step = clientStep(run.clientChecks.filter((c) => CHAIN_CHECKS.includes(c.name)).slice(nth, nth + CHAIN_CHECKS.length), "cert",
        [nth ? "renewal:client" : "certificate:client"], "the chain");
      steps.push(step);
      if (step.failure) return steps;
    }
    if (s.resource === "key-change") {
      steps.push({ label: "account key changed", actor: "server", lights: [], check: { name: "key change", ok: true },
        text: "The server checks the inner JWS, signed with the new key, and its account and oldKey (RFC 8555 section 7.3.5), and keeps the new key's public half in the account: the old key no longer signs for it." });
    }
    if (s.resource === "revoke-cert") {
      steps.push({ label: "certificate revoked", actor: "server", lights: ["revocation:server"],
        text: `The server finds the certificate among those it issued, checks the reason against its policy and that the signer may revoke it (RFC 8555 section 7.6), and marks it revoked${run.revoked === "certificate" ? ", the request signed with the certificate's own key" : ""}: the issuing CA's next CRL lists it.` });
    }
  }
  return steps;
}

/**
 * What a run came to, in one paragraph for the page: refused before the certificate, or after it (the key change or the
 * revocation refused), or finished, with the checks counted and, of the server's, the one the client asked to see fail.
 */
export function acmeOutcome(run: AcmeRun, identifier = "lab.example"): string {
  if (run.stop && !run.chain) return `The server refused the ${run.stop.resource} request: ${run.stop.problem}, ${run.stop.detail}. No certificate reached the client.`;
  if (run.stop) {
    const renewing = run.stop.resource === "renewal-info" || !!run.renewal;
    const after = renewing ? run.renewal?.chain ? " The first renewal stands." : " Nothing replaces the certificate."
      : run.stop.resource === "key-change" ? " The account keeps its key."
      : run.revoked ? " The first revocation stands." : " The certificate is not revoked.";
    return `The client got the certificate for ${identifier}, then the server refused the ${run.renewal ? "renewal's " : ""}${run.stop.resource} request: ${run.stop.problem}, ${run.stop.detail}.${after}`;
  }
  const failed = run.checks.filter((c) => !c.ok);
  const asked = run.steps.some((s) => s.refusalExpected) && failed.length === 1 && failed[0].on === "acct";
  const clientFailed = run.clientChecks.filter((c) => !c.ok);
  const server = !failed.length ? "all passing" : asked ? "all passing but the one the client asked to see fail, its request signed with the old key"
    : `${failed.length} failing`;
  const reason = run.revokedReason === undefined ? "" : `, reason ${REASON[run.revokedReason] ?? run.revokedReason}`;
  return `The client got the certificate for ${identifier}: ${run.steps.length} HTTP exchanges, ${run.checks.length} checks at the server, ${server}, `
    + `and ${run.clientChecks.length} at the client, ${clientFailed.length ? `${clientFailed.length} failing` : "all passing"}`
    + `${run.nonceRetries ? "; a used nonce was refused once and sent again fresh" : ""}.`
    + `${run.rolledOver ? " The account then changed to a new key: the server takes it, and the old one no longer." : ""}`
    + `${run.revoked ? ` Then the certificate was revoked, the request signed with ${run.revoked === "certificate" ? "its own key" : "the account key"}${reason}.` : ""}${renewed(run)}`;
}

/** What the renewal came to (RFC 9773): the last window, the time picked in it, and whether the client has a new certificate. */
function renewed(run: AcmeRun): string {
  const w = run.windows[run.windows.length - 1];
  if (!w || !run.renewal) return "";
  const { picked, orderedAt, chain } = run.renewal;
  const minute = (d: Date) => `${d.toISOString().slice(0, 16).replace("T", " ")} UTC`;
  const when = `${minute(w.start)} to ${minute(w.end)}`;
  if (w.revoked) return ` The server then put the renewal window in the past, ${when}, and the client renewed at once${chain ? ": it has a certificate that replaces the revoked one" : ""}.`;
  return ` The server suggested renewing it from ${when}; the client picked ${minute(picked)}${chain && orderedAt ? ", waited, and has the certificate that replaces it" : ""}.`;
}
