/**
 * The steps of one ACME exchange on `/ca`, from the run's own record (`runAcme`): the client
 * holds its account key; each HTTP exchange is one arrow from the client to the ACME server,
 * labelled with the resource and the status that came back; the server's own steps follow the
 * exchanges that change its state (the account registered, http-01 checked, the certificate
 * issued); and the client's checks of the chain end a finished run. A refused request ends the
 * run there, but a badNonce answer, after which the client sends the same request again with the
 * fresh nonce (RFC 8555 section 6.5).
 *
 * The side panel lights a cell only where the run reached it: the account key at the client
 * alone (the server holds its public half in the account), the account and the authorization
 * at the server, and the certificate at the server once issued and at the client once its
 * checks pass.
 */
import { ACME_CLIENT_CHECK, PROBLEM, type AcmeRun, type AcmeStep } from "../pki/acme";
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
    "lego 5.8.2 is served by this server", "(job enterprise-pki, 4.4h.40)"],
} as const;

export const ACME_ROWS = [
  { id: "key", label: "Account key" },
  { id: "account", label: "Account" },
  { id: "authz", label: "Authorization" },
  { id: "certificate", label: "The certificate" },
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
};

const label = (s: AcmeStep) => `${s.method === "POST" ? "" : `${s.method} `}${s.resource}`;

export function acmeSteps(run: AcmeRun, accountAlg: string): ReplayStep[] {
  const steps: ReplayStep[] = [{ label: `${accountAlg} account key`, actor: "client", lights: ["key:client"],
    text: `The client holds its account key, ${accountAlg === "ES256" ? "an ES256 key (P-256, RFC 7518)" : `an ${accountAlg} key (an AKP key, RFC 9964)`}; it never leaves the client.` }];

  for (const [i, s] of run.steps.entries()) {
    steps.push({ label: label(s), lights: [], message: { from: "client", to: "server", name: label(s), detail: `${s.sent ? `${s.sent} B, ` : ""}${s.status}` },
      text: `${SAYS[s.resource] ?? s.resource}; the server answers ${s.status}.` });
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
      steps.push({ label: "certificate issued", actor: "server", lights: ["certificate:server"],
        text: "The issuing CA signs the certificate: the CSR's ML-DSA key, keyUsage digitalSignature, its subjectAltName the identifier." });
    }
  }
  if (run.stop) return steps;
  const failed = run.clientChecks.filter((c) => !c.ok);
  steps.push({ label: failed.length ? `✕ ${failed[0].name}` : `✓ ${run.clientChecks.length} checks`, actor: "client",
    lights: failed.length ? [] : ["certificate:client"], check: { name: "certificate checks", ok: !failed.length },
    text: failed.length ? `The client's check fails: ${failed.map((c) => c.name).join("; ")}.`
      : `The client checks the chain: ${Object.values(ACME_CLIENT_CHECK).join("; ")}.`,
    ...(failed.length ? { failure: { message: "cert", from: "server", by: "client", alert: failed[0].name, why: failed[0].detail } } : {}) });
  return steps;
}
