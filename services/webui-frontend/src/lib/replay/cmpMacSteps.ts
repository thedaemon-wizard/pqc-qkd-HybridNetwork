/**
 * The steps of /ca's MAC-protected CMP exchange (lib/pki/cmpMac.ts), from the run's own record (`runCmpMac`): what
 * each party holds before the first message, the shared secret and no certificate; the end entity's new ML-DSA key;
 * each message between the end entity and the issuing CA; after each, its recipient's checks, as one step; and the
 * run stopping where a party could not go on. A request whose header or protection the CA refuses is answered with
 * an error message it signs, which the end entity reads and stops at; one whose proof of possession fails is answered
 * with an ip that rejects.
 *
 * The side panel lights a cell only where the run reached it: the shared secret at both parties from the start; the
 * new private key at the end entity alone; the certificate at the CA when it issues it and at the end entity when its
 * checks of ip pass; the root as a trust anchor at the end entity then, and never before; and publication at the CA
 * alone, after certConf.
 */
import { CMP_MAC_CHECK, type CmpMacRun, type MacMessageName } from "../pki/cmpMac";
import type { ReplayStep } from "./replay";

export const CMP_MAC_LANES = [
  { id: "end entity", label: "End entity" },
  { id: "issuing CA", label: "Issuing CA" },
] as const;

/** The dashed box: what checks the same code elsewhere. */
export const CMP_MAC_CI = {
  title: "Checked in CI, not on this run",
  lines: ["PBMAC1 is Node's PBKDF2 and HMAC", "(unit tests, 4.4h.100)", "Bouncy Castle 1.87 verifies these", "messages, and these checks read its",
    "own (job enterprise-pki, 4.4h.102)", "OpenSSL 4.1.1's cmp -secret sends", "PasswordBasedMac: refused (4.4h.103)"],
} as const;

export const CMP_MAC_ROWS = [
  { id: "secret", label: "Shared secret" },
  { id: "key", label: "ML-DSA private key" },
  { id: "certificate", label: "The certificate" },
  { id: "anchor", label: "Root, trusted" },
  { id: "published", label: "Published" },
] as const;

const SAYS: Record<MacMessageName, string> = {
  ir: "ir asks for a first certificate for the new key, with proof of possession by its signature over the certReq, protected with PBMAC1 from the shared secret",
  ip: "ip returns the certificate in the clear, with the root in caPubs and the two CA certificates between in extraCerts, protected with PBMAC1, the request's parameters kept",
  certConf: "certConf returns the certificate's hash, protected with PBMAC1",
  pkiconf: "pkiconf acknowledges it, protected with PBMAC1",
  error: "error says why the CA does not take the request; the CA signs it, as RFC 9810 section 5.3.21 has a CA sign an error",
};

/** A short name for a failed check, for the figure. */
function short(name: string): string {
  if (name === CMP_MAC_CHECK.mac) return "MAC does not verify";
  if (name === CMP_MAC_CHECK.algorithm) return "not PBMAC1";
  if (name === CMP_MAC_CHECK.parameters) return "parameters refused";
  if (name === CMP_MAC_CHECK.reference) return "unknown reference";
  if (name === CMP_MAC_CHECK.pop) return "proof of possession";
  if (name === CMP_MAC_CHECK.accepted) return "rejected";
  return name.length > 26 ? `${name.slice(0, 25)}…` : name;
}

export function cmpMacSteps(run: CmpMacRun): ReplayStep[] {
  const steps: ReplayStep[] = [];
  steps.push({ label: "secret, out of band", actor: "issuing CA", lights: ["secret:end entity", "secret:issuing CA"],
    text: "Before any message, the CA has given the end entity a reference number and a secret, out of band; on this page both are "
      + "published lab values. The end entity holds no certificate and no trust anchor." });
  steps.push({ label: `${run.set} key pair`, actor: "end entity", lights: ["key:end entity"],
    text: `The end entity makes an ${run.set} key pair; the private key stays with it.` });

  for (const [i, m] of run.messages.entries()) {
    const to = m.from === "end entity" ? "issuing CA" : "end entity";
    const rejects = m.name === "ip" && !!run.stop && run.stop.on === "ir";
    if (m.name === "ip" && !rejects) {
      steps.push({ label: "certificate issued", actor: "issuing CA", lights: ["certificate:issuing CA"],
        text: `The issuing CA issues the certificate (digitalSignature alone) for the ${run.set} key. It does not publish it yet.` });
    }
    if (m.name === "pkiconf") {
      steps.push({ label: "published", actor: "issuing CA", lights: ["published:issuing CA"],
        text: "The certificate's hash is the hash of the certificate the CA issued: the end entity took it, and the CA may publish it." });
    }
    steps.push({ label: m.name, lights: [], message: { from: m.from, to, name: m.name, detail: `${m.der.length} B` },
      text: rejects ? "ip rejects the request, without a certificate, protected with PBMAC1 (RFC 9483 section 3.6.2)." : `${SAYS[m.name]}.` });

    const made = run.checks.filter((c) => c.on === m.name && c.by === to);
    const failed = made.filter((c) => !c.ok);
    if (failed.length) {
      steps.push({ label: `✕ ${short(failed[0].name)}`, actor: to, lights: [], check: { name: failed[0].name, ok: false },
        text: `The ${to} stops at the ${m.name}: ${failed.map((c) => c.name).join("; ")}.`,
        failure: { message: m.name, from: m.from, by: to, alert: failed[0].name, why: failed[0].detail } });
      // The CA answers a request it refuses; after anything else the run is over.
      if (!run.messages[i + 1] || m.name !== "ir") return steps;
      continue;
    }
    if (m.name === "error") {
      steps.push({ label: `✓ ${made.length} checks`, actor: to, lights: [], check: { name: "error checks", ok: true },
        text: `The end entity reads the error: all ${made.length} checks pass. It has no trust anchor to tell whose signature this is, and stops either way.` });
      return steps;
    }
    const extra = m.name === "ip" ? ["certificate:end entity", "anchor:end entity"] : [];
    const took = m.name === "ip" ? ", takes the certificate and trusts the root caPubs carried, which the MAC covers" : "";
    steps.push({ label: `✓ ${made.length} checks`, actor: to, lights: extra, check: { name: `${m.name} checks`, ok: true },
      text: `The ${to} checks the ${m.name}${took}: all ${made.length} checks pass.` });
  }
  return steps;
}
