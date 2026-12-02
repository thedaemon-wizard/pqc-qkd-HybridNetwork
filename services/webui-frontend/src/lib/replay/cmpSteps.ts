/**
 * The steps of one CMP exchange on `/ca` (docs/lab-diagrams-design.md section 5), from the
 * run's own record (`runCmp`): the end entity makes its ML-KEM key; each message goes
 * between the end entity and the issuing CA; after each, its recipient's checks, as one
 * step; the run stops where a party could not go on. A request in a version the CA does
 * not support stops there too, and the error message the CA answers it with follows, with
 * the end entity's checks of it (RFC 9810 section 7).
 *
 * The side panel lights a cell only where the run reached it: the ML-KEM private key at
 * the end entity alone (the CA never has it), the certificate at the CA when it issues it
 * and at the end entity when it has decrypted it, proof of possession at the end entity
 * when it sends the certificate's hash and at the CA when the hash matches, and
 * publication at the CA alone, after certConf.
 */
import { CMP_CHECK, type CmpRun, type MessageName } from "../pki/cmp";
import { OPEN_STEP } from "../pki/cms";
import type { ReplayStep } from "./replay";

export const CMP_LANES = [
  { id: "end entity", label: "End entity" },
  { id: "issuing CA", label: "Issuing CA" },
] as const;

/** The dashed box: what checks the same code elsewhere, and what nothing checks yet. */
export const CMP_CI = {
  title: "Checked in CI, not on this run",
  lines: ["RFC 9936's KEMRecipientInfo,", "byte for byte (unit tests, 4.4h.9)", "RFC 9935's examples (4.4h.8)",
    "Bouncy Castle 1.87 reads the CMP", "messages (job enterprise-pki, 4.4h.13)",
    "These checks read the CMP messages", "Bouncy Castle makes (4.4h.17)",
    "OpenSSL 4.1.1's cmp client asks in", "cmp2000 and gets the error (4.4h.34)"],
} as const;

export const CMP_ROWS = [
  { id: "key", label: "ML-KEM private key" },
  { id: "certificate", label: "The certificate" },
  { id: "pop", label: "Proof of possession" },
  { id: "published", label: "Published" },
] as const;

const SAYS: Record<MessageName, string> = {
  cr: "cr asks for a certificate for the new key, with proof of possession by encrCert, protected with the end entity's signature",
  cp: "cp returns the certificate encrypted to the new key, protected with the CA's signature",
  certConf: "certConf returns the certificate's hash, with its signature's pre-hash (SHA-512 named in hashAlg for ML-DSA, which names none), protected with the end entity's signature",
  pkiconf: "pkiconf acknowledges it, protected with the CA's signature",
  error: "error answers that the request's version is not supported (unsupportedVersion), in cmp2021, protected with the CA's signature",
};

/** A short name for a failed check, for the figure. */
function short(name: string): string {
  if (name === CMP_CHECK.protection) return "protection";
  if (name === OPEN_STEP.unwrap) return "key does not unwrap";
  if (name === CMP_CHECK.certHash) return "certHash differs";
  return name.length > 26 ? `${name.slice(0, 25)}…` : name;
}

export function cmpSteps(run: CmpRun): ReplayStep[] {
  const steps: ReplayStep[] = [];
  steps.push({ label: `${run.set.name} key pair`, actor: "end entity", lights: ["key:end entity"],
    text: `The end entity makes an ${run.set.name} key pair; the private key stays with it.` });

  for (const [i, m] of run.messages.entries()) {
    const to = m.from === "end entity" ? "issuing CA" : "end entity";
    const lights = m.name === "certConf" ? ["pop:end entity"] : [];
    if (m.name === "cp") {
      steps.push({ label: "certificate issued", actor: "issuing CA", lights: ["certificate:issuing CA"],
        text: `The issuing CA issues the certificate (keyEncipherment alone) and encrypts it to the new key: ${run.set.name} `
          + "encapsulation, HKDF with SHA-256, AES key wrap, AES-CBC. It does not publish it yet." });
    }
    if (m.name === "pkiconf") {
      steps.push({ label: "published", actor: "issuing CA", lights: ["published:issuing CA"],
        text: "The certificate's hash is the hash of the certificate the CA issued: the end entity has proved it holds the key, and the CA may publish the certificate." });
    }
    steps.push({ label: m.name, lights, message: { from: m.from, to, name: m.name, detail: `${m.der.length} B` }, text: `${SAYS[m.name]}.` });

    const made = run.checks.filter((c) => c.on === m.name && c.by === to);
    const failed = made.filter((c) => !c.ok);
    if (failed.length) {
      steps.push({ label: `✕ ${short(failed[0].name)}`, actor: to, lights: [], check: { name: failed[0].name, ok: false },
        text: `The ${to} stops at the ${m.name}: ${failed.map((c) => c.name).join("; ")}.`,
        failure: { message: m.name, from: m.from, by: to, alert: failed[0].name, why: failed[0].detail } });
      if (run.messages[i + 1]?.name !== "error") return steps;
      continue;
    }
    if (m.name === "error") {
      steps.push({ label: `✓ ${made.length} checks`, actor: to, lights: [], check: { name: "error checks", ok: true },
        text: `The end entity checks the error: all ${made.length} checks pass. It stops here; RFC 9810 section 7 lets it retry `
          + "in cmp2021, the version the error names, and it does not." });
      return steps;
    }
    const opened = m.name === "cp" ? " and opens the certificate" : "";
    const extra = m.name === "cp" ? ["certificate:end entity"] : m.name === "certConf" ? ["pop:issuing CA"] : [];
    steps.push({ label: `✓ ${made.length} checks`, actor: to, lights: extra, check: { name: `${m.name} checks`, ok: true },
      text: `The ${to} checks the ${m.name}${opened}: all ${made.length} checks pass.` });
  }
  return steps;
}
