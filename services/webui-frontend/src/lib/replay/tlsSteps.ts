/**
 * The steps of one `/tls` handshake, from what the run recorded (docs/lab-diagrams-design.md
 * section 3).
 *
 * Only the run's own record decides what is drawn: the messages it sent, the client's
 * checks (and the server's, where it asked for the client's certificate) and the alert it
 * stopped with. A step lights a cell of the key schedule only where the run had to compute
 * it then: the server's shared secret when it answers, its handshake traffic secret when it
 * sends its Finished (made with it), the client's when its check of the CertificateVerify has
 * passed (`runHandshake` derives it there), and both ends' main secret when the handshake
 * finishes, or when the server refuses what the client sent to finish it. Where the run
 * stopped is read from the record too: an alert from the server before it sent anything is
 * about the ClientHello; one from the client before any check is about the ServerHello's key
 * share; one after the checks of either end is about the message whose check failed.
 */
import { CLIENT_CHECK } from "../tls/clientAuth";
import { secondShareText, type HandshakeResult, type Sent } from "../tls/handshake";
import { ecdhOf, HYBRIDS, isHybrid, sizesOf } from "../tls/hybrid";
import { readCertificateMessage } from "../tls/messages";
import type { ReplayStep } from "./replay";

export const TLS_LANES = [
  { id: "client", label: "Client" },
  { id: "server", label: "Server" },
] as const;

/** The rows of the key schedule beside the lanes, each lit at each end on its own. */
export const TLS_SCHEDULE_ROWS = [
  { id: "shared", label: "Shared secret" },
  { id: "handshake", label: "Handshake traffic secret" },
  { id: "main", label: "Main, traffic secrets" },
] as const;

/** The message each of the client's checks is about. */
const CHECKED: Record<string, string> = {
  "the certificate chains to the root the client trusts": "Certificate",
  "CertificateVerify verifies": "CertificateVerify",
  "the server's Finished is right": "Finished",
};

/** The client's message each of the server's checks is about, and what the figure calls the check. */
const CHECKED_OF_CLIENT: Record<string, { on: string; label: string }> = {
  [CLIENT_CHECK.empty]: { on: "Certificate", label: "empty Certificate" },
  [CLIENT_CHECK.chain]: { on: "Certificate", label: "Certificate" },
  [CLIENT_CHECK.purpose]: { on: "Certificate", label: "purpose: TLS client" },
  [CLIENT_CHECK.verify]: { on: "CertificateVerify", label: "CertificateVerify" },
  [CLIENT_CHECK.finished]: { on: "Finished", label: "Finished" },
};

const shareText = (s: Sent) =>
  s.share ? `${s.share.length} bytes, ${s.share.parts.map((p) => `${p.length} of ${p.name}`).join(", then ")}` : `${s.bytes.length} bytes`;

const SAYS: Record<string, string> = {
  EncryptedExtensions: "EncryptedExtensions, the first message under the handshake traffic keys.",
  Certificate: "Certificate: the server's end entity, issued under the root the client trusts.",
  CertificateVerify: "CertificateVerify: the server's ML-DSA signature over the transcript hash.",
  CertificateRequest: "CertificateRequest: the server asks for a certificate from the client, and lists the signature schemes it takes.",
};

const CLIENT_SAYS: Record<string, string> = {
  Certificate: "Certificate: the client's end entity, from its CA.",
  CertificateVerify: "CertificateVerify: the client's ML-DSA signature over the transcript hash, under the client's context string.",
  Finished: "Finished: the client's HMAC over the transcript with its handshake traffic secret.",
};

export function tlsSteps(run: HandshakeResult): ReplayStep[] {
  const steps: ReplayStep[] = [];
  const hybrid = isHybrid(run.group) ? HYBRIDS[run.group] : undefined;
  const ecdh = ecdhOf(run.group).name;
  const shared = sizesOf(run.group).sharedSecret;
  const stopped = (on: string, from: string): ReplayStep => {
    const a = run.alert!;
    return { label: `✕ ${a.alert}`, actor: a.from, lights: [],
      text: `The ${a.from} stops at the ${on} and sends ${a.alert}: ${a.why}.`,
      failure: { message: on, from, by: a.from, alert: a.alert, why: a.why } };
  };

  steps.push({ label: hybrid ? `${hybrid.kem.name} + ${ecdh} keys` : "X25519 key", actor: "client", lights: [],
    text: hybrid ? `The client makes an ${hybrid.kem.name} key pair and an ${ecdh} one.` : "The client makes an X25519 key pair." });

  const [clientHello, ...rest] = run.sent;
  steps.push({ label: "ClientHello", lights: [],
    message: { from: "client", to: "server", name: "ClientHello", detail: `key share ${clientHello.share?.length ?? "?"} B${clientHello.second ? " + x25519, 32 B" : ""}` },
    text: `ClientHello carries the client's key share: ${shareText(clientHello)}${secondShareText(clientHello)}.` });
  if (run.alert?.from === "server" && !rest.length) {
    steps.push(stopped("ClientHello", "client"));
    return steps;
  }

  steps.push({ label: `shared secret, ${shared} B`, actor: "server", lights: ["shared:server"],
    text: hybrid ? `The server encapsulates to the client's ${hybrid.kem.name} key and computes ${ecdh}: a ${shared}-byte shared secret.`
      : "The server computes X25519: a 32-byte shared secret." });

  for (const s of rest.filter((m) => m.from === "server")) {
    steps.push({ label: s.name, lights: [],
      message: { from: "server", to: "client", name: s.name, sealed: s.name === "ServerHello" ? undefined : "handshake", detail: s.share ? `key share ${s.share.length} B` : `${s.bytes.length} B` },
      text: s.name === "ServerHello" ? `ServerHello carries the server's key share: ${shareText(s)}.`
        : s.name === "Finished" ? "Finished: an HMAC over the transcript with the server's handshake traffic secret."
          : SAYS[s.name] ?? `${s.name}.` });
    if (s.name === "ServerHello") {
      steps.push({ label: "handshake traffic secret", actor: "server", lights: ["handshake:server"],
        text: "The server derives the handshake secret and, with the hash of the two hellos, the handshake traffic secrets. All it sends from here on is sealed." });
    }
  }

  if (run.alert?.from === "client" && !run.checks) {
    steps.push(stopped("ServerHello", "server"));
    return steps;
  }

  steps.push({ label: `shared secret, ${shared} B`, actor: "client", lights: ["shared:client"],
    text: hybrid ? `The client decapsulates the ciphertext and computes ${ecdh}: a ${shared}-byte shared secret.`
      : "The client computes X25519: a 32-byte shared secret." });
  steps.push({ label: "handshake traffic secret", actor: "client", lights: ["handshake:client"],
    text: "The client derives the same handshake traffic secrets and opens what the server sealed." });

  for (const c of run.checks ?? []) {
    steps.push({ label: `${c.ok ? "✓" : "✗"} ${CHECKED[c.name] ?? "check"}`, actor: "client", lights: [],
      check: { name: c.name, ok: c.ok }, text: `The client checks that ${c.name}: ${c.ok ? "it does" : "it does not"}.` });
    if (!c.ok && run.alert?.from === "client") {
      steps.push(stopped(CHECKED[c.name] ?? c.name, "server"));
      return steps;
    }
  }

  for (const s of rest.filter((m) => m.from === "client")) {
    const empty = s.name === "Certificate" && !readCertificateMessage(s.bytes).length;
    steps.push({ label: s.name, lights: [],
      message: { from: "client", to: "server", name: s.name, sealed: "handshake", detail: `${empty ? "empty, " : ""}${s.bytes.length} B` },
      text: empty ? "Certificate: empty, as the client has no certificate to send." : CLIENT_SAYS[s.name] });
  }
  for (const c of run.clientAuth?.checks ?? []) {
    const { on, label } = CHECKED_OF_CLIENT[c.name];
    steps.push({ label: `${c.ok ? "✓" : "✗"} ${label}`, actor: "server", lights: [],
      check: { name: c.name, ok: c.ok }, text: `The server checks that ${c.name}: ${c.ok ? "yes" : "no"}.` });
    if (!c.ok) {
      // The client has finished, and the alert goes under the server's application traffic key: both have the main secret.
      steps.push({ ...stopped(on, "client"), lights: ["main:client", "main:server"] });
      return steps;
    }
  }
  if (run.client?.schedule && run.server?.schedule) {
    const agree = run.client.schedule.steps.every((s, i) => {
      const other = run.server!.schedule!.steps[i];
      return !!other && s.value.length === other.value.length && s.value.every((b, j) => b === other.value[j]);
    });
    steps.push({ label: agree ? "both schedules agree" : "the schedules differ", lights: ["main:client", "main:server"],
      text: `Both ends derive the main secret and the application traffic secrets; ${agree
        ? "their schedules agree at every step." : "their schedules differ."}` });
    for (const [from, to] of [["client", "server"], ["server", "client"]] as const) {
      steps.push({ label: "Application Data", lights: [], message: { from, to, name: "Application Data", sealed: "application" },
        text: `The ${from} sends application data. The section on the record layer below seals and opens one line of it.` });
    }
  }
  return steps;
}
