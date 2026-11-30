/**
 * The steps of one `/tls` handshake, from what the run recorded (docs/lab-diagrams-design.md
 * section 3).
 *
 * Only the run's own record decides what is drawn: the messages it sent, the client's
 * checks and the alert it stopped with. A step lights a cell of the key schedule only
 * where the run had to compute it then: the server's shared secret when it answers, its
 * handshake traffic secret when it sends its Finished (made with it), the client's when its
 * check of the CertificateVerify has passed (`runHandshake` derives it there), and both
 * ends' main secret when the handshake finishes. Where the run stopped is read from the
 * record too: an alert from the server can only be about the ClientHello, the only message
 * it reads; one from the client before any check is about the ServerHello's key share; one
 * after the checks is about the message whose check failed.
 */
import type { HandshakeResult, Sent } from "../tls/handshake";
import { ecdhOf, HYBRIDS, isHybrid, sizesOf } from "../tls/hybrid";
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

const shareText = (s: Sent) =>
  s.share ? `${s.share.length} bytes, ${s.share.parts.map((p) => `${p.length} of ${p.name}`).join(", then ")}` : `${s.bytes.length} bytes`;

const SAYS: Record<string, string> = {
  EncryptedExtensions: "EncryptedExtensions, shown as it is before encryption (the page leaves the record layer out).",
  Certificate: "Certificate: the server's end entity, issued under the root the client trusts.",
  CertificateVerify: "CertificateVerify: the server's ML-DSA signature over the transcript hash.",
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
    message: { from: "client", to: "server", name: "ClientHello", detail: `key share ${clientHello.share?.length ?? "?"} B` },
    text: `ClientHello carries the client's key share: ${shareText(clientHello)}.` });
  if (run.alert?.from === "server") {
    steps.push(stopped("ClientHello", "client"));
    return steps;
  }

  steps.push({ label: `shared secret, ${shared} B`, actor: "server", lights: ["shared:server"],
    text: hybrid ? `The server encapsulates to the client's ${hybrid.kem.name} key and computes ${ecdh}: a ${shared}-byte shared secret.`
      : "The server computes X25519: a 32-byte shared secret." });

  for (const s of rest.filter((m) => m.from === "server")) {
    const finished = s.name === "Finished";
    steps.push({ label: s.name, lights: finished ? ["handshake:server"] : [],
      message: { from: "server", to: "client", name: s.name, detail: s.share ? `key share ${s.share.length} B` : `${s.bytes.length} B` },
      text: s.name === "ServerHello" ? `ServerHello carries the server's key share: ${shareText(s)}.`
        : finished ? "Finished: an HMAC over the transcript with the server's handshake traffic secret."
          : SAYS[s.name] ?? `${s.name}.` });
  }

  if (run.alert?.from === "client" && !run.checks) {
    steps.push(stopped("ServerHello", "server"));
    return steps;
  }

  steps.push({ label: `shared secret, ${shared} B`, actor: "client", lights: ["shared:client"],
    text: hybrid ? `The client decapsulates the ciphertext and computes ${ecdh}: a ${shared}-byte shared secret.`
      : "The client computes X25519: a 32-byte shared secret." });

  for (const c of run.checks ?? []) {
    steps.push({ label: `${c.ok ? "✓" : "✗"} ${CHECKED[c.name] ?? "check"}`, actor: "client", lights: [],
      check: { name: c.name, ok: c.ok }, text: `The client checks that ${c.name}: ${c.ok ? "it does" : "it does not"}.` });
    if (c.name === "CertificateVerify verifies" && c.ok) {
      steps.push({ label: "handshake traffic secret", actor: "client", lights: ["handshake:client"],
        text: "The client derives the handshake secret and its handshake traffic secrets." });
    }
    if (!c.ok && run.alert?.from === "client") {
      steps.push(stopped(CHECKED[c.name] ?? c.name, "server"));
      return steps;
    }
  }

  const clientFinished = rest.find((m) => m.from === "client" && m.name === "Finished");
  if (clientFinished) {
    steps.push({ label: "Finished", lights: [],
      message: { from: "client", to: "server", name: "Finished", detail: `${clientFinished.bytes.length} B` },
      text: "Finished: the client's HMAC over the transcript with its handshake traffic secret." });
  }
  if (run.client?.schedule && run.server?.schedule) {
    const agree = run.client.schedule.steps.every((s, i) => {
      const other = run.server!.schedule!.steps[i];
      return !!other && s.value.length === other.value.length && s.value.every((b, j) => b === other.value[j]);
    });
    steps.push({ label: agree ? "both schedules agree" : "the schedules differ", lights: ["main:client", "main:server"],
      text: `Both ends derive the main secret and the application traffic secrets; ${agree
        ? "their schedules agree at every step." : "their schedules differ."}` });
  }
  return steps;
}
