/**
 * The steps of one `/tls` handshake through a HelloRetryRequest (src/lib/tls/helloRetryHandshake.ts), from what the
 * run recorded (docs/lab-diagrams-design.md section 3).
 *
 * Only the run's own record decides what is drawn: the messages it sent, each end's checks and the alert it stopped
 * with. A step lights a cell beside the lanes only where the run computed that then: each end's message_hash when it
 * puts it where the first ClientHello was in its transcript (the client once it has checked the HelloRetryRequest, the
 * server once its cookie has given it the hash; a server broken to hash the first ClientHello itself lights nothing),
 * each end's shared secret, each end's handshake traffic secret before the first message that is encrypted under it (RFC 9846
 * section 4.4.1), and both main secrets when the handshake finishes. Where the run stopped is read from
 * the record: the check that failed names the message, and a second HelloRetryRequest is its own message.
 */
import {
  RETRY_CHECK, retryIsHybrid, retryParts, type RetryCheck, type RetryGroupName, type RetryResult,
} from "../tls/helloRetryHandshake";
import type { Sent } from "../tls/handshake";
import type { ReplayStep } from "./replay";

export const RETRY_LANES = [
  { id: "client", label: "Client" },
  { id: "server", label: "Server" },
] as const;

/** The rows beside the lanes, each lit at each end on its own. */
export const RETRY_ROWS = [
  { id: "transcript", label: "message_hash in transcript" },
  { id: "shared", label: "Shared secret" },
  { id: "handshake", label: "Handshake traffic secret" },
  { id: "main", label: "Main, traffic secrets" },
] as const;

/** The message each check is about, and who sent it. */
const CHECKED: Record<string, { message: string; from: "client" | "server"; short: string }> = {
  [RETRY_CHECK.retry]: { message: "HelloRetryRequest", from: "server", short: "HelloRetryRequest" },
  [RETRY_CHECK.cookie]: { message: "ClientHello2", from: "client", short: "cookie" },
  [RETRY_CHECK.second]: { message: "ClientHello2", from: "client", short: "ClientHello2" },
  [RETRY_CHECK.hello]: { message: "ServerHello", from: "server", short: "ServerHello" },
  [RETRY_CHECK.chain]: { message: "Certificate", from: "server", short: "Certificate" },
  [RETRY_CHECK.signature]: { message: "CertificateVerify", from: "server", short: "CertificateVerify" },
  [RETRY_CHECK.finished]: { message: "Finished", from: "server", short: "Finished" },
};

const parts = (s: Sent) => (s.share ? s.share.parts.map((p) => `${p.length} bytes of ${p.name}`).join(", then ") : "");
const kind = (group: RetryGroupName) => (retryIsHybrid(group) ? "an ML-KEM key pair and an ECDH one" : "a key pair");

const SAYS: Record<string, string> = {
  EncryptedExtensions: "EncryptedExtensions, shown as it is before encryption (this tab leaves the record layer out).",
  Certificate: "Certificate: the server's end entity, issued under the root the client trusts.",
  CertificateVerify: "CertificateVerify: the server's ML-DSA signature over the transcript hash, message_hash first.",
};

export function retrySteps(run: RetryResult): ReplayStep[] {
  const steps: ReplayStep[] = [];
  const secret = retryParts(run.group, "secret").reduce((n, p) => n + p.length, 0);
  const stopped = (on: string, from: string): ReplayStep => {
    const a = run.alert!;
    return { label: `✕ ${a.alert}`, actor: a.from, lights: [],
      text: `The ${a.from} stops at the ${on} and sends ${a.alert}: ${a.why}.`,
      failure: { message: on, from, by: a.from, alert: a.alert, why: a.why } };
  };
  const checkStep = (c: RetryCheck, lights: string[] = []): ReplayStep => ({ label: `${c.ok ? "✓" : "✗"} ${CHECKED[c.name]?.short ?? "check"}`,
    actor: c.by, lights, check: { name: c.name, ok: c.ok }, text: `The ${c.by} checks that ${c.name}: ${c.ok ? "it does" : "it does not"}. ${c.detail}.` });
  const check = (name: string) => run.checks.find((c) => c.name === name);
  /** A failed check ends the run at its message, when the run stopped there. */
  const ends = (c: RetryCheck | undefined): boolean => {
    if (!c || c.ok || run.alert?.from !== c.by) return false;
    steps.push(stopped(CHECKED[c.name].message, CHECKED[c.name].from));
    return true;
  };

  const shares = run.offer.keyShares;
  steps.push({ label: shares.length ? `keys for ${shares.join(", ")}` : "no key share", actor: "client", lights: [],
    text: shares.length ? `The client makes a key pair for ${shares.join(" and for ")}, the ${shares.length === 1 ? "group" : "groups"} it sends a share for; `
      + `it lists ${run.offer.supportedGroups.join(", ")} in supported_groups.`
      : `The client sends no key share and lists ${run.offer.supportedGroups.join(", ")} in supported_groups: the server is to pick.` });
  const [clientHello1, helloRetryRequest] = run.sent;
  steps.push({ label: "ClientHello1", lights: [],
    message: { from: "client", to: "server", name: "ClientHello1", detail: shares.length ? `shares: ${shares.join(", ")}` : "empty key_share" },
    text: `ClientHello1, ${clientHello1.bytes.length} bytes, carries ${shares.length ? `${shares.length === 1 ? "a key share" : "key shares"} for ${shares.join(" and ")}` : "an empty key_share"}`
      + `${clientHello1.share ? ` (the first: ${parts(clientHello1)})` : ""}.` });
  steps.push({ label: `takes ${run.group}`, actor: "server", lights: [],
    text: `The server takes ${run.group}, which the client lists and sent no share for. It makes a cookie, ${run.cookie.length} bytes: the hash `
      + "of ClientHello1, the group and an HMAC under a key of its own." });
  steps.push({ label: "HelloRetryRequest", lights: [],
    message: { from: "server", to: "client", name: "HelloRetryRequest", detail: `asks for ${run.askedFor}, cookie` },
    text: `HelloRetryRequest, ${helloRetryRequest.bytes.length} bytes: a ServerHello whose random is the SHA-256 of "HelloRetryRequest", `
      + `with key_share naming ${run.askedFor} alone and the cookie.` });
  const retry = check(RETRY_CHECK.retry);
  if (retry) steps.push(checkStep(retry));
  if (ends(retry)) return steps;

  steps.push({ label: "message_hash", actor: "client", lights: ["transcript:client"],
    text: `The client puts message_hash where ClientHello1 was in its transcript, ${run.messageHash.length} bytes that carry its hash, `
      + `and makes ${kind(run.group)} for ${run.group}.` });
  const clientHello2 = run.sent.find((m) => m.name === "ClientHello2")!;
  steps.push({ label: "ClientHello2", lights: [],
    message: { from: "client", to: "server", name: "ClientHello2", detail: `key share ${clientHello2.share?.length ?? "?"} B, cookie` },
    text: `ClientHello2, ${clientHello2.bytes.length} bytes, is ClientHello1 with ${parts(clientHello2)} for its key share and the cookie copied in.` });
  const cookie = check(RETRY_CHECK.cookie);
  if (cookie) steps.push(checkStep(cookie));
  if (ends(cookie)) return steps;
  const second = check(RETRY_CHECK.second);
  if (second) steps.push(checkStep(second));
  if (ends(second)) return steps;
  if (run.alert?.from === "server") {
    steps.push(stopped("ClientHello2", "client"));
    return steps;
  }

  const fromCookie = run.transcriptStart.server === "message_hash, from the cookie";
  steps.push({ label: fromCookie ? "message_hash, from the cookie" : "ClientHello1 itself", actor: "server", lights: fromCookie ? ["transcript:server"] : [],
    text: fromCookie ? "The server rebuilds message_hash from the hash in its cookie and puts it where ClientHello1 was in its transcript."
      : "The server puts ClientHello1 itself in its transcript, where message_hash belongs." });
  steps.push({ label: `shared secret, ${secret} B`, actor: "server", lights: ["shared:server"],
    text: `The server computes its side of ${run.group}: a ${secret}-byte shared secret.` });

  const after = run.sent.slice(run.sent.indexOf(clientHello2) + 1);
  for (const s of after.filter((m) => m.from === "server")) {
    steps.push({ label: s.name, lights: [],
      message: { from: "server", to: "client", name: s.name, sealed: ["ServerHello", "HelloRetryRequest"].includes(s.name) ? undefined : "handshake", detail: s.name === "HelloRetryRequest" ? "a second one" : s.share ? `key share ${s.share.length} B` : `${s.bytes.length} B` },
      text: s.name === "ServerHello" ? `ServerHello carries the server's key share: ${parts(s)}.`
        : s.name === "HelloRetryRequest" ? "A second HelloRetryRequest, where a ServerHello belongs."
          : s.name === "Finished" ? "Finished: an HMAC over the transcript with the server's handshake traffic secret."
            : SAYS[s.name] ?? `${s.name}.` });
    if (s.name === "ServerHello") {
      steps.push({ label: "handshake traffic secret", actor: "server", lights: ["handshake:server"],
        text: "The server derives the handshake secret and its handshake traffic secrets, over its transcript up to ServerHello." });
    }
  }
  if (after.some((m) => m.name === "HelloRetryRequest")) {
    if (run.alert) steps.push(stopped("HelloRetryRequest", "server"));
    return steps;
  }

  const hello = check(RETRY_CHECK.hello);
  if (hello) steps.push(checkStep(hello));
  if (ends(hello)) return steps;
  if (run.alert?.from === "client" && !check(RETRY_CHECK.chain)) {
    steps.push(stopped("ServerHello", "server"));
    return steps;
  }
  steps.push({ label: `shared secret, ${secret} B`, actor: "client", lights: ["shared:client"],
    text: `The client computes its side of ${run.group}: a ${secret}-byte shared secret.` });
  steps.push({ label: "handshake traffic secret", actor: "client", lights: ["handshake:client"],
    text: "The client derives the handshake secret and its handshake traffic secrets, over the transcript that starts with message_hash." });

  let failed: RetryCheck | undefined;
  for (const name of [RETRY_CHECK.chain, RETRY_CHECK.signature, RETRY_CHECK.finished]) {
    const c = check(name);
    if (!c) continue;
    steps.push(checkStep(c));
    if (!c.ok) failed ??= c;
  }
  if (failed && run.alert?.from === "client") {
    steps.push(stopped(CHECKED[failed.name].message, CHECKED[failed.name].from));
    return steps;
  }

  const clientFinished = after.find((m) => m.from === "client" && m.name === "Finished");
  if (clientFinished) {
    steps.push({ label: "Finished", lights: [],
      message: { from: "client", to: "server", name: "Finished", sealed: "handshake", detail: `${clientFinished.bytes.length} B` },
      text: "Finished: the client's HMAC over the transcript with its handshake traffic secret." });
  }
  if (run.client?.schedule && run.server?.schedule && !run.alert) {
    const a = run.client.schedule.steps;
    const b = run.server.schedule.steps;
    const agree = a.length === b.length && a.every((s, i) => s.value.length === b[i].value.length && s.value.every((v, j) => v === b[i].value[j]));
    steps.push({ label: agree ? "both schedules agree" : "the schedules differ", lights: ["main:client", "main:server"],
      text: `Both ends derive the main secret and the application traffic secrets; ${agree
        ? "their schedules agree at every step, over a transcript that kept the first ClientHello as message_hash." : "their schedules differ."}` });
  }
  return steps;
}
