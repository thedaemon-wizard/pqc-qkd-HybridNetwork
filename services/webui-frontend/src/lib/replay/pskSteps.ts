/**
 * The steps of one external-PSK handshake on `/tls` (src/lib/tls/pskHandshake.ts), from what the run recorded
 * (docs/lab-diagrams-design.md section 3).
 *
 * Only the run's own record decides what is drawn: the messages it sent, each end's checks and the alert it stopped
 * with. A step lights a cell of the key schedule only where the run computed it then: each end's Early Secret from the
 * PSK (the client's before it sends its binder, the server's when it checks it), each end's hybrid shared secret, the
 * server's handshake traffic secret after its ServerHello, the client's after its checks of the ServerHello, and both main
 * secrets when the handshake finishes. Where the run stopped is read from the record: an alert from the server is about
 * the ClientHello, the only message it reads; one from the client is about the ServerHello or the server's Finished,
 * whichever check failed.
 */
import { EXTENSION, readClientHello, readServerHello } from "../tls/messages";
import { ecdhOf, HYBRIDS, sizesOf } from "../tls/hybrid";
import type { PskHandshakeResult } from "../tls/pskHandshake";
import type { ReplayStep } from "./replay";

export const PSK_LANES = [
  { id: "client", label: "Client" },
  { id: "server", label: "Server" },
] as const;

/** The rows of the key schedule beside the lanes, each lit at each end on its own. */
export const PSK_SCHEDULE_ROWS = [
  { id: "early", label: "Early Secret (the PSK)" },
  { id: "shared", label: "Hybrid shared secret" },
  { id: "handshake", label: "Handshake traffic secret" },
  { id: "main", label: "Main, traffic secrets" },
] as const;

const BINDER_CHECK = "the binder validates";
const HELLO_CHECK = "the ServerHello takes the PSK it offered, with a key share";
const FINISHED_CHECK = "the server's Finished is right";

export function pskSteps(run: PskHandshakeResult): ReplayStep[] {
  const steps: ReplayStep[] = [];
  const h = HYBRIDS[run.group];
  const ecdh = ecdhOf(run.group).name;
  const shared = sizesOf(run.group).sharedSecret;
  const stopped = (on: string, from: string): ReplayStep => {
    const a = run.alert!;
    return { label: `✕ ${a.alert}`, actor: a.from, lights: [],
      text: `The ${a.from} stops at the ${on} and sends ${a.alert}: ${a.why}.`,
      failure: { message: on, from, by: a.from, alert: a.alert, why: a.why } };
  };
  const check = (by: "client" | "server", name: string) => run.checks.find((c) => c.by === by && c.name === name);
  const [clientHello, ...rest] = run.sent;

  steps.push({ label: `PSK + ${h.kem.name} + ${ecdh}`, actor: "client", lights: [],
    text: `The client holds the PSK "${run.identity}" and makes an ${h.kem.name} key pair and an ${ecdh} one.` });
  steps.push({ label: "Early Secret, binder", actor: "client", lights: ["early:client"],
    text: `The client extracts the Early Secret from the PSK, derives the binder key with "${run.binder.label}" and computes the `
      + `binder over the first ${run.binder.truncatedLength} bytes of its ClientHello.` });
  const pskLast = readClientHello(clientHello.bytes).extensions.at(-1)?.type === EXTENSION.preSharedKey;
  steps.push({ label: "ClientHello", lights: [],
    message: { from: "client", to: "server", name: "ClientHello", detail: `key share ${clientHello.share?.length ?? "?"} B, PSK binder` },
    text: `ClientHello carries its key share (${clientHello.share?.parts.map((p) => `${p.length} bytes of ${p.name}`).join(", then ")}), `
      + `psk_key_exchange_modes (psk_dhe_ke) and ${pskLast ? "last" : "not last, but before psk_key_exchange_modes"}, `
      + "pre_shared_key: the PSK's identity and the binder." });

  const binder = check("server", BINDER_CHECK);
  if (binder) {
    steps.push({ label: `${binder.ok ? "✓" : "✗"} binder`, actor: "server", lights: binder.ok ? ["early:server"] : [],
      check: { name: binder.name, ok: binder.ok },
      text: binder.ok ? "The server finds the PSK by its identity, derives the same Early Secret and binder key, and the binder validates."
        : "The server finds the PSK by its identity and computes the binder its own key gives: it is not the one sent." });
  }
  if (run.alert?.from === "server") {
    steps.push(stopped("ClientHello", "client"));
    return steps;
  }

  const serverHello = rest.find((m) => m.from === "server" && m.name === "ServerHello")!;
  const sh = readServerHello(serverHello.bytes);
  const hasShare = sh.extensions.some((e) => e.type === EXTENSION.keyShare);
  steps.push(hasShare
    ? { label: `hybrid secret, ${shared} B`, actor: "server", lights: ["shared:server"],
      text: `The server encapsulates to the client's ${h.kem.name} key and computes ${ecdh}: a ${shared}-byte shared secret, the `
        + "second input of its schedule." }
    : { label: "no key share (psk_ke)", actor: "server", lights: [],
      text: "The server answers without a key share, as a server in psk_ke would: its Handshake Secret would come from the PSK alone." });
  for (const s of rest.filter((m) => m.from === "server")) {
    steps.push({ label: s.name, lights: [],
      message: { from: "server", to: "client", name: s.name, sealed: s.name === "ServerHello" ? undefined : "handshake",
        detail: s.name === "ServerHello" ? (hasShare ? `key share ${s.share?.length ?? "?"} B, PSK` : "PSK, no key share") : `${s.bytes.length} B` },
      text: s.name === "ServerHello" ? `ServerHello carries ${hasShare ? `its key share (${s.share?.length} bytes)` : "no key share"} and `
          + "pre_shared_key with the index of the identity it took."
        : s.name === "Finished" ? "Finished: an HMAC over the transcript with the server's handshake traffic secret. No Certificate came before it: the PSK authenticates the server."
          : "EncryptedExtensions, shown as it is before encryption (this tab leaves the record layer out)." });
    if (s.name === "ServerHello") {
      steps.push({ label: "handshake traffic secret", actor: "server", lights: ["handshake:server"],
        text: "The server derives its Handshake Secret and the handshake traffic secrets, over the transcript up to ServerHello." });
    }
  }

  const hello = check("client", HELLO_CHECK);
  if (hello) {
    steps.push({ label: `${hello.ok ? "✓" : "✗"} ServerHello`, actor: "client", lights: [], check: { name: hello.name, ok: hello.ok },
      text: hello.ok ? "The client checks the ServerHello: the identity it offered, a SHA-256 suite and the key share psk_dhe_ke needs."
        : `The client checks the ServerHello: ${hello.detail}.` });
  }
  if (run.alert?.from === "client" && hello && !hello.ok) {
    steps.push(stopped("ServerHello", "server"));
    return steps;
  }
  steps.push({ label: `hybrid secret, ${shared} B`, actor: "client", lights: ["shared:client"],
    text: `The client decapsulates the ciphertext and computes ${ecdh}: the same ${shared}-byte shared secret.` });
  steps.push({ label: "handshake traffic secret", actor: "client", lights: ["handshake:client"],
    text: "The client extracts the Handshake Secret with the salt its PSK's Early Secret gives and the hybrid secret, then its "
      + "handshake traffic secrets." });
  const finished = check("client", FINISHED_CHECK);
  if (finished) {
    steps.push({ label: `${finished.ok ? "✓" : "✗"} Finished`, actor: "client", lights: [], check: { name: finished.name, ok: finished.ok },
      text: `The client checks the server's Finished: ${finished.ok ? "it is the client's own HMAC" : "it is not"}.` });
    if (!finished.ok && run.alert?.from === "client") {
      steps.push(stopped("Finished", "server"));
      return steps;
    }
  }
  const clientFinished = rest.find((m) => m.from === "client" && m.name === "Finished");
  if (clientFinished) {
    steps.push({ label: "Finished", lights: [],
      message: { from: "client", to: "server", name: "Finished", sealed: "handshake", detail: `${clientFinished.bytes.length} B` },
      text: "Finished: the client's HMAC over the transcript with its handshake traffic secret." });
  }
  if (run.client?.schedule && run.server?.schedule) {
    const a = run.client.schedule.steps;
    const b = run.server.schedule.steps;
    const agree = a.length === b.length && a.every((s, i) => s.value.length === b[i].value.length && s.value.every((v, j) => v === b[i].value[j]));
    steps.push({ label: agree ? "both schedules agree" : "the schedules differ", lights: ["main:client", "main:server"],
      text: `Both ends derive the main secret and the application traffic secrets; ${agree
        ? "their schedules agree at every step, the PSK's and the hybrid secret's." : "their schedules differ."}` });
  }
  return steps;
}
