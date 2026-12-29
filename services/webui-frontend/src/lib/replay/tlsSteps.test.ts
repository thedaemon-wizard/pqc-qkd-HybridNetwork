/**
 * The steps `/tls` replays, read from the run's own record (docs/lab-diagrams-design.md
 * section 3): a finished handshake over X25519MLKEM768 sends what RFC 10024 section 4
 * says in the order the run sent it, lights each end's secrets only where the run derived
 * them, and ends with both schedules agreeing and data each way; the NIST-curve hybrids say their parts ECDH
 * first; each way of breaking it ends at the message whose check failed, with the side that
 * stopped and the alert it sent, in a group that has the part it breaks. Where the server asks
 * for the client's certificate, its request, the client's answer and the server's checks of it
 * are steps too, up to the message it refuses.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { makeMlDsaChain } from "../pki/build";
import { CLIENT_CERTIFICATES, makeClientPki, type ClientCertificateId } from "../tls/clientAuth";
import { runHandshake, tamperApplies, TLS_TAMPERS, type TlsTamperId } from "../tls/handshake";
import type { GroupName } from "../tls/hybrid";
import { tlsSteps } from "./tlsSteps";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44", new Date(Date.UTC(2026, 10, 30, 12)), seeded("replay chain"));
const pki = makeClientPki(new Date(Date.UTC(2026, 10, 30, 12)), seeded("replay client pki"));
const stepsOf = (group: GroupName, tamper?: TlsTamperId, sends?: ClientCertificateId) =>
  tlsSteps(runHandshake(group, chain, seeded(`replay/${group}/${tamper}`), tamper, sends ? { clientAuth: { pki, sends } } : {}));
/** The cells lit by the end of the run, in the order the steps light them. */
const litBy = (steps: ReturnType<typeof tlsSteps>) => steps.flatMap((s) => s.lights);
/** The last two messages of a finished handshake. */
const DATA = ["Application Data", "Application Data"];
const said = (steps: ReturnType<typeof tlsSteps>) => steps.map((s) => s.message?.name ?? s.label);

describe("a finished handshake over X25519MLKEM768", () => {
  const steps = stepsOf("X25519MLKEM768");

  it("replays the messages in the order the run sent them, between the ends that sent them", () => {
    expect(said(steps)).toEqual([
      "ML-KEM-768 + X25519 keys", "ClientHello", "shared secret, 64 B", "ServerHello", "handshake traffic secret", "EncryptedExtensions",
      "Certificate", "CertificateVerify", "Finished", "shared secret, 64 B", "handshake traffic secret", "✓ Certificate", "✓ CertificateVerify",
      "✓ Finished", "Finished", "both schedules agree", ...DATA,
    ]);
    const messages = steps.filter((s) => s.message).map((s) => [s.message!.from, s.message!.name]);
    expect(messages).toEqual([["client", "ClientHello"], ["server", "ServerHello"], ["server", "EncryptedExtensions"],
      ["server", "Certificate"], ["server", "CertificateVerify"], ["server", "Finished"], ["client", "Finished"],
      ["client", "Application Data"], ["server", "Application Data"]]);
  });

  it("says the key shares' parts as RFC 10024 section 4 lays them out", () => {
    expect(steps[1].text).toContain("1216 bytes, 1184 of ML-KEM-768 encapsulation key, then 32 of X25519");
    expect(steps[3].text).toContain("1120 bytes, 1088 of ML-KEM-768 ciphertext, then 32 of X25519");
    expect([steps[1].message!.detail, steps[3].message!.detail]).toEqual(["key share 1216 B", "key share 1120 B"]);
  });

  it("lights each end's secrets where the run derived them, the main secret last, at both ends", () => {
    expect(litBy(steps)).toEqual(["shared:server", "handshake:server", "shared:client", "handshake:client", "main:client", "main:server"]);
    expect(steps.filter((s) => s.failure || (s.check && !s.check.ok))).toEqual([]);
    expect(steps.at(-3)!.text).toBe("Both ends derive the main secret and the application traffic secrets; their schedules agree at every step.");
  });
});

describe("a finished handshake over x25519 alone", () => {
  it("has the same messages, with 32-byte shares and a 32-byte shared secret", () => {
    const steps = stepsOf("x25519");
    expect(steps[0].text).toBe("The client makes an X25519 key pair.");
    expect([steps[1].message!.detail, steps[3].message!.detail]).toEqual(["key share 32 B", "key share 32 B"]);
    expect(steps.filter((s) => s.label === "shared secret, 32 B")).toHaveLength(2);
    expect(steps.slice(-3).map((s) => s.label)).toEqual(["both schedules agree", ...DATA]);
  });
});

describe.each([
  ["SecP256r1MLKEM768", "ML-KEM-768 + P-256 keys", "1249 bytes, 65 of P-256, then 1184 of ML-KEM-768 encapsulation key",
    "1153 bytes, 65 of P-256, then 1088 of ML-KEM-768 ciphertext", 64],
  ["SecP384r1MLKEM1024", "ML-KEM-1024 + P-384 keys", "1665 bytes, 97 of P-384, then 1568 of ML-KEM-1024 encapsulation key",
    "1665 bytes, 97 of P-384, then 1568 of ML-KEM-1024 ciphertext", 80],
] as const)("a finished handshake over %s", (group, keys, client, server, shared) => {
  const steps = stepsOf(group);

  it("says its key pairs, its shares' parts ECDH first and the size of its shared secret, and finishes", () => {
    expect(steps[0].label).toBe(keys);
    expect(steps[1].text).toContain(client);
    expect(steps[3].text).toContain(server);
    expect(steps.filter((s) => s.label === `shared secret, ${shared} B`)).toHaveLength(2);
    expect(steps.slice(-3).map((s) => s.label)).toEqual(["both schedules agree", ...DATA]);
  });
});

describe("each way of breaking it ends where its check failed", () => {
  const expected: Record<TlsTamperId, { by: string; on: string; from: string; lit: string[] }> = {
    "ek-modulus": { by: "server", on: "ClientHello", from: "client", lit: [] },
    "ek-length": { by: "server", on: "ClientHello", from: "client", lit: [] },
    "x25519-zero": { by: "server", on: "ClientHello", from: "client", lit: [] },
    "ecdh-form": { by: "server", on: "ClientHello", from: "client", lit: [] },
    "ecdh-curve": { by: "server", on: "ClientHello", from: "client", lit: [] },
    "ct-length": { by: "client", on: "ServerHello", from: "server", lit: ["shared:server", "handshake:server"] },
    "certificate-verify": { by: "client", on: "CertificateVerify", from: "server", lit: ["shared:server", "handshake:server", "shared:client", "handshake:client"] },
    finished: { by: "client", on: "Finished", from: "server", lit: ["shared:server", "handshake:server", "shared:client", "handshake:client"] },
    "client-context": { by: "server", on: "CertificateVerify", from: "client",
      lit: ["shared:server", "handshake:server", "shared:client", "handshake:client", "main:client", "main:server"] },
    "client-finished": { by: "server", on: "Finished", from: "client",
      lit: ["shared:server", "handshake:server", "shared:client", "handshake:client", "main:client", "main:server"] },
  };

  it.each(TLS_TAMPERS.map((t) => [t.id, t] as const))("%s", (id, t) => {
    // In X25519MLKEM768 where it has the part, else in SecP256r1MLKEM768 (the P-256 share).
    const sends = t.for === "client" ? "client-auth" : undefined;
    const steps = stepsOf(tamperApplies(t, "X25519MLKEM768", sends) ? "X25519MLKEM768" : "SecP256r1MLKEM768", id, sends);
    const last = steps.at(-1)!;
    const want = expected[id];
    expect(last.failure).toMatchObject({ by: want.by, message: want.on, from: want.from, alert: t.alert });
    expect(t.stops).toBe(want.by);
    expect(last.label).toBe(`✕ ${t.alert}`);
    expect(steps.filter((s) => s.failure)).toHaveLength(1);
    // The message it stopped at was replayed before it, from the end that sent it.
    expect(steps.slice(0, -1).some((s) => s.message?.name === want.on && s.message.from === want.from)).toBe(true);
    // Nothing is lit that the run did not reach, and no end derives a main secret but where the client had finished.
    expect(litBy(steps)).toEqual(want.lit);
  });

  it("no end seals or opens a record before it has the keys", () => {
    for (const sends of [undefined, "client-auth"] as const) {
      const steps = stepsOf("X25519MLKEM768", undefined, sends), at = (light: string) => steps.findIndex((s) => s.lights.includes(light));
      steps.forEach((s, i) => { if (s.message?.sealed === "handshake") expect(i).toBeGreaterThan(at(`handshake:${s.message.from}`)); });
      expect(steps.findIndex((s) => s.check)).toBeGreaterThan(at("handshake:client"));
      steps.forEach((s, i) => { if (s.message?.sealed === "application") expect(i).toBeGreaterThan(at("main:client")); });
    }
  });

  it("a broken check is drawn as failed before the run stops", () => {
    const steps = stepsOf("X25519MLKEM768", "certificate-verify");
    expect(steps.slice(-2).map((s) => s.label)).toEqual(["✗ CertificateVerify", "✕ decrypt_error"]);
  });
});

describe("a handshake in which the server asks for the client's certificate", () => {
  const start = said(stepsOf("X25519MLKEM768")).slice(0, -4);
  start.splice(6, 0, "CertificateRequest");
  const answer = ["Certificate", "CertificateVerify", "Finished"];
  const checks = ["✓ Certificate", "✓ purpose: TLS client", "✓ CertificateVerify", "✓ Finished"];
  const end: Record<ClientCertificateId, string[]> = {
    "client-auth": [...answer, ...checks, "both schedules agree", ...DATA],
    "no-purpose": [...answer, ...checks, "both schedules agree", ...DATA],
    "server-auth": [...answer, "✓ Certificate", "✗ purpose: TLS client", "✕ unsupported_certificate"],
    "other-ca": [...answer, "✗ Certificate", "✕ unknown_ca"],
    none: ["Certificate", "Finished", "✓ empty Certificate", "✓ Finished", "both schedules agree", ...DATA],
    "none-required": ["Certificate", "Finished", "✗ empty Certificate", "✕ certificate_required"],
  };

  it.each(CLIENT_CERTIFICATES.map((c) => [c.label, c] as const))("%s: the request, the answer and the server's checks, up to a refusal", (_, c) => {
    const steps = stepsOf("X25519MLKEM768", undefined, c.id);
    expect(said(steps)).toEqual([...start, ...end[c.id]]);
    const failure = steps.at(-1)!.failure;
    if (c.alert) expect(failure).toMatchObject({ by: "server", from: "client", message: "Certificate", alert: c.alert });
    else expect(failure).toBeUndefined();
  });
});

it("/tls: a second x25519 share the client offers is in the figure's step", () => {
  const random = seeded("a second share"), chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44");
  const step = (alsoX25519?: "independent" | "reused") => tlsSteps(runHandshake("X25519MLKEM768", chain, random, undefined, alsoX25519 ? { alsoX25519 } : {}))[1];
  expect(step().text).not.toContain("an x25519 share");
  for (const how of ["independent", "reused"] as const) {
    expect(step(how).text).toContain("an x25519 share, 32 bytes");
    expect(step(how).message?.detail).toContain("x25519");
  }
});
