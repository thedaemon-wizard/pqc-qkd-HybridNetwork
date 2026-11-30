/**
 * The steps `/tls` replays, read from the run's own record (docs/lab-diagrams-design.md
 * section 3): a finished handshake over X25519MLKEM768 sends what RFC 10024 section 4
 * says in the order the run sent it, lights each end's secrets only where the run derived
 * them, and ends with both schedules agreeing; each of the six ways of breaking it ends
 * at the message whose check failed, with the side that stopped and the alert it sent.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { makeMlDsaChain } from "../pki/build";
import { runHandshake, TLS_TAMPERS, type TlsTamperId } from "../tls/handshake";
import type { GroupName } from "../tls/hybrid";
import { tlsSteps } from "./tlsSteps";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44", new Date(Date.UTC(2026, 10, 30, 12)), seeded("replay chain"));
const stepsOf = (group: GroupName, tamper?: TlsTamperId) => tlsSteps(runHandshake(group, chain, seeded(`replay/${group}/${tamper}`), tamper));
/** The cells lit by the end of the run, in the order the steps light them. */
const litBy = (steps: ReturnType<typeof tlsSteps>) => steps.flatMap((s) => s.lights);
const said = (steps: ReturnType<typeof tlsSteps>) => steps.map((s) => s.message?.name ?? s.label);

describe("a finished handshake over X25519MLKEM768", () => {
  const steps = stepsOf("X25519MLKEM768");

  it("replays the messages in the order the run sent them, between the ends that sent them", () => {
    expect(said(steps)).toEqual([
      "ML-KEM-768 + X25519 keys", "ClientHello", "shared secret, 64 B", "ServerHello", "EncryptedExtensions", "Certificate",
      "CertificateVerify", "Finished", "shared secret, 64 B", "✓ Certificate", "✓ CertificateVerify", "handshake traffic secret",
      "✓ Finished", "Finished", "both schedules agree",
    ]);
    const messages = steps.filter((s) => s.message).map((s) => [s.message!.from, s.message!.name]);
    expect(messages).toEqual([["client", "ClientHello"], ["server", "ServerHello"], ["server", "EncryptedExtensions"],
      ["server", "Certificate"], ["server", "CertificateVerify"], ["server", "Finished"], ["client", "Finished"]]);
  });

  it("says the key shares' parts as RFC 10024 section 4 lays them out", () => {
    expect(steps[1].text).toContain("1216 bytes, 1184 of ML-KEM-768 encapsulation key, then 32 of X25519");
    expect(steps[3].text).toContain("1120 bytes, 1088 of ML-KEM-768 ciphertext, then 32 of X25519");
    expect([steps[1].message!.detail, steps[3].message!.detail]).toEqual(["key share 1216 B", "key share 1120 B"]);
  });

  it("lights each end's secrets where the run derived them, the main secret last, at both ends", () => {
    expect(litBy(steps)).toEqual(["shared:server", "handshake:server", "shared:client", "handshake:client", "main:client", "main:server"]);
    expect(steps.filter((s) => s.failure || (s.check && !s.check.ok))).toEqual([]);
    expect(steps.at(-1)!.text).toBe("Both ends derive the main secret and the application traffic secrets; their schedules agree at every step.");
  });
});

describe("a finished handshake over x25519 alone", () => {
  it("has the same messages, with 32-byte shares and a 32-byte shared secret", () => {
    const steps = stepsOf("x25519");
    expect(steps[0].text).toBe("The client makes an X25519 key pair.");
    expect([steps[1].message!.detail, steps[3].message!.detail]).toEqual(["key share 32 B", "key share 32 B"]);
    expect(steps.filter((s) => s.label === "shared secret, 32 B")).toHaveLength(2);
    expect(steps.at(-1)!.label).toBe("both schedules agree");
  });
});

describe("each way of breaking it ends where its check failed", () => {
  const expected: Record<TlsTamperId, { by: string; on: string; from: string; lit: string[] }> = {
    "ek-modulus": { by: "server", on: "ClientHello", from: "client", lit: [] },
    "ek-length": { by: "server", on: "ClientHello", from: "client", lit: [] },
    "x25519-zero": { by: "server", on: "ClientHello", from: "client", lit: [] },
    "ct-length": { by: "client", on: "ServerHello", from: "server", lit: ["shared:server", "handshake:server"] },
    "certificate-verify": { by: "client", on: "CertificateVerify", from: "server", lit: ["shared:server", "handshake:server", "shared:client"] },
    finished: { by: "client", on: "Finished", from: "server", lit: ["shared:server", "handshake:server", "shared:client", "handshake:client"] },
  };

  it.each(TLS_TAMPERS.map((t) => [t.id, t] as const))("%s", (id, t) => {
    const steps = stepsOf("X25519MLKEM768", id);
    const last = steps.at(-1)!;
    const want = expected[id];
    expect(last.failure).toMatchObject({ by: want.by, message: want.on, from: want.from, alert: t.alert });
    expect(t.stops).toBe(want.by);
    expect(last.label).toBe(`✕ ${t.alert}`);
    expect(steps.filter((s) => s.failure)).toHaveLength(1);
    // The message it stopped at was replayed before it, from the end that sent it.
    expect(steps.slice(0, -1).some((s) => s.message?.name === want.on && s.message.from === want.from)).toBe(true);
    // Nothing is lit that the run did not reach, and no end derives a main secret.
    expect(litBy(steps)).toEqual(want.lit);
  });

  it("a broken check is drawn as failed before the run stops", () => {
    const steps = stepsOf("X25519MLKEM768", "certificate-verify");
    expect(steps.slice(-2).map((s) => s.label)).toEqual(["✗ CertificateVerify", "✕ decrypt_error"]);
  });
});
