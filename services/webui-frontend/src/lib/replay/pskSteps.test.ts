/**
 * The steps `/tls` replays for an external-PSK handshake, read from the run's own record (docs/lab-diagrams-design.md
 * section 3): a finished run over X25519MLKEM768 sends the PSK flight in the order the run sent it, with no Certificate,
 * lights each end's Early Secret, hybrid secret and traffic secrets only where the run computed them, and ends with both
 * schedules agreeing; each way of breaking it ends at the message whose check failed, with the end that stopped and the
 * alert it sent.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import type { HybridName } from "../tls/hybrid";
import { labPsk } from "../tls/psk";
import { PSK_TAMPERS, runPskHandshake, type PskTamperId } from "../tls/pskHandshake";
import { pskSteps } from "./pskSteps";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const stepsOf = (group: HybridName, tamper?: PskTamperId) => pskSteps(runPskHandshake(group, labPsk(), seeded(`psk replay/${group}/${tamper}`), tamper));
const litBy = (steps: ReturnType<typeof pskSteps>) => steps.flatMap((s) => s.lights);
const said = (steps: ReturnType<typeof pskSteps>) => steps.map((s) => s.message?.name ?? s.label);

describe("a finished PSK handshake over X25519MLKEM768", () => {
  const steps = stepsOf("X25519MLKEM768");

  it("replays the PSK flight in the order the run sent it, with no Certificate", () => {
    expect(said(steps)).toEqual([
      "PSK + ML-KEM-768 + X25519", "Early Secret, binder", "ClientHello", "✓ binder", "hybrid secret, 64 B", "ServerHello",
      "handshake traffic secret", "EncryptedExtensions", "Finished", "✓ ServerHello", "hybrid secret, 64 B", "handshake traffic secret", "✓ Finished", "Finished",
      "both schedules agree",
    ]);
    const messages = steps.filter((s) => s.message).map((s) => [s.message!.from, s.message!.name]);
    expect(messages).toEqual([["client", "ClientHello"], ["server", "ServerHello"], ["server", "EncryptedExtensions"],
      ["server", "Finished"], ["client", "Finished"]]);
  });

  it("says what the ClientHello and the ServerHello carry", () => {
    expect(steps[2].message!.detail).toBe("key share 1216 B, PSK binder");
    expect(steps[2].text).toContain("1184 bytes of ML-KEM-768 encapsulation key, then 32 bytes of X25519");
    expect(steps[2].text).toContain("psk_key_exchange_modes (psk_dhe_ke) and last, pre_shared_key");
    expect(steps[5].message!.detail).toBe("key share 1120 B, PSK");
    expect(steps[1].text).toMatch(/binder key with "ext binder" and computes the binder over the first \d+ bytes of its ClientHello/);
  });

  it("lights each end's Early Secret, hybrid secret and traffic secrets where the run computed them", () => {
    expect(litBy(steps)).toEqual(["early:client", "early:server", "shared:server", "handshake:server", "shared:client",
      "handshake:client", "main:client", "main:server"]);
    expect(steps.filter((s) => s.failure || (s.check && !s.check.ok))).toEqual([]);
    expect(steps.at(-1)!.text).toBe("Both ends derive the main secret and the application traffic secrets; their schedules agree at "
      + "every step, the PSK's and the hybrid secret's.");
  });
});

describe("the NIST-curve hybrids", () => {
  it.each([["SecP256r1MLKEM768", "P-256", 64], ["SecP384r1MLKEM1024", "P-384", 80]] as const)("%s says its parts, ECDH first", (group, ecdh, n) => {
    const steps = stepsOf(group);
    expect(steps[0].label).toContain(ecdh);
    expect(steps[2].text).toMatch(new RegExp(`\\(\\d+ bytes of ${ecdh}, then \\d+ bytes of ML-KEM-\\d+ encapsulation key\\)`));
    expect(steps.filter((s) => s.label === `hybrid secret, ${n} B`)).toHaveLength(2);
    expect(steps.at(-1)!.label).toBe("both schedules agree");
  });
});

describe("each way of breaking it", () => {
  it.each(PSK_TAMPERS.map((t) => [t.id, t.stops, t.alert] as const))("%s ends where its check failed, the %s sending %s", (id, stops, alert) => {
    const steps = stepsOf("X25519MLKEM768", id);
    const last = steps.at(-1)!;
    expect(last.failure).toMatchObject({ by: stops, alert });
    expect(last.failure!.message).toBe(stops === "server" ? "ClientHello" : "ServerHello");
    expect(litBy(steps)).not.toContain("main:client");
    expect(litBy(steps)).not.toContain("handshake:client");
    if (stops === "server") expect(litBy(steps)).toEqual(["early:client"]);
  });

  it("shows the server's failed binder check before it stops, where it made one", () => {
    for (const id of ["psk-binder", "psk-server-key", "psk-res-binder"] as const) {
      expect(said(stepsOf("X25519MLKEM768", id)).slice(-2), id).toEqual(["✗ binder", "✕ decrypt_error"]);
    }
    expect(said(stepsOf("X25519MLKEM768", "psk-not-last")).slice(-2)).toEqual(["ClientHello", "✕ illegal_parameter"]);
    expect(stepsOf("X25519MLKEM768", "psk-not-last")[2].text).toContain("not last, but before psk_key_exchange_modes");
    expect(stepsOf("X25519MLKEM768", "psk-res-binder")[1].text).toContain('binder key with "res binder"');
  });

  it("shows a server answering without a key share, and the client stopping at its ServerHello", () => {
    const steps = stepsOf("X25519MLKEM768", "psk-no-key-share");
    expect(said(steps)).toContain("no key share (psk_ke)");
    expect(steps.find((s) => s.message?.name === "ServerHello")!.message!.detail).toBe("PSK, no key share");
    expect(said(steps).slice(-2)).toEqual(["✗ ServerHello", "✕ illegal_parameter"]);
    expect(litBy(steps)).toEqual(["early:client", "early:server", "handshake:server"]);
  });
});
