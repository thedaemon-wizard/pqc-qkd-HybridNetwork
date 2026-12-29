/**
 * The steps `/tls` replays for a handshake through a HelloRetryRequest, read from the run's own record
 * (docs/lab-diagrams-design.md section 3): a finished run sends ClientHello1, the HelloRetryRequest, ClientHello2 and
 * the rest in the order the run sent them, lights each end's message_hash, shared secret and traffic secrets only where
 * the run computed them, and ends with both schedules agreeing; each way of breaking it ends at the message whose check
 * failed, with the end that stopped and the alert it sent.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { makeMlDsaChain } from "../pki/build";
import {
  RETRY_GROUP_NAMES, RETRY_TAMPERS, runRetryHandshake, type ListedGroupName, type RetryGroupName, type RetryOffer, type RetryTamperId,
} from "../tls/helloRetryHandshake";
import { RETRY_LANES, RETRY_ROWS, retrySteps } from "./retrySteps";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44", new Date(Date.UTC(2026, 11, 13, 12)), seeded("retry replay chain"));
const ALL: ListedGroupName[] = [...RETRY_GROUP_NAMES];
const OFFER: RetryOffer = { supportedGroups: ALL, keyShares: ["x25519"] };
const stepsOf = (group: RetryGroupName, tamper?: RetryTamperId, offer = OFFER) =>
  retrySteps(runRetryHandshake(offer, group, chain, seeded(`retry replay/${group}/${tamper}`), tamper));
const litBy = (steps: ReturnType<typeof retrySteps>) => steps.flatMap((s) => s.lights);
const said = (steps: ReturnType<typeof retrySteps>) => steps.map((s) => s.message?.name ?? s.label);

describe("a finished handshake retried from x25519 to X25519MLKEM768", () => {
  const steps = stepsOf("X25519MLKEM768");

  it("replays both ClientHellos, the HelloRetryRequest and the rest in the order the run sent them", () => {
    expect(said(steps)).toEqual([
      "keys for x25519", "ClientHello1", "takes X25519MLKEM768", "HelloRetryRequest", "✓ HelloRetryRequest", "message_hash", "ClientHello2",
      "✓ cookie", "✓ ClientHello2", "message_hash, from the cookie", "shared secret, 64 B", "ServerHello", "handshake traffic secret", "EncryptedExtensions",
      "Certificate", "CertificateVerify", "Finished", "✓ ServerHello", "shared secret, 64 B", "handshake traffic secret", "✓ Certificate", "✓ CertificateVerify",
      "✓ Finished", "Finished", "both schedules agree",
    ]);
    expect(steps.filter((s) => s.message).map((s) => [s.message!.from, s.message!.name])).toEqual([
      ["client", "ClientHello1"], ["server", "HelloRetryRequest"], ["client", "ClientHello2"], ["server", "ServerHello"],
      ["server", "EncryptedExtensions"], ["server", "Certificate"], ["server", "CertificateVerify"], ["server", "Finished"],
      ["client", "Finished"]]);
  });

  it("says what each hello carries and what changes in the transcript", () => {
    expect(steps[1].message!.detail).toBe("shares: x25519");
    expect(steps[1].text).toMatch(/^ClientHello1, \d+ bytes, carries a key share for x25519 \(the first: 32 bytes of X25519\)\.$/);
    expect(steps[3].message!.detail).toBe("asks for X25519MLKEM768, cookie");
    expect(steps[3].text).toContain('a ServerHello whose random is the SHA-256 of "HelloRetryRequest"');
    expect(steps[5].text).toBe("The client puts message_hash where ClientHello1 was in its transcript, 36 bytes that carry its hash, "
      + "and makes an ML-KEM key pair and an ECDH one for X25519MLKEM768.");
    expect(steps[6].message!.detail).toBe("key share 1216 B, cookie");
    expect(steps[6].text).toContain("1184 bytes of ML-KEM-768 encapsulation key, then 32 bytes of X25519");
    expect(steps[9].text).toBe("The server rebuilds message_hash from the hash in its cookie and puts it where ClientHello1 was in its transcript.");
  });

  it("lights each end's message_hash, shared secret and traffic secrets where the run computed them", () => {
    expect(litBy(steps)).toEqual(["transcript:client", "transcript:server", "shared:server", "handshake:server", "shared:client",
      "handshake:client", "main:client", "main:server"]);
    expect(steps.filter((s) => s.failure || (s.check && !s.check.ok))).toEqual([]);
    expect(steps.at(-1)!.text).toBe("Both ends derive the main secret and the application traffic secrets; their schedules agree at "
      + "every step, over a transcript that kept the first ClientHello as message_hash.");
  });

  it("lights only cells the figure has, in its two lanes", () => {
    const rows = RETRY_ROWS.map((r) => r.id as string);
    const lanes = RETRY_LANES.map((l) => l.id as string);
    for (const l of litBy(steps)) {
      const [row, lane] = l.split(":");
      expect(rows).toContain(row);
      expect(lanes).toContain(lane);
    }
  });
});

describe("the other groups and offers", () => {
  it.each([["secp256r1", "a key pair", 32], ["SecP384r1MLKEM1024", "an ML-KEM key pair and an ECDH one", 80]] as const)(
    "%s: the client makes %s, and the shared secret is %i bytes", (group, makes, n) => {
      const steps = stepsOf(group);
      expect(steps[5].text).toContain(`makes ${makes} for ${group}`);
      expect(steps.filter((s) => s.label === `shared secret, ${n} B`)).toHaveLength(2);
      expect(steps.at(-1)!.label).toBe("both schedules agree");
    });

  it("an empty key_share is said as one, and two shares are both named", () => {
    const empty = stepsOf("x25519", undefined, { supportedGroups: ALL, keyShares: [] });
    expect(empty[0].label).toBe("no key share");
    expect(empty[1].message!.detail).toBe("empty key_share");
    expect(empty[1].text).toMatch(/carries an empty key_share\.$/);
    const two = stepsOf("x25519", undefined, { supportedGroups: ["X25519MLKEM768", "secp384r1", "x25519", "secp256r1"], keyShares: ["X25519MLKEM768", "secp384r1"] });
    expect(two[0].label).toBe("keys for X25519MLKEM768, secp384r1");
    expect(two[1].text).toContain("key shares for X25519MLKEM768 and secp384r1");
  });
});

describe("each way of breaking it", () => {
  const ENDS: Record<RetryTamperId, [string, string[]]> = {
    "second-retry": ["HelloRetryRequest", ["HelloRetryRequest", "✕ unexpected_message"]],
    "retry-shared-group": ["HelloRetryRequest", ["✗ HelloRetryRequest", "✕ illegal_parameter"]],
    "retry-unlisted-group": ["HelloRetryRequest", ["✗ HelloRetryRequest", "✕ illegal_parameter"]],
    "second-hello-random": ["ClientHello2", ["✗ ClientHello2", "✕ illegal_parameter"]],
    "second-hello-shares": ["ClientHello2", ["✗ ClientHello2", "✕ illegal_parameter"]],
    "cookie-changed": ["ClientHello2", ["✗ cookie", "✕ illegal_parameter"]],
    "no-message-hash": ["CertificateVerify", ["✗ Finished", "✕ decrypt_error"]],
  };

  it.each(RETRY_TAMPERS.map((t) => [t.id, t.stops, t.alert] as const))("%s ends where its check failed, the %s sending %s", (id, stops, alert) => {
    const steps = stepsOf("X25519MLKEM768", id);
    const last = steps.at(-1)!;
    expect(last.failure).toMatchObject({ by: stops, alert, message: ENDS[id][0] });
    expect(said(steps).slice(-2)).toEqual(ENDS[id][1]);
    expect(litBy(steps)).not.toContain("main:client");
    // The message the run stopped at is one the figure drew, from the lane that sent it.
    expect(steps.some((s) => s.message?.name === last.failure!.message && s.message.from === last.failure!.from)).toBe(true);
  });

  it("a second HelloRetryRequest is drawn as the second one, and stops the client there", () => {
    const steps = stepsOf("X25519MLKEM768", "second-retry");
    const retries = steps.filter((s) => s.message?.name === "HelloRetryRequest");
    expect(retries.map((s) => s.message!.detail)).toEqual(["asks for X25519MLKEM768, cookie", "a second one"]);
    expect(litBy(steps)).toEqual(["transcript:client", "transcript:server", "shared:server"]);
  });

  it("a server that hashes the first ClientHello itself lights no message_hash, and the client's two checks fail", () => {
    const steps = stepsOf("X25519MLKEM768", "no-message-hash");
    expect(said(steps)).toContain("ClientHello1 itself");
    expect(litBy(steps)).toEqual(["transcript:client", "shared:server", "handshake:server", "shared:client", "handshake:client"]);
    expect(steps.filter((s) => s.check && !s.check.ok).map((s) => s.label)).toEqual(["✗ CertificateVerify", "✗ Finished"]);
  });

  it("a refused HelloRetryRequest lights nothing: the client never put message_hash in its transcript", () => {
    expect(litBy(stepsOf("X25519MLKEM768", "retry-shared-group"))).toEqual([]);
    expect(litBy(stepsOf("X25519MLKEM768", "cookie-changed"))).toEqual(["transcript:client"]);
  });
});
